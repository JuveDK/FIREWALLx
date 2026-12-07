use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, SetTcpEntry, MIB_TCPTABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
    MIB_TCP6TABLE_OWNER_PID, MIB_UDP6TABLE_OWNER_PID,
    TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID, MIB_TCPROW_LH, MIB_TCPROW_LH_0, MIB_TCP_STATE_DELETE_TCB,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows::Win32::Security::{
    AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use firewallx_ipc::{ActiveConnectionInfo, AppOrigin};

// Cachés globales de alta velocidad para erradicar la lentitud por llamadas repetitivas a la API de Windows
type ProcessInfoMap = HashMap<u32, (String, String)>;
type ProcessInfoCache = Option<(Instant, ProcessInfoMap)>;
type ServiceMapCache = Option<(Instant, HashMap<u32, String>)>;
type ParentPidCache = Option<(Instant, HashMap<u32, u32>)>;

static SERVICE_MAP_CACHE: Mutex<ServiceMapCache> = Mutex::new(None);
static PARENT_PID_CACHE: Mutex<ParentPidCache> = Mutex::new(None);
static PROCESS_INFO_CACHE: Mutex<ProcessInfoCache> = Mutex::new(None);

pub static LOLBINS_CATALOG: &[(&str, &str)] = &[
    ("powershell.exe", "Motor PowerShell (Riesgo Alto de Scripts Ocultos)"),
    ("pwsh.exe", "PowerShell Core (Riesgo Alto de Scripts Ocultos)"),
    ("cmd.exe", "Símbolo del Sistema (Ejecución de scripts Batch)"),
    ("rundll32.exe", "Ejecutor de DLLs de Windows (Vector Común de Malware)"),
    ("mshta.exe", "Microsoft HTML Application Host (Ejecución Furtiva VBS/JS)"),
    ("certutil.exe", "Utilidad de Certificados (Abusada para Descargas Externas)"),
    ("bitsadmin.exe", "Administrador BITS (Abusado para Descargas Silenciosas)"),
    ("wscript.exe", "Windows Script Host (Scripts VBS/JS en Segundo Plano)"),
    ("cscript.exe", "Consola Script Host (Scripts de Terminal)"),
    ("regsvr32.exe", "Servicio RegSvr32 (Abusado para Descarga y Ejecución de DLLs)"),
];

pub struct NetMonitor;

impl NetMonitor {
    /// Detecta el proceso padre (PPID) de un PID dado usando CreateToolhelp32Snapshot con caché
    pub fn get_parent_pid(pid: u32) -> Option<u32> {
        if pid == 0 || pid == 4 {
            return None;
        }

        // Consultar caché primero (10 segundos de vigencia)
        if let Ok(guard) = PARENT_PID_CACHE.lock() {
            if let Some((instant, map)) = guard.as_ref() {
                if instant.elapsed() < Duration::from_secs(10) {
                    return map.get(&pid).copied();
                }
            }
        }

        // Si expiró o está vacía, regenerar el mapa completo de PIDs en 1 sola llamada a Toolhelp
        let mut new_map = HashMap::new();
        // SAFETY: CreateToolhelp32Snapshot toma una captura atómica de procesos del sistema y el HANDLE devuelto se cierra con CloseHandle.
        unsafe {
            if let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) {
                if !snap.is_invalid() {
                    let mut entry = PROCESSENTRY32W {
                        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
                        ..Default::default()
                    };
                    if Process32FirstW(snap, &mut entry).is_ok() {
                        loop {
                            new_map.insert(entry.th32ProcessID, entry.th32ParentProcessID);
                            if Process32NextW(snap, &mut entry).is_err() {
                                break;
                            }
                        }
                    }
                    let _ = CloseHandle(snap);
                }
            }
        }

        let result = new_map.get(&pid).copied();
        if let Ok(mut guard) = PARENT_PID_CACHE.lock() {
            *guard = Some((Instant::now(), new_map));
        }
        result
    }

    /// Analiza la procedencia y origen de un proceso:
    /// - Suspicious: En directorios temporales, sin ruta, o LOLBin
    /// - BackgroundAuto: Ejecutado en Sesión 0 (Servicios/Tareas del sistema) o padre servicio/tarea
    /// - UserManual: Ejecutado interactivamente en Sesión de Usuario (Sesión >= 1) y lanzado por explorer/shell
    pub fn detect_process_origin(pid: u32, exe_path: &str, process_name: &str) -> AppOrigin {
        // 1. Detección de binarios sospechosos / rutas temporales de alta peligrosidad
        let path_lower = exe_path.to_lowercase();
        let name_lower = process_name.to_lowercase();

        if path_lower.contains(r"\temp\")
            || path_lower.contains(r"\appdata\local\temp")
            || path_lower.contains(r"\windows\temp")
            || path_lower.contains(r"\appdata\roaming\microsoft\windows\start menu\programs\startup")
        {
            return AppOrigin::Suspicious;
        }

        if Self::check_lolbin(&name_lower).is_some() {
            return AppOrigin::Suspicious;
        }

        // Si el evento llegó del kernel WFP y el proceso efímero ya terminó (pid == 0),
        // clasificar por ruta (servicios/system32 -> BackgroundAuto, resto -> UserManual).
        if pid == 0 {
            if path_lower.contains(r"\windows\system32\") || path_lower.contains(r"\windows\syswow64\") {
                return AppOrigin::BackgroundAuto;
            }
            return AppOrigin::UserManual;
        }

        // 2. Comprobar sesión de Windows (SessionId)
        let mut session_id = 0u32;
        // SAFETY: ProcessIdToSessionId escribe en la referencia mutable session_id de forma segura para cualquier PID.
        let has_session = unsafe { ProcessIdToSessionId(pid, &mut session_id).is_ok() };

        if has_session && session_id == 0 {
            // Sesión 0 en Windows está reservada estrictamente para servicios de sistema / demonios / tareas de fondo
            return AppOrigin::BackgroundAuto;
        }

        // 3. Inspeccionar el proceso padre (PPID)
        if let Some(ppid) = Self::get_parent_pid(pid) {
            let (parent_name, _) = Self::get_process_info(ppid);
            let parent_clean = parent_name.to_lowercase();

            // Si el padre es services.exe, svchost.exe o taskhostw.exe -> fondo automático
            if parent_clean.starts_with("services.exe")
                || parent_clean.starts_with("svchost.exe")
                || parent_clean.starts_with("taskhostw.exe")
                || parent_clean.starts_with("taskmgr.exe")
                || parent_clean.starts_with("wininit.exe")
            {
                return AppOrigin::BackgroundAuto;
            }

            // Si el padre es explorer.exe, terminales comunes o shells -> manual de usuario
            if parent_clean.starts_with("explorer.exe")
                || parent_clean.starts_with("cmd.exe")
                || parent_clean.starts_with("wt.exe")
                || parent_clean.starts_with("powershell.exe")
            {
                return AppOrigin::UserManual;
            }
        }

        // Si la sesión es de usuario interactivo (>= 1), clasificar como UserManual
        if has_session && session_id >= 1 {
            AppOrigin::UserManual
        } else {
            AppOrigin::BackgroundAuto
        }
    }

    pub fn check_lolbin(process_name: &str) -> Option<&'static str> {
        let clean = process_name.trim();
        for &(bin_name, warning) in LOLBINS_CATALOG {
            if clean.eq_ignore_ascii_case(bin_name) {
                return Some(warning);
            }
        }
        None
    }

    pub fn is_system_exempt_process(process_name: &str) -> bool {
        let clean = process_name.trim();
        // 1. Componentes propios de FIREWALLx (nunca deben pedir permiso a sí mismos)
        if clean.get(..10).is_some_and(|p| p.eq_ignore_ascii_case("firewallx-"))
            || clean.eq_ignore_ascii_case("firewallx.exe")
        {
            return true;
        }

        // 2. Excluir únicamente el núcleo troncal del sistema operativo Windows
        clean.eq_ignore_ascii_case("system")
            || clean.eq_ignore_ascii_case("system idle process")
            || clean.eq_ignore_ascii_case("ntoskrnl.exe")
            || clean.get(..11).is_some_and(|p| p.eq_ignore_ascii_case("svchost.exe"))
            || clean.eq_ignore_ascii_case("lsass.exe")
            || clean.eq_ignore_ascii_case("services.exe")
            || clean.eq_ignore_ascii_case("smss.exe")
            || clean.eq_ignore_ascii_case("csrss.exe")
            || clean.eq_ignore_ascii_case("wininit.exe")
            || clean.eq_ignore_ascii_case("winlogon.exe")
    }

    pub fn get_service_name_for_pid(pid: u32) -> Option<String> {
        if pid == 0 || pid == 4 {
            return None;
        }

        // Consultar caché primero (15 segundos de vigencia)
        if let Ok(guard) = SERVICE_MAP_CACHE.lock() {
            if let Some((instant, map)) = guard.as_ref() {
                if instant.elapsed() < Duration::from_secs(15) {
                    return map.get(&pid).cloned();
                }
            }
        }

        // Si expiró o está vacía, enumerar todos los servicios del sistema en 1 sola llamada agrupada
        let mut new_map = HashMap::new();
        // SAFETY: OpenSCManagerW y EnumServicesStatusExW consultan la base de datos de servicios activos de Windows usando buffers validados por tamaño.
        unsafe {
            use windows::Win32::System::Services::*;
            use windows::core::PCWSTR;

            if let Ok(scm) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ENUMERATE_SERVICE) {
                let mut bytes_needed = 0u32;
                let mut services_returned = 0u32;
                let mut resume_handle = 0u32;

                let _ = EnumServicesStatusExW(
                    scm,
                    SC_ENUM_PROCESS_INFO,
                    SERVICE_WIN32,
                    SERVICE_STATE_ALL,
                    None,
                    &mut bytes_needed,
                    &mut services_returned,
                    Some(&mut resume_handle),
                    PCWSTR::null(),
                );

                if bytes_needed > 0 {
                    let mut buffer = vec![0u8; bytes_needed as usize];
                    resume_handle = 0;
                    let res = EnumServicesStatusExW(
                        scm,
                        SC_ENUM_PROCESS_INFO,
                        SERVICE_WIN32,
                        SERVICE_STATE_ALL,
                        Some(&mut buffer),
                        &mut bytes_needed,
                        &mut services_returned,
                        Some(&mut resume_handle),
                        PCWSTR::null(),
                    );

                    if res.is_ok() && services_returned > 0 {
                        let ptr = buffer.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW;
                        for i in 0..services_returned as usize {
                            let entry = &*ptr.add(i);
                            let svc_pid = entry.ServiceStatusProcess.dwProcessId;
                            if svc_pid != 0 && !entry.lpServiceName.is_null() {
                                let mut len = 0;
                                while len < 256 && *entry.lpServiceName.0.add(len) != 0 {
                                    len += 1;
                                }
                                let slice = std::slice::from_raw_parts(entry.lpServiceName.0, len);
                                new_map.insert(svc_pid, String::from_utf16_lossy(slice));
                            }
                        }
                    }
                }
                let _ = CloseServiceHandle(scm);
            }
        }

        let result = new_map.get(&pid).cloned();
        if let Ok(mut guard) = SERVICE_MAP_CACHE.lock() {
            *guard = Some((Instant::now(), new_map));
        }
        result
    }

    /// Habilita el privilegio SeDebugPrivilege en el token del proceso actual para permitir
    /// la inspección forense de procesos elevados, protegidos o hijos de instaladores.
    pub fn enable_debug_privilege() -> bool {
        // SAFETY: Invoca OpenProcessToken y AdjustTokenPrivileges con verificación de errores para elevar privilegios de depuración.
        unsafe {
            let mut token = HANDLE::default();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token).is_err() {
                return false;
            }
            let mut luid = windows::Win32::Foundation::LUID::default();
            let priv_name: Vec<u16> = "SeDebugPrivilege\0".encode_utf16().collect();
            if LookupPrivilegeValueW(None, windows::core::PCWSTR(priv_name.as_ptr()), &mut luid).is_err() {
                let _ = CloseHandle(token);
                return false;
            }
            let privs = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: luid,
                    Attributes: SE_PRIVILEGE_ENABLED,
                }],
            };
            let ret = AdjustTokenPrivileges(token, false, Some(&privs), 0, None, None);
            let _ = CloseHandle(token);
            ret.is_ok()
        }
    }

    pub fn get_process_info(pid: u32) -> (String, String) {
        if pid == 0 {
            return ("System Idle Process".to_string(), "System Idle".to_string());
        }
        if pid == 4 {
            return ("System".to_string(), "NT Kernel & System".to_string());
        }

        // Consultar caché primero (10 segundos de vigencia por PID)
        if let Ok(guard) = PROCESS_INFO_CACHE.lock() {
            if let Some((instant, map)) = guard.as_ref() {
                if instant.elapsed() < Duration::from_secs(10) {
                    if let Some(info) = map.get(&pid) {
                        return info.clone();
                    }
                }
            }
        }

        let mut resolved = (format!("PID: {}", pid), String::new());

        // SAFETY: OpenProcess solicita PROCESS_QUERY_LIMITED_INFORMATION y QueryFullProcessImageNameW opera sobre un buffer predimensionado de 1024 u16.
        unsafe {
            let handle: Result<HANDLE, _> = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if let Ok(h) = handle {
                if !h.is_invalid() {
                    let mut path_buf = [0u16; 1024];
                    let mut size = path_buf.len() as u32;
                    let success = QueryFullProcessImageNameW(
                        h,
                        PROCESS_NAME_WIN32,
                        windows::core::PWSTR(path_buf.as_mut_ptr()),
                        &mut size,
                    );
                    let _ = CloseHandle(h);

                    if success.is_ok() {
                        let path_str = String::from_utf16_lossy(&path_buf[..size as usize]);
                        let mut name = std::path::Path::new(&path_str)
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("Desconocido")
                            .to_string();

                        let lower_path = path_str.to_lowercase();
                        if name.eq_ignore_ascii_case("svchost.exe") {
                            if let Some(svc) = Self::get_service_name_for_pid(pid) {
                                name = format!("svchost.exe [{}]", svc);
                            }
                        } else if lower_path.contains(r"\antigravity\resources\") {
                            name = format!("Antigravity [{}]", name);
                        } else if lower_path.contains(r"\lm studio\") || lower_path.contains(r"\.lmstudio\") {
                            name = format!("LM Studio [{}]", name);
                        } else if lower_path.contains(r"opera") && (name.to_lowercase().contains("setup") || name.to_lowercase().contains("install") || lower_path.contains(r"\temp\")) {
                            name = format!("Opera Installer [{}]", name);
                        } else if lower_path.contains(r"\vscodium\") {
                            name = format!("VSCodium [{}]", name);
                        } else if lower_path.contains(r"\trae\") {
                            name = format!("Trae [{}]", name);
                        }

                        resolved = (name, path_str);
                    }
                }
            }
        }

        // Respaldo forense: Si OpenProcess falló (por elevación UAC o proceso inicializándose),
        // consultar la instantánea ToolHelp32 para recuperar el nombre del ejecutable.
        if resolved.1.is_empty() {
            // SAFETY: CreateToolhelp32Snapshot consulta la lista de procesos sin requerir permisos elevados sobre el proceso destino.
            unsafe {
                if let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) {
                    if !snap.is_invalid() {
                        let mut entry = PROCESSENTRY32W {
                            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
                            ..Default::default()
                        };
                        if Process32FirstW(snap, &mut entry).is_ok() {
                            loop {
                                if entry.th32ProcessID == pid {
                                    let name_len = entry.szExeFile.iter().position(|&c| c == 0).unwrap_or(entry.szExeFile.len());
                                    let name_str = String::from_utf16_lossy(&entry.szExeFile[..name_len]);
                                    if !name_str.is_empty() {
                                        resolved.0 = name_str.clone();
                                        // Usar el nombre como ruta fallback para no descartar el proceso en el demonio
                                        resolved.1 = name_str;
                                    }
                                    break;
                                }
                                if Process32NextW(snap, &mut entry).is_err() {
                                    break;
                                }
                            }
                        }
                        let _ = CloseHandle(snap);
                    }
                }
            }
        }

        // Guardar siempre en caché (incluso PIDs terminados/inaccesibles) para erradicar escaneos repetitivos de CreateToolhelp32Snapshot
        if let Ok(mut guard) = PROCESS_INFO_CACHE.lock() {
            let mut map = if let Some((instant, existing)) = guard.take() {
                if instant.elapsed() < Duration::from_secs(10) {
                    existing
                } else {
                    HashMap::new()
                }
            } else {
                HashMap::new()
            };
            map.insert(pid, resolved.clone());
            *guard = Some((Instant::now(), map));
        }

        resolved
    }

    pub fn get_active_connections() -> Vec<ActiveConnectionInfo> {
        let mut connections = Vec::new();
        let mut proc_cache: HashMap<u32, (String, String)> = HashMap::new();

        // 1. Conexiones TCP IPv4 con reintento por cambio dinámico de tamaño de tabla
        // SAFETY: GetExtendedTcpTable se invoca primero para determinar el tamaño requerido y luego se itera la tabla estructurada MIB_TCPTABLE_OWNER_PID.
        unsafe {
            let mut size = 0u32;
            let _ = GetExtendedTcpTable(
                None,
                &mut size,
                false,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );

            if size > 0 {
                // Aumentar un 20% el buffer para evitar fallos si se abren nuevas conexiones entre llamadas
                let alloc_size = (size as usize).saturating_add(4096);
                let mut buffer = vec![0u8; alloc_size];
                let mut actual_size = alloc_size as u32;

                let mut ret = GetExtendedTcpTable(
                    Some(buffer.as_mut_ptr() as *mut _),
                    &mut actual_size,
                    false,
                    AF_INET.0 as u32,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                );

                if ret != 0 && actual_size > alloc_size as u32 {
                    buffer.resize(actual_size as usize + 2048, 0);
                    let mut final_size = buffer.len() as u32;
                    ret = GetExtendedTcpTable(
                        Some(buffer.as_mut_ptr() as *mut _),
                        &mut final_size,
                        false,
                        AF_INET.0 as u32,
                        TCP_TABLE_OWNER_PID_ALL,
                        0,
                    );
                }

                if ret == 0 {
                    let table = &*(buffer.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
                    let num_entries = table.dwNumEntries as usize;
                    let entries_ptr = table.table.as_ptr();

                    for i in 0..num_entries {
                        let row = &*entries_ptr.add(i);
                        let local_ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
                        let local_port = u16::from_be(row.dwLocalPort as u16);
                        let remote_ip = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
                        let remote_port = u16::from_be(row.dwRemotePort as u16);
                        let pid = row.dwOwningPid;

                        let state_str = match row.dwState {
                            1 => "CLOSED",
                            2 => "LISTEN",
                            3 => "SYN_SENT",
                            4 => "SYN_RCVD",
                            5 => "ESTABLISHED",
                            6 => "FIN_WAIT1",
                            7 => "FIN_WAIT2",
                            8 => "CLOSE_WAIT",
                            9 => "CLOSING",
                            10 => "LAST_ACK",
                            11 => "TIME_WAIT",
                            12 => "DELETE_TCB",
                            _ => "UNKNOWN",
                        };

                        let (proc_name, proc_path) = proc_cache
                            .entry(pid)
                            .or_insert_with(|| Self::get_process_info(pid));

                        connections.push(ActiveConnectionInfo {
                            protocol: "TCP".to_string(),
                            local_addr: format!("{}:{}", local_ip, local_port),
                            remote_addr: format!("{}:{}", remote_ip, remote_port),
                            pid,
                            process_name: proc_name.clone(),
                            state: state_str.to_string(),
                            process_path: if proc_path.is_empty() { None } else { Some(proc_path.clone()) },
                        });
                    }
                }
            }
        }

        // 2. Conexiones UDP IPv4 con reintento por cambio dinámico de tamaño
        // SAFETY: GetExtendedUdpTable consulta la tabla MIB_UDPTABLE_OWNER_PID con buffer dimensionado dinámicamente.
        unsafe {
            let mut size = 0u32;
            let _ = GetExtendedUdpTable(
                None,
                &mut size,
                false,
                AF_INET.0 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            );

            if size > 0 {
                let alloc_size = (size as usize).saturating_add(4096);
                let mut buffer = vec![0u8; alloc_size];
                let mut actual_size = alloc_size as u32;

                let mut ret = GetExtendedUdpTable(
                    Some(buffer.as_mut_ptr() as *mut _),
                    &mut actual_size,
                    false,
                    AF_INET.0 as u32,
                    UDP_TABLE_OWNER_PID,
                    0,
                );

                if ret != 0 && actual_size > alloc_size as u32 {
                    buffer.resize(actual_size as usize + 2048, 0);
                    let mut final_size = buffer.len() as u32;
                    ret = GetExtendedUdpTable(
                        Some(buffer.as_mut_ptr() as *mut _),
                        &mut final_size,
                        false,
                        AF_INET.0 as u32,
                        UDP_TABLE_OWNER_PID,
                        0,
                    );
                }

                if ret == 0 {
                    let table = &*(buffer.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
                    let num_entries = table.dwNumEntries as usize;
                    let entries_ptr = table.table.as_ptr();

                    for i in 0..num_entries {
                        let row = &*entries_ptr.add(i);
                        let local_ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
                        let local_port = u16::from_be(row.dwLocalPort as u16);
                        let pid = row.dwOwningPid;

                        let (proc_name, proc_path) = proc_cache
                            .entry(pid)
                            .or_insert_with(|| Self::get_process_info(pid));

                        connections.push(ActiveConnectionInfo {
                            protocol: "UDP".to_string(),
                            local_addr: format!("{}:{}", local_ip, local_port),
                            remote_addr: "*:*".to_string(),
                            pid,
                            process_name: proc_name.clone(),
                            state: "LISTENING".to_string(),
                            process_path: if proc_path.is_empty() { None } else { Some(proc_path.clone()) },
                        });
                    }
                }
            }
        }

        // 3. Conexiones TCP IPv6 (para capturar tráfico moderno de CDN/descargadores Windows 11)
        // SAFETY: GetExtendedTcpTable se invoca para AF_INET6 con MIB_TCP6TABLE_OWNER_PID.
        unsafe {
            let mut size = 0u32;
            let _ = GetExtendedTcpTable(
                None,
                &mut size,
                false,
                AF_INET6.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );

            if size > 0 {
                let alloc_size = (size as usize).saturating_add(4096);
                let mut buffer = vec![0u8; alloc_size];
                let mut actual_size = alloc_size as u32;

                let mut ret = GetExtendedTcpTable(
                    Some(buffer.as_mut_ptr() as *mut _),
                    &mut actual_size,
                    false,
                    AF_INET6.0 as u32,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                );

                if ret != 0 && actual_size > alloc_size as u32 {
                    buffer.resize(actual_size as usize + 2048, 0);
                    let mut final_size = buffer.len() as u32;
                    ret = GetExtendedTcpTable(
                        Some(buffer.as_mut_ptr() as *mut _),
                        &mut final_size,
                        false,
                        AF_INET6.0 as u32,
                        TCP_TABLE_OWNER_PID_ALL,
                        0,
                    );
                }

                if ret == 0 {
                    let table = &*(buffer.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
                    let num_entries = table.dwNumEntries as usize;
                    let entries_ptr = table.table.as_ptr();

                    for i in 0..num_entries {
                        let row = &*entries_ptr.add(i);
                        let local_ip = Ipv6Addr::from(row.ucLocalAddr);
                        let local_port = u16::from_be(row.dwLocalPort as u16);
                        let remote_ip = Ipv6Addr::from(row.ucRemoteAddr);
                        let remote_port = u16::from_be(row.dwRemotePort as u16);
                        let pid = row.dwOwningPid;

                        let state_str = match row.dwState {
                            1 => "CLOSED",
                            2 => "LISTEN",
                            3 => "SYN_SENT",
                            4 => "SYN_RCVD",
                            5 => "ESTABLISHED",
                            6 => "FIN_WAIT1",
                            7 => "FIN_WAIT2",
                            8 => "CLOSE_WAIT",
                            9 => "CLOSING",
                            10 => "LAST_ACK",
                            11 => "TIME_WAIT",
                            12 => "DELETE_TCB",
                            _ => "UNKNOWN",
                        };

                        let (proc_name, proc_path) = proc_cache
                            .entry(pid)
                            .or_insert_with(|| Self::get_process_info(pid));

                        connections.push(ActiveConnectionInfo {
                            protocol: "TCP6".to_string(),
                            local_addr: format!("[{}]:{}", local_ip, local_port),
                            remote_addr: format!("[{}]:{}", remote_ip, remote_port),
                            pid,
                            process_name: proc_name.clone(),
                            state: state_str.to_string(),
                            process_path: if proc_path.is_empty() { None } else { Some(proc_path.clone()) },
                        });
                    }
                }
            }
        }

        // 4. Conexiones UDP IPv6
        // SAFETY: GetExtendedUdpTable se invoca para AF_INET6 con MIB_UDP6TABLE_OWNER_PID.
        unsafe {
            let mut size = 0u32;
            let _ = GetExtendedUdpTable(
                None,
                &mut size,
                false,
                AF_INET6.0 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            );

            if size > 0 {
                let alloc_size = (size as usize).saturating_add(4096);
                let mut buffer = vec![0u8; alloc_size];
                let mut actual_size = alloc_size as u32;

                let mut ret = GetExtendedUdpTable(
                    Some(buffer.as_mut_ptr() as *mut _),
                    &mut actual_size,
                    false,
                    AF_INET6.0 as u32,
                    UDP_TABLE_OWNER_PID,
                    0,
                );

                if ret != 0 && actual_size > alloc_size as u32 {
                    buffer.resize(actual_size as usize + 2048, 0);
                    let mut final_size = buffer.len() as u32;
                    ret = GetExtendedUdpTable(
                        Some(buffer.as_mut_ptr() as *mut _),
                        &mut final_size,
                        false,
                        AF_INET6.0 as u32,
                        UDP_TABLE_OWNER_PID,
                        0,
                    );
                }

                if ret == 0 {
                    let table = &*(buffer.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID);
                    let num_entries = table.dwNumEntries as usize;
                    let entries_ptr = table.table.as_ptr();

                    for i in 0..num_entries {
                        let row = &*entries_ptr.add(i);
                        let local_ip = Ipv6Addr::from(row.ucLocalAddr);
                        let local_port = u16::from_be(row.dwLocalPort as u16);
                        let pid = row.dwOwningPid;

                        let (proc_name, proc_path) = proc_cache
                            .entry(pid)
                            .or_insert_with(|| Self::get_process_info(pid));

                        connections.push(ActiveConnectionInfo {
                            protocol: "UDP6".to_string(),
                            local_addr: format!("[{}]:{}", local_ip, local_port),
                            remote_addr: "*:*".to_string(),
                            pid,
                            process_name: proc_name.clone(),
                            state: "LISTENING".to_string(),
                            process_path: if proc_path.is_empty() { None } else { Some(proc_path.clone()) },
                        });
                    }
                }
            }
        }

        connections
    }

    /// Conteo ultra-rápido de conexiones activas sin abrir procesos ni resolver nombres (0% CPU / 0ms delay).
    pub fn get_active_connections_count() -> usize {
        let mut total = 0usize;
        // SAFETY: GetExtendedTcpTable y GetExtendedUdpTable consultan las tablas de red de Windows para conteo rápido.
        unsafe {
            let mut size = 0u32;
            let _ = GetExtendedTcpTable(
                None,
                &mut size,
                false,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if size > 0 {
                let alloc_size = (size as usize).saturating_add(4096);
                let mut buffer = vec![0u8; alloc_size];
                let mut actual_size = alloc_size as u32;
                let mut ret = GetExtendedTcpTable(
                    Some(buffer.as_mut_ptr() as *mut _),
                    &mut actual_size,
                    false,
                    AF_INET.0 as u32,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                );
                if ret != 0 && actual_size > alloc_size as u32 {
                    buffer.resize(actual_size as usize + 2048, 0);
                    let mut final_size = buffer.len() as u32;
                    ret = GetExtendedTcpTable(
                        Some(buffer.as_mut_ptr() as *mut _),
                        &mut final_size,
                        false,
                        AF_INET.0 as u32,
                        TCP_TABLE_OWNER_PID_ALL,
                        0,
                    );
                }
                if ret == 0 {
                    let table = &*(buffer.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
                    total += table.dwNumEntries as usize;
                }
            }

            let mut udp_size = 0u32;
            let _ = GetExtendedUdpTable(
                None,
                &mut udp_size,
                false,
                AF_INET.0 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            );
            if udp_size > 0 {
                let alloc_size = (udp_size as usize).saturating_add(4096);
                let mut buffer = vec![0u8; alloc_size];
                let mut actual_size = alloc_size as u32;
                let mut ret = GetExtendedUdpTable(
                    Some(buffer.as_mut_ptr() as *mut _),
                    &mut actual_size,
                    false,
                    AF_INET.0 as u32,
                    UDP_TABLE_OWNER_PID,
                    0,
                );
                if ret != 0 && actual_size > alloc_size as u32 {
                    buffer.resize(actual_size as usize + 2048, 0);
                    let mut final_size = buffer.len() as u32;
                    ret = GetExtendedUdpTable(
                        Some(buffer.as_mut_ptr() as *mut _),
                        &mut final_size,
                        false,
                        AF_INET.0 as u32,
                        UDP_TABLE_OWNER_PID,
                        0,
                    );
                }
                if ret == 0 {
                    let table = &*(buffer.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
                    total += table.dwNumEntries as usize;
                }
            }

            // Conteo TCP IPv6
            let mut tcp6_size = 0u32;
            let _ = GetExtendedTcpTable(
                None,
                &mut tcp6_size,
                false,
                AF_INET6.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if tcp6_size > 0 {
                let alloc_size = (tcp6_size as usize).saturating_add(4096);
                let mut buffer = vec![0u8; alloc_size];
                let mut actual_size = alloc_size as u32;
                if GetExtendedTcpTable(
                    Some(buffer.as_mut_ptr() as *mut _),
                    &mut actual_size,
                    false,
                    AF_INET6.0 as u32,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                ) == 0 {
                    let table = &*(buffer.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
                    total += table.dwNumEntries as usize;
                }
            }

            // Conteo UDP IPv6
            let mut udp6_size = 0u32;
            let _ = GetExtendedUdpTable(
                None,
                &mut udp6_size,
                false,
                AF_INET6.0 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            );
            if udp6_size > 0 {
                let alloc_size = (udp6_size as usize).saturating_add(4096);
                let mut buffer = vec![0u8; alloc_size];
                let mut actual_size = alloc_size as u32;
                if GetExtendedUdpTable(
                    Some(buffer.as_mut_ptr() as *mut _),
                    &mut actual_size,
                    false,
                    AF_INET6.0 as u32,
                    UDP_TABLE_OWNER_PID,
                    0,
                ) == 0 {
                    let table = &*(buffer.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID);
                    total += table.dwNumEntries as usize;
                }
            }
        }
        total
    }

    /// Obtiene de forma resiliente el buffer de `MIB_TCPTABLE_OWNER_PID` (IPv4) con margen + reintento
    /// para evitar fallos silenciosos `ERROR_INSUFFICIENT_BUFFER` cuando Windows abre sockets entre llamadas.
    fn fetch_tcp4_table_buffer() -> Option<Vec<u8>> {
        // SAFETY: GetExtendedTcpTable determina tamaño y llena el buffer con tamaño validado.
        unsafe {
            let mut size = 0u32;
            let _ = GetExtendedTcpTable(
                None,
                &mut size,
                false,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if size == 0 {
                return None;
            }
            let alloc_size = (size as usize).saturating_add(4096);
            let mut buffer = vec![0u8; alloc_size];
            let mut actual_size = alloc_size as u32;
            let mut ret = GetExtendedTcpTable(
                Some(buffer.as_mut_ptr() as *mut _),
                &mut actual_size,
                false,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if ret != 0 && actual_size > alloc_size as u32 {
                buffer.resize(actual_size as usize + 4096, 0);
                let mut final_size = buffer.len() as u32;
                ret = GetExtendedTcpTable(
                    Some(buffer.as_mut_ptr() as *mut _),
                    &mut final_size,
                    false,
                    AF_INET.0 as u32,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                );
            }
            if ret == 0 {
                Some(buffer)
            } else {
                None
            }
        }
    }

    /// Consulta directamente la ruta Win32 del ejecutable de un PID sin pasar por la caché de 10s
    /// (evita fallos al cortar sockets de procesos recién iniciados o PIDs reciclados).
    fn query_process_path_fresh(pid: u32) -> Option<String> {
        if pid == 0 || pid == 4 {
            return None;
        }
        // SAFETY: OpenProcess + QueryFullProcessImageNameW sobre buffer delimitado de 1024 u16.
        unsafe {
            if let Ok(h) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
                if !h.is_invalid() {
                    let mut path_buf = [0u16; 1024];
                    let mut size = path_buf.len() as u32;
                    let ok = QueryFullProcessImageNameW(
                        h,
                        PROCESS_NAME_WIN32,
                        windows::core::PWSTR(path_buf.as_mut_ptr()),
                        &mut size,
                    ).is_ok();
                    let _ = CloseHandle(h);
                    if ok && size > 0 {
                        return Some(String::from_utf16_lossy(&path_buf[..size as usize]));
                    }
                }
            }
        }
        let (_, cached_path) = Self::get_process_info(pid);
        if cached_path.is_empty() { None } else { Some(cached_path) }
    }

    /// Resetea y cierra forzosamente todas las conexiones TCP IPv4 activas hacia el exterior
    /// (excluye loopback 127.0.0.0/8). Se utiliza en Corte Total para eliminar instantáneamente
    /// las sesiones de red existentes sin esperar timeout.
    pub fn terminate_all_external_connections() -> usize {
        let Some(buffer) = Self::fetch_tcp4_table_buffer() else {
            return 0;
        };
        let mut count = 0;
        // SAFETY: `buffer` proviene de GetExtendedTcpTable exitoso con formato MIB_TCPTABLE_OWNER_PID.
        unsafe {
            let table = &*(buffer.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
            let num_entries = table.dwNumEntries as usize;
            let entries_ptr = table.table.as_ptr();

            for i in 0..num_entries {
                let row = &*entries_ptr.add(i);
                // Solo cortar conexiones establecidas o activas (estados 3 a 9)
                if row.dwState >= 3 && row.dwState <= 9 {
                    let remote_ip = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
                    if !remote_ip.is_loopback() && remote_ip != Ipv4Addr::UNSPECIFIED {
                        let kill_row = MIB_TCPROW_LH {
                            Anonymous: MIB_TCPROW_LH_0 { State: MIB_TCP_STATE_DELETE_TCB },
                            dwLocalAddr: row.dwLocalAddr,
                            dwLocalPort: row.dwLocalPort,
                            dwRemoteAddr: row.dwRemoteAddr,
                            dwRemotePort: row.dwRemotePort,
                        };
                        if SetTcpEntry(&kill_row) == 0 {
                            count += 1;
                        }
                    }
                }
            }
        }
        count
    }

    /// Resetea y corta todas las conexiones TCP activas de un proceso específico (PID).
    pub fn terminate_connections_for_pid(target_pid: u32) -> usize {
        if target_pid == 0 || target_pid == 4 {
            return 0;
        }
        let Some(buffer) = Self::fetch_tcp4_table_buffer() else {
            return 0;
        };
        let mut count = 0;
        // SAFETY: `buffer` proviene de GetExtendedTcpTable exitoso con formato MIB_TCPTABLE_OWNER_PID.
        unsafe {
            let table = &*(buffer.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
            let num_entries = table.dwNumEntries as usize;
            let entries_ptr = table.table.as_ptr();

            for i in 0..num_entries {
                let row = &*entries_ptr.add(i);
                if row.dwOwningPid == target_pid && row.dwState >= 3 && row.dwState <= 9 {
                    let kill_row = MIB_TCPROW_LH {
                        Anonymous: MIB_TCPROW_LH_0 { State: MIB_TCP_STATE_DELETE_TCB },
                        dwLocalAddr: row.dwLocalAddr,
                        dwLocalPort: row.dwLocalPort,
                        dwRemoteAddr: row.dwRemoteAddr,
                        dwRemotePort: row.dwRemotePort,
                    };
                    if SetTcpEntry(&kill_row) == 0 {
                        count += 1;
                    }
                }
            }
        }
        count
    }

    /// Resetea y corta todas las conexiones TCP IPv4 activas de cualquier proceso cuyo ejecutable coincida con la ruta especificada
    /// (resolución fresca por PID en una sola pasada, excluyendo loopback local).
    pub fn terminate_connections_for_exe(exe_path: &str) -> usize {
        let clean = crate::rules::RuleStore::normalize_exe_path(exe_path);
        if clean.is_empty() {
            return 0;
        }
        let Some(buffer) = Self::fetch_tcp4_table_buffer() else {
            return 0;
        };

        let mut killed = 0;
        let mut pid_match_cache: HashMap<u32, bool> = HashMap::new();

        // SAFETY: `buffer` proviene de GetExtendedTcpTable exitoso con formato MIB_TCPTABLE_OWNER_PID.
        unsafe {
            let table = &*(buffer.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
            let num_entries = table.dwNumEntries as usize;
            let entries_ptr = table.table.as_ptr();

            for i in 0..num_entries {
                let row = &*entries_ptr.add(i);
                if row.dwState < 3 || row.dwState > 9 {
                    continue;
                }
                let remote_ip = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
                if remote_ip.is_loopback() || remote_ip == Ipv4Addr::UNSPECIFIED {
                    continue;
                }

                let pid = row.dwOwningPid;
                let matches = *pid_match_cache.entry(pid).or_insert_with(|| {
                    Self::query_process_path_fresh(pid)
                        .map(|p| crate::rules::RuleStore::normalize_exe_path(&p) == clean)
                        .unwrap_or(false)
                });

                if matches {
                    let kill_row = MIB_TCPROW_LH {
                        Anonymous: MIB_TCPROW_LH_0 { State: MIB_TCP_STATE_DELETE_TCB },
                        dwLocalAddr: row.dwLocalAddr,
                        dwLocalPort: row.dwLocalPort,
                        dwRemoteAddr: row.dwRemoteAddr,
                        dwRemotePort: row.dwRemotePort,
                    };
                    if SetTcpEntry(&kill_row) == 0 {
                        killed += 1;
                    }
                }
            }
        }
        killed
    }

    /// Resetea y corta todas las conexiones TCP activas hacia una IP remota específica o rango CIDR.
    pub fn terminate_connections_for_remote_ip(target_ip_str: &str) -> usize {
        let single_ip: Option<Ipv4Addr> = target_ip_str.parse().ok();
        let cidr_net: Option<ipnet::Ipv4Net> = if single_ip.is_none() {
            target_ip_str.parse().ok()
        } else {
            None
        };

        if single_ip.is_none() && cidr_net.is_none() {
            return 0;
        }

        let is_target = |remote_ip: &Ipv4Addr| -> bool {
            if let Some(target) = single_ip {
                *remote_ip == target
            } else if let Some(net) = cidr_net {
                net.contains(remote_ip)
            } else {
                false
            }
        };

        let Some(buffer) = Self::fetch_tcp4_table_buffer() else {
            return 0;
        };
        let mut count = 0;
        // SAFETY: `buffer` proviene de GetExtendedTcpTable exitoso con formato MIB_TCPTABLE_OWNER_PID.
        unsafe {
            let table = &*(buffer.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
            let num_entries = table.dwNumEntries as usize;
            let entries_ptr = table.table.as_ptr();

            for i in 0..num_entries {
                let row = &*entries_ptr.add(i);
                let remote_ip = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
                if is_target(&remote_ip) && row.dwState >= 3 && row.dwState <= 9 {
                    let kill_row = MIB_TCPROW_LH {
                        Anonymous: MIB_TCPROW_LH_0 { State: MIB_TCP_STATE_DELETE_TCB },
                        dwLocalAddr: row.dwLocalAddr,
                        dwLocalPort: row.dwLocalPort,
                        dwRemoteAddr: row.dwRemoteAddr,
                        dwRemotePort: row.dwRemotePort,
                    };
                    if SetTcpEntry(&kill_row) == 0 {
                        count += 1;
                    }
                }
            }
        }
        count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lolbin_detection() {
        assert!(NetMonitor::check_lolbin("powershell.exe").is_some());
        assert!(NetMonitor::check_lolbin("cmd.exe").is_some());
        assert!(NetMonitor::check_lolbin("rundll32.exe").is_some());
        assert!(NetMonitor::check_lolbin("chrome.exe").is_none());
        assert!(NetMonitor::check_lolbin("discord.exe").is_none());
    }

    #[test]
    fn test_ipv4_endianness_conversion() {
        // En memoria de red Win32 (Big-Endian), 192.168.1.50 tiene los bytes [192, 168, 1, 50]
        let raw_bytes: [u8; 4] = [192, 168, 1, 50];
        let dw_addr = u32::from_ne_bytes(raw_bytes);
        // La conversión usando to_ne_bytes() debe restaurar exactamente 192.168.1.50
        let ip = Ipv4Addr::from(dw_addr.to_ne_bytes());
        assert_eq!(ip, Ipv4Addr::new(192, 168, 1, 50));

        // Loopback 127.0.0.1
        let loopback_bytes: [u8; 4] = [127, 0, 0, 1];
        let dw_loopback = u32::from_ne_bytes(loopback_bytes);
        let loopback_ip = Ipv4Addr::from(dw_loopback.to_ne_bytes());
        assert_eq!(loopback_ip, Ipv4Addr::new(127, 0, 0, 1));
        assert!(loopback_ip.is_loopback());
    }

    #[test]
    fn test_detect_process_origin_heuristics() {
        // Rutas temporales y sospechosas
        assert_eq!(
            NetMonitor::detect_process_origin(1234, r"C:\Users\Admin\AppData\Local\Temp\dropper.exe", "dropper.exe"),
            AppOrigin::Suspicious
        );
        assert_eq!(
            NetMonitor::detect_process_origin(1234, r"C:\Windows\Temp\payload.exe", "payload.exe"),
            AppOrigin::Suspicious
        );

        // LOLBins
        assert_eq!(
            NetMonitor::detect_process_origin(1234, r"C:\Windows\System32\cmd.exe", "cmd.exe"),
            AppOrigin::Suspicious
        );
        assert_eq!(
            NetMonitor::detect_process_origin(1234, r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell.exe"),
            AppOrigin::Suspicious
        );
    }
}

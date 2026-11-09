use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, SetTcpEntry, MIB_TCPTABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
    TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID, MIB_TCPROW_LH, MIB_TCPROW_LH_0, MIB_TCP_STATE_DELETE_TCB,
};
use windows::Win32::Networking::WinSock::AF_INET;
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use firewallx_ipc::{ActiveConnectionInfo, AppOrigin};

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
    /// Detecta el proceso padre (PPID) de un PID dado usando CreateToolhelp32Snapshot
    pub fn get_parent_pid(pid: u32) -> Option<u32> {
        if pid == 0 || pid == 4 {
            return None;
        }
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).ok()?;
            if snap.is_invalid() {
                return None;
            }
            let mut entry = PROCESSENTRY32W {
                dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };

            if Process32FirstW(snap, &mut entry).is_ok() {
                loop {
                    if entry.th32ProcessID == pid {
                        let parent_pid = entry.th32ParentProcessID;
                        let _ = CloseHandle(snap);
                        return Some(parent_pid);
                    }
                    if Process32NextW(snap, &mut entry).is_err() {
                        break;
                    }
                }
            }
            let _ = CloseHandle(snap);
        }
        None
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

        // 2. Comprobar sesión de Windows (SessionId)
        let mut session_id = 0u32;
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
        let clean = process_name.trim().to_lowercase();
        for (bin_name, warning) in LOLBINS_CATALOG {
            if clean == *bin_name {
                return Some(*warning);
            }
        }
        None
    }

    pub fn is_system_exempt_process(process_name: &str) -> bool {
        let clean = process_name.trim().to_lowercase();
        // 1. Componentes propios de FIREWALLx (nunca deben pedir permiso a sí mismos)
        if clean.starts_with("firewallx-") || clean == "firewallx.exe" {
            return true;
        }

        // 2. Excluir únicamente el núcleo troncal del sistema operativo Windows
        clean == "system"
            || clean == "system idle process"
            || clean.starts_with("svchost.exe")
            || clean == "lsass.exe"
            || clean == "services.exe"
            || clean == "smss.exe"
            || clean == "csrss.exe"
            || clean == "wininit.exe"
            || clean == "spoolsv.exe"
    }

    pub fn get_service_name_for_pid(pid: u32) -> Option<String> {
        if pid == 0 || pid == 4 {
            return None;
        }

        unsafe {
            use windows::Win32::System::Services::*;
            use windows::core::PCWSTR;

            let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ENUMERATE_SERVICE).ok()?;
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

            if bytes_needed == 0 {
                let _ = CloseServiceHandle(scm);
                return None;
            }

            let mut buffer = vec![0u8; bytes_needed as usize];
            resume_handle = 0; // Resetear a 0 antes de enumerar para evitar omitir servicios por ERROR_MORE_DATA previo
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

            let _ = CloseServiceHandle(scm);

            if res.is_ok() && services_returned > 0 {
                let ptr = buffer.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW;
                for i in 0..services_returned as usize {
                    let entry = &*ptr.add(i);
                    if entry.ServiceStatusProcess.dwProcessId == pid
                        && !entry.lpServiceName.is_null() {
                            let mut len = 0;
                            // Guardia de seguridad: los nombres de servicio de Windows no exceden 256 caracteres
                            while len < 256 && *entry.lpServiceName.0.add(len) != 0 {
                                len += 1;
                            }
                            let slice = std::slice::from_raw_parts(entry.lpServiceName.0, len);
                            return Some(String::from_utf16_lossy(slice));
                        }
                }
            }
        }
        None
    }

    pub fn get_process_info(pid: u32) -> (String, String) {
        if pid == 0 {
            return ("System Idle Process".to_string(), "System Idle".to_string());
        }
        if pid == 4 {
            return ("System".to_string(), "NT Kernel & System".to_string());
        }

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

                        if name.to_lowercase() == "svchost.exe" {
                            if let Some(svc) = Self::get_service_name_for_pid(pid) {
                                name = format!("svchost.exe [{}]", svc);
                            }
                        }

                        return (name, path_str);
                    }
                }
            }
        }
        (format!("PID: {}", pid), String::new())
    }

    pub fn get_active_connections() -> Vec<ActiveConnectionInfo> {
        let mut connections = Vec::new();
        let mut proc_cache: HashMap<u32, (String, String)> = HashMap::new();

        // 1. Conexiones TCP IPv4 con reintento por cambio dinámico de tamaño de tabla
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

                        let (proc_name, _) = proc_cache
                            .entry(pid)
                            .or_insert_with(|| Self::get_process_info(pid));

                        connections.push(ActiveConnectionInfo {
                            protocol: "TCP".to_string(),
                            local_addr: format!("{}:{}", local_ip, local_port),
                            remote_addr: format!("{}:{}", remote_ip, remote_port),
                            pid,
                            process_name: proc_name.clone(),
                            state: state_str.to_string(),
                        });
                    }
                }
            }
        }

        // 2. Conexiones UDP IPv4 con reintento por cambio dinámico de tamaño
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

                        let (proc_name, _) = proc_cache
                            .entry(pid)
                            .or_insert_with(|| Self::get_process_info(pid));

                        connections.push(ActiveConnectionInfo {
                            protocol: "UDP".to_string(),
                            local_addr: format!("{}:{}", local_ip, local_port),
                            remote_addr: "*:*".to_string(),
                            pid,
                            process_name: proc_name.clone(),
                            state: "LISTENING".to_string(),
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
        }
        total
    }

    /// Resetea y cierra forzosamente todas las conexiones TCP IPv4 activas hacia el exterior
    /// (excluye loopback 127.0.0.0/8). Se utiliza en Corte Total para eliminar instantáneamente
    /// las sesiones de red existentes sin esperar timeout.
    pub fn terminate_all_external_connections() -> usize {
        let mut count = 0;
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
                let mut buffer = vec![0u8; size as usize];
                let ret = GetExtendedTcpTable(
                    Some(buffer.as_mut_ptr() as *mut _),
                    &mut size,
                    false,
                    AF_INET.0 as u32,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                );
                if ret == 0 {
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
            }
        }
        count
    }

    /// Resetea y corta todas las conexiones TCP activas de un proceso específico (PID).
    pub fn terminate_connections_for_pid(target_pid: u32) -> usize {
        let mut count = 0;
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
                let mut buffer = vec![0u8; size as usize];
                let ret = GetExtendedTcpTable(
                    Some(buffer.as_mut_ptr() as *mut _),
                    &mut size,
                    false,
                    AF_INET.0 as u32,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                );
                if ret == 0 {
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
            }
        }
        count
    }

    /// Resetea y corta todas las conexiones TCP activas de cualquier proceso cuyo ejecutable coincida con la ruta especificada.
    pub fn terminate_connections_for_exe(exe_path: &str) -> usize {
        let clean = exe_path.trim().to_lowercase();
        let active_conns = Self::get_active_connections();
        let mut killed = 0;
        let mut killed_pids = HashSet::new();

        for conn in active_conns {
            if !killed_pids.contains(&conn.pid) {
                let (_, path) = Self::get_process_info(conn.pid);
                if path.trim().to_lowercase() == clean {
                    killed += Self::terminate_connections_for_pid(conn.pid);
                    killed_pids.insert(conn.pid);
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

        let mut count = 0;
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
                let mut buffer = vec![0u8; size as usize];
                let ret = GetExtendedTcpTable(
                    Some(buffer.as_mut_ptr() as *mut _),
                    &mut size,
                    false,
                    AF_INET.0 as u32,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                );
                if ret == 0 {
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

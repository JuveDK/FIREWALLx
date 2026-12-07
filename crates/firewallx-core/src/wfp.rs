use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::LazyLock;
use anyhow::Result;
use tracing::{info, warn};
use windows::core::{GUID, PWSTR, PCWSTR};
use windows::Win32::Foundation::{HANDLE, HMODULE};
use windows::Win32::System::LibraryLoader::{LoadLibraryW, GetProcAddress};
use windows::Win32::Storage::FileSystem::{GetLongPathNameW, QueryDosDeviceW};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use firewallx_ipc::{RuleDirection, NetProtocol};
use firewallx_telemetry::TelemetryShield;

/// Categoría del filtro WFP que disparó un evento de kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WfpFilterKind {
    Telemetry,
    KillSwitch,
    DefaultDeny,
    FirewallxRule,
    External,
}

/// Tipo de evento de red entregado en tiempo real por el kernel WFP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WfpEventKind {
    Allow,
    Drop,
}

/// Evento de red ligero capturado directamente desde el callback WFP del kernel (0ms, TCP/UDP/ICMP).
#[derive(Debug, Clone)]
pub struct WfpKernelEvent {
    pub kind: WfpEventKind,
    pub filter_id: u64,
    pub layer_id: u16,
    pub is_loopback: bool,
    pub protocol: String,
    pub ip_protocol: u8,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub nt_app_path: Option<String>,
}

struct WfpEventCallbackContext {
    tx: tokio::sync::mpsc::Sender<WfpKernelEvent>,
}

/// Guardia RAII para la suscripción a eventos de red del kernel WFP.
/// Cancela la suscripción antes de liberar el contexto del callback (cero use-after-free).
pub struct WfpNetEventSubscription {
    engine_handle: HANDLE,
    sub_handle: HANDLE,
    ctx_ptr: *mut WfpEventCallbackContext,
}

unsafe impl Send for WfpNetEventSubscription {}
unsafe impl Sync for WfpNetEventSubscription {}

impl Drop for WfpNetEventSubscription {
    fn drop(&mut self) {
        if !self.sub_handle.is_invalid() && !self.engine_handle.is_invalid() {
            // SAFETY: engine_handle y sub_handle son válidos; tras FwpmNetEventUnsubscribe0
            // Windows garantiza que no habrá más invocaciones del callback.
            unsafe {
                let _ = FwpmNetEventUnsubscribe0(self.engine_handle, self.sub_handle);
                let zero_kw = FWP_VALUE0 {
                    r#type: FWP_UINT32,
                    Anonymous: FWP_VALUE0_0 { uint32: 0 },
                };
                let _ = FwpmEngineSetOption0(
                    self.engine_handle,
                    FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS,
                    &zero_kw,
                );
            }
            self.sub_handle = HANDLE::default();
        }
        if !self.ctx_ptr.is_null() {
            // SAFETY: ctx_ptr proviene de Box::into_raw y ya no es referenciado por WFP.
            unsafe {
                drop(Box::from_raw(self.ctx_ptr));
            }
            self.ctx_ptr = null_mut();
        }
    }
}

static DOS_DEVICE_MAP: LazyLock<parking_lot::RwLock<Vec<(String, String)>>> =
    LazyLock::new(|| parking_lot::RwLock::new(build_dos_device_map()));

fn build_dos_device_map() -> Vec<(String, String)> {
    let mut entries: Vec<(String, String)> = Vec::new();
    let mut buf = [0u16; 1024];
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let wide_drive: Vec<u16> = drive.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: QueryDosDeviceW escribe en buf con tamaño validado.
        let len = unsafe { QueryDosDeviceW(PCWSTR(wide_drive.as_ptr()), Some(&mut buf)) };
        if len > 0 {
            let slice = &buf[..(len as usize).min(buf.len())];
            let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
            if end > 0 {
                let nt_prefix = String::from_utf16_lossy(&slice[..end]).to_lowercase();
                if !nt_prefix.is_empty() {
                    entries.push((nt_prefix, drive));
                }
            }
        }
    }
    // Ordenar de prefijo más largo a más corto para evitar colisiones (ej. HarddiskVolume10 vs HarddiskVolume1)
    entries.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
    entries
}

/// Convierte un NT device path de WFP (`\device\harddiskvolume3\windows\...`) a ruta Win32 (`C:\windows\...`).
/// Si el volumen se montó tras el arranque del demonio, refresca dinámicamente el mapa DOS.
pub fn nt_device_path_to_win32(nt_path: &str) -> String {
    {
        let map = DOS_DEVICE_MAP.read();
        let translated = translate_nt_path_with_map(nt_path, &map);
        if translated.len() >= 3 && translated.as_bytes()[1] == b':' {
            return translated;
        }
    }
    if nt_path.trim().len() >= 8 && nt_path.trim()[..8].eq_ignore_ascii_case(r"\device\") {
        let fresh = build_dos_device_map();
        let translated = translate_nt_path_with_map(nt_path, &fresh);
        *DOS_DEVICE_MAP.write() = fresh;
        return translated;
    }
    nt_path.trim().trim_end_matches('\0').to_string()
}

/// Recupera el casing real en disco de una ruta Win32 (útil cuando proviene en minúsculas desde WFP).
pub fn canonicalize_win32_case(exe_path: &str) -> String {
    let clean = clean_win32_path(exe_path);
    if !(clean.len() >= 3 && clean.as_bytes()[1] == b':' && clean.as_bytes()[2] == b'\\') {
        return clean;
    }
    let wide: Vec<u16> = clean.encode_utf16().chain(std::iter::once(0)).collect();
    let mut out_buf = [0u16; 1024];
    // SAFETY: wide terminado en nulo y out_buf con capacidad explícita de 1024 u16.
    let len = unsafe { GetLongPathNameW(PCWSTR(wide.as_ptr()), Some(&mut out_buf)) };
    if len > 0 && (len as usize) < out_buf.len() {
        let long_path = String::from_utf16_lossy(&out_buf[..len as usize]);
        if !long_path.is_empty() {
            return long_path;
        }
    }
    clean
}

/// Limpia comillas, barras diagonales y el prefijo extendido `\\?\` de una ruta Win32.
pub fn clean_win32_path(exe_path: &str) -> String {
    let trimmed = exe_path.trim().trim_matches('"').replace('/', "\\");
    if let Some(stripped) = trimmed.strip_prefix(r"\\?\") {
        stripped.to_string()
    } else {
        trimmed
    }
}

/// Convierte una ruta Win32 (`C:\...`) o NT (`\Device\...`) a bytes UTF-16LE en minúsculas
/// terminados en nulo, formato canónico de `FWPM_CONDITION_ALE_APP_ID` en Windows WFP.
fn win32_path_to_nt_app_id_bytes_with_map(exe_path: &str, map: &[(String, String)]) -> Option<Vec<u8>> {
    let clean = clean_win32_path(exe_path);
    if clean.is_empty() {
        return None;
    }

    let nt_lower = if clean.len() >= 8 && clean[..8].eq_ignore_ascii_case(r"\device\") {
        clean.to_lowercase()
    } else if clean.len() >= 3 && clean.as_bytes()[1] == b':' && clean.as_bytes()[2] == b'\\' {
        let drive_prefix = &clean[..2];
        let (nt_prefix, _) = map.iter().find(|(_, drive)| drive.eq_ignore_ascii_case(drive_prefix))?;
        format!("{}{}", nt_prefix.to_lowercase(), clean[2..].to_lowercase())
    } else {
        return None;
    };

    let mut bytes = Vec::with_capacity((nt_lower.len() + 1) * 2);
    for unit in nt_lower.encode_utf16().chain(std::iter::once(0u16)) {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    Some(bytes)
}

/// Resuelve los bytes canónicos del `ALE_APP_ID` de WFP para una ruta de ejecutable.
/// Usa primero `FwpmGetAppIdFromFileName0` (resuelve symlinks/junctions y volúmenes exactos)
/// y, si falla (ej. `WindowsApps` con acceso restringido o archivo bloqueado), usa fallback
/// directo mediante `QueryDosDeviceW`.
fn resolve_app_id_bytes(exe_path: &str) -> Option<Vec<u8>> {
    let clean = clean_win32_path(exe_path);
    if clean.is_empty() {
        return None;
    }

    // Si ya es una ruta NT (\Device\HarddiskVolume...\...), construir el blob directo.
    if clean.len() >= 8 && clean[..8].eq_ignore_ascii_case(r"\device\") {
        let map = DOS_DEVICE_MAP.read();
        return win32_path_to_nt_app_id_bytes_with_map(&clean, &map);
    }

    // Exigir ruta absoluta Win32 (evitar nombres sueltos tipo "app.exe" que producen AppId inválidos)
    if !(clean.len() >= 3 && clean.as_bytes()[1] == b':' && clean.as_bytes()[2] == b'\\') {
        warn!("Ruta no absoluta rechazada para filtro WFP: '{}'", exe_path);
        return None;
    }

    let wide_path: Vec<u16> = clean.encode_utf16().chain(std::iter::once(0)).collect();
    let mut app_id_blob: *mut FWP_BYTE_BLOB = null_mut();

    // SAFETY: wide_path terminado en nulo; app_id_blob liberado con FwpmFreeMemory0 antes de retornar.
    unsafe {
        let res = FwpmGetAppIdFromFileName0(PCWSTR(wide_path.as_ptr()), &mut app_id_blob);
        if res == 0 && !app_id_blob.is_null() {
            let blob = &*app_id_blob;
            let bytes = if !blob.data.is_null() && blob.size > 0 {
                Some(std::slice::from_raw_parts(blob.data, blob.size as usize).to_vec())
            } else {
                None
            };
            FwpmFreeMemory0(&mut (app_id_blob as *mut c_void));
            if let Some(b) = bytes {
                return Some(b);
            }
        } else {
            if !app_id_blob.is_null() {
                FwpmFreeMemory0(&mut (app_id_blob as *mut c_void));
            }
            warn!("FwpmGetAppIdFromFileName0 falló para '{}' (0x{:X}); aplicando fallback NT Device Path", clean, res);
        }
    }

    {
        let map = DOS_DEVICE_MAP.read();
        if let Some(bytes) = win32_path_to_nt_app_id_bytes_with_map(&clean, &map) {
            return Some(bytes);
        }
    }
    // Unidad recién montada: refrescar tabla DOS y reintentar
    let fresh = build_dos_device_map();
    let bytes = win32_path_to_nt_app_id_bytes_with_map(&clean, &fresh);
    *DOS_DEVICE_MAP.write() = fresh;
    bytes
}

fn translate_nt_path_with_map(nt_path: &str, map: &[(String, String)]) -> String {
    let trimmed = nt_path.trim().trim_end_matches('\0');
    if trimmed.is_empty() {
        return String::new();
    }
    let lower = trimmed.to_lowercase();
    for (nt_prefix, drive) in map {
        if let Some(rest) = lower.strip_prefix(nt_prefix.as_str()) {
            if rest.is_empty() || rest.starts_with('\\') {
                let original_rest = &trimmed[nt_prefix.len()..];
                return format!("{}{}", drive, original_rest);
            }
        }
    }
    trimmed.to_string()
}

fn ip_proto_name(proto: u8) -> &'static str {
    match proto {
        6 => "TCP",
        17 => "UDP",
        1 => "ICMP",
        2 => "IGMP",
        41 => "IPv6-in-IPv4",
        47 => "GRE",
        50 => "ESP",
        51 => "AH",
        58 => "ICMPv6",
        132 => "SCTP",
        _ => "IP",
    }
}

unsafe extern "system" fn wfp_net_event_callback(
    context: *mut c_void,
    event: *const FWPM_NET_EVENT5,
) {
    if context.is_null() || event.is_null() {
        return;
    }
    let ctx = &*(context as *const WfpEventCallbackContext);
    let ev = &*event;

    let (kind, filter_id, layer_id, is_loopback) = if ev.r#type == FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW {
        let ptr = ev.Anonymous.classifyAllow;
        if ptr.is_null() {
            return;
        }
        let info = &*ptr;
        (WfpEventKind::Allow, info.filterId, info.layerId, info.isLoopback.as_bool())
    } else if ev.r#type == FWPM_NET_EVENT_TYPE_CLASSIFY_DROP {
        let ptr = ev.Anonymous.classifyDrop;
        if ptr.is_null() {
            return;
        }
        let info = &*ptr;
        (WfpEventKind::Drop, info.filterId, info.layerId, info.isLoopback.as_bool())
    } else {
        return;
    };

    // Descartar tráfico puramente loopback local en el callback para cero sobrecarga
    if is_loopback {
        return;
    }

    let hdr = &ev.header;
    let flags = hdr.flags;

    let ip_protocol = if (flags & FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET) != 0 {
        hdr.ipProtocol
    } else {
        0
    };

    let (local_ip, remote_ip) = if (flags & FWPM_NET_EVENT_FLAG_IP_VERSION_SET) != 0 {
        if hdr.ipVersion == FWP_IP_VERSION_V4 {
            let l = if (flags & FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET) != 0 {
                Ipv4Addr::from(hdr.Anonymous1.localAddrV4).to_string()
            } else {
                String::new()
            };
            let r = if (flags & FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET) != 0 {
                Ipv4Addr::from(hdr.Anonymous2.remoteAddrV4).to_string()
            } else {
                String::new()
            };
            (l, r)
        } else if hdr.ipVersion == FWP_IP_VERSION_V6 {
            let l = if (flags & FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET) != 0 {
                Ipv6Addr::from(hdr.Anonymous1.localAddrV6.byteArray16).to_string()
            } else {
                String::new()
            };
            let r = if (flags & FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET) != 0 {
                Ipv6Addr::from(hdr.Anonymous2.remoteAddrV6.byteArray16).to_string()
            } else {
                String::new()
            };
            (l, r)
        } else {
            (String::new(), String::new())
        }
    } else {
        (String::new(), String::new())
    };

    let local_port = if (flags & FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET) != 0 {
        hdr.localPort
    } else {
        0
    };
    let remote_port = if (flags & FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET) != 0 {
        hdr.remotePort
    } else {
        0
    };

    let nt_app_path = if (flags & FWPM_NET_EVENT_FLAG_APP_ID_SET) != 0
        && !hdr.appId.data.is_null()
        && hdr.appId.size >= 2
    {
        let u16_len = (hdr.appId.size as usize) / 2;
        let raw_bytes = std::slice::from_raw_parts(hdr.appId.data, u16_len * 2);
        let mut units = Vec::with_capacity(u16_len);
        for chunk in raw_bytes.as_chunks::<2>().0 {
            let val = u16::from_le_bytes(*chunk);
            if val == 0 {
                break;
            }
            units.push(val);
        }
        let s = String::from_utf16_lossy(&units);
        if s.is_empty() { None } else { Some(s) }
    } else {
        None
    };

    let _ = ctx.tx.try_send(WfpKernelEvent {
        kind,
        filter_id,
        layer_id,
        is_loopback,
        protocol: ip_proto_name(ip_protocol).to_string(),
        ip_protocol,
        local_ip,
        local_port,
        remote_ip,
        remote_port,
        nt_app_path,
    });
}

pub const RPC_C_AUTHN_DEFAULT: u32 = 0xFFFFFFFF;

type FnFwpmEngineOpen0 = unsafe extern "system" fn(
    servername: *const u16,
    authnservice: u32,
    authidentity: *const c_void,
    session: *const FWPM_SESSION0,
    enginehandle: *mut HANDLE,
) -> u32;

pub const FIREWALLX_PROVIDER_GUID: GUID = GUID::from_u128(0xfa9b8d21_7e3a_4a91_894e_531124b890a1);
pub const FIREWALLX_SUBLAYER_GUID: GUID = GUID::from_u128(0x3e1d6c84_92bf_41c0_bc57_a82441983e20);

pub struct WfpEngine {
    engine_handle: HANDLE,
    #[allow(dead_code)] fwpuclnt_mod: Option<HMODULE>,
    is_active: AtomicBool,
    filter_count: AtomicU64,
    kill_switch_filters: parking_lot::Mutex<Vec<u64>>,
    /// IDs de los filtros catch-all de bloqueo por defecto (modo whitelist).
    /// Peso 5 — menor que el peso 15 de los filtros Permit/Block explícitos.
    default_deny_filter_ids: parking_lot::Mutex<Vec<u64>>,
    /// IDs primarios de los filtros de telemetría activos en WFP (para limpiarlos al cambiar de perfil).
    telemetry_filter_ids: parking_lot::Mutex<Vec<u64>>,
    /// Todos los IDs (primarios + sub-capas) de telemetría activos en WFP para clasificación O(1) en eventos kernel.
    all_telemetry_fids: parking_lot::Mutex<HashSet<u64>>,
    /// Mapeo de filter_id principal -> todos los filter_ids asociados (a través de múltiples capas ALE/transporte).
    rule_filters: parking_lot::Mutex<HashMap<u64, Vec<u64>>>,
    /// Índice canónico de AppId WFP (bytes UTF-16LE NT path) -> todos los filter_ids activos para esa app.
    /// Garantiza reemplazo atómico sin filtros huérfanos ni conflictos BLOCK vs PERMIT en el kernel.
    app_filters_by_id: parking_lot::Mutex<HashMap<Vec<u8>, Vec<u64>>>,
    /// Mutex de serialización para transacciones WFP (una sesión WFP solo admite una transacción activa a la vez).
    tx_lock: parking_lot::Mutex<()>,
}

impl WfpEngine {
    pub fn new() -> Result<Self> {
        let mut handle = HANDLE::default();
        let session_name: Vec<u16> = "FIREWALLx Dynamic Session\0".encode_utf16().collect();
        let session_desc: Vec<u16> = "Sesión dinámica del motor de kernel FIREWALLx\0".encode_utf16().collect();
        let session = FWPM_SESSION0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(session_name.as_ptr() as *mut _),
                description: PWSTR(session_desc.as_ptr() as *mut _),
            },
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            ..Default::default()
        };

        let dll_name: Vec<u16> = "fwpuclnt.dll\0".encode_utf16().collect();
        let fwpuclnt = unsafe { LoadLibraryW(PCWSTR(dll_name.as_ptr())) };

        let mut opened = false;
        let mut fwpuclnt_handle = None;

        if let Ok(hmod) = fwpuclnt {
            if !hmod.is_invalid() {
                fwpuclnt_handle = Some(hmod);
                let func_name = b"FwpmEngineOpen0\0";
                let proc_addr = unsafe { GetProcAddress(hmod, windows::core::PCSTR(func_name.as_ptr())) };
                if let Some(func_ptr) = proc_addr {
                    let open_fn: FnFwpmEngineOpen0 = unsafe { std::mem::transmute(func_ptr) };
                    let status = unsafe {
                        open_fn(
                            null(),
                            RPC_C_AUTHN_DEFAULT,
                            null(),
                            &session,
                            &mut handle,
                        )
                    };
                    if status == 0 {
                        opened = true;
                    } else {
                        warn!("Fallo al abrir sesion WFP nativa (Codigo: 0x{:X}). Requiere elevacion como Administrador.", status);
                    }
                }
            }
        }

        if !opened {
            return Ok(Self {
                engine_handle: HANDLE::default(),
                fwpuclnt_mod: fwpuclnt_handle,
                is_active: AtomicBool::new(false),
                filter_count: AtomicU64::new(0),
                kill_switch_filters: parking_lot::Mutex::new(Vec::new()),
                default_deny_filter_ids: parking_lot::Mutex::new(Vec::new()),
                telemetry_filter_ids: parking_lot::Mutex::new(Vec::new()),
                all_telemetry_fids: parking_lot::Mutex::new(HashSet::new()),
                rule_filters: parking_lot::Mutex::new(HashMap::new()),
                app_filters_by_id: parking_lot::Mutex::new(HashMap::new()),
                tx_lock: parking_lot::Mutex::new(()),
            });
        }

        info!("Sesion WFP abierta exitosamente en el kernel");
        let engine = Self {
            engine_handle: handle,
            fwpuclnt_mod: fwpuclnt_handle,
            is_active: AtomicBool::new(true),
            filter_count: AtomicU64::new(0),
            kill_switch_filters: parking_lot::Mutex::new(Vec::new()),
            default_deny_filter_ids: parking_lot::Mutex::new(Vec::new()),
            telemetry_filter_ids: parking_lot::Mutex::new(Vec::new()),
            all_telemetry_fids: parking_lot::Mutex::new(HashSet::new()),
            rule_filters: parking_lot::Mutex::new(HashMap::new()),
            app_filters_by_id: parking_lot::Mutex::new(HashMap::new()),
            tx_lock: parking_lot::Mutex::new(()),
        };

        let _ = engine.register_provider_and_sublayer();
        let _ = engine.block_dot_evasion();
        Ok(engine)
    }

    pub fn is_active(&self) -> bool {
        self.is_active.load(Ordering::SeqCst)
    }

    fn register_provider_and_sublayer(&self) -> Result<()> {
        if !self.is_active() {
            return Ok(());
        }

        let provider_name: Vec<u16> = "FIREWALLx Provider\0".encode_utf16().collect();
        let provider_desc: Vec<u16> = "Proveedor de Filtrado de Alta Prioridad FIREWALLx\0".encode_utf16().collect();

        let provider = FWPM_PROVIDER0 {
            providerKey: FIREWALLX_PROVIDER_GUID,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(provider_name.as_ptr() as *mut _),
                description: PWSTR(provider_desc.as_ptr() as *mut _),
            },
            ..Default::default()
        };

        // SAFETY: Punteros UTF-16 terminados en nulo viven durante toda la llamada a FwpmProviderAdd0.
        unsafe {
            let _ = FwpmProviderAdd0(self.engine_handle, &provider, None);
        }

        let sublayer_name: Vec<u16> = "Subcapa de Alta Prioridad FIREWALLx\0".encode_utf16().collect();
        let sublayer_desc: Vec<u16> = "Subcapa FIREWALLx (Prioridad 0xFFFF)\0".encode_utf16().collect();

        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: FIREWALLX_SUBLAYER_GUID,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(sublayer_name.as_ptr() as *mut _),
                description: PWSTR(sublayer_desc.as_ptr() as *mut _),
            },
            providerKey: &FIREWALLX_PROVIDER_GUID as *const _ as *mut _,
            weight: 0xFFFF,
            ..Default::default()
        };

        // SAFETY: sublayer y sus cadenas UTF-16 están correctamente alineados en pila.
        unsafe {
            let res = FwpmSubLayerAdd0(self.engine_handle, &sublayer, None);
            if res != 0 && res != 0x80320006 {
                if res == 0x5 {
                    warn!("Acceso denegado al registrar subcapa WFP (Codigo: 0x5). Se requieren privilegios de Administrador.");
                    self.is_active.store(false, Ordering::SeqCst);
                } else {
                    warn!("Aviso al registrar subcapa WFP: 0x{:X}", res);
                }
            } else {
                info!("Subcapa WFP FIREWALLx (Prioridad 0xFFFF) activa en el kernel");
            }
        }

        let _keep_alive = (&provider_name, &provider_desc, &sublayer_name, &sublayer_desc);
        Ok(())
    }

    pub fn block_dot_evasion(&self) -> Result<()> {
        let _ = self.add_port_block_filter(853, RuleDirection::Outbound);
        info!("Proteccion contra evasion de DNS sobre TLS (DoT 853) instalada");
        Ok(())
    }

    pub fn add_port_block_filter(&self, port: u16, direction: RuleDirection) -> Result<u64> {
        if !self.is_active() {
            return Ok(self.filter_count.fetch_add(1, Ordering::SeqCst));
        }

        // Mapeo riguroso de capas ALE y Transporte:
        // En conexiones Inbound (ej. SMB 445, NetBIOS 135), el atacante apunta a nuestro PUERTO LOCAL.
        // En conexiones Outbound (ej. DoT 853), nosotros conectamos al PUERTO REMOTO del servidor.
        let layer_configs: Vec<(GUID, GUID)> = match direction {
            RuleDirection::Inbound => vec![
                (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_CONDITION_IP_LOCAL_PORT),
                (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_CONDITION_IP_LOCAL_PORT),
                (FWPM_LAYER_INBOUND_TRANSPORT_V4, FWPM_CONDITION_IP_LOCAL_PORT),
                (FWPM_LAYER_INBOUND_TRANSPORT_V6, FWPM_CONDITION_IP_LOCAL_PORT),
            ],
            RuleDirection::Outbound => vec![
                (FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_CONDITION_IP_REMOTE_PORT),
                (FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_CONDITION_IP_REMOTE_PORT),
                (FWPM_LAYER_OUTBOUND_TRANSPORT_V4, FWPM_CONDITION_IP_REMOTE_PORT),
                (FWPM_LAYER_OUTBOUND_TRANSPORT_V6, FWPM_CONDITION_IP_REMOTE_PORT),
            ],
            RuleDirection::Both => vec![
                (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_CONDITION_IP_LOCAL_PORT),
                (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_CONDITION_IP_LOCAL_PORT),
                (FWPM_LAYER_INBOUND_TRANSPORT_V4, FWPM_CONDITION_IP_LOCAL_PORT),
                (FWPM_LAYER_INBOUND_TRANSPORT_V6, FWPM_CONDITION_IP_LOCAL_PORT),
                (FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_CONDITION_IP_REMOTE_PORT),
                (FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_CONDITION_IP_REMOTE_PORT),
                (FWPM_LAYER_OUTBOUND_TRANSPORT_V4, FWPM_CONDITION_IP_REMOTE_PORT),
                (FWPM_LAYER_OUTBOUND_TRANSPORT_V6, FWPM_CONDITION_IP_REMOTE_PORT),
            ],
        };

        let filter_name: Vec<u16> = format!("FIREWALLx Block Port {}\0", port).encode_utf16().collect();
        let mut installed_fids = Vec::new();

        for (layer, port_field) in layer_configs {
            let condition = FWPM_FILTER_CONDITION0 {
                fieldKey: port_field,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port },
                },
            };

            let filter = FWPM_FILTER0 {
                displayData: FWPM_DISPLAY_DATA0 {
                    name: PWSTR(filter_name.as_ptr() as *mut _),
                    description: PWSTR::null(),
                },
                layerKey: layer,
                subLayerKey: FIREWALLX_SUBLAYER_GUID,
                providerKey: &FIREWALLX_PROVIDER_GUID as *const _ as *mut _,
                action: FWPM_ACTION0 {
                    r#type: FWP_ACTION_BLOCK,
                    ..Default::default()
                },
                numFilterConditions: 1,
                filterCondition: &condition as *const _ as *mut _,
                weight: FWP_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_VALUE0_0 { uint8: 14 }, // Peso 14: Bloqueo explícito de puerto (< KillSwitch 15)
                },
                ..Default::default()
            };

            let mut filter_id = 0u64;
            // SAFETY: filter y condition viven en la pila durante la invocación a FwpmFilterAdd0.
            unsafe {
                let res = FwpmFilterAdd0(self.engine_handle, &filter, None, Some(&mut filter_id));
                if res == 0 {
                    self.filter_count.fetch_add(1, Ordering::SeqCst);
                    installed_fids.push(filter_id);
                    info!("Filtro WFP creado: Bloqueado puerto {} (ID: {})", port, filter_id);
                } else {
                    warn!("Fallo al agregar filtro WFP para puerto {}: 0x{:X}", port, res);
                }
            }
        }

        let primary_id = installed_fids.first().copied().unwrap_or(0);
        if primary_id > 0 {
            self.rule_filters.lock().insert(primary_id, installed_fids);
        }
        Ok(primary_id)
    }

    /// Bloquea un rango de puertos [port_start..=port_end] en WFP.
    /// Para rangos ≤64 puertos instala un filtro por puerto agrupados bajo un único ID.
    /// Para rangos mayores bloquea solo el puerto de inicio como fallback seguro.
    pub fn add_port_range_block_filter(&self, port_start: u16, port_end: u16, direction: RuleDirection) -> Result<u64> {
        if port_start == port_end {
            return self.add_port_block_filter(port_start, direction);
        }
        let range_size = (port_end as u32).saturating_sub(port_start as u32) + 1;
        if range_size <= 64 {
            let mut primary_id = 0u64;
            let mut all_fids: Vec<u64> = Vec::new();
            for port in port_start..=port_end {
                if let Ok(fid) = self.add_port_block_filter(port, direction) {
                    if fid > 0 {
                        if primary_id == 0 { primary_id = fid; }
                        let mut map = self.rule_filters.lock();
                        if let Some(sub_fids) = map.remove(&fid) {
                            all_fids.extend(sub_fids);
                        } else {
                            all_fids.push(fid);
                        }
                    }
                }
            }
            if primary_id > 0 {
                self.rule_filters.lock().insert(primary_id, all_fids);
            }
            Ok(primary_id)
        } else {
            warn!("Rango de puertos {}-{} demasiado amplio; bloqueando solo puerto de inicio {}", port_start, port_end, port_start);
            self.add_port_block_filter(port_start, direction)
        }
    }

    /// Permite un puerto específico para un protocolo y dirección dados en el kernel WFP (capas ALE y Transporte).
    pub fn add_port_permit_filter(&self, port: u16, protocol: NetProtocol, direction: RuleDirection) -> Result<u64> {
        if !self.is_active() {
            return Ok(self.filter_count.fetch_add(1, Ordering::SeqCst));
        }

        let proto_num = match protocol {
            NetProtocol::Tcp => Some(6u8),
            NetProtocol::Udp => Some(17u8),
            NetProtocol::Icmp => Some(1u8),
            NetProtocol::Any => None,
        };

        let mut layer_configs: Vec<(GUID, GUID)> = Vec::new();
        match direction {
            RuleDirection::Inbound => {
                layer_configs.push((FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_CONDITION_IP_LOCAL_PORT));
                layer_configs.push((FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_CONDITION_IP_LOCAL_PORT));
                layer_configs.push((FWPM_LAYER_INBOUND_TRANSPORT_V4, FWPM_CONDITION_IP_LOCAL_PORT));
                layer_configs.push((FWPM_LAYER_INBOUND_TRANSPORT_V6, FWPM_CONDITION_IP_LOCAL_PORT));
            }
            RuleDirection::Outbound => {
                layer_configs.push((FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_CONDITION_IP_REMOTE_PORT));
                layer_configs.push((FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_CONDITION_IP_REMOTE_PORT));
                layer_configs.push((FWPM_LAYER_OUTBOUND_TRANSPORT_V4, FWPM_CONDITION_IP_REMOTE_PORT));
                layer_configs.push((FWPM_LAYER_OUTBOUND_TRANSPORT_V6, FWPM_CONDITION_IP_REMOTE_PORT));
            }
            RuleDirection::Both => {
                layer_configs.push((FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_CONDITION_IP_LOCAL_PORT));
                layer_configs.push((FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_CONDITION_IP_LOCAL_PORT));
                layer_configs.push((FWPM_LAYER_INBOUND_TRANSPORT_V4, FWPM_CONDITION_IP_LOCAL_PORT));
                layer_configs.push((FWPM_LAYER_INBOUND_TRANSPORT_V6, FWPM_CONDITION_IP_LOCAL_PORT));
                layer_configs.push((FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_CONDITION_IP_REMOTE_PORT));
                layer_configs.push((FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_CONDITION_IP_REMOTE_PORT));
                layer_configs.push((FWPM_LAYER_OUTBOUND_TRANSPORT_V4, FWPM_CONDITION_IP_REMOTE_PORT));
                layer_configs.push((FWPM_LAYER_OUTBOUND_TRANSPORT_V6, FWPM_CONDITION_IP_REMOTE_PORT));
            }
        }

        let filter_name: Vec<u16> = format!("FIREWALLx Permit Port {} ({:?})\0", port, protocol).encode_utf16().collect();
        let mut installed_fids = Vec::new();

        for (layer, port_field) in layer_configs {
            let mut conditions: Vec<FWPM_FILTER_CONDITION0> = Vec::new();

            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: port_field,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port },
                },
            });

            if let Some(p) = proto_num {
                conditions.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT8,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint8: p },
                    },
                });
            }

            let filter = FWPM_FILTER0 {
                displayData: FWPM_DISPLAY_DATA0 {
                    name: PWSTR(filter_name.as_ptr() as *mut _),
                    description: PWSTR::null(),
                },
                layerKey: layer,
                subLayerKey: FIREWALLX_SUBLAYER_GUID,
                providerKey: &FIREWALLX_PROVIDER_GUID as *const _ as *mut _,
                action: FWPM_ACTION0 {
                    r#type: FWP_ACTION_PERMIT,
                    ..Default::default()
                },
                numFilterConditions: conditions.len() as u32,
                filterCondition: conditions.as_mut_ptr(),
                weight: FWP_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_VALUE0_0 { uint8: 12 }, // Peso 12: Regla de usuario
                },
                ..Default::default()
            };

            let mut filter_id = 0u64;
            // SAFETY: filter y condition viven en la pila durante la invocación a FwpmFilterAdd0.
            unsafe {
                let res = FwpmFilterAdd0(self.engine_handle, &filter, None, Some(&mut filter_id));
                if res == 0 {
                    installed_fids.push(filter_id);
                    self.filter_count.fetch_add(1, Ordering::SeqCst);
                } else {
                    warn!("Fallo al agregar filtro Permit WFP para puerto {} en capa: 0x{:X}", port, res);
                }
            }
        }

        let primary_id = installed_fids.first().copied().unwrap_or(0);
        if primary_id > 0 {
            self.rule_filters.lock().insert(primary_id, installed_fids);
            info!("Filtro WFP creado: Permitido puerto {} ({:?}, ID: {})", port, protocol, primary_id);
        }
        Ok(primary_id)
    }

    /// Permite un rango de puertos [port_start..=port_end] en WFP.
    pub fn add_port_range_permit_filter(&self, port_start: u16, port_end: u16, protocol: NetProtocol, direction: RuleDirection) -> Result<u64> {
        if port_start == port_end {
            return self.add_port_permit_filter(port_start, protocol, direction);
        }

        let range_size = (port_end as u32).saturating_sub(port_start as u32) + 1;
        if range_size <= 64 {
            let mut primary_id = 0u64;
            let mut all_fids: Vec<u64> = Vec::new();
            for port in port_start..=port_end {
                if let Ok(fid) = self.add_port_permit_filter(port, protocol, direction) {
                    if fid > 0 {
                        if primary_id == 0 { primary_id = fid; }
                        let mut map = self.rule_filters.lock();
                        if let Some(sub_fids) = map.remove(&fid) {
                            all_fids.extend(sub_fids);
                        } else {
                            all_fids.push(fid);
                        }
                    }
                }
            }
            if primary_id > 0 {
                self.rule_filters.lock().insert(primary_id, all_fids);
            }
            Ok(primary_id)
        } else {
            warn!("Rango de puertos Permit {}-{} demasiado amplio; permitiendo solo puerto de inicio {}", port_start, port_end, port_start);
            self.add_port_permit_filter(port_start, protocol, direction)
        }
    }

    /// Instala filtros Permit (peso 10) para los protocolos de infraestructura de red que no son
    /// "aplicaciones" sino parte del propio stack IP de Windows (capas ALE + Transporte, IPv4/IPv6):
    /// - ICMPv4 (1) / ICMPv6 (58): Ping, PMTU Discovery, Traceroute, NDP (vecinos IPv6, sustituto de ARP).
    /// - IGMP (2): Membresía multicast (streaming, descubrimiento LAN, Hyper-V).
    /// - GRE (47), ESP (50), AH (51): Túneles y VPN IPsec / PPTP.
    /// - SCTP (132), VRRP (112), PIM (103), OSPF (89): Protocolos de transporte/enrutamiento.
    ///
    /// Además permite los puertos UDP de infraestructura (DHCP 67-68, DHCPv6 546-547, IKE 500, NAT-T 4500).
    /// NOTA: ARP es capa 2 (Ethernet) y no transita por las capas IP de WFP: FIREWALLx nunca lo bloquea.
    pub fn add_core_protocol_permits(&self) -> Result<Vec<u64>> {
        if !self.is_active() {
            return Ok(Vec::new());
        }

        let mut installed_fids = Vec::new();

        let v4_layers = [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            FWPM_LAYER_OUTBOUND_TRANSPORT_V4,
            FWPM_LAYER_INBOUND_TRANSPORT_V4,
        ];
        let v6_layers = [
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            FWPM_LAYER_OUTBOUND_TRANSPORT_V6,
            FWPM_LAYER_INBOUND_TRANSPORT_V6,
        ];

        // (número de protocolo IANA, nombre, aplica IPv4, aplica IPv6)
        let protocols: [(u8, &str, bool, bool); 10] = [
            (1, "ICMPv4", true, false),
            (58, "ICMPv6", false, true),
            (2, "IGMP", true, false),
            (47, "GRE", true, true),
            (50, "IPsec ESP", true, true),
            (51, "IPsec AH", true, true),
            (89, "OSPF", true, true),
            (103, "PIM", true, true),
            (112, "VRRP", true, true),
            (132, "SCTP", true, true),
        ];

        let mut proto_configs: Vec<(u8, Vec<GUID>, String)> = Vec::new();
        for (proto, name, v4, v6) in protocols {
            let mut layers = Vec::new();
            if v4 { layers.extend_from_slice(&v4_layers); }
            if v6 { layers.extend_from_slice(&v6_layers); }
            proto_configs.push((proto, layers, format!("FIREWALLx Core Protocol Permit {}\0", name)));
        }

        for (proto, layers, name_str) in proto_configs {
            let filter_name: Vec<u16> = name_str.encode_utf16().collect();
            let condition = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint8: proto },
                },
            };

            for layer in layers {
                let filter = FWPM_FILTER0 {
                    displayData: FWPM_DISPLAY_DATA0 {
                        name: PWSTR(filter_name.as_ptr() as *mut _),
                        description: PWSTR::null(),
                    },
                    layerKey: layer,
                    subLayerKey: FIREWALLX_SUBLAYER_GUID,
                    providerKey: &FIREWALLX_PROVIDER_GUID as *const _ as *mut _,
                    action: FWPM_ACTION0 {
                        r#type: FWP_ACTION_PERMIT,
                        ..Default::default()
                    },
                    numFilterConditions: 1,
                    filterCondition: &condition as *const _ as *mut _,
                    weight: FWP_VALUE0 {
                        r#type: FWP_UINT8,
                        Anonymous: FWP_VALUE0_0 { uint8: 10 }, // Peso 10: Protocolo de sistema > Default-Deny(5)
                    },
                    ..Default::default()
                };

                let mut fid = 0u64;
                // SAFETY: filter y cond viven en pila durante FwpmFilterAdd0.
                unsafe {
                    let res = FwpmFilterAdd0(self.engine_handle, &filter, None, Some(&mut fid));
                    if res == 0 {
                        installed_fids.push(fid);
                        self.filter_count.fetch_add(1, Ordering::SeqCst);
                    } else {
                        warn!("Fallo al agregar filtro Permit de protocolo {} en capa: 0x{:X}", proto, res);
                    }
                }
            }
        }

        // Puertos UDP de infraestructura (no exponen servicios de usuario):
        // DHCP 67-68, DHCPv6 546-547, IKE 500, IPsec NAT-T 4500.
        for (start, end) in [(67u16, 68u16), (546, 547), (500, 500), (4500, 4500)] {
            if let Ok(fid) = self.add_port_range_permit_filter(start, end, NetProtocol::Udp, RuleDirection::Both) {
                if fid > 0 {
                    installed_fids.push(fid);
                }
            }
        }

        if !installed_fids.is_empty() {
            info!("[*] Protocolos de infraestructura permitidos en kernel (ICMP/ICMPv6/IGMP/GRE/ESP/AH/OSPF/PIM/VRRP/SCTP + DHCP/DHCPv6/IKE): {} filtros", installed_fids.len());
        }

        Ok(installed_fids)
    }

    pub fn enable_kill_switch(&self) -> Result<()> {
        if !self.is_active() {
            return Ok(());
        }

        let mut ids = self.kill_switch_filters.lock();
        if !ids.is_empty() {
            return Ok(());
        }

        // 1. Capas ALE (IPv4 e IPv6): Bloquear todo lo que NO sea loopback
        // Peso 15 (Máxima prioridad en WFP, 0..15). Prevalece sobre cualquier regla explícita (peso 12).
        let ale_layers = [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        ];

        let ale_filter_name: Vec<u16> = "FIREWALLx KILL SWITCH (ALE Block Non-Loopback)\0".encode_utf16().collect();
        let ale_condition = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_FLAGS,
            matchType: FWP_MATCH_FLAGS_NONE_SET,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT32,
                Anonymous: FWP_CONDITION_VALUE0_0 { uint32: FWP_CONDITION_FLAG_IS_LOOPBACK },
            },
        };

        for layer in ale_layers {
            let filter = FWPM_FILTER0 {
                displayData: FWPM_DISPLAY_DATA0 {
                    name: PWSTR(ale_filter_name.as_ptr() as *mut _),
                    description: PWSTR::null(),
                },
                layerKey: layer,
                subLayerKey: FIREWALLX_SUBLAYER_GUID,
                providerKey: &FIREWALLX_PROVIDER_GUID as *const _ as *mut _,
                action: FWPM_ACTION0 {
                    r#type: FWP_ACTION_BLOCK,
                    ..Default::default()
                },
                numFilterConditions: 1,
                filterCondition: &ale_condition as *const _ as *mut _,
                weight: FWP_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_VALUE0_0 { uint8: 15 },
                },
                ..Default::default()
            };

            let mut filter_id = 0u64;
            // SAFETY: filter y condition viven en la pila durante la invocación a FwpmFilterAdd0.
            unsafe {
                let res = FwpmFilterAdd0(self.engine_handle, &filter, None, Some(&mut filter_id));
                if res == 0 {
                    ids.push(filter_id);
                } else {
                    warn!("Aviso al agregar filtro Kill Switch ALE: 0x{:X}", res);
                }
            }
        }

        // 2. Capas de Transporte IPv4:
        // A) Permitir Loopback (127.0.0.0/8) con Peso 15
        // B) Bloquear todo el resto con Peso 14 (sin condiciones)
        let transport_v4_layers = [
            FWPM_LAYER_OUTBOUND_TRANSPORT_V4,
            FWPM_LAYER_INBOUND_TRANSPORT_V4,
        ];

        let loopback_v4_name: Vec<u16> = "FIREWALLx KILL SWITCH (Loopback Permit V4)\0".encode_utf16().collect();
        let mut loopback_mask = FWP_V4_ADDR_AND_MASK {
            addr: 0x7F000000, // 127.0.0.0 en host byte order
            mask: 0xFF000000, // 255.0.0.0 (/8)
        };
        let loopback_v4_cond = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_V4_ADDR_MASK,
                Anonymous: FWP_CONDITION_VALUE0_0 { v4AddrMask: &mut loopback_mask },
            },
        };

        let block_all_v4_name: Vec<u16> = "FIREWALLx KILL SWITCH (Transport Block All V4)\0".encode_utf16().collect();

        for layer in transport_v4_layers {
            // A) Filtro Permit Loopback V4 (Peso 15)
            let permit_filter = FWPM_FILTER0 {
                displayData: FWPM_DISPLAY_DATA0 {
                    name: PWSTR(loopback_v4_name.as_ptr() as *mut _),
                    description: PWSTR::null(),
                },
                layerKey: layer,
                subLayerKey: FIREWALLX_SUBLAYER_GUID,
                providerKey: &FIREWALLX_PROVIDER_GUID as *const _ as *mut _,
                action: FWPM_ACTION0 {
                    r#type: FWP_ACTION_PERMIT,
                    ..Default::default()
                },
                numFilterConditions: 1,
                filterCondition: &loopback_v4_cond as *const _ as *mut _,
                weight: FWP_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_VALUE0_0 { uint8: 15 },
                },
                ..Default::default()
            };
            let mut fid = 0u64;
            // SAFETY: permit_filter y loopback_v4_cond viven en pila durante FwpmFilterAdd0.
            unsafe {
                if FwpmFilterAdd0(self.engine_handle, &permit_filter, None, Some(&mut fid)) == 0 {
                    ids.push(fid);
                }
            }

            // B) Filtro Block All V4 (Peso 14: cualquier paquete fuera de 127.0.0.0/8 cae aquí)
            let block_filter = FWPM_FILTER0 {
                displayData: FWPM_DISPLAY_DATA0 {
                    name: PWSTR(block_all_v4_name.as_ptr() as *mut _),
                    description: PWSTR::null(),
                },
                layerKey: layer,
                subLayerKey: FIREWALLX_SUBLAYER_GUID,
                providerKey: &FIREWALLX_PROVIDER_GUID as *const _ as *mut _,
                action: FWPM_ACTION0 {
                    r#type: FWP_ACTION_BLOCK,
                    ..Default::default()
                },
                numFilterConditions: 0,
                filterCondition: null_mut(),
                weight: FWP_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_VALUE0_0 { uint8: 14 },
                },
                ..Default::default()
            };
            let mut fid_b = 0u64;
            // SAFETY: block_filter está inicializado en pila durante FwpmFilterAdd0.
            unsafe {
                if FwpmFilterAdd0(self.engine_handle, &block_filter, None, Some(&mut fid_b)) == 0 {
                    ids.push(fid_b);
                }
            }
        }

        // 3. Capas de Transporte IPv6: Bloquear todo tráfico con Peso 14
        let transport_v6_layers = [
            FWPM_LAYER_OUTBOUND_TRANSPORT_V6,
            FWPM_LAYER_INBOUND_TRANSPORT_V6,
        ];
        let block_all_v6_name: Vec<u16> = "FIREWALLx KILL SWITCH (Transport Block All V6)\0".encode_utf16().collect();
        for layer in transport_v6_layers {
            let block_filter = FWPM_FILTER0 {
                displayData: FWPM_DISPLAY_DATA0 {
                    name: PWSTR(block_all_v6_name.as_ptr() as *mut _),
                    description: PWSTR::null(),
                },
                layerKey: layer,
                subLayerKey: FIREWALLX_SUBLAYER_GUID,
                providerKey: &FIREWALLX_PROVIDER_GUID as *const _ as *mut _,
                action: FWPM_ACTION0 {
                    r#type: FWP_ACTION_BLOCK,
                    ..Default::default()
                },
                numFilterConditions: 0,
                filterCondition: null_mut(),
                weight: FWP_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_VALUE0_0 { uint8: 14 },
                },
                ..Default::default()
            };
            let mut fid_b = 0u64;
            // SAFETY: block_filter está inicializado en pila durante FwpmFilterAdd0.
            unsafe {
                if FwpmFilterAdd0(self.engine_handle, &block_filter, None, Some(&mut fid_b)) == 0 {
                    ids.push(fid_b);
                }
            }
        }

        info!("[!] CORTE TOTAL ACTIVADO: {} filtros WFP inyectados en kernel (ALE + Transporte). Tráfico externo 100% cortado.", ids.len());
        Ok(())
    }

    pub fn disable_kill_switch(&self) -> Result<()> {
        if !self.is_active() {
            return Ok(());
        }

        let mut ids = self.kill_switch_filters.lock();
        let count = ids.len();
        for id in ids.drain(..) {
            // SAFETY: engine_handle válido y activo al eliminar filtro WFP por ID.
            unsafe {
                let _ = FwpmFilterDeleteById0(self.engine_handle, id);
            }
        }

        info!("[*] CORTE TOTAL DESACTIVADO: {} filtros de kernel eliminados. Tráfico normal restaurado.", count);
        Ok(())
    }

    pub fn add_ip_block_filter(&self, ip_str: &str, direction: RuleDirection) -> Result<u64> {
        if !self.is_active() {
            return Ok(self.filter_count.fetch_add(1, Ordering::SeqCst));
        }

        let parsed_ip: IpAddr = match ip_str.parse() {
            Ok(ip) => ip,
            Err(_) => {
                warn!("Direccion IP no valida para filtro WFP: {}", ip_str);
                return Ok(0);
            }
        };

        let filter_name: Vec<u16> = format!("FIREWALLx Block IP {}\0", ip_str).encode_utf16().collect();
        let mut installed_fids = Vec::new();

        match parsed_ip {
            IpAddr::V4(ipv4) => {
                let ip_u32 = u32::from(ipv4);
                let layers = match direction {
                    RuleDirection::Inbound => vec![FWPM_LAYER_INBOUND_TRANSPORT_V4],
                    RuleDirection::Outbound => vec![FWPM_LAYER_OUTBOUND_TRANSPORT_V4],
                    RuleDirection::Both => vec![FWPM_LAYER_INBOUND_TRANSPORT_V4, FWPM_LAYER_OUTBOUND_TRANSPORT_V4],
                };

                for layer in layers {
                    let condition = FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_UINT32,
                            Anonymous: FWP_CONDITION_VALUE0_0 { uint32: ip_u32 },
                        },
                    };

                    let filter = FWPM_FILTER0 {
                        displayData: FWPM_DISPLAY_DATA0 {
                            name: PWSTR(filter_name.as_ptr() as *mut _),
                            description: PWSTR::null(),
                        },
                        layerKey: layer,
                        subLayerKey: FIREWALLX_SUBLAYER_GUID,
                        providerKey: &FIREWALLX_PROVIDER_GUID as *const _ as *mut _,
                        action: FWPM_ACTION0 {
                            r#type: FWP_ACTION_BLOCK,
                            ..Default::default()
                        },
                        numFilterConditions: 1,
                        filterCondition: &condition as *const _ as *mut _,
                        weight: FWP_VALUE0 {
                            r#type: FWP_UINT8,
                            Anonymous: FWP_VALUE0_0 { uint8: 14 },
                        },
                        ..Default::default()
                    };

                    let mut filter_id = 0u64;
                    // SAFETY: filter y condition viven en la pila durante la llamada a FwpmFilterAdd0.
                    unsafe {
                        let res = FwpmFilterAdd0(self.engine_handle, &filter, None, Some(&mut filter_id));
                        if res == 0 {
                            self.filter_count.fetch_add(1, Ordering::SeqCst);
                            installed_fids.push(filter_id);
                            info!("Filtro WFP creado: Bloqueada IP {} (ID: {})", ip_str, filter_id);
                        } else {
                            warn!("Fallo al agregar filtro WFP para IP {}: 0x{:X}", ip_str, res);
                        }
                    }
                }
            }
            IpAddr::V6(ipv6) => {
                let mut v6_mask = FWP_V6_ADDR_AND_MASK {
                    addr: ipv6.octets(),
                    prefixLength: 128,
                };
                let layers = match direction {
                    RuleDirection::Inbound => vec![FWPM_LAYER_INBOUND_TRANSPORT_V6],
                    RuleDirection::Outbound => vec![FWPM_LAYER_OUTBOUND_TRANSPORT_V6],
                    RuleDirection::Both => vec![FWPM_LAYER_INBOUND_TRANSPORT_V6, FWPM_LAYER_OUTBOUND_TRANSPORT_V6],
                };

                for layer in layers {
                    let condition = FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_V6_ADDR_MASK,
                            Anonymous: FWP_CONDITION_VALUE0_0 { v6AddrMask: &mut v6_mask },
                        },
                    };

                    let filter = FWPM_FILTER0 {
                        displayData: FWPM_DISPLAY_DATA0 {
                            name: PWSTR(filter_name.as_ptr() as *mut _),
                            description: PWSTR::null(),
                        },
                        layerKey: layer,
                        subLayerKey: FIREWALLX_SUBLAYER_GUID,
                        providerKey: &FIREWALLX_PROVIDER_GUID as *const _ as *mut _,
                        action: FWPM_ACTION0 {
                            r#type: FWP_ACTION_BLOCK,
                            ..Default::default()
                        },
                        numFilterConditions: 1,
                        filterCondition: &condition as *const _ as *mut _,
                        weight: FWP_VALUE0 {
                            r#type: FWP_UINT8,
                            Anonymous: FWP_VALUE0_0 { uint8: 14 },
                        },
                        ..Default::default()
                    };

                    let mut filter_id = 0u64;
                    // SAFETY: filter y condition viven en la pila durante la llamada a FwpmFilterAdd0.
                    unsafe {
                        let res = FwpmFilterAdd0(self.engine_handle, &filter, None, Some(&mut filter_id));
                        if res == 0 {
                            self.filter_count.fetch_add(1, Ordering::SeqCst);
                            installed_fids.push(filter_id);
                            info!("Filtro WFP creado: Bloqueada IPv6 {} (ID: {})", ip_str, filter_id);
                        } else {
                            warn!("Fallo al agregar filtro WFP para IPv6 {}: 0x{:X}", ip_str, res);
                        }
                    }
                }
            }
        }

        let primary_id = installed_fids.first().copied().unwrap_or(0);
        if primary_id > 0 {
            self.rule_filters.lock().insert(primary_id, installed_fids);
        }
        Ok(primary_id)
    }

    pub fn delete_filter(&self, filter_id: u64) -> Result<()> {
        if !self.is_active() || filter_id == 0 {
            return Ok(());
        }
        let _tx_guard = self.tx_lock.lock();
        let ids_to_delete = {
            let mut map = self.rule_filters.lock();
            map.remove(&filter_id).unwrap_or_else(|| vec![filter_id])
        };
        if !ids_to_delete.is_empty() {
            let del_set: HashSet<u64> = ids_to_delete.iter().copied().collect();
            let mut app_map = self.app_filters_by_id.lock();
            app_map.retain(|_, fids| {
                fids.retain(|fid| !del_set.contains(fid));
                !fids.is_empty()
            });
        }

        // SAFETY: engine_handle válido y serializado bajo tx_lock para transacción WFP atómica.
        unsafe {
            let in_tx = FwpmTransactionBegin0(self.engine_handle, 0) == 0;
            for id in ids_to_delete {
                let res = FwpmFilterDeleteById0(self.engine_handle, id);
                // 0x80320003 = FWP_E_FILTER_NOT_FOUND (ya eliminado previamente por reemplazo atómico)
                if res != 0 && res != 0x80320003 {
                    warn!("Aviso al eliminar filtro WFP ID {}: 0x{:X}", id, res);
                }
            }
            if in_tx {
                let _ = FwpmTransactionCommit0(self.engine_handle);
            }
        }
        Ok(())
    }

    /// Compara dos blobs UTF-16LE de `FWPM_CONDITION_ALE_APP_ID` de forma insensible a mayúsculas/minúsculas.
    fn app_id_blobs_eq_ignore_case(a: &[u8], b: &[u8]) -> bool {
        if a == b {
            return true;
        }
        let decode_lower = |bytes: &[u8]| -> String {
            let mut units = Vec::with_capacity(bytes.len() / 2);
            for chunk in bytes.chunks_exact(2) {
                let u = u16::from_le_bytes([chunk[0], chunk[1]]);
                if u == 0 {
                    break;
                }
                units.push(u);
            }
            String::from_utf16_lossy(&units).to_lowercase()
        };
        let sa = decode_lower(a);
        let sb = decode_lower(b);
        !sa.is_empty() && sa == sb
    }

    /// Escanea directamente el motor kernel BFE dentro de nuestra subcapa `FIREWALLX_SUBLAYER_GUID`
    /// para encontrar TODOS los filtros ALE (BLOCK / PERMIT / VPN) asociados a `app_id_bytes`.
    /// Garantiza erradicación total de filtros huérfanos incluso tras carreras o desincronizaciones.
    fn find_kernel_app_filter_ids_in_sublayer(&self, app_id_bytes: &[u8]) -> Vec<u64> {
        if !self.is_active() || self.engine_handle.is_invalid() || app_id_bytes.is_empty() {
            return Vec::new();
        }
        let layers = [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        ];
        let mut found = Vec::new();
        let mut provider_guid = FIREWALLX_PROVIDER_GUID;

        for layer in layers {
            let template = FWPM_FILTER_ENUM_TEMPLATE0 {
                providerKey: &mut provider_guid as *mut GUID,
                layerKey: layer,
                enumType: FWP_FILTER_ENUM_OVERLAPPING,
                actionMask: 0xFFFF_FFFF,
                ..Default::default()
            };
            let mut enum_handle = HANDLE::default();
            // SAFETY: `template` vive en pila durante FwpmFilterCreateEnumHandle0 y el handle se destruye antes de salir.
            let create_res = unsafe {
                FwpmFilterCreateEnumHandle0(
                    self.engine_handle,
                    Some(&template as *const FWPM_FILTER_ENUM_TEMPLATE0),
                    &mut enum_handle,
                )
            };
            if create_res != 0 || enum_handle.is_invalid() {
                continue;
            }

            loop {
                let mut entries_ptr: *mut *mut FWPM_FILTER0 = null_mut();
                let mut num_returned: u32 = 0;
                // SAFETY: enum_handle es válido; entries_ptr es liberado con FwpmFreeMemory0 en cada iteración.
                let enum_res = unsafe {
                    FwpmFilterEnum0(
                        self.engine_handle,
                        enum_handle,
                        256,
                        &mut entries_ptr,
                        &mut num_returned,
                    )
                };
                if enum_res != 0 || entries_ptr.is_null() || num_returned == 0 {
                    if !entries_ptr.is_null() {
                        unsafe {
                            FwpmFreeMemory0(&mut (entries_ptr as *mut c_void));
                        }
                    }
                    break;
                }

                // SAFETY: `entries_ptr` contiene `num_returned` punteros válidos a `FWPM_FILTER0`.
                unsafe {
                    let slice = std::slice::from_raw_parts(entries_ptr, num_returned as usize);
                    for &flt_ptr in slice {
                        if flt_ptr.is_null() {
                            continue;
                        }
                        let flt = &*flt_ptr;
                        if flt.subLayerKey != FIREWALLX_SUBLAYER_GUID {
                            continue;
                        }
                        if flt.numFilterConditions == 0 || flt.filterCondition.is_null() {
                            continue;
                        }
                        let conds = std::slice::from_raw_parts(
                            flt.filterCondition,
                            flt.numFilterConditions as usize,
                        );
                        let matches_app = conds.iter().any(|c| {
                            if c.fieldKey != FWPM_CONDITION_ALE_APP_ID
                                || c.conditionValue.r#type != FWP_BYTE_BLOB_TYPE
                            {
                                return false;
                            }
                            let blob_ptr = c.conditionValue.Anonymous.byteBlob;
                            if blob_ptr.is_null() {
                                return false;
                            }
                            let blob = &*blob_ptr;
                            if blob.data.is_null() || blob.size == 0 {
                                return false;
                            }
                            let raw = std::slice::from_raw_parts(blob.data, blob.size as usize);
                            Self::app_id_blobs_eq_ignore_case(raw, app_id_bytes)
                        });
                        if matches_app && flt.filterId > 0 {
                            found.push(flt.filterId);
                        }
                    }
                    FwpmFreeMemory0(&mut (entries_ptr as *mut c_void));
                }

                if num_returned < 256 {
                    break;
                }
            }

            // SAFETY: enum_handle provino de FwpmFilterCreateEnumHandle0.
            unsafe {
                let _ = FwpmFilterDestroyEnumHandle0(self.engine_handle, enum_handle);
            }
        }

        found
    }

    /// Elimina atómicamente TODOS los filtros WFP asociados al ejecutable indicado (por `ALE_APP_ID` canónico),
    /// combinando el índice en memoria y una auditoría directa en el kernel BFE dentro de `FIREWALLX_SUBLAYER_GUID`.
    pub fn remove_app_filters_by_path(&self, exe_path: &str) -> Result<usize> {
        if !self.is_active() {
            return Ok(0);
        }
        let Some(app_id_bytes) = resolve_app_id_bytes(exe_path) else {
            return Ok(0);
        };
        let _tx_guard = self.tx_lock.lock();
        let mut all_fids: Vec<u64> = self.take_tracked_app_filters(&app_id_bytes);
        let kernel_fids = self.find_kernel_app_filter_ids_in_sublayer(&app_id_bytes);
        let mut seen: HashSet<u64> = all_fids.iter().copied().collect();
        for fid in kernel_fids {
            if seen.insert(fid) {
                all_fids.push(fid);
            }
        }
        if all_fids.is_empty() {
            return Ok(0);
        }
        // Purgar también cualquier referencia restante en rule_filters / app_filters_by_id
        {
            let mut rule_map = self.rule_filters.lock();
            rule_map.retain(|primary, sub_fids| {
                !seen.contains(primary) && !sub_fids.iter().any(|id| seen.contains(id))
            });
            let mut app_map = self.app_filters_by_id.lock();
            app_map.retain(|_, fids| {
                fids.retain(|id| !seen.contains(id));
                !fids.is_empty()
            });
        }
        let removed_count = all_fids.len();
        // SAFETY: engine_handle válido y serializado bajo tx_lock.
        unsafe {
            let in_tx = FwpmTransactionBegin0(self.engine_handle, 0) == 0;
            for id in all_fids {
                let res = FwpmFilterDeleteById0(self.engine_handle, id);
                if res != 0 && res != 0x80320003 {
                    warn!("Aviso al purgar filtro WFP de app '{}' (ID {}): 0x{:X}", exe_path, id, res);
                }
            }
            if in_tx {
                let _ = FwpmTransactionCommit0(self.engine_handle);
            }
        }
        info!("Filtros WFP purgados para app '{}': {} filtro(s) removidos del kernel", exe_path, removed_count);
        Ok(removed_count)
    }

    /// Extrae y limpia de los índices internos todos los `filter_id` actualmente registrados para un `AppId`.
    fn take_tracked_app_filters(&self, app_id_bytes: &[u8]) -> Vec<u64> {
        let old_fids = self.app_filters_by_id.lock().remove(app_id_bytes).unwrap_or_default();
        if !old_fids.is_empty() {
            let old_set: HashSet<u64> = old_fids.iter().copied().collect();
            let mut rule_map = self.rule_filters.lock();
            rule_map.retain(|primary, sub_fids| {
                !old_set.contains(primary) && !sub_fids.iter().any(|id| old_set.contains(id))
            });
        }
        old_fids
    }

    /// Reemplaza atómicamente en una sola transacción WFP todos los filtros de un `AppId`
    /// (eliminando cualquier filtro previo BLOCK/PERMIT/VPN —tanto rastreado en RAM como residual en BFE—
    /// antes de instalar los nuevos), forzando ALE Reauthorization inmediata sobre TCPv4/TCPv6/UDPv4/UDPv6.
    fn replace_app_filters_atomic<F>(&self, exe_path: &str, install_fn: F) -> Result<u64>
    where
        F: FnOnce(*mut FWP_BYTE_BLOB) -> Vec<u64>,
    {
        if !self.is_active() {
            return Ok(self.filter_count.fetch_add(1, Ordering::SeqCst));
        }

        let Some(mut app_id_bytes) = resolve_app_id_bytes(exe_path) else {
            warn!("No se pudo resolver AppId WFP para '{}'", exe_path);
            return Ok(0);
        };

        let _tx_guard = self.tx_lock.lock();
        let mut old_fids = self.take_tracked_app_filters(&app_id_bytes);
        let kernel_fids = self.find_kernel_app_filter_ids_in_sublayer(&app_id_bytes);
        let mut old_set: HashSet<u64> = old_fids.iter().copied().collect();
        let mut extra_orphans = 0usize;
        for fid in kernel_fids {
            if old_set.insert(fid) {
                old_fids.push(fid);
                extra_orphans += 1;
            }
        }
        if extra_orphans > 0 {
            warn!(
                "[WFP Self-Heal] Detectados y purgados {} filtro(s) huérfano(s) en BFE para '{}'",
                extra_orphans, exe_path
            );
            let mut rule_map = self.rule_filters.lock();
            rule_map.retain(|primary, sub_fids| {
                !old_set.contains(primary) && !sub_fids.iter().any(|id| old_set.contains(id))
            });
            let mut app_map = self.app_filters_by_id.lock();
            app_map.retain(|_, fids| {
                fids.retain(|id| !old_set.contains(id));
                !fids.is_empty()
            });
        }

        let mut blob = FWP_BYTE_BLOB {
            size: app_id_bytes.len() as u32,
            data: app_id_bytes.as_mut_ptr(),
        };

        // SAFETY: `blob` apunta a `app_id_bytes` vivo durante toda la transacción WFP bajo `tx_lock`.
        let installed_fids = unsafe {
            let in_tx = FwpmTransactionBegin0(self.engine_handle, 0) == 0;

            for old_id in &old_fids {
                let res = FwpmFilterDeleteById0(self.engine_handle, *old_id);
                if res != 0 && res != 0x80320003 {
                    warn!("Aviso al reemplazar filtro WFP previo {} para '{}': 0x{:X}", old_id, exe_path, res);
                }
            }

            let new_fids = install_fn(&mut blob as *mut FWP_BYTE_BLOB);

            if in_tx {
                let commit_res = FwpmTransactionCommit0(self.engine_handle);
                if commit_res != 0 {
                    warn!("Fallo al confirmar transacción WFP para '{}' (0x{:X}); abortando.", exe_path, commit_res);
                    let _ = FwpmTransactionAbort0(self.engine_handle);
                    // Restaurar tracking anterior si la transacción se revirtió
                    if !old_fids.is_empty() {
                        if let Some(&old_primary) = old_fids.first() {
                            self.rule_filters.lock().insert(old_primary, old_fids.clone());
                        }
                        self.app_filters_by_id.lock().insert(app_id_bytes, old_fids);
                    }
                    return Ok(0);
                }
            }

            new_fids
        };

        let primary_id = installed_fids.first().copied().unwrap_or(0);
        if primary_id > 0 {
            self.rule_filters.lock().insert(primary_id, installed_fids.clone());
            self.app_filters_by_id.lock().insert(app_id_bytes, installed_fids);
        }
        Ok(primary_id)
    }

    pub fn add_cidr_block_filter(&self, cidr_str: &str, direction: RuleDirection) -> Result<u64> {
        if !self.is_active() {
            return Ok(self.filter_count.fetch_add(1, Ordering::SeqCst));
        }

        let net: ipnet::IpNet = match cidr_str.parse() {
            Ok(net) => net,
            Err(_) => {
                warn!("Rango CIDR no valido para filtro WFP: {}", cidr_str);
                return Ok(0);
            }
        };

        let filter_name: Vec<u16> = format!("FIREWALLx Block CIDR {}\0", cidr_str).encode_utf16().collect();
        let mut installed_fids = Vec::new();

        match net {
            ipnet::IpNet::V4(v4net) => {
                let addr = u32::from(v4net.network());
                let mask = u32::from(v4net.netmask());
                let mut addr_mask = FWP_V4_ADDR_AND_MASK { addr, mask };

                let layers = match direction {
                    RuleDirection::Inbound => vec![FWPM_LAYER_INBOUND_TRANSPORT_V4],
                    RuleDirection::Outbound => vec![FWPM_LAYER_OUTBOUND_TRANSPORT_V4],
                    RuleDirection::Both => vec![FWPM_LAYER_INBOUND_TRANSPORT_V4, FWPM_LAYER_OUTBOUND_TRANSPORT_V4],
                };

                for layer in layers {
                    let condition = FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_V4_ADDR_MASK,
                            Anonymous: FWP_CONDITION_VALUE0_0 { v4AddrMask: &mut addr_mask },
                        },
                    };

                    let filter = FWPM_FILTER0 {
                        displayData: FWPM_DISPLAY_DATA0 {
                            name: PWSTR(filter_name.as_ptr() as *mut _),
                            description: PWSTR::null(),
                        },
                        layerKey: layer,
                        subLayerKey: FIREWALLX_SUBLAYER_GUID,
                        providerKey: &FIREWALLX_PROVIDER_GUID as *const _ as *mut _,
                        action: FWPM_ACTION0 {
                            r#type: FWP_ACTION_BLOCK,
                            ..Default::default()
                        },
                        numFilterConditions: 1,
                        filterCondition: &condition as *const _ as *mut _,
                        weight: FWP_VALUE0 {
                            r#type: FWP_UINT8,
                            Anonymous: FWP_VALUE0_0 { uint8: 14 },
                        },
                        ..Default::default()
                    };

                    let mut filter_id = 0u64;
                    // SAFETY: filter y condition viven en la pila durante la llamada a FwpmFilterAdd0.
                    unsafe {
                        let res = FwpmFilterAdd0(self.engine_handle, &filter, None, Some(&mut filter_id));
                        if res == 0 {
                            self.filter_count.fetch_add(1, Ordering::SeqCst);
                            installed_fids.push(filter_id);
                            info!("Filtro WFP creado: Bloqueado CIDR {} (ID: {})", cidr_str, filter_id);
                        } else {
                            warn!("Fallo al agregar filtro WFP para CIDR {}: 0x{:X}", cidr_str, res);
                        }
                    }
                }
            }
            ipnet::IpNet::V6(v6net) => {
                let mut v6_mask = FWP_V6_ADDR_AND_MASK {
                    addr: v6net.network().octets(),
                    prefixLength: v6net.prefix_len(),
                };

                let layers = match direction {
                    RuleDirection::Inbound => vec![FWPM_LAYER_INBOUND_TRANSPORT_V6],
                    RuleDirection::Outbound => vec![FWPM_LAYER_OUTBOUND_TRANSPORT_V6],
                    RuleDirection::Both => vec![FWPM_LAYER_INBOUND_TRANSPORT_V6, FWPM_LAYER_OUTBOUND_TRANSPORT_V6],
                };

                for layer in layers {
                    let condition = FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_V6_ADDR_MASK,
                            Anonymous: FWP_CONDITION_VALUE0_0 { v6AddrMask: &mut v6_mask },
                        },
                    };

                    let filter = FWPM_FILTER0 {
                        displayData: FWPM_DISPLAY_DATA0 {
                            name: PWSTR(filter_name.as_ptr() as *mut _),
                            description: PWSTR::null(),
                        },
                        layerKey: layer,
                        subLayerKey: FIREWALLX_SUBLAYER_GUID,
                        providerKey: &FIREWALLX_PROVIDER_GUID as *const _ as *mut _,
                        action: FWPM_ACTION0 {
                            r#type: FWP_ACTION_BLOCK,
                            ..Default::default()
                        },
                        numFilterConditions: 1,
                        filterCondition: &condition as *const _ as *mut _,
                        weight: FWP_VALUE0 {
                            r#type: FWP_UINT8,
                            Anonymous: FWP_VALUE0_0 { uint8: 14 },
                        },
                        ..Default::default()
                    };

                    let mut filter_id = 0u64;
                    // SAFETY: filter y condition viven en la pila durante la llamada a FwpmFilterAdd0.
                    unsafe {
                        let res = FwpmFilterAdd0(self.engine_handle, &filter, None, Some(&mut filter_id));
                        if res == 0 {
                            self.filter_count.fetch_add(1, Ordering::SeqCst);
                            installed_fids.push(filter_id);
                            info!("Filtro WFP creado: Bloqueado CIDR IPv6 {} (ID: {})", cidr_str, filter_id);
                        } else {
                            warn!("Fallo al agregar filtro WFP para CIDR IPv6 {}: 0x{:X}", cidr_str, res);
                        }
                    }
                }
            }
        }

        let primary_id = installed_fids.first().copied().unwrap_or(0);
        if primary_id > 0 {
            self.rule_filters.lock().insert(primary_id, installed_fids);
        }
        Ok(primary_id)
    }

    pub fn add_ip_or_cidr_block_filter(&self, target: &str, direction: RuleDirection) -> Result<u64> {
        if target.contains('/') {
            if let Some(single_ip) = target.strip_suffix("/32").or_else(|| target.strip_suffix("/128")) {
                self.add_ip_block_filter(single_ip, direction)
            } else {
                self.add_cidr_block_filter(target, direction)
            }
        } else {
            self.add_ip_block_filter(target, direction)
        }
    }

    /// Bloquea atómicamente el tráfico externo (LAN/WAN IPv4/IPv6) de una aplicación en kernel WFP (capas ALE).
    /// Elimina previamente cualquier filtro Permit/VPN anterior de la misma aplicación dentro de la misma transacción.
    pub fn add_app_block_filter(&self, exe_path: &str) -> Result<u64> {
        let filter_name: Vec<u16> = format!("FIREWALLx Block App {}\0", exe_path).encode_utf16().collect();
        let layers = [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        ];

        let primary_id = self.replace_app_filters_atomic(exe_path, |app_id_blob| {
            let conditions = [
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_ALE_APP_ID,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_BYTE_BLOB_TYPE,
                        Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_id_blob },
                    },
                },
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_FLAGS,
                    matchType: FWP_MATCH_FLAGS_NONE_SET,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT32,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint32: FWP_CONDITION_FLAG_IS_LOOPBACK },
                    },
                },
            ];
            let mut installed_fids = Vec::with_capacity(layers.len());
            for layer in layers {
                let filter = FWPM_FILTER0 {
                    displayData: FWPM_DISPLAY_DATA0 {
                        name: PWSTR(filter_name.as_ptr() as *mut _),
                        description: PWSTR::null(),
                    },
                    layerKey: layer,
                    subLayerKey: FIREWALLX_SUBLAYER_GUID,
                    providerKey: &FIREWALLX_PROVIDER_GUID as *const _ as *mut _,
                    action: FWPM_ACTION0 {
                        r#type: FWP_ACTION_BLOCK,
                        ..Default::default()
                    },
                    numFilterConditions: conditions.len() as u32,
                    filterCondition: conditions.as_ptr() as *mut _,
                    weight: FWP_VALUE0 {
                        r#type: FWP_UINT8,
                        Anonymous: FWP_VALUE0_0 { uint8: 13 }, // Peso 13: Block App > Permit App (12) > System (10)
                    },
                    ..Default::default()
                };

                let mut fid = 0u64;
                // SAFETY: filter y conditions viven en la pila durante FwpmFilterAdd0.
                let add_res = unsafe { FwpmFilterAdd0(self.engine_handle, &filter, None, Some(&mut fid)) };
                if add_res == 0 {
                    installed_fids.push(fid);
                    self.filter_count.fetch_add(1, Ordering::SeqCst);
                } else {
                    warn!("Fallo al agregar filtro Block WFP para '{}' en capa: 0x{:X}", exe_path, add_res);
                }
            }
            installed_fids
        })?;

        if primary_id > 0 {
            info!("Filtro WFP atómico aplicado: Aplicación BLOQUEADA en kernel {} (ID: {})", exe_path, primary_id);
        }
        Ok(primary_id)
    }

    /// Permite atómicamente el tráfico de una aplicación en kernel WFP a nivel de capa ALE.
    /// Elimina previamente cualquier filtro Block/VPN anterior de la misma aplicación dentro de la misma transacción.
    pub fn add_app_permit_filter(&self, exe_path: &str) -> Result<u64> {
        let filter_name: Vec<u16> = format!("FIREWALLx Allow App {}\0", exe_path).encode_utf16().collect();
        let layers = [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        ];

        let primary_id = self.replace_app_filters_atomic(exe_path, |app_id_blob| {
            let condition = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_id_blob },
                },
            };
            let mut installed_fids = Vec::with_capacity(layers.len());
            for layer in layers {
                let filter = FWPM_FILTER0 {
                    displayData: FWPM_DISPLAY_DATA0 {
                        name: PWSTR(filter_name.as_ptr() as *mut _),
                        description: PWSTR::null(),
                    },
                    layerKey: layer,
                    subLayerKey: FIREWALLX_SUBLAYER_GUID,
                    providerKey: &FIREWALLX_PROVIDER_GUID as *const _ as *mut _,
                    action: FWPM_ACTION0 {
                        r#type: FWP_ACTION_PERMIT,
                        ..Default::default()
                    },
                    numFilterConditions: 1,
                    filterCondition: &condition as *const _ as *mut _,
                    weight: FWP_VALUE0 {
                        r#type: FWP_UINT8,
                        Anonymous: FWP_VALUE0_0 { uint8: 12 }, // Peso 12: Permit App > System (10) > DefaultDeny (5), < Block (13) < KillSwitch (15)
                    },
                    ..Default::default()
                };

                let mut fid = 0u64;
                // SAFETY: filter y condition viven en la pila durante FwpmFilterAdd0.
                let add_res = unsafe { FwpmFilterAdd0(self.engine_handle, &filter, None, Some(&mut fid)) };
                if add_res == 0 {
                    installed_fids.push(fid);
                    self.filter_count.fetch_add(1, Ordering::SeqCst);
                } else {
                    warn!("Fallo al agregar filtro Permit WFP para '{}' en capa: 0x{:X}", exe_path, add_res);
                }
            }
            installed_fids
        })?;

        if primary_id > 0 {
            info!("Filtro WFP atómico aplicado: Aplicación PERMITIDA en kernel {} (ID: {})", exe_path, primary_id);
        }
        Ok(primary_id)
    }

    /// Permite atómicamente el tráfico de una aplicación en kernel WFP ÚNICAMENTE a través de interfaces VPN (Virtual/Tunnel/PPP),
    /// bloqueando salidas no-VPN (peso 11 < Permit VPN peso 12) incluso en modo Interactivo (excluyendo loopback local).
    pub fn add_app_permit_vpn_only_filter(&self, exe_path: &str) -> Result<u64> {
        let permit_name: Vec<u16> = format!("FIREWALLx Allow App VPN-Only {}\0", exe_path).encode_utf16().collect();
        let block_name: Vec<u16> = format!("FIREWALLx Block App Non-VPN {}\0", exe_path).encode_utf16().collect();
        let layers = [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        ];

        let primary_id = self.replace_app_filters_atomic(exe_path, |app_id_blob| {
            let cond_app = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_id_blob },
                },
            };
            let cond_non_loopback = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_FLAGS,
                matchType: FWP_MATCH_FLAGS_NONE_SET,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT32,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint32: FWP_CONDITION_FLAG_IS_LOOPBACK },
                },
            };
            // IF_TYPE_PROP_VIRTUAL (53) | IF_TYPE_TUNNEL (131) | IF_TYPE_PPP (23)
            let iface_types = [53u32, 131u32, 23u32];
            let mut installed_fids = Vec::with_capacity(layers.len() * 4);

            for layer in layers {
                for if_type in iface_types {
                    let cond_iface = FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_INTERFACE_TYPE,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_UINT32,
                            Anonymous: FWP_CONDITION_VALUE0_0 { uint32: if_type },
                        },
                    };
                    let conditions = [cond_app, cond_iface];
                    let filter = FWPM_FILTER0 {
                        displayData: FWPM_DISPLAY_DATA0 {
                            name: PWSTR(permit_name.as_ptr() as *mut _),
                            description: PWSTR::null(),
                        },
                        layerKey: layer,
                        subLayerKey: FIREWALLX_SUBLAYER_GUID,
                        providerKey: &FIREWALLX_PROVIDER_GUID as *const _ as *mut _,
                        action: FWPM_ACTION0 {
                            r#type: FWP_ACTION_PERMIT,
                            ..Default::default()
                        },
                        numFilterConditions: conditions.len() as u32,
                        filterCondition: conditions.as_ptr() as *mut _,
                        weight: FWP_VALUE0 {
                            r#type: FWP_UINT8,
                            Anonymous: FWP_VALUE0_0 { uint8: 12 }, // Peso 12: Permit por interfaz VPN
                        },
                        ..Default::default()
                    };

                    let mut fid = 0u64;
                    // SAFETY: filter y conditions viven en la pila durante FwpmFilterAdd0.
                    let add_res = unsafe { FwpmFilterAdd0(self.engine_handle, &filter, None, Some(&mut fid)) };
                    if add_res == 0 {
                        installed_fids.push(fid);
                        self.filter_count.fetch_add(1, Ordering::SeqCst);
                    }
                }

                // Filtro Block de respaldo (peso 11 < 12) para impedir fugas por Ethernet/Wi-Fi fuera de la VPN
                let block_conditions = [cond_app, cond_non_loopback];
                let block_filter = FWPM_FILTER0 {
                    displayData: FWPM_DISPLAY_DATA0 {
                        name: PWSTR(block_name.as_ptr() as *mut _),
                        description: PWSTR::null(),
                    },
                    layerKey: layer,
                    subLayerKey: FIREWALLX_SUBLAYER_GUID,
                    providerKey: &FIREWALLX_PROVIDER_GUID as *const _ as *mut _,
                    action: FWPM_ACTION0 {
                        r#type: FWP_ACTION_BLOCK,
                        ..Default::default()
                    },
                    numFilterConditions: block_conditions.len() as u32,
                    filterCondition: block_conditions.as_ptr() as *mut _,
                    weight: FWP_VALUE0 {
                        r#type: FWP_UINT8,
                        Anonymous: FWP_VALUE0_0 { uint8: 11 }, // Peso 11: Bloquea no-VPN incluso en modo Interactivo
                    },
                    ..Default::default()
                };
                let mut block_fid = 0u64;
                // SAFETY: block_filter y block_conditions viven en la pila durante FwpmFilterAdd0.
                let add_res = unsafe { FwpmFilterAdd0(self.engine_handle, &block_filter, None, Some(&mut block_fid)) };
                if add_res == 0 {
                    installed_fids.push(block_fid);
                    self.filter_count.fetch_add(1, Ordering::SeqCst);
                }
            }

            installed_fids
        })?;

        if primary_id > 0 {
            info!("Filtro WFP atómico aplicado: Aplicación permitida SOLO POR VPN {} (ID: {})", exe_path, primary_id);
        }
        Ok(primary_id)
    }

    /// Instala filtros de Permit de peso 10 para los procesos de sistema críticos de Windows.
    /// Protege contra que el default-deny (peso 5) bloquee svchost, explorer, etc.
    /// Los Block explícitos (peso 15) siguen teniendo prioridad sobre estos permisos.
    pub fn add_system_exempt_permits(&self) -> usize {
        if !self.is_active() {
            return 0;
        }

        // Rutas de los procesos de sistema exentos resueltos dinámicamente con %SystemRoot%
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        let system_subpaths = [
            r"System32\svchost.exe",
            r"System32\services.exe",
            r"System32\lsass.exe",
            r"System32\smss.exe",
            r"System32\csrss.exe",
            r"System32\wininit.exe",
            r"System32\winlogon.exe",
            r"System32\ntoskrnl.exe",
        ];

        let system_exes: Vec<String> = system_subpaths
            .iter()
            .map(|sub| format!(r"{}\{}", sys_root, sub))
            .collect();

        let layers = [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        ];

        let mut total_installed = 0;

        for exe_path in &system_exes {
            let wide_path: Vec<u16> = exe_path.encode_utf16().chain(std::iter::once(0)).collect();
            let mut app_id_blob: *mut FWP_BYTE_BLOB = null_mut();

            // SAFETY: wide_path terminado en nulo; app_id_blob liberado con FwpmFreeMemory0 antes de terminar iteración.
            unsafe {
                let res = FwpmGetAppIdFromFileName0(PCWSTR(wide_path.as_ptr()), &mut app_id_blob);
                if res != 0 || app_id_blob.is_null() {
                    // Proceso no encontrado en este sistema (puede ser ruta distinta) — saltar
                    continue;
                }

                let filter_name: Vec<u16> = format!("FIREWALLx System Exempt {}\0", exe_path).encode_utf16().collect();
                let condition = FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_ALE_APP_ID,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_BYTE_BLOB_TYPE,
                        Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_id_blob },
                    },
                };

                let mut ok = false;
                for layer in layers {
                    let filter = FWPM_FILTER0 {
                        displayData: FWPM_DISPLAY_DATA0 {
                            name: PWSTR(filter_name.as_ptr() as *mut _),
                            description: PWSTR::null(),
                        },
                        layerKey: layer,
                        subLayerKey: FIREWALLX_SUBLAYER_GUID,
                        providerKey: &FIREWALLX_PROVIDER_GUID as *const _ as *mut _,
                        action: FWPM_ACTION0 {
                            r#type: FWP_ACTION_PERMIT,
                            ..Default::default()
                        },
                        numFilterConditions: 1,
                        filterCondition: &condition as *const _ as *mut _,
                        weight: FWP_VALUE0 {
                            r#type: FWP_UINT8,
                            Anonymous: FWP_VALUE0_0 { uint8: 10 }, // Peso 10: > Default-Deny(5), < Block/Permit explícito(15)
                        },
                        ..Default::default()
                    };

                    let mut fid = 0u64;
                    let add_res = FwpmFilterAdd0(self.engine_handle, &filter, None, Some(&mut fid));
                    if add_res == 0 {
                        self.filter_count.fetch_add(1, Ordering::SeqCst);
                        ok = true;
                    }
                }

                FwpmFreeMemory0(&mut (app_id_blob as *mut c_void));
                if ok {
                    total_installed += 1;
                    tracing::debug!("Proceso de sistema exentado del Default-Deny: {}", exe_path);
                }
            }
        }

        if total_installed > 0 {
            info!("[*] {} procesos de sistema con filtro Permit (peso 10) para preservar funcionalidad del SO.", total_installed);
        }
        total_installed
    }

    /// Instala filtros Permit (peso 10) para el tráfico Loopback local en las 4 capas ALE.
    /// Garantiza que la comunicación interna (Named Pipes, sockets locales, REST API) jamás sea bloqueada.
    pub fn add_loopback_permit_filters(&self) {
        if !self.is_active() {
            return;
        }

        let layers = [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        ];

        let filter_name: Vec<u16> = "FIREWALLx Loopback Permit (ALE)\0".encode_utf16().collect();
        let condition = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_FLAGS,
            matchType: FWP_MATCH_FLAGS_ALL_SET,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT32,
                Anonymous: FWP_CONDITION_VALUE0_0 { uint32: FWP_CONDITION_FLAG_IS_LOOPBACK },
            },
        };

        for layer in layers {
            let filter = FWPM_FILTER0 {
                displayData: FWPM_DISPLAY_DATA0 {
                    name: PWSTR(filter_name.as_ptr() as *mut _),
                    description: PWSTR::null(),
                },
                layerKey: layer,
                subLayerKey: FIREWALLX_SUBLAYER_GUID,
                providerKey: &FIREWALLX_PROVIDER_GUID as *const _ as *mut _,
                action: FWPM_ACTION0 {
                    r#type: FWP_ACTION_PERMIT,
                    ..Default::default()
                },
                numFilterConditions: 1,
                filterCondition: &condition as *const _ as *mut _,
                weight: FWP_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_VALUE0_0 { uint8: 10 }, // Peso 10: > Default-Deny (5)
                },
                ..Default::default()
            };

            let mut fid = 0u64;
            // SAFETY: filter y condition viven en la pila durante la invocación de FwpmFilterAdd0.
            unsafe {
                let res = FwpmFilterAdd0(self.engine_handle, &filter, None, Some(&mut fid));
                if res == 0 {
                    self.filter_count.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
    }

    /// Instala filtros de bloqueo por defecto (catch-all) en las 4 capas ALE con peso 5.
    /// Excluye el tráfico Loopback local.
    /// Los filtros Permit/Block explícitos tienen peso 12, por lo que siempre tienen prioridad.
    /// Resultado: cualquier app sin regla explícita es bloqueada en el kernel.
    pub fn add_default_deny_filter(&self) -> Result<()> {
        if !self.is_active() {
            return Ok(());
        }

        let mut ids = self.default_deny_filter_ids.lock();
        if !ids.is_empty() {
            // Ya está instalado
            return Ok(());
        }

        let layers = [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        ];

        let filter_name: Vec<u16> = "FIREWALLx Default Deny (Whitelist Mode)\0".encode_utf16().collect();
        let condition = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_FLAGS,
            matchType: FWP_MATCH_FLAGS_NONE_SET,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT32,
                Anonymous: FWP_CONDITION_VALUE0_0 { uint32: FWP_CONDITION_FLAG_IS_LOOPBACK },
            },
        };
        let mut installed = 0;

        // SAFETY: filter y condition viven en la pila durante la iteración de FwpmFilterAdd0.
        unsafe {
            for layer in layers {
                let filter = FWPM_FILTER0 {
                    displayData: FWPM_DISPLAY_DATA0 {
                        name: PWSTR(filter_name.as_ptr() as *mut _),
                        description: PWSTR::null(),
                    },
                    layerKey: layer,
                    subLayerKey: FIREWALLX_SUBLAYER_GUID,
                    providerKey: &FIREWALLX_PROVIDER_GUID as *const _ as *mut _,
                    action: FWPM_ACTION0 {
                        r#type: FWP_ACTION_BLOCK,
                        ..Default::default()
                    },
                    numFilterConditions: 1, // Excluir loopback
                    filterCondition: &condition as *const _ as *mut _,
                    weight: FWP_VALUE0 {
                        r#type: FWP_UINT8,
                        Anonymous: FWP_VALUE0_0 { uint8: 5 }, // Peso 5 < 12 de reglas explícitas
                    },
                    ..Default::default()
                };

                let mut filter_id = 0u64;
                let res = FwpmFilterAdd0(self.engine_handle, &filter, None, Some(&mut filter_id));
                if res == 0 {
                    ids.push(filter_id);
                    self.filter_count.fetch_add(1, Ordering::SeqCst);
                    installed += 1;
                } else {
                    warn!("Fallo al instalar filtro Default-Deny en capa ALE: 0x{:X}", res);
                }
            }
        }

        if installed > 0 {
            info!("[*] Modo Whitelist: Filtro Default-Deny instalado en {} capas ALE (peso 5). Apps sin regla serán BLOQUEADAS.", installed);
        }
        Ok(())
    }

    /// Elimina los filtros catch-all de bloqueo por defecto (vuelve al modo allow-by-default).
    pub fn remove_default_deny_filter(&self) -> Result<()> {
        if !self.is_active() {
            return Ok(());
        }
        let mut ids = self.default_deny_filter_ids.lock();
        for id in ids.drain(..) {
            // SAFETY: engine_handle válido y activo al eliminar filtro Default-Deny por ID.
            unsafe {
                let _ = FwpmFilterDeleteById0(self.engine_handle, id);
            }
        }
        info!("[*] Filtro Default-Deny eliminado. Tráfico sin regla ahora pasa libremente.");
        Ok(())
    }

    /// Elimina todos los filtros de telemetría actualmente activos en el kernel WFP.
    pub fn clear_telemetry_blocks(&self) {
        let old_fids: Vec<u64> = self.telemetry_filter_ids.lock().drain(..).collect();
        self.all_telemetry_fids.lock().clear();
        for fid in old_fids {
            let _ = self.delete_filter(fid);
        }
    }

    /// Clasifica un `filter_id` proveniente de un evento WFP del kernel para saber si pertenece
    /// a Telemetría Win11, Kill Switch, Default-Deny, otra regla de FIREWALLx o a un filtro externo.
    pub fn classify_filter_id(&self, filter_id: u64) -> WfpFilterKind {
        if filter_id == 0 {
            return WfpFilterKind::External;
        }
        if self.all_telemetry_fids.lock().contains(&filter_id) {
            return WfpFilterKind::Telemetry;
        }
        if self.kill_switch_filters.lock().contains(&filter_id) {
            return WfpFilterKind::KillSwitch;
        }
        if self.default_deny_filter_ids.lock().contains(&filter_id) {
            return WfpFilterKind::DefaultDeny;
        }
        if self.rule_filters.lock().values().any(|fids| fids.contains(&filter_id)) {
            return WfpFilterKind::FirewallxRule;
        }
        WfpFilterKind::External
    }

    /// Habilita la recolección de eventos de red en el kernel WFP (Allow + Drop) y suscribe
    /// un canal en tiempo real (0ms, TCP/UDP/ICMP, IPv4/IPv6) para cero escapes de apps y métricas exactas.
    pub fn subscribe_net_events(
        &self,
    ) -> Result<(WfpNetEventSubscription, tokio::sync::mpsc::Receiver<WfpKernelEvent>)> {
        if !self.is_active() || self.engine_handle.is_invalid() {
            anyhow::bail!("Motor WFP inactivo; no es posible suscribirse a eventos de kernel.");
        }

        // 1. Activar recolección de eventos de red en BFE/WFP
        let collect_val = FWP_VALUE0 {
            r#type: FWP_UINT32,
            Anonymous: FWP_VALUE0_0 { uint32: 1 },
        };
        let status_collect = unsafe {
            FwpmEngineSetOption0(self.engine_handle, FWPM_ENGINE_COLLECT_NET_EVENTS, &collect_val)
        };
        if status_collect != 0 {
            warn!(
                "No se pudo habilitar FWPM_ENGINE_COLLECT_NET_EVENTS (0x{:X}); continuando con suscripción.",
                status_collect
            );
        }

        // 2. Activar también eventos CLASSIFY_ALLOW para capturar conexiones TCP/UDP efímeras (<500ms)
        let kw_val = FWP_VALUE0 {
            r#type: FWP_UINT32,
            Anonymous: FWP_VALUE0_0 { uint32: FWPM_NET_EVENT_KEYWORD_CLASSIFY_ALLOW },
        };
        let status_kw = unsafe {
            FwpmEngineSetOption0(
                self.engine_handle,
                FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS,
                &kw_val,
            )
        };
        if status_kw != 0 {
            warn!(
                "No se pudo habilitar FWPM_NET_EVENT_KEYWORD_CLASSIFY_ALLOW (0x{:X}); solo se recibirán eventos DROP.",
                status_kw
            );
        }

        let (tx, rx) = tokio::sync::mpsc::channel::<WfpKernelEvent>(8192);
        let ctx_ptr = Box::into_raw(Box::new(WfpEventCallbackContext { tx }));

        let sub = FWPM_NET_EVENT_SUBSCRIPTION0 {
            enumTemplate: null_mut(),
            flags: 0,
            sessionKey: GUID::default(),
        };
        let mut sub_handle = HANDLE::default();

        // SAFETY: engine_handle es válido; ctx_ptr se mantiene vivo hasta Drop después de FwpmNetEventUnsubscribe0.
        let status_sub = unsafe {
            FwpmNetEventSubscribe4(
                self.engine_handle,
                &sub,
                Some(wfp_net_event_callback),
                Some(ctx_ptr as *const c_void),
                &mut sub_handle,
            )
        };

        if status_sub != 0 {
            // SAFETY: FwpmNetEventSubscribe4 falló, ningún callback se registrará; ctx_ptr provino de Box::into_raw.
            unsafe {
                drop(Box::from_raw(ctx_ptr));
            }
            anyhow::bail!(
                "FwpmNetEventSubscribe4 falló con código 0x{:X}",
                status_sub
            );
        }

        info!("[+] Suscripción a eventos de red del kernel WFP activa (CLASSIFY_ALLOW + CLASSIFY_DROP en tiempo real).");
        Ok((
            WfpNetEventSubscription {
                engine_handle: self.engine_handle,
                sub_handle,
                ctx_ptr,
            },
            rx,
        ))
    }

    pub fn apply_telemetry_blocks(&self, shield: &TelemetryShield) -> usize {
        // Limpiar cualquier conjunto previo de filtros de telemetría antes de aplicar el nuevo perfil
        self.clear_telemetry_blocks();

        if shield.profile == firewallx_telemetry::TelemetryProfile::Off {
            info!("Escudo de Telemetría DESACTIVADO: todos los filtros WFP de telemetría fueron removidos.");
            return 0;
        }
        let (domains_count, cidrs_count, services_count) = shield.get_active_rules_count();
        if self.is_active() {
            let mut installed_telemetry_fids = Vec::new();
            // Bloquear CIDRs (IPv4 e IPv6) de telemetría de Microsoft en WFP
            for (cidr_str, cat, desc) in firewallx_telemetry::TELEMETRY_CIDRS {
                if *cat == firewallx_telemetry::TelemetryCategory::NetworkProbes
                    && shield.profile == firewallx_telemetry::TelemetryProfile::Balanced
                {
                    continue;
                }
                match self.add_ip_or_cidr_block_filter(cidr_str, RuleDirection::Outbound) {
                    Ok(fid) if fid > 0 => {
                        installed_telemetry_fids.push(fid);
                        tracing::debug!("Escudo WFP: Bloqueada IP/CIDR de telemetria {} ({})", cidr_str, desc);
                    }
                    Ok(_) => {}
                    Err(e) => {
                        warn!("No se pudo inyectar IP/CIDR de telemetria {} en WFP: {}", cidr_str, e);
                    }
                }
            }

            // ALTO-01: Bloquear IPs completas de resolvers DNS/DoH solo en modo StrictIsolated.
            // En modo Balanced/Aggressive NO se bloquean las IPs completas (8.8.8.8, 1.1.1.1, 9.9.9.9)
            // en capa de transporte porque cortaría el DNS estándar (UDP/TCP 53) y el ping (ICMP).
            if shield.profile == firewallx_telemetry::TelemetryProfile::StrictIsolated {
                for &doh_ip in firewallx_telemetry::DOH_RESOLVER_IPS {
                    match self.add_ip_block_filter(doh_ip, RuleDirection::Outbound) {
                        Ok(fid) if fid > 0 => {
                            installed_telemetry_fids.push(fid);
                            tracing::debug!("Escudo WFP: Bloqueado resolver DoH {}", doh_ip);
                        }
                        Ok(_) => {}
                        Err(e) => {
                            warn!("No se pudo bloquear resolver DoH {} en WFP: {}", doh_ip, e);
                        }
                    }
                }
            }

            // Indexar todos los sub-filtros de telemetría para identificación O(1) en eventos del kernel
            {
                let rule_map = self.rule_filters.lock();
                let mut all_tel = self.all_telemetry_fids.lock();
                all_tel.clear();
                for &primary_fid in &installed_telemetry_fids {
                    all_tel.insert(primary_fid);
                    if let Some(sub_fids) = rule_map.get(&primary_fid) {
                        for &sf in sub_fids {
                            all_tel.insert(sf);
                        }
                    }
                }
            }

            *self.telemetry_filter_ids.lock() = installed_telemetry_fids;
        }
        info!("Escudo de Telemetria aplicado en WFP: {} dominios/DoH, {} rangos CIDR/IPs-DoH, {} Service SIDs.", domains_count, cidrs_count, services_count);
        domains_count + cidrs_count + services_count
    }
}

impl Drop for WfpEngine {
    fn drop(&mut self) {
        if self.is_active() && !self.engine_handle.is_invalid() {
            // SAFETY: engine_handle válido y exclusivo en Drop para cerrar la sesión WFP.
            unsafe {
                let _ = FwpmEngineClose0(self.engine_handle);
            }
            info!("Sesion WFP cerrada limpiamente");
        }
    }
}
unsafe impl Send for WfpEngine {}
unsafe impl Sync for WfpEngine {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_translate_nt_device_path_longest_prefix_first() {
        let map = vec![
            (r"\device\harddiskvolume10".to_string(), "D:".to_string()),
            (r"\device\harddiskvolume1".to_string(), "C:".to_string()),
        ];
        assert_eq!(
            translate_nt_path_with_map(r"\Device\HarddiskVolume10\Tools\app.exe", &map),
            r"D:\Tools\app.exe"
        );
        assert_eq!(
            translate_nt_path_with_map(r"\device\harddiskvolume1\Windows\System32\curl.exe", &map),
            r"C:\Windows\System32\curl.exe"
        );
        // No debe hacer match parcial si el prefijo no termina en '\'
        assert_eq!(
            translate_nt_path_with_map(r"\device\harddiskvolume12\foo.exe", &map),
            r"\device\harddiskvolume12\foo.exe"
        );
    }

    #[test]
    fn test_clean_win32_path_and_nt_app_id_fallback() {
        assert_eq!(clean_win32_path(r#" "\\?\C:/Program Files/App/app.exe" "#), r"C:\Program Files\App\app.exe");

        let map = vec![
            (r"\device\harddiskvolume4".to_string(), "D:".to_string()),
            (r"\device\harddiskvolume3".to_string(), "C:".to_string()),
        ];

        let bytes = win32_path_to_nt_app_id_bytes_with_map(r"D:\Opera\140.0\opera.exe", &map)
            .expect("Debe convertir ruta Win32 a NT AppId bytes");
        let units: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        assert_eq!(units.last(), Some(&0));
        let decoded = String::from_utf16_lossy(&units[..units.len() - 1]);
        assert_eq!(decoded, r"\device\harddiskvolume4\opera\140.0\opera.exe");

        // Ruta relativa o nombre suelto debe ser rechazado
        assert!(win32_path_to_nt_app_id_bytes_with_map("opera.exe", &map).is_none());
    }
}

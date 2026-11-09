use std::collections::HashMap;
use std::ffi::c_void;
use std::net::IpAddr;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use anyhow::Result;
use tracing::{info, warn};
use windows::core::{GUID, PWSTR, PCWSTR};
use windows::Win32::Foundation::{HANDLE, HMODULE};
use windows::Win32::System::LibraryLoader::{LoadLibraryW, GetProcAddress};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use firewallx_ipc::RuleDirection;
use firewallx_telemetry::TelemetryShield;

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
    /// Mapeo de filter_id principal -> todos los filter_ids asociados (a través de múltiples capas ALE/transporte).
    rule_filters: parking_lot::Mutex<HashMap<u64, Vec<u64>>>,
}

impl WfpEngine {
    pub fn new() -> Result<Self> {
        let mut handle = HANDLE::default();
        let session = FWPM_SESSION0 {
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
                rule_filters: parking_lot::Mutex::new(HashMap::new()),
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
            rule_filters: parking_lot::Mutex::new(HashMap::new()),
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

        // Mapeo riguroso de capas y campo de puerto:
        // En conexiones Inbound (ej. SMB 445, NetBIOS 135), el atacante apunta a nuestro PUERTO LOCAL.
        // En conexiones Outbound (ej. DoT 853), nosotros conectamos al PUERTO REMOTO del servidor.
        let layer_configs: Vec<(GUID, GUID)> = match direction {
            RuleDirection::Inbound => vec![
                (FWPM_LAYER_INBOUND_TRANSPORT_V4, FWPM_CONDITION_IP_LOCAL_PORT),
                (FWPM_LAYER_INBOUND_TRANSPORT_V6, FWPM_CONDITION_IP_LOCAL_PORT),
            ],
            RuleDirection::Outbound => vec![
                (FWPM_LAYER_OUTBOUND_TRANSPORT_V4, FWPM_CONDITION_IP_REMOTE_PORT),
                (FWPM_LAYER_OUTBOUND_TRANSPORT_V6, FWPM_CONDITION_IP_REMOTE_PORT),
            ],
            RuleDirection::Both => vec![
                (FWPM_LAYER_INBOUND_TRANSPORT_V4, FWPM_CONDITION_IP_LOCAL_PORT),
                (FWPM_LAYER_OUTBOUND_TRANSPORT_V4, FWPM_CONDITION_IP_REMOTE_PORT),
                (FWPM_LAYER_INBOUND_TRANSPORT_V6, FWPM_CONDITION_IP_LOCAL_PORT),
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
                action: FWPM_ACTION0 {
                    r#type: FWP_ACTION_BLOCK,
                    ..Default::default()
                },
                numFilterConditions: 1,
                filterCondition: &condition as *const _ as *mut _,
                weight: FWP_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_VALUE0_0 { uint8: 15 }, // Peso 15: Máxima prioridad para reglas explícitas de usuario
                },
                ..Default::default()
            };

            let mut filter_id = 0u64;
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
                        all_fids.push(fid);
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
                        action: FWPM_ACTION0 {
                            r#type: FWP_ACTION_BLOCK,
                            ..Default::default()
                        },
                        numFilterConditions: 1,
                        filterCondition: &condition as *const _ as *mut _,
                        weight: FWP_VALUE0 {
                            r#type: FWP_UINT8,
                            Anonymous: FWP_VALUE0_0 { uint8: 15 },
                        },
                        ..Default::default()
                    };

                    let mut filter_id = 0u64;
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
                        action: FWPM_ACTION0 {
                            r#type: FWP_ACTION_BLOCK,
                            ..Default::default()
                        },
                        numFilterConditions: 1,
                        filterCondition: &condition as *const _ as *mut _,
                        weight: FWP_VALUE0 {
                            r#type: FWP_UINT8,
                            Anonymous: FWP_VALUE0_0 { uint8: 15 },
                        },
                        ..Default::default()
                    };

                    let mut filter_id = 0u64;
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
        let ids_to_delete = {
            let mut map = self.rule_filters.lock();
            map.remove(&filter_id).unwrap_or_else(|| vec![filter_id])
        };
        for id in ids_to_delete {
            unsafe {
                let res = FwpmFilterDeleteById0(self.engine_handle, id);
                if res != 0 {
                    warn!("Aviso al eliminar filtro WFP ID {}: 0x{:X}", id, res);
                }
            }
        }
        Ok(())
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
                        action: FWPM_ACTION0 {
                            r#type: FWP_ACTION_BLOCK,
                            ..Default::default()
                        },
                        numFilterConditions: 1,
                        filterCondition: &condition as *const _ as *mut _,
                        weight: FWP_VALUE0 {
                            r#type: FWP_UINT8,
                            Anonymous: FWP_VALUE0_0 { uint8: 15 },
                        },
                        ..Default::default()
                    };

                    let mut filter_id = 0u64;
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
                        action: FWPM_ACTION0 {
                            r#type: FWP_ACTION_BLOCK,
                            ..Default::default()
                        },
                        numFilterConditions: 1,
                        filterCondition: &condition as *const _ as *mut _,
                        weight: FWP_VALUE0 {
                            r#type: FWP_UINT8,
                            Anonymous: FWP_VALUE0_0 { uint8: 15 },
                        },
                        ..Default::default()
                    };

                    let mut filter_id = 0u64;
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

    pub fn add_app_block_filter(&self, exe_path: &str) -> Result<u64> {
        if !self.is_active() {
            return Ok(self.filter_count.fetch_add(1, Ordering::SeqCst));
        }

        let wide_path: Vec<u16> = exe_path.encode_utf16().chain(std::iter::once(0)).collect();
        let mut app_id_blob: *mut FWP_BYTE_BLOB = null_mut();

        unsafe {
            let res = FwpmGetAppIdFromFileName0(PCWSTR(wide_path.as_ptr()), &mut app_id_blob);
            if res != 0 || app_id_blob.is_null() {
                warn!("No se pudo obtener AppId WFP para {}: 0x{:X}", exe_path, res);
                return Ok(0);
            }

            let filter_name: Vec<u16> = format!("FIREWALLx Block App {}\0", exe_path).encode_utf16().collect();
            let condition = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_id_blob },
                },
            };

            let layers = [
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            ];
            let mut installed_fids = Vec::new();

            for layer in layers {
                let filter = FWPM_FILTER0 {
                    displayData: FWPM_DISPLAY_DATA0 {
                        name: PWSTR(filter_name.as_ptr() as *mut _),
                        description: PWSTR::null(),
                    },
                    layerKey: layer,
                    subLayerKey: FIREWALLX_SUBLAYER_GUID,
                    action: FWPM_ACTION0 {
                        r#type: FWP_ACTION_BLOCK,
                        ..Default::default()
                    },
                    numFilterConditions: 1,
                    filterCondition: &condition as *const _ as *mut _,
                    weight: FWP_VALUE0 {
                        r#type: FWP_UINT8,
                        Anonymous: FWP_VALUE0_0 { uint8: 15 },
                    },
                    ..Default::default()
                };

                let mut fid = 0u64;
                let add_res = FwpmFilterAdd0(self.engine_handle, &filter, None, Some(&mut fid));
                if add_res == 0 {
                    installed_fids.push(fid);
                    self.filter_count.fetch_add(1, Ordering::SeqCst);
                }
            }

            FwpmFreeMemory0(&mut (app_id_blob as *mut c_void));
            let primary_id = installed_fids.first().copied().unwrap_or(0);
            if primary_id > 0 {
                self.rule_filters.lock().insert(primary_id, installed_fids);
            }
            info!("Filtro WFP creado: Aplicacion bloqueada en kernel {} (ID: {})", exe_path, primary_id);
            Ok(primary_id)
        }
    }

    /// Permite explícitamente el tráfico de una aplicación en kernel WFP a nivel de capa ALE.
    pub fn add_app_permit_filter(&self, exe_path: &str) -> Result<u64> {
        if !self.is_active() {
            return Ok(self.filter_count.fetch_add(1, Ordering::SeqCst));
        }

        let wide_path: Vec<u16> = exe_path.encode_utf16().chain(std::iter::once(0)).collect();
        let mut app_id_blob: *mut FWP_BYTE_BLOB = null_mut();

        unsafe {
            let res = FwpmGetAppIdFromFileName0(PCWSTR(wide_path.as_ptr()), &mut app_id_blob);
            if res != 0 || app_id_blob.is_null() {
                warn!("No se pudo obtener AppId WFP para {}: 0x{:X}", exe_path, res);
                return Ok(0);
            }

            let filter_name: Vec<u16> = format!("FIREWALLx Allow App {}\0", exe_path).encode_utf16().collect();
            let condition = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_id_blob },
                },
            };

            let layers = [
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            ];
            let mut installed_fids = Vec::new();

            for layer in layers {
                let filter = FWPM_FILTER0 {
                    displayData: FWPM_DISPLAY_DATA0 {
                        name: PWSTR(filter_name.as_ptr() as *mut _),
                        description: PWSTR::null(),
                    },
                    layerKey: layer,
                    subLayerKey: FIREWALLX_SUBLAYER_GUID,
                    action: FWPM_ACTION0 {
                        r#type: FWP_ACTION_PERMIT,
                        ..Default::default()
                    },
                    numFilterConditions: 1,
                    filterCondition: &condition as *const _ as *mut _,
                    weight: FWP_VALUE0 {
                        r#type: FWP_UINT8,
                        Anonymous: FWP_VALUE0_0 { uint8: 15 },
                    },
                    ..Default::default()
                };

                let mut fid = 0u64;
                let add_res = FwpmFilterAdd0(self.engine_handle, &filter, None, Some(&mut fid));
                if add_res == 0 {
                    installed_fids.push(fid);
                    self.filter_count.fetch_add(1, Ordering::SeqCst);
                } else {
                    warn!("Fallo al agregar filtro Permit WFP para {} en capa: 0x{:X}", exe_path, add_res);
                }
            }

            FwpmFreeMemory0(&mut (app_id_blob as *mut c_void));
            let primary_id = installed_fids.first().copied().unwrap_or(0);
            if primary_id > 0 {
                self.rule_filters.lock().insert(primary_id, installed_fids);
            }
            info!("Filtro WFP creado: Aplicacion permitida en kernel {} (ID: {})", exe_path, primary_id);
            Ok(primary_id)
        }
    }

    /// Permite el tráfico de una aplicación en kernel WFP ÚNICAMENTE si transita a través de una interfaz de tipo virtual o túnel (VPN: WireGuard, OpenVPN, TUN/TAP, PPP).
    pub fn add_app_permit_vpn_only_filter(&self, exe_path: &str) -> Result<u64> {
        if !self.is_active() {
            return Ok(self.filter_count.fetch_add(1, Ordering::SeqCst));
        }

        let wide_path: Vec<u16> = exe_path.encode_utf16().chain(std::iter::once(0)).collect();
        let mut app_id_blob: *mut FWP_BYTE_BLOB = null_mut();

        unsafe {
            let res = FwpmGetAppIdFromFileName0(PCWSTR(wide_path.as_ptr()), &mut app_id_blob);
            if res != 0 || app_id_blob.is_null() {
                warn!("No se pudo obtener AppId WFP para {}: 0x{:X}", exe_path, res);
                return Ok(0);
            }

            let filter_name: Vec<u16> = format!("FIREWALLx Allow App VPN-Only {}\0", exe_path).encode_utf16().collect();
            
            let cond_app = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_id_blob },
                },
            };

            // IF_TYPE_PROP_VIRTUAL (53) | IF_TYPE_TUNNEL (131) | IF_TYPE_PPP (23)
            let cond_iface_virtual = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_INTERFACE_TYPE,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT32,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint32: 53 },
                },
            };

            let cond_iface_tunnel = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_INTERFACE_TYPE,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT32,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint32: 131 },
                },
            };

            let cond_iface_ppp = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_INTERFACE_TYPE,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT32,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint32: 23 },
                },
            };

            let layers = [
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            ];
            let mut installed_fids = Vec::new();

            for layer in layers {
                for cond_iface in [&cond_iface_virtual, &cond_iface_tunnel, &cond_iface_ppp] {
                    let conditions = [cond_app, *cond_iface];
                    let filter = FWPM_FILTER0 {
                        displayData: FWPM_DISPLAY_DATA0 {
                            name: PWSTR(filter_name.as_ptr() as *mut _),
                            description: PWSTR::null(),
                        },
                        layerKey: layer,
                        subLayerKey: FIREWALLX_SUBLAYER_GUID,
                        action: FWPM_ACTION0 {
                            r#type: FWP_ACTION_PERMIT,
                            ..Default::default()
                        },
                        numFilterConditions: conditions.len() as u32,
                        filterCondition: conditions.as_ptr() as *mut _,
                        weight: FWP_VALUE0 {
                            r#type: FWP_UINT8,
                            Anonymous: FWP_VALUE0_0 { uint8: 15 },
                        },
                        ..Default::default()
                    };

                    let mut fid = 0u64;
                    let add_res = FwpmFilterAdd0(self.engine_handle, &filter, None, Some(&mut fid));
                    if add_res == 0 {
                        installed_fids.push(fid);
                        self.filter_count.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }

            FwpmFreeMemory0(&mut (app_id_blob as *mut c_void));
            let primary_id = installed_fids.first().copied().unwrap_or(0);
            if primary_id > 0 {
                self.rule_filters.lock().insert(primary_id, installed_fids);
            }
            info!("Filtro WFP creado: Aplicacion permitida EXCLUSIVAMENTE POR VPN {} (ID: {})", exe_path, primary_id);
            Ok(primary_id)
        }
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
            r"System32\smss.exe",
            r"System32\csrss.exe",
            r"System32\wininit.exe",
            r"System32\spoolsv.exe",
            r"System32\winlogon.exe",
            r"System32\RuntimeBroker.exe",
            r"explorer.exe",
            r"System32\SearchIndexer.exe",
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

        unsafe {
            for layer in layers {
                let filter = FWPM_FILTER0 {
                    displayData: FWPM_DISPLAY_DATA0 {
                        name: PWSTR(filter_name.as_ptr() as *mut _),
                        description: PWSTR::null(),
                    },
                    layerKey: layer,
                    subLayerKey: FIREWALLX_SUBLAYER_GUID,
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
            unsafe {
                let _ = FwpmFilterDeleteById0(self.engine_handle, id);
            }
        }
        info!("[*] Filtro Default-Deny eliminado. Tráfico sin regla ahora pasa libremente.");
        Ok(())
    }

    pub fn apply_telemetry_blocks(&self, shield: &TelemetryShield) -> usize {
        let (domains_count, cidrs_count, services_count) = shield.get_active_rules_count();
        if self.is_active() {
            // Bloquear CIDRs (IPv4 e IPv6) de telemetría en WFP
            for (cidr_str, _cat, desc) in firewallx_telemetry::TELEMETRY_CIDRS {
                if let Err(e) = self.add_ip_or_cidr_block_filter(cidr_str, RuleDirection::Outbound) {
                    warn!("No se pudo inyectar IP/CIDR de telemetria {} en WFP: {}", cidr_str, e);
                } else {
                    tracing::debug!("Escudo WFP: Bloqueada IP/CIDR de telemetria {} ({})", cidr_str, desc);
                }
            }

            // ALTO-01: Bloquear IPs de resolvers DoH (IPv4 e IPv6 dual-stack) en WFP
            // Bloqueamos la IP completa para prevenir evasión DoH (puerto 443)
            for &doh_ip in firewallx_telemetry::DOH_RESOLVER_IPS {
                if let Err(e) = self.add_ip_block_filter(doh_ip, RuleDirection::Outbound) {
                    warn!("No se pudo bloquear resolver DoH {} en WFP: {}", doh_ip, e);
                } else {
                    tracing::debug!("Escudo WFP: Bloqueado resolver DoH {}", doh_ip);
                }
            }
        }
        info!("Escudo de Telemetria aplicado en WFP: {} dominios/DoH, {} rangos CIDR/IPs-DoH, {} Service SIDs.", domains_count, cidrs_count, services_count);
        domains_count + cidrs_count + services_count
    }
}

impl Drop for WfpEngine {
    fn drop(&mut self) {
        if self.is_active() && !self.engine_handle.is_invalid() {
            unsafe {
                let _ = FwpmEngineClose0(self.engine_handle);
            }
            info!("Sesion WFP cerrada limpiamente");
        }
    }
}
unsafe impl Send for WfpEngine {}
unsafe impl Sync for WfpEngine {}

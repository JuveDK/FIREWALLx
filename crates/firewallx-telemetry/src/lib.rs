use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::str::FromStr;
use ipnet::IpNet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[derive(Default)]
pub enum TelemetryProfile {
    Off,
    #[default]
    Balanced,       // Bloquea recolección, Watson, DiagTrack, pero permite NCSI básico para indicador de red
    Aggressive,     // Bloquea todo lo anterior + NCSI + Cortana/Copilot + Telemetría de Edge
    StrictIsolated, // Bloqueo total de cualquier endpoint de Microsoft que no sea regla de usuario
}


impl std::fmt::Display for TelemetryProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TelemetryProfile::Off => write!(f, "Desactivado"),
            TelemetryProfile::Balanced => write!(f, "Balanceado (Recomendado)"),
            TelemetryProfile::Aggressive => write!(f, "Agresivo"),
            TelemetryProfile::StrictIsolated => write!(f, "Aislamiento Total"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TelemetryCategory {
    Diagnostics,
    Telemetry,
    CrashReports,
    CortanaCopilot,
    Advertising,
    NetworkProbes,
    EdgeTelemetry,
}

impl std::fmt::Display for TelemetryCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TelemetryCategory::Diagnostics => write!(f, "Diagnósticos"),
            TelemetryCategory::Telemetry => write!(f, "Telemetría"),
            TelemetryCategory::CrashReports => write!(f, "Reportes de Error (Watson)"),
            TelemetryCategory::CortanaCopilot => write!(f, "Cortana / Copilot AI"),
            TelemetryCategory::Advertising => write!(f, "Publicidad y Sugerencias"),
            TelemetryCategory::NetworkProbes => write!(f, "Sondas de Red (NCSI)"),
            TelemetryCategory::EdgeTelemetry => write!(f, "Telemetría de Edge"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryServiceInfo {
    pub service_name: &'static str,
    pub service_sid: &'static str,
    pub category: TelemetryCategory,
    pub description: &'static str,
}

pub static TELEMETRY_SERVICES: &[TelemetryServiceInfo] = &[
    TelemetryServiceInfo {
        service_name: "DiagTrack",
        service_sid: r"NT SERVICE\DiagTrack",
        category: TelemetryCategory::Diagnostics,
        description: "Connected User Experiences and Telemetry",
    },
    TelemetryServiceInfo {
        service_name: "dmwappushservice",
        service_sid: r"NT SERVICE\dmwappushservice",
        category: TelemetryCategory::Telemetry,
        description: "WAP Push Message Routing Service (Data Ingestion)",
    },
    TelemetryServiceInfo {
        service_name: "WerSvc",
        service_sid: r"NT SERVICE\WerSvc",
        category: TelemetryCategory::CrashReports,
        description: "Windows Error Reporting Service (Watson)",
    },
    TelemetryServiceInfo {
        service_name: "PcaSvc",
        service_sid: r"NT SERVICE\PcaSvc",
        category: TelemetryCategory::Diagnostics,
        description: "Program Compatibility Assistant Diagnostic Service",
    },
    TelemetryServiceInfo {
        service_name: "RetailDemo",
        service_sid: r"NT SERVICE\RetailDemo",
        category: TelemetryCategory::Advertising,
        description: "Windows Retail Demo Tracking Service",
    },
];

pub static TELEMETRY_DOMAINS: &[(&str, TelemetryCategory, &str)] = &[
    // Telemetría Central y Recolección de Eventos
    ("v10.events.data.microsoft.com", TelemetryCategory::Telemetry, "Microsoft Event Telemetry Collector V10"),
    ("v20.events.data.microsoft.com", TelemetryCategory::Telemetry, "Microsoft Event Telemetry Collector V20"),
    ("telemetry.microsoft.com", TelemetryCategory::Telemetry, "Direct Windows Telemetry Endpoint"),
    ("settings-win.data.microsoft.com", TelemetryCategory::Diagnostics, "Windows Settings Sync Telemetry"),
    ("v10.vortex-win.data.microsoft.com", TelemetryCategory::Telemetry, "Vortex Telemetry Ingestion Cluster"),
    ("v20.vortex-win.data.microsoft.com", TelemetryCategory::Telemetry, "Vortex Telemetry Ingestion Cluster V2"),
    ("activity.windows.com", TelemetryCategory::Telemetry, "Windows Timeline & User Activity History"),
    ("self.events.data.microsoft.com", TelemetryCategory::Telemetry, "Microsoft Self-Events Data Pipeline"),
    ("sqm.telemetry.microsoft.com", TelemetryCategory::Telemetry, "Software Quality Metrics Pipeline"),
    ("telecommand.telemetry.microsoft.com", TelemetryCategory::Telemetry, "Windows Telecommand Ingestion"),
    ("df.telemetry.microsoft.com", TelemetryCategory::Diagnostics, "Diagnostic Feedback Endpoint"),
    ("cs11.wpc.v0cdn.net", TelemetryCategory::Telemetry, "Telemetry CDN Ingestion Pipeline"),

    // Reportes de Caídas y Errores (Watson)
    ("watson.telemetry.microsoft.com", TelemetryCategory::CrashReports, "Windows Watson Crash Reporting"),
    ("watson.ppe.telemetry.microsoft.com", TelemetryCategory::CrashReports, "Watson Pre-Production Error Reporting"),
    ("oca.telemetry.microsoft.com", TelemetryCategory::CrashReports, "Online Crash Analysis Sink"),
    ("reports.wes.df.telemetry.microsoft.com", TelemetryCategory::CrashReports, "Watson Error Reporting Sink"),

    // DiagTrack
    ("diagtrack-pa-sink.cloudapp.net", TelemetryCategory::Diagnostics, "DiagTrack Cloud Ingestion Sink"),

    // Cortana y Copilot AI
    ("cortana.ai", TelemetryCategory::CortanaCopilot, "Cortana Voice & Cloud Telemetry"),
    ("copilot.microsoft.com", TelemetryCategory::CortanaCopilot, "Copilot Background Cloud Telemetry"),

    // Publicidad, Sugerencias y Noticias
    ("arc.msn.com", TelemetryCategory::Advertising, "Windows Spotlight & Lock Screen Telemetry"),
    ("activity.windows.com", TelemetryCategory::Telemetry, "Windows Timeline & User Activity Tracking"),
    ("wns.windows.com", TelemetryCategory::Diagnostics, "Windows Notification Service Telemetry"),

    // Sondas de Red (NCSI)
    ("msftconnecttest.com", TelemetryCategory::NetworkProbes, "NCSI Network Connectivity Probe"),
    ("ipv6.msftconnecttest.com", TelemetryCategory::NetworkProbes, "NCSI IPv6 Connectivity Probe"),
    ("msftncsi.com", TelemetryCategory::NetworkProbes, "Legacy NCSI Network Probe"),

    // Telemetría de Edge y Búsqueda
    ("browser.events.data.msn.com", TelemetryCategory::EdgeTelemetry, "Microsoft Edge Diagnostic Telemetry"),
    ("edge.activity.windows.com", TelemetryCategory::EdgeTelemetry, "Edge Browser Activity Sync"),
];

pub static TELEMETRY_CIDRS: &[(&str, TelemetryCategory, &str)] = &[
    // Bloques IPv4
    ("13.107.4.50/32", TelemetryCategory::Telemetry, "Microsoft Vortex Telemetry Anycast"),
    ("13.107.5.50/32", TelemetryCategory::Telemetry, "Microsoft Vortex Telemetry Anycast"),
    ("20.190.128.0/18", TelemetryCategory::Telemetry, "Azure Telemetry & Diagnostic Ingestion"),
    ("40.76.0.0/14", TelemetryCategory::Diagnostics, "Microsoft Cloud Diagnostics Data Pool"),
    ("52.178.0.0/15", TelemetryCategory::Telemetry, "Azure Telemetry Regional Pipelines"),
    ("65.55.0.0/16", TelemetryCategory::CrashReports, "Legacy Watson & Telemetry Pool"),
    ("157.56.0.0/14", TelemetryCategory::Telemetry, "Microsoft Telemetry Data Sinks"),
    ("204.79.197.200/32", TelemetryCategory::Telemetry, "Telemetry Anycast IP"),

    // Bloques IPv6
    ("2a01:111:2003::/48", TelemetryCategory::Telemetry, "Microsoft Azure Telemetry IPv6 Cluster"),
    ("2620:1ec:c11::/48", TelemetryCategory::Telemetry, "Microsoft Vortex Anycast IPv6"),
];

/// ALTO-01: Catálogo de dominios de resolvers DNS-over-HTTPS (DoH) conocidos.
/// El puerto 443 no puede ser bloqueado globalmente, pero estos dominios/IPs
/// específicos se usan para evadir el filtrado DNS tradicional.
pub static DOH_RESOLVER_DOMAINS: &[&str] = &[
    // Google Public DNS
    "dns.google",
    "dns64.dns.google",
    // Cloudflare
    "cloudflare-dns.com",
    "1dot1dot1dot1.cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    // Quad9
    "dns.quad9.net",
    "dns10.quad9.net",
    "dns11.quad9.net",
    // OpenDNS / Cisco
    "doh.opendns.com",
    "doh.familyshield.opendns.com",
    // AdGuard
    "dns.adguard.com",
    "dns-family.adguard.com",
    "dns-unfiltered.adguard.com",
    // NextDNS
    "dns.nextdns.io",
    // CleanBrowsing
    "doh.cleanbrowsing.org",
    // Comodo
    "doh.comodo.com",
    // Alibaba
    "dns.alidns.com",
];

/// IPs concretas de resolvers DoH más comunes (se bloquean en WFP directamente).
pub static DOH_RESOLVER_IPS: &[&str] = &[
    // Google
    "8.8.8.8",
    "8.8.4.4",
    "2001:4860:4860::8888",
    "2001:4860:4860::8844",
    // Cloudflare
    "1.1.1.1",
    "1.0.0.1",
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
    // Quad9
    "9.9.9.9",
    "149.112.112.112",
    "2620:fe::fe",
    "2620:fe::9",
    // OpenDNS
    "208.67.222.222",
    "208.67.220.220",
    "2620:119:35::35",
    "2620:119:53::53",
    // AdGuard
    "94.140.14.14",
    "94.140.15.15",
    "2a10:50c0::ad1:ff",
    "2a10:50c0::ad2:ff",
    // NextDNS
    "45.90.28.0",
    "45.90.30.0",
];

pub struct TelemetryShield {
    pub profile: TelemetryProfile,
    parsed_cidrs: Vec<(IpNet, TelemetryCategory, &'static str)>,
    parsed_doh_ips: Vec<IpAddr>,
}

#[inline]
fn domain_matches_suffix(clean_domain: &str, suffix: &str) -> bool {
    if clean_domain == suffix {
        return true;
    }
    clean_domain.len() > suffix.len()
        && clean_domain.ends_with(suffix)
        && clean_domain.as_bytes()[clean_domain.len() - suffix.len() - 1] == b'.'
}

impl TelemetryShield {
    pub fn new(profile: TelemetryProfile) -> Self {
        let mut parsed_cidrs = Vec::with_capacity(TELEMETRY_CIDRS.len());
        for (cidr_str, cat, desc) in TELEMETRY_CIDRS {
            if let Ok(net) = IpNet::from_str(cidr_str) {
                parsed_cidrs.push((net, *cat, *desc));
            }
        }
        let mut parsed_doh_ips = Vec::with_capacity(DOH_RESOLVER_IPS.len());
        for &ip_str in DOH_RESOLVER_IPS {
            if let Ok(ip) = IpAddr::from_str(ip_str) {
                parsed_doh_ips.push(ip);
            }
        }
        Self {
            profile,
            parsed_cidrs,
            parsed_doh_ips,
        }
    }

    pub fn set_profile(&mut self, profile: TelemetryProfile) {
        self.profile = profile;
    }

    fn is_doh_domain_blocked_clean(&self, clean: &str) -> Option<&'static str> {
        for &doh_domain in DOH_RESOLVER_DOMAINS {
            if domain_matches_suffix(clean, doh_domain) {
                return Some("DNS-over-HTTPS Resolver (Evasión de Filtrado DNS)");
            }
        }
        None
    }

    pub fn is_domain_blocked(&self, domain: &str) -> Option<(&'static str, TelemetryCategory)> {
        if self.profile == TelemetryProfile::Off {
            return None;
        }

        let clean_domain = domain.trim().trim_end_matches('.').to_lowercase();

        for (tel_domain, cat, desc) in TELEMETRY_DOMAINS {
            if *cat == TelemetryCategory::NetworkProbes && self.profile == TelemetryProfile::Balanced {
                // En modo Balanceado mantenemos NCSI para que el ícono de internet de la barra de tareas no muestre advertencia
                continue;
            }
            if domain_matches_suffix(&clean_domain, tel_domain) {
                return Some((*desc, *cat));
            }
        }

        // ALTO-01: Verificar si el dominio es un resolver DoH (evasión de filtrado DNS)
        // Se bloquea en todos los perfiles excepto Off, para evitar bypass del escudo
        if let Some(reason) = self.is_doh_domain_blocked_clean(&clean_domain) {
            return Some((reason, TelemetryCategory::Telemetry));
        }

        None
    }

    /// ALTO-01: Comprueba si un dominio es un resolver DoH conocido.
    pub fn is_doh_domain_blocked(&self, domain: &str) -> Option<&'static str> {
        if self.profile == TelemetryProfile::Off {
            return None;
        }
        let clean = domain.trim().trim_end_matches('.').to_lowercase();
        self.is_doh_domain_blocked_clean(&clean)
    }

    pub fn is_ip_blocked(&self, ip: &IpAddr) -> Option<(&'static str, TelemetryCategory)> {
        if self.profile == TelemetryProfile::Off {
            return None;
        }

        for (net, cat, desc) in &self.parsed_cidrs {
            if *cat == TelemetryCategory::NetworkProbes && self.profile == TelemetryProfile::Balanced {
                continue;
            }
            if net.contains(ip) {
                return Some((*desc, *cat));
            }
        }

        // ALTO-01: Verificar si la IP es un resolver DNS/DoH público.
        // Solo se bloquea por IP completa en el perfil StrictIsolated; en Balanced/Aggressive
        // el bloqueo de DoH se realiza por SNI/dominio (DOH_RESOLVER_DOMAINS) y TCP 853 (DoT),
        // preservando el funcionamiento de DNS estándar (UDP/TCP 53) e ICMP hacia 8.8.8.8 / 1.1.1.1.
        if self.profile == TelemetryProfile::StrictIsolated && self.parsed_doh_ips.contains(ip) {
            return Some(("DNS-over-HTTPS Resolver IP (Aislamiento Estricto)", TelemetryCategory::Telemetry));
        }

        None
    }

    pub fn is_service_blocked(&self, service_sid: &str) -> Option<&TelemetryServiceInfo> {
        if self.profile == TelemetryProfile::Off {
            return None;
        }

        let clean_sid = service_sid.trim();
        TELEMETRY_SERVICES.iter().find(|&service| {
            clean_sid.eq_ignore_ascii_case(service.service_sid)
                || clean_sid.eq_ignore_ascii_case(service.service_name)
        })
    }

    pub fn get_active_rules_count(&self) -> (usize, usize, usize) {
        if self.profile == TelemetryProfile::Off {
            return (0, 0, 0);
        }
        let domain_count = TELEMETRY_DOMAINS.len() + DOH_RESOLVER_DOMAINS.len();
        let cidr_count = if self.profile == TelemetryProfile::StrictIsolated {
            self.parsed_cidrs.len() + DOH_RESOLVER_IPS.len()
        } else {
            self.parsed_cidrs.len()
        };
        let service_count = TELEMETRY_SERVICES.len();
        (domain_count, cidr_count, service_count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_telemetry_domain_exact_match() {
        let shield = TelemetryShield::new(TelemetryProfile::Balanced);
        let result = shield.is_domain_blocked("v10.events.data.microsoft.com");
        assert!(result.is_some());
        let (desc, cat) = result.unwrap();
        assert_eq!(cat, TelemetryCategory::Telemetry);
        assert!(desc.contains("V10"));
    }

    #[test]
    fn test_telemetry_domain_subdomain_match() {
        let shield = TelemetryShield::new(TelemetryProfile::Balanced);
        assert!(shield.is_domain_blocked("sub.telemetry.microsoft.com").is_some());
        assert!(shield.is_domain_blocked("watson.telemetry.microsoft.com").is_some());
    }

    #[test]
    fn test_clean_domain_not_blocked() {
        let shield = TelemetryShield::new(TelemetryProfile::Balanced);
        assert!(shield.is_domain_blocked("google.com").is_none());
        assert!(shield.is_domain_blocked("github.com").is_none());
    }

    #[test]
    fn test_ipv4_telemetry_blocked() {
        let shield = TelemetryShield::new(TelemetryProfile::Balanced);
        let ip: IpAddr = "13.107.4.50".parse().unwrap();
        assert!(shield.is_ip_blocked(&ip).is_some());

        // En perfil Balanced, 8.8.8.8 NO se bloquea por IP completa para no romper UDP 53 ni ping
        let doh_ip: IpAddr = "8.8.8.8".parse().unwrap();
        assert!(shield.is_ip_blocked(&doh_ip).is_none());
        // Pero el dominio DoH sí está bloqueado en Balanced
        assert!(shield.is_domain_blocked("dns.google").is_some());

        // En perfil StrictIsolated, 8.8.8.8 sí se bloquea también por IP
        let strict_shield = TelemetryShield::new(TelemetryProfile::StrictIsolated);
        assert!(strict_shield.is_ip_blocked(&doh_ip).is_some());

        // Una IP pública limpia común (Google Web Server) no debe ser bloqueada
        let clean_ip: IpAddr = "142.250.190.46".parse().unwrap();
        assert!(shield.is_ip_blocked(&clean_ip).is_none());
    }

    #[test]
    fn test_ipv6_telemetry_blocked() {
        let shield = TelemetryShield::new(TelemetryProfile::Balanced);
        let ip: IpAddr = "2620:1ec:c11::1".parse().unwrap();
        assert!(shield.is_ip_blocked(&ip).is_some());
    }

    #[test]
    fn test_service_sid_blocked() {
        let shield = TelemetryShield::new(TelemetryProfile::Balanced);
        assert!(shield.is_service_blocked(r"NT SERVICE\DiagTrack").is_some());
        assert!(shield.is_service_blocked("DiagTrack").is_some());
        assert!(shield.is_service_blocked(r"NT SERVICE\WerSvc").is_some());
        assert!(shield.is_service_blocked(r"NT SERVICE\Dhcp").is_none());
    }

    #[test]
    fn test_ncsi_profile_difference() {
        let mut shield = TelemetryShield::new(TelemetryProfile::Balanced);
        assert!(shield.is_domain_blocked("msftconnecttest.com").is_none());

        shield.set_profile(TelemetryProfile::Aggressive);
        assert!(shield.is_domain_blocked("msftconnecttest.com").is_some());
    }
}

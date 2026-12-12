use std::net::{Ipv4Addr, SocketAddr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowEntry {
    pub base: u32,
    pub bits: u8,
    pub port: Option<u16>,
    pub text: String,
}

pub fn ipv4_to_u32(ip: &str) -> Option<u32> {
    let addr: Ipv4Addr = ip.trim().parse().ok()?;
    Some(u32::from(addr))
}

pub fn parse_allow_entry(text: &str) -> Result<AllowEntry, String> {
    let raw = text.trim();
    if raw.is_empty() {
        return Err("socks.allow entries must be non-empty strings".into());
    }
    let (host_part, port_part) = raw
        .rsplit_once(':')
        .ok_or_else(|| format!("socks.allow entry \"{}\" must look like ip:port or cidr:*", raw))?;

    let port = if port_part == "*" {
        None
    } else {
        let p: u16 = port_part
            .parse()
            .map_err(|_| format!("socks.allow entry \"{}\" has an invalid port", raw))?;
        if p == 0 {
            return Err(format!("socks.allow entry \"{}\" has an invalid port", raw));
        }
        Some(p)
    };

    let (base_str, bits) = if let Some((net, pref)) = host_part.split_once('/') {
        let b: u8 = pref
            .parse()
            .map_err(|_| format!("socks.allow entry \"{}\" has an invalid prefix length", raw))?;
        if b > 32 {
            return Err(format!("socks.allow entry \"{}\" has an invalid prefix length", raw));
        }
        (net, b)
    } else {
        (host_part, 32u8)
    };

    let base = ipv4_to_u32(base_str).ok_or_else(|| {
        format!(
            "socks.allow entry \"{}\" must use an IPv4 address or CIDR (no hostnames)",
            raw
        )
    })?;

    Ok(AllowEntry {
        base,
        bits,
        port,
        text: raw.to_string(),
    })
}

fn mask_for(bits: u8) -> u32 {
    if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits)
    }
}

pub fn is_ip_allowed(ip: &str, port: u16, entries: &[AllowEntry]) -> bool {
    let Some(val) = ipv4_to_u32(ip) else {
        return false;
    };
    for entry in entries {
        if let Some(p) = entry.port {
            if p != port {
                continue;
            }
        }
        let mask = mask_for(entry.bits);
        if (val & mask) == (entry.base & mask) {
            return true;
        }
    }
    false
}

/// Resolves a client-requested host to an allowed IPv4 address.
/// IP literals match directly; hostnames are resolved via DNS and EVERY returned
/// IPv4 address must match the allowlist.
pub async fn resolve_allowed_host(host: &str, port: u16, entries: &[AllowEntry]) -> Option<String> {
    let candidate = host.trim();
    if candidate.is_empty() {
        return None;
    }
    if ipv4_to_u32(candidate).is_some() {
        return if is_ip_allowed(candidate, port, entries) {
            Some(candidate.to_string())
        } else {
            None
        };
    }

    let lookup_target = format!("{}:{}", candidate, port);
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host(lookup_target).await.ok()?.collect();
    let mut ipv4s = Vec::new();
    for addr in addrs {
        if let SocketAddr::V4(v4) = addr {
            ipv4s.push(v4.ip().to_string());
        }
    }
    if ipv4s.is_empty() {
        return None;
    }
    if ipv4s.iter().all(|ip| is_ip_allowed(ip, port, entries)) {
        Some(ipv4s[0].clone())
    } else {
        None
    }
}

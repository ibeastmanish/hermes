use std::io::BufRead;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Single GeoIP range entry: [start_ip, end_ip] -> 2-letter ISO country code
#[derive(Clone, Copy, Debug)]
struct GeoIpEntry {
    start: u32,
    end: u32,
    country: [u8; 2],
}

static GEOIP_DB: OnceLock<Vec<GeoIpEntry>> = OnceLock::new();
static GEOIP_AUTO_ONCE: std::sync::Once = std::sync::Once::new();

/// Loads the GeoIP database from `path` into memory (binary searchable).
pub fn init_geoip_from_file(path: &Path) -> anyhow::Result<()> {
    if GEOIP_DB.get().is_some() {
        return Ok(());
    }

    let file = std::fs::File::open(path)?;
    let reader = std::io::BufReader::with_capacity(128 * 1024, file);
    let mut entries = Vec::with_capacity(365_000);

    for line_res in reader.lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(_) => continue,
        };
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let mut parts = trimmed.split(',');
        if let (Some(start_str), Some(end_str), Some(country_str)) =
            (parts.next(), parts.next(), parts.next())
        {
            if let (Ok(start), Ok(end)) = (start_str.parse::<u32>(), end_str.parse::<u32>()) {
                let country_bytes = country_str.trim().as_bytes();
                if country_bytes.len() >= 2 {
                    entries.push(GeoIpEntry {
                        start,
                        end,
                        country: [country_bytes[0], country_bytes[1]],
                    });
                }
            }
        }
    }

    entries.shrink_to_fit();
    entries.sort_unstable_by_key(|e| e.start);
    let _ = GEOIP_DB.set(entries);
    Ok(())
}

/// Automatically searches for `data/geoip` in candidate folders and initializes it (at most once).
pub fn init_geoip_auto() -> anyhow::Result<()> {
    if GEOIP_DB.get().is_some() {
        return Ok(());
    }
    if GEOIP_AUTO_ONCE.is_completed() {
        anyhow::bail!("Could not locate data/geoip database file");
    }

    GEOIP_AUTO_ONCE.call_once(|| {
        let _ = try_init_geoip_auto();
    });

    if GEOIP_DB.get().is_some() {
        Ok(())
    } else {
        anyhow::bail!("Could not locate data/geoip database file")
    }
}

fn try_init_geoip_auto() -> anyhow::Result<()> {
    if GEOIP_DB.get().is_some() {
        return Ok(());
    }

    // 1. Walk upward from current working directory
    if let Ok(mut dir) = std::env::current_dir() {
        for _ in 0..6 {
            let candidate = dir.join("data").join("geoip");
            if candidate.is_file() && init_geoip_from_file(&candidate).is_ok() {
                return Ok(());
            }
            if !dir.pop() {
                break;
            }
        }
    }

    // 2. Walk upward from current executable directory
    if let Ok(exe) = std::env::current_exe() {
        let mut dir = exe;
        for _ in 0..6 {
            if dir.pop() {
                let candidate = dir.join("data").join("geoip");
                if candidate.is_file() && init_geoip_from_file(&candidate).is_ok() {
                    return Ok(());
                }
            } else {
                break;
            }
        }
    }

    // 3. Fallback relative candidates
    let candidates = [
        PathBuf::from("data/geoip"),
        PathBuf::from("../data/geoip"),
        PathBuf::from("../../data/geoip"),
        PathBuf::from("../../../data/geoip"),
        PathBuf::from("../../../../data/geoip"),
    ];

    for c in &candidates {
        if c.is_file() && init_geoip_from_file(c).is_ok() {
            return Ok(());
        }
    }

    anyhow::bail!("Could not locate data/geoip database file")
}

/// Lookup country code for an IPv4 address using binary search.
pub fn lookup_ipv4_country(ip: Ipv4Addr) -> Option<String> {
    if GEOIP_DB.get().is_none() && !GEOIP_AUTO_ONCE.is_completed() {
        let _ = init_geoip_auto();
    }

    let entries = GEOIP_DB.get()?;
    let ip_int = u32::from(ip);

    let idx = entries.binary_search_by(|entry| {
        if ip_int < entry.start {
            std::cmp::Ordering::Greater
        } else if ip_int > entry.end {
            std::cmp::Ordering::Less
        } else {
            std::cmp::Ordering::Equal
        }
    });

    match idx {
        Ok(i) => {
            let c = &entries[i].country;
            String::from_utf8(vec![c[0], c[1]]).ok()
        }
        Err(_) => None,
    }
}

/// Convert a 2-letter country code into a friendly name.
pub fn country_code_to_name(code: &str) -> String {
    let upper = code.to_uppercase();
    match upper.as_str() {
        "US" => "United States".into(),
        "DE" => "Germany".into(),
        "FR" => "France".into(),
        "NL" => "Netherlands".into(),
        "IS" => "Iceland".into(),
        "CH" => "Switzerland".into(),
        "SE" => "Sweden".into(),
        "NO" => "Norway".into(),
        "FI" => "Finland".into(),
        "GB" | "UK" => "United Kingdom".into(),
        "CA" => "Canada".into(),
        "AU" => "Australia".into(),
        "JP" => "Japan".into(),
        "SG" => "Singapore".into(),
        "RO" => "Romania".into(),
        "PL" => "Poland".into(),
        "AT" => "Austria".into(),
        "CZ" => "Czech Republic".into(),
        "ES" => "Spain".into(),
        "IT" => "Italy".into(),
        "EE" => "Estonia".into(),
        "LT" => "Lithuania".into(),
        "LV" => "Latvia".into(),
        "UA" => "Ukraine".into(),
        "IN" => "India".into(),
        "BR" => "Brazil".into(),
        "DK" => "Denmark".into(),
        "BE" => "Belgium".into(),
        "IE" => "Ireland".into(),
        "PT" => "Portugal".into(),
        "GR" => "Greece".into(),
        "BG" => "Bulgaria".into(),
        "HU" => "Hungary".into(),
        "SK" => "Slovakia".into(),
        "SI" => "Slovenia".into(),
        "HR" => "Croatia".into(),
        "MD" => "Moldova".into(),
        "RS" => "Serbia".into(),
        "BA" => "Bosnia".into(),
        "AL" => "Albania".into(),
        "MK" => "North Macedonia".into(),
        "CY" => "Cyprus".into(),
        "MT" => "Malta".into(),
        "LU" => "Luxembourg".into(),
        "NZ" => "New Zealand".into(),
        "ZA" => "South Africa".into(),
        "KR" => "South Korea".into(),
        "TW" => "Taiwan".into(),
        "HK" => "Hong Kong".into(),
        "IL" => "Israel".into(),
        "TR" => "Turkey".into(),
        "MX" => "Mexico".into(),
        "AR" => "Argentina".into(),
        "CL" => "Chile".into(),
        "CO" => "Colombia".into(),
        "RU" => "Russia".into(),
        "CN" => "China".into(),
        "ID" => "Indonesia".into(),
        "MY" => "Malaysia".into(),
        "TH" => "Thailand".into(),
        "VN" => "Vietnam".into(),
        "PH" => "Philippines".into(),
        "AE" => "United Arab Emirates".into(),
        "SA" => "Saudi Arabia".into(),
        "EG" => "Egypt".into(),
        "NG" => "Nigeria".into(),
        "KE" => "Kenya".into(),
        "PE" => "Peru".into(),
        "UY" => "Uruguay".into(),
        "CR" => "Costa Rica".into(),
        "PA" => "Panama".into(),
        "AM" => "Armenia".into(),
        "GE" => "Georgia".into(),
        "AZ" => "Azerbaijan".into(),
        "KZ" => "Kazakhstan".into(),
        "UZ" => "Uzbekistan".into(),
        "TOR" => "Pluggable Transport".into(),
        "??" | "" => "Tor Relay".into(),
        other => format!("Relay ({other})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_country_name() {
        assert_eq!(country_code_to_name("DE"), "Germany");
        assert_eq!(country_code_to_name("is"), "Iceland");
        assert_eq!(country_code_to_name("XX"), "Relay (XX)");
    }
}

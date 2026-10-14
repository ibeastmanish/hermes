use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::OnceLock;

/// Single GeoIP range entry: [start_ip, end_ip] -> 2-letter ISO country code
#[derive(Clone, Copy, Debug)]
struct GeoIpEntry {
    start: u32,
    end: u32,
    country: [u8; 2],
}

static GEOIP_DB: OnceLock<Vec<GeoIpEntry>> = OnceLock::new();

/// Loads the GeoIP database from `data/geoip` into memory (binary searchable).
pub fn init_geoip_from_file(path: &Path) -> anyhow::Result<()> {
    if GEOIP_DB.get().is_some() {
        return Ok(());
    }

    let content = std::fs::read_to_string(path)?;
    let mut entries = Vec::with_capacity(360_000);

    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let mut parts = line.split(',');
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
    let _ = GEOIP_DB.set(entries);
    Ok(())
}

/// Lookup country code for an IPv4 address using binary search.
pub fn lookup_ipv4_country(ip: Ipv4Addr) -> Option<String> {
    let entries = GEOIP_DB.get()?;
    let ip_int = u32::from(ip);

    // Binary search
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
pub fn country_code_to_name(code: &str) -> &'static str {
    match code.to_uppercase().as_str() {
        "US" => "United States",
        "DE" => "Germany",
        "FR" => "France",
        "NL" => "Netherlands",
        "IS" => "Iceland",
        "CH" => "Switzerland",
        "SE" => "Sweden",
        "NO" => "Norway",
        "FI" => "Finland",
        "GB" | "UK" => "United Kingdom",
        "CA" => "Canada",
        "AU" => "Australia",
        "JP" => "Japan",
        "SG" => "Singapore",
        "RO" => "Romania",
        "PL" => "Poland",
        "AT" => "Austria",
        "CZ" => "Czech Republic",
        "ES" => "Spain",
        "IT" => "Italy",
        "EE" => "Estonia",
        "LT" => "Lithuania",
        "LV" => "Latvia",
        "UA" => "Ukraine",
        "IN" => "India",
        "BR" => "Brazil",
        _ => "Unknown Location",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_country_name() {
        assert_eq!(country_code_to_name("DE"), "Germany");
        assert_eq!(country_code_to_name("is"), "Iceland");
        assert_eq!(country_code_to_name("XX"), "Unknown Location");
    }
}

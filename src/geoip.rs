//! Pure-Rust offline MaxMind/DB-IP `.mmdb` + built-in IP prefix GeoIP & IANA timezone resolver for Hub.
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const MMDB_METADATA_MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";
const MAX_DOMAIN_CACHE: usize = 512;
const MAX_IP_CACHE: usize = 512;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ResolvedGeoInfo {
    pub country_code: String,
    pub country_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    pub lat: f64,
    pub lon: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_zone: Option<String>,
    pub source: String,
}

impl ResolvedGeoInfo {
    #[allow(dead_code)]
    pub fn label(&self) -> String {
        match &self.city {
            Some(c) if !c.trim().is_empty() => format!("{c}, {}", self.country_code),
            _ => format!("{}, {}", self.country_name, self.country_code),
        }
    }
}

pub fn infer_iana_timezone(cc: &str, lon: f64) -> Option<String> {
    let tz = match cc {
        "JP" => "Asia/Tokyo",
        "CN" => "Asia/Shanghai",
        "HK" => "Asia/Hong_Kong",
        "TW" => "Asia/Taipei",
        "SG" => "Asia/Singapore",
        "KR" => "Asia/Seoul",
        "GB" => "Europe/London",
        "IE" => "Europe/Dublin",
        "DE" => "Europe/Berlin",
        "NL" => "Europe/Amsterdam",
        "FR" => "Europe/Paris",
        "CH" => "Europe/Zurich",
        "SE" => "Europe/Stockholm",
        "FI" => "Europe/Helsinki",
        "IN" => "Asia/Kolkata",
        "AU" => {
            if lon < 129.0 {
                "Australia/Perth"
            } else if lon < 141.0 {
                "Australia/Adelaide"
            } else {
                "Australia/Sydney"
            }
        }
        "BR" => "America/Sao_Paulo",
        "CA" => {
            if lon < -118.0 {
                "America/Vancouver"
            } else if lon < -102.0 {
                "America/Edmonton"
            } else if lon < -85.0 {
                "America/Winnipeg"
            } else {
                "America/Toronto"
            }
        }
        "US" => {
            if lon < -140.0 {
                "Pacific/Honolulu"
            } else if lon < -114.0 {
                "America/Los_Angeles"
            } else if lon < -101.0 {
                "America/Denver"
            } else if lon < -85.0 {
                "America/Chicago"
            } else {
                "America/New_York"
            }
        }
        _ => return None,
    };
    Some(tz.to_owned())
}

#[derive(Debug, Clone)]
enum MmdbValue {
    String(String),
    Double(f64),
    Float(f32),
    Uint(u64),
    Int,
    Bool,
    Map(HashMap<String, MmdbValue>),
    Array,
    Bytes,
}

#[derive(Debug)]
struct MmdbReader {
    data: Vec<u8>,
    node_count: u32,
    record_size: u16,
    ip_version: u16,
    data_section_start: usize,
    ipv4_start_node: u32,
}

impl MmdbReader {
    fn from_bytes(data: Vec<u8>) -> Option<Self> {
        let marker_pos = data
            .windows(MMDB_METADATA_MARKER.len())
            .rposition(|w| w == MMDB_METADATA_MARKER)?;
        let meta_start = marker_pos + MMDB_METADATA_MARKER.len();
        let (meta_val, _) = decode_value(&data, meta_start, meta_start, 0)?;
        let MmdbValue::Map(map) = meta_val else {
            return None;
        };
        let node_count = match map.get("node_count")? {
            MmdbValue::Uint(v) => u32::try_from(*v).ok()?,
            _ => return None,
        };
        let record_size = match map.get("record_size")? {
            MmdbValue::Uint(v) if matches!(*v, 24 | 28 | 32) => *v as u16,
            _ => return None,
        };
        let ip_version = match map.get("ip_version") {
            Some(MmdbValue::Uint(v)) => *v as u16,
            _ => 6,
        };
        let tree_size = (node_count as usize) * (record_size as usize) / 4;
        let data_section_start = tree_size + 16;
        if data_section_start >= data.len() {
            return None;
        }
        let mut reader = Self {
            data,
            node_count,
            record_size,
            ip_version,
            data_section_start,
            ipv4_start_node: 0,
        };
        if reader.ip_version == 6 {
            let mut node = 0u32;
            for _ in 0..96 {
                if node >= reader.node_count {
                    break;
                }
                node = reader.read_node(node, false)?;
            }
            reader.ipv4_start_node = node;
        }
        Some(reader)
    }

    fn read_node(&self, node_num: u32, right: bool) -> Option<u32> {
        let node_bytes = (self.record_size as usize) / 4;
        let base = (node_num as usize).checked_mul(node_bytes)?;
        if base + node_bytes > self.data.len() {
            return None;
        }
        let b = &self.data[base..base + node_bytes];
        match self.record_size {
            24 => {
                let s = if right { &b[3..6] } else { &b[0..3] };
                Some(((s[0] as u32) << 16) | ((s[1] as u32) << 8) | (s[2] as u32))
            }
            28 => {
                if !right {
                    let hi = ((b[3] & 0xf0) as u32) << 20;
                    Some(hi | ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | (b[2] as u32))
                } else {
                    let hi = ((b[3] & 0x0f) as u32) << 24;
                    Some(hi | ((b[4] as u32) << 16) | ((b[5] as u32) << 8) | (b[6] as u32))
                }
            }
            32 => {
                let s = if right { &b[4..8] } else { &b[0..4] };
                Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
            }
            _ => None,
        }
    }

    fn lookup(&self, ip: IpAddr) -> Option<ResolvedGeoInfo> {
        let (bits, start_node): (Vec<bool>, u32) = match ip {
            IpAddr::V4(v4) => {
                if is_non_public_v4(v4) {
                    return None;
                }
                let mut v = Vec::with_capacity(32);
                for byte in v4.octets() {
                    for shift in (0..8).rev() {
                        v.push(((byte >> shift) & 1) == 1);
                    }
                }
                (v, self.ipv4_start_node)
            }
            IpAddr::V6(v6) => {
                if v6.is_loopback() || v6.is_unspecified() || self.ip_version != 6 {
                    return None;
                }
                let mut v = Vec::with_capacity(128);
                for byte in v6.octets() {
                    for shift in (0..8).rev() {
                        v.push(((byte >> shift) & 1) == 1);
                    }
                }
                (v, 0)
            }
        };
        let mut node = start_node;
        for bit in bits {
            if node >= self.node_count {
                break;
            }
            node = self.read_node(node, bit)?;
        }
        if node <= self.node_count {
            return None;
        }
        let offset = (node - self.node_count) as usize - 16;
        let data_pos = self.data_section_start.checked_add(offset)?;
        let (val, _) = decode_value(&self.data, data_pos, self.data_section_start, 0)?;
        extract_geo_from_mmdb(&val)
    }
}

fn decode_size(data: &[u8], pos: usize, size_bits: u8) -> Option<(usize, usize)> {
    if size_bits < 29 {
        return Some((size_bits as usize, pos));
    }
    if size_bits == 29 {
        let b = *data.get(pos)?;
        return Some((29 + b as usize, pos + 1));
    }
    if size_bits == 30 {
        let b0 = *data.get(pos)? as usize;
        let b1 = *data.get(pos + 1)? as usize;
        return Some((285 + ((b0 << 8) | b1), pos + 2));
    }
    let b0 = *data.get(pos)? as usize;
    let b1 = *data.get(pos + 1)? as usize;
    let b2 = *data.get(pos + 2)? as usize;
    Some((65821 + ((b0 << 16) | (b1 << 8) | b2), pos + 3))
}

fn decode_uint(data: &[u8], pos: usize, len: usize) -> Option<(u64, usize)> {
    if len > 8 || pos + len > data.len() {
        return None;
    }
    let mut acc = 0u64;
    for &b in &data[pos..pos + len] {
        acc = (acc << 8) | (b as u64);
    }
    Some((acc, pos + len))
}

fn decode_value(data: &[u8], pos: usize, base: usize, depth: u8) -> Option<(MmdbValue, usize)> {
    if depth > 16 || pos >= data.len() {
        return None;
    }
    let ctrl = data[pos];
    let mut kind = ctrl >> 5;
    let mut next = pos + 1;
    let size_bits = ctrl & 0x1f;

    if kind == 1 {
        let ptr_size = (size_bits >> 3) & 0x03;
        let low3 = (size_bits & 0x07) as usize;
        let (ptr, after) = match ptr_size {
            0 => {
                let b0 = *data.get(next)? as usize;
                ((low3 << 8) | b0, next + 1)
            }
            1 => {
                let b0 = *data.get(next)? as usize;
                let b1 = *data.get(next + 1)? as usize;
                (((low3 << 16) | (b0 << 8) | b1) + 2048, next + 2)
            }
            2 => {
                let b0 = *data.get(next)? as usize;
                let b1 = *data.get(next + 1)? as usize;
                let b2 = *data.get(next + 2)? as usize;
                (
                    ((low3 << 24) | (b0 << 16) | (b1 << 8) | b2) + 526_336,
                    next + 3,
                )
            }
            _ => {
                let b0 = *data.get(next)? as usize;
                let b1 = *data.get(next + 1)? as usize;
                let b2 = *data.get(next + 2)? as usize;
                let b3 = *data.get(next + 3)? as usize;
                ((b0 << 24) | (b1 << 16) | (b2 << 8) | b3, next + 4)
            }
        };
        let (target_val, _) = decode_value(data, base.checked_add(ptr)?, base, depth + 1)?;
        return Some((target_val, after));
    }

    if kind == 0 {
        let ext = *data.get(next)?;
        kind = ext + 7;
        next += 1;
    }

    let (size, mut cur) = decode_size(data, next, size_bits)?;
    match kind {
        2 => {
            let s = std::str::from_utf8(data.get(cur..cur + size)?).ok()?;
            Some((MmdbValue::String(s.to_owned()), cur + size))
        }
        3 => {
            if size != 8 || cur + 8 > data.len() {
                return None;
            }
            let arr: [u8; 8] = data[cur..cur + 8].try_into().ok()?;
            Some((MmdbValue::Double(f64::from_be_bytes(arr)), cur + 8))
        }
        4 => Some((MmdbValue::Bytes, cur + size)),
        5 | 6 | 9 | 10 => {
            let take = size.min(8);
            let (u, _) = decode_uint(data, cur + (size - take), take)?;
            Some((MmdbValue::Uint(u), cur + size))
        }
        7 => {
            let mut map = HashMap::with_capacity(size.min(64));
            for _ in 0..size {
                let (k, after_k) = decode_value(data, cur, base, depth + 1)?;
                let (v, after_v) = decode_value(data, after_k, base, depth + 1)?;
                cur = after_v;
                if let MmdbValue::String(ks) = k {
                    map.insert(ks, v);
                }
            }
            Some((MmdbValue::Map(map), cur))
        }
        8 => {
            let (_, after) = decode_uint(data, cur, size)?;
            Some((MmdbValue::Int, after))
        }
        11 => {
            for _ in 0..size {
                let (_, after_v) = decode_value(data, cur, base, depth + 1)?;
                cur = after_v;
            }
            Some((MmdbValue::Array, cur))
        }
        14 => Some((MmdbValue::Bool, cur)),
        15 => {
            if size != 4 || cur + 4 > data.len() {
                return None;
            }
            let arr: [u8; 4] = data[cur..cur + 4].try_into().ok()?;
            Some((MmdbValue::Float(f32::from_be_bytes(arr)), cur + 4))
        }
        _ => Some((MmdbValue::Bytes, cur + size)),
    }
}

fn get_map_str<'a>(map: &'a HashMap<String, MmdbValue>, key: &str) -> Option<&'a str> {
    match map.get(key)? {
        MmdbValue::String(s) => Some(s.as_str()),
        _ => None,
    }
}

fn get_map_f64(map: &HashMap<String, MmdbValue>, key: &str) -> Option<f64> {
    match map.get(key)? {
        MmdbValue::Double(v) => Some(*v),
        MmdbValue::Float(v) => Some(*v as f64),
        _ => None,
    }
}

fn country_centroid(cc: &str) -> Option<(&'static str, f64, f64)> {
    match cc {
        "US" => Some(("United States", 37.09, -95.71)),
        "CN" => Some(("China", 35.86, 104.19)),
        "JP" => Some(("Japan", 35.68, 139.69)),
        "SG" => Some(("Singapore", 1.35, 103.82)),
        "HK" => Some(("Hong Kong", 22.32, 114.17)),
        "TW" => Some(("Taiwan", 25.03, 121.57)),
        "KR" => Some(("South Korea", 37.57, 126.98)),
        "GB" => Some(("United Kingdom", 51.51, -0.13)),
        "DE" => Some(("Germany", 50.11, 8.68)),
        "NL" => Some(("Netherlands", 52.37, 4.90)),
        "FR" => Some(("France", 48.86, 2.35)),
        "CA" => Some(("Canada", 43.65, -79.38)),
        "AU" => Some(("Australia", -33.87, 151.21)),
        _ => None,
    }
}

fn extract_geo_from_mmdb(val: &MmdbValue) -> Option<ResolvedGeoInfo> {
    let MmdbValue::Map(root) = val else {
        return None;
    };
    let country_map = match root
        .get("country")
        .or_else(|| root.get("registered_country"))
    {
        Some(MmdbValue::Map(m)) => Some(m),
        _ => None,
    };
    let country_code = country_map
        .and_then(|m| get_map_str(m, "iso_code"))
        .map(str::to_ascii_uppercase)?;
    let country_name = country_map
        .and_then(|m| match m.get("names") {
            Some(MmdbValue::Map(names)) => get_map_str(names, "en"),
            _ => None,
        })
        .unwrap_or_else(|| country_centroid(&country_code).map_or(country_code.as_str(), |c| c.0))
        .to_owned();
    let city = match root.get("city") {
        Some(MmdbValue::Map(cm)) => match cm.get("names") {
            Some(MmdbValue::Map(names)) => get_map_str(names, "en").map(ToOwned::to_owned),
            _ => None,
        },
        _ => None,
    };
    let (lat, lon, mmdb_tz) = match root.get("location") {
        Some(MmdbValue::Map(loc)) => {
            let tz = get_map_str(loc, "time_zone").map(ToOwned::to_owned);
            match (get_map_f64(loc, "latitude"), get_map_f64(loc, "longitude")) {
                (Some(la), Some(lo))
                    if (-90.0..=90.0).contains(&la) && (-180.0..=180.0).contains(&lo) =>
                {
                    (la, lo, tz)
                }
                _ => {
                    let (_, la, lo) = country_centroid(&country_code)?;
                    (la, lo, tz)
                }
            }
        }
        _ => {
            let (_, la, lo) = country_centroid(&country_code)?;
            (la, lo, None)
        }
    };
    let time_zone = mmdb_tz.or_else(|| infer_iana_timezone(&country_code, lon));
    Some(ResolvedGeoInfo {
        country_code,
        country_name,
        city,
        lat,
        lon,
        time_zone,
        source: "mmdb".into(),
    })
}

fn is_non_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
}

fn builtin_prefix_lookup(ip: IpAddr) -> Option<ResolvedGeoInfo> {
    let IpAddr::V4(v4) = ip else {
        return None;
    };
    if is_non_public_v4(v4) {
        return None;
    }
    let o = v4.octets();
    let hit: Option<(&str, &str, Option<&str>, f64, f64)> = match o {
        [1, 1, 1, _] | [1, 0, 0, _] | [104, 16..=31, _, _] | [172, 64..=71, _, _] => Some((
            "US",
            "United States",
            Some("San Francisco (Edge)"),
            37.77,
            -122.42,
        )),
        [8, 8, 8, _] | [142, 250..=251, _, _] | [172, 217, _, _] | [34..=35, _, _, _] => {
            Some(("US", "United States", Some("Mountain View"), 37.39, -122.08))
        }
        [36, _, _, _]
        | [39, 64..=191, _, _]
        | [42, 48..=95, _, _]
        | [58..=61, _, _, _]
        | [101, 64..=103, _, _]
        | [106, _, _, _]
        | [110..=118, _, _, _]
        | [120..=125, _, _, _]
        | [139, 196..=227, _, _]
        | [171, 8..=47, _, _]
        | [175, 0..=45, _, _]
        | [180, 96..=175, _, _]
        | [182..=183, _, _, _]
        | [202, 96..=127, _, _]
        | [211, 64..=167, _, _]
        | [218..=223, _, _, _] => Some(("CN", "China", Some("China"), 31.23, 121.47)),
        [133, _, _, _]
        | [210, 128..=191, _, _]
        | [126, _, _, _]
        | [153, 120..=255, _, _]
        | [168, 138, _, _]
        | [140, 238, _, _] => Some(("JP", "Japan", Some("Tokyo"), 35.68, 139.69)),
        [103, 1..=63, _, _] | [119, 73..=75, _, _] => {
            Some(("SG", "Singapore", Some("Singapore"), 1.35, 103.82))
        }
        [202, 40..=86, _, _] | [203, 80..=198, _, _] => {
            Some(("HK", "Hong Kong", Some("Hong Kong"), 22.32, 114.17))
        }
        [44..=45, _, _, _]
        | [64..=76, _, _, _]
        | [96..=99, _, _, _]
        | [104..=108, _, _, _]
        | [129, 146, _, _]
        | [150, 136, _, _]
        | [192, 220, _, _]
        | [198, 104, _, _] => Some(("US", "United States", Some("Los Angeles"), 34.05, -118.24)),
        _ => None,
    };
    hit.map(|(cc, cname, city, lat, lon)| ResolvedGeoInfo {
        country_code: cc.into(),
        country_name: cname.into(),
        city: city.map(ToOwned::to_owned),
        lat,
        lon,
        time_zone: infer_iana_timezone(cc, lon),
        source: "builtin_prefix".into(),
    })
}

pub struct GeoIpResolver {
    mmdb: Option<MmdbReader>,
    ip_cache: Mutex<HashMap<IpAddr, Option<ResolvedGeoInfo>>>,
    domain_cache: Mutex<HashMap<String, Option<ResolvedGeoInfo>>>,
}

impl GeoIpResolver {
    pub fn open(state_dir: &Path) -> Arc<Self> {
        let mut candidates: Vec<PathBuf> = Vec::new();
        for name in [
            "GeoLite2-City.mmdb",
            "dbip-city-lite.mmdb",
            "GeoLite2-Country.mmdb",
        ] {
            candidates.push(state_dir.join(name));
        }
        if let Ok(home) = std::env::var("HOME") {
            let user_geo = PathBuf::from(home).join(".local/share/GeoIP");
            for name in [
                "GeoLite2-City.mmdb",
                "dbip-city-lite.mmdb",
                "GeoLite2-Country.mmdb",
            ] {
                candidates.push(user_geo.join(name));
            }
        }
        for name in [
            "/usr/share/GeoIP/GeoLite2-City.mmdb",
            "/usr/share/GeoIP/dbip-city-lite.mmdb",
            "/usr/share/GeoIP/GeoLite2-Country.mmdb",
            "/var/lib/GeoIP/GeoLite2-City.mmdb",
        ] {
            candidates.push(PathBuf::from(name));
        }
        let mut loaded = None;
        for cand in candidates {
            if let Ok(bytes) = std::fs::read(&cand)
                && let Some(reader) = MmdbReader::from_bytes(bytes)
            {
                loaded = Some(reader);
                break;
            }
        }
        Arc::new(Self {
            mmdb: loaded,
            ip_cache: Mutex::new(HashMap::new()),
            domain_cache: Mutex::new(HashMap::new()),
        })
    }

    pub fn lookup_ip_info(&self, ip: IpAddr) -> Option<ResolvedGeoInfo> {
        if let Ok(g) = self.ip_cache.lock()
            && let Some(cached) = g.get(&ip)
        {
            return cached.clone();
        }
        let resolved = if let Some(reader) = &self.mmdb {
            reader.lookup(ip).or_else(|| builtin_prefix_lookup(ip))
        } else {
            builtin_prefix_lookup(ip)
        };
        if let Ok(mut g) = self.ip_cache.lock() {
            if g.len() >= MAX_IP_CACHE {
                g.clear();
            }
            g.insert(ip, resolved.clone());
        }
        resolved
    }

    pub async fn resolve_host_info(&self, host: &str, port: u16) -> Option<ResolvedGeoInfo> {
        let trimmed = host.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return self.lookup_ip_info(ip);
        }
        let key = trimmed.to_ascii_lowercase();
        if let Ok(g) = self.domain_cache.lock()
            && let Some(cached) = g.get(&key)
        {
            return cached.clone();
        }
        let resolved_ip = tokio::time::timeout(
            Duration::from_millis(120),
            tokio::net::lookup_host((trimmed, port)),
        )
        .await
        .ok()
        .and_then(|r| r.ok())
        .and_then(|mut iter| iter.find(|sa| sa.is_ipv4()).or_else(|| iter.next()))
        .map(|sa| sa.ip());
        let result = resolved_ip.and_then(|ip| self.lookup_ip_info(ip));
        if let Ok(mut g) = self.domain_cache.lock() {
            if g.len() >= MAX_DOMAIN_CACHE {
                g.clear();
            }
            g.insert(key, result.clone());
        }
        result
    }
}

//! The IPv4 networks registered to each country, as the five regional
//! registries' delegation tables have them — the Rust port of yamabiko's
//! `internal/countries` (300.04: 239 countries, 180,509 networks). The table
//! says who holds a network, not where its hosts are; the client keeps the
//! home country's registrations off the tunnel (`route.domestic`).
//!
//! `countries.bin` is the same packed table (code[2] | sample u32 | n u32 |
//! n × (address u32 | bits u8)), unpacked: 904,935 bytes.

use std::sync::OnceLock;

const PACKED: &[u8] = include_bytes!("countries.bin");

struct Entry {
    /// Two lowercase ascii letters.
    code: [u8; 2],
    /// A /24 inside a large network registered since 2000 (0 for none).
    sample: u32,
    /// Offset into PACKED of the `n` 5-byte networks, in order of address.
    nets: usize,
    n: usize,
}

static TABLE: OnceLock<Vec<Entry>> = OnceLock::new();

fn table() -> &'static [Entry] {
    TABLE.get_or_init(|| {
        let mut out = Vec::new();
        let mut i = 0usize;
        while i + 10 <= PACKED.len() {
            let code = [PACKED[i].to_ascii_lowercase(), PACKED[i + 1].to_ascii_lowercase()];
            let sample = u32::from_be_bytes([PACKED[i + 2], PACKED[i + 3], PACKED[i + 4], PACKED[i + 5]]);
            let n = u32::from_be_bytes([PACKED[i + 6], PACKED[i + 7], PACKED[i + 8], PACKED[i + 9]]) as usize;
            let nets = i + 10;
            let end = nets + n * 5;
            if end > PACKED.len() {
                break;
            }
            out.push(Entry { code, sample, nets, n });
            i = end;
        }
        out
    })
}

fn find(cc: &str) -> Option<&'static Entry> {
    let b = cc.trim().as_bytes();
    if b.len() != 2 {
        return None;
    }
    let key = [b[0].to_ascii_lowercase(), b[1].to_ascii_lowercase()];
    table().iter().find(|e| e.code == key)
}

fn net_at(e: &Entry, k: usize) -> (u32, u8) {
    let o = e.nets + k * 5;
    (
        u32::from_be_bytes([PACKED[o], PACKED[o + 1], PACKED[o + 2], PACKED[o + 3]]),
        PACKED[o + 4],
    )
}

/// Whether the table has networks for the country code ("cn", "jp").
pub fn has(cc: &str) -> bool {
    find(cc).is_some()
}

/// The lowercased code when the table has it.
pub fn normalize(cc: &str) -> Option<String> {
    find(cc).map(|e| String::from_utf8_lossy(&e.code).into_owned())
}

/// Every country code in the table, sorted.
pub fn codes() -> Vec<String> {
    table()
        .iter()
        .map(|e| String::from_utf8_lossy(&e.code).into_owned())
        .collect()
}

/// How many countries the table has / how many networks in all.
pub fn totals() -> (usize, usize) {
    (table().len(), table().iter().map(|e| e.n).sum())
}

/// The country's networks, in order of address.
pub fn count(cc: &str) -> usize {
    find(cc).map(|e| e.n).unwrap_or(0)
}

/// Whether `ip` is inside one of the country's registered networks.
pub fn contains(cc: &str, ip: [u8; 4]) -> bool {
    let e = match find(cc) {
        Some(e) => e,
        None => return false,
    };
    let ip = u32::from_be_bytes(ip);
    // The networks are disjoint and sorted by address: the last one that
    // starts at or before `ip` is the only one that can hold it.
    let (mut lo, mut hi) = (0usize, e.n);
    while lo < hi {
        let mid = (lo + hi) / 2;
        if net_at(e, mid).0 <= ip {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if lo == 0 {
        return false;
    }
    let (a, bits) = net_at(e, lo - 1);
    if bits == 0 {
        return true;
    }
    let mask = u32::MAX << (32 - bits as u32);
    (ip & mask) == (a & mask)
}

/// The country's networks as CIDR strings.
pub fn cidrs(cc: &str) -> Vec<String> {
    let e = match find(cc) {
        Some(e) => e,
        None => return Vec::new(),
    };
    (0..e.n)
        .map(|k| {
            let (a, bits) = net_at(e, k);
            format!("{}.{}.{}.{}/{}", a >> 24, (a >> 16) & 255, (a >> 8) & 255, a & 255, bits)
        })
        .collect()
}

/// A /24 inside a large network registered to the country since 2000, the
/// network a question is asked as for a client there; None when it has none.
pub fn sample(cc: &str) -> Option<[u8; 4]> {
    let e = find(cc)?;
    if e.sample == 0 {
        return None;
    }
    Some(e.sample.to_be_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_matches_the_go_one() {
        assert_eq!(totals(), (239, 180_509));
        assert_eq!(count("cn"), 5515);
        assert!(has("jp") && has("US") && has("none") == false);
        assert_eq!(normalize("JP").as_deref(), Some("jp"));
        assert_eq!(codes().len(), 239);
    }

    #[test]
    fn contains_binary_search() {
        assert!(contains("cn", [223, 5, 5, 5]));
        assert!(contains("cn", [114, 114, 114, 114]));
        assert!(contains("cn", [180, 76, 76, 76]));
        assert!(contains("cn", [39, 134, 1, 1]));
        assert!(!contains("cn", [1, 1, 1, 1]));
        assert!(!contains("cn", [8, 8, 8, 8]));
        assert!(!contains("cn", [10, 9, 0, 2]));
        assert!(!contains("zz", [223, 5, 5, 5]));
        assert!(!contains("cn", [255, 255, 255, 255]));
    }

    #[test]
    fn sample_is_inside_the_country() {
        let s = sample("cn").unwrap();
        assert!(contains("cn", s));
        assert_eq!(count("cn"), cidrs("cn").len());
    }
}

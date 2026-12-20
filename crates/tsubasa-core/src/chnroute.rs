//! The embedded China IPv4 CIDR set the split route keeps on the direct path
//! when the app runs in 规则模式 (the names desk is not here yet — this is the
//! IP-level half of the split: mainland-China destinations are dialled
//! outside the tunnel, everything else goes through the core's streams).
//!
//! `chnroute.txt` is the same list yamabiko's Go core bakes in
//! (Loyalsoldier/geoip cn.txt, generated 2026-12-17). Lookups binary-search
//! the ranges; the set is parsed once.

use std::cmp::Ordering;
use std::sync::OnceLock;

static RAW: &str = include_str!("chnroute.txt");

/// The date the embedded list carries (`# date:`), or "".
pub fn date() -> String {
    for l in RAW.lines().take(8) {
        if let Some(s) = l.trim().strip_prefix("# date: ") {
            return s.trim().to_string();
        }
    }
    String::new()
}

struct Set {
    /// Sorted, merged, inclusive ranges.
    v: Vec<(u32, u32)>,
}

fn parse_line(l: &str) -> Option<(u32, u32)> {
    let (ip, plen) = l.split_once('/')?;
    let plen: u32 = plen.trim().parse().ok()?;
    if !(1..=32).contains(&plen) {
        return None;
    }
    let mut o = [0u8; 4];
    let mut it = ip.trim().split('.');
    for x in o.iter_mut() {
        *x = it.next()?.parse().ok()?;
    }
    if it.next().is_some() {
        return None;
    }
    let host = u32::from_be_bytes(o);
    let mask = if plen == 32 { !0u32 } else { !0u32 << (32 - plen) };
    let lo = host & mask;
    let hi = lo | (mask ^ !0u32);
    Some((lo, hi))
}

fn set() -> &'static Set {
    static SET: OnceLock<Set> = OnceLock::new();
    SET.get_or_init(|| {
        let mut v: Vec<(u32, u32)> = Vec::new();
        for l in RAW.lines() {
            let l = l.trim();
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            if let Some(r) = parse_line(l) {
                v.push(r);
            }
        }
        v.sort_unstable();
        let mut m: Vec<(u32, u32)> = Vec::with_capacity(v.len());
        for (a, b) in v {
            match m.last_mut() {
                Some(last) if a <= last.1.saturating_add(1) => {
                    if b > last.1 {
                        last.1 = b;
                    }
                }
                _ => m.push((a, b)),
            }
        }
        Set { v: m }
    })
}

/// How many CIDRs the embedded list holds.
pub fn cidrs() -> usize {
    RAW.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .count()
}

/// Whether an IPv4 destination is inside the China set.
pub fn contains(ip: [u8; 4]) -> bool {
    let x = u32::from_be_bytes(ip);
    set()
        .v
        .binary_search_by(|&(a, b)| {
            if x < a {
                Ordering::Greater
            } else if x > b {
                Ordering::Less
            } else {
                Ordering::Equal
            }
        })
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_embedded_list() {
        assert!(cidrs() > 4000, "only {} CN CIDRs", cidrs());
        assert_eq!(date(), "2026-12-17");
    }

    #[test]
    fn china_inside_else_outside() {
        assert!(contains([1, 2, 4, 8]));
        assert!(contains([114, 114, 114, 114]));
        assert!(contains([223, 255, 236, 1]));
        assert!(!contains([8, 8, 8, 8]));
        assert!(!contains([1, 1, 1, 1]));
        assert!(!contains([151, 101, 1, 1])); // 151.101/16 is Fastly, not CN
    }
}

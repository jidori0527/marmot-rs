//! GF(256) block coding for stream repair: `internal/fec` (block.go, gf.go and
//! the rebuild parts of fec.go).

use std::sync::OnceLock;

pub const SYM_LEN_HDR: usize = 2;

struct Gf {
    exp: [u8; 512],
    log: [u8; 256],
}

fn gf() -> &'static Gf {
    static GF: OnceLock<Gf> = OnceLock::new();
    GF.get_or_init(|| {
        let mut exp = [0u8; 512];
        let mut log = [0u8; 256];
        let mut x: u32 = 1;
        for i in 0..255 {
            exp[i] = x as u8;
            log[x as usize] = i as u8;
            x <<= 1;
            if x & 0x100 != 0 {
                x ^= 0x11d;
            }
        }
        for i in 255..512 {
            exp[i] = exp[i - 255];
        }
        Gf { exp, log }
    })
}

/// All 255 multiplication tables, one per non-zero coefficient: 64 KiB, built
/// once. A table lookup per byte replaces the branch, log and exp lookup of
/// the scalar path; repairs and rebuilds are the RPC's hottest byte loops.
fn mul_tables() -> &'static [u8] {
    static T: OnceLock<Vec<u8>> = OnceLock::new();
    T.get_or_init(|| {
        let g = gf();
        let mut t = vec![0u8; 256 * 256];
        for c in 1..=255u16 {
            for x in 1..=255u16 {
                let v = g.exp[g.log[c as usize] as usize + g.log[x as usize] as usize];
                t[(c as usize) << 8 | x as usize] = v;
            }
        }
        t
    })
}

#[inline]
pub fn gmul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    let g = gf();
    g.exp[g.log[a as usize] as usize + g.log[b as usize] as usize]
}

#[inline]
pub fn ginv(a: u8) -> u8 {
    let g = gf();
    g.exp[255 - g.log[a as usize] as usize]
}

pub fn add_mul(dst: &mut [u8], src: &[u8], c: u8) {
    if c == 0 {
        return;
    }
    let n = dst.len().min(src.len());
    if c == 1 {
        for i in 0..n {
            dst[i] ^= src[i];
        }
        return;
    }
    let table = &mul_tables()[(c as usize) << 8..((c as usize) << 8) + 256];
    for i in 0..n {
        dst[i] ^= table[src[i] as usize];
    }
}

pub fn scale(v: &mut [u8], c: u8) {
    if c == 1 {
        return;
    }
    if c == 0 {
        for x in v.iter_mut() {
            *x = 0;
        }
        return;
    }
    let table = &mul_tables()[(c as usize) << 8..((c as usize) << 8) + 256];
    for x in v.iter_mut() {
        *x = table[*x as usize];
    }
}

pub fn gen_coeffs_mixed(seed: u32, n: usize) -> Vec<u8> {
    let mut x: u64 = (seed as u64).wrapping_mul(0x9e3779b97f4a7c15);
    let mut out = vec![0u8; n];
    let mut i = 0;
    while i < n {
        x = x.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^= z >> 31;
        for j in 0..8 {
            if i + j < n {
                let mut c = (z >> (8 * j)) as u8;
                if c == 0 {
                    c = 1;
                }
                out[i + j] = c;
            }
        }
        i += 8;
    }
    out
}

pub fn repair_seed(gen: u32, r: i32) -> u32 {
    let mut z: u64 = ((gen as u64) << 32) | (r as u32 as u64);
    z = (z ^ (z >> 33)).wrapping_mul(0xff51afd7ed558ccd);
    z = (z ^ (z >> 33)).wrapping_mul(0xc4ceb9fe1a85ec53);
    z ^= z >> 33;
    z as u32
}

pub fn symbol_size(src: &[Vec<u8>]) -> usize {
    let mut e = 0usize;
    for s in src {
        e = e.max(s.len() + SYM_LEN_HDR);
    }
    e
}

pub struct Block {
    k: usize,
    e: usize,
    syms: Vec<u8>,
}

impl Block {
    pub fn new(src: &[Vec<u8>]) -> Block {
        let e = symbol_size(src);
        let mut syms = vec![0u8; src.len() * e];
        for (i, s) in src.iter().enumerate() {
            let sym = &mut syms[i * e..(i + 1) * e];
            sym[..SYM_LEN_HDR].copy_from_slice(&(s.len() as u16).to_be_bytes());
            sym[SYM_LEN_HDR..SYM_LEN_HDR + s.len()].copy_from_slice(s);
        }
        Block {
            k: src.len(),
            e,
            syms,
        }
    }
    pub fn k(&self) -> usize {
        self.k
    }
    pub fn e(&self) -> usize {
        self.e
    }
    pub fn repair(&self, r: i32) -> (u32, Vec<u8>) {
        let seed = repair_seed(0, r);
        let coeffs = gen_coeffs_mixed(seed, self.k);
        let mut coded = vec![0u8; self.e];
        for i in 0..self.k {
            add_mul(&mut coded, &self.syms[i * self.e..(i + 1) * self.e], coeffs[i]);
        }
        (seed, coded)
    }
}

#[derive(Debug, Clone)]
pub struct Repair {
    pub seed: u32,
    pub coded: Vec<u8>,
}

struct RepairRow<'a> {
    seed: u32,
    coded: &'a [u8],
}

/// Fill in what is missing among `have` from `repairs`; returns the filled
/// vector, or None if the repairs do not determine it.
pub fn rebuild(have: &[Option<Vec<u8>>], repairs: &[Repair], e: usize) -> Option<Vec<Option<Vec<u8>>>> {
    let missing: Vec<usize> = have
        .iter()
        .enumerate()
        .filter(|(_, p)| p.is_none())
        .map(|(i, _)| i)
        .collect();
    let m = missing.len();
    if m == 0 || repairs.len() < m {
        return None;
    }
    let rows: Vec<RepairRow> = repairs
        .iter()
        .map(|r| RepairRow {
            seed: r.seed,
            coded: &r.coded,
        })
        .collect();
    let mut picked: Vec<&RepairRow> = Vec::new();
    let mut a: Vec<Vec<u8>> = Vec::new();
    let mut basis: Vec<Vec<u8>> = Vec::new();
    let mut lead: Vec<usize> = Vec::new();
    for rp in &rows {
        if rp.coded.len() != e {
            continue;
        }
        let c = gen_coeffs_mixed(rp.seed, have.len());
        let mut row = vec![0u8; m];
        for (t, &i) in missing.iter().enumerate() {
            row[t] = c[i];
        }
        let mut red = row.clone();
        for (j, br) in basis.iter().enumerate() {
            let f = red[lead[j]];
            if f != 0 {
                add_mul(&mut red, br, f);
            }
        }
        let mut col: Option<usize> = None;
        for (t, &v) in red.iter().enumerate() {
            if v != 0 {
                col = Some(t);
                break;
            }
        }
        let col = match col {
            Some(c) => c,
            None => continue,
        };
        let diag = red[col];
        scale(&mut red, ginv(diag));
        basis.push(red);
        lead.push(col);
        picked.push(rp);
        a.push(row);
        if picked.len() == m {
            break;
        }
    }
    if picked.len() < m {
        return None;
    }
    let mut b: Vec<Vec<u8>> = vec![vec![0u8; e]; m];
    for (j, rp) in picked.iter().enumerate() {
        let c = gen_coeffs_mixed(rp.seed, have.len());
        let mut rhs = rp.coded.to_vec();
        for (i, p) in have.iter().enumerate() {
            let f = c[i];
            if p.is_none() || f == 0 {
                continue;
            }
            let p = p.as_ref().unwrap();
            let hdr = (p.len() as u16).to_be_bytes();
            add_mul(&mut rhs[..SYM_LEN_HDR], &hdr, f);
            let n = p.len().min(e - SYM_LEN_HDR);
            if n > 0 {
                add_mul(&mut rhs[SYM_LEN_HDR..SYM_LEN_HDR + n], &p[..n], f);
            }
        }
        b[j] = rhs;
    }
    for col in 0..m {
        let mut sel = col;
        while a[sel][col] == 0 {
            sel += 1;
        }
        a.swap(col, sel);
        b.swap(col, sel);
        let inv = ginv(a[col][col]);
        scale(&mut a[col], inv);
        scale(&mut b[col], inv);
        let acol = a[col].clone();
        let bcol = b[col].clone();
        for i in 0..a.len() {
            if i != col {
                let f = a[i][col];
                if f != 0 {
                    add_mul(&mut a[i], &acol, f);
                    add_mul(&mut b[i], &bcol, f);
                }
            }
        }
    }
    let mut out = have.to_vec();
    for (t, &i) in missing.iter().enumerate() {
        let n = u16::from_be_bytes([b[t][0], b[t][1]]) as usize;
        if SYM_LEN_HDR + n > b[t].len() {
            return None;
        }
        out[i] = Some(b[t][SYM_LEN_HDR..SYM_LEN_HDR + n].to_vec());
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_go_vectors() {
        // From the Go internal/fec test: identical seeds and coded symbols.
        let src: Vec<Vec<u8>> = vec![b"abc".to_vec(), b"defg".to_vec(), b"hijkl".to_vec()];
        let b = Block::new(&src);
        assert_eq!((b.k(), b.e()), (3, 7));
        let (s0, c0) = b.repair(0);
        assert_eq!(s0, 0x00000000);
        assert_eq!(hex(&c0), "0096b98547b708");
        let (s1, c1) = b.repair(1);
        assert_eq!(s1, 0x34c2cb2c);
        assert_eq!(hex(&c1), "005b5ed7780e2c");
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{:02x}", x)).collect()
    }

    #[test]
    fn rebuild_fills_missing() {
        let src: Vec<Vec<u8>> = (0..10).map(|i| vec![i as u8; 50 + i * 3]).collect();
        let blk = Block::new(&src);
        let repairs: Vec<Repair> = (0..3)
            .map(|r| {
                let (seed, coded) = blk.repair(r);
                Repair { seed, coded }
            })
            .collect();
        // lose three packets: 1, 4, 7
        let mut have: Vec<Option<Vec<u8>>> = src.iter().map(|s| Some(s.clone())).collect();
        for i in [1usize, 4, 7] {
            have[i] = None;
        }
        let filled = rebuild(&have, &repairs, blk.e()).expect("rebuild");
        for i in [1usize, 4, 7] {
            assert_eq!(filled[i].as_ref().unwrap(), &src[i]);
        }
    }
}

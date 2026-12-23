//! Exact binomial / Fisher tests for loss counts: `internal/cc/chance.go`.
//!
//! A fixed window's lost count is compared with the share a path has shown
//! by the chance of that count, not by a standard-error rule: at a few per
//! cent loss three standard errors fires by chance one window in a hundred,
//! which on a busy path is many times a second.

/// How unlikely a count must be, under the share the path has shown, for the
/// path to be taken to lose otherwise.
pub const LOSS_ALARM: f64 = 5e-4;

/// The chance that `k` or more of `n` events happen, each with chance `q`,
/// summed only until it passes `LOSS_ALARM`.
fn tail(n: usize, k: usize, q: f64) -> f64 {
    if k > n || q <= 0.0 || q >= 1.0 || n == 0 {
        return 0.0;
    }
    let lgamma = |x: usize| super::stripe::lgamma(x as f64 + 1.0);
    let nf = n as f64;
    let kf = k as f64;
    let mut t = (lgamma(n) - lgamma(k) - lgamma(n - k)
        + kf * q.ln()
        + (nf - kf) * (-q).ln_1p())
    .exp();
    let mut sum = t;
    let odds = q / (1.0 - q);
    let mut i = k;
    while i < n && sum < LOSS_ALARM && t > sum * 1e-17 {
        t *= (n - i) as f64 / (i + 1) as f64 * odds;
        sum += t;
        i += 1;
    }
    sum
}

/// `k` or more of `n` is less likely than `LOSS_ALARM` under chance `q`.
/// A count on the usual side of `n*q`, or within two standard deviations of
/// it, is not, and is answered at once (tsubasa 310.34).
pub fn too_many(n: usize, k: usize, q: f64) -> bool {
    let d = k as f64 - n as f64 * q;
    d > 0.0 && d * d > 4.0 * n as f64 * q * (1.0 - q) && tail(n, k, q) < LOSS_ALARM
}

/// `k` or fewer of `n` is less likely than `LOSS_ALARM` under chance `q`.
pub fn too_few(n: usize, k: usize, q: f64) -> bool {
    too_many(n, n - k, 1.0 - q)
}

/// The chance that, of `n1` and `n2` things of which `k1` and `k2` happened,
/// `k1` or more fall in the first lot if every one had the same chance
/// (Fisher's exact test). Neither share is taken for the chance itself, so a
/// count on a few dozen things weighs as little as it says.
pub fn more_than(n1: usize, k1: usize, n2: usize, k2: usize) -> f64 {
    if k1 == 0 {
        return 1.0;
    }
    let n = n1 + n2;
    let k = k1 + k2;
    let lgamma = |x: usize| super::stripe::lgamma(x as f64 + 1.0);
    let lc = |a: usize, b: usize| -> f64 {
        if b > a {
            return f64::NEG_INFINITY;
        }
        lgamma(a) - lgamma(b) - lgamma(a - b)
    };
    let all = lc(n, n1);
    let mut sum = 0.0;
    let max_x = std::cmp::min(k, n1);
    for x in k1..=max_x {
        if k < x || k - x > n2 {
            continue; // the second lot cannot hold the rest
        }
        let t = (lc(k, x) + lc(n - k, n1 - x) - all).exp();
        sum += t;
        if t < sum * 1e-12 {
            break;
        }
    }
    sum.min(1.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chance_tail_follows_binomial() {
        // 64 packets at 2 %: five lost is still ordinary, seven is an alarm.
        assert!(!too_many(64, 5, 0.02));
        assert!(too_many(64, 7, 0.02));
        assert!(!too_few(64, 0, 0.02));
        assert!(too_few(64, 0, 0.5));
    }

    #[test]
    fn fisher_compares_two_lots() {
        // A lot of 30 with 9 lost against one of 30 with 1: unlikely equal.
        assert!(more_than(30, 9, 30, 1) < 0.02);
        // The same share in both lots is not evidence.
        assert!(more_than(30, 3, 30, 3) > 0.5);
        assert_eq!(more_than(30, 0, 30, 5), 1.0);
    }
}

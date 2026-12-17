//! Expected-cost scoring (spec "打分", S3).
//!
//! ```text
//! p = (S+1)/(S+F+2)       w = N_site / (N_site + K)
//! L~ = w L_site + (1-w) L_node     p~ = w p_site + (1-w) p_node
//! cost = (L~ + (1 - p~) C_fail) / weight      (x2 when suspect)
//! ```

use super::health::Health;
use super::stats::Stat;
use crate::limits;

/// Inputs for one candidate's cost.
#[derive(Debug, Clone, Copy)]
pub struct CostInput {
    pub site: Option<Stat>,
    pub node: Option<Stat>,
    pub health: Health,
    pub weight: f64,
    pub failure_penalty_ms: f64,
    /// Typical flow size of the site (bytes), for download-heavy sites.
    pub site_flow_bytes: Option<f64>,
}

fn latency_of(s: Option<&Stat>) -> f64 {
    s.and_then(Stat::latency_ms)
        .unwrap_or(limits::SMART_UNKNOWN_LATENCY_MS)
}

fn rate_of(s: Option<&Stat>) -> f64 {
    s.map_or(0.5, Stat::success_rate)
}

/// Expected time to a usable response in ms; `f64::INFINITY` for nodes that
/// may not be selected.
#[must_use]
pub fn cost(i: &CostInput) -> f64 {
    if !i.health.selectable() {
        return f64::INFINITY;
    }
    let n_site = f64::from(i.site.map_or(0, |s| s.samples));
    let w = n_site / (n_site + limits::SMART_SHRINK_K);
    let l_node = latency_of(i.node.as_ref());
    let l_site = if n_site > 0.0 {
        latency_of(i.site.as_ref())
    } else {
        l_node
    };
    let p_node = rate_of(i.node.as_ref());
    // Success counts exist even without latency samples (e.g. failures).
    let p_site = if i.site.is_some() {
        rate_of(i.site.as_ref())
    } else {
        p_node
    };
    let w_p = {
        let n = i.site.map_or(0.0, |s| f64::from(s.succ + s.fail));
        n / (n + limits::SMART_SHRINK_K)
    };
    let mut l = w * l_site + (1.0 - w) * l_node;
    let p = w_p * p_site + (1.0 - w_p) * p_node;
    if let Some(bytes) = i.site_flow_bytes
        && bytes > limits::SMART_DOWNLOAD_SITE_BYTES
    {
        let tput = i
            .site
            .map(|s| s.throughput_ewma)
            .filter(|t| *t > 0.0)
            .or_else(|| i.node.map(|s| s.throughput_ewma).filter(|t| *t > 0.0));
        if let Some(kbps) = tput {
            // Time to move 1 MB.
            l += 1024.0 / f64::from(kbps) * 1000.0;
        }
    }
    let mut c = (l + (1.0 - p) * i.failure_penalty_ms) / i.weight.max(0.01);
    if i.health == Health::Suspect {
        c *= 2.0;
    }
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stat(lat: f32, succ: f32, fail: f32, samples: u32) -> Stat {
        Stat {
            connect_ewma: lat,
            succ,
            fail,
            samples,
            ..Stat::default()
        }
    }

    fn input(node: Stat) -> CostInput {
        CostInput {
            site: None,
            node: Some(node),
            health: Health::Healthy,
            weight: 1.0,
            failure_penalty_ms: 3000.0,
            site_flow_bytes: None,
        }
    }

    #[test]
    fn spec_example_reliable_beats_fast() {
        // 90 % / 200 ms vs 99 % / 350 ms (large sample counts).
        let a = cost(&input(stat(200.0, 899.0, 99.0, 1000)));
        let b = cost(&input(stat(350.0, 989.0, 9.0, 1000)));
        assert!((a - 500.0).abs() < 2.0, "{a}");
        assert!((b - 380.0).abs() < 2.0, "{b}");
        assert!(b < a);
    }

    #[test]
    fn shrinks_to_node_with_few_site_samples() {
        let mut i = input(stat(100.0, 50.0, 0.0, 50));
        i.site = Some(stat(1000.0, 1.0, 0.0, 1));
        let c = cost(&i);
        assert!(c < 500.0, "one site sample only moves it partly: {c}");
        i.site = Some(stat(1000.0, 100.0, 0.0, 100));
        assert!(cost(&i) > 900.0);
    }

    #[test]
    fn suspect_doubles_dead_excluded_weight_divides() {
        let base = cost(&input(stat(100.0, 100.0, 0.0, 100)));
        let mut i = input(stat(100.0, 100.0, 0.0, 100));
        i.health = Health::Suspect;
        assert!((cost(&i) - 2.0 * base).abs() < 1e-6);
        i.health = Health::Dead;
        assert!(cost(&i).is_infinite());
        i.health = Health::Healthy;
        i.weight = 2.0;
        assert!((cost(&i) - base / 2.0).abs() < 1e-6);
    }

    #[test]
    fn download_sites_add_transfer_time() {
        let mut s = stat(100.0, 100.0, 0.0, 100);
        s.throughput_ewma = 1024.0;
        let mut i = input(s);
        let without = cost(&i);
        i.site_flow_bytes = Some(5.0 * 1024.0 * 1024.0);
        assert!((cost(&i) - without - 1000.0).abs() < 1.0);
    }
}

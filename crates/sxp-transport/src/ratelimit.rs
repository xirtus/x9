//! Per-IP token-bucket rate limiter with strictly bounded memory for public UDP seed nodes.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Instant;

/// Default maximum number of tracked source IPs before oldest entries are evicted.
pub const DEFAULT_MAX_TRACKED_IPS: usize = 16_384;

#[derive(Debug, Clone)]
struct Bucket {
    tokens: f64,
    last_refill: Instant,
    last_seen: Instant,
}

/// Thread-safe per-IP token-bucket rate limiter with a hard cap on tracked source IPs.
///
/// Designed to run immediately after `UdpSocket::recv_from` so spoofed-IP floods
/// are dropped cheaply before any Noise cryptography or heap allocation.
#[derive(Debug)]
pub struct RateLimiter {
    rate_per_sec: f64,
    burst: f64,
    max_tracked_ips: usize,
    buckets: Mutex<HashMap<IpAddr, Bucket>>,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new(200.0, 400.0, DEFAULT_MAX_TRACKED_IPS)
    }
}

impl RateLimiter {
    /// Create a new per-IP token-bucket [`RateLimiter`].
    ///
    /// - `rate_per_sec`: sustained token refill rate per IP (packets/sec).
    /// - `burst`: maximum accumulated tokens (burst capacity) per IP.
    /// - `max_tracked_ips`: hard upper bound on tracked source IPs; when full, the
    ///   least-recently-seen IP is evicted so memory remains strictly bounded.
    pub fn new(rate_per_sec: f64, burst: f64, max_tracked_ips: usize) -> Self {
        let rate_per_sec = if rate_per_sec.is_finite() && rate_per_sec > 0.0 {
            rate_per_sec
        } else {
            0.0
        };
        let burst = if burst.is_finite() && burst > 0.0 {
            burst
        } else {
            0.0
        };
        let max_tracked_ips = max_tracked_ips.max(1);
        Self {
            rate_per_sec,
            burst,
            max_tracked_ips,
            buckets: Mutex::new(HashMap::with_capacity(max_tracked_ips.min(1024))),
        }
    }

    /// Check whether a single packet from `ip` should be allowed at the current instant.
    ///
    /// Returns `true` if a token was available (and consumed), or `false` if the IP
    /// has exhausted its bucket and the packet should be silently dropped.
    pub fn allow(&self, ip: IpAddr) -> bool {
        self.allow_at(ip, Instant::now())
    }

    /// Return the current number of tracked source IPs in the bounded table.
    pub fn tracked_ips(&self) -> usize {
        self.buckets.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    fn allow_at(&self, ip: IpAddr, now: Instant) -> bool {
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());

        if let Some(bucket) = map.get_mut(&ip) {
            let elapsed = now
                .saturating_duration_since(bucket.last_refill)
                .as_secs_f64();
            if elapsed > 0.0 {
                bucket.tokens = (bucket.tokens + elapsed * self.rate_per_sec).min(self.burst);
                bucket.last_refill = now;
            }
            bucket.last_seen = now;
            if bucket.tokens >= 1.0 {
                bucket.tokens -= 1.0;
                true
            } else {
                false
            }
        } else {
            if map.len() >= self.max_tracked_ips {
                if let Some(oldest_ip) = map
                    .iter()
                    .min_by_key(|(_, b)| b.last_seen)
                    .map(|(&addr, _)| addr)
                {
                    map.remove(&oldest_ip);
                }
            }
            let (allowed, remaining) = if self.burst >= 1.0 {
                (true, self.burst - 1.0)
            } else {
                (false, self.burst)
            };
            map.insert(
                ip,
                Bucket {
                    tokens: remaining,
                    last_refill: now,
                    last_seen: now,
                },
            );
            allowed
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::time::Duration;

    #[test]
    fn allows_burst_then_throttles_when_exhausted() {
        let limiter = RateLimiter::new(10.0, 5.0, 16);
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let t0 = Instant::now();

        for _ in 0..5 {
            assert!(limiter.allow_at(ip, t0));
        }
        // Bucket is now exhausted at the same instant.
        assert!(!limiter.allow_at(ip, t0));
        assert!(!limiter.allow_at(ip, t0));

        // Another IP has its own independent bucket.
        let other = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        assert!(limiter.allow_at(other, t0));
    }

    #[test]
    fn refills_tokens_over_time() {
        let limiter = RateLimiter::new(50.0, 2.0, 16);
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
        let t0 = Instant::now();

        // Exhaust burst of 2.
        assert!(limiter.allow_at(ip, t0));
        assert!(limiter.allow_at(ip, t0));
        assert!(!limiter.allow_at(ip, t0));

        // 10 ms at 50 tokens/s = 0.5 tokens -> still throttled.
        let t1 = t0 + Duration::from_millis(10);
        assert!(!limiter.allow_at(ip, t1));

        // +15 ms (total 25 ms = 1.25 tokens) -> 1 packet allowed, next throttled.
        let t2 = t0 + Duration::from_millis(25);
        assert!(limiter.allow_at(ip, t2));
        assert!(!limiter.allow_at(ip, t2));

        // Long idle caps refill at `burst` (2.0), never exceeding burst.
        let t3 = t2 + Duration::from_secs(10);
        assert!(limiter.allow_at(ip, t3));
        assert!(limiter.allow_at(ip, t3));
        assert!(!limiter.allow_at(ip, t3));
    }

    #[test]
    fn real_clock_allow_refills_after_sleep() {
        let limiter = RateLimiter::new(100.0, 1.0, 16);
        let ip = IpAddr::V6(Ipv6Addr::LOCALHOST);

        assert!(limiter.allow(ip));
        assert!(!limiter.allow(ip));

        std::thread::sleep(Duration::from_millis(20));
        assert!(limiter.allow(ip));
    }

    #[test]
    fn bounded_ip_table_evicts_oldest_entries() {
        let limiter = RateLimiter::new(10.0, 2.0, 3);
        let t0 = Instant::now();

        let ip1 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2));
        let ip3 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 3));
        let ip4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 4));

        // Exhaust ip1 at t0, then touch ip2 at t0+1ms and ip3 at t0+2ms.
        assert!(limiter.allow_at(ip1, t0));
        assert!(limiter.allow_at(ip1, t0));
        assert!(!limiter.allow_at(ip1, t0));

        assert!(limiter.allow_at(ip2, t0 + Duration::from_millis(1)));
        assert!(limiter.allow_at(ip3, t0 + Duration::from_millis(2)));
        assert_eq!(limiter.tracked_ips(), 3);

        // Adding ip4 must evict oldest (ip1), keeping table bounded at 3.
        assert!(limiter.allow_at(ip4, t0 + Duration::from_millis(3)));
        assert_eq!(limiter.tracked_ips(), 3);

        // Because ip1 was evicted, re-seeing ip1 allocates a fresh full bucket (allowed).
        assert!(limiter.allow_at(ip1, t0 + Duration::from_millis(4)));
        assert_eq!(limiter.tracked_ips(), 3);

        // Flood with 100 distinct spoofed IPs and verify table never exceeds max_tracked_ips.
        for i in 0u8..100 {
            let spoofed = IpAddr::V4(Ipv4Addr::new(10, 0, 0, i));
            let _ = limiter.allow_at(spoofed, t0 + Duration::from_millis(10 + u64::from(i)));
            assert!(limiter.tracked_ips() <= 3);
        }
    }
}

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::protocol::CacheStats;

/// TTLs longer than this are shortened to it. It's still effectively
/// forever, and it keeps adding the TTL to the current time from overflowing.
const MAX_TTL: Duration = Duration::from_secs(100 * 365 * 24 * 60 * 60);

/// Cached secrets, each kept until its TTL passes. A value is dropped, which
/// wipes it, as soon as it leaves the map: when it's cleared, evicted,
/// replaced, or removed after expiring.
pub struct Cache {
    state: Mutex<State>,
    max_entries: usize,
    ttl: Duration,
}

struct State {
    entries: HashMap<String, Entry>,
    hits: u64,
    misses: u64,
}

struct Entry {
    value: Zeroizing<Vec<u8>>,
    expires_at: Instant,
}

impl Cache {
    pub fn new(max_entries: u64, ttl_seconds: u64) -> Self {
        Self {
            state: Mutex::new(State {
                entries: HashMap::new(),
                hits: 0,
                misses: 0,
            }),
            max_entries: usize::try_from(max_entries).unwrap_or(usize::MAX),
            ttl: Duration::from_secs(ttl_seconds).min(MAX_TTL),
        }
    }

    /// The lock is never held across an `.await`, so a plain mutex is
    /// enough. Nothing can panic partway through changing the map, so a
    /// poisoned lock is used as it is.
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn get(&self, key: &str) -> Option<Zeroizing<Vec<u8>>> {
        let now = Instant::now();
        let mut guard = self.lock();
        let state = &mut *guard;

        let value = match state.entries.get(key) {
            Some(entry) if entry.expires_at > now => Some(entry.value.clone()),
            _ => None,
        };

        if value.is_some() {
            state.hits += 1;
        } else {
            state.misses += 1;
            // An expired entry is removed now instead of at the next
            // maintenance run.
            state.entries.remove(key);
        }

        value
    }

    pub fn insert(&self, key: &str, value: Zeroizing<Vec<u8>>) {
        if self.max_entries == 0 {
            return;
        }

        let now = Instant::now();
        let mut state = self.lock();

        if !state.entries.contains_key(key) && state.entries.len() >= self.max_entries {
            state.remove_expired(now);
            if state.entries.len() >= self.max_entries {
                state.evict_soonest_to_expire();
            }
        }

        // A value already stored under this key is dropped here.
        state.entries.insert(
            key.to_string(),
            Entry {
                value,
                expires_at: now + self.ttl,
            },
        );
    }

    /// Remove every entry whose TTL has passed. The daemon runs this on a
    /// timer, so an expired value doesn't stay in memory until its key is
    /// next read.
    pub fn remove_expired(&self) {
        self.lock().remove_expired(Instant::now());
    }

    pub fn clear(&self) {
        let mut state = self.lock();
        state.entries.clear();
        state.hits = 0;
        state.misses = 0;
    }

    pub fn stats(&self) -> CacheStats {
        let mut state = self.lock();
        // Count only entries that can still be served.
        state.remove_expired(Instant::now());
        let total = state.hits + state.misses;

        CacheStats {
            entries: state.entries.len() as u64,
            hits: state.hits,
            misses: state.misses,
            hit_rate: if total > 0 {
                state.hits as f64 / total as f64
            } else {
                0.0
            },
        }
    }
}

impl State {
    fn remove_expired(&mut self, now: Instant) {
        self.entries.retain(|_, entry| entry.expires_at > now);
    }

    fn evict_soonest_to_expire(&mut self) {
        let soonest = self
            .entries
            .iter()
            .min_by_key(|(_, entry)| entry.expires_at)
            .map(|(key, _)| key.clone());

        if let Some(key) = soonest {
            self.entries.remove(&key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(value: &[u8]) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(value.to_vec())
    }

    /// The keys in the map, sorted, including expired ones not yet removed.
    fn stored(cache: &Cache) -> Vec<String> {
        let mut keys: Vec<String> = cache.lock().entries.keys().cloned().collect();
        keys.sort();
        keys
    }

    #[test]
    fn insert_then_get_returns_the_value() {
        let cache = Cache::new(10, 60);
        cache.insert("k", secret(b"v"));

        assert_eq!(
            cache.get("k").as_deref().map(Vec::as_slice),
            Some(&b"v"[..])
        );
        assert!(cache.get("missing").is_none());
        let stats = cache.stats();
        assert_eq!((stats.entries, stats.hits, stats.misses), (1, 1, 1));
    }

    #[test]
    fn insert_replaces_an_existing_value() {
        let cache = Cache::new(10, 60);
        cache.insert("k", secret(b"old"));
        cache.insert("k", secret(b"new"));

        assert_eq!(
            cache.get("k").as_deref().map(Vec::as_slice),
            Some(&b"new"[..])
        );
        assert_eq!(stored(&cache), ["k"]);
    }

    #[test]
    fn clear_drops_entries_and_resets_stats() {
        let cache = Cache::new(10, 60);
        cache.insert("k", secret(b"v"));
        cache.get("k");

        cache.clear();

        assert!(stored(&cache).is_empty());
        let stats = cache.stats();
        assert_eq!((stats.entries, stats.hits, stats.misses), (0, 0, 0));
    }

    #[test]
    fn maintenance_removes_only_expired_entries() {
        let fresh = Cache::new(10, 60);
        fresh.insert("k", secret(b"v"));
        fresh.remove_expired();
        assert_eq!(stored(&fresh), ["k"]);

        // With a zero TTL, an entry has expired as soon as it's stored.
        let expired = Cache::new(10, 0);
        expired.insert("k", secret(b"v"));
        assert_eq!(stored(&expired), ["k"]);
        expired.remove_expired();
        assert!(stored(&expired).is_empty());
    }

    #[test]
    fn expired_entry_is_a_miss_and_is_removed() {
        let cache = Cache::new(10, 0);
        cache.insert("k", secret(b"v"));

        assert!(cache.get("k").is_none());
        assert!(stored(&cache).is_empty());
        assert_eq!(cache.stats().misses, 1);
    }

    #[test]
    fn full_cache_evicts_the_entry_closest_to_expiry() {
        let cache = Cache::new(3, 60);
        for key in ["a", "b", "c"] {
            cache.insert(key, secret(b"v"));
            // Gives each entry a later expiry than the one before.
            std::thread::sleep(Duration::from_millis(1));
        }

        // Storing a key that's already there evicts nothing, and gives it
        // the latest expiry.
        cache.insert("a", secret(b"v2"));
        assert_eq!(stored(&cache), ["a", "b", "c"]);
        std::thread::sleep(Duration::from_millis(1));

        cache.insert("d", secret(b"v"));
        assert_eq!(stored(&cache), ["a", "c", "d"]);
    }

    #[test]
    fn zero_max_entries_stores_nothing() {
        let cache = Cache::new(0, 60);
        cache.insert("k", secret(b"v"));

        assert!(stored(&cache).is_empty());
    }
}

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};

use crate::protocol::{CacheStats, Secret};

/// TTLs longer than this are shortened to it. It's still effectively
/// forever, and it keeps adding the TTL to the current time from overflowing.
const MAX_TTL: Duration = Duration::from_secs(100 * 365 * 24 * 60 * 60);

/// The most that cached keys and values may add up to. It's several times the
/// largest message, so any value a client can send fits.
const MAX_BYTES: usize = 64 * 1024 * 1024;

/// Cached secrets, each kept until its TTL passes, counting time the machine
/// spends asleep. A value is dropped, which wipes it, as soon as it leaves
/// the map: when it's cleared, evicted, replaced, or removed after expiring.
pub struct Cache {
    state: Mutex<State>,
    max_entries: usize,
    max_bytes: usize,
    ttl: Duration,
}

struct State {
    entries: HashMap<String, Entry>,
    hits: u64,
    misses: u64,
}

struct Entry {
    value: Secret,
    expires_at: Instant,
    /// `None` when adding the TTL to the wall clock overflows, which leaves
    /// `expires_at` to end the entry.
    expires_at_wall: Option<SystemTime>,
}

impl Entry {
    fn new(value: Secret, now: Now, ttl: Duration) -> Self {
        Self {
            value,
            expires_at: now.instant + ttl,
            expires_at_wall: now.wall.checked_add(ttl),
        }
    }

    /// Whether neither clock has reached the entry's expiry yet.
    fn is_live(&self, now: Now) -> bool {
        self.expires_at > now.instant && self.expires_at_wall.is_none_or(|at| at > now.wall)
    }
}

/// The current time on both clocks. `Instant` stops while the machine is
/// asleep on Linux, so on its own it would serve a secret after waking for
/// whatever was left of its TTL. The wall clock keeps counting through sleep
/// but can be set back, and then `Instant` still ends the entry on time.
/// Setting the wall clock forward only expires entries early.
#[derive(Clone, Copy)]
struct Now {
    instant: Instant,
    wall: SystemTime,
}

impl Now {
    fn get() -> Self {
        Self {
            instant: Instant::now(),
            wall: SystemTime::now(),
        }
    }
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
            max_bytes: MAX_BYTES,
            ttl: Duration::from_secs(ttl_seconds).min(MAX_TTL),
        }
    }

    /// The lock is never held across an `.await`, so a plain mutex is
    /// enough. Nothing can panic partway through changing the map, so a
    /// poisoned lock is used as it is.
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn get(&self, key: &str) -> Option<Secret> {
        self.get_at(key, Now::get())
    }

    fn get_at(&self, key: &str, now: Now) -> Option<Secret> {
        let mut guard = self.lock();
        let state = &mut *guard;

        let value = match state.entries.get(key) {
            Some(entry) if entry.is_live(now) => Some(entry.value.clone()),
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

    pub fn insert(&self, key: &str, value: Secret) {
        if self.max_entries == 0 {
            return;
        }

        let now = Now::get();
        let mut state = self.lock();

        // A value already stored under this key is dropped here, so it
        // doesn't count against either limit.
        state.entries.remove(key);

        let size = key.len() + value.as_bytes().len();
        if size > self.max_bytes {
            return;
        }

        let room = self.max_bytes - size;
        if state.entries.len() >= self.max_entries || state.bytes() > room {
            state.remove_expired(now);
            while state.entries.len() >= self.max_entries || state.bytes() > room {
                state.evict_soonest_to_expire();
            }
        }

        state
            .entries
            .insert(key.to_string(), Entry::new(value, now, self.ttl));
    }

    /// Remove every entry whose TTL has passed. The daemon runs this on a
    /// timer, so an expired value doesn't stay in memory until its key is
    /// next read.
    pub fn remove_expired(&self) {
        self.lock().remove_expired(Now::get());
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
        state.remove_expired(Now::get());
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
    fn remove_expired(&mut self, now: Now) {
        self.entries.retain(|_, entry| entry.is_live(now));
    }

    /// The total size of the keys and values stored.
    fn bytes(&self) -> usize {
        self.entries
            .iter()
            .map(|(key, entry)| key.len() + entry.value.as_bytes().len())
            .sum()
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

    fn secret(value: &[u8]) -> Secret {
        Secret::new(value.to_vec())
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
            cache.get("k").as_ref().map(Secret::as_bytes),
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
            cache.get("k").as_ref().map(Secret::as_bytes),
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
    fn cache_over_its_byte_limit_evicts_until_the_new_entry_fits() {
        let mut cache = Cache::new(10, 60);
        cache.max_bytes = 12;
        for key in ["a", "b", "c"] {
            // Each entry is 4 bytes, counting its key.
            cache.insert(key, secret(b"123"));
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(stored(&cache), ["a", "b", "c"]);

        cache.insert("d", secret(b"1234567"));
        assert_eq!(stored(&cache), ["c", "d"]);

        // The key counts toward the limit, and an entry that can never fit
        // evicts nothing.
        cache.insert("a-long-key-name", secret(b""));
        assert_eq!(stored(&cache), ["c", "d"]);
    }

    #[test]
    fn larger_replacement_makes_room_and_keeps_its_own_key() {
        let mut cache = Cache::new(10, 60);
        cache.max_bytes = 12;
        for key in ["a", "b", "c"] {
            cache.insert(key, secret(b"123"));
            std::thread::sleep(Duration::from_millis(1));
        }

        cache.insert("a", secret(b"1234567"));

        assert_eq!(stored(&cache), ["a", "c"]);
    }

    #[test]
    fn zero_max_entries_stores_nothing() {
        let cache = Cache::new(0, 60);
        cache.insert("k", secret(b"v"));

        assert!(stored(&cache).is_empty());
    }

    #[test]
    fn entry_expires_when_only_the_wall_clock_passes_the_ttl() {
        // This is what sleep looks like on Linux, where `Instant` stops.
        // Setting the wall clock forward looks the same.
        let cache = Cache::new(10, 60);
        cache.insert("k", secret(b"v"));
        let now = Now::get();
        let after_sleep = Now {
            wall: now.wall + Duration::from_secs(61),
            ..now
        };

        assert!(cache.get_at("k", now).is_some());
        assert!(cache.get_at("k", after_sleep).is_none());
        assert!(stored(&cache).is_empty());
    }

    #[test]
    fn maintenance_removes_entries_that_expired_during_sleep() {
        let cache = Cache::new(10, 60);
        cache.insert("k", secret(b"v"));
        let now = Now::get();

        cache.lock().remove_expired(Now {
            wall: now.wall + Duration::from_secs(61),
            ..now
        });

        assert!(stored(&cache).is_empty());
    }

    #[test]
    fn setting_the_wall_clock_back_does_not_extend_the_ttl() {
        let cache = Cache::new(10, 60);
        cache.insert("k", secret(b"v"));
        let now = Now::get();
        let wall = now.wall - Duration::from_secs(60 * 60);

        assert!(cache.get_at("k", Now { wall, ..now }).is_some());
        let after_ttl = Now {
            instant: now.instant + Duration::from_secs(61),
            wall,
        };
        assert!(cache.get_at("k", after_ttl).is_none());
    }

    #[test]
    fn entry_without_a_wall_clock_expiry_ends_by_instant() {
        let now = Now::get();
        let entry = Entry {
            value: secret(b"v"),
            expires_at: now.instant + Duration::from_secs(60),
            expires_at_wall: None,
        };

        assert!(entry.is_live(now));
        assert!(!entry.is_live(Now {
            instant: now.instant + Duration::from_secs(60),
            ..now
        }));
    }
}

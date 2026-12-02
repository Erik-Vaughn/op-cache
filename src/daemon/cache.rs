use moka::future::Cache as MokaCache;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use zeroize::Zeroizing;

use crate::protocol::CacheStats;

pub struct Cache {
    inner: MokaCache<String, Zeroizing<Vec<u8>>>,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl Cache {
    pub fn new(max_entries: u64, ttl_seconds: u64) -> Self {
        let inner = MokaCache::builder()
            .max_capacity(max_entries)
            .time_to_live(Duration::from_secs(ttl_seconds))
            .build();

        Self {
            inner,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    pub async fn get(&self, key: &str) -> Option<Zeroizing<Vec<u8>>> {
        let result = self.inner.get(key).await;

        if result.is_some() {
            self.hits.fetch_add(1, Ordering::Relaxed);
        } else {
            self.misses.fetch_add(1, Ordering::Relaxed);
        }

        result
    }

    pub async fn insert(&self, key: &str, value: Zeroizing<Vec<u8>>) {
        self.inner.insert(key.to_string(), value).await;
    }

    /// Drop entries that expired or were invalidated. moka only does this
    /// during cache operations, so without a periodic call an expired secret
    /// can sit in memory long after its TTL.
    pub async fn run_pending_tasks(&self) {
        self.inner.run_pending_tasks().await;
    }

    pub async fn clear(&self) {
        self.inner.invalidate_all();
        self.inner.run_pending_tasks().await;
        self.hits.store(0, Ordering::Relaxed);
        self.misses.store(0, Ordering::Relaxed);
    }

    pub async fn stats(&self) -> CacheStats {
        self.inner.run_pending_tasks().await;
        let hits = self.hits.load(Ordering::Relaxed);
        let misses = self.misses.load(Ordering::Relaxed);
        let total = hits + misses;

        CacheStats {
            entries: self.inner.entry_count(),
            hits,
            misses,
            hit_rate: if total > 0 {
                hits as f64 / total as f64
            } else {
                0.0
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn secret(value: &[u8]) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(value.to_vec())
    }

    #[tokio::test]
    async fn insert_then_get_returns_the_value() {
        let cache = Cache::new(10, 60);
        cache.insert("k", secret(b"v")).await;

        assert_eq!(
            cache.get("k").await.as_deref().map(Vec::as_slice),
            Some(&b"v"[..])
        );
        assert!(cache.get("missing").await.is_none());
    }

    #[tokio::test]
    async fn clear_drops_entries_and_resets_stats() {
        let cache = Cache::new(10, 60);
        cache.insert("k", secret(b"v")).await;
        assert_eq!(cache.stats().await.entries, 1);

        cache.clear().await;

        assert!(cache.get("k").await.is_none());
        let stats = cache.stats().await;
        assert_eq!(stats.entries, 0);
        assert_eq!(stats.hits, 0);
    }

    #[tokio::test]
    async fn maintenance_drops_expired_entries() {
        let cache = Cache::new(10, 1);
        cache.insert("k", secret(b"v")).await;
        cache.run_pending_tasks().await;
        assert_eq!(cache.inner.entry_count(), 1);

        tokio::time::sleep(Duration::from_millis(1500)).await;
        cache.run_pending_tasks().await;

        assert_eq!(cache.inner.entry_count(), 0);
    }
}

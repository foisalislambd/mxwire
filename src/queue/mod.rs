//! Persistent, crash-safe asynchronous mail queue and exponential-backoff retry scheduler.

mod error;
mod fs_store;
mod message;
mod retry;
mod scheduler;
mod schema;
mod store;

pub use error::QueueError;
pub use fs_store::{FsQueue, FsQueueStore};
pub use message::{DsnMetadata, EnqueueRequest, QueueStats, QueueStatus, QueuedMessage};
pub use retry::RetryPolicy;
pub use scheduler::{
    BounceHandler, DeliveryHandler, DeliveryOutcome, NoopBounceHandler, QueueScheduler,
};
pub use schema::POSTGRES_SCHEMA_SQL;
pub use store::QueueStore;

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use async_trait::async_trait;

    use super::*;

    struct FlakyHandler {
        fail_times: u32,
        calls: AtomicU32,
    }

    #[async_trait]
    impl DeliveryHandler for FlakyHandler {
        async fn deliver(&self, _message: &QueuedMessage, _body: &[u8]) -> DeliveryOutcome {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            if n < self.fail_times {
                DeliveryOutcome::TransientFailure("421 temporary failure".to_string())
            } else {
                DeliveryOutcome::Delivered
            }
        }
    }

    struct CountingBounceHandler {
        bounces: AtomicU32,
    }

    #[async_trait]
    impl BounceHandler for CountingBounceHandler {
        async fn on_bounce(&self, _message: &QueuedMessage, _reason: &str) {
            self.bounces.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn fs_queue_enqueue_hold_flush_corrupt_recover_and_stats() {
        let dir = tempfile::tempdir().unwrap();
        let store = FsQueueStore::open(dir.path()).await.unwrap();

        let msg = store
            .enqueue(EnqueueRequest {
                sender: "alice@example.com".to_string(),
                recipients: vec!["bob@example.org".to_string()],
                body: b"Subject: Test\r\n\r\nBody".to_vec(),
                client_ip: Some("127.0.0.1".to_string()),
                auth_user: None,
            })
            .await
            .unwrap();

        assert_eq!(msg.status, QueueStatus::Active);
        assert_eq!(
            store.read_body(msg.id).await.unwrap(),
            b"Subject: Test\r\n\r\nBody"
        );

        // Hold & release
        store
            .mark_held(msg.id, Some("admin hold".to_string()))
            .await
            .unwrap();
        assert_eq!(store.stats().await.unwrap().held, 1);
        store.release_held(msg.id).await.unwrap();
        assert_eq!(store.stats().await.unwrap().active, 1);

        // Defer & flush
        let future = chrono::Utc::now() + chrono::Duration::hours(1);
        store
            .mark_deferred(msg.id, future, "421 busy".to_string())
            .await
            .unwrap();
        assert_eq!(store.stats().await.unwrap().deferred, 1);
        assert_eq!(store.flush_deferred().await.unwrap(), 1);
        assert_eq!(store.stats().await.unwrap().active, 1);

        // Simulate crash while in-flight
        store.mark_in_flight(msg.id).await.unwrap();
        assert_eq!(store.stats().await.unwrap().in_flight, 1);

        let recovered = store.recover_in_flight().await.unwrap();
        assert_eq!(recovered, 1);
        assert_eq!(store.stats().await.unwrap().active, 1);

        // Mark corrupt
        store
            .mark_corrupt(msg.id, "bad body".to_string())
            .await
            .unwrap();
        assert_eq!(store.stats().await.unwrap().corrupt, 1);
    }

    #[tokio::test]
    async fn scheduler_defers_and_bounces_with_bounce_handler() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(FsQueueStore::open(dir.path()).await.unwrap());
        let handler = Arc::new(FlakyHandler {
            fail_times: 5,
            calls: AtomicU32::new(0),
        });
        let bounce_counter = Arc::new(CountingBounceHandler {
            bounces: AtomicU32::new(0),
        });

        let msg = store
            .enqueue(EnqueueRequest {
                sender: "alice@example.com".to_string(),
                recipients: vec!["bob@example.org".to_string()],
                body: b"Subject: Retry\r\n\r\nBody".to_vec(),
                client_ip: None,
                auth_user: None,
            })
            .await
            .unwrap();

        let policy = RetryPolicy {
            initial_delay_secs: 0,
            max_delay_secs: 1,
            backoff_multiplier: 2.0,
            max_age_secs: 60,
            max_attempts: 2,
        };

        let sched = QueueScheduler::new(
            Arc::clone(&store),
            handler,
            policy,
            Duration::from_millis(10),
            2,
        )
        .with_bounce_handler(Arc::clone(&bounce_counter) as Arc<dyn BounceHandler>);

        // First attempt -> deferred
        assert_eq!(sched.process_due_once().await.unwrap(), 1);
        assert_eq!(
            store.get_metadata(msg.id).await.unwrap().status,
            QueueStatus::Deferred
        );
        assert_eq!(bounce_counter.bounces.load(Ordering::SeqCst), 0);

        assert_eq!(store.flush_deferred().await.unwrap(), 1);

        // Second attempt -> max_attempts=2 reached -> bounced + bounce
        // handler invoked, then removed so the queue shrinks.
        assert_eq!(sched.process_due_once().await.unwrap(), 1);
        assert!(store.get_metadata(msg.id).await.is_err());
        assert_eq!(store.list().await.unwrap().len(), 0);
        assert_eq!(bounce_counter.bounces.load(Ordering::SeqCst), 1);
    }

    struct DomainConcurrencyTracker {
        slow_active: AtomicU32,
        slow_peak: AtomicU32,
        total_active: AtomicU32,
        total_peak: AtomicU32,
    }

    #[async_trait]
    impl DeliveryHandler for DomainConcurrencyTracker {
        async fn deliver(&self, message: &QueuedMessage, _body: &[u8]) -> DeliveryOutcome {
            let cur_total = self.total_active.fetch_add(1, Ordering::SeqCst) + 1;
            self.total_peak.fetch_max(cur_total, Ordering::SeqCst);

            let is_slow = message
                .recipients
                .first()
                .is_some_and(|r| r.ends_with("@slow.example"));
            if is_slow {
                let cur_slow = self.slow_active.fetch_add(1, Ordering::SeqCst) + 1;
                self.slow_peak.fetch_max(cur_slow, Ordering::SeqCst);
            }

            tokio::time::sleep(Duration::from_millis(60)).await;

            if is_slow {
                self.slow_active.fetch_sub(1, Ordering::SeqCst);
            }
            self.total_active.fetch_sub(1, Ordering::SeqCst);
            DeliveryOutcome::Delivered
        }
    }

    #[tokio::test]
    async fn scheduler_enforces_per_domain_concurrency_limit() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(FsQueueStore::open(dir.path()).await.unwrap());
        let tracker = Arc::new(DomainConcurrencyTracker {
            slow_active: AtomicU32::new(0),
            slow_peak: AtomicU32::new(0),
            total_active: AtomicU32::new(0),
            total_peak: AtomicU32::new(0),
        });

        for rcpt in ["a@slow.example", "b@slow.example", "c@fast.example"] {
            store
                .enqueue(EnqueueRequest {
                    sender: "sender@example.com".to_string(),
                    recipients: vec![rcpt.to_string()],
                    body: b"Subject: Concurrency\r\n\r\nBody".to_vec(),
                    client_ip: None,
                    auth_user: None,
                })
                .await
                .unwrap();
        }

        let sched = QueueScheduler::new(
            Arc::clone(&store),
            Arc::clone(&tracker),
            RetryPolicy::default(),
            Duration::from_millis(10),
            4,
        )
        .with_max_per_domain_concurrency(1);

        assert_eq!(sched.process_due_once().await.unwrap(), 3);
        assert_eq!(tracker.slow_peak.load(Ordering::SeqCst), 1);
        assert!(tracker.total_peak.load(Ordering::SeqCst) >= 2);
    }
}

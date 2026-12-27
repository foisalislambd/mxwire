use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use tokio::sync::{watch, Semaphore};
use tracing::{error, info, warn};

use crate::queue::{QueueError, QueueStatus, QueueStore, QueuedMessage, RetryPolicy};

/// Outcome returned by a `DeliveryHandler` for a single delivery attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryOutcome {
    Delivered,
    TransientFailure(String),
    PermanentFailure(String),
    /// Park in the queue as Held (transport `hold:` policy): no retry,
    /// no bounce, until an operator releases it.
    Held(String),
}

/// Pluggable outbound/local delivery handler invoked by `QueueScheduler`.
#[async_trait]
pub trait DeliveryHandler: Send + Sync + 'static {
    async fn deliver(&self, message: &QueuedMessage, body: &[u8]) -> DeliveryOutcome;
}

/// Pluggable hook invoked on bounce, delay, or delivery to generate RFC 3464/3461 DSN reports.
#[async_trait]
pub trait BounceHandler: Send + Sync + 'static {
    async fn on_bounce(&self, message: &QueuedMessage, reason: &str);

    /// Invoked when a message is deferred after a transient failure (for `NOTIFY=DELAY` DSNs).
    async fn on_delay(&self, _message: &QueuedMessage, _reason: &str) {}

    /// Invoked when a message is successfully delivered (for `NOTIFY=SUCCESS` DSNs).
    async fn on_delivered(&self, _message: &QueuedMessage) {}
}

/// Default no-op bounce handler.
#[derive(Debug, Default)]
pub struct NoopBounceHandler;

#[async_trait]
impl BounceHandler for NoopBounceHandler {
    async fn on_bounce(&self, _message: &QueuedMessage, _reason: &str) {}
}

/// Asynchronous mail queue worker with bounded global and per-destination-domain concurrency,
/// exponential backoff, and RFC 3464/3461 DSN callback support.
pub struct QueueScheduler<S: QueueStore + 'static, H: DeliveryHandler> {
    store: Arc<S>,
    handler: Arc<H>,
    bounce_handler: Arc<dyn BounceHandler>,
    retry_policy: RetryPolicy,
    poll_interval: Duration,
    max_concurrency: usize,
    max_per_domain_concurrency: usize,
    domain_semaphores: Arc<Mutex<HashMap<String, Arc<Semaphore>>>>,
}

impl<S: QueueStore + 'static, H: DeliveryHandler> std::fmt::Debug for QueueScheduler<S, H> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QueueScheduler")
            .field("retry_policy", &self.retry_policy)
            .field("poll_interval", &self.poll_interval)
            .field("max_concurrency", &self.max_concurrency)
            .field(
                "max_per_domain_concurrency",
                &self.max_per_domain_concurrency,
            )
            .finish_non_exhaustive()
    }
}

impl<S: QueueStore + 'static, H: DeliveryHandler> QueueScheduler<S, H> {
    pub fn new(
        store: Arc<S>,
        handler: Arc<H>,
        retry_policy: RetryPolicy,
        poll_interval: Duration,
        max_concurrency: usize,
    ) -> Self {
        Self {
            store,
            handler,
            bounce_handler: Arc::new(NoopBounceHandler),
            retry_policy,
            poll_interval,
            max_concurrency: max_concurrency.max(1),
            max_per_domain_concurrency: 5,
            domain_semaphores: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Set the maximum concurrent deliveries allowed to any single destination domain
    /// (analogous to Postfix `default_destination_concurrency_limit`).
    pub fn with_max_per_domain_concurrency(mut self, limit: usize) -> Self {
        self.max_per_domain_concurrency = limit.max(1);
        self
    }

    /// Attach a `BounceHandler` to generate RFC 3464/3461 DSN reports.
    pub fn with_bounce_handler(mut self, bounce_handler: Arc<dyn BounceHandler>) -> Self {
        self.bounce_handler = bounce_handler;
        self
    }

    fn domain_semaphore(&self, domain: &str) -> Arc<Semaphore> {
        let mut guard = self
            .domain_semaphores
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(
            guard
                .entry(domain.to_ascii_lowercase())
                .or_insert_with(|| Arc::new(Semaphore::new(self.max_per_domain_concurrency))),
        )
    }

    /// Process a single batch of due messages (useful for deterministic tests and CLI flushes).
    pub async fn process_due_once(&self) -> Result<usize, QueueError> {
        let now = Utc::now();
        let due = self.store.fetch_due(now, self.max_concurrency).await?;
        let count = due.len();
        if count == 0 {
            return Ok(0);
        }

        let global_sem = Arc::new(Semaphore::new(self.max_concurrency));
        let mut tasks = Vec::with_capacity(count);

        for msg in due {
            let domain = primary_recipient_domain(&msg);
            let domain_sem = self.domain_semaphore(&domain);
            let global_sem_clone = Arc::clone(&global_sem);
            let store = Arc::clone(&self.store);
            let handler = Arc::clone(&self.handler);
            let bounce_handler = Arc::clone(&self.bounce_handler);
            let policy = self.retry_policy.clone();

            tasks.push(tokio::spawn(async move {
                let Ok(_domain_permit) = domain_sem.acquire_owned().await else {
                    return;
                };
                let Ok(_global_permit) = global_sem_clone.acquire_owned().await else {
                    return;
                };
                let id = msg.id;
                let Ok(in_flight) = store.mark_in_flight(id).await else {
                    return;
                };
                let Ok(body) = store.read_body(id).await else {
                    let _ = store
                        .mark_corrupt(id, "message body missing from queue store".to_string())
                        .await;
                    return;
                };

                match handler.deliver(&in_flight, &body).await {
                    DeliveryOutcome::Delivered => {
                        info!(queue_id = %id, "message delivered");
                        if let Ok(delivered) = store.mark_delivered(id).await {
                            bounce_handler.on_delivered(&delivered).await;
                        }
                        // Terminal state: remove from the queue so the
                        // queue shrinks after delivery instead of listing
                        // delivered mail forever.
                        if let Err(e) = store.delete(id).await {
                            warn!(queue_id = %id, error = %e, "failed to remove delivered message from queue");
                        }
                    }
                    DeliveryOutcome::Held(reason) => {
                        warn!(queue_id = %id, %reason, "message held by delivery policy");
                        if let Err(e) = store.mark_held(id, Some(reason)).await {
                            warn!(queue_id = %id, error = %e, "failed to mark message held");
                        }
                    }
                    DeliveryOutcome::PermanentFailure(reason) => {
                        warn!(queue_id = %id, %reason, "permanent delivery failure; bouncing");
                        if let Ok(bounced) = store.mark_bounced(id, reason.clone()).await {
                            bounce_handler.on_bounce(&bounced, &reason).await;
                        }
                        if let Err(e) = store.delete(id).await {
                            warn!(queue_id = %id, error = %e, "failed to remove bounced message from queue");
                        }
                    }
                    DeliveryOutcome::TransientFailure(reason) => {
                        let age_secs = (Utc::now() - in_flight.created_at).num_seconds();
                        if policy.should_bounce(in_flight.attempts, age_secs) {
                            warn!(
                                queue_id = %id,
                                attempts = in_flight.attempts,
                                %reason,
                                "retry limit reached; bouncing"
                            );
                            if let Ok(bounced) = store.mark_bounced(id, reason.clone()).await {
                                bounce_handler.on_bounce(&bounced, &reason).await;
                            }
                            if let Err(e) = store.delete(id).await {
                                warn!(queue_id = %id, error = %e, "failed to remove bounced message from queue");
                            }
                        } else {
                            let delay = policy.next_delay(in_flight.attempts);
                            let next_at = Utc::now()
                                + chrono::Duration::from_std(delay)
                                    .unwrap_or_else(|_| chrono::Duration::seconds(60));
                            warn!(
                                queue_id = %id,
                                attempts = in_flight.attempts,
                                next_attempt_at = %next_at,
                                %reason,
                                "transient failure; deferring message"
                            );
                            if let Ok(deferred) =
                                store.mark_deferred(id, next_at, reason.clone()).await
                            {
                                bounce_handler.on_delay(&deferred, &reason).await;
                            }
                        }
                    }
                }
            }));
        }

        for h in tasks {
            if let Err(e) = h.await {
                error!(error = %e, "queue worker task panicked");
            }
        }
        Ok(count)
    }

    /// Run the scheduler loop until `shutdown` signals `true`.
    pub async fn run(&self, mut shutdown: watch::Receiver<bool>) -> Result<(), QueueError> {
        // Purge terminal leftovers from before delivered/bounced cleanup
        // existed, so upgraded queues shrink instead of listing history.
        let mut purged = 0usize;
        if let Ok(items) = self.store.list().await {
            for item in items {
                if matches!(item.status, QueueStatus::Delivered | QueueStatus::Bounced)
                    && self.store.delete(item.id).await.is_ok()
                {
                    purged += 1;
                }
            }
        }
        if purged > 0 {
            info!(purged, "purged delivered/bounced queue leftovers");
        }
        let recovered = self.store.recover_in_flight().await?;
        if recovered > 0 {
            info!(
                recovered,
                "recovered in-flight queue messages after restart"
            );
        }

        loop {
            if let Err(e) = self.process_due_once().await {
                error!(error = %e, "queue scheduler tick failed");
            }

            tokio::select! {
                () = tokio::time::sleep(self.poll_interval) => {}
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        info!("queue scheduler shutting down");
                        return Ok(());
                    }
                }
            }
        }
    }
}

fn primary_recipient_domain(msg: &QueuedMessage) -> String {
    msg.recipients
        .first()
        .and_then(|r| r.rsplit_once('@').map(|(_, d)| d.to_ascii_lowercase()))
        .unwrap_or_else(|| "_local".to_string())
}

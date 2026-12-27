use std::collections::{BTreeMap, HashSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{watch, Mutex};

pub const LOCAL_PARTITION: &str = "__local__";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum JobState {
    Waiting,
    Active,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeploymentTarget {
    Application { application_id: String },
    Compose { compose_id: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentJob {
    pub server_id: Option<String>,
    pub target: DeploymentTarget,
    pub payload: serde_json::Value,
}

impl DeploymentJob {
    pub fn partition(&self) -> &str {
        self.server_id.as_deref().unwrap_or(LOCAL_PARTITION)
    }

    pub fn group(&self) -> String {
        match &self.target {
            DeploymentTarget::Application { application_id } => {
                format!("application:{application_id}")
            }
            DeploymentTarget::Compose { compose_id } => format!("compose:{compose_id}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueJobSnapshot {
    pub id: String,
    pub name: String,
    pub state: JobState,
    pub data: DeploymentJob,
    pub timestamp_ms: i64,
    pub processed_on_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum QueueError {
    #[error("deployment queue is closed")]
    Closed,
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
pub type ConcurrencyResolver = Arc<dyn Fn(&str) -> usize + Send + Sync>;
pub type ProcessorFn = Arc<dyn Fn(QueueJobSnapshot) -> BoxFuture<'static, Result<(), String>> + Send + Sync>;

struct InternalJob {
    id: String,
    name: String,
    data: DeploymentJob,
    timestamp_ms: i64,
    processed_on_ms: Option<i64>,
    state: JobState,
    group: String,
}

impl InternalJob {
    fn to_snapshot(&self) -> QueueJobSnapshot {
        QueueJobSnapshot {
            id: self.id.clone(),
            name: self.name.clone(),
            state: self.state,
            data: self.data.clone(),
            timestamp_ms: self.timestamp_ms,
            processed_on_ms: self.processed_on_ms,
        }
    }
}

#[derive(Default)]
struct Partition {
    waiting: VecDeque<InternalJob>,
    active_groups: HashSet<String>,
    active: Vec<InternalJob>,
}

#[derive(Default)]
struct QueueState {
    closed: bool,
    seq: u64,
    active_count: usize,
    partitions: BTreeMap<String, Partition>,
}

struct Inner {
    resolve_concurrency: ConcurrencyResolver,
    processor: ProcessorFn,
    state: Mutex<QueueState>,
    active_tx: watch::Sender<usize>,
    active_rx: watch::Receiver<usize>,
}

#[derive(Clone)]
pub struct DeploymentQueue {
    inner: Arc<Inner>,
}

impl DeploymentQueue {
    pub fn new(resolve_concurrency: ConcurrencyResolver, processor: ProcessorFn) -> Self {
        let (active_tx, active_rx) = watch::channel(0);
        Self {
            inner: Arc::new(Inner {
                resolve_concurrency,
                processor,
                state: Mutex::new(QueueState::default()),
                active_tx,
                active_rx,
            }),
        }
    }

    pub async fn add(&self, name: String, data: DeploymentJob) -> Result<String, QueueError> {
        let mut state = self.inner.state.lock().await;
        if state.closed {
            return Err(QueueError::Closed);
        }

        state.seq += 1;
        let id = format!("job-{}", state.seq);
        let partition_key = data.partition().to_owned();
        let group = data.group();

        let job = InternalJob {
            id: id.clone(),
            name,
            data,
            timestamp_ms: now_ms(),
            processed_on_ms: None,
            state: JobState::Waiting,
            group,
        };

        state
            .partitions
            .entry(partition_key.clone())
            .or_default()
            .waiting
            .push_back(job);

        self.drain_partition_locked(&mut state, &partition_key);
        Ok(id)
    }

    pub async fn get_jobs(&self, states: &[JobState]) -> Vec<QueueJobSnapshot> {
        let want_waiting = states.contains(&JobState::Waiting);
        let want_active = states.contains(&JobState::Active);
        if !want_waiting && !want_active {
            return Vec::new();
        }

        let state = self.inner.state.lock().await;
        let mut jobs = Vec::new();
        for partition in state.partitions.values() {
            if want_waiting {
                jobs.extend(partition.waiting.iter().map(InternalJob::to_snapshot));
            }
            if want_active {
                jobs.extend(partition.active.iter().map(InternalJob::to_snapshot));
            }
        }
        jobs
    }

    pub async fn remove_waiting<F: Fn(&DeploymentJob) -> bool>(&self, predicate: F) -> usize {
        let mut state = self.inner.state.lock().await;
        let mut removed = 0;
        for partition in state.partitions.values_mut() {
            partition.waiting.retain(|job| {
                if predicate(&job.data) {
                    removed += 1;
                    false
                } else {
                    true
                }
            });
        }
        state
            .partitions
            .retain(|_, partition| !partition.waiting.is_empty() || !partition.active.is_empty());
        removed
    }

    pub async fn clear_waiting(&self) -> usize {
        let mut state = self.inner.state.lock().await;
        let mut removed = 0;
        for partition in state.partitions.values_mut() {
            removed += partition.waiting.len();
            partition.waiting.clear();
        }
        state
            .partitions
            .retain(|_, partition| !partition.waiting.is_empty() || !partition.active.is_empty());
        removed
    }

    /// Stops accepting new jobs and waits for all currently active tasks to finish.
    pub async fn close(&self) {
        let mut active_rx = {
            let mut state = self.inner.state.lock().await;
            state.closed = true;
            self.inner.active_rx.clone()
        };
        let _ = active_rx.wait_for(|count| *count == 0).await;
    }

    fn drain_partition_locked(&self, state: &mut QueueState, partition_key: &str) {
        if state.closed {
            return;
        }
        let Some(partition) = state.partitions.get_mut(partition_key) else {
            return;
        };

        // Clamp to >= 1 so a zero/unlicensed concurrency value never stalls a partition.
        let concurrency = (self.inner.resolve_concurrency)(partition_key).max(1);
        let mut spawned_count = 0usize;

        while partition.active.len() < concurrency {
            let Some(index) = partition
                .waiting
                .iter()
                .position(|job| !partition.active_groups.contains(&job.group))
            else {
                break;
            };

            let Some(mut job) = partition.waiting.remove(index) else {
                break;
            };
            job.state = JobState::Active;
            job.processed_on_ms = Some(now_ms());
            partition.active_groups.insert(job.group.clone());
            let snapshot = job.to_snapshot();
            let job_id = job.id.clone();
            let group = job.group.clone();
            partition.active.push(job);
            spawned_count += 1;

            self.spawn_job(job_id, partition_key.to_owned(), group, snapshot);
        }

        if spawned_count > 0 {
            state.active_count += spawned_count;
            self.inner.active_tx.send_replace(state.active_count);
        }
    }

    fn spawn_job(
        &self,
        job_id: String,
        partition_key: String,
        group: String,
        snapshot: QueueJobSnapshot,
    ) {
        let queue = self.clone();
        let processor = Arc::clone(&self.inner.processor);
        tokio::spawn(async move {
            let result = tokio::spawn(async move {
                let future = processor(snapshot);
                future.await
            })
            .await;

            match result {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    tracing::error!(
                        job_id = %job_id,
                        partition = %partition_key,
                        group = %group,
                        error = %error,
                        "deployment job failed"
                    );
                }
                Err(join_error) => {
                    tracing::error!(
                        job_id = %job_id,
                        partition = %partition_key,
                        group = %group,
                        error = %join_error,
                        "deployment job task panicked or was cancelled"
                    );
                }
            }

            queue.finish_job(&job_id, &partition_key, &group).await;
        });
    }

    async fn finish_job(&self, job_id: &str, partition_key: &str, group: &str) {
        let mut state = self.inner.state.lock().await;
        let mut removed_active = false;
        if let Some(partition) = state.partitions.get_mut(partition_key) {
            if let Some(pos) = partition.active.iter().position(|j| j.id == job_id) {
                partition.active.remove(pos);
                removed_active = true;
            }
            partition.active_groups.remove(group);
        }
        if removed_active {
            state.active_count = state.active_count.saturating_sub(1);
        }

        if !state.closed {
            self.drain_partition_locked(&mut state, partition_key);
        }

        if let Some(partition) = state.partitions.get(partition_key) {
            if partition.waiting.is_empty() && partition.active.is_empty() {
                state.partitions.remove(partition_key);
            }
        }

        self.inner.active_tx.send_replace(state.active_count);
    }
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

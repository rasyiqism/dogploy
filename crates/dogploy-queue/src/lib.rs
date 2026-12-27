//! Per-server per-group FIFO deployment queue and startup recovery.

mod queue;
mod recovery;

pub use queue::{
    BoxFuture, ConcurrencyResolver, DeploymentJob, DeploymentQueue, DeploymentTarget, JobState,
    ProcessorFn, QueueError, QueueJobSnapshot, LOCAL_PARTITION,
};
pub use recovery::{cancel_stale_deployments, CANCELLED_ON_RESTART_MESSAGE};

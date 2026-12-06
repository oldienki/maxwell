#[allow(dead_code)] // collect_expired used in Task 6 (worker.rs)
mod allocator;
mod error;
#[allow(dead_code)] // LinkDeleted / QdiscDeleted helpers used in Task 6 (worker.rs)
mod iface;
mod pool;
mod types;

pub use error::PoolError;
pub use pool::{QosPool, QosToken};
pub use types::{ClassId, ClientKey, PoolConfig, PoolMetrics, Qos, WanId};

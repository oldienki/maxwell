use nlink_tc::TcError;
use thiserror::Error;

/// Errors returned by [`QosPool`](crate::PoolConfig) operations.
#[derive(Debug, Error)]
pub enum PoolError {
    #[error("invalid pool configuration: {0}")]
    InvalidConfig(&'static str),

    #[error("invalid bandwidth rate: kbps must be > 0 when specified")]
    InvalidRate,

    #[error("invalid hierarchy specification: {0}")]
    InvalidHierarchy(&'static str),

    #[error("qos-pool exhausted: all configured ClassId slots are active")]
    Exhausted,

    #[error("netlink error: {0}")]
    Netlink(#[from] TcError),

    #[error("qos-pool has been shut down")]
    Shutdown,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_tc_error_overrun() {
        let err: PoolError = TcError::Overrun.into();
        assert!(matches!(err, PoolError::Netlink(TcError::Overrun)));
        assert!(err.to_string().contains("ENOBUFS"));
    }

    #[test]
    fn displays_distinct_pool_errors() {
        assert!(
            PoolError::InvalidConfig("bad range")
                .to_string()
                .contains("bad range")
        );
        assert!(PoolError::InvalidRate.to_string().contains("> 0"));
        assert!(
            PoolError::InvalidHierarchy("depth exceeded")
                .to_string()
                .contains("depth exceeded")
        );
        assert!(PoolError::Exhausted.to_string().contains("exhausted"));
        assert!(PoolError::Shutdown.to_string().contains("shut down"));
    }
}

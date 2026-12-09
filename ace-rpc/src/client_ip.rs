//! Per-request client IP, scoped to the RPC connection task.
//!
//! jsonrpsee handlers do not receive the HTTP peer address. The accept loop
//! records it here so methods that apply per-IP quotas (contact handoff) can
//! see the same address the connection limiter already used.

use std::net::IpAddr;

tokio::task_local! {
    static RPC_CLIENT_IP: IpAddr;
}

pub async fn scope<F, T>(ip: IpAddr, fut: F) -> T
where
    F: std::future::Future<Output = T>,
{
    RPC_CLIENT_IP.scope(ip, fut).await
}

pub fn current() -> Option<IpAddr> {
    RPC_CLIENT_IP.try_with(|ip| *ip).ok()
}

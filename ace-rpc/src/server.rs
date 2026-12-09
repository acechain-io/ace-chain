//! RPC server startup and lifecycle.
//!
//! The server accepts connections itself rather than handing the listener to
//! `jsonrpsee`, because the peer address is only available in the accept loop
//! and every per-IP limit below needs it. Without those limits a single client
//! can hold every connection slot and issue unbounded `ace_sendTransaction`
//! calls; the JSON-RPC surface is unauthenticated by design, so admission
//! control is the only thing standing between it and a public network.
//!
//! Transport security is still out of scope here: bind to loopback and put a
//! TLS-terminating reverse proxy in front for any external exposure.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use jsonrpsee::server::{
    serve_with_graceful_shutdown, stop_channel, HttpRequest, ServerHandle,
};
use jsonrpsee::Methods;
use parking_lot::Mutex;
use tower::Service;
use tower_http::cors::{Any, CorsLayer};
use tracing::{info, warn};

use ace_model::block_store::BlockStore;

use crate::error::RpcError;
use crate::eth_rpc::{EthRpcImpl, EthRpcServer};
use crate::hfi_pay_rpc::{HfiPayRpcImpl, HfiPayRpcServer, HfiPayState};
use crate::methods::{AceRpcImpl, AceRpcServer, RpcState, SolanaRpcServer};

/// Per-call admission: charges the per-IP bucket for every JSON-RPC call after
/// the first one of an HTTP request, and scopes the client IP for the call
/// (WebSocket frames run outside the HTTP request's task-local scope).
#[derive(Clone)]
struct PerCallRateLimit<S> {
    service: S,
    limiter: Arc<IpLimiter>,
    ip: IpAddr,
    prepaid: Arc<std::sync::atomic::AtomicBool>,
}

impl<'a, S> jsonrpsee::server::middleware::rpc::RpcServiceT<'a> for PerCallRateLimit<S>
where
    S: jsonrpsee::server::middleware::rpc::RpcServiceT<'a> + Send + Sync + Clone + 'static,
{
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = jsonrpsee::MethodResponse> + Send + 'a>,
    >;

    fn call(&self, request: jsonrpsee::types::Request<'a>) -> Self::Future {
        let paid = self
            .prepaid
            .swap(false, std::sync::atomic::Ordering::Relaxed)
            || self.limiter.try_consume_request(self.ip);
        if !paid {
            let id = request.id.clone().into_owned();
            return Box::pin(async move {
                jsonrpsee::MethodResponse::error(
                    id,
                    jsonrpsee::types::ErrorObject::owned(
                        -32005,
                        "rate limit exceeded",
                        None::<()>,
                    ),
                )
            });
        }
        let service = self.service.clone();
        let ip = self.ip;
        Box::pin(crate::client_ip::scope(ip, async move {
            service.call(request).await
        }))
    }
}

/// Admission limits applied per client IP.
#[derive(Debug, Clone, Copy)]
pub struct RpcLimits {
    /// Concurrent connections allowed from one IP.
    pub max_connections_per_ip: usize,
    /// Sustained request rate allowed from one IP.
    pub requests_per_ip_per_sec: u32,
    /// Requests one IP may burst above the sustained rate.
    pub request_burst_per_ip: u32,
    /// Connections allowed across all clients.
    pub max_connections: u32,
}

impl Default for RpcLimits {
    fn default() -> Self {
        Self {
            max_connections_per_ip: 32,
            requests_per_ip_per_sec: 50,
            request_burst_per_ip: 200,
            max_connections: 1024,
        }
    }
}

impl RpcLimits {
    /// Build limits from the process environment.
    ///
    /// Production defaults stay conservative (50 req/s/IP). Local/devnet load
    /// tests set `ACE_RPC_HIGH_LIMITS=1` and/or the per-field overrides below:
    /// - `ACE_RPC_MAX_CONNECTIONS_PER_IP`
    /// - `ACE_RPC_REQUESTS_PER_IP_PER_SEC`
    /// - `ACE_RPC_REQUEST_BURST_PER_IP`
    /// - `ACE_RPC_MAX_CONNECTIONS`
    pub fn from_env() -> Self {
        let mut limits = Self::default();
        if std::env::var("ACE_RPC_HIGH_LIMITS").as_deref() == Ok("1") {
            limits.max_connections_per_ip = 1_024;
            limits.requests_per_ip_per_sec = 100_000;
            limits.request_burst_per_ip = 200_000;
            limits.max_connections = 8_192;
        }
        if let Ok(v) = std::env::var("ACE_RPC_MAX_CONNECTIONS_PER_IP") {
            if let Ok(n) = v.parse() {
                limits.max_connections_per_ip = n;
            }
        }
        if let Ok(v) = std::env::var("ACE_RPC_REQUESTS_PER_IP_PER_SEC") {
            if let Ok(n) = v.parse() {
                limits.requests_per_ip_per_sec = n;
            }
        }
        if let Ok(v) = std::env::var("ACE_RPC_REQUEST_BURST_PER_IP") {
            if let Ok(n) = v.parse() {
                limits.request_burst_per_ip = n;
            }
        }
        if let Ok(v) = std::env::var("ACE_RPC_MAX_CONNECTIONS") {
            if let Ok(n) = v.parse() {
                limits.max_connections = n;
            }
        }
        limits
    }
}

/// Token bucket per client IP, plus that IP's live connection count.
struct IpBucket {
    tokens: f64,
    last_refill: Instant,
    connections: usize,
}

/// Limiter bucket for `ip` (IPv6 aggregated by /64), for other per-IP quotas.
pub(crate) fn ip_bucket_key(ip: IpAddr) -> IpAddr {
    IpLimiter::bucket_key(ip)
}

/// Tracks per-IP admission state.
///
/// Entries are dropped once an IP has no connections and a full bucket, so a
/// scan of random source addresses cannot grow this map without bound.
struct IpLimiter {
    limits: RpcLimits,
    buckets: Mutex<IpBuckets>,
    /// Client addresses the per-IP caps do not apply to: loopback and the
    /// operator's private ranges (`ACE_RPC_UNLIMITED_CIDRS`). The address is
    /// the resolved client, so traffic a trusted proxy forwards is limited by
    /// its `X-Real-IP`, never exempted for coming through a local proxy.
    unlimited: Vec<(IpAddr, u8)>,
}

const IP_BUCKET_IDLE_TTL: Duration = Duration::from_secs(10 * 60);
const MAX_IP_BUCKETS: usize = 65_536;
/// How often idle entries are dropped. Each prune scans the whole table under
/// the limiter lock, so it runs at most once per interval, not on every
/// request; a full table still gives up its oldest idle entry
/// for a new address at once (`make_room_for`).
const IP_BUCKET_PRUNE_INTERVAL: Duration = Duration::from_secs(60);

/// The per-IP entries and when idle ones were last dropped.
struct IpBuckets {
    map: HashMap<IpAddr, IpBucket>,
    last_prune: Instant,
}

impl IpLimiter {
    fn new(limits: RpcLimits, unlimited: Vec<(IpAddr, u8)>) -> Self {
        Self {
            limits,
            buckets: Mutex::new(IpBuckets { map: HashMap::new(), last_prune: Instant::now() }),
            unlimited,
        }
    }

    fn is_unlimited(&self, ip: IpAddr) -> bool {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            IpAddr::V4(_) => ip,
        };
        ip.is_loopback()
            || self
                .unlimited
                .iter()
                .any(|&(net, prefix)| cidr_contains(net, prefix, ip))
    }

    /// Aggregate IPv6 clients by /64 so rotating interface identifiers cannot
    /// allocate one permanent limiter entry per request.
    fn bucket_key(ip: IpAddr) -> IpAddr {
        match ip {
            IpAddr::V4(_) => ip,
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    return IpAddr::V4(v4);
                }
                let segments = v6.segments();
                IpAddr::V6(Ipv6Addr::new(
                    segments[0],
                    segments[1],
                    segments[2],
                    segments[3],
                    0,
                    0,
                    0,
                    0,
                ))
            }
        }
    }

    fn prune_idle(buckets: &mut IpBuckets, now: Instant) {
        if now.saturating_duration_since(buckets.last_prune) < IP_BUCKET_PRUNE_INTERVAL {
            return;
        }
        buckets.last_prune = now;
        buckets.map.retain(|_, bucket| {
            bucket.connections > 0
                || now.saturating_duration_since(bucket.last_refill) < IP_BUCKET_IDLE_TTL
        });
    }

    /// Whether `ip` has or can get an entry. A full table gives up the idle
    /// entry refilled longest ago: refusing every new IP instead let one
    /// address range lock all others out.
    fn make_room_for(buckets: &mut HashMap<IpAddr, IpBucket>, ip: IpAddr) -> bool {
        if buckets.contains_key(&ip) || buckets.len() < MAX_IP_BUCKETS {
            return true;
        }
        let oldest_idle = buckets
            .iter()
            .filter(|(_, bucket)| bucket.connections == 0)
            .min_by_key(|(_, bucket)| bucket.last_refill)
            .map(|(key, _)| *key);
        match oldest_idle {
            Some(key) => {
                buckets.remove(&key);
                true
            }
            None => false,
        }
    }

    /// Reserve a connection slot for `ip`, or refuse when it is at its cap.
    fn try_acquire_connection(&self, ip: IpAddr) -> bool {
        if self.is_unlimited(ip) {
            return true;
        }
        let ip = Self::bucket_key(ip);
        let now = Instant::now();
        let mut buckets = self.buckets.lock();
        Self::prune_idle(&mut buckets, now);
        if !Self::make_room_for(&mut buckets.map, ip) {
            return false;
        }
        let bucket = buckets.map.entry(ip).or_insert_with(|| IpBucket {
            tokens: f64::from(self.limits.request_burst_per_ip),
            last_refill: now,
            connections: 0,
        });
        if bucket.connections >= self.limits.max_connections_per_ip {
            return false;
        }
        bucket.connections += 1;
        true
    }

    fn release_connection(&self, ip: IpAddr) {
        let ip = Self::bucket_key(ip);
        let mut buckets = self.buckets.lock();
        if let Some(bucket) = buckets.map.get_mut(&ip) {
            bucket.connections = bucket.connections.saturating_sub(1);
            let full = bucket.tokens >= f64::from(self.limits.request_burst_per_ip);
            if bucket.connections == 0 && full {
                buckets.map.remove(&ip);
            }
        }
    }

    /// Spend one token for `ip`, refilling at the configured rate first.
    fn try_consume_request(&self, ip: IpAddr) -> bool {
        if self.is_unlimited(ip) {
            return true;
        }
        let ip = Self::bucket_key(ip);
        let burst = f64::from(self.limits.request_burst_per_ip);
        let rate = f64::from(self.limits.requests_per_ip_per_sec);
        let now = Instant::now();
        let mut buckets = self.buckets.lock();
        Self::prune_idle(&mut buckets, now);
        if !Self::make_room_for(&mut buckets.map, ip) {
            return false;
        }
        let bucket = buckets.map.entry(ip).or_insert_with(|| IpBucket {
            tokens: burst,
            last_refill: now,
            connections: 0,
        });
        let elapsed = now.duration_since(bucket.last_refill).as_secs_f64();
        bucket.last_refill = now;
        bucket.tokens = (bucket.tokens + elapsed * rate).min(burst);
        if bucket.tokens < 1.0 {
            return false;
        }
        bucket.tokens -= 1.0;
        true
    }
}

/// Guard that returns an IP's connection slot when the connection ends.
struct ConnectionSlot {
    limiter: Arc<IpLimiter>,
    ip: IpAddr,
}

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        self.limiter.release_connection(self.ip);
    }
}

fn status_only(status: hyper::StatusCode) -> jsonrpsee::server::HttpResponse {
    let mut response = jsonrpsee::server::HttpResponse::new(jsonrpsee::server::HttpBody::empty());
    *response.status_mut() = status;
    response
}

fn too_many_requests() -> jsonrpsee::server::HttpResponse {
    status_only(hyper::StatusCode::TOO_MANY_REQUESTS)
}

fn internal_error() -> jsonrpsee::server::HttpResponse {
    status_only(hyper::StatusCode::INTERNAL_SERVER_ERROR)
}

/// Whether `ip` lies in `net`/`prefix` (same address family only).
fn cidr_contains(net: IpAddr, prefix: u8, ip: IpAddr) -> bool {
    match (net, ip) {
        (IpAddr::V4(net), IpAddr::V4(ip)) if prefix <= 32 => {
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            u32::from(net) & mask == u32::from(ip) & mask
        }
        (IpAddr::V6(net), IpAddr::V6(ip)) if prefix <= 128 => {
            let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            u128::from(net) & mask == u128::from(ip) & mask
        }
        _ => false,
    }
}

/// Private client ranges exempt from the per-IP caps, from
/// `ACE_RPC_UNLIMITED_CIDRS` (comma-separated, e.g. `10.0.0.0/16`).
fn unlimited_cidrs_from_env() -> Vec<(IpAddr, u8)> {
    let Ok(raw) = std::env::var("ACE_RPC_UNLIMITED_CIDRS") else {
        return Vec::new();
    };
    raw.split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .filter_map(|value| {
            let parsed = value.split_once('/').and_then(|(net, prefix)| {
                Some((net.parse::<IpAddr>().ok()?, prefix.parse::<u8>().ok()?))
            });
            if parsed.is_none() {
                warn!(%value, "ignoring invalid ACE_RPC_UNLIMITED_CIDRS entry");
            }
            parsed
        })
        .collect()
}

/// Exact proxy peer addresses whose `X-Real-IP` value may be used for
/// per-client admission control. Direct clients can never self-assert an IP.
fn trusted_proxy_ips_from_env() -> HashSet<IpAddr> {
    let Ok(raw) = std::env::var("ACE_RPC_TRUSTED_PROXY_IPS") else {
        return HashSet::new();
    };
    raw.split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .filter_map(|value| match value.parse::<IpAddr>() {
            Ok(ip) => Some(ip),
            Err(error) => {
                warn!(%value, %error, "ignoring invalid ACE_RPC_TRUSTED_PROXY_IPS entry");
                None
            }
        })
        .collect()
}

/// Client address a request is limited by. A trusted proxy's `X-Real-IP` names
/// the client it forwards; a request from the proxy address without that header is
/// that host's own call. On the testnet validators the trusted proxy is 127.0.0.1:
/// the Portal server forwards `/api/node-rpc` from there with `X-Real-IP`, while
/// the Portal server's own calls, the relayers and operator scripts on the same
/// host call the node directly without it. A forwarder always sets the header on
/// forwarded requests, so a forwarded client cannot drop it. A header that does
/// not parse is refused.
fn resolve_client_ip(
    peer: IpAddr,
    is_trusted_proxy: bool,
    headers: &http::HeaderMap,
) -> Option<IpAddr> {
    if !is_trusted_proxy {
        return Some(peer);
    }
    match headers.get("x-real-ip") {
        None => Some(peer),
        Some(value) => value.to_str().ok()?.trim().parse::<IpAddr>().ok(),
    }
}

/// Keep only the methods a public RPC page lists: the `methods[].name` entries
/// of `deploy/mainnet/rpc-docs/methods.json` and the `being_enabled[].methods`
/// of features opening on it. A public node is configured with
/// that file in `ACE_RPC_PUBLIC_METHODS_FILE`; every other method answers
/// "method not found". The documentation said the gateway passed only these,
/// but nothing enforced it, so operator and node-local methods were open to
/// anyone.
fn keep_public_methods(module: &mut jsonrpsee::RpcModule<()>, page: &str) -> Result<(), RpcError> {
    let page: serde_json::Value = serde_json::from_str(page)
        .map_err(|e| RpcError::ServerError(format!("public methods file: {e}")))?;
    let malformed = || RpcError::ServerError("malformed public methods file".into());
    let mut listed: HashSet<&str> = page["methods"]
        .as_array()
        .ok_or_else(malformed)?
        .iter()
        .map(|method| method["name"].as_str().ok_or_else(malformed))
        .collect::<Result<_, _>>()?;
    for feature in page["being_enabled"].as_array().map(Vec::as_slice).unwrap_or_default() {
        for method in feature["methods"].as_array().ok_or_else(malformed)? {
            listed.insert(method.as_str().ok_or_else(malformed)?);
        }
    }
    let unlisted: Vec<&'static str> =
        module.method_names().filter(|name| !listed.contains(name)).collect();
    for name in &unlisted {
        module.remove_method(name);
    }
    info!(kept = listed.len(), removed = unlisted.len(), "RPC limited to the public method list");
    Ok(())
}

/// A node that announces the public `rpc` role serves the public: it must
/// start with its public method list (`ACE_RPC_PUBLIC_METHODS_FILE`), or it
/// would expose every method, including the operator-only ones.
fn require_public_method_list(public_node_roles: &[String], has_method_list: bool) -> Result<(), RpcError> {
    if public_node_roles.iter().any(|role| role == "rpc") && !has_method_list {
        return Err(RpcError::ServerError(
            "this node has the public rpc role but ACE_RPC_PUBLIC_METHODS_FILE is not set; \
             set it to the network's rpc-docs/methods.json"
                .into(),
        ));
    }
    Ok(())
}

/// JSON-RPC server for ACE Chain.
pub struct RpcServer;

impl RpcServer {
    /// Start the RPC server on the given address and port.
    ///
    /// Registers both `ace_*` and `eth_*`/`net_*`/`web3_*` method namespaces
    /// so that both ACE-native tools and standard Ethereum wallets can connect.
    ///
    /// Returns a `ServerHandle` that can be used to stop the server.
    pub async fn start<B: BlockStore + Send + Sync + 'static>(
        bind_addr: &str,
        port: u16,
        shared: Arc<RpcState<B>>,
        hfi_pay_state: Arc<HfiPayState>,
    ) -> Result<ServerHandle, RpcError> {
        Self::start_with_limits(
            bind_addr,
            port,
            shared,
            hfi_pay_state,
            RpcLimits::from_env(),
        )
        .await
    }

    pub async fn start_with_limits<B: BlockStore + Send + Sync + 'static>(
        bind_addr: &str,
        port: u16,
        shared: Arc<RpcState<B>>,
        hfi_pay_state: Arc<HfiPayState>,
        limits: RpcLimits,
    ) -> Result<ServerHandle, RpcError> {
        let addr: SocketAddr = format!("{bind_addr}:{port}")
            .parse()
            .map_err(|e| RpcError::ServerError(format!("invalid rpc_bind_addr: {e}")))?;
        let methods_file = std::env::var("ACE_RPC_PUBLIC_METHODS_FILE").ok();
        require_public_method_list(&shared.public_node_roles, methods_file.is_some())?;
        let mut module = Self::build_module(shared, hfi_pay_state)?;
        if let Some(path) = methods_file {
            keep_public_methods(&mut module, &std::fs::read_to_string(&path).map_err(|e| {
                RpcError::ServerError(format!("ACE_RPC_PUBLIC_METHODS_FILE {path}: {e}"))
            })?)?;
        }
        let methods: Methods = module.into();

        let cors = {
            #[cfg(feature = "devnet")]
            {
                let _ = std::env::var("ACE_RPC_CORS_ORIGINS");
                CorsLayer::new()
                    .allow_origin(Any)
                    .allow_methods(Any)
                    .allow_headers(Any)
            }
            #[cfg(not(feature = "devnet"))]
            {
                // Production default: no browser CORS. Operators may allow an
                // explicit allow-list via ACE_RPC_CORS_ORIGINS (comma-separated).
                use http::{HeaderValue, Method};
                use tower_http::cors::{AllowHeaders, AllowOrigin};
                match std::env::var("ACE_RPC_CORS_ORIGINS") {
                    // "*" opts a public RPC into browser access from any origin.
                    Ok(raw) if raw.trim() == "*" => CorsLayer::new()
                        .allow_origin(Any)
                        .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
                        .allow_headers(Any),
                    Ok(raw) if !raw.trim().is_empty() => {
                        let origins: Vec<HeaderValue> = raw
                            .split(',')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .filter_map(|s| HeaderValue::from_str(s).ok())
                            .collect();
                        if origins.is_empty() {
                            CorsLayer::new()
                        } else {
                            CorsLayer::new()
                                .allow_origin(AllowOrigin::list(origins))
                                .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
                                .allow_headers(AllowHeaders::mirror_request())
                        }
                    }
                    _ => CorsLayer::new(),
                }
            }
        };
        let svc_builder = jsonrpsee::server::Server::builder()
            .set_http_middleware(tower::ServiceBuilder::new().layer(cors))
            .max_request_body_size(8 * 1024 * 1024)
            .max_response_body_size(8 * 1024 * 1024)
            // The per-IP rate limit is charged once per HTTP request, so an unbounded batch would bypass it.
            .set_batch_request_config(jsonrpsee::server::BatchRequestConfig::Limit(100))
            .max_connections(limits.max_connections)
            .to_service_builder();

        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|e| RpcError::ServerError(e.to_string()))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| RpcError::ServerError(e.to_string()))?;

        let (stop_handle, server_handle) = stop_channel();
        let limiter = Arc::new(IpLimiter::new(limits, unlimited_cidrs_from_env()));
        let trusted_proxy_ips = trusted_proxy_ips_from_env();
        let trusted_proxy_count = trusted_proxy_ips.len();

        tokio::spawn(async move {
            loop {
                let (sock, remote_addr) = tokio::select! {
                    res = listener.accept() => match res {
                        Ok(pair) => pair,
                        Err(e) => {
                            warn!(%e, "RPC accept failed");
                            continue;
                        }
                    },
                    _ = stop_handle.clone().shutdown() => break,
                };

                let ip = remote_addr.ip();
                let is_trusted_proxy = trusted_proxy_ips.contains(&ip);
                if !is_trusted_proxy && !limiter.try_acquire_connection(ip) {
                    // Dropping the socket is the cheapest possible response to a
                    // client that is already holding its share of connections.
                    tracing::debug!(%ip, "RPC connection refused: per-IP connection cap");
                    continue;
                }
                // A reverse proxy multiplexes many users through one peer IP.
                // Its connections remain covered by jsonrpsee's global cap;
                // only direct peers consume a per-peer connection slot.
                let slot = (!is_trusted_proxy).then(|| ConnectionSlot {
                    limiter: Arc::clone(&limiter),
                    ip,
                });

                let stop_for_svc = stop_handle.clone();
                let stop_for_shutdown = stop_handle.clone();
                let svc_builder2 = svc_builder.clone();
                let methods2 = methods.clone();
                let limiter2 = Arc::clone(&limiter);

                let svc = tower::service_fn(move |req: HttpRequest<hyper::body::Incoming>| {
                    let svc_builder = svc_builder2.clone();
                    let methods = methods2.clone();
                    let stop = stop_for_svc.clone();
                    let limiter = Arc::clone(&limiter2);
                    // The service's own error type is deliberately `Infallible`:
                    // `serve_with_graceful_shutdown` requires `S::Error: Into<BoxError>`,
                    // and a service that *is* `BoxError` cannot satisfy that bound for
                    // every lifetime. Turning an inner failure into a 500 also beats
                    // dropping the connection on the client's floor.
                    async move {
                        let Some(client_ip) =
                            resolve_client_ip(ip, is_trusted_proxy, req.headers())
                        else {
                            tracing::debug!(%ip, "RPC request rejected: trusted proxy sent an invalid X-Real-IP");
                            return Ok::<_, std::convert::Infallible>(status_only(
                                hyper::StatusCode::BAD_REQUEST,
                            ));
                        };
                        if !limiter.try_consume_request(client_ip) {
                            return Ok::<_, std::convert::Infallible>(too_many_requests());
                        }
                        // The HTTP request above paid for one call. Every further call
                        // (batch entries, WebSocket frames) is charged per call.
                        let prepaid = Arc::new(std::sync::atomic::AtomicBool::new(true));
                        let mut svc = svc_builder
                            .set_rpc_middleware(
                                jsonrpsee::server::middleware::rpc::RpcServiceBuilder::new()
                                    .layer_fn(move |service| PerCallRateLimit {
                                        service,
                                        limiter: Arc::clone(&limiter),
                                        ip: client_ip,
                                        prepaid: Arc::clone(&prepaid),
                                    }),
                            )
                            .build(methods, stop);
                        crate::client_ip::scope(client_ip, async move {
                            match svc.call(req).await {
                                Ok(response) => Ok(response),
                                Err(error) => {
                                    warn!(%error, "RPC request failed inside the service stack");
                                    Ok(internal_error())
                                }
                            }
                        })
                        .await
                    }
                });

                tokio::spawn(async move {
                    let _slot = slot;
                    serve_with_graceful_shutdown(sock, svc, stop_for_shutdown.shutdown()).await
                });
            }
        });

        info!(
            addr = %local_addr,
            max_connections_per_ip = limits.max_connections_per_ip,
            requests_per_ip_per_sec = limits.requests_per_ip_per_sec,
            trusted_proxy_count,
            "RPC server started (ace_* + eth_* + Solana + HFI Pay namespaces)"
        );

        Ok(server_handle)
    }

    fn build_module<B: BlockStore + Send + Sync + 'static>(
        shared: Arc<RpcState<B>>,
        hfi_pay_state: Arc<HfiPayState>,
    ) -> Result<jsonrpsee::RpcModule<()>, RpcError> {
        // ACE-native RPC methods (ace_*)
        let ace_rpc = AceRpcImpl {
            shared: shared.clone(),
        };
        let mut module: jsonrpsee::RpcModule<()> = AceRpcServer::into_rpc(ace_rpc).remove_context();

        // Ethereum-compatible RPC methods (eth_*, net_*, web3_*)
        let eth_rpc = EthRpcImpl {
            shared: shared.clone(),
        };
        module
            .merge(eth_rpc.into_rpc().remove_context())
            .map_err(|e| RpcError::ServerError(format!("failed to merge eth_rpc: {e}")))?;

        // Minimal Solana-compatible RPC methods for Phantom/native transfers.
        let solana_rpc = AceRpcImpl {
            shared: shared.clone(),
        };
        module
            .merge(SolanaRpcServer::into_rpc(solana_rpc).remove_context())
            .map_err(|e| RpcError::ServerError(format!("failed to merge solana_rpc: {e}")))?;

        // HFI Pay RPC methods (ace_hfiPay*)
        let hfi_pay_rpc = HfiPayRpcImpl {
            shared: shared.clone(),
            hfi_pay: hfi_pay_state,
        };
        module
            .merge(HfiPayRpcServer::into_rpc(hfi_pay_rpc).remove_context())
            .map_err(|e| RpcError::ServerError(format!("failed to merge hfi_pay_rpc: {e}")))?;

        Ok(module)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn limiter(limits: RpcLimits) -> IpLimiter {
        IpLimiter::new(limits, Vec::new())
    }

    /// Loopback and configured private ranges are not rate limited, so an
    /// operator's in-network load test is not capped at one public client's
    /// rate; any other client still is.
    #[test]
    fn loopback_and_configured_ranges_are_not_rate_limited() {
        let limits = RpcLimits {
            max_connections_per_ip: 1,
            requests_per_ip_per_sec: 0,
            request_burst_per_ip: 1,
            max_connections: 10,
        };
        let limiter = IpLimiter::new(limits, vec![(IpAddr::from([10, 0, 0, 0]), 16)]);
        for client in [IpAddr::from([127, 0, 0, 1]), IpAddr::from([10, 0, 7, 9])] {
            for _ in 0..5 {
                assert!(limiter.try_consume_request(client));
                assert!(limiter.try_acquire_connection(client));
            }
        }
        let public = IpAddr::from([203, 0, 113, 7]);
        assert!(limiter.try_consume_request(public));
        assert!(!limiter.try_consume_request(public), "public clients stay limited");
        let outside = IpAddr::from([10, 1, 0, 1]);
        assert!(limiter.try_consume_request(outside));
        assert!(!limiter.try_consume_request(outside), "outside the range stays limited");
    }

    /// Testnet validators trust 127.0.0.1: the Portal's `/api/node-rpc` forwards
    /// from there with `X-Real-IP`, and the Portal server, relayers and scripts on
    /// the same host call without it. Those calls are the host's own (loopback is
    /// not limited); forwarded requests are limited by the client in the header.
    #[test]
    fn trusted_proxy_without_real_ip_is_its_own_client() {
        let proxy = IpAddr::from([127, 0, 0, 1]);
        let client = IpAddr::from([203, 0, 113, 9]);
        let mut forwarded = http::HeaderMap::new();
        forwarded.insert("x-real-ip", "203.0.113.9".parse().unwrap());
        let mut bad = http::HeaderMap::new();
        bad.insert("x-real-ip", "not-an-ip".parse().unwrap());
        let none = http::HeaderMap::new();

        assert_eq!(resolve_client_ip(proxy, true, &none), Some(proxy));
        assert_eq!(resolve_client_ip(proxy, true, &forwarded), Some(client));
        assert_eq!(resolve_client_ip(proxy, true, &bad), None);
        // A direct client cannot assert another address.
        assert_eq!(resolve_client_ip(client, false, &forwarded), Some(client));

        let limits = RpcLimits {
            max_connections_per_ip: 1,
            requests_per_ip_per_sec: 0,
            request_burst_per_ip: 1,
            max_connections: 10,
        };
        let limiter = IpLimiter::new(limits, Vec::new());
        let own = resolve_client_ip(proxy, true, &none).unwrap();
        assert!(limiter.try_consume_request(own));
        assert!(limiter.try_consume_request(own), "the host's own calls are loopback, not limited");
        let resolved = resolve_client_ip(proxy, true, &forwarded).unwrap();
        assert!(limiter.try_consume_request(resolved));
        assert!(
            !limiter.try_consume_request(resolved),
            "a forwarded client is limited even though it arrives from loopback"
        );
    }

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, n])
    }

    #[test]
    fn per_ip_connection_cap_is_enforced_and_released() {
        let limiter = limiter(RpcLimits {
            max_connections_per_ip: 2,
            ..RpcLimits::default()
        });

        assert!(limiter.try_acquire_connection(ip(1)));
        assert!(limiter.try_acquire_connection(ip(1)));
        assert!(!limiter.try_acquire_connection(ip(1)));
        // A different client is unaffected by the first one's usage.
        assert!(limiter.try_acquire_connection(ip(2)));

        limiter.release_connection(ip(1));
        assert!(limiter.try_acquire_connection(ip(1)));
    }

    /// A full limiter table still admits a new IP by giving up an idle entry;
    /// it used to refuse every new IP until entries aged out.
    #[test]
    fn full_table_admits_a_new_ip() {
        let limiter = limiter(RpcLimits::default());
        {
            let mut buckets = limiter.buckets.lock();
            let now = Instant::now();
            for n in 0..MAX_IP_BUCKETS as u32 {
                buckets.map.insert(
                    IpAddr::from(n.to_be_bytes()),
                    IpBucket { tokens: 0.0, last_refill: now, connections: 0 },
                );
            }
        }
        assert!(limiter.try_consume_request(IpAddr::from([203, 0, 113, 7])));
        assert_eq!(limiter.buckets.lock().map.len(), MAX_IP_BUCKETS);
    }

    /// Idle entries are dropped at most once per
    /// `IP_BUCKET_PRUNE_INTERVAL`, not by a full scan on every request.
    #[test]
    fn idle_entries_are_pruned_periodically_not_per_request() {
        let start = Instant::now();
        let stale = start - IP_BUCKET_IDLE_TTL - Duration::from_secs(1);
        let mut buckets = IpBuckets { map: HashMap::new(), last_prune: start };
        buckets.map.insert(ip(1), IpBucket { tokens: 0.0, last_refill: stale, connections: 0 });
        IpLimiter::prune_idle(&mut buckets, start + IP_BUCKET_PRUNE_INTERVAL / 2);
        assert!(buckets.map.contains_key(&ip(1)), "no scan within the interval");
        IpLimiter::prune_idle(&mut buckets, start + IP_BUCKET_PRUNE_INTERVAL);
        assert!(buckets.map.is_empty(), "the idle entry is dropped once the interval has passed");
        assert_eq!(buckets.last_prune, start + IP_BUCKET_PRUNE_INTERVAL);
    }

    /// A node with the public `rpc` role does not
    /// start without its public method list; other nodes need none.
    #[test]
    fn a_public_rpc_node_requires_its_method_list() {
        let public = vec!["rpc".to_string(), "relay".to_string()];
        assert!(require_public_method_list(&public, false).is_err());
        assert!(require_public_method_list(&public, true).is_ok());
        assert!(require_public_method_list(&["relay".to_string()], false).is_ok());
        assert!(require_public_method_list(&[], false).is_ok());
    }

    /// A public node serves only the methods its page lists.
    #[test]
    fn public_method_list_removes_unlisted_methods() {
        let mut module = jsonrpsee::RpcModule::new(());
        module.register_method("ace_getBalance", |_, _, _| "1").unwrap();
        module.register_method("ace_getPeers", |_, _, _| "[]").unwrap();
        module.register_method("ace_getPrivateNoteRoot", |_, _, _| "0").unwrap();
        keep_public_methods(
            &mut module,
            r#"{"methods":[{"name":"ace_getBalance"}],
                "being_enabled":[{"feature":"Private notes","methods":["ace_getPrivateNoteRoot"]}]}"#,
        )
        .unwrap();
        let mut names: Vec<_> = module.method_names().collect();
        names.sort();
        assert_eq!(names, vec!["ace_getBalance", "ace_getPrivateNoteRoot"]);
        assert!(keep_public_methods(&mut module, "{}").is_err());
    }

    #[test]
    fn request_burst_is_capped_per_ip() {
        // Refill is set to zero so the assertion measures the burst alone; a
        // non-zero rate would top the bucket back up between calls.
        let limiter = limiter(RpcLimits {
            request_burst_per_ip: 3,
            requests_per_ip_per_sec: 0,
            ..RpcLimits::default()
        });

        assert!(limiter.try_consume_request(ip(1)));
        assert!(limiter.try_consume_request(ip(1)));
        assert!(limiter.try_consume_request(ip(1)));
        assert!(!limiter.try_consume_request(ip(1)));
        // Another client still has its own full burst.
        assert!(limiter.try_consume_request(ip(2)));
    }

    #[test]
    fn spent_bucket_refills_over_time() {
        let limiter = limiter(RpcLimits {
            request_burst_per_ip: 1,
            requests_per_ip_per_sec: 1_000,
            ..RpcLimits::default()
        });

        assert!(limiter.try_consume_request(ip(1)));
        // At 1000 tokens/s a full token is back within a few milliseconds.
        std::thread::sleep(Duration::from_millis(10));
        assert!(limiter.try_consume_request(ip(1)));
    }

    #[test]
    fn idle_clients_are_evicted_from_the_table() {
        let limiter = limiter(RpcLimits {
            max_connections_per_ip: 1,
            request_burst_per_ip: 1,
            requests_per_ip_per_sec: 1_000_000,
            ..RpcLimits::default()
        });

        assert!(limiter.try_acquire_connection(ip(1)));
        assert!(limiter.try_consume_request(ip(1)));
        limiter.release_connection(ip(1));
        std::thread::sleep(Duration::from_millis(5));
        // Refill the bucket so the entry qualifies for eviction, then drop it.
        assert!(limiter.try_consume_request(ip(1)));
        limiter.release_connection(ip(1));

        assert!(
            limiter.buckets.lock().map.len() <= 1,
            "per-IP table must not grow without bound"
        );
    }
}

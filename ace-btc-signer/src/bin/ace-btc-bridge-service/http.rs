//! The service's three HTTP endpoints (plan section 8), served behind the
//! Portal's nginx. Requests are small JSON; one thread per connection.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};

use crate::service::{Ace, BitcoinChain, Refusal, Registration, Service, Signers};

const MAX_BODY: usize = 4096;
/// Request line and headers together.
const MAX_HEAD: u64 = 8192;
/// Prefix nginx forwards (`location /api/btc-bridge/`); accepted with or without it.
const PREFIX: &str = "/api/btc-bridge";

/// Answer one request: status code and JSON body.
pub fn route<B: BitcoinChain, A: Ace, S: Signers>(
    service: &Service<B, A, S>,
    method: &str,
    path: &str,
    body: &[u8],
    client: &str,
) -> (u16, Value) {
    let path = path.split('?').next().unwrap_or_default();
    let path = path.strip_prefix(PREFIX).unwrap_or(path);
    let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
    match (method, parts.as_slice()) {
        ("GET", ["health"]) => {
            let health = service.health();
            let fresh = health
                .last_cycle_unix
                .is_some_and(|t| t + 120 >= std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0));
            let mut value = serde_json::to_value(&health).unwrap_or_default();
            value["ok"] = json!(health.ok && fresh);
            (200, value)
        }
        ("POST", ["deposits"]) => match serde_json::from_slice::<Registration>(body) {
            Err(e) => (400, json!({"error": format!("invalid registration: {e}")})),
            Ok(r) => match service.register(&r, client) {
                Ok(status) => (200, status),
                Err(Refusal(code, error)) => (code, json!({"error": error})),
            },
        },
        ("GET", ["deposits", txid, vout]) => match vout.parse::<u32>().ok().and_then(|v| service.status(txid, v)) {
            Some(status) => (200, status),
            None => (404, json!({"error": "deposit not registered"})),
        },
        _ => (404, json!({"error": "not found"})),
    }
}

fn reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

/// Method, path, Content-Length and X-Real-IP of a request.
pub struct Head {
    pub method: String,
    pub path: String,
    pub length: usize,
    pub real_ip: Option<String>,
}

/// Read the request line and headers; `None` when they exceed `MAX_HEAD` bytes or end early.
pub fn read_head(reader: &mut impl BufRead) -> std::io::Result<Option<Head>> {
    let mut limited = reader.take(MAX_HEAD);
    let mut request_line = String::new();
    limited.read_line(&mut request_line)?;
    if !request_line.ends_with('\n') {
        return Ok(None);
    }
    let mut fields = request_line.split_whitespace();
    let mut head = Head {
        method: fields.next().unwrap_or_default().to_string(),
        path: fields.next().unwrap_or_default().to_string(),
        length: 0,
        real_ip: None,
    };
    loop {
        let mut line = String::new();
        limited.read_line(&mut line)?;
        if !line.ends_with('\n') {
            return Ok(None);
        }
        if line == "\r\n" || line == "\n" {
            return Ok(Some(head));
        }
        if let Some((name, value)) = line.split_once(':') {
            match name.trim().to_ascii_lowercase().as_str() {
                "content-length" => head.length = value.trim().parse().unwrap_or(usize::MAX),
                "x-real-ip" => head.real_ip = Some(value.trim().to_string()),
                _ => {}
            }
        }
    }
}

/// The address registrations are limited by: X-Real-IP only when the peer is the
/// configured reverse proxy (nginx sets it to the real client), the peer otherwise.
pub fn client_address(peer: IpAddr, real_ip: Option<&str>, trusted_proxy: Option<IpAddr>) -> String {
    match real_ip {
        Some(ip) if trusted_proxy == Some(peer) => ip.to_string(),
        _ => peer.to_string(),
    }
}

fn handle<B: BitcoinChain, A: Ace, S: Signers>(
    service: &Service<B, A, S>,
    stream: TcpStream,
    trusted_proxy: Option<IpAddr>,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let peer = stream.peer_addr()?.ip();
    let mut reader = BufReader::new(stream.try_clone()?);
    let (code, value) = match read_head(&mut reader)? {
        None => (431, json!({"error": "request line or headers too large"})),
        Some(head) if head.length > MAX_BODY => (413, json!({"error": "request body too large"})),
        Some(head) => {
            let mut body = vec![0u8; head.length];
            reader.read_exact(&mut body)?;
            let client = client_address(peer, head.real_ip.as_deref(), trusted_proxy);
            route(service, &head.method, &head.path, &body, &client)
        }
    };
    let body = value.to_string();
    let mut stream = stream;
    write!(
        stream,
        "HTTP/1.1 {code} {}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        reason(code),
        body.len()
    )?;
    stream.flush()
}

pub fn serve<B, A, S>(service: Arc<Service<B, A, S>>, listen: &str, trusted_proxy: Option<IpAddr>) -> std::io::Result<()>
where
    B: BitcoinChain + Send + Sync + 'static,
    A: Ace + Send + Sync + 'static,
    S: Signers + Send + Sync + 'static,
{
    let listener = TcpListener::bind(listen)?;
    for stream in listener.incoming().flatten() {
        let service = Arc::clone(&service);
        std::thread::spawn(move || {
            let _ = handle(&service, stream, trusted_proxy);
        });
    }
    Ok(())
}

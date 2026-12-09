use std::{
    io::{Read, Write},
    net::TcpListener,
};

use ace_defi_relayer::tron::TronHttpClient;
use serde_json::{json, Value};

fn server(responses: Vec<Value>) -> (String, std::thread::JoinHandle<Vec<Value>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let handle = std::thread::spawn(move || {
        let mut requests = vec![];
        for response in responses {
            let (mut stream, _) = listener.accept().unwrap();
            let mut body = vec![];
            let mut buf = [0; 4096];
            loop {
                let n = stream.read(&mut buf).unwrap();
                assert!(n > 0);
                body.extend_from_slice(&buf[..n]);
                if let Some(end) = body.windows(4).position(|x| x == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&body[..end]);
                    let len: usize = headers
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|s| s.trim().parse().unwrap())
                        })
                        .unwrap_or(0);
                    if body.len() >= end + 4 + len {
                        requests
                            .push(serde_json::from_slice(&body[end + 4..end + 4 + len]).unwrap());
                        break;
                    }
                }
            }
            let payload = response.to_string();
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                payload.len(),
                payload
            )
            .unwrap();
        }
        requests
    });
    (url, handle)
}

#[tokio::test]
async fn rejects_unvalidated_rpc_bytes() {
    let (url, worker) = server(vec![
        json!({"transaction":{"raw_data_hex":"010203","raw_data":{"contract":[]}}}),
    ]);
    let key = k256::ecdsa::SigningKey::from_slice(&[1u8; 32]).unwrap();
    let error = TronHttpClient::new(url)
        .trigger_and_broadcast(&key, [2; 20], [3; 20], "pool(bytes32)", &[4; 32], 0)
        .await
        .expect_err("relayer must not sign a node-supplied raw_data_hex it did not request");
    assert!(error.to_string().contains("raw_data_hex"));
    let _ = worker.join();
}

#[tokio::test]
async fn treats_out_of_time_as_failure() {
    let (url, worker) = server(vec![json!({
        "id": "abc",
        "blockNumber": 100,
        "receipt": { "result": "OUT_OF_TIME" }
    })]);
    TronHttpClient::new(url)
        .wait_for_success("abc")
        .await
        .expect_err("OUT_OF_TIME is not a successful Tron receipt");
    let _ = worker.join();
}

#[tokio::test]
async fn keeps_legitimate_vault_starting_with_41() {
    let mut vault = [0x22; 20];
    vault[0] = 0x41;
    let topic = hex::encode(ace_defi_relayer::tron::pooled_event_topic());
    let mut data = vec![0u8; 160];
    data[63] = 100;
    data[64..96].fill(3);
    data[127] = 1;
    data[159] = 7;
    let (url, worker) = server(vec![
        json!({"block_header":{"raw_data":{"number":1}},"transactions":[{"txID":"abcd"}]}),
        json!([{"id": "abcd", "log":[{
            "address": hex::encode(vault),
            "topics": [
                topic,
                hex::encode([1; 32]),
                hex::encode([2; 32]),
                format!("{}{}","00".repeat(12), "33".repeat(20))
            ],
            "data": hex::encode(data)
        }]}]),
    ]);
    let (deposits, pooled) = TronHttpClient::new(url)
        .scan_lock_events(&vault, 1, 1, 3448148188)
        .await
        .unwrap();
    assert_eq!((deposits.len(), pooled.len()), (0, 1));
    let _ = worker.join();
}

/// A node that does not have the block yet answers `{}`, and a proxy error can be any JSON. Neither is an empty block:
/// the scan must fail, so the cursor stays and the block is read again. A real empty block has its header.
#[tokio::test]
async fn scan_fails_unless_the_node_returns_the_block() {
    for (block, read) in [
        (json!({}), false),
        (json!({"message": "rate limited"}), false),
        (json!({"block_header":{"raw_data":{"number":2}}}), false),
        (json!({"block_header":{"raw_data":{"number":1}}}), true),
    ] {
        let (url, worker) = server(vec![block.clone()]);
        let scanned = TronHttpClient::new(url).scan_lock_events(&[0x22; 20], 1, 1, 3448148188).await;
        assert_eq!(scanned.is_ok(), read, "{block}");
        let _ = worker.join();
    }
}

/// Public Tron APIs refuse a fast run of requests (HTTP 429), which fails the scan, so the scan spaces them out.
#[tokio::test]
async fn scan_spaces_out_its_requests() {
    let (url, worker) = server((1..=4).map(|n| json!({"block_header":{"raw_data":{"number":n}}})).collect());
    let started = std::time::Instant::now();
    TronHttpClient::new(url).scan_lock_events(&[0x22; 20], 1, 4, 3448148188).await.unwrap();
    assert!(started.elapsed() >= std::time::Duration::from_millis(400), "{:?}", started.elapsed());
    let _ = worker.join();
}

/// Requests share one HTTP client, so a kept-alive connection is reused instead of a new one (with its TLS setup) per request.
#[tokio::test]
async fn requests_reuse_the_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let connections = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let opened = connections.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            opened.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut stream = stream.unwrap();
            std::thread::spawn(move || {
                let mut buf = [0; 4096];
                let mut request = vec![];
                while let Ok(n) = stream.read(&mut buf) {
                    if n == 0 { break; }
                    request.extend_from_slice(&buf[..n]);
                    if !request.ends_with(b"{}") { continue; }
                    request.clear();
                    let payload = json!({"block_header":{"raw_data":{"number":7}}}).to_string();
                    write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{payload}", payload.len()).unwrap();
                }
            });
        }
    });
    let client = TronHttpClient::new(url);
    for _ in 0..3 {
        assert_eq!(client.current_block().await.unwrap(), 7);
    }
    assert_eq!(connections.load(std::sync::atomic::Ordering::SeqCst), 1);
}

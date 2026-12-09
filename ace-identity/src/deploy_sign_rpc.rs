//! JSON-RPC helpers shared by the `deploy-sign` binaries (`acegf-deploy-sign`,
//! `ace-sponsor-accounts`). Requests go through `curl`.
#![allow(dead_code)]

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

pub fn wait_receipt(rpc: &str, hash: &str) -> Result<(), String> {
    let mut last_error = None;
    for _ in 0..90 {
        let receipt = match rpc_call(rpc, "ace_getTransactionReceipt", serde_json::json!([hash])) {
            Ok(receipt) => receipt,
            Err(err) => {
                last_error = Some(err);
                thread::sleep(Duration::from_secs(1));
                continue;
            }
        };
        if !receipt.is_null() {
            let ok = receipt.get("status").and_then(|v| v.as_bool()).unwrap_or(false);
            if ok {
                return Ok(());
            }
            let err = receipt.get("error").map(|v| v.to_string()).unwrap_or_else(|| "reverted".into());
            return Err(format!("transaction {hash} failed: {err}"));
        }
        thread::sleep(Duration::from_secs(1));
    }
    Err(match last_error {
        Some(err) => format!("timed out waiting for {hash}; last RPC error: {err}"),
        None => format!("timed out waiting for {hash}"),
    })
}

pub fn block_number(rpc: &str) -> Result<u32, String> {
    let n = rpc_call(rpc, "eth_blockNumber", serde_json::json!([]))?;
    let text = n.as_str().ok_or("eth_blockNumber was not a string")?;
    u32::try_from(hex_u64(text)?).map_err(|_| "block number does not fit u32".into())
}

pub fn rpc_call(rpc: &str, method: &str, params: serde_json::Value) -> Result<serde_json::Value, String> {
    let mut last_error = None;
    for _ in 0..10 {
        match rpc_call_once(rpc, method, &params) {
            Ok(value) => return Ok(value),
            Err(err) if err.starts_with("curl ") || err.contains(" response: ") => {
                last_error = Some(err);
                thread::sleep(Duration::from_secs(1));
            }
            Err(err) => return Err(err),
        }
    }
    Err(last_error.unwrap_or_else(|| format!("{method} transport failed")))
}

fn rpc_call_once(rpc: &str, method: &str, params: &serde_json::Value) -> Result<serde_json::Value, String> {
    let body = serde_json::json!({"jsonrpc":"2.0","id":1,"method":method,"params":params});
    let mut child = Command::new("curl")
        .args(["-sS", "-X", "POST", rpc, "-H", "content-type: application/json", "--data-binary", "@-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("curl: {e}"))?;
    child.stdin.take().unwrap().write_all(body.to_string().as_bytes()).map_err(|e| e.to_string())?;
    let mut out = String::new();
    child.stdout.take().unwrap().read_to_string(&mut out).map_err(|e| e.to_string())?;
    let status = child.wait().map_err(|e| e.to_string())?;
    if !status.success() {
        return Err(format!("curl {method} failed"));
    }
    let parsed: serde_json::Value = serde_json::from_str(&out).map_err(|e| format!("{method} response: {e}"))?;
    if let Some(err) = parsed.get("error") {
        if !err.is_null() {
            return Err(format!("{method}: {err}"));
        }
    }
    Ok(parsed.get("result").cloned().unwrap_or(serde_json::Value::Null))
}

pub fn hex_bytes(s: &str) -> Result<Vec<u8>, String> {
    hex::decode(s.trim_start_matches("0x")).map_err(|e| e.to_string())
}

pub fn hex_u64(s: &str) -> Result<u64, String> {
    let s = s.trim_start_matches("0x");
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 16).map_err(|e| e.to_string())
}

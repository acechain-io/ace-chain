//! Protected EVM calls.
//!
//! Cross-check: for the same call `{to, value, data, gas}`, the wallet's payload
//! (`ace_te_wasm::evm_call`) is byte-identical to what the node's
//! `ace_n_vm::raw_evm::canonical_evm_payload_from_raw` reconstructs from a signed legacy or
//! EIP-1559 transaction under the 2026-11-20 rules. The function does not check the signature,
//! so the test transactions carry placeholder `v, r, s`.
//!
//! `tests/fixtures/evm_calls.json` holds the same calls and their expected payloads and buckets
//! for `tests/evm_call_wasm.mjs`, which runs them through the shipped wasm package. Regenerate:
//! `ACE_TE_WRITE_EVM_CALLS=1 cargo test --test evm_call`, then `node tests/evm_call_wasm.mjs`.

use ace_n_vm::raw_evm::canonical_evm_payload_from_raw;
use ace_te_wasm::evm_call::{build_protected_evm_call, parse_size_buckets, select_size_bucket, value_to_base_units};
use rlp::RlpStream;
use serde_json::{json, Value};

/// Gas caps of `networks/mainnet/templates/genesis.fail-closed.example.json`.
const TABLE: &str = r#"[
  {"bytes": 512, "gasLimit": 1000000},
  {"bytes": 2048, "gasLimit": 3000000},
  {"bytes": 8192, "gasLimit": 10000000},
  {"bytes": 32768, "gasLimit": 30000000},
  {"bytes": 131072, "gasLimit": 30000000}
]"#;

const ROUTER: [u8; 20] = [0x35; 20];
const WEI: u128 = 1_000_000_000;

/// Minimal big-endian bytes of `v`, as RLP encodes an integer.
fn be(v: u128) -> Vec<u8> {
    let b = v.to_be_bytes();
    let first = b.iter().position(|x| *x != 0).unwrap_or(b.len());
    b[first..].to_vec()
}

fn legacy(to: &[u8; 20], value_wei: u128, gas: u64, data: &[u8]) -> Vec<u8> {
    let mut s = RlpStream::new_list(9);
    s.append(&7u64);
    s.append(&0u64);
    s.append(&gas);
    s.append(&to.to_vec());
    s.append(&be(value_wei));
    s.append(&data.to_vec());
    s.append(&(122_766u64 * 2 + 35));
    s.append(&vec![1u8]);
    s.append(&vec![2u8]);
    s.out().to_vec()
}

fn eip1559(to: &[u8; 20], value_wei: u128, gas: u64, data: &[u8]) -> Vec<u8> {
    let mut s = RlpStream::new_list(12);
    s.append(&122_766u64);
    s.append(&7u64);
    s.append(&0u64);
    s.append(&0u64);
    s.append(&gas);
    s.append(&to.to_vec());
    s.append(&be(value_wei));
    s.append(&data.to_vec());
    s.begin_list(0);
    s.append(&0u64);
    s.append(&vec![1u8]);
    s.append(&vec![2u8]);
    [&[0x02u8][..], &s.out()].concat()
}

/// `exactInputSingle`-shaped calldata: a selector and `words` 32-byte arguments.
fn calldata(words: usize) -> Vec<u8> {
    let mut d = vec![0x41, 0x4b, 0xf3, 0x89];
    d.extend((0..words * 32).map(|i| (i % 251) as u8));
    d
}

struct Case {
    name: &'static str,
    value_wei: u128,
    data: Vec<u8>,
    gas: u64,
}

fn cases() -> Vec<Case> {
    vec![
        Case { name: "swap, no value", value_wei: 0, data: calldata(8), gas: 250_000 },
        Case { name: "swap with 2.5 ACE", value_wei: 2_500_000_000 * WEI, data: calldata(8), gas: 400_000 },
        Case { name: "empty data", value_wei: 3 * WEI, data: vec![], gas: 21_000 },
        Case { name: "large data, small gas", value_wei: 0, data: calldata(100), gas: 100_000 },
        Case { name: "small data, large gas", value_wei: 0, data: calldata(2), gas: 5_000_000 },
        Case { name: "u64::MAX base units", value_wei: u128::from(u64::MAX) * WEI, data: calldata(1), gas: 1 },
    ]
}

#[test]
fn payload_is_byte_identical_to_canonical_evm_payload_from_raw() {
    let caps = parse_size_buckets(TABLE).unwrap();
    for c in cases() {
        let call = build_protected_evm_call(&ROUTER, &be(c.value_wei), &c.data, Some(c.gas), &caps).unwrap();
        for raw in [legacy(&ROUTER, c.value_wei, c.gas, &c.data), eip1559(&ROUTER, c.value_wei, c.gas, &c.data)] {
            let node = canonical_evm_payload_from_raw(&raw, true).unwrap();
            assert_eq!(call.payload, node, "{}", c.name);
        }
        assert_eq!(call.gas_limit, c.gas);
    }
}

#[test]
fn value_must_be_whole_base_units_like_a_signed_call() {
    let raw = legacy(&ROUTER, 3 * WEI + 1, 21_000, &[]);
    assert!(canonical_evm_payload_from_raw(&raw, true).is_err());
    assert!(value_to_base_units(&be(3 * WEI + 1)).unwrap_err().contains("whole number"));
    assert!(value_to_base_units(&be((u128::from(u64::MAX) + 1) * WEI)).is_err());
    let mut wide = vec![0u8; 32];
    wide[15] = 1;
    assert!(value_to_base_units(&wide).is_err());
    assert_eq!(value_to_base_units(&[0u8; 32]).unwrap(), 0);
    assert!(value_to_base_units(&[0u8; 33]).is_err());
}

#[test]
fn bucket_is_the_higher_of_the_size_bucket_and_the_gas_bucket() {
    let caps = parse_size_buckets(TABLE).unwrap();
    // Small data, large gas: the payload fits 512 B, the gas needs the 8 KiB bucket's cap.
    let small_data = build_protected_evm_call(&ROUTER, &[], &calldata(2), Some(5_000_000), &caps).unwrap();
    assert_eq!(small_data.size_bucket, 2);
    // Large data, small gas: 3241 bytes need 8 KiB, while 100,000 gas fits the 512 B cap.
    let large_data = build_protected_evm_call(&ROUTER, &[], &calldata(100), Some(100_000), &caps).unwrap();
    assert_eq!(large_data.payload.len(), 3241);
    assert_eq!(large_data.size_bucket, 2);
    // Boundaries: 508 bytes is the 512 B bucket's capacity; the gas cap itself is allowed.
    assert_eq!(select_size_bucket(508, 1_000_000, &caps).unwrap(), 0);
    assert_eq!(select_size_bucket(509, 1, &caps).unwrap(), 1);
    assert_eq!(select_size_bucket(1, 1_000_001, &caps).unwrap(), 1);
    assert!(select_size_bucket(1, 30_000_001, &caps).is_err());
    assert!(select_size_bucket(128 * 1024 - 3, 1, &caps).is_err());
}

#[test]
fn without_gas_the_call_carries_the_cap_of_its_size_bucket() {
    let caps = parse_size_buckets(TABLE).unwrap();
    let call = build_protected_evm_call(&ROUTER, &[], &calldata(8), None, &caps).unwrap();
    assert_eq!((call.size_bucket, call.gas_limit), (0, 1_000_000));
    assert_eq!(u64::from_le_bytes(call.payload[29..37].try_into().unwrap()), 1_000_000);
    let large = build_protected_evm_call(&ROUTER, &[], &calldata(100), None, &caps).unwrap();
    assert_eq!((large.size_bucket, large.gas_limit), (2, 10_000_000));
}

#[test]
fn a_zero_gas_limit_is_refused() {
    // The node would run it with DEFAULT_GAS_LIMIT, above every bucket cap, and charge the fee.
    let caps = parse_size_buckets(TABLE).unwrap();
    let err = build_protected_evm_call(&ROUTER, &[], &calldata(2), Some(0), &caps).unwrap_err();
    assert!(err.contains("gas must be greater than 0"), "{err}");
    assert_eq!(build_protected_evm_call(&ROUTER, &[], &calldata(2), Some(1), &caps).unwrap().gas_limit, 1);
}

#[test]
fn bucket_table_must_list_the_genesis_byte_lengths() {
    assert!(parse_size_buckets(r#"[{"bytes": 512, "gasLimit": 1}]"#).is_err());
    let swapped = TABLE.replace("2048", "4096");
    assert!(parse_size_buckets(&swapped).unwrap_err().contains("byte lengths"));
}

#[test]
fn write_wasm_fixture() {
    let calls: Vec<Value> = cases()
        .into_iter()
        .flat_map(|c| [Some(c.gas), None].map(|gas| (c.name, c.value_wei, c.data.clone(), gas)))
        .map(|(name, value_wei, data, gas)| {
            let caps = parse_size_buckets(TABLE).unwrap();
            let call = build_protected_evm_call(&ROUTER, &be(value_wei), &data, gas, &caps).unwrap();
            if gas.is_some() {
                let raw = eip1559(&ROUTER, value_wei, gas.unwrap(), &data);
                assert_eq!(call.payload, canonical_evm_payload_from_raw(&raw, true).unwrap());
            }
            json!({
                "name": name,
                "to": hex::encode(ROUTER),
                "valueWei": format!("0x{value_wei:x}"),
                "data": hex::encode(&data),
                "gas": gas,
                "payload": hex::encode(&call.payload),
                "sizeBucket": call.size_bucket,
                "gasLimit": call.gas_limit,
            })
        })
        .collect();
    let fixture = json!({ "sizeBuckets": serde_json::from_str::<Value>(TABLE).unwrap(), "calls": calls });
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/evm_calls.json");
    if std::env::var_os("ACE_TE_WRITE_EVM_CALLS").is_some() {
        std::fs::write(&path, serde_json::to_string_pretty(&fixture).unwrap() + "\n").unwrap();
    }
    let stored: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(stored, fixture, "tests/fixtures/evm_calls.json is stale; regenerate it");
}

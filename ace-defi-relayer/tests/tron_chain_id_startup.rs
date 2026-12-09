//! Tron L2 ingress refuses to start without `TRON_CHAIN_ID`. Its own test
//! binary, so removing the variable cannot race other tests.

use ace_defi_relayer::{error::RelayerError, ingress::monitor_tron_ingress};

#[tokio::test]
async fn tron_ingress_startup_fails_without_tron_chain_id() {
    std::env::remove_var("TRON_CHAIN_ID");
    let result = monitor_tron_ingress(
        "http://127.0.0.1:1".into(),
        "TRvgWnvivsAMbbEKEwWgJWhhuNuXuXnjdf".into(),
        19,
        "http://127.0.0.1:1".into(),
        "00".repeat(32),
        "relayer".into(),
        u128::MAX,
        1,
    )
    .await;
    match result {
        Err(RelayerError::ConfigError(message)) => assert!(message.contains("TRON_CHAIN_ID")),
        other => panic!("expected a TRON_CHAIN_ID configuration error, got {other:?}"),
    }
}

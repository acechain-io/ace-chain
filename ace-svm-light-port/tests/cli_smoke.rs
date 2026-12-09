//! Smoke tests for the `ace-svm-light` CLI (no live RPC).

use assert_cmd::cargo::cargo_bin;
use assert_cmd::Command;
use predicates::prelude::*;
use std::io::Write;
use tempfile::tempdir;

fn cli() -> Command {
    Command::new(cargo_bin("ace-svm-light"))
}

#[test]
fn ids_prints_ace_and_solana_table() {
    cli()
        .arg("ids")
        .assert()
        .success()
        .stdout(predicate::str::contains("Tokenkeg"))
        .stdout(predicate::str::contains("ACE token"))
        .stdout(predicate::str::contains(
            "0000000000000000000000000000000000000000000000000000000000000002",
        ));
}

#[test]
fn lint_detects_tokenkeg_and_exits_nonzero() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("bad.rs");
    let mut f = std::fs::File::create(&path).unwrap();
    writeln!(
        f,
        r#"const T: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";"#
    )
    .unwrap();

    cli()
        .args(["lint", dir.path().to_str().unwrap()])
        .assert()
        .failure()
        .code(1)
        .stdout(predicate::str::contains("solana-token-program"));
}

#[test]
fn fix_dry_run_rewrites_report_without_writing() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("x.rs");
    std::fs::write(
        &path,
        "let t = \"TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA\";\n",
    )
    .unwrap();

    cli()
        .args(["fix", dir.path().to_str().unwrap(), "--dry-run", "--no-shim"])
        .assert()
        .success()
        .stdout(predicate::str::contains("dry-run"))
        .stdout(predicate::str::contains("replacements="));

    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("Tokenkeg"));
}

#[test]
fn pda_prints_domain_address_bump() {
    let program_id = "0000000000000000000000000000000000000000000000000000000000000002";
    cli()
        .args(["pda", "--program-id", program_id, "--seed", "vault"])
        .assert()
        .success()
        .stdout(predicate::str::contains("ace-svm:pda:v1:"))
        .stdout(predicate::str::contains("address  = "))
        .stdout(predicate::str::contains("bump     = "));
}

#[test]
fn encode_token_transfer_starts_with_invoke_opcode() {
    let mint = "09".repeat(32);
    let to = "08".repeat(32);
    cli()
        .args([
            "encode",
            "token-transfer",
            "--mint",
            &mint,
            "--to",
            &to,
            "--amount",
            "7",
        ])
        .assert()
        .success()
        .stdout(predicate::str::starts_with("20"));
}

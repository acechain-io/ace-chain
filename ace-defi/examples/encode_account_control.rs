//! Encode the founder's account freeze / unfreeze payload (`OP_BRIDGE_ADMIN`, kind 12).
//!
//! Prints one lowercase hex payload. The founder signs and submits it elsewhere; this binary holds no key.
//! Needs a node binary that knows kind 12 on every validator before it is submitted.
//!
//!   encode_account_control freeze   --nonce 12 --account <64 hex id_com>
//!   encode_account_control unfreeze --nonce 13 --account <64 hex id_com>

use ace_defi::{build_account_admin_payload, AccountControlRequest};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let frozen = match args.first().map(String::as_str) {
        Some("freeze") => true,
        Some("unfreeze") => false,
        _ => usage(),
    };
    let nonce: u64 = flag(&args, "--nonce").parse().unwrap_or_else(|_| usage());
    let raw = flag(&args, "--account");
    let bytes = hex::decode(raw.trim_start_matches("0x")).unwrap_or_else(|_| usage());
    let account: [u8; 32] = bytes.try_into().unwrap_or_else(|_| usage());
    let payload = build_account_admin_payload(&AccountControlRequest::new(nonce, account, frozen)).expect("encode");
    println!("{}", hex::encode(payload));
}

fn flag(args: &[String], name: &str) -> String {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone()).unwrap_or_else(|| usage())
}

fn usage() -> ! {
    eprintln!("usage: encode_account_control <freeze|unfreeze> --nonce <n> --account <64 hex>");
    std::process::exit(2);
}

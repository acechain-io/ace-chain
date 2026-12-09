//! Encode founder bridge-admin and Bitcoin-controls payloads.
//!
//! Prints one lowercase hex payload on stdout. The live signer submits it;
//! this binary does not see a mnemonic.
//!
//!   encode_bridge_admin register --nonce 1 --symbol oTRX --decimals 6 --chain tron
//!   encode_bridge_admin map --nonce 2 --symbol oUSDC --decimals 6 --chain ethereum --token 0x1c7D... --external-decimals 6
//!   encode_bridge_admin map --nonce 2 --symbol oUSDC --decimals 6 --chain solana --spl-mint <64 hex mint> --external-decimals 6
//!   encode_bridge_admin map --nonce 3 --symbol oUSDT --decimals 6 --chain bsc --token 0x55d3... --external-decimals 18
//!   encode_bridge_admin map --nonce 4 --symbol oUSDC --decimals 6 --chain base --token 0x8335... --external-decimals 6
//!   encode_bridge_admin set-risk --nonce 5 --symbol oUSDC --decimals 6 --chain base --token 0x8335... \
//!       --max-single-deposit 500000000 --max-single-withdrawal 500000000 --daily-deposit 10000000000 --daily-withdrawal 10000000000
//!
//! `map` and `set-risk` take the four limits (in the oAsset's units; each defaults to unlimited); `set-risk`
//! replaces the limits of a mapping that exists and keeps its pause switches. Both write the stablecoin defaults for
//! the other fields: `finality_blocks` is recorded but not enforced on chain (each relayer applies its own finality
//! setting), and `required_relayer_quorum` must be 1, the only quorum the single-signature format supports.
//!
//! `--token` is an ERC-20 on the chain named by `--chain` (default ethereum): `bsc` gives a BEP-20, `base` a
//! registered-chain token (Base's kind 1, erc20).
//!   encode_bridge_admin approve-relayer --nonce 3 --pubkey <64 hex ed25519 pubkey>
//!   encode_bridge_admin revoke-relayer --nonce 6 --pubkey <64 hex ed25519 pubkey>
//!   encode_bridge_admin set-flags --nonce 7 --chain base --token 0x8335... \
//!       --deposit-paused true --withdraw-paused true --mint-enabled true --withdraw-enabled true
//!   encode_bridge_admin register-destination --nonce 4 --chain solana [--sig ed25519|secp256k1] [--tx-hash raw|sha256-signature] [--no-deposit-tree]
//!   encode_bridge_admin claim --nonce 0 --authority <64 hex> --tvl 2100000000000000
//!   encode_bridge_admin vault-rotation --nonce 8 --version 1 --network testnet4 --script-pubkey <hex> \
//!       --internal-key <64 hex> --coordinator <64 hex> --threshold 3 --signers 5 --max-deposit 100000000 \
//!       --reclaim-csv 144 --max-hatch-sweep-fee 10000
//!   encode_bridge_admin btc-rewind-finality --nonce 71 --height 163368 --hash <block hash as explorers show it>
//!   encode_bridge_admin chain-flags --nonce 9 --chain base --deposit-paused true --withdraw-paused false
//!   encode_bridge_admin chain-vault --nonce 10 --chain base --vault-id <64 hex phase_b_vault_id>
//!   encode_bridge_admin vault-frozen --nonce 11 --chain base --withdrawals-root <64 hex last committed root>
//!   encode_bridge_admin refund-frozen-withdrawal --nonce 0 --withdrawal-id 42
//!
//! `--chain` for the four commands above is a built-in chain name or a numeric registry id (100 and up for a
//! registered chain). `chain-flags` (kind 11), `chain-vault` (kind 15) and `vault-frozen` (kind 16) are founder-only;
//! `refund-frozen-withdrawal` (kind 17) is permissionless, so `--nonce` is the submitting account's nonce.

use ace_defi::bitcoin::{BitcoinBridgeControls, BitcoinNetwork, BitcoinVaultDescriptor};
use ace_defi::{
    build_bitcoin_system_payload, BitcoinControlsRequest, BitcoinRewindFinalityRequest, BitcoinVaultRotationRequest, BridgeAdminRequest, ExternalAsset,
    ExternalChain, RiskConfig, RiskTier, BRIDGE_ADMIN_APPROVE_RELAYER, BRIDGE_ADMIN_MAP, BRIDGE_ADMIN_SET_RISK,
    BRIDGE_ADMIN_REGISTER, BRIDGE_ADMIN_REVOKE_RELAYER, BRIDGE_ADMIN_SET_FLAGS, OP_BITCOIN_CONTROLS,
    OP_BITCOIN_REWIND_FINALITY, OP_BITCOIN_VAULT_ROTATION, OP_BRIDGE_ADMIN,
};
use ace_model::account::AccountId;

/// Base's token kind in the built-in chain registry (`ace_defi::chain_registry`, chain 6: kind 1 = erc20).
const BASE_ERC20_KIND: u8 = 1;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("");
    let payload = match cmd {
        "register" => admin_payload(&args[1..], BRIDGE_ADMIN_REGISTER, None, None),
        "map" => {
            let external = flag_u8(&args[1..], "--external-decimals");
            let token = optional_flag(&args[1..], "--token");
            admin_payload(&args[1..], BRIDGE_ADMIN_MAP, Some(external), token.as_deref())
        }
        "set-risk" => {
            let token = optional_flag(&args[1..], "--token");
            admin_payload(&args[1..], BRIDGE_ADMIN_SET_RISK, None, token.as_deref())
        }
        "register-destination" => register_destination_payload(&args[1..]),
        "approve-relayer" => relayer_payload(&args[1..], BRIDGE_ADMIN_APPROVE_RELAYER),
        "revoke-relayer" => relayer_payload(&args[1..], BRIDGE_ADMIN_REVOKE_RELAYER),
        "set-flags" => set_flags_payload(&args[1..]),
        "claim" => claim_payload(&args[1..]),
        "vault-rotation" => vault_rotation_payload(&args[1..]),
        "btc-rewind-finality" => rewind_finality_payload(&args[1..]),
        "chain-flags" => chain_flags_payload(&args[1..]),
        "chain-vault" => chain_vault_payload(&args[1..]),
        "vault-frozen" => vault_frozen_payload(&args[1..]),
        "refund-frozen-withdrawal" => frozen_refund_payload(&args[1..]),
        _ => usage(),
    };
    println!("{}", hex::encode(payload));
}

fn admin_payload(
    args: &[String],
    kind: u8,
    external_decimals: Option<u8>,
    token: Option<&str>,
) -> Vec<u8> {
    let symbol = flag(args, "--symbol");
    let decimals = flag_u8(args, "--decimals");
    let request = BridgeAdminRequest {
        nonce: flag_u64(args, "--nonce"),
        kind,
        symbol,
        decimals,
        asset: parse_asset(args, token),
        external_decimals: external_decimals.unwrap_or(decimals),
        deposit_paused: false,
        withdraw_paused: false,
        mint_enabled: true,
        withdraw_enabled: true,
        risk_tier: RiskTier::Tier1,
        risk: risk_limits(args),
        relayer_pubkey_hex: String::new(),
    };
    build_bitcoin_system_payload(OP_BRIDGE_ADMIN, &request).expect("encode admin")
}

/// The external asset named by `--spl-mint`, `--token` with `--chain`, or `--chain` alone (its native asset).
fn parse_asset(args: &[String], token: Option<&str>) -> ExternalAsset {
    if let Some(mint) = optional_flag(args, "--spl-mint") {
        ExternalAsset::SplToken(parse_id(&mint).0)
    } else if let Some(token) = token {
        let address = parse_address_20(token);
        match optional_flag(args, "--chain").as_deref().unwrap_or("ethereum") {
            "ethereum" => ExternalAsset::Erc20(address),
            "bsc" => ExternalAsset::Bep20(address),
            "base" => ExternalAsset::Registered {
                chain: ExternalChain::Base.id(),
                kind: BASE_ERC20_KIND,
                id: address.to_vec(),
            },
            other => panic!("--token is for ethereum, bsc or base, not {other}"),
        }
    } else {
        let chain = parse_chain(&flag(args, "--chain"));
        ExternalAsset::Native(chain)
    }
}

/// Founder-only: set a mapping's four switches. The mapping is identified by its external asset alone.
fn set_flags_payload(args: &[String]) -> Vec<u8> {
    let token = optional_flag(args, "--token");
    let request = BridgeAdminRequest {
        nonce: flag_u64(args, "--nonce"),
        kind: BRIDGE_ADMIN_SET_FLAGS,
        symbol: String::new(),
        decimals: 0,
        asset: parse_asset(args, token.as_deref()),
        external_decimals: 0,
        deposit_paused: flag_bool(args, "--deposit-paused"),
        withdraw_paused: flag_bool(args, "--withdraw-paused"),
        mint_enabled: flag_bool(args, "--mint-enabled"),
        withdraw_enabled: flag_bool(args, "--withdraw-enabled"),
        risk_tier: RiskTier::Tier1,
        risk: RiskConfig::tier1_stablecoin(),
        relayer_pubkey_hex: String::new(),
    };
    build_bitcoin_system_payload(OP_BRIDGE_ADMIN, &request).expect("encode set-flags")
}

/// The stablecoin defaults with the limits given on the command line.
fn risk_limits(args: &[String]) -> RiskConfig {
    let limit = |name: &str, default: u64| {
        optional_flag(args, name).map_or(default, |v| v.parse().unwrap_or_else(|_| panic!("{name} must be a number")))
    };
    let base = RiskConfig::tier1_stablecoin();
    RiskConfig {
        max_single_deposit: limit("--max-single-deposit", base.max_single_deposit),
        max_single_withdrawal: limit("--max-single-withdrawal", base.max_single_withdrawal),
        daily_deposit_limit: limit("--daily-deposit", base.daily_deposit_limit),
        daily_withdrawal_limit: limit("--daily-withdrawal", base.daily_withdrawal_limit),
        ..base
    }
}

/// Founder-only: turn on a 32-byte-address destination (`kind = 5`). The profile is immutable once registered.
fn register_destination_payload(args: &[String]) -> Vec<u8> {
    use ace_defi::destination::{
        statement_domain_for, DestinationAdminRequest, DestinationProfile, LEAF_SCHEME_WORD32,
        SIG_SCHEME_ED25519, SIG_SCHEME_SECP256K1, TX_HASH_SCHEME_RAW, TX_HASH_SCHEME_SHA256_SIGNATURE,
    };
    let chain = flag(args, "--chain");
    let sig_scheme = match optional_flag(args, "--sig").as_deref().unwrap_or("ed25519") {
        "ed25519" => SIG_SCHEME_ED25519,
        "secp256k1" => SIG_SCHEME_SECP256K1,
        other => panic!("--sig must be ed25519 or secp256k1, got {other}"),
    };
    let tx_hash_scheme = match optional_flag(args, "--tx-hash").as_deref().unwrap_or("sha256-signature") {
        "raw" => TX_HASH_SCHEME_RAW,
        "sha256-signature" => TX_HASH_SCHEME_SHA256_SIGNATURE,
        other => panic!("--tx-hash must be raw or sha256-signature, got {other}"),
    };
    let profile = DestinationProfile {
        statement_domain: statement_domain_for(&chain)
            .unwrap_or_else(|| panic!("no 32-byte-word vault family is built in for {chain}")),
        chain_name: chain,
        address_len: 32,
        leaf_scheme: LEAF_SCHEME_WORD32,
        sig_scheme,
        tx_hash_scheme,
        deposit_tree: !args.iter().any(|arg| arg == "--no-deposit-tree"),
    };
    profile.validate().expect("destination profile");
    let request = DestinationAdminRequest::register(flag_u64(args, "--nonce"), profile);
    build_bitcoin_system_payload(OP_BRIDGE_ADMIN, &request).expect("encode destination profile")
}

/// Founder-only: approve or revoke an Ed25519 relayer key.
fn relayer_payload(args: &[String], kind: u8) -> Vec<u8> {
    let pubkey = flag(args, "--pubkey");
    let request = BridgeAdminRequest {
        nonce: flag_u64(args, "--nonce"),
        kind,
        symbol: String::new(),
        decimals: 0,
        asset: ExternalAsset::Native(ExternalChain::Ethereum),
        external_decimals: 0,
        deposit_paused: false,
        withdraw_paused: false,
        mint_enabled: true,
        withdraw_enabled: true,
        risk_tier: RiskTier::Tier1,
        risk: RiskConfig::tier1_stablecoin(),
        relayer_pubkey_hex: pubkey,
    };
    build_bitcoin_system_payload(OP_BRIDGE_ADMIN, &request).expect("encode relayer approval")
}

fn claim_payload(args: &[String]) -> Vec<u8> {
    let authority = parse_id(&flag(args, "--authority"));
    let request = BitcoinControlsRequest {
        nonce: flag_u64(args, "--nonce"),
        controls: BitcoinBridgeControls {
            authority,
            deposit_paused: flag_bool(args, "--deposit-paused"),
            withdraw_requests_paused: flag_bool(args, "--withdraw-paused"),
            signing_paused: flag_bool(args, "--signing-paused"),
            tvl_cap_sats: flag_u64(args, "--tvl"),
        },
    };
    build_bitcoin_system_payload(OP_BITCOIN_CONTROLS, &request).expect("encode claim")
}

fn vault_rotation_payload(args: &[String]) -> Vec<u8> {
    let network = match flag(args, "--network").as_str() {
        "mainnet" => BitcoinNetwork::Mainnet,
        "testnet4" => BitcoinNetwork::Testnet4,
        "signet" => BitcoinNetwork::Signet,
        "regtest" => BitcoinNetwork::Regtest,
        other => panic!("unknown Bitcoin network {other}"),
    };
    let request = BitcoinVaultRotationRequest {
        nonce: flag_u64(args, "--nonce"),
        descriptor: BitcoinVaultDescriptor {
            version: flag(args, "--version").parse().expect("--version is not a u32"),
            network,
            script_pubkey: hex::decode(flag(args, "--script-pubkey")).expect("--script-pubkey hex"),
            max_deposit_sats: flag_u64(args, "--max-deposit"),
            coordinator: parse_id(&flag(args, "--coordinator")),
            taproot_output_key: *parse_id(&flag(args, "--internal-key")).as_bytes(),
            signer_threshold: flag(args, "--threshold").parse().expect("--threshold is not a u16"),
            signer_count: flag(args, "--signers").parse().expect("--signers is not a u16"),
            reclaim_csv_delta: flag(args, "--reclaim-csv").parse().expect("--reclaim-csv is not a u16"),
            max_hatch_sweep_fee_sats: flag_u64(args, "--max-hatch-sweep-fee"),
        },
    };
    build_bitcoin_system_payload(OP_BITCOIN_VAULT_ROTATION, &request).expect("encode vault rotation")
}

/// `--hash` is in display order (explorers, `bitcoin-cli`); the light client stores internal byte order.
fn rewind_finality_payload(args: &[String]) -> Vec<u8> {
    let mut hash: [u8; 32] = hex::decode(flag(args, "--hash"))
        .expect("--hash hex")
        .try_into()
        .expect("--hash is not 32 bytes");
    hash.reverse();
    let request = BitcoinRewindFinalityRequest {
        nonce: flag_u64(args, "--nonce"),
        height: flag(args, "--height").parse().expect("--height is not a u32"),
        hash,
    };
    build_bitcoin_system_payload(OP_BITCOIN_REWIND_FINALITY, &request).expect("encode finality rewind")
}

/// Founder-only (kind 11): pause or resume every deposit and withdrawal of one chain.
fn chain_flags_payload(args: &[String]) -> Vec<u8> {
    let request = ace_defi::chain_registry::ChainFlagsRequest::set(
        flag_u64(args, "--nonce"),
        parse_chain_id(&flag(args, "--chain")),
        flag_bool(args, "--deposit-paused"),
        flag_bool(args, "--withdraw-paused"),
    );
    ace_defi::chain_registry::build_chain_flags_payload(&request).expect("encode chain flags")
}

/// Founder-only (kind 15): record a chain's Phase B vault instance. A different vault for the same chain is refused.
fn chain_vault_payload(args: &[String]) -> Vec<u8> {
    let request = ace_defi::chain_registry::ChainVaultRequest::set(
        flag_u64(args, "--nonce"),
        parse_chain_id(&flag(args, "--chain")),
        *parse_id(&flag(args, "--vault-id")).as_bytes(),
    );
    ace_defi::chain_registry::build_chain_vault_payload(&request).expect("encode chain vault")
}

/// Founder-only (kind 16): record that a chain's vault froze, with the last withdrawals root it committed.
fn vault_frozen_payload(args: &[String]) -> Vec<u8> {
    let request = ace_defi::chain_registry::VaultFrozenRequest::set(
        flag_u64(args, "--nonce"),
        parse_chain_id(&flag(args, "--chain")),
        *parse_id(&flag(args, "--withdrawals-root")).as_bytes(),
    );
    ace_defi::chain_registry::build_vault_frozen_payload(&request).expect("encode vault frozen")
}

/// Permissionless (kind 17): refund a withdrawal past its frozen vault's last committed root to its sender.
fn frozen_refund_payload(args: &[String]) -> Vec<u8> {
    let request =
        ace_defi::withdraw::FrozenWithdrawalRefundRequest::new(flag_u64(args, "--nonce"), flag_u64(args, "--withdrawal-id"));
    ace_defi::withdraw::build_frozen_withdrawal_refund_payload(&request).expect("encode frozen withdrawal refund")
}

/// A built-in chain name or a numeric registry id.
fn parse_chain_id(value: &str) -> ace_defi::chain_registry::ChainId {
    match value.parse::<u32>() {
        Ok(id) => ace_defi::chain_registry::ChainId(id),
        Err(_) => parse_chain(value).id(),
    }
}

fn parse_chain(name: &str) -> ExternalChain {
    match name {
        "ethereum" => ExternalChain::Ethereum,
        "base" => ExternalChain::Base,
        "bsc" => ExternalChain::Bsc,
        "bitcoin" => ExternalChain::Bitcoin,
        "solana" => ExternalChain::Solana,
        "tron" => ExternalChain::Tron,
        other => panic!("unknown chain {other}"),
    }
}

fn parse_address_20(hex_str: &str) -> [u8; 20] {
    let raw = hex_str.trim().trim_start_matches("0x");
    let bytes = hex::decode(raw).expect("token address hex");
    bytes.try_into().expect("token address must be 20 bytes")
}

fn parse_id(hex_str: &str) -> AccountId {
    let raw = hex_str.trim().trim_start_matches("0x");
    let bytes = hex::decode(raw).expect("authority hex");
    let bytes: [u8; 32] = bytes.try_into().expect("authority must be 32 bytes");
    AccountId::from_bytes(bytes)
}

fn flag(args: &[String], name: &str) -> String {
    args.windows(2)
        .find(|pair| pair[0] == name)
        .unwrap_or_else(|| panic!("missing {name}"))[1]
        .clone()
}

fn optional_flag(args: &[String], name: &str) -> Option<String> {
    args.windows(2)
        .find(|pair| pair[0] == name)
        .map(|pair| pair[1].clone())
}

fn flag_u64(args: &[String], name: &str) -> u64 {
    flag(args, name)
        .parse()
        .unwrap_or_else(|_| panic!("{name} is not a u64"))
}

/// A decimals flag; a value outside 0..=255 is refused rather than truncated.
fn flag_u8(args: &[String], name: &str) -> u8 {
    flag(args, name)
        .parse()
        .unwrap_or_else(|_| panic!("{name} is not a u8 (0..=255)"))
}

fn flag_bool(args: &[String], name: &str) -> bool {
    match flag(args, name).as_str() {
        "true" | "1" => true,
        "false" | "0" => false,
        other => panic!("{name} must be true or false, got {other}"),
    }
}

fn usage() -> Vec<u8> {
    panic!(
        "usage: encode_bridge_admin register|map|set-risk|set-flags|register-destination|approve-relayer|revoke-relayer|claim|\
         chain-flags|chain-vault|vault-frozen|refund-frozen-withdrawal --nonce N ...\n\
         register/map/set-risk: --symbol --decimals --chain [--token 0x.. (ethereum|bsc|base) | --spl-mint <64 hex>] [--external-decimals]\n\
         map/set-risk limits: [--max-single-deposit N] [--max-single-withdrawal N] [--daily-deposit N] [--daily-withdrawal N]\n\
         (finality_blocks is recorded but not enforced on chain; the relayer uses its own setting)\n\
         register-destination: --chain [--sig ed25519|secp256k1] [--tx-hash raw|sha256-signature] [--no-deposit-tree]\n\
         set-flags: --chain [--token 0x.. | --spl-mint <64 hex>] --deposit-paused bool --withdraw-paused bool --mint-enabled bool --withdraw-enabled bool\n\
         approve-relayer/revoke-relayer: --pubkey <64 hex>\n\
         claim: --authority <64 hex> --tvl N --deposit-paused bool --withdraw-paused bool --signing-paused bool\n\
         vault-rotation: --version N --network mainnet|testnet4|signet|regtest --script-pubkey <hex> --internal-key <64 hex>\n\
         \x20 --coordinator <64 hex> --threshold N --signers N --max-deposit N --reclaim-csv N --max-hatch-sweep-fee N\n\
         chain-flags: --chain <name|id> --deposit-paused bool --withdraw-paused bool\n\
         chain-vault: --chain <name|id> --vault-id <64 hex>\n\
         vault-frozen: --chain <name|id> --withdrawals-root <64 hex>\n\
         refund-frozen-withdrawal: --withdrawal-id N"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use ace_defi::destination::{decode_bridge_admin_action, BridgeAdminAction};

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|arg| arg.to_string()).collect()
    }

    /// Each payload decodes on chain to the action of its kind with the fields given on the command line.
    #[test]
    fn chain_and_frozen_vault_payloads_decode_to_their_kinds() {
        use ace_defi::chain_registry::ChainId;
        let root = "ab".repeat(32);
        let payload = chain_flags_payload(&args(&[
            "--nonce", "9", "--chain", "base", "--deposit-paused", "true", "--withdraw-paused", "false",
        ]));
        match decode_bridge_admin_action(&payload).unwrap() {
            BridgeAdminAction::ChainFlags(r) => {
                assert_eq!((r.nonce, r.kind, r.chain, r.deposit_paused, r.withdraw_paused), (9, 11, ChainId(6), true, false))
            }
            other => panic!("kind 11 decoded as {other:?}"),
        }
        let payload = chain_vault_payload(&args(&["--nonce", "10", "--chain", "101", "--vault-id", &root]));
        match decode_bridge_admin_action(&payload).unwrap() {
            BridgeAdminAction::ChainVault(r) => assert_eq!((r.nonce, r.kind, r.chain, r.vault_id), (10, 15, ChainId(101), [0xAB; 32])),
            other => panic!("kind 15 decoded as {other:?}"),
        }
        let payload = vault_frozen_payload(&args(&["--nonce", "11", "--chain", "ethereum", "--withdrawals-root", &root]));
        match decode_bridge_admin_action(&payload).unwrap() {
            BridgeAdminAction::VaultFrozen(r) => {
                assert_eq!((r.nonce, r.kind, r.chain, r.withdrawals_root), (11, 16, ChainId(1), [0xAB; 32]))
            }
            other => panic!("kind 16 decoded as {other:?}"),
        }
        let payload = frozen_refund_payload(&args(&["--nonce", "0", "--withdrawal-id", "42"]));
        match decode_bridge_admin_action(&payload).unwrap() {
            BridgeAdminAction::FrozenRefund(r) => assert_eq!((r.nonce, r.kind, r.withdrawal_id), (0, 17, 42)),
            other => panic!("kind 17 decoded as {other:?}"),
        }
    }
}

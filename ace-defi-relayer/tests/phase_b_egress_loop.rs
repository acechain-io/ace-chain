//! End-to-end Phase B egress: ACE state → canonical proof → release calldata.
//!
//! The unit tests on either side check their own half. This one walks the whole
//! automatic path the relayer takes when `ACE_DEFI_EGRESS_MODE=phase_b`:
//! withdrawals are indexed into ACE state, the canonical accumulator produces a
//! proof, the relayer turns that proof into a release, attests it, and encodes
//! the call. What it asserts is the property that makes Phase B worth having —
//! the root inside the calldata is the one ACE state holds, not one the relayer
//! chose.

use ace_defi::phase_b_egress::{
    phase_b_destination_domain, phase_b_header_digest, phase_b_merkle_root, phase_b_withdrawal_key,
    phase_b_withdrawal_leaf,
};
use ace_defi::{ExternalAsset, ExternalChain, WithdrawalRecord};
use ace_defi_relayer::egress::phase_b_release_from_proof;
use ace_defi_relayer::phase_b::{
    release_calldata, sign_release_with_keys, PhaseBAttestingKey, PhaseBCommittee, PhaseBRelease,
    PhaseBValidator,
};
use ace_model::account::AccountId;
use ace_model::state_tree::StateTree;
use k256::ecdsa::SigningKey;
use tiny_keccak::{Hasher, Keccak};

const ACE_CHAIN_ID: u64 = 9;
const EPOCH: u64 = 4;
const TOKEN: [u8; 20] = [0x44; 20];

fn withdrawal(withdrawal_id: u64, recipient: [u8; 20], amount: u128) -> WithdrawalRecord {
    WithdrawalRecord {
        withdrawal_id,
        intent_id: [withdrawal_id as u8; 32],
        asset: ExternalAsset::Erc20(TOKEN),
        amount,
        sender: AccountId::from_bytes([0x22; 32]),
        external_dest: recipient.to_vec(),
        requested_at: withdrawal_id,
        completed: false,
    }
}

fn attesting_keys() -> Vec<PhaseBAttestingKey> {
    (1u8..=3)
        .map(|seed| PhaseBAttestingKey {
            ace_id: [0xA0 + seed; 32],
            signing_key: SigningKey::from_bytes(&[seed; 32].into()).expect("valid key"),
        })
        .collect()
}

fn committee(keys: &[PhaseBAttestingKey]) -> PhaseBCommittee {
    PhaseBCommittee::new(
        EPOCH,
        keys.iter()
            .map(|key| {
                let encoded = key.signing_key.verifying_key().to_encoded_point(false);
                let mut hash = [0u8; 32];
                let mut hasher = Keccak::v256();
                hasher.update(&encoded.as_bytes()[1..]);
                hasher.finalize(&mut hash);
                let mut attestor = [0u8; 20];
                attestor.copy_from_slice(&hash[12..]);
                PhaseBValidator {
                    ace_id: key.ace_id,
                    attestor,
                    stake: 10,
                }
            })
            .collect(),
        6_667,
    )
    .expect("committee is well formed")
}

/// The response `ace_getPhaseBWithdrawalProof` assembles, built from the same
/// state the node would read.
fn release_proof(state: &StateTree, withdrawal_id: u64) -> ace_defi::PhaseBReleaseProof {
    let domain = phase_b_destination_domain("ethereum");
    let withdrawal = ace_defi::phase_b_withdrawal_proof(state, withdrawal_id)
        .expect("proof lookup succeeds")
        .expect("withdrawal is accumulated");
    ace_defi::PhaseBReleaseProof {
        statement: ace_defi::PhaseBEgressStatement {
            ace_chain_id: ACE_CHAIN_ID,
            destination: "ethereum".to_string(),
            destination_domain: format!("0x{}", hex::encode(domain)),
            height: 4_242,
            block_hash: format!("0x{}", hex::encode([0x51u8; 32])),
            state_root: format!("0x{}", hex::encode([0x52u8; 32])),
            withdrawals_root: withdrawal.withdrawals_root.clone(),
            deposits_root: String::new(),
            deposit_leaf_count: 0,
            leaf_count: ace_defi::phase_b_leaf_count(state, &domain),
            finality: "Hard".to_string(),
        },
        withdrawal,
    }
}

fn state_with_withdrawals(count: u64) -> StateTree {
    let mut state = StateTree::new();
    for withdrawal_id in 1..=count {
        let record = withdrawal(
            withdrawal_id,
            [0x30 + withdrawal_id as u8; 20],
            1_000 + u128::from(withdrawal_id),
        );
        ace_defi::wire::index_withdrawal_record(&mut state, &record).expect("indexes");
    }
    state
}

/// The test state registers no vault identity, so ACE keys every withdrawal to the zero vault id.
const VAULT_ID: [u8; 32] = [0; 32];

fn build_release(state: &StateTree, record: &WithdrawalRecord) -> PhaseBRelease {
    let recipient: [u8; 20] = record
        .external_dest
        .as_slice()
        .try_into()
        .expect("20 bytes");
    phase_b_release_from_proof(
        &release_proof(state, record.withdrawal_id),
        record,
        &TOKEN,
        recipient,
        "ethereum",
        &VAULT_ID,
        EPOCH,
    )
    .expect("the canonical proof describes this withdrawal")
}

#[test]
fn every_accumulated_withdrawal_yields_calldata_bound_to_the_canonical_root() {
    let state = state_with_withdrawals(5);
    let domain = phase_b_destination_domain("ethereum");
    let canonical_root = ace_defi::phase_b_withdrawals_root(&state, &domain);
    let keys = attesting_keys();
    let committee = committee(&keys);

    for withdrawal_id in 1..=5u64 {
        let record = withdrawal(
            withdrawal_id,
            [0x30 + withdrawal_id as u8; 20],
            1_000 + u128::from(withdrawal_id),
        );
        let release = build_release(&state, &record);

        assert_eq!(release.withdrawals_root, canonical_root);
        assert_eq!(release.epoch, EPOCH);
        assert_eq!(release.ace_chain_id, ACE_CHAIN_ID);
        assert_eq!(release.amount, u128::from(record.amount));
        assert_eq!(
            release.withdrawal_id,
            phase_b_withdrawal_key(&domain, &VAULT_ID, withdrawal_id)
        );

        let attestations = sign_release_with_keys(&keys, &release).expect("signing");
        let calldata = release_calldata(&release, &committee, &attestations).expect("calldata");

        // The attested root travels in the certificate tuple, word 8 of the
        // argument block. If the relayer ever substituted its own tree, this is
        // where it would show up.
        let word = |index: usize| &calldata[4 + index * 32..4 + (index + 1) * 32];
        assert_eq!(word(0), &release.withdrawal_id);
        assert_eq!(word(8), &canonical_root);
    }
}

#[test]
fn ethereum_native_withdrawals_are_accumulated_for_ace_evm_vault() {
    let mut state = StateTree::new();
    let mut native = withdrawal(1, [0x31; 20], 1_000);
    native.asset = ExternalAsset::Native(ExternalChain::Ethereum);
    ace_defi::wire::index_withdrawal_record(&mut state, &native).expect("indexes");

    // AceEvmVault pays native ETH at token=address(0), so native withdrawals
    // enter the ethereum Phase B tree (unlike pre-vault ERC-20-only egress).
    let proof = ace_defi::phase_b_withdrawal_proof(&state, 1)
        .expect("lookup succeeds")
        .expect("native ETH withdrawal is accumulated");
    assert_eq!(proof.leaf_index, 0);
}

#[test]
fn a_non_evm_withdrawal_is_not_accumulated() {
    let mut state = StateTree::new();
    let mut solana = withdrawal(1, [0x31; 20], 1_000);
    solana.asset = ExternalAsset::SplToken([0x66; 32]);
    solana.external_dest = vec![0x77; 32];
    ace_defi::wire::index_withdrawal_record(&mut state, &solana).expect("indexes");

    assert!(ace_defi::phase_b_withdrawal_proof(&state, 1)
        .expect("lookup succeeds")
        .is_none());
    assert!(ace_defi::phase_b_withdrawal_proof(&state, 99)
        .expect("lookup succeeds")
        .is_none());
}

#[test]
fn a_relayer_supplied_root_cannot_stand_in_for_the_canonical_one() {
    let state = state_with_withdrawals(3);
    let record = withdrawal(2, [0x32; 20], 1_002);
    let release = build_release(&state, &record);
    let keys = attesting_keys();
    let committee = committee(&keys);

    // A single-leaf tree of the relayer's own making: internally consistent,
    // but not the tree ACE committed to.
    let domain = phase_b_destination_domain("ethereum");
    let key = phase_b_withdrawal_key(&domain, &VAULT_ID, record.withdrawal_id);
    let leaf = phase_b_withdrawal_leaf(&key, &TOKEN, &[0x32; 20], u128::from(record.amount));
    let mut forged = release.clone();
    forged.proof = vec![[0x66; 32]];
    forged.withdrawals_root = phase_b_merkle_root(leaf, &forged.proof, 0);
    forged.proof_index = 0;

    // The builder accepts it — a self-consistent tree always verifies against
    // itself — which is exactly why the root has to come from ACE state.
    let attestations = sign_release_with_keys(&keys, &forged).expect("signing");
    assert!(release_calldata(&forged, &committee, &attestations).is_ok());
    assert_ne!(
        forged.withdrawals_root,
        ace_defi::phase_b_withdrawals_root(&state, &domain),
        "the forged root differs from consensus state, and the committee is what refuses it"
    );

    // What the honest path produces instead is the state's own root, and a
    // statement attesting any other root would not be one ACE validators sign.
    assert_eq!(
        release.withdrawals_root,
        ace_defi::phase_b_withdrawals_root(&state, &domain)
    );
}

fn eth_native_deposit(nonce: u64) -> ace_defi::DepositRecord {
    use ace_defi::{ace_defi_deposit_id_v1, NATIVE_ETH_TOKEN};
    use ace_model::account::AccountId;
    let intent = [0xCDu8; 32];
    let vault = [0x55u8; 20];
    let sender = [0x22u8; 20];
    let recipient = AccountId::from_bytes([0x11u8; 32]);
    let amount = 1_000_000u128;
    ace_defi::DepositRecord {
        deposit_id: ace_defi_deposit_id_v1(
            &intent,
            31_337,
            &vault,
            nonce,
            &sender,
            &NATIVE_ETH_TOKEN,
            amount,
            recipient.as_bytes(),
        ),
        intent_id: intent,
        asset: ExternalAsset::Native(ExternalChain::Ethereum),
        amount,
        recipient,
        processed_at: 7,
        source_sender: sender.to_vec(),
        source_chain_id: 31_337,
        source_contract: vault.to_vec(),
        source_nonce: nonce,
    }
}

fn tron_native_deposit(nonce: u64) -> ace_defi::DepositRecord {
    use ace_defi::{ace_defi_deposit_id_v1, NATIVE_TRX_TOKEN};
    use ace_model::account::AccountId;
    let intent = [0xCEu8; 32];
    let vault = [0x56u8; 20];
    let sender = [0x23u8; 20];
    let recipient = AccountId::from_bytes([0x12u8; 32]);
    let amount = 2_000_000u128;
    ace_defi::DepositRecord {
        deposit_id: ace_defi_deposit_id_v1(
            &intent,
            728_126_428,
            &vault,
            nonce,
            &sender,
            &NATIVE_TRX_TOKEN,
            amount,
            recipient.as_bytes(),
        ),
        intent_id: intent,
        asset: ExternalAsset::Native(ExternalChain::Tron),
        amount,
        recipient,
        processed_at: 7,
        source_sender: sender.to_vec(),
        source_chain_id: 728_126_428,
        source_contract: vault.to_vec(),
        source_nonce: nonce,
    }
}

fn l2_release_proof(
    state: &StateTree,
    destination: &str,
    withdrawal_id: u64,
    deposits_root: [u8; 32],
) -> ace_defi::PhaseBReleaseProof {
    let domain = phase_b_destination_domain(destination);
    let withdrawal = ace_defi::phase_b_withdrawal_proof(state, withdrawal_id)
        .expect("proof lookup succeeds")
        .expect("withdrawal is accumulated");
    ace_defi::PhaseBReleaseProof {
        statement: ace_defi::PhaseBEgressStatement {
            ace_chain_id: ACE_CHAIN_ID,
            destination: destination.to_string(),
            destination_domain: format!("0x{}", hex::encode(domain)),
            height: 4_242,
            block_hash: format!("0x{}", hex::encode([0x51u8; 32])),
            state_root: format!("0x{}", hex::encode([0x52u8; 32])),
            withdrawals_root: withdrawal.withdrawals_root.clone(),
            deposits_root: format!("0x{}", hex::encode(deposits_root)),
            deposit_leaf_count: ace_defi::phase_b_deposit_leaf_count(state, &domain),
            leaf_count: ace_defi::phase_b_leaf_count(state, &domain),
            finality: "Hard".to_string(),
        },
        withdrawal,
    }
}

/// Deposit → depositsRoot → native withdrawal → Ace*Vault release calldata.
///
/// This is the property that makes the L2 vault closed loop real: the release
/// certificate binds the same deposits root ACE minted against, and the
/// calldata is the vault ABI (with depositsRoot), not ProofVerifiedRelease.
#[test]
fn ethereum_l2_vault_closed_loop_binds_deposits_root_into_release_calldata() {
    let mut state = StateTree::new();
    let deposit = eth_native_deposit(0);
    assert_eq!(
        ace_defi::phase_b_record_deposit(&mut state, &deposit)
            .expect("records")
            .expect("first insert"),
        0
    );
    let domain = phase_b_destination_domain("ethereum");
    let deposits_root = ace_defi::phase_b_deposits_root(&state, &domain);
    assert_ne!(deposits_root, ace_defi::phase_b_deposit_empty_root());

    let mut native = withdrawal(7, [0x31; 20], 500_000);
    native.asset = ExternalAsset::Native(ExternalChain::Ethereum);
    ace_defi::wire::index_withdrawal_record(&mut state, &native).expect("indexes");

    let proof = l2_release_proof(&state, "ethereum", 7, deposits_root);
    let release =
        phase_b_release_from_proof(&proof, &native, &[0u8; 20], [0x31; 20], "ethereum", &VAULT_ID, EPOCH)
            .expect("native ETH release from L2 proof");
    assert_eq!(release.deposits_root, deposits_root);
    assert_eq!(release.token, [0u8; 20]);

    let keys = attesting_keys();
    let committee = committee(&keys);
    let attestations = sign_release_with_keys(&keys, &release).expect("signing");
    let calldata =
        ace_defi_relayer::tron::eth_vault_release_calldata(&release, &committee, &attestations)
            .expect("AceEvmVault calldata");

    // Vault certificate is 6 static fields after the Release tuple (4 words):
    // epoch, height, blockHash, stateRoot, withdrawalsRoot, depositsRoot.
    let word = |index: usize| &calldata[4 + index * 32..4 + (index + 1) * 32];
    assert_eq!(word(0), &release.withdrawal_id);
    assert_eq!(word(8), &release.withdrawals_root);
    assert_eq!(word(9), &deposits_root);
    // Header must be the ETH L2 digest, not V2.
    assert_ne!(
        release.header_digest(),
        phase_b_header_digest(
            release.ace_chain_id,
            &release.destination_domain,
            release.epoch,
            release.ace_height,
            &release.ace_block_hash,
            &release.ace_state_root,
            &release.withdrawals_root,
            &release.binding,
        )
    );
}

#[test]
fn tron_l2_vault_closed_loop_binds_deposits_root_into_release_calldata() {
    let mut state = StateTree::new();
    let deposit = tron_native_deposit(0);
    assert_eq!(
        ace_defi::phase_b_record_deposit(&mut state, &deposit)
            .expect("records")
            .expect("first insert"),
        0
    );
    let domain = phase_b_destination_domain("tron");
    let deposits_root = ace_defi::phase_b_deposits_root(&state, &domain);

    let mut native = withdrawal(8, [0x41; 20], 750_000);
    native.asset = ExternalAsset::Native(ExternalChain::Tron);
    ace_defi::wire::index_withdrawal_record(&mut state, &native).expect("indexes");

    let proof = l2_release_proof(&state, "tron", 8, deposits_root);
    let release =
        phase_b_release_from_proof(&proof, &native, &[0u8; 20], [0x41; 20], "tron", &VAULT_ID, EPOCH)
            .expect("native TRX release from L2 proof");
    assert_eq!(release.deposits_root, deposits_root);

    let keys = attesting_keys();
    let committee = committee(&keys);
    let attestations = sign_release_with_keys(&keys, &release).expect("signing");
    let calldata =
        ace_defi_relayer::tron::tron_release_calldata(&release, &committee, &attestations)
            .expect("AceTronVault calldata");

    let word = |index: usize| &calldata[4 + index * 32..4 + (index + 1) * 32];
    assert_eq!(word(0), &release.withdrawal_id);
    assert_eq!(word(8), &release.withdrawals_root);
    assert_eq!(word(9), &deposits_root);
}

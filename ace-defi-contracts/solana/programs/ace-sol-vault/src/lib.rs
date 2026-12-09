//! AceSolVault: Solana L2 portal for ACE, a port of `AceEvmVault.sol`.
//!
//! Lock SPL tokens, proof-verified release, and unilateral hatch / unbond /
//! escape if the committee stalls. The lifecycle is the same as the EVM vault:
//!
//! 1. `deposit` locks funds as Pending with a hatch timer.
//! 2. Anyone may `pool` before the hatch expires. ACE mints only after it sees
//!    the `PooledEvent`.
//! 3. Once ACE commits a deposits tree that includes the deposit, anyone may
//!    `mark_minted` with an inclusion proof, which closes `unbond`.
//! 4. Withdrawals burn on ACE; once a `commit` has stored an attested
//!    withdrawals root, anyone may `release` with Merkle inclusion of the
//!    withdrawal leaf against that root.
//! 5. If the operator never pools, the depositor `reclaim`s after `hatch_delay`.
//! 6. If the operator pools but ACE never mints, the depositor `unbond`s after
//!    `unbond_delay` against an attested exclusion proof.
//! 7. If no `commit` lands for `escape_delay`, the vault freezes: no new
//!    deposits or commits, while `release` keeps paying from the last root.
//!
//! There is no owner withdrawal of user funds. Governance only rotates the
//! attesting committee (behind a timelock), enables tokens and hands over the
//! governor role.
//!
//! Differences from the EVM vault, all forced by the Solana runtime:
//! - Attestations are Ed25519 and are checked through the native Ed25519
//!   program: the transaction carries an Ed25519 instruction per batch of
//!   signatures and this program reads it via the instructions sysvar.
//! - `release` does not carry its own attestations: the quorum is checked once in
//!   `commit` and `release` proves inclusion against the stored root. A release
//!   with a Merkle proof and a quorum of Ed25519 signatures exceeds the 1232-byte
//!   transaction limit.
//! - A 160-level deposit proof does not fit in a transaction, so deposit proofs
//!   are sent compressed: a bitmap of which levels carry a non-empty sibling,
//!   plus only those siblings. Empty levels use the all-empty subtree hash.
//! - Addresses in leaves are 32-byte words (a Solana pubkey), not 20-byte EVM
//!   addresses. The statement domain is `ACE-SOL-L2-COMMIT-V1`. ACE's Phase B
//!   accumulator must produce leaves in this encoding.
//! - Only SPL tokens (classic Token program) are supported, not native SOL.

use anchor_lang::prelude::*;
use anchor_lang::solana_program::ed25519_program;
use anchor_lang::solana_program::keccak;
use anchor_lang::solana_program::sysvar::instructions as ix_sysvar;
use anchor_spl::associated_token::AssociatedToken;
use anchor_spl::token::{self, Mint, Token, TokenAccount, Transfer};

declare_id!("FL3dUJEk5deEn334yvcofvRgMjhe4qgNnbSizDAPcWXb");

pub const STATEMENT_DOMAIN: &[u8] = b"ACE-SOL-L2-COMMIT-V1";
pub const ATTESTATION_DOMAIN: &[u8] = b"ACE-PHASE-B-ATTESTATION-V2";
pub const DESTINATION_TAG: &[u8] = b"ACE-PHASE-B-DESTINATION-V1";
pub const VAULT_ID_DOMAIN: &[u8] = b"ACE-PHASE-B-VAULT-ID-V1";
pub const DEPOSIT_ID_DOMAIN: &[u8] = b"ACE_DEFI_DEPOSIT_SOL_V1";
pub const DEPOSIT_TREE_DEPTH: usize = 160;
pub const WITHDRAWAL_TREE_DEPTH: usize = 20;
pub const MAX_VALIDATORS: usize = 16;

#[program]
pub mod ace_sol_vault {
    use super::*;

    /// Only the program's upgrade authority may initialize (checked by the `Initialize` accounts), so nobody can
    /// front-run the deployment with their own committee; the signer becomes the governor.
    pub fn initialize(ctx: Context<Initialize>, args: InitializeArgs) -> Result<()> {
        validate_initialize_args(&args)?;
        let now = Clock::get()?.unix_timestamp;
        let vault = &mut ctx.accounts.vault;
        vault.bump = ctx.bumps.vault;
        vault.governor = ctx.accounts.governor.key();
        vault.ace_chain_id = args.ace_chain_id;
        vault.ace_genesis_hash = args.ace_genesis_hash;
        vault.destination_domain = destination_domain(args.destination.as_bytes());
        vault.rotation_delay = args.rotation_delay;
        vault.hatch_delay = args.hatch_delay;
        vault.unbond_delay = args.unbond_delay;
        vault.escape_delay = args.escape_delay;
        vault.deployed_at = now;
        install_validators(vault, args.epoch, args.validators, args.quorum_bps);
        Ok(())
    }

    /// Enables `mint`. One-time so already-issued deposit semantics never change.
    pub fn set_token_scale(ctx: Context<SetTokenScale>, scale: u64) -> Result<()> {
        require!(is_scale(scale), VaultError::BadScale);
        let cfg = &mut ctx.accounts.token_config;
        cfg.mint = ctx.accounts.mint.key();
        cfg.scale = scale;
        cfg.bump = ctx.bumps.token_config;
        Ok(())
    }

    pub fn transfer_governance(ctx: Context<GovernorOnly>, next: Pubkey) -> Result<()> {
        require!(next != Pubkey::default(), VaultError::BadConfig);
        ctx.accounts.vault.governor = next;
        Ok(())
    }

    pub fn schedule_validator_update(
        ctx: Context<GovernorOnly>,
        new_epoch: u64,
        quorum_bps: u64,
        validators: Vec<Validator>,
    ) -> Result<()> {
        let vault = &mut ctx.accounts.vault;
        require!(new_epoch > vault.epoch, VaultError::BadEpoch);
        validate_committee(&validators, quorum_bps)?;
        let eta = Clock::get()?
            .unix_timestamp
            .checked_add(vault.rotation_delay)
            .ok_or(VaultError::Overflow)?;
        vault.pending = Some(PendingUpdate {
            epoch: new_epoch,
            quorum_bps,
            eta,
            validators,
        });
        Ok(())
    }

    pub fn cancel_validator_update(ctx: Context<GovernorOnly>) -> Result<()> {
        let vault = &mut ctx.accounts.vault;
        require!(vault.pending.is_some(), VaultError::NoPendingUpdate);
        vault.pending = None;
        Ok(())
    }

    pub fn apply_validator_update(ctx: Context<AnyoneVault>) -> Result<()> {
        let vault = &mut ctx.accounts.vault;
        let pending = vault.pending.clone().ok_or(VaultError::NoPendingUpdate)?;
        require!(
            Clock::get()?.unix_timestamp >= pending.eta,
            VaultError::TimelockPending
        );
        vault.pending = None;
        install_validators(vault, pending.epoch, pending.validators, pending.quorum_bps);
        Ok(())
    }

    /// Lock `amount` of `mint`. `deposit_id` is computed by the caller with
    /// [`compute_deposit_id`]; the handler recomputes and rejects a mismatch.
    /// Amounts must be an exact multiple of the token scale.
    pub fn deposit(
        ctx: Context<DepositLock>,
        deposit_id: [u8; 32],
        amount: u64,
        intent_id: [u8; 32],
        ace_recipient: [u8; 32],
    ) -> Result<()> {
        let now = Clock::get()?.unix_timestamp;
        let vault = &mut ctx.accounts.vault;
        require!(!is_frozen(vault, now), VaultError::Escaped);
        require!(amount > 0, VaultError::ZeroAmount);
        require!(
            intent_id != [0u8; 32] && ace_recipient != [0u8; 32],
            VaultError::BadIds
        );
        require!(
            amount % ctx.accounts.token_config.scale == 0,
            VaultError::NotScaleMultiple
        );
        let depositor = ctx.accounts.depositor.key();
        let mint = ctx.accounts.mint.key();
        require!(
            compute_deposit_id(ctx.program_id, &intent_id, &depositor, &mint, amount, &ace_recipient)
                == deposit_id,
            VaultError::BadDepositId
        );

        token::transfer(
            CpiContext::new(
                ctx.accounts.token_program.to_account_info(),
                Transfer {
                    from: ctx.accounts.depositor_token.to_account_info(),
                    to: ctx.accounts.vault_token.to_account_info(),
                    authority: ctx.accounts.depositor.to_account_info(),
                },
            ),
            amount,
        )?;

        let nonce = vault.deposit_nonce;
        vault.deposit_nonce = nonce.checked_add(1).ok_or(VaultError::Overflow)?;
        let lock = &mut ctx.accounts.lock;
        lock.depositor = depositor;
        lock.mint = mint;
        lock.amount = amount;
        lock.intent_id = intent_id;
        lock.ace_recipient = ace_recipient;
        lock.refund_after = now
            .checked_add(vault.hatch_delay)
            .ok_or(VaultError::Overflow)?;
        lock.pooled_at = 0;
        lock.nonce = nonce;
        lock.status = LockStatus::Pending;
        lock.minted = false;
        lock.bump = ctx.bumps.lock;
        emit_cpi!(DepositEvent {
            deposit_id,
            intent_id,
            user: depositor,
            mint,
            amount,
            ace_recipient,
            timestamp: now,
            nonce,
        });
        Ok(())
    }

    pub fn pool(ctx: Context<LockOp>, deposit_id: [u8; 32]) -> Result<()> {
        let now = Clock::get()?.unix_timestamp;
        require!(!is_frozen(&ctx.accounts.vault, now), VaultError::Escaped);
        let lock = &mut ctx.accounts.lock;
        require!(lock.status == LockStatus::Pending, VaultError::NotPending);
        require!(now < lock.refund_after, VaultError::HatchOpen);
        lock.status = LockStatus::Pooled;
        lock.pooled_at = now;
        emit_cpi!(PooledEvent {
            deposit_id,
            intent_id: lock.intent_id,
            user: lock.depositor,
            mint: lock.mint,
            amount: lock.amount,
            ace_recipient: lock.ace_recipient,
            timestamp: now,
            nonce: lock.nonce,
        });
        Ok(())
    }

    pub fn reclaim(ctx: Context<LockPayout>, deposit_id: [u8; 32]) -> Result<()> {
        let now = Clock::get()?.unix_timestamp;
        let lock = &mut ctx.accounts.lock;
        require!(lock.status == LockStatus::Pending, VaultError::NotPending);
        require!(
            ctx.accounts.depositor.key() == lock.depositor,
            VaultError::NotDepositor
        );
        require!(
            is_frozen(&ctx.accounts.vault, now) || now >= lock.refund_after,
            VaultError::HatchOpen
        );
        lock.status = LockStatus::Reclaimed;
        let amount = lock.amount;
        pay_from_vault(
            &ctx.accounts.vault,
            &ctx.accounts.vault_token,
            &ctx.accounts.depositor_token,
            &ctx.accounts.token_program,
            amount,
        )?;
        emit_cpi!(ReclaimedEvent {
            deposit_id,
            user: ctx.accounts.depositor.key(),
            amount,
        });
        Ok(())
    }

    pub fn mark_minted(
        ctx: Context<LockOp>,
        deposit_id: [u8; 32],
        proof: CompressedProof,
    ) -> Result<()> {
        let vault = &ctx.accounts.vault;
        require!(vault.last_commit_at != 0, VaultError::NoCommit);
        let lock = &mut ctx.accounts.lock;
        require!(lock.status == LockStatus::Pooled, VaultError::NotPooled);
        require!(!lock.minted, VaultError::AlreadyMinted);
        let leaf = deposit_leaf(
            &deposit_id,
            &lock.mint,
            &lock.depositor,
            lock.amount,
            &lock.ace_recipient,
        );
        let root = deposit_root(leaf, &deposit_id, &proof)?;
        require!(root == vault.last_deposits_root, VaultError::BadProof);
        lock.minted = true;
        emit_cpi!(MintedEvent { deposit_id });
        Ok(())
    }

    /// Refund a pooled lock that ACE never minted, after `unbond_delay`.
    ///
    /// Exclusion is always against a quorum-attested `cert.deposits_root`, even
    /// when the vault is frozen: a stale root would let a depositor recover the
    /// funds after ACE had already minted.
    pub fn unbond(
        ctx: Context<LockUnbond>,
        deposit_id: [u8; 32],
        empty_proof: CompressedProof,
        cert: Certificate,
    ) -> Result<()> {
        let now = Clock::get()?.unix_timestamp;
        let vault = &ctx.accounts.vault;
        let lock = &mut ctx.accounts.lock;
        require!(lock.status == LockStatus::Pooled, VaultError::NotPooled);
        require!(!lock.minted, VaultError::AlreadyMinted);
        require!(
            ctx.accounts.depositor.key() == lock.depositor,
            VaultError::NotDepositor
        );
        require!(
            now >= lock
                .pooled_at
                .checked_add(vault.unbond_delay)
                .ok_or(VaultError::Overflow)?,
            VaultError::UnbondTooEarly
        );
        // The attested ACE block must be past `mint_deadline` (the EVM vault's `mintDeadline`), so
        // no later ACE block can mint the deposit and exclusion under `cert.deposits_root` covers every block that could.
        let mint_deadline = lock
            .pooled_at
            .checked_add(vault.unbond_delay / 2)
            .ok_or(VaultError::Overflow)?;
        require!(
            (cert.ace_timestamp_ms / 1000) as i64 > mint_deadline,
            VaultError::MintWindowOpen
        );
        require!(cert.epoch == vault.epoch, VaultError::BadEpoch);
        require!(cert.roots_nonzero(), VaultError::ZeroRoot);
        // An equal height is the committed root itself, so committing the depositor's
        // own certificate first cannot make this unbond fail.
        require!(
            vault.last_commit_at == 0 || cert.height >= vault.last_commit_height,
            VaultError::StaleCommit
        );
        require_quorum(vault, &ctx.accounts.instructions, &cert)?;

        let leaf = deposit_leaf(
            &deposit_id,
            &lock.mint,
            &lock.depositor,
            lock.amount,
            &lock.ace_recipient,
        );
        require!(
            deposit_root(leaf, &deposit_id, &empty_proof)? != cert.deposits_root,
            VaultError::AlreadyMinted
        );
        require!(
            deposit_root([0u8; 32], &deposit_id, &empty_proof)? == cert.deposits_root,
            VaultError::BadProof
        );

        lock.status = LockStatus::Unbonded;
        let amount = lock.amount;
        pay_from_vault(
            vault,
            &ctx.accounts.vault_token,
            &ctx.accounts.depositor_token,
            &ctx.accounts.token_program,
            amount,
        )?;
        emit_cpi!(UnbondedEvent {
            deposit_id,
            user: lock.depositor,
            amount,
        });
        Ok(())
    }

    pub fn commit(ctx: Context<Commit>, cert: Certificate) -> Result<()> {
        let now = Clock::get()?.unix_timestamp;
        let vault = &mut ctx.accounts.vault;
        require!(!is_frozen(vault, now), VaultError::Escaped);
        require!(cert.epoch == vault.epoch, VaultError::BadEpoch);
        require!(
            vault.last_commit_at == 0 || cert.height > vault.last_commit_height,
            VaultError::StaleCommit
        );
        require!(cert.roots_nonzero(), VaultError::ZeroRoot);
        require_quorum(vault, &ctx.accounts.instructions, &cert)?;
        vault.last_commit_at = now;
        vault.last_commit_epoch = cert.epoch;
        vault.last_commit_height = cert.height;
        vault.last_block_hash = cert.block_hash;
        vault.last_state_root = cert.state_root;
        vault.last_withdrawals_root = cert.withdrawals_root;
        vault.last_deposits_root = cert.deposits_root;
        emit_cpi!(CommittedEvent {
            epoch: cert.epoch,
            ace_height: cert.height,
            withdrawals_root: cert.withdrawals_root,
            deposits_root: cert.deposits_root,
        });
        Ok(())
    }

    /// Pay a withdrawal against the last committed withdrawals root.
    ///
    /// The EVM vault re-checks a committee quorum on every release. Here the
    /// quorum is checked once in `commit`, and `release` proves inclusion
    /// against that stored root: a release transaction with a Merkle proof and
    /// three or more Ed25519 attestations does not fit in 1232 bytes. Anyone
    /// can call it, and it keeps working after the vault freezes, which makes
    /// it the escape path as well. A withdrawal newer than the stored root needs
    /// a fresh `commit` first.
    pub fn release(
        mut ctx: Context<Release>,
        args: ReleaseArgs,
        proof: Vec<[u8; 32]>,
        proof_index: u64,
    ) -> Result<()> {
        let vault = &ctx.accounts.vault;
        require!(vault.last_commit_at != 0, VaultError::NoCommit);
        let epoch = vault.last_commit_epoch;
        let height = vault.last_commit_height;
        let root = vault.last_withdrawals_root;
        do_release(&mut ctx.accounts, ctx.bumps.released, &args, &root, &proof, proof_index)?;
        emit_cpi!(ReleasedEvent {
            withdrawal_id: args.withdrawal_id,
            mint: args.mint,
            recipient: args.recipient,
            amount: args.amount,
            epoch,
            ace_height: height,
            withdrawals_root: root,
        });
        Ok(())
    }
}

// ───────────────────────────── state ─────────────────────────────

#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, Default, InitSpace)]
pub struct Validator {
    pub ace_id: [u8; 32],
    /// Ed25519 public key that signs this validator's attestations.
    pub attestor: Pubkey,
    pub stake: u64,
}

#[derive(AnchorSerialize, AnchorDeserialize, Clone, InitSpace)]
pub struct PendingUpdate {
    pub epoch: u64,
    pub quorum_bps: u64,
    pub eta: i64,
    #[max_len(MAX_VALIDATORS)]
    pub validators: Vec<Validator>,
}

#[account]
#[derive(InitSpace)]
pub struct Vault {
    pub bump: u8,
    pub governor: Pubkey,
    pub ace_chain_id: u64,
    pub ace_genesis_hash: [u8; 32],
    pub destination_domain: [u8; 32],
    pub rotation_delay: i64,
    pub hatch_delay: i64,
    pub unbond_delay: i64,
    pub escape_delay: i64,
    pub deployed_at: i64,
    pub epoch: u64,
    pub quorum_bps: u64,
    pub total_stake: u64,
    #[max_len(MAX_VALIDATORS)]
    pub validators: Vec<Validator>,
    pub deposit_nonce: u64,
    pub last_commit_at: i64,
    pub last_commit_epoch: u64,
    pub last_commit_height: u64,
    pub last_block_hash: [u8; 32],
    pub last_state_root: [u8; 32],
    pub last_withdrawals_root: [u8; 32],
    pub last_deposits_root: [u8; 32],
    pub pending: Option<PendingUpdate>,
}

#[account]
#[derive(InitSpace)]
pub struct TokenConfig {
    pub mint: Pubkey,
    /// External base units per ACE base unit.
    pub scale: u64,
    pub bump: u8,
}

#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, PartialEq, Eq, InitSpace)]
pub enum LockStatus {
    Pending,
    Pooled,
    Reclaimed,
    Unbonded,
}

#[account]
#[derive(InitSpace)]
pub struct Lock {
    pub depositor: Pubkey,
    pub mint: Pubkey,
    pub amount: u64,
    pub intent_id: [u8; 32],
    pub ace_recipient: [u8; 32],
    pub refund_after: i64,
    pub pooled_at: i64,
    pub nonce: u64,
    pub status: LockStatus,
    pub minted: bool,
    pub bump: u8,
}

/// Existence of this account means the withdrawal id was released.
#[account]
#[derive(InitSpace)]
pub struct ReleasedMarker {
    pub bump: u8,
}

// ──────────────────────── instruction args ────────────────────────

#[derive(AnchorSerialize, AnchorDeserialize, Clone)]
pub struct InitializeArgs {
    pub ace_chain_id: u64,
    pub ace_genesis_hash: [u8; 32],
    pub destination: String,
    pub rotation_delay: i64,
    pub hatch_delay: i64,
    pub unbond_delay: i64,
    pub escape_delay: i64,
    pub epoch: u64,
    pub quorum_bps: u64,
    pub validators: Vec<Validator>,
}

#[derive(AnchorSerialize, AnchorDeserialize, Clone)]
pub struct Certificate {
    pub epoch: u64,
    pub height: u64,
    pub block_hash: [u8; 32],
    pub state_root: [u8; 32],
    pub withdrawals_root: [u8; 32],
    pub deposits_root: [u8; 32],
    /// The attested ACE block's header time, Unix milliseconds.
    pub ace_timestamp_ms: u64,
}

impl Certificate {
    fn roots_nonzero(&self) -> bool {
        self.withdrawals_root != [0u8; 32] && self.deposits_root != [0u8; 32]
    }
}

#[derive(AnchorSerialize, AnchorDeserialize, Clone)]
pub struct ReleaseArgs {
    pub withdrawal_id: [u8; 32],
    pub mint: Pubkey,
    pub recipient: Pubkey,
    pub amount: u64,
}

/// Sparse-tree proof for the 160-level deposits tree. Bit `i` of `bitmap`
/// (little-endian over bytes, LSB first) means level `i` carries a non-empty
/// sibling, taken in order from `siblings`. Other levels use the empty-subtree
/// hash for that height.
#[derive(AnchorSerialize, AnchorDeserialize, Clone)]
pub struct CompressedProof {
    pub bitmap: [u8; 20],
    pub siblings: Vec<[u8; 32]>,
}

// ─────────────────────────── accounts ───────────────────────────

#[derive(Accounts)]
pub struct Initialize<'info> {
    #[account(init, payer = governor, space = 8 + Vault::INIT_SPACE, seeds = [b"vault"], bump)]
    pub vault: Account<'info, Vault>,
    #[account(mut)]
    pub governor: Signer<'info>,
    pub system_program: Program<'info, System>,
    #[account(constraint = program.programdata_address()? == Some(program_data.key()) @ VaultError::NotUpgradeAuthority)]
    pub program: Program<'info, crate::program::AceSolVault>,
    #[account(constraint = program_data.upgrade_authority_address == Some(governor.key()) @ VaultError::NotUpgradeAuthority)]
    pub program_data: Account<'info, ProgramData>,
}

#[derive(Accounts)]
pub struct SetTokenScale<'info> {
    #[account(seeds = [b"vault"], bump = vault.bump, has_one = governor)]
    pub vault: Box<Account<'info, Vault>>,
    #[account(
        init,
        payer = governor,
        space = 8 + TokenConfig::INIT_SPACE,
        seeds = [b"token", mint.key().as_ref()],
        bump
    )]
    pub token_config: Box<Account<'info, TokenConfig>>,
    pub mint: Box<Account<'info, Mint>>,
    #[account(
        init_if_needed,
        payer = governor,
        associated_token::mint = mint,
        associated_token::authority = vault
    )]
    pub vault_token: Box<Account<'info, TokenAccount>>,
    #[account(mut)]
    pub governor: Signer<'info>,
    pub token_program: Program<'info, Token>,
    pub associated_token_program: Program<'info, AssociatedToken>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct GovernorOnly<'info> {
    #[account(mut, seeds = [b"vault"], bump = vault.bump, has_one = governor)]
    pub vault: Account<'info, Vault>,
    pub governor: Signer<'info>,
}

#[derive(Accounts)]
pub struct AnyoneVault<'info> {
    #[account(mut, seeds = [b"vault"], bump = vault.bump)]
    pub vault: Account<'info, Vault>,
}

#[event_cpi]
#[derive(Accounts)]
#[instruction(deposit_id: [u8; 32])]
pub struct DepositLock<'info> {
    #[account(mut, seeds = [b"vault"], bump = vault.bump)]
    pub vault: Box<Account<'info, Vault>>,
    #[account(seeds = [b"token", mint.key().as_ref()], bump = token_config.bump)]
    pub token_config: Box<Account<'info, TokenConfig>>,
    pub mint: Box<Account<'info, Mint>>,
    #[account(mut, associated_token::mint = mint, associated_token::authority = vault)]
    pub vault_token: Box<Account<'info, TokenAccount>>,
    #[account(mut, token::mint = mint, token::authority = depositor)]
    pub depositor_token: Box<Account<'info, TokenAccount>>,
    #[account(
        init,
        payer = depositor,
        space = 8 + Lock::INIT_SPACE,
        seeds = [b"deposit", deposit_id.as_ref()],
        bump
    )]
    pub lock: Box<Account<'info, Lock>>,
    #[account(mut)]
    pub depositor: Signer<'info>,
    pub token_program: Program<'info, Token>,
    pub system_program: Program<'info, System>,
}

#[event_cpi]
#[derive(Accounts)]
#[instruction(deposit_id: [u8; 32])]
pub struct LockOp<'info> {
    #[account(seeds = [b"vault"], bump = vault.bump)]
    pub vault: Account<'info, Vault>,
    #[account(mut, seeds = [b"deposit", deposit_id.as_ref()], bump = lock.bump)]
    pub lock: Account<'info, Lock>,
}

#[event_cpi]
#[derive(Accounts)]
#[instruction(deposit_id: [u8; 32])]
pub struct LockPayout<'info> {
    #[account(seeds = [b"vault"], bump = vault.bump)]
    pub vault: Account<'info, Vault>,
    #[account(mut, seeds = [b"deposit", deposit_id.as_ref()], bump = lock.bump)]
    pub lock: Account<'info, Lock>,
    #[account(mut, associated_token::mint = lock.mint, associated_token::authority = vault)]
    pub vault_token: Account<'info, TokenAccount>,
    #[account(mut, token::mint = lock.mint, token::authority = depositor)]
    pub depositor_token: Account<'info, TokenAccount>,
    pub depositor: Signer<'info>,
    pub token_program: Program<'info, Token>,
}

#[event_cpi]
#[derive(Accounts)]
#[instruction(deposit_id: [u8; 32])]
pub struct LockUnbond<'info> {
    #[account(seeds = [b"vault"], bump = vault.bump)]
    pub vault: Account<'info, Vault>,
    #[account(mut, seeds = [b"deposit", deposit_id.as_ref()], bump = lock.bump)]
    pub lock: Account<'info, Lock>,
    #[account(mut, associated_token::mint = lock.mint, associated_token::authority = vault)]
    pub vault_token: Account<'info, TokenAccount>,
    #[account(mut, token::mint = lock.mint, token::authority = depositor)]
    pub depositor_token: Account<'info, TokenAccount>,
    pub depositor: Signer<'info>,
    pub token_program: Program<'info, Token>,
    /// CHECK: the instructions sysvar, read to find the Ed25519 attestations.
    #[account(address = ix_sysvar::ID)]
    pub instructions: UncheckedAccount<'info>,
}

#[event_cpi]
#[derive(Accounts)]
pub struct Commit<'info> {
    #[account(mut, seeds = [b"vault"], bump = vault.bump)]
    pub vault: Account<'info, Vault>,
    /// CHECK: the instructions sysvar, read to find the Ed25519 attestations.
    #[account(address = ix_sysvar::ID)]
    pub instructions: UncheckedAccount<'info>,
}

#[event_cpi]
#[derive(Accounts)]
#[instruction(args: ReleaseArgs)]
pub struct Release<'info> {
    #[account(seeds = [b"vault"], bump = vault.bump)]
    pub vault: Box<Account<'info, Vault>>,
    #[account(
        init,
        payer = payer,
        space = 8 + ReleasedMarker::INIT_SPACE,
        seeds = [b"released", args.withdrawal_id.as_ref()],
        bump
    )]
    pub released: Box<Account<'info, ReleasedMarker>>,
    #[account(mut, associated_token::mint = mint, associated_token::authority = vault)]
    pub vault_token: Box<Account<'info, TokenAccount>>,
    #[account(address = args.mint)]
    pub mint: Box<Account<'info, Mint>>,
    #[account(mut, token::mint = mint, constraint = recipient_token.owner == args.recipient @ VaultError::WrongRecipient)]
    pub recipient_token: Box<Account<'info, TokenAccount>>,
    #[account(mut)]
    pub payer: Signer<'info>,
    pub token_program: Program<'info, Token>,
    pub system_program: Program<'info, System>,
}

// ─────────────────────────── events ───────────────────────────

#[event]
pub struct DepositEvent {
    pub deposit_id: [u8; 32],
    pub intent_id: [u8; 32],
    pub user: Pubkey,
    pub mint: Pubkey,
    pub amount: u64,
    pub ace_recipient: [u8; 32],
    pub timestamp: i64,
    pub nonce: u64,
}

#[event]
pub struct PooledEvent {
    pub deposit_id: [u8; 32],
    pub intent_id: [u8; 32],
    pub user: Pubkey,
    pub mint: Pubkey,
    pub amount: u64,
    pub ace_recipient: [u8; 32],
    pub timestamp: i64,
    pub nonce: u64,
}

#[event]
pub struct ReclaimedEvent {
    pub deposit_id: [u8; 32],
    pub user: Pubkey,
    pub amount: u64,
}

#[event]
pub struct UnbondedEvent {
    pub deposit_id: [u8; 32],
    pub user: Pubkey,
    pub amount: u64,
}

#[event]
pub struct MintedEvent {
    pub deposit_id: [u8; 32],
}

#[event]
pub struct CommittedEvent {
    pub epoch: u64,
    pub ace_height: u64,
    pub withdrawals_root: [u8; 32],
    pub deposits_root: [u8; 32],
}

#[event]
pub struct ReleasedEvent {
    pub withdrawal_id: [u8; 32],
    pub mint: Pubkey,
    pub recipient: Pubkey,
    pub amount: u64,
    pub epoch: u64,
    pub ace_height: u64,
    pub withdrawals_root: [u8; 32],
}

// ─────────────────────────── errors ───────────────────────────

#[error_code]
pub enum VaultError {
    #[msg("bad configuration")]
    BadConfig,
    #[msg("scale must be a power of ten no larger than 1e18")]
    BadScale,
    #[msg("amount is not a multiple of the token scale")]
    NotScaleMultiple,
    #[msg("bad quorum")]
    BadQuorum,
    #[msg("bad proof")]
    BadProof,
    #[msg("unknown validator")]
    UnknownValidator,
    #[msg("duplicate signer")]
    DuplicateSigner,
    #[msg("zero amount")]
    ZeroAmount,
    #[msg("bad epoch")]
    BadEpoch,
    #[msg("no pending update")]
    NoPendingUpdate,
    #[msg("timelock pending")]
    TimelockPending,
    #[msg("vault is frozen")]
    Escaped,
    #[msg("hatch still open")]
    HatchOpen,
    #[msg("deposit not pending")]
    NotPending,
    #[msg("deposit not pooled")]
    NotPooled,
    #[msg("not the depositor")]
    NotDepositor,
    #[msg("already minted")]
    AlreadyMinted,
    #[msg("no commit yet")]
    NoCommit,
    #[msg("unbond too early")]
    UnbondTooEarly,
    #[msg("zero root")]
    ZeroRoot,
    #[msg("stale commit")]
    StaleCommit,
    #[msg("bad ids")]
    BadIds,
    #[msg("deposit id does not match the deposit")]
    BadDepositId,
    #[msg("recipient token account owner mismatch")]
    WrongRecipient,
    #[msg("arithmetic overflow")]
    Overflow,
    #[msg("only the program upgrade authority may initialize the vault")]
    NotUpgradeAuthority,
    #[msg("the attested ACE block is not past the mint deadline")]
    MintWindowOpen,
}

// ─────────────────────────── helpers ───────────────────────────

fn keccak_v(parts: &[&[u8]]) -> [u8; 32] {
    keccak::hashv(parts).to_bytes()
}

fn u256_be(v: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..].copy_from_slice(&v.to_be_bytes());
    out
}

pub fn destination_domain(destination: &[u8]) -> [u8; 32] {
    keccak_v(&[DESTINATION_TAG, destination])
}

/// `keccak256(abi.encode(keccak256(VAULT_ID_DOMAIN), programId, vaultPda))`: this vault instance's identity,
/// as registered for the destination on ACE.
pub fn vault_id(program_id: &Pubkey, vault: &Pubkey) -> [u8; 32] {
    keccak_v(&[&keccak_v(&[VAULT_ID_DOMAIN]), program_id.as_ref(), vault.as_ref()])
}

/// `keccak256(abi.encode(STATEMENT_DOMAIN, aceChainId, aceGenesisHash, destinationDomain, vaultId, epoch,
/// height, blockHash, stateRoot, withdrawalsRoot, depositsRoot, aceTimestampMs))`
pub fn header_digest(
    ace_chain_id: u64,
    ace_genesis_hash: &[u8; 32],
    destination_domain: &[u8; 32],
    vault_id: &[u8; 32],
    c: &Certificate,
) -> [u8; 32] {
    keccak_v(&[
        &keccak_v(&[STATEMENT_DOMAIN]),
        &u256_be(ace_chain_id),
        ace_genesis_hash,
        destination_domain,
        vault_id,
        &u256_be(c.epoch),
        &u256_be(c.height),
        &c.block_hash,
        &c.state_root,
        &c.withdrawals_root,
        &c.deposits_root,
        &u256_be(c.ace_timestamp_ms),
    ])
}

/// `keccak256(abi.encode(ATTESTATION_DOMAIN, headerDigest, voter))`
pub fn attestation_digest(header: &[u8; 32], voter: &[u8; 32]) -> [u8; 32] {
    keccak_v(&[&keccak_v(&[ATTESTATION_DOMAIN]), header, voter])
}

/// `keccak256(depositId ‖ mint ‖ depositor ‖ amount(u256) ‖ aceRecipient)`
pub fn deposit_leaf(
    deposit_id: &[u8; 32],
    mint: &Pubkey,
    depositor: &Pubkey,
    amount: u64,
    ace_recipient: &[u8; 32],
) -> [u8; 32] {
    keccak_v(&[
        deposit_id,
        mint.as_ref(),
        depositor.as_ref(),
        &u256_be(amount),
        ace_recipient,
    ])
}

/// `keccak256(withdrawalId ‖ mint ‖ recipient ‖ amount(u256))`
pub fn withdrawal_leaf(
    withdrawal_id: &[u8; 32],
    mint: &Pubkey,
    recipient: &Pubkey,
    amount: u64,
) -> [u8; 32] {
    keccak_v(&[
        withdrawal_id,
        mint.as_ref(),
        recipient.as_ref(),
        &u256_be(amount),
    ])
}

/// `keccak256("ACE_DEFI_DEPOSIT_SOL_V1" ‖ programId ‖ intent ‖ depositor ‖ mint ‖ amount(u256) ‖ aceRecipient)`.
/// The program id binds the id to this deployment, so the same deposit fields at another
/// vault deployment produce a different id; ACE takes the program id from the deposit's source vault.
pub fn compute_deposit_id(
    program_id: &Pubkey,
    intent_id: &[u8; 32],
    depositor: &Pubkey,
    mint: &Pubkey,
    amount: u64,
    ace_recipient: &[u8; 32],
) -> [u8; 32] {
    keccak_v(&[
        DEPOSIT_ID_DOMAIN,
        program_id.as_ref(),
        intent_id,
        depositor.as_ref(),
        mint.as_ref(),
        &u256_be(amount),
        ace_recipient,
    ])
}

fn is_scale(mut scale: u64) -> bool {
    if scale == 0 {
        return false;
    }
    while scale % 10 == 0 {
        scale /= 10;
    }
    scale == 1
}

fn is_frozen(vault: &Vault, now: i64) -> bool {
    let anchor = if vault.last_commit_at == 0 {
        vault.deployed_at
    } else {
        vault.last_commit_at
    };
    now >= anchor.saturating_add(vault.escape_delay)
}

fn validate_initialize_args(args: &InitializeArgs) -> Result<()> {
    require!(!args.destination.is_empty(), VaultError::BadConfig);
    require!(
        args.rotation_delay > 0 && args.hatch_delay > 0 && args.unbond_delay > 0 && args.escape_delay > 0,
        VaultError::BadConfig
    );
    validate_committee(&args.validators, args.quorum_bps)
}

fn validate_committee(validators: &[Validator], quorum_bps: u64) -> Result<()> {
    require!(
        !validators.is_empty() && validators.len() <= MAX_VALIDATORS,
        VaultError::BadConfig
    );
    // `require_quorum` needs signed stake strictly above the threshold, so 10000 bps could never be met.
    require!(quorum_bps > 0 && quorum_bps < 10_000, VaultError::BadConfig);
    for (i, v) in validators.iter().enumerate() {
        require!(
            v.attestor != Pubkey::default() && v.ace_id != [0u8; 32] && v.stake > 0,
            VaultError::BadConfig
        );
        require!(
            validators[..i].iter().all(|o| o.ace_id != v.ace_id && o.attestor != v.attestor),
            VaultError::BadConfig
        );
    }
    Ok(())
}

fn install_validators(vault: &mut Vault, epoch: u64, validators: Vec<Validator>, quorum_bps: u64) {
    vault.total_stake = validators.iter().map(|v| v.stake).sum();
    vault.validators = validators;
    vault.epoch = epoch;
    vault.quorum_bps = quorum_bps;
}

fn pay_from_vault<'info>(
    vault: &Account<'info, Vault>,
    from: &Account<'info, TokenAccount>,
    to: &Account<'info, TokenAccount>,
    token_program: &Program<'info, Token>,
    amount: u64,
) -> Result<()> {
    let seeds: &[&[u8]] = &[b"vault", &[vault.bump]];
    token::transfer(
        CpiContext::new_with_signer(
            token_program.to_account_info(),
            Transfer {
                from: from.to_account_info(),
                to: to.to_account_info(),
                authority: vault.to_account_info(),
            },
            &[seeds],
        ),
        amount,
    )
}

#[allow(clippy::too_many_arguments)]
fn do_release(
    a: &mut Release,
    released_bump: u8,
    args: &ReleaseArgs,
    withdrawals_root: &[u8; 32],
    proof: &[[u8; 32]],
    proof_index: u64,
) -> Result<()> {
    require!(args.amount > 0, VaultError::ZeroAmount);
    require!(proof.len() == WITHDRAWAL_TREE_DEPTH, VaultError::BadProof);
    require!(
        proof_index < (1u64 << WITHDRAWAL_TREE_DEPTH),
        VaultError::BadProof
    );
    let mut node = withdrawal_leaf(&args.withdrawal_id, &args.mint, &args.recipient, args.amount);
    for (i, sib) in proof.iter().enumerate() {
        node = if (proof_index >> i) & 1 == 0 {
            keccak_v(&[&node, sib])
        } else {
            keccak_v(&[sib, &node])
        };
    }
    require!(node == *withdrawals_root, VaultError::BadProof);

    a.released.set_inner(ReleasedMarker { bump: released_bump });
    pay_from_vault(
        &a.vault,
        &a.vault_token,
        &a.recipient_token,
        &a.token_program,
        args.amount,
    )
}

/// Walk a compressed proof up the 160-level sparse deposits tree.
///
/// The path is `uint256(depositId) >> 96`: bit `i` of the path is bit `96 + i`
/// of the id, i.e. bit `i % 8` of byte `19 - i / 8` of the id's first 20 bytes.
fn deposit_root(
    leaf: [u8; 32],
    deposit_id: &[u8; 32],
    proof: &CompressedProof,
) -> Result<[u8; 32]> {
    let mut node = leaf;
    let mut zero = [0u8; 32];
    let mut used = 0usize;
    for i in 0..DEPOSIT_TREE_DEPTH {
        let sibling = if (proof.bitmap[i / 8] >> (i % 8)) & 1 == 1 {
            let s = *proof.siblings.get(used).ok_or(VaultError::BadProof)?;
            used += 1;
            s
        } else {
            zero
        };
        let is_right = (deposit_id[19 - i / 8] >> (i % 8)) & 1 == 1;
        node = if is_right {
            keccak_v(&[&sibling, &node])
        } else {
            keccak_v(&[&node, &sibling])
        };
        zero = keccak_v(&[&zero, &zero]);
    }
    require!(used == proof.siblings.len(), VaultError::BadProof);
    Ok(node)
}

/// Check that the transaction carries Ed25519 attestations from a quorum of the
/// current committee over this certificate.
///
/// The native Ed25519 program has already verified every signature, otherwise
/// the transaction would have failed. This function only checks that each
/// verified `(pubkey, message)` pair is a known validator signing the expected
/// per-voter attestation digest, and that their stake clears the threshold.
fn require_quorum(vault: &Account<Vault>, sysvar: &UncheckedAccount, cert: &Certificate) -> Result<()> {
    let header = header_digest(
        vault.ace_chain_id,
        &vault.ace_genesis_hash,
        &vault.destination_domain,
        &vault_id(&crate::ID, &vault.key()),
        cert,
    );
    let current = ix_sysvar::load_current_index_checked(&sysvar.to_account_info())? as usize;
    let mut seen: u32 = 0;
    let mut signed_stake: u128 = 0;

    for index in 0..current {
        let ix = ix_sysvar::load_instruction_at_checked(index, &sysvar.to_account_info())?;
        if ix.program_id != ed25519_program::ID {
            continue;
        }
        let data = &ix.data;
        require!(data.len() >= 2, VaultError::BadQuorum);
        let count = data[0] as usize;
        for n in 0..count {
            let base = 2 + n * 14;
            require!(data.len() >= base + 14, VaultError::BadQuorum);
            let field = |o: usize| u16::from_le_bytes([data[base + o], data[base + o + 1]]);
            let (pk_off, pk_ix, msg_off, msg_len, msg_ix) =
                (field(4) as usize, field(6), field(8) as usize, field(10) as usize, field(12));
            // Everything must live in this Ed25519 instruction's own data.
            require!(
                field(2) == u16::MAX && pk_ix == u16::MAX && msg_ix == u16::MAX,
                VaultError::BadQuorum
            );
            require!(
                msg_len == 32 && data.len() >= pk_off + 32 && data.len() >= msg_off + 32,
                VaultError::BadQuorum
            );
            let pubkey = &data[pk_off..pk_off + 32];
            let message = &data[msg_off..msg_off + 32];
            let slot = vault
                .validators
                .iter()
                .position(|v| v.attestor.as_ref() == pubkey)
                .ok_or(VaultError::UnknownValidator)?;
            let validator = &vault.validators[slot];
            require!(
                attestation_digest(&header, &validator.ace_id) == message,
                VaultError::BadQuorum
            );
            require!(seen & (1 << slot) == 0, VaultError::DuplicateSigner);
            seen |= 1 << slot;
            signed_stake += validator.stake as u128;
        }
    }
    require!(
        signed_stake * 10_000 > vault.total_stake as u128 * vault.quorum_bps as u128,
        VaultError::BadQuorum
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build the full 160-sibling proof of `leaf` in a tree where only that leaf
    /// is non-empty, and compress it.
    fn single_leaf_tree(deposit_id: &[u8; 32], leaf: [u8; 32]) -> ([u8; 32], CompressedProof) {
        let mut node = leaf;
        let mut zero = [0u8; 32];
        let mut proof = CompressedProof {
            bitmap: [0u8; 20],
            siblings: vec![],
        };
        for i in 0..DEPOSIT_TREE_DEPTH {
            let is_right = (deposit_id[19 - i / 8] >> (i % 8)) & 1 == 1;
            node = if is_right {
                keccak_v(&[&zero, &node])
            } else {
                keccak_v(&[&node, &zero])
            };
            zero = keccak_v(&[&zero, &zero]);
        }
        proof.siblings.clear();
        (node, proof)
    }

    #[test]
    fn single_leaf_proof_is_all_empty_siblings() {
        let id = [0xA5u8; 32];
        let leaf = keccak_v(&[b"leaf"]);
        let (root, proof) = single_leaf_tree(&id, leaf);
        assert_eq!(deposit_root(leaf, &id, &proof).unwrap(), root);
    }

    #[test]
    fn empty_leaf_and_present_leaf_give_different_roots() {
        let id = [0x11u8; 32];
        let leaf = keccak_v(&[b"leaf"]);
        let proof = CompressedProof {
            bitmap: [0u8; 20],
            siblings: vec![],
        };
        assert_ne!(
            deposit_root(leaf, &id, &proof).unwrap(),
            deposit_root([0u8; 32], &id, &proof).unwrap()
        );
    }

    #[test]
    fn surplus_or_missing_siblings_are_rejected() {
        let id = [0x22u8; 32];
        let surplus = CompressedProof {
            bitmap: [0u8; 20],
            siblings: vec![[1u8; 32]],
        };
        assert!(deposit_root([0u8; 32], &id, &surplus).is_err());
        let mut bitmap = [0u8; 20];
        bitmap[0] = 1;
        let missing = CompressedProof {
            bitmap,
            siblings: vec![],
        };
        assert!(deposit_root([0u8; 32], &id, &missing).is_err());
    }

    #[test]
    fn deposit_id_binds_every_field() {
        let intent = [1u8; 32];
        let dep = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        let recip = [9u8; 32];
        let base = compute_deposit_id(&ID, &intent, &dep, &mint, 5, &recip);
        assert_ne!(base, compute_deposit_id(&Pubkey::new_unique(), &intent, &dep, &mint, 5, &recip), "L9: program id");
        assert_ne!(base, compute_deposit_id(&ID, &[2u8; 32], &dep, &mint, 5, &recip));
        assert_ne!(base, compute_deposit_id(&ID, &intent, &Pubkey::new_unique(), &mint, 5, &recip));
        assert_ne!(base, compute_deposit_id(&ID, &intent, &dep, &mint, 6, &recip));
        assert_ne!(base, compute_deposit_id(&ID, &intent, &dep, &mint, 5, &[8u8; 32]));
    }

    #[test]
    fn scale_must_be_a_power_of_ten() {
        assert!(is_scale(1) && is_scale(1_000) && is_scale(1_000_000_000));
        assert!(!is_scale(0) && !is_scale(2) && !is_scale(150));
    }

    fn committee() -> Vec<Validator> {
        vec![Validator { ace_id: [1u8; 32], attestor: Pubkey::new_unique(), stake: 1 }]
    }

    /// A 10000 bps threshold can never be met by `require_quorum`.
    #[test]
    fn a_full_quorum_threshold_is_rejected() {
        assert!(validate_committee(&committee(), 9_999).is_ok());
        assert!(validate_committee(&committee(), 10_000).is_err());
    }

    /// `rotation_delay` was not checked, so a vault could rotate its committee with no timelock.
    #[test]
    fn initialize_args_require_positive_delays() {
        let args = |rotation_delay: i64| InitializeArgs {
            ace_chain_id: 1,
            ace_genesis_hash: [7u8; 32],
            destination: "solana".into(),
            rotation_delay,
            hatch_delay: 1,
            unbond_delay: 1,
            escape_delay: 1,
            epoch: 1,
            quorum_bps: 6_667,
            validators: committee(),
        };
        assert!(validate_initialize_args(&args(1)).is_ok());
        assert!(validate_initialize_args(&args(0)).is_err());
        assert!(validate_initialize_args(&args(-1)).is_err());
    }

    /// The statement binds the ACE genesis, this vault instance and the ACE block time.
    #[test]
    fn statement_binds_genesis_vault_and_time() {
        let cert = |ace_timestamp_ms: u64| Certificate {
            epoch: 1,
            height: 2,
            block_hash: [3u8; 32],
            state_root: [4u8; 32],
            withdrawals_root: [5u8; 32],
            deposits_root: [6u8; 32],
            ace_timestamp_ms,
        };
        let (domain, genesis) = ([8u8; 32], [9u8; 32]);
        let vault = vault_id(&crate::ID, &Pubkey::new_unique());
        let base = header_digest(1, &genesis, &domain, &vault, &cert(10));
        assert_ne!(base, header_digest(1, &[0u8; 32], &domain, &vault, &cert(10)));
        assert_ne!(base, header_digest(1, &genesis, &domain, &vault_id(&crate::ID, &Pubkey::new_unique()), &cert(10)));
        assert_ne!(base, header_digest(1, &genesis, &domain, &vault, &cert(11)));
    }

    #[test]
    fn attestation_digest_is_bound_to_the_voter() {
        let header = [3u8; 32];
        assert_ne!(
            attestation_digest(&header, &[1u8; 32]),
            attestation_digest(&header, &[2u8; 32])
        );
    }
}

// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

/**
 * @title ProofVerifiedRelease
 * @notice Phase B proof-verified egress for one EVM destination (IBC-lite+).
 *
 * A release requires two independent things:
 *
 * 1. an **ACE finality certificate** over
 *    `(epoch, height, blockHash, stateRoot, withdrawalsRoot)`, carrying one
 *    attestation per validator and clearing a stake threshold, and
 * 2. **Merkle inclusion** of the withdrawal leaf under the attested
 *    `withdrawalsRoot`, which on the ACE side is consensus state
 *    (`ace_defi::phase_b_accumulator`), not an operator-chosen value.
 *
 * ## Why this shape
 *
 * The certificate deliberately mirrors the finality certificates ACE already
 * materializes for BitVM exits (`ace_runtime::types::finality`):
 *
 * - validators are identified by their **ACE validator id**, not by an EVM
 *   address, and carry their **ACE stake**;
 * - each attestation signs a domain-separated message that **names its
 *   voter**, exactly like `btc_hard_finality_signing_message`, so a signature
 *   cannot be re-attributed to another validator;
 * - the threshold is **stake-weighted**, matching ACE's `signed * 3 > total * 2`
 *   rule at the default 6667 bps, rather than counting signatures as if every
 *   validator were equal.
 *
 * ## What is still a trust assumption
 *
 * The signature scheme is secp256k1 so `ecrecover` can verify it for ~3k gas.
 * ACE consensus signs with Ed25519/ML-DSA, so each validator registers a
 * separate attesting key here and the contract verifies **that key**, not the
 * consensus key. This is a committee bridge with ACE's quorum shape, not an
 * ACE light client: a >1/3-stake attesting-key compromise still forges a
 * release. A true light client needs on-chain verification of ACE's own
 * signature scheme over materialized BFT votes.
 *
 * Rotation is timelocked and epoch-numbered: the epoch is inside the signed
 * statement, so attestations from a rotated-out committee cannot be replayed
 * once the epoch advances. Do not raise TVL without an audit.
 */
contract ProofVerifiedRelease is ReentrancyGuard {
    using SafeERC20 for IERC20;
    using ECDSA for bytes32;

    /// Domain-separated statement digest (must match Rust `phase_b_header_digest`).
    bytes32 public constant STATEMENT_DOMAIN =
        keccak256("ACE-PHASE-B-EGRESS-V2");

    /// Per-voter attestation digest (must match Rust `phase_b_attestation_digest`).
    bytes32 public constant ATTESTATION_DOMAIN =
        keccak256("ACE-PHASE-B-ATTESTATION-V2");

    /// Prefix of the destination identifier (must match Rust `phase_b_destination_domain`).
    string public constant DESTINATION_TAG = "ACE-PHASE-B-DESTINATION-V1";

    /// Bytes per attestation: 32-byte ACE voter id + 65-byte secp256k1 signature.
    uint256 public constant ATTESTATION_SIZE = 97;

    uint256 public immutable aceChainId;

    /// Statements bind the ACE genesis and this vault instance.
    bytes32 public constant VAULT_ID_DOMAIN = keccak256("ACE-PHASE-B-VAULT-ID-V1");
    bytes32 public immutable aceGenesisHash;
    bytes32 public immutable vaultId;

    /// `keccak256(DESTINATION_TAG || destination)`, bound into every statement.
    ///
    /// A Merkle proof says nothing about which chain its leaf was built for,
    /// so without this a proof from another destination's tree would verify
    /// here against an attested root that was never meant for this contract.
    bytes32 public immutable destinationDomain;

    /// Minimum delay between scheduling and applying a committee rotation.
    uint256 public immutable rotationDelay;

    string public destination;

    /// Governance address allowed to schedule rotations.
    address public governor;

    struct Validator {
        /// ACE validator id (`id_com`), the same identity ACE consensus uses.
        bytes32 aceId;
        /// secp256k1 attesting key address for this validator.
        address attestor;
        /// ACE stake, which weights the quorum.
        uint96 stake;
    }

    /// Committee epoch. Bound into `headerDigest`, so it separates committees.
    uint64 public epoch;
    uint256 public quorumThresholdBps; // e.g. 6667 ≈ ACE's strict 2/3 rule
    uint256 public totalStake;

    Validator[] public validators;
    /// ACE validator id => index into `validators`, plus one. Zero means absent.
    mapping(bytes32 => uint256) public validatorSlot;

    struct PendingUpdate {
        uint64 epoch;
        uint256 quorumThresholdBps;
        uint256 eta;
        bool exists;
    }

    PendingUpdate public pendingUpdate;
    Validator[] private pendingValidators;

    /// withdrawalId => released
    mapping(bytes32 => bool) public released;

    event Released(
        bytes32 indexed withdrawalId,
        address indexed token,
        address indexed recipient,
        uint256 amount,
        uint64 epoch,
        uint64 aceHeight,
        bytes32 stateRoot,
        bytes32 withdrawalsRoot
    );

    event ValidatorSetInstalled(
        uint64 indexed epoch,
        uint256 quorumThresholdBps,
        uint256 totalStake
    );
    event ValidatorSetUpdateScheduled(uint64 indexed epoch, uint256 eta);
    event ValidatorSetUpdateCancelled(uint64 indexed epoch);
    event GovernorTransferred(address indexed previous, address indexed next);

    error BadQuorum();
    error BadProof();
    error AlreadyReleased();
    error UnknownValidator();
    error DuplicateSigner();
    error ZeroAmount();
    error BadEpoch();
    error NotGovernor();
    error NoPendingUpdate();
    error TimelockPending();

    modifier onlyGovernor() {
        if (msg.sender != governor) revert NotGovernor();
        _;
    }

    constructor(
        uint256 _aceChainId,
        bytes32 _aceGenesisHash,
        string memory _destination,
        address _governor,
        uint256 _rotationDelay,
        uint64 _epoch,
        Validator[] memory _validators,
        uint256 _quorumThresholdBps
    ) {
        require(_governor != address(0), "no governor");
        require(bytes(_destination).length > 0, "no destination");
        aceChainId = _aceChainId;
        aceGenesisHash = _aceGenesisHash;
        vaultId = keccak256(abi.encode(VAULT_ID_DOMAIN, block.chainid, uint256(uint160(address(this)))));
        destination = _destination;
        destinationDomain = keccak256(
            abi.encodePacked(DESTINATION_TAG, _destination)
        );
        rotationDelay = _rotationDelay;
        governor = _governor;
        _installValidators(_epoch, _validators, _quorumThresholdBps);
    }

    // ── Views ──

    function validatorCount() external view returns (uint256) {
        return validators.length;
    }

    function pendingValidatorCount() external view returns (uint256) {
        return pendingValidators.length;
    }

    function pendingValidatorAt(uint256 index)
        external
        view
        returns (Validator memory)
    {
        return pendingValidators[index];
    }

    /// Destination identifier for a chain name; mirrors the Rust helper.
    function destinationDomainOf(string memory name)
        public
        pure
        returns (bytes32)
    {
        return keccak256(abi.encodePacked(DESTINATION_TAG, name));
    }

    /**
     * @dev Canonical header statement hash. Relayers and Rust builders must match.
     */
    function headerDigest(
        uint64 certEpoch,
        uint64 height,
        bytes32 blockHash,
        bytes32 stateRoot,
        bytes32 withdrawalsRoot,
        uint64 aceTimestampMs
    ) public view returns (bytes32) {
        return
            keccak256(
                abi.encode(
                    STATEMENT_DOMAIN,
                    aceChainId,
                    aceGenesisHash,
                    destinationDomain,
                    vaultId,
                    certEpoch,
                    height,
                    blockHash,
                    stateRoot,
                    withdrawalsRoot,
                    aceTimestampMs
                )
            );
    }

    /**
     * @dev The bytes one validator signs. Naming the voter is what stops a
     * signature from being re-submitted under a different validator id.
     */
    function attestationDigest(bytes32 statement, bytes32 voter)
        public
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(ATTESTATION_DOMAIN, statement, voter));
    }

    function withdrawalLeaf(
        bytes32 withdrawalId,
        address token,
        address recipient,
        uint256 amount
    ) public pure returns (bytes32) {
        return keccak256(abi.encode(withdrawalId, token, recipient, amount));
    }

    // ── Committee rotation ──

    function transferGovernance(address next) external onlyGovernor {
        require(next != address(0), "no governor");
        emit GovernorTransferred(governor, next);
        governor = next;
    }

    /**
     * @notice Queue a committee rotation, applicable after `rotationDelay`.
     *
     * The epoch must strictly increase so that attestations produced by the
     * outgoing committee cannot be replayed: the epoch is inside the digest
     * those attestations signed.
     */
    function scheduleValidatorSetUpdate(
        uint64 newEpoch,
        Validator[] calldata newValidators,
        uint256 newQuorumThresholdBps
    ) external onlyGovernor {
        if (newEpoch <= epoch) revert BadEpoch();
        _validateCommittee(newValidators, newQuorumThresholdBps);

        delete pendingValidators;
        for (uint256 i = 0; i < newValidators.length; i++) {
            pendingValidators.push(newValidators[i]);
        }
        pendingUpdate = PendingUpdate({
            epoch: newEpoch,
            quorumThresholdBps: newQuorumThresholdBps,
            eta: block.timestamp + rotationDelay,
            exists: true
        });
        emit ValidatorSetUpdateScheduled(newEpoch, pendingUpdate.eta);
    }

    function cancelValidatorSetUpdate() external onlyGovernor {
        if (!pendingUpdate.exists) revert NoPendingUpdate();
        emit ValidatorSetUpdateCancelled(pendingUpdate.epoch);
        delete pendingValidators;
        delete pendingUpdate;
    }

    /**
     * @notice Apply a queued rotation once its timelock has elapsed.
     *
     * Permissionless on purpose: the delay, not the caller, is the control.
     */
    function applyValidatorSetUpdate() external {
        if (!pendingUpdate.exists) revert NoPendingUpdate();
        if (block.timestamp < pendingUpdate.eta) revert TimelockPending();

        uint64 newEpoch = pendingUpdate.epoch;
        uint256 newQuorum = pendingUpdate.quorumThresholdBps;
        Validator[] memory next = new Validator[](pendingValidators.length);
        for (uint256 i = 0; i < pendingValidators.length; i++) {
            next[i] = pendingValidators[i];
        }
        delete pendingValidators;
        delete pendingUpdate;
        _installValidators(newEpoch, next, newQuorum);
    }

    // ── Release ──

    /// One release. All members are static, so the tuple encodes inline.
    struct Release {
        bytes32 withdrawalId;
        address token;
        address recipient;
        uint256 amount;
    }

    /// The ACE finality statement the committee attested.
    struct Certificate {
        uint64 epoch;
        uint64 height;
        bytes32 blockHash;
        bytes32 stateRoot;
        bytes32 withdrawalsRoot;
        uint64 aceTimestampMs;
    }

    /**
     * @notice Release after a stake-weighted quorum of ACE validators attested
     * the statement and the withdrawal leaf is proven under its root.
     * @param attestations Concatenated 97-byte `voterId || 65-byte signature`
     *        entries, sorted by voter id ascending.
     * @param proof Merkle siblings (leaf → root), root must equal `withdrawalsRoot`.
     * @param proofIndex Bit path: 0 = left sibling, 1 = right (matches Rust helper).
     */
    function release(
        Release calldata r,
        Certificate calldata c,
        bytes calldata attestations,
        bytes32[] calldata proof,
        uint256 proofIndex
    ) external nonReentrant {
        if (r.amount == 0) revert ZeroAmount();
        if (released[r.withdrawalId]) revert AlreadyReleased();
        if (c.epoch != epoch) revert BadEpoch();

        bytes32 digest = headerDigest(
            c.epoch,
            c.height,
            c.blockHash,
            c.stateRoot,
            c.withdrawalsRoot,
            c.aceTimestampMs
        );
        _requireQuorum(digest, attestations);

        bytes32 leaf = withdrawalLeaf(
            r.withdrawalId,
            r.token,
            r.recipient,
            r.amount
        );
        if (!_verifyMerkle(leaf, proof, proofIndex, c.withdrawalsRoot)) {
            revert BadProof();
        }

        released[r.withdrawalId] = true;
        IERC20(r.token).safeTransfer(r.recipient, r.amount);
        emit Released(
            r.withdrawalId,
            r.token,
            r.recipient,
            r.amount,
            c.epoch,
            c.height,
            c.stateRoot,
            c.withdrawalsRoot
        );
    }

    function _requireQuorum(bytes32 digest, bytes calldata attestations)
        internal
        view
    {
        uint256 n = attestations.length / ATTESTATION_SIZE;
        if (attestations.length != n * ATTESTATION_SIZE || n == 0) {
            revert BadQuorum();
        }

        bytes32 previous = bytes32(0);
        uint256 signedStake = 0;
        for (uint256 i = 0; i < n; i++) {
            uint256 entry = i * ATTESTATION_SIZE;
            bytes32 voter;
            assembly {
                voter := calldataload(add(attestations.offset, entry))
            }
            // Ascending order is the duplicate guard: a repeated voter cannot
            // pad the stake total.
            if (uint256(voter) <= uint256(previous)) revert DuplicateSigner();
            previous = voter;

            uint256 slot = validatorSlot[voter];
            if (slot == 0) revert UnknownValidator();
            Validator storage validator = validators[slot - 1];

            // Inlined instead of OpenZeppelin's MessageHashUtils, which
            // requires a newer pragma than this contract set targets. Must
            // stay identical to the Rust `eth_signed_message_hash` helper.
            bytes32 ethHash = keccak256(
                abi.encodePacked(
                    "\x19Ethereum Signed Message:\n32",
                    attestationDigest(digest, voter)
                )
            );
            address signer = ethHash.recover(
                attestations[entry + 32:entry + ATTESTATION_SIZE]
            );
            if (signer != validator.attestor) revert UnknownValidator();
            signedStake += validator.stake;
        }

        // Stake-weighted, mirroring ACE's own quorum rule rather than counting
        // signatures. At 6667 bps this is ACE's strict `signed * 3 > total * 2`.
        if (signedStake * 10_000 <= totalStake * quorumThresholdBps) {
            revert BadQuorum();
        }
    }

    function _verifyMerkle(
        bytes32 leaf,
        bytes32[] calldata proof,
        uint256 index,
        bytes32 root
    ) internal pure returns (bool) {
        bytes32 node = leaf;
        for (uint256 i = 0; i < proof.length; i++) {
            bytes32 sib = proof[i];
            if ((index >> i) & 1 == 0) {
                node = keccak256(abi.encodePacked(node, sib));
            } else {
                node = keccak256(abi.encodePacked(sib, node));
            }
        }
        return node == root;
    }

    function _validateCommittee(
        Validator[] calldata newValidators,
        uint256 newQuorumThresholdBps
    ) internal pure {
        require(newValidators.length > 0, "no validators");
        require(
            newQuorumThresholdBps > 0 && newQuorumThresholdBps < 10_000,
            "bad threshold"
        );
        for (uint256 i = 0; i < newValidators.length; i++) {
            require(
                newValidators[i].attestor != address(0) &&
                    newValidators[i].aceId != bytes32(0) &&
                    newValidators[i].stake > 0,
                "bad validator"
            );
            // One signing key must not stand for several validators, or a single key could carry a quorum.
            for (uint256 j = 0; j < i; j++) {
                require(
                    newValidators[j].attestor != newValidators[i].attestor,
                    "duplicate attestor"
                );
            }
        }
    }

    function _installValidators(
        uint64 newEpoch,
        Validator[] memory newValidators,
        uint256 newQuorumThresholdBps
    ) internal {
        require(newValidators.length > 0, "no validators");
        require(
            newQuorumThresholdBps > 0 && newQuorumThresholdBps < 10_000,
            "bad threshold"
        );

        for (uint256 i = 0; i < validators.length; i++) {
            delete validatorSlot[validators[i].aceId];
        }
        delete validators;

        uint256 stakeSum = 0;
        for (uint256 i = 0; i < newValidators.length; i++) {
            Validator memory validator = newValidators[i];
            require(
                validator.attestor != address(0) &&
                    validator.aceId != bytes32(0) &&
                    validator.stake > 0 &&
                    validatorSlot[validator.aceId] == 0,
                "bad validator"
            );
            for (uint256 j = 0; j < validators.length; j++) {
                require(validators[j].attestor != validator.attestor, "duplicate attestor");
            }
            validators.push(validator);
            validatorSlot[validator.aceId] = validators.length;
            stakeSum += validator.stake;
        }

        epoch = newEpoch;
        quorumThresholdBps = newQuorumThresholdBps;
        totalStake = stakeSum;
        emit ValidatorSetInstalled(newEpoch, newQuorumThresholdBps, stakeSum);
    }
}

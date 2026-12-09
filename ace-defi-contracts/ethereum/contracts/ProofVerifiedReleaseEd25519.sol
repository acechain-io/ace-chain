// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import "./Ed25519.sol";

/**
 * @title ProofVerifiedReleaseEd25519
 * @notice Phase B proof-verified egress with ACE consensus-shaped Ed25519 attestations.
 *
 * Same statement/attestation domains and Merkle leaf layout as
 * `ProofVerifiedRelease.sol`. Validators register their **ACE consensus Ed25519
 * public key** (32 bytes) instead of a separate secp256k1 attesting address,
 * closing the "secp attesting keys ≠ ACE consensus keys" gap for validators
 * that attest with their consensus Ed25519 key.
 *
 * ## Signature scheme
 *
 * Each attestation is a standard Ed25519 signature over the 32-byte
 * `attestationDigest(statement, voter)` — the same digest the secp path signs
 * inside Ethereum's signed-message envelope. Verification uses the vendored
 * `Ed25519` library (~2–3M gas per signature vs ~3k for `ecrecover`).
 *
 * ## What is still out of scope
 *
 * - **ML-DSA / PQC** consensus keys still need a SNARK wrapper for on-chain
 *   verification and are not supported here.
 * - This is **not** a full light client of BFT vote history: it checks a
 *   stake-weighted committee certificate over one header statement, not ACE's
 *   complete consensus log.
 *
 * Rotation is timelocked and epoch-numbered, matching `ProofVerifiedRelease`.
 */
contract ProofVerifiedReleaseEd25519 is ReentrancyGuard {
    using SafeERC20 for IERC20;

    /// Domain-separated statement digest (must match Rust `phase_b_header_digest`).
    bytes32 public constant STATEMENT_DOMAIN =
        keccak256("ACE-PHASE-B-EGRESS-V2");

    /// Per-voter attestation digest (must match Rust `phase_b_attestation_digest`).
    bytes32 public constant ATTESTATION_DOMAIN =
        keccak256("ACE-PHASE-B-ATTESTATION-V2");

    /// Prefix of the destination identifier (must match Rust `phase_b_destination_domain`).
    string public constant DESTINATION_TAG = "ACE-PHASE-B-DESTINATION-V1";

    /// Bytes per attestation: 32-byte ACE voter id + 64-byte Ed25519 signature.
    uint256 public constant ATTESTATION_SIZE = 96;

    uint256 public immutable aceChainId;

    /// Statements bind the ACE genesis and this vault instance.
    bytes32 public constant VAULT_ID_DOMAIN = keccak256("ACE-PHASE-B-VAULT-ID-V1");
    bytes32 public immutable aceGenesisHash;
    bytes32 public immutable vaultId;

    bytes32 public immutable destinationDomain;

    uint256 public immutable rotationDelay;

    string public destination;

    address public governor;

    struct Validator {
        /// ACE validator id (`id_com`), the same identity ACE consensus uses.
        bytes32 aceId;
        /// ACE consensus Ed25519 public key (32 bytes).
        bytes32 ed25519Pubkey;
        /// ACE stake, which weights the quorum.
        uint96 stake;
    }

    uint64 public epoch;
    uint256 public quorumThresholdBps;
    uint256 public totalStake;

    Validator[] public validators;
    mapping(bytes32 => uint256) public validatorSlot;

    struct PendingUpdate {
        uint64 epoch;
        uint256 quorumThresholdBps;
        uint256 eta;
        bool exists;
    }

    PendingUpdate public pendingUpdate;
    Validator[] private pendingValidators;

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
    error BadSignature();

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

    function destinationDomainOf(string memory name)
        public
        pure
        returns (bytes32)
    {
        return keccak256(abi.encodePacked(DESTINATION_TAG, name));
    }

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

    function transferGovernance(address next) external onlyGovernor {
        require(next != address(0), "no governor");
        emit GovernorTransferred(governor, next);
        governor = next;
    }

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

    struct Release {
        bytes32 withdrawalId;
        address token;
        address recipient;
        uint256 amount;
    }

    struct Certificate {
        uint64 epoch;
        uint64 height;
        bytes32 blockHash;
        bytes32 stateRoot;
        bytes32 withdrawalsRoot;
        uint64 aceTimestampMs;
    }

    /**
     * @notice Release after a stake-weighted quorum attested the statement and
     * the withdrawal leaf is proven under its root.
     * @param attestations Concatenated 96-byte `voterId || 64-byte ed25519 sig`
     *        entries, sorted by voter id ascending.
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
            if (uint256(voter) <= uint256(previous)) revert DuplicateSigner();
            previous = voter;

            uint256 slot = validatorSlot[voter];
            if (slot == 0) revert UnknownValidator();
            Validator storage validator = validators[slot - 1];

            bytes32 message = attestationDigest(digest, voter);
            bytes32 sigR;
            bytes32 sigS;
            assembly {
                let sigStart := add(add(attestations.offset, entry), 32)
                sigR := calldataload(sigStart)
                sigS := calldataload(add(sigStart, 32))
            }
            if (
                !Ed25519.verify(
                    validator.ed25519Pubkey,
                    sigR,
                    sigS,
                    abi.encodePacked(message)
                )
            ) {
                revert BadSignature();
            }
            signedStake += validator.stake;
        }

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
                newValidators[i].ed25519Pubkey != bytes32(0) &&
                    !_isSmallOrder(newValidators[i].ed25519Pubkey) &&
                    newValidators[i].aceId != bytes32(0) &&
                    newValidators[i].stake > 0,
                "bad validator"
            );
            // One signing key must not stand for several validators, or a single key could carry a quorum.
            for (uint256 j = 0; j < i; j++) {
                require(
                    newValidators[j].ed25519Pubkey != newValidators[i].ed25519Pubkey,
                    "duplicate attestor"
                );
            }
        }
    }

    /// A small-order public key verifies forged signatures under cofactorless verification, so none is installed.
    function _isSmallOrder(bytes32 key) internal pure returns (bool) {
        // The x sign bit is the top bit of the last byte; the eight small-order points differ only in y and sign.
        bytes32 y = key & ~bytes32(uint256(0x80));
        return
            y == bytes32(0) ||
            y == 0x0100000000000000000000000000000000000000000000000000000000000000 ||
            y == 0x26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05 ||
            y == 0xc7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a ||
            y == 0xecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f ||
            y == 0xedffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f ||
            y == 0xeeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f;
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
                validator.ed25519Pubkey != bytes32(0) &&
                    !_isSmallOrder(validator.ed25519Pubkey) &&
                    validator.aceId != bytes32(0) &&
                    validator.stake > 0 &&
                    validatorSlot[validator.aceId] == 0,
                "bad validator"
            );
            for (uint256 j = 0; j < validators.length; j++) {
                require(validators[j].ed25519Pubkey != validator.ed25519Pubkey, "duplicate attestor");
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

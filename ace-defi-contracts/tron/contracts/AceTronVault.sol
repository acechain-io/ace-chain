// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

/**
 * @title AceTronVault
 * @notice Tron L2 portal for ACE: lock TRX/TRC-20, proof-verified release, and
 *         unilateral hatch/unbond if the operator stalls.
 *
 * ## Lifecycle
 *
 * 1. `depositTrx` / `depositTrc20` lock funds as Pending with a hatch timer.
 * 2. Anyone may `pool` before the hatch expires (Bitcoin-sweep analog). ACE
 *    mints only after observing `Pooled`.
 * 3. After ACE commits a deposits tree that includes the deposit, anyone may
 *    `markMinted` with an inclusion proof. That closes `unbond`.
 * 4. Withdrawals burn on ACE and `release` from this vault against an attested
 *    ACE header that also binds `depositsRoot` (`ACE-TRON-L2-COMMIT-V1`).
 * 5. If the operator never pools, the depositor `reclaim`s after `hatchDelay`.
 * 6. If the operator pools but ACE never mints (no inclusion proof), the
 *    depositor `unbond`s after `unbondDelay`.
 * 7. If no `commit` lands for `escapeDelay`, the vault freezes: no new
 *    deposits, and anyone can `releaseFromLastCommit` against the last root.
 *
 * There is no owner emergency withdrawal of user funds. Governance may only
 * rotate the attesting committee and transfer the governor role.
 *
 * TVM is EVM-bytecode compatible; this contract is tested on Hardhat and
 * deployed to Tron as the same bytecode.
 */
contract AceTronVault is ReentrancyGuard {
    using SafeERC20 for IERC20;
    using ECDSA for bytes32;

    bytes32 public constant STATEMENT_DOMAIN = keccak256("ACE-TRON-L2-COMMIT-V1");
    bytes32 public constant ATTESTATION_DOMAIN =
        keccak256("ACE-PHASE-B-ATTESTATION-V2");
    string public constant DESTINATION_TAG = "ACE-PHASE-B-DESTINATION-V1";
    uint256 public constant ATTESTATION_SIZE = 97;
    bytes32 public constant VAULT_ID_DOMAIN = keccak256("ACE-PHASE-B-VAULT-ID-V1");
    /// Sparse deposits tree keyed by `uint256(depositId) >> 96`.
    uint256 public constant DEPOSIT_TREE_DEPTH = 160;

    uint256 public constant ACE_HEADER_SIZE = 292;
    uint256 private constant ACE_HEADER_TIMESTAMP_OFFSET = 212;

    uint256 public immutable aceChainId;
    /// Statements bind the ACE genesis and this vault instance.
    bytes32 public immutable aceGenesisHash;
    bytes32 public immutable vaultId;
    bytes32 public immutable destinationDomain;
    uint256 public immutable rotationDelay;
    uint256 public immutable hatchDelay;
    uint256 public immutable unbondDelay;
    uint256 public immutable escapeDelay;
    uint256 public immutable deployedAt;
    string public destination;
    address public governor;
    /// External base units per ACE base unit for the native coin, e.g. `1e9`
    /// for an 18-decimal coin that settles at 9 decimals on ACE. Deposits
    /// lock only multiples of the scale and refund the remainder.
    uint256 public immutable nativeScale;
    /// Same rescale for tokens. Set once by governance; a token with no scale
    /// is not enabled, so deposits cannot outrun the ACE-side mapping.
    mapping(address => uint256) public tokenScale;

    struct Validator {
        bytes32 aceId;
        address attestor;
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

    enum Status {
        None,
        Pending,
        Pooled,
        Reclaimed,
        Unbonded
    }

    struct Lock {
        address depositor;
        address token;
        uint256 amount;
        bytes32 intentId;
        bytes32 aceRecipient;
        uint256 refundAfter;
        uint256 pooledAt;
        uint256 nonce;
        Status status;
        bool minted;
    }

    mapping(bytes32 => Lock) public deposits;
    /// Tron block that contains the successful Released event for each withdrawal.
    mapping(bytes32 => uint256) public releasedAtBlock;
    uint256 public depositNonce;

    uint256 public lastCommitAt;
    uint64 public lastCommitEpoch;
    uint64 public lastCommitHeight;
    bytes32 public lastBlockHash;
    bytes32 public lastStateRoot;
    bytes32 public lastWithdrawalsRoot;
    bytes32 public lastDepositsRoot;
    uint64 public lastAceTimestampMs;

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
        bytes32 depositsRoot;
        uint64 aceTimestampMs;
    }

    event Deposit(
        bytes32 indexed depositId,
        bytes32 indexed intentId,
        address indexed user,
        address token,
        uint256 amount,
        bytes32 aceRecipient,
        uint256 timestamp,
        uint256 nonce
    );
    event Pooled(
        bytes32 indexed depositId,
        bytes32 indexed intentId,
        address indexed user,
        address token,
        uint256 amount,
        bytes32 aceRecipient,
        uint256 timestamp,
        uint256 nonce
    );
    event Reclaimed(bytes32 indexed depositId, address indexed user, uint256 amount);
    event Unbonded(bytes32 indexed depositId, address indexed user, uint256 amount);
    event Minted(bytes32 indexed depositId, uint256 leafIndex);
    event Committed(
        uint64 indexed epoch,
        uint64 indexed aceHeight,
        bytes32 withdrawalsRoot,
        bytes32 depositsRoot
    );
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
    event TokenScaleSet(address indexed token, uint256 scale);

    error BadQuorum();
    error BadProof();
    error BadHeader();
    error MintWindowOpen();
    error AlreadyReleased();
    error UnknownValidator();
    error DuplicateSigner();
    error ZeroAmount();
    error BadEpoch();
    error NotGovernor();
    error NoPendingUpdate();
    error TimelockPending();
    error Escaped();
    error HatchOpen();
    error NotPending();
    error NotPooled();
    error NotDepositor();
    error AlreadyMinted();
    error NoCommit();
    error UnbondTooEarly();
    error ZeroRoot();
    error StaleCommit();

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
        uint256 _quorumThresholdBps,
        uint256 _hatchDelay,
        uint256 _unbondDelay,
        uint256 _escapeDelay,
        uint256 _nativeScale
    ) {
        require(_governor != address(0), "no governor");
        require(bytes(_destination).length > 0, "no destination");
        require(_rotationDelay > 0 && _hatchDelay > 0 && _unbondDelay > 0 && _escapeDelay > 0, "bad delays");
        require(_isScale(_nativeScale), "bad scale");
        nativeScale = _nativeScale;
        aceChainId = _aceChainId;
        aceGenesisHash = _aceGenesisHash;
        vaultId = keccak256(abi.encode(VAULT_ID_DOMAIN, block.chainid, uint256(uint160(address(this)))));
        destination = _destination;
        destinationDomain = keccak256(
            abi.encodePacked(DESTINATION_TAG, _destination)
        );
        rotationDelay = _rotationDelay;
        hatchDelay = _hatchDelay;
        unbondDelay = _unbondDelay;
        escapeDelay = _escapeDelay;
        deployedAt = block.timestamp;
        governor = _governor;
        _installValidators(_epoch, _validators, _quorumThresholdBps);
    }

    receive() external payable {}

    function frozen() public view returns (bool) {
        uint256 anchor = lastCommitAt == 0 ? deployedAt : lastCommitAt;
        return block.timestamp >= anchor + escapeDelay;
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
        bytes32 depositsRoot,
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
                    depositsRoot,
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

    function depositLeaf(
        bytes32 depositId,
        address token,
        address depositor,
        uint256 amount,
        bytes32 aceRecipient
    ) public pure returns (bytes32) {
        return
            keccak256(
                abi.encode(depositId, token, depositor, amount, aceRecipient)
            );
    }

    /// Path of `depositId` in the sparse deposits tree (`uint256(depositId) >> 96`).
    function depositSmtIndex(bytes32 depositId) public pure returns (uint256) {
        return uint256(depositId) >> 96;
    }

    function computeDepositId(
        bytes32 intentId,
        uint256 chainId,
        address vault,
        uint256 nonce,
        address depositor,
        address token,
        uint256 amount,
        bytes32 aceRecipient
    ) public pure returns (bytes32) {
        return
            keccak256(
                abi.encode(
                    "ACE_DEFI_DEPOSIT_V1",
                    intentId,
                    chainId,
                    vault,
                    nonce,
                    depositor,
                    token,
                    amount,
                    aceRecipient
                )
            );
    }

    function depositTrx(bytes32 intentId, bytes32 aceRecipient)
        external
        payable
        nonReentrant
        returns (bytes32 depositId)
    {
        uint256 dust = msg.value % nativeScale;
        depositId = _lock(
            address(0),
            msg.value - dust,
            intentId,
            aceRecipient,
            msg.sender
        );
        if (dust > 0) _pay(address(0), msg.sender, dust);
    }

    function depositTrc20(
        address token,
        uint256 amount,
        bytes32 intentId,
        bytes32 aceRecipient
    ) external nonReentrant returns (bytes32 depositId) {
        require(token != address(0), "native uses depositTrx");
        uint256 scale = scaleOf(token);
        require(scale != 0, "token not enabled");
        uint256 before = IERC20(token).balanceOf(address(this));
        IERC20(token).safeTransferFrom(msg.sender, address(this), amount - (amount % scale));
        uint256 received = IERC20(token).balanceOf(address(this)) - before;
        // Fee-on-transfer tokens can still leave a remainder.
        uint256 dust = received % scale;
        depositId = _lock(token, received - dust, intentId, aceRecipient, msg.sender);
        if (dust > 0) _pay(token, msg.sender, dust);
    }

    /// External base units per ACE base unit for `token` (`address(0)` = native).
    /// Zero means the token is not enabled.
    function scaleOf(address token) public view returns (uint256) {
        return token == address(0) ? nativeScale : tokenScale[token];
    }

    function pool(bytes32 depositId) external {
        if (frozen()) revert Escaped();
        Lock storage d = deposits[depositId];
        if (d.status != Status.Pending) revert NotPending();
        if (block.timestamp >= d.refundAfter) revert HatchOpen();
        d.status = Status.Pooled;
        d.pooledAt = block.timestamp;
        emit Pooled(
            depositId,
            d.intentId,
            d.depositor,
            d.token,
            d.amount,
            d.aceRecipient,
            block.timestamp,
            d.nonce
        );
    }

    function reclaim(bytes32 depositId) external nonReentrant {
        Lock storage d = deposits[depositId];
        if (d.status != Status.Pending) revert NotPending();
        if (msg.sender != d.depositor) revert NotDepositor();
        if (!frozen() && block.timestamp < d.refundAfter) revert HatchOpen();
        d.status = Status.Reclaimed;
        _pay(d.token, d.depositor, d.amount);
        emit Reclaimed(depositId, d.depositor, d.amount);
    }

    function markMinted(
        bytes32 depositId,
        bytes32[] calldata proof
    ) external {
        if (lastCommitAt == 0) revert NoCommit();
        if (proof.length != DEPOSIT_TREE_DEPTH) revert BadProof();
        Lock storage d = deposits[depositId];
        if (d.status != Status.Pooled) revert NotPooled();
        if (d.minted) revert AlreadyMinted();
        bytes32 leaf = depositLeaf(
            depositId,
            d.token,
            d.depositor,
            d.amount,
            d.aceRecipient
        );
        uint256 path = depositSmtIndex(depositId);
        if (!_verifyMerkle(leaf, proof, path, lastDepositsRoot)) {
            revert BadProof();
        }
        d.minted = true;
        emit Minted(depositId, path);
    }

    /// Last ACE block time (Unix seconds) at which ACE may mint a pooled deposit. The relayer signs the same
    /// value as the deposit's `mint_deadline`, and ACE refuses the mint in any block whose time is later.
    function mintDeadline(bytes32 depositId) public view returns (uint256) {
        return deposits[depositId].pooledAt + unbondDelay / 2;
    }

    /// Refund a pooled lock that ACE never minted, after `unbondDelay`.
    ///
    /// The refund must prove that ACE has closed the mint. `aceHeader` is the preimage of the attested
    /// `c.blockHash`; its time must be past `mintDeadline`. ACE block times never decrease, so no later
    /// block can mint the deposit, and exclusion under `c.depositsRoot` shows no block up to `c.height` did.
    /// Exclusion is always against a quorum-attested `c.depositsRoot`.
    /// Frozen vaults still require live committee attestations: a stale
    /// `lastDepositsRoot` (or a proof-free refund) would let a depositor
    /// recover L1 after ACE had already minted.
    function unbond(
        bytes32 depositId,
        bytes32[] calldata emptyProof,
        Certificate calldata c,
        bytes calldata attestations,
        bytes calldata aceHeader
    ) external nonReentrant {
        Lock storage d = deposits[depositId];
        if (d.status != Status.Pooled) revert NotPooled();
        if (d.minted) revert AlreadyMinted();
        if (msg.sender != d.depositor) revert NotDepositor();
        if (block.timestamp < d.pooledAt + unbondDelay) revert UnbondTooEarly();

        if (c.epoch != epoch) revert BadEpoch();
        if (c.withdrawalsRoot == bytes32(0) || c.depositsRoot == bytes32(0)) {
            revert ZeroRoot();
        }
        // An equal height is the committed root itself, so committing the depositor's own
        // certificate first cannot make this unbond revert.
        if (lastCommitAt != 0 && c.height < lastCommitHeight) {
            revert StaleCommit();
        }
        _requireQuorum(
            headerDigest(
                c.epoch,
                c.height,
                c.blockHash,
                c.stateRoot,
                c.withdrawalsRoot,
                c.depositsRoot,
                c.aceTimestampMs
            ),
            attestations
        );
        if (aceHeader.length != ACE_HEADER_SIZE || sha256(aceHeader) != c.blockHash) {
            revert BadHeader();
        }
        if (_aceTimestampMs(aceHeader) / 1000 <= mintDeadline(depositId)) {
            revert MintWindowOpen();
        }
        bytes32 root = c.depositsRoot;

        if (emptyProof.length != DEPOSIT_TREE_DEPTH) revert BadProof();
        uint256 path = depositSmtIndex(depositId);
        bytes32 leaf = depositLeaf(
            depositId,
            d.token,
            d.depositor,
            d.amount,
            d.aceRecipient
        );
        if (_verifyMerkle(leaf, emptyProof, path, root)) {
            revert AlreadyMinted();
        }
        if (!_verifyMerkle(bytes32(0), emptyProof, path, root)) {
            revert BadProof();
        }

        d.status = Status.Unbonded;
        _pay(d.token, d.depositor, d.amount);
        emit Unbonded(depositId, d.depositor, d.amount);
    }

    /// Little-endian u64 block time (Unix ms) of an ACE header preimage.
    function _aceTimestampMs(bytes calldata aceHeader) private pure returns (uint256 ms) {
        for (uint256 i = 0; i < 8; i++) {
            ms |= uint256(uint8(aceHeader[ACE_HEADER_TIMESTAMP_OFFSET + i])) << (8 * i);
        }
    }

    function commit(Certificate calldata c, bytes calldata attestations)
        external
    {
        if (frozen()) revert Escaped();
        if (c.epoch != epoch) revert BadEpoch();
        if (lastCommitAt != 0 && c.height <= lastCommitHeight) {
            revert StaleCommit();
        }
        if (c.withdrawalsRoot == bytes32(0) || c.depositsRoot == bytes32(0)) {
            revert ZeroRoot();
        }
        _requireQuorum(
            headerDigest(
                c.epoch,
                c.height,
                c.blockHash,
                c.stateRoot,
                c.withdrawalsRoot,
                c.depositsRoot,
                c.aceTimestampMs
            ),
            attestations
        );
        _recordCommit(c);
    }

    function _recordCommit(Certificate calldata c) private {
        lastCommitAt = block.timestamp;
        lastCommitEpoch = c.epoch;
        lastCommitHeight = c.height;
        lastBlockHash = c.blockHash;
        lastStateRoot = c.stateRoot;
        lastWithdrawalsRoot = c.withdrawalsRoot;
        lastDepositsRoot = c.depositsRoot;
        lastAceTimestampMs = c.aceTimestampMs;
        emit Committed(c.epoch, c.height, c.withdrawalsRoot, c.depositsRoot);
    }

    function release(
        Release calldata r,
        Certificate calldata c,
        bytes calldata attestations,
        bytes32[] calldata proof,
        uint256 proofIndex
    ) external nonReentrant {
        if (frozen()) revert Escaped();
        if (c.epoch != epoch) revert BadEpoch();
        if (c.withdrawalsRoot == bytes32(0) || c.depositsRoot == bytes32(0)) {
            revert ZeroRoot();
        }
        _requireQuorum(
            headerDigest(
                c.epoch,
                c.height,
                c.blockHash,
                c.stateRoot,
                c.withdrawalsRoot,
                c.depositsRoot,
                c.aceTimestampMs
            ),
            attestations
        );
        // A certificate newer than the last commit becomes the last commit, so every withdrawal this
        // vault ever pays is under the root it last committed, and ACE can refund the rest once the vault freezes.
        if (lastCommitAt == 0 || c.height > lastCommitHeight) {
            _recordCommit(c);
        }
        _release(r, c, proof, proofIndex);
    }

    /// Permissionless escape: pay from the last committed withdrawals root
    /// without a live committee. Only available after `escapeDelay`.
    function releaseFromLastCommit(
        Release calldata r,
        bytes32[] calldata proof,
        uint256 proofIndex
    ) external nonReentrant {
        if (!frozen()) revert HatchOpen();
        if (lastCommitAt == 0) revert NoCommit();
        Certificate memory c = Certificate({
            epoch: lastCommitEpoch,
            height: lastCommitHeight,
            blockHash: lastBlockHash,
            stateRoot: lastStateRoot,
            withdrawalsRoot: lastWithdrawalsRoot,
            depositsRoot: lastDepositsRoot,
            aceTimestampMs: lastAceTimestampMs
        });
        _release(r, c, proof, proofIndex);
    }

    /// Enables `token`. One-time so already-issued deposit semantics never change.
    function setTokenScale(address token, uint256 scale) external onlyGovernor {
        require(token != address(0), "native scale is immutable");
        require(tokenScale[token] == 0, "scale already set");
        require(_isScale(scale), "bad scale");
        tokenScale[token] = scale;
        emit TokenScaleSet(token, scale);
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

    function _lock(
        address token,
        uint256 amount,
        bytes32 intentId,
        bytes32 aceRecipient,
        address depositor
    ) internal returns (bytes32 depositId) {
        if (frozen()) revert Escaped();
        require(amount > 0, "zero amount");
        require(intentId != bytes32(0) && aceRecipient != bytes32(0), "bad ids");
        uint256 nonce = depositNonce++;
        depositId = computeDepositId(
            intentId,
            block.chainid,
            address(this),
            nonce,
            depositor,
            token,
            amount,
            aceRecipient
        );
        deposits[depositId] = Lock({
            depositor: depositor,
            token: token,
            amount: amount,
            intentId: intentId,
            aceRecipient: aceRecipient,
            refundAfter: block.timestamp + hatchDelay,
            pooledAt: 0,
            nonce: nonce,
            status: Status.Pending,
            minted: false
        });
        emit Deposit(
            depositId,
            intentId,
            depositor,
            token,
            amount,
            aceRecipient,
            block.timestamp,
            nonce
        );
    }

    function released(bytes32 withdrawalId) public view returns (bool) {
        return releasedAtBlock[withdrawalId] != 0;
    }

    function _release(
        Release calldata r,
        Certificate memory c,
        bytes32[] calldata proof,
        uint256 proofIndex
    ) internal {
        if (r.amount == 0) revert ZeroAmount();
        if (released(r.withdrawalId)) revert AlreadyReleased();
        if (c.withdrawalsRoot == bytes32(0) || c.depositsRoot == bytes32(0)) {
            revert ZeroRoot();
        }
        bytes32 leaf = withdrawalLeaf(r.withdrawalId, r.token, r.recipient, r.amount);
        if (!_verifyMerkle(leaf, proof, proofIndex, c.withdrawalsRoot)) {
            revert BadProof();
        }
        releasedAtBlock[r.withdrawalId] = block.number;
        _pay(r.token, r.recipient, r.amount);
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

    /// A power of ten no larger than 1e18.
    function _isScale(uint256 scale) private pure returns (bool) {
        if (scale == 0 || scale > 1e18) return false;
        while (scale % 10 == 0) scale /= 10;
        return scale == 1;
    }

    function _pay(address token, address to, uint256 amount) internal {
        if (token == address(0)) {
            (bool ok, ) = to.call{value: amount}("");
            require(ok, "trx transfer failed");
        } else {
            // Tron USDT's transfer() succeeds but returns false, so the return value is not trusted.
            uint256 before = IERC20(token).balanceOf(address(this));
            (bool ok, ) = token.call(abi.encodeCall(IERC20.transfer, (to, amount)));
            require(ok, "trc20 transfer failed");
            require(before - IERC20(token).balanceOf(address(this)) == amount, "trc20 transfer failed");
        }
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

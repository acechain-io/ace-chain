const { expect } = require("chai");
const { ethers } = require("hardhat");
const { loadFixture } = require("@nomicfoundation/hardhat-network-helpers");

// Phase B egress: a release must carry an ACE finality certificate that clears
// a stake-weighted quorum for the current committee epoch, plus a Merkle
// inclusion proof of the withdrawal leaf under the attested root.
describe("ProofVerifiedRelease", function () {
  const ACE_CHAIN_ID = 42n;
  const ACE_GENESIS_HASH = "0x" + "9e".repeat(32);
  const DESTINATION = "ethereum";
  const QUORUM_BPS = 6667n;
  const EPOCH = 5n;
  const ROTATION_DELAY = 2n * 24n * 60n * 60n;
  const STAKE = 25n;
  const ACE_TIMESTAMP_MS = 1_700_000_000_000n;

  // Same fixture as `parity_vectors_match_the_solidity_suite` in
  // ace-defi-relayer/src/phase_b.rs. The constants below are produced by the
  // Rust builder; if either side changes its encoding, one suite fails.
  const PARITY = {
    withdrawalId: "0x" + "ab".repeat(32),
    token: "0x" + "11".repeat(20),
    recipient: "0x" + "22".repeat(20),
    amount: 1_500_000n,
    epoch: 5n,
    aceHeight: 987_654n,
    aceBlockHash: "0x" + "cd".repeat(32),
    aceStateRoot: "0x" + "ef".repeat(32),
    sibling: "0x" + "77".repeat(32),
    proofIndex: 1n,
    leaf: "0x16520ad78eb97cf594036d03b215098fe9680bca68090329ce4062c623ffc79c",
    withdrawalsRoot:
      "0xe036005ed3dc2f1f5c1fba6db8022dbab80f1775b780775df176f0bde1ea2509",
    destinationDomain:
      "0x60074d23442a05884b08ddd847d8f96f20f5239a61be971730fdfb72ae28acb6",
    selector: "0xeab8f0b6",
  };

  const aceId = (index) => "0x" + index.toString(16).padStart(2, "0").repeat(32);

  // The contract walks the path leaf → root, taking bit `i` of the index to
  // decide whether the sibling at level `i` sits on the left.
  function merkleRoot(leaf, proof, index) {
    let node = leaf;
    for (let i = 0; i < proof.length; i++) {
      node =
        (BigInt(index) >> BigInt(i)) % 2n === 0n
          ? ethers.keccak256(ethers.concat([node, proof[i]]))
          : ethers.keccak256(ethers.concat([proof[i], node]));
    }
    return node;
  }

  // Attestations are 97-byte `voterId || signature` entries, ascending by voter.
  function packAttestations(attestations) {
    const sorted = [...attestations].sort((a, b) =>
      BigInt(a.voter) < BigInt(b.voter) ? -1 : 1
    );
    return ethers.concat(
      sorted.map((entry) => ethers.concat([entry.voter, entry.signature]))
    );
  }

  async function attest(contract, members, certificate) {
    const statement = await digestOf(contract, certificate);
    return Promise.all(
      members.map(async (member) => ({
        voter: member.aceId,
        signature: await member.signer.signMessage(
          ethers.getBytes(await contract.attestationDigest(statement, member.aceId))
        ),
      }))
    );
  }

  async function digestOf(contract, certificate) {
    return contract.headerDigest(
      certificate.epoch,
      certificate.height,
      certificate.blockHash,
      certificate.stateRoot,
      certificate.withdrawalsRoot,
      certificate.aceTimestampMs
    );
  }

  // V2 statement layout, computed independently of the contract.
  async function statementFor(contract, certificate, binding = {}) {
    return ethers.keccak256(
      ethers.AbiCoder.defaultAbiCoder().encode(
        [
          "bytes32",
          "uint256",
          "bytes32",
          "bytes32",
          "bytes32",
          "uint64",
          "uint64",
          "bytes32",
          "bytes32",
          "bytes32",
          "uint64",
        ],
        [
          await contract.STATEMENT_DOMAIN(),
          binding.chainId ?? ACE_CHAIN_ID,
          binding.genesis ?? ACE_GENESIS_HASH,
          binding.destinationDomain ?? (await contract.destinationDomain()),
          binding.vaultId ?? (await contract.vaultId()),
          certificate.epoch,
          certificate.height,
          certificate.blockHash,
          certificate.stateRoot,
          certificate.withdrawalsRoot,
          certificate.aceTimestampMs,
        ]
      )
    );
  }

  async function deployFixture(stakes = [STAKE, STAKE, STAKE, STAKE]) {
    const signers = await ethers.getSigners();
    const governor = signers[0];
    const members = signers.slice(0, 4).map((signer, index) => ({
      signer,
      aceId: aceId(0xa1 + index),
      stake: stakes[index],
    }));
    const outsider = { signer: signers[4], aceId: aceId(0xbb), stake: STAKE };
    const recipient = signers[5];

    const MockERC20 = await ethers.getContractFactory("MockERC20");
    const token = await MockERC20.deploy("Mock USDT", "USDT", 6);

    const ProofVerifiedRelease = await ethers.getContractFactory(
      "ProofVerifiedRelease"
    );
    const contract = await ProofVerifiedRelease.deploy(
      ACE_CHAIN_ID,
      ACE_GENESIS_HASH,
      DESTINATION,
      governor.address,
      ROTATION_DELAY,
      EPOCH,
      members.map((member) => [member.aceId, member.signer.address, member.stake]),
      QUORUM_BPS
    );
    await token.mint(await contract.getAddress(), 1_000_000n);

    return { contract, token, members, outsider, recipient, governor, signers };
  }

  // Build a release whose leaf really is committed by the attested root.
  async function buildRelease(contract, token, recipient, overrides = {}) {
    const release = {
      withdrawalId: "0x" + "01".repeat(32),
      token: await token.getAddress(),
      recipient: recipient.address,
      amount: 1_000n,
      ...overrides.release,
    };
    const proof = ["0x" + "66".repeat(32)];
    const proofIndex = 0n;
    const leaf = await contract.withdrawalLeaf(
      release.withdrawalId,
      release.token,
      release.recipient,
      release.amount
    );
    const certificate = {
      epoch: EPOCH,
      height: 7n,
      blockHash: "0x" + "44".repeat(32),
      stateRoot: "0x" + "55".repeat(32),
      withdrawalsRoot: merkleRoot(leaf, proof, proofIndex),
      aceTimestampMs: ACE_TIMESTAMP_MS,
      ...overrides.certificate,
    };
    return { release, certificate, proof, proofIndex };
  }

  it("matches the Rust encoding vectors byte for byte", async function () {
    const { contract } = await deployFixture();

    expect(await contract.destinationDomain()).to.equal(
      PARITY.destinationDomain
    );
    expect(await contract.destinationDomainOf(DESTINATION)).to.equal(
      PARITY.destinationDomain
    );

    const leaf = await contract.withdrawalLeaf(
      PARITY.withdrawalId,
      PARITY.token,
      PARITY.recipient,
      PARITY.amount
    );
    expect(leaf).to.equal(PARITY.leaf);

    const root = merkleRoot(leaf, [PARITY.sibling], PARITY.proofIndex);
    expect(root).to.equal(PARITY.withdrawalsRoot);

    const parityCertificate = {
      epoch: PARITY.epoch,
      height: PARITY.aceHeight,
      blockHash: PARITY.aceBlockHash,
      stateRoot: PARITY.aceStateRoot,
      withdrawalsRoot: root,
      aceTimestampMs: ACE_TIMESTAMP_MS,
    };
    expect(await digestOf(contract, parityCertificate)).to.equal(
      await statementFor(contract, parityCertificate)
    );

    expect(contract.interface.getFunction("release").selector).to.equal(
      PARITY.selector
    );
  });

  it("releases once against a quorum-attested inclusion proof", async function () {
    const { contract, token, members, recipient } = await deployFixture();
    const { release, certificate, proof, proofIndex } = await buildRelease(
      contract,
      token,
      recipient
    );
    const attestations = packAttestations(
      await attest(contract, members.slice(0, 3), certificate)
    );

    await expect(
      contract.release(release, certificate, attestations, proof, proofIndex)
    )
      .to.emit(contract, "Released")
      .withArgs(
        release.withdrawalId,
        release.token,
        release.recipient,
        release.amount,
        certificate.epoch,
        certificate.height,
        certificate.stateRoot,
        certificate.withdrawalsRoot
      );
    expect(await token.balanceOf(recipient.address)).to.equal(release.amount);

    // Replay protection is per withdrawal id, not per statement.
    await expect(
      contract.release(release, certificate, attestations, proof, proofIndex)
    ).to.be.revertedWithCustomError(contract, "AlreadyReleased");
  });

  it("weights the quorum by ACE stake, not by signature count", async function () {
    // One validator holds 70% of the stake; the other three hold 10% each.
    const { contract, token, members, recipient } = await deployFixture([
      70n,
      10n,
      10n,
      10n,
    ]);
    const { release, certificate, proof, proofIndex } = await buildRelease(
      contract,
      token,
      recipient
    );
    expect(await contract.totalStake()).to.equal(100n);

    // Three of four validators, but only 30% of stake: not a quorum.
    const majorityByCount = packAttestations(
      await attest(contract, members.slice(1), certificate)
    );
    await expect(
      contract.release(release, certificate, majorityByCount, proof, proofIndex)
    ).to.be.revertedWithCustomError(contract, "BadQuorum");

    // One validator, 70% of stake: a quorum under ACE's own rule.
    const majorityByStake = packAttestations(
      await attest(contract, members.slice(0, 1), certificate)
    );
    await expect(
      contract.release(release, certificate, majorityByStake, proof, proofIndex)
    ).to.emit(contract, "Released");
  });

  it("rejects short quorums and malformed attestation blobs", async function () {
    const { contract, token, members, recipient } = await deployFixture();
    const { release, certificate, proof, proofIndex } = await buildRelease(
      contract,
      token,
      recipient
    );

    expect(await contract.validatorCount()).to.equal(4n);
    const short = packAttestations(
      await attest(contract, members.slice(0, 2), certificate)
    );
    await expect(
      contract.release(release, certificate, short, proof, proofIndex)
    ).to.be.revertedWithCustomError(contract, "BadQuorum");

    const malformed = ethers.concat([short, "0x00"]);
    await expect(
      contract.release(release, certificate, malformed, proof, proofIndex)
    ).to.be.revertedWithCustomError(contract, "BadQuorum");

    await expect(
      contract.release(release, certificate, "0x", proof, proofIndex)
    ).to.be.revertedWithCustomError(contract, "BadQuorum");
  });

  it("rejects unknown voters and repeated voters", async function () {
    const { contract, token, members, outsider, recipient } =
      await deployFixture();
    const { release, certificate, proof, proofIndex } = await buildRelease(
      contract,
      token,
      recipient
    );

    const withOutsider = packAttestations(
      await attest(contract, [members[0], members[1], outsider], certificate)
    );
    await expect(
      contract.release(release, certificate, withOutsider, proof, proofIndex)
    ).to.be.revertedWithCustomError(contract, "UnknownValidator");

    const [one] = await attest(contract, [members[0]], certificate);
    const padded = packAttestations([one, one, one]);
    await expect(
      contract.release(release, certificate, padded, proof, proofIndex)
    ).to.be.revertedWithCustomError(contract, "DuplicateSigner");
  });

  it("will not let one validator's attestation be cast as another's vote", async function () {
    const { contract, token, members, recipient } = await deployFixture([
      70n,
      10n,
      10n,
      10n,
    ]);
    const { release, certificate, proof, proofIndex } = await buildRelease(
      contract,
      token,
      recipient
    );

    // The signed message names the voter, so relabelling a signature under a
    // different validator id no longer recovers to that validator's attestor.
    const [honest] = await attest(contract, [members[0]], certificate);
    const relabelled = packAttestations([
      { voter: members[1].aceId, signature: honest.signature },
    ]);
    await expect(
      contract.release(release, certificate, relabelled, proof, proofIndex)
    ).to.be.revertedWithCustomError(contract, "UnknownValidator");
  });

  it("rejects a leaf that the attested root does not commit", async function () {
    const { contract, token, members, recipient } = await deployFixture();
    const { release, certificate, proof, proofIndex } = await buildRelease(
      contract,
      token,
      recipient
    );
    const attestations = packAttestations(
      await attest(contract, members.slice(0, 3), certificate)
    );

    // The amount is not part of the attested statement, so raising it keeps a
    // valid quorum but the leaf is no longer the one under the attested root.
    const tampered = { ...release, amount: release.amount + 1n };
    await expect(
      contract.release(tampered, certificate, attestations, proof, proofIndex)
    ).to.be.revertedWithCustomError(contract, "BadProof");

    // Swapping in a self-serving root instead breaks the attestation itself.
    const forgedRoot = { ...certificate, withdrawalsRoot: "0x" + "88".repeat(32) };
    await expect(
      contract.release(release, forgedRoot, attestations, proof, proofIndex)
    ).to.be.revertedWithCustomError(contract, "UnknownValidator");

    const wrongSibling = ["0x" + "99".repeat(32)];
    await expect(
      contract.release(release, certificate, attestations, wrongSibling, proofIndex)
    ).to.be.revertedWithCustomError(contract, "BadProof");

    // A correct proof read along the wrong path is also not inclusion.
    await expect(
      contract.release(release, certificate, attestations, proof, 1n)
    ).to.be.revertedWithCustomError(contract, "BadProof");
  });

  it("rejects a statement signed for another ACE chain or destination", async function () {
    const { contract, token, members, recipient } = await deployFixture();
    const { release, certificate, proof, proofIndex } = await buildRelease(
      contract,
      token,
      recipient
    );

    const foreign = async (chainId, destinationDomain) => {
      const statement = await statementFor(contract, certificate, { chainId, destinationDomain });
      return packAttestations(
        await Promise.all(
          members.slice(0, 3).map(async (member) => ({
            voter: member.aceId,
            signature: await member.signer.signMessage(
              ethers.getBytes(
                await contract.attestationDigest(statement, member.aceId)
              )
            ),
          }))
        )
      );
    };

    const otherChain = await foreign(
      ACE_CHAIN_ID + 1n,
      await contract.destinationDomain()
    );
    await expect(
      contract.release(release, certificate, otherChain, proof, proofIndex)
    ).to.be.revertedWithCustomError(contract, "UnknownValidator");

    // A proof built for another destination's tree must not verify here.
    const otherDestination = await foreign(
      ACE_CHAIN_ID,
      await contract.destinationDomainOf("bsc")
    );
    await expect(
      contract.release(release, certificate, otherDestination, proof, proofIndex)
    ).to.be.revertedWithCustomError(contract, "UnknownValidator");
  });

  // The statement binds the ACE genesis and the vault instance, so one quorum
  // certificate releases on exactly one vault.
  it("a certificate for one vault is rejected by another", async function () {
    const { contract, token, members, recipient, governor } = await deployFixture();
    const ProofVerifiedRelease = await ethers.getContractFactory("ProofVerifiedRelease");
    const deployWithGenesis = async (genesis) => {
      const vault = await ProofVerifiedRelease.deploy(
        ACE_CHAIN_ID,
        genesis,
        DESTINATION,
        governor.address,
        ROTATION_DELAY,
        EPOCH,
        members.map((member) => [member.aceId, member.signer.address, member.stake]),
        QUORUM_BPS
      );
      await token.mint(await vault.getAddress(), 1_000_000n);
      return vault;
    };
    const twin = await deployWithGenesis(ACE_GENESIS_HASH);
    const otherGenesis = await deployWithGenesis("0x" + "9f".repeat(32));
    expect(await twin.vaultId()).to.not.equal(await contract.vaultId());
    expect(await contract.vaultId()).to.equal(
      ethers.keccak256(
        ethers.AbiCoder.defaultAbiCoder().encode(
          ["bytes32", "uint256", "uint256"],
          [
            ethers.id("ACE-PHASE-B-VAULT-ID-V1"),
            (await ethers.provider.getNetwork()).chainId,
            BigInt(await contract.getAddress()),
          ]
        )
      )
    );

    const { release, certificate, proof, proofIndex } = await buildRelease(
      contract,
      token,
      recipient
    );
    const attestations = packAttestations(
      await attest(contract, members.slice(0, 3), certificate)
    );
    await expect(
      twin.release(release, certificate, attestations, proof, proofIndex)
    ).to.be.revertedWithCustomError(twin, "UnknownValidator");
    await expect(
      otherGenesis.release(release, certificate, attestations, proof, proofIndex)
    ).to.be.revertedWithCustomError(otherGenesis, "UnknownValidator");
    await expect(
      contract.release(release, certificate, attestations, proof, proofIndex)
    ).to.emit(contract, "Released");
  });

  it("rejects a certificate for another epoch", async function () {
    const { contract, token, members, recipient } = await deployFixture();
    const { release, certificate, proof, proofIndex } = await buildRelease(
      contract,
      token,
      recipient,
      { certificate: { epoch: EPOCH + 1n } }
    );
    const attestations = packAttestations(
      await attest(contract, members.slice(0, 3), certificate)
    );
    await expect(
      contract.release(release, certificate, attestations, proof, proofIndex)
    ).to.be.revertedWithCustomError(contract, "BadEpoch");
  });

  it("rejects a zero-amount release", async function () {
    const { contract, token, members, recipient } = await deployFixture();
    const { release, certificate, proof, proofIndex } = await buildRelease(
      contract,
      token,
      recipient,
      { release: { amount: 0n } }
    );
    const attestations = packAttestations(
      await attest(contract, members.slice(0, 3), certificate)
    );
    await expect(
      contract.release(release, certificate, attestations, proof, proofIndex)
    ).to.be.revertedWithCustomError(contract, "ZeroAmount");
  });

  describe("committee rotation", function () {
    async function nextCommittee(signers) {
      return signers.slice(6, 9).map((signer, index) => [
        aceId(0xc1 + index),
        signer.address,
        STAKE,
      ]);
    }

    async function advance(seconds) {
      await ethers.provider.send("evm_increaseTime", [Number(seconds)]);
      await ethers.provider.send("evm_mine", []);
    }

    it("only lets the governor schedule, and only into a later epoch", async function () {
      const { contract, signers } = await deployFixture();
      const committee = await nextCommittee(signers);

      await expect(
        contract
          .connect(signers[7])
          .scheduleValidatorSetUpdate(EPOCH + 1n, committee, QUORUM_BPS)
      ).to.be.revertedWithCustomError(contract, "NotGovernor");

      await expect(
        contract.scheduleValidatorSetUpdate(EPOCH, committee, QUORUM_BPS)
      ).to.be.revertedWithCustomError(contract, "BadEpoch");

      await expect(
        contract.scheduleValidatorSetUpdate(EPOCH + 1n, committee, QUORUM_BPS)
      ).to.emit(contract, "ValidatorSetUpdateScheduled");
      expect(await contract.pendingValidatorCount()).to.equal(3n);
    });

    it("holds the rotation until the timelock elapses, and can be cancelled", async function () {
      const { contract, signers } = await deployFixture();
      const committee = await nextCommittee(signers);

      await expect(contract.applyValidatorSetUpdate()).to.be.revertedWithCustomError(
        contract,
        "NoPendingUpdate"
      );

      await contract.scheduleValidatorSetUpdate(EPOCH + 1n, committee, QUORUM_BPS);
      await expect(contract.applyValidatorSetUpdate()).to.be.revertedWithCustomError(
        contract,
        "TimelockPending"
      );

      await expect(contract.cancelValidatorSetUpdate()).to.emit(
        contract,
        "ValidatorSetUpdateCancelled"
      );
      await advance(ROTATION_DELAY + 1n);
      await expect(contract.applyValidatorSetUpdate()).to.be.revertedWithCustomError(
        contract,
        "NoPendingUpdate"
      );
      expect(await contract.epoch()).to.equal(EPOCH);
    });

    it("retires the old committee's attestations once the epoch advances", async function () {
      const { contract, token, members, recipient, signers } =
        await deployFixture();
      const { release, certificate, proof, proofIndex } = await buildRelease(
        contract,
        token,
        recipient
      );
      // Attested by the outgoing committee, before the rotation lands.
      const stale = packAttestations(
        await attest(contract, members.slice(0, 3), certificate)
      );

      const successors = signers.slice(6, 9).map((signer, index) => ({
        signer,
        aceId: aceId(0xc1 + index),
        stake: STAKE,
      }));
      await contract.scheduleValidatorSetUpdate(
        EPOCH + 1n,
        successors.map((member) => [member.aceId, member.signer.address, member.stake]),
        QUORUM_BPS
      );
      await advance(ROTATION_DELAY + 1n);
      await expect(contract.applyValidatorSetUpdate()).to.emit(
        contract,
        "ValidatorSetInstalled"
      );

      expect(await contract.epoch()).to.equal(EPOCH + 1n);
      expect(await contract.validatorCount()).to.equal(3n);
      expect(await contract.totalStake()).to.equal(STAKE * 3n);
      // The retired committee is no longer registered at all.
      expect(await contract.validatorSlot(members[0].aceId)).to.equal(0n);

      // The old certificate names the old epoch, and re-labelling it to the
      // new epoch changes the digest the old committee signed.
      await expect(
        contract.release(release, certificate, stale, proof, proofIndex)
      ).to.be.revertedWithCustomError(contract, "BadEpoch");
      const relabelled = { ...certificate, epoch: EPOCH + 1n };
      await expect(
        contract.release(release, relabelled, stale, proof, proofIndex)
      ).to.be.revertedWithCustomError(contract, "UnknownValidator");

      // The incoming committee attests the same statement under the new epoch.
      // Three equal stakes, so ACE's strict two-thirds rule needs all of them.
      const fresh = packAttestations(
        await attest(contract, successors, relabelled)
      );
      await expect(
        contract.release(release, relabelled, fresh, proof, proofIndex)
      ).to.emit(contract, "Released");
    });
  });
});

// The block above pins the encoding against constants transcribed from Rust.
// This block goes one step further: it consumes the fixture that
// ace-defi-relayer/tests/phase_b_solidity_parity.rs generates, so the
// attestations verified here are ones the Rust signer actually produced over a
// multi-level tree, not hand-copied vectors.
describe("ProofVerifiedRelease (generated Rust fixture)", function () {
  const fixture = require("./fixtures/phase_b_parity.json");
  const AMOUNT = BigInt(fixture.amount);

  // Rust signs for the vault this dedicated deployer creates first (nonce 0) on Hardhat's chain 31337, so the
  // fixture's `vaultId` is fixed.
  const PARITY_DEPLOYER_KEY = "0x" + "ac".repeat(32);

  async function deployOnce() {
    const [governor] = await ethers.getSigners();
    const deployer = new ethers.Wallet(PARITY_DEPLOYER_KEY, ethers.provider);
    await ethers.provider.send("hardhat_setBalance", [deployer.address, "0x3635c9adc5dea00000"]);
    const ProofVerifiedRelease = await ethers.getContractFactory(
      "ProofVerifiedRelease",
      deployer
    );
    const contract = await ProofVerifiedRelease.deploy(
      fixture.aceChainId,
      fixture.aceGenesisHash,
      fixture.destination,
      governor.address,
      0,
      fixture.epoch,
      fixture.validators.map((validator) => [
        validator.aceId,
        validator.attestor,
        validator.stake,
      ]),
      fixture.quorumThresholdBps
    );
    const MockERC20 = await ethers.getContractFactory("MockERC20");
    const token = await MockERC20.deploy("Mock USDT", "USDT", 6);
    await token.mint(await contract.getAddress(), AMOUNT * 10n);
    return { contract, token };
  }

  const deploy = () => loadFixture(deployOnce);

  // Quorum needs signed stake strictly above the threshold, so 10000 bps can never be met.
  it("rejects a 10000 bps quorum", async function () {
    const [governor] = await ethers.getSigners();
    const ProofVerifiedRelease = await ethers.getContractFactory("ProofVerifiedRelease");
    await expect(
      ProofVerifiedRelease.deploy(
        fixture.aceChainId,
        fixture.aceGenesisHash,
        fixture.destination,
        governor.address,
        0,
        fixture.epoch,
        fixture.validators.map((validator) => [validator.aceId, validator.attestor, validator.stake]),
        10_000
      )
    ).to.be.revertedWith("bad threshold");
  });

  it("reproduces the generated destination, digest and every leaf", async function () {
    const { contract } = await deploy();
    expect(await contract.destinationDomain()).to.equal(
      fixture.destinationDomain
    );
    expect(await contract.vaultId()).to.equal(fixture.vaultId);
    expect(
      await contract.headerDigest(
        fixture.epoch,
        fixture.height,
        fixture.blockHash,
        fixture.stateRoot,
        fixture.withdrawalsRoot,
        fixture.aceTimestampMs
      )
    ).to.equal(fixture.headerDigest);

    for (let i = 0; i < fixture.withdrawals.length; i++) {
      const withdrawal = fixture.withdrawals[i];
      expect(
        await contract.withdrawalLeaf(
          withdrawal.withdrawalId,
          fixture.token,
          withdrawal.recipient,
          AMOUNT
        )
      ).to.equal(fixture.leaves[i]);
    }
  });

  it("recovers the Rust attestations to the registered attesting keys", async function () {
    const { contract } = await deploy();
    const byId = new Map(
      fixture.validators.map((validator) => [
        validator.aceId,
        validator.attestor.toLowerCase(),
      ])
    );

    let previous = 0n;
    for (const attestation of fixture.release.attestations) {
      expect(
        await contract.attestationDigest(fixture.headerDigest, attestation.voter)
      ).to.equal(attestation.attestationDigest);

      const ethSigned = ethers.hashMessage(
        ethers.getBytes(attestation.attestationDigest)
      );
      expect(ethSigned).to.equal(attestation.ethSignedDigest);
      expect(
        ethers.recoverAddress(ethSigned, attestation.signature).toLowerCase()
      ).to.equal(byId.get(attestation.voter));

      expect(BigInt(attestation.voter) > previous).to.equal(true);
      previous = BigInt(attestation.voter);
    }
  });

  it("releases against the Rust-signed statement and two-level proof", async function () {
    const { contract, token } = await deploy();
    // The fixture's placeholder token is replaced by the deployed mock, so the
    // tree is rebuilt here; the committee, epoch and encoding still come from
    // Rust, and the attestations are re-signed with the same fixture keys.
    const tokenAddress = await token.getAddress();
    const leaves = [];
    for (const withdrawal of fixture.withdrawals) {
      leaves.push(
        await contract.withdrawalLeaf(
          withdrawal.withdrawalId,
          tokenAddress,
          withdrawal.recipient,
          AMOUNT
        )
      );
    }
    const parent = (a, b) => ethers.keccak256(ethers.concat([a, b]));
    const level1 = [parent(leaves[0], leaves[1]), parent(leaves[2], leaves[3])];
    const withdrawalsRoot = parent(level1[0], level1[1]);
    const index = fixture.release.index;
    const proof = [leaves[3], level1[0]];

    const release = {
      withdrawalId: fixture.release.withdrawalId,
      token: tokenAddress,
      recipient: fixture.release.recipient,
      amount: AMOUNT,
    };
    const certificate = {
      epoch: fixture.epoch,
      height: fixture.height,
      blockHash: fixture.blockHash,
      stateRoot: fixture.stateRoot,
      withdrawalsRoot,
      aceTimestampMs: fixture.aceTimestampMs,
    };
    const statement = await contract.headerDigest(
      certificate.epoch,
      certificate.height,
      certificate.blockHash,
      certificate.stateRoot,
      certificate.withdrawalsRoot,
      certificate.aceTimestampMs
    );

    const wallets = [1, 2, 3, 4].map(
      (seed) =>
        new ethers.Wallet(
          "0x" + seed.toString(16).padStart(2, "0").repeat(32)
        )
    );
    const byAttestor = new Map(
      fixture.validators.map((validator) => [
        validator.attestor.toLowerCase(),
        validator.aceId,
      ])
    );
    const attestations = await Promise.all(
      wallets.map(async (wallet) => {
        const voter = byAttestor.get(wallet.address.toLowerCase());
        return {
          voter,
          signature: await wallet.signMessage(
            ethers.getBytes(await contract.attestationDigest(statement, voter))
          ),
        };
      })
    );
    attestations.sort((a, b) => (BigInt(a.voter) < BigInt(b.voter) ? -1 : 1));
    const packed = ethers.concat(
      attestations.map((entry) => ethers.concat([entry.voter, entry.signature]))
    );

    await expect(
      contract.release(release, certificate, packed, proof, index)
    ).to.emit(contract, "Released");
    expect(await token.balanceOf(fixture.release.recipient)).to.equal(AMOUNT);
  });
});

const { expect } = require("chai");
const { ethers } = require("hardhat");
const { loadFixture } = require("@nomicfoundation/hardhat-network-helpers");
const { createHash } = require("crypto");
const ed25519 = require("@noble/ed25519");

ed25519.hashes.sha512 = (...messages) => {
  const hash = createHash("sha512");
  for (const message of messages) {
    hash.update(message);
  }
  return hash.digest();
};

async function deployEd25519ReleaseFactory() {
  const Ed25519 = await ethers.getContractFactory("Ed25519");
  const ed25519Lib = await Ed25519.deploy();
  await ed25519Lib.waitForDeployment();
  return ethers.getContractFactory("ProofVerifiedReleaseEd25519", {
    libraries: {
      Ed25519: await ed25519Lib.getAddress(),
    },
  });
}

describe("ProofVerifiedReleaseEd25519", function () {
  const ACE_CHAIN_ID = 42n;
  const ACE_GENESIS_HASH = "0x" + "9e".repeat(32);
  const ACE_TIMESTAMP_MS = 1_700_000_000_000n;
  const DESTINATION = "ethereum";
  const QUORUM_BPS = 6667n;
  const EPOCH = 5n;
  const ROTATION_DELAY = 2n * 24n * 60n * 60n;
  const STAKE = 25n;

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

  function packAttestations(attestations) {
    const sorted = [...attestations].sort((a, b) =>
      BigInt(a.voter) < BigInt(b.voter) ? -1 : 1
    );
    return ethers.concat(
      sorted.map((entry) => ethers.concat([entry.voter, entry.signature]))
    );
  }

  async function signAttestation(contract, member, certificate) {
    const statement = await digestOf(contract, certificate);
    const message = await contract.attestationDigest(statement, member.aceId);
    const digest = ethers.getBytes(message);
    const signature = await ed25519.sign(digest, member.privateKey);
    return { voter: member.aceId, signature };
  }

  async function attest(contract, members, certificate) {
    return Promise.all(
      members.map((member) => signAttestation(contract, member, certificate))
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
  async function statementFor(contract, certificate) {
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
          ACE_CHAIN_ID,
          ACE_GENESIS_HASH,
          await contract.destinationDomain(),
          await contract.vaultId(),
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
    const [governor, recipient] = await ethers.getSigners();
    const members = [1, 2, 3, 4].map((seed) => ({
      aceId: aceId(0xa0 + seed),
      privateKey: Uint8Array.from({ length: 32 }, (_, i) => seed),
      pubkey: ed25519.getPublicKey(Uint8Array.from({ length: 32 }, (_, i) => seed)),
      stake: stakes[seed - 1],
    }));
    const outsider = {
      aceId: aceId(0xbb),
      privateKey: Uint8Array.from({ length: 32 }, () => 0xbb),
      pubkey: ed25519.getPublicKey(Uint8Array.from({ length: 32 }, () => 0xbb)),
      stake: STAKE,
    };

    const MockERC20 = await ethers.getContractFactory("MockERC20");
    const token = await MockERC20.deploy("Mock USDT", "USDT", 6);

    const ProofVerifiedReleaseEd25519 = await deployEd25519ReleaseFactory();
    const contract = await ProofVerifiedReleaseEd25519.deploy(
      ACE_CHAIN_ID,
      ACE_GENESIS_HASH,
      DESTINATION,
      governor.address,
      ROTATION_DELAY,
      EPOCH,
      members.map((member) => [
        member.aceId,
        "0x" + Buffer.from(member.pubkey).toString("hex"),
        member.stake,
      ]),
      QUORUM_BPS
    );
    await token.mint(await contract.getAddress(), 1_000_000n);

    return { contract, token, members, outsider, recipient, governor };
  }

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

    expect(await contract.destinationDomain()).to.equal(PARITY.destinationDomain);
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

    await expect(
      contract.release(release, certificate, attestations, proof, proofIndex)
    ).to.be.revertedWithCustomError(contract, "AlreadyReleased");
  });

  it("weights the quorum by ACE stake, not by signature count", async function () {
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

    const majorityByCount = packAttestations(
      await attest(contract, members.slice(1), certificate)
    );
    await expect(
      contract.release(release, certificate, majorityByCount, proof, proofIndex)
    ).to.be.revertedWithCustomError(contract, "BadQuorum");

    const majorityByStake = packAttestations(
      await attest(contract, members.slice(0, 1), certificate)
    );
    await expect(
      contract.release(release, certificate, majorityByStake, proof, proofIndex)
    ).to.emit(contract, "Released");
  });

  it("refuses to install a small-order validator key", async function () {
    const [governor] = await ethers.getSigners();
    const Factory = await deployEd25519ReleaseFactory();
    for (const key of [
      "0x01" + "00".repeat(31),
      "0x" + "00".repeat(31) + "80",
      "0xec" + "ff".repeat(30) + "7f",
      "0x26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    ]) {
      await expect(
        Factory.deploy(
          ACE_CHAIN_ID,
          ACE_GENESIS_HASH,
          DESTINATION,
          governor.address,
          ROTATION_DELAY,
          EPOCH,
          [[aceId(0xa1), key, STAKE]],
          QUORUM_BPS
        )
      ).to.be.revertedWith("bad validator");
    }
  });

  it("rejects unknown voters and bad signatures", async function () {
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

    const relabelled = packAttestations([
      { voter: members[1].aceId, signature: one.signature },
    ]);
    await expect(
      contract.release(release, certificate, relabelled, proof, proofIndex)
    ).to.be.revertedWithCustomError(contract, "BadSignature");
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

    const tampered = { ...release, amount: release.amount + 1n };
    await expect(
      contract.release(tampered, certificate, attestations, proof, proofIndex)
    ).to.be.revertedWithCustomError(contract, "BadProof");
  });
});

describe("ProofVerifiedReleaseEd25519 (generated Rust fixture)", function () {
  const fixture = require("./fixtures/phase_b_ed25519_parity.json");
  const AMOUNT = BigInt(fixture.amount);

  // Rust signs for the vault this dedicated deployer creates first (nonce 0) on Hardhat's chain 31337, so the
  // fixture's `vaultId` is fixed.
  const PARITY_DEPLOYER_KEY = "0x" + "ad".repeat(32);

  async function deployOnce() {
    const [governor] = await ethers.getSigners();
    const deployer = new ethers.Wallet(PARITY_DEPLOYER_KEY, ethers.provider);
    await ethers.provider.send("hardhat_setBalance", [deployer.address, "0x3635c9adc5dea00000"]);
    const ProofVerifiedReleaseEd25519 = (await deployEd25519ReleaseFactory()).connect(deployer);
    const contract = await ProofVerifiedReleaseEd25519.deploy(
      fixture.aceChainId,
      fixture.aceGenesisHash,
      fixture.destination,
      governor.address,
      0,
      fixture.epoch,
      fixture.validators.map((validator) => [
        validator.aceId,
        validator.ed25519Pubkey,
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
    const ProofVerifiedReleaseEd25519 = await deployEd25519ReleaseFactory();
    await expect(
      ProofVerifiedReleaseEd25519.deploy(
        fixture.aceChainId,
        fixture.aceGenesisHash,
        fixture.destination,
        governor.address,
        0,
        fixture.epoch,
        fixture.validators.map((validator) => [validator.aceId, validator.ed25519Pubkey, validator.stake]),
        10_000
      )
    ).to.be.revertedWith("bad threshold");
  });

  it("reproduces the generated destination, digest and every leaf", async function () {
    const { contract } = await deploy();
    expect(await contract.destinationDomain()).to.equal(fixture.destinationDomain);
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

  it("releases against the Rust-signed statement and two-level proof", async function () {
    const { contract, token } = await deploy();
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

    const byPubkey = new Map(
      fixture.validators.map((validator) => [
        validator.ed25519Pubkey.toLowerCase(),
        validator.aceId,
      ])
    );
    const attestations = await Promise.all(
      [1, 2, 3, 4].map(async (seed) => {
        const privateKey = Uint8Array.from({ length: 32 }, () => seed);
        const pubkey =
          "0x" + Buffer.from(ed25519.getPublicKey(privateKey)).toString("hex");
        const voter = byPubkey.get(pubkey.toLowerCase());
        const digest = ethers.getBytes(
          await contract.attestationDigest(statement, voter)
        );
        const signature = await ed25519.sign(digest, privateKey);
        return { voter, signature };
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

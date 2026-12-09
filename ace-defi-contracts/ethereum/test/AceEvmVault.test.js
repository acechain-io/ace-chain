const { expect } = require("chai");
const { ethers, artifacts } = require("hardhat");
const { time } = require("@nomicfoundation/hardhat-network-helpers");

describe("AceEvmVault", function () {
  const ACE_CHAIN_ID = 42n;
  const ACE_GENESIS_HASH = ethers.hexlify(ethers.zeroPadValue("0x9e", 32));
  const DESTINATION = "ethereum";
  const QUORUM_BPS = 6667n;
  const EPOCH = 5n;
  const ROTATION_DELAY = 2n * 24n * 60n * 60n;
  const HATCH_DELAY = 3600n;
  const UNBOND_DELAY = 7200n;
  const ESCAPE_DELAY = 24n * 60n * 60n;
  const STAKE = 25n;

  const aceId = (index) => "0x" + index.toString(16).padStart(2, "0").repeat(32);

  const DEPOSIT_TREE_DEPTH = 160;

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

  function depositZeroHashes() {
    const zeros = [ethers.ZeroHash];
    for (let i = 0; i < DEPOSIT_TREE_DEPTH; i++) {
      zeros.push(ethers.keccak256(ethers.concat([zeros[i], zeros[i]])));
    }
    return zeros;
  }

  function emptyDepositProof(zeros) {
    return zeros.slice(0, DEPOSIT_TREE_DEPTH);
  }

  function depositSmtIndex(depositId) {
    return BigInt(depositId) >> 96n;
  }

  function packAttestations(attestations) {
    const sorted = [...attestations].sort((a, b) =>
      BigInt(a.voter) < BigInt(b.voter) ? -1 : 1
    );
    return ethers.concat(
      sorted.map((entry) => ethers.concat([entry.voter, entry.signature]))
    );
  }

  async function deployFixture(nativeScale = 1n) {
    const [governor, user, other, recipient] = await ethers.getSigners();
    const members = [];
    for (let i = 1; i <= 4; i++) {
      members.push({
        aceId: aceId(0xa0 + i),
        signer: ethers.Wallet.createRandom().connect(ethers.provider),
        stake: STAKE,
      });
    }
    const AceEvmVault = await ethers.getContractFactory("AceEvmVault");
    const vault = await AceEvmVault.deploy(
      ACE_CHAIN_ID,
      ACE_GENESIS_HASH,
      DESTINATION,
      governor.address,
      ROTATION_DELAY,
      EPOCH,
      members.map((m) => ({
        aceId: m.aceId,
        attestor: m.signer.address,
        stake: m.stake,
      })),
      QUORUM_BPS,
      HATCH_DELAY,
      UNBOND_DELAY,
      ESCAPE_DELAY,
      nativeScale
    );
    const MockERC20 = await ethers.getContractFactory("MockERC20");
    const usdt = await MockERC20.deploy("Tether USD", "USDT", 6);
    await vault.connect(governor).setTokenScale(await usdt.getAddress(), 1n);
    await usdt.mint(user.address, 1_000_000n);
    await usdt.connect(user).approve(await vault.getAddress(), 1_000_000n);
    return { governor, user, other, recipient, vault, usdt, members };
  }

  async function attest(vault, members, certificate) {
    const statement = await vault.headerDigest(
      certificate.epoch,
      certificate.height,
      certificate.blockHash,
      certificate.stateRoot,
      certificate.withdrawalsRoot,
      certificate.depositsRoot,
      certificate.aceTimestampMs
    );
    return Promise.all(
      members.map(async (member) => ({
        voter: member.aceId,
        signature: await member.signer.signMessage(
          ethers.getBytes(await vault.attestationDigest(statement, member.aceId))
        ),
      }))
    );
  }

  /** ACE block header preimage (`BlockHeader::hash`) with the given slot and block time in Unix ms. */
  function aceHeader(slot, timestampMs) {
    const le = (value, bytes) =>
      ethers.toBeHex(value, bytes).slice(2).match(/../g).reverse().join("");
    return (
      ethers.hexlify(ethers.toUtf8Bytes("ACE-BLOCK-V1")) +
      le(slot, 8) +
      "77".repeat(32 * 6) +
      le(timestampMs, 8) +
      le(1n, 4) +
      le(0n, 4) +
      "00".repeat(32) +
      "00".repeat(32)
    );
  }

  /** Certificate whose attested block hash commits to an ACE header; its time defaults to the current block time. */
  async function signedCert(vault, members, overrides = {}) {
    const zeros = depositZeroHashes();
    const height = overrides.height ?? 1n;
    const aceTimestampMs = overrides.aceTimeMs ?? BigInt(await time.latest()) * 1000n;
    const header = aceHeader(height, aceTimestampMs);
    const certificate = {
      epoch: EPOCH,
      height,
      blockHash: overrides.blockHash ?? ethers.sha256(header),
      stateRoot: overrides.stateRoot ?? ethers.hexlify(ethers.zeroPadValue("0x22", 32)),
      withdrawalsRoot:
        overrides.withdrawalsRoot ?? ethers.hexlify(ethers.zeroPadValue("0x33", 32)),
      depositsRoot: overrides.depositsRoot ?? zeros[DEPOSIT_TREE_DEPTH],
      aceTimestampMs,
    };
    const attestations = packAttestations(
      await attest(vault, members.slice(0, 3), certificate)
    );
    return { certificate, attestations, header };
  }

  it("locks ETH and ERC-20 with hatch timers and unique deposit ids", async function () {
    const { user, vault, usdt } = await deployFixture();
    const intent = ethers.hexlify(ethers.randomBytes(32));
    const aceRecipient = ethers.hexlify(ethers.randomBytes(32));

    const trxId = await vault
      .connect(user)
      .depositEth.staticCall(intent, aceRecipient, { value: 1_000n });
    await expect(
      vault.connect(user).depositEth(intent, aceRecipient, { value: 1_000n })
    ).to.emit(vault, "Deposit");
    const deposit = await vault.deposits(trxId);
    expect(deposit.depositor).to.equal(user.address);
    expect(deposit.token).to.equal(ethers.ZeroAddress);
    expect(deposit.amount).to.equal(1_000n);

    const tokenId = await vault
      .connect(user)
      .depositErc20.staticCall(
        await usdt.getAddress(),
        500n,
        intent,
        aceRecipient
      );
    await vault
      .connect(user)
      .depositErc20(await usdt.getAddress(), 500n, intent, aceRecipient);
    expect(trxId).to.not.equal(tokenId);
    expect((await vault.deposits(trxId)).status).to.equal(1n);
    expect((await vault.deposits(tokenId)).token).to.equal(await usdt.getAddress());

    const expected = await vault.computeDepositId(
      intent,
      (await ethers.provider.getNetwork()).chainId,
      await vault.getAddress(),
      0n,
      user.address,
      ethers.ZeroAddress,
      1_000n,
      aceRecipient
    );
    expect(trxId).to.equal(expected);
    const encoded = ethers.AbiCoder.defaultAbiCoder().encode(
      [
        "string",
        "bytes32",
        "uint256",
        "address",
        "uint256",
        "address",
        "address",
        "uint256",
        "bytes32",
      ],
      [
        "ACE_DEFI_DEPOSIT_V1",
        intent,
        (await ethers.provider.getNetwork()).chainId,
        await vault.getAddress(),
        0n,
        user.address,
        ethers.ZeroAddress,
        1_000n,
        aceRecipient,
      ]
    );
    expect(trxId).to.equal(ethers.keccak256(encoded));
  });

  it("allows hatch reclaim before pool and refuses it after pool", async function () {
    const { user, vault } = await deployFixture();
    const intent = ethers.hexlify(ethers.randomBytes(32));
    const aceRecipient = ethers.hexlify(ethers.randomBytes(32));
    const depositId = await vault
      .connect(user)
      .depositEth.staticCall(intent, aceRecipient, { value: 2_000n });
    await vault.connect(user).depositEth(intent, aceRecipient, { value: 2_000n });

    await expect(vault.connect(user).reclaim(depositId)).to.be.revertedWithCustomError(
      vault,
      "HatchOpen"
    );
    await time.increase(HATCH_DELAY);
    const vaultAddr = await vault.getAddress();
    const vaultBefore = await ethers.provider.getBalance(vaultAddr);
    await vault.connect(user).reclaim(depositId);
    const vaultAfter = await ethers.provider.getBalance(vaultAddr);
    expect(vaultBefore - vaultAfter).to.equal(2_000n);
    expect((await vault.deposits(depositId)).status).to.equal(3n);
  });

  it("pools before hatch expiry and then forbids reclaim", async function () {
    const { user, other, vault } = await deployFixture();
    const intent = ethers.hexlify(ethers.randomBytes(32));
    const aceRecipient = ethers.hexlify(ethers.randomBytes(32));
    const depositId = await vault
      .connect(user)
      .depositEth.staticCall(intent, aceRecipient, { value: 3_000n });
    await vault.connect(user).depositEth(intent, aceRecipient, { value: 3_000n });
    await vault.connect(other).pool(depositId);
    expect((await vault.deposits(depositId)).status).to.equal(2n);
    await time.increase(HATCH_DELAY);
    await expect(vault.connect(user).reclaim(depositId)).to.be.revertedWithCustomError(
      vault,
      "NotPending"
    );
  });

  it("unbonds a pooled deposit that was never marked minted", async function () {
    const { user, vault, members } = await deployFixture();
    const intent = ethers.hexlify(ethers.randomBytes(32));
    const aceRecipient = ethers.hexlify(ethers.randomBytes(32));
    const depositId = await vault
      .connect(user)
      .depositEth.staticCall(intent, aceRecipient, { value: 4_000n });
    await vault.connect(user).depositEth(intent, aceRecipient, { value: 4_000n });
    await vault.pool(depositId);
    const dummy = {
      epoch: EPOCH,
      height: 1n,
      blockHash: ethers.ZeroHash,
      stateRoot: ethers.ZeroHash,
      withdrawalsRoot: ethers.ZeroHash,
      depositsRoot: ethers.ZeroHash,
      aceTimestampMs: 1_700_000_000_000n,
    };
    await expect(
      vault.connect(user).unbond(depositId, [], dummy, "0x", "0x")
    ).to.be.revertedWithCustomError(vault, "UnbondTooEarly");
    await time.increase(UNBOND_DELAY);
    await expect(
      vault.connect(user).unbond(depositId, [], dummy, "0x", "0x")
    ).to.be.revertedWithCustomError(vault, "ZeroRoot");
    const { certificate, attestations, header } = await signedCert(vault, members);
    await vault
      .connect(user)
      .unbond(
        depositId,
        emptyDepositProof(depositZeroHashes()),
        certificate,
        attestations,
        header
      );
    expect((await vault.deposits(depositId)).status).to.equal(4n);
  });

  // An exclusion proof under an attested root was enough, so a certificate from before ACE minted the
  // deposit could refund it while the mint still went through. The refund must show an ACE block past the mint
  // deadline, after which ACE refuses the mint.
  it("refuses unbond until an attested ACE block is past the mint deadline", async function () {
    const { user, vault, members } = await deployFixture();
    const intent = ethers.hexlify(ethers.randomBytes(32));
    const aceRecipient = ethers.hexlify(ethers.randomBytes(32));
    const depositId = await vault
      .connect(user)
      .depositEth.staticCall(intent, aceRecipient, { value: 4_500n });
    await vault.connect(user).depositEth(intent, aceRecipient, { value: 4_500n });
    await vault.pool(depositId);
    const deadline = await vault.mintDeadline(depositId);
    expect(deadline).to.equal((await vault.deposits(depositId)).pooledAt + UNBOND_DELAY / 2n);
    await time.increase(UNBOND_DELAY);
    const emptyProof = emptyDepositProof(depositZeroHashes());

    const early = await signedCert(vault, members, { height: 10n, aceTimeMs: deadline * 1000n + 999n });
    await expect(
      vault.connect(user).unbond(depositId, emptyProof, early.certificate, early.attestations, early.header)
    ).to.be.revertedWithCustomError(vault, "MintWindowOpen");

    const late = await signedCert(vault, members, { height: 11n, aceTimeMs: (deadline + 1n) * 1000n });
    const forged = aceHeader(11n, (deadline + 1n) * 1000n + 1n);
    await expect(
      vault.connect(user).unbond(depositId, emptyProof, late.certificate, late.attestations, forged)
    ).to.be.revertedWithCustomError(vault, "BadHeader");
    await vault
      .connect(user)
      .unbond(depositId, emptyProof, late.certificate, late.attestations, late.header);
    expect((await vault.deposits(depositId)).status).to.equal(4n);
  });

  it("closes unbond after markMinted against the committed deposits root", async function () {
    const { user, vault, members } = await deployFixture();
    const intent = ethers.hexlify(ethers.randomBytes(32));
    const aceRecipient = ethers.hexlify(ethers.randomBytes(32));
    const depositId = await vault
      .connect(user)
      .depositEth.staticCall(intent, aceRecipient, { value: 5_000n });
    await vault.connect(user).depositEth(intent, aceRecipient, { value: 5_000n });
    await vault.pool(depositId);

    const leaf = await vault.depositLeaf(
      depositId,
      ethers.ZeroAddress,
      user.address,
      5_000n,
      aceRecipient
    );
    const zeros = depositZeroHashes();
    const proof = emptyDepositProof(zeros);
    const depositsRoot = merkleRoot(leaf, proof, depositSmtIndex(depositId));
    const certificate = {
      epoch: EPOCH,
      height: 99n,
      blockHash: ethers.hexlify(ethers.zeroPadValue("0x11", 32)),
      stateRoot: ethers.hexlify(ethers.zeroPadValue("0x22", 32)),
      withdrawalsRoot: ethers.hexlify(ethers.zeroPadValue("0x33", 32)),
      depositsRoot,
      aceTimestampMs: 1_700_000_000_000n,
    };
    const attestations = packAttestations(
      await attest(vault, members.slice(0, 3), certificate)
    );
    await vault.commit(certificate, attestations);
    await vault.markMinted(depositId, proof);
    await time.increase(UNBOND_DELAY);
    const later = await signedCert(vault, members, {
      height: 100n,
      depositsRoot,
    });
    await expect(
      vault.connect(user).unbond(depositId, proof, later.certificate, later.attestations, later.header)
    ).to.be.revertedWithCustomError(vault, "AlreadyMinted");
  });

  it("refuses unbond for a deposit already in the committed mint root, even with a garbage proof", async function () {
    const { user, vault, members } = await deployFixture();
    const intent = ethers.hexlify(ethers.randomBytes(32));
    const aceRecipient = ethers.hexlify(ethers.randomBytes(32));
    const depositId = await vault
      .connect(user)
      .depositEth.staticCall(intent, aceRecipient, { value: 5_500n });
    await vault.connect(user).depositEth(intent, aceRecipient, { value: 5_500n });
    await vault.pool(depositId);

    const leaf = await vault.depositLeaf(
      depositId,
      ethers.ZeroAddress,
      user.address,
      5_500n,
      aceRecipient
    );
    const zeros = depositZeroHashes();
    const inclusion = emptyDepositProof(zeros);
    const depositsRoot = merkleRoot(leaf, inclusion, depositSmtIndex(depositId));
    const certificate = {
      epoch: EPOCH,
      height: 40n,
      blockHash: ethers.hexlify(ethers.zeroPadValue("0x41", 32)),
      stateRoot: ethers.hexlify(ethers.zeroPadValue("0x42", 32)),
      withdrawalsRoot: ethers.hexlify(ethers.zeroPadValue("0x43", 32)),
      depositsRoot,
      aceTimestampMs: 1_700_000_000_000n,
    };
    await vault.commit(
      certificate,
      packAttestations(await attest(vault, members.slice(0, 3), certificate))
    );
    await time.increase(UNBOND_DELAY);
    const garbage = inclusion.map(() => ethers.hexlify(ethers.randomBytes(32)));
    const later = await signedCert(vault, members, {
      height: 41n,
      depositsRoot,
    });
    await expect(
      vault.connect(user).unbond(depositId, garbage, later.certificate, later.attestations, later.header)
    ).to.be.revertedWithCustomError(vault, "BadProof");
    await expect(
      vault.connect(user).unbond(depositId, inclusion, later.certificate, later.attestations, later.header)
    ).to.be.revertedWithCustomError(vault, "AlreadyMinted");
    expect((await vault.deposits(depositId)).status).to.equal(2n);
  });

  it("unbonds a pooled deposit excluded from the last committed deposits root", async function () {
    const { user, vault, members } = await deployFixture();
    const intent = ethers.hexlify(ethers.randomBytes(32));
    const aceRecipient = ethers.hexlify(ethers.randomBytes(32));
    const depositId = await vault
      .connect(user)
      .depositEth.staticCall(intent, aceRecipient, { value: 6_000n });
    await vault.connect(user).depositEth(intent, aceRecipient, { value: 6_000n });
    await vault.pool(depositId);

    const zeros = depositZeroHashes();
    const emptyProof = emptyDepositProof(zeros);
    const certificate = {
      epoch: EPOCH,
      height: 41n,
      blockHash: ethers.hexlify(ethers.zeroPadValue("0x51", 32)),
      stateRoot: ethers.hexlify(ethers.zeroPadValue("0x52", 32)),
      withdrawalsRoot: ethers.hexlify(ethers.zeroPadValue("0x53", 32)),
      depositsRoot: zeros[DEPOSIT_TREE_DEPTH],
      aceTimestampMs: 1_700_000_000_000n,
    };
    await vault.commit(
      certificate,
      packAttestations(await attest(vault, members.slice(0, 3), certificate))
    );
    await time.increase(UNBOND_DELAY);
    await expect(
      vault.connect(user).unbond(
        depositId,
        emptyProof,
        certificate,
        packAttestations(await attest(vault, members.slice(0, 3), certificate)),
        "0x"
      )
    ).to.be.revertedWithCustomError(vault, "BadHeader");
    const later = await signedCert(vault, members, {
      height: 42n,
      depositsRoot: zeros[DEPOSIT_TREE_DEPTH],
    });
    await vault
      .connect(user)
      .unbond(depositId, emptyProof, later.certificate, later.attestations, later.header);
    expect((await vault.deposits(depositId)).status).to.equal(4n);
  });

  // Unbond refused a certificate at the committed height, so anyone could commit the
  // depositor's own certificate first and make the unbond revert. An equal height is the committed root itself.
  it("unbonds with a certificate someone committed first", async function () {
    const { user, vault, members } = await deployFixture();
    const intent = ethers.hexlify(ethers.randomBytes(32));
    const aceRecipient = ethers.hexlify(ethers.randomBytes(32));
    const depositId = await vault
      .connect(user)
      .depositEth.staticCall(intent, aceRecipient, { value: 6_200n });
    await vault.connect(user).depositEth(intent, aceRecipient, { value: 6_200n });
    await vault.pool(depositId);
    await time.increase(UNBOND_DELAY);
    const { certificate, attestations, header } = await signedCert(vault, members, { height: 45n });
    await vault.commit(certificate, attestations);
    const emptyProof = emptyDepositProof(depositZeroHashes());
    await vault.connect(user).unbond(depositId, emptyProof, certificate, attestations, header);
    expect((await vault.deposits(depositId)).status).to.equal(4n);
  });

  it("refuses live unbond against a newer cert that includes a later mint", async function () {
    const { user, vault, members } = await deployFixture();
    const intent = ethers.hexlify(ethers.randomBytes(32));
    const aceRecipient = ethers.hexlify(ethers.randomBytes(32));
    const depositId = await vault
      .connect(user)
      .depositEth.staticCall(intent, aceRecipient, { value: 6_500n });
    await vault.connect(user).depositEth(intent, aceRecipient, { value: 6_500n });
    await vault.pool(depositId);

    const zeros = depositZeroHashes();
    const emptyProof = emptyDepositProof(zeros);
    const first = {
      epoch: EPOCH,
      height: 50n,
      blockHash: ethers.hexlify(ethers.zeroPadValue("0x91", 32)),
      stateRoot: ethers.hexlify(ethers.zeroPadValue("0x92", 32)),
      withdrawalsRoot: ethers.hexlify(ethers.zeroPadValue("0x93", 32)),
      depositsRoot: zeros[DEPOSIT_TREE_DEPTH],
      aceTimestampMs: 1_700_000_000_000n,
    };
    await vault.commit(
      first,
      packAttestations(await attest(vault, members.slice(0, 3), first))
    );
    const leaf = await vault.depositLeaf(
      depositId,
      ethers.ZeroAddress,
      user.address,
      6_500n,
      aceRecipient
    );
    const inclusion = emptyDepositProof(zeros);
    const mintedRoot = merkleRoot(leaf, inclusion, depositSmtIndex(depositId));
    await time.increase(UNBOND_DELAY);
    const later = await signedCert(vault, members, {
      height: 51n,
      depositsRoot: mintedRoot,
    });
    await expect(
      vault.connect(user).unbond(depositId, emptyProof, later.certificate, later.attestations, later.header)
    ).to.be.revertedWithCustomError(vault, "AlreadyMinted");
  });

  it("refuses frozen unbond without a live quorum", async function () {
    const { user, vault, members } = await deployFixture();
    const intent = ethers.hexlify(ethers.randomBytes(32));
    const aceRecipient = ethers.hexlify(ethers.randomBytes(32));
    const depositId = await vault
      .connect(user)
      .depositEth.staticCall(intent, aceRecipient, { value: 7_000n });
    await vault.connect(user).depositEth(intent, aceRecipient, { value: 7_000n });
    await vault.pool(depositId);
    const zeros = depositZeroHashes();
    const emptyProof = emptyDepositProof(zeros);
    const certificate = {
      epoch: EPOCH,
      height: 60n,
      blockHash: ethers.hexlify(ethers.zeroPadValue("0xa1", 32)),
      stateRoot: ethers.hexlify(ethers.zeroPadValue("0xa2", 32)),
      withdrawalsRoot: ethers.hexlify(ethers.zeroPadValue("0xa3", 32)),
      depositsRoot: zeros[DEPOSIT_TREE_DEPTH],
      aceTimestampMs: 1_700_000_000_000n,
    };
    await vault.commit(
      certificate,
      packAttestations(await attest(vault, members.slice(0, 3), certificate))
    );
    await time.increase(ESCAPE_DELAY);
    expect(await vault.frozen()).to.equal(true);
    await time.increase(UNBOND_DELAY);
    await expect(
      vault.connect(user).unbond(depositId, emptyProof, certificate, "0x", "0x")
    ).to.be.revertedWithCustomError(vault, "BadQuorum");
    const later = await signedCert(vault, members, {
      height: 61n,
      depositsRoot: zeros[DEPOSIT_TREE_DEPTH],
    });
    await vault.connect(user).unbond(depositId, emptyProof, later.certificate, later.attestations, later.header);
    expect((await vault.deposits(depositId)).status).to.equal(4n);
  });

  it("does not let the same certificate refresh lastCommitAt or postpone freeze", async function () {
    const { vault, members } = await deployFixture();
    const certificate = {
      epoch: EPOCH,
      height: 7n,
      blockHash: ethers.hexlify(ethers.zeroPadValue("0x61", 32)),
      stateRoot: ethers.hexlify(ethers.zeroPadValue("0x62", 32)),
      withdrawalsRoot: ethers.hexlify(ethers.zeroPadValue("0x63", 32)),
      depositsRoot: ethers.hexlify(ethers.zeroPadValue("0x64", 32)),
      aceTimestampMs: 1_700_000_000_000n,
    };
    const attestations = packAttestations(
      await attest(vault, members.slice(0, 3), certificate)
    );
    await vault.commit(certificate, attestations);
    const committedAt = await vault.lastCommitAt();
    await time.increase(60);
    await expect(vault.commit(certificate, attestations)).to.be.revertedWithCustomError(
      vault,
      "StaleCommit"
    );
    expect(await vault.lastCommitAt()).to.equal(committedAt);
    await time.increase(ESCAPE_DELAY - 60n);
    expect(await vault.frozen()).to.equal(true);
  });

  it("rejects an older certificate that would roll back the committed roots", async function () {
    const { vault, members } = await deployFixture();
    const newer = {
      epoch: EPOCH,
      height: 20n,
      blockHash: ethers.hexlify(ethers.zeroPadValue("0x71", 32)),
      stateRoot: ethers.hexlify(ethers.zeroPadValue("0x72", 32)),
      withdrawalsRoot: ethers.hexlify(ethers.zeroPadValue("0x73", 32)),
      depositsRoot: ethers.hexlify(ethers.zeroPadValue("0x74", 32)),
      aceTimestampMs: 1_700_000_000_000n,
    };
    const older = {
      epoch: EPOCH,
      height: 19n,
      blockHash: ethers.hexlify(ethers.zeroPadValue("0x81", 32)),
      stateRoot: ethers.hexlify(ethers.zeroPadValue("0x82", 32)),
      withdrawalsRoot: ethers.hexlify(ethers.zeroPadValue("0x83", 32)),
      depositsRoot: ethers.hexlify(ethers.zeroPadValue("0x84", 32)),
      aceTimestampMs: 1_700_000_000_000n,
    };
    await vault.commit(
      newer,
      packAttestations(await attest(vault, members.slice(0, 3), newer))
    );
    await expect(
      vault.commit(
        older,
        packAttestations(await attest(vault, members.slice(0, 3), older))
      )
    ).to.be.revertedWithCustomError(vault, "StaleCommit");
    expect(await vault.lastDepositsRoot()).to.equal(newer.depositsRoot);
    expect(await vault.lastWithdrawalsRoot()).to.equal(newer.withdrawalsRoot);
    expect(await vault.lastCommitHeight()).to.equal(20n);
  });

  it("releases native ETH after a stake-weighted commit/release", async function () {
    const { user, recipient, vault, members } = await deployFixture();
    const intent = ethers.hexlify(ethers.randomBytes(32));
    const aceRecipient = ethers.hexlify(ethers.randomBytes(32));
    const depositId = await vault
      .connect(user)
      .depositEth.staticCall(intent, aceRecipient, { value: 8_000n });
    await vault.connect(user).depositEth(intent, aceRecipient, { value: 8_000n });
    await vault.pool(depositId);

    const withdrawalId = ethers.hexlify(ethers.zeroPadValue("0xab", 32));
    const leaf = await vault.withdrawalLeaf(
      withdrawalId,
      ethers.ZeroAddress,
      recipient.address,
      8_000n
    );
    const sibling = ethers.hexlify(ethers.zeroPadValue("0x66", 32));
    const withdrawalsRoot = merkleRoot(leaf, [sibling], 0n);
    const certificate = {
      epoch: EPOCH,
      height: 100n,
      blockHash: ethers.hexlify(ethers.zeroPadValue("0x44", 32)),
      stateRoot: ethers.hexlify(ethers.zeroPadValue("0x55", 32)),
      withdrawalsRoot,
      depositsRoot: ethers.hexlify(ethers.zeroPadValue("0x77", 32)),
      aceTimestampMs: 1_700_000_000_000n,
    };
    const attestations = packAttestations(
      await attest(vault, members.slice(0, 3), certificate)
    );
    const before = await ethers.provider.getBalance(recipient.address);
    await vault.release(
      {
        withdrawalId,
        token: ethers.ZeroAddress,
        recipient: recipient.address,
        amount: 8_000n,
      },
      certificate,
      attestations,
      [sibling],
      0n
    );
    const after = await ethers.provider.getBalance(recipient.address);
    expect(after - before).to.equal(8_000n);
  });

  it("freezes new deposits after escapeDelay and pays from last commit", async function () {
    const { user, recipient, vault, members } = await deployFixture();
    const intent = ethers.hexlify(ethers.randomBytes(32));
    const aceRecipient = ethers.hexlify(ethers.randomBytes(32));
    const depositId = await vault
      .connect(user)
      .depositEth.staticCall(intent, aceRecipient, { value: 7_000n });
    await vault.connect(user).depositEth(intent, aceRecipient, { value: 7_000n });
    await vault.pool(depositId);

    const withdrawalId = ethers.hexlify(ethers.zeroPadValue("0xcd", 32));
    const leaf = await vault.withdrawalLeaf(
      withdrawalId,
      ethers.ZeroAddress,
      recipient.address,
      7_000n
    );
    const sibling = ethers.hexlify(ethers.zeroPadValue("0x88", 32));
    const withdrawalsRoot = merkleRoot(leaf, [sibling], 0n);
    const certificate = {
      epoch: EPOCH,
      height: 12n,
      blockHash: ethers.hexlify(ethers.zeroPadValue("0x10", 32)),
      stateRoot: ethers.hexlify(ethers.zeroPadValue("0x20", 32)),
      withdrawalsRoot,
      depositsRoot: ethers.hexlify(ethers.zeroPadValue("0x30", 32)),
      aceTimestampMs: 1_700_000_000_000n,
    };
    await vault.commit(
      certificate,
      packAttestations(await attest(vault, members.slice(0, 3), certificate))
    );

    await time.increase(ESCAPE_DELAY);
    expect(await vault.frozen()).to.equal(true);
    await expect(
      vault.connect(user).depositEth(intent, aceRecipient, { value: 1n })
    ).to.be.revertedWithCustomError(vault, "Escaped");
    await expect(
      vault.commit(
        certificate,
        packAttestations(await attest(vault, members.slice(0, 3), certificate))
      )
    ).to.be.revertedWithCustomError(vault, "Escaped");

    const before = await ethers.provider.getBalance(recipient.address);
    await vault.releaseFromLastCommit(
      {
        withdrawalId,
        token: ethers.ZeroAddress,
        recipient: recipient.address,
        amount: 7_000n,
      },
      [sibling],
      0n
    );
    const after = await ethers.provider.getBalance(recipient.address);
    expect(after - before).to.equal(7_000n);
  });

  it("records a live release certificate newer than the last commit as the last commit", async function () {
    // Every withdrawal the vault pays must be under its last committed root, so that once it freezes
    // ACE can refund the withdrawals outside that root without paying any of them twice.
    const { governor, recipient, vault, members } = await deployFixture();
    await governor.sendTransaction({ to: await vault.getAddress(), value: 10_000n });
    const release = (withdrawalId, amount) => ({
      withdrawalId: ethers.hexlify(ethers.zeroPadValue(withdrawalId, 32)),
      token: ethers.ZeroAddress,
      recipient: recipient.address,
      amount,
    });
    const first = release("0x01", 3_000n);
    const second = release("0x02", 4_000n);
    const firstLeaf = await vault.withdrawalLeaf(first.withdrawalId, first.token, first.recipient, first.amount);
    const secondLeaf = await vault.withdrawalLeaf(second.withdrawalId, second.token, second.recipient, second.amount);
    const withdrawalsRoot = merkleRoot(firstLeaf, [secondLeaf], 0n);
    const old = await signedCert(vault, members, { height: 5n });
    await vault.commit(old.certificate, old.attestations);

    const live = await signedCert(vault, members, { height: 9n, withdrawalsRoot });
    await expect(vault.release(first, live.certificate, live.attestations, [secondLeaf], 0n))
      .to.emit(vault, "Committed")
      .withArgs(EPOCH, 9n, withdrawalsRoot, live.certificate.depositsRoot);
    expect(await vault.lastCommitHeight()).to.equal(9n);
    expect(await vault.lastWithdrawalsRoot()).to.equal(withdrawalsRoot);

    // An older certificate pays without rolling the last commit back.
    const older = await signedCert(vault, members, { height: 7n, withdrawalsRoot });
    await expect(vault.release(second, older.certificate, older.attestations, [firstLeaf], 1n)).to.not.emit(
      vault,
      "Committed"
    );
    expect(await vault.lastCommitHeight()).to.equal(9n);

    await time.increase(ESCAPE_DELAY);
    expect(await vault.frozen()).to.equal(true);
    await expect(vault.releaseFromLastCommit(first, [secondLeaf], 0n)).to.be.revertedWithCustomError(
      vault,
      "AlreadyReleased"
    );
  });

  it("has no upgrade path: the runtime code has no DELEGATECALL, CALLCODE or SELFDESTRUCT", async function () {
    // The vault is not a proxy and cannot replace or destroy its own code.
    const artifact = await artifacts.readArtifact("AceEvmVault");
    const code = ethers.getBytes(artifact.deployedBytecode);
    const metadataLength = (code[code.length - 2] << 8) | code[code.length - 1];
    const end = code.length - 2 - metadataLength;
    const found = [];
    for (let pc = 0; pc < end; pc++) {
      const op = code[pc];
      if (op === 0xf2 || op === 0xf4 || op === 0xff) found.push(op.toString(16));
      if (op >= 0x60 && op <= 0x7f) pc += op - 0x5f;
    }
    expect(found).to.deep.equal([]);
  });

  it("locks native amounts above u64 and refunds sub-scale dust", async function () {
    const NATIVE_SCALE = 1_000_000_000n; // 18 decimals -> 9 on ACE
    const { user, vault } = await deployFixture(NATIVE_SCALE);
    const intent = ethers.hexlify(ethers.randomBytes(32));
    const aceRecipient = ethers.hexlify(ethers.randomBytes(32));
    const value = 2n ** 64n * 3n + 123_456_789n; // > u64::MAX, with dust
    const locked = value - (value % NATIVE_SCALE);
    await ethers.provider.send("hardhat_setBalance", [
      user.address,
      ethers.toQuantity(value * 2n),
    ]);

    const depositId = await vault
      .connect(user)
      .depositEth.staticCall(intent, aceRecipient, { value });
    await vault.connect(user).depositEth(intent, aceRecipient, { value });
    expect((await vault.deposits(depositId)).amount).to.equal(locked);
    expect(await ethers.provider.getBalance(await vault.getAddress())).to.equal(locked);

    await expect(
      vault.connect(user).depositEth(intent, aceRecipient, { value: NATIVE_SCALE - 1n })
    ).to.be.revertedWith("zero amount");
  });

  it("rescales tokens set once by governance and refunds dust", async function () {
    const TOKEN_SCALE = 1_000_000_000_000n; // 18-decimal stablecoin -> 6 on ACE
    const { governor, user, other, vault } = await deployFixture();
    const Mock = await ethers.getContractFactory("MockERC20");
    const token = await Mock.deploy("Binance-Peg USDT", "USDT", 18);
    const tokenAddress = await token.getAddress();
    const amount = 10n ** 30n + 777n; // 1e12 USDT, far above u64
    await token.mint(user.address, amount);
    await token.connect(user).approve(await vault.getAddress(), amount);

    expect(await vault.scaleOf(tokenAddress)).to.equal(0n);
    await expect(
      vault
        .connect(user)
        .depositErc20(tokenAddress, amount, ethers.id("not-enabled"), ethers.id("recipient"))
    ).to.be.revertedWith("token not enabled");

    await expect(
      vault.connect(other).setTokenScale(tokenAddress, TOKEN_SCALE)
    ).to.be.revertedWithCustomError(vault, "NotGovernor");
    await expect(
      vault.connect(governor).setTokenScale(tokenAddress, 3n)
    ).to.be.revertedWith("bad scale");
    await expect(
      vault.connect(governor).setTokenScale(ethers.ZeroAddress, TOKEN_SCALE)
    ).to.be.revertedWith("native scale is immutable");
    await expect(vault.connect(governor).setTokenScale(tokenAddress, TOKEN_SCALE))
      .to.emit(vault, "TokenScaleSet")
      .withArgs(tokenAddress, TOKEN_SCALE);
    await expect(
      vault.connect(governor).setTokenScale(tokenAddress, 10n)
    ).to.be.revertedWith("scale already set");
    expect(await vault.scaleOf(tokenAddress)).to.equal(TOKEN_SCALE);

    const intent = ethers.hexlify(ethers.randomBytes(32));
    const aceRecipient = ethers.hexlify(ethers.randomBytes(32));
    const depositId = await vault
      .connect(user)
      .depositErc20.staticCall(tokenAddress, amount, intent, aceRecipient);
    await vault.connect(user).depositErc20(tokenAddress, amount, intent, aceRecipient);
    expect((await vault.deposits(depositId)).amount).to.equal(10n ** 30n);
    expect(await token.balanceOf(await vault.getAddress())).to.equal(10n ** 30n);
    expect(await token.balanceOf(user.address)).to.equal(777n);
  });

  it("has no owner emergency withdraw surface", async function () {
    const { vault } = await deployFixture();
    expect(vault.interface.fragments.some((f) => f.name && f.name.toLowerCase().includes("emergency"))).to.equal(false);
  });

  it("matches Rust domain tags for destination and deposit/withdrawal leaves", async function () {
    const { vault, user } = await deployFixture();
    const dest = await vault.destinationDomainOf("ethereum");
    expect(dest).to.equal(
      ethers.keccak256(ethers.concat([ethers.toUtf8Bytes("ACE-PHASE-B-DESTINATION-V1"), ethers.toUtf8Bytes("ethereum")]))
    );
    const depositLeaf = await vault.depositLeaf(
      ethers.hexlify(ethers.zeroPadValue("0x01", 32)),
      ethers.ZeroAddress,
      user.address,
      100n,
      ethers.hexlify(ethers.zeroPadValue("0x04", 32))
    );
    expect(depositLeaf).to.match(/^0x[0-9a-f]{64}$/);
    const withdrawalLeaf = await vault.withdrawalLeaf(
      ethers.hexlify(ethers.zeroPadValue("0xab", 32)),
      ethers.ZeroAddress,
      user.address,
      1500000n
    );
    expect(withdrawalLeaf).to.match(/^0x[0-9a-f]{64}$/);
  });

  it("releases ERC-20 and refuses a zero deposits root", async function () {
    const { user, recipient, vault, usdt, members } = await deployFixture();
    const intent = ethers.hexlify(ethers.randomBytes(32));
    const aceRecipient = ethers.hexlify(ethers.randomBytes(32));
    const token = await usdt.getAddress();
    const depositId = await vault
      .connect(user)
      .depositErc20.staticCall(token, 400n, intent, aceRecipient);
    await vault.connect(user).depositErc20(token, 400n, intent, aceRecipient);
    await vault.pool(depositId);

    const withdrawalId = ethers.hexlify(ethers.zeroPadValue("0xee", 32));
    const leaf = await vault.withdrawalLeaf(
      withdrawalId,
      token,
      recipient.address,
      400n
    );
    const sibling = ethers.hexlify(ethers.zeroPadValue("0x12", 32));
    const withdrawalsRoot = merkleRoot(leaf, [sibling], 0n);
    const good = {
      epoch: EPOCH,
      height: 8n,
      blockHash: ethers.hexlify(ethers.zeroPadValue("0x21", 32)),
      stateRoot: ethers.hexlify(ethers.zeroPadValue("0x22", 32)),
      withdrawalsRoot,
      depositsRoot: ethers.hexlify(ethers.zeroPadValue("0x23", 32)),
      aceTimestampMs: 1_700_000_000_000n,
    };
    const zeroRoot = { ...good, depositsRoot: ethers.ZeroHash };
    await expect(
      vault.commit(
        zeroRoot,
        packAttestations(await attest(vault, members.slice(0, 3), zeroRoot))
      )
    ).to.be.revertedWithCustomError(vault, "ZeroRoot");

    await vault.release(
      {
        withdrawalId,
        token,
        recipient: recipient.address,
        amount: 400n,
      },
      good,
      packAttestations(await attest(vault, members.slice(0, 3), good)),
      [sibling],
      0n
    );
    expect(await usdt.balanceOf(recipient.address)).to.equal(400n);
  });

  it("lets a pending depositor reclaim after freeze without minting", async function () {
    const { user, vault } = await deployFixture();
    const intent = ethers.hexlify(ethers.randomBytes(32));
    const aceRecipient = ethers.hexlify(ethers.randomBytes(32));
    const depositId = await vault
      .connect(user)
      .depositEth.staticCall(intent, aceRecipient, { value: 2_500n });
    await vault.connect(user).depositEth(intent, aceRecipient, { value: 2_500n });
    await time.increase(ESCAPE_DELAY);
    expect(await vault.frozen()).to.equal(true);
    await expect(vault.pool(depositId)).to.be.revertedWithCustomError(
      vault,
      "Escaped"
    );
    await vault.connect(user).reclaim(depositId);
    expect((await vault.deposits(depositId)).status).to.equal(3n);
  });

  // The statement binds the ACE genesis and the vault instance, so one quorum
  // certificate commits on exactly one vault.
  it("a certificate for one vault is rejected by another", async function () {
    const { governor, vault, members } = await deployFixture();
    const committee = members.map((m) => ({ aceId: m.aceId, attestor: m.signer.address, stake: m.stake }));
    const AceEvmVault = await ethers.getContractFactory("AceEvmVault");
    const deployWithGenesis = (genesis) =>
      AceEvmVault.deploy(
        ACE_CHAIN_ID, genesis, DESTINATION, governor.address, ROTATION_DELAY, EPOCH,
        committee, QUORUM_BPS, HATCH_DELAY, UNBOND_DELAY, ESCAPE_DELAY, 1n
      );
    const twin = await deployWithGenesis(ACE_GENESIS_HASH);
    const otherGenesis = await deployWithGenesis(ethers.hexlify(ethers.zeroPadValue("0x9f", 32)));
    expect(await twin.vaultId()).to.not.equal(await vault.vaultId());
    expect(await vault.vaultId()).to.equal(
      ethers.keccak256(
        ethers.AbiCoder.defaultAbiCoder().encode(
          ["bytes32", "uint256", "uint256"],
          [
            ethers.id("ACE-PHASE-B-VAULT-ID-V1"),
            (await ethers.provider.getNetwork()).chainId,
            BigInt(await vault.getAddress()),
          ]
        )
      )
    );

    const { certificate, attestations } = await signedCert(vault, members, { height: 7n });
    await expect(twin.commit(certificate, attestations)).to.be.revertedWithCustomError(
      twin,
      "UnknownValidator"
    );
    await expect(otherGenesis.commit(certificate, attestations)).to.be.revertedWithCustomError(
      otherGenesis,
      "UnknownValidator"
    );
    await vault.commit(certificate, attestations);
    expect(await vault.lastAceTimestampMs()).to.equal(certificate.aceTimestampMs);
  });

  describe("committee key uniqueness", function () {
    const deployWith = async (governor, validators) => {
      const AceEvmVault = await ethers.getContractFactory("AceEvmVault");
      return AceEvmVault.deploy(
        ACE_CHAIN_ID, ACE_GENESIS_HASH, DESTINATION, governor.address, ROTATION_DELAY, EPOCH,
        validators, QUORUM_BPS, HATCH_DELAY, UNBOND_DELAY, ESCAPE_DELAY, 1n
      );
    };

    it("refuses a committee where one attestor key stands for two validators", async function () {
      const [governor] = await ethers.getSigners();
      const shared = ethers.Wallet.createRandom().address;
      const other = ethers.Wallet.createRandom().address;
      await expect(
        deployWith(governor, [
          { aceId: aceId(0xb1), attestor: shared, stake: STAKE },
          { aceId: aceId(0xb2), attestor: shared, stake: STAKE },
          { aceId: aceId(0xb3), attestor: other, stake: STAKE },
        ])
      ).to.be.revertedWith("duplicate attestor");
    });

    it("refuses to schedule a rotation that repeats an attestor, and accepts a clean one", async function () {
      const { governor, vault, members } = await deployFixture();
      const shared = members[0].signer.address;
      const repeated = members.map((m, i) => ({
        aceId: m.aceId,
        attestor: i < 2 ? shared : m.signer.address,
        stake: m.stake,
      }));
      await expect(
        vault.connect(governor).scheduleValidatorSetUpdate(EPOCH + 1n, repeated, QUORUM_BPS)
      ).to.be.revertedWith("duplicate attestor");

      const clean = members.map((m) => ({ aceId: m.aceId, attestor: m.signer.address, stake: m.stake }));
      await vault.connect(governor).scheduleValidatorSetUpdate(EPOCH + 1n, clean, QUORUM_BPS);
    });

    // A zero rotation delay let the governor install a new committee with no timelock.
    it("refuses a zero rotation delay", async function () {
      const [governor] = await ethers.getSigners();
      const AceEvmVault = await ethers.getContractFactory("AceEvmVault");
      const validators = [0xc1, 0xc2, 0xc3].map((id) => ({
        aceId: aceId(id),
        attestor: ethers.Wallet.createRandom().address,
        stake: STAKE,
      }));
      await expect(
        AceEvmVault.deploy(
          ACE_CHAIN_ID, ACE_GENESIS_HASH, DESTINATION, governor.address, 0n, EPOCH,
          validators, QUORUM_BPS, HATCH_DELAY, UNBOND_DELAY, ESCAPE_DELAY, 1n
        )
      ).to.be.revertedWith("bad delays");
    });

    it("refuses a 10000 bps threshold, which even a unanimous certificate cannot exceed", async function () {
      const { governor, vault, members } = await deployFixture();
      const committee = members.map((m) => ({ aceId: m.aceId, attestor: m.signer.address, stake: m.stake }));
      const AceEvmVault = await ethers.getContractFactory("AceEvmVault");
      const deployWithThreshold = (bps) =>
        AceEvmVault.deploy(
          ACE_CHAIN_ID, ACE_GENESIS_HASH, DESTINATION, governor.address, ROTATION_DELAY, EPOCH,
          committee, bps, HATCH_DELAY, UNBOND_DELAY, ESCAPE_DELAY, 1n
        );
      await expect(deployWithThreshold(10_000n)).to.be.revertedWith("bad threshold");
      await deployWithThreshold(9_999n);
      await expect(
        vault.connect(governor).scheduleValidatorSetUpdate(EPOCH + 1n, committee, 10_000n)
      ).to.be.revertedWith("bad threshold");
      await vault.connect(governor).scheduleValidatorSetUpdate(EPOCH + 1n, committee, 9_999n);
    });
  });
});

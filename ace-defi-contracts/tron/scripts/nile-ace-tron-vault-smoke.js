/**
 * Nile smoke: deploy AceTronVault, optionally depositTrx + pool.
 *   npx hardhat run scripts/nile-ace-tron-vault-smoke.js --network nile
 * Env: PRIVATE_KEY, TRON_JSONRPC_URL (optional), ACE_CHAIN_ID (optional), ACE_GENESIS_HASH (optional, default zero),
 *      DEPOSIT_TRX (default 0.1), SKIP_DEPOSIT=1.
 *
 * Nile JSON-RPC is EVM-compatible enough for Hardhat deploy of this Solidity
 * bytecode; production Tron deploys often use tronbox / java-tron tooling.
 */
const hre = require("hardhat");
const { ethers } = hre;
const fs = require("fs");
const path = require("path");

async function main() {
  const [deployer] = await ethers.getSigners();
  const balance = await ethers.provider.getBalance(deployer.address);
  console.log(JSON.stringify({
    network: hre.network.name,
    deployer: deployer.address,
    balanceTrxApprox: ethers.formatUnits(balance, 6),
  }));

  const ACE_CHAIN_ID = BigInt(process.env.ACE_CHAIN_ID || "122766");
  const ACE_GENESIS_HASH = process.env.ACE_GENESIS_HASH || ethers.ZeroHash;
  const DESTINATION = "tron";
  const QUORUM_BPS = 6667n;
  const EPOCH = 1n;
  const ROTATION_DELAY = 2n * 24n * 60n * 60n;
  const HATCH_DELAY = 3600n;
  const UNBOND_DELAY = 7200n;
  const ESCAPE_DELAY = 24n * 60n * 60n;
  // TRX is 6 decimals; scale 1 ⇒ 1:1 into ACE oTRX base units.
  const NATIVE_SCALE = 1n;
  const STAKE = 100n;

  const aceId = "0x" + "a1".repeat(32);
  const AceTronVault = await ethers.getContractFactory("AceTronVault");
  // Nile JSON-RPC often rejects eth_estimateGas ("method parameters invalid").
  const deployTx = await AceTronVault.getDeployTransaction(
    ACE_CHAIN_ID,
    ACE_GENESIS_HASH,
    DESTINATION,
    deployer.address,
    ROTATION_DELAY,
    EPOCH,
    [{ aceId, attestor: deployer.address, stake: STAKE }],
    QUORUM_BPS,
    HATCH_DELAY,
    UNBOND_DELAY,
    ESCAPE_DELAY,
    NATIVE_SCALE
  );
  const gasLimit = BigInt(process.env.DEPLOY_GAS_LIMIT || "15000000");
  const sent = await deployer.sendTransaction({
    data: deployTx.data,
    gasLimit,
  });
  console.log("deploy tx", sent.hash);
  const receipt = await sent.wait();
  if (!receipt || !receipt.contractAddress) {
    throw new Error("deploy mined without contractAddress");
  }
  const vaultAddr = receipt.contractAddress;
  const vault = AceTronVault.attach(vaultAddr);
  console.log("vault", vaultAddr);

  const skipDeposit = process.env.SKIP_DEPOSIT === "1";
  const depositTrx = process.env.DEPOSIT_TRX || "0.1";
  let depositId = null;
  let depRcpt = null;
  let poolRcpt = null;

  if (!skipDeposit) {
    const intentId = ethers.id("nile-smoke-intent-1");
    const aceRecipient = ethers.zeroPadValue("0x42", 32);
    const depositValue = ethers.parseUnits(depositTrx, 6);
    const depTx = await vault.depositTrx(intentId, aceRecipient, { value: depositValue });
    depRcpt = await depTx.wait();
    console.log("depositTrx tx", depRcpt.hash, "valueTrx", depositTrx);

    const depositEvent = depRcpt.logs
      .map((log) => {
        try { return vault.interface.parseLog(log); } catch { return null; }
      })
      .find((parsed) => parsed && parsed.name === "Deposit");
    if (!depositEvent) throw new Error("Deposit event not found");
    depositId = depositEvent.args.depositId;
    console.log("depositId", depositId);

    const poolTx = await vault.pool(depositId);
    poolRcpt = await poolTx.wait();
    console.log("pool tx", poolRcpt.hash);
  } else {
    console.log("SKIP_DEPOSIT=1 — vault only");
  }

  const out = {
    network: hre.network.name,
    destination: DESTINATION,
    vault: vaultAddr,
    deployer: deployer.address,
    depositId,
    depositTx: depRcpt?.hash ?? null,
    poolTx: poolRcpt?.hash ?? null,
    amount: skipDeposit ? null : `${depositTrx} TRX`,
  };
  const outDir = path.resolve(__dirname, "../../../.local-secrets");
  fs.mkdirSync(outDir, { recursive: true });
  const outPath = path.join(outDir, "nile-tron-vault-state.json");
  fs.writeFileSync(outPath, JSON.stringify(out, null, 2));
  console.log("wrote", outPath);
}

main().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});

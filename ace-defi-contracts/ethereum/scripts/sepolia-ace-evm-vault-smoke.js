/**
 * Testnet smoke: deploy AceEvmVault, depositEth, pool.
 *   npx hardhat run scripts/sepolia-ace-evm-vault-smoke.js --network sepolia
 *   npx hardhat run scripts/sepolia-ace-evm-vault-smoke.js --network bscTestnet
 * Env: PRIVATE_KEY, SEPOLIA_RPC_URL / BSC_TESTNET_RPC_URL (optional), ACE_CHAIN_ID (optional),
 *      ACE_GENESIS_HASH (optional, default zero).
 *      DEPOSIT_ETH (default 0.0001), SKIP_DEPOSIT=1 (deploy vault only).
 */
const hre = require("hardhat");
const { ethers } = hre;
const fs = require("fs");
const path = require("path");

// ACE destination + explorer per Hardhat network. Both native coins have 18
// decimals and settle at 9 on ACE.
const TARGETS = {
  sepolia: { destination: "ethereum", symbol: "ETH", explorer: "https://sepolia.etherscan.io" },
  bscTestnet: { destination: "bsc", symbol: "BNB", explorer: "https://testnet.bscscan.com" },
  baseSepolia: { destination: "base", symbol: "ETH", explorer: "https://sepolia.basescan.org" },
};

async function main() {
  const target = TARGETS[hre.network.name];
  if (!target) {
    throw new Error(`unsupported network ${hre.network.name}; use ${Object.keys(TARGETS).join(" or ")}`);
  }
  const [deployer] = await ethers.getSigners();
  const balance = await ethers.provider.getBalance(deployer.address);
  console.log(JSON.stringify({
    network: hre.network.name,
    deployer: deployer.address,
    balanceEth: ethers.formatEther(balance),
  }));

  const ACE_CHAIN_ID = BigInt(process.env.ACE_CHAIN_ID || "42");
  const ACE_GENESIS_HASH = process.env.ACE_GENESIS_HASH || ethers.ZeroHash;
  const DESTINATION = target.destination;
  const QUORUM_BPS = 6667n;
  const EPOCH = 1n;
  const ROTATION_DELAY = 2n * 24n * 60n * 60n;
  const HATCH_DELAY = 3600n;
  const UNBOND_DELAY = 7200n;
  const ESCAPE_DELAY = 24n * 60n * 60n;
  // 18-decimal native coin settles at 9 decimals on ACE; sub-gwei dust is refunded.
  const NATIVE_SCALE = 1_000_000_000n;
  const STAKE = 100n;

  const aceId = "0x" + "a1".repeat(32);
  const AceEvmVault = await ethers.getContractFactory("AceEvmVault");
  const vault = await AceEvmVault.deploy(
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
  await vault.waitForDeployment();
  const vaultAddr = await vault.getAddress();
  console.log("vault", vaultAddr);

  const intentId = ethers.id(`${hre.network.name}-smoke-intent-1`);
  const aceRecipient = ethers.zeroPadValue("0x42", 32);
  // Prefer tiny deposits on shared faucets (override with DEPOSIT_ETH=0.001 etc).
  // nativeScale=1e9 ⇒ min meaningful lock is 1 gwei; default 0.0001 ETH keeps gas+lock small.
  const depositEth = process.env.DEPOSIT_ETH || "0.0001";
  const skipDeposit = process.env.SKIP_DEPOSIT === "1";
  let depositId = null;
  let depRcpt = null;
  let poolRcpt = null;

  if (!skipDeposit) {
    const depositValue = ethers.parseEther(depositEth);
    const depTx = await vault.depositEth(intentId, aceRecipient, { value: depositValue });
    depRcpt = await depTx.wait();
    console.log("depositEth tx", depRcpt.hash, "valueEth", depositEth);

    const depositEvent = depRcpt.logs
      .map((log) => {
        try { return vault.interface.parseLog(log); } catch { return null; }
      })
      .find((parsed) => parsed && parsed.name === "Deposit");
    if (!depositEvent) {
      throw new Error("Deposit event not found");
    }
    depositId = depositEvent.args.depositId;
    console.log("depositId", depositId);

    const poolTx = await vault.pool(depositId);
    poolRcpt = await poolTx.wait();
    console.log("pool tx", poolRcpt.hash);

    const lock = await vault.deposits(depositId);
    console.log(JSON.stringify({
      vault: vaultAddr,
      depositId,
      depositTx: depRcpt.hash,
      poolTx: poolRcpt.hash,
      status: Number(lock.status), // Status.Pooled = 2
      amountWei: lock.amount.toString(),
      depositor: lock.depositor,
    }, null, 2));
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
    amount: skipDeposit ? null : `${depositEth} ${target.symbol}`,
    explorerVault: `${target.explorer}/address/${vaultAddr}`,
    explorerDeposit: depRcpt ? `${target.explorer}/tx/${depRcpt.hash}` : null,
    explorerPool: poolRcpt ? `${target.explorer}/tx/${poolRcpt.hash}` : null,
  };
  const outDir = path.resolve(__dirname, "../../../.local-secrets");
  fs.mkdirSync(outDir, { recursive: true });
  const outPath = path.join(outDir, `${hre.network.name}-evm-vault-state.json`);
  fs.writeFileSync(outPath, JSON.stringify(out, null, 2));
  console.log("wrote", outPath);
}

main().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});

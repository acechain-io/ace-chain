/**
 * Deploy AceEvmVault with the validator committee from a Phase B committee file
 * and enable one ERC-20 (scale 1).
 *   PRIVATE_KEY=0x... COMMITTEE_FILE=../../deploy/testnet/phase-b-committee.json \
 *   TOKEN=0x... ACE_CHAIN_ID=122766 ACE_GENESIS_HASH=0x... npx hardhat run scripts/deploy-ace-evm-vault.js --network sepolia
 * ESCAPE_DELAY_SECS (default 86400) cannot be changed after deployment; the testnet uses 31536000 (1 year).
 * The deployer is the governor only while the token is enabled; governance is then handed to GOVERNOR and the vault's
 * governor() is read back. On every network except the local Hardhat chain (chainId 31337) the
 * script refuses to deploy unless GOVERNOR is a Safe, other than the deployer, whose getOwners() and getThreshold()
 * equal GOVERNOR_OWNERS (comma-separated addresses) and GOVERNOR_THRESHOLD (at least 2). The committee rotation
 * timelock (rotationDelay) is fixed at 2 days. The vault has no proxy and no upgrade path. On Base mainnet
 * (chainId 8453) ESCAPE_DELAY_SECS must also be 604800.
 * ACE mainnet on Base (2026-11-19): ACE_CHAIN_ID=122776, COMMITTEE_FILE=networks/mainnet/phase-b-committee.base.json,
 * TOKEN=Base USDC, ESCAPE_DELAY_SECS=604800 (7 days), GOVERNOR=the 2-of-3 Safe on Base, GOVERNOR_OWNERS=its three
 * owners, GOVERNOR_THRESHOLD=2; --network base.
 */
const hre = require("hardhat");
const { ethers } = hre;
const fs = require("fs");

/** Refuse unless `governor` is a Safe with exactly GOVERNOR_OWNERS as owners and GOVERNOR_THRESHOLD (>= 2) as threshold. */
async function checkSafe(governor) {
  const expectedOwners = (process.env.GOVERNOR_OWNERS || "").split(",").map((owner) => owner.trim()).filter(Boolean);
  const expectedThreshold = Number(process.env.GOVERNOR_THRESHOLD);
  if (expectedOwners.length === 0 || expectedOwners.some((owner) => !ethers.isAddress(owner))) {
    throw new Error("GOVERNOR_OWNERS must list the Safe's owner addresses, comma-separated");
  }
  if (!Number.isInteger(expectedThreshold) || expectedThreshold < 2) {
    throw new Error("GOVERNOR_THRESHOLD must be at least 2");
  }
  const safe = new ethers.Contract(
    governor,
    ["function getOwners() view returns (address[])", "function getThreshold() view returns (uint256)"],
    ethers.provider,
  );
  let owners;
  let threshold;
  try {
    owners = await safe.getOwners();
    threshold = await safe.getThreshold();
  } catch (error) {
    throw new Error(`GOVERNOR ${governor} does not answer getOwners()/getThreshold(); it is not a Safe`);
  }
  const normalize = (list) => list.map((owner) => owner.toLowerCase()).sort();
  const actual = normalize(owners);
  const expected = normalize(expectedOwners);
  if (actual.length !== expected.length || actual.some((owner, i) => owner !== expected[i])) {
    throw new Error(`GOVERNOR's owners ${owners.join(",")} are not GOVERNOR_OWNERS`);
  }
  if (threshold !== BigInt(expectedThreshold)) {
    throw new Error(`GOVERNOR's threshold ${threshold} is not GOVERNOR_THRESHOLD ${expectedThreshold}`);
  }
}

async function main() {
  const committee = JSON.parse(fs.readFileSync(process.env.COMMITTEE_FILE, "utf8"));
  const token = process.env.TOKEN;
  if (!token || !ethers.isAddress(token)) throw new Error("TOKEN must be an ERC-20 address");
  const aceGenesisHash = process.env.ACE_GENESIS_HASH;
  if (!ethers.isHexString(aceGenesisHash, 32)) throw new Error("ACE_GENESIS_HASH must be the 32-byte ACE genesis hash");
  const validators = committee.validators.map((entry) => {
    const [aceId, attestor, stake] = entry.split(":");
    return { aceId, attestor, stake: BigInt(stake) };
  });
  const governor = process.env.GOVERNOR;
  if (governor && !ethers.isAddress(governor)) throw new Error("GOVERNOR must be an address");
  const [deployer] = await ethers.getSigners();
  const chainId = (await ethers.provider.getNetwork()).chainId;
  if (chainId !== 31337n) {
    // Every handover parameter is checked before anything is deployed.
    if (!governor || (await ethers.provider.getCode(governor)) === "0x") {
      throw new Error("GOVERNOR must be the multisig Safe's address (a contract)");
    }
    if (governor.toLowerCase() === deployer.address.toLowerCase()) {
      throw new Error("GOVERNOR must not be the deployer");
    }
    await checkSafe(governor);
  }
  if (chainId === 8453n && process.env.ESCAPE_DELAY_SECS !== "604800") {
    throw new Error("on Base mainnet ESCAPE_DELAY_SECS must be 604800 (7 days)");
  }
  const AceEvmVault = await ethers.getContractFactory("AceEvmVault");
  const vault = await AceEvmVault.deploy(
    BigInt(process.env.ACE_CHAIN_ID),
    aceGenesisHash,
    committee.destination,
    deployer.address,
    2n * 24n * 60n * 60n,
    BigInt(committee.epoch),
    validators,
    6667n,
    3600n,
    7200n,
    BigInt(process.env.ESCAPE_DELAY_SECS || 24 * 60 * 60),
    1_000_000_000n,
  );
  await vault.waitForDeployment();
  await (await vault.setTokenScale(token, 1)).wait();
  if (governor) {
    await (await vault.transferGovernance(governor)).wait();
    if ((await vault.governor()).toLowerCase() !== governor.toLowerCase()) {
      throw new Error(`governance was not handed to ${governor}`);
    }
  }
  console.log(JSON.stringify({
    vault: await vault.getAddress(),
    block: (await vault.deploymentTransaction().wait()).blockNumber,
    governor: await vault.governor(),
  }));
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});

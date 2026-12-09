/**
 * Deploy AceTronVault on Tron Nile with a Phase B committee, through the full-node HTTP API
 * (/wallet/deploycontract, then /wallet/broadcasttransaction). Nile's JSON-RPC endpoint does not
 * send transactions, so Hardhat cannot deploy there.
 *
 *   npx hardhat compile
 *   PRIVATE_KEY=0x... COMMITTEE_FILE=../../deploy/testnet/phase-b-committee.tron.json \
 *     node scripts/nile-deploy-ace-tron-vault.js
 *
 * Env: PRIVATE_KEY (deployer), GOVERNOR (the vault governor: a multisig Tron account, base58 or 41-prefixed hex),
 * COMMITTEE_FILE (epoch and "aceId:attestor:stake" validators, destination "tron"), TRON_RPC_URL (default
 * https://nile.trongrid.io), ACE_CHAIN_ID (default 122766, the ACE testnet), ACE_GENESIS_HASH (the 32-byte ACE
 * genesis hash).
 * GOVERNOR becomes the governor at construction and must not be the deployer; the script refuses
 * to deploy unless its owner permission and every active permission need at least two signatures (threshold >= 2).
 * The multisig enables TRC-20 tokens with setTokenScale afterwards. The committee rotation timelock (rotationDelay)
 * is fixed at 2 days. The vault has no proxy and no upgrade path.
 * The signature follows ace-defi-relayer/src/tron.rs: secp256k1 over SHA-256(raw_data), r || s || recovery id.
 */
const fs = require("fs");
const path = require("path");
const { ethers } = require("ethers");

const RPC = (process.env.TRON_RPC_URL || "https://nile.trongrid.io").replace(/\/$/, "");
const ACE_CHAIN_ID = BigInt(process.env.ACE_CHAIN_ID || "122766");
const QUORUM_BPS = 6667n;
const ROTATION_DELAY = 2n * 24n * 60n * 60n;
const HATCH_DELAY = 3600n;
const UNBOND_DELAY = 7200n;
const ESCAPE_DELAY = 24n * 60n * 60n;
const NATIVE_SCALE = 1n; // TRX has 6 decimals; 1:1 into ACE oTRX base units.

const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function base58check(hex) {
  const payload = Buffer.from(hex, "hex");
  const check = ethers.getBytes(ethers.sha256(ethers.sha256(payload))).slice(0, 4);
  let n = BigInt("0x" + Buffer.concat([payload, Buffer.from(check)]).toString("hex"));
  let out = "";
  while (n > 0n) {
    out = ALPHABET[Number(n % 58n)] + out;
    n /= 58n;
  }
  return out;
}

async function post(route, body) {
  const res = await fetch(RPC + route, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(`${route}: HTTP ${res.status}`);
  return res.json();
}

function base58decode(text) {
  let n = 0n;
  for (const ch of text) {
    const digit = ALPHABET.indexOf(ch);
    if (digit < 0) throw new Error(`${text} is not base58`);
    n = n * 58n + BigInt(digit);
  }
  let hex = n.toString(16);
  if (hex.length % 2) hex = "0" + hex;
  const bytes = Buffer.from(hex, "hex");
  const payload = bytes.subarray(0, bytes.length - 4);
  const check = ethers.getBytes(ethers.sha256(ethers.sha256(payload))).slice(0, 4);
  if (!Buffer.from(check).equals(bytes.subarray(bytes.length - 4))) throw new Error(`${text} has a bad checksum`);
  return payload.toString("hex");
}

/** The 41-prefixed hex of a Tron address given in base58 or hex. */
function tronHex(address) {
  const hex = /^41[0-9a-fA-F]{40}$/.test(address) ? address.toLowerCase() : base58decode(address);
  if (!/^41[0-9a-f]{40}$/.test(hex)) throw new Error(`${address} is not a Tron address`);
  return hex;
}

/** Refuse a governor whose owner or any active permission can act with one signature. */
async function checkMultisig(governorHex) {
  const account = await post("/wallet/getaccount", { address: governorHex });
  if (!account.address) throw new Error(`GOVERNOR ${base58check(governorHex)} has no account on ${RPC}`);
  const permissions = [account.owner_permission, ...(account.active_permission || [])];
  if (!account.owner_permission || permissions.some((permission) => !(Number(permission.threshold) >= 2))) {
    throw new Error(`GOVERNOR ${base58check(governorHex)}: owner and active permissions must all have threshold >= 2`);
  }
}

async function main() {
  const wallet = new ethers.Wallet(process.env.PRIVATE_KEY);
  if (!process.env.GOVERNOR) throw new Error("GOVERNOR must be the multisig Tron account");
  const governorHex = tronHex(process.env.GOVERNOR);
  if (governorHex === "41" + wallet.address.slice(2).toLowerCase()) throw new Error("GOVERNOR must not be the deployer");
  await checkMultisig(governorHex);
  const committee = JSON.parse(fs.readFileSync(process.env.COMMITTEE_FILE, "utf8"));
  if (committee.destination !== "tron") throw new Error(`committee destination is ${committee.destination}, not tron`);
  const validators = committee.validators.map((v) => {
    const [aceId, attestor, stake] = v.split(":");
    return { aceId, attestor, stake: BigInt(stake) };
  });

  const aceGenesisHash = process.env.ACE_GENESIS_HASH;
  if (!ethers.isHexString(aceGenesisHash, 32)) throw new Error("ACE_GENESIS_HASH must be the 32-byte ACE genesis hash");

  const artifact = JSON.parse(fs.readFileSync(
    path.join(__dirname, "../artifacts/contracts/AceTronVault.sol/AceTronVault.json"), "utf8"));
  const iface = new ethers.Interface(artifact.abi);
  const parameter = iface.encodeDeploy([
    ACE_CHAIN_ID, aceGenesisHash, "tron", "0x" + governorHex.slice(2), ROTATION_DELAY, BigInt(committee.epoch), validators,
    QUORUM_BPS, HATCH_DELAY, UNBOND_DELAY, ESCAPE_DELAY, NATIVE_SCALE,
  ]).slice(2);
  const bytecode = artifact.bytecode.slice(2);
  const owner = "41" + wallet.address.slice(2).toLowerCase();
  console.log(JSON.stringify({ deployer: base58check(owner), governor: base58check(governorHex), epoch: committee.epoch,
    validators: validators.map((v) => v.attestor) }));

  const tx = await post("/wallet/deploycontract", {
    owner_address: owner,
    abi: JSON.stringify(artifact.abi),
    bytecode,
    parameter,
    name: "AceTronVault",
    call_value: 0,
    fee_limit: 1_000_000_000,
    consume_user_resource_percent: 100,
    origin_energy_limit: 10_000_000,
  });
  if (!tx.raw_data_hex) throw new Error(`deploycontract: ${JSON.stringify(tx)}`);
  // The node builds the transaction: sign it only if it carries this deployer, bytecode and constructor arguments.
  if (!tx.raw_data_hex.includes(owner) || !tx.raw_data_hex.includes(bytecode + parameter)) {
    throw new Error("deploycontract returned a transaction that does not match the request");
  }
  const digest = ethers.sha256("0x" + tx.raw_data_hex);
  if (digest.slice(2) !== tx.txID) throw new Error("txID is not SHA-256(raw_data)");
  const sig = wallet.signingKey.sign(digest);
  tx.signature = [sig.r.slice(2) + sig.s.slice(2) + (sig.yParity ? "01" : "00")];

  const sent = await post("/wallet/broadcasttransaction", tx);
  if (sent.result !== true) throw new Error(`broadcasttransaction: ${JSON.stringify(sent)}`);
  console.log("deploy tx", tx.txID);

  for (let i = 0; i < 40; i++) {
    await new Promise((r) => setTimeout(r, 3000));
    const info = await post("/wallet/gettransactioninfobyid", { value: tx.txID });
    if (!info.id) continue;
    if (info.receipt?.result !== "SUCCESS") throw new Error(`deploy failed: ${JSON.stringify(info.receipt)}`);
    console.log(JSON.stringify({ vault: base58check(info.contract_address), vault_hex: info.contract_address,
      energy_used: info.receipt.energy_usage_total, fee_sun: info.fee }));
    return;
  }
  throw new Error(`no receipt for ${tx.txID} after 120 s`);
}

main().catch((e) => {
  console.error(e.message || e);
  process.exitCode = 1;
});

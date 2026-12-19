/**
 * Create a fresh ACE-GF identity file and, optionally, its signed recipient contact card.
 *
 * Usage (run from ace-sdk/):
 *   npx tsx integration/gateway/scripts/create-identity.mts --env .acegf.env [--card .contact-card.json] [--chain-id 122766]
 *
 * The generated file holds the mnemonic and passphrase with mode 600. Neither is printed.
 */
import { randomBytes } from "node:crypto";
import { existsSync } from "node:fs";
import { chmod, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { loadAceGf } from "@acechain/ace-account/node";
import { cardBindingInput, recipientFromContactCard } from "@acechain/ace-vc/node/issuer";

function usage(): never {
  console.error("usage: create-identity.mts --env <path> [--card <path>] [--chain-id <id>] [--force]");
  process.exit(2);
}

function parseArgs(argv: string[]) {
  let envPath = "";
  let cardPath = "";
  let chainId = process.env.CHAIN_ID?.trim() || "122766";
  let force = false;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--env") envPath = argv[++i] ?? "";
    else if (arg === "--card") cardPath = argv[++i] ?? "";
    else if (arg === "--chain-id") chainId = argv[++i] ?? "";
    else if (arg === "--force") force = true;
    else usage();
  }
  if (!envPath || !chainId) usage();
  return { envPath: resolve(envPath), cardPath: cardPath ? resolve(cardPath) : "", chainId, force };
}

const opts = parseArgs(process.argv.slice(2));
if (existsSync(opts.envPath) && !opts.force) {
  console.error(`refusing to overwrite ${opts.envPath}; pass --force to replace it`);
  process.exit(1);
}
if (opts.cardPath && existsSync(opts.cardPath) && !opts.force) {
  console.error(`refusing to overwrite ${opts.cardPath}; pass --force to replace it`);
  process.exit(1);
}

const scriptDir = dirname(fileURLToPath(import.meta.url));
const wasmCandidates = [
  resolve(scriptDir, "../../../../ace-portal/vendor/ace-gf"),
  resolve(scriptDir, "../../../../vendor/acegf-wallet/pkg"),
];
const wasmDir =
  process.env.ACE_GF_WASM_DIR?.trim() ||
  wasmCandidates.find((candidate) => existsSync(candidate)) ||
  wasmCandidates[1];
const gf: any = await loadAceGf(wasmDir);
if (typeof gf.generate_wasm !== "function" || typeof gf.native_identity !== "function") {
  throw new Error(`ACE-GF wasm at ${wasmDir} is missing generate_wasm/native_identity; set ACE_GF_WASM_DIR to a zk build`);
}

const passphrase = process.env.ACE_IDENTITY_PASSPHRASE ?? randomBytes(18).toString("hex");
if (!passphrase || /[\r\n]/.test(passphrase) || passphrase !== passphrase.trim()) {
  throw new Error("passphrase must be non-empty and must not contain newlines or leading/trailing whitespace");
}
const rawWallet = gf.generate_wasm(passphrase);
const wallet = typeof rawWallet === "string" ? JSON.parse(rawWallet) : rawWallet;
const mnemonic = typeof wallet.mnemonic === "string" ? wallet.mnemonic.trim() : "";
if (!mnemonic) throw new Error("generate_wasm returned no mnemonic");

const idCom = String(gf.native_identity(mnemonic, passphrase, opts.chainId)).replace(/^0x/, "").trim();
await writeFile(opts.envPath, `ACEGF_MNEMONIC=${mnemonic}\nACEGF_PASSPHRASE=${passphrase}\n`, { mode: 0o600 });
await chmod(opts.envPath, 0o600);

console.log(`wrote identity env: ${opts.envPath}`);
console.log(`  id_com: ${idCom}`);
console.log(`  chain_id: ${opts.chainId}`);
console.log("  (mnemonic and passphrase are only in the file; back it up securely)");

if (opts.cardPath) {
  const rawView = gf.view_wallet_wasm(mnemonic, passphrase);
  const view = typeof rawView === "string" ? JSON.parse(rawView) : rawView;
  if (view?.error) throw new Error(String(view.message || view.error));
  const x25519 = typeof view.x25519 === "string" ? view.x25519 : Buffer.from(view.x25519).toString("base64");
  const xkem = String(gf.acegf_xkem_pubkey_wasm(mnemonic, passphrase)).trim();
  const ed25519 = String(gf.acegf_ed25519_pubkey_hex_wasm(mnemonic, passphrase)).replace(/^0x/, "").trim();
  const sigB64 = gf.acegf_ed25519_sign_wasm(mnemonic, passphrase, cardBindingInput(idCom, x25519, xkem));
  if (typeof sigB64 !== "string" || sigB64.startsWith("error:")) throw new Error(String(sigB64));
  const card = {
    ace_crypto: {
      id_com: idCom,
      x25519_b64: x25519,
      xkem_b64: xkem,
      aliases: {
        ace_ed25519: ed25519,
        ace_ed25519_sig: Buffer.from(sigB64, "base64").toString("hex"),
      },
    },
  };
  recipientFromContactCard(card);
  await writeFile(opts.cardPath, JSON.stringify(card) + "\n", { mode: 0o600 });
  await chmod(opts.cardPath, 0o600);
  console.log(`wrote recipient contact card: ${opts.cardPath}`);
  console.log(`  id_com: ${idCom}`);
}

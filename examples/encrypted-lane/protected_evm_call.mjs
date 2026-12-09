/**
 * SDK helper for protected EVM calls through the ACE encrypted lane.
 *
 * buildProtectedEvmCall({ to, value, data, gas }, sizeBuckets) returns the inner payload
 * 0x10 ‖ to(20) ‖ value(u64 LE, ACE base units) ‖ gas_limit(u64 LE) ‖ data, byte for byte what the node derives from
 * a signed EVM call with the same fields, and the envelope's size bucket: the higher of the bucket the payload needs
 * and the bucket whose genesis gas cap covers `gas`. `value` is in wei and must be a whole number of ACE base units
 * (10^9 wei each); without `gas` the call carries the gas cap of its size bucket. The helper runs the ace-te WASM
 * package (ace-te-wasm/pkg, built by ace-te-wasm/scripts/build-wasm.sh) and sends nothing anywhere.
 *
 * A page that runs in the ACE wallet environment (the Portal or the RPC homepage embedded wallet) does not call this
 * helper: it builds `to`, `value` and `data` with its usual tools and asks the wallet, through the wallet provider's
 * `request`, to encrypt, sign and submit:
 *
 *   const data = new ethers.Interface(routerAbi).encodeFunctionData("exactInputSingle", [params]);
 *   const envHash = await request({ method: "ace_sendProtectedTransaction", params: [{ to: router, data }] });
 *   const receipt = await request({ method: "eth_getTransactionReceipt", params: [envHash] });
 *
 * Neither the helper nor the wallet sends the call to a node in plaintext: no eth_call or eth_estimateGas request,
 * since such a request reveals the transaction to the RPC operator. The paying account must be a native ACE account
 * with an Ed25519 or ML-DSA-44 key (the embedded wallet uses ML-DSA-44); MetaMask and other secp256k1 accounts cannot
 * sign envelopes. The call is sent from that account's EVM address. Approvals and other transactions that are not
 * exposed to MEV go through the plaintext lane. Contract creation is not supported.
 *
 * Command line (prints the payload and the bucket; submits nothing):
 *
 *   node examples/encrypted-lane/protected_evm_call.mjs --buckets buckets.json --to 0x… [--data 0x…] \
 *       [--value <wei>] [--gas <gas limit>]
 *
 * buckets.json is the genesis table `mev_ace_encrypted.size_buckets` as `[{ "bytes": 512, "gasLimit": … }, …]`; take it
 * from a trusted source, such as the network's genesis file, not from an untrusted RPC.
 */
import { readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const pkg = join(dirname(fileURLToPath(import.meta.url)), "../../ace-te-wasm/pkg");
let te = null;

async function aceTe() {
  if (!te) {
    const m = await import(join(pkg, "ace_te.js"));
    await m.default({ module_or_path: await readFile(join(pkg, "ace_te_bg.wasm")) });
    te = m;
  }
  return te;
}

function hexBytes(field, hex, length) {
  const h = String(hex).trim().replace(/^0x/i, "");
  if (h.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(h) || (length !== undefined && h.length !== length * 2)) {
    throw new Error(length === undefined ? `${field} must be hex bytes` : `${field} must be ${length} bytes of hex`);
  }
  return Uint8Array.from(Buffer.from(h, "hex"));
}

/** @returns {{ payload: Uint8Array, sizeBucket: number, gasLimit: bigint }} */
export async function buildProtectedEvmCall({ to, value = 0n, data = "0x", gas }, sizeBuckets) {
  const m = await aceTe();
  const wei = BigInt(value);
  if (wei < 0n || wei >= 1n << 256n) throw new Error("value is out of range");
  const built = m.build_protected_evm_call(
    hexBytes("to", to, 20),
    hexBytes("value", wei.toString(16).padStart(64, "0"), 32),
    hexBytes("data", data),
    gas === undefined ? undefined : BigInt(gas),
    JSON.stringify(sizeBuckets),
  );
  try {
    return { payload: built.payload, sizeBucket: built.sizeBucket, gasLimit: built.gasLimit };
  } finally {
    built.free();
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const arg = (name) => {
    const i = args.indexOf(name);
    return i >= 0 ? args[i + 1] : undefined;
  };
  if (!arg("--buckets") || !arg("--to")) {
    console.error("usage: node protected_evm_call.mjs --buckets buckets.json --to 0x… [--data 0x…] [--value <wei>] [--gas <n>]");
    process.exit(2);
  }
  const sizeBuckets = JSON.parse(await readFile(arg("--buckets"), "utf8"));
  const call = await buildProtectedEvmCall(
    { to: arg("--to"), data: arg("--data") ?? "0x", value: arg("--value") ?? 0n, gas: arg("--gas") },
    sizeBuckets,
  );
  console.log(
    JSON.stringify(
      { payload: `0x${Buffer.from(call.payload).toString("hex")}`, sizeBucket: call.sizeBucket, gasLimit: call.gasLimit.toString() },
      null,
      2,
    ),
  );
}

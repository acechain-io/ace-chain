/**
 * Browser: deposit SPL USDC from Solana into ACE with Phantom.
 *
 * `buildDepositMessage` builds the `ace_sol_vault::deposit` transaction byte for byte as the relayer does (no
 * @solana/web3.js); Phantom signs and sends it. The deposit names the identity's `id_com` as recipient.
 * After a withdrawal from ACE to Solana, `parseReleasedEvents` finds the vault's release in a transaction.
 */
import {
  base58Decode,
  base58Encode,
  buildDepositMessage,
  parseReleasedEvents,
  pubkeyBytes,
  unsignedTransaction,
  type InnerInstructions,
} from "../deposit/src/solana.ts";
import { idComBytes32, randomIntent } from "../deposit/src/evm.ts";

type Phantom = {
  connect(): Promise<{ publicKey: { toString(): string } }>;
  request(args: { method: "signAndSendTransaction"; params: { message: string } }): Promise<{ signature: string }>;
};

declare global {
  interface Window {
    phantom?: { solana?: Phantom };
  }
}

const SOLANA_RPC = "https://api.devnet.solana.com";
const hexBytes = (hex: string) => Uint8Array.from(hex.slice(2).match(/.{2}/g) ?? [], (b) => Number.parseInt(b, 16));

async function solana<T>(method: string, params: unknown[]): Promise<T> {
  const response = await fetch(SOLANA_RPC, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  const body = (await response.json()) as { result: T; error?: { message: string } };
  if (body.error) throw new Error(body.error.message);
  return body.result;
}

export async function depositFromPhantom(opts: { program: string; mint: string; amount: bigint; idCom: string }) {
  const phantom = window.phantom?.solana;
  if (!phantom) throw new Error("Phantom is not installed.");
  const depositor = (await phantom.connect()).publicKey.toString();
  const { value } = await solana<{ value: { blockhash: string } }>("getLatestBlockhash", [{ commitment: "confirmed" }]);

  const { message, depositId } = buildDepositMessage({
    programId: pubkeyBytes(opts.program),
    mint: pubkeyBytes(opts.mint),
    depositor: pubkeyBytes(depositor),
    amount: opts.amount,
    intent: hexBytes(randomIntent()),
    aceRecipient: hexBytes(idComBytes32(opts.idCom)),
    recentBlockhash: base58Decode(value.blockhash),
  });
  const { signature } = await phantom.request({
    method: "signAndSendTransaction",
    params: { message: base58Encode(unsignedTransaction(message)) },
  });
  return { signature, depositId: base58Encode(depositId) };
}

/** Whether transaction `signature` released `amount` of `mint` to `recipient` from the vault. */
export async function isRelease(signature: string, program: string, mint: string, recipient: string, amount: bigint) {
  const tx = await solana<{ meta: { innerInstructions: InnerInstructions | null } }>("getTransaction", [
    signature,
    { encoding: "jsonParsed", commitment: "confirmed", maxSupportedTransactionVersion: 0 },
  ]);
  return parseReleasedEvents(tx, program).some((e) => e.mint === mint && e.recipient === recipient && e.amount === amount);
}

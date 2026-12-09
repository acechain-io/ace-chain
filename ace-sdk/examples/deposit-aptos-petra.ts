/**
 * Browser: deposit a fungible asset (USDC) from Aptos into ACE with Petra.
 *
 * `buildAptosDepositPayload` computes the deposit id the Move vault recomputes on chain and returns the entry-function
 * payload in the wallet's JSON form. The deposit names the identity's `id_com` as recipient.
 */
import { buildAptosDepositPayload } from "../deposit/src/aptos.ts";
import { idComBytes32, randomIntent } from "../deposit/src/evm.ts";

type Petra = {
  connect(): Promise<{ address: string }>;
  signAndSubmitTransaction(payload: unknown): Promise<{ hash: string }>;
};

declare global {
  interface Window {
    aptos?: Petra;
  }
}

const hexBytes = (hex: string) => Uint8Array.from(hex.slice(2).match(/.{2}/g) ?? [], (b) => Number.parseInt(b, 16));

export async function depositFromPetra(opts: {
  /** The address `ace_aptos_vault` is published at. */
  vault: string;
  /** The asset's fungible-asset metadata address. */
  metadata: string;
  amount: bigint;
  idCom: string;
}) {
  const petra = window.aptos;
  if (!petra) throw new Error("Petra is not installed.");
  const { address } = await petra.connect();
  const { payload } = buildAptosDepositPayload({
    vault: opts.vault,
    metadata: opts.metadata,
    depositor: address,
    amount: opts.amount,
    intent: hexBytes(randomIntent()),
    aceRecipient: hexBytes(idComBytes32(opts.idCom)),
  });
  return (await petra.signAndSubmitTransaction(payload)).hash;
}

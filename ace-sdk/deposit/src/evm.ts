/**
 * Client side of `AceEvmVault` (ace-defi-contracts/ethereum): the ABI a wallet needs to lock an ERC-20 for an ACE
 * recipient, read the lock back and reclaim it, and the two 32-byte arguments every lock carries.
 */
import type { Hex } from "viem";

/** The part of `AceEvmVault` a depositing wallet uses. Full contract: ace-defi-contracts/ethereum/contracts/AceEvmVault.sol */
export const aceEvmVaultAbi = [
  {
    type: "function",
    name: "depositErc20",
    stateMutability: "nonpayable",
    inputs: [
      { name: "token", type: "address" },
      { name: "amount", type: "uint256" },
      { name: "intentId", type: "bytes32" },
      { name: "aceRecipient", type: "bytes32" },
    ],
    outputs: [{ name: "depositId", type: "bytes32" }],
  },
  {
    type: "function",
    name: "scaleOf",
    stateMutability: "view",
    inputs: [{ name: "token", type: "address" }],
    outputs: [{ name: "", type: "uint256" }],
  },
  {
    type: "function",
    name: "reclaim",
    stateMutability: "nonpayable",
    inputs: [{ name: "depositId", type: "bytes32" }],
    outputs: [],
  },
  {
    type: "function",
    name: "frozen",
    stateMutability: "view",
    inputs: [],
    outputs: [{ name: "", type: "bool" }],
  },
  {
    type: "function",
    name: "deposits",
    stateMutability: "view",
    inputs: [{ name: "", type: "bytes32" }],
    outputs: [
      { name: "depositor", type: "address" },
      { name: "token", type: "address" },
      { name: "amount", type: "uint256" },
      { name: "intentId", type: "bytes32" },
      { name: "aceRecipient", type: "bytes32" },
      { name: "refundAfter", type: "uint256" },
      { name: "pooledAt", type: "uint256" },
      { name: "nonce", type: "uint256" },
      { name: "status", type: "uint8" },
      { name: "minted", type: "bool" },
    ],
  },
] as const;

/** The `aceRecipient` of a lock: the identity's `id_com` (64 hex characters) as bytes32. */
export function idComBytes32(hex: string): Hex {
  const body = hex.replace(/^0x/i, "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(body)) throw new Error("Trading identity is not ready. Unlock your wallet and try again.");
  return `0x${body}`;
}

/** A fresh `intentId`: 32 random bytes that make the lock's deposit id unique. */
export function randomIntent(): Hex {
  const buf = new Uint8Array(32);
  crypto.getRandomValues(buf);
  return `0x${[...buf].map((b) => b.toString(16).padStart(2, "0")).join("")}` as Hex;
}

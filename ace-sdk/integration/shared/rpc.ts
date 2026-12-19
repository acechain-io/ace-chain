/** Small read-only JSON-RPC helpers shared by local and gateway minters. */
import { normalizeHex32 } from "./contract.ts";

export type RpcCall = <T>(method: string, params: unknown[]) => Promise<T>;

export type NftCollectionInfo = {
  collection_id_hex?: string;
  next_token_id?: string | number;
  total_minted?: string | number;
};

export type NftItemInfo = {
  collection_id_hex?: string;
  token_id?: string | number;
  owner_idcom?: string;
  content_commitment?: string;
  uri?: string;
};

export function createRpcCall(rpcUrl: string, timeoutMs = 15_000): RpcCall {
  return async function rpcCall<T>(method: string, params: unknown[]): Promise<T> {
    const response = await fetch(rpcUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!response.ok) throw new Error(`${method}: HTTP ${response.status}`);
    const body = (await response.json()) as { result?: T; error?: { code?: number; message?: string } };
    if (body.error) throw new Error(`${method}: ${body.error.message ?? JSON.stringify(body.error)}`);
    return body.result as T;
  };
}

export async function getNftCollection(rpcCall: RpcCall, collectionId: string): Promise<NftCollectionInfo | null> {
  return rpcCall<NftCollectionInfo | null>("ace_getNftCollection", [
    normalizeHex32(collectionId, "collectionId"),
  ]);
}

export async function getNft(rpcCall: RpcCall, collectionId: string, tokenId: string): Promise<NftItemInfo | null> {
  return rpcCall<NftItemInfo | null>("ace_getNft", [
    normalizeHex32(collectionId, "collectionId"),
    tokenId,
  ]);
}

export async function getCollectionNextTokenId(rpcCall: RpcCall, collectionId: string): Promise<bigint> {
  try {
    const collection = await getNftCollection(rpcCall, collectionId);
    const raw = collection?.next_token_id;
    if (raw === undefined || raw === null || raw === "") return 0n;
    return BigInt(raw);
  } catch {
    return 0n;
  }
}

function sameHex(a: unknown, b: string): boolean {
  return String(a ?? "").trim().replace(/^0x/i, "").toLowerCase() === b;
}

/**
 * Find the item a mint created by scanning the collection counter window and matching
 * the item record. A concurrent mint can shift the counter, so the record is checked.
 */
export async function resolveMintedTokenId(opts: {
  rpcCall: RpcCall;
  collectionId: string;
  beforeNext: bigint;
  ownerIdCom: string;
  contentCommitment?: string;
  uri?: string;
}): Promise<string | undefined> {
  const afterNext = await getCollectionNextTokenId(opts.rpcCall, opts.collectionId);
  if (afterNext <= opts.beforeNext) return undefined;
  const windowFloor = afterNext > 64n ? afterNext - 64n : 0n;
  const floor = opts.beforeNext > windowFloor ? opts.beforeNext : windowFloor;
  const owner = normalizeHex32(opts.ownerIdCom, "ownerIdCom");
  const commitment = opts.contentCommitment
    ? normalizeHex32(opts.contentCommitment, "contentCommitment")
    : undefined;
  for (let id = afterNext - 1n; id >= floor; id--) {
    try {
      const item = await getNft(opts.rpcCall, opts.collectionId, id.toString());
      if (!item) continue;
      if (!sameHex(item.owner_idcom, owner)) continue;
      if (commitment !== undefined && !sameHex(item.content_commitment, commitment)) continue;
      if (opts.uri !== undefined && String(item.uri ?? "") !== opts.uri) continue;
      return id.toString();
    } catch {
      // try the next id in the counter window
    }
    if (id === 0n) break;
  }
  return undefined;
}

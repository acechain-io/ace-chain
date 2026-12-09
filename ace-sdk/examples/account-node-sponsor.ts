/**
 * Open a new user's ACE account as a funded sponsor (Node, server side).
 *
 * ACE nodes have no faucet. The user's browser proves "create account `id_com` with this public key, sponsored by the
 * funded account at nonce N" (see account-browser-bind.ts); the server signs that registration with the funded account,
 * which pays the initial credit, and submits it. These are the two handlers an application exposes for that.
 *
 * Every registration costs the sponsor the credit, and anyone can generate identities and proofs, so a deployment limits
 * them before calling `openAccount`: per client IP and per id_com per hour, a daily total, and same-site requests only.
 * This sketch leaves those limits out.
 */
import { AceNativeAccount, loadAcegfIdentity, type Sponsorship } from "../account/src/node/index.ts";

/** 1 ACE (9 decimals). */
const INITIAL_CREDIT = 1_000_000_000n;

const sponsor = await AceNativeAccount.open({
  ...(await loadAcegfIdentity()),
  rpcUrl: process.env.RPC_URL!,
  chainId: Number(process.env.CHAIN_ID),
});

/** GET /api/faucet/sponsor: what the browser's proof must bind. */
export async function sponsorInfo() {
  return { id_com: sponsor.idCom, nonce: await sponsor.nextNonce() };
}

/**
 * POST /api/faucet: sign and submit the browser's registration. A nonce conflict means another registration used the
 * sponsor's nonce first; answer 409 so the browser proves again at the new nonce (`ensureIdentityBinding` does that once).
 */
export async function openAccount(registration: Sponsorship): Promise<{ status: number; body: unknown }> {
  const tx = sponsor.signSponsoredCreateAccount(registration, INITIAL_CREDIT);
  const result = await sponsor.submitSponsoredCreateAccount(tx);
  if ("hash" in result) return { status: 200, body: { hash: result.hash } };
  return { status: result.nonceConflict ? 409 : 400, body: { error: result.refused } };
}

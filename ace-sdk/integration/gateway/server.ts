/**
 * Reference gateway: one HTTP service holds the ACE-GF identity and mints invoice
 * eNFTs for desktop/enterprise clients (Excel/VBA, curl, line-of-business apps).
 *
 * This is a reference implementation, not a hardened production service. Put it
 * behind TLS, keep the gateway token and ACE-GF identity out of client workbooks,
 * and use an HSM/KMS-backed signer for production custody.
 */
import { timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { loadAcegfIdentity } from "@acechain/ace-account/node";
import { LocalInvoiceMinter } from "../local/typescript/minter.ts";
import {
  invoiceRequestFingerprint,
  normalizeInvoiceRequest,
  type InvoiceMinter,
  type InvoiceMintResult,
  type NormalizedInvoiceRequest,
} from "../shared/contract.ts";

export type InvoiceGatewayOptions = {
  minter: InvoiceMinter;
  /** Require `Authorization: Bearer <token>` on `/v1/*` when set. */
  authToken?: string;
  /** Reject raw recipient keys and require a signed contact card. Default true. */
  requireSignedContactCard?: boolean;
  /** Maximum JSON request body, default 1 MiB. */
  maxBodyBytes?: number;
  /** How long a successful `requestId` result is replayed, default 10 minutes. */
  idempotencyTtlMs?: number;
  log?: (line: string) => void;
};

type IdempotencyEntry = {
  fingerprint: string;
  createdAt: number;
  promise: Promise<InvoiceMintResult>;
};

type ErrorBody = { error: { code: string; message: string } };

class HttpError extends Error {
  constructor(readonly status: number, readonly code: string, message: string) {
    super(message);
  }
}

const DEFAULT_MAX_BODY_BYTES = 1024 * 1024;
const DEFAULT_IDEMPOTENCY_TTL_MS = 10 * 60 * 1000;

function sendJson(res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}): void {
  if (res.headersSent) return;
  const text = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(text),
    ...headers,
  });
  res.end(text);
}

function sendError(res: ServerResponse, status: number, code: string, message: string, headers: Record<string, string> = {}): void {
  const body: ErrorBody = { error: { code, message } };
  sendJson(res, status, body, headers);
}

function tokenMatches(actual: string, expected: string): boolean {
  const a = Buffer.from(actual, "utf8");
  const b = Buffer.from(expected, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}

function authorized(req: IncomingMessage, token: string): boolean {
  const header = req.headers.authorization;
  if (typeof header !== "string" || !header.startsWith("Bearer ")) return false;
  return tokenMatches(header.slice("Bearer ".length), token);
}

async function readJsonBody(req: IncomingMessage, maxBytes: number): Promise<unknown> {
  const chunks: Buffer[] = [];
  let total = 0;
  let tooLarge = false;
  for await (const chunk of req) {
    const buf = typeof chunk === "string" ? Buffer.from(chunk) : (chunk as Buffer);
    total += buf.length;
    if (total > maxBytes) {
      tooLarge = true;
      continue;
    }
    chunks.push(buf);
  }
  if (tooLarge) throw new HttpError(413, "PAYLOAD_TOO_LARGE", `request body exceeds ${maxBytes} bytes`);
  const text = Buffer.concat(chunks).toString("utf8");
  if (!text.trim()) throw new HttpError(400, "INVALID_JSON", "request body is empty");
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new HttpError(400, "INVALID_JSON", "request body is not valid JSON");
  }
}

export function createInvoiceGateway(options: InvoiceGatewayOptions): Server {
  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  const idempotencyTtlMs = options.idempotencyTtlMs ?? DEFAULT_IDEMPOTENCY_TTL_MS;
  const requireSignedContactCard = options.requireSignedContactCard ?? true;
  const log = options.log ?? (() => {});
  const idempotency = new Map<string, IdempotencyEntry>();

  function pruneIdempotency(now: number): void {
    for (const [key, entry] of idempotency) {
      if (now - entry.createdAt > idempotencyTtlMs) idempotency.delete(key);
    }
    while (idempotency.size > 1000) {
      const first = idempotency.keys().next().value as string | undefined;
      if (first === undefined) break;
      idempotency.delete(first);
    }
  }

  async function mint(request: NormalizedInvoiceRequest): Promise<InvoiceMintResult> {
    return options.minter.mintInvoice({
      ...(request.requestId !== undefined ? { requestId: request.requestId } : {}),
      invoice: request.invoice,
      recipient:
        request.recipient.source === "signed-card"
          ? {
              idCom: request.recipient.idCom,
              x25519: request.recipient.x25519,
              xkem: request.recipient.xkem,
              ...(request.recipient.subjectDid !== undefined ? { subjectDid: request.recipient.subjectDid } : {}),
            }
          : {
              idCom: request.recipient.idCom,
              x25519: request.recipient.x25519,
              xkem: request.recipient.xkem,
              ...(request.recipient.subjectDid !== undefined ? { subjectDid: request.recipient.subjectDid } : {}),
            },
      collection: {
        prefix: request.collection.prefix,
        name: request.collection.name,
        symbol: request.collection.symbol,
        baseUri: request.collection.baseUri,
      },
      registerGraphDocument: request.registerGraphDocument,
    });
  }

  async function handleMint(req: IncomingMessage, res: ServerResponse): Promise<void> {
    if (options.authToken && !authorized(req, options.authToken)) {
      sendError(res, 401, "UNAUTHORIZED", "missing or invalid gateway token", { "www-authenticate": "Bearer" });
      return;
    }
    let raw: unknown;
    try {
      raw = await readJsonBody(req, maxBodyBytes);
    } catch (error) {
      if (error instanceof HttpError) {
        sendError(res, error.status, error.code, error.message);
        return;
      }
      throw error;
    }
    let normalized: NormalizedInvoiceRequest;
    let fingerprintNormalized: NormalizedInvoiceRequest | undefined;
    try {
      normalized = normalizeInvoiceRequest(raw, { requireSignedCard: requireSignedContactCard });
      if (normalized.requestId !== undefined) {
        // Fingerprints must not change when defaults like issuedAt come from the clock.
        fingerprintNormalized = normalizeInvoiceRequest(raw, { requireSignedCard: requireSignedContactCard, nowSec: 0 });
      }
    } catch (error) {
      sendError(res, 400, "INVALID_REQUEST", error instanceof Error ? error.message : String(error));
      return;
    }

    if (normalized.requestId === undefined) {
      try {
        sendJson(res, 200, await mint(normalized));
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        log(`mint failed: ${message}`);
        sendError(res, 502, "MINT_FAILED", message);
      }
      return;
    }

    const now = Date.now();
    pruneIdempotency(now);
    const fingerprint = invoiceRequestFingerprint(fingerprintNormalized!);
    const existing = idempotency.get(normalized.requestId);
    if (existing) {
      if (existing.fingerprint !== fingerprint) {
        sendError(res, 409, "IDEMPOTENCY_CONFLICT", "requestId was already used with a different request");
        return;
      }
      try {
        const result = await existing.promise;
        sendJson(res, 200, result, { "idempotency-replayed": "true" });
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        sendError(res, 502, "MINT_FAILED", message);
      }
      return;
    }

    const entry = {
      fingerprint,
      createdAt: now,
      promise: Promise.resolve().then(() => mint(normalized)),
    } as IdempotencyEntry;
    entry.promise.catch(() => {
      if (idempotency.get(normalized.requestId!) === entry) idempotency.delete(normalized.requestId!);
    });
    idempotency.set(normalized.requestId, entry);
    try {
      sendJson(res, 200, await entry.promise);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      log(`mint failed: ${message}`);
      sendError(res, 502, "MINT_FAILED", message);
    }
  }

  async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const url = new URL(req.url ?? "/", "http://gateway.invalid");
    if (url.pathname === "/health") {
      if (req.method !== "GET") {
        sendError(res, 405, "METHOD_NOT_ALLOWED", "use GET /health", { allow: "GET" });
        return;
      }
      sendJson(res, 200, { ok: true, service: "ace-invoice-gateway" });
      return;
    }
    if (url.pathname === "/v1/invoices/mint") {
      if (req.method !== "POST") {
        sendError(res, 405, "METHOD_NOT_ALLOWED", "use POST /v1/invoices/mint", { allow: "POST" });
        return;
      }
      await handleMint(req, res);
      return;
    }
    sendError(res, 404, "NOT_FOUND", "unknown endpoint");
  }

  return createServer((req, res) => {
    void handle(req, res).catch((error: unknown) => {
      const message = error instanceof Error ? error.message : String(error);
      log(`request failed: ${message}`);
      sendError(res, 500, "INTERNAL_ERROR", "internal gateway error");
    });
  });
}

async function main(): Promise<void> {
  const identity = await loadAcegfIdentity();
  const minter = await LocalInvoiceMinter.open({
    ...identity,
    rpcUrl: required("RPC_URL"),
    chainId: Number(required("CHAIN_ID")),
  });
  const authToken = process.env.GATEWAY_AUTH_TOKEN?.trim() || undefined;
  const allowUnsigned = process.env.GATEWAY_ALLOW_UNSIGNED_RECIPIENT_KEYS?.trim() === "1";
  const maxBodyBytes = process.env.GATEWAY_MAX_BODY_BYTES
    ? Number(process.env.GATEWAY_MAX_BODY_BYTES)
    : undefined;
  const host = process.env.GATEWAY_HOST?.trim() || "127.0.0.1";
  const port = Number(process.env.GATEWAY_PORT?.trim() || "8787");
  const server = createInvoiceGateway({
    minter,
    ...(authToken ? { authToken } : {}),
    requireSignedContactCard: !allowUnsigned,
    ...(maxBodyBytes !== undefined ? { maxBodyBytes } : {}),
    log: (line) => console.error(`[gateway] ${line}`),
  });
  server.listen(port, host, () => {
    console.log(`ACE invoice gateway listening on http://${host}:${port}`);
    if (!authToken) console.warn("GATEWAY_AUTH_TOKEN is not set; /v1/* is unauthenticated (bind to loopback only)");
  });
  const shutdown = () => server.close(() => process.exit(0));
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

function required(name: string): string {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`set ${name}`);
  return value;
}

const entry = process.argv[1] ? resolve(process.argv[1]) : "";
if (entry && import.meta.url === pathToFileURL(entry).href) {
  await main();
}

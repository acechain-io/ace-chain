/** HTTP client for the reference invoice gateway; implements the shared InvoiceMinter interface. */
import type { InvoiceMinter, InvoiceMintRequest, InvoiceMintResult } from "../shared/contract.ts";

export type InvoiceGatewayClientOptions = {
  /** e.g. `http://127.0.0.1:8787` or `https://gateway.example.com`. */
  baseUrl: string;
  /** Sent as `Authorization: Bearer <token>` when set. */
  token?: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
};

export class InvoiceGatewayError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly code?: string,
  ) {
    super(message);
    this.name = "InvoiceGatewayError";
  }
}

export class InvoiceGatewayClient implements InvoiceMinter {
  readonly #baseUrl: string;
  readonly #token?: string;
  readonly #timeoutMs: number;
  readonly #fetch: typeof fetch;

  constructor(options: InvoiceGatewayClientOptions) {
    this.#baseUrl = options.baseUrl.replace(/\/+$/, "");
    this.#token = options.token;
    this.#timeoutMs = options.timeoutMs ?? 60_000;
    this.#fetch = options.fetchImpl ?? fetch;
  }

  async health(): Promise<{ ok: boolean; service: string }> {
    const response = await this.#request("GET", "/health");
    return response as { ok: boolean; service: string };
  }

  mintInvoice(request: InvoiceMintRequest): Promise<InvoiceMintResult> {
    return this.#request("POST", "/v1/invoices/mint", request) as Promise<InvoiceMintResult>;
  }

  async #request(method: string, path: string, body?: unknown): Promise<unknown> {
    const headers: Record<string, string> = {};
    if (body !== undefined) headers["content-type"] = "application/json";
    if (this.#token) headers.authorization = `Bearer ${this.#token}`;
    let response: Response;
    try {
      response = await this.#fetch(`${this.#baseUrl}${path}`, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: AbortSignal.timeout(this.#timeoutMs),
      });
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      throw new InvoiceGatewayError(`gateway ${method} ${path} failed: ${message}`, 0);
    }
    const text = await response.text();
    let parsed: unknown = null;
    if (text.trim()) {
      try {
        parsed = JSON.parse(text) as unknown;
      } catch {
        parsed = null;
      }
    }
    if (!response.ok) {
      const errorObj =
        parsed && typeof parsed === "object" && "error" in parsed
          ? (parsed as { error?: { code?: string; message?: string } }).error
          : undefined;
      const code = errorObj?.code;
      const message = errorObj?.message ?? (text.trim() || response.statusText);
      throw new InvoiceGatewayError(`gateway ${response.status}: ${message}`, response.status, code);
    }
    return parsed;
  }
}

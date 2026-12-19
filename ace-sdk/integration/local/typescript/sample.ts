/**
 * Mint one encrypted invoice eNFT (and optionally an `ace.invoice` graph document)
 * with a local ACE-GF identity.
 *
 *   ACEGF_ENV_FILE=./.acegf.env RPC_URL=https://testnet.acechain.io/rpc CHAIN_ID=122766 \
 *   RECIPIENT_CARD_FILE=./holder-card.json \
 *   npx tsx integration/local/typescript/sample.ts
 *
 * Optional: INVOICE_JSON_FILE=./invoice.json (an InvoiceInput object),
 * REGISTER_GRAPH_DOCUMENT=0, SELLER_NAME, BUYER_NAME.
 * The account needs ACE for fees. Amounts are integer minor units as decimal strings.
 */
import { readFileSync } from "node:fs";
import { AceTransactionFailed, loadAcegfIdentity } from "@acechain/ace-account/node";
import type { InvoiceInput } from "../../shared/contract.ts";
import { LocalInvoiceMinter } from "./minter.ts";

const identity = await loadAcegfIdentity();
const minter = await LocalInvoiceMinter.open({
  ...identity,
  rpcUrl: required("RPC_URL"),
  chainId: Number(required("CHAIN_ID")),
});

const runId = `SAMPLE-${Date.now().toString(36).toUpperCase()}`;
const invoiceFile = process.env.INVOICE_JSON_FILE?.trim();
const invoice: InvoiceInput = invoiceFile
  ? (JSON.parse(readFileSync(invoiceFile, "utf8")) as InvoiceInput)
  : {
      docNumber: `INV-${runId}`,
      legalId: `VAT-${runId}`,
      currency: "EUR",
      faceAmount: "100000",
      financingBase: "80000",
      sellerName: process.env.SELLER_NAME?.trim() || "Demo Seller",
      buyerName: process.env.BUYER_NAME?.trim() || "Demo Buyer",
      description: "Invoice minted from the local TypeScript integration sample",
      lineItems: [{ description: "Consulting services", quantity: "1", unitPrice: "100000", amount: "100000" }],
      source: { application: "typescript", sheet: "Invoice", row: 2 },
    };

const recipientCard = readFileSync(required("RECIPIENT_CARD_FILE"), "utf8");
const registerGraphDocument = process.env.REGISTER_GRAPH_DOCUMENT?.trim() !== "0";

try {
  const result = await minter.mintInvoice({
    requestId: `local-${runId}`,
    invoice,
    recipient: { card: recipientCard },
    registerGraphDocument,
  });
  console.log(JSON.stringify(result, null, 2));
} catch (error) {
  if (error instanceof AceTransactionFailed) {
    console.error(error.message);
    process.exitCode = 1;
  } else {
    throw error;
  }
}

function required(name: string): string {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`set ${name}`);
  return value;
}

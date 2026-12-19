/**
 * Local TypeScript integration: the process holds the ACE-GF identity and speaks
 * directly to ACE JSON-RPC using the published @acechain packages.
 */
import {
  AceNativeAccount,
  type AceNativeConfig,
  type NativeReceipt,
} from "@acechain/ace-account/node";
import {
  nftCreateCollectionPayload,
  nftMintUniqueEncryptedPayload,
  sealForRecipient,
} from "@acechain/ace-vc/node/issuer";
import { INVOICE_SCHEMA, buildCreateDocumentPayload, bytesToHex, hexToBytes } from "@acechain/ace-graph";
import {
  INVOICE_COMMITMENT_BINDS_PLAINTEXT,
  INVOICE_ITEM_FLAG_SOULBOUND,
  INVOICE_NFT_KIND,
  buildInvoicePlaintext,
  invoiceCollectionId,
  invoiceCollectionSeed,
  invoiceNftUri,
  normalizeInvoiceRequest,
  type InvoiceMinter,
  type InvoiceMintRequest,
  type InvoiceMintResult,
  type ResolvedRecipient,
} from "../../shared/contract.ts";
import {
  createRpcCall,
  getCollectionNextTokenId,
  getNftCollection,
  resolveMintedTokenId,
  type RpcCall,
} from "../../shared/rpc.ts";

export type InvoiceAccount = {
  readonly idCom: string;
  sendPayload(payload: Uint8Array): Promise<NativeReceipt>;
};

export type SealInvoice = (recipient: ResolvedRecipient, plaintext: Uint8Array) => Promise<Uint8Array>;

export type LocalInvoiceMinterConfig = {
  account: InvoiceAccount;
  seal: SealInvoice;
  rpcCall: RpcCall;
};

export type LocalInvoiceMinterOpenConfig = AceNativeConfig & {
  account?: InvoiceAccount;
  seal?: SealInvoice;
  rpcCall?: RpcCall;
};

export class LocalInvoiceMinter implements InvoiceMinter {
  readonly #cfg: LocalInvoiceMinterConfig;

  constructor(cfg: LocalInvoiceMinterConfig) {
    this.#cfg = cfg;
  }

  /**
   * Open the ACE-GF identity (mnemonic/passphrase, RPC URL, chain id) and prepare
   * encryption through the vendored wasm. The account pays fees for collection
   * creation, the encrypted mint, and the optional graph document.
   */
  static async open(cfg: LocalInvoiceMinterOpenConfig): Promise<LocalInvoiceMinter> {
    const account = cfg.account ?? (await AceNativeAccount.open(cfg));
    const rpcCall = cfg.rpcCall ?? createRpcCall(cfg.rpcUrl);
    const seal: SealInvoice =
      cfg.seal ??
      ((recipient, plaintext) => sealForRecipient(cfg, recipient, plaintext));
    return new LocalInvoiceMinter({ account, rpcCall, seal });
  }

  async mintInvoice(request: InvoiceMintRequest): Promise<InvoiceMintResult> {
    const normalized = normalizeInvoiceRequest(request);
    const { invoice, recipient, collection } = normalized;
    const issuerIdCom = this.#cfg.account.idCom;
    const plaintext = buildInvoicePlaintext(invoice, issuerIdCom, recipient.idCom);
    const envelope = await this.#cfg.seal(recipient, plaintext.bytes);
    if (envelope.length === 0) throw new Error("encryption returned an empty envelope");

    const contentCommitment = plaintext.sha256Hex;
    const uri = invoiceNftUri(contentCommitment);
    const seed = invoiceCollectionSeed(issuerIdCom, collection.prefix);
    const collectionId = invoiceCollectionId(issuerIdCom, collection.prefix);

    const existing = await getNftCollection(this.#cfg.rpcCall, collectionId).catch(() => null);
    if (!existing) {
      await this.#cfg.account.sendPayload(
        nftCreateCollectionPayload({
          collectionId,
          seed,
          flags: collection.flags,
          name: collection.name,
          symbol: collection.symbol,
          baseUri: collection.baseUri,
        }),
      );
    }
    const beforeNext = await getCollectionNextTokenId(this.#cfg.rpcCall, collectionId);

    const mintPayload = nftMintUniqueEncryptedPayload({
      collectionId,
      to: recipient.idCom,
      itemFlags: INVOICE_ITEM_FLAG_SOULBOUND,
      uri,
      contentCommitment,
      commitmentBinds: INVOICE_COMMITMENT_BINDS_PLAINTEXT,
      kind: INVOICE_NFT_KIND,
      envelope,
    });
    const mintReceipt = await this.#cfg.account.sendPayload(mintPayload);
    const tokenId = await resolveMintedTokenId({
      rpcCall: this.#cfg.rpcCall,
      collectionId,
      beforeNext,
      ownerIdCom: recipient.idCom,
      contentCommitment,
      uri,
    });

    const result: InvoiceMintResult = {
      issuerIdCom,
      recipientIdCom: recipient.idCom,
      collectionId,
      mintTx: mintReceipt.hash,
      blockSlot: mintReceipt.blockSlot,
      contentCommitment,
      uri,
      envelopeBytes: envelope.length,
    };
    if (tokenId !== undefined) result.tokenId = tokenId;
    if (normalized.requestId !== undefined) result.requestId = normalized.requestId;

    if (normalized.registerGraphDocument) {
      try {
        const doc = buildCreateDocumentPayload({
          schemaId: INVOICE_SCHEMA.id,
          schemaVersion: INVOICE_SCHEMA.version,
          schemaHash: INVOICE_SCHEMA.hash,
          issuer: hexToBytes(issuerIdCom),
          subject: hexToBytes(recipient.idCom),
          docType: "invoice",
          legalId: invoice.legalId,
          docNumber: invoice.docNumber,
          currency: invoice.currency,
          faceAmount: BigInt(invoice.faceAmount),
          financingBase: BigInt(invoice.financingBase),
          issuedAt: BigInt(invoice.issuedAt),
          dueAt: BigInt(invoice.dueAt),
          payloadHash: hexToBytes(contentCommitment),
          payloadUri: uri,
        });
        const graphReceipt = await this.#cfg.account.sendPayload(doc.payload);
        result.graphDocumentId = bytesToHex(doc.id);
        result.graphTx = graphReceipt.hash;
        result.graphBlockSlot = graphReceipt.blockSlot;
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        throw new Error(`invoice NFT minted (tx ${mintReceipt.hash}) but graph document failed: ${message}`);
      }
    }
    return result;
  }
}

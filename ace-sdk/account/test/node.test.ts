import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { chmod, mkdtemp, writeFile } from "node:fs/promises";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, it } from "node:test";
import {
  AceInclusionTimeout,
  AceNativeAccount,
  AceTransactionFailed,
  DEFAULT_EVM_GAS,
  defaultWasmDir,
  evmAddressOf,
  evmCallPayload,
  loadAceGf,
  loadAcegfIdentity,
  nativeWallet,
  signingMessage,
} from "../src/node/index.ts";

const CHAIN = 122766;

describe("byte layouts", () => {
  it("builds the EVM call payload the chain decodes", () => {
    const to = "0xa63000227CFEDe090C603EfEc3c9aE622A7f68BB";
    const payload = evmCallPayload(to, Buffer.from("deadbeef", "hex"), 5_000_000n, 7n);
    assert.equal(payload[0], 0x10);
    assert.equal(payload.subarray(1, 21).toString("hex"), to.slice(2).toLowerCase());
    assert.equal(payload.readBigUInt64LE(21), 7n);
    assert.equal(payload.readBigUInt64LE(29), 5_000_000n);
    assert.equal(payload.subarray(37).toString("hex"), "deadbeef");
    assert.throws(() => evmCallPayload("0x1234", Buffer.alloc(0)), /20-byte/);
  });

  it("builds the 89-byte message the ML-DSA key signs", () => {
    const payload = Buffer.from("0102", "hex");
    const idCom = Buffer.alloc(32, 0xab);
    const message = signingMessage(payload, idCom, CHAIN, 41242);
    assert.equal(message.length, 89);
    assert.equal(message[0], 2);
    assert.equal(message.subarray(1, 33).toString("hex"), createHash("sha256").update(payload).digest("hex"));
    assert.equal(message.subarray(33, 65).toString("hex"), idCom.toString("hex"));
    assert.equal(message.readUInt32LE(65), CHAIN);
    assert.equal(message.readUInt32LE(69), 41242);
    assert.ok(message.subarray(73).every((byte) => byte === 0), "context tag is zero");
  });

  it("derives the EVM address contracts see (value taken from the live testnet)", () => {
    // The Solana-flow credit identity registered as the Exchange depositRelayer on 2026-10-21.
    const idCom = "572e514d63c6f714181ae761db2a1b402e39f130c3eef51e673bd64c017d4b14";
    assert.equal(evmAddressOf(idCom), "0x12734cd697e4a324bdfac3a9842ee473f551af24");
  });
});

describe("identity loading", () => {
  it("reads an .acegf.env file like the deploy script does", async () => {
    const dir = await mkdtemp(join(tmpdir(), "acegf-"));
    const file = join(dir, ".acegf.env");
    const words = Array.from({ length: 24 }, (_, i) => `w${i}`).join(" ");
    await writeFile(file, `# comment\nACEGF_MNEMONIC="${words}"\nACEGF_PASSPHRASE='p ass'\nOTHER=1\n`, { mode: 0o600 });
    const identity = await loadAcegfIdentity({ ACEGF_ENV_FILE: file } as NodeJS.ProcessEnv);
    assert.equal(identity.mnemonic, words);
    assert.equal(identity.passphrase, "p ass");
  });

  it("refuses an .acegf.env file that group or others can read", async () => {
    const dir = await mkdtemp(join(tmpdir(), "acegf-"));
    const file = join(dir, ".acegf.env");
    await writeFile(file, `ACEGF_MNEMONIC="${Array.from({ length: 24 }, (_, i) => `w${i}`).join(" ")}"\n`);
    await chmod(file, 0o644);
    await assert.rejects(loadAcegfIdentity({ ACEGF_ENV_FILE: file } as NodeJS.ProcessEnv), /chmod 600/);
  });

  it("fails clearly without a mnemonic", async () => {
    await assert.rejects(loadAcegfIdentity({} as NodeJS.ProcessEnv), /ACEGF_MNEMONIC/);
  });
});

describe("account against a fake ACE node", () => {
  let server: Server;
  let rpcUrl: string;
  let account: AceNativeAccount;
  const calls: { method: string; params: unknown[] }[] = [];
  let failNext = false;
  let failStatus = false;
  let failSubmit = false;
  let notIncluded = false;
  let identity: { mnemonic: string; passphrase: string };

  before(async () => {
    server = createServer((req, res) => {
      let raw = "";
      req.on("data", (chunk) => (raw += chunk));
      req.on("end", () => {
        const { method, params } = JSON.parse(raw);
        calls.push({ method, params });
        const reply = (result: unknown) => res.end(JSON.stringify({ jsonrpc: "2.0", id: 1, result }));
        const fail = (message: string) => res.end(JSON.stringify({ jsonrpc: "2.0", id: 1, error: { message } }));
        if (method === "ace_getNetworkStatus") return failStatus ? fail("node unavailable") : reply({ current_slot: 500 });
        if (method === "ace_submitSignedPayload") return failSubmit ? fail("submit failed") : reply("abc123");
        if (method === "ace_getTransactionReceipt") {
          if (notIncluded) return reply(null);
          if (failNext) return reply({ status: false, error: "execution reverted" });
          return reply({ status: true, external_transaction_hash: "ff".repeat(32), block_slot: 501 });
        }
        if (method === "ace_getAccount") return reply({ balance: 999_960_000 });
        res.end(JSON.stringify({ jsonrpc: "2.0", id: 1, error: { message: `unexpected ${method}` } }));
      });
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    rpcUrl = `http://127.0.0.1:${(server.address() as { port: number }).port}`;

    // A throwaway identity: generated in-process, never written anywhere.
    const wasm = await loadAceGf(defaultWasmDir());
    const passphrase = "Test-Passphrase-1-ok!";
    const generated = (wasm as any).generate_wasm(passphrase) as { mnemonic: string };
    identity = { mnemonic: generated.mnemonic, passphrase };
    account = await AceNativeAccount.open({ mnemonic: generated.mnemonic, passphrase, rpcUrl, chainId: CHAIN });
  });

  after(() => server.close());

  it("derives a stable identity and address", () => {
    assert.match(account.idCom, /^[0-9a-f]{64}$/);
    assert.equal(account.address, evmAddressOf(account.idCom));
    assert.equal(account.publicKey.length, 1312 * 2, "ML-DSA-44 public key is 1312 bytes");
  });

  it("signs and submits an EVM call, then returns the EVM hash once included", async () => {
    calls.length = 0;
    const receipt = await account.send({ to: "0xa63000227CFEDe090C603EfEc3c9aE622A7f68BB", data: "0xdeadbeef", gas: 10n });
    assert.equal(receipt.externalHash, `0x${"ff".repeat(32)}`);
    assert.equal(receipt.blockSlot, 501);
    const submit = calls.find((c) => c.method === "ace_submitSignedPayload")!;
    const [idCom, payloadHex, signatureHex, publicKey, chainId, slot] = submit.params as [string, string, string, string, number, number];
    assert.equal(idCom, account.idCom);
    assert.equal(chainId, CHAIN);
    assert.equal(slot, 500);
    assert.equal(publicKey, account.publicKey);
    assert.equal(signatureHex.length, 2420 * 2, "ML-DSA-44 signature is 2420 bytes");
    const payload = Buffer.from(payloadHex, "hex");
    assert.equal(payload.readBigUInt64LE(29), 1_000_000n, "a tiny estimate is raised to the floor");
  });

  it("declares a default gas that fits one Paperps call, and keeps an estimate the caller passes", async () => {
    calls.length = 0;
    await account.send({ to: "0xa63000227CFEDe090C603EfEc3c9aE622A7f68BB", data: "0x00" });
    await account.send({ to: "0xa63000227CFEDe090C603EfEc3c9aE622A7f68BB", data: "0x00", gas: 3_456_789n });
    const declared = calls.filter((c) => c.method === "ace_submitSignedPayload").map((c) => Buffer.from(c.params[1] as string, "hex").readBigUInt64LE(29));
    assert.deepEqual(declared, [2_000_000n, 3_456_789n]);
    assert.equal(DEFAULT_EVM_GAS, 2_000_000n);
  });

  it("an inclusion timeout carries the 0x hash, so the caller can keep waiting on the transaction", async () => {
    const impatient = await AceNativeAccount.open({ ...identity, rpcUrl, chainId: CHAIN, receiptTimeoutMs: 50 });
    notIncluded = true;
    try {
      await assert.rejects(
        impatient.send({ to: "0xa63000227CFEDe090C603EfEc3c9aE622A7f68BB", data: "0x00" }),
        (e: unknown) => e instanceof AceInclusionTimeout && e.hash === "0xabc123" && (e as { notSubmitted?: boolean }).notSubmitted === undefined,
      );
    } finally {
      notIncluded = false;
    }
  });

  it("rejects a call the chain included but did not run", async () => {
    failNext = true;
    try {
      await assert.rejects(account.send({ to: "0xa63000227CFEDe090C603EfEc3c9aE622A7f68BB", data: "0x00" }), AceTransactionFailed);
    } finally {
      failNext = false;
    }
  });

  it("marks an error before anything was submitted, so the caller knows the call did not run", async () => {
    calls.length = 0;
    failStatus = true;
    try {
      await assert.rejects(account.send({ to: "0xa63000227CFEDe090C603EfEc3c9aE622A7f68BB", data: "0x00" }), (e: { notSubmitted?: boolean }) => e.notSubmitted === true);
    } finally {
      failStatus = false;
    }
    assert.ok(!calls.some((c) => c.method === "ace_submitSignedPayload"), "nothing was submitted");
  });

  it("does not mark an error from the submit call or after it: the payload may have been accepted", async () => {
    failSubmit = true;
    try {
      await assert.rejects(account.send({ to: "0xa63000227CFEDe090C603EfEc3c9aE622A7f68BB", data: "0x00" }), (e: { notSubmitted?: boolean }) => e.notSubmitted === undefined);
    } finally {
      failSubmit = false;
    }
    failNext = true;
    try {
      await assert.rejects(account.send({ to: "0xa63000227CFEDe090C603EfEc3c9aE622A7f68BB", data: "0x00" }), (e: { notSubmitted?: boolean }) => e.notSubmitted === undefined);
    } finally {
      failNext = false;
    }
  });

  it("logs the phases of a failed send", async () => {
    const lines: string[] = [];
    const realLog = console.log;
    console.log = (line: string) => void lines.push(String(line));
    failStatus = true;
    try {
      await account.send({ to: "0xa63000227CFEDe090C603EfEc3c9aE622A7f68BB", data: "0x00" }).catch(() => undefined);
    } finally {
      failStatus = false;
      console.log = realLog;
    }
    const line = lines.map((l) => { try { return JSON.parse(l) as Record<string, unknown>; } catch { return {}; } }).find((l) => l.event === "ace_send");
    assert.ok(line, "a failed send is logged");
    assert.equal(line!.submitted, false);
    for (const k of ["totalMs", "statusMs", "submitMs", "receiptMs"]) assert.equal(typeof line![k], "number", k);
  });

  it("sends calls from one account one at a time", async () => {
    calls.length = 0;
    await Promise.all([1, 2, 3].map((i) => account.send({ to: "0xa63000227CFEDe090C603EfEc3c9aE622A7f68BB", data: `0x0${i}` })));
    const order = calls.map((c) => c.method).filter((m) => m !== "ace_getNetworkStatus");
    assert.deepEqual(order, [
      "ace_submitSignedPayload", "ace_getTransactionReceipt",
      "ace_submitSignedPayload", "ace_getTransactionReceipt",
      "ace_submitSignedPayload", "ace_getTransactionReceipt",
    ]);
  });

  it("reads the fee balance", async () => {
    assert.equal(await account.balance(), 999_960_000n);
  });

  it("adapts to the viem wallet shape", async () => {
    const wallet = nativeWallet(account, ({ functionName }) => `0x${Buffer.from(functionName).toString("hex")}`);
    assert.equal(wallet.account.address, account.address);
    const hash = await wallet.writeContract({ address: "0xa63000227CFEDe090C603EfEc3c9aE622A7f68BB", abi: [], functionName: "execute", nonce: 9 });
    assert.equal(hash, `0x${"ff".repeat(32)}`);
  });
});

#!/usr/bin/env python3
"""Deploy HelloStorage.sol to ACE EVM and TVM on a local solo node.

EVM path: eth_sendRawTransaction (empty `to` = CREATE)
TVM path: ace_sendRawTransaction with Tron CreateSmartContract protobuf

Both use the same Solidity init bytecode. Accounts must exist at the
legacy idcoms (inject into genesis before node start).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
import urllib.request
from pathlib import Path

from eth_account import Account
from eth_keys import keys
from eth_utils import to_checksum_address


CHAIN_ID = 122766
RPC_DEFAULT = "http://127.0.0.1:18545"

EVM_KEY = hashlib.sha256(b"ace-local-solidity-deployer:evm").digest()
TRON_KEY = hashlib.sha256(b"ace-local-solidity-deployer:tron").digest()


def legacy_idcom(domain: bytes, addr20: bytes) -> str:
    return hashlib.sha256(domain + addr20).hexdigest()


def rpc(url: str, method: str, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.loads(resp.read().decode())
    if "error" in data and data["error"]:
        raise RuntimeError(f"{method} error: {data['error']}")
    return data["result"]


def wait_receipt(url: str, tx_hash: str, timeout_s: float = 90.0):
    h = tx_hash if tx_hash.startswith("0x") else "0x" + tx_hash
    bare = h[2:]
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        for method, arg in (
            ("eth_getTransactionReceipt", h),
            ("ace_getTransactionReceipt", bare),
            ("ace_getTransactionReceipt", h),
        ):
            try:
                receipt = rpc(url, method, [arg])
                if receipt:
                    return receipt
            except Exception:
                pass
        time.sleep(0.5)
    raise TimeoutError(f"no receipt for {tx_hash} within {timeout_s}s")


def load_init_code(bin_path: Path) -> bytes:
    raw = bin_path.read_text().strip()
    if raw.startswith("0x"):
        raw = raw[2:]
    return bytes.fromhex(raw)


def deploy_evm(url: str, init_code: bytes) -> dict:
    acct = Account.from_key(EVM_KEY)
    nonce = int(rpc(url, "eth_getTransactionCount", [acct.address, "latest"]), 16)
    bal = rpc(url, "eth_getBalance", [acct.address, "latest"])
    print(f"[EVM] deployer={acct.address} nonce={nonce} balance={bal}")
    print(f"[EVM] legacy_idcom={legacy_idcom(b'ace-legacy-evm', bytes.fromhex(acct.address[2:]))}")

    signed = acct.sign_transaction(
        {
            "nonce": nonce,
            "gasPrice": 0,
            "gas": 3_000_000,
            "value": 0,
            "data": init_code,
            "chainId": CHAIN_ID,
            # empty `to` => contract create
        }
    )
    raw_hex = "0x" + signed.raw_transaction.hex()
    tx_hash = rpc(url, "eth_sendRawTransaction", [raw_hex])
    print(f"[EVM] eth_sendRawTransaction -> {tx_hash}")
    receipt = wait_receipt(url, tx_hash)
    print(f"[EVM] receipt keys={list(receipt.keys()) if isinstance(receipt, dict) else type(receipt)}")
    print(f"[EVM] receipt={json.dumps(receipt, indent=2)[:1200]}")
    contract = None
    if isinstance(receipt, dict):
        contract = receipt.get("contractAddress") or receipt.get("contract_address")
    code = None
    if contract:
        code = rpc(url, "eth_getCode", [contract, "latest"])
        print(f"[EVM] contract={contract} code_len={len(code or '')}")
    return {"tx_hash": tx_hash, "receipt": receipt, "contract": contract, "code": code}


# ── Tron protobuf (mirrors ace-n-vm/src/raw_tron.rs tests) ───────────────────

def encode_varint(value: int) -> bytes:
    out = bytearray()
    while True:
        b = value & 0x7F
        value >>= 7
        out.append(b | (0x80 if value else 0))
        if not value:
            break
    return bytes(out)


def write_pb_bytes(buf: bytearray, field: int, data: bytes) -> None:
    buf.extend(encode_varint((field << 3) | 2))
    buf.extend(encode_varint(len(data)))
    buf.extend(data)


def write_pb_varint_field(buf: bytearray, field: int, value: int) -> None:
    buf.extend(encode_varint((field << 3) | 0))
    buf.extend(encode_varint(value))


def build_smart_contract(origin: bytes, bytecode: bytes, call_value: int = 0) -> bytes:
    # Field numbers match Tron protocol.SmartContract / raw_tron.rs test helper.
    out = bytearray()
    write_pb_bytes(out, 1, b"\x41" + origin)  # origin_address
    write_pb_bytes(out, 4, bytecode)  # bytecode
    write_pb_varint_field(out, 5, call_value)  # call_value
    write_pb_varint_field(out, 6, 100)  # consume_user_resource_percent
    write_pb_bytes(out, 7, b"HelloStorage")  # name
    write_pb_varint_field(out, 8, 10_000_000)  # origin_energy_limit
    return bytes(out)


def build_create_parameter(owner: bytes, new_contract: bytes) -> bytes:
    out = bytearray()
    write_pb_bytes(out, 1, b"\x41" + owner)
    write_pb_bytes(out, 2, new_contract)
    return bytes(out)


def build_tron_create_tx(owner: bytes, bytecode: bytes, sk: keys.PrivateKey) -> bytes:
    new_contract = build_smart_contract(owner, bytecode, 0)
    parameter = build_create_parameter(owner, new_contract)

    any_msg = bytearray()
    write_pb_bytes(any_msg, 1, b"type.googleapis.com/protocol.CreateSmartContract")
    write_pb_bytes(any_msg, 2, parameter)

    contract = bytearray()
    write_pb_varint_field(contract, 1, 30)  # CreateSmartContract
    write_pb_bytes(contract, 2, bytes(any_msg))

    raw = bytearray()
    write_pb_bytes(raw, 11, bytes(contract))  # raw_data.contract

    raw_bytes = bytes(raw)
    digest = hashlib.sha256(raw_bytes).digest()
    sig = sk.sign_msg_hash(digest)  # 65-byte r||s||v
    sig_bytes = sig.to_bytes()

    tx = bytearray()
    write_pb_bytes(tx, 1, raw_bytes)
    write_pb_bytes(tx, 2, sig_bytes)
    return bytes(tx)


def deploy_tvm(url: str, init_code: bytes) -> dict:
    sk = keys.PrivateKey(TRON_KEY)
    addr = sk.public_key.to_canonical_address()
    idcom = legacy_idcom(b"ace-legacy-tron", addr)
    print(f"[TVM] deployer={to_checksum_address('0x' + addr.hex())} legacy_idcom={idcom}")
    try:
        print(f"[TVM] ace_getBalance={rpc(url, 'ace_getBalance', [idcom])}")
    except Exception as e:
        print(f"[TVM] ace_getBalance warn: {e}")

    before = {
        (r.get("transaction_hash") or "")
        for r in (rpc(url, "ace_getTransactionsByAccount", [idcom, 20]) or [])
    }

    tx_bytes = build_tron_create_tx(addr, init_code, sk)
    tx_hash = rpc(url, "ace_sendRawTransaction", [tx_bytes.hex()])
    print(f"[TVM] ace_sendRawTransaction -> {tx_hash}")

    # Tron receipts are currently indexed under a different hash than the
    # mempool/submit hash returned by ace_sendRawTransaction. Prefer the
    # account history receipt (status + contract_address + code_hash).
    receipt = None
    deadline = time.time() + 90.0
    while time.time() < deadline and receipt is None:
        try:
            hist = rpc(url, "ace_getTransactionsByAccount", [idcom, 20]) or []
            for r in hist:
                h = r.get("transaction_hash") or ""
                if h and h not in before and r.get("contract_address"):
                    receipt = r
                    break
                if h == tx_hash or r.get("external_transaction_hash") == tx_hash:
                    receipt = r
                    break
        except Exception:
            pass
        if receipt is None:
            try:
                receipt = wait_receipt(url, tx_hash, timeout_s=1.0)
            except TimeoutError:
                pass
        time.sleep(0.3)

    if receipt is None:
        raise TimeoutError(f"no TVM receipt for submit hash {tx_hash}")

    print(f"[TVM] receipt={json.dumps(receipt, indent=2)[:1200]}")
    return {
        "tx_hash": tx_hash,
        "receipt_hash": receipt.get("transaction_hash"),
        "contract": receipt.get("contract_address"),
        "receipt": receipt,
    }


def print_genesis_accounts():
    evm = Account.from_key(EVM_KEY)
    tron_addr = keys.PrivateKey(TRON_KEY).public_key.to_canonical_address()
    print(
        json.dumps(
            [
                {
                    "id_com": legacy_idcom(b"ace-legacy-evm", bytes.fromhex(evm.address[2:])),
                    "balance": 10_000_000_000_000,
                    "note": f"EVM deployer {evm.address}",
                },
                {
                    "id_com": legacy_idcom(b"ace-legacy-tron", tron_addr),
                    "balance": 10_000_000_000_000,
                    "note": f"TVM deployer 0x{tron_addr.hex()}",
                },
            ],
            indent=2,
        )
    )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rpc", default=RPC_DEFAULT)
    ap.add_argument("--bin", default=str(Path(__file__).parent / "build" / "HelloStorage.bin"))
    ap.add_argument("--print-genesis-accounts", action="store_true")
    ap.add_argument("--evm-only", action="store_true")
    ap.add_argument("--tvm-only", action="store_true")
    args = ap.parse_args()

    if args.print_genesis_accounts:
        print_genesis_accounts()
        return 0

    init_code = load_init_code(Path(args.bin))
    print(f"init_code bytes={len(init_code)}")
    print(f"eth_chainId={rpc(args.rpc, 'eth_chainId', [])} (expect 0x{CHAIN_ID:x})")
    print(f"eth_blockNumber={rpc(args.rpc, 'eth_blockNumber', [])}")

    results = {}
    if not args.tvm_only:
        results["evm"] = deploy_evm(args.rpc, init_code)
    if not args.evm_only:
        results["tvm"] = deploy_tvm(args.rpc, init_code)

    print("\n=== SUMMARY ===")
    print(
        json.dumps(
            {
                k: {kk: vv for kk, vv in v.items() if kk != "receipt"}
                for k, v in results.items()
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as e:
        print(f"FATAL: {e}", file=sys.stderr)
        raise

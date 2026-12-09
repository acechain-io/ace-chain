#!/usr/bin/env python3
"""Minimal solana-light deploy/invoke helper (local or testnet RPC).

Builds ACE opcode payloads for:
  - 0x25 deploy (program_id || kind || code)
  - 0x20 invoke with optional meta-flags (0x80|n)

This script prints hex payloads and optional JSON-RPC submit stubs.
Signing is left to the wallet / `ace_submitSignedPayload` path — see Portal.

Usage:
  python3 examples/svm-light/deploy_invoke.py --print-deploy \\
      --program-id <64-hex> --kind 0 --code-file prog.bin

  python3 examples/svm-light/deploy_invoke.py --print-invoke \\
      --program-id <64-hex> --account <64-hex>:w --data 00
"""

from __future__ import annotations

import argparse
import json
import sys


def h2b(s: str) -> bytes:
    s = s[2:] if s.startswith("0x") else s
    return bytes.fromhex(s)


def b2h(b: bytes) -> str:
    return "0x" + b.hex()


def encode_deploy(program_id: bytes, kind: int, code: bytes) -> bytes:
    if len(program_id) != 32:
        raise SystemExit("program_id must be 32 bytes")
    return bytes([0x25]) + program_id + bytes([kind]) + code


def encode_invoke(
    program_id: bytes,
    accounts: list[tuple[bytes, bool, bool]],
    data: bytes,
    with_flags: bool,
) -> bytes:
    if len(program_id) != 32:
        raise SystemExit("program_id must be 32 bytes")
    if len(accounts) > 16:
        raise SystemExit("max 16 accounts (solana-light)")
    n = len(accounts)
    out = bytearray([0x20])
    out.extend(program_id)
    if with_flags:
        out.append(0x80 | n)
        for pubkey, is_signer, is_writable in accounts:
            if len(pubkey) != 32:
                raise SystemExit("account pubkey must be 32 bytes")
            out.extend(pubkey)
            flags = (0x01 if is_signer else 0) | (0x02 if is_writable else 0)
            out.append(flags)
    else:
        out.append(n)
        for pubkey, _s, _w in accounts:
            out.extend(pubkey)
    out.extend(data)
    return bytes(out)


def parse_account(spec: str) -> tuple[bytes, bool, bool]:
    # forms: <hex> | <hex>:w | <hex>:r | <hex>:sw
    parts = spec.split(":")
    pk = h2b(parts[0])
    flags = parts[1] if len(parts) > 1 else "w"
    is_signer = "s" in flags
    is_writable = "w" in flags or flags == ""
    if "r" in flags and "w" not in flags:
        is_writable = False
    return pk, is_signer, is_writable


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--print-deploy", action="store_true")
    ap.add_argument("--print-invoke", action="store_true")
    ap.add_argument("--program-id", required=True, help="32-byte hex")
    ap.add_argument("--kind", type=int, default=0, help="0=text 1=ELF")
    ap.add_argument("--code-file", help="path to program bytes")
    ap.add_argument("--account", action="append", default=[], help="pubkey hex[:flags]")
    ap.add_argument("--data", default="", help="instruction data hex")
    ap.add_argument("--legacy-metas", action="store_true", help="omit 0x80 flag bit")
    ap.add_argument("--rpc", default="", help="if set, print curl for ace_submitSignedPayload stub")
    args = ap.parse_args()

    pid = h2b(args.program_id)
    if args.print_deploy:
        if not args.code_file:
            raise SystemExit("--code-file required for deploy")
        code = open(args.code_file, "rb").read()
        payload = encode_deploy(pid, args.kind, code)
        print(b2h(payload))
        if args.rpc:
            print(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "ace_submitSignedPayload",
                        "params": ["<signed-attestation-over-payload>", b2h(payload)],
                    }
                ),
                file=sys.stderr,
            )
        return

    if args.print_invoke:
        accounts = [parse_account(a) for a in args.account]
        data = h2b(args.data) if args.data else b""
        payload = encode_invoke(pid, accounts, data, with_flags=not args.legacy_metas)
        print(b2h(payload))
        return

    ap.print_help()
    raise SystemExit(2)


if __name__ == "__main__":
    main()

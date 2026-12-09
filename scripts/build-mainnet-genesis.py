#!/usr/bin/env python3
"""Build networks/mainnet/genesis.json and GENESIS.sha256 from public material only.

  python3 scripts/build-mainnet-genesis.py --public <ceremony>/public.json --founder founder.json \
      --genesis-time-ms <ms> --founder-balance <base units> [--out-dir networks/mainnet]

founder.json: {"id_com": "<64 hex or ace1… address>", "auth_pubkey": "<hex: 32-byte Ed25519 or 1312-byte ML-DSA>"},
exported from the ACE-GF wallet. The mainnet profile pins PNS09 and registers the native BTC mapping.
--network testnet builds the testnet genesis from the same template (chain id 122766, prefix acet, Bitcoin Testnet4,
at least 3 validators): the testnet is configured like mainnet.
--network devnet: the local devnet (chain id 122756, prefix aced, Bitcoin regtest, one validator or more).
Each selected external vault gets its own committee and approved relayer. Native BTC value operations require an
operator-provided vault and cap. Bitcoin light-client and vault inputs use the node's genesis JSON representation.

Encrypted lane: every validator in public.json
carries a 1312-byte ML-DSA-44 signing_pubkey, kem_ek (its 1184-byte period-0 ML-KEM-768 key, derived by ACE-GF) and
kem_signature (2420-byte ML-DSA-44 signature over the registration message, which includes the genesis hash). The keys
are not part of the genesis state, so the genesis hash does not depend on them: build once, read the genesis hash from
the node's genesis check, have each validator derive and sign its key, add both fields and build again. The node
verifies the keys and signatures; this tool checks only their lengths.
"""
import argparse
import hashlib
import json
import os
import sys

CHAIN_ID = 122776
HRP = "ace"  # ace-runtime native_identity: NativeNetwork::Mainnet
# --network: chain id, address prefix (NativeNetwork), Bitcoin network of the light client and vault, minimum validators.
NETWORKS = {"mainnet": (122776, "ace", "Mainnet", 4), "testnet": (122766, "acet", "Testnet4", 3),
            "devnet": (122756, "aced", "Regtest", 1)}
ACE = 10**9  # native base units per ACE
MAX_SUPPLY = 10**9 * ACE  # ace-consensus rewards::MAX_SUPPLY; caps genesis balances plus all rewards
PHASE_B_EPOCH = 1  # the Base vault's first committee epoch
PHASE_B_STAKE = 100  # equal weight per validator, as the genesis validators' stake
VAULT_ATTESTORS = {"base": "phase_b_attestor", "tron": "phase_b_tron_attestor", "aptos": "phase_b_aptos_attestor"}
CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
# MEV-ACE encrypted lane, from genesis and the same on every network. Bucket byte lengths are ace_te::SIZE_BUCKETS.
# Each bucket's gas_limit and encrypted_byte_fee are placeholder values.
MEV_ACE_ENCRYPTED = {
    "kem_period_blocks": 216_000, "max_committee_size": 64,
    "max_encrypted_bytes_per_block": 4 * 1024 * 1024, "reencap_budget_per_block": 8192,
    "max_pending_envelopes_per_payer": 16, "max_encrypted_mempool_bytes": 256 * 1024 * 1024,
    "size_buckets": [{"bytes": b, "gas_limit": g} for b, g in
                     [(512, 1_000_000), (2048, 3_000_000), (8192, 10_000_000), (32768, 30_000_000),
                      (131072, 30_000_000)]],
    "encrypted_byte_fee": 10,
}
# Validator bond, a general genesis parameter of every chain: locked at genesis from each genesis validator's account
# and at admission from each admitted validator's account. Placeholder value.
VALIDATOR_BOND = 1000 * ACE
ML_DSA_44_PK, ML_KEM_768_EK, ML_DSA_44_SIG = 1312, 1184, 2420


def _polymod(values):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (top >> i) & 1 else 0
    return chk


def _convertbits(data, frombits, tobits):
    acc, bits, ret, maxv = 0, 0, [], (1 << tobits) - 1
    for b in data:
        acc = (acc << frombits) | b
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if bits:
        ret.append((acc << (tobits - bits)) & maxv)
    return ret


def native_address(id_hex: str) -> str:
    """ACE's native address: Bech32m of a zero type byte and the 32-byte id (encode_native_address)."""
    raw = bytes.fromhex(id_hex.removeprefix("0x"))
    if len(raw) != 32:
        raise SystemExit(f"id must be 32 bytes: {id_hex}")
    data = _convertbits(bytes([0]) + raw, 8, 5)  # type byte 0 and the id, converted together
    hrp_exp = [ord(c) >> 5 for c in HRP] + [0] + [ord(c) & 31 for c in HRP]
    pm = _polymod(hrp_exp + data + [0] * 6) ^ 0x2BC830A3
    return HRP + "1" + "".join(CHARSET[d] for d in data + [(pm >> 5 * (5 - i)) & 31 for i in range(6)])


def id_hex(raw: str, what) -> str:
    """The 32-byte account id as 64 hex, given either as 64 hex or as an ace1… address.

    An address is accepted only if it decodes to type byte 0 and a 32-byte id and re-encodes to exactly the same
    string, which checks the HRP, the Bech32m checksum, the padding and the lowercase form."""
    if not raw.startswith(HRP + "1"):
        return hex_key(raw, (32,), what)
    data = [CHARSET.find(c) for c in raw[len(HRP) + 1:]]
    body = _convertbits(data[:-6], 5, 8) if len(data) > 6 and -1 not in data else []
    if len(body) < 33 or body[0] != 0 or native_address(bytes(body[1:33]).hex()) != raw:
        raise SystemExit(f"{what}: not a valid {HRP}1 address (Bech32m, type byte 0, 32-byte id): {raw}")
    return bytes(body[1:33]).hex()


def account_id(raw: str, what) -> str:
    return native_address(id_hex(raw, what))


def hex_key(raw: str, sizes, what):
    h = raw.removeprefix("0x").lower()
    if len(h) not in [2 * n for n in sizes] or any(c not in "0123456789abcdef" for c in h):
        raise SystemExit(f"{what}: expected {sizes} bytes of hex")
    return h


def _keccak256(data: bytes) -> bytes:
    """Keccak-256 as Ethereum uses it (padding byte 0x01; hashlib only has SHA3-256, which pads with 0x06)."""
    def rol(v, n):
        return ((v << n) | (v >> (64 - n))) & (2**64 - 1) if n else v

    rate = 136
    msg = bytearray(data) + b"\x01" + bytes(-(len(data) + 1) % rate)
    msg[-1] |= 0x80
    lanes = [[0] * 5 for _ in range(5)]
    for off in range(0, len(msg), rate):
        for i in range(rate // 8):
            lanes[i % 5][i // 5] ^= int.from_bytes(msg[off + 8 * i:off + 8 * i + 8], "little")
        r = 1
        for _ in range(24):
            c = [lanes[x][0] ^ lanes[x][1] ^ lanes[x][2] ^ lanes[x][3] ^ lanes[x][4] for x in range(5)]
            d = [c[(x + 4) % 5] ^ rol(c[(x + 1) % 5], 1) for x in range(5)]
            lanes = [[lanes[x][y] ^ d[x] for y in range(5)] for x in range(5)]
            x, y, cur = 1, 0, lanes[1][0]
            for t in range(24):
                x, y = y, (2 * x + 3 * y) % 5
                cur, lanes[x][y] = lanes[x][y], rol(cur, (t + 1) * (t + 2) // 2 % 64)
            for y in range(5):
                row = [lanes[x][y] for x in range(5)]
                for x in range(5):
                    lanes[x][y] = row[x] ^ (~row[(x + 1) % 5] & row[(x + 2) % 5])
            for j in range(7):
                r = ((r << 1) ^ ((r >> 7) * 0x71)) % 256
                if r & 2:
                    lanes[0][0] ^= 1 << ((1 << j) - 1)
    return b"".join(lanes[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


def evm_address(raw: str, what) -> str:
    """A 0x-prefixed 20-byte address, all lowercase or with a valid EIP-55 checksum; returned as given."""
    h = raw[2:] if raw.startswith("0x") else ""
    ok = len(h) == 40 and all(c in "0123456789abcdefABCDEF" for c in h)
    if ok and h != h.lower():
        digest = _keccak256(h.lower().encode()).hex()
        ok = all(c == (c.upper() if int(digest[i], 16) >= 8 else c.lower()) for i, c in enumerate(h))
    if not ok:
        raise SystemExit(f"{what}: expected a lowercase or EIP-55 checksummed 0x address, got {raw}")
    return raw


def vault_committee(destination, validators):
    members = []
    keys = set()
    for v in validators:
        field = VAULT_ATTESTORS[destination]
        if field not in v:
            raise SystemExit(f"{v['name']} missing {field} for {destination}")
        key = ("0x" + hex_key(v[field], (32,), field) if destination == "aptos"
               else evm_address(v[field], field))
        if not int(key, 16) or key.lower() in keys:
            raise SystemExit(f"{destination} committee contains a zero or repeated signing key")
        keys.add(key.lower())
        members.append(f"0x{id_hex(v['id_com'], 'validator id')}:{key}:{PHASE_B_STAKE}")
    return {"destination": destination, "epoch": PHASE_B_EPOCH,
            "scheme": "ed25519" if destination == "aptos" else "secp256k1", "validators": members}


def main():
    global CHAIN_ID, HRP
    ap = argparse.ArgumentParser()
    ap.add_argument("--network", choices=sorted(NETWORKS), default="mainnet")
    ap.add_argument("--public", required=True)
    ap.add_argument("--founder", required=True)
    ap.add_argument("--genesis-time-ms", required=True, type=int)
    ap.add_argument("--founder-balance", required=True, type=int, help="ACE base units (1 ACE = 10^9)")
    ap.add_argument("--surfaces", default="native,evm,svm,move,tvm,bvm", help="enabled_vm_surfaces, comma-separated")
    ap.add_argument("--vault-destinations", default="base,tron,aptos", help="use base for an older Base-only key ceremony")
    ap.add_argument("--bitcoin-light-client", type=argparse.FileType("r"), help="public mainnet light-client config including trusted checkpoint")
    ap.add_argument("--bitcoin-vault", type=argparse.FileType("r"), help="public FROST mainnet vault descriptor")
    ap.add_argument("--bitcoin-tvl-cap-sats", type=int, default=0, help="positive launch cap opens value operations")
    ap.add_argument("--validator-balance", type=int, default=1 * ACE)
    ap.add_argument("--relay-balance", type=int, default=1 * ACE)
    ap.add_argument("--out-dir", default=os.path.join(os.path.dirname(__file__), "..", "networks", "mainnet"))
    a = ap.parse_args()
    CHAIN_ID, HRP, btc_network, min_validators = NETWORKS[a.network]

    pub = json.load(open(a.public))
    founder = json.load(open(a.founder))
    vals = pub["validators"]
    if len(vals) < min_validators:
        raise SystemExit(f"{a.network} needs at least {min_validators} validators")
    surfaces = [s.strip() for s in a.surfaces.split(",") if s.strip()]
    if ("native" not in surfaces or len(set(surfaces)) != len(surfaces)
            or set(surfaces) - {"native", "evm", "move", "tvm", "bvm", "svm"}):
        raise SystemExit("enabled_vm_surfaces must contain native and unique supported surface names")
    destinations = [d.strip() for d in a.vault_destinations.split(",")]
    if len(set(destinations)) != len(destinations) or set(destinations) - VAULT_ATTESTORS.keys():
        raise SystemExit("invalid or repeated vault destination")
    committees = [vault_committee(d, vals) for d in destinations]
    relayers = []
    for dest in destinations:
        key = pub.get(dest + "_relayer", {}).get("relayer_pubkey", "")
        key = hex_key(key, (32,), f"{dest} relayer public key")
        if not int(key, 16) or key in relayers:
            raise SystemExit("zero or repeated relayer key")
        relayers.append(key)
    light_client = json.load(a.bitcoin_light_client) if a.bitcoin_light_client else {
        "network": btc_network, "confirmation_depth": 6, "max_reorg_depth": 6, "checkpoint": None}
    if light_client.get("network") != btc_network or any(
            type(light_client.get(k)) is not int or not 1 <= light_client[k] <= 2**32 - 1
            for k in ("confirmation_depth", "max_reorg_depth")):
        raise SystemExit(f"invalid {btc_network} Bitcoin light client parameters")
    vault = json.load(a.bitcoin_vault) if a.bitcoin_vault else None
    if vault is not None and (vault.get("network") != btc_network or vault.get("reclaim_csv_delta", 0) <= 0):
        raise SystemExit(f"expected a {btc_network} FROST hatch vault with a sender reclaim path")
    if not 0 <= a.bitcoin_tvl_cap_sats <= 2**64 - 1:
        raise SystemExit("invalid Bitcoin TVL cap")
    btc_open = a.bitcoin_tvl_cap_sats > 0
    if btc_open and (vault is None or not light_client.get("checkpoint")):
        raise SystemExit("opening native BTC requires the FROST vault and checkpointed light client")
    # The node reads genesis_time_ms and every balance as u64 (ace-node/src/genesis.rs).
    if not (0 < a.genesis_time_ms <= 2**64 - 1 and 0 < a.founder_balance <= 2**64 - 1):
        raise SystemExit("--genesis-time-ms and --founder-balance must be positive and fit in u64")
    if not (0 <= a.validator_balance <= 2**64 - 1 and 0 <= a.relay_balance <= 2**64 - 1):
        raise SystemExit("--validator-balance and --relay-balance must be non-negative and fit in u64")

    founder_id = account_id(founder["id_com"], "founder id_com")
    relay_id = account_id(pub["hfi_claim_relay"]["id_com"], "relay id_com")
    accounts = [{"id_com": founder_id, "balance": a.founder_balance,
                 "auth_pubkey": hex_key(founder["auth_pubkey"], (32, 1312), "founder auth_pubkey")}]
    # Each validator account also carries its bond, which the node locks at genesis (validator_bond).
    validator_total = a.validator_balance + VALIDATOR_BOND
    if validator_total > 2**64 - 1:
        raise SystemExit("--validator-balance plus the validator bond must fit in u64")
    accounts += [{"id_com": account_id(v["id_com"], f"{v['name']} id_com"), "balance": validator_total,
                  "auth_pubkey": hex_key(v["auth_pubkey"], (32,), f"{v['name']} auth_pubkey")} for v in vals]
    accounts.append({"id_com": relay_id, "balance": a.relay_balance,
                     "auth_pubkey": hex_key(pub["hfi_claim_relay"]["auth_pubkey"], (32,), "relay auth_pubkey")})
    ids = [x["id_com"] for x in accounts]
    if len(set(ids)) != len(ids):
        raise SystemExit("duplicate account ids")
    if sum(x["balance"] for x in accounts) > MAX_SUPPLY:
        raise SystemExit("genesis balances total more than MAX_SUPPLY (1B ACE = 10^18 base units)")

    genesis = {
        "protocol_version": 3,
        "accounts": accounts,
        # The encrypted lane requires stake APPROVED_VALIDATOR_STAKE (100), an ML-DSA-44 key and a period-0 KEM key.
        "validators": [{
            "id_com": account_id(v["id_com"], f"{v['name']} id_com"),
            "stake": PHASE_B_STAKE,
            "signing_pubkey": hex_key(v["signing_pubkey"], (ML_DSA_44_PK,), f"{v['name']} ML-DSA-44 signing_pubkey"),
            "capabilities": {"evm_core": True, "btc_payments": "bvm" in surfaces, "solana_light": False},
            "kem_key": {"ek": hex_key(v.get("kem_ek", ""), (ML_KEM_768_EK,), f"{v['name']} kem_ek"),
                        "signature": hex_key(v.get("kem_signature", ""), (ML_DSA_44_SIG,), f"{v['name']} kem_signature")},
        } for v in vals],
        "validator_bond": VALIDATOR_BOND,
        "genesis_time_ms": a.genesis_time_ms,
        "chain_id": CHAIN_ID,
        "native_token": {"symbol": "ACE", "decimals": 9},
        "founder_id_com": founder_id,
        "validator_admission_policy": "founder-provided",
        "enabled_vm_surfaces": surfaces,
        "tvm_tron_namespace": "tvm" in surfaces,
        # Marks native tokens as verified (ace_buildTokenSetVerified); settable only at genesis.
        "token_verification_authority": founder_id,
        "private_note_controls": {"authority": founder_id, "enabled": False, "shield_paused": True,
                                  "transfer_paused": True, "unshield_paused": True},
        "private_note_admit_native_ace": False,
        "private_note_v9_activation_slot": 0,
        "liquid_markets_enabled": False,
        "hfi_claim_relay": relay_id,
        "hfi_claim_salt": hex_key(pub["hfi_claim_salt"], (32,), "hfi_claim_salt"),
        "hfi_identifier_issuer_pubkey": hex_key(pub["hfi_identifier_issuer_pubkey"], (32,), "issuer pubkey"),
        "bitcoin_light_client": light_client,
        "bitcoin_bridge_controls": {"authority": list(bytes.fromhex(id_hex(founder_id, "founder"))),
                                    "deposit_paused": not btc_open, "withdraw_requests_paused": not btc_open,
                                    "signing_paused": not btc_open, "tvl_cap_sats": a.bitcoin_tvl_cap_sats},
        "canonical_assets": [{"symbol": "oBTC", "decimals": 8, "risk_tier": "Tier2",
                              "mappings": [{"chain": "bitcoin", "kind": "native", "address": "", "external_decimals": 8}]}],
        "ace_defi_approved_relayers": relayers,
        "mev_ace_encrypted": MEV_ACE_ENCRYPTED,
    }
    if vault is not None:
        genesis["bitcoin_vault"] = vault
    if "aptos" in destinations:
        genesis["phase_b_destination_profiles"] = [{
            "chain_name": "aptos", "address_len": 32, "leaf_scheme": 2,
            "statement_domain": list(_keccak256(b"ACE-APT-L2-COMMIT-V1")),
            "sig_scheme": 1, "tx_hash_scheme": 1, "deposit_tree": True,
        }]
    # Outputs are first written to
    # temporary files in the output directory, so a failure while writing them leaves the previous outputs unchanged.
    # Each file is then replaced atomically, one at a time; an interruption between two replacements can leave a mix
    # of previous and new files. If the tool does not finish, rerun it.
    os.makedirs(a.out_dir, exist_ok=True)
    path = os.path.join(a.out_dir, "genesis.json")
    body = (json.dumps(genesis, indent=2) + "\n").encode()
    digest = hashlib.sha256(body).hexdigest()
    outputs = [(path, body),
               (os.path.join(a.out_dir, "GENESIS.sha256"), (digest + "\n").encode())]
    for committee in committees:
        name = f"phase-b-committee.{committee['destination']}.json"
        outputs.append((os.path.join(a.out_dir, name), (json.dumps(committee, indent=2) + "\n").encode()))
    for target, data in outputs:
        with open(target + ".tmp", "wb") as f:
            f.write(data)
    for target, _ in outputs:
        os.replace(target + ".tmp", target)
    print(f"{path}\nsha256 {digest}\ncommittees: {', '.join(destinations)}", file=sys.stderr)


if __name__ == "__main__":
    main()

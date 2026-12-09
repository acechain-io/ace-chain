#!/usr/bin/env bash
# Start a 1-node local ACE devnet with funded EVM/TVM Solidity deployer accounts.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
LOCAL_DIR="$(cd "$SCRIPT_DIR/../../deploy/local" && pwd)"
# shellcheck disable=SC1091
source "$LOCAL_DIR/env.sh"

export CC="${CC:-gcc}"
export CXX="${CXX:-g++}"
export LIBRARY_PATH="/usr/lib/gcc/x86_64-linux-gnu/13:/usr/lib/x86_64-linux-gnu:${LIBRARY_PATH:-}"
export RUSTFLAGS="${RUSTFLAGS:--C link-arg=-L/usr/lib/gcc/x86_64-linux-gnu/13}"

ACE_NODE="$PROJECT_DIR/target/release/ace-node"
RPC_URL="http://127.0.0.1:${NODE1_RPC_PORT}"

if [[ ! -x "$ACE_NODE" ]]; then
  echo "[solo] building ace-node..."
  (cd "$PROJECT_DIR" && env -u CARGO_TARGET_DIR cargo build --release -p ace-node --features devnet,stark,faucet)
fi

# Stop leftovers
lsof -ti:${NODE1_RPC_PORT},${NODE1_P2P_PORT} 2>/dev/null | xargs kill -9 2>/dev/null || true
pkill -f "ace-node --config .*/node-solo\\.json" 2>/dev/null || true
sleep 0.3

rm -rf "$STATE_DIR/node-solo/"*
mkdir -p "$STATE_DIR/node-solo" "$LOG_DIR" "$GENERATED_DIR"

GENESIS_3NODE="$LOCAL_DIR/genesis.devnet-3node.json"
GENESIS_1NODE="$LOCAL_DIR/genesis.devnet-1node.json"

echo "[solo] Writing 1-validator genesis"
python3 - "$GENESIS_3NODE" "$GENESIS_1NODE" <<'PY'
import json, sys
src, dst = sys.argv[1], sys.argv[2]
g = json.load(open(src))
solo_id = "01" * 32
g["validators"] = [v for v in g["validators"] if v.get("id_com") == solo_id]
if len(g["validators"]) != 1:
    raise SystemExit(f"expected one validator, got {len(g['validators'])}")
with open(dst, "w", encoding="utf-8") as f:
    json.dump(g, f, indent=2)
    f.write("\n")
print(f"validators=1 accounts={len(g['accounts'])}")
PY

# Inject Solidity deployer legacy accounts (EVM + Tron namespaces)
python3 - "$GENESIS_1NODE" <<'PY'
import hashlib, json, sys
from eth_account import Account
from eth_keys import keys

path = sys.argv[1]
g = json.load(open(path))

def legacy(domain: bytes, addr20: bytes) -> str:
    return hashlib.sha256(domain + addr20).hexdigest()

evm_key = hashlib.sha256(b"ace-local-solidity-deployer:evm").digest()
tron_key = hashlib.sha256(b"ace-local-solidity-deployer:tron").digest()
evm_addr = bytes.fromhex(Account.from_key(evm_key).address[2:])
tron_addr = keys.PrivateKey(tron_key).public_key.to_canonical_address()

extra = [
    {"id_com": legacy(b"ace-legacy-evm", evm_addr), "balance": 10_000_000_000_000},
    {"id_com": legacy(b"ace-legacy-tron", tron_addr), "balance": 10_000_000_000_000},
]
existing = {a["id_com"] for a in g["accounts"]}
for a in extra:
    if a["id_com"] not in existing:
        g["accounts"].append(a)
        print(f"injected {a['id_com']} balance={a['balance']}")
    else:
        print(f"already present {a['id_com']}")

g["genesis_time_ms"] = int(__import__("time").time() * 1000) + 15_000
with open(path, "w", encoding="utf-8") as f:
    json.dump(g, f, indent=2)
    f.write("\n")
print(f"genesis_time_ms={g['genesis_time_ms']}")
PY

cat > "$LOCAL_DIR/node-solo.json" <<EOF
{
  "chain_id": ${CHAIN_ID},
  "rpc_port": ${NODE1_RPC_PORT},
  "p2p_port": ${NODE1_P2P_PORT},
  "bootnodes": [],
  "validator": true,
  "validator_key": "${VALIDATOR_KEY_1}",
  "proof_mode": "${PROOF_MODE}",
  "genesis_path": "${GENESIS_1NODE}",
  "data_dir": "${STATE_DIR}/node-solo"
}
EOF

export RAYON_NUM_THREADS=3
export RUST_LOG="warn,ace_node=info,ace_consensus=info,libp2p_mdns::behaviour::iface=off"

echo "[solo] Starting ace-node RPC :${NODE1_RPC_PORT}"
"$ACE_NODE" --config "$LOCAL_DIR/node-solo.json" --log-level info \
  --metrics-port ${NODE1_METRICS_PORT} >"$LOG_DIR/node-solo-solidity.log" 2>&1 &
echo $! > "$LOG_DIR/node-solo-solidity.pid"
echo "[solo] PID=$(cat "$LOG_DIR/node-solo-solidity.pid") log=$LOG_DIR/node-solo-solidity.log"

# Wait for RPC + genesis time
python3 - "$RPC_URL" <<'PY'
import json, sys, time, urllib.request
url = sys.argv[1]

def rpc(method, params=None):
    body = json.dumps({"jsonrpc":"2.0","id":1,"method":method,"params":params or []}).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type":"application/json"})
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.loads(r.read().decode())

deadline = time.time() + 90
while time.time() < deadline:
    try:
        chain = rpc("eth_chainId")["result"]
        block = int(rpc("eth_blockNumber")["result"], 16)
        print(f"rpc up chainId={chain} block={block}")
        if block >= 1:
            sys.exit(0)
    except Exception as e:
        print(f"waiting... {e}")
    time.sleep(1)
raise SystemExit("RPC/genesis not ready in time")
PY

echo "[solo] ready at $RPC_URL"

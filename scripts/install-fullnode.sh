#!/usr/bin/env bash
# One-click ACE full-node bootstrap (public non-validator).
# Usage (pulling needs no login):
#   ACE_IMAGE='acechain/ace-node@sha256:<digest>' ./install-fullnode.sh
set -euo pipefail

ACE_IMAGE="${ACE_IMAGE:-}"
ACE_NAME="${ACE_NAME:-ace-fullnode}"
ACE_RPC_PORT="${ACE_RPC_PORT:-18545}"
ACE_P2P_PORT="${ACE_P2P_PORT:-31333}"
ACE_DATA_VOL="${ACE_DATA_VOL:-ace-node-data}"
ACE_PEER_DISCOVERY_RPC_URLS="${ACE_PEER_DISCOVERY_RPC_URLS:-https://testnet.acechain.io/rpc}"
ACE_PUBLIC_NODE_REGISTRY_URL="${ACE_PUBLIC_NODE_REGISTRY_URL:-https://testnet.acechain.io}"

need() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "error: missing dependency: $1" >&2
    exit 1
  }
}

need docker

if [[ -z "${ACE_IMAGE}" || ! "${ACE_IMAGE}" =~ @sha256:[0-9a-fA-F]{64}$ ]]; then
  echo "error: set ACE_IMAGE to an immutable digest, e.g. acechain/ace-node@sha256:<64-hex-digest>" >&2
  exit 1
fi

echo "==> Pulling ${ACE_IMAGE}"
docker pull "${ACE_IMAGE}"

if docker ps -a --format '{{.Names}}' | grep -qx "${ACE_NAME}"; then
  echo "==> Container ${ACE_NAME} already exists — restarting"
  docker start "${ACE_NAME}" >/dev/null
else
  echo "==> Starting ${ACE_NAME}"
  docker run -d --name "${ACE_NAME}" \
    --restart unless-stopped \
    -p "127.0.0.1:${ACE_RPC_PORT}:18545" \
    -p "${ACE_P2P_PORT}:31333" \
    -v "${ACE_DATA_VOL}:/data" \
    -e "ACE_PEER_DISCOVERY_RPC_URLS=${ACE_PEER_DISCOVERY_RPC_URLS}" \
    -e "ACE_PUBLIC_NODE_REGISTRY_URL=${ACE_PUBLIC_NODE_REGISTRY_URL}" \
    "${ACE_IMAGE}"
fi

echo "==> Waiting for RPC on localhost:${ACE_RPC_PORT}"
ok=0
for _ in $(seq 1 60); do
  if curl -fsS -X POST "http://127.0.0.1:${ACE_RPC_PORT}" \
    -H 'content-type: application/json' \
    -d '{"jsonrpc":"2.0","method":"ace_getSlot","params":[],"id":1}' >/dev/null 2>&1; then
    ok=1
    break
  fi
  sleep 2
done

if [[ "$ok" -ne 1 ]]; then
  echo "error: RPC did not become healthy; check: docker logs ${ACE_NAME}" >&2
  exit 1
fi

SLOT=$(curl -fsS -X POST "http://127.0.0.1:${ACE_RPC_PORT}" \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","method":"ace_getSlot","params":[],"id":1}' \
  | sed -n 's/.*"result":\([0-9]*\).*/\1/p')

PEER_COUNT=""
NET_STATUS=$(curl -fsS -X POST "http://127.0.0.1:${ACE_RPC_PORT}" \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","method":"ace_getNetworkStatus","params":[],"id":1}' 2>/dev/null || true)
if [[ -n "${NET_STATUS}" ]]; then
  PEER_COUNT=$(printf '%s' "${NET_STATUS}" | sed -n 's/.*"peer_count":\([0-9]*\).*/\1/p')
  if [[ -z "${SLOT}" || "${SLOT}" == "unknown" ]]; then
    SLOT=$(printf '%s' "${NET_STATUS}" | sed -n 's/.*"current_slot":\([0-9]*\).*/\1/p')
    if [[ -z "${SLOT}" ]]; then
      SLOT=$(printf '%s' "${NET_STATUS}" | sed -n 's/.*"latest_block_slot":\([0-9]*\).*/\1/p')
    fi
  fi
fi

if [[ -n "${PEER_COUNT}" ]]; then
  echo "==> Healthy. slot=${SLOT:-unknown} peer_count=${PEER_COUNT}"
else
  echo "==> Healthy. slot=${SLOT:-unknown}"
fi

if [[ "${ACE_HEALTH_CHECK:-0}" == "1" ]]; then
  echo "==> ACE_HEALTH_CHECK=1: verifying slot advances (~30s)"
  SLOT_A="${SLOT:-}"
  if [[ -z "${SLOT_A}" ]]; then
    SLOT_A=$(curl -fsS -X POST "http://127.0.0.1:${ACE_RPC_PORT}" \
      -H 'content-type: application/json' \
      -d '{"jsonrpc":"2.0","method":"ace_getSlot","params":[],"id":1}' \
      | sed -n 's/.*"result":\([0-9]*\).*/\1/p')
  fi
  sleep 30
  SLOT_B=$(curl -fsS -X POST "http://127.0.0.1:${ACE_RPC_PORT}" \
    -H 'content-type: application/json' \
    -d '{"jsonrpc":"2.0","method":"ace_getSlot","params":[],"id":1}' \
    | sed -n 's/.*"result":\([0-9]*\).*/\1/p')
  if [[ -z "${SLOT_A}" || -z "${SLOT_B}" ]]; then
    echo "error: health check could not read slots (a=${SLOT_A:-?} b=${SLOT_B:-?})" >&2
    exit 1
  fi
  if ! [[ "${SLOT_B}" -gt "${SLOT_A}" ]]; then
    echo "error: slot did not advance within ~30s (a=${SLOT_A} b=${SLOT_B})" >&2
    exit 1
  fi
  echo "==> Health check OK: slot ${SLOT_A} → ${SLOT_B}"
fi

echo ""
echo "Next steps:"
echo "  • Firewall: allow inbound TCP ${ACE_P2P_PORT}"
echo "  • Register / manage: Portal /dashboard (wallet login) and /nodes"
echo "  • Docs: docs/FULL_NODE_OPERATION.md docs/VALIDATOR_ADMISSION.md"
echo "  • This image is validator:false — consensus admission is separate"
echo "  • Optional: ACE_HEALTH_CHECK=1 to require slot advance within ~30s"
echo "  • Logs: docker logs -f ${ACE_NAME}"

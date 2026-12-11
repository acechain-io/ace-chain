#!/usr/bin/env bash
# Join the ACE testnet with one command (docs/VALIDATOR_ADMISSION.md, "One-Command Join").
#
#   ./join.sh               full node
#   ./join.sh --validator   full node that applies for a validator seat and becomes a
#                           validator by itself once the founder approves it
#   ./join.sh --public-rpc  full node that also serves public JSON-RPC: the RPC port is
#                           published on every interface, limited to the public method list
#
# The script asks for a password once and keeps it in a mode-0600 env file so the
# container can restart unattended. The node's identity is sealed under that password
# in the data volume; the password and the identity words shown on first start are
# both needed to recover it. A validator's signing seed and KEM root are random and
# live only in the data volume (validator.secrets): back up the volume.
#
# The node keeps the last ACE_HISTORY_RETENTION_SLOTS slots of blocks and certificates
# (default 1209600, seven days of 500 ms slots) and deletes older history; 0 keeps every
# block (an archive node). Values from 1 to 172799 are refused.
set -euo pipefail

IMAGE="${ACE_IMAGE:-acechain/ace-node:latest}"
NAME="${ACE_NAME:-ace-node}"
DATA_VOL="${ACE_DATA_VOL:-ace-node-data}"
RPC_PORT="${ACE_RPC_PORT:-18545}"
P2P_PORT="${ACE_P2P_PORT:-31333}"
PORTAL="${ACE_PORTAL:-https://testnet.acechain.io}"
ENV_FILE="${ACE_ENV_FILE:-$HOME/.ace-node/$NAME.env}"
HISTORY_RETENTION_SLOTS="${ACE_HISTORY_RETENTION_SLOTS:-1209600}"

VALIDATOR=0
PUBLIC_RPC=0
[[ $# -le 1 ]] || { echo "usage: $0 [--validator | --public-rpc]" >&2; exit 2; }
case "${1:-}" in
  "") ;;
  --validator) VALIDATOR=1 ;;
  --public-rpc) PUBLIC_RPC=1 ;;
  *) echo "usage: $0 [--validator | --public-rpc]" >&2; exit 2 ;;
esac

command -v docker >/dev/null 2>&1 || { echo "error: docker is required" >&2; exit 1; }
command -v curl >/dev/null 2>&1 || { echo "error: curl is required" >&2; exit 1; }

rpc_slot() {
  curl -fsS -m 5 -X POST "$1" -H 'content-type: application/json' \
    -d '{"jsonrpc":"2.0","id":1,"method":"ace_getSlot","params":[]}' 2>/dev/null \
    | sed -n 's/.*"result":\([0-9]*\).*/\1/p'
}

if [[ ! -f "$ENV_FILE" ]]; then
  if docker volume inspect "$DATA_VOL" >/dev/null 2>&1; then
    # The volume may already hold an identity sealed under an earlier password.
    IFS= read -r -s -p "Password of the existing node identity in $DATA_VOL: " PASSWORD; echo
  else
    IFS= read -r -s -p "Choose a password for this node: " PASSWORD; echo
    IFS= read -r -s -p "Repeat the password: " PASSWORD2; echo
    [[ "$PASSWORD" == "$PASSWORD2" ]] || { echo "error: the passwords differ" >&2; exit 1; }
  fi
  [[ -n "$PASSWORD" ]] || { echo "error: the password is empty" >&2; exit 1; }
  mkdir -p "$(dirname "$ENV_FILE")"
  (umask 077; printf 'ACE_IDENTITY_PASSPHRASE=%s\n' "$PASSWORD" > "$ENV_FILE")
  unset PASSWORD PASSWORD2
fi

NODE_ARGS=(--config /config/node.json --log-level info)
[[ "$VALIDATOR" -eq 1 ]] && NODE_ARGS+=(--validator)
# The public rpc role makes the node load the image's public method list and answer every
# other method with "method not found"; it refuses to start without that list.
RPC_PUBLISH=(-p "127.0.0.1:$RPC_PORT:18545")
RPC_ENV=()
if [[ "$PUBLIC_RPC" -eq 1 ]]; then
  RPC_PUBLISH=(-p "$RPC_PORT:18545")
  RPC_ENV=(-e ACE_PUBLIC_NODE_ROLES=rpc -e ACE_RPC_PUBLIC_METHODS_FILE=/config/methods.json)
fi

echo "==> Pulling $IMAGE"
docker pull "$IMAGE"

# Recreate the container on every run so the pulled image, the mode and the env
# file take effect; the data volume keeps the chain data and the identity.
docker rm -f "$NAME" >/dev/null 2>&1 || true
echo "==> Starting $NAME"
docker run -d --name "$NAME" --restart unless-stopped \
    "${RPC_PUBLISH[@]}" -p "$P2P_PORT:31333" \
    -v "$DATA_VOL:/data" --env-file "$ENV_FILE" ${RPC_ENV[@]+"${RPC_ENV[@]}"} \
    -e ACE_HISTORY_RETENTION_SLOTS="$HISTORY_RETENTION_SLOTS" \
    "$IMAGE" "${NODE_ARGS[@]}" >/dev/null

echo "==> Waiting for the node RPC on 127.0.0.1:$RPC_PORT"
for _ in $(seq 1 300); do
  [[ -n "$(rpc_slot "http://127.0.0.1:$RPC_PORT")" ]] && break
  sleep 2
done
[[ -n "$(rpc_slot "http://127.0.0.1:$RPC_PORT")" ]] || { echo "error: the node did not start; see: docker logs $NAME" >&2; exit 1; }

if ! docker exec "$NAME" test -e /data/identity.words.shown; then
  echo
  echo "Node identity words (the identity sealed under your password). Store them offline;"
  echo "they are shown only once and recover the identity only together with the password:"
  docker exec "$NAME" cat /data/identity.words
  docker exec "$NAME" touch /data/identity.words.shown
  echo
fi

if [[ "$VALIDATOR" -eq 1 ]]; then
  echo "==> Waiting for the node to reach the chain tip"
  while :; do
    LOCAL="$(rpc_slot "http://127.0.0.1:$RPC_PORT")"
    TIP="$(rpc_slot "$PORTAL/rpc")"
    if [[ -n "$LOCAL" && -n "$TIP" && $((TIP - LOCAL)) -le 20 ]]; then break; fi
    echo "    local ${LOCAL:-?} / tip ${TIP:-?}"
    sleep 10
  done
  echo "==> Submitting the validator application"
  docker exec "$NAME" ace-join apply --rpc http://127.0.0.1:18545 --portal "$PORTAL" --data-dir /data
  echo "The application is submitted. After the founder approves it, the node restarts"
  echo "itself as a validator; follow it with: docker logs -f $NAME"
elif [[ "$PUBLIC_RPC" -eq 1 ]]; then
  echo "The full node is running and serves public JSON-RPC on port $RPC_PORT of every"
  echo "interface; follow it with: docker logs -f $NAME"
else
  echo "The full node is running; follow it with: docker logs -f $NAME"
fi

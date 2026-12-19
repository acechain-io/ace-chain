#!/usr/bin/env bash
set -euo pipefail

: "${GATEWAY_URL:=http://127.0.0.1:8787}"
REQUEST_FILE="${1:-invoice-request.json}"

if [[ ! -f "$REQUEST_FILE" ]]; then
  echo "request file not found: $REQUEST_FILE" >&2
  echo "usage: $0 <invoice-request.json>" >&2
  exit 2
fi

auth_args=()
if [[ -n "${ACE_GATEWAY_TOKEN:-}" ]]; then
  auth_args=(-H "Authorization: Bearer ${ACE_GATEWAY_TOKEN}")
fi

curl -sS -X POST "${GATEWAY_URL%/}/v1/invoices/mint" \
  -H "Content-Type: application/json" \
  "${auth_args[@]}" \
  --data-binary "@${REQUEST_FILE}"
echo

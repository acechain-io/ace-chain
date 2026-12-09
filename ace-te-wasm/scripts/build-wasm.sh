#!/usr/bin/env bash
# Build ace-te-wasm with wasm-pack (--target web), as vendor/acegf-wallet/scripts/build-wasm.sh
# does, and copy the package to ace-portal/vendor/ace-te for the embedded wallet when the
# Portal is present (the public repository has no Portal and keeps the package in pkg/).
#
#   ./ace-te-wasm/scripts/build-wasm.sh
#
# Prerequisites: wasm-pack, rustup target wasm32-unknown-unknown, binaryen (wasm-opt).
set -euo pipefail

CRATE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEST="${CRATE}/../ace-portal/vendor/ace-te"

cd "${CRATE}"
wasm-pack build --target web --release --out-name ace_te --no-pack

WASM_FILE="pkg/ace_te_bg.wasm"
wasm-opt "${WASM_FILE}" -o "${WASM_FILE}" -Oz \
  --enable-bulk-memory --enable-mutable-globals --enable-sign-ext \
  --strip-debug --strip-producers

if [[ ! -d "${CRATE}/../ace-portal" ]]; then
  echo "ace-te wasm: $(wc -c < "${WASM_FILE}" | tr -d ' ') bytes -> ${CRATE}/pkg"
  exit 0
fi
mkdir -p "${DEST}"
cp -f pkg/ace_te_bg.wasm pkg/ace_te.js pkg/ace_te.d.ts pkg/ace_te_bg.wasm.d.ts "${DEST}/"
cat > "${DEST}/package.json" <<'JSON'
{
  "name": "ace-te",
  "type": "module",
  "description": "ACE encrypted lane: wallet-side envelope encryption (built from ace-te-wasm)",
  "version": "0.1.0",
  "license": "Apache-2.0",
  "files": ["ace_te_bg.wasm", "ace_te.js", "ace_te.d.ts", "ace_te_bg.wasm.d.ts"],
  "main": "ace_te.js",
  "types": "ace_te.d.ts"
}
JSON
echo "ace-te wasm: $(wc -c < "${DEST}/ace_te_bg.wasm" | tr -d ' ') bytes -> ${DEST}"

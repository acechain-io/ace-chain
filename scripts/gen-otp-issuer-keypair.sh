#!/usr/bin/env bash
# Generate a real HFI OTP identifier-issuer keypair for testnet/mainnet.
#
# Usage:
#   ./scripts/gen-otp-issuer-keypair.sh
#   ./scripts/gen-otp-issuer-keypair.sh /path/to/secrets.env
#
# Prints:
#   - ACE_OTP_ISSUER_PRIVATE_KEY_HEX  (seed; keep on the OTP RPC node only)
#   - ACE_OTP_ISSUER_PUBLIC_KEY_HEX   (put in genesis hfi_identifier_issuer_pubkey)
#
# Outside `devnet` builds, nodes refuse the well-known DEV issuer pubkey.

set -euo pipefail

SEED="$(openssl rand -hex 32)"
PUB="$(
  node -e '
    const crypto = require("crypto");
    const seed = Buffer.from(process.argv[1], "hex");
    if (seed.length !== 32) throw new Error("seed must be 32 bytes");
    const der = Buffer.concat([
      Buffer.from("302e020100300506032b657004220420", "hex"),
      seed,
    ]);
    const key = crypto.createPrivateKey({ key: der, format: "der", type: "pkcs8" });
    const spki = crypto.createPublicKey(key).export({ format: "der", type: "spki" });
    process.stdout.write(Buffer.from(spki).subarray(-32).toString("hex"));
  ' "$SEED"
)"

OUT="${1:-}"
if [[ -n "$OUT" ]]; then
  {
    echo "# Generated $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "export ACE_OTP_ISSUER_PRIVATE_KEY_HEX=\"$SEED\""
    echo "export ACE_OTP_ISSUER_PUBLIC_KEY_HEX=\"$PUB\""
  } >>"$OUT"
  echo "Appended issuer keypair to $OUT"
fi

echo "ACE_OTP_ISSUER_PRIVATE_KEY_HEX=$SEED"
echo "ACE_OTP_ISSUER_PUBLIC_KEY_HEX=$PUB"
echo
echo "Next:"
echo "  1. Set hfi_identifier_issuer_pubkey=$PUB in genesis (networks/testnet + deploy copy)."
echo "  2. Export ACE_OTP_ISSUER_PRIVATE_KEY_HEX only on the OTP-serving RPC node."
echo "  3. Reset chain state if genesis already shipped without this key."

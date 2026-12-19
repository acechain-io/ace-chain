#!/usr/bin/env bash
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
dest="$HOME/Library/Application Scripts/com.microsoft.Excel"
mkdir -p "$dest"
osacompile -o "$dest/ace_gateway.scpt" "$here/ace_gateway.applescript"
echo "Installed $dest/ace_gateway.scpt"
echo "Restart Excel before using MintSelectedInvoice on macOS."

# remove copies placed by an earlier version of this script
rm -f "$HOME/Library/Application Support/Microsoft/Office/Excel Script Menu Items/ace_gateway.scpt"
rm -f "$HOME/Library/Containers/com.microsoft.Excel/Data/Library/Application Support/Microsoft/Office/Excel Script Menu Items/ace_gateway.scpt"
rmdir "$HOME/Library/Application Support/Microsoft/Office/Excel Script Menu Items" 2>/dev/null || true
rmdir "$HOME/Library/Application Support/Microsoft/Office" 2>/dev/null || true
rmdir "$HOME/Library/Containers/com.microsoft.Excel/Data/Library/Application Support/Microsoft/Office/Excel Script Menu Items" 2>/dev/null || true

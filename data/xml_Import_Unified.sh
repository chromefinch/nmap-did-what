#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

folder="${1:-}"
if [ -z "$folder" ]; then
  read -r -p "Enter the folder where the .xml files are located: " folder
fi

if [ ! -d "$folder" ]; then
  echo "Error: Folder '$folder' does not exist." >&2
  exit 1
fi

python3 "$SCRIPT_DIR/UnifiedSecurityImporter.py" \
  --db "$SCRIPT_DIR/nmap_results.db" \
  --dir "$folder"

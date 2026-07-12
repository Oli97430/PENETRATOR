#!/usr/bin/env bash
# Regenerate the hash-pinned dependency lockfile from requirements.txt.
#
# requirements.txt is the human-edited source of truth (loose `>=` floors).
# requirements.lock is the machine-generated, fully-pinned, hash-checked lockfile
# consumed by CI, the Dockerfile builder, and the release workflow.
#
# Usage:
#   ./scripts/lock-deps.sh
#
# Requires pip-tools:  python -m pip install pip-tools
set -euo pipefail

cd "$(dirname "$0")/.."

python -m pip install --upgrade pip-tools >/dev/null

python -m piptools compile \
  --generate-hashes \
  --output-file=requirements.lock \
  requirements.txt

echo "Wrote requirements.lock (hash-pinned). Commit it alongside requirements.txt."

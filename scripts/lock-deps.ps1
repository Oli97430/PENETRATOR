# Regenerate the hash-pinned dependency lockfile from requirements.txt (Windows).
#
# requirements.txt is the human-edited source of truth (loose ">=" floors).
# requirements.lock is the machine-generated, fully-pinned, hash-checked lockfile
# consumed by CI, the Dockerfile builder, and the release workflow.
#
# Usage:
#   ./scripts/lock-deps.ps1
#
# Requires pip-tools:  python -m pip install pip-tools
$ErrorActionPreference = "Stop"

Set-Location (Join-Path $PSScriptRoot "..")

python -m pip install --upgrade pip-tools | Out-Null

python -m piptools compile `
  --generate-hashes `
  --output-file=requirements.lock `
  requirements.txt

Write-Host "Wrote requirements.lock (hash-pinned). Commit it alongside requirements.txt."

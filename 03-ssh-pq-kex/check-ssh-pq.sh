#!/usr/bin/env bash
set -euo pipefail

TARGET="${1:-git@github.com}" # Domyślnie github.com, można podać inny host jako argument

echo "Sprawdzanie wynegocjowanego KEX dla: ${TARGET}"
echo "---------------------------------------------------------"

ssh -vvv -o BatchMode=yes -o ConnectTimeout=5 "${TARGET}" 2>&1 \
  | grep -E "kex: algorithm:|kex: host key algorithm:" \
  | head -n 4
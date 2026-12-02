#!/usr/bin/env bash
set -euo pipefail

HOST="${1:-pq.cloudflareresearch.com}"
PORT="${2:-443}"

if ! command -v openssl >/dev/null 2>&1; then
  echo "Błąd: nie znaleziono 'openssl' w PATH." >&2
  exit 1
fi

echo "Sprawdzanie PQ TLS 1.3 (X25519MLKEM768) dla: ${HOST}:${PORT}"
echo "---------------------------------------------------------"

openssl s_client \
  -connect "${HOST}:${PORT}" \
  -servername "${HOST}" \
  -tls1_3 \
  -groups X25519MLKEM768:X25519 \
  </dev/null 2>/dev/null \
  | grep -E "Protocol|Cipher|Server Temp Key|Peer signature type"
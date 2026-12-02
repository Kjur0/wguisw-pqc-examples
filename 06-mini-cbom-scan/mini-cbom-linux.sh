#!/usr/bin/env bash
set -euo pipefail

TARGET_DIR="${1:-.}" # Domyślnie bieżący katalog, można podać inny katalog jako argument

printf "%-30s | %-20s | %-22s | %s\n" "PLIK" "KLUCZ" "PODPIS" "STATUS"
printf -- "-------------------------------+----------------------+------------------------+---------\n"

find "$TARGET_DIR" -type f \( -name "*.crt" -o -name "*.pem" \) | while read -r file; do
  if ! text=$(openssl x509 -in "$file" -noout -text 2>/dev/null); then
    continue
  fi

  pub_alg=$(echo "$text" | awk -F': ' '/Public Key Algorithm:/ {print $2; exit}' | xargs)
  sig_alg=$(echo "$text" | awk -F': ' '/Signature Algorithm:/ {print $2; exit}' | xargs)

  if [[ "$pub_alg" =~ ML-DSA|SLH-DSA|FN-DSA ]]; then
    status="PQC OK"
  else
    status="DO MIGRACJI"
  fi

  printf "%-30s | %-20s | %-22s | %s\n" "$(basename "$file")" "$pub_alg" "$sig_alg" "$status"
done
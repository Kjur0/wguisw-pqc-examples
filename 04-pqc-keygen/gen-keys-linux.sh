#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="${1:-./keys}" # Domyślnie katalog 'keys' w bieżącym katalogu, można podać inny katalog jako argument
mkdir -p "$OUT_DIR"

echo "Generowanie kluczy (OpenSSL $(openssl version | awk '{print $2}'))..."

# Klasyczne (punkt odniesienia)
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$OUT_DIR/rsa2048.key" 2>/dev/null
openssl pkey -in "$OUT_DIR/rsa2048.key" -pubout -out "$OUT_DIR/rsa2048.pub" 2>/dev/null

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$OUT_DIR/ecdsa_p256.key" 2>/dev/null
openssl pkey -in "$OUT_DIR/ecdsa_p256.key" -pubout -out "$OUT_DIR/ecdsa_p256.pub" 2>/dev/null

# Post-Quantum (NIST FIPS 203, 204, 205)
openssl genpkey -algorithm ML-KEM-768 -out "$OUT_DIR/mlkem768.key"
openssl pkey -in "$OUT_DIR/mlkem768.key" -pubout -out "$OUT_DIR/mlkem768.pub"

openssl genpkey -algorithm ML-DSA-65 -out "$OUT_DIR/mldsa65.key"
openssl pkey -in "$OUT_DIR/mldsa65.key" -pubout -out "$OUT_DIR/mldsa65.pub"

openssl genpkey -algorithm SLH-DSA-SHA2-128s -out "$OUT_DIR/slhdsa128s.key"
openssl pkey -in "$OUT_DIR/slhdsa128s.key" -pubout -out "$OUT_DIR/slhdsa128s.pub"

echo -e "\nPorównanie rozmiarów plików PEM (bajty):"
ls -lh "$OUT_DIR" | awk 'NR>1 {printf "%-22s %s\n", $9, $5}'
#!/usr/bin/env bash
set -euo pipefail

# 1. Klucz i certyfikat X.509 (ML-DSA-65)
openssl genpkey -algorithm ML-DSA-65 -out mldsa65.key
openssl pkey -in mldsa65.key -pubout -out mldsa65.pub

openssl req -x509 -new -key mldsa65.key -out mldsa65.crt -days 365 \
  -subj "/CN=wguisw-pqc-demo.local"

echo "=== Metadane certyfikatu ==="
openssl x509 -in mldsa65.crt -noout -text | grep -E "Subject:|Public Key Algorithm:|Signature Algorithm:" | head -n 3

# 2. Podpisanie i weryfikacja pliku
echo "WGUiSW #184 - Crypto-agility ponad wszystko" > message.txt
openssl pkeyutl -sign -inkey mldsa65.key -in message.txt -out message.sig

echo -e "\n=== Weryfikacja podpisu ($(wc -c < message.sig) B) ==="
openssl pkeyutl -verify -pubin -inkey mldsa65.pub -in message.txt -sigfile message.sig
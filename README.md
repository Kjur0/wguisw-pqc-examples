# WGUiSW #184 - PQC... czyli bezpieczeństwo vs przyszłość

Zbiór krótkich, praktycznych przykładów (dla Linuxa i Windowsa) do prezentacji z 184. spotkania **MicrosoftCommunity.PL / WGUiSW.org** (1 grudnia 2026).

## Zawartość

1. **[`01-dotnet-pqc/`](./01-dotnet-pqc/)** — Natywne `ML-KEM-768` (wymiana kluczy) oraz `ML-DSA-65` (podpisy cyfrowe) w **.NET 10** (SymCrypt / OpenSSL 3.5+).
2. **[`02-tls-pq-checks/`](./02-tls-pq-checks/)** — Szybkie sprawdzenie z terminala, czy dany serwer (np. Cloudflare, Azure Front Door, własny endpoint) negocjuje hybrydowe `X25519MLKEM768` w TLS 1.3.
3. **[`03-ssh-pq-kex/`](./03-ssh-pq-kex/)** — Weryfikacja postkwantowej wymiany kluczy (`mlkem768x25519-sha256`) dla połączeń SSH (np. GitHub, własne serwery).
4. **[`04-pqc-keygen/`](./04-pqc-keygen/)** — Generacja par kluczy PQC (`ML-KEM-768`, `ML-DSA-65`, `SLH-DSA`) i porównanie ich rozmiarów z `RSA-2048` oraz `ECDSA P-256` (OpenSSL 3.5+ / .NET 10).
5. **[`05-pqc-cert-and-sign/`](./05-pqc-cert-and-sign/)** — Wystawienie samopodpisanego certyfikatu X.509 oraz podpisanie i weryfikacja pliku przy użyciu `ML-DSA-65` (OpenSSL 3.5+ / .NET 10).
6. **[`06-mini-cbom-scan/`](./06-mini-cbom-scan/)** — Szybki audyt lokalnych certyfikatów (pliki `.crt`/`.pem` na Linuxie oraz magazyn `Cert:\` na Windowsie) pod kątem gotowości na PQC.

## Przydatne linki
- [NIST PQC Project](https://csrc.nist.gov/projects/post-quantum-cryptography)
- [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/ipd)
- [Microsoft Quantum-Safe Program](https://quantum.microsoft.com/en-us/vision/quantum-cryptography-overview)
- [Cloudflare PQ Browser Test](https://pq.cloudflareresearch.com)
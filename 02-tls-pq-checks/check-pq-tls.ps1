[CmdletBinding()]
param(
    [string]$TargetHost = "pq.cloudflareresearch.com",
    [int]$Port = 443
)

if (-not (Get-Command openssl -ErrorAction SilentlyContinue)) {
    Write-Error "Nie znaleziono 'openssl' w PATH (wymagany OpenSSL 3.5+)."
    exit 1
}

Write-Host "Sprawdzanie PQ TLS 1.3 (X25519MLKEM768) dla: ${TargetHost}:${Port}" -ForegroundColor Cyan
Write-Host "---------------------------------------------------------"

"" | openssl s_client `
    -connect "${TargetHost}:${Port}" `
    -servername $TargetHost `
    -tls1_3 `
    -groups X25519MLKEM768:X25519 2>$null `
    | Select-String -Pattern "Protocol|Cipher|Server Temp Key|Peer signature type"
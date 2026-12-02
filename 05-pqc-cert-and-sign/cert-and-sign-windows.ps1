[CmdletBinding()]
param()

if (-not [System.Security.Cryptography.MLDsa]::IsSupported) {
    Write-Error "ML-DSA nie jest wspierany na tej platformie (wymagany PowerShell na .NET 10 oraz Windows z aktualizacją PQC w CNG/SymCrypt)."
    exit 1
}

# 1. Klucz i samopodpisany certyfikat X.509 (ML-DSA-65)
$signer = [System.Security.Cryptography.MLDsa]::GenerateKey([System.Security.Cryptography.MLDsaAlgorithm]::MLDsa65)
Set-Content "mldsa65.key" $signer.ExportPkcs8PrivateKeyPem() -NoNewline
Set-Content "mldsa65.pub" $signer.ExportSubjectPublicKeyInfoPem() -NoNewline

$req  = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new("CN=wguisw-pqc-demo.local", $signer)
$now  = [DateTimeOffset]::UtcNow
$cert = $req.CreateSelfSigned($now, $now.AddYears(1))
Set-Content "mldsa65.crt" $cert.ExportCertificatePem() -NoNewline

Write-Host "=== Metadane certyfikatu ===" -ForegroundColor Cyan
[PSCustomObject]@{
    Subject        = $cert.Subject
    PublicKeyAlg   = $cert.PublicKey.Oid.FriendlyName ?? $cert.PublicKey.Oid.Value
    SignatureAlg   = $cert.SignatureAlgorithm.FriendlyName ?? $cert.SignatureAlgorithm.Value
    NotAfter       = $cert.NotAfter.ToString("yyyy-MM-dd")
} | Format-List

# 2. Podpisanie i weryfikacja pliku
$msgText = "WGUiSW #184 - Crypto-agility ponad wszystko"
Set-Content "message.txt" $msgText -NoNewline
$msgBytes = [System.Text.Encoding]::UTF8.GetBytes($msgText)

$sigBytes = $signer.SignData($msgBytes)
[System.IO.File]::WriteAllBytes((Join-Path (Get-Location) "message.sig"), $sigBytes)

# Weryfikacja z użyciem samego klucza publicznego z certyfikatu
$pubPem   = Get-Content "mldsa65.pub" -Raw
$verifier = [System.Security.Cryptography.MLDsa]::ImportFromPem($pubPem)
$isValid  = $verifier.VerifyData($msgBytes, $sigBytes)

Write-Host "=== Weryfikacja podpisu ($($sigBytes.Length) B) ===" -ForegroundColor Green
Write-Host "Podpis poprawny?: $isValid"

$verifier.Dispose()
$cert.Dispose()
$signer.Dispose()
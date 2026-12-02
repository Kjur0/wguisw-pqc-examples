[CmdletBinding()]
param(
    [string]$OutDir = ".\keys" # Domyślnie katalog 'keys' w bieżącym katalogu, można podać inny katalog jako argument
)

New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
Write-Host "Generowanie kluczy natywnie przez .NET / Windows CNG..." -ForegroundColor Cyan

# Klasyczne (punkt odniesienia)
$rsa = [System.Security.Cryptography.RSA]::Create(2048)
Set-Content "$OutDir\rsa2048.key" $rsa.ExportPkcs8PrivateKeyPem() -NoNewline
Set-Content "$OutDir\rsa2048.pub" $rsa.ExportSubjectPublicKeyInfoPem() -NoNewline
$rsa.Dispose()

$ec = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
Set-Content "$OutDir\ecdsa_p256.key" $ec.ExportPkcs8PrivateKeyPem() -NoNewline
Set-Content "$OutDir\ecdsa_p256.pub" $ec.ExportSubjectPublicKeyInfoPem() -NoNewline
$ec.Dispose()

# Post-Quantum: ML-KEM-768 (FIPS 203)
if ([System.Security.Cryptography.MLKem]::IsSupported) {
    $kem = [System.Security.Cryptography.MLKem]::GenerateKey([System.Security.Cryptography.MLKemAlgorithm]::MLKem768)
    Set-Content "$OutDir\mlkem768.key" $kem.ExportPkcs8PrivateKeyPem() -NoNewline
    Set-Content "$OutDir\mlkem768.pub" $kem.ExportSubjectPublicKeyInfoPem() -NoNewline
    $kem.Dispose()
} else {
    Write-Warning "ML-KEM nie jest wspierany na tej wersji systemu / .NET."
}

# Post-Quantum: ML-DSA-65 (FIPS 204)
if ([System.Security.Cryptography.MLDsa]::IsSupported) {
    $dsa = [System.Security.Cryptography.MLDsa]::GenerateKey([System.Security.Cryptography.MLDsaAlgorithm]::MLDsa65)
    Set-Content "$OutDir\mldsa65.key" $dsa.ExportPkcs8PrivateKeyPem() -NoNewline
    Set-Content "$OutDir\mldsa65.pub" $dsa.ExportSubjectPublicKeyInfoPem() -NoNewline
    $dsa.Dispose()
} else {
    Write-Warning "ML-DSA nie jest wspierany na tej wersji systemu / .NET."
}

# Post-Quantum: SLH-DSA-SHA2-128s (FIPS 205)
if ([System.Security.Cryptography.SlhDsa]::IsSupported) {
    $slh = [System.Security.Cryptography.SlhDsa]::GenerateKey([System.Security.Cryptography.SlhDsaAlgorithm]::SlhDsaSha2_128s)
    Set-Content "$OutDir\slhdsa128s.key" $slh.ExportPkcs8PrivateKeyPem() -NoNewline
    Set-Content "$OutDir\slhdsa128s.pub" $slh.ExportSubjectPublicKeyInfoPem() -NoNewline
    $slh.Dispose()
} else {
    Write-Warning "SLH-DSA nie jest wspierany na tej wersji systemu / .NET."
}

Write-Host "`nPorównanie rozmiarów plików PEM:" -ForegroundColor Green
Get-ChildItem $OutDir | Select-Object Name, @{N='Bytes';E={$_.Length}} | Format-Table -AutoSize
[CmdletBinding()]
param(
    [string]$StorePath = "Cert:\LocalMachine\My" # Domyślnie magazyn certyfikatów lokalnego komputera (My)
)

if (-not (Test-Path $StorePath)) {
    Write-Error "Nie znaleziono magazynu certyfikatów: $StorePath"
    exit 1
}

$certs = Get-ChildItem -Path $StorePath

if (-not $certs) {
    Write-Host "Brak certyfikatów w magazynie $StorePath." -ForegroundColor Yellow
    exit 0
}

$results = foreach ($cert in $certs) {
    $pubAlg = $cert.PublicKey.Oid.FriendlyName
    if (-not $pubAlg) { $pubAlg = $cert.PublicKey.Oid.Value }

    $sigAlg = $cert.SignatureAlgorithm.FriendlyName
    if (-not $sigAlg) { $sigAlg = $cert.SignatureAlgorithm.Oid.Value }

    # Wykrywa nazwy PQC oraz surowe OID-y NIST (ML-DSA / SLH-DSA: 2.16.840.1.101.3.4.3.*)
    $isPqc = ($pubAlg -match "ML-DSA|SLH-DSA|FN-DSA|^2\.16\.840\.1\.101\.3\.4\.3\.") -or
             ($sigAlg -match "ML-DSA|SLH-DSA|FN-DSA|^2\.16\.840\.1\.101\.3\.4\.3\.")

    $status = if ($isPqc) {
        "PQC OK"
    } elseif ($sigAlg -match "sha1|md5") {
        "KRYTYCZNY (SHA1/MD5)"
    } else {
        "DO MIGRACJI"
    }

    [PSCustomObject]@{
        Subject = ($cert.Subject -split ",")[0]
        Klucz   = $pubAlg
        Podpis  = $sigAlg
        Wygasa  = $cert.NotAfter.ToString("yyyy-MM-dd")
        Status  = $status
    }
}

$results | Sort-Object Status, Wygasa | Format-Table -AutoSize
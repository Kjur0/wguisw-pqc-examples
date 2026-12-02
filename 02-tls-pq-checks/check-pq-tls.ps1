[CmdletBinding()]
param(
    [string]$TargetHost = "pq.cloudflareresearch.com", # Domyślnie pq.cloudflareresearch.com, można podać inny host jako argument
    [int]$Port = 443, # Domyślnie port 443, można podać inny port jako argument
    [int]$TimeoutMs = 5000 # Domyślnie 5000 ms, można podać inny timeout w milisekundach jako argument
)
function New-UInt16Bytes([int]$val) {
    return [byte[]]@(([byte](($val -shr 8) -band 0xFF)), ([byte]($val -band 0xFF)))
}

function New-UInt24Bytes([int]$val) {
    return [byte[]]@(
        ([byte](($val -shr 16) -band 0xFF)),
        ([byte](($val -shr 8) -band 0xFF)),
        ([byte]($val -band 0xFF))
    )
}

function New-RandomBytes([int]$count) {
    $buf = New-Object byte[] $count
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($buf)
    return $buf
}

# Generuje poprawny strukturalnie klucz publiczny X25519MLKEM768 (1184 B ML-KEM-768 + 32 B X25519 = 1216 B)
function New-DummyX25519MLKem768Share {
    $ms = New-Object System.IO.MemoryStream
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $b4 = New-Object byte[] 4

    # 768 współczynników 12-bitowych < 3329 (FIPS 203 ByteEncode_12 -> 1152 B)
    for ($i = 0; $i -lt 384; $i++) {
        $rng.GetBytes($b4)
        $d0 = ([BitConverter]::ToUInt16($b4, 0)) % 3329
        $d1 = ([BitConverter]::ToUInt16($b4, 2)) % 3329
        $ms.WriteByte([byte]($d0 -band 0xFF))
        $ms.WriteByte([byte]((($d0 -shr 8) -band 0x0F) -bor (($d1 -band 0x0F) -shl 4)))
        $ms.WriteByte([byte](($d1 -shr 4) -band 0xFF))
    }

    # 32 B seed rho + 32 B klucz publiczny X25519
    $tail = New-RandomBytes 64
    $tail[63] = $tail[63] -band 0x7F
    $ms.Write($tail, 0, 64)
    return $ms.ToArray()
}

# 1. Budowa rozszerzeń TLS 1.3 ClientHello
$extStream = New-Object System.IO.MemoryStream

# SNI (0x0000)
$hostBytes = [System.Text.Encoding]::ASCII.GetBytes($TargetHost)
$sniEntry  = [byte[]]@(0x00) + (New-UInt16Bytes $hostBytes.Length) + $hostBytes
$sniList   = (New-UInt16Bytes $sniEntry.Length) + $sniEntry
$extStream.Write([byte[]]@(0x00, 0x00), 0, 2)
$extStream.Write((New-UInt16Bytes $sniList.Length), 0, 2)
$extStream.Write($sniList, 0, $sniList.Length)

# supported_versions (0x002b): TLS 1.3 (0x0304)
$extStream.Write([byte[]]@(0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04), 0, 7)

# signature_algorithms (0x000d)
$sigAlgs = [byte[]]@(0x00, 0x0D, 0x00, 0x0A, 0x00, 0x08, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03)
$extStream.Write($sigAlgs, 0, $sigAlgs.Length)

# supported_groups (0x000a): X25519MLKEM768 (0x11ec) oraz X25519 (0x001d)
$groups = [byte[]]@(0x00, 0x0A, 0x00, 0x06, 0x00, 0x04, 0x11, 0xEC, 0x00, 0x1D)
$extStream.Write($groups, 0, $groups.Length)

# key_share (0x0033): wysyła udział 1216 B dla X25519MLKEM768 oraz 32 B dla X25519
$pqShare = New-DummyX25519MLKem768Share
$x25519Share = New-RandomBytes 32
$x25519Share[31] = $x25519Share[31] -band 0x7F

$ksEntries = New-Object System.IO.MemoryStream
$ksEntries.Write([byte[]]@(0x11, 0xEC), 0, 2)
$ksEntries.Write((New-UInt16Bytes $pqShare.Length), 0, 2)
$ksEntries.Write($pqShare, 0, $pqShare.Length)
$ksEntries.Write([byte[]]@(0x00, 0x1D), 0, 2)
$ksEntries.Write((New-UInt16Bytes $x25519Share.Length), 0, 2)
$ksEntries.Write($x25519Share, 0, $x25519Share.Length)

$ksBytes = $ksEntries.ToArray()
$ksExtData = (New-UInt16Bytes $ksBytes.Length) + $ksBytes
$extStream.Write([byte[]]@(0x00, 0x33), 0, 2)
$extStream.Write((New-UInt16Bytes $ksExtData.Length), 0, 2)
$extStream.Write($ksExtData, 0, $ksExtData.Length)

$extensions = $extStream.ToArray()

# 2. Złożenie pełnego rekordu TLS ClientHello
$body = New-Object System.IO.MemoryStream
$body.Write([byte[]]@(0x03, 0x03), 0, 2)             # legacy_version TLS 1.2
$body.Write((New-RandomBytes 32), 0, 32)             # random
$body.WriteByte(0x20)                                # legacy_session_id len = 32
$body.Write((New-RandomBytes 32), 0, 32)             # legacy_session_id
$ciphers = [byte[]]@(0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03)
$body.Write($ciphers, 0, $ciphers.Length)            # TLS 1.3 cipher suites
$body.Write([byte[]]@(0x01, 0x00), 0, 2)             # compression = null
$body.Write((New-UInt16Bytes $extensions.Length), 0, 2)
$body.Write($extensions, 0, $extensions.Length)

$bodyBytes = $body.ToArray()
$hsHeader  = [byte[]]@(0x01) + (New-UInt24Bytes $bodyBytes.Length)
$tlsRecord = [byte[]]@(0x16, 0x03, 0x01) + (New-UInt16Bytes ($hsHeader.Length + $bodyBytes.Length)) + $hsHeader + $bodyBytes

Write-Host "Wysyłanie TLS 1.3 ClientHello ($($tlsRecord.Length) B) do ${TargetHost}:${Port}..." -ForegroundColor Cyan

# 3. Połączenie TCP i odczyt ServerHello
$tcp = New-Object System.Net.Sockets.TcpClient
$iar = $tcp.BeginConnect($TargetHost, $Port, $null, $null)
if (-not $iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) {
    $tcp.Close()
    Write-Error "Timeout podczas łączenia z ${TargetHost}:${Port}."
    exit 1
}
$tcp.EndConnect($iar)
$tcp.ReceiveTimeout = $TimeoutMs

$netStream = $tcp.GetStream()
$netStream.Write($tlsRecord, 0, $tlsRecord.Length)
$netStream.Flush()

function Read-Exact([System.IO.Stream]$s, [int]$count) {
    $buf = New-Object byte[] $count
    $read = 0
    while ($read -lt $count) {
        $n = $s.Read($buf, $read, $count - $read)
        if ($n -le 0) { throw "Połączenie zamknięte przez serwer przed odczytaniem odpowiedzi." }
        $read += $n
    }
    return $buf
}

try {
    $recHdr = Read-Exact $netStream 5
    $recType = $recHdr[0]
    $recLen  = ($recHdr[3] -shl 8) -bor $recHdr[4]
    $payload = Read-Exact $netStream $recLen

    if ($recType -eq 0x15) {
        Write-Warning "Serwer odrzucił handshake (TLS Alert level=$($payload[0]), desc=$($payload[1]))."
        exit 1
    }

    if ($recType -ne 0x16 -or $payload[0] -ne 0x02) {
        Write-Warning "Nieoczekiwana odpowiedź serwera (recordType=$recType)."
        exit 1
    }

    # Parsowanie ServerHello
    $sidLen = $payload[38]
    $csOffset = 39 + $sidLen
    $cipherCode = ($payload[$csOffset] -shl 8) -bor $payload[$csOffset + 1]
    $cipherName = switch ($cipherCode) {
        0x1301 { "TLS_AES_128_GCM_SHA256" }
        0x1302 { "TLS_AES_256_GCM_SHA384" }
        0x1303 { "TLS_CHACHA20_POLY1305_SHA256" }
        default { "0x{0:X4}" -f $cipherCode }
    }

    $extTotalLen = ($payload[$csOffset + 3] -shl 8) -bor $payload[$csOffset + 4]
    $pos = $csOffset + 5
    $end = $pos + $extTotalLen

    $tlsVer = "TLS 1.2 (brak TLS 1.3)"
    $groupName = "Brak key_share"
    $isPq = $false

    while ($pos + 4 -le $end) {
        $extType = ($payload[$pos] -shl 8) -bor $payload[$pos + 1]
        $extLen  = ($payload[$pos + 2] -shl 8) -bor $payload[$pos + 3]

        if ($extType -eq 0x002B -and $extLen -ge 2) {
            $v = ($payload[$pos + 4] -shl 8) -bor $payload[$pos + 5]
            if ($v -eq 0x0304) { $tlsVer = "TLS 1.3" }
        }
        elseif ($extType -eq 0x0033 -and $extLen -ge 2) {
            $g = ($payload[$pos + 4] -shl 8) -bor $payload[$pos + 5]
            switch ($g) {
                0x11EC { $groupName = "X25519MLKEM768 (Post-Quantum Hybrid)"; $isPq = $true }
                0x001D { $groupName = "X25519 (Klasyczny ECDHE)" }
                0x0017 { $groupName = "secp256r1 / P-256 (Klasyczny ECDHE)" }
                default { $groupName = "0x{0:X4}" -f $g }
            }
        }
        $pos += 4 + $extLen
    }

    [PSCustomObject]@{
        Host            = "${TargetHost}:${Port}"
        ClientHelloSize = "$($tlsRecord.Length) B"
        Protocol        = $tlsVer
        Cipher          = $cipherName
        KeyExchange     = $groupName
        PQCReady        = $isPq
    } | Format-List
}
finally {
    $tcp.Close()
}
[CmdletBinding()]
param(
    [string]$Target = "git@github.com"
)

if (-not (Get-Command ssh -ErrorAction SilentlyContinue)) {
    Write-Error "Nie znaleziono klienta 'ssh' w PATH."
    exit 1
}

Write-Host "Sprawdzanie wynegocjowanego KEX dla: $Target" -ForegroundColor Cyan
Write-Host "---------------------------------------------------------"

$output = & ssh -vvv -o BatchMode=yes -o ConnectTimeout=5 $Target 2>&1
$output | Select-String -Pattern "kex: algorithm:|kex: host key algorithm:" | Select-Object -First 4
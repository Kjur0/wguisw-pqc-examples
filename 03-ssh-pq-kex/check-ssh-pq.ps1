[CmdletBinding()]
param(
    [string]$Target = "git@github.com" # Domyślnie github.com, można podać inny host jako argument
)

if (-not (Get-Command ssh -ErrorAction SilentlyContinue)) {
    Write-Error "Nie znaleziono klienta 'ssh' w PATH."
    exit 1
}

Write-Host "Sprawdzanie wynegocjowanego KEX dla: $Target" -ForegroundColor Cyan
Write-Host "---------------------------------------------------------"

$output = "" | & ssh -n -T -vvv `
    -o BatchMode=yes `
    -o ConnectTimeout=5 `
    -o StrictHostKeyChecking=no `
    -o UserKnownHostsFile=NUL `
    -o PreferredAuthentications=none `
    $Target 2>&1

$output | Select-String -Pattern "kex: algorithm:|kex: host key algorithm:" | Select-Object -First 4
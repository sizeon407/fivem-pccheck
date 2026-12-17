<#
  Add-CheatHash.ps1 - staff tool, NOT for players.
  Adds SHA1 + SHA256 of confiscated cheat files to a hash list for PCCheck.ps1 -HashList.
  Run it on a staff machine / VM where the confiscated files are kept. It only reads the
  files (never executes them) and appends lines "hash  name" to the list, without duplicates.

  Examples:
    .\Add-CheatHash.ps1 -Path .\confiscat\loader.exe -Name "Eulen loader v3"
    .\Add-CheatHash.ps1 -Path .\confiscat -Name "RedEngine" -Recurse
    .\Add-CheatHash.ps1 -Path .\confiscat\cheats.zip -Name "pack 2026-12"   # archives: extract first
#>
param(
    [Parameter(Mandatory = $true)][string]$Path,
    [Parameter(Mandatory = $true)][string]$Name,
    [string]$List = (Join-Path $PSScriptRoot 'hashes.txt'),
    [switch]$Recurse
)
$ErrorActionPreference = 'Stop'
$exts = '.exe', '.dll', '.sys', '.asi', '.bin', '.scr'
$items = if (Test-Path -LiteralPath $Path -PathType Container) {
    Get-ChildItem -LiteralPath $Path -File -Recurse:$Recurse | Where-Object { $exts -contains $_.Extension.ToLowerInvariant() }
} else { @(Get-Item -LiteralPath $Path) }
if (-not $items) { Write-Host 'Niciun executabil (.exe/.dll/.sys/.asi) gasit. Arhivele trebuie extrase intai.' -ForegroundColor Yellow; return }

$known = @{}
if (Test-Path -LiteralPath $List) {
    foreach ($line in [IO.File]::ReadAllLines($List)) { if ($line -match '^\s*([0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b') { $known[$Matches[1].ToLowerInvariant()] = $true } }
} else {
    [IO.File]::WriteAllText($List, "# Lista de hash-uri pentru PCCheck.ps1 -HashList`r`n# format: <sha1 sau sha256>  <nume>`r`n", (New-Object Text.UTF8Encoding $false))
}
$safeName = ($Name -replace '[\r\n]', ' ').Trim()
$added = 0
foreach ($it in $items) {
    foreach ($alg in 'SHA1', 'SHA256') {
        $h = (Get-FileHash -LiteralPath $it.FullName -Algorithm $alg).Hash.ToLowerInvariant()
        if ($known.ContainsKey($h)) { continue }
        [IO.File]::AppendAllText($List, ("{0}  {1} ({2})`r`n" -f $h, $safeName, $it.Name), (New-Object Text.UTF8Encoding $false))
        $known[$h] = $true; $added++
    }
    Write-Host ("  {0}" -f $it.Name) -ForegroundColor Gray
}
Write-Host ("Adaugate {0} hash-uri noi in {1}. Total: {2}." -f $added, $List, $known.Count) -ForegroundColor Green
Write-Host 'Urca fisierul pe hostul vostru si da-l la check: -HashList https://HOSTUL-VOSTRU/hashes.txt' -ForegroundColor DarkGray

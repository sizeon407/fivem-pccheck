<#
  FiveM PC Check - session key generator (STAFF ONLY).

  Every PC check needs a fresh key: it is signed with the staff private key, is valid for a
  few minutes and its ID appears in the report (sealed). PCCheck.ps1 refuses to start without it.

  Use (in this folder):
     .\New-SessionKey.ps1              -> key valid 15 minutes, player command copied to clipboard
     .\New-SessionKey.ps1 -Minutes 30
     .\New-SessionKey.ps1 -Discord numejucator   -> the Discord name is signed into the key and shown in
                                                   the report (the player cannot change it)

  First setup (once, by the server owner):
     .\New-SessionKey.ps1 -Init        -> creates staff-private.key and prints the public key
  Give staff-private.key ONLY to trusted staff (private channel). Whoever has it can make keys.
  Never upload it to GitHub.
#>
param(
    [ValidateRange(1, 60)][int]$Minutes = 15,
    [string]$KeyFile = (Join-Path $PSScriptRoot 'staff-private.key'),
    [ValidatePattern('^[A-Za-z0-9._]{2,32}$')][string]$Discord = '',
    [string]$ScriptUrl ='https://raw.githubusercontent.com/sizeon407/fivem-pccheck/main/PCCheck.ps1',
    [switch]$Init
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Core

function ConvertTo-B64Url([byte[]]$b) { [Convert]::ToBase64String($b).TrimEnd('=').Replace('+', '-').Replace('/', '_') }

if ($Init) {
    if (Test-Path -LiteralPath $KeyFile) { throw "Exista deja $KeyFile. Sterge-l manual doar daca vrei chei noi (cheile vechi nu vor mai merge)." }
    $p = New-Object System.Security.Cryptography.CngKeyCreationParameters
    $p.ExportPolicy = [System.Security.Cryptography.CngExportPolicies]::AllowPlaintextExport
    $k = [System.Security.Cryptography.CngKey]::Create([System.Security.Cryptography.CngAlgorithm]::ECDsaP256, $null, $p)
    [IO.File]::WriteAllText($KeyFile, [Convert]::ToBase64String($k.Export([System.Security.Cryptography.CngKeyBlobFormat]::EccPrivateBlob)))
    $pub = [Convert]::ToBase64String($k.Export([System.Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob))
    Write-Host "Cheia privata: $KeyFile  (SECRETA)" -ForegroundColor Yellow
    Write-Host 'Cheia publica (se pune in PCCheck.ps1, $StaffPublicKey):' -ForegroundColor Cyan
    Write-Output $pub
    return
}

if (-not (Test-Path -LiteralPath $KeyFile)) { throw "Lipseste $KeyFile. Cere-l de la owner (sau ruleaza o data cu -Init)." }
$priv = [System.Security.Cryptography.CngKey]::Import([Convert]::FromBase64String((Get-Content -LiteralPath $KeyFile -Raw).Trim()), [System.Security.Cryptography.CngKeyBlobFormat]::EccPrivateBlob)
$ec = New-Object System.Security.Cryptography.ECDsaCng($priv)
$ec.HashAlgorithm = [System.Security.Cryptography.CngAlgorithm]::Sha256

# payload: 4 random bytes (key ID) + 4 bytes expiry (unix seconds, UTC, big-endian)
$id = New-Object byte[] 4
(New-Object System.Security.Cryptography.RNGCryptoServiceProvider).GetBytes($id)
$exp = [DateTimeOffset]::UtcNow.AddMinutes($Minutes).ToUnixTimeSeconds()
$expB = [BitConverter]::GetBytes([uint32]$exp); [Array]::Reverse($expB)
$payload = [byte[]]($id + $expB)
# optional: 1 byte length + Discord name (ASCII), signed together with ID and expiry
if ($Discord) { $nb = [Text.Encoding]::ASCII.GetBytes($Discord.ToLowerInvariant()); $payload = [byte[]]($payload + [byte[]]@([byte]$nb.Length) + $nb) }
$sig = $ec.SignData($payload)
$token = ConvertTo-B64Url ([byte[]]($payload + $sig))
$keyId = -join ($id | ForEach-Object { $_.ToString('X2') })
# local staff log: which key was made for whom (stays on the staff PC, next to the generator)
try { Add-Content -LiteralPath (Join-Path (Split-Path $KeyFile -Parent) 'session-keys.log') -Value ('{0:yyyy-MM-dd HH:mm}  {1}  {2} min  {3}' -f (Get-Date), $keyId, $Minutes, $(if ($Discord) { $Discord.ToLowerInvariant() } else { '-' })) -Encoding UTF8 } catch { }

$cmd = "powershell -NoP -EP Bypass -C `"&([scriptblock]::Create((irm $ScriptUrl)))-Key $token`""
try { Set-Clipboard -Value $cmd } catch { }
Write-Host ''
Write-Host "  Cheie: $keyId   valabila pana la $([DateTimeOffset]::FromUnixTimeSeconds($exp).LocalDateTime.ToString('HH:mm'))  ($Minutes min)$(if ($Discord) { "   Discord: $($Discord.ToLowerInvariant())" })" -ForegroundColor Green
Write-Host '  Comanda pentru jucator (COPIATA in clipboard): Win+R, lipeste, Ctrl+Shift+Enter' -ForegroundColor Gray
Write-Host ''
Write-Output $cmd
Write-Host ''
Write-Host "  In raport, ID-ul verificarii trebuie sa fie $keyId." -ForegroundColor Gray
Write-Host ''
Write-Host '  Daca Win+R da "Windows cannot access the specified device, path, or file", Defender a blocat comanda' -ForegroundColor Yellow
Write-Host '  (fals pozitiv). Atunci: Start > PowerShell > Run as administrator, si lipeste in fereastra:' -ForegroundColor Yellow
Write-Host ''
Write-Host "& ([scriptblock]::Create((irm $ScriptUrl))) -Key $token"
if ($cmd.Length -gt 259) { Write-Host ''; Write-Host "  ATENTIE: cu numele de Discord comanda are $($cmd.Length) caractere, iar Win+R accepta maxim 259." -ForegroundColor Yellow; Write-Host '  Jucatorul foloseste a doua comanda: Start > PowerShell > Run as administrator, lipeste.' -ForegroundColor Yellow }

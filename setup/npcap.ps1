# Holt die aktuelle Npcap-Version von npcap.com und startet deren Installer.
# Die freie Ausgabe darf nicht mitgeliefert werden und kennt keine stille Installation, deshalb Download und sichtbarer Installer.
#   -Look  meldet nur: fehlt|neu, alt|vorhanden|neu, aktuell|vorhanden oder fehler
#   -Dry   lädt und prüft, startet aber nichts
param([switch]$Look, [switch]$Dry)
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$have = $null
foreach ($k in 'HKLM:\SOFTWARE\WOW6432Node', 'HKLM:\SOFTWARE') { $p = Get-ItemProperty "$k\Microsoft\Windows\CurrentVersion\Uninstall\NpcapInst" -ErrorAction SilentlyContinue; if ($p) { $have = [string]$p.DisplayVersion; break } }
if (-not (Test-Path "$env:windir\System32\Npcap\wpcap.dll") -and -not (Test-Path "$env:windir\Sysnative\Npcap\wpcap.dll")) { $have = $null }
try {
    $page = (Invoke-WebRequest 'https://npcap.com/' -UseBasicParsing -TimeoutSec 20).Content
    $new = [regex]::Matches($page, 'dist/npcap-(\d+(?:\.\d+)+)\.exe') | ForEach-Object { $_.Groups[1].Value } | Sort-Object { [version]$_ } | Select-Object -Last 1
    if (-not $new) { throw 'Keine Version gefunden' }
} catch { Write-Output 'fehler'; exit 2 }
if ($Look) {
    if (-not $have) { "fehlt|$new" } elseif ([version]($have -replace '[^\d.].*$') -lt [version]$new) { "alt|$have|$new" } else { "aktuell|$have" }
    exit 0
}
$file = Join-Path $PSScriptRoot "npcap-$new.exe"
try { Invoke-WebRequest "https://npcap.com/dist/npcap-$new.exe" -OutFile $file -UseBasicParsing -TimeoutSec 120 } catch { Write-Output 'fehler'; exit 2 }
$s = Get-AuthenticodeSignature $file
if ($s.Status -ne 'Valid' -or $s.SignerCertificate.Subject -notmatch 'O="?(Insecure\.Com|Nmap Software)') { Remove-Item $file -Force; Write-Output 'signatur'; exit 3 }
if ($Dry) { "geprueft|$new|$($s.SignerCertificate.Subject)"; Remove-Item $file -Force; exit 0 }
$r = Start-Process $file -Wait -PassThru
Write-Output "ende|$($r.ExitCode)"; exit 0

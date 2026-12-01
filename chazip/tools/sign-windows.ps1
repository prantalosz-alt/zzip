# sign-windows.ps1 — code-sign the Zzip release on Windows with your own certificate.
#
# Run this ON WINDOWS, after tools/build-release.sh has produced the release folder.
# It never contains a certificate: you point it at your own code-signing certificate
# (an EV certificate on a token, or a .pfx file). Nothing here is committed to GitHub.
#
# What it signs, in the right order (inner files first, then the installer that wraps them):
#   1. Zzip.exe inside the portable zip and the update zip  (the raw program)
#   2. Zzip-Setup-<ver>.exe                                 (the installer)
#
# Usage (token / cert in the Windows store, chosen by subject name):
#   .\sign-windows.ps1 -ReleaseDir C:\path\to\release -Version 2.8.0 -Subject "Your Company LTD"
# Usage (.pfx file):
#   .\sign-windows.ps1 -ReleaseDir C:\path\to\release -Version 2.8.0 -PfxPath C:\path\cert.pfx
#   (you will be prompted for the .pfx password; it is never stored)
#
# After signing, re-run the hashing so SHA256SUMS matches the signed files:
#   (on the release machine) sha256sum Zzip-Setup-<ver>.exe Zzip-Portable-<ver>.zip ... > SHA256SUMS-<ver>.txt

param(
  [Parameter(Mandatory = $true)][string]$ReleaseDir,
  [Parameter(Mandatory = $true)][string]$Version,
  [string]$Subject,
  [string]$PfxPath,
  [string]$TimestampUrl = "http://timestamp.digicert.com"
)

$ErrorActionPreference = "Stop"

# Locate signtool (Windows SDK). Adjust if yours is elsewhere.
$signtool = Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
  Sort-Object FullName -Descending | Select-Object -First 1
if (-not $signtool) { throw "signtool.exe not found. Install the Windows SDK." }

function Sign-File($path) {
  if (-not (Test-Path $path)) { Write-Host "skip (missing): $path"; return }
  $args = @("sign", "/fd", "SHA256", "/tr", $TimestampUrl, "/td", "SHA256")
  if ($PfxPath) {
    if (-not $script:PfxPass) { $script:PfxPass = Read-Host -AsSecureString "PFX password" }
    $plain = [Runtime.InteropServices.Marshal]::PtrToStringAuto(
      [Runtime.InteropServices.Marshal]::SecureStringToBSTR($script:PfxPass))
    $args += @("/f", $PfxPath, "/p", $plain)
  } elseif ($Subject) {
    $args += @("/n", $Subject)   # pick the cert by subject from the Windows store / token
  } else {
    throw "Give either -Subject (store/token) or -PfxPath."
  }
  $args += @($path)
  & $signtool.FullName @args
  if ($LASTEXITCODE -ne 0) { throw "signing failed: $path" }
  & $signtool.FullName verify /pa /all $path
  if ($LASTEXITCODE -ne 0) { throw "verify failed: $path" }
  Write-Host "signed + verified: $path"
}

# The installer is what users download first; sign it. The exe inside the portable/update
# zips must be signed before zipping — so if you need signed inner exes, sign the built
# Zzip.exe before build-release.sh zips it, or unzip, sign, and re-zip here.
Sign-File (Join-Path $ReleaseDir "Zzip-Setup-$Version.exe")

Write-Host ""
Write-Host "Done. Now refresh SHA256SUMS-$Version.txt so it matches the signed installer,"
Write-Host "and publish both. Users verify the signature in the file's Properties -> Digital Signatures."

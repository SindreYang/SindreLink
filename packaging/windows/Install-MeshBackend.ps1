# Internal acceptance helper. Intentionally refuses an existing installation.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$MsiPath,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$Sha256,
    [switch]$CheckOnly
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$existingPaths = @(
    "$env:ProgramFiles\Tailscale",
    "$env:ProgramData\Tailscale",
    'HKLM:\SYSTEM\CurrentControlSet\Services\Tailscale',
    'HKLM:\SOFTWARE\Tailscale',
    'HKLM:\SOFTWARE\Policies\Tailscale'
)
if (${env:ProgramFiles(x86)}) {
    $existingPaths += "${env:ProgramFiles(x86)}\Tailscale"
}
foreach ($path in $existingPaths) {
    if (Test-Path -LiteralPath $path) { throw 'Existing Tailscale detected; no changes made.' }
}
if (Get-Service -Name Tailscale -ErrorAction SilentlyContinue) {
    throw 'Existing Tailscale detected; no changes made.'
}
if (Get-Process -Name tailscaled,tailscale-ipn -ErrorAction SilentlyContinue) {
    throw 'Existing Tailscale detected; no changes made.'
}

$msi = (Get-Item -LiteralPath $MsiPath).FullName
if ([IO.Path]::GetExtension($msi) -ne '.msi' -or $msi.Contains('"')) { throw 'An MSI file is required.' }
if ((Get-FileHash -Algorithm SHA256 -LiteralPath $msi).Hash -ne $Sha256) {
    throw 'Tailscale MSI checksum mismatch.'
}
$sig = Get-AuthenticodeSignature -LiteralPath $msi
if ($sig.Status -ne 'Valid' -or $null -eq $sig.SignerCertificate) {
    throw 'Tailscale MSI signature is not valid.'
}
$publisher = $sig.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
if ($publisher -notmatch '^Tailscale Inc\.?$') {
    throw 'Unexpected MSI publisher.'
}
if ($CheckOnly) { return }

$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'The clean-host install requires a Windows administrator.'
}
$process = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList @(
    '/i', ('"{0}"' -f $msi), '/qn', '/norestart', 'TS_NOLAUNCH=1'
) -PassThru -Wait
if ($process.ExitCode -eq 3010 -or $process.ExitCode -eq 1641) {
    throw 'Windows requires a restart before the backend can be verified.'
}
if ($process.ExitCode -ne 0) { throw "Windows Installer failed ($($process.ExitCode))." }

# Internal acceptance helper. Intentionally refuses an existing installation.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$MsiPath,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$Sha256,
    [switch]$CheckOnly,
    [string]$PilotProfile,
    [string]$DesktopPath,
    [ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$DesktopSha256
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
$profile = $null
if ($PilotProfile) {
    $profile = Get-Content -Raw -LiteralPath $PilotProfile | ConvertFrom-Json
    if ($profile -isnot [PSCustomObject]) {
        throw 'The pilot profile must contain only Server and Control.'
    }
    $keys = @($profile.PSObject.Properties.Name)
    if ($keys.Count -ne 2 -or 'Server' -cnotin $keys -or 'Control' -cnotin $keys) {
        throw 'The pilot profile must contain only Server and Control.'
    }
    foreach ($address in @($profile.Server, $profile.Control)) {
        $u = $null
        if ($address -isnot [string] -or $address -match '\s' -or $address.Contains('?') -or $address.Contains('#') -or
            -not [Uri]::TryCreate($address, [UriKind]::Absolute, [ref]$u) -or
            $u.Scheme -ne 'https' -or -not $u.Host -or $u.UserInfo -or $u.AbsolutePath -ne '/') {
            throw 'Both pilot endpoints must be HTTPS origins.'
        }
    }
    # The pilot requires a new directory under Program Files, not a path
    # previously created or made writable by someone else.
    if (Test-Path -LiteralPath "$env:ProgramFiles\SindreLink") {
        throw 'Existing SindreLink profile directory; no changes made.'
    }
}
$desktop = $null
if ([bool]$DesktopPath -ne [bool]$DesktopSha256 -or ($DesktopPath -and $null -eq $profile)) {
    throw 'A bundled desktop needs its SHA-256 and the preconfigured profile.'
}
if ($DesktopPath) {
    $desktop = (Get-Item -LiteralPath $DesktopPath).FullName
    if ([IO.Path]::GetExtension($desktop) -ne '.exe' -or
        (Get-FileHash -Algorithm SHA256 -LiteralPath $desktop).Hash -ne $DesktopSha256) {
        throw 'SindreLink desktop checksum mismatch.'
    }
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

$dir = $null
try {
    if ($null -ne $profile) {
        $cli = Get-Item -LiteralPath "$env:ProgramFiles\Tailscale\tailscale.exe"
        $daemon = Get-Item -LiteralPath "$env:ProgramFiles\Tailscale\tailscaled.exe"
        $receipt = [ordered]@{
            Version = 1
            Server = $profile.Server
            Control = $profile.Control
            CLISHA256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $cli.FullName).Hash
            ServiceSHA256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $daemon.FullName).Hash
            ServiceCreated = $daemon.CreationTimeUtc.ToFileTimeUtc().ToString([Globalization.CultureInfo]::InvariantCulture)
        }
        $dir = New-Item -ItemType Directory -Path "$env:ProgramFiles\SindreLink"
        if ($null -ne $desktop) {
            $installedDesktop = Join-Path $dir.FullName 'SindreLinkDesktop.exe'
            Copy-Item -LiteralPath $desktop -Destination $installedDesktop
            if ((Get-FileHash -Algorithm SHA256 -LiteralPath $installedDesktop).Hash -ne $DesktopSha256) {
                throw 'Installed SindreLink desktop checksum mismatch.'
            }
        }
        # Write UTF-8 without a BOM on both Windows PowerShell 5.1 and PowerShell 7.
        $json = $receipt | ConvertTo-Json -Compress
        [IO.File]::WriteAllText((Join-Path $dir.FullName 'mesh-owner.json'), $json)
    }
} catch {
    $installFailure = $_
    # The verified MSI already installed successfully on a clean host.
    try {
        if ($null -ne $dir) {
            foreach ($name in 'mesh-owner.json','SindreLinkDesktop.exe') {
                $ownedFile = Join-Path $dir.FullName $name
                if (Test-Path -LiteralPath $ownedFile) { Remove-Item -LiteralPath $ownedFile }
            }
            [IO.Directory]::Delete($dir.FullName, $false)
        }
    } finally {
        $rollback = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList @(
            '/x', ('"{0}"' -f $msi), '/qn', '/norestart'
        ) -PassThru -Wait
        if ($rollback.ExitCode -ne 0) { Write-Warning "Install rollback returned $($rollback.ExitCode)." }
    }
    throw $installFailure
}

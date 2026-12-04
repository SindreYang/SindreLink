# Internal installer for the preconfigured Windows bundle, not a signed release.
[CmdletBinding()]
param([switch]$CheckOnly)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$manifest = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'bundle-manifest.json') -Raw | ConvertFrom-Json
$names = @('SindreLinkDesktop.exe','tailscale-amd64.msi','mesh-profile.json','Install-MeshBackend.ps1','Install-MeshClient.ps1')
if ($manifest -isnot [PSCustomObject]) { throw 'Invalid SindreLink bundle manifest.' }
$keys = @($manifest.PSObject.Properties.Name)
if ($keys.Count -ne 3 -or 'schema' -cnotin $keys -or 'git_sha' -cnotin $keys -or 'files' -cnotin $keys -or
    $manifest.schema -ne 1 -or $manifest.git_sha -notmatch '^[0-9a-f]{40}$' -or $manifest.files -isnot [PSCustomObject]) {
    throw 'Invalid SindreLink bundle manifest.'
}
$hashes = @{}
foreach ($property in $manifest.files.PSObject.Properties) {
    if ($property.Name -cnotin $names -or $property.Value -isnot [string] -or $property.Value -notmatch '^[0-9A-Fa-f]{64}$') {
        throw 'Invalid SindreLink bundle manifest member.'
    }
    $hashes.Add($property.Name, $property.Value)
}
if ($hashes.Count -ne $names.Count) { throw 'Incomplete SindreLink bundle manifest.' }
foreach ($name in $names) {
    $file = Get-Item -LiteralPath (Join-Path $PSScriptRoot $name)
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        (Get-FileHash -Algorithm SHA256 -LiteralPath $file.FullName).Hash -ne $hashes[$name]) {
        throw "SindreLink bundle checksum mismatch: $name"
    }
}
$params = @{
    MsiPath = Join-Path $PSScriptRoot 'tailscale-amd64.msi'
    Sha256 = $hashes['tailscale-amd64.msi']
    PilotProfile = Join-Path $PSScriptRoot 'mesh-profile.json'
    DesktopPath = Join-Path $PSScriptRoot 'SindreLinkDesktop.exe'
    DesktopSha256 = $hashes['SindreLinkDesktop.exe']
    CheckOnly = $CheckOnly
}
& (Join-Path $PSScriptRoot 'Install-MeshBackend.ps1') @params

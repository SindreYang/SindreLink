# Internal installer for the preconfigured Windows bundle, not a signed release.
[CmdletBinding()]
param([switch]$CheckOnly)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$manifest = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'bundle-manifest.json') -Raw | ConvertFrom-Json -AsHashtable
$names = @('SindreLinkDesktop.exe','tailscale-amd64.msi','mesh-profile.json','Install-MeshBackend.ps1','Install-MeshClient.ps1')
if ($manifest -isnot [System.Collections.IDictionary] -or $manifest['schema'] -ne 1 -or
    $manifest['git_sha'] -notmatch '^[0-9a-f]{40}$' -or
    $manifest['files'] -isnot [System.Collections.IDictionary] -or $manifest['files'].Count -ne $names.Count) {
    throw 'Invalid SindreLink bundle manifest.'
}
foreach ($name in $names) {
    $file = Get-Item -LiteralPath (Join-Path $PSScriptRoot $name)
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $manifest['files'][$name] -notmatch '^[0-9A-Fa-f]{64}$' -or
        (Get-FileHash -Algorithm SHA256 -LiteralPath $file.FullName).Hash -ne $manifest['files'][$name]) {
        throw "SindreLink bundle checksum mismatch: $name"
    }
}
$params = @{
    MsiPath = Join-Path $PSScriptRoot 'tailscale-amd64.msi'
    Sha256 = $manifest['files']['tailscale-amd64.msi']
    PilotProfile = Join-Path $PSScriptRoot 'mesh-profile.json'
    DesktopPath = Join-Path $PSScriptRoot 'SindreLinkDesktop.exe'
    DesktopSha256 = $manifest['files']['SindreLinkDesktop.exe']
    CheckOnly = $CheckOnly
}
& (Join-Path $PSScriptRoot 'Install-MeshBackend.ps1') @params

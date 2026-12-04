[CmdletBinding()]
param([Parameter(Mandatory)][string]$MsiPath, [Parameter(Mandatory)][string]$Sha256)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:SINDRELINK_DISPOSABLE_VM -ne 'yes') {
    throw 'Run only on a fresh disposable Windows test VM.'
}
$installer = Join-Path $PSScriptRoot 'Install-MeshBackend.ps1'
# Detached verification before the installation or cleanup scope.
& $installer -MsiPath $MsiPath -Sha256 $Sha256 -CheckOnly
$rejected = $false
$badSha = '0'*64
if ($Sha256 -eq $badSha) { $badSha = '1'*64 }
try { & $installer -MsiPath $MsiPath -Sha256 $badSha -CheckOnly }
catch {
    if ($_.Exception.Message -ne 'Tailscale MSI checksum mismatch.') { throw }
    $rejected = $true
}
if (-not $rejected) { throw 'A wrong checksum was accepted.' }
$receiptDir = Join-Path $env:ProgramFiles 'SindreLink'
if (Test-Path -LiteralPath $receiptDir) { throw 'Expected no pilot profile directory.' }
$profile = Join-Path $env:RUNNER_TEMP 'sindrelink-lab-profile.json'
'{"Server":"https://manager.example.invalid","Control":"https://control.example.invalid"}' |
    Set-Content -Encoding utf8NoBOM -LiteralPath $profile
try {
    & $installer -MsiPath $MsiPath -Sha256 $Sha256 -PilotProfile $profile
    $receipt = Get-Content -Raw -LiteralPath (Join-Path $receiptDir 'mesh-owner.json') | ConvertFrom-Json
    if ($receipt.Version -ne 1 -or $receipt.CLISHA256.Length -ne 64 -or $receipt.ServiceSHA256.Length -ne 64) {
        throw 'No valid ownership receipt was written.'
    }
    $service = Get-Service -Name Tailscale
    $service.WaitForStatus('Running', [TimeSpan]::FromSeconds(25))
    $exe = Join-Path $env:ProgramFiles 'Tailscale\tailscale.exe'
    if (-not (Test-Path -LiteralPath $exe)) { throw 'CLI not installed.' }

    $state = & $exe status --json 2>$null | Out-String | ConvertFrom-Json
    $ips = $state.PSObject.Properties['TailscaleIPs']
    if ($state.BackendState -ne 'NeedsLogin' -or ($null -ne $ips -and $ips.Value)) {
        throw 'A clean install must not join a network automatically.'
    }

    $env:SINDRELINK_TEST_OWNED_WINDOWS = 'yes'
    try {
        go test -count=1 -v ./internal/mesh -run '^TestWindowsInstalledBackendOwnership$'
        if ($LASTEXITCODE -ne 0) { throw 'The client did not recognize the freshly installed Windows backend.' }
    } finally { Remove-Item Env:SINDRELINK_TEST_OWNED_WINDOWS }

    $before = Get-CimInstance Win32_Service -Filter "Name='Tailscale'"
    $rejected = $false
    try { & $installer -MsiPath $MsiPath -Sha256 $Sha256 }
    catch {
        if ($_.Exception.Message -ne 'Existing Tailscale detected; no changes made.') { throw }
        $rejected = $true
    }
    if (-not $rejected) { throw 'An existing install was not protected.' }
    $after = Get-CimInstance Win32_Service -Filter "Name='Tailscale'"
    if ($before.ProcessId -ne $after.ProcessId -or $after.State -ne 'Running') {
        throw 'The existing service unexpectedly changed.'
    }
    Write-Output 'Signed MSI installed on a fresh Windows VM without enrolling; an existing service was left running.'
} finally {
    # The preflight proved the test started on a clean machine.
    $receiptFile = Join-Path $receiptDir 'mesh-owner.json'
    if (Test-Path -LiteralPath $receiptFile) { Remove-Item -LiteralPath $receiptFile }
    if (Test-Path -LiteralPath $receiptDir) { [IO.Directory]::Delete($receiptDir, $false) }
    if (Get-Service -Name Tailscale -ErrorAction SilentlyContinue) {
        $msi = (Get-Item -LiteralPath $MsiPath).FullName
        $process = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList @(
            '/x', ('"{0}"' -f $msi), '/qn', '/norestart'
        ) -PassThru -Wait
        if ($process.ExitCode -ne 0) { throw "Windows test MSI cleanup failed ($($process.ExitCode))." }
        if (Get-Service -Name Tailscale -ErrorAction SilentlyContinue) {
            throw 'The test service remained after cleanup.'
        }
    }
}

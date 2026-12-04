# Only a disposable GitHub-hosted Windows VM may create this local test account.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$LabCodeFile)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:RUNNER_OS -ne 'Windows' -or
    $env:SINDRELINK_DISPOSABLE_VM -ne 'yes') {
    throw 'Run only in an explicitly disposable GitHub-hosted Windows VM.'
}
$name = 'slmesh' + [Guid]::NewGuid().ToString('N').Substring(0, 12)
$user = $null
$work = (New-Item -ItemType Directory -Path (Join-Path $env:ProgramData $name)).FullName
try {
    $exe = Join-Path $work 'sindrelink-mesh-test.exe'
    go test -c -o $exe ./internal/mesh
    if ($LASTEXITCODE -ne 0) { throw 'Could not build the Windows test client.' }
    $code = Join-Path $work 'one-time-code.txt'
    Copy-Item -LiteralPath $LabCodeFile -Destination $code

    $password = ConvertTo-SecureString ('A!1z' + [Guid]::NewGuid().ToString('N')) -AsPlainText -Force
    $user = New-LocalUser -Name $name -Password $password -Description 'Disposable SindreLink enrollment test only'
    $group = Get-LocalGroup -SID 'S-1-5-32-545'
    if (-not (Get-LocalGroupMember -Group $group | Where-Object { $_.SID.Value -eq $user.SID.Value })) {
        Add-LocalGroupMember -Group $group -Member $user
    }
    $admins = Get-LocalGroup -SID 'S-1-5-32-544'
    if (Get-LocalGroupMember -Group $admins | Where-Object { $_.SID.Value -eq $user.SID.Value }) {
        throw 'Lab account must not be an administrator.'
    }
    & icacls.exe $work /grant ('*{0}:(OI)(CI)RX' -f $user.SID.Value) | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not grant the standard account read-only lab access.' }

    # Model the regular operator's private writable TEMP without relaxing
    # access to the signed service or the machine's existing directories.
    $privateTemp = (New-Item -ItemType Directory -Path (Join-Path $work 'operator-temp')).FullName
    & icacls.exe $privateTemp /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' ('*{0}:(OI)(CI)M' -f $user.SID.Value) | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not isolate the ordinary operator temporary directory.' }

    $credential = [PSCredential]::new(($env:COMPUTERNAME + '\' + $name), $password)
    $stdout = Join-Path $work 'stdout.log'
    $stderr = Join-Path $work 'stderr.log'
    $procArgs = @('-test.v', '-test.timeout=70s', '-test.run=^TestWindowsInstalledBackendJoin$',
              ('-sindrelink.lab-code-file="{0}"' -f $code), ('-sindrelink.lab-operator-sid={0}' -f $user.SID.Value),
              ('-sindrelink.lab-operator-temp="{0}"' -f $privateTemp))
    $proc = Start-Process -FilePath $exe -Credential $credential -WorkingDirectory $work `
        -ArgumentList $procArgs -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru -Wait
    foreach ($log in $stdout, $stderr) {
        if (Test-Path -LiteralPath $log) { Get-Content -LiteralPath $log }
    }
    if ($proc.ExitCode -ne 0 -or -not (Select-String -LiteralPath $stdout -SimpleMatch '--- PASS: TestWindowsInstalledBackendJoin' -Quiet)) {
        throw 'The standard Windows account did not complete enrollment.'
    }

    # The service can give an administrator in a different Windows session a
    # different status view. Read it under the exact same operator on both sides.
    $cli = (Get-Item -LiteralPath (Join-Path $env:ProgramFiles 'Tailscale/tailscale.exe')).FullName
    $statusOut = Join-Path $work 'operator-status.json'
    $statusErr = Join-Path $work 'operator-status.err'
    function Get-OperatorIPs {
        $read = Start-Process -FilePath $cli -Credential $credential -WorkingDirectory $work `
            -ArgumentList @('status','--json') -RedirectStandardOutput $statusOut -RedirectStandardError $statusErr -PassThru
        if (-not $read.WaitForExit(5000)) {
            Stop-Process -Id $read.Id -ErrorAction SilentlyContinue
            return $null
        }
        if ($read.ExitCode -ne 0) { return $null }
        try { $state = Get-Content -LiteralPath $statusOut -Raw | ConvertFrom-Json -AsHashtable }
        catch { return $null }
        if ($null -eq $state -or $state['BackendState'] -ne 'Running' -or -not $state['TailscaleIPs']) {
            return $null
        }
        return (@($state['TailscaleIPs'] | Sort-Object) -join ',')
    }

    $joinedIPs = Get-OperatorIPs
    if (-not $joinedIPs) { throw 'The enrolled operator did not report a virtual IP.' }
    Restart-Service -Name Tailscale
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    do {
        $resumedIPs = Get-OperatorIPs
        if ($resumedIPs -ceq $joinedIPs) { break }
        Start-Sleep -Seconds 1
    } while ([DateTime]::UtcNow -lt $deadline)
    if ($resumedIPs -cne $joinedIPs) {
        throw 'The ordinary operator did not recover the same virtual IP after the service restart.'
    }
    Write-Output 'Signed MSI joined with a lab numeric code and recovered the same IP after a service restart under the same standard operator.'
} finally {
    try {
        if ($null -ne $user) { Remove-LocalUser -SID $user.SID }
    } finally {
        Remove-Item -LiteralPath $work -Recurse -Force
    }
}

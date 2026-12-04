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
} finally {
    try {
        if ($null -ne $user) { Remove-LocalUser -SID $user.SID }
    } finally {
        Remove-Item -LiteralPath $work -Recurse -Force
    }
}

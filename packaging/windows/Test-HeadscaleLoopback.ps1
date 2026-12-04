# Isolated Headscale lab. Optional enrollment changes trust only in the disposable VM.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$HeadscalePath,
    [string]$LabMsiPath,
    [string]$LabMsiSha256
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:RUNNER_OS -ne 'Windows' -or
    $env:SINDRELINK_DISPOSABLE_VM -ne 'yes') {
    throw 'Run only on an explicitly disposable GitHub-hosted Windows VM.'
}
if ([bool]$LabMsiPath -ne [bool]$LabMsiSha256) {
    throw 'Enrollment requires both the signed MSI and its pinned SHA-256.'
}
$headscale = (Get-Item -LiteralPath $HeadscalePath).FullName
$distro = 'SindreLinkLab-' + [Guid]::NewGuid().ToString('N')
$work = (New-Item -ItemType Directory -Path (Join-Path $env:RUNNER_TEMP $distro)).FullName
$archive = Join-Path $work 'rootfs.tar.gz'
$installed = $false
$server = $null
$rootAdded = $false
$rootStore = $null
try {
    Invoke-WebRequest 'https://dl-cdn.alpinelinux.org/alpine/v3.22/releases/x86_64/alpine-minirootfs-3.22.8-x86_64.tar.gz' -OutFile $archive
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $archive).Hash -ne '2d7f46af9b7e86ad64ebeba3fe9b75b62dd5b259e708afb2ab21268f627696e5') {
        throw 'Alpine WSL lab rootfs failed SHA-256 verification.'
    }
    & wsl.exe --import $distro (Join-Path $work 'distro') $archive --version 1
    if ($LASTEXITCODE -ne 0) { throw 'Could not import the temporary WSL1 lab.' }
    $installed = $true
    & wsl.exe -d $distro -- /bin/true
    if ($LASTEXITCODE -ne 0) { throw 'The hosted runner cannot boot the temporary WSL1 lab.' }
    Write-Output 'Temporary WSL1 lab booted.'

    $key = Join-Path $work 'key.pem'
    $cert = Join-Path $work 'cert.pem'
    & openssl req -x509 -newkey rsa:2048 -nodes -days 1 -keyout $key -out $cert -subj /CN=localhost -addext subjectAltName=IP:127.0.0.1 2>$null
    if ($LASTEXITCODE -ne 0) { throw 'Could not create the throwaway lab certificate.' }
    $ports = & python -c 'import socket; s=[socket.socket(),socket.socket(),socket.socket(type=socket.SOCK_DGRAM)]; [x.bind(("127.0.0.1",0)) for x in s]; print(*(x.getsockname()[1] for x in s))'
    if ($LASTEXITCODE -ne 0 -or $ports -notmatch '^([0-9]+) ([0-9]+) ([0-9]+)$') { throw 'Lab loopback port allocation failed.' }
    $port, $grpc, $stun = $Matches[1], $Matches[2], $Matches[3]
    $origin = "https://127.0.0.1:$port"
    $config = @"
server_url: $origin
listen_addr: 127.0.0.1:$port
metrics_listen_addr: ""
grpc_listen_addr: 127.0.0.1:$grpc
unix_socket: /root/lab/headscale.sock
disable_check_updates: true
tls_cert_path: /root/lab/cert.pem
tls_key_path: /root/lab/key.pem
noise:
  private_key_path: /root/lab/noise
prefixes:
  v4: 100.64.0.0/24
database:
  type: sqlite
  sqlite:
    path: /root/lab/db.sqlite
derp:
  server:
    enabled: true
    region_id: 999
    region_name: SindreLink test relay
    region_code: sltest
    stun_listen_addr: 127.0.0.1:$stun
    private_key_path: /root/lab/derp
    automatically_add_embedded_derp_region: true
  urls: []
  auto_update_enabled: false
dns:
  magic_dns: false
  override_local_dns: false
policy:
  mode: file
  path: /root/lab/policy.hujson
"@
    $config | Set-Content -Encoding utf8NoBOM -LiteralPath (Join-Path $work 'config.yaml')
    '{"tagOwners":{"tag:sindrelink":[]},"acls":[]}' | Set-Content -Encoding utf8NoBOM -LiteralPath (Join-Path $work 'policy.hujson')
    Copy-Item -LiteralPath $headscale -Destination (Join-Path $work 'headscale')
    # WSL interprets backslashes while building the Linux command line.
    # An imported rootfs uses the default DrvFs mount layout; pass a Linux path
    # directly and validate its input file exists before proceeding.
    if ($work -notmatch '^[A-Za-z]:\\') { throw 'Expected a local drive for the Windows lab files.' }
    $drive = $work.Substring(0, 1).ToLowerInvariant()
    $linuxWork = "/mnt/$drive/" + $work.Substring(3).Replace('\', '/')
    & wsl.exe -d $distro -- test -f "$linuxWork/config.yaml"
    if ($LASTEXITCODE -ne 0) { throw 'The disposable Windows files are not visible in the WSL drive mount.' }
    & wsl.exe -d $distro -- mkdir -m 700 /root/lab
    if ($LASTEXITCODE -ne 0) { throw 'Could not create the lab directory.' }
    foreach ($file in 'headscale','config.yaml','cert.pem','key.pem','policy.hujson') {
        & wsl.exe -d $distro -- cp -- "$linuxWork/$file" /root/lab/
        if ($LASTEXITCODE -ne 0) { throw "Could not copy lab file $file." }
    }
    & wsl.exe -d $distro -- chmod 0700 /root/lab/headscale
    if ($LASTEXITCODE -ne 0) { throw 'Could not set mode for the verified Headscale binary.' }
    $server = Start-Job -ArgumentList $distro -ScriptBlock {
        param($name)
        & wsl.exe -d $name -- /root/lab/headscale --config /root/lab/config.yaml serve
    }
    $check = @'
import ssl, sys, urllib.request
ctx = ssl.create_default_context(cafile=sys.argv[1])
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx))
with opener.open(sys.argv[2] + "/health", timeout=2) as r:
    if r.status != 200:
        raise RuntimeError("wrong health response")
'@
    $check | Set-Content -Encoding utf8NoBOM -LiteralPath (Join-Path $work 'check.py')
    $ready = $false
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    do {
        & python (Join-Path $work 'check.py') $cert $origin 2>$null
        if ($LASTEXITCODE -eq 0) { $ready = $true; break }
        if ($server.State -in 'Completed','Failed','Stopped') { break }
        Start-Sleep -Seconds 1
    } while ([DateTime]::UtcNow -lt $deadline)
    if (-not $ready) {
        Receive-Job -Job $server -Keep -ErrorAction SilentlyContinue | Select-Object -Last 25
        throw 'Windows could not verify and reach the WSL Headscale loopback HTTPS endpoint.'
    }
    Write-Output 'Windows reached real Headscale on loopback with the explicit lab certificate.'
    if ($LabMsiPath) {
        $apiOutput = & wsl.exe -d $distro -- /root/lab/headscale --config /root/lab/config.yaml apikeys create --expiration 10m -o json
        if ($LASTEXITCODE -ne 0) { throw 'Could not mint the isolated management API key.' }
        $apiKey = ($apiOutput | Out-String) | ConvertFrom-Json
        if ($apiKey -isnot [string] -or $apiKey -notmatch '^[A-Za-z0-9._-]{10,}$') {
            throw 'Unexpected isolated management API key format.'
        }
        $apiFile = Join-Path $work 'api-key'
        Set-Content -NoNewline -Encoding utf8NoBOM -LiteralPath $apiFile -Value $apiKey
        $apiKey = $null
        $apiOutput = $null

        # The real installed service runs as SYSTEM and needs this one exact
        # throwaway root. Never touch CurrentUser or an existing root.
        $der = Join-Path $work 'cert.cer'
        & openssl x509 -in $cert -outform der -out $der
        if ($LASTEXITCODE -ne 0) { throw 'Could not encode the isolated lab certificate.' }
        $rootCert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($der)
        $rootStore = [System.Security.Cryptography.X509Certificates.X509Store]::new('Root','LocalMachine')
        $rootStore.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
        $findType = [System.Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint
        if ($rootStore.Certificates.Find($findType, $rootCert.Thumbprint, $false).Count -ne 0) {
            throw 'Unexpected existing root certificate with the lab thumbprint.'
        }
        $rootStore.Add($rootCert)
        $rootAdded = $true

        $env:SINDRELINK_TEST_WINDOWS_LAB = 'yes'
        $env:SINDRELINK_TEST_WINDOWS_MSI = (Get-Item -LiteralPath $LabMsiPath).FullName
        $env:SINDRELINK_TEST_WINDOWS_MSI_SHA256 = $LabMsiSha256
        $env:SINDRELINK_TEST_HEADSCALE_ORIGIN = $origin
        $env:SINDRELINK_TEST_HEADSCALE_CA = $cert
        $env:SINDRELINK_TEST_HEADSCALE_TLS_KEY = $key
        $env:SINDRELINK_TEST_HEADSCALE_KEY_FILE = $apiFile
        go test -count=1 -timeout=5m -v ./cmd/server -run '^TestInstalledWindowsMeshJoin$'
        if ($LASTEXITCODE -ne 0) { throw 'Windows signed backend enrollment did not pass.' }
    }
} finally {
    $cleanupError = $null
    if ($null -ne $rootStore) {
        try {
            if ($rootAdded) {
                $rootStore.Remove($rootCert)
                if ($rootStore.Certificates.Find($findType, $rootCert.Thumbprint, $false).Count -ne 0) {
                    throw 'The isolated root certificate remained installed.'
                }
            }
        } catch { $cleanupError = $_ }
        finally { $rootStore.Dispose() }
    }
    if ($installed) {
        & wsl.exe --unregister $distro
        if ($LASTEXITCODE -ne 0) { Write-Warning 'Failed to unregister the temporary WSL lab; discard the VM.' }
    }
    if ($null -ne $server) { Remove-Job -Job $server -Force -ErrorAction SilentlyContinue }
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
    if ($null -ne $cleanupError) { throw $cleanupError }
}

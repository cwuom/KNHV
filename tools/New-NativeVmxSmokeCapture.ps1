[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [Parameter(Mandatory)][string]$DriverBinary,
    [Parameter(Mandatory)][string]$ProbeBinary,
    [Parameter(Mandatory)][ValidatePattern('\A[A-Za-z0-9_.-]{1,128}\z')][string]$ServiceName,
    [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$Round01ExitCodes,
    [AllowEmptyCollection()][ValidateNotNull()][hashtable]$Round02ExitCodes
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-RawDigest([string]$Path) {
    $file = Get-Item -LiteralPath $Path
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "expected a regular capture file: $Path"
    }
    return (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
}

function Read-SmokeRound([string]$Directory, [string]$Id, [hashtable]$ExitCodes) {
    $names = [ordered]@{
        start = "start-$Id.txt"
        probe = "probe-$Id.txt"
        stop = "stop-$Id.txt"
        service = "stopped-$Id.txt"
        kd = "windbg-$Id.txt"
    }
    $codes = [ordered]@{}
    foreach ($key in $ExitCodes.Keys) {
        if ($key -isnot [string] -or @('start', 'probe', 'stop', 'service') -cnotcontains $key) {
            throw "unknown command role in round ${Id}: $key"
        }
        $value = $ExitCodes[$key]
        if ($null -eq $value) { continue }
        if ($value -isnot [int] -and $value -isnot [long]) {
            throw "expected an integer exit code for $key in round $Id"
        }
        $codes[$key] = $value
    }
    $hashes = [ordered]@{}
    foreach ($role in $names.Keys) {
        $path = Join-Path $Directory $names[$role]
        if (Test-Path -LiteralPath $path) { $hashes[$role] = Get-RawDigest $path }
    }
    if ($hashes.Count -eq 0) { throw "round $Id has no raw log files" }
    return [ordered]@{ id = $Id; exit_codes = $codes; log_sha256 = $hashes }
}

$directory = Get-Item -LiteralPath $EvidenceDirectory
if (!$directory.PSIsContainer -or ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'expected a regular evidence directory'
}
$target = Join-Path $directory.FullName 'capture.json'
if (Test-Path -LiteralPath $target) { throw 'capture.json already exists' }

$configDigest = Get-RawDigest (Join-Path $directory.FullName 'service-config.txt')
$driverDigest = Get-RawDigest $DriverBinary
$probeDigest = Get-RawDigest $ProbeBinary
$rounds = @(Read-SmokeRound $directory.FullName '01' $Round01ExitCodes)
if ($PSBoundParameters.ContainsKey('Round02ExitCodes')) {
    $rounds += Read-SmokeRound $directory.FullName '02' $Round02ExitCodes
}
$capture = [ordered]@{
    schema = 'knhv-native-vmx-smoke-capture-1'
    service_name = $ServiceName
    driver_sha256 = $driverDigest
    probe_sha256 = $probeDigest
    service_config_sha256 = $configDigest
    rounds = $rounds
}
$json = ConvertTo-Json -InputObject $capture -Depth 6
$bytes = [Text.UTF8Encoding]::new($false, $true).GetBytes($json + [Environment]::NewLine)

# publish only a complete manifest and let the filesystem reject a racing writer
$temporary = Join-Path $directory.FullName ('.capture-' + [Guid]::NewGuid().ToString('N') + '.tmp')
$stream = [IO.File]::Open($temporary, [IO.FileMode]::CreateNew,
    [IO.FileAccess]::Write, [IO.FileShare]::None)
try {
    try { $stream.Write($bytes, 0, $bytes.Length) }
    finally { $stream.Dispose() }
    [IO.File]::Move($temporary, $target)
} finally {
    if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) }
}
Write-Output $target
exit 0

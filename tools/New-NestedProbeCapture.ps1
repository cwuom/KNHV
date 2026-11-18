[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [Parameter(Mandatory)][string]$DriverBinary,
    [Parameter(Mandatory)][string]$ProbeBinary,
    [Parameter(Mandatory)][ValidatePattern('\A[A-Za-z0-9_.-]{1,128}\z')][string]$ServiceName,
    [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$ExitCodes
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-CaptureDigest([string]$Path, [switch]$Log) {
    $file = Get-Item -LiteralPath $Path -Force
    if ($file -isnot [IO.FileInfo] -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "expected a regular capture file: $Path"
    }
    $stream = [IO.File]::OpenRead($file.FullName)
    try {
        if ($stream.Length -eq 0 -or ($Log -and $stream.Length -gt 1MB)) {
            throw "invalid capture file size: $Path"
        }
        return (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash
    } finally {
        $stream.Dispose()
    }
}

$directory = Get-Item -LiteralPath $EvidenceDirectory -Force
if ($directory -isnot [IO.DirectoryInfo] -or ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'expected a regular evidence directory'
}
$target = Join-Path $directory.FullName 'capture.json'
if (Test-Path -LiteralPath $target) { throw 'capture.json already exists' }

$codeFields = [ordered]@{
    caps = 'caps_exit'
    v1 = 'v1_exit'
    v2 = 'v2_exit'
    stop = 'stop_exit'
    service = 'service_query_exit'
}
foreach ($role in $ExitCodes.Keys) {
    if ($role -isnot [string] -or $codeFields.Keys -cnotcontains $role) {
        throw "unknown command role: $role"
    }
}

$capture = [ordered]@{ schema = 'knhv-isolated-probe-capture-1'; service_name = $ServiceName }
foreach ($role in $codeFields.Keys) {
    $code = $ExitCodes[$role]
    if ($code -isnot [int] -and $code -isnot [long]) {
        throw "expected an integer exit code for $role"
    }
    $capture[$codeFields[$role]] = $code
}

$capture.driver_sha256 = Get-CaptureDigest $DriverBinary
$capture.probe_sha256 = Get-CaptureDigest $ProbeBinary
$baseLogs = [ordered]@{
    caps = 'caps.txt'
    v1 = 'nested-v1.txt'
    v2 = 'nested-v2.txt'
    service = 'service-stopped.txt'
}
$optionalLogs = [ordered]@{ kd = 'windbg.txt'; service_config = 'service-config.txt' }
$hashes = [ordered]@{}
foreach ($role in $baseLogs.Keys) {
    $hashes[$role] = Get-CaptureDigest (Join-Path $directory.FullName $baseLogs[$role]) -Log
}
foreach ($role in $optionalLogs.Keys) {
    $path = Join-Path $directory.FullName $optionalLogs[$role]
    if (Test-Path -LiteralPath $path) { $hashes[$role] = Get-CaptureDigest $path -Log }
}
$capture.log_sha256 = $hashes

$json = ConvertTo-Json -InputObject $capture -Depth 4
$bytes = [Text.UTF8Encoding]::new($false, $true).GetBytes($json + [Environment]::NewLine)

# keep the existing manifest intact if another writer publishes first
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

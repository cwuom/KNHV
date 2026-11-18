[CmdletBinding()]
param([Parameter(Mandatory)][string]$FixtureDirectory)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$tools = Join-Path (Split-Path -Parent $PSScriptRoot) 'tools'
$writer = Join-Path $tools 'New-NestedProbeCapture.ps1'
$verifier = Join-Path $tools 'Test-NestedProbeEvidence.ps1'
$passed = 0
$failed = 0
$baseMarkers = @(
    'query nested capabilities', 'nested VMX capability is advertised',
    'synthetic model is explicitly labeled', 'query v2 nested capabilities',
    'synthetic driver reports nested runtime unavailable'
)
$fullMarkers = $baseMarkers + @(
    'VMLAUNCH rejects software event length 16 with error 7',
    'VMLAUNCH status=0 action=1 error=0 flags=0x0 value=0x0', 'release nested session'
)

function Check([string]$Name, [scriptblock]$Action) {
    try {
        & $Action
        ++$script:passed
        Write-Host "PASS  $Name"
    } catch {
        ++$script:failed
        Write-Host "FAIL  $Name ($($_.Exception.Message))"
    }
}

function Write-ProbeLog([string]$Path, [string[]]$Markers) {
    $lines = @($Markers | ForEach-Object { "PASS  $_" }) + @(
        "Summary: $($Markers.Count) passed, 0 failed", 'VERDICT: nested software contract passed.'
    )
    $lines | Set-Content -LiteralPath $Path -Encoding Unicode
}

function New-Fixture([switch]$WithoutCaps) {
    $directory = Join-Path $FixtureDirectory ([Guid]::NewGuid().ToString('N'))
    [void](New-Item -ItemType Directory -Path $directory -Force)
    $arguments = @{
        EvidenceDirectory = $directory
        DriverBinary = Join-Path $directory 'KNHV-NestedTest.sys'
        ProbeBinary = Join-Path $directory 'KNHV_NestedProbe.exe'
        ServiceName = 'KNHVIsolatedCaptureFixture'
        ExitCodes = @{ caps = 0; v1 = 0; v2 = 0; stop = 0; service = 0 }
    }
    [IO.File]::WriteAllBytes($arguments.DriverBinary, [byte[]]@(2, 3, 5, 7))
    [IO.File]::WriteAllBytes($arguments.ProbeBinary, [byte[]]@(11, 13, 17, 19))
    if (!$WithoutCaps) { Write-ProbeLog (Join-Path $directory 'caps.txt') $baseMarkers }
    Write-ProbeLog (Join-Path $directory 'nested-v1.txt') ($fullMarkers + 'VMREAD original guest RIP')
    Write-ProbeLog (Join-Path $directory 'nested-v2.txt') ($fullMarkers + @(
        'V2 reflection commits EPT metadata', 'VMREAD V2 guest RIP', 'VMREAD V2 guest RSP',
        'VMREAD V2 guest RFLAGS', 'VMREAD V2 guest interruptibility', 'VMREAD V2 guest pending debug exceptions'
    ))
    @(
        "SERVICE_NAME: $($arguments.ServiceName)", 'TYPE: 1 KERNEL_DRIVER', 'STATE: 1 STOPPED',
        'WIN32_EXIT_CODE: 0 (0x0)', 'SERVICE_EXIT_CODE: 0 (0x0)'
    ) | Set-Content -LiteralPath (Join-Path $directory 'service-stopped.txt') -Encoding UTF8
    return $arguments
}

function Read-GeneratedCapture([hashtable]$Arguments) {
    $path = Join-Path $Arguments.EvidenceDirectory 'capture.json'
    $output = & $writer @Arguments
    if ($LASTEXITCODE -ne 0 -or $output -cne $path) { throw 'unexpected writer result' }
    return Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
}

function Assert-Rejected([hashtable]$Arguments, [string]$Reason) {
    try { [void](& $writer @Arguments) }
    catch {
        if ($_.Exception.Message -like $Reason) { return }
        throw
    }
    throw 'writer unexpectedly accepted the input'
}

function Assert-NoOutput([hashtable]$Arguments) {
    if (Test-Path -LiteralPath (Join-Path $Arguments.EvidenceDirectory 'capture.json')) {
        throw 'rejected input left a manifest'
    }
    if (Get-ChildItem -LiteralPath $Arguments.EvidenceDirectory -Filter '.capture-*.tmp' -Force) {
        throw 'a temporary manifest is still present'
    }
}

function Assert-Verdict([hashtable]$Arguments, [int]$ExitCode, [string]$Verdict) {
    $verify = @{
        EvidenceDirectory = $Arguments.EvidenceDirectory
        ExpectedDriverSha256 = (Get-FileHash -LiteralPath $Arguments.DriverBinary).Hash
        ExpectedProbeSha256 = (Get-FileHash -LiteralPath $Arguments.ProbeBinary).Hash
        ServiceName = $Arguments.ServiceName
    }
    $raw = & $verifier @verify | Out-String
    if ($LASTEXITCODE -ne $ExitCode -or ($raw | ConvertFrom-Json).verdict -cne $Verdict) {
        throw "unexpected verifier result: $raw"
    }
}

Check 'basic capture preserves raw bytes and passes the existing verifier' {
    $fixture = New-Fixture
    $path = Join-Path $fixture.EvidenceDirectory 'caps.txt'
    $originalHash = (Get-FileHash -LiteralPath $path).Hash
    $capture = Read-GeneratedCapture $fixture
    if ($capture.log_sha256.caps -cne $originalHash -or
        (Get-FileHash -LiteralPath $path).Hash -cne $originalHash -or
        @($capture.log_sha256.PSObject.Properties).Count -ne 4) {
        throw 'basic log bytes or digest roles changed'
    }
    Assert-Verdict $fixture 0 'pass'
}
Check 'optional KD and SCM logs retain their original digests' {
    $fixture = New-Fixture
    $kd = Join-Path $fixture.EvidenceDirectory 'windbg.txt'
    $scm = Join-Path $fixture.EvidenceDirectory 'service-config.txt'
    'raw KD log' | Set-Content -LiteralPath $kd -Encoding Unicode
    'raw SCM log' | Set-Content -LiteralPath $scm -Encoding UTF8
    $capture = Read-GeneratedCapture $fixture
    if ($capture.log_sha256.kd -cne (Get-FileHash -LiteralPath $kd).Hash -or
        $capture.log_sha256.service_config -cne (Get-FileHash -LiteralPath $scm).Hash) {
        throw 'optional log hashes did not match the raw files'
    }
}
Check 'nonzero command results are retained and classified as failures' {
    $fixture = New-Fixture
    $fixture.ExitCodes.v2 = -1
    $fixture.ExitCodes.service = [long]2147483648
    $capture = Read-GeneratedCapture $fixture
    if ($capture.v2_exit -ne -1 -or $capture.service_query_exit -ne 2147483648) {
        throw 'recorded exit codes changed'
    }
    Assert-Verdict $fixture 1 'fail'
}
Check 'a missing base log cannot publish a capture' {
    $fixture = New-Fixture -WithoutCaps
    Assert-Rejected $fixture '*caps.txt*'
    Assert-NoOutput $fixture
}
Check 'a missing command result cannot publish a capture' {
    $fixture = New-Fixture
    $fixture.ExitCodes.Remove('v2')
    Assert-Rejected $fixture '*exit code*'
    Assert-NoOutput $fixture
}
Check 'noninteger command results cannot become successful exit codes' {
    $fixture = New-Fixture
    foreach ($value in @($null, $false, 0.125, '0')) {
        $fixture.ExitCodes.v2 = $value
        Assert-Rejected $fixture '*integer exit code*'
        Assert-NoOutput $fixture
    }
}
Check 'unknown command roles are rejected' {
    $fixture = New-Fixture
    $fixture.ExitCodes.kd = 0
    Assert-Rejected $fixture '*command role*'
    Assert-NoOutput $fixture
}
Check 'empty or oversized raw logs cannot publish a capture' {
    $fixture = New-Fixture
    $path = Join-Path $fixture.EvidenceDirectory 'caps.txt'
    foreach ($size in @(0, (1MB + 1))) {
        [IO.File]::WriteAllBytes($path, [byte[]]::new($size))
        Assert-Rejected $fixture '*caps.txt*'
        Assert-NoOutput $fixture
    }
}
Check 'an existing manifest is preserved byte for byte' {
    $fixture = New-Fixture
    [void](Read-GeneratedCapture $fixture)
    $path = Join-Path $fixture.EvidenceDirectory 'capture.json'
    $hash = (Get-FileHash -LiteralPath $path).Hash
    $fixture.ExitCodes.stop = 5
    Assert-Rejected $fixture '*capture.json already exists*'
    if ((Get-FileHash -LiteralPath $path).Hash -cne $hash -or
        (Get-ChildItem -LiteralPath $fixture.EvidenceDirectory -Filter '.capture-*.tmp' -Force)) {
        throw 'repeated publication changed an existing file or left a temporary file'
    }
}
Check 'competing writers publish one complete manifest' {
    $fixture = New-Fixture
    $path = Join-Path $fixture.EvidenceDirectory 'capture.json'
    $first = [powershell]::Create()
    $second = [powershell]::Create()
    try {
        $firstRun = $first.AddCommand($writer).AddParameters($fixture).BeginInvoke()
        $secondRun = $second.AddCommand($writer).AddParameters($fixture).BeginInvoke()
        $results = @(
            try { $first.EndInvoke($firstRun) } catch { if (!$first.HadErrors) { throw } }
            try { $second.EndInvoke($secondRun) } catch { if (!$second.HadErrors) { throw } }
        )
        $capture = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($results.Count -ne 1 -or $results[0] -cne $path -or
            $first.HadErrors -eq $second.HadErrors -or
            $capture.schema -cne 'knhv-isolated-probe-capture-1' -or
            (Get-ChildItem -LiteralPath $fixture.EvidenceDirectory -Filter '.capture-*.tmp' -Force)) {
            throw 'expected one complete publication and no temporary file'
        }
    } finally {
        $second.Dispose()
        $first.Dispose()
    }
    Assert-Verdict $fixture 0 'pass'
}

Write-Host "Nested probe capture tests: $passed passed, $failed failed"
if ($failed -ne 0) { exit 1 }
exit 0

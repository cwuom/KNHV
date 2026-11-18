[CmdletBinding()]
param([Parameter(Mandatory)][string]$FixtureDirectory)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$toolDirectory = Join-Path (Split-Path -Parent $PSScriptRoot) 'tools'
$writer = Join-Path $toolDirectory 'New-NativeVmxSmokeCapture.ps1'
$verifier = Join-Path $toolDirectory 'Test-NativeVmxSmokeEvidence.ps1'
$passed = 0
$failed = 0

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

function New-Fixture([switch]$WithoutConfig) {
    $dir = Join-Path $FixtureDirectory ([Guid]::NewGuid().ToString('N'))
    [void](New-Item -ItemType Directory -Path $dir -Force)
    $arguments = @{
        EvidenceDirectory = $dir
        DriverBinary = Join-Path $dir 'KNHV.sys'
        ProbeBinary = Join-Path $dir 'KNHV_NativeVmxProbe.exe'
        ServiceName = 'KNHVCaptureFixture'
        Round01ExitCodes = @{}
    }
    [IO.File]::WriteAllBytes($arguments.DriverBinary, [byte[]]@(1, 4, 9))
    [IO.File]::WriteAllBytes($arguments.ProbeBinary, [byte[]]@(2, 5, 8))
    if (!$WithoutConfig) {
        @(
            'SERVICE_NAME: KNHVCaptureFixture'
            '        TYPE : 1 KERNEL_DRIVER'
            '        BINARY_PATH_NAME : C:\fixture\KNHV.sys'
        ) | Set-Content -LiteralPath (Join-Path $dir 'service-config.txt') -Encoding Unicode
    }
    return $arguments
}

function Write-Log([hashtable]$Arguments, [string]$Name, [string]$Text) {
    Set-Content -LiteralPath (Join-Path $Arguments.EvidenceDirectory $Name) `
        -Value $Text -Encoding Unicode
}

function Read-GeneratedCapture([hashtable]$Arguments) {
    $path = Join-Path $Arguments.EvidenceDirectory 'capture.json'
    $written = & $writer @Arguments
    if ($LASTEXITCODE -ne 0 -or $written -cne $path) { throw 'unexpected writer result' }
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

function Assert-Verifier([hashtable]$Arguments, [int]$ExitCode, [string]$Verdict) {
    $verify = @{
        EvidenceDirectory = $Arguments.EvidenceDirectory
        ExpectedDriverSha256 = (Get-FileHash -LiteralPath $Arguments.DriverBinary).Hash
        ExpectedProbeSha256 = (Get-FileHash -LiteralPath $Arguments.ProbeBinary).Hash
        ServiceName = $Arguments.ServiceName
        ExpectedProcessorCount = 28
    }
    $raw = & $verifier @verify | Out-String
    if ($LASTEXITCODE -ne $ExitCode -or ($raw | ConvertFrom-Json).verdict -cne $Verdict) {
        throw "unexpected verifier result: $raw"
    }
}

Check 'the actual failed start can be returned even when later logs are absent' {
    $fixture = New-Fixture
    $fixture.Round01ExitCodes = @{ start = 5; probe = $null }
    Write-Log $fixture 'start-01.txt' '[SC] StartService FAILED 5:'
    Write-Log $fixture 'start-02.txt' 'stale second-round file'
    $capture = Read-GeneratedCapture $fixture
    $startPath = Join-Path $fixture.EvidenceDirectory 'start-01.txt'
    $logHash = (Get-FileHash -LiteralPath $startPath -Algorithm SHA256).Hash
    if ($capture.schema -cne 'knhv-native-vmx-smoke-capture-1' -or
        $capture.rounds.Count -ne 1 -or $capture.rounds[0].id -cne '01' -or
        $capture.rounds[0].exit_codes.start -ne 5 -or
        $null -ne $capture.rounds[0].exit_codes.PSObject.Properties['probe'] -or
        $capture.rounds[0].log_sha256.start -cne $logHash) {
        throw 'capture did not preserve the selected round and original bytes'
    }
    Assert-Verifier $fixture 1 'fail'
}
Check 'a KD-only startup failure does not need fabricated command results' {
    $fixture = New-Fixture
    $message = "[KNHV] Driver Entry. contract=FIXTURE`r`n[KNHV] Failed to start: 0xC0000001"
    Write-Log $fixture 'windbg-01.txt' $message
    $capture = Read-GeneratedCapture $fixture
    if (@($capture.rounds[0].exit_codes.PSObject.Properties).Count -ne 0) {
        throw 'command exit codes were invented'
    }
    Assert-Verifier $fixture 1 'fail'
}
Check 'an explicitly selected partial second round preserves both observed exit codes' {
    $fixture = New-Fixture
    $fixture.Round01ExitCodes = @{ start = 0 }
    $fixture.Round02ExitCodes = @{ stop = 5; service = 0 }
    Write-Log $fixture 'start-01.txt' 'first round partial'
    $query = @(
        'SERVICE_NAME: KNHVCaptureFixture'
        '        TYPE : 1 KERNEL_DRIVER'
        '        STATE : 1 STOPPED'
        '        WIN32_EXIT_CODE : 0 (0x0)'
        '        SERVICE_EXIT_CODE : 0 (0x0)'
    ) -join [Environment]::NewLine
    Write-Log $fixture 'stopped-02.txt' $query
    $capture = Read-GeneratedCapture $fixture
    if ($capture.rounds.Count -ne 2 -or $capture.rounds[1].id -cne '02' -or
        $capture.rounds[1].exit_codes.stop -ne 5 -or
        $capture.rounds[1].exit_codes.service -ne 0 -or
        $null -ne $capture.rounds[1].log_sha256.PSObject.Properties['stop']) {
        throw 'the second round or its service query was misrepresented'
    }
    Assert-Verifier $fixture 2 'blocked'
}
Check 'a selected round requires some original log' {
    $fixture = New-Fixture
    $fixture.Round01ExitCodes = @{ start = 5 }
    Assert-Rejected $fixture '*round 01 has no raw log files*'
    if (Test-Path -LiteralPath (Join-Path $fixture.EvidenceDirectory 'capture.json')) {
        throw 'an empty round left a manifest'
    }
}
Check 'a missing service configuration cannot create a manifest' {
    $fixture = New-Fixture -WithoutConfig
    Write-Log $fixture 'start-01.txt' 'partial'
    Assert-Rejected $fixture '*service-config.txt*'
    if (Test-Path -LiteralPath (Join-Path $fixture.EvidenceDirectory 'capture.json')) {
        throw 'the missing config left a manifest'
    }
}
Check 'a string exit code is rejected before publication' {
    $fixture = New-Fixture
    $fixture.Round01ExitCodes = @{ start = '5' }
    Write-Log $fixture 'start-01.txt' 'partial'
    Assert-Rejected $fixture '*integer exit code*'
}
Check 'WinDbg has no command exit-code field in the capture' {
    $fixture = New-Fixture
    $fixture.Round01ExitCodes = @{ kd = 0 }
    Write-Log $fixture 'windbg-01.txt' 'partial'
    Assert-Rejected $fixture '*unknown command role*'
}
Check 'an existing manifest is preserved byte for byte' {
    $fixture = New-Fixture
    Write-Log $fixture 'start-01.txt' 'partial'
    [void](Read-GeneratedCapture $fixture)
    $path = Join-Path $fixture.EvidenceDirectory 'capture.json'
    $first = (Get-FileHash -LiteralPath $path).Hash
    $fixture.Round01ExitCodes.start = 5
    Assert-Rejected $fixture '*capture.json already exists*'
    if ((Get-FileHash -LiteralPath $path).Hash -cne $first) { throw 'existing capture was overwritten' }
    if (Get-ChildItem -LiteralPath $fixture.EvidenceDirectory -Filter '.capture-*.tmp') {
        throw 'a temporary manifest is still present'
    }
}

Write-Host "Native smoke capture tests: $passed passed, $failed failed"
if ($failed) { exit 1 }
exit 0

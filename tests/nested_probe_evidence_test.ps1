[CmdletBinding()]
param([Parameter(Mandatory)][string]$FixtureDirectory)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$tool = Join-Path $repoRoot 'tools/Test-NestedProbeEvidence.ps1'
$driverHash = 'a' * 64
$probeHash = 'b' * 64
$serviceName = 'KNHVFixture75099bd'
$checks = @{ passed = 0; failed = 0 }
$caseSequence = 0
$fixtureRun = [Guid]::NewGuid().ToString('N')
$logFiles = [ordered]@{
    caps = 'caps.txt'
    v1 = 'nested-v1.txt'
    v2 = 'nested-v2.txt'
    service = 'service-stopped.txt'
}
$capsMarkers = @(
    'PASS  query nested capabilities'
    'PASS  nested VMX capability is advertised'
    'PASS  synthetic model is explicitly labeled'
    'PASS  query v2 nested capabilities'
    'PASS  synthetic driver reports nested runtime unavailable'
)
$commonMarkers = @(
    'PASS  register known nested test provider'
    'PASS  VMLAUNCH rejects software event length 16 with error 7'
    'PASS  VMWRITE clear software entry event status=0 action=0 error=0 flags=0x0 value=0x0'
    'PASS  VMLAUNCH status=0 action=1 error=0 flags=0x0 value=0x0'
    'PASS  release synthetic v2 lease'
    'PASS  release nested session'
)
$v1Markers = @($capsMarkers + $commonMarkers + @(
    'PASS  VMREAD original guest RIP'
))
$v2Markers = @($capsMarkers + $commonMarkers + @(
    'PASS  query synthetic V2 exit generation'
    'PASS  V2 reflection commits EPT metadata'
    'PASS  V2 reflection rejects a repeated sequence'
    'PASS  VMREAD V2 guest RIP'
    'PASS  VMREAD V2 guest RSP'
    'PASS  VMREAD V2 guest RFLAGS'
    'PASS  VMREAD V2 guest interruptibility'
    'PASS  VMREAD V2 guest pending debug exceptions'
))
$kdMarkers = @(
    '[KNHV] probe EPT resident readback: status=0x00000000 tables=4 leaves=7'
    '[KNHV] probe guest paging: status=0x00000000 tables=4 leaves=3'
    '[KNHV] probe combined walk: status=0x00000000 tables=4 leaves=3'
)
$kdAddress = '[KNHV] probe address observation: cpu=17 width=39 nx=2'
$kdPayload = '[KNHV] probe payload prepared: status=0x00000000 bytes=26 slots=2'

function Check([string]$Name, [bool]$Condition) {
    if ($Condition) {
        ++$checks.passed
        Write-Host "PASS  $Name"
    } else {
        ++$checks.failed
        Write-Host "FAIL  $Name"
    }
}

function New-ProbeLog([string[]]$Markers) {
    return (@($Markers) + @(
        "Summary: $($Markers.Count) passed, 0 failed"
        'VERDICT: nested software contract passed.'
    ) -join "`r`n") + "`r`n"
}

function New-Fixture {
    return @{
        capture = @{
            schema = 'knhv-isolated-probe-capture-1'
            driver_sha256 = $driverHash
            probe_sha256 = $probeHash
            service_name = $serviceName
            caps_exit = 0
            v1_exit = 0
            v2_exit = 0
            stop_exit = 0
            service_query_exit = 0
            log_sha256 = @{}
        }
        logs = @{
            caps = New-ProbeLog $capsMarkers
            v1 = New-ProbeLog $v1Markers
            v2 = New-ProbeLog $v2Markers
            kd = ($kdMarkers -join "`r`n") + "`r`n"
            service = (@(
                "SERVICE_NAME: $serviceName"
                '        TYPE               : 1  KERNEL_DRIVER'
                '        STATE              : 1  STOPPED'
                '        WIN32_EXIT_CODE    : 0  (0x0)'
                '        SERVICE_EXIT_CODE  : 0  (0x0)'
                '        CHECKPOINT         : 0x0'
                '        WAIT_HINT          : 0x0'
            ) -join "`r`n") + "`r`n"
        }
        omit = @()
        missing_log = ''
        tamper = ''
        encoding = 'utf8'
    }
}

function Invoke-Case([string]$Name, [string]$Verdict, [int]$ExitCode,
                     [scriptblock]$Mutate = {}, [switch]$Paging, [switch]$Resident) {
    $fixture = New-Fixture
    if ($Resident) {
        $fixture.logs.kd = "$kdAddress`r`n$($fixture.logs.kd)$kdPayload`r`n"
    }
    [void](& $Mutate $fixture)
    ++$script:caseSequence
    $directory = Join-Path $FixtureDirectory "case-$script:caseSequence-$fixtureRun"
    [void](New-Item -ItemType Directory -Path $directory -Force)
    $encoding = switch ($fixture.encoding) {
        'utf16le' { [Text.UnicodeEncoding]::new($false, $true, $true) }
        'utf8bom' { [Text.UTF8Encoding]::new($true, $true) }
        default { [Text.UTF8Encoding]::new($false, $true) }
    }
    $files = $logFiles
    if ($Paging -or $Resident) { $files = $files + @{ kd = 'windbg.txt' } }
    foreach ($role in $files.Keys) {
        if ($fixture.missing_log -eq $role) {
            $fixture.capture.log_sha256[$role] = 'e' * 64
            continue
        }
        $path = Join-Path $directory $files[$role]
        [IO.File]::WriteAllText($path, $fixture.logs[$role], $encoding)
        $fixture.capture.log_sha256[$role] =
            (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
    }
    if ($fixture.tamper) {
        $path = Join-Path $directory $files[$fixture.tamper]
        [IO.File]::AppendAllText($path, 'changed after capture', $encoding)
    }
    foreach ($role in $fixture.omit) {
        if ($role -eq 'capture') { continue }
        $fixture.capture.log_sha256.Remove($role)
    }
    if ($fixture.omit -notcontains 'capture') {
        $json = $fixture.capture | ConvertTo-Json -Depth 8
        [IO.File]::WriteAllText((Join-Path $directory 'capture.json'), $json,
                               [Text.UTF8Encoding]::new($false, $true))
    }
    try {
        $arguments = @{
            EvidenceDirectory = $directory
            ExpectedDriverSha256 = $driverHash
            ExpectedProbeSha256 = $probeHash
            ServiceName = $serviceName
        }
        if ($Paging) { $arguments.RequirePagingSelftests = $true }
        if ($Resident) { $arguments.RequireResidentSelftests = $true }
        $output = & $tool @arguments | Out-String
        $code = $LASTEXITCODE
        $report = ConvertFrom-Json -InputObject $output
        $matches = $code -eq $ExitCode -and $report.verdict -ceq $Verdict
        if ($matches -and $Verdict -eq 'pass') {
            if ($Resident) {
                $matches = $report.scope -ceq 'isolated-software-contract-with-resident-selftests' -and
                    $report.log_sha256.kd -ceq $fixture.capture.log_sha256.kd -and
                    $report.address_observation.cpu -eq 17 -and
                    $report.address_observation.physical_bits -eq 39 -and
                    $report.address_observation.nx -eq 2
            } elseif ($Paging) {
                $matches = $report.scope -ceq 'isolated-software-contract-with-paging-selftests' -and
                    $report.log_sha256.kd -ceq $fixture.capture.log_sha256.kd
            } else {
                $matches = $report.scope -ceq 'isolated-software-contract'
            }
        }
        Check $Name $matches
        if (!$matches) {
            Write-Host "  expected=$Verdict/$ExitCode actual=$($report.verdict)/$code"
        }
    } catch {
        Check $Name $false
        Write-Host "  checker did not return the expected JSON: $($_.Exception.Message)"
    }
}

Invoke-Case 'complete UTF-8 evidence passes' 'pass' 0
Invoke-Case 'UTF-16LE BOM logs retain their byte hashes and pass' 'pass' 0 {
    param($fixture)
    $fixture.encoding = 'utf16le'
}
Invoke-Case 'UTF-8 BOM logs also pass' 'pass' 0 {
    param($fixture)
    $fixture.encoding = 'utf8bom'
}
Invoke-Case 'caps cannot substitute a full registered probe log' 'blocked' 2 {
    param($fixture)
    $fixture.logs.caps = $fixture.logs.v1
}
Invoke-Case 'V2 output cannot substitute the V1 log' 'blocked' 2 {
    param($fixture)
    $fixture.logs.v1 = $fixture.logs.v2
}
Invoke-Case 'V1 output cannot substitute the V2 log' 'blocked' 2 {
    param($fixture)
    $fixture.logs.v2 = $fixture.logs.v1
}
Invoke-Case 'a different driver build blocks evidence' 'blocked' 2 {
    param($fixture)
    $fixture.capture.driver_sha256 = 'c' * 64
}
Invoke-Case 'a different probe build blocks evidence' 'blocked' 2 {
    param($fixture)
    $fixture.capture.probe_sha256 = 'd' * 64
}
Invoke-Case 'the captured service must match the requested service' 'blocked' 2 {
    param($fixture)
    $fixture.capture.service_name = 'OtherService'
}
Invoke-Case 'the stopped service log must name the requested service' 'blocked' 2 {
    param($fixture)
    $fixture.logs.service = $fixture.logs.service.Replace($serviceName, 'OtherService')
}
foreach ($role in $logFiles.Keys) {
    Invoke-Case "changed $role bytes invalidate the capture digest" 'blocked' 2 {
        param($fixture)
        $fixture.tamper = $role
    }
}
foreach ($field in @('caps_exit', 'v1_exit', 'v2_exit', 'stop_exit',
                     'service_query_exit')) {
    Invoke-Case "nonzero $field is a failure" 'fail' 1 {
        param($fixture)
        $fixture.capture[$field] = 1
    }
}
Invoke-Case 'exit code strings do not count as integer results' 'blocked' 2 {
    param($fixture)
    $fixture.capture.caps_exit = '0'
}
Invoke-Case 'a missing exit result blocks evidence' 'blocked' 2 {
    param($fixture)
    $fixture.capture.Remove('stop_exit')
}
Invoke-Case 'a running service is not accepted as stopped' 'blocked' 2 {
    param($fixture)
    $fixture.logs.service = $fixture.logs.service.Replace(
        'STATE              : 1  STOPPED', 'STATE              : 4  RUNNING')
}
Invoke-Case 'the stopped service must be a kernel driver' 'blocked' 2 {
    param($fixture)
    $fixture.logs.service = $fixture.logs.service.Replace(
        'TYPE               : 1  KERNEL_DRIVER', 'TYPE               : 2  FILE_SYSTEM_DRIVER')
}
Invoke-Case 'a nonzero service Win32 exit code is a failure' 'fail' 1 {
    param($fixture)
    $fixture.logs.service = $fixture.logs.service.Replace(
        'WIN32_EXIT_CODE    : 0  (0x0)', 'WIN32_EXIT_CODE    : 1  (0x1)')
}
Invoke-Case 'a nonzero service-specific exit code is a failure' 'fail' 1 {
    param($fixture)
    $fixture.logs.service = $fixture.logs.service.Replace(
        'SERVICE_EXIT_CODE  : 0  (0x0)', 'SERVICE_EXIT_CODE  : 1  (0x1)')
}
foreach ($role in @('caps', 'v1', 'v2')) {
    Invoke-Case "the $role summary must match the actual PASS count" 'blocked' 2 {
        param($fixture)
        $fixture.logs[$role] = $fixture.logs[$role] -replace
            'Summary: \d+ passed, 0 failed', 'Summary: 999 passed, 0 failed'
    }
}
Invoke-Case 'a duplicate success verdict blocks evidence' 'blocked' 2 {
    param($fixture)
    $fixture.logs.v2 += "VERDICT: nested software contract passed.`r`n"
}
Invoke-Case 'a missing summary blocks evidence' 'blocked' 2 {
    param($fixture)
    $fixture.logs.caps = $fixture.logs.caps -replace 'Summary: [^\r\n]+\r\n', ''
}
Invoke-Case 'a required caps marker cannot be replaced by a matching count' 'blocked' 2 {
    param($fixture)
    $fixture.logs.caps = New-ProbeLog @($capsMarkers | Select-Object -Skip 1)
}
Invoke-Case 'V1 requires its original guest RIP marker' 'blocked' 2 {
    param($fixture)
    $fixture.logs.v1 = New-ProbeLog @($v1Markers | Where-Object {
        $_ -cne 'PASS  VMREAD original guest RIP'
    })
}
foreach ($marker in @('PASS  VMREAD V2 guest RIP', 'PASS  VMREAD V2 guest RSP',
                      'PASS  VMREAD V2 guest RFLAGS',
                      'PASS  VMREAD V2 guest interruptibility',
                      'PASS  VMREAD V2 guest pending debug exceptions')) {
    Invoke-Case "V2 requires $marker" 'blocked' 2 {
        param($fixture)
        $fixture.logs.v2 = New-ProbeLog @($v2Markers | Where-Object { $_ -cne $marker })
    }
}
Invoke-Case 'a probe FAIL line remains a failure with zero captured exit codes' 'fail' 1 {
    param($fixture)
    $fixture.logs.v2 = $fixture.logs.v2.Replace(
        'PASS  V2 reflection commits EPT metadata',
        'FAIL  V2 reflection commits EPT metadata')
}
Invoke-Case 'a missing log digest blocks evidence' 'blocked' 2 {
    param($fixture)
    $fixture.omit = @('v2')
}
Invoke-Case 'a missing log file blocks evidence despite a captured digest' 'blocked' 2 {
    param($fixture)
    $fixture.missing_log = 'v2'
}
Invoke-Case 'an unknown capture schema blocks evidence' 'blocked' 2 {
    param($fixture)
    $fixture.capture.schema = 'knhv-isolated-probe-capture-unknown'
}
Invoke-Case 'a missing capture manifest blocks evidence' 'blocked' 2 {
    param($fixture)
    $fixture.omit = @('capture')
}

Invoke-Case 'paging evidence includes the three raw WinDbg markers and their digest' 'pass' 0 -Paging
Invoke-Case 'Unicode WinDbg evidence accepts a go prompt attached to the first marker' 'pass' 0 {
    param($fixture)
    $fixture.encoding = 'utf16le'
    $fixture.logs.kd = "10: kd> g $($fixture.logs.kd)"
} -Paging
Invoke-Case 'missing WinDbg file blocks paging evidence' 'blocked' 2 {
    param($fixture)
    $fixture.missing_log = 'kd'
} -Paging
Invoke-Case 'missing WinDbg digest blocks paging evidence' 'blocked' 2 {
    param($fixture)
    $fixture.omit = @('kd')
} -Paging
Invoke-Case 'changed WinDbg bytes block paging evidence' 'blocked' 2 {
    param($fixture)
    $fixture.tamper = 'kd'
} -Paging
foreach ($marker in $kdMarkers) {
    $name = ($marker -split ':')[0]
    Invoke-Case "paging evidence requires the $name marker" 'blocked' 2 {
        param($fixture)
        $fixture.logs.kd = ($kdMarkers | Where-Object { $_ -cne $marker }) -join "`r`n"
    } -Paging
    Invoke-Case "paging evidence fails on a nonzero $name status" 'fail' 1 {
        param($fixture)
        $failedMarker = $marker -replace '0x00000000 tables=4 leaves=[37]', '0xC000003E tables=0 leaves=0'
        $fixture.logs.kd = $fixture.logs.kd.Replace($marker, $failedMarker)
    } -Paging
}
Invoke-Case 'duplicate successful WinDbg markers block paging evidence' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd += $kdMarkers[2] + "`r`n"
} -Paging
Invoke-Case 'a success and a failed WinDbg marker from different runs are ambiguous' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd += ($kdMarkers[2] -replace '0x00000000', '0xC000003E') + "`r`n"
} -Paging
Invoke-Case 'a truncated second record cannot be ignored beside a success' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd += "[KNHV] probe combined walk`r`n"
} -Paging
Invoke-Case 'an invalid WinDbg status field blocks paging evidence' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace('0x00000000', '0x0000000Z')
} -Paging
Invoke-Case 'zero status with the wrong table count fails paging evidence' 'fail' 1 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace('tables=4 leaves=7', 'tables=3 leaves=7')
} -Paging
Invoke-Case 'zero status with the wrong leaf count fails paging evidence' 'fail' 1 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace('tables=4 leaves=7', 'tables=4 leaves=3')
} -Paging
Invoke-Case 'a WinDbg command mentioning a marker cannot replace the driver output' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace($kdMarkers[2], "10: kd> .echo $($kdMarkers[2])")
} -Paging

Invoke-Case 'resident evidence includes address metadata and the WinDbg digest' 'pass' 0 {
    param($fixture)
    $fixture.encoding = 'utf16le'
    $fixture.logs.kd = "10: kd> g $($fixture.logs.kd)"
} -Resident
Invoke-Case 'resident evidence still requires all paging records' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace($kdMarkers[0], '')
} -Resident
Invoke-Case 'resident evidence checks the same raw WinDbg bytes as its manifest' 'blocked' 2 {
    param($fixture)
    $fixture.tamper = 'kd'
} -Resident
foreach ($marker in @($kdAddress, $kdPayload)) {
    $truncatedMarker = ($marker -split ':')[0]
    Invoke-Case "resident evidence requires the $truncatedMarker record" 'blocked' 2 {
        param($fixture)
        $fixture.logs.kd = $fixture.logs.kd.Replace($marker, '')
    } -Resident
    Invoke-Case "resident evidence rejects a second truncated $truncatedMarker record" 'blocked' 2 {
        param($fixture)
        $fixture.logs.kd += "$truncatedMarker`r`n"
    } -Resident
}
Invoke-Case 'resident evidence blocks an out-of-range processor index' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace('cpu=17', 'cpu=4096')
} -Resident
Invoke-Case 'resident evidence blocks unknown physical address width' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace('width=39', 'width=0')
} -Resident
Invoke-Case 'resident evidence blocks physical address width outside the probe profile' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace('width=39', 'width=53')
} -Resident
Invoke-Case 'resident evidence blocks an unknown NX observation' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace('nx=2', 'nx=0')
} -Resident
Invoke-Case 'resident evidence fails when NX is unsupported' 'fail' 1 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace('nx=2', 'nx=1')
} -Resident
Invoke-Case 'resident evidence fails on nonzero payload preparation status' 'fail' 1 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace(
        $kdPayload, '[KNHV] probe payload prepared: status=0xC000003E bytes=0 slots=0')
} -Resident
Invoke-Case 'resident evidence fails on a mismatched successful payload size' 'fail' 1 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace('bytes=26 slots=2', 'bytes=25 slots=2')
} -Resident

Write-Host "Probe evidence tests: $($checks.passed) passed, $($checks.failed) failed"
if ($checks.failed -ne 0) { exit 1 }
exit 0

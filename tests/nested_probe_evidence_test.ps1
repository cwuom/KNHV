[CmdletBinding()]
param([Parameter(Mandatory)][string]$FixtureDirectory)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'driver_pe_fixture.ps1')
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
$kdControl = '[KNHV] probe control observation: cpu=17 generation=1 sample=0x01 timer=1 shift=0 gaps=0x0000'
$kdPayload = '[KNHV] probe payload prepared: status=0x00000000 bytes=26 slots=2'
$kdVmcsPage = '[KNHV] probe VMCS page prepared: status=0x00000000 revision=0x0000001A'
$candidateImagePath = 'C:\Target Probes\KNHV-NestedTest.sys'
$kdReady = '[KNHV] control device ready: nested=1'
$kdModuleQuery = '10: kd> lmof m KNHV*'
$kdModuleRow = 'fffff800`00100000 fffff800`0011e000 KNHV_NestedTest ' + $candidateImagePath
$kdModuleBlock = (@($kdModuleQuery, 'start end module name',
    'fffff800`00080000 fffff800`000a0000 KNHV C:\Other\KNHV.sys', $kdModuleRow) -join "`r`n") + "`r`n"
$kdPeBlock = (@(
    '10: kd> !lmi KNHV_NestedTest'
    'Loaded Module Info: [KNHV_NestedTest]'
    '         Module: KNHV_NestedTest'
    '   Base Address: fffff800`00100000'
    '     Time Stamp: 638f9f4e (reproducible build)'
    '           Size: 1e000'
    '       CheckSum: 123456'
    '     Image Type: MEMORY - Image read successfully from loaded memory.'
) -join "`r`n") + "`r`n"
$quarantineRecord = 'probe quarantine: client=11 generation=9'
$cancelledKey = 'client=19 generation=9'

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

function Add-ResidentSessionFixture($Fixture, [bool]$WithVmcsPage) {
    $client = 0
    $releases = @()
    foreach ($mode in @('v1', 'v2')) {
        $markers = if ($mode -eq 'v1') { $v1Markers } else { $v2Markers }
        $records = @()
        foreach ($phase in @(0, 1, 1, 1, 1, 2, 2, 2, 2)) {
            ++$client
            $source = if ($phase -eq 0) { 1 } else { 2 }
            $key = "client=$client generation=9"
            $records += "probe session: $key phase=$phase"
            if ($WithVmcsPage) {
                $revision = if ($client -eq 10) { '00000032' } else { '0000001A' }
                $Fixture.logs.kd += "[KNHV] probe session VMCS page: $key " +
                    "status=0x00000000 revision=0x$revision`r`n"
            }
            $Fixture.logs.kd += "[KNHV] probe session backing: $key prepared=1`r`n"
            $releases += "[KNHV] probe session release: $key source=$source released=1"
        }
        $Fixture.logs[$mode] = ($records -join "`r`n") + "`r`n" +
            (New-ProbeLog ($markers + 'PASS  closing a file returns all session slots'))
    }
    $Fixture.logs.kd += ($releases -join "`r`n") + "`r`n"
    $Fixture.logs.kd += "[KNHV] probe session release summary: records=18 overflow=0`r`n"
}

function Add-CancelledResidentFixture($Fixture, [bool]$Prepared, [bool]$WithVmcsPage) {
    $lines = @()
    if ($WithVmcsPage) {
        $lines += "[KNHV] probe session VMCS page: $cancelledKey status=0x00000000 revision=0x0000001A"
    }
    $lines += "[KNHV] probe session cancelled: $cancelledKey prepared=$([int]$Prepared)"
    $firstRelease = '[KNHV] probe session release: client=1 generation=9 source=1 released=1'
    $Fixture.logs.kd = $Fixture.logs.kd.Replace($firstRelease, ($lines -join "`r`n") + "`r`n$firstRelease")
    if ($Prepared) {
        $summary = '[KNHV] probe session release summary: records=18 overflow=0'
        $discard = "[KNHV] probe session release: $cancelledKey source=4 released=1"
        $Fixture.logs.kd = $Fixture.logs.kd.Replace($summary, "$discard`r`n" + $summary.Replace('18', '19'))
    }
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
        expected_shift = 0
        expected_image_path = $candidateImagePath
        expected_driver_sha256 = $driverHash
        expected_cancelled = 0
        expected_discarded = 0
    }
}

function Invoke-Case([string]$Name, [string]$Verdict, [int]$ExitCode,
                     [scriptblock]$Mutate = {}, [switch]$Paging, [switch]$Resident,
                     [switch]$Vmx, [switch]$SessionLifecycle, [switch]$VmcsPage, [switch]$LoadedDriver,
                     [switch]$Quarantine, [string]$Reason = '', [scriptblock]$ChangeCaptureJson,
                     [switch]$VerifyLoadedImage) {
    $fixture = New-Fixture
    $withSessions = $SessionLifecycle -or $VmcsPage -or $LoadedDriver -or $Quarantine
    if ($Resident -or $Vmx -or $withSessions) {
        $fixture.logs.kd = "$kdAddress`r`n$($fixture.logs.kd)$kdPayload`r`n"
    }
    if ($Vmx) { $fixture.logs.kd += "$kdControl`r`n" }
    if ($VmcsPage) { $fixture.logs.kd += "$kdVmcsPage`r`n" }
    if ($LoadedDriver) {
        $fixture.logs.kd += "$kdReady`r`n$kdModuleBlock"
        if ($VerifyLoadedImage) { $fixture.logs.kd += $kdPeBlock }
        $fixture.logs.service_config = (@('[SC] QueryServiceConfig SUCCESS',
            "SERVICE_NAME: $serviceName", '  TYPE : 1 KERNEL_DRIVER',
            ('  BINARY_PATH_NAME : "\??\' + $candidateImagePath + '"')) -join "`r`n") + "`r`n"
    }
    if ($withSessions) { Add-ResidentSessionFixture $fixture $VmcsPage.IsPresent }
    if ($Quarantine) {
        $session = 'probe session: client=11 generation=9 phase=1'
        $fixture.logs.v2 = $fixture.logs.v2.Replace($session, "$session`r`n$quarantineRecord")
    }
    ++$script:caseSequence
    $directory = Join-Path $FixtureDirectory "case-$script:caseSequence-$fixtureRun"
    [void](New-Item -ItemType Directory -Path $directory -Force)
    if ($VerifyLoadedImage) {
        $fixture.driver_file = Join-Path $directory 'archive.sys'
        New-CandidatePeFixture $fixture.driver_file 0x1e000
        $fixture.expected_driver_sha256 = (Get-FileHash -LiteralPath $fixture.driver_file -Algorithm SHA256).Hash
        $fixture.capture.driver_sha256 = $fixture.expected_driver_sha256
    }
    [void](& $Mutate $fixture)
    $encoding = switch ($fixture.encoding) {
        'utf16le' { [Text.UnicodeEncoding]::new($false, $true, $true) }
        'utf8bom' { [Text.UTF8Encoding]::new($true, $true) }
        default { [Text.UTF8Encoding]::new($false, $true) }
    }
    $files = $logFiles
    if ($Paging -or $Resident -or $Vmx -or $withSessions) {
        $files = $files + @{ kd = 'windbg.txt' }
    }
    if ($LoadedDriver) { $files = $files + @{ service_config = 'service-config.txt' } }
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
        if ($ChangeCaptureJson) { $json = & $ChangeCaptureJson $json }
        [IO.File]::WriteAllText((Join-Path $directory 'capture.json'), $json,
                               [Text.UTF8Encoding]::new($false, $true))
    }
    try {
        $arguments = @{
            EvidenceDirectory = $directory
            ExpectedDriverSha256 = $fixture.expected_driver_sha256
            ExpectedProbeSha256 = $probeHash
            ServiceName = $serviceName
        }
        if ($Paging) { $arguments.RequirePagingSelftests = $true }
        if ($Resident) { $arguments.RequireResidentSelftests = $true }
        if ($Vmx) { $arguments.RequireVmxCapabilityObservation = $true }
        if ($SessionLifecycle) { $arguments.RequireResidentSessionLifecycle = $true }
        if ($VmcsPage) { $arguments.RequireVmcsPagePreparation = $true }
        if ($LoadedDriver) { $arguments.ExpectedDriverImagePath = $fixture.expected_image_path }
        if ($VerifyLoadedImage) { $arguments.ExpectedDriverBinary = $fixture.driver_file }
        if ($Quarantine) { $arguments.RequireSyntheticQuarantine = $true }
        $output = & $tool @arguments | Out-String
        $code = $LASTEXITCODE
        $report = ConvertFrom-Json -InputObject $output
        $matches = $code -eq $ExitCode -and $report.verdict -ceq $Verdict -and
            (!$Reason -or $report.reason.Contains($Reason))
        if ($matches -and $Verdict -eq 'pass') {
            if ($VmcsPage) {
                $vmcs = $report.vmcs_page_preparation
                $matches = $report.scope -ceq 'isolated-software-contract-with-vmcs-page-preparation' -and
                    $report.resident_session_lifecycle.released -eq 18 -and
                    $vmcs.prepared_sessions -eq 18 -and
                    $vmcs.startup.revision -ceq '0x0000001A' -and
                    $vmcs.sessions.'10/9'.revision -ceq '0x00000032'
                if ($Vmx) {
                    $matches = $matches -and $report.vmx_capability_observation.sample_status -eq 1
                }
            } elseif ($withSessions) {
                $matches = $report.scope -ceq 'isolated-software-contract-with-resident-session-lifecycle' -and
                    $report.resident_session_lifecycle.sessions -eq 18 -and
                    $report.resident_session_lifecycle.released -eq 18 -and
                    $report.log_sha256.kd -ceq $fixture.capture.log_sha256.kd
            } elseif ($Resident -or $Vmx) {
                $scope = if ($Vmx) { 'isolated-software-contract-with-vmx-capability-observation' }
                         else { 'isolated-software-contract-with-resident-selftests' }
                $matches = $report.scope -ceq $scope -and
                    $report.log_sha256.kd -ceq $fixture.capture.log_sha256.kd -and
                    $report.address_observation.cpu -eq 17 -and
                    $report.address_observation.physical_bits -eq 39 -and
                    $report.address_observation.nx -eq 2
                if ($Vmx) {
                    $observation = $report.vmx_capability_observation
                    $matches = $matches -and $observation.cpu -eq 17 -and
                        $observation.generation -eq 1 -and $observation.sample_status -eq 1 -and
                        $observation.timer_present -is [bool] -and $observation.timer_present -and
                        $observation.rate_shift -eq $fixture.expected_shift -and $observation.gaps -eq 0
                }
            } elseif ($Paging) {
                $matches = $report.scope -ceq 'isolated-software-contract-with-paging-selftests' -and
                    $report.log_sha256.kd -ceq $fixture.capture.log_sha256.kd
            } else {
                $matches = $report.scope -ceq 'isolated-software-contract'
            }
            if ($LoadedDriver) {
                $matches = $matches -and $report.loaded_driver.image_path -ieq $candidateImagePath -and
                    $report.log_sha256.service_config -ceq $fixture.capture.log_sha256.service_config
            }
            if ($VerifyLoadedImage) {
                $matches = $matches -and $report.loaded_driver.base_address -ceq '0xFFFFF80000100000' -and
                    $report.archived_driver_pe.time_date_stamp -eq 0x638f9f4e -and
                    $report.archived_driver_pe.size_of_image -eq 0x1e000 -and
                    $report.archived_driver_pe.checksum -eq 0x123456
            }
            if ($fixture.expected_cancelled -gt 0) {
                $lifecycle = $report.resident_session_lifecycle
                $matches = $matches -and $lifecycle.cancelled -eq $fixture.expected_cancelled -and
                    $lifecycle.discarded -eq $fixture.expected_discarded -and
                    $lifecycle.sessions -eq 18 -and $lifecycle.released -eq 18
            }
            if ($Quarantine) { $matches = $matches -and $report.synthetic_quarantine_session -ceq '11/9' }
        }
        Check $Name $matches
        if (!$matches) {
            Write-Host "  expected=$Verdict/$ExitCode actual=$($report.verdict)/$code"
            Write-Host "  reason=$($report.reason)"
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

Invoke-Case 'VMX evidence retains matching CPU, generation and zero timer shift' 'pass' 0 -Vmx
Invoke-Case 'VMX evidence accepts shift 31 and a Unicode go prompt' 'pass' 0 {
    param($fixture)
    $fixture.encoding = 'utf16le'
    $fixture.expected_shift = 31
    $fixture.logs.kd = $fixture.logs.kd.Replace($kdControl,
        ('10: kd> g ' + $kdControl.Replace('shift=0', 'shift=31')))
} -Vmx
Invoke-Case 'VMX evidence still requires all resident self-tests' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace($kdPayload, '')
} -Vmx -Reason 'probe payload prepared'
Invoke-Case 'VMX evidence rejects KD bytes changed after capture' 'blocked' 2 {
    param($fixture)
    $fixture.tamper = 'kd'
} -Vmx -Reason 'digest mismatch'
Invoke-Case 'VMX evidence rejects a duplicate control marker' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd += "$kdControl`r`n"
} -Vmx -Reason 'expected one WinDbg'
Invoke-Case 'VMX evidence rejects a duplicate truncated control marker' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd += "[KNHV] probe control observation`r`n"
} -Vmx -Reason 'expected one WinDbg'
Invoke-Case 'VMX evidence rejects a debugger echo in place of the control record' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace($kdControl, "10: kd> .echo $kdControl")
} -Vmx -Reason 'expected one WinDbg'
Invoke-Case 'legacy resident evidence still accepts a capture without a VMX marker' 'pass' 0 -Resident

foreach ($case in @(
    @{ name = 'missing control record'; find = $kdControl; with = ''; reason = 'expected one WinDbg' }
    @{ name = 'different CPU'; find = 'cpu=17 generation'; with = 'cpu=18 generation'; reason = 'CPU or generation' }
    @{ name = 'wrong generation'; find = 'generation=1'; with = 'generation=2'; reason = 'CPU or generation' }
    @{ name = 'invalid timer shift'; find = 'shift=0'; with = 'shift=32'; reason = 'VMX control fields' }
    @{ name = 'unknown gap bit'; find = 'gaps=0x0000'; with = 'gaps=0x8000'; reason = 'VMX control fields' }
    @{ name = 'invalid sample flags'; find = 'sample=0x01'; with = 'sample=0x03'; reason = 'VMX control fields' }
    @{ name = 'unsampled timer reported ready'; find = 'timer=1'; with = 'timer=0'; reason = 'timer capability' }
    @{ name = 'sample failure reported ready'; find = 'sample=0x01'; with = 'sample=0x02'; reason = 'unavailable VMX sample' }
    @{ name = 'unavailable MSR sample'; find = 'sample=0x01 timer=1 shift=0 gaps=0x0000'; with = 'sample=0x02 timer=0 shift=0 gaps=0x0001'; reason = 'VMX capability sample was unavailable' }
    @{ name = 'unproven VMX owner'; find = 'sample=0x01 timer=1 shift=0 gaps=0x0000'; with = 'sample=0x04 timer=0 shift=0 gaps=0x0001'; reason = 'VMX capability sample was unavailable' }
    @{ name = 'missing timer observation'; find = 'timer=1 shift=0 gaps=0x0000'; with = 'timer=0 shift=0 gaps=0x0040'; reason = 'VMX capability observation is incomplete' }
    @{ name = 'inconsistent physical width gap'; find = 'gaps=0x0000'; with = 'gaps=0x0400'; reason = 'address capability' }
    @{ name = 'control profile gap with missing EPT prerequisites'; find = 'gaps=0x0000'; with = 'gaps=0x2008'; reason = 'control profile prerequisites' }
)) {
    Invoke-Case "VMX evidence blocks $($case.name)" 'blocked' 2 {
        param($fixture)
        $fixture.logs.kd = $fixture.logs.kd.Replace($case.find, $case.with)
    } -Vmx -Reason $case.reason
}
Invoke-Case 'VMX evidence fails when the fixed control combination is unsupported' 'fail' 1 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace('gaps=0x0000', 'gaps=0x2000')
} -Vmx -Reason '0x2000'
Invoke-Case 'VMX evidence fails when the region format is unsupported' 'fail' 1 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace('gaps=0x0000', 'gaps=0x4000')
} -Vmx -Reason '0x4000'
Invoke-Case 'VMX evidence retains an explicit feature-control gap with no timer sample' 'fail' 1 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace('timer=1 shift=0 gaps=0x0000',
        'timer=0 shift=0 gaps=0x0044')
} -Vmx -Reason '0x0044'
Invoke-Case 'VMX evidence fails when this environment does not advertise VT-x' 'fail' 1 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace('sample=0x01 timer=1 shift=0 gaps=0x0000',
        'sample=0x10 timer=0 shift=0 gaps=0x0001')
} -Vmx -Reason 'VT-x is unavailable in the sampled environment'
Invoke-Case 'VMX evidence blocks when width is unknown and dependent paging is unsupported' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace('width=39', 'width=0').
        Replace('gaps=0x0000', 'gaps=0x0400').
        Replace($kdMarkers[0], '[KNHV] probe EPT resident readback: status=0xC00000BB tables=0 leaves=0').
        Replace($kdMarkers[2], '[KNHV] probe combined walk: status=0xC00000BB tables=0 leaves=0')
} -Vmx -Reason 'VMX capability observation is incomplete'
Invoke-Case 'VMX evidence blocks when NX is unknown and dependent combined paging is unsupported' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace('nx=2', 'nx=0').
        Replace('gaps=0x0000', 'gaps=0x0800').
        Replace($kdMarkers[2], '[KNHV] probe combined walk: status=0xC00000BB tables=0 leaves=0')
} -Vmx -Reason 'VMX capability observation is incomplete'
Invoke-Case 'VMX evidence fails on a confirmed unsupported NX observation' 'fail' 1 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace('nx=2', 'nx=1').
        Replace('gaps=0x0000', 'gaps=0x1000').
        Replace($kdMarkers[2], '[KNHV] probe combined walk: status=0xC00000BB tables=0 leaves=0')
} -Vmx -Reason 'NX unsupported'
Invoke-Case 'VMX evidence still fails independent paging errors if NX is unknown' 'fail' 1 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace('nx=2', 'nx=0').
        Replace('gaps=0x0000', 'gaps=0x0800').
        Replace($kdMarkers[2], '[KNHV] probe combined walk: status=0xC000003E tables=0 leaves=0')
} -Vmx -Reason 'WinDbg self-test failed'

Invoke-Case 'session lifecycle accepts paired V1 and V2 prepare and release records' 'pass' 0 -SessionLifecycle
Invoke-Case 'session lifecycle blocks an older probe without session identities' 'blocked' 2 {
    param($fixture)
    $fixture.logs.v1 = New-ProbeLog $v1Markers
} -SessionLifecycle -Reason 'session'
Invoke-Case 'session lifecycle blocks a duplicate release under the right count' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace('release: client=2 ', 'release: client=1 ')
} -SessionLifecycle -Reason 'duplicate'
Invoke-Case 'session lifecycle blocks a release for another generation' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace('release: client=2 generation=9', 'release: client=2 generation=10')
} -SessionLifecycle -Reason 'release identity'
Invoke-Case 'session lifecycle blocks an extra malformed release record' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd += "[KNHV] probe session release client=2 generation=9 source=2 released=1`r`n"
} -SessionLifecycle -Reason 'invalid resident session record identity'
Invoke-Case 'session lifecycle blocks an extra malformed preparation record' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd += "[KNHV] probe session backing client=2 generation=9 prepared=1`r`n"
} -SessionLifecycle -Reason 'invalid resident session record identity'
Invoke-Case 'session lifecycle blocks keys reused across the V1 and V2 logs' 'blocked' 2 {
    param($fixture)
    $fixture.logs.v2 = $fixture.logs.v2.Replace('client=10 generation=9', 'client=1 generation=9')
} -SessionLifecycle -Reason 'duplicate'
Invoke-Case 'session lifecycle blocks an overflowed release capture' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace('overflow=0', 'overflow=1')
} -SessionLifecycle -Reason 'overflow'
Invoke-Case 'session lifecycle blocks release evidence after the summary' 'blocked' 2 {
    param($fixture)
    $release = '[KNHV] probe session release: client=1 generation=9 source=1 released=1'
    $fixture.logs.kd = $fixture.logs.kd.Replace("$release`r`n", '') + "$release`r`n"
} -SessionLifecycle -Reason 'release record follows the release summary'
Invoke-Case 'session lifecycle blocks preparation during the unload release batch' 'blocked' 2 {
    param($fixture)
    $preparation = '[KNHV] probe session backing: client=2 generation=9 prepared=1'
    $release = '[KNHV] probe session release: client=1 generation=9 source=1 released=1'
    $fixture.logs.kd = $fixture.logs.kd.Replace("$preparation`r`n", '').
        Replace($release, "$release`r`n$preparation")
} -SessionLifecycle -Reason 'preparation record follows the start of the release batch'
Invoke-Case 'session lifecycle blocks preparation after an empty release summary' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace('prepared=1', 'prepared=0').
        Replace("[KNHV] probe session release summary: records=18 overflow=0`r`n", '')
    $fixture.logs.kd = "[KNHV] probe session release summary: records=0 overflow=0`r`n" +
        ($fixture.logs.kd -creplace '(?m)^\[KNHV\] probe session release: [^\r\n]+\r?\n', '')
} -SessionLifecycle -Reason 'preparation record follows the start of the release batch'
Invoke-Case 'session lifecycle keeps a failed preparation separate from software success' 'fail' 1 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace('backing: client=1 generation=9 prepared=1',
                                               'backing: client=1 generation=9 prepared=0').
        Replace("[KNHV] probe session release: client=1 generation=9 source=1 released=1`r`n", '').
        Replace('records=18', 'records=17')
} -SessionLifecycle -Reason 'preparation failed'
Invoke-Case 'session lifecycle reports an explicit pool release failure' 'fail' 1 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace('client=1 generation=9 source=1 released=1',
                                               'client=1 generation=9 source=1 released=0')
} -SessionLifecycle -Reason 'release failed'
Invoke-Case 'session lifecycle detects a slot carried into driver unload' 'fail' 1 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace('client=2 generation=9 source=2 released=1',
                                               'client=2 generation=9 source=3 released=1')
} -SessionLifecycle -Reason 'release path'

Invoke-Case 'a cancelled resident preparation and its discard leave the published count intact' 'pass' 0 {
    param($fixture)
    Add-CancelledResidentFixture $fixture $true $true
    $fixture.expected_cancelled = 1
    $fixture.expected_discarded = 1
} -LoadedDriver -VmcsPage
Invoke-Case 'a cancelled registration with no staged allocation needs no discard record' 'pass' 0 {
    param($fixture)
    Add-CancelledResidentFixture $fixture $false $false
    $fixture.expected_cancelled = 1
} -SessionLifecycle
Invoke-Case 'a cancelled staged allocation requires a discard receipt' 'blocked' 2 {
    param($fixture)
    Add-CancelledResidentFixture $fixture $true $false
    $fixture.logs.kd = $fixture.logs.kd.Replace("[KNHV] probe session release: $cancelledKey source=4 released=1`r`n", '').
        Replace('records=19', 'records=18')
} -SessionLifecycle -Reason 'missing cancelled session discard receipt'
Invoke-Case 'an orphan discard cannot count as a tracked cancellation' 'blocked' 2 {
    param($fixture)
    Add-CancelledResidentFixture $fixture $true $false
    $fixture.logs.kd = $fixture.logs.kd.Replace("[KNHV] probe session cancelled: $cancelledKey prepared=1`r`n", '')
} -SessionLifecycle -Reason 'unexpected resident session release identity'
Invoke-Case 'a published client cannot also be a cancelled registration of another generation' 'blocked' 2 {
    param($fixture)
    Add-CancelledResidentFixture $fixture $false $false
    $fixture.logs.kd = $fixture.logs.kd.Replace($cancelledKey, 'client=1 generation=10')
} -SessionLifecycle -Reason 'cancelled session reuses a client identity'
Invoke-Case 'a cancellation recorded after the unload batch is unbound' 'blocked' 2 {
    param($fixture)
    Add-CancelledResidentFixture $fixture $false $false
    $record = "[KNHV] probe session cancelled: $cancelledKey prepared=0`r`n"
    $fixture.logs.kd = $fixture.logs.kd.Replace($record, '') + $record
} -SessionLifecycle -Reason 'cancellation record follows the start of the release batch'
Invoke-Case 'a failed discard remains a recorded cancellation failure' 'fail' 1 {
    param($fixture)
    Add-CancelledResidentFixture $fixture $true $false
    $fixture.logs.kd = $fixture.logs.kd.Replace("$cancelledKey source=4 released=1", "$cancelledKey source=4 released=0")
} -SessionLifecycle -Reason 'cancelled session pool release failed'
Invoke-Case 'a cancelled staging requires the discard release path' 'fail' 1 {
    param($fixture)
    Add-CancelledResidentFixture $fixture $true $false
    $fixture.logs.kd = $fixture.logs.kd.Replace("$cancelledKey source=4", "$cancelledKey source=2")
} -SessionLifecycle -Reason 'unexpected cancelled session release path'
Invoke-Case 'VMCS evidence checks the cancelled staging which held an allocation' 'blocked' 2 {
    param($fixture)
    Add-CancelledResidentFixture $fixture $true $false
} -VmcsPage -Reason 'missing cancelled session VMCS page record'
Invoke-Case 'a cancelled staging must have a prior VMCS observation' 'blocked' 2 {
    param($fixture)
    Add-CancelledResidentFixture $fixture $true $true
    $record = "[KNHV] probe session cancelled: $cancelledKey prepared=1"
    $vmcs = "[KNHV] probe session VMCS page: $cancelledKey status=0x00000000 revision=0x0000001A"
    $fixture.logs.kd = $fixture.logs.kd.Replace("$vmcs`r`n$record", "$record`r`n$vmcs")
} -VmcsPage -Reason 'cancelled session VMCS page is outside the preparation window'

Invoke-Case 'quarantine evidence binds the V2 session to its cleanup release' 'pass' 0 -Quarantine
Invoke-Case 'quarantine evidence also verifies loaded VMCS preparation' 'pass' 0 -Quarantine -VmcsPage -LoadedDriver
Invoke-Case 'quarantine evidence requires its R3 record' 'blocked' 2 {
    param($fixture)
    $fixture.logs.v2 = $fixture.logs.v2.Replace("$quarantineRecord`r`n", '')
} -Quarantine -Reason 'expected one V2 quarantine record'
Invoke-Case 'quarantine evidence blocks duplicate R3 records' 'blocked' 2 {
    param($fixture)
    $fixture.logs.v2 = $fixture.logs.v2.Replace($quarantineRecord, "$quarantineRecord`r`n$quarantineRecord")
} -Quarantine -Reason 'expected one V2 quarantine record'
Invoke-Case 'quarantine evidence cannot name a V1 session' 'blocked' 2 {
    param($fixture)
    $fixture.logs.v2 = $fixture.logs.v2.Replace($quarantineRecord, 'probe quarantine: client=2 generation=9')
} -Quarantine -Reason 'first V2 cleanup session'
Invoke-Case 'quarantine evidence blocks a record after slot reuse begins' 'blocked' 2 {
    param($fixture)
    $next = 'probe session: client=15 generation=9 phase=2'
    $fixture.logs.v2 = $fixture.logs.v2.Replace("$quarantineRecord`r`n", '').
        Replace($next, "$next`r`n$quarantineRecord")
} -Quarantine -Reason 'outside the first V2 cleanup round'
Invoke-Case 'quarantine evidence rejects a record in the V1 log' 'blocked' 2 {
    param($fixture)
    $fixture.logs.v1 = "$quarantineRecord`r`n$($fixture.logs.v1)"
} -Quarantine -Reason 'quarantine record outside the V2 log'
Invoke-Case 'quarantine evidence requires the recorded session to return by cleanup' 'fail' 1 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace('client=11 generation=9 source=2 released=1',
                                               'client=11 generation=9 source=1 released=1')
} -Quarantine -Reason 'unexpected session release path: 11/9'

Invoke-Case 'VMCS page evidence accepts distinct startup and session revisions' 'pass' 0 -VmcsPage
Invoke-Case 'VMCS page evidence accepts the accompanying hardware prerequisites' 'pass' 0 -VmcsPage -Vmx
$firstVmcs = '[KNHV] probe session VMCS page: client=1 generation=9 ' +
    'status=0x00000000 revision=0x0000001A'
$secondVmcs = $firstVmcs.Replace('client=1', 'client=2')
$firstBacking = '[KNHV] probe session backing: client=1 generation=9 prepared=1'
Invoke-Case 'VMCS page evidence accepts interleaved preparations' 'pass' 0 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace("$secondVmcs`r`n", '').
        Replace($firstBacking, "$secondVmcs`r`n$firstBacking")
} -VmcsPage
Invoke-Case 'VMCS page evidence blocks startup logging after session preparation' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace("$kdVmcsPage`r`n", '').
        Replace($firstVmcs, "$firstVmcs`r`n$kdVmcsPage")
} -VmcsPage -Reason 'session VMCS page precedes startup preparation'
Invoke-Case 'VMCS page evidence blocks session logging after backing' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace("$firstVmcs`r`n", '').
        Replace($firstBacking, "$firstBacking`r`n$firstVmcs")
} -VmcsPage -Reason 'session VMCS page follows backing preparation'
Invoke-Case 'VMCS page evidence blocks session logging after release summary' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace("$firstVmcs`r`n", '') + "$firstVmcs`r`n"
} -VmcsPage -Reason 'session VMCS page follows backing preparation'
Invoke-Case 'VMCS page evidence blocks older logs without startup preparation' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace($kdVmcsPage, '')
} -VmcsPage -Reason 'probe VMCS page prepared'
Invoke-Case 'VMCS page evidence blocks repeated startup preparation' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd += "$kdVmcsPage`r`n"
} -VmcsPage -Reason 'probe VMCS page prepared'
Invoke-Case 'VMCS page evidence blocks missing session preparation' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace(
        '[KNHV] probe session VMCS page: client=2 generation=9 status=0x00000000 revision=0x0000001A', '')
} -VmcsPage -Reason 'incomplete VMCS page session'
Invoke-Case 'VMCS page evidence blocks repeated session identities' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace('VMCS page: client=2 generation=9', 'VMCS page: client=1 generation=9')
} -VmcsPage -Reason 'duplicate'
Invoke-Case 'VMCS page evidence blocks a session record from another generation' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace('VMCS page: client=2 generation=9', 'VMCS page: client=2 generation=10')
} -VmcsPage -Reason 'VMCS page session identity'
Invoke-Case 'VMCS page evidence blocks success with a zero revision' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace($kdVmcsPage, $kdVmcsPage.Replace('0000001A', '00000000'))
} -VmcsPage -Reason 'inconsistent VMCS page'
Invoke-Case 'VMCS page evidence blocks success with the shadow bit set' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace('revision=0x00000032', 'revision=0x80000032')
} -VmcsPage -Reason 'inconsistent VMCS page'
Invoke-Case 'VMCS page evidence rejects failure paired with a revision' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace('status=0x00000000 revision=0x00000032',
                                               'status=0xC000003E revision=0x00000032')
} -VmcsPage -Reason 'inconsistent VMCS page'
Invoke-Case 'VMCS page evidence preserves a recorded page preparation failure' 'fail' 1 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace('status=0x00000000 revision=0x00000032',
                                               'status=0xC000003E revision=0x00000000')
} -VmcsPage -Reason 'C000003E'
Invoke-Case 'VMCS page evidence blocks an unavailable page preparation' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace('status=0x00000000 revision=0x00000032',
                                               'status=0xC00000BB revision=0x00000000')
} -VmcsPage -Reason 'unavailable'
Invoke-Case 'VMCS page evidence preserves resident preparation failure before VMCS logging' 'fail' 1 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace('backing: client=1 generation=9 prepared=1',
                                               'backing: client=1 generation=9 prepared=0').
        Replace("[KNHV] probe session VMCS page: client=1 generation=9 status=0x00000000 revision=0x0000001A`r`n", '').
        Replace("[KNHV] probe session release: client=1 generation=9 source=1 released=1`r`n", '').
        Replace('records=18', 'records=17')
} -VmcsPage -Reason 'session preparation failed'

Invoke-Case 'loaded driver evidence binds matching SCM and WinDbg paths with spaces' 'pass' 0 -LoadedDriver
Invoke-Case 'loaded driver evidence composes with VMCS page checks' 'pass' 0 {
    param($fixture)
    $fixture.encoding = 'utf16le'
    $fixture.logs.kd = $fixture.logs.kd.Replace($kdModuleRow,
        $kdModuleRow.Replace('KNHV_NestedTest ', 'KNHV-NestedTest \\?\'))
} -LoadedDriver -VmcsPage
Invoke-Case 'loaded driver gate blocks startup VMCS logging after readiness' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace("$kdVmcsPage`r`n", '').
        Replace($kdReady, "$kdReady`r`n$kdVmcsPage")
} -LoadedDriver -VmcsPage -Reason 'startup record follows device readiness: probe VMCS page prepared'
Invoke-Case 'loaded driver evidence accepts a debugger prompt on the readiness line' 'pass' 0 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace($kdReady, "10: kd> g $kdReady")
} -LoadedDriver -Vmx
foreach ($startupRecord in $kdMarkers + @($kdAddress, $kdControl, $kdPayload)) {
    $stage = ($startupRecord -split ':', 2)[0].Substring('[KNHV] '.Length)
    Invoke-Case "loaded driver gate blocks late $stage" 'blocked' 2 {
        param($fixture)
        $fixture.logs.kd = $fixture.logs.kd.Replace("$startupRecord`r`n", '') + "$startupRecord`r`n"
    } -LoadedDriver -Vmx -Reason "startup record follows device readiness: $stage"
}
Invoke-Case 'loaded driver gate rejects contradictory startup records across readiness' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd += "$kdControl`r`n"
} -LoadedDriver -Vmx -Reason 'expected one WinDbg self-test record: probe control observation'
Invoke-Case 'loaded driver gate blocks session preparation before readiness' 'blocked' 2 {
    param($fixture)
    $line = "[KNHV] probe session backing: client=1 generation=9 prepared=1`r`n"
    $fixture.logs.kd = $fixture.logs.kd.Replace($line, '').Replace($kdReady, "$line$kdReady")
} -LoadedDriver -Reason 'session record precedes device readiness: probe session backing'
Invoke-Case 'an explicitly empty candidate path does not disable the gate' 'blocked' 2 {
    param($fixture)
    $fixture.expected_image_path = ''
} -LoadedDriver -Reason 'absolute'
Invoke-Case 'a foreign candidate matching both logs still fails the independent path check' 'blocked' 2 {
    param($fixture)
    $other = 'C:\Old Copy\KNHV-NestedTest.sys'
    $fixture.logs.service_config = $fixture.logs.service_config.Replace($candidateImagePath, $other)
    $fixture.logs.kd = $fixture.logs.kd.Replace($candidateImagePath, $other)
} -LoadedDriver -Reason 'SCM driver path'
Invoke-Case 'an older module at another path blocks the loaded driver gate' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace($candidateImagePath, 'C:\Older\KNHV-NestedTest.sys')
} -LoadedDriver -Reason 'WinDbg loaded module path'
Invoke-Case 'an ambiguous SCM path blocks the loaded driver gate' 'blocked' 2 {
    param($fixture)
    $fixture.logs.service_config += "  BINARY_PATH_NAME : $candidateImagePath`r`n"
} -LoadedDriver -Reason 'BINARY_PATH_NAME'
Invoke-Case 'a modified SCM log is rejected by its hash' 'blocked' 2 {
    param($fixture)
    $fixture.tamper = 'service_config'
} -LoadedDriver -Reason 'service-config.txt'
Invoke-Case 'a module row from before device readiness cannot bind the capture' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace("$kdReady`r`n$kdModuleBlock", "$kdModuleBlock$kdReady`r`n")
} -LoadedDriver -Reason 'loaded-module query'
Invoke-Case 'a module row after the release summary cannot bind the capture' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace($kdModuleBlock, '') + $kdModuleBlock
} -LoadedDriver -Reason 'loaded-module query'
Invoke-Case 'a different command cannot supply the loaded module path' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace($kdModuleRow, "10: kd> lmv m KNHV*`r`n$kdModuleRow")
} -LoadedDriver -Reason 'loaded module record'
Invoke-Case 'unloaded module output cannot supply the loaded module path' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace($kdModuleRow, "Unloaded modules:`r`n$kdModuleRow")
} -LoadedDriver -Reason 'loaded module record'
Invoke-Case 'duplicate loaded module rows block an ambiguous candidate' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace($kdModuleRow, "$kdModuleRow`r`n$kdModuleRow")
} -LoadedDriver -Reason 'loaded module record'
Invoke-Case 'a service config for another name cannot bind this capture' 'blocked' 2 {
    param($fixture)
    $fixture.logs.service_config = $fixture.logs.service_config.Replace($serviceName, 'KNHVOther')
} -LoadedDriver -Reason 'expected kernel service'
Invoke-Case 'a sibling KNHV module cannot bind the isolated candidate' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace(' KNHV_NestedTest ', ' KNHV_NestedTest_Old ')
} -LoadedDriver -Reason 'loaded module record'
Invoke-Case 'a path with a parent segment is outside the supported candidate format' 'blocked' 2 {
    param($fixture)
    $fixture.expected_image_path = 'C:\Other\..\Target Probes\KNHV-NestedTest.sys'
} -LoadedDriver -Reason 'absolute'
Invoke-Case 'a definitive pool release failure remains visible in the loaded driver gate' 'fail' 1 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace(
        'client=1 generation=9 source=1 released=1', 'client=1 generation=9 source=1 released=0')
} -LoadedDriver -Reason 'pool release failed'
Invoke-Case 'a different candidate cannot supply the requested driver failure' 'blocked' 2 {
    param($fixture)
    $fixture.logs.service_config = $fixture.logs.service_config.Replace(
        $candidateImagePath, 'C:\Old Copy\KNHV-NestedTest.sys')
    $fixture.logs.kd = $fixture.logs.kd.Replace(
        'client=1 generation=9 source=1 released=1', 'client=1 generation=9 source=1 released=0')
} -LoadedDriver -Reason 'SCM driver path'
Invoke-Case 'a module query after session activity does not establish the probe identity' 'blocked' 2 {
    param($fixture)
    $firstRelease = "[KNHV] probe session release: client=1 generation=9 source=1 released=1`r`n"
    $fixture.logs.kd = $fixture.logs.kd.Replace($kdModuleBlock, '').
        Replace($firstRelease, "$firstRelease$kdModuleBlock")
} -LoadedDriver -Reason 'loaded-module query'

Invoke-Case 'loaded PE evidence binds the archived image and the recorded mapping' 'pass' 0 -LoadedDriver -VerifyLoadedImage
Invoke-Case 'loaded PE evidence composes with isolated VMCS preparation' 'pass' 0 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace('KNHV_NestedTest', 'KNHV-NestedTest').
        Replace('Loaded Module Info: [KNHV-NestedTest]', 'Loaded Module Info: [fffff80000100000]')
} -LoadedDriver -VerifyLoadedImage -VmcsPage -Vmx
Invoke-Case 'an archived binary requires the independent expected loaded path' 'blocked' 2 `
    -VerifyLoadedImage -Reason 'ExpectedDriverBinary requires ExpectedDriverImagePath'
Invoke-Case 'a different resident COFF stamp blocks a same-path isolated capture' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace('638f9f4e', '638f9f4f')
} -LoadedDriver -VerifyLoadedImage -Reason 'WinDbg !lmi Time Stamp'
Invoke-Case 'path-only validation accepts the legacy capture without matching PE fields' 'pass' 0 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace($kdModuleBlock,
        $kdModuleBlock + $kdPeBlock.Replace('638f9f4e', '638f9f4f'))
} -LoadedDriver
Invoke-Case 'a WinDbg header from a disk image cannot satisfy loaded PE evidence' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace('MEMORY - Image read successfully from loaded memory.', 'DISK')
} -LoadedDriver -VerifyLoadedImage -Reason 'image header must be read from the loaded'
Invoke-Case 'isolated loaded PE requires an !lmi query during the load window' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace($kdPeBlock, '') + $kdPeBlock
} -LoadedDriver -VerifyLoadedImage -Reason 'expected one !lmi KNHV-NestedTest query'
Invoke-Case 'the isolated mapping extent must match the archived virtual image size' 'blocked' 2 {
    param($fixture)
    $fixture.logs.kd = $fixture.logs.kd.Replace('0011e000', '0011f000')
} -LoadedDriver -VerifyLoadedImage -Reason 'address range does not match the archived SizeOfImage'
Invoke-Case 'the isolated archive must match the independent expected digest' 'blocked' 2 {
    param($fixture)
    [IO.File]::AppendAllText($fixture.driver_file, 'changed')
} -LoadedDriver -VerifyLoadedImage -Reason 'archived driver SHA-256'

Invoke-Case 'a failed nested exit code cannot be overwritten by a duplicate key' 'blocked' 2 -ChangeCaptureJson {
    param($json)
    $json.Insert(1, '"v2_\u0065xit":5,')
} -Reason 'duplicate JSON property in capture.json: v2_exit'
Invoke-Case 'a repeated raw-log digest cannot replace a conflicting one' 'blocked' 2 -ChangeCaptureJson {
    param($json)
    $json.Replace('"caps":', '"caps":"' + ('e' * 64) + '","caps":')
} -Reason 'duplicate JSON property in capture.json: caps'

Write-Host "Probe evidence tests: $($checks.passed) passed, $($checks.failed) failed"
if ($checks.failed -ne 0) { exit 1 }
exit 0

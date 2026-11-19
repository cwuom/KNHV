[CmdletBinding()]
param([Parameter(Mandatory)][string]$FixtureDirectory)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$tool = Join-Path $repoRoot 'tools/Compare-NestedPerformance.ps1'
[void](New-Item -ItemType Directory -Path $FixtureDirectory -Force)
$planPath = Join-Path $FixtureDirectory 'plan.json'
$samplesPath = Join-Path $FixtureDirectory 'samples.json'
$artifactHashes = @{}
$candidate = 'A' * 64
$l1 = 'B' * 64
$platform = 'C' * 64
$workload = 'E' * 64
$checks = @{passed = 0; failed = 0}

function Check([string]$Name, [bool]$Condition) {
    if ($Condition) {
        ++$checks.passed
        Write-Host "PASS  $Name"
    } else {
        ++$checks.failed
        Write-Host "FAIL  $Name"
    }
}

function New-Plan([int]$Pairs = 30) {
    return @{
        schema = 'knhv-nested-performance-plan-1'
        environment_sha256 = $platform
        candidate_sha256 = $candidate
        l1_sha256 = $l1
        minimum_pairs = 30
        minimum_boot_blocks = 3
        bootstrap_seed = 1
        metrics = @(@{
            id = 'P01.duration'
            unit = 'ms'
            direction = 'lower'
            references = @('B0', 'B1')
            workload_sha256 = $workload
            pairs = @(foreach ($pair in 1..$Pairs) {
                @{ pair_id = "pair-$pair"; block_id = "block-$(($pair - 1) % 3)" }
            })
        })
    }
}

function Get-FixtureHash([string]$Name) {
    if (!$artifactHashes.ContainsKey($Name)) {
        $path = Join-Path $FixtureDirectory $Name
        Set-Content -LiteralPath $path -Encoding ASCII -Value "fixture $Name"
        $artifactHashes[$Name] = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
    }
    return $artifactHashes[$Name]
}

function New-Observations([int]$Pairs, [double]$B0, [double]$B1, [double]$N1) {
    $values = @{ B0 = $B0; B1 = $B1; N1 = $N1 }
    foreach ($pair in 1..$Pairs) {
        $block = ($pair - 1) % 3
        foreach ($group in @('B0', 'B1', 'N1')) {
            $bootId = "boot-$group-$block"
            $runId = "run-$group-$pair"
            $rawFile = "raw-$runId.txt"
            $clockFile = "clock-$bootId.txt"
            @{
                metric = 'P01.duration'
                group = $group
                pair_id = "pair-$pair"
                block_id = "block-$block"
                boot_id = $bootId
                run_id = $runId
                environment_sha256 = $platform
                workload_sha256 = $workload
                candidate_sha256 = if ($group -eq 'N1') { $candidate } else { '' }
                l1_sha256 = if ($group -eq 'B0') { '' } else { $l1 }
                raw_file = $rawFile
                raw_sha256 = Get-FixtureHash $rawFile
                clock_file = $clockFile
                clock_sha256 = Get-FixtureHash $clockFile
                status = 'pass'
                value = $values[$group]
            }
        }
    }
}

function Invoke-Case($FrozenPlan, $Observations, [string]$PlanHashOverride = '',
                     [switch]$RequireRunEvidence, [switch]$RequireClockEvidence,
                     [scriptblock]$ChangePlanJson, [scriptblock]$ChangeSampleJson) {
    $planJson = ConvertTo-Json -InputObject $FrozenPlan -Depth 8
    if ($ChangePlanJson) { $planJson = & $ChangePlanJson $planJson }
    Set-Content -LiteralPath $planPath -Encoding UTF8 -Value $planJson
    $planHash = if ($PlanHashOverride) { $PlanHashOverride } else {
        (Get-FileHash -LiteralPath $planPath -Algorithm SHA256).Hash
    }
    $sampleDocument = @{
        schema = 'knhv-nested-performance-samples-1'
        plan_sha256 = $planHash
        observations = @($Observations)
    }
    $sampleJson = ConvertTo-Json -InputObject $sampleDocument -Depth 8
    if ($ChangeSampleJson) { $sampleJson = & $ChangeSampleJson $sampleJson }
    Set-Content -LiteralPath $samplesPath -Encoding UTF8 -Value $sampleJson
    $arguments = @{ Plan = $planPath; Samples = $samplesPath; RequireRunEvidence = $RequireRunEvidence }
    if ($RequireClockEvidence) { $arguments.RequireClockEvidence = $true }
    try {
        $out = & $tool @arguments | Out-String
        $code = $LASTEXITCODE
        return @{ report = (ConvertFrom-Json -InputObject $out); code = $code }
    } catch {
        return @{ report = @{ verdict = 'tool-error'; reason = $_.Exception.Message }; code = -1 }
    }
}

function Write-RunEvidence($Rows, $FrozenPlan, [scriptblock]$Change = {}) {
    foreach ($group in ($Rows | Group-Object { $_.run_id })) {
        $row = $group.Group[0]
        $record = [ordered]@{ schema = 'knhv-nested-performance-run-1' }
        foreach ($field in @('group', 'pair_id', 'block_id', 'boot_id', 'run_id',
                              'environment_sha256', 'candidate_sha256', 'l1_sha256', 'status')) {
            $record[$field] = $row[$field]
        }
        $record.metrics = @(foreach ($entry in $group.Group) {
            $definition = $FrozenPlan.metrics | Where-Object { $_.id -ceq $entry.metric }
            [ordered]@{ id = $entry.metric; unit = $definition.unit
                        workload_sha256 = $entry.workload_sha256; value = $entry.value }
        })
        & $Change $record
        $name = "run-evidence-$($row.run_id).json"
        $path = Join-Path $FixtureDirectory $name
        $record | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $path -Encoding UTF8
        $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
        foreach ($entry in $group.Group) {
            $entry.raw_file = $name
            $entry.raw_sha256 = $hash
        }
    }
}

function Write-ClockEvidence($Rows, [scriptblock]$Change, [switch]$PerRun,
                             [scriptblock]$ChangeJson) {
    foreach ($group in ($Rows | Group-Object { if ($PerRun) { $_.run_id } else { $_.boot_id } })) {
        $row = $group.Group[0]
        $record = [ordered]@{
            schema = 'knhv-nested-performance-clock-1'
            boot_id = $row.boot_id
            environment_sha256 = $platform
            reference_id = 'control-clock'
            qpc_frequency_hz = 10000000
            qpc_start = 10000000
            qpc_end = 110100000
            reference_start_ns = 1000000L
            reference_end_ns = 10001000000L
        }
        & $Change $record $row
        $name = "clock-evidence-$($group.Name).json"
        $path = Join-Path $FixtureDirectory $name
        $json = ConvertTo-Json -InputObject $record -Depth 4
        if ($ChangeJson) { $json = & $ChangeJson $json $row }
        Set-Content -LiteralPath $path -Encoding UTF8 -Value $json
        $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
        foreach ($entry in $group.Group) {
            $entry.clock_file = $name
            $entry.clock_sha256 = $hash
        }
    }
}

function Invoke-ClockCase([scriptblock]$ChangeClock = {}, [scriptblock]$ChangeRun = {},
                          [switch]$Unstructured, [switch]$ClockPerRun,
                          [switch]$ReverseRows, [switch]$MultipleMetrics,
                          [scriptblock]$ChangeClockJson, [int]$Pairs = 1) {
    $clockPlan = New-Plan $Pairs
    $clockPlan.clock_policy = @{ reference_id = 'control-clock'; maximum_error_ppm = 1000 }
    $clockRows = @(New-Observations $Pairs 100 105 109)
    if ($MultipleMetrics) {
        $otherMetric = $clockPlan.metrics[0].Clone()
        $otherMetric.id = 'P01.p95'
        $clockPlan.metrics += $otherMetric
        $clockRows += @(foreach ($row in $clockRows) {
            $other = $row.Clone()
            $other.metric = $otherMetric.id
            $other
        })
    }
    Write-RunEvidence $clockRows $clockPlan {
        param($run)
        $run.qpc_frequency_hz = 10000000
        $pairIndex = [int]($run.pair_id.Substring(5)) - 1
        $run.qpc_start = 20000000 + $pairIndex * 1000000
        $run.qpc_end = $run.qpc_start + 500000
        & $ChangeRun $run
    }
    if (!$Unstructured) {
        Write-ClockEvidence $clockRows $ChangeClock -PerRun:$ClockPerRun -ChangeJson $ChangeClockJson
    }
    if ($ReverseRows) { [Array]::Reverse($clockRows) }
    return Invoke-Case $clockPlan $clockRows -RequireClockEvidence
}

$boundaryPlan = New-Plan
$boundaryPlan.note = '"status": {"minimum_pairs":30}'
$boundaryPlan['metadata key'] = @{ origin = 'fixture' }
$report = Invoke-Case $boundaryPlan @(New-Observations 30 100 105 110) -ChangePlanJson {
    param($json)
    $json.Insert(1, '"\/Date(0)\/":1,"\/Date(1)\/":2,')
}
Check 'two valid baselines separately meet the inclusive limit' (
    $report.code -eq 0 -and $report.report.verdict -eq 'pass' -and
    $report.report.comparisons.Count -eq 2 -and
    @($report.report.comparisons | Where-Object verdict -eq 'pass').Count -eq 2)
Check 'key-like text and distinct date-shaped metadata keys remain valid' (
    $report.code -eq 0 -and $report.report.verdict -ceq 'pass')

$report = Invoke-Case (New-Plan) @(New-Observations 30 100.1 105.2 110.11)
Check 'a decimal value exactly on the limit passes' (
    $report.code -eq 0 -and $report.report.comparisons[0].upper_loss -eq 0.10)

$smallPlan = New-Plan 1
$report = Invoke-Case $smallPlan @(New-Observations 1 100 105 1e-100)
Check 'a positive duration that would become zero blocks the comparison' (
    $report.code -eq 2 -and $report.report.reason -like '*observation value*run-N1-1*')

$report = Invoke-Case $smallPlan @(New-Observations 1 1e-28 1e-28 1.4e-28)
Check 'decimal conversion cannot erase a difference between positive durations' (
    $report.code -eq 2 -and $report.report.reason -like '*observation value*run-N1-1*')

$report = Invoke-Case (New-Plan) @(New-Observations 30 80 110 115)
Check 'total loss fails when the incremental gate passes' (
    $report.code -eq 1 -and $report.report.verdict -eq 'fail' -and
    @($report.report.comparisons | Where-Object { $_.reference -eq 'B0' -and $_.verdict -eq 'fail' }).Count -eq 1 -and
    @($report.report.comparisons | Where-Object { $_.reference -eq 'B1' -and $_.verdict -eq 'pass' }).Count -eq 1)

$records = @(New-Observations 30 100 105 109)
$records[2].candidate_sha256 = 'D' * 64
$report = Invoke-Case (New-Plan) $records
Check 'a different candidate build blocks evidence' ($report.code -eq 2 -and $report.report.verdict -eq 'blocked')

$records = @(New-Observations 30 100 105 109)
$records[1].l1_sha256 = 'D' * 64
$report = Invoke-Case (New-Plan) $records
Check 'a different target hypervisor build blocks evidence' ($report.code -eq 2 -and $report.report.verdict -eq 'blocked')

$records = @(New-Observations 30 100 105 109)
$records[2].workload_sha256 = 'D' * 64
$report = Invoke-Case (New-Plan) $records
Check 'a different frozen workload blocks evidence' ($report.code -eq 2 -and $report.report.verdict -eq 'blocked')

$records = @(New-Observations 30 100 105 109)
$records[0].raw_sha256 = 'D' * 64
$report = Invoke-Case (New-Plan) $records
Check 'a raw artifact with a wrong digest blocks evidence' ($report.code -eq 2 -and $report.report.verdict -eq 'blocked')

$records = @(New-Observations 30 100 105 109)
$rawAlias = 'raw-copy.txt'
Copy-Item -LiteralPath (Join-Path $FixtureDirectory $records[0].raw_file) `
    -Destination (Join-Path $FixtureDirectory $rawAlias)
$records[2].raw_file = $rawAlias
$records[2].raw_sha256 = $records[0].raw_sha256
$report = Invoke-Case (New-Plan) $records
Check 'a byte-identical raw copy cannot prove a different run' (
    $report.code -eq 2 -and $report.report.reason -like '*raw result*run*')

$records = @(New-Observations 30 100 105 109)
$records[3].clock_file = $records[0].clock_file
$records[3].clock_sha256 = $records[0].clock_sha256
$report = Invoke-Case (New-Plan) $records
Check 'a clock record cannot prove two different boots' (
    $report.code -eq 2 -and $report.report.reason -like '*clock record*boot*')

$records = @(New-Observations 30 100 105 109)
$records[0].clock_file = $records[0].raw_file
$records[0].clock_sha256 = $records[0].raw_sha256
$report = Invoke-Case (New-Plan) $records
Check 'raw results and independent clock records have distinct content' (
    $report.code -eq 2 -and $report.report.reason -like '*raw result*clock record*')

$plan = New-Plan
$secondMetric = $plan.metrics[0].Clone()
$secondMetric.id = 'P01.p95'
$secondMetric.references = @('B1')
$plan.metrics += $secondMetric
$records = @(New-Observations 30 100 105 109)
$records += @(foreach ($record in $records) {
    if ($record.group -ne 'B0') {
        $otherMetric = $record.Clone()
        $otherMetric.metric = $secondMetric.id
        $otherMetric
    }
})
$report = Invoke-Case $plan $records
Check 'metrics from the same runs can share raw results and boot clock records' (
    $report.code -eq 0 -and $report.report.comparisons.Count -eq 4)

$report = Invoke-Case (New-Plan 29) @(New-Observations 29 100 105 109)
Check 'insufficient independent evidence is inconclusive' (
    $report.code -eq 3 -and $report.report.verdict -eq 'inconclusive')

$report = Invoke-Case (New-Plan 31) @(New-Observations 30 100 105 109)
Check 'a missing planned pair blocks even with enough remaining observations' (
    $report.code -eq 2 -and $report.report.verdict -eq 'blocked')

$records = @(New-Observations 30 100 105 109)
$records[2].status = 'fail'
$report = Invoke-Case (New-Plan) @($records | Where-Object group -ne 'B0')
Check 'candidate failure is retained when a baseline is missing' (
    $report.code -eq 1 -and $report.report.functional_failures.Count -eq 1 -and
    @($report.report.comparisons | Where-Object verdict -eq 'blocked').Count -ge 1)

$report = Invoke-Case (New-Plan) @(New-Observations 30 100 105 109) ('D' * 64)
Check 'observations must bind the exact frozen plan bytes' (
    $report.code -eq 2 -and $report.report.verdict -eq 'blocked')

$records = @(New-Observations 30 100 105 109)
$records[3].boot_id = $records[0].boot_id
$report = Invoke-Case (New-Plan) $records
Check 'a boot cannot count in two independent blocks' (
    $report.code -eq 2 -and $report.report.verdict -eq 'blocked')

$plan = New-Plan
$plan.metrics[0].references = @('B1')
$plan.metrics[0].direction = 'higher'
$plan.metrics[0].unit = 'requests/s'
$records = @(New-Observations 30 100 100 90 | Where-Object group -ne 'B0')
$report = Invoke-Case $plan $records
Check 'throughput uses the opposite direction and can be B1-only' (
    $report.code -eq 0 -and
    $report.report.comparisons[0].verdict -eq 'not-applicable' -and
    $report.report.comparisons[1].upper_loss -eq 0.10)

$records = @(New-Observations 30 100 100 103 | Where-Object group -ne 'B0')
$plan.metrics[0].direction = 'lower'
foreach ($row in $records) {
    if ($row.group -eq 'N1' -and $row.block_id -eq 'block-2') { $row.value = 125 }
}
$report = Invoke-Case $plan $records
Check 'an upper bound crossing the threshold stays inconclusive' (
    $report.code -eq 3 -and $report.report.comparisons[1].lower_loss -lt 0.10 -and
    $report.report.comparisons[1].upper_loss -gt 0.10)

$plan = New-Plan
$extra = $plan.metrics[0].Clone()
$extra.id = 'P01.p95'
$extra.references = @('B1')
$plan.metrics += $extra
$records = @(New-Observations 30 100 105 109)
$records += @(foreach ($row in $records) {
    if ($row.group -cne 'B0') {
        $copy = $row.Clone()
        $copy.metric = $extra.id
        $copy
    }
})
Write-RunEvidence $records $plan
$report = Invoke-Case $plan $records -RequireRunEvidence
Check 'strict comparison accepts multiple measured metrics in shared raw run records' (
    $report.code -eq 0 -and $report.report.scope -ceq 'statistical-analysis-with-run-records' -and
    $report.report.comparisons.Count -eq 4)

foreach ($metric in $plan.metrics) { $metric.pairs = @($metric.pairs[0]) }
$records = @($records | Where-Object pair_id -CEQ 'pair-1')
Write-RunEvidence $records $plan {
    param($record)
    if ($record.run_id -ceq 'run-N1-1') {
        $record.metrics[0].id = @('P01.duration', 'P01.p95')
        $record.metrics = @($record.metrics[0])
    }
}
$report = Invoke-Case $plan $records -RequireRunEvidence
Check 'a raw measurement ID must identify one metric as a string' (
    $report.code -eq 2 -and $report.report.reason -like '*raw measurement identity*')

$plan = New-Plan 1
$records = @(New-Observations 1 100 105 109)
$report = Invoke-Case $plan $records -RequireRunEvidence
Check 'strict comparison blocks an unstructured raw result even with a matching hash' (
    $report.code -eq 2 -and $report.report.reason -like '*raw run record must be a JSON object*')

Write-RunEvidence $records $plan {
    param($record)
    if ($record.run_id -ceq 'run-N1-1') { $record.metrics[0].value = 130 }
}
$report = Invoke-Case $plan $records -RequireRunEvidence
Check 'matching raw file hash cannot make a substituted normalized value admissible' (
    $report.code -eq 2 -and $report.report.reason -like '*measurement*run-N1-1*')

$preciseRows = @(New-Observations 1 100 105 109)
$preciseRows[2].value = 9007199254740993L
Write-RunEvidence $preciseRows $smallPlan
$report = Invoke-Case $smallPlan $preciseRows -RequireRunEvidence -ChangeSampleJson {
    param($json)
    $json.Replace('9007199254740993', '9.007199254740992e15')
}
Check 'raw integers above the exact double range cannot match a rounded summary' (
    $report.code -eq 2 -and $report.report.reason -like '*measurement differs*run-N1-1*')

$preciseRows[2].value = 9007199254740992L
Write-RunEvidence $preciseRows $smallPlan
$report = Invoke-Case $smallPlan $preciseRows -RequireRunEvidence -ChangeSampleJson {
    param($json)
    $json.Replace('9007199254740992', '9.007199254740992e15')
}
Check 'equivalent integer and scientific notation can attest the same measurement' (
    $report.code -eq 3 -and $report.report.comparisons[0].pairs -eq 1)

Write-RunEvidence $records $plan {
    param($record)
    if ($record.run_id -ceq 'run-N1-1') { $record.metrics[0].unit = 'us' }
}
$report = Invoke-Case $plan $records -RequireRunEvidence
Check 'strict comparison checks the raw unit against the frozen metric' (
    $report.code -eq 2 -and $report.report.reason -like '*unit*run-N1-1*')

Write-RunEvidence $records $plan {
    param($record)
    if ($record.run_id -ceq 'run-N1-1') { $record.boot_id = 'boot-other' }
}
$report = Invoke-Case $plan $records -RequireRunEvidence
Check 'strict comparison checks raw boot identity against the observation' (
    $report.code -eq 2 -and $report.report.reason -like '*boot_id*run-N1-1*')

Write-RunEvidence $records $plan {
    param($record)
    if ($record.run_id -ceq 'run-N1-1') {
        $record.status = 'fail'
        $record.metrics[0].Remove('value')
    }
}
$report = Invoke-Case $plan $records -RequireRunEvidence
Check 'an observed raw candidate failure survives a normalized pass label' (
    $report.code -eq 1 -and $report.report.functional_failures.Count -eq 1 -and
    $report.report.functional_failures[0].run_id -ceq 'run-N1-1')

$records[2].value = $null
$report = Invoke-Case $plan $records -RequireRunEvidence
Check 'an invalid normalized value cannot hide a verified raw candidate failure' (
    $report.code -eq 1 -and $report.report.functional_failures.Count -eq 1)
$records[2].value = 109

$correctBaselineHash = $records[0].raw_sha256
$records[0].raw_sha256 = 'D' * 64
$report = Invoke-Case $plan $records -RequireRunEvidence
$reverse = @($records | Sort-Object group -Descending)
$reversedReport = Invoke-Case $plan $reverse -RequireRunEvidence
Check 'an unrelated invalid baseline cannot hide a verified candidate failure in either order' (
    $report.code -eq 1 -and $reversedReport.code -eq 1 -and
    $report.report.functional_failures.Count -eq 1 -and
    $reversedReport.report.functional_failures.Count -eq 1 -and
    $report.report.comparisons.Count -eq 0 -and $reversedReport.report.comparisons.Count -eq 0)

$records[0].raw_sha256 = $correctBaselineHash
$originalBaselineClock = $records[0].clock_file
$originalBaselineClockHash = $records[0].clock_sha256
$records[0].clock_file = $records[2].clock_file
$records[0].clock_sha256 = $records[2].clock_sha256
$report = Invoke-Case $plan $records -RequireRunEvidence
$reverse = @($records | Sort-Object group -Descending)
$reversedReport = Invoke-Case $plan $reverse -RequireRunEvidence
Check 'a clock digest claimed by different boots cannot attest failure in either order' (
    $report.code -eq 2 -and $reversedReport.code -eq 2 -and
    $report.report.functional_failures.Count -eq 0 -and
    $reversedReport.report.functional_failures.Count -eq 0)
$records[0].clock_file = $originalBaselineClock
$records[0].clock_sha256 = $originalBaselineClockHash

$records[2].clock_sha256 = 'D' * 64
$report = Invoke-Case $plan $records -RequireRunEvidence
Check 'a failed raw record with unverified clock identity cannot attest a candidate failure' (
    $report.code -eq 2 -and $report.report.functional_failures.Count -eq 0)

$conflictPlan = New-Plan 2
$conflictPlan.clock_policy = @{ reference_id = 'control-clock'; maximum_error_ppm = 1000 }
$conflictRows = @(New-Observations 2 100 105 109)
$conflictRows[5].status = 'fail'
$conflictRows[5].value = $null
Write-RunEvidence $conflictRows $conflictPlan {
    param($run)
    $run.qpc_frequency_hz = 10000000
    $run.qpc_start = 20000000
    $run.qpc_end = 20500000
}
Write-ClockEvidence $conflictRows {}
$conflictingFailure = $conflictRows[2].Clone()
$rawPath = Join-Path $FixtureDirectory $conflictingFailure.raw_file
$alternate = Get-Content -LiteralPath $rawPath -Raw -Encoding UTF8 | ConvertFrom-Json
$alternate.status = 'fail'
$conflictingFailure.status = 'fail'
$conflictingFailure.value = $null
$conflictingFailure.raw_file = 'run-evidence-conflicting-N1.json'
$rawPath = Join-Path $FixtureDirectory $conflictingFailure.raw_file
$alternate | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $rawPath -Encoding UTF8
$conflictingFailure.raw_sha256 = (Get-FileHash -LiteralPath $rawPath -Algorithm SHA256).Hash

$ordered = Invoke-Case $conflictPlan ($conflictRows[0..4] + $conflictingFailure) -RequireRunEvidence
$reversed = Invoke-Case $conflictPlan (@($conflictingFailure) + $conflictRows[0..4]) -RequireRunEvidence
Check 'different bound raw digests cannot attest a failure for one run in either order' (
    $ordered.code -eq 2 -and $reversed.code -eq 2 -and
    $ordered.report.functional_failures.Count -eq 0 -and $reversed.report.functional_failures.Count -eq 0 -and
    $ordered.report.reason -like '*raw result digest differs for run*' -and
    $reversed.report.reason -like '*raw result digest differs for run*')

$conflictRows[2].value = $null
$report = Invoke-Case $conflictPlan ($conflictRows[0..4] + $conflictingFailure) -RequireClockEvidence
Check 'a raw digest conflict persists when a competing summary is invalid in clock mode' (
    $report.code -eq 2 -and $report.report.functional_failures.Count -eq 0 -and
    $report.report.reason -like '*raw result digest differs for run*')
$conflictRows[2].value = 109

$report = Invoke-Case $conflictPlan (
    @($conflictingFailure) + $conflictRows + $conflictingFailure) -RequireClockEvidence
Check 'repeating a disputed record cannot reinstate its failure or affect an independent failure' (
    $report.code -eq 1 -and $report.report.functional_failures.Count -eq 1 -and
    $report.report.functional_failures[0].run_id -ceq 'run-N1-2' -and
    $report.report.reason -like '*raw result digest differs for run*')

$conflictRows[2].raw_sha256 = 'D' * 64
$report = Invoke-Case $conflictPlan ($conflictRows[0..4] + $conflictingFailure) -RequireRunEvidence
Check 'an unverified raw digest cannot dispute a bound candidate failure' (
    $report.code -eq 1 -and $report.report.functional_failures.Count -eq 1 -and
    $report.report.functional_failures[0].run_id -ceq 'run-N1-1' -and
    $report.report.reason -like '*artifact digest mismatch*')

$report = Invoke-ClockCase -Pairs 30
Check 'clock-backed comparisons accept a calibrated interval on the frozen error limit' (
    $report.code -eq 0 -and $report.report.verdict -eq 'pass' -and
    $report.report.scope -eq 'statistical-analysis-with-run-and-clock-records' -and
    $report.report.clock_policy.maximum_error_ppm -eq 1000)

$report = Invoke-ClockCase -Unstructured
Check 'clock-backed comparison rejects unstructured clock data despite matching digests' (
    $report.code -eq 2 -and $report.report.verdict -eq 'blocked' -and $report.report.reason -like '*clock*')

$report = Invoke-ClockCase -ChangeClock {
    param($clock)
    if ($clock.boot_id -eq 'boot-N1-0') { $clock.reference_end_ns = 500000 }
}
Check 'a reference counter that moves backward blocks the comparison' (
    $report.code -eq 2 -and $report.report.reason -like '*monotonic*')

$report = Invoke-ClockCase -ChangeClock {
    param($clock)
    if ($clock.boot_id -eq 'boot-N1-0') { ++$clock.qpc_end }
}
Check 'one tick outside the frozen clock error limit blocks the comparison' (
    $report.code -eq 2 -and $report.report.reason -like '*clock error*')

$report = Invoke-ClockCase -ChangeClock {
    param($clock)
    if ($clock.boot_id -eq 'boot-N1-0') { $clock.boot_id = 'boot-B1-0' }
}
Check 'a clock result for another boot does not attest the candidate' (
    $report.code -eq 2 -and $report.report.reason -like '*clock*identity*')

$report = Invoke-ClockCase -ChangeRun {
    param($run)
    if ($run.run_id -eq 'run-N1-1') { $run.qpc_end = 120000000 }
}
Check 'a measurement outside its clock evidence window blocks the comparison' (
    $report.code -eq 2 -and $report.report.reason -like '*run*clock window*')

$report = Invoke-ClockCase -ChangeRun {
    param($run)
    if ($run.run_id -eq 'run-N1-1') { $run.qpc_frequency_hz = 20000000 }
}
Check 'a measurement using a different QPC frequency cannot pass' (
    $report.code -eq 2 -and $report.report.reason -like '*QPC frequency*')

$report = Invoke-Case (New-Plan) @(New-Observations 30 100 105 109) -RequireClockEvidence
Check 'clock verification requires a frozen clock policy' (
    $report.code -eq 2 -and $report.report.reason -like '*frozen clock policy*')

# the fourth pair shares a boot with the first pair
$report = Invoke-ClockCase -Pairs 4 -ClockPerRun -ChangeClock {
    param($clock, $row)
    if ($row.run_id -eq 'run-N1-1') {
        $clock.qpc_frequency_hz = 20000000
        $clock.qpc_end = 210200000
    }
} -ChangeRun {
    param($run)
    if ($run.run_id -eq 'run-N1-1') { $run.qpc_frequency_hz = 20000000 }
}
Check 'separately calibrated intervals cannot disagree on the frequency of one boot' (
    $report.code -eq 2 -and $report.report.reason -like '*frequency differs within one boot*')

$sharedWindow = {
    param($run)
    if ($run.run_id -ceq 'run-N1-4') {
        $run.qpc_start = 20000000
        $run.qpc_end = 20500000
    }
}
$report = Invoke-ClockCase -Pairs 4 -ChangeRun $sharedWindow
Check 'different runs in one boot cannot claim the same QPC interval' (
    $report.code -eq 2 -and $report.report.reason -like '*QPC interval reused by different runs*')

$sharedWindowFailure = {
    param($run)
    & $sharedWindow $run
    if ($run.run_id -ceq 'run-N1-1') { $run.status = 'fail' }
}
$ordered = Invoke-ClockCase -Pairs 4 -ChangeRun $sharedWindowFailure
$reversed = Invoke-ClockCase -Pairs 4 -ChangeRun $sharedWindowFailure -ReverseRows
Check 'a disputed QPC interval cannot attest a failure in either row order' (
    $ordered.code -eq 2 -and $reversed.code -eq 2 -and
    @($ordered.report.functional_failures).Count -eq 0 -and
    @($reversed.report.functional_failures).Count -eq 0)

$report = Invoke-ClockCase -Pairs 4 -ChangeRun {
    param($run)
    & $sharedWindow $run
    if ($run.run_id -ceq 'run-N1-2') { $run.status = 'fail' }
}
Check 'an unrelated QPC conflict preserves a bound candidate failure' (
    $report.code -eq 1 -and $report.report.reason -like '*QPC interval reused by different runs*' -and
    @($report.report.functional_failures).Count -eq 1 -and
    $report.report.functional_failures[0].run_id -ceq 'run-N1-2')

$overlappingWindow = {
    param($run)
    if ($run.run_id -ceq 'run-N1-4') {
        $run.qpc_start = 20000001
        $run.qpc_end = 20500001
    }
}
$report = Invoke-ClockCase -Pairs 30 -ChangeRun $overlappingWindow
Check "partially overlapping runs cannot pass the performance gate (verdict=$($report.report.verdict))" (
    $report.code -eq 2 -and $report.report.reason -like '*QPC intervals overlap*')

$report = Invoke-ClockCase -Pairs 4 -ChangeRun {
    param($run)
    if ($run.run_id -ceq 'run-N1-4') {
        $run.qpc_start = 20500000
        $run.qpc_end = 21000000
    }
} -ReverseRows
Check 'consecutive runs can share only the boundary counter' (
    $report.code -eq 3 -and $report.report.comparisons[0].pairs -eq 4)

$containedFailures = {
    param($run)
    if ($run.run_id -ceq 'run-N1-1') { $run.qpc_end = 26700000 }
    if ($run.run_id -cin @('run-N1-4', 'run-N1-7')) { $run.status = 'fail' }
}
$ordered = Invoke-ClockCase -Pairs 7 -ChangeRun $containedFailures
$reversed = Invoke-ClockCase -Pairs 7 -ChangeRun $containedFailures -ReverseRows
Check 'all runs inside a disputed interval lose failure attribution in both row orders' (
    $ordered.code -eq 2 -and $reversed.code -eq 2 -and
    $ordered.report.reason -like '*QPC intervals overlap*' -and
    $reversed.report.reason -like '*QPC intervals overlap*' -and
    @($ordered.report.functional_failures).Count -eq 0 -and
    @($reversed.report.functional_failures).Count -eq 0)

$report = Invoke-ClockCase -Pairs 7 -ChangeRun {
    param($run)
    & $containedFailures $run
    if ($run.run_id -ceq 'run-N1-2') { $run.status = 'fail' }
} -ReverseRows
Check 'an overlap preserves a separately timed candidate failure' (
    $report.code -eq 1 -and $report.report.reason -like '*QPC intervals overlap*' -and
    @($report.report.functional_failures).Count -eq 1 -and
    $report.report.functional_failures[0].run_id -ceq 'run-N1-2')

$report = Invoke-ClockCase -MultipleMetrics
Check 'multiple metrics from one run reuse its QPC interval' (
    $report.code -eq 3 -and $report.report.comparisons.Count -eq 4 -and
    @($report.report.comparisons | Where-Object pairs -eq 1).Count -eq 4)

$report = Invoke-ClockCase -ChangeRun {
    param($run)
    if ($run.run_id -eq 'run-N1-1') { $run.status = 'fail' }
}
Check 'a failure in a clock-bound raw record remains attributable to the candidate' (
    $report.code -eq 1 -and $report.report.verdict -eq 'fail' -and
    @($report.report.functional_failures).Count -eq 1)

$duplicatePlan = New-Plan 2
$duplicateRows = @(New-Observations 2 100 105 109)
$report = Invoke-Case $duplicatePlan $duplicateRows -ChangePlanJson {
    param($json)
    $json.Insert(1, '"minimum_pairs":1,')
}
Check 'a contradictory plan key cannot be replaced by its last value' (
    $report.code -eq 2 -and $report.report.reason -like '*duplicate JSON*plan.json*')

$report = Invoke-Case $duplicatePlan $duplicateRows -ChangeSampleJson {
    param($json)
    $json.Replace('"status":', '"status":"fail","status":')
}
Check 'duplicate status inside a sample row blocks adjudication' (
    $report.code -eq 2 -and $report.report.reason -like '*duplicate JSON*samples.json*')

Write-RunEvidence $duplicateRows $duplicatePlan
$path = Join-Path $FixtureDirectory $duplicateRows[2].raw_file
$json = Get-Content -LiteralPath $path -Raw -Encoding UTF8
Set-Content -LiteralPath $path -Encoding UTF8 -Value (
    $json.Replace('"value":', '"value":9999,"value":'))
$duplicateRows[2].raw_sha256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
$report = Invoke-Case $duplicatePlan $duplicateRows -RequireRunEvidence
Check 'even matching digests cannot validate duplicate raw metric properties' (
    $report.code -eq 2 -and $report.report.reason -like '*duplicate JSON*run-evidence-run-N1-1.json*')

$failureRow = $duplicateRows[5]
$failureRow.status = 'fail'
$failureRow.value = $null
Write-RunEvidence @($failureRow) $duplicatePlan
$report = Invoke-Case $duplicatePlan $duplicateRows -RequireRunEvidence
Check 'a duplicate elsewhere cannot suppress an independently bound candidate failure' (
    $report.code -eq 1 -and $report.report.reason -like '*duplicate JSON*' -and
    @($report.report.functional_failures).Count -eq 1 -and
    $report.report.functional_failures[0].run_id -ceq $failureRow.run_id)

$report = Invoke-ClockCase -ChangeClockJson {
    param($json, $row)
    if ($row.boot_id -ceq 'boot-N1-0') { $json.Insert(1, '"qpc\u005fend":1,') }
    else { $json }
}
Check 'an escaped key that decodes to a duplicate invalidates clock evidence' (
    $report.code -eq 2 -and $report.report.reason -like '*duplicate JSON*clock-evidence-boot-N1-0.json*')

$report = Invoke-Case $duplicatePlan $duplicateRows -ChangePlanJson {
    param($json)
    $json.Insert(1, 'minimum_pairs:1,')
}
Check 'legacy unquoted keys cannot bypass the JSON field check' (
    $report.code -eq 2 -and $report.report.reason -like '*invalid JSON token*plan.json*')

$report = Invoke-Case $duplicatePlan $duplicateRows -ChangePlanJson {
    param($json)
    $json.Insert(1, '"/Date(0)/":1,"\/Date(0)\/":2,')
}
Check 'date-shaped names compare as decoded keys' (
    $report.code -eq 2 -and $report.report.reason -like '*duplicate JSON*plan.json*')

Write-Host "Performance gate tests: $($checks.passed) passed, $($checks.failed) failed"
if ($checks.failed -ne 0) { exit 1 }
exit 0

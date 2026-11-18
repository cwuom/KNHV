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

function Invoke-Case($FrozenPlan, $Observations, [string]$PlanHashOverride = '') {
    $FrozenPlan | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $planPath -Encoding UTF8
    $planHash = if ($PlanHashOverride) { $PlanHashOverride } else {
        (Get-FileHash -LiteralPath $planPath -Algorithm SHA256).Hash
    }
    @{
        schema = 'knhv-nested-performance-samples-1'
        plan_sha256 = $planHash
        observations = @($Observations)
    } | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $samplesPath -Encoding UTF8
    $out = & $tool -Plan $planPath -Samples $samplesPath | Out-String
    $code = $LASTEXITCODE
    return @{ report = (ConvertFrom-Json -InputObject $out); code = $code }
}

$report = Invoke-Case (New-Plan) @(New-Observations 30 100 105 110)
Check 'two valid baselines separately meet the inclusive limit' (
    $report.code -eq 0 -and $report.report.verdict -eq 'pass' -and
    $report.report.comparisons.Count -eq 2 -and
    @($report.report.comparisons | Where-Object verdict -eq 'pass').Count -eq 2)

$report = Invoke-Case (New-Plan) @(New-Observations 30 100.1 105.2 110.11)
Check 'a decimal value exactly on the limit passes' (
    $report.code -eq 0 -and $report.report.comparisons[0].upper_loss -eq 0.10)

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

Write-Host "Performance gate tests: $($checks.passed) passed, $($checks.failed) failed"
if ($checks.failed -ne 0) { exit 1 }
exit 0

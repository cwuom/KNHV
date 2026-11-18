[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Plan,
    [Parameter(Mandatory)][string]$Samples
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Test-Sha256($Value) {
    return $Value -is [string] -and $Value -match '\A[0-9a-f]{64}\z'
}

function Test-Id($Value) {
    return $Value -is [string] -and
        $Value -match '\A[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\z'
}

function Test-Integer($Value, [int]$Minimum) {
    return ($Value -is [int] -or $Value -is [long]) -and
        $Value -ge $Minimum -and $Value -le [int]::MaxValue
}

function Read-JsonArtifact([string]$Path) {
    $file = Get-Item -LiteralPath $Path
    $bytes = [IO.File]::ReadAllBytes($file.FullName)
    $sha256 = [Security.Cryptography.SHA256]::Create()
    try { $hash = [BitConverter]::ToString($sha256.ComputeHash($bytes)).Replace('-', '') }
    finally { $sha256.Dispose() }
    $text = [Text.UTF8Encoding]::new($false, $true).GetString($bytes).TrimStart([char]0xFEFF)
    return @{ hash = $hash; data = (ConvertFrom-Json -InputObject $text)
              directory = $file.DirectoryName }
}

function Get-MetricIndex($FrozenPlan) {
    if ($FrozenPlan.schema -isnot [string] -or
        $FrozenPlan.schema -cne 'knhv-nested-performance-plan-1' -or
        !(Test-Sha256 $FrozenPlan.environment_sha256) -or
        !(Test-Sha256 $FrozenPlan.candidate_sha256) -or
        !(Test-Sha256 $FrozenPlan.l1_sha256) -or
        !(Test-Integer $FrozenPlan.minimum_pairs 30) -or
        !(Test-Integer $FrozenPlan.minimum_boot_blocks 3) -or
        !(Test-Integer $FrozenPlan.bootstrap_seed 0) -or
        $FrozenPlan.metrics -isnot [array] -or $FrozenPlan.metrics.Count -eq 0) {
        throw 'invalid frozen performance plan'
    }
    $index = @{}
    foreach ($metric in $FrozenPlan.metrics) {
        if (!(Test-Id $metric.id) -or $index.ContainsKey($metric.id) -or
            $metric.unit -isnot [string] -or [string]::IsNullOrWhiteSpace($metric.unit) -or
            !(Test-Sha256 $metric.workload_sha256) -or
            @('lower', 'higher') -cnotcontains $metric.direction -or
            $metric.references -isnot [array] -or
            $metric.references.Count -lt 1 -or $metric.references.Count -gt 2 -or
            @($metric.references | Select-Object -Unique).Count -ne $metric.references.Count) {
            throw "invalid metric definition: $($metric.id)"
        }
        foreach ($reference in $metric.references) {
            if (@('B0', 'B1') -cnotcontains $reference) {
                throw "invalid reference for metric $($metric.id)"
            }
        }
        if ($metric.pairs -isnot [array] -or $metric.pairs.Count -eq 0) {
            throw "planned pairs are required for metric $($metric.id)"
        }
        $roster = @{}
        foreach ($pair in $metric.pairs) {
            if (!(Test-Id $pair.pair_id) -or !(Test-Id $pair.block_id) -or
                $roster.ContainsKey($pair.pair_id)) {
                throw "invalid planned pair for metric $($metric.id)"
            }
            $roster[$pair.pair_id] = $pair.block_id
        }
        $index[$metric.id] = @{ definition = $metric; planned_pairs = $roster; pairs = @{} }
    }
    return $index
}

function Confirm-Artifact([string]$Directory, $Name, $Hash, [hashtable]$Cache) {
    if (!(Test-Id $Name) -or !(Test-Sha256 $Hash)) { throw 'invalid artifact identity' }
    if (!$Cache.ContainsKey($Name)) {
        $file = Get-Item -LiteralPath (Join-Path $Directory $Name)
        if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "artifact is not a regular file: $Name"
        }
        $Cache[$Name] = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
    }
    if ($Cache[$Name] -ne $Hash) { throw "artifact digest mismatch: $Name" }
}

function Confirm-ArtifactOwnership($Row, [hashtable]$RawRuns, [hashtable]$ClockBoots) {
    $rawHash = $Row.raw_sha256
    $clockHash = $Row.clock_sha256
    if ($rawHash -eq $clockHash -or $ClockBoots.ContainsKey($rawHash) -or
        $RawRuns.ContainsKey($clockHash)) {
        throw "raw result and clock record share a digest: $($Row.run_id)"
    }
    if ($RawRuns.ContainsKey($rawHash) -and $RawRuns[$rawHash] -ne $Row.run_id) {
        throw "raw result digest reused across runs: $($RawRuns[$rawHash]), $($Row.run_id)"
    }
    if ($ClockBoots.ContainsKey($clockHash) -and $ClockBoots[$clockHash] -ne $Row.boot_id) {
        throw "clock record digest reused across boots: $($ClockBoots[$clockHash]), $($Row.boot_id)"
    }
    $RawRuns[$rawHash] = $Row.run_id
    $ClockBoots[$clockHash] = $Row.boot_id
}

function Confirm-RowIdentity($Row, $FrozenPlan, [hashtable]$Metrics) {
    foreach ($key in @('metric', 'pair_id', 'block_id', 'run_id', 'boot_id')) {
        if (!(Test-Id $Row.$key)) { throw "invalid observation field: $key" }
    }
    if (!$Metrics.ContainsKey($Row.metric) -or
        @('pass', 'fail') -cnotcontains $Row.status -or
        !(Test-Sha256 $Row.environment_sha256) -or
        $Row.environment_sha256 -ne $FrozenPlan.environment_sha256) {
        throw "observation does not match the plan: $($Row.run_id)"
    }
    $entry = $Metrics[$Row.metric]
    if (!$entry.planned_pairs.ContainsKey($Row.pair_id) -or
        $entry.planned_pairs[$Row.pair_id] -ne $Row.block_id) {
        throw "observation has no matching planned pair and block: $($Row.run_id)"
    }
    $definition = $entry.definition
    if (!(Test-Sha256 $Row.workload_sha256) -or
        $Row.workload_sha256 -ne $definition.workload_sha256) {
        throw "workload identity mismatch: $($Row.run_id)"
    }
    if ($Row.group -isnot [string] -or
        ($Row.group -cne 'N1' -and $definition.references -cnotcontains $Row.group)) {
        throw "unplanned observation group: $($Row.group)"
    }
    $expectedCandidate = if ($Row.group -ceq 'N1') { $FrozenPlan.candidate_sha256 } else { '' }
    $expectedL1 = if ($Row.group -ceq 'B0') { '' } else { $FrozenPlan.l1_sha256 }
    if ($Row.candidate_sha256 -isnot [string] -or $Row.l1_sha256 -isnot [string] -or
        $Row.candidate_sha256 -ne $expectedCandidate -or $Row.l1_sha256 -ne $expectedL1) {
        throw "build identity mismatch: $($Row.run_id)"
    }
    if ($Row.status -ceq 'pass') {
        $value = $Row.value
        if (($value -isnot [int] -and $value -isnot [long] -and
             $value -isnot [double] -and $value -isnot [decimal]) -or
            $value -le 0 -or [double]::IsInfinity($value) -or [double]::IsNaN($value)) {
            throw "invalid observation value: $($Row.run_id)"
        }
    }
}

function Add-Observations($Observations, $FrozenPlan, [hashtable]$Metrics,
                          [string]$Directory, $Failures) {
    if ($Observations -isnot [array]) { throw 'observations must be an array' }
    $bootBlocks = @{}
    $pairBlocks = @{}
    $runLocations = @{}
    $artifactHashes = @{}
    $rawRuns = @{}
    $clockBoots = @{}
    foreach ($row in $Observations) {
        Confirm-RowIdentity $row $FrozenPlan $Metrics
        Confirm-Artifact $Directory $row.raw_file $row.raw_sha256 $artifactHashes
        Confirm-Artifact $Directory $row.clock_file $row.clock_sha256 $artifactHashes
        Confirm-ArtifactOwnership $row $rawRuns $clockBoots
        if (($bootBlocks.ContainsKey($row.boot_id) -and $bootBlocks[$row.boot_id] -ne $row.block_id) -or
            ($pairBlocks.ContainsKey($row.pair_id) -and $pairBlocks[$row.pair_id] -ne $row.block_id)) {
            throw "boot or pair spans independent blocks: $($row.run_id)"
        }
        $bootBlocks[$row.boot_id] = $row.block_id
        $pairBlocks[$row.pair_id] = $row.block_id
        $runLocation = @($row.group, $row.pair_id, $row.boot_id,
                         $row.raw_sha256, $row.clock_sha256) -join '|'
        if ($runLocations.ContainsKey($row.run_id) -and $runLocations[$row.run_id] -ne $runLocation) {
            throw "run identity is reused: $($row.run_id)"
        }
        $runLocations[$row.run_id] = $runLocation

        $pairs = $Metrics[$row.metric].pairs
        if (!$pairs.ContainsKey($row.pair_id)) { $pairs[$row.pair_id] = @{} }
        if ($pairs[$row.pair_id].ContainsKey($row.group)) {
            throw "duplicate observation: $($row.metric) $($row.pair_id) $($row.group)"
        }
        $pairs[$row.pair_id][$row.group] = $row
        if ($row.group -ceq 'N1' -and $row.status -ceq 'fail') {
            $Failures.Add([ordered]@{ metric = $row.metric; pair_id = $row.pair_id; run_id = $row.run_id })
        }
    }
}

function Get-Median([decimal[]]$Values) {
    [Array]::Sort($Values)
    $right = [int][Math]::Floor($Values.Length / 2)
    if ($Values.Length % 2 -ne 0) { return $Values[$right] }
    return $Values[$right - 1] / 2 + $Values[$right] / 2
}

function Get-BlockInterval([hashtable]$Blocks, [int]$Pairs, [int]$Seed) {
    [string[]]$blockIds = $Blocks.Keys
    [Array]::Sort($blockIds, [StringComparer]::Ordinal)
    $blockSamples = @(foreach ($blockId in $blockIds) { ,($Blocks[$blockId].ToArray()) })
    $random = [Random]::new($Seed)
    $distribution = [decimal[]]::new(10000)
    for ($iteration = 0; $iteration -lt $distribution.Length; ++$iteration) {
        $values = [Collections.Generic.List[decimal]]::new($Pairs)
        for ($draw = 0; $draw -lt $blockIds.Count; ++$draw) {
            $values.AddRange($blockSamples[$random.Next($blockIds.Count)])
        }
        $distribution[$iteration] = Get-Median ($values.ToArray())
    }
    [Array]::Sort($distribution)
    $last = $distribution.Length - 1
    return @{
        lower = $distribution[[int][Math]::Floor($last * 0.05)]
        upper = $distribution[[int][Math]::Ceiling($last * 0.95)]
    }
}

function Compare-Reference($Entry, [string]$Reference, $FrozenPlan) {
    $metric = $Entry.definition
    $result = [ordered]@{
        metric = $metric.id
        unit = $metric.unit
        direction = $metric.direction
        reference = $Reference
        candidate = 'N1'
        verdict = 'blocked'
        reason = 'reference or candidate observation missing or failed'
        pairs = 0
        boot_blocks = 0
        median_loss = $null
        lower_loss = $null
        upper_loss = $null
    }
    if ($metric.references -cnotcontains $Reference) {
        $result.verdict = 'not-applicable'
        $result.reason = 'reference excluded by the frozen metric definition'
        return $result
    }
    if ($Entry.pairs.Count -ne $Entry.planned_pairs.Count) {
        $result.reason = 'one or more planned pairs have no observations'
        return $result
    }

    $blocks = @{}
    $losses = [Collections.Generic.List[decimal]]::new($Entry.pairs.Count)
    foreach ($pair in $Entry.pairs.Values) {
        if (!$pair.ContainsKey($Reference) -or !$pair.ContainsKey('N1') -or
            $pair[$Reference].status -cne 'pass' -or $pair.N1.status -cne 'pass') {
            return $result
        }
        try {
            # preserve the inclusive boundary for decimal measurement values
            $baseline = [decimal]$pair[$Reference].value
            $difference = [decimal]$pair.N1.value - $baseline
            $loss = if ($metric.direction -ceq 'lower') { $difference / $baseline }
                    else { -$difference / $baseline }
        } catch {
            $result.reason = 'loss is outside the supported numeric range'
            return $result
        }
        $block = $pair.N1.block_id
        if (!$blocks.ContainsKey($block)) {
            $blocks[$block] = [Collections.Generic.List[decimal]]::new()
        }
        $blocks[$block].Add($loss)
        $losses.Add($loss)
    }
    $result.pairs = $losses.Count
    $result.boot_blocks = $blocks.Count
    $result.median_loss = Get-Median ($losses.ToArray())
    if ($losses.Count -lt $FrozenPlan.minimum_pairs -or $blocks.Count -lt $FrozenPlan.minimum_boot_blocks) {
        $result.verdict = 'inconclusive'
        $result.reason = 'independent evidence is below the frozen sample minimum'
        return $result
    }
    $interval = Get-BlockInterval $blocks $losses.Count $FrozenPlan.bootstrap_seed
    $result.lower_loss = $interval.lower
    $result.upper_loss = $interval.upper
    if ($interval.upper -le [decimal]0.10) {
        $result.verdict = 'pass'
        $result.reason = 'one-sided upper loss bound meets the limit'
    } elseif ($interval.lower -gt [decimal]0.10) {
        $result.verdict = 'fail'
        $result.reason = 'one-sided lower loss bound exceeds the limit'
    } else {
        $result.verdict = 'inconclusive'
        $result.reason = 'loss interval overlaps the limit'
    }
    return $result
}

$report = [ordered]@{
    schema = 'knhv-nested-performance-comparison-1'
    scope = 'statistical-analysis'
    verdict = 'blocked'
    reason = ''
    plan_sha256 = $null
    samples_sha256 = $null
    confidence = 'per-comparison one-sided 95%, boot-block percentile bootstrap'
    loss_limit = 0.10
    bootstrap_iterations = 10000
    bootstrap_seed = $null
    powershell_version = $PSVersionTable.PSVersion.ToString()
    runtime_version = [Environment]::Version.ToString()
    comparisons = @()
    functional_failures = @()
}
$failures = [Collections.Generic.List[object]]::new()
try {
    $planFile = Read-JsonArtifact $Plan
    $sampleFile = Read-JsonArtifact $Samples
    $report.plan_sha256 = $planFile.hash
    $report.samples_sha256 = $sampleFile.hash
    $frozenPlan = $planFile.data
    $sampleSet = $sampleFile.data
    $metrics = Get-MetricIndex $frozenPlan
    $report.bootstrap_seed = $frozenPlan.bootstrap_seed
    if ($sampleSet.schema -isnot [string] -or
        $sampleSet.schema -cne 'knhv-nested-performance-samples-1' -or
        !(Test-Sha256 $sampleSet.plan_sha256) -or
        $sampleSet.plan_sha256 -ne $report.plan_sha256) {
        throw 'samples do not match the frozen plan digest'
    }
    Add-Observations $sampleSet.observations $frozenPlan $metrics $sampleFile.directory $failures
    $report.comparisons = @(foreach ($metric in $frozenPlan.metrics) {
        foreach ($reference in @('B0', 'B1')) { Compare-Reference $metrics[$metric.id] $reference $frozenPlan }
    })
    $states = @($report.comparisons | ForEach-Object { $_.verdict })
    $report.verdict = if ($failures.Count -gt 0 -or $states -contains 'fail') { 'fail' }
                      elseif ($states -contains 'blocked') { 'blocked' }
                      elseif ($states -contains 'inconclusive') { 'inconclusive' }
                      else { 'pass' }
} catch {
    $report.reason = $_.Exception.Message
    if ($failures.Count -gt 0) { $report.verdict = 'fail' }
}
$report.functional_failures = $failures.ToArray()
$report | ConvertTo-Json -Depth 8
exit (@{pass = 0; fail = 1; blocked = 2; inconclusive = 3}[$report.verdict])

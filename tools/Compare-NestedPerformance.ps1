[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Plan,
    [Parameter(Mandatory)][string]$Samples,
    [switch]$RequireRunEvidence,
    [switch]$RequireClockEvidence
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$needsRunEvidence = $RequireRunEvidence -or $RequireClockEvidence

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

function Read-MeasurementValue($Value, [string]$ErrorMessage) {
    if (($Value -is [int] -or $Value -is [long] -or $Value -is [decimal]) -and $Value -gt 0) {
        return [decimal]$Value
    }
    if ($Value -is [double] -and $Value -gt 0 -and ![double]::IsInfinity($Value)) {
        $culture = [Globalization.CultureInfo]::InvariantCulture
        $style = [Globalization.NumberStyles]::Float
        $text = $Value.ToString('R', $culture)
        $roundTrip = [double]0
        # older .NET formatters can need seventeen digits to round-trip a double
        if (![double]::TryParse($text, $style, $culture, [ref]$roundTrip) -or $roundTrip -ne $Value) {
            $text = $Value.ToString('G17', $culture)
        }
        $measurement = [decimal]0
        if ([decimal]::TryParse($text, $style, $culture, [ref]$measurement) -and $measurement -gt 0 -and
            [double]::Parse($measurement.ToString($culture), $style, $culture) -eq $Value) {
            return $measurement
        }
    }
    throw $ErrorMessage
}

function Get-RegularArtifact([string]$Path) {
    $file = Get-Item -LiteralPath $Path
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "artifact is not a regular file: $Path"
    }
    return $file
}

function Read-JsonArtifact([string]$Path, [string]$RecordKind = '') {
    $file = if ($RecordKind) { Get-RegularArtifact $Path } else { Get-Item -LiteralPath $Path }
    $bytes = [IO.File]::ReadAllBytes($file.FullName)
    $sha256 = [Security.Cryptography.SHA256]::Create()
    try { $hash = [BitConverter]::ToString($sha256.ComputeHash($bytes)).Replace('-', '') }
    finally { $sha256.Dispose() }
    $text = [Text.UTF8Encoding]::new($false, $true).GetString($bytes).TrimStart([char]0xFEFF)
    if ($RecordKind -and !$text.TrimStart().StartsWith('{')) {
        throw "$RecordKind record must be a JSON object: $($file.Name)"
    }
    Assert-UniqueJsonProperties $text $file.Name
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
        $file = Get-RegularArtifact (Join-Path $Directory $Name)
        $Cache[$Name] = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
    }
    if ($Cache[$Name] -ne $Hash) { throw "artifact digest mismatch: $Name" }
}

function Read-HashedRecord([string]$Directory, $Name, $Digest, [hashtable]$Cache, [string]$Kind) {
    if (!(Test-Id $Name) -or !(Test-Sha256 $Digest)) { throw "invalid $Kind artifact identity" }
    if (!$Cache.ContainsKey($Name)) {
        $Cache[$Name] = Read-JsonArtifact (Join-Path $Directory $Name) -RecordKind $Kind
    }
    if ($Cache[$Name].hash -ne $Digest) { throw "artifact digest mismatch: $Name" }
    return $Cache[$Name].data
}

function Read-RunEvidence($Row, $Definition, [string]$Directory, [hashtable]$Cache) {
    $run = Read-HashedRecord $Directory $Row.raw_file $Row.raw_sha256 $Cache 'raw run'
    if ($run.schema -isnot [string] -or $run.schema -cne 'knhv-nested-performance-run-1' -or
        $run.status -isnot [string] -or @('pass', 'fail') -cnotcontains $run.status -or
        $run.metrics -isnot [array]) {
        throw "invalid raw run record: $($Row.run_id)"
    }
    foreach ($field in @('group', 'pair_id', 'block_id', 'boot_id', 'run_id')) {
        if ($run.$field -isnot [string] -or $run.$field -cne $Row.$field) {
            throw "raw run field $field mismatch: $($Row.run_id)"
        }
    }
    foreach ($field in @('environment_sha256', 'candidate_sha256', 'l1_sha256')) {
        if ($run.$field -isnot [string] -or $run.$field -ine $Row.$field) {
            throw "raw run field $field mismatch: $($Row.run_id)"
        }
    }
    $metrics = @{}
    foreach ($measurement in $run.metrics) {
        if (!(Test-Id $measurement.id) -or $metrics.ContainsKey($measurement.id)) {
            throw "invalid or duplicate raw measurement identity: $($Row.run_id)"
        }
        $metrics[$measurement.id] = $measurement
    }
    $metric = $metrics[$Row.metric]
    if ($null -eq $metric -or $metric.id -cne $Row.metric) {
        throw "expected one raw measurement for $($Row.metric): $($Row.run_id)"
    }
    if ($metric.unit -isnot [string] -or $metric.unit -cne $Definition.unit -or
        $metric.workload_sha256 -isnot [string] -or $metric.workload_sha256 -ine $Row.workload_sha256) {
        throw "raw measurement unit or workload mismatch: $($Row.run_id)"
    }
    $value = $null
    if ($run.status -ceq 'pass') {
        $value = Read-MeasurementValue $metric.value "invalid raw measurement: $($Row.run_id)"
    }
    return @{ status = $run.status; value = $value; record = $run }
}

function Test-ClockCounter($Value) {
    return ($Value -is [int] -or $Value -is [long]) -and $Value -ge 0
}

function Read-ClockPolicy($FrozenPlan) {
    $field = $FrozenPlan.PSObject.Properties['clock_policy']
    if ($null -eq $field -or $field.Value -isnot [pscustomobject]) {
        throw 'missing or invalid frozen clock policy'
    }
    $policy = $field.Value
    if (!(Test-Id $policy.reference_id) -or
        !(Test-Integer $policy.maximum_error_ppm 0) -or $policy.maximum_error_ppm -gt 1000000) {
        throw 'invalid frozen clock policy'
    }
    return [ordered]@{ reference_id = $policy.reference_id; maximum_error_ppm = $policy.maximum_error_ppm }
}

function Confirm-RunClock($Row, $Run, $Policy, [string]$Directory, [hashtable]$Cache) {
    $clock = Read-HashedRecord $Directory $Row.clock_file $Row.clock_sha256 $Cache 'clock evidence'
    if ($clock.schema -isnot [string] -or $clock.schema -cne 'knhv-nested-performance-clock-1' -or
        $clock.boot_id -isnot [string] -or $clock.boot_id -cne $Row.boot_id -or
        $clock.environment_sha256 -isnot [string] -or $clock.environment_sha256 -ine $Row.environment_sha256 -or
        $clock.reference_id -isnot [string] -or $clock.reference_id -cne $Policy.reference_id) {
        throw "clock evidence identity mismatch: $($Row.run_id)"
    }
    $frequency = $clock.qpc_frequency_hz
    if (!(Test-ClockCounter $frequency) -or $frequency -eq 0 -or
        !(Test-ClockCounter $Run.qpc_frequency_hz) -or $Run.qpc_frequency_hz -ne $frequency) {
        throw "QPC frequency mismatch or invalid frequency: $($Row.run_id)"
    }
    foreach ($field in @('qpc_start', 'qpc_end', 'reference_start_ns', 'reference_end_ns')) {
        if (!(Test-ClockCounter $clock.$field)) { throw "invalid clock counter $field" }
    }
    if ($clock.qpc_end -le $clock.qpc_start -or $clock.reference_end_ns -le $clock.reference_start_ns) {
        throw "clock counters are not strictly monotonic: $($Row.run_id)"
    }
    if (!(Test-ClockCounter $Run.qpc_start) -or !(Test-ClockCounter $Run.qpc_end) -or
        $Run.qpc_start -lt $clock.qpc_start -or $Run.qpc_end -gt $clock.qpc_end -or
        $Run.qpc_end -le $Run.qpc_start) {
        throw "run is outside its clock window: $($Row.run_id)"
    }
    $qpcElapsedNs = (([decimal]$clock.qpc_end - $clock.qpc_start) * 1000000000) / $frequency
    $referenceElapsedNs = [decimal]$clock.reference_end_ns - $clock.reference_start_ns
    # expressing the bound in nanoseconds preserves the inclusive ppm threshold
    $allowedNs = $referenceElapsedNs * ([decimal]$Policy.maximum_error_ppm / 1000000)
    if ([Math]::Abs($qpcElapsedNs - $referenceElapsedNs) -gt $allowedNs) {
        throw "clock error exceeds the frozen limit: $($Row.run_id)"
    }
    return $frequency
}

function Find-OverlappingRunWindows([hashtable]$WindowsByBoot, [hashtable]$DisputedRuns) {
    $reason = $null
    foreach ($bootId in @($WindowsByBoot.Keys | Sort-Object)) {
        $furthest = $null
        $ordered = $WindowsByBoot[$bootId].Values | Sort-Object -Property start, end, run_id
        foreach ($window in $ordered) {
            if ($null -ne $furthest -and $window.start -lt $furthest.end -and
                $window.run_id -cne $furthest.run_id) {
                $DisputedRuns[$furthest.run_id] = $true
                $DisputedRuns[$window.run_id] = $true
                if ($null -eq $reason) {
                    $reason = if ($window.start -eq $furthest.start -and $window.end -eq $furthest.end) {
                        "QPC interval reused by different runs on boot: $bootId"
                    } else { "QPC intervals overlap for different runs on boot: $bootId" }
                }
            }
            # retaining the furthest end also detects runs contained by an earlier window
            if ($null -eq $furthest -or $window.end -gt $furthest.end) { $furthest = $window }
        }
    }
    return $reason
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
}

function Confirm-RowIdentity($Row, $FrozenPlan, [hashtable]$Metrics) {
    foreach ($key in @('metric', 'pair_id', 'block_id', 'run_id', 'boot_id')) {
        if (!(Test-Id $Row.$key)) { throw "invalid observation field: $key" }
    }
    if (!$Metrics.ContainsKey($Row.metric) -or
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
}

function Read-RowMeasurement($Row) {
    if ($Row.status -isnot [string] -or @('pass', 'fail') -cnotcontains $Row.status) {
        throw "invalid normalized status: $($Row.run_id)"
    }
    if ($Row.status -ceq 'pass') {
        return Read-MeasurementValue $Row.value "invalid observation value: $($Row.run_id)"
    }
    return $null
}

function Add-CandidateFailure($Row, $Failures, [hashtable]$Recorded) {
    $key = "$($Row.metric)|$($Row.pair_id)|$($Row.run_id)"
    if ($Recorded.ContainsKey($key)) { return }
    $Recorded[$key] = $true
    $Failures.Add([ordered]@{ metric = $Row.metric; pair_id = $Row.pair_id; run_id = $Row.run_id })
}

function Add-Observations($Observations, $FrozenPlan, [hashtable]$Metrics,
                          [string]$Directory, $Failures, $ClockPolicy) {
    if ($Observations -isnot [array]) { throw 'observations must be an array' }
    $bootBlocks = @{}
    $pairBlocks = @{}
    $runLocations = @{}
    $artifactHashes = @{}
    $runEvidence = @{}
    $clockEvidence = @{}
    $bootFrequencies = @{}
    $windowsByBoot = @{}
    $rawDigestsByRun = @{}
    $evidenceRawDigests = @{}
    $evidenceClockBoots = @{}
    $pendingFailures = [Collections.Generic.List[object]]::new()
    $rawRuns = @{}
    $clockBoots = @{}
    $failureKeys = @{}
    $firstError = $null
    $clockConflict = $null
    $rawRunConflict = $null
    foreach ($row in $Observations) {
        try {
            Confirm-RowIdentity $row $FrozenPlan $Metrics
            if ($needsRunEvidence) {
                $raw = Read-RunEvidence $row $Metrics[$row.metric].definition $Directory $runEvidence
                # a conflicting record remains evidence of ambiguous identity even if its summary is invalid
                if (!$rawDigestsByRun.ContainsKey($row.run_id)) {
                    $rawDigestsByRun[$row.run_id] = $row.raw_sha256
                } elseif ($rawDigestsByRun[$row.run_id] -ne $row.raw_sha256) {
                    $rawDigestsByRun[$row.run_id] = $null
                    $rawRunConflict = "raw result digest differs for run: $($row.run_id)"
                }
            } else {
                $measurement = Read-RowMeasurement $row
                Confirm-Artifact $Directory $row.raw_file $row.raw_sha256 $artifactHashes
            }
            if ($RequireClockEvidence) {
                $frequency = Confirm-RunClock $row $raw.record $ClockPolicy $Directory $clockEvidence
                if ($bootFrequencies.ContainsKey($row.boot_id) -and $bootFrequencies[$row.boot_id] -ne $frequency) {
                    $bootFrequencies[$row.boot_id] = $null
                    throw "QPC frequency differs within one boot: $($row.boot_id)"
                }
                $bootFrequencies[$row.boot_id] = $frequency
                if (!$windowsByBoot.ContainsKey($row.boot_id)) {
                    $windowsByBoot[$row.boot_id] = [Collections.Generic.Dictionary[string,object]]::new(
                        [StringComparer]::Ordinal)
                }
                $windowKey = "$($row.run_id)|$($raw.record.qpc_start)|$($raw.record.qpc_end)"
                $windowsByBoot[$row.boot_id][$windowKey] = [pscustomobject]@{
                    run_id = $row.run_id; start = [long]$raw.record.qpc_start; end = [long]$raw.record.qpc_end
                }
            } else {
                Confirm-Artifact $Directory $row.clock_file $row.clock_sha256 $artifactHashes
            }
            if ($needsRunEvidence) {
                # bind clock claims before validating the summary so row order cannot hide conflicts
                $evidenceRawDigests[$row.raw_sha256] = $true
                $clockDigest = $row.clock_sha256
                if (!$evidenceClockBoots.ContainsKey($clockDigest)) {
                    $evidenceClockBoots[$clockDigest] = $row.boot_id
                } elseif ($evidenceClockBoots[$clockDigest] -ne $row.boot_id) {
                    $evidenceClockBoots[$clockDigest] = $null
                    $clockConflict = "clock record digest reused across boots: $clockDigest"
                }
                if ($row.group -ceq 'N1' -and $raw.status -ceq 'fail') {
                    $pendingFailures.Add($row)
                }
                $measurement = Read-RowMeasurement $row
                if ($raw.status -cne $row.status) { throw "raw run status mismatch: $($row.run_id)" }
                if ($raw.status -ceq 'pass' -and $raw.value -ne $measurement) {
                    throw "raw measurement differs from the normalized value: $($row.run_id)"
                }
            }
            Confirm-ArtifactOwnership $row $rawRuns $clockBoots

            if (($bootBlocks.ContainsKey($row.boot_id) -and $bootBlocks[$row.boot_id] -ne $row.block_id) -or
                ($pairBlocks.ContainsKey($row.pair_id) -and $pairBlocks[$row.pair_id] -ne $row.block_id)) {
                throw "boot or pair spans independent blocks: $($row.run_id)"
            }
            $runLocation = @($row.group, $row.pair_id, $row.boot_id,
                             $row.raw_sha256, $row.clock_sha256) -join '|'
            if ($runLocations.ContainsKey($row.run_id) -and $runLocations[$row.run_id] -ne $runLocation) {
                throw "run identity is reused: $($row.run_id)"
            }

            $pairs = $Metrics[$row.metric].pairs
            if (!$pairs.ContainsKey($row.pair_id)) { $pairs[$row.pair_id] = @{} }
            if ($pairs[$row.pair_id].ContainsKey($row.group)) {
                throw "duplicate observation: $($row.metric) $($row.pair_id) $($row.group)"
            }
            $pairs[$row.pair_id][$row.group] = @{
                status = $row.status; value = $measurement; block_id = $row.block_id
            }
            $bootBlocks[$row.boot_id] = $row.block_id
            $pairBlocks[$row.pair_id] = $row.block_id
            $runLocations[$row.run_id] = $runLocation
            $rawRuns[$row.raw_sha256] = $row.run_id
            $clockBoots[$row.clock_sha256] = $row.boot_id
            if (!$needsRunEvidence -and $row.group -ceq 'N1' -and $row.status -ceq 'fail') {
                Add-CandidateFailure $row $Failures $failureKeys
            }
        } catch {
            if (!$needsRunEvidence) { throw }
            # a bad observation blocks the comparison while other runs can still prove a failure
            if ($null -eq $firstError) { $firstError = $_ }
        }
    }
    $disputedRuns = @{}
    $overlap = Find-OverlappingRunWindows $windowsByBoot $disputedRuns
    if ($null -eq $clockConflict) { $clockConflict = $overlap }
    foreach ($row in $pendingFailures) {
        $validClock = !$RequireClockEvidence -or ($null -ne $bootFrequencies[$row.boot_id] -and
            !$disputedRuns.ContainsKey($row.run_id))
        if ($validClock -and
            $rawDigestsByRun[$row.run_id] -eq $row.raw_sha256 -and
            $evidenceClockBoots[$row.clock_sha256] -eq $row.boot_id -and
            !$evidenceRawDigests.ContainsKey($row.clock_sha256) -and
            !$evidenceClockBoots.ContainsKey($row.raw_sha256)) {
            Add-CandidateFailure $row $Failures $failureKeys
        }
    }
    if ($null -ne $clockConflict) { throw $clockConflict }
    if ($null -ne $rawRunConflict) { throw $rawRunConflict }
    if ($null -ne $firstError) { throw $firstError }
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
            $baseline = $pair[$Reference].value
            $difference = $pair.N1.value - $baseline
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
if ($RequireClockEvidence) {
    $report.scope = 'statistical-analysis-with-run-and-clock-records'
    $report.clock_policy = $null
} elseif ($RequireRunEvidence) {
    $report.scope = 'statistical-analysis-with-run-records'
}
$failures = [Collections.Generic.List[object]]::new()
try {
    . (Join-Path $PSScriptRoot 'EvidenceJson.ps1')
    $planFile = Read-JsonArtifact $Plan
    $sampleFile = Read-JsonArtifact $Samples
    $report.plan_sha256 = $planFile.hash
    $report.samples_sha256 = $sampleFile.hash
    $frozenPlan = $planFile.data
    $sampleSet = $sampleFile.data
    $metrics = Get-MetricIndex $frozenPlan
    $report.bootstrap_seed = $frozenPlan.bootstrap_seed
    $clockPolicy = $null
    if ($RequireClockEvidence) {
        $clockPolicy = Read-ClockPolicy $frozenPlan
        $report.clock_policy = $clockPolicy
    }
    if ($sampleSet.schema -isnot [string] -or
        $sampleSet.schema -cne 'knhv-nested-performance-samples-1' -or
        !(Test-Sha256 $sampleSet.plan_sha256) -or
        $sampleSet.plan_sha256 -ne $report.plan_sha256) {
        throw 'samples do not match the frozen plan digest'
    }
    Add-Observations $sampleSet.observations $frozenPlan $metrics $sampleFile.directory $failures $clockPolicy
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

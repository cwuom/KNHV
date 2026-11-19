[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [Parameter(Mandatory)][string]$ExpectedDriverSha256,
    [Parameter(Mandatory)][string]$ExpectedProbeSha256,
    [Parameter(Mandatory)][string]$ServiceName,
    [switch]$RequirePagingSelftests,
    [switch]$RequireResidentSelftests,
    [switch]$RequireVmxCapabilityObservation,
    [switch]$RequireResidentSessionLifecycle,
    [switch]$RequireVmcsPagePreparation,
    [string]$ExpectedDriverImagePath,
    [switch]$RequireSyntheticQuarantine,
    [string]$ExpectedDriverBinary
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$kdRecordPrefix = '^[ \t]*(?:[0-9]+:[ \t]*kd>[ \t]*(?:g[ \t]+)?)?\[KNHV\][ \t]+'
$sessionKeyFields = 'client=([1-9][0-9]{0,19})[ \t]+generation=([1-9][0-9]{0,9})'
$releaseSummaryFields = 'records=(0|[1-9][0-9]?)[ \t]+overflow=([01])'

function Read-CaptureArtifact([string]$Directory, [string]$Name) {
    $file = Get-Item -LiteralPath (Join-Path $Directory $Name)
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $file.Length -eq 0 -or $file.Length -gt 1MB) {
        throw "invalid capture artifact: $Name"
    }
    $bytes = [IO.File]::ReadAllBytes($file.FullName)
    if ($bytes.Length -eq 0 -or $bytes.Length -gt 1MB) {
        throw "invalid capture artifact size: $Name"
    }
    $sha256 = [Security.Cryptography.SHA256]::Create()
    try { $hash = [BitConverter]::ToString($sha256.ComputeHash($bytes)).Replace('-', '') }
    finally { $sha256.Dispose() }

    if ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) {
        $text = [Text.UnicodeEncoding]::new($false, $false, $true).GetString(
            $bytes, 2, $bytes.Length - 2)
    } else {
        $text = [Text.UTF8Encoding]::new($false, $true).GetString($bytes).TrimStart([char]0xFEFF)
    }
    if ($text.Contains([char]0)) { throw "invalid capture text: $Name" }
    return @{ text = $text; sha256 = $hash }
}

function Assert-ProbeLog([string]$Mode, [string[]]$Lines) {
    $passes = @($Lines -cmatch '^PASS  ')
    $summaries = @($Lines -clike 'Summary:*')
    $verdicts = @($Lines -clike 'VERDICT:*')
    if ($summaries.Count -ne 1 -or $verdicts.Count -ne 1 -or $Lines.Count -lt 2 -or
        $Lines[-1] -cne 'VERDICT: nested software contract passed.' -or
        $Lines[-2] -cne "Summary: $($passes.Count) passed, 0 failed") {
        throw "probe summary or verdict is incomplete: $Mode"
    }
    $required = @(
        'PASS  query nested capabilities'
        'PASS  nested VMX capability is advertised'
        'PASS  synthetic model is explicitly labeled'
        'PASS  query v2 nested capabilities'
        'PASS  synthetic driver reports nested runtime unavailable'
    )
    if ($Mode -eq 'caps') {
        if ($passes.Count -ne $required.Count) { throw 'caps log contains full-probe records' }
    } else {
        $required += @(
            'PASS  VMLAUNCH rejects software event length 16 with error 7'
            'PASS  VMLAUNCH status=0 action=1 error=0 flags=0x0 value=0x0'
            'PASS  release nested session'
        )
    }
    if ($Mode -eq 'v1') {
        $required += 'PASS  VMREAD original guest RIP'
        if ($passes -clike 'PASS  V2 reflection*') { throw 'V1 log contains V2 reflection' }
    }
    if ($Mode -eq 'v2') {
        $required += @(
            'PASS  V2 reflection commits EPT metadata'
            'PASS  VMREAD V2 guest RIP'
            'PASS  VMREAD V2 guest RSP'
            'PASS  VMREAD V2 guest RFLAGS'
            'PASS  VMREAD V2 guest interruptibility'
            'PASS  VMREAD V2 guest pending debug exceptions'
        )
        if ($passes -ccontains 'PASS  VMREAD original guest RIP') {
            throw 'V2 log contains the V1 guest RIP check'
        }
    }
    foreach ($marker in $required) {
        if ($passes -cnotcontains $marker) { throw "missing $Mode probe marker: $marker" }
    }
}

function Test-StoppedServiceSucceeded([string]$Text, [string]$Name) {
    $lines = @($Text -split '\r?\n' | ForEach-Object Trim)
    $expected = [ordered]@{
        SERVICE_NAME = [regex]::Escape($Name)
        TYPE = '1\s+KERNEL_DRIVER'
        STATE = '1\s+STOPPED'
    }
    foreach ($field in $expected.Keys) {
        $actual = @($lines -imatch "^$field\s*:")
        if ($actual.Count -ne 1 -or $actual[0] -inotmatch "^$field\s*:\s*$($expected[$field])$") {
            throw "unexpected final service field: $field"
        }
    }
    $succeeded = $true
    foreach ($field in @('WIN32_EXIT_CODE', 'SERVICE_EXIT_CODE')) {
        $actual = @($lines -imatch "^$field\s*:")
        $code = [uint32]0
        if ($actual.Count -ne 1 -or
            $actual[0] -inotmatch "^$field\s*:\s*([0-9]{1,10})(?:\s+\(0x([a-f0-9]{1,8})\))?$" -or
            ![uint32]::TryParse($Matches[1], [ref]$code) -or
            ($Matches.ContainsKey(2) -and [Convert]::ToUInt32($Matches[2], 16) -ne $code)) {
            throw "invalid final service exit code: $field"
        }
        $succeeded = $succeeded -and ($code -eq 0)
    }
    return $succeeded
}

function Read-KdSelftestRecord([string[]]$Lines, [string]$Name, [string]$Fields, [int]$BeforeIndex = -1) {
    $marker = $kdRecordPrefix + [regex]::Escape($Name)
    $candidates = @($Lines -cmatch ($marker + '(?=[: \t]|$)'))
    if ($candidates.Count -ne 1) {
        throw "expected one WinDbg self-test record: $Name"
    }
    $match = [regex]::Match($candidates[0], $marker + ':[ \t]*' + $Fields + '[ \t]*$')
    if (!$match.Success) { throw "invalid WinDbg self-test record: $Name" }
    # check uniqueness over the whole capture before checking its position
    if ($BeforeIndex -ge 0 -and [Array]::IndexOf($Lines, $candidates[0]) -ge $BeforeIndex) {
        throw "startup record follows device readiness: $Name"
    }
    return $match
}

function Get-FailedPagingSelftests([string[]]$Lines, [Collections.IDictionary]$VmxAddress, [int]$ReadyIndex) {
    $expectedLeaves = [ordered]@{
        'probe EPT resident readback' = '7'
        'probe guest paging' = '3'
        'probe combined walk' = '3'
    }
    $fields = 'status=0x([0-9a-fA-F]{8})[ \t]+tables=([0-9]+)[ \t]+leaves=([0-9]+)'
    foreach ($stage in $expectedLeaves.Keys) {
        $match = Read-KdSelftestRecord $Lines $stage $fields $ReadyIndex
        # the resident driver skips these walks when their address inputs are missing
        $addressUnavailable = $null -ne $VmxAddress -and (
            ($stage -eq 'probe EPT resident readback' -and $VmxAddress.physical_bits -eq 0) -or
            ($stage -eq 'probe combined walk' -and
                ($VmxAddress.physical_bits -eq 0 -or $VmxAddress.nx -eq 0)))
        if ($addressUnavailable -and $match.Groups[1].Value -ieq 'C00000BB' -and
            $match.Groups[2].Value -ceq '0' -and $match.Groups[3].Value -ceq '0') {
            continue
        }
        if ($match.Groups[1].Value -cne '00000000' -or $match.Groups[2].Value -cne '4' -or
            $match.Groups[3].Value -cne $expectedLeaves[$stage]) {
            $stage
        }
    }
}

function Read-KdAddressObservation([string[]]$Lines, [int]$ReadyIndex) {
    $fields = 'cpu=([0-9]{1,4})[ \t]+width=([0-9]{1,2})[ \t]+nx=([0-2])'
    $match = Read-KdSelftestRecord $Lines 'probe address observation' $fields $ReadyIndex
    $cpu = [int]$match.Groups[1].Value
    $width = [int]$match.Groups[2].Value
    # these limits match the driver's probe capability and EPT contracts
    if ($cpu -ge 4096 -or ($width -ne 0 -and ($width -lt 32 -or $width -gt 52))) {
        throw 'invalid CPU index or physical address width in WinDbg address observation'
    }
    return [ordered]@{ cpu = $cpu; physical_bits = $width; nx = [int]$match.Groups[3].Value }
}

function Read-KdVmxCapabilityObservation([string[]]$Lines, [Collections.IDictionary]$Address, [int]$ReadyIndex) {
    $fields = 'cpu=([0-9]{1,4})[ \t]+generation=([0-9]{1,20})[ \t]+' +
        'sample=0x([0-9a-fA-F]{2})[ \t]+timer=([01])[ \t]+shift=([0-9]{1,2})[ \t]+gaps=0x([0-9a-fA-F]{4})'
    $match = Read-KdSelftestRecord $Lines 'probe control observation' $fields $ReadyIndex
    $cpu = [int]$match.Groups[1].Value
    if ($cpu -ne $Address.cpu -or $match.Groups[2].Value -cne '1') {
        throw 'WinDbg VMX observation CPU or generation does not match the isolated capture'
    }
    $status = [Convert]::ToInt32($match.Groups[3].Value, 16)
    $timerPresent = $match.Groups[4].Value -ceq '1'
    $shift = [int]$match.Groups[5].Value
    $gaps = [Convert]::ToInt32($match.Groups[6].Value, 16)
    # these bounds follow the isolated driver status, timer and preflight contracts
    $knownGapMask = 0x7FFF
    if ($status -notin @(0x01, 0x02, 0x04, 0x10) -or $shift -gt 31 -or $gaps -gt $knownGapMask) {
        throw 'invalid WinDbg VMX control fields'
    }
    if ($status -eq 0x01) {
        # the collected sample cannot report missing sample or mismatched CPU tags
        $identityGapMask = 0x0203
        if ($gaps -band $identityGapMask) { throw 'inconsistent WinDbg VMX sample identity gaps' }
        $controlProfilePrerequisites = 0x01AC
        if (($gaps -band 0x2000) -and ($gaps -band $controlProfilePrerequisites)) {
            throw 'inconsistent WinDbg VMX control profile prerequisites'
        }
        $timerGapMask = 0x0060
        $timerGaps = $gaps -band $timerGapMask
        if ($timerGaps -eq $timerGapMask -or $timerPresent -ne ($timerGaps -eq 0) -or
            (!$timerPresent -and $shift -ne 0) -or ($timerPresent -and ($gaps -band 0x0004))) {
            throw 'inconsistent WinDbg timer capability fields'
        }
        $addressGaps = 0
        if ($Address.physical_bits -eq 0) { $addressGaps = $addressGaps -bor 0x0400 }
        if ($Address.nx -eq 0) { $addressGaps = $addressGaps -bor 0x0800 }
        if ($Address.nx -eq 1) { $addressGaps = $addressGaps -bor 0x1000 }
        if (($gaps -band 0x1C00) -ne $addressGaps) { throw 'inconsistent WinDbg address capability gaps' }
    } elseif ($timerPresent -or $shift -ne 0 -or $gaps -ne 0x0001) {
        throw 'inconsistent WinDbg fields for an unavailable VMX sample'
    }
    return [ordered]@{
        cpu = $cpu
        generation = [int]$match.Groups[2].Value
        sample_status = $status
        timer_present = $timerPresent
        rate_shift = $shift
        gaps = $gaps
    }
}

function Test-KdPayloadSelftest([string[]]$Lines, [int]$ReadyIndex) {
    $fields = 'status=0x([0-9a-fA-F]{8})[ \t]+bytes=([0-9]+)[ \t]+slots=([0-9]+)'
    $match = Read-KdSelftestRecord $Lines 'probe payload prepared' $fields $ReadyIndex
    return $match.Groups[1].Value -ceq '00000000' -and
           $match.Groups[2].Value -ceq '26' -and $match.Groups[3].Value -ceq '2'
}

function Read-ResidentSessionKey([Text.RegularExpressions.Match]$Match) {
    $client = [uint64]0
    $generation = [uint32]0
    if (!$Match.Success -or ![uint64]::TryParse($Match.Groups[1].Value, [ref]$client) -or
        ![uint32]::TryParse($Match.Groups[2].Value, [ref]$generation)) {
        throw 'invalid resident session record identity'
    }
    return "$client/$generation"
}

function Read-ProbeSessionKeys([hashtable]$Logs) {
    $sessions = @{}
    $clients = @{}
    $quarantined = $null
    $quarantinePattern = '^probe quarantine(?=[: \t]|$)'
    if ($RequireSyntheticQuarantine) {
        foreach ($name in @('caps', 'v1')) {
            $lines = @($Logs[$name] -split '\r?\n' | ForEach-Object Trim)
            if ($lines -cmatch $quarantinePattern) { throw 'quarantine record outside the V2 log' }
        }
    }
    foreach ($mode in @('v1', 'v2')) {
        $lines = @($Logs[$mode] -split '\r?\n' | ForEach-Object Trim)
        if (@($lines -ceq 'PASS  closing a file returns all session slots').Count -ne 1) {
            throw "missing $mode session slot check"
        }
        $counts = @(0, 0, 0)
        $first = @($null, $null, $null)
        foreach ($line in @($lines -cmatch '^probe session(?=[: \t]|$)')) {
            $match = [regex]::Match($line, '^probe session:[ \t]*' + $sessionKeyFields +
                '[ \t]+phase=([012])$')
            $key = Read-ResidentSessionKey $match
            $client = $match.Groups[1].Value
            if ($clients.ContainsKey($client)) { throw 'duplicate R3 session identity' }
            $phase = [int]$match.Groups[3].Value
            $clients[$client] = $true
            $sessions[$key] = if ($phase -eq 0) { 1 } else { 2 }
            if ($counts[$phase] -eq 0) { $first[$phase] = @{ key = $key; record = $line } }
            ++$counts[$phase]
        }
        if ($counts[0] -ne 1 -or $counts[1] -ne 4 -or $counts[2] -ne 4) {
            throw "incomplete $mode session phases"
        }
        if ($RequireSyntheticQuarantine -and $mode -ceq 'v2') {
            $records = @($lines -cmatch $quarantinePattern)
            if ($records.Count -ne 1) { throw 'expected one V2 quarantine record' }
            $match = [regex]::Match($records[0], '^probe quarantine:[ \t]*' + $sessionKeyFields + '$')
            $quarantined = Read-ResidentSessionKey $match
            if ($quarantined -cne $first[1].key) { throw 'quarantine record must match the first V2 cleanup session' }
            $index = [Array]::IndexOf($lines, $records[0])
            if ($index -le [Array]::IndexOf($lines, $first[1].record) -or
                $index -ge [Array]::IndexOf($lines, $first[2].record)) {
                throw 'quarantine record is outside the first V2 cleanup round'
            }
        }
    }
    return @{ release_paths = $sessions; quarantined = $quarantined }
}

function Read-KdSessionRecords([string[]]$Lines, [string]$Name, [string]$Fields, [int]$ReadyIndex) {
    $records = @{}
    $marker = $kdRecordPrefix + [regex]::Escape($Name)
    $candidatePattern = $marker + '(?=[: \t]|$)'
    $recordPattern = $marker + ':[ \t]*' + $sessionKeyFields +
        '[ \t]+' + $Fields + '[ \t]*$'
    for ($index = 0; $index -lt $Lines.Count; ++$index) {
        $line = $Lines[$index]
        if ($line -cnotmatch $candidatePattern) { continue }
        if ($Name -ceq 'probe session release' -and
            $line -cmatch ($marker + ' summary(?=[: \t]|$)')) { continue }
        if ($index -le $ReadyIndex) { throw "session record precedes device readiness: $Name" }
        $match = [regex]::Match($line, $recordPattern)
        $key = Read-ResidentSessionKey $match
        if ($records.ContainsKey($key)) { throw "duplicate WinDbg $Name identity" }
        $records[$key] = @{ line_index = $index; Groups = $match.Groups }
    }
    return $records
}

function Read-CancelledResidentSessions([hashtable]$Sessions, [hashtable]$Cancelled,
                                        [hashtable]$Releases, [int]$ReleaseStart) {
    $clientIds = [Collections.Generic.HashSet[string]]::new()
    foreach ($key in $Sessions.Keys) { [void]$clientIds.Add($key.Split('/')[0]) }
    $result = @{ discarded = 0; failures = @() }
    foreach ($key in $Cancelled.Keys) {
        $record = $Cancelled[$key]
        if (!$clientIds.Add($key.Split('/')[0])) { throw "cancelled session reuses a client identity: $key" }
        if ($record.line_index -ge $ReleaseStart) {
            throw "cancellation record follows the start of the release batch: $key"
        }
        if ($record.Groups[3].Value -eq '0') { continue }
        if (!$Releases.ContainsKey($key)) { throw "missing cancelled session discard receipt: $key" }
        $release = $Releases[$key]
        if ($release.Groups[4].Value -eq '0') {
            $result.failures += "cancelled session pool release failed: $key"
        } elseif ($release.Groups[3].Value -ne '4') {
            $result.failures += "unexpected cancelled session release path: $key"
        } else {
            ++$result.discarded
        }
    }
    return $result
}

function Read-ResidentSessionLifecycle([hashtable]$Sessions, [hashtable]$Prepared, [hashtable]$Cancelled,
                                       [string[]]$KdLines, [int]$ReadyIndex) {
    $releases = Read-KdSessionRecords $KdLines 'probe session release' 'source=([1-4])[ \t]+released=([01])' $ReadyIndex
    $summary = Read-KdSelftestRecord $KdLines 'probe session release summary' $releaseSummaryFields
    if ($summary.Groups[2].Value -ne '0') { throw 'resident session release log overflow' }
    if ([int]$summary.Groups[1].Value -ne $releases.Count -or $releases.Count -gt 32) {
        throw 'incomplete resident session release summary'
    }
    if ($prepared.Count -ne $sessions.Count) { throw 'incomplete resident session preparation records' }
    $summaryIndex = [Array]::IndexOf($KdLines, $summary.Value)
    $releaseStart = $summaryIndex
    # unload logs the release batch only after outstanding requests have drained
    foreach ($key in $releases.Keys) {
        $releaseIndex = $releases[$key].line_index
        if ($releaseIndex -ge $summaryIndex) { throw "release record follows the release summary: $key" }
        $releaseStart = [Math]::Min($releaseStart, $releaseIndex)
        $preparation = if ($Cancelled.ContainsKey($key)) { $Cancelled[$key] }
                       elseif ($Sessions.ContainsKey($key)) { $Prepared[$key] }
        if ($null -eq $preparation -or $preparation.Groups[3].Value -eq '0') {
            throw "unexpected resident session release identity: $key"
        }
    }
    $cancellations = Read-CancelledResidentSessions $Sessions $Cancelled $releases $releaseStart
    $result = [ordered]@{
        sessions = $Sessions.Count; prepared = 0; released = 0
        cancelled = $Cancelled.Count; discarded = $cancellations.discarded
        failures = $cancellations.failures
    }
    foreach ($key in $sessions.Keys) {
        if (!$prepared.ContainsKey($key)) { throw "missing resident session preparation identity: $key" }
        $preparation = $prepared[$key]
        if ($preparation.line_index -ge $releaseStart) {
            throw "preparation record follows the start of the release batch: $key"
        }
        if ($preparation.Groups[3].Value -eq '0') {
            $result.failures += "session preparation failed: $key"
            continue
        }
        ++$result.prepared
        if (!$releases.ContainsKey($key)) { throw "missing resident session release identity: $key" }
        $release = $releases[$key]
        if ($release.Groups[4].Value -eq '0') {
            $result.failures += "session pool release failed: $key"
            continue
        }
        ++$result.released
        if ([int]$release.Groups[3].Value -ne $sessions[$key]) {
            $result.failures += "unexpected session release path: $key"
        }
    }
    return $result
}

function Read-VmcsPageResult([string]$Status, [string]$Revision) {
    $statusHex = $Status.ToUpperInvariant()
    $revisionValue = [Convert]::ToUInt32($Revision, 16)
    $knownStatus = @('00000000', 'C000003E', 'C000009A', 'C00000BB', 'C0000184')
    if ($statusHex -cnotin $knownStatus -or $revisionValue -gt 0x7FFFFFFF -or
        (($statusHex -ceq '00000000') -ne ($revisionValue -ne 0))) {
        throw "inconsistent VMCS page result (status=0x$Status revision=0x$Revision)"
    }
    return [ordered]@{ status = "0x$statusHex"; revision = ('0x{0:X8}' -f $revisionValue) }
}

function Read-VmcsPagePreparation([hashtable]$Prepared, [hashtable]$Cancelled, [string[]]$KdLines, [int]$ReadyIndex) {
    $fields = 'status=0x([0-9a-fA-F]{8})[ \t]+revision=0x([0-9a-fA-F]{8})'
    $startup = Read-KdSelftestRecord $KdLines 'probe VMCS page prepared' $fields $ReadyIndex
    $startupIndex = [Array]::IndexOf($KdLines, $startup.Value)
    $recorded = Read-KdSessionRecords $KdLines 'probe session VMCS page' $fields $ReadyIndex
    foreach ($key in $Cancelled.Keys) {
        $cancellation = $Cancelled[$key]
        if (!$recorded.ContainsKey($key)) {
            if ($cancellation.Groups[3].Value -eq '1') { throw "missing cancelled session VMCS page record: $key" }
            continue
        }
        $match = $recorded[$key]
        if ($match.line_index -le $startupIndex -or $match.line_index -ge $cancellation.line_index) {
            throw "cancelled session VMCS page is outside the preparation window: $key"
        }
        [void](Read-VmcsPageResult $match.Groups[3].Value $match.Groups[4].Value)
        $recorded.Remove($key)
    }
    if ($recorded.Count -ne $Prepared.Count) { throw 'incomplete VMCS page session records' }
    $results = [ordered]@{ startup = Read-VmcsPageResult $startup.Groups[1].Value $startup.Groups[2].Value }
    foreach ($key in @($Prepared.Keys | Sort-Object)) {
        if (!$recorded.ContainsKey($key)) { throw "missing VMCS page session identity: $key" }
        $match = $recorded[$key]
        if ($match.line_index -le $startupIndex) { throw "session VMCS page precedes startup preparation: $key" }
        if ($match.line_index -ge $Prepared[$key].line_index) {
            throw "session VMCS page follows backing preparation: $key"
        }
        $results[$key] = Read-VmcsPageResult $match.Groups[3].Value $match.Groups[4].Value
    }
    $report = [ordered]@{ startup = $results.startup; sessions = [ordered]@{};
        prepared_sessions = 0; failures = @(); unavailable = @() }
    foreach ($key in $results.Keys) {
        $result = $results[$key]
        if ($key -cne 'startup') {
            $report.sessions[$key] = $result
            if ($result.status -ceq '0x00000000') { ++$report.prepared_sessions }
        }
        if ($result.status -ceq '0xC00000BB') {
            $report.unavailable += "VMCS page preparation unavailable for $key"
        } elseif ($result.status -cne '0x00000000') {
            $report.failures += "VMCS page preparation failed for $key ($($result.status))"
        }
    }
    return $report
}

function ConvertTo-IsolatedDriverImagePath([string]$Text) {
    $path = $Text.Trim()
    if ($path -cmatch '\A"([^"]+)"\z') { $path = $Matches[1] }
    if ($path.StartsWith('\??\', [StringComparison]::Ordinal) -or
        $path.StartsWith('\\?\', [StringComparison]::Ordinal)) {
        $path = $path.Substring(4)
    }
    if ($path -cnotmatch '\A[A-Za-z]:\\(?:[^<>:"/\\|?*\x00-\x1f]+\\)*(?i:KNHV-NestedTest\.sys)\z' -or
        $path -cmatch '[ .]\\') {
        throw 'an absolute drive-letter path to KNHV-NestedTest.sys is required'
    }
    return $path
}

function Read-ScmConfigField([string[]]$Lines, [string]$Field) {
    $prefix = '^[ \t]*' + $Field + '[ \t]*:'
    $actual = @($Lines -imatch $prefix)
    if ($actual.Count -ne 1) { throw "expected one service configuration field: $Field" }
    return ($actual[0] -ireplace $prefix, '').Trim()
}

function Read-LoadedDriverEvidence([string]$Config, [string[]]$KdLines, [string]$ExpectedPath, [int]$Start,
                                   [hashtable]$ExpectedPe) {
    $configLines = $Config -split '\r?\n'
    if ((Read-ScmConfigField $configLines 'SERVICE_NAME') -ine $ServiceName -or
        (Read-ScmConfigField $configLines 'TYPE') -inotmatch '\A1[ \t]+KERNEL_DRIVER\z') {
        throw 'SCM configuration does not identify the expected kernel service'
    }
    $configPath = ConvertTo-IsolatedDriverImagePath (Read-ScmConfigField $configLines 'BINARY_PATH_NAME')
    if (![string]::Equals($configPath, $ExpectedPath, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'SCM driver path does not match the expected candidate path'
    }

    $summary = Read-KdSelftestRecord $KdLines 'probe session release summary' $releaseSummaryFields
    $end = [Array]::IndexOf($KdLines, $summary.Value)
    if ($start -lt 0 -or $end -le $start) { throw 'WinDbg readiness and release summary are out of order' }

    $prompt = '^[ \t]*(?:[0-9]+:[ \t]*)?kd>[ \t]*'
    $query = $prompt + 'lmof[ \t]+m[ \t]+(?:KNHV\*|KNHV[-_]NestedTest)[ \t]*$'
    $address = '(?:[0-9a-f]{8,16}|[0-9a-f]{8}\x60[0-9a-f]{8})'
    $row = '^[ \t]*(' + $address + ')[ \t]+(' + $address + ')[ \t]+(KNHV[-_]NestedTest)[ \t]+(.+)$'
    $session = $kdRecordPrefix + 'probe session (?:backing|cancelled|VMCS page|release):'
    $queryCount = 0
    $reading = $false
    $sessionStart = $end
    $records = @(for ($i = $start + 1; $i -lt $end; ++$i) {
        $line = $KdLines[$i]
        if ($line -cmatch $session) {
            $sessionStart = $i
            break
        }
        if ($line -imatch $prompt) {
            $reading = $line -imatch $query
            if ($reading) { ++$queryCount }
        } elseif ($line -imatch '^[ \t]*Unloaded modules[ \t]*:') {
            $reading = $false
        } elseif ($reading -and $line -imatch $row) {
            @{
                start = [Convert]::ToUInt64($Matches[1].Replace([string][char]0x60, ''), 16)
                end = [Convert]::ToUInt64($Matches[2].Replace([string][char]0x60, ''), 16)
                module = $Matches[3]
                image_path = ConvertTo-IsolatedDriverImagePath $Matches[4]
                line_index = $i
            }
        }
    })
    if ($queryCount -ne 1) { throw 'expected one WinDbg loaded-module query between readiness and session activity' }
    if ($records.Count -ne 1) { throw 'expected one WinDbg loaded module record for KNHV-NestedTest' }
    $record = $records[0]
    if (![string]::Equals($record.image_path, $ExpectedPath, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'WinDbg loaded module path does not match the expected candidate path'
    }
    $loaded = [ordered]@{ module = $record.module; image_path = $record.image_path }
    if ($null -ne $ExpectedPe) {
        if ($record.start -eq 0 -or $record.end -le $record.start) {
            throw 'invalid WinDbg loaded module address range'
        }
        $moduleName = 'KNHV-NestedTest'
        $fields = Read-KdPeFields $KdLines ($record.line_index + 1) $sessionStart $moduleName
        Assert-KdPeIdentity $fields $record $ExpectedPe $moduleName
        $loaded.base_address = '0x{0:X16}' -f $record.start
        $loaded.end_address = '0x{0:X16}' -f $record.end
    }
    return $loaded
}

$report = [ordered]@{
    schema = 'knhv-isolated-probe-evidence-1'
    scope = 'isolated-software-contract'
    verdict = 'blocked'
    reason = ''
    capture_sha256 = $null
    log_sha256 = [ordered]@{}
}
$needsLoadedDriver = $PSBoundParameters.ContainsKey('ExpectedDriverImagePath')
$verifyLoadedPe = $PSBoundParameters.ContainsKey('ExpectedDriverBinary')
$needsSessionLifecycle = $RequireResidentSessionLifecycle -or $RequireVmcsPagePreparation -or
    $RequireSyntheticQuarantine -or $needsLoadedDriver
$needsResident = $RequireResidentSelftests -or $RequireVmxCapabilityObservation -or $needsSessionLifecycle
$needsWinDbg = $RequirePagingSelftests -or $needsResident
if ($needsResident) {
    $report.scope = 'isolated-software-contract-with-resident-selftests'
    $report.address_observation = $null
} elseif ($RequirePagingSelftests) {
    $report.scope = 'isolated-software-contract-with-paging-selftests'
}
if ($RequireVmxCapabilityObservation) {
    $report.scope = 'isolated-software-contract-with-vmx-capability-observation'
    $report.vmx_capability_observation = $null
}
if ($needsSessionLifecycle) {
    $report.scope = 'isolated-software-contract-with-resident-session-lifecycle'
    $report.resident_session_lifecycle = $null
}
if ($RequireVmcsPagePreparation) {
    $report.scope = 'isolated-software-contract-with-vmcs-page-preparation'
    $report.vmcs_page_preparation = $null
}
if ($needsLoadedDriver) { $report.loaded_driver = $null }
if ($verifyLoadedPe) { $report.archived_driver_pe = $null }
if ($RequireSyntheticQuarantine) { $report.synthetic_quarantine_session = $null }
try {
    $shaPattern = '\A[0-9a-fA-F]{64}\z'
    if ($ExpectedDriverSha256 -cnotmatch $shaPattern -or $ExpectedProbeSha256 -cnotmatch $shaPattern -or
        $ServiceName -cnotmatch '\A[A-Za-z0-9_.-]{1,128}\z') {
        throw 'invalid expected artifact or service identity'
    }
    if ($needsLoadedDriver) { $expectedPath = ConvertTo-IsolatedDriverImagePath $ExpectedDriverImagePath }
    $expectedPe = $null
    if ($verifyLoadedPe) {
        if (!$needsLoadedDriver) { throw 'ExpectedDriverBinary requires ExpectedDriverImagePath' }
        . (Join-Path $PSScriptRoot 'DriverImageEvidence.ps1')
        $expectedPe = Read-ArchivedDriverPe $ExpectedDriverBinary $ExpectedDriverSha256
        $report.archived_driver_pe = $expectedPe
    }
    $captureFile = Read-CaptureArtifact $EvidenceDirectory 'capture.json'
    $report.capture_sha256 = $captureFile.sha256
    . (Join-Path $PSScriptRoot 'EvidenceJson.ps1')
    Assert-UniqueJsonProperties $captureFile.text 'capture.json'
    $capture = ConvertFrom-Json -InputObject $captureFile.text
    if ($capture -isnot [pscustomobject] -or $capture.schema -cne 'knhv-isolated-probe-capture-1' -or
        $capture.service_name -isnot [string] -or $capture.service_name -ine $ServiceName -or
        $capture.driver_sha256 -isnot [string] -or $capture.driver_sha256 -ine $ExpectedDriverSha256 -or
        $capture.probe_sha256 -isnot [string] -or $capture.probe_sha256 -ine $ExpectedProbeSha256 -or
        $capture.log_sha256 -isnot [pscustomobject]) {
        throw 'capture does not match the expected candidate or service'
    }

    $files = [ordered]@{
        caps = 'caps.txt'
        v1 = 'nested-v1.txt'
        v2 = 'nested-v2.txt'
        service = 'service-stopped.txt'
    }
    if ($needsWinDbg) { $files.kd = 'windbg.txt' }
    if ($needsLoadedDriver) { $files.service_config = 'service-config.txt' }
    $logs = @{}
    foreach ($key in $files.Keys) {
        $log = Read-CaptureArtifact $EvidenceDirectory $files[$key]
        $digest = $capture.log_sha256.PSObject.Properties[$key]
        if ($null -eq $digest -or $digest.Value -isnot [string] -or $digest.Value -ine $log.sha256) {
            throw "capture log digest mismatch: $($files[$key])"
        }
        $logs[$key] = $log.text
        $report.log_sha256[$key] = $log.sha256
    }
    if ($needsWinDbg) { $kdLines = $logs.kd -split '\r?\n' }
    $readyIndex = -1
    if ($needsLoadedDriver) {
        $ready = Read-KdSelftestRecord $kdLines 'control device ready' 'nested=1'
        $readyIndex = [Array]::IndexOf($kdLines, $ready.Value)
        $report.loaded_driver = Read-LoadedDriverEvidence $logs.service_config $kdLines $expectedPath $readyIndex $expectedPe
    }
    $exitFields = @('caps_exit', 'v1_exit', 'v2_exit', 'stop_exit', 'service_query_exit')
    foreach ($key in $exitFields) {
        if ($capture.$key -isnot [int] -and $capture.$key -isnot [long]) {
            throw "capture exit code must be an integer: $key"
        }
    }
    foreach ($key in $exitFields) {
        if ($capture.$key -ne 0) {
            $report.verdict = 'fail'
            throw "capture operation failed: $key=$($capture.$key)"
        }
    }
    foreach ($key in @('caps', 'v1', 'v2')) {
        $lines = @($logs[$key] -split '\r?\n' | ForEach-Object Trim | Where-Object { $_ })
        if ($lines -cmatch '^FAIL\s' -or $lines -ccontains 'VERDICT: nested software contract did not pass.') {
            $report.verdict = 'fail'
            throw "probe reported failure: $key"
        }
        Assert-ProbeLog $key $lines
    }
    if (!(Test-StoppedServiceSucceeded $logs.service $ServiceName)) {
        $report.verdict = 'fail'
        throw 'stopped service reported a nonzero exit code'
    }
    $report.reason = 'capture logs match the expected isolated probe contract'
    if ($needsWinDbg) {
        $vmxAddress = $null
        if ($RequireVmxCapabilityObservation) {
            $vmxAddress = Read-KdAddressObservation $kdLines $readyIndex
            $report.address_observation = $vmxAddress
            $report.vmx_capability_observation = Read-KdVmxCapabilityObservation $kdLines $vmxAddress $readyIndex
        }
        $failedSelftests = @(Get-FailedPagingSelftests $kdLines $vmxAddress $readyIndex)
        if ($needsResident) {
            if (!$RequireVmxCapabilityObservation) {
                $report.address_observation = Read-KdAddressObservation $kdLines $readyIndex
            }
            if (!(Test-KdPayloadSelftest $kdLines $readyIndex)) {
                $failedSelftests += 'probe payload prepared'
            }
            if ($report.address_observation.nx -eq 1) {
                $failedSelftests += 'probe address observation (NX unsupported)'
            }
        }
        if ($failedSelftests.Count -ne 0) {
            $report.verdict = 'fail'
            throw "WinDbg self-test failed: $($failedSelftests -join ', ')"
        }
        $report.reason = 'capture logs match the isolated probe and paging self-tests'
        if ($RequireVmxCapabilityObservation) {
            $vmx = $report.vmx_capability_observation
            if ($vmx.sample_status -eq 0x10) {
                $report.verdict = 'fail'
                throw 'VT-x is unavailable in the sampled environment'
            }
            if ($vmx.sample_status -ne 0x01) {
                throw ('VMX capability sample was unavailable (status 0x{0:X2})' -f $vmx.sample_status)
            }
            # preserve explicit capability gaps even when a dependent observation is missing
            $unsupportedGapMask = 0x71BC
            if ($vmx.gaps -band $unsupportedGapMask) {
                $report.verdict = 'fail'
                throw ('VMX probe capability requirements were not met (gaps=0x{0:X4})' -f $vmx.gaps)
            }
            if ($vmx.gaps -ne 0) {
                throw ('VMX capability observation is incomplete (gaps=0x{0:X4})' -f $vmx.gaps)
            }
            $report.reason = 'capture logs match the isolated probe, resident self-tests and VMX capability observation'
        } elseif ($needsResident) {
            if ($report.address_observation.physical_bits -eq 0 -or
                $report.address_observation.nx -eq 0) {
                throw 'physical address width or NX was unavailable in WinDbg address observation'
            }
            $report.reason = 'capture logs match the isolated probe and resident self-tests'
        }
        if ($needsSessionLifecycle) {
            $sessionEvidence = Read-ProbeSessionKeys $logs
            $prepared = Read-KdSessionRecords $kdLines 'probe session backing' 'prepared=([01])' $readyIndex
            $cancelled = Read-KdSessionRecords $kdLines 'probe session cancelled' 'prepared=([01])' $readyIndex
            $lifecycle = Read-ResidentSessionLifecycle $sessionEvidence.release_paths $prepared $cancelled $kdLines $readyIndex
            $report.resident_session_lifecycle = $lifecycle
            if ($lifecycle.failures.Count -ne 0) {
                $report.verdict = 'fail'
                throw ($lifecycle.failures -join ', ')
            }
            $report.reason = 'capture matches the R3 sessions, resident preparations and pool releases'
            if ($RequireSyntheticQuarantine) {
                $report.synthetic_quarantine_session = $sessionEvidence.quarantined
                $report.reason = 'capture matches the quarantined V2 session and its cleanup release'
            }
        }
        if ($RequireVmcsPagePreparation) {
            $vmcsPages = Read-VmcsPagePreparation $prepared $cancelled $kdLines $readyIndex
            $report.vmcs_page_preparation = $vmcsPages
            if ($vmcsPages.failures.Count -ne 0) {
                $report.verdict = 'fail'
                throw ($vmcsPages.failures -join ', ')
            }
            if ($vmcsPages.unavailable.Count -ne 0) { throw ($vmcsPages.unavailable -join ', ') }
            $report.reason = 'capture matches the prepared startup and session VMCS pages and session releases'
        }
    }
    if ($needsLoadedDriver) { $report.reason += ' with the expected loaded driver path' }
    if ($verifyLoadedPe) { $report.reason += ' and matching resident PE fields' }
    $report.verdict = 'pass'
} catch {
    $report.reason = $_.Exception.Message
}
$report | ConvertTo-Json -Depth 4
exit (@{ pass = 0; fail = 1; blocked = 2 }[$report.verdict])

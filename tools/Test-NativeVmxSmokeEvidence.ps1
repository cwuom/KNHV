[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [Parameter(Mandatory)][string]$ExpectedDriverSha256,
    [Parameter(Mandatory)][string]$ExpectedProbeSha256,
    [Parameter(Mandatory)][string]$ServiceName,
    [Parameter(Mandatory)][ValidateRange(1, 4096)][int]$ExpectedProcessorCount,
    [string]$ExpectedDriverBinary
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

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

$shaPattern = '\A[0-9a-fA-F]{64}\z'
$kdPrefix = '^[ \t]*(?:[0-9]+:[ \t]*kd>[ \t]*(?:g[ \t]+)?)?\[KNHV\][ \t]+'
$kdPrompt = '^[ \t]*(?:[0-9]+:[ \t]*)?kd>[ \t]*'
$kdStartupFailure = '(?:Failed to start:|Start failure quarantined|Start timed out;)'
$kdFailureReason = 'WinDbg records a driver failure or quarantine'
$roundFiles = [ordered]@{
    start = 'start-{0}.txt'; probe = 'probe-{0}.txt'; stop = 'stop-{0}.txt'
    service = 'stopped-{0}.txt'; kd = 'windbg-{0}.txt'
}

function Confirm-CapturedArtifact([string]$Name, $Digest) {
    if ($Digest -isnot [string] -or $Digest -cnotmatch $shaPattern) {
        throw "invalid capture digest: $Name"
    }
    $artifact = Read-CaptureArtifact $EvidenceDirectory $Name
    if ($artifact.sha256 -ine $Digest) { throw "capture log digest mismatch: $Name" }
    return $artifact
}

function Read-ArchivedDriverPe([string]$Path, [string]$ExpectedHash) {
    $file = Get-Item -LiteralPath $Path
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'the archived driver must be a regular file'
    }
    # bind the digest and PE fields to the same open file
    $stream = $file.Open([IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    $reader = [IO.BinaryReader]::new($stream)
    try {
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $digest = [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '') }
        finally { $sha.Dispose() }
        if ($digest -ine $ExpectedHash) { throw 'archived driver SHA-256 does not match the expected digest' }

        $stream.Position = 0
        if ($stream.Length -lt 64 -or $reader.ReadUInt16() -ne 0x5a4d) {
            throw 'invalid DOS header in the archived driver'
        }
        $stream.Position = 0x3c
        $pe = [long]$reader.ReadUInt32()
        if ($pe -lt 64 -or $pe + 24 -gt $stream.Length) {
            throw 'invalid PE header offset in the archived driver'
        }
        $stream.Position = $pe
        if ($reader.ReadUInt32() -ne 0x4550 -or $reader.ReadUInt16() -ne 0x8664) {
            throw 'the archived driver must be an AMD64 PE image'
        }
        $stream.Position = $pe + 8
        $stamp = $reader.ReadUInt32()
        $stream.Position = $pe + 20
        $optionalSize = $reader.ReadUInt16()
        $optional = $pe + 24
        $stream.Position = $optional
        if ($optionalSize -lt 68 -or $optional + $optionalSize -gt $stream.Length -or
            $reader.ReadUInt16() -ne 0x20b) {
            throw 'invalid PE32+ optional header in the archived driver'
        }
        $stream.Position = $optional + 56
        $size = $reader.ReadUInt32()
        if ($size -eq 0) { throw 'the archived driver has an empty virtual image' }
        $stream.Position = $optional + 64
        return @{ time_date_stamp = $stamp; size_of_image = $size; checksum = $reader.ReadUInt32() }
    } finally {
        $reader.Dispose()
    }
}

function Get-ScmField([string]$Text, [string]$Field) {
    $prefix = '^[ \t]*' + $Field + '[ \t]*:'
    $actual = @(($Text -split '\r?\n') -imatch $prefix)
    if ($actual.Count -ne 1) { throw "expected one SCM field: $Field" }
    return ($actual[0] -ireplace $prefix, '').Trim()
}

function Assert-ScmIdentity([string]$Text) {
    if ((Get-ScmField $Text 'SERVICE_NAME') -ine $ServiceName -or
        (Get-ScmField $Text 'TYPE') -inotmatch '^1[ \t]+KERNEL_DRIVER$') {
        throw 'SCM record does not identify the expected kernel service'
    }
}

function Read-ScmExitCode([string]$Text, [string]$Field) {
    $value = Get-ScmField $Text $Field
    $code = [uint32]0
    if ($value -inotmatch '^([0-9]{1,10})(?:[ \t]+\(0x([0-9a-f]{1,8})\))?$' -or
        ![uint32]::TryParse($Matches[1], [ref]$code) -or
        ($Matches.ContainsKey(2) -and [Convert]::ToUInt32($Matches[2], 16) -ne $code)) {
        throw "invalid SCM exit field: $Field"
    }
    return $code
}

function ConvertTo-ImagePath([string]$Text) {
    $path = $Text.Trim()
    if ($path -cmatch '^"([^"]+)"$') { $path = $Matches[1] }
    if ($path.StartsWith('\??\') -or $path.StartsWith('\\?\')) { $path = $path.Substring(4) }
    $part = '[^<>:"/\\|?*\x00-\x1f]+'
    if ($path -inotmatch ('\A[A-Z]:\\(?:' + $part + '\\)*' + $part + '\.sys\z') -or
        $path -cmatch '[ .]\\') {
        throw 'an absolute driver image path is required'
    }
    return $path
}

function Read-ProbeCounters([string]$Text) {
    $lines = @($Text -split '\r?\n' | ForEach-Object Trim | Where-Object { $_ })
    $summary = "Summary: $ExpectedProcessorCount/$ExpectedProcessorCount logical processors PASS"
    $verdict = "VERDICT: every active logical processor answered from KNHV's VM-exit path."
    if ($lines.Count -lt 5 -or $lines[0] -cne 'KNHV VMX non-root self-test' -or
        $lines[1] -cne 'probe: private CPUID leaf -> VM-exit handler -> signed response' -or
        @($lines -clike 'Summary:*').Count -ne 1 -or @($lines -clike 'VERDICT:*').Count -ne 1 -or
        $lines[-2] -cne $summary -or $lines[-1] -cne $verdict) {
        throw 'probe summary or verdict is incomplete'
    }

    $processors = @{}
    $positions = @{}
    foreach ($line in ($lines -clike 'CPU *')) {
        if ($line -cnotmatch '^CPU ([0-9]{1,5}) \(group ([0-9]{1,5}):([0-9]{1,2})\): PASS vmexits=([0-9]{1,10})->([0-9]{1,10})$') {
            throw 'invalid native probe processor record'
        }
        $cpu = [int]$Matches[1]
        $group = [int]$Matches[2]
        $number = [int]$Matches[3]
        $first = [uint64]$Matches[4]
        $last = [uint64]$Matches[5]
        $position = "$group/$number"
        if ($cpu -ge $ExpectedProcessorCount -or $group -gt 65535 -or $number -ge 64 -or
            $last -gt [uint32]::MaxValue -or $last -lt $first + 3 -or
            $processors.ContainsKey($cpu) -or $positions.ContainsKey($position)) {
            throw 'invalid or duplicate processor coverage'
        }
        $processors[$cpu] = $last
        $positions[$position] = $true
    }
    if ($processors.Count -ne $ExpectedProcessorCount) { throw 'native probe does not cover the expected processors' }
    return $processors
}

function Find-KdRecord([string[]]$Lines, [string]$Marker, [string]$Suffix, [switch]$AllowMissing) {
    $pattern = $kdPrefix + [regex]::Escape($Marker)
    $indices = @(for ($i = 0; $i -lt $Lines.Count; ++$i) {
        if ($Lines[$i] -cmatch ($pattern + '(?=[ \t]|$)')) { $i }
    })
    if ($indices.Count -eq 0 -and $AllowMissing) { return $null }
    if ($indices.Count -ne 1 -or $Lines[$indices[0]] -cnotmatch ($pattern + $Suffix + '[ \t]*$')) {
        throw "expected one valid WinDbg record: $Marker"
    }
    return $indices[0]
}

function Read-KdLoadedModule([string[]]$Lines, [int]$Start, [int]$End, [string]$ImagePath) {
    $address = '(?:[0-9a-f]{8,16}|[0-9a-f]{8}\x60[0-9a-f]{8})'
    $pattern = "^[ \t]*($address)[ \t]+($address)[ \t]+KNHV[ \t]+(.+)$"
    $queries = [Collections.Generic.List[object]]::new()
    $loadedRows = $null
    $firstQuery = -1
    for ($i = $Start; $i -lt $End; ++$i) {
        if ($Lines[$i] -imatch $kdPrompt) {
            $loadedRows = $null
            if ($Lines[$i] -imatch ($kdPrompt + 'lmof[ \t]+m[ \t]+KNHV[ \t]*$')) {
                if ($firstQuery -lt 0) { $firstQuery = $i }
                $loadedRows = [Collections.Generic.List[object]]::new()
                $queries.Add($loadedRows)
            }
        } elseif ($Lines[$i] -imatch '^[ \t]*Unloaded modules[ \t]*:') {
            $loadedRows = $null
        } elseif ($null -ne $loadedRows -and $Lines[$i] -imatch $pattern) {
            $loadedRows.Add(@{
                start = [Convert]::ToUInt64($Matches[1].Replace([string][char]0x60, ''), 16)
                end = [Convert]::ToUInt64($Matches[2].Replace([string][char]0x60, ''), 16)
                path = ConvertTo-ImagePath $Matches[3]
            })
        }
    }
    if ($queries.Count -eq 0) { throw 'missing WinDbg loaded-module query output' }
    $mapping = $null
    foreach ($rows in $queries) {
        if ($rows.Count -ne 1) { throw 'expected one loaded KNHV row in each WinDbg query' }
        $row = $rows[0]
        if ($row.start -eq 0 -or $row.end -le $row.start) {
            throw 'invalid WinDbg loaded module address range'
        }
        if (![string]::Equals($row.path, $ImagePath, [StringComparison]::OrdinalIgnoreCase)) {
            throw 'WinDbg loaded module path does not match the SCM configuration'
        }
        if ($null -ne $mapping -and ($row.start -ne $mapping.start -or $row.end -ne $mapping.end)) {
            throw 'WinDbg queries disagree on the loaded module address range'
        }
        $mapping = $row
    }
    $mapping.first_query = $firstQuery
    return $mapping
}

function Read-KdPeFields([string[]]$Lines, [int]$Start, [int]$End) {
    $queryPattern = $kdPrompt + '!lmi[ \t]+KNHV[ \t]*$'
    $indices = @(for ($i = $Start; $i -lt $End; ++$i) {
        if ($Lines[$i] -imatch $queryPattern) { $i }
    })
    if ($indices.Count -ne 1) { throw 'expected one !lmi KNHV query after the loaded-module query' }
    $fields = @{}
    $heading = $null
    $fieldPattern = '^[ \t]*(Module|Base Address|Time Stamp|Size|CheckSum|Image Type)[ \t]*:[ \t]*(.*)$'
    for ($i = $indices[0] + 1; $i -lt $End; ++$i) {
        $line = $Lines[$i]
        if ($line -imatch $kdPrompt) { break }
        if ($line -imatch '^[ \t]*Loaded Module Info[ \t]*:') {
            if ($null -ne $heading) { throw 'multiple loaded module records in the !lmi output' }
            if ($line -inotmatch '^[ \t]*Loaded Module Info[ \t]*:[ \t]*\[([^\]]+)\][ \t]*$') {
                throw 'invalid !lmi heading for the loaded image'
            }
            $heading = $Matches[1]
        } elseif ($null -ne $heading -and $line -imatch $fieldPattern) {
            $field = $Matches[1]
            if ($fields.ContainsKey($field)) { throw "duplicate !lmi field: $field" }
            $fields[$field] = $Matches[2].Trim()
        }
    }
    if ($fields.Count -ne 6) { throw 'missing !lmi fields for the loaded image' }
    $fields.heading = $heading
    return $fields
}

function Assert-KdPeIdentity([hashtable]$Fields, [hashtable]$Mapping, [hashtable]$ExpectedPe) {
    $addressPattern = '\A(?:0x)?([0-9a-f]{1,16}|[0-9a-f]{8}\x60[0-9a-f]{8})\z'
    $memoryType = '\AMEMORY(?:[ \t]+-[ \t]+Image read successfully from loaded memory\.?)?\z'
    if ($Fields.Module -ine 'KNHV' -or $Fields.'Image Type' -inotmatch $memoryType) {
        throw 'the !lmi image header must be read from the loaded KNHV module in memory'
    }
    if ($Fields.heading -ine 'KNHV' -and
        ($Fields.heading -inotmatch $addressPattern -or
         [Convert]::ToUInt64($Matches[1].Replace([string][char]0x60, ''), 16) -ne $Mapping.start)) {
        throw 'WinDbg !lmi heading does not identify the loaded KNHV module'
    }
    $expectedFields = @{
        'Base Address' = $Mapping.start
        'Time Stamp' = $ExpectedPe.time_date_stamp
        Size = $ExpectedPe.size_of_image
        CheckSum = $ExpectedPe.checksum
    }
    $hexPatterns = @{
        'Base Address' = $addressPattern
        'Time Stamp' = '\A(?:0x)?([0-9a-f]{1,8})(?:[ \t]+.+)?\z'
        Size = '\A(?:0x)?([0-9a-f]{1,8})\z'
        CheckSum = '\A(?:0x)?([0-9a-f]{1,8})\z'
    }
    foreach ($name in @('Base Address', 'Time Stamp', 'Size', 'CheckSum')) {
        if ($Fields[$name] -inotmatch $hexPatterns[$name] -or
            [Convert]::ToUInt64($Matches[1].Replace([string][char]0x60, ''), 16) -ne $expectedFields[$name]) {
            throw "WinDbg !lmi $name does not match the candidate mapping or archived PE"
        }
    }
    if (([decimal]$Mapping.end - [decimal]$Mapping.start) -ne $ExpectedPe.size_of_image) {
        throw 'loaded module address range does not match the archived SizeOfImage'
    }
}

function Read-KdStopCoverage([string[]]$Lines, [int]$Start, [int]$End,
                             [hashtable]$ProbeCounters) {
    $processors = @{}
    $observedGrace = $false
    for ($i = $Start; $i -lt $End; ++$i) {
        if ($Lines[$i] -cmatch ($kdPrefix + 'CPU ([0-9]+) stop callback:(.*)$')) {
            $cpu = [int]0
            $record = $Matches[2]
            if (![int]::TryParse($Matches[1], [ref]$cpu) -or !$ProbeCounters.ContainsKey($cpu)) {
                throw 'unexpected processor in WinDbg stop callback'
            }
            $signedCount = [int]0
            if ($record -cnotmatch '^[ \t]+state=[0-9]+[ \t]+vmexits=(-?[0-9]{1,10})[ \t]*$' -or
                ![int]::TryParse($Matches[1], [ref]$signedCount)) {
                throw "invalid VM-exit count in CPU $cpu stop callback"
            }
            # WinDbg displays LONG while the probe displays the same bits as unsigned
            $count = [BitConverter]::ToUInt32([BitConverter]::GetBytes($signedCount), 0)
            $previous = if ($processors.ContainsKey($cpu)) { $processors[$cpu] } else { $ProbeCounters[$cpu] }
            if ($count -lt $previous) { throw "VM-exit count decreased in CPU $cpu stop callback" }
            $processors[$cpu] = $count
        }
        if ($Lines[$i] -cmatch ($kdPrefix + 'CPU ([0-9]{1,5}) late stop confirmed: generation=-?[0-9]+ executing_on_timeout=1[ \t]*$')) {
            $cpu = [int]$Matches[1]
            if (!$processors.ContainsKey($cpu)) { throw 'late stop lacks its processor callback' }
            $observedGrace = $true
        }
    }
    if ($processors.Count -ne $ProbeCounters.Count) { throw 'WinDbg stop callbacks lack full processor coverage' }
    return $observedGrace
}

function Read-KdRuntime([string[]]$Lines) {
    $fullCount = "$ExpectedProcessorCount/$ExpectedProcessorCount"
    $entry = Find-KdRecord $Lines 'Driver Entry.' ' contract=\S+'
    $runtime = Find-KdRecord $Lines 'all-core runtime contract passed:' (
        " launched=$fullCount first_exit=$fullCount total_vmexits=[0-9]+ total_resumes=[0-9]+")
    if ($entry -ge $runtime) { throw 'WinDbg entry and startup records are out of order' }
    return $runtime
}

function Assert-KdImageEvidence([string[]]$Lines, [int]$Start, [int]$End,
                                 [string]$ImagePath, [hashtable]$ExpectedPe) {
    $mapping = Read-KdLoadedModule $Lines $Start $End $ImagePath
    if ($null -ne $ExpectedPe) {
        $fields = Read-KdPeFields $Lines ($mapping.first_query + 1) $End
        Assert-KdPeIdentity $fields $mapping $ExpectedPe
    }
}

function Read-KdEvidence([string]$Text, [string]$ImagePath, [hashtable]$ProbeCounters,
                         [hashtable]$ExpectedPe) {
    $lines = $Text -split '\r?\n'
    $runtime = Read-KdRuntime $lines
    $unload = Find-KdRecord $lines 'Unloading...' ''
    $stopped = Find-KdRecord $lines 'Stopped.' ''
    if ($runtime -ge $unload -or $unload -ge $stopped) {
        throw 'WinDbg startup and shutdown records are out of order'
    }
    Assert-KdImageEvidence $lines ($runtime + 1) $unload $ImagePath $ExpectedPe
    return Read-KdStopCoverage $lines ($unload + 1) $stopped $ProbeCounters
}

function Read-RoundLogs($Round, $Result) {
    if ($Round.log_sha256 -isnot [pscustomobject]) { throw 'invalid round log digests' }
    $logs = @{}
    $logError = ''
    foreach ($role in $roundFiles.Keys) {
        $property = $Round.log_sha256.PSObject.Properties[$role]
        if ($null -eq $property) { continue }
        $name = $roundFiles[$role] -f $Round.id
        try {
            $artifact = Confirm-CapturedArtifact $name $property.Value
            $Result.log_sha256[$role] = $artifact.sha256
            $logs[$role] = $artifact.text
        } catch {
            if (!$logError) { $logError = $_.Exception.Message }
        }
    }
    return @{ logs = $logs; error = $logError }
}

function Find-RoundFailure($Round, [hashtable]$Logs) {
    if ($Round.exit_codes -is [pscustomobject]) {
        foreach ($role in @('start', 'probe', 'stop', 'service')) {
            $property = $Round.exit_codes.PSObject.Properties[$role]
            if ($Logs.ContainsKey($role) -and $null -ne $property -and
                ($property.Value -is [int] -or $property.Value -is [long]) -and
                $property.Value -ne 0) {
                return @{ phase = $role; reason = "$role command failed (exit $($property.Value))" }
            }
        }
    }
    foreach ($role in @('start', 'stop')) {
        if ($Logs.ContainsKey($role) -and $Logs[$role] -imatch '(?m)^[ \t]*\[SC\][ \t]+[^\r\n]+ FAILED\b') {
            return @{ phase = $role; reason = "SCM $role command reported failure" }
        }
    }
    if ($Logs.ContainsKey('probe') -and
        $Logs.probe -cmatch '(?m)^[ \t]*(?:CPU [0-9]+ \(group [0-9]+:[0-9]+\): FAIL\b|VERDICT: full-core VMX probe failed\.)') {
        return @{ phase = 'probe'; reason = 'native probe reported failure' }
    }
    if ($Logs.ContainsKey('kd')) {
        $pattern = '(?m)' + $kdPrefix +
            '(?:' + $kdStartupFailure +
            '|parked CPU quarantined|CPU [0-9]+ stop callback exception;)'
        $match = [regex]::Match($Logs.kd, $pattern)
        if ($match.Success) {
            return @{ phase = 'kd'; offset = $match.Index; reason = $kdFailureReason }
        }
    }
    if ($Logs.ContainsKey('service')) {
        Assert-ScmIdentity $Logs.service
        $win32 = Read-ScmExitCode $Logs.service 'WIN32_EXIT_CODE'
        $service = Read-ScmExitCode $Logs.service 'SERVICE_EXIT_CODE'
        if ($win32 -ne 0 -or $service -ne 0) {
            return @{ phase = 'service'; reason = 'SCM reports a nonzero service exit field' }
        }
    }
    return $null
}

function Confirm-FailedRoundIdentity([hashtable]$Logs, [hashtable]$Failure,
                                     [string]$ImagePath, [hashtable]$ExpectedPe) {
    $text = $Logs['kd']
    $hasRuntime = $text -cmatch ('(?m)' + $kdPrefix + 'all-core runtime contract passed:')
    if (!$hasRuntime -and $Failure.phase -ceq 'start') { return $Failure.reason }
    if (!$text) { throw 'WinDbg log is required to bind the post-start failure' }
    $lines = $text -split '\r?\n'
    $unload = Find-KdRecord $lines 'Unloading...' '' -AllowMissing
    $stopped = Find-KdRecord $lines 'Stopped.' '' -AllowMissing
    $end = $lines.Count
    # a failed round may end before either shutdown marker exists
    foreach ($index in @($unload, $stopped)) {
        if ($null -ne $index -and $index -lt $end) { $end = $index }
    }
    if (!$hasRuntime) {
        $startup = [regex]::Match($text, '(?m)' + $kdPrefix + $kdStartupFailure)
        if ($startup.Success) {
            $failureLine = ($text.Substring(0, $startup.Index) -split '\r?\n').Count - 1
            $entry = Find-KdRecord $lines 'Driver Entry.' ' contract=\S+'
            if ($entry -ge $failureLine) { throw 'WinDbg startup failure precedes Driver Entry' }
            if ($failureLine -ge $end) { throw 'WinDbg startup failure follows the shutdown boundary' }
            return $kdFailureReason
        }
    }

    $runtime = Read-KdRuntime $lines
    if ($runtime -ge $end) { throw 'WinDbg startup and shutdown records are out of order' }
    if ($Failure.ContainsKey('offset')) {
        $failureLine = ($text.Substring(0, $Failure.offset) -split '\r?\n').Count - 1
        if ($failureLine -le $runtime) { throw 'WinDbg failure precedes the confirmed startup record' }
        if ($null -ne $stopped -and $failureLine -ge $stopped) {
            throw 'WinDbg failure appears after Stopped. in the same capture'
        }
        $end = [Math]::Min($end, $failureLine)
    }
    Assert-KdImageEvidence $lines ($runtime + 1) $end $ImagePath $ExpectedPe
    return $Failure.reason
}

function Read-KdLaunchFailure([string]$Text) {
    if ($Text -cmatch ('(?m)' + $kdPrefix + 'all-core runtime contract passed:')) { return $null }
    $lines = $Text -split '\r?\n'
    try { $entry = Find-KdRecord $lines 'Driver Entry.' ' contract=\S+' -AllowMissing }
    catch { return $null }
    if ($null -eq $entry) { return $null }

    $startupFailure = $kdPrefix + $kdStartupFailure
    $shutdown = $kdPrefix + '(?:Unloading\.\.\.|Stopped\.)(?=[ \t]|$)'
    $stagedLaunch = $kdPrefix + 'CPU [^ \t]+ staged launch:'
    $header = $kdPrefix + 'CPU (?<cpu>[0-9]{1,5}) staged launch:' +
        ' status=0x(?<status>[0-9a-fA-F]{8}) state=(?<state>[0-9]{1,5})(?=[ \t]|$)'
    $detail = '^ stage=(?<stage>[0-9]{1,5}) check=(?<check>[0-9]{1,5})' +
        ' reject=(?<reject>[0-9]{1,5}) reject_arg0=0x(?<arg0>[0-9a-fA-F]{1,16})' +
        ' reject_arg1=0x(?<arg1>[0-9a-fA-F]{1,16}) vmexits=(?<exits>-?[0-9]{1,10})(?=[ \t]|$)'
    $diagnostic = $null
    for ($i = 0; $i -lt $lines.Count; ++$i) {
        $line = $lines[$i]
        if ($line -cmatch $startupFailure) { return $diagnostic }
        if ($line -cmatch $shutdown) { return $null }
        if ($i -le $entry -or $line -cnotmatch $stagedLaunch) { continue }
        if ($line -cnotmatch ($header + '(?<detail>.*)$')) { return $null }

        $status = $Matches.status.ToUpperInvariant()
        $state = [int]$Matches.state
        $cpu = [int]$Matches.cpu
        # use the launch loop's predicate because it can also log successful waits
        if ([Convert]::ToUInt32($status, 16) -lt 0x80000000L -and $state -eq 3) { continue }
        if ($null -ne $diagnostic -or $cpu -ge $ExpectedProcessorCount -or
            $Matches.detail -cnotmatch $detail) { return $null }
        $vmexits = 0
        if (![int]::TryParse($Matches.exits, [ref]$vmexits)) { return $null }

        $diagnostic = [ordered]@{
            line = $i + 1
            cpu = $cpu
            status = "0x$status"
            state = $state
            stage = [int]$Matches.stage
            check = [int]$Matches.check
            reject = [int]$Matches.reject
            reject_arg0 = '0x' + $Matches.arg0.ToUpperInvariant()
            reject_arg1 = '0x' + $Matches.arg1.ToUpperInvariant()
            vmexits = $vmexits
        }
    }
    return $null
}

function Assert-RoundServiceStates([hashtable]$Logs) {
    $states = [ordered]@{
        start = '^(?:2[ \t]+START_PENDING|4[ \t]+RUNNING)$'
        stop = '^(?:1[ \t]+STOPPED|3[ \t]+STOP_PENDING)$'
        service = '^1[ \t]+STOPPED$'
    }
    foreach ($role in $states.Keys) {
        Assert-ScmIdentity $Logs[$role]
        if ((Get-ScmField $Logs[$role] 'STATE') -inotmatch $states[$role]) {
            throw "unexpected SCM state for $role"
        }
    }
}

function Test-SmokeRound($Round, [string]$ImagePath, [Collections.Generic.HashSet[string]]$KdDigests,
                         [hashtable]$ExpectedPe) {
    $result = [ordered]@{
        id = $Round.id
        verdict = 'blocked'
        reason = ''
        processors = 0
        executing_stop_grace_observed = $false
        log_sha256 = [ordered]@{}
    }
    try {
        $data = Read-RoundLogs $Round $result
        $logs = $data.logs
        if ($logs.ContainsKey('kd') -and !$KdDigests.Add($result.log_sha256.kd)) {
            $logs.Remove('kd')
            $data.error = 'WinDbg log bytes are reused across rounds'
        }
        $failure = Find-RoundFailure $Round $logs
        if ($failure) {
            $reason = $failure.reason
            if ($null -ne $ExpectedPe) {
                try { $reason = Confirm-FailedRoundIdentity $logs $failure $ImagePath $ExpectedPe }
                catch { throw "$($failure.reason). Candidate identity unconfirmed. $($_.Exception.Message)" }
                if ($logs.ContainsKey('kd')) {
                    $diagnostic = Read-KdLaunchFailure $logs.kd
                    if ($null -ne $diagnostic) { $result.launch_failure = $diagnostic }
                }
            }
            $result.verdict = 'fail'
            throw $reason
        }
        if ($data.error) { throw $data.error }
        if ($Round.exit_codes -isnot [pscustomobject]) { throw 'invalid round command exit codes' }
        foreach ($role in $roundFiles.Keys) {
            if (!$logs.ContainsKey($role)) { throw "missing round log: $role" }
            if ($role -ne 'kd') {
                $property = $Round.exit_codes.PSObject.Properties[$role]
                if ($null -eq $property -or ($property.Value -isnot [int] -and $property.Value -isnot [long])) {
                    throw "missing or invalid command exit code: $role"
                }
            }
        }
        Assert-RoundServiceStates $logs
        $probeCounters = Read-ProbeCounters $logs.probe
        $result.executing_stop_grace_observed = Read-KdEvidence $logs.kd $ImagePath $probeCounters $ExpectedPe
        $result.processors = $ExpectedProcessorCount
        $result.verdict = 'pass'
        $result.reason = 'native startup, all-processor probe and shutdown records match'
    } catch {
        $result.reason = $_.Exception.Message
    }
    return $result
}

$report = [ordered]@{
    schema = 'knhv-native-vmx-smoke-evidence-1'
    scope = 'native-vmx-smoke'
    verdict = 'blocked'
    reason = ''
    capture_sha256 = $null
    service_config_sha256 = $null
    rounds = @()
}
$verifyLoadedPe = $PSBoundParameters.ContainsKey('ExpectedDriverBinary')
if ($verifyLoadedPe) {
    $report.scope = 'native-vmx-smoke-with-loaded-pe-fields'
    $report.archived_driver_pe = $null
}
try {
    if ($ExpectedDriverSha256 -cnotmatch $shaPattern -or $ExpectedProbeSha256 -cnotmatch $shaPattern -or
        $ServiceName -cnotmatch '\A[A-Za-z0-9_.-]{1,128}\z') {
        throw 'invalid expected candidate or service identity'
    }
    $expectedPe = $null
    if ($verifyLoadedPe) {
        $expectedPe = Read-ArchivedDriverPe $ExpectedDriverBinary $ExpectedDriverSha256
        $report.archived_driver_pe = $expectedPe
    }
    $manifest = Read-CaptureArtifact $EvidenceDirectory 'capture.json'
    $report.capture_sha256 = $manifest.sha256
    . (Join-Path $PSScriptRoot 'EvidenceJson.ps1')
    Assert-UniqueJsonProperties $manifest.text 'capture.json'
    $capture = ConvertFrom-Json -InputObject $manifest.text
    if ($capture -isnot [pscustomobject] -or $capture.schema -cne 'knhv-native-vmx-smoke-capture-1' -or
        $capture.service_name -isnot [string] -or $capture.service_name -ine $ServiceName -or
        $capture.driver_sha256 -isnot [string] -or $capture.driver_sha256 -ine $ExpectedDriverSha256 -or
        $capture.probe_sha256 -isnot [string] -or $capture.probe_sha256 -ine $ExpectedProbeSha256) {
        throw 'capture does not match the expected candidate or service'
    }
    if ($capture.rounds -isnot [array] -or $capture.rounds.Count -lt 1 -or $capture.rounds.Count -gt 2) {
        throw 'capture must contain one or two ordered rounds'
    }
    for ($i = 0; $i -lt $capture.rounds.Count; ++$i) {
        $id = $capture.rounds[$i].id
        if ($id -isnot [string] -or $id -cne ('{0:D2}' -f ($i + 1))) {
            throw 'capture round identifiers must be ordered 01, 02'
        }
    }
    $config = Confirm-CapturedArtifact 'service-config.txt' $capture.service_config_sha256
    $report.service_config_sha256 = $config.sha256
    Assert-ScmIdentity $config.text
    $imagePath = ConvertTo-ImagePath (Get-ScmField $config.text 'BINARY_PATH_NAME')
    $kdDigests = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $report.rounds = @(foreach ($round in $capture.rounds) {
        Test-SmokeRound $round $imagePath $kdDigests $expectedPe
    })
    $verdicts = @($report.rounds | ForEach-Object { $_.verdict })
    if ($verdicts -ccontains 'fail') {
        $report.verdict = 'fail'
        $report.reason = 'one or more native smoke rounds report failure'
    } elseif ($report.rounds.Count -eq 2 -and $verdicts -cnotcontains 'blocked') {
        $report.verdict = 'pass'
        $report.reason = 'two native smoke rounds match the expected candidate capture'
    } else {
        $report.reason = 'two complete native smoke rounds are required'
    }
} catch {
    $report.reason = $_.Exception.Message
}
$report | ConvertTo-Json -Depth 6
exit (@{ pass = 0; fail = 1; blocked = 2 }[$report.verdict])

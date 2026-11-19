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

function Read-KdPeFields([string[]]$Lines, [int]$Start, [int]$End, [string]$ModuleName) {
    $prompt = '^[ \t]*(?:[0-9]+:[ \t]*)?kd>[ \t]*'
    $modulePattern = [regex]::Escape($ModuleName).Replace('-', '[-_]')
    $queryPattern = $prompt + '!lmi[ \t]+' + $modulePattern + '[ \t]*$'
    $indices = @(for ($i = $Start; $i -lt $End; ++$i) {
        if ($Lines[$i] -imatch $queryPattern) { $i }
    })
    if ($indices.Count -ne 1) { throw "expected one !lmi $ModuleName query after the loaded-module query" }
    $fields = @{}
    $heading = $null
    $fieldPattern = '^[ \t]*(Module|Base Address|Time Stamp|Size|CheckSum|Image Type)[ \t]*:[ \t]*(.*)$'
    for ($i = $indices[0] + 1; $i -lt $End; ++$i) {
        $line = $Lines[$i]
        if ($line -imatch $prompt) { break }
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

function Assert-KdPeIdentity([hashtable]$Fields, [hashtable]$Mapping, [hashtable]$ExpectedPe,
                            [string]$ModuleName) {
    $modulePattern = '\A' + [regex]::Escape($ModuleName).Replace('-', '[-_]') + '\z'
    $addressPattern = '\A(?:0x)?([0-9a-f]{1,16}|[0-9a-f]{8}\x60[0-9a-f]{8})\z'
    $memoryType = '\AMEMORY(?:[ \t]+-[ \t]+Image read successfully from loaded memory\.?)?\z'
    if ($Fields.Module -inotmatch $modulePattern -or $Fields.'Image Type' -inotmatch $memoryType) {
        throw "the !lmi image header must be read from the loaded $ModuleName module in memory"
    }
    if ($Fields.heading -inotmatch $modulePattern -and
        ($Fields.heading -inotmatch $addressPattern -or
         [Convert]::ToUInt64($Matches[1].Replace([string][char]0x60, ''), 16) -ne $Mapping.start)) {
        throw "WinDbg !lmi heading does not identify the loaded $ModuleName module"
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

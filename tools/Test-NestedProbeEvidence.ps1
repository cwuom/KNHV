[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [Parameter(Mandatory)][string]$ExpectedDriverSha256,
    [Parameter(Mandatory)][string]$ExpectedProbeSha256,
    [Parameter(Mandatory)][string]$ServiceName,
    [switch]$RequirePagingSelftests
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

function Get-FailedPagingSelftests([string]$Text) {
    $lines = $Text -split '\r?\n'
    $expectedLeaves = [ordered]@{
        'probe EPT resident readback' = '7'
        'probe guest paging' = '3'
        'probe combined walk' = '3'
    }
    $prefix = '^[ \t]*(?:[0-9]+:[ \t]*kd>[ \t]*(?:g[ \t]+)?)?\[KNHV\][ \t]+'
    $fields = ':[ \t]*status=0x([0-9a-fA-F]{8})[ \t]+tables=([0-9]+)[ \t]+leaves=([0-9]+)[ \t]*$'
    foreach ($stage in $expectedLeaves.Keys) {
        $marker = $prefix + [regex]::Escape($stage)
        $candidates = @($lines -cmatch ($marker + '(?=[: \t]|$)'))
        if ($candidates.Count -ne 1) {
            throw "expected one WinDbg paging self-test record: $stage"
        }
        $match = [regex]::Match($candidates[0], $marker + $fields)
        if (!$match.Success) { throw "invalid WinDbg paging self-test record: $stage" }
        if ($match.Groups[1].Value -cne '00000000' -or $match.Groups[2].Value -cne '4' -or
            $match.Groups[3].Value -cne $expectedLeaves[$stage]) {
            $stage
        }
    }
}

$report = [ordered]@{
    schema = 'knhv-isolated-probe-evidence-1'
    scope = 'isolated-software-contract'
    verdict = 'blocked'
    reason = ''
    capture_sha256 = $null
    log_sha256 = [ordered]@{}
}
if ($RequirePagingSelftests) {
    $report.scope = 'isolated-software-contract-with-paging-selftests'
}
try {
    $shaPattern = '\A[0-9a-fA-F]{64}\z'
    if ($ExpectedDriverSha256 -cnotmatch $shaPattern -or $ExpectedProbeSha256 -cnotmatch $shaPattern -or
        $ServiceName -cnotmatch '\A[A-Za-z0-9_.-]{1,128}\z') {
        throw 'invalid expected artifact or service identity'
    }
    $captureFile = Read-CaptureArtifact $EvidenceDirectory 'capture.json'
    $report.capture_sha256 = $captureFile.sha256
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
    if ($RequirePagingSelftests) { $files.kd = 'windbg.txt' }
    $logs = @{}
    foreach ($key in $files.Keys) {
        $log = Read-CaptureArtifact $EvidenceDirectory $files[$key]
        if ($capture.log_sha256.$key -isnot [string] -or $capture.log_sha256.$key -ine $log.sha256) {
            throw "capture log digest mismatch: $($files[$key])"
        }
        $logs[$key] = $log.text
        $report.log_sha256[$key] = $log.sha256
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
    if ($RequirePagingSelftests) {
        $failedSelftests = @(Get-FailedPagingSelftests $logs.kd)
        if ($failedSelftests.Count -ne 0) {
            $report.verdict = 'fail'
            throw "WinDbg paging self-test failed: $($failedSelftests -join ', ')"
        }
        $report.reason = 'capture logs match the isolated probe and paging self-tests'
    }
    $report.verdict = 'pass'
} catch {
    $report.reason = $_.Exception.Message
}
$report | ConvertTo-Json -Depth 4
exit (@{ pass = 0; fail = 1; blocked = 2 }[$report.verdict])

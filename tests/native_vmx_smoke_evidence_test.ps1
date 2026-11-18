[CmdletBinding()]
param([Parameter(Mandatory)][string]$FixtureDirectory)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$tool = Join-Path (Split-Path -Parent $PSScriptRoot) 'tools/Test-NativeVmxSmokeEvidence.ps1'
$driverHash = 'a' * 64
$probeHash = 'b' * 64
$service = 'KNHVNativeFixture'
$processorCount = 28
$path = 'C:\VHD Tests\candidate\KNHV.sys'
$nl = [Environment]::NewLine
$pass = 0
$fail = 0
$fileNames = @{
    start = 'start-{0}.txt'; probe = 'probe-{0}.txt'; stop = 'stop-{0}.txt'
    service = 'stopped-{0}.txt'; kd = 'windbg-{0}.txt'
}
$probePass = "VERDICT: every active logical processor answered from KNHV's VM-exit path."
$scm = @("SERVICE_NAME: $service", '        TYPE : 1 KERNEL_DRIVER') -join $nl
$started = @($scm, '        STATE : 4 RUNNING') -join $nl
$pendingStop = @($scm, '        STATE : 3 STOP_PENDING') -join $nl
$stopped = @($scm, '        STATE : 1 STOPPED', '        WIN32_EXIT_CODE : 0 (0x0)',
             '        SERVICE_EXIT_CODE : 0 (0x0)') -join $nl

function New-Round([string]$Id) {
    $probe = @(
        'KNHV VMX non-root self-test'
        'probe: private CPUID leaf -> VM-exit handler -> signed response'
        'CPUID.1 hypervisor-present bit: 0 (not used for verdict)'
        for ($cpu = 0; $cpu -lt $processorCount; ++$cpu) {
            'CPU {0:D2} (group 0:{0}): PASS vmexits=4->7' -f $cpu
        }
        'Summary: 28/28 logical processors PASS'
        $probePass
    ) -join $nl
    $kd = @(
        "Opened log file 'windbg-$Id.txt'"
        '10: kd> g [KNHV] Driver Entry. contract=KNHV-FIXTURE'
        '[KNHV] all-core runtime contract passed: launched=28/28 first_exit=28/28 total_vmexits=84 total_resumes=84'
        '10: kd> lmof m KNHV'
        'start             end                 module name'
        ('fffff80010000000 fffff80010030000   KNHV   \??\' + $path)
        '[KNHV] Unloading...'
        for ($cpu = 0; $cpu -lt $processorCount; ++$cpu) {
            "[KNHV] CPU $cpu stop callback: state=3 vmexits=10"
        }
        '[KNHV] Stopped.'
    ) -join $nl
    return @{
        id = $Id
        logs = @{ start = $started; probe = $probe; stop = $pendingStop; service = $stopped; kd = $kd }
        exit_codes = @{ start = 0; probe = 0; stop = 0; service = 0 }
    }
}

function New-CandidatePeFixture([string]$File) {
    $bytes = [byte[]]::new(512)
    [BitConverter]::GetBytes([uint16]0x5a4d).CopyTo($bytes, 0)
    [BitConverter]::GetBytes([uint32]0x80).CopyTo($bytes, 0x3c)
    [BitConverter]::GetBytes([uint32]0x4550).CopyTo($bytes, 0x80)
    [BitConverter]::GetBytes([uint16]0x8664).CopyTo($bytes, 0x84)
    [BitConverter]::GetBytes([uint32]0x638f9f4e).CopyTo($bytes, 0x88)
    [BitConverter]::GetBytes([uint16]0xf0).CopyTo($bytes, 0x94)
    [BitConverter]::GetBytes([uint16]0x020b).CopyTo($bytes, 0x98)
    [BitConverter]::GetBytes([uint32]0x30000).CopyTo($bytes, 0xd0)
    [BitConverter]::GetBytes([uint32]0x123456).CopyTo($bytes, 0xd8)
    [IO.File]::WriteAllBytes($File, $bytes)
}

$lmiOutput = @(
    '10: kd> !lmi KNHV'
    'Loaded Module Info: [KNHV]'
    '         Module: KNHV'
    '   Base Address: fffff800`10000000'
    '     Image Name: KNHV.sys'
    '   Machine Type: 34404 (X64)'
    '     Time Stamp: 638f9f4e (reproducible build)'
    '           Size: 30000'
    '       CheckSum: 123456'
    '     Image Type: MEMORY - Image read successfully from loaded memory.'
    '    Symbol Type: DEFERRED'
) -join $nl

function Invoke-Case([string]$Name, [int]$Expected, [scriptblock]$Change = {},
                     [switch]$ExpectGrace, [switch]$VerifyLoadedImage,
                     [string]$ExpectedReason, [scriptblock]$ChangeCaptureJson,
                     [scriptblock]$CheckReport) {
    $dir = Join-Path $FixtureDirectory ([Guid]::NewGuid().ToString('N'))
    [void](New-Item -ItemType Directory -Path $dir -Force)
    $fixture = @{
        driver_sha256 = $driverHash
        expected_driver_sha256 = $driverHash
        config = $scm + $nl + '        BINARY_PATH_NAME : "' + $path + '"'
        rounds = @((New-Round '01'), (New-Round '02'))
        tamper = ''
    }
    if ($VerifyLoadedImage) {
        $fixture.driver_file = Join-Path $dir 'archive.sys'
        New-CandidatePeFixture $fixture.driver_file
        $fixture.driver_sha256 = (Get-FileHash -LiteralPath $fixture.driver_file).Hash
        $fixture.expected_driver_sha256 = $fixture.driver_sha256
        foreach ($round in $fixture.rounds) {
            $round.logs.kd = $round.logs.kd.Replace(
                '[KNHV] Unloading...', $lmiOutput + $nl + '[KNHV] Unloading...')
        }
    }
    [void](& $Change $fixture)
    $config = Join-Path $dir 'service-config.txt'
    Set-Content -LiteralPath $config -Value $fixture.config -Encoding Unicode
    $manifest = @{
        schema = 'knhv-native-vmx-smoke-capture-1'
        service_name = $service
        driver_sha256 = $fixture.driver_sha256
        probe_sha256 = $probeHash
        service_config_sha256 = (Get-FileHash -LiteralPath $config).Hash
        rounds = @(foreach ($round in $fixture.rounds) {
            $hashes = @{}
            foreach ($role in $round.logs.Keys) {
                $log = Join-Path $dir ($fileNames[$role] -f $round.id)
                Set-Content -LiteralPath $log -Value $round.logs[$role] -Encoding Unicode
                $hashes[$role] = (Get-FileHash -LiteralPath $log).Hash
            }
            @{ id = $round.id; exit_codes = $round.exit_codes; log_sha256 = $hashes }
        })
    }
    $manifestJson = ConvertTo-Json -InputObject $manifest -Depth 6
    if ($ChangeCaptureJson) { $manifestJson = & $ChangeCaptureJson $manifestJson }
    Set-Content -LiteralPath (Join-Path $dir 'capture.json') -Encoding UTF8 -Value $manifestJson
    if ($fixture.tamper) {
        Add-Content -LiteralPath (Join-Path $dir $fixture.tamper) -Value 'changed after capture' -Encoding Unicode
    }
    $argsForTool = @{
        EvidenceDirectory = $dir; ExpectedDriverSha256 = $fixture.expected_driver_sha256
        ExpectedProbeSha256 = $probeHash
        ServiceName = $service; ExpectedProcessorCount = $processorCount
    }
    $scope = 'native-vmx-smoke'
    if ($VerifyLoadedImage) {
        $argsForTool.ExpectedDriverBinary = $fixture.driver_file
        $scope = 'native-vmx-smoke-with-loaded-pe-fields'
    }
    try {
        $output = & $tool @argsForTool
        $code = $LASTEXITCODE
    } catch {
        ++$script:fail
        Write-Host "FAIL  $Name ($($_.Exception.Message))"
        return
    }
    $report = ConvertFrom-Json -InputObject ($output | Out-String)
    $verdict = @('pass', 'fail', 'blocked')[$Expected]
    $matches = $code -eq $Expected -and $report.verdict -ceq $verdict -and
        $report.scope -ceq $scope
    if ($matches -and $ExpectedReason) {
        $reasons = @($report.reason) + @($report.rounds | ForEach-Object { $_.reason })
        $matches = @($reasons -like $ExpectedReason).Count -gt 0
    }
    if ($matches -and $Expected -eq 0) {
        $matches = $report.rounds.Count -eq 2 -and $report.rounds[1].id -ceq '02' -and
            $report.rounds[0].processors -eq $processorCount -and
            $report.rounds[1].executing_stop_grace_observed -eq [bool]$ExpectGrace
    }
    if ($matches -and $CheckReport) { $matches = [bool](& $CheckReport $report) }
    if ($matches) {
        ++$script:pass
        Write-Host "PASS  $Name"
    } else {
        ++$script:fail
        Write-Host "FAIL  $Name (exit=$code, verdict=$($report.verdict), reason=$($report.reason))"
    }
}

Invoke-Case 'two distinct KD captures can share identical probe and SCM outputs' 0
Invoke-Case 'a same-CPU retry is allowed and the grace bit is observed' 0 {
    param($f)
    $line = '[KNHV] CPU 4 stop callback: state=3 vmexits=10'
    $new = @($line, $line, '[KNHV] CPU 4 late stop confirmed: generation=412 executing_on_timeout=1') -join $nl
    $f.rounds[1].logs.kd = $f.rounds[1].logs.kd.Replace($line, $new)
} -ExpectGrace
Invoke-Case 'a second use of the same KD bytes cannot count as another run' 2 {
    param($f)
    $f.rounds[1].logs.kd = $f.rounds[0].logs.kd
}
Invoke-Case 'one complete round is partial evidence' 2 {
    param($f)
    $f.rounds = @($f.rounds[0])
}
Invoke-Case 'a different final SYS digest cannot attest this candidate' 2 {
    param($f)
    $f.driver_sha256 = 'c' * 64
}
Invoke-Case 'a changed log cannot attest a round' 2 {
    param($f)
    $f.tamper = 'probe-02.txt'
}
Invoke-Case 'a duplicated logical processor cannot supply full coverage' 2 {
    param($f)
    $f.rounds[1].logs.probe = $f.rounds[1].logs.probe.Replace('CPU 27', 'CPU 26')
}
Invoke-Case 'a duplicated group position cannot supply full coverage' 2 {
    param($f)
    $f.rounds[1].logs.probe = $f.rounds[1].logs.probe.Replace('group 0:27', 'group 0:26')
}
Invoke-Case 'four probe calls require a counter increase of at least three' 2 {
    param($f)
    $f.rounds[1].logs.probe = $f.rounds[1].logs.probe.Replace('4->7', '4->6')
}
Invoke-Case 'a stop callback cannot precede the matching processor probe count' 2 {
    param($f)
    $f.rounds[1].logs.kd = $f.rounds[1].logs.kd.Replace(
        'CPU 7 stop callback: state=3 vmexits=10',
        'CPU 7 stop callback: state=3 vmexits=6')
}
Invoke-Case 'later retries cannot decrease a processor exit count' 2 {
    param($f)
    $first = '[KNHV] CPU 4 stop callback: state=3 vmexits=10'
    $second = '[KNHV] CPU 4 stop callback: state=3 vmexits=9'
    $f.rounds[1].logs.kd = $f.rounds[1].logs.kd.Replace(
        $first, @($first, $second) -join $nl)
}
Invoke-Case 'signed WinDbg count and unsigned probe count can agree' 0 {
    param($f)
    $f.rounds[1].logs.probe = $f.rounds[1].logs.probe.Replace(
        'CPU 07 (group 0:7): PASS vmexits=4->7',
        'CPU 07 (group 0:7): PASS vmexits=2147483645->2147483648')
    $f.rounds[1].logs.kd = $f.rounds[1].logs.kd.Replace(
        'CPU 7 stop callback: state=3 vmexits=10',
        'CPU 7 stop callback: state=3 vmexits=-2147483648')
}
Invoke-Case 'an out-of-range KD exit count cannot attest a stop callback' 2 {
    param($f)
    $f.rounds[1].logs.kd = $f.rounds[1].logs.kd.Replace(
        'CPU 7 stop callback: state=3 vmexits=10',
        'CPU 7 stop callback: state=3 vmexits=-2147483649')
}
Invoke-Case 'a possible 32-bit wrap does not establish the order of two logs' 2 {
    param($f)
    $f.rounds[1].logs.probe = $f.rounds[1].logs.probe.Replace(
        'CPU 07 (group 0:7): PASS vmexits=4->7',
        'CPU 07 (group 0:7): PASS vmexits=4294967292->4294967295')
    $f.rounds[1].logs.kd = $f.rounds[1].logs.kd.Replace(
        'CPU 7 stop callback: state=3 vmexits=10',
        'CPU 7 stop callback: state=3 vmexits=0')
}
Invoke-Case 'a single captured start failure still reports failure' 1 {
    param($f)
    $f.rounds = @(@{ id = '01'; exit_codes = @{ start = 5 };
                     logs = @{ start = '[SC] StartService FAILED 5:' } })
}
Invoke-Case 'a probe failure is retained despite zero recorded exit codes' 1 {
    param($f)
    $f.rounds[1].logs.probe = $f.rounds[1].logs.probe.Replace('PASS vmexits=4->7', 'FAIL affinity error=5')
}
Invoke-Case 'an explicit KD quarantine is a failure' 1 {
    param($f)
    $f.rounds[1].logs.kd += $nl + '[KNHV] parked CPU quarantined; driver image pinned'
}
Invoke-Case 'STOP_PENDING requires a final SCM record' 2 {
    param($f)
    $f.rounds[1].logs.service = $f.rounds[1].logs.service.Replace('1 STOPPED', '3 STOP_PENDING')
}
Invoke-Case 'a nonzero SCM exit field is a failure' 1 {
    param($f)
    $f.rounds[1].logs.service = $f.rounds[1].logs.service.Replace('0 (0x0)', '5 (0x5)')
}
Invoke-Case 'a loaded module path mismatch blocks evidence' 2 {
    param($f)
    $f.rounds[1].logs.kd = $f.rounds[1].logs.kd.Replace($path, 'C:\Other\KNHV.sys')
}
Invoke-Case 'a module path must follow a loaded-module query in the same run' 2 {
    param($f)
    $f.rounds[1].logs.kd = $f.rounds[1].logs.kd.Replace('10: kd> lmof m KNHV', '10: kd> lm m other')
}
Invoke-Case 'an unloaded module row cannot attest the candidate image' 2 {
    param($f)
    $row = 'fffff80010000000 fffff80010030000   KNHV   \??\' + $path
    $f.rounds[1].logs.kd = $f.rounds[1].logs.kd.Replace(
        $row, @('Unloaded modules:', $row) -join $nl)
}
Invoke-Case 'an old unloaded mapping leaves a valid loaded row intact' 0 {
    param($f)
    $row = 'fffff80010000000 fffff80010030000   KNHV   \??\' + $path
    $old = 'fffff80020000000 fffff80020030000   KNHV   C:\Older\KNHV.sys'
    $f.rounds[1].logs.kd = $f.rounds[1].logs.kd.Replace(
        $row, @($row, 'Unloaded modules:', $old) -join $nl)
}
Invoke-Case 'a query cannot contain two loaded rows for the candidate' 2 {
    param($f)
    $row = 'fffff80010000000 fffff80010030000   KNHV   \??\' + $path
    $f.rounds[1].logs.kd = $f.rounds[1].logs.kd.Replace(
        $row, @($row, $row) -join $nl)
}
Invoke-Case 'multiple queries can confirm the same loaded mapping' 0 {
    param($f)
    $row = 'fffff80010000000 fffff80010030000   KNHV   \??\' + $path
    $same = $row.Replace('fffff80010000000', 'fffff800`10000000').
        Replace('fffff80010030000', 'fffff800`10030000')
    $f.rounds[1].logs.kd = $f.rounds[1].logs.kd.Replace(
        $row, @($row, '10: kd> lmof m KNHV', $same) -join $nl)
}
Invoke-Case 'matching paths do not establish identity across conflicting mappings' 2 {
    param($f)
    $row = 'fffff80010000000 fffff80010030000   KNHV   \??\' + $path
    $other = 'fffff80020000000 fffff80020030000   KNHV   \??\' + $path
    $f.rounds[1].logs.kd = $f.rounds[1].logs.kd.Replace(
        $row, @($row, '10: kd> lmof m KNHV', $other) -join $nl)
}
Invoke-Case 'a reversed module address range cannot identify a loaded image' 2 {
    param($f)
    $f.rounds[1].logs.kd = $f.rounds[1].logs.kd.Replace(
        'fffff80010000000 fffff80010030000', 'fffff80010030000 fffff80010000000')
}
Invoke-Case 'SCM and WinDbg cannot establish an image path with relative segments' 2 {
    param($f)
    $relative = 'C:\VHD Tests\candidate\..\KNHV.sys'
    $f.config = $f.config.Replace($path, $relative)
    foreach ($round in $f.rounds) { $round.logs.kd = $round.logs.kd.Replace($path, $relative) }
}
Invoke-Case 'a different start service cannot attest a successful round' 2 {
    param($f)
    $f.rounds[1].logs.start = $f.rounds[1].logs.start.Replace($service, 'OtherService')
}
Invoke-Case 'a different stop service cannot attest a successful round' 2 {
    param($f)
    $f.rounds[1].logs.stop = $f.rounds[1].logs.stop.Replace($service, 'OtherService')
}
Invoke-Case 'a damaged KD copy cannot hide an independently bound startup failure' 1 {
    param($f)
    $f.rounds[0].exit_codes = @{ start = 5 }
    $f.rounds[0].logs = @{ start = '[SC] StartService FAILED 5:'; kd = 'partial WinDbg record' }
    $f.tamper = 'windbg-01.txt'
}
Invoke-Case 'unloading must precede the stop callbacks' 2 {
    param($f)
    $f.rounds[1].logs.kd = $f.rounds[1].logs.kd.Replace('[KNHV] Unloading...' + $nl, '').
        Replace('[KNHV] Stopped.', '[KNHV] Unloading...' + $nl + '[KNHV] Stopped.')
}
Invoke-Case 'a missing command exit code is incomplete evidence' 2 {
    param($f)
    $f.rounds[1].exit_codes.Remove('probe')
}
Invoke-Case 'a successful first round does not hide failure on restart' 1 {
    param($f)
    $f.rounds[1] = @{ id = '02'; exit_codes = @{ start = 31 };
                      logs = @{ start = '[SC] StartService FAILED 31:' } }
}

Invoke-Case 'both in-memory headers match the archived PE32+ image' 0 -VerifyLoadedImage
Invoke-Case 'a debugger heading can identify the loaded image by base address' 0 {
    param($f)
    $f.rounds[1].logs.kd = $f.rounds[1].logs.kd.Replace(
        'Loaded Module Info: [KNHV]', 'Loaded Module Info: [fffff80010000000]')
} -VerifyLoadedImage
Invoke-Case 'a heading for an unrelated module blocks the PE comparison' 2 {
    param($f)
    $f.rounds[1].logs.kd = $f.rounds[1].logs.kd.Replace(
        'Loaded Module Info: [KNHV]', 'Loaded Module Info: [Different]')
} -VerifyLoadedImage -ExpectedReason '*!lmi heading*'
Invoke-Case 'contradictory memory source text cannot attest the PE fields' 2 {
    param($f)
    $f.rounds[1].logs.kd = $f.rounds[1].logs.kd.Replace(
        'MEMORY - Image read successfully from loaded memory.',
        'MEMORY - Image read successfully from symbol server.')
} -VerifyLoadedImage -ExpectedReason '*memory*'
Invoke-Case 'path evidence alone cannot satisfy the loaded PE mode' 2 {
    param($f)
    $f.rounds[1].logs.kd = $f.rounds[1].logs.kd.Replace($lmiOutput + $nl, '')
} -VerifyLoadedImage -ExpectedReason '*one !lmi KNHV query*'
Invoke-Case 'a header read from a symbol source cannot attest live memory' 2 {
    param($f)
    $f.rounds[1].logs.kd = $f.rounds[1].logs.kd.Replace(
        'MEMORY - Image read successfully from loaded memory.',
        'DBG - Image read successfully from symbol server.')
} -VerifyLoadedImage -ExpectedReason '*memory*'
Invoke-Case 'an unreadable loaded header cannot pass' 2 {
    param($f)
    $f.rounds[1].logs.kd = $f.rounds[1].logs.kd.Replace(
        $lmiOutput, @('10: kd> !lmi KNHV', 'Could not read image header') -join $nl)
} -VerifyLoadedImage -ExpectedReason '*!lmi fields*'
Invoke-Case 'headers must describe the same loaded mapping' 2 {
    param($f)
    $f.rounds[1].logs.kd = $f.rounds[1].logs.kd.Replace(
        'Base Address: fffff800`10000000', 'Base Address: fffff800`20000000')
} -VerifyLoadedImage -ExpectedReason '*base address*'
Invoke-Case 'a different COFF stamp rejects a same-path candidate' 2 {
    param($f)
    $f.rounds[1].logs.kd = $f.rounds[1].logs.kd.Replace('Time Stamp: 638f9f4e', 'Time Stamp: 638f9f4f')
} -VerifyLoadedImage -ExpectedReason '*Time Stamp*'
Invoke-Case 'the observed virtual size must agree with the archive' 2 {
    param($f)
    $f.rounds[1].logs.kd = $f.rounds[1].logs.kd.Replace('Size: 30000', 'Size: 31000')
} -VerifyLoadedImage -ExpectedReason '*Size*'
Invoke-Case 'the debugger mapping extent must match SizeOfImage' 2 {
    param($f)
    $f.rounds[1].logs.kd = $f.rounds[1].logs.kd.Replace(
        'fffff80010030000   KNHV', 'fffff80010030001   KNHV')
} -VerifyLoadedImage -ExpectedReason '*address range*SizeOfImage*'
Invoke-Case 'a different checksum rejects a same-path candidate' 2 {
    param($f)
    $f.rounds[1].logs.kd = $f.rounds[1].logs.kd.Replace('CheckSum: 123456', 'CheckSum: 123457')
} -VerifyLoadedImage -ExpectedReason '*CheckSum*'
Invoke-Case 'a repeated PE field is ambiguous even when the copies agree' 2 {
    param($f)
    $field = '       CheckSum: 123456'
    $f.rounds[1].logs.kd = $f.rounds[1].logs.kd.Replace($field, @($field, $field) -join $nl)
} -VerifyLoadedImage -ExpectedReason '*duplicate !lmi field*'
Invoke-Case 'the archived binary itself must match the independent digest' 2 {
    param($f)
    Add-Content -LiteralPath $f.driver_file -Value 'changed archive' -Encoding ASCII
} -VerifyLoadedImage -ExpectedReason '*archived driver SHA-256*'
Invoke-Case 'a matching digest does not make a truncated PE header readable' 2 {
    param($f)
    $bytes = [IO.File]::ReadAllBytes($f.driver_file)
    [IO.File]::WriteAllBytes($f.driver_file, [byte[]]$bytes[0..155])
    $f.driver_sha256 = (Get-FileHash -LiteralPath $f.driver_file).Hash
    $f.expected_driver_sha256 = $f.driver_sha256
} -VerifyLoadedImage -ExpectedReason '*invalid PE32+ optional header*'
Invoke-Case 'a recorded startup failure stays visible without a loaded image' 1 {
    param($f)
    $f.rounds = @(@{ id = '01'; exit_codes = @{ start = 5 };
                     logs = @{ start = '[SC] StartService FAILED 5:' } })
} -VerifyLoadedImage -ExpectedReason '*start command failed*'
Invoke-Case 'probe failure in a different loaded image is unbound' 2 {
    param($f)
    $f.rounds[1].exit_codes.probe = 1
    $f.rounds[1].logs.kd = $f.rounds[1].logs.kd.Replace(
        'Time Stamp: 638f9f4e', 'Time Stamp: 638f9f4f')
} -VerifyLoadedImage -ExpectedReason '*probe command failed*Time Stamp*'
Invoke-Case 'stop failure without loaded PE fields cannot be attributed' 2 {
    param($f)
    $f.rounds[1].exit_codes.stop = 5
    $f.rounds[1].logs.kd = $f.rounds[1].logs.kd.Replace($lmiOutput + $nl, '')
} -VerifyLoadedImage -ExpectedReason '*stop command failed*one !lmi KNHV query*'
Invoke-Case 'a matching loaded image attests a probe failure before shutdown' 1 {
    param($f)
    $round = $f.rounds[1]
    $round.exit_codes.probe = 1
    $round.logs.kd = $round.logs.kd.Substring(0, $round.logs.kd.IndexOf('[KNHV] Unloading...'))
    $round.logs.Remove('stop')
    $round.logs.Remove('service')
} -VerifyLoadedImage -ExpectedReason '*probe command failed*'
Invoke-Case 'a probe failure with a changed KD log cannot attest this candidate' 2 {
    param($f)
    $f.rounds[1].exit_codes.probe = 1
    $f.tamper = 'windbg-02.txt'
} -VerifyLoadedImage -ExpectedReason '*probe command failed*WinDbg log*'
Invoke-Case 'a KD startup failure bound to Driver Entry needs no loaded header' 1 {
    param($f)
    $f.rounds = @(@{ id = '01'; exit_codes = @{}; logs = @{ kd = @(
        '10: kd> g [KNHV] Driver Entry. contract=KNHV-FIXTURE'
        '[KNHV] Failed to start: status=0xC0000001'
    ) -join $nl } })
} -VerifyLoadedImage -ExpectedReason '*WinDbg records a driver failure*'
Invoke-Case 'a KD startup failure preceding Driver Entry is unbound' 2 {
    param($f)
    $f.rounds = @(@{ id = '01'; exit_codes = @{}; logs = @{ kd = @(
        '[KNHV] Failed to start: status=0xC0000001'
        '10: kd> g [KNHV] Driver Entry. contract=KNHV-FIXTURE'
    ) -join $nl } })
} -VerifyLoadedImage -ExpectedReason '*WinDbg records a driver failure*Driver Entry*'
Invoke-Case 'a start error alongside a running image still needs its PE evidence' 2 {
    param($f)
    $f.rounds[1].exit_codes.start = 1056
    $f.rounds[1].logs.kd = $f.rounds[1].logs.kd.Replace(
        'CheckSum: 123456', 'CheckSum: 123457')
} -VerifyLoadedImage -ExpectedReason '*start command failed*CheckSum*'
Invoke-Case 'a terminal marker excludes queries recorded after shutdown' 2 {
    param($f)
    $f.rounds[1].exit_codes.probe = 1
    $f.rounds[1].logs.kd = $f.rounds[1].logs.kd.Replace('[KNHV] Stopped.', '').
        Replace('[KNHV] Unloading...', '').
        Replace('10: kd> lmof m KNHV', '[KNHV] Stopped.' + $nl + '10: kd> lmof m KNHV')
} -VerifyLoadedImage -ExpectedReason '*probe command failed*missing WinDbg loaded-module*'
Invoke-Case 'an earlier debugger failure cannot be paired with later startup evidence' 2 {
    param($f)
    $round = $f.rounds[1]
    $round.logs.kd = '[KNHV] CPU 7 stop callback exception; abandoned' + $nl + $round.logs.kd
} -VerifyLoadedImage -ExpectedReason '*WinDbg records a driver failure*precedes*startup*'
Invoke-Case 'a bound stop exception stays a failure without a Stopped record' 1 {
    param($f)
    $round = $f.rounds[1]
    $round.logs.kd = $round.logs.kd.Replace(
        '[KNHV] Stopped.', '[KNHV] CPU 7 stop callback exception; abandoned')
} -VerifyLoadedImage -ExpectedReason '*WinDbg records a driver failure*'
Invoke-Case 'a stop exception after Stopped does not belong to the loaded image' 2 {
    param($f)
    $f.rounds[1].logs.kd += $nl + '10: kd> g [KNHV] CPU 7 stop callback exception; abandoned'
} -VerifyLoadedImage -ExpectedReason '*WinDbg records a driver failure*after Stopped*'
Invoke-Case 'a quarantine after Stopped without Unloading is also unbound' 2 {
    param($f)
    $round = $f.rounds[1]
    $round.logs.kd = $round.logs.kd.Replace('[KNHV] Unloading...' + $nl, '')
    $round.logs.kd += $nl + '[KNHV] parked CPU quarantined; driver image pinned'
} -VerifyLoadedImage -ExpectedReason '*WinDbg records a driver failure*after Stopped*'
Invoke-Case 'a later probe exit does not hide the bound startup failure' 1 {
    param($f)
    $f.rounds = @(@{ id = '01'; exit_codes = @{ start = 0; probe = 1 }; logs = @{
        start = $started
        probe = 'VERDICT: full-core VMX probe failed.'
        kd = @(
            '[KNHV] Driver Entry. contract=KNHV-FIXTURE'
            '[KNHV] Start failure quarantined; driver image pinned'
        ) -join $nl
    } })
} -VerifyLoadedImage -ExpectedReason '*WinDbg records a driver failure*'
Invoke-Case 'a generic quarantine warning does not hide a later explicit startup failure' 1 {
    param($f)
    $f.rounds = @(@{ id = '01'; exit_codes = @{}; logs = @{ kd = @(
        '[KNHV] Driver Entry. contract=KNHV-FIXTURE'
        '[KNHV] parked CPU quarantined; driver image pinned'
        '[KNHV] Failed to start: 0xC0000001'
    ) -join $nl } })
} -VerifyLoadedImage -ExpectedReason '*WinDbg records a driver failure*'
Invoke-Case 'a startup error after the terminal record cannot bind to the old entry' 2 {
    param($f)
    $f.rounds = @(@{ id = '01'; exit_codes = @{}; logs = @{ kd = @(
        '[KNHV] Driver Entry. contract=KNHV-FIXTURE'
        '[KNHV] Stopped.'
        '[KNHV] Failed to start: 0xC0000001'
    ) -join $nl } })
} -VerifyLoadedImage -ExpectedReason '*WinDbg records a driver failure*shutdown boundary*'

$launchEntry = '10: kd> g [KNHV] Driver Entry. contract=KNHV-FIXTURE'
$launchFailure = '[KNHV] Failed to start: 0xC0000001'
$launchDetail = '[KNHV] CPU 24 staged launch: status=0xC0000001 state=5 stage=1 check=4 reject=0 reject_arg0=0x0 reject_arg1=0x0 vmexits=0'
$noLaunchFailure = { param($report) $null -eq $report.rounds[0].PSObject.Properties['launch_failure'] }

Invoke-Case 'startup diagnostics use the failing CPU and accept a clipped optional tail' 1 {
    param($f)
    $success = '[KNHV] CPU 23 staged launch: status=0x40000000 state=3 stage=3 check=4 reject=0 reject_arg0=0x0 reject_arg1=0x0 vmexits=5'
    $f.rounds = @(@{ id = '01'; exit_codes = @{}; logs = @{
        kd = @($launchEntry, $success, $launchDetail, $launchFailure) -join $nl
    } })
} -VerifyLoadedImage -CheckReport {
    param($report)
    if ($null -eq $report.rounds[0].PSObject.Properties['launch_failure']) { return $false }
    $record = $report.rounds[0].launch_failure
    $record.line -eq 3 -and $record.cpu -eq 24 -and $record.status -ceq '0xC0000001' -and
        $record.state -eq 5 -and $record.stage -eq 1 -and $record.check -eq 4 -and
        $record.reject -eq 0 -and $record.reject_arg0 -ceq '0x0' -and
        $record.reject_arg1 -ceq '0x0' -and $record.vmexits -eq 0
}
Invoke-Case 'a successful wait with a non-launched state retains full-width rejection arguments' 1 {
    param($f)
    $detail = '[KNHV] CPU 24 staged launch: status=0x00000000 state=5 stage=1 check=5 reject=13 reject_arg0=0xffffffffffffffff reject_arg1=0x440 vmexits=0 raw_reason=0x0'
    $f.rounds = @(@{ id = '01'; exit_codes = @{}; logs = @{
        kd = @($launchEntry, $detail, $launchFailure) -join $nl
    } })
} -VerifyLoadedImage -CheckReport {
    param($report)
    if ($null -eq $report.rounds[0].PSObject.Properties['launch_failure']) { return $false }
    $record = $report.rounds[0].launch_failure
    $record.status -ceq '0x00000000' -and $record.state -eq 5 -and $record.check -eq 5 -and
        $record.reject -eq 13 -and $record.reject_arg0 -ceq '0xFFFFFFFFFFFFFFFF' -and
        $record.reject_arg1 -ceq '0x440'
}
Invoke-Case 'multiple failing CPU records preserve the failure verdict without a diagnostic' 1 {
    param($f)
    $f.rounds = @(@{ id = '01'; exit_codes = @{}; logs = @{
        kd = @($launchEntry, $launchDetail, $launchDetail.Replace('CPU 24', 'CPU 25'),
            $launchFailure) -join $nl
    } })
} -VerifyLoadedImage -CheckReport $noLaunchFailure
Invoke-Case 'a failing CPU record needs all the stable fields' 1 {
    param($f)
    $f.rounds = @(@{ id = '01'; exit_codes = @{}; logs = @{
        kd = @($launchEntry, $launchDetail.Replace(' vmexits=0', ''), $launchFailure) -join $nl
    } })
} -VerifyLoadedImage -CheckReport $noLaunchFailure
Invoke-Case 'CPU details outside the failed startup window are ignored' 1 {
    param($f)
    $f.rounds = @(@{ id = '01'; exit_codes = @{}; logs = @{
        kd = @($launchDetail, $launchEntry, $launchFailure, $launchDetail) -join $nl
    } })
} -VerifyLoadedImage -CheckReport $noLaunchFailure
Invoke-Case 'an independently reported SCM failure cannot attach tampered CPU details' 1 {
    param($f)
    $f.rounds = @(@{ id = '01'; exit_codes = @{ start = 5 }; logs = @{
        start = '[SC] StartService FAILED 5:'
        kd = @($launchEntry, $launchDetail, $launchFailure) -join $nl
    } })
    $f.tamper = 'windbg-01.txt'
} -VerifyLoadedImage -ExpectedReason '*start command failed*' -CheckReport $noLaunchFailure

Invoke-Case 'conflicting driver identities cannot be overwritten in the capture' 2 -ChangeCaptureJson {
    param($json)
    $json.Insert(1, '"driver_sha256":"' + ('d' * 64) + '",')
} -ExpectedReason '*duplicate JSON property in capture.json: driver_sha256*'
Invoke-Case 'an escaped probe key cannot overwrite a failed exit code' 2 -VerifyLoadedImage -ChangeCaptureJson {
    param($json)
    [regex]::Replace($json, '"probe"\s*:\s*0(?=\s*[,}])', '"pr\u006fbe":1,$0')
} -ExpectedReason '*duplicate JSON property in capture.json: probe*'

Write-Host "Native smoke evidence tests: $pass passed, $fail failed"
if ($fail) { exit 1 }
exit 0

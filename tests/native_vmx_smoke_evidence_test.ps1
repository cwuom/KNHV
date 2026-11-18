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

function Invoke-Case([string]$Name, [int]$Expected, [scriptblock]$Change = {},
                     [switch]$ExpectGrace) {
    $dir = Join-Path $FixtureDirectory ([Guid]::NewGuid().ToString('N'))
    [void](New-Item -ItemType Directory -Path $dir -Force)
    $fixture = @{
        driver_sha256 = $driverHash
        config = $scm + $nl + '        BINARY_PATH_NAME : "' + $path + '"'
        rounds = @((New-Round '01'), (New-Round '02'))
        tamper = ''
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
    $manifest | ConvertTo-Json -Depth 6 |
        Set-Content -LiteralPath (Join-Path $dir 'capture.json') -Encoding UTF8
    if ($fixture.tamper) {
        Add-Content -LiteralPath (Join-Path $dir $fixture.tamper) -Value 'changed after capture' -Encoding Unicode
    }
    $argsForTool = @{
        EvidenceDirectory = $dir; ExpectedDriverSha256 = $driverHash; ExpectedProbeSha256 = $probeHash
        ServiceName = $service; ExpectedProcessorCount = $processorCount
    }
    $output = & $tool @argsForTool
    $code = $LASTEXITCODE
    $report = ConvertFrom-Json -InputObject ($output | Out-String)
    $verdict = @('pass', 'fail', 'blocked')[$Expected]
    $matches = $code -eq $Expected -and $report.verdict -ceq $verdict -and
        $report.scope -ceq 'native-vmx-smoke'
    if ($matches -and $Expected -eq 0) {
        $matches = $report.rounds.Count -eq 2 -and $report.rounds[1].id -ceq '02' -and
            $report.rounds[0].processors -eq $processorCount -and
            $report.rounds[1].executing_stop_grace_observed -eq [bool]$ExpectGrace
    }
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

Write-Host "Native smoke evidence tests: $pass passed, $fail failed"
if ($fail) { exit 1 }
exit 0

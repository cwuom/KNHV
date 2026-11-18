[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$FixtureDirectory
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$directory = Join-Path $FixtureDirectory ([Guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $directory -Force)
$passed = 0
$failed = 0

function Write-Result([string]$Path, [string]$Mode, [string]$P50,
    [string]$Count, [int]$Repeat, [string]$Workload) {
    $record = [ordered]@{
        schema = 'knhv-bench-1'
        benchmark = 'KNHV_NativeLikeBench'
        mode = $Mode
        verdict = 'pass'
        status = 'pass'
        build = @{ git = 'a' * 40; configuration = 'Release'; source_dirty = 'false' }
        host = @{ os_build = '26100'; bios = 'fixture'; microcode = 'fixture' }
        cpu = @{ model = 'fixture'; topology_hash = 'fixture'; capability_hash = 'fixture' }
        workload = $Workload
        events = 'cpuid,rdtsc,rdmsr,ept,vmx'
        profile = 'no-hook'
        cpus = 'all'
        device_profile = ''
        affinity = 'all-online'
        seed = 19
        duration_ms = 100
        repeat = $Repeat
        iterations = 0
        pages = 1
        samples = @{ count = '__count__'; p50 = '__p50__' }
    }
    $json = $record | ConvertTo-Json -Depth 4
    $json.Replace('"__count__"', $Count).Replace('"__p50__"', $P50) |
        Set-Content -LiteralPath $Path -Encoding UTF8
}

function Invoke-Comparison([string]$Baseline, [string]$Candidate,
    [string]$Count, [int]$Repeat, [string]$BaselineWorkload,
    [string]$CandidateWorkload) {
    $basePath = Join-Path $directory 'baseline.json'
    $candidatePath = Join-Path $directory 'candidate.json'
    $outputPath = Join-Path $directory ("comparison-" + [Guid]::NewGuid().ToString('N') + '.json')
    Write-Result $basePath 'baseline' $Baseline $Repeat.ToString() $Repeat $BaselineWorkload
    Write-Result $candidatePath 'native-l0' $Candidate $Count $Repeat $CandidateWorkload
    & $Executable --compare --baseline $basePath --candidate $candidatePath --out $outputPath
    $code = $LASTEXITCODE
    $report = Get-Content -LiteralPath $outputPath -Raw -Encoding UTF8 | ConvertFrom-Json
    return @{ code = $code; report = $report }
}

$cases = @(
    @{ name = 'ordinary rates remain comparable'; base = '100'; candidate = '110'; code = 0; delta = 10 }
    @{ name = 'scientific notation preserves both complete rates'; base = '1e2'; candidate = '9E+1'; code = 0; delta = -10 }
    @{ name = 'a zero baseline cannot report zero loss'; base = '0'; candidate = '99'; code = 12 }
    @{ name = 'a zero candidate rate cannot pass'; base = '100'; candidate = '0'; code = 12 }
    @{ name = 'a negative rate cannot pass'; base = '100'; candidate = '-25'; code = 12 }
    @{ name = 'missing numeric rate cannot pass'; base = '100'; candidate = 'null'; code = 12 }
    @{ name = 'trailing junk cannot be treated as a numeric prefix'; base = '100'; candidate = '99junk'; code = 12 }
    @{ name = 'a rate outside the floating-point range cannot pass'; base = '1e309'; candidate = '99'; code = 12 }
    @{ name = 'a non-finite percentage delta cannot pass'; base = '1e-300'; candidate = '1e300'; code = 12 }
    @{ name = 'sample count must be an integer'; base = '100'; candidate = '110'; count = '1.5'; code = 12 }
    @{ name = 'sample count must match the recorded repeat count'; base = '100'; candidate = '110'; count = '4'; code = 12 }
    @{ name = 'sample count must stay within the benchmark repeat limit'; base = '100'; candidate = '110'; repeat = 1001; code = 12 }
    @{ name = 'matching unknown workloads are not comparable'; base = '100'; candidate = '110'; workload = 'memm'; code = 12 }
    @{ name = 'matching workloads with an empty entry are not comparable'; base = '100'; candidate = '110'; workload = 'cpu,mem,'; code = 12 }
    @{ name = 'empty workload labels are not comparable'; base = '100'; candidate = '110'; workload = ''; code = 12 }
    @{ name = 'matching CPU and memory workloads remain comparable'; base = '100'; candidate = '110'; workload = 'cpu,mem'; code = 0; delta = 10 }
    @{ name = 'different valid workloads are not comparable'; base = '100'; candidate = '110'; workload = 'cpu'; candidateWorkload = 'mem'; code = 12 }
)
foreach ($case in $cases) {
    $repeat = if ($case.ContainsKey('repeat')) { $case.repeat } else { 3 }
    $count = if ($case.ContainsKey('count')) { $case.count } else { $repeat.ToString() }
    $workload = if ($case.ContainsKey('workload')) { $case.workload } else { 'cpu' }
    $candidateWorkload = if ($case.ContainsKey('candidateWorkload')) {
        $case.candidateWorkload
    } else {
        $workload
    }
    $result = Invoke-Comparison $case.base $case.candidate $count $repeat $workload $candidateWorkload
    $delta = $result.report.comparison.PSObject.Properties['delta_percent']
    $matches = $result.code -eq $case.code -and $result.report.release_ready -eq $false
    if ($case.code -eq 0) {
        $matches = $matches -and $result.report.status -ceq 'pass' -and
            $result.report.verdict -ceq 'pass' -and $null -ne $delta -and
            [Math]::Abs($delta.Value - $case.delta) -le 0.0000001
    } else {
        $matches = $matches -and $result.report.status -ceq 'not-comparable' -and
            $result.report.verdict -ceq 'not-run' -and $null -eq $delta
    }
    if ($matches) {
        ++$passed
        Write-Host "PASS  $($case.name)"
    } else {
        ++$failed
        Write-Host "FAIL  $($case.name) (exit=$($result.code), verdict=$($result.report.verdict))"
    }
}

$workloadCases = @(
    @{ workload = 'cpu'; code = 0 }
    @{ workload = 'mem'; code = 0 }
    @{ workload = 'cpu,mem'; code = 0 }
    @{ workload = 'mem,cpu'; code = 0 }
    @{ workload = 'cpu,cpu'; code = 0 }
    @{ workload = 'memm'; code = 11 }
    @{ workload = 'cpu,memm'; code = 11 }
    @{ workload = ',cpu'; code = 11 }
    @{ workload = 'cpu,,mem'; code = 11 }
    @{ workload = 'cpu,'; code = 11 }
    @{ workload = 'CPU'; code = 11 }
    @{ workload = 'cpu, mem'; code = 11 }
    @{ workload = 'cpu,storage'; code = 11 }
)
foreach ($case in $workloadCases) {
    $json = & $Executable --mode baseline --workload $case.workload --iterations 1000 --repeat 1
    $code = $LASTEXITCODE
    $report = ($json -join "`n") | ConvertFrom-Json
    $matches = $code -eq $case.code -and $report.workload -ceq $case.workload -and
        $report.release_ready -eq $false
    if ($case.code -eq 0) {
        $matches = $matches -and $report.status -ceq 'pass' -and
            $report.verdict -ceq 'pass' -and $report.samples.count -eq 1 -and
            $report.samples_raw[0].operations -eq 1000
    } else {
        $matches = $matches -and $report.status -ceq 'unsupported' -and
            $report.verdict -ceq 'not-run' -and $report.samples.count -eq 0 -and
            $report.samples_raw.Length -eq 0
    }
    if ($matches) {
        ++$passed
        Write-Host "PASS  collection workload '$($case.workload)'"
    } else {
        ++$failed
        Write-Host "FAIL  collection workload '$($case.workload)' (exit=$code, verdict=$($report.verdict))"
    }
}
Write-Host "Native benchmark tests: $passed passed, $failed failed"
if ($failed -ne 0) { exit 1 }
exit 0

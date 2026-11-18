[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$CMakeExecutable,
    [Parameter(Mandatory)][string]$GitExecutable,
    [Parameter(Mandatory)][string]$GeneratorScript,
    [Parameter(Mandatory)][string]$FixtureDirectory
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$directory = Join-Path $FixtureDirectory ([Guid]::NewGuid().ToString('N'))
$repo = Join-Path $directory 'source'
$header = Join-Path $directory 'build/knhv_benchmark_provenance.h'
[void](New-Item -ItemType Directory -Path $repo -Force)

function Invoke-Git([string[]]$Arguments) {
    $result = & $GitExecutable -C $repo -c core.hooksPath=disabled-hooks @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "fixture Git failed ($LASTEXITCODE): $($Arguments -join ' ')"
    }
    return $result
}

function Assert-Provenance([string]$Label, [string]$Commit, [string]$Dirty) {
    & $CMakeExecutable "-DKNHV_REPO=$repo" "-DKNHV_HEADER=$header" `
        "-DKNHV_GIT=${GitExecutable}" -P $GeneratorScript
    if ($LASTEXITCODE -ne 0) { throw "header generation failed for $Label" }
    $lines = Get-Content -LiteralPath $header
    if ($lines -cnotcontains "#define KNHV_BENCH_GIT `"$Commit`"" -or
        $lines -cnotcontains "#define KNHV_BENCH_SOURCE_DIRTY `"$Dirty`"") {
        throw "wrong source provenance for ${Label}: $($lines -join ' | ')"
    }
    Write-Host "PASS  $Label"
}

function Publish-FixtureCommit([string]$Message) {
    Invoke-Git @('add', '--all')
    Invoke-Git @('-c', 'user.name=KNHV fixture', '-c',
        'user.email=fixture@example.invalid', 'commit', '--quiet',
        '--no-gpg-sign', '-m', $Message)
    return Invoke-Git @('rev-parse', 'HEAD')
}

Assert-Provenance 'source without repository' 'unknown' 'unknown'
Invoke-Git @('-c', 'init.defaultBranch=master', 'init', '--quiet', '--template=')
Assert-Provenance 'repository without a commit' 'unknown' 'unknown'

$tracked = Join-Path $repo 'tracked.txt'
Set-Content -LiteralPath $tracked -Value 'first revision' -Encoding ASCII
$first = Publish-FixtureCommit 'first revision'
Assert-Provenance 'clean checkout' $first 'false'

$timestamp = [datetime]::new(2000, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)
[IO.File]::SetLastWriteTimeUtc($header, $timestamp)
Assert-Provenance 'unchanged checkout' $first 'false'
if ([IO.File]::GetLastWriteTimeUtc($header) -ne $timestamp) {
    throw 'stable provenance rewrote the generated header'
}

Set-Content -LiteralPath $tracked -Value 'second revision' -Encoding ASCII
Assert-Provenance 'modified tracked file' $first 'true'
$second = Publish-FixtureCommit 'second revision'
if ($second -ceq $first) { throw 'fixture commit did not advance' }
Assert-Provenance 'new clean commit' $second 'false'

Set-Content -LiteralPath (Join-Path $repo 'extra.txt') -Value 'new file' `
    -Encoding ASCII
Assert-Provenance 'untracked file' $second 'true'

$index = Join-Path $repo '.git/index'
Set-Content -LiteralPath $index -Value 'invalid fixture index' -Encoding ASCII
Assert-Provenance 'status query failed with a valid commit' $second 'unknown'
exit 0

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

function Invoke-Check([string]$Name, [string[]]$Arguments, [int]$ExpectedCode,
                      [string]$ExpectedReason) {
    $reportPath = Join-Path $directory ('result-{0}.json' -f ($script:passed + $script:failed))
    $ErrorActionPreference = 'Continue'
    $messages = (& $Executable @Arguments --out $reportPath 2>&1 | Out-String)
    $code = $LASTEXITCODE
    $matches = $code -eq $ExpectedCode
    if ($matches -and $ExpectedCode -eq 2) {
        $matches = $messages.Contains($ExpectedReason) -and !(Test-Path -LiteralPath $reportPath)
    } elseif ($matches -and (Test-Path -LiteralPath $reportPath)) {
        $report = Get-Content -LiteralPath $reportPath -Raw -Encoding UTF8 | ConvertFrom-Json
        $matches = $report.reason -ceq $ExpectedReason -and !$report.hardware_execution
        if ($ExpectedCode -eq 11) {
            $matches = $matches -and $report.status -ceq 'fail' -and !$report.digest_verified -and
                $null -eq $report.PSObject.Properties['gate']
        } else {
            $status = if ($ExpectedCode -eq 0) { 'pass' } else { 'blocked' }
            $matches = $matches -and $report.status -ceq $status -and
                $report.gate.reason -ceq $ExpectedReason -and
                (($report.gate.status_code -eq 0) -eq ($ExpectedCode -eq 0)) -and
                $report.digest_verified -and $report.synthetic_fixture
        }
    } else {
        $matches = $false
    }
    if ($matches) {
        ++$script:passed
        Write-Host "PASS  $Name"
    } else {
        ++$script:failed
        Write-Host "FAIL  $Name (exit $code, expected $ExpectedCode, $messages)"
    }
}

# the emitter fills the synthetic artifact digest with bytes 2 through 33
$digest = (2..33 | ForEach-Object { $_.ToString('X2') }) -join ''
$mixedDigest = $digest.Substring(0, 32).ToLowerInvariant() + $digest.Substring(32)
$wrongDigest = 'ff' * 32
$artifactOption = '--expected-artifact-sha256'
$packageOption = '--expected-package-sha256'
$fixtures = @(
    @{ emit = '--emit-synthetic'; gate = '--gate'; name = 'manifest' },
    @{ emit = '--emit-synthetic-snapshot'; gate = '--gate-snapshot'; name = 'snapshot' }
)
foreach ($fixture in $fixtures) {
    $fixture.package = Join-Path $directory ($fixture.name + '.bin')
    & $Executable $fixture.emit $fixture.package --out (Join-Path $directory ($fixture.name + '-emit.json'))
    if ($LASTEXITCODE -ne 0) { throw "could not emit the synthetic $($fixture.name)" }
    $fixture.sha256 = (Get-FileHash -LiteralPath $fixture.package -Algorithm SHA256).Hash
}

foreach ($fixture in $fixtures) {
    $package = $fixture.package
    $gate = @($fixture.gate, $package, '--profile', 'synthetic-lab', '--stage', 'release')
    $native = @($fixture.gate, $package, '--profile', 'native-intel-l0', '--stage', 'release',
                '--expected-generation', '1')
    Invoke-Check "$($fixture.name) synthetic gate still supports unpinned artifacts" $gate 0 'none'
    Invoke-Check "$($fixture.name) passes with a matching mixed-case digest" (
        $gate + @($artifactOption, $mixedDigest)) 0 'none'
    Invoke-Check "$($fixture.name) blocks a different artifact at the same generation" (
        $gate + @('--expected-generation', '1', $artifactOption, $wrongDigest,
                  $packageOption, $wrongDigest)) 10 'artifacts-unverified'
    Invoke-Check "$($fixture.name) preserves an existing generation mismatch" (
        $gate + @('--expected-generation', '2', $artifactOption, $wrongDigest,
                  $packageOption, $wrongDigest)) 10 'generation-mismatch'
    Invoke-Check "$($fixture.name) rejects non-synthetic release without the expected digest" (
        $native) 2 'non-synthetic release requires --expected-artifact-sha256'
    Invoke-Check "$($fixture.name) digest match does not change profile checks" (
        $native + @($artifactOption, $digest, $packageOption, $fixture.sha256)) 10 'profile-mismatch'
    Invoke-Check "$($fixture.name) rejects an invalid final hex character" (
        $gate + @($artifactOption, $digest.Substring(0, 63) + 'z')) 2 'invalid --expected-artifact-sha256'
    Invoke-Check "$($fixture.name) rejects an all-zero expected digest" (
        $gate + @($artifactOption, '0' * 64)) 2 'invalid --expected-artifact-sha256'
    Invoke-Check "$($fixture.name) rejects repeated digest options" (
        $gate + @($artifactOption, $digest, $artifactOption, $wrongDigest)) 2 'duplicate --expected-artifact-sha256'
    Invoke-Check "$($fixture.name) rejects a short expected digest" (
        $gate + @($artifactOption, $digest.Substring(0, 62))) 2 'invalid --expected-artifact-sha256'

    $boundGate = $gate + @('--expected-generation', '1', $artifactOption, $digest)
    $otherPackage = $fixtures | Where-Object { $_.name -cne $fixture.name }
    $bytes = [IO.File]::ReadAllBytes($package)
    $trailerDigest = [BitConverter]::ToString($bytes, $bytes.Length - 32, 32).Replace('-', '')
    Invoke-Check "$($fixture.name) binds a complete file SHA-256" (
        $boundGate + @($packageOption, $fixture.sha256.ToLowerInvariant())) 0 'none'
    Invoke-Check "$($fixture.name) blocks a different package for the same artifact and generation" (
        $boundGate + @($packageOption, $otherPackage.sha256)) 10 'package-digest-mismatch'
    Invoke-Check "$($fixture.name) rejects the envelope digest as a file digest" (
        $boundGate + @($packageOption, $trailerDigest)) 10 'package-digest-mismatch'
    Invoke-Check "$($fixture.name) rejects non-synthetic release without the expected package digest" (
        $native + @($artifactOption, $digest)) 2 'non-synthetic release requires --expected-package-sha256'
    Invoke-Check "$($fixture.name) rejects repeated package digests" (
        $boundGate + @($packageOption, $fixture.sha256, $packageOption, $wrongDigest)) 2 (
        'duplicate --expected-package-sha256')
    Invoke-Check "$($fixture.name) rejects an invalid package digest" (
        $boundGate + @($packageOption, $fixture.sha256.Substring(0, 63) + 'z')) 2 (
        'invalid --expected-package-sha256')

    $corruptPath = Join-Path $directory ($fixture.name + '-corrupt.bin')
    $bytes[-1] = $bytes[-1] -bxor 1
    [IO.File]::WriteAllBytes($corruptPath, $bytes)
    $corruptHash = (Get-FileHash -LiteralPath $corruptPath -Algorithm SHA256).Hash
    $boundGate[1] = $corruptPath
    Invoke-Check "$($fixture.name) still rejects corruption when the file digest matches" (
        $boundGate + @($packageOption, $corruptHash)) 11 'digest-mismatch'
}

Invoke-Check 'validation mode rejects a gate-only digest option' (
    @('--validate', (Join-Path $directory 'manifest.bin'), $artifactOption, $digest)) 2 (
    '--expected-artifact-sha256 applies only to gate operations')
Invoke-Check 'validation mode rejects the gate-only package digest option' (
    @('--validate', (Join-Path $directory 'manifest.bin'), $packageOption, $fixtures[0].sha256)) 2 (
    '--expected-package-sha256 applies only to gate operations')

Write-Host "Target evidence CLI tests: $passed passed, $failed failed"
if ($failed -ne 0) { exit 1 }
exit 0

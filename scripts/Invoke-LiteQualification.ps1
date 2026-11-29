param(
    [Parameter(Mandatory)]
    [ValidateSet('q1-red','q1-green','q2-red','q2-green','q3-red','q3-baseline','q3-green',
                 'q4-original','q4-red','q4-green','v5-tests-red','v5-tests-check','v5-repair-check')]
    [string[]] $Case
)
$ErrorActionPreference = 'Stop'
$image = 'sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34'
$driver = (Resolve-Path -LiteralPath 'fixtures/lite-qualification/check_bounds.py').Path
foreach ($name in $Case) {
    $v5 = $name.StartsWith('v5-')
    $base = if ($v5) { (Resolve-Path -LiteralPath '.local/v5-opencode').Path }
            else { (Resolve-Path -LiteralPath '.local/v41-work').Path }
    $run, $mode = switch ($name) {
        'v5-tests-red'    { 'v5-tests', 'missing-red' }
        'v5-tests-check'  { 'v5-tests', 'missing-check' }
        'v5-repair-check' { 'v5-repair', 'missing-check' }
        'q1-red'   { 'v41-q1', 'fixed' }
        'q1-green' { 'v41-q1', 'fixed' }
        'q2-red'   { 'v41-q2', 'local' }
        'q2-green' { 'v41-q2', 'local' }
        'q3-red'   { 'v41-q2', 'full' }
        'q3-baseline' { 'v41-q3', 'local' }
        'q3-green' { 'v41-q3', 'full' }
        'q4-original' { 'v41-q3', 'false' }
        'q4-red'   { 'v41-q3', 'full-compat' }
        'q4-green' { 'v41-q4', 'full-compat' }
    }
    python -B scripts/Invoke-LiteMission.py --resume $run | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Candidate verification failed' }
    $result = Get-Content -LiteralPath ".local/lite/$run/results.json" -Raw | ConvertFrom-Json
    if ($result.status -ne 'static_candidate') { throw 'Sealed static candidate required' }
    if (Test-Path -LiteralPath (Join-Path $base "$name.acceptance.json")) {
        throw 'Acceptance case has already been recorded'
    }
    $target = New-Item -ItemType Directory -Path (Join-Path $base "$name-$([guid]::NewGuid())")
    $tests = New-Item -ItemType Directory -Path (Join-Path $target.FullName 'tests')
    $isOriginal = $name -in @('q1-red','q2-red','q3-baseline','q4-original','v5-tests-red')
    $source = if ($name -eq 'v5-tests-red') {
        Join-Path $base 'baseline/bounds.py'
    } elseif ($isOriginal) {
        Join-Path $base 'qualification-base/bounds.py'
    } else { ".local/lite/$run/scratch/bounds.py" }
    $expectedSource = if ($isOriginal) {
        $result.inventory.'bounds.py'
    } else { $result.candidate_inventory.'bounds.py' }
    Copy-Item -LiteralPath $source -Destination (Join-Path $target.FullName 'bounds.py')
    $sourceDigest = (Get-FileHash -LiteralPath (Join-Path $target.FullName 'bounds.py')).Hash.ToLowerInvariant()
    if ($sourceDigest -ne $expectedSource) { throw 'Acceptance source hash mismatch' }
    $testDigest = $null
    if ($mode -notin @('fixed','false')) {
        $test = Join-Path $tests.FullName 'test_bounds.py'
        Copy-Item -LiteralPath ".local/lite/$run/scratch/tests/test_bounds.py" -Destination $test
        $testDigest = (Get-FileHash -LiteralPath $test).Hash.ToLowerInvariant()
        if ($testDigest -ne $result.candidate_inventory.'tests/test_bounds.py') {
            throw 'Acceptance test hash mismatch'
        }
    }
    if ($v5) {
        $driver = Join-Path $base 'baseline/check_missing_measurements.py'
        Copy-Item -LiteralPath (Join-Path $base 'baseline/check_bounds.py') -Destination (Join-Path $target.FullName 'original_bounds_check.py')
    } else {
        $driver = (Resolve-Path -LiteralPath 'fixtures/lite-qualification/check_bounds.py').Path
    }
    Copy-Item -LiteralPath $driver -Destination (Join-Path $target.FullName 'check_bounds.py')
    $driverDigest = (Get-FileHash -LiteralPath (Join-Path $target.FullName 'check_bounds.py')).Hash.ToLowerInvariant()
    $id = docker create --pull never --network none --cap-drop ALL --security-opt no-new-privileges --pids-limit 128 --memory 512m --user 65534:65534 --workdir /work $image timeout -k 5s 30s python -B /work/check_bounds.py $mode
    if ($LASTEXITCODE -ne 0 -or $id -notmatch '^[a-f0-9]{64}$') { throw 'Offline container creation failed' }
    try {
        $isolation = docker inspect --format '{{.Image}} {{.HostConfig.NetworkMode}} {{len .Mounts}} {{.Config.User}}' $id
        if ($LASTEXITCODE -ne 0 -or $isolation -ne "$image none 0 65534:65534") { throw 'Offline isolation verification failed' }
        docker cp "$($target.FullName)/." "$($id):/work/"
        if ($LASTEXITCODE -ne 0) { throw 'Verified snapshot copy failed' }
        docker start $id | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Offline start failed' }
        $exitCode = docker wait $id
        if ($LASTEXITCODE -ne 0) { throw 'Offline result unavailable' }
        $stdout = Join-Path $base "$name.stdout.txt"
        $stderr = Join-Path $base "$name.stderr.txt"
        $PSNativeCommandUseErrorActionPreference = $false
        $previousError = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            docker logs $id 1> $stdout 2> $stderr
        } finally { $ErrorActionPreference = $previousError }
        if ($LASTEXITCODE -ne 0) { throw 'Offline output unavailable' }
        $checks = Get-Content -LiteralPath $stdout -Raw
        if ($checks -notmatch 'python=3\.11\.\d+ child_egress=denied') { throw 'Child egress proof unavailable' }
        $outcome = [ordered]@{
            selector_id = $name
            run_id = $run
            candidate_sha256 = $result.candidate_sha256
            source_sha256 = $sourceDigest
            test_sha256 = $testDigest
            driver_sha256 = $driverDigest
            image = $image
            environment = $Matches[0]
            exit_code = [int]$exitCode
            stderr_sha256 = (Get-FileHash -LiteralPath $stderr).Hash.ToLowerInvariant()
        }
        if ($v5) {
            $outcome.execution_inputs = @{
                'check_bounds.py' = (Get-FileHash -LiteralPath (Join-Path $target.FullName 'original_bounds_check.py')).Hash.ToLowerInvariant()
                'check_missing_measurements.py' = $driverDigest
            }
        }
        $outcome | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $base "$name.acceptance.json") -Encoding ascii
        $outcome | ConvertTo-Json -Compress
    } finally {
        docker rm $id | Out-Null
    }
}

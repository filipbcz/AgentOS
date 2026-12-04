param([switch]$SkipBuild, [ValidateRange(1,3)][int]$Attempts=1)
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot
Set-Location $root

# Mandatory stage-3 integration matrix. Each signed run verifies real process
# isolation, COW, IPC, orphan adoption and the PID1 service registry; interactive
# profiles additionally verify control, timer-backed idle and clean shutdown.
# It MUST NOT manufacture acceptance from source compilation or synthetic
# logs. test-vbox.ps1 independently verifies firmware, kernel, COM1, timer,
# IPC, PID1, shell and framebuffer, then writes one immutable-by-hash receipt.
$profiles=@()
foreach ($cpu in @(1,2)) {
    $profiles+=@{ Case='signed'; Cpus=$cpu; Shell=$false; Keyboard=$false; LogLevel='info';  LogOutput='both' }
    $profiles+=@{ Case='signed'; Cpus=$cpu; Shell=$true;  Keyboard=$false; LogLevel='debug'; LogOutput='serial' }
    $profiles+=@{ Case='signed'; Cpus=$cpu; Shell=$true;  Keyboard=$true;  LogLevel='info';  LogOutput='serial' }
    $profiles+=@{ Case='signed'; Cpus=$cpu; Shell=$false; Keyboard=$false; LogLevel='quiet'; LogOutput='none' }
    $profiles+=@{ Case='signed'; Cpus=$cpu; Shell=$false; Keyboard=$false; LogLevel='debug'; LogOutput='screen' }
}
foreach ($mutation in @('loader','kernel','initrd')) {
    $profiles+=@{ Case=$mutation; Cpus=1; Shell=$false; Keyboard=$false; LogLevel='info'; LogOutput='both' }
}
if ($profiles.Count -ne 13) { throw 'Corrupted stage-3 acceptance profile matrix' }

$summaryPath=Join-Path $root 'build/runs/stage3-acceptance.json'
# Invalidate an earlier suite even when a new host build or provenance check
# fails before the first VM starts.
Remove-Item -LiteralPath $summaryPath -Force -ErrorAction SilentlyContinue

# Use only the pinned toolchain and Secure Boot signing workflow from stage 1.
# -SkipBuild is for retries of an already verifiably identical signed image.
if (!$SkipBuild) {
    & wsl -d Ubuntu-24.04 -- bash scripts/check-build.sh
    if ($LASTEXITCODE -ne 0) { throw 'Stage-3 host regression gate failed' }
    & wsl -d Ubuntu-24.04 -- bash scripts/build.sh --supervisor-staging
    if ($LASTEXITCODE -ne 0) { throw 'Pinned stage-1 signed EFI build failed' }
}
$stageArgs=@('scripts/vbox_stage3_image.py')
if (!$SkipBuild) { $stageArgs+='--build' }
& wsl -d Ubuntu-24.04 -- python3 @stageArgs
if ($LASTEXITCODE -ne 0) { throw 'Stage-3 signed test image identity failed' }
$revision=(& git -C $root rev-parse --verify HEAD).Trim()
if ($LASTEXITCODE -ne 0) { throw 'Source revision unavailable' }
& python "$PSScriptRoot/verify-vm-evidence.py" --root $root --commit $revision
if ($LASTEXITCODE -ne 0) { throw 'Signed image is stale or lacks clean-tree provenance' }

$kernelManifest=Join-Path $root 'build/runs/vbox-kernel-acceptance.json'
$kernelEvidence=$false
if (Test-Path -LiteralPath $kernelManifest) {
    & python "$PSScriptRoot/vbox-kernel-check.py" --verify-suite $kernelManifest
    $kernelEvidence=$LASTEXITCODE -eq 0
}
if (!$kernelEvidence) {
    & python "$PSScriptRoot/vbox-kernel-check.py" --suite
    if ($LASTEXITCODE -ne 0) { throw 'External supervisor and PID 1 frame acceptance failed' }
}

$results=@()
$errorsFound=@()
$profileNumber=0
foreach ($profile in $profiles) {
    $arguments=@{
        Case=$profile.Case
        Cpus=$profile.Cpus
        Shell=[bool]$profile.Shell
        Keyboard=[bool]$profile.Keyboard
        LogLevel=$profile.LogLevel
        LogOutput=$profile.LogOutput
    }
    $profileNumber++
    Write-Host ("Running VM acceptance {0}/{1}: {2} {3} vCPU shell={4} keyboard={5} BOOT.LOG={6}/{7}" -f
                $profileNumber,$profiles.Count,$profile.Case,$profile.Cpus,
                $profile.Shell,$profile.Keyboard,$profile.LogLevel,$profile.LogOutput)
    $entry=[ordered]@{}
    $variants=if ($profile.Case -eq 'signed') { @('control','staged') } else { @('negative') }
    foreach ($variant in $variants) {
        for ($attempt=1; $attempt -le $Attempts; $attempt++) {
            try {
                if ($variant -ne 'negative') { $arguments.Stage3=$variant }
                $output=@(& "$PSScriptRoot/test-vbox.ps1" @arguments)
                foreach ($line in $output) { Write-Host $line }
                $markers=@($output | Where-Object { $_ -is [string] -and $_.StartsWith('VM_ACCEPTANCE_JSON=') })
                if ($markers.Count -ne 1) { throw 'VM did not produce exactly one validated receipt' }
                $receiptPath=$markers[0].Substring('VM_ACCEPTANCE_JSON='.Length)
                $vmName=Split-Path -Leaf (Split-Path -Parent $receiptPath)
                if ($vmName -notmatch '^AgentOS-(signed|loader|kernel|initrd)-[0-9a-f]{10}$') {
                    throw "Invalid VirtualBox acceptance directory: $vmName"
                }
                $receiptHash=(Get-FileHash -LiteralPath $receiptPath -Algorithm SHA256).Hash.ToLowerInvariant()
                $entry[$variant]=@{vm=$vmName;sha256=$receiptHash}
                break
            } catch {
                $problem="Profile {0}, {1}, attempt {2}/{3}: {4}" -f $profileNumber,$variant,$attempt,$Attempts,$_.Exception.Message
                Write-Warning $problem
                if ($attempt -eq $Attempts) { $errorsFound+=$problem }
            }
        }
    }
    if ($entry.Count -eq $variants.Count) { $results+=$entry }
}
if ($errorsFound.Count) {
    throw ("Stage-3 matrix accepted {0}/{1} profiles. {2}" -f $results.Count,$profiles.Count,($errorsFound -join ' | '))
}

$buildJson=Get-Content (Join-Path $root 'build/build-provenance.json') -Raw | ConvertFrom-Json
$summary=[ordered]@{
    schema=3
    source_commit=$revision
    signed_efi_sha256=$buildJson.artifacts.'agentos.efi'
    kernel_evidence_sha256=(Get-FileHash -LiteralPath $kernelManifest -Algorithm SHA256).Hash.ToLowerInvariant()
    runs=$results
}
$json=$summary | ConvertTo-Json -Depth 6
$tempSummary="$summaryPath.tmp"
[IO.File]::WriteAllText($tempSummary,$json+[Environment]::NewLine,[Text.UTF8Encoding]::new($false))
Move-Item -LiteralPath $tempSummary -Destination $summaryPath -Force

& python "$PSScriptRoot/verify-stage3-suite.py" --root $root --manifest $summaryPath
if ($LASTEXITCODE -ne 0) {
    Remove-Item -LiteralPath $summaryPath -Force -ErrorAction SilentlyContinue
    throw 'Stage-3 acceptance receipts did not pass independent matrix verification'
}
Write-Output "STAGE3_VM_MATRIX_PASSED=$summaryPath"

param([switch]$GPU)
$ErrorActionPreference='Stop'
Set-Location -LiteralPath $PSScriptRoot
. (Join-Path $PSScriptRoot 'python.ps1')
$python=Resolve-MemoryLabPython
$previousGpuTest=[Environment]::GetEnvironmentVariable('MEMORY_LAB_GPU_TEST','Process')
try {
    $env:MEMORY_LAB_GPU_TEST=if ($GPU) {'1'} else {'0'}
    & $python -m pytest -q tests --basetemp (Join-Path $PSScriptRoot ('data/test-'+[guid]::NewGuid().ToString('N')))
    $testExitCode=$LASTEXITCODE
} finally {
    if ($null -eq $previousGpuTest) { Remove-Item Env:MEMORY_LAB_GPU_TEST -ErrorAction SilentlyContinue }
    else { $env:MEMORY_LAB_GPU_TEST=$previousGpuTest }
}
exit $testExitCode

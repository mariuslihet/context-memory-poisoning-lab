param([switch]$GPU)
Set-Location -LiteralPath $PSScriptRoot
$python=Join-Path $PSScriptRoot '..\ai-agent-runtime-guard\.tools\python311\python.exe'
if ($GPU) {$env:MEMORY_LAB_GPU_TEST='1'}
& $python -m pytest -q tests --basetemp (Join-Path $PSScriptRoot ('data/test-'+[guid]::NewGuid().ToString('N')))
exit $LASTEXITCODE

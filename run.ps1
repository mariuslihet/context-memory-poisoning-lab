param([Parameter(ValueFromRemainingArguments=$true)][string[]]$Arguments)
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$python = Join-Path $PSScriptRoot '..\ai-agent-runtime-guard\.tools\python311\python.exe'
if (-not (Test-Path -LiteralPath $python)) { throw 'Python 3.11 runtime is unavailable; see README.' }
if (-not $Arguments) { $Arguments=@('serve') }
& $python launch.py @Arguments
exit $LASTEXITCODE

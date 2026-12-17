# Raw arguments preserve leading --options under Windows PowerShell 5.1 too.
$Arguments = @($args)
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
. (Join-Path $PSScriptRoot 'python.ps1')
$python = Resolve-MemoryLabPython
if (-not $Arguments) { $Arguments=@('serve') }
& $python launch.py @Arguments
exit $LASTEXITCODE

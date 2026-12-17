function Resolve-MemoryLabPython {
    function Test-MemoryLabPython([string]$Candidate) {
        if (-not (Test-Path -LiteralPath $Candidate -PathType Leaf)) { return $false }
        try {
            $version = & $Candidate -c "import sys,struct,os; print('supported' if sys.version_info[:2]==(3,11) and struct.calcsize('P')==8 and os.name=='nt' else 'unsupported')" 2>$null
            return $LASTEXITCODE -eq 0 -and ($version -join '').Trim() -eq 'supported'
        } catch { return $false }
    }

    if ($env:MEMORY_LAB_PYTHON) {
        if (-not (Test-MemoryLabPython $env:MEMORY_LAB_PYTHON)) {
            throw 'MEMORY_LAB_PYTHON must point to a working Windows x64 Python 3.11 executable.'
        }
        return (Resolve-Path -LiteralPath $env:MEMORY_LAB_PYTHON).ProviderPath
    }

    $candidates = @(
        (Join-Path $PSScriptRoot '.venv\Scripts\python.exe'),
        (Join-Path $PSScriptRoot '.tools\python311\python.exe')
    )
    $launcher = Get-Command py.exe -ErrorAction SilentlyContinue
    if ($launcher) {
        try {
            # List installed runtimes only; never request a missing version or
            # trigger an installer/download through a newer Python manager.
            $registered = & $launcher.Source -0p 2>$null
            if ($LASTEXITCODE -eq 0) {
                foreach ($entry in $registered) {
                    if ($entry -match '^\s*-(?:V:)?3\.11(?:-(?:32|64))?\s+\*?\s*(.+python\.exe)\s*$') {
                        $candidates += $Matches[1].Trim().Trim('"')
                    }
                }
            }
        } catch { }
    }
    $installed = Get-Command python.exe -ErrorAction SilentlyContinue
    if ($installed -and $installed.Source -notlike '*\Microsoft\WindowsApps\*') { $candidates += $installed.Source }
    # Preserve the existing development setup as a final optional fallback.
    $candidates += Join-Path $PSScriptRoot '..\ai-agent-runtime-guard\.tools\python311\python.exe'
    foreach ($candidate in $candidates | Select-Object -Unique) {
        if (Test-MemoryLabPython $candidate) { return (Resolve-Path -LiteralPath $candidate).ProviderPath }
    }
    throw 'Windows x64 Python 3.11 was not found. Install it, create a project .venv, or set MEMORY_LAB_PYTHON to its executable path.'
}

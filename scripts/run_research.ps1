param([switch]$Offline, [switch]$Resume)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Push-Location -LiteralPath $root
try {
    $venv = Join-Path $root '.venv\Scripts\python.exe'
    if (-not (Test-Path -LiteralPath $venv)) {
        & python -m venv .venv
        if ($LASTEXITCODE -ne 0) { throw 'Virtual environment creation failed.' }
    }
    $pipelineArgs = @('-m', 'tools.run_pipeline')
    if ($Offline) { $pipelineArgs += '--offline' }
    if ($Resume) { $pipelineArgs += '--resume' }
    & $venv @pipelineArgs
    exit $LASTEXITCODE
} finally {
    Pop-Location
}

param([switch]$Offline)
& "$PSScriptRoot\run_research.ps1" -Resume -Offline:$Offline
exit $LASTEXITCODE

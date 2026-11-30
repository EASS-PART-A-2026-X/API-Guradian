param([Parameter(Mandatory=$true)][ValidateSet('backend','ai')][string]$Service)
$ErrorActionPreference = 'Stop'
$guardianRoot = Split-Path -Parent $PSScriptRoot
$guardianEnv = Join-Path $guardianRoot '.env'
if (!(Test-Path -LiteralPath $guardianEnv)) { throw 'Run scripts/setup-ai.ps1 first, or create .env using .env.example.' }
$guardianNames = @('AI_SERVICE_TOKEN','AI_SERVICE_URL','OLLAMA_BASE_URL','AI_MODEL','AI_PROVIDER','GEMINI_MODEL')
if ($Service -eq 'ai') { $guardianNames += @('GEMINI_API_KEY','GOOGLE_API_KEY') }
foreach ($guardianLine in Get-Content -LiteralPath $guardianEnv) {
    if ($guardianLine -match '^\s*([A-Z_][A-Z0-9_]*)\s*=\s*(.*)$' -and $Matches[1] -in $guardianNames) {
        $guardianValue = $Matches[2].Trim()
        if ($guardianValue.Length -ge 2 -and (($guardianValue.StartsWith('"') -and $guardianValue.EndsWith('"')) -or ($guardianValue.StartsWith("'") -and $guardianValue.EndsWith("'")))) { $guardianValue = $guardianValue.Substring(1, $guardianValue.Length - 2) }
        [Environment]::SetEnvironmentVariable($Matches[1], $guardianValue, 'Process')
    }
}
if ($Service -eq 'backend') { $guardianDirectory = Join-Path $guardianRoot 'backend'; $guardianModule = 'app.main:app'; $guardianPort = '8000' }
else { $guardianDirectory = Join-Path $guardianRoot 'ai-service'; $guardianModule = 'service.main:app'; $guardianPort = '8001' }
$guardianPython = Join-Path $guardianDirectory '.venv/Scripts/python.exe'
if (!(Test-Path -LiteralPath $guardianPython)) { throw "Install dependencies with uv sync --locked in $guardianDirectory first." }
Push-Location -LiteralPath $guardianDirectory
try { & $guardianPython -m uvicorn $guardianModule --host 127.0.0.1 --port $guardianPort }
finally { Pop-Location }

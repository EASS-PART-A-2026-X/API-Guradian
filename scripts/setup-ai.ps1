param([ValidateSet('gemini','ollama')][string]$Provider = 'gemini')
$ErrorActionPreference = 'Stop'
$guardianRoot = Split-Path -Parent $PSScriptRoot
$guardianEnv = Join-Path $guardianRoot '.env'
if (!(Test-Path -LiteralPath $guardianEnv)) {
    $guardianBytes = New-Object byte[] 32
    $guardianRandom = [Security.Cryptography.RandomNumberGenerator]::Create()
    $guardianRandom.GetBytes($guardianBytes)
    $guardianRandom.Dispose()
    $guardianToken = -join ($guardianBytes | ForEach-Object { $_.ToString('x2') })
    @("AI_SERVICE_TOKEN=$guardianToken", 'AI_SERVICE_URL=http://127.0.0.1:8001', 'OLLAMA_BASE_URL=http://127.0.0.1:11434/v1', 'AI_MODEL=api-guardian-review') | Set-Content -LiteralPath $guardianEnv -Encoding ascii
}
$guardianLines = @(Get-Content -LiteralPath $guardianEnv)
$guardianTokenLine = @($guardianLines | Where-Object { $_ -match '^\s*AI_SERVICE_TOKEN\s*=' } | Select-Object -Last 1)
$guardianExistingToken = ''
if ($guardianTokenLine.Count) { $guardianExistingToken = ($guardianTokenLine[0] -split '=', 2)[1].Trim().Trim('"').Trim("'") }
if ($guardianExistingToken.Length -lt 32) {
    $guardianBytes = New-Object byte[] 32
    $guardianRandom = [Security.Cryptography.RandomNumberGenerator]::Create()
    $guardianRandom.GetBytes($guardianBytes)
    $guardianRandom.Dispose()
    $guardianToken = -join ($guardianBytes | ForEach-Object { $_.ToString('x2') })
    if ($guardianTokenLine.Count) { $guardianLines = @($guardianLines | ForEach-Object { if ($_ -match '^\s*AI_SERVICE_TOKEN\s*=') { "AI_SERVICE_TOKEN=$guardianToken" } else { $_ } }) }
    else { $guardianLines += "AI_SERVICE_TOKEN=$guardianToken" }
}
if ($guardianLines -match '^AI_PROVIDER=') { $guardianLines = @($guardianLines | ForEach-Object { if ($_ -match '^AI_PROVIDER=') { "AI_PROVIDER=$Provider" } else { $_ } }) }
else { $guardianLines += "AI_PROVIDER=$Provider" }
if (!($guardianLines -match '^GEMINI_MODEL=')) { $guardianLines += 'GEMINI_MODEL=gemini-3.5-flash-lite' }
if (!($guardianLines -match '^GEMINI_API_KEY\s*=')) { $guardianLines += 'GEMINI_API_KEY=' }
[IO.File]::WriteAllLines($guardianEnv, $guardianLines, (New-Object Text.UTF8Encoding($false)))
if ($Provider -eq 'gemini') {
    Write-Output 'Gemini selected. Save GEMINI_API_KEY in the ignored root .env using a free-tier Google AI Studio project. Start the AI service and backend using scripts/start-local.ps1.'
    return
}
$guardianOllama = Get-Command ollama -ErrorAction SilentlyContinue
if ($guardianOllama) { $guardianOllamaExe = $guardianOllama.Source }
else { $guardianOllamaExe = Join-Path $env:LOCALAPPDATA 'Programs/Ollama/ollama.exe' }
if (!(Test-Path -LiteralPath $guardianOllamaExe)) { throw 'Install Ollama from https://ollama.com/download/windows, open it, then rerun this script.' }
& $guardianOllamaExe pull qwen2.5-coder:7b
if ($LASTEXITCODE -ne 0) { throw 'Model download failed. Start Ollama and retry.' }
& $guardianOllamaExe create api-guardian-review -f (Join-Path $guardianRoot 'ai-service/Modelfile')
if ($LASTEXITCODE -ne 0) { throw 'Local review model setup failed.' }
Write-Output 'Local model ready. Install ai-service dependencies with uv sync --locked, then run scripts/start-local.ps1 -Service ai and -Service backend in separate terminals.'

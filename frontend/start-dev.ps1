$ErrorActionPreference = 'Stop'

$nodeCommand = Get-Command node.exe -CommandType Application -ErrorAction SilentlyContinue
$nodeExecutable = if ($nodeCommand) { $nodeCommand.Source } else { $null }

if (-not $nodeExecutable) {
    # The Codex-installed runtime works even when Node is absent from PATH.
    $runtimeRoot = Join-Path $env:ProgramFiles 'WindowsApps'
    $installedRuntime = Join-Path $runtimeRoot 'OpenAI.CodexPrimaryRuntime.v26-1123-915-0_26.1123.915.0_x64__3k8sg7r9htsxt\dependencies\node\bin\node.exe'
    if (Test-Path -LiteralPath $installedRuntime) {
        $nodeExecutable = $installedRuntime
    } else {
        $nodeExecutable = Get-ChildItem -Path (Join-Path $runtimeRoot 'OpenAI.CodexPrimaryRuntime.*\dependencies\node\bin\node.exe') -ErrorAction SilentlyContinue |
            Sort-Object LastWriteTime -Descending |
            Select-Object -First 1 -ExpandProperty FullName
    }
}

if (-not $nodeExecutable) {
    throw 'Node.js was not found. Install Node.js 22.12 or newer, reopen PowerShell, and run this script again.'
}

$viteScript = Join-Path $PSScriptRoot 'node_modules\vite\bin\vite.js'
if (-not (Test-Path -LiteralPath $viteScript)) {
    throw 'Frontend dependencies are missing. Install them with npm ci before starting the frontend.'
}

Push-Location $PSScriptRoot
try {
    & $nodeExecutable $viteScript --host 127.0.0.1
    $serverExitCode = $LASTEXITCODE
} finally {
    Pop-Location
}
exit $serverExitCode

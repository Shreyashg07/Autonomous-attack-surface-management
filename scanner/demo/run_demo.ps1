param(
    [switch]$WithCve,
    [int]$Port = 8765
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$python = Join-Path $root ".venv\Scripts\python.exe"
$serverScript = Join-Path $PSScriptRoot "lab_server.py"
$config = Join-Path $PSScriptRoot "lab.config.yaml"
$report = Join-Path $root "output\reports\demo_report.json"

if (-not (Test-Path -LiteralPath $python)) {
    throw "Python venv not found: $python"
}

$server = Start-Process -FilePath $python `
    -ArgumentList @($serverScript, "--port", "$Port") `
    -WorkingDirectory $root `
    -PassThru `
    -WindowStyle Hidden

try {
    $ready = $false
    for ($attempt = 0; $attempt -lt 30; $attempt++) {
        try {
            $client = [System.Net.Sockets.TcpClient]::new()
            $client.Connect("127.0.0.1", $Port)
            $client.Close()
            $ready = $true
            break
        } catch {
            Start-Sleep -Milliseconds 100
        }
    }
    if (-not $ready) {
        throw "Demo server did not start on port $Port"
    }

    $scannerArgs = @(
        "main.py",
        "--domain", "aegis-lab.test",
        "--config", $config,
        "--ports", "$Port",
        "--http",
        "--tech-detect",
        "--ssl",
        "--output", $report,
        "--max-duration", "120",
        "--authorized"
    )
    if ($WithCve) {
        $scannerArgs += "--cve-check"
    }

    & $python @scannerArgs
    $scannerExit = $LASTEXITCODE

    if (Test-Path -LiteralPath $report) {
        & $python -c "import json,sys; r=json.load(open(sys.argv[1],encoding='utf-8')); print(json.dumps({'summary': r['summary'], 'phases': [(p['phase'], p['status']) for p in r['phase_results']]}, indent=2))" $report
    }
    exit $scannerExit
} finally {
    if ($server -and -not $server.HasExited) {
        Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue
    }
}

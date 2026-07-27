# TaintRadar IAST One-Click Start Script
# Usage: .\start-benchmark.ps1 [-SkipClean]
# Flow: Stop Java -> Clean -> Start IAST Server -> Start Tomcat -> Verify

param(
    [switch]$SkipClean,
    [int]$WarWaitSeconds = 200,
    [string]$RunId = "manual"
)

$ErrorActionPreference = "Continue"
$ROOT = "d:\download\traeproject\trae_projects\iast"
$JDK17 = "D:\ns_tool\code\code_environment\jdk-17.0.19\jdk-17.0.19+10"
$BENCHMARK = "$ROOT\BenchmarkJava\BenchmarkJava-master"
$TOMCAT = "$BENCHMARK\target\tomcat9x"
$IAST_SERVER = "$ROOT\iast-server"
$VERIFY_URL = "https://127.0.0.1:8443/cargocpc/index.html"
$BENCHMARK_URL = "https://127.0.0.1:8443/benchmark/sqli-00/BenchmarkTest00024"

function Stop-AllJava {
    Write-Host "[1/5] Stopping all Java processes..." -ForegroundColor Yellow
    Get-Process -Name java -ErrorAction SilentlyContinue | Stop-Process -Force
    Start-Sleep -Seconds 8
}

function Clean-Residue {
    Write-Host "[2/5] Cleaning residue files..." -ForegroundColor Yellow
    Get-ChildItem $TOMCAT -Filter "benchmarkDataBase*" -ErrorAction SilentlyContinue | Remove-Item -Force -Recurse
    Get-ChildItem "$BENCHMARK\target" -Filter "benchmarkDataBase*" -ErrorAction SilentlyContinue | Remove-Item -Force -Recurse
    Remove-Item "$TOMCAT\webapps\benchmark" -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item "$TOMCAT\webapps\benchmark.war" -Force -ErrorAction SilentlyContinue
    if (Test-Path "$BENCHMARK\target\log\cargo-output.log") {
        Clear-Content "$BENCHMARK\target\log\cargo-output.log"
    }
    Write-Host "  Clean done"
}

function Start-IASTServer {
    Write-Host "[3/5] Starting IAST Server (port 18080)..." -ForegroundColor Yellow
    $serverProc = Get-Process -Name server -ErrorAction SilentlyContinue
    if ($serverProc) {
        Write-Host "  IAST Server already running (PID $($serverProc.Id))"
        return
    }
    $env:SERVER_PORT = "18080"
    Start-Process -FilePath "$IAST_SERVER\server.exe" -WorkingDirectory $IAST_SERVER -NoNewWindow
    Start-Sleep -Seconds 3
    Write-Host "  IAST Server started"
}

function Start-Tomcat {
    Write-Host "[4/5] Starting Tomcat + IAST Agent..." -ForegroundColor Yellow
    $env:JAVA_HOME = $JDK17
    Write-Host "  Using run-id: $RunId" -ForegroundColor Cyan
    Start-Process -FilePath "mvn" `
        -ArgumentList 'cargo:run', '-Pdeploy', "-Diast.benchmark.run-id=$RunId", "-Diast.app.packages=org.owasp.benchmark.testcode" `
        -WorkingDirectory $BENCHMARK `
        -NoNewWindow

    Write-Host "  Waiting for Cargo ping app..."
    $maxWait = 120
    $waited = 0
    while ($waited -lt $maxWait) {
        Start-Sleep -Seconds 5
        $waited += 5
        $code = curl.exe -k -s -o NUL -w "%{http_code}" $VERIFY_URL
        if ($code -eq "200") {
            Write-Host "  Tomcat started (Cargo ping OK, ${waited}s)" -ForegroundColor Green
            return
        }
        Write-Host "  Waiting... ${waited}s"
    }
    Write-Host "  Tomcat startup timeout!" -ForegroundColor Red
}

function Verify-Benchmark {
    Write-Host "[5/5] Verifying Benchmark app..." -ForegroundColor Yellow
    Write-Host "  Waiting for Benchmark init (${WarWaitSeconds}s)..." -ForegroundColor Yellow
    Start-Sleep -Seconds $WarWaitSeconds

    $code = curl.exe -k -s -o NUL -w "%{http_code}" -X POST $BENCHMARK_URL -d "BenchmarkTest00024=testvalue"
    if ($code -eq "200") {
        Write-Host "  Benchmark ready! (HTTP $code)" -ForegroundColor Green
        Write-Host ""
        Write-Host "=== All services ready ===" -ForegroundColor Cyan
        Write-Host "  IAST Server:  http://127.0.0.1:18080"
        Write-Host "  Benchmark:    $BENCHMARK_URL"
        Write-Host ""
        Write-Host "Run evaluation:"
        Write-Host "  python benchmark-evaluate.py --run-id manual --categories sqli --timeout 15 --interval 0.05 --wait 8"
    } else {
        Write-Host "  Benchmark verify failed (HTTP $code), check Tomcat logs under: $TOMCAT\logs" -ForegroundColor Red
    }
}

# === Main ===
if (-not $SkipClean) {
    Stop-AllJava
    Clean-Residue
} else {
    Write-Host "Skipping clean (-SkipClean)" -ForegroundColor Yellow
}

Start-IASTServer
Start-Tomcat
Verify-Benchmark

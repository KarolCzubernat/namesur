<#
.SYNOPSIS
    Jednokomendowy instalator namesur-osint dla Windows (PowerShell).
.DESCRIPTION
    Tworzy lokalne środowisko `.venv` dla rdzenia zero-dependency oraz izolowane
    środowiska `.tools\venvs\*` dla `user-scanner`, `maigret` i `ghunt`
    (ze względu na konflikty wersji httpx/rich/curl-cffi).
#>
[CmdletBinding()]
param(
    [switch]$Full,
    [switch]$Core,
    [switch]$Dev,
    [switch]$RunTests,
    [switch]$SkipGhunt,
    [switch]$SkipMaigret,
    [switch]$SkipUserScanner,
    [switch]$NoProxyDeps,
    [switch]$Update,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$VenvDir = Join-Path $RootDir ".venv"
$ToolsDir = Join-Path $RootDir ".tools"
$VenvsDir = Join-Path $ToolsDir "venvs"
$GhuntRepoDir = Join-Path $ToolsDir "GHUNT-Masscan"
$GhuntRepoUrl = "https://github.com/KarolCzubernat/GHUNT-Masscan.git"

$DoGhunt = -not $Core -and -not $SkipGhunt
$DoMaigret = -not $Core -and -not $SkipMaigret
$DoUserScanner = -not $Core -and -not $SkipUserScanner
$DoProxyDeps = -not $Core -and -not $NoProxyDeps
$DoDev = $Dev -or $RunTests

function Invoke-Step {
    param([string[]]$Cmd)
    if ($DryRun) {
        Write-Host "    [dry-run] $($Cmd -join ' ')"
    } else {
        $exe = $Cmd[0]
        $args = @()
        if ($Cmd.Length -gt 1) { $args = $Cmd[1..($Cmd.Length - 1)] }
        & $exe @args
        if ($LASTEXITCODE -ne 0) {
            throw "Polecenie nie powiodło się ($LASTEXITCODE): $($Cmd -join ' ')"
        }
    }
}

function Find-Python {
    # Prefer stable Python 3.12/3.11 for better binary wheels in isolated tool venvs
    if (Get-Command py -ErrorAction SilentlyContinue) {
        foreach ($ver in @("-3.12", "-3.11", "-3.13", "-3.10")) {
            & py $ver -c "import sys; raise SystemExit(0)" 2>$null
            if ($LASTEXITCODE -eq 0) {
                $exe = & py $ver -c "import sys; print(sys.executable)" 2>$null
                if ($LASTEXITCODE -eq 0 -and $exe) { return $exe.Trim() }
            }
        }
    }
    foreach ($candidate in @("python", "python3", "py")) {
        $cmd = Get-Command $candidate -ErrorAction SilentlyContinue
        if ($cmd) {
            & $cmd.Source -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" 2>$null
            if ($LASTEXITCODE -eq 0) { return $cmd.Source }
        }
    }
    throw "Wymagany jest Python 3.10+. Zainstaluj go z https://www.python.org/downloads/."
}

$PythonBin = Find-Python
Write-Host "[*] Wykryto Python: $PythonBin" -ForegroundColor Cyan

if ($DoGhunt -and -not (Get-Command git -ErrorAction SilentlyContinue)) {
    throw "Brak 'git' (wymagane dla GHUNT-Masscan). Użyj -SkipGhunt lub zainstaluj Git for Windows."
}

# 1. Główne środowisko .venv
Write-Host "[*] Konfigurowanie .venv: $VenvDir" -ForegroundColor Cyan
if (-not (Test-Path $VenvDir)) {
    Invoke-Step @($PythonBin, "-m", "venv", $VenvDir)
}
$VenvPy = Join-Path $VenvDir "Scripts\python.exe"
$VenvPip = Join-Path $VenvDir "Scripts\pip.exe"

Invoke-Step @($VenvPy, "-m", "pip", "install", "--upgrade", "pip", "setuptools", "wheel")

$Extras = ""
if ($DoProxyDeps -and $DoDev) { $Extras = "[proxy,dev]" }
elseif ($DoProxyDeps) { $Extras = "[proxy]" }
elseif ($DoDev) { $Extras = "[dev]" }

if ($Update) {
    Invoke-Step @($VenvPip, "install", "--upgrade", "-e", "$RootDir$Extras")
} else {
    Invoke-Step @($VenvPip, "install", "-e", "$RootDir$Extras")
}
Invoke-Step @($VenvPip, "check")

$FailedTools = @()

function Install-IsolatedTool {
    param([string]$ToolName, [string]$PkgName)
    $ToolVenv = Join-Path $VenvsDir $ToolName
    Write-Host "[*] Instalacja izolowanego narzędzia '$ToolName' -> $ToolVenv" -ForegroundColor Cyan
    try {
        if (-not $DryRun) { New-Item -ItemType Directory -Force -Path $VenvsDir | Out-Null }
        if (-not (Test-Path $ToolVenv)) {
            Invoke-Step @($PythonBin, "-m", "venv", $ToolVenv)
        }
        $ToolPy = Join-Path $ToolVenv "Scripts\python.exe"
        $ToolPip = Join-Path $ToolVenv "Scripts\pip.exe"
        Invoke-Step @($ToolPy, "-m", "pip", "install", "--upgrade", "pip")
        if ($Update) {
            Invoke-Step @($ToolPip, "install", "--upgrade", $PkgName)
        } else {
            Invoke-Step @($ToolPip, "install", $PkgName)
        }
        if (-not $DryRun) {
            & $ToolPip check
            if ($LASTEXITCODE -ne 0) {
                Write-Host "[!] Ostrzeżenie 'pip check' dla '$ToolName' — narzędzie może nadal działać." -ForegroundColor Yellow
            }
        }
        Write-Host "[+] Gotowe: $ToolName" -ForegroundColor Green
    } catch {
        Write-Host "[!] Nie udało się zainstalować '$ToolName' ($_) — kontynuuję." -ForegroundColor Yellow
        $script:FailedTools += $ToolName
    }
}

if ($DoUserScanner) { Install-IsolatedTool -ToolName "user-scanner" -PkgName "user-scanner" }
if ($DoMaigret) { Install-IsolatedTool -ToolName "maigret" -PkgName "maigret" }

if ($DoGhunt) {
    Write-Host "[*] Konfigurowanie GHUNT-Masscan -> $GhuntRepoDir" -ForegroundColor Cyan
    $GhuntCloneOk = $true
    try {
        if (-not $DryRun) { New-Item -ItemType Directory -Force -Path $ToolsDir | Out-Null }
        if (Test-Path (Join-Path $GhuntRepoDir ".git")) {
            if ($Update) { Invoke-Step @("git", "-C", $GhuntRepoDir, "pull", "--ff-only") }
        } else {
            Invoke-Step @("git", "clone", $GhuntRepoUrl, $GhuntRepoDir)
        }
    } catch {
        Write-Host "[!] Nie udało się sklonować GHUNT-Masscan ($_) — pomijam." -ForegroundColor Yellow
        $FailedTools += "GHUNT-Masscan"
        $GhuntCloneOk = $false
    }
    if ($GhuntCloneOk) {
        Install-IsolatedTool -ToolName "ghunt-masscan" -PkgName "ghunt"
        try {
            Invoke-Step @($PythonBin, (Join-Path $RootDir "scripts\patch_ghunt_masscan.py"), $GhuntRepoDir)
        } catch {
            Write-Host "[!] Ostrzeżenie podczas patchowania Google Maps w GHUNT-Masscan." -ForegroundColor Yellow
        }
    }
}

if ($RunTests) {
    Invoke-Step @($VenvPy, "-m", "unittest", "discover", "-s", (Join-Path $RootDir "tests"))
}

if ($DryRun) {
    Write-Host "[+] Zakończono symulację (-DryRun)." -ForegroundColor Green
    exit 0
}

$NamesurExe = Join-Path $VenvDir "Scripts\namesur.exe"
& $NamesurExe --doctor
if ($FailedTools.Count -gt 0) {
    Write-Host "`n[!] Rdzeń działa, ale nie zainstalowały się opcjonalne narzędzia: $($FailedTools -join ', ')" -ForegroundColor Yellow
} else {
    Write-Host "`n[+] Instalacja zakończona!" -ForegroundColor Green
}
Write-Host "  1) Web UI (najprostszy):   .venv\Scripts\namesur.exe --web-gui"
Write-Host "  2) TUI (terminal):         .venv\Scripts\namesur.exe --ui"
Write-Host "  3) Check 1 email (v2):     .venv\Scripts\namesur.exe --email alice@example.com"
if ($DoGhunt) {
    Write-Host "  Krok ręczny dla GHunt:     .tools\venvs\ghunt-masscan\Scripts\ghunt.exe login"
}

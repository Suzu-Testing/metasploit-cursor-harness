<#
.SYNOPSIS
  Start msfdb and msfrpcd in WSL using credentials from .env
.DESCRIPTION
  Reads MSF_USER and MSF_PASSWORD from the project .env file,
  starts the Metasploit database, then launches msfrpcd on 127.0.0.1:55553.
  Verifies the port is listening before exiting.
#>

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot

# Parse .env
$envFile = Join-Path $projectRoot '.env'
if (-not (Test-Path $envFile)) {
    Write-Error ".env file not found at $envFile. Copy .env.example and fill in credentials."
    exit 1
}

$envVars = @{}
Get-Content $envFile | ForEach-Object {
    $line = $_.Trim()
    if ($line -and -not $line.StartsWith('#') -and $line.Contains('=')) {
        $parts = $line -split '=', 2
        $envVars[$parts[0].Trim()] = $parts[1].Trim().Trim('"').Trim("'")
    }
}

$user = $envVars['MSF_USER']
$pass = $envVars['MSF_PASSWORD']
$rpcHost = if ($envVars['MSF_HOST']) { $envVars['MSF_HOST'] } else { '127.0.0.1' }
$port = if ($envVars['MSF_PORT']) { $envVars['MSF_PORT'] } else { '55553' }

if (-not $user -or -not $pass) {
    Write-Error "MSF_USER and MSF_PASSWORD must be set in .env"
    exit 1
}

Write-Host "Starting msfdb..."
wsl -e bash -lc "sudo msfdb start 2>&1"

Write-Host "Checking for existing msfrpcd on port $port..."
$existing = wsl -e bash -lc "ss -tlnp 2>/dev/null | grep $port"
if ($existing) {
    Write-Host "msfrpcd already listening on $port"
} else {
    Write-Host "Starting msfrpcd (user=$user, host=$rpcHost, port=$port, no SSL)..."
    # WP-76a: hand credentials to WSL via the environment (WSLENV), not
    # by interpolating them into the wsl.exe command line, where other
    # Windows processes could read them and where shell metacharacters
    # in a password would break (or inject into) the bash command.
    # Residual (documented, unavoidable with msfrpcd): inside WSL the
    # daemon still receives the password through its -P argv flag,
    # because msfrpcd offers no environment option for it, so it remains
    # visible in the WSL process list while the daemon runs. Accepted
    # for the loopback, single-operator host this frozen harness
    # targets; rotate the password if the host is shared.
    $env:MSF_USER = $user
    $env:MSF_PASSWORD = $pass
    $env:MSF_HOST = $rpcHost
    $env:MSF_PORT = $port
    $wslEnvParts = @()
    if ($env:WSLENV) { $wslEnvParts += $env:WSLENV }
    $wslEnvParts += @('MSF_USER', 'MSF_PASSWORD', 'MSF_HOST', 'MSF_PORT')
    $env:WSLENV = $wslEnvParts -join ':'
    wsl -e bash -lc 'msfrpcd -U "$MSF_USER" -P "$MSF_PASSWORD" -S -a "$MSF_HOST" -p "$MSF_PORT" 2>&1'
    Start-Sleep -Seconds 3
}

$check = wsl -e bash -lc "ss -tlnp 2>/dev/null | grep $port"
if ($check) {
    Write-Host "msfrpcd is listening on ${rpcHost}:${port}"
} else {
    Write-Error "msfrpcd failed to start on ${rpcHost}:${port}"
    exit 1
}

# Installs the latest signing agent on Windows (per user, no admin rights):
#
#   irm https://agent.stella.org.pe/install.ps1 | iex
#
# Downloads the installer listed in latest.json, checks its SHA-256 and runs it silently. A file
# downloaded this way carries no "downloaded from the internet" mark, so SmartScreen does not
# block it. $env:STELLA_AGENT_URL overrides the download domain.
& {
  $ErrorActionPreference = 'Stop'
  $ProgressPreference = 'SilentlyContinue'
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

  $base = if ($env:STELLA_AGENT_URL) { $env:STELLA_AGENT_URL.TrimEnd('/') } else { 'https://agent.stella.org.pe' }
  if (-not [Environment]::Is64BitOperatingSystem) { throw 'El agente solo está disponible para Windows de 64 bits.' }

  $latest = Invoke-RestMethod -UseBasicParsing "$base/stella-sign-agent/latest.json"
  $i = $latest.installers.windows
  if (-not $i -or -not $i.url -or -not $i.sha256 -or $i.file -match '[\\/]') { throw 'latest.json no tiene un instalador válido para Windows.' }

  $dir = Join-Path ([IO.Path]::GetTempPath()) ("stella-sign-" + [guid]::NewGuid())
  New-Item -ItemType Directory -Path $dir | Out-Null
  try {
    $exe = Join-Path $dir $i.file
    Write-Host "Descargando el agente de firma $($latest.version) para Windows..."
    Invoke-WebRequest -UseBasicParsing -Uri $i.url -OutFile $exe
    $actual = (Get-FileHash -Algorithm SHA256 $exe).Hash.ToLowerInvariant()
    if ($actual -ne $i.sha256.ToLowerInvariant()) { throw "SHA-256 no coincide (esperado $($i.sha256), obtenido $actual)." }
    Write-Host 'SHA-256 verificado. Instalando...'
    # Not -Wait: it also waits for child processes, and the installer leaves the agent running.
    $p = Start-Process -FilePath $exe -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART' -PassThru
    $null = $p.Handle  # keeps ExitCode available after exit (Windows PowerShell 5.1)
    if (-not $p.WaitForExit(600000)) { throw 'El instalador no terminó en 10 minutos.' }
    if ($p.ExitCode -ne 0) { throw "El instalador terminó con código $($p.ExitCode)." }
  } finally {
    Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue
  }

  foreach ($n in 1..10) {
    try {
      Invoke-WebRequest -UseBasicParsing -TimeoutSec 2 'http://127.0.0.1:8790/health' | Out-Null
      Write-Host "Listo: el agente $($latest.version) está en ejecución (http://127.0.0.1:8790/health)."
      return
    } catch { Start-Sleep -Seconds 1 }
  }
  Write-Host 'Instalado. El agente se inicia con la sesión; si no responde en http://127.0.0.1:8790/health, cierre y vuelva a abrir la sesión.'
}

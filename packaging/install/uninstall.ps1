# Uninstalls the signing agent on Windows (per user, no admin rights):
#
#   irm https://agent.stella.org.pe/uninstall.ps1 | iex
#
# Runs the installer's own uninstaller silently: it stops the agent and removes the program and
# its start at login. Each user's configuration (%APPDATA%\stella-sign) and signing audit log
# (%LOCALAPPDATA%\stella-sign) are kept.
& {
  $ErrorActionPreference = 'Stop'
  $app = Join-Path $env:LOCALAPPDATA 'Programs\stella-sign'
  $uninstaller = Join-Path $app 'unins000.exe'
  $run = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'

  if (Test-Path $uninstaller) {
    Write-Host 'Desinstalando el agente de firma...'
    $p = Start-Process -FilePath $uninstaller -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART' -PassThru
    $null = $p.Handle  # keeps ExitCode available after exit (Windows PowerShell 5.1)
    if (-not $p.WaitForExit(120000)) { throw 'El desinstalador no terminó en 2 minutos.' }
    if ($p.ExitCode -ne 0) { throw "El desinstalador terminó con código $($p.ExitCode)." }
    # It relaunches itself from a temporary copy and returns at once: wait until it is done.
    foreach ($n in 1..60) {
      if (-not (Test-Path $uninstaller)) { break }
      Start-Sleep -Seconds 1
    }
    if (Test-Path $uninstaller) { throw "El desinstalador no terminó; revise $app." }
  } elseif ((Test-Path $app) -or (Get-ItemProperty $run -Name StellaSignAgent -ErrorAction SilentlyContinue)) {
    # Copied by hand or a broken install: undo what the installer does.
    Write-Host 'Desinstalando el agente de firma...'
    Get-Process stella-sign-agent -ErrorAction SilentlyContinue | Stop-Process -Force
    Remove-ItemProperty $run -Name StellaSignAgent -ErrorAction SilentlyContinue
    Remove-Item -Recurse -Force $app -ErrorAction SilentlyContinue
  } else {
    Write-Host 'El agente de firma no está instalado.'
    return
  }

  Write-Host 'Listo: el agente de firma se desinstaló.'
  foreach ($d in (Join-Path $env:APPDATA 'stella-sign'), (Join-Path $env:LOCALAPPDATA 'stella-sign')) {
    if (Test-Path $d) { Write-Host "Se conservan la configuración y la auditoría de firmas en $d (puede borrar esa carpeta)." }
  }
}

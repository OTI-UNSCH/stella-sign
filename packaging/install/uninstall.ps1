# Uninstalls the signing agent on Windows (per user, no admin rights):
#
#   irm https://agent.stella.org.pe/uninstall.ps1 | iex
#
# Runs the installer's own uninstaller silently: it stops the agent and removes the program and
# its start at login. Each user's configuration (%APPDATA%\stella-sign) and signing audit log
# (%LOCALAPPDATA%\stella-sign) are kept.
& {
  $ErrorActionPreference = 'Stop'
  function Step($t) { Write-Host '==> ' -ForegroundColor Cyan -NoNewline; Write-Host $t -ForegroundColor White }
  function Ok($t) { Write-Host 'OK  ' -ForegroundColor Green -NoNewline; Write-Host $t }

  $base = if ($env:STELLA_AGENT_URL) { $env:STELLA_AGENT_URL.TrimEnd('/') } else { 'https://agent.stella.org.pe' }
  $app = Join-Path $env:LOCALAPPDATA 'Programs\stella-sign'
  $uninstaller = Join-Path $app 'unins000.exe'
  $run = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'

  if (Test-Path $uninstaller) {
    Step 'Uninstalling the signing agent'
    $p = Start-Process -FilePath $uninstaller -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART' -PassThru
    $null = $p.Handle  # keeps ExitCode available after exit (Windows PowerShell 5.1)
    if (-not $p.WaitForExit(120000)) { throw 'The uninstaller did not finish in 2 minutes.' }
    if ($p.ExitCode -ne 0) { throw "The uninstaller exited with code $($p.ExitCode)." }
    # It relaunches itself from a temporary copy and returns at once: wait until it is done.
    foreach ($n in 1..60) {
      if (-not (Test-Path $uninstaller)) { break }
      Start-Sleep -Seconds 1
    }
    if (Test-Path $uninstaller) { throw "The uninstaller did not finish; check $app." }
  } elseif ((Test-Path $app) -or (Get-ItemProperty $run -Name StellaSignAgent -ErrorAction SilentlyContinue)) {
    # Copied by hand or a broken install: undo what the installer does.
    Step 'Uninstalling the signing agent'
    Get-Process stella-sign-agent -ErrorAction SilentlyContinue | Stop-Process -Force
    Remove-ItemProperty $run -Name StellaSignAgent -ErrorAction SilentlyContinue
    Remove-Item -Recurse -Force $app -ErrorAction SilentlyContinue
  } else {
    Ok 'The signing agent is not installed'
    return
  }

  Ok 'Stopped and removed, including its start at login'
  foreach ($d in (Join-Path $env:APPDATA 'stella-sign'), (Join-Path $env:LOCALAPPDATA 'stella-sign')) {
    if (Test-Path $d) { Write-Host "    Kept your settings and signing audit log in $d (delete it if you no longer need it)" -ForegroundColor DarkGray }
  }
  Write-Host ''
  Write-Host '  Install again: ' -ForegroundColor DarkGray -NoNewline
  Write-Host "irm $base/install.ps1 | iex"
  Write-Host ''
}

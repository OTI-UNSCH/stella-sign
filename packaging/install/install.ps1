# Installs the latest signing agent on Windows (per user, no admin rights):
#
#   irm https://agent.stella.org.pe/install.ps1 | iex
#
# Downloads the installer listed in latest.json, checks its SHA-256 and runs it silently. A file
# downloaded this way carries no "downloaded from the internet" mark, so SmartScreen does not
# block it. $env:STELLA_AGENT_URL overrides the download domain. $env:STELLA_CHANNEL = 'beta'
# installs the newest version including pre-releases (-alpha, -beta, -rc):
#
#   $env:STELLA_CHANNEL = 'beta'; irm https://agent.stella.org.pe/install.ps1 | iex
& {
  $ErrorActionPreference = 'Stop'
  $ProgressPreference = 'SilentlyContinue'
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

  function Step($t) { Write-Host '==> ' -ForegroundColor Cyan -NoNewline; Write-Host $t -ForegroundColor White }
  function Ok($t, $dim) {
    Write-Host 'OK  ' -ForegroundColor Green -NoNewline; Write-Host $t -NoNewline
    if ($dim) { Write-Host " $dim" -ForegroundColor DarkGray } else { Write-Host '' }
  }
  function Warn($t) { Write-Host '!   ' -ForegroundColor Yellow -NoNewline; Write-Host $t }
  $tty = -not [Console]::IsOutputRedirected

  # Streams $url to $out, drawing "  [##########----------]  52%  6.1 / 11.8 MB" on a console.
  function Download($url, $out) {
    $res = [Net.WebRequest]::Create($url).GetResponse()
    try {
      $total = $res.ContentLength
      $in = $res.GetResponseStream()
      $file = [IO.File]::Create($out)
      try {
        $buf = New-Object byte[] 65536
        $done = 0; $shown = -1
        while (($n = $in.Read($buf, 0, $buf.Length)) -gt 0) {
          $file.Write($buf, 0, $n); $done += $n
          if ($tty -and $total -gt 0) {
            $pct = [int][Math]::Floor($done * 100 / $total)
            if ($pct -ne $shown) {
              $shown = $pct; $full = [int][Math]::Floor($pct * 28 / 100)
              Write-Host "`r  " -NoNewline
              Write-Host (([string][char]0x2588) * $full) -ForegroundColor Cyan -NoNewline
              Write-Host (([string][char]0x2591) * (28 - $full)) -ForegroundColor DarkGray -NoNewline
              Write-Host (' {0,3}%  {1:N1} / {2:N1} MB ' -f $pct, ($done / 1MB), ($total / 1MB)) -NoNewline
            }
          }
        }
        if ($tty -and $total -gt 0) { Write-Host '' }
      } finally { $file.Dispose(); $in.Dispose() }
    } finally { $res.Dispose() }
  }

  $base = if ($env:STELLA_AGENT_URL) { $env:STELLA_AGENT_URL.TrimEnd('/') } else { 'https://agent.stella.org.pe' }
  $channel = if ($env:STELLA_CHANNEL) { $env:STELLA_CHANNEL } else { 'stable' }
  $manifest = switch ($channel) {
    'stable' { 'latest.json' }
    'beta' { 'latest-beta.json' }
    default { throw "STELLA_CHANNEL must be stable or beta, not $channel." }
  }
  if (-not [Environment]::Is64BitOperatingSystem) { throw 'The agent is only available for 64-bit Windows.' }

  try { $latest = Invoke-RestMethod -UseBasicParsing "$base/stella-sign-agent/$manifest" }
  catch {
    # No beta channel published yet: the stable version is the newest.
    if ($manifest -ne 'latest-beta.json') { throw }
    $manifest = 'latest.json'
    $latest = Invoke-RestMethod -UseBasicParsing "$base/stella-sign-agent/$manifest"
  }
  $i = $latest.installers.windows
  if (-not $i -or -not $i.url -or -not $i.sha256 -or $i.file -match '[\\/]') { throw "$manifest has no valid installer for Windows." }

  Write-Host ''
  Write-Host '  UNSCH digital signature agent ' -ForegroundColor White -NoNewline
  Write-Host $latest.version -ForegroundColor Cyan -NoNewline
  Write-Host ' for Windows' -NoNewline
  if ($channel -eq 'beta') { Write-Host ' (beta channel)' -ForegroundColor Yellow } else { Write-Host '' }
  Write-Host ''

  $dir = Join-Path ([IO.Path]::GetTempPath()) ("stella-sign-" + [guid]::NewGuid())
  New-Item -ItemType Directory -Path $dir | Out-Null
  try {
    $exe = Join-Path $dir $i.file
    Step "Downloading $($i.file)"
    Download $i.url $exe
    $actual = (Get-FileHash -Algorithm SHA256 $exe).Hash.ToLowerInvariant()
    if ($actual -ne $i.sha256.ToLowerInvariant()) { throw "SHA-256 mismatch (expected $($i.sha256), got $actual)." }
    Ok 'SHA-256 verified' $actual

    Step 'Installing'
    # Not -Wait: it also waits for child processes, and the installer leaves the agent running.
    $p = Start-Process -FilePath $exe -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART' -PassThru
    $null = $p.Handle  # keeps ExitCode available after exit (Windows PowerShell 5.1)
    if (-not $p.WaitForExit(600000)) { throw 'The installer did not finish in 10 minutes.' }
    if ($p.ExitCode -ne 0) { throw "The installer exited with code $($p.ExitCode)." }
    Ok 'Installed; it starts by itself at every login'
  } finally {
    Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue
  }

  # The installer already waits for the agent; this covers an installer that could not start it.
  $health = 'http://127.0.0.1:8790/health'
  $agentExe = Join-Path $env:LOCALAPPDATA 'Programs\stella-sign\stella-sign-agent.exe'
  $running = $false
  foreach ($n in 1..40) {
    try { Invoke-WebRequest -UseBasicParsing -TimeoutSec 1 $health | Out-Null; $running = $true; break }
    catch {
      if ($n -eq 6 -and -not (Get-Process stella-sign-agent -ErrorAction SilentlyContinue) -and (Test-Path $agentExe)) {
        Start-Process -FilePath $agentExe -ArgumentList 'serve' -WindowStyle Hidden
      }
      Start-Sleep -Milliseconds 500
    }
  }
  if ($running) { Ok "Agent $($latest.version) is running" $health }
  else { Warn "The agent does not answer on $health yet: open it from $agentExe or sign out and back in" }

  Write-Host ''
  Write-Host '  Uninstall: ' -ForegroundColor DarkGray -NoNewline
  Write-Host "irm $base/uninstall.ps1 | iex"
  Write-Host ''
}

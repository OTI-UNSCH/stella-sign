; Instalador de Windows del agente de firma (Inno Setup 6.3+), por usuario y sin administrador.
;
;   iscc /DAppVersion=0.2.0 /DFileVersion=0.2.0 /DBinDir=target\release /DConfigFile=dist\agent.toml /DOutDir=dist ^
;        packaging\windows\stella-sign-agent.iss
;
; Instala en %LOCALAPPDATA%\Programs\stella-sign, arranca el agente al iniciar sesión (HKCU\...\Run),
; lo inicia al terminar y espera a que responda en /health antes de cerrar, para que la página que
; lo pidió lo detecte en cuanto el usuario vuelve. El DNIe necesita además el controlador de RENIEC
; instalado en la PC.

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
; Windows file versions are numbers only: 0.5.0-beta.1 is stored as 0.5.0 (the name and the
; "Programs and Features" entry keep the full version).
#ifndef FileVersion
  #define FileVersion "0.0.0"
#endif
#ifndef BinDir
  #define BinDir "..\..\target\release"
#endif
#ifndef ConfigFile
  #define ConfigFile "..\..\dist\agent.toml"
#endif
#ifndef AgentPort
  #define AgentPort "8790"
#endif
#ifndef OutDir
  #define OutDir "..\..\dist"
#endif

[Setup]
AppId={{5B0E8C7A-3F2D-4C61-9B7E-2A9D6C1E4F80}
AppName=Agente de firma digital UNSCH
AppVersion={#AppVersion}
AppVerName=Agente de firma digital UNSCH {#AppVersion}
VersionInfoVersion={#FileVersion}
VersionInfoProductTextVersion={#AppVersion}
AppPublisher=Universidad Nacional de San Cristóbal de Huamanga
DefaultDirName={localappdata}\Programs\stella-sign
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir={#OutDir}
OutputBaseFilename=stella-sign-agent-{#AppVersion}-windows-x64-setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayName=Agente de firma digital UNSCH
UninstallDisplayIcon={app}\stella-sign-agent.exe

[Languages]
Name: "es"; MessagesFile: "compiler:Languages\Spanish.isl"

[Files]
Source: "{#BinDir}\stella-sign-agent.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#ConfigFile}"; DestDir: "{app}"; DestName: "agent.toml"; Flags: ignoreversion

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; \
  ValueName: "StellaSignAgent"; ValueData: """{app}\stella-sign-agent.exe"" serve"; Flags: uninsdeletevalue

[UninstallRun]
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM stella-sign-agent.exe"; Flags: runhidden; RunOnceId: "StopAgent"

[Code]
// An update must replace the running executable: stop it first.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Code: Integer;
begin
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM stella-sign-agent.exe', '', SW_HIDE,
    ewWaitUntilTerminated, Code);
  Result := '';
end;

function AgentAnswers(): Boolean;
var
  Http: Variant;
begin
  Result := False;
  try
    Http := CreateOleObject('WinHttp.WinHttpRequest.5.1');
    Http.SetTimeouts(1000, 1000, 1000, 1000);
    Http.Open('GET', 'http://127.0.0.1:{#AgentPort}/health', False);
    Http.Send('');
    Result := Http.Status = 200;
  except
    Result := False;
  end;
end;

// Starts the agent and waits (up to 30 s) until it answers, so the web page finds it right away.
// The first start of a new unsigned .exe can take seconds while Defender scans it.
procedure StartAgent();
var
  Code, I: Integer;
begin
  WizardForm.StatusLabel.Caption := 'Iniciando el agente de firma...';
  if not Exec(ExpandConstant('{app}\stella-sign-agent.exe'), 'serve', '', SW_HIDE, ewNoWait, Code) then
  begin
    Log('No se pudo iniciar el agente: ' + SysErrorMessage(Code));
    Exit;
  end;
  for I := 1 to 60 do
  begin
    if AgentAnswers() then
    begin
      Log(Format('El agente responde en /health tras %d ms', [(I - 1) * 500]));
      Exit;
    end;
    Sleep(500);
  end;
  Log('El agente no respondió en /health en 30 s');
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
    StartAgent();
end;

; Instalador de Windows del agente de firma (Inno Setup 6.3+), por usuario y sin administrador.
;
;   iscc /DAppVersion=0.2.0 /DFileVersion=0.2.0 /DBinDir=target\release /DConfigFile=dist\agent.toml /DOutDir=dist ^
;        packaging\windows\stella-sign-agent.iss
;
; Instala en %LOCALAPPDATA%\Programs\stella-sign, arranca el agente al iniciar sesión (HKCU\...\Run)
; y lo inicia al terminar. El DNIe necesita además el controlador de RENIEC instalado en la PC.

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

[Run]
Filename: "{app}\stella-sign-agent.exe"; Parameters: "serve"; Flags: nowait runhidden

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

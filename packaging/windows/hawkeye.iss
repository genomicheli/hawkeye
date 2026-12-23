; Inno Setup Script for Hawkeye Windows Desktop Package (per-user install, no UAC prompt)
#ifndef MyAppVersion
  #define MyAppVersion "2.0.0"
#endif

[Setup]
AppId={{8D6E41B2-57E0-4F4A-9B3C-7E89A214C501}
AppName=Hawkeye
AppVersion={#MyAppVersion}
AppPublisher=Hawkeye
DefaultDirName={localappdata}\Hawkeye
DefaultGroupName=Hawkeye
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
DisableProgramGroupPage=yes
OutputDir=..\..\dist\packages
OutputBaseFilename=Hawkeye-Setup-win64
SetupIconFile=..\..\frontend\assets\favicon.ico
UninstallDisplayIcon={app}\Hawkeye.exe
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes

[Languages]
Name: "spanish"; MessagesFile: "compiler:Languages\Spanish.isl"

[Tasks]
Name: "desktopicon"; Description: "Crear un acceso directo en el Escritorio"; GroupDescription: "Accesos directos:"

[Files]
; Root launcher (Hawkeye.exe + stdlib _internal) — stays untouched while updating versions\<ver>\
Source: "..\..\dist\win-stage\launcher\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
; Initial seeded core version under versions\<MyAppVersion>\
Source: "..\..\dist\win-stage\versions\*"; DestDir: "{app}\versions"; Flags: ignoreversion recursesubdirs createallsubdirs
; Initial current.json only if not already updated to a newer version
Source: "..\..\dist\win-stage\current.json"; DestDir: "{app}"; Flags: onlyifdoesntexist

[Icons]
Name: "{autoprograms}\Hawkeye"; Filename: "{app}\Hawkeye.exe"; WorkingDir: "{app}"
Name: "{autodesktop}\Hawkeye"; Filename: "{app}\Hawkeye.exe"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "{app}\Hawkeye.exe"; Description: "Abrir Hawkeye ahora"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
; Clean auto-updated versions & staging on uninstall while preserving user SQLite history in {app}\data
Type: filesandordirs; Name: "{app}\versions"
Type: filesandordirs; Name: "{app}\staging"
Type: files; Name: "{app}\current.json"
Type: files; Name: "{app}\policy_cache.json"

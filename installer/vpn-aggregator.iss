#ifndef AppVersion
  #error AppVersion must be supplied by cargo xtask installer
#endif

[Setup]
AppName=VPN Aggregator
AppVersion={#AppVersion}
VersionInfoVersion={#AppVersion}.0
VersionInfoDescription=VPN Aggregator для Windows x64
DefaultDirName={autopf}\VPN Aggregator
DisableDirPage=yes
DisableProgramGroupPage=yes
WizardStyle=modern dynamic
SetupArchitecture=x64
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
MinVersion=10.0
SetupIconFile=app.ico
UninstallDisplayIcon={app}\app.ico
CloseApplications=no
RestartApplications=no
Compression=lzma2
SolidCompression=yes
#ifdef SmokeTest
AppId=VpnAggregatorIsolatedTest
PrivilegesRequired=lowest
CreateUninstallRegKey=no
UsePreviousAppDir=no
#else
AppId={{0899335C-752E-49B6-8663-7F0F60D400B6}
PrivilegesRequired=admin
AppMutex=Global\VpnAggregator.WireGuardNT.Tunnel
#endif

[Languages]
Name: "ru"; MessagesFile: "compiler:Languages\Russian.isl"

[Files]
Source: "{#Bundle}\vpn_aggregator.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Bundle}\wireguard.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Bundle}\wfp\ProtonVPN.CalloutDriver.inf"; DestDir: "{app}\wfp"; Flags: ignoreversion
Source: "{#Bundle}\wfp\ProtonVPN.CalloutDriver.sys"; DestDir: "{app}\wfp"; Flags: ignoreversion
Source: "{#Bundle}\wfp\protonvpn.calloutdriver.cat"; DestDir: "{app}\wfp"; Flags: ignoreversion
Source: "{#Bundle}\LICENSE-WireGuardNT.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Bundle}\LICENSE-Proton.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Bundle}\ProtonVPN.CalloutDriver-source.zip"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Bundle}\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "app.ico"; DestDir: "{app}"; Flags: ignoreversion

#ifndef SmokeTest
[Tasks]
Name: "desktopicon"; Description: "Создать ярлык на рабочем столе"; Flags: unchecked

[Icons]
Name: "{autoprograms}\VPN Aggregator"; Filename: "{app}\vpn_aggregator.exe"; IconFilename: "{app}\app.ico"; Comment: "Для подключения запустите от имени администратора"
Name: "{autodesktop}\VPN Aggregator"; Filename: "{app}\vpn_aggregator.exe"; IconFilename: "{app}\app.ico"; Tasks: desktopicon; Comment: "Для подключения запустите от имени администратора"

[Run]
Filename: "{app}\vpn_aggregator.exe"; Parameters: "--install-wfp"; Description: "Установить ProtonVPN Callout (только для фильтрации по приложениям)"; MinVersion: 10.0.18362; Flags: postinstall unchecked skipifsilent runascurrentuser waituntilterminated
#endif

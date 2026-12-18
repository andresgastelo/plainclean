; PC Junk Cleaner Antivirus - Inno Setup script
; =====================================================================
; Build (on Windows, Inno Setup 6.1 or newer - DownloadTemporaryFile):
;   1. Build the app first so ..\dist\PC-Junk-Cleaner-Antivirus.exe exists
;      (see ..\INSTALL.md; PyInstaller --onefile --windowed).
;   2. Compile:  ISCC.exe installer\PC-Junk-Cleaner-Antivirus.iss
;      Output:    installer\Output\PC-Junk-Cleaner-Antivirus-Setup.exe
;
; ClamAV policy (see ..\THIRD_PARTY_NOTICES.md):
;   * ClamAV is NOT bundled in this installer and is NOT redistributed
;     by us. No ClamAV binary is in this repository.
;   * If ClamAV is already installed, nothing is downloaded.
;   * If ClamAV is missing, an UNCHECKED task checkbox offers to
;     download the official ClamAV installer directly from
;     https://www.clamav.net/downloads and run it. Nothing is
;     downloaded unless the user ticks that box (explicit consent),
;     or explicitly passes /TASKS=installclamav on the command line.
;   * The downloaded MSI is only run after Authenticode verification
;     (valid signature, Cisco signer). If verification fails, the MSI
;     is not run (fail closed) and the user is pointed at clamav.net.
;   * ClamAV is a separate program by Cisco Talos, licensed under the
;     GNU General Public License version 2 (GPLv2). It is not
;     rebranded, modified, or linked into this app; the app only runs
;     freshclam.exe / clamscan.exe as separate processes.
; =====================================================================

#define MyAppName "PC Junk Cleaner Antivirus"
#define MyAppVersion "0.1.0"
#define MyAppPublisher "Percy Trujillo"
#define MyAppExeName "PC-Junk-Cleaner-Antivirus.exe"
#define ClamAVDownloadsPage "https://www.clamav.net/downloads"

[Setup]
; A fixed AppId so upgrades/uninstall work across versions.
AppId={{7E3A9C41-5B2D-4F8A-9E6C-1D4B8A2F0C57}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
; Our own MIT license, then a notices page covering ClamAV (GPLv2).
LicenseFile=..\LICENSE
InfoBeforeFile=..\THIRD_PARTY_NOTICES.md
OutputDir=Output
OutputBaseFilename=PC-Junk-Cleaner-Antivirus-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayIcon={app}\{#MyAppExeName}
; NOTE: sign the resulting Setup.exe per ..\SIGNING.md before release.

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Additional shortcuts:"
; Only shown when ClamAV was not detected, and UNCHECKED by default:
; downloading third-party software requires explicit user consent.
; Silent installs likewise download nothing unless the operator
; explicitly passes /TASKS=installclamav (that flag is the consent).
Name: "installclamav"; Description: "Download and install ClamAV (official installer from clamav.net, GPLv2, by Cisco Talos) - required for antivirus database updates"; GroupDescription: "Antivirus engine (not detected on this PC):"; Flags: unchecked; Check: not ClamAVInstalled

[Files]
Source: "..\dist\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\THIRD_PARTY_NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\INSTALL.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "install.ps1"; DestDir: "{app}\installer"; Flags: ignoreversion
; Deliberately NO ClamAV files here: no freshclam.exe, clamscan.exe,
; .msi or .zip is bundled or redistributed by this installer.

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Launch {#MyAppName}"; Flags: nowait postinstall skipifsilent

[Code]
{ ---- ClamAV detection: registry + known install locations ----
  Mirrors antivirus.py _clamav_candidate_dirs(): official installer
  location, 32-bit location, portable C:\ClamAV, and the registry
  values HKLM\Software\ClamAV ConfDir / DataDir (and WOW6432Node). }
function ClamAVInDir(const Dir: String): Boolean;
begin
  Result := (Dir <> '') and
    (FileExists(AddBackslash(Dir) + 'freshclam.exe') or
     FileExists(AddBackslash(Dir) + 'clamscan.exe'));
end;

function ClamAVInstalled: Boolean;
var
  Dir: String;
begin
  Result :=
    FileExists('C:\Program Files\ClamAV\freshclam.exe') or
    FileExists('C:\Program Files (x86)\ClamAV\freshclam.exe') or
    ClamAVInDir(ExpandConstant('{commonpf64}\ClamAV')) or
    ClamAVInDir(ExpandConstant('{commonpf32}\ClamAV')) or
    ClamAVInDir('C:\ClamAV');
  if Result then
    Exit;
  if RegQueryStringValue(HKLM64, 'Software\ClamAV', 'ConfDir', Dir) then
    Result := ClamAVInDir(Dir) or ClamAVInDir(ExtractFileDir(Dir));
  if (not Result) and
     RegQueryStringValue(HKLM64, 'Software\ClamAV', 'DataDir', Dir) then
    Result := ClamAVInDir(Dir) or ClamAVInDir(ExtractFileDir(Dir));
  if (not Result) and
     RegQueryStringValue(HKLM32, 'Software\WOW6432Node\ClamAV', 'ConfDir', Dir) then
    Result := ClamAVInDir(Dir) or ClamAVInDir(ExtractFileDir(Dir));
  if (not Result) and
     RegQueryStringValue(HKLM32, 'Software\WOW6432Node\ClamAV', 'DataDir', Dir) then
    Result := ClamAVInDir(Dir) or ClamAVInDir(ExtractFileDir(Dir));
end;

function OnDownloadProgress(const Url, FileName: String;
  const Progress, ProgressMax: Int64): Boolean;
begin
  Result := True;
end;

{ Find the current official Windows MSI on the clamav.net downloads
  page instead of hard-coding a versioned URL that will rot. Only
  https URLs on clamav.net / www.clamav.net are accepted; anything
  else (unofficial mirrors included) is refused. }
function FindOfficialClamAVMsiUrl(const PageFile: String): String;
var
  Html, Arch, Needle, Href: String;
  P, HrefStart, HrefEnd: Integer;
begin
  Result := '';
  if not LoadStringFromFile(PageFile, Html) then
    Exit;
  Arch := UpperCase(GetEnv('PROCESSOR_ARCHITECTURE'));
  if Arch = 'ARM64' then
    Needle := '.win.arm64.msi"'
  else if Arch = 'X86' then
    Needle := '.win.win32.msi"'
  else
    Needle := '.win.x64.msi"';
  P := Pos(Needle, LowerCase(Html));
  if P = 0 then
    Exit;
  { Walk back to the opening href=" of this link. }
  HrefStart := P;
  while (HrefStart > 1) and
        (LowerCase(Copy(Html, HrefStart, 6)) <> 'href="') do
    Dec(HrefStart);
  if LowerCase(Copy(Html, HrefStart, 6)) <> 'href="' then
    Exit;
  HrefStart := HrefStart + 6;
  HrefEnd := P + Length(Needle) - 1; { position of the closing quote }
  Href := Copy(Html, HrefStart, HrefEnd - HrefStart);
  if Copy(Href, 1, 1) = '/' then
    Href := 'https://www.clamav.net' + Href;
  if (Pos('https://www.clamav.net/', Href) = 1) or
     (Pos('https://clamav.net/', Href) = 1) then
    Result := Href
  else
    Log('Refusing non-official ClamAV download URL: ' + Href);
end;

{ Fail closed: run the MSI only if its Authenticode signature is
  Valid and the signer is Cisco. SHA256 pinning guidance for release
  managers is in INSTALL.md / install.ps1 (-ClamAVSha256). }
function VerifyAuthenticode(const MsiPath: String): Boolean;
var
  ResultCode: Integer;
  Cmd: String;
begin
  Cmd := '-NoProfile -ExecutionPolicy Bypass -Command "' +
    '$s = Get-AuthenticodeSignature -LiteralPath ''' + MsiPath + '''; ' +
    'if ($s.Status -eq ''Valid'' -and ' +
    '$s.SignerCertificate.Subject -match ''Cisco'') { exit 0 } else { exit 1 }"';
  Result := Exec('powershell.exe', Cmd, '', SW_HIDE,
    ewWaitUntilTerminated, ResultCode) and (ResultCode = 0);
end;

procedure DownloadAndInstallClamAV;
var
  PageFile, MsiUrl, MsiFile: String;
  ResultCode: Integer;
begin
  PageFile := ExpandConstant('{tmp}\clamav-downloads.html');
  MsiFile := ExpandConstant('{tmp}\clamav-official.msi');
  try
    DownloadTemporaryFile('{#ClamAVDownloadsPage}',
      'clamav-downloads.html', '', @OnDownloadProgress);
    MsiUrl := FindOfficialClamAVMsiUrl(PageFile);
    if MsiUrl = '' then
      RaiseException('Could not find an official ClamAV Windows installer ' +
        'link on {#ClamAVDownloadsPage}.');
    Log('Downloading official ClamAV installer: ' + MsiUrl);
    DownloadTemporaryFile(MsiUrl, 'clamav-official.msi', '',
      @OnDownloadProgress);
    if not VerifyAuthenticode(MsiFile) then
      RaiseException('The downloaded ClamAV installer failed Authenticode ' +
        'verification (valid Cisco signature required). It was NOT run.');
    if not Exec('msiexec.exe',
        '/i "' + MsiFile + '" /passive /norestart', '', SW_SHOW,
        ewWaitUntilTerminated, ResultCode) then
      RaiseException('Could not start the ClamAV installer (msiexec).');
    if (ResultCode <> 0) and (ResultCode <> 3010) then
      RaiseException('The ClamAV installer exited with code ' +
        IntToStr(ResultCode) + '.');
    if not ClamAVInstalled then
      RaiseException('ClamAV installer finished but freshclam.exe was ' +
        'not found in C:\Program Files\ClamAV afterwards.');
  except
    MsgBox('ClamAV was not installed: ' + GetExceptionMessage + #13#10#13#10 +
      'PC Junk Cleaner Antivirus is installed, but antivirus protection ' +
      'is unavailable until ClamAV is present. You can install the ' +
      'official ClamAV for Windows yourself from ' +
      '{#ClamAVDownloadsPage} (GPLv2, by Cisco Talos) and then re-run ' +
      'this app. Keep Microsoft Defender turned on either way.',
      mbError, MB_OK);
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    { Consent gate: only the ticked task (or an explicit
      /TASKS=installclamav) triggers any download. }
    if WizardIsTaskSelected('installclamav') and not ClamAVInstalled then
      DownloadAndInstallClamAV
    else if not ClamAVInstalled then
      Log('ClamAV not detected and download not consented to; ' +
        'skipping ClamAV download.');
  end;
end;

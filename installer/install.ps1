<#
.SYNOPSIS
    Fallback installer for PC Junk Cleaner Antivirus (no Inno Setup needed).

.DESCRIPTION
    Copies PC-Junk-Cleaner-Antivirus.exe (plus LICENSE,
    THIRD_PARTY_NOTICES.md and INSTALL.md) into the install directory,
    detects an existing ClamAV for Windows install, and - only with
    explicit consent - downloads and runs the OFFICIAL ClamAV installer
    from https://www.clamav.net/downloads.

    ClamAV is a separate program by Cisco Talos, licensed under the GNU
    General Public License version 2 (GPLv2). It is NOT bundled with
    this app, NOT redistributed by us, and NOT rebranded or modified;
    see THIRD_PARTY_NOTICES.md. No unofficial mirrors are ever used:
    the download URL is discovered on the official clamav.net page and
    rejected unless its host is clamav.net / www.clamav.net over HTTPS.

    Consent model:
      * Interactive run, ClamAV missing: you are asked (default: No).
      * -InstallClamAV: explicit consent to download + install ClamAV.
      * -Silent without -InstallClamAV: downloads NOTHING. Silence is
        not consent.
      * -SkipClamAV: never download, never ask.

    Verification (fail closed - the MSI is not run if any check fails):
      * Authenticode: signature Status must be Valid and the signer
        certificate subject must contain "Cisco".
      * SHA256: pass -ClamAVSha256 <hash> to pin the expected hash.
        Guidance: get the hash from a trusted source for the exact
        file name (e.g. verify the .sig PGP signature published next
        to the MSI on clamav.net, or record the hash from a first
        Authenticode-verified download and pin it for fleet rollouts).
        Without a pin, the script prints the computed SHA256 so you
        can record/compare it; Authenticode remains the hard gate.

.PARAMETER AppExe
    Path to the built app. Default: ..\dist\PC-Junk-Cleaner-Antivirus.exe
    relative to this script, then .\PC-Junk-Cleaner-Antivirus.exe.

.PARAMETER InstallDir
    Default: %ProgramFiles%\PC Junk Cleaner Antivirus (needs admin),
    falling back guidance is printed if not elevated.

.PARAMETER Silent
    No prompts; ClamAV MSI runs with msiexec /qn. Still requires
    -InstallClamAV as consent before anything is downloaded.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File installer\install.ps1

.EXAMPLE
    # Unattended, with explicit consent to fetch official ClamAV:
    powershell -ExecutionPolicy Bypass -File installer\install.ps1 -Silent -InstallClamAV

.EXAMPLE
    # App only, never touch ClamAV:
    powershell -ExecutionPolicy Bypass -File installer\install.ps1 -Silent -SkipClamAV
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$AppExe,
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'PC Junk Cleaner Antivirus'),
    [switch]$InstallClamAV,
    [switch]$SkipClamAV,
    [switch]$Silent,
    [string]$ClamAVSha256 = ''
)

$ErrorActionPreference = 'Stop'
$ClamAVDownloadsPage = 'https://www.clamav.net/downloads'
$AllowedClamAVHosts = @('clamav.net', 'www.clamav.net')

function Test-ClamAVInstalled {
    # Mirrors antivirus.py: official locations + registry ConfDir/DataDir.
    $dirs = @(
        'C:\Program Files\ClamAV',
        'C:\Program Files (x86)\ClamAV',
        'C:\ClamAV'
    )
    if ($env:ProgramFiles) { $dirs += (Join-Path $env:ProgramFiles 'ClamAV') }
    if (${env:ProgramFiles(x86)}) { $dirs += (Join-Path ${env:ProgramFiles(x86)} 'ClamAV') }
    foreach ($key in 'HKLM:\SOFTWARE\ClamAV', 'HKLM:\SOFTWARE\WOW6432Node\ClamAV') {
        try {
            $props = Get-ItemProperty -Path $key -ErrorAction Stop
            foreach ($value in $props.ConfDir, $props.DataDir) {
                if ($value) {
                    $dirs += $value
                    $dirs += (Split-Path -Parent $value)
                }
            }
        } catch { }
    }
    foreach ($dir in ($dirs | Select-Object -Unique)) {
        if ($dir -and (Test-Path (Join-Path $dir 'freshclam.exe'))) {
            return (Join-Path $dir 'freshclam.exe')
        }
    }
    return $null
}

function Get-OfficialClamAVMsiUrl {
    # Discover the current MSI on the official page; never hard-code a
    # versioned URL and never accept a non-clamav.net host.
    $arch = switch ($env:PROCESSOR_ARCHITECTURE) {
        'ARM64' { 'arm64' }
        'x86'   { 'win32' }
        default { 'x64' }
    }
    $page = Invoke-WebRequest -Uri $ClamAVDownloadsPage -UseBasicParsing
    $pattern = 'href="(?<href>[^"]*clamav-[^"]*\.win\.' + $arch + '\.msi)"'
    $match = [regex]::Match($page.Content, $pattern, 'IgnoreCase')
    if (-not $match.Success) {
        throw "No official ClamAV Windows ($arch) MSI link found on $ClamAVDownloadsPage"
    }
    $uri = [Uri]::new([Uri]$ClamAVDownloadsPage, $match.Groups['href'].Value)
    if ($uri.Scheme -ne 'https' -or $AllowedClamAVHosts -notcontains $uri.Host) {
        throw "Refusing non-official ClamAV download URL: $uri"
    }
    return $uri.AbsoluteUri
}

function Install-OfficialClamAV {
    $url = Get-OfficialClamAVMsiUrl
    $msi = Join-Path $env:TEMP 'clamav-official.msi'
    Write-Host "Downloading official ClamAV installer from $url"
    Write-Host 'ClamAV is GPLv2 software by Cisco Talos; source: https://www.clamav.net'
    Invoke-WebRequest -Uri $url -OutFile $msi -UseBasicParsing

    $hash = (Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash
    Write-Host "Downloaded MSI SHA256: $hash"
    if ($ClamAVSha256) {
        if ($hash -ne $ClamAVSha256.ToUpperInvariant()) {
            throw "SHA256 mismatch (expected $ClamAVSha256). MSI was NOT run."
        }
        Write-Host 'SHA256 pin verified.'
    } else {
        Write-Host 'No -ClamAVSha256 pin supplied; record the hash above and'
        Write-Host 'compare it via the .sig signature on clamav.net if needed.'
    }

    $sig = Get-AuthenticodeSignature -LiteralPath $msi
    if ($sig.Status -ne 'Valid' -or
        $sig.SignerCertificate.Subject -notmatch 'Cisco') {
        throw "Authenticode verification failed (Status=$($sig.Status), " +
              "Signer=$($sig.SignerCertificate.Subject)). MSI was NOT run."
    }
    Write-Host "Authenticode verified: $($sig.SignerCertificate.Subject)"

    $msiArgs = @('/i', "`"$msi`"", '/norestart')
    if ($Silent) { $msiArgs += '/qn' } else { $msiArgs += '/passive' }
    $proc = Start-Process msiexec.exe -ArgumentList $msiArgs -Wait -PassThru
    if ($proc.ExitCode -notin 0, 3010) {
        throw "ClamAV installer (msiexec) exited with code $($proc.ExitCode)."
    }
    if (-not (Test-ClamAVInstalled)) {
        throw 'ClamAV installer finished but freshclam.exe was not found ' +
              'in C:\Program Files\ClamAV afterwards.'
    }
    Write-Host 'ClamAV installed from the official clamav.net installer.'
}

# ---- locate the app exe -------------------------------------------------
$repoRoot = Split-Path -Parent $PSScriptRoot
if (-not $AppExe) {
    foreach ($candidate in @(
            (Join-Path $repoRoot 'dist\PC-Junk-Cleaner-Antivirus.exe'),
            (Join-Path $PSScriptRoot 'PC-Junk-Cleaner-Antivirus.exe'),
            (Join-Path (Get-Location) 'PC-Junk-Cleaner-Antivirus.exe'))) {
        if (Test-Path $candidate) { $AppExe = $candidate; break }
    }
}
if (-not $AppExe -or -not (Test-Path $AppExe)) {
    throw 'PC-Junk-Cleaner-Antivirus.exe not found. Build it first ' +
          '(see INSTALL.md) or pass -AppExe <path>.'
}

# ---- install the app ------------------------------------------------------
if ($PSCmdlet.ShouldProcess($InstallDir, 'Install PC Junk Cleaner Antivirus')) {
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    Copy-Item -LiteralPath $AppExe -Destination $InstallDir -Force
    foreach ($doc in 'LICENSE', 'THIRD_PARTY_NOTICES.md', 'INSTALL.md') {
        $src = Join-Path $repoRoot $doc
        if (Test-Path $src) { Copy-Item -LiteralPath $src -Destination $InstallDir -Force }
    }
    Write-Host "Installed PC Junk Cleaner Antivirus to $InstallDir"
}

# ---- ClamAV: detect, then download only with explicit consent -----------
$existing = Test-ClamAVInstalled
if ($existing) {
    Write-Host "ClamAV already installed: $existing - nothing to download."
    return
}
Write-Host 'ClamAV not detected (checked C:\Program Files\ClamAV\freshclam.exe,'
Write-Host 'the 32-bit/portable locations, and HKLM\SOFTWARE\ClamAV).'
Write-Host 'Without ClamAV the app reports "Protection unavailable" and'
Write-Host 'cannot update antivirus databases. Keep Microsoft Defender on.'

$consent = $false
if ($SkipClamAV) {
    Write-Host 'Skipping ClamAV (-SkipClamAV). Official download:'
    Write-Host "  $ClamAVDownloadsPage"
} elseif ($InstallClamAV) {
    $consent = $true   # explicit consent flag
} elseif ($Silent) {
    Write-Host 'Silent mode without -InstallClamAV: downloading nothing.'
    Write-Host "Re-run with -Silent -InstallClamAV, or get ClamAV from $ClamAVDownloadsPage"
} else {
    $answer = Read-Host ('Download and install the official ClamAV ' +
        '(GPLv2, by Cisco Talos) from clamav.net now? [y/N]')
    $consent = $answer -match '^(y|yes)$'
}

if ($consent) {
    if ($PSCmdlet.ShouldProcess('ClamAV (official, clamav.net)',
            'Download and install')) {
        Install-OfficialClamAV
    }
} else {
    Write-Host 'ClamAV not installed. You can add it any time from'
    Write-Host "$ClamAVDownloadsPage - the app will detect it automatically."
}

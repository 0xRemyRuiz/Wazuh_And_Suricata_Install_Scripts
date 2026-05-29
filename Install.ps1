<#
.SYNOPSIS
    Automated, re-runnable installer for the Wazuh agent + Npcap + Suricata
    monitoring stack on Windows.

.DESCRIPTION
    Each step detects whether it has already been completed (service present,
    file already patched, rules already copied, config block already added) and
    skips itself if so. This means the script is idempotent: if a step fails,
    you can fix the cause and run the script again, and it will only perform the
    steps that are still missing.

    Steps, in order:
      1. Install Wazuh agent (msiexec)        -> skipped if service exists
      2. Install Npcap (NSIS /S)              -> skipped if installed
      3. Install Suricata (msiexec)           -> skipped if installed
      4. Patch rule-files block in suricata.yaml -> skipped if already matching
      5. Add Suricata eve.json localfile to ossec.conf -> skipped if present
      6. Copy custom .rules into Suricata\rules    -> skipped if up to date
      7. Install the Suricata service bound to the monitoring IP -> skipped if exists

    The Wazuh manager address is intentionally NOT set here; use the separate
    Set-WazuhServer.ps1 for that so it can be re-run if the collector changes.

.PARAMETER ConfPath
    Path to the Wazuh agent ossec.conf.

.PARAMETER SuricataYamlPath
    Path to the suricata.yaml that should be patched.

.PARAMETER RulesFilePath
    Path to the file containing the new rule-files block.

.PARAMETER InstallerDir
    Folder containing the installer files (wazuh-agent*.msi, npcap-*.exe,
    Suricata-*.msi) and the custom .rules files. Defaults to the script folder.

.PARAMETER NoBackup
    Skip creating a .bak copy of suricata.yaml before writing.

.EXAMPLE
    .\Install-Suricata.ps1
.EXAMPLE
    .\Install-Suricata.ps1 -InstallerDir 'D:\setup' -RulesFilePath 'D:\setup\rule-files.yaml'
#>

[CmdletBinding()]
param(
    [string]$ConfPath         = 'C:\Program Files (x86)\ossec-agent\ossec.conf',
    [string]$SuricataYamlPath = 'C:\Program Files\Suricata\suricata.yaml',
    [string]$RulesFilePath    = '.\rule-files.yaml',
    [string]$InstallerDir     = $PSScriptRoot,
    [switch]$NoBackup
)

$ErrorActionPreference = 'Stop'

# ===========================================================================
#  Helper functions
# ===========================================================================

# Resolve a wildcard pattern (e.g. 'wazuh-agent*.msi') to a single full path.
function Resolve-SingleFile {
    param(
        [Parameter(Mandatory)][string]$Pattern,
        [string]$BaseDir = $InstallerDir
    )
    $full = if ([System.IO.Path]::IsPathRooted($Pattern)) { $Pattern } else { Join-Path $BaseDir $Pattern }
    $matches = @(Get-ChildItem -Path $full -File -ErrorAction SilentlyContinue |
                Sort-Object Name -Descending)
    if ($matches.Count -eq 0) {
        throw "No file matching '$Pattern' found in '$BaseDir'."
    }
    if ($matches.Count -gt 1) {
        Write-Verbose "Multiple matches for '$Pattern'; using newest: $($matches[0].Name)"
    }
    return $matches[0].FullName
}

# Run an MSI silently and wait. Treats 0 and 3010 (reboot required) as success.
function Install-Msi {
    param([Parameter(Mandatory)][string]$Pattern)
    $msi = Resolve-SingleFile -Pattern $Pattern
    $p = Start-Process -FilePath 'msiexec.exe' `
                       -ArgumentList '/i', "`"$msi`"", '/quiet', '/norestart' `
                       -Wait -PassThru
    if ($p.ExitCode -notin 0, 3010) {
        throw "MSI '$([System.IO.Path]::GetFileName($msi))' failed with exit code $($p.ExitCode)."
    }
}

# Run an NSIS-style EXE installer silently (/S) and wait.
function Install-NsisExe {
    param(
        [Parameter(Mandatory)][string]$Pattern,
        [string[]]$ExtraArgs = @()
    )
    $exe = Resolve-SingleFile -Pattern $Pattern
    $argList = @('/S') + $ExtraArgs
    $p = Start-Process -FilePath $exe -ArgumentList $argList -Wait -PassThru
    if ($p.ExitCode -notin 0, 3010) {
        throw "Installer '$([System.IO.Path]::GetFileName($exe))' failed with exit code $($p.ExitCode)."
    }
}

# State detector: is a Windows service installed (any state)?
function Test-ServiceInstalled {
    param([Parameter(Mandatory)][string]$Name)
    return [bool](Get-Service -Name $Name -ErrorAction SilentlyContinue)
}

# State detector: is a product present? Checks both file presence and the
# uninstall registry, since not everything registers a service.
function Test-ProductInstalled {
    param(
        [string]$FilePath,
        [string]$DisplayNameLike
    )
    if ($FilePath -and (Test-Path -LiteralPath $FilePath)) { return $true }
    if ($DisplayNameLike) {
        $keys = @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
        )
        foreach ($k in $keys) {
            $hit = Get-ItemProperty -Path $k -ErrorAction SilentlyContinue |
                   Where-Object { $_.DisplayName -like $DisplayNameLike }
            if ($hit) { return $true }
        }
    }
    return $false
}

# Find the local IP the OS would use to reach a probe target, with validation.
# No side effects: returns a usable IPv4 string, or $null.
function Get-MonitoringIP {
    [CmdletBinding()]
    param([string]$ProbeTarget = '8.8.8.8')

    try {
        $route = Find-NetRoute -RemoteIPAddress $ProbeTarget -ErrorAction Stop |
                 Select-Object -First 1
    } catch {
        Write-Warning "Route lookup failed: $($_.Exception.Message)"
        return $null
    }

    if (-not $route -or [string]::IsNullOrWhiteSpace($route.IPAddress)) {
        Write-Warning "No route found to $ProbeTarget; cannot determine interface IP."
        return $null
    }

    $ip = $route.IPAddress
    if ($ip -eq '0.0.0.0' -or $ip -like '127.*' -or $ip -like '169.254.*') {
        Write-Warning "Resolved IP '$ip' is not a usable interface address."
        return $null
    }

    $adapter = Get-NetAdapter -InterfaceIndex $route.InterfaceIndex -ErrorAction SilentlyContinue
    if (-not $adapter -or $adapter.Status -ne 'Up') {
        Write-Warning "Interface for IP '$ip' is not Up."
        return $null
    }
    return $ip
}

# ===========================================================================
#  Helpers to resolve the latest installer URL for each vendor
# ===========================================================================

function Get-LatestWazuhAgentUrl {
    # Wazuh publishes a JSON manifest listing all Windows MSIs.
    $listing = Invoke-WebRequest -Uri 'https://packages.wazuh.com/4.x/windows/' `
                                 -UseBasicParsing
    # The directory listing contains hrefs like "wazuh-agent-4.9.2-1.msi".
    $versions = [regex]::Matches($listing.Content, 'wazuh-agent-(\d+\.\d+\.\d+-\d+)\.msi') |
                ForEach-Object { $_.Groups[1].Value } |
                Sort-Object -Unique { [version]($_ -replace '-', '.') }
    if (-not $versions) { throw "Could not parse Wazuh agent versions." }
    $latest = $versions[-1]
    return "https://packages.wazuh.com/4.x/windows/wazuh-agent-$latest.msi"
}

function Get-LatestNpcapUrl {
    # Npcap's homepage links to the current installer; scrape the href.
    $html = Invoke-WebRequest -Uri 'https://npcap.com/' -UseBasicParsing
    $m = [regex]::Match($html.Content, 'href="(/dist/npcap-[\d.]+\.exe)"')
    if (-not $m.Success) { throw "Could not find Npcap installer link on npcap.com." }
    return "https://npcap.com$($m.Groups[1].Value)"
}

function Get-LatestSuricataUrl {
    # Suricata's Windows download page lists MSIs; pick the highest stable 7.x.
    $html = Invoke-WebRequest -Uri 'https://www.openinfosecfoundation.org/download/windows/' `
                              -UseBasicParsing
    $matches = [regex]::Matches($html.Content, 'Suricata-(\d+\.\d+\.\d+(?:-\d+)?)-64bit\.msi')
    if (-not $matches.Count) { throw "Could not find Suricata installers." }
    $latest = $matches |
              ForEach-Object { $_.Groups[1].Value } |
              Sort-Object -Unique { [version]($_ -replace '-', '.') } |
              Select-Object -Last 1
    return "https://www.openinfosecfoundation.org/download/windows/Suricata-$latest-64bit.msi"
}

# ===========================================================================
#  Step 0 - Download installers if missing
# ===========================================================================

Write-Host "`n[0/7] Download installers..." -ForegroundColor Cyan

# TLS 1.2 is required by GitHub and most vendor sites on Windows PowerShell 5.1.
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$downloads = @(
    @{ Name = 'Wazuh agent'; Pattern = 'wazuh-agent*.msi'; Url = (Get-LatestWazuhAgentUrl) },
    @{ Name = 'Npcap';       Pattern = 'npcap-*.exe';     Url = (Get-LatestNpcapUrl) },
    @{ Name = 'Suricata';    Pattern = 'Suricata-*.msi';  Url = (Get-LatestSuricataUrl) }
)

if (-not (Test-Path -LiteralPath $InstallerDir)) {
    New-Item -ItemType Directory -Path $InstallerDir -Force | Out-Null
}

foreach ($d in $downloads) {
    # Skip if any file matching the pattern is already in the folder.
    $existing = Get-ChildItem -Path (Join-Path $InstallerDir $d.Pattern) `
                              -File -ErrorAction SilentlyContinue
    if ($existing) {
        Write-Host "  $($d.Name): already present ($($existing[0].Name)) - skipping."
        continue
    }

    $fileName = Split-Path -Leaf $d.Url
    $dest     = Join-Path $InstallerDir $fileName
    Write-Host "  $($d.Name): downloading $fileName..."
    try {
        # ProgressPreference=SilentlyContinue makes Invoke-WebRequest much faster
        # by skipping the progress bar rendering.
        $oldPref = $ProgressPreference
        $ProgressPreference = 'SilentlyContinue'
        Invoke-WebRequest -Uri $d.Url -OutFile $dest -UseBasicParsing
        $ProgressPreference = $oldPref
        Write-Host "    -> saved to $dest"
    } catch {
        throw "Failed to download $($d.Name) from $($d.Url): $($_.Exception.Message)"
    }
}

# ===========================================================================
#  Step 1 - Install Wazuh agent
# ===========================================================================

Write-Host "`n[1/7] Wazuh agent..." -ForegroundColor Cyan
if (Test-ServiceInstalled -Name 'WazuhSvc') {
    Write-Host "  Already installed (WazuhSvc present) - skipping."
} else {
    Install-Msi -Pattern 'wazuh-agent*.msi'
    Write-Host "  Installed."
}

# ===========================================================================
#  Step 2 - Install Npcap  (MUST be before Suricata)
# ===========================================================================

Write-Host "`n[2/7] Npcap..." -ForegroundColor Cyan
if (Test-ProductInstalled -FilePath 'C:\Windows\System32\Npcap\wpcap.dll' -DisplayNameLike 'Npcap*') {
    Write-Host "  Already installed - skipping."
} else {
    $npcapExe = Resolve-SingleFile -Pattern 'npcap-*.exe'
    Write-Host "  Npcap (free edition) does not support silent install." -ForegroundColor Yellow
    Write-Host "  The installer window will open - please complete the wizard manually." -ForegroundColor Yellow
    Write-Host "  Tip: keep 'Install Npcap in WinPcap API-compatible Mode' checked (Suricata needs it)." -ForegroundColor Yellow

    # Launch the GUI installer and wait for the user to finish it.
    $p = Start-Process -FilePath $npcapExe -Wait -PassThru
    if ($p.ExitCode -notin 0, 3010) {
        throw "Npcap installer exited with code $($p.ExitCode)."
    }

    # Confirm it actually installed before continuing to Suricata.
    if (-not (Test-ProductInstalled -FilePath 'C:\Windows\System32\Npcap\wpcap.dll' -DisplayNameLike 'Npcap*')) {
        throw "Npcap does not appear to be installed after the wizard. Aborting before Suricata."
    }
    Write-Host "  Installed."
}

# ===========================================================================
#  Step 3 - Install Suricata
# ===========================================================================

Write-Host "`n[3/7] Suricata..." -ForegroundColor Cyan
$suricataExe = 'C:\Program Files\Suricata\suricata.exe'
if (Test-ProductInstalled -FilePath $suricataExe -DisplayNameLike 'Suricata*') {
    Write-Host "  Already installed - skipping."
} else {
    Install-Msi -Pattern 'Suricata-*.msi'
    Write-Host "  Installed."
}

# ===========================================================================
#  Step 4 - Patch rule-files block in suricata.yaml
# ===========================================================================

Write-Host "`n[4/7] Patch suricata.yaml rule-files..." -ForegroundColor Cyan

if (-not (Test-Path -LiteralPath $SuricataYamlPath -PathType Leaf)) {
    throw "suricata.yaml not found: $SuricataYamlPath"
}
if (-not (Test-Path -LiteralPath $RulesFilePath -PathType Leaf)) {
    throw "Rules file not found: $RulesFilePath"
}

# --- parse desired rule entries from the replacement file ---
$rulesRaw   = Get-Content -LiteralPath $RulesFilePath -Raw
$rulesLines = $rulesRaw -split "`r?`n"

$headerIndex = -1
for ($i = 0; $i -lt $rulesLines.Count; $i++) {
    if ($rulesLines[$i] -match '^\s*rule-files\s*:\s*$') { $headerIndex = $i; break }
}
if ($headerIndex -lt 0) {
    throw "The rules file does not contain a 'rule-files:' header."
}

$ruleEntries = @()
for ($i = $headerIndex + 1; $i -lt $rulesLines.Count; $i++) {
    $line = $rulesLines[$i]
    if ($line -match '^\s*-\s*\S') {
        $ruleEntries += ($line -replace '^\s*-\s*', '').Trim()
    } elseif ($line -match '^\s*$' -or $line -match '^\s*#') {
        continue
    } else {
        break
    }
}
if ($ruleEntries.Count -eq 0) {
    throw "No rule entries found under 'rule-files:' in $RulesFilePath."
}

# --- read current yaml ---
$yamlRaw   = Get-Content -LiteralPath $SuricataYamlPath -Raw
$newline   = if ($yamlRaw -match "`r`n") { "`r`n" } else { "`n" }
$yamlLines = $yamlRaw -split "`r?`n"

$yamlHeaderIndex = -1
$yamlHeaderIndent = ''
for ($i = 0; $i -lt $yamlLines.Count; $i++) {
    if ($yamlLines[$i] -match '^(?<indent>\s*)rule-files\s*:\s*$') {
        $yamlHeaderIndex = $i; $yamlHeaderIndent = $Matches['indent']; break
    }
}
if ($yamlHeaderIndex -lt 0) {
    throw "Could not find a 'rule-files:' section in $SuricataYamlPath."
}

$blockEndExclusive = $yamlHeaderIndex + 1
for ($i = $yamlHeaderIndex + 1; $i -lt $yamlLines.Count; $i++) {
    $line = $yamlLines[$i]
    if ($line -match '^\s*-\s' -or $line -match '^\s*#' -or $line -match '^\s*$') {
        $blockEndExclusive = $i + 1; continue
    }
    $blockEndExclusive = $i; break
}
while ($blockEndExclusive -gt $yamlHeaderIndex + 1 -and
       $yamlLines[$blockEndExclusive - 1] -match '^\s*$') {
    $blockEndExclusive--
}

# --- idempotency check: are the current entries already exactly what we want? ---
$currentEntries = @()
for ($i = $yamlHeaderIndex + 1; $i -lt $blockEndExclusive; $i++) {
    if ($yamlLines[$i] -match '^\s*-\s*(?<val>\S.*)$') {
        $currentEntries += $Matches['val'].Trim()
    }
}
$alreadyPatched = ($currentEntries.Count -eq $ruleEntries.Count) -and
                  (@(Compare-Object $currentEntries $ruleEntries -SyncWindow 0).Count -eq 0)

if ($alreadyPatched) {
    Write-Host "  rule-files already matches desired set - skipping."
} else {
    $itemIndent = $yamlHeaderIndent + '  '
    for ($i = $yamlHeaderIndex + 1; $i -lt $blockEndExclusive; $i++) {
        if ($yamlLines[$i] -match '^(?<indent>\s*)-\s') { $itemIndent = $Matches['indent']; break }
    }

    $newBlock = @("${yamlHeaderIndent}rule-files:")
    foreach ($entry in $ruleEntries) { $newBlock += "${itemIndent}- $entry" }

    $before = if ($yamlHeaderIndex -gt 0) { $yamlLines[0..($yamlHeaderIndex - 1)] } else { @() }
    $after  = if ($blockEndExclusive -lt $yamlLines.Count) { $yamlLines[$blockEndExclusive..($yamlLines.Count - 1)] } else { @() }

    $finalLines = @(); $finalLines += $before; $finalLines += $newBlock; $finalLines += $after

    if (-not $NoBackup) {
        $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
        Copy-Item -LiteralPath $SuricataYamlPath -Destination "$SuricataYamlPath.$stamp.bak" -Force
        Write-Host "  Backup created: $SuricataYamlPath.$stamp.bak"
    }
    Set-Content -LiteralPath $SuricataYamlPath -Value ($finalLines -join $newline) -NoNewline -Encoding UTF8
    Write-Host "  Patched with $($ruleEntries.Count) rule file(s): $($ruleEntries -join ', ')"
}

# ===========================================================================
#  Step 5 - Add Suricata eve.json localfile block to ossec.conf
# ===========================================================================

Write-Host "`n[5/7] Wazuh localfile for eve.json..." -ForegroundColor Cyan

$eveLocation = 'C:\Program Files\Suricata\log\eve.json'
if (-not (Test-Path -LiteralPath $ConfPath -PathType Leaf)) {
    throw "ossec.conf not found: $ConfPath"
}

# Idempotency: skip if a localfile already points at eve.json.
if (Select-String -LiteralPath $ConfPath -SimpleMatch 'Suricata\log\eve.json' -Quiet) {
    Write-Host "  eve.json localfile already present - skipping."
} else {
    $blockLines = @(
        ''
        '<ossec_config>'
        '  <localfile>'
        '    <log_format>json</log_format>'
        "    <location>$eveLocation</location>"
        '  </localfile>'
        '</ossec_config>'
    )
    Add-Content -LiteralPath $ConfPath -Value $blockLines -Encoding UTF8
    Write-Host "  Added eve.json localfile block."
}

# ===========================================================================
#  Step 6 - Copy custom rule files
# ===========================================================================

Write-Host "`n[6/7] Copy custom rules..." -ForegroundColor Cyan

$rulesDest   = 'C:\Program Files\Suricata\rules'
$customRules = @('nmap_scan.rules', 'emerging-all-filtered.rules')

if (-not (Test-Path -LiteralPath $rulesDest)) {
    throw "Suricata rules directory not found: $rulesDest"
}

foreach ($rule in $customRules) {
    $src = Join-Path $InstallerDir $rule
    if (-not (Test-Path -LiteralPath $src)) {
        Write-Warning "  Source not found, skipping: $src"
        continue
    }
    $dst = Join-Path $rulesDest $rule

    # Idempotency: copy only if missing or content differs.
    $needsCopy = $true
    if (Test-Path -LiteralPath $dst) {
        $srcHash = (Get-FileHash -LiteralPath $src -Algorithm SHA256).Hash
        $dstHash = (Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash
        if ($srcHash -eq $dstHash) { $needsCopy = $false }
    }

    if ($needsCopy) {
        Copy-Item -LiteralPath $src -Destination $dst -Force
        Write-Host "  Copied $rule"
    } else {
        Write-Host "  $rule already up to date - skipping."
    }
}

# ===========================================================================
#  Step 7 - Install the Suricata service bound to the monitoring IP
# ===========================================================================

Write-Host "`n[7/7] Suricata service..." -ForegroundColor Cyan

if (Test-ServiceInstalled -Name 'Suricata') {
    Write-Host "  Suricata service already installed - skipping."
} else {
    $monitorIP = Get-MonitoringIP
    if ($monitorIP) {
        Write-Host "  Detected monitoring IP: $monitorIP"
        $p = Start-Process -FilePath $suricataExe `
                           -ArgumentList '-i', $monitorIP, '--service-install' `
                           -Wait -PassThru -NoNewWindow
        if ($p.ExitCode -ne 0) {
            Write-Warning "  Suricata service install returned exit code $($p.ExitCode)."
        } else {
            Write-Host "  Service installed, bound to $monitorIP."
        }
    } else {
        Write-Warning "Could not auto-detect the monitoring interface IP."
        Write-Warning "Skipping Suricata service install - everything else is done."
        Write-Warning "Re-run this script once connectivity is up, or install manually with a known IP:"
        Write-Warning "    suricata.exe -i 192.168.1.50 --service-install"
    }
}

Write-Host "`nDone." -ForegroundColor Green

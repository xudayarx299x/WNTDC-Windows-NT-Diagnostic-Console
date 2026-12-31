# [WNTDC_INTERACTIVE_GUARD] Do not start the dashboard from profiles loaded by command/non-interactive hosts.
$__wntdcInteractiveSession = $false
$__wntdcCommandMode = $false
try {
    # The command-line checks apply only when a PowerShell profile loads the console.
    # Running this file explicitly always works.
    $profilePaths = @($PROFILE.AllUsersAllHosts, $PROFILE.AllUsersCurrentHost, $PROFILE.CurrentUserAllHosts, $PROFILE.CurrentUserCurrentHost)
    $callerScripts = @($PSCommandPath) + @(Get-PSCallStack | ForEach-Object { $_.ScriptName })
    $loadedFromProfile = @($callerScripts | Where-Object { $_ -and ($profilePaths -contains $_) }).Count -gt 0
    if ($loadedFromProfile) {
        $hostArgs = @([Environment]::GetCommandLineArgs() | Select-Object -Skip 1)
        foreach ($hostArg in $hostArgs) {
            # -Command / -EncodedCommand / -NonInteractive (incl. short forms), or another script (-File)
            if ([string]$hostArg -match '(?i)^[-/](?:c|com[a-z]*|cwa|e|ec|en[a-z]*|noni[a-z]*)$' -or [string]$hostArg -match '(?i)\.ps1$') {
                $__wntdcCommandMode = $true
                break
            }
        }
    }
    $__wntdcInteractiveSession = -not $__wntdcCommandMode -and
        [Environment]::UserInteractive -and
        ($Host.Name -eq 'ConsoleHost') -and
        -not [Console]::IsInputRedirected -and
        -not [Console]::IsOutputRedirected
} catch { $__wntdcInteractiveSession = $false }
if (-not $__wntdcInteractiveSession) { return }

# [WNTDC_PWSH7_GUARD] Run under PowerShell 7 in the same console window when available.
if ($PSVersionTable.PSVersion.Major -lt 7) {
    $pwsh7 = Join-Path $env:ProgramFiles 'PowerShell/7/pwsh.exe'
    if (-not (Test-Path -LiteralPath $pwsh7)) {
        $cmdPwsh = Get-Command 'pwsh.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($cmdPwsh) { $pwsh7 = $cmdPwsh.Source }
    }
    if (Test-Path -LiteralPath $pwsh7) {
        & $pwsh7 -NoLogo -NoProfile -File $PSCommandPath
        return
    }
    Write-Host '[CRITICAL] PowerShell 7+ (pwsh.exe) tapılmadı. Dashboard başladılmadı.' -ForegroundColor Red
    return
}
$__wescOriginalTitle = $Host.UI.RawUI.WindowTitle
$__wntdcOriginalForeground = [Console]::ForegroundColor
$__wntdcOriginalBackground = [Console]::BackgroundColor
$script:WntdcIsAdmin = $false
try {
    $__wntdcIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $__wntdcPrincipal = [Security.Principal.WindowsPrincipal]$__wntdcIdentity
    $script:WntdcIsAdmin = $__wntdcPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch {}
$__wntdcTitlePrefix = if ($script:WntdcIsAdmin) { "Administrator: " } else { "" }
$Host.UI.RawUI.WindowTitle = $__wntdcTitlePrefix + "Windows NT Diagnostic Console [PWSH " + $PSVersionTable.PSVersion.ToString() + "]"
# Enable Win32 Virtual Terminal Processing & 156-Column Console Geometry
$vtApiCode = @"
using System;
using System.Runtime.InteropServices;
public class WntdcNative {
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool GetSystemTimes(out long idle, out long kernel, out long user);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr GetStdHandle(int nStdHandle);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool GetConsoleMode(IntPtr hConsoleHandle, out uint lpMode);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool SetConsoleMode(IntPtr hConsoleHandle, uint dwMode);
    public static void EnableVT() {
        IntPtr hOut = GetStdHandle(-11);
        uint mode;
        if (GetConsoleMode(hOut, out mode)) {
            SetConsoleMode(hOut, mode | 0x0004);
        }
    }
}
"@;
try {
    Add-Type -TypeDefinition $vtApiCode -ErrorAction SilentlyContinue;
    [WntdcNative]::EnableVT();
} catch {}
$script:WntdcFrameWidth = 154
$script:WntdcTerminalSupportsFrame = $false
try {
    $script:WntdcTerminalSupportsFrame = ([System.Console]::WindowWidth -ge 156 -and [System.Console]::WindowHeight -ge 50)
} catch {
    $script:WntdcTerminalSupportsFrame = $false
}
# ==============================================================================
# WINDOWS NT DIAGNOSTIC CONSOLE
# ARCHITECTURE: .NET CORE DIAGNOSTIC ENGINE - GRID: 3 ADAPTIVE COLUMNS (MINIMUM 154 WIDE)
# ==============================================================================
$script:WntdcWprStarted = $false;
$script:WntdcWprTracePath = $null;
$script:WntdcExitNotice = $null;
$script:WntdcExitDetails = @();
$script:ProcessCpuSnapshot = @{};
$script:WntdcSystemTimes = $null;
$script:ProcessCpuSampleTime = [DateTime]::UtcNow;
$script:WntdcLastViewportWidth = 0;
$script:WntdcLastViewportHeight = 0;
$script:WntdcLastFrameHeight = 0;
$script:WntdcRefreshCount = 0;
$script:WntdcTelemetryCache = @{};
$script:WntdcCompactPane = 0;
$script:WntdcCompactShowApps = $false;
$script:WntdcCompactRowOffset = 0;

$E  = [string][char]27;
$V  = [string][char]124;
$BS = [string][char]92;
$NL = [System.Environment]::NewLine;

$cReset   = ($E) + "[0m";
$cCyan    = ($E) + "[36m";
$cWhite   = ($E) + "[37m";
$cMagenta = ($E) + "[35m";
$cYellow  = ($E) + "[33m";
$cGreen   = ($E) + "[32m";
$cRed     = ($E) + "[31m";
$cGray    = ($E) + "[90m";
$hdrBorder = "+" + ("-" * 152) + "+";

# Working-set trimming API intentionally removed: trimming all processes is not a safe RAM optimization.

function FitPlain ($text, $width) {
    $s = if ($null -ne $text) { [string]($text) } else { "" };
    if (($s.Length) -gt ($width)) { return $s.Substring(0, ($width)); }
    return $s.PadRight(($width));
}

function GetVisualGauge ($percent, $width) {
    $clamped = [math]::Max(0, [math]::Min(100, [int]($percent)));
    $filled = [int][math]::Round((($clamped) / 100.0) * ($width));
    $empty = ($width) - ($filled);
    return "[" + ("#" * ($filled)) + ("-" * ($empty)) + "]";
}

function GetLoadColor ($percent) {
    if (($percent) -ge 85) { return ($cRed); }
    elseif (($percent) -ge 60) { return ($cYellow); }
    else { return ($cGreen); }
}

function FormatHeader ($title, $width) {
    $clean = "[ " + ($title.Trim()) + " ]";
    return ($cMagenta) + (FitPlain ($clean) ($width)) + ($cReset);
}

function FormatKV ($label, $val, $width, $valColor) {
    if (-not ($valColor)) { $valColor = ($cWhite); }
    $lblClean = FitPlain (($label) + ":") 12;
    $valWidth = ($width) - 12;
    $vStr = if ($null -ne $val) { [string]($val) } else { "N/A" };
    if (($vStr.Length) -gt ($valWidth)) {
        $vStr = ($vStr.Substring(0, (($valWidth) - 2))) + "..";
    }
    return ($cCyan) + ($lblClean) + ($cReset) + ($valColor) + (FitPlain ($vStr) ($valWidth)) + ($cReset);
}

function FormatProc ($rank, $name, $pidVal, $val, $width) {
    $prefix = ([string]$rank) + ". "
    $nameText = if ([string]::IsNullOrWhiteSpace([string]$name)) { "Unknown" } else { [string]$name }
    $identityWidth = [math]::Max(30, [int][math]::Floor($width * 0.625))
    $nameMax = $identityWidth - 14
    if ($nameText.Length -gt $nameMax) { $nameText = $nameText.Substring(0, $nameMax - 2) + ".." }
    $identity = $prefix + $nameText + " (" + [string]$pidVal + ")"
    $valueWidth = [math]::Max(0, $width - $identityWidth)
    $identityText = FitPlain $identity $identityWidth
    $valueText = FitPlain (" " + [string]$val) $valueWidth
    return ($cWhite + $identityText + $cGray + $valueText + $cReset)
}

function FormatCmdPair ($leftCmd, $rightCmd, $colLeft, $colRight, $width = 48) {
    $leftWidth = [int][math]::Floor($width / 2)
    $leftPadded  = FitPlain ($leftCmd) $leftWidth;
    $rightPadded = FitPlain ($rightCmd) ($width - $leftWidth);
    return ($colLeft) + ($leftPadded) + ($cReset) + ($colRight) + ($rightPadded) + ($cReset);
}

function ShowModuleHeader ($title) {
    try { [System.Console]::CursorVisible = $true } catch {}
    try { [System.Console]::Clear() } catch {}
    $width = 152
    try { $width = [math]::Max(152, [System.Console]::WindowWidth - 2) } catch {}
    $script:hdrBorder = "+" + ("-" * $width) + "+"
    $titleText = if ($null -ne $title) { [string]$title } else { "" }
    if ($titleText.Length -gt $width) { $titleText = $titleText.Substring(0, $width) }
    $leftPad = [math]::Max(0, [int][math]::Floor(($width - $titleText.Length) / 2))
    $centered = FitPlain ((" " * $leftPad) + $titleText) $width
    [System.Console]::WriteLine(($cCyan + $hdrBorder + $cReset))
    [System.Console]::WriteLine(($cCyan + $V + $cWhite + $centered + $cCyan + $V + $cReset))
    [System.Console]::WriteLine(($cCyan + $hdrBorder + $cReset))
}

function WaitModuleReturn {
    [System.Console]::WriteLine((($cGray) + ($hdrBorder) + ($cReset)));
    $null = Read-Host -Prompt:("Press Enter to return to telemetry console");
}


function Start-WntdcUserLevelApp {
    param([Parameter(Mandatory=$true)][string]$Path)

    if (-not [System.IO.File]::Exists($Path)) {
        throw "Executable not found: $Path"
    }

    if ($script:WntdcIsAdmin) {
        # Hand the request to the interactive Explorer shell. When Explorer is already
        # running at the user's normal integrity level, it activates the target there.
        $explorerPath = Join-Path $env:WINDIR 'explorer.exe'
        if (-not [System.IO.File]::Exists($explorerPath)) {
            throw "Explorer shell was not found: $explorerPath"
        }
        $currentSessionId = (Get-Process -Id $PID -ErrorAction Stop).SessionId
        $interactiveExplorer = Get-Process -Name explorer -ErrorAction SilentlyContinue |
            Where-Object { $_.SessionId -eq $currentSessionId } |
            Select-Object -First 1
        if (-not $interactiveExplorer) {
            throw "No Explorer process exists in this user session. A safe standard-user launch could not be brokered."
        }
        $quotedTarget = '"' + $Path.Replace('"', '""') + '"'
        Start-Process -FilePath $explorerPath -ArgumentList $quotedTarget -ErrorAction Stop | Out-Null
        return
    }

    Start-Process -FilePath $Path -ErrorAction Stop | Out-Null
}

function Remove-WntdcAnsiCodes {
    param([AllowNull()][string]$Text)
    if ($null -eq $Text) { return '' }
    return [regex]::Replace($Text, "`e\[[0-?]*[ -/]*[@-~]", '')
}

# ==============================================================================
# PRECISION 3RD-PARTY APPLICATION AUTO-DISCOVERY ENGINE (STRICT FILTER)
# ==============================================================================
function DiscoverThirdPartyApps {
    $discovered = [System.Collections.Generic.List[hashtable]]::new();
    $seenPaths  = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase);
    $seenNames  = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase);

    $exNames = @(
        "uninstall","unins000","updater","update","setup","install","crash","reporter",
        "vcredist","vc_redist","dxsetup","directx","edgeupdate","onedrive","cortana",
        "diagnostics","readme","manual","license","website","feedback","error","daemon",
        "bootstrap","unitycrashhandler","cephtmlengine","notification_helper","elevation_service",
        "createdump","configsecuritypolicy","iediagcmd","ieinstal","imagingdevices","mpcmdrun",
        "msedge_proxy","msinfo32","mssense","msi_ambientsilent","msi center sdk",
        "msi nbfoundation service","easyanticheat_eos","easyanticheat","gameoverlayui",
        "googleupdate","integratedoffice","msi_warningnotice","msi\.terminalserver",
        "steamerrorreporter","steamservice","epicwebhelper","riotclientcrashhandler","vgtray",
        "nvcontainer","nvfvsdksvc_x64","nvidia frameview sdk","officeclicktorun","appactions",
        "compattelrunner","dismhost","presentmon_x64","program files","program files \(x86\)",
        "common files","windows","system32","realtek","intel","amd"
    ) -join ($V);
    $excludeNameRegex = "(?i)^(" + ($exNames) + ")$";

    $exSubs = @(
        "uninstall","unins000","crashhandler","crashreporter","updater","vcredist","vc_redist",
        "dxsetup","configsecuritypolicy","iediagcmd","ieinstal","imagingdevices","mpcmdrun",
        "msedge_proxy","msinfo32","mssense","nbfoundation","ambientsilent","center sdk",
        "diagnostic","elevation_service","helper","easyanticheat","gameoverlayui","googleupdate",
        "integratedoffice","warningnotice","terminalserver","errorreporter","webhelper",
        "nvcontainer","nvfvsdksvc","frameview","officeclicktorun","clicktorun","telemetry",
        "service","broker","agent","runner","realtek","ethernet controller","audio console",
        "bluetooth","chipset","\bmei\b","\brst\b","dptf","nahimic","soundblaster","driver","redist","prereq","nmhproxy","language preferences"
    ) -join ($V);
    $excludeSubRegex = "(?i)(" + ($exSubs) + ")";

    $exPaths = @(
        "\\Windows\\","\\Microsoft\\Edge","\\WindowsApps\\","\\Temp\\","\\Installer\\",
        "\\Common Files\\","\\Windows Defender","\\Internet Explorer\\","\\Windows Mail\\",
        "\\Windows Media Player\\","\\Windows NT\\","\\Windows Photo Viewer\\","\\Windows Security\\",
        "\\WindowsPowerShell\\","\\ModifiableWindowsApps\\","\\Reference Assemblies\\","\\MSBuild\\",
        "\\dotnet\\","\\PackageManagement\\","\\Windows Kits\\","\\Google\\Update\\","\\EasyAntiCheat",
        "\\NVIDIA Corporation\\FrameViewSDK","\\NVIDIA Corporation\\NvContainer",
        "\\Microsoft Shared\\ClickToRun","\\Realtek\\","\\Intel\\","\\AMD\\"
    ) -join ($V);
    $excludePathRegex = "(?i)(" + ($exPaths) + ")";

    $pubExRegex = "(?i)^(" + (@("Microsoft","Microsoft Corporation","Windows","Realtek","Intel","Intel Corporation","Advanced Micro Devices") -join ($V)) + ")$";
    $dirExRegex = "(?i)^(" + (@("RECYCLE\.BIN","System Volume Information","Windows","ProgramData","Program Files","Program Files \(x86\)","Recovery","PerfLogs","Config\.Msi","MSI","NVIDIA Corporation","Microsoft","Common Files","Realtek","Intel","AMD","ModifiableWindowsApps","WindowsApps") -join ($V)) + ")$";
    $genericExeRegex = "(?i)^(" + (@("app","main","launcher","client","start","game","bin") -join ($V)) + ")$";

    $friendlyMap = @{
        "7zFM"                = "7-Zip File Manager";
        "acad"                = "Autodesk AutoCAD";
        "DefenderControl"     = "Defender Control";
        "HoYoPlay"            = "HoYoPlay Launcher";
        "gsudo"               = "Gsudo Elevation";
        "pwsh"                = "PowerShell 7 (x64)";
        "Zen"                 = "Zen Browser";
        "chrome"              = "Google Chrome / Helium";
        "GenshinImpact"       = "Genshin Impact";
        "WorldOfTanks"        = "World of Tanks";
        "steam"               = "Steam Client";
        "Rainmeter"           = "Rainmeter Desktop";
        "NVDisplay.Container" = "SKIP_INTERNAL";
    };

    $wsh = New-Object -ComObject:("WScript.Shell");
    $sDirs = @(
        ([System.IO.Path]::Combine(($env:ProgramData), "Microsoft", "Windows", "Start Menu", "Programs")),
        ([System.IO.Path]::Combine(($env:USERPROFILE), "AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs")),
        ([System.Environment]::GetFolderPath("Desktop")),
        ([System.Environment]::GetFolderPath("CommonDesktopDirectory"))
    );
    $lnks = @(Get-ChildItem -Path:($sDirs) -Filter:("*.lnk") -Recurse -ErrorAction:("SilentlyContinue"));

    for ($i = 0; ($i) -lt ($lnks.Count); $i++) {
        $lnk = $lnks[($i)];
        $bName = ($lnk.BaseName).Trim();
        if (($bName.Length) -lt 2) { continue; }
        if ((($bName) -match ($excludeNameRegex)) -or (($bName) -match ($excludeSubRegex))) { continue; }
        try {
            $sc = $wsh.CreateShortcut(($lnk.FullName));
            $target = [string]($sc.TargetPath);
            if (($target) -and ($target.EndsWith(".exe", [System.StringComparison]::OrdinalIgnoreCase))) {
                if (($target) -match ($excludePathRegex)) { continue; }
                if ([System.IO.File]::Exists(($target))) {
                    $procName = [System.IO.Path]::GetFileNameWithoutExtension(($target));
                    if ((($procName) -match ($excludeNameRegex)) -or (($procName) -match ($excludeSubRegex))) { continue; }
                    if ($friendlyMap.ContainsKey(($procName))) {
                        $mapped = $friendlyMap[($procName)];
                        if (($mapped) -eq "SKIP_INTERNAL") { continue; }
                        $bName = $mapped;
                    }
                    if ((-not ($seenPaths.Contains(($target)))) -and (-not ($seenNames.Contains(($bName))))) {
                        $null = $seenPaths.Add(($target));
                        $null = $seenNames.Add(($bName));
                        $discovered.Add(@{ Name = ($bName); ProcessName = ($procName); Path = ($target); });
                    }
                }
            }
        } catch {}
    }

    $regPaths = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*"
    );
    $regItems = @(Get-ItemProperty -Path:($regPaths) -ErrorAction:("SilentlyContinue"));

    for ($r = 0; ($r) -lt ($regItems.Count); $r++) {
        $item = $regItems[($r)];
        $dName = [string]($item.DisplayName);
        if ([string]::IsNullOrWhiteSpace(($dName))) { continue; }
        $dName = ($dName -replace "\s+\(x64\)|\s+\(x86\)|\s+\d+(\.\d+)+.*$", "").Trim();
        if ((($dName) -match ($excludeNameRegex)) -or (($dName) -match ($excludeSubRegex))) { continue; }
        if (($item.SystemComponent) -eq 1) { continue; }
        $pub = [string]($item.Publisher);
        if (($pub) -match ($pubExRegex)) { continue; }

        $exeCandidate = "";
        $iconStr = [string]($item.DisplayIcon);
        if (-not [string]::IsNullOrWhiteSpace(($iconStr))) {
            $cleanIcon = ($iconStr.Split(",")[0]).Replace('"', '').Trim();
            if (($cleanIcon.EndsWith(".exe", [System.StringComparison]::OrdinalIgnoreCase)) -and ([System.IO.File]::Exists(($cleanIcon)))) {
                if ((($cleanIcon) -notmatch ($excludeSubRegex)) -and (($cleanIcon) -notmatch ($excludePathRegex))) { $exeCandidate = ($cleanIcon); }
            }
        }
        if ((-not ($exeCandidate)) -and ($item.InstallLocation)) {
            $instLoc = ([string]($item.InstallLocation)).Replace('"', '').Trim();
            if ([System.IO.Directory]::Exists(($instLoc))) {
                $exes = @(Get-ChildItem -Path:($instLoc) -Filter:("*.exe") -Depth:2 -ErrorAction:("SilentlyContinue"));
                for ($e = 0; ($e) -lt ($exes.Count); $e++) {
                    $f = $exes[($e)];
                    if ((($f.BaseName) -notmatch ($excludeNameRegex)) -and (($f.BaseName) -notmatch ($excludeSubRegex))) {
                        $exeCandidate = $f.FullName;
                        break;
                    }
                }
            }
        }
        if (($exeCandidate) -and (-not (($exeCandidate) -match ($excludePathRegex)))) {
            $procName = [System.IO.Path]::GetFileNameWithoutExtension(($exeCandidate));
            if ((($procName) -match ($excludeNameRegex)) -or (($procName) -match ($excludeSubRegex))) { continue; }
            if ($friendlyMap.ContainsKey(($procName))) {
                $mapped = $friendlyMap[($procName)];
                if (($mapped) -eq "SKIP_INTERNAL") { continue; }
                $dName = $mapped;
            }
            if ((-not ($seenPaths.Contains(($exeCandidate)))) -and (-not ($seenNames.Contains(($dName))))) {
                $null = $seenPaths.Add(($exeCandidate));
                $null = $seenNames.Add(($dName));
                $discovered.Add(@{ Name = ($dName); ProcessName = ($procName); Path = ($exeCandidate); });
            }
        }
    }

    $progRoots = [System.Collections.Generic.List[string]]::new();
    $progRoots.Add(($env:ProgramFiles));
    $progRoots.Add((${env:ProgramFiles(x86)}));
    $progRoots.Add(([System.IO.Path]::Combine(($env:LOCALAPPDATA), "Programs")));
    $progRoots.Add(([System.IO.Path]::Combine(($env:LOCALAPPDATA), "imput")));

    $fixedDrives = @(Get-CimInstance -ClassName:("Win32_LogicalDisk") -Filter:("DriveType=3") -ErrorAction:("SilentlyContinue"));
    for ($fd = 0; ($fd) -lt ($fixedDrives.Count); $fd++) {
        $drvRoot = ([string]($fixedDrives[($fd)].DeviceID)) + $BS;
        if (($drvRoot) -ne "C:\") {
            $progRoots.Add(($drvRoot));
            $progRoots.Add(([System.IO.Path]::Combine(($drvRoot), "Games")));
            $progRoots.Add(([System.IO.Path]::Combine(($drvRoot), "Program Files")));
            $progRoots.Add(([System.IO.Path]::Combine(($drvRoot), "Program Files (x86)")));
        }
    }

    for ($pr = 0; ($pr) -lt ($progRoots.Count); $pr++) {
        $rootDir = $progRoots[($pr)];
        if ((-not ($rootDir)) -or (-not [System.IO.Directory]::Exists(($rootDir)))) { continue; }
        $subFolders = @(Get-ChildItem -Path:($rootDir) -Directory -ErrorAction:("SilentlyContinue"));
        for ($sf = 0; ($sf) -lt ($subFolders.Count); $sf++) {
            $folder = $subFolders[($sf)];
            if (($folder.FullName) -match ($excludePathRegex)) { continue; }
            $cleanFolderName = ($folder.Name).TrimStart('$');
            if (($cleanFolderName) -match ($dirExRegex)) { continue; }

            $foundExes = @(Get-ChildItem -Path:($folder.FullName) -Filter:("*.exe") -Depth:1 -ErrorAction:("SilentlyContinue"));
            for ($fx = 0; ($fx) -lt ($foundExes.Count); $fx++) {
                $exeFile = $foundExes[($fx)];
                $baseN = $exeFile.BaseName;
                if ((($baseN) -match ($excludeNameRegex)) -or (($baseN) -match ($excludeSubRegex))) { continue; }
                if (($exeFile.FullName) -match ($excludePathRegex)) { continue; }
                if (($exeFile.Length) -lt 307200) { continue; }

                $friendly = if ($friendlyMap.ContainsKey(($baseN))) { $friendlyMap[($baseN)] } elseif (($baseN.Length) -gt 3 -and ($baseN -notmatch ($genericExeRegex))) { $baseN } else { $folder.Name };
                if ((($friendly) -eq "SKIP_INTERNAL") -or (($friendly) -match ($excludeNameRegex)) -or (($friendly) -match ($excludeSubRegex))) { continue; }

                if ((-not ($seenPaths.Contains(($exeFile.FullName)))) -and (-not ($seenNames.Contains(($friendly))))) {
                    $null = $seenPaths.Add(($exeFile.FullName));
                    $null = $seenNames.Add(($friendly));
                    $discovered.Add(@{ Name = ($friendly); ProcessName = ($baseN); Path = ($exeFile.FullName); });
                    break;
                }
            }
        }
    }

    if ($wsh) {
        try { [void][System.Runtime.InteropServices.Marshal]::FinalReleaseComObject($wsh) } catch {}
    }

    $sorted = [System.Linq.Enumerable]::ToArray(
        [System.Linq.Enumerable]::OrderBy(($discovered), [Func[hashtable, string]]{ param($x) return [string]($x["Name"]) })
    );
    $finalList = [System.Collections.Generic.List[hashtable]]::new();
    for ($idx = 0; ($idx) -lt ($sorted.Length); $idx++) {
        $entry = $sorted[($idx)];
        $entry["ID"] = [string](($idx) + 1);
        $finalList.Add(($entry));
    }
    return ,$finalList;
}

function GetNvidiaMetrics {
    $smi = Get-Command -Name "nvidia-smi.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $smi) {
        $candidates = @(
            (Join-Path $env:ProgramFiles "NVIDIA Corporation\NVSMI\nvidia-smi.exe"),
            (Join-Path $env:SystemRoot "System32\nvidia-smi.exe")
        )
        foreach ($candidate in $candidates) {
            if ($candidate -and [System.IO.File]::Exists($candidate)) {
                $smi = [pscustomobject]@{ Source = $candidate }
                break
            }
        }
    }
    if (-not $smi) {
        return @{ Valid = $false; Error = "nvidia-smi.exe was not found" }
    }

    $proc = $null
    try {
        $pInfo = [System.Diagnostics.ProcessStartInfo]::new()
        $pInfo.FileName = [string]$smi.Source
        $pInfo.Arguments = "--query-gpu=memory.total,memory.used,utilization.gpu,temperature.gpu,power.draw,clocks.current.graphics,clocks.current.memory,pstate --format=csv,noheader,nounits"
        $pInfo.RedirectStandardOutput = $true
        $pInfo.RedirectStandardError = $true
        $pInfo.UseShellExecute = $false
        $pInfo.CreateNoWindow = $true

        $proc = [System.Diagnostics.Process]::Start($pInfo)
        $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
        $stderrTask = $proc.StandardError.ReadToEndAsync()
        if (-not $proc.WaitForExit(3000)) {
            try { $proc.Kill($true) } catch { try { $proc.Kill() } catch {} }
            return @{ Valid = $false; Error = "nvidia-smi timed out after 3 seconds" }
        }

        $output = $stdoutTask.GetAwaiter().GetResult()
        $stderr = $stderrTask.GetAwaiter().GetResult()
        if ($proc.ExitCode -ne 0 -or [string]::IsNullOrWhiteSpace($output)) {
            $detail = if ($stderr) { $stderr.Trim() } else { "exit code $($proc.ExitCode)" }
            return @{ Valid = $false; Error = "nvidia-smi query failed: $detail" }
        }

        $parts = @($output.Trim() -split ",")
        if ($parts.Count -lt 8) {
            return @{ Valid = $false; Error = "Unexpected nvidia-smi output format" }
        }

        $parseMetric = {
            param([string]$value)
            $number = 0.0
            $clean = ([string]$value).Trim()
            if ([string]::IsNullOrWhiteSpace($clean) -or
                $clean -match '^(?i:N/A|Not Supported|Unknown)$') {
                return $null
            }
            if ([double]::TryParse(
                $clean,
                [Globalization.NumberStyles]::Float,
                [Globalization.CultureInfo]::InvariantCulture,
                [ref]$number
            )) {
                return $number
            }
            return $null
        }

        $totalMiB = & $parseMetric $parts[0]
        $usedMiB  = & $parseMetric $parts[1]
        $gpuLoad  = & $parseMetric $parts[2]
        $tempC    = & $parseMetric $parts[3]
        $powerW   = & $parseMetric $parts[4]
        $coreMHz  = & $parseMetric $parts[5]
        $memMHz   = & $parseMetric $parts[6]
        $pState   = ([string]$parts[7]).Trim()

        $numericFields = @($totalMiB, $usedMiB, $gpuLoad, $tempC, $powerW, $coreMHz, $memMHz)
        $hasNumericMetric = @($numericFields | Where-Object { $null -ne $_ }).Count -gt 0
        $hasPowerState = -not [string]::IsNullOrWhiteSpace($pState) -and
            $pState -notmatch '^(?i:N/A|Not Supported|Unknown)$'
        if (-not $hasNumericMetric -and -not $hasPowerState) {
            return @{ Valid = $false; Error = "All NVIDIA telemetry fields are unavailable" }
        }

        return @{
            Valid    = $true
            Error    = $null
            VramTot  = if ($null -ne $totalMiB) { [math]::Round($totalMiB / 1024.0, 2) } else { "N/A" }
            VramUse  = if ($null -ne $usedMiB)  { [math]::Round($usedMiB / 1024.0, 2) } else { "N/A" }
            GpuLoad  = if ($null -ne $gpuLoad)  { [math]::Round($gpuLoad, 0) } else { "N/A" }
            GpuTemp  = if ($null -ne $tempC)    { ([string]([math]::Round($tempC, 0))) + " C" } else { "N/A" }
            GpuPwr   = if ($null -ne $powerW)   { ([string]([math]::Round($powerW, 1))) + " W" } else { "N/A" }
            GpuClock = if ($null -ne $coreMHz)  { ([string]([math]::Round($coreMHz, 0))) + " MHz" } else { "N/A" }
            MemClock = if ($null -ne $memMHz)   { ([string]([math]::Round($memMHz, 0))) + " MHz" } else { "N/A" }
            PState   = if ($pState -and $pState -ne "N/A") { $pState } else { "N/A" }
        }
    } catch {
        return @{ Valid = $false; Error = $_.Exception.Message }
    } finally {
        if ($proc) { try { $proc.Dispose() } catch {} }
    }
}

function GetFastLatency ($hostAddr) {
    try {
        $ping = Test-Connection -ComputerName $hostAddr -Count 1 -TimeoutSeconds 1 -ErrorAction Stop |
            Select-Object -First 1
        if ($ping -and (($ping.Status -eq "Success") -or ($null -eq $ping.Status))) {
            $rtt = if ($null -ne $ping.Latency) { $ping.Latency } else { $ping.ResponseTime }
            if ($null -ne $rtt -and $rtt -ge 0) { return ([string]$rtt) + " ms ICMP" }
        }
    } catch {}

    $tcp = $null
    $asyncHandle = $null
    $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $tcp = [System.Net.Sockets.TcpClient]::new()
        $async = $tcp.BeginConnect($hostAddr, 443, $null, $null)
        $asyncHandle = $async.AsyncWaitHandle
        if ($asyncHandle.WaitOne(700, $false)) {
            $tcp.EndConnect($async)
            $stopwatch.Stop()
            return ([string]$stopwatch.ElapsedMilliseconds) + " ms TCP:443"
        }
    } catch {
    } finally {
        if ($asyncHandle) { try { $asyncHandle.Close() } catch {} }
        if ($tcp) { try { $tcp.Close(); $tcp.Dispose() } catch {} }
    }
    return "NO RESPONSE"
}

function Get-WntdcDefaultInterfaceIndex {
    # Prefer the interface that owns the lowest-metric active IPv4 default route.
    try {
        $routes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' `
            -PolicyStore ActiveStore -ErrorAction Stop |
            Where-Object { $_.InterfaceIndex -gt 0 })
        if ($routes.Count -eq 0) { return $null }

        $interfaceMetrics = @{}
        foreach ($netInterface in @(Get-NetIPInterface -AddressFamily IPv4 -ErrorAction Stop)) {
            $interfaceMetrics[[int]$netInterface.InterfaceIndex] = [int]$netInterface.InterfaceMetric
        }

        $bestRoute = $routes | Sort-Object -Property @{
            Expression = {
                $ifMetric = 0
                if ($interfaceMetrics.ContainsKey([int]$_.InterfaceIndex)) {
                    $ifMetric = [int]$interfaceMetrics[[int]$_.InterfaceIndex]
                }
                [int]$_.RouteMetric + $ifMetric
            }
        } | Select-Object -First 1

        if ($bestRoute) { return [int]$bestRoute.InterfaceIndex }
    } catch {}
    return $null
}

function Get-WntdcDefaultDnsResolver {
    $ifIndex = Get-WntdcDefaultInterfaceIndex
    if ($null -eq $ifIndex) { return $null }

    try {
        $servers = @(Get-DnsClientServerAddress -InterfaceIndex $ifIndex -AddressFamily IPv4 -ErrorAction Stop |
            ForEach-Object { $_.ServerAddresses } |
            Where-Object { $_ -match '^(?:\d{1,3}\.){3}\d{1,3}$' })
        if ($servers.Count -gt 0) { return [string]$servers[0] }
    } catch {}

    return $null
}

function MeasureDnsResolver ($serverAddress = $null, $queryName = "example.com", $sampleCount = 3) {
    $samples = [System.Collections.Generic.List[double]]::new()
    $errors = [System.Collections.Generic.List[string]]::new()

    if ([string]::IsNullOrWhiteSpace([string]$serverAddress)) {
        try {
            $serverAddress = Get-WntdcDefaultDnsResolver
        } catch {
            if ($errors.Count -lt 2) { $errors.Add("Unable to read DNS from the active default-route interface: $($_.Exception.Message)") }
        }
    }

    if ([string]::IsNullOrWhiteSpace([string]$serverAddress)) {
        $detail = if ($errors.Count -gt 0) { $errors -join ' | ' } else { 'No IPv4 DNS resolver is configured on the active default-route interface.' }
        return [pscustomobject]@{ Success = $false; Server = $null; MedianMs = $null; MinMs = $null; MaxMs = $null; Samples = 0; Error = $detail }
    }

    try { $serverIp = [System.Net.IPAddress]::Parse([string]$serverAddress) }
    catch { return [pscustomobject]@{ Success = $false; Server = [string]$serverAddress; MedianMs = $null; MinMs = $null; MaxMs = $null; Samples = 0; Error = "Invalid DNS server address: $serverAddress" } }

    for ($sample = 0; $sample -lt $sampleCount; $sample++) {
        $udp = $null
        $timer = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            # Unique label ensures each lookup is a cache miss at the resolver/client layer.
            $uniqueName = ("wntdc-" + [guid]::NewGuid().ToString('N') + "." + [string]$queryName).TrimEnd('.')
            $labels = $uniqueName.Split('.')
            $encodedLabels = [System.Collections.Generic.List[byte]]::new()
            foreach ($label in $labels) {
                $labelBytes = [System.Text.Encoding]::ASCII.GetBytes($label)
                if ($labelBytes.Length -lt 1 -or $labelBytes.Length -gt 63) { throw "DNS label length is invalid." }
                $encodedLabels.Add([byte]$labelBytes.Length)
                $encodedLabels.AddRange($labelBytes)
            }
            $encodedLabels.Add([byte]0)

            $transactionId = Get-Random -Minimum 0 -Maximum 65536
            $packet = [byte[]]::new(12 + $encodedLabels.Count + 4)
            $packet[0] = [byte](($transactionId -shr 8) -band 0xFF)
            $packet[1] = [byte]($transactionId -band 0xFF)
            $packet[2] = 0x01 # recursion desired
            $packet[5] = 0x01 # one question
            [Array]::Copy($encodedLabels.ToArray(), 0, $packet, 12, $encodedLabels.Count)
            $questionEnd = 12 + $encodedLabels.Count
            $packet[$questionEnd] = 0x00; $packet[$questionEnd + 1] = 0x01 # QTYPE A
            $packet[$questionEnd + 2] = 0x00; $packet[$questionEnd + 3] = 0x01 # QCLASS IN

            $udp = [System.Net.Sockets.UdpClient]::new($serverIp.AddressFamily)
            $udp.Client.ReceiveTimeout = 1600
            $udp.Client.SendTimeout = 1600
            $udp.Connect([System.Net.IPEndPoint]::new($serverIp, 53))
            $null = $udp.Send($packet, $packet.Length)
            $remote = [System.Net.IPEndPoint]::new($serverIp, 53)
            $response = $udp.Receive([ref]$remote)
            $timer.Stop()

            if ($response.Length -lt 12) { throw "DNS response header was incomplete." }
            $responseId = ([int]$response[0] -shl 8) -bor [int]$response[1]
            if ($responseId -ne $transactionId) { throw "DNS response transaction ID did not match." }
            if (($response[2] -band 0x80) -eq 0) { throw "Received packet was not marked as a DNS response." }
            if (($response[2] -band 0x02) -ne 0) { throw "DNS response was truncated (UDP TC bit set)." }
            $responseCode = [int]$response[3] -band 0x0F
            # NOERROR (0) and NXDOMAIN (3) are normal DNS replies; other rcodes still prove a resolver response.
            $samples.Add($timer.Elapsed.TotalMilliseconds)
            if ($responseCode -notin @(0, 3) -and $errors.Count -lt 2) { $errors.Add("Resolver replied with DNS RCODE $responseCode") }
        } catch {
            $timer.Stop()
            if ($errors.Count -lt 2) { $errors.Add($_.Exception.Message) }
        } finally {
            if ($udp) { try { $udp.Dispose() } catch {} }
        }
    }

    if ($samples.Count -eq 0) {
        return [pscustomobject]@{ Success = $false; Server = [string]$serverAddress; MedianMs = $null; MinMs = $null; MaxMs = $null; Samples = 0; Error = ($errors -join ' | ') }
    }
    $ordered = @($samples | Sort-Object)
    $middle = [int][math]::Floor($ordered.Count / 2)
    $median = if ($ordered.Count % 2) { $ordered[$middle] } else { ($ordered[$middle - 1] + $ordered[$middle]) / 2.0 }
    return [pscustomobject]@{
        Success = $true
        Server = [string]$serverAddress
        MedianMs = [math]::Round($median, 2)
        MinMs = [math]::Round(($ordered | Measure-Object -Minimum).Minimum, 2)
        MaxMs = [math]::Round(($ordered | Measure-Object -Maximum).Maximum, 2)
        Samples = $ordered.Count
        Error = if ($errors.Count -gt 0) { $errors -join ' | ' } else { $null }
    }
}

function InvokeAuthenticodeVerifier {
    ShowModuleHeader "CRYPTOGRAPHIC SHA-256 & X.509 AUTHENTICODE BINARY VERIFIER";
    $target = Read-Host -Prompt:("Enter Full Binary Path or Active Process PID");
    if (-not [string]::IsNullOrWhiteSpace(($target))) {
        $filePath = $target.Trim().Replace('"', '');
        $pidVal = 0;
        if ([int]::TryParse(($filePath), [ref]($pidVal))) {
            $pObj = Get-Process -Id:($pidVal) -ErrorAction:("SilentlyContinue");
            if (($pObj) -and ($pObj.MainModule.FileName)) { $filePath = $pObj.MainModule.FileName; }
            if ($pObj) { try { $pObj.Dispose() } catch {} }
        }
        if ([System.IO.File]::Exists(($filePath))) {
            $fInfo = [System.IO.FileInfo]::new(($filePath));
            $hashObj = Get-FileHash -Path:($filePath) -Algorithm:("SHA256") -ErrorAction:("SilentlyContinue");
            $sigObj  = Get-AuthenticodeSignature -FilePath:($filePath) -ErrorAction:("SilentlyContinue");
            $verInfo = [System.Diagnostics.FileVersionInfo]::GetVersionInfo(($filePath));
            $sigStat = if ($sigObj) { [string]($sigObj.Status) } else { "Unknown" };
            $sigCol  = if ($sigStat -eq "Valid") { $cGreen } elseif ($sigStat -in @("HashMismatch", "NotTrusted")) { $cRed } else { $cYellow };
            $signer  = if (($sigObj) -and ($sigObj.SignerCertificate)) { [string]($sigObj.SignerCertificate.Subject) } else { "Unsigned / No X.509 Certificate" };
            $thumb   = if (($sigObj) -and ($sigObj.SignerCertificate)) { [string]($sigObj.SignerCertificate.Thumbprint) } else { "N/A" };

            [System.Console]::WriteLine((($cGray) + ($hdrBorder) + ($cReset)));
            [System.Console]::WriteLine((($cWhite) + "  Target Binary Path   : " + ($cCyan) + ($filePath) + ($cReset)));
            [System.Console]::WriteLine((($cWhite) + "  File Size & Version  : " + ([string]([math]::Round(($fInfo.Length) / 1KB, 2))) + " KB  " + ($V) + "  Version: " + ([string]($verInfo.FileVersion)) + "  " + ($V) + "  Product: " + ([string]($verInfo.ProductName)) + ($cReset)));
            [System.Console]::WriteLine((($cWhite) + "  Creation / Modified  : " + ($fInfo.CreationTime.ToString("yyyy-MM-dd HH:mm:ss")) + "  " + ($V) + "  Modified: " + ($fInfo.LastWriteTime.ToString("yyyy-MM-dd HH:mm:ss")) + ($cReset)));
            [System.Console]::WriteLine((($cWhite) + "  SHA-256 Digest       : " + ($cYellow) + ([string]($hashObj.Hash)) + ($cReset)));
            [System.Console]::WriteLine((($cWhite) + "  Authenticode Status  : " + ($sigCol) + ($sigStat) + ($cWhite) + " (" + ([string]($sigObj.StatusMessage)) + ")" + ($cReset)));
            [System.Console]::WriteLine((($cWhite) + "  X.509 Signer Subject : " + ($cCyan) + (FitPlain ($signer) 124) + ($cReset)));
            [System.Console]::WriteLine((($cWhite) + "  Cert Thumbprint      : " + ($cGray) + ($thumb) + ($cReset)));
        } else {
            [System.Console]::WriteLine((($cRed) + "  [!] Target binary file not found or protected." + ($cReset)));
        }
    }
    WaitModuleReturn;
}

function InvokeArpHostsAuditor {
    ShowModuleHeader "L2/L3 NEIGHBOR ARP CACHE & LOCAL DNS HOSTS AUDITOR";
    [System.Console]::WriteLine((($cYellow) + "  [ ACTIVE L2/L3 ARP NEIGHBOR TABLE (IPV4) ]" + ($cReset)));
    [System.Console]::WriteLine((($cYellow) + "  " + ("IP ADDRESS".PadRight(26)) + ("LINK-LAYER MAC".PadRight(26)) + ("STATE".PadRight(20)) + ("INTERFACE INDEX".PadRight(20)) + "ADDRESS FAMILY" + ($cReset)));
    [System.Console]::WriteLine((($cGray) + ($hdrBorder) + ($cReset)));

    $neighbors = @(Get-NetNeighbor -AddressFamily:("IPv4") -ErrorAction:("SilentlyContinue"));
    $shown = 0;
    for ($i = 0; (($i) -lt ($neighbors.Count)) -and (($shown) -lt 14); $i++) {
        $nb = $neighbors[($i)];
        $st = [string]($nb.State);
        if ((($st) -ne "Unreachable") -and (($st) -ne "Permanent")) {
            $ip  = FitPlain ($nb.IPAddress) 26;
            $ll  = FitPlain ($nb.LinkLayerAddress) 26;
            $stP = FitPlain ($st) 20;
            $idx = FitPlain ([string]($nb.ifIndex)) 20;
            $col = if (($st) -eq "Reachable") { ($cGreen) } else { ($cCyan) };
            [System.Console]::WriteLine((($cWhite) + "  " + ($ip) + ($cCyan) + ($ll) + ($col) + ($stP) + ($cWhite) + ($idx) + "IPv4" + ($cReset)));
            $shown++;
        }
    }
    [System.Console]::WriteLine((($cGray) + ($hdrBorder) + ($cReset)));
    [System.Console]::WriteLine((($cYellow) + "  [ LOCAL ETC/HOSTS STATIC DNS OVERRIDES ]" + ($cReset)));
    $hostsPath = [System.IO.Path]::Combine(($env:SystemRoot), "System32", "drivers", "etc", "hosts");
    if ([System.IO.File]::Exists(($hostsPath))) {
        $hLines = [System.IO.File]::ReadAllLines(($hostsPath));
        $hCount = 0;
        for ($h = 0; ($h) -lt ($hLines.Length); $h++) {
            $ln = ($hLines[($h)]).Trim();
            if (($ln.Length -gt 0) -and (-not ($ln.StartsWith("#")))) {
                [System.Console]::WriteLine((($cRed) + "  [OVERRIDE] " + ($cWhite) + (FitPlain ($ln) 136) + ($cReset)));
                $hCount++;
            }
        }
        if (($hCount) -eq 0) { [System.Console]::WriteLine((($cGreen) + "  [OK] Clean hosts file. Zero static DNS overrides configured." + ($cReset))); }
    }
    WaitModuleReturn;
}

function InvokeSmbShareAuditor {
    ShowModuleHeader "SMB NETWORK SHARES, SESSIONS & OPEN FILE LOCKS AUDITOR";
    [System.Console]::WriteLine((($cYellow) + "  " + ("SHARE NAME".PadRight(28)) + ("LOCAL PATH".PadRight(54)) + ("SHARE TYPE".PadRight(22)) + "DESCRIPTION" + ($cReset)));
    [System.Console]::WriteLine((($cGray) + ($hdrBorder) + ($cReset)));

    $shares = @(Get-CimInstance -ClassName:("Win32_Share") -ErrorAction:("SilentlyContinue"));
    for ($i = 0; ($i) -lt ($shares.Count); $i++) {
        $sh = $shares[($i)];
        $nm = FitPlain ($sh.Name) 28;
        $pt = FitPlain ($sh.Path) 54;
        $tp = FitPlain ([string]($sh.Type)) 22;
        $ds = FitPlain ($sh.Description) 44;
        [System.Console]::WriteLine((($cWhite) + "  " + ($nm) + ($cCyan) + ($pt) + ($cYellow) + ($tp) + ($cGray) + ($ds) + ($cReset)));
    }
    [System.Console]::WriteLine((($cGray) + ($hdrBorder) + ($cReset)));
    [System.Console]::WriteLine((($cYellow) + "  [ ACTIVE INBOUND SMB SESSIONS ]" + ($cReset)));
    $sessions = @(Get-SmbSession -ErrorAction:("SilentlyContinue"));
    if (($sessions.Count) -gt 0) {
        for ($s = 0; ($s) -lt ($sessions.Count); $s++) {
            $ss = $sessions[($s)];
            [System.Console]::WriteLine((($cRed) + "  [SESSION] Client: " + ([string]($ss.ClientComputerName)) + "  " + ($V) + "  User: " + ([string]($ss.ClientUserName)) + "  " + ($V) + "  Open Files: " + ([string]($ss.NumOpens)) + ($cReset)));
        }
    } else {
        [System.Console]::WriteLine((($cGreen) + "  [OK] Zero external SMB client sessions connected." + ($cReset)));
    }
    WaitModuleReturn;
}

function InvokeUserSessionAuditor {
    ShowModuleHeader "LOCAL USER ACCOUNTS & PROCESS TOKEN PRIVILEGE AUDITOR";
    [System.Console]::WriteLine((($cYellow) + "  " + ("ACCOUNT NAME".PadRight(28)) + ("ENABLED".PadRight(14)) + ("LOCKOUT".PadRight(14)) + ("PASSWORDS EXPIRES".PadRight(22)) + "SID (SECURITY IDENTIFIER)" + ($cReset)));
    [System.Console]::WriteLine((($cGray) + ($hdrBorder) + ($cReset)));

    $users = @(Get-CimInstance -ClassName:("Win32_UserAccount") -Filter:("LocalAccount=True") -ErrorAction:("SilentlyContinue"));
    for ($u = 0; ($u) -lt ($users.Count); $u++) {
        $usr = $users[($u)];
        $en  = if (-not ($usr.Disabled)) { "True" } else { "False" };
        $enCol = if (($en) -eq "True") { ($cGreen) } else { ($cGray) };
        [System.Console]::WriteLine((($cWhite) + "  " + (FitPlain ($usr.Name) 28) + ($enCol) + (FitPlain ($en) 14) + ($cWhite) + (FitPlain ([string]($usr.Lockout)) 14) + (FitPlain ([string]($usr.PasswordExpires)) 22) + ($cCyan) + (FitPlain ($usr.SID) 68) + ($cReset)));
    }
    [System.Console]::WriteLine((($cGray) + ($hdrBorder) + ($cReset)));
    [System.Console]::WriteLine((($cYellow) + "  [ CURRENT PROCESS ACCESS TOKEN PRIVILEGES ]" + ($cReset)));
    $privOut = @(whoami /priv);
    $shown = 0;
    for ($p = 0; (($p) -lt ($privOut.Count)) -and (($shown) -lt 14); $p++) {
        $line = ($privOut[($p)]).Trim();
        if (($line.StartsWith("Se")) -and (($line.IndexOf("Privilege")) -ge 0)) {
            $col = if (($line.IndexOf("Enabled")) -ge 0) { ($cGreen) } else { ($cGray) };
            [System.Console]::WriteLine((($col) + "  " + (FitPlain ($line) 148) + ($cReset)));
            $shown++;
        }
    }
    WaitModuleReturn;
}

function InvokeFirewallAuditor {
    ShowModuleHeader "WINDOWS DEFENDER FIREWALL INBOUND ALLOW RULE AUDITOR";
    [System.Console]::WriteLine((($cYellow) + "  " + ("RULE DISPLAY NAME".PadRight(48)) + ("PROFILE".PadRight(22)) + ("DIRECTION".PadRight(16)) + ("ACTION".PadRight(14)) + "INTERNAL RULE ID" + ($cReset)));
    [System.Console]::WriteLine((($cGray) + ($hdrBorder) + ($cReset)));

    $rules = @(Get-NetFirewallRule -Enabled:("True") -Direction:("Inbound") -Action:("Allow") -ErrorAction:("SilentlyContinue"));
    $shown = 0;
    for ($r = 0; (($r) -lt ($rules.Count)) -and (($shown) -lt 22); $r++) {
        $rl = $rules[($r)];
        $dn = FitPlain ($rl.DisplayName) 48;
        $pr = FitPlain ([string]($rl.Profile)) 22;
        $dr = FitPlain ([string]($rl.Direction)) 16;
        $ac = FitPlain ([string]($rl.Action)) 14;
        $nm = FitPlain ($rl.Name) 48;
        [System.Console]::WriteLine((($cWhite) + "  " + ($dn) + ($cCyan) + ($pr) + ($cYellow) + ($dr) + ($cGreen) + ($ac) + ($cGray) + ($nm) + ($cReset)));
        $shown++;
    }
    [System.Console]::WriteLine((($cGray) + ($hdrBorder) + ($cReset)));
    [System.Console]::WriteLine((($cGreen) + "  Total Active Inbound Allow Rules: " + ([string]($rules.Count)) + " (Showing top " + ([string]($shown)) + ")" + ($cReset)));
    WaitModuleReturn;
}

function InvokeHotfixAuditor {
    ShowModuleHeader "WINDOWS QFE HOTFIX & SECURITY PATCH INVENTORY";
    [System.Console]::WriteLine((($cYellow) + "  " + ("HOTFIX ID".PadRight(22)) + ("DESCRIPTION".PadRight(34)) + ("INSTALLED ON (RAW)".PadRight(28)) + "INSTALLED BY / CONTEXT" + ($cReset)));
    [System.Console]::WriteLine((($cGray) + ($hdrBorder) + ($cReset)));

    # InstalledOn is a locale-formatted string from Win32_QuickFixEngineering.
    # Keep it raw; do not reinterpret day/month through the machine's current culture.
    $qfe = @(Get-CimInstance -ClassName:("Win32_QuickFixEngineering") -ErrorAction:("SilentlyContinue") |
        Sort-Object -Property InstalledOn -Descending);
    for ($i = 0; (($i) -lt ($qfe.Count)) -and (($i) -lt 22); $i++) {
        $hf = $qfe[($i)];
        $id = FitPlain ($hf.HotFixID) 22;
        $ds = FitPlain ($hf.Description) 34;
        $dt = if ($hf.InstalledOn) { FitPlain ([string]($hf.InstalledOn)) 28 } else { FitPlain "OS Base Image" 28 };
        $by = FitPlain ($hf.InstalledBy) 62;
        [System.Console]::WriteLine((($cCyan) + "  " + ($id) + ($cWhite) + ($ds) + ($cGreen) + ($dt) + ($cGray) + ($by) + ($cReset)));
    }
    WaitModuleReturn;
}

function InvokeBcdBootAuditor {
    ShowModuleHeader "UEFI FIRMWARE, BCD BOOT STORE & VBS ISOLATION AUDITOR"
    $deviceGuard = Get-CimInstance -Namespace "root/Microsoft/Windows/DeviceGuard" -ClassName "Win32_DeviceGuard" -ErrorAction SilentlyContinue
    $vbsStatus = "UNAVAILABLE"
    if ($deviceGuard) {
        switch ([int]$deviceGuard.VirtualizationBasedSecurityStatus) {
            0 { $vbsStatus = "DISABLED" }
            1 { $vbsStatus = "ENABLED, NOT RUNNING" }
            2 { $vbsStatus = "RUNNING" }
            default { $vbsStatus = "STATUS $($deviceGuard.VirtualizationBasedSecurityStatus)" }
        }
    }

    $secureBootText = "UNAVAILABLE"
    try {
        $secureBootText = if (Confirm-SecureBootUEFI -ErrorAction Stop) { "ENABLED" } else { "DISABLED" }
    } catch {
        $secureBootText = "NOT EXPOSED (legacy boot / unsupported / access denied)"
    }

    [Console]::WriteLine(($cYellow + "  [ DEVICE GUARD & HYPERVISOR ENFORCED CODE INTEGRITY ]" + $cReset))
    [Console]::WriteLine("  Virtualization-Based Security : $vbsStatus")
    [Console]::WriteLine("  Secure Boot                   : $secureBootText")
    if ($deviceGuard) {
        $hvciRunning = @($deviceGuard.SecurityServicesRunning) -contains 2
        $hvciConfigured = @($deviceGuard.SecurityServicesConfigured) -contains 2
        $hvciText = if ($hvciRunning) { "RUNNING" } elseif ($hvciConfigured) { "CONFIGURED, NOT RUNNING" } else { "NOT REPORTED AS RUNNING" }
        [Console]::WriteLine("  HVCI / Memory Integrity       : $hvciText")
    } else {
        [Console]::WriteLine("  HVCI / Memory Integrity       : UNAVAILABLE")
    }

    [Console]::WriteLine(($cGray + $hdrBorder + $cReset))
    [Console]::WriteLine(($cYellow + "  [ ACTIVE BCDEDIT BOOT MANAGER & OS LOADER STORE ]" + $cReset))
    $bcdCommand = Get-Command bcdedit.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $bcdCommand) {
        [Console]::WriteLine(($cRed + "  bcdedit.exe was not found." + $cReset))
    } else {
        $bcdOutput = @(& $bcdCommand.Source /enum "{current}" 2>&1)
        if ($LASTEXITCODE -ne 0) {
            [Console]::WriteLine(($cRed + "  BCDEdit query failed: " + (($bcdOutput | Select-Object -First 3) -join " ") + $cReset))
        } else {
            $shown = 0
            foreach ($entry in $bcdOutput) {
                $line = ([string]$entry).TrimEnd()
                if (-not [string]::IsNullOrWhiteSpace($line) -and $shown -lt 20) {
                    [Console]::WriteLine(($cWhite + "  " + (FitPlain $line 148) + $cReset))
                    $shown++
                }
            }
        }
    }
    WaitModuleReturn
}

function InvokePcieBusInspector {
    ShowModuleHeader "MOTHERBOARD PCIE SYSTEM SLOTS & USB CONTROLLER TOPOLOGY";
    [System.Console]::WriteLine((($cYellow) + "  [ SMBIOS MOTHERBOARD PCIE / M.2 SYSTEM SLOTS ]" + ($cReset)));
    $slots = @(Get-CimInstance -ClassName:("Win32_SystemSlot") -ErrorAction:("SilentlyContinue"));
    for ($s = 0; (($s) -lt ($slots.Count)) -and (($s) -lt 12); $s++) {
        $sl = $slots[($s)];
        $des = FitPlain ($sl.SlotDesignation) 32;
        $st  = FitPlain ($sl.Status) 18;
        $usg = if (($sl.CurrentUsage) -eq 4) { "In Use (Populated)" } elseif (($sl.CurrentUsage) -eq 3) { "Available (Empty)" } else { "Reserved/System" };
        $uCol = if (($sl.CurrentUsage) -eq 4) { ($cGreen) } else { ($cGray) };
        [System.Console]::WriteLine((($cWhite) + "  Slot: " + ($cCyan) + ($des) + ($cWhite) + " " + ($V) + " Status: " + ($st) + " " + ($V) + " State: " + ($uCol) + ($usg) + ($cReset)));
    }
    [System.Console]::WriteLine((($cGray) + ($hdrBorder) + ($cReset)));
    [System.Console]::WriteLine((($cYellow) + "  [ ACTIVE USB HOST CONTROLLERS & ROOT HUBS ]" + ($cReset)));
    $usb = @(Get-CimInstance -ClassName:("Win32_USBController") -ErrorAction:("SilentlyContinue"));
    for ($u = 0; (($u) -lt ($usb.Count)) -and (($u) -lt 8); $u++) {
        $uc = $usb[($u)];
        [System.Console]::WriteLine((($cWhite) + "  " + (FitPlain ($uc.Name) 64) + " " + ($V) + " " + ($cGreen) + (FitPlain ($uc.Status) 14) + ($cGray) + (FitPlain ($uc.PNPDeviceID) 66) + ($cReset)));
    }
    WaitModuleReturn;
}

function InvokeProcessModulesInspector {
    ShowModuleHeader "PROCESS MODULES, HANDLES & MEMORY INSPECTOR"
    $target = Read-Host "Enter target PID or exact process name"
    if ([string]::IsNullOrWhiteSpace($target)) {
        WaitModuleReturn
        return
    }

    $procObj = $null
    $pidValue = 0
    if ([int]::TryParse($target.Trim(), [ref]$pidValue)) {
        $procObj = Get-Process -Id $pidValue -ErrorAction SilentlyContinue
    } else {
        $processName = $target.Trim()
        if ($processName.EndsWith('.exe', [System.StringComparison]::OrdinalIgnoreCase)) {
            $processName = [IO.Path]::GetFileNameWithoutExtension($processName)
        }
        $matches = @(Get-Process -Name $processName -ErrorAction SilentlyContinue)
        if ($matches.Count -eq 1) {
            $procObj = $matches[0]
        } elseif ($matches.Count -gt 1) {
            $matches | Select-Object Id, ProcessName, CPU, WorkingSet64 | Format-Table -AutoSize | Out-Host
            $chosenText = Read-Host "Enter one PID from the list"
            $chosenPid = 0
            if ([int]::TryParse($chosenText, [ref]$chosenPid)) {
                $procObj = $matches | Where-Object { $_.Id -eq $chosenPid } | Select-Object -First 1
            }
        }
    }

    if (-not $procObj) {
        [Console]::WriteLine(($cRed + "  [ERROR] Process not found, selection ambiguous, or access denied." + $cReset))
        WaitModuleReturn
        return
    }

    try {
        [Console]::WriteLine("  Process: $($procObj.ProcessName) | PID: $($procObj.Id)")
        [Console]::WriteLine("  Working set: $([math]::Round($procObj.WorkingSet64 / 1MB,1)) MB | Private: $([math]::Round($procObj.PrivateMemorySize64 / 1MB,1)) MB")
        [Console]::WriteLine("  Handles: $($procObj.HandleCount) | Threads: $($procObj.Threads.Count)")
        [Console]::WriteLine("")
        [Console]::WriteLine(($cYellow + "  [ LOADED MODULES ]" + $cReset))
        $modules = @()
        $moduleEnumerationFailed = $false
        try {
            $modules = @($procObj.Modules)
        } catch {
            $moduleEnumerationFailed = $true
            [Console]::WriteLine(($cRed + "  [MODULE ENUMERATION FAILED] " + $_.Exception.Message + $cReset))
        }
        foreach ($module in ($modules | Select-Object -First 30)) {
            $version = try { $module.FileVersionInfo.FileVersion } catch { "N/A" }
            [Console]::WriteLine("  $($module.ModuleName) | $([math]::Round($module.ModuleMemorySize / 1KB)) KB | $version | $($module.FileName)")
        }
        if ($moduleEnumerationFailed) {
            [Console]::WriteLine("  Module count: unavailable (access denied / protected process / bitness boundary).")
        } elseif ($modules.Count -eq 0) {
            [Console]::WriteLine("  Module count: no records returned; this is not proof that the process has zero modules.")
        } else {
            [Console]::WriteLine("  Total modules returned: $($modules.Count)")
        }
    } catch {
        [Console]::WriteLine(($cRed + "  [ACCESS/QUERY ERROR] " + $_.Exception.Message + $cReset))
        [Console]::WriteLine("  Protected processes, cross-bitness access, or permissions may prevent module enumeration.")
    }

    if ($procObj) { try { $procObj.Dispose() } catch {} }
    WaitModuleReturn
}

function InvokeScheduledTasksAuditor {
    ShowModuleHeader "THIRD-PARTY SCHEDULED TASKS & PERSISTENCE AUDITOR";
    [System.Console]::WriteLine((($cYellow) + "  " + ("TASK NAME".PadRight(36)) + ("STATE".PadRight(14)) + ("TASK PATH".PadRight(36)) + "EXECUTE ACTION / BINARY PAYLOAD" + ($cReset)));
    [System.Console]::WriteLine((($cGray) + ($hdrBorder) + ($cReset)));

    $tasks = @(Get-ScheduledTask -ErrorAction:("SilentlyContinue"));
    $shown = 0;
    for ($i = 0; (($i) -lt ($tasks.Count)) -and (($shown) -lt 22); $i++) {
        $t = $tasks[($i)];
        $tPath = [string]($t.TaskPath);
        $tState = [string]($t.State);
        if ((($tState) -ne "Disabled") -and (($tPath) -notmatch "^\\Microsoft\\")) {
            $actStr = "Custom Handler";
            if (($t.Actions) -and (($t.Actions.Count) -gt 0)) {
                $exe = [string]($t.Actions[0].Execute);
                $arg = [string]($t.Actions[0].Arguments);
                if ($exe) { $actStr = ($exe + " " + $arg).Trim(); }
            }
            $nm = FitPlain ($t.TaskName) 36;
            $st = FitPlain ($tState) 14;
            $pt = FitPlain ($tPath) 36;
            $ac = FitPlain ($actStr) 62;
            $stCol = if (($tState) -eq "Running") { ($cGreen) } else { ($cCyan) };
            [System.Console]::WriteLine((($cWhite) + "  " + ($nm) + ($stCol) + ($st) + ($cGray) + ($pt) + ($cWhite) + ($ac) + ($cReset)));
            $shown++;
        }
    }
    if (($shown) -eq 0) {
        [System.Console]::WriteLine((($cGreen) + "  [OK] Zero active non-Microsoft scheduled tasks detected." + ($cReset)));
    }
    WaitModuleReturn;
}

function InvokeDriverDeviceAuditor {
    ShowModuleHeader "KERNEL DRIVER & PNP HARDWARE DEVICE ERROR AUDITOR";
    $errDevs = @(Get-CimInstance -ClassName:("Win32_PnPEntity") -Filter:("ConfigManagerErrorCode != 0") -ErrorAction:("SilentlyContinue"));
    [System.Console]::WriteLine((($cYellow) + "  [ PNP HARDWARE DEVICE HEALTH CHECK ]" + ($cReset)));
    if (($errDevs.Count) -gt 0) {
        for ($i = 0; ($i) -lt ($errDevs.Count); $i++) {
            $ed = $errDevs[($i)];
            [System.Console]::WriteLine((($cRed) + "  [FAULT] " + (([string]($ed.Name)).PadRight(45)) + " " + ($V) + " Error Code: " + ([string]($ed.ConfigManagerErrorCode)) + " " + ($V) + " " + ([string]($ed.DeviceID)) + ($cReset)));
        }
    } else {
        [System.Console]::WriteLine((($cGreen) + "  [OK] Zero hardware device faults detected in PnP Configuration Manager." + ($cReset)));
    }

    [System.Console]::WriteLine((($cGray) + ($hdrBorder) + ($cReset)));
    [System.Console]::WriteLine((($cYellow) + "  [ RUNNING RING-0 KERNEL FILE SYSTEM & HARDWARE DRIVERS (SAMPLE) ]" + ($cReset)));
    [System.Console]::WriteLine((($cYellow) + "  " + ("DRIVER NAME".PadRight(24)) + ("DISPLAY NAME".PadRight(44)) + ("STATE".PadRight(14)) + ("START MODE".PadRight(16)) + "BINARY PATH" + ($cReset)));
    [System.Console]::WriteLine((($cGray) + ($hdrBorder) + ($cReset)));

    $drvExRegex = "(?i)\\Windows\\System32\\drivers\\(" + (@("acpi","volmgr","partmgr","disk","mountmgr","fltmgr","ntfs","ksecdd","tcpip","ndis") -join ($V)) + ")\.sys";
    $kDrvs = @(Get-CimInstance -ClassName:("Win32_SystemDriver") -Filter:("State='Running'") -ErrorAction:("SilentlyContinue"));
    $shown = 0;
    for ($d = 0; (($d) -lt ($kDrvs.Count)) -and (($shown) -lt 18); $d++) {
        $drv = $kDrvs[($d)];
        $pName = [string]($drv.PathName);
        if (($pName) -notmatch ($drvExRegex)) {
            $nm = FitPlain ($drv.Name) 24;
            $dn = FitPlain ($drv.DisplayName) 44;
            $st = FitPlain ($drv.State) 14;
            $sm = FitPlain ($drv.StartMode) 16;
            $pt = FitPlain ($pName) 48;
            [System.Console]::WriteLine((($cWhite) + "  " + ($nm) + ($cCyan) + ($dn) + ($cGreen) + ($st) + ($cWhite) + ($sm) + ($cGray) + ($pt) + ($cReset)));
            $shown++;
        }
    }
    WaitModuleReturn;
}

function InvokeWorkstationBoost {
    ShowModuleHeader "GAMING READINESS & LOW-LATENCY DIAGNOSTICS (READ-ONLY)";
    [Console]::WriteLine("  This module measures the current configuration. It does not change power plans,");
    [Console]::WriteLine("  flush caches, delete files, trim working sets, or modify process priorities.");
    [Console]::WriteLine("");

    $activePlan = "Unavailable";
    $powerCfg = Get-Command powercfg.exe -ErrorAction SilentlyContinue;
    if ($powerCfg) {
        try { $activePlan = (& $powerCfg.Source /getactivescheme 2>&1 | Out-String -Width 180).Trim() } catch {}
    }

    $gameModeEnabled = "Not configured / unknown";
    try {
        $gb = Get-ItemProperty -Path "HKCU:\Software\Microsoft\GameBar" -ErrorAction Stop;
        if ($null -ne $gb.AutoGameModeEnabled) { $gameModeEnabled = [string]([int]$gb.AutoGameModeEnabled) }
        elseif ($null -ne $gb.AllowAutoGameMode) { $gameModeEnabled = [string]([int]$gb.AllowAutoGameMode) }
    } catch {}

    $hagsText = "Default / not reported";
    try {
        $hags = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers" -Name HwSchMode -ErrorAction Stop).HwSchMode;
        if ([int]$hags -eq 2) { $hagsText = "Enabled (registry value 2)" }
        elseif ([int]$hags -eq 1) { $hagsText = "Disabled (registry value 1)" }
        else { $hagsText = "Configured value: $hags" }
    } catch {}

    $osNow = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue;
    $cpuNow = Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | Select-Object -First 1;
    $gpuNow = GetNvidiaMetrics;
    $ramTotal = if ($osNow) { [math]::Round($osNow.TotalVisibleMemorySize / 1MB, 1) } else { 0 };
    $ramFree = if ($osNow) { [math]::Round($osNow.FreePhysicalMemory / 1MB, 1) } else { 0 };
    $ramUsed = [math]::Max(0, [math]::Round($ramTotal - $ramFree, 1));
    $ramPct = if ($ramTotal -gt 0) { [math]::Round(100 * $ramUsed / $ramTotal, 1) } else { 0 };

    [Console]::WriteLine("  Active power scheme : $activePlan");
    [Console]::WriteLine("  Windows Game Mode   : $gameModeEnabled");
    [Console]::WriteLine("  HAGS registry state : $hagsText");
    [Console]::WriteLine("  CPU load (WMI)      : $($cpuNow.LoadPercentage)%");
    [Console]::WriteLine("  Memory pressure     : $ramPct% ($ramUsed / $ramTotal GB used)");
    if ($gpuNow.Valid) {
        [Console]::WriteLine("  NVIDIA GPU load     : $($gpuNow.GpuLoad)%");
        [Console]::WriteLine("  NVIDIA temperature  : $($gpuNow.GpuTemp)");
        [Console]::WriteLine("  NVIDIA VRAM         : $($gpuNow.VramUse) / $($gpuNow.VramTot) GB");
        [Console]::WriteLine("  NVIDIA P-State      : $($gpuNow.PState)");
    } else {
        [Console]::WriteLine("  Vendor GPU telemetry: Not available ($($gpuNow.Error))");
    }

    [Console]::WriteLine("");
    [Console]::WriteLine("  Interpretation:");
    [Console]::WriteLine("    - HAGS/Game Mode registry values are configuration hints, not proof of better FPS.");
    [Console]::WriteLine("    - A power plan name alone does not establish CPU/GPU boost behavior.");
    [Console]::WriteLine("    - Use the ETW capture module plus Windows Performance Analyzer for DPC/ISR analysis.");
    WaitModuleReturn;
}

function InvokeDnsLatencyMatrix {
    ShowModuleHeader "DNS RESOLVER RESPONSE-TIME BENCHMARK & ADAPTER SETTINGS"
    [Console]::WriteLine(($cYellow + "  Three direct DNS query samples per resolver (median RTT)." + $cReset))
    [Console]::WriteLine(($cGray + $hdrBorder + $cReset))

    $dnsNodes = @(
        @{ Name = "Windows configured resolver"; IP = $null },
        @{ Name = "Cloudflare DNS"; IP = "1.1.1.1" },
        @{ Name = "Cloudflare secondary"; IP = "1.0.0.1" },
        @{ Name = "Google Public DNS"; IP = "8.8.8.8" },
        @{ Name = "Google secondary"; IP = "8.8.4.4" },
        @{ Name = "Quad9 DNS"; IP = "9.9.9.9" }
    )

    foreach ($node in $dnsNodes) {
        $probe = MeasureDnsResolver -ServerAddress $node.IP -QueryName "example.com" -SampleCount 3
        $serverLabel = if ($node.IP) { $node.IP } elseif ($probe.Server) { [string]$probe.Server } else { "System default: N/A" }
        if ($probe.Success) {
            $latencyLabel = "$($probe.MedianMs) ms (min $($probe.MinMs) / max $($probe.MaxMs))"
            if ($probe.Error) {
                $responseNote = ([string]$probe.Error -replace '\s+', ' ').Trim()
                if ($responseNote.Length -gt 54) { $responseNote = $responseNote.Substring(0, 51) + "..." }
                $latencyLabel += " | $responseNote"
                $colour = $cRed
            } else {
                $colour = if ($probe.MedianMs -ge 150) { $cYellow } else { $cGreen }
            }
        } else {
            $failureText = if ($probe.Error) { ([string]$probe.Error -replace '\s+', ' ').Trim() } else { "No DNS response" }
            if ($failureText.Length -gt 86) { $failureText = $failureText.Substring(0, 83) + "..." }
            $latencyLabel = "FAILED: " + $failureText
            $colour = $cRed
        }
        [Console]::WriteLine(("  {0,-31} | {1,-17} | {2}" -f $node.Name, $serverLabel, ($colour + $latencyLabel + $cReset)))
    }

    [Console]::WriteLine(($cGray + $hdrBorder + $cReset))
    [Console]::WriteLine(($cYellow + "  DNS changes apply to ONE selected physical adapter only." + $cReset))

    $adapters = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue |
        Where-Object { $_.Status -eq "Up" } |
        Sort-Object -Property ifIndex)

    if ($adapters.Count -eq 0) {
        [Console]::WriteLine(($cRed + "  No active physical network adapters were found." + $cReset))
        WaitModuleReturn
        return
    }

    foreach ($adapter in $adapters) {
        [Console]::WriteLine(("  [{0}] {1} | {2}" -f
            $adapter.ifIndex, $adapter.Name, $adapter.InterfaceDescription))
    }

    [Console]::WriteLine("")
    [Console]::WriteLine("  [1] Cloudflare  |  [2] Google  |  [3] Reset to DHCP DNS  |  [Enter] Return")
    $choice = (Read-Host "DNS action").Trim()
    if ($choice -notin @("1", "2", "3")) {
        WaitModuleReturn
        return
    }

    if (-not $script:WntdcIsAdmin) {
        [Console]::WriteLine(($cRed + "  [BLOCKED] DNS configuration requires an elevated PowerShell session." + $cReset))
        WaitModuleReturn
        return
    }

    $selectedIndexText = Read-Host "Enter the interface index (ifIndex) to change"
    $selectedIndex = 0
    if (-not [int]::TryParse($selectedIndexText, [ref]$selectedIndex)) {
        [Console]::WriteLine(($cRed + "  [CANCELLED] Invalid interface index." + $cReset))
        WaitModuleReturn
        return
    }

    $selectedAdapter = $adapters | Where-Object { $_.ifIndex -eq $selectedIndex } | Select-Object -First 1
    if (-not $selectedAdapter) {
        [Console]::WriteLine(($cRed + "  [CANCELLED] The selected active adapter was not found." + $cReset))
        WaitModuleReturn
        return
    }

    $dnsDescription = switch ($choice) {
        "1" { "Cloudflare (1.1.1.1, 1.0.0.1)" }
        "2" { "Google (8.8.8.8, 8.8.4.4)" }
        "3" { "DHCP-provided DNS" }
    }
    [Console]::WriteLine("")
    [Console]::WriteLine("  Adapter: $($selectedAdapter.Name) (ifIndex $selectedIndex)")
    [Console]::WriteLine("  Action : $dnsDescription")
    $confirm = Read-Host "Type APPLY to confirm"
    if ($confirm -cne "APPLY") {
        [Console]::WriteLine(($cYellow + "  [CANCELLED] DNS settings were not changed." + $cReset))
        WaitModuleReturn
        return
    }

    try {
        switch ($choice) {
            "1" {
                Set-DnsClientServerAddress -InterfaceIndex $selectedIndex -ServerAddresses @("1.1.1.1", "1.0.0.1") -ErrorAction Stop
            }
            "2" {
                Set-DnsClientServerAddress -InterfaceIndex $selectedIndex -ServerAddresses @("8.8.8.8", "8.8.4.4") -ErrorAction Stop
            }
            "3" {
                Set-DnsClientServerAddress -InterfaceIndex $selectedIndex -ResetServerAddresses -ErrorAction Stop
            }
        }
    } catch {
        [Console]::WriteLine(($cRed + "  [ERROR] DNS configuration command failed: " + $_.Exception.Message + $cReset))
        WaitModuleReturn
        return
    }

    try {
        $actual = Get-DnsClientServerAddress -InterfaceIndex $selectedIndex -AddressFamily IPv4 -ErrorAction Stop
        $serverText = if ($actual.ServerAddresses.Count -gt 0) {
            $actual.ServerAddresses -join ", "
        } else {
            "Automatic / DHCP"
        }
        [Console]::WriteLine(($cGreen + "  [OK] DNS settings applied and verified: " + $serverText + $cReset))
    } catch {
        [Console]::WriteLine(($cYellow + "  [WARNING] DNS command completed, but verification failed: " + $_.Exception.Message + $cReset))
    }

    try {
        Clear-DnsClientCache -ErrorAction Stop
        [Console]::WriteLine(($cGreen + "  [OK] DNS client cache cleared." + $cReset))
    } catch {
        [Console]::WriteLine(($cYellow + "  [WARNING] DNS settings remain applied, but cache clear failed: " + $_.Exception.Message + $cReset))
    }

    WaitModuleReturn
}

function InvokeSecurityPortAuditor {
    ShowModuleHeader "SYSTEM SECURITY POSTURE & LISTENING TCP PORT AUDITOR"

    $secureBootState = try {
        if (Confirm-SecureBootUEFI -ErrorAction Stop) { "ENABLED" } else { "DISABLED" }
    } catch { "UNAVAILABLE / LEGACY BOOT" }

    $mpStatus = Get-MpComputerStatus -ErrorAction SilentlyContinue
    $defenderState = if ($mpStatus -and $null -ne $mpStatus.RealTimeProtectionEnabled) {
        if ($mpStatus.RealTimeProtectionEnabled) { "REAL-TIME ON" } else { "REAL-TIME OFF" }
    } else { "NOT REPORTED / THIRD-PARTY AV" }

    $firewallProfiles = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue)
    $firewallSummary = if ($firewallProfiles.Count -gt 0) {
        ($firewallProfiles | ForEach-Object { "$($_.Name):$($_.Enabled)" }) -join " / "
    } else { "UNAVAILABLE" }

    [Console]::WriteLine("  Secure Boot : $secureBootState")
    [Console]::WriteLine("  Defender    : $defenderState")
    [Console]::WriteLine("  Firewall    : $firewallSummary")
    [Console]::WriteLine(($cGray + $hdrBorder + $cReset))
    [Console]::WriteLine(($cYellow + "  " + ("LOCAL ADDRESS".PadRight(24)) + ("PORT".PadRight(10)) +
        ("PID".PadRight(10)) + ("PROCESS NAME".PadRight(30)) + "EXECUTABLE PATH" + $cReset))
    [Console]::WriteLine(($cGray + $hdrBorder + $cReset))

    $listeners = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue)
    $seenEndpoints = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $shown = 0
    foreach ($listener in $listeners) {
        if ($shown -ge 22) { break }
        $key = "$($listener.LocalAddress):$($listener.LocalPort):$($listener.OwningProcess)"
        if (-not $seenEndpoints.Add($key)) { continue }

        $process = Get-Process -Id $listener.OwningProcess -ErrorAction SilentlyContinue
        $processName = if ($process) { $process.ProcessName } else { "System/Kernel" }
        $binaryPath = try {
            if ($process -and $process.MainModule -and $process.MainModule.FileName) {
                $process.MainModule.FileName
            } else { "N/A" }
        } catch { "Protected / access denied" }

        $row = "  " + (FitPlain ([string]$listener.LocalAddress) 24) +
            (FitPlain ([string]$listener.LocalPort) 10) +
            (FitPlain ([string]$listener.OwningProcess) 10) +
            (FitPlain ([string]$processName) 30) +
            (FitPlain ([string]$binaryPath) 74)
        [Console]::WriteLine(($cWhite + $row + $cReset))
        if ($process) { try { $process.Dispose() } catch {} }
        $shown++
    }

    if ($shown -eq 0) {
        [Console]::WriteLine(($cGreen + "  No TCP LISTEN sockets were returned." + $cReset))
    }
    [Console]::WriteLine(($cGray + $hdrBorder + $cReset))
    [Console]::WriteLine("  Note: this lists TCP listening endpoints, not proof that a port is reachable from the internet.")
    WaitModuleReturn
}

function InvokeBatteryThermalReport {
    ShowModuleHeader "BATTERY HEALTH, ACPI THERMAL ZONES & POWER TELEMETRY"

    $batStatic = @(Get-CimInstance -Namespace "root/WMI" -ClassName "BatteryStaticData" -ErrorAction SilentlyContinue)
    $batFull = @(Get-CimInstance -Namespace "root/WMI" -ClassName "BatteryFullChargedCapacity" -ErrorAction SilentlyContinue)
    $batStatus = @(Get-CimInstance -Namespace "root/WMI" -ClassName "BatteryStatus" -ErrorAction SilentlyContinue)
    $winBatteries = @(Get-CimInstance -ClassName "Win32_Battery" -ErrorAction SilentlyContinue)

    $designedCapacity = ($batStatic | Measure-Object -Property DesignedCapacity -Sum).Sum
    $fullCapacity = ($batFull | Measure-Object -Property FullChargedCapacity -Sum).Sum

    if ($designedCapacity -gt 0 -and $fullCapacity -gt 0) {
        $health = [math]::Round(($fullCapacity / $designedCapacity) * 100.0, 1)
        $wear = [math]::Max(0, [math]::Round(100.0 - $health, 1))
        [Console]::WriteLine(($cYellow + "  [ BATTERY CAPACITY / WEAR ]" + $cReset))
        [Console]::WriteLine("  Design capacity       : $([math]::Round($designedCapacity,0)) mWh")
        [Console]::WriteLine("  Full-charge capacity  : $([math]::Round($fullCapacity,0)) mWh")
        [Console]::WriteLine(($cGreen + "  Estimated health      : $health% (wear $wear%)" + $cReset))
    } elseif ($winBatteries.Count -eq 0) {
        [Console]::WriteLine(($cGray + "  No battery was reported by Windows (desktop / battery-less system)." + $cReset))
    } else {
        [Console]::WriteLine(($cYellow + "  Battery found, but the firmware did not expose design/full-charge capacity." + $cReset))
    }

    if ($batStatus.Count -gt 0) {
        $voltageValues = @($batStatus | Where-Object { $_.Voltage -gt 0 } | Select-Object -ExpandProperty Voltage)
        $chargeValues = @($batStatus | Where-Object { $_.ChargeRate -gt 0 } | Select-Object -ExpandProperty ChargeRate)
        if ($voltageValues.Count -gt 0) {
            [Console]::WriteLine("  Voltage               : $([math]::Round((($voltageValues | Measure-Object -Average).Average) / 1000.0, 2)) V")
        }
        if ($chargeValues.Count -gt 0) {
            [Console]::WriteLine("  Aggregate charge rate : $([math]::Round((($chargeValues | Measure-Object -Sum).Sum) / 1000.0, 2)) W")
        }
        $powerOnline = @($batStatus | Where-Object { $_.PowerOnline -eq $true }).Count -gt 0
        if ($powerOnline) {
            [Console]::WriteLine(($cGreen + "  AC adapter state      : PowerOnline = True" + $cReset))
        } elseif (@($batStatus | Where-Object { $_.PowerOnline -eq $false }).Count -gt 0) {
            [Console]::WriteLine(($cYellow + "  AC adapter state      : PowerOnline = False" + $cReset))
        } else {
            [Console]::WriteLine("  AC adapter state      : Not reported by firmware")
        }
        $isDischarging = @($batStatus | Where-Object { $_.Discharging -eq $true }).Count -gt 0
        $isCharging = @($batStatus | Where-Object { $_.Charging -eq $true }).Count -gt 0
        $chargeMode = if ($isDischarging) { "Discharging" } elseif ($isCharging) { "Charging" } elseif ($powerOnline) { "AC connected / not charging" } else { "Not reported" }
        [Console]::WriteLine("  Battery power mode    : $chargeMode")
    }

    if ($winBatteries.Count -gt 0) {
        [Console]::WriteLine("")
        [Console]::WriteLine(($cYellow + "  [ WINDOWS BATTERY STATUS ]" + $cReset))
        foreach ($battery in $winBatteries) {
            $statusText = switch ([int]$battery.BatteryStatus) {
                1  { "Discharging" }
                2  { "AC connected (not discharging)" }
                3  { "Fully charged" }
                4  { "Low" }
                5  { "Critical" }
                6  { "Charging" }
                7  { "Charging (high)" }
                8  { "Charging (low)" }
                9  { "Charging (critical)" }
                10 { "Undefined" }
                11 { "Partially charged" }
                default { "Status $($battery.BatteryStatus)" }
            }
            [Console]::WriteLine("  $($battery.Name) | $($battery.EstimatedChargeRemaining)% | $statusText")
        }
    }

    [Console]::WriteLine(($cGray + $hdrBorder + $cReset))
    [Console]::WriteLine(($cYellow + "  [ ACPI THERMAL ZONE SENSORS ]" + $cReset))
    $thermalZones = @(Get-CimInstance -Namespace "root/WMI" -ClassName "MSAcpi_ThermalZoneTemperature" -ErrorAction SilentlyContinue)
    if ($thermalZones.Count -gt 0) {
        for ($index = 0; $index -lt $thermalZones.Count; $index++) {
            $rawTemperature = [double]$thermalZones[$index].CurrentTemperature
            if ($rawTemperature -gt 0) {
                $celsius = [math]::Round(($rawTemperature / 10.0) - 273.15, 1)
                if ($celsius -ge -20 -and $celsius -le 150) {
                    [Console]::WriteLine("  Zone [$index] | $($thermalZones[$index].InstanceName) | $celsius C")
                } else {
                    [Console]::WriteLine("  Zone [$index] | implausible firmware value (ignored)")
                }
            }
        }
    } else {
        [Console]::WriteLine("  ACPI thermal zones are not exposed by this firmware/driver.")
    }

    [Console]::WriteLine("")
    [Console]::WriteLine("  Note: ACPI thermal-zone readings are not equivalent to CPU/GPU package sensors.")
    WaitModuleReturn
}

function InvokeMemoryOptimizer {
    ShowModuleHeader "MEMORY PRESSURE & COMMIT DIAGNOSTICS (READ-ONLY)";
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue;
    $mem = Get-CimInstance -ClassName Win32_PerfFormattedData_PerfOS_Memory -ErrorAction SilentlyContinue;
    $totalMB = if ($os) { [math]::Round($os.TotalVisibleMemorySize / 1024, 1) } else { 0 };
    $freeMB  = if ($os) { [math]::Round($os.FreePhysicalMemory / 1024, 1) } else { 0 };
    $usedMB  = [math]::Max(0, $totalMB - $freeMB);
    $pct     = if ($totalMB -gt 0) { [math]::Round(100 * $usedMB / $totalMB, 1) } else { 0 };
    $commit  = if ($os) { [math]::Round(($os.TotalVirtualMemorySize - $os.FreeVirtualMemory) / 1024, 1) } else { 0 };
    $limit   = if ($os) { [math]::Round($os.TotalVirtualMemorySize / 1024, 1) } else { 0 };
    [Console]::WriteLine("  Physical RAM       : $usedMB / $totalMB MB ($pct% used)");
    [Console]::WriteLine("  Available RAM      : $freeMB MB");
    [Console]::WriteLine("  Commit charge      : $commit / $limit MB");
    if ($mem) {
        [Console]::WriteLine("  Pages/sec          : $($mem.PagesPersec)");
        [Console]::WriteLine("  Page reads/sec     : $($mem.PageReadsPersec)");
        [Console]::WriteLine("  Cache faults/sec   : $($mem.CacheFaultsPersec)");
        [Console]::WriteLine("  Pool paged         : $([math]::Round($mem.PoolPagedBytes / 1MB, 1)) MB");
        [Console]::WriteLine("  Pool non-paged     : $([math]::Round($mem.PoolNonpagedBytes / 1MB, 1)) MB");
    } else {
        [Console]::WriteLine("  Performance counters unavailable.");
    }
    [Console]::WriteLine("");
    [Console]::WriteLine("  Note: Windows manages standby/cache memory automatically.");
    [Console]::WriteLine("  This module is read-only; it does not trim other processes.");
    WaitModuleReturn;
}

function InvokeGpuPowerController {
    ShowModuleHeader "GPU TELEMETRY & WINDOWS POWER SCHEME CONTROL"

    $nv = GetNvidiaMetrics
    if ($nv.Valid) {
        [Console]::WriteLine(($cYellow + "  [ NVIDIA DEDICATED GPU TELEMETRY ]" + $cReset))
        [Console]::WriteLine("  P-State / Core / VRAM clock : $($nv.PState) | $($nv.GpuClock) | $($nv.MemClock)")
        [Console]::WriteLine("  Temperature / Power        : $($nv.GpuTemp) | $($nv.GpuPwr)")
        [Console]::WriteLine("  VRAM / GPU load             : $($nv.VramUse) / $($nv.VramTot) GB | $($nv.GpuLoad)%")
    } else {
        [Console]::WriteLine(($cYellow + "  NVIDIA telemetry unavailable: " + $nv.Error + $cReset))
    }

    [Console]::WriteLine(($cGray + $hdrBorder + $cReset))
    [Console]::WriteLine(($cYellow + "  [ WINDOWS POWER SCHEMES ]" + $cReset))
    $powerCfg = Get-Command powercfg.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $powerCfg) {
        [Console]::WriteLine(($cRed + "  powercfg.exe was not found." + $cReset))
        WaitModuleReturn
        return
    }

    $powerList = @(& $powerCfg.Source /list 2>&1)
    foreach ($line in $powerList) {
        $textLine = [string]$line
        if ($textLine -match 'GUID') {
            $colour = if ($textLine -match '\*') { $cGreen } else { $cWhite }
            [Console]::WriteLine(($colour + "  " + $textLine.Trim() + $cReset))
        }
    }

    [Console]::WriteLine(($cGray + $hdrBorder + $cReset))
    [Console]::WriteLine("  [1] High Performance  [2] Balanced  [3] Add/activate Ultimate Performance  [Enter] Return")
    $choice = (Read-Host "Select power action").Trim()
    if ($choice -notin @("1", "2", "3")) {
        WaitModuleReturn
        return
    }

    if (-not $script:WntdcIsAdmin) {
        [Console]::WriteLine(($cRed + "  [BLOCKED] Power-scheme changes require an elevated session." + $cReset))
        WaitModuleReturn
        return
    }

    $highPerformanceGuid = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"
    $balancedGuid = "381b4222-f694-41f0-9685-ff5bb260df2e"
    $ultimateGuid = "e9a42b02-d5df-448d-aa00-03f14749eb61"
    $targetGuid = switch ($choice) {
        "1" { $highPerformanceGuid }
        "2" { $balancedGuid }
        "3" { $ultimateGuid }
    }

    $confirm = Read-Host "Type APPLY to confirm this power-scheme change"
    if ($confirm -cne "APPLY") {
        [Console]::WriteLine(($cYellow + "  [CANCELLED] Active power scheme was not changed." + $cReset))
        WaitModuleReturn
        return
    }

    try {
        if ($choice -eq "3") {
            $ultimateGuidPattern = '[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}'
            $existingUltimateGuid = $null

            # WMI exposes the installed plan's real GUID; prefer this over the template GUID.
            $installedPlans = @(Get-CimInstance -Namespace 'root/cimv2/power' -ClassName Win32_PowerPlan -ErrorAction SilentlyContinue)
            foreach ($plan in $installedPlans) {
                if ([string]$plan.ElementName -match '(?i)(Ultimate Performance|WNTDC Ultimate Performance)') {
                    $planGuidMatch = [regex]::Match([string]$plan.InstanceID, $ultimateGuidPattern)
                    if ($planGuidMatch.Success) { $existingUltimateGuid = $planGuidMatch.Value; break }
                }
            }

            # Fallback to powercfg text when the WMI provider is unavailable.
            if (-not $existingUltimateGuid) {
                $existingList = @(& $powerCfg.Source /list 2>&1)
                foreach ($line in $existingList) {
                    $lineText = [string]$line
                    if ($lineText -match '(?i)(Ultimate Performance|WNTDC Ultimate Performance)') {
                        $lineGuidMatch = [regex]::Match($lineText, $ultimateGuidPattern)
                        if ($lineGuidMatch.Success) {
                            $existingUltimateGuid = $lineGuidMatch.Value
                            break
                        }
                    }
                }
            }

            if ($existingUltimateGuid) {
                $targetGuid = $existingUltimateGuid
            } else {
                $duplicateOutput = @(& $powerCfg.Source /duplicatescheme $ultimateGuid 2>&1)
                if ($LASTEXITCODE -ne 0) {
                    throw ("Ultimate Performance scheme could not be created: " + ($duplicateOutput -join " "))
                }
                $guidMatch = [regex]::Match(($duplicateOutput -join " "), $ultimateGuidPattern)
                if (-not $guidMatch.Success) {
                    throw "powercfg created a scheme but did not return its new GUID. No activation was attempted."
                }
                $targetGuid = $guidMatch.Value
                # Give the duplicated scheme a stable marker so later runs can reuse it, including on localized Windows.
                $renameOutput = @(& $powerCfg.Source /changename $targetGuid "WNTDC Ultimate Performance" 2>&1)
                if ($LASTEXITCODE -ne 0) {
                    throw ("The Ultimate Performance plan was created, but its stable WNTDC name could not be assigned: " + ($renameOutput -join " "))
                }
            }
        }

        $setOutput = @(& $powerCfg.Source /setactive $targetGuid 2>&1)
        if ($LASTEXITCODE -ne 0) {
            throw ("powercfg /setactive failed: " + ($setOutput -join " "))
        }

        $verifyOutput = @(& $powerCfg.Source /getactivescheme 2>&1)
        if ($LASTEXITCODE -ne 0 -or ($verifyOutput -join " ") -notmatch [regex]::Escape($targetGuid)) {
            throw "Power scheme activation could not be verified."
        }
        [Console]::WriteLine(($cGreen + "  [OK] Active power scheme verified: " + $targetGuid + $cReset))
    } catch {
        [Console]::WriteLine(($cRed + "  [ERROR] " + $_.Exception.Message + $cReset))
    }

    WaitModuleReturn
}

function InvokeSmartHealth {
    ShowModuleHeader "PHYSICAL STORAGE HEALTH & RELIABILITY (STORAGE MANAGEMENT API)"
    $physicalDisks = @(Get-PhysicalDisk -ErrorAction SilentlyContinue)
    if ($physicalDisks.Count -eq 0) {
        [Console]::WriteLine(($cYellow + "  No physical disks were returned by the Storage Management provider." + $cReset))
        [Console]::WriteLine("  Some RAID, USB, virtual and vendor-managed devices do not expose this interface.")
        WaitModuleReturn
        return
    }

    [Console]::WriteLine(($cYellow + "  " + ("ID".PadRight(6)) + ("FRIENDLY NAME".PadRight(36)) +
        ("MEDIA TYPE".PadRight(16)) + ("BUS TYPE".PadRight(14)) + ("HEALTH".PadRight(16)) +
        ("STATUS".PadRight(18)) + "CAPACITY" + $cReset))
    [Console]::WriteLine(($cGray + $hdrBorder + $cReset))

    foreach ($disk in $physicalDisks) {
        $sizeGB = if ($disk.Size -gt 0) { [string]([math]::Round($disk.Size / 1GB, 1)) + " GB" } else { "N/A" }
        $healthText = [string]$disk.HealthStatus
        $healthColor = switch -Regex ($healthText) {
            '^Healthy$' { $cGreen; break }
            'Warning' { $cYellow; break }
            'Unhealthy' { $cRed; break }
            default { $cGray }
        }
        $name = FitPlain ([string]$disk.FriendlyName) 36
        $media = FitPlain ([string]$disk.MediaType) 16
        $bus = FitPlain ([string]$disk.BusType) 14
        $health = FitPlain $healthText 16
        $status = FitPlain ([string]($disk.OperationalStatus -join ", ")) 18
        $id = FitPlain ([string]$disk.DeviceId) 6
        [Console]::WriteLine(($cWhite + "  " + $id + $name + $media + $bus + $healthColor + $health +
            $cWhite + $status + $sizeGB + $cReset))
    }

    [Console]::WriteLine(($cGray + $hdrBorder + $cReset))
    [Console]::WriteLine("  Note: HealthStatus/OperationalStatus come from the Storage Management API.")
    [Console]::WriteLine("  They are not raw SMART attributes; detailed SMART telemetry depends on the controller/driver.")
    WaitModuleReturn
}

function InvokeStartupAudit {
    ShowModuleHeader "WINDOWS STARTUP & AUTORUN REGISTRY AUDITOR";
    $startCmds = @(Get-CimInstance -ClassName:("Win32_StartupCommand") -ErrorAction:("SilentlyContinue"));
    [System.Console]::WriteLine((($cYellow) + "  " + ("NAME".PadRight(32)) + ("USER / CONTEXT".PadRight(28)) + ("LOCATION".PadRight(24)) + "COMMAND / BINARY PATH" + ($cReset)));
    [System.Console]::WriteLine((($cGray) + ($hdrBorder) + ($cReset)));

    for ($i = 0; ($i) -lt ($startCmds.Count); $i++) {
        $sc = $startCmds[($i)];
        $nm = FitPlain ($sc.Name) 32;
        $us = FitPlain ($sc.User) 28;
        $lc = FitPlain ($sc.Location) 24;
        $cm = FitPlain ($sc.Command) 62;
        [System.Console]::WriteLine((($cWhite) + "  " + ($nm) + ($cCyan) + ($us) + ($cGray) + ($lc) + ($cWhite) + ($cm) + ($cReset)));
    }
    WaitModuleReturn;
}

function InvokeExecutableInventory {
    ShowModuleHeader "SYSTEM EXECUTABLE INVENTORY & DEEP SEARCH";
    $query = Read-Host -Prompt:("Enter search filter (or * to list all discovered applications)");
    if (-not [string]::IsNullOrWhiteSpace(($query))) {
        [System.Console]::WriteLine((($cGray) + ($hdrBorder) + ($cReset)));
        $matchesFound = 0;
        for ($i = 0; ($i) -lt ($thirdPartyApps.Count); $i++) {
            $app = $thirdPartyApps[($i)];
            $aName = [string]($app["Name"]);
            $aPath = [string]($app["Path"]);
            $isMatch = (($query) -eq "*") -or (($aName.IndexOf(($query), [System.StringComparison]::OrdinalIgnoreCase)) -ge 0);
            if ($isMatch) {
                $matchesFound++;
                $stStr = [string]($app["CurrentStatus"]);
                $stCol = if (($stStr) -eq "RUNNING") { ($cGreen) } else { ($cGray) };
                $idPad = FitPlain ("[" + ($app["ID"]) + "]") 7;
                $nmPad = FitPlain ($aName) 36;
                $ptPad = FitPlain ($aPath) 90;
                [System.Console]::WriteLine((($cWhite) + " " + ($idPad) + ($nmPad) + " " + ($V) + " " + ($cGray) + ($ptPad) + " " + ($V) + " " + ($stCol) + ($stStr) + ($cReset)));
            }
        }
        [System.Console]::WriteLine((($cGray) + ($hdrBorder) + ($cReset)));
        if (($matchesFound) -gt 0) {
            $launchId = Read-Host -Prompt:("Enter application ID to execute (or press Enter to cancel)");
            if (-not [string]::IsNullOrWhiteSpace(($launchId))) {
                $cleanId = $launchId.Trim();
                for ($j = 0; ($j) -lt ($thirdPartyApps.Count); $j++) {
                    if (($thirdPartyApps[($j)]["ID"]) -eq ($cleanId)) {
                        try {
                            Start-WntdcUserLevelApp -Path ([string]$thirdPartyApps[($j)]["Path"])
                            [System.Console]::WriteLine((($cGreen) + "[OK] Launch request accepted: " + ($thirdPartyApps[($j)]["Name"]) + ($cReset)));
                        } catch {
                            [System.Console]::WriteLine((($cRed) + "[!] Launch blocked/failed: " + $_.Exception.Message + ($cReset)));
                        }
                        [System.Threading.Thread]::Sleep(1200);
                        break;
                    }
                }
            }
        } else {
            [System.Console]::WriteLine((($cRed) + "[!] No matching applications found." + ($cReset)));
            [System.Threading.Thread]::Sleep(1500);
        }
    }
}

function InvokeProcessTermination {
    ShowModuleHeader "CONTROLLED PROCESS TERMINATION";
    $target = Read-Host -Prompt "Enter exact PID or process name (without .exe)";
    if ([string]::IsNullOrWhiteSpace($target)) { return }
    $protected = @("System","Idle","Registry","smss","csrss","wininit","services","lsass",
                   "winlogon","svchost","dwm","fontdrvhost","Memory Compression",
                   "spoolsv","MsMpEng","explorer");
    $proc = $null;
    $pidNum = 0;
    if ([int]::TryParse($target.Trim(), [ref]$pidNum)) {
        if ($pidNum -le 4) {
            [Console]::WriteLine("  [BLOCKED] PID 0-4 are protected.");
            WaitModuleReturn; return
        }
        $proc = Get-Process -Id $pidNum -ErrorAction SilentlyContinue;
    } else {
        $name = $target.Trim();
        if ($name.EndsWith('.exe', [System.StringComparison]::OrdinalIgnoreCase)) {
            $name = [IO.Path]::GetFileNameWithoutExtension($name);
        }
        if ($protected -contains $name) {
            [Console]::WriteLine("  [BLOCKED] This process name is protected by the console.");
            WaitModuleReturn; return
        }
        $matches = @(Get-Process -Name $name -ErrorAction SilentlyContinue);
        if ($matches.Count -gt 1) {
            $matches | Select-Object Id,ProcessName,CPU,WorkingSet64 | Format-Table -AutoSize | Out-Host;
            $chosen = Read-Host "Enter one PID from the list";
            if ([int]::TryParse($chosen, [ref]$pidNum)) {
                $proc = $matches | Where-Object { $_.Id -eq $pidNum } | Select-Object -First 1
            }
        } elseif ($matches.Count -eq 1) { $proc = $matches[0] }
    }
    if (-not $proc) {
        [Console]::WriteLine("  [ERROR] Process not found or access denied.");
        WaitModuleReturn; return
    }
    if ($protected -contains $proc.ProcessName -or $proc.Id -le 4) {
        [Console]::WriteLine("  [BLOCKED] Protected Windows process.");
        WaitModuleReturn; return
    }
    [Console]::WriteLine("  Target: $($proc.ProcessName) | PID: $($proc.Id)");
    $confirm = Read-Host "Type TERMINATE to force-stop this process";
    if ($confirm -ceq "TERMINATE") {
        try {
            Stop-Process -Id $proc.Id -Force -ErrorAction Stop;
            [Console]::WriteLine("  [OK] Stop request sent.");
        } catch {
            [Console]::WriteLine("  [ERROR] $($_.Exception.Message)");
        }
    } else {
        [Console]::WriteLine("  [CANCELLED] No process was stopped.");
    }
    if ($proc) { try { $proc.Dispose() } catch {} }
    WaitModuleReturn;
}

function InvokeNetworkFlush {
    [Console]::WriteLine("")
    [Console]::WriteLine(($cCyan + "[NETWORK] Clearing the Windows DNS client cache..." + $cReset))
    try {
        Clear-DnsClientCache -ErrorAction Stop
        [Console]::WriteLine(($cGreen + "[OK] DNS client cache clear command completed." + $cReset))
    } catch {
        [Console]::WriteLine(($cRed + "[ERROR] DNS cache was not cleared: " + $_.Exception.Message + $cReset))
    }
    [System.Threading.Thread]::Sleep(1500)
}

function InvokeTempClean {
    ShowModuleHeader "SAFE USER TEMPORARY FILE CLEANUP"

    if ([string]::IsNullOrWhiteSpace($env:TEMP) -or [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
        [Console]::WriteLine(($cRed + "  [BLOCKED] TEMP or USERPROFILE environment variable is unavailable." + $cReset))
        WaitModuleReturn
        return
    }

    try {
        $tempRoot = [IO.Path]::GetFullPath($env:TEMP).TrimEnd('\')
        $expectedRoot = [IO.Path]::GetFullPath((Join-Path $env:LOCALAPPDATA "Temp")).TrimEnd('\')
        $userRoot = [IO.Path]::GetFullPath($env:USERPROFILE).TrimEnd('\')
    } catch {
        [Console]::WriteLine(($cRed + "  [BLOCKED] Could not normalize the TEMP path: " + $_.Exception.Message + $cReset))
        WaitModuleReturn
        return
    }

    if (-not $tempRoot.Equals($expectedRoot, [StringComparison]::OrdinalIgnoreCase) -or
        -not $tempRoot.StartsWith($userRoot + '\', [StringComparison]::OrdinalIgnoreCase)) {
        [Console]::WriteLine(($cRed + "  [BLOCKED] TEMP is not the expected per-user LocalAppData\Temp folder." + $cReset))
        WaitModuleReturn
        return
    }

    $cutoff = (Get-Date).AddDays(-7)
    $candidateList = [System.Collections.Generic.List[System.IO.FileInfo]]::new()
    $directoryQueue = [System.Collections.Generic.Queue[string]]::new()
    $directoryQueue.Enqueue($tempRoot)
    $visitedDirectories = 0

    while ($directoryQueue.Count -gt 0) {
        $currentDirectory = $directoryQueue.Dequeue()
        $visitedDirectories++
        if ($visitedDirectories -gt 20000) { break }

        $children = @(Get-ChildItem -LiteralPath $currentDirectory -Force -ErrorAction SilentlyContinue)
        foreach ($child in $children) {
            try {
                if (($child.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                    continue
                }
                if ($child.PSIsContainer) {
                    $directoryQueue.Enqueue($child.FullName)
                } elseif ($child.LastWriteTime -lt $cutoff) {
                    $candidateList.Add([System.IO.FileInfo]$child)
                }
            } catch {}
        }
    }

    $totalBytes = ($candidateList | Measure-Object -Property Length -Sum).Sum
    if ($null -eq $totalBytes) { $totalBytes = 0 }

    [Console]::WriteLine("  Scope       : $tempRoot")
    [Console]::WriteLine("  Age filter  : older than 7 days")
    [Console]::WriteLine("  Files       : $($candidateList.Count)")
    [Console]::WriteLine("  Potential   : $([math]::Round($totalBytes / 1MB, 2)) MB")
    [Console]::WriteLine("  Reparse points are skipped; only files are eligible, never directories.")
    [Console]::WriteLine("")
    $confirm = Read-Host "Type CLEAN to delete these old files"
    if ($confirm -cne "CLEAN") {
        [Console]::WriteLine(($cYellow + "  [CANCELLED] No files were deleted." + $cReset))
        WaitModuleReturn
        return
    }

    $deleted = 0
    $failed = 0
    foreach ($file in $candidateList) {
        try {
            $fullPath = [IO.Path]::GetFullPath($file.FullName)
            if (-not $fullPath.StartsWith($tempRoot + '\', [StringComparison]::OrdinalIgnoreCase)) {
                $failed++
                continue
            }
            if (Test-Path -LiteralPath $fullPath -PathType Leaf) {
                $currentFile = Get-Item -LiteralPath $fullPath -Force -ErrorAction Stop
                if ($currentFile.LastWriteTime -lt $cutoff -and
                    (($currentFile.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0)) {
                    Remove-Item -LiteralPath $fullPath -Force -ErrorAction Stop
                    $deleted++
                } else {
                    $failed++
                }
            }
        } catch {
            $failed++
        }
    }

    [Console]::WriteLine(($cGreen + "  [DONE] Deleted: $deleted | Skipped/failed: $failed" + $cReset))
    WaitModuleReturn
}

function InvokeLogAudit {
    ShowModuleHeader "WINDOWS SYSTEM EVENT LOG AUDIT (LAST 24 HOURS - CRITICAL/ERROR)";
    $startTime = (Get-Date).AddHours(-24);
    $events = @(Get-WinEvent -FilterHashtable:@{LogName='System'; Level=1,2; StartTime=$startTime} -MaxEvents:25 -ErrorAction:("SilentlyContinue"));
    if (($events.Count) -gt 0) {
        [System.Console]::WriteLine((($cYellow) + "Showing " + ([string]($events.Count)) + " critical/error events from the last 24 hours:" + ($cReset)));
        [System.Console]::WriteLine((($cGray) + ($hdrBorder) + ($cReset)));
        for ($e = 0; ($e) -lt ($events.Count); $e++) {
            $ev = $events[($e)];
            $timeStr = $ev.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss");
            $prov = FitPlain ($ev.ProviderName) 28;
            $msg = ([string]($ev.Message)).Replace(($NL), " ").Replace("`r", " ").Replace("`n", " ").Trim();
            $msgClean = FitPlain ($msg) 86;
            [System.Console]::WriteLine((($cRed) + " [" + ($timeStr) + "] ID:" + (FitPlain ([string]($ev.Id)) 7) + " " + ($V) + " " + ($prov) + " " + ($V) + " " + ($cWhite) + ($msgClean) + ($cReset)));
        }
    } else {
        [System.Console]::WriteLine((($cGreen) + "  [OK] Zero critical or error events recorded in the last 24 hours." + ($cReset)));
    }
    WaitModuleReturn;
}

function InvokeDiskInspector {
    ShowModuleHeader "LOGICAL VOLUME & STORAGE INVENTORY";
    $vols = @(Get-CimInstance -ClassName:("Win32_LogicalDisk") -Filter:("DriveType=3") -ErrorAction:("SilentlyContinue"));
    [System.Console]::WriteLine((($cYellow) + "  " + ("VOLUME".PadRight(12)) + ("LABEL".PadRight(24)) + ("FILE SYSTEM".PadRight(16)) + ("TOTAL CAPACITY".PadRight(22)) + ("FREE SPACE".PadRight(22)) + ("VOLUME SERIAL".PadRight(20)) + "UTILIZATION" + ($cReset)));
    [System.Console]::WriteLine((($cGray) + ($hdrBorder) + ($cReset)));

    for ($v = 0; ($v) -lt ($vols.Count); $v++) {
        $vol = $vols[($v)];
        $totG = [math]::Round(($vol.Size) / 1GB, 2);
        $freG = [math]::Round(($vol.FreeSpace) / 1GB, 2);
        $useG = [math]::Round(($totG) - ($freG), 2);
        $pct  = if (($totG) -gt 0) { [math]::Round((($useG) / ($totG)) * 100.0, 1) } else { 0 };
        $lbl  = if ($vol.VolumeName) { [string]($vol.VolumeName) } else { "Local Volume" };
        $ser  = if ($vol.VolumeSerialNumber) { [string]($vol.VolumeSerialNumber) } else { "N/A" };
        [System.Console]::WriteLine((($cWhite) + "  " + (([string]($vol.DeviceID)).PadRight(12)) + ($lbl.PadRight(24)) + (([string]($vol.FileSystem)).PadRight(16)) + (([string]($totG) + " GB").PadRight(22)) + (([string]($freG) + " GB").PadRight(22)) + ($ser.PadRight(20)) + ([string]($pct) + "%") + ($cReset)));
    }
    WaitModuleReturn;
}

function InvokeSystemBenchmark {
    ShowModuleHeader "REPEATABLE CPU & MANAGED-MEMORY MICROTEST";
    [Console]::WriteLine("  This is a short synthetic microtest, not an industry-standard benchmark.");
    [Console]::WriteLine("  Results depend on CPU boost, thermals, background load, runtime and memory cache.");
    $confirm = Read-Host "Type RUN to execute the short workload";
    if ($confirm -cne "RUN") {
        [Console]::WriteLine("  [CANCELLED] No benchmark was run.");
        WaitModuleReturn; return
    }

    [Console]::WriteLine("");
    [Console]::WriteLine("  [1/2] CPU floating-point workload...");
    $swCpu = [System.Diagnostics.Stopwatch]::StartNew();
    $accumulator = 0.0;
    for ($i = 1; $i -le 1500000; $i++) {
        $accumulator += [math]::Sqrt([double]$i) * [math]::Sin([double]$i);
    }
    $swCpu.Stop();
    $cpuMs = $swCpu.Elapsed.TotalMilliseconds;

    [Console]::WriteLine("  [2/2] Managed-array sequential write/read workload...");
    $elementCount = 8000000;
    $arr = [int[]]::new($elementCount);
    $swMem = [System.Diagnostics.Stopwatch]::StartNew();
    for ($j = 0; $j -lt $elementCount; $j++) { $arr[$j] = $j }
    $checksum = 0L;
    for ($j = 0; $j -lt $elementCount; $j++) { $checksum += $arr[$j] }
    $swMem.Stop();
    $memMs = $swMem.Elapsed.TotalMilliseconds;
    $bytesTouched = [double]$elementCount * 4 * 2;
    $throughput = if ($memMs -gt 0) { [math]::Round(($bytesTouched / 1MB) / ($memMs / 1000), 1) } else { 0 };
    $arr = $null;
    [GC]::Collect();

    [Console]::WriteLine("");
    [Console]::WriteLine("  CPU workload duration       : $([math]::Round($cpuMs, 2)) ms");
    [Console]::WriteLine("  CPU workload accumulator    : $([math]::Round($accumulator, 3))");
    [Console]::WriteLine("  Array size                  : $([math]::Round(($elementCount * 4) / 1MB, 1)) MB");
    [Console]::WriteLine("  Write + read duration       : $([math]::Round($memMs, 2)) ms");
    [Console]::WriteLine("  Estimated managed throughput: $throughput MB/s");
    [Console]::WriteLine("  Read checksum               : $checksum");
    [Console]::WriteLine("");
    [Console]::WriteLine("  NOTE: The array test is cache-sensitive and must not be compared directly");
    [Console]::WriteLine("  with DIMM-rated bandwidth or results from unrelated benchmark suites.");
    WaitModuleReturn;
}

function InvokeSocketInspector {
    ShowModuleHeader "ACTIVE TCP NETWORK CONNECTIONS (ESTABLISHED)";
    $rawConns = @(Get-NetTCPConnection -State:("Established") -ErrorAction:("SilentlyContinue"));
    $shown = 0;
    [System.Console]::WriteLine((($cYellow) + "  " + ("PROCESS NAME".PadRight(28)) + ("PID".PadRight(12)) + ("LOCAL ENDPOINT".PadRight(36)) + ("REMOTE ENDPOINT".PadRight(38)) + "STATE" + ($cReset)));
    [System.Console]::WriteLine((($cGray) + ($hdrBorder) + ($cReset)));

    for ($i = 0; (($i) -lt ($rawConns.Count)) -and (($shown) -lt 25); $i++) {
        $c = $rawConns[($i)];
        $rAddr = [string]($c.RemoteAddress);
        $isLocal = ($rAddr.StartsWith("127.")) -or ($rAddr.StartsWith("0.")) -or (($rAddr) -eq "::1");
        if (-not ($isLocal)) {
            $pObj = Get-Process -Id:($c.OwningProcess) -ErrorAction:("SilentlyContinue");
            $pName = if (($pObj) -and ($pObj.Name)) { [string]($pObj.Name) } else { "System/Kernel" };
            $pNamePad = FitPlain ($pName) 28;
            $loc = FitPlain (([string]($c.LocalAddress)) + ":" + ([string]($c.LocalPort))) 36;
            $rem = FitPlain (($rAddr) + ":" + ([string]($c.RemotePort))) 38;
            [System.Console]::WriteLine((($cWhite) + "  " + ($pNamePad) + (FitPlain ([string]($c.OwningProcess)) 12) + ($loc) + ($rem) + "ESTABLISHED" + ($cReset)));
            $shown++;
        }
    }
    if (($shown) -eq 0) {
        [System.Console]::WriteLine((($cGreen) + "  [OK] No active external TCP connections detected." + ($cReset)));
    }
    WaitModuleReturn;
}

function InvokeServiceAudit {
    ShowModuleHeader "WINDOWS AUTOMATIC SERVICE STATE AUDITOR (READ-ONLY)"
    $stoppedServices = @(Get-CimInstance -ClassName Win32_Service -Filter "StartMode='Auto' AND State!='Running'" -ErrorAction SilentlyContinue)

    if ($stoppedServices.Count -gt 0) {
        [Console]::WriteLine(($cYellow + "  Automatic-start services currently not running: $($stoppedServices.Count)" + $cReset))
        [Console]::WriteLine(($cGray + $hdrBorder + $cReset))
        foreach ($service in $stoppedServices) {
            $startName = [string]$service.StartName
            $displayName = FitPlain ([string]$service.DisplayName) 80
            $stateText = FitPlain ([string]$service.State) 12
            [Console]::WriteLine(($cYellow + "  " + (FitPlain ([string]$service.Name) 32) + $cReset +
                " " + $stateText + " | " + $displayName + " | " + $startName))
        }
        [Console]::WriteLine("")
        [Console]::WriteLine(($cGray + "  NOTE: A stopped automatic service is not automatically a fault." + $cReset))
        [Console]::WriteLine("  Trigger-start, demand-start dependencies, disabled hardware and delayed startup")
        [Console]::WriteLine("  can make a stopped state normal. This auditor does not start services.")
    } else {
        [Console]::WriteLine(($cGreen + "  No stopped services with StartMode=Auto were reported." + $cReset))
    }

    WaitModuleReturn
}

function InvokeExportReport {
    $desktop = [System.Environment]::GetFolderPath("Desktop")
    if ([string]::IsNullOrWhiteSpace($desktop) -or -not (Test-Path -LiteralPath $desktop -PathType Container)) {
        $desktop = [System.Environment]::GetFolderPath("MyDocuments")
    }
    if ([string]::IsNullOrWhiteSpace($desktop) -or -not (Test-Path -LiteralPath $desktop -PathType Container)) {
        $desktop = $env:USERPROFILE
    }

    $stamp = (Get-Date).ToString("yyyyMMdd_HHmmss")
    $baseName = "Windows_NT_Diagnostic_Audit_$stamp"
    $textPath = Join-Path $desktop ($baseName + ".txt")
    $jsonPath = Join-Path $desktop ($baseName + ".json")

    $report = [ordered]@{
        CapturedAt = (Get-Date).ToString("o")
        PowerShell = $PSVersionTable.PSVersion.ToString()
        IsElevated = [bool]$script:WntdcIsAdmin
        OperatingSystem = [ordered]@{
            Caption = $osClean
            Version = $osInfo.Version
            Build = $osInfo.BuildNumber
            Architecture = $osInfo.OSArchitecture
            Uptime = $upStr
        }
        Hardware = [ordered]@{
            ComputerModel = $sysModelStr
            Motherboard = $moboStr
            BIOS = $biosVer
            Processor = $cpuName
            CpuTopology = $cpuSpec
            InstalledMemoryGB = $ramTotalGB
            MemorySpeedMHz = $ramSpd
            PrimaryGPU = $gpu0
            SecondaryGPU = $gpu1
            GPUDriver = $gpuDrv
            TotalPhysicalDiskGB = $totStoreGB
        }
        Network = [ordered]@{
            Adapter = $netDesc
            IPv4 = $ipv4
            Gateway = $gateway
            MAC = $mac
            DNS = $dns
        }
        Security = [ordered]@{
            SecureBoot = $sbEnabled
            VBS_HVCI = $vbsStr
            Defender = $avSigStr
        }
        Inventory = [ordered]@{
            ThirdPartyApplications = $thirdPartyApps.Count
            InstalledHotfixes = $qfeList.Count
        }
    }

    try {
        $reportLines = @(
            "WINDOWS NT DIAGNOSTIC CONSOLE v5.5 - SYSTEM AUDIT"
            "Captured: $($report.CapturedAt)"
            "PowerShell: $($report.PowerShell) | Elevated: $($report.IsElevated)"
            ""
            "OS: $osClean | Version: $($osInfo.Version) | Build: $($osInfo.BuildNumber) | $($osInfo.OSArchitecture)"
            "Uptime: $upStr"
            "System: $sysModelStr"
            "Motherboard: $moboStr"
            "BIOS: $biosVer"
            "CPU: $cpuName | $cpuSpec"
            "Installed RAM: $ramTotalGB GB | Memory speed (first DIMM): $ramSpd"
            "GPU: $gpu0 | Secondary: $gpu1 | Driver: $gpuDrv"
            "Physical disk total: $totStoreGB GB"
            "Network: $netDesc | IPv4: $ipv4 | Gateway: $gateway | DNS: $dns | MAC: $mac"
            "Secure Boot: $sbEnabled"
            "VBS/HVCI: $vbsStr"
            "Defender: $avSigStr"
            "Third-party binaries indexed: $($thirdPartyApps.Count)"
            "Installed QFE entries: $($qfeList.Count)"
        )
        [System.IO.File]::WriteAllLines($textPath, [string[]]$reportLines, [System.Text.UTF8Encoding]::new($false))
        $report | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $jsonPath -Encoding utf8NoBOM
        [Console]::WriteLine(($cGreen + "[OK] TXT report: " + $textPath + $cReset))
        [Console]::WriteLine(($cGreen + "[OK] JSON report: " + $jsonPath + $cReset))
    } catch {
        [Console]::WriteLine(($cRed + "[ERROR] Report export failed: " + $_.Exception.Message + $cReset))
    }
    WaitModuleReturn
}

function InvokeWindowsInternalsAudit {
    ShowModuleHeader "WINDOWS NT KERNEL & OS INTERNALS AUDIT";
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue;
    $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue;
    $cpuInfo = @(Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue);
    $boot = if ($os) { $os.LastBootUpTime } else { $null };
    $secureBoot = "Unavailable";
    try { $secureBoot = [string](Confirm-SecureBootUEFI -ErrorAction Stop) } catch { $secureBoot = "Unsupported / access denied / legacy boot" }
    $tpm = Get-Tpm -ErrorAction SilentlyContinue;
    $vbs = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction SilentlyContinue;
    $page = @(Get-CimInstance Win32_PageFileUsage -ErrorAction SilentlyContinue);
    $hotfix = Get-HotFix -ErrorAction SilentlyContinue | Sort-Object InstalledOn -Descending | Select-Object -First 8;
    [Console]::WriteLine("  OS caption          : $($os.Caption)");
    [Console]::WriteLine("  Version / build     : $($os.Version) / $($os.BuildNumber)");
    [Console]::WriteLine("  Architecture        : $($os.OSArchitecture)");
    [Console]::WriteLine("  Boot time           : $boot");
    [Console]::WriteLine("  Last boot uptime    : $((Get-Date) - $boot)");
    [Console]::WriteLine("  Firmware type       : $((Get-ComputerInfo -Property BiosFirmwareType -ErrorAction SilentlyContinue).BiosFirmwareType)");
    [Console]::WriteLine("  Secure Boot         : $secureBoot");
    [Console]::WriteLine("  TPM present/ready   : $($tpm.TpmPresent) / $($tpm.TpmReady)");
    [Console]::WriteLine("  VBS status          : $($vbs.VirtualizationBasedSecurityStatus)");
    [Console]::WriteLine("  Hypervisor present  : $($cs.HypervisorPresent)");
    [Console]::WriteLine("  Pagefile entries    : $($page.Count)");
    foreach ($p in @($page)) {
        [Console]::WriteLine("    $($p.Name) | allocated $($p.AllocatedBaseSize) MB | current $($p.CurrentUsage) MB | peak $($p.PeakUsage) MB");
    }
    [Console]::WriteLine("");
    [Console]::WriteLine("  Recent installed hotfixes:");
    foreach ($h in @($hotfix)) {
        [Console]::WriteLine("    $($h.HotFixID) | $($h.InstalledOn) | $($h.Description)");
    }
    WaitModuleReturn;
}

function InvokeHardwareInventory {
    ShowModuleHeader "HARDWARE & DEVICE INVENTORY";
    $items = @(
        @{ Label = "CPU"; Data = @(Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue) },
        @{ Label = "GPU"; Data = @(Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue) },
        @{ Label = "Physical RAM"; Data = @(Get-CimInstance Win32_PhysicalMemory -ErrorAction SilentlyContinue) },
        @{ Label = "Physical disks"; Data = @(Get-CimInstance Win32_DiskDrive -ErrorAction SilentlyContinue) },
        @{ Label = "Network adapters"; Data = @(Get-CimInstance Win32_NetworkAdapter -Filter "PhysicalAdapter=True" -ErrorAction SilentlyContinue) }
    );
    foreach ($group in $items) {
        [Console]::WriteLine("");
        [Console]::WriteLine("  [$($group.Label)]");
        foreach ($d in @($group.Data)) {
            switch ($group.Label) {
                "CPU" { [Console]::WriteLine("    $($d.Name) | cores $($d.NumberOfCores) | threads $($d.NumberOfLogicalProcessors) | base MHz $($d.MaxClockSpeed)") }
                "GPU" { [Console]::WriteLine("    $($d.Name) | driver $($d.DriverVersion) | resolution $($d.CurrentHorizontalResolution)x$($d.CurrentVerticalResolution)") }
                "Physical RAM" { [Console]::WriteLine("    $([math]::Round($d.Capacity / 1GB,2)) GB | $($d.Speed) MT/s | $($d.Manufacturer) | part $($d.PartNumber)") }
                "Physical disks" { [Console]::WriteLine("    $($d.Model) | $([math]::Round($d.Size / 1GB,1)) GB | interface $($d.InterfaceType) | status $($d.Status)") }
                "Network adapters" { [Console]::WriteLine("    $($d.Name) | MAC $($d.MACAddress) | speed $($d.Speed) | status $($d.NetConnectionStatus)") }
            }
        }
    }
    WaitModuleReturn;
}


function InvokeEtwTraceControl {
    ShowModuleHeader "ETW / WINDOWS PERFORMANCE RECORDER CONTROL";
    $wpr = Get-Command wpr.exe -ErrorAction SilentlyContinue;
    $logman = Get-Command logman.exe -ErrorAction SilentlyContinue;

    if ($wpr) {
        $status = (& $wpr.Source -status 2>&1 | Out-String -Width 200).Trim();
        [Console]::WriteLine("  [WPR STATUS]");
        if ([string]::IsNullOrWhiteSpace($status)) { [Console]::WriteLine("  No status text returned.") }
        else { foreach ($line in ($status -split "`r?`n" | Select-Object -First 12)) { [Console]::WriteLine("  $line") } }
    } else {
        [Console]::WriteLine("  WPR.exe not found. Install Windows Performance Toolkit to record ETW traces.");
    }

    if ($logman) {
        [Console]::WriteLine("");
        [Console]::WriteLine("  [ACTIVE ETW LOGGER SESSIONS]");
        $sessions = & $logman.Source query -ets 2>&1;
        foreach ($line in ($sessions | Select-Object -First 24)) { [Console]::WriteLine("  $line") }
    } else {
        [Console]::WriteLine("  logman.exe not found; ETW session inventory unavailable.");
    }

    [Console]::WriteLine("");
    [Console]::WriteLine("  Capture control (requires Administrator and Windows Performance Recorder):");
    [Console]::WriteLine("  ETL traces may contain process, file and network metadata; review before sharing.");
    [Console]::WriteLine("    START - starts the built-in GeneralProfile in file mode.");
    [Console]::WriteLine("    STOP  - stops only a trace started by this console instance.");
    [Console]::WriteLine("  Traces can grow quickly. Reproduce the issue briefly, then stop the trace.");
    $choice = Read-Host "Enter START, STOP, or press Enter to return";

    if ($choice -ceq "START") {
        if (-not $wpr) {
            [Console]::WriteLine("  [ERROR] WPR.exe is unavailable.");
        } elseif ($script:WntdcWprStarted) {
            [Console]::WriteLine("  [INFO] This console already owns an active WPR trace.");
            [Console]::WriteLine("  Output target: $script:WntdcWprTracePath");
        } else {
            $statusNow = (& $wpr.Source -status 2>&1 | Out-String -Width 200);
            if ($statusNow -match '(?i)recording is in progress|currently recording|recording is already in progress') {
                [Console]::WriteLine("  [BLOCKED] Another WPR recording appears to be active. It will not be stopped or modified.");
            } else {
                $desktop = [Environment]::GetFolderPath("Desktop");
                if ([string]::IsNullOrWhiteSpace($desktop) -or -not (Test-Path -LiteralPath $desktop)) {
                    $desktop = [Environment]::GetFolderPath("MyDocuments");
                }
                $stamp = Get-Date -Format "yyyyMMdd_HHmmss";
                $target = Join-Path $desktop ("WNTDC_ETW_" + $stamp + ".etl");
                $startOutput = & $wpr.Source -start GeneralProfile -filemode 2>&1;
                if ($LASTEXITCODE -eq 0) {
                    $script:WntdcWprStarted = $true;
                    $script:WntdcWprTracePath = $target;
                    [Console]::WriteLine("  [OK] ETW trace started. Stop it from this console using STOP.");
                    [Console]::WriteLine("  Planned output: $target");
                } else {
                    [Console]::WriteLine("  [ERROR] WPR could not start the trace:");
                    foreach ($line in ($startOutput | Select-Object -First 8)) { [Console]::WriteLine("    $line") }
                }
            }
        }
    } elseif ($choice -ceq "STOP") {
        if (-not $script:WntdcWprStarted -or [string]::IsNullOrWhiteSpace($script:WntdcWprTracePath)) {
            [Console]::WriteLine("  [BLOCKED] This console does not own an active trace; it will not stop another tool's session.");
        } elseif (-not $wpr) {
            [Console]::WriteLine("  [ERROR] WPR.exe is no longer available.");
        } else {
            $target = $script:WntdcWprTracePath;
            $stopOutput = & $wpr.Source -stop $target "Windows NT Diagnostic Console diagnostic capture" 2>&1;
            if ($LASTEXITCODE -eq 0) {
                $script:WntdcWprStarted = $false;
                $script:WntdcWprTracePath = $null;
                [Console]::WriteLine("  [OK] ETW trace saved: $target");
            } else {
                [Console]::WriteLine("  [ERROR] WPR could not stop/save the trace:");
                foreach ($line in ($stopOutput | Select-Object -First 10)) { [Console]::WriteLine("    $line") }
            }
        }
    }
    WaitModuleReturn;
}

function InvokeCrashDumpAudit {
    ShowModuleHeader "CRASH DUMP / BUGCHECK FORENSICS";
    $dumpFiles = [System.Collections.Generic.List[System.IO.FileInfo]]::new();
    $seenDumpPaths = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase);
    $candidateDirs = @(
        (Join-Path $env:SystemRoot "Minidump"),
        (Join-Path $env:LOCALAPPDATA "CrashDumps")
    );
    $configuredDumpDir = (Get-CimInstance -ClassName Win32_OSRecoveryConfiguration -ErrorAction SilentlyContinue |
        Select-Object -First 1).MiniDumpDirectory;
    if (-not [string]::IsNullOrWhiteSpace([string]$configuredDumpDir)) {
        $candidateDirs += [Environment]::ExpandEnvironmentVariables([string]$configuredDumpDir);
    }
    foreach ($dir in $candidateDirs) {
        if (Test-Path -LiteralPath $dir) {
            Get-ChildItem -LiteralPath $dir -File -Filter "*.dmp" -ErrorAction SilentlyContinue |
                Sort-Object LastWriteTime -Descending | Select-Object -First 12 |
                ForEach-Object {
                    $fullDumpPath = [System.IO.Path]::GetFullPath($_.FullName);
                    if ($seenDumpPaths.Add($fullDumpPath)) { $dumpFiles.Add($_) }
                }
        }
    }
    $memoryDump = Join-Path $env:SystemRoot "MEMORY.DMP";
    if (Test-Path -LiteralPath $memoryDump) {
        try {
            $memoryDumpItem = Get-Item -LiteralPath $memoryDump -ErrorAction Stop;
            if ($seenDumpPaths.Add([System.IO.Path]::GetFullPath($memoryDumpItem.FullName))) {
                $dumpFiles.Add($memoryDumpItem);
            }
        } catch {}
    }

    $recovery = Get-CimInstance -ClassName Win32_OSRecoveryConfiguration -ErrorAction SilentlyContinue |
        Select-Object -First 1;
    $crashCfg = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl" -ErrorAction SilentlyContinue;

    [Console]::WriteLine("  Crash dump configuration:");
    [Console]::WriteLine("    DebugInfoType       : $($recovery.DebugInfoType) (0=none, 1=complete, 2=kernel, 3=small, 7=automatic on supported Windows)");
    [Console]::WriteLine("    MiniDumpDirectory   : $($recovery.MiniDumpDirectory)");
    [Console]::WriteLine("    AutoReboot          : $($recovery.AutoReboot)");
    [Console]::WriteLine("    DedicatedDumpFile   : $($crashCfg.DedicatedDumpFile)");
    [Console]::WriteLine("    Crash dump file count: $($dumpFiles.Count)");
    [Console]::WriteLine("");

    foreach ($file in ($dumpFiles | Sort-Object LastWriteTime -Descending | Select-Object -First 20)) {
        $kind = "Unknown dump format / full dump signature not decoded";
        $streams = "N/A";
        $dumpTime = "N/A";
        $fs = $null;
        try {
            $fs = [System.IO.File]::Open($file.FullName, [System.IO.FileMode]::Open,
                [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite);
            if ($fs.Length -ge 32) {
                $buffer = New-Object byte[] 32;
                $readCount = $fs.Read($buffer, 0, 32);
                if ($readCount -eq 32) {
                    $signature = [System.Text.Encoding]::ASCII.GetString($buffer, 0, 4)
                    $signature8 = [System.Text.Encoding]::ASCII.GetString($buffer, 0, 8)
                    $secondarySignature = [System.Text.Encoding]::ASCII.GetString($buffer, 4, 4)
                    if ($signature -eq "MDMP") {
                        $kind = "Windows MINIDUMP header (MDMP)";
                        $streams = [BitConverter]::ToUInt32($buffer, 8);
                        $unixStamp = [BitConverter]::ToUInt32($buffer, 20);
                        if ($unixStamp -gt 0) {
                            $dumpTime = [DateTimeOffset]::FromUnixTimeSeconds([int64]$unixStamp).LocalDateTime.ToString("yyyy-MM-dd HH:mm:ss");
                        }
                    } elseif ($signature8 -eq "PAGEDU64") {
                        $kind = "Windows 64-bit kernel/complete crash dump (PAGEDU64)"
                    } elseif ($signature -eq "PAGE" -and $secondarySignature -eq "DUMP") {
                        $kind = "Windows kernel/complete crash dump (PAGE+DUMP signature)"
                    }
                }
            }
        } catch {
            $kind = "Could not read header: $($_.Exception.Message)";
        } finally {
            if ($fs) { $fs.Dispose() }
        }
        [Console]::WriteLine("  $($file.Name)");
        [Console]::WriteLine("    Size: $([math]::Round($file.Length / 1MB, 2)) MB | Modified: $($file.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))");
        [Console]::WriteLine("    Type: $kind | Streams: $streams | Dump timestamp: $dumpTime");
    }

    if ($dumpFiles.Count -eq 0) {
        [Console]::WriteLine("  No dump files were found in the standard Windows and per-user crash-dump folders.");
    }

    [Console]::WriteLine("");
    [Console]::WriteLine("  Recent Windows bugcheck / unexpected shutdown events:");
    $since = (Get-Date).AddDays(-30);
    $events = @(Get-WinEvent -FilterHashtable @{ LogName = "System"; Id = 41, 1001, 6008; StartTime = $since } -MaxEvents 15 -ErrorAction SilentlyContinue);
    if ($events.Count -eq 0) {
        [Console]::WriteLine("    No matching System events in the last 30 days (or log access unavailable).");
    } else {
        foreach ($ev in $events) {
            $message = ([string]$ev.Message -replace '\s+', ' ').Trim();
            if ($message.Length -gt 170) { $message = $message.Substring(0, 167) + "..." }
            [Console]::WriteLine("    $($ev.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')) | ID $($ev.Id) | $($ev.ProviderName) | $message");
        }
    }

    $debugger = Get-Command -Name @("windbg.exe", "windbgx.exe") -ErrorAction SilentlyContinue | Select-Object -First 1;
    if ($debugger -and $dumpFiles.Count -gt 0) {
        $latest = $dumpFiles | Sort-Object LastWriteTime -Descending | Select-Object -First 1;
        [Console]::WriteLine("");
        [Console]::WriteLine("  Debugger detected: $($debugger.Source)");
        $open = Read-Host "Type OPEN to open the newest dump in WinDbg";
        if ($open -ceq "OPEN") {
            try { Start-Process -FilePath $debugger.Source -ArgumentList @("-z", $latest.FullName) }
            catch { [Console]::WriteLine("  [ERROR] $($_.Exception.Message)") }
        }
    } else {
        [Console]::WriteLine("");
        [Console]::WriteLine("  WinDbg was not found on PATH. Symbolic !analyze -v analysis requires WinDbg and Microsoft symbols.");
    }
    WaitModuleReturn;
}

function InvokeDriverIntegrityAudit {
    ShowModuleHeader "PNP DRIVER SIGNATURE & DEVICE INTEGRITY AUDIT";
    $drivers = @(Get-CimInstance -ClassName Win32_PnPSignedDriver -ErrorAction SilentlyContinue);
    $unsigned = @($drivers | Where-Object { $_.IsSigned -eq $false });
    $signed = @($drivers | Where-Object { $_.IsSigned -eq $true });
    $unknown = @($drivers | Where-Object { $null -eq $_.IsSigned });
    $faults = @(Get-CimInstance -ClassName Win32_PnPEntity -Filter "ConfigManagerErrorCode != 0" -ErrorAction SilentlyContinue);

    [Console]::WriteLine("  PnP driver packages reported : $($drivers.Count)");
    [Console]::WriteLine("  Signed packages              : $($signed.Count)");
    [Console]::WriteLine("  Not reported as signed       : $($unsigned.Count)");
    [Console]::WriteLine("  Signature state unavailable  : $($unknown.Count)");
    [Console]::WriteLine("  PnP devices with error code  : $($faults.Count)");
    [Console]::WriteLine("");
    [Console]::WriteLine("  Devices with configuration errors:");
    foreach ($device in ($faults | Select-Object -First 18)) {
        [Console]::WriteLine("    Code $($device.ConfigManagerErrorCode) | $($device.Name) | $($device.DeviceID)");
    }
    [Console]::WriteLine("");
    [Console]::WriteLine("  Driver packages not reported as signed (not automatically malicious):");
    foreach ($driver in ($unsigned | Select-Object -First 18)) {
        [Console]::WriteLine("    $($driver.DeviceName) | Provider: $($driver.DriverProviderName) | Version: $($driver.DriverVersion) | INF: $($driver.InfName)");
    }
    [Console]::WriteLine("");
    [Console]::WriteLine("  Recent PnP driver inventory:");
    foreach ($driver in ($drivers | Sort-Object DeviceName | Select-Object -First 12)) {
        $signedText = if ($driver.IsSigned) { "Signed" } elseif ($driver.IsSigned -eq $false) { "Not signed" } else { "Unknown" };
        [Console]::WriteLine("    $($driver.DeviceName) | $($driver.DriverProviderName) | $($driver.DriverVersion) | $signedText");
    }
    [Console]::WriteLine("");
    [Console]::WriteLine("  Scope: Win32_PnPSignedDriver covers PnP driver packages, not every kernel module.");
    [Console]::WriteLine("  Catalog-signing and policy details may need PnPUtil / Code Integrity event analysis.");
    WaitModuleReturn;
}

function InvokePerformanceCounterSampler {
    ShowModuleHeader "PDH / WINDOWS PERFORMANCE COUNTER SAMPLER";
    $counterPaths = @(
        '\Processor(_Total)\% Processor Time',
        '\Memory\Available MBytes',
        '\Memory\Pages/sec',
        '\System\Context Switches/sec',
        '\PhysicalDisk(_Total)\Avg. Disk sec/Transfer'
    );
    [Console]::WriteLine("  Sampling five 1-second intervals. Avoid launching heavy workloads during the sample.");
    try {
        $sampleSet = Get-Counter -Counter $counterPaths -SampleInterval 1 -MaxSamples 5 -ErrorAction Stop;
        $allSamples = @($sampleSet | ForEach-Object { $_.CounterSamples } | Where-Object { $_ });
        $groups = $allSamples | Group-Object -Property Path;
        foreach ($group in $groups) {
            $values = @($group.Group | ForEach-Object { [double]$_.CookedValue });
            if ($values.Count -gt 0) {
                $average = ($values | Measure-Object -Average).Average;
                $maximum = ($values | Measure-Object -Maximum).Maximum;
                $label = $group.Name;
                if ($label -match '(?i)% Processor Time') {
                    [Console]::WriteLine("  CPU total utilization      : $([math]::Round($average,1))% avg | $([math]::Round($maximum,1))% peak");
                } elseif ($label -match '(?i)Available MBytes') {
                    [Console]::WriteLine("  Available physical memory  : $([math]::Round($average,0)) MB avg | $([math]::Round($maximum,0)) MB peak");
                } elseif ($label -match '(?i)Pages/sec') {
                    [Console]::WriteLine("  Memory pages/sec           : $([math]::Round($average,1)) avg | $([math]::Round($maximum,1)) peak");
                } elseif ($label -match '(?i)Context Switches/sec') {
                    [Console]::WriteLine("  Context switches/sec       : $([math]::Round($average,0)) avg | $([math]::Round($maximum,0)) peak");
                } elseif ($label -match '(?i)Avg. Disk sec/Transfer') {
                    [Console]::WriteLine("  Disk transfer latency      : $([math]::Round($average * 1000,2)) ms avg | $([math]::Round($maximum * 1000,2)) ms peak");
                }
            }
        }
        [Console]::WriteLine("");
        [Console]::WriteLine("  Samples collected: $($allSamples.Count)");
    } catch {
        [Console]::WriteLine("  [COUNTER ERROR] $($_.Exception.Message)");
        [Console]::WriteLine("  Counter names may be localized, disabled, or unavailable on this Windows installation.");
    }
    [Console]::WriteLine("");
    [Console]::WriteLine("  These are short PDH samples, not a benchmark or a latency guarantee.");
    WaitModuleReturn;
}

function InvokeSystemReliabilityAudit {
    ShowModuleHeader "WINDOWS APPLICATION & SYSTEM RELIABILITY AUDIT";
    $since = (Get-Date).AddDays(-7);
    $appEvents = @(Get-WinEvent -FilterHashtable @{ LogName = "Application"; Id = 1000, 1001, 1002; StartTime = $since } -ErrorAction SilentlyContinue);
    $systemEvents = @(Get-WinEvent -FilterHashtable @{ LogName = "System"; Id = 41, 6008, 1001, 7031, 7034; StartTime = $since } -ErrorAction SilentlyContinue);

    [Console]::WriteLine("  Time window: $($since.ToString('yyyy-MM-dd HH:mm')) to now");
    [Console]::WriteLine("  Application events (crash / WER / hang): $($appEvents.Count)");
    [Console]::WriteLine("  System events (bugcheck / shutdown / service termination): $($systemEvents.Count)");
    [Console]::WriteLine("");
    [Console]::WriteLine("  [LATEST APPLICATION EVENTS]");
    foreach ($ev in ($appEvents | Sort-Object TimeCreated -Descending | Select-Object -First 12)) {
        $msg = ([string]$ev.Message -replace '\s+', ' ').Trim();
        if ($msg.Length -gt 150) { $msg = $msg.Substring(0, 147) + "..." }
        [Console]::WriteLine("    $($ev.TimeCreated.ToString('MM-dd HH:mm:ss')) | ID $($ev.Id) | $($ev.ProviderName) | $msg");
    }
    [Console]::WriteLine("");
    [Console]::WriteLine("  [LATEST SYSTEM EVENTS]");
    foreach ($ev in ($systemEvents | Sort-Object TimeCreated -Descending | Select-Object -First 12)) {
        $msg = ([string]$ev.Message -replace '\s+', ' ').Trim();
        if ($msg.Length -gt 150) { $msg = $msg.Substring(0, 147) + "..." }
        [Console]::WriteLine("    $($ev.TimeCreated.ToString('MM-dd HH:mm:ss')) | ID $($ev.Id) | $($ev.ProviderName) | $msg");
    }
    if (($appEvents.Count + $systemEvents.Count) -eq 0) {
        [Console]::WriteLine("  No matching events were returned, or event-log access was unavailable.");
    }
    WaitModuleReturn;
}

function InvokeWifiDiagnostics {
    ShowModuleHeader "WI-FI / WLAN RADIO & DRIVER DIAGNOSTICS";
    $netsh = Get-Command netsh.exe -ErrorAction SilentlyContinue;
    if (-not $netsh) {
        [Console]::WriteLine("  netsh.exe is unavailable on this Windows installation.");
        WaitModuleReturn; return
    }

    [Console]::WriteLine("  [ WLAN INTERFACES ]");
    $interfaces = & $netsh.Source wlan show interfaces 2>&1;
    if ($interfaces) { foreach ($line in ($interfaces | Select-Object -First 35)) { [Console]::WriteLine("  $line") } }
    else { [Console]::WriteLine("  No WLAN interface information returned.") }

    [Console]::WriteLine("");
    [Console]::WriteLine("  [ WLAN DRIVER CAPABILITIES ]");
    $drivers = & $netsh.Source wlan show drivers 2>&1;
    if ($drivers) { foreach ($line in ($drivers | Select-Object -First 35)) { [Console]::WriteLine("  $line") } }
    else { [Console]::WriteLine("  WLAN driver information unavailable.") }

    [Console]::WriteLine("");
    [Console]::WriteLine("  [ PHYSICAL NETWORK ADAPTERS ]");
    $wireless = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue |
        Where-Object { $_.InterfaceDescription -match '(?i)wireless|wi-?fi|802\.11|wlan' -or $_.NdisPhysicalMedium -eq 9 });
    if ($wireless.Count -eq 0) {
        [Console]::WriteLine("  No physical wireless adapter was identified by the current driver metadata.");
    } else {
        foreach ($adapter in $wireless) {
            [Console]::WriteLine("  $($adapter.Name) | $($adapter.Status) | $($adapter.LinkSpeed) | MAC $($adapter.MacAddress)");
            [Console]::WriteLine("    $($adapter.InterfaceDescription)");
        }
    }
    [Console]::WriteLine("");
    [Console]::WriteLine("  Signal/channel/radio values are reported by the WLAN driver and may be unavailable.");
    WaitModuleReturn;
}

function InvokeCpuTopologyAudit {
    ShowModuleHeader "CPU TOPOLOGY, PER-LOGICAL-PROCESSOR LOAD & FREQUENCY";
    $processors = @(Get-CimInstance -ClassName Win32_Processor -ErrorAction SilentlyContinue);
    if ($processors.Count -eq 0) {
        [Console]::WriteLine("  CPU information unavailable.");
        WaitModuleReturn; return
    }
    foreach ($processor in $processors) {
        [Console]::WriteLine("  CPU: $($processor.Name)");
        [Console]::WriteLine("    Socket: $($processor.SocketDesignation) | Cores: $($processor.NumberOfCores) | Logical: $($processor.NumberOfLogicalProcessors)");
        [Console]::WriteLine("    Base clock: $($processor.MaxClockSpeed) MHz | L2: $($processor.L2CacheSize) KB | L3: $($processor.L3CacheSize) KB");
        [Console]::WriteLine("    Virtualization firmware enabled: $($processor.VirtualizationFirmwareEnabled)");
    }

    [Console]::WriteLine("");
    [Console]::WriteLine("  [ PER-LOGICAL-PROCESSOR COUNTERS ]");
    try {
        $counters = @(Get-CimInstance -ClassName Win32_PerfFormattedData_Counters_ProcessorInformation -ErrorAction Stop |
            Where-Object { [string]$_.Name -match '^\d+,\d+$' } |
            Sort-Object -Property @{ Expression = { [int](($_.Name -split ',')[0]) } }, @{ Expression = { [int](($_.Name -split ',')[1]) } });
        foreach ($counter in ($counters | Select-Object -First 64)) {
            $load = if ($null -ne $counter.PercentProcessorTime) { [math]::Round([double]$counter.PercentProcessorTime,1) } else { "N/A" };
            $freq = if ($counter.ProcessorFrequency) { "$($counter.ProcessorFrequency) MHz" } else { "N/A" };
            [Console]::WriteLine(("  CPU {0,-7} load {1,6}% | reported frequency {2}" -f $counter.Name, $load, $freq));
        }
        if ($counters.Count -eq 0) { [Console]::WriteLine("  Per-core performance counters were not returned."); }
    } catch {
        [Console]::WriteLine("  Counter query failed: $($_.Exception.Message)");
    }
    [Console]::WriteLine("");
    [Console]::WriteLine("  Note: processor numbering and reported frequency depend on firmware and Windows counter providers.");
    WaitModuleReturn;
}

function InvokeEnergyDiagnostics {
    ShowModuleHeader "POWER REQUESTS, BATTERY REPORT & ENERGY DIAGNOSTICS";
    $powercfg = Get-Command powercfg.exe -ErrorAction SilentlyContinue;
    if (-not $powercfg) {
        [Console]::WriteLine("  powercfg.exe is unavailable.");
        WaitModuleReturn; return
    }

    [Console]::WriteLine("  [ ACTIVE POWER REQUESTS ]");
    $requests = & $powercfg.Source /requests 2>&1;
    foreach ($line in ($requests | Select-Object -First 60)) { [Console]::WriteLine("  $line") }

    $batteries = @(Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue);
    [Console]::WriteLine("");
    if ($batteries.Count -eq 0) {
        [Console]::WriteLine("  Battery device not reported. Battery report may not be meaningful on this system.");
    } else {
        foreach ($battery in $batteries) {
            $batteryStatusText = switch ([int]$battery.BatteryStatus) {
                1  { "Discharging" }
                2  { "AC connected (not discharging; may not be charging)" }
                3  { "Fully charged" }
                4  { "Low" }
                5  { "Critical" }
                6  { "Charging" }
                7  { "Charging (high)" }
                8  { "Charging (low)" }
                9  { "Charging (critical)" }
                10 { "Undefined" }
                11 { "Partially charged" }
                default { "Status $($battery.BatteryStatus)" }
            }
            [Console]::WriteLine("  Battery: $($battery.Name) | charge $($battery.EstimatedChargeRemaining)% | $batteryStatusText");
        }
    }

    $choice = Read-Host "Type REPORT to generate an HTML battery report on Desktop, or press Enter to return";
    if ($choice -ceq "REPORT") {
        $desktop = [Environment]::GetFolderPath("Desktop");
        if ([string]::IsNullOrWhiteSpace($desktop) -or -not (Test-Path -LiteralPath $desktop -PathType Container)) {
            $desktop = [Environment]::GetFolderPath("MyDocuments");
        }
        if ([string]::IsNullOrWhiteSpace($desktop) -or -not (Test-Path -LiteralPath $desktop -PathType Container)) {
            $desktop = $env:USERPROFILE;
        }
        if ([string]::IsNullOrWhiteSpace($desktop) -or -not (Test-Path -LiteralPath $desktop -PathType Container)) {
            [Console]::WriteLine("  [ERROR] No valid output directory was found.");
        } else {
            $reportPath = Join-Path $desktop ("WNTDC_BatteryReport_" + (Get-Date -Format "yyyyMMdd_HHmmss") + ".html");
            $output = & $powercfg.Source /batteryreport /output $reportPath 2>&1;
            if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $reportPath -PathType Leaf)) {
                [Console]::WriteLine("  [OK] Battery report created: $reportPath");
            } else {
                [Console]::WriteLine("  [ERROR] Battery report could not be generated.");
                foreach ($line in ($output | Select-Object -First 8)) { [Console]::WriteLine("  $line") }
            }
        }
    }
    WaitModuleReturn;
}

function InvokeCodeIntegrityAudit {
    ShowModuleHeader "WINDOWS CODE INTEGRITY & DRIVER BLOCK EVENT AUDIT";
    $logName = "Microsoft-Windows-CodeIntegrity/Operational";
    try {
        $log = Get-WinEvent -ListLog $logName -ErrorAction Stop;
        [Console]::WriteLine("  Log: $($log.LogName) | Enabled: $($log.IsEnabled) | Records: $($log.RecordCount)");
        if (-not $log.IsEnabled) {
            [Console]::WriteLine("  The Code Integrity operational log is disabled; this module will not enable it.");
            WaitModuleReturn; return
        }
        $events = @(Get-WinEvent -FilterHashtable @{ LogName = $logName; StartTime = (Get-Date).AddDays(-14) } -MaxEvents 30 -ErrorAction Stop);
        if ($events.Count -eq 0) {
            [Console]::WriteLine("  No Code Integrity events were returned for the last 14 days.");
        } else {
            foreach ($event in ($events | Sort-Object TimeCreated -Descending | Select-Object -First 25)) {
                $message = ([string]$event.Message -replace '\s+',' ').Trim();
                if ($message.Length -gt 190) { $message = $message.Substring(0,187) + "..." }
                [Console]::WriteLine("  $($event.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')) | ID $($event.Id) | $message");
            }
        }
    } catch {
        [Console]::WriteLine("  Code Integrity log unavailable: $($_.Exception.Message)");
    }
    [Console]::WriteLine("");
    [Console]::WriteLine("  A logged block/warning requires investigation; it is not by itself proof of malware.");
    WaitModuleReturn;
}

function InvokeSystemIntegrityVerify {
    ShowModuleHeader "WINDOWS COMPONENT STORE & SYSTEM FILE VERIFICATION";
    if (-not $script:WntdcIsAdmin) {
        [Console]::WriteLine("  [BLOCKED] Run this verification module from an elevated PowerShell window.");
        WaitModuleReturn; return
    }
    [Console]::WriteLine("  This module uses verification-only commands; it does not request repair operations.");
    [Console]::WriteLine("  DISM CheckHealth checks for previously detected component-store corruption.");
    [Console]::WriteLine("  SFC /verifyonly verifies protected files without attempting repairs.");
    $confirm = Read-Host "Type VERIFY to run DISM CheckHealth and SFC verifyonly";
    if ($confirm -cne "VERIFY") {
        [Console]::WriteLine("  [CANCELLED] No integrity scan was started.");
        WaitModuleReturn; return
    }

    [Console]::WriteLine("");
    [Console]::WriteLine("  [1/2] DISM /Online /Cleanup-Image /CheckHealth");
    try {
        & dism.exe /Online /Cleanup-Image /CheckHealth
        [Console]::WriteLine("  DISM exit code: $LASTEXITCODE");
    } catch {
        [Console]::WriteLine("  DISM execution error: $($_.Exception.Message)");
    }

    [Console]::WriteLine("");
    [Console]::WriteLine("  [2/2] SFC /verifyonly");
    [Console]::WriteLine("  SFC can take several minutes. Do not close the terminal while it is running.");
    try {
        & sfc.exe /verifyonly
        [Console]::WriteLine("  SFC exit code: $LASTEXITCODE");
    } catch {
        [Console]::WriteLine("  SFC execution error: $($_.Exception.Message)");
    }
    WaitModuleReturn;
}

function InvokeInterruptDpcSampler {
    ShowModuleHeader "DPC, ISR & PROCESSOR QUEUE PERFORMANCE COUNTERS";
    [Console]::WriteLine("  Sampling for 5 seconds. Counter paths may be localized on non-English Windows.");
    $paths = @(
        '\Processor(_Total)\% Interrupt Time',
        '\Processor(_Total)\% DPC Time',
        '\Processor(_Total)\% Privileged Time',
        '\System\Processor Queue Length',
        '\System\Context Switches/sec'
    );
    try {
        $samples = Get-Counter -Counter $paths -SampleInterval 1 -MaxSamples 5 -ErrorAction Stop;
        $all = @($samples | ForEach-Object { $_.CounterSamples } | Where-Object { $_ });
        foreach ($group in ($all | Group-Object Path)) {
            $values = @($group.Group | ForEach-Object { [double]$_.CookedValue });
            if ($values.Count -eq 0) { continue }
            $avg = ($values | Measure-Object -Average).Average;
            $peak = ($values | Measure-Object -Maximum).Maximum;
            $name = $group.Name
            $unit = if ($name -match 'Time|Privileged') { '%' } elseif ($name -match 'Queue Length') { ' queued threads' } else { '/sec' }
            [Console]::WriteLine("  $name");
            [Console]::WriteLine("    Average: $([math]::Round($avg,2))$unit | Peak: $([math]::Round($peak,2))$unit");
        }
        [Console]::WriteLine("");
        [Console]::WriteLine("  Short samples are diagnostic hints, not proof of DPC latency spikes.");
        [Console]::WriteLine("  For per-driver DPC/ISR attribution, record ETW and inspect it in Windows Performance Analyzer.");
    } catch {
        [Console]::WriteLine("  [COUNTER ERROR] $($_.Exception.Message)");
        [Console]::WriteLine("  The counter set may be disabled or localized on this Windows installation.");
    }
    WaitModuleReturn;
}


function InvokeDiagnosticToolInventory {
    ShowModuleHeader "WINDOWS DIAGNOSTIC TOOLCHAIN INVENTORY";
    $toolNames = @(
        "wpr.exe", "wpa.exe", "xperf.exe", "windbg.exe", "windbgx.exe",
        "dxdiag.exe", "logman.exe", "tracerpt.exe", "wevtutil.exe",
        "pnputil.exe", "powercfg.exe", "perfmon.exe", "dism.exe", "sfc.exe"
    );
    foreach ($name in $toolNames) {
        $tool = Get-Command -Name $name -ErrorAction SilentlyContinue | Select-Object -First 1;
        if ($tool) {
            [Console]::WriteLine("  [FOUND] $($name.PadRight(18)) $($tool.Source)");
        } else {
            [Console]::WriteLine("  [----]  $($name)");
        }
    }
    [Console]::WriteLine("");
    [Console]::WriteLine("  Recommended external component for ETW analysis: Windows Performance Analyzer (WPA).");
    [Console]::WriteLine("  Recommended external component for dump analysis: WinDbg with Microsoft symbol access.");
    [Console]::WriteLine("  Missing tools do not imply a Windows fault; some are optional SDK components.");
    WaitModuleReturn;
}

try {
try { [System.Console]::CursorVisible = $false; } catch {};

# ==============================================================================
# INITIALIZE HARDWARE TOPOLOGY & STATIC KERNEL INVENTORY
# ==============================================================================
$thirdPartyApps = DiscoverThirdPartyApps;
$currentPage    = 0;

$osInfo       = Get-CimInstance -ClassName:("Win32_OperatingSystem") -ErrorAction:("SilentlyContinue");
$compSys      = Get-CimInstance -ClassName:("Win32_ComputerSystem") -ErrorAction:("SilentlyContinue");
$board        = Get-CimInstance -ClassName:("Win32_BaseBoard") -ErrorAction:("SilentlyContinue");
$bios         = Get-CimInstance -ClassName:("Win32_BIOS") -ErrorAction:("SilentlyContinue");
$cpus         = @(Get-CimInstance -ClassName:("Win32_Processor") -ErrorAction:("SilentlyContinue"));
$cpu          = $cpus[0];
$caches       = @(Get-CimInstance -ClassName:("Win32_CacheMemory") -ErrorAction:("SilentlyContinue"));
$ramArr       = @(Get-CimInstance -ClassName:("Win32_PhysicalMemory") -ErrorAction:("SilentlyContinue"));
$ramSlotsArr  = @(Get-CimInstance -ClassName:("Win32_PhysicalMemoryArray") -ErrorAction:("SilentlyContinue"));
$ramSlots     = $ramSlotsArr[0];
$netAdapters  = @(Get-CimInstance -ClassName "Win32_NetworkAdapterConfiguration" -Filter "IPEnabled=True" -ErrorAction SilentlyContinue);
$preferredIfIndex = Get-WntdcDefaultInterfaceIndex
$netActive = if ($null -ne $preferredIfIndex) {
    $netAdapters | Where-Object { [int]$_.InterfaceIndex -eq [int]$preferredIfIndex } | Select-Object -First 1
} else {
    $netAdapters | Sort-Object -Property @{ Expression = { if ($_.DefaultIPGateway) { 0 } else { 1 } } }, @{ Expression = { $_.IPConnectionMetric } } | Select-Object -First 1
};
$netHwList    = @(Get-CimInstance -ClassName "Win32_NetworkAdapter" -Filter "NetConnectionStatus=2" -ErrorAction SilentlyContinue);
$netSpeed     = if ($netActive) {
    $netHwList | Where-Object { $_.InterfaceIndex -eq $netActive.InterfaceIndex } | Select-Object -First 1
} else { $null };
$gpus         = @(Get-CimInstance -ClassName:("Win32_VideoController") -ErrorAction:("SilentlyContinue"));
$drives       = @(Get-CimInstance -ClassName:("Win32_DiskDrive") -ErrorAction:("SilentlyContinue"));
$sysProdArr   = @(Get-CimInstance -ClassName:("Win32_ComputerSystemProduct") -ErrorAction:("SilentlyContinue"));
$sysProduct   = $sysProdArr[0];
$pageFiles    = @(Get-CimInstance -ClassName:("Win32_PageFileUsage") -ErrorAction:("SilentlyContinue"));
$qfeList      = @(Get-CimInstance -ClassName:("Win32_QuickFixEngineering") -ErrorAction SilentlyContinue |
    Sort-Object -Property InstalledOn -Descending);
$dgInfo       = Get-CimInstance -Namespace:("root/Microsoft/Windows/DeviceGuard") -ClassName:("Win32_DeviceGuard") -ErrorAction:("SilentlyContinue");
$mpInfo       = Get-MpComputerStatus -ErrorAction:("SilentlyContinue");


$secRole   = if ($script:WntdcIsAdmin) { "ADMINISTRATOR (Elevated)" } else { "STANDARD USER" };

$sbEnabled = try {
    if (Confirm-SecureBootUEFI -ErrorAction Stop) { "SecureBoot: ON" } else { "SecureBoot: OFF" }
} catch { "SecureBoot: unavailable" };
$osClean     = ([string]($osInfo.Caption)).Replace("Microsoft ", "").Trim();
$osBuildInfo = ([string]($osInfo.Version)) + " (" + ([string]($osInfo.OSArchitecture)) + ") " + ($V) + " " + ($sbEnabled);
$uuidStr     = if ($sysProduct.UUID) { [string]($sysProduct.UUID) } else { "N/A" };
$vbsState = "VBS: unavailable";
$hvciState = "HVCI: unavailable";
if ($dgInfo) {
    switch ([int]$dgInfo.VirtualizationBasedSecurityStatus) {
        0 { $vbsState = "VBS: Disabled" }
        1 { $vbsState = "VBS: Enabled, not running" }
        2 { $vbsState = "VBS: Running" }
        default { $vbsState = "VBS: status $($dgInfo.VirtualizationBasedSecurityStatus)" }
    }
    if (@($dgInfo.SecurityServicesRunning) -contains 2) { $hvciState = "HVCI: Running" }
    elseif (@($dgInfo.SecurityServicesConfigured) -contains 2) { $hvciState = "HVCI: Configured, not running" }
    else { $hvciState = "HVCI: Not reported as active" }
}
$vbsCompact = switch ($vbsState) {
    "VBS: Disabled" { "VBS: Off" }
    "VBS: Running" { "VBS: Running" }
    "VBS: Enabled, not running" { "VBS: Ready" }
    default { "VBS: N/A" }
}
$hvciCompact = switch ($hvciState) {
    "HVCI: Running" { "HVCI: Running" }
    "HVCI: Configured, not running" { "HVCI: Configured" }
    "HVCI: Not reported as active" { "HVCI: Not active" }
    default { "HVCI: N/A" }
}
$vbsStr = $vbsCompact + " " + ($V) + " " + $hvciCompact;

$cleanMfr    = ([string]($board.Manufacturer)).Replace("Micro-Star International Co., Ltd.", "MSI").Replace("ASUSTeK COMPUTER INC.", "ASUS").Replace("Gigabyte Technology Co., Ltd.", "GIGABYTE").Trim();
$sysModelStr = (([string]($compSys.Model)).Replace("Micro-Star International Co., Ltd.", "MSI")).Trim();
$moboStr     = ($cleanMfr) + " " + ([string]($board.Product)) + " (" + ($sysModelStr) + ")";
$moboSerial  = if ($board.SerialNumber) { [string]($board.SerialNumber) } else { "N/A" };
$biosDateStr = if ($bios.ReleaseDate) { $bios.ReleaseDate.ToString("yyyy-MM-dd") } else { "N/A" };
$biosVer     = ([string]($bios.SMBIOSBIOSVersion)) + " (" + ($biosDateStr) + ")";

$cpuName   = (([string]($cpu.Name)).Replace("(R)", "").Replace("(TM)", "").Replace("CPU ", "").Replace("  ", " ")).Trim();
$cpuSocket = if ($cpu.SocketDesignation) { [string]($cpu.SocketDesignation) } else { "BGA" };
$vtxState  = if ($cpu.VirtualizationFirmwareEnabled -or $compSys.HypervisorPresent) { "VT-x: ON" } else { "VT-x: N/A" };
$cpuSpec   = ([string]($cpu.NumberOfCores)) + "C / " + ([string]($cpu.NumberOfLogicalProcessors)) + "T (" + ($cpuSocket) + " " + ($V) + " " + ($vtxState) + ")";

$l1KB = 0;
for ($c = 0; ($c) -lt ($caches.Count); $c++) {
    if (($caches[($c)].Level) -eq 3) { $l1KB += [int]($caches[($c)].MaxCacheSize); }
}
$l1Str = if (($l1KB) -gt 0) { ([string]($l1KB)) + "K" } else { "N/A" };
$l2    = if ($cpu.L2CacheSize) { ([string]([math]::Round(($cpu.L2CacheSize) / 1024.0, 1))) + "M" } else { "N/A" };
$l3    = if ($cpu.L3CacheSize) { ([string]([math]::Round(($cpu.L3CacheSize) / 1024.0, 1))) + "M" } else { "N/A" };
$cpuCache = "L1:" + ($l1Str) + " " + ($V) + " L2:" + ($l2) + " " + ($V) + " L3:" + ($l3);

$ramTotalPhys = 0.0;
for ($r = 0; ($r) -lt ($ramArr.Count); $r++) { $ramTotalPhys += [double]($ramArr[($r)].Capacity); }
$ramTotalGB = [math]::Round(($ramTotalPhys) / 1GB, 1);
$ramSpd     = if ((($ramArr.Count) -gt 0) -and ($ramArr[0].Speed)) { ([string]($ramArr[0].Speed)) + " MHz" } else { "Unknown" };
$ramSlotStr = if ($ramSlots) { ([string]($ramArr.Count)) + "/" + ([string]($ramSlots.MemoryDevices)) + " Slots" } else { "N/A" };
$pfStr      = if (($pageFiles.Count) -gt 0) { ([string]($pageFiles[0].CurrentUsage)) + "MB / " + ([string]($pageFiles[0].AllocatedBaseSize)) + "MB (" + ([string]($pageFiles[0].Name)) + ")" } else { "No active pagefile" };

$nvidiaGpu = $gpus | Where-Object { $_.Name -match '(?i)NVIDIA' } | Select-Object -First 1;
$primaryGpu = if ($nvidiaGpu) { $nvidiaGpu } elseif ($gpus.Count -gt 0) { $gpus[0] } else { $null };
$secondaryGpu = $gpus | Where-Object { $null -ne $primaryGpu -and $_.PNPDeviceID -ne $primaryGpu.PNPDeviceID } | Select-Object -First 1;
$gpu0 = if ($primaryGpu) { (([string]($primaryGpu.Name)).Replace("NVIDIA ", "").Replace("AMD ", "").Replace("Intel(R) ", "Intel ")).Trim() } else { "None" };
$gpu1 = if ($secondaryGpu) { (([string]($secondaryGpu.Name)).Replace("NVIDIA ", "").Replace("AMD ", "").Replace("Intel(R) ", "Intel ")).Trim() } else { "None" };
$gpuDrv = if ($primaryGpu -and $primaryGpu.DriverVersion) {
    [string]$primaryGpu.DriverVersion
} else { "N/A (driver version not reported)" };

$disp0 = "Internal Display";
for ($g = 0; ($g) -lt ($gpus.Count); $g++) {
    if ($gpus[($g)].CurrentHorizontalResolution) {
        $disp0 = ([string]($gpus[($g)].CurrentHorizontalResolution)) + "x" + ([string]($gpus[($g)].CurrentVerticalResolution)) + " @ " + ([string]($gpus[($g)].CurrentRefreshRate)) + "Hz";
        break;
    }
}

$totStore = 0.0;
for ($d = 0; ($d) -lt ($drives.Count); $d++) { $totStore += [double]($drives[($d)].Size); }
$totStoreGB = [math]::Round(($totStore) / 1GB, 1);

$mac = if ($netActive -and $netActive.MACAddress) { [string]$netActive.MACAddress } else { "N/A" };
$ipv4Candidates = @(if ($netActive) { $netActive.IPAddress | Where-Object { $_ -match '^(?:\d{1,3}\.){3}\d{1,3}$' } })
$ipv4 = if ($ipv4Candidates.Count -gt 0) { [string]$ipv4Candidates[0] } else { "N/A" };
$gateway = if ($netActive -and $netActive.DefaultIPGateway) { [string]$netActive.DefaultIPGateway[0] } else { "N/A" };
$dns = if ($netActive -and $netActive.DNSServerSearchOrder) { [string]$netActive.DNSServerSearchOrder[0] } else { "N/A" };
$linkSpd = if (($netSpeed) -and ($netSpeed.Speed)) { ([string]([math]::Round(($netSpeed.Speed) / 1000000.0))) + " Mbps" } else { "N/A" };
$netDesc = if ($netActive.Description) { (([string]($netActive.Description)).Replace("(R)", "").Replace("(TM)", "")).Trim() } else { "Disconnected" };

$avSigStr = if (($mpInfo) -and ($mpInfo.AntivirusSignatureVersion)) { "Sig: " + ([string]($mpInfo.AntivirusSignatureVersion)) + " " + ($V) + " RealTime: " + ([string]($mpInfo.RealTimeProtectionEnabled)) } else { "Defender / Custom EDR" };
$qfeStr   = ([string]($qfeList.Count)) + " QFE Patches";
if (($qfeList.Count) -gt 0 -and ($qfeList[0].HotFixID)) { $qfeStr += " (Last: " + ([string]($qfeList[0].HotFixID)) + ")"; }

$boxBorder     = "+" + ("-" * 152) + "+";
$exitDashboard = $false;
$isFirstRun    = $true;

# ==============================================================================
# REAL-TIME TELEMETRY POLLING LOOP (24 SYMMETRIC ROWS x 3 COLUMNS)
# ==============================================================================
while (-not ($exitDashboard)) {
    try {
    $script:WntdcRefreshCount++
    $refreshCim = (($script:WntdcRefreshCount % 2) -eq 1) -or (-not $script:WntdcTelemetryCache.ContainsKey('LiveOs'))
    $refreshModerate = (($script:WntdcRefreshCount % 5) -eq 1) -or (-not $script:WntdcTelemetryCache.ContainsKey('AllTcp'))
    $refreshSlow = (($script:WntdcRefreshCount % 10) -eq 1) -or (-not $script:WntdcTelemetryCache.ContainsKey('AllServices'))
    $refreshEvents = (($script:WntdcRefreshCount % 10) -eq 1) -or (-not $script:WntdcTelemetryCache.ContainsKey('LiveEvents'))
    if ($isFirstRun) {
        [System.Console]::Clear();
        $isFirstRun = $false;
    }

    if ($refreshCim) {
        $script:WntdcTelemetryCache.LiveOs = Get-CimInstance -ClassName "Win32_OperatingSystem" -ErrorAction SilentlyContinue
        $script:WntdcTelemetryCache.LiveCpus = @(Get-CimInstance -ClassName "Win32_Processor" -ErrorAction SilentlyContinue)
        $script:WntdcTelemetryCache.PerfSys = Get-CimInstance -ClassName "Win32_PerfFormattedData_PerfOS_System" -ErrorAction SilentlyContinue
        $script:WntdcTelemetryCache.PerfProc = Get-CimInstance -ClassName "Win32_PerfFormattedData_Counters_ProcessorInformation" -Filter "Name='_Total'" -ErrorAction SilentlyContinue
        $script:WntdcTelemetryCache.PerfMem = @(Get-CimInstance -ClassName "Win32_PerfFormattedData_PerfOS_Memory" -ErrorAction SilentlyContinue)
        $script:WntdcTelemetryCache.PerfDisk = @(Get-CimInstance -ClassName "Win32_PerfFormattedData_PerfDisk_LogicalDisk" -Filter "Name='_Total'" -ErrorAction SilentlyContinue)
        $script:WntdcTelemetryCache.PerfNet = @(Get-CimInstance -ClassName "Win32_PerfFormattedData_Tcpip_NetworkInterface" -ErrorAction SilentlyContinue)
        $script:WntdcTelemetryCache.LiveVolumes = @(Get-CimInstance -ClassName "Win32_LogicalDisk" -Filter "DriveType=3" -ErrorAction SilentlyContinue)
        $script:WntdcTelemetryCache.CpuLoadCounter = Get-CimInstance -ClassName "Win32_PerfFormattedData_PerfOS_Processor" -Filter "Name='_Total'" -ErrorAction SilentlyContinue
    }
    $liveOs = $script:WntdcTelemetryCache.LiveOs
    $liveCpus = @($script:WntdcTelemetryCache.LiveCpus)
    $liveCpu = if ($liveCpus.Count -gt 0) { $liveCpus[0] } else { $null }

    $upT = (Get-Date) - ($osInfo.LastBootUpTime);
    $bootStr = $osInfo.LastBootUpTime.ToString("HH:mm");
    $upStr = ("{0:00}d {1:00}h {2:00}m {3:00}s (Boot: {4})" -f ($upT.Days), ($upT.Hours), ($upT.Minutes), ($upT.Seconds), ($bootStr));

    $baseMhz = [int]($cpu.MaxClockSpeed);
    $perfSys = $script:WntdcTelemetryCache.PerfSys;
    $ctxSw   = if (($perfSys) -and ($perfSys.ContextSwitchesPersec)) { ([string]($perfSys.ContextSwitchesPersec)) + "/s" } else { "0/s" };
    $sysCall = if (($perfSys) -and ($perfSys.SystemCallsPersec)) { ([string]($perfSys.SystemCallsPersec)) + "/s" } else { "0/s" };

    $perfProc = $script:WntdcTelemetryCache.PerfProc;
    $intRate  = if (($perfProc) -and ($perfProc.InterruptsPersec)) { ([string]($perfProc.InterruptsPersec)) + "/s" } else { "0/s" };
    $cpuCurMhz = $baseMhz;
    if (($perfProc) -and ($perfProc.ProcessorFrequency) -and (($perfProc.ProcessorFrequency) -gt 0)) {
        $pctPerf = if ($perfProc.PercentProcessorPerformance) { [double]($perfProc.PercentProcessorPerformance) } else { 100.0 };
        $cpuCurMhz = [int][math]::Round(([double]($perfProc.ProcessorFrequency)) * (($pctPerf) / 100.0));
    }

    $ramVisibleGB = if ($liveOs -and $liveOs.TotalVisibleMemorySize) {
        [math]::Round(($liveOs.TotalVisibleMemorySize) / 1048576.0, 1)
    } else { $ramTotalGB };
    $ramFreeGB = if ($liveOs) { [math]::Round(($liveOs.FreePhysicalMemory) / 1048576.0, 1) } else { 0 };
    $ramUsedGB = [math]::Max(0, [math]::Round(($ramVisibleGB) - ($ramFreeGB), 1));
    $ramPct    = if (($ramVisibleGB) -gt 0) { [math]::Round((($ramUsedGB) / ($ramVisibleGB)) * 100.0, 1) } else { 0 };

    $commitTotGB  = [math]::Round(($liveOs.TotalVirtualMemorySize) / 1048576.0, 1);
    $commitFreeGB = [math]::Round(($liveOs.FreeVirtualMemory) / 1048576.0, 1);
    $commitUsedGB = [math]::Round(($commitTotGB) - ($commitFreeGB), 1);

    $perfMemArr   = @($script:WntdcTelemetryCache.PerfMem);
    $perfMem      = if (($perfMemArr.Count) -gt 0) { $perfMemArr[0] } else { $null };
    $poolPaged    = if (($perfMem) -and ($perfMem.PoolPagedBytes)) { ([string]([math]::Round(($perfMem.PoolPagedBytes) / 1MB))) + " MB" } else { "N/A" };
    $poolNonPaged = if (($perfMem) -and ($perfMem.PoolNonpagedBytes)) { ([string]([math]::Round(($perfMem.PoolNonpagedBytes) / 1MB))) + " MB" } else { "N/A" };
    $pageFaults   = if (($perfMem) -and ($perfMem.PageFaultsPersec)) { ([string]($perfMem.PageFaultsPersec)) + "/s" } else { "0/s" };

    $perfDiskArr  = @($script:WntdcTelemetryCache.PerfDisk);
    $perfDisk     = if (($perfDiskArr.Count) -gt 0) { $perfDiskArr[0] } else { $null };
    $diskReadKBs  = if (($perfDisk) -and ($perfDisk.DiskReadBytesPersec)) { ([string]([math]::Round(($perfDisk.DiskReadBytesPersec) / 1KB, 1))) + " KB/s" } else { "0 KB/s" };
    $diskWriteKBs = if (($perfDisk) -and ($perfDisk.DiskWriteBytesPersec)) { ([string]([math]::Round(($perfDisk.DiskWriteBytesPersec) / 1KB, 1))) + " KB/s" } else { "0 KB/s" };
    $diskIops     = if (($perfDisk) -and ($perfDisk.DiskTransfersPersec)) { ([string]($perfDisk.DiskTransfersPersec)) + " IOPS" } else { "0 IOPS" };
    $diskQueue    = if ($perfDisk) { [string]($perfDisk.CurrentDiskQueueLength) } else { "0" };

    $perfNetArr = @($script:WntdcTelemetryCache.PerfNet);
    $maxNetBytes = -1.0;
    $perfNet = $null;
    for ($n = 0; ($n) -lt ($perfNetArr.Count); $n++) {
        if ([double]($perfNetArr[($n)].BytesTotalPersec) -gt ($maxNetBytes)) {
            $maxNetBytes = [double]($perfNetArr[($n)].BytesTotalPersec);
            $perfNet = $perfNetArr[($n)];
        }
    }
    $netRxKBs = if (($perfNet) -and ($perfNet.BytesReceivedPersec)) { ([string]([math]::Round(($perfNet.BytesReceivedPersec) / 1KB, 1))) + " KB/s" } else { "0 KB/s" };
    $netTxKBs = if (($perfNet) -and ($perfNet.BytesSentPersec)) { ([string]([math]::Round(($perfNet.BytesSentPersec) / 1KB, 1))) + " KB/s" } else { "0 KB/s" };

    if (($script:WntdcRefreshCount % 3) -eq 1 -or -not $script:WntdcTelemetryCache.ContainsKey('Nvidia')) {
        $script:WntdcTelemetryCache.Nvidia = GetNvidiaMetrics
    }
    $nvInfo = $script:WntdcTelemetryCache.Nvidia
    $fallbackVram = if (($gpus.Count) -gt 0) {
        "Vendor telemetry unavailable; VRAM not confirmed"
    } else { "No GPU reported" };
    $vramText = if ($nvInfo.Valid) {
        ([string]($nvInfo.VramUse)) + "/" + ([string]($nvInfo.VramTot)) + " GB (" + ($nvInfo.GpuTemp) + " " + ($V) + " " + ($nvInfo.GpuPwr) + " " + ($V) + " " + ($nvInfo.PState) + ")"
    } else { $fallbackVram };
    $gpuClkText = if ($nvInfo.Valid) {
        "C: " + (($nvInfo.GpuClock -replace ' MHz','')) + " M | M: " + (($nvInfo.MemClock -replace ' MHz','')) + " M | " + ([string]($nvInfo.GpuLoad)) + "%"
    } else { "Live vendor telemetry unavailable" };

    $allProcs = [System.Diagnostics.Process]::GetProcesses();
    $runningProcNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase);
    $totHandles = if ($script:WntdcTelemetryCache.ContainsKey('TotalHandles')) { [long]$script:WntdcTelemetryCache.TotalHandles } else { 0L }
    $totThreads = if ($script:WntdcTelemetryCache.ContainsKey('TotalThreads')) { [long]$script:WntdcTelemetryCache.TotalThreads } else { 0L }
    $newHandleTotal = 0L
    $newThreadTotal = 0L
    for ($p = 0; ($p) -lt ($allProcs.Length); $p++) {
        try {
            $null = $runningProcNames.Add(($allProcs[($p)].ProcessName));
            if ($refreshModerate) {
                $newHandleTotal += $allProcs[($p)].HandleCount
                $newThreadTotal += $allProcs[($p)].Threads.Count
            }
        } catch {}
    }
    if ($refreshModerate) {
        $totHandles = $newHandleTotal
        $totThreads = $newThreadTotal
        $script:WntdcTelemetryCache.TotalHandles = $totHandles
        $script:WntdcTelemetryCache.TotalThreads = $totThreads
    }

    # Per-process CPU percentage from deltas between consecutive telemetry samples.
    $sampleNow = [DateTime]::UtcNow;
    $elapsedSampleMs = [math]::Max(1.0, ($sampleNow - $script:ProcessCpuSampleTime).TotalMilliseconds);
    $logicalCpuCount = [math]::Max(1, [Environment]::ProcessorCount);
    $currentCpuSnapshot = @{};
    $cpuSampleRows = [System.Collections.Generic.List[object]]::new();

    for ($p = 0; $p -lt $allProcs.Length; $p++) {
        $process = $allProcs[$p];
        try {
            if ($process.Id -le 4 -or $process.ProcessName -eq "Idle") { continue; }
            $key = [string]$process.Id;
            $cpuMilliseconds = $process.TotalProcessorTime.TotalMilliseconds;
            $processStartTicks = try { $process.StartTime.ToUniversalTime().Ticks } catch { 0L };
            $cpuPercent = 0.0;

            if ($script:ProcessCpuSnapshot.ContainsKey($key)) {
                $previous = $script:ProcessCpuSnapshot[$key];
                $sameProcess = ($processStartTicks -gt 0) -and
                    ($previous.StartTimeTicks -gt 0) -and
                    ($previous.ProcessName -eq $process.ProcessName) -and
                    ($previous.StartTimeTicks -eq $processStartTicks);
                if ($sameProcess) {
                    $deltaCpuMs = $cpuMilliseconds - [double]$previous.CpuMilliseconds;
                    if ($deltaCpuMs -ge 0) {
                        $cpuPercent = ($deltaCpuMs / $elapsedSampleMs) * (100.0 / $logicalCpuCount);
                    }
                }
            }

            $currentCpuSnapshot[$key] = @{
                CpuMilliseconds = $cpuMilliseconds
                ProcessName = $process.ProcessName
                StartTimeTicks = $processStartTicks
            };
            $cpuSampleRows.Add([pscustomobject]@{
                Process = $process;
                CpuPercent = [math]::Round([math]::Max(0.0, [math]::Min(100.0, $cpuPercent)), 1)
            });
        } catch {}
    }

    $script:ProcessCpuSnapshot = $currentCpuSnapshot;
    $script:ProcessCpuSampleTime = $sampleNow;
    $topCpuArr = @($cpuSampleRows | Sort-Object -Property CpuPercent -Descending | Select-Object -First 5);

    $topRam = [System.Linq.Enumerable]::Take([System.Linq.Enumerable]::OrderByDescending(($allProcs), [Func[System.Diagnostics.Process, long]]{ param($x) try { return $x.WorkingSet64 } catch { return 0L } }), 5);
    $topRamArr = [System.Linq.Enumerable]::ToArray(($topRam));

    $liveVols = @($script:WntdcTelemetryCache.LiveVolumes);
    $cUse = 0.0; $cTot = 0.0; $cFre = 0.0; $cPct = 0.0;
    $otherVolStr = "None";
    $otherList = [System.Collections.Generic.List[string]]::new();
    for ($lv = 0; ($lv) -lt ($liveVols.Count); $lv++) {
        $vItem = $liveVols[($lv)];
        $vT = [math]::Round(($vItem.Size) / 1GB, 1);
        $vF = [math]::Round(($vItem.FreeSpace) / 1GB, 1);
        $vU = [math]::Round(($vT) - ($vF), 1);
        $vP = if (($vT) -gt 0) { [math]::Round((($vU) / ($vT)) * 100.0, 0) } else { 0 };
        if (($vItem.DeviceID) -eq "C:") {
            $cTot = $vT; $cUse = $vU; $cFre = $vF;
            $cPct = if (($vT) -gt 0) { [math]::Round((($vU) / ($vT)) * 100.0, 1) } else { 0 };
        } else {
            $uInt = [int][math]::Round(($vU));
            $tInt = [int][math]::Round(($vT));
            $otherList.Add((([string]($vItem.DeviceID)) + ([string]($uInt)) + "/" + ([string]($tInt)) + "G(" + ([string]($vP)) + "%)"));
        }
    }
    if (($otherList.Count) -gt 0) { $otherVolStr = [string]::Join(" ", $otherList); }

    if ($refreshModerate) {
        $script:WntdcTelemetryCache.Ping = GetFastLatency "1.1.1.1"
        $script:WntdcTelemetryCache.NetAdapters = @(Get-CimInstance -ClassName "Win32_NetworkAdapterConfiguration" -Filter "IPEnabled=True" -ErrorAction SilentlyContinue)
        $script:WntdcTelemetryCache.DefaultInterfaceIndex = Get-WntdcDefaultInterfaceIndex
        $script:WntdcTelemetryCache.NetHardware = @(Get-CimInstance -ClassName "Win32_NetworkAdapter" -Filter "NetConnectionStatus=2" -ErrorAction SilentlyContinue)
    }
    $pingMs = if ($script:WntdcTelemetryCache.ContainsKey('Ping')) { $script:WntdcTelemetryCache.Ping } else { "N/A" }
    $netAdapters = @($script:WntdcTelemetryCache.NetAdapters)
    $netHwList = @($script:WntdcTelemetryCache.NetHardware)
    $preferredIfIndex = $script:WntdcTelemetryCache.DefaultInterfaceIndex
    $netActive = if ($null -ne $preferredIfIndex) {
        $netAdapters | Where-Object { [int]$_.InterfaceIndex -eq [int]$preferredIfIndex } | Select-Object -First 1
    } else {
        $netAdapters | Sort-Object -Property @{ Expression = { if ($_.DefaultIPGateway) { 0 } else { 1 } } }, @{ Expression = { $_.IPConnectionMetric } } | Select-Object -First 1
    }
    $netSpeed = if ($netActive) { $netHwList | Where-Object { $_.InterfaceIndex -eq $netActive.InterfaceIndex } | Select-Object -First 1 } else { $null }
    $mac = if ($netActive -and $netActive.MACAddress) { [string]$netActive.MACAddress } else { "N/A" }
    $ipv4Candidates = @(if ($netActive) { $netActive.IPAddress | Where-Object { $_ -match '^(?:\d{1,3}\.){3}\d{1,3}$' } })
    $ipv4 = if ($ipv4Candidates.Count -gt 0) { [string]$ipv4Candidates[0] } else { "N/A" }
    $gateway = if ($netActive -and $netActive.DefaultIPGateway) { [string]$netActive.DefaultIPGateway[0] } else { "N/A" }
    $dns = if ($netActive -and $netActive.DNSServerSearchOrder) { [string]$netActive.DNSServerSearchOrder[0] } else { "N/A" }
    $linkSpd = if ($netSpeed -and $netSpeed.Speed) { ([string][math]::Round($netSpeed.Speed / 1000000.0)) + " Mbps" } else { "N/A" }
    $netDesc = if ($netActive.Description) { (([string]$netActive.Description).Replace("(R)", "").Replace("(TM)", "")).Trim() } else { "Disconnected" }

    if ($refreshModerate -or -not $script:WntdcTelemetryCache.ContainsKey('Batteries')) {
        $script:WntdcTelemetryCache.Batteries = @(Get-CimInstance -ClassName "Win32_Battery" -ErrorAction SilentlyContinue)
        $script:WntdcTelemetryCache.BatteryWmi = @(Get-CimInstance -Namespace "root/WMI" -ClassName "BatteryStatus" -ErrorAction SilentlyContinue)
    }
    $batArr = @($script:WntdcTelemetryCache.Batteries)
    $batWmiStatus = @($script:WntdcTelemetryCache.BatteryWmi)
    #
    $pwrStat = "No battery reported";
    if ($batArr.Count -gt 0) {
        $batteryStateMap = @{
            1 = "Discharging"; 2 = "AC connected (not discharging)"; 3 = "Fully charged"; 4 = "Low"; 5 = "Critical";
            6 = "Charging"; 7 = "Charging (high)"; 8 = "Charging (low)";
            9 = "Charging (critical)"; 10 = "Undefined"; 11 = "Partially charged"
        };
        $charges = @($batArr | ForEach-Object { if ($null -ne $_.EstimatedChargeRemaining) { "$($_.EstimatedChargeRemaining)%" } else { "N/A" } }) -join "/"
        if ($batWmiStatus.Count -gt 0) {
            $acOnline = @($batWmiStatus | Where-Object { $_.PowerOnline -eq $true }).Count -gt 0
            $discharging = @($batWmiStatus | Where-Object { $_.Discharging -eq $true }).Count -gt 0
            $charging = @($batWmiStatus | Where-Object { $_.Charging -eq $true }).Count -gt 0
            $powerMode = if ($discharging) { "Discharging" } elseif ($charging) { "Charging" } elseif ($acOnline) { "AC, not charging" } else { "state unknown" }
        } else {
            $code = [int]$batArr[0].BatteryStatus
            $powerMode = if ($code -eq 2) { "AC, not discharging" } elseif ($batteryStateMap.ContainsKey($code)) { $batteryStateMap[$code] } else { "Status $code" }
        }
        $pwrStat = "$charges $powerMode"
    }

    if ($refreshModerate -or -not $script:WntdcTelemetryCache.ContainsKey('AllTcp')) {
        $script:WntdcTelemetryCache.AllTcp = @(Get-NetTCPConnection -ErrorAction SilentlyContinue)
    }
    $allTcp = @($script:WntdcTelemetryCache.AllTcp)
    $tcpEst  = 0; $tcpList = 0; $tcpWait = 0;
    for ($t = 0; ($t) -lt ($allTcp.Count); $t++) {
        $st = $allTcp[($t)].State;
        if (($st) -eq "Established") { $tcpEst++; }
        elseif (($st) -eq "Listen") { $tcpList++; }
        elseif ((($st) -eq "TimeWait") -or (($st) -eq "CloseWait")) { $tcpWait++; }
    }

    if ($refreshSlow -or -not $script:WntdcTelemetryCache.ContainsKey('AllServices')) {
        $script:WntdcTelemetryCache.AllServices = @(Get-Service -ErrorAction SilentlyContinue)
    }
    $allSvcs = @($script:WntdcTelemetryCache.AllServices)
    $runSvcs = 0;
    for ($s = 0; ($s) -lt ($allSvcs.Count); $s++) {
        if (($allSvcs[($s)].Status) -eq "Running") { $runSvcs++; }
    }

    $cpuLoadCounter = $script:WntdcTelemetryCache.CpuLoadCounter;
    $cpuLoadRaw = if ($cpuLoadCounter -and $null -ne $cpuLoadCounter.PercentProcessorTime) {
        [double]$cpuLoadCounter.PercentProcessorTime
    } elseif ($liveCpu -and $null -ne $liveCpu.LoadPercentage) {
        [double]$liveCpu.LoadPercentage
    } else { 0.0 };
    try {
        $idleTime = 0L; $kernelTime = 0L; $userTime = 0L
        if ([WntdcNative]::GetSystemTimes([ref]$idleTime, [ref]$kernelTime, [ref]$userTime)) {
            if ($script:WntdcSystemTimes) {
                $totalDelta = ($kernelTime + $userTime) - ($script:WntdcSystemTimes.Kernel + $script:WntdcSystemTimes.User)
                if ($totalDelta -gt 0) {
                    $cpuLoadRaw = 100.0 * ($totalDelta - ($idleTime - $script:WntdcSystemTimes.Idle)) / $totalDelta
                }
            }
            $script:WntdcSystemTimes = @{ Idle = $idleTime; Kernel = $kernelTime; User = $userTime }
        }
    } catch {}
    $cpuLoadInt = [int][math]::Round([math]::Max(0.0, [math]::Min(100.0, $cpuLoadRaw)));
    $cpuGauge   = GetVisualGauge ($cpuLoadInt) 10;
    $ramGauge   = GetVisualGauge ($ramPct) 10;
    $diskGauge  = GetVisualGauge ($cPct) 10;

    $cpuCol = GetLoadColor ($cpuLoadInt);
    $ramCol = GetLoadColor ($ramPct);
    $dskCol = GetLoadColor ($cPct);

    # Adaptive geometry: fill the whole window width; spare height becomes extra event rows.
    $viewportWidth = 0
    $viewportHeight = 0
    try {
        $viewportWidth = [System.Console]::WindowWidth
        $viewportHeight = [System.Console]::WindowHeight
    } catch {}
    $frameWidth = [math]::Max(154, $viewportWidth)
    $inner = $frameWidth - 2
    $w1 = [int][math]::Floor(($frameWidth - 10) / 3)
    $w2 = $w1
    $w3 = ($frameWidth - 10) - $w1 - $w2
    $boxBorder = "+" + ("-" * $inner) + "+"
    $eventRows = [int][math]::Min(30, 4 + [math]::Max(0, $viewportHeight - 50))

    # Column 1 (24 rows)
    $col1 = @(
        (FormatHeader "OS & KERNEL ENVIRONMENT" $w1),
        (FormatKV "OS Edition" ($osClean) $w1 ($cWhite)),
        (FormatKV "Build/UEFI" ($osBuildInfo) $w1 ($cWhite)),
        (FormatKV "Privilege" ($secRole) $w1 ($cYellow)),
        (FormatKV "Host/User" (([string]($compSys.Name)) + " / " + ($env:USERNAME)) $w1 ($cWhite)),
        (FormatKV "VBS / HVCI" ($vbsStr) $w1 ($cCyan)),
        (FormatHeader "PLATFORM & SMBIOS FIRMWARE" $w1),
        (FormatKV "Mainboard" ($moboStr) $w1 ($cWhite)),
        (FormatKV "Serial No" ($moboSerial) $w1 ($cWhite)),
        (FormatKV "BIOS Ver" ($biosVer) $w1 ($cWhite)),
        (FormatKV "Sys Uptime" ($upStr) $w1 ($cGreen)),
        (FormatHeader "PROCESSOR & CACHE SUBSYSTEM" $w1),
        (FormatKV "CPU Model" ($cpuName) $w1 ($cWhite)),
        (FormatKV "Topology" ($cpuSpec) $w1 ($cWhite)),
        (FormatKV "Clock Spd" ("Now: " + ([string]($cpuCurMhz)) + " / Base: " + ([string]($baseMhz)) + " MHz") $w1 ($cWhite)),
        (FormatKV "Cache L1-3" ($cpuCache) $w1 ($cWhite)),
        (FormatKV "Sys UUID" ($uuidStr) $w1 ($cWhite)),
        (FormatHeader "MEMORY & KERNEL POOL ALLOCATION" $w1),
        (FormatKV "Phys RAM" (([string]($ramTotalGB)) + "G Installed / " + ([string]($ramVisibleGB)) + "G Usable") $w1 ($cWhite)),
        (FormatKV "Commit Mem" (([string]($commitUsedGB)) + "G / " + ([string]($commitTotGB)) + "G (PgFlt: " + ($pageFaults) + ")") $w1 ($cWhite)),
        (FormatKV "DIMM Slots" (($ramSlotStr) + " @ " + ($ramSpd)) $w1 ($cWhite)),
        (FormatKV "Kernel Pl" ("Paged: " + ($poolPaged) + " " + ($V) + " Non-Paged: " + ($poolNonPaged)) $w1 ($cWhite)),
        (FormatKV "Pagefile" ($pfStr) $w1 ($cWhite)),
        (FormatKV "Win Svcs" (([string]($runSvcs)) + " Running / " + ([string]($allSvcs.Count)) + " Total Services") $w1 ($cGreen))
    );

    # Column 2 (24 Rows | Width: $w2)
    $col2 = @(
        (FormatHeader "GRAPHICS & GPU SUBSYSTEM" $w2),
        (FormatKV "Primary" ($gpu0) $w2 ($cWhite)),
        (FormatKV "GPU State" ($vramText) $w2 ($cGreen)),
        (FormatKV "GPU Clocks" ($gpuClkText) $w2 ($cWhite)),
        (FormatKV "Display" (($disp0) + " (" + ($gpu1) + ")") $w2 ($cWhite)),
        (FormatKV "GPU Driver" ($gpuDrv) $w2 ($cWhite)),
        (FormatHeader "STORAGE & I/O SUBSYSTEM" $w2),
        (FormatKV "Phys Disks" (([string]($drives.Count)) + " Drives (" + ([string]($totStoreGB)) + " GB Total)") $w2 ($cWhite)),
        (FormatKV "Volume C" (([string]($cUse)) + " GB / " + ([string]($cTot)) + " GB (" + ([string]($cPct)) + "% Used)") $w2 ($cWhite)),
        (FormatKV "Other Vols" ($otherVolStr) $w2 ($cWhite)),
        (FormatKV "Disk I/O" ("R: " + ($diskReadKBs) + " " + ($V) + " W: " + ($diskWriteKBs)) $w2 ($cWhite)),
        (FormatKV "IOPS/Queue" (($diskIops) + " " + ($V) + " Queue Len: " + ($diskQueue)) $w2 ($cWhite)),
        (FormatHeader "NETWORK INTERFACE & ROUTING" $w2),
        (FormatKV "Adapter" ($netDesc) $w2 ($cWhite)),
        (FormatKV "MAC Addr" ($mac) $w2 ($cWhite)),
        (FormatKV "IPv4 / GW" (($ipv4) + " " + ($V) + " GW: " + ($gateway)) $w2 ($cWhite)),
        (FormatKV "DNS / Net" (($dns) + " " + ($V) + " RX:" + ($netRxKBs) + " TX:" + ($netTxKBs)) $w2 ($cGreen)),
        (FormatKV "Link/Ping" (($linkSpd) + " " + ($V) + " RTT: " + ($pingMs)) $w2 ($cWhite)),
        (FormatHeader "RING-0 KERNEL & SOCKET STATE" $w2),
        (FormatKV "Kernel Ops" ("CtxSw: " + ($ctxSw) + " " + ($V) + " SysCall: " + ($sysCall)) $w2 ($cWhite)),
        (FormatKV "Interrupts" ("HW Int: " + ($intRate) + " " + ($V) + " Kernel PID: 4") $w2 ($cWhite)),
        (FormatKV "TCP Active" (([string]($tcpEst)) + " Established " + ($V) + " " + ([string]($tcpList)) + " Listening") $w2 ($cWhite)),
        (FormatKV "TCP Wait" (([string]($tcpWait)) + " TimeWait/CloseWait Sockets") $w2 ($cWhite)),
        (FormatKV "App Matrix" (([string]($thirdPartyApps.Count)) + " Indexed 3rd-Party Binaries") $w2 ($cCyan))
    );

    $c0Time = if ($topCpuArr.Count -gt 0) { $topCpuArr[0].CpuPercent } else { 0 };
    $c1Time = if ($topCpuArr.Count -gt 1) { $topCpuArr[1].CpuPercent } else { 0 };
    $c2Time = if ($topCpuArr.Count -gt 2) { $topCpuArr[2].CpuPercent } else { 0 };
    $c3Time = if ($topCpuArr.Count -gt 3) { $topCpuArr[3].CpuPercent } else { 0 };
    $c4Time = if ($topCpuArr.Count -gt 4) { $topCpuArr[4].CpuPercent } else { 0 };

    $r0Mem = [math]::Round(($topRamArr[0].WorkingSet64) / 1MB);
    $r1Mem = [math]::Round(($topRamArr[1].WorkingSet64) / 1MB);
    $r2Mem = [math]::Round(($topRamArr[2].WorkingSet64) / 1MB);
    $r3Mem = [math]::Round(($topRamArr[3].WorkingSet64) / 1MB);
    $r4Mem = [math]::Round(($topRamArr[4].WorkingSet64) / 1MB);

    # Column 3 (24 Rows | Width: $w3)
    $col3 = @(
        (FormatHeader "RESOURCE UTILIZATION & HANDLES" $w3),
        (FormatKV "CPU Load" (($cpuGauge) + " " + ([string]($cpuLoadInt)) + "% (" + ([string]($allProcs.Length)) + " Procs)") $w3 ($cpuCol)),
        (FormatKV "RAM Load" (($ramGauge) + " " + ([string]($ramPct)) + "% (" + ([string]($ramUsedGB)) + "G Used)") $w3 ($ramCol)),
        (FormatKV "Vol C Use" (($diskGauge) + " " + ([string]($cPct)) + "% (" + ([string]($cFre)) + "G Free)") $w3 ($dskCol)),
        (FormatKV "Threads" (([string]($totThreads)) + " Active Kernel/User Threads") $w3 ($cWhite)),
        (FormatKV "Handles" (([string]($totHandles)) + " Open Object Handles") $w3 ($cWhite)),
        (FormatHeader "TOP CPU CONSUMERS (PROCESS / PID / %)" $w3),
        (FormatProc "1" ($topCpuArr[0].Process.ProcessName) ($topCpuArr[0].Process.Id) (([string]($c0Time)) + "%") $w3),
        (FormatProc "2" ($topCpuArr[1].Process.ProcessName) ($topCpuArr[1].Process.Id) (([string]($c1Time)) + "%") $w3),
        (FormatProc "3" ($topCpuArr[2].Process.ProcessName) ($topCpuArr[2].Process.Id) (([string]($c2Time)) + "%") $w3),
        (FormatProc "4" ($topCpuArr[3].Process.ProcessName) ($topCpuArr[3].Process.Id) (([string]($c3Time)) + "%") $w3),
        (FormatProc "5" ($topCpuArr[4].Process.ProcessName) ($topCpuArr[4].Process.Id) (([string]($c4Time)) + "%") $w3),
        (FormatHeader "TOP MEMORY CONSUMERS (PROCESS / PID / WS)" $w3),
        (FormatProc "1" ($topRamArr[0].ProcessName) ($topRamArr[0].Id) (([string]($r0Mem)) + " MB") $w3),
        (FormatProc "2" ($topRamArr[1].ProcessName) ($topRamArr[1].Id) (([string]($r1Mem)) + " MB") $w3),
        (FormatProc "3" ($topRamArr[2].ProcessName) ($topRamArr[2].Id) (([string]($r2Mem)) + " MB") $w3),
        (FormatProc "4" ($topRamArr[3].ProcessName) ($topRamArr[3].Id) (([string]($r3Mem)) + " MB") $w3),
        (FormatProc "5" ($topRamArr[4].ProcessName) ($topRamArr[4].Id) (([string]($r4Mem)) + " MB") $w3),
        (FormatHeader "POWER, SECURITY & KERNEL STATE" $w3),
        (FormatKV "Power Src" ($pwrStat) $w3 ($cGreen)),
        (FormatKV "Security" (($sbEnabled -replace "SecureBoot: ", "SB: ") + " " + ($V) + " " + ($hvciCompact)) $w3 ($cCyan)),
        (FormatKV "Defender" ($avSigStr) $w3 ($cWhite)),
        (FormatKV "OS Patches" ($qfeStr) $w3 ($cWhite)),
        (FormatKV "System PID" "PID 4 (ntoskrnl.exe - NT Kernel)" $w3 ($cWhite))
    );

    $sb = [System.Text.StringBuilder]::new(36864);

    $bannerText = "WINDOWS NT DIAGNOSTIC CONSOLE v5.5 - UI/PROC 3s | SYS 6s | GPU 9s | NET/BAT 15s | SVC/EVENT 30s";
    $bannerLeftPad = [math]::Max(0, [int][math]::Floor(($inner - $bannerText.Length) / 2));
    $bannerFormatted = FitPlain ((" " * $bannerLeftPad) + $bannerText) $inner;

    $null = $sb.AppendLine((($cCyan) + ($boxBorder) + ($cReset)));
    $null = $sb.AppendLine((($cCyan) + ($V) + ($cReset) + ($cWhite) + ($bannerFormatted) + ($cReset) + ($cCyan) + ($V) + ($cReset)));
    $null = $sb.AppendLine((($cCyan) + ($boxBorder) + ($cReset)));

    for ($idx = 0; ($idx) -lt 24; $idx++) {
        $rowLine = ($cCyan) + ($V) + ($cReset) + " " + ($col1[($idx)]) + " " + ($cGray) + ($V) + ($cReset) + " " + ($col2[($idx)]) + " " + ($cGray) + ($V) + ($cReset) + " " + ($col3[($idx)]) + " " + ($cCyan) + ($V) + ($cReset);
        $null = $sb.AppendLine(($rowLine));
    }

    $null = $sb.AppendLine((($cGray) + ($boxBorder) + ($cReset)));
    $evBanner = FitPlain " [ SYSTEM EVENT LOG STREAM : CRITICAL / ERROR / WARNING ]  (DCOM 10016 hidden, see [L])" $inner;
    $null = $sb.AppendLine((($cCyan) + ($V) + ($cReset) + ($cYellow) + ($evBanner) + ($cReset) + ($cCyan) + ($V) + ($cReset)));

    if ($refreshEvents) {
        $script:WntdcTelemetryCache.LiveEvents = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Level = 1,2,3 } -MaxEvents 300 -ErrorAction SilentlyContinue |
            Where-Object { -not ($_.Id -eq 10016 -and $_.ProviderName -eq 'Microsoft-Windows-DistributedCOM') } |
            Select-Object -First 30)
    }
    $liveEvents = @($script:WntdcTelemetryCache.LiveEvents)

    $srcW = [int][math]::Min(40, 28 + [math]::Floor(($inner - 152) / 3))
    $msgW = $inner - 33 - $srcW
    for ($eIdx = 0; $eIdx -lt $eventRows; $eIdx++) {
        if ($eIdx -lt $liveEvents.Count) {
            $ev = $liveEvents[$eIdx]
            $evTime = "[" + ($ev.TimeCreated.ToString("HH:mm:ss")) + "]"
            $evLevelStr = "[INFO ] "
            $evColor = $cGray
            if ($ev.Level -eq 1) { $evLevelStr = "[CRIT ] "; $evColor = $cRed }
            elseif ($ev.Level -eq 2) { $evLevelStr = "[ERROR] "; $evColor = $cRed }
            elseif ($ev.Level -eq 3) { $evLevelStr = "[WARN ] "; $evColor = $cYellow }

            $evId = FitPlain ("ID:" + [string]$ev.Id) 9
            $evSrc = [string]$ev.ProviderName
            if ($evSrc.Length -gt $srcW) { $evSrc = $evSrc.Substring(0, $srcW - 2) + ".." }
            $evSrcPadded = FitPlain $evSrc $srcW

            $rawMsg = ([string]$ev.Message).Replace($NL, " ").Replace("`r", " ").Replace("`n", " ").Trim()
            if ($rawMsg.Length -gt ($msgW - 1)) { $rawMsg = $rawMsg.Substring(0, $msgW - 3) + ".." }
            $evMsgPadded = FitPlain $rawMsg $msgW

            $evLine = $cCyan + $V + $cReset + " " + $cCyan + $evTime + $cReset + " " +
                $evColor + $evLevelStr + $cReset + $cCyan + $evId + $cReset + " " +
                $cWhite + $evSrcPadded + $cReset + " " + $cGray + $V + $cReset + " " +
                $cWhite + $evMsgPadded + $cReset + $cCyan + $V + $cReset
        } elseif ($eIdx -eq 0 -and $liveEvents.Count -eq 0) {
            $emptyEventText = FitPlain " [OK] No recent critical, error, or warning events were returned." $inner
            $evLine = $cCyan + $V + $cReset + $cGreen + $emptyEventText + $cReset + $cCyan + $V + $cReset
        } else {
            $evLine = $cCyan + $V + $cReset + (FitPlain "" $inner) + $cCyan + $V + $cReset
        }
        $null = $sb.AppendLine($evLine)
    }

    $totalApps  = $thirdPartyApps.Count;
    $totalPages = [math]::Max(1, [int][math]::Ceiling(($totalApps) / 12.0));
    if (($currentPage) -ge ($totalPages)) { $currentPage = 0; }

    for ($aIdx = 0; ($aIdx) -lt ($totalApps); $aIdx++) {
        $appItem = $thirdPartyApps[($aIdx)];
        $isRun   = $runningProcNames.Contains(([string]($appItem["ProcessName"])));
        $appItem["CurrentStatus"] = if ($isRun) { "RUNNING" } else { "STOPPED" };
        $appItem["StatusColor"]   = if ($isRun) { ($cGreen) } else { ($cGray) };
    }

    $null = $sb.AppendLine((($cGray) + ($boxBorder) + ($cReset)));
    $appHdrStr = " [ DISCOVERED 3RD-PARTY APPLICATIONS (PAGE " + ([string](($currentPage) + 1)) + "/" + ([string]($totalPages)) + " - TOTAL: " + ([string]($totalApps)) + " BINARIES) ]";
    $appBanner = FitPlain ($appHdrStr) $inner;
    $null = $sb.AppendLine((($cCyan) + ($V) + ($cReset) + ($cYellow) + ($appBanner) + ($cReset) + ($cCyan) + ($V) + ($cReset)));

    $pageStart = ($currentPage) * 12;
    for ($row = 0; ($row) -lt 4; $row++) {
        $idx1 = ($pageStart) + ($row);
        $idx2 = ($pageStart) + ($row) + 4;
        $idx3 = ($pageStart) + ($row) + 8;

        $cell1 = "".PadRight($w1);
        if (($idx1) -lt ($totalApps)) {
            $a1 = $thirdPartyApps[($idx1)];
            $n1 = [string]($a1["Name"]);
            if (($n1.Length) -gt ($w1 - 22)) { $n1 = ($n1.Substring(0, $w1 - 24)) + ".."; }
            $lbl1 = FitPlain ("[" + ($a1["ID"]) + "] " + ($n1)) ($w1 - 16);
            $st1  = FitPlain ("State: " + ($a1["CurrentStatus"])) 15;
            $cell1 = ($cWhite) + ($lbl1) + ($cReset) + " " + ($a1["StatusColor"]) + ($st1) + ($cReset);
        }

        $cell2 = "".PadRight($w2);
        if (($idx2) -lt ($totalApps)) {
            $a2 = $thirdPartyApps[($idx2)];
            $n2 = [string]($a2["Name"]);
            if (($n2.Length) -gt ($w2 - 22)) { $n2 = ($n2.Substring(0, $w2 - 24)) + ".."; }
            $lbl2 = FitPlain ("[" + ($a2["ID"]) + "] " + ($n2)) ($w2 - 16);
            $st2  = FitPlain ("State: " + ($a2["CurrentStatus"])) 15;
            $cell2 = ($cWhite) + ($lbl2) + ($cReset) + " " + ($a2["StatusColor"]) + ($st2) + ($cReset);
        }

        $cell3 = "".PadRight($w3);
        if (($idx3) -lt ($totalApps)) {
            $a3 = $thirdPartyApps[($idx3)];
            $n3 = [string]($a3["Name"]);
            if (($n3.Length) -gt ($w3 - 22)) { $n3 = ($n3.Substring(0, $w3 - 24)) + ".."; }
            $lbl3 = FitPlain ("[" + ($a3["ID"]) + "] " + ($n3)) ($w3 - 16);
            $st3  = FitPlain ("State: " + ($a3["CurrentStatus"])) 15;
            $cell3 = ($cWhite) + ($lbl3) + ($cReset) + " " + ($a3["StatusColor"]) + ($st3) + ($cReset);
        }

        $appRow = ($cCyan) + ($V) + ($cReset) + " " + ($cell1) + " " + ($cGray) + ($V) + ($cReset) + " " + ($cell2) + " " + ($cGray) + ($V) + ($cReset) + " " + ($cell3) + " " + ($cCyan) + ($V) + ($cReset);
        $null = $sb.AppendLine(($appRow));
    }

    # ==============================================================================
    # STRICT 6-SUBCOLUMN COMMAND MATRIX (8 ROWS; EXTENDED DIAGNOSTICS)
    # ==============================================================================
    $null = $sb.AppendLine((($cGray) + ($boxBorder) + ($cReset)));

    $mR1C1 = FormatCmdPair "[ID#] Launch App"      "[P] Next App Page"      ($cWhite)   ($cWhite) $w1;
    $mR1C2 = FormatCmdPair "[R] Rescan Apps"       "[S] Deep App Search"    ($cWhite)   ($cWhite) $w2;
    $mR1C3 = FormatCmdPair "[Z] Gaming Readiness"   "[M] Memory Pressure"       ($cGreen)   ($cGreen) $w3;

    $mR2C1 = FormatCmdPair "[G] GPU & Power Mode"  "[A] Battery & Thermals" ($cCyan)    ($cCyan) $w1;
    $mR2C2 = FormatCmdPair "[I] DNS & Ping Matrix" "[V] Security & Ports"   ($cCyan)    ($cCyan) $w2;
    $mR2C3 = FormatCmdPair "[H] Disk SMART Health" "[U] Startup Auditor"    ($cCyan)    ($cCyan) $w3;

    $mR3C1 = FormatCmdPair "[L] 24h Event Audit"   "[D] Volume Inventory"   ($cYellow)  ($cYellow) $w1;
    $mR3C2 = FormatCmdPair "[W] Service Auditor"   "[N] Active TCP Sockets" ($cYellow)  ($cYellow) $w2;
    $mR3C3 = FormatCmdPair "[X] Kernel Drv Audit"  "[B] System Benchmark"   ($cYellow)  ($cYellow) $w3;

    $mR4C1 = FormatCmdPair "[O] Process DLL Audit" "[J] Scheduled Tasks"    ($cMagenta) ($cMagenta) $w1;
    $mR4C2 = FormatCmdPair "[FI] SHA256 & Signer"  "[HO] ARP & Hosts Audit" ($cMagenta) ($cMagenta) $w2;
    $mR4C3 = FormatCmdPair "[SH] SMB Share Audit"  "[US] User & Token Priv" ($cMagenta) ($cMagenta) $w3;

    $mR5C1 = FormatCmdPair "[FW] Firewall Rules"   "[WU] QFE Hotfix Audit"  ($cCyan)    ($cCyan) $w1;
    $mR5C2 = FormatCmdPair "[BC] UEFI & BCD Store" "[PE] PCIe & USB Buses"  ($cCyan)    ($cCyan) $w2;
    $mR5C3 = FormatCmdPair "[K] Terminate PID"     "[E] Export Audit Log"   ($cWhite)   ($cWhite) $w3;

    $mR6C1 = FormatCmdPair "[F] Flush DNS Cache"   "[C] Purge Temp Cache"   ($cWhite)   ($cWhite) $w1;
    $mR6C2 = FormatCmdPair "[T] Task Manager"      "[HW] Hardware Inventory"   ($cWhite)   ($cWhite) $w2;
    $mR6C3 = FormatCmdPair "[NT] NT Kernel Audit" "[Q] Exit Console"       ($cWhite)   ($cRed) $w3;

    $mR7C1 = FormatCmdPair "[ET] ETW Trace Control" "[CD] Crash Dump Audit" ($cMagenta) ($cMagenta) $w1;
    $mR7C2 = FormatCmdPair "[DR] Driver Integrity"  "[PC] PDH Counter Sampler" ($cMagenta) ($cMagenta) $w2;
    $mR7C3 = FormatCmdPair "[SR] Reliability Audit" "[DI] Toolchain Inventory" ($cMagenta) ($cMagenta) $w3;
    $mR8C1 = FormatCmdPair "[WF] Wi-Fi Diagnostics" "[CP] CPU Topology" ($cGreen) ($cGreen) $w1;
    $mR8C2 = FormatCmdPair "[ER] Energy Diagnostics" "[CI] Code Integrity" ($cCyan) ($cCyan) $w2;
    $mR8C3 = FormatCmdPair "[SI] System Integrity" "[IR] DPC / ISR Sampler" ($cYellow) ($cYellow) $w3;

    $cmdLine1 = ($cCyan) + ($V) + ($cReset) + " " + ($mR1C1) + " " + ($cGray) + ($V) + ($cReset) + " " + ($mR1C2) + " " + ($cGray) + ($V) + ($cReset) + " " + ($mR1C3) + " " + ($cCyan) + ($V) + ($cReset);
    $cmdLine2 = ($cCyan) + ($V) + ($cReset) + " " + ($mR2C1) + " " + ($cGray) + ($V) + ($cReset) + " " + ($mR2C2) + " " + ($cGray) + ($V) + ($cReset) + " " + ($mR2C3) + " " + ($cCyan) + ($V) + ($cReset);
    $cmdLine3 = ($cCyan) + ($V) + ($cReset) + " " + ($mR3C1) + " " + ($cGray) + ($V) + ($cReset) + " " + ($mR3C2) + " " + ($cGray) + ($V) + ($cReset) + " " + ($mR3C3) + " " + ($cCyan) + ($V) + ($cReset);
    $cmdLine4 = ($cCyan) + ($V) + ($cReset) + " " + ($mR4C1) + " " + ($cGray) + ($V) + ($cReset) + " " + ($mR4C2) + " " + ($cGray) + ($V) + ($cReset) + " " + ($mR4C3) + " " + ($cCyan) + ($V) + ($cReset);
    $cmdLine5 = ($cCyan) + ($V) + ($cReset) + " " + ($mR5C1) + " " + ($cGray) + ($V) + ($cReset) + " " + ($mR5C2) + " " + ($cGray) + ($V) + ($cReset) + " " + ($mR5C3) + " " + ($cCyan) + ($V) + ($cReset);
    $cmdLine6 = ($cCyan) + ($V) + ($cReset) + " " + ($mR6C1) + " " + ($cGray) + ($V) + ($cReset) + " " + ($mR6C2) + " " + ($cGray) + ($V) + ($cReset) + " " + ($mR6C3) + " " + ($cCyan) + ($V) + ($cReset);
    $cmdLine7 = ($cCyan) + ($V) + ($cReset) + " " + ($mR7C1) + " " + ($cGray) + ($V) + ($cReset) + " " + ($mR7C2) + " " + ($cGray) + ($V) + ($cReset) + " " + ($mR7C3) + " " + ($cCyan) + ($V) + ($cReset);
    $cmdLine8 = ($cCyan) + ($V) + ($cReset) + " " + ($mR8C1) + " " + ($cGray) + ($V) + ($cReset) + " " + ($mR8C2) + " " + ($cGray) + ($V) + ($cReset) + " " + ($mR8C3) + " " + ($cCyan) + ($V) + ($cReset);

    $null = $sb.AppendLine(($cmdLine1));
    $null = $sb.AppendLine(($cmdLine2));
    $null = $sb.AppendLine(($cmdLine3));
    $null = $sb.AppendLine(($cmdLine4));
    $null = $sb.AppendLine(($cmdLine5));
    $null = $sb.AppendLine(($cmdLine6));
    $null = $sb.AppendLine(($cmdLine7));
    $null = $sb.AppendLine(($cmdLine8));
    $null = $sb.AppendLine(($cCyan + $boxBorder + $cReset));
    $footerMessage = "[ TELEMETRY ENGINE ACTIVE " + $V + " PRESS ANY KEY TO OPEN COMMAND PROMPT ]"
    $footerFormatted = FitPlain (" " + $footerMessage) $inner
    $null = $sb.AppendLine(($cCyan + $V + $cReset + $cGray + $footerFormatted + $cReset + $cCyan + $V + $cReset))

    # Render the complete fixed-width frame centered in the current viewport.
    $frameText = $sb.ToString()
    $renderLines = [regex]::Split(
        $frameText.TrimEnd([char[]]@([char]13, [char]10)),
        '\r?\n'
    )
    $frameHeight = $renderLines.Count

    # The full dashboard frame is 50 rows. At exactly that height, draw the last
    # row without a trailing newline so the console does not scroll it away.
    $compactMode = ($viewportWidth -lt 154 -or $viewportHeight -lt $frameHeight)
    if ($compactMode) {
        try { [System.Console]::CursorVisible = $false } catch {}
        $safeWidth = [int][math]::Max(1, $viewportWidth)
        $renderLimit = [int][math]::Max(1, $viewportHeight - 1)
        $compactLines = [System.Collections.Generic.List[string]]::new()
        $null = $compactLines.Add((FitPlain "WINDOWS NT DIAGNOSTIC CONSOLE v5.5 | COMPACT TELEMETRY" $safeWidth))
        $null = $compactLines.Add(("-" * $safeWidth))

        if ($script:WntdcCompactShowApps) {
            $compactAppPageSize = [int][math]::Max(1, [math]::Min(12, $renderLimit - 5))
            $script:WntdcCompactAppsPageSize = $compactAppPageSize
            $compactAppPages = [int][math]::Max(1, [math]::Ceiling($thirdPartyApps.Count / [double]$compactAppPageSize))
            $script:WntdcCompactAppsPageCount = $compactAppPages
            if ($currentPage -ge $compactAppPages) { $currentPage = 0 }
            $compactAppStart = $currentPage * $compactAppPageSize
            $null = $compactLines.Add((FitPlain ("[ THIRD-PARTY APPLICATION INVENTORY | PAGE " + ($currentPage + 1) + "/" + $compactAppPages + " | TOTAL " + $thirdPartyApps.Count + " ]") $safeWidth))

            if ($thirdPartyApps.Count -eq 0) {
                $null = $compactLines.Add((FitPlain "No third-party applications were discovered." $safeWidth))
            } else {
                $compactAppEnd = [math]::Min($thirdPartyApps.Count - 1, $compactAppStart + $compactAppPageSize - 1)
                for ($appIndex = $compactAppStart; $appIndex -le $compactAppEnd; $appIndex++) {
                    $appEntry = $thirdPartyApps[$appIndex]
                    $appState = if ($appEntry["CurrentStatus"]) { [string]$appEntry["CurrentStatus"] } else { "UNKNOWN" }
                    $appLine = ("[{0}] {1} | {2}" -f $appEntry["ID"], $appEntry["Name"], $appState)
                    $null = $compactLines.Add((FitPlain $appLine $safeWidth))
                }
            }
            $script:WntdcCompactRowsPerPage = $compactAppPageSize
            $script:WntdcCompactRowOffset = 0
            $null = $compactLines.Add(("-" * $safeWidth))
            $null = $compactLines.Add((FitPlain "P = next app page | C1/C2/C3 = telemetry | APPS = inventory | Q = exit" $safeWidth))
        } else {
            $paneRows = 24
            $visibleDataRows = [int][math]::Max(1, $renderLimit - 5)
            $script:WntdcCompactRowsPerPage = $visibleDataRows
            $maxRowOffset = [math]::Max(0, $paneRows - $visibleDataRows)
            if ($script:WntdcCompactRowOffset -gt $maxRowOffset) { $script:WntdcCompactRowOffset = 0 }
            if ($script:WntdcCompactRowOffset -lt 0) { $script:WntdcCompactRowOffset = 0 }

            $panelLabel = ""
            if ($safeWidth -ge 150) {
                $panelLabel = "C1 + C2 + C3"
                $null = $compactLines.Add((FitPlain ("[ ALL SUBSYSTEMS | ROWS " + ($script:WntdcCompactRowOffset + 1) + "-" + ([math]::Min(24, $script:WntdcCompactRowOffset + $visibleDataRows)) + "/24 ]") $safeWidth))
                $dataEnd = [math]::Min(23, $script:WntdcCompactRowOffset + $visibleDataRows - 1)
                for ($rowIndex = $script:WntdcCompactRowOffset; $rowIndex -le $dataEnd; $rowIndex++) {
                    $leftText = Remove-WntdcAnsiCodes ([string]$col1[$rowIndex])
                    $midText = Remove-WntdcAnsiCodes ([string]$col2[$rowIndex])
                    $rightText = Remove-WntdcAnsiCodes ([string]$col3[$rowIndex])
                    $combined = (FitPlain $leftText $w1) + " | " + (FitPlain $midText $w2) + " | " + (FitPlain $rightText $w3)
                    $null = $compactLines.Add((FitPlain $combined $safeWidth))
                }
            } elseif ($safeWidth -ge 100) {
                switch ([int]$script:WntdcCompactPane) {
                    1 { $leftPane = $col2; $rightPane = $col3; $panelLabel = "C2 + C3" }
                    2 { $leftPane = $col3; $rightPane = $col1; $panelLabel = "C3 + C1" }
                    default { $leftPane = $col1; $rightPane = $col2; $panelLabel = "C1 + C2" }
                }
                $halfWidth = [int][math]::Floor(($safeWidth - 3) / 2)
                $otherWidth = $safeWidth - $halfWidth - 3
                $null = $compactLines.Add((FitPlain ("[ SUBSYSTEMS " + $panelLabel + " | ROWS " + ($script:WntdcCompactRowOffset + 1) + "-" + ([math]::Min(24, $script:WntdcCompactRowOffset + $visibleDataRows)) + "/24 ]") $safeWidth))
                $dataEnd = [math]::Min(23, $script:WntdcCompactRowOffset + $visibleDataRows - 1)
                for ($rowIndex = $script:WntdcCompactRowOffset; $rowIndex -le $dataEnd; $rowIndex++) {
                    $leftText = Remove-WntdcAnsiCodes ([string]$leftPane[$rowIndex])
                    $rightText = Remove-WntdcAnsiCodes ([string]$rightPane[$rowIndex])
                    $combined = (FitPlain $leftText $halfWidth) + " | " + (FitPlain $rightText $otherWidth)
                    $null = $compactLines.Add((FitPlain $combined $safeWidth))
                }
            } else {
                $paneData = switch ([int]$script:WntdcCompactPane) {
                    1 { $col2; $panelLabel = "C2 - GRAPHICS / STORAGE" }
                    2 { $col3; $panelLabel = "C3 - PROCESS / SECURITY" }
                    default { $col1; $panelLabel = "C1 - OS / CPU / MEMORY" }
                }
                $null = $compactLines.Add((FitPlain ("[ " + $panelLabel + " | ROWS " + ($script:WntdcCompactRowOffset + 1) + "-" + ([math]::Min(24, $script:WntdcCompactRowOffset + $visibleDataRows)) + "/24 ]") $safeWidth))
                $dataEnd = [math]::Min(23, $script:WntdcCompactRowOffset + $visibleDataRows - 1)
                for ($rowIndex = $script:WntdcCompactRowOffset; $rowIndex -le $dataEnd; $rowIndex++) {
                    $plainLine = Remove-WntdcAnsiCodes ([string]$paneData[$rowIndex])
                    $null = $compactLines.Add((FitPlain $plainLine $safeWidth))
                }
            }
            $null = $compactLines.Add(("-" * $safeWidth))
            $helpText = "C1/C2/C3 panels | MORE/LESS rows | P APPS inventory | menu code/ID | Q exit"
            $null = $compactLines.Add((FitPlain $helpText $safeWidth))
        }

        # Clear once only when entering compact mode or changing viewport dimensions.
        $compactLayoutChanged = (
            $script:WntdcLastViewportWidth -ne $viewportWidth -or
            $script:WntdcLastViewportHeight -ne $viewportHeight -or
            $script:WntdcLastFrameHeight -ne -1
        )
        if ($compactLayoutChanged -and -not $isFirstRun) {
            try { [System.Console]::Clear() } catch {}
        }
        $script:WntdcLastViewportWidth = $viewportWidth
        $script:WntdcLastViewportHeight = $viewportHeight
        $script:WntdcLastFrameHeight = -1

        # Rewrite fixed rows in place; no full-screen Clear() on normal telemetry refresh.
        try { [System.Console]::SetCursorPosition(0, 0) } catch {}
        for ($renderIndex = 0; $renderIndex -lt $renderLimit; $renderIndex++) {
            $lineText = if ($renderIndex -lt $compactLines.Count) { [string]$compactLines[$renderIndex] } else { "" }
            $lineText = FitPlain $lineText $safeWidth
            if ($renderIndex -lt ($renderLimit - 1)) {
                [System.Console]::WriteLine($lineText)
            } else {
                [System.Console]::Write($lineText)
            }
        }
    } else {
        $layoutChanged = (
            $script:WntdcLastViewportWidth -ne $viewportWidth -or
            $script:WntdcLastViewportHeight -ne $viewportHeight -or
            $script:WntdcLastFrameHeight -ne $frameHeight
        )

        if ($layoutChanged -and -not $isFirstRun) {
            try { [System.Console]::Clear() } catch {}
        }

        $script:WntdcLastViewportWidth = $viewportWidth
        $script:WntdcLastViewportHeight = $viewportHeight
        $script:WntdcLastFrameHeight = $frameHeight
        try { [System.Console]::SetCursorPosition(0, 0) } catch {}
        for ($lineIndex = 0; $lineIndex -lt $renderLines.Count; $lineIndex++) {
            if ($lineIndex -lt ($renderLines.Count - 1)) {
                [System.Console]::WriteLine($renderLines[$lineIndex])
            } else {
                [System.Console]::Write($renderLines[$lineIndex])
            }
        }
    }

    # Release the process handles acquired for this refresh.
    foreach ($processHandle in $allProcs) {
        try { $processHandle.Dispose() } catch {}
    }

    $timer = 30;
    $action = $null;

    while (($timer) -gt 0) {
        if ([System.Console]::KeyAvailable) {
            try { [System.Console]::CursorVisible = $true; } catch {};
            if (-not $compactMode) {
                # Draw the prompt over the footer row so the full-height frame does not scroll.
                try {
                    [System.Console]::SetCursorPosition(0, $frameHeight - 1)
                    [System.Console]::Write(" " * [math]::Max(0, $viewportWidth - 1))
                    [System.Console]::SetCursorPosition(0, $frameHeight - 1)
                } catch {}
            }
            [System.Console]::Write((($cYellow) + "Command> " + ($cReset)));
            $action = Read-Host;
            $isFirstRun = $true;
            try { [System.Console]::CursorVisible = $false; } catch {};
            break;
        }
        # Redraw immediately when the window is resized or switched to full screen.
        try {
            if ([System.Console]::WindowWidth -ne $viewportWidth -or [System.Console]::WindowHeight -ne $viewportHeight) { break }
        } catch {}
        [System.Threading.Thread]::Sleep(100);
        $timer--;
    }

    if ($action) {
        $cmd = ($action.Trim()).ToUpper();
        if (($cmd) -eq "Q") { $exitDashboard = $true; }
        elseif (($cmd) -eq "C1") { $script:WntdcCompactPane = 0; $script:WntdcCompactShowApps = $false; $script:WntdcCompactRowOffset = 0; }
        elseif (($cmd) -eq "C2") { $script:WntdcCompactPane = 1; $script:WntdcCompactShowApps = $false; $script:WntdcCompactRowOffset = 0; }
        elseif (($cmd) -eq "C3") { $script:WntdcCompactPane = 2; $script:WntdcCompactShowApps = $false; $script:WntdcCompactRowOffset = 0; }
        elseif (($cmd) -eq "APPS" -or ($cmd) -eq "P APPS") { $script:WntdcCompactShowApps = $true; $currentPage = 0; }
        elseif (($cmd) -eq "P") {
            if ($compactMode) {
                if ($script:WntdcCompactShowApps) {
                    $appPageCount = [int][math]::Max(1, $script:WntdcCompactAppsPageCount)
                    $currentPage = ($currentPage + 1) % $appPageCount
                } else {
                    $script:WntdcCompactShowApps = $true
                    $currentPage = 0
                }
            } else {
                $currentPage = (($currentPage) + 1) % ($totalPages)
            }
        }
        elseif (($cmd) -eq "MORE" -and $compactMode -and -not $script:WntdcCompactShowApps) {
            $maxOffset = [math]::Max(0, 24 - [int]$script:WntdcCompactRowsPerPage)
            $script:WntdcCompactRowOffset = [math]::Min($maxOffset, $script:WntdcCompactRowOffset + [int]$script:WntdcCompactRowsPerPage)
        }
        elseif (($cmd) -eq "LESS" -and $compactMode -and -not $script:WntdcCompactShowApps) {
            $script:WntdcCompactRowOffset = [math]::Max(0, $script:WntdcCompactRowOffset - [int]$script:WntdcCompactRowsPerPage)
        }
        elseif (($cmd) -eq "R") {
            [System.Console]::WriteLine((($cCyan) + "[SYSTEM] Rescanning installed 3rd-party applications across drives..." + ($cReset)));
            $thirdPartyApps = DiscoverThirdPartyApps;
            $currentPage = 0;
        }
        elseif (($cmd) -eq "FI") { InvokeAuthenticodeVerifier; }
        elseif (($cmd) -eq "HO") { InvokeArpHostsAuditor; }
        elseif (($cmd) -eq "SH") { InvokeSmbShareAuditor; }
        elseif (($cmd) -eq "US") { InvokeUserSessionAuditor; }
        elseif (($cmd) -eq "FW") { InvokeFirewallAuditor; }
        elseif (($cmd) -eq "WU") { InvokeHotfixAuditor; }
        elseif (($cmd) -eq "BC") { InvokeBcdBootAuditor; }
        elseif (($cmd) -eq "PE") { InvokePcieBusInspector; }
        elseif (($cmd) -eq "O")  { InvokeProcessModulesInspector; }
        elseif (($cmd) -eq "J")  { InvokeScheduledTasksAuditor; }
        elseif (($cmd) -eq "X")  { InvokeDriverDeviceAuditor; }
        elseif (($cmd) -eq "Z")  { InvokeWorkstationBoost; }
        elseif (($cmd) -eq "I")  { InvokeDnsLatencyMatrix; }
        elseif (($cmd) -eq "V")  { InvokeSecurityPortAuditor; }
        elseif (($cmd) -eq "A")  { InvokeBatteryThermalReport; }
        elseif (($cmd) -eq "M")  { InvokeMemoryOptimizer; }
        elseif (($cmd) -eq "G")  { InvokeGpuPowerController; }
        elseif (($cmd) -eq "H")  { InvokeSmartHealth; }
        elseif (($cmd) -eq "U")  { InvokeStartupAudit; }
        elseif (($cmd) -eq "S")  { InvokeExecutableInventory; }
        elseif (($cmd) -eq "K")  { InvokeProcessTermination; }
        elseif (($cmd) -eq "F")  { InvokeNetworkFlush; }
        elseif (($cmd) -eq "C")  { InvokeTempClean; }
        elseif (($cmd) -eq "L")  { InvokeLogAudit; }
        elseif (($cmd) -eq "D")  { InvokeDiskInspector; }
        elseif (($cmd) -eq "B")  { InvokeSystemBenchmark; }
        elseif (($cmd) -eq "N")  { InvokeSocketInspector; }
        elseif (($cmd) -eq "W")  { InvokeServiceAudit; }
        elseif (($cmd) -eq "E")  { InvokeExportReport; }
        elseif (($cmd) -eq "T")  {
            try {
                Start-WntdcUserLevelApp -Path (Join-Path $env:WINDIR "System32\Taskmgr.exe")
                [Console]::WriteLine(($cGreen + "[+] Task Manager launch request submitted." + $cReset))
            } catch {
                [Console]::WriteLine(($cRed + "[TASK MANAGER ERROR] " + $_.Exception.Message + $cReset))
                WaitModuleReturn
            }
        }
        elseif (($cmd) -eq "HW") { InvokeHardwareInventory; }
        elseif (($cmd) -eq "NT") { InvokeWindowsInternalsAudit; }
        elseif (($cmd) -eq "ET") { InvokeEtwTraceControl; }
        elseif (($cmd) -eq "CD") { InvokeCrashDumpAudit; }
        elseif (($cmd) -eq "DR") { InvokeDriverIntegrityAudit; }
        elseif (($cmd) -eq "PC") { InvokePerformanceCounterSampler; }
        elseif (($cmd) -eq "SR") { InvokeSystemReliabilityAudit; }
        elseif (($cmd) -eq "DI") { InvokeDiagnosticToolInventory; }
        elseif (($cmd) -eq "WF") { InvokeWifiDiagnostics; }
        elseif (($cmd) -eq "CP") { InvokeCpuTopologyAudit; }
        elseif (($cmd) -eq "ER") { InvokeEnergyDiagnostics; }
        elseif (($cmd) -eq "CI") { InvokeCodeIntegrityAudit; }
        elseif (($cmd) -eq "SI") { InvokeSystemIntegrityVerify; }
        elseif (($cmd) -eq "IR") { InvokeInterruptDpcSampler; }
        else {
            $appMatched = $false
            $choices = $cmd.Split(" ");
            for ($cIdx = 0; ($cIdx) -lt ($choices.Length); $cIdx++) {
                $ch = ($choices[($cIdx)]).Trim();
                for ($pIdx = 0; ($pIdx) -lt ($thirdPartyApps.Count); $pIdx++) {
                    $selApp = $thirdPartyApps[($pIdx)];
                    if (($selApp["ID"]) -eq ($ch)) {
                        try {
                            Start-WntdcUserLevelApp -Path ([string]$selApp["Path"])
                            [System.Console]::WriteLine((($cGreen) + "[+] Launch requested (user-level shell): " + ($selApp["Name"]) + ($cReset)));
                        } catch {
                            [System.Console]::WriteLine((($cRed) + "[!] Launch failed: " + $_.Exception.Message + ($cReset)));
                        }
                        [System.Threading.Thread]::Sleep(1000);
                        $appMatched = $true;
                    }
                }
            }
            if (-not $appMatched) {
                [System.Console]::WriteLine(($cRed + "[!] Unknown command or application ID: " + $cmd + $cReset))
                [System.Threading.Thread]::Sleep(1200)
            }
        }
    }
    } catch {
        # One failed refresh or module must not close the whole console.
        [System.Console]::WriteLine($cRed + "[REFRESH ERROR] line $($_.InvocationInfo.ScriptLineNumber): $($_.Exception.Message) | hold Q to exit" + $cReset)
        [System.Threading.Thread]::Sleep(3000)
        try { if ([System.Console]::KeyAvailable -and [System.Console]::ReadKey($true).Key -eq 'Q') { $exitDashboard = $true } } catch {}
        $isFirstRun = $true
    }
}
} finally {
    # Always restore interactive console state and stop only the WPR session started by this script.
    try { [System.Console]::CursorVisible = $true } catch {}
    try { [Console]::ForegroundColor = $__wntdcOriginalForeground } catch {}
    try { [Console]::BackgroundColor = $__wntdcOriginalBackground } catch {}
    if ($script:WntdcWprStarted -and -not [string]::IsNullOrWhiteSpace($script:WntdcWprTracePath)) {
        $wprOnExit = Get-Command wpr.exe -ErrorAction SilentlyContinue
        if ($wprOnExit) {
            $finalTracePath = $script:WntdcWprTracePath
            $finalizeOutput = & $wprOnExit.Source -stop $finalTracePath "Windows NT Diagnostic Console trace finalized on exit" 2>&1
            if ($LASTEXITCODE -eq 0) {
                $script:WntdcExitNotice = "[ETW] Active trace saved: $finalTracePath"
                $script:WntdcWprStarted = $false
            } else {
                $script:WntdcExitNotice = "[ETW] Could not finalize the active trace. WPR may still be recording."
                $script:WntdcExitDetails = @($finalizeOutput | Select-Object -First 5)
            }
        }
    }
    try {
        if ($__wescOriginalTitle) { $Host.UI.RawUI.WindowTitle = $__wescOriginalTitle }
        else { $Host.UI.RawUI.WindowTitle = "PowerShell " + $PSVersionTable.PSVersion.ToString() }
    } catch {}
}

try { [System.Console]::CursorVisible = $true; } catch {};

[System.Console]::Clear();
[System.Console]::WriteLine((($cGreen) + "Windows NT Diagnostic Console v5.5 session terminated." + ($cReset)));
if ($script:WntdcExitNotice) {
    $exitColor = if ($script:WntdcExitNotice -match '^\[ETW\] Active trace saved') { $cGreen } else { $cRed };
    [System.Console]::WriteLine(($exitColor + $script:WntdcExitNotice + $cReset));
    foreach ($line in $script:WntdcExitDetails) { [System.Console]::WriteLine("  $line") }
    $null = Read-Host "Press Enter to close";
}



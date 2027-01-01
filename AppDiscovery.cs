using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace WntdcNative;

/// <summary>
/// Configurable application discovery filter policy.
/// Keeps legitimate tools visible (VS Code, Windows Terminal, PowerToys, Sysinternals, Docker, etc.)
/// while classifying services, helpers, updaters, and system components transparently.
/// </summary>
public sealed class AppDiscoveryConfig
{
    public bool ShowExcluded { get; set; }
    public bool ExcludeServices { get; set; } = true;
    public bool ExcludeHelpers { get; set; } = true;
    public bool ExcludeUpdaters { get; set; } = true;
    public bool ExcludeSystemComponents { get; set; } = true;
    public List<string> CustomExcludePatterns { get; set; } = new();
}

/// <summary>
/// Pure .NET / Registry / WScript.Shell COM application discovery engine (zero PowerShell).
/// Classifies every discovered binary with Source, Category, Publisher, and ExclusionReason.
/// </summary>
public static class AppDiscovery
{
    // Narrow, targeted exclusions — never blindly hide legitimate dev/system utilities
    private static readonly Regex UpdaterRegex = new(
        @"^(updater|update|edgeupdate|googleupdate|officeclicktorun)$|(unins000|uninstall|updater|auto.?update|clicktorun|crashhandler|crashreporter|errorreporter)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex InstallerRegex = new(
        @"^(setup|install|vcredist|vc_redist|dxsetup|directx|bootstrap|ieinstal|dismhost)$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex HelperRegex = new(
        @"(notification_helper|epicwebhelper|elevation_service|cephtmlengine|msedge_proxy|nmhproxy|gameoverlayui|unitycrashhandler|riotclientcrashhandler|nvcontainer|nvfvsdksvc|frameview)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex ServiceBinRegex = new(
        @"(nbfoundation|ambientsilent|terminalserver|mssense|mpcmdrun|compattelrunner|easyanticheat|vgtray|configsecuritypolicy|iediagcmd|createdump)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex SystemPathRegex = new(
        @"(\\Windows\\System32\\|\\Windows\\SysWOW64\\|\\Windows\\WinSxS\\|\\Temp\\|\\Installer\\|\\WindowsPowerShell\\|\\Reference Assemblies\\|\\MSBuild\\|\\PackageManagement\\|\\Google\\Update\\|\\EasyAntiCheat|\\NVIDIA Corporation\\FrameViewSDK|\\NVIDIA Corporation\\NvContainer|\\Microsoft Shared\\ClickToRun)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex DirExcludeRegex = new(
        @"^(\$?RECYCLE\.BIN|System Volume Information|Windows|ProgramData|Recovery|PerfLogs|Config\.Msi|ModifiableWindowsApps)$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex GenericExeRegex = new(
        @"^(app|main|launcher|client|start|game|bin)$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex StripVersionRegex = new(
        @"\s+\(x64\)|\s+\(x86\)|\s+\d+(\.\d+)+.*$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    // Explicitly allowed Microsoft/Power-User tools that older blanket publisher bans used to hide
    private static readonly Regex AllowListRegex = new(
        @"^(Code|WindowsTerminal|wt|PowerToys|devenv|WinDbg|ProcessExplorer|procexp|procexp64|procmon|procmon64|Autoruns|Autoruns64|pwsh|dotnet|explorer|taskmgr)$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Dictionary<string, string> FriendlyMap = new(StringComparer.OrdinalIgnoreCase)
    {
        ["7zFM"] = "7-Zip File Manager",
        ["acad"] = "Autodesk AutoCAD",
        ["Code"] = "Visual Studio Code",
        ["wt"] = "Windows Terminal",
        ["devenv"] = "Visual Studio",
        ["DefenderControl"] = "Defender Control",
        ["HoYoPlay"] = "HoYoPlay Launcher",
        ["gsudo"] = "Gsudo Elevation",
        ["Zen"] = "Zen Browser",
        ["chrome"] = "Google Chrome / Helium",
        ["GenshinImpact"] = "Genshin Impact",
        ["WorldOfTanks"] = "World of Tanks",
        ["steam"] = "Steam Client",
        ["Rainmeter"] = "Rainmeter Desktop",
        ["NVDisplay.Container"] = "SKIP_INTERNAL"
    };

    public static List<AppEntry> DiscoverApps() => DiscoverAppsDetailed(new AppDiscoveryConfig { ShowExcluded = false });

    public static List<AppEntry> DiscoverAppsDetailed(AppDiscoveryConfig? config = null)
    {
        config ??= new AppDiscoveryConfig();
        var customRegexes = new List<Regex>();
        foreach (var pat in config.CustomExcludePatterns)
        {
            if (string.IsNullOrWhiteSpace(pat)) continue;
            try { customRegexes.Add(new Regex(pat, RegexOptions.IgnoreCase | RegexOptions.Compiled)); }
            catch (ArgumentException ex) { DiagnosticLogger.Log(LogSeverity.Warning, "AppDiscovery:CustomFilter", $"Invalid regex '{pat}': {ex.Message}"); }
        }

        var list = new List<AppEntry>();
        var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seenNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        (string Category, string Reason) Classify(string name, string procName, string exePath, bool isSystemComponent)
        {
            if (AllowListRegex.IsMatch(procName))
                return ("Application", "");
            if (isSystemComponent)
                return ("SystemComponent", "Registry SystemComponent=1");
            if (SystemPathRegex.IsMatch(exePath))
                return ("SystemComponent", "System/Runtime path");
            if (InstallerRegex.IsMatch(procName))
                return ("Updater", "Installer/Redist executable");
            if (UpdaterRegex.IsMatch(procName) || UpdaterRegex.IsMatch(name))
                return ("Updater", "Updater/Uninstaller/Crash reporter");
            if (HelperRegex.IsMatch(procName) || HelperRegex.IsMatch(name))
                return ("Helper", "Companion helper process");
            if (ServiceBinRegex.IsMatch(procName))
                return ("Service", "Background service/agent binary");
            foreach (var rx in customRegexes)
            {
                if (rx.IsMatch(name) || rx.IsMatch(procName) || rx.IsMatch(exePath))
                    return ("Helper", $"Custom rule: {rx}");
            }
            return ("Application", "");
        }

        void TryAdd(string name, string exePath, string source, string publisher = "", bool isSystemComponent = false)
        {
            if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(exePath)) return;
            if (!exePath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) return;
            if (!File.Exists(exePath)) return;

            var procName = Path.GetFileNameWithoutExtension(exePath);
            if (FriendlyMap.TryGetValue(procName, out var mapped))
            {
                if (mapped == "SKIP_INTERNAL") return;
                name = mapped;
            }
            if (name.Length < 2) return;

            var (category, reason) = Classify(name, procName, exePath, isSystemComponent);
            var excluded = category switch
            {
                "Service" => config.ExcludeServices,
                "Helper" => config.ExcludeHelpers,
                "Updater" => config.ExcludeUpdaters,
                "SystemComponent" => config.ExcludeSystemComponents,
                _ => false
            };

            if (excluded && !config.ShowExcluded) return;
            if (seenPaths.Contains(exePath)) return;
            if (!excluded && seenNames.Contains(name)) return;

            seenPaths.Add(exePath);
            if (!excluded) seenNames.Add(name);

            list.Add(new AppEntry
            {
                Name = name,
                ProcessName = procName,
                Path = exePath,
                Source = source,
                Category = category,
                Publisher = publisher,
                IsExcluded = excluded,
                ExclusionReason = reason
            });
        }

        // 1. Start Menu & Desktop .lnk shortcuts via WScript.Shell COM
        object? wshObj = null;
        try
        {
            var shellType = Type.GetTypeFromProgID("WScript.Shell");
            if (shellType is not null)
            {
                wshObj = Activator.CreateInstance(shellType);
                dynamic? wsh = wshObj;
                var dirs = new (string Path, string Source)[]
                {
                    (Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"Microsoft\Windows\Start Menu\Programs"), "StartMenu (All)"),
                    (Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), @"Microsoft\Windows\Start Menu\Programs"), "StartMenu (User)"),
                    (Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "Desktop (User)"),
                    (Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory), "Desktop (All)")
                };

                foreach (var (dir, srcLabel) in dirs)
                {
                    if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) continue;
                    foreach (var lnk in SafeEnumerateFiles(dir, "*.lnk", 4))
                    {
                        try
                        {
                            var bName = Path.GetFileNameWithoutExtension(lnk).Trim();
                            if (bName.Length < 2) continue;
                            dynamic sc = wsh!.CreateShortcut(lnk);
                            string target = sc.TargetPath?.ToString() ?? "";
                            TryAdd(bName, target, srcLabel);
                        }
                        catch (Exception ex)
                        {
                            DiagnosticLogger.Log(LogSeverity.Warning, "AppDiscovery:Lnk", $"{Path.GetFileName(lnk)}: {ex.Message}");
                        }
                    }
                }
            }
        }
        catch (Exception ex)
        {
            DiagnosticLogger.Log(LogSeverity.Warning, "AppDiscovery:WScript", ex.Message);
        }
        finally
        {
            if (wshObj is not null)
            {
                try { Marshal.FinalReleaseComObject(wshObj); } catch { }
            }
        }

        // 2. Uninstall Registry keys (HKLM, WOW6432Node, HKCU)
        var regRoots = new (RegistryKey Root, string SubKey, string Source)[]
        {
            (Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "Registry (HKLM)"),
            (Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", "Registry (WOW64)"),
            (Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "Registry (HKCU)")
        };

        foreach (var (root, subKey, srcLabel) in regRoots)
        {
            try
            {
                using var k = root.OpenSubKey(subKey);
                if (k is null) continue;
                foreach (var childName in k.GetSubKeyNames())
                {
                    try
                    {
                        using var item = k.OpenSubKey(childName);
                        if (item is null) continue;
                        var dName = item.GetValue("DisplayName")?.ToString() ?? "";
                        if (string.IsNullOrWhiteSpace(dName)) continue;
                        dName = StripVersionRegex.Replace(dName, "").Trim();
                        var sysComp = Convert.ToInt32(item.GetValue("SystemComponent") ?? 0) == 1;
                        var pub = item.GetValue("Publisher")?.ToString()?.Trim() ?? "";

                        string exeCandidate = "";
                        var iconStr = item.GetValue("DisplayIcon")?.ToString() ?? "";
                        if (!string.IsNullOrWhiteSpace(iconStr))
                        {
                            var clean = iconStr.Split(',')[0].Replace("\"", "").Trim();
                            if (clean.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && File.Exists(clean))
                                exeCandidate = clean;
                        }

                        if (string.IsNullOrEmpty(exeCandidate))
                        {
                            var loc = (item.GetValue("InstallLocation")?.ToString() ?? "").Replace("\"", "").Trim();
                            if (!string.IsNullOrEmpty(loc) && Directory.Exists(loc))
                            {
                                foreach (var f in SafeEnumerateFiles(loc, "*.exe", 2))
                                {
                                    var bn = Path.GetFileNameWithoutExtension(f);
                                    if (!UpdaterRegex.IsMatch(bn) && !InstallerRegex.IsMatch(bn))
                                    {
                                        exeCandidate = f;
                                        break;
                                    }
                                }
                            }
                        }

                        TryAdd(dName, exeCandidate, srcLabel, pub, sysComp);
                    }
                    catch (Exception ex)
                    {
                        DiagnosticLogger.Log(LogSeverity.Warning, $"AppDiscovery:Reg:{childName}", ex.Message);
                    }
                }
            }
            catch (Exception ex)
            {
                DiagnosticLogger.Log(LogSeverity.Warning, $"AppDiscovery:{srcLabel}", ex.Message);
            }
        }

        // 3. Program Files & Secondary Fixed Drive roots
        var roots = new List<(string Path, string Source)>();
        void AddRoot(string? p, string src) { if (!string.IsNullOrWhiteSpace(p) && Directory.Exists(p)) roots.Add((p, src)); }

        AddRoot(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "ProgramFiles");
        AddRoot(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "ProgramFiles (x86)");
        AddRoot(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs"), "LocalPrograms");
        AddRoot(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "imput"), "LocalApps");

        foreach (var drive in DriveInfo.GetDrives().Where(d => d.IsReady && d.DriveType == DriveType.Fixed))
        {
            if (drive.Name.StartsWith("C:\\", StringComparison.OrdinalIgnoreCase)) continue;
            AddRoot(drive.Name, $"Drive {drive.Name.TrimEnd('\\')}");
            AddRoot(Path.Combine(drive.Name, "Games"), $"Games ({drive.Name.TrimEnd('\\')})");
            AddRoot(Path.Combine(drive.Name, "Program Files"), $"Drive {drive.Name.TrimEnd('\\')}");
            AddRoot(Path.Combine(drive.Name, "Program Files (x86)"), $"Drive {drive.Name.TrimEnd('\\')}");
        }

        foreach (var (rootDir, srcLabel) in roots.DistinctBy(r => r.Path, StringComparer.OrdinalIgnoreCase))
        {
            IEnumerable<string> subDirs;
            try { subDirs = Directory.EnumerateDirectories(rootDir); }
            catch (Exception ex)
            {
                DiagnosticLogger.Log(LogSeverity.Warning, "AppDiscovery:Dir", $"{rootDir}: {ex.Message}");
                continue;
            }

            foreach (var folder in subDirs)
            {
                try
                {
                    var folderName = Path.GetFileName(folder.TrimEnd('\\')).TrimStart('$');
                    if (DirExcludeRegex.IsMatch(folderName)) continue;

                    foreach (var exeFile in SafeEnumerateFiles(folder, "*.exe", 1))
                    {
                        var fi = new FileInfo(exeFile);
                        if (fi.Length < 200_000) continue;
                        var bn = Path.GetFileNameWithoutExtension(exeFile);
                        string friendly = FriendlyMap.TryGetValue(bn, out var m) ? m
                            : (bn.Length > 3 && !GenericExeRegex.IsMatch(bn)) ? bn : folderName;
                        TryAdd(friendly, exeFile, srcLabel);
                        break;
                    }
                }
                catch (Exception ex)
                {
                    DiagnosticLogger.Log(LogSeverity.Warning, "AppDiscovery:Scan", $"{folder}: {ex.Message}");
                }
            }
        }

        var sorted = list
            .OrderBy(a => a.IsExcluded ? 1 : 0)
            .ThenBy(a => a.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
        for (var i = 0; i < sorted.Count; i++) sorted[i].Id = i + 1;
        RefreshRunningState(sorted);
        return sorted;
    }

    public static void RefreshRunningState(List<AppEntry> apps)
    {
        var running = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var procs = Process.GetProcesses();
        try
        {
            foreach (var p in procs)
            {
                try { running.Add(p.ProcessName); } catch { }
            }
        }
        finally
        {
            foreach (var p in procs) p.Dispose();
        }
        foreach (var app in apps)
            app.Status = running.Contains(app.ProcessName) ? "RUNNING" : "STOPPED";
    }

    /// <summary>
    /// Broker user-level launches through Explorer when elevated so target apps never inherit admin tokens.
    /// Logs every launch attempt to DiagnosticLogger.
    /// </summary>
    public static void LaunchUserLevelApp(string path)
    {
        var elev = DiagnosticsEngine.IsElevated();
        if (!File.Exists(path))
        {
            DiagnosticLogger.AuditAction("LaunchApp", path, false, "File not found", elev);
            throw new FileNotFoundException($"Executable not found: {path}");
        }

        if (elev)
        {
            var explorer = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe");
            if (!File.Exists(explorer))
                throw new FileNotFoundException($"Explorer shell not found: {explorer}");

            using var cur = Process.GetCurrentProcess();
            var sessionId = cur.SessionId;
            var hasExplorer = Process.GetProcessesByName("explorer").Any(p =>
            {
                try { return p.SessionId == sessionId; }
                finally { p.Dispose(); }
            });
            if (!hasExplorer)
                throw new InvalidOperationException("No Explorer shell exists in this session to broker a standard-user launch.");

            Process.Start(new ProcessStartInfo(explorer, $"\"{path}\"") { UseShellExecute = true });
            DiagnosticLogger.AuditAction("LaunchApp", path, true, "Brokered standard-user launch via Explorer", true);
            return;
        }

        Process.Start(new ProcessStartInfo(path) { UseShellExecute = true });
        DiagnosticLogger.AuditAction("LaunchApp", path, true, "Launched directly in standard-user context", false);
    }

    public static void OpenInExplorer(string path)
    {
        if (File.Exists(path))
            Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{path}\"") { UseShellExecute = true });
        else if (Directory.Exists(path))
            Process.Start(new ProcessStartInfo("explorer.exe", $"\"{path}\"") { UseShellExecute = true });
    }

    private static IEnumerable<string> SafeEnumerateFiles(string root, string pattern, int maxDepth)
    {
        var queue = new Queue<(string Dir, int Depth)>();
        queue.Enqueue((root, 0));
        while (queue.Count > 0)
        {
            var (dir, depth) = queue.Dequeue();
            string[] files;
            try { files = Directory.GetFiles(dir, pattern); }
            catch { continue; }
            foreach (var f in files) yield return f;

            if (depth >= maxDepth) continue;
            string[] subs;
            try { subs = Directory.GetDirectories(dir); }
            catch { continue; }
            foreach (var s in subs) queue.Enqueue((s, depth + 1));
        }
    }
}

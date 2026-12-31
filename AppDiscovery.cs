using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace WntdcNative;

/// <summary>
/// Full port of DiscoverThirdPartyApps and Start-WntdcUserLevelApp from
/// Windows_NT_Diagnostic_Console_v5_5.ps1 using pure .NET / Registry / WScript.Shell COM.
/// Zero PowerShell invocations.
/// </summary>
public static class AppDiscovery
{
    private static readonly Regex ExcludeNameRegex = new(
        @"^(uninstall|unins000|updater|update|setup|install|crash|reporter|vcredist|vc_redist|dxsetup|directx|edgeupdate|onedrive|cortana|diagnostics|readme|manual|license|website|feedback|error|daemon|bootstrap|unitycrashhandler|cephtmlengine|notification_helper|elevation_service|createdump|configsecuritypolicy|iediagcmd|ieinstal|imagingdevices|mpcmdrun|msedge_proxy|msinfo32|mssense|msi_ambientsilent|msi center sdk|msi nbfoundation service|easyanticheat_eos|easyanticheat|gameoverlayui|googleupdate|integratedoffice|msi_warningnotice|msi\.terminalserver|steamerrorreporter|steamservice|epicwebhelper|riotclientcrashhandler|vgtray|nvcontainer|nvfvsdksvc_x64|nvidia frameview sdk|officeclicktorun|appactions|compattelrunner|dismhost|presentmon_x64|program files|program files \(x86\)|common files|windows|system32|realtek|intel|amd)$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex ExcludeSubRegex = new(
        @"(uninstall|unins000|crashhandler|crashreporter|updater|vcredist|vc_redist|dxsetup|configsecuritypolicy|iediagcmd|ieinstal|imagingdevices|mpcmdrun|msedge_proxy|msinfo32|mssense|nbfoundation|ambientsilent|center sdk|diagnostic|elevation_service|helper|easyanticheat|gameoverlayui|googleupdate|integratedoffice|warningnotice|terminalserver|errorreporter|webhelper|nvcontainer|nvfvsdksvc|frameview|officeclicktorun|clicktorun|telemetry|service|broker|agent|runner|realtek|ethernet controller|audio console|bluetooth|chipset|\bmei\b|\brst\b|dptf|nahimic|soundblaster|driver|redist|prereq|nmhproxy|language preferences)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex ExcludePathRegex = new(
        @"(\\Windows\\|\\Microsoft\\Edge|\\WindowsApps\\|\\Temp\\|\\Installer\\|\\Common Files\\|\\Windows Defender|\\Internet Explorer\\|\\Windows Mail\\|\\Windows Media Player\\|\\Windows NT\\|\\Windows Photo Viewer\\|\\Windows Security\\|\\WindowsPowerShell\\|\\ModifiableWindowsApps\\|\\Reference Assemblies\\|\\MSBuild\\|\\dotnet\\|\\PackageManagement\\|\\Windows Kits\\|\\Google\\Update\\|\\EasyAntiCheat|\\NVIDIA Corporation\\FrameViewSDK|\\NVIDIA Corporation\\NvContainer|\\Microsoft Shared\\ClickToRun|\\Realtek\\|\\Intel\\|\\AMD\\)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex PublisherExcludeRegex = new(
        @"^(Microsoft|Microsoft Corporation|Windows|Realtek|Intel|Intel Corporation|Advanced Micro Devices)$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex DirExcludeRegex = new(
        @"^(RECYCLE\.BIN|System Volume Information|Windows|ProgramData|Program Files|Program Files \(x86\)|Recovery|PerfLogs|Config\.Msi|MSI|NVIDIA Corporation|Microsoft|Common Files|Realtek|Intel|AMD|ModifiableWindowsApps|WindowsApps)$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex GenericExeRegex = new(
        @"^(app|main|launcher|client|start|game|bin)$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex StripVersionRegex = new(
        @"\s+\(x64\)|\s+\(x86\)|\s+\d+(\.\d+)+.*$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Dictionary<string, string> FriendlyMap = new(StringComparer.OrdinalIgnoreCase)
    {
        ["7zFM"] = "7-Zip File Manager",
        ["acad"] = "Autodesk AutoCAD",
        ["DefenderControl"] = "Defender Control",
        ["HoYoPlay"] = "HoYoPlay Launcher",
        ["gsudo"] = "Gsudo Elevation",
        ["pwsh"] = "PowerShell 7 (x64)",
        ["Zen"] = "Zen Browser",
        ["chrome"] = "Google Chrome / Helium",
        ["GenshinImpact"] = "Genshin Impact",
        ["WorldOfTanks"] = "World of Tanks",
        ["steam"] = "Steam Client",
        ["Rainmeter"] = "Rainmeter Desktop",
        ["NVDisplay.Container"] = "SKIP_INTERNAL"
    };

    public static List<AppEntry> DiscoverApps()
    {
        var list = new List<AppEntry>();
        var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seenNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void TryAdd(string name, string exePath)
        {
            if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(exePath)) return;
            if (!exePath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) return;
            if (ExcludePathRegex.IsMatch(exePath)) return;
            if (!File.Exists(exePath)) return;

            var procName = Path.GetFileNameWithoutExtension(exePath);
            if (ExcludeNameRegex.IsMatch(procName) || ExcludeSubRegex.IsMatch(procName)) return;

            if (FriendlyMap.TryGetValue(procName, out var mapped))
            {
                if (mapped == "SKIP_INTERNAL") return;
                name = mapped;
            }

            if (name.Length < 2 || ExcludeNameRegex.IsMatch(name) || ExcludeSubRegex.IsMatch(name)) return;
            if (seenPaths.Contains(exePath) || seenNames.Contains(name)) return;

            seenPaths.Add(exePath);
            seenNames.Add(name);
            list.Add(new AppEntry { Name = name, ProcessName = procName, Path = exePath });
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
                var dirs = new[]
                {
                    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"Microsoft\Windows\Start Menu\Programs"),
                    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), @"Microsoft\Windows\Start Menu\Programs"),
                    Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
                    Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory)
                };

                foreach (var dir in dirs)
                {
                    if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) continue;
                    foreach (var lnk in SafeEnumerateFiles(dir, "*.lnk", 4))
                    {
                        try
                        {
                            var bName = Path.GetFileNameWithoutExtension(lnk).Trim();
                            if (bName.Length < 2 || ExcludeNameRegex.IsMatch(bName) || ExcludeSubRegex.IsMatch(bName)) continue;
                            dynamic sc = wsh!.CreateShortcut(lnk);
                            string target = sc.TargetPath?.ToString() ?? "";
                            TryAdd(bName, target);
                        }
                        catch { }
                    }
                }
            }
        }
        catch { }
        finally
        {
            if (wshObj is not null)
            {
                try { Marshal.FinalReleaseComObject(wshObj); } catch { }
            }
        }

        // 2. Uninstall Registry keys (HKLM, WOW6432Node, HKCU)
        var regRoots = new (RegistryKey Root, string SubKey)[]
        {
            (Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
            (Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
            (Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall")
        };

        foreach (var (root, subKey) in regRoots)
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
                        if (ExcludeNameRegex.IsMatch(dName) || ExcludeSubRegex.IsMatch(dName)) continue;
                        if (Convert.ToInt32(item.GetValue("SystemComponent") ?? 0) == 1) continue;
                        var pub = item.GetValue("Publisher")?.ToString() ?? "";
                        if (PublisherExcludeRegex.IsMatch(pub)) continue;

                        string exeCandidate = "";
                        var iconStr = item.GetValue("DisplayIcon")?.ToString() ?? "";
                        if (!string.IsNullOrWhiteSpace(iconStr))
                        {
                            var clean = iconStr.Split(',')[0].Replace("\"", "").Trim();
                            if (clean.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) &&
                                File.Exists(clean) &&
                                !ExcludeSubRegex.IsMatch(clean) &&
                                !ExcludePathRegex.IsMatch(clean))
                            {
                                exeCandidate = clean;
                            }
                        }

                        if (string.IsNullOrEmpty(exeCandidate))
                        {
                            var loc = (item.GetValue("InstallLocation")?.ToString() ?? "").Replace("\"", "").Trim();
                            if (!string.IsNullOrEmpty(loc) && Directory.Exists(loc))
                            {
                                foreach (var f in SafeEnumerateFiles(loc, "*.exe", 2))
                                {
                                    var bn = Path.GetFileNameWithoutExtension(f);
                                    if (!ExcludeNameRegex.IsMatch(bn) && !ExcludeSubRegex.IsMatch(bn))
                                    {
                                        exeCandidate = f;
                                        break;
                                    }
                                }
                            }
                        }

                        TryAdd(dName, exeCandidate);
                    }
                    catch { }
                }
            }
            catch { }
        }

        // 3. Program Files & Secondary Fixed Drive roots
        var roots = new List<string>();
        void AddRoot(string? p) { if (!string.IsNullOrWhiteSpace(p) && Directory.Exists(p)) roots.Add(p); }

        AddRoot(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
        AddRoot(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86));
        AddRoot(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs"));
        AddRoot(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "imput"));

        foreach (var drive in DriveInfo.GetDrives().Where(d => d.IsReady && d.DriveType == DriveType.Fixed))
        {
            if (drive.Name.StartsWith("C:\\", StringComparison.OrdinalIgnoreCase)) continue;
            AddRoot(drive.Name);
            AddRoot(Path.Combine(drive.Name, "Games"));
            AddRoot(Path.Combine(drive.Name, "Program Files"));
            AddRoot(Path.Combine(drive.Name, "Program Files (x86)"));
        }

        foreach (var rootDir in roots.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            IEnumerable<string> subDirs;
            try { subDirs = Directory.EnumerateDirectories(rootDir); }
            catch { continue; }

            foreach (var folder in subDirs)
            {
                try
                {
                    if (ExcludePathRegex.IsMatch(folder)) continue;
                    var folderName = Path.GetFileName(folder.TrimEnd('\\')).TrimStart('$');
                    if (DirExcludeRegex.IsMatch(folderName)) continue;

                    foreach (var exeFile in SafeEnumerateFiles(folder, "*.exe", 1))
                    {
                        var fi = new FileInfo(exeFile);
                        if (fi.Length < 307_200) continue;
                        var bn = Path.GetFileNameWithoutExtension(exeFile);
                        if (ExcludeNameRegex.IsMatch(bn) || ExcludeSubRegex.IsMatch(bn)) continue;
                        if (ExcludePathRegex.IsMatch(exeFile)) continue;

                        string friendly = FriendlyMap.TryGetValue(bn, out var m) ? m
                            : (bn.Length > 3 && !GenericExeRegex.IsMatch(bn)) ? bn : folderName;
                        TryAdd(friendly, exeFile);
                        break;
                    }
                }
                catch { }
            }
        }

        var sorted = list.OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase).ToList();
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
    /// Exact port of Start-WntdcUserLevelApp: when running elevated, broker the launch
    /// through the interactive Explorer shell so apps don't inherit Administrator privileges.
    /// </summary>
    public static void LaunchUserLevelApp(string path)
    {
        if (!File.Exists(path))
            throw new FileNotFoundException($"Executable not found: {path}");

        if (DiagnosticsEngine.IsElevated())
        {
            var explorer = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe");
            if (!File.Exists(explorer))
                throw new FileNotFoundException($"Explorer shell not found: {explorer}");

            var sessionId = Process.GetCurrentProcess().SessionId;
            var hasExplorer = Process.GetProcessesByName("explorer").Any(p =>
            {
                try { return p.SessionId == sessionId; }
                finally { p.Dispose(); }
            });
            if (!hasExplorer)
                throw new InvalidOperationException("No Explorer shell exists in this session to broker a standard-user launch.");

            Process.Start(new ProcessStartInfo(explorer, $"\"{path}\"") { UseShellExecute = true });
            return;
        }

        Process.Start(new ProcessStartInfo(path) { UseShellExecute = true });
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

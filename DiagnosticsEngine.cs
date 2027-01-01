using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.IO;
using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace WntdcNative;

/// <summary>
/// Complete zero-PowerShell native Win32 + Registry + WMI/COM diagnostic & control engine
/// porting ALL modules from Windows_NT_Diagnostic_Console_v5_5.ps1.
/// </summary>
public sealed class DiagnosticsEngine
{
    public static readonly HashSet<string> ProtectedProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "System", "Idle", "Registry", "smss", "csrss", "wininit", "services", "lsass",
        "winlogon", "svchost", "dwm", "fontdrvhost", "Memory Compression", "spoolsv",
        "MsMpEng", "explorer"
    };

    private ulong _prevIdle, _prevKernel, _prevUser;
    private readonly Dictionary<int, (double CpuMs, long StartTicks, string Name)> _procCpuPrev = new();
    private DateTime _procSampleTime = DateTime.UtcNow;

    // Thread-safe caches for snappy page/tab switching
    private static readonly ConcurrentDictionary<int, (string Path, long Tick)> _pidPathCache = new();
    private static readonly object _cacheLock = new();
    private static SystemSnapshot? _staticHwCache;
    private static (List<ServiceRow> Data, DateTime At)? _servicesCache;
    private static (List<DriverRow> Data, DateTime At)? _signedDriversCache;
    private static (List<HotfixRow> Data, DateTime At)? _hotfixesCache;
    private static (SecurityPosture Data, DateTime At)? _securityCache;
    private static (List<PhysicalDiskRow> Data, DateTime At)? _diskHealthCache;
    private static (List<HardwareRow> Data, DateTime At)? _hardwareCache;
    private static ((List<PcieSlotRow> Slots, List<UsbControllerRow> Usb) Data, DateTime At)? _pcieUsbCache;
    private static (List<PowerPlanRow> Data, DateTime At)? _powerPlansCache;
    private static List<ToolRow>? _toolchainCache;

    public bool WprTraceOwnedByConsole { get; private set; }
    public string? WprTraceOutputPath { get; private set; }
    public static string LastEventLogError { get; private set; } = "";

    public static void InvalidateDynamicCaches()
    {
        lock (_cacheLock)
        {
            _servicesCache = null;
            _signedDriversCache = null;
            _hotfixesCache = null;
            _securityCache = null;
            _diskHealthCache = null;
            _hardwareCache = null;
            _pcieUsbCache = null;
            _powerPlansCache = null;
            _toolchainCache = null;
        }
    }

    public static string TryGetProcessPathFast(int pid)
    {
        if (pid <= 4) return "";
        var nowTick = Environment.TickCount64;
        if (_pidPathCache.TryGetValue(pid, out var cached) && nowTick - cached.Tick < 60_000)
            return cached.Path;

        string path = "";
        var hProc = NativeMethods.OpenProcess(NativeMethods.PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (hProc != IntPtr.Zero)
        {
            try
            {
                var sb = new StringBuilder(520);
                int cap = sb.Capacity;
                if (NativeMethods.QueryFullProcessImageNameW(hProc, 0, sb, ref cap) && cap > 0)
                    path = sb.ToString(0, cap);
            }
            catch { }
            finally { NativeMethods.CloseHandle(hProc); }
        }
        _pidPathCache[pid] = (path, nowTick);
        return path;
    }

    public static bool IsElevated()
    {
        using var id = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }

    public static string FormatBytes(ulong bytes) =>
        bytes >= 1024UL * 1024 * 1024 ? $"{bytes / (1024d * 1024 * 1024):0.0} GB"
        : bytes >= 1024UL * 1024 ? $"{bytes / (1024d * 1024):0} MB"
        : $"{bytes / 1024d:0} KB";

    public double SampleCpuPercent()
    {
        if (!NativeMethods.GetSystemTimes(out var idle, out var kernel, out var user))
        {
            var err = Marshal.GetLastWin32Error();
            DiagnosticLogger.Log(LogSeverity.Warning, "GetSystemTimes", $"Win32 error {err}");
            return 0;
        }
        if (_prevKernel == 0)
        {
            _prevIdle = idle; _prevKernel = kernel; _prevUser = user;
            return 0;
        }
        var kernelDelta = kernel >= _prevKernel ? kernel - _prevKernel : 0;
        var userDelta = user >= _prevUser ? user - _prevUser : 0;
        var idleDelta = idle >= _prevIdle ? idle - _prevIdle : 0;
        var total = kernelDelta + userDelta;
        _prevIdle = idle; _prevKernel = kernel; _prevUser = user;
        if (total == 0) return 0;
        var busy = total >= idleDelta ? total - idleDelta : 0;
        return Math.Clamp(100.0 * busy / total, 0, 100);
    }

    // =========================================================================
    // SAFE WMI & PROCESS HELPERS (ZERO POWERSHELL)
    // =========================================================================
    private static DiagnosticResult<List<ManagementObject>> QueryWmiResult(string wql, string scope = @"root\CIMV2", int timeoutSeconds = 4)
    {
        var sw = Stopwatch.StartNew();
        var results = new List<ManagementObject>();
        try
        {
            using var searcher = new ManagementObjectSearcher(scope, wql);
            searcher.Options.Timeout = TimeSpan.FromSeconds(timeoutSeconds);
            using var collection = searcher.Get();
            foreach (var obj in collection)
            {
                if (obj is ManagementObject mo) results.Add(mo);
            }
            sw.Stop();
            return results.Count > 0
                ? DiagnosticResult<List<ManagementObject>>.Ok(results, $"WMI:{scope}", sw.Elapsed)
                : DiagnosticResult<List<ManagementObject>>.Empty($"WMI:{scope}", $"Empty result for query: {wql}", sw.Elapsed);
        }
        catch (Exception ex)
        {
            sw.Stop();
            foreach (var mo in results) try { mo.Dispose(); } catch { }
            return DiagnosticResult<List<ManagementObject>>.FromException($"WMI:{scope} ({wql})", ex, sw.Elapsed);
        }
    }

    private static List<ManagementObject> QueryWmi(string wql, string scope = @"root\CIMV2")
    {
        var res = QueryWmiResult(wql, scope);
        return res.Data ?? new List<ManagementObject>();
    }

    private static string WmiStr(ManagementBaseObject obj, string prop, string fallback = "N/A")
    {
        try
        {
            var val = obj[prop];
            if (val is null) return fallback;
            var s = val.ToString()?.Trim();
            return string.IsNullOrEmpty(s) ? fallback : s;
        }
        catch { return fallback; }
    }

    private static double WmiDbl(ManagementBaseObject obj, string prop)
    {
        try
        {
            var val = obj[prop];
            return val is null ? 0 : Convert.ToDouble(val, CultureInfo.InvariantCulture);
        }
        catch { return 0; }
    }

    private static long WmiLong(ManagementBaseObject obj, string prop)
    {
        try
        {
            var val = obj[prop];
            return val is null ? 0 : Convert.ToInt64(val, CultureInfo.InvariantCulture);
        }
        catch { return 0; }
    }

    private static bool WmiBool(ManagementBaseObject obj, string prop)
    {
        try
        {
            var val = obj[prop];
            return val is not null && Convert.ToBoolean(val, CultureInfo.InvariantCulture);
        }
        catch { return false; }
    }

    private static string? FindTool(string exeName, params string[] extraCandidates)
    {
        var sys32 = Environment.GetFolderPath(Environment.SpecialFolder.System);
        var direct = Path.Combine(sys32, exeName);
        if (File.Exists(direct)) return direct;

        var pathEnv = Environment.GetEnvironmentVariable("PATH") ?? "";
        foreach (var dir in pathEnv.Split(';', StringSplitOptions.RemoveEmptyEntries))
        {
            try
            {
                var p = Path.Combine(dir.Trim(), exeName);
                if (File.Exists(p)) return p;
            }
            catch { }
        }
        foreach (var c in extraCandidates)
        {
            try { if (!string.IsNullOrWhiteSpace(c) && File.Exists(c)) return c; }
            catch { }
        }
        return null;
    }

    private static async Task<(int ExitCode, string StdOut, string StdErr)> RunProcessAsync(
        string fileName, string arguments, int timeoutMs = 15000, Action<string>? onLine = null)
    {
        var psi = new ProcessStartInfo
        {
            FileName = fileName,
            Arguments = arguments,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        using var proc = new Process { StartInfo = psi };
        var sbOut = new StringBuilder();
        var sbErr = new StringBuilder();
        proc.OutputDataReceived += (_, e) =>
        {
            if (e.Data is null) return;
            sbOut.AppendLine(e.Data);
            onLine?.Invoke(e.Data);
        };
        proc.ErrorDataReceived += (_, e) =>
        {
            if (e.Data is null) return;
            sbErr.AppendLine(e.Data);
            onLine?.Invoke(e.Data);
        };
        proc.Start();
        proc.BeginOutputReadLine();
        proc.BeginErrorReadLine();

        using var cts = new CancellationTokenSource(timeoutMs);
        try { await proc.WaitForExitAsync(cts.Token); }
        catch (OperationCanceledException)
        {
            try { proc.Kill(entireProcessTree: true); } catch { }
            return (-1, sbOut.ToString(), "Process timed out.");
        }
        return (proc.ExitCode, sbOut.ToString(), sbErr.ToString());
    }

    // =========================================================================
    // FULL SYSTEM SNAPSHOT — FAST (<10ms) + PARALLEL WMI ENRICHMENT
    // =========================================================================
    public static SystemSnapshot CaptureFastSnapshot()
    {
        var snap = new SystemSnapshot
        {
            Privilege = IsElevated() ? "Administrator (Elevated)" : "Standard User",
            HostUser = $"{Environment.MachineName} / {Environment.UserName}",
            Architecture = Environment.Is64BitOperatingSystem ? "64-bit (x64)" : "32-bit (x86)"
        };

        try
        {
            using var cv = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
            var prodName = (cv?.GetValue("ProductName")?.ToString() ?? "Windows").Replace("Microsoft ", "").Trim();
            var displayVer = cv?.GetValue("DisplayVersion")?.ToString() ?? "";
            var major = cv?.GetValue("CurrentMajorVersionNumber") ?? 10;
            var minor = cv?.GetValue("CurrentMinorVersionNumber") ?? 0;
            var buildStr = cv?.GetValue("CurrentBuildNumber")?.ToString() ?? "0";
            var ubr = cv?.GetValue("UBR")?.ToString() ?? "";
            // Windows 11 still reports "Windows 10" in Registry ProductName for app-compat; correct it for build >= 22000.
            if (int.TryParse(buildStr, out var buildNum) && buildNum >= 22000 &&
                prodName.Contains("Windows 10", StringComparison.OrdinalIgnoreCase))
            {
                prodName = Regex.Replace(prodName, "Windows 10", "Windows 11", RegexOptions.IgnoreCase);
            }
            snap.OsEdition = $"{prodName} {displayVer}".Trim();
            snap.EditionId = cv?.GetValue("EditionID")?.ToString() ?? "";
            snap.OsVersionBuild = $"{major}.{minor} Build {buildStr}{(string.IsNullOrEmpty(ubr) ? "" : "." + ubr)}";
            if (cv?.GetValue("InstallDate") is int idInt && idInt > 0)
                snap.InstallDateText = DateTimeOffset.FromUnixTimeSeconds(idInt).LocalDateTime.ToString("yyyy-MM-dd");
            else if (cv?.GetValue("InstallDate") is long idLng && idLng > 0)
                snap.InstallDateText = DateTimeOffset.FromUnixTimeSeconds(idLng).LocalDateTime.ToString("yyyy-MM-dd");
        }
        catch { }

        snap.FirmwareType = GetFirmwareTypeLabel();
        var bootDt = DateTime.Now - TimeSpan.FromMilliseconds(NativeMethods.GetTickCount64());
        snap.BootTimeText = bootDt.ToString("HH:mm");

        try
        {
            using var cpu = Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\CentralProcessor\0");
            snap.CpuModel = (cpu?.GetValue("ProcessorNameString")?.ToString() ?? "Unknown CPU").Replace("(R)", "").Replace("(TM)", "").Trim();
            snap.CpuIdentifier = cpu?.GetValue("Identifier")?.ToString()?.Trim() ?? "";
            var mhz = cpu?.GetValue("~MHz")?.ToString();
            if (!string.IsNullOrEmpty(mhz))
            {
                snap.CpuBaseClock = $"{mhz} MHz";
                snap.CpuLiveClock = $"{mhz} MHz";
                snap.CpuClock = $"Now: {mhz} / Base: {mhz} MHz";
            }
        }
        catch { }
        snap.CpuTopology = $"{Environment.ProcessorCount} Logical Processors";

        try
        {
            using var bios = Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\BIOS");
            var mfr = (bios?.GetValue("BaseBoardManufacturer")?.ToString() ?? "")
                .Replace("Micro-Star International Co., Ltd.", "MSI")
                .Replace("ASUSTeK COMPUTER INC.", "ASUS")
                .Replace("Gigabyte Technology Co., Ltd.", "GIGABYTE").Trim();
            snap.Mainboard = $"{mfr} {bios?.GetValue("BaseBoardProduct")}".Trim();
            var bv = bios?.GetValue("BIOSVersion") is string[] arr ? string.Join(", ", arr) : bios?.GetValue("BIOSVersion")?.ToString();
            snap.BiosVersion = $"{bv} ({bios?.GetValue("BIOSReleaseDate")})".Trim();
        }
        catch { }

        try
        {
            using var sbKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\SecureBoot\State");
            snap.SecureBoot = Convert.ToInt32(sbKey?.GetValue("UEFISecureBootEnabled") ?? -1) switch { 1 => "ON", 0 => "OFF", _ => "Unavailable" };
        }
        catch { snap.SecureBoot = "Unavailable"; }

        try
        {
            using var hagsKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\GraphicsDrivers");
            snap.Hags = Convert.ToInt32(hagsKey?.GetValue("HwSchMode") ?? 0) switch { 2 => "Enabled (2)", 1 => "Disabled (1)", _ => "Default / not set" };
        }
        catch { snap.Hags = "Default"; }

        try
        {
            using var gameKey = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\GameBar");
            snap.GameMode = gameKey?.GetValue("AutoGameModeEnabled") switch { 1 => "Enabled (1)", 0 => "Disabled (0)", _ => "Default / not set" };
        }
        catch { snap.GameMode = "Default"; }

        // Instant Win32 Memory & Kernel Pool
        var mem = new NativeMethods.MemoryStatusEx { Length = (uint)Marshal.SizeOf<NativeMethods.MemoryStatusEx>() };
        if (NativeMethods.GlobalMemoryStatusEx(ref mem))
        {
            var used = mem.TotalPhysical - mem.AvailablePhysical;
            snap.RamVisibleGb = Math.Round(mem.TotalPhysical / 1073741824.0, 1);
            snap.RamInstalledGb = snap.RamVisibleGb;
            snap.RamUsedGb = Math.Round(used / 1073741824.0, 1);
            snap.RamFreeGb = Math.Round(mem.AvailablePhysical / 1073741824.0, 1);
            snap.RamTotal = FormatBytes(mem.TotalPhysical);
            snap.RamUsed = $"{FormatBytes(used)} / {FormatBytes(mem.TotalPhysical)} ({mem.MemoryLoad}%)";
            snap.RamPercent = mem.MemoryLoad;
        }
        if (NativeMethods.GetPerformanceInfo(out var pi, (uint)Marshal.SizeOf<NativeMethods.PerformanceInformation>()))
        {
            var page = (ulong)pi.PageSize;
            snap.CommitCharge = $"{FormatBytes((ulong)pi.CommitTotal * page)} / {FormatBytes((ulong)pi.CommitLimit * page)}";
            snap.CommitPeak = FormatBytes((ulong)pi.CommitPeak * page);
            snap.SystemCache = FormatBytes((ulong)pi.SystemCache * page);
            snap.KernelTotal = FormatBytes((ulong)pi.KernelTotal * page);
            snap.KernelPoolPaged = FormatBytes((ulong)pi.KernelPaged * page);
            snap.KernelPoolNonPaged = FormatBytes((ulong)pi.KernelNonpaged * page);
            snap.ProcessCount = (int)pi.ProcessCount;
            snap.HandleCount = pi.HandleCount;
            snap.ThreadCount = pi.ThreadCount;
        }

        // Instant volumes
        var vols = GetStorageVolumes();
        snap.DiskSummary = vols.Count > 0
            ? string.Join("  |  ", vols.Select(v => $"{v.Drive} {v.UsedGb:0}/{v.TotalGb:0} GB ({v.UsedPercent:0}%)"))
            : "No fixed drives";
        var volC = vols.FirstOrDefault(v => v.Drive.Equals("C:", StringComparison.OrdinalIgnoreCase));
        if (volC is not null)
        {
            snap.VolCUsedGb = Math.Round(volC.UsedGb, 1);
            snap.VolCTotalGb = Math.Round(volC.TotalGb, 1);
            snap.VolCFreeGb = Math.Round(volC.FreeGb, 1);
            snap.VolCPercent = volC.UsedPercent;
        }
        var others = vols.Where(v => !v.Drive.Equals("C:", StringComparison.OrdinalIgnoreCase))
            .Select(v => $"{v.Drive} {v.UsedGb:0}/{v.TotalGb:0}G ({v.UsedPercent:0}%)").ToList();
        snap.OtherVolumesSummary = others.Count > 0 ? string.Join("  ", others) : "None";

        // Instant network adapter info (default route preferred via GetBestInterface)
        var adapters = GetActivePhysicalAdapters();
        if (adapters.Count > 0)
        {
            var a = adapters[0];
            snap.NetAdapter = a.Description;
            snap.NetMac = a.Mac;
            var dnsParts = a.Dns.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            snap.NetPrimaryDns = dnsParts.Length > 0 ? dnsParts[0] : "N/A";
            snap.NetSecondaryDns = dnsParts.Length > 1 ? dnsParts[1] : "";
            snap.NetDnsSuffix = a.DnsSuffix;
            snap.NetIpv6Summary = a.Ipv6Count > 0
                ? $"IPv6: {a.Ipv6Count}{(a.HasLinkLocalIpv6 ? " (LL)" : "")}"
                : "IPv6: Off";
            snap.NetIpGw = $"{a.IpAddress}{(a.PrefixLength > 0 ? "/" + a.PrefixLength : "")}  |  GW: {a.Gateway}";
            snap.NetDnsMac = $"DNS: {a.Dns}  |  MAC: {a.Mac}";
            snap.NetSpeed = a.LinkSpeed;
            snap.NetIfIndex = a.IfIndex;
            snap.NetMtu = a.Mtu;
            snap.NetPrefixLen = a.PrefixLength;
            snap.NetDhcp = a.DhcpEnabled ? "DHCP" : "Static";
        }
        else
        {
            snap.NetAdapter = "No active physical adapter";
            snap.NetIpGw = "Disconnected";
        }

        // Instant power status & active scheme GUID (no subprocess!)
        if (NativeMethods.GetSystemPowerStatus(out var pwr))
        {
            var ac = pwr.ACLineStatus == 1 ? "AC Online" : pwr.ACLineStatus == 0 ? "Battery" : "Unknown";
            var pct = pwr.BatteryLifePercent <= 100 ? $"{pwr.BatteryLifePercent}%" : "Desktop";
            snap.PowerSummary = $"{ac}  |  {pct}";
        }
        var activeGuid = GetActivePowerSchemeGuid();
        snap.ActivePowerScheme = $"{LookupPowerSchemeName(activeGuid)} ({activeGuid})";

        // Apply cached static hardware fields if already loaded once
        SystemSnapshot? cached;
        lock (_cacheLock) { cached = _staticHwCache; }
        if (cached is not null)
        {
            snap.SystemModel = cached.SystemModel;
            snap.HypervisorPresent = cached.HypervisorPresent;
            snap.CpuTopology = cached.CpuTopology;
            snap.CpuL1Cache = cached.CpuL1Cache;
            snap.CpuClock = cached.CpuClock;
            snap.CpuBaseClock = cached.CpuBaseClock;
            snap.CpuCache = cached.CpuCache;
            snap.SystemUuid = cached.SystemUuid;
            snap.BoardSerial = cached.BoardSerial;
            snap.DimmSlots = cached.DimmSlots;
            snap.RamTypeLabel = cached.RamTypeLabel;
            snap.RamInstalledGb = cached.RamInstalledGb > 0 ? cached.RamInstalledGb : snap.RamInstalledGb;
            snap.PrimaryGpu = cached.PrimaryGpu;
            snap.SecondaryGpu = cached.SecondaryGpu;
            snap.GpuDriver = cached.GpuDriver;
            snap.Display = cached.Display;
            snap.PhysicalDiskCount = cached.PhysicalDiskCount;
            snap.PhysicalDiskTotalGb = cached.PhysicalDiskTotalGb;
        }
        return snap;
    }

    private static string GetFirmwareTypeLabel()
    {
        try
        {
            if (NativeMethods.GetFirmwareType(out var ft))
                return ft switch { 1 => "Legacy BIOS", 2 => "UEFI", _ => "Unknown" };
        }
        catch { }
        return "UEFI";
    }

    public (List<TopProcEntry> TopCpu, List<TopProcEntry> TopRam) SampleTopConsumers()
    {
        var procs = GetProcesses();
        var topCpu = procs.Where(p => p.Pid > 4 && !p.Name.Equals("Idle", StringComparison.OrdinalIgnoreCase))
            .OrderByDescending(p => p.CpuPercent)
            .ThenByDescending(p => p.MemoryMb)
            .Take(5)
            .Select((p, idx) => new TopProcEntry(idx + 1, p.Name, p.Pid, $"{p.CpuPercent:0.0}%", p.CpuPercent))
            .ToList();
        var topRam = procs.OrderByDescending(p => p.MemoryMb)
            .Take(5)
            .Select((p, idx) => new TopProcEntry(idx + 1, p.Name, p.Pid, $"{p.MemoryMb:0} MB", p.MemoryMb))
            .ToList();
        return (topCpu, topRam);
    }

    public static MemoryPressureLive GetMemoryPressureLive()
    {
        var mp = new MemoryPressureLive();
        if (NativeMethods.GetPerformanceInfo(out var pi, (uint)Marshal.SizeOf<NativeMethods.PerformanceInformation>()))
        {
            var page = (ulong)pi.PageSize;
            mp.PoolPaged = FormatBytes((ulong)pi.KernelPaged * page);
            mp.PoolNonPaged = FormatBytes((ulong)pi.KernelNonpaged * page);
        }
        var perfMem = QueryWmi("SELECT PageFaultsPersec, PagesPersec, PageReadsPersec, CacheFaultsPersec FROM Win32_PerfFormattedData_PerfOS_Memory");
        if (perfMem.Count > 0)
        {
            mp.PageFaultsPerSec = $"{WmiStr(perfMem[0], "PageFaultsPersec", "0")}/s";
            mp.PagesPerSec = $"{WmiStr(perfMem[0], "PagesPersec", "0")}/s";
            mp.PageReadsPerSec = $"{WmiStr(perfMem[0], "PageReadsPersec", "0")}/s";
            mp.CacheFaultsPerSec = $"{WmiStr(perfMem[0], "CacheFaultsPersec", "0")}/s";
            foreach (var x in perfMem) x.Dispose();
        }
        var pfs = QueryWmi("SELECT PeakUsage FROM Win32_PageFileUsage");
        if (pfs.Count > 0)
        {
            mp.PagefilePeak = $"{WmiStr(pfs[0], "PeakUsage", "0")} MB";
            foreach (var x in pfs) x.Dispose();
        }
        return mp;
    }

    public static async Task<SystemSnapshot> CaptureExtendedSnapshotAsync(bool force = false)
    {
        var snap = CaptureFastSnapshot();

        bool needStatic;
        lock (_cacheLock) { needStatic = force || _staticHwCache is null; }

        Task<(string Topo, string BaseClock, string L1, string Cache, bool VtxFw)?> tCpu = needStatic ? Task.Run<(string Topo, string BaseClock, string L1, string Cache, bool VtxFw)?>(() =>
        {
            var cpus = QueryWmi("SELECT NumberOfCores, NumberOfLogicalProcessors, MaxClockSpeed, SocketDesignation, L2CacheSize, L3CacheSize, VirtualizationFirmwareEnabled FROM Win32_Processor");
            var caches = QueryWmi("SELECT Level, MaxCacheSize FROM Win32_CacheMemory");
            try
            {
                if (cpus.Count == 0) return null;
                var c = cpus[0];
                var vtxFw = WmiBool(c, "VirtualizationFirmwareEnabled");
                var vtxLabel = vtxFw ? "VT-x: ON" : "VT-x: N/A";
                long l1Kb = 0;
                foreach (var ch in caches)
                {
                    if (WmiLong(ch, "Level") == 3) l1Kb += WmiLong(ch, "MaxCacheSize");
                }
                var l1 = l1Kb > 0 ? $"{l1Kb} KB" : "N/A";
                var baseMhz = WmiStr(c, "MaxClockSpeed");
                return (
                    Topo: $"{WmiStr(c, "NumberOfCores")}C / {WmiStr(c, "NumberOfLogicalProcessors")}T ({WmiStr(c, "SocketDesignation")} | {vtxLabel})",
                    BaseClock: $"{baseMhz} MHz",
                    L1: l1,
                    Cache: $"L1: {l1} | L2: {WmiDbl(c, "L2CacheSize") / 1024:0.0} MB | L3: {WmiDbl(c, "L3CacheSize") / 1024:0.0} MB",
                    VtxFw: vtxFw
                );
            }
            finally { foreach (var x in cpus) x.Dispose(); foreach (var x in caches) x.Dispose(); }
        }) : Task.FromResult<(string Topo, string BaseClock, string L1, string Cache, bool VtxFw)?>(null);

        Task<(string uuid, string serial, string sysModel, bool hypervisor)?> tIds = needStatic ? Task.Run<(string uuid, string serial, string sysModel, bool hypervisor)?>(() =>
        {
            string uuid = "N/A", serial = "N/A", sysModel = "";
            bool hv = false;
            var prods = QueryWmi("SELECT UUID FROM Win32_ComputerSystemProduct");
            if (prods.Count > 0) { uuid = WmiStr(prods[0], "UUID"); foreach (var x in prods) x.Dispose(); }
            var boards = QueryWmi("SELECT SerialNumber FROM Win32_BaseBoard");
            if (boards.Count > 0) { serial = WmiStr(boards[0], "SerialNumber"); foreach (var x in boards) x.Dispose(); }
            var cs = QueryWmi("SELECT Model, HypervisorPresent FROM Win32_ComputerSystem");
            if (cs.Count > 0)
            {
                sysModel = WmiStr(cs[0], "Model", "").Replace("Micro-Star International Co., Ltd.", "MSI").Trim();
                hv = WmiBool(cs[0], "HypervisorPresent");
                foreach (var x in cs) x.Dispose();
            }
            return (uuid, serial, sysModel, hv);
        }) : Task.FromResult<(string uuid, string serial, string sysModel, bool hypervisor)?>(null);

        Task<(string Slots, string MemType, double InstalledGb)?> tRam = needStatic ? Task.Run<(string Slots, string MemType, double InstalledGb)?>(() =>
        {
            var dimms = QueryWmi("SELECT Capacity, Speed, SMBIOSMemoryType FROM Win32_PhysicalMemory");
            var arrays = QueryWmi("SELECT MemoryDevices FROM Win32_PhysicalMemoryArray");
            try
            {
                var maxSlots = arrays.Count > 0 ? WmiStr(arrays[0], "MemoryDevices") : "?";
                var spd = dimms.Count > 0 ? $"{WmiStr(dimms[0], "Speed")} MT/s" : "N/A";
                var memTypeCode = dimms.Count > 0 ? WmiLong(dimms[0], "SMBIOSMemoryType") : 0;
                var memType = memTypeCode switch
                {
                    20 => "DDR", 21 => "DDR2", 24 => "DDR3", 26 => "DDR4",
                    27 => "LPDDR", 28 => "LPDDR2", 29 => "LPDDR3", 30 => "LPDDR4",
                    34 => "DDR5", 35 => "LPDDR5", _ => "DRAM"
                };
                var installedGb = Math.Round(dimms.Sum(d => WmiDbl(d, "Capacity")) / 1073741824.0, 1);
                return ($"{dimms.Count}/{maxSlots} · {memType} @ {spd}", memType, installedGb);
            }
            finally { foreach (var x in dimms) x.Dispose(); foreach (var x in arrays) x.Dispose(); }
        }) : Task.FromResult<(string Slots, string MemType, double InstalledGb)?>(null);

        Task<(string Primary, string Driver, string Secondary, string Display)?> tGpu = needStatic ? Task.Run<(string Primary, string Driver, string Secondary, string Display)?>(() =>
        {
            var gpus = QueryWmi("SELECT Name, DriverVersion, CurrentHorizontalResolution, CurrentVerticalResolution, CurrentRefreshRate FROM Win32_VideoController");
            try
            {
                var primary = gpus.FirstOrDefault(g => WmiStr(g, "Name").Contains("NVIDIA", StringComparison.OrdinalIgnoreCase)) ?? gpus.FirstOrDefault();
                var secondary = gpus.FirstOrDefault(g => primary is not null && !ReferenceEquals(g, primary));
                var disp = gpus.FirstOrDefault(g => WmiLong(g, "CurrentHorizontalResolution") > 0);
                return (
                    Primary: primary is not null ? WmiStr(primary, "Name").Replace("NVIDIA ", "").Replace("AMD ", "") : "Unknown GPU",
                    Driver: primary is not null ? WmiStr(primary, "DriverVersion") : "N/A",
                    Secondary: secondary is not null ? WmiStr(secondary, "Name").Replace("Intel(R) ", "Intel ") : "None",
                    Display: disp is not null ? $"{WmiStr(disp, "CurrentHorizontalResolution")}x{WmiStr(disp, "CurrentVerticalResolution")} @ {WmiStr(disp, "CurrentRefreshRate")} Hz" : "Internal Display"
                );
            }
            finally { foreach (var x in gpus) x.Dispose(); }
        }) : Task.FromResult<(string Primary, string Driver, string Secondary, string Display)?>(null);

        Task<(int Count, double TotalGb)?> tDisks = needStatic ? Task.Run<(int Count, double TotalGb)?>(() =>
        {
            var drives = QueryWmi("SELECT Size FROM Win32_DiskDrive");
            try { return (drives.Count, Math.Round(drives.Sum(d => WmiDbl(d, "Size")) / 1073741824.0, 1)); }
            finally { foreach (var x in drives) x.Dispose(); }
        }) : Task.FromResult<(int Count, double TotalGb)?>(null);

        var tPf = Task.Run(() =>
        {
            var pfs = QueryWmi("SELECT Name, CurrentUsage, AllocatedBaseSize, PeakUsage FROM Win32_PageFileUsage");
            try
            {
                return pfs.Count > 0
                    ? (Pf: $"{WmiStr(pfs[0], "CurrentUsage")} / {WmiStr(pfs[0], "AllocatedBaseSize")} MB ({WmiStr(pfs[0], "Name")})", Peak: $"{WmiStr(pfs[0], "PeakUsage", "0")} MB")
                    : (Pf: "No active pagefile", Peak: "N/A");
            }
            finally { foreach (var x in pfs) x.Dispose(); }
        });

        var tPerf = Task.Run(() =>
        {
            string kOps = "N/A", procQ = "0", intRate = "0/s", dpcPct = "0%", privPct = "0%";
            string dIo = "N/A", dIops = "N/A", dBusy = "0%", liveMhz = "", perfPct = "";
            string pgFlt = "0/s", pages = "0/s", pgReads = "0/s", cacheFlt = "0/s";
            string rxKbs = "0 KB/s", txKbs = "0 KB/s";

            var perfSys = QueryWmi("SELECT ContextSwitchesPersec, SystemCallsPersec, ProcessorQueueLength FROM Win32_PerfFormattedData_PerfOS_System");
            if (perfSys.Count > 0)
            {
                procQ = WmiStr(perfSys[0], "ProcessorQueueLength", "0");
                kOps = $"CtxSw: {WmiStr(perfSys[0], "ContextSwitchesPersec")}/s | SysCall: {WmiStr(perfSys[0], "SystemCallsPersec")}/s";
                foreach (var x in perfSys) x.Dispose();
            }

            var perfProc = QueryWmi("SELECT InterruptsPersec, PercentDPCTime, PercentPrivilegedTime, ProcessorFrequency, PercentProcessorPerformance FROM Win32_PerfFormattedData_Counters_ProcessorInformation WHERE Name='_Total'");
            if (perfProc.Count > 0)
            {
                intRate = $"{WmiStr(perfProc[0], "InterruptsPersec", "0")}/s";
                dpcPct = $"{WmiDbl(perfProc[0], "PercentDPCTime"):0}%";
                privPct = $"{WmiDbl(perfProc[0], "PercentPrivilegedTime"):0}%";
                var freq = WmiDbl(perfProc[0], "ProcessorFrequency");
                var pct = WmiDbl(perfProc[0], "PercentProcessorPerformance");
                if (pct > 0) perfPct = $"{pct:0}%";
                if (freq > 0)
                {
                    var cur = (int)Math.Round(freq * ((pct > 0 ? pct : 100.0) / 100.0));
                    liveMhz = $"{cur} MHz";
                }
                foreach (var x in perfProc) x.Dispose();
            }

            var perfMem = QueryWmi("SELECT PageFaultsPersec, PagesPersec, PageReadsPersec, CacheFaultsPersec FROM Win32_PerfFormattedData_PerfOS_Memory");
            if (perfMem.Count > 0)
            {
                pgFlt = $"{WmiStr(perfMem[0], "PageFaultsPersec", "0")}/s";
                pages = $"{WmiStr(perfMem[0], "PagesPersec", "0")}/s";
                pgReads = $"{WmiStr(perfMem[0], "PageReadsPersec", "0")}/s";
                cacheFlt = $"{WmiStr(perfMem[0], "CacheFaultsPersec", "0")}/s";
                foreach (var x in perfMem) x.Dispose();
            }

            var perfDisk = QueryWmi("SELECT DiskReadBytesPersec, DiskWriteBytesPersec, DiskTransfersPersec, CurrentDiskQueueLength, PercentDiskTime FROM Win32_PerfFormattedData_PerfDisk_LogicalDisk WHERE Name='_Total'");
            if (perfDisk.Count > 0)
            {
                var r = WmiDbl(perfDisk[0], "DiskReadBytesPersec") / 1024;
                var w = WmiDbl(perfDisk[0], "DiskWriteBytesPersec") / 1024;
                var busy = Math.Min(100, WmiDbl(perfDisk[0], "PercentDiskTime"));
                dBusy = $"{busy:0}%";
                dIo = $"R: {r:0.0} KB/s  |  W: {w:0.0} KB/s";
                dIops = $"{WmiStr(perfDisk[0], "DiskTransfersPersec")} IOPS  |  Q: {WmiStr(perfDisk[0], "CurrentDiskQueueLength")}  |  Active {dBusy}";
                foreach (var x in perfDisk) x.Dispose();
            }

            var perfNet = QueryWmi("SELECT BytesTotalPersec, BytesReceivedPersec, BytesSentPersec FROM Win32_PerfFormattedData_Tcpip_NetworkInterface");
            if (perfNet.Count > 0)
            {
                ManagementObject? best = null;
                double maxB = -1;
                foreach (var n in perfNet)
                {
                    var tot = WmiDbl(n, "BytesTotalPersec");
                    if (tot > maxB) { maxB = tot; best = n; }
                }
                if (best is not null)
                {
                    rxKbs = $"{WmiDbl(best, "BytesReceivedPersec") / 1024.0:0.0} KB/s";
                    txKbs = $"{WmiDbl(best, "BytesSentPersec") / 1024.0:0.0} KB/s";
                }
                foreach (var x in perfNet) x.Dispose();
            }

            return (kOps, procQ, intRate, dpcPct, privPct, dIo, dIops, dBusy, liveMhz, perfPct, pgFlt, pages, pgReads, cacheFlt, rxKbs, txKbs);
        });

        var tTcp = Task.Run(() =>
        {
            var tcp = GetTcpConnections();
            var udpCount = GetUdpEndpointCount();
            var est = tcp.Count(t => t.State == "Established");
            var lst = tcp.Count(t => t.State == "Listen");
            var wt = tcp.Count(t => t.State is "TimeWait" or "CloseWait");
            var syn = tcp.Count(t => t.State == "SynSent");
            return (Active: $"{est} Est | {lst} Listen | {udpCount} UDP", Wait: $"{wt} TW/CW | {syn} SynSent", Syn: syn, Udp: udpCount);
        });

        var tSvcs = Task.Run(() =>
        {
            var svcs = GetServices(force);
            var autoStop = svcs.Count(s => s.StartMode == "Auto" && s.State != "Running");
            return (Summary: $"{svcs.Count(s => s.State == "Running")} Run / {svcs.Count} ({autoStop} Auto-Stop)", AutoStop: autoStop);
        });

        var tSec = Task.Run(() => GetSecurityPosture(force));
        var tQfe = Task.Run(() => GetHotfixes(force));

        await Task.WhenAll(tCpu, tIds, tRam, tGpu, tDisks, tPf, tPerf, tTcp, tSvcs, tSec, tQfe);

        if (needStatic)
        {
            var cpuR = tCpu.Result;
            var idR = tIds.Result;
            var ramR = tRam.Result;
            var gpuR = tGpu.Result;
            var dskR = tDisks.Result;
            if (idR is not null)
            {
                snap.SystemUuid = idR.Value.uuid;
                snap.BoardSerial = idR.Value.serial;
                snap.SystemModel = idR.Value.sysModel;
                snap.HypervisorPresent = idR.Value.hypervisor;
            }
            if (cpuR is not null)
            {
                var topo = cpuR.Value.Topo;
                // Hyper-V / VBS hides Win32_Processor.VirtualizationFirmwareEnabled from the guest root partition.
                if (!cpuR.Value.VtxFw && snap.HypervisorPresent)
                    topo = topo.Replace("VT-x: N/A", "VT-x: ON (HV)");
                snap.CpuTopology = topo;
                snap.CpuBaseClock = cpuR.Value.BaseClock;
                snap.CpuL1Cache = cpuR.Value.L1;
                snap.CpuCache = cpuR.Value.Cache;
                snap.CpuClock = $"Base: {cpuR.Value.BaseClock}";
            }
            if (ramR is not null)
            {
                snap.DimmSlots = ramR.Value.Slots;
                snap.RamTypeLabel = ramR.Value.MemType;
                if (ramR.Value.InstalledGb > 0) snap.RamInstalledGb = ramR.Value.InstalledGb;
            }
            if (gpuR is not null)
            {
                snap.PrimaryGpu = gpuR.Value.Primary;
                snap.GpuDriver = gpuR.Value.Driver;
                snap.SecondaryGpu = gpuR.Value.Secondary;
                snap.Display = gpuR.Value.Display;
            }
            if (dskR is not null)
            {
                snap.PhysicalDiskCount = dskR.Value.Count;
                snap.PhysicalDiskTotalGb = dskR.Value.TotalGb;
            }
            lock (_cacheLock)
            {
                _staticHwCache = new SystemSnapshot
                {
                    SystemModel = snap.SystemModel, HypervisorPresent = snap.HypervisorPresent,
                    CpuTopology = snap.CpuTopology, CpuBaseClock = snap.CpuBaseClock, CpuL1Cache = snap.CpuL1Cache,
                    CpuClock = snap.CpuClock, CpuCache = snap.CpuCache,
                    SystemUuid = snap.SystemUuid, BoardSerial = snap.BoardSerial,
                    DimmSlots = snap.DimmSlots, RamTypeLabel = snap.RamTypeLabel, RamInstalledGb = snap.RamInstalledGb,
                    PrimaryGpu = snap.PrimaryGpu, SecondaryGpu = snap.SecondaryGpu,
                    GpuDriver = snap.GpuDriver, Display = snap.Display,
                    PhysicalDiskCount = snap.PhysicalDiskCount, PhysicalDiskTotalGb = snap.PhysicalDiskTotalGb
                };
            }
        }

        snap.Pagefile = tPf.Result.Pf;
        snap.PagefilePeak = tPf.Result.Peak;

        var pfR = tPerf.Result;
        snap.KernelOps = pfR.kOps;
        snap.ProcQueueLength = pfR.procQ;
        snap.InterruptsPerSec = pfR.intRate;
        snap.DpcPercent = pfR.dpcPct;
        snap.PrivPercent = pfR.privPct;
        snap.DiskIo = pfR.dIo;
        snap.DiskIopsQueue = pfR.dIops;
        snap.DiskBusyPercent = pfR.dBusy;
        snap.PageFaultsPerSec = pfR.pgFlt;
        snap.PagesPerSec = pfR.pages;
        snap.PageReadsPerSec = pfR.pgReads;
        snap.CacheFaultsPerSec = pfR.cacheFlt;
        snap.NetRxKbs = pfR.rxKbs;
        snap.NetTxKbs = pfR.txKbs;
        snap.CpuPerfPercent = pfR.perfPct;
        if (!string.IsNullOrEmpty(pfR.liveMhz))
        {
            snap.CpuLiveClock = pfR.liveMhz;
            snap.CpuClock = $"Now: {pfR.liveMhz} / Base: {snap.CpuBaseClock}{(string.IsNullOrEmpty(pfR.perfPct) ? "" : $" ({pfR.perfPct})")}";
        }

        snap.TcpSummary = tTcp.Result.Active;
        snap.TcpWaitSummary = tTcp.Result.Wait;
        snap.TcpSynSentCount = tTcp.Result.Syn;
        snap.UdpEndpointCount = tTcp.Result.Udp;
        snap.ServicesSummary = tSvcs.Result.Summary;
        snap.ServicesAutoStoppedCount = tSvcs.Result.AutoStop;

        var sec = tSec.Result;
        snap.VbsHvci = $"VBS: {sec.Vbs}  |  HVCI: {sec.Hvci}";
        snap.TpmSummary = sec.Tpm;
        snap.FirewallSummary = sec.Firewall;
        snap.Defender = $"{sec.Defender} ({sec.DefenderSignature})";
        snap.DefenderTamper = sec.DefenderTamper;

        var qfe = tQfe.Result;
        var isCbs = qfe.Any(h => h.Description.StartsWith("CBS", StringComparison.OrdinalIgnoreCase));
        snap.HotfixSummary = qfe.Count > 0
            ? $"{qfe.Count} {(isCbs ? "CBS" : "QFE")} patches (Latest: {qfe[0].HotFixId})"
            : "0 servicing patches reported";
        return snap;
    }

    public static SystemSnapshot CaptureSystemSnapshot(bool force = false) =>
        CaptureExtendedSnapshotAsync(force).GetAwaiter().GetResult();

    // =========================================================================
    // NVIDIA GPU TELEMETRY (nvidia-smi.exe)
    // =========================================================================
    public static async Task<GpuMetrics> GetNvidiaMetricsAsync()
    {
        var smi = FindTool("nvidia-smi.exe",
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"NVIDIA Corporation\NVSMI\nvidia-smi.exe"));
        if (smi is null) return new GpuMetrics { Valid = false, Error = "nvidia-smi.exe not found (no NVIDIA driver or non-NVIDIA GPU)" };

        var (code, output, err) = await RunProcessAsync(smi,
            "--query-gpu=memory.total,memory.used,utilization.gpu,temperature.gpu,power.draw,clocks.current.graphics,clocks.current.memory,pstate --format=csv,noheader,nounits",
            3000);
        if (code != 0 || string.IsNullOrWhiteSpace(output))
            return new GpuMetrics { Valid = false, Error = string.IsNullOrWhiteSpace(err) ? $"exit {code}" : err.Trim() };

        var first = output.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "";
        var parts = first.Split(',').Select(s => s.Trim()).ToArray();
        if (parts.Length < 8) return new GpuMetrics { Valid = false, Error = "Unexpected nvidia-smi output." };

        static string fmt(string s, string unit, double div = 1.0) =>
            double.TryParse(s, NumberStyles.Float, CultureInfo.InvariantCulture, out var v) ? $"{v / div:0.#}{unit}" : "N/A";

        static string fmtVram(string s)
        {
            if (!double.TryParse(s, NumberStyles.Float, CultureInfo.InvariantCulture, out var mb)) return "N/A";
            return mb < 1024.0 ? $"{mb:0} MB" : $"{mb / 1024.0:0.0} GB";
        }

        static double? parseNum(string s) =>
            double.TryParse(s, NumberStyles.Float, CultureInfo.InvariantCulture, out var v) ? v : null;

        var vramTotalMb = parseNum(parts[0]);
        var vramUsedMb = parseNum(parts[1]);
        var loadPct = parseNum(parts[2]);
        var tempC = parseNum(parts[3]);
        var powerW = parseNum(parts[4]);
        var coreClk = parseNum(parts[5]) is { } clkVal
            ? (clkVal <= 0 ? "0 MHz (Idle)" : $"{clkVal:0} MHz")
            : "N/A";
        double? vramPct = vramTotalMb is > 0 && vramUsedMb is not null
            ? Math.Clamp(100.0 * vramUsedMb.Value / vramTotalMb.Value, 0, 100)
            : null;

        return new GpuMetrics
        {
            Valid = true,
            Vendor = "NVIDIA",
            Origin = MetricOrigin.Measured,
            VramTotal = fmtVram(parts[0]),
            VramUsed = fmtVram(parts[1]),
            GpuLoad = fmt(parts[2], "%"),
            Temp = fmt(parts[3], " °C"),
            Power = fmt(parts[4], " W"),
            CoreClock = coreClk,
            MemClock = fmt(parts[6], " MHz"),
            PState = string.IsNullOrWhiteSpace(parts[7]) ? "N/A" : parts[7],
            LoadPercentValue = loadPct,
            VramPercentValue = vramPct,
            TempCelsiusValue = tempC,
            PowerWattsValue = powerW
        };
    }

    /// <summary>
    /// Unified GPU telemetry supporting NVIDIA (NVML/nvidia-smi), AMD, and Intel GPUs.
    /// Uses nullable numeric fields and MetricOrigin so unsupported sensors are never reported as 0%.
    /// </summary>
    public static async Task<GpuMetrics> GetUnifiedGpuMetricsAsync()
    {
        var nv = await GetNvidiaMetricsAsync().ConfigureAwait(false);
        if (nv.Valid) return nv;

        return await Task.Run(() =>
        {
            string adapterName = "";
            string vendor = "Unknown";
            double? adapterRamMb = null;
            foreach (var g in QueryWmi("SELECT Name, AdapterCompatibility, AdapterRAM FROM Win32_VideoController"))
            {
                using (g)
                {
                    var name = WmiStr(g, "Name", "");
                    var compat = WmiStr(g, "AdapterCompatibility", "");
                    if (string.IsNullOrEmpty(name)) continue;
                    adapterName = name;
                    if (name.Contains("NVIDIA", StringComparison.OrdinalIgnoreCase) || compat.Contains("NVIDIA", StringComparison.OrdinalIgnoreCase))
                        vendor = "NVIDIA";
                    else if (name.Contains("AMD", StringComparison.OrdinalIgnoreCase) || name.Contains("Radeon", StringComparison.OrdinalIgnoreCase) || compat.Contains("Advanced Micro", StringComparison.OrdinalIgnoreCase))
                        vendor = "AMD";
                    else if (name.Contains("Intel", StringComparison.OrdinalIgnoreCase) || compat.Contains("Intel", StringComparison.OrdinalIgnoreCase))
                        vendor = "Intel";
                    var ramBytes = WmiDbl(g, "AdapterRAM");
                    if (ramBytes > 0) adapterRamMb = ramBytes / 1048576.0;
                    if (vendor is "AMD" or "NVIDIA") break;
                }
            }

            // Windows 10/11 WDDM GPU Engine utilization counter works across NVIDIA, AMD, and Intel
            double? totalEngPct = null;
            var engRows = QueryWmi("SELECT Name, UtilizationPercentage FROM Win32_PerfFormattedData_GPUPerformanceCounters_GPUEngine");
            if (engRows.Count > 0)
            {
                double sum = 0;
                foreach (var r in engRows)
                {
                    using (r)
                    {
                        var n = WmiStr(r, "Name", "");
                        if (n.Contains("engtype_3D", StringComparison.OrdinalIgnoreCase))
                            sum += WmiDbl(r, "UtilizationPercentage");
                    }
                }
                totalEngPct = Math.Clamp(sum, 0, 100);
            }

            if (totalEngPct is null && string.IsNullOrEmpty(adapterName))
            {
                return new GpuMetrics
                {
                    Valid = false,
                    Vendor = vendor,
                    Origin = MetricOrigin.Unavailable,
                    Error = nv.Error
                };
            }

            return new GpuMetrics
            {
                Valid = totalEngPct is not null,
                Vendor = vendor,
                AdapterName = adapterName,
                Origin = totalEngPct is not null ? MetricOrigin.Estimated : MetricOrigin.Unavailable,
                Error = totalEngPct is not null ? "" : "Vendor thermal/clock sensors unavailable (WDDM counters returned empty)",
                GpuLoad = totalEngPct is not null ? $"{totalEngPct.Value:0.#}%" : "N/A",
                LoadPercentValue = totalEngPct,
                VramTotal = adapterRamMb is > 0
                    ? (adapterRamMb.Value >= 1024 ? $"{adapterRamMb.Value / 1024.0:0.0} GB" : $"{adapterRamMb.Value:0} MB")
                    : "N/A",
                VramUsed = "N/A",
                Temp = "N/A",
                Power = "N/A",
                CoreClock = "N/A",
                MemClock = "N/A",
                PState = "WDDM"
            };
        }).ConfigureAwait(false);
    }

    // =========================================================================
    // PROCESSES & LOADED MODULES ([O], [K])
    // =========================================================================
    public List<ProcessRow> GetProcesses()
    {
        var now = DateTime.UtcNow;
        var elapsedMs = Math.Max(1.0, (now - _procSampleTime).TotalMilliseconds);
        var cores = Math.Max(1, Environment.ProcessorCount);
        var rows = new List<ProcessRow>();
        var procs = Process.GetProcesses();
        try
        {
            foreach (var p in procs)
            {
                try
                {
                    var name = p.ProcessName;
                    var pid = p.Id;
                    double cpuMs = 0; long startTicks = 0; double cpuPct = 0;
                    try
                    {
                        cpuMs = p.TotalProcessorTime.TotalMilliseconds;
                        startTicks = p.StartTime.ToUniversalTime().Ticks;
                        if (_procCpuPrev.TryGetValue(pid, out var prev) &&
                            prev.Name == name && prev.StartTicks == startTicks && startTicks > 0)
                        {
                            var delta = cpuMs - prev.CpuMs;
                            if (delta >= 0) cpuPct = Math.Clamp((delta / elapsedMs) * (100.0 / cores), 0, 100);
                        }
                        _procCpuPrev[pid] = (cpuMs, startTicks, name);
                    }
                    catch { }

                    string path = TryGetProcessPathFast(pid);

                    rows.Add(new ProcessRow
                    {
                        Pid = pid,
                        Name = name,
                        CpuPercent = Math.Round(cpuPct, 1),
                        MemoryMb = Math.Round(p.WorkingSet64 / 1048576.0, 1),
                        PrivateMb = Math.Round(p.PrivateMemorySize64 / 1048576.0, 1),
                        Threads = p.Threads.Count,
                        Handles = p.HandleCount,
                        FilePath = path,
                        IsProtected = pid <= 4 || ProtectedProcesses.Contains(name)
                    });
                }
                catch { }
            }
        }
        finally { foreach (var p in procs) p.Dispose(); }
        _procSampleTime = now;
        return rows.OrderByDescending(r => r.MemoryMb).ToList();
    }

    public static (List<ModuleRow> Modules, string Summary, string? Error) GetProcessModules(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            var summary = $"{p.ProcessName} (PID {p.Id})  |  WS: {p.WorkingSet64 / 1048576.0:0.0} MB  |  Private: {p.PrivateMemorySize64 / 1048576.0:0.0} MB  |  Handles: {p.HandleCount}  |  Threads: {p.Threads.Count}";
            var mods = new List<ModuleRow>();
            try
            {
                foreach (ProcessModule m in p.Modules)
                {
                    string ver = "N/A";
                    try { ver = m.FileVersionInfo.FileVersion ?? "N/A"; } catch { }
                    mods.Add(new ModuleRow
                    {
                        Name = m.ModuleName,
                        SizeKb = m.ModuleMemorySize / 1024,
                        Version = ver,
                        Path = m.FileName
                    });
                }
                return (mods.OrderBy(m => m.Name, StringComparer.OrdinalIgnoreCase).ToList(), summary, null);
            }
            catch (Exception ex)
            {
                return (mods, summary, $"Module enumeration denied/failed: {ex.Message}");
            }
        }
        catch (Exception ex)
        {
            return (new List<ModuleRow>(), "", ex.Message);
        }
    }

    public static (bool Ok, string Message) TerminateProcessSafe(int pid, string expectedName)
    {
        var elev = IsElevated();
        if (pid <= 4 || ProtectedProcesses.Contains(expectedName))
        {
            var blocked = $"[BLOCKED] '{expectedName}' (PID {pid}) is a protected Windows process.";
            DiagnosticLogger.AuditAction("TerminateProcess", $"{expectedName}:{pid}", false, blocked, elev);
            return (false, blocked);
        }
        var (allowed, reason) = SecurityPolicy.CheckActionAllowed("TerminateProcess", $"{expectedName} (PID {pid})", requiresElevation: false, elev);
        if (!allowed) return (false, reason);
        try
        {
            using var p = Process.GetProcessById(pid);
            if (ProtectedProcesses.Contains(p.ProcessName))
            {
                var blocked = $"[BLOCKED] '{p.ProcessName}' is protected.";
                DiagnosticLogger.AuditAction("TerminateProcess", $"{p.ProcessName}:{pid}", false, blocked, elev);
                return (false, blocked);
            }
            p.Kill(entireProcessTree: false);
            var okMsg = $"[OK] Terminated {p.ProcessName} (PID {pid}).";
            DiagnosticLogger.AuditAction("TerminateProcess", $"{p.ProcessName}:{pid}", true, okMsg, elev);
            return (true, okMsg);
        }
        catch (Exception ex)
        {
            var errMsg = $"[ERROR] {ex.Message}";
            DiagnosticLogger.AuditAction("TerminateProcess", $"{expectedName}:{pid}", false, errMsg, elev);
            return (false, errMsg);
        }
    }

    // =========================================================================
    // NETWORK, DNS MATRIX, ADAPTER SWITCHER, TCP, ARP, HOSTS, WI-FI, SMB
    // =========================================================================
    public static async Task<string> MeasurePingAsync(string host = "1.1.1.1")
    {
        try
        {
            using var ping = new Ping();
            var reply = await ping.SendPingAsync(host, 1000);
            if (reply.Status == IPStatus.Success) return $"{reply.RoundtripTime} ms ICMP";
        }
        catch { }

        try
        {
            using var tcp = new TcpClient();
            var sw = Stopwatch.StartNew();
            using var cts = new CancellationTokenSource(800);
            await tcp.ConnectAsync(host, 443, cts.Token);
            sw.Stop();
            return $"{sw.ElapsedMilliseconds} ms TCP:443";
        }
        catch { return "NO RESPONSE"; }
    }

    public static List<AdapterRow> GetActivePhysicalAdapters()
    {
        var list = new List<AdapterRow>();
        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces()
                     .Where(n => n.OperationalStatus == OperationalStatus.Up &&
                                 n.NetworkInterfaceType != NetworkInterfaceType.Loopback &&
                                 n.NetworkInterfaceType != NetworkInterfaceType.Tunnel))
        {
            var props = ni.GetIPProperties();
            int ifIdx = 0, mtu = 0, prefixLen = 0;
            bool dhcp = false;
            try
            {
                var ipv4Props = props.GetIPv4Properties();
                if (ipv4Props is not null)
                {
                    ifIdx = ipv4Props.Index;
                    mtu = ipv4Props.Mtu;
                    dhcp = ipv4Props.IsDhcpEnabled;
                }
            }
            catch { }
            var uni = props.UnicastAddresses.FirstOrDefault(u => u.Address.AddressFamily == AddressFamily.InterNetwork);
            var ip = uni?.Address.ToString() ?? "N/A";
            if (uni is not null) try { prefixLen = uni.PrefixLength; } catch { }
            var gw = props.GatewayAddresses.FirstOrDefault(g => g.Address.AddressFamily == AddressFamily.InterNetwork)?.Address.ToString() ?? "N/A";
            var dnsList = props.DnsAddresses.Where(d => d.AddressFamily == AddressFamily.InterNetwork).Select(d => d.ToString()).ToList();
            var dns = string.Join(", ", dnsList);
            var secondaryDns = dnsList.Count > 1 ? dnsList[1] : "";
            var ipv6Addrs = props.UnicastAddresses.Where(u => u.Address.AddressFamily == AddressFamily.InterNetworkV6).Select(u => u.Address).ToList();
            var hasLinkLocalV6 = ipv6Addrs.Any(ip6 => ip6.IsIPv6LinkLocal);
            var dnsSuffix = "";
            try { dnsSuffix = props.DnsSuffix ?? ""; } catch { }
            var mac = string.Join("-", ni.GetPhysicalAddress().GetAddressBytes().Select(b => b.ToString("X2")));
            list.Add(new AdapterRow
            {
                IfIndex = ifIdx,
                Name = ni.Name,
                Description = ni.Description,
                Status = ni.OperationalStatus.ToString(),
                IpAddress = ip,
                Gateway = gw,
                Dns = string.IsNullOrEmpty(dns) ? "DHCP / Auto" : dns,
                SecondaryDns = secondaryDns,
                DnsSuffix = dnsSuffix,
                Ipv6Count = ipv6Addrs.Count,
                HasLinkLocalIpv6 = hasLinkLocalV6,
                Mac = string.IsNullOrEmpty(mac) ? "N/A" : mac,
                LinkSpeed = ni.Speed > 0 ? $"{ni.Speed / 1_000_000} Mbps" : "N/A",
                Mtu = mtu,
                DhcpEnabled = dhcp,
                PrefixLength = prefixLen
            });
        }
        uint bestIf = 0;
        try { if (NativeMethods.GetBestInterface(0x01010101u /* 1.1.1.1 */, out var bi) == 0) bestIf = bi; } catch { }
        return list.OrderBy(a => bestIf > 0 && a.IfIndex == (int)bestIf ? 0 : 1)
            .ThenBy(a => a.Gateway == "N/A" ? 1 : 0)
            .ThenBy(a => a.IfIndex)
            .ToList();
    }

    public static async Task<List<DnsResultRow>> MeasureDnsMatrixAsync()
    {
        var defaultDns = GetActivePhysicalAdapters()
            .SelectMany(a => a.Dns.Split(',', StringSplitOptions.RemoveEmptyEntries).Select(s => s.Trim()))
            .FirstOrDefault(s => IPAddress.TryParse(s, out _));

        var targets = new List<(string Name, string? Ip)>
        {
            ("Windows configured resolver", defaultDns),
            ("Cloudflare DNS", "1.1.1.1"),
            ("Cloudflare Secondary", "1.0.0.1"),
            ("Google Public DNS", "8.8.8.8"),
            ("Google Secondary", "8.8.4.4"),
            ("Quad9 DNS", "9.9.9.9")
        };

        var results = new List<DnsResultRow>();
        foreach (var (name, ip) in targets)
        {
            if (string.IsNullOrWhiteSpace(ip))
            {
                results.Add(new DnsResultRow { Name = name, Server = "N/A", Status = "No IPv4 resolver configured", Success = false });
                continue;
            }
            var samples = new List<double>();
            var rcodeNotes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            string? err = null;
            for (var i = 0; i < 3; i++)
            {
                try
                {
                    var packet = BuildDnsQuery($"wntdc-{Guid.NewGuid():N}.example.com", out var txId);
                    using var udp = new UdpClient();
                    using var cts = new CancellationTokenSource(1600);
                    var sw = Stopwatch.StartNew();
                    await udp.SendAsync(packet, packet.Length, ip, 53);
                    var resp = await udp.ReceiveAsync(cts.Token);
                    sw.Stop();
                    if (resp.Buffer.Length < 12) { err = "Truncated DNS header"; continue; }
                    if (((resp.Buffer[0] << 8) | resp.Buffer[1]) != txId) { err = "TXID mismatch"; continue; }
                    if ((resp.Buffer[2] & 0x80) == 0) { err = "Not a DNS response"; continue; }
                    var tc = (resp.Buffer[2] & 0x02) != 0;
                    var rcode = resp.Buffer[3] & 0x0F;
                    if (tc) rcodeNotes.Add("TC (Truncated)");
                    if (rcode == 0) rcodeNotes.Add("NOERROR");
                    else if (rcode == 3) rcodeNotes.Add("NXDOMAIN");
                    else rcodeNotes.Add($"RCODE {rcode}");
                    samples.Add(sw.Elapsed.TotalMilliseconds);
                }
                catch (Exception ex) { err = ex.Message; }
            }
            if (samples.Count > 0)
            {
                samples.Sort();
                var med = samples.Count % 2 == 1 ? samples[samples.Count / 2] : (samples[samples.Count / 2 - 1] + samples[samples.Count / 2]) / 2.0;
                var badRcode = rcodeNotes.Any(r => r.StartsWith("RCODE", StringComparison.OrdinalIgnoreCase) || r.StartsWith("TC", StringComparison.OrdinalIgnoreCase));
                results.Add(new DnsResultRow
                {
                    Name = name,
                    Server = ip,
                    MedianMs = Math.Round(med, 2),
                    MinMs = Math.Round(samples[0], 2),
                    MaxMs = Math.Round(samples[^1], 2),
                    RCodeNote = rcodeNotes.Count > 0 ? string.Join(", ", rcodeNotes) : "OK",
                    Success = true,
                    Status = badRcode ? "WARN (RCODE/TC)" : (med >= 150 ? "Slow" : "OK")
                });
            }
            else
            {
                results.Add(new DnsResultRow { Name = name, Server = ip, RCodeNote = "N/A", Success = false, Status = $"FAILED ({err ?? "timeout"})" });
            }
        }
        return results;
    }

    private static byte[] BuildDnsQuery(string domain, out int txId)
    {
        txId = RandomNumberGenerator.GetInt32(0, 65536);
        var buf = new List<byte>(128) { (byte)(txId >> 8), (byte)(txId & 0xFF), 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
        foreach (var part in domain.Split('.'))
        {
            var b = Encoding.ASCII.GetBytes(part);
            buf.Add((byte)b.Length);
            buf.AddRange(b);
        }
        buf.AddRange(new byte[] { 0, 0, 1, 0, 1 });
        return buf.ToArray();
    }

    public static async Task<(bool Ok, string Message)> SetAdapterDnsAsync(int ifIndex, string adapterName, string preset)
    {
        var elev = IsElevated();
        var (allowed, reason) = SecurityPolicy.CheckActionAllowed("SetAdapterDns", $"{adapterName} -> {preset}", requiresElevation: true, elev);
        if (!allowed) return (false, reason);
        var netsh = FindTool("netsh.exe");
        if (netsh is null)
        {
            DiagnosticLogger.AuditAction("SetAdapterDns", adapterName, false, "netsh.exe not found", elev);
            return (false, "[ERROR] netsh.exe not found.");
        }

        string primary = "", secondary = "";
        bool isDhcp = false;
        switch (preset)
        {
            case "Cloudflare": primary = "1.1.1.1"; secondary = "1.0.0.1"; break;
            case "Google": primary = "8.8.8.8"; secondary = "8.8.4.4"; break;
            case "Quad9": primary = "9.9.9.9"; secondary = "149.112.112.112"; break;
            case "DHCP": isDhcp = true; break;
            default: return (false, "Unknown DNS preset.");
        }

        if (isDhcp)
        {
            var (c, o, e) = await RunProcessAsync(netsh, $"interface ipv4 set dnsservers name=\"{adapterName}\" source=dhcp");
            if (c != 0)
            {
                var err = $"[ERROR] {o} {e}".Trim();
                DiagnosticLogger.AuditAction("SetAdapterDns", $"{adapterName} -> DHCP", false, err, elev);
                return (false, err);
            }
        }
        else
        {
            var (c1, o1, e1) = await RunProcessAsync(netsh, $"interface ipv4 set dnsservers name=\"{adapterName}\" static {primary} primary validate=no");
            if (c1 != 0)
            {
                var err = $"[ERROR] {o1} {e1}".Trim();
                DiagnosticLogger.AuditAction("SetAdapterDns", $"{adapterName} -> {preset}", false, err, elev);
                return (false, err);
            }
            await RunProcessAsync(netsh, $"interface ipv4 add dnsservers name=\"{adapterName}\" {secondary} index=2 validate=no");
        }
        NativeMethods.DnsFlushResolverCache();
        var updated = GetActivePhysicalAdapters().FirstOrDefault(a => a.IfIndex == ifIndex);
        var okMsg = $"[OK] DNS updated & cache flushed. Verified: {updated?.Dns ?? preset}";
        DiagnosticLogger.AuditAction("SetAdapterDns", $"{adapterName} -> {preset}", true, okMsg, elev);
        return (true, okMsg);
    }

    public static string FlushDnsNative()
    {
        var elev = IsElevated();
        var (allowed, reason) = SecurityPolicy.CheckActionAllowed("FlushDnsCache", "Local DNS Client", requiresElevation: false, elev);
        if (!allowed) return reason;
        var ok = NativeMethods.DnsFlushResolverCache();
        var msg = ok
            ? "[OK] Windows DNS resolver cache cleared via dnsapi.dll."
            : $"[ERROR] DnsFlushResolverCache returned false (Win32 {Marshal.GetLastWin32Error()}).";
        DiagnosticLogger.AuditAction("FlushDnsCache", "Local DNS Client", ok, msg, elev);
        return msg;
    }

    public static List<TcpConnectionRow> GetTcpConnections()
    {
        var list = new List<TcpConnectionRow>();
        var procMap = new Dictionary<int, string>();
        var procs = Process.GetProcesses();
        try
        {
            foreach (var p in procs)
            {
                try { procMap[p.Id] = p.ProcessName; }
                catch { }
            }
        }
        finally { foreach (var p in procs) p.Dispose(); }

        var pathCache = new Dictionary<int, string>();
        int size = 0;
        var rc = NativeMethods.GetExtendedTcpTable(IntPtr.Zero, ref size, true, NativeMethods.AF_INET, NativeMethods.TCP_TABLE_OWNER_PID_ALL, 0);
        if (size <= 4)
        {
            if (rc != 0 && rc != NativeMethods.ERROR_INSUFFICIENT_BUFFER)
                DiagnosticLogger.Log(LogSeverity.Warning, "GetExtendedTcpTable", $"Probe returned {rc}");
            return list;
        }

        var rowSize = Marshal.SizeOf<NativeMethods.MibTcpRowOwnerPid>();
        for (var attempt = 0; attempt < 3; attempt++)
        {
            using var buf = new SafeHGlobalBuffer(size);
            rc = NativeMethods.GetExtendedTcpTable(buf.Pointer, ref size, true, NativeMethods.AF_INET, NativeMethods.TCP_TABLE_OWNER_PID_ALL, 0);
            if (rc == NativeMethods.ERROR_INSUFFICIENT_BUFFER && size > 4) continue;
            if (rc != 0)
            {
                DiagnosticLogger.Log(LogSeverity.Warning, "GetExtendedTcpTable", $"Query failed with Win32 error {rc}");
                return list;
            }
            int count = Marshal.ReadInt32(buf.Pointer);
            int maxRows = Math.Max(0, (size - 4) / rowSize);
            if (count > maxRows) count = maxRows;
            var ptr = IntPtr.Add(buf.Pointer, 4);
            for (var i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<NativeMethods.MibTcpRowOwnerPid>(ptr);
                ptr = IntPtr.Add(ptr, rowSize);
                var locIp = new IPAddress(row.localAddr).ToString();
                var remIp = new IPAddress(row.remoteAddr).ToString();
                var locPort = IPAddress.NetworkToHostOrder((short)row.localPort) & 0xFFFF;
                var remPort = IPAddress.NetworkToHostOrder((short)row.remotePort) & 0xFFFF;
                var state = row.state switch
                {
                    1 => "Closed", 2 => "Listen", 3 => "SynSent", 4 => "SynRcvd",
                    5 => "Established", 6 => "FinWait1", 7 => "FinWait2", 8 => "CloseWait",
                    9 => "Closing", 10 => "LastAck", 11 => "TimeWait", 12 => "DeleteTcb",
                    _ => row.state.ToString()
                };
                procMap.TryGetValue(row.owningPid, out var pName);
                if (!pathCache.TryGetValue(row.owningPid, out var exePath))
                {
                    exePath = TryGetProcessPathFast(row.owningPid);
                    pathCache[row.owningPid] = exePath;
                }
                var isExt = !remIp.StartsWith("127.") && remIp != "0.0.0.0";
                list.Add(new TcpConnectionRow
                {
                    LocalAddress = locIp,
                    LocalPort = locPort,
                    RemoteAddress = remIp,
                    RemotePort = remPort,
                    State = state,
                    Pid = row.owningPid,
                    ProcessName = string.IsNullOrEmpty(pName) ? (row.owningPid <= 4 ? "System/Kernel" : $"PID {row.owningPid}") : pName,
                    FilePath = exePath,
                    IsExternal = isExt
                });
            }
            break;
        }
        return list;
    }

    public static int GetUdpEndpointCount()
    {
        int size = 0;
        _ = NativeMethods.GetExtendedUdpTable(IntPtr.Zero, ref size, false, NativeMethods.AF_INET, NativeMethods.UDP_TABLE_OWNER_PID, 0);
        if (size <= 4) return 0;
        for (var attempt = 0; attempt < 3; attempt++)
        {
            using var buf = new SafeHGlobalBuffer(size);
            var rc = NativeMethods.GetExtendedUdpTable(buf.Pointer, ref size, false, NativeMethods.AF_INET, NativeMethods.UDP_TABLE_OWNER_PID, 0);
            if (rc == NativeMethods.ERROR_INSUFFICIENT_BUFFER && size > 4) continue;
            if (rc != 0)
            {
                DiagnosticLogger.Log(LogSeverity.Warning, "GetExtendedUdpTable", $"Query failed with Win32 error {rc}");
                return 0;
            }
            return Math.Max(0, Marshal.ReadInt32(buf.Pointer));
        }
        return 0;
    }

    public static List<ArpRow> GetArpTable()
    {
        var list = new List<ArpRow>();
        int size = 0;
        _ = NativeMethods.GetIpNetTable(IntPtr.Zero, ref size, true);
        if (size <= 4) return list;
        var rowSize = Marshal.SizeOf<NativeMethods.MibIpNetRow>();
        for (var attempt = 0; attempt < 3; attempt++)
        {
            using var buf = new SafeHGlobalBuffer(size);
            var rc = NativeMethods.GetIpNetTable(buf.Pointer, ref size, true);
            if (rc == NativeMethods.ERROR_INSUFFICIENT_BUFFER && size > 4) continue;
            if (rc != 0)
            {
                DiagnosticLogger.Log(LogSeverity.Warning, "GetIpNetTable", $"Query failed with Win32 error {rc}");
                return list;
            }
            int count = Marshal.ReadInt32(buf.Pointer);
            int maxRows = Math.Max(0, (size - 4) / rowSize);
            if (count > maxRows) count = maxRows;
            var ptr = IntPtr.Add(buf.Pointer, 4);
            for (var i = 0; i < count; i++)
            {
                var r = Marshal.PtrToStructure<NativeMethods.MibIpNetRow>(ptr);
                ptr = IntPtr.Add(ptr, rowSize);
                var type = r.dwType switch { 1 => "Other", 2 => "Invalid", 3 => "Dynamic", 4 => "Static", _ => r.dwType.ToString() };
                var mac = string.Join("-", new[] { r.bPhysAddr0, r.bPhysAddr1, r.bPhysAddr2, r.bPhysAddr3, r.bPhysAddr4, r.bPhysAddr5 }.Select(b => b.ToString("X2")));
                list.Add(new ArpRow
                {
                    IpAddress = new IPAddress(r.dwAddr).ToString(),
                    MacAddress = mac,
                    Type = type,
                    InterfaceIndex = r.dwIndex
                });
            }
            break;
        }
        return list;
    }

    public static string HostsFilePath =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"drivers\etc\hosts");

    public static List<string> GetHostsOverrides()
    {
        if (!File.Exists(HostsFilePath)) return new List<string>();
        try
        {
            return File.ReadAllLines(HostsFilePath)
                .Select(l => l.Trim())
                .Where(l => l.Length > 0 && !l.StartsWith('#'))
                .ToList();
        }
        catch { return new List<string>(); }
    }

    public static async Task<string> GetWifiDiagnosticsAsync()
    {
        var sb = new StringBuilder();
        var netsh = FindTool("netsh.exe");
        if (netsh is not null)
        {
            sb.AppendLine("=== WLAN INTERFACES ===");
            var (_, ifaceOut, _) = await RunProcessAsync(netsh, "wlan show interfaces", 5000);
            sb.AppendLine(string.IsNullOrWhiteSpace(ifaceOut) ? "No WLAN interfaces returned." : ifaceOut.Trim());
            sb.AppendLine();
            sb.AppendLine("=== WLAN DRIVER CAPABILITIES ===");
            var (_, drvOut, _) = await RunProcessAsync(netsh, "wlan show drivers", 5000);
            sb.AppendLine(string.IsNullOrWhiteSpace(drvOut) ? "WLAN driver info unavailable." : drvOut.Trim());
        }
        else sb.AppendLine("netsh.exe unavailable.");

        sb.AppendLine();
        sb.AppendLine("=== WIRELESS NETWORK ADAPTERS ===");
        var wireless = GetActivePhysicalAdapters()
            .Where(a => Regex.IsMatch(a.Description + " " + a.Name, @"wireless|wi-?fi|802\.11|wlan", RegexOptions.IgnoreCase)).ToList();
        if (wireless.Count == 0) sb.AppendLine("No active wireless adapters detected.");
        foreach (var w in wireless)
            sb.AppendLine($"{w.Name} | {w.Status} | {w.LinkSpeed} | MAC {w.Mac} | {w.Description}");
        return sb.ToString();
    }

    public static List<SmbShareRow> GetSmbShares()
    {
        var list = new List<SmbShareRow>();
        int resume = 0;
        var rc = NativeMethods.NetShareEnum(null, 2, out var buf, -1, out var read, out _, ref resume);
        if (rc != 0 || buf == IntPtr.Zero) return list;
        try
        {
            var size = Marshal.SizeOf<NativeMethods.ShareInfo2>();
            for (var i = 0; i < read; i++)
            {
                var sh = Marshal.PtrToStructure<NativeMethods.ShareInfo2>(IntPtr.Add(buf, i * size));
                var type = (sh.shi2_type & 0x0FFFFFFF) switch { 0 => "Disk", 1 => "PrintQ", 2 => "Device", 3 => "IPC", _ => sh.shi2_type.ToString() };
                if ((sh.shi2_type & 0x80000000) != 0) type += " (Admin)";
                list.Add(new SmbShareRow
                {
                    Name = sh.shi2_netname ?? "",
                    Path = sh.shi2_path ?? "",
                    Type = type,
                    Description = sh.shi2_remark ?? "",
                    CurrentUses = sh.shi2_current_uses
                });
            }
        }
        finally { NativeMethods.NetApiBufferFree(buf); }
        return list;
    }

    public static List<SmbSessionRow> GetSmbSessions()
    {
        var list = new List<SmbSessionRow>();
        int resume = 0;
        var rc2 = NativeMethods.NetSessionEnum(null, null, null, 2, out var buf2, -1, out var read2, out _, ref resume);
        if (rc2 == 0 && buf2 != IntPtr.Zero)
        {
            try
            {
                var size = Marshal.SizeOf<NativeMethods.SessionInfo2>();
                for (var i = 0; i < read2; i++)
                {
                    var s = Marshal.PtrToStructure<NativeMethods.SessionInfo2>(IntPtr.Add(buf2, i * size));
                    list.Add(new SmbSessionRow
                    {
                        Client = s.sesi2_cname ?? "",
                        User = s.sesi2_username ?? "",
                        OpenFiles = s.sesi2_num_opens,
                        ConnectedSeconds = s.sesi2_time,
                        IdleSeconds = s.sesi2_idle_time
                    });
                }
                return list;
            }
            finally { NativeMethods.NetApiBufferFree(buf2); }
        }

        resume = 0;
        var rc = NativeMethods.NetSessionEnum(null, null, null, 10, out var buf, -1, out var read, out _, ref resume);
        if (rc != 0 || buf == IntPtr.Zero) return list;
        try
        {
            var size = Marshal.SizeOf<NativeMethods.SessionInfo10>();
            for (var i = 0; i < read; i++)
            {
                var s = Marshal.PtrToStructure<NativeMethods.SessionInfo10>(IntPtr.Add(buf, i * size));
                list.Add(new SmbSessionRow
                {
                    Client = s.sesi10_cname ?? "",
                    User = s.sesi10_username ?? "",
                    OpenFiles = 0,
                    ConnectedSeconds = s.sesi10_time,
                    IdleSeconds = s.sesi10_idle_time
                });
            }
        }
        finally { NativeMethods.NetApiBufferFree(buf); }
        return list;
    }

    // =========================================================================
    // SERVICES (SCM READ + START / STOP / RESTART) & DRIVERS ([W], [X], [DR])
    // =========================================================================
    public static List<ServiceRow> GetServices(bool force = false)
    {
        lock (_cacheLock)
        {
            if (!force && _servicesCache is { } sc && (DateTime.UtcNow - sc.At).TotalSeconds < 12)
                return sc.Data;
        }
        var list = new List<ServiceRow>();
        using var scm = new SafeScmHandle(NativeMethods.OpenSCManagerW(null, null, NativeMethods.SC_MANAGER_ENUMERATE_SERVICE));
        if (scm.IsInvalid)
        {
            DiagnosticLogger.Log(LogSeverity.Warning, "OpenSCManagerW", $"Failed with Win32 error {Marshal.GetLastWin32Error()}");
            return list;
        }
        uint needed = 0, returned = 0, resume = 0;
        NativeMethods.EnumServicesStatusExW(scm.DangerousGetHandle(), 0, NativeMethods.SERVICE_WIN32, NativeMethods.SERVICE_STATE_ALL,
            IntPtr.Zero, 0, out needed, out returned, ref resume, null);
        if (needed == 0 || needed > 64 * 1024 * 1024) return list;

        for (var attempt = 0; attempt < 3; attempt++)
        {
            using var buf = new SafeHGlobalBuffer((int)needed);
            resume = 0;
            var ok = NativeMethods.EnumServicesStatusExW(scm.DangerousGetHandle(), 0, NativeMethods.SERVICE_WIN32, NativeMethods.SERVICE_STATE_ALL,
                buf.Pointer, needed, out var extraNeeded, out returned, ref resume, null);
            if (!ok)
            {
                var err = Marshal.GetLastWin32Error();
                if (err == NativeMethods.ERROR_MORE_DATA && extraNeeded > 0 && extraNeeded <= 64 * 1024 * 1024)
                {
                    needed = extraNeeded + 4096;
                    continue;
                }
                DiagnosticLogger.Log(LogSeverity.Warning, "EnumServicesStatusExW", $"Failed with Win32 error {err}");
                return list;
            }

            var size = Marshal.SizeOf<NativeMethods.EnumServiceStatusProcess>();
            using var svcRoot = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            for (var i = 0; i < returned; i++)
            {
                var s = Marshal.PtrToStructure<NativeMethods.EnumServiceStatusProcess>(IntPtr.Add(buf.Pointer, i * size));
                var name = Marshal.PtrToStringUni(s.lpServiceName) ?? "";
                var display = Marshal.PtrToStringUni(s.lpDisplayName) ?? name;
                var state = s.dwCurrentState switch
                {
                    1 => "Stopped", 2 => "StartPending", 3 => "StopPending", 4 => "Running",
                    5 => "ContinuePending", 6 => "PausePending", 7 => "Paused", _ => s.dwCurrentState.ToString()
                };
                string startMode = "Unknown", acct = "", bin = "";
                try
                {
                    using var sk = svcRoot?.OpenSubKey(name);
                    if (sk is not null)
                    {
                        startMode = Convert.ToInt32(sk.GetValue("Start") ?? -1) switch
                        {
                            2 => "Auto", 3 => "Manual", 4 => "Disabled", 0 => "Boot", 1 => "System", _ => "Unknown"
                        };
                        acct = sk.GetValue("ObjectName")?.ToString() ?? "";
                        bin = sk.GetValue("ImagePath")?.ToString() ?? "";
                    }
                }
                catch (Exception ex) { DiagnosticLogger.Log(LogSeverity.Warning, $"ServiceReg:{name}", ex.Message); }
                list.Add(new ServiceRow
                {
                    Name = name, DisplayName = display, State = state,
                    StartMode = startMode, Pid = s.dwProcessId, Account = acct, BinaryPath = bin
                });
            }
            break;
        }
        var ordered = list.OrderBy(s => s.Name, StringComparer.OrdinalIgnoreCase).ToList();
        lock (_cacheLock) { _servicesCache = (ordered, DateTime.UtcNow); }
        return ordered;
    }

    public static (bool Ok, string Message) ControlServiceNative(string serviceName, string action)
    {
        var elev = IsElevated();
        if (action is "Stop" or "Restart" && SecurityPolicy.ProtectedServices.Contains(serviceName))
        {
            var blocked = $"[BLOCKED] '{serviceName}' is a critical protected Windows service.";
            DiagnosticLogger.AuditAction($"Service:{action}", serviceName, false, blocked, elev);
            return (false, blocked);
        }
        var (allowed, reason) = SecurityPolicy.CheckActionAllowed($"Service:{action}", serviceName, requiresElevation: true, elev);
        if (!allowed) return (false, reason);

        using var scm = new SafeScmHandle(NativeMethods.OpenSCManagerW(null, null, NativeMethods.SC_MANAGER_CONNECT));
        if (scm.IsInvalid)
        {
            var msg = $"[ERROR] OpenSCManager failed (Win32 {Marshal.GetLastWin32Error()}).";
            DiagnosticLogger.AuditAction($"Service:{action}", serviceName, false, msg, elev);
            return (false, msg);
        }
        uint access = NativeMethods.SERVICE_START | NativeMethods.SERVICE_STOP | NativeMethods.SERVICE_QUERY_STATUS;
        using var svc = new SafeScmHandle(NativeMethods.OpenServiceW(scm.DangerousGetHandle(), serviceName, access));
        if (svc.IsInvalid)
        {
            var msg = $"[ERROR] OpenService('{serviceName}') failed (Win32 {Marshal.GetLastWin32Error()}).";
            DiagnosticLogger.AuditAction($"Service:{action}", serviceName, false, msg, elev);
            return (false, msg);
        }

        if (action is "Stop" or "Restart")
        {
            if (!NativeMethods.ControlService(svc.DangerousGetHandle(), NativeMethods.SERVICE_CONTROL_STOP, out _) && action == "Stop")
            {
                var msg = $"[ERROR] Stop failed (Win32 {Marshal.GetLastWin32Error()}).";
                DiagnosticLogger.AuditAction("Service:Stop", serviceName, false, msg, elev);
                return (false, msg);
            }
            if (action == "Restart")
            {
                var deadline = Environment.TickCount64 + 6000;
                while (Environment.TickCount64 < deadline)
                {
                    if (NativeMethods.QueryServiceStatus(svc.DangerousGetHandle(), out var st) && st.dwCurrentState == NativeMethods.SERVICE_STOPPED)
                        break;
                    Thread.Sleep(250);
                }
            }
        }
        if (action is "Start" or "Restart")
        {
            if (!NativeMethods.StartServiceW(svc.DangerousGetHandle(), 0, null))
            {
                var msg = $"[ERROR] Start failed (Win32 {Marshal.GetLastWin32Error()}).";
                DiagnosticLogger.AuditAction($"Service:{action}", serviceName, false, msg, elev);
                return (false, msg);
            }
        }
        lock (_cacheLock) { _servicesCache = null; }
        var okMsg = $"[OK] {action} completed for service '{serviceName}'.";
        DiagnosticLogger.AuditAction($"Service:{action}", serviceName, true, okMsg, elev);
        return (true, okMsg);
    }

    public static List<DriverRow> GetPnpFaults()
    {
        var list = new List<DriverRow>();
        foreach (var d in QueryWmi("SELECT Name, ConfigManagerErrorCode, DeviceID FROM Win32_PnPEntity WHERE ConfigManagerErrorCode != 0"))
        {
            using (d)
            {
                list.Add(new DriverRow
                {
                    Name = WmiStr(d, "Name"),
                    ErrorCode = (int)WmiLong(d, "ConfigManagerErrorCode"),
                    State = $"Error {WmiStr(d, "ConfigManagerErrorCode")}",
                    Path = WmiStr(d, "DeviceID")
                });
            }
        }
        return list;
    }

    public static List<DriverRow> GetSignedDrivers(bool force = false)
    {
        lock (_cacheLock)
        {
            if (!force && _signedDriversCache is { } dc && (DateTime.UtcNow - dc.At).TotalSeconds < 60)
                return dc.Data;
        }
        var list = new List<DriverRow>();
        foreach (var d in QueryWmi("SELECT DeviceName, DriverProviderName, DriverVersion, IsSigned, InfName FROM Win32_PnPSignedDriver"))
        {
            using (d)
            {
                var name = WmiStr(d, "DeviceName", "");
                if (string.IsNullOrEmpty(name)) continue;
                object? rawSigned = null;
                try { rawSigned = d["IsSigned"]; } catch { }
                var signed = rawSigned is bool b ? (b ? "Signed" : "Unsigned") : "Unknown";
                list.Add(new DriverRow
                {
                    Name = name,
                    Provider = WmiStr(d, "DriverProviderName"),
                    Version = WmiStr(d, "DriverVersion"),
                    Signed = signed,
                    Path = WmiStr(d, "InfName")
                });
            }
        }
        var ordered = list.OrderBy(x => x.Signed == "Unsigned" ? 0 : 1).ThenBy(x => x.Name).ToList();
        lock (_cacheLock) { _signedDriversCache = (ordered, DateTime.UtcNow); }
        return ordered;
    }

    public static List<DriverRow> GetKernelDrivers()
    {
        var list = new List<DriverRow>();
        using var scm = new SafeScmHandle(NativeMethods.OpenSCManagerW(null, null, NativeMethods.SC_MANAGER_ENUMERATE_SERVICE));
        if (scm.IsInvalid)
        {
            DiagnosticLogger.Log(LogSeverity.Warning, "GetKernelDrivers", $"OpenSCManagerW failed with Win32 error {Marshal.GetLastWin32Error()}");
            return list;
        }
        const uint maxDriverBuf = 32u * 1024u * 1024u;
        uint needed = 0, returned = 0, resume = 0;
        NativeMethods.EnumServicesStatusExW(scm.DangerousGetHandle(), 0, NativeMethods.SERVICE_DRIVER, NativeMethods.SERVICE_ACTIVE,
            IntPtr.Zero, 0, out needed, out returned, ref resume, null);
        if (needed == 0 || needed > maxDriverBuf) return list;

        for (var attempt = 0; attempt < 3; attempt++)
        {
            using var buf = new SafeHGlobalBuffer((int)needed);
            resume = 0;
            var ok = NativeMethods.EnumServicesStatusExW(scm.DangerousGetHandle(), 0, NativeMethods.SERVICE_DRIVER, NativeMethods.SERVICE_ACTIVE,
                buf.Pointer, (uint)buf.Size, out var extraNeeded, out returned, ref resume, null);
            var err = Marshal.GetLastWin32Error();
            if (!ok && err == NativeMethods.ERROR_MORE_DATA && extraNeeded > 0 && needed + extraNeeded <= maxDriverBuf)
            {
                needed += extraNeeded + 4096;
                continue;
            }
            if (!ok)
            {
                DiagnosticLogger.Log(LogSeverity.Warning, "GetKernelDrivers", $"EnumServicesStatusExW failed with Win32 error {err}");
                break;
            }

            var size = Marshal.SizeOf<NativeMethods.EnumServiceStatusProcess>();
            var maxRows = buf.Size / size;
            var count = Math.Min((int)returned, maxRows);
            using var svcRoot = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            for (var i = 0; i < count; i++)
            {
                var s = Marshal.PtrToStructure<NativeMethods.EnumServiceStatusProcess>(IntPtr.Add(buf.Pointer, i * size));
                var name = Marshal.PtrToStringUni(s.lpServiceName) ?? "";
                var disp = Marshal.PtrToStringUni(s.lpDisplayName) ?? name;
                string bin = "", start = "Unknown";
                try
                {
                    using var sk = svcRoot?.OpenSubKey(name);
                    if (sk is not null)
                    {
                        bin = sk.GetValue("ImagePath")?.ToString() ?? "";
                        start = Convert.ToInt32(sk.GetValue("Start") ?? -1) switch { 0 => "Boot", 1 => "System", 2 => "Auto", 3 => "Manual", 4 => "Disabled", _ => "Unknown" };
                    }
                }
                catch (Exception ex)
                {
                    DiagnosticLogger.Log(LogSeverity.Warning, "GetKernelDrivers.Reg", $"{name}: {ex.Message}");
                }
                list.Add(new DriverRow { Name = name, DisplayName = disp, State = "Running", StartMode = start, Path = bin });
            }
            break;
        }
        return list.OrderBy(d => d.Name).ToList();
    }

    // =========================================================================
    // STARTUP AUTORUN REGISTRY ([U]) & SCHEDULED TASKS ([J])
    // =========================================================================
    private const string DisabledSuffix = @"_WNTDC_Disabled";

    public static List<StartupRow> GetStartupEntries()
    {
        var list = new List<StartupRow>();
        var hives = new (RegistryKey Root, string HiveName, string SubKey, string User)[]
        {
            (Registry.CurrentUser, "HKCU", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", Environment.UserName),
            (Registry.LocalMachine, "HKLM", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "All Users"),
            (Registry.LocalMachine, "HKLM", @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "All Users (32-bit)")
        };

        foreach (var (root, hiveName, subKey, user) in hives)
        {
            using (var key = root.OpenSubKey(subKey))
            {
                if (key is not null)
                {
                    foreach (var name in key.GetValueNames())
                    {
                        list.Add(new StartupRow
                        {
                            Name = name,
                            Command = key.GetValue(name)?.ToString() ?? "",
                            Location = $"{hiveName}\\{subKey}",
                            User = user,
                            RegistryHive = hiveName,
                            RegistrySubKey = subKey,
                            CanToggle = true,
                            IsEnabled = true
                        });
                    }
                }
            }
            using (var dKey = root.OpenSubKey(subKey + DisabledSuffix))
            {
                if (dKey is not null)
                {
                    foreach (var name in dKey.GetValueNames())
                    {
                        list.Add(new StartupRow
                        {
                            Name = name,
                            Command = dKey.GetValue(name)?.ToString() ?? "",
                            Location = $"{hiveName}\\{subKey} (Disabled)",
                            User = user,
                            RegistryHive = hiveName,
                            RegistrySubKey = subKey,
                            CanToggle = true,
                            IsEnabled = false
                        });
                    }
                }
            }
        }

        // Startup folders (read-only view)
        var folders = new[]
        {
            (Environment.GetFolderPath(Environment.SpecialFolder.Startup), Environment.UserName, "User Startup Folder"),
            (Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), "All Users", "Common Startup Folder")
        };
        foreach (var (dir, user, loc) in folders)
        {
            if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) continue;
            try
            {
                foreach (var f in Directory.GetFiles(dir))
                {
                    if (Path.GetFileName(f).Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
                    list.Add(new StartupRow { Name = Path.GetFileName(f), Command = f, Location = loc, User = user, CanToggle = false, IsEnabled = true });
                }
            }
            catch { }
        }
        return list;
    }

    public static (bool Ok, string Message) ToggleStartupEntry(StartupRow row)
    {
        if (!row.CanToggle) return (false, "[INFO] Startup folder entries are managed directly in Explorer.");
        var elev = IsElevated();
        var (allowed, reason) = SecurityPolicy.CheckActionAllowed("ToggleStartup", $"{row.RegistryHive}\\{row.Name}", requiresElevation: row.RegistryHive == "HKLM", elev);
        if (!allowed) return (false, reason);
        try
        {
            var root = row.RegistryHive == "HKCU" ? Registry.CurrentUser : Registry.LocalMachine;
            var srcSub = row.IsEnabled ? row.RegistrySubKey : row.RegistrySubKey + DisabledSuffix;
            var dstSub = row.IsEnabled ? row.RegistrySubKey + DisabledSuffix : row.RegistrySubKey;

            using var src = root.OpenSubKey(srcSub, writable: true);
            if (src is null) return (false, "[ERROR] Source registry key unavailable.");
            var val = src.GetValue(row.Name);
            if (val is null) return (false, "[ERROR] Startup value no longer exists.");

            using var dst = root.CreateSubKey(dstSub, writable: true);
            dst.SetValue(row.Name, val);
            src.DeleteValue(row.Name);
            var msg = $"[OK] {(row.IsEnabled ? "Disabled" : "Enabled")} startup entry '{row.Name}'.";
            DiagnosticLogger.AuditAction("ToggleStartup", $"{row.RegistryHive}\\{row.Name}", true, msg, elev);
            return (true, msg);
        }
        catch (Exception ex) { return (false, $"[ERROR] {ex.Message}"); }
    }

    public static List<ScheduledTaskRow> GetScheduledTasks(bool includeMicrosoft = false)
    {
        var list = new List<ScheduledTaskRow>();
        object? svcObj = null;
        try
        {
            var t = Type.GetTypeFromProgID("Schedule.Service");
            if (t is null) return list;
            svcObj = Activator.CreateInstance(t);
            dynamic svc = svcObj!;
            svc.Connect();
            dynamic root = svc.GetFolder("\\");
            WalkTaskFolder(root, includeMicrosoft, list);
        }
        catch { }
        finally { if (svcObj is not null) try { Marshal.FinalReleaseComObject(svcObj); } catch { } }
        return list.OrderBy(x => x.Path).ThenBy(x => x.Name).ToList();
    }

    private static void WalkTaskFolder(dynamic folder, bool includeMs, List<ScheduledTaskRow> outList)
    {
        string path = folder.Path?.ToString() ?? "\\";
        if (!includeMs && path.StartsWith(@"\Microsoft\", StringComparison.OrdinalIgnoreCase)) return;
        if (!includeMs && path.Equals(@"\Microsoft", StringComparison.OrdinalIgnoreCase)) return;

        try
        {
            foreach (dynamic task in folder.GetTasks(1))
            {
                try
                {
                    int stateCode = (int)task.State;
                    var state = stateCode switch { 1 => "Disabled", 2 => "Queued", 3 => "Ready", 4 => "Running", _ => "Unknown" };
                    string actionText = "Custom Handler";
                    try
                    {
                        dynamic actions = task.Definition.Actions;
                        if (actions.Count > 0)
                        {
                            dynamic a0 = actions[1]; // COM collections are 1-indexed
                            string exe = a0.Path?.ToString() ?? "";
                            string args = a0.Arguments?.ToString() ?? "";
                            if (!string.IsNullOrEmpty(exe)) actionText = $"{exe} {args}".Trim();
                        }
                    }
                    catch { }
                    outList.Add(new ScheduledTaskRow
                    {
                        Name = task.Name?.ToString() ?? "",
                        Path = task.Path?.ToString() ?? "",
                        State = state,
                        Enabled = (bool)task.Enabled,
                        Action = actionText,
                        LastRunTime = FormatComDate(task.LastRunTime),
                        NextRunTime = FormatComDate(task.NextRunTime)
                    });
                }
                catch { }
            }
        }
        catch { }

        try
        {
            foreach (dynamic sub in folder.GetFolders(0))
                WalkTaskFolder(sub, includeMs, outList);
        }
        catch { }
    }

    private static string FormatComDate(object? d)
    {
        if (d is DateTime dt && dt.Year > 1990) return dt.ToString("yyyy-MM-dd HH:mm");
        return "—";
    }

    public static (bool Ok, string Message) ManageScheduledTask(string fullPath, string action)
    {
        object? svcObj = null;
        try
        {
            var t = Type.GetTypeFromProgID("Schedule.Service");
            if (t is null) return (false, "[ERROR] Task Scheduler COM unavailable.");
            svcObj = Activator.CreateInstance(t);
            dynamic svc = svcObj!;
            svc.Connect();
            var idx = fullPath.LastIndexOf('\\');
            var folderPath = idx <= 0 ? "\\" : fullPath[..idx];
            var taskName = idx < 0 ? fullPath : fullPath[(idx + 1)..];
            dynamic folder = svc.GetFolder(folderPath);
            dynamic task = folder.GetTask(taskName);
            switch (action)
            {
                case "Enable": task.Enabled = true; break;
                case "Disable": task.Enabled = false; break;
                case "Run": task.Run(null); break;
            }
            return (true, $"[OK] Scheduled task '{taskName}': {action}.");
        }
        catch (Exception ex) { return (false, $"[ERROR] {ex.Message}"); }
        finally { if (svcObj is not null) try { Marshal.FinalReleaseComObject(svcObj); } catch { } }
    }

    // =========================================================================
    // SECURITY, FIREWALL ([FW]), USERS ([US]), TOKENS, CODE INTEGRITY ([CI])
    // =========================================================================
    public static SecurityPosture GetSecurityPosture(bool force = false)
    {
        lock (_cacheLock)
        {
            if (!force && _securityCache is { } sc && (DateTime.UtcNow - sc.At).TotalSeconds < 30)
                return sc.Data;
        }
        var p = new SecurityPosture();
        try
        {
            using var sbKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\SecureBoot\State");
            p.SecureBoot = Convert.ToInt32(sbKey?.GetValue("UEFISecureBootEnabled") ?? -1) switch { 1 => "ENABLED", 0 => "DISABLED", _ => "UNAVAILABLE" };
        }
        catch { p.SecureBoot = "UNAVAILABLE"; }

        var tDg = Task.Run(() =>
        {
            var dg = QueryWmi("SELECT VirtualizationBasedSecurityStatus, SecurityServicesRunning, SecurityServicesConfigured FROM Win32_DeviceGuard", @"root\Microsoft\Windows\DeviceGuard");
            if (dg.Count == 0) return ("Unavailable", "Unavailable");
            try
            {
                var d = dg[0];
                var vbs = WmiLong(d, "VirtualizationBasedSecurityStatus") switch { 0 => "Disabled", 1 => "Enabled, not running", 2 => "Running", _ => "Unavailable" };
                var running = (d["SecurityServicesRunning"] as uint[]) ?? Array.Empty<uint>();
                var cfg = (d["SecurityServicesConfigured"] as uint[]) ?? Array.Empty<uint>();
                var hvci = running.Contains(2u) ? "Running" : cfg.Contains(2u) ? "Configured" : "Not active";
                return (vbs, hvci);
            }
            finally { foreach (var x in dg) x.Dispose(); }
        });

        var tMp = Task.Run(() =>
        {
            var mp = QueryWmi("SELECT RealTimeProtectionEnabled, AntivirusSignatureVersion, IsTamperProtected FROM MSFT_MpComputerStatus", @"root\Microsoft\Windows\Defender");
            if (mp.Count == 0) return ("Unavailable", "N/A", "N/A");
            try
            {
                var m = mp[0];
                var rt = WmiBool(m, "RealTimeProtectionEnabled") ? "REAL-TIME ON" : "REAL-TIME OFF";
                var sig = WmiStr(m, "AntivirusSignatureVersion");
                string tamper = "N/A";
                try
                {
                    var rawTp = m["IsTamperProtected"];
                    if (rawTp is not null) tamper = Convert.ToBoolean(rawTp, CultureInfo.InvariantCulture) ? "ON" : "OFF";
                }
                catch { }
                return (rt, sig, tamper);
            }
            finally { foreach (var x in mp) x.Dispose(); }
        });

        var tFw = Task.Run(() =>
        {
            object? fwObj = null;
            try
            {
                var t = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
                if (t is null) return "Unavailable";
                fwObj = Activator.CreateInstance(t);
                dynamic fw = fwObj!;
                var dom = (bool)fw.FirewallEnabled[1] ? "ON" : "OFF";
                var priv = (bool)fw.FirewallEnabled[2] ? "ON" : "OFF";
                var pub = (bool)fw.FirewallEnabled[4] ? "ON" : "OFF";
                return $"Dom:{dom} | Priv:{priv} | Pub:{pub}";
            }
            catch { return "Unavailable"; }
            finally { if (fwObj is not null) try { Marshal.FinalReleaseComObject(fwObj); } catch { } }
        });

        var tTpm = Task.Run(() =>
        {
            var tpm = QueryWmi("SELECT SpecVersion, IsEnabled_InitialValue, IsActivated_InitialValue FROM Win32_Tpm", @"root\CIMV2\Security\MicrosoftTpm");
            if (tpm.Count == 0) return "Unavailable";
            try
            {
                var tm = tpm[0];
                var spec = WmiStr(tm, "SpecVersion").Split(',')[0].Trim();
                var en = WmiBool(tm, "IsEnabled_InitialValue") ? "Enabled" : "Disabled";
                var act = WmiBool(tm, "IsActivated_InitialValue") ? "Activated" : "Inactive";
                return $"{(string.IsNullOrEmpty(spec) || spec == "N/A" ? "Present" : $"v{spec}")} · {en} · {act}";
            }
            finally { foreach (var x in tpm) x.Dispose(); }
        });

        Task.WaitAll(tDg, tMp, tFw, tTpm);
        p.Vbs = tDg.Result.Item1;
        p.Hvci = tDg.Result.Item2;
        p.Defender = tMp.Result.Item1;
        p.DefenderSignature = tMp.Result.Item2;
        p.DefenderTamper = tMp.Result.Item3;
        p.Firewall = tFw.Result;
        p.Tpm = tTpm.Result;

        lock (_cacheLock) { _securityCache = (p, DateTime.UtcNow); }
        return p;
    }

    public static List<FirewallRuleRow> GetFirewallRules(bool inboundAllowOnly = true)
    {
        var list = new List<FirewallRuleRow>();
        object? fwObj = null;
        try
        {
            var t = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
            if (t is null) return list;
            fwObj = Activator.CreateInstance(t);
            dynamic fw = fwObj!;
            foreach (dynamic r in fw.Rules)
            {
                try
                {
                    bool enabled = (bool)r.Enabled;
                    int dir = (int)r.Direction;   // 1 = In, 2 = Out
                    int act = (int)r.Action;      // 0 = Block, 1 = Allow
                    if (inboundAllowOnly && (!enabled || dir != 1 || act != 1)) continue;
                    int prof = (int)r.Profiles;
                    var profs = new List<string>();
                    if ((prof & 1) != 0) profs.Add("Domain");
                    if ((prof & 2) != 0) profs.Add("Private");
                    if ((prof & 4) != 0) profs.Add("Public");
                    if (prof == 0x7FFFFFFF) { profs.Clear(); profs.Add("All"); }
                    int proto = (int)r.Protocol;
                    var protoStr = proto switch { 6 => "TCP", 17 => "UDP", 1 => "ICMPv4", 58 => "ICMPv6", 256 => "Any", _ => proto.ToString() };
                    list.Add(new FirewallRuleRow
                    {
                        DisplayName = r.Name?.ToString() ?? "",
                        Direction = dir == 1 ? "Inbound" : "Outbound",
                        Action = act == 1 ? "Allow" : "Block",
                        Profile = string.Join(", ", profs),
                        Protocol = protoStr,
                        LocalPorts = r.LocalPorts?.ToString() ?? "*",
                        Program = r.ApplicationName?.ToString() ?? "Any",
                        Enabled = enabled
                    });
                    if (list.Count >= 400) break;
                }
                catch { }
            }
        }
        catch { }
        finally { if (fwObj is not null) try { Marshal.FinalReleaseComObject(fwObj); } catch { } }
        return list.OrderBy(r => r.DisplayName).ToList();
    }

    public static List<UserAccountRow> GetLocalUsers()
    {
        var list = new List<UserAccountRow>();
        int resume = 0;
        var rc = NativeMethods.NetUserEnum(null, 1, 2 /* FILTER_NORMAL_ACCOUNT */, out var buf, -1, out var read, out _, ref resume);
        if (rc != 0 || buf == IntPtr.Zero) return list;
        try
        {
            var size = Marshal.SizeOf<NativeMethods.UserInfo1>();
            for (var i = 0; i < read; i++)
            {
                var u = Marshal.PtrToStructure<NativeMethods.UserInfo1>(IntPtr.Add(buf, i * size));
                var name = u.usri1_name ?? "";
                list.Add(new UserAccountRow
                {
                    Name = name,
                    Enabled = (u.usri1_flags & 0x0002) == 0,
                    LockedOut = (u.usri1_flags & 0x0010) != 0,
                    PasswordNeverExpires = (u.usri1_flags & 0x10000) != 0,
                    Privilege = u.usri1_priv switch { 2 => "Administrator", 1 => "User", _ => "Guest" },
                    Sid = ResolveSid(name),
                    Comment = u.usri1_comment ?? ""
                });
            }
        }
        finally { NativeMethods.NetApiBufferFree(buf); }
        return list;
    }

    private static string ResolveSid(string account)
    {
        try
        {
            int cbSid = 0, cchDom = 0;
            NativeMethods.LookupAccountNameW(null, account, null, ref cbSid, null, ref cchDom, out _);
            var sid = new byte[cbSid];
            var dom = new StringBuilder(cchDom);
            if (NativeMethods.LookupAccountNameW(null, account, sid, ref cbSid, dom, ref cchDom, out _) &&
                NativeMethods.ConvertSidToStringSidW(sid, out var strPtr))
            {
                try { return Marshal.PtrToStringUni(strPtr) ?? ""; }
                finally { NativeMethods.LocalFree(strPtr); }
            }
        }
        catch { }
        return "N/A";
    }

    public static List<PrivilegeRow> GetTokenPrivileges()
    {
        var list = new List<PrivilegeRow>();
        using var curProc = Process.GetCurrentProcess();
        if (!NativeMethods.OpenProcessToken(curProc.Handle, NativeMethods.TOKEN_QUERY, out var rawToken))
        {
            DiagnosticLogger.Log(LogSeverity.Warning, "OpenProcessToken", $"Failed with Win32 error {Marshal.GetLastWin32Error()}");
            return list;
        }
        using var token = new SafeWin32Handle(rawToken);
        NativeMethods.GetTokenInformation(token.DangerousGetHandle(), NativeMethods.TokenPrivilegesClass, IntPtr.Zero, 0, out var len);
        var probeErr = Marshal.GetLastWin32Error();
        if (probeErr != NativeMethods.ERROR_INSUFFICIENT_BUFFER || len <= 4)
        {
            DiagnosticLogger.Log(LogSeverity.Warning, "GetTokenInformation", $"Probe failed (err={probeErr}, len={len})");
            return list;
        }
        using var buf = new SafeHGlobalBuffer(len);
        if (!NativeMethods.GetTokenInformation(token.DangerousGetHandle(), NativeMethods.TokenPrivilegesClass, buf.Pointer, len, out _))
        {
            DiagnosticLogger.Log(LogSeverity.Warning, "GetTokenInformation", $"Query failed (err={Marshal.GetLastWin32Error()})");
            return list;
        }
        var count = Marshal.ReadInt32(buf.Pointer);
        var size = Marshal.SizeOf<NativeMethods.LuidAndAttributes>();
        var maxCount = Math.Max(0, (len - 4) / size);
        if (count > maxCount) count = maxCount;
        var offset = IntPtr.Add(buf.Pointer, 4);
        for (var i = 0; i < count; i++)
        {
            var e = Marshal.PtrToStructure<NativeMethods.LuidAndAttributes>(IntPtr.Add(offset, i * size));
            var sb = new StringBuilder(128);
            var cch = sb.Capacity;
            if (NativeMethods.LookupPrivilegeNameW(null, ref e.Luid, sb, ref cch))
            {
                list.Add(new PrivilegeRow
                {
                    Name = sb.ToString(),
                    State = (e.Attributes & NativeMethods.SE_PRIVILEGE_ENABLED) != 0 ? "Enabled" : "Disabled"
                });
            }
        }
        return list.OrderBy(p => p.State == "Enabled" ? 0 : 1).ThenBy(p => p.Name).ToList();
    }

    public static BinaryVerifyResult VerifyBinarySignature(string filePath)
    {
        if (!File.Exists(filePath)) return new BinaryVerifyResult { Found = false, Path = filePath, Status = "NOT FOUND" };
        var fi = new FileInfo(filePath);
        var ver = FileVersionInfo.GetVersionInfo(filePath);
        string sha;
        using (var fs = File.OpenRead(filePath))
            sha = Convert.ToHexString(SHA256.HashData(fs));

        var fileInfo = new NativeMethods.WinTrustFileInfo
        {
            cbStruct = (uint)Marshal.SizeOf<NativeMethods.WinTrustFileInfo>(),
            pcwszFilePath = filePath
        };
        uint status;
        using var pFile = new SafeHGlobalBuffer(Marshal.SizeOf<NativeMethods.WinTrustFileInfo>());
        var marshaled = false;
        var data = new NativeMethods.WinTrustData
        {
            cbStruct = (uint)Marshal.SizeOf<NativeMethods.WinTrustData>(),
            dwUIChoice = NativeMethods.WTD_UI_NONE,
            fdwRevocationChecks = NativeMethods.WTD_REVOKE_NONE,
            dwUnionChoice = NativeMethods.WTD_CHOICE_FILE,
            pFile = pFile.Pointer,
            dwStateAction = NativeMethods.WTD_STATEACTION_VERIFY
        };
        try
        {
            Marshal.StructureToPtr(fileInfo, pFile.Pointer, false);
            marshaled = true;
            status = NativeMethods.WinVerifyTrust(IntPtr.Zero, NativeMethods.WINTRUST_ACTION_GENERIC_VERIFY_V2, ref data);
        }
        finally
        {
            if (data.hWVTStateData != IntPtr.Zero)
            {
                data.dwStateAction = NativeMethods.WTD_STATEACTION_CLOSE;
                _ = NativeMethods.WinVerifyTrust(IntPtr.Zero, NativeMethods.WINTRUST_ACTION_GENERIC_VERIFY_V2, ref data);
            }
            if (marshaled)
                Marshal.DestroyStructure<NativeMethods.WinTrustFileInfo>(pFile.Pointer);
        }

        string signer = "Unsigned / No X.509 certificate", issuer = "N/A", thumb = "N/A", range = "N/A";
        try
        {
#pragma warning disable SYSLIB0057 // Extract Authenticode signer embedded in PE binary (LoadCertificateFromFile does not parse PE Authenticode tables)
            using var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(filePath));
#pragma warning restore SYSLIB0057
            signer = cert.Subject;
            issuer = cert.Issuer;
            thumb = cert.Thumbprint;
            range = $"{cert.NotBefore:yyyy-MM-dd} → {cert.NotAfter:yyyy-MM-dd}";
        }
        catch (CryptographicException)
        {
            // Expected for unsigned binaries.
        }
        catch (Exception ex)
        {
            DiagnosticLogger.Log(LogSeverity.Warning, "AuthenticodeCertExtract", $"{Path.GetFileName(filePath)}: {ex.Message}");
        }

        return new BinaryVerifyResult
        {
            Found = true,
            Path = filePath,
            SizeText = $"{fi.Length / 1024.0:0.0} KB ({fi.Length:N0} bytes)",
            Version = string.IsNullOrEmpty(ver.FileVersion) ? "N/A" : ver.FileVersion,
            Product = string.IsNullOrEmpty(ver.ProductName) ? "N/A" : ver.ProductName,
            Created = fi.CreationTime.ToString("yyyy-MM-dd HH:mm:ss"),
            Modified = fi.LastWriteTime.ToString("yyyy-MM-dd HH:mm:ss"),
            Sha256 = sha,
            Status = status == 0 ? "VALID" : $"UNVERIFIED (0x{status:X8})",
            StatusDetail = status == 0 ? "WinVerifyTrust returned 0x00000000 (Trusted Authenticode Signature)" : $"WinVerifyTrust error code 0x{status:X8}",
            Signer = signer,
            Issuer = issuer,
            Thumbprint = thumb,
            ValidRange = range
        };
    }

    // =========================================================================
    // STORAGE ([D], [H]), HARDWARE ([HW], [PE]), TEMP CLEANUP ([C])
    // =========================================================================
    public static List<VolumeRow> GetStorageVolumes()
    {
        var list = new List<VolumeRow>();
        foreach (var d in DriveInfo.GetDrives().Where(d => d.IsReady && d.DriveType == DriveType.Fixed))
        {
            var tot = d.TotalSize / 1073741824.0;
            var free = d.AvailableFreeSpace / 1073741824.0;
            var used = tot - free;
            string serial = "N/A";
            try
            {
                if (NativeMethods.GetVolumeInformationW(d.Name, null, 0, out var serNum, out _, out _, null, 0))
                    serial = $"{serNum:X8}";
            }
            catch { }
            list.Add(new VolumeRow
            {
                Drive = d.Name.TrimEnd('\\'),
                Label = string.IsNullOrWhiteSpace(d.VolumeLabel) ? "Local Volume" : d.VolumeLabel,
                FileSystem = d.DriveFormat,
                UsedGb = Math.Round(used, 2),
                FreeGb = Math.Round(free, 2),
                TotalGb = Math.Round(tot, 2),
                UsedPercent = tot > 0 ? Math.Round(100.0 * used / tot, 1) : 0,
                Serial = serial
            });
        }
        return list;
    }

    public static List<PhysicalDiskRow> GetPhysicalDiskHealth(bool force = false)
    {
        lock (_cacheLock)
        {
            if (!force && _diskHealthCache is { } dc && (DateTime.UtcNow - dc.At).TotalSeconds < 60)
                return dc.Data;
        }
        var list = new List<PhysicalDiskRow>();
        var msft = QueryWmi("SELECT DeviceId, FriendlyName, MediaType, BusType, HealthStatus, OperationalStatus, Size FROM MSFT_PhysicalDisk", @"root\Microsoft\Windows\Storage");
        if (msft.Count > 0)
        {
            foreach (var d in msft)
            {
                using (d)
                {
                    var media = WmiLong(d, "MediaType") switch { 3 => "HDD", 4 => "SSD", 5 => "SCM", _ => "Unspecified" };
                    var bus = WmiLong(d, "BusType") switch { 1 => "SCSI", 3 => "ATA", 7 => "USB", 8 => "RAID", 11 => "SATA", 17 => "NVMe", _ => WmiStr(d, "BusType") };
                    var health = WmiLong(d, "HealthStatus") switch { 0 => "Healthy", 1 => "Warning", 2 => "Unhealthy", _ => "Unknown" };
                    var sz = WmiDbl(d, "Size") / 1073741824.0;
                    list.Add(new PhysicalDiskRow
                    {
                        Id = WmiStr(d, "DeviceId"),
                        FriendlyName = WmiStr(d, "FriendlyName"),
                        MediaType = media,
                        BusType = bus,
                        HealthStatus = health,
                        OperationalStatus = WmiStr(d, "OperationalStatus", "OK"),
                        Capacity = sz > 0 ? $"{sz:0.0} GB" : "N/A"
                    });
                }
            }
            lock (_cacheLock) { _diskHealthCache = (list, DateTime.UtcNow); }
            return list;
        }
        foreach (var d in QueryWmi("SELECT Index, Model, InterfaceType, Status, Size FROM Win32_DiskDrive"))
        {
            using (d)
            {
                var sz = WmiDbl(d, "Size") / 1073741824.0;
                list.Add(new PhysicalDiskRow
                {
                    Id = WmiStr(d, "Index"),
                    FriendlyName = WmiStr(d, "Model"),
                    MediaType = "Disk",
                    BusType = WmiStr(d, "InterfaceType"),
                    HealthStatus = WmiStr(d, "Status"),
                    OperationalStatus = WmiStr(d, "Status"),
                    Capacity = sz > 0 ? $"{sz:0.0} GB" : "N/A"
                });
            }
        }
        lock (_cacheLock) { _diskHealthCache = (list, DateTime.UtcNow); }
        return list;
    }

    public static List<HardwareRow> GetHardwareInventory(bool force = false)
    {
        lock (_cacheLock)
        {
            if (!force && _hardwareCache is { } hc && (DateTime.UtcNow - hc.At).TotalSeconds < 120)
                return hc.Data;
        }
        var list = new List<HardwareRow>();
        foreach (var d in QueryWmi("SELECT Name, NumberOfCores, NumberOfLogicalProcessors, MaxClockSpeed, Status FROM Win32_Processor"))
            using (d) list.Add(new HardwareRow { Category = "CPU", Name = WmiStr(d, "Name"), Detail1 = $"{WmiStr(d, "NumberOfCores")}C / {WmiStr(d, "NumberOfLogicalProcessors")}T", Detail2 = $"{WmiStr(d, "MaxClockSpeed")} MHz", Status = WmiStr(d, "Status") });
        foreach (var d in QueryWmi("SELECT Name, DriverVersion, CurrentHorizontalResolution, CurrentVerticalResolution, Status FROM Win32_VideoController"))
            using (d) list.Add(new HardwareRow { Category = "GPU", Name = WmiStr(d, "Name"), Detail1 = $"Driver {WmiStr(d, "DriverVersion")}", Detail2 = $"{WmiStr(d, "CurrentHorizontalResolution")}x{WmiStr(d, "CurrentVerticalResolution")}", Status = WmiStr(d, "Status") });
        foreach (var d in QueryWmi("SELECT Capacity, Speed, Manufacturer, PartNumber FROM Win32_PhysicalMemory"))
            using (d) list.Add(new HardwareRow { Category = "RAM", Name = $"{WmiDbl(d, "Capacity") / 1073741824:0.##} GB {WmiStr(d, "Manufacturer")}", Detail1 = $"{WmiStr(d, "Speed")} MT/s", Detail2 = $"Part: {WmiStr(d, "PartNumber")}", Status = "OK" });
        foreach (var d in QueryWmi("SELECT Model, Size, InterfaceType, Status FROM Win32_DiskDrive"))
            using (d) list.Add(new HardwareRow { Category = "Disk", Name = WmiStr(d, "Model"), Detail1 = $"{WmiDbl(d, "Size") / 1073741824:0.0} GB", Detail2 = WmiStr(d, "InterfaceType"), Status = WmiStr(d, "Status") });
        foreach (var d in QueryWmi("SELECT Name, MACAddress, Speed, NetConnectionStatus FROM Win32_NetworkAdapter WHERE PhysicalAdapter=True"))
            using (d) list.Add(new HardwareRow { Category = "Network", Name = WmiStr(d, "Name"), Detail1 = $"MAC {WmiStr(d, "MACAddress")}", Detail2 = WmiDbl(d, "Speed") > 0 ? $"{WmiDbl(d, "Speed") / 1_000_000:0} Mbps" : "N/A", Status = WmiLong(d, "NetConnectionStatus") == 2 ? "Connected" : "Disconnected" });
        lock (_cacheLock) { _hardwareCache = (list, DateTime.UtcNow); }
        return list;
    }

    public static (List<PcieSlotRow> Slots, List<UsbControllerRow> Usb) GetPcieAndUsbTopology(bool force = false)
    {
        lock (_cacheLock)
        {
            if (!force && _pcieUsbCache is { } pc && (DateTime.UtcNow - pc.At).TotalSeconds < 120)
                return pc.Data;
        }
        var slots = new List<PcieSlotRow>();
        foreach (var s in QueryWmi("SELECT SlotDesignation, Status, CurrentUsage FROM Win32_SystemSlot"))
            using (s) slots.Add(new PcieSlotRow
            {
                Designation = WmiStr(s, "SlotDesignation"),
                Status = WmiStr(s, "Status"),
                Usage = WmiLong(s, "CurrentUsage") switch { 4 => "In Use (Populated)", 3 => "Available (Empty)", _ => "Reserved / System" }
            });
        var usb = new List<UsbControllerRow>();
        foreach (var u in QueryWmi("SELECT Name, Status, PNPDeviceID FROM Win32_USBController"))
            using (u) usb.Add(new UsbControllerRow { Name = WmiStr(u, "Name"), Status = WmiStr(u, "Status"), PnpDeviceId = WmiStr(u, "PNPDeviceID") });
        var result = (slots, usb);
        lock (_cacheLock) { _pcieUsbCache = (result, DateTime.UtcNow); }
        return result;
    }

    public static List<TempFileRow> ScanOldTempFiles()
    {
        var list = new List<TempFileRow>();
        var temp = Path.GetFullPath(Path.GetTempPath()).TrimEnd('\\');
        var expected = Path.GetFullPath(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Temp")).TrimEnd('\\');
        if (!temp.Equals(expected, StringComparison.OrdinalIgnoreCase)) return list;

        var cutoff = DateTime.Now.AddDays(-7);
        var queue = new Queue<string>();
        queue.Enqueue(temp);
        int visited = 0;
        while (queue.Count > 0 && visited < 20000)
        {
            var dir = queue.Dequeue();
            visited++;
            try
            {
                foreach (var entry in new DirectoryInfo(dir).EnumerateFileSystemInfos())
                {
                    if ((entry.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                    if (entry is DirectoryInfo di) queue.Enqueue(di.FullName);
                    else if (entry is FileInfo fi && fi.LastWriteTime < cutoff)
                        list.Add(new TempFileRow { Name = fi.Name, FullPath = fi.FullName, SizeBytes = fi.Length, LastWrite = fi.LastWriteTime });
                }
            }
            catch { }
        }
        return list.OrderByDescending(f => f.SizeBytes).ToList();
    }

    public static (int Deleted, int Skipped, long FreedBytes) DeleteSelectedTempFiles(IEnumerable<TempFileRow> files)
    {
        var elev = IsElevated();
        var (allowed, reason) = SecurityPolicy.CheckActionAllowed("DeleteTempFiles", "LocalAppData\\Temp", requiresElevation: false, elev);
        if (!allowed)
        {
            DiagnosticLogger.Log(LogSeverity.Warning, "DeleteTempFiles", reason);
            return (0, files.Count(f => f.IsSelected), 0);
        }
        var temp = Path.GetFullPath(Path.GetTempPath()).TrimEnd('\\');
        var cutoff = DateTime.Now.AddDays(-7);
        int deleted = 0, skipped = 0; long freed = 0;
        foreach (var row in files.Where(f => f.IsSelected))
        {
            try
            {
                var full = Path.GetFullPath(row.FullPath);
                if (!full.StartsWith(temp + "\\", StringComparison.OrdinalIgnoreCase)) { skipped++; continue; }
                var fi = new FileInfo(full);
                if (fi.Exists && fi.LastWriteTime < cutoff && (fi.Attributes & FileAttributes.ReparsePoint) == 0)
                {
                    var len = fi.Length;
                    fi.Delete();
                    deleted++; freed += len;
                }
                else skipped++;
            }
            catch (Exception ex)
            {
                skipped++;
                DiagnosticLogger.Log(LogSeverity.Warning, "DeleteTempFiles", $"{row.Name}: {ex.Message}");
            }
        }
        DiagnosticLogger.AuditAction("DeleteTempFiles", "LocalAppData\\Temp", true,
            $"Deleted {deleted} file(s), skipped {skipped}, freed {FormatBytes((ulong)Math.Max(0, freed))}.", elev);
        return (deleted, skipped, freed);
    }

    // =========================================================================
    // EVENTS ([L], [SR], [CI]), CRASH DUMPS ([CD]), HOTFIXES ([WU]), BCD ([BC])
    // =========================================================================
    public static List<EventRow> GetSystemEvents(int hoursBack = 24, bool hideDcom10016 = true, int max = 120)
    {
        var list = new List<EventRow>();
        LastEventLogError = "";
        // Keep XPath minimal & valid across all Windows Event Log versions; filter DCOM 10016 reliably in C#.
        string xpath;
        if (hoursBack <= 0)
        {
            xpath = "*[System[(Level=1 or Level=2 or Level=3)]]";
        }
        else
        {
            var since = DateTime.UtcNow.AddHours(-hoursBack).ToString("o");
            xpath = $"*[System[(Level=1 or Level=2 or Level=3) and TimeCreated[@SystemTime>='{since}']]]";
        }
        Func<EventRecord, bool>? filter = hideDcom10016
            ? ev => !(ev.Id == 10016 && string.Equals(ev.ProviderName, "Microsoft-Windows-DistributedCOM", StringComparison.OrdinalIgnoreCase))
            : null;
        ReadEventLog("System", xpath, max, list, filter);
        return list;
    }

    public static List<EventRow> GetReliabilityEvents(int daysBack = 7)
    {
        var list = new List<EventRow>();
        var since = DateTime.UtcNow.AddDays(-daysBack).ToString("o");
        ReadEventLog("Application", $"*[System[(EventID=1000 or EventID=1001 or EventID=1002) and TimeCreated[@SystemTime>='{since}']]]", 60, list);
        ReadEventLog("System", $"*[System[(EventID=41 or EventID=6008 or EventID=1001 or EventID=7031 or EventID=7034) and TimeCreated[@SystemTime>='{since}']]]", 60, list);
        return list.OrderByDescending(e => e.TimeCreated).ToList();
    }

    public static (bool Available, string Info, List<EventRow> Events) GetCodeIntegrityEvents(int daysBack = 14)
    {
        var list = new List<EventRow>();
        const string logName = "Microsoft-Windows-CodeIntegrity/Operational";
        try
        {
            using var cfg = new EventLogConfiguration(logName);
            long? recordCount = null;
            try { recordCount = EventLogSession.GlobalSession.GetLogInformation(logName, PathType.LogName)?.RecordCount; } catch { }
            var info = $"Enabled: {cfg.IsEnabled}  |  Records: {recordCount?.ToString() ?? "N/A"}";
            if (!cfg.IsEnabled) return (true, info + " (log is disabled)", list);
            var since = DateTime.UtcNow.AddDays(-daysBack).ToString("o");
            ReadEventLog(logName, $"*[System[TimeCreated[@SystemTime>='{since}']]]", 50, list);
            return (true, info, list);
        }
        catch (Exception ex) { return (false, ex.Message, list); }
    }

    private static void ReadEventLog(string logName, string xpath, int max, List<EventRow> dest, Func<EventRecord, bool>? predicate = null)
    {
        try
        {
            using var reader = new EventLogReader(new EventLogQuery(logName, PathType.LogName, xpath) { ReverseDirection = true });
            int count = 0;
            int scanned = 0;
            int maxScan = Math.Max(max * 10, 400);
            while (reader.ReadEvent() is { } ev && count < max && scanned < maxScan)
            {
                scanned++;
                using (ev)
                {
                    if (predicate is not null && !predicate(ev)) continue;
                    string msg = "";
                    try { msg = ev.FormatDescription() ?? ""; } catch { }
                    string xml = "";
                    try { xml = ev.ToXml(); } catch { }
                    var lvl = ev.Level switch { 1 => "CRIT", 2 => "ERROR", 3 => "WARN", _ => "INFO" };
                    var cleanMsg = Regex.Replace(msg, @"\s+", " ").Trim();
                    dest.Add(new EventRow
                    {
                        TimeCreated = ev.TimeCreated ?? DateTime.MinValue,
                        Level = lvl,
                        EventId = ev.Id,
                        Provider = ev.ProviderName ?? "",
                        LogName = logName,
                        RecordId = ev.RecordId,
                        Message = string.IsNullOrEmpty(cleanMsg) ? "(No localized message returned by provider — double-click to inspect raw XML)" : cleanMsg,
                        Xml = xml
                    });
                    count++;
                }
            }
        }
        catch (Exception ex)
        {
            if (logName.Equals("System", StringComparison.OrdinalIgnoreCase))
                LastEventLogError = ex.Message;
        }
    }

    public static CrashDumpAuditResult GetCrashDumpAudit()
    {
        var res = new CrashDumpAuditResult();
        using (var cc = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\CrashControl"))
        {
            var rawType = cc?.GetValue("CrashDumpEnabled")?.ToString() ?? "N/A";
            res.DebugInfoType = rawType switch
            {
                "0" => "0 (None)",
                "1" => "1 (Complete Memory Dump)",
                "2" => "2 (Kernel Memory Dump)",
                "3" => "3 (Small Minidump 256 KB)",
                "7" => "7 (Automatic Memory Dump)",
                _ => rawType
            };
            res.MinidumpDir = cc?.GetValue("MinidumpDir")?.ToString() ?? "N/A";
            res.AutoReboot = cc?.GetValue("AutoReboot")?.ToString() ?? "N/A";
            res.DedicatedDumpFile = cc?.GetValue("DedicatedDumpFile")?.ToString() ?? "N/A";
        }
        var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var dirs = new[]
        {
            Path.Combine(winDir, "Minidump"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "CrashDumps"),
            Environment.ExpandEnvironmentVariables(res.MinidumpDir)
        };
        var candidates = new List<FileInfo>();
        foreach (var d in dirs)
        {
            if (string.IsNullOrWhiteSpace(d) || !Directory.Exists(d)) continue;
            try
            {
                foreach (var f in Directory.GetFiles(d, "*.dmp"))
                {
                    var full = Path.GetFullPath(f);
                    if (seen.Add(full)) candidates.Add(new FileInfo(full));
                }
            }
            catch { }
        }
        var memDmp = Path.Combine(winDir, "MEMORY.DMP");
        if (File.Exists(memDmp) && seen.Add(memDmp)) candidates.Add(new FileInfo(memDmp));

        foreach (var fi in candidates.OrderByDescending(f => f.LastWriteTime).Take(25))
        {
            string format = "Unknown", streams = "N/A", stamp = "N/A";
            try
            {
                using var fs = new FileStream(fi.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                var hdr = new byte[32];
                if (fs.Read(hdr, 0, 32) == 32)
                {
                    var s4 = Encoding.ASCII.GetString(hdr, 0, 4);
                    var s8 = Encoding.ASCII.GetString(hdr, 0, 8);
                    if (s4 == "MDMP")
                    {
                        format = "Windows MINIDUMP (MDMP)";
                        streams = BitConverter.ToUInt32(hdr, 8).ToString();
                        var ts = BitConverter.ToUInt32(hdr, 20);
                        if (ts > 0) stamp = DateTimeOffset.FromUnixTimeSeconds(ts).LocalDateTime.ToString("yyyy-MM-dd HH:mm:ss");
                    }
                    else if (s8 == "PAGEDU64") format = "64-bit Kernel/Complete Dump (PAGEDU64)";
                    else if (s4 == "PAGE" && Encoding.ASCII.GetString(hdr, 4, 4) == "DUMP") format = "Kernel/Complete Dump (PAGE+DUMP)";
                }
            }
            catch (Exception ex) { format = $"Header unreadable: {ex.Message}"; }
            res.Dumps.Add(new CrashDumpRow
            {
                Name = fi.Name, FullPath = fi.FullName, SizeMb = Math.Round(fi.Length / 1048576.0, 2),
                Modified = fi.LastWriteTime, Format = format, Streams = streams, DumpTimestamp = stamp
            });
        }

        var since = DateTime.UtcNow.AddDays(-30).ToString("o");
        ReadEventLog("System", $"*[System[(EventID=41 or EventID=1001 or EventID=6008) and TimeCreated[@SystemTime>='{since}']]]", 20, res.BugcheckEvents);
        res.WinDbgPath = FindTool("windbgx.exe") ?? FindTool("windbg.exe") ?? "";
        return res;
    }

    public static List<HotfixRow> GetHotfixes(bool force = false)
    {
        lock (_cacheLock)
        {
            if (!force && _hotfixesCache is { } hc && (DateTime.UtcNow - hc.At).TotalSeconds < 120)
                return hc.Data;
        }
        var list = new List<HotfixRow>();
        foreach (var q in QueryWmi("SELECT HotFixID, Description, InstalledOn, InstalledBy FROM Win32_QuickFixEngineering"))
        {
            using (q) list.Add(new HotfixRow
            {
                HotFixId = WmiStr(q, "HotFixID"),
                Description = WmiStr(q, "Description"),
                InstalledOn = WmiStr(q, "InstalledOn", "OS Base Image"),
                InstalledBy = WmiStr(q, "InstalledBy")
            });
        }

        // Windows 11 26H2 / Insider / CBS-serviced builds often return 0 rows from Win32_QuickFixEngineering;
        // fall back to Component Based Servicing (CBS) package registry directly (zero PowerShell).
        if (list.Count == 0)
        {
            try
            {
                const string cbsPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages";
                using var cbs = Registry.LocalMachine.OpenSubKey(cbsPath);
                if (cbs is not null)
                {
                    var byKb = new Dictionary<string, HotfixRow>(StringComparer.OrdinalIgnoreCase);
                    foreach (var name in cbs.GetSubKeyNames())
                    {
                        var m = Regex.Match(name, @"(KB\d{6,7})", RegexOptions.IgnoreCase);
                        if (!m.Success) continue;
                        var kb = m.Groups[1].Value.ToUpperInvariant();
                        using var pk = cbs.OpenSubKey(name);
                        if (pk is null) continue;
                        var state = Convert.ToInt32(pk.GetValue("CurrentState") ?? 0);
                        if (state != 112) continue; // 112 = Installed

                        string installedOn = "CBS Image";
                        try
                        {
                            var hiObj = pk.GetValue("InstallTimeHigh");
                            var loObj = pk.GetValue("InstallTimeLow");
                            if (hiObj is not null && loObj is not null)
                            {
                                var hi = unchecked((uint)Convert.ToInt32(hiObj));
                                var lo = unchecked((uint)Convert.ToInt32(loObj));
                                var ft = ((long)hi << 32) | lo;
                                if (ft > 0) installedOn = DateTime.FromFileTimeUtc(ft).ToLocalTime().ToString("yyyy-MM-dd");
                            }
                        }
                        catch { }

                        var cls = name.Contains("RollupFix", StringComparison.OrdinalIgnoreCase) ? "CBS Rollup / LCU"
                            : name.Contains("ServicingStack", StringComparison.OrdinalIgnoreCase) ? "CBS Servicing Stack"
                            : name.Contains("NetFx", StringComparison.OrdinalIgnoreCase) ? "CBS .NET Update"
                            : name.Contains("Security", StringComparison.OrdinalIgnoreCase) ? "CBS Security Update"
                            : "CBS Package";
                        var client = pk.GetValue("InstallClient")?.ToString() ?? "TrustedInstaller";

                        if (!byKb.TryGetValue(kb, out var existing) || string.CompareOrdinal(installedOn, existing.InstalledOn) > 0)
                        {
                            byKb[kb] = new HotfixRow
                            {
                                HotFixId = kb,
                                Description = cls,
                                InstalledOn = installedOn,
                                InstalledBy = client
                            };
                        }
                    }
                    list.AddRange(byKb.Values.Take(100));
                }
            }
            catch { }
        }

        var ordered = list.OrderByDescending(h => h.InstalledOn).ToList();
        lock (_cacheLock) { _hotfixesCache = (ordered, DateTime.UtcNow); }
        return ordered;
    }

    public static async Task<string> GetBcdBootAuditAsync()
    {
        var sec = GetSecurityPosture();
        var sb = new StringBuilder();
        sb.AppendLine("=== DEVICE GUARD & FIRMWARE ===");
        sb.AppendLine($"Secure Boot                   : {sec.SecureBoot}");
        sb.AppendLine($"Virtualization-Based Security : {sec.Vbs}");
        sb.AppendLine($"HVCI / Memory Integrity       : {sec.Hvci}");
        sb.AppendLine($"TPM                           : {sec.Tpm}");
        sb.AppendLine();
        sb.AppendLine("=== BCDEDIT BOOT MANAGER ({current}) ===");
        var bcd = FindTool("bcdedit.exe");
        if (bcd is null) { sb.AppendLine("bcdedit.exe not found."); return sb.ToString(); }
        var (code, output, err) = await RunProcessAsync(bcd, "/enum {current}", 5000);
        sb.AppendLine(code == 0 ? output.Trim() : $"BCDEdit failed (Administrator may be required):\r\n{output}{err}".Trim());
        return sb.ToString();
    }

    public static List<KeyValueRow> GetWindowsInternals()
    {
        var snap = CaptureSystemSnapshot();
        var sec = GetSecurityPosture();
        var up = TimeSpan.FromMilliseconds(NativeMethods.GetTickCount64());
        return new List<KeyValueRow>
        {
            new("OS Edition", $"{snap.OsEdition}{(string.IsNullOrEmpty(snap.EditionId) ? "" : $" ({snap.EditionId})")}"),
            new("Version / Build", snap.OsVersionBuild),
            new("OS Install Date", string.IsNullOrEmpty(snap.InstallDateText) ? "Unavailable" : snap.InstallDateText),
            new("Architecture / Firmware", $"{snap.Architecture}  |  {snap.FirmwareType}"),
            new("Hypervisor Present", snap.HypervisorPresent ? "True (VBS / Hyper-V Root Partition)" : "False"),
            new("Uptime / Boot", $"{up.Days:00}d {up.Hours:00}h {up.Minutes:00}m {up.Seconds:00}s (Boot: {snap.BootTimeText})"),
            new("Mainboard / Model", string.IsNullOrEmpty(snap.SystemModel) ? snap.Mainboard : $"{snap.Mainboard} ({snap.SystemModel})"),
            new("Motherboard Serial", snap.BoardSerial),
            new("BIOS Version", snap.BiosVersion),
            new("System UUID", snap.SystemUuid),
            new("Secure Boot", sec.SecureBoot),
            new("VBS / HVCI", $"{sec.Vbs}  |  {sec.Hvci}"),
            new("TPM", sec.Tpm),
            new("Firewall Profiles", sec.Firewall),
            new("Defender / Tamper", $"{sec.Defender} ({sec.DefenderSignature})  |  Tamper: {sec.DefenderTamper}"),
            new("CPU", $"{snap.CpuModel} — {snap.CpuTopology}"),
            new("CPU Stepping / ID", string.IsNullOrEmpty(snap.CpuIdentifier) ? "N/A" : snap.CpuIdentifier),
            new("CPU Clock / Cache", $"{snap.CpuClock}  |  {snap.CpuCache}"),
            new("Installed / Usable RAM", $"{snap.RamInstalledGb:0.0} GB Installed / {snap.RamVisibleGb:0.0} GB Usable ({snap.DimmSlots})"),
            new("Commit / Peak", $"{snap.CommitCharge}  |  Peak: {snap.CommitPeak}  |  Faults: {snap.PageFaultsPerSec}"),
            new("Kernel Memory Pools", $"Paged {snap.KernelPoolPaged}  |  Non-Paged {snap.KernelPoolNonPaged}  |  Total {snap.KernelTotal}  |  SysCache {snap.SystemCache}"),
            new("Pagefile / Peak", $"{snap.Pagefile}  |  Peak: {snap.PagefilePeak}"),
            new("Primary / Secondary GPU", $"{snap.PrimaryGpu} (Driver {snap.GpuDriver})  |  {snap.SecondaryGpu}"),
            new("Interrupts / Kernel Ops", $"HW Int: {snap.InterruptsPerSec}  |  DPC: {snap.DpcPercent}  |  Priv: {snap.PrivPercent}  |  Queue: {snap.ProcQueueLength}  |  {snap.KernelOps}"),
            new("Paging I/O Pressure", $"PageFaults: {snap.PageFaultsPerSec}  |  Pages/s: {snap.PagesPerSec}  |  Reads/s: {snap.PageReadsPerSec}  |  CacheFaults: {snap.CacheFaultsPerSec}"),
            new("Network / Routing", $"{snap.NetAdapter} (IfIdx {snap.NetIfIndex} · MTU {snap.NetMtu} · {snap.NetDhcp} · {snap.NetIpv6Summary}{(string.IsNullOrEmpty(snap.NetDnsSuffix) ? "" : $" · Suffix {snap.NetDnsSuffix}")})"),
            new("Servicing / Patches", snap.HotfixSummary)
        };
    }

    // =========================================================================
    // POWER, BATTERY, THERMAL ([G], [A], [ER])
    // =========================================================================
    public static string GetActivePowerSchemeGuid()
    {
        if (NativeMethods.PowerGetActiveScheme(IntPtr.Zero, out var ptr) == 0 && ptr != IntPtr.Zero)
        {
            try { return Marshal.PtrToStructure<Guid>(ptr).ToString(); }
            finally { NativeMethods.LocalFree(ptr); }
        }
        return "Unavailable";
    }

    private static string LookupPowerSchemeName(string guid)
    {
        var norm = guid.Trim('{', '}').ToLowerInvariant();
        if (norm == "381b4222-f694-41f0-9685-ff5bb260df2e") return "Balanced";
        if (norm == "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c") return "High Performance";
        if (norm == "a1841308-3541-4fab-bc81-f71556f20b4a") return "Power Saver";
        if (norm == "e9a42b02-d5df-448d-aa00-03f14749eb61") return "Ultimate Performance";
        try
        {
            using var k = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes\{norm}");
            var fn = k?.GetValue("FriendlyName")?.ToString() ?? "";
            if (!string.IsNullOrEmpty(fn))
            {
                var idx = fn.LastIndexOf(',');
                if (idx >= 0 && idx < fn.Length - 1 && !fn.StartsWith('@')) return fn[(idx + 1)..].Trim();
                if (!fn.StartsWith('@')) return fn.Trim();
            }
        }
        catch { }
        return "Custom Scheme";
    }

    public static List<PowerPlanRow> GetPowerPlans(bool force = false)
    {
        lock (_cacheLock)
        {
            if (!force && _powerPlansCache is { } pc && (DateTime.UtcNow - pc.At).TotalSeconds < 20)
                return pc.Data;
        }
        var list = new List<PowerPlanRow>();
        var active = GetActivePowerSchemeGuid();

        // Fast Registry read first (instant, zero subprocess)
        try
        {
            using var root = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes");
            if (root is not null)
            {
                foreach (var sub in root.GetSubKeyNames())
                {
                    if (!Guid.TryParse(sub, out _)) continue;
                    var name = LookupPowerSchemeName(sub);
                    list.Add(new PowerPlanRow
                    {
                        Guid = sub.ToLowerInvariant(),
                        Name = name,
                        IsActive = sub.Equals(active, StringComparison.OrdinalIgnoreCase)
                    });
                }
            }
        }
        catch { }

        if (list.Count == 0 || list.Any(p => p.Name == "Custom Scheme"))
        {
            var pcfg = FindTool("powercfg.exe");
            if (pcfg is not null)
            {
                try
                {
                    var psi = new ProcessStartInfo(pcfg, "/list") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true };
                    using var p = Process.Start(psi);
                    var txt = p is null ? "" : p.StandardOutput.ReadToEnd();
                    p?.WaitForExit(3000);
                    var parsed = new List<PowerPlanRow>();
                    foreach (Match m in Regex.Matches(txt, @"GUID:\s*([0-9a-fA-F\-]{36})\s+\(([^)]+)\)(\s*\*)?"))
                    {
                        var guid = m.Groups[1].Value;
                        parsed.Add(new PowerPlanRow
                        {
                            Guid = guid,
                            Name = m.Groups[2].Value.Trim(),
                            IsActive = m.Groups[3].Success || guid.Equals(active, StringComparison.OrdinalIgnoreCase)
                        });
                    }
                    if (parsed.Count > 0) list = parsed;
                }
                catch (Exception ex) { DiagnosticLogger.Log(LogSeverity.Warning, "GetPowerPlans:powercfg", ex.Message); }
            }
        }
        if (list.Count == 0)
        {
            list.Add(new PowerPlanRow { Guid = "381b4222-f694-41f0-9685-ff5bb260df2e", Name = "Balanced", IsActive = active.Equals("381b4222-f694-41f0-9685-ff5bb260df2e", StringComparison.OrdinalIgnoreCase) });
            list.Add(new PowerPlanRow { Guid = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c", Name = "High Performance", IsActive = active.Equals("8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c", StringComparison.OrdinalIgnoreCase) });
            list.Add(new PowerPlanRow { Guid = "a1841308-3541-4fab-bc81-f71556f20b4a", Name = "Power Saver", IsActive = active.Equals("a1841308-3541-4fab-bc81-f71556f20b4a", StringComparison.OrdinalIgnoreCase) });
        }
        lock (_cacheLock) { _powerPlansCache = (list, DateTime.UtcNow); }
        return list;
    }

    public static (bool Ok, string Message) SetPowerSchemeNative(string guidText, string label)
    {
        var elev = IsElevated();
        var (allowed, reason) = SecurityPolicy.CheckActionAllowed("SetPowerScheme", label, requiresElevation: true, elev);
        if (!allowed) return (false, reason);
        if (!Guid.TryParse(guidText, out var g))
            return (false, $"[ERROR] Invalid power scheme GUID: '{guidText}'.");
        var rc = NativeMethods.PowerSetActiveScheme(IntPtr.Zero, ref g);
        if (rc == 0) lock (_cacheLock) { _powerPlansCache = null; }
        var msg = rc == 0 ? $"[OK] Activated '{label}' ({guidText})." : $"[ERROR] PowerSetActiveScheme returned {rc}.";
        DiagnosticLogger.AuditAction("SetPowerScheme", label, rc == 0, msg, elev);
        return (rc == 0, msg);
    }

    public static (bool Ok, string Message) AddAndActivateUltimatePerformance()
    {
        var elev = IsElevated();
        var (allowed, reason) = SecurityPolicy.CheckActionAllowed("AddPowerScheme", "WNTDC Ultimate Performance", requiresElevation: true, elev);
        if (!allowed) return (false, reason);
        var existing = GetPowerPlans().FirstOrDefault(p =>
            p.Name.Contains("Ultimate Performance", StringComparison.OrdinalIgnoreCase));
        if (existing is not null)
            return SetPowerSchemeNative(existing.Guid, existing.Name);

        var src = Guid.Parse("e9a42b02-d5df-448d-aa00-03f14749eb61");
        var rc = NativeMethods.PowerDuplicateScheme(IntPtr.Zero, ref src, out var dstPtr);
        if (rc != 0 || dstPtr == IntPtr.Zero)
            return (false, $"[ERROR] PowerDuplicateScheme failed ({rc}).");
        Guid dst;
        try { dst = Marshal.PtrToStructure<Guid>(dstPtr); }
        finally { NativeMethods.LocalFree(dstPtr); }

        var nameBytes = Encoding.Unicode.GetBytes("WNTDC Ultimate Performance\0");
        NativeMethods.PowerWriteFriendlyName(IntPtr.Zero, ref dst, IntPtr.Zero, IntPtr.Zero, nameBytes, (uint)nameBytes.Length);
        return SetPowerSchemeNative(dst.ToString(), "WNTDC Ultimate Performance");
    }

    public static BatteryMetrics GetBatteryAndThermal()
    {
        var bm = new BatteryMetrics();
        var winBat = QueryWmi("SELECT Name, EstimatedChargeRemaining, BatteryStatus FROM Win32_Battery");
        if (winBat.Count > 0)
        {
            bm.HasBattery = true;
            bm.DeviceName = WmiStr(winBat[0], "Name");
            bm.ChargePercent = (int)WmiLong(winBat[0], "EstimatedChargeRemaining");
            bm.PowerMode = WmiLong(winBat[0], "BatteryStatus") switch
            {
                1 => "Discharging", 2 => "AC connected", 3 => "Fully charged",
                4 => "Low", 5 => "Critical", 6 => "Charging", 7 => "Charging (high)",
                8 => "Charging (low)", 9 => "Charging (critical)", 11 => "Partially charged", _ => "Unknown"
            };
            foreach (var x in winBat) x.Dispose();
        }
        var bStatic = QueryWmi("SELECT DesignedCapacity FROM BatteryStaticData", @"root\WMI");
        var bFull = QueryWmi("SELECT FullChargedCapacity FROM BatteryFullChargedCapacity", @"root\WMI");
        bm.DesignCapacityMwh = bStatic.Sum(b => WmiDbl(b, "DesignedCapacity"));
        bm.FullCapacityMwh = bFull.Sum(b => WmiDbl(b, "FullChargedCapacity"));
        foreach (var x in bStatic) x.Dispose();
        foreach (var x in bFull) x.Dispose();
        if (bm.DesignCapacityMwh > 0 && bm.FullCapacityMwh > 0)
        {
            bm.HealthPercent = Math.Round(100.0 * bm.FullCapacityMwh / bm.DesignCapacityMwh, 1);
            bm.WearPercent = Math.Max(0, Math.Round(100.0 - bm.HealthPercent, 1));
        }
        var bStatus = QueryWmi("SELECT Voltage, ChargeRate, PowerOnline, Discharging, Charging FROM BatteryStatus", @"root\WMI");
        if (bStatus.Count > 0)
        {
            bm.VoltageV = Math.Round(WmiDbl(bStatus[0], "Voltage") / 1000.0, 2);
            bm.ChargeRateW = Math.Round(WmiDbl(bStatus[0], "ChargeRate") / 1000.0, 2);
            bm.AcState = WmiBool(bStatus[0], "PowerOnline") ? "AC Online" : "On Battery";
            foreach (var x in bStatus) x.Dispose();
        }
        foreach (var tz in QueryWmi("SELECT InstanceName, CurrentTemperature FROM MSAcpi_ThermalZoneTemperature", @"root\WMI"))
        {
            using (tz)
            {
                var raw = WmiDbl(tz, "CurrentTemperature");
                if (raw <= 0) continue;
                var c = Math.Round(raw / 10.0 - 273.15, 1);
                if (c is >= -20 and <= 150)
                    bm.ThermalZones.Add(new ThermalZoneRow { Instance = WmiStr(tz, "InstanceName"), Celsius = c, Status = c >= 85 ? "Hot" : c >= 70 ? "Warm" : "Normal" });
            }
        }
        return bm;
    }

    public static async Task<string> GetPowerRequestsAsync()
    {
        var pcfg = FindTool("powercfg.exe");
        if (pcfg is null) return "powercfg.exe unavailable.";
        var (_, outTxt, err) = await RunProcessAsync(pcfg, "/requests", 5000);
        return string.IsNullOrWhiteSpace(outTxt) ? err.Trim() : outTxt.Trim();
    }

    public static async Task<(bool Ok, string Message)> GenerateBatteryReportAsync(string outputPath)
    {
        var pcfg = FindTool("powercfg.exe");
        if (pcfg is null) return (false, "powercfg.exe unavailable.");
        var (code, outTxt, err) = await RunProcessAsync(pcfg, $"/batteryreport /output \"{outputPath}\"", 10000);
        return code == 0 && File.Exists(outputPath)
            ? (true, $"[OK] Battery report saved: {outputPath}")
            : (false, $"[ERROR] {outTxt} {err}".Trim());
    }

    // =========================================================================
    // PDH COUNTERS ([PC], [IR]), CPU TOPOLOGY ([CP]), BENCHMARK ([B])
    // =========================================================================
    public static async Task<List<PdhSampleRow>> RunPdhSamplerAsync(bool dpcMode, Action<int>? onProgress = null)
    {
        var counters = dpcMode
            ? new (string Path, string Label, string Unit)[]
            {
                (@"\Processor(_Total)\% Interrupt Time", "Hardware Interrupt Time", "%"),
                (@"\Processor(_Total)\% DPC Time", "DPC Time", "%"),
                (@"\Processor(_Total)\% Privileged Time", "Kernel Privileged Time", "%"),
                (@"\System\Processor Queue Length", "Processor Queue Length", " threads"),
                (@"\System\Context Switches/sec", "Context Switches/sec", "/s")
            }
            : new (string Path, string Label, string Unit)[]
            {
                (@"\Processor(_Total)\% Processor Time", "CPU Total Utilization", "%"),
                (@"\Memory\Available MBytes", "Available Physical RAM", " MB"),
                (@"\Memory\Pages/sec", "Memory Pages/sec", "/s"),
                (@"\System\Context Switches/sec", "Context Switches/sec", "/s"),
                (@"\PhysicalDisk(_Total)\Avg. Disk sec/Transfer", "Avg Disk Transfer Latency", " ms")
            };

        return await Task.Run(async () =>
        {
            var results = new List<PdhSampleRow>();
            if (NativeMethods.PdhOpenQueryW(null, IntPtr.Zero, out var query) != 0) return results;
            try
            {
                var handles = new List<(IntPtr Handle, string Label, string Unit, bool IsDiskSec, List<double> Samples)>();
                foreach (var (path, label, unit) in counters)
                {
                    if (NativeMethods.PdhAddEnglishCounterW(query, path, IntPtr.Zero, out var ch) == 0)
                        handles.Add((ch, label, unit, path.Contains("sec/Transfer"), new List<double>()));
                }
                NativeMethods.PdhCollectQueryData(query);
                for (var s = 1; s <= 5; s++)
                {
                    await Task.Delay(1000);
                    NativeMethods.PdhCollectQueryData(query);
                    foreach (var h in handles)
                    {
                        if (NativeMethods.PdhGetFormattedCounterValue(h.Handle, NativeMethods.PDH_FMT_DOUBLE, out _, out var val) == 0)
                            h.Samples.Add(h.IsDiskSec ? val.doubleValue * 1000.0 : val.doubleValue);
                    }
                    onProgress?.Invoke(s * 20);
                }
                foreach (var h in handles)
                {
                    if (h.Samples.Count == 0) continue;
                    results.Add(new PdhSampleRow
                    {
                        Counter = h.Label,
                        Average = Math.Round(h.Samples.Average(), 2),
                        Peak = Math.Round(h.Samples.Max(), 2),
                        Min = Math.Round(h.Samples.Min(), 2),
                        Unit = h.Unit
                    });
                }
            }
            finally { NativeMethods.PdhCloseQuery(query); }
            return results;
        });
    }

    public static List<CpuCoreRow> GetPerCoreCpuLoad()
    {
        var list = new List<(int Socket, int Core, CpuCoreRow Row)>();
        foreach (var c in QueryWmi("SELECT Name, PercentProcessorTime, ProcessorFrequency FROM Win32_PerfFormattedData_Counters_ProcessorInformation"))
        {
            using (c)
            {
                var name = WmiStr(c, "Name");
                var m = Regex.Match(name, @"^(\d+),(\d+)$");
                if (!m.Success) continue;
                int sock = int.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture);
                int core = int.Parse(m.Groups[2].Value, CultureInfo.InvariantCulture);
                list.Add((sock, core, new CpuCoreRow
                {
                    CoreLabel = $"CPU {sock},{core}",
                    LoadPercent = Math.Clamp(WmiDbl(c, "PercentProcessorTime"), 0, 100),
                    Frequency = $"{WmiStr(c, "ProcessorFrequency")} MHz"
                }));
            }
        }
        return list.OrderBy(r => r.Socket).ThenBy(r => r.Core).Take(64).Select(r => r.Row).ToList();
    }

    public static Task<BenchmarkResult> RunMicrobenchmarkAsync() => Task.Run(() =>
    {
        var swCpu = Stopwatch.StartNew();
        double acc = 0;
        for (var i = 1; i <= 1_500_000; i++) acc += Math.Sqrt(i) * Math.Sin(i);
        swCpu.Stop();

        const int count = 8_000_000;
        var arr = new int[count];
        var swMem = Stopwatch.StartNew();
        for (var i = 0; i < count; i++) arr[i] = i;
        long checksum = 0;
        for (var i = 0; i < count; i++) checksum += arr[i];
        swMem.Stop();
        var mbps = swMem.Elapsed.TotalSeconds > 0 ? (double)count * 4 * 2 / 1048576.0 / swMem.Elapsed.TotalSeconds : 0;

        return new BenchmarkResult
        {
            CpuMs = Math.Round(swCpu.Elapsed.TotalMilliseconds, 2),
            CpuAccumulator = Math.Round(acc, 3),
            MemMs = Math.Round(swMem.Elapsed.TotalMilliseconds, 2),
            ThroughputMbPerSec = Math.Round(mbps, 1),
            Checksum = checksum
        };
    });

    // =========================================================================
    // ETW / WPR TRACE ([ET]), INTEGRITY ([SI]), TOOLCHAIN ([DI])
    // =========================================================================
    public async Task<string> GetEtwStatusAsync()
    {
        var sb = new StringBuilder();
        var wpr = FindTool("wpr.exe");
        var logman = FindTool("logman.exe");
        if (wpr is not null)
        {
            var (_, o, e) = await RunProcessAsync(wpr, "-status", 5000);
            sb.AppendLine("=== WPR STATUS ===");
            sb.AppendLine((o + e).Trim());
        }
        else sb.AppendLine("wpr.exe not found (install Windows Performance Toolkit to capture ETW traces).");

        if (logman is not null)
        {
            sb.AppendLine();
            sb.AppendLine("=== ACTIVE ETW LOGGER SESSIONS ===");
            var (_, o, _) = await RunProcessAsync(logman, "query -ets", 5000);
            sb.AppendLine(o.Trim());
        }
        return sb.ToString();
    }

    public async Task<(bool Ok, string Message)> StartWprTraceAsync()
    {
        var elev = IsElevated();
        var (allowed, reason) = SecurityPolicy.CheckActionAllowed("StartWprTrace", "GeneralProfile", requiresElevation: true, elev);
        if (!allowed) return (false, reason);
        if (WprTraceOwnedByConsole) return (false, $"[INFO] Already recording to {WprTraceOutputPath}");
        var wpr = FindTool("wpr.exe");
        if (wpr is null) return (false, "[ERROR] wpr.exe not found.");
        var (_, st, _) = await RunProcessAsync(wpr, "-status", 4000);
        if (Regex.IsMatch(st, @"recording is in progress|currently recording", RegexOptions.IgnoreCase))
            return (false, "[BLOCKED] Another WPR trace is already active.");

        var desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
        var target = Path.Combine(desktop, $"WNTDC_ETW_{DateTime.Now:yyyyMMdd_HHmmss}.etl");
        var (code, o, e) = await RunProcessAsync(wpr, "-start GeneralProfile -filemode", 8000);
        if (code != 0) return (false, $"[ERROR] {(o + e).Trim()}");
        WprTraceOwnedByConsole = true;
        WprTraceOutputPath = target;
        return (true, $"[OK] ETW trace started. Planned output: {target}");
    }

    public async Task<(bool Ok, string Message)> StopWprTraceAsync()
    {
        if (!WprTraceOwnedByConsole || string.IsNullOrEmpty(WprTraceOutputPath))
            return (false, "[BLOCKED] This console does not own an active WPR trace.");
        var wpr = FindTool("wpr.exe");
        if (wpr is null) return (false, "[ERROR] wpr.exe unavailable.");
        var (code, o, e) = await RunProcessAsync(wpr, $"-stop \"{WprTraceOutputPath}\" \"Windows NT Diagnostic Console capture\"", 30000);
        if (code != 0) return (false, $"[ERROR] {(o + e).Trim()}");
        var saved = WprTraceOutputPath;
        WprTraceOwnedByConsole = false;
        WprTraceOutputPath = null;
        return (true, $"[OK] ETW trace saved: {saved}");
    }

    public static async Task RunSystemIntegrityAsync(Action<string> onLog)
    {
        if (!IsElevated()) { onLog("[BLOCKED] DISM / SFC verification requires Administrator privileges."); return; }
        var dism = FindTool("dism.exe");
        var sfc = FindTool("sfc.exe");
        if (dism is not null)
        {
            onLog("=== [1/2] DISM /Online /Cleanup-Image /CheckHealth ===");
            var (c, _, _) = await RunProcessAsync(dism, "/Online /Cleanup-Image /CheckHealth", 120000, onLog);
            onLog($"DISM exit code: {c}\r\n");
        }
        if (sfc is not null)
        {
            onLog("=== [2/2] SFC /verifyonly ===");
            var (c, _, _) = await RunProcessAsync(sfc, "/verifyonly", 300000, onLog);
            onLog($"SFC exit code: {c}");
        }
    }

    public static List<ToolRow> GetToolchainInventory(bool force = false)
    {
        lock (_cacheLock)
        {
            if (!force && _toolchainCache is not null) return _toolchainCache;
        }
        var defs = new (string Exe, string Desc)[]
        {
            ("wpr.exe", "Windows Performance Recorder (ETW capture)"),
            ("wpa.exe", "Windows Performance Analyzer (ETL viewer)"),
            ("xperf.exe", "Legacy ETW trace controller"),
            ("windbgx.exe", "WinDbg Preview debugger"),
            ("windbg.exe", "WinDbg classic debugger"),
            ("dxdiag.exe", "DirectX Diagnostic Tool"),
            ("logman.exe", "ETW / PerfMon session manager"),
            ("tracerpt.exe", "ETL report converter"),
            ("wevtutil.exe", "Event Log CLI utility"),
            ("pnputil.exe", "PnP Driver package manager"),
            ("powercfg.exe", "Power & Battery configuration CLI"),
            ("perfmon.exe", "Performance Monitor GUI"),
            ("dism.exe", "Deployment Image Servicing & Mgmt"),
            ("sfc.exe", "System File Checker"),
            ("Taskmgr.exe", "Windows Task Manager")
        };
        var result = defs.Select(d =>
        {
            var p = FindTool(d.Exe);
            return new ToolRow { Name = d.Exe, Description = d.Desc, Status = p is not null ? "FOUND" : "MISSING", Path = p ?? "Not installed on PATH" };
        }).ToList();
        lock (_cacheLock) { _toolchainCache = result; }
        return result;
    }

    // =========================================================================
    // AUDIT REPORT EXPORT ([E])
    // =========================================================================
    public static string BuildFullAuditReport(bool asText, int indexedAppCount = 0, List<TopProcEntry>? topCpu = null, List<TopProcEntry>? topRam = null)
    {
        var snap = CaptureSystemSnapshot();
        snap.ThirdPartyAppCount = indexedAppCount;
        var sec = GetSecurityPosture();
        var vols = GetStorageVolumes();
        var disks = GetPhysicalDiskHealth();
        var adapters = GetActivePhysicalAdapters();
        var hotfixes = GetHotfixes();
        var up = TimeSpan.FromMilliseconds(NativeMethods.GetTickCount64());
        var uptimeText = $"{up.Days:00}d {up.Hours:00}h {up.Minutes:00}m {up.Seconds:00}s (Boot: {snap.BootTimeText})";

        var obj = new
        {
            Product = "Windows NT Diagnostic Console v5.6.0",
            CapturedAt = DateTimeOffset.Now,
            Machine = Environment.MachineName,
            User = Environment.UserName,
            Elevated = IsElevated(),
            Uptime = uptimeText,
            IndexedThirdPartyApps = indexedAppCount,
            InstalledHotfixes = hotfixes.Count,
            System = snap,
            Security = sec,
            TopCpu = topCpu ?? new List<TopProcEntry>(),
            TopRam = topRam ?? new List<TopProcEntry>(),
            Volumes = vols,
            PhysicalDisks = disks,
            Adapters = adapters,
            Hotfixes = hotfixes
        };
        if (!asText) return JsonSerializer.Serialize(obj, new JsonSerializerOptions { WriteIndented = true });

        var sb = new StringBuilder();
        sb.AppendLine("WINDOWS NT DIAGNOSTIC CONSOLE v5.6.0 — ENTERPRISE SYSTEM AUDIT");
        sb.AppendLine($"Captured   : {obj.CapturedAt:O}");
        sb.AppendLine($"Host/User  : {obj.Machine} / {obj.User} | Elevated: {obj.Elevated}");
        sb.AppendLine($"Uptime     : {uptimeText}");
        sb.AppendLine();
        sb.AppendLine($"OS         : {snap.OsEdition} ({snap.EditionId}) | {snap.OsVersionBuild} | {snap.Architecture} | {snap.FirmwareType} | Installed: {snap.InstallDateText}");
        sb.AppendLine($"Hypervisor : {snap.HypervisorPresent}");
        sb.AppendLine($"Mainboard  : {snap.Mainboard} ({snap.SystemModel}) | Serial: {snap.BoardSerial}");
        sb.AppendLine($"BIOS / UUID: {snap.BiosVersion} | {snap.SystemUuid}");
        sb.AppendLine($"CPU        : {snap.CpuModel} | {snap.CpuTopology} | {snap.CpuIdentifier}");
        sb.AppendLine($"Clock/Cache: {snap.CpuClock} | {snap.CpuCache}");
        sb.AppendLine($"RAM        : {snap.RamInstalledGb:0.0} GB Installed / {snap.RamVisibleGb:0.0} GB Usable | {snap.DimmSlots}");
        sb.AppendLine($"Commit     : {snap.CommitCharge} | Peak: {snap.CommitPeak} | PageFaults: {snap.PageFaultsPerSec} | Pages/s: {snap.PagesPerSec}");
        sb.AppendLine($"Kernel Pool: Paged {snap.KernelPoolPaged} | Non-Paged {snap.KernelPoolNonPaged} | Total {snap.KernelTotal} | SysCache {snap.SystemCache}");
        sb.AppendLine($"Pagefile   : {snap.Pagefile} | Peak: {snap.PagefilePeak}");
        sb.AppendLine($"GPU        : {snap.PrimaryGpu} | Secondary: {snap.SecondaryGpu} | Driver: {snap.GpuDriver} | Display: {snap.Display}");
        sb.AppendLine($"Storage    : {snap.PhysicalDiskCount} physical disks ({snap.PhysicalDiskTotalGb:0.0} GB) | {snap.DiskSummary}");
        sb.AppendLine($"Disk I/O   : {snap.DiskIo} | {snap.DiskIopsQueue}");
        sb.AppendLine($"Network    : {snap.NetAdapter} (IfIdx {snap.NetIfIndex} | MTU {snap.NetMtu} | {snap.NetDhcp} | {snap.NetIpv6Summary}) | {snap.NetIpGw} | {snap.NetDnsMac} | Suffix: {snap.NetDnsSuffix} | RX:{snap.NetRxKbs} TX:{snap.NetTxKbs}");
        sb.AppendLine($"Kernel Ops : {snap.KernelOps} | Queue: {snap.ProcQueueLength} | HW Int: {snap.InterruptsPerSec} | DPC: {snap.DpcPercent} | Priv: {snap.PrivPercent} | Sockets: {snap.TcpSummary} ({snap.TcpWaitSummary})");
        sb.AppendLine($"Paging I/O : PageFaults {snap.PageFaultsPerSec} | Pages {snap.PagesPerSec} | PageReads {snap.PageReadsPerSec} | CacheFaults {snap.CacheFaultsPerSec}");
        sb.AppendLine($"Services   : {snap.ServicesSummary} | Servicing: {snap.HotfixSummary} | Apps Indexed: {indexedAppCount}");
        sb.AppendLine($"Security   : SB:{sec.SecureBoot} | VBS:{sec.Vbs} | HVCI:{sec.Hvci} | TPM:{sec.Tpm} | Firewall:{sec.Firewall} | Defender:{sec.Defender} ({sec.DefenderSignature}) | Tamper:{sec.DefenderTamper}");
        sb.AppendLine($"Power      : {snap.ActivePowerScheme} | {snap.PowerSummary}");
        if (topCpu is { Count: > 0 })
        {
            sb.AppendLine();
            sb.AppendLine("TOP CPU CONSUMERS:");
            foreach (var p in topCpu) sb.AppendLine($"  {p.Rank}. {p.Name} (PID {p.Pid}) — {p.MetricText}");
        }
        if (topRam is { Count: > 0 })
        {
            sb.AppendLine();
            sb.AppendLine("TOP MEMORY CONSUMERS:");
            foreach (var p in topRam) sb.AppendLine($"  {p.Rank}. {p.Name} (PID {p.Pid}) — {p.MetricText}");
        }
        return sb.ToString();
    }
}

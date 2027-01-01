using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Threading;
using Microsoft.Win32;

namespace WntdcNative;

public partial class MainWindow : Window
{
    private static readonly Color ColSteel = Color.FromRgb(96, 152, 245);    // #6098F5
    private static readonly Color ColNominal = Color.FromRgb(63, 163, 108);  // #3FA36C
    private static readonly Color ColWarn = Color.FromRgb(200, 155, 43);     // #C89B2B
    private static readonly Color ColCrit = Color.FromRgb(201, 74, 74);      // #C94A4A
    private static readonly Color ColLabel = Color.FromRgb(125, 136, 154);   // #7D889A
    private static readonly Color ColValue = Color.FromRgb(220, 226, 236);   // #DCE2EC
    private static readonly Color ColRule = Color.FromRgb(34, 40, 52);       // #222834
    private static readonly Color ColRecessed = Color.FromRgb(11, 14, 19);   // #0B0E13
    private static readonly FontFamily MonoFont = new("Cascadia Mono, Cascadia Code, Consolas");

    private readonly DiagnosticsEngine _engine = new();
    private readonly DispatcherTimer _kpiTimer = new() { Interval = TimeSpan.FromSeconds(2) };
    private readonly DispatcherTimer _autoTimer = new() { Interval = TimeSpan.FromSeconds(3) };
    private string _activePage = "Dashboard";
    private List<AppEntry> _appsCache = new();
    private List<ProcessRow> _procsCache = new();
    private List<TopProcEntry> _lastTopCpu = new();
    private List<TopProcEntry> _lastTopRam = new();
    private BenchmarkResult? _lastBench;
    private GpuMetrics? _lastGpu;
    private double _lastCpuPercent;
    private double _lastRamPercent;
    private double _lastCommitPercent;
    private double? _lastDiskBusyPercent;
    private double _lastDiskIoKbs;
    private double _lastNetRxKbs;
    private double _lastNetTxKbs;
    private double? _lastTempC;
    private readonly TelemetryHistoryBuffer _history = new();
    private readonly SamplingScheduler _scheduler = new();
    private TimeSpan _historyWindow = TimeSpan.FromMinutes(1);
    private bool _showCharts = true;
    private volatile bool _autoRefreshEnabled;
    private Action? _autoRefreshCallback;
    private Action? _historyRedrawCallback;
    private int _pageGen;

    public MainWindow()
    {
        InitializeComponent();
        SourceInitialized += (_, _) => ApplyDarkTitleBar();
        RoleText.Text = DiagnosticsEngine.IsElevated() ? "ELEVATED · ADMINISTRATOR" : "STANDARD CONTEXT";
        RoleText.Foreground = new SolidColorBrush(DiagnosticsEngine.IsElevated() ? ColNominal : ColWarn);
        KpiHost.Text = $"{Environment.MachineName} · {Environment.UserName}";

        UpdateKpis();
        ShowPage("Dashboard");

        _kpiTimer.Tick += (_, _) => UpdateKpis();
        _kpiTimer.Start();

        _autoTimer.Tick += (_, _) => _autoRefreshCallback?.Invoke();

        Closing += (_, _) =>
        {
            _kpiTimer.Stop();
            _autoTimer.Stop();
            _scheduler.Dispose();
            if (_engine.WprTraceOwnedByConsole)
            {
                try { Task.Run(() => _engine.StopWprTraceAsync()).Wait(TimeSpan.FromSeconds(6)); } catch { }
            }
        };
    }

    private void ApplyDarkTitleBar()
    {
        var hwnd = new WindowInteropHelper(this).Handle;
        if (hwnd == IntPtr.Zero) return;
        var dark = 1;
        _ = NativeMethods.DwmSetWindowAttribute(hwnd, NativeMethods.DWMWA_USE_IMMERSIVE_DARK_MODE, ref dark, sizeof(int));
        // Sharp architectural corners on Windows 11 (DWMWCP_ROUNDSMALL = 3)
        var round = 3;
        _ = NativeMethods.DwmSetWindowAttribute(hwnd, NativeMethods.DWMWA_WINDOW_CORNER_PREFERENCE, ref round, sizeof(int));
    }

    private void AutoRefresh_Changed(object sender, RoutedEventArgs e)
    {
        if (AutoRefreshChk is null) return;
        var enabled = AutoRefreshChk.IsChecked == true;
        _autoRefreshEnabled = enabled;
        if (enabled) _autoTimer.Start();
        else _autoTimer.Stop();
    }

    private void ReadOnly_Changed(object sender, RoutedEventArgs e)
    {
        if (ReadOnlyChk is null) return;
        var isReadOnly = ReadOnlyChk.IsChecked != false;
        SecurityPolicy.ReadOnlyMode = isReadOnly;
        if (StatusText is null) return;
        SetStatus(isReadOnly
            ? "Read-Only diagnostic mode enabled (system-modifying actions blocked)."
            : "Write/control actions UNLOCKED — explicit confirmation still required per action.");
        UpdateStatusBadge();
    }

    private void OpenAuditLog_Click(object sender, RoutedEventArgs e)
    {
        ShowDetailDialog("WNTDC Diagnostic & Security Audit Log", DiagnosticLogger.FormatReport());
    }

    private void UpdateKpis()
    {
        var cpu = _engine.SampleCpuPercent();
        _lastCpuPercent = cpu;
        var mem = new NativeMethods.MemoryStatusEx { Length = (uint)Marshal.SizeOf<NativeMethods.MemoryStatusEx>() };
        var ramPct = NativeMethods.GlobalMemoryStatusEx(ref mem) ? mem.MemoryLoad : 0u;
        KpiCpu.Text = $"{cpu:0}%";
        BarCpu.Value = cpu;
        var cpuBrush = LoadBrush(cpu);
        KpiCpu.Foreground = cpuBrush;
        BarCpu.Foreground = cpuBrush;

        KpiRam.Text = $"{ramPct}%";
        BarRam.Value = ramPct;
        _lastRamPercent = ramPct;
        var ramBrush = LoadBrush(ramPct);
        KpiRam.Foreground = ramBrush;
        BarRam.Foreground = ramBrush;

        if (NativeMethods.GetPerformanceInfo(out var pi, (uint)Marshal.SizeOf<NativeMethods.PerformanceInformation>()))
        {
            KpiProcs.Text = pi.ProcessCount.ToString("N0");
            KpiHandles.Text = $"{pi.HandleCount:N0} handles · {pi.ThreadCount:N0} threads";
            if (pi.CommitLimit > 0)
                _lastCommitPercent = Math.Clamp(100.0 * (double)pi.CommitTotal / (double)pi.CommitLimit, 0, 100);
        }

        _history.Record(new TelemetrySample(
            DateTime.UtcNow,
            cpu,
            ramPct,
            _lastCommitPercent,
            _lastGpu?.LoadPercentValue,
            _lastGpu?.VramPercentValue,
            _lastDiskBusyPercent,
            _lastDiskIoKbs,
            _lastNetRxKbs,
            _lastNetTxKbs,
            _lastTempC ?? _lastGpu?.TempCelsiusValue,
            _lastGpu?.PowerWattsValue));
        _historyRedrawCallback?.Invoke();

        var up = TimeSpan.FromMilliseconds(NativeMethods.GetTickCount64());
        KpiUptime.Text = $"{up.Days:00}d {up.Hours:00}h {up.Minutes:00}m {up.Seconds:00}s";
        UpdateStatusBadge();
    }

    private void UpdateStatusBadge()
    {
        if (WprIndicator is null) return;
        var errCnt = DiagnosticLogger.ErrorCount;
        WprIndicator.Text = _engine.WprTraceOwnedByConsole
            ? "ETW RECORDING ACTIVE"
            : errCnt > 0
                ? $"WIN32 · {errCnt} LOGGED ERR{(errCnt == 1 ? "" : "S")}"
                : SecurityPolicy.ReadOnlyMode
                    ? "READ-ONLY · WIN32 · WMI · COM"
                    : "CONTROL UNLOCKED · WIN32";
        WprIndicator.Foreground = new SolidColorBrush(
            _engine.WprTraceOwnedByConsole ? ColCrit :
            errCnt > 0 ? ColWarn :
            SecurityPolicy.ReadOnlyMode ? ColSteel : ColWarn);
    }

    private static SolidColorBrush LoadBrush(double pct) =>
        pct >= 85 ? new SolidColorBrush(ColCrit) :
        pct >= 65 ? new SolidColorBrush(ColWarn) :
        new SolidColorBrush(ColNominal);

    private void SetStatus(string text)
    {
        if (StatusText is null) return;
        StatusText.Text = $"{DateTime.Now:HH:mm:ss}  |  {text}";
    }

    private void Nav_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button btn) return;
        var key = btn.Name switch
        {
            nameof(NavDashboard) => "Dashboard",
            nameof(NavApps) => "Apps",
            nameof(NavProcesses) => "Processes",
            nameof(NavPerformance) => "Performance",
            nameof(NavNetwork) => "Network",
            nameof(NavSecurity) => "Security",
            nameof(NavStorage) => "Storage",
            nameof(NavServices) => "Services",
            nameof(NavEvents) => "Events",
            nameof(NavPowerTools) => "PowerTools",
            _ => "Dashboard"
        };
        ShowPage(key, forceRefresh: false);
    }

    private void Refresh_Click(object sender, RoutedEventArgs e)
    {
        DiagnosticsEngine.InvalidateDynamicCaches();
        UpdateKpis();
        ShowPage(_activePage, forceRefresh: true);
    }

    private void OpenTaskMgr_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var tm = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "Taskmgr.exe");
            AppDiscovery.LaunchUserLevelApp(tm);
            SetStatus("Task Manager process dispatched.");
        }
        catch (Exception ex) { ShowError("Task Manager", ex.Message); }
    }

    private void ShowPage(string page, bool forceRefresh = false, int initialTab = 0)
    {
        _activePage = page;
        _autoRefreshCallback = null;
        _historyRedrawCallback = null;
        if (page != "Dashboard")
            _scheduler.Stop("dashboard-extended");
        var gen = Interlocked.Increment(ref _pageGen);
        foreach (var child in NavPanel.Children.OfType<Button>())
            child.Tag = null;
        var activeBtn = page switch
        {
            "Dashboard" => NavDashboard,
            "Apps" => NavApps,
            "Processes" => NavProcesses,
            "Performance" => NavPerformance,
            "Network" => NavNetwork,
            "Security" => NavSecurity,
            "Storage" => NavStorage,
            "Services" => NavServices,
            "Events" => NavEvents,
            "PowerTools" => NavPowerTools,
            _ => NavDashboard
        };
        activeBtn.Tag = "Active";

        switch (page)
        {
            case "Dashboard":
                PageTitle.Text = "System Telemetry";
                PageSubtitle.Text = "Windows NT kernel state, firmware topology, I/O subsystems, security posture & live process telemetry";
                PageHost.Content = BuildDashboardPage(gen, forceRefresh);
                break;
            case "Apps":
                PageTitle.Text = "Application Inventory";
                PageSubtitle.Text = "Enumerated third-party binaries with non-elevated Explorer broker execution";
                PageHost.Content = BuildAppsPage(gen, forceRefresh);
                break;
            case "Processes":
                PageTitle.Text = "Process & Module Inspector";
                PageSubtitle.Text = "Live process table, loaded DLL enumeration, Authenticode validation & termination controls";
                PageHost.Content = BuildProcessesPage(gen);
                break;
            case "Performance":
                PageTitle.Text = "Compute & Kernel Telemetry";
                PageSubtitle.Text = "Memory paging pressure, per-logical-processor utilization, PDH / DPC-ISR samplers & microbenchmark";
                PageHost.Content = BuildPerformancePage(gen, forceRefresh, initialTab);
                break;
            case "Network":
                PageTitle.Text = "Network Stack & DNS";
                PageSubtitle.Text = "UDP:53 resolver latency matrix (with RCODE/TC check), interface DNS control, TCP sockets, ARP/Hosts, WLAN & SMB";
                PageHost.Content = BuildNetworkPage(gen, initialTab);
                break;
            case "Security":
                PageTitle.Text = "Security Posture & Identity";
                PageSubtitle.Text = "Firmware/VBS/Defender posture, listening endpoints, SHA-256 / X.509 verifier, firewall rules, principals & Code Integrity";
                PageHost.Content = BuildSecurityPage(gen, forceRefresh, initialTab);
                break;
            case "Storage":
                PageTitle.Text = "Storage, PCIe & Hardware";
                PageSubtitle.Text = "Logical volume metrics & serials, SMART health, hardware inventory, SMBIOS/USB topology & temp purge";
                PageHost.Content = BuildStoragePage(gen, forceRefresh, initialTab);
                break;
            case "Services":
                PageTitle.Text = "Services, Automation & Drivers";
                PageSubtitle.Text = "Service Control Manager (SCM), autorun persistence, Task Scheduler COM, PnP faults & kernel drivers";
                PageHost.Content = BuildServicesPage(gen, forceRefresh, initialTab);
                break;
            case "Events":
                PageTitle.Text = "Event Logs & Crash Forensics";
                PageSubtitle.Text = "System event stream, reliability audit, bugcheck/minidump header analysis, QFE hotfixes, OS internals & BCD";
                PageHost.Content = BuildEventsPage(gen, forceRefresh, initialTab);
                break;
            case "PowerTools":
                PageTitle.Text = "Power, ETW & Diagnostics";
                PageSubtitle.Text = "Discrete GPU telemetry, power schemes, battery wear & ACPI thermals, WPR/ETW capture, DISM/SFC & toolchain";
                PageHost.Content = BuildPowerToolsPage(gen, forceRefresh, initialTab);
                break;
        }
    }

    // =========================================================================
    // ENTERPRISE UI BUILDERS
    // =========================================================================
    private static void AttachContextMenu(DataGrid grid, params (string Label, Action<object> Handler)[] items)
    {
        var menu = new ContextMenu();
        foreach (var (label, handler) in items)
        {
            if (label == "-") { menu.Items.Add(new Separator()); continue; }
            var mi = new MenuItem { Header = label };
            mi.Click += (_, _) =>
            {
                if (grid.SelectedItem is { } sel) handler(sel);
            };
            menu.Items.Add(mi);
        }
        grid.ContextMenu = menu;
    }

    private static string FormatEventDetail(EventRow er) =>
        $"Record ID : {er.RecordId?.ToString() ?? "N/A"}\nTimestamp : {er.TimeText}\nSeverity  : {er.Level}\nEvent ID  : {er.EventId}\nChannel   : {er.LogName}\nProvider  : {er.Provider}\n\n=== FORMATTED MESSAGE ===\n{er.Message}" +
        (string.IsNullOrWhiteSpace(er.Xml) ? "" : $"\n\n=== RAW EVENT XML ===\n{er.Xml}");

    private Button MakeButton(string text, RoutedEventHandler onClick, string styleKey = "FluentActionButton")
    {
        var b = new Button
        {
            Content = text,
            Style = (Style)FindResource(styleKey),
            Margin = new Thickness(0, 0, 6, 5)
        };
        b.Click += onClick;
        return b;
    }

    private Border MakeCard(UIElement child, Thickness? padding = null) => new()
    {
        Style = (Style)FindResource("FluentCard"),
        Padding = padding ?? new Thickness(11, 9, 11, 9),
        Child = child
    };

    private TextBox MakeSearchBox(string tooltip = "Filter records...") => new()
    {
        Style = (Style)FindResource("FluentTextBox"),
        Width = 230,
        Height = 28,
        Margin = new Thickness(0, 0, 6, 5),
        ToolTip = tooltip
    };

    private static Grid MakeHeaderRow(string title, UIElement rightElement)
    {
        var g = new Grid { Margin = new Thickness(0, 0, 0, 7) };
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        var hdr = new TextBlock
        {
            Text = title,
            FontSize = 10,
            FontWeight = FontWeights.SemiBold,
            Foreground = new SolidColorBrush(ColSteel),
            VerticalAlignment = VerticalAlignment.Center,
            TextTrimming = TextTrimming.CharacterEllipsis,
            Margin = new Thickness(0, 0, 10, 0)
        };
        g.Children.Add(hdr);
        Grid.SetColumn(rightElement, 1);
        g.Children.Add(rightElement);
        return g;
    }

    private static DataGrid MakeGrid(params (string Header, string Path, double Width)[] cols)
    {
        var dg = new DataGrid();
        foreach (var (header, path, width) in cols)
        {
            dg.Columns.Add(new DataGridTextColumn
            {
                Header = header,
                Binding = new Binding(path),
                Width = width > 0 ? new DataGridLength(width) : new DataGridLength(1, DataGridLengthUnitType.Star)
            });
        }
        return dg;
    }

    private static Border MakeSectionHeader(string text, bool compact = false) => new()
    {
        BorderBrush = new SolidColorBrush(ColRule),
        BorderThickness = new Thickness(0, 0, 0, 1),
        Padding = new Thickness(0, compact ? 5 : 0, 0, 3),
        Margin = new Thickness(0, compact ? 4 : 0, 0, 4),
        Child = new TextBlock
        {
            Text = text,
            FontSize = 9.6,
            FontWeight = FontWeights.SemiBold,
            Foreground = new SolidColorBrush(ColSteel),
            TextTrimming = TextTrimming.CharacterEllipsis
        }
    };

    private static TextBlock MakeEmptyOverlay(string text) => new()
    {
        Text = text,
        Foreground = new SolidColorBrush(ColLabel),
        FontSize = 11.5,
        FontFamily = MonoFont,
        HorizontalAlignment = HorizontalAlignment.Center,
        VerticalAlignment = VerticalAlignment.Center,
        IsHitTestVisible = false,
        Margin = new Thickness(14)
    };

    private static TextBlock AddKv(StackPanel panel, string label, string value, Color? valueColor = null, bool mono = true, double labelWidth = 100)
    {
        var row = new Grid { Margin = new Thickness(0, 1.4, 0, 1.4) };
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(labelWidth) });
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        var l = new TextBlock
        {
            Text = label,
            Foreground = new SolidColorBrush(ColLabel),
            FontSize = 10.6,
            Margin = new Thickness(0, 0, 6, 0),
            VerticalAlignment = VerticalAlignment.Center
        };
        var display = string.IsNullOrEmpty(value) ? "N/A" : value;
        var v = new TextBlock
        {
            Text = display,
            Foreground = new SolidColorBrush(valueColor ?? ColValue),
            FontSize = 10.6,
            FontFamily = mono ? MonoFont : new FontFamily("Segoe UI Variable, Segoe UI"),
            TextTrimming = TextTrimming.CharacterEllipsis,
            ToolTip = display,
            VerticalAlignment = VerticalAlignment.Center
        };
        Grid.SetColumn(v, 1);
        row.Children.Add(l);
        row.Children.Add(v);
        panel.Children.Add(row);
        return v;
    }

    private static (ProgressBar Bar, TextBlock Value) AddGaugeRow(StackPanel panel, string label, double percent, string suffix)
    {
        var row = new Grid { Margin = new Thickness(0, 2, 0, 2) };
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(76) });
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var l = new TextBlock { Text = label, Foreground = new SolidColorBrush(ColLabel), FontSize = 10.5, VerticalAlignment = VerticalAlignment.Center };
        var bar = new ProgressBar
        {
            Value = Math.Clamp(percent, 0, 100), Minimum = 0, Maximum = 100, Height = 5,
            Foreground = LoadBrush(percent), Background = new SolidColorBrush(ColRule),
            BorderThickness = new Thickness(0), VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 8, 0)
        };
        var v = new TextBlock
        {
            Text = suffix, Foreground = LoadBrush(percent), FontSize = 10.3,
            FontFamily = MonoFont, VerticalAlignment = VerticalAlignment.Center, MinWidth = 106, TextAlignment = TextAlignment.Right
        };
        Grid.SetColumn(bar, 1);
        Grid.SetColumn(v, 2);
        row.Children.Add(l);
        row.Children.Add(bar);
        row.Children.Add(v);
        panel.Children.Add(row);
        return (bar, v);
    }

    private static TextBlock AddTopProcSlot(StackPanel panel, int rank)
    {
        var row = new Grid { Margin = new Thickness(0, 1.2, 0, 1.2) };
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(18) });
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        row.Children.Add(new TextBlock { Text = $"{rank}.", Foreground = new SolidColorBrush(ColLabel), FontSize = 10.4, FontFamily = MonoFont });
        var tb = new TextBlock
        {
            Text = "Sampling...",
            Foreground = new SolidColorBrush(ColValue),
            FontSize = 10.4,
            FontFamily = MonoFont,
            TextTrimming = TextTrimming.CharacterEllipsis
        };
        Grid.SetColumn(tb, 1);
        row.Children.Add(tb);
        panel.Children.Add(row);
        return tb;
    }

    private static void SetKv(TextBlock target, string value, Color? color = null)
    {
        var display = string.IsNullOrEmpty(value) ? "N/A" : value;
        target.Text = display;
        target.ToolTip = display;
        if (color is { } c) target.Foreground = new SolidColorBrush(c);
    }

    private static void SetGauge(ProgressBar bar, TextBlock label, double pct, string text)
    {
        bar.Value = Math.Clamp(pct, 0, 100);
        bar.Foreground = LoadBrush(pct);
        label.Text = text;
        label.Foreground = LoadBrush(pct);
    }

    private void ShowError(string title, string message) =>
        MessageBox.Show(this, message, title, MessageBoxButton.OK, MessageBoxImage.Error);

    private void ShowInfo(string title, string message) =>
        MessageBox.Show(this, message, title, MessageBoxButton.OK, MessageBoxImage.Information);

    private void VerifyFileAsync(string path, string titleLabel)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            ShowInfo("Binary Integrity Verification", "Select a row with a valid executable path.");
            return;
        }
        SetStatus($"Verifying Authenticode signature & SHA-256 for {Path.GetFileName(path)}...");
        _ = Task.Run(() =>
        {
            var r = DiagnosticsEngine.VerifyBinarySignature(path);
            Dispatcher.Invoke(() =>
            {
                SetStatus($"Authenticode verification complete: {r.Status}");
                ShowDetailDialog(
                    $"Authenticode Verification — {titleLabel}",
                    $"Status      : {r.Status}\nDetail      : {r.StatusDetail}\n\nPath        : {r.Path}\nSize        : {r.SizeText}\nSHA-256     : {r.Sha256}\nSigner      : {r.Signer}\nIssuer      : {r.Issuer}\nThumbprint  : {r.Thumbprint}\nValidity    : {r.ValidRange}");
            });
        });
    }

    private void ShowDetailDialog(string title, string content)
    {
        var win = new Window
        {
            Owner = this,
            Title = title,
            Width = 780,
            Height = 460,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Background = new SolidColorBrush(Color.FromRgb(13, 16, 21)),
            Foreground = new SolidColorBrush(ColValue)
        };
        var dock = new DockPanel { Margin = new Thickness(14) };
        var btns = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 10, 0, 0) };
        var copyBtn = new Button { Content = "Copy Record", Style = (Style)FindResource("FluentActionButton"), Margin = new Thickness(0, 0, 6, 0) };
        copyBtn.Click += (_, _) => { Clipboard.SetText(content); SetStatus("Record copied to clipboard."); };
        var closeBtn = new Button { Content = "Close", Style = (Style)FindResource("FluentPrimaryButton") };
        closeBtn.Click += (_, _) => win.Close();
        btns.Children.Add(copyBtn);
        btns.Children.Add(closeBtn);
        DockPanel.SetDock(btns, Dock.Bottom);
        dock.Children.Add(btns);

        dock.Children.Add(new TextBox
        {
            Text = content,
            IsReadOnly = true,
            TextWrapping = TextWrapping.Wrap,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            Background = new SolidColorBrush(ColRecessed),
            Foreground = new SolidColorBrush(ColValue),
            BorderBrush = new SolidColorBrush(ColRule),
            Padding = new Thickness(10),
            FontFamily = MonoFont,
            FontSize = 11.5
        });
        win.Content = dock;
        win.ShowDialog();
    }

    // =========================================================================
    // PAGE 1: SYSTEM TELEMETRY (Full-Height Zero-Truncation 3-Column Matrix)
    // =========================================================================
    private UIElement BuildDashboardPage(int gen, bool forceRefresh)
    {
        var root = new Grid();
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

        // Compact Enterprise Quick-Navigation Bar (direct deep-links to all PS1 modules)
        var actions = new WrapPanel { Margin = new Thickness(0, 0, 0, 6) };
        actions.Children.Add(MakeButton("Applications", (_, _) => ShowPage("Apps"), "FluentPrimaryButton"));
        actions.Children.Add(MakeButton("Processes & DLLs", (_, _) => ShowPage("Processes")));
        actions.Children.Add(MakeButton("DNS Matrix", (_, _) => ShowPage("Network", initialTab: 0)));
        actions.Children.Add(MakeButton("Flush DNS", (_, _) => SetStatus(DiagnosticsEngine.FlushDnsNative())));
        actions.Children.Add(MakeButton("TCP Sockets", (_, _) => ShowPage("Network", initialTab: 1)));
        actions.Children.Add(MakeButton("Temp Purge", (_, _) => ShowPage("Storage", initialTab: 4)));
        actions.Children.Add(MakeButton("Service Control", (_, _) => ShowPage("Services", initialTab: 0)));
        actions.Children.Add(MakeButton("Authenticode", (_, _) => ShowPage("Security", initialTab: 1)));
        actions.Children.Add(MakeButton("Event Forensics", (_, _) => ShowPage("Events", initialTab: 0)));
        actions.Children.Add(MakeButton("Crash Dumps", (_, _) => ShowPage("Events", initialTab: 2)));
        actions.Children.Add(MakeButton("Battery & Thermals", (_, _) => ShowPage("PowerTools", initialTab: 0)));
        actions.Children.Add(MakeButton("Benchmark", (_, _) => ShowPage("Performance", initialTab: 3)));
        actions.Children.Add(MakeButton("ETW Capture", (_, _) => ShowPage("PowerTools", initialTab: 1)));

        // Collapsible Real-Time Telemetry History Charts (1m / 5m / 30m)
        var chartToggleBtn = MakeButton(_showCharts ? "Hide Charts" : "History Charts", (_, _) => { });
        var winCombo = new ComboBox { Width = 74, Margin = new Thickness(0, 0, 6, 5) };
        winCombo.Items.Add("1m");
        winCombo.Items.Add("5m");
        winCombo.Items.Add("30m");
        winCombo.SelectedIndex = _historyWindow.TotalMinutes >= 30 ? 2 : _historyWindow.TotalMinutes >= 5 ? 1 : 0;
        actions.Children.Add(chartToggleBtn);
        actions.Children.Add(winCombo);
        root.Children.Add(actions);

        var chartStrip = new Grid { Margin = new Thickness(0, 0, 0, 8), Visibility = _showCharts ? Visibility.Visible : Visibility.Collapsed };
        for (var k = 0; k < 5; k++)
        {
            if (k > 0) chartStrip.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
            chartStrip.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        }

        static (Border Card, TextBlock Stats, System.Windows.Shapes.Polyline Line, Canvas Canvas) MakeSparkCard(string title, Color color)
        {
            var sp = new StackPanel();
            var hdr = new Grid { Margin = new Thickness(0, 0, 0, 3) };
            hdr.Children.Add(new TextBlock { Text = title, FontSize = 9.2, FontWeight = FontWeights.SemiBold, Foreground = new SolidColorBrush(ColLabel) });
            var stats = new TextBlock { Text = "Waiting...", FontSize = 9.2, FontFamily = MonoFont, Foreground = new SolidColorBrush(ColValue), HorizontalAlignment = HorizontalAlignment.Right };
            hdr.Children.Add(stats);
            sp.Children.Add(hdr);
            var canvas = new Canvas { Height = 28, ClipToBounds = true, Background = new SolidColorBrush(ColRecessed) };
            var line = new System.Windows.Shapes.Polyline { Stroke = new SolidColorBrush(color), StrokeThickness = 1.4 };
            canvas.Children.Add(line);
            sp.Children.Add(canvas);
            var card = new Border
            {
                Background = new SolidColorBrush(Color.FromRgb(18, 22, 29)),
                BorderBrush = new SolidColorBrush(ColRule),
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(2),
                Padding = new Thickness(8, 5, 8, 5),
                Child = sp
            };
            return (card, stats, line, canvas);
        }

        var spCpu = MakeSparkCard("CPU %", ColNominal);
        var spRam = MakeSparkCard("RAM / COMMIT", ColSteel);
        var spGpu = MakeSparkCard("GPU %", Color.FromRgb(147, 130, 240));
        var spDisk = MakeSparkCard("DISK KB/s", ColWarn);
        var spNet = MakeSparkCard("NET RX+TX KB/s", Color.FromRgb(64, 196, 196));
        Grid.SetColumn(spCpu.Card, 0); chartStrip.Children.Add(spCpu.Card);
        Grid.SetColumn(spRam.Card, 2); chartStrip.Children.Add(spRam.Card);
        Grid.SetColumn(spGpu.Card, 4); chartStrip.Children.Add(spGpu.Card);
        Grid.SetColumn(spDisk.Card, 6); chartStrip.Children.Add(spDisk.Card);
        Grid.SetColumn(spNet.Card, 8); chartStrip.Children.Add(spNet.Card);
        Grid.SetRow(chartStrip, 1);
        root.Children.Add(chartStrip);

        void RenderSpark((Border Card, TextBlock Stats, System.Windows.Shapes.Polyline Line, Canvas Canvas) ui, TelemetrySeriesStats st, string unit, double? fixedMax = 100)
        {
            if (!st.HasData || st.Values.Length == 0)
            {
                ui.Stats.Text = "N/A";
                ui.Stats.Foreground = new SolidColorBrush(ColLabel);
                ui.Line.Points = new PointCollection();
                return;
            }
            ui.Stats.Foreground = new SolidColorBrush(ColValue);
            ui.Stats.Text = $"{st.Current:0.#}{unit} · Avg {st.Average:0.#}";
            double w = ui.Canvas.ActualWidth > 10 ? ui.Canvas.ActualWidth : 180;
            double h = ui.Canvas.ActualHeight > 6 ? ui.Canvas.ActualHeight - 4 : 24;
            double maxVal = fixedMax ?? Math.Max(1.0, st.Peak ?? 1.0);
            var pts = new PointCollection(st.Values.Length);
            for (var i = 0; i < st.Values.Length; i++)
            {
                double x = st.Values.Length == 1 ? w : (double)i / (st.Values.Length - 1) * w;
                double norm = Math.Clamp(st.Values[i] / maxVal, 0, 1);
                double y = (h - norm * h) + 2;
                pts.Add(new Point(x, y));
            }
            ui.Line.Points = pts;
        }

        void RedrawCharts()
        {
            if (_pageGen != gen || !_showCharts) return;
            RenderSpark(spCpu, _history.GetSeriesStats(_historyWindow, s => s.CpuPercent), "%", 100);
            RenderSpark(spRam, _history.GetSeriesStats(_historyWindow, s => s.RamPercent), "%", 100);
            RenderSpark(spGpu, _history.GetSeriesStats(_historyWindow, s => s.GpuPercent), "%", 100);
            RenderSpark(spDisk, _history.GetSeriesStats(_historyWindow, s => s.DiskIoKbs), "", null);
            RenderSpark(spNet, _history.GetSeriesStats(_historyWindow, s => s.NetRxKbs + s.NetTxKbs), "", null);
        }

        chartToggleBtn.Click += (_, _) =>
        {
            _showCharts = !_showCharts;
            chartStrip.Visibility = _showCharts ? Visibility.Visible : Visibility.Collapsed;
            chartToggleBtn.Content = _showCharts ? "Hide Charts" : "History Charts";
            if (_showCharts) RedrawCharts();
        };
        winCombo.SelectionChanged += (_, _) =>
        {
            _historyWindow = winCombo.SelectedIndex switch
            {
                1 => TimeSpan.FromMinutes(5),
                2 => TimeSpan.FromMinutes(30),
                _ => TimeSpan.FromMinutes(1)
            };
            RedrawCharts();
        };
        _historyRedrawCallback = RedrawCharts;

        // Full-Height 3-Column Enterprise Telemetry Matrix (NO cramped bottom box!)
        var cols = new Grid();
        cols.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        cols.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
        cols.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        cols.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
        cols.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

        var fast = DiagnosticsEngine.CaptureFastSnapshot();
        var up = TimeSpan.FromMilliseconds(NativeMethods.GetTickCount64());

        // Helper for slightly taller crisp rows with zero truncation
        static TextBlock AddRow(StackPanel p, string label, string value, Color? color = null, double lw = 104)
        {
            var tb = AddKv(p, label, value, color, labelWidth: lw);
            if (tb.Parent is Grid g) g.Margin = new Thickness(0, 2.3, 0, 2.3);
            return tb;
        }

        // COLUMN 1: OS & Kernel, Platform & SMBIOS, Processor & Cache, Memory & Executive Pools
        var c1 = new StackPanel();
        c1.Children.Add(MakeSectionHeader("OS & KERNEL ENVIRONMENT"));
        AddRow(c1, "OS Edition", fast.OsEdition);
        AddRow(c1, "Edition / Inst", $"{(string.IsNullOrEmpty(fast.EditionId) ? "N/A" : fast.EditionId)}  ·  Installed {(string.IsNullOrEmpty(fast.InstallDateText) ? "N/A" : fast.InstallDateText)}");
        AddRow(c1, "Version / Build", $"{fast.OsVersionBuild}");
        AddRow(c1, "Arch / Firmware", $"{fast.Architecture}  ·  {fast.FirmwareType}");
        AddRow(c1, "Security Context", fast.Privilege, DiagnosticsEngine.IsElevated() ? ColNominal : ColWarn);
        AddRow(c1, "Host / User", fast.HostUser);
        var vHv = AddRow(c1, "Hypervisor", fast.HypervisorPresent ? "Active (VBS / Hyper-V Root)" : "Not Reported", ColSteel);

        c1.Children.Add(MakeSectionHeader("PLATFORM & SMBIOS FIRMWARE", compact: true));
        var vMobo = AddRow(c1, "Baseboard", fast.Mainboard);
        var vModel = AddRow(c1, "System Model", string.IsNullOrEmpty(fast.SystemModel) ? "Querying..." : fast.SystemModel);
        var vSerial = AddRow(c1, "SMBIOS Serial", string.IsNullOrEmpty(fast.BoardSerial) ? "Querying..." : fast.BoardSerial);
        AddRow(c1, "BIOS Firmware", fast.BiosVersion);
        var vUuid = AddRow(c1, "SMBIOS UUID", string.IsNullOrEmpty(fast.SystemUuid) ? "Querying..." : fast.SystemUuid);
        var vUptime = AddRow(c1, "System Uptime", $"{up.Days:00}d {up.Hours:00}h {up.Minutes:00}m {up.Seconds:00}s  (Boot {fast.BootTimeText})", ColNominal);

        c1.Children.Add(MakeSectionHeader("PROCESSOR & CACHE HIERARCHY", compact: true));
        AddRow(c1, "CPU Package", fast.CpuModel);
        AddRow(c1, "Stepping / ID", string.IsNullOrEmpty(fast.CpuIdentifier) ? "N/A" : fast.CpuIdentifier);
        var vTopo = AddRow(c1, "Topology / VT", fast.CpuTopology);
        var vClock = AddRow(c1, "Live / Base Clk", fast.CpuClock);
        var vPerfPct = AddRow(c1, "P-Perf / Cores", $"{(string.IsNullOrEmpty(fast.CpuPerfPercent) ? "Sampling..." : fast.CpuPerfPercent)}  ·  {Environment.ProcessorCount} Logical CPUs");
        var vCache = AddRow(c1, "Cache L1-L3", string.IsNullOrEmpty(fast.CpuCache) ? "Querying..." : fast.CpuCache);

        c1.Children.Add(MakeSectionHeader("MEMORY & EXECUTIVE POOL ALLOCATION", compact: true));
        var vPhysRam = AddRow(c1, "Physical DRAM", $"{fast.RamInstalledGb:0.0} GB Installed  /  {fast.RamVisibleGb:0.0} GB Usable");
        var vRamUse = AddRow(c1, "Active Usage", $"{fast.RamUsedGb:0.0} GB Used  ·  {fast.RamFreeGb:0.0} GB Free  ({fast.RamPercent:0.0}%)");
        var vCommit = AddRow(c1, "Commit / Limit", fast.CommitCharge);
        var vCommitPk = AddRow(c1, "Commit Peak", fast.CommitPeak);
        var vDimm = AddRow(c1, "DIMM / Type", string.IsNullOrEmpty(fast.DimmSlots) ? "Querying..." : fast.DimmSlots);
        var vPool = AddRow(c1, "Kernel Pools", $"Paged {fast.KernelPoolPaged}  |  Non-Paged {fast.KernelPoolNonPaged}");
        var vSysCache = AddRow(c1, "Kernel / Cache", $"Total {fast.KernelTotal}  |  SysCache {fast.SystemCache}");
        var vPaging = AddRow(c1, "Paging I/O", "Faults: --/s  |  Pages: --/s");
        var vPgReads = AddRow(c1, "Reads / CFlt", "Reads: --/s  |  CacheFaults: --/s");
        var vPagefile = AddRow(c1, "Pagefile", "Querying...");
        var vPfPeak = AddRow(c1, "Pagefile Peak", "Querying...");

        // COLUMN 2: Graphics & WDDM, Storage & I/O, Network & L2/L3, Ring-0 Executive & SCM
        var c2 = new StackPanel();
        c2.Children.Add(MakeSectionHeader("GRAPHICS & WDDM SUBSYSTEM"));
        var vGpu = AddRow(c2, "Primary GPU", string.IsNullOrEmpty(fast.PrimaryGpu) ? "Detecting..." : fast.PrimaryGpu, lw: 98);
        var vGpuSec = AddRow(c2, "Secondary GPU", string.IsNullOrEmpty(fast.SecondaryGpu) ? "Detecting..." : fast.SecondaryGpu, lw: 98);
        var vGpuVram = AddRow(c2, "VRAM Allocation", "Querying NVML...", ColNominal, lw: 98);
        var vGpuTherm = AddRow(c2, "Therm / Power", "Querying NVML...", lw: 98);
        var vGpuClk = AddRow(c2, "Clocks / P-State", "Querying NVML...", lw: 98);
        var vDisp = AddRow(c2, "Scanout / Hz", string.IsNullOrEmpty(fast.Display) ? "Detecting..." : fast.Display, lw: 98);
        var vGpuDrv = AddRow(c2, "WDDM Driver", string.IsNullOrEmpty(fast.GpuDriver) ? "Detecting..." : fast.GpuDriver, lw: 98);
        AddRow(c2, "HAGS / Mode", $"HAGS: {fast.Hags}  |  Game Mode: {fast.GameMode}", lw: 98);

        c2.Children.Add(MakeSectionHeader("STORAGE & BLOCK I/O SUBSYSTEM", compact: true));
        var vPhysDisks = AddRow(c2, "Physical Bus", fast.PhysicalDiskCount > 0 ? $"{fast.PhysicalDiskCount} Drives  ({fast.PhysicalDiskTotalGb:0.0} GB Total)" : "Counting...", lw: 98);
        var vDiskHealth = AddRow(c2, "Disk Health", "Querying Storage API...", ColNominal, lw: 98);
        var vVolC = AddRow(c2, "Volume C:", $"{fast.VolCUsedGb:0.0} / {fast.VolCTotalGb:0.0} GB  ({fast.VolCFreeGb:0.0} GB Free)", lw: 98);
        var vOtherVols = AddRow(c2, "Other Volumes", fast.OtherVolumesSummary, lw: 98);
        var vDiskIo = AddRow(c2, "Throughput", "Sampling...", lw: 98);
        var vDiskIops = AddRow(c2, "IOPS / Active", "Sampling...", lw: 98);

        c2.Children.Add(MakeSectionHeader("NETWORK STACK & L2/L3 ROUTING", compact: true));
        AddRow(c2, "Primary NIC", fast.NetAdapter, lw: 98);
        AddRow(c2, "IfIdx / MTU", $"IfIdx {fast.NetIfIndex}  |  MTU {fast.NetMtu}  |  {fast.NetDhcp}", lw: 98);
        AddRow(c2, "MAC Address", fast.NetMac, lw: 98);
        AddRow(c2, "IPv4 / Gateway", fast.NetIpGw, lw: 98);
        AddRow(c2, "Primary DNS", fast.NetPrimaryDns, ColNominal, lw: 98);
        AddRow(c2, "Secondary DNS", string.IsNullOrEmpty(fast.NetSecondaryDns) ? "None configured" : fast.NetSecondaryDns, lw: 98);
        AddRow(c2, "Suffix / IPv6", $"{(string.IsNullOrEmpty(fast.NetDnsSuffix) ? "(none)" : fast.NetDnsSuffix)}  |  {fast.NetIpv6Summary}", lw: 98);
        var vNetRate = AddRow(c2, "RX / TX Rate", "RX: 0.0 KB/s  |  TX: 0.0 KB/s", ColNominal, lw: 98);
        var vLinkPing = AddRow(c2, "Link / RTT", $"{fast.NetSpeed}  |  Measuring ICMP...", lw: 98);

        c2.Children.Add(MakeSectionHeader("RING-0 EXECUTIVE, SOCKETS & SCM", compact: true));
        var vKops = AddRow(c2, "Dispatcher", "Sampling...", lw: 98);
        var vInts = AddRow(c2, "HW Int / Queue", "Int: --/s  |  Queue: --", lw: 98);
        var vDpc = AddRow(c2, "DPC / Priv %", "DPC: --%  |  Privileged: --%", lw: 98);
        var vTcp = AddRow(c2, "L4 Endpoints", "Counting TCP/UDP...", lw: 98);
        var vTcpWait = AddRow(c2, "TCP Churn", "Counting...", lw: 98);
        var vSvcs = AddRow(c2, "SCM Services", "Counting...", ColNominal, lw: 98);
        var vAppsIdx = AddRow(c2, "App Matrix", _appsCache.Count > 0 ? $"{_appsCache.Count} Indexed  ({_appsCache.Count(a => a.IsRunning)} Running)" : "Indexing in background...", ColSteel, lw: 98);

        // COLUMN 3: Live Gauges, Clickable Top Consumers, Power/Battery/Thermal, Security & Servicing
        var c3 = new StackPanel();
        c3.Children.Add(MakeSectionHeader("RESOURCE UTILIZATION & OBJECT COUNTS"));
        var gCpu = AddGaugeRow(c3, "CPU Load", _lastCpuPercent, $"{_lastCpuPercent:0}% ({fast.ProcessCount} Procs)");
        var gRam = AddGaugeRow(c3, "RAM Commit", fast.RamPercent, $"{fast.RamPercent:0}% ({fast.RamUsedGb:0.0}G Used)");
        var gDisk = AddGaugeRow(c3, "Volume C:", fast.VolCPercent, $"{fast.VolCPercent:0}% ({fast.VolCFreeGb:0.0}G Free)");
        var gGpu = AddGaugeRow(c3, "GPU Load", 0, "Polling NVML...");
        var vThreads = AddRow(c3, "Threads", $"{fast.ThreadCount:N0} Active Kernel/User Threads", lw: 96);
        var vHandles = AddRow(c3, "Handles", $"{fast.HandleCount:N0} Open Executive Handles", lw: 96);
        var vProcs = AddRow(c3, "Processes", $"{fast.ProcessCount:N0} Running Images", lw: 96);

        // Clickable Top 5 CPU & RAM Consumers
        void InspectConsumer(TopProcEntry? entry)
        {
            if (entry is null || entry.Pid <= 4) { ShowPage("Processes"); return; }
            SetStatus($"Inspecting {entry.Name} (PID {entry.Pid})...");
            _ = Task.Run(() =>
            {
                var path = DiagnosticsEngine.TryGetProcessPathFast(entry.Pid);
                var (mods, summary, err) = DiagnosticsEngine.GetProcessModules(entry.Pid);
                var lines = new System.Text.StringBuilder();
                lines.AppendLine($"Process : {entry.Name}  (PID {entry.Pid})");
                lines.AppendLine($"Metric  : {entry.MetricText}");
                lines.AppendLine($"Path    : {(string.IsNullOrEmpty(path) ? "Protected / inaccessible" : path)}");
                lines.AppendLine($"Modules : {summary}");
                if (!string.IsNullOrEmpty(err)) lines.AppendLine($"Note    : {err}");
                lines.AppendLine();
                lines.AppendLine("=== LOADED MODULES (SAMPLE) ===");
                foreach (var m in mods.Take(40))
                    lines.AppendLine($"  {m.Name,-30} {m.SizeKb,7} KB  {m.Version,-16}  {m.Path}");
                Dispatcher.Invoke(() => ShowDetailDialog($"Process Inspector — {entry.Name} (PID {entry.Pid})", lines.ToString()));
            });
        }

        c3.Children.Add(MakeSectionHeader("TOP 5 CPU CONSUMERS (CLICK TO INSPECT)", compact: true));
        var cpuRowRefs = new TopProcEntry?[5];
        var topCpuSlots = Enumerable.Range(1, 5).Select(i =>
        {
            var tb = AddTopProcSlot(c3, i);
            tb.Cursor = Cursors.Hand;
            tb.ToolTip = "Click to inspect loaded modules & executable path";
            if (tb.Parent is Grid g) g.Margin = new Thickness(0, 1.8, 0, 1.8);
            var idx = i - 1;
            tb.MouseLeftButtonUp += (_, _) => InspectConsumer(cpuRowRefs[idx]);
            return tb;
        }).ToArray();

        c3.Children.Add(MakeSectionHeader("TOP 5 MEMORY CONSUMERS (CLICK TO INSPECT)", compact: true));
        var ramRowRefs = new TopProcEntry?[5];
        var topRamSlots = Enumerable.Range(1, 5).Select(i =>
        {
            var tb = AddTopProcSlot(c3, i);
            tb.Cursor = Cursors.Hand;
            tb.ToolTip = "Click to inspect loaded modules & executable path";
            if (tb.Parent is Grid g) g.Margin = new Thickness(0, 1.8, 0, 1.8);
            var idx = i - 1;
            tb.MouseLeftButtonUp += (_, _) => InspectConsumer(ramRowRefs[idx]);
            return tb;
        }).ToArray();

        c3.Children.Add(MakeSectionHeader("POWER, BATTERY & ACPI THERMALS", compact: true));
        AddRow(c3, "Power Scheme", fast.ActivePowerScheme.Split('(')[0].Trim(), ColNominal, lw: 96);
        var vBatState = AddRow(c3, "AC / Charge", fast.PowerSummary, ColNominal, lw: 96);
        var vBatHealth = AddRow(c3, "Battery Health", "Sampling...", lw: 96);
        var vBatCap = AddRow(c3, "Design / Full", "Sampling...", lw: 96);
        var vBatVolt = AddRow(c3, "Volt / Rate", "Sampling...", lw: 96);
        var vThermal = AddRow(c3, "ACPI Thermals", "Sampling...", lw: 96);

        c3.Children.Add(MakeSectionHeader("SECURITY POSTURE & SERVICING", compact: true));
        var vSb = AddRow(c3, "Secure Boot", fast.SecureBoot, fast.SecureBoot is "ON" or "ENABLED" ? ColNominal : ColWarn, lw: 96);
        var vVbs = AddRow(c3, "VBS / HVCI", "Querying DeviceGuard...", ColSteel, lw: 96);
        var vTpm = AddRow(c3, "TPM 2.0", "Querying Win32_Tpm...", lw: 96);
        var vFw = AddRow(c3, "Firewall", "Querying HNetCfg...", lw: 96);
        var vDef = AddRow(c3, "Defender EDR", "Checking...", lw: 96);
        var vTamper = AddRow(c3, "Tamper Protect", "Checking...", lw: 96);
        var vQfe = AddRow(c3, "Servicing KBs", "Querying CBS / QFE...", lw: 96);
        AddRow(c3, "Kernel Image", "PID 4 (ntoskrnl.exe)", lw: 96);

        var card1 = MakeCard(c1, new Thickness(12, 10, 12, 10)); cols.Children.Add(card1);
        var card2 = MakeCard(c2, new Thickness(12, 10, 12, 10)); Grid.SetColumn(card2, 2); cols.Children.Add(card2);
        var card3 = MakeCard(c3, new Thickness(12, 10, 12, 10)); Grid.SetColumn(card3, 4); cols.Children.Add(card3);

        var scroll = new ScrollViewer
        {
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
            Content = cols
        };
        Grid.SetRow(scroll, 2);
        root.Children.Add(scroll);

        string pingResult = "";

        void RefreshDashboardTelemetry(bool forceWmi, bool includeHardwareExtras)
        {
            _ = Task.Run(async () =>
            {
                var ping = await DiagnosticsEngine.MeasurePingAsync("1.1.1.1");
                pingResult = ping;
                Dispatcher.Invoke(() =>
                {
                    if (_pageGen != gen) return;
                    SetKv(vLinkPing, $"{fast.NetSpeed}  |  RTT: {ping}");
                });
            });

            _ = Task.Run(() =>
            {
                var (topCpu, topRam) = _engine.SampleTopConsumers();
                _lastTopCpu = topCpu;
                _lastTopRam = topRam;
                var fNow = DiagnosticsEngine.CaptureFastSnapshot();
                var cpuVal = _lastCpuPercent;
                Dispatcher.Invoke(() =>
                {
                    if (_pageGen != gen) return;
                    var u = TimeSpan.FromMilliseconds(NativeMethods.GetTickCount64());
                    SetKv(vUptime, $"{u.Days:00}d {u.Hours:00}h {u.Minutes:00}m {u.Seconds:00}s  (Boot {fNow.BootTimeText})", ColNominal);
                    SetGauge(gCpu.Bar, gCpu.Value, cpuVal, $"{cpuVal:0}% ({fNow.ProcessCount} Procs)");
                    SetGauge(gRam.Bar, gRam.Value, fNow.RamPercent, $"{fNow.RamPercent:0}% ({fNow.RamUsedGb:0.0}G Used)");
                    SetGauge(gDisk.Bar, gDisk.Value, fNow.VolCPercent, $"{fNow.VolCPercent:0}% ({fNow.VolCFreeGb:0.0}G Free)");
                    SetKv(vThreads, $"{fNow.ThreadCount:N0} Active Kernel/User Threads");
                    SetKv(vHandles, $"{fNow.HandleCount:N0} Open Executive Handles");
                    SetKv(vProcs, $"{fNow.ProcessCount:N0} Running Images");
                    SetKv(vRamUse, $"{fNow.RamUsedGb:0.0} GB Used  ·  {fNow.RamFreeGb:0.0} GB Free  ({fNow.RamPercent:0.0}%)");
                    SetKv(vVolC, $"{fNow.VolCUsedGb:0.0} / {fNow.VolCTotalGb:0.0} GB  ({fNow.VolCFreeGb:0.0} GB Free)");
                    SetKv(vAppsIdx, _appsCache.Count > 0 ? $"{_appsCache.Count} Indexed  ({_appsCache.Count(a => a.IsRunning)} Running)" : "Indexing in background...", ColSteel);

                    for (int i = 0; i < 5; i++)
                    {
                        cpuRowRefs[i] = i < topCpu.Count ? topCpu[i] : null;
                        topCpuSlots[i].Text = i < topCpu.Count
                            ? $"{topCpu[i].Name} ({topCpu[i].Pid})  —  {topCpu[i].MetricText}"
                            : "—";
                        ramRowRefs[i] = i < topRam.Count ? topRam[i] : null;
                        topRamSlots[i].Text = i < topRam.Count
                            ? $"{topRam[i].Name} ({topRam[i].Pid})  —  {topRam[i].MetricText}"
                            : "—";
                    }
                });
            });

            if (includeHardwareExtras)
            {
                _ = Task.Run(() =>
                {
                    if (forceWmi || _appsCache.Count == 0) _appsCache = AppDiscovery.DiscoverApps();
                    else AppDiscovery.RefreshRunningState(_appsCache);
                    var pds = DiagnosticsEngine.GetPhysicalDiskHealth(forceWmi);
                    var bat = DiagnosticsEngine.GetBatteryAndThermal();
                    var diskHealthSummary = pds.Count > 0
                        ? string.Join("  |  ", pds.Take(2).Select(d => $"{d.BusType}/{d.MediaType}: {d.HealthStatus}"))
                        : "Storage API unavailable";
                    Dispatcher.Invoke(() =>
                    {
                        if (_pageGen != gen) return;
                        SetKv(vAppsIdx, $"{_appsCache.Count} Indexed  ({_appsCache.Count(a => a.IsRunning)} Running)", ColSteel);
                        SetKv(vDiskHealth, diskHealthSummary, pds.Count > 0 && pds.All(d => d.HealthStatus == "Healthy") ? ColNominal : ColWarn);
                        if (bat.HasBattery)
                        {
                            SetKv(vBatState, $"{bat.AcState}  ·  {(bat.ChargePercent >= 0 ? $"{bat.ChargePercent}%" : "N/A")}  ({bat.PowerMode})", ColNominal);
                            SetKv(vBatHealth, $"Health {bat.HealthPercent:0.0}%  ·  Wear {bat.WearPercent:0.0}%", bat.HealthPercent >= 80 ? ColNominal : ColWarn);
                            SetKv(vBatCap, $"{bat.DesignCapacityMwh:0} mWh Design  /  {bat.FullCapacityMwh:0} mWh Full");
                            SetKv(vBatVolt, $"{bat.VoltageV:0.00} V  ·  Rate {bat.ChargeRateW:0.00} W");
                        }
                        else
                        {
                            SetKv(vBatState, $"{bat.AcState}  ·  Desktop / No Battery", ColLabel);
                            SetKv(vBatHealth, "N/A (AC-powered host)");
                            SetKv(vBatCap, "N/A");
                            SetKv(vBatVolt, "N/A");
                        }
                        if (bat.ThermalZones.Count > 0)
                        {
                            var peak = bat.ThermalZones.OrderByDescending(z => z.Celsius).First();
                            _lastTempC = peak.Celsius;
                            SetKv(vThermal, $"{peak.Celsius:0.0} °C  ({bat.ThermalZones.Count} ACPI zone{(bat.ThermalZones.Count == 1 ? "" : "s")})");
                        }
                        else
                        {
                            _lastTempC = null;
                            SetKv(vThermal, "Not exposed by firmware", ColLabel);
                        }
                    });
                });
            }

            _ = Task.Run(async () =>
            {
                var snapTask = DiagnosticsEngine.CaptureExtendedSnapshotAsync(forceWmi);
                var nvTask = DiagnosticsEngine.GetUnifiedGpuMetricsAsync();
                await Task.WhenAll(snapTask, nvTask);
                var snap = snapTask.Result;
                var nv = nvTask.Result;
                _lastGpu = nv;

                Dispatcher.Invoke(() =>
                {
                    if (_pageGen != gen) return;
                    SetKv(vHv, snap.HypervisorPresent ? "Active (VBS / Hyper-V Root)" : "Bare Metal / Not Reported", ColSteel);
                    SetKv(vMobo, snap.Mainboard);
                    SetKv(vModel, string.IsNullOrEmpty(snap.SystemModel) ? "N/A" : snap.SystemModel);
                    SetKv(vSerial, snap.BoardSerial);
                    SetKv(vUuid, snap.SystemUuid);
                    SetKv(vTopo, snap.CpuTopology);
                    SetKv(vClock, snap.CpuClock);
                    SetKv(vPerfPct, $"{(string.IsNullOrEmpty(snap.CpuPerfPercent) ? "N/A" : snap.CpuPerfPercent)}  ·  {Environment.ProcessorCount} Logical CPUs");
                    SetKv(vCache, snap.CpuCache);
                    SetKv(vPhysRam, $"{snap.RamInstalledGb:0.0} GB Installed  /  {snap.RamVisibleGb:0.0} GB Usable");
                    SetKv(vCommit, snap.CommitCharge);
                    SetKv(vCommitPk, snap.CommitPeak);
                    SetKv(vDimm, snap.DimmSlots);
                    SetKv(vPool, $"Paged {snap.KernelPoolPaged}  |  Non-Paged {snap.KernelPoolNonPaged}");
                    SetKv(vSysCache, $"Total {snap.KernelTotal}  |  SysCache {snap.SystemCache}");
                    SetKv(vPaging, $"Faults: {snap.PageFaultsPerSec}  |  Pages: {snap.PagesPerSec}");
                    SetKv(vPgReads, $"Reads: {snap.PageReadsPerSec}  |  CacheFaults: {snap.CacheFaultsPerSec}");
                    SetKv(vPagefile, snap.Pagefile);
                    SetKv(vPfPeak, snap.PagefilePeak);

                    var originTag = nv.Origin switch
                    {
                        MetricOrigin.Measured => "[Measured]",
                        MetricOrigin.Estimated => "[WDDM]",
                        _ => "[N/A]"
                    };
                    SetKv(vGpu, snap.PrimaryGpu);
                    SetKv(vGpuSec, snap.SecondaryGpu);
                    SetKv(vGpuVram, nv.VramTotal != "N/A" ? $"{nv.VramUsed} / {nv.VramTotal}  {originTag}" : $"Driver {snap.GpuDriver}  {originTag}", nv.Origin == MetricOrigin.Measured ? ColNominal : ColLabel);
                    SetKv(vGpuTherm, nv.Temp != "N/A" || nv.Power != "N/A" ? $"{nv.Temp}  ·  {nv.Power}" : "Unavailable on adapter", nv.Temp != "N/A" ? ColValue : ColLabel);
                    SetKv(vGpuClk, nv.CoreClock != "N/A" ? $"C:{nv.CoreClock}  |  M:{nv.MemClock}  ·  {nv.PState}" : $"{nv.Vendor} sensor telemetry unavailable", nv.CoreClock != "N/A" ? ColValue : ColLabel);
                    SetKv(vDisp, snap.Display);
                    SetKv(vGpuDrv, snap.GpuDriver);
                    if (nv.LoadPercentValue is { } gpuPct)
                        SetGauge(gGpu.Bar, gGpu.Value, gpuPct, $"{gpuPct:0}% ({nv.Vendor} {originTag})");
                    else
                        SetGauge(gGpu.Bar, gGpu.Value, 0, $"N/A ({nv.Vendor})");

                    static double ParseKbs(string raw)
                    {
                        var token = raw.Replace("KB/s", "", StringComparison.OrdinalIgnoreCase).Replace("MB/s", "", StringComparison.OrdinalIgnoreCase).Trim();
                        if (!double.TryParse(token, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var val)) return 0;
                        return raw.Contains("MB/s", StringComparison.OrdinalIgnoreCase) ? val * 1024.0 : val;
                    }
                    _lastNetRxKbs = ParseKbs(snap.NetRxKbs);
                    _lastNetTxKbs = ParseKbs(snap.NetTxKbs);
                    var ioParts = snap.DiskIo.Split('|');
                    _lastDiskIoKbs = ioParts.Sum(p => ParseKbs(p.Replace("R:", "").Replace("W:", "").Trim()));
                    if (double.TryParse(snap.DiskBusyPercent.Replace("%", "").Trim(), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var db))
                        _lastDiskBusyPercent = db;

                    SetKv(vPhysDisks, $"{snap.PhysicalDiskCount} Drives  ({snap.PhysicalDiskTotalGb:0.0} GB Total)");
                    SetKv(vOtherVols, snap.OtherVolumesSummary);
                    SetKv(vDiskIo, snap.DiskIo);
                    SetKv(vDiskIops, snap.DiskIopsQueue);
                    SetKv(vNetRate, $"RX: {snap.NetRxKbs}  |  TX: {snap.NetTxKbs}", ColNominal);
                    SetKv(vKops, snap.KernelOps);
                    SetKv(vInts, $"Int: {snap.InterruptsPerSec}  |  Queue: {snap.ProcQueueLength}");
                    SetKv(vDpc, $"DPC: {snap.DpcPercent}  |  Privileged: {snap.PrivPercent}");
                    SetKv(vTcp, snap.TcpSummary);
                    SetKv(vTcpWait, snap.TcpWaitSummary);
                    SetKv(vSvcs, snap.ServicesSummary, ColNominal);

                    SetKv(vSb, snap.SecureBoot, snap.SecureBoot is "ON" or "ENABLED" ? ColNominal : ColWarn);
                    SetKv(vVbs, snap.VbsHvci, ColSteel);
                    SetKv(vTpm, snap.TpmSummary);
                    SetKv(vFw, snap.FirewallSummary);
                    SetKv(vDef, snap.Defender);
                    SetKv(vTamper, snap.DefenderTamper, snap.DefenderTamper == "ON" ? ColNominal : ColWarn);
                    SetKv(vQfe, snap.HotfixSummary);
                    SetStatus(string.IsNullOrEmpty(pingResult)
                        ? "Telemetry synchronized via native Win32 / WMI / COM"
                        : $"Telemetry synchronized  ·  Ping {pingResult}");
                });
            });
        }

        SetStatus("Initializing full-resolution enterprise telemetry...");
        RefreshDashboardTelemetry(forceRefresh, includeHardwareExtras: true);
        _scheduler.Register("dashboard-extended", TimeSpan.FromSeconds(3), _ =>
        {
            if (_pageGen == gen && _autoRefreshEnabled)
                Dispatcher.BeginInvoke(() =>
                {
                    if (_pageGen == gen && _autoRefreshEnabled)
                        RefreshDashboardTelemetry(forceWmi: false, includeHardwareExtras: false);
                });
            return Task.CompletedTask;
        });
        _autoRefreshCallback = null;
        RedrawCharts();
        return root;
    }

    // =========================================================================
    // PAGE 2: APPLICATION INVENTORY
    // =========================================================================
    private UIElement BuildAppsPage(int gen, bool forceRefresh)
    {
        var dock = new DockPanel();
        var bar = new WrapPanel { Margin = new Thickness(0, 0, 0, 8) };
        var search = MakeSearchBox("Filter by application name or executable path...");
        var statusFilter = new ComboBox { Width = 128, Margin = new Thickness(0, 0, 6, 5) };
        statusFilter.Items.Add("All States");
        statusFilter.Items.Add("Running Only");
        statusFilter.Items.Add("Stopped Only");
        statusFilter.SelectedIndex = 0;

        var catFilter = new ComboBox { Width = 148, Margin = new Thickness(0, 0, 6, 5) };
        catFilter.Items.Add("All Categories");
        catFilter.Items.Add("Application");
        catFilter.Items.Add("Service");
        catFilter.Items.Add("Helper");
        catFilter.Items.Add("Updater");
        catFilter.Items.Add("SystemComponent");
        catFilter.SelectedIndex = 0;

        var showExcludedChk = new CheckBox
        {
            Content = "Show Excluded",
            IsChecked = false,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(4, 0, 8, 5),
            ToolTip = "Include filtered services, helpers, updaters & system components with exclusion reasons"
        };

        var countText = new TextBlock { VerticalAlignment = VerticalAlignment.Center, Foreground = new SolidColorBrush(ColLabel), FontFamily = MonoFont, FontSize = 11, Margin = new Thickness(6, 0, 0, 5) };
        var emptyOverlay = MakeEmptyOverlay("Enumerating application binaries...");
        var grid = MakeGrid(
            ("ID", "Id", 44),
            ("Application Name", "Name", 200),
            ("Category", "Category", 112),
            ("Source", "Source", 122),
            ("Process Image", "ProcessName", 130),
            ("State", "Status", 78),
            ("Exclusion Reason", "ExclusionReason", 170),
            ("Executable Path", "Path", 0));

        void ApplyFilter()
        {
            var q = search.Text.Trim();
            var mode = statusFilter.SelectedIndex;
            var cat = catFilter.SelectedItem?.ToString() ?? "All Categories";
            var filtered = _appsCache.Where(a =>
                (string.IsNullOrEmpty(q) || a.Name.Contains(q, StringComparison.OrdinalIgnoreCase) || a.Path.Contains(q, StringComparison.OrdinalIgnoreCase) || a.Source.Contains(q, StringComparison.OrdinalIgnoreCase)) &&
                (mode == 0 || (mode == 1 && a.IsRunning) || (mode == 2 && !a.IsRunning)) &&
                (cat == "All Categories" || a.Category.Equals(cat, StringComparison.OrdinalIgnoreCase))).ToList();
            grid.ItemsSource = filtered;
            var excludedCount = _appsCache.Count(a => a.IsExcluded);
            countText.Text = $"{filtered.Count} / {_appsCache.Count} indexed" + (excludedCount > 0 ? $" ({excludedCount} excluded)" : "");
            emptyOverlay.Text = filtered.Count == 0 ? "No applications match the active filter." : "";
            emptyOverlay.Visibility = filtered.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        }

        search.TextChanged += (_, _) => ApplyFilter();
        statusFilter.SelectionChanged += (_, _) => ApplyFilter();
        catFilter.SelectionChanged += (_, _) => ApplyFilter();

        void LaunchSelected()
        {
            if (grid.SelectedItem is not AppEntry app) { ShowInfo("Application Execution", "Select a binary row first."); return; }
            try
            {
                AppDiscovery.LaunchUserLevelApp(app.Path);
                SetStatus($"Dispatched standard-user execution via Explorer broker: {app.Name}");
            }
            catch (Exception ex) { ShowError("Execution Failed", ex.Message); }
        }

        void ScanAppsAsync()
        {
            var includeExcluded = showExcludedChk.IsChecked == true;
            emptyOverlay.Text = "Scanning Start Menu, Desktop, Registry & fixed volumes...";
            emptyOverlay.Visibility = Visibility.Visible;
            SetStatus("Indexing installed application binaries...");
            _ = Task.Run(() =>
            {
                var found = AppDiscovery.DiscoverAppsDetailed(new AppDiscoveryConfig { ShowExcluded = includeExcluded });
                Dispatcher.Invoke(() =>
                {
                    if (_pageGen != gen) return;
                    _appsCache = found;
                    ApplyFilter();
                    SetStatus($"Indexed {found.Count} binaries (excluded entries {(includeExcluded ? "shown" : "hidden")}).");
                });
            });
        }

        showExcludedChk.Checked += (_, _) => ScanAppsAsync();
        showExcludedChk.Unchecked += (_, _) => ScanAppsAsync();

        grid.MouseDoubleClick += (_, _) => LaunchSelected();
        AttachContextMenu(grid,
            ("Launch via Explorer Broker", o => { if (o is AppEntry a) { try { AppDiscovery.LaunchUserLevelApp(a.Path); SetStatus($"Dispatched: {a.Name}"); } catch (Exception ex) { ShowError("Execution Failed", ex.Message); } } }),
            ("Verify Authenticode Signature", o => { if (o is AppEntry a) VerifyFileAsync(a.Path, a.Name); }),
            ("Open Containing Directory", o => { if (o is AppEntry a) AppDiscovery.OpenInExplorer(a.Path); }),
            ("-", _ => { }),
            ("Copy Executable Path", o => { if (o is AppEntry a) { Clipboard.SetText(a.Path); SetStatus("Binary path copied."); } }));

        bar.Children.Add(search);
        bar.Children.Add(statusFilter);
        bar.Children.Add(catFilter);
        bar.Children.Add(showExcludedChk);
        bar.Children.Add(MakeButton("Launch Binary", (_, _) => LaunchSelected(), "FluentPrimaryButton"));
        bar.Children.Add(MakeButton("Open Directory", (_, _) =>
        {
            if (grid.SelectedItem is AppEntry a) AppDiscovery.OpenInExplorer(a.Path);
        }));
        bar.Children.Add(MakeButton("Verify Signature", (_, _) =>
        {
            if (grid.SelectedItem is AppEntry a) VerifyFileAsync(a.Path, a.Name);
        }));
        bar.Children.Add(MakeButton("Rescan Volumes", (_, _) => ScanAppsAsync()));
        bar.Children.Add(countText);

        var gridHost = new Grid();
        gridHost.Children.Add(grid);
        gridHost.Children.Add(emptyOverlay);

        DockPanel.SetDock(bar, Dock.Top);
        dock.Children.Add(bar);
        dock.Children.Add(MakeCard(gridHost, new Thickness(8)));

        if (_appsCache.Count == 0 || forceRefresh)
        {
            ScanAppsAsync();
        }
        else
        {
            _ = Task.Run(() =>
            {
                AppDiscovery.RefreshRunningState(_appsCache);
                Dispatcher.Invoke(() =>
                {
                    if (_pageGen != gen) return;
                    ApplyFilter();
                    SetStatus($"Displaying {_appsCache.Count} cached binaries.");
                });
            });
        }
        return dock;
    }

    // =========================================================================
    // PAGE 3: PROCESS & MODULE INSPECTOR
    // =========================================================================
    private UIElement BuildProcessesPage(int gen)
    {
        var root = new Grid();
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1.4, GridUnitType.Star) });
        root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(8) });
        root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

        var bar = new WrapPanel { Margin = new Thickness(0, 0, 0, 6) };
        var search = MakeSearchBox("Filter by image name, PID, or path...");
        var procEmpty = MakeEmptyOverlay("Enumerating active processes...");
        var procGrid = MakeGrid(
            ("PID", "Pid", 70),
            ("Win32 Image", "Name", 190),
            ("CPU %", "CpuPercent", 68),
            ("Working Set (MB)", "MemoryMb", 116),
            ("Private Commit (MB)", "PrivateMb", 122),
            ("Threads", "Threads", 68),
            ("Handles", "Handles", 72),
            ("Executable Image Path", "FilePath", 0));

        var modHeader = MakeSectionHeader("MAPPED PE MODULES / DLLs — SELECT A PROCESS ROW TO ENUMERATE");
        var modEmpty = MakeEmptyOverlay("Select any process row above to inspect mapped DLL modules.");
        var modGrid = MakeGrid(
            ("Module / DLL Image", "Name", 210),
            ("Mapped (KB)", "SizeKb", 90),
            ("File Version", "Version", 132),
            ("Absolute Module Path", "Path", 0));
        AttachContextMenu(procGrid,
            ("Verify Authenticode & SHA-256", o => { if (o is ProcessRow p) VerifyFileAsync(p.FilePath, p.Name); }),
            ("Open Image Directory", o => { if (o is ProcessRow p && !string.IsNullOrEmpty(p.FilePath)) AppDiscovery.OpenInExplorer(p.FilePath); }),
            ("-", _ => { }),
            ("Copy PID", o => { if (o is ProcessRow p) { Clipboard.SetText(p.Pid.ToString()); SetStatus($"Copied PID {p.Pid}"); } }),
            ("Copy Image Path", o => { if (o is ProcessRow p && !string.IsNullOrEmpty(p.FilePath)) { Clipboard.SetText(p.FilePath); SetStatus("Process path copied."); } }));
        AttachContextMenu(modGrid,
            ("Verify Module Signature", o => { if (o is ModuleRow m) VerifyFileAsync(m.Path, m.Name); }),
            ("Open Module Directory", o => { if (o is ModuleRow m && !string.IsNullOrEmpty(m.Path)) AppDiscovery.OpenInExplorer(m.Path); }),
            ("Copy Module Path", o => { if (o is ModuleRow m && !string.IsNullOrEmpty(m.Path)) { Clipboard.SetText(m.Path); SetStatus("Module path copied."); } }));

        int modGen = 0;

        void ApplyFilter()
        {
            var q = search.Text.Trim();
            var filtered = string.IsNullOrEmpty(q)
                ? _procsCache
                : _procsCache.Where(p => p.Name.Contains(q, StringComparison.OrdinalIgnoreCase) || p.Pid.ToString() == q || p.FilePath.Contains(q, StringComparison.OrdinalIgnoreCase)).ToList();
            procGrid.ItemsSource = filtered;
            procEmpty.Text = filtered.Count == 0 && _procsCache.Count > 0 ? "No processes match the active filter." : "";
            procEmpty.Visibility = filtered.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        }
        search.TextChanged += (_, _) => ApplyFilter();

        void LoadProcsAsync()
        {
            _ = Task.Run(() =>
            {
                var list = _engine.GetProcesses();
                Dispatcher.Invoke(() =>
                {
                    if (_pageGen != gen) return;
                    _procsCache = list;
                    ApplyFilter();
                    SetStatus($"Enumerated {list.Count} active processes. Select a row to inspect loaded modules.");
                });
            });
        }

        void InspectSelected()
        {
            if (procGrid.SelectedItem is not ProcessRow p) return;
            var myGen = Interlocked.Increment(ref modGen);
            ((TextBlock)modHeader.Child).Text = $"MODULES — ENUMERATING {p.Name} (PID {p.Pid})...";
            modEmpty.Text = "Enumerating mapped DLL modules...";
            modEmpty.Visibility = Visibility.Visible;
            modGrid.ItemsSource = null;

            var pid = p.Pid;
            _ = Task.Run(() =>
            {
                var (mods, summary, err) = DiagnosticsEngine.GetProcessModules(pid);
                Dispatcher.Invoke(() =>
                {
                    if (_pageGen != gen || modGen != myGen) return;
                    ((TextBlock)modHeader.Child).Text = err is null ? $"MODULES — {summary} ({mods.Count} LOADED)" : $"MODULES — {summary} ({err})";
                    modGrid.ItemsSource = mods;
                    modEmpty.Text = mods.Count == 0 ? (err ?? "No readable modules exposed for this process.") : "";
                    modEmpty.Visibility = mods.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
                });
            });
        }
        procGrid.SelectionChanged += (_, _) => InspectSelected();

        bar.Children.Add(search);
        bar.Children.Add(MakeButton("Refresh Table", (_, _) => LoadProcsAsync()));
        bar.Children.Add(MakeButton("Enumerate DLLs", (_, _) => InspectSelected(), "FluentPrimaryButton"));
        bar.Children.Add(MakeButton("Verify Signature", (_, _) =>
        {
            var path = (modGrid.SelectedItem as ModuleRow)?.Path ?? (procGrid.SelectedItem as ProcessRow)?.FilePath ?? "";
            VerifyFileAsync(path, string.IsNullOrEmpty(path) ? "Binary" : Path.GetFileName(path));
        }));
        bar.Children.Add(MakeButton("Open Directory", (_, _) =>
        {
            var path = (modGrid.SelectedItem as ModuleRow)?.Path ?? (procGrid.SelectedItem as ProcessRow)?.FilePath ?? "";
            if (!string.IsNullOrEmpty(path)) AppDiscovery.OpenInExplorer(path);
        }));
        bar.Children.Add(MakeButton("Terminate Process", (_, _) =>
        {
            if (procGrid.SelectedItem is not ProcessRow p) { ShowInfo("Process Termination", "Select a process row first."); return; }
            if (p.IsProtected) { ShowError("Protected System Process", $"'{p.Name}' (PID {p.Pid}) is protected from termination."); return; }
            if (MessageBox.Show(this, $"Terminate '{p.Name}' (PID {p.Pid})?\nUnsaved state in this process will be lost.", "Confirm Termination", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
            var (_, msg) = DiagnosticsEngine.TerminateProcessSafe(p.Pid, p.Name);
            SetStatus(msg);
            LoadProcsAsync();
        }, "FluentDangerButton"));

        var procHost = new Grid();
        procHost.Children.Add(procGrid);
        procHost.Children.Add(procEmpty);

        var modHost = new Grid();
        modHost.Children.Add(modGrid);
        modHost.Children.Add(modEmpty);

        root.Children.Add(bar);
        var procCard = MakeCard(procHost, new Thickness(8)); Grid.SetRow(procCard, 1); root.Children.Add(procCard);

        var modDock = new DockPanel();
        DockPanel.SetDock(modHeader, Dock.Top);
        modDock.Children.Add(modHeader);
        modDock.Children.Add(modHost);
        var modCard = MakeCard(modDock, new Thickness(8)); Grid.SetRow(modCard, 3); root.Children.Add(modCard);

        if (_procsCache.Count > 0) ApplyFilter();
        LoadProcsAsync();
        _autoRefreshCallback = LoadProcsAsync;
        return root;
    }

    // =========================================================================
    // PAGE 4: COMPUTE & KERNEL TELEMETRY
    // =========================================================================
    private UIElement BuildPerformancePage(int gen, bool forceRefresh, int initialTab = 0)
    {
        var tabs = new TabControl();

        // Tab 1: Memory Paging Pressure & Gaming Readiness
        var mgPanel = new StackPanel();
        var memGrid = new Grid { Margin = new Thickness(0, 0, 0, 10) };
        memGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        memGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
        memGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        var mLeft = new StackPanel(); mLeft.Children.Add(MakeSectionHeader("MEMORY PRESSURE, PAGING & KERNEL POOL"));
        var mRight = new StackPanel(); mRight.Children.Add(MakeSectionHeader("LOW-LATENCY & GRAPHICS SUBSYSTEM"));
        memGrid.Children.Add(MakeCard(mLeft));
        var mc2 = MakeCard(mRight); Grid.SetColumn(mc2, 2); memGrid.Children.Add(mc2);
        mgPanel.Children.Add(memGrid);

        void LoadMemGaming(bool force)
        {
            while (mLeft.Children.Count > 1) mLeft.Children.RemoveAt(1);
            while (mRight.Children.Count > 1) mRight.Children.RemoveAt(1);

            var f = DiagnosticsEngine.CaptureFastSnapshot();
            var vRam = AddKv(mLeft, "Physical DRAM", f.RamUsed, LoadBrush(f.RamPercent).Color, labelWidth: 118);
            var vCommit = AddKv(mLeft, "Commit / Peak", $"{f.CommitCharge} (Pk {f.CommitPeak})", labelWidth: 118);
            var vDimms = AddKv(mLeft, "DIMM / Type", string.IsNullOrEmpty(f.DimmSlots) ? "Querying..." : f.DimmSlots, labelWidth: 118);
            var vPaged = AddKv(mLeft, "Paged Pool", f.KernelPoolPaged, labelWidth: 118);
            var vNonPaged = AddKv(mLeft, "Non-Paged Pool", f.KernelPoolNonPaged, labelWidth: 118);
            var vSysCache = AddKv(mLeft, "SysCache / KernTot", $"{f.SystemCache} | {f.KernelTotal}", labelWidth: 118);
            var vPf = AddKv(mLeft, "Pagefile / Peak", "Querying...", labelWidth: 118);
            var vPgFaults = AddKv(mLeft, "Page Faults/s", "Sampling...", labelWidth: 118);
            var vPages = AddKv(mLeft, "Pages / Reads", "Sampling...", labelWidth: 118);
            var vCacheFlt = AddKv(mLeft, "Cache Faults/s", "Sampling...", labelWidth: 118);
            var vOps = AddKv(mLeft, "Dispatcher Ops", "Sampling...", labelWidth: 118);

            var vScheme = AddKv(mRight, "Power Scheme", f.ActivePowerScheme, labelWidth: 118);
            var vGame = AddKv(mRight, "Game Mode", f.GameMode, labelWidth: 118);
            var vHags = AddKv(mRight, "HAGS (HwSch)", f.Hags, labelWidth: 118);
            var vGpuLoad = AddKv(mRight, "GPU Load / Temp", "Querying...", labelWidth: 118);
            var vGpuVram = AddKv(mRight, "GPU VRAM / Pwr", "Querying...", labelWidth: 118);
            var vGpuClk = AddKv(mRight, "GPU Clocks", "Querying...", labelWidth: 118);
            var vDisk = AddKv(mRight, "Block I/O Rate", "Sampling...", labelWidth: 118);
            var vDiskQ = AddKv(mRight, "IOPS / Queue", "Sampling...", labelWidth: 118);
            var vInts = AddKv(mRight, "HW Int / Queue", "Sampling...", labelWidth: 118);

            _ = Task.Run(async () =>
            {
                var snapTask = DiagnosticsEngine.CaptureExtendedSnapshotAsync(force);
                var nvTask = DiagnosticsEngine.GetNvidiaMetricsAsync();
                await Task.WhenAll(snapTask, nvTask);
                var snap = snapTask.Result;
                var nv = nvTask.Result;
                Dispatcher.Invoke(() =>
                {
                    if (_pageGen != gen) return;
                    SetKv(vRam, snap.RamUsed, LoadBrush(snap.RamPercent).Color);
                    SetKv(vCommit, $"{snap.CommitCharge} (Pk {snap.CommitPeak})");
                    SetKv(vDimms, snap.DimmSlots);
                    SetKv(vPaged, snap.KernelPoolPaged);
                    SetKv(vNonPaged, snap.KernelPoolNonPaged);
                    SetKv(vSysCache, $"{snap.SystemCache} | {snap.KernelTotal}");
                    SetKv(vPf, $"{snap.Pagefile}  |  Peak: {snap.PagefilePeak}");
                    SetKv(vPgFaults, snap.PageFaultsPerSec);
                    SetKv(vPages, $"Pages: {snap.PagesPerSec}  |  Reads: {snap.PageReadsPerSec}");
                    SetKv(vCacheFlt, snap.CacheFaultsPerSec);
                    SetKv(vOps, snap.KernelOps);

                    SetKv(vScheme, snap.ActivePowerScheme);
                    SetKv(vGame, snap.GameMode);
                    SetKv(vHags, snap.Hags);
                    SetKv(vGpuLoad, nv.Valid ? $"{nv.GpuLoad} | {nv.Temp}" : nv.Error);
                    SetKv(vGpuVram, nv.Valid ? $"{nv.VramUsed}/{nv.VramTotal} | {nv.Power}" : "N/A");
                    SetKv(vGpuClk, nv.Valid ? $"Core {nv.CoreClock} | Mem {nv.MemClock} | {nv.PState}" : "N/A");
                    SetKv(vDisk, snap.DiskIo);
                    SetKv(vDiskQ, snap.DiskIopsQueue);
                    SetKv(vInts, $"HW Int: {snap.InterruptsPerSec} | Proc Q: {snap.ProcQueueLength}");
                });
            });
        }
        mgPanel.Children.Add(MakeButton("Re-sample Counters", (_, _) => LoadMemGaming(true), "FluentPrimaryButton"));
        LoadMemGaming(forceRefresh);
        tabs.Items.Add(new TabItem { Header = "Memory Pressure & Latency", Content = new ScrollViewer { Content = mgPanel } });

        // Tab 2: CPU Topology & Per-Logical-Processor Load
        var cpuDock = new DockPanel();
        var cpuBar = new WrapPanel { Margin = new Thickness(0, 0, 0, 6) };
        var corePanel = new WrapPanel();
        var cpuEmpty = MakeEmptyOverlay("Select this tab or click 'Sample Logical Processors' to load core telemetry.");
        bool coresLoaded = false;

        void LoadCores()
        {
            coresLoaded = true;
            corePanel.Children.Clear();
            cpuEmpty.Text = "Sampling Win32_PerfFormattedData_Counters_ProcessorInformation...";
            cpuEmpty.Visibility = Visibility.Visible;
            SetStatus("Sampling per-logical-processor utilization...");
            _ = Task.Run(() =>
            {
                var cores = DiagnosticsEngine.GetPerCoreCpuLoad();
                Dispatcher.Invoke(() =>
                {
                    if (_pageGen != gen) return;
                    cpuEmpty.Visibility = cores.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
                    cpuEmpty.Text = cores.Count == 0 ? "No per-core WMI counters returned." : "";
                    foreach (var c in cores)
                    {
                        var sp = new StackPanel { Width = 148 };
                        var top = new Grid();
                        top.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                        top.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                        top.Children.Add(new TextBlock { Text = c.CoreLabel, FontWeight = FontWeights.SemiBold, Foreground = new SolidColorBrush(ColValue), FontFamily = MonoFont, FontSize = 11 });
                        var pct = new TextBlock { Text = $"{c.LoadPercent:0}%", Foreground = LoadBrush(c.LoadPercent), FontWeight = FontWeights.SemiBold, FontFamily = MonoFont, FontSize = 11 };
                        Grid.SetColumn(pct, 1);
                        top.Children.Add(pct);
                        sp.Children.Add(top);
                        sp.Children.Add(new ProgressBar { Value = c.LoadPercent, Minimum = 0, Maximum = 100, Height = 5, Foreground = LoadBrush(c.LoadPercent), Background = new SolidColorBrush(ColRule), BorderThickness = new Thickness(0), Margin = new Thickness(0, 4, 0, 3) });
                        sp.Children.Add(new TextBlock { Text = c.Frequency, FontSize = 9.8, FontFamily = MonoFont, Foreground = new SolidColorBrush(ColLabel) });
                        var card = MakeCard(sp, new Thickness(9, 7, 9, 7));
                        card.Margin = new Thickness(0, 0, 6, 6);
                        corePanel.Children.Add(card);
                    }
                    SetStatus($"Loaded {cores.Count} logical processor threads.");
                });
            });
        }
        cpuBar.Children.Add(MakeButton("Sample Logical Processors", (_, _) => LoadCores(), "FluentPrimaryButton"));
        var cpuHost = new Grid();
        cpuHost.Children.Add(new ScrollViewer { Content = corePanel });
        cpuHost.Children.Add(cpuEmpty);
        DockPanel.SetDock(cpuBar, Dock.Top);
        cpuDock.Children.Add(cpuBar);
        cpuDock.Children.Add(cpuHost);
        tabs.Items.Add(new TabItem { Header = "CPU Topology & Threads", Content = cpuDock });

        // Tab 3: PDH & DPC/ISR 5-second Samplers
        var pdhDock = new DockPanel();
        var pdhBar = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 6) };
        var pdhProg = new ProgressBar { Width = 180, Height = 6, Minimum = 0, Maximum = 100, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(8, 0, 10, 5), Background = new SolidColorBrush(ColRule), Foreground = new SolidColorBrush(ColSteel), BorderThickness = new Thickness(0) };
        var pdhGrid = MakeGrid(("Performance Counter", "Counter", 290), ("Average", "Average", 110), ("Peak", "Peak", 110), ("Minimum", "Min", 110), ("Unit", "Unit", 90));
        async void RunSampler(bool dpc)
        {
            pdhProg.Value = 0;
            SetStatus(dpc ? "Sampling DPC / ISR latency counters (5s window)..." : "Sampling PDH system counters (5s window)...");
            var res = await DiagnosticsEngine.RunPdhSamplerAsync(dpc, p => Dispatcher.Invoke(() => pdhProg.Value = p));
            if (_pageGen != gen) return;
            pdhGrid.ItemsSource = res;
            SetStatus($"Completed 5-second {(dpc ? "DPC/ISR" : "PDH")} capture ({res.Count} counters).");
        }
        pdhBar.Children.Add(MakeButton("Run PDH Sampler (5s)", (_, _) => RunSampler(false), "FluentPrimaryButton"));
        pdhBar.Children.Add(MakeButton("Run DPC / ISR Sampler (5s)", (_, _) => RunSampler(true)));
        pdhBar.Children.Add(pdhProg);
        DockPanel.SetDock(pdhBar, Dock.Top);
        pdhDock.Children.Add(pdhBar);
        pdhDock.Children.Add(MakeCard(pdhGrid, new Thickness(8)));
        tabs.Items.Add(new TabItem { Header = "PDH & DPC/ISR Samplers", Content = pdhDock });

        // Tab 4: CPU & Memory Microbenchmark
        var bPanel = new StackPanel();
        var bRes = new StackPanel { Margin = new Thickness(0, 10, 0, 0) };
        void ShowBench(BenchmarkResult? r)
        {
            bRes.Children.Clear();
            if (r is null) { bRes.Children.Add(new TextBlock { Text = "Execute the repeatable microbenchmark to measure floating-point CPU compute (1.5M iterations) and 30.5 MB sequential int[] write+read bandwidth (8,000,000 x 4 bytes).", Foreground = new SolidColorBrush(ColLabel), FontSize = 11.5 }); return; }
            var c = new StackPanel();
            c.Children.Add(MakeSectionHeader($"LAST EXECUTION — {r.RanAt:HH:mm:ss}"));
            AddKv(c, "CPU FP Workload", $"{r.CpuMs:0.00} ms  (acc {r.CpuAccumulator:0.000})", ColSteel, labelWidth: 140);
            AddKv(c, "30.5 MB Array R/W", $"{r.MemMs:0.00} ms  (8,000,000 int32 write + read pass)", labelWidth: 140);
            AddKv(c, "Est. Throughput", $"~{r.ThroughputMbPerSec:0.0} MB/s  (cache-sensitive — includes L2/L3 residency)", ColNominal, labelWidth: 140);
            AddKv(c, "Integrity Checksum", r.Checksum.ToString(), labelWidth: 140);
            bRes.Children.Add(MakeCard(c));
        }
        bPanel.Children.Add(MakeButton("Execute CPU + Memory Benchmark", async (_, _) =>
        {
            SetStatus("Executing floating-point & 30.5 MB array microbenchmark...");
            _lastBench = await DiagnosticsEngine.RunMicrobenchmarkAsync();
            if (_pageGen != gen) return;
            ShowBench(_lastBench);
            SetStatus($"Benchmark complete: CPU {_lastBench.CpuMs} ms | RAM ~{_lastBench.ThroughputMbPerSec} MB/s");
        }, "FluentPrimaryButton"));
        bPanel.Children.Add(bRes);
        ShowBench(_lastBench);
        tabs.Items.Add(new TabItem { Header = "Microbenchmark", Content = bPanel });

        tabs.SelectionChanged += (_, _) =>
        {
            if (tabs.SelectedIndex == 1 && !coresLoaded) LoadCores();
        };
        if (initialTab > 0 && initialTab < tabs.Items.Count) tabs.SelectedIndex = initialTab;

        return tabs;
    }

    // =========================================================================
    // PAGE 5: NETWORK STACK & DNS
    // =========================================================================
    private UIElement BuildNetworkPage(int gen, int initialTab = 0)
    {
        var tabs = new TabControl();

        // Tab 1: Adapters & DNS Matrix + Switcher (with RCODE/TC validation!)
        var dnsDock = new DockPanel();
        var topPanel = new StackPanel { Margin = new Thickness(0, 0, 0, 8) };
        var adapterCombo = new ComboBox { Width = 380, Margin = new Thickness(0, 0, 6, 5) };
        var adapters = DiagnosticsEngine.GetActivePhysicalAdapters();
        foreach (var a in adapters) adapterCombo.Items.Add(a);
        if (adapters.Count > 0) adapterCombo.SelectedIndex = 0;

        var dnsGrid = MakeGrid(
            ("Resolver", "Name", 220),
            ("IPv4 Endpoint", "Server", 130),
            ("Median (ms)", "MedianMs", 96),
            ("Min (ms)", "MinMs", 84),
            ("Max (ms)", "MaxMs", 84),
            ("RCODE / Flags", "RCodeNote", 135),
            ("Status", "Status", 0));

        var actRow = new WrapPanel();
        actRow.Children.Add(adapterCombo);
        actRow.Children.Add(MakeButton("Probe DNS Matrix (UDP:53)", async (_, _) =>
        {
            SetStatus("Probing configured and public resolvers over UDP:53...");
            var res = await DiagnosticsEngine.MeasureDnsMatrixAsync();
            if (_pageGen != gen) return;
            dnsGrid.ItemsSource = res;
            SetStatus("DNS latency matrix complete (QR, TC, and RCODE validated).");
        }, "FluentPrimaryButton"));
        actRow.Children.Add(MakeButton("Flush DNS Cache", (_, _) => SetStatus(DiagnosticsEngine.FlushDnsNative())));

        var applyRow = new WrapPanel { Margin = new Thickness(0, 2, 0, 0) };
        applyRow.Children.Add(new TextBlock { Text = "Assign resolver preset: ", VerticalAlignment = VerticalAlignment.Center, Foreground = new SolidColorBrush(ColLabel), FontSize = 11, Margin = new Thickness(0, 0, 8, 5) });
        foreach (var preset in new[] { "Cloudflare", "Google", "Quad9", "DHCP" })
        {
            var pr = preset;
            applyRow.Children.Add(MakeButton(pr == "DHCP" ? "Reset to DHCP" : pr, async (_, _) =>
            {
                if (adapterCombo.SelectedItem is not AdapterRow ad) { ShowInfo("DNS Configuration", "Select an active network interface first."); return; }
                if (MessageBox.Show(this, $"Apply {pr} DNS policy to '{ad.Name}' (ifIndex {ad.IfIndex})?", "Confirm Interface Policy", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
                var (_, msg) = await DiagnosticsEngine.SetAdapterDnsAsync(ad.IfIndex, ad.Name, pr);
                SetStatus(msg);
                ShowInfo("DNS Policy Updated", msg);
            }));
        }
        // Selected Adapter Telemetry Strip (IP, Prefix, Gateway, DNS1/2, Suffix, IPv6, MTU, MAC, Speed)
        var adInfo = new TextBlock
        {
            FontFamily = MonoFont,
            FontSize = 10.6,
            Foreground = new SolidColorBrush(ColValue),
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 4, 0, 0)
        };
        void UpdateAdInfo()
        {
            if (adapterCombo.SelectedItem is not AdapterRow ad) { adInfo.Text = "No active physical network adapter selected."; return; }
            adInfo.Text = $"IfIdx {ad.IfIndex}  |  IPv4 {ad.IpAddress}/{ad.PrefixLength}  |  GW {ad.Gateway}  |  DNS {ad.Dns}  |  Suffix {(string.IsNullOrEmpty(ad.DnsSuffix) ? "(none)" : ad.DnsSuffix)}  |  IPv6 {(ad.Ipv6Count > 0 ? $"{ad.Ipv6Count}{(ad.HasLinkLocalIpv6 ? " (LL)" : "")}" : "Off")}  |  MTU {ad.Mtu}  |  {(ad.DhcpEnabled ? "DHCP" : "Static")}  |  {ad.LinkSpeed}  |  MAC {ad.Mac}";
        }
        adapterCombo.SelectionChanged += (_, _) => UpdateAdInfo();
        UpdateAdInfo();

        topPanel.Children.Add(actRow);
        topPanel.Children.Add(applyRow);
        topPanel.Children.Add(MakeCard(adInfo, new Thickness(9, 6, 9, 6)));
        DockPanel.SetDock(topPanel, Dock.Top);
        dnsDock.Children.Add(topPanel);
        dnsDock.Children.Add(MakeCard(dnsGrid, new Thickness(8)));
        tabs.Items.Add(new TabItem { Header = "DNS Matrix & Policy", Content = dnsDock });

        // Tab 2: TCP Socket Table
        var tcpDock = new DockPanel();
        var tcpBar = new WrapPanel { Margin = new Thickness(0, 0, 0, 6) };
        var tcpSearch = MakeSearchBox("Filter IP, port, or process...");
        var tcpState = new ComboBox { Width = 175, Margin = new Thickness(0, 0, 6, 5) };
        tcpState.Items.Add("All Sockets");
        tcpState.Items.Add("Established (External)");
        tcpState.Items.Add("Listen Only");
        tcpState.Items.Add("TimeWait / CloseWait");
        tcpState.SelectedIndex = 0;

        var tcpAll = new List<TcpConnectionRow>();
        var tcpGrid = MakeGrid(
            ("Owner Process", "ProcessName", 150),
            ("PID", "Pid", 66),
            ("Local Endpoint", "LocalAddress", 128),
            ("L.Port", "LocalPort", 64),
            ("Remote Peer", "RemoteAddress", 128),
            ("R.Port", "RemotePort", 64),
            ("TCP State", "State", 102),
            ("Owner Binary Path", "FilePath", 0));
        AttachContextMenu(tcpGrid,
            ("Verify Owner Authenticode", o => { if (o is TcpConnectionRow r) VerifyFileAsync(r.FilePath, r.ProcessName); }),
            ("Open Binary Directory", o => { if (o is TcpConnectionRow r && !string.IsNullOrEmpty(r.FilePath)) AppDiscovery.OpenInExplorer(r.FilePath); }),
            ("-", _ => { }),
            ("Copy Endpoint Pair", o => { if (o is TcpConnectionRow r) { Clipboard.SetText($"{r.LocalAddress}:{r.LocalPort} -> {r.RemoteAddress}:{r.RemotePort} ({r.State}, PID {r.Pid})"); SetStatus("Socket endpoint copied."); } }));

        void FilterTcp()
        {
            var q = tcpSearch.Text.Trim();
            var idx = tcpState.SelectedIndex;
            tcpGrid.ItemsSource = tcpAll.Where(t =>
                (idx == 0 || (idx == 1 && t.State == "Established" && t.IsExternal) || (idx == 2 && t.State == "Listen") || (idx == 3 && t.State is "TimeWait" or "CloseWait")) &&
                (string.IsNullOrEmpty(q) || t.ProcessName.Contains(q, StringComparison.OrdinalIgnoreCase) || t.RemoteAddress.Contains(q) || t.LocalPort.ToString() == q || t.RemotePort.ToString() == q)).ToList();
        }
        bool tcpLoaded = false;
        void LoadTcp()
        {
            tcpLoaded = true;
            SetStatus("Enumerating extended TCP owner-PID socket table...");
            _ = Task.Run(() =>
            {
                var list = DiagnosticsEngine.GetTcpConnections();
                Dispatcher.Invoke(() =>
                {
                    if (_pageGen != gen) return;
                    tcpAll = list;
                    FilterTcp();
                    SetStatus($"Enumerated {list.Count} TCP sockets.");
                });
            });
        }
        tcpSearch.TextChanged += (_, _) => FilterTcp();
        tcpState.SelectionChanged += (_, _) => FilterTcp();
        tcpBar.Children.Add(tcpSearch);
        tcpBar.Children.Add(tcpState);
        tcpBar.Children.Add(MakeButton("Refresh", (_, _) => LoadTcp()));
        tcpBar.Children.Add(MakeButton("Verify Owner Binary", (_, _) =>
        {
            if (tcpGrid.SelectedItem is TcpConnectionRow r) VerifyFileAsync(r.FilePath, r.ProcessName);
        }));
        tcpBar.Children.Add(MakeButton("Terminate Owner", (_, _) =>
        {
            if (tcpGrid.SelectedItem is not TcpConnectionRow r) return;
            if (MessageBox.Show(this, $"Terminate owning process '{r.ProcessName}' (PID {r.Pid})?", "Confirm Termination", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
            SetStatus(DiagnosticsEngine.TerminateProcessSafe(r.Pid, r.ProcessName).Message);
            LoadTcp();
        }, "FluentDangerButton"));
        DockPanel.SetDock(tcpBar, Dock.Top);
        tcpDock.Children.Add(tcpBar);
        tcpDock.Children.Add(MakeCard(tcpGrid, new Thickness(8)));
        tabs.Items.Add(new TabItem { Header = "TCP Socket Table", Content = tcpDock });

        // Tab 3: L2/L3 ARP Cache & hosts File
        var arpSplit = new Grid();
        arpSplit.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.4, GridUnitType.Star) });
        arpSplit.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
        arpSplit.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        var arpGrid = MakeGrid(("IPv4 Address", "IpAddress", 140), ("Link-Layer MAC", "MacAddress", 155), ("Entry Type", "Type", 90), ("IfIdx", "InterfaceIndex", 60));
        var hostsBox = new TextBox { IsReadOnly = true, Background = new SolidColorBrush(ColRecessed), Foreground = new SolidColorBrush(ColValue), BorderThickness = new Thickness(0), TextWrapping = TextWrapping.Wrap, FontFamily = MonoFont, FontSize = 11.5, Padding = new Thickness(8) };
        bool arpLoaded = false;
        void LoadArpHosts()
        {
            arpLoaded = true;
            _ = Task.Run(() =>
            {
                var arp = DiagnosticsEngine.GetArpTable();
                var h = DiagnosticsEngine.GetHostsOverrides();
                Dispatcher.Invoke(() =>
                {
                    if (_pageGen != gen) return;
                    arpGrid.ItemsSource = arp;
                    hostsBox.Text = h.Count > 0 ? string.Join("\r\n", h) : "No static DNS overrides configured in System32\\drivers\\etc\\hosts.";
                });
            });
        }
        var hDock = new DockPanel();
        var hBtns = new WrapPanel { Margin = new Thickness(0, 0, 0, 6) };
        hBtns.Children.Add(MakeButton("Open hosts Directory", (_, _) => AppDiscovery.OpenInExplorer(DiagnosticsEngine.HostsFilePath)));
        hBtns.Children.Add(MakeButton("Refresh", (_, _) => LoadArpHosts()));
        DockPanel.SetDock(hBtns, Dock.Top);
        hDock.Children.Add(hBtns);
        hDock.Children.Add(hostsBox);
        arpSplit.Children.Add(MakeCard(arpGrid, new Thickness(8)));
        var hc = MakeCard(hDock, new Thickness(8)); Grid.SetColumn(hc, 2); arpSplit.Children.Add(hc);
        tabs.Items.Add(new TabItem { Header = "ARP Cache & Hosts", Content = arpSplit });

        // Tab 4: WLAN Diagnostics
        var wifiDock = new DockPanel();
        var wifiBar = new WrapPanel { Margin = new Thickness(0, 0, 0, 6) };
        var wifiBox = new TextBox { IsReadOnly = true, TextWrapping = TextWrapping.Wrap, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Background = new SolidColorBrush(ColRecessed), Foreground = new SolidColorBrush(ColValue), BorderThickness = new Thickness(0), FontFamily = MonoFont, FontSize = 11.2, Padding = new Thickness(10), Text = "Select Refresh to query WLAN radio & driver capabilities..." };
        bool wifiLoaded = false;
        void LoadWifi()
        {
            wifiLoaded = true;
            _ = Task.Run(async () =>
            {
                var txt = await DiagnosticsEngine.GetWifiDiagnosticsAsync();
                Dispatcher.Invoke(() => { if (_pageGen == gen) wifiBox.Text = txt; });
            });
        }
        wifiBar.Children.Add(MakeButton("Query WLAN Radio & Drivers", (_, _) => LoadWifi(), "FluentPrimaryButton"));
        DockPanel.SetDock(wifiBar, Dock.Top);
        wifiDock.Children.Add(wifiBar);
        wifiDock.Children.Add(MakeCard(wifiBox, new Thickness(8)));
        tabs.Items.Add(new TabItem { Header = "WLAN Radio & Drivers", Content = wifiDock });

        // Tab 5: SMB Shares & Active Sessions (with Open Files count!)
        var smbGrid = new Grid();
        smbGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1.4, GridUnitType.Star) });
        smbGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(8) });
        smbGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        var shareTbl = MakeGrid(("Share Name", "Name", 155), ("Local Path", "Path", 260), ("Type", "Type", 115), ("Uses", "CurrentUses", 60), ("Description", "Description", 0));
        var sessTbl = MakeGrid(("Client Computer", "Client", 210), ("Principal", "User", 165), ("Open Files", "OpenFiles", 90), ("Connected (s)", "ConnectedSeconds", 105), ("Idle (s)", "IdleSeconds", 85));
        bool smbLoaded = false;
        void LoadSmb()
        {
            smbLoaded = true;
            _ = Task.Run(() =>
            {
                var shares = DiagnosticsEngine.GetSmbShares();
                var sessions = DiagnosticsEngine.GetSmbSessions();
                Dispatcher.Invoke(() =>
                {
                    if (_pageGen != gen) return;
                    shareTbl.ItemsSource = shares;
                    sessTbl.ItemsSource = sessions;
                });
            });
        }
        smbGrid.Children.Add(MakeCard(shareTbl, new Thickness(8)));
        var sDock = new DockPanel();
        var sHdr = MakeSectionHeader("ACTIVE INBOUND SMB SESSIONS (NETSESSIONENUM)");
        DockPanel.SetDock(sHdr, Dock.Top);
        sDock.Children.Add(sHdr);
        sDock.Children.Add(sessTbl);
        var sc2 = MakeCard(sDock, new Thickness(8)); Grid.SetRow(sc2, 2); smbGrid.Children.Add(sc2);
        tabs.Items.Add(new TabItem { Header = "SMB Shares & Sessions", Content = smbGrid });

        tabs.SelectionChanged += (_, _) =>
        {
            switch (tabs.SelectedIndex)
            {
                case 1 when !tcpLoaded: LoadTcp(); break;
                case 2 when !arpLoaded: LoadArpHosts(); break;
                case 3 when !wifiLoaded: LoadWifi(); break;
                case 4 when !smbLoaded: LoadSmb(); break;
            }
        };
        if (initialTab > 0 && initialTab < tabs.Items.Count) tabs.SelectedIndex = initialTab;

        return tabs;
    }
}

using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using Microsoft.Win32;

namespace WntdcNative;

public partial class MainWindow
{
    // =========================================================================
    // PAGE 6: SECURITY POSTURE, IDENTITY, FIREWALL & CODE INTEGRITY
    // =========================================================================
    private UIElement BuildSecurityPage(int gen, bool forceRefresh, int initialTab = 0)
    {
        var tabs = new TabControl();

        // Tab 1: Posture & Listening Endpoints
        var vGrid = new Grid();
        vGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        vGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

        var fast = DiagnosticsEngine.CaptureFastSnapshot();
        var pPanel = new StackPanel();
        pPanel.Children.Add(MakeSectionHeader("SYSTEM SECURITY POSTURE"));
        var vSb = AddKv(pPanel, "Secure Boot", fast.SecureBoot, fast.SecureBoot == "ON" ? ColNominal : ColWarn, labelWidth: 120);
        var vDef = AddKv(pPanel, "Defender / Tamper", "Querying real-time & tamper state...", labelWidth: 132);
        var vFw = AddKv(pPanel, "Firewall Profiles", "Querying HNetCfg.FwPolicy2...", labelWidth: 132);
        var vVbs = AddKv(pPanel, "VBS / HVCI", "Querying DeviceGuard...", labelWidth: 132);
        var vTpm = AddKv(pPanel, "TPM 2.0 Module", "Querying Win32_Tpm...", labelWidth: 132);
        var pCard = MakeCard(pPanel); pCard.Margin = new Thickness(0, 0, 0, 8);
        vGrid.Children.Add(pCard);

        var portDock = new DockPanel();
        var portBar = new WrapPanel { Margin = new Thickness(0, 0, 0, 6) };
        var portSearch = MakeSearchBox("Filter listening port or process...");
        var allListen = new List<TcpConnectionRow>();
        var portGrid = MakeGrid(
            ("Local Endpoint", "LocalAddress", 140),
            ("Port", "LocalPort", 74),
            ("PID", "Pid", 68),
            ("Process Image", "ProcessName", 170),
            ("Executable Image Path", "FilePath", 0));
        AttachContextMenu(portGrid,
            ("Verify Binary Signature", o => { if (o is TcpConnectionRow r) VerifyFileAsync(r.FilePath, r.ProcessName); }),
            ("Open Binary Directory", o => { if (o is TcpConnectionRow r && !string.IsNullOrEmpty(r.FilePath)) AppDiscovery.OpenInExplorer(r.FilePath); }),
            ("Copy Endpoint", o => { if (o is TcpConnectionRow r) { Clipboard.SetText($"{r.LocalAddress}:{r.LocalPort} ({r.ProcessName}, PID {r.Pid})"); SetStatus("Listening endpoint copied."); } }));

        void FilterPorts()
        {
            var q = portSearch.Text.Trim();
            portGrid.ItemsSource = string.IsNullOrEmpty(q) ? allListen
                : allListen.Where(p => p.ProcessName.Contains(q, StringComparison.OrdinalIgnoreCase) || p.LocalPort.ToString().Contains(q)).ToList();
        }
        portSearch.TextChanged += (_, _) => FilterPorts();
        portBar.Children.Add(portSearch);
        portBar.Children.Add(MakeButton("Verify Binary Signature", (_, _) =>
        {
            if (portGrid.SelectedItem is TcpConnectionRow r) VerifyFileAsync(r.FilePath, r.ProcessName);
        }));
        portBar.Children.Add(MakeButton("Open Directory", (_, _) =>
        {
            if (portGrid.SelectedItem is TcpConnectionRow r && !string.IsNullOrEmpty(r.FilePath))
                AppDiscovery.OpenInExplorer(r.FilePath);
        }));
        DockPanel.SetDock(portBar, Dock.Top);
        portDock.Children.Add(portBar);
        portDock.Children.Add(portGrid);
        var portCard = MakeCard(portDock, new Thickness(8)); Grid.SetRow(portCard, 1); vGrid.Children.Add(portCard);

        _ = Task.Run(() =>
        {
            var posture = DiagnosticsEngine.GetSecurityPosture(forceRefresh);
            var listen = DiagnosticsEngine.GetTcpConnections().Where(t => t.State == "Listen").OrderBy(t => t.LocalPort).ToList();
            Dispatcher.Invoke(() =>
            {
                if (_pageGen != gen) return;
                SetKv(vSb, posture.SecureBoot, posture.SecureBoot == "ENABLED" ? ColNominal : ColWarn);
                SetKv(vDef, $"{posture.Defender}  |  Sig: {posture.DefenderSignature}  |  Tamper: {posture.DefenderTamper}");
                SetKv(vFw, posture.Firewall);
                SetKv(vVbs, $"{posture.Vbs}  |  HVCI: {posture.Hvci}");
                SetKv(vTpm, posture.Tpm);
                allListen = listen;
                FilterPorts();
                SetStatus($"Security posture loaded · {listen.Count} listening TCP endpoints.");
            });
        });

        tabs.Items.Add(new TabItem { Header = "Posture & Listening Ports", Content = vGrid });

        // Tab 2: SHA-256 & X.509 Authenticode Verifier
        var fiPanel = new StackPanel();
        var fiBar = new WrapPanel { Margin = new Thickness(0, 0, 0, 8) };
        var pathBox = MakeSearchBox("Absolute binary path or active PID...");
        pathBox.Width = 430;
        var fiResult = new StackPanel();

        void VerifyAsyncIntoPanel(string targetPath)
        {
            fiResult.Children.Clear();
            fiResult.Children.Add(new TextBlock { Text = $"Computing SHA-256 & calling WinVerifyTrust on {targetPath}...", Foreground = new SolidColorBrush(ColLabel), FontFamily = MonoFont, FontSize = 11 });
            _ = Task.Run(() =>
            {
                var r = DiagnosticsEngine.VerifyBinarySignature(targetPath);
                Dispatcher.Invoke(() =>
                {
                    if (_pageGen != gen) return;
                    fiResult.Children.Clear();
                    if (!r.Found) { fiResult.Children.Add(new TextBlock { Text = $"File not found: {r.Path}", Foreground = new SolidColorBrush(ColCrit), FontFamily = MonoFont }); return; }
                    var c = new StackPanel();
                    c.Children.Add(MakeSectionHeader($"AUTHENTICODE VERIFICATION — {r.Status}"));
                    AddKv(c, "Status Detail", r.StatusDetail, r.Status == "VALID" ? ColNominal : ColCrit, labelWidth: 120);
                    AddKv(c, "Image Path", r.Path, labelWidth: 120);
                    AddKv(c, "File Size", r.SizeText, labelWidth: 120);
                    AddKv(c, "Version / Prod", $"{r.Version}  |  {r.Product}", labelWidth: 120);
                    AddKv(c, "Created / Mod", $"{r.Created}  |  {r.Modified}", labelWidth: 120);
                    AddKv(c, "SHA-256 Digest", r.Sha256, ColWarn, labelWidth: 120);
                    AddKv(c, "Signer Subject", r.Signer, ColSteel, labelWidth: 120);
                    AddKv(c, "Issuer CA", r.Issuer, labelWidth: 120);
                    AddKv(c, "Thumbprint", r.Thumbprint, labelWidth: 120);
                    AddKv(c, "Validity Window", r.ValidRange, labelWidth: 120);
                    var copyHash = MakeButton("Copy SHA-256 Digest", (_, _) => { Clipboard.SetText(r.Sha256); SetStatus("SHA-256 digest copied to clipboard."); });
                    copyHash.Margin = new Thickness(0, 8, 0, 0);
                    c.Children.Add(copyHash);
                    fiResult.Children.Add(MakeCard(c));
                });
            });
        }

        fiBar.Children.Add(pathBox);
        fiBar.Children.Add(MakeButton("Browse Binary...", (_, _) =>
        {
            var dlg = new OpenFileDialog { Filter = "PE Binaries (*.exe;*.dll;*.sys)|*.exe;*.dll;*.sys|All files (*.*)|*.*" };
            if (dlg.ShowDialog(this) != true) return;
            pathBox.Text = dlg.FileName;
            VerifyAsyncIntoPanel(dlg.FileName);
        }, "FluentPrimaryButton"));
        fiBar.Children.Add(MakeButton("Verify Path / PID", (_, _) =>
        {
            var txt = pathBox.Text.Trim().Trim('"');
            if (int.TryParse(txt, out var pid))
            {
                txt = DiagnosticsEngine.TryGetProcessPathFast(pid);
                if (string.IsNullOrEmpty(txt)) { ShowError("PID Resolution", $"Unable to resolve executable path for PID {pid}."); return; }
            }
            if (!string.IsNullOrEmpty(txt)) VerifyAsyncIntoPanel(txt);
        }));
        fiPanel.Children.Add(fiBar);
        fiPanel.Children.Add(fiResult);
        tabs.Items.Add(new TabItem { Header = "SHA-256 & Authenticode", Content = fiPanel });

        // Tab 3: Windows Defender Firewall Rules
        var fwDock = new DockPanel();
        var fwBar = new WrapPanel { Margin = new Thickness(0, 0, 0, 6) };
        var fwSearch = MakeSearchBox("Filter rule, port, or application...");
        var fwAll = new List<FirewallRuleRow>();
        var fwInOnly = new CheckBox { Content = "Inbound Allow Only", IsChecked = true, Margin = new Thickness(6, 0, 10, 5) };
        var fwGrid = MakeGrid(
            ("Rule Display Name", "DisplayName", 260),
            ("Dir", "Direction", 78),
            ("Action", "Action", 68),
            ("Profiles", "Profile", 135),
            ("Proto", "Protocol", 62),
            ("Ports", "LocalPorts", 84),
            ("Application", "Program", 0));

        void FilterFw()
        {
            var q = fwSearch.Text.Trim();
            fwGrid.ItemsSource = string.IsNullOrEmpty(q) ? fwAll
                : fwAll.Where(r => r.DisplayName.Contains(q, StringComparison.OrdinalIgnoreCase) || r.LocalPorts.Contains(q) || r.Program.Contains(q, StringComparison.OrdinalIgnoreCase)).ToList();
        }
        bool fwLoaded = false;
        void LoadFw()
        {
            fwLoaded = true;
            var inOnly = fwInOnly.IsChecked == true;
            SetStatus("Enumerating Windows Defender Firewall policy rules...");
            _ = Task.Run(() =>
            {
                var rules = DiagnosticsEngine.GetFirewallRules(inOnly);
                Dispatcher.Invoke(() =>
                {
                    if (_pageGen != gen) return;
                    fwAll = rules;
                    FilterFw();
                    SetStatus($"Loaded {rules.Count} firewall rules.");
                });
            });
        }
        fwSearch.TextChanged += (_, _) => FilterFw();
        fwInOnly.Click += (_, _) => LoadFw();
        fwBar.Children.Add(fwSearch);
        fwBar.Children.Add(fwInOnly);
        fwBar.Children.Add(MakeButton("Reload Policy", (_, _) => LoadFw()));
        DockPanel.SetDock(fwBar, Dock.Top);
        fwDock.Children.Add(fwBar);
        fwDock.Children.Add(MakeCard(fwGrid, new Thickness(8)));
        tabs.Items.Add(new TabItem { Header = "Firewall Policy", Content = fwDock });

        // Tab 4: Local Security Principals & Token Privileges
        var usGrid = new Grid();
        usGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        usGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(8) });
        usGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1.2, GridUnitType.Star) });

        var usrTbl = MakeGrid(
            ("Principal", "Name", 155),
            ("Enabled", "Enabled", 72),
            ("Locked", "LockedOut", 68),
            ("Privilege", "Privilege", 108),
            ("SID", "Sid", 295),
            ("Comment", "Comment", 0));
        var prvTbl = MakeGrid(("Token Privilege", "Name", 340), ("State", "State", 120));
        bool usLoaded = false;
        void LoadUsers()
        {
            usLoaded = true;
            _ = Task.Run(() =>
            {
                var users = DiagnosticsEngine.GetLocalUsers();
                var privs = DiagnosticsEngine.GetTokenPrivileges();
                Dispatcher.Invoke(() =>
                {
                    if (_pageGen != gen) return;
                    usrTbl.ItemsSource = users;
                    prvTbl.ItemsSource = privs;
                });
            });
        }

        usGrid.Children.Add(MakeCard(usrTbl, new Thickness(8)));
        var pc = MakeCard(prvTbl, new Thickness(8)); Grid.SetRow(pc, 2); usGrid.Children.Add(pc);
        tabs.Items.Add(new TabItem { Header = "Principals & Privileges", Content = usGrid });

        // Tab 5: Code Integrity Operational Log
        var ciDock = new DockPanel();
        var ciInfo = new TextBlock { Margin = new Thickness(0, 0, 0, 6), Foreground = new SolidColorBrush(ColLabel), FontFamily = MonoFont, FontSize = 11, Text = "Querying Microsoft-Windows-CodeIntegrity/Operational..." };
        var ciGrid = MakeGrid(("Timestamp", "TimeText", 152), ("Severity", "Level", 64), ("Event ID", "EventId", 70), ("Record ID", "RecordId", 78), ("Diagnostic Message", "Message", 0));
        ciGrid.MouseDoubleClick += (_, _) => { if (ciGrid.SelectedItem is EventRow e) ShowDetailDialog($"CodeIntegrity Event ID {e.EventId}", FormatEventDetail(e)); };
        AttachContextMenu(ciGrid,
            ("Inspect Record & Raw XML", o => { if (o is EventRow e) ShowDetailDialog($"CodeIntegrity Event ID {e.EventId}", FormatEventDetail(e)); }),
            ("Copy Message", o => { if (o is EventRow e) { Clipboard.SetText(e.Message); SetStatus("Event message copied."); } }));
        bool ciLoaded = false;
        void LoadCi()
        {
            ciLoaded = true;
            _ = Task.Run(() =>
            {
                var (avail, info, events) = DiagnosticsEngine.GetCodeIntegrityEvents(14);
                Dispatcher.Invoke(() =>
                {
                    if (_pageGen != gen) return;
                    ciInfo.Text = avail ? $"CodeIntegrity/Operational (14d) — {info} — {events.Count} records" : $"Unavailable: {info}";
                    ciGrid.ItemsSource = events;
                });
            });
        }
        DockPanel.SetDock(ciInfo, Dock.Top);
        ciDock.Children.Add(ciInfo);
        ciDock.Children.Add(MakeCard(ciGrid, new Thickness(8)));
        tabs.Items.Add(new TabItem { Header = "Code Integrity Log", Content = ciDock });

        tabs.SelectionChanged += (_, _) =>
        {
            switch (tabs.SelectedIndex)
            {
                case 2 when !fwLoaded: LoadFw(); break;
                case 3 when !usLoaded: LoadUsers(); break;
                case 4 when !ciLoaded: LoadCi(); break;
            }
        };
        if (initialTab > 0 && initialTab < tabs.Items.Count) tabs.SelectedIndex = initialTab;

        return tabs;
    }

    // =========================================================================
    // PAGE 7: STORAGE, PCIE & HARDWARE
    // =========================================================================
    private UIElement BuildStoragePage(int gen, bool forceRefresh, int initialTab = 0)
    {
        var tabs = new TabControl();

        // Tab 1: Logical Volumes (with native Volume Serial Number!)
        var volDock = new DockPanel();
        var volList = new StackPanel();
        var vols = DiagnosticsEngine.GetStorageVolumes();
        foreach (var v in vols)
        {
            var sp = new StackPanel();
            var openBtn = MakeButton("Open Volume", (_, _) => AppDiscovery.OpenInExplorer(v.Drive + "\\"));
            openBtn.Margin = new Thickness(0);
            var top = MakeHeaderRow($"{v.Drive}  —  {v.Label}  ({v.FileSystem}  |  SERIAL {v.Serial})", openBtn);
            sp.Children.Add(top);
            sp.Children.Add(new ProgressBar { Value = v.UsedPercent, Minimum = 0, Maximum = 100, Height = 6, Foreground = LoadBrush(v.UsedPercent), Background = new SolidColorBrush(ColRule), BorderThickness = new Thickness(0), Margin = new Thickness(0, 4, 0, 5) });
            sp.Children.Add(new TextBlock { Text = $"{v.DisplaySize}  ·  {v.UsedPercent:0.0}% utilized", Foreground = new SolidColorBrush(ColLabel), FontFamily = MonoFont, FontSize = 11 });
            var card = MakeCard(sp, new Thickness(11, 9, 11, 9)); card.Margin = new Thickness(0, 0, 0, 8);
            volList.Children.Add(card);
        }
        volDock.Children.Add(new ScrollViewer { Content = volList });
        tabs.Items.Add(new TabItem { Header = "Logical Volumes", Content = volDock });

        // Tab 2: Physical Disk Health / SMART
        var smartGrid = MakeGrid(
            ("ID", "Id", 56),
            ("Model / Friendly Name", "FriendlyName", 270),
            ("Media", "MediaType", 86),
            ("Bus", "BusType", 86),
            ("Health", "HealthStatus", 105),
            ("Operational Status", "OperationalStatus", 145),
            ("Capacity", "Capacity", 0));
        bool smartLoaded = false;
        void LoadSmart()
        {
            smartLoaded = true;
            SetStatus("Querying MSFT_PhysicalDisk health telemetry...");
            _ = Task.Run(() =>
            {
                var disks = DiagnosticsEngine.GetPhysicalDiskHealth(forceRefresh);
                Dispatcher.Invoke(() => { if (_pageGen == gen) { smartGrid.ItemsSource = disks; SetStatus($"Enumerated {disks.Count} physical disks."); } });
            });
        }
        tabs.Items.Add(new TabItem { Header = "Physical Disk Health", Content = MakeCard(smartGrid, new Thickness(8)) });

        // Tab 3: Hardware Inventory
        var hwGrid = MakeGrid(
            ("Class", "Category", 96),
            ("Device Designation", "Name", 300),
            ("Specification A", "Detail1", 180),
            ("Specification B", "Detail2", 180),
            ("State", "Status", 0));
        bool hwLoaded = false;
        void LoadHw()
        {
            hwLoaded = true;
            SetStatus("Enumerating WMI hardware inventory...");
            _ = Task.Run(() =>
            {
                var items = DiagnosticsEngine.GetHardwareInventory(forceRefresh);
                Dispatcher.Invoke(() => { if (_pageGen == gen) { hwGrid.ItemsSource = items; SetStatus($"Enumerated {items.Count} hardware records."); } });
            });
        }
        tabs.Items.Add(new TabItem { Header = "Hardware Inventory", Content = MakeCard(hwGrid, new Thickness(8)) });

        // Tab 4: SMBIOS PCIe Slots & USB Host Controllers
        var peGrid = new Grid();
        peGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        peGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(8) });
        peGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        var slotTbl = MakeGrid(("SMBIOS Slot", "Designation", 240), ("Status", "Status", 120), ("Allocation", "Usage", 0));
        var usbTbl = MakeGrid(("USB Host Controller", "Name", 340), ("Status", "Status", 86), ("PnP Device ID", "PnpDeviceId", 0));
        bool peLoaded = false;
        void LoadPe()
        {
            peLoaded = true;
            SetStatus("Querying SMBIOS expansion slots & USB controllers...");
            _ = Task.Run(() =>
            {
                var (slots, usb) = DiagnosticsEngine.GetPcieAndUsbTopology(forceRefresh);
                Dispatcher.Invoke(() =>
                {
                    if (_pageGen != gen) return;
                    slotTbl.ItemsSource = slots;
                    usbTbl.ItemsSource = usb;
                    SetStatus($"Loaded {slots.Count} SMBIOS slots and {usb.Count} USB controllers.");
                });
            });
        }
        peGrid.Children.Add(MakeCard(slotTbl, new Thickness(8)));
        var uc = MakeCard(usbTbl, new Thickness(8)); Grid.SetRow(uc, 2); peGrid.Children.Add(uc);
        tabs.Items.Add(new TabItem { Header = "PCIe & USB Topology", Content = peGrid });

        // Tab 5: Safe Per-User Temp Purge
        var tmpDock = new DockPanel();
        var tmpBar = new WrapPanel { Margin = new Thickness(0, 0, 0, 6) };
        var tmpInfo = new TextBlock { VerticalAlignment = VerticalAlignment.Center, Foreground = new SolidColorBrush(ColLabel), FontFamily = MonoFont, FontSize = 11, Margin = new Thickness(6, 0, 0, 5) };
        var tmpItems = new List<TempFileRow>();
        var tmpGrid = new DataGrid { IsReadOnly = false };
        tmpGrid.Columns.Add(new DataGridCheckBoxColumn { Header = "Del", Binding = new Binding("IsSelected") { UpdateSourceTrigger = UpdateSourceTrigger.PropertyChanged }, Width = 48 });
        tmpGrid.Columns.Add(new DataGridTextColumn { Header = "File Name", Binding = new Binding("Name"), Width = 240, IsReadOnly = true });
        tmpGrid.Columns.Add(new DataGridTextColumn { Header = "Size (MB)", Binding = new Binding("SizeMb"), Width = 92, IsReadOnly = true });
        tmpGrid.Columns.Add(new DataGridTextColumn { Header = "Modified", Binding = new Binding("ModifiedText"), Width = 140, IsReadOnly = true });
        tmpGrid.Columns.Add(new DataGridTextColumn { Header = "Path", Binding = new Binding("FullPath"), Width = new DataGridLength(1, DataGridLengthUnitType.Star), IsReadOnly = true });

        void ScanTemp()
        {
            SetStatus("Scanning %LOCALAPPDATA%\\Temp for artifacts older than 7 days...");
            _ = Task.Run(() =>
            {
                var found = DiagnosticsEngine.ScanOldTempFiles();
                var mb = found.Sum(f => f.SizeBytes) / 1048576.0;
                Dispatcher.Invoke(() =>
                {
                    if (_pageGen != gen) return;
                    tmpItems = found;
                    tmpGrid.ItemsSource = tmpItems;
                    tmpInfo.Text = $"{found.Count} files ({mb:0.2} MB) eligible · reparse points excluded";
                    SetStatus($"Temp scan complete: {found.Count} files ({mb:0.2} MB).");
                });
            });
        }
        tmpBar.Children.Add(MakeButton("Scan Temp (>7d)", (_, _) => ScanTemp(), "FluentPrimaryButton"));
        tmpBar.Children.Add(MakeButton("Select All", (_, _) => { foreach (var i in tmpItems) i.IsSelected = true; }));
        tmpBar.Children.Add(MakeButton("Clear Selection", (_, _) => { foreach (var i in tmpItems) i.IsSelected = false; }));
        tmpBar.Children.Add(MakeButton("Purge Selected", (_, _) =>
        {
            var sel = tmpItems.Where(i => i.IsSelected).ToList();
            if (sel.Count == 0) return;
            var mb = sel.Sum(i => i.SizeBytes) / 1048576.0;
            if (MessageBox.Show(this, $"Permanently delete {sel.Count} temporary files ({mb:0.2} MB)?", "Confirm Purge", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
            SetStatus("Purging selected temporary artifacts...");
            _ = Task.Run(() =>
            {
                var (del, skip, freed) = DiagnosticsEngine.DeleteSelectedTempFiles(sel);
                Dispatcher.Invoke(() =>
                {
                    if (_pageGen != gen) return;
                    ShowInfo("Temp Purge Complete", $"Deleted : {del}\nSkipped : {skip}\nFreed   : {freed / 1048576.0:0.2} MB");
                    ScanTemp();
                });
            });
        }, "FluentDangerButton"));
        tmpBar.Children.Add(tmpInfo);
        DockPanel.SetDock(tmpBar, Dock.Top);
        tmpDock.Children.Add(tmpBar);
        tmpDock.Children.Add(MakeCard(tmpGrid, new Thickness(8)));
        tabs.Items.Add(new TabItem { Header = "Temp Artifact Purge", Content = tmpDock });

        tabs.SelectionChanged += (_, _) =>
        {
            switch (tabs.SelectedIndex)
            {
                case 1 when !smartLoaded: LoadSmart(); break;
                case 2 when !hwLoaded: LoadHw(); break;
                case 3 when !peLoaded: LoadPe(); break;
            }
        };
        if (initialTab > 0 && initialTab < tabs.Items.Count) tabs.SelectedIndex = initialTab;

        return tabs;
    }

    // =========================================================================
    // PAGE 8: SERVICES, AUTOMATION & DRIVERS
    // =========================================================================
    private UIElement BuildServicesPage(int gen, bool forceRefresh, int initialTab = 0)
    {
        var tabs = new TabControl();

        // Tab 1: SCM Services Control
        var svcDock = new DockPanel();
        var svcBar = new WrapPanel { Margin = new Thickness(0, 0, 0, 6) };
        var svcSearch = MakeSearchBox("Filter service name or display name...");
        var svcFilter = new ComboBox { Width = 175, Margin = new Thickness(0, 0, 6, 5) };
        svcFilter.Items.Add("All Services");
        svcFilter.Items.Add("Auto-Start Stopped");
        svcFilter.Items.Add("Running Only");
        svcFilter.Items.Add("Stopped Only");
        svcFilter.SelectedIndex = 0;

        var svcAll = new List<ServiceRow>();
        var svcGrid = MakeGrid(
            ("Service Key", "Name", 180),
            ("Display Name", "DisplayName", 240),
            ("SCM State", "State", 86),
            ("Start Mode", "StartMode", 86),
            ("PID", "Pid", 66),
            ("Logon Principal", "Account", 145),
            ("Binary Image Path", "BinaryPath", 0));
        AttachContextMenu(svcGrid,
            ("Copy Service Name", o => { if (o is ServiceRow s) { Clipboard.SetText(s.Name); SetStatus($"Copied service '{s.Name}'"); } }),
            ("Copy Image Path", o => { if (o is ServiceRow s) { Clipboard.SetText(s.BinaryPath); SetStatus("Service image path copied."); } }));

        void FilterSvc()
        {
            var q = svcSearch.Text.Trim();
            var m = svcFilter.SelectedIndex;
            svcGrid.ItemsSource = svcAll.Where(s =>
                (m == 0 || (m == 1 && s.StartMode == "Auto" && s.State != "Running") || (m == 2 && s.State == "Running") || (m == 3 && s.State == "Stopped")) &&
                (string.IsNullOrEmpty(q) || s.Name.Contains(q, StringComparison.OrdinalIgnoreCase) || s.DisplayName.Contains(q, StringComparison.OrdinalIgnoreCase))).ToList();
        }
        void LoadSvc(bool force)
        {
            SetStatus("Enumerating Service Control Manager...");
            _ = Task.Run(() =>
            {
                var list = DiagnosticsEngine.GetServices(force);
                Dispatcher.Invoke(() =>
                {
                    if (_pageGen != gen) return;
                    svcAll = list;
                    FilterSvc();
                    SetStatus($"Loaded {list.Count} services ({list.Count(s => s.State == "Running")} running).");
                });
            });
        }
        void DoSvc(string action)
        {
            if (svcGrid.SelectedItem is not ServiceRow s) return;
            var name = s.Name;
            SetStatus($"Dispatching SCM {action} to '{name}'...");
            _ = Task.Run(() =>
            {
                var (_, msg) = DiagnosticsEngine.ControlServiceNative(name, action);
                var list = DiagnosticsEngine.GetServices(true);
                Dispatcher.Invoke(() =>
                {
                    if (_pageGen != gen) return;
                    SetStatus(msg);
                    svcAll = list;
                    FilterSvc();
                });
            });
        }
        svcSearch.TextChanged += (_, _) => FilterSvc();
        svcFilter.SelectionChanged += (_, _) => FilterSvc();
        svcBar.Children.Add(svcSearch);
        svcBar.Children.Add(svcFilter);
        svcBar.Children.Add(MakeButton("Start", (_, _) => DoSvc("Start"), "FluentPrimaryButton"));
        svcBar.Children.Add(MakeButton("Restart", (_, _) => DoSvc("Restart")));
        svcBar.Children.Add(MakeButton("Stop", (_, _) => DoSvc("Stop"), "FluentDangerButton"));
        svcBar.Children.Add(MakeButton("Refresh", (_, _) => LoadSvc(true)));
        LoadSvc(forceRefresh);
        DockPanel.SetDock(svcBar, Dock.Top);
        svcDock.Children.Add(svcBar);
        svcDock.Children.Add(MakeCard(svcGrid, new Thickness(8)));
        tabs.Items.Add(new TabItem { Header = "SCM Services", Content = svcDock });

        // Tab 2: Persistence / Autorun Registry
        var stDock = new DockPanel();
        var stBar = new WrapPanel { Margin = new Thickness(0, 0, 0, 6) };
        var stGrid = MakeGrid(
            ("Entry Name", "Name", 200),
            ("Enabled", "IsEnabled", 72),
            ("Context", "User", 120),
            ("Registry Hive / Path", "Location", 280),
            ("Command Line", "Command", 0));
        bool stLoaded = false;
        void LoadSt()
        {
            stLoaded = true;
            _ = Task.Run(() =>
            {
                var list = DiagnosticsEngine.GetStartupEntries();
                Dispatcher.Invoke(() => { if (_pageGen == gen) { stGrid.ItemsSource = list; SetStatus($"Enumerated {list.Count} autorun persistence entries."); } });
            });
        }
        stBar.Children.Add(MakeButton("Toggle Enabled State", (_, _) =>
        {
            if (stGrid.SelectedItem is not StartupRow row) return;
            var (_, msg) = DiagnosticsEngine.ToggleStartupEntry(row);
            SetStatus(msg);
            ShowInfo("Autorun Persistence", msg);
            LoadSt();
        }, "FluentPrimaryButton"));
        stBar.Children.Add(MakeButton("Refresh", (_, _) => LoadSt()));
        DockPanel.SetDock(stBar, Dock.Top);
        stDock.Children.Add(stBar);
        stDock.Children.Add(MakeCard(stGrid, new Thickness(8)));
        tabs.Items.Add(new TabItem { Header = "Autorun Persistence", Content = stDock });

        // Tab 3: Task Scheduler Automation
        var tkDock = new DockPanel();
        var tkBar = new WrapPanel { Margin = new Thickness(0, 0, 0, 6) };
        var tkMs = new CheckBox { Content = "Include \\Microsoft\\ Namespace", IsChecked = false, Margin = new Thickness(4, 0, 10, 5) };
        var tkGrid = MakeGrid(
            ("Task Name", "Name", 210),
            ("State", "State", 82),
            ("Last Run", "LastRunTime", 130),
            ("Next Run", "NextRunTime", 130),
            ("Namespace Path", "Path", 200),
            ("Action Payload", "Action", 0));
        bool tkLoaded = false;
        void LoadTasks()
        {
            tkLoaded = true;
            var inc = tkMs.IsChecked == true;
            SetStatus("Querying Task Scheduler COM service...");
            _ = Task.Run(() =>
            {
                var list = DiagnosticsEngine.GetScheduledTasks(inc);
                Dispatcher.Invoke(() => { if (_pageGen == gen) { tkGrid.ItemsSource = list; SetStatus($"Loaded {list.Count} scheduled tasks."); } });
            });
        }
        void TaskAction(string action, bool reload)
        {
            if (tkGrid.SelectedItem is not ScheduledTaskRow t) return;
            var path = t.Path;
            _ = Task.Run(() =>
            {
                var (_, msg) = DiagnosticsEngine.ManageScheduledTask(path, action);
                Dispatcher.Invoke(() =>
                {
                    if (_pageGen != gen) return;
                    SetStatus(msg);
                    if (reload) LoadTasks();
                });
            });
        }
        tkMs.Click += (_, _) => LoadTasks();
        tkBar.Children.Add(tkMs);
        tkBar.Children.Add(MakeButton("Run Task", (_, _) => TaskAction("Run", false), "FluentPrimaryButton"));
        tkBar.Children.Add(MakeButton("Enable", (_, _) => TaskAction("Enable", true)));
        tkBar.Children.Add(MakeButton("Disable", (_, _) => TaskAction("Disable", true), "FluentDangerButton"));
        tkBar.Children.Add(MakeButton("Refresh", (_, _) => LoadTasks()));
        DockPanel.SetDock(tkBar, Dock.Top);
        tkDock.Children.Add(tkBar);
        tkDock.Children.Add(MakeCard(tkGrid, new Thickness(8)));
        tabs.Items.Add(new TabItem { Header = "Scheduled Tasks", Content = tkDock });

        // Tab 4: PnP Drivers, Signature Summary & Ring-0 Kernel Drivers
        var drvDock = new DockPanel();
        var drvBar = new WrapPanel { Margin = new Thickness(0, 0, 0, 6) };
        var drvSummary = new TextBlock { VerticalAlignment = VerticalAlignment.Center, Foreground = new SolidColorBrush(ColLabel), FontFamily = MonoFont, FontSize = 11, Margin = new Thickness(8, 0, 0, 5) };
        var drvGrid = MakeGrid(("Driver / Device", "Name", 240), ("Provider", "Provider", 180), ("Version", "Version", 120), ("Signed / State", "Signed", 110), ("INF / Path", "Path", 0));
        bool drvLoaded = false;
        void ShowFaults()
        {
            drvLoaded = true;
            SetStatus("Querying PnP ConfigManager error states...");
            _ = Task.Run(() =>
            {
                var f = DiagnosticsEngine.GetPnpFaults();
                Dispatcher.Invoke(() =>
                {
                    if (_pageGen != gen) return;
                    drvGrid.ItemsSource = f;
                    drvSummary.Text = $"PnP Hardware Faults: {f.Count}";
                    SetStatus($"PnP device faults: {f.Count}");
                });
            });
        }
        void ShowSigned(bool unsignedOnly)
        {
            drvLoaded = true;
            SetStatus("Querying Win32_PnPSignedDriver...");
            _ = Task.Run(() =>
            {
                var s = DiagnosticsEngine.GetSignedDrivers(forceRefresh);
                var nSigned = s.Count(x => x.Signed == "Signed");
                var nUnsigned = s.Count(x => x.Signed == "Unsigned");
                var nUnknown = s.Count - nSigned - nUnsigned;
                var shown = unsignedOnly ? s.Where(x => x.Signed == "Unsigned").ToList() : s;
                Dispatcher.Invoke(() =>
                {
                    if (_pageGen != gen) return;
                    drvGrid.ItemsSource = shown;
                    drvSummary.Text = $"PnP Scope: {s.Count}  |  Signed: {nSigned}  |  Unsigned: {nUnsigned}  |  Unknown: {nUnknown}  (Win32_PnPSignedDriver covers PnP packages, not every kernel module)";
                    SetStatus($"Loaded {s.Count} PnP drivers ({nUnsigned} unsigned).");
                });
            });
        }
        void ShowKernel()
        {
            drvLoaded = true;
            SetStatus("Enumerating active Ring-0 kernel drivers...");
            _ = Task.Run(() =>
            {
                var k = DiagnosticsEngine.GetKernelDrivers().Select(x => new DriverRow { Name = x.Name, Provider = x.DisplayName, Version = x.StartMode, Signed = x.State, Path = x.Path }).ToList();
                Dispatcher.Invoke(() =>
                {
                    if (_pageGen != gen) return;
                    drvGrid.ItemsSource = k;
                    drvSummary.Text = $"Active Ring-0 Kernel Drivers: {k.Count}";
                    SetStatus($"Loaded {k.Count} running kernel drivers.");
                });
            });
        }
        drvBar.Children.Add(MakeButton("PnP Signed Drivers", (_, _) => ShowSigned(false), "FluentPrimaryButton"));
        drvBar.Children.Add(MakeButton("Unsigned Only", (_, _) => ShowSigned(true)));
        drvBar.Children.Add(MakeButton("PnP Faults", (_, _) => ShowFaults()));
        drvBar.Children.Add(MakeButton("Ring-0 Kernel Drivers", (_, _) => ShowKernel()));
        drvBar.Children.Add(drvSummary);
        DockPanel.SetDock(drvBar, Dock.Top);
        drvDock.Children.Add(drvBar);
        drvDock.Children.Add(MakeCard(drvGrid, new Thickness(8)));
        tabs.Items.Add(new TabItem { Header = "Drivers & PnP Integrity", Content = drvDock });

        tabs.SelectionChanged += (_, _) =>
        {
            switch (tabs.SelectedIndex)
            {
                case 1 when !stLoaded: LoadSt(); break;
                case 2 when !tkLoaded: LoadTasks(); break;
                case 3 when !drvLoaded: ShowSigned(false); break;
            }
        };
        if (initialTab > 0 && initialTab < tabs.Items.Count) tabs.SelectedIndex = initialTab;

        return tabs;
    }

    // =========================================================================
    // PAGE 9: EVENT LOGS & CRASH FORENSICS
    // =========================================================================
    private UIElement BuildEventsPage(int gen, bool forceRefresh, int initialTab = 0)
    {
        var tabs = new TabControl();

        // Tab 1: System Event Log
        var evDock = new DockPanel();
        var evBar = new WrapPanel { Margin = new Thickness(0, 0, 0, 6) };
        var evSearch = MakeSearchBox("Filter provider, Event ID, or message...");
        var evWindow = new ComboBox { Width = 140, Margin = new Thickness(0, 0, 6, 5) };
        evWindow.Items.Add("All (Latest 150)");
        evWindow.Items.Add("Last 1 Hour");
        evWindow.Items.Add("Last 24 Hours");
        evWindow.Items.Add("Last 7 Days");
        evWindow.SelectedIndex = 0;
        var hideDcom = new CheckBox { Content = "Exclude DCOM 10016", IsChecked = true, Margin = new Thickness(4, 0, 10, 5) };
        var evAll = new List<EventRow>();
        var evGrid = MakeGrid(("Timestamp", "TimeText", 152), ("Severity", "Level", 64), ("Event ID", "EventId", 66), ("Record ID", "RecordId", 78), ("Provider", "Provider", 215), ("Diagnostic Message", "Message", 0));
        evGrid.MouseDoubleClick += (_, _) => { if (evGrid.SelectedItem is EventRow e) ShowDetailDialog($"Event ID {e.EventId} (Rec {e.RecordId}) — {e.Provider}", FormatEventDetail(e)); };
        AttachContextMenu(evGrid,
            ("Inspect Record & Raw XML", o => { if (o is EventRow e) ShowDetailDialog($"Event ID {e.EventId} (Rec {e.RecordId}) — {e.Provider}", FormatEventDetail(e)); }),
            ("Copy Diagnostic Message", o => { if (o is EventRow e) { Clipboard.SetText(e.Message); SetStatus("Event message copied."); } }),
            ("Copy Raw XML", o => { if (o is EventRow e && !string.IsNullOrEmpty(e.Xml)) { Clipboard.SetText(e.Xml); SetStatus("Raw XML copied."); } }));

        void FilterEv()
        {
            var q = evSearch.Text.Trim();
            evGrid.ItemsSource = string.IsNullOrEmpty(q) ? evAll
                : evAll.Where(e => e.Provider.Contains(q, StringComparison.OrdinalIgnoreCase) || e.Message.Contains(q, StringComparison.OrdinalIgnoreCase) || e.EventId.ToString() == q).ToList();
        }
        void LoadEv()
        {
            var hrs = evWindow.SelectedIndex switch { 1 => 1, 2 => 24, 3 => 168, _ => 0 };
            var hide = hideDcom.IsChecked == true;
            SetStatus("Reading System event channel...");
            _ = Task.Run(() =>
            {
                var list = DiagnosticsEngine.GetSystemEvents(hrs, hide, 150);
                var err = DiagnosticsEngine.LastEventLogError;
                Dispatcher.Invoke(() =>
                {
                    if (_pageGen != gen) return;
                    evAll = list;
                    FilterEv();
                    SetStatus(string.IsNullOrEmpty(err)
                        ? $"Loaded {list.Count} System event records."
                        : $"Event log error: {err}");
                });
            });
        }
        evSearch.TextChanged += (_, _) => FilterEv();
        evWindow.SelectionChanged += (_, _) => LoadEv();
        hideDcom.Click += (_, _) => LoadEv();
        evBar.Children.Add(evSearch); evBar.Children.Add(evWindow); evBar.Children.Add(hideDcom);
        evBar.Children.Add(MakeButton("Refresh", (_, _) => LoadEv()));
        LoadEv();
        DockPanel.SetDock(evBar, Dock.Top);
        evDock.Children.Add(evBar);
        evDock.Children.Add(MakeCard(evGrid, new Thickness(8)));
        tabs.Items.Add(new TabItem { Header = "System Event Log", Content = evDock });

        // Tab 2: Reliability Audit
        var srGrid = MakeGrid(("Timestamp", "TimeText", 152), ("Channel", "LogName", 95), ("Event ID", "EventId", 66), ("Record ID", "RecordId", 78), ("Provider", "Provider", 205), ("Diagnostic Message", "Message", 0));
        srGrid.MouseDoubleClick += (_, _) => { if (srGrid.SelectedItem is EventRow e) ShowDetailDialog($"Reliability Event ID {e.EventId}", FormatEventDetail(e)); };
        AttachContextMenu(srGrid,
            ("Inspect Record & Raw XML", o => { if (o is EventRow e) ShowDetailDialog($"Reliability Event ID {e.EventId}", FormatEventDetail(e)); }),
            ("Copy Raw XML", o => { if (o is EventRow e && !string.IsNullOrEmpty(e.Xml)) { Clipboard.SetText(e.Xml); SetStatus("Raw XML copied."); } }));
        bool srLoaded = false;
        void LoadSr()
        {
            srLoaded = true;
            SetStatus("Querying 7-day reliability crash/shutdown events...");
            _ = Task.Run(() =>
            {
                var list = DiagnosticsEngine.GetReliabilityEvents(7);
                Dispatcher.Invoke(() => { if (_pageGen == gen) { srGrid.ItemsSource = list; SetStatus($"Loaded {list.Count} reliability records."); } });
            });
        }
        tabs.Items.Add(new TabItem { Header = "Reliability Audit", Content = MakeCard(srGrid, new Thickness(8)) });

        // Tab 3: Crash Dumps & Bugcheck Forensics
        var cdGrid = new Grid();
        cdGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        cdGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        cdGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(8) });
        cdGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

        CrashDumpAuditResult? cdAudit = null;
        var cdMeta = new TextBlock { VerticalAlignment = VerticalAlignment.Center, Foreground = new SolidColorBrush(ColValue), FontFamily = MonoFont, FontSize = 10.8, Text = "Reading CrashControl policy...", TextTrimming = TextTrimming.CharacterEllipsis, Margin = new Thickness(0, 0, 10, 0) };
        var cdBtns = new WrapPanel { HorizontalAlignment = HorizontalAlignment.Right };
        var windbgBtn = MakeButton("Analyze Newest in WinDbg", (_, _) =>
        {
            if (cdAudit is null || string.IsNullOrEmpty(cdAudit.WinDbgPath) || cdAudit.Dumps.Count == 0) return;
            try { Process.Start(new ProcessStartInfo(cdAudit.WinDbgPath, $"-z \"{cdAudit.Dumps[0].FullPath}\"") { UseShellExecute = true }); }
            catch (Exception ex) { ShowError("WinDbg", ex.Message); }
        }, "FluentPrimaryButton");
        windbgBtn.Visibility = Visibility.Collapsed;
        cdBtns.Children.Add(windbgBtn);
        cdBtns.Children.Add(MakeButton("Open Minidump Directory", (_, _) =>
        {
            var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Minidump");
            if (Directory.Exists(dir)) AppDiscovery.OpenInExplorer(dir);
            else ShowInfo("Minidump Directory", "No Windows\\Minidump directory exists on this host.");
        }));
        var cdTop = new Grid { Margin = new Thickness(0, 0, 0, 6) };
        cdTop.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        cdTop.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        cdTop.Children.Add(cdMeta);
        Grid.SetColumn(cdBtns, 1);
        cdTop.Children.Add(cdBtns);
        cdGrid.Children.Add(cdTop);

        var dmpTbl = MakeGrid(("Dump File", "Name", 220), ("Size (MB)", "SizeMb", 88), ("Modified", "ModifiedText", 152), ("Header Signature", "Format", 260), ("Streams", "Streams", 76), ("Dump Timestamp", "DumpTimestamp", 0));
        var bgTbl = MakeGrid(("Timestamp", "TimeText", 152), ("Event ID", "EventId", 66), ("Provider", "Provider", 220), ("Message", "Message", 0));
        bool cdLoaded = false;
        void LoadCd()
        {
            cdLoaded = true;
            _ = Task.Run(() =>
            {
                var audit = DiagnosticsEngine.GetCrashDumpAudit();
                Dispatcher.Invoke(() =>
                {
                    if (_pageGen != gen) return;
                    cdAudit = audit;
                    cdMeta.Text = $"DebugInfoType: {audit.DebugInfoType}  |  Dir: {audit.MinidumpDir}  |  AutoReboot: {audit.AutoReboot}  |  DedicatedDumpFile: {audit.DedicatedDumpFile}  |  Dumps: {audit.Dumps.Count}";
                    dmpTbl.ItemsSource = audit.Dumps;
                    bgTbl.ItemsSource = audit.BugcheckEvents;
                    windbgBtn.Visibility = !string.IsNullOrEmpty(audit.WinDbgPath) && audit.Dumps.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
                });
            });
        }
        var c1 = MakeCard(dmpTbl, new Thickness(8)); Grid.SetRow(c1, 1); cdGrid.Children.Add(c1);
        var c2 = MakeCard(bgTbl, new Thickness(8)); Grid.SetRow(c2, 3); cdGrid.Children.Add(c2);
        tabs.Items.Add(new TabItem { Header = "Crash Dumps & Bugchecks", Content = cdGrid });

        // Tab 4: OS Internals & QFE Hotfixes
        var ntSplit = new Grid();
        ntSplit.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.1, GridUnitType.Star) });
        ntSplit.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
        ntSplit.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        var ntGrid = MakeGrid(("Kernel / OS Parameter", "Label", 178), ("Value", "Value", 0));
        var hfGrid = MakeGrid(("KB / HotFix ID", "HotFixId", 112), ("Servicing Class", "Description", 148), ("Installed On", "InstalledOn", 110), ("Servicing Principal", "InstalledBy", 0));
        bool ntLoaded = false;
        void LoadNt()
        {
            ntLoaded = true;
            SetStatus("Loading NT internals & QFE/CBS servicing history...");
            _ = Task.Run(() =>
            {
                var internals = DiagnosticsEngine.GetWindowsInternals();
                var hotfixes = DiagnosticsEngine.GetHotfixes(forceRefresh);
                Dispatcher.Invoke(() =>
                {
                    if (_pageGen != gen) return;
                    ntGrid.ItemsSource = internals;
                    hfGrid.ItemsSource = hotfixes;
                    SetStatus($"Loaded {hotfixes.Count} installed QFE / CBS servicing packages.");
                });
            });
        }
        ntSplit.Children.Add(MakeCard(ntGrid, new Thickness(8)));
        var hfc = MakeCard(hfGrid, new Thickness(8)); Grid.SetColumn(hfc, 2); ntSplit.Children.Add(hfc);
        tabs.Items.Add(new TabItem { Header = "OS Internals & Servicing KBs", Content = ntSplit });

        // Tab 5: UEFI & BCD Boot Configuration
        var bcdBox = new TextBox { IsReadOnly = true, TextWrapping = TextWrapping.Wrap, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Background = new SolidColorBrush(ColRecessed), Foreground = new SolidColorBrush(ColValue), BorderThickness = new Thickness(0), FontFamily = MonoFont, FontSize = 11.4, Padding = new Thickness(10), Text = "Querying Device Guard & BCDEdit store..." };
        bool bcdLoaded = false;
        void LoadBcd()
        {
            bcdLoaded = true;
            _ = Task.Run(async () =>
            {
                var txt = await DiagnosticsEngine.GetBcdBootAuditAsync();
                Dispatcher.Invoke(() => { if (_pageGen == gen) bcdBox.Text = txt; });
            });
        }
        tabs.Items.Add(new TabItem { Header = "UEFI & BCD Store", Content = MakeCard(bcdBox, new Thickness(8)) });

        tabs.SelectionChanged += (_, _) =>
        {
            switch (tabs.SelectedIndex)
            {
                case 1 when !srLoaded: LoadSr(); break;
                case 2 when !cdLoaded: LoadCd(); break;
                case 3 when !ntLoaded: LoadNt(); break;
                case 4 when !bcdLoaded: LoadBcd(); break;
            }
        };
        if (initialTab > 0 && initialTab < tabs.Items.Count) tabs.SelectedIndex = initialTab;

        return tabs;
    }

    // =========================================================================
    // PAGE 10: POWER, ETW & DIAGNOSTICS
    // =========================================================================
    private UIElement BuildPowerToolsPage(int gen, bool forceRefresh, int initialTab = 0)
    {
        var tabs = new TabControl();

        // Tab 1: GPU Telemetry, Battery & Power Schemes
        var pwrDock = new DockPanel();
        var pwrTop = new Grid { Margin = new Thickness(0, 0, 0, 8) };
        pwrTop.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        pwrTop.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
        pwrTop.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

        var gpuPanel = new StackPanel(); gpuPanel.Children.Add(MakeSectionHeader("DISCRETE GPU TELEMETRY (NVIDIA-SMI)"));
        var batPanel = new StackPanel(); batPanel.Children.Add(MakeSectionHeader("BATTERY HEALTH & ACPI THERMAL ZONES"));
        pwrTop.Children.Add(MakeCard(gpuPanel));
        var bc = MakeCard(batPanel); Grid.SetColumn(bc, 2); pwrTop.Children.Add(bc);

        var planBar = new WrapPanel { Margin = new Thickness(0, 0, 0, 6) };
        var planGrid = MakeGrid(("Power Scheme", "Name", 240), ("State", "ActiveLabel", 86), ("GUID", "Guid", 0));

        void LoadPlans(bool force)
        {
            _ = Task.Run(() =>
            {
                var plans = DiagnosticsEngine.GetPowerPlans(force);
                Dispatcher.Invoke(() => { if (_pageGen == gen) planGrid.ItemsSource = plans; });
            });
        }
        void LoadPowerTelemetry()
        {
            while (gpuPanel.Children.Count > 1) gpuPanel.Children.RemoveAt(1);
            while (batPanel.Children.Count > 1) batPanel.Children.RemoveAt(1);
            AddKv(gpuPanel, "Status", "Querying GPU telemetry...", labelWidth: 110);
            AddKv(batPanel, "Battery", "Querying battery & thermals...", labelWidth: 110);

            _ = Task.Run(async () =>
            {
                _lastGpu = await DiagnosticsEngine.GetNvidiaMetricsAsync();
                var bat = DiagnosticsEngine.GetBatteryAndThermal();
                Dispatcher.Invoke(() =>
                {
                    if (_pageGen != gen) return;
                    while (gpuPanel.Children.Count > 1) gpuPanel.Children.RemoveAt(1);
                    while (batPanel.Children.Count > 1) batPanel.Children.RemoveAt(1);
                    if (_lastGpu.Valid)
                    {
                        AddKv(gpuPanel, "VRAM Usage", $"{_lastGpu.VramUsed} / {_lastGpu.VramTotal}", labelWidth: 110);
                        AddKv(gpuPanel, "Load / P-State", $"{_lastGpu.GpuLoad}  |  {_lastGpu.PState}", labelWidth: 110);
                        AddKv(gpuPanel, "Temp / Power", $"{_lastGpu.Temp}  |  {_lastGpu.Power}", labelWidth: 110);
                        AddKv(gpuPanel, "Clocks", $"Core {_lastGpu.CoreClock} | Mem {_lastGpu.MemClock}", labelWidth: 110);
                    }
                    else
                    {
                        AddKv(gpuPanel, "Status", _lastGpu.Error, labelWidth: 110);
                    }

                    if (bat.HasBattery)
                    {
                        AddKv(batPanel, "Charge / Mode", $"{bat.ChargePercent}%  |  {bat.PowerMode} ({bat.AcState})", labelWidth: 110);
                        AddKv(batPanel, "Health / Wear", bat.DesignCapacityMwh > 0 ? $"{bat.HealthPercent}% (wear {bat.WearPercent}%)" : "Not exposed", labelWidth: 110);
                        AddKv(batPanel, "Capacity", bat.DesignCapacityMwh > 0 ? $"{bat.FullCapacityMwh:0} / {bat.DesignCapacityMwh:0} mWh" : "N/A", labelWidth: 110);
                        AddKv(batPanel, "Voltage / Rate", $"{bat.VoltageV:0.00} V  |  {bat.ChargeRateW:0.00} W", labelWidth: 110);
                    }
                    else AddKv(batPanel, "Battery", "No battery reported (AC / Desktop)", labelWidth: 110);
                    if (bat.ThermalZones.Count > 0)
                        AddKv(batPanel, "ACPI Thermals", string.Join(" · ", bat.ThermalZones.Select(t => $"{t.Celsius:0.0}°C ({t.Status})")), labelWidth: 110);
                });
            });
        }

        planBar.Children.Add(MakeButton("Activate Scheme", (_, _) =>
        {
            if (planGrid.SelectedItem is not PowerPlanRow pr) return;
            var (_, msg) = DiagnosticsEngine.SetPowerSchemeNative(pr.Guid, pr.Name);
            SetStatus(msg); ShowInfo("Power Scheme", msg); LoadPlans(true);
        }, "FluentPrimaryButton"));
        planBar.Children.Add(MakeButton("Provision Ultimate Performance", (_, _) =>
        {
            var (_, msg) = DiagnosticsEngine.AddAndActivateUltimatePerformance();
            SetStatus(msg); ShowInfo("Power Scheme", msg); LoadPlans(true);
        }));
        planBar.Children.Add(MakeButton("Power Requests", async (_, _) => ShowDetailDialog("Active Power Requests (powercfg /requests)", await DiagnosticsEngine.GetPowerRequestsAsync())));
        planBar.Children.Add(MakeButton("Export HTML Battery Report", async (_, _) =>
        {
            var dlg = new SaveFileDialog { Filter = "HTML Report (*.html)|*.html", FileName = $"WNTDC_BatteryReport_{DateTime.Now:yyyyMMdd_HHmmss}.html" };
            if (dlg.ShowDialog(this) != true) return;
            var (_, msg) = await DiagnosticsEngine.GenerateBatteryReportAsync(dlg.FileName);
            SetStatus(msg); ShowInfo("Battery Report", msg);
        }));
        LoadPlans(forceRefresh); LoadPowerTelemetry();
        DockPanel.SetDock(pwrTop, Dock.Top); pwrDock.Children.Add(pwrTop);
        DockPanel.SetDock(planBar, Dock.Top); pwrDock.Children.Add(planBar);
        pwrDock.Children.Add(MakeCard(planGrid, new Thickness(8)));
        tabs.Items.Add(new TabItem { Header = "GPU, Power & Battery", Content = pwrDock });

        // Tab 2: ETW / WPR Trace Capture
        var etwDock = new DockPanel();
        var etwBar = new WrapPanel { Margin = new Thickness(0, 0, 0, 6) };
        var etwBox = new TextBox { IsReadOnly = true, TextWrapping = TextWrapping.Wrap, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Background = new SolidColorBrush(ColRecessed), Foreground = new SolidColorBrush(ColValue), BorderThickness = new Thickness(0), FontFamily = MonoFont, FontSize = 11.2, Padding = new Thickness(10), Text = "Querying WPR & ETW session state..." };
        bool etwLoaded = false;
        async void RefreshEtw()
        {
            etwLoaded = true;
            var txt = await _engine.GetEtwStatusAsync();
            if (_pageGen == gen) etwBox.Text = txt;
        }
        etwBar.Children.Add(MakeButton("Start GeneralProfile Trace", async (_, _) =>
        {
            var (_, msg) = await _engine.StartWprTraceAsync();
            SetStatus(msg); UpdateKpis(); RefreshEtw();
        }, "FluentPrimaryButton"));
        etwBar.Children.Add(MakeButton("Stop & Commit Trace", async (_, _) =>
        {
            var (_, msg) = await _engine.StopWprTraceAsync();
            SetStatus(msg); UpdateKpis(); ShowInfo("ETW Capture", msg); RefreshEtw();
        }, "FluentDangerButton"));
        etwBar.Children.Add(MakeButton("Refresh Status", (_, _) => RefreshEtw()));
        DockPanel.SetDock(etwBar, Dock.Top); etwDock.Children.Add(etwBar);
        etwDock.Children.Add(MakeCard(etwBox, new Thickness(8)));
        tabs.Items.Add(new TabItem { Header = "ETW / WPR Capture", Content = etwDock });

        // Tab 3: Component Store & File Integrity (DISM / SFC)
        var siDock = new DockPanel();
        var siBar = new WrapPanel { Margin = new Thickness(0, 0, 0, 6) };
        var siBox = new TextBox { IsReadOnly = true, TextWrapping = TextWrapping.Wrap, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Background = new SolidColorBrush(ColRecessed), Foreground = new SolidColorBrush(ColValue), BorderThickness = new Thickness(0), FontFamily = MonoFont, FontSize = 11.2, Padding = new Thickness(10) };
        siBox.Text = "Execute read-only verification (DISM /CheckHealth followed by SFC /verifyonly). No repairs or modifications are performed.";
        siBar.Children.Add(MakeButton("Run DISM CheckHealth + SFC /verifyonly", async (_, _) =>
        {
            if (MessageBox.Show(this, "Execute DISM /CheckHealth and SFC /verifyonly?\nSFC may take several minutes and requires elevation.", "Confirm Verification", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
            siBox.Clear();
            SetStatus("Executing DISM + SFC read-only integrity check...");
            await DiagnosticsEngine.RunSystemIntegrityAsync(line => Dispatcher.Invoke(() => { siBox.AppendText(line + "\r\n"); siBox.ScrollToEnd(); }));
            SetStatus("DISM & SFC verification completed.");
        }, "FluentPrimaryButton"));
        DockPanel.SetDock(siBar, Dock.Top); siDock.Children.Add(siBar);
        siDock.Children.Add(MakeCard(siBox, new Thickness(8)));
        tabs.Items.Add(new TabItem { Header = "DISM & SFC Verify", Content = siDock });

        // Tab 4: Diagnostic Toolchain Inventory
        var diDock = new DockPanel();
        var diBar = new WrapPanel { Margin = new Thickness(0, 0, 0, 6) };
        var diGrid = MakeGrid(("Executable", "Name", 145), ("Status", "Status", 86), ("Purpose", "Description", 290), ("Resolved Path", "Path", 0));
        bool diLoaded = false;
        void LoadTools()
        {
            diLoaded = true;
            _ = Task.Run(() =>
            {
                var list = DiagnosticsEngine.GetToolchainInventory(forceRefresh);
                Dispatcher.Invoke(() => { if (_pageGen == gen) diGrid.ItemsSource = list; });
            });
        }
        diBar.Children.Add(MakeButton("Execute Selected Tool", (_, _) =>
        {
            if (diGrid.SelectedItem is not ToolRow t || !t.Found) { ShowInfo("Toolchain", "Select a FOUND executable first."); return; }
            try { Process.Start(new ProcessStartInfo(t.Path) { UseShellExecute = true }); SetStatus($"Launched {t.Name}"); }
            catch (Exception ex) { ShowError("Launch Failed", ex.Message); }
        }, "FluentPrimaryButton"));
        diBar.Children.Add(MakeButton("Open Directory", (_, _) => { if (diGrid.SelectedItem is ToolRow t && t.Found) AppDiscovery.OpenInExplorer(t.Path); }));
        DockPanel.SetDock(diBar, Dock.Top); diDock.Children.Add(diBar);
        diDock.Children.Add(MakeCard(diGrid, new Thickness(8)));
        tabs.Items.Add(new TabItem { Header = "Diagnostic Toolchain", Content = diDock });

        tabs.SelectionChanged += (_, _) =>
        {
            switch (tabs.SelectedIndex)
            {
                case 1 when !etwLoaded: RefreshEtw(); break;
                case 3 when !diLoaded: LoadTools(); break;
            }
        };
        if (initialTab > 0 && initialTab < tabs.Items.Count) tabs.SelectedIndex = initialTab;

        return tabs;
    }

    // =========================================================================
    // FULL ENTERPRISE AUDIT EXPORT (JSON / TXT)
    // =========================================================================
    private void ExportAudit_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new SaveFileDialog
        {
            Filter = "JSON Audit Report (*.json)|*.json|Text Audit Report (*.txt)|*.txt",
            FileName = $"WNTDC_Audit_{Environment.MachineName}_{DateTime.Now:yyyyMMdd_HHmmss}.json"
        };
        if (dlg.ShowDialog(this) != true) return;
        var outPath = dlg.FileName;
        var isTxt = Path.GetExtension(outPath).Equals(".txt", StringComparison.OrdinalIgnoreCase);
        var appCount = _appsCache.Count;
        var topCpu = _lastTopCpu.ToList();
        var topRam = _lastTopRam.ToList();
        SetStatus("Compiling enterprise audit report...");
        _ = Task.Run(() =>
        {
            try
            {
                var report = DiagnosticsEngine.BuildFullAuditReport(isTxt, appCount, topCpu, topRam);
                File.WriteAllText(outPath, report);
                Dispatcher.Invoke(() =>
                {
                    SetStatus($"Audit report exported: {outPath}");
                    ShowInfo("Audit Export Complete", $"Report saved to:\n{outPath}");
                });
            }
            catch (Exception ex)
            {
                Dispatcher.Invoke(() => ShowError("Export Failed", ex.Message));
            }
        });
    }
}

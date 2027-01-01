<p align="center">
  <img src="docs/assets/banner.jpg" alt="Windows NT Diagnostic Console v5.6.0 Banner" width="100%" />
</p>

<h1 align="center">Windows NT Diagnostic Console (WNTDC) v5.6.0</h1>

<p align="center">
  <strong>Enterprise-grade, zero-PowerShell native Windows diagnostics & telemetry console built with .NET 10 WPF, Win32 P/Invoke, Registry, WMI/CIM, COM & PDH.</strong>
</p>

<p align="center">
  <a href="#build-from-source"><img src="https://img.shields.io/badge/.NET-10.0%20WPF-6098F5?style=flat-square&logo=dotnet&logoColor=white" alt=".NET 10 WPF" /></a>
  <img src="https://img.shields.io/badge/Platform-Windows%2010%20%7C%2011%20(x64)-0D1015?style=flat-square&logo=windows11&logoColor=6098F5" alt="Windows 10/11 x64" />
  <img src="https://img.shields.io/badge/PowerShell-Zero%20Runtime-3FA36C?style=flat-square" alt="Zero PowerShell" />
  <img src="https://img.shields.io/badge/License-MIT-9AA6B8?style=flat-square" alt="MIT License" />
  <img src="https://img.shields.io/badge/Single--File-Self--Contained-6098F5?style=flat-square" alt="Single-File Release" />
</p>

---

## Overview

**Windows NT Diagnostic Console (WNTDC)** brings every diagnostic module from the original `Windows_NT_Diagnostic_Console_v5_5.ps1` script into a fast, interactive, dark enterprise desktop executable â€” **with zero `powershell.exe` or `pwsh.exe` runtime invocations**.

Instead of shelling out to slow script cmdlets or static text dumps, WNTDC queries Windows NT subsystems directly through native APIs, renders real-time telemetry with `Cascadia Mono` precision, and provides interactive tooling across 10 sidebar workspaces.

## Preview

<p align="center">
  <img src="docs/assets/screenshot-dashboard.png?v=5.6.0" alt="WNTDC Enterprise Dark Console Preview" width="100%" />
</p>

> *Note: Screenshot captured from a live Windows 11 Pro host running WNTDC v5.6.0 — featuring the vector SVG/ICO emblem in the title bar, sidebar, and taskbar, default Read-Only guard, Audit Log button, collapsible 1m/5m/30m telemetry sparklines, and [Measured] GPU reporting.*

## Key Capabilities

| Workspace | Included Tabs & Interactive Features |
| --- | --- |
| **System Telemetry** | Full-height 3-column live matrix (OS/Kernel, SMBIOS, CPU/Cache, DRAM/Executive Pools, WDDM/NVML GPU, Storage/IOPS, Network/L2/L3, Ring-0 Dispatcher/Sockets/SCM, Power/Battery/ACPI Thermals, Security/TPM/Firewall/Servicing), 4 live utilization gauges (`CPU`, `RAM Commit`, `Volume C:`, `GPU`), clickable **Top 5 CPU & Memory Consumers**, and 13 direct deep-link action buttons. |
| **Application Inventory** | Indexed third-party binaries, running state detection, search, and launching. |
| **Process & Modules** | Process inventory, guarded termination, executable path inspection, and live mapped PE modules/DLL enumeration. |
| **Compute & Kernel** | Memory Pressure & Latency, CPU Topology & Threads, PDH & DPC/ISR Samplers, and CPU/Memory Microbenchmark. |
| **Network Stack & DNS** | DNS Matrix & Policy (with selected adapter telemetry strip & direct UDP:53 cache-busting benchmark), TCP Socket Table, ARP Cache & Hosts, WLAN Radio & Drivers, and SMB Shares & Sessions. |
| **Security & Identity** | Posture & Listening Ports, SHA-256 & Authenticode (`WinVerifyTrust`), Firewall Policy (`HNetCfg.FwPolicy2`), Principals & Privileges, and Code Integrity Log. |
| **Storage & Hardware** | Logical Volumes, Physical Disk Health, Hardware Inventory, PCIe & USB Topology, and Safe Temp Artifact Purge. |
| **Services & Automation** | SCM Services control, Autorun Persistence (Registry), Scheduled Tasks, and Drivers & PnP Integrity. |
| **Event Logs & Forensics** | System Event Log (XML detail inspector, DCOM 10016 filter), Reliability Audit, Crash Dumps & Bugchecks (`MDMP`/`PAGEDU64`), OS Internals & Servicing KBs, and UEFI & BCD Store. |
| **Power, ETW & Tools** | GPU, Power & Battery (`nvidia-smi` + ACPI thermal zones), ETW / WPR Capture, DISM & SFC Verify, and Diagnostic Toolchain inventory. |

## Native Architecture (Zero PowerShell)

| Subsystem | Native Library / API | Direct Calls |
| --- | --- | --- |
| CPU, Memory, Uptime, Power | `kernel32.dll` | `GetSystemTimes`, `GlobalMemoryStatusEx`, `GetTickCount64`, `GetSystemPowerStatus` |
| Commit, Kernel Pool, Handles, DLLs | `psapi.dll` | `GetPerformanceInfo`, `EnumProcessModulesEx` |
| Tokens, Privileges & SCM Services | `advapi32.dll` | `OpenProcessToken`, `GetTokenInformation`, `LookupPrivilegeNameW`, `OpenSCManagerW`, `EnumServicesStatusExW` |
| Adapters, ARP & TCP/UDP Sockets | `iphlpapi.dll` | `GetAdaptersAddresses`, `GetIpNetTable`, `GetExtendedTcpTable` |
| DNS Cache Flush & Latency | `dnsapi.dll` / `UdpClient` | `DnsFlushResolverCache`, direct UDP:53 cache-busting probes |
| SHA-256 & Authenticode | `wintrust.dll` | `WinVerifyTrust`, `SHA256.HashData`, `X509Certificate2` |
| Power Schemes & Thermals | `powrprof.dll` | `PowerGetActiveScheme`, `PowerSetActiveScheme`, `CallNtPowerInformation` |
| Event Logs & Reliability | `wevtapi.dll` | `EventLogReader` (`System`, `Application`, `CodeIntegrity/Operational`) |
| Wi-Fi Radio | `wlanapi.dll` | `WlanOpenHandle`, `WlanEnumInterfaces`, `WlanQueryInterface` |
| OS, SMBIOS, Firewall, TPM | `Registry` / `COM` / `WMI` | Direct `HKLM`/`HKCU` keys, `HNetCfg.FwPolicy2`, `Win32_Tpm`, `DeviceGuard` |
| Fluent Dark Titlebar | `dwmapi.dll` | `DwmSetWindowAttribute` (`DWMWA_USE_IMMERSIVE_DARK_MODE`) |

## Build From Source

### Prerequisites
- Windows 10 or Windows 11 (x64)
- [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0)

### Publish Single-File Release EXE

```cmd
dotnet publish WNTDC.csproj -c Release -o publish\win-x64
publish\win-x64\WindowsNTDiagnosticConsole.exe
```

`WNTDC.csproj` is preconfigured for:
- `win-x64` self-contained single-file executable (no separate Windows App Runtime required)
- Single-file compression + ReadyToRun + TieredPGO (`OptimizationPreference=Speed`)
- Embedded octagonal enterprise logo (`Assets/WNTDC-logo.jpg`)

### Automated GitHub Actions Build

This repository includes `.github/workflows/build.yml`. Every push to `main` (or manual workflow run) compiles `WindowsNTDiagnosticConsole.exe` on `windows-latest`, generates `SHA256SUMS.txt`, and uploads both as downloadable workflow artifacts. Pushing a version tag (e.g., `WNTDC_v5.6.0`) automatically publishes a GitHub Release with attached binaries.

## Repository Layout

```text
.
â”œâ”€â”€ .github/
â”‚   â”œâ”€â”€ workflows/build.yml          # Automated .NET 10 win-x64 build & release pipeline
â”‚   â”œâ”€â”€ ISSUE_TEMPLATE/              # Bug report & feature request forms
â”‚   â””â”€â”€ PULL_REQUEST_TEMPLATE.md
â”œâ”€â”€ Assets/
â”‚   â””â”€â”€ WNTDC-logo.jpg               # Embedded application logo
â”œâ”€â”€ docs/
â”‚   â”œâ”€â”€ assets/
â”‚   â”‚   â”œâ”€â”€ banner.jpg               # README hero & GitHub social preview (upload in Repo Settings)
â”‚   â”‚   â”œâ”€â”€ wntdc-logo.jpg           # High-contrast emblem avatar
â”‚   â”‚   â””â”€â”€ screenshot-dashboard.png # Live Windows 11 console screenshot
â”‚   â”œâ”€â”€ legacy/
â”‚   â”‚   â””â”€â”€ Windows_NT_Diagnostic_Console_v5_5.ps1
â”‚   â””â”€â”€ BUILD_WINDOWS_EXE.md
â”œâ”€â”€ App.xaml / App.xaml.cs           # Dark enterprise resource dictionary & startup
â”œâ”€â”€ AppDiscovery.cs                  # Fast installed application indexer
â”œâ”€â”€ DiagnosticsEngine.cs             # Native Win32 / WMI / COM / PDH / NVML telemetry engine
â”œâ”€â”€ MainWindow.xaml / .xaml.cs       # Enterprise shell, Dashboard, Apps, Processes, Perf, Network
â”œâ”€â”€ MainWindow.Pages.cs              # Security, Storage, Services, Events, Power/ETW/Tools
â”œâ”€â”€ Models.cs                        # Strongly-typed telemetry & grid row models
â”œâ”€â”€ NativeMethods.cs                 # P/Invoke declarations
â”œâ”€â”€ WNTDC.csproj                     # .NET 10 single-file optimized project file
â”œâ”€â”€ app.manifest                     # Windows DPI & UAC manifest
â”œâ”€â”€ .gitignore
â”œâ”€â”€ .editorconfig
â”œâ”€â”€ CHANGELOG.md
â”œâ”€â”€ CONTRIBUTING.md
â”œâ”€â”€ SECURITY.md
â””â”€â”€ LICENSE
```

## GitHub Social Preview Setup

1. Open your repository on GitHub â†’ **Settings** â†’ **General** â†’ **Social preview**.
2. Click **Edit** â†’ **Upload an image...** and select `docs/assets/banner.jpg`.
3. Recommended repository **About** description:
   > `Enterprise-grade, zero-PowerShell Windows NT Diagnostic Console built with .NET 10 WPF, Win32 P/Invoke, Registry, WMI/COM & PDH.`
4. Recommended GitHub **Topics**:
   `windows` `diagnostics` `telemetry` `dotnet` `wpf` `win32` `sysinternals` `csharp` `monitoring` `enterprise`

## License

Licensed under the [MIT License](LICENSE). Copyright Â© 2026 xudayarx299x.

## v5.6.0 Technical Audit & Hardening Highlights

- **Read-Only by Default**: System-modifying actions (kill process, service control, DNS change, temp cleanup, power scheme) are blocked until **Read-Only** is unchecked in the header and logged via the **Audit Log** button.
- **Diagnostic Result Model & Logging**: Structured `DiagnosticResult<T>`, WMI error classification, and rotating `%LocalAppData%\WNTDC\wntdc-diagnostics.log`.
- **Telemetry History Charts**: Collapsible `1m` / `5m` / `30m` sparkline strip backed by a fixed 1800-slot ring buffer (nullable sensors avoid plotting unsupported hardware as `0`).
- **Multi-Vendor GPU Telemetry**: Supports NVIDIA (`nvidia-smi`), AMD, and Intel WDDM counters with explicit `[Measured]` / `[WDDM]` / `[N/A]` origin tags.
- **Native Resource Safety**: `SafeHandle`/`SafeHGlobalBuffer` wrappers, `ERROR_INSUFFICIENT_BUFFER` / `ERROR_MORE_DATA` retries, `WinVerifyTrust` cleanup, and x64 struct layout tests.
- **CI, Tests & Audit**: See [`docs/AUDIT_AND_ROADMAP.md`](docs/AUDIT_AND_ROADMAP.md) and run `dotnet test tests/WNTDC.Tests/WNTDC.Tests.csproj -c Release`.


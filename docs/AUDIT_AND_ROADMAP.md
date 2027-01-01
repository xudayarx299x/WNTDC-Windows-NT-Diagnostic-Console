# WNTDC v5.6.0 — Technical Audit & Development Roadmap Status

Target: `.NET 10` / `WPF` / `Windows x64` (zero PowerShell runtime invocations)

## Concrete Defects Found & Fixed in v5.6.0

1. **Silent exception handling & missing diagnostic result model**
   - Added `DiagnosticResult<T>` (`Success`, `Status`, `Data`, `ErrorCode`, `ErrorMessage`, `Timestamp`, `Duration`, `Source`) distinguishing `Success`, `Empty`, `PermissionDenied`, `ApiFailure`, `Timeout`, `Unsupported`, and `Cancelled`.
   - Added thread-safe `DiagnosticLogger` (bounded 500-entry ring buffer + 2 MB rotated `%LocalAppData%\WNTDC\wntdc-diagnostics.log`) and `AuditAction(...)` entries.
   - Added `QueryWmiResult()` returning `DiagnosticResult<List<ManagementObject>>` with full disposal of collections and partial results.

2. **Native API & unmanaged memory/handle audit**
   - `VerifyBinarySignature`: fixed unmanaged Unicode string leak by calling `Marshal.DestroyStructure<WinTrustFileInfo>` before freeing buffer; added `WTD_STATEACTION_VERIFY` + `WTD_STATEACTION_CLOSE` cleanup; switched PE Authenticode extraction to `X509Certificate.CreateFromSignedFile` with narrowly scoped `#pragma warning disable SYSLIB0057`.
   - `WinTrustData`: added trailing `pSignatureSettings` field to match Windows SDK ABI layout.
   - `GetSystemTimes`: changed parameters from `out long` to `out ulong` to prevent signed wraparound.
   - `GetIpNetTable` / `GetExtendedTcpTable` / `GetExtendedUdpTable`: added explicit `[MarshalAs(UnmanagedType.Bool)]` on `bOrder`, migrated buffers to `SafeHGlobalBuffer`, added 3× retry loop for `ERROR_INSUFFICIENT_BUFFER` (122), bounds-checked row counts against `(size - 4) / rowSize`, and cached PID→path lookups per call in `GetTcpConnections`.
   - `GetServices` & `GetKernelDrivers`: migrated to `SafeScmHandle` + `SafeHGlobalBuffer`, added 3× `ERROR_MORE_DATA` (234) retry loop with buffer cap, and logged registry/SCM errors.
   - `GetTokenPrivileges`: disposed `Process.GetCurrentProcess()`, migrated to `SafeWin32Handle` + `SafeHGlobalBuffer`, checked `ERROR_INSUFFICIENT_BUFFER` and `len > 4`, and bounds-checked privilege count.
   - `wlanapi.dll`: added `WlanOpenHandle`, `WlanCloseHandle`, `WlanEnumInterfaces`, and `WlanFreeMemory` declarations.

3. **Security & least-privilege controls**
   - Added `SecurityPolicy` defaulting to `ReadOnlyMode = true` (top-bar `Read-Only` checkbox).
   - Guarded destructive actions (`TerminateProcessSafe`, `ControlServiceNative`, `SetAdapterDnsAsync`, `FlushDnsNative`, `DeleteSelectedTempFiles`, `SetPowerSchemeNative`) behind `SecurityPolicy.CheckActionAllowed(...)` + `DiagnosticLogger.AuditAction(...)`.
   - Added `SecurityPolicy.ProtectedServices` blocklist in `ControlServiceNative` and polled `QueryServiceStatus` up to 6s during restarts instead of blind `Thread.Sleep(800)`.

4. **Telemetry history, modular sampling & WPF thread safety**
   - Added `TelemetryHistoryBuffer` (fixed 1800-slot ring buffer = 30m @ 1s) with nullable sensor fields so unsupported metrics are never plotted as misleading `0`.
   - Added collapsible 5-card `Polyline` sparkline strip (`1m` / `5m` / `30m`) on the Dashboard preserving the 3-column dark enterprise layout.
   - Added `SamplingScheduler` with per-job `Timer`, `CancellationTokenSource`, non-overlapping `SemaphoreSlim(1,1)` gate, and race-free deferred disposal (`InFlight` / `Stopped` counters).
   - Fixed cross-thread WPF access by tracking `_autoRefreshEnabled` as a `volatile bool` and dispatching `RefreshDashboardTelemetry` onto `Dispatcher.BeginInvoke`.

5. **GPU & hardware detection**
   - Added `GetUnifiedGpuMetricsAsync()` covering NVIDIA (`nvidia-smi`), AMD, and Intel via WMI `Win32_VideoController` and `Win32_PerfFormattedData_GPUPerformanceCounters_GPUEngine`.
   - Added `MetricOrigin` (`Measured`, `Estimated`, `Unavailable`) displayed in the UI as `[Measured]`, `[WDDM]`, or `[N/A]`.

6. **Application inventory discovery**
   - Replaced overly broad exclusions (`helper`, `service`, `agent`, blanket `Microsoft Corporation` ban) with narrow, targeted regexes plus an explicit allow-list (`Code`, `WindowsTerminal`, `wt`, `PowerToys`, `devenv`, `WinDbg`, `procexp`, `procmon`, `Autoruns`, `pwsh`, `dotnet`, `explorer`, `taskmgr`).
   - Added `AppDiscoveryConfig`, `Show Excluded` toggle, category filter, and `Source` / `Category` / `Exclusion Reason` columns.

7. **Build, analyzers & CI**
   - Removed global `<NoWarn>WPF0001;SYSLIB0057;CA1416</NoWarn>` from `WNTDC.csproj`.
   - Enabled `<Deterministic>true</Deterministic>`, `<ContinuousIntegrationBuild>`, `<EnableNETAnalyzers>true</EnableNETAnalyzers>`, and `<AnalysisLevel>latest-recommended</AnalysisLevel>`.
   - Upgraded `.github/workflows/build.yml` with `dotnet restore`, `dotnet list package --vulnerable --include-transitive`, Release build, `dotnet test`, reproducible publish (`SourceRevisionId`), `SOURCE_REV.txt`, `SHA256SUMS.txt`, and tag-based GitHub Release uploads.

## Remaining Items Requiring Windows / Live Hardware Validation

Because the development container runs Linux without the `.NET 10` SDK, the following items were **statically validated only** and must be executed on Windows x64 or via GitHub Actions (`windows-latest`):

- Compiling `WindowsNTDiagnosticConsole.exe` (`dotnet publish -c Release -r win-x64 --self-contained true`) and reviewing any remaining `latest-recommended` analyzer notices.
- Running `dotnet test tests/WNTDC.Tests/WNTDC.Tests.csproj -c Release`.
- Verifying live runtime behavior under:
  - Standard user execution vs. elevated Administrator execution.
  - Missing/inaccessible WMI providers & unsupported GPU/thermal sensors (NVIDIA, AMD, Intel iGPU).
  - No network connection & multiple network adapters.
  - High process/thread counts, rapid workspace switching, and 30-minute continuous sessions.
  - Interrupted ETW/WPR traces and missing external utilities (`nvidia-smi`, `powercfg`).
  - Remaining low-risk empty `catch` blocks in `DiagnosticsEngine.cs` (43 remaining best-effort helper probes, e.g. optional registry/WMI fields) — convert incrementally to `DiagnosticLogger.Log` as needed after inspecting live logs.

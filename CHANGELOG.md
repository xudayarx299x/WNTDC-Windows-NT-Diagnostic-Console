# Changelog

All notable changes to **Windows NT Diagnostic Console (WNTDC)** are documented in this file.

## [5.5.0] - 2026-12-30

### Added
- Native **.NET 10 WPF** desktop console replacing PowerShell script execution with direct Win32 P/Invoke, Registry, WMI/CIM, COM, PDH, and EventLogReader calls (**zero `powershell.exe` / `pwsh.exe` runtime invocations**).
- Full-height, non-truncated **3-column Enterprise System Telemetry** dashboard with:
  - OS & Kernel Environment (Edition, Install Date, Version/Build, Arch/Firmware, Security Context, Hypervisor)
  - Platform & SMBIOS Firmware (Baseboard, System Model, Serial, BIOS Firmware, SMBIOS UUID, Uptime)
  - Processor & Cache Hierarchy (Package, Stepping/ID, Topology/VT-x, Live/Base Clock, P-Perf %, L1–L3 Cache)
  - Memory & Executive Pool Allocation (DRAM, Active Usage, Commit/Peak, DIMM/Type, Paged/Non-Paged Pools, Kernel Total & System Cache, Paging I/O, Pagefile/Peak)
  - Graphics & WDDM Subsystem (Primary/Secondary GPU, NVIDIA NVML VRAM/Temp/Power/Clocks/P-State, Live GPU Load gauge, Scanout/Hz, WDDM Driver, HAGS/Game Mode)
  - Storage & Block I/O (Physical bus, live Disk Health, Volume C: & other volumes, throughput, IOPS/active %)
  - Network Stack & L2/L3 Routing (NIC, IfIdx/MTU/DHCP, MAC, IPv4/GW, Primary & Secondary DNS, DNS Suffix, IPv6 summary, RX/TX rates, Link Speed/ICMP RTT)
  - Ring-0 Executive, Sockets & SCM (CtxSw, SysCall, HW Interrupts, Processor Queue, DPC/Privileged %, TCP/UDP endpoints, TCP churn, SCM services, indexed App Matrix)
  - Power, Battery & ACPI Thermals (Power scheme, AC/Charge, Battery Health & Wear, Design/Full capacity, Voltage/Rate, ACPI thermal zones)
  - Security Posture & Servicing (Secure Boot, VBS/HVCI, TPM spec version & activation state, per-profile Firewall status `Dom/Priv/Pub`, Defender EDR, Tamper Protection, CBS/QFE KBs)
- Interactive **clickable Top 5 CPU & Memory Consumers** launching the PE module & executable path inspector.
- Live **Selected Adapter Telemetry Strip** inside `Network Stack & DNS -> DNS Matrix & Policy`.
- Direct deep-linked Quick-Navigation Bar to all diagnostic modules (no keyboard shortcut prefix clutter).
- Complete dark enterprise theme (`#090B0E` / `#0D1015` / `#6098F5`, sharp 2–3px corners, `Cascadia Mono` numeric columns) including custom-styled dark dropdowns, tabs, grids, dialogs, and scrollbars.
- Locale-safe (`InvariantCulture`) GPU load parsing and guarded Disk Health status coloring.
- Synced top KPI strip and column 3 `CPU Load` gauge value.
- Single-file, compressed, ReadyToRun + TieredPGO `win-x64` publish configuration and automated GitHub Actions workflow.

### Removed
- Eliminated the cramped bottom multi-tab deck from the main Dashboard to maximize vertical telemetry density.
- Removed explicit `System.Diagnostics.EventLog` PackageReference (`NU1510` warning resolved).
- Removed all `powershell.exe` / `pwsh.exe` runtime dependencies.

# Contributing to WNTDC

Contributions are welcome! Please follow these architectural constraints to keep the console fast, deterministic, and enterprise-grade:

1. **Zero PowerShell at runtime**: Never shell out to `powershell.exe` or `pwsh.exe`. Use direct Win32 P/Invoke (`NativeMethods.cs`), `Microsoft.Win32.Registry`, WMI/CIM (`System.Management`), COM, `pdh.dll`, or `EventLogReader`.
2. **Dark enterprise UI consistency**: Stick to the existing color palette (`#090B0E` sidebar, `#0D1015` workspace, `#12161D` cards, `#222834` borders, `#6098F5` accent), sharp `2–3px` corners, and `Cascadia Mono` for telemetry readouts. Avoid bright/white default WPF popups or controls.
3. **Read-only by default**: Destructive or system-modifying operations (terminating processes, flushing DNS, changing DNS servers, starting/stopping services, temp cleanup) must remain explicit user-initiated actions with clear confirmation and protected-system guards.
4. **Verify on Windows**: Build and test locally before opening a pull request:
   ```cmd
   dotnet publish WNTDC.csproj -c Release -o publish\win-x64
   ```
5. **No shortcut clutter**: Keep button and navigation labels clean without single-letter prefix codes.

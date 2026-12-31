# Build Windows NT Diagnostic Console (.exe)

This native **.NET 10 WPF (Windows 11 Fluent UI Dark) + Win32 P/Invoke + Registry + WMI/COM** desktop application ports all modules from `Windows_NT_Diagnostic_Console_v5_5.ps1` with **zero PowerShell (`pwsh.exe` / `powershell.exe`)** invocations.

## Build Locally on Windows (.NET 10 SDK)

```cmd
dotnet publish WNTDC.csproj -c Release -o publish\win-x64
```

Output executable: `publish\win-x64\WindowsNTDiagnosticConsole.exe`

The `.csproj` already enables:
- Single-file self-contained `win-x64` executable
- Embedded Fluent shield logo (`Assets\WNTDC-logo.jpg`)
- Single-file compression + ReadyToRun + TieredPGO + Speed optimization
- No external Windows App Runtime required

## GitHub Actions

Place `build.yml` under `.github/workflows/build.yml`, push to GitHub, and download the compiled `WindowsNTDiagnosticConsole.exe` artifact from the Actions tab.

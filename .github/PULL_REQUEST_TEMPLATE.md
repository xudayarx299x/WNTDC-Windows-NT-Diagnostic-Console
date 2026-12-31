## Summary
Describe what changed and which diagnostic module or telemetry panel is affected.

## Checklist
- [ ] Zero `powershell.exe` / `pwsh.exe` runtime invocations added
- [ ] Dark enterprise UI palette preserved (`#0D1015` / `#090B0E` / `#6098F5`, sharp 2–3px corners)
- [ ] Verified with `dotnet publish WNTDC.csproj -c Release -o publish\win-x64` on Windows
- [ ] No hardcoded secrets, credentials, or destructive default actions

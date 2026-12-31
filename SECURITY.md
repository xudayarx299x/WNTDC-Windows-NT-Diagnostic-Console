# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 5.5.x   | Yes       |

## Safety Guarantees

- **Zero PowerShell execution** at runtime eliminates script-injection and execution-policy attack surfaces.
- **Guarded actions**: Process termination protects critical Windows NT images (`System`, `smss`, `csrss`, `lsass`, `services`, `wininit`, `dwm`, etc.). Temp cleanup targets only user-selected aged artifacts and skips reparse points.
- **Authenticode verification**: Uses native `wintrust.dll` (`WinVerifyTrust`) and `SHA256.HashData` without modifying target files.
- **Privilege transparency**: The manifest requests `asInvoker` by default or reports the active token context accurately (`Administrator (Elevated)` vs `Standard User`).

## Reporting a Vulnerability

Please report security issues privately through GitHub Security Advisories or open a minimal issue requesting a private contact channel. Do not post sensitive memory dumps, serials, or credentials in public issues.

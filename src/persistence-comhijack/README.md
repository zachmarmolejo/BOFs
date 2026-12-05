# persistence-comhijack

COM CLSID Hijacking Persistence BOF (MITRE ATT&CK T1546.015).

Creates or removes a per-user COM object override under
`HKCU\Software\Classes\CLSID\` so that when a target CLSID is
instantiated, the specified DLL is loaded instead of (or before) the
legitimate one.

## Build

Requires `x86_64-w64-mingw32-gcc`.

```bash
make
```

Produces `comhijack.o`.

## Usage

### Arguments

| # | Name | Type | Description |
|---|------|------|-------------|
| 1 | action | int | `0` = create, `1` = remove |
| 2 | clsid | wide string | Target CLSID (e.g. `{BDB57FF2-79B9-4205-9447-F5FE85F37312}`) |
| 3 | dllpath | wide string | Full path to payload DLL (create only) |

### Cobalt Strike

```text
# Create hijack
beacon> inline-execute /path/to/comhijack.o 0 {BDB57FF2-79B9-4205-9447-F5FE85F37312} C:\Users\Public\payload.dll

# Remove hijack
beacon> inline-execute /path/to/comhijack.o 1 {BDB57FF2-79B9-4205-9447-F5FE85F37312}
```

Pack arguments as: `bii` (int32) + `bZZ` (two wide z-strings for
create) or `bii` + `bZ` (one wide z-string for remove).

### Havoc

```text
# Create hijack
demon» inline-execute /path/to/comhijack.o 0 {BDB57FF2-79B9-4205-9447-F5FE85F37312} C:\Users\Public\payload.dll

# Remove hijack
demon» inline-execute /path/to/comhijack.o 1 {BDB57FF2-79B9-4205-9447-F5FE85F37312}
```

## Common Hijackable CLSIDs

These CLSIDs are frequently instantiated and are good candidates for
hijacking. The HKCU override takes precedence over HKCR/HKLM.

| CLSID | Description | Trigger |
|-------|-------------|---------|
| `{BDB57FF2-79B9-4205-9447-F5FE85F37312}` | Internet Explorer MIME filter | Loaded by Explorer.exe on shell startup |
| `{BCDE0395-E52F-467C-8E3D-C4579291692E}` | MMDeviceEnumerator | Loaded by most apps that use audio |
| `{4590F811-1D3A-11D0-891F-00AA004B2E24}` | WbemLocator (WMI) | Loaded by WMI queries from services/tasks |
| `{00021401-0000-0000-C000-000000000046}` | ShellLink | Loaded when shortcuts are resolved |
| `{F56F6FDD-AA9D-4618-A949-C1B91AF43B1A}` | TaskbarPin | Loaded by Explorer taskbar operations |

## OPSEC Considerations

- **No admin required** — writes to HKCU only, which the current user
  owns.
- **Survives reboots** — the registry key persists across logoffs and
  reboots.
- **Autoruns evasion** — Sysinternals Autoruns may not enumerate HKCU
  COM overrides by default; the user must enable "Hide Microsoft
  entries" unchecked and scan HKCU CLSID keys explicitly.
- **Detection surface** — EDR products may monitor
  `HKCU\Software\Classes\CLSID` writes. Registry auditing (Sysmon
  Event ID 12/13) will log key creation and value changes.
- **Cleanup** — always remove the hijack after the engagement using
  action `1`.
- **DLL requirements** — the payload DLL must export `DllMain` or the
  expected COM interface. A proxy DLL that forwards calls to the
  legitimate DLL is recommended to avoid breaking application
  functionality.

## How It Works

1. **Create**: writes `HKCU\Software\Classes\CLSID\<clsid>\InprocServer32`
   with the default value pointing to the payload DLL and
   `ThreadingModel` set to `Both`.
2. **Remove**: deletes the `ThreadingModel` value, default value,
   `InprocServer32` subkey, and the CLSID parent key.

When an application calls `CoCreateInstance` for the target CLSID,
Windows checks HKCU before HKCR/HKLM, loading the attacker-supplied
DLL.

## References

- [MITRE ATT&CK T1546.015 — Event Triggered Execution: Component Object Model Hijacking](https://attack.mitre.org/techniques/T1546/015/)
- [Microsoft — COM Registry Keys](https://docs.microsoft.com/en-us/windows/win32/com/com-registry-keys)

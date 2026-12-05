# persistence-service

Windows Service Persistence BOF (MITRE ATT&CK T1543.003).

Creates, modifies, or removes a Windows service via the Service Control
Manager (SCM) API for persistence or privilege escalation.

## Build

Requires `x86_64-w64-mingw32-gcc`.

```bash
make
```

Produces `service.o`.

## Usage

### Arguments

| # | Name | Type | Description |
|---|------|------|-------------|
| 1 | action | int | `0` = create, `1` = remove, `2` = modify |
| 2 | serviceName | wide string | Service registry name |
| 3 | displayName | wide string | Display name (create only; pass empty for remove/modify) |
| 4 | binaryPath | wide string | Full path to service binary (create/modify) |
| 5 | startType | int | `2` = AUTO_START, `3` = DEMAND_START, `4` = DISABLED |

### Cobalt Strike

```text
# Create a new auto-start service
beacon> inline-execute /path/to/service.o 0 MySvcName "My Service Display" C:\Windows\Temp\svc.exe 2

# Modify an existing service binary and start type
beacon> inline-execute /path/to/service.o 2 MySvcName "" C:\Windows\Temp\newsvc.exe 3

# Remove a service
beacon> inline-execute /path/to/service.o 1 MySvcName "" "" 0
```

Pack arguments as: `bii` (int32 action) + `bZZZ` (three wide z-strings)
+ `bii` (int32 startType).

### Havoc

```text
# Create a new auto-start service
demon» inline-execute /path/to/service.o 0 MySvcName "My Service Display" C:\Windows\Temp\svc.exe 2

# Modify an existing service binary and start type
demon» inline-execute /path/to/service.o 2 MySvcName "" C:\Windows\Temp\newsvc.exe 3

# Remove a service
demon» inline-execute /path/to/service.o 1 MySvcName "" "" 0
```

## Actions

### Create (action 0)

Creates a new service with `SERVICE_WIN32_OWN_PROCESS` type. The service
runs as `LocalSystem` by default. Requires `SC_MANAGER_CREATE_SERVICE`
privilege (administrator).

### Remove (action 1)

Marks the service for deletion. The service is removed after all handles
to it are closed and the service is stopped. Only `serviceName` is
required; other arguments are ignored.

### Modify (action 2)

Changes the binary path and/or start type of an existing service. This
is the preferred approach over creating a new service — see OPSEC notes.

## OPSEC Considerations

- **Requires administrator** — all SCM operations that create or modify
  services require elevated privileges.
- **Event Log 7045** — service creation is logged in the System event
  log as Event ID 7045 ("A service was installed in the system"). This
  is a high-fidelity detection indicator.
- **Prefer modification over creation** — modifying an existing,
  legitimate but rarely-used service (action 2) avoids the 7045 event
  and blends in with the existing service list. Event ID 7040 (service
  config change) is less commonly monitored.
- **Service names** — choose service names that blend in with existing
  Windows services. Avoid obviously suspicious names.
- **Binary path** — the binary path is visible in `sc qc <name>` and
  the Services MMC snap-in. Consider using a service that runs a
  legitimate-looking path or use `svchost.exe -k` patterns.
- **Cleanup** — always remove or restore modified services after the
  engagement using action 1 or by restoring the original binary path
  with action 2.
- **Detection** — EDR products commonly monitor `CreateServiceW` and
  `ChangeServiceConfigW` calls. Sysmon can log service creation events.
  The Windows Security event log may also record service-related
  operations under Event ID 4697.

## Start Type Reference

| Value | Constant | Description |
|-------|----------|-------------|
| 2 | `SERVICE_AUTO_START` | Starts automatically at boot |
| 3 | `SERVICE_DEMAND_START` | Starts only when explicitly started |
| 4 | `SERVICE_DISABLED` | Cannot be started |

## References

- [MITRE ATT&CK T1543.003 — Create or Modify System Process: Windows Service](https://attack.mitre.org/techniques/T1543/003/)
- [Microsoft — CreateServiceW](https://docs.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew)
- [Microsoft — ChangeServiceConfigW](https://docs.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-changeserviceconfigw)

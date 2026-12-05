# recon-security-products

Enumerate installed security products via WMI and known EDR service
names.  MITRE ATT&CK T1518.001 — Software Discovery: Security Software.

## Build

Requires `x86_64-w64-mingw32-gcc`.

```bash
make
```

Produces `secproducts.o`.

## Usage

```text
inline-execute /path/to/secproducts.o [verbosity]
```

| Argument | Type | Default | Description |
|---|---|---|---|
| `verbosity` | int | `0` | 0 = normal, 1 = verbose (shows failed queries) |

### Example Output

```text
[*] Security Product Enumeration
  Product Name                            Type          State       Path/Service
  --------------------------------------  ------------  ----------  --------------
  Windows Defender                        AntiVirus     Enabled     %ProgramFiles%\Windows Defender\MsMpEng.exe
  Norton Security                         AntiVirus     Disabled    C:\Program Files\Norton\NortonSecurity.exe
  Windows Firewall                        Firewall      Enabled     N/A
  CrowdStrike Falcon                      EDR/AV Svc    Running     csfalconservice
  Windows Defender                        EDR/AV Svc    Running     WinDefend

[+] Enumeration complete.
```

## What It Checks

1. **AntiVirus products** — `SELECT * FROM AntiVirusProduct` in
   `root\SecurityCenter2`.  Returns display name, productState bitmask,
   and path to the signed executable.

2. **Firewall products** — `SELECT * FROM FirewallProduct` in
   `root\SecurityCenter2`.  Returns display name and productState.

3. **Known EDR/AV services** — Opens the Service Control Manager and
   probes for well-known service names:

   | Service Name | Product |
   |---|---|
   | `csfalconservice` | CrowdStrike Falcon |
   | `SentinelAgent` | SentinelOne |
   | `WinDefend` | Windows Defender |
   | `CbDefense` / `CbDefenseSensor` | Carbon Black |
   | `winlogbeat` / `elastic-agent` | Elastic |
   | `cyserver` | Cortex XDR |
   | `MsMpSvc` | Microsoft Antimalware |
   | `Tanium` | Tanium |
   | `SepMasterService` | Symantec Endpoint |
   | `McAfeeFramework` | McAfee |

## OPSEC Notes

- **WMI queries** to `SecurityCenter2` are generally low-noise — they
  use the same code path as the Windows Security Center itself.
- **Service enumeration** via `OpenServiceW` with `SERVICE_QUERY_STATUS`
  is a standard API call and rarely triggers alerts.
- The BOF does **not** create processes, write files, or modify the
  registry.
- Some mature EDR products may flag rapid service enumeration in
  combination with other post-exploitation activity.

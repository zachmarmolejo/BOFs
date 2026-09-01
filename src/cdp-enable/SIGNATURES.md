# Signature matrix (lab)

Authorized lab / research only. Signatures are from public
[KingOfTheNOPs/CDP-Enable-BOF](https://github.com/KingOfTheNOPs/CDP-Enable-BOF).
Bytes are **not** invented.

## Chrome 152.0.7977.64 (Chrome for Testing, win64)

Existing Chrome arrays still unique-hit. Public CFT PDB was not available.

## Edge 151.0.4129.107

| Field | Value |
|---|---|
| Module | default-install `msedge.dll` |
| Size | 342107976 bytes |
| `SizeOfImage` | `0x147cb000` |
| Upstream tested | 151.0.4129.101 |

Masked search of existing arrays in `cdp_enable_bof.c`:

| Array | Hits | Unique | RVA |
|---|---|---|---|
| `EDGE_START_SIG` | 1 | yes | `0x31b9d04` |
| `EDGE_ENTRY1_SIG` | 1 | yes | `0x158b140` |
| `OPERATOR_NEW_SIG` | 1 | yes | `0x361eb50` |
| `CHROME_START_SIG` / `CHROME_ENTRY1_SIG` on this Edge DLL | 0 | expected | — |

**Conclusion:** Do not change Edge byte arrays for 151.0.4129.107. They still resolve uniquely.

## Build

TDM-GCC `x86_64-w64-mingw32-gcc` produced:

- `cdp_enable_bof.o` (11491 bytes)
- `cdp_enable_iso_bof.o` (11275 bytes)

Load `cdp_enable_bof.cna` in Cobalt Strike after copying it from upstream.
Edge-only smoke; Chrome was not on that host.

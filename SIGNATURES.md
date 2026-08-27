# Signature matrix (lab)

Authorized lab / research only. Signatures are from public
[KingOfTheNOPs/CDP-Enable-BOF](https://github.com/KingOfTheNOPs/CDP-Enable-BOF).
Bytes are **not** invented.

## Chrome 152.0.7977.64 (Chrome for Testing, win64)

Validated off-box (no Chrome on `desktop-b24sa78`). Existing Chrome arrays still unique-hit. See previous commit. Public CFT PDB missing.

## Edge 151.0.4129.107 (`desktop-b24sa78`)

| Field | Value |
|---|---|
| Path | `C:\Program Files (x86)\Microsoft\Edge\Application\151.0.4129.107\msedge.dll` |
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

## Build on `desktop-b24sa78`

TDM-GCC `x86_64-w64-mingw32-gcc` produced:

- `C:\Users\deadsec\Documents\Security\Lab\cdp-enable-bof\cdp_enable_bof.o` (11491 bytes)
- `C:\Users\deadsec\Documents\Security\Lab\cdp-enable-bof\cdp_enable_iso_bof.o` (11275 bytes)

Load `cdp_enable_bof.cna` in Cobalt Strike. No Chrome on this box; Edge-only smoke.

# Signature matrix (lab)

Authorized lab / research only. Signatures are from public
[KingOfTheNOPs/CDP-Enable-BOF](https://github.com/KingOfTheNOPs/CDP-Enable-BOF).
This repo records whether those bytes still uniquely match a current Chrome
build. Bytes are **not** invented.

## Chrome 152.0.7977.64 (Chrome for Testing, win64)

| Field | Value |
|---|---|
| Channel | Chrome for Testing Stable win64 |
| Download | `https://storage.googleapis.com/chrome-for-testing-public/152.0.7977.64/win64/chrome-win64.zip` |
| `chrome.dll` size | 297481216 bytes |
| `SizeOfImage` | `0x11e73000` |
| PDB | `chrome.dll.pdb` GUID `BCC013A7899E1C2E4C4C44205044422E` age `1` |
| Public PDB | **Missing** on `chromium-browser-symsrv` and `msdl.microsoft.com` (404). `find_start_server.py` was **not** used to mint new bytes. |

Masked search of the **existing** arrays in `cdp_enable_bof.c` / `cdp_enable_iso_bof.c` against this `chrome.dll` `.text`:

| Symbol / array | Hits | Unique | RVA |
|---|---|---|---|
| `CHROME_START_SIG` (`StartRemoteDebuggingServer`) | 1 | yes | `0x23ecac0` |
| `OPERATOR_NEW_SIG` | 1 | yes | `0x580f428` |
| `CHROME_ENTRY1_SIG` (`CreateForHttpServer`) | 1 | yes | `0x2ebae60` |
| iso `start_sig` | 1 | yes | `0x23ecac0` |
| iso `new_sig` | 1 | yes | `0x580f428` |
| iso `entry1_sig` | 1 | yes | `0x2ebae60` |
| iso `entry0_sig` | 0 | n/a (optional) | — |
| `EDGE_START_SIG` on this Chrome DLL | 0 | expected | — |

**Conclusion:** Do not change Chrome byte arrays for 152 CFT. They still resolve uniquely. Regeneration from PDB is blocked until an official `chrome.dll` whose PDB is on the Chromium symbol server is available (Windows lab: copy the branded Chrome `chrome.dll` and `symchk`).

## Edge

Not retargeted. No public `msedge.dll` was fetched here.

On a Windows lab box, copy `msedge.dll` from `Edge\Application\<version>\`, pull the PDB with `symchk` against `msdl.microsoft.com/download/symbols`, then run `find_start_server.py` and `find_cdp_inputs.py`. Copy `signature_c_initializer` into `EDGE_START_SIG` / `EDGE_START_MASK` only when `text_hits == 1`.

## Re-run on the next Chrome bump

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-lab.txt
# extract chrome.dll from Chrome for Testing win64 zip
.venv/bin/python scripts/validate_chrome_sigs.py
```

If a hit count is not exactly 1 for `CHROME_START_SIG` / `OPERATOR_NEW_SIG` / `CHROME_ENTRY1_SIG`, you need the matching PDB. Do not guess bytes.

# Lab notes

**Scope:** Authorized lab / research only. Do not point this at third-party systems or production browsers you do not own.

Upstream: https://github.com/KingOfTheNOPs/CDP-Enable-BOF

## Build

Clone upstream and copy `cdp_enable_bof.c`, `cdp_enable_iso_bof.c`, `beacon.h`,
and `cdp_enable_bof.cna` into this directory. Do not commit those files.

Needs mingw-w64:

```bash
make
```

Produces `cdp_enable_bof.o` and `cdp_enable_iso_bof.o`. Load `cdp_enable_bof.cna` in Cobalt Strike Script Manager.

## Run (authorized lab)

```text
cdp-enable chrome
cdp-enable chrome-iso
cdp-enable edge 9301
```

Default port is `9222`. `chrome` = ordinary process, `chrome-iso` = Chrome Windows Process Isolation.

Pair with https://github.com/KingOfTheNOPs/CDP-Toolkit over a lab SOCKS to the same host if you need a CDP client. Confirm the endpoint first:

```text
GET http://127.0.0.1:9222/json/version
```

If the BOF returns "Failed to resolve symbol signatures", run `scripts/validate_chrome_sigs.py` against that box's `chrome.dll` / `msedge.dll` and see SIGNATURES.md.

## Chrome 152 status

Existing Chrome signatures still unique-hit Chrome for Testing 152.0.7977.64.
Edge 151.0.4129.107 still unique-hits the existing Edge arrays.

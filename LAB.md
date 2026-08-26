# Lab notes

**Scope:** Zach's lab / research only. Do not point this at third-party systems or production browsers you do not own.

Upstream: https://github.com/KingOfTheNOPs/CDP-Enable-BOF

## Build

Needs mingw on Windows (or a mingw-w64 cross toolchain):

```powershell
mingw32-make
```

Produces `cdp_enable_bof.o` and `cdp_enable_iso_bof.o`. Load `cdp_enable_bof.cna` in Cobalt Strike Script Manager.

This Linux worker did **not** produce those objects.

## Run (his lab)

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
Edge is untested here.

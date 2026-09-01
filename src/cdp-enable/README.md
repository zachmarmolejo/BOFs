# cdp-enable

**LAB / RESEARCH ONLY.** Authorized professional red-team use. Not production. Not third-party targets.

Lab overlay on public [KingOfTheNOPs/CDP-Enable-BOF](https://github.com/KingOfTheNOPs/CDP-Enable-BOF) (GPL-3.0).
See [SIGNATURES.md](SIGNATURES.md) for the Chrome 152 / Edge 151 validation matrix, [LAB.md](LAB.md) to build and run, [HUNT.md](HUNT.md) for defender notes.

## Upstream C (not in this repo)

This overlay does **not** ship the BOF C sources. Clone upstream and copy these files here locally:

- `cdp_enable_bof.c`
- `cdp_enable_iso_bof.c`
- `beacon.h`
- `cdp_enable_bof.cna`

Then `make`. Do not commit those files (they are gitignored).

Chrome 152.0.7977.64 (Chrome for Testing win64) still unique-hits the existing Chrome signatures. Edge 151.0.4129.107 still unique-hits the existing Edge arrays. Signature **bytes were not changed**.

Cookie-dump helper `grab_cookies.py` is not required for signature work; confirm CDP with `GET http://127.0.0.1:9222/json/version`.

# lab-cdp-enable-bof

**LAB / RESEARCH ONLY.** Authorized professional red-team use in Zach Marmolejo's lab. Not production. Not third-party targets.

This is a lab overlay on public [KingOfTheNOPs/CDP-Enable-BOF](https://github.com/KingOfTheNOPs/CDP-Enable-BOF).
See [SIGNATURES.md](SIGNATURES.md) for the Chrome 152 validation matrix, [LAB.md](LAB.md) to run it, [HUNT.md](HUNT.md) for defender notes.

Vendored BOF source (Makefile, `cdp_enable_bof.c`, iso object, `.cna`) lives in this branch when present; if a file is missing, pull it from upstream. Chrome 152.0.7977.64 (Chrome for Testing win64) still unique-hits the existing Chrome signatures. Edge is not retargeted. No public PDB was available for this CFT build, so signature **bytes were not changed**.

Original README follows from upstream. Cookie-dump helper `grab_cookies.py` is not required for signature work; confirm CDP with `GET http://127.0.0.1:9222/json/version`.

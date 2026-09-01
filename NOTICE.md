# NOTICE

## Original work

`src/persistence-schedtask` and this repository's top-level files are
original work by Zach Marmolejo, licensed under MIT (see [LICENSE](LICENSE)).

## CDP-Enable overlay

`src/cdp-enable` is a lab overlay (signature notes, validator, hunt notes).
It does **not** include Beacon Object File C sources.

The BOF implementation lives upstream and is **GPL-3.0**:

- https://github.com/KingOfTheNOPs/CDP-Enable-BOF

Clone that repository and copy `cdp_enable_bof.c`, `cdp_enable_iso_bof.c`,
`beacon.h`, and `cdp_enable_bof.cna` into `src/cdp-enable` locally to build.
Do not commit those files here.

## Related third-party projects

These are not vendored. See their respective licenses.

- https://github.com/MazX0p/mssqlbof
- https://github.com/KingOfTheNOPs/SilentChrome-BOF
- https://github.com/KingOfTheNOPs/CDP-Toolkit
- https://github.com/trustedsec/CS-Situational-Awareness-BOF
- https://github.com/trustedsec/CS-Remote-OPs-BOF
- https://github.com/CCob/BOF.NET
- https://github.com/fortra/nanodump
- https://github.com/outflanknl/InlineWhispers
- https://github.com/chryzsh/awesome-bof

# BOFs

Public collection of Beacon Object Files. Authorized lab and professional
red-team use only.

| Module | C2 | Status |
|---|---|---|
| [src/persistence-schedtask](src/persistence-schedtask) | Havoc | Original scheduled-task persistence BOF |
| [src/cdp-enable](src/cdp-enable) | Cobalt Strike | Lab overlay on [KingOfTheNOPs/CDP-Enable-BOF](https://github.com/KingOfTheNOPs/CDP-Enable-BOF) (GPL-3.0). C sources are **not** in this repo |

## Framework Compatibility

**persistence-schedtask** was developed and tested against **Havoc C2**.
The included `beacon.h` uses the Cobalt Strike 4.5 BOF data/output API
(`BeaconDataParse`, `BeaconPrintf`, etc.) which Havoc implements.  It
should load in any framework that supports the CS BOF calling convention,
but only Havoc has been verified.

**cdp-enable** is an upstream Cobalt Strike BOF (see the CDP-Enable-BOF
repo).  The overlay in this repo adds signature validation tooling and
hunt notes only; it does not ship C sources.

### Tested versions

| Component | Version |
|---|---|
| Havoc C2 | 0.7 (demon agent) |
| Cobalt Strike beacon.h API | 4.5 |
| MinGW cross-compiler | x86\_64-w64-mingw32-gcc 12+ |

> **Note:** If loading `taskv2.o` in Cobalt Strike, use `beacon_inline_execute`
> (or the equivalent Aggressor helper) and pack arguments as three
> UTF-16 z-strings.  The API surface is compatible, but CS-specific
> testing has not been performed.

## Build

Requires `x86_64-w64-mingw32-gcc`.

```bash
make          # builds all BOF modules
make clean    # removes all .o artifacts
```

`make` descends into every `src/<name>/` directory that contains a
Makefile (except `cdp-enable`, which requires upstream C sources — see
that module's README).

## Shared Infrastructure

### `include/`

Shared headers that every BOF can use via `-I ../../include`:

| Header | Purpose |
|---|---|
| `beacon.h` | Unified CS 4.5 / Havoc 0.7 beacon compatibility header |
| `bof_common.h` | DFR macro, helper macros (`SAFE_RELEASE`, `BOF_LOG`, `CHECK_HR`), pre-declared KERNEL32/NTDLL/MSVCRT/ADVAPI32 imports |
| `syscalls.h` | Indirect syscall stubs with runtime SSN resolution (x64) |
| `bof.mk` | Shared Makefile fragment with hardened compiler and strip flags |

### `template/`

A copy-and-rename starting point for new BOFs, with:
- `bof_template.c` — `go()` entry, `BeaconDataParse`, cleanup pattern
- `Makefile` — uses `include/bof.mk`
- `README.md` — standard documentation sections

### Adding a new BOF

1. Copy `template/` to `src/<your-bof-name>/`.
2. Rename `bof_template.c` and update `SRC`/`OUT` in the Makefile.
3. Implement your logic in `go()`.
4. Add DFR imports for any Win32 functions you call.
5. Fill in the README (description, usage, arguments, OPSEC notes).
6. Run `make` from the repo root to verify the build.

## Related

Not vendored here. Check each project's license.

- [MazX0p/mssqlbof](https://github.com/MazX0p/mssqlbof)
- [KingOfTheNOPs/SilentChrome-BOF](https://github.com/KingOfTheNOPs/SilentChrome-BOF)
- [KingOfTheNOPs/CDP-Toolkit](https://github.com/KingOfTheNOPs/CDP-Toolkit)
- [trustedsec/CS-Situational-Awareness-BOF](https://github.com/trustedsec/CS-Situational-Awareness-BOF)
- [trustedsec/CS-Remote-OPs-BOF](https://github.com/trustedsec/CS-Remote-OPs-BOF)
- [CCob/BOF.NET](https://github.com/CCob/BOF.NET)
- [fortra/nanodump](https://github.com/fortra/nanodump)
- [outflanknl/InlineWhispers](https://github.com/outflanknl/InlineWhispers)
- [chryzsh/awesome-bof](https://github.com/chryzsh/awesome-bof)

See [NOTICE.md](NOTICE.md) for attribution.

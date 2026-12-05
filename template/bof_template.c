/*
 * bof_template.c — Starter Beacon Object File
 * ---------------------------------------------
 * Copy this file into src/<your-bof-name>/ and rename it.
 * Implements the standard go() entry point with argument parsing,
 * logging, and cleanup.
 */

#include <windows.h>
#include "beacon.h"
#include "bof_common.h"

/*
 * Add BOF-specific DFR imports here, e.g.:
 *
 * DECLSPEC_IMPORT HRESULT WINAPI OLE32$CoInitializeEx(LPVOID, DWORD);
 * DECLSPEC_IMPORT VOID    WINAPI OLE32$CoUninitialize(void);
 */

void go(char * args, int len) {
    datap parser;
    BOOL  success = FALSE;

    /* ---- Parse arguments ----------------------------------------- */
    BeaconDataParse(&parser, args, len);

    /*
     * Extract arguments in the order the operator packs them.
     * Examples:
     *
     *   int    pid   = BeaconDataInt(&parser);
     *   short  flag  = BeaconDataShort(&parser);
     *   int    sz    = 0;
     *   char * str   = BeaconDataExtract(&parser, &sz);
     */

    BOF_LOG("BOF starting");

    /* ---- Core logic ---------------------------------------------- */

    /*
     * TODO: Implement your BOF logic here.
     *
     * Use the DFR pattern for Win32 calls:
     *   KERNEL32$VirtualAlloc(NULL, size, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE);
     *
     * Use CHECK_HR(hr, "description") for COM/HRESULT calls.
     * Use SAFE_RELEASE(pComObj) for COM cleanup.
     */

    success = TRUE;
    BOF_LOG("BOF completed successfully");

cleanup:
    /*
     * Release all resources here.  COM objects, allocated memory,
     * open handles — everything acquired above.
     *
     * Example:
     *   SAFE_RELEASE(pService);
     *   if (hProcess) KERNEL32$CloseHandle(hProcess);
     */

    if (!success) {
        BeaconPrintf(CALLBACK_ERROR, "[-] BOF failed\n");
    }
}

/*
 * bof_common.h — Shared utilities for Beacon Object Files
 * --------------------------------------------------------
 * Include after beacon.h.  Provides:
 *   - DFR() macro for the DECLSPEC_IMPORT / DFR pattern
 *   - Pre-declared DFR imports for KERNEL32, NTDLL, MSVCRT, ADVAPI32
 *   - Helper macros: SAFE_RELEASE, BOF_LOG, CHECK_HR
 */

#ifndef _BOF_COMMON_H_
#define _BOF_COMMON_H_

#include <windows.h>
#include "beacon.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ */
/*  DFR macro                                                         */
/* ------------------------------------------------------------------ */
/*
 * Usage:  DFR(KERNEL32, VirtualAlloc)
 * Expands to the standard BOF dynamic function resolution declaration:
 *   DECLSPEC_IMPORT LPVOID WINAPI KERNEL32$VirtualAlloc(...);
 *
 * For functions whose signature differs from the common case, declare
 * the DFR line manually instead.
 */
#define DFR(module, func) __attribute__((section(".text"))) \
    __typeof__(func) module##$##func

/* ------------------------------------------------------------------ */
/*  Helper macros                                                     */
/* ------------------------------------------------------------------ */

/* COM release helper — sets the pointer to NULL after release. */
#define SAFE_RELEASE(ptr) \
    do { if ((ptr)) { (ptr)->lpVtbl->Release((ptr)); (ptr) = NULL; } } while (0)

/* Debug-logging wrapper around BeaconPrintf. */
#define BOF_LOG(fmt, ...) \
    BeaconPrintf(CALLBACK_OUTPUT, "[*] " fmt "\n", ##__VA_ARGS__)

/* HRESULT check with error reporting.  Jumps to `cleanup` on failure. */
#define CHECK_HR(hr, msg) \
    do { \
        if (FAILED((hr))) { \
            BeaconPrintf(CALLBACK_ERROR, "[-] %s failed: 0x%08x\n", (msg), (hr)); \
            goto cleanup; \
        } \
    } while (0)

/* ------------------------------------------------------------------ */
/*  KERNEL32 DFR declarations                                         */
/* ------------------------------------------------------------------ */

DECLSPEC_IMPORT LPVOID WINAPI KERNEL32$VirtualAlloc(
    LPVOID lpAddress, SIZE_T dwSize, DWORD flAllocationType, DWORD flProtect);
DECLSPEC_IMPORT BOOL WINAPI KERNEL32$VirtualFree(
    LPVOID lpAddress, SIZE_T dwSize, DWORD dwFreeType);
DECLSPEC_IMPORT BOOL WINAPI KERNEL32$VirtualProtect(
    LPVOID lpAddress, SIZE_T dwSize, DWORD flNewProtect, PDWORD lpflOldProtect);
DECLSPEC_IMPORT DWORD WINAPI KERNEL32$GetLastError(void);
DECLSPEC_IMPORT BOOL  WINAPI KERNEL32$CloseHandle(HANDLE hObject);
DECLSPEC_IMPORT HANDLE WINAPI KERNEL32$OpenProcess(
    DWORD dwDesiredAccess, BOOL bInheritHandle, DWORD dwProcessId);
DECLSPEC_IMPORT HANDLE WINAPI KERNEL32$GetCurrentProcess(void);
DECLSPEC_IMPORT DWORD WINAPI KERNEL32$GetCurrentProcessId(void);
DECLSPEC_IMPORT HANDLE WINAPI KERNEL32$GetProcessHeap(void);
DECLSPEC_IMPORT LPVOID WINAPI KERNEL32$HeapAlloc(
    HANDLE hHeap, DWORD dwFlags, SIZE_T dwBytes);
DECLSPEC_IMPORT BOOL WINAPI KERNEL32$HeapFree(
    HANDLE hHeap, DWORD dwFlags, LPVOID lpMem);
DECLSPEC_IMPORT VOID WINAPI KERNEL32$GetSystemInfo(LPSYSTEM_INFO lpSystemInfo);
DECLSPEC_IMPORT VOID WINAPI KERNEL32$Sleep(DWORD dwMilliseconds);
DECLSPEC_IMPORT HMODULE WINAPI KERNEL32$GetModuleHandleA(LPCSTR lpModuleName);
DECLSPEC_IMPORT HMODULE WINAPI KERNEL32$LoadLibraryA(LPCSTR lpLibFileName);
DECLSPEC_IMPORT FARPROC WINAPI KERNEL32$GetProcAddress(
    HMODULE hModule, LPCSTR lpProcName);

/* ------------------------------------------------------------------ */
/*  NTDLL DFR declarations                                            */
/* ------------------------------------------------------------------ */

DECLSPEC_IMPORT NTSTATUS NTAPI NTDLL$RtlGetVersion(PRTL_OSVERSIONINFOW lpVersionInformation);
DECLSPEC_IMPORT PVOID  NTAPI NTDLL$RtlAllocateHeap(PVOID HeapHandle, ULONG Flags, SIZE_T Size);
DECLSPEC_IMPORT BOOL   NTAPI NTDLL$RtlFreeHeap(PVOID HeapHandle, ULONG Flags, PVOID BaseAddress);
DECLSPEC_IMPORT VOID   NTAPI NTDLL$RtlZeroMemory(PVOID Destination, SIZE_T Length);
DECLSPEC_IMPORT VOID   NTAPI NTDLL$RtlCopyMemory(PVOID Destination, const VOID * Source, SIZE_T Length);
DECLSPEC_IMPORT VOID   NTAPI NTDLL$RtlInitUnicodeString(PUNICODE_STRING DestinationString, PCWSTR SourceString);

/* ------------------------------------------------------------------ */
/*  MSVCRT DFR declarations                                           */
/* ------------------------------------------------------------------ */

DECLSPEC_IMPORT int    WINAPI MSVCRT$sprintf(char * buf, const char * fmt, ...);
DECLSPEC_IMPORT int    WINAPI MSVCRT$swprintf(wchar_t * buf, const wchar_t * fmt, ...);
DECLSPEC_IMPORT int    WINAPI MSVCRT$printf(const char * fmt, ...);
DECLSPEC_IMPORT void * WINAPI MSVCRT$memcpy(void * dest, const void * src, size_t count);
DECLSPEC_IMPORT void * WINAPI MSVCRT$memset(void * dest, int c, size_t count);
DECLSPEC_IMPORT int    WINAPI MSVCRT$memcmp(const void * buf1, const void * buf2, size_t count);
DECLSPEC_IMPORT size_t WINAPI MSVCRT$strlen(const char * str);
DECLSPEC_IMPORT size_t WINAPI MSVCRT$wcslen(const wchar_t * str);
DECLSPEC_IMPORT int    WINAPI MSVCRT$strcmp(const char * str1, const char * str2);
DECLSPEC_IMPORT int    WINAPI MSVCRT$wcscmp(const wchar_t * str1, const wchar_t * str2);
DECLSPEC_IMPORT char * WINAPI MSVCRT$strcpy(char * dest, const char * src);
DECLSPEC_IMPORT wchar_t * WINAPI MSVCRT$wcscpy(wchar_t * dest, const wchar_t * src);

/* ------------------------------------------------------------------ */
/*  ADVAPI32 DFR declarations                                         */
/* ------------------------------------------------------------------ */

DECLSPEC_IMPORT BOOL WINAPI ADVAPI32$OpenProcessToken(
    HANDLE ProcessHandle, DWORD DesiredAccess, PHANDLE TokenHandle);
DECLSPEC_IMPORT BOOL WINAPI ADVAPI32$GetTokenInformation(
    HANDLE TokenHandle, TOKEN_INFORMATION_CLASS TokenInformationClass,
    LPVOID TokenInformation, DWORD TokenInformationLength, PDWORD ReturnLength);
DECLSPEC_IMPORT BOOL WINAPI ADVAPI32$LookupPrivilegeValueA(
    LPCSTR lpSystemName, LPCSTR lpName, PLUID lpLuid);
DECLSPEC_IMPORT BOOL WINAPI ADVAPI32$AdjustTokenPrivileges(
    HANDLE TokenHandle, BOOL DisableAllPrivileges, PTOKEN_PRIVILEGES NewState,
    DWORD BufferLength, PTOKEN_PRIVILEGES PreviousState, PDWORD ReturnLength);
DECLSPEC_IMPORT BOOL WINAPI ADVAPI32$LookupAccountSidA(
    LPCSTR lpSystemName, PSID Sid, LPSTR Name, LPDWORD cchName,
    LPSTR ReferencedDomainName, LPDWORD cchReferencedDomainName, PSID_NAME_USE peUse);
DECLSPEC_IMPORT LONG WINAPI ADVAPI32$RegOpenKeyExA(
    HKEY hKey, LPCSTR lpSubKey, DWORD ulOptions, REGSAM samDesired, PHKEY phkResult);
DECLSPEC_IMPORT LONG WINAPI ADVAPI32$RegQueryValueExA(
    HKEY hKey, LPCSTR lpValueName, LPDWORD lpReserved, LPDWORD lpType,
    LPBYTE lpData, LPDWORD lpcbData);
DECLSPEC_IMPORT LONG WINAPI ADVAPI32$RegCloseKey(HKEY hKey);

#ifdef __cplusplus
}
#endif

#endif /* _BOF_COMMON_H_ */

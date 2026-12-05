#include <windows.h>
#include "beacon.h"
#include "taskschd_del.h"

/* ------------------------------------------------------------------ */
/* DFR imports                                                        */
/* ------------------------------------------------------------------ */

DECLSPEC_IMPORT HRESULT WINAPI OLE32$CoInitializeEx(LPVOID, DWORD);
DECLSPEC_IMPORT VOID    WINAPI OLE32$CoUninitialize();
DECLSPEC_IMPORT HRESULT WINAPI OLE32$CoCreateInstance(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID*);
DECLSPEC_IMPORT BSTR    WINAPI OleAut32$SysAllocString(const OLECHAR*);
DECLSPEC_IMPORT VOID    WINAPI OleAut32$SysFreeString(BSTR);
DECLSPEC_IMPORT VOID    WINAPI OleAut32$VariantInit(VARIANTARG*);
DECLSPEC_IMPORT HRESULT WINAPI OleAut32$VariantClear(VARIANTARG*);

/* ------------------------------------------------------------------ */
/* Entry point                                                        */
/* ------------------------------------------------------------------ */

void go(char* args, int len) {
    HRESULT hr;
    ITaskService* pService    = NULL;
    ITaskFolder*  pRootFolder = NULL;
    BSTR bstrRoot     = NULL;
    BSTR bstrTaskName = NULL;
    VARIANT vtEmpty;
    BOOL comInitialized = FALSE;

    /* Parse arguments: one wide-string task name */
    datap parser;
    wchar_t* taskName = NULL;
    int taskNameLen = 0;

    BeaconDataParse(&parser, args, len);
    taskName = (wchar_t*)BeaconDataExtract(&parser, &taskNameLen);

    if (!taskName || taskNameLen <= 1) {
        BeaconPrintf(CALLBACK_ERROR, "[-] Usage: schedtask_remove <task_name>");
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "[*] Deleting scheduled task: %S", taskName);

    OleAut32$VariantInit(&vtEmpty);
    vtEmpty.vt = VT_EMPTY;

    /* Initialize COM */
    hr = OLE32$CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (FAILED(hr)) {
        BeaconPrintf(CALLBACK_ERROR, "[-] CoInitializeEx failed: 0x%08x", hr);
        goto cleanup;
    }
    comInitialized = TRUE;

    /* Create Task Service instance */
    hr = OLE32$CoCreateInstance(&CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER,
                                 &IID_ITaskService, (void**)&pService);
    if (FAILED(hr)) {
        BeaconPrintf(CALLBACK_ERROR, "[-] Failed to create Task Service: 0x%08x", hr);
        goto cleanup;
    }

    /* Connect to Task Service */
    hr = pService->lpVtbl->Connect(pService, vtEmpty, vtEmpty, vtEmpty, vtEmpty);
    if (FAILED(hr)) {
        BeaconPrintf(CALLBACK_ERROR, "[-] Failed to connect to Task Service: 0x%08x", hr);
        goto cleanup;
    }

    /* Get root folder */
    bstrRoot = OleAut32$SysAllocString(L"\\");
    hr = pService->lpVtbl->GetFolder(pService, bstrRoot, &pRootFolder);
    if (FAILED(hr)) {
        BeaconPrintf(CALLBACK_ERROR, "[-] Failed to get root folder: 0x%08x", hr);
        goto cleanup;
    }

    /* Delete the task */
    bstrTaskName = OleAut32$SysAllocString(taskName);
    hr = pRootFolder->lpVtbl->DeleteTask(pRootFolder, bstrTaskName, 0);
    if (SUCCEEDED(hr)) {
        BeaconPrintf(CALLBACK_OUTPUT, "[+] Scheduled task '%S' deleted successfully", taskName);
    } else if (hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) || hr == (HRESULT)0x80070002L) {
        BeaconPrintf(CALLBACK_ERROR, "[-] Task '%S' not found", taskName);
    } else {
        BeaconPrintf(CALLBACK_ERROR, "[-] Failed to delete task '%S': 0x%08x", taskName, hr);
    }

cleanup:
    if (pRootFolder) pRootFolder->lpVtbl->Release(pRootFolder);
    if (pService)    pService->lpVtbl->Release(pService);

    if (bstrTaskName) OleAut32$SysFreeString(bstrTaskName);
    if (bstrRoot)     OleAut32$SysFreeString(bstrRoot);

    OleAut32$VariantClear(&vtEmpty);

    if (comInitialized) {
        OLE32$CoUninitialize();
    }
}

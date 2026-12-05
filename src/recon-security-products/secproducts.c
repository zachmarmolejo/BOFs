/*
 * recon-security-products BOF
 * ----------------------------
 * Enumerates installed security products via WMI and checks for
 * known EDR/AV services.  MITRE ATT&CK T1518.001.
 *
 * Arguments (all optional):
 *   int  verbosity   0 = normal (default), 1 = verbose
 */

#include <windows.h>
#include "beacon.h"

/* ---- DFR imports ---------------------------------------------------- */

/* COM */
DECLSPEC_IMPORT HRESULT WINAPI OLE32$CoInitializeEx(LPVOID, DWORD);
DECLSPEC_IMPORT VOID    WINAPI OLE32$CoUninitialize(void);
DECLSPEC_IMPORT HRESULT WINAPI OLE32$CoCreateInstance(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID*);

/* OleAut */
DECLSPEC_IMPORT BSTR WINAPI OleAut32$SysAllocString(const OLECHAR*);
DECLSPEC_IMPORT VOID WINAPI OleAut32$SysFreeString(BSTR);
DECLSPEC_IMPORT HRESULT WINAPI OleAut32$VariantClear(VARIANTARG*);

/* Service Control Manager */
DECLSPEC_IMPORT SC_HANDLE WINAPI ADVAPI32$OpenSCManagerW(LPCWSTR, LPCWSTR, DWORD);
DECLSPEC_IMPORT SC_HANDLE WINAPI ADVAPI32$OpenServiceW(SC_HANDLE, LPCWSTR, DWORD);
DECLSPEC_IMPORT BOOL      WINAPI ADVAPI32$QueryServiceStatus(SC_HANDLE, LPSERVICE_STATUS);
DECLSPEC_IMPORT BOOL      WINAPI ADVAPI32$CloseServiceHandle(SC_HANDLE);

/* Kernel32 */
DECLSPEC_IMPORT DWORD     WINAPI KERNEL32$GetLastError(void);

/* ---- WMI COM vtable definitions ------------------------------------- */

typedef struct IWbemLocator       IWbemLocator;
typedef struct IWbemServices      IWbemServices;
typedef struct IEnumWbemClassObject IEnumWbemClassObject;
typedef struct IWbemClassObject    IWbemClassObject;

/* --- IWbemLocator ---------------------------------------------------- */
typedef struct IWbemLocatorVtbl {
    /* IUnknown */
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IWbemLocator*, REFIID, void**);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IWbemLocator*);
    ULONG   (STDMETHODCALLTYPE *Release)(IWbemLocator*);
    /* IWbemLocator */
    HRESULT (STDMETHODCALLTYPE *ConnectServer)(
        IWbemLocator*, BSTR, BSTR, BSTR, BSTR,
        long, BSTR, void*, IWbemServices**);
} IWbemLocatorVtbl;

struct IWbemLocator { IWbemLocatorVtbl *lpVtbl; };

/* --- IWbemServices --------------------------------------------------- */
typedef struct IWbemServicesVtbl {
    /* IUnknown */
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IWbemServices*, REFIID, void**);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IWbemServices*);
    ULONG   (STDMETHODCALLTYPE *Release)(IWbemServices*);
    /* IWbemServices — only methods we use; pad the rest */
    void *OpenNamespace;
    void *CancelAsyncCall;
    void *QueryObjectSink;
    void *GetObject;
    void *GetObjectAsync;
    void *PutClass;
    void *PutClassAsync;
    void *DeleteClass;
    void *DeleteClassAsync;
    void *CreateClassEnum;
    void *CreateClassEnumAsync;
    void *PutInstance;
    void *PutInstanceAsync;
    void *DeleteInstance;
    void *DeleteInstanceAsync;
    void *CreateInstanceEnum;
    void *CreateInstanceEnumAsync;
    HRESULT (STDMETHODCALLTYPE *ExecQuery)(
        IWbemServices*, BSTR, BSTR, long, void*,
        IEnumWbemClassObject**);
    /* remaining slots omitted — not needed */
} IWbemServicesVtbl;

struct IWbemServices { IWbemServicesVtbl *lpVtbl; };

/* --- IEnumWbemClassObject -------------------------------------------- */
typedef struct IEnumWbemClassObjectVtbl {
    /* IUnknown */
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IEnumWbemClassObject*, REFIID, void**);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IEnumWbemClassObject*);
    ULONG   (STDMETHODCALLTYPE *Release)(IEnumWbemClassObject*);
    /* IEnumWbemClassObject */
    void *Reset;
    HRESULT (STDMETHODCALLTYPE *Next)(
        IEnumWbemClassObject*, long, ULONG,
        IWbemClassObject**, ULONG*);
    void *NextAsync;
    HRESULT (STDMETHODCALLTYPE *Clone)(IEnumWbemClassObject*, IEnumWbemClassObject**);
    void *Skip;
} IEnumWbemClassObjectVtbl;

struct IEnumWbemClassObject { IEnumWbemClassObjectVtbl *lpVtbl; };

/* --- IWbemClassObject ------------------------------------------------ */
typedef struct IWbemClassObjectVtbl {
    /* IUnknown */
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IWbemClassObject*, REFIID, void**);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IWbemClassObject*);
    ULONG   (STDMETHODCALLTYPE *Release)(IWbemClassObject*);
    /* IWbemClassObject — pad to Get */
    void *GetQualifierSet;
    HRESULT (STDMETHODCALLTYPE *Get)(
        IWbemClassObject*, LPCWSTR, long, VARIANT*, long*, long*);
    /* remaining slots omitted */
} IWbemClassObjectVtbl;

struct IWbemClassObject { IWbemClassObjectVtbl *lpVtbl; };

/* ---- GUIDs ---------------------------------------------------------- */

static const GUID CLSID_WbemLocator = {
    0x4590f811, 0x1d3a, 0x11d0,
    {0x89, 0x1f, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24}
};

static const GUID IID_IWbemLocator = {
    0xdc12a687, 0x737f, 0x11cf,
    {0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24}
};

/* ---- WMI query helper ----------------------------------------------- */

#define WBEM_FLAG_FORWARD_ONLY        0x20
#define WBEM_FLAG_RETURN_IMMEDIATELY  0x10
#define WBEM_S_NO_ERROR               0x0
#define WBEM_S_FALSE                  0x1
#define WBEM_INFINITE                 0xFFFFFFFF

/*
 * query_wmi_products — connect to namespace, run query, print results.
 * propertyName is the WMI property holding the display name.
 * typeName is the label printed in the Type column ("AntiVirus" / "Firewall").
 */
static void query_wmi_products(
    IWbemLocator *pLocator,
    const wchar_t *ns,
    const wchar_t *query,
    const wchar_t *typeName,
    int verbose)
{
    HRESULT hr;
    IWbemServices        *pSvc  = NULL;
    IEnumWbemClassObject *pEnum = NULL;
    IWbemClassObject     *pObj  = NULL;
    ULONG                 ret   = 0;
    BSTR bstrNs    = NULL;
    BSTR bstrWQL   = NULL;
    BSTR bstrQuery = NULL;

    bstrNs    = OleAut32$SysAllocString(ns);
    bstrWQL   = OleAut32$SysAllocString(L"WQL");
    bstrQuery = OleAut32$SysAllocString(query);

    if (!bstrNs || !bstrWQL || !bstrQuery) {
        BeaconPrintf(CALLBACK_ERROR, "[-] SysAllocString failed\n");
        goto wmi_cleanup;
    }

    hr = pLocator->lpVtbl->ConnectServer(
        pLocator, bstrNs, NULL, NULL, NULL, 0, NULL, NULL, &pSvc);
    if (FAILED(hr)) {
        if (verbose)
            BeaconPrintf(CALLBACK_OUTPUT,
                "[!] ConnectServer to %S failed: 0x%08x (namespace may not exist)\n",
                ns, hr);
        goto wmi_cleanup;
    }

    hr = pSvc->lpVtbl->ExecQuery(
        pSvc, bstrWQL, bstrQuery,
        WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
        NULL, &pEnum);
    if (FAILED(hr)) {
        if (verbose)
            BeaconPrintf(CALLBACK_OUTPUT,
                "[!] ExecQuery failed: 0x%08x\n", hr);
        goto wmi_cleanup;
    }

    while (1) {
        hr = pEnum->lpVtbl->Next(pEnum, WBEM_INFINITE, 1, &pObj, &ret);
        if (hr == WBEM_S_FALSE || ret == 0)
            break;

        VARIANT vtName;
        VARIANT vtState;
        VARIANT vtPath;

        vtName.vt  = VT_EMPTY;
        vtState.vt = VT_EMPTY;
        vtPath.vt  = VT_EMPTY;

        pObj->lpVtbl->Get(pObj, L"displayName", 0, &vtName, NULL, NULL);
        pObj->lpVtbl->Get(pObj, L"productState", 0, &vtState, NULL, NULL);
        pObj->lpVtbl->Get(pObj, L"pathToSignedProductExe", 0, &vtPath, NULL, NULL);

        wchar_t *name = (vtName.vt == VT_BSTR && vtName.bstrVal) ? vtName.bstrVal : L"(unknown)";
        wchar_t *path = (vtPath.vt == VT_BSTR && vtPath.bstrVal) ? vtPath.bstrVal : L"N/A";

        /* productState is a bitmask: bits 12-15 indicate enabled/disabled */
        const char *state = "Unknown";
        if (vtState.vt == VT_I4) {
            DWORD ps = (DWORD)vtState.lVal;
            DWORD enabled = (ps >> 12) & 0xF;
            if (enabled == 0x1)
                state = "Enabled";
            else if (enabled == 0x0)
                state = "Disabled";
        }

        BeaconPrintf(CALLBACK_OUTPUT,
            "  %-38S  %-12S  %-10s  %S\n",
            name, typeName, state, path);

        OleAut32$VariantClear(&vtName);
        OleAut32$VariantClear(&vtState);
        OleAut32$VariantClear(&vtPath);

        pObj->lpVtbl->Release(pObj);
        pObj = NULL;
    }

wmi_cleanup:
    if (pEnum) pEnum->lpVtbl->Release(pEnum);
    if (pSvc)  pSvc->lpVtbl->Release(pSvc);
    if (bstrNs)    OleAut32$SysFreeString(bstrNs);
    if (bstrWQL)   OleAut32$SysFreeString(bstrWQL);
    if (bstrQuery) OleAut32$SysFreeString(bstrQuery);
}

/* ---- EDR service check ---------------------------------------------- */

typedef struct {
    const wchar_t *serviceName;
    const char    *productName;
} edr_entry_t;

static const edr_entry_t edrServices[] = {
    { L"csfalconservice", "CrowdStrike Falcon"       },
    { L"SentinelAgent",   "SentinelOne"              },
    { L"WinDefend",       "Windows Defender"          },
    { L"CbDefense",       "Carbon Black Defense"      },
    { L"CbDefenseSensor", "Carbon Black Sensor"       },
    { L"winlogbeat",      "Elastic Winlogbeat"        },
    { L"elastic-agent",   "Elastic Agent"             },
    { L"cyserver",        "Cortex XDR"                },
    { L"MsMpSvc",         "Microsoft Antimalware"     },
    { L"Tanium",          "Tanium"                    },
    { L"SepMasterService","Symantec Endpoint"         },
    { L"McAfeeFramework", "McAfee"                    },
    { L"YOURPRODUCT",     NULL                        }  /* sentinel */
};

static void check_edr_services(int verbose) {
    SC_HANDLE hSCM = ADVAPI32$OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!hSCM) {
        BeaconPrintf(CALLBACK_ERROR,
            "[-] OpenSCManager failed: %d\n", (int)KERNEL32$GetLastError());
        return;
    }

    int found = 0;

    for (int i = 0; edrServices[i].productName != NULL; i++) {
        SC_HANDLE hSvc = ADVAPI32$OpenServiceW(
            hSCM, edrServices[i].serviceName, SERVICE_QUERY_STATUS);
        if (!hSvc) {
            if (verbose)
                BeaconPrintf(CALLBACK_OUTPUT,
                    "  [v] %-20S  not found\n", edrServices[i].serviceName);
            continue;
        }

        SERVICE_STATUS ss;
        const char *state = "Exists";
        if (ADVAPI32$QueryServiceStatus(hSvc, &ss)) {
            switch (ss.dwCurrentState) {
                case SERVICE_RUNNING:         state = "Running";  break;
                case SERVICE_STOPPED:         state = "Stopped";  break;
                case SERVICE_PAUSED:          state = "Paused";   break;
                case SERVICE_START_PENDING:   state = "Starting"; break;
                case SERVICE_STOP_PENDING:    state = "Stopping"; break;
                default:                      state = "Other";    break;
            }
        }

        BeaconPrintf(CALLBACK_OUTPUT,
            "  %-38s  %-12s  %-10s  %S\n",
            edrServices[i].productName, "EDR/AV Svc", state,
            edrServices[i].serviceName);
        found++;

        ADVAPI32$CloseServiceHandle(hSvc);
    }

    if (!found)
        BeaconPrintf(CALLBACK_OUTPUT, "  (no known EDR/AV services detected)\n");

    ADVAPI32$CloseServiceHandle(hSCM);
}

/* ---- Entry point ---------------------------------------------------- */

void go(char *args, int len) {
    HRESULT hr;
    IWbemLocator *pLocator = NULL;
    BOOL comInit = FALSE;

    /* Parse optional verbosity argument */
    datap parser;
    int verbose = 0;
    BeaconDataParse(&parser, args, len);
    if (BeaconDataLength(&parser) >= 4)
        verbose = BeaconDataInt(&parser);

    /* Initialize COM */
    hr = OLE32$CoInitializeEx(NULL, 0); /* COINIT_MULTITHREADED = 0 */
    if (FAILED(hr)) {
        BeaconPrintf(CALLBACK_ERROR, "[-] CoInitializeEx failed: 0x%08x\n", hr);
        goto done;
    }
    comInit = TRUE;

    /* Create WbemLocator */
    hr = OLE32$CoCreateInstance(
        &CLSID_WbemLocator, NULL, 1 /* CLSCTX_INPROC_SERVER */,
        &IID_IWbemLocator, (void**)&pLocator);
    if (FAILED(hr)) {
        BeaconPrintf(CALLBACK_ERROR,
            "[-] CoCreateInstance(WbemLocator) failed: 0x%08x\n", hr);
        goto done;
    }

    /* Header */
    BeaconPrintf(CALLBACK_OUTPUT,
        "\n[*] Security Product Enumeration\n"
        "  %-38s  %-12s  %-10s  %s\n"
        "  %-38s  %-12s  %-10s  %s\n",
        "Product Name", "Type", "State", "Path/Service",
        "--------------------------------------",
        "------------", "----------", "--------------");

    /* 1. AntiVirus products via WMI SecurityCenter2 */
    if (verbose)
        BeaconPrintf(CALLBACK_OUTPUT, "\n[*] Querying AntiVirusProduct...\n");
    query_wmi_products(pLocator,
        L"root\\SecurityCenter2",
        L"SELECT * FROM AntiVirusProduct",
        L"AntiVirus", verbose);

    /* 2. Firewall products via WMI SecurityCenter2 */
    if (verbose)
        BeaconPrintf(CALLBACK_OUTPUT, "\n[*] Querying FirewallProduct...\n");
    query_wmi_products(pLocator,
        L"root\\SecurityCenter2",
        L"SELECT * FROM FirewallProduct",
        L"Firewall", verbose);

    /* 3. Known EDR/AV services */
    if (verbose)
        BeaconPrintf(CALLBACK_OUTPUT, "\n[*] Checking known EDR/AV services...\n");
    check_edr_services(verbose);

    BeaconPrintf(CALLBACK_OUTPUT, "\n[+] Enumeration complete.\n");

done:
    if (pLocator) pLocator->lpVtbl->Release(pLocator);
    if (comInit)  OLE32$CoUninitialize();
}

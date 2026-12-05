#ifndef TASKSCHD_DEL_H
#define TASKSCHD_DEL_H

/*
 * taskschd_del.h — Minimal COM vtable definitions for deleting a scheduled task
 *
 * Only ITaskService and ITaskFolder are needed for task deletion.
 */

#include <windows.h>

/* ------------------------------------------------------------------ */
/* Task Scheduler COM GUIDs                                           */
/* ------------------------------------------------------------------ */

static const GUID CLSID_TaskScheduler = {
    0x0f87369f, 0xa4e5, 0x4cfc,
    {0xbd, 0x3e, 0x73, 0xe6, 0x15, 0x45, 0x72, 0xdd}};

static const GUID IID_ITaskService = {
    0x2faba4c7, 0x4da9, 0x4013,
    {0x96, 0x97, 0x20, 0xcc, 0x3f, 0xd4, 0x0f, 0x85}};

/* ------------------------------------------------------------------ */
/* Forward declarations                                               */
/* ------------------------------------------------------------------ */

typedef struct ITaskServiceVtbl ITaskServiceVtbl;
typedef struct ITaskFolderVtbl  ITaskFolderVtbl;

typedef struct { ITaskServiceVtbl *lpVtbl; } ITaskService;
typedef struct { ITaskFolderVtbl  *lpVtbl; } ITaskFolder;

/* ------------------------------------------------------------------ */
/* ITaskService vtable                                                */
/* ------------------------------------------------------------------ */

struct ITaskServiceVtbl {
    HRESULT (*QueryInterface)(ITaskService*, REFIID, void**);
    ULONG   (*AddRef)(ITaskService*);
    ULONG   (*Release)(ITaskService*);
    HRESULT (*GetTypeInfoCount)(ITaskService*, UINT*);
    HRESULT (*GetTypeInfo)(ITaskService*, UINT, LCID, void**);
    HRESULT (*GetIDsOfNames)(ITaskService*, REFIID, LPOLESTR*, UINT, LCID, DISPID*);
    HRESULT (*Invoke)(ITaskService*, DISPID, REFIID, LCID, WORD, DISPPARAMS*, VARIANT*, EXCEPINFO*, UINT*);
    HRESULT (*GetFolder)(ITaskService*, BSTR, ITaskFolder**);
    HRESULT (*GetRunningTasks)(ITaskService*, LONG, void**);
    HRESULT (*NewTask)(ITaskService*, DWORD, void**);
    HRESULT (*Connect)(ITaskService*, VARIANT, VARIANT, VARIANT, VARIANT);
    HRESULT (*get_Connected)(ITaskService*, VARIANT_BOOL*);
    HRESULT (*get_TargetServer)(ITaskService*, BSTR*);
    HRESULT (*get_ConnectedUser)(ITaskService*, BSTR*);
    HRESULT (*get_ConnectedDomain)(ITaskService*, BSTR*);
    HRESULT (*get_HighestVersion)(ITaskService*, DWORD*);
};

/* ------------------------------------------------------------------ */
/* ITaskFolder vtable                                                 */
/* ------------------------------------------------------------------ */

struct ITaskFolderVtbl {
    HRESULT (*QueryInterface)(ITaskFolder*, REFIID, void**);
    ULONG   (*AddRef)(ITaskFolder*);
    ULONG   (*Release)(ITaskFolder*);
    HRESULT (*GetTypeInfoCount)(ITaskFolder*, UINT*);
    HRESULT (*GetTypeInfo)(ITaskFolder*, UINT, LCID, void**);
    HRESULT (*GetIDsOfNames)(ITaskFolder*, REFIID, LPOLESTR*, UINT, LCID, DISPID*);
    HRESULT (*Invoke)(ITaskFolder*, DISPID, REFIID, LCID, WORD, DISPPARAMS*, VARIANT*, EXCEPINFO*, UINT*);
    HRESULT (*get_Name)(ITaskFolder*, BSTR*);
    HRESULT (*get_Path)(ITaskFolder*, BSTR*);
    HRESULT (*GetFolder)(ITaskFolder*, BSTR, ITaskFolder**);
    HRESULT (*GetFolders)(ITaskFolder*, LONG, void**);
    HRESULT (*CreateFolder)(ITaskFolder*, BSTR, VARIANT, ITaskFolder**);
    HRESULT (*DeleteFolder)(ITaskFolder*, BSTR, LONG);
    HRESULT (*GetTask)(ITaskFolder*, BSTR, void**);
    HRESULT (*GetTasks)(ITaskFolder*, LONG, void**);
    HRESULT (*DeleteTask)(ITaskFolder*, BSTR, LONG);
};

#endif /* TASKSCHD_DEL_H */

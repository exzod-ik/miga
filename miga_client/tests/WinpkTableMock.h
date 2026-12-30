#pragma once

static HANDLE adapter = reinterpret_cast<HANDLE>(1);
static HANDLE second = reinterpret_cast<HANDLE>(2);
static DWORD mode, secondMode;
static HANDLE secondEvent;
static bool rejectMode;
static HANDLE eventHandle;
static std::vector<STATIC_FILTER> rules;

BOOL __stdcall GetAdapterMode(HANDLE, PADAPTER_MODE value) {
    assert(value->hAdapterHandle == adapter || value->hAdapterHandle == second);
    value->dwFlags = value->hAdapterHandle == adapter ? mode : secondMode;
    return TRUE;
}

BOOL __stdcall SetAdapterMode(HANDLE, PADAPTER_MODE value) {
    if (rejectMode) return FALSE;
    (value->hAdapterHandle == adapter ? mode : secondMode) = value->dwFlags;
    return TRUE;
}

BOOL __stdcall SetPacketEvent(HANDLE, HANDLE device, HANDLE event) {
    (device == adapter ? eventHandle : secondEvent) = event;
    return TRUE;
}

BOOL __stdcall GetPacketFilterTableSize(HANDLE, PDWORD size) {
    *size = static_cast<DWORD>(rules.size());
    return TRUE;
}

#ifndef MIGA_LAB_NO_PASS
static bool failInstall, failAdd, failSecond;
static std::function<void()> afterTableWrite;
static std::function<BOOL(PSTATIC_FILTER_TABLE)> afterTableRead;
BOOL __stdcall AddStaticFilterFront(HANDLE, PSTATIC_FILTER value) {
    if (failAdd || (failSecond && value->m_Adapter.QuadPart == reinterpret_cast<uintptr_t>(second))) return FALSE;
    rules.insert(rules.begin(), *value);
    return TRUE;
}
BOOL __stdcall RemoveStaticFilter(HANDLE, DWORD index) {
    if (index >= rules.size()) return FALSE;
    rules.erase(rules.begin() + index);
    return TRUE;
}
#endif

BOOL __stdcall SetPacketFilterTable(HANDLE, PSTATIC_FILTER_TABLE value) {
#ifndef MIGA_LAB_NO_PASS
    if (failInstall) return FALSE;
#endif
    rules.assign(value->m_StaticFilters, value->m_StaticFilters + value->m_TableSize);
#ifndef MIGA_LAB_NO_PASS
    if (afterTableWrite) afterTableWrite();
#endif
    return TRUE;
}

BOOL __stdcall GetPacketFilterTable(HANDLE, PSTATIC_FILTER_TABLE value) {
    if (value->m_TableSize != rules.size()) return FALSE;
    std::copy(rules.begin(), rules.end(), value->m_StaticFilters);
#ifndef MIGA_LAB_NO_PASS
    if (afterTableRead) return afterTableRead(value);
#endif
    return TRUE;
}

BOOL __stdcall ResetPacketFilterTable(HANDLE) {
    rules.clear();
    return TRUE;
}

void __stdcall CloseFilterDriver(HANDLE) {}
static DWORD pendingFrames;
BOOL __stdcall GetAdapterPacketQueueSize(HANDLE, HANDLE, PDWORD queued) {
    *queued = pendingFrames;
    SetLastError(ERROR_SUCCESS);
    return TRUE;
}
HANDLE __stdcall OpenFilterDriver(const TCHAR*) { return adapter; }
BOOL __stdcall IsDriverLoaded(HANDLE) { return TRUE; }
DWORD __stdcall GetDriverVersion(HANDLE) { return MAKELONG(NDISRD_MAJOR_VERSION << 12, NDISRD_MINOR_VERSION); }
BOOL __stdcall GetTcpipBoundAdaptersInfo(HANDLE, PTCP_AdapterList list) {
    list->m_nAdapterCount = 1;
    list->m_nAdapterHandle[0] = adapter;
    list->m_czCurrentAddress[0][0] = 1;
    return TRUE;
}

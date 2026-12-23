/* The tray app's Windows calls: the service's state, starting and stopping it, and opening a URL or file with its
 * default program. Called directly rather than through sc.exe and explorer.exe: a windowed program that starts a
 * console program shows a console window for a moment (the runtime gives CreateProcessW no CREATE_NO_WINDOW), which a
 * poll every two seconds would make flicker. Start and stop need only the rights the installer grants the user on
 * the service (SERVICE_START, SERVICE_STOP, SERVICE_QUERY_STATUS). Other systems get stubs returning -ENOSYS. */
#include <stdint.h>
#include <stddef.h>

int32_t tray_service_state(const uint8_t *name, size_t length);
int32_t tray_service_control(const uint8_t *name, size_t length, int32_t start);
int32_t tray_open(const uint8_t *target, size_t length);

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <stdlib.h>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")

/* `text` (UTF-8, `length` bytes) as a NUL-terminated UTF-16 string, or NULL; the caller frees it. */
static wchar_t *tray_wide(const uint8_t *text, size_t length) {
    int n = MultiByteToWideChar(CP_UTF8, 0, (const char *)text, (int)length, NULL, 0);
    wchar_t *wide = (wchar_t *)calloc((size_t)n + 1, sizeof(wchar_t));
    if (wide == NULL) {
        return NULL;
    }
    if (n > 0) {
        MultiByteToWideChar(CP_UTF8, 0, (const char *)text, (int)length, wide, n);
    }
    return wide;
}

/* The service `name` opened with `access`, or NULL with *error set (1060: no such service; 5: access denied). */
static SC_HANDLE tray_open_service(const uint8_t *name, size_t length, DWORD access, SC_HANDLE *manager, DWORD *error) {
    *manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (*manager == NULL) {
        *error = GetLastError();
        return NULL;
    }
    wchar_t *wide = tray_wide(name, length);
    SC_HANDLE service = wide == NULL ? NULL : OpenServiceW(*manager, wide, access);
    *error = service == NULL ? (wide == NULL ? ERROR_NOT_ENOUGH_MEMORY : GetLastError()) : 0;
    free(wide);
    if (service == NULL) {
        CloseServiceHandle(*manager);
        *manager = NULL;
    }
    return service;
}

/* The service's state: SERVICE_STOPPED (1), START_PENDING (2), STOP_PENDING (3), RUNNING (4), CONTINUE_PENDING (5),
 * PAUSE_PENDING (6) or PAUSED (7); 0 when there is no such service; -(Windows error) otherwise. */
int32_t tray_service_state(const uint8_t *name, size_t length) {
    SC_HANDLE manager;
    DWORD error;
    SC_HANDLE service = tray_open_service(name, length, SERVICE_QUERY_STATUS, &manager, &error);
    if (service == NULL) {
        return error == ERROR_SERVICE_DOES_NOT_EXIST ? 0 : -(int32_t)error;
    }
    SERVICE_STATUS status;
    int32_t result = QueryServiceStatus(service, &status) ? (int32_t)status.dwCurrentState : -(int32_t)GetLastError();
    CloseServiceHandle(service);
    CloseServiceHandle(manager);
    return result;
}

/* Starts (start != 0) or stops the service; returns at once, without waiting for the new state. 0, or -(Windows
 * error): 5 when the user may not, 1056 when it already runs, 1062 when it is not running. */
int32_t tray_service_control(const uint8_t *name, size_t length, int32_t start) {
    SC_HANDLE manager;
    DWORD error;
    SC_HANDLE service = tray_open_service(name, length, start ? SERVICE_START : SERVICE_STOP, &manager, &error);
    if (service == NULL) {
        return -(int32_t)error;
    }
    BOOL ok;
    if (start) {
        ok = StartServiceW(service, 0, NULL);
    } else {
        SERVICE_STATUS status;
        ok = ControlService(service, SERVICE_CONTROL_STOP, &status);
    }
    int32_t result = ok ? 0 : -(int32_t)GetLastError();
    CloseServiceHandle(service);
    CloseServiceHandle(manager);
    return result;
}

/* Opens `target` (a URL or a file's path, UTF-8) with its default program. 0, or -(Windows error). */
int32_t tray_open(const uint8_t *target, size_t length) {
    wchar_t *wide = tray_wide(target, length);
    if (wide == NULL) {
        return -(int32_t)ERROR_NOT_ENOUGH_MEMORY;
    }
    HINSTANCE r = ShellExecuteW(NULL, L"open", wide, NULL, NULL, SW_SHOWNORMAL);
    free(wide);
    return (INT_PTR)r > 32 ? 0 : -(int32_t)(INT_PTR)r;
}

#else

int32_t tray_service_state(const uint8_t *name, size_t length) {
    (void)name;
    (void)length;
    return -38;
}

int32_t tray_service_control(const uint8_t *name, size_t length, int32_t start) {
    (void)name;
    (void)length;
    (void)start;
    return -38;
}

int32_t tray_open(const uint8_t *target, size_t length) {
    (void)target;
    (void)length;
    return -38;
}

#endif

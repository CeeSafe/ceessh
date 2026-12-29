/* The settings app's Windows calls: running itself again as an administrator, running the server to check a
 * configuration without a console window, and the folder of the machine's data. The service's calls are the tray's
 * (tray/c/tray_win.c). Other systems get stubs returning -ENOSYS. */
#include <stdint.h>
#include <stddef.h>

int64_t settings_elevate(const uint8_t *program, size_t program_length, const uint8_t *arguments, size_t length);
int32_t settings_poll(int64_t process, int32_t *status);
int32_t settings_run(const uint8_t *command, size_t length);
int32_t settings_program_data(uint8_t *out, size_t room);

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <shlobj.h>
#include <stdlib.h>

#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")

/* `text` (UTF-8, `length` bytes) as a NUL-terminated UTF-16 string, or NULL; the caller frees it. */
static wchar_t *settings_wide(const uint8_t *text, size_t length) {
    int n = length == 0 ? 0 : MultiByteToWideChar(CP_UTF8, 0, (const char *)text, (int)length, NULL, 0);
    wchar_t *wide = (wchar_t *)calloc((size_t)n + 1, sizeof(wchar_t));
    if (wide != NULL && n > 0) {
        MultiByteToWideChar(CP_UTF8, 0, (const char *)text, (int)length, wide, n);
    }
    return wide;
}

/* Starts `program` as an administrator, which asks the user: the process, or -(Windows error), 1223 for a refusal. */
int64_t settings_elevate(const uint8_t *program, size_t program_length, const uint8_t *arguments, size_t length) {
    wchar_t *file = settings_wide(program, program_length);
    wchar_t *rest = settings_wide(arguments, length);
    int64_t result = -(int64_t)ERROR_NOT_ENOUGH_MEMORY;
    if (file != NULL && rest != NULL) {
        SHELLEXECUTEINFOW info;
        ZeroMemory(&info, sizeof info);
        info.cbSize = sizeof info;
        info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
        info.hwnd = GetForegroundWindow();
        info.lpVerb = L"runas";
        info.lpFile = file;
        info.lpParameters = rest;
        info.nShow = SW_HIDE;
        if (!ShellExecuteExW(&info)) {
            result = -(int64_t)GetLastError();
        } else {
            result = info.hProcess == NULL ? -(int64_t)ERROR_INVALID_HANDLE : (int64_t)(intptr_t)info.hProcess;
        }
    }
    free(file);
    free(rest);
    return result;
}

/* 0 while `process` runs; 1 once it has ended, with its exit code in *status, and then the handle is closed. */
int32_t settings_poll(int64_t process, int32_t *status) {
    HANDLE h = (HANDLE)(intptr_t)process;
    DWORD code = 1;
    if (WaitForSingleObject(h, 0) == WAIT_TIMEOUT) {
        return 0;
    }
    GetExitCodeProcess(h, &code);
    *status = (int32_t)code;
    CloseHandle(h);
    return 1;
}

/* Runs a command line without a window and waits, a minute at most: its exit code, or -(Windows error). */
int32_t settings_run(const uint8_t *command, size_t length) {
    wchar_t *line = settings_wide(command, length);
    if (line == NULL) {
        return -(int32_t)ERROR_NOT_ENOUGH_MEMORY;
    }
    STARTUPINFOW start;
    PROCESS_INFORMATION made;
    ZeroMemory(&start, sizeof start);
    start.cb = sizeof start;
    BOOL ok = CreateProcessW(NULL, line, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &start, &made);
    int32_t result = ok ? 0 : -(int32_t)GetLastError();
    free(line);
    if (!ok) {
        return result;
    }
    DWORD code = 1;
    if (WaitForSingleObject(made.hProcess, 60000) != WAIT_OBJECT_0) {
        TerminateProcess(made.hProcess, 1);
        code = ERROR_TIMEOUT;
    } else {
        GetExitCodeProcess(made.hProcess, &code);
    }
    CloseHandle(made.hThread);
    CloseHandle(made.hProcess);
    return (int32_t)code;
}

/* C:\ProgramData as the system knows it, in UTF-8: its length, or -1. Not from the environment, which the user who asks
 * for the administrator's rights can change. */
int32_t settings_program_data(uint8_t *out, size_t room) {
    PWSTR path = NULL;
    int n = 0;
    if (SHGetKnownFolderPath(&FOLDERID_ProgramData, 0, NULL, &path) == S_OK) {
        n = WideCharToMultiByte(CP_UTF8, 0, path, -1, (char *)out, (int)room, NULL, NULL);
    }
    CoTaskMemFree(path);
    return n > 0 ? n - 1 : -1;
}

#else

int64_t settings_elevate(const uint8_t *program, size_t program_length, const uint8_t *arguments, size_t length) {
    (void)program;
    (void)program_length;
    (void)arguments;
    (void)length;
    return -38;
}

int32_t settings_poll(int64_t process, int32_t *status) {
    (void)process;
    *status = 1;
    return 1;
}

int32_t settings_run(const uint8_t *command, size_t length) {
    (void)command;
    (void)length;
    return -38;
}

int32_t settings_program_data(uint8_t *out, size_t room) {
    (void)out;
    (void)room;
    return -1;
}

#endif

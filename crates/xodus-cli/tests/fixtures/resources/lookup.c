/* Synthetic prepared-resource contract probe. No account or registration. */
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <string.h>
static HRESULT (WINAPI *lookup)(const WCHAR *, BYTE **, UINT32 *, UINT32 *);
static int check_string(const WCHAR *key, const char *expected)
{
    BYTE *data = NULL;
    UINT32 size = 0, type = 0;
    HRESULT hr = lookup(key, &data, &size, &type);
    int failed = hr != S_OK || type != 4 || size != strlen(expected) + 1 || !data || strcmp((char *)data, expected);
    printf("resource %ls hr=%08lx value=%s expected=%s\n", key, (long)hr, data ? (char *)data : "(null)", expected);
    CoTaskMemFree(data);
    return failed;
}
static int check_application_payloads(void)
{
    static const BYTE expected[] = "XBF\0synthetic binary";
    BYTE *data = NULL;
    UINT32 size = 0, type = 0;
    char contents[32];
    DWORD read = 0;
    HANDLE file;
    HRESULT hr = lookup(L"Resources/Binary", &data, &size, &type);
    int failures = hr != S_OK || type != 2 || size != sizeof(expected) - 1 || !data || memcmp(data, expected, sizeof(expected) - 1);
    CoTaskMemFree(data); data = NULL;
    hr = lookup(L"Resources/Image", &data, &size, &type);
    if (hr != S_OK || type != 5 || size != sizeof("Assets/test image.png") || !data || strcmp((char *)data, "Assets/test image.png"))
    { CoTaskMemFree(data); return failures + 1; }
    file = CreateFileA((char *)data, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    failures += file == INVALID_HANDLE_VALUE || !ReadFile(file, contents, sizeof(contents), &read, NULL) ||
                read != sizeof("synthetic image") - 1 || memcmp(contents, "synthetic image", read);
    if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
    CoTaskMemFree(data);
    return failures;
}
static int shorten_language(const WCHAR *path)
{
    static const BYTE original[] = {'e',0,'n',0,'-',0,'U',0,'S',0,0,0};
    static const BYTE language[] = {'e',0,'n',0,0,0,0,0,0,0,0,0};
    BYTE bytes[4096];
    DWORD read, written, i;
    HANDLE file = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) return 1;
    if (!ReadFile(file, bytes, sizeof(bytes), &read, NULL)) { CloseHandle(file); return 1; }
    for (i = 0; i + sizeof(original) <= read; ++i)
    {
        if (memcmp(bytes + i, original, sizeof(original))) continue;
        SetFilePointer(file, i, NULL, FILE_BEGIN);
        if (!WriteFile(file, language, sizeof(language), &written, NULL) || written != sizeof(language)) { CloseHandle(file); return 1; }
        CloseHandle(file); return 0;
    }
    CloseHandle(file); return 1;
}
static int check_conflict(const WCHAR *graph)
{
    WCHAR directory[MAX_PATH], temporary[MAX_PATH], temporary2[MAX_PATH], source[32768], destination[MAX_PATH], destination2[MAX_PATH], paths[32768], *separator;
    int failures;
    BYTE bytes[4096], changed = 'J', *match = NULL, *data = NULL;
    UINT32 size = 0, type = 0;
    DWORD read, written, i;
    HANDLE file;
    HRESULT hr;
    if (!GetTempPathW(MAX_PATH, directory) || !GetTempFileNameW(directory, L"xrr", 0, temporary)) return 1;
    DeleteFileW(temporary);
    if (!CreateDirectoryW(temporary, NULL)) return 1;
    wcscpy(source, graph);
    if ((separator = wcschr(source, ';'))) *separator = 0;
    wcscat(source, L"\\resources.pri");
    wcscpy(destination, temporary); wcscat(destination, L"\\resources.pri");
    if (!CopyFileW(source, destination, TRUE)) return 1;
    file = CreateFileW(destination, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) return 1;
    if (!ReadFile(file, bytes, sizeof(bytes), &read, NULL)) { CloseHandle(file); return 1; }
    for (i = 0; i + sizeof("Hello from separate resources") <= read; ++i)
        if (!memcmp(bytes + i, "Hello from separate resources", sizeof("Hello from separate resources"))) { match = bytes + i; break; }
    if (!match) { CloseHandle(file); return 1; }
    SetFilePointer(file, match - bytes, NULL, FILE_BEGIN);
    if (!WriteFile(file, &changed, 1, &written, NULL) || written != 1) { CloseHandle(file); return 1; }
    CloseHandle(file);
    wcscpy(paths, graph); wcscat(paths, L";"); wcscat(paths, temporary);
    SetEnvironmentVariableW(L"XODUS_RESOURCE_PATH", paths);
    hr = lookup(L"Resources/Greeting", &data, &size, &type);
    SetEnvironmentVariableW(L"XODUS_RESOURCE_PATH", graph);
    failures = hr != HRESULT_FROM_WIN32(ERROR_DUP_NAME) || data || size || type;
    CoTaskMemFree(data);
    /* Two equal but lower-ranked English-parent candidates precede a better
     * exact-language candidate. A provisional tie must not hide the winner. */
    if (!GetTempFileNameW(directory, L"xrr", 0, temporary2)) return 1;
    DeleteFileW(temporary2);
    if (!CreateDirectoryW(temporary2, NULL)) return 1;
    wcscpy(destination2, temporary2); wcscat(destination2, L"\\resources.pri");
    if (!CopyFileW(source, destination2, TRUE) || shorten_language(destination) || shorten_language(destination2)) return 1;
    wcscpy(paths, temporary); wcscat(paths, L";"); wcscat(paths, temporary2); wcscat(paths, L";"); wcscat(paths, graph);
    SetEnvironmentVariableW(L"XODUS_RESOURCE_PATH", paths);
    failures += check_string(L"Resources/Greeting", "Hello from separate resources");
    wcscpy(paths, graph); wcscat(paths, L";"); wcscat(paths, temporary2); wcscat(paths, L";"); wcscat(paths, temporary);
    SetEnvironmentVariableW(L"XODUS_RESOURCE_PATH", paths);
    failures += check_string(L"Resources/Greeting", "Hello from separate resources");
    SetEnvironmentVariableW(L"XODUS_RESOURCE_PATH", graph);
    DeleteFileW(destination); RemoveDirectoryW(temporary);
    DeleteFileW(destination2); RemoveDirectoryW(temporary2);
    return failures;
}
int main(void)
{
    char path[32768];
    WCHAR graph[32768], reversed[32768], *separator, *cursor;
    HMODULE module;
    BYTE *data = NULL;
    UINT32 size = 0, type = 0;
    int failures = 0;
    if (!GetEnvironmentVariableA("XODUS_TEST_RESOURCE_DLL", path, sizeof(path))) return 2;
    if (!(module = LoadLibraryA(path))) { printf("LoadLibrary error %lu\n", GetLastError()); return 3; }
    lookup = (void *)GetProcAddress(module, "__wine_get_package_resource");
    if (!lookup || !GetEnvironmentVariableW(L"XODUS_RESOURCE_PATH", graph, 32768)) return 4;
    failures += check_string(L"Resources/Greeting", "Hello from separate resources");
    failures += check_string(L"Resources/Scale", "scale 100");
    failures += check_string(L"Resources/Graphics", "dx11");
    failures += check_string(L"Resources/Alternate", "unplated");
    failures += check_application_payloads();
    if (lookup(L"Resources/MissingFile", &data, &size, &type) != HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) || data || size || type) ++failures;
    /* Locale selection must survive reversing directory order. */
    reversed[0] = 0;
    for (cursor = graph; cursor; cursor = separator ? separator + 1 : NULL)
    {
        separator = wcschr(cursor, ';');
        if (separator) *separator = 0;
        if (*reversed) { memmove(reversed+wcslen(cursor)+1,reversed,(wcslen(reversed)+1)*sizeof(WCHAR)); reversed[wcslen(cursor)]=';'; }
        if (!*reversed) reversed[wcslen(cursor)] = 0;
        memcpy(reversed,cursor,wcslen(cursor)*sizeof(WCHAR));
        if (separator) *separator = ';';
    }
    SetEnvironmentVariableW(L"XODUS_RESOURCE_PATH", reversed);
    failures += check_string(L"Resources/Greeting", "Hello from separate resources");
    failures += check_string(L"Resources/Scale", "scale 100");
    failures += check_string(L"Resources/Graphics", "dx11");
    failures += check_conflict(graph);
    SetEnvironmentVariableW(L"XODUS_TEST_D3D_FAILURE", L"1");
    if (lookup(L"Resources/Graphics", &data, &size, &type) != HRESULT_FROM_WIN32(ERROR_NOT_FOUND) || data || size || type) ++failures;
    SetEnvironmentVariableW(L"XODUS_TEST_D3D_FAILURE", NULL);
    SetEnvironmentVariableW(L"XODUS_RESOURCE_PATH", NULL);
    failures += check_string(L"Resources/Greeting", "Application fallback");
    SetEnvironmentVariableW(L"XODUS_RESOURCE_PATH", L"relative");
    if (lookup(L"Resources/Greeting", &data, &size, &type) != E_INVALIDARG || data || size || type) ++failures;
    printf("resource lookup failures=%d\n", failures);
    return failures ? 1 : 0;
}

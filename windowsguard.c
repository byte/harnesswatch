/* Stand-alone Windows 10 (1903+) guard. No launch, elevation or persistent policy. */
#define _WIN32_WINNT 0x0a00
#define NTDDI_VERSION 0x0a000007
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static unsigned number(const wchar_t *s, unsigned limit)
{
    unsigned value = 0;
    if (*s == L'0') return 0;
    for (; *s; ++s) {
        if (*s < L'0' || *s > L'9') return 0;
        value = value * 10 + (*s - L'0');
        if (value > limit) return 0;
    }
    return value;
}

#ifdef WINDOWS_GUARD_PROBE
/* Separate disposable fixture, never linked into the guard. No arbitrary peers. */
int wmain(int argc, wchar_t **argv)
{
    WSADATA data;
    SOCKADDR_INET peer = {0};
    SOCKET client;
    int status = 1;
    unsigned port;
    BOOL udp;
    if (argc != 4 || (port = number(argv[2], 65535)) == 0) return 2;
    udp = !wcscmp(argv[3], L"udp");
    if (!udp && wcscmp(argv[3], L"tcp")) return 2;
    if (!wcscmp(argv[1], L"::1")) {
        peer.Ipv6.sin6_family = AF_INET6;
        peer.Ipv6.sin6_port = htons((USHORT)port);
        if (InetPtonW(AF_INET6, argv[1], &peer.Ipv6.sin6_addr) != 1) return 2;
    } else if (!wcscmp(argv[1], L"127.0.0.1") || !wcscmp(argv[1], L"127.0.0.2")) {
        peer.Ipv4.sin_family = AF_INET;
        peer.Ipv4.sin_port = htons((USHORT)port);
        if (InetPtonW(AF_INET, argv[1], &peer.Ipv4.sin_addr) != 1) return 2;
    } else return 2;
    if (WSAStartup(MAKEWORD(2, 2), &data)) return 1;
    client = socket(peer.si_family, udp ? SOCK_DGRAM : SOCK_STREAM, 0);
    if (client != INVALID_SOCKET) {
        int length = peer.si_family == AF_INET ? (int)sizeof(peer.Ipv4) : (int)sizeof(peer.Ipv6);
        if (connect(client, (SOCKADDR *)&peer, length) == SOCKET_ERROR) {
            status = WSAGetLastError();
            fwprintf(stderr, L"connect: %d\n", status);
        } else if (send(client, "H", 1, 0) == 1) status = 0;
        closesocket(client);
    }
    WSACleanup();
    return status;
}
#else

#include <initguid.h>
#include <fwpmu.h>

/* As in the Windows observer, these names are candidates, not authentication. */
static BOOL dedicated(const wchar_t *name)
{
    return !_wcsicmp(name, L"amp.exe") || !_wcsicmp(name, L"claude.exe") ||
           !_wcsicmp(name, L"codex.exe") || !_wcsicmp(name, L"opencode.exe") ||
           !_wcsicmp(name, L"cursor-agent.exe") || !_wcsicmp(name, L"grok.exe") ||
           !_wcsicmp(name, L"grok-windows-x86_64.exe") || !_wcsicmp(name, L"grok-windows-aarch64.exe") ||
           !_wcsicmp(name, L"agy.exe") || !_wcsicmp(name, L"antigravity.exe");
}

static BOOL directory(const wchar_t *path)
{
    FILE_CASE_SENSITIVE_INFO mode;
    BY_HANDLE_FILE_INFORMATION info;
    HANDLE dir = CreateFileW(path, FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (dir == INVALID_HANDLE_VALUE) return FALSE;
    /* ALE_APP_ID folds case. A case-sensitive directory could widen the match. */
    BOOL valid = GetFileInformationByHandle(dir, &info) &&
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
        !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
        GetFileInformationByHandleEx(dir, FileCaseSensitiveInfo, &mode, sizeof(mode)) && !mode.Flags;
    CloseHandle(dir);
    return valid;
}

static HANDLE program(const wchar_t *path)
{
    static const wchar_t local[] = L"\\Device\\HarddiskVolume";
    wchar_t prefix[MAX_PATH], final[MAX_PATH + 4], fs[32], device[MAX_PATH];
    wchar_t drive[] = {path[0], L':', 0};
    DWORD flags, type;
    BY_HANDLE_FILE_INFORMATION info;
    size_t length = wcslen(path);
    if (length < 4 || length >= MAX_PATH || path[0] < L'A' || path[0] > L'Z' ||
        path[1] != L':' || path[2] != L'\\' ||
        !dedicated(wcsrchr(path, L'\\') + 1)) return INVALID_HANDLE_VALUE;
    /* Exclude network drives, SUBST aliases and paths with expansion syntax. */
    if (!QueryDosDeviceW(drive, device, MAX_PATH) ||
        wcsncmp(device, local, ARRAYSIZE(local) - 1) ||
        !number(device + ARRAYSIZE(local) - 1, 65535)) return INVALID_HANDLE_VALUE;
    memcpy(prefix, path, (length + 1) * sizeof(wchar_t));
    prefix[3] = 0;
    if (GetDriveTypeW(prefix) != DRIVE_FIXED ||
        !GetVolumeInformationW(prefix, NULL, 0, NULL, NULL, &flags, fs, ARRAYSIZE(fs)) ||
        wcscmp(fs, L"NTFS") || !directory(prefix)) return INVALID_HANDLE_VALUE;
    prefix[3] = path[3];
    for (size_t i = 3; i < length; ++i) {
        wchar_t ch = path[i];
        if (ch == L'\\') {
            if (path[i-1] == L'\\' || path[i-1] == L'.' || path[i-1] == L' ')
                return INVALID_HANDLE_VALUE;
            prefix[i] = 0;
            if (!directory(prefix)) return INVALID_HANDLE_VALUE;
            prefix[i] = ch;
        } else if (!(ch >= L'a' && ch <= L'z') && !(ch >= L'A' && ch <= L'Z') &&
                   !(ch >= L'0' && ch <= L'9') && !wcschr(L" ._+-()", ch))
            return INVALID_HANDLE_VALUE;
    }
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                              FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE) return file;
    if (GetFileType(file) != FILE_TYPE_DISK || !GetFileInformationByHandle(file, &info) ||
        info.nNumberOfLinks != 1 || (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY |
            FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_OFFLINE)) ||
        GetFinalPathNameByHandleW(file, final, ARRAYSIZE(final), 0) != length + 4 ||
        wcsncmp(final, L"\\\\?\\", 4) || _wcsicmp(final + 4, path) ||
        !GetBinaryTypeW(path, &type) || (type != SCS_32BIT_BINARY && type != SCS_64BIT_BINARY)) {
        CloseHandle(file);
        return INVALID_HANDLE_VALUE;
    }
    return file;
}

/* FwpmGetAppIdFromFileName0 resolves the name independently. Require the
 * lower-case WFP device path to agree with the file we actually opened. */
static BOOL samePath(HANDLE file, const FWP_BYTE_BLOB *id)
{
    wchar_t native[MAX_PATH + 64];
    DWORD n = GetFinalPathNameByHandleW(file, native, ARRAYSIZE(native), VOLUME_NAME_NT);
    if (!n || n >= ARRAYSIZE(native) || !id || !id->data) return FALSE;
    const wchar_t *name = (const wchar_t *)id->data;
    return (id->size == n * sizeof(wchar_t) ||
            (id->size == (n + 1) * sizeof(wchar_t) && !name[n])) &&
           !_wcsnicmp(name, native, n);
}

static BOOL endpoint(const wchar_t *text, SOCKADDR_INET *ip)
{
    wchar_t canonical[INET6_ADDRSTRLEN];
    if (InetPtonW(AF_INET, text, &ip->Ipv4.sin_addr) == 1) {
        ULONG address = ntohl(ip->Ipv4.sin_addr.s_addr);
        ip->si_family = AF_INET;
        return address >= 0x01000000 && address < 0xe0000000 && (address >> 16) != 0xa9fe &&
            InetNtopW(AF_INET, &ip->Ipv4.sin_addr, canonical, ARRAYSIZE(canonical)) &&
            !wcscmp(canonical, text);
    }
    IN6_ADDR *v6 = &ip->Ipv6.sin6_addr;
    ip->si_family = AF_INET6;
    return InetPtonW(AF_INET6, text, v6) == 1 &&
        (IN6_IS_ADDR_LOOPBACK(v6) || (v6->s6_addr[0] & 0xe0) == 0x20 ||
         (v6->s6_addr[0] & 0xfe) == 0xfc) &&
        InetNtopW(AF_INET6, v6, canonical, ARRAYSIZE(canonical)) && !_wcsicmp(canonical, text);
}

static DWORD install(HANDLE engine, FWP_BYTE_BLOB *id, const SOCKADDR_INET *ip, UINT16 port)
{
    FWPM_FILTER0 filter = {0};
    FWPM_FILTER_CONDITION0 terms[5] = {0};
    FWP_BYTE_ARRAY16 address;
    filter.displayData.name = L"HarnessWatch temporary outbound TCP deny";
    filter.subLayerKey = FWPM_SUBLAYER_UNIVERSAL;
    filter.action.type = FWP_ACTION_BLOCK;
    filter.weight.type = FWP_EMPTY;
    filter.numFilterConditions = ARRAYSIZE(terms);
    filter.filterCondition = terms;
    terms[0].fieldKey = FWPM_CONDITION_ALE_APP_ID;
    terms[0].matchType = FWP_MATCH_EQUAL;
    terms[0].conditionValue.type = FWP_BYTE_BLOB_TYPE;
    terms[0].conditionValue.byteBlob = id;
    terms[1].fieldKey = FWPM_CONDITION_IP_PROTOCOL;
    terms[1].matchType = FWP_MATCH_EQUAL;
    terms[1].conditionValue.type = FWP_UINT8;
    terms[1].conditionValue.uint8 = IPPROTO_TCP;
    terms[2].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
    terms[2].matchType = FWP_MATCH_EQUAL;
    if (ip->si_family == AF_INET) {
        filter.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
        terms[2].conditionValue.type = FWP_UINT32;
        terms[2].conditionValue.uint32 = ntohl(ip->Ipv4.sin_addr.s_addr);
    } else {
        filter.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V6;
        memcpy(address.byteArray16, &ip->Ipv6.sin6_addr, sizeof(address.byteArray16));
        terms[2].conditionValue.type = FWP_BYTE_ARRAY16_TYPE;
        terms[2].conditionValue.byteArray16 = &address;
    }
    terms[3].fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
    terms[3].matchType = FWP_MATCH_EQUAL;
    terms[3].conditionValue.type = FWP_UINT16;
    terms[3].conditionValue.uint16 = port;
    /* Policy changes can cause ALE to reauthorize already-open flows. */
    terms[4].fieldKey = FWPM_CONDITION_FLAGS;
    terms[4].matchType = FWP_MATCH_FLAGS_NONE_SET;
    terms[4].conditionValue.type = FWP_UINT32;
    terms[4].conditionValue.uint32 = FWP_CONDITION_FLAG_IS_REAUTHORIZE;
    return FwpmFilterAdd0(engine, &filter, NULL, NULL);
}

/* Don't let a stalled stdout pipe or a paused console extend a trial. */
struct expiry {
    HANDLE engine;
    ULONGLONG end;
};

static DWORD WINAPI expire(void *arg)
{
    const struct expiry *trial = arg;
    while (GetTickCount64() < trial->end) Sleep(50);
    return FwpmEngineClose0(trial->engine);
}

static int guard(FWP_BYTE_BLOB *id, const SOCKADDR_INET *ip, UINT16 port, unsigned seconds)
{
    FWPM_SESSION0 session = {0};
    HANDLE engine;
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    session.displayData.name = L"HarnessWatch temporary TCP guard";
    DWORD error = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &engine);
    if (!error) {
        DWORD closeError;
        error = install(engine, id, ip, port);
        struct expiry trial = {engine, GetTickCount64() + 1000 * seconds};
        HANDLE timer = error ? NULL : CreateThread(NULL, 0, expire, &trial, 0, NULL);
        if (timer) {
            puts("ACTIVE - WFP filter installed. Ctrl+C to end early.");
            fflush(stdout);
            if (WaitForSingleObject(timer, INFINITE) != WAIT_OBJECT_0 ||
                !GetExitCodeThread(timer, &closeError)) ExitProcess(1);
            CloseHandle(timer);
        } else {
            closeError = FwpmEngineClose0(engine);
            if (!error) {
                fputs("Could not start expiry timer. Ending session.\n", stderr);
                return 1;
            }
        }
        /* BFE also ends the dynamic session if this process is terminated. */
        if (closeError) {
            fprintf(stderr, "WFP session close failed: 0x%08lx\n", closeError);
            return 1;
        }
    }
    if (error) {
        fprintf(stderr, "WFP open/add failed: 0x%08lx (no fallback)\n", error);
        if (error == ERROR_ACCESS_DENIED || error == (DWORD)E_ACCESSDENIED ||
            error == ERROR_PRIVILEGE_NOT_HELD || error == RPC_S_SERVER_UNAVAILABLE) return 77;
        return 1;
    }
    puts("REMOVED - dynamic WFP session closed.");
    return 0;
}

int wmain(int argc, wchar_t **argv)
{
    SOCKADDR_INET ip = {0};
    FWP_BYTE_BLOB *id = NULL;
    unsigned port, seconds;
    HANDLE file;
    if ((argc != 5 && !(argc == 6 && !wcscmp(argv[5], L"--apply"))) ||
        (port = number(argv[3], 65535)) == 0 || (seconds = number(argv[4], 60)) == 0 ||
        !endpoint(argv[2], &ip) || (file = program(argv[1])) == INVALID_HANDLE_VALUE) {
        fputs("Usage: windowsguard.exe ABSOLUTE_EXE NUMERIC_IP PORT SECONDS [--apply]\n"
              "Canonical local NTFS path to a dedicated .exe: amp, claude, codex, opencode, agy,\n"
              "antigravity, cursor-agent, grok, grok-windows-x86_64 or grok-windows-aarch64.\n"
              "Use a dedicated binary only; canonical unicast IP, port 1-65535, duration 1-60 s.\n",
              stderr);
        return 2;
    }
    DWORD error = FwpmGetAppIdFromFileName0(argv[1], &id);
    if (error || !samePath(file, id)) {
        fprintf(stderr, "No matching WFP application ID: 0x%08lx\n", error);
        if (!error && id) FwpmFreeMemory0((void **)&id);
        CloseHandle(file);
        return 1;
    }
    printf("Deny new outbound TCP | %ls | remote IP %ls port %u | %u seconds\n"
           "ALL users and profiles, every process at that path. Not a signature or PID.\n"
           "Shared endpoints may include login and inference. No UDP, other IPs or helpers.\n",
           argv[1], argv[2], port, seconds);
    int result = 0;
    if (argc == 5) puts("PREVIEW only. Repeat with --apply to request a temporary filter.");
    else if (fflush(stdout) || ferror(stdout)) result = 1;
    else result = guard(id, &ip, (UINT16)port, seconds);
    FwpmFreeMemory0((void **)&id);
    CloseHandle(file);
    return result;
}
#endif

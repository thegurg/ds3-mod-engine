#include "ds3.h"

#include <string.h>
#include <tlhelp32.h>

#include "items.h"

/* Addresses for Dark Souls III v1.15.0.0 (PE timestamp 0x598A43EF).
 * All values are image-relative (RVA); the module base is added at runtime.
 *
 * The drop flow mirrors the well-known "Item Drop" cheat table script:
 *   1. set_drop_data(&data) copies the 4-dword drop request into MenuMan+0x840
 *   2. drop_item(MapItemMan, 1, 0) asks the game to spawn that item as a pickup
 */
#define RVA_MENU_SET_DROP_DATA 0x00762820u
#define RVA_DROP_ITEM 0x007B8680u
#define RVA_MENU_MAN_PTR 0x0474C2E8u
#define RVA_MAP_ITEM_MAN_PTR 0x04752300u

#define EXPECTED_TIMESTAMP 0x598A43EFu
#define EXPECTED_SIZE_OF_IMAGE 0x063DF000u

static const uint8_t SIG_MENU_SET_DROP_DATA[] = {
    0x8B, 0x01, 0x48, 0x8B, 0x15, 0xBF, 0x9A, 0xFE, 0x03, 0x89, 0x82,
    0x40, 0x08, 0x00, 0x00, 0x8B, 0x41, 0x04,
};

static const uint8_t SIG_DROP_ITEM[] = {
    0x48, 0x89, 0x6C, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18, 0x48, 0x89,
    0x7C, 0x24, 0x20, 0x41, 0x56, 0x48, 0x83, 0xEC, 0x70, 0x41, 0x0F, 0xB6,
    0xF0, 0x8B, 0xEA, 0x4C, 0x8B, 0xF1,
};

const char *ds3_status_str(Ds3Status status)
{
    switch (status) {
    case DS3_OK:
        return "ok";
    case DS3_ERR_NO_PROCESS:
        return "DarkSoulsIII.exe was not found (is the game running in this Wine prefix?)";
    case DS3_ERR_OPEN_PROCESS:
        return "could not open the game process";
    case DS3_ERR_NO_MODULE:
        return "could not locate the DarkSoulsIII.exe module in the target process";
    case DS3_ERR_WRONG_BUILD:
        return "unsupported game build (expected Dark Souls III v1.15.0.0)";
    case DS3_ERR_NOT_ATTACHED:
        return "not attached to the game";
    case DS3_ERR_NOT_READY:
        return "game is not ready for item drops";
    case DS3_ERR_REMOTE_ALLOC:
        return "VirtualAllocEx failed in the game process";
    case DS3_ERR_REMOTE_WRITE:
        return "WriteProcessMemory failed in the game process";
    case DS3_ERR_REMOTE_THREAD:
        return "CreateRemoteThread failed in the game process";
    case DS3_ERR_TIMEOUT:
        return "remote thread timed out";
    default:
        return "unknown error";
    }
}

DWORD ds3_last_error(const Ds3Session *s)
{
    return s ? s->last_error : 0;
}

static int read_mem(Ds3Session *s, uintptr_t addr, void *buf, size_t size)
{
    SIZE_T got = 0;
    if (!ReadProcessMemory(s->process, (LPCVOID)addr, buf, size, &got))
        return 0;
    return got == size;
}

static int plausible_ptr(uintptr_t p)
{
    return p >= 0x10000ULL && p < 0x0000800000000000ULL;
}

static int find_game_process(DWORD *out_pid)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE)
        return 0;

    PROCESSENTRY32 pe;
    memset(&pe, 0, sizeof(pe));
    pe.dwSize = sizeof(pe);

    int found = 0;
    if (Process32First(snap, &pe)) {
        do {
            if (ascii_iequals(pe.szExeFile, "DarkSoulsIII.exe")) {
                *out_pid = pe.th32ProcessID;
                found = 1;
                break;
            }
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    return found;
}

static uintptr_t find_module_base(DWORD pid)
{
    HANDLE snap =
        CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE)
        return 0;

    MODULEENTRY32 me;
    memset(&me, 0, sizeof(me));
    me.dwSize = sizeof(me);

    uintptr_t base = 0;
    if (Module32First(snap, &me)) {
        do {
            const char *base_name = me.szExePath;
            for (const char *p = me.szExePath; *p; p++) {
                if (*p == '\\' || *p == '/')
                    base_name = p + 1;
            }
            if (ascii_iequals(me.szModule, "DarkSoulsIII.exe") ||
                ascii_iequals(base_name, "DarkSoulsIII.exe")) {
                base = (uintptr_t)me.modBaseAddr;
                break;
            }
        } while (Module32Next(snap, &me));
    }
    CloseHandle(snap);
    return base;
}

/* Verifies the exact game build: PE header fields plus machine-code
 * signatures of the two functions we call. This makes sure we never write
 * code into an unsupported executable. */
static Ds3Status validate_build(Ds3Session *s)
{
    uint8_t hdr[0x400];
    if (!read_mem(s, s->base, hdr, sizeof(hdr)))
        return DS3_ERR_WRONG_BUILD;
    if (hdr[0] != 'M' || hdr[1] != 'Z')
        return DS3_ERR_WRONG_BUILD;

    uint32_t pe_off = 0;
    memcpy(&pe_off, hdr + 0x3C, sizeof(pe_off));
    if (pe_off > sizeof(hdr) - 0x108)
        return DS3_ERR_WRONG_BUILD;
    if (memcmp(hdr + pe_off, "PE\0\0", 4) != 0)
        return DS3_ERR_WRONG_BUILD;

    uint16_t machine = 0, opt_magic = 0;
    uint32_t timestamp = 0, size_of_image = 0;
    memcpy(&machine, hdr + pe_off + 4, sizeof(machine));
    memcpy(&timestamp, hdr + pe_off + 8, sizeof(timestamp));
    memcpy(&opt_magic, hdr + pe_off + 24, sizeof(opt_magic));
    memcpy(&size_of_image, hdr + pe_off + 24 + 56, sizeof(size_of_image));

    if (machine != 0x8664 || opt_magic != 0x20B)
        return DS3_ERR_WRONG_BUILD;
    if (timestamp != EXPECTED_TIMESTAMP ||
        size_of_image != EXPECTED_SIZE_OF_IMAGE)
        return DS3_ERR_WRONG_BUILD;

    uint8_t sig[64];
    size_t n = sizeof(SIG_MENU_SET_DROP_DATA);
    if (!read_mem(s, s->base + RVA_MENU_SET_DROP_DATA, sig, n) ||
        memcmp(sig, SIG_MENU_SET_DROP_DATA, n) != 0)
        return DS3_ERR_WRONG_BUILD;

    n = sizeof(SIG_DROP_ITEM);
    if (!read_mem(s, s->base + RVA_DROP_ITEM, sig, n) ||
        memcmp(sig, SIG_DROP_ITEM, n) != 0)
        return DS3_ERR_WRONG_BUILD;

    return DS3_OK;
}

void ds3_detach(Ds3Session *s)
{
    if (s->process && s->process != INVALID_HANDLE_VALUE)
        CloseHandle(s->process);
    memset(s, 0, sizeof(*s));
}

Ds3Status ds3_attach(Ds3Session *s)
{
    memset(s, 0, sizeof(*s));

    DWORD pid = 0;
    if (!find_game_process(&pid))
        return DS3_ERR_NO_PROCESS;

    HANDLE proc = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE |
                                  PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD |
                                  PROCESS_QUERY_INFORMATION | SYNCHRONIZE,
                              FALSE, pid);
    if (!proc) {
        s->last_error = GetLastError();
        return DS3_ERR_OPEN_PROCESS;
    }

    s->pid = pid;
    s->process = proc;

    uintptr_t base = find_module_base(pid);
    if (!base) {
        DWORD err = GetLastError();
        ds3_detach(s);
        s->last_error = err;
        return DS3_ERR_NO_MODULE;
    }
    s->base = base;

    Ds3Status st = validate_build(s);
    if (st != DS3_OK) {
        DWORD err = GetLastError();
        ds3_detach(s);
        s->last_error = err;
        return st;
    }

    s->attached = 1;
    s->last_error = 0;
    return DS3_OK;
}

Ds3Status ds3_check_ready(Ds3Session *s, uintptr_t *map_item_man,
                          uintptr_t *menu_man)
{
    if (!s->attached)
        return DS3_ERR_NOT_ATTACHED;

    uintptr_t map = 0, menu = 0;
    if (!read_mem(s, s->base + RVA_MAP_ITEM_MAN_PTR, &map, sizeof(map)) ||
        !read_mem(s, s->base + RVA_MENU_MAN_PTR, &menu, sizeof(menu)))
        return DS3_ERR_NOT_READY;
    if (!plausible_ptr(map) || !plausible_ptr(menu))
        return DS3_ERR_NOT_READY;

    uint64_t probe = 0;
    if (!read_mem(s, map, &probe, sizeof(probe)) ||
        !read_mem(s, menu, &probe, sizeof(probe)))
        return DS3_ERR_NOT_READY;

    if (map_item_man)
        *map_item_man = map;
    if (menu_man)
        *menu_man = menu;
    return DS3_OK;
}

typedef struct {
    uint32_t category;   /* e.g. 0x40000000 for goods */
    uint32_t param_id;   /* e.g. 0x000001F4 for Ember */
    uint32_t durability; /* 0xFFFFFFFF = normal */
    uint32_t quantity;
} DropData;

static void emit_u8(uint8_t *buf, size_t *n, uint8_t v)
{
    buf[(*n)++] = v;
}

static void emit_u32(uint8_t *buf, size_t *n, uint32_t v)
{
    memcpy(buf + *n, &v, 4);
    *n += 4;
}

static void emit_u64(uint8_t *buf, size_t *n, uint64_t v)
{
    memcpy(buf + *n, &v, 8);
    *n += 8;
}

/* Shellcode (Win64 ABI) run by a remote thread. RCX (thread argument) is a
 * pointer to the DropData at the start of the remote page. */
static void build_shellcode(uint8_t *sc, size_t *out_len, uintptr_t va_set_data,
                            uintptr_t va_map_global, uintptr_t va_drop_item)
{
    size_t n = 0;

    emit_u8(sc, &n, 0x53);                   /* push rbx                    */
    emit_u8(sc, &n, 0x48);                   /* sub rsp, 0x20 (shadow space) */
    emit_u8(sc, &n, 0x83);
    emit_u8(sc, &n, 0xEC);
    emit_u8(sc, &n, 0x20);
    emit_u8(sc, &n, 0x48);                   /* mov rbx, rcx                */
    emit_u8(sc, &n, 0x89);
    emit_u8(sc, &n, 0xCB);
    emit_u8(sc, &n, 0x48);                   /* mov rcx, rbx                */
    emit_u8(sc, &n, 0x89);
    emit_u8(sc, &n, 0xD9);
    emit_u8(sc, &n, 0x48);                   /* mov rax, va_set_data        */
    emit_u8(sc, &n, 0xB8);
    emit_u64(sc, &n, (uint64_t)va_set_data);
    emit_u8(sc, &n, 0xFF);                   /* call rax                    */
    emit_u8(sc, &n, 0xD0);
    emit_u8(sc, &n, 0x48);                   /* mov rax, va_map_global      */
    emit_u8(sc, &n, 0xB8);
    emit_u64(sc, &n, (uint64_t)va_map_global);
    emit_u8(sc, &n, 0x48);                   /* mov rcx, [rax]              */
    emit_u8(sc, &n, 0x8B);
    emit_u8(sc, &n, 0x08);
    emit_u8(sc, &n, 0x45);                   /* xor r8d, r8d                */
    emit_u8(sc, &n, 0x31);
    emit_u8(sc, &n, 0xC0);
    emit_u8(sc, &n, 0xBA);                   /* mov edx, 1                  */
    emit_u32(sc, &n, 1);
    emit_u8(sc, &n, 0x48);                   /* mov rax, va_drop_item       */
    emit_u8(sc, &n, 0xB8);
    emit_u64(sc, &n, (uint64_t)va_drop_item);
    emit_u8(sc, &n, 0xFF);                   /* call rax                    */
    emit_u8(sc, &n, 0xD0);
    emit_u8(sc, &n, 0x48);                   /* add rsp, 0x20               */
    emit_u8(sc, &n, 0x83);
    emit_u8(sc, &n, 0xC4);
    emit_u8(sc, &n, 0x20);
    emit_u8(sc, &n, 0x5B);                   /* pop rbx                     */
    emit_u8(sc, &n, 0x31);                   /* xor eax, eax (exit code 0)  */
    emit_u8(sc, &n, 0xC0);
    emit_u8(sc, &n, 0xC3);                   /* ret                         */

    *out_len = n;
}

Ds3Status ds3_drop(Ds3Session *s, uint32_t item_id, uint32_t quantity)
{
    if (!s->attached) {
        Ds3Status st = ds3_attach(s);
        if (st != DS3_OK)
            return st;
    } else {
        DWORD code = 0;
        if (!GetExitCodeProcess(s->process, &code) || code != STILL_ACTIVE) {
            ds3_detach(s);
            Ds3Status st = ds3_attach(s);
            if (st != DS3_OK)
                return st;
        }
    }

    Ds3Status st = ds3_check_ready(s, NULL, NULL);
    if (st != DS3_OK)
        return st;

    /* Remote page layout:
     *   0x000..0x00F  DropData (16 bytes)
     *   0x100..       shellcode
     */
    uint8_t page[0x200];
    memset(page, 0, sizeof(page));

    DropData data;
    data.category = item_id & 0xF0000000u;
    data.param_id = item_id & 0x0FFFFFFFu;
    data.durability = 0xFFFFFFFFu;
    data.quantity = quantity;
    memcpy(page, &data, sizeof(data));

    size_t sc_len = 0;
    build_shellcode(page + 0x100, &sc_len,
                    s->base + RVA_MENU_SET_DROP_DATA,
                    s->base + RVA_MAP_ITEM_MAN_PTR, s->base + RVA_DROP_ITEM);

    uint8_t *remote = (uint8_t *)VirtualAllocEx(
        s->process, NULL, 0x1000, MEM_COMMIT | MEM_RESERVE,
        PAGE_EXECUTE_READWRITE);
    if (!remote) {
        s->last_error = GetLastError();
        return DS3_ERR_REMOTE_ALLOC;
    }

    SIZE_T written = 0;
    if (!WriteProcessMemory(s->process, remote, page, sizeof(page),
                            &written) ||
        written != sizeof(page)) {
        s->last_error = GetLastError();
        VirtualFreeEx(s->process, remote, 0, MEM_RELEASE);
        return DS3_ERR_REMOTE_WRITE;
    }

    HANDLE thread = CreateRemoteThread(
        s->process, NULL, 0,
        (LPTHREAD_START_ROUTINE)(void *)(remote + 0x100), remote, 0, NULL);
    if (!thread) {
        s->last_error = GetLastError();
        VirtualFreeEx(s->process, remote, 0, MEM_RELEASE);
        return DS3_ERR_REMOTE_THREAD;
    }

    Ds3Status result = DS3_OK;
    DWORD wait = WaitForSingleObject(thread, 5000);
    if (wait == WAIT_OBJECT_0) {
        DWORD exit_code = 0;
        GetExitCodeThread(thread, &exit_code);
        VirtualFreeEx(s->process, remote, 0, MEM_RELEASE);
        if (exit_code != 0) {
            s->last_error = exit_code;
            result = DS3_ERR_REMOTE_THREAD;
        }
    } else if (wait == WAIT_TIMEOUT) {
        s->last_error = ERROR_TIMEOUT;
        result = DS3_ERR_TIMEOUT;
        /* Deliberately leak the remote page: the thread might still run. */
    } else {
        s->last_error = GetLastError();
        VirtualFreeEx(s->process, remote, 0, MEM_RELEASE);
        result = DS3_ERR_REMOTE_THREAD;
    }

    CloseHandle(thread);
    return result;
}

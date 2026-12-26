#include "ds3.h"

#include <string.h>
#include <tlhelp32.h>

#include "items.h"

/* Addresses for the supported builds (see the per-build tables below).
 * All values are image-relative (RVA); the module base is added at runtime.
 *
 * The drop flow mirrors the well-known "Item Drop" cheat table script:
 *   1. set_drop_data(&data) copies the 4-dword drop request into MenuMan+0x840
 *   2. drop_item(MapItemMan, 1, 0) asks the game to spawn that item as a pickup
 */
/* Per-build tables. The supported game builds are v1.15.0.0
 * (PE timestamp 0x598A43EF) and v1.15.2 (PE timestamp 0x639C4DDD).
 * All RVAs are image-relative; the module base is added at runtime. */
struct Ds3Build {
    uint32_t timestamp;
    uint32_t size_of_image;
    uint32_t rva_wcm;
    uint32_t rva_menu_man_ptr;
    uint32_t rva_map_item_man_ptr;
    uint32_t rva_set_drop_data;
    uint32_t rva_drop_item;
    uint32_t rva_spawn_fn;
    uint32_t rva_attack_convert;
    const uint8_t *sig_set_drop_data;
    size_t sig_set_drop_data_len;
    const uint8_t *sig_drop_item;
    size_t sig_drop_item_len;
    const uint8_t *sig_spawn_fn;
    size_t sig_spawn_fn_len;
    const uint8_t *sig_attack_convert;
    size_t sig_attack_convert_len;
};

static const uint8_t SIG_SET_DROP_DATA_1150[] = {
    0x8B, 0x01, 0x48, 0x8B, 0x15, 0xBF, 0x9A, 0xFE, 0x03, 0x89, 0x82,
    0x40, 0x08, 0x00, 0x00, 0x8B, 0x41, 0x04,
};
static const uint8_t SIG_SET_DROP_DATA_1152[] = {
    0x8B, 0x01, 0x48, 0x8B, 0x15, 0x8F, 0xE0, 0xFF, 0x03, 0x89, 0x82,
    0x40, 0x08, 0x00, 0x00, 0x8B, 0x41, 0x04,
};
static const uint8_t SIG_DROP_ITEM_COMMON[] = {
    0x48, 0x89, 0x6C, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18, 0x48, 0x89,
    0x7C, 0x24, 0x20, 0x41, 0x56, 0x48, 0x83, 0xEC, 0x70, 0x41, 0x0F, 0xB6,
    0xF0, 0x8B, 0xEA, 0x4C, 0x8B, 0xF1,
};
static const uint8_t SIG_SPAWN_FN_COMMON[] = {
    0x48, 0x83, 0xEC, 0x28, 0xFF, 0xCA, 0x74, 0x7E,
    0xFF, 0xCA, 0x74, 0x3F, 0xFF, 0xCA, 0x75, 0x7F,
};
static const uint8_t SIG_ATTACK_CONVERT_COMMON[] = {
    0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83,
    0xEC, 0x20, 0x49, 0x8B, 0xD8, 0x48, 0x8B, 0xF9,
};

static const Ds3Build BUILDS[] = {
    { /* v1.15.0.0 */
      0x598A43EFu, 0x063DF000u,
      0x04768E78u /* wcm */, 0x0474C2E8u /* menu man */,
      0x04752300u /* map item man */, 0x00762820u /* set drop data */,
      0x007B8680u /* drop item */, 0x00A07E60u /* spawn fn */,
      0x005CC4D0u /* attack convert */,
      SIG_SET_DROP_DATA_1150, sizeof(SIG_SET_DROP_DATA_1150),
      SIG_DROP_ITEM_COMMON, sizeof(SIG_DROP_ITEM_COMMON),
      SIG_SPAWN_FN_COMMON, sizeof(SIG_SPAWN_FN_COMMON),
      SIG_ATTACK_CONVERT_COMMON, sizeof(SIG_ATTACK_CONVERT_COMMON) },
    { /* v1.15.2 */
      0x639C4DDDu, 0x056C1000u,
      0x0477FDB8u /* wcm */, 0x04763258u /* menu man */,
      0x04769240u /* map item man */, 0x007651C0u /* set drop data */,
      0x007C05D0u /* drop item */, 0x00A122F0u /* spawn fn */,
      0x005CE840u /* attack convert */,
      SIG_SET_DROP_DATA_1152, sizeof(SIG_SET_DROP_DATA_1152),
      SIG_DROP_ITEM_COMMON, sizeof(SIG_DROP_ITEM_COMMON),
      SIG_SPAWN_FN_COMMON, sizeof(SIG_SPAWN_FN_COMMON),
      SIG_ATTACK_CONVERT_COMMON, sizeof(SIG_ATTACK_CONVERT_COMMON) },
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
        return "unsupported game build (expected Dark Souls III v1.15.0.0 or v1.15.2)";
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

    const Ds3Build *build = NULL;
    for (size_t i = 0; i < sizeof(BUILDS) / sizeof(BUILDS[0]); i++) {
        if (BUILDS[i].timestamp == timestamp &&
            BUILDS[i].size_of_image == size_of_image) {
            build = &BUILDS[i];
            break;
        }
    }
    if (!build)
        return DS3_ERR_WRONG_BUILD;
    s->build = build;

    uint8_t sig[64];
    if (!read_mem(s, s->base + build->rva_set_drop_data, sig,
                  build->sig_set_drop_data_len) ||
        memcmp(sig, build->sig_set_drop_data,
               build->sig_set_drop_data_len) != 0)
        return DS3_ERR_WRONG_BUILD;

    if (!read_mem(s, s->base + build->rva_drop_item, sig,
                  build->sig_drop_item_len) ||
        memcmp(sig, build->sig_drop_item, build->sig_drop_item_len) != 0)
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
    if (!read_mem(s, s->base + s->build->rva_map_item_man_ptr, &map,
                  sizeof(map)) ||
        !read_mem(s, s->base + s->build->rva_menu_man_ptr, &menu,
                  sizeof(menu)))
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
                    s->base + s->build->rva_set_drop_data,
                    s->base + s->build->rva_map_item_man_ptr,
                    s->base + s->build->rva_drop_item);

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

/* ---- Generic memory access / remote calls ---- */

/* Cheat-side offsets come from the matched Ds3Build table. */

int ds3_read(Ds3Session *s, uintptr_t addr, void *buf, size_t size)
{
    return s->attached && read_mem(s, addr, buf, size);
}

int ds3_write(Ds3Session *s, uintptr_t addr, const void *buf, size_t size)
{
    SIZE_T done = 0;
    if (!s->attached)
        return 0;
    if (!WriteProcessMemory(s->process, (LPVOID)addr, buf, size, &done)) {
        s->last_error = GetLastError();
        return 0;
    }
    return done == size;
}

uintptr_t ds3_qword(Ds3Session *s, uintptr_t addr)
{
    uintptr_t v = 0;
    ds3_read(s, addr, &v, sizeof(v));
    return v;
}

uint32_t ds3_dword(Ds3Session *s, uintptr_t addr)
{
    uint32_t v = 0;
    ds3_read(s, addr, &v, sizeof(v));
    return v;
}

int ds3_write_dword(Ds3Session *s, uintptr_t addr, uint32_t v)
{
    return ds3_write(s, addr, &v, sizeof(v));
}

/* Remote page: fn/args at +0x00, stub code at +0x100.
 * Stub (Win64): mov r10,rcx; sub rsp,0x28; load fn+args; call rax;
 *               add rsp,0x28; xor eax,eax; ret                  */
Ds3Status ds3_remote_call(Ds3Session *s, uintptr_t fn, uint64_t a1,
                          uint64_t a2, uint64_t a3, uint64_t a4)
{
    if (!s->attached)
        return DS3_ERR_NOT_ATTACHED;

    uint8_t page[0x400];
    memset(page, 0, sizeof(page));
    memcpy(page + 0x00, &fn, 8);
    memcpy(page + 0x08, &a1, 8);
    memcpy(page + 0x10, &a2, 8);
    memcpy(page + 0x18, &a3, 8);
    memcpy(page + 0x20, &a4, 8);

    static const uint8_t stub[] = {
        0x4C, 0x8B, 0xD1,                    /* mov r10, rcx          */
        0x48, 0x83, 0xEC, 0x28,              /* sub rsp, 0x28         */
        0x49, 0x8B, 0x02,                    /* mov rax, [r10]        */
        0x49, 0x8B, 0x4A, 0x08,              /* mov rcx, [r10+8]      */
        0x49, 0x8B, 0x52, 0x10,              /* mov rdx, [r10+0x10]   */
        0x4D, 0x8B, 0x42, 0x18,              /* mov r8,  [r10+0x18]   */
        0x4D, 0x8B, 0x4A, 0x20,              /* mov r9,  [r10+0x20]   */
        0xFF, 0xD0,                          /* call rax              */
        0x48, 0x83, 0xC4, 0x28,              /* add rsp, 0x28         */
        0x31, 0xC0, 0xC3,                    /* xor eax,eax; ret      */
    };
    memcpy(page + 0x100, stub, sizeof(stub));

    void *remote = VirtualAllocEx(s->process, NULL, sizeof(page),
                                  MEM_COMMIT | MEM_RESERVE,
                                  PAGE_EXECUTE_READWRITE);
    if (!remote) {
        s->last_error = GetLastError();
        return DS3_ERR_REMOTE_ALLOC;
    }
    SIZE_T done = 0;
    if (!WriteProcessMemory(s->process, remote, page, sizeof(page), &done) ||
        done != sizeof(page)) {
        s->last_error = GetLastError();
        VirtualFreeEx(s->process, remote, 0, MEM_RELEASE);
        return DS3_ERR_REMOTE_WRITE;
    }
    HANDLE th = CreateRemoteThread(s->process, NULL, 0,
                                   (LPTHREAD_START_ROUTINE)(void *)((uint8_t *)remote + 0x100),
                                   remote, 0, NULL);
    if (!th) {
        s->last_error = GetLastError();
        VirtualFreeEx(s->process, remote, 0, MEM_RELEASE);
        return DS3_ERR_REMOTE_THREAD;
    }
    Ds3Status result = DS3_OK;
    DWORD wait = WaitForSingleObject(th, 10000);
    if (wait == WAIT_OBJECT_0) {
        VirtualFreeEx(s->process, remote, 0, MEM_RELEASE);
    } else if (wait == WAIT_TIMEOUT) {
        s->last_error = ERROR_TIMEOUT;
        result = DS3_ERR_TIMEOUT; /* leak page: thread may still run */
    } else {
        s->last_error = GetLastError();
        VirtualFreeEx(s->process, remote, 0, MEM_RELEASE);
        result = DS3_ERR_REMOTE_THREAD;
    }
    CloseHandle(th);
    return result;
}

Ds3Status ds3_attach_cheats(Ds3Session *s)
{
    Ds3Status st = ds3_attach(s);
    if (st != DS3_OK)
        return st;
    uint8_t sig[16];
    if (!read_mem(s, s->base + s->build->rva_spawn_fn, sig,
                  s->build->sig_spawn_fn_len) ||
        memcmp(sig, s->build->sig_spawn_fn, s->build->sig_spawn_fn_len) != 0)
        return DS3_ERR_WRONG_BUILD;
    if (!read_mem(s, s->base + s->build->rva_attack_convert, sig,
                  s->build->sig_attack_convert_len) ||
        memcmp(sig, s->build->sig_attack_convert,
               s->build->sig_attack_convert_len) != 0)
        return DS3_ERR_WRONG_BUILD;
    return DS3_OK;
}

/* ---- Character helpers ---- */

static uintptr_t world_chr_man(Ds3Session *s)
{
    return s->build ? ds3_qword(s, s->base + s->build->rva_wcm) : 0;
}

int ds3_player(Ds3Session *s, uintptr_t *chr, uintptr_t *r, uintptr_t *stats)
{
    uintptr_t wcm = world_chr_man(s);
    uintptr_t p = wcm ? ds3_qword(s, wcm + 0x80) : 0;
    uintptr_t rr = p ? ds3_qword(s, p + 0x1F90) : 0;
    uintptr_t st = rr ? ds3_qword(s, rr + 0x18) : 0;
    if (chr)
        *chr = p;
    if (r)
        *r = rr;
    if (stats)
        *stats = st;
    return p && rr;
}

uintptr_t ds3_spawned(Ds3Session *s)
{
    uintptr_t wcm = world_chr_man(s);
    if (!wcm)
        return 0;
    uintptr_t begin = ds3_qword(s, wcm + 0x2FF8);
    uintptr_t end = ds3_qword(s, wcm + 0x3000);
    if (!plausible_ptr(begin) || !plausible_ptr(end) || end <= begin)
        return 0;
    return ds3_qword(s, end - 8);
}

static uintptr_t chr_pos_obj(Ds3Session *s, uintptr_t chr)
{
    uintptr_t r = chr ? ds3_qword(s, chr + 0x1F90) : 0;
    return r ? ds3_qword(s, r + 0x68) : 0;
}

int ds3_chr_pos(Ds3Session *s, uintptr_t chr, float out[3])
{
    uintptr_t o = chr_pos_obj(s, chr);
    return o && ds3_read(s, o + 0x80, out, 3 * sizeof(float));
}

int ds3_set_chr_pos(Ds3Session *s, uintptr_t chr, const float in[3])
{
    uintptr_t o = chr_pos_obj(s, chr);
    return o && ds3_write(s, o + 0x80, in, 3 * sizeof(float));
}

Ds3Status ds3_spawn(Ds3Session *s, uint32_t chr_id, uint32_t think_id,
                    uint32_t npc_id, float dist, float height, float angle,
                    uintptr_t *out_chr)
{
    if (!s->attached)
        return DS3_ERR_NOT_ATTACHED;
    uintptr_t wcm = world_chr_man(s);
    uintptr_t sp = wcm ? ds3_qword(s, wcm + 0x3018) : 0;
    if (!plausible_ptr(sp))
        return DS3_ERR_NOT_READY;

    uintptr_t begin0 = ds3_qword(s, wcm + 0x2FF8);
    uintptr_t end0 = ds3_qword(s, wcm + 0x3000);
    long long before = (plausible_ptr(begin0) && plausible_ptr(end0) &&
                        end0 > begin0)
                           ? (long long)((end0 - begin0) / 8)
                           : 0;

    ds3_write_dword(s, sp + 0x124, think_id);
    ds3_write_dword(s, sp + 0x128, npc_id);
    ds3_write_dword(s, sp + 0x1B0, chr_id);
    ds3_write(s, sp + 0x1B4, &dist, sizeof(dist));
    ds3_write(s, sp + 0x1B8, &height, sizeof(height));
    ds3_write(s, sp + 0x1B4 + 8, &angle, sizeof(angle));

    Ds3Status st =
        ds3_remote_call(s, s->base + s->build->rva_spawn_fn, sp, 1, 0, 0);
    if (st != DS3_OK)
        return st;

    for (int i = 0; i < 30; i++) {
        Sleep(100);
        uintptr_t begin = ds3_qword(s, wcm + 0x2FF8);
        uintptr_t end = ds3_qword(s, wcm + 0x3000);
        if (plausible_ptr(begin) && plausible_ptr(end) && end > begin &&
            (long long)((end - begin) / 8) > before) {
            if (out_chr)
                *out_chr = ds3_qword(s, end - 8);
            return DS3_OK;
        }
    }
    return DS3_ERR_TIMEOUT;
}

Ds3Status ds3_despawn(Ds3Session *s)
{
    if (!s->attached)
        return DS3_ERR_NOT_ATTACHED;
    uintptr_t wcm = world_chr_man(s);
    uintptr_t sp = wcm ? ds3_qword(s, wcm + 0x3018) : 0;
    if (!plausible_ptr(sp))
        return DS3_ERR_NOT_READY;
    return ds3_remote_call(s, s->base + s->build->rva_spawn_fn, sp, 2, 0, 0);
}

Ds3Status ds3_force_attack(Ds3Session *s, uintptr_t chr, uint32_t attack_id,
                           int hold_ms)
{
    if (!s->attached)
        return DS3_ERR_NOT_ATTACHED;
    if (!plausible_ptr(chr))
        return DS3_ERR_NOT_READY;
    uintptr_t ctrl = ds3_qword(s, chr + 0x50);
    uintptr_t manip = ds3_qword(s, chr + 0x58);
    uintptr_t think = manip ? ds3_qword(s, manip + 0x320) : 0;
    if (!plausible_ptr(ctrl) || !plausible_ptr(manip) ||
        !plausible_ptr(think))
        return DS3_ERR_NOT_READY;

    uint32_t saved = ds3_dword(s, think + 0x7434);
    ds3_write_dword(s, think + 0x7434, attack_id);

    Ds3Status st = DS3_OK;
    DWORD start = GetTickCount();
    for (;;) {
        st = ds3_remote_call(s, s->base + s->build->rva_attack_convert, manip,
                             0, ctrl, 0);
        if (st != DS3_OK)
            break;
        if (hold_ms <= 0 ||
            (int)(GetTickCount() - start) >= hold_ms)
            break;
        Sleep(30);
    }
    ds3_write_dword(s, think + 0x7434, saved);
    return st;
}

Ds3Status ds3_set_god(Ds3Session *s, int on)
{
    uintptr_t p = 0;
    if (!ds3_player(s, &p, NULL, NULL) || !plausible_ptr(p))
        return DS3_ERR_NOT_READY;
    uint8_t b = 0;
    if (!ds3_read(s, p + 0x1A09, &b, 1))
        return DS3_ERR_NOT_READY;
    b = on ? (uint8_t)(b | 0x80) : (uint8_t)(b & 0x7F);
    return ds3_write(s, p + 0x1A09, &b, 1) ? DS3_OK : DS3_ERR_REMOTE_WRITE;
}

int ds3_get_god(Ds3Session *s)
{
    uintptr_t p = 0;
    uint8_t b = 0;
    if (!ds3_player(s, &p, NULL, NULL) || !plausible_ptr(p))
        return 0;
    if (!ds3_read(s, p + 0x1A09, &b, 1))
        return 0;
    return (b & 0x80) != 0;
}

Ds3Status ds3_heal_player(Ds3Session *s)
{
    uintptr_t stats = 0;
    if (!ds3_player(s, NULL, NULL, &stats) || !plausible_ptr(stats))
        return DS3_ERR_NOT_READY;
    /* S+0xD8 HP (base +0xDC), +0xE4 FP (base +0xE8), +0xF0 SP (base +0xF4) */
    ds3_write_dword(s, stats + 0xD8, ds3_dword(s, stats + 0xDC));
    ds3_write_dword(s, stats + 0xE4, ds3_dword(s, stats + 0xE8));
    ds3_write_dword(s, stats + 0xF0, ds3_dword(s, stats + 0xF4));
    return DS3_OK;
}

Ds3Status ds3_kill_spawned(Ds3Session *s)
{
    uintptr_t chr = ds3_spawned(s);
    if (!plausible_ptr(chr))
        return DS3_ERR_NOT_READY;
    uintptr_t r = ds3_qword(s, chr + 0x1F90);
    uintptr_t stats = r ? ds3_qword(s, r + 0x18) : 0;
    if (!plausible_ptr(stats))
        return DS3_ERR_NOT_READY;
    return ds3_write_dword(s, stats + 0xD8, 0) ? DS3_OK
                                               : DS3_ERR_REMOTE_WRITE;
}

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../ds3.h"
#include "../items.h"

static Ds3Session g_session;

/* ---- freeze thread state ---- */
static volatile LONG g_freeze_hp;
static volatile LONG g_freeze_sp;
static volatile LONG g_freeze_fp;
static HANDLE g_freeze_thread;

static DWORD WINAPI freeze_proc(LPVOID param)
{
    (void)param;
    for (;;) {
        Sleep(50);
        if (!g_freeze_hp && !g_freeze_sp && !g_freeze_fp)
            continue;
        uintptr_t stats = 0;
        if (!ds3_player(&g_session, NULL, NULL, &stats) || !stats)
            continue;
        if (g_freeze_hp)
            ds3_write_dword(&g_session, stats + 0xD8,
                            ds3_dword(&g_session, stats + 0xDC));
        if (g_freeze_fp)
            ds3_write_dword(&g_session, stats + 0xE4,
                            ds3_dword(&g_session, stats + 0xE8));
        if (g_freeze_sp)
            ds3_write_dword(&g_session, stats + 0xF0,
                            ds3_dword(&g_session, stats + 0xF4));
    }
}

static void print_help(void)
{
    printf("Commands:\n");
    printf("  status                            Show connection + player state\n");
    printf("  spawn <vordt|lizard|id think npc> [dist height angle]\n");
    printf("                                    Debug-spawn a character\n");
    printf("  despawn                           Delete last spawned character\n");
    printf("  god [on|off]                      Player invulnerability\n");
    printf("  heal                              Restore HP/SP/FP to base\n");
    printf("  freeze <hp|sp|fp|all|off>         Keep a meter topped up\n");
    printf("  forceattack <id> [ms]             Make spawned boss use attack id\n");
    printf("  kill                              Set spawned character HP to 0\n");
    printf("  teleport                          Move player to spawned character\n");
    printf("  bossinfo                          Details of spawned character\n");
    printf("  help                              Show this help\n");
    printf("  quit                              Exit\n");
}

static void print_ds3_error(Ds3Status st)
{
    DWORD e = ds3_last_error(&g_session);
    printf("Error: %s", ds3_status_str(st));
    if (e)
        printf(" (win error %lu)", (unsigned long)e);
    printf("\n");
}

static int ensure_attached(void)
{
    if (g_session.attached) {
        DWORD code = 0;
        if (GetExitCodeProcess(g_session.process, &code) &&
            code == STILL_ACTIVE)
            return 1;
        ds3_detach(&g_session);
    }
    Ds3Status st = ds3_attach_cheats(&g_session);
    if (st != DS3_OK) {
        print_ds3_error(st);
        return 0;
    }
    return 1;
}

static int tokenize(char *line, char *tokens[], int max_tokens)
{
    int count = 0;
    char *p = line;
    while (*p && count < max_tokens) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
            p++;
        if (!*p)
            break;
        char *start = p;
        while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n')
            p++;
        if (*p)
            *p++ = '\0';
        tokens[count++] = start;
    }
    return count;
}

static void model_name(uintptr_t chr, char *out, size_t cap)
{
    out[0] = '\0';
    if (!chr)
        return;
    uintptr_t q = ds3_qword(&g_session, chr + 0x30);
    if (!q)
        return;
    uint16_t w[64];
    if (!ds3_read(&g_session, q + 0x28, w, sizeof(w) - 2))
        return;
    size_t i = 0;
    for (; i + 1 < cap && w[i]; i++)
        out[i] = (w[i] < 128 && w[i] >= 32) ? (char)w[i] : '?';
    out[i] = '\0';
}

static void cmd_status(void)
{
    if (!ensure_attached())
        return;
    uintptr_t chr = 0, stats = 0;
    if (!ds3_player(&g_session, &chr, NULL, &stats)) {
        printf("Attached, but player chain is not ready. "
               "Load into the game world first.\n");
        return;
    }
    printf("Attached: pid=%lu base=0x%llX god=%s freeze[hp=%ld sp=%ld fp=%ld]\n",
           (unsigned long)g_session.pid, (unsigned long long)g_session.base,
           ds3_get_god(&g_session) ? "ON" : "off",
           g_freeze_hp, g_freeze_sp, g_freeze_fp);
    if (stats)
        printf("Player HP %u/%u  FP %u/%u  SP %u/%u\n",
               ds3_dword(&g_session, stats + 0xD8),
               ds3_dword(&g_session, stats + 0xDC),
               ds3_dword(&g_session, stats + 0xE4),
               ds3_dword(&g_session, stats + 0xE8),
               ds3_dword(&g_session, stats + 0xF0),
               ds3_dword(&g_session, stats + 0xF4));
    uintptr_t spawned = ds3_spawned(&g_session);
    if (spawned) {
        char name[32];
        model_name(spawned, name, sizeof(name));
        printf("Spawned: %s\n", name);
    } else {
        printf("Spawned: none\n");
    }
}

typedef struct {
    const char *name;
    uint32_t chr_id, think_id, npc_id;
} SpawnPreset;

static const SpawnPreset PRESETS[] = {
    {"vordt", 2240, 224000, 224000},
    {"lizard", 2150, 215000, 215000},
};

static void cmd_spawn(char *args[], int nargs)
{
    if (nargs < 1) {
        printf("Usage: spawn <vordt|lizard|id think npc> [dist height angle]\n");
        return;
    }
    if (!ensure_attached())
        return;

    uint32_t chr_id = 0, think_id = 0, npc_id = 0;
    int used = 1;
    const SpawnPreset *preset = NULL;
    for (size_t i = 0; i < sizeof(PRESETS) / sizeof(PRESETS[0]); i++)
        if (ascii_iequals(args[0], PRESETS[i].name))
            preset = &PRESETS[i];
    if (preset) {
        chr_id = preset->chr_id;
        think_id = preset->think_id;
        npc_id = preset->npc_id;
    } else {
        if (nargs < 3) {
            printf("Usage: spawn <id think npc> [dist height angle]\n");
            return;
        }
        chr_id = (uint32_t)strtoul(args[0], NULL, 0);
        think_id = (uint32_t)strtoul(args[1], NULL, 0);
        npc_id = (uint32_t)strtoul(args[2], NULL, 0);
        used = 3;
    }

    float dist = 7.0f, height = 0.0f, angle = 180.0f;
    if (nargs > used + 0)
        dist = strtof(args[used + 0], NULL);
    if (nargs > used + 1)
        height = strtof(args[used + 1], NULL);
    if (nargs > used + 2)
        angle = strtof(args[used + 2], NULL);

    uintptr_t out = 0;
    Ds3Status st = ds3_spawn(&g_session, chr_id, think_id, npc_id, dist,
                             height, angle, &out);
    if (st == DS3_OK) {
        char name[32];
        model_name(out, name, sizeof(name));
        printf("Spawned %s at 0x%llX\n", name, (unsigned long long)out);
    } else {
        print_ds3_error(st);
    }
}

static void cmd_despawn(void)
{
    if (!ensure_attached())
        return;
    Ds3Status st = ds3_despawn(&g_session);
    if (st == DS3_OK)
        printf("Delete request sent.\n");
    else
        print_ds3_error(st);
}

static void cmd_god(char *args[], int nargs)
{
    if (!ensure_attached())
        return;
    int on;
    if (nargs >= 1 && ascii_iequals(args[0], "on"))
        on = 1;
    else if (nargs >= 1 && ascii_iequals(args[0], "off"))
        on = 0;
    else
        on = !ds3_get_god(&g_session);
    Ds3Status st = ds3_set_god(&g_session, on);
    if (st == DS3_OK)
        printf("God mode %s.\n", on ? "ON" : "off");
    else
        print_ds3_error(st);
}

static void cmd_heal(void)
{
    if (!ensure_attached())
        return;
    Ds3Status st = ds3_heal_player(&g_session);
    if (st == DS3_OK)
        printf("Healed.\n");
    else
        print_ds3_error(st);
}

static void cmd_freeze(char *args[], int nargs)
{
    if (nargs < 1) {
        printf("Usage: freeze <hp|sp|fp|all|off>\n");
        return;
    }
    const char *what = args[0];
    if (ascii_iequals(what, "off")) {
        g_freeze_hp = g_freeze_sp = g_freeze_fp = 0;
        printf("Freeze off.\n");
        return;
    }
    if (!ensure_attached())
        return;
    if (!g_freeze_thread) {
        g_freeze_thread = CreateThread(NULL, 0, freeze_proc, NULL, 0, NULL);
        if (!g_freeze_thread) {
            printf("Could not start freeze thread.\n");
            return;
        }
    }
    if (ascii_iequals(what, "hp"))
        g_freeze_hp = 1;
    else if (ascii_iequals(what, "sp"))
        g_freeze_sp = 1;
    else if (ascii_iequals(what, "fp"))
        g_freeze_fp = 1;
    else if (ascii_iequals(what, "all"))
        g_freeze_hp = g_freeze_sp = g_freeze_fp = 1;
    else {
        printf("Usage: freeze <hp|sp|fp|all|off>\n");
        return;
    }
    printf("Freeze on: hp=%ld sp=%ld fp=%ld\n", g_freeze_hp, g_freeze_sp,
           g_freeze_fp);
}

static void cmd_forceattack(char *args[], int nargs)
{
    if (nargs < 1) {
        printf("Usage: forceattack <id> [ms]\n");
        return;
    }
    if (!ensure_attached())
        return;
    uintptr_t chr = ds3_spawned(&g_session);
    if (!chr) {
        printf("No spawned character. Use 'spawn' first.\n");
        return;
    }
    uint32_t id = (uint32_t)strtol(args[0], NULL, 0);
    int hold = nargs >= 2 ? atoi(args[1]) : 800;
    Ds3Status st = ds3_force_attack(&g_session, chr, id, hold);
    if (st == DS3_OK)
        printf("Force attack %u sent for %d ms.\n", id, hold);
    else
        print_ds3_error(st);
}

static void cmd_kill(void)
{
    if (!ensure_attached())
        return;
    Ds3Status st = ds3_kill_spawned(&g_session);
    if (st == DS3_OK)
        printf("Spawned character HP set to 0.\n");
    else
        print_ds3_error(st);
}

static void cmd_teleport(void)
{
    if (!ensure_attached())
        return;
    uintptr_t chr = 0, spawned = ds3_spawned(&g_session);
    if (!spawned) {
        printf("No spawned character to teleport to.\n");
        return;
    }
    if (!ds3_player(&g_session, &chr, NULL, NULL)) {
        printf("Player chain not ready.\n");
        return;
    }
    float pos[3];
    if (!ds3_chr_pos(&g_session, spawned, pos)) {
        printf("Could not read spawned character position.\n");
        return;
    }
    if (ds3_set_chr_pos(&g_session, chr, pos))
        printf("Teleported player to (%.2f, %.2f, %.2f).\n", pos[0], pos[1],
               pos[2]);
    else
        printf("Teleport failed.\n");
}

static void cmd_bossinfo(void)
{
    if (!ensure_attached())
        return;
    uintptr_t chr = ds3_spawned(&g_session);
    if (!chr) {
        printf("No spawned character.\n");
        return;
    }
    char name[32];
    model_name(chr, name, sizeof(name));
    uintptr_t r = ds3_qword(&g_session, chr + 0x1F90);
    uintptr_t stats = r ? ds3_qword(&g_session, r + 0x18) : 0;
    uintptr_t manip = ds3_qword(&g_session, chr + 0x58);
    uintptr_t think = manip ? ds3_qword(&g_session, manip + 0x320) : 0;
    float pos[3] = {0, 0, 0};
    ds3_chr_pos(&g_session, chr, pos);
    printf("Spawned %s at 0x%llX pos=(%.2f, %.2f, %.2f)\n", name,
           (unsigned long long)chr, pos[0], pos[1], pos[2]);
    if (stats)
        printf("HP %u/%u\n", ds3_dword(&g_session, stats + 0xD8),
               ds3_dword(&g_session, stats + 0xDC));
    if (think)
        printf("Think B=0x%llX attacks=%d/%d movement=%u\n",
               (unsigned long long)think,
               (int)ds3_dword(&g_session, think + 0x7434),
               (int)ds3_dword(&g_session, think + 0x7438),
               (unsigned)(ds3_dword(&g_session, think + 0x7410) & 0xFF));
    else
        printf("Think module not allocated yet.\n");
}

static int execute_line(char *line)
{
    char *tok[64];
    int n = tokenize(line, tok, 64);
    if (n == 0)
        return 0;
    const char *cmd = tok[0];
    if (ascii_iequals(cmd, "help") || strcmp(cmd, "?") == 0) {
        print_help();
    } else if (ascii_iequals(cmd, "status")) {
        cmd_status();
    } else if (ascii_iequals(cmd, "spawn")) {
        cmd_spawn(tok + 1, n - 1);
    } else if (ascii_iequals(cmd, "despawn")) {
        cmd_despawn();
    } else if (ascii_iequals(cmd, "god")) {
        cmd_god(tok + 1, n - 1);
    } else if (ascii_iequals(cmd, "heal")) {
        cmd_heal();
    } else if (ascii_iequals(cmd, "freeze")) {
        cmd_freeze(tok + 1, n - 1);
    } else if (ascii_iequals(cmd, "forceattack")) {
        cmd_forceattack(tok + 1, n - 1);
    } else if (ascii_iequals(cmd, "kill")) {
        cmd_kill();
    } else if (ascii_iequals(cmd, "teleport")) {
        cmd_teleport();
    } else if (ascii_iequals(cmd, "bossinfo")) {
        cmd_bossinfo();
    } else if (ascii_iequals(cmd, "quit") || ascii_iequals(cmd, "exit")) {
        return 1;
    } else {
        printf("Unknown command '%s'. Type 'help'.\n", cmd);
    }
    return 0;
}

int main(int argc, char **argv)
{
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
    setvbuf(stdout, NULL, _IONBF, 0);

    if (argc > 1) {
        char line[4096];
        size_t len = 0;
        for (int i = 1; i < argc; i++) {
            size_t al = strlen(argv[i]);
            if (i > 1) {
                if (len + 1 >= sizeof(line))
                    break;
                line[len++] = ' ';
            }
            if (len + al >= sizeof(line))
                break;
            memcpy(line + len, argv[i], al);
            len += al;
        }
        line[len] = '\0';
        execute_line(line);
        if (g_freeze_hp || g_freeze_sp || g_freeze_fp) {
            printf("Freeze is active; keeping the process alive. "
                   "Ctrl+C to exit.\n");
            for (;;)
                Sleep(1000);
        }
        ds3_detach(&g_session);
        return 0;
    }

    printf("ds3cheats 0.1.0 - Dark Souls III offline cheat tool "
           "(game v1.15.0/v1.15.2, OFFLINE)\n");
    printf("Back up your save. Type 'help' for commands.\n");

    char line[2048];
    for (;;) {
        printf("cheat> ");
        if (!fgets(line, sizeof(line), stdin)) {
            printf("\n");
            break;
        }
        if (execute_line(line))
            break;
    }

    ds3_detach(&g_session);
    return 0;
}

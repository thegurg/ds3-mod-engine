#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ds3.h"
#include "items.h"

static Ds3Session g_session;

static void print_help(void)
{
    printf("Commands:\n");
    printf("  drop [--force] <name|0xID> [qty]  Drop an item on the ground "
           "(qty default 1)\n");
    printf("  find <text>                       Search the item database\n");
    printf("  status                            Show connection state\n");
    printf("  help                              Show this help\n");
    printf("  quit                              Exit\n");
    printf("Item IDs are 8 hex digits, e.g. 0x400001F4 (Ember).\n");
    printf("Use --force to try an ID that is not in the item database.\n");
}

static void print_candidates(const ItemEntry **list, size_t shown,
                             size_t total, size_t limit)
{
    size_t count = shown < limit ? shown : limit;
    for (size_t i = 0; i < count; i++)
        printf("  0x%08X  %s\n", list[i]->id, list[i]->name);
    if (total > count)
        printf("  ... and %zu more\n", total - count);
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

        if (*p == '"') {
            p++;
            char *start = p;
            char *w = start;
            while (*p && *p != '"') {
                if (*p == '\\' && p[1] == '"') {
                    *w++ = '"';
                    p += 2;
                } else {
                    *w++ = *p++;
                }
            }
            if (*p == '"')
                p++;
            *w = '\0';
            tokens[count++] = start;
        } else {
            char *start = p;
            while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n')
                p++;
            if (*p)
                *p++ = '\0';
            tokens[count++] = start;
        }
    }
    return count;
}

static int join_tokens(char *out, size_t cap, char *tokens[], int start, int end)
{
    size_t len = 0;
    for (int i = start; i < end; i++) {
        size_t tl = strlen(tokens[i]);
        if (i > start) {
            if (len + 1 >= cap)
                return 0;
            out[len++] = ' ';
        }
        if (len + tl >= cap)
            return 0;
        memcpy(out + len, tokens[i], tl);
        len += tl;
    }
    out[len] = '\0';
    return 1;
}

static int is_all_digits(const char *s)
{
    if (!*s)
        return 0;
    for (; *s; s++) {
        if (!isdigit((unsigned char)*s))
            return 0;
    }
    return 1;
}

static int parse_hex_id(const char *s, uint32_t *out)
{
    const char *h = s;
    int prefixed = 0;

    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        prefixed = 1;
        h = s + 2;
    }
    size_t len = strlen(h);
    if (len == 0 || len > 8)
        return 0;
    if (!prefixed && len != 8)
        return 0;
    for (size_t i = 0; i < len; i++) {
        if (!isxdigit((unsigned char)h[i]))
            return 0;
    }

    unsigned long v = strtoul(h, NULL, 16);
    if (v > 0xFFFFFFFFUL)
        return 0;
    *out = (uint32_t)v;
    return 1;
}

/* Full item ID is 8 hex digits: high nibble is the category, low 7 digits
 * the parameter ID. Kept as a single uint32 in the tool and item database. */

typedef enum {
    RES_OK,
    RES_NOT_FOUND,
    RES_AMBIGUOUS,
    RES_INVALID_ID,
} ResolveResult;

static ResolveResult resolve_item(const char *query, int force,
                                  uint32_t *id_out, const ItemEntry **entry_out)
{
    *entry_out = NULL;

    uint32_t id = 0;
    if (parse_hex_id(query, &id)) {
        const ItemEntry *e = items_find_by_id(id);
        if (e) {
            *id_out = e->id;
            *entry_out = e;
            return RES_OK;
        }
        if (force) {
            printf("Warning: 0x%08X is not in the item database; using it "
                   "anyway (--force).\n",
                   id);
            *id_out = id;
            return RES_OK;
        }
        printf("Item ID 0x%08X is not in the item database. Use "
               "'drop --force 0x%08X' to try it anyway.\n",
               id, id);
        return RES_INVALID_ID;
    }

    size_t count = 0;
    const ItemEntry *all = items_all(&count);

    const ItemEntry *exact[16];
    size_t exact_total = 0;
    const ItemEntry *sub[32];
    size_t sub_total = 0;

    for (size_t i = 0; i < count; i++) {
        if (ascii_iequals(all[i].name, query)) {
            if (exact_total < 16)
                exact[exact_total] = &all[i];
            exact_total++;
        }
        if (ascii_icontains(all[i].name, query)) {
            if (sub_total < 32)
                sub[sub_total] = &all[i];
            sub_total++;
        }
    }

    if (exact_total == 1) {
        *id_out = exact[0]->id;
        *entry_out = exact[0];
        return RES_OK;
    }
    if (exact_total > 1) {
        printf("'%s' matches several items; use an ID:\n", query);
        print_candidates(exact, exact_total < 16 ? exact_total : 16,
                         exact_total, 20);
        return RES_AMBIGUOUS;
    }
    if (sub_total == 0) {
        printf("No item named or containing '%s'.\n", query);
        return RES_NOT_FOUND;
    }
    if (sub_total == 1) {
        *id_out = sub[0]->id;
        *entry_out = sub[0];
        return RES_OK;
    }

    printf("'%s' matches %zu items; be more specific or use an ID:\n", query,
           sub_total);
    print_candidates(sub, sub_total < 32 ? sub_total : 32, sub_total, 20);
    return RES_AMBIGUOUS;
}

static void print_ds3_error_body(Ds3Status st)
{
    DWORD e = ds3_last_error(&g_session);
    printf("%s", ds3_status_str(st));
    if (e)
        printf(" (win error %lu)", (unsigned long)e);
}

static void print_ds3_error(Ds3Status st)
{
    printf("Error: ");
    print_ds3_error_body(st);
    printf("\n");

    if (st == DS3_ERR_WRONG_BUILD) {
        printf("Supported build: Dark Souls III v1.15.0.0 "
               "(PE timestamp 0x598A43EF, SHA-256 29d17bda...).\n");
    } else if (st == DS3_ERR_NO_PROCESS) {
        printf("Start Dark Souls III (via PortProton) and load a save first.\n");
    } else if (st == DS3_ERR_NOT_READY) {
        printf("Load into the game world (not the main menu) and try again.\n");
    }
}

static void cmd_drop(char *args[], int nargs)
{
    int force = 0;
    int i = 0;
    while (i < nargs && strcmp(args[i], "--force") == 0) {
        force = 1;
        i++;
    }
    if (i >= nargs) {
        printf("Usage: drop [--force] <name|0xID> [qty]\n");
        return;
    }

    uint32_t qty = 1;
    int end = nargs;
    if (nargs - i >= 2 && is_all_digits(args[nargs - 1])) {
        long v = strtol(args[nargs - 1], NULL, 10);
        if (v < 1 || v > 9999) {
            printf("Quantity must be between 1 and 9999.\n");
            return;
        }
        qty = (uint32_t)v;
        end = nargs - 1;
    }

    char query[512];
    if (!join_tokens(query, sizeof(query), args, i, end)) {
        printf("Item query is too long.\n");
        return;
    }

    uint32_t item_id = 0;
    const ItemEntry *entry = NULL;
    ResolveResult r = resolve_item(query, force, &item_id, &entry);
    if (r != RES_OK)
        return;

    if (entry)
        printf("Dropping %s (0x%08X) x%u...\n", entry->name, item_id, qty);
    else
        printf("Dropping raw item 0x%08X x%u...\n", item_id, qty);

    Ds3Status st = ds3_drop(&g_session, item_id, qty);
    if (st == DS3_OK)
        printf("OK: drop request sent.\n");
    else
        print_ds3_error(st);
}

static void cmd_find(char *args[], int nargs)
{
    if (nargs == 0) {
        printf("Item database: %zu items. Usage: find <text>\n",
               items_total());
        return;
    }

    char query[512];
    if (!join_tokens(query, sizeof(query), args, 0, nargs)) {
        printf("Search query is too long.\n");
        return;
    }

    const ItemEntry *res[64];
    size_t total = items_search(query, res, 64);
    if (total == 0) {
        printf("No items matching '%s'.\n", query);
        return;
    }
    printf("%zu match(es) for '%s':\n", total, query);
    print_candidates(res, total < 64 ? total : 64, total, 50);
}

static void cmd_status(void)
{
    if (!g_session.attached) {
        Ds3Status st = ds3_attach(&g_session);
        if (st != DS3_OK) {
            printf("Not attached: ");
            print_ds3_error_body(st);
            printf("\n");
            return;
        }
    } else {
        DWORD code = 0;
        if (!GetExitCodeProcess(g_session.process, &code) ||
            code != STILL_ACTIVE) {
            ds3_detach(&g_session);
            Ds3Status st = ds3_attach(&g_session);
            if (st != DS3_OK) {
                printf("Not attached: ");
                print_ds3_error_body(st);
                printf("\n");
                return;
            }
        }
    }

    printf("Attached: pid=%lu base=0x%llX\n", (unsigned long)g_session.pid,
           (unsigned long long)g_session.base);

    uintptr_t map = 0, menu = 0;
    Ds3Status r = ds3_check_ready(&g_session, &map, &menu);
    if (r == DS3_OK) {
        printf("State: ready (MapItemMan=0x%llX, MenuMan=0x%llX)\n",
               (unsigned long long)map, (unsigned long long)menu);
    } else {
        printf("State: not ready - %s. Load into the game world first.\n",
               ds3_status_str(r));
    }
}

/* Returns non-zero when the REPL should exit. */
static int execute_line(char *line)
{
    char *tok[64];
    int n = tokenize(line, tok, 64);
    if (n == 0)
        return 0;

    const char *cmd = tok[0];
    if (ascii_iequals(cmd, "help") || strcmp(cmd, "?") == 0) {
        print_help();
    } else if (ascii_iequals(cmd, "drop")) {
        cmd_drop(tok + 1, n - 1);
    } else if (ascii_iequals(cmd, "find") || ascii_iequals(cmd, "search")) {
        cmd_find(tok + 1, n - 1);
    } else if (ascii_iequals(cmd, "status")) {
        cmd_status();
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
        ds3_detach(&g_session);
        return 0;
    }

    printf("ds3drop 0.1.0 - Dark Souls III item dropper "
           "(game v1.15.0, OFFLINE)\n");
    printf("Back up your save. Type 'help' for commands.\n");

    char line[2048];
    for (;;) {
        printf("ds3> ");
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

#ifndef DS3DROP_DS3_H
#define DS3DROP_DS3_H

#include <stdint.h>
#include <windows.h>

typedef enum {
    DS3_OK = 0,
    DS3_ERR_NO_PROCESS,
    DS3_ERR_OPEN_PROCESS,
    DS3_ERR_NO_MODULE,
    DS3_ERR_WRONG_BUILD,
    DS3_ERR_NOT_ATTACHED,
    DS3_ERR_NOT_READY,
    DS3_ERR_REMOTE_ALLOC,
    DS3_ERR_REMOTE_WRITE,
    DS3_ERR_REMOTE_THREAD,
    DS3_ERR_TIMEOUT,
} Ds3Status;

typedef struct Ds3Build Ds3Build;

typedef struct {
    DWORD pid;
    HANDLE process;
    uintptr_t base;
    int attached;
    DWORD last_error;
    const Ds3Build *build; /* matched build table, set by ds3_attach */
} Ds3Session;

const char *ds3_status_str(Ds3Status status);
DWORD ds3_last_error(const Ds3Session *s);

/* Finds DarkSoulsIII.exe, opens it and verifies that it is a supported
 * build (v1.15.0.0 or v1.15.2; matched by PE timestamp + image size). */
Ds3Status ds3_attach(Ds3Session *s);
void ds3_detach(Ds3Session *s);

/* Checks that the game singleton pointers are valid (i.e. the save is loaded
 * into the game world and item dropping can work). */
Ds3Status ds3_check_ready(Ds3Session *s, uintptr_t *map_item_man, uintptr_t *menu_man);

/* Drops one item pickup on the ground near the player.
 * `item_id` is the full 32-bit DS3 item ID (e.g. 0x400001F4 for Ember). */
Ds3Status ds3_drop(Ds3Session *s, uint32_t item_id, uint32_t quantity);

/* ---- Generic memory access / remote calls (used by the cheat tool) ---- */

int ds3_read(Ds3Session *s, uintptr_t addr, void *buf, size_t size);
int ds3_write(Ds3Session *s, uintptr_t addr, const void *buf, size_t size);
uintptr_t ds3_qword(Ds3Session *s, uintptr_t addr);
uint32_t ds3_dword(Ds3Session *s, uintptr_t addr);
int ds3_write_dword(Ds3Session *s, uintptr_t addr, uint32_t v);

/* Calls fn(a1,a2,a3,a4) on a remote thread inside the game process.
 * The function must use only the first four integer/pointer args. */
Ds3Status ds3_remote_call(Ds3Session *s, uintptr_t fn, uint64_t a1,
                          uint64_t a2, uint64_t a3, uint64_t a4);

/* Attaches like ds3_attach() and additionally verifies the machine-code
 * signatures of the debug-spawn / control / attack functions used by the
 * cheat tool. Returns DS3_ERR_WRONG_BUILD when they do not match. */
Ds3Status ds3_attach_cheats(Ds3Session *s);

/* ---- Character helpers ---- */

/* Resolves the player character chain:
 *   P = [[WorldChrMan]+0x80], R = [P+0x1F90], S = [R+0x18]. Any output may
 * be NULL. Returns 1 when P and R resolved. */
int ds3_player(Ds3Session *s, uintptr_t *chr, uintptr_t *r, uintptr_t *stats);

/* Newest debug-spawned character (WorldChrMan spawn vector), or 0. */
uintptr_t ds3_spawned(Ds3Session *s);

/* Reads/writes a character's world position:
 *   [[[chr+0x1F90]+0x68]+0x80] (xyz floats). */
int ds3_chr_pos(Ds3Session *s, uintptr_t chr, float out[3]);
int ds3_set_chr_pos(Ds3Session *s, uintptr_t chr, const float in[3]);

/* Debug spawner (WorldChrMan+0x3018 sub-object + call 0x140A07E60).
 * spawn: mode 1 creates a character from the spawner fields;
 * despawn: mode 2 deletes the newest spawned character. */
Ds3Status ds3_spawn(Ds3Session *s, uint32_t chr_id, uint32_t think_id,
                    uint32_t npc_id, float dist, float height, float angle,
                    uintptr_t *out_chr);
Ds3Status ds3_despawn(Ds3Session *s);

/* Writes an attack id into the character's think module (B+0x7434) and
 * repeatedly calls the ComManipulator attack conversion (0x1405CC4D0)
 * for hold_ms so the action module picks the attack up. */
Ds3Status ds3_force_attack(Ds3Session *s, uintptr_t chr, uint32_t attack_id,
                           int hold_ms);

/* Player invulnerability bit (ChrIns+0x1A09 bit 7). */
Ds3Status ds3_set_god(Ds3Session *s, int on);
int ds3_get_god(Ds3Session *s);

/* Restores player HP/SP/FP current values from their base values. */
Ds3Status ds3_heal_player(Ds3Session *s);

/* Sets the newest spawned character's HP to zero. */
Ds3Status ds3_kill_spawned(Ds3Session *s);

#endif

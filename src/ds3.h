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

typedef struct {
    DWORD pid;
    HANDLE process;
    uintptr_t base;
    int attached;
    DWORD last_error;
} Ds3Session;

const char *ds3_status_str(Ds3Status status);
DWORD ds3_last_error(const Ds3Session *s);

/* Finds DarkSoulsIII.exe, opens it and verifies that it is the supported
 * build (v1.15.0 / 1.15.0.0, PE timestamp 0x598A43EF). */
Ds3Status ds3_attach(Ds3Session *s);
void ds3_detach(Ds3Session *s);

/* Checks that the game singleton pointers are valid (i.e. the save is loaded
 * into the game world and item dropping can work). */
Ds3Status ds3_check_ready(Ds3Session *s, uintptr_t *map_item_man, uintptr_t *menu_man);

/* Drops one item pickup on the ground near the player.
 * `item_id` is the full 32-bit DS3 item ID (e.g. 0x400001F4 for Ember). */
Ds3Status ds3_drop(Ds3Session *s, uint32_t item_id, uint32_t quantity);

#endif

#ifndef DS3DROP_ITEMS_H
#define DS3DROP_ITEMS_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t id;
    const char *name;
} ItemEntry;

const ItemEntry *items_all(size_t *count);
const ItemEntry *items_find_by_id(uint32_t id);
size_t items_total(void);

/* Finds all items whose name contains `query` (ASCII case-insensitive).
 * Writes at most `max` pointers into `out` and returns the total number of
 * matches (which may be larger than `max`). */
size_t items_search(const char *query, const ItemEntry **out, size_t max);

int ascii_iequals(const char *a, const char *b);
int ascii_icontains(const char *haystack, const char *needle);

#endif

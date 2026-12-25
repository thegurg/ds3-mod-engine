#include "items.h"

#include <ctype.h>

#include "items_db.inc"

static int ascii_tolower(int c)
{
    return (c >= 'A' && c <= 'Z') ? c - 'A' + 'a' : c;
}

int ascii_iequals(const char *a, const char *b)
{
    while (*a && *b) {
        if (ascii_tolower((unsigned char)*a) != ascii_tolower((unsigned char)*b))
            return 0;
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

int ascii_icontains(const char *haystack, const char *needle)
{
    size_t nlen = 0;
    while (needle[nlen])
        nlen++;
    if (nlen == 0)
        return 1;

    for (const char *h = haystack; *h; h++) {
        size_t i = 0;
        while (i < nlen && h[i] &&
               ascii_tolower((unsigned char)h[i]) ==
                   ascii_tolower((unsigned char)needle[i]))
            i++;
        if (i == nlen)
            return 1;
    }
    return 0;
}

const ItemEntry *items_all(size_t *count)
{
    if (count)
        *count = ITEM_COUNT;
    return ITEMS;
}

size_t items_total(void)
{
    return ITEM_COUNT;
}

const ItemEntry *items_find_by_id(uint32_t id)
{
    for (size_t i = 0; i < ITEM_COUNT; i++) {
        if (ITEMS[i].id == id)
            return &ITEMS[i];
    }
    return NULL;
}

size_t items_search(const char *query, const ItemEntry **out, size_t max)
{
    size_t total = 0;
    for (size_t i = 0; i < ITEM_COUNT; i++) {
        if (ascii_icontains(ITEMS[i].name, query)) {
            if (total < max)
                out[total] = &ITEMS[i];
            total++;
        }
    }
    return total;
}

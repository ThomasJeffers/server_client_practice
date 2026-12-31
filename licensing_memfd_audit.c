#define _GNU_SOURCE
#include <link.h>
#include <fcntl.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/*
 * Dynamic-linker audit resolver for License Loader release DSOs.
 *
 * Environment format (set only in the re-exec'd product worker):
 *   LIC_MEMFD_DSO_MAP=libone.so.0=17;libtwo.so.1=18
 *
 * For a matching DT_NEEDED name, return /proc/self/fd/N.  This lets glibc
 * map the complete dependency graph, perform relocations, and choose the
 * constructor order as part of one normal dlopen(main_memfd) transaction.
 * No product DSO is written to a pathname-backed directory.
 */
#define MAX_MEMFD_DSOS 256
#define MAX_MAP_TEXT   131072

struct memfd_entry {
    char soname[256];
    int fd;
    char fd_path[64];
    int logged;
};

static struct memfd_entry g_entries[MAX_MEMFD_DSOS];
static size_t g_entry_count;
static int g_map_parsed;

static void audit_fatal(const char *message)
{
    if (message != NULL) {
        size_t len = strlen(message);
        if (len > 500)
            len = 500;
        (void)write(STDERR_FILENO, message, len);
        (void)write(STDERR_FILENO, "\n", 1);
    }
    _exit(127);
}

static void parse_memfd_map(void)
{
    if (g_map_parsed)
        return;
    g_map_parsed = 1;

    const char *env = getenv("LIC_MEMFD_DSO_MAP");
    if (env == NULL || *env == '\0')
        audit_fatal("[LD-AUDIT] missing LIC_MEMFD_DSO_MAP; refusing ordinary-path fallback");

    size_t len = strlen(env);
    if (len >= MAX_MAP_TEXT)
        audit_fatal("[LD-AUDIT] memfd map exceeds supported size");

    char text[MAX_MAP_TEXT];
    memcpy(text, env, len + 1);

    char *save = NULL;
    for (char *item = strtok_r(text, ";", &save);
         item != NULL && g_entry_count < MAX_MEMFD_DSOS;
         item = strtok_r(NULL, ";", &save)) {
        char *eq = strrchr(item, '=');
        if (eq == NULL || eq == item || eq[1] == '\0')
            audit_fatal("[LD-AUDIT] malformed SONAME=FD entry in memfd map");
        *eq++ = '\0';

        char *end = NULL;
        errno = 0;
        long fd_value = strtol(eq, &end, 10);
        if (errno != 0 || end == eq || *end != '\0' || fd_value < 0 || fd_value > INT_MAX)
            audit_fatal("[LD-AUDIT] invalid descriptor number in memfd map");

        size_t name_len = strlen(item);
        if (name_len == 0 || name_len >= sizeof(g_entries[0].soname))
            audit_fatal("[LD-AUDIT] invalid SONAME length in memfd map");

        for (size_t i = 0; i < g_entry_count; ++i) {
            if (strcmp(g_entries[i].soname, item) == 0)
                audit_fatal("[LD-AUDIT] duplicate SONAME in memfd map");
        }

        struct memfd_entry *entry = &g_entries[g_entry_count];
        memcpy(entry->soname, item, name_len + 1);
        entry->fd = (int)fd_value;
        entry->logged = 0;
        if (fcntl(entry->fd, F_GETFD) < 0)
            audit_fatal("[LD-AUDIT] memfd descriptor is not inherited by worker");
        int n = snprintf(entry->fd_path, sizeof(entry->fd_path),
                         "/proc/self/fd/%d", entry->fd);
        if (n <= 0 || (size_t)n >= sizeof(entry->fd_path))
            audit_fatal("[LD-AUDIT] failed to construct memfd descriptor path");
        ++g_entry_count;
    }

    if (g_entry_count == 0)
        audit_fatal("[LD-AUDIT] memfd map has no usable entries");
}

unsigned int la_version(unsigned int version)
{
    if (version == 0)
        return 0;
    parse_memfd_map();
    return version < LAV_CURRENT ? version : LAV_CURRENT;
}

char *la_objsearch(const char *name, uintptr_t *cookie, unsigned int flag)
{
    (void)cookie;
    (void)flag;

    if (name == NULL)
        return (char *)name;

    parse_memfd_map();
    const char *base = strrchr(name, '/');
    base = base != NULL ? base + 1 : name;

    for (size_t i = 0; i < g_entry_count; ++i) {
        struct memfd_entry *entry = &g_entries[i];
        if (strcmp(base, entry->soname) != 0)
            continue;

        if (__atomic_exchange_n(&entry->logged, 1, __ATOMIC_RELAXED) == 0) {
            char msg[512];
            int n = snprintf(msg, sizeof(msg),
                             "[LD-AUDIT] %s -> sealed memfd fd=%d\n",
                             entry->soname, entry->fd);
            if (n > 0) {
                size_t count = (size_t)n < sizeof(msg) ? (size_t)n : sizeof(msg);
                (void)write(STDERR_FILENO, msg, count);
            }
        }
        return entry->fd_path;
    }

    return (char *)name;
}

/* We do not need symbol-binding callbacks; only object-search redirection. */
unsigned int la_objopen(struct link_map *map, Lmid_t lmid, uintptr_t *cookie)
{
    (void)map;
    (void)lmid;
    (void)cookie;
    return 0;
}
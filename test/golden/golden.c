#include "golden.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

static FILE *open_vectors(void)
{
    const char *env = getenv("CNET_VECTORS_PATH");
    if (env && env[0] != '\0') {
        FILE *f = fopen(env, "r");
        if (f) {
            return f;
        }
    }
#ifdef CNET_VECTORS_FILE
    {
        FILE *f = fopen(CNET_VECTORS_FILE, "r");
        if (f) {
            return f;
        }
    }
#endif
    const char *fallbacks[] = {
        "test/golden/vectors.txt",
        "../test/golden/vectors.txt",
        "../../test/golden/vectors.txt",
    };
    for (size_t i = 0; i < sizeof(fallbacks) / sizeof(fallbacks[0]); i++) {
        FILE *f = fopen(fallbacks[i], "r");
        if (f) {
            return f;
        }
    }
    return NULL;
}

bool golden_get(const char *name, uint8_t *out, size_t cap, size_t *out_len)
{
    if (!name || !out_len) {
        return false;
    }
    FILE *f = open_vectors();
    if (!f) {
        return false;
    }

    size_t name_len = strlen(name);
    char line[4096];
    bool found = false;

    while (fgets(line, sizeof(line), f)) {
        char *p = line;
        while (*p == ' ' || *p == '\t') {
            p++;
        }
        if (*p == '#' || *p == '\n' || *p == '\r' || *p == '\0') {
            continue;
        }
        if (strncmp(p, name, name_len) != 0) {
            continue;
        }
        char *q = p + name_len;
        while (*q == ' ' || *q == '\t') {
            q++;
        }
        if (*q != '=') {
            continue;
        }
        q++;
        while (*q == ' ' || *q == '\t') {
            q++;
        }
        size_t n = 0;
        while (*q != '\0' && *q != '\n' && *q != '\r' && *q != '#' && *q != ' ' && *q != '\t') {
            int hi = hex_nibble(q[0]);
            int lo = hex_nibble(q[1]);
            if (hi < 0 || lo < 0) {
                fclose(f);
                return false;
            }
            if (n >= cap || !out) {
                fclose(f);
                return false;
            }
            out[n++] = (uint8_t)((hi << 4) | lo);
            q += 2;
        }
        *out_len = n;
        found = true;
        break;
    }

    fclose(f);
    return found;
}

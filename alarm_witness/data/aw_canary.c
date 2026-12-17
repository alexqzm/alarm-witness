#include <stdio.h>
#include <string.h>
#include "aw_canary.h"

static char seen[64][16];
static int nseen;

void aw_magma_log(const char *bug) {
    for (int i = 0; i < nseen; i++)
        if (strcmp(seen[i], bug) == 0) return;
    if (nseen < 64) { strncpy(seen[nseen], bug, 15); nseen++; }
    fprintf(stderr, "AW-MAGMA %s\n", bug);
}

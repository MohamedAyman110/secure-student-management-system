/*
 * memory safety exercise, double free (hardened twin).
 *
 * A release helper clears the pointer it was given, so a second call sees NULL
 * and does nothing. free(NULL) is defined as a no-op.
 */
#include <stdio.h>
#include <stdlib.h>

static void release(char **slot) {
    if (slot && *slot) {
        free(*slot);
        *slot = NULL;              /* one release, one owner */
    }
}

int main(void) {
    char *buffer = malloc(64);
    if (!buffer) return 2;

    release(&buffer);
    release(&buffer);              /* no-op: the pointer is already NULL */
    printf("released once, second call was a no-op (pointer is %s)\n",
           buffer == NULL ? "NULL" : "live");
    return 0;
}

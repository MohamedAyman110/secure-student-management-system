/*
 * memory safety exercise, double free (unsafe).
 *
 * The same allocation is released twice. The second free corrupts the
 * allocator's bookkeeping; AddressSanitizer reports it as attempting
 * double-free before anything else can go wrong.
 */
#include <stdio.h>
#include <stdlib.h>

int main(void) {
    char *buffer = malloc(64);
    if (!buffer) return 2;

    free(buffer);                  /* first release */
    free(buffer);                  /* unsafe: second release of the same block */
    printf("released twice\n");
    return 0;
}

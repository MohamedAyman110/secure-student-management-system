/*
 * memory safety exercise, integer overflow (unsafe).
 *
 * The byte count is computed in a 32-bit int, so a large row count wraps to a
 * tiny number: malloc(4) succeeds, and the write loop then runs past the end of
 * the heap block. AddressSanitizer reports a heap-buffer-overflow.
 */
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    if (argc < 2) {
        printf("usage: %s <rows>\n", argv[0]);
        return 2;
    }
    int rows = atoi(argv[1]);
    int bytes = rows * 4;                 /* unsafe: wraps for large rows */
    printf("rows=%d  rows*4=%d bytes (int)\n", rows, bytes);

    char *buffer = malloc((size_t)bytes);
    if (!buffer) return 2;
    long total = (long)rows * 4L;         /* the loop trusts the real size */
    for (long i = 0; i < total; i++) {
        buffer[i] = 'A';
    }
    printf("wrote %ld bytes\n", total);
    free(buffer);
    return 0;
}

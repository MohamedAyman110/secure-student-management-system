/*
 * memory safety exercise, integer overflow (hardened twin).
 *
 * The count is range-checked first, the multiplication is done in size_t and
 * checked against SIZE_MAX, and the allocation size is derived from the same
 * checked value the loop uses.
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <limits.h>

int main(int argc, char **argv) {
    if (argc < 2) {
        printf("usage: %s <rows>\n", argv[0]);
        return 2;
    }
    long rows = strtol(argv[1], NULL, 10);
    if (rows < 1 || rows > 1000) {
        printf("refused: rows must be between 1 and 1000 (got %ld)\n", rows);
        return 1;
    }
    size_t count = (size_t)rows;
    if (count > SIZE_MAX / 4) {
        printf("refused: rows*4 would overflow size_t\n");
        return 1;
    }
    size_t bytes = count * 4;
    char *buffer = malloc(bytes);
    if (!buffer) return 2;
    for (size_t i = 0; i < bytes; i++) {
        buffer[i] = 'A';
    }
    printf("wrote %zu bytes for %zu rows (checked)\n", bytes, count);
    free(buffer);
    return 0;
}

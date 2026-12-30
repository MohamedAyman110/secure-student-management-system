/*
 * memory safety exercise, unsafe twin.
 *
 * Copies argv[1] into a 64-byte stack buffer with strcpy(): no length check at
 * all. Anything longer than 63 bytes runs past the end of the buffer and is
 * caught by AddressSanitizer (or, in a production build, may overwrite the
 * return address).
 */
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    char buffer[64];

    if (argc < 2) {
        printf("usage: %s <text>\n", argv[0]);
        return 2;
    }
    strcpy(buffer, argv[1]);          /* unsafe: unbounded copy */
    printf("copied %zu bytes into a %zu-byte buffer\n", strlen(argv[1]), sizeof buffer);
    printf("buffer: %s\n", buffer);
    return 0;
}

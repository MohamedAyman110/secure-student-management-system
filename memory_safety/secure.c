/*
 * memory safety exercise, hardened twin.
 *
 * The length is checked before anything is copied (the check Heartbleed
 * missed), the copy itself is bounded with snprintf, and the program refuses
 * the input instead of writing past the buffer.
 */
#include <stdio.h>
#include <string.h>

#define BUFFER_SIZE 64

int main(int argc, char **argv) {
    char buffer[BUFFER_SIZE];
    size_t length;

    if (argc < 2) {
        printf("usage: %s <text>\n", argv[0]);
        return 2;
    }
    length = strlen(argv[1]);
    if (length >= BUFFER_SIZE) {
        fprintf(stderr, "Input too long: %zu bytes, limit is %d\n",
                length, BUFFER_SIZE - 1);
        return 1;
    }
    snprintf(buffer, sizeof buffer, "%s", argv[1]);   /* bounded copy */
    printf("copied %zu bytes into a %zu-byte buffer\n", length, sizeof buffer);
    printf("buffer: %s\n", buffer);
    return 0;
}

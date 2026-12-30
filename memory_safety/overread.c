/*
 * memory safety exercise, memory over-read (unsafe).
 *
 * The buffer is filled to the last byte and never terminated, then handed to
 * printf("%s"), which keeps reading past the end of the allocation. This is the
 * Heartbleed shape: the program returns memory it does not own.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    char *token = malloc(8);
    if (!token) return 2;
    memset(token, 'S', 8);         /* unsafe: no terminating NUL */
    printf("token: %s\n", token);
    free(token);
    return 0;
}

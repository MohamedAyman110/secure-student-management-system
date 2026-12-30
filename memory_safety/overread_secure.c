/*
 * memory safety exercise, memory over-read (hardened twin).
 *
 * The buffer reserves one byte for the terminator, and the print uses an
 * explicit precision so the output can never run past the data.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    char token[9];
    memset(token, 'S', 8);
    token[8] = '\0';               /* the terminator is part of the buffer */
    printf("token: %.*s (%zu bytes)\n", 8, token, strlen(token));
    return 0;
}

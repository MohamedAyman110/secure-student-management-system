/*
 * memory safety exercise, use-after-free (unsafe).
 *
 * The record is freed and the pointer is used afterwards. In a normal build
 * this usually still prints the old bytes, which is exactly why the bug hides;
 * AddressSanitizer reports a heap-use-after-free instead.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char name[32];
    int  level;
} Student;

int main(void) {
    Student *s = malloc(sizeof *s);
    if (!s) return 2;
    strcpy(s->name, "Mona Abdelrahman");
    s->level = 3;

    free(s);                       /* unsafe: no reference is cleared */
    printf("record after free: %s (level %d)\n", s->name, s->level);
    return 0;
}

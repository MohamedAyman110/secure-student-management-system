/*
 * memory safety exercise, use-after-free (hardened twin).
 *
 * The pointer is set to NULL at the moment the memory is released, and every
 * later use is guarded. A freed record cannot be read by accident.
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
    printf("record before free: %s (level %d)\n", s->name, s->level);

    free(s);
    s = NULL;                      /* the reference dies with the memory */
    if (s == NULL) {
        printf("refused: the record was freed, pointer is NULL\n");
        return 1;
    }
    printf("record after free: %s\n", s->name);
    return 0;
}

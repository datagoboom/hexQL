/* Minimal lifetime-primitive test for binocular's UAF/double-free fact (§6.8).
 * Each case frees a SIMPLE LOCAL (where HighVariable identity is sound). Build:
 *   gcc -g -O0 -fno-inline -no-pie bench/uaf/uaf.c -o bench/uaf/uaf
 * The compiled ELF is gitignored (source-only convention). */
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

/* clean: freed, then NOT used again (and reassigned) — must NOT flag. */
void clean_free(size_t n) {
    char *p = malloc(n);
    if (p) { memset(p, 0, n); free(p); }
    p = NULL;
    (void)p;
}

/* double free: same local freed twice with no reassignment — must flag double_free. */
void double_free(size_t n) {
    char *p = malloc(n);
    free(p);
    free(p);
}

/* use after free: freed, then dereferenced on a later line — must flag use_after_free. */
size_t use_after_free(size_t n) {
    char *p = malloc(n);
    if (!p) return 0;
    free(p);
    return strlen(p);          /* read of freed pointer */
}

/* freed in a loop with reassignment each iteration — must NOT flag (CFG redef-kill). */
void loop_free(char **items, int count) {
    for (int i = 0; i < count; i++) {
        char *p = strdup(items[i]);
        if (p) { printf("%s\n", p); free(p); }
    }
}

int main(int argc, char **argv) {
    clean_free(argc + 16);
    double_free(argc + 16);
    use_after_free(argc + 16);
    loop_free(argv, argc);
    return 0;
}

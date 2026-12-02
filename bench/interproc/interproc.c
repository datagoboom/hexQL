#include <stdlib.h>
#include <string.h>
#include <stdio.h>

/* The SINK lives alone in its own function; its arg is a plain parameter.
   An intraprocedural slice at system()/strcpy() can only say "param -> undetermined".
   Resolving it requires crossing call boundaries (the whole point of taint_vex). */
__attribute__((noinline)) void cmd_sink(char *p)  { system(p); }         /* sink: command */
__attribute__((noinline)) void copy_sink(char *d, char *s) { strcpy(d, s); } /* sink: src */

/* One pass-through hop, so the flow is genuinely 2 calls deep. */
__attribute__((noinline)) void relay_cmd(char *p)  { cmd_sink(p); }
__attribute__((noinline)) void relay_copy(char *d, char *s) { copy_sink(d, s); }

/* TAINTED entries: attacker-controlled source -> relay -> sink */
__attribute__((noinline)) void entry_tainted_cmd(void) {
    char *p = getenv("CMD");        /* SOURCE (ENV) */
    relay_cmd(p);                   /* -> cmd_sink(p) -> system(p) */
}
__attribute__((noinline)) void entry_tainted_copy(char *dst) {
    char *s = getenv("DATA");       /* SOURCE (ENV) */
    relay_copy(dst, s);             /* -> copy_sink(dst, s) -> strcpy(dst, s) */
}

/* SAFE entry: a constant literal reaches the SAME sink through the SAME relay */
__attribute__((noinline)) void entry_safe_cmd(void) {
    char *p = "/bin/ls";            /* not attacker-controlled */
    relay_cmd(p);
}

int main(int argc, char **argv) {
    char b[128];
    entry_tainted_cmd();
    entry_tainted_copy(b);
    entry_safe_cmd();
    printf("%d\n", argc);
    return 0;
}

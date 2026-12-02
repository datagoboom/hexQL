#include <stdlib.h>
#include <string.h>
#include <stdio.h>

/* TAINTED: attacker-controlled env flows straight to the sink */
void vuln_cmd(void)        { char *p = getenv("CMD");  system(p); }
void vuln_copy(char *dst)  { char *s = getenv("DATA"); strcpy(dst, s); }
/* CONST: provably not attacker-controlled */
void safe_cmd(void)        { system("/bin/ls"); }
void safe_copy(char *dst)  { strcpy(dst, "fixed-literal"); }

int main(int argc, char **argv) {
    char b[64];
    vuln_cmd(); safe_cmd(); vuln_copy(b); safe_copy(b);
    printf("%d\n", argc);
    return 0;
}

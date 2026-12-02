#include <stdlib.h>
#include <string.h>
#include <stdio.h>

typedef struct { int tag; } ctx_t;

/* A: classic xmalloc, NO context param  -> no arg shift (size stays arg 1) */
void *xmalloc(size_t n){ void *p = malloc(n); if(!p) abort(); return p; }
/* B: context-prefixed allocator, 2-hop  -> +1 shift (size is arg 2) */
void *ctx_alloc(ctx_t *c, size_t n){ (void)c; return xmalloc(n); }
/* C: free wrapper (ptr arg 1) */
void xfree(void *p){ free(p); }
/* D: copy wrapper (size arg 3, no shift) */
void *xmemcpy(void *d, const void *s, size_t n){ return memcpy(d, s, n); }

/* NON-wrapper: a consumer with a loop that merely calls allocators once each.
   Must NOT be promoted to a wrapper (it is the thing that USES them). */
char *build_record(ctx_t *c, int which){
    char *buf = ctx_alloc(c, 128);
    for (int i = 0; i < which; i++){ buf[i] = (char)(i*7); if(i%3==0) buf[i] ^= 0x5a; }
    char *more = xmalloc(64); xmemcpy(more, buf, 64); xfree(more);
    return buf;
}
/* callers, so each wrapper clears fan-in >= 3 */
void u1(ctx_t*c){ xfree(xmalloc(10)); }
void u2(ctx_t*c){ xfree(ctx_alloc(c,20)); char b[8]; xmemcpy(b,"x",2); }
void u3(ctx_t*c){ xfree(ctx_alloc(c,30)); char b[8]; xmemcpy(b,"y",2); void*p=xmalloc(40); xfree(p); }
void u4(ctx_t*c){ void*p=xmalloc(50); char b[8]; xmemcpy(b,p,4); xfree(p); }
int main(int argc, char**argv){ ctx_t c={argc}; build_record(&c,argc); u1(&c);u2(&c);u3(&c);u4(&c); printf("%p\n",(void*)&c); return 0; }

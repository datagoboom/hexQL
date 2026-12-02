# Magma evaluation — what binocular catches, and where it needs T2

Magma (HexHive) re-inserts real CVEs into real libraries behind `MAGMA_LOG("%MAGMA_BUG%")`
canaries, giving a source-level ground truth. We map each bug to the **function** its canary
sits in (the unit binocular triages: it ranks sinks → directs the analyst to a function to
read), then measure, on real Ghidra-analyzed binaries:

- **modeled / unmodeled** — does the buggy function contain *any* enumerated sink? A function
  with zero sinks is a *structural* miss binocular cannot flag; we report it, never hide it.
- **recall@k** — of the buggy functions, how many appear in the top-k of the default
  (score-descending) ranking, at function granularity (best sink per function).

Methodology and the per-target build/label scripts live in `bench/magma/` (vulnerable build
at Magma's pinned ref, `-g` shared lib so every function is present and name-mappable;
canary/fix macros left undefined → vulnerable code; truth = the canary's enclosing function).

## libpng (ref a37d483, 7 bugs)

| Bug | Function | Nature | Modeled? |
|-----|----------|--------|----------|
| PNG004 | `png_combine_row` | overflow at a direct `memcpy` | ✅ baseline |
| PNG005 | `png_read_start_row` | int-overflow → `png_malloc`/`png_calloc` size | ✅ via wrapper |
| PNG006 | `png_free_data` | double-free via `png_free` | ✅ via wrapper |
| PNG003 | `png_handle_PLTE` | overread in a palette loop (reads via `png_crc_read`) | ✗ input-read not modeled |
| PNG001 | `png_check_chunk_length` | integer-limit check, calls nothing dangerous | ✗ ceiling (logic) |
| PNG002 | `png_safe_execute` | `setjmp`/callback | ✗ ceiling (control-flow) |
| PNG007 | `png_read_transform_info` | setup logic, leaf | ✗ ceiling (logic) |

### Result

| Configuration | modeled | recall@10 | recall@50 |
|---------------|:-------:|:---------:|:---------:|
| Baseline (libc-keyed sinks only) | 1/7 | 0.14 | 0.14 |
| **+ wrapper recognition** | **3/7** | 0.14 | **0.43** |
| + exported-API sources | 3/7 | 0.14 | 0.43 (order unchanged) |

### Three findings, in order of what they teach

1. **Wrapper indirection was the dominant fixable miss.** libpng wraps the dangerous
   primitives in its own forwarders (`png_malloc → png_malloc_base → malloc`,
   `png_free → png_free_default → free`); keying sinks on libc names alone is blind to the
   whole library's allocation/free surface. Recognizing reused thin forwarders as effective
   sinks (`enrich._build_danger`) lifts modeled bugs 1/7 → 3/7. This is general — every C
   library wraps allocation — not overfit to libpng. (Also required adding `free`/`calloc`
   to the dictionary: a double-free can't be a sink if `free` isn't a known primitive.)

2. **Structural source-reachability is inert, then non-discriminating.** libpng takes input
   through a read *callback* (`png_set_read_fn`), not a libc read, so the dictionary found
   **zero** sources and `source_reachable` was false everywhere — the core VR signal was
   dead. Treating exported functions as the untrusted boundary (§6.3) turns it on, but now
   **269/278** sinks are source-reachable: in a library where everything is reachable from
   the API, the signal is near-universal and the ranking order does not move.

3. **Therefore ranking discrimination requires T2 value-taint.** The three modeled bugs rank
   7 / 24 / 40 of 66 because every `memcpy` sink ties at one score and every `malloc`/`free`
   sink ties at another — structurally identical callsites cannot be separated by category,
   reachability, or canary. Only tracing whether attacker-controlled *data/size* reaches the
   dangerous argument distinguishes the vulnerable callsite from its benign siblings. That is
   exactly the per-sink `pcode_slice` / `taint_vex` escalation the architecture provides and
   the default structural score does not apply at corpus scale (DESIGN_V2 §7, §8.5).

### Breadth: libtiff (ref c145a6c, 13 bugs) — does any of this transfer?

A second, independently-authored target, run through the same pipeline with **nothing tuned
to it** — the test of whether the libpng work generalizes or was fitted.

```
1056 functions, 1746 sinks, coverage=full
modeled buggy functions: 9/13  (9 of the 11 recoverable; 2 are static + inlined at -O1)
recall@k (over ranked sinks): 0 at every k — modeled bugs rank 54, 657, 1042 … 1480
```

Two things transfer cleanly:

- **Modeling generalizes.** 9 of 11 recoverable buggy functions contain an enumerated sink —
  an 82% modeling rate on code the heuristics never saw. Wrapper recognition found libtiff's
  own allocators without any libtiff-specific tuning. The capability is structural, not fitted
  (see also `bench/wrappers/`, which validates the wrapper constants on synthetic code with
  known ground truth).
- **The ranking ceiling is consistent, not a libpng artifact.** recall@k ≈ 0 for the same
  reason: memory-corruption bugs in a large parser produce thousands of structurally-identical
  sinks, and their taint is interprocedural-through-memory (undetermined to pcode_slice). The
  bugs are *found* (modeled) but not *surfaced* (ranked) — the same split as libpng.

Net across both libraries: binocular's **honest sink inventory + coverage** is the transferable
product; **auto-ranking memory-corruption parser bugs** is the consistent limit, addressable
only by interprocedural taint (T-c) or by the agent filtering + reading, which the workbench
loop supports. The 2 inlined-away functions are an honest `-O1` coverage note: inlining erases
the symbol, so the containing function (e.g. `TIFFReadDirectory`) is where the analyst must look.

## The honest ceiling

3 of 7 libpng bugs (PNG001/002/007) are integer-limit, `setjmp`, and setup-logic bugs with
**no dangerous call to enumerate**. No sink-based tool flags these by construction; binocular's
coverage model must *declare* them uncovered rather than imply a clean function is safe (§6.4).
A fourth (PNG003) is an in-loop overread reached through an input-read primitive that would
need an input-read sink category to model. The reachable ceiling for sink-based enumeration on
this target is thus ~4/7; wrapper recognition reaches 3/7 of it.

## T* — taint in ranking: what the escalation can and can't do

Finding #3 above said ranking needs value-taint. We built it (`Context.rank_with_taint`,
`ranking.score_sink`'s taint terms) and measured where it bites.

**The probe (decisive).** Running `pcode_slice` over every libpng sink's dangerous arg:

```
tainted distribution (278 sinks):  undetermined 272,  untainted 6
```

All three modeled bug functions come back `undetermined` on every candidate arg — origins
`param` / `global` / `stack`. The attacker-controlled size/pointer enters through **struct
fields set in other functions** (`png_ptr->width`, `info_ptr->free_me`), and `pcode_slice` is
*intraprocedural*, so it cannot prove the flow. **Intraprocedural taint is a dead signal for
the memory-corruption parser class** — a real negative result, not a tuning gap.

**But the mechanism is correct where the flow is traceable.** On an injection binary
(`bench/inject/`) with paired sinks, the default structural ranking ties the two `system()`
calls (both 98, `undetermined`); taint-assist resolves each and separates them:

```
100  CMD_EXEC system   tainted      getenv -> system     (bug, lifted 98 -> 100)
100  MEM_COPY strcpy    tainted      getenv -> strcpy     (bug)
 73  CMD_EXEC system    untainted    system("/bin/ls")    (safe, 98 -> 73)
 68  FORMAT   printf    untainted    (safe, 93 -> 68)
```

**The design line that matters:** taint-assist lifts the bug *only* when the attacker→sink
flow is intraprocedurally provable, and otherwise returns `undetermined` and leaves the
structural score untouched — it never fabricates confidence. So for injection-style bugs it
is the decisive ranking signal; for struct-field memory-corruption flows the honest next step
is interprocedural taint (`taint_vex`) with a modeled input source, or an input-read sink
category — both larger efforts, both still inference-free.

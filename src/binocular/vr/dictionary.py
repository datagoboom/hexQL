"""The dangerous-API dictionary — the frozen domain artifact (DESIGN_V2 §6.2).

A curated human prior, versioned here (a Python module rather than YAML to avoid a runtime
dep; the shape is identical and could be YAML-loaded later). Each sink API maps to one or
more (arg, meaning, category) triples — some APIs are dangerous in two ways at once
(`sprintf` is both an unbounded write and a format-string sink).

`arg` is 1-based and is the hook the Phase 6 value slicer targets (`sink.arg[N]`).
`unbounded` flags APIs dangerous with no size argument at all.
"""

from __future__ import annotations

from dataclasses import dataclass

DICT_VERSION = "2026-12-02"


@dataclass(frozen=True)
class ArgOfInterest:
    n: int
    meaning: str
    category: str
    unbounded: bool = False


# api -> list of (arg, meaning, category)
SINKS: dict[str, list[ArgOfInterest]] = {
    "memcpy":   [ArgOfInterest(3, "size", "MEM_COPY")],
    "memmove":  [ArgOfInterest(3, "size", "MEM_COPY")],
    "strcpy":   [ArgOfInterest(2, "src", "MEM_COPY", unbounded=True)],
    "strcat":   [ArgOfInterest(2, "src", "MEM_COPY", unbounded=True)],
    "gets":     [ArgOfInterest(1, "dest", "MEM_COPY", unbounded=True)],
    "sprintf":  [ArgOfInterest(1, "dest", "MEM_COPY", unbounded=True),
                 ArgOfInterest(2, "fmt", "FORMAT_STRING")],
    "vsprintf": [ArgOfInterest(1, "dest", "MEM_COPY", unbounded=True),
                 ArgOfInterest(2, "fmt", "FORMAT_STRING")],
    "printf":   [ArgOfInterest(1, "fmt", "FORMAT_STRING")],
    "fprintf":  [ArgOfInterest(2, "fmt", "FORMAT_STRING")],
    "system":   [ArgOfInterest(1, "command", "CMD_EXEC")],
    "popen":    [ArgOfInterest(1, "command", "CMD_EXEC")],
    "execve":   [ArgOfInterest(1, "path", "CMD_EXEC")],
    "execl":    [ArgOfInterest(1, "path", "CMD_EXEC")],
    "malloc":   [ArgOfInterest(1, "size", "MEM_ALLOC")],
    "calloc":   [ArgOfInterest(2, "size", "MEM_ALLOC")],
    "realloc":  [ArgOfInterest(2, "size", "MEM_ALLOC")],
    "reallocarray": [ArgOfInterest(2, "size", "MEM_ALLOC")],
    "alloca":   [ArgOfInterest(1, "size", "MEM_ALLOC")],
    "free":     [ArgOfInterest(1, "ptr", "MEM_FREE")],
    "mprotect": [ArgOfInterest(3, "prot", "CODE_EXEC")],
    "dlopen":   [ArgOfInterest(1, "path", "CODE_EXEC")],
}

# untrusted-input sources: api -> category
SOURCES: dict[str, str] = {
    "recv": "NETWORK", "recvfrom": "NETWORK", "read": "FILE", "fread": "FILE",
    "fgets": "FILE", "getenv": "ENV", "scanf": "STDIN", "gets": "STDIN",
}


def sink_args(api: str) -> list[ArgOfInterest] | None:
    return SINKS.get(api)


def source_category(api: str) -> str | None:
    return SOURCES.get(api)


def is_dangerous(api: str) -> bool:
    return api in SINKS

"""Regression guard for ELF hardening parse (_elf_facts).

The faithfulness audit (2026-12-05) found nx/pic/relro were derived from Ghidra's summary and
wrong on every ELF, in the unsafe direction. They are now parsed straight from the container
format. This test pins that parse against synthesized ELF headers so the fix cannot silently
regress — no Ghidra needed (_elf_facts only uses struct)."""

import struct

from hexql.spine.ghidra import GhidraSpineAdapter


def _elf64(e_type, phdrs, dyn_bytes=b""):
    """Minimal ELF64 LE: header + program headers (+ optional PT_DYNAMIC payload)."""
    ehsize, phentsize = 64, 56
    phoff = ehsize
    dyn_off = phoff + phentsize * len(phdrs)
    hdr = bytearray(ehsize)
    hdr[0:4] = b"\x7fELF"
    hdr[4], hdr[5], hdr[6] = 2, 1, 1          # ELFCLASS64, ELFDATA2LSB, EV_CURRENT
    struct.pack_into("<H", hdr, 16, e_type)   # e_type
    struct.pack_into("<Q", hdr, 32, phoff)    # e_phoff
    struct.pack_into("<H", hdr, 54, phentsize)
    struct.pack_into("<H", hdr, 56, len(phdrs))
    body = bytearray()
    for p_type, p_flags, p_off, p_filesz in phdrs:
        ph = bytearray(phentsize)
        struct.pack_into("<I", ph, 0, p_type)
        struct.pack_into("<I", ph, 4, p_flags)
        struct.pack_into("<Q", ph, 8, p_off)
        struct.pack_into("<Q", ph, 32, p_filesz)
        body += ph
    blob = bytes(hdr) + bytes(body)
    if dyn_bytes:
        blob = blob.ljust(dyn_off, b"\x00") + dyn_bytes
    return blob


PT_DYNAMIC, PT_GNU_STACK, PT_GNU_RELRO = 2, 0x6474E551, 0x6474E552
PF_X, PF_W, PF_R = 1, 2, 4


def _write(tmp_path, blob):
    p = tmp_path / "t.so"
    p.write_bytes(blob)
    return str(p)


def test_pie_nx_partial_relro(tmp_path):
    # ET_DYN + non-exec GNU_STACK + GNU_RELRO, no BIND_NOW -> pic, nx, partial (the common case)
    blob = _elf64(3, [(PT_GNU_STACK, PF_R | PF_W, 0, 0), (PT_GNU_RELRO, PF_R, 0, 0)])
    assert GhidraSpineAdapter._elf_facts(_write(tmp_path, blob)) == {
        "pic": True, "nx": True, "relro": "partial"}


def test_nonpie_execstack_no_relro(tmp_path):
    # ET_EXEC + executable GNU_STACK + no RELRO -> the hardened-nothing case, all in the right sense
    blob = _elf64(2, [(PT_GNU_STACK, PF_R | PF_W | PF_X, 0, 0)])
    assert GhidraSpineAdapter._elf_facts(_write(tmp_path, blob)) == {
        "pic": False, "nx": False, "relro": "none"}


def test_full_relro_via_bind_now(tmp_path):
    # GNU_RELRO + a PT_DYNAMIC carrying DT_BIND_NOW(24) -> full
    phoff, phentsize = 64, 56
    dyn_off = phoff + phentsize * 3
    dyn = struct.pack("<qQ", 24, 0) + struct.pack("<qQ", 0, 0)   # DT_BIND_NOW, DT_NULL
    blob = _elf64(3, [
        (PT_GNU_STACK, PF_R | PF_W, 0, 0),
        (PT_GNU_RELRO, PF_R, 0, 0),
        (PT_DYNAMIC, PF_R | PF_W, dyn_off, len(dyn)),
    ], dyn_bytes=dyn)
    assert GhidraSpineAdapter._elf_facts(_write(tmp_path, blob))["relro"] == "full"


def test_full_relro_via_flags_bind_now(tmp_path):
    # DT_FLAGS(30) with DF_BIND_NOW(0x8) also upgrades partial -> full
    phoff, phentsize = 64, 56
    dyn_off = phoff + phentsize * 3
    dyn = struct.pack("<qQ", 30, 0x8) + struct.pack("<qQ", 0, 0)   # DT_FLAGS=DF_BIND_NOW, DT_NULL
    blob = _elf64(3, [
        (PT_GNU_STACK, PF_R | PF_W, 0, 0),
        (PT_GNU_RELRO, PF_R, 0, 0),
        (PT_DYNAMIC, PF_R | PF_W, dyn_off, len(dyn)),
    ], dyn_bytes=dyn)
    assert GhidraSpineAdapter._elf_facts(_write(tmp_path, blob))["relro"] == "full"


def test_not_elf_returns_none(tmp_path):
    assert GhidraSpineAdapter._elf_facts(_write(tmp_path, b"MZ" + b"\x00" * 200)) is None

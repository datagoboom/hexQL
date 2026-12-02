"""Wrapper arg-remapping (#2): a forwarder's arg_of_interest tracks ITS own dangerous
parameter, not the primitive's (png_malloc(png_ptr, size) -> malloc(size): arg 1 -> 2)."""

from binocular.vr.dictionary import ArgOfInterest, SINKS
from binocular.vr.enrich import _build_danger, _remap_arg


def test_remap_shifts_by_prepended_context():
    aoi = ArgOfInterest(1, "size", "MEM_ALLOC")
    assert _remap_arg(aoi, 1, 2).n == 2        # one context param prepended
    assert _remap_arg(aoi, 0, 1).n == 1        # no shift
    assert _remap_arg(aoi, 5, 2).n == 2        # clamped to the wrapper's arg count
    assert _remap_arg(aoi, -3, 2).n == 1       # clamped to >= 1


def test_build_danger_remaps_wrapper_chain():
    # malloc(size@1) <- png_malloc_base(png_ptr, size)@2 <- png_calloc(png_ptr, size)@2
    edges = {
        "png_malloc_base": {"malloc"},
        "png_calloc": {"png_malloc_base"},
    }
    fanin = {"png_malloc_base": 5, "png_calloc": 5}       # widely reused -> recognized
    blocks = {"png_malloc_base": 6, "png_calloc": 3}
    nargs = {"png_malloc_base": 2, "png_calloc": 2}       # both prepend png_ptr
    danger, wrappers = _build_danger(edges, fanin, blocks, nargs)
    assert "png_malloc_base" in wrappers and "png_calloc" in wrappers
    # the inherited MEM_ALLOC size arg is remapped 1 -> 2 at each (png_ptr, size) hop
    assert [a.n for a in danger["png_malloc_base"]] == [2]
    assert [a.n for a in danger["png_calloc"]] == [2]
    # the primitive itself is unchanged
    assert [a.n for a in danger["malloc"]] == [a.n for a in SINKS["malloc"]]

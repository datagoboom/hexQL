"""VR layer — the domain knowledge that turns structural facts into triage.

Lives in binocular core, NOT in the SpineAdapter: the xref join is algorithmic, but the
dictionary (which APIs are dangerous, and which argument matters) is a frozen human prior
(DESIGN_V2 §2.1, §6.2).
"""

from binocular.vr.enrich import enrich

__all__ = ["enrich"]

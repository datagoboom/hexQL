"""Lineage (full-history) patch diffing (DESIGN §6.2).

Compose the *adjacent* pairwise diffs of an ordered release sequence into a transitive
**lineage-id** — a stable cross-version identity for each logical function — then derive its
lifespan: introduced-in / last-seen / present-in / changed-at. Chaining adjacent correspondences
(each easy, ~95% on near versions) threads identity far more reliably than a direct v1↔vN diff.

Versions are **declared** (the ordered `releases` the caller supplies); extraction/verification of
the label from the binary (PE VERSIONINFO, version strings) is a later rung (DESIGN §6.2 / §8 P7).
Scope: a *linear* sequence. Branch/LTS lines (a DAG) and auto-placement are parked.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from hexql.vr.diff import get_diff


class _UnionFind:
    def __init__(self) -> None:
        self.parent: dict[tuple[int, int], tuple[int, int]] = {}

    def find(self, x):
        self.parent.setdefault(x, x)
        root = x
        while self.parent[root] != root:
            root = self.parent[root]
        while self.parent[x] != root:       # path compression
            self.parent[x], x = root, self.parent[x]
        return root

    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[ra] = rb


def build_lineage(store, releases: list[tuple[str, str]]) -> dict[str, Any]:
    """`releases`: ordered [(sha256, label)], oldest → newest. Returns the lineage structure:
    per logical function, its appearances across releases + lifespan facts."""
    uf = _UnionFind()
    # node = (release_idx, func_addr); seed every function so singletons (added/removed) survive
    info: dict[tuple[int, int], dict] = {}
    for idx, (sha, label) in enumerate(releases):
        for f in store.load_rows(sha, "functions"):
            info[(idx, f["addr"])] = {"idx": idx, "label": label, "addr": f["addr"],
                                      "name": f.get("name") or "", "changed": False}

    # link matched functions across each adjacent pair; mark a 'modified' transition on the target
    for idx in range(len(releases) - 1):
        sha_a, _ = releases[idx]
        sha_b, _ = releases[idx + 1]
        for d in get_diff(store, sha_a, sha_b)["deltas"]:
            if d["change_kind"] in ("identical", "modified") and d["base_addr"] is not None:
                a, b = (idx, d["base_addr"]), (idx + 1, d["target_addr"])
                if a in info and b in info:
                    uf.union(a, b)
                    if d["change_kind"] == "modified":
                        info[b]["changed"] = True

    comps: dict[tuple[int, int], list[tuple[int, int]]] = defaultdict(list)
    for node in info:
        comps[uf.find(node)].append(node)

    # version verification (§6.2): compare the DECLARED release label against the version
    # extracted from the binary (PE VS_FIXEDFILEINFO). A mismatch is a VR signal — repackaged,
    # backdoored, or mislabeled. Declared ordering stays authoritative; this only flags disagreement.
    version_check: list[dict] = []
    for sha, label in releases:
        bi = store.load_rows(sha, "bininfo")
        extracted = ((bi[0].get("version") if bi else "") or "")
        mismatch = bool(extracted) and label not in extracted and extracted not in label
        version_check.append({"release": label, "extracted_version": extracted, "mismatch": mismatch})

    labels_in_order = [lbl for _, lbl in releases]
    lineages: list[dict] = []
    for nodes in comps.values():
        nodes.sort(key=lambda n: n[0])
        apps = [info[n] for n in nodes]
        names = [a["name"] for a in apps if a["name"]]
        present = [a["label"] for a in apps]
        changed_in = [a["label"] for a in apps if a["changed"]]
        first = apps[0]
        root_node = nodes[0]
        lineages.append({
            "lineage_id": f"L{root_node[0]:x}_{root_node[1]:x}",
            "name": names[-1] if names else "",                 # most recent name
            "introduced_in": first["label"],
            "last_seen_in": apps[-1]["label"],
            "present_in": present,
            "n_releases": len(present),
            "changed_in": changed_in,
            "n_changes": len(changed_in),
            "stable": len(changed_in) == 0 and len(present) == len(releases),
            "addr_by_release": {a["label"]: a["addr"] for a in apps},
        })
    lineages.sort(key=lambda l: (-l["n_changes"], l["name"]))
    return {"releases": labels_in_order, "n_functions": len(lineages),
            "version_check": version_check, "lineages": lineages}

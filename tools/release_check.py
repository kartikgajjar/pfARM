#!/usr/bin/env python3
"""pfARM factory: can these built items ship as this version? Read-only, so it does not ask the user.

  release_check.py ITEM [ITEM ...] --version X.Y.Z

The same checks as tools/ship.py (ship.problems), without the part that writes: no VERSION, no changelog, no
commit, no tag, no push. It writes only the cargo audit and cargo deny output under .factory/evidence. The ship
itself stays tools/ship.py and stays on the ask list: the user confirms every ship. Why this file exists: the dry
run of the ship script is on the ask list with it, and on v0.5.2 that prompt waited 11.5 min for a check that
changes nothing.
"""
import argparse
import re

import factory_lib as fl
import ship
import status as stmod


def main():
    ap = argparse.ArgumentParser(prog="release_check.py")
    ap.add_argument("item", nargs="+")
    ap.add_argument("--version", required=True)
    a = ap.parse_args()
    if not re.fullmatch(r"\d+\.\d+\.\d+", a.version):
        fl.refuse("version must be X.Y.Z")
    ctx = fl.Ctx()
    st = stmod.Store(ctx)
    b = st.backlog()
    items = [stmod.find_item(b, i) for i in dict.fromkeys(a.item)]
    P: list[str] = []
    for it in items:
        P += [p for p in ship.problems(ctx, st, it, a.version) if p not in P]
    if P:
        fl.refuse("cannot ship:\n  " + "\n  ".join(P))
    print(f"{', '.join(it['id'] for it in items)} can ship as v{a.version} (checked only; the ship is tools/ship.py)")
    return 0


if __name__ == "__main__":
    fl.run_main(main)

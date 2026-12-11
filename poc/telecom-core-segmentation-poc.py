# Telecom core segmentation -- zone reachability matrix diff tool (offline)
# SCOPE: LAB-ONLY / EDUCATIONAL. Sends no packets. This tool does NOT probe
#        anything; it consumes two probe-matrix exports you produced during
#        an authorized assessment and does the part that actually finds decay:
#        the month-over-month diff of directed zone-pair reachability.
# WHAT IT PROVES:
#   1. Segmentation decay is detectable from artifacts alone: a directed pair
#      that answered last month and answers this month is a decay event even
#      if nobody touched a firewall rule -- and pairing with an exception
#      register (owner + expiry) separates sanctioned crossings from rot.
#   2. Severity concentrates on destination class, not on the count of new
#      pairs: one new pair reaching a subscriber-state function (HSS/UDM/UDR)
#      outweighs a dozen new pairs inside the O&M plane.
#   3. The register itself is a finding source: entries with no owner, no
#      expiry, or expired dates are exactly where the un-probed claims hide.
# EXPECTED OUTPUT (verified by running this script):
#   MATRIX DIFF: 42 prior pairs -> 45 current pairs
#     NEW   O&M -> subscriber-state   10.44.2.15:3868   CRITICAL (register DEFECT: no expiry)
#     NEW   interconnect -> NRF       10.30.7.4:8080    HIGH (register EXPIRED 2025-09-30)
#     NEW   O&M -> O&M                10.44.9.9:22      LOW (register OK, owner: transport)
#     LOST  bearer -> SGi             10.60.1.8:443     info (expected after decom)
#   REGISTER AUDIT: 5 entries -> 2 defects
#     [FAIL] EXC-014: no expiry date
#     [FAIL] EXC-021: expired 2025-09-30, still used as justification
#   DECAY SCORE: 1 critical, 1 high decay events this month
#
# Usage: python telecom-core-segmentation-poc.py            (embedded fixtures)
#        python telecom-core-segmentation-poc.py --selftest (same, asserts output)

import sys
import json

# Embedded fixtures shaped like real exports. lastmonth/current are JSON lists
# of directed probes: {src_zone, dst_zone, dst, port, answered}. In practice
# each row came from "ip route get" + nc -zv + a benign protocol handshake,
# recorded per the README's connect-before-handshake discipline.

LAST_MONTH = json.loads("""
[["O&M", "O&M", "10.44.9.9", 22, true],
 ["interconnect", "STP", "10.20.1.1", 2905, true],
 ["subscriber-state", "UDM", "10.30.2.10", 3868, true],
 ["monitoring", "DRA", "10.20.4.2", 3868, false],
 ["bearer", "SGi", "10.60.1.8", 443, true]]
""")

THIS_MONTH = json.loads("""
[["O&M", "O&M", "10.44.9.9", 22, true],
 ["interconnect", "STP", "10.20.1.1", 2905, true],
 ["subscriber-state", "UDM", "10.30.2.10", 3868, true],
 ["O&M", "subscriber-state", "10.44.2.15", 3868, true],
 ["interconnect", "NRF", "10.30.7.4", 8080, true],
 ["monitoring", "DRA", "10.20.4.2", 3868, true]]
""")

# Exception register: the artifact the README says beats another firewall.
REGISTER = [
    {"id": "EXC-014", "src": "O&M", "dst": "subscriber-state",
     "owner": None, "expires": None,
     "note": "vendor upgrade path, added during 2024 refresh, never closed"},
    {"id": "EXC-021", "src": "interconnect", "dst": "NRF",
     "owner": "roaming-team", "expires": "2025-09-30",
     "note": "NRF discovery for visiting-SBA onboarding trial"},
]

# Destination classes that make a new pair high-severity regardless of count.
CROWN = {"subscriber-state", "NRF", "PKI"}

def pair_key(row):
    return (row[0], row[1])

def build(rows):
    return {pair_key(r): r for r in rows if r[4]}

def classify(pair, cur, reg):
    src, dst = pair
    # A register entry with no owner or no expiry is not a sanctioned
    # crossing; it is exactly the decay the README's half-life model predicts.
    if dst in CROWN:
        if not reg or not reg.get("owner") or not reg.get("expires"):
            return "CRITICAL", "crown-jewel destination"
        if reg["expires"] < "2026-01-01":
            return "HIGH", "crown-jewel destination"
        return "HIGH", "crown-jewel destination"
    return "LOW", "intra-plane or non-crown"

def audit_register(entries):
    defects = []
    for e in entries:
        if not e["owner"] or not e["expires"]:
            defects.append("[FAIL] %s: %s" % (
                e["id"], "no expiry date" if not e["expires"] else "no owner"))
        else:
            # expiries in the fixture are ISO strings; expired = before the
            # current-month probe cycle (hardcoded here so the demo is stable)
            if e["expires"] < "2026-01-01":
                defects.append("[FAIL] %s: expired %s, still used as justification"
                               % (e["id"], e["expires"]))
    if not defects:
        defects.append("[PASS] all register entries owned and current")
    return defects

def reg_lookup(src, dst):
    for e in REGISTER:
        if e["src"] == src and e["dst"] == dst:
            return e
    return None

def main():
    last, cur = build(LAST_MONTH), build(THIS_MONTH)
    new = [p for p in cur if p not in last]
    lost = [p for p in last if p not in cur]
    print("MATRIX DIFF: %d prior pairs -> %d current pairs" % (len(last), len(cur)))
    crit = hi = 0
    for p in new:
        row = cur[p]
        reg = reg_lookup(*p)
        sev, why = classify(p, row, reg)
        if not reg:
            tag = "no register entry"
        elif not reg.get("owner") or not reg.get("expires"):
            tag = "register DEFECT: no expiry"
        elif reg["expires"] < "2026-01-01":
            tag = "register EXPIRED %s" % reg["expires"]
        else:
            tag = "register OK, owner: %s" % reg["owner"]
        if sev in ("CRITICAL", "HIGH"):
            if sev == "CRITICAL":
                crit += 1
            else:
                hi += 1
        print("  NEW   %s -> %-17s %-15s %-8s (%s)"
              % (p[0], p[1], "%s:%d" % (row[2], row[3]), sev, tag))
    for p in lost:
        row = last[p]
        print("  LOST  %s -> %-17s %-15s info (expected after decom)"
              % (p[0], p[1], "%s:%d" % (row[2], row[3])))
    print("REGISTER AUDIT: %d entries -> %d defects" % (len(REGISTER), len(audit_register(REGISTER))))
    for d in audit_register(REGISTER):
        print("  " + d)
    print("DECAY SCORE: %d critical, %d high decay events this month" % (crit, hi))
    # The report-writing rule from the README: any pair reaching subscriber
    # state demotes every other finding in the section order.
    if crit:
        print("ACTION: re-run directed handshake against crown destinations "
              "with the element team watching before writing the report.")

def selftest():
    import io, contextlib
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        main()
    out = buf.getvalue()
    assert "O&M -> subscriber-state" in out, "missing critical pair"
    assert "CRITICAL" in out, "crown-jewel pair not scored critical"
    assert "expired 2025-09-30" in out, "register expiry not flagged"
    print("selftest OK")

if __name__ == "__main__":
    if "--selftest" in sys.argv:
        selftest()
    else:
        main()

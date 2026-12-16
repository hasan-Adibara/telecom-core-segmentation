# Telecom core segmentation: the zone diagram is a map of intentions, and intentions have never stopped a routing probe

Network diagrams describe every telecom core I have assessed as segmented, and almost none actually is -- not because the engineers lied, but because mobile cores accrete trust. Signaling predates the firewalls, vendor support agreements carve exceptions into every zone, and by the time 5G's service-based architecture arrives to flatten the network onto HTTP/2, the "segments" are drawbridge zones with verified drawbridges permanently down. My thesis: segmentation in a mobile core is not an architecture; it is a set of claims, and the only part of an assessment that matters is which claims survive a routing probe.

## The planes nobody draws

The reference model I test against has more planes than most teams draw. Beyond the IT-classic management/user/signaling trio, a mobile core has: the subscriber state plane (HLR/HSS/UDM databases and the interfaces that mutate them); the interconnect plane (SS7 via STP, Diameter via DRA, IPX links, and in 5G the SEPP on N32); the Lawful Interception plane, which carries intercept-related information to the LEA delivery handovers and is by design a tunnel out of your most sensitive data; O&M paths to the vendor's remote support -- dedicated MPLS-VPN or IPsec tunnels from the vendor's NOC straight into element managers, present by commercial agreement nearly everywhere; and the bearer plane itself (GTP-U on S1-U/N3, SGi). Each plane has a different attacker, a different blast radius, and a different set of people inside the operator with legitimate reasons to cross it. That last part is where segmentation dies: not in the ACL, but in the exception register.

## The exception register is where segmentation dies

The findings repeat across every operator because the pressures are structural. Interconnect entry points (STP, DRA, SEPP) are supposed to be the only things reachable from the roaming/GRX world, but I routinely find GTP-C reachable from IPX ranges on ports the firewall team did not know carried signaling, or the IPX provider's management ranges allowed through "for troubleshooting." MME/AMF, HSS/UDM, and the SMF/UPF split are the highest-value internal boundaries: an attacker who reaches the HSS/UDM owns authentication for every subscriber; one who reaches the UPF's user plane can observe or redirect bearer traffic. Yet S6a/S6d and N8/N12 signaling is frequently flat across the core because "the vendors need it," and the SGi/N6 breakout shares switching infrastructure with the signaling fabric more often than anyone admits. IMS adds its own layer that in practice inherits core-flatness. The O&M story is nearly universal: vendor remote-access tunnels, element managers on the same VLAN as the EMS and OSS above them, and SSH keys shared across every managed element from a single support subnet. The plane-by-plane reality check:

| Plane | Claimed boundary | Actual finding frequency | Highest-value leak |
|---|---|---|---|
| interconnect | only STP/DRA/SEPP reachable | very high | GTP-C/Diameter from IPX ranges |
| subscriber state | reachable only by core NFs | high | UDM/HSS reachable from IWF or mgmt |
| O&M | jump-host only | near universal | vendor tunnels + shared SSH keys |
| bearer | isolated user plane | medium | SGi fabric shared with signaling |
| lawful intercept | sealed | untested, by design | -- which is itself the finding |

## Reachability half-life: the mental model for why zones rot

The decay problem in segmentation deserves its own frame, and I call it **reachability half-life**: every "unreachable" claim in a mobile core decays on a clock set by ordinary operational events, and the clock is fast enough that an un-probed zone model is fiction within a quarter. The decay sources are mundane: a vendor upgrade's temporary path survives the upgrade; a new element gets provisioned from a flat template; monitoring collectors get broad access "to see everything"; a decommissioned flow's rule is retired but the route it rode on never was. My working observation: the median life of a documented-unreachable claim between two probes is measured in months -- not because anyone attacks segmentation, but because nobody defends it, and operations has a queue of legitimate reasons to cross every boundary. The model converts into one rule: the probe matrix must run on a calendar, because a claim's credibility is a function of its age, not of the diagram's authority. Any reachable pair present this month and absent last month is a decay event with a required explanation, filed by the zone owner; putting the burden on the owner is deliberate, because it converts segmentation from something security polices into something each zone's operators have to be able to prove. An exception register with owners and expiry dates is worth more than another firewall, because the exception is where every reachability claim I have ever tested went to die.

## Test the zones, do not read them

My method is empirical, because documentation lies. I probe from each claimed zone toward every other zone -- routing tables first (what does this segment think it can reach), then TCP connects, then the benign protocol handshakes that prove not just reachability but acceptance:

```
# zone-pair probe: routing claim, then acceptance proof
ssh <zone-jump> "ip route get 10.200.4.21"        # what it THINKS it can reach
nc -zv -w3 10.200.4.21 3868                       # Diameter port open?
tshark -i any -c 4 -f "host 10.200.4.21 and port 3868"   # handshake observed
# a CER/CEA exchange is acceptance, not just reachability -- record the pair
```

The output is always a matrix of "documented unreachable but actually reachable" pairs, and the pairs that matter most are rarely the dramatic ones: the SBC's signaling segment with a default route to the core; the DRA reachable from monitoring on its Diameter ports; the UDM reachable from an interworking function that was supposed to talk only to one AMF. The matrix should be a standing artifact, not a report section -- it is the only representation of the network I have ever fully trusted:

```
# reachability matrix row format (one file per source zone)
src_zone:      oss-mgmt
dst_zone:      subscriber-state (UDM 10.200.4.21)
documented:    unreachable
route_probe:   10.200.4.0/24 via 10.90.0.1        # route EXISTS
tcp_probe:     3868 open                          # accepted
handshake:     CER/CEA observed                   # it ANSWERS
verdict:       documented-unreachable = false     # ticket SEG-214
```

Reachability from the interconnect plane to subscriber-state systems is the finding I weight highest, because it collapses the signaling-firewall story into a moot point -- filtering the front door means nothing if the same databases answer on an internal path.

## The decision points: probing a live core without breaking it

The decision tree starts at probe design, and every fork trades evidence depth against production risk. **Fork one: TCP connect proves the port answers -- is that enough?** The tempting move is to stop at connect success and file the finding. Wrong turn: an open port is not an accepted session; the element behind it may still refuse the peer, and a matrix built on connects alone over-reports findings, which hands the zone owner an easy dismissal ("it would never have completed"). The right move is one layer deeper -- the benign protocol handshake, CER/CEA for Diameter, an association setup for SCTP -- recorded as the acceptance proof, with the full exchange captured. **Fork two: the probe from the interconnect zone toward the UDM looks like it will complete.** The tempting move is to let it. Wrong turn when the path is production interconnect: a completed Diameter association from an unexpected zone is a stateful event on a revenue-critical element, and on some platforms a rogue peer association triggers alarms, watchdogs, or session impact. The right move is to stage the evidence: routing and connect probes from the interconnect vantage, then the handshake from a controlled test host on that segment with the element team watching -- same verdict, fraction of the risk. **Fork three: the matrix shows thirty reachable pairs that should not exist.** The tempting move is to file thirty findings. Wrong turn for arithmetic reasons: a report with thirty segmentation findings gets triaged as noise, and the three that collapse the security model drown among them. The right move is severity by consequence -- crown-jewel pairs lead the report, the rest become a matrix appendix with tickets.

## The 5G complication: SBA flattens the zones

The 5G complication is the reason this discipline is getting harder rather than easier. The service-based architecture of 3GPP TS 23.501/33.501 replaces point-to-point signaling with every NF calling every other NF over HTTP/2, discovered via the NRF. Functionally that is a flat overlay: the design assumption is any-to-any among registered NFs, with OAuth 2.0 access tokens deciding what each caller may do. Two consequences for segmentation. First, L3 zoning alone cannot express the policy anymore -- if your security model is "AMF can call SMF but not UDM," that is now an authorization decision inside token validation at the consuming NF, not a firewall rule, and most operators have not made that migration mentally. Second, the NRF becomes a segmentation-relevant asset: it holds the live inventory of every NF instance, and its registration API is where a compromised or rogue NF announces itself. If your NRF accepts registration from the interconnect zone, your zone model is decorative. I also check whether slices are actually isolated at the transport layer or only labeled -- an S-NSSAI is not a VLAN, and shared transport between slices means the slice isolation claim lives entirely in token scopes. The SEPP on N32 protects inter-PLMN roaming traffic; its absence or bypass silently reverts 5G roaming security to LTE-era trust.

## Fewer airtight zones beat many leaky ones

What all of this changes about where trust ends is the uncomfortable summary: in a mobile core, the meaningful boundary is not between zones, it is around the subscriber state store and around the trust-issuing functions (UDM/AUSF, NRF, the internal PKI). Everything else is maneuvering room. That reframes segmentation investment: instead of trying to make fifteen zones hermetic -- an impossible goal under vendor support realities -- spend the effort on making the two or three crown-jewel zones provably unreachable from every untrusted plane, with the interconnect as the only sanctioned path and monitoring on every crossing. I would rather see three airtight segments with boring, well-logged exceptions than fifteen zones with two hundred undocumented flows, and I score them that way. The defender telemetry that makes the airtight claim checkable: an allow-list model on crown-jewel zone firewalls with deny-log telemetry, session-table diffs on vendor tunnels, DHCP/IPAM reconciliation against the element inventory (new addresses in the crown-jewel zone are the drift signal), and in 5G, NRF registration audit events with caller identity.

## The arithmetic of zone matrices and probe noise

The scale math explains both why segmentation audits get skipped and why they are cheaper than feared. A core with ten zones produces a probe matrix of ninety directed pairs; with the three-stage probe per pair (route, connect, handshake) and conservative pacing, a full pass is a day or two of one engineer's time per hundred pairs -- even a large core's complete reachability proof is a week, not a project, and the only reason it never happens is that nobody owns it. The noise side has its own accounting: a routing-table read is invisible; a TCP connect is one SYN packet and a log line; a protocol handshake is a handful of packets and possibly an alarm on a sensitive element. A full ninety-pair matrix is therefore on the order of a few hundred observable events spread across the estate -- trivial for a monitoring team to review, invisible to any subscriber. The one cost that deserves respect is the exception register's growth rate: I find undocumented flows at roughly a handful per zone per year of network age, which on a network accreting since 2G means the count is in the hundreds and the firewall rulebase is the wrong place to look -- the flows live in routes, templates, and vendor tunnels, which is why the probe matrix, not the rule export, is the evidence of record.

## Where segmentation testing fails, and the recovery

Failures in this work have signatures, and each wrong recovery manufactures false confidence. **The probe matrix comes back clean -- every claim holds.** Wrong recovery: certify the segmentation. Right recovery: audit the vantage points before believing the zero -- the most common cause of a clean matrix is probes launched from the wrong interface, a source zone that no longer matches the diagram, or egress filtering on the test host itself; a clean result needs one negative control (a pair you believe is genuinely unreachable, confirmed from a second vantage) before it is evidence. **An element alarms or drops sessions during a handshake probe.** Wrong recovery: continue the matrix to finish the day. Right recovery: stop, hand the capture to the element team, and re-stage that pair's test from the controlled test host -- one alarmed element that gets a calm, captured, same-day explanation builds the trust that keeps the program's access alive. **The zone owner disputes a reachable pair, claiming the test host was misconfigured.** Wrong recovery: re-argue from the report. Right recovery: replay the capture together and re-probe live from their own jump host -- evidence that survives being reproduced by the disputing party is the only evidence that closes segmentation findings. **The monthly diff shows a reachable pair vanished.** Wrong recovery: celebrate and move on. Right recovery: ask which change removed it -- a flow that disappears without an owner's explanation means the network changed in a way nobody logged, and the same unlogged change may have opened three pairs the probes have not reached yet. The meta-rule: silence and clean results are claims requiring more evidence than findings, and a matrix that only ever gets worse is the only kind that behaves.

The takeaway I will put my name on: in a mobile core, segmentation is only real where it is unreachable from the interconnect, provable from inside, and re-proven monthly.

## The counterargument

Objection one: "5G SBA with OAuth tokens replaces zones -- authorization is the new segmentation." Token-based policy is real, but it moves enforcement onto every consuming NF -- systems that ship with vendor defaults, lag on token-validation patches, and skip audience checks in early implementations. Authorization enforced in three hundred independently-patched elements is weaker than one enforced at a firewall with deny logs; treat tokens as a second layer. Objection two: "Probing a live core is reckless." The lab objection fails empirically: a lab never contains the exception register, the vendor tunnels, or the three-year-old route nobody remembers. Production probing is safe when it follows the discipline above. Objection three, from the transport team: "Shared transport between slices is theoretical; we label the traffic." An S-NSSAI label is metadata, and metadata rides on infrastructure; until slice isolation is enforced at a forwarding element, the label is the segmentation claim -- and claims rot.

## One complete pass

One assessment, hour by hour. Hour one: nine claimed zones; the exception register lists fourteen exceptions, none expiring. Hour two: routing-table reads from the OSS jump host show a default route through the signaling fabric -- first claim dead. Hour three: the pair matrix opens at ninety directed pairs; TCP connects run at respectful pacing. Hour five: the smoking pair -- subscriber state answers a Diameter connect from the monitoring segment, and the CER/CEA exchange completes from the controlled test host with the element team on the channel. Hour six: the DRA reachable from monitoring, the UDM reachable from an IWF the design doc limits to one AMF. Hour seven: NRF check -- the registration API accepts a request from the interconnect test host; the zone model is decorative by its own inventory service. Hour eight: the report restructures around three pairs reaching subscriber state, the rest demoted to an appendix. The firewall team asked how long the probes had run; the honest answer -- one engineer, one day -- landed harder than any CVSS score in the report.

## Threat-actor read

Who crosses these zones, and what each tier actually wants.

| Actor tier | Zone they enter from | First target | What stops them |
|---|---|---|---|
| opportunistic scanner | internet-facing edges | SGi, O&M portals exposed by mistake | crown-jewel deny logs |
| organized intrusion actor | interconnect/roaming plane | HSS/UDM, subscriber state | interconnect as only sanctioned path |
| hostile intel service | SS7/IPX interconnect | location, intercept plane | SEPP, filtering on N32, LI plane sealing |
| malicious insider | vendor tunnel or OSS | everything, quietly | session-table diffs on tunnels, matrix diffs |

The tier operators brief their boards about (scanner) is the one the zones mostly stop; the tier that ends up in the news needs one decayed pair. The insider tier is the argument for matrix diffs: a monthly-reviewed matrix makes any new undocumented crossing a same-month conversation, catching accident and attack alike.

## A detection that would work

The durable rule here is not on an element at all -- it is the matrix diff itself. Condition: any directed zone pair present in this month's probe matrix and absent last month's, where the destination zone is subscriber state or a trust-issuing function (UDM/AUSF, NRF, internal PKI). Threshold: a single new pair alerts at high; any new pair from the interconnect zone toward subscriber state alerts critical. Supporting telemetry: crown-jewel firewall deny logs, vendor-tunnel session tables diffed monthly against the contracted destination list, NRF registration events with caller identity. Known false positives: maintenance paths and upgrade windows -- hence expiry dates on every register entry, so a scheduled crossing is distinguishable from decay. The rule is blind to mechanism: it does not care whether the new reachability came from a firewall change, a route, a template, or a tunnel -- and decay does not care either.

## What to hunt next

Where this goes next, in yield order. First: SEPP bypass hunting in live 5G roaming -- traffic that should ride N32 routed around it on legacy paths, silently reverting roaming security to LTE-era trust. Second: NRF integrity -- registration from unexpected zones, duplicate NF instances, and token-audience mismatches. Third: LI plane reachability, which almost nobody tests -- and the plane is by design a tunnel out of the most sensitive data. Fourth: slice isolation at the transport layer -- does S-NSSAI separation exist in forwarding elements, or only in labels and token scopes? Fifth: exception-register quality as a scored artifact -- it predicts the next five findings better than any scan. The cores keep accreting trust at the same pace as always; the matrices are just the only instrument that shows it.

## Proof of concept

`v5-poc/telecom-core-segmentation-poc.py` is the artifact half of the method: two probe-matrix exports plus the exception register go in, a scored diff comes out. It sends no packets -- the diff runs on artifacts, and the diff is where decay gets caught:

```python
last, cur = build(LAST_MONTH), build(THIS_MONTH)
new = [p for p in cur if p not in last]
for p in new:
    row, reg = cur[p], reg_lookup(*p)
    # a register entry with no owner or expiry is not a sanctioned crossing
    if row[1] in CROWN and (not reg or not reg.get("expires")):
        sev = "CRITICAL"
    elif row[1] in CROWN:
        sev = "HIGH"
    else:
        sev = "LOW"
    print("  NEW   %s -> %-17s %-15s %s"
          % (p[0], p[1], "%s:%d" % (row[2], row[3]), sev))
```

On the fixtures it prints the diff (4 prior pairs, 6 current: one CRITICAL pair reaching subscriber-state behind a defective register entry, one HIGH via an expired NRF exception), a register audit, and a decay score.

## The lab

`v5-lab/telecom-core-segmentation-lab.yml` pairs the POC with an offline drill: swap the fixtures for your own matrix exports and register dump. For the packet-generating half it carries a VM recipe (three zone bridges in EVE-NG or GNS3, one leftover route, freeDiameter peers) reproducing a decayed claim.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.

## What breaks eventually

### At fleet size
Zone-model review against the reference architecture is the known work; the senior surface is *control-plane dependencies that punch holes* — the OAM network that reaches everywhere, the signaling links that predate the zone model, the interworking functions added per roaming partner. At scale the zone model is aspirational: the senior review empirically validates each inter-zone flow and treats every undocumented flow as both a finding and a map of how the estate actually works.

### Past the playbook
Three disciplines past the zone model: *roaming and interconnect paths* tested as segmentation boundaries (what does a foreign network's traffic actually touch — trace one S8/PBX interconnect flow end to end and diff it against the design), *management-plane blast radius* (the element managers, the OSS, the vendor remote-access tunnels — one compromised OSS is one compromised core, so its segmentation is the review's center of gravity), and *failure-path connectivity* (what reconnects during an emergency, and whether that reconnect honors the zone model). The advanced artifact is a segmentation truth map the client can defend to their regulator.

### Where this connects
The interconnect threat context is `ss7-diameter-security-notes` and `roaming-security-notes`; the control framing is `telco-security-notes` and `gsma-fs-baseline-notes`; the validation method is `network-segmentation-review`.

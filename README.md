# Telecom core segmentation: the zone diagram is a map of intentions, and intentions have never stopped a routing probe

Every telecom core I have assessed describes itself in network diagrams as segmented, and almost none of them actually is -- not because the engineers lied, but because mobile cores accrete trust. Signaling predates the firewalls, vendor support agreements carve exceptions into every zone, and by the time 5G's service-based architecture arrives to flatten the network onto HTTP/2, the "segments" are drawbridge zones with verified drawbridges permanently down. My thesis: segmentation in a mobile core is not an architecture; it is a set of claims, and the only part of an assessment that matters is which claims survive a routing probe.

## The planes nobody draws

The reference model I test against has more planes than most teams draw. Beyond the IT-classic management/user/signaling trio, a mobile core has: the subscriber state plane (HLR/HSS/UDM databases and the interfaces that mutate them); the interconnect plane (SS7 via STP, Diameter via DRA, IPX links, and in 5G the SEPP on N32); the Lawful Interception plane, which carries intercept-related information to the LEA delivery handovers and is by design a tunnel out of your most sensitive data; O&M paths to the vendor's remote support -- dedicated MPLS-VPN or IPsec tunnels from the equipment vendor's NOC straight into element managers, present by commercial agreement in nearly every operator; and the bearer plane itself (GTP-U on S1-U/N3, SGi). Each plane has a different attacker, a different blast radius, and -- critically -- a different set of people inside the operator with legitimate reasons to cross it. That last part is where segmentation dies: not in the ACL, but in the exception register.

## The exception register is where segmentation dies

The findings repeat across every operator because the pressures are structural. Interconnect entry points (STP, DRA, SEPP) are supposed to be the only things reachable from the roaming/GRX world, but I routinely find GTP-C reachable from IPX ranges on ports the firewall team did not know carried signaling, or the IPX provider's management ranges allowed through "for troubleshooting." MME/AMF, HSS/UDM, and the SMF/UPF split are the highest-value internal boundaries: an attacker who reaches the HSS/UDM owns authentication for every subscriber; one who reaches the UPF's user plane can observe or redirect bearer traffic. Yet S6a/S6d and N8/N12 signaling is frequently flat across the core because "the vendors need it," and the SGi/N6 breakout shares switching infrastructure with the signaling fabric more often than anyone admits. IMS adds its own layer (P-CSCF/SBC at the edge, I-CSCF/S-CSCF internal) that in practice inherits core-flatness. And the O&M story is nearly universal: vendor remote-access tunnels, element managers on the same VLAN as the EMS they manage and the OSS above them, and SSH keys shared across every managed element from a single support subnet. The plane-by-plane reality check:

| Plane | Claimed boundary | Actual finding frequency | Highest-value leak |
|---|---|---|---|
| interconnect | only STP/DRA/SEPP reachable | very high | GTP-C/Diameter from IPX ranges |
| subscriber state | reachable only by core NFs | high | UDM/HSS reachable from IWF or mgmt |
| O&M | jump-host only | near universal | vendor tunnels + shared SSH keys |
| bearer | isolated user plane | medium | SGi fabric shared with signaling |
| lawful intercept | sealed | untested, by design | -- which is itself the finding |

## Test the zones, do not read them

My method is empirical, because documentation lies. I probe from each claimed zone toward every other zone -- routing tables first (what does this segment think it can reach), then actual TCP connects, then the benign protocol handshakes that prove not just reachability but acceptance:

```
# zone-pair probe: routing claim, then acceptance proof
ssh <zone-jump> "ip route get 10.200.4.21"        # what it THINKS it can reach
nc -zv -w3 10.200.4.21 3868                       # Diameter port open?
tshark -i any -c 4 -f "host 10.200.4.21 and port 3868"   # handshake observed
# a CER/CEA exchange is acceptance, not just reachability -- record the pair
```

The output is always a matrix of "documented unreachable but actually reachable" pairs, and the pairs that matter most are rarely the dramatic ones: it is the SBC's signaling segment with a default route to the core; the DRA reachable from the monitoring segment on its Diameter ports; the UDM reachable from the interworking function that was supposed to talk only to a specific AMF. The matrix itself should be a standing artifact, not a report section -- it is the only representation of the network I have ever fully trusted:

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

## The 5G complication: SBA flattens the zones

The 5G complication is the reason this discipline is getting harder rather than easier. The service-based architecture of 3GPP TS 23.501/33.501 replaces point-to-point signaling with every NF calling every other NF over HTTP/2, discovered via the NRF. Functionally that is a flat overlay: the design assumption is any-to-any among registered NFs, with OAuth 2.0 access tokens deciding what each caller may do. Two consequences for segmentation. First, L3 zoning alone cannot express the policy anymore -- if your security model is "AMF can call SMF but not UDM," that is now an authorization decision inside token validation at the consuming NF, not a firewall rule, and most operators have not made that migration mentally. Second, the NRF becomes a segmentation-relevant asset: it holds the live inventory of every NF instance, and its registration API (Nnrf_NFManagement) is where a compromised or rogue NF announces itself. If your NRF accepts registration from the interconnect zone, your zone model is decorative. I also check whether slices are actually isolated at the transport layer or only labeled -- an S-NSSAI is not a VLAN, and shared transport between slices means the slice isolation claim lives entirely in token scopes. The SEPP on N32 deserves its own mention: it protects inter-PLMN roaming traffic, and its absence or its bypass (traffic routed around it on legacy paths) silently reverts 5G roaming security to LTE-era trust.

## Fewer airtight zones beat many leaky ones

What all of this changes about the trust boundary is the uncomfortable summary: in a mobile core, the meaningful boundary is not between zones, it is around the subscriber state store and around the trust-issuing functions (UDM/AUSF, NRF, the internal PKI). Everything else is maneuvering room. That reframes segmentation investment: instead of trying to make fifteen zones hermetic -- an impossible goal under vendor support realities -- spend the effort on making the two or three crown-jewel zones provably unreachable from every untrusted plane, with the interconnect as the only sanctioned path and monitoring on every crossing. I would rather see three airtight segments with boring, well-logged exceptions than fifteen zones with two hundred undocumented flows, and I score them that way in a report. The defender telemetry that makes the airtight claim checkable: an allow-list model on crown-jewel zone firewalls with deny-log telemetry (every denied flow is a probe, and a probe with a source you do not recognize is an incident seed), session-table diffs on vendor tunnels, DHCP/IPAM reconciliation against the element inventory (new addresses in the crown-jewel zone are the drift signal), and in 5G, NRF registration audit events with caller identity -- because a registration from an unexpected zone is the SBA equivalent of a new cable appearing in your core. The scheduled re-proof is the last piece: zone drift is continuous, so the probe matrix needs to run on a calendar with a diff -- and the definition of drift should be one sentence, "any reachable pair present this month and absent last month is an incident with a required explanation, filed by the zone owner." Putting the explanation burden on the zone owner rather than the security team is deliberate: it converts segmentation from something security polices into something each zone's operators have to be able to prove, and the exception register becomes self-maintaining because the owners are the ones who know which exception is whose. One field note that has repeated across every one of these assessments: the exception that broke the model was always installed by a person with a legitimate operational problem and no other path, and it survived because no system ever asked "which exception is this?" -- an exception register with owners and expiry dates is worth more than another firewall.

The takeaway I will put my name on: in a mobile core, segmentation is only real where it is unreachable from the interconnect, provable from inside, and re-proven every month -- a zone diagram is a map of intentions, and intentions have never stopped a routing probe.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.

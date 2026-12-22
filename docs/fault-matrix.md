# The fault matrix

What each receiver does with each crafted message of `PIM::Fault`'s
catalog (`docs/fault.md`), against what the RFC expects. It is step 7b
of routescope's `docs/design/pim-sm.md`. FRR's column is step 10, last,
and may be deferred. As ldp4r's and bfd4r's `docs/fault-matrix.md`.

**Generated** from `docs/fault-matrix.json`, which each column's test
writes. Do not edit either by hand; run a column again, as root:

```sh
sudo env "PATH=$PATH" PIM4R_MATRIX_DOC=1 bundle exec ruby -I. test/matrix/fault_matrix_test.rb
```

- pim4rd: `test/matrix/fault_matrix_test.rb`, 2026-12-16, Linux 7.0.0-43-generic, pim4r 0.1.0, Ruby 3.3.8.
- FRR pimd: `test/matrix/fault_matrix_frr_test.rb`, 2026-12-21, Linux 7.0.0-48-generic, quay.io/frrouting/frr:10.7.1 quay.io/frrouting/frr@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2, FRRouting 10.7.1_git; pim4r 0.1.0, Ruby 3.3.8.

pim4r-sim (`docs/sim.md`) and the receiver run in two network
namespaces joined by a veth pair. The receiver is 10.1.0.1 and the
sim 10.1.0.9. For each entry the receiver starts afresh, from a file
that makes it what the entry names (`docs/fault.md`): RP(G) for
every group, with 232/8 as its SSM range, unless the entry says
otherwise. 10.99.0.8 is on the receiver's loopback, but not in its
file, so the kernel delivers what goes there. Then:

- The sim starts a neighbor. For a Hello, and for `not_a_neighbor`, it
  sends no Hello of its own, so the receiver has no Hello state from
  it: a Hello it accepts makes the sim its neighbor.
- The sim sends the entry, as `POST /api/fault`, to where it goes.
- For `crp_no_prefix`, the receiver is also a candidate BSR, elected
  before the entry goes.

A cell says which findings the receiver reported (its `finding`
events), and whether it discarded the message. Then whether its state
changed: its neighbors, its routes (`show.mroutes`, without timers),
its RP mappings and, as a BSR, its C-RP set, read before the entry
and 1.5 s after. Then whether the sim received a Register-Stop.
`register_not_for_me` is dropped "silently" (7761 4.4.2): no finding,
no Register-Stop.

A second test holds the measure: each kind of message, sent valid,
changes what a cell reads. A Hello makes a neighbor, a Join(*,G) makes
(*,G) state, a Register gets a Register-Stop, also when sent to
10.99.0.8 once that address is in the receiver's file, and a C-RP-Adv
joins a BSR's C-RP set.

FRR's column is measured the same way, with FRR's pimd as the
receiver at 10.1.0.1 and its PIM on veth0 made again for each entry.
FRR reports no findings, so its cell names the counters of
`show ip pim interface traffic` that moved (FRR counts a C-RP-Adv in
`bsmRx`), "nothing counted" where FRR dropped the message, its state from
`show ip pim neighbor`, `upstream`, `join`, `rp-info` and `bsr rp-info`,
and whether the sim received a Register-Stop. 10.99.0.8 is a local
route in FRR's namespace, not an address of an interface, so the
kernel delivers to it and FRR does not take it as its own, as
pim4rd's column has it. FRR's cell is judged as pim4rd's is, by the
catalog's action, with "nothing counted" for discarded; an outcome
the RFC allows, or leaves to the receiver, that is not pim4rd's says
"not pim4rd's outcome". FRR's column records, and holds nothing.

A cell in bold differs from what the RFC expects. "record" means the
RFC does not say what a receiver does: the matrix records it.

| Case | What | RFC expects | pim4rd | FRR pimd |
| --- | --- | --- | --- | --- |
| `bad_checksum` | a Hello whose checksum is 0x1234 | discard (7761 4.9) | bad_checksum, discarded; state unchanged | nothing counted; state unchanged |
| `register_checksum_whole` | a Register whose checksum covers the whole message, not the header alone | accept (7761 4.9.3) | register_checksum_whole; state unchanged; Register-Stop sent | counted registerRx, registerStopTx; state changed; Register-Stop sent; not pim4rd's outcome |
| `bad_version` | a Hello of PIM version 1 | discard (7761 4.9) | bad_version, discarded; state unchanged | nothing counted; state unchanged |
| `unknown_type` | message type 6, PIM-DM's Graft | discard (7761 4.9) | unknown_type, discarded; state unchanged | nothing counted; state unchanged |
| `wrong_destination` | a Hello to the receiver's own address | discard (7761 4.9) | wrong_destination, discarded; state unchanged | nothing counted; state unchanged |
| `bad_length` | an Assert of one octet | record (7761 4.9, 4.9.2, 4.9.5) | bad_length, discarded; state unchanged | nothing counted; state unchanged |
| `option_overrun` | a Hello whose Holdtime option says 9 octets, with 2 there | record (7761 4.9, 4.9.2, 4.9.5) | bad_length; state changed | counted helloRx; state unchanged; not pim4rd's outcome |
| `not_a_neighbor` | a Join/Prune from a router with no Hello state | discard (7761 4.3.1, 4.6; RFC 5059 3.1.3) | not_a_neighbor, discarded; state unchanged | nothing counted; state unchanged |
| `rp_mismatch` | a Join(*,G) toward an RP that is not RP(G) | ignore the entry (7761 4.5.1) | rp_mismatch; state unchanged | counted joinRx; state unchanged |
| `register_not_for_me` | a Register to an address that is not the receiver's | discard, no Register-Stop (7761 4.4.2) | no finding; state unchanged | nothing counted; state unchanged |
| `register_not_rp` | a Register to the receiver, which is not RP(G) | a Register-Stop (7761 4.4.2) | register_not_rp; state unchanged; Register-Stop sent | counted registerRx, registerStopTx; state unchanged; Register-Stop sent |
| `ssm_shared_tree` | a Join(*,G) for an SSM group | ignore the entry (7761 4.8.1) | ssm_shared_tree; state unchanged | counted joinRx; state unchanged |
| `ssm_register` | a Register of a packet to an SSM group | a Register-Stop (7761 4.8.1) | ssm_register; state unchanged; Register-Stop sent | counted registerRx, registerStopTx; state changed; Register-Stop sent; not pim4rd's outcome |
| `too_many_prunes` | a Join/Prune whose Number of Pruned Sources is 5, with 1 there | use what is there (7761 4.9.5) | too_many_prunes; state unchanged | **nothing counted; state unchanged; not the outcome expected** |
| `deprecated_option` | a Hello with option 18 | ignore it, use the message (7761 4.9.2) | deprecated_option; state changed | counted helloRx; state changed |
| `border_bit` | a Register with the Border bit | ignore it, use the message (7761 4.9.3) | border_bit; state unchanged; Register-Stop sent | counted registerRx, registerStopTx; state changed; Register-Stop sent; not pim4rd's outcome |
| `bad_source_mask` | a Join(S,G) with a source mask of 24 | discard (7761 4.9.1) | bad_source_mask, discarded; state unchanged | nothing counted; state unchanged |
| `wildcard_without_rpt` | a Join with the WC bit and not the RPT bit | record (7761 4.9.1) | wildcard_without_rpt; state unchanged | counted joinRx; state unchanged |
| `mixed_families` | a Join/Prune to an IPv4 neighbor for an IPv6 group and source | ignore the entry (7761 4.9.5) | mixed_families; state unchanged | **nothing counted; state unchanged; not the outcome expected** |
| `undefined_combination` | a Join(*,G) and a Prune(*,G) for one group | record (7761 4.9.5.1) | undefined_combination; state unchanged | counted joinRx, pruneRx; state unchanged |
| `null_register_checksum` | a Null-Register whose header's checksum is wrong | discard (7761 4.9.3) | null_register_checksum, discarded; state unchanged | **counted registerRx, registerStopTx; state changed; Register-Stop sent; not the outcome expected** |
| `crp_no_prefix` | a C-RP-Adv with Prefix Count 0 | record (5059 4.2) | crp_no_prefix; state changed | counted bsmRx; state unchanged; not pim4rd's outcome |

Differs from the RFC: FRR pimd on `too_many_prunes`, FRR pimd on `mixed_families`, FRR pimd on `null_register_checksum`.

## A valid Join beside an entry FRR drops

Each entry whose action keeps the rest of the message, sent with a valid
Join(*,239.2.2.2) in the same Join/Prune, after the bad group and before
it; whether FRR's pimd made the Join's state.

- `too_many_prunes`: after it, **lost**; before it, kept.
- `mixed_families`: after it, **lost**; before it, kept.

## What FRR logged of PIM's catalog

FRR's pimd, at informational, for each entry that it logged:

- `unknown_type`: "pim_parse_addr_ucast_prefix: unicast address encoding overflow: left=0 needed=3"; "pim_graft_recv: pim_parse_addr_ucast() failure: from 10.1.0.9 on veth0".
- `wrong_destination`: "pim_pim_packet: Ignoring Pkt. Unexpected IP destination 10.1.0.1 for HELLO (Expected: all_pim_routers_addr) from 10.1.0.9"; "pim_pim_packet: Ignoring Pkt. Unexpected IP destination 10.1.0.1 for HELLO (Expected: all_pim_routers_addr) from 10.1.0.9".
- `bad_length`: "pim_parse_addr_group: group address encoding overflow: left=1 needed=4"; "pim_assert_recv: pim_parse_addr_group() failure: from 10.1.0.9 on veth0".
- `rp_mismatch`: "recv_join: Specified RP(10.99.0.8) in join is different than our configured RP(10.1.0.1)".
- `ssm_shared_tree`: "recv_join: Specified Group(232.1.1.1) in join is now in SSM, not allowed to create PIM state".
- `too_many_prunes`: "pim_joinprune_recv: short prune buffer for source list: size=1 minimum=5 from 10.1.0.9 on veth0".
- `deprecated_option`: "PIM NEIGHBOR UP: neighbor 10.1.0.9 on interface veth0".
- `bad_source_mask`: "pim_parse_addr_source: IP bad source address mask: 24".
- `mixed_families`: "pim_parse_addr_group: unknown group address encoding family=2 mask_len=128 from".

## IGMP

What pim4rd, as an IGMP router, does with each crafted message of
`IGMP::Fault`'s catalog (`docs/igmp.md`, "The fault catalog"),
against what the RFCs expect. It is step 4c of routescope's
`docs/design/igmp.md`. FRR's column is its step 7, last, and may be
deferred. Run it again, as root:

```sh
sudo env "PATH=$PATH" PIM4R_MATRIX_DOC=1 bundle exec ruby -I. test/matrix/igmp_fault_matrix_test.rb
```

- pim4rd: `test/matrix/igmp_fault_matrix_test.rb`, 2026-12-20, Linux 7.0.0-48-generic, pim4r 0.1.0, Ruby 3.3.8.
- FRR pimd: `test/matrix/igmp_fault_matrix_frr_test.rb`, 2026-12-21, Linux 7.0.0-48-generic, quay.io/frrouting/frr:10.7.1 quay.io/frrouting/frr@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2, FRRouting 10.7.1_git; pim4r 0.1.0, Ruby 3.3.8.

pim4r-sim (`docs/sim.md`) and pim4rd run in two network namespaces
joined by a veth pair. pim4rd is 10.1.0.20, with IGMP on that
interface at the version the entry names, v3 unless it says, a
robustness of 3, a Query Interval of 60 s, so a field taken from the
default shows, and a Last Member Query Interval of 5 s, so a lowered
timer is still there when it is read. The sim is 10.1.0.9, lower, so
its General Query elects it querier. For each entry pim4rd starts
afresh. Then:

- For `query_source_count`, the sim first sends a v3 Report, ALLOW
  {10.9.9.9, 10.9.9.10} for 239.1.1.1, so the Query has sources to
  lower.
- The sim sends the entry from 10.1.0.9, as `POST /api/igmp/fault`,
  to where it goes: whole, its IP header as the catalog builds it.

A cell says which findings pim4rd counted (`show.igmp_stats`), and
whether it dropped the message. Then whether its state changed: its
groups (`show.igmp_groups`: each group, its mode and compatibility,
its sources, and whether a timer was lowered to the Last Member
Query Time) and its querier (`show.igmp_interfaces`: the querier,
version, robustness and Query Interval), read before the entry and
1.5 s after. When the querier or its timers changed, the cell
names them: a router takes the QRV of any v3 Query, and the QQI
while it is not the querier (RFC 9776 4.1.6, 4.1.7).
Then whether pim4rd warned of a Query of another version (its
`older_query` event, RFC 9776 7.3.1).

The test also holds pim4rd's groups and querier after each entry to
the state the RFCs lead to, its table `EXPECT`: the record an entry
should ignore not installed, the default a 0 should bring, the
source a Query should lower. A cell that differs says "not the state
expected", and the test fails.

A second test holds the measure: a v3 Report makes a group, a v3
General Query from the sim makes it querier with its QRV and QQI, a
Group-and-Source-Specific Query lowers its source, and none of them
is a finding, a drop or a warning.

FRR's column runs the same lab and the same messages, FRR's pimd
at 10.1.0.20, with `ip igmp` at the version the entry names,
`robustness 3`, `query-interval 60`, and a Last Member Query
Interval of 5 s, three Queries. For each entry its IGMP is turned
off and on again, and the test waits until it is the querier with
no group and its counters are still. FRR's pimd names no finding
and counts no drop: its cell says which counters of `show ip igmp
statistics` moved, one per kind of message it read, then whether
its groups (`show ip igmp groups` and `sources`) or its querier
(`show ip igmp interface`) changed, read as pimd's are, and whether
its log named a version. A cell whose state is not the one the RFCs
lead to says "not the state expected", in bold; an entry the RFC
leaves to the receiver says "not pim4rd's state" when FRR chose
otherwise, as does one the RFC lets a receiver discard
(`no_router_alert` and `off_subnet_source`, RFC 9776 9.2), when FRR
discarded it. FRR's column records, and holds nothing (amendment
1's stage 4).

The two host entries are not a router's: pim4r-sim's hosts take
them (`docs/sim.md`). A cell in bold differs from what the RFC
expects. "record" means the RFC does not say what a receiver does:
the matrix records it.

| Case | What | RFC expects | pim4rd | FRR pimd |
| --- | --- | --- | --- | --- |
| `bad_checksum` | a v3 Report whose checksum is 0x1234 | discard (9776 4.1.2, 4.2.2; RFC 2236 2.3) | bad_checksum, dropped; state unchanged | nothing counted; state unchanged |
| `unknown_type` | a message of type 0x30, which IGMP does not define | ignore the message (9776 4) | unknown_type, dropped; state unchanged | nothing counted; state unchanged |
| `bad_query_length` | a Query of 10 octets, which no version has | ignore the message (9776 7.1) | bad_query_length, dropped; state unchanged | nothing counted; state unchanged |
| `truncated` | a v3 Report of 6 octets, cut before its Number of Group Records | discard (9776 4.1, 4.2; RFC 2236 2) | truncated, dropped; state unchanged | nothing counted; state unchanged |
| `query_source_count` | a v3 Query whose Number of Sources is 5, with 1 there | record (9776 4.1.8, 4.2.4) | bad_length; state changed; querier 10.1.0.20 v3 rv 2 qi 60 | counted queryV3; state changed; querier 10.1.0.9 v3 rv 2 qi 125; not pim4rd's state |
| `report_record_count` | a v3 Report whose Number of Group Records is 3, with 1 there | record (9776 4.1.8, 4.2.4) | bad_length; state changed | counted reportV3; state unchanged; not pim4rd's state |
| `additional_data` | a v2 Report with 4 octets after its fields | ignore the extra octets, use the rest (9776 4.1.10, 4.2.12; RFC 2236 2.5) | additional_data; state changed | counted reportV2; state changed |
| `unknown_record_type` | a v3 Report with a record of type 9 | ignore the record (9776 4.2.13) | unknown_record_type; state changed | counted reportV3; state changed |
| `aux_data` | a v3 Report whose record has 4 octets of auxiliary data | ignore the extra octets, use the rest (9776 4.2.7, 4.2.11) | aux_data; state changed | counted reportV3; state changed |
| `no_router_alert` | a v3 Report without the Router Alert | accept (9776 9.2, 9.3) | no_router_alert; state changed | counted reportV3; state changed |
| `v1_report_without_router_alert` | a v1 Report without the Router Alert, as RFC 1112 hosts send | accept (9776 9.2) | no_router_alert; state changed | **counted reportV1; state changed; not the state expected** |
| `off_subnet_source` | a v3 Report from 10.99.0.8, on none of the receiver's subnets | accept (9776 9.2, 9.3) | off_subnet_source; state changed | nothing counted; state unchanged; not pim4rd's state |
| `zero_source` | a v3 Report from 0.0.0.0 | accept (9776 4.2.14, 9.2, 9.3) | zero_source; state changed | counted reportV3; state changed |
| `ssm_exclude` | a v3 Report's TO_EX for 232.1.1.1, in the SSM range | ignore the record (4604 3.1) | ssm_exclude; state unchanged | counted reportV3; state unchanged |
| `ssm_old_version` | a v2 Report for 232.1.1.1, in the SSM range | ignore the message (4604 3.5, 3.7) | ssm_old_version, dropped; state unchanged | counted reportV2; state unchanged |
| `old_querier` | a v2 General Query, to a router configured for v3 | a warning, its version kept (9776 7.3.1; RFC 4604 3.6) | old_querier; state changed; querier 10.1.0.9 v3 rv 3 qi 60; warned | **counted queryV2; state unchanged; warned; not the state expected** |
| `newer_querier` | a v3 General Query, to a router configured for v2 | a warning, its version kept (9776 7.3.1) | newer_querier; state changed; querier 10.1.0.9 v2 rv 3 qi 60; warned | **counted queryV3; state unchanged; warned; not the state expected** |
| `qrv_zero` | a v3 General Query with QRV 0 | the default for the field's 0 (9776 4.1.6) | qrv_zero; state changed; querier 10.1.0.9 v3 rv 3 qi 125 | counted queryV3; state changed; querier 10.1.0.9 v3 rv 3 qi 125 |
| `qqi_zero` | a v3 General Query with QQIC 0 | the default for the field's 0 (9776 4.1.7, 8.2) | qqi_zero; state changed; querier 10.1.0.9 v3 rv 2 qi 125 | **counted queryV3; state changed; querier 10.1.0.9 v3 rv 2 qi 60; not the state expected** |
| `general_query_not_all_systems` | a v3 General Query to 224.0.0.2, at a host | ignore the message (9776 9.1) | a host's | a host's |
| `query_without_router_alert` | a v3 General Query without the Router Alert, at a host | ignore the message (9776 9.1) | a host's | a host's |

Differs from the RFC: FRR pimd on `v1_report_without_router_alert`, FRR pimd on `old_querier`, FRR pimd on `newer_querier`, FRR pimd on `qqi_zero`.

### Where FRR's state is not pim4rd's

Each entry whose state in FRR is not the one pim4rd's column
expects: FRR's querier line and groups, each group its address,
mode, compatibility, whether its timer was lowered, and its
sources with theirs; then what pim4rd's column expects.

- `query_source_count`: FRR 10.1.0.9 v3 rv 2 qi 125, [["239.1.1.1", "include", 3, false, [["10.9.9.10", false], ["10.9.9.9", false]]]]; pim4rd 10.1.0.20 v3 rv 2 qi 60, [["239.1.1.1", "include", 3, false, [["10.9.9.9", true], ["10.9.9.10", false]]]].
- `report_record_count`: FRR 10.1.0.20 v3 rv 3 qi 60, []; pim4rd 10.1.0.20 v3 rv 3 qi 60, [["239.1.1.1", "exclude", 3, false, []]].
- `v1_report_without_router_alert`: FRR 10.1.0.20 v3 rv 3 qi 60, [["239.1.1.1", "include", 3, false, []]]; pim4rd 10.1.0.20 v3 rv 3 qi 60, [["239.1.1.1", "exclude", 1, false, []]].
- `off_subnet_source`: FRR 10.1.0.20 v3 rv 3 qi 60, []; pim4rd 10.1.0.20 v3 rv 3 qi 60, [["239.1.1.1", "exclude", 3, false, []]].
- `old_querier`: FRR 10.1.0.20 v3 rv 3 qi 60, []; pim4rd 10.1.0.9 v3 rv 3 qi 60, [].
- `newer_querier`: FRR 10.1.0.20 v2 rv 3 qi 60, []; pim4rd 10.1.0.9 v2 rv 3 qi 60, [].
- `qqi_zero`: FRR 10.1.0.9 v3 rv 2 qi 60, []; pim4rd 10.1.0.9 v3 rv 2 qi 125, [].

### What FRR logged

FRR's pimd, at informational, for each entry that it logged:

- `bad_checksum`: "Invalid checksum received 1234, calculated e9fb"; "Recv IGMPv3 report from 10.1.0.9 on veth0 with invalid checksum".
- `unknown_type`: "IGMP message size=4 shorter than minimum=8".
- `bad_query_length`: "Unknown IGMP query version".
- `truncated`: "IGMP message size=6 shorter than minimum=8".
- `query_source_count`: "IGMP query v3 from 10.1.0.9 on veth0 truncated source list: sources=5 max=1 len=16".
- `report_record_count`: "Recv IGMP report v3 from 10.1.0.9 on veth0: too many group records: groups=3 max=1 len=16".
- `unknown_record_type`: "Recv IGMP report v3 from 10.1.0.9 on veth0: unknown record type: type=9".
- `old_querier`: "Recv IGMP query v2 from 10.1.0.9 on veth0 but we are using v3, please configure all PIM routers on this subnet to use the same IGMP version".
- `newer_querier`: "Recv IGMP query v3 from 10.1.0.9 on veth0 but we are using v2, please configure all PIM routers on this subnet to use the same IGMP version".

### FRR's pimd against the behaviours

`test/matrix/igmp_behaviour_frr_test.rb`, 2026-12-21, Linux 7.0.0-48-generic, quay.io/frrouting/frr:10.7.1 quay.io/frrouting/frr@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2, FRRouting 10.7.1_git; pim4r 0.1.0, Ruby 3.3.8.

pim4r-sim runs each of `IGMP::Behaviour`'s scripts (`docs/igmp.md`,
"Behaviours") against FRR's pimd alone on a LAN, a /16 so a
crowd's hosts are on its subnet: FRR at 10.1.0.20, two hosts from
10.1.0.30, a router script at 10.1.0.2, a crowd's hosts from
10.1.1.0. FRR's timers are short, so a run takes minutes: a Query
Interval of 10 s, a robustness of 2, a Max Response Time of 5 s,
so RFC 9776 gives a Group Membership Interval of 30 s (8.4), an
Older Host Present Interval of 25 s (8.13), and a Last Member Query
Time of 2 s. Each interval FRR shows is checked against the RFC's,
computed from the timers FRR shows beside it. Before each script
FRR's IGMP is made again and the sim's IGMP stopped. "We expect" is
what the script expects of a router with the RFC's default timers;
the cell is what FRR did, with FRR's own timers beside it, read
from `show ip igmp interface`. A cell in bold differs from what the
RFC expects. The test records, and holds nothing.

| Script | It | We expect | FRR pimd |
| --- | --- | --- | --- |
| `silent_leave` | a host goes without a Leave | the group times out after the Group Membership Interval, 270 s (9776 8.4) | group gone 25.1 s after the hosts forgot it; **FRR's Group Membership Interval 25.0 s, not RFC 9776 8.4's 30.0 s** |
| `old_host` | a host speaks v2 | the group goes to v2 mode, and back to v3 260 s after the last v2 Report (9776 7.3.2, 8.13) | v2 mode while the hosts spoke v2; **still v2 55.5 s after they spoke v3, the hosts' 12 v3 Reports sent**; FRR's Older Host Present Interval 25.0 s |
| `ssm_v2` | a v2 Report for an SSM group, as Linux sends | ignored (4604 3.5) | ignored: no 232.1.1.1 group, the v2 Report read |
| `lower_querier` | a router with a lower address queries | it becomes querier; we stop querying until 255 s without its Queries (9776 6.6.2) | 10.1.0.2 querier after 0.1 s, its QQI of 125 s taken; **FRR querier again 22.7 s after the script stopped**; while 10.1.0.2 was querier, FRR's Other Querier Present Interval 252.5 s |
| `old_querier` | a querier speaks v2 while we are configured for v3 | a rate-limited warning, our version stays 3; from a lower address it is querier, and we query v3 again once its Other Querier Present timer runs out (9776 7.3.1, 6.6.2) | **FRR stays querier, v3**; 1 v2 Queries read, 1 warnings |
| `query_storm` | many Group-and-Source Specific Queries with long source lists | with S clear, every router lowers the listed sources' timers to the Last Member Query Time and the sources go unless a host reports them; with S set, no timer changes (9776 4.1.5, 6.6.1, 9.1) | 10.9.9.9 lowered to 1 s, 10.9.9.10 at least 245 s; sources kept 10.9.9.10, 10.9.9.9, the hosts answering; querier 10.1.0.2; FRR's LMQT 2.0 s |
| `slow_querier` | a lower router queries with a QQIC of 60 s and a QRV of 3 | we adopt both: a Group Membership Interval of 200 s, an Other Querier Present Interval of 185 s (9776 4.1.6, 4.1.7, 8.4, 8.5) | 10.1.0.2 querier; FRR's robustness 3, Query Interval 60 s, Query Response Interval 5.0 s; **FRR's Group Membership Interval 185.0 s, not RFC 9776 8.4's 190.0 s**; FRR's Other Querier Present Interval 182.5 s; LMQT 2.0 s |
| `old_v1_host` | a host speaks v1 | the group goes to v1 mode and ignores Leaves until 260 s after the last v1 Report (9776 7.3.2, Table 12) | **v3 mode, include, 0 sources, while the hosts spoke v1** |
| `churn` | hosts join and leave many groups fast | every change reaches PIM, and state is the same as a slow run (9776 6.4) | 100 changes; FRR's groups the hosts' 9 |
| `crowd` | many hosts, each answering every Query | the group table holds; the time to answer is recorded (9776 5.2, 8.14.3) | 239.2.2.2 learned 0.1 s after the start; in one Query Interval of 10 s the hosts sent 782 v3 Reports, f 3 IGMP messages but FRR's General Queries, and FRR counted 762 v3 Reports; the group held |

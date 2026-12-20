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
- FRR pimd: not run; step 10.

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

A cell in bold differs from what the RFC expects. "record" means the
RFC does not say what a receiver does: the matrix records it.

| Case | What | RFC expects | pim4rd | FRR pimd |
| --- | --- | --- | --- | --- |
| `bad_checksum` | a Hello whose checksum is 0x1234 | discard (7761 4.9) | bad_checksum, discarded; state unchanged | not measured |
| `register_checksum_whole` | a Register whose checksum covers the whole message, not the header alone | accept (7761 4.9.3) | register_checksum_whole; state unchanged; Register-Stop sent | not measured |
| `bad_version` | a Hello of PIM version 1 | discard (7761 4.9) | bad_version, discarded; state unchanged | not measured |
| `unknown_type` | message type 6, PIM-DM's Graft | discard (7761 4.9) | unknown_type, discarded; state unchanged | not measured |
| `wrong_destination` | a Hello to the receiver's own address | discard (7761 4.9) | wrong_destination, discarded; state unchanged | not measured |
| `bad_length` | an Assert of one octet | record (7761 4.9, 4.9.2, 4.9.5) | bad_length, discarded; state unchanged | not measured |
| `option_overrun` | a Hello whose Holdtime option says 9 octets, with 2 there | record (7761 4.9, 4.9.2, 4.9.5) | bad_length; state changed | not measured |
| `not_a_neighbor` | a Join/Prune from a router with no Hello state | discard (7761 4.3.1, 4.6; RFC 5059 3.1.3) | not_a_neighbor, discarded; state unchanged | not measured |
| `rp_mismatch` | a Join(*,G) toward an RP that is not RP(G) | ignore the entry (7761 4.5.1) | rp_mismatch; state unchanged | not measured |
| `register_not_for_me` | a Register to an address that is not the receiver's | discard, no Register-Stop (7761 4.4.2) | no finding; state unchanged | not measured |
| `register_not_rp` | a Register to the receiver, which is not RP(G) | a Register-Stop (7761 4.4.2) | register_not_rp; state unchanged; Register-Stop sent | not measured |
| `ssm_shared_tree` | a Join(*,G) for an SSM group | ignore the entry (7761 4.8.1) | ssm_shared_tree; state unchanged | not measured |
| `ssm_register` | a Register of a packet to an SSM group | a Register-Stop (7761 4.8.1) | ssm_register; state unchanged; Register-Stop sent | not measured |
| `too_many_prunes` | a Join/Prune whose Number of Pruned Sources is 5, with 1 there | use what is there (7761 4.9.5) | too_many_prunes; state unchanged | not measured |
| `deprecated_option` | a Hello with option 18 | ignore it, use the message (7761 4.9.2) | deprecated_option; state changed | not measured |
| `border_bit` | a Register with the Border bit | ignore it, use the message (7761 4.9.3) | border_bit; state unchanged; Register-Stop sent | not measured |
| `bad_source_mask` | a Join(S,G) with a source mask of 24 | discard (7761 4.9.1) | bad_source_mask, discarded; state unchanged | not measured |
| `wildcard_without_rpt` | a Join with the WC bit and not the RPT bit | record (7761 4.9.1) | wildcard_without_rpt; state unchanged | not measured |
| `mixed_families` | a Join/Prune to an IPv4 neighbor for an IPv6 group and source | ignore the entry (7761 4.9.5) | mixed_families; state unchanged | not measured |
| `undefined_combination` | a Join(*,G) and a Prune(*,G) for one group | record (7761 4.9.5.1) | undefined_combination; state unchanged | not measured |
| `null_register_checksum` | a Null-Register whose header's checksum is wrong | discard (7761 4.9.3) | null_register_checksum, discarded; state unchanged | not measured |
| `crp_no_prefix` | a C-RP-Adv with Prefix Count 0 | record (5059 4.2) | crp_no_prefix; state changed | not measured |

Every receiver run does what the RFC expects in every case it was given.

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
- FRR pimd: not run; step 7.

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

The two host entries are not a router's: pim4r-sim's hosts take
them (`docs/sim.md`). A cell in bold differs from what the RFC
expects. "record" means the RFC does not say what a receiver does:
the matrix records it.

| Case | What | RFC expects | pim4rd | FRR pimd |
| --- | --- | --- | --- | --- |
| `bad_checksum` | a v3 Report whose checksum is 0x1234 | discard (9776 4.1.2, 4.2.2; RFC 2236 2.3) | bad_checksum, dropped; state unchanged | not measured |
| `unknown_type` | a message of type 0x30, which IGMP does not define | ignore the message (9776 4) | unknown_type, dropped; state unchanged | not measured |
| `bad_query_length` | a Query of 10 octets, which no version has | ignore the message (9776 7.1) | bad_query_length, dropped; state unchanged | not measured |
| `truncated` | a v3 Report of 6 octets, cut before its Number of Group Records | discard (9776 4.1, 4.2; RFC 2236 2) | truncated, dropped; state unchanged | not measured |
| `query_source_count` | a v3 Query whose Number of Sources is 5, with 1 there | record (9776 4.1.8, 4.2.4) | bad_length; state changed; querier 10.1.0.20 v3 rv 2 qi 60 | not measured |
| `report_record_count` | a v3 Report whose Number of Group Records is 3, with 1 there | record (9776 4.1.8, 4.2.4) | bad_length; state changed | not measured |
| `additional_data` | a v2 Report with 4 octets after its fields | ignore the extra octets, use the rest (9776 4.1.10, 4.2.12; RFC 2236 2.5) | additional_data; state changed | not measured |
| `unknown_record_type` | a v3 Report with a record of type 9 | ignore the record (9776 4.2.13) | unknown_record_type; state changed | not measured |
| `aux_data` | a v3 Report whose record has 4 octets of auxiliary data | ignore the extra octets, use the rest (9776 4.2.7, 4.2.11) | aux_data; state changed | not measured |
| `no_router_alert` | a v3 Report without the Router Alert | accept (9776 9.2, 9.3) | no_router_alert; state changed | not measured |
| `v1_report_without_router_alert` | a v1 Report without the Router Alert, as RFC 1112 hosts send | accept (9776 9.2) | no_router_alert; state changed | not measured |
| `off_subnet_source` | a v3 Report from 10.99.0.8, on none of the receiver's subnets | accept (9776 9.2, 9.3) | off_subnet_source; state changed | not measured |
| `zero_source` | a v3 Report from 0.0.0.0 | accept (9776 4.2.14, 9.2, 9.3) | zero_source; state changed | not measured |
| `ssm_exclude` | a v3 Report's TO_EX for 232.1.1.1, in the SSM range | ignore the record (4604 3.1) | ssm_exclude; state unchanged | not measured |
| `ssm_old_version` | a v2 Report for 232.1.1.1, in the SSM range | ignore the message (4604 3.5, 3.7) | ssm_old_version, dropped; state unchanged | not measured |
| `old_querier` | a v2 General Query, to a router configured for v3 | a warning, its version kept (9776 7.3.1; RFC 4604 3.6) | old_querier; state changed; querier 10.1.0.9 v3 rv 3 qi 60; warned | not measured |
| `newer_querier` | a v3 General Query, to a router configured for v2 | a warning, its version kept (9776 7.3.1) | newer_querier; state changed; querier 10.1.0.9 v2 rv 3 qi 60; warned | not measured |
| `qrv_zero` | a v3 General Query with QRV 0 | the default for the field's 0 (9776 4.1.6) | qrv_zero; state changed; querier 10.1.0.9 v3 rv 3 qi 125 | not measured |
| `qqi_zero` | a v3 General Query with QQIC 0 | the default for the field's 0 (9776 4.1.7, 8.2) | qqi_zero; state changed; querier 10.1.0.9 v3 rv 2 qi 125 | not measured |
| `general_query_not_all_systems` | a v3 General Query to 224.0.0.2, at a host | ignore the message (9776 9.1) | a host's | a host's |
| `query_without_router_alert` | a v3 General Query without the Router Alert, at a host | ignore the message (9776 9.1) | a host's | a host's |

Every receiver run does what the RFC expects in every case it was given.

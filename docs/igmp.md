# IGMP's state machines

`igmp/` holds IGMP's router side and host side, on a manual clock, as
step 2 of routescope's `docs/design/igmp.md`. They know nothing of PIM.
Like `PIM::Neighbors` and `PIM::Tree`, none has a socket, a thread or a
clock: each call is told the time, and answers with what to send and
what changed. `pim4rd` runs them from step 3.

| Class | File | What it is |
| --- | --- | --- |
| `IGMP::Timers` | `timers.rb` | RFC 9776 section 8: the values, configured, and the intervals made from them |
| `IGMP::Querier` | `querier.rb` | one interface's querier side: the election, the General Queries, the QRV and QQI adopted (6.6.2, 4.1.6, 4.1.7, 7.3.1) |
| `IGMP::Group` | `group.rb` | one group on one interface, a router's view: Tables 7 to 10, 6.5, 6.6.3, and the compatibility mode of 7.3.2 |
| `IGMP::Router` | `router.rb` | one interface's router side: a `Querier` and a `Group` per group with state |
| `IGMP::Host` | `host.rb` | one interface of a host: section 5, and 7.2's older modes with RFC 2236 |

`igmp.md` names three classes. `Router` is a fourth. It hands each
message to the `Querier` and the right `Group`, and answers RFC 7761
4.1.5's three predicates for the interface. It is what pim4rd will run
per interface.

```ruby
r = IGMP::Router.new(address: '10.0.0.1')
r.start(0.0)                  # => [QuerierChange(none -> 10.0.0.1), Send(General Query)]
r.receive(report, src: '10.0.0.9', now: 1.0)
r.include_all?('239.1.1.1')   # local_receiver_include(*,G,I)
r.include?('232.1.1.1', '10.9.9.9')
r.exclude?('239.1.1.1', '10.9.9.8')
r.tick(r.next_due)

h = IGMP::Host.new(address: '10.0.0.9', random: Random.new(1))
h.listen('239.1.1.1', :exclude, [], now: 0.0)   # => [Send(v3 Report [TO_EX 239.1.1.1 {}])]
```

Messages come checked. `Router` takes a message after `IGMP::Validation`
has passed it, and processes every known record of a v3 Report. pim4rd
gives it the records `Validation.records` keeps. `Group` applies RFC
4604's rules for the SSM range itself, so it is safe on its own.

What they answer:

| Action | From | Says |
| --- | --- | --- |
| `IGMP::Send` | all | a message and its destination, to send with TTL 1 and the Router Alert option |
| `Querier::QuerierChange` | `Querier` | the querier changed |
| `Querier::VersionWarning` | `Querier` | an older Query heard while configured for v3, or a v3 Query while configured for v2 (7.3.1) |
| `Querier::TimersChange` | `Querier` | the robustness or Query Interval in use changed |
| `Group::MembershipChange` | `Group` | Table 7's suggestion changed: the mode, the sources whose timers run, the sources excluded; `none` when the group has no state |
| `Group::CompatibilityChange` | `Group` | the Group Compatibility Mode changed (Table 12) |
| `Host::CompatibilityChange` | `Host` | the Host Compatibility Mode changed (Table 11) |

## Time

Timers are kept as the clock time they run out at. A source whose timer
is zero, in EXCLUDE mode, is kept with `nil`: it is the B set of 6.4.1,
the sources IGMP suggests not to forward. Before each call, what ran
out before it is run first, in order: queries due, source timers, the
Group Timer.

`Group` reads its intervals from its `Querier` at each call. So the
Group Membership Interval and LMQT follow the robustness and Query
Interval the `Querier` adopted (8.4, 8.10). LMQT is LMQI times LMQC; the
Query Interval has no part in it.

## Where the RFCs leave a choice

The owner decided these on the review of #36 (2026-12-19).

- **A Leave in v3 mode.** RFC 9776 7.3.2 translates a Leave in v2 mode
  to `TO_IN({})`, and says nothing of one in v3 mode. It is the same
  here, for a group with state: a quiet v2 host, its Reports suppressed
  by another's, leaves at once, and the querier asks before it prunes,
  so the others can answer. A Leave is ignored in the SSM range (RFC
  4604 3.7) and in v1 mode (7.3.2).
- **A router configured for v2.** It sends 8-octet Queries (7.3.1). Its
  groups read records as in v2 mode: `BLOCK` ignored, `TO_EX`'s sources
  ignored. It sends no Group-and-Source Specific Query, which has no
  8-octet form, and so does not lower the sources' timers either: they
  run out at the GMI. This is pim4r's own compatibility behaviour.
  It keeps its own robustness and Query Interval: a v3 Query it hears
  still elects by address and warns, but its QRV and QQI are not
  adopted, as an RFC 2236 router cannot read them (RFC 2236 2.5). The
  owner decided this on the review of #38, which found it.
- **Warnings.** 7.3.1 asks for its warnings to be rate-limited and gives
  no rate. One a minute per interface: a lasting mismatch is reported at
  every default Query Interval, and a burst of Queries is not.
- **Specific Queries that overlap** (6.6.3). Each "Send Q" goes at once
  for its own sources, and each source, and the group's own Query, keep
  their retransmissions LMQI apart from their own last: a new trigger
  100 ms after another does not spend the first source's retry 900 ms
  early. Retransmissions due at the same time go in one message, split
  by the S flag. A record that asks again for the group, a host's
  retransmitted `TO_IN({})`, sends nothing new while the Group Timer is
  still at LMQT, during the Q(G)s or after the last: the pending Q(G)
  keeps its time, and none starts that the expiry would cut short, so a
  host keeps its whole Max Response Time. Once a report has
  raised the Group Timer, a new `TO_IN({})` lowers it and starts the
  Queries again, as a source's do. 6.6.3.2's note, that the S-set Group-and-Source Query may be
  left out when a Q(G) goes at the same time, is not taken.
- **The querier.** Each lower router heard in a General Query has its
  own Other Querier Present timer. The querier is the lowest whose timer
  runs, so the next lower router takes over when the first goes quiet,
  and this one stays silent. When none is left, this router queries at
  once, with the Query Interval it adopted: 4.1.7 makes it its own.
- **Older Version Querier Present Interval** (8.12), a host's. This is
  Linux's, (RV x QI) + QRI: 260 s with the defaults, whatever the Max
  Response Time of the Query heard. RFC 9776's text, "[Robustness
  Variable] times [Query Interval] plus (10 times the Max Response Time
  in the last received Query Message)", gives 350 s in seconds; RFC 3376
  8.12 had one Query Response Interval there. No verified erratum
  changes 9776's. pim4r takes Linux's on purpose, so a lab of Linux
  hosts and ours agree on their mode. Linux 7.0's `igmp_heard_query`
  sets `mr_v2_seen` to `mr_qrv * mr_qi + mr_qri`, the host's own QRI,
  and two runs on ospflab agree (2026-12-19), a host hearing one v2
  General Query, then v3 ones:

  | v2 Query's Max Response Time | v3 Queries | Last v2 Report | First v3 Report |
  | --- | --- | --- | --- |
  | 10 s | every 10 s | 252.9 s | 266.7 s, answering the Query at 260.1 s |
  | 2 s | every 2 s, 0.5 s to answer | 258.4 s | 260.7 s |

  The second rules out the Query's own Max Response Time (252 s) and
  9776's text (270 s). On the same kernel `igmpv2_unsolicited_report_interval`
  is 10000 ms and `igmpv3_unsolicited_report_interval` 1000 ms.
  One difference stays: Linux's host adopts the QRV and QQI of the v3
  Queries it hears for RV and QI; ours keeps its own.
- **A host in v2 or v1 mode** sends its Report at once on a join, and
  Robustness - 1 more at random within RFC 2236's Unsolicited Report
  Interval, 10 s (8.10), Linux's `igmpv2_unsolicited_report_interval`;
  in v3 mode within 9776's, 1 s (8.11). It sends a Leave only when it
  reported last (RFC 2236 3). In v3 mode it is never suppressed by
  another host's Report, as an SSM-aware host must not be (7.2.2).
- **Report size** (4.2.17). A host's Reports are at most `max_octets`,
  the interface's to give, 1476 unless it does: an Ethernet MTU less an
  IP header with the Router Alert. Records go in as many Reports as they
  need. A record too big for one alone is split, each part in a Report
  of its own; an IS_EX or TO_EX is cut to the sources that fit, the
  first in address order, so the same ones go each time, as 4.2.17
  prefers.

Not done: a host's error log for an older Query in the SSM range (7.2.1,
a SHOULD), which comes with `pim4r-sim`'s hosts and their log in step 4;
a router as a v1 querier (the owner's answer 2).

## In pim4rd

Step 3. `pim/daemon/igmp.rb`, `PIM::Daemon::Igmp`, runs a `Router` on
each interface whose file says `igmp` (`docs/daemon.md`). `Core` holds
it, gives its Queries to `Kernel`, and gives each membership that
changes to `Tree`.

- **The socket.** The kernel gives a packet with the Router Alert,
  which every IGMP message of a Linux host has, only to the multicast
  routing socket (measured on Linux 7.0, 2026-12-19). So `Kernel` reads
  IGMP there, beside the upcalls: protocol 2 is IGMP, protocol 0 an
  upcall. `IP_PKTINFO` names the interface each packet came on. On each
  IGMP interface the socket joins 224.0.0.22 and 224.0.0.2, without
  which the v3 Reports and the Leaves do not come. A Query goes out from
  the same socket, its interface and source in `IP_PKTINFO`, with TTL 1,
  loopback off and the Router Alert (RFC 9776 4).
- **Its own packets.** The router's kernel reports its own groups,
  224.0.0.22 among them, and they come back on the socket. A packet
  from one of the router's addresses is dropped before it is read, as a
  looped PIM packet is.
- **Receiving.** The IP header gives the source, the destination and
  whether the Router Alert is among the options. `IGMP::Validation`
  checks the message under the interface's `policy`, with the
  interface's prefixes, which the server reads from the kernel, for
  `off_subnet_source` (RFC 9776 9.2); each finding is an event of kind
  `finding`, with `protocol: igmp`, and counted. The prefixes are read
  once, at start: an address added later is seen after a restart.
  `old_querier` and `newer_querier` are counted alone: the Querier warns
  of them at most once a minute (7.3.1), as its `older_query` event. A message
  the policy drops goes no further; a v3 Report keeps only the records
  the policy keeps.
- **Link-local groups.** A Report, Leave or record for 224.0.0.0/24 is
  left out and counted as `link_local`. That block is "not forwarded
  off link" (RFC 5771 4), and FRR's pimd leaves it out too. Linux
  reports those groups: a router's kernel reports 224.0.0.13 and
  224.0.0.22.
- **`max_groups`.** A Report for a new group past the limit is left
  out, an event and a count.
- **Into PIM.** A membership that changes replaces the group's local
  membership in `Tree` on that interface, with the file's static joins
  for the group: what either asks for. Each source of IGMP's INCLUDE
  set, or of a static join, is `local_receiver_include(S,G,I)`. IGMP's
  EXCLUDE mode, or a static join without a source, makes
  `local_receiver_include(*,G,I)`. A source of IGMP's EXCLUDE set is
  `local_receiver_exclude(S,G,I)` unless a static join asks for it, or
  a static (\*,G) join asks for every source. These are RFC 7761
  4.1.5's three predicates. `Tree` applies PIM's own rules: only the
  DR, or the Assert winner, forwards on a LAN.
- **The non-DR.** Every IGMP router keeps the membership, DR or not.
  "Normally only the DR cares about local membership", but an Assert
  winner takes over forwarding to local members (RFC 7761 4.1.5), and a
  new DR forwards at once.
- **Time.** `Core`'s `next_due` and `tick` include every `Router`.

`pim4r-cli` reads it with `show.igmp_interfaces`, `show.igmp_groups`
and `show.igmp_stats`, and `clear.igmp` drops a group's state, or an
interface's, and sends a General Query (`docs/daemon.md`).

### With Linux hosts and FRR

Measured on ospflab, Linux 7.0 and FRR 10.7.1, 2026-12-19:

| Case | What happened |
| --- | --- |
| pim4rd the lower address, FRR on the LAN | FRR names pim4rd querier and stops querying |
| FRR the lower address | pim4rd names FRR querier and adopts its Query Interval, 30 s |
| A v2 host leaves, pim4rd querier | FRR, not querier, drops the group 2.0 to 2.2 s after the Leave, from pim4rd's Group-Specific Queries |
| A v3 host's BLOCK, pim4rd querier | FRR drops the source 3.0 to 3.2 s after it, from pim4rd's Group-and-Source-Specific Queries |
| A v2 host leaves, FRR querier | pim4rd drops the group 2.0 s after the Leave, from FRR's Queries |
| A v3 host's BLOCK, FRR querier | pim4rd drops the source 2.0 s after it |
| FRR querier, pim4rd the DR | the receiver gets 40 of 40 packets through pim4rd, none twice; after it leaves, none |
| pim4rd querier, FRR the DR | 40 of 40 through FRR, none twice; after the leave, none |

A non-querier ignores a Leave (RFC 2236 3), so the two "drops" rows
show each side reading the other's specific Queries: without them the
group would stay for the non-querier's Group Membership Interval. With
`pim4rd`'s defaults that is 270 s, (2 x 125) + (2 x 10) (RFC 9776 8.4,
`IGMP::Timers#group_membership_interval`), computed, not measured.

FRR started after pim4rd missed pim4rd's first General Query and was
querier too, until the next, 31.25 s later (8.6's Startup Query
Interval). The tests start pim4rd once FRR's IGMP runs.

### FRR's behaviour

Routescope `docs/design/igmp.md`'s step 7, amendment 1's stage 4: FRR's
pimd as the IGMP router alone, against what pim4rd is held to. Two
tests, as root, write it into `docs/fault-matrix.md`'s IGMP section,
and record without holding FRR to anything:

- `test/matrix/igmp_fault_matrix_frr_test.rb`: FRR's column, each
  router entry of `IGMP::Fault`'s catalog sent whole to FRR. FRR names
  no finding, so a cell says which of its counters moved, its state,
  and its log at informational.
- `test/matrix/igmp_behaviour_frr_test.rb`: the ten behaviours, with
  FRR's timers short: a Query Interval of 10 s, a robustness of 2 and a
  Max Response Time of 5 s. Each interval FRR shows is checked against
  the one RFC 9776 computes from the timers FRR shows beside it.

FRR's counters count its own kernel's Reports too, for the groups
pimd joins. The column drops those with iptables; the behaviours cannot,
since the hosts must hear FRR's Group-Specific Queries, so they count
what FRR's namespace sends with a rule that drops nothing, and a cell
gives the totals apart. A behaviour whose message FRR did not count is
inconclusive, not a finding: `ssm_v2` with no more v2 Reports counted
than FRR's kernel sent, `old_querier` with no v2 Query. The job's summary shows only what its run measured: it takes
FRR's two sections out of `docs/fault-matrix.json` first, and a step
that fails or saves nothing is "not measured in this run".

Both run in CI's `frr-behaviour` job: Mondays, on demand, and on a
pull request that touches the catalog, the behaviours, the sim or the
lab. Measured on ospflab, FRR 10.7.1 from its image, 2026-12-21, the
same in three runs of the column and four of the behaviours, and on
GitHub's runner. Where FRR differs from what the RFCs lead to:

- A v1 Report makes an INCLUDE group with no source, in v3 mode, so
  no membership: FRR has no v1 compatibility mode (RFC 9776 7.3.2,
  Table 12), as `old_v1_host` shows too.
- A group in v2 mode stays there: 55 s after its hosts spoke v3 again,
  with 12 of their v3 Reports sent, against an Older Host Present
  Interval of 25 s (`old_host`).
- Its Group Membership Interval adds one Query Response Interval, not
  two, as RFC 9776 8.4 asks since it took in RFC 3376's Erratum 6725
  (9776's Appendix C): 25 s where the RFC gives 30 s with the
  behaviours' timers, 185 s for 190 s with a querier's robustness 3
  and Query Interval 60 s, and 260 s for 270 s with FRR's defaults
  (`silent_leave`, `slow_querier`). A group whose hosts went silent
  goes at FRR's 25 s.
- A General Query of the other version is not heard: FRR warns, as
  RFC 9776 7.3.1 asks, "Recv IGMP query v2 from 10.1.0.9 on veth0 but
  we are using v3", and stays querier, where 6.6.2 elects the lower
  address of any General Query (`old_querier`, `newer_querier`).
- A Query's QQIC of 0 leaves FRR's own Query Interval, 60 s, where RFC
  9776 4.1.7 takes the default, 125 s (`qqi_zero`).
- After a lower querier with a QQI of 125 s stops, FRR is querier
  again in 22.4 to 22.7 s, its own Other Querier Present Interval, while
  it shows 252.5 s, the interval from the QQI it took (RFC 9776 4.1.7,
  8.5; `lower_querier`).

Where the RFC leaves it to the receiver, FRR chose otherwise than
pim4rd: a Report or Query whose count runs past its end is ignored
whole, and a Report from an address on none of its subnets is dropped,
with nothing logged at informational, RFC 9776 9.2's first defence
(`off_subnet_source`). A Group-and-Source-Specific Query from a lower
address elects it, where 6.6.2 names a General Query, both in the
column and under `query_storm`; in the column it lowers no source,
under the storm FRR lowers the listed source to 1 s and keeps it as
the hosts answer.

Two things learned of FRR 10.7.1's configuration on the way:
`query-max-response-time` is in tenths of a second, though its help
says seconds (5 gave 500 ms); and a Query Interval not above the Max
Response Time in force is refused, so the Max Response Time goes
first.

## The fault catalog

`IGMP::Fault` (`igmp/fault.rb`) is IGMP's catalog of crafted messages,
built as `PIM::Fault` is (`docs/fault.md`): one entry for each
`Validation` finding, and the variants a finding has. It is the first
part of step 4.

Each entry is a packet from a peer to a receiver on one LAN, all of it
right but the one thing it is named for, so it makes one finding.

- **What the RFCs expect** is that finding's rule in
  `Validation::RULES`, or the variant the entry names: its action and
  its section. The catalog takes both from there.
- **The whole packet.** IGMP's faults are also in the IP header: the
  Router Alert, the source, the destination. So `Fault.packet` gives
  the IPv4 packet, TTL 1, with the Router Alert unless the entry leaves
  it out, for an injector that writes its own header.
- **The receiver** is a v3 router on the peer's /24, with 232/8 as its
  SSM range, unless an entry says otherwise. Two entries are for a
  host: a router makes no finding of them.
- **Where it goes**: a v3 Report to 224.0.0.22, a v1 or v2 Report to
  its group, a General Query to 224.0.0.1 and a specific one to its
  group (RFC 9776 4.1.12, 4.2.15; RFC 2236 9). An entry may name
  another.

```ruby
IGMP::Fault.build(:bad_checksum, peer: '10.1.0.9', receiver: '10.1.0.1')     # a Message
IGMP::Fault.packet(:bad_checksum, peer: '10.1.0.9', receiver: '10.1.0.1')    # the IPv4 packet
IGMP::Fault.context(:bad_checksum, peer: '10.1.0.9', receiver: '10.1.0.1')   # what Validation is told
```

| Entry | The packet | Finding | Action | RFC |
| --- | --- | --- | --- | --- |
| `bad_checksum` | a v3 Report whose checksum is 0x1234 | `bad_checksum` | discard | 9776 4.1.2, 4.2.2; RFC 2236 2.3 |
| `unknown_type` | a message of type 0x30, which IGMP does not define | `unknown_type` | ignore | 9776 4 |
| `bad_query_length` | a Query of 10 octets, which no version has | `bad_query_length` | ignore | 9776 7.1 |
| `truncated` | a v3 Report of 6 octets, cut before its Number of Group Records | `truncated` | discard | 9776 4.1, 4.2; RFC 2236 2 |
| `query_source_count` | a v3 Query whose Number of Sources is 5, with 1 there | `bad_length` | record | 9776 4.1.8, 4.2.4 |
| `report_record_count` | a v3 Report whose Number of Group Records is 3, with 1 there | `bad_length` | record | 9776 4.1.8, 4.2.4 |
| `additional_data` | a v2 Report with 4 octets after its fields | `additional_data` | ignore_data | 9776 4.1.10, 4.2.12; RFC 2236 2.5 |
| `unknown_record_type` | a v3 Report with a record of type 9 | `unknown_record_type` | ignore_record | 9776 4.2.13 |
| `aux_data` | a v3 Report whose record has 4 octets of auxiliary data | `aux_data` | ignore_data | 9776 4.2.7, 4.2.11 |
| `no_router_alert` | a v3 Report without the Router Alert | `no_router_alert` | accept (strict: discard) | 9776 9.2, 9.3 |
| `v1_report_without_router_alert` | a v1 Report without the Router Alert, as RFC 1112 hosts send | `no_router_alert` | accept | 9776 9.2 |
| `off_subnet_source` | a v3 Report from 10.99.0.8, on none of the receiver's subnets | `off_subnet_source` | accept (strict: discard) | 9776 9.2, 9.3 |
| `zero_source` | a v3 Report from 0.0.0.0 | `zero_source` | accept | 9776 4.2.14, 9.2, 9.3 |
| `ssm_exclude` | a v3 Report's TO_EX for 232.1.1.1, in the SSM range | `ssm_exclude` | ignore_record | 4604 3.1 |
| `ssm_old_version` | a v2 Report for 232.1.1.1, in the SSM range | `ssm_old_version` | ignore | 4604 3.5, 3.7 |
| `old_querier` | a v2 General Query, to a router configured for v3 | `old_querier` | warn | 9776 7.3.1; RFC 4604 3.6 |
| `newer_querier` | a v3 General Query, to a router configured for v2 | `newer_querier` | warn | 9776 7.3.1 |
| `qrv_zero` | a v3 General Query with QRV 0 | `qrv_zero` | default | 9776 4.1.6 |
| `qqi_zero` | a v3 General Query with QQIC 0 | `qqi_zero` | default | 9776 4.1.7, 8.2 |
| `general_query_not_all_systems` | a v3 General Query to 224.0.0.2, at a host | `general_query_not_all_systems` | ignore, at a host | 9776 9.1 |
| `query_without_router_alert` | a v3 General Query without the Router Alert, at a host | `no_router_alert` | ignore, at a host | 9776 9.1 |

`bad_length` has two entries, one for each count that can be wrong.
`no_router_alert` has three: a v3 Report, which `strict` drops; a v1
Report, accepted under every policy, since RFC 1112's hosts send no
Router Alert; and a Query at a host, which a host ignores (9.1).

What `pim4rd` does with each router entry, sent whole by `pim4r-sim`
over real sockets, is the IGMP section of `docs/fault-matrix.md`
(step 4c): every entry does what the RFCs expect.

## In pim4r-sim

`pim4r-sim` runs IGMP hosts, each an `IGMP::Host` with an address of
its own, and sends any IGMP packet or catalog entry whole, its IP
header included: `/api/igmp/hosts`, `join`, `send` and `fault`
(`docs/sim.md`, "IGMP"). It is step 4b; step 4c, the fault matrix
against `pim4rd`, sends each catalog entry with it. Step 4d runs the
behaviours below, `/api/igmp/behave`.

## Behaviours

`IGMP::Behaviour` (`igmp/behaviour.rb`) is what one packet cannot show:
hosts or routers that misbehave over time (routescope
`docs/design/igmp.md`'s table). A host script changes `IGMP::Host`s that
its runner goes on running; a router script is an `IGMP::Router` of its
own at its address, or a storm of Queries. Each answers what it does,
what the RFCs expect of the router under test, and the sections.

| Name | What it does | What the router under test does |
| --- | --- | --- |
| `silent_leave` | a host forgets a group without a word | the group goes one Group Membership Interval, 270 s, after its last Report (8.4) |
| `old_host` | hosts speak v2 | the group goes to v2 mode, and back to v3 260 s after the last v2 Report (7.3.2, 8.13) |
| `ssm_v2` | a v2 Report for an SSM group | ignored (RFC 4604 3.5) |
| `lower_querier` | a lower router queries | it is querier; ours sends no General Query until 255 s after its last, then one at once (6.6.2) |
| `old_querier` | a lower router queries in v2 | the same, with a version warning at most once a minute; ours stays v3, and queries v3 again (7.3.1) |
| `query_storm` | Group-and-Source-Specific Queries every period | with S clear, the listed sources fall to the Last Member Query Time and go unless reported; with S set, no timer changes (4.1.5, 6.6.1) |
| `slow_querier` | a lower router with a QRV of 3 and a QQI of 60 s | both adopted: a GMI of 200 s, an Other Querier Present Interval of 185 s, an LMQT of 3 s; a QQIC of 0 brings 125 s back (4.1.6, 4.1.7) |
| `old_v1_host` | hosts speak v1 | v1 mode, in which a Leave is ignored, until 260 s after the last v1 Report (Table 12) |
| `churn` | hosts join and leave many groups fast | every change reaches PIM; the state is a slow run's |
| `crowd` | up to 1000 hosts, each joined | the group table holds; each host answers within the Max Resp Time |

For them `IGMP::Host` gained two things. `version:` (3 by default) is
the newest IGMP the host speaks, and `speak(version, now:)` changes it:
its mode is the older of that and its queriers' (Table 11), so an RFC
2236 host stays in v2 whatever it hears. `forget(group)` drops a group
and what was pending for it, sending nothing.

## Tests

- `test/unit/igmp/group_test.rb`: each row of Tables 8, 9 and 10 is a
  test, with 6.5, Table 7's predicates and `igmp.md`'s mixed hosts,
  6.6.3's Queries, their S flag and each one's own retransmission time,
  Tables 12 to 14, and RFC 4604.
- `test/unit/igmp/querier_test.rb`: the startup Queries, the election
  from General Queries only, two lower routers, QRV 3 and QQI 60
  adopted (GMI 200 s, Other Querier Present 185 s, LMQT 3 s), zero
  values, a lower v2 querier, and the handoff between two lower routers
  while this one stays silent.
- `test/unit/igmp/router_test.rb`: what each message does, and specific
  Queries heard after a Query set QRV 3 and QQI 60, with S clear and set.
- `test/unit/igmp/host_test.rb`: Table 3's rows, 5.1's retransmission
  and merging, 5.2's five rules, Table 5, 3.2's example, 4.2.17's split
  and cut records, and the older modes: a v2 General Query moves the
  host for 260 s whatever its Max Response Time, a v2 Group Specific
  Query does not, and the 10 s window; a v2 and a v1 host, `speak` and
  `forget`.
- `test/unit/igmp/timers_test.rb`: section 8's formulas.
- `test/unit/igmp/behaviour_test.rb`: each script's members and what
  they send, and when each is done.
- `test/functional/igmp_behaviour_test.rb`: each behaviour against an
  `IGMP::Router` on a LAN in memory, the table's last column with
  RFC 9776's defaults, each time read either side of its bound. In
  `churn`, 60 changes 0.05 s or 20 s apart leave the same groups, which
  the router's membership news, replayed, also give. In `crowd`, 1000
  hosts answer one General Query within its 10 s.
- `test/functional/igmp_lan_test.rb`: two routers and two to five hosts
  on a LAN in memory, 40 seeds of random joins and leaves. Right after
  them, every source a host wants is suggested; once quiet, exactly
  those. Extra forwarding may last up to a GMI: an IS_EX that answers a
  Query gives a source no host has named before the GMI (Table 8's last
  row, Appendix A). The same again with losses below the robustness:
  of each retransmission train (a host's filter-mode change for a
  group, or each source of its ALLOW and BLOCK records; a router's
  Group Specific Queries for a group, or each source of its
  Group-and-Source Specific ones), one message in two is lost, but
  never two in a row. Both checks hold on 300 seeds, with 2317 messages
  lost; with two in a row allowed, the first fails on seed 2.
- `test/functional/igmp_receivers_test.rb`: IGMP's routers and hosts on
  `Net`, each membership change given to the router's `PIM::Tree` as
  `pim4rd` gives it (`Core.local_membership`), with data forwarded.
  Every packet sent during an assert election reaches the receiver LAN,
  copies allowed; once it is settled, each packet is followed one by
  one: once onto the LAN through the router expected, and once
  delivered, or never for a source nobody there wants.
  - A receiver LAN where IGMP's querier, PIM's DR and the assert winner
    are three routers: the winner forwards to the hosts as a
    non-querier, by its AssertWinner and IGMP's state (RFC 7761 4.1.6),
    and goes on once the downstream router's receiver leaves; the DR,
    the loser, forwards nothing. With a non-querier ignoring IGMP, the
    hosts lose their traffic there.
  - The same LAN with the DR as winner: it forwards for the hosts and
    for the downstream router, whose Joins move to it.
  - A LAN whose (*,G) and (S1,G) assert winners are two routers, the
    (S1,G) one winning on the SPT over the other's RP tree (4.6.3). A
    host in EXCLUDE mode wanting S1, excluding S2, S3 unlisted: S1 comes
    through the (S1,G) winner, S3 through the (*,G) winner, S2 through
    neither. Two hosts, INCLUDE {S1} and EXCLUDE {S1}: S1 comes through
    the (S1,G) winner, S2 and S3, which the second wants, through the
    (*,G) winner. With IGMP's exclusions dropped,
    S2 comes through the (*,G) winner and the test fails.
- `test/unit/daemon/core_igmp_test.rb`: IGMP in `Core` on a manual
  clock: the first General Query, a Report to a Join upstream, a BLOCK
  asked then pruned, EXCLUDE mode, its own packets, findings, the
  Router Alert under each policy, a Report from off the subnet, the
  version warnings once a minute, link-local groups, a static join
  that stays, static and IGMP interests together, `max_groups`,
  `clear.igmp` and the views.
- `test/unit/daemon/config_test.rb`: a time no Query can carry
  refused, at each version.
- `test/unit/daemon/server_test.rb`: what the kernel's reader reads
  before the Runner exists, kept and given to it in order.
- `test/interop/igmp_host_test.rb`, root: pim4rd and a Linux host in
  namespaces. A v3 host's INCLUDE and EXCLUDE, and a BLOCK asked then
  gone; the host answers pim4rd's General Query; v2 and v1 hosts; and
  a v2 querier moves the host to v2.
- `test/interop/igmp_wire_test.rb`, root and FRR: the querier election
  both ways, and each side reading the other's specific Queries.
- `test/interop/igmp_forwarding_test.rb`, root and FRR: the
  mixed-vendor forwarding test, with each router querier in turn and
  the other the DR.
- `test/unit/igmp/fault_test.rb`: the catalog against `Validation`.
  Each entry, as built and as read back from its packet, makes its one
  finding with its rule's action; every finding has an entry; each
  packet's IP header is checked; each router entry, given to pim4rd's
  `Core` under each policy, is counted once and leaves the state the
  test's table names: the groups, their modes and source timers, the
  querier and the timers adopted; and this document names every entry.
  `lenient` leaves the same state as `rfc`; `strict` differs only on
  `no_router_alert` and `off_subnet_source`, which it drops.
- `test/matrix/igmp_fault_matrix_test.rb`: each router entry sent whole
  by `pim4r-sim` to a fresh `pim4rd` in network namespaces, its cell
  held to the RFC and the groups and querier it leaves to the state the
  RFCs lead to, and a control that valid messages change what a cell
  reads and are no finding, drop or warning (`docs/fault-matrix.md`,
  "IGMP"). Root.
- `test/unit/docs/fault_matrix_test.rb`: the IGMP section has a row per
  entry, what the RFC expects as the catalog says, `pim4rd`'s column
  measured and agreeing, and is what `docs/fault-matrix.json` renders.

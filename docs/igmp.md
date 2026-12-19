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
  Query does not, and the 10 s window.
- `test/unit/igmp/timers_test.rb`: section 8's formulas.
- `test/functional/igmp_lan_test.rb`: two routers and two to five hosts
  on a LAN in memory, 40 seeds of random joins and leaves. Right after
  them, every source a host wants is suggested; once quiet, exactly
  those. Extra forwarding may last up to a GMI: an IS_EX that answers a
  Query gives a source no host has named before the GMI (Table 8's last
  row, Appendix A).

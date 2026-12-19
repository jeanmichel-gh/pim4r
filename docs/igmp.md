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

- **A Leave in v3 mode.** RFC 9776 7.3.2 translates a Leave in v2 mode
  to `TO_IN({})`, and says nothing of one in v3 mode. It is the same
  here: a querier asks before it prunes, so a Leave costs one Query.
- **A router configured for v2.** It sends 8-octet Queries (7.3.1). Its
  groups read records as in v2 mode: `BLOCK` ignored, `TO_EX`'s sources
  ignored. It sends no Group-and-Source Specific Query, which has no
  8-octet form, and so does not lower the sources' timers either: they
  run out at the GMI.
- **Warnings.** 7.3.1 asks for its warnings to be rate-limited and gives
  no rate. One a minute.
- **Merging specific Queries** (6.6.3). A new "Send Q" sends every
  pending source of the group at once, and that counts as one of their
  LMQC transmissions. Each record that asks sends at once: a second
  `TO_IN({})`, the host's retransmission, brings another Q(G) and
  starts the count again. 6.6.3.2's note, that the S-set
  Group-and-Source Query may be left out when a Q(G) goes at the same
  time, is not taken.
- **The querier.** Each lower router heard in a General Query has its
  own Other Querier Present timer. The querier is the lowest whose timer
  runs, so a second lower router takes over when the first goes quiet.
  When none is left, this router queries at once, with the Query
  Interval it adopted: 4.1.7 makes it its own.
- **Older Version Querier Present Interval** (8.12), a host's. RFC 9776
  says "[Robustness Variable] times [Query Interval] plus (10 times the
  Max Response Time in the last received Query Message)". As written,
  with the defaults and a 10 s Max Response Time, that is 350 s. RFC
  3376 had the Query Response Interval in its place: 260 s.
  `Timers#older_version_querier_present_interval` follows 9776's text.
  Linux 7.0 does not. Measured on ospflab on 2026-12-19: a host heard
  one v2 General Query, then a v3 one every 10 s, each with a 10 s Max
  Response Time. Its last v2 Report answered the Query at 250.1 s, and
  its first v3 Report the one at 260.1 s. So it left v2 mode between
  252.9 and 260.1 s, as 3376's 260 s would. Which to follow is an open
  question for the owner.
- **A host in v2 or v1 mode** sends its Report at once on a join, and
  Robustness - 1 more at random within the Unsolicited Report Interval.
  It sends a Leave only when it reported last (RFC 2236 3). In v3 mode
  it is never suppressed by another host's Report, as an SSM-aware host
  must not be (7.2.2).
- **Packing.** A host's Current-State Records go in Reports of at most
  1476 octets, an Ethernet MTU less an IP header with the Router Alert.

Not done: a host's error log for an older Query in the SSM range (7.2.1,
a SHOULD); a router as a v1 querier (the owner's answer 2).

## Tests

- `test/unit/igmp/group_test.rb`: each row of Tables 8, 9 and 10 is a
  test, with 6.5, Table 7's predicates and `igmp.md`'s mixed hosts,
  6.6.3's Queries and their S flag, Tables 12 to 14, and RFC 4604.
- `test/unit/igmp/querier_test.rb`: the startup Queries, the election
  from General Queries only, two lower routers, QRV 3 and QQI 60
  adopted (GMI 200 s, Other Querier Present 185 s, LMQT 3 s), zero
  values, and a lower v2 querier.
- `test/unit/igmp/router_test.rb`: what each message does, and specific
  Queries heard after a Query set QRV 3 and QQI 60, with S clear and set.
- `test/unit/igmp/host_test.rb`: Table 3's rows, 5.1's retransmission
  and merging, 5.2's five rules, Table 5, 3.2's example, and the older
  modes: a v2 General Query moves the host, a v2 Group Specific Query
  does not.
- `test/unit/igmp/timers_test.rb`: section 8's formulas.
- `test/functional/igmp_lan_test.rb`: two routers and two to five hosts
  on a LAN in memory, 40 seeds of random joins and leaves. Right after
  them, every source a host wants is suggested; once quiet, exactly
  those. Extra forwarding may last up to a GMI: an IS_EX that answers a
  Query gives a source no host has named before the GMI (Table 8's last
  row, Appendix A).

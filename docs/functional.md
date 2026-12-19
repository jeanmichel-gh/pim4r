# The functional tier

`test/functional` runs several routers in one process, on a manual
clock, with every message encoded and parsed again on its way. It is the
second of the four tiers in routescope's `docs/design/pim-sm.md`
("Tests"), built in step 3 (section 3) and step 6c (the rest). It needs
no root and runs on every pull request:

```sh
bundle exec ruby test/run_functional.rb
```

The design has the injector in this tier too. `pim4r-sim` is step 7;
its tests join this tier then.

## The networks

Two harnesses in `test/support`, both with their routes from
`routes.rb`:

- **`Net`** (`net.rb`): each router a `Tree` and one `Neighbors` per
  interface, on LANs. It carries numbered data packets, so a receiver's
  list shows a loss or a copy, and logs each forward. It has static RPs
  only.
- **`CoreNet`** (`core_net.rb`): each router a `Daemon::Core`, pim4rd's
  whole state, its file from the test. Messages go as IPv4 packets, so
  `Validation` runs on each. It has the BSR. It carries no data: the
  kernel's entries are not modelled.
- **`Routes`** (`routes.rb`): the unicast routes a link-state protocol
  would compute, each LAN a node with a weight. Of equal paths, a router
  keeps the first hop with the lowest address.

In both, a multicast reaches every other router on its LAN 1 ms later.
A unicast, a Register or a C-RP-Adv, reaches the router that owns its
destination: the unicast path is not modelled.

## The tests

| File | What it shows |
| --- | --- |
| `section_three_test.rb` | RFC 7761 section 3's three phases, message by message; SSM; an (S,G,rpt) prune; and a LAN with two forwarders through an Assert (3.6) |
| `bsr_election_test.rb` | a BSR election across several hops, on `CoreNet` |
| `property_test.rb` | the property on random topologies, on `Net` |
| `programs_test.rb` | pim4rd's API on its socket, `pim4r-cli`, the event stream |
| `igmp_lan_test.rb` | IGMP's routers and hosts on one LAN, with no harness: the property of `igmp.md` without losses (`docs/igmp.md`) |

### The BSR election

Six routers, three of them candidate BSRs (A at priority 20, D and E at
10), and two C-RPs (C for 239.0.0.0/8, E for 224.0.0.0/4). F has a
receiver of 239.1.1.1. The test's comment draws the network.

- **The election.** Every candidate claims at 5 s, BS_Rand_Override with
  no BSR known, and A's Bootstrap wins on every router. A's first is
  empty; the one with the RP-Set follows at 15 s, BS_Min_Interval
  later. Each router forwards each of A's Bootstraps once on every
  interface with neighbors, the one it came on included (RFC 5059 3.4).
  It takes a copy only from its RPF neighbor toward A.
- **A crash.** A's last Bootstrap was at 15 s, and A is cut off at 60 s.
  The routers that are not candidates refresh the RP-Set when their
  timer expires at 145 s (3.1.2), and keep it. E is elected at 159 s,
  BS_Rand_Override (13.9 s) after that.
- **What the candidates lose.** RFC 5059 3.1.1 has a candidate's
  Bootstrap Timer expiry go to Pending with no "Refresh RP-Set". So D
  and E hold A's mappings only to their holdtime: 150 s after A's last
  Bootstrap, at 165 s. E's first Bootstrap with an RP-Set goes
  BS_Min_Interval after its first, at 169 s. For those 4 s, D and E have
  no RP. D is on F's path to C, so F's Join(\*,G) is pruned off B and C,
  and joins again at 169 s. Section 3.3 expects it: "routers may not
  have a usable RP-set". A candidate that refreshed as the others do
  would not lose it; that would go beyond the RFC's table.
- **A stop.** A's last Bootstrap goes at priority 0 with the RP-Set, so
  D and E go Pending at once. E is elected 14 s later, and no router is
  ever without the RP-Set.
- **A better candidate, started late.** It is elected 5 s after it
  starts, and the RP-Set does not move.
- **A C-RP that leaves and comes back.** C stops: its holdtime 0 reaches
  A, A's next Bootstrap goes at once, and F's Join(\*,G) moves to E
  within 0.25 s. B, off the new path, forgets G. C started again is
  primed by B with the stored Bootstrap 0.17 s later (3.5), advertises
  at 1.15 s, and G maps to C again at 1.25 s.

### The property

Routescope's design asks: "once quiet, every receiver gets each packet
once, and none goes where nobody joined". Each seed makes a network on
`Net`:

- four to seven routers, a random tree of links, and one to three more
  links, so the source tree and the RP tree can part;
- a LAN of three or four routers, and a second one in half the seeds
  of six routers or more;
- in half the seeds, section 3.6's LAN: two more routers on that LAN,
  each with a receiver, each reaching the sources through a different
  router there, so both of those forward onto it and assert;
- a host LAN on each router;
- a weight of 10, 20 or 30 on each link, or 10 on all in half the
  seeds, so equal-cost paths are common;
- each router ranking its equal-cost next hops at random, as routers
  differ in their equal-cost choice;
- one router's loopback as the RP of 224/4;
- one or two sources sending to an ASM group, one of them to an SSM
  group too;
- receivers on some routers: of the ASM group, of the SSM group, or of
  the ASM group but one source;
- each router switching to the SPT on the first packet, or never.

Every source sends one packet a second for 240 s. The packets of the
last 120 s are checked:

- each receiver LAN gets each packet it wants once, and no other;
- a router forwards a packet onto a LAN only when a receiver there wants
  it, or a router there forwards it on;
- no router forwards one packet twice;
- when the RP switches to the SPT, nothing is registered or
  decapsulated.

**An RP that never switches** is left out of the last check. RFC 7761
4.4.2 sends a Register-Stop only when SPTbit(S,G) is set, or when
SwitchToSptDesired(S,G) holds and inherited_olist(S,G) is empty. With
neither, the source's DR registers for as long as it sends, even when
the RP has nobody to give the packets to. Seed 4 found it: every
receiver had pruned the source off the RP tree, and R2 still registered
each packet to R5.

```sh
PIM4R_PROPERTY_SEEDS=200 bundle exec ruby -I. test/functional/property_test.rb
PIM4R_PROPERTY_SEED=4 bundle exec ruby -I. test/functional/property_test.rb
```

The first runs more seeds than the default 10, from 1; the second runs
one seed, to look at one that failed. A failure prints the seed's
network. A seed takes 2 to 9 s of CPU, so CI runs the ten; 40 seeds
pass.

**What the property catches.** Each change to `Tree` below was made by
hand and run on the seeds named. The first four ran on 20 seeds of
earlier networks: the first two before the extra links and LANs, the
next two before section 3.6's LAN. The last two ran on seeds 6, 7, 9,
11 and 12 of the networks as they are, the five with an Assert on a
shared LAN in the first twelve.

| Change | Caught |
| --- | --- |
| the SPT bit never set | 19 seeds of 20 |
| the RP never joins the source | 18 seeds of 20 |
| `pim_exclude` ignored | 15 seeds of 20 |
| no Prune(S,G,rpt) | 1 seed of 20 |
| an assert loser kept in `inherited_olist(S,G)` | seeds 6 and 9: duplicates |
| an assert loser kept in `immediate_olist(S,G)` | seeds 6 and 9: packets where nobody forwards them on |

`prunes(S,G,rpt)` ignored ran past 25 minutes on 20 seeds and was
stopped, so it is not counted.

The last two need section 3.6's LAN. Without it, the random networks
gave an Assert in 4 seeds of 20, between the RP tree and the source
tree, and no loser was left forwarding: once the downstream routers
prune (S,G,rpt), the loser has no Join on that LAN, so the Assert no
longer matters. A loser that keeps forwarding needs two downstream
routers on one LAN each joined to a different upstream, as in 3.6.
Unit tests (`test/unit/tree_assert_test.rb`) and 3.6 in
`section_three_test.rb` hold the Assert machines themselves.

**Seed 25 found a gap in `Net`.** Its connected routes had no
preference or metric, where pim4rd's `KernelMrib` gives them 0 and 0,
as FRR does. In seed 25, R2 reaches S and the RP on one LAN through two
neighbors, so it never sets its SPT bit (7761 4.2.2) and takes S's
packets from both trees there. The Assert between R0, S's DR, and R1,
the RP, is what ends that. R0 had no metric to S, so it took the yield
of `docs/kernel.md` ("An unavailable preference or metric"): no Assert,
and duplicates on the LAN rather than no forwarder. With metric 0 on
its connected route, R0 asserts, wins, and each packet reaches R2's
receivers once. The same shape in a real network, with a route whose
producer gives no metric, would keep its duplicates, as that policy
says.

**Seed 38 found a bug in `Tree`.** R3 was on the RP tree alone for S,
with no (S,G) state but an Assert: it lost the (S,G) Assert on the LAN
to R1, S's DR, which forwards S there on the source tree. Its
`inherited_olist(S,G,rpt)` was then empty, so it should have sent
Prune(S,G,rpt) to R4, the RP (7761 4.5.7), and carried it in each
Join(*,G) after (4.5.6). It sent neither, so R4 kept forwarding S onto
the link to R3, where R3 dropped every packet. `Tree` ran the (S,G,rpt)
machines only for the sources it held other state for, and had already
forgotten R3's. RFC 7761 4.1.3 lists the Assert winner state as (S,G)
state, so the Assert's sources now count. `test/unit/tree_assert_test.rb`
has a test that failed before the change.

**Seed 38 then loops, as RFC 7761 has it.** With R3 pruning, the
network turns every 4 s:

1. R1, S's DR, forwards S onto the LAN for R2, which joined S for R4,
   the RP; R3 forwards S there too, on the RP tree, for R5 and R6,
   which never switch to the SPT. R1 wins the Assert.
2. R3, the loser, prunes (S,G,rpt) off R4 (4.5.7).
3. R4 then has nobody for S, so it prunes (S,G) off R2, and R2 off R1.
4. Nobody overrides R1's Prune-Pending: R5 and R6 hold no (S,G) state.
   After 3 s R1 stops forwarding S onto the LAN and sends AssertCancel,
   as 4.6.6 rule 8 asks, "switching back to the shared tree after the
   last SPT router on the LAN leaves".
5. R3 joins (S,G,rpt) again, R4 and R2 join S again, and both forward
   onto the LAN until the next Assert, about a second.

The source tree that feeds the RP crosses the LAN of the receivers it
feeds, and those stay on the RP tree. Each step is the RFC's, so the
property test lists seed 38 in `LOOPS`: it may duplicate packets and
register, and must still lose none and send none where nobody joined.
A seed in `LOOPS` that no longer loops fails, so the list stays true.
Whether pim4r should break such a loop, beyond RFC 7761, is open.

## Speed

The property test made three lookups worth keeping. On seed 4 a run took
41 s of CPU; it takes 5.3 s now, with the same messages:

- `Tree.addr` keeps each address's written form, up to 4096 of them;
- `Mrib#lookup` keeps its routes longest prefix first, as integers, and
  each address parsed, up to 4096;
- `RpSet#rp` keeps each group's RP until a mapping is added or removed,
  up to 4096 groups.

Each table starts again when full, so a stream of new addresses cannot
grow it.

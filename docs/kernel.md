# The kernel's contracts

What Linux does for `pim4rd`, measured in network namespaces before the
daemon is built, as step 0 of routescope's `docs/design/pim-sm.md`
asks. Each measurement is a test in `test/kernel/`, root, run by CI's
`kernel (root)` job, so a kernel that behaves otherwise fails it. They
were measured on Linux 7.0 on 2026-12-14, on ospflab and on GitHub's
runner.

`pim4rd` holds the table's controller, a raw IGMP socket, through
`PIM::Mroute`.

## The table and its VIFs

`test/kernel/mroute_test.rb`.

- One controller per table. A second `MRT_INIT` in the same table gets
  `EADDRINUSE`; another table (`MRT_TABLE`) has its own.
- `MRT_VERSION` is `0x305`.
- A VIF with `VIFF_REGISTER` makes the kernel create `pimreg`.
- A packet with no entry gives a `NOCACHE` upcall, 28 bytes, naming the
  VIF it came in on. The packet waits in the kernel's queue, and goes
  out when its entry goes in.
- With the register VIF in an entry's outgoing list, each packet gives
  a `WHOLEPKT`: `struct igmpmsg`, then the whole packet, which the DR
  encapsulates in a Register (4.4.1). It names the register VIF, not
  the packet's incoming one.

## A Register at the RP

`test/kernel/register_test.rb`.

Linux has a Register receive path of its own (`net/ipv4/ipmr.c`):

| The RP has | What Linux does with a Register |
| --- | --- |
| the register VIF, no entry | it decapsulates it, and the inner packet comes in on `pimreg`: a `NOCACHE` naming the register VIF, the packets queued |
| an entry coming in on the register VIF | it forwards the inner packets on the entry's list, the queued ones too, each once |
| an entry coming in on another VIF, as after the SPT bit | the inner packets arrive on the wrong VIF and are dropped: one `WRONGVIF` naming the register VIF for several |
| no register VIF | it decapsulates nothing |

It never decapsulates a Null-Register. The raw protocol 103 socket gets
every Register, in each case.

**Linux makes none of 4.4.2's checks.** `pim_rcv` and `__pim_rcv` in
`ipmr.c` check only that a Register is not a Null-Register, that its
checksum is right, that its inner destination is a multicast address and
that the inner packet is whole. Linux does not check the outer
destination against RP(G), nor whether this router is the RP for G, nor
who sent it. The test shows it: with the entry in, a Register sent to
another address of the RP, not RP(G), is forwarded as well.

So the tests show what Linux forwards through an (S,G) entry that comes
in on the register VIF. They do not show that `Tree` can refuse a
Register before Linux forwards it: Linux forwards it before `pim4rd`
reads the copy. **This is a requirement on the daemon.** Linux may
forward a Register's inner packet only when 4.4.2 would:

- its outer destination is one of this router's addresses;
- this router is the RP for G (`I_am_RP(G)`) and the outer destination
  is RP(G);
- `!SPTbit(S,G)` and it is not a Null-Register;
- it goes out on `inherited_olist(S,G,rpt)`.

An entry that admits every Register for (S,G) does not keep to this.
So `pim4rd` gives the kernel no entry that forwards from the register
VIF, and forwards a Register's packet itself, after `Tree`'s checks
("What pim4rd forwards", below). A `WRONGVIF` or `NOCACHE` naming the
register VIF is not a data event for `Tree`: the Register itself is.

## A packet on the wrong VIF

`test/kernel/wrong_vif_test.rb`.

During the switch to the SPT the (S,G) entry still comes in on
`RPF_interface(RP(G))`, so the first native packet, on
`RPF_interface(S)`, arrives on the wrong VIF. That is `Update_SPTbit`'s
event (4.2.2). A packet on an outgoing interface also arrives on a wrong
VIF, and that is an assert's (4.6). The two are told apart by the VIF:

- With `MRT_ASSERT` and `MRT_PIM` on, a packet on any wrong VIF gives a
  `WRONGVIF` naming the VIF it came in on.
- A rate limit: one per entry every 3 s (`MFC_ASSERT_THRESH`), across
  all its VIFs, the first at once. Inside the window Linux drops the
  packet and gives no upcall. The entry's wrong-interface counter counts
  every packet, but does not name the VIF.
- Without `MRT_ASSERT`, no upcall. Without `MRT_PIM`, only for a VIF in
  the entry's outgoing list.
- With `MRT_PIM` set to `IGMPMSG_WRVIFWHOLE` (4), a `WRVIFWHOLE` with
  the whole packet follows each `WRONGVIF`.

**The 3 s are a rate limit, not a bound on the switch.** A native
packet gives an upcall only when it is the first wrong-VIF packet of
the entry after a window. The test gets one by sending new native
packets after the window. Without them nothing comes:
- A short burst of native packets inside a window, taken by a
  downstream packet, ends with no upcall naming `RPF_interface(S)`.
- Downstream traffic that goes on can take the next window too, and
  each one after it.

So the switch can wait as long as that lasts.

What `pim4rd` does with it:
- A `WRONGVIF` naming `RPF_interface(S)` is a data event for `Tree`,
  through `Update_SPTbit(S,G,iif)` (4.2.2). It sets the SPT bit only
  when those checks hold, never on the upcall alone, and never on the
  counter.
- While the switch is pending, the RP tree must go on delivering. 4.2.2
  forwards on (*,G) state until the SPT bit is set, and no
  Prune(S,G,rpt) goes upstream before it. `test/kernel/forwarding_test.rb`
  shows it: with the switch held back by downstream packets, the
  receivers still get every packet from the RP tree.

`pim4rd` starts with `MRT_ASSERT` on and `MRT_PIM` set to
`IGMPMSG_WRVIFWHOLE`.

## What pim4rd forwards

`test/kernel/deliver_test.rb` measures what the kernel does with the
packets `pim4rd` handles itself; `test/kernel/forwarding_test.rb` runs
three `pim4rd`s through it. Measured on Linux 7.0 on 2026-12-15.

- A `WHOLEPKT` carries the packet with the TTL it came in with: the
  kernel reports it before it would take one off. So does a
  `WRVIFWHOLE`, which names the VIF the packet came in on. `pim4rd`
  takes one off, and drops a packet whose TTL is 1 or less, as the
  kernel's VIF threshold of 1 does.
- A packet `pim4rd` sends out of an interface itself, on a raw socket
  bound to it (`PIM::Daemon::Deliver`), reaches a receiver there once.
  The kernel's forwarding does not see it: no upcall, with an entry for
  it or without.

So `pim4rd` (`PIM::Daemon::Core` and `PIM::Daemon::Kernel`) does this:

- **A VIF per interface** of its file, in the file's order (the VIF
  number in `show.interfaces`), and the register VIF after them.
- **An entry per (S,G) the kernel asks about.** A `NOCACHE` or a
  wrong-VIF upcall makes one, as `Tree#forwarding` says: on the source
  tree, `RPF_interface(S)` and `inherited_olist(S,G)`; before it,
  `RPF_interface(RP(G))` and `inherited_olist(S,G,rpt)`. It is
  `receive_data`'s choice made ahead of a packet, and it is set again
  after every change in `Tree`: a Join or Prune, an assert, a route.
  With no route, the entry is removed, with an `rpf_missing` event.
- **No entry forwards from the register VIF.** At the RP before the SPT
  bit, the entry comes in on the register VIF and goes nowhere. The
  kernel's own decapsulated packets match it and are dropped, so they
  take no `WRONGVIF` window from a native packet.
- **A Register's packet goes out from `pim4rd`.** A Register reaches
  `Tree` from the protocol 103 socket and is checked there (4.4.2). When
  `Tree` answers a `Decapsulate`, `pim4rd` sends the inner packet out of
  each interface of its olist, its TTL one less. A Register to another of
  the RP's addresses is answered with a Register-Stop and forwards
  nothing; a Null-Register forwards nothing. The kernel alone would have
  forwarded the first (`test/kernel/register_test.rb`).
- **A `WHOLEPKT` is registered.** The DR's entry goes into the register
  VIF; each packet comes up whole, and `pim4rd` sends it to RP(G) in a
  Register, its TTL one less (4.4.1).
- **The packet that moves an entry is not lost.** A packet on a wrong VIF
  comes up whole. `Tree` takes it as a packet on that interface: it is
  `Update_SPTbit`'s event on `RPF_interface(S)`, an assert's on an
  olist interface. When `Tree` answers a `Forward` for it, the first
  packet on the source tree, `pim4rd` sends it itself, since the kernel
  dropped it. The entry moves after it.
- **The counters.** Every 10 s (`Core::COUNT_PERIOD`), an entry whose
  packets on its incoming VIF went up is a packet for `Tree` on that
  VIF: the Keepalive Timer runs on what the kernel forwarded, and so
  does `CheckSwitchToSpt`. Packets on a wrong VIF are not counted. So
  a packet the kernel forwarded with no upcall reaches `Tree` at most 10
  s later: an entry made by another packet, as a downstream flood's in
  the test, delays the switch by up to that. An entry with no packet
  for Keepalive_Period is removed, and the next packet asks again.
- **`show.mfc`** lists each entry `pim4rd` set beside the kernel's own,
  from `/proc/net/ip_mr_cache`, with its counters and whether the two
  agree.

### Across the switches

`test/kernel/forwarding_test.rb`, three `pim4rd`s:

    src --sa/da-- D --dr/rd-- R --rl/lr-- L --lb/ba-- rcv
                  D ---------dl/ld------- L

R is the RP. The RP tree's link into L, rl, is 125 ms slower (netem),
so a packet's copy on the RP tree reaches L after its copy on the
source tree, and after L moved its entry: L took 26 to 60 ms from the
native packet to its own copy out of lb, on ospflab. The source sends
every 0.25 s, so the copy on the RP tree of the packet before reaches L
before the move.

**Around a switch, the order of the copies decides.** A copy on the RP
tree that reaches a router after it moved its entry is dropped, and the
copy that came up whole is forwarded: a packet whose native copy came
after the move is doubled; one whose RP tree copy came after it and
whose native copy came before is lost. RFC 7761 leaves both possible.
With 50 ms, the flood test failed four runs of six; the two read had
doubled a packet at the switch, L having moved its entry more than 50
ms after the native packet.

- **The three phases.** 60 packets, one every 0.25 s: D registers, R
  forwards the Registers' packets down the RP tree, then joins S, sets
  its SPT bit and stops D's Registers; L moves to the source tree. The
  receiver gets each packet once, across both moves. Three runs in a
  row did.
- **4.4.2.** Registers sent by hand to R's address on rd, which is R's
  but not RP(G), and Null-Registers, reach nobody; Registers to RP(G)
  reach the receiver once each.
- **The switch held back.** A host on L's receivers' LAN sends S's
  packets, 20,000 a second for 15 s. A window goes to the native packet
  only when it comes first after the window opens: one chance in 5,000
  at one native packet every 0.25 s. Flooding as fast as it could,
  350,000 a second, left the routers too little CPU: L moved its entry
  late and doubled a packet.
  L joins S and D sends on dl, but no native packet comes up, and L's
  SPT bit stays clear. The receiver still gets each of 80 packets once,
  from the RP tree; after the flood, L switches.

**The source's checksum.** The source's veth computes its UDP checksums
(`ethtool -K sa tx off`). With the offload on, a packet leaves a veth
with its checksum still to be filled in. The kernel forwards it whole,
but a copy that comes up in an upcall and goes out of `pim4rd` as octets
reaches the receiver with a wrong checksum, and the receiver drops it. A
packet off a real wire has its checksum.

### The kernel's order

A native packet and its copy in a Register reach `pim4rd` on two
sockets: the first as an upcall on the controller's socket, the second
on the PIM socket. Each has its own thread, and both push to the one
`Runner`. So the Register can reach the queue first, though the kernel
saw the native packet first.

At the RP that order matters (4.4.2). The Register's packet is
forwarded while the SPT bit is clear, and the native packet's upcall is
what sets it. Taken in the wrong order, the RP forwards both copies
down the RP tree. Measured with FRR as the DR
(`test/interop/forwarding_test.rb`): R sent packet 2 twice on `rl`, the
native copy having reached R 0.2 ms before the Register.

So upcalls come before packets:
- **Before each packet**, the `Runner` has `Kernel#drain` push the
  upcalls the controller's socket holds. The reader thread reads under
  the same lock, so no upcall is between the socket and the queue
  meanwhile.
- **Then every upcall waiting runs**, in a queue of its own, and then
  the packet.

`test/unit/daemon/runner_test.rb` and `kernel_test.rb` hold this.

## A packet nobody wanted yet

A packet with no entry makes a `NOCACHE`, and the kernel keeps an
unresolved entry for it. Measured in `test/kernel/unresolved_test.rb`,
one packet every 0.25 s:
- **The entry holds 10 s.** The source's packets wait in it, four at
  most, or are dropped, and make no other upcall. `NOCACHE`s came at
  0.12 s and 10.39 s. Linux sets the 10 s in `ipmr_cache_alloc_unres`
  (`net/ipv4/ipmr.c`, v7.0).
- **An entry set and deleted ends it.** The next packet made a
  `NOCACHE` 0.13 s later.

`Tree` sets no entry for a packet it does not forward yet: an SSM
group's first packet before any Join, for one. Before this, the Join
that came next set nothing, and the receiver waited until the kernel let
go, up to 10 s. That is the usual case for SSM: a source that sends
before its receivers join. Measured in `test/kernel/held_test.rb`, a
Join that reached F 7.07 s after the source began got its first packet
3.13 s later.

So `Core` keeps each `NOCACHE`'s key that got no entry, for those 10 s.
When `Tree` comes to want its packets (a packet on `RPF_interface(S)`
would now be forwarded), `Core` sets an entry that goes nowhere and
deletes it. The next packet makes a `NOCACHE`, and `Tree` takes it as
any other: the SPT bit, the entry, the packet sent on. A key is let go
at most once in 10 s. Packets on another interface than
`RPF_interface(S)`, which `Tree` does not forward, make no upcall each.
In `test/kernel/held_test.rb` the first packet was sent 0.24 s before
the test saw the Join at F.

`test/unit/daemon/core_forwarding_test.rb` holds the rules.

## The routes PIM reads

`test/kernel/mrib_test.rb`, with `PIM::Netlink` and `PIM::KernelMrib`;
FRR's side from `test/fixtures/frr-routes/`.

RFC 7761 reads unicast routing through `MRIB.next_hop`,
`RPF_interface`, `MRIB.pref` and `MRIB.metric`. It leaves how they are
made outside PIM. `MRIB.next_hop(S)` is "the next-hop PIM neighbor
toward the host S" (section 4.5).

What the kernel gives, measured on Linux 7.0 on 2026-12-15:

- `RTM_GETROUTE` with `RTM_F_FIB_MATCH` answers the route forwarding
  would use, as `ip route get fibmatch` does. It carries every next hop
  in the kernel's order, its producer (`rtm_protocol`: 2 kernel, 4
  static, 187 IS-IS, 188 OSPF) and its type. No route, or a blackhole,
  answers none. A plain get answers only the one hop the kernel's hash
  picks.
- A route on a nexthop object, as FRR installs its routes, comes with its
  hops expanded while `net.ipv4.nexthop_compat_mode` is 1, the default.
  When it is 0 the route carries only `RTA_NH_ID`, and `RTM_GETNEXTHOP`
  gives the hops; `PIM::Netlink` asks for them then.
- A change to a route, a nexthop object or a link sends a message on its
  netlink group. `Netlink::Monitor` reads them, and the MRIB asked again
  follows the change.
- **The kernel carries no producer's metric.** On three FRR 10.7.1
  routers, the route to S was OSPF's, distance 110 and metric 17 in
  FRR's table. In the kernel it was `proto ospf metric 20`: 20 is
  zebra's priority, the same for every route. So the preference comes
  from the producer, through a table by `rtm_protocol`, and the metric
  from the producer's own API. Neither comes from the kernel.

FRR's distances, read from its `show ip route json`
(`test/fixtures/frr-routes/routes.json`), are `KernelMrib`'s
defaults: connected 0, static 1, OSPF 110 and IS-IS 115. OSPF's routes
come under two protocol ids: FRR's ospfd writes 188, and ospfv2's ospfd
89 by default. isis4rd writes 187, as FRR's isisd does. Connected and
static routes have metric 0. BGP is left out: netlink's protocol does
not tell eBGP from iBGP. A producer outside the table, or a metric its
API does not give, is unavailable (`nil`).

### Equal-cost next hops

**`pim4rd` takes the highest next-hop address that is a PIM neighbor,
else the highest address**, as the design decides.
- The rule is a PIM neighbor first because `MRIB.next_hop` is one: a
  next hop with no PIM neighbor gives `NBR()` nothing, and no Join could
  go upstream.
- It is an address because the kernel's order is the installer's.
  zebra listed F1's two next hops one way in FRR's table and the other
  in the kernel's.
- The choice is made on each lookup, so a neighbor that comes or goes
  moves it.

This choice is apart from the Assert election.
- 4.6.3's highest-address tie-break compares the routers that send an
  Assert on one LAN.
- The choice here is among one router's own next hops.
- RFC 7761 makes no rule for it.

**FRR's pimd chose otherwise.** It took 10.0.12.2 over 10.0.13.3, then
10.0.10.3 over 10.0.12.2 with the addresses swapped. That is the lower
address both times, which is also the order FRR's table lists them in.
Two runs do not tell which rule FRR follows. Each router's choice is
its own: two routers that choose differently still build a working
tree, and an Assert settles a LAN where both forward.

### The producers' metric

`PIM::Producers` gives `KernelMrib` its metric. It asks the producer
that installed the route, over its management API: `show.routes` on a
Unix socket, once until the kernel's routes change.
- **ospfd** (ospfv2), protocol 89, at `/run/ospfv2/ospfd.sock`:
  - an ext2 route's metric is its type-2 cost;
  - every other route's metric is its cost.
- **isis4rd** (isis), protocol 187, at `/run/isis4r/isisd.sock`: the
  prefix's metric at Level 1 if it has one, else at Level 2. That is
  the route isisd installs when both levels reach a prefix (RFC 1142
  7.2.12).
- **Anything else is unavailable (`nil`):** another producer, a prefix
  the producer does not list, or a producer that does not answer.
  `#errors` says why, and the producer is asked again on the next
  lookup.

**Held to FRR's own assert metrics** (`test/fixtures/producers/`,
recorded by its `record.sh` on 2026-12-15).
- **The lab.** Three FRR 10.7.1 routers run pimd, ospfd and isisd, with
  four sources behind F2: OSPF intra-area, OSPF E2 (type-2 cost 50),
  OSPF E1 (type-1 cost 30) and IS-IS only.
  - A receiver's SSM joins give F1 (S,G) state toward its LAN.
  - `show ip pim assert-metric` on F1 then names the preference and
    metric F1 asserts with.
  - ospfv2's ospfd and isis's isisd run in P, F1's neighbor at cost 1 in
    both protocols.
- **The result.**
  - FRR asserts with its route table's distance and metric: 110/17,
    110/50, 110/47 and 115/14.
  - In P, `KernelMrib` with `Producers` gives the same preference and
    the metric with the link's cost added: 110/18, 110/48 and 115/15.
  - The E2 route stays 110/50, since an E2 metric is the type-2 cost at
    every router.
  - `test/unit/producers_test.rb` holds this.

**Not seen on the wire.** FRR sent no Assert in this lab, for packets
on its outgoing interface nor for an inferior Assert from a neighbor:
its (S,G) state there had no SPT bit when they came. So the numbers
are what FRR shows it would assert with, not an Assert it sent. Step
4's mixed-vendor assert test, where pim4rd's Assert meets FRR's, checks
the wire.

### An unavailable preference or metric

`Tree` takes `nil` from the MRIB as unavailable, as the design says
(routescope `docs/design/pim-sm.md`, "An unavailable field"). For that
(S,G) or (*,G), it sends no Assert at all on any interface: no Assert,
and no AssertCancel. No metric it could write would lose safely:
- with the RPT bit set, the largest values are an AssertCancel;
- with the RPT bit clear, they still beat every valid (*,G) Assert.

**The yield.** It yields instead, a policy of its own beside 4.6.1's
and 4.6.2's machines.
- **To what.** Only to a valid Assert that is not an AssertCancel, for
  that (S,G) or (*,G), on an outgoing interface. Its sender becomes the
  winner there for Assert_Time, and `Tree` stops forwarding there.
- **What restarts it.** A new Assert from that winner, with the RPT bit
  or without.
- **What ends it, and forwarding resumes.** Any one of:
  - the winner's AssertCancel;
  - the winner leaving as a neighbor;
  - a new Generation ID in the winner's Hello;
  - Assert_Time running out.
  An AssertCancel from another neighbor changes nothing.
- **What it does not touch.** It is local to that interface, so
  another outgoing interface keeps its receivers. The upstream Join
  stays with `RPF'`, which takes an assert winner only from the RPF
  interface's own assert state.
- **When the route has its metric again**, the Loser is 4.6.1's: the
  winner's RPT Assert no longer restarts Assert_Time. When it runs out,
  the next packet makes this router assert.

**Data with no neighbor asserting.** A packet on an outgoing interface,
which would start an Assert, starts nothing. `Tree` keeps forwarding
there: duplicates on that LAN rather than a LAN with no forwarder. A
yielded interface is not in the olist, so its packets are not this
case.

**What `Tree` answers.** Each case answers a `Tree::MribUnavailable`
naming the entry, the interface, the route's address (S, or RP(G)) and
what happened:
- `:data`: such a packet, a duplicate for the daemon to count;
- `:withheld`: an Assert or AssertCancel the machine would have sent. A
  Winner whose route lost its metric leaves Winner with nothing on the
  wire;
- `:yielded`: the yield taken.

`Tree#asserts` marks a yielded Loser `yielded: true`. These are what
`pim4rd`'s `mrib_unavailable` event, `show.rpf` and `show.mroutes`
read. `test/unit/tree_assert_test.rb` and
`test/unit/tree/assert_test.rb` hold each case, on both tree types.

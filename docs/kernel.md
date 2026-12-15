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
reads the copy. **This is a requirement on the daemon, not yet met.**
Linux may forward a Register's inner packet only when 4.4.2 would:

- its outer destination is one of this router's addresses;
- this router is the RP for G (`I_am_RP(G)`) and the outer destination
  is RP(G);
- `!SPTbit(S,G)` and it is not a Null-Register;
- it goes out on `inherited_olist(S,G,rpt)`.

The daemon's design must say how an entry on the register VIF keeps to
this. An entry that admits every Register for (S,G) does not. And
the daemon's tests must show that a Register failing one of the first
two checks is not forwarded. Until then, `pim4rd` forwards nothing from
the tunnel. A `WRONGVIF` or `NOCACHE` naming the register VIF is not a
data event for `Tree`: the Register itself is.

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
  Prune(S,G,rpt) goes upstream before it. **The daemon's tests must
  show it:** with the switch held back by downstream packets, the
  receivers still get every packet from the RP tree.

`pim4rd` starts with `MRT_ASSERT` and `MRT_PIM` on.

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

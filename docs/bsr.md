# The Bootstrap Router

`PIM::Bsr` is RFC 5059 for the global zone. It is step 5a of routescope's
`docs/design/pim-sm.md`. It has:
- the election, the candidate-BSR and non-candidate machines of 3.1;
- the C-RP's advertisements (3.2);
- the RP-Set at the BSR (3.3);
- forwarding (3.4);
- a new neighbor primed (3.5);
- the RP-Set at every router (3.6).

Like `Tree` it knows no socket and reads no clock. Each call gives the
time and answers what to send:
- `Flood`: a Bootstrap to ALL-PIM-ROUTERS, on every interface with PIM
  neighbors, or on one interface to prime a neighbor;
- `Unicast`: a C-RP-Adv to the BSR;
- `Change`: the machine's state or the BSR it follows;
- `RpChange`: a mapping added, changed, removed or expired;
- `Dropped`: a message not taken, and why.

The RP-Set goes into the `RpSet` `Tree` reads, as mappings of origin
`:bsr`. Step 5b wires it into `pim4rd` ("In pim4rd", below).

## On receipt

Every Bootstrap passes 3.1.3's checks first. The caller gives two
callbacks: whether an interface has Hello state for an address, and
`RPF_neighbor` of an address.
- **From a neighbor.** The source must be a PIM neighbor on that
  interface.
- **Multicast, No-Forward bit clear.** The source must be
  `RPF_neighbor(BSR)`.
- **No-Forward, or unicast to one of this router's addresses.** Taken
  only at startup: before any BSM was accepted, and within BS_Period.
- **Scoped.** A Bootstrap whose first range has the Admin Scope Zone bit
  is dropped, as `:scoped`. Scoped zones come later (the design's
  section on `PIM::Bsr`).
- **A hash mask longer than the address** is dropped, as
  `:hash_mask_len`. RFC 5059 gives no rule for it; the hash of 7761
  4.7.2 cannot use it.

Then the machines of 3.1.1 and 3.1.2 run, with 3.1.4's events. A BSR's
weight is its priority above its address, one integer. A non-candidate
starts in Accept Any. A candidate starts in Pending-BSR, its Bootstrap
Timer at BS_Rand_Override.

## Store RP-Set

From each accepted fragment (3.1.5, 3.6):
- **A range is used once all its RPs came:** RP Count of them, over the
  fragments of one tag (4.1.1). A new tag starts again.
- **Each listed RP** is added or updated, with its GET at its holdtime.
  **Holdtime 0** removes it.
- **An RP the range no longer lists** is removed.
- **The BSM's hash mask length** goes to every mapping of the zone.
  `RpSet#rp` uses it when the candidates for a group all carry one.
- **An empty BSM** changes nothing: a new BSR's first is empty.
- **A BIDIR range** is not used as a PIM-SM one, and is forwarded (3.6).
- **A range whose mask is longer than an address** is skipped.

When the Bootstrap Timer expires in Accept Preferred, the last BSM
refreshes the RP-Set, and the BSR is forgotten.

## At the BSR

- **The C-RP-Set** (3.3). An elected BSR takes each C-RP-Adv's ranges,
  with no groups taken as 224/4. Holdtime 0 removes a mapping at once.
- **Holdtime 0 with no groups** withdraws every range of that RP. It is
  how FRR 10.5.1 and 10.7.1 withdraw a C-RP: Prefix Count 0, priority
  255, holdtime 0, then eight zero octets that the count leaves out.
  RFC 5059 4.2 says a C-RP MUST NOT send a Prefix Count of 0, and
  `Validation` records `crp_no_prefix` and `bad_length`. No groups is
  every group, and 3.2 says the BSR then "immediately time[s] out the
  C-RP". The owner chose this reading on 2026-12-15.
- **Withdrawn RPs.** One removed by holdtime 0, or by its CGET, is sent
  with holdtime 0 for BS_Timeout. So a range with no RP left still
  reaches every router, as 4.1.1 asks.
- **RP-Holdtime.** A holdtime under 2.5 times BS_Period is sent as 150 s,
  the constraint 3.3 asks a BSR to apply.
- **BIDIR.** A range with both BIDIR and PIM-SM C-RPs keeps the BIDIR
  ones (3.3's default).
- **When a BSM goes.**
  - Every BS_Period.
  - Sooner when the RP-Set changes, but never within BS_Min_Interval of
    the last. That is 3.3's MUST, and its suggested timer: so a new
    BSR's first BSM, likely empty, is followed by one 10 s later.
  - A withdrawal goes out as soon as that allows. 3.2's "immediately"
    gives way to the MUST.
  - A lower-weight BSM received makes the elected BSR send its own as
    soon as BS_Min_Interval allows.
- **Fragments.** A BSM goes in fragments of at most 1400 octets, one tag
  for all. Each range stays whole in one fragment when it fits. A range
  too large for one is split over fragments, each with the whole RP
  Count (4.1.1).
- **Its own RP-Set.** The BSR uses its RP-Set as a router that received
  it would.

## The C-RP

- **A new BSR** gets up to three C-RP-Advs, each after a backoff of 0 to
  3 s, then one every 60 s (3.2). The holdtime is 150 s and the priority
  192 unless configured.
- **A C-RP that is also the elected BSR** gives its advertisement to
  itself.
- **On shutdown** a C-RP sends holdtime 0. An elected BSR sends its
  RP-Set with BSR priority 0, the lowest, so another is elected sooner
  (3.2, 3.3).

## A new neighbor

A new neighbor, or one with a new GenID, gets the stored BSM as a
No-Forward Bootstrap on its interface (3.5). It is sent by the DR, or
by the router that would be the DR without the new one. The caller says
which, and sends it after its triggered Hello.

## BS_Rand_Override

Section 5's formula, 5 to 23 s, with no random draw in it. The only
random draws in `Bsr` are the C-RP's backoff and the fragment tag.

## In pim4rd

Step 5b. Every pim4rd has one `Bsr`, a candidate or not. Its file's
`candidate_bsr` and `candidate_rp` make it one (`docs/daemon.md`).
- **The RP-Set.** The BSR's mappings go into the `RpSet` that `Tree`
  reads, of origin `bsr`, beside the static ones. RP(G) chooses among
  both by 7761 4.7's rules alone: the longest range, then priority,
  then the hash.
- **Tree runs on a change.** When a mapping is added, changed, removed
  or expires, `Tree` runs again: a (\*,G) Join and a DR's Registers
  move to the new RP, or stop with none.
- **Sending.** A Bootstrap goes on every interface with PIM neighbors,
  from that interface's address. A Hello due there goes first. A
  C-RP-Adv goes unicast from the C-RP's address, by the socket that
  sends Registers.
- **Receiving.** A Bootstrap or C-RP-Adv is checked by `Validation`
  first, as a Hello is. A Bootstrap whose BSR is this router is its own,
  sent back on the LAN by a neighbor (3.4): it is dropped without an
  event.
- **RPF_neighbor(BSR)** is `Tree#rpf_neighbor_of`: NBR(RPF_interface,
  MRIB.next_hop), so a BSR on the LAN itself is its own RPF neighbor.
- **Drops.** A Bootstrap dropped as `not_rpf` or `non_preferred` is
  counted in `show.bsr`, not published: on a LAN with two routers on the
  way to the BSR, or with two candidates, one comes every BS_Period.
  Other drops are `bsr` events.
- **A new neighbor.** A new or restarted neighbor gets the last
  Bootstrap, after the Hello. It comes from the DR, or from the router
  that was DR before the new one came (3.5).
- **Stopping.** pim4rd's stop sends the C-RP-Adv with holdtime 0 and an
  elected BSR's last Bootstrap first, then the Hellos with holdtime 0.
  No Join follows the change.

## Tests

`test/unit/bsr_test.rb` holds each rule above. It also stores FRR
10.7.1's Bootstraps from `test/fixtures/frr-pim.pcap`: its BSR at
priority 10, with 239.2.0.0/16 to 10.99.0.12. `test/unit/rp_set_test.rb`
holds the hash with a BSR's mask.

For 5b:
- `test/unit/daemon/core_bsr_test.rb`: Cores on one LAN, on a manual
  clock. They cover the election and the RP learned, the Join moving to
  it, a graceful stop, priming a new router, a C-RP away from the BSR,
  a BSR on the LAN, and the drops.
- `test/kernel/bsr_test.rb`: three pim4rds in network namespaces. On
  ospflab the RP left the BSR and the last-hop router 0.24 s after the
  RP stopped, in both runs; the test allows 2 s.

For 5c, `test/interop/bsr_wire_test.rb` checks the wire both ways
against FRR's pimd, on one veth pair. Both are candidate BSRs and
candidate RPs, FRR for 239.2.0.0/16 and pim4rd for 239.3.0.0/16.
- **FRR elected.** pim4rd follows FRR's Bootstrap, and FRR's RP-Set
  holds our range from our C-RP-Adv, priority 192 and holdtime 150.
  When pim4rd stops, FRR's BSR drops our range: 1.1 to 1.3 s on
  ospflab, with FRR 10.5.1 and 10.7.1.
- **The lower candidate first.** pim4rd at priority 10 was elected 6.2
  to 6.7 s after its start, FRR at 200 only 20.4 to 21.0 s after, in
  three runs with FRR 10.7.1. Meanwhile FRR, still a pending candidate,
  stored the RP-Set of our Bootstrap and sent us its C-RP-Adv. RFC 5059
  3.1.1 has a Pending-BSR candidate only forward a BSM it does not
  prefer. pim4rd then followed FRR's Bootstrap. So the test waits for
  the election's end, not only for both ranges.
- **pim4rd elected.** Our BSR holds FRR's range from its C-RP-Adv,
  priority 192 and holdtime 151, and FRR's RP-Set holds both ranges
  from our Bootstrap. When FRR's C-RP is removed, its withdrawal takes
  its range out of our BSR, and our next Bootstrap out of FRR's
  RP-Set.

For 5d, `test/interop/rp_failover_test.rb` fails over from a `pim4rd`
RP to FRR, the BSR and the other C-RP, by a graceful stop and a crash
(`docs/mixed-vendor.md`).

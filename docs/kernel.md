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

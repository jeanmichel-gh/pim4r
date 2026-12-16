# Mixed-vendor forwarding

Step 4i: `pim4rd` and FRR's `pimd` in one topology, forwarding through
the kernel (routescope `docs/design/pim-sm.md`, "Tests"). Each test runs
in network namespaces, as root. It is the required mixed-vendor test of
step 4's forwarding claims (routescope `protocol-conventions.md`,
amendment 1). Step 5d adds RP failover through FRR's BSR.

- `test/interop/forwarding_test.rb`: section 3's three phases with
  static RPs, FRR as the RP and as the DR.
- `test/interop/mixed_assert_test.rb`: an Assert between `pim4rd` and
  FRR, each case won by one of them.
- `test/interop/rp_failover_test.rb`: RP failover through FRR's BSR, a
  graceful stop and a crash (step 5d).

CI runs them in the `interop` job, on Ubuntu's FRR package. On ospflab,
AppArmor confines a native `pimd`, so the tests run FRR's image there,
`quay.io/frrouting/frr:10.7.1`, its container's namespace taken into
the lab with `ip netns attach` (`test/interop/frr_ns.rb`).

## Section 3's phases

The topology of `test/kernel/forwarding_test.rb`:

```
src --sa/da-- D --dr/rd-- R --rl/lr-- L --lb/ba-- rcv
              D ---------dl/ld------- L
```

R is the RP, with 10.9.9.9 on its loopback. L has a static join for
239.1.1.1 on `lb`. `rl` delays 125 ms, so the RP tree's copy of a packet
reaches L after the source tree's. The source sends 60 packets, one
every 0.25 s.

- **FRR as the RP.** D registers to FRR. FRR joins S, and its
  Register-Stop moves D's Register machine to Prune. L moves to the
  source tree. Every kernel entry at D and L is the one `pim4rd` asked
  for. Every packet but the first arrives once. FRR does not forward
  the first Register's packet: see below.
- **FRR as the DR, upstream of the switch.** FRR registers to `pim4rd`
  at R. L moves to the source tree through FRR, with RPF'(S,G) 10.5.0.1
  on `ld`, and FRR forwards S on `dl`. All 60 packets arrive, each once.

**A late move at L.** One run in twelve of the FRR-as-DR case, on a
loaded ospflab, got packet 3 twice and lost packet 4. L's log put its
SPT bit 0.61 s after its (S,G) Join; in the passing runs it came
0.11 s after, 21 ms after the wrong-VIF upcall. The likely sequence,
from L's log and the kernel's rate limit (`docs/kernel.md`, "A packet
on the wrong VIF"), not captured:
- L acted on packet 3's upcall about 0.3 s late, after packet 3's copy
  had come down the RP tree: packet 3 twice.
- Packet 4 reached `ld` inside the 3 s rate limit, and was dropped with
  no upcall.
- Packet 4's RP-tree copy came after the entry had moved to `ld`, and
  was dropped too.

So a move later than the RP tree's extra delay, 125 ms here, can double
a packet, and one later than a packet interval as well can lose one.
The test keeps its strict check.

## An Assert

```
src --- bsrc --- A (pim4rd), B (FRR)
                  \       /
                    bmid --- C1 (pim4rd) --- rcv1
                        \--- C2 (pim4rd) --- rcv2
```

`bsrc` and `bmid` are bridges; each router's interface on `bmid` is
`mid`. A and B both reach S on `bsrc`, by a
connected route. The group is SSM, 232.1.1.1. C1's route to S goes
through A, and C2's through B. C1 joins first, and the source sends 240
packets, one every 0.25 s. Once FRR's (S,G) has its SPT bit, C2 joins
through B. Both A and B then forward on `bmid`, and the Assert begins.

- **pim4rd wins, on the address.** Both assert preference 0 and metric
  0, and A has the higher address on `bmid`.
  - A is the winner.
  - FRR is the loser, and names A.
  - `show ip pim assert-winner-metric` reads A's Assert as RPT `no`,
    preference 0, metric 0 and A's address. That is what A sent, read
    off the wire by FRR.
  - C2 joins A.
  - Nothing is lost at either receiver.
  - FRR goes on forwarding as the loser (below), so `rcv1` gets
    doubles. The test reports them and does not fail on them.
- **FRR wins, on the preference.** A's file gives its connected routes
  preference 5.
  - A is the loser, and reads FRR's Assert as `{0,0,0,B}`.
  - FRR is the winner.
  - A takes `mid` out of its olist.
  - C1 joins B.
  - Nothing is lost, and the last 20 packets come once at each
    receiver.

## RP failover through FRR's BSR

```
src --sa/da-- D --dr/rd-- R --rl/lr-- L --lb/ba-- rcv
              D --df/fd-- B --fl/lf-- L
```

D, R and L are `pim4rd`. B is FRR: the BSR, and a C-RP at priority 100
for 239.0.0.0/8. R is the RP, a C-RP at priority 10 for the same range.
L stays on the RP tree (`spt_switch: never`), so the RP's loss shows in
delivery. The BSR stays up, so each case times the RP alone, as the
design asks. Packets go every 0.5 s, numbered.

**R must hold L's Join before the traffic starts.** B, the BSR, is L's
neighbor, and R hears B's Bootstrap only through D or L. So L can take
R as RP(G) before R does. L's Join(*,G) then reaches R while R's RP(G)
is still B, and R drops it, as RFC 7761 4.5.1 asks (`rp_mismatch`).
L sends it again only after t_periodic, 60 s. Until then R's olist for
G is empty: R answers D's first Register with a Register-Stop, and the
RP tree delivers nothing. Captured on ospflab in 3 runs of 8: R took
one Register, sent the Register-Stop 6 ms later, and forwarded nothing;
the receiver got nothing until B took over after the failure. The same
loss failed CI's interop job on `develop-pim4r` at ec9ab96. So each
case also waits for R's RP-Set and for R's (*,G) joined on `rl`, up to
75 s. With that wait, 10 runs of 10 passed; one met the race and
waited 60.0 s for L's periodic Join.

Each case waits until traffic flows through R, then stops R's
`pim4rd`. It times, after the failure:
- when D and L take B as RP(G) from B's Bootstrap;
- when L's (*,G) Join moves to B, and D's Registers;
- when FRR's BSR drops R; this is when a poll by `vtysh` in the
  container first saw it, so it only bounds FRR;
- the packets lost: one run, and none twice.

**A graceful stop** (TERM). R sends its C-RP-Adv with holdtime 0, then
its Hellos with holdtime 0 (RFC 5059 3.2). FRR's BSR drops R and sends
its Bootstrap at once (3.3). D and L took B 1.05 to 1.84 s after the
stop, L's Join and D's Registers with them, and 3 packets were lost:
FRR 10.5.1 and 10.7.1 on ospflab. On a machine at load 100 they took
B at 3.1 s, and 6 packets were lost. The test allows 5 s.

**A crash** (KILL). R sends nothing more, and its kernel's routes go
with its socket, so delivery stops at once. FRR's BSR keeps R until its
holdtime, 150 s, has run out since R's last C-RP-Adv (3.3). The test
reads when that was from R's `show.bsr` just before the kill. D and L
took B 1.0 to 3.7 s after the holdtime ran out at the BSR, and
delivery came back with them. Meanwhile:
- D's Register-Stop timer ran out after 46 to 81 s, and D registered
  to the dead R again (RFC 7761 4.4.1);
- L lost R as a neighbor after 92 to 98 s, R's Hello holdtime, and
  its (*,G) Join had no upstream until B's Bootstrap came.

The test allows from 1 s before the holdtime runs out to 8 s after.

## What FRR does

Three behaviours, measured and read in FRR's source at `frr-10.7.1`,
and a fourth in 10.5.1. None is in `pim4rd`. The tests allow for each
and say so.

### The first Register's packet is not forwarded

As the RP, FRR does not send on the packet inside the first Register.
`pim_register.c` leaves it to the kernel ("This is taken care of by the
kernel for us"). Captured: the first Register reached R on `rd`, and
nothing left R on `rl`. Packet 1 was lost in every run. `pim4rd`
forwards a Register's packet itself, after 4.4.2's checks
(`docs/kernel.md`, "A Register at the RP").

### The SPT bit waits for a packet or a 31 s wheel

FRR sets an (S,G)'s SPT bit on a `NOCACHE` or wrong-VIF upcall
(`pim_mroute.c`), or from its keepalive wheel, which runs every 31 s
(`pim_upstream_init`, `wheel_init(..., 31000, ...)`). An (S,G) whose
entry a Join installed before any data waits up to 31 s for its bit.
Without it, FRR's CouldAssert is false (4.6.1), so it loses to any
Assert. Measured in fourteen Assert runs on ospflab, 10.5.1 and 10.7.1:
FRR showed `T` within 0.9 s of the data in seven, and after 25.7 to
31.7 s in the other seven.
I have not found what decides which. So the Assert test waits up to
40 s for FRR's SPT bit before C2 joins.

### A sparse-mode loser keeps forwarding

As the loser, FRR keeps the interface in its kernel entry.
- `pim_macro.c` takes a lost Assert out of the olist macros, as 4.6.1
  asks.
- `pim_ifassert_winner_set` (`pim_assert.c`) applies the change to the
  kernel's entry only for dense mode ("Dense mode manages its OIL
  directly..."). Nothing in `pim_assert.c` recomputes a sparse entry's
  olist.

Measured in every run where `pim4rd` won: FRR was LOSER on `mid`, with
`mid` still in its `show ip mroute` olist. C1 got each packet twice
until the end of the run. I do not know whether a later event in FRR,
a Join or a timer, would recompute the olist. None came in 60 s.

### B's own receiver

B is a receiver itself, with `ip igmp join-group` on `bl`. FRR 10.5.1,
CI's package, did not join when the line was in its file: `show ip
igmp join` stayed empty, and with no olist the SPT bit never came. The
file is read before `bl` exists. The same line given with `vtysh` once
`bl` was up joined at once, on 10.5.1 and 10.7.1, so the test gives it
then.

## pim4rd fixes the tests found

- **The kernel's order** (`docs/kernel.md`). With FRR as the DR, R sent
  some packets twice. The Register was handled before the native
  packet's upcall, which reached `pim4rd` on another socket. Upcalls now
  come first.
- **A packet nobody wanted yet** (`docs/kernel.md`). A receiver that
  joined while S already sent waited up to 10 s: the kernel held S's
  packets in an unresolved entry. `Core` now lets it go when `Tree`
  comes to want the packets.
- **No route, said when there was one.** A's (S,G) state went with its
  lost Assert, and `pim4rd` logged `rpf_missing`, "no route to S", with
  a connected route to S. `rpf_missing` now comes only when the RPF
  interface is missing. `test/unit/daemon/core_forwarding_test.rb`
  holds it.

## Running them

```sh
sudo env "PATH=$PATH" bundle exec ruby -I. test/interop/forwarding_test.rb
sudo env "PATH=$PATH" bundle exec ruby -I. test/interop/mixed_assert_test.rb
sudo env "PATH=$PATH" bundle exec ruby -I. test/interop/rp_failover_test.rb
```

The crash case takes about four minutes.

They need `ethtool`. `PIM4R_FRR=native` or `image` picks how FRR runs;
otherwise native when it can (`test/interop/lab.rb`). Without root or
FRR a case omits, unless `PIM4R_REQUIRE_FRR=1`: then it fails.

# The behaviours

`PIM::Behaviour` is a neighbor that misbehaves over time: the faults a
single message cannot show. It is step 6b of routescope's
`docs/design/pim-sm.md`, beside `PIM::Fault`, the catalog of crafted
messages (`docs/fault.md`). ldp4r's `LDP::Behaviour` is built the same
way.

A Behaviour runs a correct `Daemon::Core` inside. It answers the calls a
Core does (`start`, `receive`, `tick`, `next_due`, the views), so
whatever runs Cores runs it the same: the tests' LANs now, `pim4r-sim`
later. Its script acts `after` seconds from `start`, and again every
`period` for the scripts that repeat. From its first act on, it changes
what the Core sends, or adds to it.

```ruby
x = PIM::Behaviour.new(:assert_win, group: '239.1.1.1', after: 10,
                       config: config, clock: clock, mrib: mrib)
x.start
x.receive('eth1', packet)
x.tick
```

`adopt` takes over a Core already running, as `pim4r-sim`'s
`/api/behave` will, and counts `after` from then.

## The scripts

| Script | What the neighbor does | What we must do | RFC | Repeats |
| --- | --- | --- | --- | --- |
| `silent` | stops sending Hellos | the neighbor goes at holdtime, the DR is chosen again, Joins go to the new RPF neighbor | 7761 4.3.2 | |
| `restart` | changes its GenID | a triggered Hello and our Joins to it at once | 7761 4.3.1, Figures 5 and 6 | |
| `goodbye` | sends a Hello with holdtime 0, then its Hellos as before | the neighbor removed at once | 7761 4.3.1 | |
| `dr_grab` | sends a higher DR priority | it becomes DR, and registers move to it | 7761 4.3.2 | |
| `no_override` | prunes on a LAN where we still want the group, and never overrides | our Join within the override interval | 7761 4.5.1 | 60 s |
| `assert_win` | asserts onto our LAN with a better metric | we lose the assert and stop forwarding for 180 s | 7761 4.6.1 | 177 s |
| `no_register_stop` | as RP, takes Registers and never stops them | the DR keeps encapsulating | 7761 4.4.1 | |
| `wrong_rp` | joins (*,G) toward another RP | the Join dropped, its Prunes kept | 7761 4.5.1 | 60 s |
| `bsr_take` | a C-BSR with a higher priority | it is elected, its RP-set used | 5059 3.1 | 60 s |

What each script sends:

- **`restart`** rewrites the GenID of every Hello, one more than the
  Core's, and sends one at once. The Core keeps its state: the wire
  shows a restart, the router did not lose what it knew.
- **`dr_grab`** gives the Core itself the new priority (`priority`,
  2^32 - 1 by default), so the Core acts as DR too and registers a
  source on the LAN. `Core#dr_priority` elects the DR again and sends a
  Hello at once.
- **`no_override`** sends Prune(*,G) for `group` to `upstream`, toward
  RP(G) or `rp`, and drops the Core's Join/Prunes that join `group`.
- **`assert_win`** sends an Assert with preference and metric 0: for
  (*,G), with the RPT bit, which every (*,G) Assert carries (4.6.2),
  or for (S,G) with `source`. It repeats every Assert_Time less
  Assert_Override_Interval, 177 s, as a winner does (4.6.1).
- **`wrong_rp`** sends Join(*,G) toward `rp`, not RP(G), and, with
  `source`, a Prune(S,G,rpt) in the same entry.
- **`bsr_take`** sends Bootstraps of its own at BSR priority 255, every
  BS_Period, its RP-Set one RP for 224.0.0.0/4 (`rp`, its own address
  by default), and drops the Core's own Bootstraps.

## What the tests found

`test/unit/behaviour_test.rb` runs each script on a LAN of Cores and
checks what the RFC expects of them. Two things it shows:

- An assert winner must reach the RP by another interface. With its
  route to the RP over the LAN itself, the Core inside the winner
  joined upstream on the LAN, and that Join took the loser back to
  NoInfo (4.6.2, "Receive Join(*,G) on interface I").
- A loser does not stay a loser for long once the LAN's downstream
  routers join the winner: its (*,G) on the LAN expires, and with it
  CouldAssert(*,G,I) and its Assert state. The test checks that the
  loser stopped forwarding onto the LAN and that the Joins stay with
  the winner while it asserts.
- `no_override`'s filter shows only with the Behaviour alone
  downstream. With another router joining on the LAN, the Core inside
  hears its Joins and holds back its own (Join suppression, 4.5.7), so
  it would not override in any case. Alone, its periodic Join would
  bring the LAN back into the upstream's (*,G); the filter keeps it
  out.

Twenty breaks of `pim/behaviour.rb` were each caught. The first run
missed three, and each now has a test: a later Hello with the old
GenID, a Join of the Core's under `no_override`, and a Bootstrap of
the old BSR's that the Core would prime a new neighbor with (RFC 5059
3.5).

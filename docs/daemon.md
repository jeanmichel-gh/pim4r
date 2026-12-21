# pim4rd and pim4r-cli

`pim4rd` is pim4r's PIM-SM router (routescope `docs/design/pim-sm.md`,
"The daemon, pim4rd"). `pim4r-cli` reads it over its API.

It has:
- PIM's messages on each interface (step 4f);
- its neighbors and DR;
- the trees, with Joins, Prunes, Registers and Asserts;
- the MRIB from the kernel's routes;
- the kernel's multicast forwarding (step 4g): a VIF per interface, an
  entry per (S,G), the upcalls, and the Registers it forwards itself
  after 4.4.2's checks.

Step 4h adds `pim4r capture`.

## Running it

```sh
sudo pim4rd -f r1.yml
pim4r-cli show.neighbors
```

pim4rd needs root, or `CAP_NET_RAW`, for its raw sockets.

Only one pim4rd runs in a network namespace. It holds the abstract
socket `@pim4r-proto-103` as a lock, and a second pim4rd exits with
status 1.

On INT or TERM, pim4rd sends a Hello with Holdtime 0 on each interface
before it exits (RFC 7761 4.3.1). Its neighbors then forget it at once.

```
Usage: pim4rd -f FILE [-s NAME] [--log FILE] [-d] [-v] [-h]
```

`-s` names the API socket. Without it, pim4rd takes the file's
`socket`, then `$PIM4R_SOCKET`, then `@pim4rd`. A name that starts with
`@` is in the abstract namespace, so each network namespace has its
own. `pim4r-cli -s` takes the same names.

## Its file

The file is YAML. pim4rd refuses any key it does not know, and names
that key. Only `interfaces` is needed.
`pim/daemon/config.rb` has every key with its default.

```yaml
interfaces:
  eth1: { address: 10.0.12.1, dr_priority: 9 }
  eth2: { address: 10.0.98.1, igmp: true }
  eth3: { address: 10.0.97.1, igmp: { version: 2, query_interval: 60, policy: strict, max_groups: 100 } }
addresses: [10.255.0.1]
static_rps:
  - { group: 239.0.0.0/8, rp: 10.255.0.1 }
candidate_bsr: { address: 10.255.0.1, priority: 64 }
candidate_rp: { address: 10.255.0.1, groups: [239.0.0.0/8] }
static_joins:
  - { interface: eth2, group: 232.1.1.1, source: 10.0.99.50 }
  - { interface: eth2, group: 239.1.1.1 }
producers:
  89: { kind: ospfd, socket: /run/ospfv2/ospfd.sock }
```

`igmp` runs IGMP's router side on the interface (`docs/igmp.md`, "In
pim4rd"); it is off unless the file says so. `true` takes the
defaults; a mapping may give `version` (3 or 2), `older_hosts`
(whether v1 and v2 hosts are heard, true), section 8's timers
(`robustness`, `query_interval`, `query_response_interval`,
`last_member_query_interval`, `last_member_query_count`,
`startup_query_interval`, `startup_query_count`), the receive `policy`
(`rfc`, `strict` or `lenient`) and `max_groups` (0 for no limit).
A time the router's Queries cannot carry is refused at start: in v3
the Query Interval needs a QQIC, so 129 s is refused and 128 s taken;
the Query Response and Last Member Query Intervals need a Max Resp
Code, in v2 tenths up to 25.5 s.

`static_joins` are local members beside IGMP's. Each one is a group on
an interface of pim4rd's, and an SSM group also names its source. On a
group IGMP also has, the router forwards what either asks for.

`addresses` are the router's other addresses, a loopback's for
example. `show.rp`'s `i_am_rp` and the RP's checks read them.

`candidate_bsr` and `candidate_rp` make the router a candidate BSR and
a candidate RP (RFC 5059). Each names one of the router's addresses.
The defaults are RFC 5059's: a BSR priority of 64 and a hash mask
length of 30; an RP for 224.0.0.0/4 with priority 192 and holdtime
150 s. Every router reads the BSR's Bootstraps, a candidate or not
(`docs/bsr.md`).

## What it reads and sends

Each PIM interface has a raw socket of protocol 103. That socket is:
- bound to its interface with `SO_BINDTODEVICE`;
- joined to ALL-PIM-ROUTERS, 224.0.0.13, there;
- set to TTL 1, with multicast loop off.

It reads the PIM packets that arrive on that interface, unicast ones
included, and nothing from the other interfaces.

One more raw socket, bound to no interface, sends the unicast
Registers, Register-Stops and C-RP-Advs. It names their source with `IP_PKTINFO`,
so a Register-Stop leaves from the RP's address. The kernel gives this
socket a copy of every PIM packet too, and pim4rd drops those copies.

Only the Runner's thread touches the protocol state (`CLAUDE.md`, "Time
and execution"). It is the one owner of each interface's
`PIM::Neighbors`, of the one `PIM::Tree`, and of the events. The socket
readers, the API and the route monitor only push work to it. A packet
that raises is logged, and the loop goes on.

pim4rd checks what it receives with `PIM::Validation`. A finding
becomes an event. A message that the policy discards goes no further,
and neither does a message of a type that no machine reads, such as
PIM-DM's Graft. The Hello that must come before a router's first
Join/Prune or Assert on an interface (4.3.1) goes out before it.

## The kernel's forwarding

pim4rd holds the kernel's multicast routing table, its controller,
with `MRT_ASSERT` on and a packet on a wrong VIF sent up whole. One
program in a network namespace may hold it: pim4rd exits when another,
FRR's pimd for one, holds it first.

`docs/kernel.md`, "What pim4rd forwards", says the rest:
- a VIF per interface, in the file's order, and the register VIF;
- an entry per (S,G) the kernel asks about, as `Tree` says, set again
  after every change;
- the Registers it sends for the DR, and the Registers' packets it
  sends itself at the RP, never through the kernel's register VIF;
- the first packet on the source tree, sent on by pim4rd since the
  kernel dropped it;
- the counters, read every 10 s, which keep `Tree`'s Keepalive Timers
  running.

## The MRIB

The MRIB is `PIM::KernelMrib` (`docs/kernel.md`):
- the routes, their interfaces and next hops are the kernel's;
- the preference is by `rtm_protocol`, and `preferences` in the file
  adds to the defaults or changes them;
- the metric is the producer's own, asked of ospfd or isis4rd through
  `producers`.

When a route has no preference or no metric, `Tree` sends no Assert on
it and yields instead (`docs/kernel.md`, "An unavailable preference or
metric").

pim4rd opens a netlink socket for route, nexthop and link messages
before it reads any route. On each message it forgets what it read,
and `Tree` runs again on the new routes. A burst of messages makes one
refresh. When the kernel drops messages (`ENOBUFS`), pim4rd reads the
routes again.

## Its API

pim4rd's API is one JSON object per line, in each direction, on a
Unix socket. bgp4rd, isisd and ldp4rd answer in the same form.

| Method | Answers |
| --- | --- |
| `api.info` | the version, the methods and the event kinds, for routescope's contract |
| `show.neighbors` | each neighbor, by interface: its GenID, DR priority, holdtime, LAN Prune Delay and secondary addresses; `interface=` for one interface |
| `show.interfaces` | each PIM interface: its address, DR, GenID, Hello timer and VIF number |
| `show.rp` | the RP mappings, `static` or from the `bsr` with `expires_in`, and whether this router is the RP |
| `show.bsr` | the BSR followed, its priority and the machine's state; our candidacies; at the BSR, its C-RP-Set; the Bootstraps dropped, by reason |
| `show.rpf` | for each source and RP in use, or `address=`: the route, the RPF interface and neighbor, the preference and the metric; `unavailable` says why one is missing |
| `show.mroutes` | each (\*,G), (S,G) and (S,G,rpt): upstream state and timers, downstream interfaces, Asserts, the Register state, the olist; `group=` for one group |
| `show.mfc` | each kernel entry pim4rd set, `asked`, beside the kernel's own, `kernel`, with its counters; `same` when they agree; an entry of the kernel's alone has `asked` null, an unresolved one `iif` null; `group=` for one group |
| `show.configuration` | the file as pim4rd read it, defaults included |
| `show.igmp_interfaces` | each IGMP interface: its version, the querier and whether it is this router, when the other querier expires and the next General Query is due, the timers in use, the policy, `max_groups` and the number of groups; `interface=` for one |
| `show.igmp_groups` | each group on each IGMP interface: its mode, group timer, compatibility mode, last reporter, whether it is SSM, its sources with their timers and whether each is forwarded, and the membership given to PIM; `interface=`, `group=` |
| `show.igmp_stats` | by interface: the messages received and sent, by version and type, those dropped, the link-local records left out, and the findings, by name |
| `clear.igmp` | `interface=` and maybe `group=`: that group's state dropped, or every group's, and a General Query from the querier; answers how many groups went |
| `show.policy` | the policies in use, the file's beside them, and whether they differ: today `spt_switch` |
| `policy.spt_switch` | `value=first_packet` or `value=never`: SwitchToSptDesired's policy changed while pim4rd runs (RFC 7761 4.2.1); answers the value, the one before and the file's |
| `events.subscribe` | a stream of events: `kinds=`, `since=` |

Times are seconds from now. Later steps add `config.*` and
`clear.mroutes`.

The event kinds are `neighbor`, `dr`, `join_prune`, `mroute`,
`register`, `assert`, `mrib_unavailable`, `finding`, `mfc` (an entry
set or removed), `spt` (an (S,G) on the source tree), `rpf_missing`
(an entry removed, no route), `bsr` (the BSR machine moved, a new BSR,
or a Bootstrap or C-RP-Adv dropped), `rp` (an RP from the BSR added,
changed, removed or expired), `igmp` (a group joined, changed or left
on an interface, the querier changed, an older Query heard, a group's
compatibility mode or the timers in use changed, a group left out by
`max_groups`; its `data` has `interface` and `event`), `policy` (a
policy changed by `policy.spt_switch`: its `data` has the value, the one
before and the file's) and `overflow`.
IGMP's findings are of kind `finding`, with `protocol: igmp`.
Each event has bgp4rd's shape: `seq`, `time`, `level`, `kind`, `peer`,
`message` and `data`. pim4rd logs each one too.

## The SPT policy while it runs

`spt_switch` in the file says when a last-hop router leaves the RP
tree: `first_packet`, the default, or `never`, RFC 7761 4.2.1's
"infinite threshold". `policy.spt_switch` changes it while pim4rd
runs, as isisd's `policy.ti_lfa` changes TI-LFA, so a lab can hold its
traffic on the RP tree and then let it switch (routescope
`docs/design/multicast-sources.md`).

```sh
pim4r-cli policy.spt_switch value=never
```

```json
{
  "spt_switch": "never",
  "was": "first_packet",
  "file": "first_packet"
}
```

```sh
pim4r-cli show.policy
```

```json
{
  "spt_switch": "never",
  "file": {
    "spt_switch": "first_packet"
  },
  "changed": true
}
```

- The new policy is asked on the next packet of an entry not yet on
  the source tree. So `first_packet` after `never` switches on the
  next packet from the RP tree, and `never` after a switch leaves an
  entry on the source tree where it is.
- The file is not changed: `show.configuration` still answers the
  file's value, and a restart starts from it. To go back, set the
  file's value, which `show.policy` names.
- Each change is a `policy` event. The same value again is none.
- A value other than `first_packet` or `never` is refused, and nothing
  changes.

## Its answers

Recorded against FRR 10.7.1 in `test/interop/daemon_test.rb`'s lab, the
second case: pim4rd on veth0 with FRR, a static join of
(10.0.99.50, 232.1.1.1) on rcv0, and a static route to the source.

```sh
pim4r-cli show.neighbors
```

```json
[
  {
    "interface": "veth0",
    "address": "10.0.12.2",
    "uptime": 2.1,
    "expires_in": 4.0,
    "holdtime": 4,
    "dr_priority": 1,
    "genid": 248251375,
    "dr": false,
    "propagation_delay": 0.5,
    "override_interval": 2.5,
    "tracking": false,
    "secondary": []
  }
]
```

```sh
pim4r-cli show.rpf
```

```json
[
  {
    "address": "10.0.99.50",
    "route": "10.0.99.0/24 via 10.0.12.2 on veth0 proto 4 pref 1 metric 0",
    "interface": "veth0",
    "neighbor": "10.0.12.2",
    "pref": 1,
    "metric": 0,
    "protocol": 4
  }
]
```

```sh
pim4r-cli show.mroutes
```

```json
[
  {
    "kind": "sg",
    "source": "10.0.99.50",
    "group": "232.1.1.1",
    "upstream": {
      "state": "joined",
      "rpf": "10.0.12.2 on veth0",
      "join_timer": 57.9
    },
    "spt_bit": false,
    "olist": [
      "rcv0"
    ]
  }
]
```

The SPT bit stays false until data from the source comes (4.2.2). That
needs the kernel's upcalls of 4g.

Two events from `events.subscribe kinds=neighbor,join_prune since=0`,
each one line on the socket:

```json
{
  "event": {
    "seq": 2,
    "time": "2026-12-15T04:53:46.986Z",
    "level": "info",
    "kind": "neighbor",
    "peer": "10.0.12.2",
    "message": "veth0: neighbor 10.0.12.2 up",
    "data": { "address": "10.0.12.2", "interface": "veth0" }
  }
}
```

```json
{
  "event": {
    "seq": 3,
    "time": "2026-12-15T04:53:46.988Z",
    "level": "info",
    "kind": "join_prune",
    "peer": "10.0.12.2",
    "message": "send PIMv2, Join / Prune, length 34 on veth0 from 10.0.12.1",
    "data": {
      "interface": "veth0",
      "src": "10.0.12.1",
      "message": {
        "type": "join_prune",
        "upstream": "10.0.12.2",
        "holdtime": 210,
        "groups": [{ "group": "232.1.1.1/32", "joins": ["10.0.99.50"] }]
      }
    }
  }
}
```

## Tests

- `test/unit/daemon/`: the file, the Core on a manual clock (two
  routers on one LAN), the Runner, the sockets with fakes, the API and
  the program's refusals.
- `test/functional/programs_test.rb`: the API on its socket with the
  Runner's thread, `pim4r-cli`, and the event stream.
- `test/kernel/bsr_test.rb`: three pim4rds in network namespaces, as
  root, with no static RP. Each learns the RP from the BSR's
  Bootstraps, and a source's packets reach the receiver. The RP stops,
  and its mapping leaves the BSR and the last-hop router in under 2 s.
- `test/interop/daemon_test.rb`: `exe/pim4rd` itself against FRR's
  pimd, as root. Both sides become neighbors and elect the same DR.
  FRR forgets pim4rd at once on its goodbye. A static SSM join reaches
  FRR once a route to the source comes.

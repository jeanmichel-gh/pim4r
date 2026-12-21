# pim4r-flow, a multicast flow

`pim4r-flow` sends numbered UDP datagrams to a group, or listens to a
group on an interface and counts the numbers that come. It is the
measure behind routescope's delivery step (routescope
`docs/design/pim-views.md`, "Delivery per receiver", question 2):
routescope runs it from the `pim4r` image in a helper container that
shares a node's network namespace, with its arguments built from a
scenario step's keys.

```
usage: pim4r-flow send -g GROUP [-i IFACE] [-s ADDRESS] [-c N] [--interval S] [-p PORT] [--ttl N] [--run ID]
       pim4r-flow listen -g GROUP -i IFACE [-p PORT] [--seconds S] [--idle S] [--run ID]
       pim4r-flow receive [--socket PATH] [--empty-exit S]
```

## send

It sends `-c` datagrams, 100 by default, `--interval` seconds apart,
0.1 by default, to the group on UDP port 5000 unless `-p` says another,
with a TTL of 16 unless `--ttl` says another. `-i` names the interface
they leave by, and `-s` the source address. Without either, the
kernel's multicast route chooses.

Each datagram carries `pim4r-flow RUN SEQ`: the run, a hex word, and
its number, from 1. `--run` gives the run. Without it, the run is a
random one, printed on the first line.

```json
{"send":{"group":"239.7.7.7","port":5000,"interface":"eth0","count":20,"interval":0.01,"ttl":16,"run":"ab12"}}
{"sent":{"count":20,"seconds":0.211}}
```

## listen

It joins the group on `-i`, which it needs. Its socket is bound to the
group's address, so it takes datagrams sent to that group alone,
whatever else the node has joined. Once it has joined, it prints its
ready line. It then counts the datagrams of `--run`'s run, or of any
run without `--run`.

It prints its count, the `got` line, and exits on the first of:

- `--seconds`, 60 by default;
- `--idle` seconds with nothing new, once a datagram has come;
- TERM or INT. This is how routescope ends a listener after a step.

```json
{"listen":{"group":"239.7.7.7","port":5000,"interface":"eth0","run":"cafe"}}
{"got":{"seqs":[1,2,3],"count":3,"duplicates":[],"first_at":0.412,"last_at":0.437}}
```

`seqs` are in the order they came. `duplicates` are the numbers that
came more than once. `first_at` and `last_at` are seconds from the
ready line.

## receive

`receive` is a node's receiver: the groups a host on that node joins,
and the runs a scenario counts on them (routescope
`docs/design/igmp-views.md`, "One receiver per node"). routescope runs
one per node, in a sidecar container that shares the node's network
namespace, and gives it commands. It waits in one `IO.select` on its
sockets, with no timeout but the next watch's deadline. So an idle
receiver does not wake.

Its commands come on a Unix socket, `/run/pim4r-flow.sock` unless
`--socket` says another, one JSON object a line. Each is answered on
the same connection, in pim4rd's shape:

```json
{"id":1,"method":"join","params":{"interface":"eth0","group":"239.7.7.9","mode":"include","sources":["10.7.0.1"]}}
{"id":1,"result":{"membership":2,"changed":true,"replaced":1}}
{"id":2,"method":"watch","params":{"membership":2,"run":"ab12","count":30,"deadline":30}}
{"id":2,"error":"16 runs are watched at once, the limit; none is evicted","code":"limit"}
```

A refusal has a `code`: `invalid`, `limit` or `not_found`. Nothing
changes on a refusal. A request of the wrong shape (not an object, a
`method` that is no string, `params` that are no object, an
`interface` that is no string, `sources` that are no list) is
`invalid`. Anything else that goes wrong in one command is answered
with `internal`. No request ends the receiver or loses what it holds.

| Method | Params | Answer |
| --- | --- | --- |
| `join` | `interface`, `group`, `port` (5000), `mode` (`exclude`), `sources` | `membership`, `changed`, `replaced` |
| `leave` | `interface`, `group` | `left`: the membership's ID, or null |
| `list` | | `memberships` (with `age` in seconds), `watches`, `unwatched`, `limits` |
| `watch` | `membership`, `run`, `count`, `deadline` (seconds) | `watching`, `already` |
| `unwatch` | `membership`, `run` | `unwatched`, and `why` when it was not watched |
| `report` | `membership`, `run` | `counted`, or `unavailable` with the reason |

- **A membership** is one socket on one interface and group. The
  socket is bound to the group's address, so it takes that group's
  datagrams alone. Linux's `IP_MULTICAST_ALL` is off on it: on, a
  socket bound to a group takes that group's datagrams on every
  interface where anything on the node joined it. Off, it takes those
  of its own membership alone, so a membership on `eth1` counts nothing
  of a flow sent on `eth0`. `exclude` joins the group and blocks each source
  given (RFC 3678's `IP_BLOCK_SOURCE`). `include` joins each source
  given (`IP_ADD_SOURCE_MEMBERSHIP`), and needs one: an empty include
  is a leave. The kernel filters, not the receiver, and it sends the
  host's IGMP Reports.
- **A join of the same interface and group with another filter** opens
  the new socket first, then closes the old one. So the group never
  leaves the interface (RFC 9776 3.2: an interface's state is the merge
  of its sockets'). It answers a new ID, and the old one's watches end.
  The same filter again answers the same ID, `changed: false`.
- **A watch** counts one run on one membership, from the `watch` to its
  `report`, `unwatch` or deadline. It keeps two bitmaps of `count`
  bits: the numbers seen, and those seen again. So `received`, `lost`
  (as ranges, `"4, 8-9"`) and `duplicates` are exact, and a late copy
  of any number is a duplicate. A number outside 1 to `count` is added
  to `out_of_range`. A datagram of a run not watched is added to
  `unwatched` alone. A `watch` sent again answers `already: true`, so a
  watch whose reply was lost can be sent again.
- **A report** first reads every datagram already queued on its
  membership's socket, then ends its watch. So a datagram that came
  before the report counts, even when the report and the datagram are
  ready at once. That read is one pass of at most as many datagrams as
  the queue can hold (below), so a sender that never stops cannot hold
  the report, and the report is never a part of what was queued.
- **Every read of a socket is bounded the same way**: at most
  `SO_RCVBUF / 256 + 1` datagrams a pass, then the loop's next select.
  Linux admits a datagram while its queue is under `SO_RCVBUF`, counting
  each one's truesize. Measured on Linux 7.0: 221 datagrams of 26 bytes
  filled the default 212,992 bytes, about 964 each. So a pass is more
  than a full queue, 833 at the default, and a queue is FIFO: one pass
  reads every datagram queued when it began. Under a flood the loop
  goes on serving its clients, its other sockets and its deadlines. It answers `counted`, with `received`,
  `lost`, `duplicates`, `out_of_range`, `first_at` and `last_at`
  (seconds from the watch), `run` and `count`. Or it answers
  `unavailable`, with why: it was never watched, its deadline passed,
  it was unwatched, its watch was reported, or the membership is gone.
  Zero received is a `counted` answer, never `unavailable`.
- **`unwatch`** frees a watch's slot. It is idempotent: one not watched
  answers `unwatched: false`, `why: "not watched"`.

Its limits bound its memory:

| Limit | Value | Refused with |
| --- | --- | --- |
| Memberships | 64 | `limit`: "64 memberships on this node, the limit; 65 asked" |
| Sources in one membership | the kernel's `net.ipv4.igmp_max_msf`, read at each join (10 in a container) | `limit`, naming the sysctl |
| Watches at once | 16, over all its memberships; none is evicted | `limit` |
| A watch's `count` | 1 to 100,000 | `invalid` |
| A watch's `deadline` | 0.1 to 3600 s | `invalid` |

A watch of 100,000 is two bitmaps of 12.5 KB. Measured on ospflab
(2026-12-20, Ruby 3.3, `--disable-gems`): 19.6 MB resident when idle,
and 21.0 MB with 64 memberships and 16 watches of 100,000. With a
membership and nothing sent, its context switches did not move in 3 s.

Its stdout has a line when it starts, one per join and leave, and one
when it exits:

```json
{"receive":{"socket":"/run/pim4r-flow.sock","pid":42}}
{"join":{"membership":1,"changed":true,"replaced":null,"params":{"interface":"eth0","group":"239.7.7.9"}}}
{"leave":{"left":1,"params":{"interface":"eth0","group":"239.7.7.9"}}}
{"exit":"empty"}
```

It exits `--empty-exit` seconds after its last leave, 60 by default,
or after its start if nothing joins; or on TERM or INT, with
`"signal"`. Either way it closes its sockets, which leaves their
groups, and removes its Unix socket.

## Refusals

A refusal is one line, `{"error": "..."}`, with exit status 1. Nothing
is sent. pim4r-flow refuses:

- a group that is no IPv4 multicast address;
- an interface the node does not have;
- a run that is not a hex word;
- a count, interval, port, TTL or time out of its range;
- an option it does not know.

## Tests

- `test/unit/flow_test.rb`: the datagram's form, and each refusal.
- `test/unit/flow_receiver_test.rb`: the receiver on fake sockets.
  Requests of the wrong shape, each `invalid`, its membership and watch
  kept; an unexpected error answered `internal`. A
  join and its refusals; a change of filter opened before the old one
  is closed; a failed open changing nothing; the 65th membership and
  the 11th source refused; a watched run counted exactly, a late copy
  of an early number among 5000 a duplicate; zero received counted,
  a run never watched unavailable; a deadline passed; the 17th watch
  refused; `unwatch` freeing a slot and answering twice; 16 setups
  rolled back leaving room; a leave or a change of filter ending its
  watches; the empty exit.
- `test/kernel/flow_receive_test.rb`, as root: `receive` in a
  namespace on two bridges, a sender on each, the first with two
  addresses. A watched run counted exactly; a membership on `eth1`
  counting nothing of a flow on `eth0`, the same group and port joined
  on both; a report counting the datagrams queued while the receiver
  was stopped, the report ready in the same select; three senders with
  no pause, a `list` and a report each answered within 0.5 s (measured
  with the bound: 1 to 4 ms and 43 to 46 ms; without it, 1.35 to 3.1 s); an include filter taking its source alone, and an
  exclude filter blocking one, through the kernel; a change of filter
  ending the old watch; an idle receiver not woken in 3 s; TERM ending
  it and removing its socket.
- `test/kernel/flow_test.rb`, as root: on a bridge in namespaces, the
  listener of the group gets every datagram once and in order, and the
  listener of another group on the same host and port gets none. A
  listener with `--run` counts its own run alone. `--idle` ends a
  listener once the flow stops. TERM ends one with its count.

Each of these was broken in the code to see its test fail: the bind to
the group, the run's filter, the TERM handler, `--idle`, and the
sending interface. For `receive`: one bitmap instead of two, no watch
limit, no source limit, the old socket closed before the new one
opens, a report that does not end its watch, a 0.2 s poll in its
select, an include filter joined as an exclude, `IP_MULTICAST_ALL`
left on, a report that does not read its queue first, and a read that
goes on until its socket is empty.

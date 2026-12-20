# pim4r-sim, the injector

`pim4r-sim` is one PIM neighbor on one interface, driven over HTTP. It
is well behaved, or it follows a `PIM::Behaviour` script
(`docs/behaviour.md`). Over the same API it also sends what a well
behaved neighbor never would: any message, each `PIM::Fault` catalog
entry (`docs/fault.md`), Joins and Prunes of its own, and Registers as
a DR sends them. It is step 7a of routescope's `docs/design/pim-sm.md`,
"The injector, `pim4r-sim`". ldp4r's `ldp4r-sim` is built the same way.

The neighbor is pim4rd's own `Daemon::Core`, on pim4rd's Runner and
sockets. So it says Hello, takes part in the DR election and the
Asserts, and follows the BSR as pim4rd does. It has no kernel, so it
forwards nothing. Its routes are the kernel's, read as pim4rd reads
them (`KernelMrib`, with the route monitor).

```sh
pim4r-sim --api 127.0.0.1:8080
curl -H 'X-PIM4R: routescope' -d '{"interface":"eth1","address":"10.1.0.9"}' \
     http://127.0.0.1:8080/api/neighbor
```

## The program

```
Usage: pim4r-sim [-f FILE] [--api HOST:PORT] [--log FILE] [-d] [-v] [-h]
```

The file has one key, `api`. The neighbor's own settings come with
`POST /api/neighbor`, not from a file, so pim4rd's keys in the file are
refused by name. The API listens on the loopback unless told otherwise.
On TERM or INT the neighbor stops as `POST /api/stop` stops it, then the
program exits.

## The API

Every POST needs the header `X-PIM4R: routescope`; without it the
answer is 403. **An action is taken from the loopback only**, whatever
the API binds: with `--api 0.0.0.0:8080` the reads answer anyone who
reaches it, and a POST from another address is refused, 403. The
header keeps a page of another site out; it is no guard against a
client on the segment, since `GET /` names it, and nothing here
authenticates one. A lab drives pim4r-sim with `docker exec`, so its
client is on the loopback. A body is a JSON object, and a key an action does not
take is refused by name. Answers are JSON. A request the caller can fix
is 400, with `error`. A state that refuses it for now is 409: a second
neighbor, or a script already running.

| Method and path | What it does |
| --- | --- |
| `GET /` | the version, the header, where actions come from (`loopback`), the actions with their keys, the reads |
| `POST /api/neighbor` | starts the neighbor |
| `POST /api/behave` | runs a script on the neighbor already running |
| `POST /api/bsr` | starts the neighbor again as a candidate BSR or RP, or neither |
| `POST /api/send` | one message, from a hash or as octets |
| `POST /api/fault` | one catalog entry to a receiver |
| `POST /api/join` | a Join or Prune of the neighbor's own, once or kept |
| `POST /api/register` | Registers, or Null-Registers, to an RP |
| `POST /api/stop` | the neighbor, or only its script, kept Joins or Registers, or the IGMP hosts |
| `POST /api/igmp/hosts` | starts IGMP hosts on an interface |
| `POST /api/igmp/join` | hosts join or leave a group |
| `POST /api/igmp/send` | one IGMP packet, from a hash or as octets |
| `POST /api/igmp/fault` | one IGMP catalog entry |
| `GET /api/igmp/hosts` | each host's groups and mode, and the IGMP sent and received |
| `GET /api/status` | the neighbor: its DR, neighbors, BSR state, RPs, kept Joins and Registers |
| `GET /api/sent` | what it sent, by message, with the sends and faults counted |
| `GET /api/received` | what it received, by message, the Register-Stops, the last 100 |
| `GET /api/events?since=N` | its events after sequence N |
| `GET /api/catalog` | the actions, the faults and the scripts with what each needs |
| `GET /api/info` | pim4rd's `api.info`, with each path as a method: the version, API 1, the paths, the event kinds and the last event's sequence, for routescope's contract |

### neighbor

`interface` and `address` are required. `dr_priority`, `hello_period`
and `holdtime` are the interface's, and `addresses`, `static_rps`,
`ssm`, `candidate_bsr` and `candidate_rp` the router's, as in pim4rd's
file (`docs/daemon.md`), and checked by the same code. `behaviour`
names a script, and the script's keys go beside it: `after`, `period`,
`group`, `source`, `upstream`, `rp`, `priority`, `bsr_address`. The
answer is the status row. A socket that will not open is 409, and
nothing is left running.

### behave

`name` and the script's keys. The script adopts the running Core and
counts `after` from now. `after` may be 0, so a script acts at once: a
`silent` neighbor from the start sends no Hello at all. A script that needs a key it was not given is
refused (`GET /api/catalog` lists what each needs). The answer has the
script's description, what the RFC expects of us, and the section.

### bsr

`candidate_bsr` and `candidate_rp`, each as in pim4rd's file, or
neither. A Core's candidacy is its file's, so the neighbor stops as
`POST /api/stop` would (a candidate's withdrawal, a Hello with Holdtime
0) and comes back with a new GenID. The rest of its file stays, and so
do its kept Joins and Registers.

### send

`message`, a hash as `to_hash` gives it (`docs/building-objects.md`),
or `octets` in hex, sent as they are. It goes to ALL-PIM-ROUTERS on the
interface unless `to` names an address. A Register, a Register-Stop and
a C-RP-Adv need `to`. The answer has the octets in hex and their type.

### fault

`case`, a catalog name, and `to`, the receiver, which the entries name
in their messages. It goes where the entry says: ALL-PIM-ROUTERS, the
receiver, or another address. The answer is what the receiver must do:
the finding, the action, whether it escalates, and the RFC's section.

### join

`group` and `upstream`. Without `source` it is (*,G), toward `rp` or
the Core's RP(G). With `source` it is (S,G), and with `rpt` too
(S,G,rpt). `prune` makes it a Prune, `holdtime` sets its holdtime
(210 s by default). With `keep` it is sent again every 60 s, t_periodic,
until `POST /api/stop` with `joins`. The Join goes beside what the Core
sends; the Core's own state does not change.

### register

`source`, `group` and `rp`. `count` Registers (1 by default), the first
now, then one every `interval` seconds (1 by default). Each carries a
whole IPv4 packet from `source` to `group`, UDP to port 5001, with the
payload `pim4r-sim N`. With `null`, Null-Registers. `border` sets the
Border bit. What the RP answers is in `GET /api/received`.

### stop

With no key, the whole neighbor: a candidate's withdrawal, Hellos with
Holdtime 0, and its socket closed. With `script`, only the script, and
the Core goes on. With `joins` or `registers`, only those kept. With
`igmp`, only the IGMP hosts: each leaves its groups at once, and the
IGMP sockets close. The program's own stop does that too. A leave is
sent if it can be: one the socket refuses, an interface gone down, is
an `igmp` event with `event: leave_not_sent`, and the other hosts
still leave and the sockets still close.

## IGMP

pim4r-sim also acts as IGMP hosts, and sends any IGMP packet: IGMP's
step 4b (routescope `docs/design/igmp.md`, "In `pim4r-sim`"). It needs
no PIM neighbor. Each host is an `IGMP::Host` (`docs/igmp.md`) with an
address of its own, on the interface's subnet but on no interface: a
lab's thousand receivers in one container.

**Its socket.** Each interface's IGMP goes through one `AF_PACKET`
socket of the IP protocol (`pim/sim/igmp_io.rb`), opened by the first
action on that interface. Measured on Linux 7.0 in two namespaces:

- It sends the packet as written. A raw IP socket would not: the kernel
  fills in a source of 0.0.0.0, which `zero_source` needs kept.
- It hears every IGMP packet on the link, a Query to a group no host
  here joined included. A raw IP socket hears a group only when the
  interface joined it, and then the kernel would report that group
  itself, from the interface's address.
- It sends to multicast addresses only, to the group's link address
  (RFC 1112 6.4). A unicast one would need ARP, so it is refused.

What the hosts hear is checked as a host checks it (`Validation`, role
`:host`); a Query to 224.0.0.2, for one, is dropped. A packet from one
of its own hosts is not heard from the socket, which does not give back
what it sent. Instead a v1 or v2 Report of one host goes to the other
hosts on its interface once its socket has sent it, as the LAN carries
it (RFC 2236 3): the first to answer a Query suppresses the others'
answers, and a host suppressed no longer reported last, so its leave
sends no Leave. A Report the socket failed to send was heard by no one,
and suppresses nothing; nor does it stop the other packets due at the
same time, whose hosts' timers are spent: each is still sent, and the
first error is logged. `igmp/join` joins its hosts one by one, in
their order, each one's Reports sent before the next joins. A v3
Report is not given to them, since a host takes none (RFC 9776 7.2.2).
A packet of `igmp/send` or `igmp/fault` is for the routers: the hosts
here do not hear it.

### igmp/hosts

`interface` and `address`, the first host's; `count` hosts (1 by
default, at most 1000 in all) from that address up. Each is joined to
nothing. An address already a host is 409.

### igmp/join

`group`, and which record (RFC 9776 3.1, one socket per host):

- no other key: any source, `EXCLUDE {}`;
- `sources`, a list: `INCLUDE` them; with `exclude`, `EXCLUDE` them;
- `leave`: `INCLUDE {}`, the group left.

`hosts`, a list of addresses, picks the hosts; every host by default.
Each host sends its State-Change Report at once and again Robustness
times (5.1); in v1 or v2 mode, the older Report or Leave. The answer
has the record and how many packets went now.

### igmp/send

`interface`, `from`, and `message`, a hash as `to_hash` gives it
(`{"type": "report", "version": 2, "group": "239.1.1.1"}`), or
`octets` in hex, sent as they are. It goes where its type goes (a v3
Report to 224.0.0.22, a Leave to 224.0.0.2, a General Query to
224.0.0.1, any other to its group) unless `to` names a group. `ttl` is
1 and the Router Alert is on, unless `ttl` or `router_alert: false`
say otherwise.

### igmp/fault

`case`, a name of `IGMP::Fault`'s catalog, `interface` and `from`, the
peer. The packet is the entry's whole, its source and destination
included: `zero_source` comes from 0.0.0.0. The answer is what the
receiver must do, and whether the entry is for a router or a host.

### GET /api/igmp/hosts

Each host: its address, interface, compatibility mode (1, 2 or 3) and
its groups with their mode and sources; then what was sent and received,
by kind. A host's change of mode is an event of kind `igmp`.

## Its tests

- `test/unit/sim/`: the file, the program's options, the HTTP API and
  each action and refusal, with the socket faked; an action from an
  address other than the loopback refused, over a real socket.
- `test/functional/sim_test.rb`: the injector and a pim4rd Core on one
  LAN in memory, on a manual clock: each the neighbor of the other, a
  kept Join holding the Core's state, the RP stopping Registers, a
  fault's finding, `dr_grab` and a goodbye.
- `test/unit/sim/igmp_test.rb`: the IGMP hosts, their Reports,
  retransmissions and answers to Queries, a v2 Report suppressing the
  other hosts' and one not sent suppressing nothing nor stopping the
  others due with it, the packets sent as given, the catalog's entries, the
  stop, a stop whose sends fail, and each refusal, with the socket
  faked and the clock manual.
- `test/kernel/sim_test.rb`: the program against `exe/pim4rd` over real
  sockets, each in a network namespace, driven over HTTP. Root.
- `test/kernel/sim_igmp_test.rb`: the IGMP hosts against `pim4rd` the
  same way: two hosts join, one leaves and the other answers pim4rd's
  Group-Specific Query, so the group stays, then it goes 2 s after the
  last; the hosts answer a General Query after `clear.igmp`; a source of
  0.0.0.0, a Report without the Router Alert and a bad checksum reach
  pim4rd as written; and the stop's leaves. Root.

Each of 26 changes to the injector, the API and the file was caught by
these tests, the root test aside (`git log` has the list).

The fault matrix against `pim4rd` (`docs/fault-matrix.md`) is driven
through this API too.

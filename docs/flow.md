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
- `test/kernel/flow_test.rb`, as root: on a bridge in namespaces, the
  listener of the group gets every datagram once and in order, and the
  listener of another group on the same host and port gets none. A
  listener with `--run` counts its own run alone. `--idle` ends a
  listener once the flow stops. TERM ends one with its count.

Each of these was broken in the code to see its test fail: the bind to
the group, the run's filter, the TERM handler, `--idle`, and the
sending interface.

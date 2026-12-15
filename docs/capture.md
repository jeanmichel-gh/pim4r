# pim4r capture

PIM captured next to a router and dissected, one JSON line per frame,
for routescope's packet pane. The design is routescope's
`docs/design/pim-sm.md`, "What routescope's contract asks". It is built
as ldp4r's and bfd4r's helpers are.

```sh
pim4r capture --protocol pim -i eth1              # tcpdump on eth1
pim4r capture --protocol pim -r capture.pcap -c 10   # a pcap file, the first 10 packets
pim4r capture --protocol pim -r - < capture.pcap     # a pcap stream on stdin
```

| Option | What |
| --- | --- |
| `--protocol NAME` | `pim`, IP protocol 103; needed |
| `-i IFACE` | where tcpdump captures, `eth0` by default |
| `-r FILE` | a pcap file, or `-` for stdin, in place of tcpdump |
| `-f EXPR` | tcpdump's filter, in place of the protocol's (below) |
| `-c N` | stop after N packets |

`--protocol` is the entry of routescope's capture menu. One image is to
serve two entries, `pim` and `igmp`, each with its own filter, so both
can run side by side and each packet comes once, under its own
protocol. `igmp` is refused until IGMP is built, after PIM-SM's step 5
(routescope `docs/design/igmp.md`). With no `--protocol` the helper
refuses to start, so a profile that forgot the selector shows it.

A first word `capture` is the subcommand. routescope runs every capture
image as `IMAGE capture -i IFACE`, and adds the entry's
`--protocol pim`.

## What it prints

```json
{"capture": {"interface": "eth1", "file": null, "link": "ethernet", "filter": "ip proto 103 or ip6 proto 103 or (vlan and (…))", "unit": "frame", "run": "8987e3f765d72b29", "protocol": "pim"}}
{"packet": {"seq": 1, "frame": "pim:8987e3f765d72b29:1", "time": "2026-12-14T04:07:16.595175Z", "length": 90, "hex": "01005e00000d…", "link": "ethernet", "summary": "PIMv2, Hello, length 56", "fields": [], "errors": []}}
```

An error is one line, `{"error": "..."}`, and the exit status is 1.

- The capture line comes once tcpdump has the interface open: tcpdump
  writes the pcap header then.
- `frame`, `pim:RUN:N`, names a packet for good. `N` counts from 1 in
  this run; `RUN` is 64 random bits made at start.
- `summary` is tcpdump 4.99's line, `PIM::Message#to_s`.
- `fields` are the layers with their offsets in the frame: Ethernet
  (with VLAN tags) or Linux cooked, IPv4 or IPv6, then PIM. Each field
  is `{name, offset, length, value, show, mask, children}`, keys with
  no value left out. `value` is what the wire holds, a number or the
  octets in hex; `mask` is a field's bits within its octets.
- The PIM layer is walked from the octets as they came, so a field's
  offset is where the wire has it even when a count lies: the header of
  RFC 7761 4.9, each type's body (4.9.2 to 4.9.9; RFC 5059 4.1 and 4.2
  for Bootstrap and Candidate-RP-Advertisement), and the encoded
  addresses of 4.9.1 with their family, encoding, flags and mask. A
  Graft and a Graft-Ack (RFC 3973 4.7.4) read as a Join/Prune. A
  Register's packet shows its own IP header.
- What a count promised and the message lacks is an error, and its
  octets a `truncated` field; octets past the message, `data`. An
  address of a family it cannot read stops the walk there. Nothing
  raises.
- `errors` also hold `PIM::Validation`'s findings on the message, with
  the IP header's addresses: what a router would discard, a wrong
  checksum for one. The checks that need a router's own state, its
  neighbors, addresses, RP(G) and SSM range, are not made: a capture
  does not know them.

## The filter, tagged frames and `any`

The filter is `ip proto 103 or ip6 proto 103`, untagged, under one VLAN
tag and under QinQ's two, as bfd4r-capture measured for its ports.

On `-i any`, tcpdump writes Linux cooked v2 unless asked. The helper
asks for v1 (`-y LINUX_SLL`, link type 113), which it reads. v1 refuses
`vlan`, so the filter there is PIM's `or not (ip or ip6)`, and the
helper prints only PIM, counted by `seq`. With `-f`, it prints every
frame.

## Checked

- `test/unit/capture_test.rb`: FRR 10.7.1's packets in
  `test/fixtures/frr-pim.pcap` and `frr-pim6.pcap`, every one's summary
  against tcpdump 4.99.6's line recorded beside it, with no errors;
  every field inside its frame and its parent, and holding what the
  octets hold; an Assert, a Graft, lying counts and short messages.
- `test/kernel/capture_test.rb`, root: tcpdump on a veth while the
  other end sends a Hello, a Join/Prune, a Null-Register and a Hello
  with a wrong checksum, beside multicast UDP that must not show; and
  the same on `any`, as Linux cooked capture.

## The image

`pim4r-capture`, with tcpdump, comes with routescope's integration,
step 8 of the design, as ldp4r's came with its own.

# pim4r capture

PIM or IGMP captured next to a router and dissected, one JSON line per
frame, for routescope's packet pane. The design is routescope's
`docs/design/pim-sm.md`, "What routescope's contract asks", and for
IGMP `docs/design/igmp-views.md`, "Capture". It is built as ldp4r's
and bfd4r's helpers are.

```sh
pim4r capture --protocol pim -i eth1              # tcpdump on eth1
pim4r capture --protocol igmp -i eth1             # IGMP on eth1
pim4r capture --protocol pim -r capture.pcap -c 10   # a pcap file, the first 10 packets
pim4r capture --protocol pim -r - < capture.pcap     # a pcap stream on stdin
```

| Option | What |
| --- | --- |
| `--protocol NAME` | `pim`, IP protocol 103, or `igmp`, protocol 2; needed |
| `-i IFACE` | where tcpdump captures, `eth0` by default |
| `-r FILE` | a pcap file, or `-` for stdin, in place of tcpdump |
| `-f EXPR` | tcpdump's filter, in place of the protocol's (below) |
| `-c N` | stop after N packets |

`--protocol` is the entry of routescope's capture menu. One image
serves two entries, `pim` and `igmp`, each with its own filter, so both
can run side by side and each packet comes once, under its own
protocol. With no `--protocol` the helper refuses to start, so a
profile that forgot the selector shows it.

A first word `capture` is the subcommand. routescope runs every capture
image as `IMAGE capture -i IFACE`, and adds the entry's
`--protocol pim` or `--protocol igmp`.

## What it prints

```json
{"capture": {"interface": "eth1", "file": null, "link": "ethernet", "filter": "ip proto 103 or ip6 proto 103 or (vlan and (…))", "unit": "frame", "run": "8987e3f765d72b29", "protocol": "pim"}}
{"packet": {"seq": 1, "frame": "pim:8987e3f765d72b29:1", "time": "2026-12-14T04:07:16.595175Z", "length": 90, "hex": "01005e00000d…", "link": "ethernet", "summary": "PIMv2, Hello, length 56", "fields": [], "errors": []}}
```

An error is one line, `{"error": "..."}`, and the exit status is 1.

- The capture line comes once tcpdump has the interface open: tcpdump
  writes the pcap header then.
- `frame`, `pim:RUN:N` or `igmp:RUN:N`, names a packet for good. `N` counts from 1 in
  this run; `RUN` is 64 random bits made at start.
- `summary` is tcpdump 4.99's line, `PIM::Message#to_s` or
  `IGMP::Message#to_s`. A frame that is neither PIM nor IGMP says
  `not PIM` or `not IGMP`, after the capture's protocol. One of the
  other protocol says what it is: a live capture shows one only when
  `-f` widens its filter, and a file read with `-r` shows every frame
  in the file, both protocols included.
- A fragment of a PIM or IGMP datagram (RFC 791 3.1: More Fragments
  set, or an offset) is shown under its protocol, as one field,
  `PIM fragment` or `IGMP fragment`, and the summary `IGMP, a fragment
  at 24, 32 octets, the last`. It is not read as a message and has no
  finding: a first fragment's counts run past it, and a later one
  starts in the middle of the message. Only the whole datagram is a
  message, and the helper does not reassemble.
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

## IGMP

IGMP is IPv4's alone: IPv6's is MLD, in ICMPv6, which pim4r does not
build. Its layer is walked from the octets as they came, as PIM's is:

- the header: the type, the second octet as the type has it (a
  Query's Max Resp Code, in seconds, a float from code 128 in v3, RFC
  9776 4.1.1; a v3 Report's Reserved; v1's and v2's Max Response Time,
  RFC 2236 2.2), and the checksum, marked `wrong` when it is;
- a Query of 8 octets, v1 or v2: its group (RFC 2236 2.4); of 12 or
  more, v3 (RFC 9776 4.1): its group, the Flags, S flag and QRV under
  their masks, the QQIC in seconds, the Number of Sources and each
  source. One of 9 to 11 octets is neither (RFC 9776 7.1): its group,
  then additional data, and Validation's finding;
- a v1 or v2 Report and a Leave: the group (RFC 2236 2);
- a v3 Report (4.2): the Flags, the Number of Group Records, then each
  record (Figure 5) with its type, named as 4.2.16 writes it, its Aux
  Data Len in words, its sources and its auxiliary data;
- octets past the message are `additional data` (RFC 9776 4.1.10,
  4.2.12; RFC 2236 2.5). What a count promised and the message lacks
  is an error and a `truncated` field.

`errors` hold `IGMP::Validation`'s findings as a router's, with the IPv4
header's addresses and whether it carried the Router Alert, which the
IPv4 layer's `options` field shows. An alert counts only as RFC 2113
2.1 writes it: type 148, length 4, value 0, inside the header. One of
another length, or running past the header, shows `malformed Router
Alert`; one of a reserved value, `Router Alert, value N, reserved`,
since 2.2 has it silently ignored. Neither counts, so the Report is
noted for its missing alert. A router's own state,
its subnets, its SSM range and its configured version, a capture does
not know, so those checks are not made.

## The filter, tagged frames and `any`

The filter is `ip proto 103 or ip6 proto 103` for PIM and `ip proto 2`
for IGMP, untagged, under one VLAN tag and under QinQ's two, as
bfd4r-capture measured for its ports.

On `-i any`, tcpdump writes Linux cooked v2 unless asked. The helper
asks for v1 (`-y LINUX_SLL`, link type 113), which it reads. v1 refuses
`vlan`, so the filter there is the protocol's `or not (ip or ip6)`,
and the helper prints only that protocol, counted by `seq`. With `-f`, it prints every
frame.

## Checked

- `test/unit/capture_test.rb`: FRR 10.7.1's packets in
  `test/fixtures/frr-pim.pcap` and `frr-pim6.pcap`, every one's summary
  against tcpdump 4.99.6's line recorded beside it, with no errors;
  every field inside its frame and its parent, and holding what the
  octets hold; an Assert, a Graft, lying counts and short messages.
- `test/unit/capture_test.rb`, IGMP: FRR 10.7.1's and Linux hosts'
  packets at v1, v2 and v3 (`test/fixtures/igmp.pcap`), every summary
  tcpdump's line and none with a finding; the crafted ones
  (`igmp-crafted.pcap`), tcpdump's lines but for the other protocols
  IGMP carries; every field inside its frame and its parent; a v3
  Query's masks and float code; a v3 Report's records and a lying
  count; a Report without the Router Alert and a wrong checksum, each
  a finding.
- `test/kernel/capture_test.rb`, root: tcpdump on a veth while the
  other end sends a Hello, a Join/Prune, a Null-Register and a Hello
  with a wrong checksum, beside multicast UDP and an IGMP Report that
  must not show; the same on `any`, as Linux cooked capture; and an
  IGMP capture of the kernel's own v3 Report when a socket joins, with
  its Router Alert, PIM and UDP left out, on the veth and on `any`.

Each IGMP test was seen to fail with its piece broken: the Router Alert
not read, the aux data skipped, QRV under another mask, a v3 Query's
sources a word late, IGMP's filter PIM's, and `any` keeping PIM for an
IGMP capture. The unit test also holds seven option lists (a valid
alert, one after a NOP or another option, one of length 3, one of value
1, one cut by the header's end, one after the list's end) and a v3
Report in two fragments, each fragment's check broken alone: More
Fragments ignored, and the offset ignored, which read the last fragment
as `igmp-239` with an `unknown_type` finding.

## The image

`pim4r-capture`, with tcpdump, comes with routescope's integration,
step 8 of the design, as ldp4r's came with its own.

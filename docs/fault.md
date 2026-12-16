# The fault catalog

`PIM::Fault` is the catalog of crafted messages: one entry for each
`Validation` finding, and the cases the RFC leaves open. It is step 6a
of routescope's `docs/design/pim-sm.md`, and part 3 of the protocol
conventions. ldp4r's `LDP::Fault` and bfd4r's `BFD::Fault` are built
the same way.

Each entry is a message from a peer to a receiver. All of it is what a
correct neighbor sends, but for the one wrong thing the entry is named
for. So each entry makes one finding.

- **What the RFC expects** is that finding's rule in
  `Validation::RULES`: its action and its section. The catalog takes
  both from there, so the two cannot drift apart.
- **`record`** is where the RFC does not say what a receiver does. The
  fault matrix, `docs/fault-matrix.md`, records what each one does.
- **The receiver** is RP(G) for every group and a PIM neighbor of the
  peer, with 232/8 as its SSM range, unless an entry says otherwise.
- **Where it goes**: ALL-PIM-ROUTERS for Hello, Join/Prune, Assert and
  Bootstrap; the receiver's address for Register and C-RP-Adv (RFC 7761
  4.9; RFC 5059 4). An entry may name another.

```ruby
PIM::Fault.build(:bad_version, peer: '10.0.0.2', receiver: '10.0.0.1')        # a Message
PIM::Fault.wire(:bad_version, peer: '10.0.0.2', receiver: '10.0.0.1')         # its octets
PIM::Fault.destination(:bad_version, receiver: '10.0.0.1')                     # "224.0.0.13"
PIM::Fault.context(:bad_version, peer: '10.0.0.2', receiver: '10.0.0.1')       # what Validation is told
```

## The entries

| Entry | The message | Finding | Action | RFC |
| --- | --- | --- | --- | --- |
| `bad_checksum` | a Hello whose checksum is 0x1234 | `bad_checksum` | discard | 7761 4.9 |
| `register_checksum_whole` | a Register whose checksum covers the whole message, not the header alone | `register_checksum_whole` | accept (strict: discard) | 7761 4.9.3 |
| `bad_version` | a Hello of PIM version 1 | `bad_version` | discard | 7761 4.9 |
| `unknown_type` | message type 6, PIM-DM's Graft | `unknown_type` | discard | 7761 4.9 |
| `wrong_destination` | a Hello to the receiver's own address | `wrong_destination` | discard | 7761 4.9 |
| `bad_length` | an Assert of one octet | `bad_length` | record | 7761 4.9, 4.9.2, 4.9.5 |
| `option_overrun` | a Hello whose Holdtime option says 9 octets, with 2 there | `bad_length` | record | 7761 4.9, 4.9.2, 4.9.5 |
| `not_a_neighbor` | a Join/Prune from a router with no Hello state | `not_a_neighbor` | discard | 7761 4.3.1, 4.6; RFC 5059 3.1.3 |
| `rp_mismatch` | a Join(*,G) toward an RP that is not RP(G) | `rp_mismatch` | ignore_entry | 7761 4.5.1 |
| `register_not_for_me` | a Register to an address that is not the receiver's | `register_not_for_me` | discard_silently | 7761 4.4.2 |
| `register_not_rp` | a Register to the receiver, which is not RP(G) | `register_not_rp` | register_stop | 7761 4.4.2 |
| `ssm_shared_tree` | a Join(*,G) for an SSM group | `ssm_shared_tree` | ignore_entry | 7761 4.8.1 |
| `ssm_register` | a Register of a packet to an SSM group | `ssm_register` | register_stop | 7761 4.8.1 |
| `too_many_prunes` | a Join/Prune whose Number of Pruned Sources is 5, with 1 there | `too_many_prunes` | keep_first | 7761 4.9.5 |
| `deprecated_option` | a Hello with option 18 | `deprecated_option` | ignore | 7761 4.9.2 |
| `border_bit` | a Register with the Border bit | `border_bit` | ignore | 7761 4.9.3 |
| `bad_source_mask` | a Join(S,G) with a source mask of 24 | `bad_source_mask` | discard | 7761 4.9.1 |
| `wildcard_without_rpt` | a Join with the WC bit and not the RPT bit | `wildcard_without_rpt` | record | 7761 4.9.1 |
| `mixed_families` | a Join/Prune to an IPv4 neighbor for an IPv6 group and source | `mixed_families` | ignore_entry | 7761 4.9.5 |
| `undefined_combination` | a Join(*,G) and a Prune(*,G) for one group | `undefined_combination` | record | 7761 4.9.5.1 |
| `null_register_checksum` | a Null-Register whose header's checksum is wrong | `null_register_checksum` | discard | 7761 4.9.3 |
| `crp_no_prefix` | a C-RP-Adv with Prefix Count 0 | `crp_no_prefix` | record | 5059 4.2 |

`option_overrun` is the case the design names: an option whose length
runs past the message. The RFC says nothing of it, so it takes
`bad_length`, `record`.

## Tests

`test/unit/fault_test.rb` holds the catalog against `Validation`. Each
entry, as built and as decoded from its octets, makes its one finding
with its rule's action. Every finding has an entry, and this table
names every entry. Twelve breaks of `pim/fault.rb` were each caught.

# The fault matrix

What each receiver does with each crafted message of `PIM::Fault`'s
catalog (`docs/fault.md`), against what the RFC expects. It is step 7b
of routescope's `docs/design/pim-sm.md`. FRR's column is step 10, last,
and may be deferred. As ldp4r's and bfd4r's `docs/fault-matrix.md`.

**Generated** from `docs/fault-matrix.json`, which each column's test
writes. Do not edit either by hand; run a column again, as root:

```sh
sudo env "PATH=$PATH" PIM4R_MATRIX_DOC=1 bundle exec ruby -I. test/matrix/fault_matrix_test.rb
```

- pim4rd: `test/matrix/fault_matrix_test.rb`, 2026-12-16, Linux 7.0.0-43-generic, pim4r 0.1.0, Ruby 3.3.8.
- FRR pimd: not run; step 10.

pim4r-sim (`docs/sim.md`) and the receiver run in two network
namespaces joined by a veth pair. The receiver is 10.1.0.1 and the
sim 10.1.0.9. For each entry the receiver starts afresh, from a file
that makes it what the entry names (`docs/fault.md`): RP(G) for
every group, with 232/8 as its SSM range, unless the entry says
otherwise. 10.99.0.8 is on the receiver's loopback, but not in its
file, so the kernel delivers what goes there. Then:

- The sim starts a neighbor. For a Hello, and for `not_a_neighbor`, it
  sends no Hello of its own, so the receiver has no Hello state from
  it: a Hello it accepts makes the sim its neighbor.
- The sim sends the entry, as `POST /api/fault`, to where it goes.
- For `crp_no_prefix`, the receiver is also a candidate BSR, elected
  before the entry goes.

A cell says which findings the receiver reported (its `finding`
events), and whether it discarded the message. Then whether its state
changed: its neighbors, its routes (`show.mroutes`, without timers),
its RP mappings and, as a BSR, its C-RP set, read before the entry
and 1.5 s after. Then whether the sim received a Register-Stop.
`register_not_for_me` is dropped "silently" (7761 4.4.2): no finding,
no Register-Stop.

A second test holds the measure: each kind of message, sent valid,
changes what a cell reads. A Hello makes a neighbor, a Join(*,G) makes
(*,G) state, a Register gets a Register-Stop, also when sent to
10.99.0.8 once that address is in the receiver's file, and a C-RP-Adv
joins a BSR's C-RP set.

A cell in bold differs from what the RFC expects. "record" means the
RFC does not say what a receiver does: the matrix records it.

| Case | What | RFC expects | pim4rd | FRR pimd |
| --- | --- | --- | --- | --- |
| `bad_checksum` | a Hello whose checksum is 0x1234 | discard (7761 4.9) | bad_checksum, discarded; state unchanged | not measured |
| `register_checksum_whole` | a Register whose checksum covers the whole message, not the header alone | accept (7761 4.9.3) | register_checksum_whole; state unchanged; Register-Stop sent | not measured |
| `bad_version` | a Hello of PIM version 1 | discard (7761 4.9) | bad_version, discarded; state unchanged | not measured |
| `unknown_type` | message type 6, PIM-DM's Graft | discard (7761 4.9) | unknown_type, discarded; state unchanged | not measured |
| `wrong_destination` | a Hello to the receiver's own address | discard (7761 4.9) | wrong_destination, discarded; state unchanged | not measured |
| `bad_length` | an Assert of one octet | record (7761 4.9, 4.9.2, 4.9.5) | bad_length, discarded; state unchanged | not measured |
| `option_overrun` | a Hello whose Holdtime option says 9 octets, with 2 there | record (7761 4.9, 4.9.2, 4.9.5) | bad_length; state changed | not measured |
| `not_a_neighbor` | a Join/Prune from a router with no Hello state | discard (7761 4.3.1, 4.6; RFC 5059 3.1.3) | not_a_neighbor, discarded; state unchanged | not measured |
| `rp_mismatch` | a Join(*,G) toward an RP that is not RP(G) | ignore the entry (7761 4.5.1) | rp_mismatch; state unchanged | not measured |
| `register_not_for_me` | a Register to an address that is not the receiver's | discard, no Register-Stop (7761 4.4.2) | no finding; state unchanged | not measured |
| `register_not_rp` | a Register to the receiver, which is not RP(G) | a Register-Stop (7761 4.4.2) | register_not_rp; state unchanged; Register-Stop sent | not measured |
| `ssm_shared_tree` | a Join(*,G) for an SSM group | ignore the entry (7761 4.8.1) | ssm_shared_tree; state unchanged | not measured |
| `ssm_register` | a Register of a packet to an SSM group | a Register-Stop (7761 4.8.1) | ssm_register; state unchanged; Register-Stop sent | not measured |
| `too_many_prunes` | a Join/Prune whose Number of Pruned Sources is 5, with 1 there | use what is there (7761 4.9.5) | too_many_prunes; state unchanged | not measured |
| `deprecated_option` | a Hello with option 18 | ignore it, use the message (7761 4.9.2) | deprecated_option; state changed | not measured |
| `border_bit` | a Register with the Border bit | ignore it, use the message (7761 4.9.3) | border_bit; state unchanged; Register-Stop sent | not measured |
| `bad_source_mask` | a Join(S,G) with a source mask of 24 | discard (7761 4.9.1) | bad_source_mask, discarded; state unchanged | not measured |
| `wildcard_without_rpt` | a Join with the WC bit and not the RPT bit | record (7761 4.9.1) | wildcard_without_rpt; state unchanged | not measured |
| `mixed_families` | a Join/Prune to an IPv4 neighbor for an IPv6 group and source | ignore the entry (7761 4.9.5) | mixed_families; state unchanged | not measured |
| `undefined_combination` | a Join(*,G) and a Prune(*,G) for one group | record (7761 4.9.5.1) | undefined_combination; state unchanged | not measured |
| `null_register_checksum` | a Null-Register whose header's checksum is wrong | discard (7761 4.9.3) | null_register_checksum, discarded; state unchanged | not measured |
| `crp_no_prefix` | a C-RP-Adv with Prefix Count 0 | record (5059 4.2) | crp_no_prefix; state changed | not measured |

Every receiver run does what the RFC expects in every case it was given.

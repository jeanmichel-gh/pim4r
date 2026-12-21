# pim4r

PIM-SM in Ruby (RFC 7761, with RFC 5059's Bootstrap Router), and IGMP
(RFC 9776, 2236, 4604): a library to build, parse and check PIM and
IGMP messages, valid or not, for routing labs and protocol tests. On it
come the router `pim4rd`, which drives the kernel's multicast
forwarding, its client `pim4r-cli`, the injector `pim4r-sim`,
`pim4r-flow`, a multicast flow sent or counted per receiver, and
`pim4r capture`, which dissects PIM and IGMP for routescope's packet
pane. IGMP has its codec, its receive rules, its router and host sides
on a manual clock, and its router side in `pim4rd`, opted into per
interface (`docs/igmp.md`), hosts in `pim4r-sim` (`docs/sim.md`), and
its capture (`docs/capture.md`).

The design is routescope's `docs/design/pim-sm.md`, approved
2026-12-08, with `docs/design/igmp.md` for IGMP. It is built to
routescope's `docs/design/protocol-conventions.md`.

The `Dockerfile` builds the images routescope's labs run: `pim4r`,
with pim4rd, pim4r-cli, pim4r-sim and pim4r-flow, and `pim4r-capture`, the
capture helper (`docker build --target capture`).

PIM-SM is built on the `develop-pim4r` branch, merged into `master`
when its first version is done. `CLAUDE.md`, "Branches", says how.

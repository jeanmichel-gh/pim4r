# CLAUDE.md

A guide for AI agents working on pim4r. Read it before changing
anything.

## What this is

pim4r is a pure Ruby library to build, parse and check PIM-SM (RFC
7761) with its Bootstrap Router (RFC 5059), and later IGMP's router
side (RFC 9776, 2236, 4604). It is for routing labs and protocol tests,
as bgp4r scripts BGP peers and bfd4r BFD. Its runtime needs only Ruby
and its default gems.

Programs will be built on the library:

| Program | What it is |
| --- | --- |
| `pim4rd` | a PIM-SM router: neighbors and the DR, the trees, the register tunnel, asserts, the RP; it drives the kernel's multicast forwarding (VIFs, the MFC, upcalls) |
| `pim4r-cli` | `pim4rd`'s client, over its socket |
| `pim4r-sim` | an injector and fault source, over HTTP: crafted messages and misbehaving neighbors |
| `pim4r capture` | PIM and IGMP dissected for routescope's packet pane, one frame at a time |
| `pim4r-flow` | a multicast flow, sent or counted per receiver, for routescope's delivery step |

It is one of the owner's routing repositories, with bgp4r, ospfv2,
isis, bfd4r, vtep4r, ldp4r, rip4r, eigrp4r and datalink-socket.
routescope, the web console for their labs, will read `pim4rd`.
Neither program knows routescope exists.

The design is routescope's `docs/design/pim-sm.md`, approved
2026-12-08, with `docs/design/igmp.md` for IGMP, approved 2026-12-09.
It is built to routescope's `docs/design/protocol-conventions.md`, the
one way to build a protocol across the repositories, with its
amendments 1 and 2. When this file does not say, do what those say,
then what rip4r, bfd4r and ldp4r do, then bgp4r and vtep4r.

## Branches

pim4r is built on a long-lived `develop-pim4r` branch, as rip4r and
eigrp4r are (routescope `docs/design/develop-branch.md`, approved
2026-12-14).

**Only the merge target differs.** A topic into `develop-pim4r` meets
every rule a topic into `master` meets in the other protocol
repositories (the owner, 2026-12-14): a `claude/<topic>` branch and a
pull request; one commit per topic, with its tests and documents; the
full suite run and CI green before merging; a fix with a test that
failed before it; `protocol-conventions.md` and its interop stages;
merge commits, never a squash. Nothing is relaxed because the branch
is not `master`.

- `master` holds what the other repositories may use: routescope's
  pins, vm-update, `:latest` images. `develop-pim4r` holds PIM-SM while
  it is built. It was cut from `master`'s first commit.
- **The long branch is named for its repository**, `develop-pim4r`, so
  it is never taken for another protocol's (the owner, 2026-12-14).
- **A topic is a `claude/<topic>` branch, and its pull request's base
  is `develop-pim4r`**, never `master`.
  `gh pr create --base develop-pim4r`.
- Update a topic branch by rebasing on `origin/develop-pim4r` and
  pushing with `--force-with-lease`. Never merge `develop-pim4r` into
  it.
- Every merge is a merge commit. The repository allows nothing else.
- CI runs on pull requests into either branch, and on pushes to both.
  Both branches require a pull request and the four unit jobs, ruby 3.2
  to 4.0, and cannot be deleted. No review is required. `master`
  refuses a force push; `develop-pim4r` allows one, for the rebase
  below, and only for that. But the pull request rule refuses every
  direct push, the rebase's too: on 2026-12-19 GitHub declined it before
  #34, so `develop-pim4r` went into `master` without it. The rebase
  waits until the owner lets that push through.
- **`develop-pim4r` is rebased onto `master`** whenever `master` has
  moved, and before the merge into `master`, keeping each topic's merge
  commit (develop-branch.md, rule 8):

  ```sh
  git config rerere.enabled true
  git fetch origin
  git switch develop-pim4r && git reset --hard origin/develop-pim4r
  git rebase --rebase-merges origin/master
  git push --force-with-lease=develop-pim4r:origin/develop-pim4r origin develop-pim4r
  ```

  Merges into `develop-pim4r` wait while it is done. Open topic
  branches are rebased after it, with
  `git rebase --onto origin/develop-pim4r OLD_DEVELOP claude/TOPIC`.
  It rewrites every SHA on the branch: name its commits by pull
  request, not by SHA. `master` never takes a merge from
  `develop-pim4r` but the one below, and `develop-pim4r` never takes
  one from `master`.
- **`develop-pim4r` merges into `master`** when PIM-SM's first version
  is finished, by one pull request with a merge commit, listing the
  topics it carries. Until the owner says otherwise, finished is
  `pim-sm.md`'s steps 0 to 7, all that comes before routescope's
  integration, as rip4r's merge comes before its step 7. `develop-pim4r`
  stays for IGMP (`igmp.md`) and FRR's behaviour (step 10), and merges
  again after them.
- routescope's integration (`pim-sm.md`'s step 8) waits for the merge
  into `master`: a routescope pin must be reachable from upstream
  `master`. An image of `develop-pim4r` on ospflab is a branch image,
  `pim4r:SHORTSHA`, from
  `~/routescope/tools/vm-build pim4r develop-pim4r --for PURPOSE`.

### What to record, to judge the model

Kept in "Where the work is going", below, as the work goes:

- each merge into `develop-pim4r`, its date and pull request;
- any time `develop-pim4r` went red after a topic merged green;
- each rebase of `develop-pim4r` onto `master`, its conflicts, and the
  topic branches rebased after it;
- any pull request opened against `master` by mistake;
- at the merge into `master`: the days since the cut, its commits and
  lines, and whether its review found anything the topics' reviews
  had not.

## Layout

What is built so far is marked in "Where the work is going". The
layout as the design has it:

```
pim4r.rb            the entry point: requires the whole library
pim/version.rb      PIM::VERSION
pim/codec.rb        PIM::Codec: the field helpers and the checksum
pim/address.rb      the encoded unicast, group and source addresses
                    (RFC 7761 4.9.1)
pim/message.rb      PIM::Message: the header, the checksum, the registry
                    of types (4.9), and Message::Unknown
pim/option.rb       PIM::Option: Hello's options (4.9.2)
pim/hello.rb, register.rb, register_stop.rb, join_prune.rb,
pim/bootstrap.rb, assert.rb, candidate_rp_adv.rb
                    one file per message type: Join/Prune's group sets,
                    Bootstrap's ranges and RPs (RFC 5059 4.1), C-RP-Adv
                    (RFC 5059 4.2)
pim/validation.rb   PIM::Validation: the receive rules, by finding
pim/neighbors.rb    PIM::Neighbors: one interface's Hellos, neighbors, DR
                    and LAN Prune Delay (4.3), on a manual clock
pim/tree.rb         PIM::Tree: the Tree Information Base (4.1), what
                    a Join/Prune does to it, its timers, the macros of
                    4.1.5, RPF', and the Join/Prunes it sends upstream;
                    the DR's Registers and the RP's answer (4.4), the
                    Asserts (4.6), and 4.2's data rules: the Keepalive
                    Timer, Update_SPTbit, the RPF check with
                    CheckSwitchToSpt, the Assert a packet starts, and
                    the olist it is forwarded on
pim/tree/           the machines Tree holds: downstream.rb, Figures 2
                    to 4 (4.5.1 to 4.5.3); upstream.rb, Figures 5 to 7
                    (4.5.4 to 4.5.7); register.rb, Figure 1 (4.4.1) and
                    the Keepalive Timer; assert.rb, Figures 8 and 9
                    (4.6.1, 4.6.2), the assert metric (4.6.3) and the
                    yield of a router whose metric is unavailable
pim/mrib.rb         PIM::Mrib: the unicast routes RPF follows, static
pim/netlink.rb      PIM::Netlink: the kernel's routes, nexthop objects
                    and links read over rtnetlink; its Monitor hears
                    their changes
pim/kernel_mrib.rb  PIM::KernelMrib: the MRIB from the kernel's route,
                    the producer's preference and metric, and the
                    choice among equal-cost next hops
pim/producers.rb    PIM::Producers: the selected route's metric from
                    ospfd's and isis4rd's APIs
pim/rp_set.rb       PIM::RpSet: static RPs, the BSR's set, the hash (4.7)
pim/ssm.rb          PIM::Ssm: the SSM range (4.8)
pim/bsr.rb          PIM::Bsr (RFC 5059, docs/bsr.md): the election, the
                    RP-Set at the BSR and at every router, the C-RP
pim/mroute.rb       PIM::Mroute: the multicast routing socket's options,
                    its VIF and MFC structures, the upcalls and the
                    counters (linux/mroute.h)
pim/fault.rb        PIM::Fault: the catalog of crafted messages
pim/behaviour.rb    PIM::Behaviour: a neighbor that misbehaves over
                    time, a Daemon::Core inside
pim/behaviour.rb    PIM::Behaviour: neighbors that misbehave over time
pim/runtime/        the clock, as ldp4r's: MonotonicClock and ManualClock
pim/logging.rb      PIM::Logging: log lines to a file or standard output
pim/daemon/         pim4rd and pim4r-cli (docs/daemon.md): config.rb, the
                    file; core.rb, Neighbors per interface, one Tree, the
                    MRIB, the events and the kernel's entries; io.rb,
                    the raw sockets; kernel.rb, the kernel's multicast
                    forwarding, its VIFs, entries and upcalls, and
                    IGMP's packets on the same socket; igmp.rb, IGMP's
                    Router per interface, its checks, counts and events
                    (docs/igmp.md, "In pim4rd"); deliver.rb, a packet
                    sent out of an interface as it is; runner.rb, the one
                    thread; api.rb, the JSON-lines
                    API; events.rb; server.rb, the program; client.rb
                    and cli.rb, pim4r-cli
pim/sim/            pim4r-sim (docs/sim.md): injector.rb, the neighbor and
                    the actions; igmp.rb, the IGMP hosts and packets;
                    igmp_io.rb, IGMP's AF_PACKET socket; http.rb, the API;
                    config.rb, its file; server.rb, the program
pim/flow.rb         pim4r-flow (docs/flow.md): send and listen, JSON lines
pim/flow/receiver.rb, receive.rb
                    pim4r-flow receive: a node's receiver, its memberships and
                    watched runs, behind a Unix socket (routescope igmp-views.md)
pim/capture.rb      pim4r capture (docs/capture.md): its options, tcpdump,
                    one JSON line per frame; not loaded by pim4r.rb
pim/capture/        field.rb, a field's shape; pcap.rb, the pcap reader;
                    frame.rb, Ethernet or Linux cooked, IPv4 or IPv6;
                    dissect.rb, PIM walked from its octets; igmp.rb, IGMP's
igmp.rb             IGMP alone: require 'igmp'; pim4r.rb loads it too
igmp/               IGMP (routescope docs/design/igmp.md), knowing nothing of
                    PIM: codec.rb, IGMP::Codec, the checksum and RFC 9776
                    4.1.1's time codes; message.rb, IGMP::Message, the
                    registry and Message::Unknown; query.rb, the Query of
                    all three versions; report.rb, the v1 and v2 Reports
                    and the Leave; v3_report.rb, the v3 Report and its
                    GroupRecord; validation.rb, IGMP::Validation; the
                    state machines on a manual clock (docs/igmp.md):
                    timers.rb, section 8; querier.rb, the election and
                    General Queries; group.rb, a router's state for one
                    group, Tables 7 to 10 and 12; router.rb, one
                    interface's Querier and Groups; host.rb, a host's
                    side, section 5 and 7.2; send.rb, IGMP::Send;
                    fault.rb, IGMP::Fault, the catalog of crafted
                    packets (docs/igmp.md, "The fault catalog");
                    behaviour.rb, IGMP::Behaviour, hosts and routers
                    that misbehave over time (docs/igmp.md, "Behaviours")
exe/                the programs: pim4rd, pim4r-cli, pim4r-sim, pim4r (capture),
                    pim4r-flow
Dockerfile          the images routescope builds: pim4r (pim4rd, pim4r-cli,
                    pim4r-sim, pim4r-flow) and, with --target capture, pim4r-capture;
                    --target test runs the unit tier
test/unit/          the unit tier: one test file per source file;
                    test/unit/igmp/ for igmp/
test/unit/docs/     tests that hold docs/ to the code
test/functional/    the functional tier: programs in one process;
                    section_three_test.rb, RFC 7761 section 3 on Net;
                    bsr_election_test.rb, a BSR election on CoreNet;
                    property_test.rb, the property on random topologies;
                    igmp_lan_test.rb, IGMP's routers and hosts on a LAN;
                    igmp_behaviour_test.rb, each IGMP::Behaviour against
                    an IGMP::Router; igmp_receivers_test.rb, IGMP on Net
                    with PIM's Trees, receiver LANs and their asserts
test/interop/       the interop tier: against FRR's pimd, root. lab.rb
                    runs FRR natively or from its image; hello_peer.rb
                    is our side, Neighbors and Tree on a raw socket;
                    daemon_test.rb runs exe/pim4rd itself
test/kernel/        step 0's measurements of the kernel, root, kept as
                    tests; mroute_agent.rb, mrib_agent.rb, send.rb,
                    receive.rb, register_send.rb and flood.rb are their
                    tools in each namespace; forwarding_test.rb runs
                    three pim4rds through the kernel; capture_test.rb
                    runs pim4r capture on a veth, with pim_send.rb
                    sending PIM from the other end; sim_test.rb runs
                    pim4r-sim against pim4rd, sim_igmp_test.rb its IGMP
                    hosts
test/matrix/        fault_matrix_test.rb, pim4rd's column of the fault
                    matrix, root (docs/fault-matrix.md);
                    igmp_fault_matrix_test.rb, its IGMP section;
                    fault_matrix_frr_test.rb and
                    igmp_fault_matrix_frr_test.rb, FRR's columns;
                    igmp_behaviour_frr_test.rb, FRR against IGMP's
                    behaviours; frr_sim_lab.rb, their lab, FRR's pimd
                    and pim4r-sim (the frr-behaviour job)
test/support/       helpers for the tests; netns.rb, the kernel tier's
                    namespaces; net.rb, Net: routers, each a
                    Tree and its Neighbors, on LANs in memory, on a
                    manual clock, every message encoded and parsed;
                    core_net.rb, CoreNet: the same with pim4rd's Cores,
                    for the BSR; routes.rb, their unicast routes;
                    fault_matrix.rb, the matrix's cells and document
test/fixtures/      captures of FRR's pimd and pim6d, tcpdump's line for
                    each packet (*.tcpdump.txt), and record-frr.sh,
                    which records them; igmp.pcap, FRR's Queries and
                    Linux hosts' Reports at v1 to v3, by record-igmp.sh;
                    igmp-crafted.pcap, the codec's edge cases, by
                    record-igmp-crafted.rb; frr-routes/, FRR's route table
                    with OSPF, IS-IS, connected and static routes, and
                    record.sh; producers/, FRR's assert metrics beside
                    ospfd's and isisd's routes one hop on, and record.sh
docs/               building-objects.md; kernel.md, step 0's
                    measurements; daemon.md, pim4rd and pim4r-cli;
                    capture.md; mixed-vendor.md, the tests with FRR;
                    bsr.md, the Bootstrap Router; fault.md, the
                    fault catalog; behaviour.md, the behaviours;
                    functional.md, the functional tier; sim.md,
                    pim4r-sim; fault-matrix.md and fault-matrix.json,
                    generated by test/matrix
```

## Conventions

- **The codec follows bgp4r's and ospfv2's practices, in code and in
  tests, as every protocol repository does** (the owner, 2026-12-14:
  "all parsing encoding (aka codec) needs to follow bgp4r ospf4r etc
  ... practices for code, tests ( unit, fonctional, interop ... )", and
  "I want all protocols to follow the same guidelines and be
  consistent"). That is routescope's
  `docs/design/protocol-conventions.md`:
  - every class is built four ways and has `encode`, `to_hash`, `to_s`
    and `to_shex`, a private `parse`, and no `to_json`;
  - `validation.rb` holds the receive rules and the receive policies;
  - the tests come in the same tiers, named the same: `test/unit`,
    `test/functional`, `test/interop` against FRR in network
    namespaces, and `test/lab`;
  - a wire check against FRR's `pimd` is in `test/interop` and
    required in CI for each step that adds messages, from step 2 on.

  `test/unit/to_hash_catalog_test.rb` holds every codec class to the
  first point.
- **Building and encoding are never validated, and that is a feature.**
  This library is for negative testing. It must put on the wire any
  version, type, checksum, address family, mask or option, so a real
  PIM can be watched handling them. Never add a check to a constructor,
  to `encode` or to `to_hash` that refuses something merely invalid.
  - Validation lives in one place, `pim/validation.rb`, and runs only
    on what was received. Each finding has its name, its section and
    the action the RFC asks for.
  - A constructor may refuse only what it cannot represent at all, such
    as a holdtime above 65535, since the alternative is silently
    sending another value.
- **Keep what you cannot read, and write it back.** An unknown type,
  option or address family is kept with its octets. A length that lies
  is kept as it came. `encode` gives back what arrived, byte for byte.
  - An object read alone, or copied, keeps every octet it is given,
    past its own length too, as `extra`, and writes them back; `extra`
    is in `to_hash` and builds back. A container hands each part only
    its own octets. A Hello's last fragment of fewer than four octets
    is an option of type `nil`, and builds back from its hash.
  - A length or count the codec works out must fit its field, or
    `encode` raises: an option's length, Num groups, the joined and
    pruned counts, RP Count and Frag RP Cnt, Prefix Count. Cut to the
    field's width it would be another value. One given explicitly is
    sent as given.
  - The catalog test compares octets every way in, and inside each
    container: an address in an option, a message or a group set, an
    option in a Hello, a group set in a Join/Prune, an RP in a range,
    a range in a Bootstrap.
- **The checksum** (`pim-sm.md`, "The checksum's contract"): `encode`
  is the one way to bytes and takes `src:` and `dst:`. A checksum given
  or parsed is written as it is. Over IPv4 a missing one is computed
  from the message: the whole message, or a Register's first 8
  octets. Over IPv6 it needs the pseudo-header's addresses, and
  `encode` refuses without them. `parse` never judges the checksum;
  the receiver asks `checksum_ok?`.
- **Every class is built four ways:** from field values, a hash, its
  wire bytes or another instance. `encode` returns wire bytes,
  `to_hash` a hash that round trips through `new`, `to_s` tcpdump's
  form where it has one. `docs/building-objects.md` is the guide, and
  a test runs it.
  - **A String is always wire bytes.** A field that is a String goes in
    a hash.
  - **A constructor does not consume its String.** It reads with
    `byteslice`, never `slice!`.
- **Every codec class has an entry in `test/unit/to_hash_catalog.rb`.**
  A test finds the classes in the code and fails on one without.
- **Tests check round trips** against real captures where there is one.
  One test file per source file, with the same name and `_test.rb`.
  Each test file passes alone, and CI runs each alone: a source file
  requires every file whose class it uses.
- **Where RFC 7761 or 5059 is silent, or a peer departs from it**,
  follow what a peer was measured to send, and say so in a comment
  where the code is. Each such case today: `Neighbors` leaves another
  family's addresses out of a neighbor's Address List, since FRR
  10.7.1's IPv4 Hello lists its IPv6 addresses.
- **Every Validation rule has a test named for it.** A test fails on a
  rule without one.
- **Runtime gems: none.** `json`, `socket`, `ipaddr` and `yaml` ship
  with Ruby. A gem needs a reason in the pull request.
- **One thread owns the protocol state.** Socket readers and the API
  only hand work to it.
- Do not redefine methods of standard library classes.
- Do not mutate string literals. CI runs with
  `--enable-frozen-string-literal`. An octet buffer is `String.new`,
  which is binary, never `+''`.
- Two space indent.
- A new Ruby file starts with the GPL header of `pim/message.rb`, with
  "This file is part of PIM4R". The license for now is GPL 3 or later,
  until the owner reviews the licenses of all the repositories
  together.

## Time and execution

As isis and bfd4r (routescope `docs/design/protocol-conventions.md`,
part 8):

- **Protocol code never reads the system clock and never sleeps.**
  `PIM::Neighbors`, `PIM::Tree` and `PIM::Bsr` are told the time with
  each call and answer with what to send, when, and the forwarding
  entries to set; they keep no thread, socket or clock.
- Time is seconds as a Float, on a monotonic clock.
- Randomness is injected, so a test with a seed runs the same every
  time. PIM needs it: the triggered Hello's 0 to 5 s (4.3.1), the
  Register-Stop Timer's 25 to 85 s (4.4.1), the BSR's override
  (RFC 5059 3.1).
- A time guard test scans `pim/` for `Time.now`,
  `Process.clock_gettime` and `sleep`. Only `pim/runtime/clock.rb` may
  read the system clock.

## The kernel

From the design (`pim-sm.md`, "What exists" and "The daemon"):

- The kernel forwards the multicast packets; `pim4rd` only tells it
  where, through a raw IGMP socket: `MRT_INIT`, a VIF per interface and
  the register VIF (`pimreg`), MFC entries, and the upcalls
  (`NOCACHE`, `WRONGVIF`, `WHOLEPKT`).
- **One multicast routing controller per table.** A second `MRT_INIT`
  in a namespace fails with `EADDRINUSE`. So `pim4rd` cannot share a
  namespace's table with FRR's `pimd`, and IGMP's router side lives in
  `pim4rd`.
- Measured on Linux 7.0, 2026-12-14, and kept as tests in
  `test/kernel/`; `docs/kernel.md` is the record:
  - the packet that made a `NOCACHE` waits in the kernel's queue and
    goes out when its entry goes in; `WHOLEPKT` names the register
    VIF;
  - **a Register at the RP:** Linux decapsulates it itself onto
    `pimreg`, never a Null-Register. It makes none of 4.4.2's checks,
    and forwards before `pim4rd` reads the copy. So `pim4rd` gives the
    kernel no entry that forwards from `pimreg`, and sends a Register's
    packet itself once `Tree` has checked it (4g);
  - **the switch to the SPT:** `WRONGVIF`, with `MRT_ASSERT` and
    `MRT_PIM` on, names the VIF a packet came in on. Its 3 s are a rate
    limit, not a bound: downstream packets can take every window. One
    naming `RPF_interface(S)` goes through `Update_SPTbit`. `pim4rd`
    sets `MRT_PIM` to `IGMPMSG_WRVIFWHOLE` and sends that packet on
    itself; its test shows the RP tree delivering while the switch
    waits (4g);
  - **the MRIB** (2026-12-15): the kernel gives the route, its next hops
    and its producer, never the producer's metric (zebra writes
    priority 20 for every route). Preference comes from a table by
    `rtm_protocol`, FRR's distances by default; the metric from the
    producer's API, `Producers`: ospfd's cost, or an ext2 route's
    type-2 cost; isisd's metric at Level 1, else Level 2. These match
    FRR's assert metrics for the same routes. Among equal-cost next
    hops, the highest address that is a PIM neighbor. With an
    unavailable preference or metric, `Tree` sends no Assert and no
    AssertCancel for that entry. It yields to a valid Assert on that
    interface alone, and answers a `MribUnavailable` for each case
    (`docs/kernel.md`).
- Three contracts with the kernel are measured in step 0 before the
  daemon is built: a Register at the RP, the first native packet in
  the switch to the SPT, and the MRIB's preference and metric. The SPT
  bit is never set on a guess.
- `pim4rd` does not route unicast. It reads the kernel's routes by
  netlink for its RPF checks.

## Other daemons are for interop

FRR's `pimd` is what pim4r is tested against, in the wire tests, the
mixed-vendor tests and routescope's labs. It does not replace it.
Released FRR only, never FRR built from master: the runner's Ubuntu
package in CI, and `quay.io/frrouting/frr:10.7.1` on ospflab.

## Interop in stages, and receive policies

routescope's `docs/design/protocol-conventions.md`, amendments 1 and 2
(approved 2026-12-08, routescope #519), hold in every protocol
repository:

- **Wire interop while a feature is built.** One small required test
  in `test/interop` for each step that adds messages: each side parses
  what the other sends. Hello and the DR (step 2); Join/Prune;
  Register, Null-Register and Register-Stop; Assert (step 4); Bootstrap
  and C-RP-Adv (step 5).
- **Correctness from our own tests**: the catalog, the test tiers, our
  own router in namespaces. FRR is not the reference.
- **The required gate.** Every interop test already in CI stays. Each
  forwarding claim has one required mixed-vendor test, `pim4rd` and
  FRR in one topology: RFC 7761 section 3's three phases both ways, an
  assert between them, the SPT switch with FRR upstream, RP failover
  through FRR's BSR.
- **FRR's behaviour last.** The fault matrix's FRR column is step 10,
  after the gate; it may be deferred or skipped. Our own receiver's
  column is required. What this finds in FRR is recorded, not chased.
- **What ran is recorded**: each CI job prints the version of native
  FRR, and the digest of each FRR image it pulls. Images stay named by
  tag.
- **Receive policies** keep decoding, a finding's disposition and
  permission to change state apart. `:rfc` and `:lenient` change
  protocol state the same way; `:lenient` only logs and captures more.
  `:strict` escalates a finding only where its rule allows a choice;
  each finding in `pim/validation.rb` says whether it may.

## Running tests

```sh
bundle exec ruby test/run_unit.rb
bundle exec ruby --enable-frozen-string-literal test/run_unit.rb
for f in $(find test/unit -name '*_test.rb'); do bundle exec ruby -I. "$f" > /dev/null || echo "$f"; done
bundle exec ruby test/run_functional.rb
```

The interop tier, as root:

```sh
sudo env "PATH=$PATH" bundle exec ruby -I. test/interop/hello_wire_test.rb
sudo env "PATH=$PATH" bundle exec ruby -I. test/interop/join_prune_wire_test.rb
sudo env "PATH=$PATH" bundle exec ruby -I. test/interop/upstream_wire_test.rb
sudo env "PATH=$PATH" bundle exec ruby -I. test/interop/register_wire_test.rb
sudo env "PATH=$PATH" bundle exec ruby -I. test/interop/assert_wire_test.rb
sudo env "PATH=$PATH" bundle exec ruby -I. test/interop/daemon_test.rb
```

The kernel tier, as root:

```sh
sudo env "PATH=$PATH" bundle exec ruby -I. test/kernel/mroute_test.rb
sudo env "PATH=$PATH" bundle exec ruby -I. test/kernel/register_test.rb
sudo env "PATH=$PATH" bundle exec ruby -I. test/kernel/wrong_vif_test.rb
sudo env "PATH=$PATH" bundle exec ruby -I. test/kernel/mrib_test.rb
sudo env "PATH=$PATH" bundle exec ruby -I. test/kernel/deliver_test.rb
sudo env "PATH=$PATH" bundle exec ruby -I. test/kernel/forwarding_test.rb
sudo env "PATH=$PATH" bundle exec ruby -I. test/kernel/capture_test.rb
sudo env "PATH=$PATH" bundle exec ruby -I. test/kernel/flow_test.rb
sudo env "PATH=$PATH" bundle exec ruby -I. test/kernel/flow_receive_test.rb
```

CI runs every file in `test/kernel/`.

`forwarding_test.rb` needs `ethtool` and `tc`'s netem;
`capture_test.rb` needs tcpdump.

On ospflab, run them under the VM's lock, as a gate:
`~/routescope/tools/vm-lock shared "pim4r wire checks" -- sudo env ...`.

A case there omits without root or FRR unless `PIM4R_REQUIRE_FRR=1`;
CI sets it. `test/interop/lab.rb` runs FRR's `pimd` natively when it
can, as CI does with the runner's package. Where AppArmor confines the
native `pimd`, as on ospflab, it runs `quay.io/frrouting/frr:10.7.1`
in a container instead. `PIM4R_FRR=native` or `image` picks one, and
`PIM4R_FRR_IMAGE` another image.

## Rules for agents

- Work on a branch named `claude/<short-topic>`, **into
  `develop-pim4r`** ("Branches", above). Never push to `master` or
  `develop-pim4r`.
- Do not stack a pull request on another one's branch.
- One topic per pull request. Small diffs.
- Run the full unit suite before opening a pull request. All tests
  must pass.
- New behaviour needs a test. A fix needs a test that failed before it.
  **Check that the proof proved something:** break the code on
  purpose and see the test fail. Commit before you break it.
- Nothing is merged without the owner's explicit word.
- Larger work starts with a design in routescope's `docs/design/`,
  approved by the owner before any code.
- Update a topic branch by rebasing on `origin/develop-pim4r` and
  pushing with `--force-with-lease`. Do not merge `develop-pim4r` into
  it.
- Cite the RFC section in a comment when you write wire format logic.
  Open the RFC and check the section against its text. Never cite from
  memory. The RFCs are in routescope's `specs/rfc/`, with their errata
  in `specs/errata/`.
- Measure rather than recall: what a router sends, what tcpdump prints,
  what the kernel answers.
- Work out what the code was built to do before concluding it is
  wrong. Say "I do not know why this is like this" until you know.
- Do not delete or weaken a test to make a change pass.
- If you find a bug you are not fixing, list it in the pull request.
- Keep this file true in the pull request that makes it false.
- Nothing about routescope's cloud plans goes in this repository: not
  its documents, this file, branches, commits or pull requests. It is
  public.
- Write in plain, short sentences: code comments, documents, pull
  requests.

## Sharing ospflab with other sessions

Many sessions work on ospflab at once, each on its own topic. These
rules keep one from undoing another's work: rebuilding an image under a
lab, stopping a gate halfway, editing a lab's files. The reasons are in
routescope's `docs/design/shared-vm.md` (approved 2026-11-22).

1. **An image tagged `:latest` is master.** `~/routescope/tools/vm-update.sh`
   builds it from master. To run a branch or a commit, `develop-pim4r`
   included, build it under its own tag, `NAME:SHORTSHA`, with
   `~/routescope/tools/vm-build REPO REF --for PURPOSE`, and remove it with
   `--rm` when its runs are done (routescope `docs/vm-build.md`). Never
   build `NAME:latest` from a branch.
2. **The checkouts in `~` stay on main or master.** vm-update pulls them.
   Branch work happens in worktrees, never in `~/REPO`.
3. **Do not edit `~/labs`.** To run a lab on another image or with other
   files, `routescope-labs fork LAB NAME` copies it to `~/labs/local/NAME`
   under a lab name of its own, so its containers do not collide with the
   original's. Edit the copy, and `routescope-labs retire NAME` when done.
4. **Take the VM's lock around what disturbs others**,
   `~/routescope/tools/vm-lock` (routescope `docs/vm-lock.md`):
   - `exclusive` to restart Docker or routescope, or to stop or redeploy
     a lab you did not start. vm-update takes it itself.
   - `shared` for a gate or a scenario run.

   Run it as the VM's user, with `sudo` inside the command. It waits up
   to 15 minutes; when it gives up (exit 75), ask the user before trying
   again.
5. **A gate's containers have the names of routescope's copy of its
   lab**, `clab-LAB-NODE`. Until the gates run under a name of their own,
   stop routescope's copy through routescope before a gate, and start it
   again after, both under the lock.
6. **A lab run outside routescope** (one only on a branch, deployed by
   hand) is named in `~/vm-changes.md`, with the folder it came from.
7. **Each entry in `~/vm-changes.md` names the session** that made it.

On ospflab, the AppArmor profiles of some FRR daemons are loaded. Any
AppArmor change needs the owner's word; run FRR from its image there.

## Where the work is going

The steps are in routescope's `docs/design/pim-sm.md`, "Work". Each is
a pull request with its tests, into `develop-pim4r`. The first
milestone, steps 0 to 4, is IPv4 forwarding with static RPs and static
joins.

| Step | Status |
| --- | --- |
| 0. The kernel's contracts, measured in namespaces, each script kept as a test | In parts, with step 4's: the controller, the VIFs, `NOCACHE`, an MFC entry and `WHOLEPKT`, #12; a Register at the RP and the upcall for the SPT switch, #13; what a netlink route carries, FRR's distances and its equal-cost choice, #14; the producers' metrics against FRR's assert metrics, #15; on the wire with step 4's mixed-vendor assert test |
| 1. The codec: the header, every message and option, encoded addresses, both checksums, `Validation`, the `to_hash` catalog, `docs/building-objects.md` | Built, #1 |
| 2. `Neighbors` on a manual clock: Hellos, GenID, the DR election, the LAN prune delay; the Hello wire check | Built, #3 |
| 3. `Tree`: the nine machines and the macros, static RPs and the hash, SSM, the SPT policy; section 3 as a functional test | In six pull requests: 3a `RpSet` and `Ssm`, #5; 3b the macros and the downstream machines, #7; 3c the upstream machines, #8; 3d the Register machine and erratum 5342, #9; 3e the Assert machines, with Update_SPTbit, #10; 3f CheckSwitchToSpt, forwarding and section 3, #11 |
| 4. `pim4rd` and `pim4r-cli`, `Mroute`, the MRIB adapter, `pim4r capture`; the wire checks and mixed-vendor forwarding with static RPs | In parts: 4a `Mroute` and the kernel tier, #12; 4b step 0's Register and wrong-VIF contracts, `docs/kernel.md`, #13; 4c `Netlink` and `KernelMrib`, #14; 4d `Producers`, #15; 4e the yield on an unavailable metric, #16; 4f `pim4rd` and `pim4r-cli` without the kernel's forwarding, #17; 4g the kernel's forwarding, the Registers the RP forwards itself, and the switch held back, #18; 4h `pim4r capture`, `docs/capture.md`, #19; 4i the mixed-vendor tests with FRR, `docs/mixed-vendor.md` |
| 5. `Bsr`; its wire check and RP failover with FRR's BSR | In parts: 5a `Bsr` on its own, `docs/bsr.md`, #21; 5b `pim4rd`'s BSR, #22; 5c the wire check both ways against FRR, #23; 5d RP failover through FRR's BSR, `docs/mixed-vendor.md`, #24 |
| 6. `Fault`, `Behaviour`, the functional tier with the property test | In parts: 6a `Fault`, `docs/fault.md`, #25; 6b `Behaviour`, `docs/behaviour.md`, #26; 6c the BSR election on `CoreNet` and the property test, `docs/functional.md`, #27 |
| 7. `pim4r-sim` and the fault matrix against `pim4rd` | Built, #28: 7a `pim4r-sim`, `docs/sim.md`; 7b the fault matrix against `pim4rd`, `docs/fault-matrix.md` |
| 8. routescope: the integration, then its views | Built: 8a the image, `pim4r` and `pim4r-capture`, #30; 8b `develop-pim4r` into `master`, #31; 8c routescope's pin, checkout and images, routescope #615; the views, routescope `docs/design/pim-views.md`, #618 and #644 |
| `develop-pim4r` into `master` | Done seven times: #31, the first version; #34, with #33's `pim4r-flow` and `pim4r-sim`'s `GET /api/info`; #45, IGMP's steps 1 to 4; #48, IGMP step 5's pim4r parts, #46 and #47; #51, IGMP's step 7, FRR's behaviour, #50; #56, the SPT policy while pim4rd runs, #54 and #55; #58, PIM's step 10, FRR's behaviour, #53, merged as c88c15b |
| 9. pim-lab and pim-frr | Built in routescope #644, in its CI's lanes when touched |
| IGMP, `igmp.md`'s steps 1 to 4 | In parts: 1 the codec, `IGMP::Validation` and the catalog, #35; 2 `Querier`, `Group`, `Router` and `Host` on a manual clock, #36; 3 IGMP in `pim4rd`, with the wire checks against Linux hosts and FRR and the mixed-vendor forwarding test, #37; 4 in four: 4a `IGMP::Fault`, the catalog, #38; 4b `pim4r-sim`'s IGMP API, its hosts and its faults, #40; 4c the fault matrix against `pim4rd`, #41; 4d `IGMP::Behaviour`, `/api/igmp/behave` and each behaviour against a `Router`, #42; 4e the receiver LANs with `PIM::Tree` and the property with losses, #43 |
| IGMP, `igmp.md`'s step 7: FRR's behaviour | Built, #50: FRR's column of IGMP's fault matrix and FRR against the ten behaviours, `test/matrix/igmp_fault_matrix_frr_test.rb` and `igmp_behaviour_frr_test.rb`, in CI's `frr-behaviour` job; `docs/igmp.md`, "FRR's behaviour" |
| 10. FRR's behaviour: its column of the fault matrix | Built, #53: FRR's column of PIM's fault matrix, `test/matrix/fault_matrix_frr_test.rb`, in CI's `frr-behaviour` job; `docs/fault-matrix.md`; in `master` by #58, merged as c88c15b |
| routescope's multicast bench, topic 0: the SPT policy while pim4rd runs | Built, #54: `policy.spt_switch` and `show.policy`, a `policy` event, `docs/daemon.md`, "The SPT policy while it runs"; routescope `docs/design/multicast-sources.md`, approved 2026-12-21. Checked on a fork of pim-lab: held, delivered on the RP tree; allowed, l1's RPF to r2; set back, both last-hop routers on their file's policy. In `master` by #56, merged as 8d2cc32 |

Later, each with its own design: IPv6 with MLD, BSR's scoped zones,
Anycast RP and MSDP, PIM as a BFD client, and MVPN in bgp4rd.

### The develop-pim4r branch, as it goes

- 2026-12-14: `develop-pim4r` cut from `master`'s first commit.
- 2026-12-14: step 1, the codec, opened as #1 into `develop-pim4r`;
  merged the same day, its push run green.
- 2026-12-14: step 2, `Neighbors` and the Hello wire check, opened as
  #3 into `develop-pim4r`; merged the same day.
- 2026-12-14: #4, the `to_hash` catalog built all four ways, from a
  check of step 1 against bgp4r's practices; merged the same day.
  `develop-pim4r`'s push run with both, the FRR interop job included,
  was green.
- 2026-12-14: step 3a, `RpSet` and `Ssm`, opened as #5.
- 2026-12-14: #6, the consistency of the codec, tests and this file
  with the other protocol repositories, opened. #5 and #6 merged the
  same day, with the owner's word; `develop-pim4r`'s push run green,
  the FRR interop job included.
- 2026-12-14: step 3b, `Tree` with the downstream machines and the
  macros, and the Join/Prune wire check, opened as #7; merged the same
  day, with the owner's word; `develop-pim4r`'s push run green.
- 2026-12-14: step 3c, the upstream machines, RPF' on a static `Mrib`,
  and the upstream wire check, opened as #8; merged the same day, with
  the owner's word; `develop-pim4r`'s push run green.
- 2026-12-14: step 3d, the Register machine, the RP's answer to a
  Register with erratum 5342, the Keepalive Timer from data, and the
  Register wire check both ways, opened as #9; merged the same day,
  with the owner's word; `develop-pim4r`'s push run green.
- 2026-12-14: step 3e, the (S,G) and (*,G) Assert machines, the assert
  macros and metrics, Update_SPTbit and 4.2's data-triggered Assert,
  and the Assert wire check both ways, opened as #10; merged the same
  day, with the owner's word; `develop-pim4r`'s push run green.
- 2026-12-14: step 3f, CheckSwitchToSpt, the forwarding decision of
  4.2, a policy that may change at run time, and section 3 as the
  first functional tests, on `Net`, opened as #11. It adds no message,
  so no wire check: the SPT switch with FRR upstream is step 4's
  mixed-vendor forwarding test. Merged as 99769ce, with the owner's
  word; `develop-pim4r`'s push run green.
- 2026-12-14: step 4, in parts, each merged once its CI is green (the
  owner's word). Step 0's measurements come first in it, as the
  design asks. 4a, `PIM::Mroute` and the kernel tier with its first
  test, opened as #12. Its first CI run failed: GitHub's runner sets
  `rp_filter` 2, loose reverse-path filtering, which new namespaces
  inherit; `Netns` now sets 0.
- 2026-12-14: 4b, step 0's first two contracts, a Register at the RP
  and the upcall for a packet on the wrong VIF, measured and kept as
  tests, with `docs/kernel.md`, opened as #13. Amended after review:
  Linux makes none of 4.4.2's checks, so admitting a Register is the
  daemon's requirement; the wrong-VIF 3 s are a rate limit, not a
  bound on the switch.
- 2026-12-15: 4b merged as 4891b66. 4c, the MRIB adapter from the
  kernel: `PIM::Netlink` and `PIM::KernelMrib`, step 0's MRIB
  measurement and FRR's route table as a fixture, opened as #14. The
  producers' metrics, the check against FRR's Asserts and `Tree`'s
  handling of an unavailable field come next.
- 2026-12-15: 4c merged as bf731f0, with ospfd's protocol 89 added to
  the preferences before the merge. 4d, `PIM::Producers`: the metric
  from ospfd's and isis4rd's APIs, held to FRR's assert metrics in a
  recorded lab, opened as #15. FRR sent no Assert on the wire there; the
  mixed-vendor assert test checks it.
- 2026-12-15: 4d merged as 752dc2b. 4e: `Tree` takes an unavailable
  preference or metric as the design says. It sends no Assert or
  AssertCancel, yields to a valid Assert on that interface alone, and
  answers a `MribUnavailable`; opened as #16.
- 2026-12-15: 4e merged as 1cf9a43, after its interop peer's connected
  routes were given preference and metric 0. 4f: `pim4rd` and
  `pim4r-cli`, the protocol without the kernel's forwarding: the file,
  a raw socket per interface, `Neighbors` and `Tree` on one thread,
  `KernelMrib` following the route monitor, the JSON-lines API and its
  events; checked against FRR, with an adjacency, the goodbye and a
  static SSM join; opened as #17. The rest of step 4 is 4g, the kernel's
  forwarding with the Register checks at the RP and delivery while the
  SPT switch waits; 4h, `pim4r capture`; 4i, the mixed-vendor tests.
- 2026-12-15: 4f merged as f7836a3, with the owner's word. 4g: the
  kernel's forwarding. A VIF per interface and the register VIF; an
  entry per (S,G) as `Tree#forwarding` says, set again after each
  change; the RP forwards a Register's packet itself after `Tree`'s
  checks, and no entry forwards from `pimreg`; a packet on a wrong VIF
  comes up whole and is sent on when it starts the source tree; the
  counters keep the Keepalive Timers; `show.mfc`. Three `pim4rd`s in
  namespaces lose and double no packet across both switches, forward
  no Register 4.4.2 refuses, and deliver on the RP tree while a flood
  holds the switch back; opened as #18.
- 2026-12-15: 4g merged as 4f2d6c3, with the owner's word. 4h:
  `pim4r capture --protocol pim`, PIM dissected for routescope's packet
  pane as ldp4r's helper does, held to tcpdump's line for every packet
  FRR sent in the fixtures, and run live on a veth and on `any`;
  `--protocol igmp` refused until IGMP is built, and the image left to
  step 8; opened as #19.
- 2026-12-15: 4h merged as dadbcc3, with the owner's word. 4i: the
  mixed-vendor tests, `pim4rd` and FRR's pimd through the kernel.
  Section 3's phases with FRR as the RP and as the DR, and an Assert
  won by each (`docs/mixed-vendor.md`). They found three things in
  `pim4rd`, fixed with tests: a Register handled before its native
  packet's upcall at the RP, so upcalls now come first; a receiver
  joining while S sent waited up to 10 s for the kernel's unresolved
  entry, which `Core` now lets go; and `rpf_missing` said "no route"
  when only the state had gone. FRR 10.7.1 does not forward the first
  Register's packet, can wait up to 31 s for its SPT bit, and keeps
  forwarding as a sparse-mode Assert loser; the tests allow for each.
- 2026-12-15: 4i merged as 0acedb0, with the owner's word; step 4 is
  done. Step 5 is in four parts: 5a `Bsr` on its own, 5b `pim4rd`'s
  BSR, 5c the wire check both ways against FRR, 5d RP failover with
  FRR's BSR. 5a: RFC 5059 for the global zone, both machines, Store
  RP-Set with fragments, the C-RP-Set and holdtime 0 at the BSR, the
  C-RP's backoffs, a new neighbor primed, and BS_Rand_Override; FRR's
  recorded Bootstraps stored (`docs/bsr.md`).
- 2026-12-15: 5a merged as 0989e96, with the owner's word. 5b:
  `pim4rd`'s BSR. The file's `candidate_bsr` and `candidate_rp`;
  Bootstraps and C-RP-Advs sent and read by Core; the RP-Set's changes
  run `Tree`; a new neighbor primed; holdtime 0 on stop; `show.bsr`,
  `expires_in` on `show.rp`, and the `bsr` and `rp` events. On
  ospflab, three pim4rds learn the RP from the BSR, and a graceful stop
  takes it away in 0.24 s (`test/kernel/bsr_test.rb`).
- 2026-12-15: 5b merged as cbbb83b, with the owner's word. 5c: the
  wire check, `test/interop/bsr_wire_test.rb`, FRR elected and then
  pim4rd, each reading the other's Bootstrap and C-RP-Adv. FRR 10.5.1
  and 10.7.1 withdraw a C-RP with Prefix Count 0 and holdtime 0, which
  RFC 5059 4.2 forbids; on the owner's answer, our BSR takes it as
  every range of that RP withdrawn. FRR 10.7.1, a pending candidate at
  a higher priority, stores the RP-Set of our lower Bootstrap, which
  3.1.1 does not have it do.
- 2026-12-16: 5c merged as 61be5e8, with the owner's word. 5d: RP
  failover through FRR's BSR, `test/interop/rp_failover_test.rb`, with
  the BSR kept alive. A graceful stop: D and L took FRR as RP 1.05 to
  1.84 s after, with 3 packets lost. A crash: FRR's BSR kept the dead
  RP until its 150 s holdtime ran out, and D and L moved 1.0 to 3.7 s
  after. The interop job's timeout goes to 30 minutes.
- 2026-12-16: 5d merged as 8534fa4, with the owner's word. Step 6 is
  in three parts: 6a `Fault`, 6b `Behaviour`, 6c the functional tier
  with the property test. 6a: `PIM::Fault`, 22 entries, one per
  finding and `option_overrun`, each with its finding's action and
  section from `Validation::RULES` (`docs/fault.md`).
- 2026-12-16: 6b: `PIM::Behaviour`, the nine scripts of the design,
  each a `Daemon::Core` inside whose sends it changes or adds to, run on
  a LAN of Cores in `test/unit/behaviour_test.rb`. `Core#dr_priority`
  for `dr_grab`. An assert winner must reach the RP off the LAN, or the
  Core inside it joins on the LAN and the loser goes back to NoInfo
  (4.6.2).
- 2026-12-16: 6a and 6b merged as 8e46087 and 51a4108, with the owner's
  word. 6c: `CoreNet`, Cores on LANs, and `Routes`, the unicast routes
  of both harnesses; a BSR election across several hops; the property
  test on random topologies (`docs/functional.md`). Found: a candidate
  BSR does not refresh its RP-Set when its timer expires (5059 3.1.1),
  so after a crash D and E had no RP for 4 s, between the old mappings'
  holdtime and the new BSR's second Bootstrap; and an RP that never
  switches to the SPT takes Registers for ever, even with nobody to
  give them to (7761 4.4.2). Seed 25 found `Net`'s connected routes had
  no metric, where `KernelMrib` gives 0: S's DR then took 4e's yield, and
  duplicates stayed on a LAN where both trees arrive. Seed 38 found a
  router on the RP tree alone that lost an (S,G) Assert and never pruned
  S upstream: `Tree` ran (S,G,rpt) only for sources with other state;
  the Assert's sources now count (7761 4.1.3, 4.5.6). Seed 38 then
  loops every 4 s as the RFC has it: the RP's source tree crosses the
  LAN of receivers that stay on the RP tree, and the winner's
  AssertCancel (4.6.6 rule 8) hands S back to the RP tree, which
  rejoins S through the LAN; `LOOPS` allows its duplicates, and whether
  to break the loop is open. Each router ranks
  equal-cost next hops at random, and half the seeds have section 3.6's
  LAN, so an assert loser that forwards is caught. `Tree.addr`,
  `Mrib#lookup` and `RpSet#rp` keep what they parsed: a seed took 41 s
  of CPU, now 5.3 s.
- 2026-12-16: 6c merged as bd1b7f8; `develop-pim4r`'s push run green.
  Step 6 is built. 7a: `pim4r-sim`, one PIM neighbor driven over HTTP,
  pim4rd's own Core on pim4rd's Runner and sockets, with the design's
  eight actions and five reads (`docs/sim.md`). A Behaviour runs from
  the start or adopts the running Core; a new candidacy starts the
  neighbor again, since a Core's is its file's. Tested alone, beside a
  Core on a LAN in memory, and against `exe/pim4rd` in namespaces.
- 2026-12-16: 7b on the same branch: the fault matrix against `pim4rd`
  (`docs/fault-matrix.md`), each entry sent by `pim4r-sim` to a fresh
  `pim4rd` in namespaces, in a CI job of its own. All 22 cells agree
  with the RFC. A second test holds the measure: each kind of message,
  sent valid, changes what a cell reads. Recorded where the RFC is
  silent: an Assert of one octet is discarded; a Hello whose option
  overruns it is used; a C-RP-Adv with no prefix puts its RP in a BSR's
  C-RP set for 224/4. A script may now act at once, `after: 0`, so a
  neighbor can send no Hello of its own. #28's first run lost packets 5
  to 10 in `forwarding_test.rb`'s FRR-as-RP case once; its rerun passed.
- 2026-12-16: 7 merged as ec9ab96. Its push run lost packets 1 to 14 in
  `rp_failover_test.rb`'s graceful stop, before the failure; a rerun
  passed. The cause, captured on ospflab in 3 runs of 8: L took R as
  RP(G) from B's Bootstrap before R did, so R dropped L's Join(*,G)
  (RFC 7761 4.5.1, `rp_mismatch`) and stopped D's Registers with an
  empty olist; L's periodic Join came 60 s later. The test now waits
  for R to hold the Join (`docs/mixed-vendor.md`). The interop job
  keeps a failed test's pim4rd logs with the run. The FRR-as-RP loss
  of #28's first run is not explained: 15 runs on ospflab with FRR
  10.5.1, CI's release, lost only packet 1.
- 2026-12-16: #29 merged as 5183091; `develop-pim4r`'s push run
  green. Step 8 is routescope's: first its integration, as rip4r's
  (routescope #610), then a pull request per view. 8a here: the
  `Dockerfile`, after rip4r's, with `pim4r` (pim4rd, pim4r-cli,
  pim4r-sim) and `pim4r-capture`, and an `image` job in CI. On
  ospflab, two pim4rd containers with `NET_ADMIN` and `NET_RAW` on a
  Docker network became neighbors and elected a DR within 2 s. 8b is
  `develop-pim4r` into `master`, so routescope can pin it (8c).
- 2026-12-16: 8a merged as 8be23f6. Docker Hub refused CI's pull of
  `ruby:4.0-slim` with a 429 on #30, and Google's mirror on the push
  run after it; the image job now tries Docker Hub, Google's mirror
  and AWS's mirror in turn, three rounds. 8b, `develop-pim4r` into
  `master`, is #31.
- 2026-12-16: 8b merged as 2d9d4fc, routescope's pin (routescope #615).
  routescope's views are `docs/design/pim-views.md` (approved
  2026-12-16, routescope #618). Its first two answers are here:
  `pim4r-sim` answers `GET /api/info` in `api.info`'s shape, and
  `pim4r-flow` sends a multicast flow or counts it per receiver
  (`docs/flow.md`), for routescope's delivery step. Its `receive` holds
  a node's group memberships and counts the runs routescope watches on
  them, for IGMP's views (routescope `docs/design/igmp-views.md`).
- 2026-12-19: #33 merged into `develop-pim4r`, then `develop-pim4r`
  into `master` again as d0ad4d2 (#34), routescope's pin since its
  #644. Rule 8's rebase replayed only #33's commits, to the same tree,
  and GitHub declined its push: both branches require a pull request
  ("Branches"). #34 merged at once when auto-merge was set: its four
  required unit jobs had passed, while its kernel and interop jobs ran
  on; each had passed on the same tree in #33.
- 2026-12-19: IGMP's step 1, opened as #35: the codec of all three
  versions, `IGMP::Validation` and the catalog's entries, held to what
  FRR 10.7.1's pimd and Linux hosts sent (`test/fixtures/igmp.pcap`)
  and to tcpdump's line for every message, the codec's edge cases
  included. Validation adds four findings to `igmp.md`'s table, where
  the RFCs say what to do or nothing: `truncated`, `bad_length`,
  `additional_data` and `newer_querier`.
- 2026-12-19: IGMP's step 2, opened as #36: `Querier`, `Group` and
  `Host` on a manual clock, with every row of Tables 8, 9 and 10 a test,
  Tables 11 to 14, and a fourth class, `Router`, one interface's
  `Querier` and `Group`s, which pim4rd will run. A first functional
  test puts two routers and their hosts on a LAN in memory. The choices
  the RFCs leave are in `docs/igmp.md`. On the owner's review the same
  day: each specific Query keeps its own retransmission time; a host's
  Older Version Querier Present Interval is Linux's 260 s, not 9776
  8.12's text, measured twice on ospflab; RFC 2236's 10 s window in the
  older modes; and 4.2.17's split and cut records, in a budget the
  interface gives.
- 2026-12-19: IGMP's step 3, opened as #37: IGMP in `pim4rd`, opt in
  per interface (`igmp:`), read and sent on the multicast routing
  socket with `IP_PKTINFO`, checked under the interface's policy, its
  membership given to `Tree` beside the static joins, with
  `show.igmp_interfaces`, `show.igmp_groups`, `show.igmp_stats`,
  `clear.igmp` and events of kind `igmp`. 224.0.0.0/24 is left out, as
  FRR leaves it (RFC 5771 4). Against Linux hosts at v1 to v3 and FRR
  10.7.1: the querier election both ways, each side reading the other's
  specific Queries, and a receiver's (S,G) forwarded by whichever is DR
  while the other queries (`docs/igmp.md`, "With Linux hosts and FRR").
- 2026-12-19: IGMP's step 4, in four pull requests, as PIM's steps 6
  and 7 were. 4a, opened as #38: `IGMP::Fault`, one entry for each
  `Validation` finding and its variants, 21 in all, each the whole IPv4
  packet, since IGMP's faults are also in the IP header. Each router
  entry, given to pim4rd's `Core` under each policy, is counted once
  and leaves the state a table names (the review of #38). It found a
  router in v2 mode adopting a v3 Query's QRV and QQI, which RFC 9776
  7.3.1 leaves open; decided in the next entry.
- 2026-12-19: #39, a router configured for v2 keeps its own robustness
  and Query Interval when it hears a v3 Query; it still elects by
  address and warns (the owner, on the review of #38).
- 2026-12-20: IGMP's 4b, opened as #40: `pim4r-sim`'s IGMP API,
  `/api/igmp/hosts`, `join`, `send` and `fault`, with no PIM neighbor
  needed. Each host is an `IGMP::Host` on an address of its own. Its
  packets go through an `AF_PACKET` socket per interface, measured:
  a raw IP socket would fill in a source of 0.0.0.0, and would hear
  a group only after the interface joined it. Its review: a v1 or v2
  Report of one host now reaches the other hosts once it is sent, so
  they suppress theirs, and one not sent suppresses nothing and stops
  none of the others due with it; a stop finishes when a Leave cannot be sent; and every
  action of the API is taken from the loopback only, whatever the
  bind. ldp4r-sim, bfd4r-sim, eigrp4r-sim and rip4r-sim, whose API this
  one copies, still take actions from any address they bind.
- 2026-12-20: IGMP's 4c, opened as #41: IGMP's section of the fault
  matrix (`docs/fault-matrix.md`), each router entry of `IGMP::Fault`
  sent whole by `pim4r-sim` to a fresh `pim4rd` in namespaces, held to
  the RFC, in CI's fault matrix job. Every entry agrees. pim4rd is
  10.1.0.20, above the sim, with robustness 3 and a Query Interval of
  60, so a General Query elects the sim and a default shows. The
  control found that a Group-and-Source-Specific Query from the sim
  sets pim4rd's robustness to its QRV while pim4rd stays querier: RFC
  9776 4.1.6 adopts the QRV of any Query, as `Querier` was built to.
  Its review: each entry's groups and querier are also held to a
  table of the state the RFCs lead to, so an ignored record installed
  or a wrong default fails; a Last Member Query Interval of 5 s, so a
  lowered timer is still there when read; and a teardown that cleans up
  after a sim that exited. `test/matrix/fault_matrix_test.rb`, PIM's,
  has the same teardown, not changed here.
- 2026-12-20: 4c merged as afbdeea. IGMP's 4d, opened as #42:
  `IGMP::Behaviour`, the ten behaviours of routescope
  `docs/design/igmp.md`'s table (`docs/igmp.md`, "Behaviours"), and
  `POST /api/igmp/behave` in `pim4r-sim` (`docs/sim.md`). `IGMP::Host`
  gained `version:`, `speak` and `forget`, for an older host and a
  silent leave. A router script is an `IGMP::Router` of its own, which
  the sim's hosts hear and which hears them. Each behaviour runs against
  an `IGMP::Router` in `test/functional/igmp_behaviour_test.rb`, three
  against `pim4rd` in namespaces. A router script's router also records
  the link-local groups the kernel of `pim4rd`'s namespace reports.
  The design's functional cases with `PIM::Tree`, and the property with
  losses, are left for 4e.
- 2026-12-20: 4d merged as 55da6b8. IGMP's 4e, opened as #43: the
  design's functional cases with `PIM::Tree`. `Net` gains IGMP routers
  and hosts, their membership given to each Tree through
  `Core.local_membership`, `Core#membership`'s translation made a class
  method. Receiver LANs where the querier, the DR and the assert winner
  are three routers, and where the (*,G) and (S,G) winners are two;
  every check measured against RFC 7761 4.6.2 and 4.6.3, and each test
  seen to fail with its piece of IGMP taken out. The LAN property gains
  losses below the robustness, one message of each retransmission
  train lost but never two in a row. Two early failures were my loss
  model's, keyed too coarsely, not IGMP's: a train is per group for a
  mode change or a Group Specific Query, per source otherwise.
- 2026-12-20: 4e merged as 84a23ca. #44: `docs/igmp.md` gave the
  Group Membership Interval as 260 s in "With Linux hosts and FRR".
  With `pim4rd`'s defaults it is 270 s, (2 x 125) + (2 x 10), RFC 9776
  8.4; 260 s is a host's Older Version Querier Present Interval and a
  router's Older Host Present Interval. Found on the review of
  routescope #648.
- 2026-12-20: IGMP's step 5, routescope's views, is routescope
  `docs/design/igmp-views.md`, approved that day (#649). Its first
  pim4r part, `pim4r-flow receive`, opened as #46: a node's receiver
  behind a Unix socket, 64 memberships, source filters to the kernel's
  `igmp_max_msf`, 16 watched runs counted exactly by two bitmaps, and
  no wakeup when idle. Measured: 19.6 MB resident idle, 21.0 MB at its
  limits. IGMP in `pim4r capture` is the second part. The review of
  #46 found three bugs, each fixed with a test that failed first: a
  membership took the datagrams of another interface's, as Linux's
  `IP_MULTICAST_ALL` is on by default; a report ready in the same
  select as its datagrams ended its watch before reading them; and a
  request of the wrong shape raised out of the client's handler and
  ended the receiver. Its second review found a fourth: a read that went
  on until its socket was empty let a sender that never stops hold the
  loop. Each read is now one pass of at most a full queue,
  `SO_RCVBUF / 256 + 1` datagrams, from a measured 964 bytes each.
  #46 merged as 49c440a.
- 2026-12-21: the second pim4r part, IGMP in `pim4r capture`: the
  `igmp` entry, IP protocol 2 under no, one or two VLAN tags; its
  walker from the octets (RFC 9776 4.1, 4.2; RFC 2236 2), and
  `IGMP::Validation`'s findings with the IPv4 header's addresses and
  its Router Alert. FRR's and Linux hosts' 76 packets read as tcpdump
  4.99 reads them, with no finding. Opened as #47. Its review found
  two: an IPv4 fragment of PIM or IGMP was read as a message, with false
  findings; it is now shown as a fragment and not judged. And a Router
  Alert counted when it was malformed; it now counts only as RFC 2113
  2.1 writes it, length 4 and value 0 inside the header. Merged as
  46202dc.
- 2026-12-21: `develop-pim4r` into `master` opened as #48, with #46 and
  #47, so routescope's pin can reach them. Rule 8's rebase is not done,
  as for #45 (the owner's choice): `master`'s three merges, of #31,
  #34 and #45, are not on `develop-pim4r`, and the merge's tree is
  `develop-pim4r`'s own. Merged as 5cfc6fa.
- 2026-12-21: IGMP's step 7, FRR's behaviour, last (amendment 1's
  stage 4), #50: FRR 10.7.1's pimd, from its
  image, as the IGMP router alone against `pim4r-sim`. Its column of
  IGMP's fault matrix, each router entry, read from FRR's counters,
  state and log, since FRR names no finding; and the ten behaviours,
  with FRR's timers short. Both record and hold nothing, in a new
  `frr-behaviour` job, as ldp4r's: Mondays, on demand, and on a pull
  request that touches what they measure. FRR differs from the RFCs in
  six ways, the same in every run (`docs/igmp.md`, "FRR's
  behaviour"): no v1 compatibility, a group kept in v2 mode, a Group
  Membership Interval with one Query Response Interval, not RFC
  9776's two, a General Query of the other version not heard, a QQIC
  of 0 not the default, and an Other Querier Present Interval it shows
  but does not keep.
  The lab's constants moved to `FaultMatrix::Igmp`, so both columns
  read one `EXPECT`; `FrrNs` gained `said`, FRR's log. Two reviews:
  each interval FRR shows checked against RFC 9776's, a behaviour
  inconclusive when FRR counted none of its messages, the job's summary
  only what its own run measured, and FRR's own kernel's Reports
  counted apart in the behaviours, which cannot drop them as the column
  does. One run's interop job lost datagram 5 in `test_frr_as_the_rp`,
  where only 1 may go; it passed on a rerun, and #50 touches no PIM
  forwarding. Merged as 7418cea.
- 2026-12-21: `develop-pim4r` into `master` opened as #51, with #50.
  Rule 8's rebase is not done, as for #45 and #48: `master`'s four
  merges are not on `develop-pim4r`, and the merge's tree is
  `develop-pim4r`'s own. Merged as 333f71e.
- 2026-12-21: routescope's multicast bench, topic 0, opened into
  `develop-pim4r`: `policy.spt_switch` and `show.policy`, outside
  `config.*`, which `pim-sm.md` keeps for the candidate and commit.
  Its nine CI jobs green, interop's 12m45s, it merged as 5e3a9c7 (#54).
  One datagram came twice to rcv1 at the switch to the SPT on the fork;
  why is not known yet.
- 2026-12-21: #55, the log of #54, merged as 746bde1. `develop-pim4r`
  into `master` opened as #56, with #54 and #55, so routescope's pin can
  reach `policy.spt_switch`. Rule 8's rebase is not done, as for #45,
  #48 and #51: `master`'s five merges are not on `develop-pim4r`, and
  the merge's tree is `develop-pim4r`'s own. Merged as 8d2cc32.
- 2026-12-21: `pim-sm.md`'s step 10, FRR's behaviour, last (amendment
  1's stage 4): FRR 10.7.1's pimd, from its image, at 10.1.0.1
  against `pim4r-sim`, each entry of PIM's catalog. FRR names no
  finding, so a cell says which of FRR's traffic counters moved,
  whether its state changed and whether a Register-Stop came, judged
  as pim4rd's is, by the catalog's action, with nothing counted for
  discarded. It records and holds nothing, in the `frr-behaviour` job
  beside IGMP's. 10.99.0.8 is a local route in FRR's namespace, not an
  address: zebra gives FRR every interface address as its own, so on
  the loopback a Register to it was to FRR (RFC 7761 4.4.2). FRR
  differs from the RFC on three entries, the same in two runs: it
  accepts a Null-Register whose dummy header's checksum is wrong, which
  4.9.3 says it SHOULD discard, and it drops a Join/Prune whole at a
  group whose Number of Pruned Sources is more than is there, or of
  another family than the upstream neighbour, where 4.9.5 says to
  process the same family's addresses. A third test sends those two
  with a valid Join(*,G) after and before the bad group: after, FRR
  loses it; before, it keeps it. FRR may make (S,G) state on a Register
  to the RP, which 4.4.2 allows and pim4rd does not; the cell says
  "not pim4rd's outcome". `frr_igmp_lab.rb` became `frr_sim_lab.rb`,
  for both protocols.
- 2026-12-21: #53 merged as 3daee0a, after two rebases onto
  `develop-pim4r` for #54, #55 and #57, which changed the same lines
  here; its ten CI jobs green. The column only: FRR against PIM's nine
  behaviours is not run (the owner's choice). `develop-pim4r` into
  `master` opened as #58, with #53, a seventh time. Rule 8's rebase is
  not done, as for #45, #48, #51 and #56: `master`'s six merges are not
  on `develop-pim4r`, and the merge's tree is `develop-pim4r`'s own.
- 2026-12-22: #59 merged as dd10197, then #58 as c88c15b, every check
  green on dd10197. PIM-SM's ten steps and IGMP's seven are on
  `master`. routescope's pin stays at 8d2cc32: #53 adds only tests and
  documents.

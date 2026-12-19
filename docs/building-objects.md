# Building objects

pim4r builds every PIM message, Hello option and encoded address, and
every IGMP message, the same way, as bgp4r, bfd4r, ldp4r and rip4r do. This guide is run by
`test/unit/docs/building_objects_test.rb`: every example below runs, in
order, and each `# =>` is checked.

```ruby
require 'pim4r'
```

## Four ways in

Each class is built from field values, a Hash, its wire octets, or
another instance. All four give the same object, and `encode` is the
measure.

```ruby
a = PIM::Message.new(type: :hello, options: [{ type: :holdtime, value: 105 }])
b = PIM::Message.new({ type: :hello, options: [{ type: :holdtime, value: 105 }] })
c = PIM::Message.new(a.encode)
d = PIM::Message.new(a)
[a == b, a == c, a == d]   # => [true, true, true]
a.class                    # => PIM::Hello
a.to_shex                  # => '2000df93000100020069'
a.to_hash                  # => { type: :hello, options: [{ type: :holdtime, value: 105 }] }
```

`PIM::Message.new` gives the class of the type; each class can be built
alone too, as `PIM::Hello.new(options: [])`. A String is always wire
octets. A field that is a String goes in a Hash. A constructor reads
its String and leaves it as it was.

`to_s` is tcpdump 4.99's line:

```ruby
a.to_s   # => 'PIMv2, Hello, length 10'
```

## Nothing is validated

Building and encoding never check. Any version, type, checksum, family
or count goes on the wire, so a router can be watched handling it. Only
what cannot be represented is refused: a value too wide for its field.

```ruby
null = PIM::Message.new(type: :register, null: true, checksum: 0xdead)
null.to_shex     # => '2100dead40000000'
odd = PIM::Message.new(type: :hello, version: 3, options: [{ type: 18, value: "\x00\x00\x00\x00".b }])
odd.to_s         # => 'PIMv3, length 12'
wide = (PIM::Message.new(type: :join_prune, upstream: '10.0.0.1', holdtime: 70_000) rescue $!)
wide.message     # => 'holdtime 70000 does not fit (0 to 65535)'
```

What a receiver makes of a message is `PIM::Validation`'s, below.

## Addresses

The encoded unicast, group and source addresses of RFC 7761 4.9.1. In
a message's Hash, an address alone is a String: `'10.0.0.1'`, a group
`'239.1.0.0/16'`, a source `'10.9.9.9'`, an (S,G) entry. A Hash gives
every field.

```ruby
s = PIM::Address::Source.new(source: '10.0.0.9', wildcard: true, rpt: true)
s.kind       # => :star_g
s.to_s       # => '10.0.0.9(SWR)'
s.to_shex    # => '010007200a000009'
g = PIM::Address::Group.new(group: '239.1.0.0/16')
g.to_shex    # => '01000010ef010000'
```

An address of a family or encoding PIM does not define cannot be read,
since nothing says how long it is: it is kept with every octet that
followed it, and written back as it came.

```ruby
u = PIM::Address::Unicast.new(['0700deadbeef'].pack('H*'))
u.readable?  # => false
u.to_hash    # => { family: 7, octets: ['deadbeef'].pack('H*') }
```

## Messages

Hello and its options, by name or type number:

```ruby
h = PIM::Message.new(type: :hello, options: [{ type: :holdtime, value: 105 },
                                             { type: :lan_prune_delay, propagation_delay: 500, override_interval: 2500 },
                                             { type: :dr_priority, value: 1 },
                                             { type: :genid, value: 0x1234abcd },
                                             { type: :address_list, addresses: ['10.0.1.1'] }])
h.holdtime                    # => 105
h.option(:genid).value        # => 0x1234abcd
h.option(2).to_s              # => 'LAN Prune Delay Option (2), length 4, Value: T-bit=0, LAN delay 500ms, Override interval 2500ms'
```

An option's value given as octets is kept under its type, known or not:

```ruby
o = PIM::Option.new(type: 65001, value: "\x01\x02".b)
o.class    # => PIM::Option::Unknown
o.to_shex  # => 'fde900020102'
```

Join/Prune, its group sets and their sources. A (*,G) entry is the RP
with the W and R bits, an (S,G,rpt) entry R alone, an (S,G) entry
neither (4.9.5.1):

```ruby
jp = PIM::Message.new(type: :join_prune, upstream: '10.0.0.1', holdtime: 210,
                      groups: [{ group: '239.1.1.1/32',
                                 joins: [{ source: '10.0.0.9', wildcard: true, rpt: true }],
                                 prunes: [{ source: '10.9.9.9', rpt: true }] }])
jp.groups[0].joins.map(&:kind) + jp.groups[0].prunes.map(&:kind)   # => [:star_g, :sg_rpt]
jp.groups[0].to_s             # => '239.1.1.1, joined sources: 1, pruned sources: 1'
```

Register carries the data packet; its checksum covers the first 8
octets only (4.9.3). `dummy_header` makes a Null-Register's:

```ruby
r = PIM::Message.new(type: :register, null: true,
                     packet: PIM::Register.dummy_header(source: '10.9.9.9', group: '239.1.1.1'))
[r.inner_source, r.inner_group]   # => ['10.9.9.9', '239.1.1.1']
r.detail                          # => 'Flags [ Null ]'
```

The others:

```ruby
PIM::Message.new(type: :register_stop, group: '239.1.1.1', source: '10.9.9.9').detail   # => 'group=239.1.1.1 source=10.9.9.9'
PIM::Message.new(type: :assert, group: '239.1.1.1', rpt: true, preference: 0x7fffffff, metric: 0xffffffff).cancel?   # => true
bsm = PIM::Message.new(type: :bootstrap, fragment_tag: 1, bsr_priority: 10, bsr: '10.0.0.11',
                       ranges: [{ group: '239.2.0.0/16', rps: [{ address: '10.0.0.12', holdtime: 150, priority: 192 }] }])
bsm.ranges[0].rp_count        # => 1
crp = PIM::Message.new(type: :candidate_rp_adv, rp: '10.0.0.12', groups: ['239.2.0.0/16'])
crp.detail                    # => 'prefix-cnt=1 prio=192 holdtime=2m30s RP=10.0.0.12 Group0=239.2.0.0/16'
```

A count that lies is kept, and as many entries as the octets hold are
read. Octets after what could be read are the message's `trailer`:

```ruby
lie = PIM::Message.new(type: :join_prune, upstream: '10.0.0.1', num_groups: 3, groups: [])
back = PIM::Message.new(lie.encode)
[back.num_groups, back.groups.size]   # => [3, 0]
```

Any other type, PIM-DM's Graft among them, is kept as octets; so is a
known type too short for its fixed fields:

```ruby
g = PIM::Message.new(type: 6, body: "\x01".b)
g.to_s    # => 'PIMv2, Graft, length 5'
```

## The checksum

`encode(src: nil, dst: nil)` is the one way to octets. A checksum given,
or read from the wire, is written as it is. Without one it is computed:
over IPv4 from the message alone; over IPv6 with the pseudo-header, so
`encode` needs the addresses and refuses without them.

```ruby
six = PIM::Message.new(type: :join_prune, upstream: 'fe80::1', groups: [])
refused = (six.encode rescue $!)
refused.message   # => 'an IPv6 Join / Prune checksum needs src: and dst:, the IPv6 addresses'
octets = six.encode(src: 'fe80::2', dst: 'ff02::d')
parsed = PIM::Message.new(octets)
parsed.encode == octets                                  # => true
parsed.checksum_ok?(src: 'fe80::2', dst: 'ff02::d')      # => true
```

A message is over IPv6 when the address its type ties to the IP
header's is: a Hello has none, so an IPv6 Hello needs `src:` and `dst:`
to get the right checksum. A right IPv4 checksum read from the wire is
left out of `to_hash`; a wrong one, or one over IPv6, is kept.

## Validation

`PIM::Validation.check` runs on what was received, with what the
router knows: the addresses it came with, whether the sender is a
neighbor, its own addresses, RP(G), the SSM range. Each finding has
its name, the RFC section and the action the RFC asks for.

```ruby
v = PIM::Validation.check(jp, dst: '224.0.0.13', neighbor: false, rp: ->(_g) { '10.0.0.7' })
v.map(&:name)                 # => [:not_a_neighbor, :rp_mismatch]
v.map(&:action)               # => [:discard, :ignore_entry]
PIM::Validation.discard?(v)   # => true
```

The receive policy chooses between the actions a rule allows:
`:rfc`, `:lenient` (the same effect, more logged), and `:strict`, which
escalates only where the RFC leaves a choice.

```ruby
whole = PIM::Message.new(type: :register, packet: "E\x00".b, checksum: 0)
w = PIM::Validation.finding(:register_checksum_whole, 'example')
[PIM::Validation.action(w), PIM::Validation.action(w, :strict)]   # => [:accept, :discard]
```

## IGMP

IGMP's messages are built the same four ways, in the `IGMP` module
(routescope `docs/design/igmp.md`). `IGMP::Message.new` gives the
class: `IGMP::Query` for all three versions, `IGMP::Report` for the v1
and v2 Reports, `IGMP::Leave`, and `IGMP::V3Report` with its
`IGMP::GroupRecord`s. A hash's `:report` is a v3 Report unless its
version is 1 or 2.

```ruby
q = IGMP::Message.new(type: :query, version: 3, max_resp: 1.0, group: '239.1.1.1', qqi: 10,
                      sources: ['10.8.8.8'])
q.to_shex   # => '110aead7ef010101020a00010a080808'
q.kind      # => :group_and_source
q.to_s      # => 'igmp query v3 [max resp time 1.0s] [gaddr 239.1.1.1, 1 source(s)]'
join = IGMP::Message.new(type: :report, records: [{ type: :to_ex, group: '239.1.1.1' }])
join.to_shex   # => '2200e9fb0000000104000000ef010101'
IGMP::Message.new(join.encode) == join   # => true
```

RFC 9776 7.1 tells a Query's version by its length and Max Resp Code,
so the codec refuses a v1 Query with a Max Resp Code, or a v2 Query
with none: either would be read as the other. `max_resp` is in seconds:
tenths in a v2 octet, RFC 9776 4.1.1's float form in v3. A value no
code gives is refused, since another would be sent.

```ruby
(IGMP::Query.new(max_resp: 12.9) rescue $!).class   # => ArgumentError
IGMP::Query.new(max_resp: 12.8).max_resp_code         # => 0x80
```

What cannot be read is kept: a Query of 9 to 11 octets, which 7.1 gives
no version, is an `IGMP::Message::Unknown`, and a count that lies is
sent and read as given.

```ruby
odd = IGMP::Message.new(['11640000ef01010100'].pack('H*'))
odd.class   # => IGMP::Message::Unknown
odd.to_s    # => 'igmp query v2 [gaddr 239.1.1.1] [len 9]'
```

`IGMP::Validation.check` holds the receive rules of RFC 9776, 2236 and
4604, as `PIM::Validation` holds PIM's. A Report's records are judged
one by one: an exclude in the SSM range is ignored and the others kept.

```ruby
mixed = IGMP::V3Report.new(records: [{ type: :to_ex, group: '232.1.1.1' },
                                     { type: :allow, group: '232.1.1.1', sources: ['10.9.9.9'] }])
found = IGMP::Validation.check(mixed, ssm: ['232.0.0.0/8'], router_alert: false)
found.map(&:name)                                     # => [:no_router_alert, :ssm_exclude]
IGMP::Validation.records(mixed, found).map(&:type)    # => [:allow]
[IGMP::Validation.drop?(found), IGMP::Validation.drop?(found, :strict)]   # => [false, true]
```

## The classes

Every codec class, each with an entry in
`test/unit/to_hash_catalog.rb`:

- `PIM::Address::Unicast`
- `PIM::Address::Group`
- `PIM::Address::Source`
- `PIM::Option::Holdtime`
- `PIM::Option::LanPruneDelay`
- `PIM::Option::DrPriority`
- `PIM::Option::GenerationId`
- `PIM::Option::AddressList`
- `PIM::Option::Unknown`
- `PIM::Hello`
- `PIM::Register`
- `PIM::RegisterStop`
- `PIM::JoinPrune`
- `PIM::JoinPrune::GroupSet`
- `PIM::Bootstrap`
- `PIM::Bootstrap::Range`
- `PIM::Bootstrap::Rp`
- `PIM::Assert`
- `PIM::CandidateRpAdv`
- `PIM::Message::Unknown`
- `IGMP::Query`
- `IGMP::Report`
- `IGMP::Leave`
- `IGMP::V3Report`
- `IGMP::GroupRecord`
- `IGMP::Message::Unknown`

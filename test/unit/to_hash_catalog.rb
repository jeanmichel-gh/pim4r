#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
#
# This file is part of PIM4R.
#
# PIM4R is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# PIM4R is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with PIM4R.  If not, see <http://www.gnu.org/licenses/>.
#++

require 'pim4r'

# One to_hash per codec class, at least, as rip4r's, bfd4r's and
# ldp4r's test/unit/to_hash_catalog.rb: each builds its object and comes
# back the same, from the hash and from the wire. to_hash_catalog_test.rb
# checks that every codec class has an entry. An IPv6 message carries
# its checksum, since its octets need the IP addresses otherwise.
module ToHashCatalog
  ENTRIES = [
    [PIM::Address::Unicast, { address: '10.0.0.1' }],
    [PIM::Address::Unicast, { address: 'fd99::2' }],
    [PIM::Address::Unicast, { family: 7, octets: "\xde\xad".b }],
    [PIM::Address::Group, { group: '239.1.0.0/16' }],
    [PIM::Address::Group, { group: '239.2.0.0/16', bidir: true, zone: true, reserved: 1 }],
    [PIM::Address::Group, { mask_len: 8, family: 1, encoding: 1, octets: "\xef".b }],
    [PIM::Address::Source, { source: '10.9.9.9', wildcard: true, rpt: true }],
    [PIM::Address::Source, { source: '10.0.0.0/24', sparse: false, reserved: 2 }],
    [PIM::Option::Holdtime, { type: :holdtime, value: 105 }],
    [PIM::Option::Holdtime, { type: :holdtime, value: 105, extra: "\xab\xcd".b }],
    [PIM::Option::LanPruneDelay, { type: :lan_prune_delay, t: true, propagation_delay: 500, override_interval: 2500 }],
    [PIM::Option::DrPriority, { type: :dr_priority, value: 1 }],
    [PIM::Option::GenerationId, { type: :genid, value: 0x7e1fecb0 }],
    [PIM::Option::AddressList, { type: :address_list, addresses: ['fd99::2', { family: 9, octets: "\x01".b }] }],
    [PIM::Option::Unknown, { type: 18, value: "\x00\x00\x00\x00".b }],
    [PIM::Option::Unknown, { type: 1, value: "\x00\x69".b, length: 9 }],
    [PIM::Hello, { type: :hello, options: [{ type: :holdtime, value: 105 }, { type: :dr_priority, value: 1 }] }],
    [PIM::Hello, { type: :hello, version: 3, reserved: 1, checksum: 0xdead, options: [] }],
    [PIM::Hello, { type: :hello, options: [{ type: :holdtime, value: 105 }, { type: nil, value: "\xab\xcd".b }] }],
    [PIM::Register, { type: :register, null: true, packet: "E\x00\x00\x14".b }],
    [PIM::Register, { type: :register, border: true, reserved2: 7, packet: '' }],
    [PIM::RegisterStop, { type: :register_stop, group: '239.1.1.1/32', source: '10.9.9.9' }],
    [PIM::JoinPrune, { type: :join_prune, upstream: '10.0.0.1', holdtime: 210,
                       groups: [{ group: '239.1.1.1/32', joins: [{ source: '10.0.0.9', wildcard: true, rpt: true }],
                                  prunes: [{ source: '10.9.9.9', rpt: true }] }] }],
    [PIM::JoinPrune, { type: :join_prune, checksum: 0x1234, upstream: 'fe80::1', reserved2: 1, num_groups: 2,
                       holdtime: 0xffff, groups: [{ group: 'ff3e::1/128', joins: ['2001:db8::9'], pruned_count: 1 }],
                       trailer: "\x00".b }],
    [PIM::JoinPrune::GroupSet, { group: '239.1.1.1/32', joins: ['10.9.9.9'] }],
    [PIM::JoinPrune::GroupSet, { group: '239.1.1.1/32', extra: "\x00".b }],
    [PIM::Bootstrap, { type: :bootstrap, no_forward: true, fragment_tag: 0xb70, hash_mask_len: 30, bsr_priority: 10,
                       bsr: '10.99.0.11', ranges: [{ group: '239.2.0.0/16', rps: [{ address: '10.99.0.12', holdtime: 151,
                                                                                    priority: 192 }] }] }],
    [PIM::Bootstrap::Range, { group: '239.0.0.0/8', rp_count: 3, reserved: 1, rps: [] }],
    [PIM::Bootstrap::Rp, { address: '10.0.0.2', holdtime: 150, priority: 0, reserved: 1 }],
    [PIM::Bootstrap::Rp, { address: '10.0.0.2', holdtime: 150, priority: 0, extra: "\x00".b }],
    [PIM::Bootstrap::Range, { group: '239.0.0.0/8', rps: [], extra: "\x00\x01".b }],
    [PIM::Assert, { type: :assert, group: '239.1.1.1/32', source: '10.9.9.9', preference: 110, metric: 20 }],
    [PIM::Assert, { type: :assert, group: '239.1.1.1/32', source: '0.0.0.0', rpt: true,
                    preference: PIM::Assert::INFINITE_PREFERENCE, metric: PIM::Assert::INFINITE_METRIC }],
    [PIM::CandidateRpAdv, { type: :candidate_rp_adv, priority: 192, holdtime: 150, rp: '10.99.0.12',
                            groups: ['239.2.0.0/16'] }],
    [PIM::CandidateRpAdv, { type: :candidate_rp_adv, prefix_count: 0, priority: 0, holdtime: 0, rp: '10.0.0.1',
                            groups: ['239.0.0.0/8'] }],
    [PIM::Message::Unknown, { type: 6, body: "\x01".b }],
    [PIM::Message::Unknown, { type: :assert, body: "\x01".b }],
    [IGMP::Query, { type: :query, version: 1 }],
    [IGMP::Query, { type: :query, version: 2, max_resp: 1.0, group: '239.2.2.2' }],
    [IGMP::Query, { type: :query, version: 3, max_resp: 5.0, s: true, qrv: 2, qqi: 10 }],
    [IGMP::Query, { type: :query, version: 3, max_resp: 3174.4, group: '239.1.1.1', flags: 15, qrv: 7, qqi: 31_744,
                    number_of_sources: 3, sources: ['10.8.8.8'], checksum: 0xdead, trailer: "\x01".b }],
    [IGMP::Report, { type: :report, version: 1, group: '239.4.4.4' }],
    [IGMP::Report, { type: :report, version: 2, reserved: 100, group: '239.2.2.2', trailer: "\x00".b }],
    [IGMP::Leave, { type: :leave, group: '239.2.2.2' }],
    [IGMP::Leave, { type: :leave, reserved: 1, checksum: 0, group: '239.2.2.2' }],
    [IGMP::V3Report, { type: :report, version: 3, records: [{ type: :to_ex, group: '239.1.1.1' },
                                                            { type: :is_in, group: '232.1.1.1', sources: ['10.9.9.9'] }] }],
    [IGMP::V3Report, { type: :report, version: 3, reserved: 1, flags: 0xffff, number_of_records: 2, records: [],
                       trailer: "\xab".b }],
    [IGMP::GroupRecord, { type: :allow, group: '232.1.1.1', sources: ['10.9.9.9', '10.9.9.10'] }],
    [IGMP::GroupRecord, { type: 7, group: '239.1.1.1', aux: "\x00\x00\x00\x01".b }],
    [IGMP::GroupRecord, { type: :block, group: '239.1.1.1', extra: "\x00".b }],
    [IGMP::Message::Unknown, { type: 0x30, code: 1, body: "\x01".b }],
    [IGMP::Message::Unknown, { type: 0x11, code: 100, body: "\x00\x00\x00\x00\x00\x00".b }]
  ].freeze

  # The object a catalog hash builds.
  def self.build(klass, input)
    return PIM::Option.new(input) if klass <= PIM::Option
    return PIM::Message.new(input) if klass <= PIM::Message
    return IGMP::Message.new(input) if klass <= IGMP::Message

    klass.new(input)
  end

  # The object put in a container, as ldp4r's catalog does: [the
  # container, the offset of the object's octets in it], or nil for a
  # message, which nothing contains here. An IGMP group record is in a
  # v3 Report, after its 8 octets.
  def self.contain(object)
    case object
    when PIM::Address::Unicast then [PIM::Option::AddressList.new(addresses: [object]), 4]
    when PIM::Address::Group then [PIM::RegisterStop.new(group: object, source: '0.0.0.0'), 4]
    when PIM::Address::Source
      [PIM::JoinPrune::GroupSet.new(group: '239.1.1.1/32', joins: [object]), 12]
    when PIM::Option then [PIM::Hello.new(options: [object]), 4]
    when PIM::JoinPrune::GroupSet then [PIM::JoinPrune.new(upstream: '10.0.0.1', groups: [object]), 14]
    when PIM::Bootstrap::Rp then [PIM::Bootstrap::Range.new(group: '239.0.0.0/8', rps: [object]), 12]
    when PIM::Bootstrap::Range then [PIM::Bootstrap.new(bsr: '10.0.0.1', ranges: [object]), 14]
    when IGMP::GroupRecord then [IGMP::V3Report.new(records: [object]), 8]
    end
  end

  # Every class that encodes a part of a message, PIM's and IGMP's.
  def self.codec_classes
    parts = [PIM::JoinPrune::GroupSet, PIM::Bootstrap::Range, PIM::Bootstrap::Rp, IGMP::GroupRecord]
    ObjectSpace.each_object(Class).select do |c|
      (c < PIM::Message) || (c < PIM::Option && c != PIM::Option::Scalar) || (c < PIM::Address::Base) ||
        (c < IGMP::Message) || parts.include?(c)
    end
  end
end

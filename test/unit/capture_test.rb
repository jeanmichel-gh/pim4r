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

require 'test/unit'
require 'json'
require 'stringio'
require 'tempfile'
require 'pim4r'
require 'pim/capture'

# pim4r capture on pcap files: the lines routescope's packet pane reads
# (docs/capture.md). FRR 10.7.1's packets (test/fixtures/frr-pim.pcap,
# frr-pim6.pcap) against tcpdump 4.99.6's lines for them, recorded beside
# them (*.tcpdump.txt) by test/fixtures/record-frr.sh.
class Capture_Test < Test::Unit::TestCase
  include PIM

  FIXTURES = File.expand_path('../fixtures', __dir__)

  def capture(*args, run_id: 'abcd')
    out = StringIO.new
    status = Capture.run(args, out: out, run_id: run_id)
    [status, out.string.lines.map { JSON.parse(_1) }]
  end

  def packets(name)
    status, lines = capture('capture', '--protocol', 'pim', '-r', File.join(FIXTURES, "#{name}.pcap"))
    assert_equal 0, status
    lines.drop(1).map { _1['packet'] }
  end

  def test_the_capture_line_first
    _, lines = capture('--protocol', 'pim', '-r', File.join(FIXTURES, 'frr-pim.pcap'), '-c', '1')
    assert_equal({ 'interface' => nil, 'file' => File.join(FIXTURES, 'frr-pim.pcap'), 'link' => 'ethernet',
                   'filter' => 'ip proto 103 or ip6 proto 103 or (vlan and (ip proto 103 or ip6 proto 103 or ' \
                               '(vlan and (ip proto 103 or ip6 proto 103))))', 'unit' => 'frame', 'run' => 'abcd',
                   'protocol' => 'pim' }, lines.first['capture'])
    assert_equal 2, lines.size
  end

  # Each packet's summary is tcpdump's line, and FRR sent nothing a
  # router would discard.
  def test_frr_s_packets_read_as_tcpdump_reads_them
    %w[frr-pim frr-pim6].each do |name|
      lines = File.readlines(File.join(FIXTURES, "#{name}.tcpdump.txt"), chomp: true)
      got = packets(name)
      assert_equal lines, got.map { _1['summary'] }, name
      assert_equal [], got.flat_map { _1['errors'] }, name
      assert_equal (1..got.size).map { "pim:abcd:#{_1}" }, got.map { _1['frame'] }
    end
  end

  # Every field lies in its frame and in its parent, and a number, or
  # its bits under a mask, is what the octets hold.
  def test_every_field_is_where_the_octets_are
    %w[frr-pim frr-pim6].flat_map { packets(_1) }.each do |p|
      octets = [p['hex']].pack('H*')
      walk = lambda do |fields, lo, hi|
        fields.each do |f|
          name = "#{p['summary']}: #{f['name']}"
          assert_operator f['offset'], :>=, lo, name
          assert_operator f['offset'] + f['length'], :<=, hi, name
          v = f['value']
          slice = octets.byteslice(f['offset'], f['length'])
          if v.is_a?(String)
            assert_equal slice.unpack1('H*'), v, name
          elsif v.is_a?(Integer) && f['length'] <= 4
            n = slice.unpack1('H*').to_i(16)
            n = (n & f['mask']) >> (f['mask'] & -f['mask']).bit_length.pred if f['mask']
            assert_equal n, v, name
          end
          walk.call(f['children'] || [], f['offset'], f['offset'] + f['length'])
        end
      end
      walk.call(p['fields'], 0, octets.bytesize)
    end
  end

  # The PIM layer of a Register carries the packet it encapsulates, its
  # own IPv4 header read.
  def test_a_register_s_packet
    reg = packets('frr-pim').find { _1['summary'].start_with?('PIMv2, Register,') }
    pim = reg['fields'].find { _1['name'] == 'PIM Register' }
    inner = pim['children'].find { _1['name'] == 'packet' }
    ip = inner['children'].find { _1['name'] == 'IPv4' }
    assert_match(/\A10\.98\.0\.10 > 239\.1\.1\.1\z/, ip['show'])
  end

  def fields_of(message)
    octets = PIM::Message.new(message).encode
    Capture.dissect(octets, base: 34)
  end

  def kids(field) = field[:children].to_h { [_1[:name], _1] }

  # An Assert, which FRR's fixtures lack: its RPT bit and preference
  # share four octets, each with its mask.
  def test_an_assert
    field, errors = fields_of(type: :assert, group: '239.1.1.1', source: '10.9.0.5', rpt: true, preference: 110, metric: 20)
    assert_equal [], errors
    k = kids(field)
    assert_equal 'PIM Assert', field[:name]
    assert_equal({ name: 'RPT bit', offset: 34 + 18, length: 4, value: 1, show: '1', mask: 0x8000_0000 }, k['RPT bit'])
    assert_equal 110, k['metric preference'][:value]
    assert_equal({ name: 'metric', offset: 34 + 22, length: 4, value: 20 }, k['metric'])
    assert_equal '239.1.1.1/32', k['group'][:show]
    assert_equal '10.9.0.5', k['source'][:show]
  end

  # A Graft has Join/Prune's layout (RFC 3973 4.7.4).
  def test_a_graft_reads_as_a_join_prune
    jp = PIM::Message.new(type: :join_prune, upstream: '10.0.0.1', holdtime: 0,
                          groups: [{ group: '239.1.1.1', joins: ['10.9.0.5'] }]).encode
    graft = jp.dup
    graft.setbyte(0, 0x26)
    field, errors = Capture.dissect(graft)
    assert_equal 'PIM Graft', field[:name]
    assert_equal ['version', 'type', 'reserved', 'checksum', 'upstream neighbor', 'reserved', 'groups', 'holdtime', 'group 1'],
                 field[:children].map { _1[:name] }
    assert_equal [], errors
  end

  # The joined sources' flags, by name.
  def test_a_source_s_flags
    field, = fields_of(type: :join_prune, upstream: '10.0.0.1', holdtime: 210,
                       groups: [{ group: '239.1.1.1', joins: [{ source: '10.9.9.9', wildcard: true, rpt: true }],
                                  prunes: [{ source: '10.9.0.5', rpt: true }] }])
    group = field[:children].find { _1[:name] == 'group 1' }
    assert_equal ['10.9.9.9/32 S WC RPT', '10.9.0.5/32 S RPT'],
                 group[:children].select { _1[:name].end_with?(' source') }.map { _1[:show] }
  end

  # A count that lies: what it promised and the message lacks is an
  # error, and the octets there a "truncated" field. Nothing raises.
  def test_a_count_that_lies
    octets = PIM::Message.new(type: :join_prune, upstream: '10.0.0.1', holdtime: 210,
                              groups: [{ group: '239.1.1.1', joins: ['10.9.0.5'] }]).encode
    octets.setbyte(11, 2) # two groups, one sent
    field, errors = Capture.dissect(octets)
    assert_equal ["group's encoding: needs 4 octets at 34, the message ends at 34"], errors
    assert_equal 'group 1', field[:children].last[:name]
  end

  def test_an_address_of_another_family
    octets = PIM::Message.new(type: :register_stop, group: '239.1.1.1', source: '10.9.0.5').encode
    octets.setbyte(12, 9) # the source's family
    field, errors = Capture.dissect(octets)
    assert_equal ['source: family 9, encoding 0 cannot be read', "source: the octets after it cannot be read"], errors
    assert_equal({ name: 'truncated', offset: 12, length: 6, value: '09000a090005' }, field[:children].last)
  end

  # One octet short is short.
  def test_one_octet_short
    octets = PIM::Message.new(type: :register_stop, group: '239.1.1.1', source: '10.9.0.5').encode.byteslice(0..-2)
    _, errors = Capture.dissect(octets)
    assert_equal ['source: needs 4 octets at 14, the message ends at 17'], errors
  end

  # A Bootstrap fragment: the RP count is the range's, the fragment RP
  # count what this message carries (RFC 5059 4.1).
  def test_a_bootstrap_fragment
    field, errors = fields_of(type: :bootstrap, fragment_tag: 1, hash_mask_len: 30, bsr_priority: 1, bsr: '10.0.0.1',
                              ranges: [{ group: '239.0.0.0/8', rp_count: 2,
                                         rps: [{ address: '10.0.0.2', holdtime: 150, priority: 1 }] }])
    assert_equal [], errors
    range = kids(field)['group 1']
    assert_equal [2, 1], %w[RP\ count fragment\ RP\ count].map { |n| range[:children].find { _1[:name] == n }[:value] }
    assert_equal ['10.0.0.2'], range[:children].select { _1[:name].start_with?('RP ') && _1[:children] }.map { _1[:show] }
  end

  def test_a_candidate_rp_s_groups
    field, errors = fields_of(type: :candidate_rp_adv, priority: 1, holdtime: 150, rp: '10.0.0.2',
                              groups: ['239.1.0.0/16', '239.2.0.0/16'])
    assert_equal [], errors
    assert_equal ['239.1.0.0/16', '239.2.0.0/16'], field[:children].select { _1[:name].start_with?('group ') }.map { _1[:show] }
  end

  # A frame shorter than Ethernet's 60 octets is padded: the IP total
  # length says where PIM ends.
  def test_ethernet_padding
    hello = PIM::Message.new(type: :hello, options: [{ type: :holdtime, value: 105 }]).encode
    ip = [0x45, 0xc0, 20 + hello.bytesize, 1, 0, 1, 103, 0].pack('CCnnnCCn') + [10, 0, 0, 1, 224, 0, 0, 13].pack('C8')
    ip[10, 2] = [PIM::Codec.checksum(ip)].pack('n')
    eth = "\x01\x00\x5e\x00\x00\x0d\x02\x00\x00\x00\x00\x01\x08\x00".b
    frame = Capture::Frame.new(eth + ip + hello + ("\x00" * 16).b).to_h
    assert_equal 'PIMv2, Hello, length 10', frame[:summary]
    assert_equal [], frame[:errors]
    assert_equal [{ name: 'padding', offset: 44, length: 16, value: '00' * 16 }], frame[:fields].select { _1[:name] == 'padding' }
    assert_equal 10, frame[:fields].find { _1[:name] == 'PIM Hello' }[:length]
  end

  # What a router would discard, from the IP header's addresses too.
  def test_a_wrong_checksum_is_an_error
    hello = PIM::Message.new(type: :hello, checksum: 0xdead, options: [{ type: :holdtime, value: 105 }]).encode
    ip = [0x45, 0xc0, 20 + hello.bytesize, 1, 0, 1, 103, 0].pack('CCnnnCCn') + [10, 0, 0, 1, 224, 0, 0, 13].pack('C8')
    ip[10, 2] = [PIM::Codec.checksum(ip)].pack('n')
    frame = Capture::Frame.new("\x01\x00\x5e\x00\x00\x0d\x02\x00\x00\x00\x00\x01\x08\x00".b + ip + hello).to_h
    assert_match(/\Abad_checksum: checksum 0xdead/, frame[:errors].join)
  end

  # A nanosecond pcap, as tcpdump --nano writes: the same times.
  def test_a_nanosecond_pcap
    micro = File.binread(File.join(FIXTURES, 'frr-pim.pcap'))
    nano = micro.byteslice(0, 24)
    nano[0, 4] = [0xa1b23c4d].pack('V')
    off = 24
    while off < micro.bytesize
      sec, usec, incl, orig = micro.byteslice(off, 16).unpack('V4')
      nano << [sec, usec * 1000, incl, orig].pack('V4') << micro.byteslice(off + 16, incl)
      off += 16 + incl
    end
    Tempfile.create(['nano', '.pcap']) do |f|
      f.binmode
      f.write(nano)
      f.flush
      _, lines = capture('--protocol', 'pim', '-r', f.path)
      assert_equal packets('frr-pim').map { _1['time'] }, lines.drop(1).map { _1['packet']['time'] }
    end
  end

  def test_four_octets_short_of_a_header
    field, errors = Capture.dissect("\x20\x00".b, base: 10)
    assert_equal({ name: 'truncated', offset: 10, length: 2, value: '2000' }, field)
    assert_equal ['PIM header: needs 4 octets at 10, the message ends at 12'], errors
  end

  def test_octets_past_the_message
    octets = PIM::Message.new(type: :register_stop, group: '239.1.1.1', source: '10.9.0.5').encode + "\x01\x02".b
    field, = Capture.dissect(octets)
    assert_equal({ name: 'data', offset: 18, length: 2, value: '0102', show: 'octets past the message' }, field[:children].last)
  end

  def test_the_protocol_is_needed
    status, lines = capture('-r', File.join(FIXTURES, 'frr-pim.pcap'))
    assert_equal [1, '--protocol is needed: pim'], [status, lines.first['error']]
  end

  def test_igmp_is_not_built_yet
    status, lines = capture('--protocol', 'igmp', '-r', File.join(FIXTURES, 'frr-pim.pcap'))
    assert_equal 1, status
    assert_match(/IGMP is not built yet/, lines.first['error'])
  end

  def test_another_protocol_is_refused
    status, lines = capture('--protocol', 'ospf', '-r', File.join(FIXTURES, 'frr-pim.pcap'))
    assert_equal 1, status
    assert_match(/--protocol ospf: pim is the one/, lines.first['error'])
  end

  def test_a_word_left_over_is_refused
    status, lines = capture('--protocol', 'pim', 'eth1')
    assert_equal [1, 'unexpected eth1'], [status, lines.first['error']]
  end

  def test_not_a_pcap
    Tempfile.create('x') do |f|
      f.write('hello, this is not a pcap file')
      f.flush
      status, lines = capture('--protocol', 'pim', '-r', f.path)
      assert_equal 1, status
      assert_match(/not a pcap stream/, lines.first['error'])
    end
  end

  # tcpdump's command: Linux cooked v1 on any, with the filter that
  # lets through what is not IP; the helper keeps PIM alone there.
  def test_tcpdump_s_command
    pim = Capture::PROTOCOLS['pim']
    assert_equal ['tcpdump', '-U', '-n', '-s', '0', '-w', '-', '-i', 'eth1', *Capture.filter(pim).split],
                 Capture.tcpdump(interface: 'eth1', filter: Capture.filter(pim))
    assert_equal ['tcpdump', '-U', '-n', '-s', '0', '-y', 'LINUX_SLL', '-w', '-', '-i', 'any', *Capture.filter_any(pim).split],
                 Capture.tcpdump(interface: 'any', filter: Capture.filter_any(pim))
  end
end

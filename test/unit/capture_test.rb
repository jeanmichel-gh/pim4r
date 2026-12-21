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

  def packets(name, protocol: 'pim')
    status, lines = capture('capture', '--protocol', protocol, '-r', File.join(FIXTURES, "#{name}.pcap"))
    assert_equal 0, status
    lines.drop(1).map { _1['packet'] }
  end

  # The types IGMP carries for other protocols, whose whole line tcpdump
  # writes and the codec does not (test/unit/igmp/fixtures_test.rb).
  OTHER_IGMP = ['igmp dvmrp', 'igmp pimv1', 'mtrace', 'mresp'].freeze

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

  def test_the_igmp_capture_line
    _, lines = capture('--protocol', 'igmp', '-r', File.join(FIXTURES, 'igmp.pcap'), '-c', '1')
    assert_equal({ 'filter' => 'ip proto 2 or (vlan and (ip proto 2 or (vlan and (ip proto 2))))', 'protocol' => 'igmp' },
                 lines.first['capture'].slice('filter', 'protocol'))
    assert_equal 'igmp:abcd:1', lines[1]['packet']['frame']
  end

  # FRR's pimd and Linux hosts at v1, v2 and v3 (test/fixtures/igmp.pcap):
  # each summary is tcpdump's line, and none sent what a router would
  # discard. The crafted messages are tcpdump's lines too, but the other
  # protocols IGMP carries.
  def test_igmp_reads_as_tcpdump_reads_it
    { 'igmp' => true, 'igmp-crafted' => false }.each do |name, clean|
      lines = File.readlines(File.join(FIXTURES, "#{name}.tcpdump.txt"), chomp: true)
      got = packets(name, protocol: 'igmp')
      assert_equal lines.size, got.size, name
      got.zip(lines).each do |p, line|
        next if OTHER_IGMP.include?(p['summary'])

        assert_equal line, p['summary'], name
      end
      assert_equal [], got.flat_map { _1['errors'] }, name if clean
      assert_equal (1..got.size).map { "igmp:abcd:#{_1}" }, got.map { _1['frame'] }
    end
  end

  # Every field lies in its frame and in its parent, and a number, or
  # its bits under a mask, is what the octets hold.
  def test_every_field_is_where_the_octets_are
    (%w[frr-pim frr-pim6].flat_map { packets(_1) } +
     %w[igmp igmp-crafted].flat_map { packets(_1, protocol: 'igmp') }).each do |p|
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

  RA = [148, 4, 0, 0].pack('C4').freeze

  # An IPv4 frame around an IGMP message, the Router Alert in its header
  # unless ra: false (RFC 2113; RFC 9776 4). options: other octets in
  # its place. payload: these octets in place of the message's, and
  # frag: [more fragments, offset in 8 octets] (RFC 791 3.1).
  def igmp_frame(message, ra: true, src: '10.96.0.20', dst: '224.0.0.22', options: nil, payload: nil, frag: [false, 0],
                 proto: 2)
    igmp = payload || IGMP::Message.new(message).encode
    opts = options || (ra ? RA : ''.b)
    ihl = (20 + opts.bytesize) / 4
    flags = (frag[0] ? 0x2000 : 0) | frag[1]
    head = [0x40 | ihl, 0xc0, (ihl * 4) + igmp.bytesize, 0, flags, 1, proto, 0].pack('CCnnnCCn') +
           IPAddr.new(src).hton + IPAddr.new(dst).hton + opts
    sum = PIM::Codec.checksum(head)
    head[10, 2] = [sum].pack('n')
    ("\x01\x00\x5e\x00\x00\x16\x02\x42\x0a\x60\x00\x14\x08\x00".b + head + igmp)
  end

  def igmp_of(frame)
    h = Capture::Frame.new(frame, want: :igmp).to_h
    [h[:fields].find { _1[:name].start_with?('IGMP') }, h]
  end

  # A v3 Query: its Max Resp Code a float, its S and QRV under their
  # masks, its QQIC, each source where it is (RFC 9776 4.1).
  def test_a_v3_query_s_fields
    field, h = igmp_of(igmp_frame({ type: :query, version: 3, max_resp: 12.8, group: '232.1.1.1', s: true, qrv: 3,
                                    qqi: 60, sources: ['10.9.9.9', '10.9.9.10'] }, dst: '232.1.1.1'))
    assert_equal [], h[:errors]
    k = kids(field)
    base = 14 + 24
    assert_equal({ name: 'max resp code', offset: base + 1, length: 1, value: 0x80, show: '12.8 s' }, k['max resp code'])
    flags = kids(k['Flags, S and QRV'])
    assert_equal [1, 0x08], flags['S flag'].values_at(:value, :mask)
    assert_equal [3, 0x07], flags['QRV'].values_at(:value, :mask)
    assert_equal '60 s', k['QQIC'][:show]
    assert_equal [2, '10.9.9.10', base + 16], [k['number of sources'][:value], k['source address [2]'][:show],
                                               k['source address [2]'][:offset]]
    assert_equal 'igmp query v3 [max resp time 12.8s] [gaddr 232.1.1.1, 2 source(s)]', h[:summary]
    ip = h[:fields].find { _1[:name] == 'IPv4' }
    assert_equal 'Router Alert', ip[:children].find { _1[:name] == 'options' }[:show]
  end

  # A v3 Report's records, each with its type, sources and aux data
  # (RFC 9776 4.2.5 to 4.2.11), and one whose count lies: what it
  # promised is an error, its octets "truncated".
  def test_a_v3_report_s_records
    report = { type: :report, version: 3, records: [{ type: :to_ex, group: '239.1.1.1' },
                                                    { type: :allow, group: '232.1.1.1', sources: ['10.9.9.9'],
                                                      aux: "\x00\x00\x00\x01".b }] }
    field, h = igmp_of(igmp_frame(report))
    assert_equal ['aux_data: 4 octets of auxiliary data (RFC 9776 4.2.7, 4.2.11) (ignore_data record 1)'], h[:errors]
    k = kids(field)
    assert_equal ['TO_EX 239.1.1.1', 'ALLOW 232.1.1.1'], [k['group record 1'][:show], k['group record 2'][:show]]
    two = kids(k['group record 2'])
    assert_equal ['5 ALLOW', '1 words', '10.9.9.9', '00000001'],
                 [two['record type'][:show], two['aux data len'][:show], two['source address [1]'][:show],
                  two['auxiliary data'][:value]]

    lying = IGMP::Message.new(report).encode
    lying.setbyte(7, 3)
    lying[2, 2] = "\x00\x00".b
    lying[2, 2] = [IGMP::Codec.checksum(lying)].pack('n')
    field, errors = Capture.dissect_igmp(lying, base: 38)
    assert_equal 'group record 3 of 3: needs 8 octets at 70, the message ends at 70', errors.first
    assert_equal 'IGMP v3 Report', field[:name]
  end

  # A Report without the Router Alert is what a router notes (RFC 9776
  # 9.2), and a wrong checksum what it discards; the field says which.
  def test_igmp_s_findings_with_the_ip_header
    _, h = igmp_of(igmp_frame({ type: :report, version: 2, group: '239.2.2.2' }, ra: false, dst: '239.2.2.2'))
    assert_match(/\Ano_router_alert: a v2 Report without the Router Alert/, h[:errors].join)
    field, h = igmp_of(igmp_frame({ type: :leave, group: '239.2.2.2', checksum: 0xdead }, dst: '224.0.0.2'))
    assert_match(/\Abad_checksum: checksum 0xdead/, h[:errors].join)
    assert_equal '0xdead wrong', kids(field)['checksum'][:show]
  end

  # A Router Alert counts when it is RFC 2113 2.1's: type 148, length 4,
  # value 0, inside the header. A reserved value is silently ignored
  # (2.2), and a malformed one is no alert: each a v2 Report, its IGMP
  # checksum right, that a router notes for its missing alert.
  def test_a_router_alert_counts_only_when_well_formed
    report = { type: :report, version: 2, group: '239.2.2.2' }
    {
      RA => nil,
      [1, 148, 4, 0, 0, 0, 0, 0].pack('C8') => nil,
      [148, 3, 0, 0].pack('C4') => 'malformed Router Alert',
      [148, 4, 0, 1].pack('C4') => 'Router Alert, value 1, reserved',
      [1, 1, 1, 148].pack('C4') => 'malformed Router Alert',
      [7, 4, 0, 0, 148, 4, 0, 0].pack('C8') => nil,
      [0, 148, 4, 0, 0, 0, 0, 0].pack('C8') => 'no Router Alert'
    }.each do |opts, what|
      field, h = igmp_of(igmp_frame(report, options: opts, dst: '239.2.2.2'))
      ip = h[:fields].find { _1[:name] == 'IPv4' }
      shown = ip[:children].find { _1[:name] == 'options' }[:show]
      assert_equal 'igmp v2 report 239.2.2.2', field[:show], opts.unpack1('H*')
      if what
        assert_match(/no_router_alert: a v2 Report without the Router Alert/, h[:errors].join, opts.unpack1('H*'))
        assert_equal(what == 'no Router Alert' ? nil : what, shown, opts.unpack1('H*'))
      else
        assert_equal [], h[:errors], opts.unpack1('H*')
        assert_equal 'Router Alert', shown, opts.unpack1('H*')
      end
    end
  end

  # A fragment is shown as one, in the capture of its protocol, and not
  # read as a message: a first fragment's counts run past it, and a
  # later one starts mid-message (RFC 791 3.1). Neither has a finding.
  def test_a_fragment_is_shown_and_not_judged
    whole = IGMP::Message.new(type: :report, version: 3,
                              records: (1..4).map { { type: :is_in, group: "239.1.1.#{_1}", sources: ['10.9.9.9'] } }).encode
    first = igmp_frame(nil, payload: whole.byteslice(0, 24), frag: [true, 0])
    last = igmp_frame(nil, payload: whole.byteslice(24..), frag: [false, 3])
    [[first, 'IGMP, a fragment at 0, 24 octets, more to come'],
     [last, "IGMP, a fragment at 24, #{whole.bytesize - 24} octets, the last"]].each do |frame, summary|
      fr = Capture::Frame.new(frame, want: :igmp)
      h = fr.to_h
      assert_equal [:igmp, summary, []], [fr.protocol, h[:summary], h[:errors]]
      f = h[:fields].find { _1[:name] == 'IGMP fragment' }
      assert_equal frame.byteslice(f[:offset], f[:length]).unpack1('H*'), f[:value]
    end
    pim = PIM::Message.new(type: :hello, options: [{ type: :holdtime, value: 105 }]).encode
    fr = Capture::Frame.new(igmp_frame(nil, payload: pim, frag: [false, 2], proto: 103, ra: false))
    assert_equal [:pim, 'PIM, a fragment at 16, 10 octets, the last', []], [fr.protocol, fr.to_h[:summary], fr.to_h[:errors]]
  end

  # Each protocol's frame says what it is, whichever capture reads it
  # (only with -f does one see the other's); a frame of neither is "not"
  # the one wanted.
  def test_a_frame_says_what_it_is
    frame = igmp_frame({ type: :report, version: 2, group: '239.2.2.2' }, dst: '239.2.2.2')
    assert_equal [:igmp, 'igmp v2 report 239.2.2.2'], Capture::Frame.new(frame).then { [_1.protocol, _1.summary] }
    pim = [packets('frr-pim').first['hex']].pack('H*')
    assert_equal :pim, Capture::Frame.new(pim, want: :igmp).protocol
    udp = frame.dup
    udp.setbyte(14 + 9, 17)
    assert_equal [nil, 'not PIM'], Capture::Frame.new(udp).then { [_1.protocol, _1.to_h[:summary]] }
    assert_equal 'not IGMP', Capture::Frame.new(udp, want: :igmp).to_h[:summary]
  end

  def test_a_message_too_short_for_its_header
    field, errors = Capture.dissect_igmp("\x11\x64".b, base: 38)
    assert_equal ['IGMP header: needs 4 octets at 38, the message ends at 40'], errors
    assert_equal 'truncated', field[:name]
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
    assert_equal [1, '--protocol is needed: pim or igmp'], [status, lines.first['error']]
  end


  def test_another_protocol_is_refused
    status, lines = capture('--protocol', 'ospf', '-r', File.join(FIXTURES, 'frr-pim.pcap'))
    assert_equal 1, status
    assert_match(/--protocol ospf: pim and igmp are the ones/, lines.first['error'])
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

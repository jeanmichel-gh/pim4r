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

# Writes test/fixtures/igmp-crafted.pcap, IGMP messages that FRR and a
# Linux host do not send, built by the codec, and igmp-crafted.tcpdump.txt,
# tcpdump's line for each, for to_s (test/unit/igmp/fixtures_test.rb).
# Each message goes in an IPv4 packet with TTL 1 and the Router Alert,
# as RFC 9776 4 sends them.
#
#   ruby -I. test/fixtures/record-igmp-crafted.rb
#
# Needs tcpdump. The messages are ENTRIES below; a message given as
# octets is one the codec reads as Message::Unknown.
require 'igmp'

module CraftedIgmp
  ENTRIES = [
    { type: :query, version: 1 },
    { type: :query, version: 1, group: '239.1.1.1' },
    { type: :query, version: 2, max_resp: 10.0 },
    { type: :query, version: 2, max_resp: 0.1, group: '239.1.1.1' },
    { type: :query, version: 2, max_resp: 25.5 },
    { type: :query, version: 3, max_resp: 10.0, qrv: 2, qqi: 125 },
    { type: :query, version: 3, max_resp: 0.0, qrv: 0, qqi: 0 },
    { type: :query, version: 3, max_resp: 12.8, qrv: 7, qqi: 128, s: true, flags: 0x0f },
    { type: :query, version: 3, max_resp: 57.6, qrv: 2, qqi: 125 },
    { type: :query, version: 3, max_resp: 60.8, qrv: 2, qqi: 125 },
    { type: :query, version: 3, max_resp: 3174.4, qrv: 2, qqi: 31_744 },
    { type: :query, version: 3, max_resp: 1.0, group: '232.1.1.1', qrv: 2, qqi: 125,
      sources: ['10.9.9.9', '10.9.9.10'] },
    { type: :query, version: 3, max_resp: 10.0, qrv: 2, qqi: 125, sources: ['10.9.9.9'] },
    { type: :query, version: 3, max_resp: 10.0, group: '239.1.1.1', qrv: 2, qqi: 125, number_of_sources: 3,
      sources: ['10.9.9.9'] },
    { type: :query, version: 3, max_resp: 10.0, qrv: 2, qqi: 125, trailer: "\x01\x02".b },
    { type: :report, version: 1, group: '239.4.4.4' },
    { type: :report, version: 2, reserved: 100, group: '239.2.2.2', trailer: "\x00\x00\x00\x00".b },
    { type: :leave, group: '239.2.2.2' },
    { type: :report, version: 3, records: [] },
    { type: :report, version: 3, records: [{ type: :is_in, group: '232.1.1.1', sources: ['10.9.9.9'] },
                                          { type: :block, group: '232.1.1.2', sources: ['10.9.9.9', '10.9.9.10'] },
                                          { type: :to_in, group: '239.1.1.1' }] },
    { type: :report, version: 3, records: [{ type: 7, group: '239.1.1.1' }] },
    { type: :report, version: 3, records: [{ type: 0, group: '239.1.1.1', sources: ['10.9.9.9'] }] },
    { type: :report, version: 3, records: [{ type: :is_ex, group: '239.1.1.1', aux: "\x00\x00\x00\x01".b }] },
    { type: :report, version: 3, number_of_records: 2, records: [{ type: :allow, group: '239.1.1.1' }] },
    { type: :report, version: 3, reserved: 1, flags: 0xffff, records: [{ type: :to_ex, group: '239.1.1.1' }],
      trailer: "\xab\xcd".b },
    { type: :leave, group: '239.2.2.2', checksum: 0xdead },
    { type: :query, version: 3, max_resp: 10.0, group: '239.1.1.1', qrv: 2, qqi: 125, trailer: "\x00" * 4 },
    { type: :query, version: 3, max_resp: 10.0, qrv: 2, qqi: 125, number_of_sources: 2 },
    { type: :query, version: 3, max_resp: 1.0, group: '239.1.1.1', qrv: 2, qqi: 125, number_of_sources: 2,
      trailer: "\x00" * 2 },
    { type: :report, version: 3, records: [], trailer: "\x00" * 8 },
    { type: 0x11, code: 100, body: "\xef\x01\x01\x01\x00\x00".b },
    { type: 0x11, code: 0, body: "\x00\x00\x00\x00\x00".b },
    { type: 0x11, code: 5, body: "\xef\x01".b },
    { type: 0x11, body: '' },
    { type: 0x12, body: "\xef".b },
    { type: 0x17, body: '' },
    { type: 0x15, body: "\x00\x00\x00\x00".b },
    { type: 0x11, code: 100, body: "\xef\x01\x01\x01\x00\x00\x00".b },
    { type: 0x16, body: "\xef\x01".b },
    { type: 0x22, body: "\x00\x00".b },
    { type: 0x13, body: "\x00\x00\x00\x00".b },
    { type: 0x14, body: "\x00\x00\x00\x00".b },
    { type: 0x1e, body: "\x00\x00\x00\x00".b },
    { type: 0x1f, body: "\x00\x00\x00\x00".b },
    { type: 0x30, body: "\x00\x00\x00\x00".b },
    { type: 0x00, body: "\x00\x00\x00\x00".b },
    { type: 0xff, body: "\x00\x00\x00\x00".b }
  ].freeze

  # An Ethernet frame with an IPv4 packet carrying the message: TTL 1,
  # TOS 0xc0, the Router Alert option (RFC 2113), to the destination
  # its kind goes to (RFC 9776 4.1.12, 4.2.15).
  def self.frame(message)
    payload = message.encode
    dst = destination(message)
    ip = [0x46, 0xc0, 24 + payload.bytesize, 0, 0, 1, 2, 0].pack('CCnnnCCn') +
         IPAddr.new('10.96.0.20').hton + IPAddr.new(dst).hton + "\x94\x04\x00\x00".b
    ip[10, 2] = [IGMP::Codec.checksum(ip)].pack('n')
    mac = [0x01, 0x00, 0x5e, *IPAddr.new(dst).hton.bytes.last(3)].pack('C*')
    mac.setbyte(3, mac.getbyte(3) & 0x7f)
    mac + "\x02\x00\x00\x00\x00\x01".b + "\x08\x00".b + ip + payload
  end

  def self.destination(message)
    case message
    when IGMP::Query then message.group == '0.0.0.0' ? '224.0.0.1' : message.group
    when IGMP::Leave then '224.0.0.2'
    when IGMP::Report then message.group
    else '224.0.0.22'
    end
  end

  def self.pcap(frames)
    out = [0xa1b2c3d4, 2, 4, 0, 0, 65_535, 1].pack('VvvVVVV')
    frames.each_with_index { |f, i| out << [1_766_000_000 + i, 0, f.bytesize, f.bytesize].pack('VVVV') << f }
    out
  end
end

if $PROGRAM_NAME == __FILE__
  dir = __dir__
  frames = CraftedIgmp::ENTRIES.map { CraftedIgmp.frame(IGMP::Message.new(_1)) }
  File.binwrite(File.join(dir, 'igmp-crafted.pcap'), CraftedIgmp.pcap(frames))
  lines = IO.popen(['tcpdump', '-nr', File.join(dir, 'igmp-crafted.pcap')], err: File::NULL, &:read)
  # The part after the IP header's addresses, "IP SRC > DST: ".
  lines = lines.lines.map { _1.chomp.split(/ > [\d.]+: /, 2).last }
  File.write(File.join(dir, 'igmp-crafted.tcpdump.txt'), lines.join("\n") << "\n")
  puts lines
end

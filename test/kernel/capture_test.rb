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
require 'timeout'
require 'pim4r'
require_relative '../support/netns'

# pim4r capture on a live link (docs/capture.md): tcpdump on a veth, the
# capture line once it has the interface open, then each PIM packet sent
# from the other end, decoded, and nothing else. On any, Linux cooked
# capture, PIM alone. Root, and tcpdump.
#
#   sudo env "PATH=$PATH" ruby -I. test/kernel/capture_test.rb
class Capture_Kernel_Test < Test::Unit::TestCase
  A = '10.5.0.1'
  B = '10.5.0.2'
  ALL_PIM = '224.0.0.13'

  def setup
    why = Netns.missing || ('needs tcpdump' unless system('command -v tcpdump > /dev/null'))
    if why
      flunk(why) if ENV['PIM4R_REQUIRE_ROOT'] == '1'
      omit(why)
    end
    @net = Netns.new('cp')
    @net.link(:a, 'ca', "#{A}/24", :b, 'cb', "#{B}/24")
  end

  def teardown
    @net&.stop
  end

  def hello(**k) = PIM::Message.new(type: :hello, options: [{ type: :holdtime, value: 105 }], **k).to_shex

  def join = PIM::Message.new(type: :join_prune, upstream: A, holdtime: 210,
                              groups: [{ group: '239.1.1.1', joins: ['10.9.0.5'] }]).to_shex

  def register = PIM::Message.new(type: :register, null: true, packet: PIM::Register.dummy_header(source: '10.9.0.5',
                                                                                                   group: '239.1.1.1')).to_shex

  # count packets captured on interface in a while sending runs.
  def capture(interface, count, protocol: 'pim')
    @net.ruby(:a, 'exe/pim4r', 'capture', '-i', interface, '--protocol', protocol, '-c', count.to_s) do |_in, out|
      lines = [JSON.parse(Timeout.timeout(20) { out.gets })]
      yield
      Timeout.timeout(20) { count.times { lines << JSON.parse(out.gets) } }
      lines
    end
  end

  def send_pim(dst, *hex)
    @net.run(:b, "#{RbConfig.ruby} -I #{Netns::ROOT} #{Netns::ROOT}/test/kernel/pim_send.rb #{B} #{dst} #{hex.join(' ')}")
  end

  def test_pim_on_a_link_and_nothing_else
    lines = capture('ca', 4) do
      @net.send_data(:b, B, '239.1.1.1', 2, 1)
      @net.receiving(:b, B, '239.7.7.7', 0.3) { nil }
      send_pim(ALL_PIM, hello, join)
      send_pim(A, register)
      send_pim(ALL_PIM, hello(checksum: 0xdead))
    end
    c = lines.first['capture']
    assert_equal ['ca', 'ethernet', 'frame', 'pim'], c.values_at('interface', 'link', 'unit', 'protocol')
    packets = lines.drop(1).map { _1['packet'] }
    assert_equal ['PIMv2, Hello, length 10', 'PIMv2, Join / Prune, length 34', 'PIMv2, Register, length 28',
                  'PIMv2, Hello, length 10'], packets.map { _1['summary'] }
    assert_equal (1..4).map { "pim:#{c['run']}:#{_1}" }, packets.map { _1['frame'] }
    assert_equal [[], [], []], packets.first(3).map { _1['errors'] }
    assert_match(/\Abad_checksum: checksum 0xdead/, packets.last['errors'].join)
    ip = packets.first['fields'].find { _1['name'] == 'IPv4' }
    assert_equal "#{B} > #{ALL_PIM}", ip['show']
  end

  # The kernel's own v3 Report when a socket joins (RFC 9776 5.1), with
  # PIM and multicast UDP sent first, which an IGMP capture leaves out.
  def test_igmp_on_a_link_and_nothing_else
    lines = capture('ca', 1, protocol: 'igmp') do
      @net.send_data(:b, B, '239.1.1.1', 2, 1)
      send_pim(ALL_PIM, hello)
      @net.receiving(:b, B, '239.7.7.7', 0.3) { nil }
    end
    c = lines.first['capture']
    assert_equal ['ca', 'igmp'], c.values_at('interface', 'protocol')
    p = lines[1]['packet']
    assert_equal ['igmp v3 report, 1 group record(s)', "igmp:#{c['run']}:1", []], p.values_at('summary', 'frame', 'errors')
    igmp = p['fields'].find { _1['name'] == 'IGMP v3 Report' }
    assert_equal 'TO_EX 239.7.7.7', igmp['children'].find { _1['name'] == 'group record 1' }['show']
    ip = p['fields'].find { _1['name'] == 'IPv4' }
    assert_equal ["#{B} > 224.0.0.22", 'Router Alert'], [ip['show'], ip['children'].find { _1['name'] == 'options' }['show']]
  end

  def test_on_any_igmp_alone
    lines = capture('any', 1, protocol: 'igmp') do
      send_pim(ALL_PIM, hello)
      @net.run(:b, "ping -c 1 -W 1 #{A}")
      @net.receiving(:b, B, '239.7.7.8', 0.3) { nil }
    end
    p = lines[1]['packet']
    assert_equal ['igmp v3 report, 1 group record(s)', 'sll', []], p.values_at('summary', 'link', 'errors')
  end

  def test_on_any_linux_cooked_and_pim_alone
    lines = capture('any', 2) do
      @net.send_data(:b, B, '239.1.1.1', 2, 1)
      @net.run(:b, "ping -c 1 -W 1 #{A}")
      send_pim(ALL_PIM, hello, join)
    end
    assert_equal %w[any sll], lines.first['capture'].values_at('interface', 'link')
    packets = lines.drop(1).map { _1['packet'] }
    assert_equal ['PIMv2, Hello, length 10', 'PIMv2, Join / Prune, length 34'], packets.map { _1['summary'] }
    assert_equal %w[sll sll], packets.map { _1['link'] }
    assert_equal [[], []], packets.map { _1['errors'] }
  end
end

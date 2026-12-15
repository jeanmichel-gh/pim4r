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
require 'ipaddr'
require_relative '../support/netns'
require 'pim/codec'

# What the kernel does with the packets pim4rd forwards itself, measured
# on Linux 7.0 and held here, root (docs/kernel.md, "What pim4rd
# forwards"):
# - a WHOLEPKT carries the packet with the TTL it came in with: the
#   kernel reports it before it would take one off, so the DR takes one
#   off before it encapsulates (4.4.1);
# - a WRVIFWHOLE, the packet that came in on a wrong VIF, carries it with
#   its TTL as it came in too, and names that VIF: pim4rd forwards it
#   itself when Tree says it is the first on the source tree;
# - a packet pim4rd sends out of an interface with Deliver, as the RP
#   sends a Register's inner packet, reaches the receiver there once,
#   and the kernel's forwarding does not see it: no upcall, with an
#   entry for it or without.
#
#   src --sa/ra-- r --rb/ba-- rcv
#
#   sudo env "PATH=$PATH" bundle exec ruby -I. test/kernel/deliver_test.rb
class KernelDeliver_Test < Test::Unit::TestCase
  S = '10.1.0.2'
  G = '239.1.1.1'
  REG = 2

  def setup
    why = Netns.missing
    if why
      flunk(why) if ENV['PIM4R_REQUIRE_ROOT'] == '1'
      omit(why)
    end
    @net = Netns.new('dl')
    @net.link(:src, 'sa', "#{S}/24", :r, 'ra', '10.1.0.1/24')
    @net.link(:r, 'rb', '10.2.0.1/24', :rcv, 'ba', '10.2.0.2/24')
    @net.run(:src, 'ip route add 239.0.0.0/8 dev sa')
  end

  def teardown
    @net&.stop
  end

  def router(wrvifwhole: false)
    @net.agent(:r) do |ask|
      ask.call(do: 'start', pim: true, assert: true, wrvifwhole: wrvifwhole)
      ask.call(do: 'vif', index: 0, ifname: 'ra')
      ask.call(do: 'vif', index: 1, ifname: 'rb')
      ask.call(do: 'vif', index: REG, register: true)
      yield ask
    end
  end

  # An IPv4 UDP packet from S to G, port 5000, "seq n", with ttl.
  def packet(n, ttl)
    body = "seq #{n}"
    udp = [5000, 5000, 8 + body.bytesize, 0].pack('n4') + body
    header = [0x45, 0, 20 + udp.bytesize, 0, 0, ttl, 17, 0].pack('C C n n n C C n') +
             IPAddr.new(S).hton + IPAddr.new(G).hton
    sum = PIM::Codec.checksum(header)
    header[10, 2] = [sum].pack('n')
    header + udp
  end

  def test_wholepkt_carries_the_ttl_the_packet_came_in_with
    router do |ask|
      ask.call(do: 'mfc', source: S, group: G, parent: 0, oifs: { REG.to_s => 1 })
      @net.send_data(:src, S, G, 1, 1)
      ups = ask.call(do: 'upcalls', seconds: 1)['upcalls']
      whole = ups.find { _1['type'] == 'wholepkt' }
      assert whole, ups.inspect
      # send.rb sends with TTL 8.
      assert_equal 8, [whole['packet']].pack('H*').getbyte(8)
    end
  end

  def test_wrvifwhole_carries_the_ttl_and_names_the_vif
    router(wrvifwhole: true) do |ask|
      ask.call(do: 'mfc', source: S, group: G, parent: 1, oifs: {})
      @net.send_data(:src, S, G, 1, 1)
      ups = ask.call(do: 'upcalls', seconds: 1)['upcalls']
      assert_equal %w[wrongvif wrvifwhole], ups.map { _1['type'] }
      assert_equal [0, 0], ups.map { _1['vif'] }
      packet = [ups[1]['packet']].pack('H*')
      assert_equal 8, packet.getbyte(8)
      assert_equal 'seq 1', packet.byteslice(28..)
    end
  end

  def test_a_delivered_packet_reaches_the_receiver_once_with_an_entry_on_the_register_vif
    router do |ask|
      ask.call(do: 'mfc', source: S, group: G, parent: REG, oifs: {})
      ups = nil
      seqs = @net.receiving(:rcv, '10.2.0.2', G, 2) do
        sleep 0.3
        ask.call(do: 'deliver', ifname: 'rb', packet: packet(1, 7).unpack1('H*'))
        ask.call(do: 'deliver', ifname: 'rb', packet: packet(2, 7).unpack1('H*'))
        ups = ask.call(do: 'upcalls', seconds: 1)['upcalls']
      end
      assert_equal [1, 2], seqs
      assert_equal [], ups
      assert_equal 0, ask.call(do: 'counts', source: S, group: G)['counts']['packets']
    end
  end

  def test_a_delivered_packet_reaches_the_receiver_once_with_no_entry
    router do |ask|
      ups = nil
      seqs = @net.receiving(:rcv, '10.2.0.2', G, 2) do
        sleep 0.3
        ask.call(do: 'deliver', ifname: 'rb', packet: packet(1, 7).unpack1('H*'))
        ups = ask.call(do: 'upcalls', seconds: 1)['upcalls']
      end
      assert_equal [1], seqs
      assert_equal [], ups
    end
  end
end

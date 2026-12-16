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
require_relative '../support/netns'

# Step 0's second contract (routescope docs/design/pim-sm.md, "The
# daemon"): the upcall for a packet on the wrong VIF, which tells the
# first native packet of the switch to the SPT (Update_SPTbit's event,
# 4.2.2) from a packet on an outgoing interface (an assert's, 4.6).
# Measured on Linux 7.0, 2026-12-14, and held here, root:
# - with MRT_ASSERT and MRT_PIM, a packet on any wrong VIF gives a
#   WRONGVIF naming the VIF it came in on;
# - a rate limit: one per entry every 3 s, across its VIFs, the first
#   at once; inside the window a packet is dropped with no upcall. So a
#   packet on a downstream LAN can take the window, and native packets
#   inside it give none: the 3 s bound nothing (docs/kernel.md);
# - without MRT_ASSERT, none; without MRT_PIM, only for a VIF of the
#   outgoing list;
# - with MRT_PIM set to IGMPMSG_WRVIFWHOLE, a WRVIFWHOLE with the packet
#   follows each WRONGVIF.
#
#   src --sa/ra-- r --rb/ua-- up        ra: RPF_interface(S), VIF 0
#                 r --rc/ca-- rcv       rb: RPF_interface(RP), VIF 1
#                                       rc: the outgoing list, VIF 2
#
# The entry comes in on rb, as before the SPT bit. up and rcv send as
# S too, a copy from the RP tree and one on the downstream LAN.
#
#   sudo env "PATH=$PATH" bundle exec ruby -I. test/kernel/wrong_vif_test.rb
class KernelWrongVif_Test < Test::Unit::TestCase
  S = '10.1.0.2'
  G = '239.1.1.1'

  def setup
    why = Netns.missing
    if why
      flunk(why) if ENV['PIM4R_REQUIRE_ROOT'] == '1'
      omit(why)
    end
    @net = Netns.new('wv')
    @net.link(:src, 'sa', "#{S}/24", :r, 'ra', '10.1.0.1/24')
    @net.link(:r, 'rb', '10.3.0.1/24', :up, 'ua', '10.3.0.2/24')
    @net.link(:r, 'rc', '10.2.0.1/24', :rcv, 'ca', '10.2.0.2/24')
    @net.run(:src, 'ip route add default via 10.1.0.1')
    { up: ['ua', '10.3.0.1'], rcv: ['ca', '10.2.0.1'] }.each do |ns, (i, gw)|
      @net.run(ns, "ip addr add #{S}/32 dev #{i}")
      @net.run(ns, "ip route add default via #{gw}")
    end
  end

  def teardown
    @net&.stop
  end

  def router(**start)
    @net.agent(:r) do |ask|
      ask.call(do: 'start', **start)
      %w[ra rb rc].each_with_index { |name, i| ask.call(do: 'vif', index: i, ifname: name) }
      ask.call(do: 'mfc', source: S, group: G, parent: 1, oifs: { 2 => 1 })
      yield ask
    end
  end

  def upcalls(ask, seconds) = ask.call(do: 'upcalls', seconds: seconds)['upcalls']

  def kinds(ask, seconds) = upcalls(ask, seconds).map { _1.values_at('type', 'vif') }

  def test_the_native_packet_names_its_vif_once_every_three_seconds
    router(pim: true, assert: true) do |ask|
      sender = Thread.new { @net.send_data(:src, S, G, 70, 1, 0.1) }
      got = upcalls(ask, 7.5)
      sender.join
      assert_equal [['wrongvif', 0, S, G]] * 3, got.map { _1.values_at('type', 'vif', 'source', 'group') }
      at = got.map { _1['at'] }
      assert_operator at[0], :<, 0.5, 'the first at once'
      assert_in_delta 3.0, at[1] - at[0], 0.3
      assert_in_delta 3.0, at[2] - at[1], 0.3
      counts = ask.call(do: 'counts', source: S, group: G)['counts']
      assert_equal [70, 70], counts.values_at('packets', 'wrong_if')
    end
  end

  # The regression of the design: packets on the downstream LAN first.
  # They count as wrong-VIF too, and their upcall names rc; a burst of
  # native packets inside the window ends with none. Only a native
  # packet sent after the window gives one naming ra.
  def test_a_downstream_packet_takes_the_window
    router(pim: true, assert: true) do |ask|
      @net.send_data(:rcv, S, G, 5, 1, 0.1)
      assert_equal [['wrongvif', 2]], kinds(ask, 0.5)
      assert_equal 5, ask.call(do: 'counts', source: S, group: G)['counts']['wrong_if']
      @net.send_data(:src, S, G, 5, 6, 0.1)
      assert_equal [], kinds(ask, 0.5), 'within 3 s of the last'
      sleep 2.5
      @net.send_data(:src, S, G, 2, 11, 0.1)
      assert_equal [['wrongvif', 0]], kinds(ask, 0.5)
    end
  end

  def test_without_assert_no_upcall
    router(pim: true, assert: false) do |ask|
      @net.send_data(:src, S, G, 10, 1, 0.1)
      assert_equal [], kinds(ask, 1)
    end
  end

  def test_without_pim_only_an_outgoing_vif_gives_one
    router(pim: false, assert: true) do |ask|
      @net.send_data(:src, S, G, 10, 1, 0.1)
      assert_equal [], kinds(ask, 1), 'ra is not in the outgoing list'
      @net.send_data(:rcv, S, G, 10, 11, 0.1)
      assert_equal [['wrongvif', 2]], kinds(ask, 1)
    end
  end

  def test_wrvifwhole_brings_the_packet
    router(pim: true, assert: true, wrvifwhole: true) do |ask|
      @net.send_data(:src, S, G, 3, 1, 0.1)
      got = upcalls(ask, 1)
      assert_equal [['wrongvif', 0], ['wrvifwhole', 0]], got.map { _1.values_at('type', 'vif') }
      packet = [got.last['packet']].pack('H*')
      assert_equal ['seq 1', 17], [packet.byteslice(28..), packet.getbyte(9)]
    end
  end
end

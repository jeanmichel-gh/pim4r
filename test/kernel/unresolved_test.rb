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
require_relative '../support/netns'

# The kernel's unresolved entries, measured in network namespaces and
# kept as a test, root (docs/kernel.md, "A packet nobody wanted yet").
# A packet with no entry makes a NOCACHE and an unresolved entry; while
# that entry lives, the source's next packets wait in it, or are
# dropped, and make no NOCACHE. Linux expires it after 10 s
# (net/ipv4/ipmr.c, v7.0: ipmr_cache_alloc_unres, "expires = jiffies
# + 10 * HZ"), and keeps four packets in it (ipmr_cache_unresolved);
# then a packet makes the next NOCACHE. An entry set and deleted at once
# ends it: the next packet makes a NOCACHE.
#
#   src --sa/ra-- r --rb/ba-- rcv
#
#   sudo env "PATH=$PATH" bundle exec ruby -I. test/kernel/unresolved_test.rb
#
# Without root it omits, unless PIM4R_REQUIRE_ROOT=1: then it fails.
class KernelUnresolved_Test < Test::Unit::TestCase
  S = '10.1.0.2'
  G = '232.1.1.1'

  def setup
    why = Netns.missing
    if why
      flunk(why) if ENV['PIM4R_REQUIRE_ROOT'] == '1'
      omit(why)
    end
    @net = Netns.new('mu')
    @net.link(:src, 'sa', "#{S}/24", :r, 'ra', '10.1.0.1/24')
    @net.link(:r, 'rb', '10.2.0.1/24', :rcv, 'ba', '10.2.0.2/24')
    @net.run(:src, 'ip route add default via 10.1.0.1')
  end

  def teardown
    @net&.stop
  end

  # One packet every 0.25 s for 15 s. NOCACHEs come 10 s apart while
  # nothing is set; then an entry set and deleted at 12.5 s, and the
  # next packet makes a NOCACHE.
  def test_an_unresolved_entry_holds_10_s_and_a_set_and_deleted_entry_ends_it
    @net.agent(:r) do |ask|
      ask.call(do: 'start', pim: true)
      ask.call(do: 'vif', index: 0, ifname: 'ra')
      ask.call(do: 'vif', index: 1, ifname: 'rb')
      ask.call(do: 'vif', index: 2, register: true)
      sender = Thread.new { @net.send_data(:src, S, G, 60, 1, 0.25) }
      held = ask.call(do: 'upcalls', seconds: 12.5)['upcalls']
      ask.call(do: 'mfc', source: S, group: G, parent: 2, oifs: {})
      ask.call(do: 'del_mfc', source: S, group: G)
      after = ask.call(do: 'upcalls', seconds: 1, max: 1)['upcalls']
      sender.join
      at = held.map { _1['at'] }
      puts "\nNOCACHEs at #{at} s; after the set and delete, one at #{after.map { _1['at'] }} s"
      assert_equal %w[nocache nocache], held.map { _1['type'] }, held.inspect
      assert_in_delta 10.0, at[1] - at[0], 0.6, 'the unresolved entry held 10 s'
      assert_equal ['nocache'], after.map { _1['type'] }
      assert_operator after[0]['at'], :<, 0.5, 'the next packet, 0.25 s later'
    end
  end
end

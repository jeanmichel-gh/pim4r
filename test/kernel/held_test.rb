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
require_relative '../interop/pim4rds'

# A receiver that joins while its source already sends, through two
# pim4rds in namespaces, root (docs/kernel.md, "A packet nobody wanted
# yet"). The first-hop router F has had S's packets with nobody joined,
# so the kernel holds them, up to 10 s with no upcall
# (test/kernel/unresolved_test.rb). L's Join lets them go: the receiver
# gets S's packets within a second of the Join reaching F.
#
#   src --sa/fa-- F --fl/lf-- L --lb/ba-- rcv
#
# An SSM group; routes are static.
#
#   sudo env "PATH=$PATH" bundle exec ruby -I. test/kernel/held_test.rb
#
# Without root it omits, unless PIM4R_REQUIRE_ROOT=1: then it fails.
class KernelHeld_Test < Test::Unit::TestCase
  include Pim4rds

  S = '10.1.0.2'
  G = '232.1.1.1'
  INTERVAL = 0.1

  def setup
    why = Netns.missing
    if why
      flunk(why) if ENV['PIM4R_REQUIRE_ROOT'] == '1'
      omit(why)
    end
    @net = Netns.new('mh')
    @net.link(:src, 'sa', "#{S}/24", :f, 'fa', '10.1.0.1/24')
    @net.link(:f, 'fl', '10.2.0.1/24', :l, 'lf', '10.2.0.2/24')
    @net.link(:l, 'lb', '10.3.0.1/24', :rcv, 'ba', '10.3.0.2/24')
    @net.run(:src, 'ip route add default via 10.1.0.1')
    @net.run(:l, 'ip route add 10.1.0.0/24 via 10.2.0.1 proto static')
    @net.run(:rcv, 'ip route add default via 10.3.0.1')
    %i[f l].each { @net.run(_1, 'sysctl -qw net.ipv4.ip_forward=1') }
  end

  def teardown
    stop_pim4rds
    @net&.stop
  end

  def test_a_join_while_the_source_sends
    f = pim4rd(:f, interfaces: { fa: { address: '10.1.0.1' }, fl: { address: '10.2.0.1' } })
    joined_at = nil
    seqs = @net.receiving(:rcv, '10.3.0.2', G, 14) do
      t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      sender = Thread.new { @net.send_data(:src, S, G, 130, 1, INTERVAL) }
      sleep 1.5
      pim4rd(:l, interfaces: { lf: { address: '10.2.0.2' }, lb: { address: '10.3.0.1' } },
                 static_joins: [{ interface: 'lb', group: G, source: S }])
      wait_for(10, "L's Join at F") do
        f.call('show.mroutes', 'group' => G).any? { _1['kind'] == 'sg' && _1['downstream'] }
      end
      joined_at = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
      sender.join
    end
    first = seqs.min
    flunk('the receiver got nothing') unless first
    late = (first - 1) * INTERVAL - joined_at
    puts "\nthe Join at F after #{joined_at.round(2)} s; the first packet, #{first}, sent #{late.round(2)} s after it"
    assert_operator late, :<, 1.0, "the first packet #{first} was sent #{late.round(2)} s after the Join reached F"
    assert_equal (first..130).to_a, seqs.sort, report(seqs, 130)
  end
end

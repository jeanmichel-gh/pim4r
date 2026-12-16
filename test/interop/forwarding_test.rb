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
require_relative 'frr_ns'
require_relative 'pim4rds'

# Mixed-vendor forwarding (routescope docs/design/pim-sm.md, "Tests"):
# pim4rd and FRR's pimd in one topology, through the kernel, root.
# Section 3's three phases, the DR registering, the RP joining the
# source and stopping the Registers, the last-hop router moving to the
# source tree, with FRR as the RP and pim4rd as the DR, and the
# reverse; in the reverse FRR is upstream of the switch.
#
#   src --sa/da-- D --dr/rd-- R --rl/lr-- L --lb/ba-- rcv
#                 D ---------dl/ld------- L
#
# The topology of test/kernel/forwarding_test.rb: R the RP, 10.9.9.9 on
# its loopback; rl delays 125 ms, so the RP tree's copy of a packet
# reaches L after the source tree's; the source sends every 0.25 s.
# Routes are static, which pim4rd reads with preference 1 and FRR's
# zebra as kernel routes.
#
#   sudo env "PATH=$PATH" bundle exec ruby -I. test/interop/forwarding_test.rb
#
# Without root or FRR a case omits, unless PIM4R_REQUIRE_FRR=1: then it
# fails. CI sets it.
class MixedForwarding_Test < Test::Unit::TestCase
  S = '10.1.0.2'
  G = '239.1.1.1'
  RP = '10.9.9.9'
  RECEIVER = '10.4.0.2'

  RPS = [{ group: '224.0.0.0/4', rp: RP }].freeze
  FILES = {
    d: { interfaces: { da: { address: '10.1.0.1' }, dr: { address: '10.2.0.1' }, dl: { address: '10.5.0.1' } },
         static_rps: RPS },
    r: { interfaces: { rd: { address: '10.2.0.2' }, rl: { address: '10.3.0.1' } }, addresses: [RP], static_rps: RPS },
    l: { interfaces: { lr: { address: '10.3.0.2' }, lb: { address: '10.4.0.1' }, ld: { address: '10.5.0.2' } },
         static_rps: RPS, static_joins: [{ interface: 'lb', group: G }] }
  }.freeze
  FRR_INTERFACES = { d: %w[da dr dl], r: %w[lo rd rl], l: %w[lr lb ld] }.freeze

  include Pim4rds

  def setup
    why = Lab.missing || (system('command -v ethtool > /dev/null') ? nil : 'needs ethtool')
    if why
      flunk(why) if ENV['PIM4R_REQUIRE_FRR'] == '1'
      omit(why)
    end
    @net = Netns.new('mx')
  end

  def teardown
    stop_pim4rds
    @frr&.stop
    @net&.stop
  end

  # The topology with FRR as router frr, :d or :r, made before its links.
  def topology(frr)
    @frr = FrrNs.new(@net, frr, ["ip pim rp #{RP} 224.0.0.0/4"], **FRR_INTERFACES[frr].to_h { [_1, ['ip pim']] })
    @net.link(:src, 'sa', "#{S}/24", :d, 'da', '10.1.0.1/24')
    @net.link(:d, 'dr', '10.2.0.1/24', :r, 'rd', '10.2.0.2/24')
    @net.link(:r, 'rl', '10.3.0.1/24', :l, 'lr', '10.3.0.2/24')
    @net.link(:l, 'lb', '10.4.0.1/24', :rcv, 'ba', "#{RECEIVER}/24")
    @net.link(:d, 'dl', '10.5.0.1/24', :l, 'ld', '10.5.0.2/24')
    @net.run(:r, "ip addr add #{RP}/32 dev lo")
    @net.run(:r, 'tc qdisc add dev rl root netem delay 125ms')
    @net.run(:src, 'ethtool -K sa tx off')
    routes = {
      src: ['default via 10.1.0.1'],
      d: ["#{RP}/32 via 10.2.0.2", '10.3.0.0/24 via 10.2.0.2', '10.4.0.0/24 via 10.5.0.2'],
      r: ['10.1.0.0/24 via 10.2.0.1', '10.4.0.0/24 via 10.3.0.2', '10.5.0.0/24 via 10.2.0.1'],
      l: ["#{RP}/32 via 10.3.0.1", '10.1.0.0/24 via 10.5.0.1', '10.2.0.0/24 via 10.3.0.1'],
      rcv: ['default via 10.4.0.1']
    }
    routes.each { |ns, list| list.each { @net.run(ns, "ip route add #{_1} proto static") } }
    %i[d r l].each { @net.run(_1, 'sysctl -qw net.ipv4.ip_forward=1') }
    puts "\n#{@frr.version} (#{@frr.mode}) as #{frr.upcase}"
    (%i[d r l] - [frr]).to_h { [_1, pim4rd(_1)] }
  end

  def pim4rd(ns) = super(ns, FILES.fetch(ns))

  def diagnostics
    "FRR's mroutes:\n#{@frr.text('show ip mroute')}\nFRR's joins:\n#{@frr.text('show ip pim join')}\n" \
      "FRR's neighbors:\n#{@frr.text('show ip pim neighbor')}"
  end

  def sg(client) = client.call('show.mroutes', 'group' => G).find { _1['kind'] == 'sg' && _1['source'] == S }

  # Packets every 0.25 s for 15 s; the receiver's numbers.
  def run_source(count = 60)
    @net.receiving(:rcv, RECEIVER, G, count / 4 + 6) do
      sleep 0.5
      @net.send_data(:src, S, G, count, 1, 0.25)
    end
  end

  def frr_oil = @frr.json('show ip mroute json').dig(G, S, 'oil')&.keys.to_a

  def test_frr_as_the_rp
    ours = topology(:r)
    d, l = ours.values_at(:d, :l)
    wait_for(20, 'neighbors') { neighbors(d) == %w[10.2.0.2 10.5.0.2] && neighbors(l) == %w[10.3.0.1 10.5.0.1] }
    wait_for(10, "L's (*,G) Join at FRR") { @frr.json('show ip pim join json').dig('rl', G, '*') }
    seqs = run_source
    puts "FRR as the RP: #{report(seqs, 60)}"
    # FRR leaves a Register's packet to the kernel (pimd/pim_register.c:
    # "This is taken care of by the kernel for us"). The first
    # Register's packet reached R on rd and left on no link, in every
    # run on ospflab: packet 1 may be lost, at FRR. No other, and none
    # twice.
    assert_equal (2..60).to_a, (seqs - [1]).sort, report(seqs, 60)
    assert_operator seqs.count(1), :<=, 1, report(seqs, 60)
    assert sg(l)['spt_bit'], 'L on the source tree'
    assert_equal 'prune', sg(d)['register']['state'], "FRR's Register-Stop stopped our Registers"
    [d, l].each { |c| c.call('show.mfc', 'group' => G).each { |m| assert m['same'], "#{m} at #{c.shown_path}" } }
  end

  def test_frr_as_the_dr_and_upstream_of_the_switch
    ours = topology(:d)
    r, l = ours.values_at(:r, :l)
    wait_for(20, 'neighbors') { neighbors(r) == %w[10.2.0.1 10.3.0.2] && neighbors(l) == %w[10.3.0.1 10.5.0.1] }
    wait_for(10, "L's (*,G) Join at R") do
      r.call('show.mroutes', 'group' => G).any? { _1['kind'] == 'star_g' && _1['downstream'] }
    end
    seqs = run_source
    puts "FRR as the DR: #{report(seqs, 60)}"
    assert_equal (1..60).to_a, seqs.sort, report(seqs, 60)
    assert sg(l)['spt_bit'], 'L on the source tree'
    assert_equal '10.5.0.1 on ld', sg(l).dig('upstream', 'rpf')
    assert_include frr_oil, 'dl', "FRR forwards S on dl\n#{diagnostics}"
    [r, l].each { |c| c.call('show.mfc', 'group' => G).each { |m| assert m['same'], "#{m} at #{c.shown_path}" } }
  end
end

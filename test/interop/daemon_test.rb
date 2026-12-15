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
require 'pim4r'
require 'pim/daemon/client'
require_relative 'lab'

# pim4rd itself against FRR's pimd (step 4f; routescope
# docs/design/pim-sm.md, "The daemon, pim4rd"): exe/pim4rd in our
# namespace, its raw sockets, its file and its API, with FRR on the
# other end of veth0. Root.
#
#   sudo env "PATH=$PATH" bundle exec ruby -I. test/interop/daemon_test.rb
#
#   S 10.0.99.50 .. lan0 FRR veth0 10.0.12.2 -- veth0 pim4rd 10.0.12.1
#                                                 rcv0 10.0.98.1, a receiver
#
# Without root or FRR a case omits, unless PIM4R_REQUIRE_FRR=1: then it
# fails. CI sets it.
class Daemon_Test < Test::Unit::TestCase
  S = '10.0.99.50'
  G = '232.1.1.1'

  def setup
    why = Lab.missing
    if why
      flunk(why) if ENV['PIM4R_REQUIRE_FRR'] == '1'
      omit(why)
    end
    @lab = Lab.new("pd#{rand(10_000)}")
  end

  def teardown
    @client&.close
    @lab&.stop
  end

  def file(**more)
    { interfaces: { Lab::IF => { address: Lab::OURS, hello_period: 1, holdtime: 60, dr_priority: 9 } } }.merge(more)
  end

  def call(method, params = {})
    @client.call(method, params)
  rescue PIM::Daemon::Client::Error, SystemCallError => e
    flunk("#{method}: #{e.message}\n#{@lab.daemon_log}")
  end

  def ours_neighbor = call('show.neighbors').find { _1['address'] == Lab::PEER }
  def frr_neighbor = @lab.frr_json("show ip pim neighbor #{Lab::IF} json").dig(Lab::IF, Lab::OURS)

  def adjacent
    up = @lab.wait_for(15) { ours_neighbor && frr_neighbor }
    assert up, "neighbors both ways: ours #{call('show.neighbors')}, FRR's #{frr_neighbor.inspect}\n#{@lab.daemon_log}"
  end

  # Each reads the other's Hellos, both elect pim4rd, priority 9 against
  # FRR's 1; on TERM pim4rd's Hello with Holdtime 0 makes FRR forget it
  # at once, not after our 60 s.
  def test_pim4rd_and_frr_become_neighbors
    @lab.start(frr: ['ip pim hello 1 4'])
    @client = PIM::Daemon::Client.new(@lab.daemon(file))
    adjacent
    puts "\n#{@lab.frr_version}"

    frr_if = @lab.frr_json("show ip pim interface #{Lab::IF} json").fetch(Lab::IF)
    assert_equal [frr_if['helloGenerationId'], 4], ours_neighbor.values_at('genid', 'holdtime')
    ours_if = call('show.interfaces').find { _1['name'] == Lab::IF }
    assert_equal [9, ours_if['genid']], frr_neighbor.values_at('drPriority', 'generationId')
    assert_equal [Lab::OURS, true, Lab::OURS], [ours_if['dr'], ours_if['i_am_dr'], frr_if['drAddress']]

    assert_equal 0, @lab.stop_daemon
    gone = @lab.wait_for(3) { frr_neighbor.nil? }
    assert gone, "FRR still lists pim4rd: #{frr_neighbor.inspect}"
  end

  # A static join for (S,G), an SSM group, on rcv0. With no route to S
  # pim4rd says so in show.rpf; once one comes, the route monitor makes
  # pim4rd read it, and its Join reaches FRR, which forwards (S,G) on
  # veth0.
  def test_a_static_join_reaches_frr_once_a_route_comes
    @lab.start(frr: ['ip pim hello 1 4'], lan: ['ip pim'])
    @lab.ours_sh('ip link add rcv0 type veth peer name rcv1')
    @lab.ours_sh('ip addr add 10.0.98.1/24 dev rcv0')
    @lab.ours_sh('ip link set rcv0 up')
    @lab.ours_sh('ip link set rcv1 up')
    conf = file(static_joins: [{ interface: 'rcv0', group: G, source: S }])
    conf[:interfaces]['rcv0'] = { address: '10.0.98.1' }
    @client = PIM::Daemon::Client.new(@lab.daemon(conf))
    adjacent

    assert_equal 'no route', call('show.rpf', 'address' => S).first['unavailable']
    @lab.ours_sh("ip route add 10.0.99.0/24 via #{Lab::PEER} proto static")

    joined = nil
    @lab.wait_for(15) { joined = @lab.frr_json('show ip pim join json').dig(Lab::IF, G, S) }
    assert joined, "FRR has no (S,G) Join on #{Lab::IF}: #{@lab.frr_text('show ip pim join')}\n#{@lab.daemon_log}"
    # Our Join's holdtime, 210 s, 3.5 times t_periodic: FRR shows
    # "03:30" or a second under.
    assert_equal 'JOIN', joined['channelJoinName'], joined.inspect
    m, s = joined['expire'].split(':').map(&:to_i)
    assert_operator m * 60 + s, :>, 200, joined.inspect

    rpf = call('show.rpf', 'address' => S).first
    assert_equal [Lab::IF, Lab::PEER, 1, 0, 4], rpf.values_at('interface', 'neighbor', 'pref', 'metric', 'protocol')
    row = call('show.mroutes', 'group' => G).find { _1['kind'] == 'sg' }
    assert_equal ['joined', "#{Lab::PEER} on #{Lab::IF}"], row['upstream'].values_at('state', 'rpf'), row.inspect
    assert_equal ['rcv0'], row['olist'], 'the static join, a local member'
    sent = File.read(File.join(@lab.dir, 'pim4rd.log'))
    assert_match(/join_prune: /, sent)
  end
end

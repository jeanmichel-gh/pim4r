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
require_relative 'lab'

# The Register wire check of step 3d (routescope docs/design/pim-sm.md,
# "Tests", and protocol-conventions.md, amendment 1), both ways. Root.
#
# - PIM::Tree as the RP: FRR's pimd, the DR of a source on its LAN,
#   registers to us; with nobody joined we stop it, and with a member
#   we forward the packet and join the source.
# - PIM::Tree as the DR of a source on its receiver LAN: we register to
#   FRR, the RP; it stops us, and after the Register-Stop Timer our
#   Null-Register is stopped again.
#
#   sudo env "PATH=$PATH" bundle exec ruby -I. test/interop/register_wire_test.rb
#
# Without root or FRR a case omits, unless PIM4R_REQUIRE_FRR=1: then it
# fails. CI sets it.
class RegisterWire_Test < Test::Unit::TestCase
  G = '239.1.1.1'
  # A host on FRR's LAN, behind FRR, and one on ours.
  FRR_S = '10.0.99.50'
  OUR_S = '10.0.98.50'
  ROUTES = [{ prefix: '10.0.12.0/24', interface: Lab::IF },
            { prefix: '10.0.99.0/24', interface: Lab::IF, next_hop: Lab::PEER },
            { prefix: '10.0.98.0/24', interface: 'recv0' }].freeze

  def setup
    why = Lab.missing
    if why
      flunk(why) if ENV['PIM4R_REQUIRE_FRR'] == '1'
      omit(why)
    end
    @lab = Lab.new("rg#{rand(10_000)}")
  end

  def teardown
    @lab&.stop
  end

  def message(line) = PIM::Message.new([line['sent'].delete(' ')].pack('H*'))

  # FRR's upstream entry for (s, G), or nil.
  def frr_upstream(s) = @lab.frr_json('show ip pim upstream json').dig(G, s)

  def received(lines, type) = lines.select { _1['received'] && _1['hash']&.fetch('type') == type }

  def sent(lines, klass) = lines.select { _1['sent'] }.map { message(_1) }.grep(klass)

  def changes(lines, event) = lines.select { _1['event'] == event }.map { _1['text'] }

  # FRR, the DR of FRR_S, registers; we, the RP for 239/8, have no
  # member, so we stop it (4.4.2), and FRR prunes its tunnel.
  def test_we_stop_frr_registering_with_nobody_joined
    @lab.start(global: ["ip pim rp #{Lab::OURS} 239.0.0.0/8"], lan: ['ip pim'], lan_host: FRR_S)
    view = nil
    lines = @lab.ours(seconds: 5, after: 0, holdtime: 60, rp: Lab::OURS, rp_group: '239.0.0.0/8', routes: ROUTES,
                      receiver: { interface: 'recv0', address: '10.0.98.1' },
                      traffic: { interface: Lab::LAN, source: FRR_S, group: G, every: 0.5, from: 1 }) do |line|
      next unless line['sent'] && message(line).is_a?(PIM::RegisterStop)

      view ||= @lab.wait_for(3) { frr_upstream(FRR_S)&.fetch('regState') == 'RegPrune' } && frr_upstream(FRR_S)
    end
    puts "\n#{@lab.frr_version}"

    assert view, 'FRR pruned its register tunnel on our Register-Stop'
    assert_equal ['RegPrune', true], [view['regState'], view['firstHopRouter']]
    registers = received(lines, 'register')
    assert_operator registers.size, :>=, 1
    assert registers.all? { _1['src'] == Lab::LAN_ADDRESS && _1['dst'] == Lab::OURS }, registers.inspect
    stops = sent(lines, PIM::RegisterStop).map(&:to_hash).uniq
    assert_equal [{ type: :register_stop, group: "#{G}/32", source: FRR_S }], stops
    assert_empty changes(lines, 'Decapsulate')
    assert_empty lines.select { _1['event'] == 'Findings' }
  end

  # With a member of G on our receiver LAN, the RP forwards the packets
  # FRR registers and joins FRR_S, since the Keepalive Timer runs and
  # inherited_olist(S,G) holds recv0 (4.4.2, 4.5.7); FRR joins S's tree
  # toward us and keeps registering, since we send no Register-Stop
  # until the SPT bit, which is 3f's.
  def test_we_forward_frr_registers_and_join_the_source
    @lab.start(global: ["ip pim rp #{Lab::OURS} 239.0.0.0/8"], lan: ['ip pim'], lan_host: FRR_S)
    view = nil
    lines = @lab.ours(seconds: 6, after: 0, holdtime: 60, rp: Lab::OURS, rp_group: '239.0.0.0/8', routes: ROUTES,
                      jp_period: 2, receiver: { interface: 'recv0', address: '10.0.98.1' },
                      script: [{ at: 0, include: { group: G } }],
                      traffic: { interface: Lab::LAN, source: FRR_S, group: G, every: 0.5, from: 1 }) do |line|
      next unless line['sent'] && message(line).is_a?(PIM::JoinPrune) && message(line).to_hash[:groups].any? do |g|
        g[:joins]&.include?(FRR_S)
      end

      view ||= @lab.wait_for(3) { frr_upstream(FRR_S)&.fetch('joinState') == 'Joined' } && frr_upstream(FRR_S)
    end
    puts "\n#{@lab.frr_version}"

    assert view, 'FRR joined S\'s tree on our Join(S,G)'
    assert_equal %w[Joined RegJoined], [view['joinState'], view['regState']]
    assert_empty sent(lines, PIM::RegisterStop)
    decap = changes(lines, 'Decapsulate')
    assert_operator decap.size, :>=, 2
    assert_equal ["decapsulate (#{FRR_S},#{G}) on [recv0]"], decap.uniq
    assert_includes changes(lines, 'UpstreamChange'), "(#{FRR_S},#{G}) upstream: not_joined -> joined"
    assert_empty lines.select { _1['event'] == 'Findings' }
  end

  # We are the DR of OUR_S, on recv0; FRR is the RP with nobody joined,
  # so it stops our Register. With Register_Suppression_Time 12 s and
  # Register_Probe_Time 2 s, the Register-Stop Timer runs 4 to 16 s; then
  # our Null-Register is stopped too, and the tunnel stays pruned.
  def test_frr_stops_our_registers_and_our_null_register
    @lab.start(global: ["ip pim rp #{Lab::PEER} 239.0.0.0/8"], peer_routes: ["10.0.98.0/24 via #{Lab::OURS}"])
    view = nil
    lines = @lab.ours(seconds: 20, after: 0, holdtime: 60, rp: Lab::PEER, rp_group: '239.0.0.0/8', routes: ROUTES,
                      register_suppression: 12, register_probe: 2,
                      receiver: { interface: 'recv0', address: '10.0.98.1' },
                      traffic: { interface: 'recv0', source: OUR_S, group: G, every: 0.5, from: 1 }) do |line|
      next unless line['received'] && line['hash']&.fetch('type') == 'register_stop'

      # FRR names the RPF interface a moment after it answers.
      view ||= @lab.wait_for(3) { frr_upstream(OUR_S)&.fetch('inboundInterface') == Lab::IF } && frr_upstream(OUR_S)
    end
    puts "\n#{@lab.frr_version}"

    assert view, 'FRR holds (S,G) state from our Register'
    assert_equal ['veth0', true], [view['inboundInterface'], view['keepaliveTimer'] != '--:--:--']
    registers = sent(lines, PIM::Register)
    assert_equal [false, true], registers.map(&:null?).uniq, 'Registers, then a Null-Register'
    assert_equal 1, registers.count { !_1.null? }, 'stopped after the first'
    assert_equal [OUR_S, G], [registers.first.inner_source, registers.first.inner_group]
    assert_equal [OUR_S, G], [registers.last.inner_source, registers.last.inner_group]
    assert registers.last.null?
    stops = received(lines, 'register_stop')
    assert_equal 2, stops.size, 'one for the Register, one for the Null-Register'
    assert stops.all? { _1['src'] == Lab::PEER && _1['hash']['source'] == OUR_S }, stops.inspect
    assert_equal ["(#{OUR_S},#{G}) register: no_info -> join", "(#{OUR_S},#{G}) register: join -> prune",
                  "(#{OUR_S},#{G}) register: prune -> join_pending", "(#{OUR_S},#{G}) register: join_pending -> prune"],
                 changes(lines, 'RegisterChange')
    assert_empty lines.select { _1['event'] == 'Findings' }
  end
end

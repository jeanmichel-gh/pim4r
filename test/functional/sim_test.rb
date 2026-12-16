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
require 'pim/sim/injector'
require 'pim/runtime/clock'

# pim4r-sim's injector beside pim4rd's Core on one LAN, in memory, on
# one manual clock: what the injector sends reaches the Core as an IPv4
# packet the Core parses again, and back. The injector is the neighbor
# the fault matrix and routescope's sim actions drive.
class Sim_Test < Test::Unit::TestCase
  include PIM

  R = '10.1.0.1'
  ME = '10.1.0.9'
  G = '239.1.1.1'
  S = '10.9.9.9'
  ALL = Message::ALL_PIM_ROUTERS
  HOP = 0.001

  # The LAN's one link: the injector's socket.
  class Wire
    attr_reader :sent

    def initialize(lan) = (@lan = lan) && (@sent = [])
    def start = self
    def close = nil

    def act(actions)
      @lan.carry(:sim, actions)
      nil
    end
  end

  def setup
    @clock = Runtime::ManualClock.new(100)
    @queue = []
    mrib = Mrib.new
    mrib.add('10.1.0.0/24', interface: 'e0', pref: 0, metric: 0)
    file = { 'interfaces' => { 'e0' => { 'address' => R } }, 'addresses' => [R],
             'static_rps' => [{ 'group' => '224.0.0.0/4', 'rp' => R }] }
    @core = Daemon::Core.new(config: Daemon::Config.new(file), clock: @clock, mrib: mrib, random: Random.new(2))
    @sim = Sim::Injector.new(clock: @clock, make_io: ->(**) { Wire.new(self) }, random: Random.new(3),
                             make_mrib: -> { Mrib.new.tap { _1.add('10.1.0.0/24', interface: 'e0', pref: 0, metric: 0) } })
    carry(:core, @core.start)
    @sim.act('neighbor', { 'interface' => 'e0', 'address' => ME, 'static_rps' => [{ 'group' => '224.0.0.0/4', 'rp' => R }] })
    run_to(@clock.now + 6)
  end

  # What a side sends, on the LAN after HOP: a multicast to the other
  # side, a unicast to the side whose address it is.
  def carry(from, actions)
    actions.each do |a|
      next unless a.is_a?(Daemon::Core::Multicast) || a.is_a?(Tree::Unicast)

      dst = a.is_a?(Tree::Unicast) ? a.dst.to_s : ALL
      to = from == :sim ? :core : :sim
      next if dst != ALL && dst != (to == :core ? R : ME)

      packet = ip(a.message.encode(src: a.src, dst: dst), src: a.src.to_s, dst: dst)
      @queue << [@clock.now + HOP, to, packet]
    end
  end

  def ip(body, src:, dst:)
    [0x45, 0, 20 + body.bytesize, 0, 0, 1, Codec::PROTOCOL, 0].pack('CCnnnCCn') + IPAddr.new(src).hton +
      IPAddr.new(dst).hton + body
  end

  # Every packet and timer due, in time order, until t.
  def run_to(t)
    loop do
      q = @queue.min_by(&:first)
      at = [q&.first, @core.next_due, @sim.next_due].compact.min
      break if at.nil? || at > t

      @clock.set(at) if at > @clock.now
      if q && q[0] <= at
        @queue.delete(q)
        q[1] == :core ? carry(:core, @core.receive('e0', q[2])) : carry(:sim, @sim.receive('e0', q[2]))
      else
        carry(:core, @core.tick) if @core.next_due && @core.next_due <= at
        @sim.sockets.act(@sim.tick) if @sim.next_due && @sim.next_due <= at
      end
    end
    @clock.set(t) if t > @clock.now
  end

  def downstream_star
    @core.mroutes_view(G).find { _1[:kind] == :star_g }&.dig(:downstream)
  end

  def findings = @core.events.since(0).select { _1.kind == :finding }.map(&:message)

  def test_each_side_hears_the_other
    assert_equal [ME], @core.neighbors_view.map { _1[:address] }
    assert_equal [R], @sim.status.dig(:neighbor, :neighbors).map { _1[:address] }
    assert_equal ME, @core.neighbors.fetch('e0').dr, 'the higher address'
  end

  def test_a_kept_join_holds_the_cores_state_past_its_holdtime
    @sim.act('join', { 'group' => G, 'upstream' => R, 'keep' => true })
    run_to(@clock.now + 1)
    assert_equal [:join], downstream_star.map { _1[:state] }
    run_to(@clock.now + 300)
    assert_equal [:join], downstream_star.map { _1[:state] }, 'sent again every 60 s, holdtime 210'
    @sim.act('stop', { 'joins' => true })
    run_to(@clock.now + 211)
    assert_nil downstream_star, 'gone at its holdtime'
  end

  def test_the_rp_stops_the_registers_and_the_injector_keeps_the_register_stop
    @sim.act('register', { 'source' => S, 'group' => G, 'rp' => R, 'count' => 2 })
    run_to(@clock.now + 3)
    assert_equal [{ from: R, source: S, group: G }] * 2, @sim.received[:register_stops],
                 'nobody joined: the RP stops each Register (7761 4.4.2)'
    assert_equal({ register: 2 }, @sim.sent[:messages].slice(:register))
  end

  def test_a_fault_reaches_the_core_as_its_finding
    @sim.act('fault', { 'case' => 'too_many_prunes', 'to' => R })
    @sim.act('fault', { 'case' => 'deprecated_option', 'to' => R })
    run_to(@clock.now + 1)
    assert_equal 2, findings.size
    assert_match(/too_many_prunes/, findings[0])
    assert_match(/deprecated_option/, findings[1])
  end

  def test_dr_grab_takes_the_dr_and_goodbye_ends_the_neighbor
    @sim.act('stop', {})
    run_to(@clock.now + 1)
    assert_empty @core.neighbors_view, 'Holdtime 0: gone at once'
    @sim.act('neighbor', { 'interface' => 'e0', 'address' => '10.1.0.0', 'behaviour' => 'dr_grab', 'after' => 1,
                           'priority' => 50 })
    run_to(@clock.now + 10)
    assert_equal '10.1.0.0', @core.neighbors.fetch('e0').dr, 'the lower address, by its priority'
  end

  def test_send_any_message_the_core_reads
    @sim.act('send', { 'message' => { 'type' => 'join_prune', 'upstream' => R, 'holdtime' => 210,
                                      'groups' => [{ 'group' => "#{G}/32", 'joins' => [S] }] } })
    run_to(@clock.now + 1)
    assert_equal [:join], @core.mroutes_view(G).find { _1[:kind] == :sg }[:downstream].map { _1[:state] }
  end
end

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
require_relative 'sim_io'

# The injector alone, its socket faked: what each action sends, what it
# refuses, and what it records of what comes in.
class SimInjector_Test < Test::Unit::TestCase
  include PIM

  ME = '10.1.0.9'
  RP = '10.1.0.1'
  G = '239.1.1.1'
  S = '10.9.9.9'

  def setup
    @clock = Runtime::ManualClock.new(100)
    @ios = []
    @sim = Sim::Injector.new(clock: @clock, make_io: ->(**) { SimIo.new.tap { @ios << _1 } }, make_mrib: -> { Mrib.new },
                             random: Random.new(1))
  end

  def io = @ios.last

  def neighbor(extra = {})
    @sim.act('neighbor', { 'interface' => 'e0', 'address' => ME,
                           'static_rps' => [{ 'group' => '224.0.0.0/4', 'rp' => RP }] }.merge(extra))
  end

  def wire(actions) = actions.map { [_1.class.name.split('::').last, _1.message.encode] }

  def messages(actions) = actions.map { Message.new(_1.message.encode) }

  # An IPv4 packet of protocol 103 from src to dst, as the socket reads it.
  def ip(message, src:, dst:)
    body = message.encode
    h = [0x45, 0, 20 + body.bytesize, 0, 0, 1, Codec::PROTOCOL, 0].pack('CCnnnCCn') + IPAddr.new(src).hton + IPAddr.new(dst).hton
    h + body
  end

  # ---- the neighbor

  def test_the_neighbor_is_pim4rds_core_on_one_interface
    row = neighbor('dr_priority' => 7, 'hello_period' => 10)
    assert_equal({ interface: 'e0', address: ME, dr: ME, neighbors: [], bsr: { state: :accept_any, bsr: nil } },
                 row.slice(:interface, :address, :dr, :neighbors, :bsr))
    assert_equal [{ group: '224.0.0.0/4', rp: RP, priority: 0, origin: :static, i_am_rp: false }], row[:rps]
    @clock.set(@sim.next_due)
    hello = messages(@sim.tick).grep(Hello).first
    assert_equal 7, hello.to_hash[:options].find { _1[:type] == :dr_priority }[:value]
    assert_equal({ messages: { hello: 1 }, send: 0, faults: {} }, @sim.sent)
  end

  def test_a_second_neighbor_waits
    neighbor
    e = assert_raise(Sim::Busy) { neighbor }
    assert_match(/a neighbor is running as #{ME} on e0/, e.message)
  end

  def test_the_file_is_pim4rds_and_its_refusals_too
    assert_raise_message(/dr_priority/) { neighbor('dr_priority' => -1) }
    assert_raise_message(/neighbor takes .*; not colour/) { neighbor('colour' => 1) }
    assert_raise_message(/address: "x" is not an IPv4 address/) { @sim.act('neighbor', { 'interface' => 'e0', 'address' => 'x' }) }
    assert_raise_message(/interface is required/) { @sim.act('neighbor', { 'address' => ME }) }
    assert_nil @sim.status[:neighbor]
  end

  def test_a_socket_that_will_not_open
    sim = Sim::Injector.new(clock: @clock, make_io: ->(**) { SimIo.new(fail_with: Errno::EPERM).tap { @ios << _1 } },
                            make_mrib: -> { Mrib.new })
    e = assert_raise(Sim::Busy) { sim.act('neighbor', { 'interface' => 'e0', 'address' => ME }) }
    assert_match(/cannot open PIM's socket on e0/, e.message)
    assert io.closed
    assert_nil sim.status[:neighbor]
  end

  def test_stop_says_goodbye_and_closes
    neighbor
    assert_equal({ stopped: 'neighbor', address: ME }, @sim.act('stop', {}))
    hello = messages(io.sent).grep(Hello).last
    assert_equal 0, hello.to_hash[:options].find { _1[:type] == :holdtime }[:value]
    assert io.closed
    assert_nil @sim.status[:neighbor]
    assert_equal({ stopped: nil }, @sim.act('stop', {}))
  end

  # ---- faults

  def test_each_fault_is_the_catalogs_from_the_neighbor_to_the_receiver
    neighbor
    Fault.names.each do |name|
      answer = @sim.act('fault', { 'case' => name.to_s, 'to' => RP })
      dst = Fault.destination(name, receiver: RP)
      e = Fault.entry(name)
      assert_equal({ case: name, finding: e[:finding], action: e[:action], rfc: e[:rfc], sent: 1, to: dst },
                   answer.except(:escalate), name)
      a = io.sent.last
      assert_equal Fault.build(name, peer: ME, receiver: RP).encode(src: ME, dst: dst), a.message.encode, name
      if dst == Message::ALL_PIM_ROUTERS
        assert_equal ['e0', ME], [a.interface, a.src], name
      else
        assert_equal [dst, ME], [a.dst, a.src], name
      end
    end
    assert_equal Fault.names.to_h { [_1, 1] }, @sim.sent[:faults]
  end

  def test_a_fault_needs_a_case_a_receiver_and_a_neighbor
    assert_raise_message(/no neighbor/) { @sim.act('fault', { 'case' => 'bad_version', 'to' => RP }) }
    neighbor
    assert_raise_message(/case "nope": one of bad_checksum/) { @sim.act('fault', { 'case' => 'nope', 'to' => RP }) }
    assert_raise_message(/to is required/) { @sim.act('fault', { 'case' => 'bad_version' }) }
  end

  # ---- send

  def test_send_a_message_or_octets
    neighbor
    a = @sim.act('send', { 'message' => { 'type' => 'assert', 'group' => "#{G}/32", 'source' => S, 'preference' => 0,
                                          'metric' => 0 } })
    assert_equal [1, Message::ALL_PIM_ROUTERS, :assert], a.values_at(:sent, :to, :type)
    sent = io.sent.last
    assert_equal Assert.new(group: "#{G}/32", source: S, rpt: false, preference: 0, metric: 0).encode, sent.message.encode
    b = @sim.act('send', { 'octets' => a[:hex], 'to' => RP })
    assert_equal [RP, :assert], b.values_at(:to, :type)
    assert_equal [RP, sent.message.encode], [io.sent.last.dst, io.sent.last.message.encode]
    assert_equal 2, @sim.sent[:send]
  end

  def test_send_refuses_what_cannot_go
    neighbor
    assert_raise_message(/one of message or octets; got none/) { @sim.act('send', {}) }
    assert_raise_message(/one of message or octets; got message, octets/) { @sim.act('send', { 'message' => {}, 'octets' => '' }) }
    assert_raise_message(/"zz" is not hex/) { @sim.act('send', { 'octets' => 'zz' }) }
    assert_raise_message(/a Register Stop goes to an address: give to/) do
      @sim.act('send', { 'message' => { 'type' => 'register_stop', 'group' => "#{G}/32", 'source' => S } })
    end
    assert_raise(Sim::Refused) { @sim.act('send', { 'message' => { 'type' => 'nope' } }) }
  end

  # ---- joins

  def test_a_join_star_g_names_the_rp_and_is_kept_every_t_periodic
    neighbor
    a = @sim.act('join', { 'group' => G, 'upstream' => RP, 'keep' => true })
    assert_equal({ sent: 1, what: "Join(*,#{G}) RP #{RP} to #{RP}", kept: true }, a)
    jp = { type: :join_prune, upstream: RP, holdtime: 210,
           groups: [{ group: "#{G}/32", joins: [{ source: RP, wildcard: true, rpt: true }] }] }
    assert_equal jp, io.sent.last.message.to_hash
    @clock.set(159.9)
    assert_empty messages(@sim.tick).grep(JoinPrune)
    @clock.set(160)
    assert_equal [jp], messages(@sim.tick).grep(JoinPrune).map(&:to_hash)
    assert_equal ["Join(*,#{G}) RP #{RP} to #{RP}"], @sim.status.dig(:neighbor, :joins)
    assert_equal({ stopped: { joins: 1 } }, @sim.act('stop', { 'joins' => true }))
    @clock.set(220)
    assert_empty messages(@sim.tick).grep(JoinPrune)
  end

  def test_an_sg_join_an_sg_rpt_prune_and_a_holdtime
    neighbor
    @sim.act('join', { 'group' => G, 'source' => S, 'upstream' => RP })
    assert_equal [{ group: "#{G}/32", joins: [S] }], io.sent.last.message.to_hash[:groups]
    @sim.act('join', { 'group' => G, 'source' => S, 'rpt' => true, 'prune' => true, 'upstream' => RP, 'holdtime' => 0 })
    h = io.sent.last.message.to_hash
    assert_equal [0, [{ group: "#{G}/32", prunes: [{ source: S, rpt: true }] }]], [h[:holdtime], h[:groups]]
    assert_empty @sim.status.dig(:neighbor, :joins), 'once'
  end

  def test_a_join_refuses
    neighbor('static_rps' => [])
    assert_raise_message(/no RP for #{G}/) { @sim.act('join', { 'group' => G, 'upstream' => RP }) }
    assert_raise_message(/rpt needs source/) { @sim.act('join', { 'group' => G, 'rpt' => true, 'upstream' => RP }) }
    assert_raise_message(/upstream is required/) { @sim.act('join', { 'group' => G, 'source' => S }) }
  end

  # ---- registers

  def test_registers_count_every_interval_each_a_whole_packet
    neighbor
    assert_equal({ registers: 3, interval: 2.0, to: RP },
                 @sim.act('register', { 'source' => S, 'group' => G, 'rp' => RP, 'count' => 3, 'interval' => 2 }))
    first = io.sent.last
    assert_equal [RP, ME], [first.dst, first.src]
    packet = first.message.packet
    assert_equal [0x45, 17, S, G], [packet.getbyte(0), packet.getbyte(9), IPAddr.ntop(packet.byteslice(12, 4)),
                                     IPAddr.ntop(packet.byteslice(16, 4))]
    assert_equal 0, Codec.checksum(packet.byteslice(0, 20)), 'its header checksum right'
    assert_equal packet.bytesize, packet.unpack1('x2n')
    assert packet.end_with?('pim4r-sim 1')
    @clock.set(102)
    io.act(@sim.tick)
    @clock.set(104)
    io.act(@sim.tick)
    @clock.set(106)
    io.act(@sim.tick)
    regs = io.sent.grep(Tree::Unicast).map(&:message).grep(Register)
    assert_equal ['pim4r-sim 1', 'pim4r-sim 2', 'pim4r-sim 3'], regs.map { _1.packet.byteslice(28..) }
    assert_empty @sim.status.dig(:neighbor, :registers)
  end

  def test_null_registers_and_stop
    neighbor
    @sim.act('register', { 'source' => S, 'group' => G, 'rp' => RP, 'count' => 5, 'null' => true })
    r = io.sent.last.message
    assert r.null?
    assert_equal Register.dummy_header(source: S, group: G), r.packet
    assert_equal({ stopped: { registers: 1 } }, @sim.act('stop', { 'registers' => true }))
    @clock.set(110)
    assert_empty @sim.tick.grep(Tree::Unicast)
  end

  # ---- what comes in

  def test_what_comes_in_is_counted_and_a_register_stop_kept
    neighbor
    @sim.receive('e0', ip(RegisterStop.new(group: "#{G}/32", source: S), src: RP, dst: ME))
    @sim.receive('e0', ip(Hello.new(options: [{ type: :holdtime, value: 105 }]), src: RP, dst: '224.0.0.13'))
    @sim.receive('e0', "\x45".b + ("\x00".b * 19) + "\x99".b)
    r = @sim.received
    assert_equal({ register_stop: 1, hello: 1, unparsed: 1 }, r[:messages])
    assert_equal [{ from: RP, source: S, group: G }], r[:register_stops]
    assert_equal [%i[register_stop], %i[hello]], r[:last].first(2).map { [_1[:type]] }
    assert_equal [RP], @sim.status.dig(:neighbor, :neighbors).map { _1[:address] }, "the Core heard RP's Hello"
  end

  # ---- scripts and the BSR

  def test_a_script_from_the_start_or_later_and_stopped
    neighbor('behaviour' => 'silent', 'after' => 1)
    assert_equal :silent, @sim.status.dig(:neighbor, :behaviour)
    assert_raise(Sim::Busy) { @sim.act('behave', { 'name' => 'goodbye' }) }
    @clock.set(200)
    assert_empty messages(@sim.tick).grep(Hello), 'silent'
    assert_equal({ stopped: { script: :silent } }, @sim.act('stop', { 'script' => true }))
    @clock.set(@sim.next_due)
    assert_equal 1, messages(@sim.tick).grep(Hello).size, 'its Core says Hello again'
    a = @sim.act('behave', { 'name' => 'dr_grab', 'priority' => 99, 'after' => 0.5 })
    assert_equal [:dr_grab, 'RFC 7761 4.3.2'], a.values_at(:behaviour, :rfc)
    @clock.set(@clock.now + 0.5)
    hello = messages(@sim.tick).grep(Hello).last
    assert_equal 99, hello.to_hash[:options].find { _1[:type] == :dr_priority }[:value]
  end

  def test_a_script_refuses_what_it_lacks
    neighbor
    assert_raise_message(/behaviour "nope": one of silent/) { @sim.act('behave', { 'name' => 'nope' }) }
    assert_raise_message(/assert_win needs group/) { @sim.act('behave', { 'name' => 'assert_win' }) }
    assert_raise_message(/after: -1 is not a number of seconds/) { @sim.act('behave', { 'name' => 'silent', 'after' => -1 }) }
    assert_raise_message(/period: 0 is not a number of seconds/) { @sim.act('behave', { 'name' => 'silent', 'period' => 0 }) }
  end

  # A script from the very start: the neighbor's first Hello is the
  # script's to drop.
  def test_a_script_may_act_at_once
    neighbor('behaviour' => 'silent', 'after' => 0)
    assert_empty messages(io.sent).grep(Hello)
    @clock.set(200)
    assert_empty messages(@sim.tick).grep(Hello)
  end

  def test_bsr_starts_the_neighbor_again_as_a_candidate_its_joins_kept
    neighbor('dr_priority' => 5)
    @sim.act('join', { 'group' => G, 'upstream' => RP, 'keep' => true })
    first = io
    @sim.act('bsr', { 'candidate_bsr' => { 'address' => ME, 'priority' => 9 },
                      'candidate_rp' => { 'address' => ME, 'groups' => ['239.0.0.0/8'] } })
    assert first.closed
    assert_equal 0, messages(first.sent).grep(Hello).last.to_hash[:options].find { _1[:type] == :holdtime }[:value]
    assert_not_same first, io
    c = @sim.core.bsr_view
    assert_equal [ME, 9, ME, ['239.0.0.0/8']],
                 [c[:candidate_bsr][:address], c[:candidate_bsr][:priority], c[:candidate_rp][:address], c[:candidate_rp][:groups]]
    assert_equal 5, @sim.core.config.interfaces['e0'].dr_priority, 'the rest of its file kept'
    assert_equal 1, @sim.status.dig(:neighbor, :joins).size
    @sim.act('bsr', {})
    assert_nil @sim.core.bsr_view[:candidate_bsr], 'neither'
  end

  # ---- reads

  def test_the_catalog_and_events
    c = @sim.catalog
    assert_equal Fault.names, c[:faults].map { _1[:name] }
    assert_equal Behaviour::SCRIPTS.keys, c[:behaviours].map { _1[:name] }
    assert_equal %i[group upstream], c[:behaviours].find { _1[:name] == :no_override }[:needs]
    assert_equal Sim::Injector::ACTIONS, c[:actions]
    neighbor
    @sim.act('fault', { 'case' => 'bad_version', 'to' => RP })
    ev = @sim.events_since({ 'since' => '1' })
    assert_equal [2, ['fault bad_version to 224.0.0.13']], [ev[:seq], ev[:events].map { _1[:message] }]
    assert_raise(Sim::Refused) { @sim.events_since({ 'since' => 'x' }) }
  end
end

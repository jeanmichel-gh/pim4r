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

require 'ipaddr'
require 'set'
require 'pim/join_prune'
require 'pim/neighbors'
require 'pim/rp_set'
require 'pim/ssm'
require 'pim/validation'
require 'pim/tree/downstream'

module PIM
  # The Tree Information Base of RFC 7761 4.1: per (*,G), (S,G) and
  # (S,G,rpt), the state of each interface, and the macros of 4.1.5
  # that read it.
  #
  # Step 3b holds the downstream machines (4.5.1 to 4.5.3) and the
  # macros. The upstream machines (4.5.4 to 4.5.7), the Register
  # machine (4.4) and the Assert machines (4.6) come in 3c to 3e; until
  # 3e no assert is lost or won here, and the assert macros say so.
  #
  # Like Neighbors, it has no socket, thread or clock of its own. It is
  # told the time with each call, and answers with actions. The owner
  # calls tick at next_due.
  #
  #   tree = Tree.new(rp_set: rps, ssm: Ssm.new)
  #   tree.add_interface(neighbors)            # a PIM::Neighbors
  #   tree.receive_join_prune(jp, interface: 'eth0', src: '10.0.0.2', now: now)
  #   tree.immediate_olist_star('239.1.1.1')   # => ["eth0"]
  #
  # The macros keep the RFC's names, with the tree type in the name
  # where Ruby cannot spell it:
  #
  #   RFC 7761               here
  #   joins(*,G)             joins_star(g)
  #   joins(S,G)             joins(s, g)
  #   prunes(S,G,rpt)        prunes_rpt(s, g)
  #   pim_include(*,G)       pim_include_star(g)
  #   pim_include(S,G)       pim_include(s, g)
  #   pim_exclude(S,G)       pim_exclude(s, g)
  #   lost_assert(*,G[,I])   lost_assert_star(g[, i])
  #   lost_assert(S,G[,I])   lost_assert(s, g[, i])
  #   lost_assert(S,G,rpt[,I]) lost_assert_rpt(s, g[, i])
  #   immediate_olist(*,G)   immediate_olist_star(g)
  #   immediate_olist(S,G)   immediate_olist(s, g)
  #   inherited_olist(S,G,rpt) inherited_olist_rpt(s, g)
  #   inherited_olist(S,G)   inherited_olist(s, g)
  #
  # A set of interfaces is an Array of their names, sorted.
  class Tree
    # A Join/Prune message to send on interface, from src, to
    # ALL-PIM-ROUTERS: today a PruneEcho (4.5.1, 4.5.2).
    Send = Data.define(:message, :interface, :src) do
      def to_s = "send #{message} on #{interface} from #{src}"
    end

    # A downstream machine changed state: kind is :star_g, :sg or
    # :sg_rpt; source is nil for (*,G).
    DownstreamChange = Data.define(:interface, :kind, :source, :group, :from, :to) do
      def to_s = "#{Tree.entry(kind, source, group)} on #{interface}: #{from} -> #{to}"
    end

    # What PIM::Validation found in a message received, for the owner
    # to count and log. discarded is true when nothing in the message
    # was acted on.
    Findings = Data.define(:interface, :src, :findings, :discarded) do
      def to_s = "#{findings.map(&:name).join(', ')} from #{src} on #{interface}#{' (discarded)' if discarded}"
    end

    # One interface: its Neighbors, which knows its address, its DR
    # and its LAN delays; point_to_point, to accept an Upstream
    # Neighbor Address of all zeros (4.5.1).
    Interface = Data.define(:neighbors, :point_to_point) do
      def name = neighbors.interface
      def address = neighbors.address
    end

    attr_reader :rp_set, :ssm, :policy

    # rp_set  RP(G), a PIM::RpSet
    # ssm     the SSM range, a PIM::Ssm (4.8)
    # policy  the receive policy for PIM::Validation's findings
    def initialize(rp_set: RpSet.new, ssm: Ssm.new, policy: :rfc)
      raise ArgumentError, "unknown policy #{policy.inspect}" unless Validation::POLICIES.include?(policy)

      @rp_set = rp_set
      @ssm = ssm
      @policy = policy
      @interfaces = {}
      @star = Hash.new { |h, k| h[k] = {} }  # g => { interface => Downstream }
      @sg = Hash.new { |h, k| h[k] = {} }    # [s, g] => { interface => Downstream }
      @rpt = Hash.new { |h, k| h[k] = {} }   # [s, g] => { interface => DownstreamRpt }
      @echoes = {}                           # machine => [group, entry, holdtime]
      @include_star = Set.new                # [g, i]
      @include_sg = Set.new                  # [s, g, i]
      @exclude = Set.new                     # [s, g, i]
    end

    # "(*,239.1.1.1)", "(10.0.0.1,239.1.1.1)", "(10.0.0.1,239.1.1.1,rpt)".
    def self.entry(kind, source, group)
      { star_g: "(*,#{group})", sg: "(#{source},#{group})", sg_rpt: "(#{source},#{group},rpt)" }.fetch(kind)
    end

    # An address in its one written form.
    def self.addr(address)
      IPAddr.new(address.to_s).to_s
    end

    def add_interface(neighbors, point_to_point: false)
      @interfaces[neighbors.interface] = Interface.new(neighbors, point_to_point)
      self
    end

    # Forgets an interface and its downstream state.
    def remove_interface(name)
      @interfaces.delete(name)
      [@star, @sg, @rpt].each { |table| table.each_value { _1.delete(name) } }
      [@include_star, @include_sg, @exclude].each { |set| set.delete_if { _1.last == name } }
      tidy
      self
    end

    def interfaces
      @interfaces.keys.sort
    end

    # ---- Local membership (4.1.5's three predicates). Static joins
    # answer them now, IGMP later (docs/design/igmp.md).

    # Local members on interface want G, from every source (source nil)
    # or from source alone.
    def local_include(interface, group, source = nil)
      g = Tree.addr(group)
      source ? @include_sg << [Tree.addr(source), g, interface] : @include_star << [g, interface]
      self
    end

    # Local members on interface want G but not from source.
    def local_exclude(interface, group, source)
      @exclude << [Tree.addr(source), Tree.addr(group), interface]
      self
    end

    # Forgets what local_include and local_exclude said: for source, or
    # for the whole group when source is nil.
    def local_clear(interface, group, source = nil)
      g = Tree.addr(group)
      if source
        s = Tree.addr(source)
        @include_sg.delete([s, g, interface])
        @exclude.delete([s, g, interface])
      else
        @include_star.delete([g, interface])
        @include_sg.delete_if { _1[1] == g && _1[2] == interface }
        @exclude.delete_if { _1[1] == g && _1[2] == interface }
      end
      self
    end

    def local_receiver_include_star(group, interface)
      @include_star.include?([Tree.addr(group), interface])
    end

    def local_receiver_include(source, group, interface)
      @include_sg.include?([Tree.addr(source), Tree.addr(group), interface])
    end

    # "true if local_receiver_include(*,G,I) is true but none of the
    # local members desire to receive traffic from S" (4.1.5).
    def local_receiver_exclude(source, group, interface)
      local_receiver_include_star(group, interface) &&
        @exclude.include?([Tree.addr(source), Tree.addr(group), interface])
    end

    # ---- Receiving a Join/Prune (4.5).

    # A Join/Prune received on interface from src. It is checked by
    # PIM::Validation first, with this router's neighbors, address,
    # RP(G) and SSM range, under the policy: a message from a router
    # with no Hello state is dropped (4.5), a Join(*,G) naming another
    # RP (4.5.1) and an SSM group's (*,G) and (S,G,rpt) entries (4.8.1)
    # are left out. A message whose Upstream Neighbor Address is not
    # this router's primary address on the interface moves no
    # downstream machine (4.5.1); it is for the upstream ones, in 3c.
    def receive_join_prune(message, interface:, src:, now:, dst: nil)
      iface = @interfaces.fetch(interface) { raise ArgumentError, "no interface #{interface}" }
      findings = Validation.check(message, src: src, dst: dst, neighbor: iface.neighbors.neighbor?(src),
                                           own: [iface.address], rp: @rp_set, ssm: @ssm.to_a)
      discard = Validation.discard?(findings, @policy)
      actions = findings.empty? ? [] : [Findings.new(interface, src, findings, discard)]
      return actions if discard || !to_me?(message.upstream, iface)

      before = states(interface)
      ignored = findings.select { Validation.action(_1, @policy) == :ignore_entry }.map(&:entry).to_set
      message.groups.each_with_index { group_set(_1, "group #{_2}", ignored, message.holdtime, iface, now) }
      @rpt.each_value { _1[interface]&.end_of_message(now) }
      actions.concat(changes(interface, before))
      actions.concat(tick(now))
    end

    # ---- Timers.

    # The clock time of the first timer due, or nil.
    def next_due
      machines.filter_map { _1.last.due&.first }.min
    end

    # Fires every timer due at now, in time order, and answers what to
    # send and what changed.
    def tick(now)
      actions = []
      loop do
        key, machine = machines.select { _1.last.due && _1.last.due.first <= now }
                               .min_by { _1.last.due.first }
        break unless machine

        interface = key.last
        before = machine.state
        fired = machine.due
        did = machine.public_send(fired.last, now)
        raise "#{Tree.entry(*key.first(3))} on #{interface}: #{fired.last} left its timer due" if machine.due == fired

        actions << change(key, before, machine.state) if machine.state != before
        actions << echo(machine, interface) if did.include?(:prune_echo)
      end
      tidy
      actions.compact
    end

    # ---- DownstreamJPState (4.1.5) and the macros.

    # Every downstream machine held, as hashes: kind (:star_g, :sg,
    # :sg_rpt), source (nil for (*,G)), group, interface, state, and
    # its timers' clock times, expiry and prune_pending (nil when not
    # running). A machine back in NoInfo is forgotten at the next tick.
    def downstream
      machines.map do |(kind, source, group, interface), m|
        { kind: kind, source: source, group: group, interface: interface, state: m.state,
          expiry: m.expiry_at, prune_pending: m.prune_pending_at }
      end
    end

    def downstream_jp_state_star(group, interface)
      @star.fetch(Tree.addr(group), {})[interface]&.state || Downstream::NO_INFO
    end

    def downstream_jp_state(source, group, interface)
      @sg.fetch(key(source, group), {})[interface]&.state || Downstream::NO_INFO
    end

    def downstream_jp_state_rpt(source, group, interface)
      @rpt.fetch(key(source, group), {})[interface]&.state || DownstreamRpt::NO_INFO
    end

    def joins_star(group)
      return [] if ssm?(group)

      picked(@star.fetch(Tree.addr(group), {})) { [Downstream::JOIN, Downstream::PRUNE_PENDING].include?(_1) }
    end

    def joins(source, group)
      picked(@sg.fetch(key(source, group), {})) { [Downstream::JOIN, Downstream::PRUNE_PENDING].include?(_1) }
    end

    def prunes_rpt(source, group)
      return [] if ssm?(group)

      picked(@rpt.fetch(key(source, group), {})) { [DownstreamRpt::PRUNE, DownstreamRpt::PRUNE_TMP].include?(_1) }
    end

    def i_am_dr(interface)
      @interfaces.fetch(interface).neighbors.i_am_dr?
    end

    # The assert state (4.6.5) is 3e's. Until then no assert is lost
    # here, and there is no winner.
    def lost_assert_star(group, interface = nil)
      interface ? false : []
    end

    def lost_assert(_source, _group, interface = nil)
      interface ? false : []
    end

    def lost_assert_rpt(_source, _group, interface = nil)
      interface ? false : []
    end

    def assert_winner_star(_group, _interface)
      nil
    end

    def assert_winner(_source, _group, _interface)
      nil
    end

    def pim_include_star(group)
      return [] if ssm?(group)

      interfaces.select do |i|
        ((i_am_dr(i) && !lost_assert_star(group, i)) || me?(assert_winner_star(group, i), i)) &&
          local_receiver_include_star(group, i)
      end
    end

    def pim_include(source, group)
      interfaces.select do |i|
        ((i_am_dr(i) && !lost_assert(source, group, i)) || me?(assert_winner(source, group, i), i)) &&
          local_receiver_include(source, group, i)
      end
    end

    def pim_exclude(source, group)
      return [] if ssm?(group)

      interfaces.select do |i|
        ((i_am_dr(i) && !lost_assert_star(group, i)) || me?(assert_winner_star(group, i), i)) &&
          local_receiver_exclude(source, group, i)
      end
    end

    # joins(*,G) (+) pim_include(*,G) (-) lost_assert(*,G)
    def immediate_olist_star(group)
      ((joins_star(group) | pim_include_star(group)) - lost_assert_star(group)).sort
    end

    # joins(S,G) (+) pim_include(S,G) (-) lost_assert(S,G)
    def immediate_olist(source, group)
      ((joins(source, group) | pim_include(source, group)) - lost_assert(source, group)).sort
    end

    #     ( joins(*,G) (-) prunes(S,G,rpt) )
    # (+) ( pim_include(*,G) (-) pim_exclude(S,G) )
    # (-) ( lost_assert(*,G) (+) lost_assert(S,G,rpt) )
    def inherited_olist_rpt(source, group)
      return [] if ssm?(group)

      (((joins_star(group) - prunes_rpt(source, group)) |
        (pim_include_star(group) - pim_exclude(source, group))) -
        (lost_assert_star(group) | lost_assert_rpt(source, group))).sort
    end

    # inherited_olist(S,G,rpt) (+) joins(S,G) (+) pim_include(S,G)
    # (-) lost_assert(S,G)
    def inherited_olist(source, group)
      ((inherited_olist_rpt(source, group) | joins(source, group) | pim_include(source, group)) -
        lost_assert(source, group)).sort
    end

    private

    def key(source, group)
      [Tree.addr(source), Tree.addr(group)]
    end

    def ssm?(group)
      @ssm.include?(group.to_s)
    end

    def me?(winner, interface)
      winner && Tree.addr(winner) == Tree.addr(@interfaces.fetch(interface).address)
    end

    def picked(by_interface)
      by_interface.select { |_i, m| yield m.state }.keys.sort
    end

    # "set to the router's primary IP address on I"; all zeros as well
    # on a point-to-point link, as 4.5.1 recommends.
    def to_me?(upstream, iface)
      return false unless upstream.readable?

      up = IPAddr.new(upstream.address)
      up == IPAddr.new(iface.address) || (iface.point_to_point && up.to_i.zero?)
    end

    # One group set, top to bottom, as 4.5.3 reads it: its Joins, then
    # its Prunes. So a Join(*,G) moves each (S,G,rpt) in Prune or
    # Prune-Pending to its Tmp state before the set's Prune(S,G,rpt)
    # entries are read.
    def group_set(set, at, ignored, holdtime, iface, now)
      return if ignored.include?(at)

      g = set.group
      return unless g.readable? && g.single?

      group = Tree.addr(g.address)
      entries = set.joins.each_with_index.map { [:join, _1, "#{at} join #{_2}"] } +
                set.prunes.each_with_index.map { [:prune, _1, "#{at} prune #{_2}"] }
      entries = entries.reject { ignored.include?(_1.last) || !_1[1].readable? }
      entries.each { |how, s, _| entry(how, s, g, group, holdtime, iface, now) }
    end

    def entry(how, source, group_address, group, holdtime, iface, now)
      i = iface.name
      s = Tree.addr(source.address)
      case [how, source.kind]
      when %i[join star_g]
        @star[group][i] ||= Downstream.new
        @star[group][i].receive_join(now, holdtime)
        @rpt.each { |(_, g), by| by[i]&.receive_join_star_g(now) if g == group }
      when %i[prune star_g]
        m = @star[group][i] or return
        m.receive_prune(now, override: override(iface), echo: multi?(iface))
        @echoes[m] = [group_address, source, holdtime] if m.state == Downstream::PRUNE_PENDING
      when %i[join sg]
        (@sg[[s, group]][i] ||= Downstream.new).receive_join(now, holdtime)
      when %i[prune sg]
        m = @sg[[s, group]][i] or return
        m.receive_prune(now, override: override(iface), echo: multi?(iface))
        @echoes[m] = [group_address, source, holdtime] if m.state == Downstream::PRUNE_PENDING
      when %i[join sg_rpt]
        @rpt[[s, group]][i]&.receive_join_rpt(now)
      when %i[prune sg_rpt]
        (@rpt[[s, group]][i] ||= DownstreamRpt.new).receive_prune_rpt(now, holdtime, override: override(iface))
      end
    end

    # J/P_Override_Interval(I) = Effective_Propagation_Delay(I) +
    # Effective_Override_Interval(I) (4.11), when the interface has more
    # than one neighbor; otherwise 0, "causing it to expire immediately"
    # (4.5.1).
    def override(iface)
      return 0 unless multi?(iface)

      n = iface.neighbors
      n.effective_propagation_delay + n.effective_override_interval
    end

    def multi?(iface)
      iface.neighbors.neighbors.size > 1
    end

    # A PruneEcho: "simply a Prune(*,G) message sent by the upstream
    # router on a LAN with its own address in the Upstream Neighbor
    # Address field" (4.5.1). It repeats the Prune's entry and Holdtime,
    # which the RFC leaves open.
    def echo(machine, interface)
      group, source, holdtime = @echoes.delete(machine) || return
      address = @interfaces.fetch(interface).address
      set = JoinPrune::GroupSet.new(group: group, prunes: [source])
      Send.new(JoinPrune.new(upstream: address, holdtime: holdtime, groups: [set]), interface, address)
    end

    # [[kind, source, group, interface], machine] for every machine.
    def machines
      list = []
      @star.each { |g, by| by.each { |i, m| list << [[:star_g, nil, g, i], m] } }
      @sg.each { |(s, g), by| by.each { |i, m| list << [[:sg, s, g, i], m] } }
      @rpt.each { |(s, g), by| by.each { |i, m| list << [[:sg_rpt, s, g, i], m] } }
      list
    end

    def states(interface)
      machines.select { _1.first.last == interface }.to_h { [_1.first, _1.last.state] }
    end

    def changes(interface, before)
      after = states(interface)
      (before.keys | after.keys).filter_map do |k|
        from = before[k] || :no_info
        to = after[k] || :no_info
        change(k, from, to) if from != to
      end
    end

    def change(key, from, to)
      kind, source, group, interface = key
      DownstreamChange.new(interface, kind, source, group, from, to)
    end

    # Drops machines back in NoInfo, which hold nothing.
    def tidy
      [@star, @sg, @rpt].each do |table|
        table.each_value { |by| by.delete_if { |_i, m| m.no_info? } }
        table.delete_if { |_k, by| by.empty? }
      end
      @echoes.delete_if { |m, _| m.no_info? }
    end
  end
end

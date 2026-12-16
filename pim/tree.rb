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
require 'pim/mrib'
require 'pim/neighbors'
require 'pim/register'
require 'pim/register_stop'
require 'pim/rp_set'
require 'pim/ssm'
require 'pim/validation'
require 'pim/tree/downstream'
require 'pim/tree/upstream'
require 'pim/tree/register'
require 'pim/tree/assert'

module PIM
  # The Tree Information Base of RFC 7761 4.1: per (*,G), (S,G) and
  # (S,G,rpt), the state of each interface, and the macros of 4.1.5
  # that read it.
  #
  # It holds the downstream machines (4.5.1 to 4.5.3), the upstream
  # ones (4.5.4 to 4.5.7), the Register machine at a DR (4.4.1), what
  # an RP does with a Register (4.4.2), the (S,G) and (*,G) Assert
  # machines of each interface (4.6), the Keepalive Timers and the
  # macros. It runs 4.2's data rules: the Keepalive Timer,
  # Update_SPTbit, the RPF check with CheckSwitchToSpt, the Asserts a
  # packet on a wrong interface starts, and the olist it is forwarded
  # on.
  #
  # Like Neighbors, it has no socket, thread or clock of its own. It is
  # told the time with each call, and answers with actions. The owner
  # calls tick at next_due, refresh after it changed local membership,
  # the MRIB or the RP set, and neighbors_changed with what an
  # interface's Neighbors answered.
  #
  #   tree = Tree.new(rp_set: rps, mrib: mrib, random: Random.new)
  #   tree.add_interface(neighbors)            # a PIM::Neighbors
  #   tree.receive_join_prune(jp, interface: 'eth0', src: '10.0.0.2', now: now)
  #   tree.immediate_olist_star('239.1.1.1')   # => ["eth0"]
  #   tree.local_include('eth1', '239.1.1.1')
  #   tree.refresh(now)                        # => [UpstreamChange, Send(Join(*,G))]
  #
  # The register tunnel, the Register-Tunnel interface of 4.4.1, is
  # REGISTER_VIF in the (S,G) olists, the name of Linux's register VIF.
  #
  # Upstream messages leave one call as few Join/Prunes as they can:
  # one for each RPF' neighbor, with a group set for each group. Their
  # size is not checked against the interface's MTU: pim4rd's, in step 4.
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
  #   RPF'(*,G)              rpf_prime_star(g)
  #   RPF'(S,G)              rpf_prime(s, g)
  #   RPF'(S,G,rpt)          rpf_prime_rpt(s, g)
  #   JoinDesired(*,G)       join_desired_star(g)
  #   JoinDesired(S,G)       join_desired(s, g)
  #   RPTJoinDesired(G)      rpt_join_desired(g)
  #   PruneDesired(S,G,rpt)  prune_desired_rpt(s, g)
  #
  # An RPF' is a Tree::Rpf, an interface and a neighbor's primary
  # address, or nil (NULL).
  #
  # A set of interfaces is an Array of their names, sorted.
  class Tree
    # t_periodic, the Join/Prune period (4.11).
    T_PERIODIC = 60
    # Keepalive_Period, Register_Suppression_Time and Register_Probe_Time
    # (4.11).
    KEEPALIVE_PERIOD = 210
    REGISTER_SUPPRESSION_TIME = 60
    REGISTER_PROBE_TIME = 5
    # The register tunnel in an olist (4.4.1).
    REGISTER_VIF = 'pimreg'
    # Assert_Time and Assert_Override_Interval (4.11).
    ASSERT_TIME = 180
    ASSERT_OVERRIDE_INTERVAL = 3
    # SwitchToSptDesired(S,G) (4.2.1): on the first packet, or never,
    # the "infinite threshold".
    SPT_SWITCH = %i[first_packet never].freeze

    # A Join/Prune message to send on interface, from src, to
    # ALL-PIM-ROUTERS: upstream Joins and Prunes, and PruneEchoes.
    Send = Data.define(:message, :interface, :src) do
      def to_s = "send #{message} on #{interface} from #{src}"
    end

    # RPF': the neighbor, by its primary address, on interface.
    Rpf = Data.define(:interface, :address) do
      def to_s = "#{address} on #{interface}"
    end

    # A Register or Register-Stop to send to dst, unicast, from src
    # (4.4).
    Unicast = Data.define(:message, :dst, :src) do
      def to_s = "send #{message} to #{dst} from #{src}"
    end

    # A data packet from source to group that arrived on iif, to
    # forward on olist (4.2): inherited_olist(S,G) on (S,G) state,
    # inherited_olist(S,G,rpt) on (*,G) state, without iif. The
    # register tunnel, REGISTER_VIF, in olist is encapsulate's.
    Forward = Data.define(:source, :group, :iif, :olist) do
      def to_s = "forward (#{source},#{group}) from #{iif} on [#{olist.join(', ')}]"
    end

    # The RP forwards a Register's inner packet from source to group on
    # olist, inherited_olist(S,G,rpt) (4.4.2).
    Decapsulate = Data.define(:source, :group, :olist) do
      def to_s = "decapsulate (#{source},#{group}) on [#{olist.join(', ')}]"
    end

    # The Register machine of (source, group) changed state.
    RegisterChange = Data.define(:source, :group, :from, :to) do
      def to_s = "(#{source},#{group}) register: #{from} -> #{to}"
    end

    # An Assert machine of interface changed state: kind is :star_g or
    # :sg (4.6.1, 4.6.2).
    AssertChange = Data.define(:kind, :source, :group, :interface, :from, :to) do
      def to_s = "#{Tree.entry(kind, source, group)} assert on #{interface}: #{from} -> #{to}"
    end

    # This router's metric for an (S,G) or (*,G) Assert on interface is
    # unavailable: its MRIB route to address, S or RP(G), has no
    # preference or no metric (routescope docs/design/pim-sm.md, "An
    # unavailable field"). what is
    # - :data, a packet on that outgoing interface, which this router
    #   would have asserted on and forwards there still: a duplicate on
    #   that LAN, for the owner to count;
    # - :withheld, an Assert or AssertCancel the machine would have sent;
    # - :yielded, a neighbor's valid Assert taken as the winner's.
    MribUnavailable = Data.define(:kind, :source, :group, :interface, :address, :what) do
      def to_s = "#{Tree.entry(kind, source, group)} on #{interface}: no preference or metric for #{address}, #{what}"
    end

    # An upstream machine changed state: kind is :star_g, :sg or
    # :sg_rpt; source is nil for (*,G).
    UpstreamChange = Data.define(:kind, :source, :group, :from, :to) do
      def to_s = "#{Tree.entry(kind, source, group)} upstream: #{from} -> #{to}"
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

    attr_reader :rp_set, :ssm, :policy, :mrib, :period, :holdtime, :keepalive_period,
                :register_suppression_time, :register_probe_time, :spt_switch, :assert_time,
                :assert_override_interval

    # rp_set     RP(G), a PIM::RpSet
    # ssm        the SSM range, a PIM::Ssm (4.8)
    # policy     the receive policy for PIM::Validation's findings
    # mrib       the unicast routes RPF follows, a PIM::Mrib or anything
    #            with its lookup
    # random     a Random, for t_override and t_suppressed (4.11)
    # period     t_periodic, seconds; the Holdtime sent is 3.5 times it
    # addresses  this router's addresses that are on no PIM interface,
    #            a loopback's, which RP(G) may name
    # keepalive_period, register_suppression_time, register_probe_time
    #            seconds (4.11); the probe time under half the
    #            suppression time, as 4.11 requires
    # spt_switch :first_packet or :never, SwitchToSptDesired (4.2.1)
    # assert_time, assert_override_interval
    #            seconds (4.11), the second the shorter
    def initialize(rp_set: RpSet.new, ssm: Ssm.new, policy: :rfc, mrib: Mrib.new, random: Random.new,
                   period: T_PERIODIC, addresses: [], keepalive_period: KEEPALIVE_PERIOD,
                   register_suppression_time: REGISTER_SUPPRESSION_TIME, register_probe_time: REGISTER_PROBE_TIME,
                   spt_switch: :first_packet, assert_time: ASSERT_TIME,
                   assert_override_interval: ASSERT_OVERRIDE_INTERVAL)
      raise ArgumentError, "unknown policy #{policy.inspect}" unless Validation::POLICIES.include?(policy)
      unless assert_override_interval < assert_time
        raise ArgumentError, 'assert_override_interval must be under assert_time (4.11)'
      end
      check_spt_switch(spt_switch)
      unless register_probe_time < register_suppression_time / 2.0
        raise ArgumentError, 'register_probe_time must be under half the register_suppression_time (4.11)'
      end

      @rp_set = rp_set
      @ssm = ssm
      @policy = policy
      @mrib = mrib
      @random = random
      @period = period
      @holdtime = [(3.5 * period).round, Downstream::FOREVER - 1].min
      @addresses = addresses.map { Tree.addr(_1) }
      @keepalive_period = keepalive_period
      @register_suppression_time = register_suppression_time
      @register_probe_time = register_probe_time
      @spt_switch = spt_switch
      @assert_time = assert_time
      @assert_override_interval = assert_override_interval
      @assert_sg = {}                        # [s, g] => { interface => AssertMachine }
      @assert_star = {}                      # g => { interface => AssertMachine }
      @pending = []                          # what an event did, for the next tick
      @interfaces = {}
      @kat = {}                              # [s, g] => Keepalive
      @reg = {}                              # [s, g] => RegisterMachine
      @seen = Set.new                        # [s, g] with a packet received
      @up_star = {}                          # g => Upstream
      @up_sg = {}                            # [s, g] => Upstream
      @up_rpt = {}                           # [s, g] => UpstreamRpt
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

    # An address in its one written form, "10.0.0.1" for any way it came.
    # Each form is kept, up to FORMS of them, since the macros ask
    # for the same few addresses on every packet and timer; a full table
    # starts again, so a stream of new addresses cannot grow it.
    FORMS = 4096
    @forms = {}

    def self.addr(address)
      text = address.to_s
      @forms[text] ||= begin
        @forms.clear if @forms.size >= FORMS
        IPAddr.new(text).to_s.freeze
      end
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

    # ---- Events from outside: membership, the MRIB, neighbors.

    # Runs the upstream machines on what changed since the last call
    # (local membership, the MRIB, the RP set), then fires the timers
    # due. Answers what to send and what changed.
    def refresh(now)
      tick(now)
    end

    # What interface's PIM::Neighbors answered (NeighborUp, NeighborDown,
    # NeighborRestart, ...). A new GenID from RPF' brings the Join
    # forward to t_override (4.5.4, 4.5.5); a neighbor that came or went
    # may move RPF'. An assert winner gone or restarted ends the Loser
    # state it won (4.6.1, 4.6.2).
    def neighbors_changed(interface, actions, now:)
      iface = @interfaces.fetch(interface) { raise ArgumentError, "no interface #{interface}" }
      gone = (actions.grep(Neighbors::NeighborRestart) + actions.grep(Neighbors::NeighborDown)).map { Tree.addr(_1.address) }
      assert_machines.each do |(kind, s, g, i), m|
        lose(kind, s, g, i, m, now) if i == interface && gone.include?(m.winner)
      end
      actions.grep(Neighbors::NeighborRestart).each do |r|
        to = Rpf.new(interface, Tree.addr(r.address))
        [@up_star, @up_sg].each do |table|
          table.each_value { |m| m.genid_changes(now, t_override(iface)) if m.joined? && m.rpf == to }
        end
      end
      tick(now)
    end

    # ---- Data and Registers (4.2, 4.4).

    # A data packet from source to group arrived on interface, as 4.2
    # reads it: the Keepalive Timer restarted for a directly connected
    # source on its RPF interface, and on the RPF interface when (S,G)
    # is joined upstream and inherited_olist(S,G) is not NULL; then
    # Update_SPTbit (4.2.2); then the RPF check: on RPF_interface(S)
    # with the SPT bit, forwarded on inherited_olist(S,G); on
    # RPF_interface(RP(G)) without it, on inherited_olist(S,G,rpt), and
    # CheckSwitchToSpt (4.2.1); on any other interface of the olist,
    # the Assert machine's data event (4.6.1, 4.6.2). The packet also
    # counts for SwitchToSptDesired. Answers a Forward unless its olist,
    # without the interface, is empty.
    def receive_data(source:, group:, interface:, now:)
      s, g = key(source, group)
      @seen << [s, g]
      rpf = rpf_interface(s)
      kat(s, g, now, @keepalive_period) if directly_connected(s) && interface == rpf
      if interface == rpf && @up_sg[[s, g]]&.joined? && !inherited_olist(s, g).empty?
        kat(s, g, now, @keepalive_period)
      end
      @pending.concat(settle(now))
      update_spt_bit(s, g, interface)
      spt = spt_bit(s, g)
      olist = if !rpf.nil? && interface == rpf && spt
                inherited_olist(s, g)
              elsif interface == rpf_interface_rp(g) && !spt
                check_switch_to_spt(s, g, now)
                inherited_olist_rpt(s, g)
              else
                data_assert(s, g, interface, now) if @interfaces.key?(interface)
                []
              end
      olist -= [interface]
      forward = olist.empty? ? [] : [Forward.new(s, g, interface, olist)]
      forward + tick(now)
    end

    # What the kernel's forwarding entry for (source, group) holds now,
    # with no packet: [iif, olist], or nil for no entry. It is
    # receive_data's choice made ahead of a packet (4.2): on the SPT,
    # RPF_interface(S) and inherited_olist(S,G); before it,
    # RPF_interface(RP(G)) and inherited_olist(S,G,rpt); olist without
    # iif. At the RP before the SPT bit, where RPF_interface(RP(G)) is
    # none, the register tunnel with an empty olist: the kernel's own
    # decapsulated packets come in there and go nowhere, since the RP
    # forwards a Register's packet itself (4.4.2, docs/kernel.md), and a
    # native packet still arrives on a wrong VIF. nil when the interface
    # is none otherwise: no route (the design's "No route").
    def forwarding(source, group)
      s, g = key(source, group)
      iif, olist = if spt_bit(s, g)
                     [rpf_interface(s), inherited_olist(s, g)]
                   else
                     [rpf_interface_rp(g), inherited_olist_rpt(s, g)]
                   end
      return [iif, olist - [iif]] if iif
      return [REGISTER_VIF, []] if !spt_bit(s, g) && i_am_rp(g)

      nil
    end

    # The Register that carries packet, an IP packet from S to G, while
    # the register tunnel is in the (S,G) olist (4.4.1): to RP(G), from
    # this DR's address on RPF_interface(S). nil otherwise. The caller
    # has decremented the TTL (4.4.1).
    def encapsulate(packet)
      register = Register.new(packet: packet)
      s = register.inner_source
      g = register.inner_group
      return nil unless s && g && @reg[key(s, g)]&.state == RegisterMachine::JOIN

      rp = @rp_set.rp(g) or return nil
      Unicast.new(register, Tree.addr(rp), register_source(Tree.addr(s)))
    end

    # A Register-Stop from src. One for (S,G) moves that Register
    # machine; one with a source of all zeros moves every machine of G
    # not in NoInfo, as a Register-Stop(S,G) each (4.4.1).
    def receive_register_stop(message, src:, now:, dst: nil)
      findings = Validation.check(message, src: src, dst: dst)
      discard = Validation.discard?(findings, @policy)
      actions = findings.empty? ? [] : [Findings.new(nil, src, findings, discard)]
      return actions if discard || !message.group.readable? || !message.group.single? || !message.source.readable?

      group = Tree.addr(message.group.address)
      source = Tree.addr(message.source.address)
      targets = @reg.select do |(s, g), m|
        g == group && (IPAddr.new(source).to_i.zero? ? !m.no_info? : s == source)
      end
      targets.each do |(s, g), m|
        before = m.state
        m.register_stop_received(now, t_stop)
        actions << RegisterChange.new(s, g, before, m.state) if m.state != before
      end
      actions.concat(tick(now))
    end

    # A Register from src to dst, at the RP (4.4.2). Checked by
    # PIM::Validation with this router's addresses, RP(G) and the SSM
    # range: one not for this router is dropped and logged nowhere; one
    # for a group this router is not the RP of, or an SSM group, is
    # answered with a Register-Stop and forwards nothing. Then 4.4.2's
    # pseudocode, with erratum 5342: a Register-Stop when the SPT bit is
    # set, or the switch is desired and nobody wants S on (S,G) state;
    # the Keepalive Timer when either holds; the inner packet forwarded
    # on inherited_olist(S,G,rpt) until the SPT bit is set, unless it is
    # a Null-Register or there is nowhere to forward it.
    def receive_register(message, src:, dst:, now:)
      findings = Validation.check(message, src: src, dst: dst, own: own_addresses, rp: @rp_set, ssm: @ssm.to_a)
      acts = findings.map { Validation.action(_1, @policy) }
      return [] if acts.include?(:discard_silently)

      actions = findings.empty? ? [] : [Findings.new(nil, src, findings, Validation.discard?(findings, @policy))]
      return actions if Validation.discard?(findings, @policy)

      s = message.inner_source
      g = message.inner_group
      return actions unless s && g

      s, g = key(s, g)
      return actions << register_stop(s, g, src, dst) if acts.include?(:register_stop)

      @seen << [s, g] unless message.null?
      spt = spt_bit(s, g)
      switch = switch_to_spt_desired(s, g)
      stop = spt || (switch && inherited_olist(s, g).empty?)
      actions << register_stop(s, g, src, dst) if stop
      kat(s, g, now, stop ? [@keepalive_period, rp_keepalive_period].max : @keepalive_period) if spt || switch
      olist = inherited_olist_rpt(s, g)
      actions << Decapsulate.new(s, g, olist) if !spt && !message.null? && !olist.empty?
      actions.concat(tick(now))
    end

    # ---- Receiving an Assert (4.6).

    # An Assert received on interface from src. PIM::Validation drops
    # one from a router with no Hello state (4.6). One naming a source
    # goes to that (S,G) machine first; then, when it is an RPT assert
    # and left the (S,G) machine in NoInfo before and after, to the
    # (*,G) machine (4.6.2). Its metric's address is src.
    def receive_assert(message, interface:, src:, now:, dst: nil)
      iface = @interfaces.fetch(interface) { raise ArgumentError, "no interface #{interface}" }
      findings = Validation.check(message, src: src, dst: dst, neighbor: iface.neighbors.neighbor?(src))
      discard = Validation.discard?(findings, @policy)
      actions = findings.empty? ? [] : [Findings.new(interface, src, findings, discard)]
      return actions if discard || !message.group.readable? || !message.group.single? || !message.source.readable?

      g = Tree.addr(message.group.address)
      s = Tree.addr(message.source.address)
      metric = AssertMetric.new(message.rpt?, message.preference, message.metric, Tree.addr(src))
      sg_before = sg_after = AssertMachine::NO_INFO
      unless IPAddr.new(s).to_i.zero?
        m = assert_machine(:sg, s, g, interface)
        sg_before = m.state
        did = m.receive(now, metric: metric, my: my_assert_metric(s, g, interface),
                             could: could_assert(s, g, interface), tracking: assert_tracking_desired(s, g, interface),
                             me: spt_assert_metric(s, interface))
        @pending.concat(assert_did(:sg, s, g, interface, m, sg_before, did))
        sg_after = m.state
      end
      if message.rpt? && sg_before == AssertMachine::NO_INFO && sg_after == AssertMachine::NO_INFO
        m = assert_machine(:star_g, nil, g, interface)
        before = m.state
        did = m.receive(now, metric: metric, my: my_assert_metric_star(g, interface),
                             could: could_assert_star(g, interface),
                             tracking: assert_tracking_desired_star(g, interface), me: rpt_assert_metric(g, interface))
        @pending.concat(assert_did(:star_g, nil, g, interface, m, before, did))
      end
      actions.concat(tick(now))
    end

    # ---- Receiving a Join/Prune (4.5).

    # A Join/Prune received on interface from src. It is checked by
    # PIM::Validation first, with this router's neighbors, address,
    # RP(G) and SSM range, under the policy: a message from a router
    # with no Hello state is dropped (4.5), a Join(*,G) naming another
    # RP (4.5.1) and an SSM group's (*,G) and (S,G,rpt) entries (4.8.1)
    # are left out. A message whose Upstream Neighbor Address is this
    # router's primary address on the interface moves the downstream
    # machines (4.5.1 to 4.5.3); one to another router is overheard by
    # the upstream ones, when it goes to their RPF' (4.5.4 to 4.5.7).
    def receive_join_prune(message, interface:, src:, now:, dst: nil)
      iface = @interfaces.fetch(interface) { raise ArgumentError, "no interface #{interface}" }
      findings = Validation.check(message, src: src, dst: dst, neighbor: iface.neighbors.neighbor?(src),
                                           own: [iface.address], rp: @rp_set, ssm: @ssm.to_a)
      discard = Validation.discard?(findings, @policy)
      actions = findings.empty? ? [] : [Findings.new(interface, src, findings, discard)]
      return actions if discard || !message.upstream.readable?

      ignored = findings.select { Validation.action(_1, @policy) == :ignore_entry }.map(&:entry).to_set
      unless to_me?(message.upstream, iface)
        message.groups.each_with_index { overheard(_1, "group #{_2}", ignored, message, iface, now) }
        return actions.concat(tick(now))
      end

      before = states(interface)
      message.groups.each_with_index { group_set(_1, "group #{_2}", ignored, message.holdtime, iface, now) }
      @rpt.each_value { _1[interface]&.end_of_message(now) }
      actions.concat(changes(interface, before))
      actions.concat(tick(now))
    end

    # ---- Timers.

    # The clock time of the first timer due, or nil.
    def next_due
      timed.filter_map { _1[1].due&.first }.reject { _1 == Float::INFINITY }.min
    end

    # Runs the upstream machines on the macros, then fires every timer
    # due at now, in time order, running the upstream machines again
    # after each; answers what to send and what changed.
    def tick(now)
      actions = @pending
      @pending = []
      loop do
        actions.concat(settle(now))
        key, machine, side = timed.select { _1[1].due && _1[1].due.first <= now }.min_by { _1[1].due.first }
        break unless machine

        before = machine.state
        fired = machine.due
        did = machine.public_send(fired.last, now)
        raise "#{Tree.entry(*key.first(3))}: #{fired.last} left its timer due" if machine.due == fired

        case side
        when :down
          actions << change(key, before, machine.state) if machine.state != before
          actions << echo(machine, key.last) if did.include?(:prune_echo)
        when :up
          actions << UpstreamChange.new(*key, before, machine.state) if machine.state != before
          actions.concat(fired_sends(key, machine, did))
        when :register
          actions << RegisterChange.new(key[1], key[2], before, machine.state) if machine.state != before
          actions << null_register(key[1], key[2]) if did.include?(:send_null_register)
        when :assert
          actions.concat(assert_did(*key, machine, before, did))
        end
      end
      tidy
      pack(actions.compact)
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

    # Every upstream machine held, as hashes: kind, source (nil for
    # (*,G)), group, state, rpf (the Tree::Rpf it last sent to, nil for
    # (S,G,rpt), which sends to RPF'(S,G,rpt)), and its timer's clock
    # time: join_timer, or override_timer for (S,G,rpt).
    def upstream
      @up_star.map { |g, m| up_row(:star_g, nil, g, m) } +
        @up_sg.map { |(s, g), m| up_row(:sg, s, g, m) } +
        @up_rpt.map do |(s, g), m|
          { kind: :sg_rpt, source: s, group: g, state: m.state, rpf: rpf_prime_rpt(s, g), override_timer: m.override_at }
        end
    end

    # Every Register machine held, as hashes: source, group, state, rp
    # (RP(G) when the tunnel was last added), and the Register-Stop
    # Timer's clock time.
    def registers
      @reg.map do |(s, g), m|
        { source: s, group: g, state: m.state, rp: m.rp, register_stop_timer: m.stop_at }
      end
    end

    # The state of the (S,G) Register machine (4.4.1).
    def register_state(source, group)
      @reg[key(source, group)]&.state || RegisterMachine::NO_INFO
    end

    # Every Assert machine held, as hashes: kind, source (nil for
    # (*,G)), group, interface, state, AssertWinner, AssertWinnerMetric,
    # the Assert Timer's clock time, and yielded, a Loser whose own
    # metric is unavailable.
    def asserts
      assert_machines.map do |(kind, s, g, i), m|
        { kind: kind, source: s, group: g, interface: i, state: m.state, winner: m.winner,
          metric: m.winner_metric, assert_timer: m.at,
          yielded: m.state == AssertMachine::LOSER && assert_unavailable?(kind, s, g, i) }
      end
    end

    # The state of the (S,G) or (*,G) Assert machine on interface.
    def assert_state(source, group, interface)
      @assert_sg.dig(key(source, group), interface)&.state || AssertMachine::NO_INFO
    end

    def assert_state_star(group, interface)
      @assert_star.dig(Tree.addr(group), interface)&.state || AssertMachine::NO_INFO
    end

    # The clock time KeepaliveTimer(S,G) expires, or nil.
    def keepalive_timer(source, group)
      @kat[key(source, group)]&.at
    end

    def downstream_jp_state_star(group, interface)
      @star.fetch(Tree.addr(group), {})[interface]&.state || Downstream::NO_INFO
    end

    # DownstreamJPState(S,G,I); for the register tunnel, Join while the
    # Register machine is in Join (4.4.1).
    def downstream_jp_state(source, group, interface)
      if interface == REGISTER_VIF
        return register_state(source, group) == RegisterMachine::JOIN ? Downstream::JOIN : Downstream::NO_INFO
      end

      @sg.fetch(key(source, group), {})[interface]&.state || Downstream::NO_INFO
    end

    def downstream_jp_state_rpt(source, group, interface)
      @rpt.fetch(key(source, group), {})[interface]&.state || DownstreamRpt::NO_INFO
    end

    def joins_star(group)
      return [] if ssm?(group)

      picked(@star.fetch(Tree.addr(group), {})) { [Downstream::JOIN, Downstream::PRUNE_PENDING].include?(_1) }
    end

    # The interfaces with (S,G) Join state, the register tunnel among
    # them while the Register machine is in Join (4.4.1).
    def joins(source, group)
      list = picked(@sg.fetch(key(source, group), {})) { [Downstream::JOIN, Downstream::PRUNE_PENDING].include?(_1) }
      register_state(source, group) == RegisterMachine::JOIN ? (list + [REGISTER_VIF]).sort : list
    end

    def prunes_rpt(source, group)
      return [] if ssm?(group)

      picked(@rpt.fetch(key(source, group), {})) { [DownstreamRpt::PRUNE, DownstreamRpt::PRUNE_TMP].include?(_1) }
    end

    def i_am_dr(interface)
      @interfaces.fetch(interface).neighbors.i_am_dr?
    end

    # ---- The assert macros (4.6.5) and metrics (4.6.3). Without an
    # interface, a lost_assert is the set of interfaces where it holds.

    def lost_assert_star(group, interface = nil)
      return interfaces.select { lost_assert_star(group, _1) } unless interface
      return false if rpf_interface_rp(group) == interface

      w = assert_winner_star(group, interface)
      !w.nil? && !me?(w, interface)
    end

    # lost_assert(S,G,I), with erratum 7857's parentheses.
    def lost_assert(source, group, interface = nil)
      return interfaces.select { lost_assert(source, group, _1) } unless interface
      return false if rpf_interface(source) == interface

      w = assert_winner(source, group, interface)
      !w.nil? && !me?(w, interface) &&
        assert_winner_metric(source, group, interface).better_than?(spt_assert_metric(source, interface))
    end

    def lost_assert_rpt(source, group, interface = nil)
      return interfaces.select { lost_assert_rpt(source, group, _1) } unless interface
      if rpf_interface_rp(group) == interface || (rpf_interface(source) == interface && spt_bit(source, group))
        return false
      end

      w = assert_winner(source, group, interface)
      !w.nil? && !me?(w, interface)
    end

    # AssertWinner(*,G,I): nil (NULL) in NoInfo.
    def assert_winner_star(group, interface)
      @assert_star.dig(Tree.addr(group), interface)&.winner
    end

    def assert_winner(source, group, interface)
      @assert_sg.dig(key(source, group), interface)&.winner
    end

    # AssertWinnerMetric: infinite in NoInfo.
    def assert_winner_metric_star(group, interface)
      @assert_star.dig(Tree.addr(group), interface)&.winner_metric || AssertMetric.infinite
    end

    def assert_winner_metric(source, group, interface)
      @assert_sg.dig(key(source, group), interface)&.winner_metric || AssertMetric.infinite
    end

    def i_am_assert_loser_star(group, interface)
      assert_state_star(group, interface) == AssertMachine::LOSER
    end

    def i_am_assert_loser(source, group, interface)
      assert_state(source, group, interface) == AssertMachine::LOSER
    end

    # CouldAssert(S,G,I) (4.6.1).
    def could_assert(source, group, interface)
      return false unless spt_bit(source, group) && rpf_interface(source) != interface

      ((((joins_star(group) - prunes_rpt(source, group)) | (pim_include_star(group) - pim_exclude(source, group))) -
        lost_assert_star(group)) | joins(source, group) | pim_include(source, group)).include?(interface)
    end

    # AssertTrackingDesired(S,G,I) (4.6.1).
    def assert_tracking_desired(source, group, interface)
      ((((joins_star(group) - prunes_rpt(source, group)) | (pim_include_star(group) - pim_exclude(source, group))) -
        lost_assert_star(group)) | joins(source, group)).include?(interface) ||
        (local_receiver_include(source, group, interface) &&
         (i_am_dr(interface) || me?(assert_winner(source, group, interface), interface))) ||
        (rpf_interface(source) == interface && join_desired(source, group)) ||
        (rpf_interface_rp(group) == interface && join_desired_star(group) && !spt_bit(source, group))
    end

    # CouldAssert(*,G,I) (4.6.2).
    def could_assert_star(group, interface)
      (joins_star(group) | pim_include_star(group)).include?(interface) && rpf_interface_rp(group) != interface
    end

    # AssertTrackingDesired(*,G,I) (4.6.2).
    def assert_tracking_desired_star(group, interface)
      could_assert_star(group, interface) ||
        (local_receiver_include_star(group, interface) &&
         (i_am_dr(interface) || me?(assert_winner_star(group, interface), interface))) ||
        (rpf_interface_rp(group) == interface && rpt_join_desired(group))
    end

    # my_assert_metric(S,G,I) (4.6.3).
    def my_assert_metric(source, group, interface)
      if could_assert(source, group, interface) then spt_assert_metric(source, interface)
      elsif could_assert_star(group, interface) then rpt_assert_metric(group, interface)
      else AssertMetric.infinite
      end
    end

    # The (*,G) machine's own metric, which 4.6.2 names
    # my_assert_metric(*,G,I) and does not spell out: as 4.6.3's,
    # without the (S,G) line.
    def my_assert_metric_star(group, interface)
      could_assert_star(group, interface) ? rpt_assert_metric(group, interface) : AssertMetric.infinite
    end

    # spt_assert_metric(S,I) = {0, MRIB.pref(S), MRIB.metric(S),
    # my_ip_address(I)} (4.6.3).
    def spt_assert_metric(source, interface)
      AssertMetric.new(false, *route_metric(source), Tree.addr(@interfaces.fetch(interface).address))
    end

    # rpt_assert_metric(G,I) = {1, MRIB.pref(RP(G)), MRIB.metric(RP(G)),
    # my_ip_address(I)} (4.6.3); with no RP, the preference and metric
    # are infinite.
    def rpt_assert_metric(group, interface)
      rp = @rp_set.rp(group)
      pref, metric = rp ? route_metric(rp) : [Codec::U31, Codec::U32]
      AssertMetric.new(true, pref, metric, Tree.addr(@interfaces.fetch(interface).address))
    end

    # KeepaliveTimer(S,G) is running (4.1.3).
    def keepalive_timer_running(source, group)
      !keepalive_timer(source, group).nil?
    end

    # DirectlyConnected(S) (4.2): S on a subnet directly connected to
    # this router, or one of its own addresses.
    def directly_connected(source)
      mine?(source) || @mrib.lookup(source)&.connected? || false
    end

    # CouldRegister(S,G) (4.4.1); never for an SSM group, since "a router
    # MUST NOT send a Register message for any packet that is destined
    # to an SSM address" (4.8.1).
    def could_register(source, group)
      i = rpf_interface(source)
      !i.nil? && !ssm?(group) && i_am_dr(i) && keepalive_timer_running(source, group) && directly_connected(source)
    end

    # SwitchToSptDesired's policy, :first_packet or :never; a change
    # holds from the next packet.
    def spt_switch=(value)
      check_spt_switch(value)
      @spt_switch = value
    end

    # CheckSwitchToSpt(S,G) (4.2.1): the Keepalive Timer started, which
    # makes the SPT switch, when a local receiver wants S on G and the
    # policy wants the switch.
    def check_switch_to_spt(source, group, now)
      wanted = (pim_include_star(group) - pim_exclude(source, group)) | pim_include(source, group)
      kat(source, group, now, @keepalive_period) if !wanted.empty? && switch_to_spt_desired(source, group)
    end

    # SwitchToSptDesired(S,G) (4.2.1): with :first_packet, once a packet
    # from S to G was received, a Register's included.
    def switch_to_spt_desired(source, group)
      @spt_switch == :first_packet && @seen.include?(key(source, group))
    end

    # RP_Keepalive_Period (4.11).
    def rp_keepalive_period
      (3 * @register_suppression_time) + @register_probe_time
    end

    # SPTbit(S,G) (4.2.2).
    def spt_bit(source, group)
      @up_sg[key(source, group)]&.spt_bit || false
    end

    # I_am_RP(G): RP(G) is one of this router's addresses.
    def i_am_rp(group)
      rp = @rp_set.rp(group)
      !rp.nil? && mine?(rp)
    end

    # ---- RPF (4.1.5, 4.1.6).

    # RPF_interface(RP(G)), nil without an RP.
    def rpf_interface_rp(group)
      rp = @rp_set.rp(group)
      rp && rpf_interface(rp)
    end

    # RPF_interface(A): the MRIB route's interface, when PIM runs on it;
    # nil for this router's own address and when there is no route.
    def rpf_interface(address)
      return nil if mine?(address)

      route = @mrib.lookup(address)
      route && @interfaces.key?(route.interface) ? route.interface : nil
    end

    # MRIB.next_hop(A): nil when A is directly connected, and at the RP
    # for its own address.
    def mrib_next_hop(address)
      return nil if mine?(address)

      @mrib.lookup(address)&.next_hop
    end

    # RPF_neighbor(A) as an address, nil without one: the neighbor
    # RFC 5059 3.1.3 asks a Bootstrap to come from, NBR(RPF_interface(A),
    # MRIB.next_hop(A)).
    def rpf_neighbor_of(address)
      interface = rpf_interface(address) or return nil
      rpf_neighbor(interface, address)&.address&.to_s
    end

    # NBR(I, A) (4.1.6): the primary address of the PIM neighbor on I
    # with address A, or nil.
    def nbr(interface, address)
      return nil unless interface && address

      @interfaces[interface]&.neighbors&.nbr(Tree.addr(address))
    end

    def rpf_prime_star(group)
      rp = @rp_set.rp(group) or return nil
      i = rpf_interface(rp) or return nil
      return winner(i, assert_winner_star(group, i)) if i_am_assert_loser_star(group, i)

      rpf_neighbor(i, rp)
    end

    def rpf_prime_rpt(source, group)
      rp = @rp_set.rp(group)
      i = rp && rpf_interface(rp)
      return winner(i, assert_winner(source, group, i)) if i && i_am_assert_loser(source, group, i)

      rpf_prime_star(group)
    end

    def rpf_prime(source, group)
      i = rpf_interface(source) or return nil
      return winner(i, assert_winner(source, group, i)) if i_am_assert_loser(source, group, i)

      rpf_neighbor(i, source)
    end

    # JoinDesired(*,G) (4.5.4).
    def join_desired_star(group)
      !immediate_olist_star(group).empty?
    end

    # JoinDesired(S,G) (4.5.5).
    def join_desired(source, group)
      !immediate_olist(source, group).empty? ||
        (keepalive_timer_running(source, group) && !inherited_olist(source, group).empty?)
    end

    # RPTJoinDesired(G) (4.5.7).
    def rpt_join_desired(group)
      join_desired_star(group)
    end

    # PruneDesired(S,G,rpt) (4.5.7).
    def prune_desired_rpt(source, group)
      rpt_join_desired(group) &&
        (inherited_olist_rpt(source, group).empty? ||
         (spt_bit(source, group) && rpf_prime_star(group) != rpf_prime(source, group)))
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

    # This router's address: an interface's, or one of addresses.
    def mine?(address)
      a = Tree.addr(address)
      @addresses.include?(a) || @interfaces.each_value.any? { Tree.addr(_1.address) == a }
    end

    def winner(interface, address)
      address && Rpf.new(interface, Tree.addr(address))
    end

    # NBR(I, MRIB.next_hop(A)). A directly connected A has no next hop
    # (4.1.5); when A is itself a PIM neighbor's address, the RP on the
    # next router, that neighbor is the one to join, so A stands for its
    # next hop. A host's address stays NULL, since no neighbor has it.
    def rpf_neighbor(interface, address)
      a = nbr(interface, mrib_next_hop(address) || address)
      a && Rpf.new(interface, a)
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
        lose_on_join(:star_g, nil, group, i, now)
        @star[group][i] ||= Downstream.new
        @star[group][i].receive_join(now, holdtime)
        @rpt.each { |(_, g), by| by[i]&.receive_join_star_g(now) if g == group }
      when %i[prune star_g]
        m = @star[group][i] or return
        m.receive_prune(now, override: override(iface), echo: multi?(iface))
        @echoes[m] = [group_address, source, holdtime] if m.state == Downstream::PRUNE_PENDING
      when %i[join sg]
        lose_on_join(:sg, s, group, i, now)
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

    # ---- The upstream machines.

    # A group set of a Join/Prune to another router on iface: each entry
    # an event of the upstream machine whose RPF' it goes to (4.5.4 to
    # 4.5.7). An (S,G,rpt) machine is made, in NotPruned, when (*,G) is
    # joined: it is there to override a Prune(S,G,rpt) for an S we want.
    def overheard(set, at, ignored, message, iface, now)
      return if ignored.include?(at)

      g = set.group
      return unless g.readable? && g.single?

      group = Tree.addr(g.address)
      to = Rpf.new(iface.name, iface.neighbors.nbr(Tree.addr(message.upstream.address)) ||
                               Tree.addr(message.upstream.address))
      entries = set.joins.each_with_index.map { [:join, _1, "#{at} join #{_2}"] } +
                set.prunes.each_with_index.map { [:prune, _1, "#{at} prune #{_2}"] }
      entries.reject { ignored.include?(_1.last) || !_1[1].readable? }.each do |how, source, _|
        heard(how, source.kind, Tree.addr(source.address), group, to, message.holdtime, iface, now)
      end
    end

    def heard(how, kind, s, group, to, holdtime, iface, now)
      star = @up_star[group]
      sg = @up_sg[[s, group]]
      star = nil unless star&.joined? && rpf_prime_star(group) == to
      sg = nil unless sg&.joined? && rpf_prime(s, group) == to
      case [how, kind]
      when %i[join star_g] then star&.see_join(now, [t_suppressed(iface), holdtime].min)
      when %i[prune star_g]
        star&.see_prune(now, t_override(iface))
        @up_sg.each do |(src, g), m|
          m.see_prune_star(now, t_override(iface)) if g == group && m.joined? && rpf_prime(src, g) == to
        end
      when %i[join sg] then sg&.see_join(now, [t_suppressed(iface), holdtime].min)
      when %i[prune sg]
        sg&.see_prune(now, t_override(iface))
        rpt(s, group, to)&.see_prune_sg(now, t_override(iface))
      when %i[join sg_rpt] then rpt(s, group, to)&.see_join_rpt(now)
      when %i[prune sg_rpt]
        sg&.see_prune_rpt(now, t_override(iface))
        rpt(s, group, to)&.see_prune_rpt(now, t_override(iface))
      end
    end

    # The (S,G,rpt) machine whose RPF'(S,G,rpt) is to; one made now is
    # in RPTNotJoined unless (*,G) is joined, which it never is for an
    # SSM group, and is forgotten at the next tidy.
    def rpt(source, group, to)
      return nil if rpf_prime_rpt(source, group) != to

      @up_rpt[[source, group]] ||= fresh_rpt(source, group, @up_star[group]&.joined?)
      @up_rpt[[source, group]]
    end

    # An (S,G,rpt) machine for an S first seen now, in the state it
    # would have had all along: NotPruned when (*,G) was joined, which
    # every S's is (4.5.7), else RPTNotJoined; and what it saw of the
    # macros, as for an S with no state of its own.
    def fresh_rpt(source, group, joined)
      m = UpstreamRpt.new(joined ? UpstreamRpt::NOT_PRUNED : UpstreamRpt::RPT_NOT_JOINED)
      star = rpf_prime_star(group)
      m.seen = { rpt_join_desired: joined, prune_desired: false, olist: joined, rpf_rpt: star, rpf_star: star }
      m
    end

    # Runs every Register machine, then every upstream machine, on the
    # macros' edges: (*,G), then (S,G), whose olist holds the register
    # tunnel, then (S,G,rpt). Answers the changes and the sends.
    #
    # The Assert machines run first: their state moves olists and RPF'.
    # Since an upstream change can move an assert macro in turn, it
    # runs again until a pass changes nothing.
    def settle(now)
      out = []
      8.times do
        pass = settle_once(now)
        return out.concat(pass) if pass.empty?

        out.concat(pass)
      end
      raise 'Tree#settle: no fixed point after 8 passes'
    end

    def settle_once(now)
      out = []
      assert_machines.each { |(kind, s, g, i), m| out.concat(step_assert(kind, s, g, i, m, now)) }
      (@kat.keys | @reg.keys).each { |s, g| out.concat(step_register(s, g, now)) }
      star_was = @up_star.transform_values(&:joined?)
      star_groups.each { |g| out.concat(step(:star_g, nil, g, @up_star, g, now)) }
      sg_keys.each { |s, g| out.concat(step(:sg, s, g, @up_sg, [s, g], now)) }
      rpt_keys.each { |s, g| out.concat(step_rpt(s, g, star_was[g], now)) }
      out
    end

    def star_groups
      (@star.keys | @include_star.map(&:first) | @up_star.keys)
    end

    # Each (S,G) whose JoinDesired may hold: with Join state, members,
    # a Keepalive Timer, or Joined upstream.
    def sg_keys
      (@sg.keys | @include_sg.map { _1.first(2) } | @kat.keys | @up_sg.keys)
    end

    # The S of G "for which it has state" (4.5.6). (S,G) state holds
    # the Assert winner state (4.1.3): a router on the RP tree alone
    # that loses an (S,G) Assert must still prune S off it.
    def rpt_keys
      (@rpt.keys | @exclude.map { _1.first(2) } | @sg.keys | @include_sg.map { _1.first(2) } |
       @up_sg.keys | @up_rpt.keys | @assert_sg.keys).reject { |_s, g| ssm?(g) }
    end

    # One Register machine, Figure 1, on RP(G) and the edges of
    # CouldRegister(S,G).
    def step_register(source, group, now)
      could = could_register(source, group)
      rp = @rp_set.rp(group)
      m = @reg[[source, group]] ||= RegisterMachine.new(probe: @register_probe_time)
      before = m.state
      m.rp_changed(now) if !m.no_info? && m.rp != rp
      if could && m.no_info? then m.could_register_true(now)
      elsif !could && !m.no_info? then m.could_register_false(now)
      end
      m.rp = rp
      m.state == before ? [] : [RegisterChange.new(source, group, before, m.state)]
    end

    # ---- The Assert machines (4.6).

    # [[kind, source, group, interface], machine] for every one held.
    def assert_machines
      list = []
      @assert_sg.each { |(s, g), by| by.each { |i, m| list << [[:sg, s, g, i], m] } }
      @assert_star.each { |g, by| by.each { |i, m| list << [[:star_g, nil, g, i], m] } }
      list
    end

    def assert_machine(kind, source, group, interface)
      table = kind == :sg ? (@assert_sg[[source, group]] ||= {}) : (@assert_star[group] ||= {})
      table[interface] ||= AssertMachine.new(kind, assert_time: @assert_time,
                                                   override_interval: @assert_override_interval).tap do |m|
        m.upstream = assert_upstream?(kind, source, group, interface)
      end
    end

    def assert_upstream?(kind, source, group, interface)
      (kind == :sg ? rpf_interface(source) : rpf_interface_rp(group)) == interface
    end

    # One Assert machine on the macros: in Winner, CouldAssert -> FALSE;
    # in Loser, AssertTrackingDesired -> FALSE, my metric now better than
    # the winner's, or the RPF interface no longer this one.
    def step_assert(kind, source, group, interface, m, now)
      before = m.state
      up = assert_upstream?(kind, source, group, interface)
      sg = kind == :sg
      did = case m.state
            when AssertMachine::WINNER
              could = sg ? could_assert(source, group, interface) : could_assert_star(group, interface)
              if assert_unavailable?(kind, source, group, interface) then m.withhold + [:withheld]
              elsif could then []
              else m.could_assert_false(now)
              end
            when AssertMachine::LOSER
              tracking = sg ? assert_tracking_desired(source, group, interface) :
                              assert_tracking_desired_star(group, interface)
              my = sg ? my_assert_metric(source, group, interface) : my_assert_metric_star(group, interface)
              !tracking || my.better_than?(m.winner_metric) || (m.upstream && !up) ? m.lose_loser(now) : []
            else []
            end
      m.upstream = up
      assert_did(kind, source, group, interface, m, before, did)
    end

    # A5 on an event outside the macros: a Join to this router, the
    # winner gone or restarted.
    def lose(kind, source, group, interface, m, now)
      before = m.state
      @pending.concat(assert_did(kind, source, group, interface, m, before, m.lose_loser(now)))
    end

    # A Join(S,G) or Join(*,G) to this router on interface ends the
    # Loser state of its machine there (4.6.1, 4.6.2).
    def lose_on_join(kind, source, group, interface, now)
      m = kind == :sg ? @assert_sg.dig([source, group], interface) : @assert_star.dig(group, interface)
      lose(kind, source, group, interface, m, now) if m
    end

    # The change, the sends and A6's SPT bit of what a machine did. A
    # machine whose metric is unavailable sends nothing: what it would
    # send is withheld, and its Winner state left (AssertMachine#withhold).
    # step_assert leaves Winner first on the next settle; this holds for
    # an event that reaches the machine before it.
    def assert_did(kind, source, group, interface, m, before, did)
      out = []
      sends = did & %i[send_assert send_cancel]
      unavailable = assert_unavailable?(kind, source, group, interface)
      if unavailable && !sends.empty?
        m.withhold
        did = did - sends + [:withheld]
      end
      out << unavailable(kind, source, group, interface, :withheld) if did.include?(:withheld)
      out << AssertChange.new(kind, source, group, interface, before, m.state) if m.state != before
      if unavailable && m.state == AssertMachine::LOSER && before != AssertMachine::LOSER
        out << unavailable(kind, source, group, interface, :yielded)
      end
      out << assert_send(kind, source, group, interface) if did.include?(:send_assert)
      out << assert_cancel(kind, source, group, interface) if did.include?(:send_cancel)
      if did.include?(:set_spt_bit) && rpf_interface(source) == interface && @up_sg[[source, group]]&.joined?
        @up_sg[[source, group]].spt_bit = true
      end
      out
    end

    # Assert(S,G): the RPT bit clear, spt_assert_metric(S,I); Assert(*,G):
    # the RPT bit set, a source of zero, rpt_assert_metric(G,I) (4.9.6).
    def assert_send(kind, source, group, interface)
      metric = kind == :sg ? spt_assert_metric(source, interface) : rpt_assert_metric(group, interface)
      message = Assert.new(group: group_prefix(group), source: source || zeros(group), rpt: metric.rpt,
                           preference: metric.preference, metric: metric.metric)
      Send.new(message, interface, @interfaces.fetch(interface).address)
    end

    # AssertCancel(S,G) names S, AssertCancel(*,G) zero: the RPT bit and
    # the infinite metric (4.6.4).
    def assert_cancel(kind, source, group, interface)
      inf = AssertMetric.infinite
      message = Assert.new(group: group_prefix(group), source: (kind == :sg ? source : zeros(group)), rpt: true,
                           preference: inf.preference, metric: inf.metric)
      Send.new(message, interface, @interfaces.fetch(interface).address)
    end

    # Update_SPTbit(S,G,iif) (4.2.2).
    def update_spt_bit(source, group, iif)
      m = @up_sg[[source, group]]
      return unless m&.joined? && iif == rpf_interface(source) && join_desired(source, group)

      prime = rpf_prime(source, group)
      return unless directly_connected(source) || rpf_interface(source) != rpf_interface_rp(group) ||
                    inherited_olist_rpt(source, group).empty? ||
                    (prime == rpf_prime_star(group) && !prime.nil?) || i_am_assert_loser(source, group, iif)

      m.spt_bit = true
    end

    # 4.2's "RPF check failed" branch: data on an interface of the
    # olist is the Assert machine's data event, when CouldAssert holds.
    def data_assert(source, group, iif, now)
      spt = spt_bit(source, group)
      if spt && inherited_olist(source, group).include?(iif)
        return unless could_assert(source, group, iif)

        kind = :sg
        s = source
        me = spt_assert_metric(source, iif)
      elsif !spt && inherited_olist_rpt(source, group).include?(iif)
        return unless could_assert_star(group, iif)

        kind = :star_g
        s = nil
        me = rpt_assert_metric(group, iif)
      else
        return
      end
      if me.unavailable?
        @pending << unavailable(kind, s, group, iif, :data)
        return
      end
      m = assert_machine(kind, s, group, iif)
      before = m.state
      @pending.concat(assert_did(kind, s, group, iif, m, before, m.data_arrives(now, me)))
    end

    # Is this router's metric for kind's Assert on interface unavailable?
    def assert_unavailable?(kind, source, group, interface)
      metric = kind == :sg ? spt_assert_metric(source, interface) : rpt_assert_metric(group, interface)
      metric.unavailable?
    end

    def unavailable(kind, source, group, interface, what)
      MribUnavailable.new(kind, source, group, interface, kind == :sg ? source : Tree.addr(@rp_set.rp(group)), what)
    end

    # MRIB.pref(A) and MRIB.metric(A): 0 for this router's own address;
    # infinite with no route; nil, unavailable, where the route has no
    # value.
    def route_metric(address)
      return [0, 0] if mine?(address)

      route = @mrib.lookup(address) or return [Codec::U31, Codec::U32]
      [route.pref, route.metric]
    end

    # RPF'(S,G) and RPF'(*,G) with no assert state: the MRIB's neighbor.
    def rpf_mrib(source)
      i = rpf_interface(source)
      i && rpf_neighbor(i, source)
    end

    def rpf_mrib_star(group)
      rp = @rp_set.rp(group)
      i = rp && rpf_interface(rp)
      i && rpf_neighbor(i, rp)
    end

    def group_prefix(group)
      "#{group}/#{IPAddr.new(group).ipv4? ? 32 : 128}"
    end

    def check_spt_switch(value)
      raise ArgumentError, "unknown spt_switch #{value.inspect}" unless SPT_SWITCH.include?(value)
    end

    def kat(source, group, now, period)
      (@kat[[source, group]] ||= Keepalive.new(nil)).set(now, period)
    end

    # The Register-Stop timer of note (*): uniform in (0.5, 1.5) times
    # Register_Suppression_Time, minus Register_Probe_Time (4.4.1).
    def t_stop
      ((0.5 + @random.rand) * @register_suppression_time) - @register_probe_time
    end

    def register_stop(source, group, to, from)
      Unicast.new(RegisterStop.new(group: "#{group}/#{IPAddr.new(group).ipv4? ? 32 : 128}", source: source), to, from)
    end

    # A Null-Register for (S,G) to RP(G) (4.4.1, 4.9.3), or nil when
    # there is no RP.
    def null_register(source, group)
      rp = @rp_set.rp(group) or return nil
      message = Register.new(null: true, packet: Register.dummy_header(source: source, group: group))
      Unicast.new(message, Tree.addr(rp), register_source(source))
    end

    # A Register's source: this DR's address on RPF_interface(S).
    def register_source(source)
      @interfaces[rpf_interface(source)]&.address
    end

    def own_addresses
      @addresses + @interfaces.each_value.map { Tree.addr(_1.address) }
    end

    # One (*,G) or (S,G) machine, Figures 5 and 6. JoinDesired -> False
    # prunes where the last Join went; an RPF' change moves the Join.
    # An RPF' change is due to an Assert when the MRIB's neighbor, the
    # RPF' with no assert state, stayed the same: then the Join Timer
    # comes forward to t_override, and the next Join goes to the winner.
    def step(kind, source, group, table, k, now)
      desired = kind == :star_g ? join_desired_star(group) : join_desired(source, group)
      rpf = kind == :star_g ? rpf_prime_star(group) : rpf_prime(source, group)
      plain = kind == :star_g ? rpf_mrib_star(group) : rpf_mrib(source)
      m = table[k] ||= Upstream.new(period: @period)
      before = m.state
      out = []
      if m.joined? && !desired
        out << message(kind, :prune, source, group, m.rpf) if m.join_desired_false(now).include?(:send_prune)
      elsif m.joined? && rpf != m.rpf && plain == m.rpf_mrib
        m.rpf_changes_due_to_assert(now, t_override_for(rpf))
      elsif m.joined? && rpf != m.rpf
        did = m.rpf_changes_not_due_to_assert(now)
        out << message(kind, :join, source, group, rpf) if did.include?(:send_join)
        out << message(kind, :prune, source, group, m.rpf) if did.include?(:send_prune_old)
      elsif !m.joined? && desired
        out << message(kind, :join, source, group, rpf) if m.join_desired_true(now).include?(:send_join)
      end
      m.rpf = rpf
      m.rpf_mrib = plain
      out.unshift(UpstreamChange.new(kind, source, group, before, m.state)) if m.state != before
      out.compact
    end

    # One (S,G,rpt) machine, Figure 7, on the edges of RPTJoinDesired(G),
    # PruneDesired(S,G,rpt), inherited_olist(S,G,rpt) and RPF'(S,G,rpt)
    # since it last looked.
    def step_rpt(source, group, star_was, now)
      m = @up_rpt[[source, group]] ||= fresh_rpt(source, group, star_was)
      was = m.seen
      now_seen = { rpt_join_desired: rpt_join_desired(group), prune_desired: prune_desired_rpt(source, group),
                   olist: !inherited_olist_rpt(source, group).empty?,
                   rpf_rpt: rpf_prime_rpt(source, group), rpf_star: rpf_prime_star(group) }
      before = m.state
      did = []
      did += m.rpt_join_desired_false(now) if was[:rpt_join_desired] && !now_seen[:rpt_join_desired]
      did += m.prune_desired_true(now) if !was[:prune_desired] && now_seen[:prune_desired]
      if was[:prune_desired] && !now_seen[:prune_desired] && now_seen[:rpt_join_desired]
        did += m.prune_desired_false(now)
      end
      did += m.inherited_olist_rpt_non_null(now) if !was[:olist] && now_seen[:olist]
      if was[:rpf_rpt] != was[:rpf_star] && now_seen[:rpf_rpt] == now_seen[:rpf_star]
        did += m.rpf_rpt_changes_to_rpf_star(now, t_override_for(now_seen[:rpf_rpt]))
      end
      m.seen = now_seen
      out = []
      out << UpstreamChange.new(:sg_rpt, source, group, before, m.state) if m.state != before
      out << message(:sg_rpt, :prune, source, group, now_seen[:rpf_rpt]) if did.include?(:send_prune_rpt)
      out << message(:sg_rpt, :join, source, group, now_seen[:rpf_rpt]) if did.include?(:send_join_rpt)
      out.compact
    end

    # The sends of a fired upstream timer: a Join to RPF' on the Join
    # Timer; on the Override Timer, a Join(S,G,rpt) to RPF'(S,G,rpt),
    # only when that is RPF'(*,G) (4.5.7).
    def fired_sends(key, machine, did)
      kind, source, group = key
      return [] unless did.include?(:send_join) || did.include?(:send_join_rpt)
      return [message(kind, :join, source, group, machine.rpf)] unless kind == :sg_rpt

      to = rpf_prime_rpt(source, group)
      to == rpf_prime_star(group) ? [message(:sg_rpt, :join, source, group, to)] : []
    end

    # One entry of an upstream Join/Prune to rpf, or nil when RPF' is
    # NULL. A (*,G) entry names RP(G), all zeros when it is not known
    # (4.5.4); a Join(*,G) carries the Prune(S,G,rpt) entries of 4.5.6.
    def message(kind, how, source, group, rpf)
      return nil unless rpf && @interfaces.key?(rpf.interface)

      entry = case kind
              when :star_g then { source: @rp_set.rp(group) || zeros(group), wildcard: true, rpt: true }
              when :sg_rpt then { source: source, rpt: true }
              else source
              end
      joins = how == :join ? [entry] : []
      prunes = how == :prune ? [entry] : []
      prunes += periodic_prunes_rpt(group).map { { source: _1, rpt: true } } if kind == :star_g && how == :join
      Outgoing.new(rpf, group, joins, prunes)
    end

    # An upstream entry before pack makes it a Send.
    Outgoing = Data.define(:rpf, :group, :joins, :prunes)

    # The Prune(S,G,rpt) entries a Join(*,G) carries (4.5.6).
    def periodic_prunes_rpt(group)
      star = rpf_prime_star(group)
      rpt_keys.filter_map do |s, g|
        next unless g == group

        prune = if spt_bit(s, g) then star != rpf_prime(s, g)
                elsif inherited_olist_rpt(s, g).empty? then true
                else star != rpf_prime_rpt(s, g)
                end
        s if prune
      end.sort_by { IPAddr.new(_1).to_i }
    end

    # Upstream entries as one Join/Prune per RPF', a group set per
    # group, in the order they came; other actions first. An entry both
    # joined and pruned in one call, a periodic Join and then the Prune
    # when the last member left, keeps its last word.
    def pack(actions)
      outgoing, other = actions.partition { _1.is_a?(Outgoing) }
      sends = outgoing.group_by(&:rpf).map do |rpf, list|
        sets = list.group_by(&:group).map do |group, by|
          last = {}
          by.each do |o|
            o.joins.each { last.delete(_1); last[_1] = :join }
            o.prunes.each { last.delete(_1); last[_1] = :prune }
          end
          { group: "#{group}/#{IPAddr.new(group).ipv4? ? 32 : 128}",
            joins: last.select { _2 == :join }.keys, prunes: last.select { _2 == :prune }.keys }
        end
        src = @interfaces.fetch(rpf.interface).address
        Send.new(JoinPrune.new(upstream: rpf.address, holdtime: @holdtime, groups: sets), rpf.interface, src)
      end
      other + sends
    end

    def zeros(group)
      IPAddr.new(group).ipv4? ? '0.0.0.0' : '::'
    end

    # t_override: rand(0, Effective_Override_Interval(I)) (4.11).
    def t_override(iface)
      @random.rand * iface.neighbors.effective_override_interval
    end

    def t_override_for(rpf)
      iface = rpf && @interfaces[rpf.interface]
      iface ? t_override(iface) : 0
    end

    # t_suppressed: rand(1.1 * t_periodic, 1.4 * t_periodic) when
    # Suppression_Enabled(I), else 0 (4.11).
    def t_suppressed(iface)
      iface.neighbors.suppression_enabled? ? @period * (1.1 + (0.3 * @random.rand)) : 0
    end

    # [key, machine, side] for every machine with a timer: :down,
    # :up, :register and :keepalive.
    def timed
      machines.map { [*_1, :down] } +
        @up_star.map { |g, m| [[:star_g, nil, g], m, :up] } +
        @up_sg.map { |(s, g), m| [[:sg, s, g], m, :up] } +
        @up_rpt.map { |(s, g), m| [[:sg_rpt, s, g], m, :up] } +
        @reg.map { |(s, g), m| [[:sg, s, g], m, :register] } +
        @kat.map { |(s, g), m| [[:sg, s, g], m, :keepalive] } +
        assert_machines.map { [*_1, :assert] }
    end

    def up_row(kind, source, group, m)
      { kind: kind, source: source, group: group, state: m.state, rpf: m.rpf, join_timer: m.join_at }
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

    # Drops machines that hold nothing: downstream ones in NoInfo,
    # upstream ones NotJoined, and (S,G,rpt) ones that a fresh one would
    # stand for.
    def tidy
      [@star, @sg, @rpt].each do |table|
        table.each_value { |by| by.delete_if { |_i, m| m.no_info? } }
        table.delete_if { |_k, by| by.empty? }
      end
      @echoes.delete_if { |m, _| m.no_info? }
      @kat.delete_if { |_k, m| m.no_info? }
      @reg.delete_if { |_k, m| m.no_info? }
      [@assert_sg, @assert_star].each do |table|
        table.each_value { |by| by.delete_if { |_i, m| m.no_info? } }
        table.delete_if { |_k, by| by.empty? }
      end
      @up_star.delete_if { |_g, m| m.no_info? }
      @up_sg.delete_if { |_k, m| m.no_info? }
      @up_rpt.delete_if do |(s, g), m|
        m.state == UpstreamRpt::RPT_NOT_JOINED ||
          (m.state == UpstreamRpt::NOT_PRUNED && m.override_at.nil? && m.seen == fresh_rpt(s, g, true).seen)
      end
      # A packet seen counts while (S,G) holds state; last, once the
      # tables above have dropped theirs.
      @seen.select! { |k| @kat.key?(k) || @up_sg.key?(k) || @sg.key?(k) || @up_rpt.key?(k) }
    end
  end
end

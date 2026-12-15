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
require 'pim/codec'
require 'pim/message'
require 'pim/neighbors'
require 'pim/tree'
require 'pim/validation'
require 'pim/rp_set'
require 'pim/ssm'
require 'pim/producers'
require 'pim/daemon/config'
require 'pim/daemon/events'
require 'pim/daemon/deliver'

module PIM
  module Daemon
    # pim4rd's protocol state: a PIM::Neighbors per interface, one
    # PIM::Tree over them, the MRIB, and the events. It keeps no thread,
    # socket or clock of its own: the Runner calls it on its one thread
    # with what came, and it answers what the sockets must send
    # (CLAUDE.md, "Time and execution").
    #
    # Each call answers what the sockets and the kernel must do:
    # Multicast and Tree::Unicast for the sockets; Mfc, MfcGone and
    # Forwarded for the kernel (Kernel). The rest of what Neighbors and
    # Tree answer becomes events.
    #
    # The kernel's forwarding (docs/kernel.md, "What pim4rd forwards"):
    # - an entry per (S,G) the kernel asked about with an upcall, holding
    #   what Tree#forwarding says, and set again after every change;
    #   removed when Tree says none, or when no packet came for
    #   Keepalive_Period;
    # - a NOCACHE upcall naming a PIM interface is a packet for
    #   Tree#receive_data, its interface named; the kernel forwards it
    #   once its entry is set;
    # - a packet on a wrong VIF comes up whole, a WRVIFWHOLE after its
    #   WRONGVIF: a packet for receive_data, and forwarded from here on
    #   the olist of the Forward Tree answers, so the first packet on the
    #   source tree, which moves the entry, is not lost (4.2.2);
    # - an upcall naming the register VIF is no packet for Tree
    #   (docs/kernel.md);
    # - a WHOLEPKT, a packet for the register tunnel, is encapsulated in
    #   a Register, its TTL one less (4.4.1);
    # - a Register Tree forwards (Decapsulate) goes out from here, its
    #   inner packet on each interface, never through the kernel's
    #   register VIF, so 4.4.2's checks hold for each Register;
    # - every COUNT_PERIOD, an entry whose packets on its incoming VIF
    #   went up is a packet for receive_data: the Keepalive Timer runs on
    #   what the kernel forwarded. Packets on a wrong VIF are not;
    # - a NOCACHE that leaves no entry is held by the kernel for HELD
    #   seconds, and the source's packets make no other upcall meanwhile.
    #   When Tree comes to want them, as an SSM group's (S,G) Join before
    #   its first packet on the source tree, Core sets an entry that goes
    #   nowhere and deletes it, which lets the kernel go: the next packet
    #   makes a NOCACHE (docs/kernel.md, "A packet nobody wanted yet").
    class Core
      ALL_PIM_ROUTERS = '224.0.0.13'
      COUNT_PERIOD = 10
      HELD = 10

      # A message to send on interface to ALL-PIM-ROUTERS, from src.
      Multicast = Data.define(:interface, :message, :src) do
        def to_s = "send #{message} on #{interface} from #{src}"
      end

      # The kernel's entry for (source, group): in on iif, out on olist.
      Mfc = Data.define(:source, :group, :iif, :olist) do
        def to_s = "(#{source},#{group}) from #{iif} on [#{olist.join(', ')}]"
      end

      # The kernel's entry for (source, group), removed.
      MfcGone = Data.define(:source, :group) do
        def to_s = "(#{source},#{group}) removed"
      end

      # A Register's inner packet, forwarded out of interface (4.4.2).
      Forwarded = Data.define(:interface, :packet) do
        def to_s = "a Register's packet out of #{interface}"
      end

      # What Core set in the kernel for an entry, and what it last read
      # of its counters.
      Set = Struct.new(:iif, :olist, :packets, :good, :active_at, :spt)

      WARN = [Neighbors::NeighborDown, Neighbors::AddressConflict, Tree::Findings, Tree::MribUnavailable].freeze

      attr_reader :config, :tree, :neighbors, :events, :clock, :mrib, :producers

      # mrib: anything with Mrib's lookup, KernelMrib by default; with
      # changed, it is told when the kernel's routes change. producers:
      # KernelMrib's metric, told too. kernel: what reads the kernel's
      # entries, Kernel's counts and entries; none in a test that reads
      # nothing.
      def initialize(config:, clock:, mrib: nil, producers: nil, events: nil, random: Random.new, kernel: nil)
        @config = config
        @clock = clock
        @kernel = kernel
        @mfc = {}
        @count_at = nil
        @held = {}
        @released = {}
        @events = events || Events.new(clock: -> { clock.wall })
        @neighbors = {}
        @producers = producers || Producers.new(Producers::DEFAULT.merge(config.producers))
        @mrib = mrib || KernelMrib.new(preferences: KernelMrib::PREFERENCES.merge(config.preferences),
                                       metric: @producers,
                                       neighbor: ->(i, a) { @neighbors[i]&.neighbor?(a) || false })
        rps = RpSet.new
        config.static_rps.each { |r| rps.add(group: r[:group], rp: r[:rp], priority: r[:priority]) }
        @tree = Tree.new(rp_set: rps, ssm: config.ssm ? Ssm.new(config.ssm) : Ssm.new, mrib: @mrib, random: random,
                         **config.tree_options)
        config.interfaces.each do |name, i|
          n = Neighbors.new(interface: name, address: i.address, dr_priority: i.dr_priority,
                            hello_period: i.hello_period, holdtime: i.holdtime,
                            propagation_delay: i.propagation_delay, override_interval: i.override_interval,
                            secondary: i.secondary, random: random)
          @neighbors[name] = n
          @tree.add_interface(n, point_to_point: i.point_to_point)
        end
      end

      def now = @clock.now

      # The first Hellos, and the static joins.
      def start
        t = now
        out = @neighbors.flat_map { |name, n| from_neighbors(name, n.start(t)) }
        @config.static_joins.each { |j| @tree.local_include(j[:interface], j[:group], *j[:source]) }
        out + handle(@tree.refresh(t))
      end

      # A Hello with Holdtime 0 on each interface (4.3.1), so neighbors
      # forget this router at once.
      def stop
        t = now
        @neighbors.flat_map { |name, n| from_neighbors(name, n.stop(t)) }
      end

      # An IPv4 packet of protocol 103, its header included, received on
      # interface.
      def receive(interface, packet)
        n = @neighbors[interface] or return []
        ihl = (packet.getbyte(0) & 0x0f) * 4
        src = IPAddr.ntop(packet.byteslice(12, 4))
        dst = IPAddr.ntop(packet.byteslice(16, 4))
        return [] if mine?(src)

        message = begin
          Message.new(packet.byteslice(ihl..))
        rescue ArgumentError => e
          publish(:finding, "#{interface}: from #{src}, not a PIM message: #{e.message}", level: :warn, peer: src,
                                                                                            data: { interface: interface })
          return []
        end
        t = now
        case message
        # Tree checks what it reads; the Core checks a Hello, and a
        # message no machine reads (PIM-DM's, or a type too short).
        when Hello, Message::Unknown
          findings = Validation.check(message, src: src, dst: dst, neighbor: n.neighbor?(src))
          discard = Validation.discard?(findings, @config.policy) || message.is_a?(Message::Unknown)
          publish_action(Tree::Findings.new(interface, src, findings, discard), interface) unless findings.empty?
          discard ? [] : from_neighbors(interface, n.receive(message, src: src, now: t))
        when JoinPrune then handle(@tree.receive_join_prune(message, interface: interface, src: src, dst: dst, now: t))
        when Assert then handle(@tree.receive_assert(message, interface: interface, src: src, dst: dst, now: t))
        when Register then register(message, src, dst, t)
        when RegisterStop then handle(@tree.receive_register_stop(message, src: src, dst: dst, now: t))
        else []
        end
      end

      # The kernel's routes changed: the MRIB and the producers forget
      # what they read, and the trees run again on the new routes.
      def routes_changed
        @mrib.changed if @mrib.respond_to?(:changed)
        @producers.changed
        handle(@tree.refresh(now))
      end

      # An upcall from the kernel: type, the VIF's interface, the
      # packet's source and group, and for a WHOLEPKT the packet.
      def upcall(type, interface, source, group, packet = nil)
        t = now
        s = Tree.addr(source)
        g = Tree.addr(group)
        case type
        when :wholepkt
          return [] unless interface == Tree::REGISTER_VIF && packet

          p = Deliver.forwarded(packet) or return []
          register = @tree.encapsulate(p)
          register ? handle([register]) : []
        when :nocache
          out = interface == Tree::REGISTER_VIF ? [] : handle(@tree.receive_data(source: s, group: g, interface: interface, now: t))
          @held[[s, g]] = t + HELD unless @mfc.key?([s, g])
          out + sync([s, g])
        when :wrvifwhole
          return sync([s, g]) if interface == Tree::REGISTER_VIF || packet.nil?

          acts = @tree.receive_data(source: s, group: g, interface: interface, now: t)
          handle(acts) + sync([s, g]) + forward_whole(acts, packet)
        when :wrongvif then sync([s, g])
        else []
        end
      end

      def next_due = [*@neighbors.values.map(&:next_due), @tree.next_due, (@count_at unless @mfc.empty?)].compact.min

      def tick
        t = now
        out = []
        @neighbors.each { |name, n| out.concat(from_neighbors(name, n.tick(t))) if n.next_due && n.next_due <= t }
        out.concat(handle(@tree.tick(t))) if @tree.next_due && @tree.next_due <= t
        out.concat(count(t)) if @count_at && @count_at <= t && !@mfc.empty?
        out
      end

      # ---- The API's views. Times are seconds from now.

      def neighbors_view
        t = now
        @neighbors.flat_map do |name, n|
          n.neighbors.map do |nb|
            { interface: name, address: nb.address, uptime: span(t - nb.since), expires_in: nb.expires && span(nb.expires - t),
              holdtime: nb.holdtime, dr_priority: nb.dr_priority, genid: nb.genid, dr: n.dr == nb.address,
              propagation_delay: nb.propagation_delay, override_interval: nb.override_interval,
              tracking: nb.tracking, secondary: nb.secondary }
          end
        end
      end

      def interfaces_view
        t = now
        @neighbors.map do |name, n|
          { name: name, address: n.address, dr: n.dr, i_am_dr: n.i_am_dr?, dr_priority: n.dr_priority,
            genid: n.genid, neighbors: n.neighbors.size, hello_period: n.hello_period, holdtime: n.holdtime,
            hello_in: n.hello_at && span(n.hello_at - t), point_to_point: @config.interfaces[name].point_to_point,
            vif: @config.interfaces.keys.index(name) }
        end
      end

      def rp_view
        @tree.rp_set.mappings.map do |m|
          { group: "#{m.group}/#{m.group.prefix}", rp: m.rp, priority: m.priority, origin: m.origin,
            i_am_rp: mine?(m.rp) }
        end
      end

      # The RPF of address, or of every source and RP in use: the route,
      # the RPF interface and neighbor, the preference and metric, and
      # why one is unavailable.
      def rpf_view(address = nil)
        list = address ? [Tree.addr(address)] : in_use
        list.map { rpf_row(_1) }
      end

      # Each (*,G), (S,G) and (S,G,rpt) Tree holds state for, of group
      # when given.
      def mroutes_view(group = nil)
        g = group && Tree.addr(group)
        t = now
        rows = Hash.new { |h, k| h[k] = { kind: k[0], source: k[1], group: k[2] } }
        @tree.upstream.each do |u|
          rows[[u[:kind], u[:source], u[:group]]][:upstream] =
            { state: u[:state], rpf: u[:rpf]&.to_s,
              join_timer: at(u[:join_timer], t), override_timer: at(u[:override_timer], t) }.compact
        end
        @tree.downstream.each do |d|
          (rows[[d[:kind], d[:source], d[:group]]][:downstream] ||= []) <<
            { interface: d[:interface], state: d[:state], expiry: at(d[:expiry], t),
              prune_pending: at(d[:prune_pending], t) }.compact
        end
        @tree.asserts.each do |a|
          (rows[[a[:kind], a[:source], a[:group]]][:asserts] ||= []) <<
            { interface: a[:interface], state: a[:state], winner: a[:winner], metric: a[:metric]&.to_s,
              assert_timer: at(a[:assert_timer], t), yielded: a[:yielded] }.compact
        end
        @tree.registers.each do |r|
          rows[[:sg, r[:source], r[:group]]][:register] =
            { state: r[:state], rp: r[:rp], register_stop_timer: at(r[:register_stop_timer], t) }.compact
        end
        rows.values.select { g.nil? || _1[:group] == g }.map { decorate(_1) }
                    .sort_by { [_1[:group], _1[:source].to_s, _1[:kind].to_s] }
      end

      # Each entry Core set, beside the kernel's own: whether they agree,
      # and the kernel's counters. An entry of the kernel's that Core did
      # not set is listed too, unresolved ones with iif null.
      def mfc_view
        theirs = (@kernel&.entries || []).to_h { [[_1.source, _1.group], _1] }
        (@mfc.keys | theirs.keys).sort.map do |key|
          ours = @mfc[key]
          k = theirs[key]
          asked = ours && { iif: ours.iif, olist: ours.olist }
          kernel = k && { iif: k.iif, olist: k.olist, packets: k.packets, bytes: k.bytes, wrong_if: k.wrong_if }
          { source: key[0], group: key[1], asked: asked, kernel: kernel,
            same: !asked.nil? && !kernel.nil? && asked == kernel.slice(:iif, :olist) }
        end
      end

      def configuration = @config.to_hash

      private

      # A Register received: Tree checks it (4.4.2); its inner packet
      # goes out of each interface of a Decapsulate, its TTL one less.
      def register(message, src, dst, now)
        actions = @tree.receive_register(message, src: src, dst: dst, now: now)
        out = handle(actions)
        actions.grep(Tree::Decapsulate).each do |d|
          p = Deliver.forwarded(message.packet) or next
          out.concat(d.olist.map { Forwarded.new(_1, p) })
        end
        out
      end

      # A packet the kernel did not forward, out of each interface of the
      # Forward Tree answered for it, its TTL one less; into a Register
      # for the register tunnel.
      def forward_whole(actions, packet)
        p = Deliver.forwarded(packet) or return []
        actions.grep(Tree::Forward).flat_map do |f|
          f.olist.flat_map do |i|
            next [Forwarded.new(i, p)] unless i == Tree::REGISTER_VIF

            register = @tree.encapsulate(p)
            register ? handle([register]) : []
          end
        end
      end

      # The kernel's entries made to agree with Tree: each set entry, each
      # the kernel holds, and also, a key an upcall asked about.
      def sync(also = nil)
        t = now
        @held.reject! { |_, till| till <= t }
        @released.reject! { |_, till| till <= t }
        keys = @mfc.keys | @held.keys
        keys |= [also] if also
        keys.flat_map do |s, g|
          want = @tree.forwarding(s, g)
          have = @mfc[[s, g]]
          @held.delete([s, g]) if want
          if want.nil?
            next release(s, g) if !have && @held.key?([s, g])
            next [] unless have

            @mfc.delete([s, g])
            toward = have.spt ? s : (@tree.rp_set.rp(g) || 'an RP')
            if have.spt ? @tree.rpf_interface(s).nil? : @tree.rpf_interface_rp(g).nil?
              publish(:rpf_missing, "(#{s},#{g}): no route to #{toward}", level: :warn, data: { source: s, group: g })
            end
            gone(s, g)
          else
            spt = @tree.spt_bit(s, g)
            if spt && !have&.spt
              publish(:spt, "(#{s},#{g}) on the source tree, from #{want[0]}", data: { source: s, group: g, iif: want[0] })
            end
            same = have && [have.iif, have.olist] == want
            have.spt = spt if have
            next [] if same

            if have
              have.iif, have.olist = want
            else
              @count_at ||= now + COUNT_PERIOD
              @mfc[[s, g]] = Set.new(want[0], want[1], 0, 0, now, spt)
            end
            mfc = Mfc.new(s, g, *want)
            publish(:mfc, mfc.to_s, data: mfc.to_h)
            [mfc]
          end
        end
      end

      # A held key let go, once in HELD, when a packet on RPF_interface(S)
      # would now be forwarded: an entry that goes nowhere, set and
      # deleted.
      def release(source, group)
        key = [source, group]
        return [] if @released.key?(key) || @tree.rpf_interface(source).nil? || @tree.inherited_olist(source, group).empty?

        @held.delete(key)
        @released[key] = now + HELD
        publish(:mfc, "(#{source},#{group}) released: the kernel held its packets", data: { source: source, group: group })
        [Mfc.new(source, group, Tree::REGISTER_VIF, []), MfcGone.new(source, group)]
      end

      def gone(source, group)
        g = MfcGone.new(source, group)
        publish(:mfc, g.to_s, data: g.to_h)
        [g]
      end

      # The counters read: packets on an entry's incoming VIF since the
      # last read are a packet for Tree; an entry with no packet at all
      # for Keepalive_Period is removed, and the next packet asks again.
      def count(t)
        @count_at = t + COUNT_PERIOD
        out = []
        @mfc.to_a.each do |(s, g), e|
          c = @kernel&.counts(s, g)
          if c.nil?
            # The kernel lost it: asked again by the next packet.
            @mfc.delete([s, g])
            next
          end
          good = c.packets - c.wrong_if
          e.active_at = t if c.packets > e.packets
          if good > e.good && e.iif != Tree::REGISTER_VIF
            out.concat(handle(@tree.receive_data(source: s, group: g, interface: e.iif, now: t)))
          end
          e.packets = c.packets
          e.good = good
          next unless t - e.active_at >= @tree.keepalive_period && @mfc.key?([s, g])

          @mfc.delete([s, g])
          out.concat(gone(s, g))
        end
        out + sync
      end

      def mine?(address)
        a = Tree.addr(address)
        @neighbors.values.any? { _1.address == a || _1.secondary.include?(a) } || @config.addresses.include?(a)
      end

      def span(seconds) = seconds.round(1)

      def at(time, now) = time && span(time - now)

      def decorate(row)
        s = row[:source]
        g = row[:group]
        case row[:kind]
        when :star_g
          row.merge(rp: @tree.rp_set.rp(g), olist: @tree.immediate_olist_star(g))
        when :sg
          row.merge(spt_bit: @tree.spt_bit(s, g), olist: @tree.inherited_olist(s, g),
                    keepalive_timer: at(@tree.keepalive_timer(s, g), now))
             .compact
        else row.merge(olist: @tree.inherited_olist_rpt(s, g))
        end
      end

      # The sources of every (S,G) and (S,G,rpt), and the RP of every
      # group with state.
      def in_use
        rows = @tree.upstream + @tree.downstream
        sources = rows.map { _1[:source] }.compact
        rps = rows.map { @tree.rp_set.rp(_1[:group]) }.compact
        (sources + rps).map { Tree.addr(_1) }.uniq
      end

      def rpf_row(address)
        route = @mrib.lookup(address)
        row = { address: address, route: route&.to_s, interface: @tree.rpf_interface(address),
                neighbor: @tree.mrib_next_hop(address), pref: route&.pref, metric: route&.metric }
        row[:protocol] = route.protocol if route.respond_to?(:protocol)
        if route && (route.pref.nil? || route.metric.nil?)
          row[:unavailable] = route.respond_to?(:protocol) && @producers.errors[route.protocol] ||
                              'no preference or metric from this route\'s producer'
        end
        row[:unavailable] = 'no route' if route.nil?
        row
      end

      # What Neighbors answered on interface: its Sends as Multicast;
      # the rest as events, and to Tree, which moves on a neighbor that
      # came, went or restarted.
      def from_neighbors(interface, actions)
        out = []
        news = []
        actions.each do |a|
          if a.is_a?(Neighbors::Send)
            out << Multicast.new(interface, a.message, a.src)
          else
            news << a
            publish_action(a, interface)
          end
        end
        out.concat(handle(@tree.neighbors_changed(interface, news, now: now))) unless news.empty?
        out
      end

      # What Tree answered: its sends, and the rest as events. A Hello
      # goes first on an interface that has sent none, or whose
      # triggered Hello still waits (4.3.1, Neighbors#hello_first).
      def handle(actions)
        actions.flat_map do |a|
          publish_action(a)
          case a
          when Tree::Send
            hellos = @neighbors.fetch(a.interface).hello_first(now).map { Multicast.new(a.interface, _1.message, _1.src) }
            hellos + [Multicast.new(a.interface, a.message, a.src)]
          when Tree::Unicast then [a]
          else []
          end
        end + sync
      end

      KIND = {
        Neighbors::NeighborUp => :neighbor, Neighbors::NeighborDown => :neighbor,
        Neighbors::NeighborRestart => :neighbor, Neighbors::AddressConflict => :neighbor,
        Neighbors::DrChange => :dr, Tree::UpstreamChange => :mroute, Tree::DownstreamChange => :mroute,
        Tree::RegisterChange => :register, Tree::AssertChange => :assert, Tree::MribUnavailable => :mrib_unavailable,
        Tree::Findings => :finding
      }.freeze

      SENT = { JoinPrune => :join_prune, Assert => :assert, Register => :register, RegisterStop => :register }.freeze

      def publish_action(a, interface = nil)
        kind, data = if a.is_a?(Tree::Send) || a.is_a?(Tree::Unicast)
                       k = SENT[a.message.class] or return
                       [k, a.to_h.except(:message).merge(message: plain(a.message.to_hash))]
                     else
                       k = KIND[a.class] or return
                       [k, plain(a.to_h.merge(interface ? { interface: interface } : {}))]
                     end
        # The router the event is about: a neighbor, a finding's sender,
        # a Join/Prune's upstream neighbor, a unicast's destination.
        peer = if a.is_a?(Tree::Findings) || kind == :neighbor then data[:address] || data[:src]
               elsif a.is_a?(Tree::Unicast) then a.dst.to_s
               elsif a.is_a?(Tree::Send) && a.message.is_a?(JoinPrune) then a.message.upstream.to_s
               end
        text = interface ? "#{interface}: #{a}" : a.to_s
        publish(kind, text, level: WARN.include?(a.class) ? :warn : :info, peer: peer, data: data)
      end

      def publish(kind, message, level: :info, peer: nil, data: {})
        @events.publish(kind, message, level: level, peer: peer, data: data)
      end

      # JSON's values: binary octets as hex, an object as its text.
      def plain(v)
        case v
        when Hash then v.transform_values { plain(_1) }
        when Array then v.map { plain(_1) }
        when String then v.encoding == Encoding::BINARY ? Codec.hex(v) : v
        when Symbol, Integer, Float, true, false, nil then v
        else v.to_s
        end
      end
    end
  end
end

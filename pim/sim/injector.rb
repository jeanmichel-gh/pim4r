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

require 'pim4r'
require 'pim/behaviour'
require 'pim/daemon/config'
require 'pim/daemon/core'
require 'pim/daemon/events'
require 'pim/sim/igmp'
require 'pim/sim/igmp_io'

module PIM
  module Sim
    # A request the caller can fix: HTTP 400.
    class Refused < ArgumentError; end
    # A state that refuses it for now, a neighbor already running: HTTP 409.
    class Busy < StandardError; end

    # Octets sent as they are, where a Message would go: Io encodes it.
    Raw = Data.define(:octets) do
      def encode(src: nil, dst: nil) = octets
    end

    # What pim4r-sim does (routescope docs/design/pim-sm.md, "The
    # injector, pim4r-sim"): act as one PIM neighbor on one interface,
    # well behaved or on a Behaviour script, and send what a well
    # behaved neighbor never would: any message, each Fault catalog
    # entry, Joins and Prunes of its own, kept up or once, and Registers
    # as a DR would send them.
    #
    # The neighbor is pim4rd's Core, so it says Hello, takes part in the
    # DR election and the Asserts, and follows the BSR as pim4rd does;
    # it has no kernel, so it forwards nothing. It is the Runner's core,
    # as pim4rd's: the Runner owns the one thread, the sockets push to
    # it, the HTTP API calls act on it. So it answers the Core's calls
    # (receive, tick, next_due, routes_changed, upcall, stop) with socket
    # actions, and #sockets stands for the Io the Runner writes to; the
    # Io comes with the neighbor, from make_io.
    class Injector
      include Igmp

      # A Behaviour script's keys, in neighbor and behave.
      SCRIPT = %w[after period group source upstream rp priority bsr_address].freeze
      # The neighbor's keys from pim4rd's file, for its one interface and
      # the router.
      INTERFACE = %w[dr_priority hello_period holdtime].freeze
      ROUTER = %w[addresses static_rps ssm candidate_bsr candidate_rp].freeze
      # action => the body keys it takes. Unknown keys are refused by name.
      ACTIONS = {
        'neighbor' => %w[interface address] + INTERFACE + ROUTER + %w[behaviour] + SCRIPT,
        'behave' => %w[name] + SCRIPT,
        'bsr' => %w[candidate_bsr candidate_rp],
        'send' => %w[message octets to],
        'fault' => %w[case to],
        'join' => %w[group source rpt prune upstream keep holdtime],
        'register' => %w[source group rp count interval null border],
        'stop' => %w[script joins registers igmp]
      }.merge(Igmp::ACTIONS).freeze
      EVENT_KINDS = %i[neighbor behave bsr send fault join register received stop igmp].freeze
      # The messages received kept for /api/received.
      KEPT = 100
      # A kept Join/Prune is sent again every t_periodic, with a
      # holdtime of 3.5 times it (RFC 7761 4.11).
      PERIODIC = 60
      HOLDTIME = 210
      UDP = 17

      attr_reader :clock, :events, :sockets

      # make_io: called with interfaces: and push:, answers an Io not
      # started. make_igmp_io: called with interface: and push:, answers
      # an IgmpIo not started. make_mrib: answers the neighbor's MRIB, nil
      # for pim4rd's own, the kernel's routes. random: the neighbor's, for
      # its GenID and its timers, and the IGMP hosts'.
      def initialize(clock:, make_io:, push: ->(_job) {}, make_mrib: -> {}, random: Random.new, events: nil,
                     make_igmp_io: ->(**o) { IgmpIo.new(**o) })
        @clock = clock
        @make_io = make_io
        @make_igmp_io = make_igmp_io
        @make_mrib = make_mrib
        @push = push
        @random = random
        @events = events || Daemon::Events.new(clock: -> { clock.wall }, kinds: EVENT_KINDS)
        @started = now
        @neighbor = nil
        @sockets = Sockets.new(self)
        reset_counts
        igmp_reset
      end

      def now = @clock.now
      def io = @neighbor&.dig(:io)
      def core = @neighbor&.dig(:core)

      # ---- the Runner's core

      # An IPv4 packet of protocol 103, its header included.
      def receive(interface, packet)
        record(packet)
        call { _1.receive(interface, packet) }
      end

      def upcall(*) = []
      def routes_changed = call(&:routes_changed)

      def next_due
        [@neighbor && @neighbor[:runner].next_due, *@joins.map { _1[:at] }, *@registers.map { _1[:at] },
         igmp_next_due].compact.min
      end

      def tick
        out = []
        @joins.each do |j|
          next if j[:at] > now

          out << join_send(j)
          j[:at] = now + PERIODIC
        end
        @registers.each do |r|
          next if r[:at] > now

          out << register_send(r)
          r[:left] -= 1
          r[:at] = now + r[:interval]
        end
        @registers.reject! { _1[:left].zero? }
        due = @neighbor && @neighbor[:runner].next_due
        out = count(out)
        out + (due && due <= now ? call(&:tick) : []) + igmp_tick
      end

      # The Runner's stop: the hosts' leaves and the neighbor's goodbye.
      def stop
        igmp_stop
        @neighbor ? stop_neighbor : []
      end

      # ---- the API

      def act(action, body)
        keys = ACTIONS.fetch(action) { raise Refused, "unknown action #{action}; one of #{ACTIONS.keys.join(', ')}" }
        unknown = body.keys - keys
        raise Refused, "#{action} takes #{keys.join(', ')}; not #{unknown.join(', ')}" unless unknown.empty?

        __send__("do_#{action}", body)
      end

      def status
        igmp = { hosts: @igmp[:hosts].size, interfaces: @igmp[:ios].keys } unless @igmp[:ios].empty?
        { version: PIM::VERSION, uptime: (now - @started).round(1), neighbor: neighbor_row, igmp: igmp }.compact
      end

      def sent = deep_dup(@sent)

      def received = deep_dup(@received).merge(last: @last.dup)

      def catalog
        { actions: ACTIONS,
          faults: Fault.catalog.map { |e| e.except(:build, :context) },
          behaviours: Behaviour::SCRIPTS.map do |name, (does, expect, rfc)|
            { name: name, description: does, expect: expect, rfc: "RFC #{rfc}", needs: Behaviour::NEEDS.fetch(name, []) }
          end,
          igmp_faults: IGMP::Fault.catalog.map do |e|
            e.slice(:name, :finding, :description, :action, :escalate, :rfc).merge(receiver: IGMP::Fault.role(e[:name])).compact
          end,
          igmp_behaviours: IGMP::Behaviour.names.map { Igmp.behaviour_row(_1) } }
      end

      # The sequence of its last event, 0 before any.
      def event_seq = @events.seq

      def events_since(params)
        n = Integer(params.fetch('since', 0))
        { seq: @events.seq, events: @events.since(n).map(&:to_h) }
      rescue ArgumentError
        raise Refused, "since: #{params['since'].inspect} is not a sequence number"
      end

      private

      # ---- actions

      def do_neighbor(b)
        raise Busy, "a neighbor is running as #{@neighbor[:address]} on #{@neighbor[:interface]}; stop it first" if @neighbor

        interface = text(b, 'interface')
        address = ipv4(b, 'address')
        file = { 'interfaces' => { interface => b.slice(*INTERFACE).merge('address' => address) } }.merge(b.slice(*ROUTER))
        config = begin
          Daemon::Config.new(file)
        rescue Daemon::Config::Error => e
          raise Refused, e.message
        end
        core = Daemon::Core.new(config: config, clock: @clock, mrib: @make_mrib.call, random: @random)
        name = b.key?('behaviour') ? script(b['behaviour']) : nil
        runner = name ? behaviour(name, core, b) : core
        io = @make_io.call(interfaces: { interface => address }, push: @push)
        begin
          io.start
        rescue SystemCallError => e
          io.close
          raise Busy, "cannot open PIM's socket on #{interface}: #{e.message}"
        end
        @neighbor = { core: core, runner: runner, behaviour: name, interface: interface, address: address, io: io,
                      body: b.reject { |k, _| k == 'behaviour' || SCRIPT.include?(k) } }
        @events.publish(:neighbor, "neighbor #{address} on #{interface}#{" as #{name}" if name}",
                        data: { interface: interface, address: address, behaviour: name }.compact)
        @sockets.act(count(runner.start))
        neighbor_row
      end

      def do_behave(b)
        n = neighbor!
        raise Busy, "#{n[:behaviour]} is running; stop it first" if n[:behaviour]

        name = script(b['name'])
        s = behaviour(name, n[:core], b)
        n[:runner] = s
        n[:behaviour] = name
        @events.publish(:behave, "behave #{name}: #{s.description}", data: { name: name })
        @sockets.act(count(s.adopt))
        { behaviour: name, description: s.description, expect: s.expect, rfc: s.rfc }
      end

      # The neighbor started again as a candidate BSR or RP, or neither:
      # a Core's candidacy is its file's. So it says goodbye and comes
      # back with a new GenID, its kept Joins and Registers kept.
      def do_bsr(b)
        n = neighbor!
        raise Busy, "#{n[:behaviour]} is running; stop it first" if n[:behaviour]

        body = n[:body].except('candidate_bsr', 'candidate_rp').merge(b.compact)
        stop_neighbor(event: false)
        row = do_neighbor(body)
        @events.publish(:bsr, "neighbor #{n[:address]} again, #{bsr_words(b)}", data: b)
        row
      end

      # Ends the neighbor: a candidate's withdrawal, its Hellos with
      # Holdtime 0; its socket closes. With script: true, only its script,
      # and the Core goes on; with joins: or registers:, only those kept;
      # with igmp: true, only the IGMP hosts, each leaving its groups.
      def do_stop(b)
        if b['script'] || b['joins'] || b['registers'] || b['igmp']
          out = {}
          out[:igmp] = igmp_stop if b['igmp']
          if b['joins']
            out[:joins] = @joins.size
            @joins.clear
          end
          if b['registers']
            out[:registers] = @registers.size
            @registers.clear
          end
          if b['script'] && @neighbor && (name = @neighbor[:behaviour])
            @neighbor[:runner] = @neighbor[:core]
            @neighbor[:behaviour] = nil
            out[:script] = name
          end
          @events.publish(:stop, "stopped #{out.map { "#{_1} #{_2}" }.join(', ')}", data: out) unless out.empty?
          return { stopped: out }
        end
        return { stopped: nil } unless @neighbor

        address = @neighbor[:address]
        @sockets.act(stop_neighbor)
        { stopped: 'neighbor', address: address }
      end

      # One message, any field: message, a hash as to_hash gives it, or
      # octets, hex as they are. It goes to ALL-PIM-ROUTERS on the
      # interface, unless to: names an address, which a Register, a
      # Register-Stop and a C-RP-Adv need.
      def do_send(b)
        n = neighbor!
        given = %w[message octets].select { b.key?(_1) }
        raise Refused, "send takes one of message or octets; got #{given.empty? ? 'none' : given.join(', ')}" unless given.size == 1

        to = b.key?('to') ? ipv4(b, 'to') : Message::ALL_PIM_ROUTERS
        octets = if b.key?('octets')
                   hex(b['octets'])
                 else
                   m = Message.new(codec(b['message']))
                   if to == Message::ALL_PIM_ROUTERS && Validation::UNICAST.any? { m.is_a?(_1) }
                     raise Refused, "a #{m.class.title} goes to an address: give to"
                   end

                   m.encode(src: n[:address], dst: to)
                 end
        @sockets.act([out(n, to, octets)])
        @sent[:send] += 1
        @events.publish(:send, "send #{octets.bytesize} octets to #{to}", data: { to: to, octets: octets.bytesize })
        { sent: 1, to: to, octets: octets.bytesize, hex: octets.unpack1('H*'), type: type_of(octets) }
      rescue ArgumentError, KeyError, TypeError => e
        raise Refused, e.message
      end

      # One catalog entry from the neighbor to the receiver, to:, which
      # the entries name in their messages: to ALL-PIM-ROUTERS, or where
      # the entry says. Answers what the RFC expects of the receiver.
      def do_fault(b)
        n = neighbor!
        name = b['case'].to_s.to_sym
        raise Refused, "case #{b['case'].inspect}: one of #{Fault.names.join(', ')}" unless Fault.names.include?(name)

        receiver = ipv4(b, 'to')
        e = Fault.entry(name)
        dst = Fault.destination(name, receiver: receiver)
        octets = Fault.build(name, peer: n[:address], receiver: receiver).encode(src: n[:address], dst: dst)
        @sockets.act([out(n, dst, octets)])
        @sent[:faults][name] += 1
        @events.publish(:fault, "fault #{name} to #{dst}", data: { case: name, to: dst })
        { case: name, finding: e[:finding], action: e[:action], escalate: e[:escalate], rfc: e[:rfc], sent: 1,
          to: dst }.compact
      end

      # A Join or Prune of the neighbor's own, beside what its Core
      # sends: for (*,G) without source, its RP from rp: or the Core's
      # RP(G); for (S,G) with source; (S,G,rpt) with rpt. Once, or with
      # keep: true every t_periodic until stop joins:.
      def do_join(b)
        n = neighbor!
        group = ipv4(b, 'group')
        upstream = ipv4(b, 'upstream')
        source = b.key?('source') ? ipv4(b, 'source') : nil
        rpt = b['rpt'] ? true : false
        raise Refused, 'rpt needs source: it is (S,G,rpt)' if rpt && source.nil?

        entry = if source.nil?
                  rp = n[:core].tree.rp_set.rp(group) or raise Busy, "no RP for #{group}: give source, or map an RP"
                  { source: rp.to_s, wildcard: true, rpt: true }
                elsif rpt then { source: source, rpt: true }
                else source
                end
        holdtime = b.key?('holdtime') ? number(b, 'holdtime', 0..0xffff) : HOLDTIME
        j = { group: group, entry: entry, prune: b['prune'] ? true : false, upstream: upstream, holdtime: holdtime,
              at: now + PERIODIC }
        @sockets.act(count([join_send(j)]))
        @joins << j if b['keep']
        what = "#{j[:prune] ? 'Prune' : 'Join'}#{label(entry, group)} to #{upstream}"
        @events.publish(:join, "#{what}#{', kept' if b['keep']}", data: { group: group, source: source, rpt: rpt,
                                                                          prune: j[:prune], upstream: upstream, keep: b['keep'] ? true : false })
        { sent: 1, what: what, kept: b['keep'] ? true : false }
      end

      # Registers as a DR sends them: count packets from source to group,
      # each encapsulated to rp, the first now, then one every interval
      # seconds; with null:
      # true, Null-Registers. What the RP answers is in /api/received.
      def do_register(b)
        neighbor!
        r = { source: ipv4(b, 'source'), group: ipv4(b, 'group'), rp: ipv4(b, 'rp'),
              left: b.key?('count') ? number(b, 'count', 1..100_000) : 1,
              interval: b.key?('interval') ? seconds(b, 'interval') : 1.0,
              null: b['null'] ? true : false, border: b['border'] ? true : false, seq: 0 }
        r[:at] = now
        asked = r[:left]
        @registers << r
        @events.publish(:register, "#{r[:null] ? 'Null-' : ''}Registers (#{r[:source]},#{r[:group]}) to #{r[:rp]}: #{asked}",
                        data: r.slice(:source, :group, :rp, :left, :interval, :null))
        @sockets.act(tick)
        { registers: asked, interval: r[:interval], to: r[:rp] }
      end

      # ---- what goes out

      # The neighbor's runner called, what it sends counted.
      def call
        return [] unless @neighbor

        count(yield(@neighbor[:runner]))
      end

      def out(n, to, octets)
        if to == Message::ALL_PIM_ROUTERS then Daemon::Core::Multicast.new(n[:interface], Raw.new(octets), n[:address])
        else Tree::Unicast.new(Raw.new(octets), to, n[:address])
        end
      end

      def join_send(j)
        n = @neighbor
        group = { group: "#{j[:group]}/32" }
        group[j[:prune] ? :prunes : :joins] = [j[:entry]]
        Daemon::Core::Multicast.new(n[:interface], JoinPrune.new(upstream: j[:upstream], holdtime: j[:holdtime],
                                                                 groups: [group]), n[:address])
      end

      def register_send(r)
        r[:seq] += 1
        packet = r[:null] ? Register.dummy_header(source: r[:source], group: r[:group]) : data(r[:source], r[:group], r[:seq])
        Tree::Unicast.new(Register.new(null: r[:null], border: r[:border], packet: packet), r[:rp], @neighbor[:address])
      end

      # An IPv4 packet from source to group, UDP to port 5001, its payload
      # "pim4r-sim N": what a Register carries whole.
      def data(source, group, seq)
        payload = "pim4r-sim #{seq}".b
        udp = [5001, 5001, 8 + payload.bytesize, 0].pack('nnnn') + payload
        header = [0x45, 0, 20 + udp.bytesize, seq & 0xffff, 0, 64, UDP, 0].pack('CCnnnCCn') +
                 IPAddr.new(source).hton + IPAddr.new(group).hton
        header[10, 2] = [Codec.checksum(header)].pack('n')
        header + udp
      end

      def stop_neighbor(event: true)
        n = @neighbor
        sends = count(n[:core].stop)
        n[:io].act(sends)
        n[:io].close
        @neighbor = nil
        @events.publish(:stop, "neighbor #{n[:address]} stopped", data: { address: n[:address] }) if event
        []
      end

      def count(actions)
        actions.each do |a|
          next unless a.is_a?(Daemon::Core::Multicast) || a.is_a?(Tree::Unicast)

          name = a.message.is_a?(Raw) ? type_of(a.message.octets) : a.message.name
          @sent[:messages][name] += 1
        end
        actions
      end

      # ---- what comes in

      def record(packet)
        ihl = (packet.getbyte(0) & 0x0f) * 4
        src = IPAddr.ntop(packet.byteslice(12, 4))
        dst = IPAddr.ntop(packet.byteslice(16, 4))
        m = begin
          Message.new(packet.byteslice(ihl..))
        rescue ArgumentError
          nil
        end
        name = m ? m.name || "type #{m.type}" : :unparsed
        @received[:messages][name] += 1
        row = { time: @clock.wall.round(3), from: src, to: dst, type: name }
        if m.is_a?(RegisterStop)
          h = m.to_hash
          stop = { from: src, source: h[:source].to_s, group: h[:group].to_s.split('/').first }
          @received[:register_stops] << stop
          @received[:register_stops].shift while @received[:register_stops].size > KEPT
          row.merge!(stop.slice(:source, :group))
          @events.publish(:received, "Register-Stop (#{stop[:source]},#{stop[:group]}) from #{src}", data: stop)
        end
        @last << row
        @last.shift while @last.size > KEPT
      rescue StandardError
        @received[:messages][:unparsed] += 1
      end

      def reset_counts
        @sent = { messages: Hash.new(0), send: 0, faults: Hash.new(0) }
        @received = { messages: Hash.new(0), register_stops: [] }
        @last = []
        @joins = []
        @registers = []
      end

      def type_of(octets)
        Message.new(octets).name || 'unknown'
      rescue ArgumentError
        'unparsed'
      end

      # ---- reading the body

      def neighbor!
        @neighbor or raise Refused, 'no neighbor: POST /api/neighbor first'
      end

      def neighbor_row
        return nil unless @neighbor

        n = @neighbor
        c = n[:core]
        { interface: n[:interface], address: n[:address], behaviour: n[:behaviour],
          dr: c.neighbors.fetch(n[:interface]).dr, neighbors: c.neighbors_view.map { _1.slice(:address, :dr_priority, :genid, :dr) },
          bsr: c.bsr_view.slice(:state, :bsr), rps: c.rp_view,
          joins: @joins.map { "#{_1[:prune] ? 'Prune' : 'Join'}#{label(_1[:entry], _1[:group])} to #{_1[:upstream]}" },
          registers: @registers.map { _1.slice(:source, :group, :rp, :left, :null) } }.compact
      end

      def label(entry, group)
        case entry
        when String then "(#{entry},#{group})"
        else entry[:wildcard] ? "(*,#{group}) RP #{entry[:source]}" : "(#{entry[:source]},#{group},rpt)"
        end
      end

      def behaviour(name, core, b)
        opts = {}
        opts[:after] = seconds(b, 'after', zero: true) if b.key?('after')
        opts[:period] = seconds(b, 'period') if b.key?('period')
        %w[group source upstream rp].each { |k| opts[k.to_sym] = ipv4(b, k) if b.key?(k) }
        opts[:priority] = number(b, 'priority', 0..Codec::U32) if b.key?('priority')
        opts[:address] = ipv4(b, 'bsr_address') if b.key?('bsr_address')
        Behaviour.new(name, core: core, **opts)
      rescue ArgumentError => e
        raise Refused, e.message
      end

      def script(name)
        n = name.to_s.to_sym
        raise Refused, "behaviour #{name.inspect}: one of #{Behaviour::SCRIPTS.keys.join(', ')}" unless Behaviour::SCRIPTS.key?(n)

        n
      end

      def bsr_words(b)
        words = []
        words << "C-BSR #{b['candidate_bsr']['address']}" if b['candidate_bsr'].is_a?(Hash)
        words << "C-RP #{b['candidate_rp']['address']}" if b['candidate_rp'].is_a?(Hash)
        words.empty? ? 'no candidate' : words.join(' and ')
      end

      # JSON to the codec's hash: Symbol keys; a type given by name
      # becomes a Symbol; packet, body and trailer, octets, come as hex.
      HEX_KEYS = %i[packet body trailer].freeze
      NAME_KEYS = %i[type].freeze

      def codec(v, key = nil)
        case v
        when Hash then v.to_h { |k, x| [k.to_sym, codec(x, k.to_sym)] }
        when Array then v.map { codec(_1) }
        when String
          return hex(v) if HEX_KEYS.include?(key)
          return v.to_sym if NAME_KEYS.include?(key) && v.match?(/\A[a-z_]+\z/)

          v
        else v
        end
      end

      def hex(text)
        t = text.to_s.delete(' ')
        raise Refused, "#{text.inspect} is not hex" unless t.match?(/\A(\h\h)*\z/)

        [t].pack('H*')
      end

      def text(b, key)
        v = b[key]
        raise Refused, "#{key} is required" if v.nil? || v.to_s.empty?

        v.to_s
      end

      def ipv4(b, key)
        v = text(b, key)
        a = IPAddr.new(v)
        raise Refused, "#{key}: #{v.inspect} is not an IPv4 address" unless a.ipv4? && !v.include?('/')

        a.to_s
      rescue IPAddr::Error
        raise Refused, "#{key}: #{v.inspect} is not an IPv4 address"
      end

      def number(b, key, range)
        v = b[key]
        raise Refused, "#{key}: #{v.inspect} is not an integer in #{range}" unless v.is_a?(Integer) && range.cover?(v)

        v
      end

      # A number of seconds, more than 0; or 0 too with zero: true.
      def seconds(b, key, zero: false)
        v = b[key]
        ok = v.is_a?(Numeric) && (zero ? !v.negative? : v.positive?)
        raise Refused, "#{key}: #{v.inspect} is not a number of seconds" unless ok

        v.to_f
      end

      def deep_dup(o)
        case o
        when Hash then o.to_h { [_1, deep_dup(_2)] }
        when Array then o.map { deep_dup(_1) }
        else o
        end
      end

      # The Runner's io: the neighbor's Io, when there is a neighbor.
      class Sockets
        def initialize(injector) = @injector = injector

        # IGMP's packets to their interface's IgmpIo, the rest to the
        # neighbor's Io. A host's v1 or v2 Report, once sent, is heard by
        # the other hosts, and what they send then goes out the same way.
        # A packet that fails to go stops none of the others, since their
        # hosts' timers are spent: each is tried, then the first error is
        # raised, for the Runner's log or the action's answer.
        def act(actions)
          igmp, pim = Array(actions).partition { _1.is_a?(Igmp::Out) }
          heard = []
          errors = []
          igmp.each do |o|
            io = @injector.igmp_io(o.interface) or next
            begin
              io.act([o])
            rescue StandardError => e
              errors << e
              next
            end
            heard.concat(@injector.igmp_sent(o)) if o.heard
          end
          attempt(errors) { @injector.io&.act(pim) } unless pim.empty?
          attempt(errors) { act(heard) } unless heard.empty?
          raise errors.first unless errors.empty?

          nil
        end

        private

        def attempt(errors)
          yield
        rescue StandardError => e
          errors << e
        end
      end
    end
  end
end

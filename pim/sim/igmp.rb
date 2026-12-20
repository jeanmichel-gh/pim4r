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
require 'igmp'

module PIM
  module Sim
    # pim4r-sim's IGMP (routescope docs/design/igmp.md, "In pim4r-sim"):
    # simulated hosts, each an IGMP::Host with an address of its own on
    # an interface, joined and left from the API; and any IGMP packet,
    # or a Fault catalog entry, sent on an interface. Part of the
    # Injector, on the Runner's thread, beside the PIM neighbor and
    # without it.
    #
    # Each interface has an IgmpIo, opened by the first action on it.
    # What the hosts hear comes in as the Runner's :igmp job, through
    # receive_igmp; what they send goes out as Out actions, which the
    # Injector's Sockets hand to the interface's IgmpIo.
    #
    # Behaviours (IGMP::Behaviour) run on the hosts here, or as a router
    # of their own at an address on an interface: that router hears the
    # wire and the hosts here, and they hear it.
    module Igmp
      # An IPv4 packet, its header as it is, out of interface. heard: the
      # message of a host or a router script, which the others on
      # interface hear once the socket has sent it (igmp_sent).
      Out = Data.define(:interface, :packet, :heard) do
        def initialize(interface:, packet:, heard: nil) = super
      end

      # action => the body keys it takes.
      ACTIONS = {
        'igmp_hosts' => %w[interface address count],
        'igmp_join' => %w[group sources exclude leave hosts],
        'igmp_send' => %w[interface message octets from to ttl router_alert],
        'igmp_fault' => %w[case interface from],
        'igmp_behave' => %w[name stop hosts interface address group sources suppress count changes period]
      }.freeze
      # igmp_behave's keys a script takes beyond those it needs: a host
      # script's hosts, else every host here.
      BEHAVE_TAKES = { churn: %i[hosts count changes period], query_storm: %i[suppress period], crowd: %i[count] }.freeze

      # The catalog's row of a behaviour: the keys of igmp_behave it needs
      # and those it takes. A router script, and crowd, at an address on
      # an interface; a host script on the hosts here.
      def self.behaviour_row(name)
        b = IGMP::Behaviour::SCRIPTS.fetch(name)
        needs = IGMP::Behaviour::NEEDS.fetch(name)
        role = IGMP::Behaviour.role(name)
        needs = role == :router || name == :crowd ? %i[interface address] + (needs - %i[address]) : needs - %i[hosts]
        takes = BEHAVE_TAKES.fetch(name) { role == :router ? [] : %i[hosts] }
        { name: name, role: role, description: b[1], expect: b[2], rfc: "RFC #{b[3]}", needs: needs, takes: takes }
      end

      # The host scripts that set their hosts' version until stopped:
      # one at a time on a host, since each stop gives v3 back.
      VERSION_SCRIPTS = %i[old_host old_v1_host ssm_v2].freeze

      # The most hosts on one pim4r-sim.
      MAX_HOSTS = 1000
      MULTICAST = IPAddr.new('224.0.0.0/4')
      # JSON to the codec's hash, as the Injector's codec: these keys
      # come as hex.
      HEX = %i[body trailer aux].freeze

      # ---- the Runner's core

      # An IPv4 packet of protocol 2 heard on interface: each host there
      # takes a Query, or another host's v1 or v2 Report, as a host
      # checks it (Validation, role :host).
      # A router script's router takes any message, as a router checks it
      # (role :router). A packet dropped by every member here is counted
      # as dropped once.
      def receive_igmp(interface, packet)
        ihl = (packet.getbyte(0) & 0x0f) * 4
        src = IPAddr.ntop(packet.byteslice(12, 4))
        dst = IPAddr.ntop(packet.byteslice(16, 4))
        hosts = igmp_hosts_on(interface)
        routers = igmp_routers_on(interface)
        return [] if (hosts.empty? && routers.empty?) || igmp_member?(src)

        m = IGMP::Message.new(packet.byteslice(ihl..))
        @igmp[:received][igmp_kind(m)] += 1
        ra = router_alert?(packet, ihl)
        out = []
        taken = false
        { host: hosts, router: routers }.each do |role, members|
          next if members.empty?
          next if IGMP::Validation.drop?(IGMP::Validation.check(m, src: src, dst: dst, router_alert: ra, role: role))

          taken = true
          members.each do |x|
            out.concat(role == :host ? igmp_out(x, x[:host].receive(m, src: src, now: now)) : igmp_acts(x, x[:behaviour].receive(m, src: src, now: now)))
          end
        end
        @igmp[:received][:dropped] += 1 unless taken
        out
      rescue ArgumentError
        @igmp[:received][:unparsed] += 1
        []
      end

      def igmp_next_due
        [*@igmp[:hosts].each_value.map { _1[:host].next_due },
         *@igmp[:behaviours].each_value.map { _1[:behaviour].next_due }].compact.min
      end

      def igmp_tick
        out = @igmp[:hosts].each_value.flat_map do |h|
          due = h[:host].next_due
          due && due <= now ? igmp_out(h, h[:host].tick(now)) : []
        end
        @igmp[:behaviours].values.each do |r|
          due = r[:behaviour].next_due
          next unless due && due <= now

          out.concat(igmp_acts(r, r[:behaviour].tick(now)))
          igmp_done(r) if r[:behaviour].done?
        end
        out
      end

      # Every host leaves its groups, its State-Change Reports sent once,
      # and the interfaces' sockets close. A Leave is sent if it can be:
      # one that fails, an interface gone down, is an event, and the
      # other hosts still leave and the sockets still close.
      def igmp_stop
        n = @igmp[:hosts].size
        @igmp[:behaviours].keys.each do |name|
          igmp_unbehave(name)
        rescue StandardError
          nil
        end
        @igmp[:hosts].each_value do |h|
          h[:host].state.keys.each { igmp_depart(h, _1) }
        end
        n
      ensure
        @igmp[:ios].each_value do |io|
          io.close
        rescue StandardError
          nil
        end
        igmp_reset
      end

      # ---- the API's read

      # GET /api/igmp/hosts: each host, its compatibility mode and its
      # interface records (3.2).
      def igmp_hosts
        { hosts: @igmp[:hosts].values.map do |h|
          host = h[:host]
          { address: host.address, interface: h[:interface], compatibility: host.compatibility,
            groups: host.state.sort_by { |g, _| IPAddr.new(g).to_i }.map do |g, r|
              { group: g, mode: r.mode.to_s, sources: r.sources }
            end }
        end,
          behaviours: @igmp[:behaviours].map { |name, r| igmp_behaviour_row(name, r) },
          sent: @igmp[:sent].dup, received: @igmp[:received].dup }
      end

      def igmp_io(interface) = @igmp[:ios][interface]

      # What the others on its interface do on hearing an Out's message,
      # once its socket has sent it: the LAN carries it to them (RFC 2236
      # 3), while the socket does not give back what it sent, and
      # receive_igmp leaves out the packets of members here. A message
      # not sent was heard by no one, so it suppresses nothing. A host
      # takes a Query and a v1 or v2 Report, not a v3 Report or a Leave
      # (Host#receive); a router script's router takes any.
      def igmp_sent(out)
        m = out.heard
        return [] unless m

        src = IPAddr.ntop(out.packet.byteslice(12, 4))
        heard = []
        if m.is_a?(IGMP::Query) || m.is_a?(IGMP::Report)
          igmp_hosts_on(out.interface).each do |o|
            heard.concat(igmp_out(o, o[:host].receive(m, src: src, now: now))) unless o[:host].address == src
          end
        end
        igmp_routers_on(out.interface).each do |r|
          heard.concat(igmp_acts(r, r[:behaviour].receive(m, src: src, now: now))) unless r[:behaviour].address == src
        end
        heard
      end

      private

      def igmp_reset
        @igmp = { ios: {}, hosts: {}, behaviours: {}, sent: Hash.new(0), received: Hash.new(0) }
      end

      # ---- actions

      # count hosts on interface, from address up: each an IGMP::Host,
      # joined to nothing.
      def do_igmp_hosts(b)
        interface = text(b, 'interface')
        first = IPAddr.new(ipv4(b, 'address'))
        count = b.key?('count') ? number(b, 'count', 1..MAX_HOSTS) : 1
        addresses = Array.new(count) { IPAddr.new(first.to_i + _1, Socket::AF_INET).to_s }
        igmp_unowned(addresses)
        raise Refused, "#{@igmp[:hosts].size + count} hosts: at most #{MAX_HOSTS}" if @igmp[:hosts].size + count > MAX_HOSTS

        igmp_open(interface)
        addresses.each do |a|
          @igmp[:hosts][a] = { interface: interface, host: IGMP::Host.new(address: a, random: @random) }
        end
        @events.publish(:igmp, "#{count} IGMP host#{'s' if count > 1} on #{interface} from #{addresses.first}",
                        data: { interface: interface, from: addresses.first, count: count })
        { interface: interface, hosts: addresses }
      end

      # Hosts join or leave group (3.1's IPMulticastListen, one socket
      # each): any source, EXCLUDE {}; sources:, INCLUDE them, or with
      # exclude: true, EXCLUDE them; leave: true, INCLUDE {}. hosts: the
      # addresses, else every host.
      def do_igmp_join(b)
        group = ipv4(b, 'group')
        raise Refused, "group: #{group} is not a multicast address" unless MULTICAST.include?(IPAddr.new(group))

        sources = igmp_addresses(b, 'sources')
        leave = b['leave'] ? true : false
        exclude = b['exclude'] ? true : false
        raise Refused, 'leave takes no sources and no exclude' if leave && (exclude || !sources.empty?)

        mode = if leave then :include
               elsif exclude || sources.empty? then :exclude
               else :include
               end
        list = leave ? [] : sources
        hosts = igmp_chosen(b)
        # Host by host, in their order: each one's Reports sent, and heard
        # by the others, before the next one joins, as on the LAN.
        sent = hosts.sum do |h|
          out = igmp_out(h, h[:host].listen(group, mode, list, now: now))
          @sockets.act(out)
          out.size
        end
        record = leave ? 'left' : IGMP::Host::Record.new(mode, list).to_s
        @events.publish(:igmp, "#{hosts.size} host#{'s' if hosts.size > 1} #{group} #{record}",
                        data: { group: group, mode: leave ? 'leave' : mode.to_s, sources: list, hosts: hosts.size })
        { group: group, record: record, hosts: hosts.size, sent: sent }
      rescue ArgumentError => e
        raise Refused, e.message
      end

      # One IGMP packet, any field: message, a hash as to_hash gives it,
      # or octets, hex. From from:, to to: or where its type goes, with a
      # TTL of ttl: (1) and the Router Alert unless router_alert: false.
      def do_igmp_send(b)
        interface = text(b, 'interface')
        given = %w[message octets].select { b.key?(_1) }
        raise Refused, "igmp_send takes one of message or octets; got #{given.empty? ? 'none' : given.join(', ')}" \
          unless given.size == 1

        src = ipv4(b, 'from')
        octets, m = if b.key?('octets')
                      o = hex(b['octets'])
                      [o, (IGMP::Message.new(o) rescue nil)]
                    else
                      m = IGMP::Message.new(igmp_codec(b['message']))
                      [m.encode, m]
                    end
        dst = b.key?('to') ? ipv4(b, 'to') : (m ? IGMP::Fault.to(m) : IGMP::Message::ALL_V3_ROUTERS)
        raise Refused, "to: #{dst} is not a multicast address; pim4r-sim sends IGMP to groups only" \
          unless MULTICAST.include?(IPAddr.new(dst))

        ttl = b.key?('ttl') ? number(b, 'ttl', 0..255) : 1
        ra = b.key?('router_alert') ? b['router_alert'] != false : true
        igmp_open(interface)
        @sockets.act([Out.new(interface, IGMP::Fault.ip(octets, src: src, dst: dst, router_alert: ra, ttl: ttl))])
        kind = m ? igmp_kind(m) : 'unparsed'
        @igmp[:sent][kind] += 1
        @events.publish(:igmp, "send #{kind} #{octets.bytesize} octets from #{src} to #{dst}",
                        data: { interface: interface, from: src, to: dst, octets: octets.bytesize })
        { sent: 1, from: src, to: dst, ttl: ttl, router_alert: ra, octets: octets.bytesize, hex: octets.unpack1('H*'),
          type: kind }
      rescue ArgumentError, KeyError, TypeError => e
        raise Refused, e.message
      end

      # One catalog entry from from:, its source and destination as the
      # entry gives them. Answers what the RFCs expect of the receiver.
      def do_igmp_fault(b)
        interface = text(b, 'interface')
        name = b['case'].to_s.to_sym
        raise Refused, "case #{b['case'].inspect}: one of #{IGMP::Fault.names.join(', ')}" \
          unless IGMP::Fault.names.include?(name)

        peer = ipv4(b, 'from')
        e = IGMP::Fault.entry(name)
        packet = IGMP::Fault.packet(name, peer: peer, receiver: peer)
        src = IGMP::Fault.source(name, peer: peer)
        dst = IGMP::Fault.destination(name, peer: peer)
        igmp_open(interface)
        @sockets.act([Out.new(interface, packet)])
        @igmp[:sent]["fault #{name}"] += 1
        @events.publish(:igmp, "fault #{name} from #{src} to #{dst}", data: { interface: interface, case: name, to: dst })
        { case: name, finding: e[:finding], action: e[:action], escalate: e[:escalate], rfc: e[:rfc],
          receiver: IGMP::Fault.role(name), sent: 1, from: src, to: dst }.compact
      end

      # A behaviour (IGMP::Behaviour) named name: on hosts:, else every
      # host here; a router script, or crowd, at address on interface.
      # The script's keys as the catalog's igmp_behaviours gives them.
      # stop: true ends the one running.
      def do_igmp_behave(b)
        name = b['name'].to_s.to_sym
        raise Refused, "unknown behaviour #{name.inspect}, one of #{IGMP::Behaviour.names.join(', ')}" \
          unless IGMP::Behaviour.names.include?(name)
        return igmp_unbehave(name) if b['stop']
        raise Busy, "#{name} is running: stop it first" if @igmp[:behaviours].key?(name)

        router = IGMP::Behaviour.role(name) == :router
        opts = { random: @random, suppress: b['suppress'] ? true : false }
        interface = nil
        if router || name == :crowd
          missing = %w[interface address].reject { b.key?(_1) }
          raise Refused, "#{name} needs #{missing.join(' and ')}" unless missing.empty?

          interface = text(b, 'interface')
          opts[:address] = ipv4(b, 'address')
          if router
            raise Refused, "address: #{opts[:address]} is a host here" if @igmp[:hosts].key?(opts[:address])

            igmp_unowned([opts[:address]])
          end
        else
          opts[:hosts] = igmp_chosen(b).map { _1[:host] }
          igmp_version_free(name, opts[:hosts]) if VERSION_SCRIPTS.include?(name)
        end
        opts[:group] = ipv4(b, 'group') if b.key?('group')
        opts[:sources] = igmp_addresses(b, 'sources') if b.key?('sources')
        opts[:count] = number(b, 'count', 1..MAX_HOSTS) if b.key?('count')
        opts[:changes] = number(b, 'changes', 1..100_000) if b.key?('changes')
        opts[:period] = seconds(b, 'period') if b.key?('period')
        beh = begin
          IGMP::Behaviour.new(name, **opts)
        rescue ArgumentError => e
          raise Refused, e.message
        end
        igmp_crowd(interface, beh.hosts) if name == :crowd
        igmp_open(interface) if router
        r = { name: name, behaviour: beh, interface: interface }
        @igmp[:behaviours][name] = r
        @events.publish(:igmp, "behaviour #{name}: #{beh.description}", data: { event: 'behave', name: name, state: 'start' })
        begin
          @sockets.act(igmp_acts(r, beh.start(now)))
        ensure
          # A send that failed leaves crowd's hosts here, joined, their
          # retransmissions to follow; the script is done all the same.
          igmp_done(r) if beh.done?
        end
        answer = { behaviour: name, description: beh.description, expect: beh.expect, rfc: beh.rfc }
        router ? answer.merge(interface: interface, address: beh.address) : answer.merge(hosts: beh.hosts.size)
      end

      # crowd's hosts, made here on interface, as igmp_hosts makes them.
      def igmp_crowd(interface, hosts)
        igmp_unowned(hosts.map(&:address))
        raise Refused, "#{@igmp[:hosts].size + hosts.size} hosts: at most #{MAX_HOSTS}" if @igmp[:hosts].size + hosts.size > MAX_HOSTS

        igmp_open(interface)
        hosts.each { @igmp[:hosts][_1.address] = { interface: interface, host: _1 } }
      end

      # The behaviour named ends: its stop sent if it can be.
      def igmp_unbehave(name)
        r = @igmp[:behaviours].delete(name) or raise Refused, "#{name} is not running"
        @events.publish(:igmp, "behaviour #{name} stopped", data: { event: 'behave', name: name, state: 'stop' })
        @sockets.act(igmp_acts(r, r[:behaviour].stop(now)))
        { stopped: name }
      end

      def igmp_done(r)
        @igmp[:behaviours].delete(r[:name])
        @events.publish(:igmp, "behaviour #{r[:name]} done", data: { event: 'behave', name: r[:name], state: 'done' })
      end

      def igmp_behaviour_row(name, r)
        b = r[:behaviour]
        if b.role == :router
          { name: name, interface: r[:interface], address: b.address, querier: b.router&.querier?,
            groups: b.router&.groups&.keys&.sort_by { IPAddr.new(_1).to_i } }.compact
        else
          { name: name, hosts: b.hosts.map(&:address), changes: (b.changes if name == :churn) }.compact
        end
      end

      # ---- what goes out

      # A behaviour's Acts: a router script's from its address on its
      # interface; a host script's as igmp_out sends its hosts'.
      def igmp_acts(r, acts)
        return acts.flat_map { igmp_router_out(r, _1.actions) } if r[:behaviour].role == :router

        acts.flat_map { |a| (h = @igmp[:hosts][a.address]) ? igmp_out(h, a.actions) : [] }
      end

      # A router script's actions: each Send its packet, TTL 1 with the
      # Router Alert; what its router says, an event.
      def igmp_router_out(r, actions)
        address = r[:behaviour].address
        actions.flat_map do |a|
          if a.is_a?(IGMP::Send)
            @igmp[:sent][igmp_kind(a.message)] += 1
            [Out.new(r[:interface], IGMP::Fault.ip(a.message.encode, src: address, dst: a.dst), a.message)]
          else
            @events.publish(:igmp, "#{r[:name]} #{address}: #{a}",
                            data: { event: 'router', name: r[:name], address: address, news: a.to_s })
            []
          end
        end
      end

      # A host's actions: each Send its packet from the host, TTL 1 with
      # the Router Alert (RFC 9776 4); a change of mode, an event.
      def igmp_out(h, actions)
        actions.flat_map do |a|
          case a
          when IGMP::Send
            @igmp[:sent][igmp_kind(a.message)] += 1
            [Out.new(h[:interface], IGMP::Fault.ip(a.message.encode, src: h[:host].address, dst: a.dst), a.message)]
          when IGMP::Host::CompatibilityChange
            @events.publish(:igmp, "host #{h[:host].address}: #{a}",
                            data: { host: h[:host].address, event: 'compatibility', from: a.from, to: a.to })
            []
          else []
          end
        end
      end

      # One host's leave of group, sent now if its socket can.
      def igmp_depart(h, group)
        @sockets.act(igmp_out(h, h[:host].listen(group, :include, [], now: now)))
      rescue StandardError => e
        @events.publish(:igmp, "host #{h[:host].address}: its leave of #{group} not sent: #{e.message}",
                        data: { host: h[:host].address, event: 'leave_not_sent', group: group, error: e.message })
      end

      def igmp_open(interface)
        @igmp[:ios][interface] ||= begin
          io = @make_igmp_io.call(interface: interface, push: @push)
          io.start
          io
        rescue SystemCallError => e
          io&.close
          raise Busy, "cannot open IGMP's socket on #{interface}: #{e.message}"
        end
      end

      def igmp_hosts_on(interface) = @igmp[:hosts].each_value.select { _1[:interface] == interface }

      def igmp_routers_on(interface)
        @igmp[:behaviours].each_value.select { _1[:interface] == interface && _1[:behaviour].router }
      end

      # No host of hosts has its version set by another running script.
      def igmp_version_free(name, hosts)
        held = @igmp[:behaviours].each_value.flat_map do |r|
          next [] unless VERSION_SCRIPTS.include?(r[:name]) && r[:name] != name

          (r[:behaviour].hosts & hosts).map { "#{_1.address}: its version is #{r[:name]}'s" }
        end
        raise Busy, held.join('; ') unless held.empty?
      end

      # Each address is one member here: a host's, or a router script's.
      def igmp_unowned(addresses)
        hosts = addresses.select { @igmp[:hosts].key?(_1) }
        raise Busy, "#{hosts.join(', ')} already a host" unless hosts.empty?

        routers = @igmp[:behaviours].each_value.filter_map do |r|
          b = r[:behaviour]
          "#{b.address} is #{r[:name]}'s" if b.role == :router && addresses.include?(b.address)
        end
        raise Busy, "#{routers.join(', ')}: a router script's address" unless routers.empty?
      end

      # A host here, or a router script's address: its own packets.
      def igmp_member?(src) = @igmp[:hosts].key?(src) || @igmp[:behaviours].each_value.any? { _1[:behaviour].address == src }

      def igmp_chosen(b)
        return @igmp[:hosts].values.tap { raise Refused, 'no IGMP host: POST /api/igmp/hosts first' if _1.empty? } \
          unless b.key?('hosts')

        igmp_addresses(b, 'hosts').map { @igmp[:hosts][_1] or raise Refused, "hosts: #{_1} is not a host" }
      end

      # A list of addresses, each checked under its place: sources[1].
      def igmp_addresses(b, key)
        v = b.fetch(key, [])
        raise Refused, "#{key}: give a list of addresses" unless v.is_a?(Array)

        v.each_with_index.map { |a, i| ipv4({ "#{key}[#{i}]" => a }, "#{key}[#{i}]") }
      end

      def igmp_kind(m)
        case m
        when IGMP::Query then "v#{m.version} query"
        when IGMP::Report then "v#{m.version} report"
        when IGMP::V3Report then 'v3 report'
        when IGMP::Leave then 'leave'
        else 'unknown'
        end
      end

      # The IP options walked for the Router Alert (RFC 2113 2.1).
      def router_alert?(packet, ihl)
        opts = packet.byteslice(20, ihl - 20).to_s.b
        i = 0
        while i < opts.bytesize
          type = opts.getbyte(i)
          return true if opts.byteslice(i, 4) == IGMP::Fault::ROUTER_ALERT
          break if type.zero?

          i += type == 1 ? 1 : [opts.getbyte(i + 1).to_i, 2].max
        end
        false
      end

      def igmp_codec(v, key = nil)
        case v
        when Hash then v.to_h { |k, x| [k.to_sym, igmp_codec(x, k.to_sym)] }
        when Array then v.map { igmp_codec(_1) }
        when String
          return hex(v) if HEX.include?(key)
          return v.to_sym if key == :type && v.match?(/\A[a-z_]+\z/)

          v
        else v
        end
      end
    end
  end
end

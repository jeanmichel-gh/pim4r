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
    module Igmp
      # An IPv4 packet, its header as it is, out of interface. heard: a
      # host's v1 or v2 Report, which the other hosts on interface hear
      # once the socket has sent it (igmp_sent).
      Out = Data.define(:interface, :packet, :heard) do
        def initialize(interface:, packet:, heard: nil) = super
      end

      # action => the body keys it takes.
      ACTIONS = {
        'igmp_hosts' => %w[interface address count],
        'igmp_join' => %w[group sources exclude leave hosts],
        'igmp_send' => %w[interface message octets from to ttl router_alert],
        'igmp_fault' => %w[case interface from]
      }.freeze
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
      def receive_igmp(interface, packet)
        ihl = (packet.getbyte(0) & 0x0f) * 4
        src = IPAddr.ntop(packet.byteslice(12, 4))
        dst = IPAddr.ntop(packet.byteslice(16, 4))
        hosts = igmp_hosts_on(interface)
        return [] if hosts.empty? || @igmp[:hosts].key?(src)

        m = IGMP::Message.new(packet.byteslice(ihl..))
        @igmp[:received][igmp_kind(m)] += 1
        found = IGMP::Validation.check(m, src: src, dst: dst, router_alert: router_alert?(packet, ihl), role: :host)
        if IGMP::Validation.drop?(found)
          @igmp[:received][:dropped] += 1
          return []
        end
        hosts.flat_map { |h| igmp_out(h, h[:host].receive(m, src: src, now: now)) }
      rescue ArgumentError
        @igmp[:received][:unparsed] += 1
        []
      end

      def igmp_next_due
        @igmp[:hosts].each_value.filter_map { _1[:host].next_due }.min
      end

      def igmp_tick
        @igmp[:hosts].each_value.flat_map do |h|
          due = h[:host].next_due
          due && due <= now ? igmp_out(h, h[:host].tick(now)) : []
        end
      end

      # Every host leaves its groups, its State-Change Reports sent once,
      # and the interfaces' sockets close. A Leave is sent if it can be:
      # one that fails, an interface gone down, is an event, and the
      # other hosts still leave and the sockets still close.
      def igmp_stop
        n = @igmp[:hosts].size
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
          sent: @igmp[:sent].dup, received: @igmp[:received].dup }
      end

      def igmp_io(interface) = @igmp[:ios][interface]

      # What the other hosts on its interface do on hearing an Out's v1 or
      # v2 Report, once its socket has sent it: the LAN carries it to them
      # (RFC 2236 3), while the socket does not give back what it sent,
      # and receive_igmp leaves out a host's own packets. A Report not
      # sent was heard by no one, so it suppresses nothing. A host takes
      # no v3 Report (Host#receive), so a v3 Report is not given to them.
      def igmp_sent(out)
        h = out.heard && @igmp[:hosts][IPAddr.ntop(out.packet.byteslice(12, 4))]
        return [] unless h

        igmp_hosts_on(h[:interface]).flat_map do |o|
          o.equal?(h) ? [] : igmp_out(o, o[:host].receive(out.heard, src: h[:host].address, now: now))
        end
      end

      private

      def igmp_reset
        @igmp = { ios: {}, hosts: {}, sent: Hash.new(0), received: Hash.new(0) }
      end

      # ---- actions

      # count hosts on interface, from address up: each an IGMP::Host,
      # joined to nothing.
      def do_igmp_hosts(b)
        interface = text(b, 'interface')
        first = IPAddr.new(ipv4(b, 'address'))
        count = b.key?('count') ? number(b, 'count', 1..MAX_HOSTS) : 1
        addresses = Array.new(count) { IPAddr.new(first.to_i + _1, Socket::AF_INET).to_s }
        taken = addresses.select { @igmp[:hosts].key?(_1) }
        raise Busy, "#{taken.join(', ')} already a host" unless taken.empty?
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

      # ---- what goes out

      # A host's actions: each Send its packet from the host, TTL 1 with
      # the Router Alert (RFC 9776 4); a change of mode, an event.
      def igmp_out(h, actions)
        actions.flat_map do |a|
          case a
          when IGMP::Send
            @igmp[:sent][igmp_kind(a.message)] += 1
            [Out.new(h[:interface], IGMP::Fault.ip(a.message.encode, src: h[:host].address, dst: a.dst),
                     a.message.is_a?(IGMP::Report) ? a.message : nil)]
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

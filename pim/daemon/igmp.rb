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

require 'ipaddr'
require 'igmp'

module PIM
  module Daemon
    # pim4rd's IGMP (docs/igmp.md, "In pim4rd"): an IGMP::Router on each
    # interface whose file says igmp, each packet checked by
    # IGMP::Validation under the interface's policy, counted, and its
    # news published. Core asks it what to send and which memberships
    # changed, and gives those to PIM::Tree.
    #
    # Like Core it keeps no thread, socket or clock: each call is told
    # the time. Kernel reads and sends the packets, on the multicast
    # routing socket.
    class Igmp
      # A Query to send on interface, from src, to dst; Kernel sends it.
      Send = Data.define(:interface, :message, :dst, :src) do
        def to_s = "send #{message} on #{interface} to #{dst}"
      end

      # A group's membership on interface changed: to is nil when no
      # host wants it, else an IGMP::Group::Membership.
      Membership = Data.define(:interface, :group, :to)

      ROUTER_ALERT = "\x94\x04".b

      # The Local Network Control Block, "not forwarded off link" (RFC
      # 5771 4): a Report for one of its groups is left out, as FRR's
      # pimd leaves it, so Tree makes no state for it. Linux reports
      # them (igmp_link_local_mcast_reports); a router reports 224.0.0.13
      # and 224.0.0.22.
      LINK_LOCAL = IPAddr.new('224.0.0.0/24')

      # Findings counted but not published: the Querier warns of them, at
      # most once a minute (RFC 9776 7.3.1), as its older_query event.
      RATE_LIMITED = %i[old_querier newer_querier].freeze

      # interfaces: the file's, by name. ssm: the SSM range. own: this
      # router's addresses, whose packets are its own. subnets: each
      # interface's prefixes, "10.3.0.0/24"; one without is not checked.
      # publish: Core's.
      def initialize(interfaces:, ssm:, own:, publish:, subnets: {})
        @publish = publish
        @subnets = subnets
        @own = own
        @ssm = ssm
        @routers = {}
        @settings = {}
        interfaces.each do |name, i|
          next unless i.igmp

          @settings[name] = i.igmp
          @routers[name] = IGMP::Router.new(address: i.address, version: i.igmp[:version],
                                            timers: IGMP::Timers.new(**i.igmp[:timers]), ssm: ssm,
                                            older_hosts: i.igmp[:older_hosts])
        end
        @stats = @routers.keys.to_h { [_1, new_stats] }
      end

      def interfaces = @routers.keys

      def router(interface) = @routers[interface]

      def start(now)
        @routers.flat_map { |name, r| actions(name, r.start(now)) }
      end

      def stop(now)
        @routers.flat_map { |name, r| actions(name, r.stop(now)) }
      end

      def next_due
        @routers.values.filter_map(&:next_due).min
      end

      def tick(now)
        @routers.flat_map do |name, r|
          r.next_due && r.next_due <= now ? actions(name, r.tick(now)) : []
        end
      end

      # An IPv4 packet of protocol 2, its header included, received on
      # interface.
      def receive(interface, packet, now)
        r = @routers[interface] or return []
        stats = @stats[interface]
        ihl = (packet.getbyte(0) & 0x0f) * 4
        src = IPAddr.ntop(packet.byteslice(12, 4))
        dst = IPAddr.ntop(packet.byteslice(16, 4))
        return [] if @own.include?(src)

        message = begin
          IGMP::Message.new(packet.byteslice(ihl..))
        rescue ArgumentError => e
          stats[:dropped] += 1
          finding(interface, src, "not an IGMP message: #{e.message}", :not_igmp)
          return []
        end
        stats[:received][kind(message)] += 1
        policy = @settings[interface][:policy]
        found = IGMP::Validation.check(message, src: src, dst: dst, router_alert: router_alert?(packet, ihl),
                                                subnets: @subnets[interface], ssm: @ssm, version: r.version)
        found.each do |f|
          stats[:findings][f.name] += 1
          finding(interface, src, "#{kind(message)}: #{f}", f.name, level: :warn) unless RATE_LIMITED.include?(f.name)
        end
        if IGMP::Validation.drop?(found, policy) || message.is_a?(IGMP::Message::Unknown)
          stats[:dropped] += 1
          return []
        end

        message = kept(message, found, policy)
        message = routable(interface, message) or return []
        message = limited(interface, r, message, src) or return []
        actions(interface, r.receive(message, src: src, now: now))
      end

      # A group's state dropped on interface, or every group's, and a
      # General Query from the querier (show.igmp's clear.igmp).
      def clear(interface, now, group: nil)
        r = @routers.fetch(interface) { raise ArgumentError, "IGMP does not run on #{interface}" }
        actions(interface, r.clear(now: now, group: group))
      end

      # ---- The API's views. Times are seconds from now.

      def interfaces_view(now)
        @routers.map do |name, r|
          q = r.querier
          t = r.timers
          { interface: name, address: r.address, version: r.version, querier: q.querier, i_am_querier: r.querier?,
            other_querier_expires_in: at(q.other_querier_until, now), general_query_in: at(q.general_at, now),
            robustness: t.robustness, query_interval: t.query_interval,
            query_response_interval: t.query_response_interval,
            last_member_query_interval: t.last_member_query_interval,
            last_member_query_count: t.last_member_query_count_value,
            group_membership_interval: t.group_membership_interval,
            older_hosts: @settings[name][:older_hosts], policy: @settings[name][:policy].to_s,
            max_groups: @settings[name][:max_groups], groups: r.groups.size }
        end
      end

      def groups_view(now, interface: nil, group: nil)
        @routers.flat_map do |name, r|
          next [] if interface && interface != name

          r.groups.sort_by { |g, _| IPAddr.new(g).to_i }.filter_map do |address, g|
            next if group && group != address

            m = g.membership
            { interface: name, group: address, mode: g.mode.to_s, group_timer: at(g.group_timer, now),
              compatibility: g.compatibility, last_reporter: r.last_reporter(address), ssm: r.ssm?(address),
              sources: g.sources.sort_by { |s, _| IPAddr.new(s).to_i }.map do |s, expiry|
                { address: s, expires_in: at(expiry, now), forwarded: g.forward?(s) }
              end,
              membership: m && m.to_s }
          end
        end
      end

      def stats_view
        @stats.map do |name, s|
          { interface: name, received: s[:received].dup, sent: s[:sent].dup, dropped: s[:dropped],
            link_local: s[:link_local], findings: s[:findings].transform_keys(&:to_s) }
        end
      end

      private

      def new_stats
        { received: Hash.new(0), sent: Hash.new(0), dropped: 0, link_local: 0, findings: Hash.new(0) }
      end

      def at(time, now) = time && (time - now).round(1)

      # "v3 report", "v2 general query", "leave", ...
      def kind(message)
        case message
        when IGMP::Query then "v#{message.version} #{message.kind.to_s.tr('_', '-')} query"
        when IGMP::Report then "v#{message.version} report"
        when IGMP::Leave then 'leave'
        when IGMP::V3Report then 'v3 report'
        else 'unknown'
        end
      end

      # The IP options, walked: whether one is the Router Alert (RFC 2113).
      def router_alert?(packet, ihl)
        opts = packet.byteslice(20, ihl - 20).to_s.b
        i = 0
        while i < opts.bytesize
          type = opts.getbyte(i)
          return true if opts.byteslice(i, 2) == ROUTER_ALERT
          break if type.zero?

          i += type == 1 ? 1 : [opts.getbyte(i + 1).to_i, 2].max
        end
        false
      end

      # A v3 Report with only the records Validation keeps.
      def kept(message, found, policy)
        return message unless message.is_a?(IGMP::V3Report)

        records = IGMP::Validation.records(message, found, policy)
        records.size == message.records.size ? message : IGMP::V3Report.new(records: records)
      end

      # A Report, Leave or record for a link-local group left out and
      # counted; nil when nothing is left.
      def routable(interface, message)
        local = ->(g) { LINK_LOCAL.include?(IPAddr.new(g)) }
        case message
        when IGMP::Report, IGMP::Leave
          return message unless local[message.group]

          @stats[interface][:link_local] += 1
          nil
        when IGMP::V3Report
          records = message.records.reject { local[_1.group] }
          return message if records.size == message.records.size

          @stats[interface][:link_local] += message.records.size - records.size
          records.empty? ? nil : IGMP::V3Report.new(records: records)
        else message
        end
      end

      # max_groups: a Report for a group past the limit is left out.
      def limited(interface, router, message, src)
        limit = @settings[interface][:max_groups]
        return message if limit.zero?

        known = router.groups.keys
        room = limit - known.size
        case message
        when IGMP::Report
          return message if known.include?(message.group) || room.positive?

          over(interface, src, [message.group])
          nil
        when IGMP::V3Report
          fresh = message.records.map(&:group).uniq - known
          return message if fresh.size <= room

          out = fresh.drop([room, 0].max)
          over(interface, src, out)
          IGMP::V3Report.new(records: message.records.reject { out.include?(_1.group) })
        else message
        end
      end

      def over(interface, src, groups)
        @stats[interface][:findings][:max_groups] += 1
        @publish.call(:igmp, "#{interface}: #{groups.join(', ')} from #{src} left out: max_groups " \
                             "#{@settings[interface][:max_groups]} reached", level: :warn, peer: src,
                                                                              data: { interface: interface, event: 'max_groups', groups: groups })
      end

      def finding(interface, src, text, name, level: :warn)
        @publish.call(:finding, "#{interface}: from #{src}, igmp #{text}", level: level, peer: src,
                                                                              data: { interface: interface, protocol: 'igmp', finding: name.to_s })
      end

      # What a Router answered: Sends for Kernel and Memberships for Core;
      # the rest as events.
      def actions(interface, list)
        r = @routers.fetch(interface)
        list.flat_map do |a|
          case a
          when IGMP::Send
            @stats[interface][:sent][kind(a.message)] += 1
            [Send.new(interface, a.message, a.dst, r.address)]
          when IGMP::Group::MembershipChange
            publish_membership(interface, a)
            [Membership.new(interface, a.group, a.to)]
          else
            publish_news(interface, a)
            []
          end
        end
      end

      def publish_membership(interface, change)
        event = if change.from.nil? then 'joined'
                elsif change.to.nil? then 'left'
                else 'changed'
                end
        @publish.call(:igmp, "#{interface}: #{change}", data: {
                        interface: interface, event: event, group: change.group,
                        from: change.from&.to_s, to: change.to&.to_s
                      })
      end

      NEWS = {
        IGMP::Querier::QuerierChange => ['querier', :info],
        IGMP::Querier::VersionWarning => ['older_query', :warn],
        IGMP::Querier::TimersChange => ['timers', :info],
        IGMP::Group::CompatibilityChange => ['compatibility', :info]
      }.freeze

      def publish_news(interface, a)
        return unless NEWS.key?(a.class)

        event, level = NEWS[a.class]
        data = a.to_h.transform_values { _1.is_a?(Symbol) || _1.is_a?(Numeric) || _1.nil? ? _1 : _1.to_s }
        peer = a.respond_to?(:src) ? a.src.to_s : nil
        @publish.call(:igmp, "#{interface}: #{a}", level: level, peer: peer,
                                                   data: data.merge(interface: interface, event: event))
      end
    end
  end
end

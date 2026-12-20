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
require 'igmp/group'
require 'igmp/querier'
require 'igmp/report'
require 'igmp/v3_report'

module IGMP
  # IGMP's router side on one interface (RFC 9776 section 6): a Querier
  # and a Group for each group with state. What pim4rd runs per
  # interface, and what PIM asks the three predicates of (igmp.md,
  # "IGMP::Group").
  #
  # No socket and no clock. Messages come checked by Validation; a v3
  # Report's records are those Validation.records gives.
  #
  #   r = Router.new(address: '10.0.0.1')
  #   r.start(0.0)                         # => [QuerierChange, Send(General Query)]
  #   r.receive(report, src: '10.0.0.9', now: 1.0)
  #                                        # => [MembershipChange(239.1.1.1 none -> EXCLUDE {} {})]
  #   r.include_all?('239.1.1.1')          # => true
  class Router
    SSM = ['232.0.0.0/8'].freeze

    attr_reader :querier, :version

    # address      the interface's address
    # version      3, or 2 (7.3.1)
    # timers       the configured Timers
    # ssm          the SSM range, as PIM's (RFC 4604 section 2)
    # older_hosts  false to ignore v1 and v2 Reports and Leaves (7.3.1)
    def initialize(address:, version: 3, timers: Timers.new, ssm: SSM, older_hosts: true)
      @querier = Querier.new(address: address, version: version, timers: timers)
      @version = version
      @ssm = Array(ssm).map { IPAddr.new(_1.to_s) }
      @older_hosts = older_hosts
      @groups = {}
      @last_reporter = {}
    end

    def address = @querier.address

    def querier? = @querier.querier?

    # The Timers in use: the configured ones with what was adopted.
    def timers = @querier.timers

    # The groups with state, by address.
    def groups
      @groups.dup
    end

    def group(address)
      @groups[address.to_s]
    end

    # The source of the last Report heard for a group with state.
    def last_reporter(group)
      @last_reporter[group.to_s]
    end

    def start(now)
      @querier.start(now)
    end

    # The querier stops, and every group's state goes.
    def stop(now)
      out = @querier.stop(now)
      @groups.each_value { |g| out << Group::MembershipChange.new(g.group, g.membership, nil) }
      @groups.clear
      out
    end

    def next_due
      [@querier.next_due, *@groups.values.map(&:next_due)].compact.min
    end

    def tick(now)
      out = @querier.tick(now)
      @groups.each_value { out.concat(_1.tick(now)) }
      prune
      out
    end

    # A group's state dropped, or every group's, as if it had run out;
    # the querier then sends a General Query at once, so the hosts
    # report again.
    def clear(now:, group: nil)
      gone = group ? [@groups.delete(group.to_s)].compact : @groups.values.tap { @groups.clear }
      out = gone.map { |g| Group::MembershipChange.new(g.group, g.membership, nil) }
      @last_reporter.select! { |k, _| @groups.key?(k) }
      out << Send.new(@querier.general_query, Message::ALL_SYSTEMS) if querier?
      out
    end

    # A message heard on the interface, from src.
    def receive(message, src:, now:)
      raise ArgumentError, 'not started' unless @querier.started?

      reported(message, src)
      out = case message
            when Query then query(message, src, now)
            when Report
              q = querier?
              m = message.version == 1 ? :v1_report : :v2_report
              group_for(message.group).public_send(m, now: now, querier: q)
            when Leave
              g = @groups[message.group]
              g ? g.leave(now: now, querier: querier?) : []
            when V3Report then v3_report(message, now)
            else []
            end
      prune
      out
    end

    # RFC 7761 4.1.5's predicates for this interface.
    def include_all?(group)
      @groups[group.to_s]&.include_all? || false
    end

    def include?(group, source)
      @groups[group.to_s]&.include?(source) || false
    end

    def exclude?(group, source)
      @groups[group.to_s]&.exclude?(source) || false
    end

    def ssm?(group)
      @ssm.any? { _1.include?(IPAddr.new(group.to_s)) }
    end

    private

    def query(message, src, now)
      out = @querier.receive(message, src: src, now: now)
      g = message.kind == :general ? nil : @groups[message.group]
      out.concat(g.query_heard(message, now: now)) if g
      out
    end

    def v3_report(message, now)
      q = querier?
      message.records.select(&:known?).flat_map do |r|
        group_for(r.group).record(r.type, r.sources, now: now, querier: q)
      end
    end

    def group_for(address)
      @groups[address] ||= Group.new(address, timers: -> { @querier.timers }, version: @version,
                                              ssm: ssm?(address), older_hosts: @older_hosts)
    end

    def prune
      @groups.reject! { |_, g| g.empty? }
      @last_reporter.select! { |k, _| @groups.key?(k) }
    end

    def reported(message, src)
      groups = case message
               when Report then [message.group]
               when V3Report then message.records.select(&:known?).map(&:group)
               else []
               end
      groups.each { @last_reporter[_1] = src.to_s }
    end
  end
end

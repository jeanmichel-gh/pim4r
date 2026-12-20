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
require 'igmp/message'
require 'igmp/query'
require 'igmp/send'
require 'igmp/timers'

module IGMP
  # One interface's querier side (RFC 9776 6.1, 6.6.2, 7.3.1, 8): the
  # election by address, from General Queries only; the startup Queries
  # and the General Query timer; the Other Querier Present timer; the
  # robustness adopted from each Query's QRV (4.1.6), and the Query
  # Interval from its QQI while another router is querier (4.1.7), when
  # the router is configured for v3.
  #
  # The router's version comes from its configuration only (7.3.1): 3,
  # or 2, whose Queries are 8 octets with a plain Max Response Time. An
  # older Query heard is a warning, rate-limited, and the version stays.
  #
  # No socket and no clock: told the time with each call, it answers
  # with actions.
  #
  #   q = Querier.new(address: '10.0.0.1')
  #   q.start(0.0)                  # => [QuerierChange(nil -> 10.0.0.1), Send(General Query)]
  #   q.tick(q.next_due)            # => [Send(General Query)]: the second startup Query
  #   q.receive(query, src: '10.0.0.0', now: 40.0)
  #                                 # => [QuerierChange(10.0.0.1 -> 10.0.0.0)]
  class Querier
    # The querier changed: from or to may be this router's address, from
    # nil at the start and to nil at the stop.
    QuerierChange = Data.define(:from, :to) do
      def to_s = "querier #{from || 'none'} -> #{to || 'none'}"
    end

    # An older Query heard while configured for a newer version, or a
    # newer one while configured for v2 (7.3.1): a warning, at most one
    # per WARN_INTERVAL. version is the Query's.
    VersionWarning = Data.define(:src, :version, :configured) do
      def to_s = "v#{version} Query from #{src}, configured v#{configured}"
    end

    # The robustness or the Query Interval in use changed, adopted from
    # a Query or back to the configured value (4.1.6, 4.1.7).
    TimersChange = Data.define(:robustness, :query_interval) do
      def to_s = "robustness #{robustness}, query interval #{query_interval} s"
    end

    # 7.3.1 asks for warnings to be rate-limited, and gives no rate: one
    # a minute is ours.
    WARN_INTERVAL = 60.0

    attr_reader :address, :version, :configured, :querier, :general_at

    # address   the interface's address: the election's, and the
    #           Queries' source
    # version   3, or 2 (7.3.1); 1 is later (igmp.md, the owner's answer 2)
    # timers    the configured Timers
    def initialize(address:, version: 3, timers: Timers.new)
      raise ArgumentError, "version #{version.inspect} is not 2 or 3" unless [2, 3].include?(version)

      @address = address.to_s
      @version = version
      @configured = timers
      @timers = timers
      @querier = nil
      @general_at = nil
      @startup_left = 0
      @others = {}
      @warned_at = nil
    end

    # The Timers in use: the configured ones with what was adopted.
    attr_reader :timers

    def started?
      !@querier.nil?
    end

    # True when this router is the querier.
    def querier?
      @querier == @address
    end

    # The lower routers heard in a General Query, each with the clock
    # time its Other Querier Present timer runs out at. The querier is
    # the lowest; this router is again when none is left (6.6.2).
    def others
      @others.dup
    end

    # When this router takes the role back; nil while it has it.
    def other_querier_until
      @others.values.max
    end

    # Every router starts as querier and sends Startup Query Count
    # General Queries, Startup Query Interval apart (8.6, 8.7).
    def start(now)
      raise ArgumentError, 'already started' if started?

      @querier = @address
      @startup_left = @timers.startup_query_count_value
      [QuerierChange.new(nil, @address)] + general(now)
    end

    def stop(_now)
      return [] unless started?

      from = @querier
      @querier = nil
      @general_at = nil
      @others.clear
      [QuerierChange.new(from, nil)]
    end

    def next_due
      [@general_at, *@others.values].compact.min
    end

    # The General Query due, or an Other Querier Present timer run out.
    # When the last runs out, this router is querier again and queries
    # at once (6.6.2), with the Query Interval it adopted (4.1.7 makes it
    # its own).
    def tick(now)
      return [] unless started?

      out = elect(now)
      out.concat(general(now)) if @general_at && @general_at <= now
      out
    end

    # A Query heard on the interface. Only a General Query from a lower
    # address moves the role (6.6.2), whatever its version and its S flag
    # (4.1.5). Then its QRV, and its QQI while this router is not the
    # querier, are adopted by a v3 router; a zero brings back the
    # configured robustness or the default Query Interval, never the last
    # one adopted. A v2 router keeps its own.
    def receive(query, src:, now:)
      raise ArgumentError, 'not started' unless started?

      src = src.to_s
      out = warn(query, src, now)
      @others[src] = now + other_querier_present_interval(query) if query.kind == :general && lower?(src, @address)
      out.concat(elect(now))
      out.concat(adopt(query.qrv, querier? ? nil : query.qqi)) if adopts?(query)
      out
    end

    # A General Query, as this router sends it now.
    def general_query
      t = @timers
      if @version == 2
        Query.new(version: 2, max_resp: t.query_response_interval)
      else
        Query.new(version: 3, max_resp: t.query_response_interval, qrv: t.robustness > 7 ? 0 : t.robustness,
                  qqi: t.query_interval)
      end
    end

    private

    # The lowest router whose timer runs, else this one.
    def elect(now)
      @others.reject! { |_, t| t <= now }
      from = @querier
      @querier = @others.keys.min_by { IPAddr.new(_1).to_i } || @address
      return [] if from == @querier

      if querier?
        out = [QuerierChange.new(from, @querier)]
        out.concat(general(now))
      else
        @general_at = nil
        @startup_left = 0
        [QuerierChange.new(from, @querier)]
      end
    end

    def general(now)
      @startup_left -= 1 if @startup_left.positive?
      interval = @startup_left.positive? ? @timers.startup_query_interval_value : @timers.query_interval
      @general_at = now + interval
      [Send.new(general_query, Message::ALL_SYSTEMS)]
    end

    # 8.5, from the values in use when the Query arrives, after its QRV
    # and QQI are taken: the querier's own robustness and interval.
    def other_querier_present_interval(query)
      t = @timers
      if adopts?(query)
        t = t.with(robustness: query.qrv.zero? ? @configured.robustness : query.qrv,
                   query_interval: query.qqi.zero? ? Timers::QUERY_INTERVAL : query.qqi)
      end
      t.other_querier_present_interval
    end

    # Whether a Query's QRV and QQI are taken: a v3 Query, heard by a v3
    # router. A router configured for v2 keeps its own timers, as an RFC
    # 2236 router does, which cannot read them (RFC 2236 2.5).
    def adopts?(query) = query.version == 3 && @version == 3

    # qrv nil leaves the robustness; qqi nil leaves the Query Interval.
    def adopt(qrv, qqi)
      changes = {}
      changes[:robustness] = qrv.zero? ? @configured.robustness : qrv if qrv
      changes[:query_interval] = qqi.zero? ? Timers::QUERY_INTERVAL : qqi if qqi
      fresh = @timers.with(**changes)
      return [] if fresh == @timers

      @timers = fresh
      [TimersChange.new(fresh.robustness, fresh.query_interval)]
    end

    # 7.3.1: configured v3, a v1 Query or a v2 General Query; configured
    # v2, a v3 Query.
    def warn(query, src, now)
      older = @version == 3 && (query.version == 1 || (query.version == 2 && query.kind == :general))
      newer = @version == 2 && query.version == 3
      return [] unless older || newer
      return [] if @warned_at && now - @warned_at < WARN_INTERVAL

      @warned_at = now
      [VersionWarning.new(src, query.version, @version)]
    end

    def lower?(a, b)
      b.nil? || IPAddr.new(a).to_i < IPAddr.new(b).to_i
    end
  end
end

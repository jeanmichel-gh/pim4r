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

require 'set'
require 'igmp/query'
require 'igmp/send'
require 'igmp/timers'

module IGMP
  # One group on one interface, a router's view of it (RFC 9776
  # section 6): the filter mode, the Group Timer, the source records and
  # their timers, the specific Queries a querier sends, and the
  # compatibility mode of section 7.3.2.
  #
  # It has no socket and no clock. It is told the time with each call,
  # and answers with actions: Queries to send and what changed. Timers
  # are kept as the clock time they run out at; a source whose timer is
  # zero, the B set of 6.4.1 in EXCLUDE mode, has nil.
  #
  #   g = Group.new('239.1.1.1', timers: Timers.new)
  #   g.record(:to_ex, [], now: 0.0)    # => [MembershipChange(...)]
  #   g.include_all?                    # => true: EXCLUDE mode
  #   g.leave(now: 10.0)                # => [Send(Q(G)), ...]: TO_IN({})
  #   g.tick(g.next_due)
  #
  # Records come checked: what Validation drops or ignores is not given
  # here. The rules of RFC 4604 for the SSM range are applied here too,
  # so a Group in the range is safe on its own.
  class Group
    # What IGMP suggests to the routing protocol (6.3, Table 7), before
    # and after a change; nil when the group has no state. include is
    # the sources whose timers run, exclude those whose timers are zero
    # in EXCLUDE mode.
    Membership = Data.define(:mode, :include, :exclude) do
      def to_s
        list = ->(s) { "{#{s.join(', ')}}" }
        mode == :include ? "INCLUDE #{list[include]}" : "EXCLUDE #{list[include]} #{list[exclude]}"
      end
    end

    MembershipChange = Data.define(:group, :from, :to) do
      def to_s = "#{group} #{from || 'none'} -> #{to || 'none'}"
    end

    # The Group Compatibility Mode changed (7.3.2, Table 12): 1, 2 or 3.
    CompatibilityChange = Data.define(:group, :from, :to) do
      def to_s = "#{group} compatibility v#{from} -> v#{to}"
    end

    RECORDS = %i[is_in is_ex to_in to_ex allow block].freeze

    attr_reader :group, :mode, :version

    # group        the group address
    # timers       a Timers, or a Proc that answers the current one: a
    #              Querier's, with what it adopted
    # version      the router's configured version, 3 or 2 (7.3.1)
    # ssm          true when the group is in the SSM range (RFC 4604)
    # older_hosts  false to ignore v1 and v2 Reports and Leaves, for an
    #              SSM-only network (7.3.1's option)
    def initialize(group, timers:, version: 3, ssm: false, older_hosts: true)
      raise ArgumentError, "version #{version.inspect} is not 2 or 3" unless [2, 3].include?(version)

      @group = group.to_s
      @timers = timers
      @version = version
      @ssm = ssm
      @older_hosts = older_hosts
      @mode = :include
      @group_timer = nil
      @sources = {}
      @v1_host_until = nil
      @v2_host_until = nil
      # 6.6.3's Queries still to send: the Group Specific Query's, and
      # each source's, as [when the next goes, how many are left].
      @group_query = nil
      @source_queries = {}
      @query_at = nil
      @compatibility = 3
    end

    def timers
      @timers.respond_to?(:call) ? @timers.call : @timers
    end

    def ssm? = @ssm

    # The clock time the Group Timer runs out at; nil in INCLUDE mode.
    attr_reader :group_timer

    # Each source and the clock time its timer runs out at; nil for a
    # timer of zero.
    def sources
      @sources.dup
    end

    # The Group Compatibility Mode, 1, 2 or 3 (Table 12).
    attr_reader :compatibility

    # The clock times the v1 and v2 Host Present timers run out at.
    attr_reader :v1_host_until, :v2_host_until

    # True when nothing is left to keep: INCLUDE mode with no source.
    def empty?
      @mode == :include && @sources.empty?
    end

    # The state, as Table 7 suggests it; nil when empty.
    def membership
      return nil if empty?

      running = @sources.select { |_, t| t }.keys.sort_by { IPAddr.new(_1).to_i }
      zero = @sources.reject { |_, t| t }.keys.sort_by { IPAddr.new(_1).to_i }
      Membership.new(@mode, running, @mode == :exclude ? zero : [])
    end

    # RFC 7761 4.1.5's three predicates (igmp.md, "IGMP::Group").
    # local_receiver_include(*,G,I): EXCLUDE mode.
    def include_all?
      @mode == :exclude
    end

    # local_receiver_include(S,G,I): S has a record whose timer runs,
    # in either filter mode.
    def include?(source)
      !@sources[source.to_s].nil?
    end

    # local_receiver_exclude(S,G,I): EXCLUDE mode, and S's timer is zero.
    def exclude?(source)
      @mode == :exclude && @sources.key?(source.to_s) && @sources[source.to_s].nil?
    end

    # Table 7: whether IGMP suggests forwarding S.
    def forward?(source)
      @mode == :include ? include?(source) : !exclude?(source)
    end

    # The earliest clock time something is due; nil when nothing is.
    def next_due
      [@group_timer, *@sources.values, @v1_host_until, @v2_host_until, @query_at].compact.min
    end

    # Run what is due at now.
    def tick(now)
      change(now) { [] }
    end

    # A v3 group record (Tables 8 and 9), after the compatibility mode's
    # translation (7.3.2) and RFC 4604's rules. querier says whether this
    # router is the querier: only a querier sends the Tables' Queries.
    def record(type, sources, now:, querier: true)
      raise ArgumentError, "unknown record type #{type.inspect}" unless RECORDS.include?(type)

      change(now) { apply(type, Set.new(sources.map(&:to_s)), now, querier) }
    end

    # A v1 Report: the v1 Host Present timer, the mode switched at once
    # (7.3.2), then IS_EX({}) (Table 14).
    def v1_report(now:, querier: true)
      return [] if ignore_older?

      change(now) do
        @v1_host_until = now + timers.older_host_present_interval
        compatibility_change(now) + apply(:is_ex, Set.new, now, querier)
      end
    end

    # A v2 Report: the v2 Host Present timer, then IS_EX({}) (Tables 13
    # and 14).
    def v2_report(now:, querier: true)
      return [] if ignore_older?

      change(now) do
        @v2_host_until = now + timers.older_host_present_interval
        compatibility_change(now) + apply(:is_ex, Set.new, now, querier)
      end
    end

    # A v2 Leave: TO_IN({}) (Table 13), ignored in v1 mode (7.3.2). In v3
    # mode too a Leave is TO_IN({}): 7.3.2 does not say, and a querier
    # asks before it prunes, so a Leave heard there costs a Query.
    def leave(now:, querier: true)
      return [] if ignore_older?

      change(now) { effective_compatibility == 1 ? [] : apply(:to_in, Set.new, now, querier) }
    end

    # A Group Specific or Group-and-Source Specific Query for this group,
    # heard from another router, querier or not (Table 10, 4.1.5). With S
    # set nothing changes. A v2 Group Specific Query lowers the Group
    # Timer to LMQC times its own Max Response Time (RFC 2236 3).
    def query_heard(query, now:)
      change(now) do
        if query.version == 3 && !query.s?
          lmqt = timers.last_member_query_time
          if query.sources.empty?
            lower_group_timer(now + lmqt)
          else
            query.sources.each { lower_source_timer(_1, now + lmqt) }
          end
        elsif query.version == 2
          lower_group_timer(now + (timers.last_member_query_count_value * query.max_resp))
        end
        []
      end
    end

    def to_s
      "#{@group} #{membership || 'none'} v#{@compatibility}"
    end

    private

    # Runs what was due at now, the block, then the Queries it asked for,
    # all at once, so two Table 9 actions are one transmission (6.6.3);
    # and adds a MembershipChange when Table 7's suggestion moved.
    def change(now)
      before = membership
      out = expire(now)
      out.concat(compatibility_change(now))
      @send_now = false
      out.concat(yield)
      out.concat(send_queries(now)) if @send_now
      after = membership
      out << MembershipChange.new(@group, before, after) unless before == after
      out
    end

    # Older Reports and Leaves are ignored in the SSM range (RFC 4604 3.5,
    # 3.7), and when older hosts are not served (7.3.1).
    def ignore_older?
      @ssm || !@older_hosts
    end

    # The mode records are read in: the group's, no newer than the
    # router's configured version.
    def effective_compatibility
      [@compatibility, @version].min
    end

    def compatibility_change(now)
      mode = if @v1_host_until && @v1_host_until > now then 1
             elsif @v2_host_until && @v2_host_until > now then 2
             else 3
             end
      return [] if mode == @compatibility

      from = @compatibility
      @compatibility = mode
      [CompatibilityChange.new(@group, from, mode)]
    end

    def apply(type, b, now, querier)
      return [] if @ssm && %i[is_ex to_ex].include?(type)

      compat = effective_compatibility
      if compat <= 2
        return [] if type == :block
        return [] if type == :to_in && compat == 1

        b = Set.new if type == :to_ex
      end
      @mode == :include ? from_include(type, b, now, querier) : from_exclude(type, b, now, querier)
    end

    # Tables 8 and 9 from INCLUDE (A).
    def from_include(type, b, now, querier)
      a = Set.new(@sources.keys)
      gmi = now + timers.group_membership_interval
      case type
      when :is_in, :allow
        b.each { @sources[_1] = gmi }
        []
      when :is_ex, :to_ex
        @mode = :exclude
        (b - a).each { @sources[_1] = nil }
        (a - b).each { @sources.delete(_1) }
        @group_timer = gmi
        type == :to_ex ? query_sources(a & b, now, querier) : []
      when :block
        query_sources(a & b, now, querier)
      when :to_in
        b.each { @sources[_1] = gmi }
        query_sources(a - b, now, querier)
      end
    end

    # Tables 8 and 9 from EXCLUDE (X, Y).
    def from_exclude(type, a, now, querier)
      x = Set.new(@sources.select { |_, t| t }.keys)
      y = Set.new(@sources.keys) - x
      gmi = now + timers.group_membership_interval
      case type
      when :is_in, :allow
        a.each { @sources[_1] = gmi }
        []
      when :is_ex
        (a - x - y).each { @sources[_1] = gmi }
        ((x - a) + (y - a)).each { @sources.delete(_1) }
        @group_timer = gmi
        []
      when :block
        (a - x - y).each { @sources[_1] = @group_timer }
        query_sources(a - y, now, querier)
      when :to_ex
        (a - x - y).each { @sources[_1] = @group_timer }
        ((x - a) + (y - a)).each { @sources.delete(_1) }
        @group_timer = gmi
        query_sources(a - y, now, querier)
      when :to_in
        a.each { @sources[_1] = gmi }
        query_sources(x - a, now, querier) + query_group(now, querier)
      end
    end

    # "Send Q(G,X)" (6.6.3.2): each source of X whose timer is above LMQT
    # gets LMQC retransmissions and its timer lowered to LMQT, and the
    # Queries go at once. A router configured for v2 sends none: its
    # Queries are 8 octets (7.3.1), and its timers are left alone.
    def query_sources(x, now, querier)
      return [] unless querier && @version == 3

      t = timers
      lmqt = now + t.last_member_query_time
      fresh = x.select { (e = @sources[_1]) && e > lmqt }
      return [] if fresh.empty?

      fresh.each do |s|
        @source_queries[s] = [now, t.last_member_query_count_value]
        @sources[s] = lmqt
      end
      @send_now = true
      []
    end

    # "Send Q(G)" (6.6.3.1): the Group Timer lowered to LMQT, a Group
    # Specific Query at once, and LMQC - 1 more. While the Group Timer is
    # still at or below LMQT from the last, its Queries are already
    # being sent and keep their times, as a source's do in
    # query_sources: starting them again would leave a host less than
    # the Max Response Time before the group expires.
    def query_group(now, querier)
      return [] unless querier

      lmqt = now + timers.last_member_query_time
      return [] if @group_query && !(@group_timer && @group_timer > lmqt)

      lower_group_timer(lmqt)
      @group_query = [now, timers.last_member_query_count_value]
      @send_now = true
      []
    end

    def lower_group_timer(at)
      @group_timer = at if @group_timer && @group_timer > at
    end

    def lower_source_timer(source, at)
      s = source.to_s
      @sources[s] = at if @sources[s] && @sources[s] > at
    end

    # The Queries due now: the Group Specific Query, with S set when the
    # Group Timer is above LMQT, and the sources due, in two
    # Group-and-Source Specific Queries, S set for those above LMQT and S
    # clear for the others, each left out when it has none (6.6.3). Each
    # keeps its own time: a new "Send Q" goes at once for its own
    # sources, and a pending one's next stays LMQI after its last, so
    # only Queries due at the same time are merged.
    def send_queries(now)
      t = timers
      lmqt = now + t.last_member_query_time
      out = []
      if @group_query && @group_query[0] <= now
        out << specific([], now, s: !@group_timer.nil? && @group_timer > lmqt)
        @group_query = next_query(@group_query, now)
      end
      @source_queries.select! { |s, _| @sources[s] }
      due = @source_queries.select { |_, (at, _)| at <= now }.keys
      unless due.empty?
        above, below = due.partition { @sources[_1] > lmqt }
        out << specific(above, now, s: true) unless above.empty?
        out << specific(below, now, s: false) unless below.empty?
        due.each do |s|
          left = next_query(@source_queries[s], now)
          left ? @source_queries[s] = left : @source_queries.delete(s)
        end
      end
      @query_at = [@group_query&.first, *@source_queries.values.map(&:first)].compact.min
      out
    end

    # After a Query is sent: the next LMQI later while any is left.
    def next_query((_, left), now)
      left > 1 ? [now + timers.last_member_query_interval, left - 1] : nil
    end

    def specific(sources, now, s:)
      t = timers
      q = if @version == 2
            Query.new(version: 2, max_resp: t.last_member_query_interval, group: @group)
          else
            Query.new(version: 3, max_resp: t.last_member_query_interval, group: @group, s: s,
                      qrv: t.robustness > 7 ? 0 : t.robustness, qqi: t.query_interval,
                      sources: sources.sort_by { IPAddr.new(_1).to_i })
          end
      Send.new(q, @group)
    end

    # Timers that ran out at or before now, in order: the Host Present
    # timers, the queries due, the source timers, then the Group Timer
    # (6.2.2, 6.2.3, 6.5).
    def expire(now)
      out = []
      out.concat(send_queries(@query_at)) while @query_at && @query_at <= now
      if @mode == :include
        @sources.reject! { |_, t| t && t <= now }
      else
        @sources.each_key { |s| @sources[s] = nil if @sources[s] && @sources[s] <= now }
        if @group_timer && @group_timer <= now
          @mode = :include
          @group_timer = nil
          @group_query = nil
          @sources.select! { |_, t| t }
        end
      end
      @v1_host_until = nil if @v1_host_until && @v1_host_until <= now
      @v2_host_until = nil if @v2_host_until && @v2_host_until <= now
      out
    end
  end
end

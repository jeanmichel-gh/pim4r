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
require 'igmp/message'
require 'igmp/query'
require 'igmp/report'
require 'igmp/send'
require 'igmp/timers'
require 'igmp/v3_report'

module IGMP
  # A host's IGMP on one interface (RFC 9776 section 5, 7.2): the
  # interface state from its sockets' (3.2), the State-Change Reports
  # and their retransmissions (5.1), the answers to Queries (5.2), and
  # the Host Compatibility Mode, with the v1 and v2 behaviour of RFC
  # 2236 when an older querier is present (7.2.1).
  #
  # It is what pim4r-sim runs for each simulated host. No socket and no
  # clock: told the time with each call, it answers with actions.
  # Randomness is injected, for the delays of 5.1 and 5.2.
  #
  #   h = Host.new(address: '10.0.0.9', random: Random.new(1))
  #   h.listen('239.1.1.1', :exclude, [], now: 0.0)
  #                             # => [Send(v3 Report [TO_EX 239.1.1.1 {}])]
  #   h.tick(h.next_due)        # => [Send(the same)]: robustness 2
  #   h.receive(query, src: '10.0.0.1', now: 30.0)
  #                             # => []: an answer is scheduled
  class Host
    # The Host Compatibility Mode changed (Table 11): 1, 2 or 3.
    CompatibilityChange = Data.define(:from, :to) do
      def to_s = "host compatibility v#{from} -> v#{to}"
    end

    # One interface record (3.2).
    Record = Data.define(:mode, :sources) do
      def to_s = "#{mode.upcase} {#{sources.join(', ')}}"
    end

    NONE = Record.new(:include, [].freeze)

    # The largest IGMP message packed, unless the interface says: an
    # Ethernet MTU less an IP header with the Router Alert option.
    MAX_OCTETS = 1500 - 24

    # The smallest that holds a Report with one record of one source.
    MIN_OCTETS = 8 + 8 + 4

    attr_reader :address, :timers, :compatibility, :v1_querier_until, :v2_querier_until, :max_octets, :version

    VERSIONS = [1, 2, 3].freeze

    # address        the host's address, the Reports' source
    # timers         the host's Timers: its robustness, the Unsolicited
    #                Report Interval, and the defaults 8.12 asks for
    # random         a Random
    # older_queriers false to stay in v3 whatever Queries are heard, for
    #                an SSM-only network (7.2.1's option)
    # max_octets     the largest Report, the interface's MTU less its IP
    #                header (4.2.17)
    # version        the newest IGMP the host speaks: 3, or 2 for an RFC
    #                2236 host, 1 for an RFC 1112 one. Its mode never goes
    #                above it (Table 11 with the host's own version), as
    #                the behaviours old_host and old_v1_host (docs/igmp.md)
    def initialize(address:, timers: Timers.new, random: Random.new, older_queriers: true,
                   max_octets: MAX_OCTETS, version: 3)
      raise ArgumentError, "max_octets #{max_octets} holds no record (#{MIN_OCTETS} at least)" \
        unless max_octets.is_a?(Integer) && max_octets >= MIN_OCTETS

      @version = checked_version(version)

      @max_octets = max_octets
      @address = address.to_s
      @timers = timers
      @random = random
      @older_queriers = older_queriers
      @sockets = Hash.new { |h, k| h[k] = {} }
      @state = {}
      @compatibility = @version
      @v1_querier_until = nil
      @v2_querier_until = nil
      cancel
    end

    # The interface records, by group (3.2).
    def state
      @state.dup
    end

    def record(group)
      @state[group.to_s]
    end

    # IPMulticastListen(socket, interface, group, mode, sources) (3.1):
    # INCLUDE with no source ends the socket's record. The interface
    # record is made again from every socket's (3.2), and a change is
    # reported at once (5.1, or RFC 2236 3 in an older mode).
    def listen(group, mode, sources, now:, socket: 0)
      group = group.to_s
      raise ArgumentError, "#{Message::ALL_SYSTEMS} is always received, and never reported (5)" \
        if group == Message::ALL_SYSTEMS
      raise ArgumentError, "mode #{mode.inspect} is not :include or :exclude" unless %i[include exclude].include?(mode)

      out = due(now)
      list = sources.map(&:to_s).uniq
      if mode == :include && list.empty?
        @sockets[socket].delete(group)
        @sockets.delete(socket) if @sockets[socket].empty?
      else
        @sockets[socket][group] = Record.new(mode, sort(list))
      end
      old = @state[group] || NONE
      fresh = interface_record(group)
      fresh ? @state[group] = fresh : @state.delete(group)
      out.concat(changed(group, old, fresh || NONE, now)) unless old == (fresh || NONE)
      out
    end

    # The newest version the host speaks from now: its mode the older of
    # that and its queriers' (Table 11), so back to 3 only once no older
    # querier is present. The mode's change cancels what was pending, as
    # a querier's does (7.2.1).
    def speak(version, now:)
      @version = checked_version(version)
      due(now)
    end

    # The group gone as a host that leaves without a word: no Report and
    # no Leave, and none of the group's pending ones (the behaviour
    # silent_leave, docs/igmp.md). The routers find out when its Group
    # Membership Interval runs out (9776 8.4).
    def forget(group)
      group = group.to_s
      @sockets.each_value { _1.delete(group) }
      @sockets.reject! { |_, groups| groups.empty? }
      @state.delete(group)
      [@fmc_left, @source_left, @change_at, @group_at, @old_at, @old_left, @last_reporter].each { _1.delete(group) }
      []
    end

    # A Query, or another host's v1 or v2 Report, heard on the
    # interface. Other messages are not a host's (5).
    def receive(message, src:, now:)
      out = due(now)
      case message
      when Query then out.concat(query(message, now))
      when Report then suppress(message.group)
      end
      out
    end

    def next_due
      [@v1_querier_until, @v2_querier_until, @general_at, *@change_at.values, *@group_at.values.map(&:first),
       *@old_at.values].compact.min
    end

    def tick(now)
      due(now)
    end

    private

    # 3.2: any EXCLUDE makes the record EXCLUDE, with the intersection of
    # the EXCLUDE lists less every INCLUDE source; else INCLUDE with the
    # union. nil when no socket has the group.
    def interface_record(group)
      recs = @sockets.values.filter_map { _1[group] }
      return nil if recs.empty?

      inc, exc = recs.partition { _1.mode == :include }
      if exc.empty?
        Record.new(:include, sort(inc.flat_map(&:sources).uniq))
      else
        common = exc.map { Set.new(_1.sources) }.reduce(:&)
        Record.new(:exclude, sort((common - inc.flat_map(&:sources)).to_a))
      end
    end

    def cancel
      # 5.1: per group, the Filter-Mode-Change Reports left, the sources'
      # retransmissions left, and when the next goes.
      @fmc_left = {}
      @source_left = Hash.new { |h, k| h[k] = {} }
      @change_at = {}
      # 5.2: the Interface Timer, and per group a time and its sources.
      @general_at = nil
      @group_at = {}
      # RFC 2236 3, in an older mode: per group a Report timer, the
      # unsolicited Reports left, and whether this host reported last.
      @old_at = {}
      @old_left = {}
      @last_reporter = {}
    end

    # What ran out at or before now: the Querier Present timers first,
    # since a mode change cancels the rest (7.2.1), then the Reports due.
    def due(now)
      out = []
      @v1_querier_until = nil if @v1_querier_until && @v1_querier_until <= now
      @v2_querier_until = nil if @v2_querier_until && @v2_querier_until <= now
      out.concat(mode_change)
      @change_at.select { |_, t| t <= now }.keys.each { out.concat(transmit_change(_1, now)) }
      if @general_at && @general_at <= now
        @general_at = nil
        out.concat(current_state(@state.keys))
      end
      @group_at.select { |_, (t, _)| t <= now }.each do |g, (_, b)|
        @group_at.delete(g)
        out.concat(group_answer(g, b))
      end
      @old_at.select { |_, t| t <= now }.keys.each { out.concat(old_report(_1, now)) }
      out
    end

    def checked_version(version)
      raise ArgumentError, "version #{version.inspect} is not one of #{VERSIONS.join(', ')}" unless VERSIONS.include?(version)

      version
    end

    # Table 11, never above the host's own version.
    def mode_change
      mode = if @v1_querier_until then 1
             elsif @v2_querier_until then 2
             else 3
             end
      mode = [mode, @version].min
      return [] if mode == @compatibility

      from = @compatibility
      @compatibility = mode
      cancel
      [CompatibilityChange.new(from, mode)]
    end

    def changed(group, old, fresh, now)
      return old_change(group, old, fresh, now) if @compatibility < 3

      if old.mode != fresh.mode
        @fmc_left[group] = @timers.robustness
        @source_left.delete(group)
      else
        ((Set.new(old.sources) ^ Set.new(fresh.sources))).each { @source_left[group][_1] = @timers.robustness }
      end
      transmit_change(group, now)
    end

    # One State-Change Report for the group, from Table 4, then the next
    # at a random time in (0, Unsolicited Report Interval) while any is
    # left (5.1).
    def transmit_change(group, now)
      @change_at.delete(group)
      rec = @state[group] || NONE
      records = []
      if @fmc_left[group]&.positive?
        records << { type: rec.mode == :include ? :to_in : :to_ex, group: group, sources: rec.sources }
        @fmc_left[group] -= 1
        @fmc_left.delete(group) if @fmc_left[group].zero?
      elsif (left = @source_left[group]) && !left.empty?
        forwarded, blocked = left.keys.partition { forwarded?(rec, _1) }
        records << { type: :allow, group: group, sources: sort(forwarded) } unless forwarded.empty?
        records << { type: :block, group: group, sources: sort(blocked) } unless blocked.empty?
        left.transform_values! { _1 - 1 }.reject! { |_, n| n.zero? }
      end
      @source_left.delete(group) if @source_left.key?(group) && @source_left[group].empty?
      @change_at[group] = now + (@random.rand * @timers.unsolicited_report_interval) if pending?(group)
      pack(records)
    end

    def pending?(group)
      @fmc_left.key?(group) || (@source_left.key?(group) && !@source_left[group].empty?)
    end

    # Table 4's "must be forwarded".
    def forwarded?(rec, source)
      rec.mode == :include ? rec.sources.include?(source) : !rec.sources.include?(source)
    end

    def query(q, now)
      out = heard_older(q, now)
      return out + old_query(q, now) if @compatibility < 3
      return out if @state.empty?

      delay = @random.rand * max_resp(q)
      # 5.2's rules, the first that matches.
      if @general_at && @general_at < now + delay
        nil
      elsif q.kind == :general
        @general_at = now + delay
      elsif !@group_at.key?(q.group)
        @group_at[q.group] = [now + delay, Set.new(q.sources)]
      else
        at, b = @group_at[q.group]
        b = q.kind == :group || b.empty? ? Set.new : b + q.sources
        @group_at[q.group] = [[at, now + delay].min, b]
      end
      out
    end

    # A v1 Query, or a v2 General Query, sets its Querier Present timer
    # and the mode at once; a v2 Group Specific Query does not (7.2.1).
    def heard_older(q, now)
      return [] unless @older_queriers

      if q.version == 1
        @v1_querier_until = now + @timers.older_version_querier_present_interval
      elsif q.version == 2 && q.kind == :general
        @v2_querier_until = now + @timers.older_version_querier_present_interval
      end
      mode_change
    end

    # A v1 Query's Max Resp Code of 0 is 10 s (7.2.1).
    def max_resp(q)
      q.version == 1 ? 10.0 : q.max_resp
    end

    # 5.2: one Current-State Record per group with state, packed.
    def current_state(groups)
      records = groups.filter_map do |g|
        rec = @state[g]
        rec && { type: rec.mode == :include ? :is_in : :is_ex, group: g, sources: rec.sources }
      end
      pack(records)
    end

    # 5.2 and Table 5: a Group Specific Query's answer is the group's
    # record; a Group-and-Source Specific one's the queried sources the
    # host wants, if any.
    def group_answer(group, queried)
      rec = @state[group]
      return [] unless rec
      return current_state([group]) if queried.empty?

      want = rec.mode == :include ? queried & rec.sources : queried - rec.sources
      return [] if want.empty?

      pack([{ type: :is_in, group: group, sources: sort(want.to_a) }])
    end

    # Records in as many Reports of max_octets as they need (4.2.17). A
    # record too big for one alone is split, each part in a Report of
    # its own; an IS_EX or TO_EX is cut to the sources that fit, the
    # first in address order, so the same ones go each time.
    def pack(records)
      out = []
      batch = []
      size = 8
      fit = (@max_octets - 16) / 4
      records.flat_map { fitted(_1, fit) }.each do |r|
        n = 8 + (4 * r[:sources].size)
        if !batch.empty? && size + n > @max_octets
          out << batch
          batch = []
          size = 8
        end
        batch << r
        size += n
      end
      out << batch unless batch.empty?
      out.map { Send.new(V3Report.new(records: _1), Message::ALL_V3_ROUTERS) }
    end

    def fitted(record, fit)
      sources = record[:sources]
      return [record] if sources.size <= fit
      return [record.merge(sources: sort(sources).first(fit))] if %i[is_ex to_ex].include?(record[:type])

      sort(sources).each_slice(fit).map { record.merge(sources: _1) }
    end

    # RFC 2236 3, and RFC 1112 for v1: a group is joined or left, never
    # its sources. A join sends a Report at once, and Robustness - 1 more
    # at random within RFC 2236's Unsolicited Report Interval, 10 s, not
    # v3's 1 s, as Linux does; a leave sends a
    # v2 Leave when this host reported last, and nothing in v1 mode.
    def old_change(group, old, fresh, now)
      was = old != NONE
      is = fresh != NONE
      if is && !was
        @old_left[group] = @timers.robustness - 1
        report_now(group, now)
      elsif was && !is
        @old_at.delete(group)
        @old_left.delete(group)
        last = @last_reporter.delete(group)
        @compatibility == 2 && last ? [Send.new(Leave.new(group: group), Message::ALL_ROUTERS)] : []
      else
        []
      end
    end

    def report_now(group, now)
      @last_reporter[group] = true
      left = @old_left[group].to_i
      if left.positive?
        @old_left[group] = left - 1
        @old_at[group] = now + (@random.rand * @timers.v2_unsolicited_report_interval)
      else
        @old_left.delete(group)
        @old_at.delete(group)
      end
      [Send.new(Report.new(version: @compatibility, group: group), group)]
    end

    def old_report(group, now)
      @old_at.delete(group)
      @state.key?(group) ? report_now(group, now) : []
    end

    # RFC 2236 3: a delay in (0, Max Response Time] for each group the
    # Query asks about; a running timer is reset only to an earlier time.
    def old_query(q, now)
      groups = q.kind == :general ? @state.keys : [q.group] & @state.keys
      groups.each do |g|
        at = now + (@random.rand * max_resp(q))
        @old_at[g] = at if @old_at[g].nil? || at < @old_at[g]
      end
      []
    end

    # Another host's Report stops this host's timer for the group, and
    # it no longer reported last (RFC 2236 3). In v3 mode nothing: an
    # SSM-aware host is never suppressed (7.2.2).
    def suppress(group)
      return if @compatibility == 3 || !@old_at.key?(group)

      @old_at.delete(group)
      @old_left.delete(group)
      @last_reporter[group] = false
    end

    def sort(list)
      list.sort_by { IPAddr.new(_1).to_i }
    end
  end
end

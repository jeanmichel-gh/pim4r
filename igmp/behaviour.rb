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
require 'socket'

module IGMP
  # The faults one message cannot show: hosts or routers that misbehave
  # over time (routescope docs/design/igmp.md, "IGMP::Fault and
  # IGMP::Behaviour"). A Fault is a packet; a Behaviour is members of
  # a LAN.
  #
  # A host script changes the hosts it is given, IGMP::Hosts that
  # whoever runs them goes on running: an older version, a group
  # forgotten, joins and leaves. A router script is a router of its own
  # at its address, an IGMP::Router, or a storm of Queries, which the
  # runner gives what it hears and sends what it sends.
  #
  #   b = Behaviour.new(:lower_querier, address: '10.1.0.2')
  #   b.start(now)                       # => [Act(address, [Send(...)])]
  #   b.receive(message, src: src, now: now)
  #   b.tick(now) if b.next_due && b.next_due <= now
  #
  # Each call answers Acts: a member's address and what it does, Sends
  # and news, as Host and Router answer them.
  class Behaviour
    Act = Data.define(:address, :actions)

    # name: [:host or :router, what it does, what the RFCs expect of the
    # router, the sections]. As routescope docs/design/igmp.md's table.
    SCRIPTS = {
      silent_leave: [:host, 'a host goes without a Leave',
                     'the group times out after the Group Membership Interval, 270 s', '9776 8.4'],
      old_host: [:host, 'a host speaks v2',
                 'the group goes to v2 mode, and back to v3 260 s after the last v2 Report', '9776 7.3.2, 8.13'],
      ssm_v2: [:host, 'a v2 Report for an SSM group, as Linux sends', 'ignored', '4604 3.5'],
      lower_querier: [:router, 'a router with a lower address queries',
                      'it becomes querier; we stop querying until 255 s without its Queries', '9776 6.6.2'],
      old_querier: [:router, 'a querier speaks v2 while we are configured for v3',
                    'a rate-limited warning, our version stays 3; from a lower address it is querier, and we query ' \
                    'v3 again once its Other Querier Present timer runs out', '9776 7.3.1, 6.6.2'],
      query_storm: [:router, 'many Group-and-Source Specific Queries with long source lists',
                    "with S clear, every router lowers the listed sources' timers to the Last Member Query Time and " \
                    'the sources go unless a host reports them; with S set, no timer changes', '9776 4.1.5, 6.6.1, 9.1'],
      slow_querier: [:router, 'a lower router queries with a QQIC of 60 s and a QRV of 3',
                     'we adopt both: a Group Membership Interval of 200 s, an Other Querier Present Interval of 185 s',
                     '9776 4.1.6, 4.1.7, 8.4, 8.5'],
      old_v1_host: [:host, 'a host speaks v1',
                    'the group goes to v1 mode and ignores Leaves until 260 s after the last v1 Report',
                    '9776 7.3.2, Table 12'],
      churn: [:host, 'hosts join and leave many groups fast',
              'every change reaches PIM, and state is the same as a slow run', '9776 6.4'],
      crowd: [:host, 'many hosts, each answering every Query',
              'the group table holds; the time to answer is recorded', '9776 5.2, 8.14.3']
    }.freeze

    # What each script needs given.
    NEEDS = {
      silent_leave: %i[hosts group], old_host: %i[hosts], ssm_v2: %i[hosts group], old_v1_host: %i[hosts],
      churn: %i[hosts], crowd: %i[address group], lower_querier: %i[address], old_querier: %i[address],
      slow_querier: %i[address], query_storm: %i[address group sources]
    }.freeze

    SSM = IPAddr.new(Router::SSM.first)
    # The most hosts a crowd makes, as pim4r-sim's.
    MAX_CROWD = 1000
    # churn's defaults: its groups, from group up, and its changes.
    CHURN_GROUP = '239.100.0.1'
    CHURN_GROUPS = 10
    CHURN_CHANGES = 100

    def self.names = SCRIPTS.keys
    def self.role(name) = SCRIPTS.fetch(name.to_sym)[0]

    attr_reader :name, :hosts, :router, :changes, :address

    # hosts     the host scripts' hosts; a crowd's own, made here
    # address   a router script's address; a crowd's first host's
    # group     silent_leave's and ssm_v2's group; query_storm's; a
    #           crowd's; churn's first group (239.100.0.1)
    # sources   query_storm's sources, each Query's
    # suppress  query_storm's S flag (4.1.5)
    # count     churn's groups (10); a crowd's hosts (1000)
    # changes   churn's changes in all (100)
    # period    seconds between query_storm's Queries (1) or churn's
    #           changes (0.1)
    # random    churn's draws, and a crowd's hosts'
    def initialize(name, hosts: [], address: nil, group: nil, sources: [], suppress: false, count: nil,
                   changes: CHURN_CHANGES, period: nil, random: Random.new)
      name = name.to_sym
      raise ArgumentError, "unknown behaviour #{name.inspect}, one of #{SCRIPTS.keys.join(', ')}" unless SCRIPTS.key?(name)

      @name = name
      @hosts = hosts
      @address = address&.to_s
      @group = group&.to_s
      @sources = sources.map(&:to_s)
      @suppress = suppress
      @random = random
      given = { hosts: !hosts.empty?, address: !@address.nil?, group: !@group.nil?, sources: !@sources.empty? }
      missing = NEEDS.fetch(name).reject { given[_1] }
      raise ArgumentError, "#{name} needs #{missing.join(', ')}" unless missing.empty?

      @changes = 0
      @at = nil
      setup(count, changes, period)
    end

    def role = SCRIPTS[@name][0]
    def description = SCRIPTS[@name][1]
    def expect = SCRIPTS[@name][2]
    def rfc = "RFC #{SCRIPTS[@name][3]}"

    def start(now)
      case @name
      when :silent_leave then @hosts.map { Act.new(_1.address, _1.forget(@group)) }
      when :old_host then @hosts.map { Act.new(_1.address, _1.speak(2, now: now)) }
      when :old_v1_host then @hosts.map { Act.new(_1.address, _1.speak(1, now: now)) }
      when :ssm_v2
        @hosts.map { |h| Act.new(h.address, h.speak(2, now: now) + h.listen(@group, :exclude, [], now: now)) }
      when :crowd then @hosts.map { Act.new(_1.address, _1.listen(@group, :exclude, [], now: now)) }
      when :churn then change(now)
      when :query_storm then storm(now)
      else [Act.new(@address, @router.start(now))]
      end
    end

    # Started, whether the script has no more to do: silent_leave and
    # crowd at once, churn after its last change. The others run until
    # stopped.
    def done?
      case @name
      when :silent_leave, :crowd then true
      when :churn then @at.nil?
      else false
      end
    end

    # A message heard on the LAN: a router script's router takes it.
    def receive(message, src:, now:)
      @router ? [Act.new(@address, @router.receive(message, src: src, now: now))] : []
    end

    def next_due = @router ? @router.next_due : @at

    def tick(now)
      return [Act.new(@address, @router.tick(now))] if @router
      return [] unless @at && @at <= now

      @name == :churn ? change(now) : storm(now)
    end

    # The script ends: its timers, and a router's own; an older host
    # speaks v3 again, and ssm_v2's hosts forget its group first. The
    # other hosts keep what the script left them.
    def stop(now)
      @at = nil
      return [Act.new(@address, @router.stop(now))] if @router

      case @name
      when :old_host, :old_v1_host then @hosts.map { Act.new(_1.address, _1.speak(3, now: now)) }
      when :ssm_v2 then @hosts.map { |h| Act.new(h.address, h.forget(@group) + h.speak(3, now: now)) }
      else []
      end
    end

    private

    def setup(count, changes, period)
      case @name
      when :ssm_v2
        raise ArgumentError, "ssm_v2: #{@group} is not in the SSM range, #{SSM}/8" unless SSM.include?(IPAddr.new(@group))

        # Its Report is a join's, and its stop forgets the group: a host
        # already listening would send none, and lose its own at the stop.
        member = @hosts.find { _1.record(@group) }
        raise ArgumentError, "ssm_v2: #{member.address} already listens to #{@group}" if member
      when :crowd
        n = count || MAX_CROWD
        raise ArgumentError, "crowd: count #{n} is not 1 to #{MAX_CROWD}" unless n.is_a?(Integer) && n.between?(1, MAX_CROWD)

        first = IPAddr.new(@address).to_i
        @hosts = Array.new(n) do |i|
          Host.new(address: IPAddr.new(first + i, Socket::AF_INET).to_s, random: Random.new(@random.rand(1 << 31)))
        end
      when :churn
        base = IPAddr.new(@group || CHURN_GROUP).to_i
        @groups = Array.new(count || CHURN_GROUPS) { IPAddr.new(base + _1, Socket::AF_INET).to_s }
        @left = changes
        @period = period || 0.1
      when :query_storm then @period = period || 1.0
      when :lower_querier then @router = Router.new(address: @address)
      when :old_querier then @router = Router.new(address: @address, version: 2)
      when :slow_querier then @router = Router.new(address: @address, timers: Timers.new(robustness: 3, query_interval: 60))
      end
    end

    # churn: a host drawn joins a group drawn, or leaves it if it had it.
    def change(now)
      h = @hosts[@random.rand(@hosts.size)]
      g = @groups[@random.rand(@groups.size)]
      actions = h.record(g) ? h.listen(g, :include, [], now: now) : h.listen(g, :exclude, [], now: now)
      @changes += 1
      @left -= 1
      @at = @left.positive? ? now + @period : nil
      [Act.new(h.address, actions)]
    end

    # query_storm: one Group-and-Source-Specific Query, to the group
    # (9776 4.1.12), with the Last Member Query Interval as its Max Resp.
    def storm(now)
      @at = now + @period
      q = Query.new(version: 3, max_resp: Timers::LAST_MEMBER_QUERY_INTERVAL, group: @group, sources: @sources,
                    s: @suppress)
      [Act.new(@address, [Send.new(q, @group)])]
    end
  end
end

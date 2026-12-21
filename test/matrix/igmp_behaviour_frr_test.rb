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

require 'test/unit'
require_relative '../support/fault_matrix'
require_relative 'frr_igmp_lab'

# FRR's pimd against IGMP::Behaviour's ten scripts (routescope
# docs/design/igmp.md, step 7): FRR the router alone on a LAN with
# pim4r-sim's hosts and router scripts, in network namespaces. Root, and
# FRR, as the fault matrix's column. A /16, so a crowd's thousand hosts
# are on FRR's subnet.
#
#   f veth0 10.1.0.20/16 (FRR pimd, IGMP) -- veth0 10.1.0.9/16 s (pim4r-sim)
#                                            hosts 10.1.0.30, .31; a router script at 10.1.0.2
#
#   sudo env "PATH=$PATH" PIM4R_FRR=image bundle exec ruby -I. test/matrix/igmp_behaviour_frr_test.rb
#
# FRR's timers are short, so a run takes minutes and not the RFC's
# defaults: a Query Interval of 10 s, a robustness of 2, a Max Response
# Time of 5 s, so a Group Membership Interval of 25 s, and a Last Member
# Query Interval of 1 s, twice. A cell says what FRR did, and FRR's own
# timers beside it. It records, and holds nothing: it fails only when the
# lab cannot be set up or a script cannot start. With PIM4R_MATRIX_DOC
# set, shutdown writes the rows into docs/fault-matrix.json, under
# "igmp", and renders docs/fault-matrix.md again.
class IgmpBehaviourFrr_Test < Test::Unit::TestCase
  include FrrIgmpLab

  # The Max Response Time before the Query Interval: FRR refuses a Query
  # Interval not above the Max Response Time in force, 10 s by default.
  # FRR 10.7.1 reads query-max-response-time in tenths of a second,
  # though its help says seconds: 5 gave 500 ms, 50 gives 5 s.
  LINES = ['ip igmp', 'ip igmp version 3', 'ip igmp query-max-response-time 50', 'ip igmp query-interval 10',
           'ip igmp robustness 2', 'ip igmp last-member-query-interval 10', 'ip igmp last-member-query-count 2'].freeze
  H = '10.1.0.30'
  LOWER = '10.1.0.2'
  G = '239.1.1.1'
  SSM = '232.1.1.1'
  S1 = '10.9.9.9'
  S2 = '10.9.9.10'
  CROWD = '10.1.1.0'
  CROWD_GROUP = '239.2.2.2'

  class << self
    attr_accessor :rows, :frr, :versions
  end

  def self.shutdown
    return unless ENV['PIM4R_MATRIX_DOC'] && rows && rows.size == IGMP::Behaviour.names.size

    FaultMatrix.save(:frr_behaviours, { 'date' => Time.now.utc.strftime('%F'), 'kernel' => `uname -r`.strip,
                                        'versions' => "#{frr}; #{versions}", 'rows' => rows }, protocol: :igmp)
  end

  def setup
    why = Lab.missing
    return unless why

    flunk(why) if ENV['PIM4R_REQUIRE_FRR'] == '1'
    omit(why)
  end

  def teardown = stop_frr_lab

  def test_behaviours
    start_frr_lab('ibf', LINES, mask: 16)
    # A rule with no target: it counts what f sends of IGMP but FRR's
    # General Queries, and drops nothing, since the hosts must hear
    # FRR's Group-Specific Queries. own_sent reads it.
    @net.run(:f, 'iptables -A OUTPUT -p igmp ! -d 224.0.0.1')
    self.class.frr = frr_ran
    self.class.versions = versions
    puts "\n#{self.class.frr} (#{@frr.mode})"
    rows = {}
    IGMP::Behaviour.names.each do |name|
      # A crowd brings its own thousand hosts, the sim's most.
      fresh(hosts: name != :crowd)
      rows[name.to_s] = send(name)
      puts "#{name}: #{rows[name.to_s]}"
    end
    self.class.rows = rows
  end

  private

  # A script's start: nothing left of the one before in the sim, FRR's
  # IGMP made again, and two hosts joined to nothing.
  def fresh(hosts: true)
    sim('/api/stop', igmp: true)
    fresh_frr(LINES, 3)
    sim('/api/igmp/hosts', interface: 'veth0', address: H, count: 2) if hosts
  end

  def behave(name, **keys) = sim('/api/igmp/behave', { name: name.to_s, **keys })

  def stop_behaviour(name) = sim('/api/igmp/behave', { name: name.to_s, stop: true })

  def join(**keys) = sim('/api/igmp/join', keys)

  # FRR's timers in seconds, as `show ip igmp interface` gives them.
  def timer(key) = iface.fetch(key) / 1000.0
  def gmi = timer('timerGroupMembershipIntervalMsec')
  def lmqt = timer('timerLastMemberQueryMsec')
  def older_host = timer('timerOlderHostPresentIntervalMsec')

  # The intervals FRR shows, each against the one RFC 9776 computes from
  # FRR's own robustness, Query Interval and Query Response Interval:
  # [JSON key, words, section, rv, qi, qri -> seconds].
  INTERVALS = {
    gmi: ['timerGroupMembershipIntervalMsec', 'Group Membership Interval', '8.4', ->(rv, qi, qri) { (rv * qi) + (2 * qri) }],
    other_querier: ['timerOtherQuerierPresentIntervalMsec', 'Other Querier Present Interval', '8.5',
                    ->(rv, qi, qri) { (rv * qi) + (0.5 * qri) }],
    older_host: ['timerOlderHostPresentIntervalMsec', 'Older Host Present Interval', '8.13',
                 ->(rv, qi, qri) { (rv * qi) + qri }]
  }.freeze

  # FRR's interval, in bold when it is not RFC 9776's from FRR's own
  # timers: "FRR's Group Membership Interval 25.0 s, not 8.4's 30.0 s".
  def interval(name, i = iface)
    key, words, section, rfc = INTERVALS.fetch(name)
    got = i.fetch(key) / 1000.0
    want = rfc.call(i['timerRobustnessVariable'], i['timerQueryInterval'], i['timerQueryResponseIntervalMsec'] / 1000.0)
    return "FRR's #{words} #{got} s" if (got - want).abs < 0.05

    "**FRR's #{words} #{got} s, not RFC 9776 #{section}'s #{want} s**"
  end

  def since(t0) = format('%.1f', now - t0)

  # When the block is true, polled every 0.2 s, in seconds from t0; nil
  # if it is not within seconds. What FRR does is measured, not held.
  def within(seconds, t0 = now)
    stop = now + seconds
    until yield
      return nil if now > stop

      sleep 0.2
    end
    format('%.1f', now - t0)
  end

  # What the sim's hosts sent of a kind, "v3 report": FRR's counters
  # also count its own kernel's Reports, for the groups pimd joins.
  def hosts_sent(kind) = sim('/api/igmp/hosts').dig('sent', kind).to_i

  # What f sent of IGMP but FRR's General Queries: its kernel's Reports,
  # for the groups pimd joins, which FRR's counters count as anyone's,
  # and FRR's Group-Specific Queries.
  def own_sent = @net.run(:f, 'iptables -L OUTPUT -v -x -n').lines.grep(/!224\.0\.0\.1/).first.split.first.to_i

  # A source's timer in FRR's group, in seconds.
  def source_timer(group, source) = seconds(sources(group).find { _1['source'] == source }&.fetch('timer', nil))

  # ---- the scripts, each a cell

  def silent_leave
    join(group: G)
    wait_for(10, "#{G} learned") { group(G) }
    t0 = now
    behave(:silent_leave, group: G)
    gone = within(gmi + 20, t0) { group(G).nil? }
    went = gone ? "group gone #{gone} s after the hosts forgot it" : "**group kept #{since(t0)} s after the hosts forgot it**"
    "#{went}; #{interval(:gmi)}"
  end

  def old_host
    behave(:old_host)
    join(group: G)
    g = wait_for(10, "#{G} learned") { group(G) }
    t0 = now
    before = hosts_sent('v3 report')
    stop_behaviour(:old_host)
    back = within(older_host + 30, t0) { group(G)&.fetch('version', nil) == 3 }
    v3 = hosts_sent('v3 report') - before
    again = back ? "v3 again #{back} s after they spoke v3" : "**still v#{group(G)&.fetch('version', nil)} #{since(t0)} s after they spoke v3, the hosts' #{v3} v3 Reports sent**"
    "v#{g['version']} mode while the hosts spoke v2; #{again}; #{interval(:older_host)}"
  end

  def ssm_v2
    before = counters.fetch('reportV2', 0)
    own = own_sent
    behave(:ssm_v2, group: SSM, hosts: [H])
    # Read: FRR counted more v2 Reports than its own kernel sent.
    read = within(10) { counters.fetch('reportV2', 0) - before > own_sent - own }
    sleep 1
    g = group(SSM)
    stop_behaviour(:ssm_v2)
    return "**kept: #{SSM} in v#{g['version']} mode, #{mode(g)}**" if g
    # No group says nothing unless FRR read the Report.
    return 'inconclusive: no v2 Report counted within 10 s' unless read

    "ignored: no #{SSM} group, the v2 Report read"
  end

  def lower_querier
    t0 = now
    behave(:lower_querier, interface: 'veth0', address: LOWER)
    took = within(20, t0) { iface['querierIp'] == LOWER }
    return "**FRR stays querier #{since(t0)} s after #{LOWER}'s Queries**" unless took

    i_then = iface
    qi = i_then['timerQueryInterval']
    opi = i_then.fetch('timerOtherQuerierPresentIntervalMsec') / 1000.0
    t1 = now
    stop_behaviour(:lower_querier)
    back = within(opi + 30, t1) { iface['querier'] == 'local' }
    # Its Other Querier Present Interval from the QQI it took (RFC 9776
    # 4.1.7, 8.5), less the Query Interval the router's last Query may
    # have come before the stop.
    again = if back.nil? then "**FRR not querier #{since(t1)} s after the script stopped**"
            elsif back.to_f < opi - qi then "**FRR querier again #{back} s after the script stopped**"
            else "FRR querier again #{back} s after the script stopped"
            end
    "#{LOWER} querier after #{took} s, its QQI of #{qi} s taken; #{again}; while #{LOWER} was querier, " \
      "#{interval(:other_querier, i_then)}"
  end

  def old_querier
    before = counters.fetch('queryV2', 0)
    log = said.length
    behave(:old_querier, interface: 'veth0', address: LOWER)
    heard = within(40) { counters.fetch('queryV2', 0) > before }
    sleep 5
    i = iface
    read = counters.fetch('queryV2', 0) - before
    warned = said[log..].to_s.scan(/query v2 from #{Regexp.escape(LOWER)} .* but we are using v3/).size
    stop_behaviour(:old_querier)
    # FRR querier still says nothing unless it read the v2 Query.
    return "inconclusive: no v2 Query counted within 40 s; FRR #{i['querier'] == 'local' ? 'still' : 'not'} querier" unless heard
    querier = i['querier'] == 'local' ? "**FRR stays querier, v#{i['version']}**" : "#{i['querierIp']} querier, FRR v#{i['version']}"
    "#{querier}; #{read} v2 Queries read, #{warned} warnings"
  end

  def query_storm
    join(group: G, sources: [S1, S2])
    wait_for(10, "#{G}'s sources") { sources(G).map { _1['source'] }.sort == [S1, S2].sort }
    behave(:query_storm, interface: 'veth0', address: LOWER, group: G, sources: [S1])
    low = {}
    stop = now + 10
    while now < stop
      [S1, S2].each { |s| (t = source_timer(G, s)) && low[s] = [low[s], t].compact.min }
      sleep 0.2
    end
    i = iface
    stop_behaviour(:query_storm)
    kept = sources(G).map { _1['source'] }.sort
    lowered = low[S1] && low[S1] <= lmqt ? "#{S1} lowered to #{low[S1]} s" : "**#{S1} not lowered: at least #{low[S1]} s**"
    "#{lowered}, #{S2} at least #{low[S2]} s; sources kept #{kept.join(', ')}, the hosts answering; " \
      "querier #{i['querierIp']}; FRR's LMQT #{lmqt} s"
  end

  def slow_querier
    t0 = now
    behave(:slow_querier, interface: 'veth0', address: LOWER)
    return "**FRR stays querier #{since(t0)} s after #{LOWER}'s Queries**" unless within(20) { iface['querierIp'] == LOWER }

    sleep 1
    i = iface
    stop_behaviour(:slow_querier)
    "#{LOWER} querier; FRR's robustness #{i['timerRobustnessVariable']}, Query Interval #{i['timerQueryInterval']} s, " \
      "Query Response Interval #{i['timerQueryResponseIntervalMsec'] / 1000.0} s; #{interval(:gmi, i)}; " \
      "#{interval(:other_querier, i)}; LMQT #{i['timerLastMemberQueryMsec'] / 1000.0} s"
  end

  def old_v1_host
    behave(:old_v1_host)
    join(group: G)
    g = wait_for(10, "#{G} learned") { group(G) }
    held = "#{mode(g)}, #{g['sourcesCount']} sources"
    stop_behaviour(:old_v1_host)
    # The leave counts only in v1 mode, where a TO_IN({}) is ignored
    # (RFC 9776 7.3.2).
    return "**v#{g['version']} mode, #{held}, while the hosts spoke v1**" unless g['version'] == 1

    join(group: G, leave: true)
    t0 = now
    sleep lmqt + 3
    after = group(G)
    left = after ? "kept #{since(t0)} s after a v3 leave, v#{after['version']}" : "**gone within #{since(t0)} s of a v3 leave**"
    "v1 mode, #{held}, while the hosts spoke v1; #{left}"
  end

  def churn
    answer = behave(:churn)
    wait_for(60, 'churn done') { sim('/api/igmp/hosts')['behaviours'].none? { _1['name'] == 'churn' } }
    sleep lmqt + 2
    hosts = sim('/api/igmp/hosts')['hosts']
    want = hosts.flat_map { |h| h['groups'].reject { _1['mode'] == 'include' && _1['sources'].empty? }.map { _1['group'] } }
    want = want.select { _1.start_with?('239.100.') }.uniq.sort
    have = groups.select { _1['group'].start_with?('239.100.') }
                 .reject { mode(_1) == 'include' && _1['sourcesCount'].to_i.zero? }.map { _1['group'] }.sort
    same = have == want ? "FRR's groups the hosts' #{want.size}" : "**FRR's #{have.join(', ')}; the hosts' #{want.join(', ')}**"
    "#{answer['changes'] || IGMP::Behaviour::CHURN_CHANGES} changes; #{same}"
  end

  def crowd
    t0 = now
    behave(:crowd, interface: 'veth0', address: CROWD, group: CROWD_GROUP)
    learned = within(30, t0) { group(CROWD_GROUP) }
    return "**#{CROWD_GROUP} not learned #{since(t0)} s after the start**" unless learned

    # Its hosts' unsolicited Reports, robustness 2 of each, over before
    # the window: what FRR reads in it are answers to its Queries.
    sleep 5
    qi = iface['timerQueryInterval']
    sent = hosts_sent('v3 report')
    own = own_sent
    before = counters.fetch('reportV3', 0)
    sleep qi
    read = counters.fetch('reportV3', 0) - before
    sent = hosts_sent('v3 report') - sent
    own = own_sent - own
    g = group(CROWD_GROUP)
    # Three totals apart: FRR's count holds its kernel's Reports too.
    "#{CROWD_GROUP} learned #{learned} s after the start; in one Query Interval of #{qi} s the hosts sent " \
      "#{sent} v3 Reports, f #{own} IGMP messages but FRR's General Queries, and FRR counted #{read} v3 Reports; " \
      "the group #{g ? 'held' : '**gone**'}"
  end
end

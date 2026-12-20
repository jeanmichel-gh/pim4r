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
require 'igmp'

# IGMP::Behaviour (routescope docs/design/igmp.md, "IGMP::Fault and
# IGMP::Behaviour"): each script's members and what they send. What a
# router makes of them is test/functional/igmp_behaviour_test.rb.
class IgmpBehaviour_Test < Test::Unit::TestCase
  include IGMP

  G = '239.1.1.1'
  SSM_G = '232.1.1.1'

  def hosts(n, from = 20) = Array.new(n) { Host.new(address: "10.0.0.#{from + _1}", random: Random.new(_1 + 1)) }

  def sends(acts) = acts.flat_map { |a| a.actions.grep(Send).map { [a.address, _1.message, _1.dst] } }

  def test_scripts
    assert_equal %i[silent_leave old_host ssm_v2 lower_querier old_querier query_storm slow_querier old_v1_host churn crowd],
                 Behaviour.names
    assert_equal %i[lower_querier old_querier query_storm slow_querier], Behaviour.names.select { Behaviour.role(_1) == :router }
    b = Behaviour.new(:silent_leave, hosts: hosts(1), group: G)
    assert_equal ['a host goes without a Leave', 'RFC 9776 8.4'], [b.description, b.rfc]
    assert_match(/270 s/, b.expect)
    assert_raise(ArgumentError) { Behaviour.new(:nonesuch) }
  end

  # The host gone without a word; the other host keeps the group.
  def test_silent_leave
    a, b = hosts(2)
    [a, b].each { _1.listen(G, :exclude, [], now: 0.0) }
    acts = Behaviour.new(:silent_leave, hosts: [a], group: G).start(1.0)
    assert_empty sends(acts)
    assert_equal [false, true], [a.record(G).nil?, b.record(G).nil?].map(&:!)
  end

  def test_old_hosts
    h = hosts(2)
    acts = Behaviour.new(:old_host, hosts: h).start(0.0)
    assert_equal [2, 2], h.map(&:compatibility)
    assert_equal [Host::CompatibilityChange.new(3, 2)] * 2, acts.flat_map(&:actions)
    v1 = hosts(1)
    b = Behaviour.new(:old_v1_host, hosts: v1)
    b.start(0.0)
    assert_equal 1, v1.first.compatibility
    b.stop(1.0)
    assert_equal 3, v1.first.compatibility, 'stopped, the host speaks v3 again'
  end

  # A v2 Report for an SSM group, to the group, as Linux sends one.
  def test_ssm_v2
    h = hosts(1)
    acts = Behaviour.new(:ssm_v2, hosts: h, group: SSM_G).start(0.0)
    assert_equal [['10.0.0.20', Report, 2, SSM_G, SSM_G]], sends(acts).map { |a, m, d| [a, m.class, m.version, m.group, d] }
    assert_raise(ArgumentError) { Behaviour.new(:ssm_v2, hosts: h, group: G) }
    member = hosts(1, 30)
    member.first.listen(SSM_G, :include, ['10.9.9.9'], now: 0.0)
    e = assert_raise(ArgumentError) { Behaviour.new(:ssm_v2, hosts: member, group: SSM_G) }
    assert_equal 'ssm_v2: 10.0.0.30 already listens to 232.1.1.1', e.message
    b = Behaviour.new(:ssm_v2, hosts: hosts(1), group: SSM_G)
    b.start(0.0)
    assert_empty sends(b.stop(1.0)), 'stopped: the group forgotten, v3 again'
    assert_equal [{}, 3], [b.hosts.first.state, b.hosts.first.compatibility]
  end

  # The lower routers: a querier at its address, v3; v2; and v3 with QRV
  # 3 and a QQI of 60 s.
  def test_router_scripts
    q = sends(Behaviour.new(:lower_querier, address: '10.0.0.1').start(0.0)).first
    assert_equal ['10.0.0.1', 3, :general, Message::ALL_SYSTEMS], [q[0], q[1].version, q[1].kind, q[2]]
    q = sends(Behaviour.new(:old_querier, address: '10.0.0.1').start(0.0)).first
    assert_equal 2, q[1].version
    slow = Behaviour.new(:slow_querier, address: '10.0.0.1')
    q = sends(slow.start(0.0)).first
    assert_equal [3, 60], [q[1].qrv, q[1].qqi]
    assert_true slow.router.querier?
    # It hears a lower router's General Query, and stops querying.
    slow.receive(Query.new(version: 3, max_resp: 10.0), src: '10.0.0.0', now: 1.0)
    assert_false slow.router.querier?
    assert_raise(ArgumentError) { Behaviour.new(:lower_querier) }
  end

  # Group-and-Source-Specific Queries every period, S as asked.
  def test_query_storm
    sources = Array.new(50) { "10.9.0.#{_1 + 1}" }
    b = Behaviour.new(:query_storm, address: '10.0.0.1', group: G, sources: sources, period: 0.5, suppress: true)
    first = sends(b.start(0.0))
    assert_equal [['10.0.0.1', G, 50, true, G]], first.map { |a, m, d| [a, m.group, m.sources.size, m.s?, d] }
    assert_equal 0.5, b.next_due
    assert_equal 1, sends(b.tick(0.5)).size
    assert_empty b.receive(Query.new(version: 3, max_resp: 10.0), src: '10.0.0.0', now: 0.6)
    b.stop(1.0)
    assert_nil b.next_due
    assert_raise(ArgumentError) { Behaviour.new(:query_storm, address: '10.0.0.1') }
  end

  # count changes, each a host joining or leaving a group, period apart.
  def test_churn
    h = hosts(3)
    b = Behaviour.new(:churn, hosts: h, group: '239.100.0.1', count: 4, changes: 10, period: 0.1, random: Random.new(7))
    acts = b.start(0.0)
    t = 0.0
    while (due = b.next_due)
      t = due
      acts.concat(b.tick(due))
    end
    assert_in_delta 0.9, t, 1e-9
    assert_true b.done?
    assert_equal [true, true, false, false], [Behaviour.new(:silent_leave, hosts: h, group: G),
                                              Behaviour.new(:crowd, address: '10.0.1.1', count: 1, group: G),
                                              Behaviour.new(:old_host, hosts: h),
                                              Behaviour.new(:lower_querier, address: '10.0.0.1')].map(&:done?)
    assert_equal 10, b.changes
    assert_equal 10, acts.size, 'a change an Act; its Reports with any of the host\'s retransmissions due'
    reports = sends(acts)
    groups = reports.flat_map { |_, m, _| m.records.map(&:group) }.uniq
    assert_empty groups - %w[239.100.0.1 239.100.0.2 239.100.0.3 239.100.0.4]
  end

  # count hosts from address, each joined to the group.
  def test_crowd
    b = Behaviour.new(:crowd, address: '10.0.1.1', count: 3, group: G)
    assert_equal %w[10.0.1.1 10.0.1.2 10.0.1.3], b.hosts.map(&:address)
    assert_equal [G] * 3, sends(b.start(0.0)).map { |_, m, _| m.records.first.group }
    assert_raise(ArgumentError) { Behaviour.new(:crowd, address: '10.0.1.1', count: 1001, group: G) }
  end
end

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

# IGMP's router side and its hosts together on one LAN in memory, every
# message encoded and parsed on the way. The property of routescope
# docs/design/igmp.md, "Tests", without losses so far: after any
# sequence of joins and leaves, the querier suggests (Table 7) every
# group and source a host wants, and, once quiet, nothing else; a second
# router, not the querier, says the same.
#
# Each seed has two routers, the lower the querier, and two to five v3
# hosts. Over 60 s the hosts set random interface states, INCLUDE or
# EXCLUDE of random sources, or none, on two groups. The suggestions
# are compared twice:
#
# - 10 s after the last change, what a host wants is suggested: a
#   join at once, and a leave never takes what another host wants,
#   since the querier asks first (6.4.2, 6.6.3). More may be suggested
#   for a while: an IS_EX that answers a Query gives a source no host
#   has named before the GMI (Table 8's last row, Appendix A), where a
#   TO_EX would have queried it (Table 9). Seed 2 has one.
# - After 600 s quiet, more than a Group Membership Interval and a
#   Query Interval, the suggestion is exactly what the hosts want.
class IgmpLan_Test < Test::Unit::TestCase
  include IGMP

  SEEDS = 40
  GROUPS = %w[239.1.1.1 239.2.2.2].freeze
  SOURCES = %w[10.9.9.1 10.9.9.2 10.9.9.3].freeze

  # The LAN: each Send reaches every other member, as on a wire. Queries
  # reach everyone; v3 Reports and Leaves the routers; v1 and v2 Reports
  # everyone, since they go to the group.
  class Lan
    include IGMP

    attr_reader :routers, :hosts, :now

    def initialize(routers, hosts)
      @routers = routers
      @hosts = hosts
      @now = 0.0
    end

    def members = @routers + @hosts

    def deliver(from, actions)
      actions.grep(Send).each do |s|
        m = Message.new(s.message.encode)
        (members - [from]).each do |to|
          next if to.is_a?(Host) && !(m.is_a?(Query) || m.is_a?(Report))

          deliver(to, to.receive(m, src: from.address, now: @now))
        end
      end
    end

    def run_until(time)
      loop do
        t = members.filter_map(&:next_due).min
        break if t.nil? || t > time

        @now = t
        members.each { |m| deliver(m, m.tick(t)) if m.next_due && m.next_due <= t }
      end
      @now = time
    end

    def at(time)
      run_until(time)
      yield
    end
  end

  def wanted?(hosts, group, source)
    hosts.any? do |h|
      rec = h.record(group)
      next false unless rec

      rec.mode == :include ? rec.sources.include?(source) : !rec.sources.include?(source)
    end
  end

  def suggested?(router, group, source)
    g = router.group(group)
    g ? g.forward?(source) : false
  end

  def simulate(seed)
    rnd = Random.new(seed)
    routers = [Router.new(address: '10.0.0.1'), Router.new(address: '10.0.0.2')]
    hosts = (1..rnd.rand(2..5)).map { Host.new(address: "10.0.0.#{10 + _1}", random: Random.new(seed * 10 + _1)) }
    lan = Lan.new(routers, hosts)
    routers.map { [_1, _1.start(0.0)] }.each { |r, a| lan.deliver(r, a) }
    times = (1..rnd.rand(4..12)).map { rnd.rand * 60 }.sort
    times.each do |t|
      lan.at(t) do
        h = hosts.sample(random: rnd)
        g = GROUPS.sample(random: rnd)
        mode = %i[include exclude].sample(random: rnd)
        sources = SOURCES.select { rnd.rand < 0.4 }
        lan.deliver(h, h.listen(g, mode, sources, now: t))
      end
    end
    lan.run_until(times.last + 10.0)
    yield routers, hosts, 'after the changes'
    lan.run_until(660.0)
    yield routers, hosts, 'when quiet'
  end

  def test_suggestions_match_what_hosts_want
    SEEDS.times do |seed|
      simulate(seed) do |routers, hosts, at|
        assert_true routers[0].querier?, "seed #{seed}"
        assert_false routers[1].querier?, "seed #{seed}"
        GROUPS.product(SOURCES).each do |g, s|
          want = wanted?(hosts, g, s)
          routers.each do |r|
            got = suggested?(r, g, s)
            msg = "seed #{seed} #{at}: #{r.address} #{g} #{s}"
            at == 'when quiet' ? assert_equal(want, got, msg) : (assert_true(got, msg) if want)
          end
        end
      end
    end
  end
end

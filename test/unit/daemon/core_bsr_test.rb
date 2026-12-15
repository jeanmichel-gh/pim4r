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
require 'pim4r'
require 'pim/runtime/clock'
require 'pim/daemon/core'

# pim4rd's BSR (docs/bsr.md, "In pim4rd"), Cores on one LAN, eth1, on a
# manual clock:
#
#   A 10.0.12.1, loopback 10.255.0.1: C-BSR and C-RP for 239.0.0.0/8
#   B 10.0.12.2, a receiver of 239.1.1.1 on eth2 10.0.98.1
#   C 10.0.12.3, when a test adds it
#
# B and C reach 10.255.0.1 through A.
class DaemonCoreBsr_Test < Test::Unit::TestCase
  include PIM
  include PIM::Daemon

  ALL = Core::ALL_PIM_ROUTERS
  A = '10.0.12.1'
  B = '10.0.12.2'
  C = '10.0.12.3'
  LO = '10.255.0.1'
  G = '239.1.1.1'

  def setup
    @clock = Runtime::ManualClock.new(100)
    @a = core('interfaces' => { 'eth1' => { 'address' => A } }, 'addresses' => [LO],
              'candidate_bsr' => { 'address' => LO, 'priority' => 10 },
              'candidate_rp' => { 'address' => LO, 'groups' => ['239.0.0.0/8'] })
    @a.mrib.add('10.0.12.0/24', interface: 'eth1', pref: 0, metric: 0)
    @a.mrib.add('10.0.98.0/24', interface: 'eth1', next_hop: B, pref: 110, metric: 10)
    @b = downstream(B, 'static_joins' => [{ 'interface' => 'eth2', 'group' => G }],
                       'interfaces' => { 'eth1' => { 'address' => B }, 'eth2' => { 'address' => '10.0.98.1' } })
    @lan = [@a, @b]
  end

  def core(file)
    Core.new(config: Config.new(file), clock: @clock, mrib: Mrib.new, producers: Producers.new({}), random: Random.new(1))
  end

  # A router whose way to the loopback is A.
  def downstream(address, file = {})
    c = core({ 'interfaces' => { 'eth1' => { 'address' => address } } }.merge(file))
    c.mrib.add('10.0.12.0/24', interface: 'eth1', pref: 0, metric: 0)
    c.mrib.add("#{LO}/32", interface: 'eth1', next_hop: A, pref: 110, metric: 10)
    c
  end

  def ip(payload, src:, dst:)
    head = [0x45, 0, 20 + payload.bytesize, 0, 0, 1, Codec::PROTOCOL, 0].pack('CCnnnCCn').b <<
           IPAddr.new(src).hton << IPAddr.new(dst).hton
    head + payload
  end

  def own(core) = core.config.interfaces.values.map(&:address) + core.config.addresses

  # What from sent: its multicasts on eth1 to every other router of the
  # LAN, its unicasts to the router with that address; and what each
  # sends back, in turn.
  def deliver(from, actions)
    actions.each do |a|
      case a
      when Core::Multicast
        next unless a.interface == 'eth1'

        pkt = ip(a.message.encode(src: a.src, dst: ALL), src: a.src, dst: ALL)
        (@lan - [from]).each { |c| deliver(c, c.receive('eth1', pkt)) }
      when Tree::Unicast
        (@unicasts ||= []) << a
        to = @lan.find { own(_1).include?(a.dst.to_s) } or next
        deliver(to, to.receive('eth1', ip(a.message.encode, src: a.src.to_s, dst: a.dst.to_s)))
      end
    end
  end

  def start(*cores) = cores.each { deliver(_1, _1.start) }

  # Every timer of the LAN fired, in time order, up to until.
  def run_to(until_t)
    10_000.times do
      due = @lan.map(&:next_due).compact.min
      break if due.nil? || due > until_t

      @clock.set(due) if due > @clock.now
      @lan.each { |c| deliver(c, c.tick) if c.next_due && c.next_due <= @clock.now }
    end
    flunk("a timer stays due at #{@clock.now}") if (@lan.map(&:next_due).compact.min || until_t + 1) <= until_t
    @clock.set(until_t) if until_t > @clock.now
  end

  def bsr_rows(core) = core.rp_view.select { _1[:origin] == :bsr }.map { _1.values_at(:group, :rp) }

  def star_g(core) = core.mroutes_view(G).find { _1[:kind] == :star_g }

  def events(core, kind) = core.events.since(0).select { _1.kind == kind }.map(&:message)

  # A is elected after BS_Rand_Override, its C-RP in its C-RP-Set; B
  # learns the RP from its Bootstraps, and its (*,G) Join goes to A.
  def test_b_learns_the_rp_and_joins_toward_it
    start(@a, @b)
    run_to(104)
    assert_nil star_g(@b)&.dig(:upstream, :rpf), 'no RP, no (*,G) Join'
    run_to(130)
    assert_equal({ state: :elected, bsr: LO, priority: 10, i_am_bsr: true },
                 @a.bsr_view.slice(:state, :bsr, :priority, :i_am_bsr))
    assert_equal [['239.0.0.0/8', LO, 192]], @a.bsr_view[:c_rp_set].map { _1.values_at(:group, :rp, :priority) }
    assert_equal({ state: :accept_preferred, bsr: LO, priority: 10 }, @b.bsr_view.slice(:state, :bsr, :priority))
    assert_equal [['239.0.0.0/8', LO]], bsr_rows(@b)
    assert_operator @b.rp_view.first[:expires_in], :>, 120
    assert_equal({ state: :joined, rpf: "#{A} on eth1" }, star_g(@b)[:upstream].slice(:state, :rpf))
    assert_equal ['eth1'], star_g(@a)[:downstream].map { _1[:interface] }
    assert_include events(@b, :rp), "239.0.0.0/8 RP #{LO} added priority 192 holdtime 150"
    assert_include events(@b, :bsr), "accept_any -> accept_preferred, BSR #{LO} priority 10"
  end

  # A BSR on the LAN itself: B's route to it has no next hop, and
  # RPF_neighbor(BSR) is the BSR, its neighbor (7761 4.1.5).
  def test_a_bsr_on_the_lan
    @a = core('interfaces' => { 'eth1' => { 'address' => A } },
              'candidate_bsr' => { 'address' => A }, 'candidate_rp' => { 'address' => A, 'groups' => ['239.0.0.0/8'] })
    @a.mrib.add('10.0.12.0/24', interface: 'eth1', pref: 0, metric: 0)
    @lan = [@a, @b]
    start(@a, @b)
    run_to(130)
    assert_equal [['239.0.0.0/8', A]], bsr_rows(@b)
    assert_equal({}, @b.bsr_view[:dropped])
  end

  # A's own Bootstrap, which B sends back on the LAN (RFC 5059 3.4), is
  # neither news nor a drop.
  def test_its_own_bootstrap_back_is_quiet
    start(@a, @b)
    run_to(200)
    assert_equal({}, @a.bsr_view[:dropped])
    assert_empty events(@a, :bsr).grep(/dropped/)
    assert_operator @a.bsr_view[:fragments], :>, 0
  end

  # A stops: its C-RP-Adv with holdtime 0 and a Bootstrap at priority 0
  # withdraw the RP at once (RFC 5059 3.2, 3.3); B's (*,G) has no RP.
  def test_a_graceful_stop_withdraws_the_rp
    start(@a, @b)
    run_to(130)
    sent = @a.stop
    boot = sent.grep(Core::Multicast).map(&:message).grep(Bootstrap)
    assert_equal [[0, ["239.0.0.0/8 RPcnt=1 FRPcnt=1 RP0=#{LO},holdtime=0s,prio=255"]]],
                 boot.map { [_1.bsr_priority, _1.ranges.map(&:to_s)] }
    assert_operator sent.index { _1.message.is_a?(Bootstrap) }, :<, sent.index { _1.message.is_a?(Hello) && _1.message.holdtime.zero? },
                    'the Bootstrap before the Hello that ends the adjacency'
    assert_equal [Bootstrap, Hello], sent.map { _1.message.class }.uniq, 'no Join follows the change'
    deliver(@a, sent)
    assert_empty bsr_rows(@b)
    assert_include events(@b, :rp), "239.0.0.0/8 RP #{LO} removed"
    assert_nil star_g(@b)&.dig(:upstream, :rpf)
  end

  # A router that comes later gets the last Bootstrap at once from B, the
  # DR before it came (RFC 5059 3.5), and not 60 s later. C comes 5 s
  # after B's periodic Hello: C knows B only from the Hello B sends
  # before the Bootstrap.
  def test_a_new_router_is_primed_by_the_dr_before_it
    start(@a, @b)
    run_to(140)
    assert_equal 25.0, @b.interfaces_view.first[:hello_in]
    c = downstream(C)
    @lan << c
    start(c)
    run_to(@clock.now + 6)
    assert_equal C, @b.interfaces_view.first[:dr]
    assert_equal [['239.0.0.0/8', LO]], bsr_rows(c)
    assert_equal :accept_preferred, c.bsr_view[:state]
  end

  # A C-RP that is not the BSR sends its C-RP-Adv to the BSR by unicast,
  # from its own address; the BSR adds it, and B learns itself the RP.
  def test_a_c_rp_away_from_the_bsr
    @b = downstream(B, 'interfaces' => { 'eth1' => { 'address' => B }, 'eth2' => { 'address' => '10.0.98.1' } },
                       'candidate_rp' => { 'address' => '10.0.98.1', 'groups' => ['239.2.0.0/16'] })
    @lan = [@a, @b]
    start(@a, @b)
    run_to(140)
    assert_equal [['239.0.0.0/8', LO], ['239.2.0.0/16', '10.0.98.1']], @a.bsr_view[:c_rp_set].map { _1.values_at(:group, :rp) }.sort
    row = @b.rp_view.find { _1[:rp] == '10.0.98.1' }
    assert_equal ['239.2.0.0/16', :bsr, true], row.values_at(:group, :origin, :i_am_rp)
    assert_operator @b.bsr_view[:candidate_rp][:advertisement_in], :<=, 60
    assert_equal [['10.0.98.1', LO]], @unicasts.map { [_1.src.to_s, _1.dst.to_s] }.uniq, 'from the C-RP, to the BSR'
  end

  # A Bootstrap from a router that is no neighbor is Validation's
  # finding and Bsr's drop, both published.
  def test_a_bootstrap_from_no_neighbor
    start(@a, @b)
    run_to(130)
    bsm = Bootstrap.new(fragment_tag: 9, hash_mask_len: 30, bsr_priority: 200, bsr: '10.0.12.9',
                        ranges: [{ group: '239.0.0.0/8', rps: [{ address: '10.0.12.9' }] }])
    @b.receive('eth1', ip(bsm.encode(src: '10.0.12.9', dst: ALL), src: '10.0.12.9', dst: ALL))
    assert_equal [['239.0.0.0/8', LO]], bsr_rows(@b)
    assert_equal LO, @b.bsr_view[:bsr]
    assert_not_empty events(@b, :finding).grep(/10\.0\.12\.9/)
  end

  # The kernel's routes lead elsewhere: a Bootstrap from a router that
  # is not RPF_neighbor(BSR) is counted, not published.
  def test_a_bootstrap_off_the_path_is_counted
    @b.mrib.add("#{LO}/32", interface: 'eth1', next_hop: C, pref: 110, metric: 10)
    start(@a, @b)
    run_to(130)
    assert_operator @b.bsr_view[:dropped][:not_rpf], :>=, 1
    assert_empty bsr_rows(@b)
    assert_empty events(@b, :bsr)
  end
end

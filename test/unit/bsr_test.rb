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
require_relative '../support/pcap'

# PIM::Bsr against RFC 5059: the checks of 3.1.3, both machines of 3.1,
# Store RP-Set (3.1.5, 3.6), fragments (4.1.1), the C-RP-Set at the BSR
# (3.3), the C-RP (3.2), a new neighbor (3.5) and BS_Rand_Override
# (section 5). Time is a number given to each call.
class Bsr_Test < Test::Unit::TestCase
  include PIM

  ALL = Message::ALL_PIM_ROUTERS
  BSR = '10.99.0.11'
  NBR = '10.0.0.2'

  # rand gives half its range, and n / 2 for an integer bound.
  class HalfRandom
    def rand(n = nil) = n ? n / 2 : 0.5
  end

  def setup
    @rps = RpSet.new
  end

  # A non-candidate whose neighbor NBR on eth0 is RPF_neighbor of every
  # address.
  def router(**opts)
    b = Bsr.new(rp_set: @rps, random: HalfRandom.new, neighbor: ->(i, a) { i == 'eth0' && a == NBR },
                rpf_neighbor: ->(_a) { NBR }, addresses: ['10.0.0.1'], **opts)
    b.start(0)
    b
  end

  def bsm(rps: [{ address: '10.99.0.12', holdtime: 150, priority: 192 }], group: '239.2.0.0/16', bsr: BSR,
          priority: 10, tag: 1, mask: 30, **more)
    Bootstrap.new(fragment_tag: tag, hash_mask_len: mask, bsr_priority: priority, bsr: bsr,
                  ranges: [{ group: group, rps: rps }], **more)
  end

  def rx(b, m, now: 1, src: NBR, dst: ALL, interface: 'eth0') = b.receive(m, src: src, dst: dst, interface: interface, now: now)

  def mappings = @rps.mappings.map { [_1.group.to_s + "/#{_1.group.prefix}", _1.rp, _1.priority, _1.origin] }

  # ---- 3.1.3's checks.

  def test_a_neighbor_on_the_path_to_the_bsr_is_taken
    b = router
    acts = rx(b, bsm)
    assert_equal :accept_preferred, b.state
    assert_equal [BSR, 10], [b.bsr, b.bsr_priority]
    assert_equal [Bsr::Flood.new(bootstrap: bsm)], acts.grep(Bsr::Flood)
    assert_equal [['239.2.0.0/16', '10.99.0.12', 192, :bsr]], mappings
    assert_equal '10.99.0.12', @rps.rp('239.2.1.1')
  end

  def test_the_checks_drop
    b = router
    assert_equal [:not_neighbor], rx(b, bsm, src: '10.0.0.3').map(&:reason)
    assert_equal [:not_neighbor], rx(b, bsm, interface: 'eth1').map(&:reason)
    r = Bsr.new(rp_set: @rps, neighbor: ->(_i, _a) { true }, rpf_neighbor: ->(_a) { '10.0.0.3' })
    r.start(0)
    assert_equal [:not_rpf], rx(r, bsm).map(&:reason)
    assert_equal [:destination], rx(b, bsm, dst: '10.0.0.9').map(&:reason)
    assert_equal [:scoped], rx(b, bsm(group: { group: '239.0.0.0/8', zone: true })).map(&:reason)
    assert_equal [:hash_mask_len], rx(b, bsm(mask: 33)).map(&:reason)
    assert_empty @rps.mappings
  end

  # A No-Forward or unicast BSM: taken only before any BSM was accepted
  # and within BS_Period of startup, with no RPF check, and not forwarded.
  def test_no_forward_and_unicast_only_at_startup
    b = Bsr.new(rp_set: @rps, neighbor: ->(_i, _a) { true }, rpf_neighbor: ->(_a) {}, addresses: ['10.0.0.1'])
    b.start(0)
    acts = rx(b, bsm(no_forward: true))
    assert_equal :accept_preferred, b.state
    assert_empty acts.grep(Bsr::Flood)
    assert_equal [:no_forward_late], rx(b, bsm(no_forward: true, tag: 2)).map(&:reason)

    c = Bsr.new(rp_set: RpSet.new, neighbor: ->(_i, _a) { true }, rpf_neighbor: ->(_a) {}, addresses: ['10.0.0.1'])
    c.start(0)
    assert_equal [:no_forward_late], rx(c, bsm(no_forward: true), now: 61).map(&:reason)
    assert_equal [:unicast_late], rx(c, bsm, dst: '10.0.0.1', now: 61).map(&:reason)
    assert_empty rx(c, bsm, dst: '10.0.0.1', now: 30).grep(Bsr::Flood)
    assert_equal :accept_preferred, c.state
  end

  # ---- The non-candidate's machine (3.1.2).

  def test_accept_preferred_takes_a_better_bsr_and_drops_a_worse_one
    b = router
    rx(b, bsm)
    assert_equal [:non_preferred], rx(b, bsm(bsr: '10.99.0.5', priority: 10), now: 2).map(&:reason)
    rx(b, bsm(bsr: '10.99.0.5', priority: 11, rps: [{ address: '10.99.0.13' }]), now: 3)
    assert_equal ['10.99.0.5', 11], [b.bsr, b.bsr_priority]
    assert_equal [['239.2.0.0/16', '10.99.0.13', 192, :bsr]], mappings
  end

  # The current BSR with a lower weight is still preferred, and its
  # priority kept.
  def test_the_current_bsr_with_a_lower_priority_is_taken
    b = router
    rx(b, bsm)
    rx(b, bsm(priority: 1), now: 2)
    assert_equal [BSR, 1], [b.bsr, b.bsr_priority]
  end

  # BS_Timeout without a BSM: Accept Any, the RP-Set refreshed from the
  # last BSM, and the BSR forgotten.
  def test_bs_timeout_refreshes_and_forgets_the_bsr
    b = router
    rx(b, bsm(rps: [{ address: '10.99.0.12', holdtime: 200 }]), now: 0)
    assert_equal 130, b.next_due
    acts = b.tick(130)
    assert_equal :accept_any, b.state
    assert_nil b.bsr
    assert_equal [Bsr::Change.new(:accept_preferred, :accept_any, nil, nil)], acts.grep(Bsr::Change)
    assert_equal 330, b.expiries.first[:expires], 'the GET from the refresh'
    b.tick(330)
    assert_empty mappings
  end

  # ---- Store RP-Set (3.1.5, 3.6).

  def test_store_rp_set
    b = router
    rx(b, bsm(rps: [{ address: '10.99.0.12', priority: 1 }, { address: '10.99.0.13', priority: 2 }]))
    acts = rx(b, bsm(tag: 2, rps: [{ address: '10.99.0.12', priority: 5 }, { address: '10.99.0.14' }]), now: 2)
    assert_equal [%i[removed 10.99.0.13], %i[changed 10.99.0.12], %i[added 10.99.0.14]],
                 acts.grep(Bsr::RpChange).map { [_1.what, _1.rp.to_sym] }
    acts = rx(b, bsm(tag: 3, rps: [{ address: '10.99.0.12', holdtime: 0, priority: 5 }, { address: '10.99.0.14' }]), now: 3)
    assert_equal [%i[removed 10.99.0.12]], acts.grep(Bsr::RpChange).map { [_1.what, _1.rp.to_sym] }
    assert_equal ['10.99.0.14'], mappings.map { _1[1] }
  end

  def test_the_get_expires_a_mapping
    b = router
    rx(b, bsm(rps: [{ address: '10.99.0.12', holdtime: 50 }]), now: 0)
    acts = b.tick(50)
    assert_equal [Bsr::RpChange.new(:expired, '239.2.0.0/16', '10.99.0.12', 192, 0)], acts
    assert_empty mappings
  end

  # An empty BSM, as a new BSR's first, keeps the RP-Set, its hash mask
  # length too.
  def test_an_empty_bsm_changes_nothing
    b = router
    rx(b, bsm)
    rx(b, Bootstrap.new(fragment_tag: 2, hash_mask_len: 24, bsr_priority: 10, bsr: BSR, ranges: []), now: 2)
    assert_equal ['10.99.0.12'], mappings.map { _1[1] }
    assert_equal [30], @rps.mappings.map(&:hash_mask_len)
  end

  # The BSM's hash mask length goes to every mapping of the zone.
  def test_the_hash_mask_length_is_the_bsms
    b = router
    rx(b, bsm(mask: 24))
    rx(b, bsm(tag: 2, mask: 28, group: '239.3.0.0/16'), now: 2)
    assert_equal [28, 28], @rps.mappings.map(&:hash_mask_len)
  end

  # A BIDIR range is not taken as a PIM-SM one (3.6), and is forwarded.
  def test_a_bidir_range_is_not_used
    b = router
    acts = rx(b, bsm(group: { group: '239.2.0.0/16', bidir: true }))
    assert_empty mappings
    assert_equal 1, acts.grep(Bsr::Flood).size
  end

  # ---- Fragments (4.1.1).

  def test_a_range_over_two_fragments_waits_for_its_rp_count
    b = router
    first = Bootstrap.new(fragment_tag: 7, hash_mask_len: 30, bsr_priority: 10, bsr: BSR,
                          ranges: [{ group: '239.2.0.0/16', rp_count: 2, rps: [{ address: '10.99.0.12' }] },
                                   { group: '239.3.0.0/16', rps: [{ address: '10.99.0.15' }] }])
    rx(b, first)
    assert_equal ['239.3.0.0/16'], mappings.map(&:first)
    second = Bootstrap.new(fragment_tag: 7, hash_mask_len: 30, bsr_priority: 10, bsr: BSR,
                           ranges: [{ group: '239.2.0.0/16', rp_count: 2, rps: [{ address: '10.99.0.13' }] }])
    rx(b, second, now: 2)
    assert_equal %w[10.99.0.12 10.99.0.13 10.99.0.15], mappings.map { _1[1] }.sort
    assert_equal 2, b.stored.size
  end

  # A new tag starts again: a half range of the old one is dropped.
  def test_a_new_tag_drops_a_half_range
    b = router
    rx(b, Bootstrap.new(fragment_tag: 7, hash_mask_len: 30, bsr_priority: 10, bsr: BSR,
                        ranges: [{ group: '239.2.0.0/16', rp_count: 2, rps: [{ address: '10.99.0.12' }] }]))
    rx(b, Bootstrap.new(fragment_tag: 8, hash_mask_len: 30, bsr_priority: 10, bsr: BSR,
                        ranges: [{ group: '239.2.0.0/16', rp_count: 2, rps: [{ address: '10.99.0.13' }] }]), now: 2)
    assert_empty mappings
  end

  # ---- The candidate's machine (3.1.1) and the BSR (3.3).

  def candidate(address: '10.0.0.1', priority: 64, c_rp: nil, max_size: Bsr::MAX_SIZE)
    router(candidate: { address: address, priority: priority }, c_rp: c_rp, max_size: max_size)
  end

  def test_a_lone_candidate_is_elected_and_sends_its_rp_set
    b = candidate(c_rp: { address: '10.0.0.1', groups: ['239.0.0.0/8'] })
    assert_equal :pending, b.state
    assert_in_delta 5.0, b.next_due, 1e-9, 'BS_Rand_Override alone'
    acts = b.tick(5)
    assert_equal :elected, b.state
    first = acts.grep(Bsr::Flood)
    assert_equal [[]], first.map { _1.bootstrap.ranges }, 'the first BSM is empty'
    acts = b.tick(6.5)
    assert_empty acts.grep(Bsr::Unicast), 'its own C-RP-Adv goes to itself'
    assert_equal [{ group: '239.0.0.0/8', rp: '10.0.0.1', priority: 192, holdtime: 150, expires: 156.5, bidir: false }],
                 b.c_rp_set
    assert_empty b.tick(14.9).grep(Bsr::Flood), 'no BSM within BS_Min_Interval of the first'
    acts = b.tick(15)
    sent = acts.grep(Bsr::Flood).map(&:bootstrap)
    assert_equal ['239.0.0.0/8 RPcnt=1 FRPcnt=1 RP0=10.0.0.1,holdtime=2m30s,prio=192'], sent.flat_map(&:ranges).map(&:to_s)
    assert_equal '10.0.0.1', @rps.rp('239.1.1.1'), 'the BSR uses its own RP-Set'
  end

  def test_a_better_candidate_wins_and_a_worse_one_is_answered
    b = candidate
    rx(b, bsm(priority: 100), now: 2)
    assert_equal :candidate, b.state
    assert_equal BSR, b.bsr

    e = candidate(priority: 200)
    e.tick(5)
    assert_equal :elected, e.state
    assert_empty rx(e, bsm(priority: 100), now: 6).grep(Bsr::Flood)
    assert_equal 15, e.next_due, 'a BSM of its own as soon as BS_Min_Interval allows'
  end

  # In Pending-BSR a lower-weight BSM is forwarded, and not stored.
  def test_pending_forwards_a_worse_bsm
    b = candidate
    acts = rx(b, bsm(priority: 10), now: 2)
    assert_equal :pending, b.state
    assert_equal 1, acts.grep(Bsr::Flood).size
    assert_empty mappings
  end

  # The elected BSR's priority falls below ours: Pending, and the BSM
  # forwarded.
  def test_the_elected_bsr_falling_below_us
    b = candidate
    rx(b, bsm(priority: 100), now: 2)
    acts = rx(b, bsm(priority: 1, tag: 2), now: 3)
    assert_equal :pending, b.state
    assert_equal 1, acts.grep(Bsr::Flood).size
  end

  def test_a_candidate_whose_bsr_goes_silent_is_elected
    b = candidate
    rx(b, bsm(priority: 100), now: 0)
    b.tick(130)
    assert_equal :pending, b.state
    override = b.rand_override
    assert_operator override, :>, 5
    b.tick(130 + override)
    assert_equal :elected, b.state
  end

  def test_c_rp_adv_at_the_bsr
    b = candidate
    b.tick(5)
    adv = CandidateRpAdv.new(priority: 7, holdtime: 30, rp: '10.0.0.9', groups: [])
    b.receive_c_rp_adv(adv, now: 6)
    sent = b.tick(15).grep(Bsr::Flood).map(&:bootstrap)
    assert_equal ['224.0.0.0/4 RPcnt=1 FRPcnt=1 RP0=10.0.0.9,holdtime=2m30s,prio=7'], sent.flat_map(&:ranges).map(&:to_s),
                 'no groups is 224/4; holdtime raised to 150'
    b.receive_c_rp_adv(CandidateRpAdv.new(priority: 7, holdtime: 0, rp: '10.0.0.9', groups: []), now: 16)
    assert_equal 25, b.next_due
    sent = b.tick(25).grep(Bsr::Flood).map(&:bootstrap)
    assert_equal ['224.0.0.0/4 RPcnt=1 FRPcnt=1 RP0=10.0.0.9,holdtime=0s,prio=255'], sent.flat_map(&:ranges).map(&:to_s)
    assert_nil @rps.rp('239.1.1.1')
  end

  # FRR's withdrawal (test/unit/candidate_rp_adv_test.rb): holdtime 0
  # and no groups, which RFC 5059 4.2 forbids a C-RP to send. No groups
  # is every group, so every mapping of that RP is withdrawn at once, as
  # 3.2's "the BSR will then immediately time out the C-RP" asks. The
  # other RP's mapping of the same range stays.
  def test_a_withdrawal_with_no_groups_takes_all_of_that_rp
    b = candidate
    b.tick(5)
    b.receive_c_rp_adv(CandidateRpAdv.new(priority: 192, holdtime: 151, rp: '10.0.12.2',
                                          groups: ['239.2.0.0/16', '239.5.0.0/16']), now: 6)
    b.receive_c_rp_adv(CandidateRpAdv.new(priority: 192, holdtime: 150, rp: '10.0.12.9', groups: ['239.2.0.0/16']), now: 6)
    b.tick(15)
    frr = Message.new(['2800bffe00ff000001000a000c020000000000000000'].pack('H*'))
    b.receive_c_rp_adv(frr, now: 30)
    assert_equal [['239.2.0.0/16', '10.0.12.9']], b.c_rp_set.map { _1.values_at(:group, :rp) }
    sent = b.tick(b.next_due).grep(Bsr::Flood).map(&:bootstrap).flat_map(&:ranges).map(&:to_s)
    assert_equal ['239.2.0.0/16 RPcnt=2 FRPcnt=2 RP0=10.0.12.9,holdtime=2m30s,prio=192 RP1=10.0.12.2,holdtime=0s,prio=255',
                  '239.5.0.0/16 RPcnt=1 FRPcnt=1 RP0=10.0.12.2,holdtime=0s,prio=255'], sent.sort
    assert_equal '10.0.12.9', @rps.rp('239.2.1.1')
    assert_nil @rps.rp('239.5.1.1')
  end

  # A range whose mask is longer than an address is skipped, at the BSR
  # and at a router.
  def test_a_mask_too_long_is_skipped
    b = router
    rx(b, Bootstrap.new(fragment_tag: 1, hash_mask_len: 30, bsr_priority: 10, bsr: BSR,
                        ranges: [{ group: { group: '239.2.0.0', mask_len: 40 }, rps: [{ address: '10.99.0.12' }] },
                                 { group: '239.3.0.0/16', rps: [{ address: '10.99.0.13' }] }]))
    assert_equal ['239.3.0.0/16'], mappings.map(&:first)
    e = candidate
    e.tick(5)
    e.receive_c_rp_adv(CandidateRpAdv.new(priority: 1, holdtime: 150, rp: '10.0.0.9',
                                          groups: [{ group: '239.2.0.0', mask_len: 40 }, '239.4.0.0/16']), now: 6)
    assert_equal ['239.4.0.0/16'], e.c_rp_set.map { _1[:group] }
  end

  # A C-RP that stops advertising goes when its CGET runs out, and is
  # sent with holdtime 0.
  def test_a_c_rp_s_cget_runs_out
    b = candidate
    b.tick(5)
    b.receive_c_rp_adv(CandidateRpAdv.new(priority: 7, holdtime: 150, rp: '10.0.0.9', groups: []), now: 6)
    b.tick(15)
    assert_equal '10.0.0.9', @rps.rp('239.1.1.1')
    sent = b.tick(156).grep(Bsr::Flood).map(&:bootstrap)
    assert_empty b.c_rp_set
    assert_equal ['224.0.0.0/4 RPcnt=1 FRPcnt=1 RP0=10.0.0.9,holdtime=0s,prio=255'], sent.last.ranges.map(&:to_s)
    assert_nil @rps.rp('239.1.1.1')
  end

  def test_c_rp_adv_away_from_the_bsr_is_dropped
    b = router
    acts = b.receive_c_rp_adv(CandidateRpAdv.new(priority: 7, holdtime: 150, rp: '10.0.0.9', groups: []), now: 1)
    assert_equal [:not_bsr], acts.map(&:reason)
  end

  # ---- The C-RP (3.2).

  def test_a_c_rp_sends_three_then_one_a_minute
    b = router(c_rp: { address: '10.0.0.1', groups: ['239.0.0.0/8'] })
    rx(b, bsm, now: 0)
    times = []
    t = 0
    4.times do
      t = b.next_due
      sent = b.tick(t).grep(Bsr::Unicast)
      times << t if sent.any? { _1.to == BSR && _1.message.holdtime == 150 }
    end
    assert_equal [1.5, 3.0, 4.5, 64.5], times
  end

  def test_shutdown
    b = router(c_rp: { address: '10.0.0.1', groups: ['239.0.0.0/8'] })
    rx(b, bsm, now: 0)
    assert_equal [0], b.shutdown(10).grep(Bsr::Unicast).map { _1.message.holdtime }

    e = candidate(c_rp: { address: '10.0.0.1', groups: ['239.0.0.0/8'] })
    e.tick(5)
    e.tick(6.5)
    sent = e.shutdown(20).grep(Bsr::Flood).map(&:bootstrap)
    assert_equal [0], sent.map(&:bsr_priority)
    assert_equal ['239.0.0.0/8 RPcnt=1 FRPcnt=1 RP0=10.0.0.1,holdtime=0s,prio=255'], sent.flat_map(&:ranges).map(&:to_s)
  end

  # ---- A new neighbor (3.5).

  def test_a_new_neighbor_gets_the_stored_bsm_no_forward
    b = router
    rx(b, bsm)
    assert_empty b.new_neighbor('eth1', dr: false)
    out = b.new_neighbor('eth1', dr: true)
    assert_equal ['eth1'], out.map(&:interface)
    assert_true out.first.bootstrap.no_forward?
    assert_equal bsm.ranges, out.first.bootstrap.ranges
  end

  # ---- Fragments sent (4.1.1).

  def test_a_large_rp_set_goes_in_fragments_of_whole_ranges
    b = candidate(max_size: 100)
    b.tick(5)
    8.times { |i| b.receive_c_rp_adv(CandidateRpAdv.new(priority: 1, holdtime: 150, rp: "10.0.1.#{i}", groups: ["239.#{i}.0.0/16"]), now: 6) }
    sent = b.tick(15).grep(Bsr::Flood).map(&:bootstrap)
    assert_operator sent.size, :>, 1
    assert_equal [sent.first.fragment_tag], sent.map(&:fragment_tag).uniq
    sent.each { assert_operator _1.encode.bytesize, :<=, 100 }
    assert_equal 8, sent.flat_map(&:ranges).size
  end

  def test_a_range_too_large_for_one_fragment_is_split_with_its_rp_count
    b = candidate(max_size: 60)
    b.tick(5)
    6.times { |i| b.receive_c_rp_adv(CandidateRpAdv.new(priority: 1, holdtime: 150, rp: "10.0.1.#{i}", groups: ['239.0.0.0/8']), now: 6) }
    sent = b.tick(15).grep(Bsr::Flood).map(&:bootstrap)
    sent.each { assert_operator _1.encode.bytesize, :<=, 60 }
    ranges = sent.flat_map(&:ranges)
    assert_equal [6], ranges.map(&:rp_count).uniq
    assert_equal 6, ranges.sum { _1.rps.size }
    r = RpSet.new
    other = Bsr.new(rp_set: r, neighbor: ->(_i, _a) { true }, rpf_neighbor: ->(_a) { '10.0.0.1' })
    other.start(0)
    sent.each_with_index { |m, i| other.receive(m, src: '10.0.0.1', dst: ALL, interface: 'eth0', now: 16 + i) }
    assert_equal 6, r.mappings.size, 'the range used once all its RPs came'
  end

  # ---- BS_Rand_Override (section 5).

  def test_rand_override
    assert_in_delta 5.0, candidate.rand_override, 1e-9
    b = candidate(address: '10.0.0.1')
    rx(b, bsm(bsr: '10.0.0.2', priority: 64), now: 1)
    assert_in_delta 5 + (Math.log2(2) / 16), b.rand_override, 1e-9
    c = candidate(address: '10.0.0.1', priority: 64)
    rx(c, bsm(bsr: BSR, priority: 100), now: 1)
    my = IPAddr.new('10.0.0.1').to_i
    assert_in_delta 5 + (2 * Math.log2(37)) + (2 - (my.to_f / (2**31))), c.rand_override, 1e-9
    worst = Bsr.new(rp_set: RpSet.new, candidate: { address: '0.0.0.0', priority: 0 })
    worst.instance_variable_set(:@bsr, '255.255.255.255')
    worst.instance_variable_set(:@bsr_priority, 255)
    assert_in_delta 23.0, worst.rand_override, 1e-9
  end

  # ---- Two routers: a BSR and C-RP, and a router that learns from it.

  def test_a_bsr_and_a_router_through_a_withdrawal
    bsr_rps = RpSet.new
    a = Bsr.new(rp_set: bsr_rps, random: HalfRandom.new, candidate: { address: BSR, priority: 10 },
                c_rp: { address: BSR, groups: ['239.0.0.0/8'] }, neighbor: ->(_i, _a) { true })
    a.start(0)
    b = router
    deliver = lambda do |acts, now|
      acts.grep(Bsr::Flood).each { b.receive(_1.bootstrap, src: NBR, dst: ALL, interface: 'eth0', now: now) }
    end
    [5, 6.5, 15].each { |t| deliver.call(a.tick(t), t) }
    assert_equal BSR, @rps.rp('239.1.1.1')
    deliver.call(a.shutdown(20), 20)
    assert_nil @rps.rp('239.1.1.1'), 'holdtime 0 removes it at once'
  end

  # ---- FRR's BSR (test/fixtures/frr-pim.pcap).

  def test_frrs_bootstraps
    b = Bsr.new(rp_set: @rps, neighbor: ->(_i, _a) { true }, rpf_neighbor: ->(a) { a })
    b.start(0)
    Pcap.packets(File.expand_path('../fixtures/frr-pim.pcap', __dir__)).each_with_index do |pk, i|
      m = Message.new(pk.payload)
      next unless m.is_a?(Bootstrap) && pk.source == BSR

      b.receive(m, src: pk.source, dst: pk.destination, interface: 'eth0', now: i)
    end
    assert_equal [BSR, 10], [b.bsr, b.bsr_priority]
    assert_equal [['239.2.0.0/16', '10.99.0.12', 192, :bsr]], mappings
    assert_equal [30], @rps.mappings.map(&:hash_mask_len)
  end
end

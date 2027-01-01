#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of PIM4R.
# SPDX-License-Identifier: BSD-2-Clause
#++

require 'test/unit'
require 'pim/candidate_rp_adv'

class CandidateRpAdv_Test < Test::Unit::TestCase
  include PIM

  # FRR's, from test/fixtures/frr-pim.pcap: prefix-cnt=1 prio=192
  # holdtime=2m31s RP=10.99.0.12 Group0=239.2.0.0/16.
  FRR = '2800da2601c0009701000a63000c01000010ef020000'

  def test_frr_octets
    m = Message.new([FRR].pack('H*'))
    assert_equal({ type: :candidate_rp_adv, priority: 192, holdtime: 151, rp: '10.99.0.12', groups: ['239.2.0.0/16'] },
                 m.to_hash)
    assert_equal FRR, CandidateRpAdv.new(priority: 192, holdtime: 151, rp: '10.99.0.12', groups: ['239.2.0.0/16']).to_shex
    assert_equal 'prefix-cnt=1 prio=192 holdtime=2m31s RP=10.99.0.12 Group0=239.2.0.0/16', m.detail
  end

  # RFC 5059 4.2: a C-RP must not send a Prefix Count of 0; it can be
  # built, as a count that lies.
  def test_prefix_count
    zero = CandidateRpAdv.new(rp: '10.0.0.1')
    assert_equal 0, zero.prefix_count
    lie = CandidateRpAdv.new(rp: '10.0.0.1', prefix_count: 2, groups: ['239.0.0.0/8'])
    back = Message.new(lie.encode)
    assert_equal [2, 1], [back.prefix_count, back.groups.size]
    assert_equal lie.encode, back.encode
  end

  # FRR 10.5.1's and 10.7.1's withdrawal, captured in step 5c's wire
  # check: Prefix Count 0, priority 255, holdtime 0, then eight zero
  # octets, an Encoded-Group the count leaves out.
  FRR_WITHDRAWAL = '2800bffe00ff000001000a000c020000000000000000'

  def test_frrs_withdrawal
    m = Message.new([FRR_WITHDRAWAL].pack('H*'))
    assert_equal [0, 255, 0, '10.0.12.2', []], [m.prefix_count, m.priority, m.holdtime, m.rp.to_s, m.groups]
    assert_equal 8, m.trailer.bytesize
  end

  # Prefix Count is 8 bits. Given, it is sent as given.
  def test_a_prefix_count_that_does_not_fit_raises
    groups = (1..256).map { "239.1.#{_1 / 256}.#{_1 % 256}/32" }
    assert_raise(ArgumentError) { CandidateRpAdv.new(rp: '10.0.0.1', groups: groups).encode }
    assert_equal 7, CandidateRpAdv.new(rp: '10.0.0.1', prefix_count: 7, groups: groups).encode.getbyte(4)
  end

end

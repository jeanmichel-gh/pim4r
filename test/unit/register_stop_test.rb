#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of PIM4R.
# SPDX-License-Identifier: BSD-2-Clause
#++

require 'test/unit'
require 'pim/register_stop'

class RegisterStop_Test < Test::Unit::TestCase
  include PIM

  # FRR's, from test/fixtures/frr-pim.pcap: group=239.1.1.1 source=10.98.0.10.
  FRR = '2200e17001000020ef01010101000a62000a'

  def test_frr_octets
    m = Message.new([FRR].pack('H*'))
    assert_instance_of RegisterStop, m
    assert_equal({ type: :register_stop, group: '239.1.1.1/32', source: '10.98.0.10' }, m.to_hash)
    assert_equal FRR, RegisterStop.new(group: '239.1.1.1', source: '10.98.0.10').to_shex
    assert_equal 'group=239.1.1.1 source=10.98.0.10', m.detail
  end

  # 4.9.4: a source of all zeros is any source; it is the default.
  def test_wildcard_source
    assert_equal '0.0.0.0', RegisterStop.new(group: '239.1.1.1').source.address
    assert_equal '::', RegisterStop.new(group: 'ff3e::1/128', checksum: 0).source.address
  end

  def test_ipv6_family_from_the_group
    assert_true RegisterStop.new(group: 'ff3e::1/128', source: '2001:db8::9').ipv6?
  end

  def test_needs_a_group
    assert_raise(ArgumentError) { RegisterStop.new(source: '10.9.9.9') }
  end
end

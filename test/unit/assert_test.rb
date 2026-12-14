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
require 'pim/assert'

class Assert_Test < Test::Unit::TestCase
  include PIM

  # tcpdump -v: "group=239.1.1.1 src=10.9.9.9 pref=110 metric=20".
  def test_fields
    m = Assert.new(group: '239.1.1.1', source: '10.9.9.9', preference: 110, metric: 20)
    assert_equal '01000020ef010101' '01000a090909' '0000006e' '00000014', Codec.hex(m.encode.byteslice(4..))
    assert_equal({ type: :assert, group: '239.1.1.1/32', source: '10.9.9.9', preference: 110, metric: 20 },
                 Message.new(m.encode).to_hash)
    assert_false m.rpt?
  end

  # The RPT bit is the top bit of the preference's word (4.9.6).
  def test_rpt_bit
    m = Assert.new(group: '239.1.1.1', rpt: true, preference: 1, metric: 2)
    assert_equal '80000001', Codec.hex(m.encode.byteslice(-8, 4))
    assert_equal '0.0.0.0', m.source.address
    assert_true Message.new(m.encode).rpt?
  end

  # 4.6.4: an AssertCancel is the RPT bit with the largest preference
  # and metric.
  def test_cancel
    c = Assert.new(group: '239.1.1.1', rpt: true, preference: Assert::INFINITE_PREFERENCE,
                   metric: Assert::INFINITE_METRIC)
    assert_true c.cancel?
    assert_equal 'ffffffffffffffff', Codec.hex(c.encode.byteslice(-8, 8))
    assert_false Assert.new(group: '239.1.1.1', preference: Assert::INFINITE_PREFERENCE,
                            metric: Assert::INFINITE_METRIC).cancel?
  end

  def test_refuses_a_preference_wider_than_31_bits
    assert_raise(ArgumentError) { Assert.new(group: '239.1.1.1', preference: 0x8000_0000) }
  end
end

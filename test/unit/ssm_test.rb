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

# The SSM range, RFC 7761 4.8.
class Ssm_Test < Test::Unit::TestCase
  include PIM

  def test_the_ipv4_default_is_232_8
    s = Ssm.new
    assert_true s.include?('232.0.0.1')
    assert_true s.include?('232.255.255.255')
    assert_false s.include?('231.255.255.255')
    assert_false s.include?('233.0.0.0')
  end

  # ff3x::/32: flags 3, any scope; not another flags value, and not
  # past the 32 bits.
  def test_the_ipv6_default_is_ff3x_32
    s = Ssm.new
    assert_true s.include?('ff3e::1234')
    assert_true s.include?('ff35::1')
    assert_true s.include?('ff30::8000:1')
    assert_false s.include?('ff3e:1::1')
    assert_false s.include?('ff1e::1')
    assert_false s.include?('ff0e::1')
  end

  def test_a_range_of_ones_own
    s = Ssm.new(['239.232.0.0/16'])
    assert_true s.include?('239.232.1.1')
    assert_false s.include?('232.1.1.1')
    assert_equal '239.232.0.0/16', s.to_s
  end

  def test_families_stay_apart
    assert_false Ssm.new(['0.0.0.0/0']).include?('ff3e::1')
  end

  # Validation.check takes it as ssm:.
  def test_validation_reads_it
    jp = JoinPrune.new(upstream: '10.0.0.1',
                       groups: [{ group: '232.1.1.1/32', joins: [{ source: '10.0.0.9/32', wildcard: true, rpt: true }] }])
    assert_equal [:ssm_shared_tree], Validation.check(jp, ssm: Ssm.new).map(&:name)
    assert_equal [], Validation.check(jp, ssm: Ssm.new(['239.232.0.0/16']))
  end
end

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
require 'pim/codec'
require 'pim/daemon/deliver'

# PIM::Daemon::Deliver.forwarded: a packet as a router sends it on.
# Sending it is the kernel tier's (test/kernel/deliver_test.rb).
class DaemonDeliver_Test < Test::Unit::TestCase
  include PIM

  def packet(ttl, options = '')
    ihl = 5 + (options.bytesize / 4)
    head = [0x40 | ihl, 0, (ihl * 4) + 13, 0, 0, ttl, 17, 0].pack('CCnnnCCn').b <<
           IPAddr.new('10.1.0.2').hton << IPAddr.new('239.1.1.1').hton << options
    head[10, 2] = [Codec.checksum(head)].pack('n')
    head + [5000, 5000, 13, 0].pack('nnnn') + 'seq 1'
  end

  def test_one_less_ttl_and_the_checksum_made_again
    out = Daemon::Deliver.forwarded(packet(8))
    assert_equal 7, out.getbyte(8)
    assert_equal 0, Codec.checksum(out.byteslice(0, 20))
    assert_equal packet(8).byteslice(20..), out.byteslice(20..)
  end

  def test_a_header_with_options
    options = [0x94, 4, 0, 0].pack('C4')
    out = Daemon::Deliver.forwarded(packet(8, options))
    assert_equal 0, Codec.checksum(out.byteslice(0, 24))
    assert_equal options, out.byteslice(20, 4)
  end

  def test_ttl_1_or_less_is_not_forwarded
    assert_nil Daemon::Deliver.forwarded(packet(1))
    assert_nil Daemon::Deliver.forwarded(packet(0))
    assert_equal 1, Daemon::Deliver.forwarded(packet(2)).getbyte(8)
  end

  def test_too_short_is_not_forwarded
    assert_nil Daemon::Deliver.forwarded("\x45\x00".b)
  end
end

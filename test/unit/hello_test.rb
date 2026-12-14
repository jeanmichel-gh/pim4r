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
require 'pim/hello'

class Hello_Test < Test::Unit::TestCase
  include PIM

  def hello
    Hello.new(options: [{ type: :holdtime, value: 105 }, { type: :dr_priority, value: 1 },
                        { type: :genid, value: 0x1234abcd }])
  end

  # The example of routescope's docs/design/pim-sm.md, "The codec".
  def test_the_design_example
    m = Message.new(type: :hello, options: [{ type: :holdtime, value: 105 }, { type: :dr_priority, value: 1 },
                                            { type: :genid, value: 0x1234abcd }])
    assert_equal hello, m
    assert_equal '200021620001000200690013000400000001001400041234abcd', m.to_shex
  end

  def test_options_by_name_and_type
    assert_equal 105, hello.holdtime
    assert_equal 0x1234abcd, hello.option(:genid).value
    assert_equal 1, hello.option(19).value
    assert_nil hello.option(:address_list)
  end

  # Unknown options and repeats stay where they came.
  def test_order_unknown_and_repeats_kept
    m = Hello.new(options: [{ type: 65001, value: "\x01".b }, { type: :holdtime, value: 0 },
                            { type: :holdtime, value: 105 }])
    back = Message.new(m.encode)
    assert_equal [65001, 1, 1], back.options.map(&:type)
    assert_equal 0, back.holdtime
  end

  # An option whose length overruns the message ends it, kept as it was.
  def test_an_overrunning_option_is_kept
    octets = Hello.new(options: [{ type: :holdtime, value: 105 }]).encode + ['00130009'].pack('H*') + "\x00".b
    m = Message.new(octets)
    assert_equal octets.byteslice(4..), m.encode.byteslice(4..)
    assert_equal 9, m.options.last.length
  end

  def test_empty_hello
    assert_equal '2000dfff', Hello.new.to_shex
  end

  # The fragment of fewer than four octets that ends a Hello builds
  # back from its hash.
  def test_a_hello_fragment_builds_back_from_its_hash
    hello = Message.new(['20000000000100020069abcd'].pack('H*'))
    assert_equal({ type: nil, value: "\xab\xcd".b }, hello.to_hash[:options].last)
    assert_equal hello.encode, Message.new(hello.to_hash).encode
  end
end

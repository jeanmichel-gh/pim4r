#!/usr/bin/env ruby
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

require 'test/unit'
require 'json'
require 'stringio'
require 'pim/flow'

# pim4r-flow's options and its datagrams (pim/flow.rb). Sending and
# listening are in test/kernel/flow_test.rb, as root.
class Flow_Test < Test::Unit::TestCase
  def run_flow(*argv)
    out = StringIO.new
    status = PIM::Flow.run(argv, out: out, pause: ->(_) { flunk('nothing is sent on a refusal') })
    [status, out.string.lines.map { JSON.parse(_1) }]
  end

  def test_a_datagram_names_its_run_and_number
    data = PIM::Flow.payload('a1b2', 7)
    assert_equal 'pim4r-flow a1b2 7', data
    assert_equal ['a1b2', 7], PIM::Flow.parse(data)
    assert_nil PIM::Flow.parse('seq 7'), "another program's datagram"
    assert_nil PIM::Flow.parse('pim4r-flow a1b2 7 x')
    assert_nil PIM::Flow.parse('pim4r-flow zz 7')
  end

  # Each refusal is one error line and status 1, and nothing is sent.
  def test_what_it_refuses
    {
      %w[] => /usage/,
      %w[relay -g 239.1.1.1] => /usage/,
      %w[send] => /-g GROUP is needed/,
      %w[send -g 10.0.0.1] => /no IPv4 multicast group/,
      %w[send -g ff02::1] => /no IPv4 multicast group/,
      %w[send -g 239.1.1.1 -c 0] => /count 0 is out of/,
      %w[send -g 239.1.1.1 --interval 0] => /interval 0.0 is out of/,
      %w[send -g 239.1.1.1 --ttl 256] => /ttl 256 is out of/,
      %w[send -g 239.1.1.1 -p 70000] => /port 70000 is out of/,
      %w[send -g 239.1.1.1 --run not-hex] => /not a hex word/,
      %w[send -g 239.1.1.1 -i nosuchif0] => /no interface nosuchif0/,
      %w[send -g 239.1.1.1 extra] => /unexpected extra/,
      %w[send -g 239.1.1.1 --bogus] => /invalid option/,
      %w[listen -g 239.1.1.1] => /needs -i IFACE/,
      %w[listen -g 239.1.1.1 -i lo --seconds 0] => /seconds 0.0 is out of/
    }.each do |argv, why|
      status, lines = run_flow(*argv)
      assert_equal 1, status, argv.join(' ')
      assert_equal 1, lines.size, argv.join(' ')
      assert_match why, lines[0]['error'], argv.join(' ')
    end
  end
end

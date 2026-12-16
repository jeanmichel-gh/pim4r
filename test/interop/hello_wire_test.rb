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
require_relative 'lab'

# The Hello wire check of step 2 (routescope docs/design/pim-sm.md,
# "Tests", and protocol-conventions.md, amendment 1): PIM::Neighbors on
# a raw socket against FRR's pimd, each side reading what the other
# sends, and both electing the same DR. Root.
#
#   sudo env "PATH=$PATH" bundle exec ruby -I. test/interop/hello_wire_test.rb
#
# Without root or FRR a case omits, unless PIM4R_REQUIRE_FRR=1: then it
# fails. CI sets it.
class HelloWire_Test < Test::Unit::TestCase
  def setup
    why = Lab.missing
    if why
      flunk(why) if ENV['PIM4R_REQUIRE_FRR'] == '1'
      omit(why)
    end
    @lab = Lab.new("hw#{rand(10_000)}")
  end

  def teardown
    @lab&.stop
  end

  # Runs our side for seconds, and reads FRR's view once we have sent
  # three Hellos and heard three. Our Holdtime is long, so FRR forgets us
  # after our goodbye only if it read the goodbye.
  def run_ours(**conf)
    @frr = nil
    sent = heard = 0
    lines = @lab.ours(seconds: 8, after: 2, holdtime: 60, **conf) do |line|
      sent += 1 if line['sent']
      heard += 1 if line['received']
      next unless @frr.nil? && sent >= 3 && heard >= 3

      @frr = { interface: @lab.frr_interface, neighbors: @lab.frr_neighbors }
    end
    assert_not_nil @frr, "FRR was not read: sent #{sent}, heard #{heard}"
    lines
  end

  def state(lines) = lines.find { _1['state'] }['state']
  def heard(lines) = lines.select { _1['received'] }

  # We read every FRR Hello: it round trips, its checksum is right,
  # Validation finds nothing, and Neighbors records FRR's GenID and DR
  # Priority. FRR reads ours: it lists us with our GenID and priority.
  # Both elect us, priority 9 against 5.
  def test_each_side_reads_the_other
    @lab.start(frr: ['ip pim hello 1 4', 'ip pim drpriority 5'])
    lines = run_ours(dr_priority: 9)
    from_frr = heard(lines)
    assert_operator from_frr.size, :>=, 3
    from_frr.each do |l|
      assert_equal [Lab::PEER, '224.0.0.13', 1, 'hello', true, true, []],
                   l.values_at('src', 'dst', 'ttl') + [l['hash']['type']] + l.values_at('round_trip', 'checksum_ok', 'findings'),
                   l['message']
    end

    ours = state(lines)
    frr = @frr[:interface]
    peer = ours['neighbors'].find { _1['address'] == Lab::PEER }
    assert_not_nil peer, ours.inspect
    assert_equal [frr['helloGenerationId'], 5, 4], peer.values_at('genid', 'dr_priority', 'holdtime')

    us = @frr[:neighbors][Lab::OURS]
    assert_not_nil us, "FRR has no neighbor #{Lab::OURS}: #{@frr[:neighbors]}"
    assert_equal [9, ours['genid']], us.values_at('drPriority', 'generationId'), us.inspect
    assert_equal [true] * 4, us.values_at('helloOptionHoldtime', 'helloOptionLanPruneDelay', 'helloOptionDrPriority',
                                         'helloOptionGenerationId'), us.inspect
    # FRR counts our 60 s down: "00:00:59".
    m, s = us['holdtime'].split(':').last(2).map(&:to_i)
    assert_operator m * 60 + s, :>, 50, us.inspect
    assert_true frr['lanDelayEnabled']

    assert_equal [Lab::OURS, Lab::OURS], [ours['dr'], frr['drAddress']]
  end

  # Equal priorities: the higher address, FRR's, on both sides.
  def test_equal_priorities_elect_the_higher_address
    @lab.start(frr: ['ip pim hello 1 4'])
    lines = run_ours
    assert_equal [Lab::PEER, false, Lab::PEER], [state(lines)['dr'], state(lines)['i_am_dr'],
                                                 @frr[:interface]['drAddress']]
  end

  # Our goodbye, Holdtime 0: FRR forgets us at once, well before the 60
  # s we advertised, and takes the DR back.
  def test_frr_reads_our_goodbye
    @lab.start(frr: ['ip pim hello 1 4', 'ip pim drpriority 5'])
    run_ours(dr_priority: 9, after: 0)
    assert @frr[:neighbors].key?(Lab::OURS), 'FRR had us before the goodbye'
    assert(@lab.wait_for(2) { !@lab.frr_neighbors.key?(Lab::OURS) }, "FRR kept us: #{@lab.frr_neighbors}")
    assert_equal Lab::PEER, @lab.frr_interface['drAddress']
  end
end

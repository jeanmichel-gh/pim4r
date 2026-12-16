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
require 'pim/daemon/client'
require_relative 'lab'

# The BSR's wire check against FRR's pimd, both ways (step 5c; routescope
# docs/design/pim-sm.md, step 5): pim4rd and FRR each a candidate BSR
# and a candidate RP, the one elected and then the other. Each reads the
# other's Bootstrap and C-RP-Adv, so both hold the same RP-Set; then the
# C-RP that is not the BSR withdraws, and both forget its range. Root.
#
#   sudo env "PATH=$PATH" bundle exec ruby -I. test/interop/bsr_wire_test.rb
#
#   FRR veth0 10.0.12.2, C-RP for 239.2.0.0/16
#     -- veth0 pim4rd 10.0.12.1, C-RP for 239.3.0.0/16
#
# Without root or FRR a case omits, unless PIM4R_REQUIRE_FRR=1: then it
# fails. CI sets it.
class BsrWire_Test < Test::Unit::TestCase
  FRR_RANGE = '239.2.0.0/16'
  OUR_RANGE = '239.3.0.0/16'

  def setup
    why = Lab.missing
    if why
      flunk(why) if ENV['PIM4R_REQUIRE_FRR'] == '1'
      omit(why)
    end
    @lab = Lab.new("bw#{rand(10_000)}")
  end

  def teardown
    @client&.close
    @lab&.stop
  end

  # FRR at frr_priority and pim4rd at ours, each a C-RP for its range.
  # FRR advertises every 5 s, with holdtime 151.
  def start(frr_priority, ours)
    @lab.start(frr: ['ip pim hello 1 4'],
               global: ['router pim', " bsr candidate-bsr priority #{frr_priority} source address #{Lab::PEER}",
                        " bsr candidate-rp interval 5 source address #{Lab::PEER}", " bsr candidate-rp group #{FRR_RANGE}"])
    file = { interfaces: { Lab::IF => { address: Lab::OURS, hello_period: 1, holdtime: 60 } },
             candidate_bsr: { address: Lab::OURS, priority: ours },
             candidate_rp: { address: Lab::OURS, groups: [OUR_RANGE] } }
    @client = PIM::Daemon::Client.new(@lab.daemon(file))
    puts "\n#{@lab.frr_version}"
  end

  def call(method, params = {})
    @client.call(method, params)
  rescue PIM::Daemon::Client::Error, SystemCallError => e
    flunk("#{method}: #{e.message}\n#{@lab.daemon_log}")
  end

  # FRR's RP-Set from the BSR: range => { rp => [priority, holdtime] }.
  def frr_rp_set
    @lab.frr_json('show ip pim bsr rp-info json').select { _1.start_with?('239.') }.to_h do |range, rps|
      [range, rps.select { _2.is_a?(Hash) }.to_h { |rp, v| [rp, v.values_at('Rp Priority', 'Rp HoldTime')] }]
    end
  end

  def frr_bsr = @lab.frr_json('show ip pim bsr rp-info json')['BSR Address']
  def our_rp_set = call('show.rp').select { _1['origin'] == 'bsr' }.to_h { [_1['group'], _1['rp']] }

  def both
    {
      FRR_RANGE => Lab::PEER,
      OUR_RANGE => Lab::OURS
    }
  end

  def why = "FRR: #{@lab.frr_text('show ip pim bsr rp-info')}\nours: #{call('show.bsr')}\n#{@lab.daemon_log}"

  # Both follow bsr and hold both ranges: within BS_Rand_Override, at
  # most 23 s, and the BSM after the C-RP-Advs, BS_Min_Interval later.
  # The lower candidate's override can end first, so it is elected for
  # a while: the ranges alone do not say the election is over.
  def learned(bsr)
    ok = @lab.wait_for(60) do
      call('show.bsr')['bsr'] == bsr && frr_bsr == bsr &&
        frr_rp_set.transform_values(&:keys) == both.transform_values { [_1] } && our_rp_set == both
    end
    assert ok, "both follow #{bsr} with both ranges: #{why}"
  end

  # FRR elected. FRR's Bootstrap reaches pim4rd, with FRR's range and
  # ours from our C-RP-Adv; pim4rd's TERM sends holdtime 0, and FRR's
  # BSR drops our range at once (1.1 to 1.3 s on ospflab, FRR 10.5.1
  # and 10.7.1).
  def test_frr_elected
    start(200, 10)
    learned(Lab::PEER)
    bsr = call('show.bsr')
    assert_equal ['candidate', Lab::PEER, 200, false], bsr.values_at('state', 'bsr', 'priority', 'i_am_bsr'), bsr.inspect
    assert_equal true, @lab.frr_json('show ip pim bsr candidate-bsr json')['elected']
    assert_equal [192, 150], frr_rp_set.dig(OUR_RANGE, Lab::OURS), 'our C-RP-Adv, as FRR read it'

    sleep 11 # BS_Min_Interval after FRR's last BSM, at FRR as at us
    assert_equal 0, @lab.stop_daemon
    gone = @lab.wait_for(5) { !frr_rp_set.key?(OUR_RANGE) }
    assert gone, "FRR's BSR keeps our range after our holdtime 0: #{frr_rp_set}"
  end

  # pim4rd elected. FRR's C-RP-Adv reaches our BSR, and our Bootstrap
  # reaches FRR with both ranges. FRR withdraws with Prefix Count 0 and
  # holdtime 0 (docs/bsr.md, "At the BSR"): our BSR drops every range of
  # FRR's, and its next BSM, BS_Min_Interval at most, tells FRR.
  def test_pim4rd_elected
    start(10, 200)
    learned(Lab::OURS)
    bsr = call('show.bsr')
    assert_equal ['elected', Lab::OURS, 200, true], bsr.values_at('state', 'bsr', 'priority', 'i_am_bsr'), bsr.inspect
    assert_equal [false, Lab::OURS], [@lab.frr_json('show ip pim bsr candidate-bsr json')['elected'], frr_bsr]
    crp = bsr['c_rp_set'].find { _1['rp'] == Lab::PEER }
    assert_equal [FRR_RANGE, 192, 151], crp.values_at('group', 'priority', 'holdtime'), "FRR's C-RP-Adv, as we read it"
    assert_equal({ FRR_RANGE => { Lab::PEER => [192, 151] }, OUR_RANGE => { Lab::OURS => [192, 150] } }, frr_rp_set,
                 'our Bootstrap, as FRR read it')

    @lab.frr_config('router pim', 'no bsr candidate-rp')
    gone = @lab.wait_for(5) { call('show.bsr')['c_rp_set'].none? { _1['rp'] == Lab::PEER } }
    assert gone, "our BSR keeps FRR's range after its withdrawal: #{why}"
    gone = @lab.wait_for(15) { !frr_rp_set.key?(FRR_RANGE) && !our_rp_set.key?(FRR_RANGE) }
    assert gone, "FRR's range still in an RP-Set: #{why}"
    assert_equal({ OUR_RANGE => Lab::OURS }, our_rp_set)
  end
end

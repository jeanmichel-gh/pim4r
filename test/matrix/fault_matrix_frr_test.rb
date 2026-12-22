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
require_relative '../support/fault_matrix'
require_relative 'frr_sim_lab'

# FRR's column of docs/fault-matrix.md (routescope docs/design/pim-sm.md,
# step 10, amendment 1's stage 4): each entry of PIM::Fault's catalog,
# sent by exe/pim4r-sim to FRR's pimd, each in a network namespace of
# its own. Root, and FRR: natively, or from PIM4R_FRR_IMAGE, as
# test/interop/lab.rb picks.
#
#   f veth0 10.1.0.1 (FRR pimd) -- veth0 10.1.0.9 s (pim4r-sim)
#   10.99.0.8 a local route in f, not an address of FRR's
#
#   sudo env "PATH=$PATH" PIM4R_FRR=image bundle exec ruby -I. test/matrix/fault_matrix_frr_test.rb
#
# It records, and holds nothing: FRR reports no findings, so a cell says
# which of FRR's counters moved, whether its state changed, and whether
# the sim received a Register-Stop, judged by the catalog's action as
# pim4rd's column is. A cell that differs from the RFC is in bold, not a failure.
# It fails only when the lab cannot be set up, or the measure test does
# not hold. With PIM4R_MATRIX_DOC set, shutdown writes the column into
# docs/fault-matrix.json and renders docs/fault-matrix.md again.
class FaultMatrixFrr_Test < Test::Unit::TestCase
  include FrrSimLab

  R = '10.1.0.1'
  ME = FrrSimLab::SIM
  # What the entry does, read this long after it goes.
  SETTLE = 1.5
  # FRR as RP(G) for every group, its default, and the others an entry's
  # context names.
  RPS = [R, PIM::Fault::OTHER].freeze
  VETH = ['ip pim', 'ip pim hello 1 60'].freeze

  class << self
    attr_accessor :rows, :versions, :frr, :beside
  end

  # The entries whose action keeps the rest of the message, and a valid
  # Join(*,G) for another group beside them.
  BESIDE = %i[too_many_prunes mixed_families].freeze
  KEPT = '239.2.2.2'

  def self.shutdown
    return unless ENV['PIM4R_MATRIX_DOC'] && rows && rows.all? { _1.key?(:frr) }

    FaultMatrix.save(:frr, { 'date' => Time.now.utc.strftime('%F'), 'kernel' => `uname -r`.strip,
                             'versions' => "#{frr}; #{versions}", 'cells' => rows.to_h { [_1[:name].to_s, _1[:frr]] },
                             'logged' => rows.reject { _1[:logged].empty? }.to_h { [_1[:name].to_s, _1[:logged]] },
                             'beside' => beside }.compact)
  end

  def setup
    why = Lab.missing
    return unless why

    flunk(why) if ENV['PIM4R_REQUIRE_FRR'] == '1'
    omit(why)
  end

  def teardown = stop_frr_lab

  def test_frr
    start_lab
    self.class.versions = versions
    self.class.frr = frr_ran
    puts "\n#{self.class.frr} (#{@frr.mode})"
    pim4rd = FaultMatrix.load.dig('pim4rd', 'cells') || {}
    rows = PIM::Fault.catalog.map { _1.except(:build) }
    rows.each do |r|
      r[:frr] = measure(r, pim4rd[r[:name].to_s])
      r[:logged] = @logged
      puts "#{r[:name]}: #{r[:frr]}"
    end
    self.class.rows = rows
    differ = rows.select { FaultMatrix.frr_agrees?(_1, _1[:frr]) == false }.map { "#{_1[:name]}: #{_1[:frr]}" }
    puts "FRR differs from the RFC:\n#{differ.join("\n")}" unless differ.empty?
  end

  # What makes a cell's reading mean something: each kind of message,
  # sent valid, changes what a cell reads of FRR, as pim4rd's column's
  # second test holds of pim4rd.
  def test_each_kind_of_message_valid_changes_what_a_cell_reads
    start_lab
    fresh(silent: true)
    hello = { type: 'hello', options: [{ type: 'holdtime', value: 105 }] }
    assert_change('a Hello makes a neighbor', :neighbors) { sim('/api/send', message: hello) }

    fresh
    assert_change('a Join(*,G) makes (*,G) state', :mroutes) do
      sim('/api/join', group: PIM::Fault::G, upstream: R)
    end

    # With nobody joined, the RP stops a Register (7761 4.4.2).
    fresh
    n = register_stops
    sim('/api/register', source: PIM::Fault::S, group: PIM::Fault::G, rp: R)
    wait_for(5, 'a Register-Stop for a Register to the RP') { register_stops > n }

    fresh(bsr: true)
    adv = { type: 'candidate_rp_adv', rp: ME, holdtime: 150, groups: ['239.0.0.0/8'] }
    assert_change("a C-RP-Adv joins the BSR's C-RP set", :c_rp_set) { sim('/api/send', message: adv, to: R) }
  end

  # What an entry FRR drops whole costs: a valid Join(*,G) for another
  # group, after the bad set and before it, in one Join/Prune. Recorded,
  # as the column is; the valid Join alone must make its state.
  def test_a_valid_join_beside_a_bad_entry
    start_lab
    good = { group: KEPT, joins: [PIM::Fault.star(R)] }
    fresh
    send_join_prune([good])
    assert_true kept?, "a Join(*,#{KEPT}) alone makes its state\n#{diagnostics}"
    self.class.beside = BESIDE.to_h do |name|
      bad = BAD_SETS.fetch(name)
      got = { 'after' => [bad, good], 'before' => [good, bad] }.transform_values do |sets|
        fresh
        send_join_prune(sets)
        kept?
      end
      puts "#{name}: a valid Join after it #{got['after'] ? 'kept' : 'lost'}, before it #{got['before'] ? 'kept' : 'lost'}"
      [name.to_s, got]
    end
  end

  private

  # The bad set of each BESIDE entry, as PIM::Fault's catalog builds it.
  BAD_SETS = {
    too_many_prunes: { group: PIM::Fault::G, prunes: [PIM::Fault::S], pruned_count: 5 },
    mixed_families: { group: 'ff3e::1/128', joins: ['2001:db8::9'] }
  }.freeze

  def send_join_prune(sets)
    m = PIM::Fault.join_prune(R, sets)
    sim('/api/send', octets: m.encode(src: ME, dst: PIM::Message::ALL_PIM_ROUTERS).unpack1('H*'))
    sleep SETTLE
  end

  def kept? = state[:mroutes].any? { _1[0] == '*' && _1[1] == KEPT }

  def frr_shows = ['show ip pim neighbor', 'show ip pim upstream', 'show ip pim rp-info', 'show ip pim interface traffic']

  def diagnostics = "#{super}\npim4r-sim's status: #{(JSON.generate(sim('/api/status')) rescue $!.message)}"

  def start_lab
    start_frr_lab('fmf', VETH, address: R, global: ["ip pim rp #{R} 224.0.0.0/4"]) do
      # Delivered to f's namespace, not an address zebra gives FRR: a
      # Register to it is not to one of FRR's addresses (7761 4.4.2).
      @net.run(:f, "ip route add local #{PIM::Fault::OTHER}/32 dev lo table local")
      @net.run(:s, "ip route add #{PIM::Fault::OTHER}/32 via #{R}")
    end
    @rp = R
  end

  def assert_change(what, key)
    before = state
    yield
    sleep SETTLE
    assert_not_equal before[key], state[key], what
  end

  # FRR's PIM on veth0 made again, with rp as RP(G) for every group, or
  # none; bsr, FRR a candidate BSR, elected. Then the sim's neighbor;
  # silent, the sim sends no Hello of its own.
  def fresh(rp: R, bsr: false, silent: false)
    sim('/api/stop', {})
    @frr.config('interface veth0', 'no ip pim')
    if rp != @rp
      @frr.config("no ip pim rp #{@rp} 224.0.0.0/4") if @rp
      @frr.config("ip pim rp #{rp} 224.0.0.0/4") if rp
      @rp = rp
    end
    @frr.config('router pim', bsr ? "bsr candidate-bsr priority 200 source address #{R}" : 'no bsr candidate-bsr')
    @frr.text('clear ip mroute')
    wait_for(15, "FRR's PIM state gone") { (s = state)[:neighbors].empty? && s[:mroutes].empty? }
    @frr.config('interface veth0', *VETH)
    neighbor = { interface: 'veth0', address: ME, hello_period: 1, holdtime: 60,
                 static_rps: [{ group: '224.0.0.0/4', rp: R }] }
    neighbor.merge!(behaviour: 'silent', after: 0) if silent
    sim('/api/neighbor', neighbor)
    wait_for(15, 'the sim hears FRR') { sim('/api/status').dig('neighbor', 'neighbors').map { _1['address'] } == [R] }
    wait_for(15, 'FRR hears the sim') { state[:neighbors] == [ME] } unless silent
    wait_for(20, 'FRR the BSR') { @frr.json('show ip pim bsr candidate-bsr json')['elected'] } if bsr
    quiet
  end

  # FRR's counters still for a second: what fresh set off is counted
  # before an entry goes, not in its cell.
  def quiet
    last = nil
    wait_for(15, "FRR's counters still") do
      got = counters.except('helloRx', 'helloTx')
      done = got == last
      last = got
      sleep 1 unless done
      done
    end
  end

  # A Hello, or a message from a router with no Hello state: the sim
  # sends no Hello of its own, as pim4rd's column.
  def silent?(e) = e[:finding] == :not_a_neighbor || PIM::Fault.build(e[:name], peer: ME, receiver: R).is_a?(PIM::Hello)

  # ---- one entry

  # The cell for entry e, against pim4rd's cell for it.
  def measure(e, pim4rd)
    ctx = e[:context] || {}
    fresh(rp: ctx.key?(:rp) ? ctx[:rp] : R, bsr: e[:name] == :crp_no_prefix, silent: silent?(e))
    before = state
    counts = counters
    stops = register_stops
    log = said.length
    sim('/api/fault', case: e[:name].to_s, to: R)
    sleep SETTLE
    after = state
    moved = counters.select { |k, v| v > counts.fetch(k, 0) && k != 'helloTx' }.keys
    # A Hello the sim sends with no Hello state of its own counts too.
    moved -= ['helloRx'] unless silent?(e)
    diff = before.keys.reject { before[_1] == after[_1] }
    @logged = said[log..].to_s.lines.reject { _1.include?('ZEBRA') }.map { _1.sub(/\A\S+ \S+ PIM: (\[\S+\] )?/, '').strip }
    puts "  FRR's log: #{@logged.join(' | ')}" unless @logged.empty?
    puts "  changed #{diff.join(', ')}: #{before.slice(*diff)} -> #{after.slice(*diff)}" unless diff.empty?
    FaultMatrix.frr_outcome(e, pim4rd, counted: moved, changed: !diff.empty?, register_stop: register_stops > stops)
  end

  def register_stops = sim('/api/received')['register_stops'].size

  # FRR's counters of PIM messages, by kind: veth0's as they are,
  # pimreg's named so.
  def counters
    @frr.json('show ip pim interface traffic json').flat_map do |name, i|
      i.select { |k, v| k.end_with?('Rx', 'Tx') && v.is_a?(Integer) }.map { |k, v| [name == 'veth0' ? k : "#{name} #{k}", v] }
    end.to_h
  end

  # FRR's state, as pim4rd's column reads pim4rd's, without timers: its
  # neighbors, its routes, its RP mappings and, as a BSR, its C-RP set.
  def state
    upstream = @frr.json('show ip pim upstream json')
    joins = @frr.json('show ip pim join json').fetch('veth0', {})
    { neighbors: @frr.json('show ip pim neighbor json').fetch('veth0', {}).keys.sort,
      mroutes: upstream.flat_map do |g, by|
        by.map do |s, u|
          [s, g, u['joinState'], u['regState'], u['sptBit'], joins.dig(g, s, 'channelJoinName')]
        end
      end.sort,
      rp: @frr.json('show ip pim rp-info json').values.flatten.map { _1.values_at('group', 'rpAddress', 'source') }.sort,
      c_rp_set: c_rp_set }
  end

  # FRR's C-RP set as a BSR, without its hold times: each range and its
  # RPs. `show ip pim bsr candidate-rp-database json` answers in text.
  def c_rp_set
    @frr.json('show ip pim bsr rp-info json').filter_map do |range, rps|
      next unless rps.is_a?(Hash)

      [range, rps.filter_map { |rp, i| [rp, i['Rp Priority']] if i.is_a?(Hash) }.sort]
    end.sort
  end
end

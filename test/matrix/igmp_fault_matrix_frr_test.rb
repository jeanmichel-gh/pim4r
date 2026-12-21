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
require_relative 'frr_igmp_lab'

# FRR's column of docs/fault-matrix.md's IGMP section (routescope
# docs/design/igmp.md, step 7, amendment 1's stage 4): each router entry
# of IGMP::Fault's catalog, sent whole by exe/pim4r-sim to FRR's pimd,
# each in a network namespace of its own. Root, and FRR: natively, or
# from PIM4R_FRR_IMAGE, as test/interop/lab.rb picks.
#
#   f veth0 10.1.0.20 (FRR pimd, IGMP) -- veth0 10.1.0.9 s (pim4r-sim)
#
#   sudo env "PATH=$PATH" PIM4R_FRR=image bundle exec ruby -I. test/matrix/igmp_fault_matrix_frr_test.rb
#
# It records, and holds nothing: FRR reports no findings, so a cell says
# which of FRR's counters moved, and the state FRR then shows against
# the state pim4rd's column expects (IgmpFaultMatrix_Test::EXPECT). A
# cell that differs from the RFC is in bold, not a failure. It fails
# only when the lab cannot be set up, or the measure test does not
# hold. With PIM4R_MATRIX_DOC set, shutdown writes the column into
# docs/fault-matrix.json, under "igmp", and renders docs/fault-matrix.md
# again.
class IgmpFaultMatrixFrr_Test < Test::Unit::TestCase
  include FrrIgmpLab

  R = FaultMatrix::Igmp::R
  ME = FaultMatrix::Igmp::ME
  G = FaultMatrix::Igmp::G
  S = FaultMatrix::Igmp::S
  S2 = FaultMatrix::Igmp::S2
  SETTLE = FaultMatrix::Igmp::SETTLE
  EXPECT = FaultMatrix::Igmp::EXPECT
  # The counters that name what FRR read: one per message kind, and
  # what it did not support.
  KINDS = %w[queryV1 queryV2 queryV3 leaveV2 reportV1 reportV2 reportV3 mtraceResponse mtraceRequest unsupported].freeze

  class << self
    attr_accessor :rows, :versions, :frr
  end

  def self.shutdown
    return unless ENV['PIM4R_MATRIX_DOC'] && rows && rows.all? { _1.key?(:frr) }

    FaultMatrix.save(:frr, { 'date' => Time.now.utc.strftime('%F'), 'kernel' => `uname -r`.strip,
                             'versions' => "#{frr}; #{versions}", 'cells' => rows.to_h { [_1[:name].to_s, _1[:frr]] },
                             'states' => rows.select { _1[:state] }.to_h { [_1[:name].to_s, _1[:state]] },
                             'logged' => rows.reject { _1[:logged].empty? }.to_h { [_1[:name].to_s, _1[:logged]] } },
                     protocol: :igmp)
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
    rows = IGMP::Fault.catalog.reject { FaultMatrix::Igmp.host?(_1) }.map { _1.except(:build) }
    rows.each do |r|
      r[:frr], r[:state] = measure(r)
      r[:logged] = @logged
      puts "#{r[:name]}: #{r[:frr]}"
    end
    self.class.rows = rows
    differ = rows.select { FaultMatrix::Igmp.frr_agrees?(_1, _1[:frr]) == false }.map { "#{_1[:name]}: #{_1[:frr]}" }
    puts "FRR differs from the RFC:\n#{differ.join("\n")}" unless differ.empty?
  end

  # What makes a cell's reading mean something: a v3 Report moves FRR's
  # reportV3 and makes a group; a v3 General Query from a lower address
  # moves queryV3 and makes the sim the querier FRR shows.
  def test_valid_messages_change_what_a_cell_reads
    start_lab
    fresh(3)
    cell, = observe { send_message({ type: 'report', version: 3, records: [{ type: 'to_ex', group: G }] }) }
    assert_equal 'counted reportV3; state changed', cell, 'a v3 Report makes a group'

    fresh(3)
    cell, = observe { send_message({ type: 'query', version: 3, max_resp: 10.0, qrv: 3, qqi: 60 }) }
    assert_match(/\Acounted queryV3; state changed; querier #{ME} v3 /, cell, 'a v3 General Query elects the sim')
  end

  private

  def veth_lines(version)
    ['ip igmp', "ip igmp version #{version}", 'ip igmp robustness 3', 'ip igmp query-interval 60',
     'ip igmp last-member-query-interval 50', 'ip igmp last-member-query-count 3']
  end

  # FRR's IGMP on veth0 made again, at version: its groups, sources and
  # querier gone, and FRR the querier once more.
  def fresh(version)
    fresh_frr(veth_lines(version), version)
    quiet
  end

  # FRR's counters still for a second: its own joins at the start are
  # counted, and must not be a cell's.
  def quiet
    last = nil
    wait_for(15, "FRR's counters still") do
      got = counters
      done = got == last
      last = got
      sleep 1 unless done
      done
    end
  end

  def start_lab
    start_frr_lab('imf', veth_lines(3))
    # FRR's kernel answers a Query for the groups pimd joins, and pimd
    # reads those Reports as anyone's: a cell would count them. So
    # nothing IGMP leaves f but FRR's General Queries; nothing reads its
    # Group-Specific ones here.
    @net.run(:f, 'iptables -A OUTPUT -p igmp ! -d 224.0.0.1 -j DROP')
  end

  def send_message(message, to: nil)
    body = { interface: 'veth0', from: ME, message: message }
    body[:to] = to if to
    sim('/api/igmp/send', body)
  end

  # ---- one entry

  # The cell, and FRR's state when it is not pim4rd's.
  def measure(e)
    fresh(e[:context].fetch(:version, 3))
    if e[:name] == :query_source_count
      send_message({ type: 'report', version: 3, records: [{ type: 'allow', group: G, sources: [S, S2] }] })
      sleep SETTLE
    end
    observe(EXPECT.fetch(e[:name]), record: !FaultMatrix::Igmp::WORDS.key?(e[:action]),
                                    stricter: e[:escalate] == :discard) do
      sim('/api/igmp/fault', case: e[:name].to_s, interface: 'veth0', from: ME)
    end
  end

  # What the block's message did to FRR, as a cell says it, and FRR's
  # state when it is not expect. record: the RFC says nothing of the
  # entry, so a state other than pim4rd's is not FRR's fault. stricter:
  # the RFC allows the message discarded too (RFC 9776 9.2's defences,
  # the catalog's escalate), so FRR's state unchanged is that choice.
  def observe(expect = nil, record: false, stricter: false)
    before = state
    counts = counters
    log = said.length
    yield
    sleep SETTLE
    after = state
    moved = KINDS.select { counters.fetch(_1, 0) > counts.fetch(_1, 0) }
    diff = before.keys.reject { before[_1] == after[_1] }
    new = said[log..].to_s.lines.reject { _1.include?('ZEBRA') }.join
    puts "  FRR's log: #{new.lines.map(&:strip).join(' | ')}" unless new.empty?
    warned = new.match?(/IGMP query v\d .* but we are using v\d/)
    unlike = expect && [after[:querier], after[:groups]] != expect
    puts "  changed #{diff.join(', ')}: #{before.slice(*diff)} -> #{after.slice(*diff)}" unless diff.empty?
    puts "  not pim4rd's state: #{after}, not #{expect}" if unlike
    allowed = record || (stricter && diff.empty?)
    cell = FaultMatrix::Igmp.frr_outcome(counted: moved, changed: !diff.empty?,
                                         querier: diff.include?(:querier) ? after[:querier] : nil, warned: warned,
                                         as_expected: !unlike || allowed, like_pim4rd: !unlike)
    @logged = new.lines.map { _1.sub(/\A\S+ \S+ PIM: (\[\S+\] )?/, '').strip }
    [cell, unlike ? after.transform_keys(&:to_s) : nil]
  end

  # FRR's IGMP state, as pim4rd's column reads pim4rd's: its querier,
  # and its groups, each [address, mode, version, group timer lowered?,
  # [[source, timer lowered?]]], an EXCLUDE group's "*" left out.
  def state
    i = iface || {}
    lmqt = i.fetch('timerLastMemberQueryMsec', 0) / 1000.0
    short = ->(t) { !t.nil? && t <= lmqt }
    by_group = @frr.json('show ip igmp sources json')['veth0'] || {}
    { querier: "#{i['querierIp']} v#{i['version']} rv #{i['timerRobustnessVariable']} qi #{i['timerQueryInterval']}",
      groups: groups.map do |g|
        srcs = by_group.dig(g['group'], 'sources').to_a.reject { _1['source'] == '*' }
        [g['group'], mode(g), g['version'], short.call(seconds(g['timer'])),
         srcs.map { [_1['source'], short.call(seconds(_1['timer']))] }.sort]
      end.sort }
  end

end

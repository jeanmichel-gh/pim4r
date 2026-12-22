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
require 'igmp'
require_relative '../../support/fault_matrix'

# docs/fault-matrix.md against the catalog and docs/fault-matrix.json,
# which test/matrix/fault_matrix_test.rb writes as root: a row per entry,
# what the RFC expects as the catalog says, pim4rd's column measured and
# doing what the RFC expects, and the document what the file renders.
class FaultMatrixDoc_Test < Test::Unit::TestCase
  DOC = FaultMatrix::DOC

  # PIM's section, or IGMP's after "## IGMP".
  def section(igmp: false)
    pim, rest = File.read(DOC).split(/^## IGMP$/, 2)
    igmp ? rest.to_s : pim
  end

  # A section's catalog rows: IGMP's before its behaviours' table.
  def rows(igmp: false)
    text = section(igmp: igmp).split(/^### FRR's pimd against the behaviours$/, 2).first
    text.lines.grep(/\A\| `/).to_h { |l| [l[/\A\| `([^`]+)`/, 1], l.split('|').map(&:strip)] }
  end

  def test_every_catalog_entry_has_a_row
    assert_equal PIM::Fault.names.map(&:to_s), rows.keys
  end

  def test_each_row_says_what_the_rfc_expects_as_the_catalog_does
    PIM::Fault.catalog.each do |e|
      assert_equal "#{FaultMatrix.expects(e)} (#{e[:rfc].sub('RFC ', '')})", rows[e[:name].to_s][3], e[:name].to_s
    end
  end

  def test_pim4rds_column_is_measured_and_does_what_the_rfc_expects
    assert_equal ['pim4rd', 'FRR pimd'], File.read(DOC)[/^\| Case .*$/].split('|').map(&:strip)[4..]
    PIM::Fault.catalog.each do |e|
      cell = rows[e[:name].to_s][4]
      refute_equal 'not measured', cell, e[:name].to_s
      refute_equal false, FaultMatrix.agrees?(e, cell), "#{e[:name]}: #{cell}"
    end
  end

  def test_the_document_is_what_the_file_renders
    assert_equal FaultMatrix.render(FaultMatrix.load), File.read(DOC)
  end

  def test_the_column_names_what_ran
    run = FaultMatrix.load['pim4rd']
    assert_match(/\A\d{4}-\d\d-\d\d\z/, run['date'])
    assert_match(/\Apim4r \d+\.\d+\.\d+, Ruby /, run['versions'])
  end

  # What agrees? reads in a cell, each action on a cell that meets it
  # and on one that does not.
  def test_agrees_reads_each_action
    e = ->(name) { PIM::Fault.entry(name) }
    {
      bad_checksum: ['bad_checksum, discarded; state unchanged', 'bad_checksum; state unchanged'],
      register_not_for_me: ['no finding; state unchanged', 'no finding; state unchanged; Register-Stop sent'],
      register_not_rp: ['register_not_rp; state unchanged; Register-Stop sent', 'register_not_rp; state unchanged'],
      rp_mismatch: ['rp_mismatch; state unchanged', 'rp_mismatch; state changed'],
      too_many_prunes: ['too_many_prunes; state changed', 'too_many_prunes, discarded; state unchanged'],
      deprecated_option: ['deprecated_option; state changed', 'deprecated_option; state unchanged'],
      register_checksum_whole: ['register_checksum_whole; state unchanged; Register-Stop sent',
                                'register_checksum_whole, discarded; state unchanged']
    }.each do |name, (good, bad)|
      assert_true FaultMatrix.agrees?(e[name], good), "#{name}: #{good}"
      assert_false FaultMatrix.agrees?(e[name], bad), "#{name}: #{bad}"
    end
    assert_false FaultMatrix.agrees?(e[:bad_version], 'bad_checksum, discarded; state unchanged'), 'another finding'
    assert_nil FaultMatrix.agrees?(e[:bad_length], 'no finding; state changed'), 'record'
    assert_nil FaultMatrix.agrees?(e[:bad_checksum], nil)
  end

  # ---- FRR's column (pim-sm.md step 10)

  def test_frrs_column_is_measured
    PIM::Fault.catalog.each do |e|
      cell = rows[e[:name].to_s][5]
      assert_match(/\A(\*\*)?(nothing counted|counted [a-zA-Z ]+(, [a-zA-Z ]+)*); state (un)?changed/, cell, e[:name].to_s)
      bold = FaultMatrix.frr_agrees?(e, cell.delete('*')) == false
      assert_equal bold, cell.start_with?('**'), "#{e[:name]}: #{cell}"
    end
  end

  def test_the_frr_column_names_what_ran
    run = FaultMatrix.load['frr']
    assert_match(/\A\d{4}-\d\d-\d\d\z/, run['date'])
    assert_match(/FRRouting 10\.\d+\.\d+.*; pim4r \d+\.\d+\.\d+, Ruby /, run['versions'])
    assert_match(%r{^- FRR pimd: `test/matrix/fault_matrix_frr_test.rb`, #{run['date']}}, section)
  end

  def test_the_beside_section_names_each_entry_frr_drops_whole
    data = FaultMatrix.load
    beside = data.dig('frr', 'beside')
    assert_equal %w[too_many_prunes mixed_families], beside.keys
    rendered = FaultMatrix.render(data)
    beside.each do |name, got|
      assert_equal %w[after before], got.keys.sort, name
      assert_match(/^- `#{name}`: after it, (kept|\*\*lost\*\*); before it, (kept|\*\*lost\*\*)\.$/, rendered)
    end
  end

  def test_the_summary_shows_only_what_the_run_measured
    data = FaultMatrix.load
    assert_match(/^\| `bad_checksum` \| /, FaultMatrix.frr_summary(data, column: 'success'))
    failed = FaultMatrix.frr_summary(data, column: 'failure')
    assert_match(/Not measured in this run: its step ended in failure\./, failed)
    refute_match(/`bad_checksum`/, failed)
    assert_match(/its step saved nothing/, FaultMatrix.frr_summary(data.except('frr'), column: 'success'))
  end

  # FRR's outcome is judged by the catalog's action, nothing counted for
  # discarded; one allowed that is not pim4rd's is named so.
  def test_frr_outcome_reads_each_action
    e = ->(name) { PIM::Fault.entry(name) }
    out = lambda do |name, counted, changed, stop = false, pim4rd: nil|
      FaultMatrix.frr_outcome(e[name], pim4rd, counted: counted, changed: changed, register_stop: stop)
    end
    expected = FaultMatrix::NOT_EXPECTED
    unlike = FaultMatrix::UNLIKE
    assert_equal 'nothing counted; state unchanged', out.(:bad_checksum, [], false)
    assert_equal "counted joinRx; state unchanged; #{expected}", out.(:bad_checksum, ['joinRx'], false)
    assert_equal "counted registerRx; state unchanged; #{expected}", out.(:register_not_rp, ['registerRx'], false)
    assert_equal 'counted registerRx, registerStopTx; state unchanged; Register-Stop sent',
                 out.(:register_not_rp, %w[registerRx registerStopTx], false, true)
    assert_equal "counted registerRx, registerStopTx; state unchanged; Register-Stop sent; #{expected}",
                 out.(:register_not_for_me, %w[registerRx registerStopTx], false, true)
    assert_equal "counted joinRx; state changed; #{expected}", out.(:rp_mismatch, ['joinRx'], true)
    assert_equal "nothing counted; state unchanged; #{expected}", out.(:too_many_prunes, [], false)
    assert_equal "counted helloRx; state unchanged; #{expected}", out.(:deprecated_option, ['helloRx'], false)
    # Discarded, where the RFC allows it too (the catalog's escalate).
    assert_equal 'nothing counted; state unchanged', out.(:register_checksum_whole, [], false)
    # Allowed, and not what pim4rd did.
    assert_equal "counted registerRx, registerStopTx; state changed; Register-Stop sent; #{unlike}",
                 out.(:ssm_register, %w[registerRx registerStopTx], true, true,
                      pim4rd: 'ssm_register; state unchanged; Register-Stop sent')
    assert_equal "counted helloRx; state unchanged; #{unlike}",
                 out.(:option_overrun, ['helloRx'], false, pim4rd: 'bad_length; state changed')

    assert_true FaultMatrix.frr_agrees?(e[:bad_checksum], 'nothing counted; state unchanged')
    assert_false FaultMatrix.frr_agrees?(e[:bad_checksum], "counted joinRx; state unchanged; #{expected}")
    assert_true FaultMatrix.frr_agrees?(e[:ssm_register], "counted registerRx; state changed; Register-Stop sent; #{unlike}")
    assert_nil FaultMatrix.frr_agrees?(e[:bad_length], "counted helloRx; state unchanged; #{unlike}"), 'record'
    assert_nil FaultMatrix.frr_agrees?(e[:bad_checksum], nil)
  end

  # ---- IGMP's section (igmp.md step 4c)

  def test_every_igmp_entry_has_a_row
    assert_equal IGMP::Fault.names.map(&:to_s), rows(igmp: true).keys
  end

  def test_each_igmp_row_says_what_the_rfc_expects_as_the_catalog_does
    IGMP::Fault.catalog.each do |e|
      assert_equal "#{FaultMatrix::Igmp.expects(e)} (#{e[:rfc].sub('RFC ', '')})", rows(igmp: true)[e[:name].to_s][3],
                   e[:name].to_s
    end
  end

  # Each router entry measured and doing what the RFC expects; a host's
  # entry is not pim4rd's.
  def test_igmp_pim4rds_column_is_measured_and_does_what_the_rfc_expects
    assert_equal ['pim4rd', 'FRR pimd'], section(igmp: true)[/^\| Case .*$/].split('|').map(&:strip)[4..]
    IGMP::Fault.catalog.each do |e|
      cell = rows(igmp: true)[e[:name].to_s][4]
      if FaultMatrix::Igmp.host?(e)
        assert_equal "a host's", cell, e[:name].to_s
      else
        refute_equal 'not measured', cell, e[:name].to_s
        refute_equal false, FaultMatrix::Igmp.agrees?(e, cell), "#{e[:name]}: #{cell}"
      end
    end
  end

  def test_the_igmp_column_names_what_ran
    run = FaultMatrix.load.dig('igmp', 'pim4rd')
    assert_match(/\A\d{4}-\d\d-\d\d\z/, run['date'])
    assert_match(/\Apim4r \d+\.\d+\.\d+, Ruby /, run['versions'])
    assert_match(%r{^- pim4rd: `test/matrix/igmp_fault_matrix_test.rb`, #{run['date']}}, section(igmp: true))
  end

  # What Igmp.agrees? reads in a cell, each action on a cell that meets
  # it and on one that does not.
  def test_igmp_agrees_reads_each_action
    e = ->(name) { IGMP::Fault.entry(name) }
    {
      bad_checksum: ['bad_checksum, dropped; state unchanged', 'bad_checksum; state changed'],
      unknown_type: ['unknown_type, dropped; state unchanged', 'unknown_type; state unchanged'],
      ssm_exclude: ['ssm_exclude; state unchanged', 'ssm_exclude, dropped; state unchanged'],
      aux_data: ['aux_data; state changed', 'aux_data; state unchanged'],
      zero_source: ['zero_source; state changed', 'zero_source, dropped; state unchanged'],
      old_querier: ['old_querier; state changed; querier 10.1.0.9 v3 rv 3 qi 60; warned',
                    'old_querier; state changed; querier 10.1.0.9 v3 rv 3 qi 60'],
      qqi_zero: ['qqi_zero; state changed; querier 10.1.0.9 v3 rv 2 qi 125',
                 'qqi_zero; state changed; querier 10.1.0.9 v3 rv 2 qi 0']
    }.each do |name, (good, bad)|
      assert_true FaultMatrix::Igmp.agrees?(e[name], good), "#{name}: #{good}"
      assert_false FaultMatrix::Igmp.agrees?(e[name], bad), "#{name}: #{bad}"
    end
    assert_false FaultMatrix::Igmp.agrees?(e[:truncated], 'bad_checksum, dropped; state unchanged'), 'another finding'
    assert_false FaultMatrix::Igmp.agrees?(e[:aux_data], 'aux_data; state changed; not the state expected'),
                 'the state the test expects not left'
    assert_equal 'aux_data; state changed; not the state expected',
                 FaultMatrix::Igmp.outcome(findings: ['aux_data'], dropped: false, changed: true, as_expected: false)
    assert_nil FaultMatrix::Igmp.agrees?(e[:query_source_count], 'bad_length; state changed'), 'record'
    assert_false FaultMatrix::Igmp.agrees?(e[:query_source_count], 'bad_length; state changed; not the state expected'),
                 'record, and the state the test expects not left'
    assert_nil FaultMatrix::Igmp.agrees?(e[:general_query_not_all_systems], "a host's"), "a host's"
    assert_nil FaultMatrix::Igmp.agrees?(e[:bad_checksum], nil)
  end

  # ---- FRR's column of IGMP's section (igmp.md step 7)

  # Each router entry measured; a host's entry not FRR's. FRR's column
  # records: a cell may differ from the RFC, in bold.
  def test_igmp_frrs_column_is_measured
    IGMP::Fault.catalog.each do |e|
      cell = rows(igmp: true)[e[:name].to_s][5]
      if FaultMatrix::Igmp.host?(e)
        assert_equal "a host's", cell, e[:name].to_s
      else
        assert_match(/\A(\*\*)?(nothing counted|counted [a-zA-Z0-9]+(, [a-zA-Z0-9]+)*); state (un)?changed/, cell,
                     e[:name].to_s)
        bold = FaultMatrix::Igmp.frr_agrees?(e, cell.delete('*')) == false
        assert_equal bold, cell.start_with?('**'), "#{e[:name]}: #{cell}"
      end
    end
  end

  def test_the_igmp_frr_column_names_what_ran
    run = FaultMatrix.load.dig('igmp', 'frr')
    assert_match(/\A\d{4}-\d\d-\d\d\z/, run['date'])
    assert_match(/FRRouting 10\.\d+\.\d+.*; pim4r \d+\.\d+\.\d+, Ruby /, run['versions'])
    assert_match(%r{^- FRR pimd: `test/matrix/igmp_fault_matrix_frr_test.rb`, #{run['date']}}, section(igmp: true))
    run['states'].each_key { assert_match(/^- `#{_1}`: FRR /, section(igmp: true), _1) }
    run['logged'].each_key { assert_match(/^- `#{_1}`: "/, section(igmp: true), _1) }
  end

  # What Igmp.frr_agrees? reads in FRR's cells, which name no finding:
  # the state, and a warning where the RFC asks one.
  def test_igmp_frr_agrees_reads_its_cells
    e = ->(name) { IGMP::Fault.entry(name) }
    assert_true FaultMatrix::Igmp.frr_agrees?(e[:bad_checksum], 'nothing counted; state unchanged')
    assert_false FaultMatrix::Igmp.frr_agrees?(e[:bad_checksum], 'counted reportV3; state changed; not the state expected')
    assert_true FaultMatrix::Igmp.frr_agrees?(e[:old_querier],
                                              'counted queryV2; state changed; querier 10.1.0.9 v3 rv 3 qi 60; warned')
    assert_false FaultMatrix::Igmp.frr_agrees?(e[:old_querier],
                                               'counted queryV2; state changed; querier 10.1.0.9 v3 rv 3 qi 60')
    assert_false FaultMatrix::Igmp.frr_agrees?(e[:old_querier], 'counted queryV2; state unchanged; warned; not the state expected')
    assert_nil FaultMatrix::Igmp.frr_agrees?(e[:query_source_count], "counted queryV3; state changed; not pim4rd's state"),
               'record'
    assert_nil FaultMatrix::Igmp.frr_agrees?(e[:general_query_not_all_systems], "a host's")
    assert_equal "counted reportV3; state unchanged; not pim4rd's state",
                 FaultMatrix::Igmp.frr_outcome(counted: ['reportV3'], changed: false, like_pim4rd: false)
    assert_equal 'nothing counted; state unchanged; not the state expected',
                 FaultMatrix::Igmp.frr_outcome(counted: [], changed: false, as_expected: false, like_pim4rd: false)
    assert_equal '**nothing counted; state unchanged; not the state expected**',
                 FaultMatrix::Igmp.cell(e[:off_subnet_source], 'nothing counted; state unchanged; not the state expected', :frr)
  end

  # Each behaviour a row, measured against FRR, saying what the script
  # expects as IGMP::Behaviour does.
  def test_igmp_frr_behaviours_have_a_row_each
    part = section(igmp: true).split(/^### FRR's pimd against the behaviours$/, 2)[1]
    assert part, 'the behaviours section'
    got = part.lines.grep(/\A\| `/).to_h { |l| [l[/\A\| `([^`]+)`/, 1], l.split('|').map(&:strip)] }
    assert_equal IGMP::Behaviour.names.map(&:to_s), got.keys
    IGMP::Behaviour::SCRIPTS.each do |name, (_, it, expect, sections)|
      assert_equal [it, "#{expect} (#{sections})"], got[name.to_s][2, 2], name.to_s
      refute_equal 'not measured', got[name.to_s][4], name.to_s
    end
    run = FaultMatrix.load.dig('igmp', 'frr_behaviours')
    assert_match(/FRRouting 10\.\d+\.\d+.*; pim4r \d+\.\d+\.\d+, Ruby /, run['versions'])
    assert_match(%r{^`test/matrix/igmp_behaviour_frr_test.rb`, #{run['date']}}, part)
  end

  # The FRR job's summary shows a section only from a step that
  # succeeded and saved it, never the one checked in before.
  def test_the_frr_summary_shows_only_what_its_run_measured
    data = FaultMatrix.load
    whole = FaultMatrix::Igmp.frr_summary(data, column: 'success', behaviours: 'success')
    assert_match(%r{^`test/matrix/igmp_fault_matrix_frr_test.rb`, }, whole)
    assert_match(%r{^`test/matrix/igmp_behaviour_frr_test.rb`, }, whole)
    assert_match(/^\| `bad_checksum` \| nothing counted; state unchanged \|$/, whole)

    failed = FaultMatrix::Igmp.frr_summary(data, column: 'failure', behaviours: 'skipped')
    refute_match(/igmp_fault_matrix_frr_test|igmp_behaviour_frr_test|bad_checksum|silent_leave/, failed)
    assert_equal 2, failed.scan(/^Not measured in this run: its step ended in (failure|skipped)\.$/).size

    data['igmp'] = data['igmp'].except('frr', 'frr_behaviours')
    unsaved = FaultMatrix::Igmp.frr_summary(data, column: 'success', behaviours: 'success')
    assert_equal 2, unsaved.scan(/^Not measured in this run: its step saved nothing\.$/).size
  end

  def test_a_cell_that_differs_is_bold
    assert_equal '**bad_checksum; state changed**', FaultMatrix.cell(PIM::Fault.entry(:bad_checksum), 'bad_checksum; state changed')
    assert_equal 'not measured', FaultMatrix.cell(PIM::Fault.entry(:bad_checksum), nil)
  end
end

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

  def rows(igmp: false)
    section(igmp: igmp).lines.grep(/\A\| `/).to_h { |l| [l[/\A\| `([^`]+)`/, 1], l.split('|').map(&:strip)] }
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

  def test_a_cell_that_differs_is_bold
    assert_equal '**bad_checksum; state changed**', FaultMatrix.cell(PIM::Fault.entry(:bad_checksum), 'bad_checksum; state changed')
    assert_equal 'not measured', FaultMatrix.cell(PIM::Fault.entry(:bad_checksum), nil)
  end
end

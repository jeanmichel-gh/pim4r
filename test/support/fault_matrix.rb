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

require 'json'
require 'pim4r'
require 'igmp'

# docs/fault-matrix.md: what each receiver does with each entry of
# PIM::Fault's catalog, against what the RFC expects. As ldp4r's and
# bfd4r's.
#
# Each column is measured by its own test and kept in
# docs/fault-matrix.json; the document is rendered from that file, so a
# column can be run again without the other:
#
#   test/matrix/fault_matrix_test.rb   pim4rd's column, required (step 7b)
#   FRR's pimd                         its column, step 10, not built
#
# IGMP's catalog, IGMP::Fault, has a section of its own (FaultMatrix::Igmp),
# kept under "igmp" in the same file:
#
#   test/matrix/igmp_fault_matrix_test.rb   pim4rd's column (igmp.md step 4c)
#   FRR's pimd                              its column, igmp.md step 7, not built
module FaultMatrix
  module_function

  ROOT = File.expand_path('../..', __dir__)
  DATA = File.join(ROOT, 'docs/fault-matrix.json')
  DOC = File.join(ROOT, 'docs/fault-matrix.md')

  RECEIVERS = { pim4rd: 'pim4rd', frr: 'FRR pimd' }.freeze

  # The RFC's action, as Validation::RULES names it, in words.
  WORDS = {
    discard: 'discard', discard_silently: 'discard, no Register-Stop', register_stop: 'a Register-Stop',
    ignore_entry: 'ignore the entry', keep_first: 'use what is there', ignore: 'ignore it, use the message',
    accept: 'accept'
  }.freeze

  def expects(e) = WORDS.fetch(e[:action], 'record')

  # What a receiver did, as measured: the findings it reported, and
  # whether it discarded the message; whether its state changed; whether
  # it sent a Register-Stop.
  def outcome(findings:, discarded:, changed:, register_stop:)
    parts = [findings.empty? ? 'no finding' : "#{findings.uniq.join(', ')}#{discarded ? ', discarded' : ''}"]
    parts << (changed ? 'state changed' : 'state unchanged')
    parts << 'Register-Stop sent' if register_stop
    parts.join('; ')
  end

  # Does +out+ do what the RFC expects of entry +e+? nil when the RFC
  # says nothing, or the cell was not measured.
  def agrees?(e, out)
    return nil if out.nil? || out.start_with?('not run', 'not measured') || !WORDS.key?(e[:action])

    found = out.match?(/\A([a-z_]+, )*#{e[:finding]}(, [a-z_]+)*(, discarded)?;/)
    discarded = out.include?(', discarded;')
    changed = out.include?('state changed')
    stop = out.include?('Register-Stop sent')
    # Silently: Tree logs no finding either (7761 4.4.2).
    return !changed && !stop && !out.start_with?(e[:finding].to_s) if e[:action] == :discard_silently

    found && case e[:action]
             when :discard then discarded && !changed && !stop
             when :register_stop then stop
             when :ignore_entry then !discarded && !changed
             when :keep_first then !discarded
             when :ignore, :accept then !discarded && (changed || stop)
             end
  end

  def cell(e, out)
    return 'not measured' if out.nil?

    agrees?(e, out) == false ? "**#{out}**" : out
  end

  def load(path = DATA)
    File.exist?(path) ? JSON.parse(File.read(path)) : {}
  end

  # One column's run written into +path+, and the document rendered
  # again from the whole file. protocol: :pim, or :igmp under "igmp".
  def save(key, run, path: DATA, doc: DOC, protocol: :pim)
    data = load(path)
    if protocol == :igmp
      data['igmp'] = (data['igmp'] || {}).merge(key.to_s => run)
    else
      data = data.merge(key.to_s => run)
    end
    File.write(path, "#{JSON.pretty_generate(data)}\n")
    File.write(doc, render(data))
  end

  def run_line(run, test)
    "`#{test}`, #{run['date']}, Linux #{run['kernel']}, #{run['versions']}"
  end

  def render(data)
    catalog = PIM::Fault.catalog
    cells = RECEIVERS.keys.to_h { [_1, data.dig(_1.to_s, 'cells') || {}] }
    lines = []
    lines << '# The fault matrix'
    lines << ''
    lines << "What each receiver does with each crafted message of `PIM::Fault`'s"
    lines << 'catalog (`docs/fault.md`), against what the RFC expects. It is step 7b'
    lines << "of routescope's `docs/design/pim-sm.md`. FRR's column is step 10, last,"
    lines << "and may be deferred. As ldp4r's and bfd4r's `docs/fault-matrix.md`."
    lines << ''
    lines << "**Generated** from `docs/fault-matrix.json`, which each column's test"
    lines << 'writes. Do not edit either by hand; run a column again, as root:'
    lines << ''
    lines << '```sh'
    lines << 'sudo env "PATH=$PATH" PIM4R_MATRIX_DOC=1 bundle exec ruby -I. test/matrix/fault_matrix_test.rb'
    lines << '```'
    lines << ''
    lines << "- pim4rd: #{data['pim4rd'] ? run_line(data['pim4rd'], 'test/matrix/fault_matrix_test.rb') : 'not run'}."
    lines << "- FRR pimd: #{data['frr'] ? run_line(data['frr'], 'step 10') : 'not run; step 10'}."
    lines << ''
    lines << 'pim4r-sim (`docs/sim.md`) and the receiver run in two network'
    lines << 'namespaces joined by a veth pair. The receiver is 10.1.0.1 and the'
    lines << 'sim 10.1.0.9. For each entry the receiver starts afresh, from a file'
    lines << 'that makes it what the entry names (`docs/fault.md`): RP(G) for'
    lines << 'every group, with 232/8 as its SSM range, unless the entry says'
    lines << "otherwise. 10.99.0.8 is on the receiver's loopback, but not in its"
    lines << "file, so the kernel delivers what goes there. Then:"
    lines << ''
    lines << '- The sim starts a neighbor. For a Hello, and for `not_a_neighbor`, it'
    lines << '  sends no Hello of its own, so the receiver has no Hello state from'
    lines << '  it: a Hello it accepts makes the sim its neighbor.'
    lines << '- The sim sends the entry, as `POST /api/fault`, to where it goes.'
    lines << '- For `crp_no_prefix`, the receiver is also a candidate BSR, elected'
    lines << '  before the entry goes.'
    lines << ''
    lines << 'A cell says which findings the receiver reported (its `finding`'
    lines << 'events), and whether it discarded the message. Then whether its state'
    lines << 'changed: its neighbors, its routes (`show.mroutes`, without timers),'
    lines << 'its RP mappings and, as a BSR, its C-RP set, read before the entry'
    lines << 'and 1.5 s after. Then whether the sim received a Register-Stop.'
    lines << '`register_not_for_me` is dropped "silently" (7761 4.4.2): no finding,'
    lines << 'no Register-Stop.'
    lines << ''
    lines << 'A second test holds the measure: each kind of message, sent valid,'
    lines << 'changes what a cell reads. A Hello makes a neighbor, a Join(*,G) makes'
    lines << '(*,G) state, a Register gets a Register-Stop, also when sent to'
    lines << "10.99.0.8 once that address is in the receiver's file, and a C-RP-Adv"
    lines << "joins a BSR's C-RP set."
    lines << ''
    lines << 'A cell in bold differs from what the RFC expects. "record" means the'
    lines << 'RFC does not say what a receiver does: the matrix records it.'
    lines << ''
    lines << "| Case | What | RFC expects | #{RECEIVERS.values.join(' | ')} |"
    lines << "| --- | --- | --- |#{' --- |' * RECEIVERS.size}"
    catalog.each do |e|
      row = RECEIVERS.keys.map { |k| cell(e, cells[k][e[:name].to_s]) }
      lines << "| `#{e[:name]}` | #{e[:description]} | #{expects(e)} (#{e[:rfc].sub('RFC ', '')}) | #{row.join(' | ')} |"
    end
    lines << ''
    differ = catalog.flat_map do |e|
      RECEIVERS.filter_map { |k, label| "#{label} on `#{e[:name]}`" if agrees?(e, cells[k][e[:name].to_s]) == false }
    end
    lines << if differ.empty?
               'Every receiver run does what the RFC expects in every case it was given.'
             else
               "Differs from the RFC: #{differ.join(', ')}."
             end
    lines << ''
    lines.concat(Igmp.render(data['igmp'] || {}))
    "#{lines.join("\n")}\n"
  end

  # IGMP's section: what pim4rd, as a router, does with each entry of
  # IGMP::Fault's catalog (routescope docs/design/igmp.md, step 4c).
  module Igmp
    module_function

    TEST = 'test/matrix/igmp_fault_matrix_test.rb'

    # The RFC's action, as IGMP::Validation::RULES names it, in words.
    WORDS = {
      discard: 'discard', ignore: 'ignore the message', ignore_record: 'ignore the record',
      ignore_data: 'ignore the extra octets, use the rest', accept: 'accept',
      warn: 'a warning, its version kept', default: "the default for the field's 0"
    }.freeze

    def expects(e) = WORDS.fetch(e[:action], 'record')

    def host?(e) = e[:context].fetch(:role, :router) == :host

    # What pim4rd did, as measured: the findings it counted, and whether
    # it dropped the message; whether its groups or querier changed, and
    # the querier it then names; whether it warned of a version.
    # as_expected: whether pim4rd's groups and querier are what the test
    # expects of the entry, which the cell names when they are not.
    def outcome(findings:, dropped:, changed:, querier: nil, warned: false, as_expected: true)
      parts = [findings.empty? ? 'no finding' : "#{findings.uniq.join(', ')}#{dropped ? ', dropped' : ''}"]
      parts << (changed ? 'state changed' : 'state unchanged')
      parts << "querier #{querier}" if querier
      parts << 'warned' if warned
      parts << NOT_EXPECTED unless as_expected
      parts.join('; ')
    end

    NOT_EXPECTED = 'not the state expected'

    # Does +out+ do what the RFC expects of entry +e+? nil when the RFC
    # says nothing, the entry is a host's, or the cell was not measured.
    # An entry whose state the test expects and did not get differs,
    # whatever the RFC says of its action: :record ones included.
    def agrees?(e, out)
      return nil if out.nil? || out.start_with?('not run', 'not measured', "a host's")
      return false if out.include?(NOT_EXPECTED)
      return nil unless WORDS.key?(e[:action])

      found = out.match?(/\A([a-z_]+, )*#{e[:finding]}(, [a-z_]+)*(, dropped)?;/)
      dropped = out.include?(', dropped;')
      changed = out.include?('state changed')
      found && case e[:action]
               when :discard, :ignore then dropped && !changed
               when :ignore_record then !dropped
               when :ignore_data, :accept then !dropped && changed
               when :warn then !dropped && out.include?('; warned')
               when :default then !dropped && out.match?(/; querier \S+ v\d rv [1-9]\d* qi [1-9]/)
               end
    end

    def cell(e, out)
      return "a host's" if host?(e)
      return 'not measured' if out.nil?

      agrees?(e, out) == false ? "**#{out}**" : out
    end

    def render(data)
      cells = RECEIVERS.keys.to_h { [_1, data.dig(_1.to_s, 'cells') || {}] }
      run = data['pim4rd']
      lines = []
      lines << '## IGMP'
      lines << ''
      lines << "What pim4rd, as an IGMP router, does with each crafted message of"
      lines << "`IGMP::Fault`'s catalog (`docs/igmp.md`, \"The fault catalog\"),"
      lines << "against what the RFCs expect. It is step 4c of routescope's"
      lines << "`docs/design/igmp.md`. FRR's column is its step 7, last, and may be"
      lines << 'deferred. Run it again, as root:'
      lines << ''
      lines << '```sh'
      lines << "sudo env \"PATH=$PATH\" PIM4R_MATRIX_DOC=1 bundle exec ruby -I. #{TEST}"
      lines << '```'
      lines << ''
      lines << "- pim4rd: #{run ? FaultMatrix.run_line(run, TEST) : 'not run'}."
      lines << "- FRR pimd: #{data['frr'] ? FaultMatrix.run_line(data['frr'], 'step 7') : 'not run; step 7'}."
      lines << ''
      lines << 'pim4r-sim (`docs/sim.md`) and pim4rd run in two network namespaces'
      lines << 'joined by a veth pair. pim4rd is 10.1.0.20, with IGMP on that'
      lines << 'interface at the version the entry names, v3 unless it says, a'
      lines << 'robustness of 3, a Query Interval of 60 s, so a field taken from the'
      lines << 'default shows, and a Last Member Query Interval of 5 s, so a lowered'
      lines << 'timer is still there when it is read. The sim is 10.1.0.9, lower, so'
      lines << 'its General Query elects it querier. For each entry pim4rd starts'
      lines << 'afresh. Then:'
      lines << ''
      lines << '- For `query_source_count`, the sim first sends a v3 Report, ALLOW'
      lines << '  {10.9.9.9, 10.9.9.10} for 239.1.1.1, so the Query has sources to'
      lines << '  lower.'
      lines << '- The sim sends the entry from 10.1.0.9, as `POST /api/igmp/fault`,'
      lines << '  to where it goes: whole, its IP header as the catalog builds it.'
      lines << ''
      lines << 'A cell says which findings pim4rd counted (`show.igmp_stats`), and'
      lines << 'whether it dropped the message. Then whether its state changed: its'
      lines << 'groups (`show.igmp_groups`: each group, its mode and compatibility,'
      lines << 'its sources, and whether a timer was lowered to the Last Member'
      lines << 'Query Time) and its querier (`show.igmp_interfaces`: the querier,'
      lines << 'version, robustness and Query Interval), read before the entry and'
      lines << '1.5 s after. When the querier or its timers changed, the cell'
      lines << 'names them: a router takes the QRV of any v3 Query, and the QQI'
      lines << 'while it is not the querier (RFC 9776 4.1.6, 4.1.7).'
      lines << 'Then whether pim4rd warned of a Query of another version (its'
      lines << '`older_query` event, RFC 9776 7.3.1).'
      lines << ''
      lines << "The test also holds pim4rd's groups and querier after each entry to"
      lines << 'the state the RFCs lead to, its table `EXPECT`: the record an entry'
      lines << 'should ignore not installed, the default a 0 should bring, the'
      lines << 'source a Query should lower. A cell that differs says "not the state'
      lines << 'expected", and the test fails.'
      lines << ''
      lines << 'A second test holds the measure: a v3 Report makes a group, a v3'
      lines << 'General Query from the sim makes it querier with its QRV and QQI, a'
      lines << 'Group-and-Source-Specific Query lowers its source, and none of them'
      lines << 'is a finding, a drop or a warning.'
      lines << ''
      lines << "The two host entries are not a router's: pim4r-sim's hosts take"
      lines << 'them (`docs/sim.md`). A cell in bold differs from what the RFC'
      lines << 'expects. "record" means the RFC does not say what a receiver does:'
      lines << 'the matrix records it.'
      lines << ''
      lines << "| Case | What | RFC expects | #{RECEIVERS.values.join(' | ')} |"
      lines << "| --- | --- | --- |#{' --- |' * RECEIVERS.size}"
      IGMP::Fault.catalog.each do |e|
        row = RECEIVERS.keys.map { |k| cell(e, cells[k][e[:name].to_s]) }
        lines << "| `#{e[:name]}` | #{e[:description]} | #{expects(e)} (#{e[:rfc].sub('RFC ', '')}) | #{row.join(' | ')} |"
      end
      lines << ''
      differ = IGMP::Fault.catalog.flat_map do |e|
        RECEIVERS.filter_map { |k, label| "#{label} on `#{e[:name]}`" if agrees?(e, cells[k][e[:name].to_s]) == false }
      end
      lines << if differ.empty?
                 'Every receiver run does what the RFC expects in every case it was given.'
               else
                 "Differs from the RFC: #{differ.join(', ')}."
               end
      lines
    end
  end
end

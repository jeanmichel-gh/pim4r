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
  # again from the whole file.
  def save(key, run, path: DATA, doc: DOC)
    data = load(path).merge(key.to_s => run)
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
    "#{lines.join("\n")}\n"
  end
end

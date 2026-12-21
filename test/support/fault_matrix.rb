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
#   test/matrix/fault_matrix_frr_test.rb   FRR's pimd's (step 10)
#
# IGMP's catalog, IGMP::Fault, has a section of its own (FaultMatrix::Igmp),
# kept under "igmp" in the same file:
#
#   test/matrix/igmp_fault_matrix_test.rb       pim4rd's column (igmp.md step 4c)
#   test/matrix/igmp_fault_matrix_frr_test.rb   FRR's pimd's (igmp.md step 7)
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

  def cell(e, out, key = :pim4rd)
    return 'not measured' if out.nil?

    agree(key, e, out) == false ? "**#{out}**" : out
  end

  def agree(key, e, out) = key == :frr ? frr_agrees?(e, out) : agrees?(e, out)

  FRR_TEST = 'test/matrix/fault_matrix_frr_test.rb'
  NOT_EXPECTED = 'not the outcome expected'
  UNLIKE = "not pim4rd's outcome"

  # A cell's state change and Register-Stop.
  def effects(out) = [out.to_s.include?('state changed'), out.to_s.include?('Register-Stop sent')]

  # What FRR did, as measured. FRR's pimd reports no findings: counted
  # names the counters of `show ip pim interface traffic` that moved, one
  # per kind of message it read or sent, and nothing counted is a
  # message it dropped. Judged as agrees? judges pim4rd's, by the
  # catalog's action, with nothing counted for discarded; an entry the
  # RFC lets a receiver discard too (its escalate) may be. Another outcome
  # is "not the outcome expected"; one the RFC allows, or leaves to the
  # receiver, that is not pim4rd's is "not pim4rd's outcome".
  def frr_outcome(e, pim4rd, counted:, changed:, register_stop:)
    parts = [counted.empty? ? 'nothing counted' : "counted #{counted.join(', ')}"]
    parts << (changed ? 'state changed' : 'state unchanged')
    parts << 'Register-Stop sent' if register_stop
    expected = frr_expected(e, counted.empty?, changed, register_stop)
    if expected == false
      parts << NOT_EXPECTED
    elsif pim4rd && effects(pim4rd) != [changed, register_stop]
      parts << UNLIKE
    end
    parts.join('; ')
  end

  # Does what FRR did meet entry e's action? nil for "record".
  def frr_expected(e, discarded, changed, stop)
    return nil unless WORDS.key?(e[:action])
    return true if e[:escalate] == :discard && discarded && !changed && !stop

    case e[:action]
    when :discard then discarded && !changed && !stop
    when :discard_silently then !changed && !stop
    when :register_stop then stop
    when :ignore_entry then !discarded && !changed
    when :keep_first then !discarded
    when :ignore, :accept then !discarded && (changed || stop)
    end
  end

  # Does FRR's +out+ do what the RFC expects of entry +e+? nil when the
  # RFC says nothing, or the cell was not measured.
  def frr_agrees?(e, out)
    return nil if out.nil? || out.start_with?('not run', 'not measured') || !WORDS.key?(e[:action])

    !out.include?(NOT_EXPECTED)
  end

  # What FRR kept of a valid Join(*,G) beside an entry it drops whole.
  def frr_beside(run)
    beside = run['beside'] || {}
    return [] if beside.empty?

    lines = ['', "## A valid Join beside an entry FRR drops", '',
             "Each entry whose action keeps the rest of the message, sent with a valid",
             'Join(*,239.2.2.2) in the same Join/Prune, after the bad group and before',
             "it; whether FRR's pimd made the Join's state.", '']
    beside.each do |name, got|
      lines << "- `#{name}`: after it, #{got['after'] ? 'kept' : '**lost**'}; before it, #{got['before'] ? 'kept' : '**lost**'}."
    end
    lines
  end

  # FRR's column in a run's summary: what that run measured, or why not.
  def frr_summary(data, column:)
    run = data['frr'] if column == 'success'
    lines = ["## FRR's column of PIM's fault matrix", '']
    if run
      lines << "#{run_line(run, FRR_TEST)}." << ''
      lines << '| Entry | FRR pimd |' << '| --- | --- |'
      PIM::Fault.catalog.each { |e| lines << "| `#{e[:name]}` | #{cell(e, run.dig('cells', e[:name].to_s), :frr)} |" }
      lines.concat(frr_beside(run))
    else
      lines << Igmp.unmeasured(column)
    end
    lines.join("\n") << "\n"
  end

  # What FRR's pimd logged at informational for each entry.
  def frr_logged(run, heading = "## What FRR logged of PIM's catalog")
    logged = run['logged'] || {}
    return [] if logged.empty?

    lines = ['', heading, '', "FRR's pimd, at informational, for each entry that it logged:", '']
    logged.each { |name, said| lines << "- `#{name}`: #{said.map { "\"#{_1}\"" }.join('; ')}." }
    lines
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
    lines << "- FRR pimd: #{data['frr'] ? run_line(data['frr'], FRR_TEST) : 'not run; step 10'}."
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
    lines << "FRR's column is measured the same way, with FRR's pimd as the"
    lines << 'receiver at 10.1.0.1 and its PIM on veth0 made again for each entry.'
    lines << 'FRR reports no findings, so its cell names the counters of'
    lines << '`show ip pim interface traffic` that moved (FRR counts a C-RP-Adv in'
    lines << '`bsmRx`), "nothing counted" where FRR dropped the message, its state from'
    lines << '`show ip pim neighbor`, `upstream`, `join`, `rp-info` and `bsr rp-info`,'
    lines << "and whether the sim received a Register-Stop. 10.99.0.8 is a local"
    lines << "route in FRR's namespace, not an address of an interface, so the"
    lines << "kernel delivers to it and FRR does not take it as its own, as"
    lines << "pim4rd's column has it. FRR's cell is judged as pim4rd's is, by the"
    lines << "catalog's action, with \"nothing counted\" for discarded; an outcome"
    lines << 'the RFC allows, or leaves to the receiver, that is not pim4rd\'s says'
    lines << "\"not pim4rd's outcome\". FRR's column records, and holds nothing."
    lines << ''
    lines << 'A cell in bold differs from what the RFC expects. "record" means the'
    lines << 'RFC does not say what a receiver does: the matrix records it.'
    lines << ''
    lines << "| Case | What | RFC expects | #{RECEIVERS.values.join(' | ')} |"
    lines << "| --- | --- | --- |#{' --- |' * RECEIVERS.size}"
    catalog.each do |e|
      row = RECEIVERS.keys.map { |k| cell(e, cells[k][e[:name].to_s], k) }
      lines << "| `#{e[:name]}` | #{e[:description]} | #{expects(e)} (#{e[:rfc].sub('RFC ', '')}) | #{row.join(' | ')} |"
    end
    lines << ''
    differ = catalog.flat_map do |e|
      RECEIVERS.filter_map { |k, label| "#{label} on `#{e[:name]}`" if agree(k, e, cells[k][e[:name].to_s]) == false }
    end
    lines << if differ.empty?
               'Every receiver run does what the RFC expects in every case it was given.'
             else
               "Differs from the RFC: #{differ.join(', ')}."
             end
    lines.concat(frr_beside(data['frr'])).concat(frr_logged(data['frr'])) if data['frr']
    lines << ''
    lines.concat(Igmp.render(data['igmp'] || {}))
    "#{lines.join("\n")}\n"
  end

  # IGMP's section: what pim4rd, as a router, does with each entry of
  # IGMP::Fault's catalog (routescope docs/design/igmp.md, step 4c).
  module Igmp
    module_function

    TEST = 'test/matrix/igmp_fault_matrix_test.rb'
    FRR_TEST = 'test/matrix/igmp_fault_matrix_frr_test.rb'
    FRR_BEHAVIOURS_TEST = 'test/matrix/igmp_behaviour_frr_test.rb'

    # The lab both columns run in: the router above the sim, so the
    # sim's General Query elects the sim.
    R = '10.1.0.20'
    ME = '10.1.0.9'
    G = IGMP::Fault::G
    S = IGMP::Fault::S
    S2 = '10.9.9.10'
    # What the entry does, read this long after it goes.
    SETTLE = 1.5
    # pim4rd's querier line as it starts: itself, v3, its own robustness 3
    # and Query Interval 60.
    Q = "#{R} v3 rv 3 qi 60".freeze

    # The state each router entry should leave pim4rd in, as the RFCs
    # read: [its querier line, its groups], each group [address, mode,
    # compatibility, group timer lowered?, [[source, timer lowered?]]].
    # The same as test/unit/igmp/fault_test.rb's STATE, for this lab's
    # pim4rd: above the sim, robustness 3, Query Interval 60.
    EXPECT = {
      bad_checksum: [Q, []],
      unknown_type: [Q, []],
      bad_query_length: [Q, []],
      truncated: [Q, []],
      # The source the Query names lowered to the Last Member Query Time,
      # the other left (RFC 9776 6.6.1); its QRV, 2, taken (4.1.6); its
      # QQI not, since pim4rd is querier (4.1.7).
      query_source_count: ["#{R} v3 rv 2 qi 60", [[G, 'include', 3, false, [[S, true], [S2, false]]]]],
      report_record_count: [Q, [[G, 'exclude', 3, false, []]]],
      additional_data: [Q, [[G, 'exclude', 2, false, []]]],
      # The record of type 9, for 239.1.1.1, left out; the TO_EX after it
      # taken.
      unknown_record_type: [Q, [['239.1.1.2', 'exclude', 3, false, []]]],
      aux_data: [Q, [[G, 'exclude', 3, false, []]]],
      no_router_alert: [Q, [[G, 'exclude', 3, false, []]]],
      v1_report_without_router_alert: [Q, [[G, 'exclude', 1, false, []]]],
      off_subnet_source: [Q, [[G, 'exclude', 3, false, []]]],
      zero_source: [Q, [[G, 'exclude', 3, false, []]]],
      # The SSM group's TO_EX ignored (RFC 4604 3.1), and its v2 Report.
      ssm_exclude: [Q, []],
      ssm_old_version: [Q, []],
      # The sim elected; the version kept (9776 7.3.1).
      old_querier: ["#{ME} v3 rv 3 qi 60", []],
      # A v2 router keeps its own timers (docs/igmp.md).
      newer_querier: ["#{ME} v2 rv 3 qi 60", []],
      # QRV 0: the configured robustness, 3 (4.1.6); the QQI, 125, taken.
      qrv_zero: ["#{ME} v3 rv 3 qi 125", []],
      # QQIC 0: the default Query Interval, 125, not the configured 60
      # (4.1.7); the QRV, 2, taken.
      qqi_zero: ["#{ME} v3 rv 2 qi 125", []]
    }.freeze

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
    UNLIKE = "not pim4rd's state"

    # What FRR did, as measured. FRR's pimd reports no findings and
    # counts no drops: counted names the counters of
    # `show ip igmp statistics` that moved, one per kind of message it
    # read (reportV3, queryV2, unsupported...). as_expected as pim4rd's;
    # like_pim4rd: whether FRR's state is pim4rd's, which a cell says
    # also when the RFC leaves the entry to the receiver.
    def frr_outcome(counted:, changed:, querier: nil, warned: false, as_expected: true, like_pim4rd: true)
      parts = [counted.empty? ? 'nothing counted' : "counted #{counted.join(', ')}"]
      parts << (changed ? 'state changed' : 'state unchanged')
      parts << "querier #{querier}" if querier
      parts << 'warned' if warned
      parts << NOT_EXPECTED unless as_expected
      parts << UNLIKE if as_expected && !like_pim4rd
      parts.join('; ')
    end

    # Does FRR's +out+ do what the RFC expects of entry +e+? FRR names
    # no finding, so its state says: the state the RFCs lead to, as
    # pim4rd's column holds it (EXPECT), and a warning where the RFC
    # asks for one. nil as agrees? answers nil.
    def frr_agrees?(e, out)
      return nil if out.nil? || out.start_with?('not run', 'not measured', "a host's")
      return false if out.include?(NOT_EXPECTED)
      return nil unless WORDS.key?(e[:action])

      e[:action] == :warn ? out.include?('; warned') : true
    end

    def agree(key, e, out) = key == :frr ? frr_agrees?(e, out) : agrees?(e, out)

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

    def cell(e, out, key = :pim4rd)
      return "a host's" if host?(e)
      return 'not measured' if out.nil?

      agree(key, e, out) == false ? "**#{out}**" : out
    end

    # Where FRR's state is not pim4rd's: the state FRR showed, as
    # EXPECT writes it.
    def frr_states(run)
      states = run['states'] || {}
      return [] if states.empty?

      lines = ['', '### Where FRR\'s state is not pim4rd\'s', '',
               'Each entry whose state in FRR is not the one pim4rd\'s column',
               'expects: FRR\'s querier line and groups, each group its address,',
               'mode, compatibility, whether its timer was lowered, and its',
               'sources with theirs; then what pim4rd\'s column expects.', '']
      states.each do |name, s|
        want = EXPECT.fetch(name.to_sym)
        lines << "- `#{name}`: FRR #{s['querier']}, #{s['groups'].inspect}; pim4rd #{want[0]}, #{want[1].inspect}."
      end
      lines
    end

    # FRR's pimd against IGMP::Behaviour's scripts, as ldp4r's
    # docs/fault-matrix.md has FRR's ldpd against LDP's.
    def frr_behaviours(run)
      lines = ['', "### FRR's pimd against the behaviours", '']
      return lines << "Not run; `#{FRR_BEHAVIOURS_TEST}`, as root." unless run

      lines << "#{FaultMatrix.run_line(run, FRR_BEHAVIOURS_TEST)}."
      lines << ''
      lines << "pim4r-sim runs each of `IGMP::Behaviour`'s scripts (`docs/igmp.md`,"
      lines << '"Behaviours") against FRR\'s pimd alone on a LAN, a /16 so a'
      lines << "crowd's hosts are on its subnet: FRR at 10.1.0.20, two hosts from"
      lines << "10.1.0.30, a router script at 10.1.0.2, a crowd's hosts from"
      lines << "10.1.1.0. FRR's timers are short, so a run takes minutes: a Query"
      lines << 'Interval of 10 s, a robustness of 2, a Max Response Time of 5 s,'
      lines << 'so RFC 9776 gives a Group Membership Interval of 30 s (8.4), an'
      lines << 'Older Host Present Interval of 25 s (8.13), and a Last Member Query'
      lines << 'Time of 2 s. Each interval FRR shows is checked against the RFC\'s,'
      lines << 'computed from the timers FRR shows beside it. Before each script'
      lines << "FRR's IGMP is made again and the sim's IGMP stopped. \"We expect\" is"
      lines << 'what the script expects of a router with the RFC\'s default timers;'
      lines << "the cell is what FRR did, with FRR's own timers beside it, read"
      lines << 'from `show ip igmp interface`. A cell in bold differs from what the'
      lines << 'RFC expects. The test records, and holds nothing.'
      lines << ''
      lines << '| Script | It | We expect | FRR pimd |'
      lines << '| --- | --- | --- | --- |'
      IGMP::Behaviour::SCRIPTS.each do |name, (_, it, expect, sections)|
        lines << "| `#{name}` | #{it} | #{expect} (#{sections}) | #{run.dig('rows', name.to_s) || 'not measured'} |"
      end
      lines
    end

    # What one run of .github/workflows/frr-behaviour.yml measured, for
    # its summary: each of FRR's two sections only when its step
    # succeeded and saved it, else "not measured in this run", so a
    # failed step never shows the results checked in before. column and
    # behaviours: the steps' outcomes, "success", "failure"...
    def frr_summary(data, column:, behaviours:)
      igmp = data['igmp'] || {}
      run = igmp['frr'] if column == 'success'
      lines = ["## FRR's column of IGMP's fault matrix", '']
      if run
        lines << "#{FaultMatrix.run_line(run, FRR_TEST)}." << ''
        lines << '| Entry | FRR pimd |' << '| --- | --- |'
        IGMP::Fault.catalog.reject { host?(_1) }.each do |e|
          lines << "| `#{e[:name]}` | #{cell(e, run.dig('cells', e[:name].to_s), :frr) || 'not measured'} |"
        end
      else
        lines << unmeasured(column)
      end
      lines << ''
      if behaviours == 'success' && igmp['frr_behaviours']
        lines.concat(frr_behaviours(igmp['frr_behaviours']).drop(1))
      else
        lines << "### FRR's pimd against the behaviours" << '' << unmeasured(behaviours)
      end
      lines.join("\n") << "\n"
    end

    def unmeasured(outcome)
      why = outcome == 'success' ? 'its step saved nothing' : "its step ended in #{outcome.to_s.empty? ? 'nothing' : outcome}"
      "Not measured in this run: #{why}."
    end

    # What FRR's pimd logged at informational for each entry: what it
    # said of the messages it threw away.
    def frr_logged(run)
      logged = run['logged'] || {}
      return [] if logged.empty?

      lines = ['', '### What FRR logged', '', "FRR's pimd, at informational, for each entry that it logged:", '']
      logged.each { |name, said| lines << "- `#{name}`: #{said.map { "\"#{_1}\"" }.join('; ')}." }
      lines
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
      lines << "- FRR pimd: #{data['frr'] ? FaultMatrix.run_line(data['frr'], FRR_TEST) : 'not run; step 7'}."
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
      lines << "FRR's column runs the same lab and the same messages, FRR's pimd"
      lines << 'at 10.1.0.20, with `ip igmp` at the version the entry names,'
      lines << '`robustness 3`, `query-interval 60`, and a Last Member Query'
      lines << 'Interval of 5 s, three Queries. For each entry its IGMP is turned'
      lines << 'off and on again, and the test waits until it is the querier with'
      lines << "no group and its counters are still. FRR's pimd names no finding"
      lines << 'and counts no drop: its cell says which counters of `show ip igmp'
      lines << "statistics` moved, one per kind of message it read, then whether"
      lines << 'its groups (`show ip igmp groups` and `sources`) or its querier'
      lines << '(`show ip igmp interface`) changed, read as pimd\'s are, and whether'
      lines << 'its log named a version. A cell whose state is not the one the RFCs'
      lines << 'lead to says "not the state expected", in bold; an entry the RFC'
      lines << 'leaves to the receiver says "not pim4rd\'s state" when FRR chose'
      lines << 'otherwise, as does one the RFC lets a receiver discard'
      lines << '(`no_router_alert` and `off_subnet_source`, RFC 9776 9.2), when FRR'
      lines << "discarded it. FRR's column records, and holds nothing (amendment"
      lines << "1's stage 4)."
      lines << ''
      lines << "The two host entries are not a router's: pim4r-sim's hosts take"
      lines << 'them (`docs/sim.md`). A cell in bold differs from what the RFC'
      lines << 'expects. "record" means the RFC does not say what a receiver does:'
      lines << 'the matrix records it.'
      lines << ''
      lines << "| Case | What | RFC expects | #{RECEIVERS.values.join(' | ')} |"
      lines << "| --- | --- | --- |#{' --- |' * RECEIVERS.size}"
      IGMP::Fault.catalog.each do |e|
        row = RECEIVERS.keys.map { |k| cell(e, cells[k][e[:name].to_s], k) }
        lines << "| `#{e[:name]}` | #{e[:description]} | #{expects(e)} (#{e[:rfc].sub('RFC ', '')}) | #{row.join(' | ')} |"
      end
      lines << ''
      differ = IGMP::Fault.catalog.flat_map do |e|
        RECEIVERS.filter_map { |k, label| "#{label} on `#{e[:name]}`" if agree(k, e, cells[k][e[:name].to_s]) == false }
      end
      lines << if differ.empty?
                 'Every receiver run does what the RFC expects in every case it was given.'
               else
                 "Differs from the RFC: #{differ.join(', ')}."
               end
      lines.concat(frr_states(data['frr']), frr_logged(data['frr'])) if data['frr']
      lines.concat(frr_behaviours(data['frr_behaviours']))
      lines
    end
  end
end

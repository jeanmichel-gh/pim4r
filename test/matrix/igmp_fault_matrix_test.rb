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
require 'json'
require 'open3'
require 'socket'
require_relative '../support/netns'
require_relative '../support/fault_matrix'
require_relative '../interop/pim4rds'

# pim4rd's column of docs/fault-matrix.md's IGMP section (routescope
# docs/design/igmp.md, step 4c): each router entry of IGMP::Fault's
# catalog, sent whole by exe/pim4r-sim to exe/pim4rd, each in a network
# namespace of its own. Root, no FRR.
#
#   p veth0 10.1.0.20 (pim4rd, IGMP) -- veth0 10.1.0.9 s (pim4r-sim)
#
#   sudo env "PATH=$PATH" bundle exec ruby -I. test/matrix/igmp_fault_matrix_test.rb
#
# pim4rd is held to the RFC: a cell that differs fails the test. A
# second test holds the measure itself: valid messages change what a
# cell reads, and are no finding, drop or warning. With
# PIM4R_MATRIX_DOC set, shutdown writes the column into
# docs/fault-matrix.json, under "igmp", and renders docs/fault-matrix.md
# again.
class IgmpFaultMatrix_Test < Test::Unit::TestCase
  include Pim4rds

  # pim4rd above the sim, so the sim's General Query elects the sim.
  R = '10.1.0.20'
  ME = '10.1.0.9'
  API = '127.0.0.1:18083'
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

  class << self
    attr_accessor :rows, :versions
  end

  def self.shutdown
    return unless ENV['PIM4R_MATRIX_DOC'] && rows && rows.all? { _1.key?(:pim4rd) }

    FaultMatrix.save(:pim4rd, { 'date' => Time.now.utc.strftime('%F'), 'kernel' => `uname -r`.strip,
                                'versions' => versions, 'cells' => rows.to_h { [_1[:name].to_s, _1[:pim4rd]] } },
                     protocol: :igmp)
  end

  def setup
    why = Netns.missing
    return unless why

    flunk(why) if ENV['PIM4R_REQUIRE_ROOT'] == '1'
    omit(why)
  end

  # Each step whatever the one before did: a sim already gone leaves
  # pim4rd, its logs and the namespaces to stop. The sim's log is in
  # pim4rd's directory, removed with it when the test passed.
  def teardown
    stop_sim
  ensure
    begin
      @client&.close
    rescue StandardError
      nil
    end
    begin
      stop_pim4rds
    ensure
      @net&.stop
    end
  end

  def stop_sim
    return unless @sim

    Process.kill('TERM', @sim)
    Process.wait(@sim)
  rescue Errno::ESRCH, Errno::ECHILD
    nil
  end

  def test_pim4rd
    start_lab
    self.class.versions = "pim4r #{PIM::VERSION}, Ruby #{RUBY_VERSION}"
    rows = IGMP::Fault.catalog.reject { FaultMatrix::Igmp.host?(_1) }.map { _1.except(:build) }
    assert_equal rows.map { _1[:name] }.sort, EXPECT.keys.sort, 'a state expected for each router entry'
    rows.each do |r|
      r[:pim4rd] = measure(r)
      puts "#{r[:name]}: #{r[:pim4rd]}"
    end
    self.class.rows = rows
    differ = rows.select { FaultMatrix::Igmp.agrees?(_1, _1[:pim4rd]) == false }.map { "#{_1[:name]}: #{_1[:pim4rd]}" }
    assert_empty differ, "pim4rd differs from the RFC:\n#{differ.join("\n")}"
  end

  # What makes a cell's reading mean something: valid messages change
  # the groups and the querier as a fault's would, a lowered source
  # shows, and none is a finding, a drop or a warning.
  def test_valid_messages_change_what_a_cell_reads
    start_lab
    fresh(3)
    cell = observe do
      send_message({ type: 'report', version: 3, records: [{ type: 'to_ex', group: G }] })
    end
    assert_equal 'no finding; state changed', cell, 'a v3 Report makes a group'

    fresh(3)
    cell = observe do
      send_message({ type: 'query', version: 3, max_resp: 10.0, qrv: 4, qqi: 90 })
    end
    assert_equal "no finding; state changed; querier #{ME} v3 rv 4 qi 90", cell, 'a v3 General Query elects the sim'

    fresh(3)
    send_message({ type: 'report', version: 3, records: [{ type: 'allow', group: G, sources: [S, S2] }] })
    sleep SETTLE
    before = state[:groups]
    # QRV 3, pim4rd's own: a router takes the QRV of any Query (RFC 9776
    # 4.1.6), so another would change its querier line too.
    cell = observe do
      send_message({ type: 'query', version: 3, max_resp: 5.0, qrv: 3, group: G, sources: [S] }, to: G)
    end
    assert_equal 'no finding; state changed', cell, 'a Group-and-Source-Specific Query lowers its source'
    assert_equal [[G, 'include', 3, false, [[S, true], [S2, false]]]], state[:groups], "from #{before}"
  end

  private

  # A Last Member Query Interval of 5 s: a lowered timer, 15 s, is still
  # there when the cell is read on a busy runner.
  def base(version)
    { interfaces: { veth0: { address: R, igmp: { version: version, robustness: 3, query_interval: 60,
                                                 last_member_query_interval: 5 } } },
      addresses: [R] }
  end

  # pim4rd started again from its file, IGMP at version.
  def fresh(version)
    stop_pim4rd(:p) if @pim4rds
    @client&.close
    @client = pim4rd(:p, base(version))
    wait_for(15, 'pim4rd the querier') { @client.call('show.igmp_interfaces').first['i_am_querier'] }
  end

  def start_lab
    @net = Netns.new('im')
    @net.link(:p, 'veth0', "#{R}/24", :s, 'veth0', "#{ME}/24")
    @pim4rd_dir ||= Dir.mktmpdir('pim4r-igmp-matrix')
    @sim_log = File.join(@pim4rd_dir, 'sim.log')
    @sim = Process.spawn('ip', 'netns', 'exec', @net.name(:s), RbConfig.ruby, '-I', Netns::ROOT,
                         "#{Netns::ROOT}/exe/pim4r-sim", '--api', API, '--debug', %i[out err] => @sim_log)
    wait_for(30, 'pim4r-sim') { sim('/api/status') rescue nil }
  end

  def diagnostics
    log = File.join(@pim4rd_dir.to_s, 'p.log')
    "pim4r-sim:\n#{File.read(@sim_log).lines.last(20).join}\npim4rd:\n#{File.exist?(log) ? File.read(log) : ''}"
  end

  def send_message(message, to: nil)
    body = { interface: 'veth0', from: ME, message: message }
    body[:to] = to if to
    sim('/api/igmp/send', body)
  end

  # ---- one entry

  def measure(e)
    fresh(e[:context].fetch(:version, 3))
    if e[:name] == :query_source_count
      send_message({ type: 'report', version: 3, records: [{ type: 'allow', group: G, sources: [S, S2] }] })
      sleep SETTLE
    end
    observe(EXPECT.fetch(e[:name])) { sim('/api/igmp/fault', case: e[:name].to_s, interface: 'veth0', from: ME) }
  end

  # What the block's message did to pim4rd, as a cell says it; with
  # expect, [querier, groups], whether it left that state.
  def observe(expect = nil)
    before = state
    counts = stats
    seq = @client.call('api.info')['event_seq']
    yield
    sleep SETTLE
    after = state
    now = stats
    found = now['findings'].select { |name, n| n > counts['findings'].fetch(name, 0) }.keys
    diff = before.keys.reject { before[_1] == after[_1] }
    puts "  changed #{diff.join(', ')}: #{before.slice(*diff)} -> #{after.slice(*diff)}" unless diff.empty?
    as_expected = expect.nil? || [after[:querier], after[:groups]] == expect
    puts "  not the state expected: #{after}, not #{expect}" unless as_expected
    FaultMatrix::Igmp.outcome(findings: found, dropped: now['dropped'] > counts['dropped'], changed: !diff.empty?,
                              querier: diff.include?(:querier) ? after[:querier] : nil, warned: warned?(seq),
                              as_expected: as_expected)
  end

  # pim4rd's IGMP state, without its timers but whether one was lowered
  # to the Last Member Query Time: its querier, and its groups.
  def state
    i = @client.call('show.igmp_interfaces').first
    lmqt = i['last_member_query_interval'] * i['last_member_query_count']
    short = ->(t) { !t.nil? && t <= lmqt }
    { querier: "#{i['querier']} v#{i['version']} rv #{i['robustness']} qi #{i['query_interval']}",
      groups: @client.call('show.igmp_groups').map do |g|
        [g['group'], g['mode'], g['compatibility'], short.call(g['group_timer']),
         g['sources'].map { [_1['address'], short.call(_1['expires_in'])] }]
      end }
  end

  def stats = @client.call('show.igmp_stats').first

  # Whether pim4rd warned of a Query of another version after seq: its
  # older_query event.
  def warned?(seq)
    found = false
    UNIXSocket.open(File.join(@pim4rd_dir, 'p.sock')) do |s|
      s.write("#{JSON.generate(id: 1, method: 'events.subscribe', params: { kinds: ['igmp'], since: seq })}\n")
      while s.wait_readable(0.5) && (line = s.gets)
        ev = JSON.parse(line)['event']
        found ||= ev && ev['kind'] == 'igmp' && ev.dig('data', 'event') == 'older_query'
      end
    end
    found ? true : false
  end

  def sim(path, body = nil)
    script = <<~RUBY
      u = URI("http://#{API}\#{ARGV[0]}")
      r = ARGV[1].empty? ? Net::HTTP.get_response(u) : Net::HTTP.post(u, ARGV[1], 'X-PIM4R' => 'routescope')
      print r.code, ' ', r.body
    RUBY
    out, err, st = Open3.capture3('ip', 'netns', 'exec', @net.name(:s), RbConfig.ruby, '-rnet/http', '-e', script, path,
                                  body ? JSON.generate(body) : '')
    raise "pim4r-sim #{path}: #{err}" unless st.success?

    code, answer = out.split(' ', 2)
    answer = JSON.parse(answer)
    raise "pim4r-sim #{path}: #{code} #{answer['error']}" unless code == '200'

    answer
  end
end

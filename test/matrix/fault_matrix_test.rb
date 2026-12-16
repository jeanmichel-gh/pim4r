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

# pim4rd's column of docs/fault-matrix.md (step 7b): each entry of
# PIM::Fault's catalog, sent by exe/pim4r-sim to exe/pim4rd, each in a
# network namespace of its own. Root, no FRR.
#
#   p veth0 10.1.0.1 (pim4rd) -- veth0 10.1.0.9 s (pim4r-sim)
#   10.99.0.8 on p's loopback, not in pim4rd's file
#
#   sudo env "PATH=$PATH" bundle exec ruby -I. test/matrix/fault_matrix_test.rb
#
# pim4rd is held to the RFC: a cell that differs fails the test. A
# second test holds the measure itself: each kind of message, sent
# valid, changes what a cell reads. With PIM4R_MATRIX_DOC set, shutdown writes the column into
# docs/fault-matrix.json and renders docs/fault-matrix.md again.
class FaultMatrix_Test < Test::Unit::TestCase
  include Pim4rds

  R = '10.1.0.1'
  ME = '10.1.0.9'
  API = '127.0.0.1:18078'
  # What the entry does, read this long after it goes.
  SETTLE = 1.5

  class << self
    attr_accessor :rows, :versions
  end

  def self.shutdown
    return unless ENV['PIM4R_MATRIX_DOC'] && rows && rows.all? { _1.key?(:pim4rd) }

    FaultMatrix.save(:pim4rd, { 'date' => Time.now.utc.strftime('%F'), 'kernel' => `uname -r`.strip,
                                'versions' => versions, 'cells' => rows.to_h { [_1[:name].to_s, _1[:pim4rd]] } })
  end

  def setup
    why = Netns.missing
    return unless why

    flunk(why) if ENV['PIM4R_REQUIRE_ROOT'] == '1'
    omit(why)
  end

  def teardown
    if @sim
      Process.kill('TERM', @sim)
      Process.wait(@sim)
    end
    stop_pim4rds
    @net&.stop
  end

  def test_pim4rd
    start_lab
    self.class.versions = "pim4r #{PIM::VERSION}, Ruby #{RUBY_VERSION}"
    rows = PIM::Fault.catalog.map { _1.except(:build) }
    rows.each do |r|
      r[:pim4rd] = measure(r)
      puts "#{r[:name]}: #{r[:pim4rd]}"
    end
    self.class.rows = rows
    differ = rows.select { FaultMatrix.agrees?(_1, _1[:pim4rd]) == false }.map { "#{_1[:name]}: #{_1[:pim4rd]}" }
    assert_empty differ, "pim4rd differs from the RFC:\n#{differ.join("\n")}"
  end

  # What makes a cell's "state unchanged" and "no Register-Stop" mean
  # something: the same kinds of message, valid, change them.
  def test_each_kind_of_message_valid_changes_what_a_cell_reads
    start_lab
    fresh(base, silent: true)
    hello = { type: 'hello', options: [{ type: 'holdtime', value: 105 }] }
    assert_change('a Hello makes a neighbor', :neighbors) { sim('/api/send', message: hello) }

    fresh(base)
    assert_change('a Join(*,G) makes (*,G) state', :mroutes) do
      sim('/api/join', group: PIM::Fault::G, upstream: R)
    end

    # With nobody joined, the RP stops a Register (7761 4.4.2).
    fresh(base)
    stops = -> { sim('/api/received')['register_stops'].size }
    n = stops.call
    sim('/api/register', source: PIM::Fault::S, group: PIM::Fault::G, rp: R)
    wait_for(5, 'a Register-Stop for a Register to the RP') { stops.call > n }

    # register_not_for_me's path: the kernel delivers a Register to
    # 10.99.0.8, and pim4rd stops it once the address is its own.
    fresh(base.merge(addresses: [R, PIM::Fault::OTHER]))
    n = stops.call
    sim('/api/register', source: PIM::Fault::S, group: PIM::Fault::G, rp: PIM::Fault::OTHER)
    wait_for(5, 'a Register-Stop for a Register to 10.99.0.8, its own') { stops.call > n }

    fresh(base.merge(candidate_bsr: { address: R }))
    wait_for(20, 'pim4rd the BSR') { @client.call('show.bsr')['state'] == 'elected' }
    adv = { type: 'candidate_rp_adv', rp: ME, holdtime: 150, groups: ['239.0.0.0/8'] }
    assert_change("a C-RP-Adv joins the BSR's C-RP set", :c_rp_set) { sim('/api/send', message: adv, to: R) }
  end

  private

  def assert_change(what, key)
    before = state
    yield
    sleep SETTLE
    assert_not_equal before[key], state[key], what
  end

  def base
    { interfaces: { veth0: { address: R, hello_period: 1, holdtime: 60 } }, addresses: [R],
      static_rps: [{ group: '224.0.0.0/4', rp: R }] }
  end

  # pim4rd started again from file, and the sim's neighbor; silent, the
  # sim sends no Hello of its own.
  def fresh(file, silent: false)
    sim('/api/stop', {})
    stop_pim4rd(:p) if @pim4rds
    @client&.close
    @client = pim4rd(:p, file)
    neighbor = { interface: 'veth0', address: ME, hello_period: 1, holdtime: 60,
                 static_rps: [{ group: '224.0.0.0/4', rp: R }] }
    neighbor.merge!(behaviour: 'silent', after: 0) if silent
    sim('/api/neighbor', neighbor)
    wait_for(15, 'the sim hears pim4rd') { sim('/api/status').dig('neighbor', 'neighbors').map { _1['address'] } == [R] }
    wait_for(15, 'pim4rd hears the sim') { neighbors(@client) == [ME] } unless silent
  end

  def start_lab
    @net = Netns.new('fm')
    @net.link(:p, 'veth0', "#{R}/24", :s, 'veth0', "#{ME}/24")
    @net.run(:p, "ip addr add #{PIM::Fault::OTHER}/32 dev lo")
    @net.run(:s, "ip route add #{PIM::Fault::OTHER}/32 via #{R}")
    @sim_log = File.join(Dir.mktmpdir('pim4r-matrix'), 'sim.log')
    @sim = Process.spawn('ip', 'netns', 'exec', @net.name(:s), RbConfig.ruby, '-I', Netns::ROOT,
                         "#{Netns::ROOT}/exe/pim4r-sim", '--api', API, '--debug', %i[out err] => @sim_log)
    wait_for(30, 'pim4r-sim') { sim('/api/status') rescue nil }
  end

  def diagnostics
    log = File.join(@pim4rd_dir.to_s, 'p.log')
    "pim4r-sim:\n#{File.read(@sim_log).lines.last(20).join}\npim4rd:\n#{File.exist?(log) ? File.read(log) : ''}"
  end

  # ---- one entry

  # A Hello, or a message from a router with no Hello state: the sim
  # sends no Hello of its own.
  def silent?(e) = e[:finding] == :not_a_neighbor || PIM::Fault.build(e[:name], peer: ME, receiver: R).is_a?(PIM::Hello)

  # pim4rd's file for entry e: RP(G) for every group, or the RP the
  # entry names, or none.
  def file(e)
    ctx = e[:context] || {}
    rp = ctx.key?(:rp) ? ctx[:rp] : R
    f = base.merge(static_rps: rp ? [{ group: '224.0.0.0/4', rp: rp }] : [])
    f[:candidate_bsr] = { address: R } if e[:name] == :crp_no_prefix
    f
  end

  def measure(e)
    fresh(file(e), silent: silent?(e))
    wait_for(20, 'pim4rd the BSR') { @client.call('show.bsr')['state'] == 'elected' } if e[:name] == :crp_no_prefix
    before = state
    seq = @client.call('api.info')['event_seq']
    stops = sim('/api/received')['register_stops'].size
    sim('/api/fault', case: e[:name].to_s, to: R)
    sleep SETTLE
    after = state
    found = findings(seq)
    diff = before.keys.reject { before[_1] == after[_1] }
    puts "  #{e[:name]} changed #{diff.join(', ')}: #{before.slice(*diff)} -> #{after.slice(*diff)}" unless diff.empty?
    FaultMatrix.outcome(findings: found.flat_map { _1[:names] }, discarded: found.any? { _1[:discarded] },
                        changed: !diff.empty?, register_stop: sim('/api/received')['register_stops'].size > stops)
  end

  # pim4rd's state, without its timers: its neighbors, its routes, its
  # RP mappings, and as a BSR its C-RP set.
  def state
    { neighbors: neighbors(@client),
      mroutes: @client.call('show.mroutes').map do |m|
        [m['kind'], m['source'], m['group'], m.dig('upstream', 'state'), (m['downstream'] || []).map { _1['state'] },
         m.dig('register', 'state'), (m['asserts'] || []).map { _1['state'] }]
      end,
      rp: @client.call('show.rp').map { _1.values_at('group', 'rp', 'origin') },
      c_rp_set: @client.call('show.bsr')['c_rp_set'].map { _1.except('expires_in') } }
  end

  # The finding events after seq, from pim4rd's stream: each its names
  # and whether it discarded the message. A message pim4rd could not
  # parse is "unparsed".
  def findings(seq)
    out = []
    UNIXSocket.open(File.join(@pim4rd_dir, 'p.sock')) do |s|
      s.write("#{JSON.generate(id: 1, method: 'events.subscribe', params: { kinds: ['finding'], since: seq })}\n")
      while s.wait_readable(0.5) && (line = s.gets)
        ev = JSON.parse(line)['event']
        next unless ev && ev['kind'] == 'finding'

        names = (ev.dig('data', 'findings') || []).map { _1.to_s[/\A[a-z_]+/] }
        names = ['unparsed'] if names.empty?
        out << { names: names, discarded: ev.dig('data', 'discarded') ? true : false, text: ev['message'] }
      end
    end
    out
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

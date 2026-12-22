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
require 'open3'
require 'tmpdir'
require 'pim4r'
require_relative '../interop/frr_ns'

# The lab of FRR's columns of the fault matrix and its IGMP behaviours
# (routescope docs/design/pim-sm.md's step 10, igmp.md's step 7): FRR's
# pimd on veth0, and exe/pim4r-sim on the other end, each in a network
# namespace.
#
#   f veth0 10.1.0.20 (FRR pimd) -- veth0 10.1.0.9 s (pim4r-sim)
#
# PIM's column puts FRR at 10.1.0.1, where pim4rd's is. FRR as
# test/interop/lab.rb picks it: natively, or from PIM4R_FRR_IMAGE. Its
# log at informational, read by said.
module FrrSimLab
  F = '10.1.0.20'
  SIM = '10.1.0.9'
  API = '127.0.0.1:18083'

  # FRR's lab up: FRR at address with lines on veth0 and global before
  # them, the link with mask, the block's setup of the namespaces, and
  # pim4r-sim. prefix names the namespaces. With IGMP on, it waits for
  # FRR's IGMP on veth0.
  def start_frr_lab(prefix, lines, mask: 24, address: F, global: [])
    @net = Netns.new(prefix)
    @frr = FrrNs.new(@net, :f, [FrrNs.log_line(@net, :f), *global], veth0: lines)
    @net.link(:f, 'veth0', "#{address}/#{mask}", :s, 'veth0', "#{SIM}/#{mask}")
    yield if block_given?
    @sim_log = File.join(Dir.mktmpdir('pim4r-frr'), 'sim.log')
    @sim = Process.spawn('ip', 'netns', 'exec', @net.name(:s), RbConfig.ruby, '-I', Netns::ROOT,
                         "#{Netns::ROOT}/exe/pim4r-sim", '--api', API, '--debug', %i[out err] => @sim_log)
    wait_for(30, 'pim4r-sim') { sim('/api/status') rescue nil }
    wait_for(20, "FRR's IGMP on veth0") { iface&.fetch('querier', nil) } if lines.include?('ip igmp')
  end

  def stop_frr_lab
    stop_sim
  ensure
    begin
      @frr&.stop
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

  # FRR's IGMP on veth0 made again with lines: its groups, sources and
  # querier gone, and FRR the querier once more at version.
  def fresh_frr(lines, version)
    @frr.config('interface veth0', 'no ip igmp')
    wait_for(10, "FRR's IGMP off") { @frr.json('show ip igmp interface json')['veth0'].nil? }
    @frr.config('interface veth0', *lines)
    wait_for(15, 'FRR the querier') do
      i = iface
      i && i['querier'] == 'local' && i['version'] == version && groups.empty?
    end
  end

  # What ran: the image and its digest, or the machine's FRR, and its
  # version.
  def frr_ran
    digest = if Lab.mode == :image
               out, = Open3.capture2('docker', 'image', 'inspect', '--format', '{{index .RepoDigests 0}}', Lab::IMAGE)
               "#{Lab::IMAGE} #{out.strip}, "
             end
    "#{digest}#{@frr.version}"
  end

  def versions = "pim4r #{PIM::VERSION}, Ruby #{RUBY_VERSION}"

  # The block's value once it is true, polled every 0.2 s; a failure,
  # with the lab's state, after seconds.
  def wait_for(seconds, what)
    stop = now + seconds
    until (got = yield)
      flunk("#{what}: not within #{seconds} s\n#{diagnostics}") if now > stop
      sleep 0.2
    end
    got
  end

  def now = Process.clock_gettime(Process::CLOCK_MONOTONIC)

  def diagnostics
    "pim4r-sim:\n#{File.exist?(@sim_log.to_s) ? File.read(@sim_log).lines.last(20).join : ''}\n" \
      "FRR:\n#{@frr ? frr_shows.map { @frr.text(_1) }.join : ''}\n" \
      "FRR's log:\n#{@frr ? said[-3000..] || said : ''}"
  end

  # What diagnostics shows of FRR; a test may name its own.
  def frr_shows = ['show ip igmp interface', 'show ip igmp groups']

  # What FRR's pimd logged, at informational: its warnings.
  def said = @frr.said('frr.log')

  # FRR's IGMP on veth0 in detail: its querier "local" or "other", and
  # its timers. The list form says only true or false.
  def iface = @frr.json('show ip igmp interface veth0 json')['veth0']

  def groups = @frr.json('show ip igmp groups json').dig('veth0', 'groups').to_a

  def group(address) = groups.find { _1['group'] == address }

  # A group's sources, "*" for an EXCLUDE group's any.
  def sources(address) = @frr.json('show ip igmp sources json').dig('veth0', address, 'sources').to_a

  def counters = @frr.json('show ip igmp statistics interface veth0 json')['veth0'] || {}

  # A group's mode. FRR names none for a group in v1 or v2 mode ("----"
  # in its table); there a Report is IS_EX({}) (RFC 9776 7.3.2, Tables
  # 13 and 14), so the group is EXCLUDE.
  def mode(g)
    return g['mode'].downcase if g['mode']

    g['version'].to_i < 3 ? 'exclude' : 'none'
  end

  # "00:03:29" or "03:28" in seconds; nil for "--:--".
  def seconds(text)
    return nil unless text.to_s.match?(/\A\d+(:\d+)+\z/)

    text.split(':').map(&:to_i).reduce(0) { _1 * 60 + _2 }
  end

  # GET path, or POST body to it with the header, from inside the sim's
  # namespace; the JSON answer, or an error with the sim's.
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

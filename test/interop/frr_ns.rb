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

require 'fileutils'
require 'tmpdir'
require 'open3'
require 'json'
require_relative 'lab'
require_relative '../support/netns'

# FRR's zebra and pimd as one router among Netns's namespaces: the
# mixed-vendor forwarding tests (routescope docs/design/pim-sm.md,
# "Tests"). Root. FRR runs as Lab runs it (lab.rb), natively or from
# its image, as Lab.mode picks. Made before any link of its namespace:
# the image's container is made first and its namespace adopted.
#
#   frr = FrrNs.new(net, :r, ['ip pim rp 10.9.9.9 224.0.0.0/4'],
#                   rd: ['ip pim'], lo: ['ip pim'])
#   net.link(:d, 'dr', '10.2.0.1/24', :r, 'rd', '10.2.0.2/24')
#   frr.json('show ip mroute json')
#   frr.stop
class FrrNs
  attr_reader :mode

  # global: lines before the interfaces; interfaces: a name each, and
  # its lines.
  # The `log` line for the configuration of the FRR in namespace ns,
  # which said reads.
  def self.log_line(net, ns, file = 'frr.log', level = 'informational')
    Lab.mode == :image ? "log stdout #{level}" : "log file /var/run/frr/#{net.name(ns)}/#{file} #{level}"
  end

  def initialize(net, ns, global = [], **interfaces)
    @net = net
    @ns = ns
    @name = net.name(ns)
    @mode = Lab.mode
    @dir = Dir.mktmpdir("pim4r-frr-#{ns}")
    conf = ['frr defaults traditional', "hostname #{@name}", *global]
    interfaces.each { |i, lines| conf += ["interface #{i}", *lines.map { " #{_1}" }] }
    @conf = "#{conf.join("\n")}\n"
    @mode == :native ? start_native : start_image
  end

  def stop
    if @mode == :native
      %w[pimd zebra].each do |d|
        pid = File.read("#{run_dir}/#{d}.pid").to_i
        Process.kill('TERM', pid) if pid.positive?
      rescue Errno::ENOENT, Errno::ESRCH
        nil
      end
      FileUtils.rm_rf([run_dir, etc_dir])
    else
      system("docker rm -f #{container} > /dev/null 2>&1")
    end
  end

  # pimd's and zebra's logs, for a failure's message.
  def logs = Dir[File.join(@dir, 'frr-*.log')].map { "#{_1}:\n#{File.read(_1)}" }.join("\n")

  # What FRR logged since it started, as `log` in its configuration
  # sends it: in a container its stdout, `log stdout`; natively the file
  # `log file` names, in run_dir, which the frr user may write.
  def said(file = nil)
    if @mode == :image
      out, = Open3.capture2e('docker', 'logs', container)
      out
    else
      path = File.join(run_dir, file.to_s)
      File.file?(path) ? File.read(path) : ''
    end
  end


  def text(cmd) = vtysh(['-c', cmd])

  def json(cmd)
    out = text(cmd)
    JSON.parse(out[out.index('{')..])
  rescue JSON::ParserError, NoMethodError, TypeError
    {}
  end

  def config(*lines) = vtysh(['-c', 'configure', *lines.flat_map { ['-c', _1] }])

  def version = text('show version')[/FRRouting \S+/]

  private

  def vtysh(args)
    cmd = @mode == :native ? ['vtysh', '-N', @name] : ['docker', 'exec', container, 'vtysh']
    out, = Open3.capture3(*cmd, *args)
    out
  end

  def container = "pim4r-#{@name}"
  def run_dir = "/var/run/frr/#{@name}"
  def etc_dir = "/etc/frr/#{@name}"

  def start_native
    @net.add(@ns)
    FileUtils.mkdir_p([run_dir, etc_dir])
    file = File.join(etc_dir, 'frr.conf')
    File.write(file, @conf)
    File.write(File.join(etc_dir, 'vtysh.conf'), '')
    sh "chown -R frr:frr #{run_dir} #{etc_dir}"
    %w[zebra pimd].each do |d|
      log = File.join(@dir, "frr-#{d}.log")
      cmd = "ip netns exec #{@name} #{Lab::FRR}/#{d} -N #{@name} -d -f #{file} -i #{run_dir}/#{d}.pid"
      system("#{cmd} > #{log} 2>&1") or raise "failed: #{cmd}\n#{File.read(log)}"
    end
  end

  def start_image
    daemons = File.join(@dir, 'daemons')
    sh "docker run --rm --entrypoint cat #{Lab::IMAGE} /etc/frr/daemons > #{daemons}"
    File.write(daemons, File.read(daemons).sub(/^pimd=no/, 'pimd=yes'))
    file = File.join(@dir, 'frr.conf')
    File.write(file, @conf)
    File.write(File.join(@dir, 'vtysh.conf'), '')
    sh "docker run -d --name #{container} --privileged --network none -v #{daemons}:/etc/frr/daemons:ro " \
       "-v #{file}:/etc/frr/frr.conf:ro -v #{@dir}/vtysh.conf:/etc/frr/vtysh.conf:ro #{Lab::IMAGE} > /dev/null"
    @net.adopt(@ns, `docker inspect -f '{{.State.Pid}}' #{container}`.strip)
  end

  def sh(cmd)
    out, status = Open3.capture2e(cmd)
    raise "failed: #{cmd}\n#{out}" unless status.success?

    out
  end
end

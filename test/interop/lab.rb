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
require 'fileutils'
require 'tmpdir'
require 'open3'
require 'rbconfig'

# A network namespace for our side and FRR's pimd for the peer, joined
# by a veth pair: the interop tier's wire checks (routescope
# docs/design/pim-sm.md, "Tests"). Root.
#
# FRR runs one of two ways:
#   :native  the machine's FRR, zebra and pimd in a second namespace, as
#            CI runs the runner's Ubuntu package
#   :image   FRR's image, quay.io/frrouting/frr:10.7.1 unless
#            PIM4R_FRR_IMAGE says otherwise, in a container whose
#            namespace is the peer's; for a machine whose AppArmor
#            confines the native pimd, as ospflab's does
# PIM4R_FRR=native or image picks one; otherwise native when it can
# run, else the image.
#
#   lab = Lab.new('hw1').start(frr: ['ip pim drpriority 5'])
#   lab.ours(address: Lab::OURS, seconds: 6) { |line| ... }
#   lab.frr_json('show ip pim interface veth0 json')
#   lab.stop
#
# PIM4R_REQUIRE_FRR: fail rather than omit when the tier cannot run.
class Lab
  ROOT = File.expand_path('../..', __dir__)
  FRR = '/usr/lib/frr'
  IMAGE = ENV.fetch('PIM4R_FRR_IMAGE', 'quay.io/frrouting/frr:10.7.1')
  OURS = '10.0.12.1'
  PEER = '10.0.12.2'
  IF = 'veth0'
  LAN = 'lan0'
  LAN_ADDRESS = '10.0.99.1'

  # :native or :image, or nil when neither can run.
  def self.mode
    case ENV.fetch('PIM4R_FRR', nil)
    when 'native' then :native
    when 'image' then :image
    else
      return :native if native_ready?
      return :image if system('docker image inspect ' + IMAGE + ' > /dev/null 2>&1')

      nil
    end
  end

  def self.native_ready?
    %w[zebra pimd].all? { File.executable?("#{FRR}/#{_1}") } && system('which vtysh > /dev/null') &&
      !apparmor_enforced('pimd')
  end

  # Why the tier cannot run, or nil.
  def self.missing
    return 'needs root, for network namespaces' unless Process.uid.zero?
    return 'needs iproute2' unless system('which ip > /dev/null')

    case mode
    when :native
      'AppArmor enforces a profile for pimd: sudo apparmor_parser -R /etc/apparmor.d/pimd' unless native_ready?
    when :image then nil
    else "needs FRR's pimd: the frr package, or Docker with #{IMAGE}"
    end
  end

  def self.apparmor_enforced(daemon)
    File.read('/sys/kernel/security/apparmor/profiles').match?(/^(#{daemon}|#{FRR}\/#{daemon}) \(enforce\)$/)
  rescue Errno::ENOENT, Errno::EACCES
    false
  end

  attr_reader :name, :dir, :mode

  def initialize(name)
    @name = name
    @ours_ns = "#{name}-ours"
    @peer_ns = "#{name}-peer"
    @dir = Dir.mktmpdir("pim4r-#{name}")
    @run = "/var/run/frr/#{name}"
    @etc = "/etc/frr/#{name}"
    @mode = Lab.mode
  end

  # frr: lines for FRR's interface veth0, after "ip pim"; global: lines
  # before the interfaces; lan: when given, lines for a second FRR
  # interface, LAN, with LAN_ADDRESS: a veth whose other end, in our
  # namespace, is a LAN with no router, where a static group stands for
  # a receiver; lan_host: an address for that other end, a host on
  # FRR's LAN that can send to a group; peer_routes: routes for FRR's
  # kernel, as "ip route add" takes them, which zebra reads.
  def start(frr: [], global: [], lan: nil, lan_host: nil, peer_routes: [])
    cleanup
    sh "ip netns add #{@ours_ns}"
    sh "ip -n #{@ours_ns} link set lo up"
    conf = ['frr defaults traditional', "hostname #{@name}", *global, "interface #{IF}", ' ip pim',
            *frr.map { " #{_1}" }]
    conf += ["interface #{LAN}", *lan.map { " #{_1}" }] if lan
    @mode == :native ? start_native(conf) : start_image(conf)
    sh "ip -n #{@ours_ns} addr add #{OURS}/24 dev #{IF}"
    sh "ip -n #{@ours_ns} link set #{IF} up"
    peer_sh "ip addr add #{PEER}/24 dev #{IF}"
    peer_sh "ip link set #{IF} up"
    if lan
      sh "ip link add #{LAN} netns #{@ours_ns} type veth peer name #{LAN} netns #{peer_netns}"
      sh "ip -n #{@ours_ns} link set #{LAN} up"
      peer_sh "ip addr add #{LAN_ADDRESS}/24 dev #{LAN}"
      peer_sh "ip link set #{LAN} up"
      sh "ip -n #{@ours_ns} addr add #{lan_host}/24 dev #{LAN}" if lan_host
    end
    peer_routes.each { peer_sh "ip route add #{_1}" }
    self
  end

  def stop
    cleanup
    FileUtils.rm_rf(@dir)
  end

  # Our side, test/interop/hello_peer.rb, in our namespace with conf;
  # each JSON line it writes is yielded as it comes. Returns them all.
  # Writes the file that an "on" step of hello_peer.rb's script waits
  # for; ours passes the folder as "signals".
  def signal(name)
    FileUtils.touch(File.join(@dir, name))
  end

  def ours(**conf)
    lines = []
    cmd = ['ip', 'netns', 'exec', @ours_ns, RbConfig.ruby, '-I', ROOT, "#{ROOT}/test/interop/hello_peer.rb",
           JSON.generate({ address: OURS, interface: IF, signals: @dir }.merge(conf))]
    Open3.popen2e(*cmd) do |_in, out, wait|
      out.each_line do |l|
        line = JSON.parse(l)
        lines << line
        yield line if block_given?
      rescue JSON::ParserError
        raise "hello_peer.rb: #{l}#{out.read}"
      end
      raise "hello_peer.rb failed: #{lines.last}" unless wait.value.success?
    end
    lines
  end

  # pim4rd, exe/pim4rd, in our namespace with file, a Hash written as
  # its YAML. Its API socket is a file in the lab's folder, so a Client
  # in this namespace reaches it; answers that path once pim4rd answers
  # there. stop_daemon sends TERM and waits for it.
  def daemon(file)
    yml = File.join(@dir, 'pim4rd.yml')
    sock = File.join(@dir, 'pim4rd.sock')
    File.write(yml, JSON.generate(file))
    @daemon_log = File.join(@dir, 'pim4rd.log')
    @daemon = Process.spawn('ip', 'netns', 'exec', @ours_ns, RbConfig.ruby, '-I', ROOT, "#{ROOT}/exe/pim4rd",
                            '-f', yml, '-s', sock, '--debug', %i[out err] => @daemon_log)
    up = wait_for(10) do
      raise "pim4rd exited: #{daemon_log}" if Process.waitpid(@daemon, Process::WNOHANG)

      File.socket?(sock)
    end
    raise "pim4rd did not answer on #{sock}: #{daemon_log}" unless up

    sock
  end

  def daemon_log = File.exist?(@daemon_log.to_s) ? File.read(@daemon_log) : ''

  # TERM, and pim4rd's exit status.
  def stop_daemon
    return unless @daemon

    Process.kill('TERM', @daemon)
    _, status = Process.wait2(@daemon)
    @daemon = nil
    status.exitstatus
  end

  # A command in our namespace.
  def ours_sh(cmd) = sh("ip netns exec #{@ours_ns} #{cmd}")

  # A show command of FRR's, as JSON.
  def frr_json(cmd)
    out = vtysh(cmd)
    JSON.parse(out[out.index('{')..])
  rescue JSON::ParserError, NoMethodError, TypeError
    {}
  end

  # FRR's view of veth0: its DR, and its neighbors by address, each with
  # what FRR read from their Hellos.
  def frr_interface = frr_json("show ip pim interface #{IF} json").fetch(IF, {})

  def frr_neighbors
    frr_json('show ip pim neighbor detail json').fetch(IF, {}).select { _2.is_a?(Hash) }
  end

  # A show command of FRR's, as text.
  def frr_text(cmd) = vtysh(cmd)

  # Configuration commands for FRR, in order, as in "configure".
  def frr_config(*lines)
    vtysh_args(['configure', *lines])
  end

  # The FRR that ran, for the test's log.
  def frr_version
    vtysh('show version')[/FRRouting \S+/]
  end

  def wait_for(timeout = 20)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    until yield
      return false if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline

      sleep 0.1
    end
    true
  end

  private

  def vtysh(cmd)
    vtysh_args([cmd])
  end

  def vtysh_args(cmds)
    args = @mode == :native ? ['vtysh', '-N', @name] : ['docker', 'exec', container, 'vtysh']
    out, = Open3.capture3(*args, *cmds.flat_map { ['-c', _1] })
    out
  end

  def container = "pim4r-#{@name}"

  def start_native(conf)
    sh "ip netns add #{@peer_ns}"
    sh "ip -n #{@peer_ns} link set lo up"
    sh "ip link add #{IF} netns #{@ours_ns} type veth peer name #{IF} netns #{@peer_ns}"
    FileUtils.mkdir_p([@run, @etc])
    file = File.join(@etc, 'frr.conf')
    File.write(file, "#{conf.join("\n")}\n")
    File.write(File.join(@etc, 'vtysh.conf'), '')
    sh "chown -R frr:frr #{@run} #{@etc}"
    %w[zebra pimd].each do |d|
      log = File.join(@dir, "frr-#{d}.log")
      cmd = "ip netns exec #{@peer_ns} #{FRR}/#{d} -N #{@name} -d -f #{file} -i #{@run}/#{d}.pid"
      system("#{cmd} > #{log} 2>&1") or raise "failed: #{cmd}\n#{File.read(log)}"
    end
  end

  def start_image(conf)
    daemons = File.join(@dir, 'daemons')
    sh "docker run --rm --entrypoint cat #{IMAGE} /etc/frr/daemons > #{daemons}"
    File.write(daemons, File.read(daemons).sub(/^pimd=no/, 'pimd=yes'))
    file = File.join(@dir, 'frr.conf')
    File.write(file, "#{conf.join("\n")}\n")
    File.write(File.join(@dir, 'vtysh.conf'), '')
    sh "docker run -d --name #{container} --privileged --network none -v #{daemons}:/etc/frr/daemons:ro " \
       "-v #{file}:/etc/frr/frr.conf:ro -v #{@dir}/vtysh.conf:/etc/frr/vtysh.conf:ro #{IMAGE} > /dev/null"
    @pid = `docker inspect -f '{{.State.Pid}}' #{container}`.strip
    sh "ip link add #{IF} netns #{@ours_ns} type veth peer name #{IF} netns #{@pid}"
  end

  # FRR's namespace, as ip link's netns takes it: a name or a pid.
  def peer_netns = @mode == :native ? @peer_ns : @pid

  def peer_sh(cmd)
    sh(@mode == :native ? "ip -n #{@peer_ns} #{cmd.delete_prefix('ip ')}" : "nsenter -t #{@pid} -n #{cmd}")
  end

  def cleanup
    if @daemon
      Process.kill('KILL', @daemon)
      Process.wait(@daemon)
      @daemon = nil
    end
    if @mode == :native
      %w[pimd zebra].each do |d|
        pid = File.read("#{@run}/#{d}.pid").to_i
        Process.kill('TERM', pid) if pid.positive?
      rescue Errno::ENOENT, Errno::ESRCH
        nil
      end
      FileUtils.rm_rf([@run, @etc])
    else
      system("docker rm -f #{container} > /dev/null 2>&1")
    end
    [@ours_ns, @peer_ns].each { system("ip netns del #{_1} 2>/dev/null") }
  end

  def sh(cmd)
    out, status = Open3.capture2e(cmd)
    raise "failed: #{cmd}\n#{out}" unless status.success?

    out
  end
end

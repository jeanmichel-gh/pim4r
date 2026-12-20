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

require 'socket'
require 'ipaddr'
require 'pim/version'
require 'pim/logging'
require 'pim/netlink'
require 'pim/runtime/clock'
require 'pim/daemon/config'
require 'pim/daemon/core'
require 'pim/daemon/io'
require 'pim/daemon/kernel'
require 'pim/daemon/runner'
require 'pim/daemon/api'

module PIM
  module Daemon
    # The pim4rd program, in this order:
    #
    # 1. the file, checked;
    # 2. the namespace's lock: the abstract socket \0pim4r-proto-103,
    #    which the kernel scopes to the network namespace. Refused when
    #    held, by another pim4rd;
    # 3. the API socket;
    # 4. the kernel's multicast forwarding: its controller, a VIF per
    #    interface and the register VIF (Kernel). Refused when another
    #    program holds the controller;
    # 5. the core, its MRIB the kernel's routes; the route monitor, then
    #    the sockets and the first Hellos.
    #
    # On INT or TERM it sends a Hello with Holdtime 0 on each interface,
    # so its neighbors forget it at once (4.3.1), and exits.
    #
    # Both the sockets and the kernel act on what Core answers.
    class Server
      Both = Struct.new(:io, :kernel) do
        def act(actions)
          io.act(actions)
          kernel.act(actions)
        end
      end

      USAGE = <<~TEXT
        Usage: pim4rd -f FILE [-s NAME] [--log FILE] [-d] [-v] [-h]

          -f, --file FILE     the router's file (pim/daemon/config.rb)
          -s, --socket NAME   the API socket (default: the file's, else $PIM4R_SOCKET,
                              else @pim4rd; @ is the abstract namespace)
              --log FILE      where to log; - is standard output, the default
          -d, --debug         log at debug
          -v, --version       the version
          -h, --help          this help

        One pim4rd per network namespace: a second one finds the namespace's lock
        held and exits with status 1.
      TEXT

      LOCK = "\0pim4r-proto-103"

      def initialize(out = $stdout, err = $stderr)
        @out = out
        @err = err
      end

      # Runs until a signal, or until stop is pushed on the queue a test
      # gives; answers the exit status.
      def start(argv, env = ENV, stop: nil)
        opts = parse(argv)
        return usage(0) if opts[:help]
        if opts[:version]
          @out.puts PIM::VERSION
          return 0
        end
        return usage(1) if opts[:error] || opts[:file].nil?

        config = Config.load(opts[:file])
        lock = take_lock or return 1
        name = opts[:socket] || (config.socket unless config.socket == Config::DEFAULT_SOCKET) || env['PIM4R_SOCKET']
        path = Config.socket_path(name.nil? || name.empty? ? Config::DEFAULT_SOCKET : name)
        logger = Logging.to_io(opts[:log] || '-', level: opts[:debug] ? :debug : :info)
        api = Api.new(nil, path: path, logger: logger)
        begin
          api.start
        rescue Api::InUse => e
          @err.puts "pim4rd: #{e.message}"
          return 1
        end
        # The kernel's reader starts before the Runner, which needs the
        # Core, which needs the kernel: what it reads waits in handoff.
        handoff = Handoff.new
        push = handoff.method(:push)
        igmp = config.interfaces.select { |_, i| i.igmp }.transform_values(&:address)
        kernel = Kernel.new(interfaces: config.interfaces.keys, igmp: igmp, push: push, logger: logger)
        begin
          kernel.start
        rescue Errno::EADDRINUSE
          @err.puts 'pim4rd: another program holds the kernel\'s multicast routing table here (MRT_INIT); this one exits'
          return 1
        end
        core = Core.new(config: config, clock: Runtime::MonotonicClock.new, kernel: kernel,
                        subnets: Server.subnets(igmp.keys))
        logs = log_events(core.events, logger)
        io = Io.new(interfaces: config.interfaces.transform_values(&:address), push: push, logger: logger)
        both = Both.new(io, kernel)
        runner = Runner.new(core: core, io: both, logger: logger, drain: -> { kernel.drain })
        handoff.to(runner)
        api.runner = runner
        routes = Netlink::Monitor.new
        io.start
        both.act(core.start)
        runner.start
        monitor = watch_routes(runner, routes, logger)
        logger.call(:info, "pim4rd #{PIM::VERSION} on #{config.interfaces.keys.join(', ')} answers on #{api.shown_path}")
        stop ? stop.pop : wait_for_signals
        logger.call(:info, 'pim4rd stopping')
        0
      rescue Config::Error, SystemCallError, ArgumentError => e
        @err.puts "pim4rd: #{e.message}"
        1
      ensure
        monitor&.kill
        routes&.close unless routes&.io&.closed?
        runner&.stop
        api&.stop
        io&.close
        kernel&.close
        flush_logs(logs)
        lock&.close
      end

      private

      def take_lock
        UNIXServer.new(LOCK)
      rescue Errno::EADDRINUSE
        @err.puts 'pim4rd: another pim4rd runs in this network namespace (the lock @pim4r-proto-103 is held); ' \
                  'this one exits'
        nil
      end

      # Each route, nexthop or link message asks the Runner to read the
      # routes again. When the kernel drops messages (ENOBUFS), so does a
      # read. Any other error ends the watch, with a log line.
      def watch_routes(runner, monitor, logger)
        Thread.new do
          loop do
            begin
              runner.push([:routes]) unless monitor.read.empty?
            rescue Errno::ENOBUFS => e
              logger.call(:warn, "route messages lost (#{e.message}): the routes are read again")
              runner.push([:routes])
            end
          end
        rescue IOError, SystemCallError => e
          logger.call(:error, "route messages stopped: #{e.message}; pim4rd no longer follows the routes") unless monitor.io.closed?
        end
      end

      # Every event, as a log line, from a thread of its own.
      # The pushes of the kernel's reader and the sockets: kept until the
      # Runner is given, then given to it in order, then passed on.
      class Handoff
        def initialize
          @lock = Mutex.new
          @kept = []
          @runner = nil
        end

        def push(item)
          runner = @lock.synchronize { @runner || (@kept << item && nil) }
          runner&.push(item)
        end

        def to(runner)
          @lock.synchronize do
            @kept.each { runner.push(_1) }
            @kept = nil
            @runner = runner
          end
        end
      end

      # Each interface's IPv4 prefixes, as the kernel has them:
      # "10.3.0.0/24".
      def self.subnets(names, ifaddrs = Socket.getifaddrs)
        names.to_h do |name|
          prefixes = ifaddrs.select { _1.name == name && _1.addr&.ipv4? && _1.netmask }.map do |a|
            net = IPAddr.new("#{a.addr.ip_address}/#{a.netmask.ip_address}")
            "#{net}/#{net.prefix}"
          end
          [name, prefixes]
        end
      end

      def log_events(events, logger)
        sub = events.subscribe
        Thread.new do
          loop { sub.take(1.0).each { |e| logger.call(e.level, "#{e.kind}: #{e.message}") } }
        end
      end

      # The last events, written before the logging thread goes.
      def flush_logs(thread)
        thread&.join(0.2)
        thread&.kill
      end

      def wait_for_signals
        r, w = IO.pipe
        %w[INT TERM].each do |sig|
          Signal.trap(sig) do
            w.write_nonblock('x')
          rescue IOError, SystemCallError
            nil
          end
        end
        r.read(1)
      end

      def usage(status)
        (status.zero? ? @out : @err).print USAGE
        status
      end

      def parse(argv)
        opts = {}
        i = 0
        while i < argv.size
          case argv[i]
          when '-f', '--file' then opts[:file] = value(argv, i += 1, opts)
          when '-s', '--socket' then opts[:socket] = value(argv, i += 1, opts)
          when '--log' then opts[:log] = value(argv, i += 1, opts)
          when '-d', '--debug' then opts[:debug] = true
          when '-v', '--version' then opts[:version] = true
          when '-h', '--help' then opts[:help] = true
          else opts[:error] = true
          end
          i += 1
        end
        opts
      end

      def value(argv, i, opts)
        argv[i] || (opts[:error] = true) && nil
      end
    end
  end
end

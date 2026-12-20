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

require 'pim4r'
require 'pim/logging'
require 'pim/netlink'
require 'pim/runtime/clock'
require 'pim/daemon/io'
require 'pim/daemon/runner'
require 'pim/sim/config'
require 'pim/sim/injector'
require 'pim/sim/http'

module PIM
  module Sim
    # The pim4r-sim program: starts the injector on pim4rd's Runner and
    # the HTTP API, and runs until INT or TERM. Its socket opens only
    # when a neighbor starts (POST /api/neighbor), on that interface. It
    # takes no lock and no kernel table, so it can run beside a pim4rd;
    # but a raw socket reads every PIM packet the host receives on its
    # interface, so a neighbor of pim4rd's runs best in a network
    # namespace of its own, as another router would.
    class Server
      USAGE = <<~TEXT
        Usage: pim4r-sim [-f FILE] [--api HOST:PORT] [--log FILE] [-d] [-v] [-h]

          -f, --file FILE     the configuration: api
              --api ADDR      the HTTP API, HOST:PORT or PORT (default 127.0.0.1:8080)
              --log FILE      where to log; - is standard output, the default
          -d, --debug         log at debug
          -v, --version       the version
          -h, --help          this help
      TEXT

      def initialize(out = $stdout, err = $stderr)
        @out = out
        @err = err
      end

      # Runs until a signal, or until stop is pushed on the queue a test
      # gives; answers the exit status. on_start: called with the HTTP
      # API once it listens. make_io and make_mrib: the injector's, for
      # a test without root; routes: false leaves the route monitor out.
      def start(argv, stop: nil, on_start: nil, make_io: nil, make_mrib: nil, make_igmp_io: nil, routes: true)
        opts = parse(argv)
        return usage(0) if opts[:help]
        if opts[:version]
          @out.puts PIM::VERSION
          return 0
        end
        return usage(1) if opts[:error]

        config = opts[:file] ? Config.load(opts[:file]) : Config.new
        addr = Http.address(opts[:api] || config.api)
        logger = Logging.to_io(opts[:log] || '-', level: opts[:debug] ? :debug : :info)
        runner = nil
        make_io ||= ->(**o) { Daemon::Io.new(**o, logger: logger) }
        make_igmp_io ||= ->(**o) { IgmpIo.new(**o, logger: logger) }
        injector = Injector.new(clock: Runtime::MonotonicClock.new, make_io: make_io, make_mrib: make_mrib || -> {},
                                push: ->(job) { runner.push(job) }, make_igmp_io: make_igmp_io)
        runner = Daemon::Runner.new(core: injector, io: injector.sockets, logger: logger).start
        if routes
          monitor = Netlink::Monitor.new
          watch = watch_routes(runner, monitor, logger)
        end
        http = Http.new(injector, bind: addr[:bind], port: addr[:port], logger: logger,
                                  on_loop: ->(&b) { runner.on_loop(&b) }).start
        logger.call(:info, "pim4r-sim #{PIM::VERSION}: API on http://#{addr[:bind]}:#{http.port}")
        on_start&.call(http)
        stop ? stop.pop : wait_for_signal
        logger.call(:info, 'pim4r-sim stopping')
        0
      rescue Config::Error, ArgumentError, SystemCallError => e
        @err.puts "pim4r-sim: #{e.message}"
        1
      ensure
        http&.stop
        runner&.stop
        injector&.io&.close
        watch&.kill
        monitor&.close unless monitor&.io&.closed?
      end

      private

      # Each route, nexthop or link message asks the Runner to read the
      # routes again, as pim4rd does.
      def watch_routes(runner, monitor, logger)
        Thread.new do
          loop do
            begin
              runner.push([:routes]) unless monitor.read.empty?
            rescue Errno::ENOBUFS
              runner.push([:routes])
            end
          end
        rescue IOError, SystemCallError => e
          logger.call(:error, "route messages stopped: #{e.message}") unless monitor.io.closed?
        end
      end

      def wait_for_signal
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
          when '--api' then opts[:api] = value(argv, i += 1, opts)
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

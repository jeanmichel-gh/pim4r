#!/usr/bin/env ruby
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

require 'json'
require 'socket'
require 'ipaddr'
require 'optparse'
require 'securerandom'
require 'io/wait'
require 'pim/runtime/clock'

module PIM
  # pim4r-flow: a multicast flow for routescope's delivery step
  # (routescope docs/design/pim-views.md, "Delivery per receiver",
  # question 2). send sends numbered UDP datagrams to a group; listen
  # joins the group on an interface and counts the numbers that come.
  # routescope runs each in a helper container that shares a node's
  # network namespace, with its argv built from a scenario step's keys.
  #
  # Every line is one JSON object:
  #
  #   send:   {"send": {"group":, "port":, "interface":, "source":, "count":, "interval":, "ttl":, "run":}}
  #           {"sent": {"count":, "seconds":}}
  #   listen: {"listen": {"group":, "port":, "interface":, "run":}}   once joined: the ready line
  #           {"got": {"seqs":, "count":, "duplicates":, "first_at":, "last_at":}}
  #   receive: {"receive": {"socket":, "pid":}}, then a line per join and
  #           leave, and {"exit": "empty"|"signal"}; its commands come on
  #           its Unix socket (pim/flow/receive.rb)
  #   either: {"error": "..."}, and the exit status is 1
  #
  # A datagram carries "pim4r-flow RUN SEQ". A listener given --run
  # counts that run's alone, so a flow left over from an earlier step
  # does not count. It prints its "got" line after --seconds, after
  # --idle seconds with nothing new once a datagram has come, or on
  # TERM or INT, whichever is first.
  #
  # It reads time from Runtime::MonotonicClock, and the pause between
  # two datagrams is given by its program, exe/pim4r-flow: the library
  # never sleeps (CLAUDE.md, "Time and execution").
  module Flow
    PORT = 5000
    MAGIC = 'pim4r-flow'
    LIMITS = { count: 1..100_000, interval: 0.001..10.0, port: 1..65_535, ttl: 1..255, seconds: 0.1..3600.0,
               idle: 0.1..3600.0 }.freeze

    class Stop < StandardError; end

    module_function

    # pause: called with the seconds between two datagrams.
    def run(argv, out: $stdout, pause: nil, clock: Runtime::MonotonicClock.new)
      out.sync = true
      @clock = clock
      case argv.first
      when 'send'
        raise ArgumentError, 'send needs a pause' unless pause

        send_flow(argv.drop(1), out, pause)
      when 'listen' then listen(argv.drop(1), out)
      when 'receive'
        require 'pim/flow/receive'
        Receive.run(argv.drop(1), out, @clock)
      else raise ArgumentError, 'usage: pim4r-flow send|listen -g GROUP ...|receive; -h for each'
      end
      0
    rescue ArgumentError, OptionParser::ParseError, SystemCallError => e
      out.puts JSON.generate(error: e.message)
      1
    end

    # "pim4r-flow RUN SEQ" read back: [run, seq], or nil for anything else.
    def parse(data)
      m = /\A#{MAGIC} (\h+) (\d+)\z/.match(data.to_s) or return nil
      [m[1], m[2].to_i]
    end

    def payload(run, seq) = "#{MAGIC} #{run} #{seq}"

    def send_flow(argv, out, pause)
      o = { count: 100, interval: 0.1, port: PORT, ttl: 16, run: SecureRandom.hex(4) }
      OptionParser.new do |p|
        p.banner = 'usage: pim4r-flow send -g GROUP [-i IFACE] [-s ADDRESS] [-c N] [--interval S] [-p PORT] [--ttl N] [--run ID]'
        common(p, o)
        p.on('-s', '--source ADDRESS', 'the source address, one of the node\'s') { o[:source] = _1 }
        p.on('-c', '--count N', Integer, 'how many datagrams, 100 by default') { o[:count] = _1 }
        p.on('--interval S', Float, 'seconds between them, 0.1 by default') { o[:interval] = _1 }
        p.on('--ttl N', Integer, 'their TTL, 16 by default') { o[:ttl] = _1 }
      end.parse!(argv)
      check(o, argv, %i[count interval port ttl])
      s = Socket.new(:INET, :DGRAM)
      s.bind(Socket.sockaddr_in(0, o[:source] || '0.0.0.0'))
      s.setsockopt(:IP, :MULTICAST_IF, mreqn(nil, o[:source], o[:interface])) if o[:source] || o[:interface]
      s.setsockopt(:IP, :MULTICAST_TTL, [o[:ttl]].pack('i'))
      out.puts JSON.generate(send: o.slice(:group, :port, :interface, :source, :count, :interval, :ttl, :run))
      t = now
      to = Socket.sockaddr_in(o[:port], o[:group])
      o[:count].times do |i|
        s.send(payload(o[:run], i + 1), 0, to)
        pause.call(o[:interval]) if i + 1 < o[:count]
      end
      out.puts JSON.generate(sent: { count: o[:count], seconds: (now - t).round(3) })
    ensure
      s&.close
    end

    def listen(argv, out)
      o = { port: PORT, seconds: 60.0 }
      OptionParser.new do |p|
        p.banner = 'usage: pim4r-flow listen -g GROUP -i IFACE [-p PORT] [--seconds S] [--idle S] [--run ID]'
        common(p, o)
        p.on('--seconds S', Float, 'stop after S seconds, 60 by default') { o[:seconds] = _1 }
        p.on('--idle S', Float, 'stop after S seconds with nothing new, once a datagram came') { o[:idle] = _1 }
      end.parse!(argv)
      check(o, argv, %i[port seconds idle])
      raise ArgumentError, 'listen needs -i IFACE: the interface it joins the group on' unless o[:interface]

      s = Socket.new(:INET, :DGRAM)
      s.setsockopt(:SOCKET, :REUSEADDR, true)
      # Bound to the group's address, so it takes datagrams sent to that
      # group alone, whatever else the node has joined.
      s.bind(Socket.sockaddr_in(o[:port], o[:group]))
      s.setsockopt(:IP, :ADD_MEMBERSHIP, mreqn(o[:group], nil, o[:interface]))
      got = { seqs: [], first_at: nil, last_at: nil }
      stopping = false
      old = %w[TERM INT].to_h { |sig| [sig, trap(sig) { stopping = true }] }
      out.puts JSON.generate(listen: o.slice(:group, :port, :interface, :run))
      gather(s, o, got) { stopping }
      seqs = got[:seqs]
      out.puts JSON.generate(got: { seqs: seqs, count: seqs.size, duplicates: seqs.tally.select { _2 > 1 }.keys.sort,
                                    first_at: got[:first_at], last_at: got[:last_at] })
    ensure
      old&.each { |sig, h| trap(sig, h || 'DEFAULT') }
      s&.close
    end

    # Reads until the deadline, the idle time, or the block says stop.
    def gather(sock, opts, got)
      start = now
      stop_at = start + opts[:seconds]
      loop do
        break if yield

        left = stop_at - now
        left = [left, got[:last] + opts[:idle] - now].min if opts[:idle] && got[:last]
        break unless left.positive?
        next unless sock.wait_readable([left, 0.2].min)

        data, = sock.recvfrom(2048)
        run, seq = parse(data)
        next unless seq && (opts[:run].nil? || run == opts[:run])

        got[:seqs] << seq
        got[:last] = now
        got[:first_at] ||= (now - start).round(3)
        got[:last_at] = (now - start).round(3)
      end
    end

    def common(parser, opts)
      parser.on('-g', '--group GROUP', 'the group, an IPv4 multicast address; needed') { opts[:group] = _1 }
      parser.on('-i', '--interface IFACE', 'the interface') { opts[:interface] = _1 }
      parser.on('-p', '--port PORT', Integer, "the UDP port, #{PORT} by default") { opts[:port] = _1 }
      parser.on('--run ID', 'the run, a hex word') { opts[:run] = _1 }
    end

    def check(opts, rest, keys)
      raise ArgumentError, "unexpected #{rest.join(' ')}" unless rest.empty?
      raise ArgumentError, '-g GROUP is needed' unless opts[:group]

      g = IPAddr.new(opts[:group]) rescue nil # rubocop:disable Style/RescueModifier
      raise ArgumentError, "#{opts[:group]} is no IPv4 multicast group" unless g&.ipv4? && IPAddr.new('224.0.0.0/4').include?(g)
      raise ArgumentError, "--run #{opts[:run]} is not a hex word" if opts[:run] && opts[:run] !~ /\A\h{1,32}\z/

      keys.each do |k|
        v = opts[k]
        raise ArgumentError, "#{k} #{v} is out of #{LIMITS[k]}" if v && !LIMITS[k].cover?(v)
      end
      return unless opts[:interface]
      raise ArgumentError, "no interface #{opts[:interface]}" unless ifindex(opts[:interface])
    end

    def ifindex(name) = Socket.getifaddrs.find { _1.name == name }&.ifindex

    # struct ip_mreqn: the group, a local address, an interface index.
    def mreqn(group, address, interface)
      [IPAddr.new(group || '0.0.0.0').hton, IPAddr.new(address || '0.0.0.0').hton,
       [interface ? ifindex(interface) : 0].pack('i')].join
    end

    def now = @clock.now
  end
end

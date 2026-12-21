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
require 'time'
require 'optparse'
require 'securerandom'
require 'pim/capture/field'
require 'pim/capture/pcap'
require 'pim/capture/frame'

module PIM
  # pim4r capture: PIM or IGMP captured next to a router, one JSON line per
  # packet, for routescope's packet pane (routescope
  # docs/design/pim-sm.md, "What routescope's contract asks"):
  #
  #   {"capture": {"interface":, "file":, "link":, "filter":, "unit": "frame", "run":, "protocol":}}   first
  #   {"packet": {"seq":, "frame":, "time":, "length":, "hex":, "link":, "summary":, "fields":, "errors":}}
  #   {"error": "..."}                                          and the exit status is 1
  #
  # --protocol picks the entry of routescope's capture menu: pim, IP
  # protocol 103, or igmp, protocol 2, the same image's other entry
  # (routescope docs/design/igmp-views.md). Each has its own filter, so
  # both can run side by side and a packet comes once, under its own.
  # With no --protocol it refuses to start, so a profile that forgot the
  # selector shows it.
  #
  # frame, "PROTOCOL:RUN:N", "pim:RUN:N" or "igmp:RUN:N", names a packet
  # for good: N counts from 1 in this run, RUN is 64 random bits made at
  # start. routescope runs it in a
  # container of its own that shares the router's network namespace:
  # docker run --network container:NODE IMAGE capture -i IFACE --protocol pim.
  #
  # Not loaded by pim4r.rb: the library and the daemon have no use for it.
  module Capture
    # IGMP is IPv4's alone; IPv6's is MLD, in ICMPv6.
    PROTOCOLS = { 'pim' => 'ip proto 103 or ip6 proto 103', 'igmp' => 'ip proto 2' }.freeze

    # Untagged, one VLAN tag, or two, as bfd4r-capture measured.
    def self.filter(proto) = "#{proto} or (vlan and (#{proto} or (vlan and (#{proto}))))"
    # tcpdump refuses vlan on any: what is not IP comes through, and the
    # helper drops what is not PIM.
    def self.filter_any(proto) = "#{proto} or not (ip or ip6)"

    module_function

    # A first word "capture" is dropped: routescope runs every capture
    # image as IMAGE capture -i IFACE, and the program is pim4r capture.
    def run(argv, out: $stdout, run_id: SecureRandom.hex(8))
      argv = argv.drop(1) if argv.first == 'capture'
      opts = { interface: 'eth0', filter: nil, count: nil, file: nil, protocol: nil }
      OptionParser.new do |o|
        o.banner = 'usage: pim4r capture --protocol pim|igmp [-i IFACE] [-r FILE] [-f FILTER] [-c N]'
        o.on('--protocol NAME', 'pim or igmp: what this capture is of; needed') { opts[:protocol] = _1 }
        o.on('-i', '--interface IFACE', 'where tcpdump captures, eth0 by default') { opts[:interface] = _1 }
        o.on('-r', '--read FILE', 'a pcap file, - for stdin, in place of tcpdump') { opts[:file] = _1 }
        o.on('-f', '--filter EXPR', "tcpdump's filter, the protocol's by default, tagged too") { opts[:filter] = _1 }
        o.on('-c', '--count N', Integer, 'stop after N packets') { opts[:count] = _1 }
      end.parse!(argv)
      raise ArgumentError, "unexpected #{argv.join(' ')}" unless argv.empty?

      proto = selector(opts[:protocol])
      out.sync = true
      only = opts[:filter].nil? && opts[:interface] == 'any' && opts[:file].nil?
      opts[:filter] ||= opts[:interface] == 'any' ? filter_any(proto) : filter(proto)
      io, pid = source(opts)
      # tcpdump writes the pcap header once the interface is open, so the
      # capture line comes after it.
      reader = Pcap.new(io)
      link = Frame::LINKS.fetch(reader.link) { raise ArgumentError, "link type #{reader.link} is not supported" }
      out.puts JSON.generate(capture: { interface: opts[:file] ? nil : opts[:interface], file: opts[:file],
                                        link: link, filter: opts[:filter], unit: 'frame', run: run_id,
                                        protocol: opts[:protocol] })
      seq = 0
      want = opts[:protocol].to_sym
      reader.each do |rec|
        frame = Frame.new(rec.data, link: link, want: want)
        next if only && frame.protocol != want

        seq += 1
        packet = { seq: seq, frame: "#{want}:#{run_id}:#{seq}", time: rec.time.utc.iso8601(6), length: rec.length,
                   hex: rec.data.unpack1('H*'), link: link }.merge(frame.to_h)
        out.puts JSON.generate(packet: packet)
        break if opts[:count] && seq >= opts[:count]
      end
      0
    rescue Pcap::Error, ArgumentError, OptionParser::ParseError, SystemCallError => e
      out.puts JSON.generate(error: e.message)
      1
    ensure
      if pid
        Process.kill('TERM', pid) rescue nil # rubocop:disable Style/RescueModifier
        Process.wait(pid) rescue nil # rubocop:disable Style/RescueModifier
      end
    end

    # The filter's protocol test for --protocol name.
    def selector(name)
      raise ArgumentError, '--protocol is needed: pim or igmp' if name.nil?

      PROTOCOLS.fetch(name) { raise ArgumentError, "--protocol #{name}: pim and igmp are the ones this helper captures" }
    end

    # tcpdump's command. On any, Linux cooked v1 (link type 113).
    def tcpdump(opts)
      link = opts[:interface] == 'any' ? %w[-y LINUX_SLL] : []
      ['tcpdump', '-U', '-n', '-s', '0', *link, '-w', '-', '-i', opts[:interface], *opts[:filter].split]
    end

    def source(opts)
      return [$stdin.binmode, nil] if opts[:file] == '-'
      return [File.open(opts[:file], 'rb'), nil] if opts[:file]

      r, w = IO.pipe
      pid = Process.spawn(*tcpdump(opts), out: w, err: File::NULL)
      w.close
      [r, pid]
    rescue Errno::ENOENT
      raise ArgumentError, 'tcpdump is not installed here'
    end
  end
end

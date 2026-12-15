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
require 'io/wait'
require 'socket'

module PIM
  # The metric of the route the kernel selected, from the producer that
  # put it there: KernelMrib's +metric+ (routescope docs/design/pim-sm.md,
  # "The MRIB adapter": "Metric comes from the producer's API").
  #
  # A producer is asked over its management API, JSON lines on a Unix
  # socket, for its routing table (show.routes), once until #changed:
  #
  # - ospfd (ospfv2), protocol 89 by default: the row for the prefix.
  #   An ext2 route's metric is its type-2 cost; every other route's is
  #   its cost. That is the metric FRR's pimd puts in its own Assert for
  #   the same routes: 110/50 for an E2 route of type-2 cost 50, 110/47
  #   for an E1 route of total cost 47 (docs/kernel.md).
  # - isis4rd (isis), protocol 187: the prefix's row at Level 1 if it has
  #   one, else at Level 2, as isisd installs a prefix both levels reach
  #   (RFC 1142 7.2.12); its metric.
  #
  # Any other producer, a prefix the producer does not list, or a
  # producer that does not answer, is unavailable: nil. #errors says why,
  # for show.rpf.
  #
  #   producers = Producers.new
  #   mrib = KernelMrib.new(metric: producers)
  #   # on a Netlink::Monitor read:
  #   mrib.changed; producers.changed
  class Producers
    OSPFD = '/run/ospfv2/ospfd.sock'
    ISISD = '/run/isis4r/isisd.sock'
    # rtm_protocol to the producer's kind and API socket.
    DEFAULT = { 89 => [:ospfd, OSPFD], 187 => [:isisd, ISISD] }.freeze

    attr_reader :errors

    # producers   rtm_protocol => [kind, socket path], kind :ospfd or :isisd
    # timeout     seconds to wait for an answer
    def initialize(producers = DEFAULT, timeout: 1, connect: ->(path) { UNIXSocket.new(path) })
      @producers = producers
      @timeout = timeout
      @connect = connect
      @tables = {}
      @errors = {}
    end

    # The metric of route (a Netlink::Route), or nil.
    def call(route)
      kind, path = @producers[route.protocol]
      return nil unless kind

      rows = (@tables[route.protocol] ||= table(route.protocol, path))
      rows && self.class.public_send(kind, rows, "#{route.prefix}/#{route.prefix.prefix}")
    end

    # The kernel's routes changed: ask the producers again.
    def changed
      @tables.clear
      self
    end

    # ospfd's show.routes result: { "routes" => [rows] }.
    def self.ospfd(result, prefix)
      row = result.fetch('routes', []).find { _1['prefix'] == prefix } or return nil
      row['path_type'] == 'ext2' ? row['type2_cost'] : row['cost']
    end

    # isis4rd's show.routes result: [rows], each with its level.
    def self.isisd(result, prefix)
      rows = result.select { _1['prefix'] == prefix }
      (rows.find { _1['level'] == 1 } || rows.find { _1['level'] == 2 })&.fetch('metric', nil)
    end

    private

    # The producer's show.routes result, or nil with the error kept.
    def table(protocol, path)
      socket = @connect.call(path)
      socket.write("#{JSON.generate(id: 1, method: 'show.routes', params: {})}\n")
      raise IOError, "no answer in #{@timeout} s" unless socket.wait_readable(@timeout)

      line = socket.gets or raise IOError, 'closed'
      answer = JSON.parse(line)
      raise IOError, answer['error'].to_s if answer.key?('error')

      @errors.delete(protocol)
      answer.fetch('result')
    rescue SystemCallError, IOError, JSON::ParserError, KeyError => e
      @errors[protocol] = "#{path}: #{e.message}"
      nil
    ensure
      socket&.close
    end
  end
end

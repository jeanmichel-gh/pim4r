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

require 'yaml'
require 'ipaddr'
require 'pim/neighbors'
require 'pim/tree'
require 'pim/bsr'
require 'pim/validation'
require 'pim/kernel_mrib'
require 'pim/producers'
require 'igmp/codec'
require 'igmp/query'
require 'igmp/timers'
require 'igmp/validation'

module PIM
  module Daemon
    # pim4rd's file, YAML, every unknown key refused by name
    # (routescope docs/design/pim-sm.md, "Its file"; protocol-conventions
    # part 6). One mapping:
    #
    #   socket: '@pim4rd'              # the API socket; @ is abstract
    #   interfaces:                    # each PIM interface, by name
    #     eth1:
    #       address: 10.0.12.1         # its primary address: needed
    #       dr_priority: 1
    #       hello_period: 30           # seconds (4.11)
    #       holdtime: 105              # 3.5 times hello_period if not given
    #       propagation_delay: 0.5     # the LAN Prune Delay option's (4.3.3)
    #       override_interval: 2.5
    #       point_to_point: false      # an Upstream Neighbor of zero accepted
    #       secondary: [10.0.12.5]     # sent in the Address List
    #       igmp:                      # IGMP on this interface (docs/igmp.md);
    #         version: 3               # true for every default. 3, or 2 (RFC 9776 7.3.1)
    #         older_hosts: true        # v1 and v2 hosts served; false for an SSM-only LAN
    #         robustness: 2            # 8.1
    #         query_interval: 125      # 8.2, seconds
    #         query_response_interval: 10      # 8.3, below query_interval
    #         last_member_query_interval: 1    # 8.8
    #         last_member_query_count: 2       # 8.9; the robustness if not given
    #         startup_query_interval: 31.25    # 8.6; a quarter of query_interval
    #         startup_query_count: 2           # 8.7; the robustness
    #         policy: rfc              # strict or lenient: IGMP::Validation's
    #         max_groups: 0            # groups kept at most; 0 for no limit
    #   addresses: [10.255.0.1]        # this router's other addresses, a
    #                                  # loopback's, which RP(G) may name
    #   static_rps:                    # group range to RP (4.7)
    #     - { group: 224.0.0.0/4, rp: 10.255.0.1, priority: 0 }
    #   candidate_bsr:                 # a candidate BSR (RFC 5059 3.1)
    #     { address: 10.255.0.1, priority: 64, hash_mask_len: 30 }
    #   candidate_rp:                  # a candidate RP (RFC 5059 3.2)
    #     { address: 10.255.0.1, groups: [224.0.0.0/4], priority: 192, holdtime: 150 }
    #   ssm: [232.0.0.0/8]             # the SSM range (4.8)
    #   static_joins:                  # local members, beside IGMP's
    #     - { interface: eth2, group: 232.1.1.1, source: 10.0.99.50 }
    #   spt_switch: first_packet       # or never (4.2.1)
    #   join_prune_period: 60          # t_periodic (4.11)
    #   keepalive_period: 210
    #   register_suppression_time: 60
    #   register_probe_time: 5
    #   assert_time: 180
    #   assert_override_interval: 3
    #   policy: rfc                    # strict or lenient: Validation's
    #   preferences: { 89: 110 }       # rtm_protocol to preference, over
    #                                  # KernelMrib::PREFERENCES
    #   producers:                     # rtm_protocol to the API with its
    #     89: { kind: ospfd, socket: /run/ospfv2/ospfd.sock }   # metric
    #
    # Only interfaces is needed. A value out of range is refused with
    # its key, as is a static join on an interface not listed.
    class Config
      class Error < StandardError; end

      TOP = %w[socket interfaces addresses static_rps candidate_bsr candidate_rp ssm static_joins spt_switch
               join_prune_period
               keepalive_period register_suppression_time register_probe_time assert_time
               assert_override_interval policy preferences producers].freeze
      INTERFACE = %w[address dr_priority hello_period holdtime propagation_delay override_interval point_to_point
                     secondary igmp].freeze
      IGMP_KEYS = %w[version older_hosts robustness query_interval query_response_interval last_member_query_interval
                     last_member_query_count startup_query_interval startup_query_count policy max_groups].freeze
      RP = %w[group rp priority].freeze
      CANDIDATE_BSR = %w[address priority hash_mask_len].freeze
      CANDIDATE_RP = %w[address groups priority holdtime].freeze
      JOIN = %w[interface group source].freeze
      PRODUCER = %w[kind socket].freeze
      KINDS = %w[ospfd isisd].freeze
      DEFAULT_SOCKET = '@pim4rd'

      Interface = Data.define(:name, :address, :dr_priority, :hello_period, :holdtime, :propagation_delay,
                              :override_interval, :point_to_point, :secondary, :igmp)

      attr_reader :socket, :interfaces, :addresses, :static_rps, :candidate_bsr, :candidate_rp, :ssm, :static_joins,
                  :spt_switch,
                  :join_prune_period, :keepalive_period, :register_suppression_time, :register_probe_time,
                  :assert_time, :assert_override_interval, :policy, :preferences, :producers

      def self.load(path)
        new(YAML.safe_load(File.read(path), filename: path) || {})
      rescue Psych::SyntaxError, SystemCallError => e
        raise Error, e.message
      end

      # @name is the abstract namespace, as ldp4rd's.
      def self.socket_path(name)
        name.start_with?('@') ? "\0#{name[1..]}" : name
      end

      def initialize(hash = {})
        raise Error, 'the file is not a YAML mapping' unless hash.is_a?(Hash)

        h = hash.transform_keys(&:to_s)
        refuse(h.keys - TOP, 'key')
        @socket = (h['socket'] || DEFAULT_SOCKET).to_s
        @interfaces = parse_interfaces(h['interfaces'] || raise(Error, 'interfaces is needed'))
        @addresses = list(h, 'addresses').map { address(_1, 'addresses') }
        @static_rps = list(h, 'static_rps').map { parse_rp(_1) }
        @candidate_bsr = h['candidate_bsr'] && parse_candidate_bsr(h['candidate_bsr'])
        @candidate_rp = h['candidate_rp'] && parse_candidate_rp(h['candidate_rp'])
        @ssm = h.key?('ssm') ? list(h, 'ssm').map { prefix(_1, 'ssm') } : nil
        @static_joins = list(h, 'static_joins').map { parse_join(_1) }
        @spt_switch = choice(h, 'spt_switch', Tree::SPT_SWITCH.map(&:to_s))
        @policy = choice(h, 'policy', Validation::POLICIES.map(&:to_s))
        @join_prune_period = number(h, 'join_prune_period', Tree::T_PERIODIC, 1, 18_000)
        @keepalive_period = number(h, 'keepalive_period', Tree::KEEPALIVE_PERIOD, 1, 65_535)
        @register_suppression_time = number(h, 'register_suppression_time', Tree::REGISTER_SUPPRESSION_TIME, 1, 65_535)
        @register_probe_time = number(h, 'register_probe_time', Tree::REGISTER_PROBE_TIME, 1, 65_535)
        @assert_time = number(h, 'assert_time', Tree::ASSERT_TIME, 1, 65_535)
        @assert_override_interval = number(h, 'assert_override_interval', Tree::ASSERT_OVERRIDE_INTERVAL, 1, 65_535)
        @preferences = parse_preferences(h['preferences'] || {})
        @producers = parse_producers(h['producers'] || {})
        check
      end

      # Tree.new's options but rp_set, ssm and mrib.
      def tree_options
        { policy: @policy, period: @join_prune_period, addresses: @addresses, keepalive_period: @keepalive_period,
          register_suppression_time: @register_suppression_time, register_probe_time: @register_probe_time,
          spt_switch: @spt_switch, assert_time: @assert_time, assert_override_interval: @assert_override_interval }
      end

      def to_hash
        { socket: @socket, interfaces: @interfaces.transform_values(&:to_h), addresses: @addresses,
          static_rps: @static_rps, candidate_bsr: @candidate_bsr, candidate_rp: @candidate_rp, ssm: @ssm, static_joins: @static_joins, spt_switch: @spt_switch, policy: @policy,
          join_prune_period: @join_prune_period, keepalive_period: @keepalive_period,
          register_suppression_time: @register_suppression_time, register_probe_time: @register_probe_time,
          assert_time: @assert_time, assert_override_interval: @assert_override_interval,
          preferences: @preferences, producers: @producers.transform_values { |kind, path| { kind: kind, socket: path } } }
      end

      private

      # Tree's and Neighbors' own checks, as errors of the file.
      def check
        unless @assert_override_interval < @assert_time
          raise Error, 'assert_override_interval must be under assert_time (4.11)'
        end
        unless @register_probe_time < @register_suppression_time / 2.0
          raise Error, 'register_probe_time must be under half the register_suppression_time (4.11)'
        end

        [['candidate_bsr', @candidate_bsr], ['candidate_rp', @candidate_rp]].each do |key, c|
          next if c.nil? || own.include?(c[:address])

          raise Error, "#{key}: #{c[:address]} is not one of this router's addresses"
        end
        @static_joins.each do |j|
          next if @interfaces.key?(j[:interface])

          raise Error, "static_joins: #{j[:interface]} is not among the interfaces"
        end
      end

      def parse_interfaces(value)
        raise Error, 'interfaces is a mapping of name to its settings' unless value.is_a?(Hash) && !value.empty?

        value.to_h do |name, v|
          name = name.to_s
          what = "interface #{name}"
          raise Error, "#{what} is a mapping with its address" unless v.is_a?(Hash)

          i = v.transform_keys(&:to_s)
          refuse(i.keys - INTERFACE, "#{what} key")
          # 4.11 gives Hello_Period's default, 30 s, and no largest one.
          # pim4rd's is 18,000 s, so 3.5 times it fits the Holdtime's 16
          # bits.
          hello = number(i, 'hello_period', Neighbors::HELLO_PERIOD, 1, 18_000, what)
          holdtime = number(i, 'holdtime', (3.5 * hello).round, 0, 0xffff, what)

          [name, Interface.new(
            name: name, address: address(i['address'] || raise(Error, "#{what}: address is needed"), what),
            dr_priority: number(i, 'dr_priority', Neighbors::DEFAULT_PRIORITY, 0, 0xffff_ffff, what),
            hello_period: hello, holdtime: holdtime,
            propagation_delay: seconds(i, 'propagation_delay', Neighbors::PROPAGATION_DELAY_DEFAULT, what),
            override_interval: seconds(i, 'override_interval', Neighbors::T_OVERRIDE_DEFAULT, what),
            point_to_point: flag(i, 'point_to_point', what),
            secondary: Array(i['secondary']).map { address(_1, "#{what} secondary") },
            igmp: parse_igmp(i['igmp'], what)
          )]
        end
      end

      # An interface's IGMP: nil when off; true or a mapping when on, its
      # values checked as IGMP::Timers and the codec's fields bound them.
      # A Max Resp Code holds 3174.4 s at most, a QQIC 31744 s (RFC 9776
      # 4.1.1, 4.1.7).
      def parse_igmp(value, what)
        return nil if value.nil? || value == false

        what = "#{what} igmp"
        m = value == true ? {} : mapping(value, what, IGMP_KEYS)
        timers = {
          robustness: number(m, 'robustness', IGMP::Timers::ROBUSTNESS, 1, 255, what),
          query_interval: number(m, 'query_interval', IGMP::Timers::QUERY_INTERVAL, 1, 31_744, what),
          query_response_interval: span(m, 'query_response_interval', IGMP::Timers::QUERY_RESPONSE_INTERVAL, what),
          last_member_query_interval: span(m, 'last_member_query_interval', IGMP::Timers::LAST_MEMBER_QUERY_INTERVAL,
                                           what),
          last_member_query_count: m.key?('last_member_query_count') ? number(m, 'last_member_query_count', nil, 1, 255, what) : nil,
          startup_query_interval: m.key?('startup_query_interval') ? span(m, 'startup_query_interval', nil, what) : nil,
          startup_query_count: m.key?('startup_query_count') ? number(m, 'startup_query_count', nil, 1, 255, what) : nil
        }.compact
        begin
          IGMP::Timers.new(**timers)
        rescue ArgumentError => e
          raise Error, "#{what}: #{e.message}"
        end
        version = number(m, 'version', 3, 2, 3, what)
        carried(timers, version, what)
        policy = (m['policy'] || 'rfc').to_s
        unless IGMP::Validation::POLICIES.map(&:to_s).include?(policy)
          raise Error, "#{what}: policy is #{IGMP::Validation::POLICIES.join(' or ')}, not #{policy.inspect}"
        end

        { version: version, older_hosts: m.key?('older_hosts') ? flag(m, 'older_hosts', what) : true,
          policy: policy.to_sym, max_groups: number(m, 'max_groups', 0, 0, 1_000_000, what), timers: timers }
      end

      # Each time the router puts in its Queries, as the version sends it:
      # the Max Resp Code of its General and its Specific Queries, and in
      # v3 the QQIC. The codec refuses a time no code gives; the file is
      # refused here, before the interface starts, and the codec stays
      # free to build any Query a test asks of it.
      def carried(timers, version, what)
        qi = timers.fetch(:query_interval, IGMP::Timers::QUERY_INTERVAL)
        if version == 3 && !IGMP::Codec.time_code(qi)
          raise Error, "#{what}: query_interval #{qi} s: no QQIC gives it (RFC 9776 4.1.7)"
        end

        { query_response_interval: IGMP::Timers::QUERY_RESPONSE_INTERVAL,
          last_member_query_interval: IGMP::Timers::LAST_MEMBER_QUERY_INTERVAL }.each do |key, default|
          seconds = timers.fetch(key, default)
          IGMP::Query.new(version: version, max_resp: seconds)
        rescue ArgumentError => e
          raise Error, "#{what}: #{key} #{seconds} s: #{e.message}"
        end
      end

      # Seconds a Max Resp Code holds, to the tenth.
      def span(h, key, default, what)
        return default unless h.key?(key)

        n = Float(h[key])
        raise ArgumentError unless n.between?(0.1, 3174.4)

        n
      rescue ArgumentError, TypeError
        raise Error, "#{what}: #{key} #{h[key].inspect} is not seconds from 0.1 to 3174.4"
      end

      def parse_rp(value)
        m = mapping(value, 'static_rps', RP)
        { group: group(m['group'] || raise(Error, 'static_rps: group is needed'), 'static_rps'),
          rp: address(m['rp'] || raise(Error, 'static_rps: rp is needed'), 'static_rps rp'),
          priority: number(m, 'priority', 0, 0, 255, 'static_rps') }
      end

      # RFC 5059's defaults: priority 64 (3.1) and a hash mask length of
      # 30 (4.1) for a C-BSR.
      def parse_candidate_bsr(value)
        m = mapping(value, 'candidate_bsr', CANDIDATE_BSR)
        { address: address(m['address'] || raise(Error, 'candidate_bsr: address is needed'), 'candidate_bsr address'),
          priority: number(m, 'priority', Bsr::BSR_PRIORITY, 0, 255, 'candidate_bsr'),
          hash_mask_len: number(m, 'hash_mask_len', Bsr::HASH_MASK_LEN.fetch(Socket::AF_INET), 0, 32, 'candidate_bsr') }
      end

      # RFC 5059's defaults: every group, 224.0.0.0/4; priority 192 and
      # holdtime 150 (3.2, 4.2). Holdtime 0 is a withdrawal, never one
      # to configure.
      def parse_candidate_rp(value)
        m = mapping(value, 'candidate_rp', CANDIDATE_RP)
        groups = m.key?('groups') ? Array(m['groups']).map { group(_1, 'candidate_rp groups') } : ['224.0.0.0/4']
        raise Error, 'candidate_rp: groups is empty' if groups.empty?

        { address: address(m['address'] || raise(Error, 'candidate_rp: address is needed'), 'candidate_rp address'),
          groups: groups, priority: number(m, 'priority', Bsr::C_RP_PRIORITY, 0, 255, 'candidate_rp'),
          holdtime: number(m, 'holdtime', Bsr::C_RP_HOLDTIME, 1, 0xffff, 'candidate_rp') }
      end

      # This router's addresses: its interfaces', their secondaries, and
      # addresses.
      def own
        @interfaces.values.flat_map { [_1.address, *_1.secondary] } + @addresses
      end

      def parse_join(value)
        m = mapping(value, 'static_joins', JOIN)
        g = group(m['group'] || raise(Error, 'static_joins: group is needed'), 'static_joins')
        raise Error, "static_joins: #{g} is a range, not a group" unless g.end_with?('/32')

        { interface: (m['interface'] || raise(Error, 'static_joins: interface is needed')).to_s, group: g.delete_suffix('/32'),
          source: m['source'] && address(m['source'], 'static_joins source') }.compact
      end

      def parse_preferences(value)
        raise Error, 'preferences is a mapping of rtm_protocol to preference' unless value.is_a?(Hash)

        value.to_h do |k, v|
          [protocol(k, 'preferences'), number({ 'p' => v }, 'p', nil, 0, Codec::U31, "preferences #{k}")]
        end
      end

      def parse_producers(value)
        raise Error, 'producers is a mapping of rtm_protocol to kind and socket' unless value.is_a?(Hash)

        value.to_h do |k, v|
          what = "producers #{k}"
          m = mapping(v, what, PRODUCER)
          kind = m['kind'].to_s
          raise Error, "#{what}: kind is #{KINDS.join(' or ')}, not #{m['kind'].inspect}" unless KINDS.include?(kind)

          [protocol(k, 'producers'), [kind.to_sym, (m['socket'] || raise(Error, "#{what}: socket is needed")).to_s]]
        end
      end

      def mapping(value, what, keys)
        raise Error, "#{what}: #{value.inspect} is not a mapping" unless value.is_a?(Hash)

        m = value.transform_keys(&:to_s)
        refuse(m.keys - keys, "#{what} key")
        m
      end

      def list(h, key)
        v = h[key]
        return [] if v.nil?
        raise Error, "#{key} is a list" unless v.is_a?(Array)

        v
      end

      def address(value, what)
        a = IPAddr.new(value.to_s)
        raise Error, "#{what} #{value.inspect} is not an IPv4 address" unless a.ipv4? && a.prefix == 32

        a.to_s
      rescue IPAddr::Error
        raise Error, "#{what} #{value.inspect} is not an IPv4 address"
      end

      def prefix(value, what)
        a = IPAddr.new(value.to_s)
        raise Error, "#{what} #{value.inspect} is not an IPv4 prefix" unless a.ipv4?

        "#{a}/#{a.prefix}"
      rescue IPAddr::Error
        raise Error, "#{what} #{value.inspect} is not an IPv4 prefix"
      end

      # A multicast group or range, 224.0.0.0/4 or within it.
      def group(value, what)
        p = prefix(value, what)
        raise Error, "#{what} #{value.inspect} is not multicast" unless IPAddr.new('224.0.0.0/4').include?(IPAddr.new(p))

        p
      end

      def protocol(value, what)
        n = Integer(value.to_s)
        raise ArgumentError unless n.between?(0, 255)

        n
      rescue ArgumentError
        raise Error, "#{what}: #{value.inspect} is not an rtm_protocol, 0 to 255"
      end

      def number(h, key, default, low, high, what = nil)
        return default unless h.key?(key)

        n = Integer(h[key])
        raise ArgumentError unless n.between?(low, high)

        n
      rescue ArgumentError, TypeError
        raise Error, "#{[what, key].compact.join(': ')} #{h[key].inspect} is not a whole number from #{low} to #{high}"
      end

      def seconds(h, key, default, what)
        return default unless h.key?(key)

        n = Float(h[key])
        raise ArgumentError unless n.between?(0, 65.535)

        n
      rescue ArgumentError, TypeError
        raise Error, "#{what}: #{key} #{h[key].inspect} is not seconds from 0 to 65.535"
      end

      def flag(h, key, what)
        v = h.fetch(key, false)
        raise Error, "#{what}: #{key} is true or false, not #{v.inspect}" unless [true, false].include?(v)

        v
      end

      def choice(h, key, values)
        v = (h[key] || values.first).to_s
        raise Error, "#{key} is #{values.join(' or ')}, not #{v.inspect}" unless values.include?(v)

        v.to_sym
      end

      def refuse(keys, what)
        raise Error, "unknown #{what} #{keys.join(', ')}" unless keys.empty?
      end
    end
  end
end

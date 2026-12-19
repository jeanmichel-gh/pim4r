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

require 'ipaddr'
require 'igmp/query'
require 'igmp/report'
require 'igmp/v3_report'

module IGMP
  # Every receive rule, in one place (routescope
  # docs/design/protocol-conventions.md, part 2, and amendment 2; the
  # table of docs/design/igmp.md, "IGMP::Validation").
  #
  # It runs only on what was received. Building and encoding are never
  # checked. A finding names what the sender did, the section, and the
  # action the RFC asks of the receiver:
  #
  #   :discard        act on nothing in the message: its checksum is bad
  #   :ignore         act on nothing in the message: the RFC says to
  #                   ignore it
  #   :ignore_record  act as if the group record were not there, and go
  #                   on with the others (RFC 9776 4.2.13; RFC 4604 3.1)
  #   :ignore_data    act as if the octets were not there: auxiliary or
  #                   additional data
  #   :accept         go on as if it were right
  #   :warn           log a warning, rate-limited; nothing else changes
  #   :default        use the default value in place of the field's
  #   :record         count and log it; the RFC fixes no action
  #
  # Most rules need what only the receiver knows. Each is checked only
  # when the caller gives it:
  #
  #   src:           the IP source address
  #   dst:           the IP destination address
  #   router_alert:  true or false: whether the IP header had the Router
  #                  Alert option
  #   subnets:       the receiving interface's prefixes, "10.3.0.0/24"
  #   ssm:           the SSM range, prefixes such as "232.0.0.0/8"
  #   version:       the router's configured IGMP version, 3 or 2
  #   role:          :router (the default) or :host, for 9.1's rules on
  #                  Queries a host receives
  module Validation
    Finding = Struct.new(:name, :action, :reason, :entry, :escalate) do
      def to_s
        "#{name}: #{reason} (#{action}#{" #{entry}" if entry})"
      end
    end

    # name => [action, section, escalate]. escalate is what :strict may
    # do instead, only where the RFC leaves the choice open. A rule with
    # variants by message has its default here, and the variant where
    # the finding is made.
    RULES = {
      bad_checksum: [:discard, 'RFC 9776 4.1.2, 4.2.2; RFC 2236 2.3'],
      unknown_type: [:ignore, 'RFC 9776 4'],
      bad_query_length: [:ignore, 'RFC 9776 7.1'],
      truncated: [:discard, 'RFC 9776 4.1, 4.2; RFC 2236 2'],
      bad_length: [:record, 'RFC 9776 4.1.8, 4.2.4'],
      additional_data: [:ignore_data, 'RFC 9776 4.1.10, 4.2.12; RFC 2236 2.5'],
      unknown_record_type: [:ignore_record, 'RFC 9776 4.2.13'],
      aux_data: [:ignore_data, 'RFC 9776 4.2.7, 4.2.11'],
      no_router_alert: [:accept, 'RFC 9776 9.2, 9.3', :discard],
      general_query_not_all_systems: [:ignore, 'RFC 9776 9.1'],
      off_subnet_source: [:accept, 'RFC 9776 9.2, 9.3', :discard],
      zero_source: [:accept, 'RFC 9776 4.2.14, 9.2, 9.3'],
      ssm_exclude: [:ignore_record, 'RFC 4604 3.1'],
      ssm_old_version: [:ignore, 'RFC 4604 3.5, 3.7'],
      old_querier: [:warn, 'RFC 9776 7.3.1; RFC 4604 3.6'],
      newer_querier: [:warn, 'RFC 9776 7.3.1'],
      qrv_zero: [:default, 'RFC 9776 4.1.6'],
      qqi_zero: [:default, 'RFC 9776 4.1.7, 8.2']
    }.freeze

    # no_router_alert's variants. A v1 Report is accepted under every
    # policy: the hosts of RFC 1112 send no Router Alert, and 9.2's
    # defense "breaks backwards compatibility" with them. A host
    # SHOULD ignore a v2 or v3 Query without one (9.1).
    V1_REPORT_WITHOUT_RA = [:accept, 'RFC 9776 9.2'].freeze
    QUERY_WITHOUT_RA_AT_A_HOST = [:ignore, 'RFC 9776 9.1'].freeze

    # The receive policies (amendment 2):
    #   :rfc      each finding's action
    #   :lenient  the same effect on the receiver as :rfc; the caller
    #             logs and keeps every finding
    #   :strict   a finding the RFC leaves open escalates to its escalate
    #             action; every other as :rfc. Only section 9's two
    #             Report defenses do: the Router Alert and the source's
    #             subnet. 0.0.0.0 stays accepted (9.2, 9.3).
    POLICIES = %i[rfc strict lenient].freeze

    # The actions that drop the whole message.
    DROP = %i[discard ignore].freeze

    # 232/8, the range IANA gives SSM (RFC 4604 section 2), the default
    # a caller passes as ssm: unless configured otherwise (section 3).
    SSM = ['232.0.0.0/8'].freeze

    module_function

    def finding(name, why, entry: nil, rule: nil)
      action, section, escalate = rule || RULES.fetch(name)
      Finding.new(name, action, "#{why} (#{section})", entry, escalate)
    end

    # What a finding does under a policy.
    def action(finding, policy = :rfc)
      raise ArgumentError, "unknown policy #{policy.inspect}" unless POLICIES.include?(policy)

      policy == :strict && finding.escalate ? finding.escalate : finding.action
    end

    # True when a finding drops the whole message under the policy.
    def drop?(findings, policy = :rfc)
      findings.any? { _1.entry.nil? && DROP.include?(action(_1, policy)) }
    end

    # The group records a receiver acts on under the policy: none when
    # the policy drops the Report, else those no finding ignores.
    def records(message, findings, policy = :rfc)
      return [] if !message.is_a?(V3Report) || drop?(findings, policy)

      ignored = findings.select { action(_1, policy) == :ignore_record }.map(&:entry)
      message.records.each_with_index.reject { |_, i| ignored.include?("record #{i}") }.map(&:first)
    end

    # The findings for a received message.
    def check(message, src: nil, dst: nil, router_alert: nil, subnets: nil, ssm: nil, version: nil, role: :router)
      raise ArgumentError, "role #{role.inspect} is not :router or :host" unless %i[router host].include?(role)

      ctx = { src: src, dst: dst, router_alert: router_alert, version: version, role: role,
              subnets: subnets && Array(subnets).map { IPAddr.new(_1.to_s) },
              ssm: ssm && Array(ssm).map { IPAddr.new(_1.to_s) } }
      found = []
      return unknown(message, found) if message.is_a?(Message::Unknown)

      found << finding(:bad_checksum, format('checksum 0x%04x', message.checksum)) unless message.checksum_ok?
      found << finding(:additional_data, "#{message.trailer.bytesize} octets after the message") unless message.trailer.empty?
      case message
      when Query then query(message, ctx, found)
      when Report, Leave then old_report(message, ctx, found)
      when V3Report then v3_report(message, ctx, found)
      end
      found
    end

    def unknown(message, found)
      if message.type == Query::CODE && message.length.between?(9, 11)
        found << finding(:bad_query_length, "a Query of #{message.length} octets")
      elsif Message::REGISTRY.key?(message.type)
        found << finding(:truncated, "a #{message.title} of #{message.length} octets, too short for its fields")
      else
        found << finding(:unknown_type, format('type 0x%<t>02x', t: message.type))
      end
    end

    def query(message, ctx, found)
      if message.version == 3 && message.number_of_sources != message.sources.size
        found << finding(:bad_length, "Number of Sources #{message.number_of_sources}, #{message.sources.size} there")
      end
      return host_query(message, ctx, found) if ctx[:role] == :host

      querier_version(message, ctx, found)
      return unless message.version == 3

      found << finding(:qrv_zero, 'QRV 0') if message.qrv.zero?
      found << finding(:qqi_zero, 'QQIC 0') if message.qqic.zero?
    end

    # 7.3.1: a router configured for v3 warns of a v1 Query or a v2
    # General Query; one in v2 mode of a v3 Query.
    def querier_version(message, ctx, found)
      case ctx[:version]
      when 3
        old = message.version == 1 || (message.version == 2 && message.kind == :general)
        found << finding(:old_querier, "a v#{message.version} Query, configured v3") if old
      when 2
        found << finding(:newer_querier, 'a v3 Query, configured v2') if message.version == 3
      end
    end

    def host_query(message, ctx, found)
      if ctx[:router_alert] == false && message.version >= 2
        found << finding(:no_router_alert, "a v#{message.version} Query without the Router Alert",
                         rule: QUERY_WITHOUT_RA_AT_A_HOST)
      end
      return unless ctx[:dst] && message.kind == :general && IPAddr.new(ctx[:dst]) != IPAddr.new(Message::ALL_SYSTEMS)

      found << finding(:general_query_not_all_systems, "a General Query to #{ctx[:dst]}")
    end

    # 9.2 and 9.3 for every Report and Leave a router receives.
    def source(message, ctx, found)
      if ctx[:router_alert] == false
        v1 = message.is_a?(Report) && message.version == 1
        found << finding(:no_router_alert, "a #{message.title} without the Router Alert",
                         rule: v1 ? V1_REPORT_WITHOUT_RA : nil)
      end
      return unless ctx[:src]

      src = IPAddr.new(ctx[:src])
      return found << finding(:zero_source, "a #{message.title} from 0.0.0.0") if src.to_i.zero?
      return unless ctx[:subnets] && ctx[:subnets].none? { _1.include?(src) }

      found << finding(:off_subnet_source, "a #{message.title} from #{ctx[:src]}, on none of the interface's subnets")
    end

    def old_report(message, ctx, found)
      return if ctx[:role] == :host

      source(message, ctx, found)
      return unless ctx[:ssm] && ssm?(message.group, ctx)

      found << finding(:ssm_old_version, "a #{message.title} for #{message.group}, in the SSM range")
    end

    def v3_report(message, ctx, found)
      return if ctx[:role] == :host

      source(message, ctx, found)
      if message.number_of_records != message.records.size
        found << finding(:bad_length, "Number of Group Records #{message.number_of_records}, #{message.records.size} there")
      end
      message.records.each_with_index { record(_1, "record #{_2}", ctx, found) }
    end

    def record(record, at, ctx, found)
      found << finding(:unknown_record_type, "record type #{record.code}", entry: at) unless record.known?
      found << finding(:aux_data, "#{record.aux.bytesize} octets of auxiliary data", entry: at) unless record.aux.empty?
      return unless ctx[:ssm] && %i[is_ex to_ex].include?(record.type) && ssm?(record.group, ctx)

      found << finding(:ssm_exclude, "#{record.type.upcase} for #{record.group}, in the SSM range", entry: at)
    end

    def ssm?(group, ctx)
      a = IPAddr.new(group)
      ctx[:ssm].any? { _1.include?(a) }
    end
  end
end

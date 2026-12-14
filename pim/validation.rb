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
require 'pim/hello'
require 'pim/register'
require 'pim/register_stop'
require 'pim/join_prune'
require 'pim/bootstrap'
require 'pim/assert'
require 'pim/candidate_rp_adv'

module PIM
  # Every receive rule, in one place (routescope
  # docs/design/protocol-conventions.md, part 2, and amendment 2; the
  # table of docs/design/pim-sm.md, "PIM::Validation").
  #
  # It runs only on what was received. Building and encoding are never
  # checked. A finding names what the sender got wrong, the section, and
  # the action the RFC asks of the receiver:
  #
  #   :discard           act on nothing in the message
  #   :discard_silently  the same, and log nothing: a spoof (4.4.2)
  #   :register_stop     answer the Register with a Register-Stop, and
  #                      forward nothing from it (4.4.2, 4.8.1)
  #   :ignore_entry      act as if the source list entry were not there,
  #                      and go on with the rest (4.5.1, 4.8.1, 4.9.5)
  #   :ignore            act as if the field or option were not there
  #   :keep_first        act on the entries the message holds
  #   :accept            go on as if the field were right
  #   :record            count and log it; the RFC fixes no action
  #
  # Most rules need what only the router knows. Each is checked only
  # when the caller gives it:
  #
  #   src:       the IP source address; with dst:, the IPv6 checksum
  #   dst:       the IP destination address
  #   neighbor:  true when there is Hello state for src: on the ingress
  #              interface, false when not
  #   own:       the router's own addresses
  #   rp:        RP(G): anything that answers call(group), the group an
  #              address in text, with the RP's address, or nil when the
  #              router has no RP for it
  #   ssm:       the SSM range, prefixes such as "232.0.0.0/8" (4.8)
  module Validation
    Finding = Struct.new(:name, :action, :reason, :entry, :escalate) do
      def to_s
        "#{name}: #{reason} (#{action}#{" #{entry}" if entry})"
      end
    end

    # name => [action, section, escalate]. escalate is what :strict may
    # do instead, only where the RFC leaves the choice open.
    RULES = {
      bad_checksum: [:discard, 'RFC 7761 4.9'],
      register_checksum_whole: [:accept, 'RFC 7761 4.9.3', :discard],
      bad_version: [:discard, 'RFC 7761 4.9'],
      unknown_type: [:discard, 'RFC 7761 4.9'],
      wrong_destination: [:discard, 'RFC 7761 4.9'],
      bad_length: [:record, 'RFC 7761 4.9, 4.9.2, 4.9.5'],
      not_a_neighbor: [:discard, 'RFC 7761 4.3.1, 4.6; RFC 5059 3.1.3'],
      rp_mismatch: [:ignore_entry, 'RFC 7761 4.5.1'],
      register_not_for_me: [:discard_silently, 'RFC 7761 4.4.2'],
      register_not_rp: [:register_stop, 'RFC 7761 4.4.2'],
      ssm_shared_tree: [:ignore_entry, 'RFC 7761 4.8.1'],
      ssm_register: [:register_stop, 'RFC 7761 4.8.1'],
      too_many_prunes: [:keep_first, 'RFC 7761 4.9.5'],
      deprecated_option: [:ignore, 'RFC 7761 4.9.2'],
      border_bit: [:ignore, 'RFC 7761 4.9.3'],
      bad_source_mask: [:discard, 'RFC 7761 4.9.1'],
      wildcard_without_rpt: [:record, 'RFC 7761 4.9.1'],
      mixed_families: [:ignore_entry, 'RFC 7761 4.9.5'],
      undefined_combination: [:record, 'RFC 7761 4.9.5.1'],
      null_register_checksum: [:discard, 'RFC 7761 4.9.3'],
      crp_no_prefix: [:record, 'RFC 5059 4.2']
    }.freeze

    # The receive policies (amendment 2):
    #   :rfc      each finding's action
    #   :lenient  the same effect on the router as :rfc; the caller logs
    #             and keeps every finding
    #   :strict   a finding the RFC leaves open escalates to its escalate
    #             action; every other as :rfc
    POLICIES = %i[rfc strict lenient].freeze

    # Where each type goes (4.9's table; RFC 5059 4 and 3.5.2 for
    # Bootstrap, which may be unicast to a neighbor).
    MULTICAST = [Hello, JoinPrune, Assert].freeze
    UNICAST = [Register, RegisterStop, CandidateRpAdv].freeze
    ALL_PIM_ROUTERS = [Message::ALL_PIM_ROUTERS, Message::ALL_PIM_ROUTERS6].map { IPAddr.new(_1) }.freeze
    MULTICAST_RANGES = [IPAddr.new('224.0.0.0/4'), IPAddr.new('ff00::/8')].freeze

    # PIM-DM's types, which a PIM-SM router does not recognize (4.9).
    DENSE = { 6 => 'Graft', 7 => 'Graft-Ack' }.freeze

    module_function

    def finding(name, why, entry: nil)
      action, section, escalate = RULES.fetch(name)
      Finding.new(name, action, "#{why} (#{section})", entry, escalate)
    end

    # What a finding does under a policy.
    def action(finding, policy = :rfc)
      raise ArgumentError, "unknown policy #{policy.inspect}" unless POLICIES.include?(policy)

      policy == :strict && finding.escalate ? finding.escalate : finding.action
    end

    # True when a finding drops the whole message under the policy.
    def discard?(findings, policy = :rfc)
      findings.any? { %i[discard discard_silently].include?(action(_1, policy)) }
    end

    # The findings for a received message.
    def check(message, src: nil, dst: nil, neighbor: nil, own: nil, rp: nil, ssm: nil)
      ctx = { src: src, dst: dst, neighbor: neighbor, own: own && Array(own).map { IPAddr.new(_1.to_s) },
              rp: rp, ssm: ssm && Array(ssm).map { _1.is_a?(IPAddr) ? _1 : IPAddr.new(_1.to_s) } }
      found = []
      header(message, ctx, found)
      return found if message.is_a?(Message::Unknown)

      checksum(message, ctx, found)
      destination(message, ctx, found)
      found << finding(:bad_length, "#{message.trailer.bytesize} octets after the message") unless message.trailer.empty?
      case message
      when Hello then hello(message, found)
      when Register then register(message, ctx, found)
      when JoinPrune then join_prune(message, ctx, found)
      when Assert then neighbor(message, ctx, found)
      when Bootstrap then bootstrap(message, ctx, found)
      when CandidateRpAdv then candidate_rp(message, found)
      end
      found
    end

    def header(message, _ctx, found)
      found << finding(:bad_version, "version #{message.version}") unless message.version == Message::VERSION
      return unless message.is_a?(Message::Unknown)

      if Message::REGISTRY.key?(message.type)
        found << finding(:bad_length, "a #{Message::REGISTRY[message.type].title} of #{message.length} octets, " \
                                      'too short for its fields')
      else
        what = DENSE[message.type] ? "type #{message.type}, PIM-DM's #{DENSE[message.type]}" : "type #{message.type}"
        found << finding(:unknown_type, what)
      end
    end

    # 4.9. Over IPv6 only with src: and dst:. A Register's checksum is
    # over its first 8 octets; one over the whole message is accepted
    # (4.9.3).
    def checksum(message, ctx, found)
      src, dst = ctx.values_at(:src, :dst)
      v6 = src ? Codec.ipv6?(src) : message.ipv6?
      return if v6 && !(src && dst)

      addresses = v6 ? { src: src, dst: dst } : {}
      return if message.checksum_ok?(**addresses)

      if message.is_a?(Register) && message.checksum_ok?(**addresses, whole: true)
        return found << finding(:register_checksum_whole, 'the checksum covers the whole Register')
      end

      found << finding(:bad_checksum, format('checksum 0x%04x', message.given_checksum || 0))
    end

    def destination(message, ctx, found)
      return unless ctx[:dst]

      dst = IPAddr.new(ctx[:dst])
      all = ALL_PIM_ROUTERS.any? { _1 == dst }
      wrong = if MULTICAST.any? { message.is_a?(_1) } then !all
              elsif UNICAST.any? { message.is_a?(_1) } then MULTICAST_RANGES.any? { _1.include?(dst) }
              else !all && MULTICAST_RANGES.any? { _1.include?(dst) }
              end
      found << finding(:wrong_destination, "a #{message.class.title} to #{ctx[:dst]}") if wrong
    end

    def hello(message, found)
      message.options.each_with_index do |o, i|
        found << finding(:deprecated_option, 'option 18', entry: "option #{i}") if o.type == 18
        if o.type.nil?
          found << finding(:bad_length, "#{o.value.bytesize} octets, too few for an option", entry: "option #{i}")
        elsif o.to_hash.key?(:length)
          found << finding(:bad_length, "option #{o.type} says #{o.length} octets, has #{o.value_size}", entry: "option #{i}")
        elsif o.is_a?(Option::Unknown) && Option::REGISTRY.key?(o.type)
          found << finding(:bad_length, "#{Option::REGISTRY[o.type].title} of #{o.length} octets", entry: "option #{i}")
        end
      end
    end

    def neighbor(message, ctx, found)
      return unless ctx[:neighbor] == false

      found << finding(:not_a_neighbor, "a #{message.class.title} from #{ctx[:src] || 'a router'} with no Hello state")
    end

    # 4.4.2 and 4.8.1, at the RP; 4.9.3's B bit and Null-Register.
    def register(message, ctx, found)
      found << finding(:border_bit, 'the Border bit is set') if message.border?
      if message.null? && message.inner_checksum_ok? == false
        found << finding(:null_register_checksum, "the Null-Register's IPv4 header checksum is wrong")
      end
      g = message.inner_group
      if g && ctx[:ssm] && in_ssm?(g, ctx)
        found << finding(:ssm_register, "a Register for #{g}, in the SSM range")
      end
      return unless ctx[:dst] && ctx[:own]

      dst = IPAddr.new(ctx[:dst])
      return found << finding(:register_not_for_me, "a Register to #{ctx[:dst]}") unless ctx[:own].include?(dst)
      return unless g && ctx[:rp]

      rp = ctx[:rp].call(g)
      return if rp && IPAddr.new(rp.to_s) == dst

      found << finding(:register_not_rp, "a Register for #{g} to #{ctx[:dst]}, RP(G) is #{rp || 'none'}")
    end

    def join_prune(message, ctx, found)
      neighbor(message, ctx, found)
      if message.num_groups != message.groups.size
        found << finding(:bad_length, "Num groups #{message.num_groups}, #{message.groups.size} in the message")
      end
      message.groups.each_with_index { group_set(message, _1, "group #{_2}", ctx, found) }
    end

    def group_set(message, set, at, ctx, found)
      if set.joined_count != set.joins.size
        found << finding(:bad_length, "#{set.joined_count} joined sources, #{set.joins.size} there", entry: at)
      end
      if set.pruned_count > set.prunes.size
        found << finding(:too_many_prunes, "#{set.pruned_count} pruned sources, #{set.prunes.size} there", entry: at)
      end
      family = message.upstream.family
      g = set.group
      entries = set.joins.each_with_index.map { [:join, _1, "#{at} join #{_2}"] } +
                set.prunes.each_with_index.map { [:prune, _1, "#{at} prune #{_2}"] }
      if g.family != family
        found << finding(:mixed_families, "group of family #{g.family}, upstream #{family}", entry: at)
      end
      entries.each do |kind, s, where|
        source_entry(kind, s, g, family, where, ctx, found)
      end
      combinations(set, at, found)
    end

    def source_entry(kind, source, group, family, where, ctx, found)
      if source.family != family
        return found << finding(:mixed_families, "source of family #{source.family}, upstream #{family}", entry: where)
      end
      if source.mask_len != source.full_length
        found << finding(:bad_source_mask, "source mask length #{source.mask_len}", entry: where)
      end
      found << finding(:wildcard_without_rpt, 'W set, R clear', entry: where) if source.kind == :wc_without_rpt
      return unless group.readable?

      shared = %i[star_g sg_rpt].include?(source.kind)
      if shared && ctx[:ssm] && in_ssm?(group.address, ctx)
        found << finding(:ssm_shared_tree, "a #{label(source)} entry for #{group.address}, in the SSM range", entry: where)
      end
      return unless kind == :join && source.kind == :star_g && ctx[:rp] && source.readable?

      rp = ctx[:rp].call(group.address)
      return if rp.nil? || IPAddr.new(rp.to_s) == IPAddr.new(source.address)

      found << finding(:rp_mismatch, "Join(*,G) names RP #{source.address}, RP(G) is #{rp}", entry: where)
    end

    # The "no" cells of 4.9.5.1's table, and more than one (*,G) entry.
    def combinations(set, at, found)
      by = ->(list, kind) { list.select { _1.kind == kind }.map(&:encode) }
      stars = by.(set.joins, :star_g).size + by.(set.prunes, :star_g).size
      found << finding(:undefined_combination, "#{stars} (*,G) entries", entry: at) if stars > 1
      { sg_rpt: '(S,G,rpt)', sg: '(S,G)' }.each do |kind, name|
        both = by.(set.joins, kind).map { _1.byteslice(4..) } & by.(set.prunes, kind).map { _1.byteslice(4..) }
        found << finding(:undefined_combination, "Join and Prune #{name} for one source", entry: at) unless both.empty?
      end
    end

    def bootstrap(message, ctx, found)
      neighbor(message, ctx, found)
      message.ranges.each_with_index do |r, i|
        next if r.frag_rp_count == r.rps.size

        found << finding(:bad_length, "Frag RP Cnt #{r.frag_rp_count}, #{r.rps.size} RPs there", entry: "range #{i}")
      end
    end

    def candidate_rp(message, found)
      found << finding(:crp_no_prefix, 'Prefix Count 0') if message.prefix_count.zero?
      return if message.prefix_count == message.groups.size

      found << finding(:bad_length, "Prefix Count #{message.prefix_count}, #{message.groups.size} groups there")
    end

    def in_ssm?(group, ctx)
      a = IPAddr.new(group.to_s)
      ctx[:ssm].any? { _1.family == a.family && _1.include?(a) }
    end

    def label(source)
      source.kind == :star_g ? '(*,G)' : '(S,G,rpt)'
    end
  end
end

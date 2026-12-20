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
require 'igmp/codec'
require 'igmp/message'
require 'igmp/query'
require 'igmp/report'
require 'igmp/v3_report'
require 'igmp/validation'

module IGMP
  # The catalog of crafted messages, as PIM::Fault (routescope
  # docs/design/protocol-conventions.md, part 3; docs/design/igmp.md,
  # "IGMP::Fault and IGMP::Behaviour"). An injector sends each one to a
  # receiver and checks what it did against what the RFCs expect.
  #
  # Each entry is built from a peer to a receiver on one LAN. All but the
  # one wrong thing is what a correct host or router sends, so each entry
  # makes one Validation finding, the one it names. What the RFCs expect,
  # and where they say so, is that finding's rule (Validation::RULES), or
  # the variant the entry names.
  #
  # IGMP's faults are also in the IP header: the Router Alert, the
  # source, the destination. So an entry gives the whole packet, not the
  # message alone.
  #
  #   Fault.build(:bad_checksum, peer: '10.1.0.9', receiver: '10.1.0.1')   # => a Message
  #   Fault.packet(:bad_checksum, peer: ..., receiver: ...)                 # => an IPv4 packet
  #   Fault.context(:bad_checksum, peer: ..., receiver: ...)                # => Validation.check's keywords
  #
  # The receiver is a v3 router on the peer's /24, with 232/8 as its SSM
  # range, unless an entry says otherwise. Two entries are for a host,
  # role :host: a router makes no finding of them.
  module Fault
    G = '239.1.1.1'
    SSM_G = '232.1.1.1'
    S = '10.9.9.9'
    # An address off the LAN.
    OTHER = '10.99.0.8'
    ROUTER_ALERT = "\x94\x04\x00\x00".b

    # Each entry: [name, finding, description, a block (peer, receiver)
    # that builds the message], then options:
    #
    #   src:          where it comes from, when not the peer
    #   dst:          where it goes, when not where its type goes
    #   router_alert: false for a packet without the Router Alert
    #   context:      what Validation is told of the receiver, over the
    #                 defaults: version: 2, role: :host
    #   rule:         the finding's variant, [action, section], when
    #                 not RULES' (Validation's V1_REPORT_WITHOUT_RA and
    #                 QUERY_WITHOUT_RA_AT_A_HOST)
    CATALOG = [
      [:bad_checksum, :bad_checksum, 'a v3 Report whose checksum is 0x1234',
       ->(_p, _r) { V3Report.new(records: [{ type: :to_ex, group: G }], checksum: 0x1234) }],
      [:unknown_type, :unknown_type, 'a message of type 0x30, which IGMP does not define',
       ->(_p, _r) { Message.new(type: 0x30, body: ''.b) }, { dst: Message::ALL_SYSTEMS }],
      [:bad_query_length, :bad_query_length, 'a Query of 10 octets, which no version has',
       ->(_p, _r) { Message.new(type: Query::CODE, code: 100, body: "\x00".b * 6) }, { dst: Message::ALL_SYSTEMS }],
      [:truncated, :truncated, 'a v3 Report of 6 octets, cut before its Number of Group Records',
       ->(_p, _r) { Message.new(type: V3Report::CODE, body: "\x00\x00".b) }],
      [:query_source_count, :bad_length, 'a v3 Query whose Number of Sources is 5, with 1 there',
       ->(_p, _r) { Query.new(version: 3, max_resp: 1.0, group: G, number_of_sources: 5, sources: [S]) }, { dst: G }],
      [:report_record_count, :bad_length, 'a v3 Report whose Number of Group Records is 3, with 1 there',
       ->(_p, _r) { V3Report.new(number_of_records: 3, records: [{ type: :to_ex, group: G }]) }],
      [:additional_data, :additional_data, 'a v2 Report with 4 octets after its fields',
       ->(_p, _r) { Report.new(version: 2, group: G, trailer: "\x00".b * 4) }],
      [:unknown_record_type, :unknown_record_type, 'a v3 Report with a record of type 9',
       ->(_p, _r) { V3Report.new(records: [{ type: 9, group: G }, { type: :to_ex, group: '239.1.1.2' }]) }],
      [:aux_data, :aux_data, 'a v3 Report whose record has 4 octets of auxiliary data',
       ->(_p, _r) { V3Report.new(records: [{ type: :to_ex, group: G, aux: "\x00".b * 4 }]) }],
      [:no_router_alert, :no_router_alert, 'a v3 Report without the Router Alert',
       ->(_p, _r) { V3Report.new(records: [{ type: :to_ex, group: G }]) }, { router_alert: false }],
      [:v1_report_without_router_alert, :no_router_alert, 'a v1 Report without the Router Alert, as RFC 1112 hosts send',
       ->(_p, _r) { Report.new(version: 1, group: G) }, { router_alert: false, rule: Validation::V1_REPORT_WITHOUT_RA }],
      [:off_subnet_source, :off_subnet_source, "a v3 Report from #{OTHER}, on none of the receiver's subnets",
       ->(_p, _r) { V3Report.new(records: [{ type: :to_ex, group: G }]) }, { src: OTHER }],
      [:zero_source, :zero_source, 'a v3 Report from 0.0.0.0',
       ->(_p, _r) { V3Report.new(records: [{ type: :to_ex, group: G }]) }, { src: '0.0.0.0' }],
      [:ssm_exclude, :ssm_exclude, "a v3 Report's TO_EX for #{SSM_G}, in the SSM range",
       ->(_p, _r) { V3Report.new(records: [{ type: :to_ex, group: SSM_G }]) }],
      [:ssm_old_version, :ssm_old_version, "a v2 Report for #{SSM_G}, in the SSM range",
       ->(_p, _r) { Report.new(version: 2, group: SSM_G) }],
      [:old_querier, :old_querier, 'a v2 General Query, to a router configured for v3',
       ->(_p, _r) { Query.new(version: 2, max_resp: 10.0) }],
      [:newer_querier, :newer_querier, 'a v3 General Query, to a router configured for v2',
       ->(_p, _r) { Query.new(version: 3, max_resp: 10.0) }, { context: { version: 2 } }],
      [:qrv_zero, :qrv_zero, 'a v3 General Query with QRV 0', ->(_p, _r) { Query.new(version: 3, max_resp: 10.0, qrv: 0) }],
      [:qqi_zero, :qqi_zero, 'a v3 General Query with QQIC 0', ->(_p, _r) { Query.new(version: 3, max_resp: 10.0, qqic: 0) }],
      [:general_query_not_all_systems, :general_query_not_all_systems, 'a v3 General Query to 224.0.0.2, at a host',
       ->(_p, _r) { Query.new(version: 3, max_resp: 10.0) }, { dst: Message::ALL_ROUTERS, context: { role: :host } }],
      [:query_without_router_alert, :no_router_alert, 'a v3 General Query without the Router Alert, at a host',
       ->(_p, _r) { Query.new(version: 3, max_resp: 10.0) },
       { router_alert: false, context: { role: :host }, rule: Validation::QUERY_WITHOUT_RA_AT_A_HOST }]
    ].freeze

    module_function

    def names = CATALOG.map(&:first)

    # The entries, as Hashes, with the finding's action and section.
    def catalog
      CATALOG.map do |name, finding, description, build, opts|
        opts ||= {}
        action, rfc, escalate = opts[:rule] || Validation::RULES.fetch(finding)
        { name: name, finding: finding, description: description, action: action, escalate: escalate, rfc: rfc,
          build: build, src: opts[:src], dst: opts[:dst], router_alert: opts.fetch(:router_alert, true),
          context: opts.fetch(:context, {}) }
      end
    end

    def entry(name)
      catalog.find { _1[:name] == name.to_sym } or
        raise ArgumentError, "unknown fault #{name.inspect}, see IGMP::Fault::CATALOG"
    end

    # The receivers an entry is for: :router, or :host.
    def role(name) = entry(name)[:context].fetch(:role, :router)

    def build(name, peer:, receiver:)
      entry(name)[:build].call(peer.to_s, receiver.to_s)
    end

    # Where the entry comes from: its own src:, else the peer.
    def source(name, peer:) = entry(name)[:src] || peer.to_s

    # Where the entry goes: its own dst:, else where its type goes
    # (RFC 9776 4.1.12, 4.2.15; RFC 2236 9): a v3 Report to 224.0.0.22,
    # a v1 or v2 Report to its group, a General Query to 224.0.0.1, a
    # specific one to its group.
    def destination(name, peer: '10.1.0.9', receiver: '10.1.0.1')
      e = entry(name)
      return e[:dst] if e[:dst]

      to(build(name, peer: peer, receiver: receiver))
    end

    # Where a message of its type goes: a v3 Report, or a message of no
    # known type, to 224.0.0.22; a v1 or v2 Report to its group; a
    # General Query to 224.0.0.1, a specific one to its group; a Leave
    # to 224.0.0.2.
    def to(message)
      case message
      when V3Report, Message::Unknown then Message::ALL_V3_ROUTERS
      when Report then message.group
      when Query then message.group == '0.0.0.0' ? Message::ALL_SYSTEMS : message.group
      else Message::ALL_ROUTERS
      end
    end

    # The receiver's subnet: its /24, the peer's.
    def subnet(receiver) = "#{IPAddr.new(receiver.to_s).mask(24)}/24"

    # What Validation is told of the receiver of an entry.
    def context(name, peer:, receiver:)
      e = entry(name)
      { src: source(name, peer: peer), dst: destination(name, peer: peer, receiver: receiver),
        router_alert: e[:router_alert], subnets: [subnet(receiver)], ssm: Validation::SSM, version: 3,
        role: :router }.merge(e[:context])
    end

    # The whole IPv4 packet: the header with TTL 1, protocol 2, the
    # Router Alert unless the entry leaves it out, and the message.
    def packet(name, peer:, receiver:)
      e = entry(name)
      ip(build(name, peer: peer, receiver: receiver).encode, src: source(name, peer: peer),
                                                            dst: destination(name, peer: peer, receiver: receiver),
                                                            router_alert: e[:router_alert])
    end

    # An IPv4 header before payload, its own checksum right.
    def ip(payload, src:, dst:, router_alert: true, ttl: 1, id: 0)
      opts = router_alert ? ROUTER_ALERT : ''.b
      ihl = (20 + opts.bytesize) / 4
      head = [0x40 | ihl, 0xc0, (ihl * 4) + payload.bytesize, id, 0, ttl, 2, 0].pack('CCnnnCCn').b <<
             IPAddr.new(src.to_s).hton << IPAddr.new(dst.to_s).hton << opts
      head[10, 2] = [Codec.checksum(head)].pack('n')
      head + payload
    end
  end
end

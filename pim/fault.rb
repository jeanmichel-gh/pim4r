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


require 'pim/message'
require 'pim/validation'

module PIM
  # The catalog of crafted messages, as ldp4r's LDP::Fault and bfd4r's
  # BFD::Fault (routescope docs/design/protocol-conventions.md, part 3;
  # docs/design/pim-sm.md, "PIM::Fault and PIM::Behaviour"). The
  # injector sends each one to a receiver and checks what it did against
  # what the RFC expects.
  #
  # Each entry is built from a peer, the sender's address, to a
  # receiver's. All but the one wrong thing is what a correct neighbor
  # sends, so each entry makes one Validation finding, the one it names.
  # What the RFC expects, and where it says so, is that finding's rule
  # (Validation::RULES): :record where the RFC does not say, for the
  # fault matrix to record what each receiver does.
  #
  #   Fault.build(:bad_version, peer: '10.0.0.2', receiver: '10.0.0.1')   # => a Message
  #   Fault.wire(:bad_version, peer: ..., receiver: ...)                    # => octets
  #   Fault.destination(:bad_version, receiver: ...)                        # => where it goes
  #   Fault.context(:bad_version, peer: ..., receiver: ...)                 # => what Validation is told
  #
  # The receiver is RP(G) for every group, a PIM neighbor of the peer,
  # with 232/8 as its SSM range, unless an entry says otherwise.
  module Fault
    G = '239.1.1.1'
    S = '10.9.9.9'
    SSM = ['232.0.0.0/8'].freeze
    # An address that is neither peer nor receiver: another router.
    OTHER = '10.99.0.8'

    # Each entry: [name, finding, description, a block (peer, receiver)
    # that builds the message], then options:
    #
    #   dst:      where it goes, when not where its type goes (4.9):
    #             :receiver, or an address
    #   context:  what Validation is told about the receiver, over the
    #             defaults, as Validation.check's keywords; rp: is an
    #             address, RP(G) for every group, or nil for none
    CATALOG = [
      [:bad_checksum, :bad_checksum, 'a Hello whose checksum is 0x1234',
       ->(_p, _r) { Hello.new(options: Fault.holdtime, checksum: 0x1234) }],
      [:register_checksum_whole, :register_checksum_whole,
       'a Register whose checksum covers the whole message, not the header alone',
       ->(_p, _r) { Fault.register_whole }],
      [:bad_version, :bad_version, 'a Hello of PIM version 1', ->(_p, _r) { Hello.new(version: 1) }],
      [:unknown_type, :unknown_type, "message type 6, PIM-DM's Graft", ->(_p, _r) { Message.new(type: 6, body: '') }],
      [:wrong_destination, :wrong_destination, "a Hello to the receiver's own address",
       ->(_p, _r) { Hello.new(options: Fault.holdtime) }, { dst: :receiver }],
      [:bad_length, :bad_length, 'an Assert of one octet', ->(_p, _r) { Message.new(type: :assert, body: "\x01".b) }],
      # The RFC says nothing of an option that overruns the message
      # (the design's "PIM::Validation").
      [:option_overrun, :bad_length, 'a Hello whose Holdtime option says 9 octets, with 2 there',
       ->(_p, _r) { Hello.new(options: [{ type: :holdtime, value: 105, length: 9 }]) }],
      [:not_a_neighbor, :not_a_neighbor, 'a Join/Prune from a router with no Hello state',
       ->(_p, r) { Fault.join_prune(r, [{ group: G, joins: [Fault.star(r)] }]) }, { context: { neighbor: false } }],
      [:rp_mismatch, :rp_mismatch, 'a Join(*,G) toward an RP that is not RP(G)',
       ->(_p, r) { Fault.join_prune(r, [{ group: G, joins: [Fault.star(OTHER)] }]) }],
      [:register_not_for_me, :register_not_for_me, 'a Register to an address that is not the receiver\'s',
       ->(_p, _r) { Register.new(packet: Fault.packet) }, { dst: OTHER }],
      [:register_not_rp, :register_not_rp, 'a Register to the receiver, which is not RP(G)',
       ->(_p, _r) { Register.new(packet: Fault.packet) }, { context: { rp: OTHER } }],
      [:ssm_shared_tree, :ssm_shared_tree, 'a Join(*,G) for an SSM group',
       ->(_p, r) { Fault.join_prune(r, [{ group: '232.1.1.1', joins: [Fault.star(r)] }]) }],
      [:ssm_register, :ssm_register, 'a Register of a packet to an SSM group',
       ->(_p, _r) { Register.new(packet: Fault.packet(group: '232.1.1.1')) }],
      [:too_many_prunes, :too_many_prunes, 'a Join/Prune whose Number of Pruned Sources is 5, with 1 there',
       ->(_p, r) { Fault.join_prune(r, [{ group: G, prunes: [S], pruned_count: 5 }]) }],
      [:deprecated_option, :deprecated_option, 'a Hello with option 18',
       ->(_p, _r) { Hello.new(options: Fault.holdtime + [{ type: 18, value: "\x00\x00\x00\x00".b }]) }],
      [:border_bit, :border_bit, 'a Register with the Border bit', ->(_p, _r) { Register.new(border: true, packet: Fault.packet) }],
      [:bad_source_mask, :bad_source_mask, 'a Join(S,G) with a source mask of 24',
       ->(_p, r) { Fault.join_prune(r, [{ group: G, joins: ["#{S[/\A\d+\.\d+\.\d+/]}.0/24"] }]) }],
      [:wildcard_without_rpt, :wildcard_without_rpt, 'a Join with the WC bit and not the RPT bit',
       ->(_p, r) { Fault.join_prune(r, [{ group: G, joins: [{ source: r, wildcard: true }] }]) }],
      [:mixed_families, :mixed_families, 'a Join/Prune to an IPv4 neighbor for an IPv6 group and source',
       ->(_p, r) { Fault.join_prune(r, [{ group: 'ff3e::1/128', joins: ['2001:db8::9'] }]) }],
      [:undefined_combination, :undefined_combination, 'a Join(*,G) and a Prune(*,G) for one group',
       ->(_p, r) { Fault.join_prune(r, [{ group: G, joins: [Fault.star(r)], prunes: [Fault.star(r)] }]) }],
      [:null_register_checksum, :null_register_checksum, "a Null-Register whose header's checksum is wrong",
       ->(_p, _r) { Register.new(null: true, packet: Fault.packet(checksum: 0x1234)) }],
      [:crp_no_prefix, :crp_no_prefix, 'a C-RP-Adv with Prefix Count 0', ->(p, _r) { CandidateRpAdv.new(rp: p) }]
    ].freeze

    module_function

    def holdtime = [{ type: :holdtime, value: 105 }]

    def star(rp) = { source: rp, wildcard: true, rpt: true }

    def join_prune(upstream, groups) = JoinPrune.new(upstream: upstream, groups: groups)

    # A data packet's IPv4 header from S to group, its own checksum
    # right unless given.
    def packet(group: G, checksum: nil)
      header = Register.dummy_header(source: S, group: group)
      checksum ? header.byteslice(0, 10) + [checksum].pack('n') + header.byteslice(12..) : header
    end

    # A Register with data, its checksum over the whole message (4.9.3):
    # over a bare header the two checksums are the same.
    def register_whole
      data = packet + "\x01\x02".b
      Register.new(packet: data, checksum: Register.new(packet: data).computed_checksum(whole: true))
    end

    def names = CATALOG.map(&:first)

    # The entries, as Hashes, with the finding's action and section.
    def catalog
      CATALOG.map do |name, finding, description, build, opts|
        opts ||= {}
        action, rfc, escalate = Validation::RULES.fetch(finding)
        { name: name, finding: finding, description: description, action: action, escalate: escalate, rfc: rfc,
          build: build, dst: opts[:dst], context: opts.fetch(:context, {}) }
      end
    end

    def entry(name)
      catalog.find { _1[:name] == name } or raise ArgumentError, "unknown fault #{name.inspect}, see Fault::CATALOG"
    end

    # The message an entry names, from peer to receiver.
    def build(name, peer:, receiver:)
      entry(name)[:build].call(peer.to_s, receiver.to_s)
    end

    def wire(name, peer:, receiver:)
      build(name, peer: peer, receiver: receiver).encode
    end

    # Where the entry goes: its own dst:, else where its type goes,
    # ALL-PIM-ROUTERS or the receiver (4.9; RFC 5059 4).
    def destination(name, receiver:)
      e = entry(name)
      case e[:dst]
      when :receiver then receiver.to_s
      when String then e[:dst]
      else
        type = Message.new(e[:build].call('10.0.0.2', receiver.to_s).encode).class
        Validation::UNICAST.include?(type) ? receiver.to_s : Message::ALL_PIM_ROUTERS
      end
    end

    # What Validation is told about the receiver of an entry: where the
    # message came from and went, that the peer is its neighbor, its
    # own addresses, RP(G) and the SSM range, with the entry's own over
    # them.
    def context(name, peer:, receiver:)
      e = entry(name)
      ctx = { src: peer.to_s, dst: destination(name, receiver: receiver), neighbor: true, own: [receiver.to_s],
              rp: receiver.to_s, ssm: SSM }.merge(e[:context])
      rp = ctx[:rp]
      ctx.merge(rp: ->(_group) { rp })
    end
  end
end

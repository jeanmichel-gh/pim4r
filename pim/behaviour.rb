# frozen_string_literal: true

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

require 'forwardable'
require 'pim/daemon/core'

module PIM
  # The faults a single message cannot show: a neighbor that misbehaves
  # over time (routescope docs/design/pim-sm.md, "PIM::Fault and
  # PIM::Behaviour"). A Behaviour is that neighbor. It runs a correct
  # Daemon::Core inside and changes what the Core sends, or adds to it,
  # as its script says. It answers the calls a Core does, so whatever
  # runs Cores (the tests' LANs, later pim4r-sim) runs it the same.
  #
  #   x = Behaviour.new(:silent, config: config, clock: clock, mrib: mrib)
  #   x.start
  #   x.receive('eth1', packet)
  #   x.tick
  #
  # A script acts after seconds from start, or from adopt, and again
  # every period for the scripts that repeat.
  class Behaviour
    extend Forwardable

    Multicast = Daemon::Core::Multicast

    # name: [what the neighbor does, what RFC 7761 expects of us, the
    # section, the period of a script that repeats]
    SCRIPTS = {
      silent: ['stops sending Hellos',
               'the neighbor goes at holdtime, the DR is chosen again, Joins go to the new RPF neighbor', '7761 4.3.2'],
      restart: ['changes its GenID',
                'a triggered Hello and our Joins to it at once', '7761 4.3.1, Figures 5 and 6'],
      goodbye: ['sends a Hello with holdtime 0, then its Hellos as before',
                'the neighbor removed at once', '7761 4.3.1'],
      dr_grab: ['sends a higher DR priority', 'it becomes DR, and registers move to it', '7761 4.3.2'],
      no_override: ['prunes on a LAN where we still want the group, and never overrides',
                    'our Join within the override interval', '7761 4.5.1', 60],
      assert_win: ['asserts onto our LAN with a better metric',
                   'we lose the assert and stop forwarding for 180 s', '7761 4.6.1', 177],
      no_register_stop: ['as RP, takes Registers and never stops them', 'the DR keeps encapsulating', '7761 4.4.1'],
      wrong_rp: ['joins (*,G) toward another RP', 'the Join dropped, its Prunes kept', '7761 4.5.1', 60],
      bsr_take: ['a C-BSR with a higher priority', 'it is elected, its RP-set used', '5059 3.1', 60]
    }.freeze

    # What each script needs given.
    NEEDS = { no_override: %i[group upstream], assert_win: %i[group], wrong_rp: %i[group upstream rp] }.freeze

    attr_reader :name, :core

    def_delegators :@core, :config, :tree, :neighbors, :events, :clock, :mrib, :producers, :bsr, :now,
                   :routes_changed, :upcall, :neighbors_view, :interfaces_view, :rp_view, :bsr_view, :rpf_view,
                   :mroutes_view, :mfc_view, :configuration

    # after      seconds from start to the script's first act
    # period     seconds between a repeating script's sends
    # interface  where no_override, assert_win and wrong_rp send; the
    #            first interface when not given
    # group      the group of no_override, assert_win and wrong_rp
    # source     assert_win: the Assert's source, (S,G); none for (*,G)
    #            wrong_rp: a Prune(S,G,rpt) beside the Join
    # upstream   no_override, wrong_rp: the neighbor the Join/Prune is to
    # rp         no_override: the RP in its Prune(*,G), the address the
    #            Core has for RP(G) when not given
    #            wrong_rp: the RP its Join(*,G) names, not RP(G)
    #            bsr_take: the RP of its RP-Set, its own address when
    #            not given
    # priority   dr_grab: its DR priority; bsr_take: its BSR priority
    # address    bsr_take: its BSR address, its interface's when not given
    # core       a Core already running, for pim4r-sim's /api/behave;
    #            see adopt
    # Everything else is the Core's.
    def initialize(name, after: 5.0, period: nil, interface: nil, group: nil, source: nil, upstream: nil, rp: nil,
                   priority: nil, address: nil, core: nil, **core_options)
      raise ArgumentError, "unknown behaviour #{name.inspect}, one of #{SCRIPTS.keys.join(', ')}" unless SCRIPTS.key?(name)

      @name = name
      @after = after
      @period = period || SCRIPTS[name][3]
      @group = group
      @source = source
      @upstream = upstream
      @rp = rp
      @priority = priority
      missing = NEEDS.fetch(name, []).select { instance_variable_get(:"@#{_1}").nil? }
      raise ArgumentError, "#{name} needs #{missing.join(', ')}" unless missing.empty?

      @core = core || Daemon::Core.new(**core_options)
      @interface = interface || @core.config.interfaces.keys.first
      @address = address || @core.config.interfaces.fetch(@interface).address
      @at = nil
      @acting = false
      @genids = {}
    end

    def description = SCRIPTS[@name][0]
    def expect = SCRIPTS[@name][1]
    def rfc = "RFC #{SCRIPTS[@name][2]}"

    def start
      @at = now + @after
      outgoing(@core.start)
    end

    # Takes over a Core already running: the script counts its after
    # from now.
    def adopt
      @at = now + @after
      []
    end

    def stop = outgoing(@core.stop)
    def receive(interface, packet) = outgoing(@core.receive(interface, packet))

    def next_due = [@core.next_due, @at].compact.min

    # The script's act, then the Core's own sends, which the script
    # changes from its first act on.
    def tick
      mine = []
      if @at && @at <= now
        @at = @period && now + @period
        mine = act
      end
      due = @core.next_due
      mine + outgoing(due && due <= now ? @core.tick : [])
    end

    private

    # The script's act at its time: what it changes from then on, and
    # what it sends now, as Multicasts like the Core's.
    def act
      @acting = true
      case @name
      when :restart then interfaces.map { |name, n| hello(name, n) }
      when :goodbye then interfaces.map { |name, n| Multicast.new(name, n.build(holdtime: 0), n.address) }
      when :dr_grab then interfaces.flat_map { |name, _| @core.dr_priority(name, @priority || Codec::U32) }
      when :no_override then [send_jp(prunes: [star(@rp || rp_of(@group))])]
      when :assert_win then [assert]
      when :wrong_rp then [send_jp(joins: [star(@rp)], prunes: @source ? [{ source: @source, rpt: true }] : [])]
      when :bsr_take then interfaces.map { |name, _| Multicast.new(name, bootstrap, @address) }
      else []
      end
    end

    def interfaces = @core.neighbors

    # What the script does to the Core's sends once it acts.
    def outgoing(actions)
      return actions unless @acting

      actions.filter_map do |a|
        next a unless a.is_a?(Multicast) || a.is_a?(Tree::Unicast)

        m = a.message
        case @name
        when :silent then next nil if m.is_a?(Hello)
        when :restart then next hello(a.interface, @core.neighbors.fetch(a.interface), m) if m.is_a?(Hello)
        when :no_override then next nil if m.is_a?(JoinPrune) && joins?(m)
        when :no_register_stop then next nil if m.is_a?(RegisterStop)
        when :bsr_take then next nil if m.is_a?(Bootstrap)
        end
        a
      end
    end

    # restart: its Hello, or the one the Core sends, with a new GenID,
    # the same from then on.
    def hello(interface, n, message = n.build)
      genid = @genids[interface] ||= (n.genid + 1) & Codec::U32
      h = message.to_hash.except(:type)
      h[:options] = h[:options].map { _1[:type] == :genid ? _1.merge(value: genid) : _1 }
      Multicast.new(interface, Hello.new(**h), n.address)
    end

    # no_override: a Join/Prune of the Core's that joins the group.
    def joins?(jp)
      g = Tree.addr(@group)
      jp.to_hash[:groups].any? { Tree.addr(_1[:group].split('/').first) == g && _1[:joins]&.any? }
    end

    def star(rp) = { source: rp, wildcard: true, rpt: true }

    def rp_of(group)
      @core.tree.rp_set.rp(Tree.addr(group))&.to_s or raise ArgumentError, "no RP for #{group} at #{@address}"
    end

    def send_jp(joins: [], prunes: [])
      group = { group: @group }
      group[:joins] = joins unless joins.empty?
      group[:prunes] = prunes unless prunes.empty?
      Multicast.new(@interface, JoinPrune.new(upstream: @upstream, groups: [group]), @address)
    end

    # assert_win: the best metric there is, preference and metric 0; for
    # (*,G), the RPT bit, which every (*,G) Assert carries (4.6.2).
    def assert
      m = Assert.new(group: "#{@group}/32", source: @source || '0.0.0.0', rpt: @source.nil?, preference: 0, metric: 0)
      Multicast.new(@interface, m, @address)
    end

    # bsr_take: a Bootstrap of its own, at a BSR priority above any other,
    # its RP-Set one RP for every group.
    def bootstrap
      @tag ||= 1
      Bootstrap.new(fragment_tag: @tag, hash_mask_len: Bsr::HASH_MASK_LEN.fetch(Socket::AF_INET),
                    bsr_priority: @priority || 255, bsr: @address,
                    ranges: [{ group: { group: '224.0.0.0/4', bidir: false },
                               rps: [{ address: @rp || @address, holdtime: Bsr::C_RP_HOLDTIME, priority: 0 }] }])
    end
  end
end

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
require 'test/unit'
require 'igmp'
require 'pim4r'
require 'pim/runtime/clock'
require 'pim/daemon/core'

# IGMP::Fault's catalog against Validation: each entry, built and read
# from its packet, makes the one finding it names; and each router
# entry, given to pim4rd's Core, is counted and kept or dropped as its
# action says.
class IgmpFault_Test < Test::Unit::TestCase
  include IGMP

  PEER = '10.1.0.9'
  RECEIVER = '10.1.0.1'
  # RFC 2113 2.1: type 148, length 4, value 0, "Router shall examine
  # packet".
  ROUTER_ALERT = "\x94\x04\x00\x00".b

  def check(message, name)
    Validation.check(message, **Fault.context(name, peer: PEER, receiver: RECEIVER).slice(
      :src, :dst, :router_alert, :subnets, :ssm, :version, :role
    ))
  end

  def test_every_finding_has_an_entry
    assert_empty Validation::RULES.keys - Fault.catalog.map { _1[:finding] }
  end

  def test_names_are_unique
    assert_equal Fault.names.uniq, Fault.names
  end

  # As built, and as read back from its packet: one finding, the
  # entry's, with its rule's action.
  def test_each_entry_makes_its_finding
    Fault.names.each do |name|
      e = Fault.entry(name)
      packet = Fault.packet(name, peer: PEER, receiver: RECEIVER)
      ihl = (packet.getbyte(0) & 0x0f) * 4
      [Fault.build(name, peer: PEER, receiver: RECEIVER), Message.new(packet.byteslice(ihl..))].each do |m|
        found = check(m, name)
        assert_equal [e[:finding]], found.map(&:name), "#{name}: #{found.map(&:to_s)}"
        assert_equal [e[:action]], found.map(&:action), name.to_s
      end
    end
  end

  # The same context, with the right message, finds nothing: a v3
  # Report, a v2 Report and a v3 General Query from the peer.
  def test_the_context_alone_finds_nothing
    ctx = Fault.context(:bad_checksum, peer: PEER, receiver: RECEIVER).slice(:src, :router_alert, :subnets, :ssm, :version)
    assert_empty Validation.check(V3Report.new(records: [{ type: :to_ex, group: Fault::G }]), dst: '224.0.0.22', **ctx)
    assert_empty Validation.check(Report.new(version: 2, group: Fault::G), dst: Fault::G, **ctx)
    assert_empty Validation.check(Query.new(version: 3, max_resp: 10.0), dst: '224.0.0.1', **ctx)
  end

  # The IP header: version 4, TTL 1, protocol 2, its checksum right, the
  # Router Alert unless the entry leaves it out, the entry's source and
  # destination, then the message.
  def test_the_packet
    Fault.names.each do |name|
      p = Fault.packet(name, peer: PEER, receiver: RECEIVER)
      ihl = (p.getbyte(0) & 0x0f) * 4
      assert_equal [4, 1, 2], [p.getbyte(0) >> 4, p.getbyte(8), p.getbyte(9)], name.to_s
      assert_equal 0, Codec.checksum(p.byteslice(0, ihl)), name.to_s
      assert_equal p.bytesize, p.unpack1('@2n'), name.to_s
      assert_equal Fault.entry(name)[:router_alert], ihl == 24 && p.byteslice(20, 4) == ROUTER_ALERT, name.to_s
      assert_equal [Fault.source(name, peer: PEER), Fault.destination(name)],
                   [IPAddr.ntop(p.byteslice(12, 4)), IPAddr.ntop(p.byteslice(16, 4))], name.to_s
      assert_equal Fault.build(name, peer: PEER, receiver: RECEIVER).encode, p.byteslice(ihl..), name.to_s
    end
  end

  def test_destinations
    assert_equal '224.0.0.22', Fault.destination(:bad_checksum)
    assert_equal Fault::G, Fault.destination(:additional_data)
    assert_equal Fault::G, Fault.destination(:query_source_count)
    assert_equal '224.0.0.1', Fault.destination(:qrv_zero)
    assert_equal '224.0.0.2', Fault.destination(:general_query_not_all_systems)
    assert_equal '0.0.0.0', Fault.source(:zero_source, peer: PEER)
  end

  def test_roles
    assert_equal %i[general_query_not_all_systems query_without_router_alert],
                 Fault.names.select { Fault.role(_1) == :host }
  end

  # pim4rd's state after each router entry, as "dropped N; querier
  # ADDRESS vVERSION rv ROBUSTNESS qi INTERVAL; GROUP MODE vCOMPATIBILITY
  # SOURCE:EXPIRES ...". Each starts from a setup:
  #
  #   querier  the receiver, 10.1.0.1, lower than the peer: the querier
  #   other    the receiver at 10.1.0.20, robustness 3 and a Query
  #            Interval of 60: a General Query from the peer elects it
  #   sources  the querier after an ALLOW {S, S2} for G from the peer
  #
  # Then [setup, the state under :rfc, under :strict when it differs].
  # :lenient changes state as :rfc does (protocol-conventions.md,
  # amendment 2).
  S2 = '10.9.9.10'
  QUERIER = 'querier 10.1.0.1 v3 rv 2 qi 125'
  STATE = {
    bad_checksum: [:querier, "dropped 1; #{QUERIER}"],
    unknown_type: [:querier, "dropped 1; #{QUERIER}"],
    bad_query_length: [:querier, "dropped 1; #{QUERIER}"],
    truncated: [:querier, "dropped 1; #{QUERIER}"],
    # The source the Query names is lowered to the Last Member Query
    # Time, 2 s (RFC 9776 6.6.1); the one it does not, left.
    query_source_count: [:sources, "dropped 0; #{QUERIER}; 239.1.1.1 include v3 10.9.9.9:2.0 10.9.9.10:270.0"],
    report_record_count: [:querier, "dropped 0; #{QUERIER}; 239.1.1.1 exclude v3"],
    additional_data: [:querier, "dropped 0; #{QUERIER}; 239.1.1.1 exclude v2"],
    # The record of type 9 left out, the TO_EX after it taken.
    unknown_record_type: [:querier, "dropped 0; #{QUERIER}; 239.1.1.2 exclude v3"],
    aux_data: [:querier, "dropped 0; #{QUERIER}; 239.1.1.1 exclude v3"],
    no_router_alert: [:querier, "dropped 0; #{QUERIER}; 239.1.1.1 exclude v3", "dropped 1; #{QUERIER}"],
    v1_report_without_router_alert: [:querier, "dropped 0; #{QUERIER}; 239.1.1.1 exclude v1"],
    off_subnet_source: [:querier, "dropped 0; #{QUERIER}; 239.1.1.1 exclude v3", "dropped 1; #{QUERIER}"],
    zero_source: [:querier, "dropped 0; #{QUERIER}; 239.1.1.1 exclude v3"],
    ssm_exclude: [:querier, "dropped 0; #{QUERIER}"],
    ssm_old_version: [:querier, "dropped 1; #{QUERIER}"],
    # A warning, and the Query still elects the peer; the receiver keeps
    # its version.
    old_querier: [:other, 'dropped 0; querier 10.1.0.9 v3 rv 3 qi 60'],
    # A router in v2 mode keeps its own robustness 3 and Query Interval
    # 60, not the v3 Query's QRV 2 and QQI 125: an RFC 2236 router cannot
    # read them (docs/igmp.md, "A router configured for v2").
    newer_querier: [:other, 'dropped 0; querier 10.1.0.9 v2 rv 3 qi 60'],
    # QRV 0: the configured robustness, 3, which 4.1.6 allows beside the
    # default; the QQI, 125, adopted.
    qrv_zero: [:other, 'dropped 0; querier 10.1.0.9 v3 rv 3 qi 125'],
    # QQIC 0: the default Query Interval, 125, not the configured 60
    # (4.1.7); the QRV, 2, adopted.
    qqi_zero: [:other, 'dropped 0; querier 10.1.0.9 v3 rv 2 qi 125']
  }.freeze

  def test_each_router_entry_has_its_state
    assert_equal Fault.names.select { Fault.role(_1) == :router }.sort, STATE.keys.sort
  end

  def core(name, setup, policy)
    receiver = setup == :other ? '10.1.0.20' : RECEIVER
    igmp = { 'version' => Fault.entry(name)[:context].fetch(:version, 3), 'policy' => policy.to_s }
    igmp.merge!('robustness' => 3, 'query_interval' => 60) if setup == :other
    config = PIM::Daemon::Config.new('interfaces' => { 'eth1' => { 'address' => receiver, 'igmp' => igmp } })
    core = PIM::Daemon::Core.new(config: config, clock: PIM::Runtime::ManualClock.new(100), mrib: PIM::Mrib.new,
                                 producers: PIM::Producers.new({}), random: Random.new(1),
                                 subnets: { 'eth1' => [Fault.subnet(receiver)] })
    core.start
    if setup == :sources
      allow = V3Report.new(records: [{ type: :allow, group: Fault::G, sources: [Fault::S, S2] }])
      core.receive_igmp('eth1', Fault.ip(allow.encode, src: PEER, dst: '224.0.0.22'))
    end
    [core, receiver]
  end

  def state(core)
    i = core.igmp_interfaces_view.first
    parts = ["dropped #{core.igmp_stats_view.first[:dropped]}",
             "querier #{i[:querier]} v#{i[:version]} rv #{i[:robustness]} qi #{i[:query_interval]}"]
    core.igmp_groups_view.each do |g|
      sources = g[:sources].map { " #{_1[:address]}:#{_1[:expires_in]}" }.join
      parts << "#{g[:group]} #{g[:mode]} v#{g[:compatibility]}#{sources}"
    end
    parts.join('; ')
  end

  # Each router entry given to pim4rd's Core: its finding counted once,
  # and the state it leaves, under each policy.
  def test_each_router_entry_in_pim4rd
    STATE.each do |name, (setup, rfc, strict)|
      { rfc: rfc, lenient: rfc, strict: strict || rfc }.each do |policy, want|
        core, receiver = core(name, setup, policy)
        core.receive_igmp('eth1', Fault.packet(name, peer: PEER, receiver: receiver))
        assert_equal want, state(core), "#{name} under #{policy}"
        assert_equal({ Fault.entry(name)[:finding].to_s => 1 }, core.igmp_stats_view.first[:findings],
                     "#{name} under #{policy}")
      end
    end
  end

  def test_the_document_names_every_entry
    doc = File.read(File.expand_path('../../../docs/igmp.md', __dir__))
    assert_empty Fault.names.reject { doc.include?("| `#{_1}` |") }
  end

  def test_an_unknown_name
    assert_raise(ArgumentError) { Fault.entry(:nonesuch) }
  end
end

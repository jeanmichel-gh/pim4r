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
require 'igmp/validation'

# One test per rule, named for it, each under the three policies where
# they differ (routescope docs/design/igmp.md, "IGMP::Validation").
class IgmpValidation_Test < Test::Unit::TestCase
  include IGMP
  V = Validation

  SUBNET = ['10.3.0.0/24'].freeze
  SSM = ['232.0.0.0/8'].freeze
  HOST = '10.3.0.2'

  def names(message, **ctx) = V.check(message, **ctx).map(&:name)

  def find(message, name, **ctx)
    f = V.check(message, **ctx).find { _1.name == name }
    assert_not_nil f, "#{name} in #{V.check(message, **ctx).map(&:to_s)}"
    f
  end

  def actions(finding) = V::POLICIES.to_h { [_1, V.action(finding, _1)] }

  def report(*records) = V3Report.new(records: records)

  # A Report the policy drops whole gives no record to act on.
  def test_a_dropped_report_gives_no_records
    r = V3Report.new(records: [{ type: :to_ex, group: '239.1.1.1' }], checksum: 0x1234)
    found = V.check(r)
    %i[rfc strict lenient].each do |policy|
      assert_true V.drop?(found, policy), policy.to_s
      assert_empty V.records(r, found, policy), policy.to_s
    end
  end

  # The checksum is judged on the octets received (RFC 1071 1).
  def test_ffff_for_a_zero_checksum_is_not_bad
    assert_empty names(Message.new(['1700ffffe8ff0000'].pack('H*')), dst: '224.0.0.2')
  end

  def test_every_rule_has_a_test
    missing = V::RULES.keys.reject { self.class.method_defined?("test_#{_1}") }
    assert_empty missing
  end

  # What Linux and FRR send, as a router that knows the subnet, the SSM
  # range and its version sees it.
  def test_good_messages_have_no_finding
    ctx = { src: HOST, router_alert: true, subnets: SUBNET, ssm: SSM, version: 3 }
    assert_empty names(report({ type: :to_ex, group: '239.1.1.1' }, { type: :allow, group: '232.1.1.1', sources: ['10.9.9.9'] }), **ctx)
    assert_empty names(Report.new(version: 2, group: '239.2.2.2'), **ctx)
    assert_empty names(Leave.new(group: '239.2.2.2'), **ctx)
    assert_empty names(Query.new(s: true, qqi: 10, max_resp: 5.0), **ctx)
    assert_empty names(Query.new(group: '239.1.1.1'), **ctx, dst: '239.1.1.1', role: :host)
  end

  def test_bad_checksum
    f = find(Leave.new(group: '239.1.1.1', checksum: 0x1234), :bad_checksum)
    assert_equal({ rfc: :discard, strict: :discard, lenient: :discard }, actions(f))
    assert_true V.drop?([f])
  end

  # 4: "Unrecognized message types MUST be silently ignored."
  def test_unknown_type
    f = find(Message.new(type: 0x30, body: "\x00" * 4), :unknown_type)
    assert_equal({ rfc: :ignore, strict: :ignore, lenient: :ignore }, actions(f))
    assert_true V.drop?([f], :lenient)
  end

  # 7.1: "Query Messages that do not match any of the above conditions
  # (e.g., a Query of length 10 octets) MUST be silently ignored."
  def test_bad_query_length
    f = find(Message.new(type: 0x11, code: 100, body: "\x00" * 6), :bad_query_length)
    assert_equal :ignore, f.action
    assert_equal [:bad_query_length], names(Message.new(type: 0x11, code: 100, body: "\x00" * 7))
  end

  # A message cut before its group: nothing to act on.
  def test_truncated
    f = find(Message.new(type: 0x16, body: "\xef\x01".b), :truncated)
    assert_true V.drop?([f])
    assert_equal [:truncated], names(Message.new(type: 0x11, body: ''))
  end

  # Counts that lie: the RFC fixes no action; what is there is used.
  def test_bad_length
    f = find(Query.new(group: '239.1.1.1', number_of_sources: 2, sources: ['10.9.9.9']), :bad_length)
    assert_equal :record, f.action
    assert_false V.drop?([f])
    r = V3Report.new(number_of_records: 3, records: [{ type: :to_ex, group: '239.1.1.1' }])
    assert_include names(r), :bad_length
  end

  # 4.1.10, 4.2.12, RFC 2236 2.5: in the checksum, otherwise ignored.
  def test_additional_data
    f = find(Query.new(trailer: "\x00" * 4), :additional_data)
    assert_equal :ignore_data, f.action
    assert_include names(Report.new(version: 2, group: '239.1.1.1', trailer: "\x00".b)), :additional_data
    assert_include names(report(type: :to_ex, group: '239.1.1.1').then { V3Report.new(_1.to_hash.merge(trailer: "\x01".b)) }),
                   :additional_data
  end

  # 4.2.13: an unrecognized record is ignored; the others are processed.
  def test_unknown_record_type
    r = report({ type: 9, group: '239.1.1.1' }, { type: :allow, group: '232.1.1.1', sources: ['10.9.9.9'] })
    f = find(r, :unknown_record_type)
    assert_equal 'record 0', f.entry
    V::POLICIES.each do |policy|
      assert_equal :ignore_record, V.action(f, policy)
      assert_false V.drop?([f], policy)
      assert_equal [r.records[1]], V.records(r, V.check(r), policy)
    end
  end

  # 4.2.11: auxiliary data MUST be ignored.
  def test_aux_data
    f = find(report(type: :is_ex, group: '239.1.1.1', aux: "\x00" * 4), :aux_data)
    assert_equal [:ignore_data, 'record 0'], [f.action, f.entry]
  end

  # 9.1 to 9.3, per message.
  def test_no_router_alert
    [report(type: :to_ex, group: '239.1.1.1'), Report.new(version: 2, group: '239.1.1.1'),
     Leave.new(group: '239.1.1.1')].each do |m|
      f = find(m, :no_router_alert, router_alert: false)
      assert_equal({ rfc: :accept, strict: :discard, lenient: :accept }, actions(f), m.to_s)
      assert_false V.drop?([f], :rfc)
      assert_true V.drop?([f], :strict)
    end
    v1 = find(Report.new(version: 1, group: '239.1.1.1'), :no_router_alert, router_alert: false)
    assert_equal({ rfc: :accept, strict: :accept, lenient: :accept }, actions(v1))
    [2, 3].each do |v|
      q = find(Query.new(version: v), :no_router_alert, router_alert: false, role: :host)
      assert_equal({ rfc: :ignore, strict: :ignore, lenient: :ignore }, actions(q))
    end
    assert_empty names(Query.new(version: 1), router_alert: false, role: :host)
    assert_empty names(Query.new, router_alert: false)
  end

  def test_general_query_not_all_systems
    f = find(Query.new, :general_query_not_all_systems, dst: '224.0.0.2', role: :host)
    assert_equal :ignore, f.action
    assert_empty names(Query.new, dst: '224.0.0.1', role: :host)
    assert_empty names(Query.new(group: '239.1.1.1'), dst: '239.1.1.1', role: :host)
    assert_empty names(Query.new, dst: '224.0.0.2')
  end

  def test_off_subnet_source
    m = report(type: :to_ex, group: '239.1.1.1')
    f = find(m, :off_subnet_source, src: '10.9.0.2', subnets: SUBNET)
    assert_equal({ rfc: :accept, strict: :discard, lenient: :accept }, actions(f))
    assert_empty names(m, src: HOST, subnets: SUBNET)
    assert_include names(Leave.new(group: '239.1.1.1'), src: '10.9.0.2', subnets: SUBNET), :off_subnet_source
  end

  # 4.2.14: "Routers MUST accept a report with a source address of
  # 0.0.0.0", on any interface (9.2, 9.3), :strict too.
  def test_zero_source
    m = report(type: :to_ex, group: '239.1.1.1')
    f = find(m, :zero_source, src: '0.0.0.0', subnets: SUBNET)
    assert_equal({ rfc: :accept, strict: :accept, lenient: :accept }, actions(f))
    assert_not_include names(m, src: '0.0.0.0', subnets: SUBNET), :off_subnet_source
  end

  # RFC 4604 3.1: IS_EX and TO_EX ignored in the SSM range; the other
  # records of the Report processed, under every policy.
  def test_ssm_exclude
    r = report({ type: :to_ex, group: '232.1.1.1' }, { type: :allow, group: '232.1.1.1', sources: ['10.9.9.9'] },
               { type: :to_ex, group: '239.1.1.1' }, { type: :is_ex, group: '232.2.2.2' })
    found = V.check(r, ssm: SSM)
    assert_equal ['record 0', 'record 3'], found.select { _1.name == :ssm_exclude }.map(&:entry)
    V::POLICIES.each do |policy|
      assert_false V.drop?(found, policy)
      assert_equal [r.records[1], r.records[2]], V.records(r, found, policy), policy.to_s
    end
    assert_empty names(report(type: :to_in, group: '232.1.1.1'), ssm: SSM)
  end

  # RFC 4604 3.5 and 3.7.
  def test_ssm_old_version
    [Report.new(version: 1, group: '232.1.1.1'), Report.new(version: 2, group: '232.1.1.1'),
     Leave.new(group: '232.1.1.1')].each do |m|
      f = find(m, :ssm_old_version, ssm: SSM)
      assert_true V.drop?([f], :lenient)
    end
    assert_empty names(Report.new(version: 2, group: '239.1.1.1'), ssm: SSM)
  end

  # 7.3.1: configured v3, a v1 Query or a v2 General Query; the version
  # stays, so the finding only warns.
  def test_old_querier
    [Query.new(version: 1), Query.new(version: 2)].each do |q|
      f = find(q, :old_querier, version: 3)
      assert_equal({ rfc: :warn, strict: :warn, lenient: :warn }, actions(f))
      assert_false V.drop?([f])
    end
    assert_empty names(Query.new(version: 2, group: '239.1.1.1'), version: 3)
    assert_empty names(Query.new(version: 1), version: 2)
    assert_empty names(Query.new(version: 1))
  end

  # 7.3.1: in v2 mode, warn of a v3 Query.
  def test_newer_querier
    f = find(Query.new, :newer_querier, version: 2)
    assert_equal :warn, f.action
    assert_empty names(Query.new(version: 2), version: 2)
  end

  # 4.1.6: a QRV of 0 means the default or the configured value.
  def test_qrv_zero
    f = find(Query.new(qrv: 0), :qrv_zero)
    assert_equal :default, f.action
    assert_empty names(Query.new(qrv: 0), role: :host)
  end

  # 4.1.7: a QQI of 0 means the default, 125 s (8.2).
  def test_qqi_zero
    assert_equal :default, find(Query.new(qqi: 0), :qqi_zero).action
  end

  def test_policies
    assert_raise(ArgumentError) { V.action(V.finding(:aux_data, 'x'), :loose) }
    assert_raise(ArgumentError) { V.check(Query.new, role: :switch) }
  end
end

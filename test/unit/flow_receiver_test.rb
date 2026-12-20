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

require 'test/unit'
require 'pim/flow'
require 'pim/flow/receiver'
require 'pim/flow/receive'
require 'pim/runtime/clock'
require 'stringio'

# The node's receiver (pim/flow/receiver.rb; routescope
# docs/design/igmp-views.md, "One receiver per node" and "Delivery to a
# joined receiver"), on fake sockets and a time given to each call.
# Its sockets on a real interface are in test/kernel/flow_receive_test.rb.
class FlowReceiver_Test < Test::Unit::TestCase
  Refused = PIM::Flow::Receiver::Refused

  # Sockets that record what was opened and closed.
  class FakeSockets
    attr_reader :opened, :closed, :log

    def initialize
      @opened = []
      @closed = []
      @log = []
      @fail = nil
    end

    def fail_next(error) = @fail = error

    def open(**spec)
      if @fail
        e = @fail
        @fail = nil
        raise e
      end
      h = Object.new
      @opened << [h, spec]
      @log << [:open, spec[:mode]]
      h
    end

    def close(handle)
      @closed << handle
      @log << [:close, @opened.find { _1.first.equal?(handle) }[1][:mode]]
    end

    def open_handles = @opened.map(&:first) - @closed
  end

  def setup
    @sockets = FakeSockets.new
    @msf = 10
    @r = PIM::Flow::Receiver.new(sockets: @sockets, max_msf: -> { @msf }, empty_exit: 60.0, now: 0.0)
  end

  def cmd(method, params = {}, now: 0.0) = @r.command(method, params, now)

  def join(group = '239.1.1.1', now: 0.0, **more) = cmd('join', { interface: 'eth0', group: group, **more }, now: now)

  def send_seqs(membership_handle, run, seqs, now: 1.0)
    seqs.each { @r.datagram(membership_handle, PIM::Flow.payload(run, _1), now) }
  end

  def last_handle = @sockets.open_handles.last

  def test_a_join_opens_one_socket_and_answers_its_id
    a = join
    assert_equal({ membership: 1, changed: true, replaced: nil }, a)
    assert_equal 1, @sockets.opened.size
    assert_equal({ interface: 'eth0', group: '239.1.1.1', port: 5000, mode: 'exclude', sources: [] }, @sockets.opened[0][1])
    assert_equal({ membership: 1, changed: false }, join, 'the same filter again changes nothing')
    assert_equal 1, @sockets.opened.size
  end

  # Make before break: the new socket opens before the old one closes,
  # and a change of filter gives a new ID.
  def test_a_change_of_filter_opens_first_then_closes
    join
    old = last_handle
    a = join(mode: 'include', sources: ['10.0.0.9', '10.0.0.1'])
    assert_equal({ membership: 2, changed: true, replaced: 1 }, a)
    assert_equal ['10.0.0.1', '10.0.0.9'], @sockets.opened[1][1][:sources], 'sources in order'
    assert_equal [old], @sockets.closed
    assert_equal [[:open, 'exclude'], [:open, 'include'], [:close, 'exclude']], @sockets.log,
                 'the group never leaves the interface (RFC 9776 3.2: its state is the merge of its sockets\')'
    assert_equal [[2, 0.0]], cmd('list')[:memberships].map { _1.values_at(:id, :age) }
  end

  def test_a_failed_open_changes_nothing
    join
    @sockets.fail_next(Errno::EADDRNOTAVAIL.new('eth0 has no IPv4 address'))
    e = assert_raise(Refused) { join(mode: 'include', sources: ['10.0.0.1']) }
    assert_equal :invalid, e.code
    assert_equal [], @sockets.closed, 'the old membership stays'
    assert_equal [[1, 'exclude']], cmd('list')[:memberships].map { _1.values_at(:id, :mode) }
  end

  def test_what_a_join_refuses
    {
      { interface: 'eth0', group: '10.0.0.1' } => /no IPv4 multicast group/,
      { interface: 'eth0', group: 'ff02::1' } => /no IPv4 multicast group/,
      { group: '239.1.1.1' } => /needs an interface/,
      { interface: 'eth0', group: '239.1.1.1', mode: 'all' } => /neither include nor exclude/,
      { interface: 'eth0', group: '239.1.1.1', mode: 'include' } => /empty include is a leave/,
      { interface: 'eth0', group: '239.1.1.1', sources: ['239.0.0.1'] } => /no IPv4 unicast source/,
      { interface: 'eth0', group: '239.1.1.1', port: 0 } => /port 0 is out of/
    }.each do |params, why|
      e = assert_raise(Refused, params.inspect) { cmd('join', params) }
      assert_equal :invalid, e.code
      assert_match why, e.message
    end
    assert_equal [], @sockets.opened
  end

  def test_a_65th_membership_is_refused_with_the_limit
    64.times { join("239.1.#{_1 / 250}.#{(_1 % 250) + 1}") }
    e = assert_raise(Refused) { join('239.9.9.9') }
    assert_equal :limit, e.code
    assert_match(/64 memberships on this node, the limit; 65 asked/, e.message)
    assert_equal 64, @sockets.opened.size
    assert_equal({ membership: 2, changed: false }, join('239.1.0.2'), 'one already held is answered')
  end

  def test_an_11th_source_is_refused_with_the_kernels_limit
    many = (1..11).map { "10.0.0.#{_1}" }
    e = assert_raise(Refused) { join(mode: 'include', sources: many) }
    assert_equal :limit, e.code
    assert_match(/11 sources, over the kernel's 10 for one socket \(net.ipv4.igmp_max_msf\)/, e.message)
    @msf = 11
    assert_equal 1, join(mode: 'include', sources: many)[:membership], 'read at each join'
  end

  def test_a_leave_closes_its_socket
    join
    h = last_handle
    assert_equal({ left: 1 }, cmd('leave', { interface: 'eth0', group: '239.1.1.1' }))
    assert_equal [h], @sockets.closed
    assert_equal({ left: nil }, cmd('leave', { interface: 'eth0', group: '239.1.1.1' }), 'a second leave')
  end

  # A watched run counts its own numbers, exactly; others go to one total.
  def test_a_watched_run_counts_its_own
    join
    h = last_handle
    assert_equal({ watching: true, already: false }, cmd('watch', { membership: 1, run: 'ab12', count: 10, deadline: 30 }))
    send_seqs(h, 'ab12', [1, 2, 3, 5, 6, 7, 10])
    send_seqs(h, 'beef', [1, 2])
    @r.datagram(h, 'not ours', 1.0)
    a = cmd('report', { membership: 1, run: 'ab12' })[:counted]
    assert_equal({ received: 7, lost: '4, 8-9', duplicates: [], out_of_range: 0, run: 'ab12', count: 10 },
                 a.except(:first_at, :last_at))
    assert_equal 2, @r.unwatched
    assert_equal({ unavailable: 'its watch was reported' }, cmd('report', { membership: 1, run: 'ab12' }),
                 'a report ends the watch')
  end

  # Two bitmaps keep every number: a copy of one that came long before,
  # among thousands, is still a duplicate.
  def test_a_late_copy_of_an_early_number_is_a_duplicate
    join
    h = last_handle
    cmd('watch', { membership: 1, run: 'cafe', count: 100_000, deadline: 3600 })
    send_seqs(h, 'cafe', (1..5000).to_a)
    send_seqs(h, 'cafe', [3, 3, 4999, 100_001, 0])
    a = cmd('report', { membership: 1, run: 'cafe' })[:counted]
    assert_equal [5000, [3, 4999], 2], a.values_at(:received, :duplicates, :out_of_range)
    assert_equal '5001-100000', a[:lost]
  end

  def test_zero_received_is_counted_and_never_watched_is_unavailable
    join
    cmd('watch', { membership: 1, run: 'a1', count: 5, deadline: 10 })
    assert_equal({ received: 0, lost: '1-5', duplicates: [] },
                 cmd('report', { membership: 1, run: 'a1' })[:counted].slice(:received, :lost, :duplicates))
    assert_equal({ unavailable: 'it was never watched' }, cmd('report', { membership: 1, run: 'b2' }))
  end

  def test_a_watch_whose_deadline_passed_is_unavailable
    join
    h = last_handle
    cmd('watch', { membership: 1, run: 'a1', count: 5, deadline: 10 }, now: 0.0)
    send_seqs(h, 'a1', [1, 2], now: 1.0)
    assert_equal 10.0, @r.next_wakeup
    @r.tick(10.0)
    assert_equal({ unavailable: 'its deadline passed' }, cmd('report', { membership: 1, run: 'a1' }, now: 10.0))
    send_seqs(h, 'a1', [3], now: 11.0)
    assert_equal 1, @r.unwatched, 'an ended run is no longer counted'
  end

  def test_a_17th_watch_is_refused_and_none_is_evicted
    join
    16.times { cmd('watch', { membership: 1, run: format('%x', _1 + 1), count: 10, deadline: 60 }) }
    e = assert_raise(Refused) { cmd('watch', { membership: 1, run: 'ff', count: 10, deadline: 60 }) }
    assert_equal :limit, e.code
    assert_match(/16 runs are watched at once, the limit; none is evicted/, e.message)
    assert_equal 16, cmd('list')[:watches].size
    assert_equal({ watching: true, already: true }, cmd('watch', { membership: 1, run: '1', count: 10, deadline: 60 }),
                 'a watch sent again, as after a lost reply')
  end

  # The step records a watch before sending it, and rolls back every one
  # it recorded: unwatch is idempotent, and frees the slot.
  def test_unwatch_frees_the_slot_and_is_idempotent
    join
    16.times { cmd('watch', { membership: 1, run: format('%x', _1 + 1), count: 10, deadline: 60 }) }
    assert_equal({ unwatched: true }, cmd('unwatch', { membership: 1, run: '10' }))
    assert_equal({ unwatched: false, why: 'not watched' }, cmd('unwatch', { membership: 1, run: '10' }))
    assert_equal({ unwatched: false, why: 'not watched' }, cmd('unwatch', { membership: 1, run: 'dead' }), 'never installed')
    assert_equal({ unavailable: 'it was unwatched' }, cmd('report', { membership: 1, run: '10' }))
    assert_equal({ watching: true, already: false }, cmd('watch', { membership: 1, run: 'ff', count: 10, deadline: 60 }))
  end

  # 16 setups that failed, each rolled back: the 17th still finds a slot.
  def test_failed_setups_rolled_back_leave_room
    join
    16.times do |i|
      run = format('%x', i + 1)
      cmd('watch', { membership: 1, run: run, count: 10, deadline: 3600 })
      cmd('unwatch', { membership: 1, run: run })
    end
    assert_equal({ watching: true, already: false }, cmd('watch', { membership: 1, run: 'ab', count: 10, deadline: 60 }))
  end

  def test_a_leave_or_a_filter_change_ends_its_watches
    join
    cmd('watch', { membership: 1, run: 'a1', count: 5, deadline: 60 })
    join(mode: 'include', sources: ['10.0.0.1'])
    assert_equal({ unavailable: 'the membership is gone: its filter changed' }, cmd('report', { membership: 1, run: 'a1' }))
    cmd('watch', { membership: 2, run: 'a1', count: 5, deadline: 60 })
    cmd('leave', { interface: 'eth0', group: '239.1.1.1' })
    assert_equal({ unavailable: 'the membership is gone: it was left' }, cmd('report', { membership: 2, run: 'a1' }))
  end

  def test_what_a_watch_refuses
    join
    {
      { membership: 9, run: 'a1', count: 5, deadline: 60 } => [:not_found, /no membership 9/],
      { membership: 1, run: 'zz', count: 5, deadline: 60 } => [:invalid, /not a hex word/],
      { membership: 1, run: 'a1', count: 0, deadline: 60 } => [:invalid, /count 0 is out of/],
      { membership: 1, run: 'a1', count: 100_001, deadline: 60 } => [:invalid, /count 100001 is out of/],
      { membership: 1, run: 'a1', count: 5, deadline: 3601 } => [:invalid, /deadline 3601.0 is out of/],
      { membership: 'x', run: 'a1', count: 5, deadline: 60 } => [:invalid, /membership "x" is no number/]
    }.each do |params, (code, why)|
      e = assert_raise(Refused, params.inspect) { cmd('watch', params) }
      assert_equal code, e.code, params.inspect
      assert_match why, e.message
    end
    assert_raise(Refused) { cmd('frobnicate') }
  end

  # It exits a minute after its last leave, and not while it holds one.
  def test_the_empty_exit
    assert_equal 60.0, @r.next_wakeup, 'from its start'
    join(now: 5.0)
    assert_nil @r.next_wakeup, 'nothing to wake for: one IO.select with no timeout'
    assert_false @r.done?(500.0)
    cmd('leave', { interface: 'eth0', group: '239.1.1.1' }, now: 100.0)
    assert_false @r.done?(159.9)
    assert_true @r.done?(160.0)
  end

  # A request of the wrong shape is refused, and the receiver keeps what
  # it holds: one bad line never ends it.
  def test_a_request_of_the_wrong_shape_is_refused_and_nothing_is_lost
    join
    cmd('watch', { membership: 1, run: 'a1', count: 5, deadline: 60 })
    clock = PIM::Runtime::ManualClock.new
    out = StringIO.new
    {
      '[1, 2]' => /a request is a JSON object/,
      '"join"' => /a request is a JSON object/,
      'null' => /a request is a JSON object/,
      '{"id":1,"method":"join","params":[1]}' => /params is a JSON object/,
      '{"id":1,"method":"join","params":"eth0"}' => /params is a JSON object/,
      '{"id":1,"method":["list"]}' => /method is a string/,
      '{"id":1,"method":"join","params":{"interface":5,"group":"239.1.1.2"}}' => /interface is a string/,
      '{"id":1,"method":"join","params":{"interface":"eth0","group":"239.1.1.2","sources":"10.0.0.1"}}' => /sources is a list/,
      '{"id":1,"method":"leave","params":{"interface":["eth0"],"group":"239.1.1.1"}}' => /interface is a string/,
      'not json' => /one JSON object a line/
    }.each do |line, why|
      a = PIM::Flow::Receive.answer(line, @r, out, clock)
      assert_equal 'invalid', a[:code], line
      assert_match why, a[:error], line
    end
    assert_equal [1], cmd('list')[:memberships].map { _1[:id] }, 'its membership is still held'
    assert_equal 1, cmd('list')[:watches].size, 'and its watch'
  end

  # Anything else that goes wrong in one command is answered, and the
  # receiver goes on.
  def test_an_unexpected_error_is_answered_and_the_receiver_goes_on
    join
    broken = Object.new
    def broken.command(*) = raise(NoMethodError, 'something broke')
    a = PIM::Flow::Receive.answer('{"id":3,"method":"list"}', broken, StringIO.new, PIM::Runtime::ManualClock.new)
    assert_equal({ id: 3, error: 'something broke', code: 'internal' }, a)
  end

  def test_a_bitmap_costs_its_count_in_bits
    w = PIM::Flow::Receiver::Watch.new(1, 'a', 100_000, 60.0, 0.0)
    sizes = w.instance_variables.select { %i[@seen @again].include?(_1) }.sum { w.instance_variable_get(_1).bytesize }
    assert_equal 25_000, sizes, 'two bitmaps of 100,000 bits: 16 watches, 400 KB at the most'
  end
end

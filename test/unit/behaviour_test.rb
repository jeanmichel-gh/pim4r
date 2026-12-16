require 'test/unit'
require 'pim4r'
require 'pim/runtime/clock'
require 'pim/behaviour'

# PIM::Behaviour, the neighbors that misbehave over time: each script
# run by X on one LAN, eth1, with correct Cores, on a manual clock, and
# what RFC 7761 or 5059 expects of the Cores checked.
#
#   A 10.0.12.1, loopback 10.255.0.1, the RP of 224.0.0.0/4
#   B 10.0.12.2, eth2 10.0.98.1 toward receivers or a source
#   X 10.0.12.3, the Behaviour
#
# Every router reaches the loopback through A unless a test says
# otherwise. Each script acts at 110, ten seconds after the start.
class Behaviour_Test < Test::Unit::TestCase
  include PIM
  include PIM::Daemon

  ALL = Core::ALL_PIM_ROUTERS
  A = '10.0.12.1'
  B = '10.0.12.2'
  X = '10.0.12.3'
  LO = '10.255.0.1'
  OTHER = '10.255.0.9'
  G = '239.1.1.1'
  S = '10.0.98.50'
  ACT = 110

  def setup
    @clock = Runtime::ManualClock.new(100)
    @sent = []
  end

  def config(address, file = {})
    { 'interfaces' => { 'eth1' => { 'address' => address } },
      'static_rps' => [{ 'group' => '224.0.0.0/4', 'rp' => LO }] }.merge(file)
  end

  def options(file) = { config: Config.new(file), clock: @clock, mrib: Mrib.new, producers: Producers.new({}),
                        random: Random.new(1) }

  # A Core, its routes the LAN's and through to the loopback.
  def core(address, file = {}, to_lo: A)
    routes(Core.new(**options(config(address, file))), to_lo)
  end

  def behaviour(name, file = {}, to_lo: A, **opts)
    routes(Behaviour.new(name, after: ACT - 100, **opts, **options(config(X, file))), to_lo)
  end

  def routes(c, to_lo)
    c.mrib.add('10.0.12.0/24', interface: 'eth1', pref: 0, metric: 0)
    via = to_lo.to_s.start_with?('10.0.13.') ? 'eth0' : 'eth1'
    c.mrib.add("#{LO}/32", interface: via, next_hop: to_lo, pref: 110, metric: 10) unless to_lo == :self
    c
  end

  def a(file = {}) = core(A, { 'addresses' => [LO] }.merge(file), to_lo: :self)

  def b(file = {}, to_lo: A)
    c = core(B, { 'interfaces' => { 'eth1' => { 'address' => B }, 'eth2' => { 'address' => '10.0.98.1' } } }
                 .merge(file), to_lo: to_lo)
    c.mrib.add('10.0.98.0/24', interface: 'eth2', pref: 0, metric: 0)
    c
  end

  def receiver = { 'static_joins' => [{ 'interface' => 'eth2', 'group' => G }] }

  def ip(payload, src:, dst:)
    head = [0x45, 0, 20 + payload.bytesize, 0, 0, 1, Codec::PROTOCOL, 0].pack('CCnnnCCn').b <<
           IPAddr.new(src).hton << IPAddr.new(dst).hton
    head + payload
  end

  def own(c) = c.config.interfaces.values.map(&:address) + c.config.addresses

  # What from sent, logged as [time, from, message], to every other
  # router of the LAN, or to the one with a unicast's address; and what
  # each sends back, in turn.
  def deliver(from, actions)
    actions.each do |act|
      case act
      when Core::Multicast
        next unless act.interface == 'eth1'

        @sent << [@clock.now, act.src.to_s, act.message]
        pkt = ip(act.message.encode(src: act.src, dst: ALL), src: act.src, dst: ALL)
        (@lan - [from]).each { |c| deliver(c, c.receive('eth1', pkt)) }
      when Tree::Unicast
        @sent << [@clock.now, act.src.to_s, act.message]
        to = @lan.find { own(_1).include?(act.dst.to_s) } or next
        deliver(to, to.receive('eth1', ip(act.message.encode, src: act.src.to_s, dst: act.dst.to_s)))
      end
    end
  end

  def start(*routers)
    @lan = routers
    routers.each { deliver(_1, _1.start) }
  end

  # Every timer of the LAN fired, in time order, up to until.
  def run_to(until_t)
    10_000.times do
      due = @lan.map(&:next_due).compact.min
      break if due.nil? || due > until_t

      @clock.set(due) if due > @clock.now
      @lan.each { |c| deliver(c, c.tick) if c.next_due && c.next_due <= @clock.now }
    end
    @clock.set(until_t) if until_t > @clock.now
  end

  # What from sent of a type, as [time, message], since a time.
  def sent(from, type, since: 0)
    @sent.select { |t, src, m| src == from && m.is_a?(type) && t >= since }.map { [_1[0], _1[2]] }
  end

  def neighbor?(c, address) = c.neighbors_view.any? { _1[:address] == address }
  def dr(c) = c.interfaces_view.find { _1[:name] == 'eth1' }[:dr]
  def star_g(c) = c.mroutes_view(G).find { _1[:kind] == :star_g }
  def sg(c, kind = :sg) = c.mroutes_view(G).find { _1[:kind] == kind }
  def events(c, kind) = c.events.since(0).select { _1.kind == kind }.map(&:message)

  def udp(source = S)
    packet = [0x45, 0, 32, 0, 0, 8, 17, 0].pack('CCnnnCCn').b << IPAddr.new(source).hton << IPAddr.new(G).hton
    packet[10, 2] = [Codec.checksum(packet)].pack('n')
    packet << [5000, 5000, 12, 0].pack('nnnn') << 'data'
  end

  # A packet from S at B, the source's DR: the kernel's NOCACHE, then
  # the packet whole from the register VIF.
  def data_at(c)
    deliver(c, c.upcall(:nocache, 'eth2', S, G))
    deliver(c, c.upcall(:wholepkt, Tree::REGISTER_VIF, S, G, udp))
  end

  def test_the_scripts
    assert_equal %i[silent restart goodbye dr_grab no_override assert_win no_register_stop wrong_rp bsr_take],
                 Behaviour::SCRIPTS.keys
    x = behaviour(:assert_win, group: G)
    assert_equal 'RFC 7761 4.6.1', x.rfc
    assert_equal 'we lose the assert and stop forwarding for 180 s', x.expect
    assert_raise(ArgumentError) { behaviour(:no_override, group: G) }
    assert_raise(ArgumentError) { behaviour(:lies) }
  end

  # Until it acts, a Behaviour is the Core it runs.
  def test_before_it_acts
    @a = a
    @x = behaviour(:silent)
    start(@a, @x)
    run_to(ACT - 0.1)
    assert_not_empty sent(X, Hello)
    assert neighbor?(@a, X)
    assert neighbor?(@x, A)
  end

  # adopt: a Core already running taken over, its script counted from
  # then, as pim4r-sim's /api/behave will.
  def test_adopt
    @a = a
    plain = core(X)
    start(@a, plain)
    run_to(150)
    @x = Behaviour.new(:goodbye, core: plain, after: 5)
    @lan = [@a, @x]
    deliver(@x, @x.adopt)
    run_to(154.9)
    assert neighbor?(@a, X)
    run_to(155)
    refute neighbor?(@a, X)
    assert_equal [155.0], sent(X, Hello, since: 150).select { _1[1].holdtime.zero? }.map(&:first)
  end

  # silent: X, the DR, sends no Hello from 110; A and B forget it at
  # its holdtime, 105 s after its last Hello, and B is DR (4.3.2).
  def test_silent
    @a = a
    @b = b
    @x = behaviour(:silent)
    start(@a, @b, @x)
    run_to(ACT - 0.1)
    assert_equal X, dr(@a)
    last = sent(X, Hello).last[0]
    run_to(last + 104.9)
    assert_empty sent(X, Hello, since: ACT)
    assert neighbor?(@a, X)
    assert_equal X, dr(@b)
    run_to(last + 105.1)
    refute neighbor?(@a, X)
    refute neighbor?(@b, X)
    assert_equal B, dr(@a)
    assert_equal B, dr(@b)
  end

  # restart: X's GenID changes at 110. A and B take it as a restart, and
  # B, whose RPF neighbor toward the RP is X, joins again through it
  # within t_override, 2.5 s (4.3.1, 4.5.7).
  def test_restart
    @a = a
    @b = b(receiver, to_lo: X)
    @x = behaviour(:restart)
    start(@a, @b, @x)
    run_to(ACT - 0.1)
    assert_equal({ state: :joined, rpf: "#{X} on eth1" }, star_g(@b)[:upstream].slice(:state, :rpf))
    genid = @b.neighbors_view.find { _1[:address] == X }[:genid]
    run_to(ACT + 6)
    assert_not_equal genid, @b.neighbors_view.find { _1[:address] == X }[:genid]
    assert_include events(@b, :neighbor).join("\n"), "neighbor #{X} restarted"
    joins = sent(B, JoinPrune, since: ACT).map(&:first)
    assert_operator joins.first, :<=, ACT + 2.5, joins.inspect
    assert_operator sent(B, Hello, since: ACT).first[0], :<=, ACT + 5
    # The Core's own Hellos after it carry the new GenID too: one
    # restart, not one at each Hello.
    run_to(ACT + 100)
    genids = sent(X, Hello, since: ACT).map { _1[1].option(:genid).value }
    assert_operator genids.size, :>=, 3
    assert_equal [(genid + 1) & 0xffff_ffff], genids.uniq
    assert_equal 1, events(@b, :neighbor).grep(/#{X} restarted/).size
  end

  # goodbye: X's Hello with holdtime 0 at 110; A and B forget it at once
  # (4.3.1). Its next periodic Hello brings it back.
  def test_goodbye
    @a = a
    @b = b
    @x = behaviour(:goodbye)
    start(@a, @b, @x)
    run_to(ACT)
    assert_equal [0], sent(X, Hello, since: ACT).map { _1[1].holdtime }
    refute neighbor?(@a, X)
    refute neighbor?(@b, X)
    run_to(ACT + 31)
    assert neighbor?(@a, X)
    assert neighbor?(@b, X)
  end

  # dr_grab: X, at priority 0 and not DR, sends the highest priority
  # there is at 110: it is DR at A, B and itself (4.3.2), and a source
  # on the LAN is registered by X, not by B.
  def test_dr_grab
    @a = a
    @b = b
    @x = behaviour(:dr_grab, { 'interfaces' => { 'eth1' => { 'address' => X, 'dr_priority' => 0 } } })
    start(@a, @b, @x)
    run_to(ACT - 0.1)
    assert_equal B, dr(@a)
    run_to(ACT + 0.1)
    assert_equal [X, X, X], [dr(@a), dr(@b), dr(@x)]
    assert_equal [[ACT, 0xffff_ffff]], sent(X, Hello, since: ACT).first(1).map { [_1[0], _1[1].option(:dr_priority).value] }
    assert_equal 0xffff_ffff, @a.neighbors_view.find { _1[:address] == X }[:dr_priority]
    on_lan = lambda do |c|
      c.upcall(:nocache, 'eth1', '10.0.12.50', G) + c.upcall(:wholepkt, Tree::REGISTER_VIF, '10.0.12.50', G, udp('10.0.12.50'))
    end
    assert_empty on_lan.(@b).grep(Tree::Unicast)
    assert_not_empty on_lan.(@x).grep(Tree::Unicast).select { _1.message.is_a?(Register) }
  end

  # no_override: B and X both downstream of A, B with a receiver. X
  # prunes (*,G) at 110 and never joins it; B overrides within
  # t_override, and A keeps forwarding onto the LAN (4.5.1), then and
  # at X's every prune after.
  def test_no_override
    @a = a
    @b = b(receiver)
    # X's Core has a receiver too: its Joins, which would override its
    # own Prune, are dropped.
    @x = behaviour(:no_override, { 'interfaces' => { 'eth1' => { 'address' => X }, 'eth3' => { 'address' => '10.0.97.1' } },
                                   'static_joins' => [{ 'interface' => 'eth3', 'group' => G }] },
                   group: G, upstream: A, interface: 'eth1')
    start(@a, @b, @x)
    run_to(ACT - 0.1)
    assert_equal ['eth1'], star_g(@a)[:downstream].map { _1[:interface] }
    run_to(ACT + 10)
    prune = sent(X, JoinPrune, since: ACT).first
    assert_equal [ACT, [{ group: "#{G}/32", prunes: [{ source: LO, wildcard: true, rpt: true }] }]],
                 [prune[0], prune[1].to_hash[:groups]]
    join = sent(B, JoinPrune, since: ACT).first
    assert_operator join[0], :<=, ACT + 2.5
    assert_equal [{ interface: 'eth1', state: :join }], star_g(@a)[:downstream].map { _1.slice(:interface, :state) }
    run_to(ACT + 250)
    assert_equal 5, sent(X, JoinPrune, since: ACT).size
    assert_empty sent(X, JoinPrune, since: ACT).select { _1[1].to_hash[:groups].any? { |g| g[:joins] } }
    assert_equal [{ interface: 'eth1', state: :join }], star_g(@a)[:downstream].map { _1.slice(:interface, :state) }
  end

  # no_override, with X alone downstream: its Prune takes the LAN out
  # of A's (*,G), and the Joins of X's own Core, which wants the group,
  # never bring it back.
  def test_no_override_alone
    @a = a
    @x = behaviour(:no_override, { 'interfaces' => { 'eth1' => { 'address' => X }, 'eth3' => { 'address' => '10.0.97.1' } },
                                   'static_joins' => [{ 'interface' => 'eth3', 'group' => G }] },
                   group: G, upstream: A, interface: 'eth1')
    start(@a, @x)
    run_to(ACT - 0.1)
    assert_equal ['eth1'], star_g(@a)[:downstream].map { _1[:interface] }
    run_to(ACT + 200)
    assert_nil star_g(@a)&.dig(:downstream)
    assert_empty sent(X, JoinPrune, since: ACT).select { _1[1].to_hash[:groups].any? { |g| g[:joins] } }
  end

  # assert_win: A, the RP, forwards (*,G) onto the LAN to B. X, which
  # reaches the RP by eth0, off the LAN, as a forwarder onto it would,
  # asserts (*,G) with metric 0 at 110: A loses and stops forwarding
  # there, and B's Joins go to X (4.6.1, 4.6.2). X asserts again before
  # B's Assert Timer, 180 s, runs out, so B's Joins stay with X; A's
  # (*,G) on the LAN then expires, and with it A's Assert state.
  def test_assert_win
    @a = a
    @b = b(receiver)
    @x = behaviour(:assert_win, { 'interfaces' => { 'eth1' => { 'address' => X }, 'eth0' => { 'address' => '10.0.13.3' } } },
                   to_lo: '10.0.13.1', group: G, interface: 'eth1')
    @x.mrib.add('10.0.13.0/24', interface: 'eth0', pref: 0, metric: 0)
    start(@a, @b, @x)
    run_to(ACT - 0.1)
    assert_nil star_g(@a)[:asserts]
    assert_equal ['eth1'], star_g(@a)[:olist]
    run_to(ACT + 1)
    assert_equal [{ interface: 'eth1', state: :loser, winner: X }],
                 star_g(@a)[:asserts].map { _1.slice(:interface, :state, :winner) }
    assert_equal "#{X} on eth1", star_g(@b)[:upstream][:rpf]
    assert_equal [], star_g(@a)[:olist], 'A no longer forwards onto the LAN'
    run_to(ACT + 400)
    assert_equal 3, sent(X, Assert, since: ACT).size
    assert_equal ["#{X} on eth1"], [star_g(@b)[:upstream][:rpf]]
    assert_equal [X], sent(B, JoinPrune, since: ACT + 300).map { _1[1].upstream.to_s }.uniq
    assert_nil star_g(@a)&.dig(:asserts)
    assert_nil star_g(@a)&.dig(:downstream)
  end

  # A correct RP with no receiver stops the DR's Registers (4.4.1); the
  # contrast for no_register_stop.
  def test_a_correct_rp_stops_registers
    rp = { 'static_rps' => [{ 'group' => '224.0.0.0/4', 'rp' => X }] }
    @b = b(rp)
    @x = core(X, rp)
    start(@b, @x)
    run_to(ACT)
    data_at(@b)
    assert_not_empty sent(X, RegisterStop)
    assert_equal :prune, sg(@b)[:register][:state]
  end

  # no_register_stop: X is RP and sends no Register-Stop from 110; B,
  # the source's DR, keeps encapsulating.
  def test_no_register_stop
    rp = { 'static_rps' => [{ 'group' => '224.0.0.0/4', 'rp' => X }] }
    @b = b(rp)
    @x = behaviour(:no_register_stop, rp)
    start(@b, @x)
    run_to(ACT)
    3.times do
      data_at(@b)
      run_to(@clock.now + 30)
    end
    assert_empty sent(X, RegisterStop)
    # B registers from its address on the source's LAN.
    assert_equal 3, sent('10.0.98.1', Register).size
    assert_equal :join, sg(@b)[:register][:state]
  end

  # wrong_rp: X joins (*,G) toward OTHER, not RP(G), with a Prune(S,G,rpt)
  # in the same entry. A drops the Join and records it; the Prune is
  # read (4.5.1).
  def test_wrong_rp
    @a = a
    @x = behaviour(:wrong_rp, group: G, upstream: A, rp: OTHER, source: S)
    start(@a, @x)
    run_to(ACT + 1)
    assert_equal [{ group: "#{G}/32", joins: [{ source: OTHER, wildcard: true, rpt: true }],
                    prunes: [{ source: S, rpt: true }] }], sent(X, JoinPrune, since: ACT).first[1].to_hash[:groups]
    assert_nil star_g(@a), 'no (*,G) from a Join toward another RP'
    assert_match(/rp_mismatch/, events(@a, :finding).join("\n"))
    assert_not_nil sg(@a, :sg_rpt), 'the Prune(S,G,rpt) read'
  end

  # bsr_take: A is the elected BSR. X sends Bootstraps at BSR priority
  # 255 from 110, X the RP of every group: A stands down as Candidate,
  # B takes X as BSR and as RP(G), and joins toward X (RFC 5059 3.1).
  def test_bsr_take
    bsr = { 'candidate_bsr' => { 'address' => LO, 'priority' => 10 },
            'candidate_rp' => { 'address' => LO, 'groups' => ['239.0.0.0/8'] } }
    @a = core(A, { 'addresses' => [LO] }.merge(bsr).merge('static_rps' => []), to_lo: :self)
    @b = b(receiver.merge('static_rps' => []))
    @x = behaviour(:bsr_take, { 'static_rps' => [] })
    start(@a, @b, @x)
    run_to(ACT - 0.1)
    assert_equal({ state: :elected, bsr: LO }, @a.bsr_view.slice(:state, :bsr))
    assert_equal LO, @b.bsr_view[:bsr]
    run_to(ACT + 1)
    assert_equal({ state: :candidate, bsr: X, priority: 255 }, @a.bsr_view.slice(:state, :bsr, :priority))
    assert_equal({ state: :accept_preferred, bsr: X, priority: 255 }, @b.bsr_view.slice(:state, :bsr, :priority))
    assert_equal [['224.0.0.0/4', X]], @b.rp_view.select { _1[:origin] == :bsr }.map { _1.values_at(:group, :rp) }
    assert_equal "#{X} on eth1", star_g(@b)[:upstream][:rpf]
    # A router that comes up later: X, the DR, primes it (5059 3.5),
    # with no Bootstrap of A's.
    c = core('10.0.12.4', { 'static_rps' => [] })
    @lan << c
    deliver(c, c.start)
    run_to(ACT + 130)
    assert_equal [X], sent(X, Bootstrap, since: ACT).map { _1[1].bsr.to_s }.uniq
    assert_equal X, c.bsr_view[:bsr]
    assert_equal X, @b.bsr_view[:bsr]
    assert_operator sent(X, Bootstrap, since: ACT).size, :>=, 3
  end
end

#!/bin/bash
# Records the producers' fixtures: FRR 10.7.1's assert metrics and route
# table on F1, and the routes ospfv2's ospfd and isis's isisd give one
# hop further, in P; PIM::Producers is held to FRR's numbers with them.
#
#   S's LAN 10.0.99.0/24 --s2-- F2 --t2-- 10.0.95.0/24, IS-IS only
#   F2: statics 10.0.98.0/24 (OSPF E2, 50) and 10.0.96.0/24 (E1, 30)
#   F1 --x1/x2-- F2, and F1 --y1/y3-- F3 --z3/z2-- F2: equal cost
#   F1 --r1-- O, a receiver joined to (S,232.1.1.1) for the four S
#   F1 --w1/wo-- P: ospfd and isisd, the link at cost 1 in both
#
# F1, F2 and F3 run FRR's pimd, ospfd and isisd. O's SSM joins and S's
# data give F1 (S,G) state on r1, where `show ip pim assert-metric`
# names the preference and metric F1 would assert with. ospfd and
# isisd run from ~/ospfv2 and ~/isis, with ~/bfd4r and ~/datalink-socket.
#
# Root, Docker. Takes about 100 s. Writes frr-assert-metric.txt,
# frr-routes.json, ospfd-routes.json, isisd-routes.json and
# kernel-routes.txt, P's kernel routes.
#
#   sudo env HOME=$HOME test/fixtures/producers/record.sh
set -e
cd "$(dirname "$0")"
D=$(pwd)
ROOT=$(cd ../../.. && pwd)
IMG=quay.io/frrouting/frr:10.7.1
W=$(mktemp -d)
RUN=/run/pim4r-producers
cleanup() {
  kill $(jobs -p) 2>/dev/null || true
  for n in F1 F2 F3; do docker rm -f producers-$n >/dev/null 2>&1; done
  for n in S O P; do ip netns del producers$n 2>/dev/null; done
  rm -rf "${RUN:?}" "${W:?}"
}
trap cleanup EXIT
docker run --rm --entrypoint cat $IMG /etc/frr/daemons > $W/daemons
sed -i 's/^ospfd=no/ospfd=yes/; s/^isisd=no/isisd=yes/; s/^pimd=no/pimd=yes/' $W/daemons
: > $W/vtysh.conf
for n in F1 F2 F3; do
  docker rm -f producers-$n >/dev/null 2>&1 || true
  docker run -d --name producers-$n --privileged --network none -v $W/daemons:/etc/frr/daemons:ro \
    -v $D/$n.conf:/etc/frr/frr.conf:ro -v $W/vtysh.conf:/etc/frr/vtysh.conf:ro $IMG > /dev/null
done
p() { docker inspect -f '{{.State.Pid}}' producers-$1; }
P1=$(p F1); P2=$(p F2); P3=$(p F3)
for n in S O P; do ip netns add producers$n; done
ip link add x1 netns $P1 type veth peer name x2 netns $P2
ip link add y1 netns $P1 type veth peer name y3 netns $P3
ip link add z3 netns $P3 type veth peer name z2 netns $P2
ip link add s2 netns $P2 type veth peer name sh netns producersS
ip link add t2 netns $P2 type veth peer name th netns producersS
ip link add r1 netns $P1 type veth peer name ro netns producersO
ip link add w1 netns $P1 type veth peer name wo netns producersP
ns() { nsenter -t $1 -n sh -c "$2"; }
up() { ns $1 "ip a add $2 dev $3; ip l set $3 up"; }
up $P1 10.0.12.1/24 x1; up $P1 10.0.13.1/24 y1; up $P1 10.0.50.1/24 r1; up $P1 10.0.60.1/24 w1
ns $P1 "ip a add 1.1.1.1/32 dev lo"
up $P2 10.0.12.2/24 x2; up $P2 10.0.23.2/24 z2; up $P2 10.0.99.1/24 s2; up $P2 10.0.95.1/24 t2
ns $P2 "ip a add 2.2.2.2/32 dev lo"
up $P3 10.0.13.3/24 y3; up $P3 10.0.23.3/24 z3
ns $P3 "ip a add 3.3.3.3/32 dev lo"
S="ip netns exec producersS"; O="ip netns exec producersO"; P="ip netns exec producersP"
$S ip l set lo up; $S ip a add 10.0.99.50/24 dev sh; $S ip l set sh up
$S ip a add 10.0.98.50/32 dev sh; $S ip a add 10.0.96.50/32 dev sh
$S ip a add 10.0.95.50/24 dev th; $S ip l set th up
$S ip r add default via 10.0.99.1; $S ip r add 224.0.0.0/4 dev sh
$O ip l set lo up; $O ip a add 10.0.50.2/24 dev ro; $O ip l set ro up
$P ip l set lo up; $P ip a add 10.0.60.2/24 dev wo; $P ip l set wo up
mkdir -p $RUN
cp ospfd.conf $W/   # ospfd writes its kernel state beside its file
$P ruby -I $HOME/ospfv2/lib -I $HOME/bfd4r/lib $HOME/ospfv2/bin/ospfd -f $W/ospfd.conf -s $RUN/ospfd.sock -l $W/ospfd.log &
$P ruby -I $HOME/isis/lib -I $HOME/datalink-socket/lib -I $HOME/bfd4r/lib $HOME/isis/exe/isisd -c $D/isisd.yml \
  -s $RUN/isisd.sock -l $W/isisd.log &
sleep 70
SRC="10.0.99.50 10.0.98.50 10.0.96.50 10.0.95.50"
$O ruby $D/ssm_join.rb 232.1.1.1 10.0.50.2 30 $SRC &
sleep 3
for s in $SRC; do $S ruby $ROOT/test/kernel/send.rb $s 232.1.1.1 20 0.25 1 & done
sleep 6
docker exec producers-F1 vtysh -c 'show ip pim assert-metric' > frr-assert-metric.txt
docker exec producers-F1 vtysh -c 'show ip route json' | python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin), indent=2))' > frr-routes.json
ask() {
  $P ruby -rsocket -rjson -e 's = UNIXSocket.new(ARGV[0]); s.puts(JSON.generate(id: 1, method: "show.routes", params: {}))
    puts JSON.pretty_generate(JSON.parse(s.gets).fetch("result"))' "$1"
}
ask $RUN/ospfd.sock > ospfd-routes.json
ask $RUN/isisd.sock > isisd-routes.json
$P ip -N route show > kernel-routes.txt   # protocols as numbers
cat frr-assert-metric.txt

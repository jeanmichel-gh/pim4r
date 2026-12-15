#!/bin/bash
# Records test/fixtures/frr-routes/routes.json: FRR 10.7.1's `show ip
# route json` on F1, with OSPF, IS-IS, connected and static routes, the
# administrative distances PIM::KernelMrib's preferences are held to.
#
#   F1 (pimd ospfd isisd) --x1/x2-- F2 (ospfd isisd) --s2-- S 10.0.99.50
#   F1 --y1/y3-- F3 --z3/z2-- F2       two equal-cost paths to S and F2
#   F1 --r1-- a namespace on 10.0.50.0/24; a static 10.0.77.0/24 there
#
# Root, Docker. Takes about 80 s. Also prints FRR pimd's RPF for S and
# for F2's loopback, its choice among the equal-cost next hops.
#
#   sudo test/fixtures/frr-routes/record.sh
set -e
cd "$(dirname "$0")"
IMG=quay.io/frrouting/frr:10.7.1
D=$(pwd); W=$(mktemp -d)
docker run --rm --entrypoint cat $IMG /etc/frr/daemons > $W/daemons
sed -i 's/^ospfd=no/ospfd=yes/; s/^isisd=no/isisd=yes/; s/^pimd=no/pimd=yes/' $W/daemons
: > $W/vtysh.conf
for n in F1 F2 F3; do
  docker rm -f mrib-$n >/dev/null 2>&1 || true
  docker run -d --name mrib-$n --privileged --network none -v $W/daemons:/etc/frr/daemons:ro -v $D/$n.conf:/etc/frr/frr.conf:ro -v $W/vtysh.conf:/etc/frr/vtysh.conf:ro $IMG >/dev/null
done
p() { docker inspect -f '{{.State.Pid}}' mrib-$1; }
P1=$(p F1); P2=$(p F2); P3=$(p F3)
ip netns add mribS; ip netns add mribO
ip link add x1 netns $P1 type veth peer name x2 netns $P2
ip link add y1 netns $P1 type veth peer name y3 netns $P3
ip link add z3 netns $P3 type veth peer name z2 netns $P2
ip link add s2 netns $P2 type veth peer name sh netns mribS
ip link add r1 netns $P1 type veth peer name ro netns mribO
ns() { nsenter -t $1 -n sh -c "$2"; }
ns $P1 "ip a add 10.0.12.1/24 dev x1; ip a add 10.0.13.1/24 dev y1; ip a add 10.0.50.1/24 dev r1; ip l set x1 up; ip l set y1 up; ip l set r1 up; ip a add 1.1.1.1/32 dev lo"
ns $P2 "ip a add 10.0.12.2/24 dev x2; ip a add 10.0.23.2/24 dev z2; ip a add 10.0.99.1/24 dev s2; ip l set x2 up; ip l set z2 up; ip l set s2 up; ip a add 2.2.2.2/32 dev lo"
ns $P3 "ip a add 10.0.13.3/24 dev y3; ip a add 10.0.23.3/24 dev z3; ip l set y3 up; ip l set z3 up; ip a add 3.3.3.3/32 dev lo"
ip -n mribS a add 10.0.99.50/24 dev sh; ip -n mribS l set sh up; ip -n mribS r add default via 10.0.99.1
ip -n mribO a add 10.0.50.2/24 dev ro; ip -n mribO l set ro up
trap ./stop.sh EXIT
sleep 75
docker exec mrib-F1 vtysh -c 'show ip route json' | python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin), indent=2))' > routes.json
docker exec mrib-F1 vtysh -c 'show ip rpf 10.0.99.50' -c 'show ip rpf 2.2.2.2'

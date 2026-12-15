#!/bin/bash
# Records test/fixtures/frr-pim.pcap and frr-pim6.pcap from FRR's pimd
# and pim6d.
#
#   fx  10.99.0.0/24, fd99::/64   a .11 (RP, candidate BSR), b .12
#   fxs 10.98.0.0/24              b .12 (the source's DR), src .10
#   fxr 10.97.0.0/24              a .11, with a static join to 239.1.1.1
#
# src sends UDP to 239.1.1.1 every half second. b registers it to a; a
# joins (S,G) toward src through b and stops the registers; b probes
# with Null-Registers (register-suppress-time 11; FRR refuses one not
# above twice the 5 s probe time, RFC 7761 4.11). b joins (*,G) for
# 239.1.2.2 toward a, and is a candidate RP for 239.2.0.0/16, so a
# floods Bootstraps with b in its RP-set. pim6d sends Hellos on fx.
#
# Captured on fx's and fxs's bridges for 45 seconds
# (PIM4R_RECORD_SECONDS). Run on a host with Docker and tcpdump, as a
# user who may sudo tcpdump. PIM4R_KEEP=1 leaves the containers up, to
# look at them; remove them by hand after.
set -eu
IMG=${PIM4R_FRR_IMAGE:-quay.io/frrouting/frr:10.7.1}
OUT=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
SECONDS_=${PIM4R_RECORD_SECONDS:-45}
cleanup() {
  docker rm -f pim4r-fx-a pim4r-fx-b pim4r-fx-src >/dev/null 2>&1 || true
  for n in fx fxs fxr; do docker network rm pim4r-$n >/dev/null 2>&1 || true; done
  rm -rf "$WORK"
}
trap cleanup EXIT
[ -n "${PIM4R_KEEP:-}" ] && trap - EXIT
cleanup; WORK=$(mktemp -d)

docker run --rm --entrypoint cat "$IMG" /etc/frr/daemons |
  sed -e 's/^pimd=no/pimd=yes/' -e 's/^pim6d=no/pim6d=yes/' > "$WORK/daemons"

cat > "$WORK/a.conf" <<'CONF'
frr defaults traditional
hostname a
ip route 10.98.0.0/24 10.99.0.12
interface eth0
 ip pim
 ipv6 pim
interface eth1
 ip pim
 ip igmp
 ip igmp join-group 239.1.1.1
router pim
 rp 10.99.0.11 239.1.0.0/16
 bsr candidate-bsr priority 10 source address 10.99.0.11
CONF
cat > "$WORK/b.conf" <<'CONF'
frr defaults traditional
hostname b
interface eth0
 ip pim
 ipv6 pim
interface eth1
 ip pim
 ip igmp
 ip igmp join-group 239.1.2.2
router pim
 rp 10.99.0.11 239.1.0.0/16
 register-suppress-time 11
 bsr candidate-rp interval 5 source address 10.99.0.12
 bsr candidate-rp group 239.2.0.0/16
CONF

docker network create --ipv6 --subnet 10.99.0.0/24 --subnet fd99::/64 \
  -o com.docker.network.bridge.name=br-pim4rfx pim4r-fx >/dev/null
docker network create --subnet 10.98.0.0/24 \
  -o com.docker.network.bridge.name=br-pim4rfxs pim4r-fxs >/dev/null
docker network create --subnet 10.97.0.0/24 pim4r-fxr >/dev/null

# eth0 on fx, eth1 on the second network, before FRR starts.
for n in a b; do
  ip=$([ $n = a ] && echo 11 || echo 12)
  second=$([ $n = a ] && echo fxr || echo fxs)
  docker create --name pim4r-fx-$n --hostname $n --network pim4r-fx --ip 10.99.0.$ip \
    --privileged -v "$WORK/daemons:/etc/frr/daemons:ro" \
    -v "$WORK/$n.conf:/etc/frr/frr.conf:ro" "$IMG" >/dev/null
  docker network connect --ip 10.9$([ $n = a ] && echo 7 || echo 8).0.$ip pim4r-$second pim4r-fx-$n
done
docker create --name pim4r-fx-src --network pim4r-fxs --ip 10.98.0.10 --entrypoint python3 "$IMG" -c '
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 8)
n = 0
while True:
    s.sendto(b"pim4r %06d" % n, ("239.1.1.1", 5000)); n += 1; time.sleep(0.5)
' >/dev/null

for i in fx fxs; do
  sudo timeout "$SECONDS_" tcpdump -i br-pim4r$i -U -w "$WORK/$i.pcap" 'ip proto 103 or ip6 proto 103' 2>/dev/null &
done
sleep 1
docker start pim4r-fx-a pim4r-fx-b >/dev/null
sleep 8
docker start pim4r-fx-src >/dev/null
wait
sudo chown "$(id -u)" "$WORK"/*.pcap
# One file per family, both bridges merged by time.
tcpdump -r "$WORK/fx.pcap" -w "$WORK/fx4.pcap" ip 2>/dev/null
tcpdump -r "$WORK/fx.pcap" -w "$OUT/frr-pim6.pcap" ip6 2>/dev/null
python3 - "$WORK/fx4.pcap" "$WORK/fxs.pcap" "$OUT/frr-pim.pcap" <<'PY'
import struct, sys
def read(p):
    d = open(p, 'rb').read(); hdr, d = d[:24], d[24:]; out = []
    while d:
        ts, tu, inc, orig = struct.unpack('<IIII', d[:16]); out.append(((ts, tu), d[:16 + inc])); d = d[16 + inc:]
    return hdr, out
h, a = read(sys.argv[1]); _, b = read(sys.argv[2])
open(sys.argv[3], 'wb').write(h + b''.join(r for _, r in sorted(a + b, key=lambda x: x[0])))
PY
# tcpdump's line of each packet, for pim4r capture's summaries
# (test/unit/capture_test.rb).
for f in frr-pim frr-pim6; do
  tcpdump -nr "$OUT/$f.pcap" 2>/dev/null | grep -o 'PIM.*' > "$OUT/$f.tcpdump.txt"
done
for f in frr-pim frr-pim6; do
  echo "$f.pcap:"; tcpdump -nr "$OUT/$f.pcap" 2>/dev/null | awk '{ $1 = ""; print }' | sed -E 's/, length [0-9]+//' |
    sed -E 's/^ IP6? //; s/ > [^:]*:/:/' | awk -F': ' '{ print $2 }' | sed -E 's/,.*//' | sort | uniq -c
done

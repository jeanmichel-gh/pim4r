#!/bin/bash
# Records test/fixtures/igmp.pcap: IGMP from FRR's pimd and from Linux
# hosts, all three versions.
#
#   ig3  10.96.0.0/24  q3 .11, FRR querier at version 3 (the default)
#                      h3 .20, a Linux host at version 3
#   ig2  10.95.0.0/24  q2 .11, FRR querier at version 2
#                      h2 .20, a Linux host forced to version 2
#                      h1 .21, a Linux host forced to version 1
#
# h3 joins 239.1.1.1 from any source, then blocks and allows 10.8.8.8
# on it; joins 232.1.1.1 from 10.9.9.9 and 10.9.9.10, then drops
# 10.9.9.10; joins 239.3.3.3 and keeps it; then leaves 239.1.1.1. So it
# sends TO_EX, BLOCK, ALLOW and TO_IN, and IS_IN and IS_EX to the
# General Queries, and q3 sends General, Group Specific and
# Group-and-Source Specific Queries. h2 joins and leaves 239.2.2.2, so
# q2 sends a v2 Group Specific Query; h1 joins 239.4.4.4. A host's join
# is a socket held open (RFC 9776 section 2).
#
# Captured on both bridges for 40 seconds (PIM4R_RECORD_SECONDS). Run on
# a host with Docker and tcpdump, as a user who may sudo tcpdump.
# PIM4R_KEEP=1 leaves the containers up, to look at them; remove them
# by hand after.
set -eu
IMG=${PIM4R_FRR_IMAGE:-quay.io/frrouting/frr:10.7.1}
OUT=$(cd "$(dirname "$0")" && pwd)
SECONDS_=${PIM4R_RECORD_SECONDS:-40}
cleanup() {
  docker rm -f pim4r-ig-q3 pim4r-ig-h3 pim4r-ig-q2 pim4r-ig-h2 pim4r-ig-h1 >/dev/null 2>&1 || true
  for n in ig3 ig2; do docker network rm pim4r-$n >/dev/null 2>&1 || true; done
  rm -rf "$WORK"
}
WORK=$(mktemp -d)
trap cleanup EXIT
[ -n "${PIM4R_KEEP:-}" ] && trap - EXIT
cleanup; WORK=$(mktemp -d)

docker run --rm --entrypoint cat "$IMG" /etc/frr/daemons |
  sed -e 's/^pimd=no/pimd=yes/' > "$WORK/daemons"

# A query every 10 s, so the hosts answer a General Query while the
# capture runs. FRR refuses a Query Interval not above the Max Response
# Time, 10 s by default, so that goes to 5 s first.
for v in 3 2; do
  cat > "$WORK/q$v.conf" <<CONF
frr defaults traditional
hostname q$v
interface eth0
 ip pim
 ip igmp
 ip igmp version $v
 ip igmp query-max-response-time 50
 ip igmp query-interval 10
CONF
done

cat > "$WORK/h3.py" <<'PY'
import socket, struct, time
A = socket.inet_aton
IF = A('10.96.0.20')
def any_source(g):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, A(g) + IF)
    return s
def mreq_source(g, src):
    return A(g) + IF + A(src)
time.sleep(3)
s1 = any_source('239.1.1.1'); time.sleep(2)
s1.setsockopt(socket.IPPROTO_IP, socket.IP_BLOCK_SOURCE, mreq_source('239.1.1.1', '10.8.8.8')); time.sleep(2)
s1.setsockopt(socket.IPPROTO_IP, socket.IP_UNBLOCK_SOURCE, mreq_source('239.1.1.1', '10.8.8.8')); time.sleep(2)
s2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s2.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_SOURCE_MEMBERSHIP, mreq_source('232.1.1.1', '10.9.9.9'))
s2.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_SOURCE_MEMBERSHIP, mreq_source('232.1.1.1', '10.9.9.10')); time.sleep(2)
s2.setsockopt(socket.IPPROTO_IP, socket.IP_DROP_SOURCE_MEMBERSHIP, mreq_source('232.1.1.1', '10.9.9.10')); time.sleep(2)
s3 = any_source('239.3.3.3'); time.sleep(2)
s1.close(); time.sleep(60)
PY
cat > "$WORK/h2.py" <<'PY'
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
time.sleep(3)
s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton('239.2.2.2') + socket.inet_aton('10.95.0.20'))
time.sleep(14); s.close(); time.sleep(60)
PY
cat > "$WORK/h1.py" <<'PY'
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
time.sleep(4)
s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton('239.4.4.4') + socket.inet_aton('10.95.0.21'))
time.sleep(60)
PY

docker network create --subnet 10.96.0.0/24 -o com.docker.network.bridge.name=br-pim4rig3 pim4r-ig3 >/dev/null
docker network create --subnet 10.95.0.0/24 -o com.docker.network.bridge.name=br-pim4rig2 pim4r-ig2 >/dev/null

for v in 3 2; do
  docker create --name pim4r-ig-q$v --hostname q$v --network pim4r-ig$v --ip 10.9$((3 + v)).0.11 \
    --privileged -v "$WORK/daemons:/etc/frr/daemons:ro" \
    -v "$WORK/q$v.conf:/etc/frr/frr.conf:ro" "$IMG" >/dev/null
done
host() { # name network address force script
  docker create --name pim4r-ig-$1 --network pim4r-$2 --ip "$3" \
    --sysctl net.ipv4.conf.all.force_igmp_version="$4" \
    -v "$WORK/$5:/h.py:ro" --entrypoint python3 "$IMG" /h.py >/dev/null
}
host h3 ig3 10.96.0.20 0 h3.py
host h2 ig2 10.95.0.20 2 h2.py
host h1 ig2 10.95.0.21 1 h1.py

for i in ig3 ig2; do
  sudo timeout "$SECONDS_" tcpdump -i br-pim4r$i -U -w "$WORK/$i.pcap" igmp 2>/dev/null &
done
sleep 1
docker start pim4r-ig-q3 pim4r-ig-q2 pim4r-ig-h3 pim4r-ig-h2 pim4r-ig-h1 >/dev/null
wait
sudo chown "$(id -u)" "$WORK"/*.pcap
# Both bridges merged by time.
python3 - "$WORK/ig3.pcap" "$WORK/ig2.pcap" "$OUT/igmp.pcap" <<'PY'
import struct, sys
def read(p):
    d = open(p, 'rb').read(); hdr, d = d[:24], d[24:]; out = []
    while d:
        ts, tu, inc, orig = struct.unpack('<IIII', d[:16]); out.append(((ts, tu), d[:16 + inc])); d = d[16 + inc:]
    return hdr, out
h, a = read(sys.argv[1]); _, b = read(sys.argv[2])
open(sys.argv[3], 'wb').write(h + b''.join(r for _, r in sorted(a + b, key=lambda x: x[0])))
PY
# tcpdump's line of each packet, plain and -v, for to_s
# (test/unit/igmp/fixtures_test.rb).
tcpdump -nr "$OUT/igmp.pcap" 2>/dev/null | grep -o 'igmp.*' > "$OUT/igmp.tcpdump.txt"
echo "igmp.pcap:"; sed -E 's/ [0-9.]+(s)?\]?$//; s/[0-9.]{7,}.*//' "$OUT/igmp.tcpdump.txt" | sort | uniq -c

#!/bin/bash
# Removes what record.sh made. Root.
for n in F1 F2 F3; do docker rm -f mrib-$n >/dev/null 2>&1; done
ip netns del mribS 2>/dev/null
ip netns del mribO 2>/dev/null
true

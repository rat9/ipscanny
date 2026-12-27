#!/bin/bash
# Builds a pretend home network in network namespaces (needs root). Run a command inside it with:
#   ip netns exec scanner <command>
# "down" removes it again.
set -e
down() { for n in $(ip netns list | awk '/^(scanner|sw|dev[0-9]+)/{print $1}'); do ip netns del $n; done; }
[ "$1" = down ] && { down; exit; }
down
ip netns add sw; ip -n sw link add br0 type bridge; ip -n sw link set br0 up
attach() { # namespace address mac
  ip netns add $1; ip -n $1 link set lo up
  ip link add v$1 type veth peer name p$1
  ip link set p$1 netns sw; ip -n sw link set p$1 master br0 up
  ip link set v$1 netns $1; ip -n $1 link set v$1 name eth0
  [ -z "$3" ] || ip -n $1 link set eth0 address $3
  ip -n $1 addr add $2 dev eth0; ip -n $1 link set eth0 up; }
attach scanner 192.168.77.50/${PREFIX:-24}
ip -n scanner route add default via 192.168.77.1
attach dev1 192.168.77.1/24 00:00:0c:11:22:33     # router with a web page
attach dev2 192.168.77.20/24 00:11:32:aa:bb:cc    # answers pings only
attach dev3 192.168.77.21/24 da:11:32:aa:bb:cc    # tablet: ignores pings
attach dev4 192.168.77.254/24 00:80:77:01:02:03   # ssh and printer port
ip netns exec dev3 sh -c 'echo 1 > /proc/sys/net/ipv4/icmp_echo_ignore_all'

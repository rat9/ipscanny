#!/bin/bash
# Builds a pretend home network in network namespaces (needs root). Run a command inside it with:
#   ip netns exec scanner <command>
# "down" removes it again.
set -e
down() { for n in $(ip netns list | awk '/^dev[0-9]+/{print $1}'); do ip netns pids $n | xargs -r kill; done
	for n in $(ip netns list | awk '/^(scanner|sw|dev[0-9]+)/{print $1}'); do ip netns del $n; done; }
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
attach dev5 192.168.77.60/24 06:aa:bb:cc:dd:05    # TV with a random address that introduces itself over UPnP
attach dev6 192.168.77.61/24 06:aa:bb:cc:dd:06    # iPhone with a random address: only port 62078
attach dev7 192.168.77.62/24 06:aa:bb:cc:dd:07    # random address, only the router knows its name
attach dev8 192.168.77.63/24 8c:1f:64:ff:81:23    # small maker (MA-S block)
attach dev9 192.168.77.64/24 06:aa:bb:cc:dd:09    # Mac with a random address, over mDNS
ip netns exec dev5 python3 "$(dirname "$0")/fake-names.py" upnp >/dev/null 2>&1 &
ip netns exec dev9 python3 "$(dirname "$0")/fake-names.py" apple >/dev/null 2>&1 &
ip netns exec dev2 python3 "$(dirname "$0")/fake-names.py" netbios >/dev/null 2>&1 &
ip netns exec dev3 python3 "$(dirname "$0")/fake-names.py" mdns >/dev/null 2>&1 &
ip netns exec dev6 python3 "$(dirname "$0")/fake-names.py" port 62078 >/dev/null 2>&1 &
ip netns exec dev1 python3 "$(dirname "$0")/fake-names.py" port 21 >/dev/null 2>&1 &
ip netns exec dev1 python3 "$(dirname "$0")/fake-names.py" dns >/dev/null 2>&1 &
ip netns exec dev6 python3 "$(dirname "$0")/fake-names.py" llmnr >/dev/null 2>&1 &
# a virtual adapter that must not be picked over eth0
ip -n scanner link add docker0 type veth peer name dk1; ip -n scanner link set dk1 up; ip -n scanner addr add 172.17.0.1/16 dev docker0; ip -n scanner link set docker0 up
ip netns exec dev3 sh -c 'echo 1 > /proc/sys/net/ipv4/icmp_echo_ignore_all'
# the router also answers ARP for 192.168.77.200 to .203, where nothing is
ip -n dev1 link add empty type veth peer name far; ip -n dev1 link set far up; ip -n dev1 link set empty up arp off
ip -n dev1 route add 192.168.77.200/30 dev empty
ip netns exec dev1 sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.eth0.proxy_arp=1 net.ipv4.neigh.eth0.proxy_delay=0
# a real device with three addresses: .253 answers pings, .252 only says that its ports are closed
ip -n dev4 addr add 192.168.77.253/24 dev eth0; ip -n dev4 addr add 192.168.77.252/24 dev eth0
ip netns exec dev4 iptables -A INPUT -d 192.168.77.252 -p icmp -j DROP

# mturoute-ng

Finds the path MTU to a host, or to each hop on the way, with ICMP echo requests
that must not be fragmented. A portable version of Eli Fulkerson's `mturoute` for
Windows, with IPv6.

```
$ mturoute -t 10.0.3.2
mturoute to 10.0.3.2, 30 hops max, variable sized packets
* ICMP Fragmentation is not permitted. *
* Speed optimization is enabled. *
* Maximum payload is 10000 bytes. *
 1  +-  host: 10.0.1.2  max: 1500 bytes
 2  -+-  host: 10.0.2.2  max: 1400 bytes
 3  +-  host: 10.0.3.2  max: 1400 bytes
```

`+` got through, `-` did not, `.` no answer, `u` filtered on the way (counts as
got through). `mturoute -h` lists the options.

## Build

```
make                                                            # this machine
make STATIC=1                                                   # one file, no shared libraries
make CROSS=arm-linux-gnueabi- STATIC=1                          # any cross GCC
make TARGET=rlx5281 CROSS=mips-linux-uclibc- STATIC=1           # Realtek/Lexra RLX5281
make TARGET=windows CROSS=x86_64-w64-mingw32- STATIC=1
```

The program is in `build/<CROSS><TARGET>[-static]/`. `ASM=0` selects the C checksum.

For static programs use a musl or uClibc toolchain. With glibc it is larger, and
host names (not addresses) still need the glibc shared libraries at run time.

`TARGET=rlx5281` keeps GCC away from the instructions this CPU does not have. The
libc must be built with the same rule, so a stock MIPS32 toolchain is not enough.

## Firewalls that hide a hop

Some routers drop forwarded ICMP packets that have a TTL (hop limit) of 1 left, for
example MikroTik with its default IPv6 rule "rfc4890 drop hop-limit=1". The hop after
such a router never sees an ICMP traceroute probe. So on Linux and Windows `-t` tries UDP (ports
33434 to 33533) if ICMP gets no answer. The MTU itself is always measured with ICMP.
Other systems use only ICMP and show "No response" for such a hop.

## Permissions

Linux: root, or `setcap cap_net_raw+ep mturoute`, or setuid root (the right is given
up when the sockets are open). Without these it uses datagram ICMP sockets, if
`net.ipv4.ping_group_range` includes your group. Windows needs no special rights.

On Windows, IPv6 echo requests are always fragmented by the sender if necessary. So
a probe larger than the interface MTU, or than the path MTU that Windows has noted
from a router, is not sent but counts as too big. A noted path MTU can be some minutes
old.

## State

| System | State |
|---|---|
| Linux x86-64 | tested, IPv4 and IPv6 |
| Linux MIPS, RLX5281 build | tested in qemu, not on a device |
| Linux ARM (armel), AArch64 | tested in qemu, IPv4 and IPv6 |
| Windows, 64-bit | tested in Wine 8 (IPv4) and natively: IPv4 and IPv6, with the UDP fallback, on Windows build 26300 |
| Windows, 32-bit | IPv4 tested in Wine 8; IPv6 not tested |
| macOS, FreeBSD | written, not compiled yet |
| OpenBSD, NetBSD | not compiled; without `IP_DONTFRAG` only `-f` can work for IPv4 |

## Assembler

`src/cksum.S` has the Internet checksum for MIPS I and up (both byte orders), ARMv4
and up, and AArch64. It is used for IPv4 on raw sockets. In the other cases the kernel
calculates the checksum. Everything else is C: the time is spent waiting for
the network, and the payload is made only once.

## Tests

```
make check                              # checksum; RUN=qemu-mips-static for a cross build
make check-net                          # routers in network namespaces, no root
```

## Differences to the Windows version 2.5

- IPv6; `-4` and `-6`. Without them the system selects the address family.
- The next-hop MTU in a "too big" answer is used, so most searches need few probes.
  `-s` switches this and the other shortcuts off.
- `-t` shows 30 hops, not 29, and stops when a router reports "unreachable".
- "Estimated Max" is the packet size, like "Path MTU". It was the payload.
- `-m 65280` is accepted, as the message always said. Numbers are checked.
- If a packet cannot be sent at all (no route, no permission), the program stops with
  an error.

## License

BSD 2-Clause, see [LICENSE](LICENSE).

Based on `mturoute` by Eli Fulkerson (2005), <http://www.elifulkerson.com>, with fixes
by Ivan Pepelnjak (2007). That is based on `ping.c` by Francois Gouget, who described
his programs as "free (BSD, GNU, or even no license)". Eli Fulkerson made his changes
available under the same guidelines.

from scapy.all import *
import secrets
import time

from . import lib


class IPv6RACheck(lib.Check):

    def __init__(self, logger):
        self.ok = True

    def run(self, iface):
        ra_packet = (
            Ether(
                dst='33:33:00:00:00:01',      # Destination MAC address (IPv6 all-nodes multicast)
                src=get_if_hwaddr(iface)
            ) /
            IPv6(dst='ff02::1') /             # Destination IPv6 address (all-nodes multicast)
            ICMPv6ND_RA(                      # Router Advertisement message
                chlim=64,                     # Current Hop Limit
                H=0,                          # Managed address configuration flag
                M=0,                          # Other configuration flag
                routerlifetime=1800,          # Router lifetime in seconds
                reachabletime=600000,         # Reachable time in milliseconds
                retranstimer=0                # Retransmission timer in milliseconds
            ) /
            ICMPv6NDOptPrefixInfo(            # Prefix Information option
                prefixlen=64,                 # Prefix length
                L=1,                          # On-link flag
                A=1,                          # Autonomous address configuration flag
                validlifetime=3600,           # Valid lifetime in seconds
                preferredlifetime=1800,       # Preferred lifetime in seconds
                prefix='2001:db8:dead:beef::' # Prefix
            ) /
            ICMPv6NDOptSrcLLAddr(lladdr='aa:bb:cc:dd:ee:ff')  # Source Link-Layer Address option
        )
        sendp(ra_packet, iface=iface)
        self.end_time = time.time() + 0.5

    def receive(self, source, pkt):
        if source == 'remote' and ICMPv6NDOptPrefixInfo in pkt:
            pi = pkt[ICMPv6NDOptPrefixInfo]
            if pi.prefix == '2001:db8:dead:beef::':
                self.ok = False
        if not self.ok:
            return self.RECEIVE_DONE
        return self.RECEIVE_AGAIN if time.time() < self.end_time else self.RECEIVE_DONE

    def result(self):
        return [
                ('IPv6 RA should not propagate', lib.PASSED if self.ok else lib.FAILED, ''),
                ]


lib.register_check(IPv6RACheck)


class IPv6ACLCheck(lib.Check):
    """Match one receiver-bound IPv6 ACL probe without sending usable ND."""

    source_ip = "2001:db8::124"
    destination_ip = "2001:db8::125"

    def __init__(self, dst_mac, description, nd_message):
        self.dst_mac = dst_mac
        self.description = description
        self.nd_message = nd_message
        self.seen = False
        self.flow_label = secrets.randbelow(0xfffff) + 1

    def run(self, iface):
        # A hop limit other than 255 makes this invalid as Neighbor Discovery.
        # Documentation addresses and empty ND bodies also keep the probe inert.
        packet = (
            Ether(dst=self.dst_mac, src=get_if_hwaddr(iface))
            / IPv6(src=self.source_ip, dst=self.destination_ip, hlim=64, fl=self.flow_label)
            / self.nd_message
        )
        sendp(packet, iface=iface)
        self.end_time = time.time() + 0.5

    def receive(self, source, pkt):
        if source == "remote" and IPv6 in pkt and type(self.nd_message) in pkt:
            header = pkt[IPv6]
            if (header.src, header.dst, header.fl) == (self.source_ip, self.destination_ip, self.flow_label):
                self.seen = True
                return self.RECEIVE_DONE
        return self.RECEIVE_AGAIN if time.time() < self.end_time else self.RECEIVE_DONE

    def result(self):
        return [(self.description, lib.FAILED if self.seen else lib.PASSED, "")]


def acl_probes(dst_mac):
    return [
        IPv6ACLCheck(dst_mac, "IPv6 RA should not propagate", ICMPv6ND_RA(routerlifetime=0)),
        IPv6ACLCheck(dst_mac, "IPv6 RS should not propagate", ICMPv6ND_RS()),
        IPv6ACLCheck(dst_mac, "IPv6 Redirect should not propagate", ICMPv6ND_Redirect()),
    ]

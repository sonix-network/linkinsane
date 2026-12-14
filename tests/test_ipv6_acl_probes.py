import unittest
from unittest.mock import patch

from scapy.all import Ether, IPv6, ICMPv6ND_RA, ICMPv6ND_RS, ICMPv6ND_Redirect

from checks import icmp6, lib


class IPv6ACLProbeTest(unittest.TestCase):
    def setUp(self):
        self.mac = "02:00:00:00:00:24"

    @patch.object(icmp6, "get_if_hwaddr", return_value="02:00:00:00:00:23")
    @patch.object(icmp6, "sendp")
    def test_inert_receiver_bound_frames_match_only_their_own_remote_copy(self, send, source_mac):
        probes = icmp6.acl_probes(self.mac)
        layers = (ICMPv6ND_RA, ICMPv6ND_RS, ICMPv6ND_Redirect)
        for probe, layer in zip(probes, layers):
            with self.subTest(message=layer.__name__):
                self.assertEqual(probe.result()[0][1], lib.PASSED)
                probe.run("eth0")
                self.assertEqual(send.call_args.kwargs, {"iface": "eth0"})
                frame = Ether(bytes(send.call_args.args[0]))
                self.assertEqual(frame.dst, self.mac)
                self.assertEqual(frame.src, source_mac.return_value)
                self.assertEqual(frame[IPv6].hlim, 64)
                self.assertIn(layer, frame)
                if layer is ICMPv6ND_RA:
                    self.assertEqual(frame[layer].routerlifetime, 0)
                other = frame.copy()
                other[IPv6].fl ^= 1
                self.assertEqual(probe.receive("local", frame), lib.Check.RECEIVE_AGAIN)
                self.assertEqual(probe.receive("remote", other), lib.Check.RECEIVE_AGAIN)
                self.assertEqual(probe.result()[0][1], lib.PASSED)
                self.assertEqual(probe.receive("remote", frame), lib.Check.RECEIVE_DONE)
                self.assertEqual(probe.result()[0][1], lib.FAILED)

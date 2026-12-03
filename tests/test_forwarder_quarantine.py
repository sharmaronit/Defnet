"""Quarantine must keep the DefendNet server reachable (or "restore" can never arrive)."""

import ipaddress
import unittest

from tools.sysmon import forwarder


class QuarantineRangeTests(unittest.TestCase):
    def test_server_tailnet_address_is_cut_out(self):
        ranges = forwarder.blocked_remote_ranges([ipaddress.ip_address("100.101.102.103")])
        self.assertIn("100.64.0.0-100.101.102.102", ranges)
        self.assertIn("100.101.102.104-100.127.255.255", ranges)
        self.assertIn("10.0.0.0-10.255.255.255", ranges)
        self.assertIn("fe80::-febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", ranges)

    def test_server_lan_address_is_cut_out(self):
        ranges = forwarder.blocked_remote_ranges([ipaddress.ip_address("192.168.0.135")])
        self.assertIn("192.168.0.0-192.168.0.134", ranges)
        self.assertIn("192.168.0.136-192.168.255.255", ranges)

    def test_server_ipv6_tailnet_address_is_cut_out(self):
        server = ipaddress.ip_address("fd7a:115c:a1e0::1")
        ranges = forwarder.blocked_remote_ranges([server])
        for r in ranges:
            lo, _, hi = r.partition("-")
            if ipaddress.ip_address(lo).version == 6:
                self.assertFalse(ipaddress.ip_address(lo) <= server <= ipaddress.ip_address(hi), r)

    def test_unresolved_server_leaves_tailnet_open(self):
        ranges = forwarder.blocked_remote_ranges(None)
        self.assertFalse(any(r.startswith("100.") or r.startswith("fc00:") for r in ranges))
        self.assertIn("192.168.0.0-192.168.255.255", ranges)

    def test_public_internet_is_never_blocked(self):
        ranges = forwarder.blocked_remote_ranges([])
        public = ipaddress.ip_address("8.8.8.8")
        for r in ranges:
            lo, _, hi = r.partition("-")
            if ipaddress.ip_address(lo).version == 4:
                self.assertFalse(ipaddress.ip_address(lo) <= public <= ipaddress.ip_address(hi), r)


if __name__ == "__main__":
    unittest.main()

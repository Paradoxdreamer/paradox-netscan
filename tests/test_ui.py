import unittest

from paradox.core import Host, NetworkInfo
from paradox.ui import _host_record, _network_is_usable


class NetworkScopeTests(unittest.TestCase):
    def test_valid_private_subnet_is_accepted(self):
        net = NetworkInfo(our_ip="192.168.10.25", subnet_cidr="192.168.10.0/24")
        self.assertEqual(_network_is_usable(net), (True, ""))

    def test_loopback_is_rejected(self):
        net = NetworkInfo(our_ip="127.0.0.1", subnet_cidr="127.0.0.0/8")
        ok, reason = _network_is_usable(net)
        self.assertFalse(ok)
        self.assertTrue(reason)

    def test_missing_subnet_is_rejected(self):
        net = NetworkInfo(our_ip="192.168.1.10", subnet_cidr="")
        ok, reason = _network_is_usable(net)
        self.assertFalse(ok)
        self.assertTrue(reason)

    def test_large_subnet_is_rejected(self):
        net = NetworkInfo(our_ip="10.0.0.10", subnet_cidr="10.0.0.0/16")
        ok, reason = _network_is_usable(net)
        self.assertFalse(ok)
        self.assertIn("Narrow", reason)


class HostReportTests(unittest.TestCase):
    def test_host_record_is_json_ready(self):
        host = Host(ip="192.168.10.8", mac="00:11:22:33:44:55")
        host.open_ports[443] = "HTTP/1.1 200 OK"
        record = _host_record(host)
        self.assertEqual(record["ip"], "192.168.10.8")
        self.assertEqual(record["open_ports"][0]["port"], 443)
        self.assertEqual(record["open_ports"][0]["service"], "HTTPS")


if __name__ == "__main__":
    unittest.main()

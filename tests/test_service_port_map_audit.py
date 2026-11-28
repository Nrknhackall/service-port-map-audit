import io
import unittest

from service_port_map_audit import conflicts, parse_listeners


def parse(rows):
    return parse_listeners(io.StringIO("service,bind,port,protocol\n" + rows))


class PortMapTests(unittest.TestCase):
    def test_exact_endpoint_conflict(self):
        items = parse("api,127.0.0.1,8080,tcp\nworker,127.0.0.1,8080,tcp\n")
        self.assertEqual(len(conflicts(items)), 1)

    def test_wildcard_overlaps_specific_address(self):
        items = parse("all,0.0.0.0,443,tcp\nweb,192.0.2.1,443,tcp\n")
        self.assertEqual(len(conflicts(items)), 1)

    def test_different_ports_or_protocols_do_not_conflict(self):
        items = parse("http,127.0.0.1,80,tcp\ndns,127.0.0.1,53,udp\nalt,127.0.0.1,8080,tcp\n")
        self.assertEqual(conflicts(items), [])

    def test_wildcard_marker(self):
        items = parse("any,*,9000,udp\nlocal,::1,9000,udp\n")
        self.assertEqual(len(conflicts(items)), 1)

    def test_invalid_bind_and_port_rejected(self):
        with self.assertRaisesRegex(ValueError, "bind must be"):
            parse("bad,localhost,80,tcp\n")
        with self.assertRaisesRegex(ValueError, "port must be"):
            parse("bad,127.0.0.1,70000,tcp\n")


if __name__ == "__main__":
    unittest.main()

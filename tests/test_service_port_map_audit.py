import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from service_port_map_audit import conflicts, main, parse_listeners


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

    def test_error_after_multiline_csv_record_uses_physical_line_number(self):
        source = io.StringIO(
            'service,bind,port,protocol\n"web\nfrontend",127.0.0.1,80,tcp\n'
            "api,127.0.0.1,invalid,tcp\n"
        )
        with self.assertRaisesRegex(ValueError, "line 4: port must be"):
            parse_listeners(source)

    def test_duplicate_normalized_header_rejected(self):
        source = io.StringIO(
            "service,bind,port,protocol, Port \n"
            "api,127.0.0.1,80,tcp,8080\n"
        )
        with self.assertRaisesRegex(ValueError, "duplicate column names"):
            parse_listeners(source)

    def test_case_and_whitespace_normalized_header_accepted(self):
        source = io.StringIO(
            " Service , BIND , Port , Protocol \n"
            "api,127.0.0.1,8080,tcp\n"
        )
        self.assertEqual(parse_listeners(source)[0].port, 8080)

    def test_cli_rejects_duplicate_normalized_header(self):
        with tempfile.TemporaryDirectory() as td:
            csv_path = Path(td) / "listeners.csv"
            csv_path.write_text(
                "service,bind,port,protocol,Port\n"
                "api,127.0.0.1,80,tcp,8080\n",
                encoding="utf-8",
            )
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                self.assertEqual(main([str(csv_path)]), 2)
            self.assertIn("duplicate column names", stderr.getvalue())

    def test_cli_reports_valid_manifest_as_json(self):
        with tempfile.TemporaryDirectory() as td:
            csv_path = Path(td) / "listeners.csv"
            csv_path.write_text(
                "service,bind,port,protocol\napi,127.0.0.1,8080,tcp\n",
                encoding="utf-8",
            )
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                self.assertEqual(main([str(csv_path)]), 0)
            self.assertEqual(json.loads(stdout.getvalue())["listener_count"], 1)

    def test_cli_reports_physical_line_after_multiline_record(self):
        with tempfile.TemporaryDirectory() as td:
            csv_path = Path(td) / "listeners.csv"
            csv_path.write_text(
                'service,bind,port,protocol\n"web\nfrontend",127.0.0.1,80,tcp\n'
                "api,127.0.0.1,invalid,tcp\n",
                encoding="utf-8",
            )
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                self.assertEqual(main([str(csv_path)]), 2)
            self.assertIn("line 4: port must be", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()

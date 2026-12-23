import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from dns_triage import load_events, triage, main


class DnsTriageTests(unittest.TestCase):
    def setUp(self):
        self.start = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def event(self, minute, name, client="a", rcode="NXDOMAIN"):
        return (self.start + timedelta(minutes=minute), client, name, rcode)

    def test_sample(self):
        sample = Path(__file__).with_name("sample_dns.csv")
        findings = triage(load_events(sample))
        self.assertEqual([f["rule"] for f in findings], ["nxdomain_burst", "long_dns_label"])
        self.assertEqual(findings[0]["client"], "lab-ws01")

    def test_repeat_and_clients_not_combined(self):
        repeated = [self.event(i, "same.invalid") for i in range(5)]
        split = [self.event(i, f"{i}.invalid", client=str(i)) for i in range(5)]
        self.assertEqual(triage(repeated), [])
        self.assertEqual(triage(split), [])

    def test_window_boundary_and_sorting(self):
        events = [self.event(i, f"{i}.invalid") for i in [0, 1, 2, 3, 5]]
        self.assertEqual(len(triage(reversed(events))), 1)
        events[-1] = self.event(6, "six.invalid")
        self.assertEqual(triage(events), [])

    def test_malformed_csv_and_input_protection(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "events.csv"
            path.write_text("timestamp,client,query,rcode\n2026-01-01T10:00:00,a,x.example,NOERROR\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "timezone"):
                load_events(path)
            path.write_text("timestamp,client,query,rcode\n2026-01-01T10:00:00Z,a,x.example,NOERROR\n", encoding="utf-8")
            before = path.read_text(encoding="utf-8")
            self.assertEqual(main([str(path), "--output", str(path)]), 1)
            self.assertEqual(path.read_text(encoding="utf-8"), before)


if __name__ == "__main__":
    unittest.main()

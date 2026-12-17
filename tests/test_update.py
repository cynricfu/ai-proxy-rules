import json
import unittest
from scripts.update_ai import build_variants, CORE, domains, voice_rules


class RulesTest(unittest.TestCase):
    base = "\n".join(sorted(CORE) + [f"DOMAIN,test{i}.example" for i in range(40)])
    ips = json.dumps({"prefixes": [{"ipv4Prefix": f"4.1.2.{i}/32"} for i in range(1, 130)]})

    def test_deduplication(self):
        first, plain = build_variants(self.base, "# test\nDOMAIN,Test1.Example", self.ips)
        self.assertEqual((first, plain), build_variants(self.base, "", self.ips))
        self.assertIn("IP-CIDR,4.1.2.1/32,no-resolve\n", first)
        self.assertNotIn(",PROXY", first)

    def test_missing_input(self):
        for base, ips in [("", self.ips), (self.base, '{"prefixes":[]}'),
                          (self.base.replace("openai.com", "other.org"), self.ips)]:
            with self.assertRaises(ValueError):
                build_variants(base, "", ips)

    def test_no_extra_policy(self):
        for line in ["MATCH,DIRECT", "DOMAIN,example.com,PROXY", "DOMAIN-SUFFIX,com",
                     "DOMAIN-WILDCARD,*.com", "<html>", "RULE-SET,other"]:
            with self.assertRaises(ValueError):
                domains(line)

    def test_reject_broad_or_private_ip(self):
        for addr in ["10.1.2.3/32", "0.0.0.0/0", "8.8.8.0/24","224.0.0.1/32"]:
            with self.assertRaises(ValueError):
                voice_rules(json.dumps({"prefixes": [{"ipv4Prefix": addr}]}))

    def test_wildcards(self):
        self.assertEqual(domains("DOMAIN-WILDCARD,*siri*.apple.com"), {"DOMAIN-WILDCARD,*siri*.apple.com"})

    def test_previous_output_survives_partial_update(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from scripts.update_ai import main
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            (path / "main.txt").write_text(self.base)
            (path / "voice.json").write_text(self.ips)
            output = path / "published.txt"
            previous = build_variants(self.base, "", self.ips)[0] + "".join(
                f"IP-CIDR,4.2.3.{n}/32,no-resolve\n" for n in range(1, 200))
            output.write_text(previous)
            with patch("sys.argv", ["update_ai.py", "--inputs", folder, "--output", str(output)]):
                with self.assertRaisesRegex(ValueError, "unexpected drop"):
                    main()
            self.assertEqual(output.read_text(), previous)

    def test_same_domains_without_voice_addresses(self):
        full, plain = build_variants(self.base, "DOMAIN,extra.example", self.ips)
        def active(data):
            return [line for line in data.splitlines() if line and not line.startswith("#")]
        self.assertIn("DOMAIN,extra.example", active(plain))
        self.assertEqual(active(plain), [line for line in active(full) if line.startswith("DOMAIN")])
        self.assertFalse(any("IP-CIDR" in line for line in plain.splitlines()))
        self.assertEqual(len(active(full)) - len(active(plain)), 129)

"""IPv4 アドレスを英字で書く形式（mask --ip-letters）のテスト。

実行: python -m unittest discover -s tests -v
"""
import contextlib
import io
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import confmask as cm  # noqa: E402

L2 = r"(?:[a-i][a-z]|j[a-v])"


def mask(text, letters=True, v4_host_bits=8):
    mp = cm.new_mapping(v4_host_bits=v4_host_bits, ipv4_style="letters" if letters else "digits")
    m = cm.Masker(mp, set(), {}, text)
    m.collect("t.txt", text)
    m.finalize()
    return m.apply("t.txt"), m


class LetterFormTests(unittest.TestCase):
    def masked(self, text, **kw):
        out, m = mask(text, **kw)
        self.assertEqual(cm.Unmasker(m.to_mapping()).unmask(out), text, "元に戻した結果が一致しない")
        return out, m

    def test_private_10_keeps_first_and_last_octet(self):
        out, _ = self.masked("ip address 10.1.1.24 255.255.255.0\n")
        self.assertRegex(out, rf"^ip address 10\.{L2}\.{L2}\.24 255\.255\.255\.0\n$")

    def test_private_192_168_and_172_16(self):
        out, _ = self.masked("ip address 192.168.1.10 255.255.255.0\nip address 172.16.5.1 255.255.255.0\n")
        a, b = out.splitlines()
        self.assertRegex(a, rf"^ip address 192\.168\.{L2}\.10 ")
        self.assertRegex(b, rf"^ip address 172\.{L2}\.{L2}\.1 ")

    def test_public_address(self):
        out, _ = self.masked("ip route 0.0.0.0 0.0.0.0 203.0.113.10\n")
        self.assertRegex(out, rf"^ip route 0\.0\.0\.0 0\.0\.0\.0 {L2}\.{L2}\.{L2}\.10\n$")

    def test_same_network_keeps_the_same_letters(self):
        out, _ = self.masked("network 10.1.2.0/24\nhost 10.1.2.10\nhost 10.1.2.11\nhost 10.1.3.10\n")
        net, h1, h2, h3 = (l.split()[1] for l in out.splitlines())
        self.assertTrue(net.endswith(".0/24"))
        self.assertEqual(net.rsplit(".", 1)[0], h1.rsplit(".", 1)[0])
        self.assertEqual(h1.rsplit(".", 1)[0], h2.rsplit(".", 1)[0])
        self.assertNotEqual(h1.rsplit(".", 1)[0], h3.rsplit(".", 1)[0])

    def test_masks_loopback_and_multicast_stay_numeric(self):
        text = "access-list 1 permit 10.1.1.0 0.0.0.255\nntp server 127.0.0.1\nigmp join 239.1.1.1\n"
        out, _ = self.masked(text)
        self.assertIn(" 0.0.0.255\n", out)
        self.assertIn("127.0.0.1", out)
        self.assertIn("239.1.1.1", out)

    def test_host_bits_zero_letters_the_last_octet_too(self):
        out, _ = self.masked("ip address 10.1.1.24 255.255.255.0\n", v4_host_bits=0)
        self.assertRegex(out, rf"^ip address 10\.{L2}\.{L2}\.{L2} ")

    def test_default_style_is_numeric(self):
        out, _ = self.masked("ip address 10.1.1.24 255.255.255.0\n", letters=False)
        self.assertRegex(out, r"^ip address 10\.\d+\.\d+\.24 255\.255\.255\.0\n$")

    def test_new_address_in_the_ai_answer_is_restored(self):
        out, m = mask("interface vlan10\n ip address 10.1.1.1 255.255.255.0\n")
        lettered = re.search(rf"10\.{L2}\.{L2}\.", out).group(0)
        answer = f"Add a server at {lettered}50 and route via {lettered}1.\n"
        unm = cm.Unmasker(m.to_mapping(), derive_ips=True)
        self.assertEqual(unm.unmask(answer), "Add a server at 10.1.1.50 and route via 10.1.1.1.\n")

    def test_numeric_masked_values_are_still_restored(self):
        out, m = mask("ip address 10.1.1.24 255.255.255.0\n")
        lettered = re.search(rf"10\.{L2}\.{L2}\.24", out).group(0)
        numeric = ".".join(str(cm.letters_oct(p)) if not p.isdigit() else p for p in lettered.split("."))
        self.assertEqual(cm.Unmasker(m.to_mapping()).unmask(f"see {numeric}\n"), "see 10.1.1.24\n")

    def test_words_that_look_like_letters_are_left_alone(self):
        _, m = mask("ip address 10.1.1.24 255.255.255.0\n")
        unm = cm.Unmasker(m.to_mapping(), derive_ips=True)
        self.assertEqual(unm.unmask("ab.cd.ef.gh and 10.aa.zz.1\n"), "ab.cd.ef.gh and 10.aa.zz.1\n")


class CliTests(unittest.TestCase):
    def run_cli(self, *argv):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cm.main(list(argv))
        return rc, buf.getvalue()

    def test_option_is_saved_in_the_map_and_restore_needs_no_option(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d, "r1.cfg")
            src.write_text("hostname R1-TEST\ninterface vlan1\n ip address 10.1.1.24 255.255.255.0\n", encoding="utf-8")
            rc, log = self.run_cli("mask", str(src), "--ip-letters")
            self.assertEqual(rc, 0)
            masked = Path(d, "r1.masked.cfg").read_text(encoding="utf-8")
            self.assertRegex(masked, rf"ip address 10\.{L2}\.{L2}\.24 ")
            self.assertEqual(json.loads(Path(d, cm.MAP_FILENAME).read_text(encoding="utf-8"))["ipv4_style"], "letters")
            Path(d, "r1.ai.txt").write_text(masked, encoding="utf-8")
            rc, _ = self.run_cli("restore", str(Path(d, "r1.ai.txt")))
            self.assertEqual(Path(d, "r1.ai.restored.txt").read_text(encoding="utf-8"), src.read_text(encoding="utf-8"))

    def test_existing_numeric_map_keeps_its_style(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d, "r1.cfg")
            src.write_text("ip address 10.1.1.24 255.255.255.0\n", encoding="utf-8")
            self.run_cli("mask", str(src))
            rc, log = self.run_cli("mask", str(src), "--ip-letters")
            self.assertEqual(rc, 0)
            self.assertIn("数字", log)
            masked = Path(d, "r1.masked.cfg").read_text(encoding="utf-8")
            self.assertRegex(masked, r"ip address 10\.\d+\.\d+\.24 ")


if __name__ == "__main__":
    unittest.main()

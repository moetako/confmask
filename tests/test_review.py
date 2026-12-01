"""別の AI によるレビューで見つかった問題のテスト（全メーカー共通の処理・ほかのメーカー）。

実行: python -m unittest discover -s tests -v
"""
import contextlib
import io
import json
import os
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import confmask as cm  # noqa: E402


def mask(text, rules=None):
    m = cm.Masker(cm.new_mapping(), set(), rules or {}, text)
    m.collect("t.txt", text)
    m.finalize()
    return m.apply("t.txt"), m


class Base(unittest.TestCase):
    def masked(self, text, rules=None):
        out, m = mask(text, rules)
        self.assertEqual(cm.Unmasker(m.to_mapping()).unmask(out), text, "元に戻した結果が一致しない")
        return out, m

    def ph(self, m, value):
        return m.ent_by_orig[value].masked


class KeywordCollisionTests(Base):
    def test_fujitsu_lowercase_names_do_not_rewrite_commands(self):
        text = ("vlan 40 name server\nlan 0 ip dhcp service server\n"
                "remote 1 name backup\nremote 1 backup remote 0\n")
        out, m = self.masked(text)
        self.assertEqual(out.splitlines(), [f"vlan 40 name {self.ph(m, 'server')}",
                                            "lan 0 ip dhcp service server",
                                            f"remote 1 name {self.ph(m, 'backup')}",
                                            "remote 1 backup remote 0"])
        self.assertEqual(cm.leak_check(m, [("t", out)]), [])

    def test_generic_carrier_words_ipoe_ngn_are_kept(self):
        text = ("remote 0 ap 0 name ipoe\nremote 0 ap 0 ipoe ipv6 enable\n"
                "remote 0 ap 0 name ngn\nremote 0 ap 0 datalink type ngn\n")
        out, m = self.masked(text)
        self.assertEqual(out, text)

    def test_distinctive_fujitsu_names_are_still_replaced_everywhere(self):
        out, m = self.masked("remote 1 name HQ-TOKYO\nshow: connected to HQ-TOKYO\n")
        self.assertNotIn("HQ-TOKYO", out)

    def test_xml_tag_names_are_never_rewritten(self):
        text = ('<config><address><entry name="server"><ip-netmask>10.1.1.1</ip-netmask></entry>'
                '</address><member>server</member>\n<server-profile><ldap><entry name="ldap1"><server>'
                '<entry name="s1"><address>10.1.1.2</address></entry></server></entry></ldap>'
                '</server-profile></config>\n')
        out, m = self.masked(text)
        self.assertIn("<server>", out)
        self.assertIn("</server>", out)
        self.assertIn(f"<member>{self.ph(m, 'server')}</member>", out)
        self.assertIsNone(cm.xml_error(out))
        self.assertEqual(cm.leak_check(m, [("t", out)]), [])

    def test_cisco_eigrp_key_chain(self):
        out, m = self.masked("router eigrp 100\ninterface Vlan10\n"
                             " ip authentication key-chain eigrp 100 CHAIN1\n"
                             " ip authentication mode eigrp 100 md5\n")
        self.assertEqual(out.splitlines(), ["router eigrp 100", "interface Vlan10",
                                            f" ip authentication key-chain eigrp 100 {self.ph(m, 'CHAIN1')}",
                                            " ip authentication mode eigrp 100 md5"])


class OtherVendorLeakTests(Base):
    def assertGone(self, out, *values):
        for v in values:
            self.assertNotIn(v, out)

    def test_cisco_huawei_neighbor_descriptions_and_route_names(self):
        out, _ = self.masked("router bgp 65001\n neighbor 192.0.2.1 description Customer-ACME-Tokyo\n"
                             "peer 10.9.9.9 description ISP-KDDI\n"
                             "ip route 10.1.0.0 255.255.0.0 192.0.2.9 name TO-ACME-TOKYO\n")
        self.assertGone(out, "Customer-ACME-Tokyo", "ISP-KDDI", "TO-ACME-TOKYO")
        self.assertIn(" description DESC-", out)

    def test_cisco_secrets(self):
        out, _ = self.masked("interface Vlan10\n standby 1 authentication MyHsrpKey\n"
                             "wlan CorpWifi 1 CorpWifiSsid\n security wpa akm psk set-key ascii 0 WifiPass123\n"
                             "crypto isakmp client configuration group VPNGRP\n key GroupPsk\n pool VPNPOOL\n"
                             "radius server ISE1\n address ipv4 10.1.1.5 auth-port 1812\n key SharedSecret1\n"
                             " pac key PacKey99\nssl trust-point ACME-TP outside\n"
                             "tunnel-group RA general-attributes\n address-pool RAPOOL\n")
        self.assertGone(out, "MyHsrpKey", "CorpWifi", "WifiPass123", "VPNGRP", "GroupPsk", "VPNPOOL",
                        "SharedSecret1", "PacKey99", "ACME-TP", "RAPOOL")

    def test_cisco_key_chain_key_id_is_not_a_secret(self):
        text = "key chain KC1\n key 1\n  key-string 7 0822455D0A16\n"
        out, m = self.masked(text)
        self.assertIn(" key 1\n", out)

    def test_fortigate_ssid_vap_ike_ids_ldap_dn_and_certificates(self):
        out, _ = self.masked('config wireless-controller vap\n    edit "acme-corp"\n'
                             '        set ssid "ACME-CORP"\n    next\nend\n'
                             'config vpn ipsec phase1-interface\n    edit "to-hq"\n'
                             '        set localid "fw-acme-1"\n        set peerid "hq-fw"\n    next\nend\n'
                             'config user ldap\n    edit "ad"\n        set dn "dc=acme,dc=local"\n    next\nend\n'
                             'config system global\n    set admin-server-cert "acme-fw-cert"\nend\n')
        self.assertGone(out, "acme-corp", "ACME-CORP", "fw-acme-1", "hq-fw", "dc=acme", "acme-fw-cert")

    def test_juniper_hierarchical_and_set_names(self):
        out, _ = self.masked(
            "security {\n    ike {\n        policy IKE-POL {\n            mode main;\n        }\n"
            "        gateway GW-HQ {\n            ike-policy IKE-POL;\n        }\n    }\n"
            "    address-book {\n        global {\n            address WEB-SRV 10.1.1.1/32;\n"
            "            address-set SRV-SET {\n                address WEB-SRV;\n            }\n        }\n    }\n"
            "    policies {\n        from-zone trust to-zone untrust {\n            policy ALLOW-WEB {\n"
            "                match {\n                    application APP-ACME;\n                }\n"
            "            }\n        }\n    }\n}\napplications {\n    application APP-ACME {\n"
            "        protocol tcp;\n    }\n}\n"
            "set security ike policy IKE-POL2 mode main\n"
            "set security address-book global address WEB-SRV2 10.1.1.2/32\n"
            "set security policies from-zone trust to-zone untrust policy ALLOW-WEB2 match application APP-B\n"
            "set applications application APP-B protocol tcp\n")
        self.assertGone(out, "IKE-POL", "GW-HQ", "WEB-SRV", "SRV-SET", "ALLOW-WEB", "APP-ACME", "APP-B")
        for kw in ("policy ", "gateway ", "address-set ", "application ", "from-zone trust to-zone untrust"):
            self.assertIn(kw, out)

    def test_juniper_ascii_text_keyword_is_kept(self):
        out, _ = self.masked('pre-shared-key ascii-text "$9$abcDEF123";\n')
        self.assertEqual(out, 'pre-shared-key ascii-text "SECRET-0001";\n')

    def test_fqdn_with_other_top_level_domains(self):
        out, _ = self.masked("ip host fileserver.acme.xyz 10.1.1.7\n address ipv4 tacacs.acme.nl\n"
                             "snmp-server host snmp.acme.co public\nntp server ntp.acme.tokyo\n")
        self.assertNotIn("acme", out)

    def test_asa_snmp_server_host_with_interface_name(self):
        out, m = self.masked("snmp-server host inside 10.1.1.1 community SnmpComm version 2c\n")
        self.assertRegex(out, r"^snmp-server host inside 10\.\d+\.\d+\.1 community SECRET-0001 version 2c\n$")
        self.assertEqual({e.original for e in m.entries if e.category == "SECRET"}, {"SnmpComm"})


class RestoreNotationTests(Base):
    def test_same_mac_in_different_notations_restores_exactly(self):
        out, _ = self.masked("arp 10.1.1.1 aabb.cc00.0001 ARPA\nset interfaces ge-0/0/0 mac aa:bb:cc:00:00:01\n"
                             "mac AA:BB:CC:00:00:01\n")
        self.assertRegex(out.splitlines()[2], r"^mac [0-9A-F]{2}(?::[0-9A-F]{2}){5}$")

    def test_same_ipv6_in_different_case_restores_exactly(self):
        out, _ = self.masked("ipv6 address 2001:DB8:ACE:1::1/64\nipv6 route ::/0 2001:db8:ace:1::1\n")
        a, b = out.splitlines()
        self.assertEqual(a.split()[2].split("/")[0].lower(), b.split()[-1])


class InputValidationTests(unittest.TestCase):
    def load(self, obj):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "rules.json"
            p.write_text(json.dumps(obj, ensure_ascii=False), encoding="utf-8")
            return cm.load_rules(str(p))

    def test_rules_words_valid(self):
        self.assertEqual(self.load({"words": {"NAME": ["ProjectFalcon"]}})["words"]["NAME"], ["ProjectFalcon"])

    def test_rules_words_bad_category_or_type_is_an_error(self):
        for bad in ({"words": {"HOSTS": ["R1"]}}, {"words": {"DESC": ["x"]}}, {"words": {"SECRET": ["x"]}},
                    {"words": {"IPV4": ["10.9.9.9"]}}, {"words": {"NAME": "abc"}}, {"words": ["abc"]}):
            with self.subTest(rules=bad), self.assertRaises(SystemExit) as cx:
                self.load(bad)
            self.assertIn("words", str(cx.exception))

    def test_host_bits_out_of_range_is_an_error(self):
        parser = cm.build_parser()
        for opt, val in (("--ipv4-host-bits", "32"), ("--ipv4-host-bits", "-1"), ("--ipv4-host-bits", "9"),
                         ("--ipv6-host-bits", "65")):
            with self.subTest(opt=opt, val=val), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    parser.parse_args(["mask", "x.cfg", opt, val])
        self.assertEqual(parser.parse_args(["mask", "x.cfg", "--ipv4-host-bits", "0"]).ipv4_host_bits, 0)

    def test_broken_mapping_file_gives_a_clear_error(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "mask_map.json"
            p.write_text('{"tool": "confmask", "key": ', encoding="utf-8")
            with self.assertRaises(SystemExit) as cx:
                cm.load_mapping(p)
            self.assertIn("mask_map.json", str(cx.exception))


class FileHandlingTests(unittest.TestCase):
    def test_mask_skips_ai_answers_and_restored_files(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "router1.cfg").write_text("hostname TKY-CORE-SW01\n", encoding="utf-8")
            (d / "router1.ai.cfg").write_text("HOST-0001 を変更\n", encoding="utf-8")
            (d / "router1.ai.restored.cfg").write_text("TKY-CORE-SW01 を変更\n", encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                cm.main(["mask", *(str(p) for p in sorted(d.glob("*.cfg")))])
            names = sorted(p.name for p in d.iterdir())
            self.assertNotIn("router1.ai.masked.cfg", names)
            self.assertNotIn("router1.ai.restored.masked.cfg", names)
            self.assertIn("router1.masked.cfg", names)

    @unittest.skipIf(os.name == "nt", "POSIX のみ")
    def test_mapping_files_are_private_to_the_owner(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "mask_map.json"
            cm.save_mapping(cm.new_mapping(), p)
            for f in (p, p.with_suffix(".csv")):
                self.assertEqual(f.stat().st_mode & 0o777, 0o600, f.name)
            self.assertEqual(sorted(x.name for x in Path(d).iterdir()), ["mask_map.csv", "mask_map.json"])


class RobustnessTests(Base):
    def test_very_long_name_does_not_crash(self):
        self.masked("route-map " + "A" * 1200 + " permit 10\n")

    def test_many_distinct_names_finalize_quickly(self):
        text = "".join(f"remote {i} name SITE-{i}\n" for i in range(20000))
        m = cm.Masker(cm.new_mapping(), set(), {}, text)
        m.collect("t", text)
        t = time.time()
        m.finalize()
        self.assertLess(time.time() - t, 8.0)


if __name__ == "__main__":
    unittest.main()

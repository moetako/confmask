"""富士通（エフサステクノロジーズ）Si-R / SR-S / SR-X / SR-M のマスキングのテスト。

実行: python -m unittest discover -s tests -v
"""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import confmask as cm  # noqa: E402


def mask(text, keep=()):
    m = cm.Masker(cm.new_mapping(), set(keep), {}, text)
    m.collect("t.txt", text)
    m.finalize()
    return m.apply("t.txt"), m


def originals(m, cat):
    return {e.original for e in m.entries if e.category == cat}


class Base(unittest.TestCase):
    def masked(self, text):
        out, m = mask(text)
        self.assertEqual(cm.Unmasker(m.to_mapping()).unmask(out), text, "元に戻した結果が一致しない")
        return out, m

    def assertLines(self, out, expected):
        self.assertEqual(out.splitlines(), expected)


class SiRTests(Base):
    def test_admin_and_user_password_values_are_masked_keywords_kept(self):
        out, m = self.masked("password admin set Adm1nPassW0rd encrypted\n"
                             "password user set Us3rPassW0rd encrypted\n")
        self.assertLines(out, ["password admin set SECRET-0001 encrypted",
                               "password user set SECRET-0002 encrypted"])
        self.assertEqual(originals(m, "SECRET"), {"Adm1nPassW0rd", "Us3rPassW0rd"})

    def test_password_format_aaa_authtype_lines_are_not_secrets(self):
        text = "password format common\npassword aaa 0\npassword authtype chap_md5\n"
        out, m = self.masked(text)
        self.assertEqual(out, text)
        self.assertEqual(m.entries, [])

    def test_ppp_auth_send_masks_id_and_password(self):
        out, m = self.masked("remote 0 ap 0 ppp auth send acme-sendai@isp-a pw;x{1}' encrypted\n")
        self.assertLines(out, ["remote 0 ap 0 ppp auth send USER-0001 SECRET-0001 encrypted"])
        self.assertEqual(originals(m, "USER"), {"acme-sendai@isp-a"})
        self.assertEqual(originals(m, "SECRET"), {"pw;x{1}'"})

    def test_ike_shared_key_text_is_masked(self):
        out, _ = self.masked("remote 1 ap 0 ike shared key text Ik3!Shared#Key encrypted\n"
                             "template 0 ike shared key text TmplKey99\n")
        self.assertLines(out, ["remote 1 ap 0 ike shared key text SECRET-0001 encrypted",
                               "template 0 ike shared key text SECRET-0002"])

    def test_ike_ids_are_masked(self):
        out, _ = self.masked("remote 1 ap 0 ike name local sendai-branch\n"
                             "remote 1 ap 0 ike name remote tokyo-hq\n")
        self.assertLines(out, ["remote 1 ap 0 ike name local NAME-0001",
                               "remote 1 ap 0 ike name remote NAME-0002"])

    def test_ike_id_phone_number_is_masked_where_found(self):
        out, m = self.masked("remote 2 ap 0 ike name local 0222222222\n")
        self.assertLines(out, ["remote 2 ap 0 ike name local NAME-0001"])
        self.assertEqual([e.scope for e in m.entries], ["local"])

    def test_remote_ap_and_template_names_are_masked(self):
        out, _ = self.masked("remote 1 name HQ-TOKYO\nremote 1 ap 0 name VPN-TO-HQ\n"
                             "template 0 name dialin-users\n")
        self.assertLines(out, ["remote 1 name NAME-0001", "remote 1 ap 0 name NAME-0002",
                               "template 0 name NAME-0003"])

    def test_generic_names_equal_to_command_words_are_kept(self):
        # ipsec / pppoe / internet は固有情報ではなく、全文置換するとコマンドまで変わるので残す
        text = ("remote 1 ap 0 name ipsec\n"
                "remote 1 ap 0 datalink type ipsec\n"
                "remote 1 ap 0 ipsec type ike\n"
                "remote 0 name internet\n"
                "remote 0 ap 0 name pppoe\n"
                "snmp-server view ALL internet included\n")
        out, m = self.masked(text)
        self.assertEqual(out, text)
        self.assertEqual(m.entries, [])

    def test_interface_descriptions_are_masked(self):
        out, m = self.masked("wan 0 description NTT-East FLETS CAF1234567\n"
                             'lan 1 description "Sendai Office LAN"\n'
                             "ether 2 1-4 description to SRS-SENDAI-FL2\n")
        self.assertLines(out, ["wan 0 description DESC-0001",
                               'lan 1 description "DESC-0002"',
                               "ether 2 1-4 description DESC-0003"])
        self.assertIn("to SRS-SENDAI-FL2", originals(m, "DESC"))

    def test_snmp_agent_sysname_contact_location(self):
        out, _ = self.masked("sysname SIR-SENDAI-01\n"
                             "snmp agent sysname SIR-SENDAI-01\n"
                             "snmp agent contact netadmin@acme-tokyo.co.jp\n"
                             "snmp agent location Sendai Aoba-ku 7F\n")
        self.assertLines(out, ["sysname HOST-0001", "snmp agent sysname HOST-0001",
                               "snmp agent contact DESC-0001", "snmp agent location DESC-0002"])

    def test_snmp_manager_community_is_masked(self):
        out, _ = self.masked("snmp manager 0 10.10.1.20 S3ndaiRO off disable\n")
        self.assertRegex(out, r"^snmp manager 0 10\.\d+\.\d+\.\d+ SECRET-0001 off disable\n$")
        self.assertNotIn("10.10.1.20", out)

    def test_bgp_asdot_public_as_is_masked_in_asdot_private_as_kept(self):
        out, m = self.masked("bgp as 0.65030\nbgp neighbor 0 as 0.2914\n")
        self.assertLines(out, ["bgp as 0.65030", "bgp neighbor 0 as 64086.59905"])
        self.assertEqual(originals(m, "ASN"), {"0.2914"})

    def test_same_as_in_asplain_and_asdot_gets_the_same_number(self):
        # 本社 Cisco の AS 2914 と、Si-R の相手 AS 0.2914 は同じ AS だと AI に分かるようにする
        out, m = self.masked("router bgp 2914\nbgp neighbor 0 as 0.2914\n")
        self.assertLines(out, ["router bgp 4200000001", "bgp neighbor 0 as 64086.59905"])
        answer = "AS 64086.59905 と AS 4200000001 は同じです"
        self.assertEqual(cm.Unmasker(m.to_mapping()).unmask(answer), "AS 0.2914 と AS 2914 は同じです")

    def test_aaa_user_id_password_and_radius_secret(self):
        out, _ = self.masked("aaa 0 user 0 id sendai_ops\n"
                             "aaa 0 user 0 password S3ndai0ps! encrypted\n"
                             "aaa 0 radius client server-info auth 0 secret R4dius#Sendai encrypted\n")
        self.assertLines(out, ["aaa 0 user 0 id USER-0001",
                               "aaa 0 user 0 password SECRET-0001 encrypted",
                               "aaa 0 radius client server-info auth 0 secret SECRET-0002 encrypted"])

    def test_proxydns_wildcard_domain_is_masked(self):
        out, _ = self.masked("proxydns domain 0 any *.corp.acme-tokyo.co.jp any static 10.10.1.53\n")
        self.assertRegex(out, r"^proxydns domain 0 any \*\.domain0001\.example any static 10\.")
        self.assertNotIn("acme-tokyo", out)

    def test_host_database_name_is_masked(self):
        out, _ = self.masked("host 0 name nas01.corp.acme-tokyo.co.jp\n")
        self.assertLines(out, ["host 0 name HOST-0001.domain0001.example"])

    def test_lines_with_prompt_are_masked(self):
        out, _ = self.masked("# remote 0 name SENDAI-NET\n# snmp agent location Sendai 7F\n")
        self.assertLines(out, ["# remote 0 name NAME-0001", "# snmp agent location DESC-0001"])

    def test_xml_text_starting_with_a_command_word_is_not_treated_as_fujitsu(self):
        text = "<entry><note>vlan 10 name moved</note></entry>\n"
        out, m = self.masked(text)
        self.assertEqual(out, text)
        self.assertEqual(m.entries, [])


class SRSandSRXTests(Base):
    def test_vlan_names_are_masked_default_is_kept(self):
        out, _ = self.masked("vlan 1 name default\nvlan 10 name SENDAI-USERS\n")
        self.assertLines(out, ["vlan 1 name default", "vlan 10 name NAME-0001"])

    def test_ether_and_vlan_descriptions_are_masked(self):
        out, _ = self.masked("ether 24 description uplink to SIR-SENDAI-01\n"
                             "vlan 10 description Sendai users\n")
        self.assertLines(out, ["ether 24 description DESC-0001", "vlan 10 description DESC-0002"])

    def test_snmpv3_user_name_and_passwords_are_masked(self):
        out, _ = self.masked("snmp user 0 name sendai-v3\n"
                             "snmp user 0 auth md5 Snmp3Auth! encrypted\n"
                             "snmp user 0 priv des Snmp3Priv! encrypted\n")
        self.assertLines(out, ["snmp user 0 name USER-0001",
                               "snmp user 0 auth md5 SECRET-0001 encrypted",
                               "snmp user 0 priv des SECRET-0002 encrypted"])


class SRMTests(Base):
    def test_quoted_ssid_with_spaces_is_masked(self):
        out, m = self.masked('wlan 1 ssid "ACME Sendai Staff"\n')
        self.assertLines(out, ['wlan 1 ssid "NAME-0001"'])
        self.assertEqual(originals(m, "NAME"), {"ACME Sendai Staff"})

    def test_wpa_psk_text_is_masked(self):
        out, _ = self.masked("wlan 1 wpa psk text W1fi#Sendai2026 encrypted\n")
        self.assertLines(out, ["wlan 1 wpa psk text SECRET-0001 encrypted"])

    def test_wlan_description_is_masked(self):
        out, _ = self.masked("wlan 1 description Staff WLAN Sendai 7F\n")
        self.assertLines(out, ["wlan 1 description DESC-0001"])


class OtherVendorTests(Base):
    def test_cisco_asdot_as_number_is_masked_as_a_whole(self):
        out, m = self.masked("router bgp 3.1000\n")
        self.assertLines(out, ["router bgp 64086.59905"])
        self.assertEqual(originals(m, "ASN"), {"3.1000"})


class SampleFileTests(Base):
    """samples/ の富士通サンプル: 元に戻すと一致し、秘密情報が残らない。"""

    SECRETS = {
        "sir1.txt": ["Pp0eP4ss", "Ik3!Sendai#2026", "Adm1n#Sendai", "Us3r#Sendai", "S3ndai0ps!",
                     "S3ndaiRO", "acme-sendai@isp.example.ne.jp", "SIR-SENDAI-01", "HQ-TOKYO",
                     "sendai-branch", "tokyo-hq", "acme-tokyo", "Aoba-ku", "CAF1234567",
                     "203.0.113.10", "0.2914"],
        "srs1.txt": ["Sw1tch#Admin", "S3ndai0ps!", "R4dius#Sendai", "S3ndaiRO", "SRS-SENDAI-FL2",
                     "SENDAI-USERS", "SENDAI-VOICE", "Aoba-ku", "sendai_ops"],
        "srm1.txt": ["ACME Sendai Staff", "acme-guest", "W1fi#Sendai2026", "Gu3st#Wifi",
                     "M4cAuth#Sendai", "R4dius#Sendai", "Ap#Admin2026", "SRM-SENDAI-7F", "S3ndaiRO"],
    }

    # 値を含まない行は、そのまま残る
    UNCHANGED = {
        "sir1.txt": ["remote 1 ap 0 datalink type ipsec", "remote 1 ap 0 ipsec type ike",
                     "remote 1 ap 0 ipsec ike protocol esp", "remote 0 ap 0 keep connect",
                     "remote 0 ppp ipcp vjcomp disable", "remote 0 ip route 0 default 1 0",
                     "routemanage ip redist bgp connected on", "password format common", "password aaa 0",
                     "remote 0 name internet", "remote 0 ap 0 name pppoe", "remote 1 ap 0 name ipsec",
                     "bgp as 0.65030", "time zone 0900"],
        "srs1.txt": ["vlan 1 name default", "vlan 99 name mgmt", "password aaa 0",
                     "aaa 0 radius service client", "lan 0 vlan 99"],
        "srm1.txt": ["ieee80211 1 mode 11g/n/ax", "wlan 1 auth wpa2-psk/wpa3-sae", "aaa 0 radius service client"],
    }

    def test_samples(self):
        for name, secrets in self.SECRETS.items():
            with self.subTest(sample=name):
                text = (ROOT / "samples" / name).read_text(encoding="utf-8")
                out, m = self.masked(text)
                for s in secrets:
                    self.assertNotIn(s, out)
                self.assertEqual(cm.leak_check(m, [(name, out)]), [])
                out_lines = out.splitlines()
                for line in self.UNCHANGED[name]:
                    self.assertIn(line, text.splitlines())
                    self.assertIn(line, out_lines)
                # 変わった語は、どれも対応表に載っている値（またはその一部）
                vals = [e.original for e in m.entries]
                for a, b in zip(text.splitlines(), out_lines):
                    for tok in set(a.split()) - set(b.split()):
                        t = tok.strip('"')
                        self.assertTrue(any(v in t or t in v for v in vals), f"{tok!r} in {a!r} → {b!r}")


if __name__ == "__main__":
    unittest.main()

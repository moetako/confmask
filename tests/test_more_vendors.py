"""アライドテレシス、Arista、HPE Aruba、アラクサラ、APRESIA、Check Point、SonicWall、Sophos、WatchGuard、
IIJ SEIL、FutureNet NXR、F5 BIG-IP、A10 のマスキングのテスト。

実行: python -m unittest discover -s tests -v
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import confmask as cm  # noqa: E402


def mask(text, name="t.txt"):
    m = cm.Masker(cm.new_mapping(), set(), {}, text)
    m.collect(name, text)
    m.finalize()
    return m.apply(name), m


class Base(unittest.TestCase):
    def masked(self, text, name="t.txt"):
        out, m = mask(text, name)
        self.assertEqual(cm.Unmasker(m.to_mapping()).unmask(out), text, "元に戻した結果が一致しない")
        return out, m


class KeywordSafetyTests(Base):
    """コマンドの単語をパスワードや名前と間違えないこと。"""

    def test_check_point_prompt_secret_off(self):
        out, _ = self.masked("add aaa radius-servers priority 1 host 10.1.1.40 port 1812 prompt-secret off "
                             "secret Kgs#R1 timeout 3\n")
        self.assertIn(" prompt-secret off secret SECRET-0001 timeout 3", out)

    def test_procurve_password_manager_keeps_the_word_manager(self):
        out, _ = self.masked('password manager user-name "netadmin01" sha1 "0f1e2d3c"\n'
                             "password operator plaintext Op#2026\n")
        self.assertRegex(out, r'^password manager user-name "USER-0001" sha1 "SECRET-0001"\n'
                              r"password operator plaintext SECRET-0002\n$")

    def test_snmp_community_access_word_is_kept(self):
        out, _ = self.masked("snmp-server community read A10RO\nsnmp-server community rw ApRW 10.1.1.0 255.255.255.0\n")
        a, b = out.splitlines()
        self.assertEqual(a, "snmp-server community read SECRET-0001")
        self.assertTrue(b.startswith("snmp-server community rw SECRET-0002 "))

    def test_aruba_cx_key_ciphertext(self):
        out, _ = self.masked("radius-server host 10.1.1.40 key ciphertext AQBapXyz= vrf mgmt\n")
        self.assertTrue(out.rstrip().endswith(" key ciphertext SECRET-0001 vrf mgmt"))

    def test_alliedware_plus_zone_names_and_isakmp_hostname(self):
        out, m = self.masked("crypto isakmp key Nig#K1 hostname tokyo-hq\nzone NIG-OFFICE\n network lan\n"
                             "  host ppp0\napplication isakmp\n")
        self.assertNotIn("tokyo-hq", out)
        self.assertNotIn("NIG-OFFICE", out)
        self.assertIn(" network lan\n", out)
        self.assertIn("  host ppp0\n", out)

    def test_legacy_alliedware_is_case_insensitive(self):
        out, _ = self.masked('SET SYSTEM NAME="TOY-AR"\nSET PPP=0 OVER=eth0-any USER=u@isp.example.ne.jp PASSWORD=P1!\n'
                             'CREATE ENCO KEY=1 TYPE=GENERAL VALUE="Toy#K"\n')
        for s in ("TOY-AR", "u@isp", "P1!", "Toy#K"):
            self.assertNotIn(s, out)
        self.assertIn("CREATE ENCO KEY=1 TYPE=GENERAL VALUE=", out)

    def test_sonicwall_builtin_objects_are_kept(self):
        out, _ = self.masked('    network local name "X0 Subnet"\n    network remote name "HQ-Networks"\n')
        self.assertIn('network local name "X0 Subnet"', out)
        self.assertNotIn("HQ-Networks", out)

    def test_f5_object_names_keep_the_partition(self):
        out, _ = self.masked("ltm pool /Common/acme-web-pool {\n    monitor /Common/http\n}\n"
                             "ltm virtual /Common/acme-vs {\n    pool /Common/acme-web-pool\n}\n")
        self.assertNotIn("acme-web-pool", out)
        self.assertIn("ltm pool /Common/NAME-", out)
        self.assertIn("monitor /Common/http\n", out)

    def test_file_paths_are_not_fqdns(self):
        out, _ = self.masked("set user netadmin01 gid 100 shell /etc/cli.sh\n")
        self.assertTrue(out.endswith(" shell /etc/cli.sh\n"), out)

    def test_aruba_cx_snmpv3_keeps_auth_pass_words(self):
        out, _ = self.masked("snmpv3 user ngnmon auth sha auth-pass ciphertext AQBa= priv aes priv-pass ciphertext AQBb=\n")
        self.assertEqual(out, "snmpv3 user USER-0001 auth sha auth-pass ciphertext SECRET-0001 "
                              "priv aes priv-pass ciphertext SECRET-0002\n")

    def test_seil_add_keyword_is_kept(self):
        out, _ = self.masked("ike proposal add KCZ-IKEP encryption aes256\nike peer add KCZ-PEER address 203.0.113.10\n")
        self.assertRegex(out, r"^ike proposal add NAME-\d+ encryption aes256\nike peer add NAME-\d+ address ")

    def test_f5_references_and_key_paths(self):
        out, _ = self.masked("ltm pool /Common/acme-web-pool {\n}\nltm virtual /Common/acme-vs {\n"
                             "    pool /Common/acme-web-pool\n}\nltm profile client-ssl /Common/acme-ssl {\n"
                             "    key /Common/acme-www.key\n}\n")
        pool = out.splitlines()[0].split("/Common/")[1].split()[0]
        self.assertIn("    pool /Common/" + pool + "\n", out)
        self.assertIn("    key /Common/acme-www.key\n", out)

    def test_a10_key_object_name_with_passphrase(self):
        out, _ = self.masked("slb template client-ssl acme-ssl\n  cert acme-www-cert\n"
                             "  key acme-www-key passphrase encrypted A10Key01\n")
        self.assertNotIn("A10Key01", out)
        self.assertRegex(out, r"\n  key NAME-\d+ passphrase encrypted SECRET-0001\n$")

    def test_xml_vendor_tags(self):
        out, _ = self.masked("<User><Username>tanaka</Username><Password>Tn#1</Password></User>\n"
                             "<system-name>GIF-T45</system-name><name>Any</name><name>GIF-Servers</name>\n",
                             "cfg.xml")
        for s in ("tanaka", "Tn#1", "GIF-T45", "GIF-Servers"):
            self.assertNotIn(s, out)
        self.assertIn("<name>Any</name>", out)


class SampleFileTests(Base):
    SECRETS = {
        "at1.txt": ["NIG-AR4050S", "Nig#IPsec2026", "tokyo-hq", "NIG-ISAKMP", "NIG-IPSEC", "NIG-OFFICE",
                    "niigata-branch", "acme-niigata", "Nig0PPPoE!", "tanaka", "Tn#Radius2026", "NigRO2026",
                    "Chuo-ku", "203.0.113.10", "$1$bJoVec4D"],
        "ar1.txt": ["TOY-AR450S", "Toyama", "Toy#SecOff2026", "acme-toyama", "Toy0PPPoE!", "ToyRO2026",
                    "Toy#IPsec2026", "toy-hq", "toyama-branch", "tokyo-hq", "toy-vpn", "203.0.113.10"],
        "arista1.txt": ["DC1-LEAF01", "cvp01", "Cvp#Key2026", "DcRO2026", "netadmin01", "$6$Hk2nS9xQ", "DC1-WEB",
                        "DC1-SPINE01", "DC1-MLAG01", "DC1-SPINES", "AbCdEf1234567890", "JPE21234567",
                        "001c.7312.3456", "Rack A12"],
        "arubacx1.txt": ["NGN-CX6300", "netadmin01", "AQBapWNg", "AQBapXJl", "AQBapUZh", "NgnRO2026", "Nagano",
                         "ngnmon", "AQBapQXV", "AQBapUHJ", "NGN-USERS", "NGN-AR4050S"],
        "aruba1.txt": ["SZK-2930F", "SzkRO2026", "Shizuoka", "Szk#Radius2026", "SZK-USERS", "opsuser",
                       "1a2b3c4d5e6f", "netadmin01", "0f1e2d3c4b5a"],
        "ax1.txt": ["KMJ-AX3660S", "KMJ-USERS", "KMJ-RTX1300", "kmj-file01", "Kmj#Radius2026", "KmjRO2026",
                    "KmjTrap2026", "Kumamoto"],
        "apresia1.txt": ["OKY-NP2100", "netadmin01", "Oky#Admin2026", "Oky#Enable2026", "OKY-USERS", "OKY-IX2215",
                         "OkyRO2026", "Okayama", "Oky#Radius2026", "OKY-AP13200", "opsuser", "OkyRW2026",
                         "OkyTrap2026"],
        "checkpoint1.txt": ["KGS-GW01", "kagoshima", "acme-tokyo", "netadmin01", "KgsSalt", "KgsExp",
                            "Kgs#Radius2026", "KgsRO2026", "Kagoshima", "kgsmon", "Snmp#Auth2026", "Snmp#Priv2026",
                            "kgs-log01"],
        "sonicwall1.txt": ["TKM-TZ370", "TKM-FileServer", "HQ-Networks", "TKM-Servers", "TKM-App", "TKM-to-HQ",
                           "Tkm#IPsec2026", "takamatsu-branch", "tokyo-hq", "203.0.113.10"],
        "sophos1.xml": ["oit-xgs", "Oita", "OIT-FileServer", "tanaka", "Tanaka Taro", "Tn#Sophos2026",
                        "OIT-to-HQ", "Oit#IPsec2026", "oita-branch", "tokyo-hq", "203.0.113.10"],
        "watchguard1.xml": ["GIF-T45", "Gifu", "GIF-Servers", "GIF-to-HQ", "Gif#IPsec2026", "tanaka",
                            "Tn#WatchGuard2026", "203.0.113.10"],
        "seil1.txt": ["KCZ-SEIL-X4", "KCZ-FLETS", "acme-kochi", "Kcz0PPPoE!", "tokyo-hq", "Kcz#IPsec2026",
                      "KCZ-IKEP", "KCZ-PEER", "kochi-branch", "KCZ-SAP", "KCZ-SA ", "KczRO2026", "Kochi"],
        "nxr1.txt": ["AKT-NXR", "akt_ppp0_in", "AKT-TO-HQ", "akita-branch", "tokyo-hq", "Akt#IPsec2026",
                     "tanaka", "Tn#L2TP2026", "acme-akita", "Akt0PPPoE!", "AktRO2026", "203.0.113.10"],
        "f5-1.conf": ["bigip01", "acme-tokyo", "netadmin01", "F5salt01", "acme-web01", "acme-web02",
                      "acme-web-pool", "acme-www-clientssl", "$M$F5$Pass2026", "acme-www-vs", "acme-self-ext",
                      "acme-external", "F5RO2026", "Rack B03", "f5-abcd-efgh", "00:94:a1:12:34:56"],
        "a10-1.txt": ["DC1-TH1040", "netadmin01", "A10EncPassVal", "A10RO2026", "Rack C07", "A10#Radius2026",
                      "acme-http-hm", "acme-web01", "acme-web02", "acme-web-sg", "acme-www-ssl", "A10KeyPass",
                      "acme-www-vip"],
    }
    UNCHANGED = {
        "at1.txt": [" network lan", "  host ppp0", " tunnel source ppp0", " ppp ipcp dns request",
                    " tunnel mode ipsec ipv4", "radius-server local", " server enable", "zone public"],
        "ar1.txt": ["create ppp=0 over=eth0-any", "enable ip", "enable isakmp", "enable ipsec"],
        "arista1.txt": ["daemon TerminAttr", "mlag configuration",
                        "   local-interface Vlan4094", "   peer-link Port-Channel10", "interface Ethernet1"],
        "arubacx1.txt": ["vlan 30", "interface 1/1/1", "    vlan access 30", "    no shutdown"],
        "aruba1.txt": ["include-credentials", "vlan 40", '   name "DEFAULT_VLAN"', "   untagged 1-48"],
        "ax1.txt": ['  name "VLAN0001"', "  switchport mode access", "interface gigabitethernet 1/0/1"],
        "apresia1.txt": ["vlan 60", " switchport access vlan 60", "interface ethernet 1/0/1"],
        "checkpoint1.txt": ["set snmp agent on", "set timezone Asia / Tokyo"],
        "sonicwall1.txt": ["    enable", "    auth-method shared-secret", '    network local name "X0 Subnet"'],
        "sophos1.xml": ["    <IPFamily>IPv4</IPFamily>", "      <AuthenticationType>PresharedKey</AuthenticationType>"],
        "watchguard1.xml": ["   <name>Any</name>", " <address-group-list>"],
        "seil1.txt": ['timezone "Japan"', "environment login-timer 300", "interface pppoe0 over lan1",
                      "route add default pppoe0", "snmp enable"],
        "nxr1.txt": [" address ip", " hash sha256", " isakmp-mode aggressive", " local policy 1", " ipsec policy 1",
                     " ip masquerade"],
        "f5-1.conf": ["    monitor /Common/http", "    shell tmsh", "            role admin", "sys snmp {"],
        "a10-1.txt": ["  privilege write", "  port 80 tcp", "  method http url GET /health"],
    }

    def test_samples(self):
        for name, secrets in self.SECRETS.items():
            with self.subTest(sample=name):
                text = (ROOT / "samples" / name).read_text(encoding="utf-8")
                out, m = self.masked(text, name)
                for s in secrets:
                    self.assertNotIn(s, out)
                self.assertEqual(cm.leak_check(m, [(name, out)]), [])
                out_lines = out.splitlines()
                for line in self.UNCHANGED[name]:
                    self.assertIn(line, text.splitlines())
                    self.assertIn(line, out_lines)


if __name__ == "__main__":
    unittest.main()

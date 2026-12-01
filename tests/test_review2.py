"""2 回目の別 AI レビュー（ヤマハ以降の追加分）で見つかった問題のテスト。

実行: python -m unittest discover -s tests -v
"""
import sys
import unittest
import xml.dom.minidom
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

    def assertAllGone(self, out, values):
        for v in values:
            self.assertNotIn(v, out)


class SharedSecretRuleTests(Base):
    """C1・C2: 共通のパスワードの規則の変更で、以前の機種のパスワードが残ってしまった問題。"""

    def test_cisco_password_manager_and_operator_are_masked(self):
        out, _ = self.masked("line vty 0 4\n password manager\nline con 0\n password operator\n"
                             "enable secret manager\nenable password operator\nusername x password manager\n")
        for line in out.splitlines()[1:]:
            if "password" in line or "secret" in line:
                self.assertRegex(line, r"SECRET-\d{4}$", line)

    def test_huawei_set_authentication_password(self):
        out, _ = self.masked("user-interface vty 0 4\n set authentication password simple Plain123\n"
                             "user-interface con 0\n set authentication password cipher AbCdEfGh\n")
        self.assertAllGone(out, ["Plain123", "AbCdEfGh"])
        self.assertIn(" set authentication password simple SECRET-", out)
        self.assertIn(" set authentication password cipher SECRET-", out)

    def test_authentication_password_hash_is_not_a_user_name(self):
        out, m = self.masked(" authentication password hash $h$6$abcDEF\nhash-check enable\n")
        self.assertNotIn("$h$6$abcDEF", out)
        self.assertIn(" authentication password hash SECRET-", out)
        self.assertFalse([e for e in m.entries if e.category == "USER"])

    def test_nec_ix_password_hash_form(self):
        out, _ = self.masked("username netadmin01 password hash 8A3F2C1D0E9B8A7F6 administrator\n")
        self.assertEqual(out, "username USER-0001 password hash SECRET-0001 administrator\n")


class FqdnTests(Base):
    """I1: ファイル名の除外が URL の中のドメインにも効いてしまった問題。"""

    def test_url_domains_with_file_like_tlds_are_masked(self):
        out, _ = self.masked("url https://acme.io/path\nurl //acme.sh/x\nlogging host collector.acme.md\n")
        self.assertNotIn("acme", out)

    def test_file_paths_still_kept(self):
        out, _ = self.masked("set user a1b2c3 shell /etc/cli.sh\nscript /flash/run.py\n")
        self.assertIn("/etc/cli.sh", out)
        self.assertIn("/flash/run.py", out)


class IndentedSingleTokenRuleTests(Base):
    """I2・I3: A10・アライドテレシス用の規則が、ほかの機種のコマンドを書き換えた問題。"""

    def test_nxos_vxlan_member_lines_are_untouched(self):
        text = ("interface nve1\n member vni 5000\n  mcast-group 239.1.1.1\n member vni 10010 associate-vrf\n"
                " member evpn-instance 10 vni 10010\nevpn-instance 10 vlan-based\n")
        out, _ = self.masked(text)
        self.assertEqual(out, text)

    def test_junos_interface_range_member_is_untouched(self):
        out, _ = self.masked("interfaces {\n    interface-range ACCESS-PORTS {\n        member ge-0/0/1;\n    }\n}\n")
        self.assertIn("        member ge-0/0/1;\n", out)

    def test_cisco_template_and_cert_lines_are_untouched(self):
        out, _ = self.masked("interface Gi1/0/1\n source template USER-PORT\n cert server.crt\n")
        self.assertIn(" cert server.crt\n", out)

    def test_a10_member_still_masked(self):
        out, _ = self.masked("slb service-group acme-sg tcp\n  member acme-web01 80\n  member acme-web02 8080 priority 5\n")
        self.assertAllGone(out, ["acme-sg", "acme-web01", "acme-web02"])
        self.assertRegex(out, r"\n  member NAME-\d+ 8080 priority 5\n$")

    def test_alliedware_plus_names_are_masked_in_firewall_rules_too(self):
        text = ("zone private\n network branch1\n  ip subnet 192.168.1.0/24\n  host fileserver\n"
                "   ip address 192.168.1.10\n  host web01\n   ip address 192.168.1.11\n"
                "zone public\n network wan\n  host ppp0\n"
                "application sales\n protocol tcp\n dport 8080\napplication isakmp\n protocol udp\n dport 500\n"
                "firewall\n rule 10 permit sales from private.branch1 to public.wan\n"
                " rule 20 permit any from private.branch1.fileserver to public.wan\n"
                " rule 30 permit isakmp from public.wan.ppp0 to public.wan.ppp0\n"
                "nat\n rule 10 masq any from private to public\n"
                "crypto isakmp key K1x hostname peer01\n")
        out, _ = self.masked(text)
        self.assertAllGone(out, ["branch1", "fileserver", "web01", "sales"])
        for keep in ("zone private", " network wan", "  host ppp0", "application isakmp",
                     " rule 30 permit isakmp from public.wan.ppp0 to public.wan.ppp0",
                     " rule 10 masq any from private to public", "crypto isakmp key "):
            self.assertIn(keep, out)

    def test_alliedware_plus_names_equal_to_keywords_do_not_rewrite_commands(self):
        out, _ = self.masked("zone private\n network server\nradius-server local\n server enable\n")
        self.assertIn(" server enable\n", out)
        self.assertIn("radius-server local\n", out)

    def test_cisco_network_and_host_lines_are_untouched(self):
        text = "router eigrp 10\n network 10.0.0.0\nip dhcp pool P1\n host 10.1.1.5 255.255.255.0\n"
        out, _ = self.masked(text)
        self.assertRegex(out, r"\n network 10\.\d+\.\d+\.0\n")
        self.assertRegex(out, r"\n host 10\.\d+\.\d+\.5 255\.255\.255\.0\n")


class SnmpCommunityTests(Base):
    """I4・I6: SNMP のコミュニティの書き方の追加分と、ASA のインタフェース名。"""

    def test_trap_host_communities(self):
        out, _ = self.masked('snmp-server host 10.1.1.1 community "TrapC" trap-level all\n'
                             "snmp-server host 10.1.1.2 trap version v2c community TrapCx\n"
                             "snmp-server host 10.1.1.3 inform version v2c community InfCx\n"
                             "add snmp traps receiver 10.1.1.4 version v2c community TrapCP\n"
                             "snmp-server host 10.1.1.5 version v2c TrapA10\n")
        self.assertAllGone(out, ["TrapC", "TrapCx", "InfCx", "TrapCP", "TrapA10"])
        self.assertIn(" inform version v2c community SECRET-", out)
        self.assertIn(" version v2c SECRET-", out)

    def test_f5_trap_communities(self):
        out, _ = self.masked("sys snmp {\n    traps-community TrapF5\n    traps {\n        /Common/i0_1 {\n"
                             "            community TrapF5b\n            host 10.1.1.20\n        }\n    }\n}\n")
        self.assertAllGone(out, ["TrapF5", "TrapF5b"])

    def test_asa_interface_names_are_not_secrets(self):
        out, m = self.masked("snmp-server host inside 10.1.1.1\nsnmp-server host mgmt 10.1.1.2 version 3 snmpuser\n"
                             "snmp-server host inside 10.1.1.3 udp-port 162\n")
        self.assertIn("snmp-server host inside ", out)
        self.assertIn("snmp-server host mgmt ", out)
        self.assertNotIn("snmpuser", out)
        self.assertFalse([e for e in m.entries if e.category == "SECRET"])

    def test_apresia_host_form_still_masked(self):
        out, _ = self.masked("snmp-server host OkyTrap2026 10.10.1.20 version 2\n")
        self.assertNotIn("OkyTrap2026", out)

    def test_bgp_community_values_are_not_secrets(self):
        text = "    then {\n        community 65000:100;\n    }\n  community no-export\n  community 65000:1:2\n"
        out, _ = self.masked(text)
        self.assertEqual(out, text)

    def test_community_literally_named_ro(self):
        out, _ = self.masked("snmp-server community ro RO\n")
        self.assertEqual(out, "snmp-server community SECRET-0001 RO\n")


class MoreCredentialTests(Base):
    """I5 と、確認できた細かい漏れ。"""

    def test_f5_encrypted_secrets(self):
        out, _ = self.masked("        auth-password-encrypted $M$ab$AuthEnc==\n"
                             "        privacy-password-encrypted $M$cd$PrivEnc==\n")
        self.assertEqual(out, "        auth-password-encrypted SECRET-0001\n"
                              "        privacy-password-encrypted SECRET-0002\n")

    def test_check_point_tacacs_key_and_realname(self):
        out, _ = self.masked("add aaa tacacs-servers priority 1 server 10.1.1.40 key TacKey timeout 3\n"
                             'set user netadmin01 realname "Bob Smith"\n')
        self.assertAllGone(out, ["TacKey", "Bob Smith"])
        self.assertIn(" key SECRET-0001 timeout 3", out)

    def test_yamaha_xauth_and_eap_myname(self):
        out, _ = self.masked("ipsec ike xauth myname 1 xuser XPass1\nipsec ike eap myname 2 euser EPass1\n")
        self.assertEqual(out, "ipsec ike xauth myname 1 USER-0001 SECRET-0001\n"
                              "ipsec ike eap myname 2 USER-0002 SECRET-0002\n")

    def test_yamaha_rip_auth_keys(self):
        out, _ = self.masked('ip lan1 rip auth key text testing123\nip pp rip auth key text "hello world"\n'
                             "ip lan2 rip auth key 01 02 ff 35 8e 49 a8 3a 5e 9d\n")
        self.assertAllGone(out, ["testing123", "hello world", "8e 49 a8"])
        self.assertTrue(out.startswith("ip lan1 rip auth key text SECRET-"))

    def test_legacy_alliedware_pass_abbreviation(self):
        out, _ = self.masked("add user=bob pass=Secr3t priv=manager\n")
        self.assertNotIn("Secr3t", out)

    def test_watchguard_more_secret_tags(self):
        out, _ = self.masked("<snmp-community>WgRO</snmp-community><read-community>WgRO2</read-community>"
                             "<wpa-passphrase>WgWifi1</wpa-passphrase>\n", "c.xml")
        self.assertAllGone(out, ["WgRO", "WgWifi1"])


class XmlTests(Base):
    """I7: 行頭のタグを Huawei のプロンプトと間違えて XML を壊した問題。"""

    def test_unindented_sophos_xml_stays_valid(self):
        text = "\n".join(l.strip() for l in (ROOT / "samples" / "sophos1.xml").read_text(encoding="utf-8").splitlines())
        out, _ = self.masked(text, "sophos.xml")
        xml.dom.minidom.parseString(out.encode("utf-8"))
        self.assertNotIn("<HOST-", out)
        self.assertAllGone(out, ["Tn#Sophos2026", "Oit#IPsec2026", "OIT-FileServer"])

    def test_sophos_builtin_names_are_kept(self):
        out, _ = self.masked("<Name>#Default_Network_Policy</Name><Name>Internet IPv4</Name><Name>Port1</Name>"
                             "<Name>WiFi</Name><Name>OIT-Server</Name>\n", "e.xml")
        for keep in ("#Default_Network_Policy", "Internet IPv4", "Port1", "WiFi"):
            self.assertIn(keep, out)
        self.assertNotIn("OIT-Server", out)


class SmallTests(Base):
    def test_cisco_description_starting_with_a_number_is_fully_masked(self):
        out, _ = self.masked("interface Gi0/1\n description 10 Tokyo Customer ACME link\n")
        self.assertEqual(out, "interface Gi0/1\n description DESC-0001\n")

    def test_procurve_builtin_group_is_kept(self):
        out, _ = self.masked('aaa authentication local-user "opsuser" group "Level-15" password sha1 "abc123def"\n')
        self.assertIn('group "Level-15"', out)

    def test_procurve_contact_and_location_on_one_line(self):
        out, _ = self.masked('snmp-server contact "noc@x.co.jp" location "Shizuoka 6F"\n')
        self.assertEqual(out, 'snmp-server contact "DESC-0001" location "DESC-0002"\n')

    def test_fujitsu_user_named_like_a_keyword(self):
        out, _ = self.masked("aaa 0 user 0 id server\naaa 0 user 0 password plain X1y2\nlan 0 ip dhcp service server\n")
        self.assertIn("lan 0 ip dhcp service server\n", out)
        self.assertNotIn("X1y2", out)


class CrossVendorKeywordTests(Base):
    """ほかの機種の、固有情報を含まない行が書き換わらないこと（各規則の誤検出の見張り）。"""

    LINES = [
        "interface nve1", " member vni 5000", " member evpn-instance 10 vni 10010",
        "evpn-instance 10 vlan-based", "crypto isakmp nat keepalive 20", "ike keepalive interval 20",
        "ike proposal 10", " authentication-mode password", "user-interface vty 0 4", " network lan",
        "zone public", " protocol udp", "set system interface wan", " service-group", "line vty 0 4",
        " transport input ssh", "radius-server local", " server enable", "aaa new-model",
        " switchport mode trunk", "vlan database", " encapsulation dot1Q 100", " ip nat inside",
        "snmp-server enable traps", " shutdown", " no shutdown", "    monitor /Common/http",
        "lan 0 ip dhcp service server", " tunnel mode ipsec ipv4", " pppoe type host",
    ]

    def test_keyword_only_lines_are_unchanged(self):
        text = "\n".join(self.LINES) + "\n"
        out, _ = self.masked(text)
        self.assertEqual(out.splitlines(), self.LINES)


if __name__ == "__main__":
    unittest.main()

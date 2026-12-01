"""ヤマハ（RTX / NVR / FWX / vRX のルーター・ファイアウォール、SWX スイッチ）のマスキングのテスト。

実行: python -m unittest discover -s tests -v
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import confmask as cm  # noqa: E402


def mask(text):
    m = cm.Masker(cm.new_mapping(), set(), {}, text)
    m.collect("t.txt", text)
    m.finalize()
    return m.apply("t.txt"), m


class Base(unittest.TestCase):
    def masked(self, text):
        out, m = mask(text)
        self.assertEqual(cm.Unmasker(m.to_mapping()).unmask(out), text, "元に戻した結果が一致しない")
        return out, m

    def assertLines(self, out, expected):
        self.assertEqual(out.splitlines(), expected)

    def entry(self, m, value):
        return next(e for e in m.entries if e.original == value)


class RouterTests(Base):
    def test_pppoe_id_and_password(self):
        out, _ = self.masked("pp select 1\n pp auth accept pap chap\n"
                             " pp auth myname acme-sapporo@isp.example.ne.jp Spr0PPPoE!\n")
        self.assertLines(out, ["pp select 1", " pp auth accept pap chap", " pp auth myname USER-0001 SECRET-0001"])

    def test_remote_access_users(self):
        out, m = self.masked(" pp auth username tanaka Tn#RemoteVPN1\n pp auth username sato St#RemoteVPN2\n")
        self.assertLines(out, [" pp auth username USER-0001 SECRET-0001", " pp auth username USER-0002 SECRET-0002"])
        self.assertEqual(self.entry(m, "tanaka").scope, "global")

    def test_ipsec_pre_shared_key_and_ike_ids(self):
        out, _ = self.masked("  ipsec ike local name 1 sapporo-branch key-id\n"
                             "  ipsec ike pre-shared-key 1 text Spr#IPsec2026\n"
                             "  ipsec ike remote name 1 tokyo-hq key-id\n")
        self.assertLines(out, ["  ipsec ike local name 1 NAME-0001 key-id",
                               "  ipsec ike pre-shared-key 1 text SECRET-0001",
                               "  ipsec ike remote name 1 NAME-0002 key-id"])

    def test_ike_id_equal_to_a_command_word_does_not_rewrite_commands(self):
        out, m = self.masked("tunnel select 1\n tunnel encapsulation l2tpv3\n ipsec tunnel 101\n"
                             "  ipsec ike local name 1 l2tpv3\n")
        self.assertLines(out, ["tunnel select 1", " tunnel encapsulation l2tpv3", " ipsec tunnel 101",
                               f"  ipsec ike local name 1 {self.entry(m, 'l2tpv3').masked}"])

    def test_ike_ids_ip_address_and_phone_number(self):
        out, _ = self.masked("  ipsec ike local name 1 203.0.113.1 ipv4-addr\n"
                             "  ipsec ike remote name 1 0311112222 tel-key\n")
        a, b = out.splitlines()
        self.assertRegex(a, r"^  ipsec ike local name 1 \d+\.\d+\.\d+\.1 ipv4-addr$")
        self.assertNotIn("203.0.113.1", a)
        self.assertEqual(b, "  ipsec ike remote name 1 NAME-0001 tel-key")

    def test_login_user_attribute_and_hidden_passwords(self):
        out, _ = self.masked("login user netadmin01 *\nuser attribute netadmin01 administrator=2\n"
                             "login user ops2 encrypted Xy7#Enc0ded\nadministrator password *\n")
        self.assertLines(out, ["login user USER-0001 *", "user attribute USER-0001 administrator=2",
                               "login user USER-0002 encrypted SECRET-0001", "administrator password *"])

    def test_interface_and_system_descriptions_keep_the_interface_word(self):
        out, _ = self.masked('description lan1 "Sapporo Office LAN"\n description pp PRV/PPPoE/0:NTT-East-FLETS\n'
                             ' description tunnel to-TKY-HQ\ndescription 1 "Sapporo branch router"\n')
        self.assertLines(out, ['description lan1 "DESC-0001"', " description pp DESC-0002",
                               " description tunnel DESC-0003", 'description 1 "DESC-0004"'])

    def test_snmp_communities_sysname_location_contact(self):
        out, _ = self.masked("snmp community read-only SprRO2026\nsnmp community read-write SprRW2026\n"
                             "snmp trap community SprTrap2026\nsnmpv2c community read-only SprV2c\n"
                             "snmp sysname SPR-RTX1300\nsnmp syslocation \"Sapporo Chuo-ku Bldg 5F\"\n"
                             "snmp syscontact noc@acme-tokyo.co.jp\n")
        self.assertLines(out, ["snmp community read-only SECRET-0001", "snmp community read-write SECRET-0002",
                               "snmp trap community SECRET-0003", "snmpv2c community read-only SECRET-0004",
                               "snmp sysname HOST-0001", 'snmp syslocation "DESC-0001"', "snmp syscontact DESC-0002"])

    def test_snmpv3_usm_user(self):
        out, _ = self.masked("snmpv3 usm user 1 sprmon group 1 sha Snmp3Auth! aes128-cfb Snmp3Priv!\n")
        self.assertLines(out, ["snmpv3 usm user 1 USER-0001 group 1 sha SECRET-0001 aes128-cfb SECRET-0002"])

    def test_console_prompt_and_prompt_lines(self):
        out, _ = self.masked("console prompt SPR-RTX1300\n")
        self.assertLines(out, ["console prompt HOST-0001"])
        out, _ = self.masked("console prompt SPR-RTX1300\nSPR-RTX1300# show config\n")
        self.assertLines(out, ["console prompt HOST-0001", "HOST-0001# show config"])

    def test_mail_server_smtp_auth_and_pop(self):
        out, _ = self.masked("mail server smtp 1 smtp.acme-tokyo.co.jp smtp-auth spr-notify Ml#Notify2026 plain\n"
                             "mail server pop 1 pop.acme-tokyo.co.jp pop3 spr-pop Pop#Pass2026\n")
        for s in ("spr-notify", "Ml#Notify2026", "spr-pop", "Pop#Pass2026", "acme-tokyo"):
            self.assertNotIn(s, out)
        self.assertIn(" plain\n", out)
        self.assertIn(" pop3 USER-", out)

    def test_l2tp_tunnel_auth_password(self):
        out, _ = self.masked(" l2tp tunnel auth on L2tp#Auth2026\n")
        self.assertLines(out, [" l2tp tunnel auth on SECRET-0001"])

    def test_dhcp_reservations_by_mac_client_id_and_text(self):
        out, m = self.masked("dhcp scope bind 1 192.168.40.10 ethernet 00:a0:de:12:34:56\n"
                             "dhcp scope bind 1 192.168.40.11 01 00 a0 de 65 43 21\n"
                             "dhcp scope bind 1 192.168.40.12 text pos-terminal01\n")
        for s in ("00:a0:de:12:34:56", "a0 de 65 43 21", "pos-terminal01"):
            self.assertNotIn(s, out)
        self.assertEqual(self.entry(m, "01 00 a0 de 65 43 21").category, "SERIAL")

    def test_dns_static_and_ip_host_names(self):
        out, _ = self.masked("dns static a nas01.sapporo.acme-tokyo.co.jp 192.168.40.20\n"
                             "ip host printer01 192.168.40.21\n")
        for s in ("nas01", "acme-tokyo", "printer01"):
            self.assertNotIn(s, out)

    def test_bgp_neighbor_as_and_key(self):
        out, _ = self.masked("bgp autonomous-system 65040\nbgp neighbor 1 2914 203.0.113.10\n"
                             "bgp neighbor pre-shared-key 1 text Bgp#Key2026\n")
        a, b, c = out.splitlines()
        self.assertEqual(a, "bgp autonomous-system 65040")
        self.assertRegex(b, r"^bgp neighbor 1 4200000001 \d+\.\d+\.\d+\.10$")
        self.assertEqual(c, "bgp neighbor pre-shared-key 1 text SECRET-0001")

    def test_show_config_header_macs(self):
        out, _ = self.masked("# RTX1300 Rev.23.00.03 (Tue May 17 19:28:36 2022)\n"
                             "# MAC Address : ac:44:f2:12:34:50 - ac:44:f2:12:34:57\n")
        self.assertTrue(out.startswith("# RTX1300 Rev.23.00.03 "))
        self.assertNotIn("ac:44:f2:12:34:5", out)


    def test_rtx_show_environment_serial(self):
        out, _ = self.masked("main=RTX1210 ver=00 serial=S4K012345 MAC-Address=ac:44:f2:12:34:56\n")
        self.assertTrue(out.startswith("main=RTX1210 ver=00 serial=SERIAL-0001 MAC-Address="))
        self.assertNotIn("ac:44:f2:12:34:56", out)


class FirewallTests(Base):
    def test_fwx_policy_group_and_vlan_names(self):
        out, _ = self.masked("ip policy address group 101 name=Sapporo-Servers 192.168.40.0/24\n"
                             'ip policy service group 101 name="Sapporo Apps" http https\n'
                             "vlan lan1/1 802.1q vid=201 name=GUEST-SPR\n")
        for s in ("Sapporo-Servers", "Sapporo Apps", "GUEST-SPR"):
            self.assertNotIn(s, out)
        self.assertIn('ip policy service group 101 name="NAME-', out)
        self.assertIn(" http https\n", out)

    def test_fwx_gui_interface_labels(self):
        out, _ = self.masked(" pp name PRV/1/1/5/0/0/0:acme-isp\nprovider lan2 name PPPoE/0/1/5/0/0/0:acme-isp\n")
        self.assertLines(out, [" pp name DESC-0001", "provider lan2 name DESC-0002"])


class SwitchTests(Base):
    def test_swx_config(self):
        text = ("hostname SPR-SWX2310\nusername netadmin01 privilege on password 8 3AF2C1D0E9B8A7F6\n"
                "vlan database\n vlan 10 name SPR-USERS\ninterface port1.1\n description to SPR-RTX1300 lan1\n"
                "snmp-server location Sapporo Chuo-ku 5F\nsnmp-server community SprSwRO ro\n"
                "snmp-server user sprmon users auth sha Snmp3Auth! priv aes Snmp3Priv!\n"
                "radius-server host 10.10.1.40 key R4dius#Spr\n")
        out, _ = self.masked(text)
        for s in ("SPR-SWX2310", "netadmin01", "3AF2C1D0E9B8A7F6", "SPR-USERS", "SPR-RTX1300", "Sapporo",
                  "SprSwRO", "sprmon", "Snmp3Auth!", "Snmp3Priv!", "R4dius#Spr"):
            self.assertNotIn(s, out)
        for kw in ("vlan database", "interface port1.1", " ro\n", "privilege on password 8 "):
            self.assertIn(kw, out)

    def test_swx_show_environment_serial_and_device_id(self):
        out, m = self.masked("  Serial             : S0A123456\n"
                             "  Device ID          : 1234567-2345678-3456789-12345\n"
                             "  MAC-Address        : ac44.f212.3458\n")
        for s in ("S0A123456", "1234567-2345678", "ac44.f212.3458"):
            self.assertNotIn(s, out)
        self.assertEqual(self.entry(m, "1234567-2345678-3456789-12345").category, "SERIAL")

    def test_default_hostname_yamaha_is_not_replaced_everywhere(self):
        text = "Yamaha#show version\n  Copyright (c) 2018-2026 Yamaha Corporation. All Rights Reserved.\n"
        out, _ = self.masked(text)
        self.assertIn("Yamaha Corporation", out)


class SampleFileTests(Base):
    SECRETS = {
        "rtx1.txt": ["Spr0PPPoE!", "acme-sapporo", "Tn#RemoteVPN1", "tanaka", "St#RemoteVPN2", "Spr#IPsec2026",
                     "sapporo-branch", "tokyo-hq", "Spr#L2TP2026", "SprRO2026", "SprTrap2026", "SPR-RTX1300",
                     "Chuo-ku", "Ml#Notify2026", "spr-notify", "acme-tokyo", "netadmin01", "a0 de 65 43 21",
                     "00:a0:de:12:34:56", "198.51.100.40", "203.0.113.10", "ac:44:f2:12:34"],
        "swx1.txt": ["SPR-SWX2310", "netadmin01", "3AF2C1D0E9B8A7F6", "SPR-USERS", "SPR-VOICE", "SprSwRO",
                     "sprmon", "Snmp3Auth!", "R4dius#Spr", "S0A123456", "1234567-2345678", "Chuo-ku"],
        "fwx1.txt": ["SPR-FWX120", "Spr0PPPoE!", "acme-sapporo", "Sapporo-Servers", "Sapporo Apps", "acme-isp"],
    }
    UNCHANGED = {
        "rtx1.txt": [" pp always-on on", " pppoe use lan2", " pp auth accept pap chap", " pp auth request mschap-v2",
                     " tunnel encapsulation l2tp", "  ipsec sa policy 1 1 esp aes-cbc sha-hmac",
                     "ipsec auto refresh on", "nat descriptor type 1000 masquerade", "dhcp service server",
                     "dns server pp 1", "l2tp service on", "administrator password *"],
        "swx1.txt": ["vlan database", "interface port1.1", " switchport mode trunk", "password-encryption enable"],
        "fwx1.txt": ["ip policy filter 1100 reject-nolog lan1 * * * *", "ip policy address group 102 name=Any *",
                     " pp always-on on"],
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
                vals = [e.original for e in m.entries]
                for a, b in zip(text.splitlines(), out_lines):
                    for tok in set(a.split()) - set(b.split()):
                        t = tok.split("=", 1)[-1].strip('"')
                        self.assertTrue(any(v in t or t in v for v in vals), f"{tok!r} in {a!r} → {b!r}")


if __name__ == "__main__":
    unittest.main()

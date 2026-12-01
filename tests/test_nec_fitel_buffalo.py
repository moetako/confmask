"""NEC UNIVERGE（IX ルーター・QX スイッチ）、古河電工 FITELnet、バッファロー VR-U500X のマスキングのテスト。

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


class NecIxTests(Base):
    def test_pppoe_myname_and_password(self):
        out, m = self.masked("ppp profile HIR-FLETS\n  authentication myname acme-hir@isp.example.ne.jp\n"
                             "  authentication password acme-hir@isp.example.ne.jp Hir0PPPoE!\n")
        self.assertLines(out, ["ppp profile NAME-0001", "  authentication myname USER-0001",
                               "  authentication password USER-0001 SECRET-0001"])
        self.assertEqual(self.entry(m, "acme-hir@isp.example.ne.jp").category, "USER")

    def test_ike_policy_key_and_ids(self):
        out, _ = self.masked("ike policy HIR-IKE-POL peer 203.0.113.10 key Hir#IPsec2026 HIR-IKE-PROP\n"
                             "ike local-id HIR-IKE-POL keyid hiroshima-branch\n"
                             "ike remote-id HIR-IKE-POL fqdn tokyo-hq\n")
        a, b, c = out.splitlines()
        self.assertRegex(a, r"^ike policy (NAME-\d+) peer [\d.]+ key SECRET-0001 NAME-\d+$")
        pol = a.split()[2]
        self.assertRegex(b, rf"^ike local-id {pol} keyid NAME-\d+$")
        self.assertRegex(c, rf"^ike remote-id {pol} fqdn NAME-\d+$")
        self.assertEqual(len({a.split()[-1], b.split()[-1], c.split()[-1], pol}), 4)

    def test_ipsec_map_and_proposal_names(self):
        out, _ = self.masked("ipsec autokey-proposal HIR-ESP esp-aes-256 esp-sha256\n"
                             "ipsec autokey-map HIR-MAP sec-list peer 203.0.113.10 HIR-ESP\n"
                             "ipsec dynamic-map HIR-DYN sec-list HIR-ESP\n"
                             "  ipsec policy tunnel HIR-MAP out\n")
        for s in ("HIR-ESP", "HIR-MAP", "HIR-DYN"):
            self.assertNotIn(s, out)
        self.assertIn(" esp-aes-256 esp-sha256\n", out)
        self.assertIn("  ipsec policy tunnel NAME-", out)

    def test_username_plain_password(self):
        out, _ = self.masked("username netadmin01 password plain 1 Ix#Admin2026 administrator\n")
        self.assertLines(out, ["username USER-0001 password plain 1 SECRET-0001 administrator"])

    def test_snmp_agent_ip_community_host_contact_location(self):
        out, _ = self.masked("snmp-agent ip community HirRO2026 mgmt_acl\n"
                             "snmp-agent ip host 10.10.1.20 HirTrap2026 version 2\n"
                             "snmp-agent contact NOC Team\nsnmp-agent location Hiroshima 3F\n")
        a, b, c, d = out.splitlines()
        self.assertEqual(a, "snmp-agent ip community SECRET-0001 mgmt_acl")
        self.assertRegex(b, r"^snmp-agent ip host [\d.]+ SECRET-0002 version 2$")
        self.assertEqual(c, "snmp-agent contact DESC-0001")
        self.assertEqual(d, "snmp-agent location DESC-0002")

    def test_radius_host_key(self):
        out, _ = self.masked("radius host ip 10.10.1.40 key 0 R4dius#Hir source Loopback0.0\n")
        self.assertNotIn("R4dius#Hir", out)
        self.assertTrue(out.rstrip().endswith("key 0 SECRET-0001 source Loopback0.0"))

    def test_watch_group_and_dhcp_profile_names(self):
        out, _ = self.masked("watch-group HIR-WATCH 10\nnetwork-monitor HIR-WATCH enable\n"
                             "ip dhcp profile HIR-DHCP\n  ip dhcp binding HIR-DHCP\n")
        self.assertLines(out, ["watch-group NAME-0001 10", "network-monitor NAME-0001 enable",
                               "ip dhcp profile NAME-0002", "  ip dhcp binding NAME-0002"])

    def test_nm_account_password(self):
        out, _ = self.masked("nm account acme-group password plain Nm#Pass2026\n")
        self.assertNotIn("Nm#Pass2026", out)


    def test_huawei_h3c_ike_lines_are_not_names(self):
        text = "ike proposal 10\nike keepalive interval 20\nike keepalive timeout 60\nike local-id 1 address\n"
        out, _ = self.masked(text)
        self.assertEqual(out, text)


class NecQxTests(Base):
    def test_qx_comware_style(self):
        out, _ = self.masked("sysname HIR-QX-S01\nlocal-user netadmin01 class manage\n password simple Qx#Admin2026\n"
                             "snmp-agent community read HirQxRO\n")
        for s in ("HIR-QX-S01", "netadmin01", "Qx#Admin2026", "HirQxRO"):
            self.assertNotIn(s, out)


class FitelnetTests(Base):
    def test_pppoe_server_and_account(self):
        out, _ = self.masked("interface pppoe 1\n pppoe server KNZ-FLETS\n"
                             " pppoe account acme-knz@isp.example.ne.jp Knz0PPPoE!\n pppoe type host\n")
        self.assertLines(out, ["interface pppoe 1", " pppoe server NAME-0001",
                               " pppoe account USER-0001 SECRET-0001", " pppoe type host"])

    def test_isakmp_key_and_identities(self):
        out, _ = self.masked("crypto isakmp policy 1\n key ascii Knz#IPsec2026\n my-identity kanazawa-branch\n"
                             " peer-identity host tokyo-hq\nexit\ncrypto map KNZ-TO-HQ 1\n set peer host tokyo-hq\n")
        lines = out.splitlines()
        self.assertEqual(lines[:2], ["crypto isakmp policy 1", " key ascii SECRET-0001"])
        self.assertRegex(lines[2], r"^ my-identity NAME-\d+$")
        self.assertRegex(lines[3], r"^ peer-identity host NAME-\d+$")
        self.assertRegex(lines[5], r"^crypto map NAME-\d+ 1$")
        self.assertEqual(lines[6], " set peer host " + lines[3].split()[-1])

    def test_peer_identity_address_keeps_ip_masking(self):
        out, _ = self.masked(" peer-identity address 203.0.113.10\n")
        self.assertRegex(out, r"^ peer-identity address \d+\.\d+\.\d+\.10\n$")
        self.assertNotIn("203.0.113.10", out)

    def test_f220_profile_style(self):
        out, _ = self.masked("crypto isakmp profile KNZ-PROF\n match identity user-fqdn tokyo-hq\n"
                             " self-identity user-fqdn kanazawa-branch\n set ipsec-policy KNZ-P2\nexit\n"
                             "crypto ipsec policy KNZ-P2\nexit\npppoe profile KNZ-PPPOE\n"
                             " account acme-knz@isp.example.ne.jp Knz0PPPoE!\nexit\n"
                             "interface tunnel 1\n tunnel mode pppoe profile KNZ-PPPOE\n")
        for s in ("KNZ-PROF", "tokyo-hq", "kanazawa-branch", "KNZ-P2", "KNZ-PPPOE", "acme-knz", "Knz0PPPoE!"):
            self.assertNotIn(s, out)
        self.assertIn(" tunnel mode pppoe profile NAME-", out)


class BuffaloTests(Base):
    def test_apname_and_banner(self):
        out, _ = self.masked("Hello!\nMYJ-VR-U500X\nWelcome to BUFFALO CLI !\n[edit]$ setup apname MYJ-VR-U500X\n")
        self.assertLines(out, ["Hello!", "HOST-0001", "Welcome to BUFFALO CLI !", "[edit]$ setup apname HOST-0001"])

    def test_admin_username_and_passwords(self):
        out, _ = self.masked("[edit]$ setup username admin netadmin01 OldPass#1 Myj#Admin2026\n"
                             "$ setup password user “” Ref#Pass2026\nsetup password admin password Myj#New2026\n")
        self.assertLines(out, ["[edit]$ setup username admin USER-0001 SECRET-0001 SECRET-0002",
                               "$ setup password user “” SECRET-0003",
                               "setup password admin SECRET-0004 SECRET-0005"])

    def test_radius_users(self):
        out, _ = self.masked("$ setup authuser add tanaka Tn#Radius2026\n$ setup authuser password tanaka Tn#New2026\n"
                             "$ setup authuser delete user tanaka\n")
        self.assertLines(out, ["$ setup authuser add USER-0001 SECRET-0001",
                               "$ setup authuser password USER-0001 SECRET-0002",
                               "$ setup authuser delete user USER-0001"])

    def test_pppoe_profile(self):
        out, _ = self.masked("$ ip wan pppoe-profiles add name MYJ-FLETS username acme-myj@isp.example.ne.jp "
                             "password Myj0PPPoE! servicename flets connect always auth auto\n"
                             "$ ip wan pppoe connect MYJ-FLETS\n")
        a, b = out.splitlines()
        self.assertRegex(a, r"^\$ ip wan pppoe-profiles add name NAME-0001 username USER-0001 password SECRET-0001 "
                            r"servicename NAME-0002 connect always auth auto$")
        self.assertEqual(b, "$ ip wan pppoe connect NAME-0001")

    def test_ddns(self):
        out, _ = self.masked("$ ip ddns ipv4 dyndns hostname acme-myj user myj-ddns password Ddns#2026 interval 10\n")
        self.assertLines(out, ["$ ip ddns ipv4 dyndns hostname HOST-0001 user USER-0001 password SECRET-0001 interval 10"])

    def test_vpn_ipsec(self):
        out, _ = self.masked("$ vpn ipsec add MYJ-TO-HQ contype remote ph1 enable remote_iptype ipv4 wandev internet "
                             "remoteip 203.0.113.10 id matsuyama-branch lan_iptype ipv4 lanaddress 10.0.0.0/255.0.0.0 "
                             "private disable psk Myj#IPsec2026\n$ vpn ipsec enable ipsecname MYJ-TO-HQ\n"
                             "$ vpn ipsec rename ipsecname MYJ-TO-HQ MYJ-HQ2\n")
        for s in ("MYJ-TO-HQ", "matsuyama-branch", "Myj#IPsec2026", "203.0.113.10", "MYJ-HQ2"):
            self.assertNotIn(s, out)
        self.assertIn(" contype remote ph1 enable remote_iptype ipv4 wandev internet remoteip ", out)
        self.assertIn(" psk SECRET-0001\n", out)

    def test_address_slash_dotted_mask_is_a_network(self):
        out, _ = self.masked("$ ip lan vlan subnet 1 address 192.168.70.1/24\n"
                             "$ vpn ipsec add HQ contype all remote_iptype ipv4 lanaddress 192.168.70.0/255.255.255.0 "
                             "psk k\n$ vpn ipsec remotelan ipsecname HQ lanaddress 10.0.0.0/255.0.0.0\n")
        a, b, c = out.splitlines()
        lan = a.split("address ")[1].split("/")[0]
        net = lan.rsplit(".", 1)[0] + ".0/255.255.255.0"
        self.assertIn(" lanaddress " + net + " ", b)
        self.assertTrue(c.endswith(" lanaddress 10.0.0.0/255.0.0.0"), c)

    def test_l2tp_and_management(self):
        out, _ = self.masked("$ vpn l2tp psk Myj#L2TP2026\n"
                             "$ vpn l2tp radius primary type external servername radius01 authport 1812 secret Rad#2026\n"
                             "$ setup management snmp agent enable version v1v2 get MyjRO2026 set MyjRW2026\n"
                             "$ setup management snmp trap enable comm MyjTrap2026 manager 10.10.1.20\n"
                             "$ setup management proxy enable 10.10.1.50 8080 proxyuser Prx#2026\n"
                             "$ setup management remote-adt enable adt.example.co.jp 22401 87654321\n"
                             "$ net route rip2-auth enable id 1 key Rip#Key2026\n")
        for s in ("Myj#L2TP2026", "Rad#2026", "MyjRO2026", "MyjRW2026", "MyjTrap2026", "proxyuser", "Prx#2026",
                  "87654321", "Rip#Key2026", "radius01"):
            self.assertNotIn(s, out)
        self.assertIn("$ setup management snmp agent enable version v1v2 get SECRET-", out)


class SampleFileTests(Base):
    SECRETS = {
        "ix1.txt": ["HIR-IX2215", "netadmin01", "Ix#Admin2026", "Hir#IPsec2026", "hiroshima-branch", "tokyo-hq",
                    "HIR-IKE-POL", "HIR-VPN-MAP", "acme-hiroshima", "Hir0PPPoE!", "R4dius#Hir", "HirRO2026",
                    "HirTrap2026", "Naka-ku", "HIR-VPN-WATCH", "HIR-FLETS", "203.0.113.10", "198.51.100.50"],
        "fitel1.txt": ["KNZ-F70", "KNZ-TO-HQ", "KNZ-FLETS", "acme-kanazawa", "Knz0PPPoE!", "Knz#IPsec2026",
                       "kanazawa-branch", "KnzRO2026", "Kanazawa", "203.0.113.10"],
        "vr1.txt": ["MYJ-VR-U500X", "netadmin01", "Myj#Admin2026", "tanaka", "Tn#Radius2026", "MYJ-FLETS",
                    "acme-matsuyama", "Myj0PPPoE!", "myj-ddns", "Ddns#2026", "MYJ-TO-HQ", "matsuyama-branch",
                    "Myj#IPsec2026", "Myj#L2TP2026", "MyjRO2026", "MyjTrap2026", "Rip#Key2026", "203.0.113.10"],
    }
    UNCHANGED = {
        "ix1.txt": ["ip ufs-cache enable", "ip route default GigaEthernet0.1", "  encapsulation pppoe",
                    "  auto-connect", "  tunnel mode ipsec", "  ip napt enable", "snmp-agent ip enable",
                    "interface Tunnel0.0"],
        "fitel1.txt": ["vpn enable", "interface pppoe 1", " pppoe type host", " authentication prekey",
                       " negotiation-mode aggressive", "ipsec access-list 64 bypass ip any any", "interface lan 1"],
        "vr1.txt": ["$ edit start", "[edit]$ vpn l2tp enable", "[edit]$ edit end", "Welcome to BUFFALO CLI !"],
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

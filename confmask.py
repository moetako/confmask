#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
confmask.py - ネットワーク機器コンフィグの可逆マスキングツール

AI にコンフィグを渡す前に、ホスト名・IP アドレス・シリアル番号・ユーザ名・
ユーザ定義名称・パスワード等を置き換え（マスク）、AI の回答を元の値に戻す（復元）。

使い方:
  マスクする:  python confmask.py mask router1.cfg
               → router1.masked.cfg（AI に渡す）と mask_map.json（対応表）ができる
  元に戻す:    python confmask.py restore router1.ai.txt
               → router1.ai.restored.txt ができる（同じフォルダの mask_map.json を自動で使う）

詳しくは README.md を参照。
"""
from __future__ import annotations

import argparse
import bisect
import csv
import glob
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sys
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

__version__ = "1.0.0"
MAP_FORMAT = 1

# ---------------------------------------------------------------------------
# 種類（マスクする対象の分類）
# ---------------------------------------------------------------------------
CATEGORIES = {
    "HOST": "ホスト名（装置名称）",
    "DOMAIN": "ドメイン名",
    "FQDN": "FQDN（サーバ名など）",
    "EMAIL": "メールアドレス",
    "USER": "ユーザ名",
    "SERIAL": "シリアル番号・装置ID",
    "UUID": "UUID",
    "NAME": "ユーザ定義名称（ACL・route-map・VRF・オブジェクト等）",
    "DESC": "説明文（description/remark/banner/location 等）",
    "SECRET": "パスワード・鍵・SNMPコミュニティ",
    "CERT": "証明書・鍵データ",
    "ASN": "AS番号（パブリックASのみ）",
    "IPV4": "IPv4アドレス",
    "IPV6": "IPv6アドレス",
    "MAC": "MACアドレス",
}
# 見つけた位置だけを置き換える種類（ファイル全体では置き換えない）
SPAN_ONLY = {"DESC", "SECRET", "CERT", "ASN"}
SPAN_PRIORITY = {"CERT": 0, "SECRET": 1, "DESC": 2, "ASN": 3}

PLACEHOLDER_FMT = {
    "HOST": "HOST-{:04d}",
    "USER": "USER-{:04d}",
    "SERIAL": "SERIAL-{:04d}",
    "NAME": "NAME-{:04d}",
    "DESC": "DESC-{:04d}",
    "SECRET": "SECRET-{:04d}",
    "CERT": "CERT-{:04d}",
    "DOMAIN": "domain{:04d}.example",
    "FQDN": "host{:04d}.example",
    "EMAIL": "user{:04d}@example.invalid",
}
PLACEHOLDER_RX = re.compile(
    r"(?:HOST|USER|SERIAL|NAME|DESC|SECRET|CERT)-\d{4,}"
    r"|(?:domain|host)\d{4,}\.example|user\d{4,}@example\.invalid"
)

# 汎用すぎてマスクしない値（大文字小文字無視）
IGNORE_WORDS = set("""
any all default none in out input output inside outside dmz management mgmt mgmt0 global local
class-default match-any match-all permit deny extended standard seq sequence-number description
remark internal external enable disable enabled disabled yes no true false static dynamic auto
master inet inet6 inet.0 traffic interface vlan loopback tunnel null null0 host address network
service ip ipv4 ipv6 tcp udp icmp log root vdom always all_icmp all_tcp all_udp http https ssh
dns ping firewall_auth_portal_address sslvpn_tunnel_addr1 sslvpn_tunnel_ipv6_addr1 fabric_device
full-access tunnel-access web-access g-default g-wifi-default dfltgrppolicy defaultl2lgroup
defaultragroup defaultwebvpngroup global_policy inspection_default preset_dns_map type name
group list profile keyring object source destination prefix-list route-map access-list set
match policy peer version informs traps vrf tacacs+ radius ldap line unicast multicast
upgrade-cli mode select receive mgmt-vrf management-vrf default-vrf certificate-inspection
deep-inspection custom-deep-inspection no-inspection monitor-all wifi-default sniffer-profile
ro rw read write view iso encryption to from then accept reject next address-family
ipv4-unicast prefix gateway sequence internal-only super-user read-only unauthorized
localhost.localdomain trust untrust vpn strict application-default intrazone-default
interzone-default best-practice alert-only suite-b-gcm-128 suite-b-gcm-256 web-browsing ssl
panorama predefined virtual-wan-link sdwan
super_admin prof_admin
fortinet_factory fortinet_ca_ssl fortinet_ca_untrusted fortinet_ssl fortinet_ssl_rsa2048
fortinet_ssl_rsa4096 fortinet_ssl_ecdsa256 fortinet_ssl_ecdsa384 fortinet_ssl_ed25519 fortinet_wifi
fortinet_gui_server self-sign
ipsec ike ikev1 ikev2 ppp pppoe ipoe ngn l2tp gre lan wan ether wlan internet remote template main
aggressive esp ah bgp ospf rip eigrp vrrp dhcp nat napt acl qos syslog ntp snmp proxydns
firebox any-external any-trusted any-optional any-bovpn http https tmsh
""".split())  # 最後の2行: コマンドの単語と同じ名前（例: 富士通の remote 0 ap 0 name ipsec）

# よくある名前：検出位置だけマスクし、全文置換はしない
COMMON_WORDS = set("""
admin administrator root cisco user guest operator monitor support test manager readonly
netadmin super router switch ciscoasa fortigate huawei quidway h3c localhost firewall srx
juniper public private yamaha secoff securityofficer
""".split())

# コマンドの単語と同じユーザ名（例: 富士通の aaa user id server と ip dhcp service server）は、
# ファイル全体で置き換えるとコマンドが変わるので、検出位置だけ置き換える
USER_KEYWORD_WORDS = set("""
server client service backup system network default local remote enable disable static dynamic
""".split())

SECRET_VALUE_IGNORE = {"encryption", "key-string", "key", "address", "local", "remote",
                       "keychain", "key-chain", "level", "0", "5", "6", "7", "8", "9",
                       "encrypted", "cipher", "simple", "irreversible-cipher", "ENC"}

# 公開ドメインはマスクしない
WHITELIST_DOMAINS = """
cisco.com juniper.net fortinet.com fortinet.net fortiguard.com forticloud.com fortinet-ca2.com
huawei.com paloaltonetworks.com arista.com microsoft.com windowsupdate.com google.com
googleapis.com gstatic.com amazonaws.com apple.com ntp.org nict.jp ntp.jst.mfeed.ad.jp
""".split()

AW = "A-Za-z0-9_"  # 境界判定用（ASCIIの英数字とアンダースコア）

# このツールが生成するマスク値の形
MASKED_TOKEN_RX = (
    r"(?:HOST|USER|SERIAL|NAME|DESC|SECRET|CERT)-\d{4,}(?!\d)"
    r"|(?<![A-Za-z0-9])(?:domain|host)\d{4,}\.example(?![A-Za-z0-9-])"
    r"|(?<![A-Za-z0-9_.+-])user\d{4,}@example\.invalid"
    r"|(?<![0-9A-Fa-f-])00000000-0000-4000-8000-\d{12}(?![0-9A-Fa-f-])"
    r"|(?<!\d)42\d{8}(?!\d)"
    r"|(?<![\w.])640(?:8[6-9]|9\d)\.\d{1,5}(?![\w.])"   # AS番号（asdot 形式）
)

# ---------------------------------------------------------------------------
# 汎用パターン
# ---------------------------------------------------------------------------
_OCT = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
IPV4_CORE = rf"(?:{_OCT}\.){{3}}{_OCT}"
IPV4_RX = rf"(?<![{AW}.]){IPV4_CORE}(?![{AW}]|\.\d)"

# IPv4 の英字の形式（mask --ip-letters）: 置き換えたオクテットを英小文字 2 文字で書く（aa=0 … jv=255）
# 例: 10.1.1.24 → 10.dk.bf.24。英字が 1 つ以上ある 4 つ組だけを英字の形式とみなす
_L2 = r"(?:[a-i][a-z]|j[a-v])"
IPV4L_RX = (rf"(?<![{AW}.])(?=(?:\d{{1,3}}\.)*[a-j])(?:(?:{_OCT}|{_L2})\.){{3}}(?:{_OCT}|{_L2})"
            rf"(?![{AW}]|\.[{AW}])")


def oct_letters(v: int) -> str:
    return chr(97 + v // 26) + chr(97 + v % 26)


def letters_oct(s: str) -> int:
    return (ord(s[0]) - 97) * 26 + ord(s[1]) - 97


def ip_value(ver: int, s: str) -> int:
    """マスク値（数字の形式・英字の形式のどちらでも）を数値にする。"""
    if ver == 4 and re.search(r"[a-z]", s):
        return int.from_bytes(bytes(int(p) if p.isdigit() else letters_oct(p) for p in s.split(".")), "big")
    return int(ipaddress.ip_address(s))
IPV6_RX = rf"(?<![{AW}:.])(?=[0-9A-Fa-f:]*:[0-9A-Fa-f]*:)[0-9A-Fa-f:]{{2,39}}(?![{AW}:.])"
MAC_RX = (
    rf"(?<![{AW}:.-])(?:"
    r"[0-9A-Fa-f]{2}(?P<ms1>[:-])[0-9A-Fa-f]{2}(?:(?P=ms1)[0-9A-Fa-f]{2}){4}"
    r"|[0-9A-Fa-f]{4}(?P<ms2>[.-])[0-9A-Fa-f]{4}(?P=ms2)[0-9A-Fa-f]{4}"
    rf")(?![{AW}:.-])"
)
UUID_RX = (rf"(?<![{AW}-])[0-9A-Fa-f]{{8}}-[0-9A-Fa-f]{{4}}-[0-9A-Fa-f]{{4}}"
           rf"-[0-9A-Fa-f]{{4}}-[0-9A-Fa-f]{{12}}(?![{AW}-])")
_TLDS = ("com|net|org|local|lan|corp|internal|intra|intranet|home|biz|info|gov|edu|mil|cloud"
         "|xyz|app|dev|site|online|tech|shop|work|tokyo|osaka|nagoya|yokohama|kyoto|okinawa"
         "|[a-z]{2}")   # 最後は国別のドメイン（jp・uk・nl など 2 文字）
FQDN_RX = (rf"(?<![{AW}.@-])(?!(?<=/)(?<!//)[A-Za-z0-9_-]+\.(?:sh|py|js|pl|rb|gz|so|db|md|ps|ts|go|cf|rc)(?![{AW}.-]))(?:[A-Za-z0-9](?:[A-Za-z0-9-]{{0,61}}[A-Za-z0-9])?\.)+"
           rf"(?i:{_TLDS})(?![{AW}-]|\.[A-Za-z0-9])")
EMAIL_RX = (rf"(?<![{AW}.+-])[A-Za-z0-9_.+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{{2,}}"
            rf"(?![{AW}-])")

MAC_FULL = re.compile(MAC_RX)
V4_BLOCKS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16"]
V4_PASS = ["0.0.0.0/8", "127.0.0.0/8", "224.0.0.0/3"]
V6_BLOCKS = ["2000::/3", "fc00::/7"]  # これ以外の IPv6（リンクローカル等）はそのまま


# ---------------------------------------------------------------------------
# 検出ルール
# ---------------------------------------------------------------------------
def V(cat: str, sfx: str = "", secret: bool = False) -> str:
    """値のキャプチャ部品。"..." で囲まれた値にも対応する。"""
    n = cat + sfx
    if secret:
        unq = r'[^\s"]+?(?=;?(?:\s|$))'
        q = r'[^"]*'
    else:
        unq = "[^\\s\"';{}]+"
        q = r'[^"\r\n]*'
    return '(?:"(?P<' + n + '_q>' + q + ')"|(?P<' + n + '>' + unq + '))'


def W(cat: str, sfx: str = "") -> str:
    """富士通形式の値のキャプチャ部品。空白と " 以外の文字（; { } ' なども）を値に含める。"""
    n = cat + sfx
    return '(?:"(?P<' + n + '_q>[^"\r\n]*)"|(?P<' + n + '>[^\\s"]+))'


DESCV = r'(?:"(?P<DESC_q>[^"\r\n]*)"[ \t]*;?|(?P<DESC>[^\r\n]*?))[ \t]*\r?$'
SV = V("SECRET", secret=True)
FSV = W("SECRET")
ASNV = r"(?P<ASN>\d+(?:\.\d+)?)(?![\w.])"   # asplain（65001）と asdot（0.65001）

RULES: list[str] = []
# 英小文字と数字だけの名前を「見つけた位置だけ」置き換える規則（RULES の番号）。
# 富士通の remote 名や VLAN 名の server・backup などは、コマンドの単語と同じことがあるため
KW_LOCAL_RULES: set[int] = set()
KW_LIKE_RX = re.compile(r"[a-z][a-z0-9]*")


def _r(*parts: str) -> None:
    RULES.append("".join(parts))


def _rk(*parts: str) -> None:
    KW_LOCAL_RULES.add(len(RULES))
    _r(*parts)


# --- ホスト名 ---
_r(r"^[ \t]*(?:hostname|switchname|sysname)[ \t]+", V("HOST"))
_r(r"\bhost-name[ \t]+", V("HOST"))
_r(r"^[ \t]*set[ \t]+(?:deviceconfig[ \t]+system[ \t]+)?hostname[ \t]+", V("HOST"))
_r(r"<hostname>(?P<HOST>[^<\s]+)</hostname>")
_r(r"^<(?=[^<>\s]*[A-Z0-9])(?P<HOST>[A-Za-z][\w.-]*)>")               # Huawei プロンプト（XML のタグは除く）
_r(r"^(?P<USER>[A-Za-z_][\w.-]*)@(?P<HOST>[A-Za-z][\w.-]*)(?:\([\w-]+\))?[>#%]")  # Juniper / PAN-OS プロンプト
_r(r"^(?P<HOST>[A-Za-z][\w.-]{1,62})(?:\((?:config|vlan|cfg)[^)\r\n]*\))?[#>]")  # Cisco プロンプト
_r(r"^(?P<HOST>[A-Za-z][\w.-]{1,62})(?:[ \t]+\([\w-]+\))?[ \t]+[#$][ \t]")       # FortiGate
_r(r"\bDevice[ \t]+ID[ \t]*:[ \t]*(?!\d{5,}-)(?P<HOST>[^\s(]+)")       # CDP（ヤマハ SWX の装置IDは除く）
_r(r"\bSystem[ \t]+Name[ \t]*:[ \t]*(?P<HOST>\S+)")                   # LLDP

# --- ドメイン ---
_r(r"\bip[ \t]+domain[- ]name[ \t]+(?:vrf[ \t]+\S+[ \t]+)?", V("DOMAIN"))
_r(r"(?<![\w-])domain-name[ \t]+", V("DOMAIN"))
_r(r"\bdomain-search[ \t]+", V("DOMAIN"))
_r(r"\bdns[ \t]+domain[ \t]+", V("DOMAIN"))
_r(r"^[ \t]*set[ \t]+(?:deviceconfig[ \t]+system[ \t]+)?domain[ \t]+", V("DOMAIN"))
_r(r"<domain>(?P<DOMAIN>[^<\s]+)</domain>")
_r(r"^[ \t]*domain[ \t]+", V("DOMAIN"), r"[ \t]*;")                     # { } 階層形式（PAN-OS / Juniper）

# --- ユーザ名 ---
_r(r"^[ \t]*username[ \t]+", V("USER"))
_r(r"^[ \t]*local-user[ \t]+", V("USER"))
_r(r"\bsent-username[ \t]+", V("USER"))
_r(r"\blogin[ \t]+user[ \t]+", V("USER"))
_r(r"^[ \t]*user[ \t]+", V("USER"), r"[ \t]*\{")
_r(r"\bsnmp-server[ \t]+user[ \t]+", V("USER"))
_r(r"\bversion[ \t]+3[ \t]+(?:auth|noauth|priv)[ \t]+", V("USER"))
_r(r"\busm-user[ \t]+(?:v3[ \t]+)?", V("USER"))
_r(r"^[ \t]*set[ \t]+(?:username|login-name|user)[ \t]+", V("USER"))
_r(r'\buser=(?P<USER>[^\s:"]+)')
_r(r"^!.*?\bby[ \t]+(?P<USER>\S+)[ \t]*\r?$")                        # Last configuration change ... by X

# --- シリアル番号・装置ID ---
_r(r"\bProcessor[ \t]+board[ \t]+ID[ \t]+(?P<SERIAL>\S+)")
_r(r"\b[Ss]erial[ \t_-]?(?:[Nn]umber|[Nn]um|[Nn]o\.?)?[ \t]*[:=][ \t]*(?P<SERIAL>[^\s,]+)")
_r(r"\b(?:System|Chassis|Motherboard|Board|Mainboard)[ \t]+[Ss]erial[ \t]+[Nn](?:umber|um|o\.?)"
   r"[ \t]+(?P<SERIAL>[^\s:,]+)")
_r(r"\bSN[ \t]*:[ \t]*(?P<SERIAL>[^\s,]+)")
_r(r"\bESN\b[^:\r\n]*:[ \t]*(?P<SERIAL>\S+)")
_r(r"\blicense[ \t]+udi[ \t]+pid[ \t]+\S+[ \t]+sn[ \t]+(?P<SERIAL>\S+)")
_r(r"\bsnmp-server[ \t]+chassis-id[ \t]+(?P<SERIAL>\S+)")
_r(r"(?i:self-signed(?:-certificate)?)-(?P<SERIAL>\d{6,})")
_r(r"^[ \t]*set[ \t]+serial(?:-no|-number)?[ \t]+", V("SERIAL"))
_r(r"^Chassis[ \t]+(?:REV[ \t]+\S+[ \t]+)?(?P<SERIAL>[A-Z0-9]{8,})\b")
_r(r"<serial(?:-number)?>(?P<SERIAL>[^<\s]+)</serial")

# --- ユーザ定義名称 ---
_OG_TYPES = r"(?:network|service|protocol|icmp-type|user|security|v6-network|v6-service|ip[ \t]+address|ip[ \t]+port)"
_r(r"^[ \t]*ipv6[ \t]+access-list[ \t]+", V("NAME"))
_r(r"^[ \t]*ip[ \t]+access-list[ \t]+(?:(?:standard|extended|resequence|role-based|logging[ \t]+\S+)[ \t]+)?", V("NAME"))
_r(r"^[ \t]*mac[ \t]+access-list[ \t]+(?:extended[ \t]+)?", V("NAME"))
_r(r"^[ \t]*access-list[ \t]+", V("NAME"), r"[ \t]+(?:extended|standard|remark|webtype|ethertype|line)\b")
_r(r"\baccess-group[ \t]+", V("NAME"))
_r(r"\baccess-class[ \t]+", V("NAME"))
_r(r"\btraffic-filter[ \t]+", V("NAME"))
_r(r"\bdistribute-list[ \t]+(?:(?:prefix|route-map|gateway)[ \t]+)?", V("NAME"))
_r(r"\bprefix-list[ \t]+", V("NAME"))
_r(r"\bip-prefix[ \t]+", V("NAME"))
_r(r"\broute-map[ \t]+", V("NAME"))
_r(r"\broute-policy[ \t]+", V("NAME"))
_r(r"\bpolicy-statement[ \t]+", V("NAME"))
_r(r"^[ \t]*class-map[ \t]+(?:type[ \t]+\S+[ \t]+)?(?:(?:match-any|match-all)[ \t]+)?", V("NAME"))
_r(r"^[ \t]*policy-map[ \t]+(?:type[ \t]+\S+[ \t]+(?:\S+[ \t]+)?)?", V("NAME"))
_r(r"^[ \t]*class[ \t]+(?:type[ \t]+\S+[ \t]+)?", V("NAME"))
_r(r"\bservice-policy[ \t]+(?:type[ \t]+\S+[ \t]+)?(?:(?:input|output)[ \t]+)?", V("NAME"))
_r(r"^[ \t]*object-group[ \t]+(?:", _OG_TYPES, r"[ \t]+)?", V("NAME"))
_r(r"^[ \t]*object[ \t]+(?:network|service)[ \t]+", V("NAME"))
_r(r"\b(?:object-group|object)[ \t]+(?!", _OG_TYPES, r"\b)", V("NAME"))
_r(r"\bgroup-object[ \t]+", V("NAME"))
_r(r"\bvrf[ \t]+(?:(?:definition|forwarding|member|context|instance|name)[ \t]+)?"
   r"(?!(?:definition|forwarding|member|context|instance|upgrade-cli|select|receive|mode|all)\b)", V("NAME"))
_r(r"\bvpn-instance[ \t]+", V("NAME"))
_r(r"\brouting-instances?[ \t]+", V("NAME"))
_r(r"^[ \t]*crypto[ \t]+map[ \t]+", V("NAME"))
_r(r"^[ \t]*crypto[ \t]+(?:isakmp|ikev2)[ \t]+(?:profile|keyring|proposal|policy)[ \t]+", V("NAME"))
_r(r"^[ \t]*crypto[ \t]+ipsec[ \t]+(?:profile|transform-set)[ \t]+", V("NAME"))
_r(r"^[ \t]*crypto[ \t]+keyring[ \t]+", V("NAME"))
_r(r"\btrust-?point[ \t]+", V("NAME"))
_r(r"\bcertificate[ \t]+chain[ \t]+", V("NAME"))
_r(r"\b(?:set|match)[ \t]+(?:transform-set|isakmp-profile|ikev2-profile|ikev2-proposal)[ \t]+", V("NAME"))
_r(r"\bipsec[ \t]+profile[ \t]+", V("NAME"))
_r(r"^[ \t]*tunnel-group[ \t]+", V("NAME"))
_r(r"^[ \t]*group-policy[ \t]+", V("NAME"))
_r(r"\bdefault-group-policy[ \t]+", V("NAME"))
_r(r"\bzone[ \t]+security[ \t]+", V("NAME"))
_r(r"\bzone-member[ \t]+security[ \t]+", V("NAME"))
_r(r"\bzone-pair[ \t]+security[ \t]+", V("NAME"), r"(?:[ \t]+source[ \t]+", V("NAME", "2"),
   r"[ \t]+destination[ \t]+", V("NAME", "3"), r")?")
_r(r"\b(?:security-zone|from-zone|to-zone)[ \t]+", V("NAME"))
_r(r"^[ \t]*key[ \t]+chain[ \t]+", V("NAME"))
_r(r"\bkey-chain[ \t]+(?:eigrp[ \t]+\d+[ \t]+)?", V("NAME"))
_r(r"\bcommunity-list[ \t]+(?:(?:standard|expanded)[ \t]+)?", V("NAME"))
_r(r"\bcommunity[ \t]+", V("NAME"), r"[ \t]+members\b")
_r(r"^[ \t]*aaa[ \t]+group[ \t]+server[ \t]+\S+[ \t]+", V("NAME"))
_r(r"^[ \t]*aaa[ \t]+\S+.*?\bgroup[ \t]+(?!(?:tacacs\+|radius|ldap)(?:\s|$))(?!\"?[Ll]evel-\d+\"?(?:\s|$))", V("NAME"))
_r(r"^[ \t]*(?:tacacs|radius)[ \t]+server[ \t]+", V("NAME"))
_r(r"\bserver[ \t]+name[ \t]+", V("NAME"))
_r(r"^[ \t]*ip[ \t]+dhcp[ \t]+pool[ \t]+", V("NAME"))
_r(r"^[ \t]*nameif[ \t]+", V("NAME"))
_r(r"^[ \t]*name[ \t]+(?!\"?(?:VLAN\d{4}|DEFAULT_VLAN)\"?[ \t]*;?[ \t]*\r?$)", V("NAME"), r"[ \t]*;?[ \t]*\r?$")  # 初期値の VLAN 名は除く
_r(r"^[ \t]*name[ \t]+", IPV4_CORE, r"[ \t]+", V("NAME"))
_r(r"\bneighbor[ \t]+(?!pre-shared-key[ \t])(?P<NAME>[A-Za-z][^\s]*)[ \t]+\S")
_r(r"\bpeer-group[ \t]+", V("NAME"))
_r(r"\bpeer[ \t]+(?P<NAME>[A-Za-z][\w.-]*)[ \t]+(?:as-number|enable|group|connect-interface)\b")
_r(r"\bpeer[ \t]+\S+[ \t]+group[ \t]+", V("NAME"))
_r(r"^[ \t]*group[ \t]+", V("NAME"), r"[ \t]+(?:internal|external)\b")
_r(r"\bgroup[ \t]+", V("NAME"), r"[ \t]*\{")
_r(r"\bbgp[ \t]+group[ \t]+", V("NAME"))
_r(r"\b(?:nat|local)[ \t]+pool[ \t]+", V("NAME"))
_r(r"\bsource[ \t]+(?:list|route-map)[ \t]+", V("NAME"), r"(?:[ \t]+pool[ \t]+", V("NAME", "2"), r")?")
_r(r"^[ \t]*parameter-map[ \t]+type[ \t]+\S+[ \t]+", V("NAME"))
_r(r"^[ \t]*event[ \t]+manager[ \t]+applet[ \t]+", V("NAME"))
_r(r"\bmatch[ \t]+(?:ip[ \t]+)?address[ \t]+(?:prefix-list[ \t]+)?", V("NAME"))
_r(r"\bmatch[ \t]+(?:access-group[ \t]+name|class-map|community)[ \t]+", V("NAME"))
_r(r"\bfirewall[ \t]+(?:family[ \t]+\S+[ \t]+)?filter[ \t]+", V("NAME"))
_r(r"\bfilter[ \t]+(?:input|output|input-list|output-list)[ \t]+", V("NAME"))
_r(r"^[ \t]*filter[ \t]+", V("NAME"), r"[ \t]*\{")
_r(r"\bterm[ \t]+", V("NAME"))
_r(r"\binterface-range[ \t]+", V("NAME"))
_r(r"\bapply-groups[ \t]+", V("NAME"))
_r(r"^[ \t]*traffic[ \t]+(?:classifier|behavior|policy)[ \t]+", V("NAME"))
_r(r"\bclassifier[ \t]+", V("NAME"), r"[ \t]+behavior[ \t]+", V("NAME", "2"))
_r(r"^[ \t]*acl[ \t]+name[ \t]+", V("NAME"))
_r(r"^[ \t]*ip[ \t]+inspect[ \t]+name[ \t]+", V("NAME"))
_r(r"^[ \t]*context[ \t]+", V("NAME"))
_r(r"^[ \t]*snmp-server[ \t]+(?:group|view)[ \t]+", V("NAME"))
_r(r"^[ \t]*(?:ip|ipv6)[ \t]+route[ \t]+[^\r\n]*?[ \t]name[ \t]+", V("NAME"))           # スタティックルートの名前
_r(r"\bclient[ \t]+configuration[ \t]+group[ \t]+", V("NAME"))                          # Cisco Easy VPN
_r(r"^[ \t]+pool[ \t]+(?!/)", V("NAME"))
_r(r"\baddress-pool[ \t]+", V("NAME"))
_r(r"^[ \t]*wlan[ \t]+", V("NAME"), r"[ \t]+\d+[ \t]+", V("NAME", "2"))                 # Cisco WLC: wlan <名前> <ID> <SSID>
_r(r"^[ \t]*set[ \t]+(?:ssid|localid|peerid|admin-server-cert|server-cert|local-cert|certificate)[ \t]+",
   V("NAME"))                                                                            # FortiGate
# Juniper: 「policy 名前 {」などの階層形式と set 形式
_r(r"^[ \t]*(?:policy|gateway|proposal|vpn|address|address-set|application|application-set)[ \t]+",
   V("NAME"), r"[ \t]*\{")
_r(r"^[ \t]*address[ \t]+", V("NAME"), r"[ \t]+[0-9A-Fa-f.:]+/\d+[ \t]*;")
_r(r"\baddress-book[ \t]+(?:\S+[ \t]+)?(?:address|address-set)[ \t]+", V("NAME"))
_r(r"\bset[ \t]+security[ \t]+(?:ike|ipsec)[ \t]+(?:policy|proposal|gateway|vpn)[ \t]+", V("NAME"))
_r(r"\b(?:to-zone[ \t]+\S+|policies[ \t]+global)[ \t]+policy[ \t]+", V("NAME"))
_r(r"\bset[ \t]+applications[ \t]+(?:application|application-set)[ \t]+", V("NAME"))

# --- 秘密情報（検出位置のみ置換） ---
_SKW = (r"(?:secret|password|passwd|encrypted-password|auth-password|priv-password|key-string"
        r"|pre-shared-key|authentication-key|auth-key|psksecret|ppk-secret|passphrase"
        r"|shared-secret|shared-key|private-key|wpa-psk|md5-key|plain-text-password|simple-password)")
_SPRE = (r"(?:(?:\d{1,2}|ENC|cipher|simple|irreversible-cipher|ascii|hex|ascii-text|hexadecimal|encrypted|text"
         r"|level[ \t]+\d+|sha|sha1|sha256|sha512|md5|local|remote|clear|hidden|plain|plaintext|ciphertext|hash)[ \t]+)*")
# パスワードの前に付く書式の語（simple / cipher / hash / 7 など）
_SPRE_WORD = r"(?:simple|cipher|irreversible-cipher|hash|plain|plaintext|ciphertext|encrypted|\d{1,2})"
# 富士通の password admin set / password format / password aaa / password authtype は
# 直後の語がパスワードではないので除外する（値は富士通の規則で検出）
# ProCurve の password manager user-name ... は manager がパスワードではない（値は ProCurve の規則で検出）
# NEC IX の authentication password <ID> <パスワード> は 1 つ目が ID（値は NEC の規則で検出）
_r(r"(?<!setup[ \t])(?<!authuser[ \t])(?<!prompt-)\b", _SKW,
   r"[ \t]+(?!(?:(?:admin|user)[ \t]+set|format|aaa|authtype)(?:[ \t]|$))"
   r"(?!(?:manager|operator)[ \t]+(?:user-name|sha1|sha256|plaintext)\b)"
   r"(?!(?<=\bauthentication[ \t]password[ \t])(?!", _SPRE_WORD, r"[ \t])\S+[ \t]+\S+[ \t]*\r?$)", _SPRE, SV)
_r(r"\bpre-shared-key[ \t]+address[ \t]+\S+(?:[ \t]+\S+)?[ \t]+key[ \t]+(?:\d[ \t]+)?", SV)
_r(r"^[ \t]*(?:tacacs-server|radius-server)\b[^\r\n]*?\bkey[ \t]+(?:(?:\d|ciphertext|plaintext|encrypted)[ \t]+)?", SV)
_r(r"^[ \t]*server-private[ \t]+[^\r\n]*?\bkey[ \t]+(?:\d[ \t]+)?", SV)
_r(r"^[ \t]*key[ \t]+\d[ \t]+", SV)
# radius server / tacacs server / Easy VPN グループの下の「 key 値」（key chain の「 key 1」は除く）
_r(r"^[ \t]+key[ \t]+(?!\d+[ \t]*\r?$)(?!/)(?!\S+[ \t]+passphrase\b)"
   r"(?:(?:authentication|accounting|authorization)[ \t]+)?", _SPRE, SV)
_r(r"\bpac[ \t]+key[ \t]+(?:\d[ \t]+)?", SV)
_r(r"\bstandby[ \t]+(?:\d+[ \t]+)?authentication[ \t]+(?!(?:md5|text)\b)", SV)            # HSRP の平文の鍵
_r(r"\bset-key[ \t]+(?:ascii|hex)[ \t]+\d[ \t]+", SV)                                       # Cisco WLC の PSK
_r(r"\bcrypto[ \t]+isakmp[ \t]+key[ \t]+(?:\d[ \t]+)?", SV)
_r(r"\bmessage-digest-key[ \t]+\d+[ \t]+md5[ \t]+(?:\d[ \t]+)?", SV)
_r(r"\bauthentication[ \t]+text[ \t]+", SV)
_r(r"\b(?:auth|priv)[ \t]+(?:md5|sha\S*|aes\S*|des\S*|3des)(?:[ \t]+\d+)?[ \t]+(?:encrypted[ \t]+)?"
   r"(?!(?:auth|priv)-pass\b)", SV)
_r(r"\bauthentication-mode[ \t]+\S+[ \t]+(?:(?:cipher|plain|simple)[ \t]+)?", SV)
_r(r"\bsnmp-server[ \t]+community[ \t]+(?:(?:ro|rw|read|write|read-write|read-only)[ \t]+(?!(?i:ro|rw)(?:[ \t]|\r?$)))?", SV)
_r(r"\bsnmp-agent[ \t]+community[ \t]+(?:(?:read|write)[ \t]+)?(?:cipher[ \t]+)?", SV)
_r(r"\bsnmp(?:v1|v2c)?[ \t]+(?:trap[ \t]+)?community[ \t]+(?:(?:read-only|read-write)[ \t]+)?", SV)
_r(r"^[ \t]*community[ \t]+", V("SECRET"), r"[ \t]*\{")
_r(r"\bsnmp-server[ \t]+host[ \t]+\S+[ \t]+(?:vrf[ \t]+\S+[ \t]+)?(?:(?:informs?|traps?)[ \t]+)?"
   r"(?:version[ \t]+(?:1|2c|v1|v2c)[ \t]+)?(?!(?:version|informs?|traps?|vrf|community|poll|udp-port|trap-level)\b"
   rf"|{IPV4_CORE}(?![\w.]))", SV)
# snmp-server host <宛先> ... community <コミュニティ>（ASA・AOS-CX・ProCurve など）
_r(r"\bsnmp-server[ \t]+host\b[^\r\n]*?[ \t]community[ \t]+(?:\d[ \t]+)?", SV)
# ASA: snmp-server host <インタフェース名> <IP> version 3 <ユーザ名>
_r(r"\bsnmp-server[ \t]+host\b[^\r\n]*?[ \t]version[ \t]+3[ \t]+(?!(?:auth|noauth|priv)\b)", V("USER"))
_r(r"\bsnmp[ \t]+traps[ \t]+receiver\b[^\r\n]*?[ \t]community[ \t]+", SV)          # Check Point
_r(r"\btraps-community[ \t]+", SV)                                                        # F5
_r(r"^[ \t]+community[ \t]+(?!\{)(?!(?:\d+:\d+(?::\d+)?|no-export|no-advertise|no-export-subconfed|local-as|internet|none|additive)[ \t]*;?[ \t]*\r?$)", SV, r"[ \t]*;?[ \t]*\r?$")   # BGP のコミュニティ値は除く                          # F5 の traps の中など
# ASA: snmp-server host <インタフェース名> <IP> [poll|trap] community <コミュニティ>
_r(r"\bsnmp-server[ \t]+host[ \t]+\S+[ \t]+\S+[ \t]+(?:(?:poll|trap)[ \t]+)?community[ \t]+(?:\d[ \t]+)?", SV)
_r(r"^[ \t]*set[ \t]+(?:psksecret|passwd|password|secret|key|ppk-secret|auth-pwd|authpasswd"
   r"|privpasswd|server-key)[ \t]+(?:ENC[ \t]+)?", SV)
_r(r'\bENC[ \t]+(?P<SECRET>[^\s"]+?)(?=;?(?:\s|$))')
_r(r'(?P<SECRET>\$[0-9a-z]{1,2}\$[^\s";<]+)')                      # $1$ $6$ $9$ 等のハッシュ
_r(r"(?P<SECRET>%[\^$@]%[#$@]\S*?%[\^$@]%[#$@])")                    # Huawei 暗号化文字列
_r(r"(?P<CERT>-----BEGIN [A-Z0-9 ]+-----[\s\S]*?-----END [A-Z0-9 ]+-----)")
_r(r"^[ \t]*certificate[ \t]+(?:self-signed[ \t]+|ca[ \t]+)?\S+[ \t]*\r?\n"
   r"(?P<CERT>(?:[ \t]+[0-9A-Fa-f]{2,8}(?:[ \t]+[0-9A-Fa-f]{2,8})*[ \t]*\r?\n)*"
   r"[ \t]+[0-9A-Fa-f]{2,8}(?:[ \t]+[0-9A-Fa-f]{2,8})*[ \t]*)(?=\r?\n)")

# --- 説明文（検出位置のみ置換） ---
# ヤマハの description lan1 / pp / tunnel / 番号 の後ろの文字列（インタフェースの語は残す）
YIF = r"(?:pp|tunnel|(?:lan|wan|bridge|loopback|bri|pri|usb|vlan|wwan)\d+(?:/\d+)?|\d+)"
YIF_ANY = r"(?:pp|tunnel)"
_r(r"^[ \t]*(?:set[ \t]+(?:description|descr|comments?)|descr|comments?)[ \t]+", DESCV)
_r(r"^[ \t]+description[ \t]+(?!", YIF_ANY, r"[ \t]+\S)", DESCV)
_r(r"^description[ \t]+(?!", YIF, r"[ \t]+\S)", DESCV)
_r(r"\bremark[ \t]+", DESCV)
_r(r"\b(?:neighbor|peer)[ \t]+\S+[ \t]+description[ \t]+", DESCV)                       # BGP の相手の説明
_r(r"^[ \t]*set[ \t]+dn[ \t]+", DESCV)                                                    # FortiGate の LDAP DN
_r(r"^[ \t]*(?:snmp-server|snmp-agent(?:[ \t]+sys-info)?)[ \t]+(?:system-)?(?:location|contact)[ \t]+"
   r"(?!\"[^\"\r\n]*\"[ \t]+location[ \t])", DESCV)
_r(r'^[ \t]*snmp-server[ \t]+contact[ \t]+"(?P<DESC_q>[^"\r\n]*)"[ \t]+location[ \t]+"(?P<DESC2_q>[^"\r\n]*)"[ \t]*\r?$')
_r(r"^[ \t]*(?:set[ \t]+)?(?:location|contact|contact-info|login-banner)[ \t]+", DESCV)
_r(r"^[ \t]*set[ \t]+alias[ \t]+", DESCV)
_r(r"^[ \t]*banner[ \t]+\S+[ \t]+(?P<bd>\^C|[^\w\s])(?:\r?\n)?(?P<DESC>[\s\S]*?)(?:\r?\n)?(?P=bd)")
_r(r"^[ \t]*banner[ \t]+(?:motd|login|exec|asdm)[ \t]+(?P<DESC>[A-Za-z0-9][^\r\n]*?)[ \t]*\r?$")
_r(r'\b(?:announcement|message)[ \t]+"(?P<DESC_q>[^"]*)"')
_r(r'^[ \t]*header[ \t]+\S+[ \t]+(?:information[ \t]+)?"(?P<DESC_q>[^"]*)"')

# --- AS番号（検出位置のみ置換） ---
_r(r"^[ \t]*router[ \t]+bgp[ \t]+", ASNV)
_r(r"^[ \t]*bgp[ \t]+", ASNV)
_r(r"\b(?:remote-as|local-as|peer-as|as-number|autonomous-system)[ \t]+", ASNV)
_r(r"^[ \t]*set[ \t]+(?:as|remote-as|local-as)[ \t]+", ASNV)
_r(r"\bconfederation[ \t]+(?:identifier|peers)[ \t]+", ASNV)

# --- Palo Alto（PAN-OS）: set 形式・show system info ---
_PAN_SET = (r"^[ \t]*set[ \t]+(?:(?:vsys[ \t]+\S+|shared|device-group[ \t]+\S+"
            r"|template[ \t]+\S+[ \t]+config)[ \t]+)?")
_r(_PAN_SET, r"(?:address|address-group|service|service-group|zone|tag|application|application-group"
   r"|application-filter|schedule|external-list|profile-group|region)[ \t]+", V("NAME"))
_r(r"\bmgt-config[ \t]+users[ \t]+", V("USER"))
_r(r"\blocal-user-database[ \t]+user[ \t]+", V("USER"))
_r(r"\brulebase[ \t]+\S+[ \t]+rules[ \t]+", V("NAME"))
_r(r"\bike[ \t]+gateway[ \t]+", V("NAME"))
_r(r"\bike-gateway[ \t]+", V("NAME"))
_r(r"\btunnel[ \t]+ipsec[ \t]+", V("NAME"))
_r(r"\bvirtual-router[ \t]+", V("NAME"))
_r(r"\bstatic-route[ \t]+", V("NAME"))
_r(r"\bpeer-group[ \t]+\S+[ \t]+peer[ \t]+", V("NAME"))
_r(r"\b(?:ike|ipsec|global-protect)-crypto-profiles[ \t]+", V("NAME"))
_r(r"\bserver-profile[ \t]+\S+[ \t]+", V("NAME"))
_r(r"\bserver-profile[ \t]+\S+[ \t]+\S+[ \t]+server[ \t]+", V("NAME"))
_r(r"\bauthentication-profile[ \t]+", V("NAME"))
_r(r"\bshared[ \t]+certificate[ \t]+", V("NAME"))
_r(r"\bglobal-protect-(?:portal|gateway)[ \t]+", V("NAME"))
_r(r"\binterface-management-profile[ \t]+", V("NAME"))
_r(r"\bprofiles[ \t]+(?:virus|spyware|vulnerability|url-filtering|file-blocking|wildfire-analysis"
   r"|data-filtering|dos-protection)[ \t]+", V("NAME"))
_r(r"^[ \t]*(?i:hostname|devicename)[ \t]*:[ \t]*(?P<HOST>\S+)")        # show system info
_r(r"\bphash[ \t]+", SV)
_r(r"\bpre-shared-key[ \t]+key[ \t]+", SV)
_r(r"\b(?:snmp-community-string|authentication-password|privacy-password|bind-password)[ \t]+", SV)
_r(r"(?P<SECRET>-AQ==[A-Za-z0-9+/=]+)")                               # PAN-OS の暗号化文字列
_r(r"^[ \t]*set[ \t]+[^\r\n]*?\b(?:description|comments?|login-banner|location|contact)[ \t]+", DESCV)
_r(r"^[ \t]*set[ \t]+[^\r\n]*\bserver-profile[ \t]+ldap[ \t]+\S+[ \t]+(?:base|bind-dn)[ \t]+", DESCV)

# --- Palo Alto（PAN-OS）: XML の要素の中身 ---
_r(r"<(?P<xs>phash|password|key|secret|snmp-community-string|authentication-password"
   r"|privacy-password|auth-password|priv-password|bind-password|passphrase|shared-secret"
   r"|api-key|psk)>(?P<SECRET>[^<]+)</(?P=xs)>")
_r(r"<(?P<xd>description|comment|login-banner|location|contact|bind-dn|base)>"
   r"(?P<DESC>[^<]+)</(?P=xd)>")
_r(r"<username>(?P<USER>[^<\s]+)</username>")
_r(r"<(?:local-as|peer-as)>(?P<ASN>\d+)</")

# --- 富士通（エフサステクノロジーズ）Si-R / SR-S / SR-X / SR-M ---
# 行頭、または「#」のプロンプトの直後（例: "# remote 0 name X"）
_FJ = r"(?:^|(?<=#))[ \t]*"
_r(_FJ, r"(?:snmp[ \t]+agent[ \t]+)?sysname[ \t]+", W("HOST"))
_rk(_FJ, r"host[ \t]+\d+[ \t]+name[ \t]+", W("HOST"))
_rk(_FJ, r"(?:remote|template)(?:[ \t]+\d+)?(?:[ \t]+ap(?:[ \t]+\d+)?)?[ \t]+name[ \t]+", W("NAME"))
_rk(_FJ, r"vlan[ \t]+\d+[ \t]+name[ \t]+", W("NAME"))
_rk(_FJ, r"wlan[ \t]+\d+[ \t]+ssid[ \t]+", W("NAME"))
_rk(r"\bike[ \t]+name[ \t]+(?:local|remote)[ \t]+", W("NAME"))
_r(_FJ, r"aaa(?:[ \t]+\d+)?[ \t]+user(?:[ \t]+\d+)?[ \t]+id[ \t]+", W("USER"))
_r(_FJ, r"snmp[ \t]+user[ \t]+\d+[ \t]+name[ \t]+", W("USER"))
_r(r"\b(?:ppp|eap)[ \t]+auth[ \t]+(?:send|receive(?:[ \t]+add)?)[ \t]+", W("USER"), r"[ \t]+", FSV)
_r(_FJ, r"password[ \t]+(?:admin|user)[ \t]+set[ \t]+", FSV)
_r(r"\bike[ \t]+shared[ \t]+key[ \t]+(?:(?:text|hex)[ \t]+)?", FSV)
_r(r"\bwpa[ \t]+psk[ \t]+(?:(?:text|hex)[ \t]+)?", FSV)
_r(_FJ, r"snmp[ \t]+manager[ \t]+\d+[ \t]+\S+[ \t]+", FSV)
_r(_FJ, r"snmp[ \t]+user[ \t]+\d+[ \t]+(?:auth|priv)[ \t]+"
   r"(?:(?:md5|sha\S*|hmac-\S+|des\S*|3des\S*|aes\S*|cbc-\S+|cfb-\S+)[ \t]+)?", FSV)
_r(_FJ, r"(?:ether|wan|wlan|vlan|lan|remote|template|acl|linkaggregation)(?:[ \t]+[\w,./-]+){1,3}?"
   r"[ \t]+description[ \t]+", DESCV)
_r(_FJ, r"snmp[ \t]+agent[ \t]+(?:contact|location)[ \t]+", DESCV)
_r(_FJ, r"bgp[ \t]+(?:neighbor[ \t]+\d+[ \t]+)?as[ \t]+", ASNV)
# proxydns domain 0 any *.example.co.jp ... のワイルドカード部分を除いたドメイン
_r(_FJ, r"proxydns[ \t]+domain[ \t]+\d+[ \t]+\S+[ \t]+\*\.(?P<DOMAIN>[A-Za-z0-9][\w-]*(?:\.[\w-]+)+)(?=[ \t]|\r?$)")

# --- ヤマハ RTX / NVR / FWX / vRX（ルーター・ファイアウォール）、SWX（スイッチ） ---
_r(r"^[ \t]*console[ \t]+prompt[ \t]+", W("HOST"))
_r(r"^[ \t]*snmp[ \t]+sysname[ \t]+", W("HOST"))
_r(r"^[ \t]*snmp[ \t]+sys(?:location|contact)[ \t]+", DESCV)
_r(r"^description[ \t]+", YIF, r"[ \t]+", DESCV)
_r(r"^[ \t]+description[ \t]+", YIF_ANY, r"[ \t]+", DESCV)
_r(r"^[ \t]*(?:pp|provider[ \t]+\S+)[ \t]+name[ \t]+", DESCV)                      # FWX の GUI 用の名前
# ip host / dns static の名前（ドットを含む FQDN は FQDN の規則で置き換える）
_rk(r"^[ \t]*(?:ip[ \t]+host|dns[ \t]+static[ \t]+(?:a|aaaa|mx|ns|cname|ptr))[ \t]+"
    r"(?P<HOST>[A-Za-z0-9][\w-]*)(?=[ \t])")
_rk(r"\bipsec[ \t]+ike[ \t]+(?:local|remote)[ \t]+name[ \t]+\d+[ \t]+", W("NAME"))
_rk(r"\btunnel[ \t]+multipoint[ \t]+local[ \t]+name[ \t]+", W("NAME"))
_rk(r"\b(?:group[ \t]+\d+|vid=\d+)[ \t]+name=", W("NAME"))                        # FWX のポリシーのグループ・VLAN
_rk(r"\bdhcp[ \t]+scope[ \t]+bind[ \t]+\d+[ \t]+\S+[ \t]+text[ \t]+", W("NAME"))
# DHCP の予約（クライアントID: 01 00 a0 de 12 34 56）
_r(r"\bdhcp[ \t]+scope[ \t]+bind[ \t]+\d+[ \t]+\S+[ \t]+"
   r"(?P<SERIAL>[0-9A-Fa-f]{2}(?:[ \t]+[0-9A-Fa-f]{2}){2,})[ \t]*\r?$")
_r(r"\bDevice[ \t]+ID[ \t]*:[ \t]*(?P<SERIAL>\d{5,}-[\d-]+)")                       # SWX の show environment
_r(r"^[ \t]*login[ \t]+user[ \t]+", W("USER"), r"(?:[ \t]+(?:encrypted[ \t]+)?", FSV, r")?")
_r(r"^[ \t]*user[ \t]+attribute[ \t]+(?![^\s]*=|\*)", W("USER"))
_r(r"\b(?:pp|wwan)[ \t]+auth[ \t]+(?:myname|username)[ \t]+", W("USER"), r"(?:[ \t]+", FSV, r")?")
_r(r"\bsmtp-auth[ \t]+", W("USER"), r"[ \t]+", FSV)
_r(r"^[ \t]*mail[ \t]+server[ \t]+pop[ \t]+\d+[ \t]+\S+[ \t]+(?:port=\d+[ \t]+)?(?:pop3|apop)[ \t]+",
   W("USER"), r"[ \t]+", FSV)
_r(r"^[ \t]*snmpv3[ \t]+usm[ \t]+user[ \t]+\d+[ \t]+", W("USER"),
   r"(?:[ \t]+group[ \t]+\d+)?(?:[ \t]+(?:md5|sha\d*)[ \t]+", FSV,
   r"(?:[ \t]+(?:des-cbc|aes128-cfb)[ \t]+", W("SECRET", "2"), r")?)?")
_r(r"\bl2tp[ \t]+tunnel[ \t]+auth[ \t]+on[ \t]+", FSV)
_r(r"\bipsec[ \t]+ike[ \t]+(?:xauth|eap)[ \t]+myname[ \t]+\d+[ \t]+", W("USER"), r"[ \t]+", FSV)
_r(r"\brip[ \t]+auth[ \t]+key[ \t]+text[ \t]+", FSV)
_r(r"\brip[ \t]+auth[ \t]+key[ \t]+(?P<SECRET>[0-9A-Fa-f]{2}(?:[ \t]+[0-9A-Fa-f]{2})*)[ \t]*\r?$")
_r(r"^[ \t]*bgp[ \t]+neighbor[ \t]+\d+[ \t]+", ASNV)

# --- NEC UNIVERGE IX（ルーター） ---
_r(r"^[ \t]*authentication[ \t]+myname[ \t]+", W("USER"))
_r(r"^[ \t]*authentication[ \t]+password[ \t]+(?!", _SPRE_WORD, r"[ \t])", W("USER"), r"[ \t]+", FSV, r"[ \t]*\r?$")
_r(r"\bike[ \t]+policy[ \t]+\S+[ \t]+peer[ \t]+\S+[ \t]+key[ \t]+", FSV)
_rk(r"\bike[ \t]+(?:local|remote)-id[ \t]+\S+[ \t]+(?:keyid|key-id|fqdn|user-fqdn)[ \t]+", W("NAME"))
_rk(r"^[ \t]*(?:ppp[ \t]+(?:profile|binding)|ike[ \t]+(?:proposal|policy|keepalive|local-id|remote-id)"
    r"|ike[ \t]+nat-traversal[ \t]+policy|ipsec[ \t]+(?:autokey-proposal|autokey-map|dynamic-map|local-id|remote-id)"
    r"|ipsec[ \t]+policy[ \t]+tunnel|watch-group|network-monitor|ip[ \t]+dhcp[ \t]+(?:profile|binding))[ \t]+"
    r"(?!(?:\d+|interval|timeout|address|add|delete|modify)(?:[ \t]|\r?$))", W("NAME"))     # Huawei / H3C の ike proposal 10 などは除く
_rk(r"^[ \t]*ike[ \t]+policy[ \t]+\S+[ \t]+peer[ \t]+\S+[ \t]+key[ \t]+\S+[ \t]+(?:mode[ \t]+\S+[ \t]+)?", W("NAME"))
_rk(r"^[ \t]*ipsec[ \t]+(?:autokey-map|dynamic-map)[ \t]+\S+[ \t]+\S+[ \t]+(?:peer[ \t]+\S+[ \t]+)?", W("NAME"))
_r(r"^[ \t]*(?:radius|tacacs)[ \t]+host\b[^\r\n]*?\bkey[ \t]+(?:\d[ \t]+)?", FSV)
_r(r"\bsnmp-agent[ \t]+(?:ip|ipv6)[ \t]+community[ \t]+", FSV)
_r(r"\bsnmp-agent[ \t]+(?:ip|ipv6)[ \t]+host[ \t]+\S+[ \t]+", FSV)

# --- 古河電工 FITELnet（F70 / F71 / F200 / F220 / F221 / F2200 など） ---
_rk(r"^[ \t]*pppoe[ \t]+(?:server|profile)[ \t]+", W("NAME"))
_rk(r"\btunnel[ \t]+mode[ \t]+pppoe[ \t]+profile[ \t]+", W("NAME"))
_r(r"^[ \t]*pppoe[ \t]+account[ \t]+", W("USER"), r"[ \t]+", FSV)
_r(r"^[ \t]+account[ \t]+", W("USER"), r"[ \t]+", FSV, r"[ \t]*\r?$")
_rk(r"^[ \t]*(?:my-identity|self-identity[ \t]+(?:user-fqdn|fqdn|key-id))[ \t]+", W("NAME"))
_rk(r"^[ \t]*(?:peer-identity|match[ \t]+identity|set[ \t]+peer)[ \t]+(?:host|user-fqdn|fqdn|key-id)[ \t]+",
    W("NAME"))
_rk(r"^[ \t]*(?:set[ \t]+ipsec-policy|crypto[ \t]+ipsec[ \t]+policy)[ \t]+", W("NAME"))

# --- バッファロー VR-U500X（CLI のコマンド。行頭の「$ 」「[edit]$ 」のプロンプトがあってもよい） ---
_BF = r"^[ \t]*(?:(?:\[edit\])?\$[ \t]*)?"
_r(_BF, r"setup[ \t]+apname[ \t]+", W("HOST"))
_r(_BF, r"setup[ \t]+username[ \t]+(?:admin|user)[ \t]+", W("USER"),
   r"(?:[ \t]+", FSV, r"[ \t]+", W("SECRET", "2"), r")?")
_r(_BF, r"setup[ \t]+password[ \t]+(?:admin|user)[ \t]+", FSV, r"[ \t]+", W("SECRET", "2"))
_r(_BF, r"setup[ \t]+authuser[ \t]+(?:add|password)[ \t]+", W("USER"), r"(?:[ \t]+", FSV, r")?")
_r(_BF, r"setup[ \t]+authuser[ \t]+delete[ \t]+user[ \t]+", W("USER"))
_rk(_BF, r"ip[ \t]+wan[ \t]+pppoe-profiles[ \t]+(?:add|edit)\b[^\r\n]*?[ \t](?:name|servicename)[ \t]+",
    W("NAME"))
_rk(_BF, r"ip[ \t]+wan[ \t]+pppoe-profiles[ \t]+(?:add|edit)\b[^\r\n]*?[ \t]servicename[ \t]+", W("NAME"))
_r(_BF, r"ip[ \t]+wan[ \t]+pppoe-profiles[ \t]+(?:add|edit)\b[^\r\n]*?[ \t]username[ \t]+", W("USER"))
_rk(_BF, r"ip[ \t]+wan[ \t]+pppoe[ \t]+(?:connect|unnumbered)[ \t]+", W("NAME"))
_r(_BF, r"ip[ \t]+ddns[ \t]+[^\r\n]*?[ \t]hostname[ \t]+", W("HOST"))
_r(_BF, r"ip[ \t]+ddns[ \t]+[^\r\n]*?[ \t]user[ \t]+", W("USER"))
_rk(_BF, r"vpn[ \t]+ipsec[ \t]+add[ \t]+", W("NAME"))
_rk(_BF, r"vpn[ \t]+ipsec[ \t]+[^\r\n]*?[ \t]ipsecname[ \t]+", W("NAME"), r"(?:[ \t]+", W("NAME", "2"), r"(?=[ \t]*\r?$))?")
_rk(_BF, r"vpn[ \t]+ipsec[ \t]+rename[ \t]+ipsecnum[ \t]+\d+[ \t]+", W("NAME"))
_rk(_BF, r"vpn[ \t]+ipsec[ \t]+[^\r\n]*?[ \t]id[ \t]+", W("NAME"))
_r(_BF, r"vpn[ \t]+(?:ipsec[ \t]+[^\r\n]*?[ \t]|l2tp[ \t]+)psk[ \t]+", FSV)
_rk(_BF, r"vpn[ \t]+l2tp[ \t]+radius[ \t]+[^\r\n]*?[ \t]servername[ \t]+", W("NAME"))
_r(_BF, r"setup[ \t]+management[ \t]+snmp[ \t]+agent[ \t]+[^\r\n]*?[ \t]get[ \t]+", FSV,
   r"(?:[ \t]+set[ \t]+", W("SECRET", "2"), r")?")
_r(_BF, r"setup[ \t]+management[ \t]+snmp[ \t]+trap[ \t]+[^\r\n]*?[ \t]comm[ \t]+", FSV)
_r(_BF, r"setup[ \t]+management[ \t]+proxy[ \t]+enable[ \t]+\S+[ \t]+\d+[ \t]+", W("USER"), r"[ \t]+", FSV)
_r(_BF, r"setup[ \t]+management[ \t]+remote-adt[ \t]+enable[ \t]+\S+[ \t]+\d+[ \t]+", FSV)
_r(_BF, r"net[ \t]+route[ \t]+rip2-auth[ \t]+[^\r\n]*?[ \t]key[ \t]+", FSV)

# --- アライドテレシス AlliedWare Plus（AR / x シリーズ）と FutureNet NXR ---
_r(r"^[ \t]*ppp[ \t]+(?:account[ \t]+)?username[ \t]+", W("USER"), r"(?:[ \t]+password[ \t]+", FSV, r")?")
_rk(r"\bcrypto[ \t]+isakmp[ \t]+(?:key[ \t]+\S+|peer)[ \t]+hostname[ \t]+", W("NAME"))
_rk(r"\bcrypto[ \t]+isakmp[ \t]+peer\b[^\r\n]*?[ \t]profile[ \t]+", W("NAME"))
_rk(r"^[ \t]*tunnel[ \t]+(?:local|remote)[ \t]+name[ \t]+", W("NAME"))
# zone / network / host / application の名前は、ファイアウォールのルール（from private.lan.web01 など）でも
# 使われるので、ファイル全体で置き換える。一般的な語・プロトコル名・インタフェース名は残す
_AW_KEEP = (r"(?!(?:public|private|dmz|inside|outside|internal|external|any|all|self|local|default|lan|wan"
            r"|internet|dns|http|https|ssh|telnet|ntp|smtp|pop3|imap|ftp|tftp|icmp|ping|isakmp|esp|ah|gre|l2tp"
            r"|ipsec|tcp|udp|snmp|syslog|dhcp|bootp|rip|ospf|bgp|server|client|lo"
            r"|(?:ppp|eth|vlan|tunnel|port|sa|po|br|wlan|wwan|vap|bond)\d[\w./-]*)[ \t]*\r?$)")
_r(r"^[ \t]*zone[ \t]+", _AW_KEEP, V("NAME"), r"[ \t]*\r?$")
_r(r"^[ \t]+(?:network|host)[ \t]+", _AW_KEEP, V("NAME"), r"[ \t]*\r?$")
_r(r"^[ \t]*application[ \t]+", _AW_KEEP, V("NAME"), r"[ \t]*\r?$")
_r(r"^[ \t]*user[ \t]+", W("USER"), r"[ \t]+password[ \t]+")
_r(r"\bauthentication[ \t]+pre-share[ \t]+", FSV)                                   # NXR
_rk(r"^[ \t]*(?:remote|local)[ \t]+identity[ \t]+(?:fqdn|user-fqdn|key-id)[ \t]+", W("NAME"))
_rk(r"^[ \t]*ipsec[ \t]+access-list[ \t]+(?!\d+[ \t])", W("NAME"))

# --- アライドテレシス AlliedWare（旧 CentreCOM AR。大文字・小文字を区別しない「項目=値」の形式） ---
_r(r"(?i:\bset[ \t]+system[ \t]+name)=", V("HOST"))
_r(r"(?i:\bset[ \t]+system\b[^\r\n]*?[ \t](?:location|contact))=", V("DESC"))
_r(r"(?<![\w-])(?i:user|username|login)=", V("USER"))
_r(r"(?<![\w-])(?i:password|passwd|pass|secret|community)=", SV)
_r(r"(?i:\bcreate[ \t]+enco[ \t]+key=\d+[^\r\n]*?[ \t]value)=", SV)
_r(r"(?i:\b(?:isakmp|ipsec)[ \t]+policy)=", V("NAME"))
_r(r"(?<![\w-])(?i:localid|remoteid)=", V("NAME"))

# --- Arista EOS ---
_r(r"-cvauth=(?:key|token),(?P<SECRET>[^\s,]+)")
_rk(r"\bpeer[ \t]+group[ \t]+", W("NAME"))
_rk(r"^[ \t]*domain-id[ \t]+", W("NAME"))

# --- HPE Aruba AOS-CX / AOS-Switch（ProCurve） ---
_r(r"^[ \t]*user[ \t]+", W("USER"), r"[ \t]+group[ \t]+")
_r(r"\bsnmpv3[ \t]+user[ \t]+", W("USER"))
_r(r"\b(?:auth|priv)-pass[ \t]+(?:(?:ciphertext|plaintext)[ \t]+)?", SV)
_r(r"\buser-name[ \t]+", V("USER"))
_r(r"\blocal-user[ \t]+", V("USER"))
_r(r"^[ \t]*password[ \t]+(?:manager|operator)\b[^\r\n]*?[ \t](?:sha1|plaintext)[ \t]+", SV)

# --- APRESIA（AEOS） ---
_r(r"^[ \t]*snmp-server[ \t]+name[ \t]+", V("HOST"))
# snmp-server host <コミュニティ> <IP> version 1|2（ASA の snmp-server host <インタフェース名> <IP> と区別する）
_r(r"\bsnmp-server[ \t]+host[ \t]+(?!", IPV4_CORE, r"(?![\w.]))"
   r"(?!(?:inside|outside|management|mgmt|dmz|failover|state)[ \t])", SV, r"[ \t]+", IPV4_CORE,
   r"[ \t]+version[ \t]+(?:1|2)(?![\w.])")

# --- Check Point Gaia（clish の show configuration） ---
_r(r"^[ \t]*add[ \t]+user[ \t]+", V("USER"))
_r(r"^[ \t]*set[ \t]+domainname[ \t]+", V("DOMAIN"))
_r(r"\bsnmp[ \t]+usm[ \t]+user[ \t]+", V("USER"))
_r(r"\b(?:auth|privacy)-pass-phrase(?:-hashed)?[ \t]+", SV)
_r(r"^[ \t]*add[ \t]+host[ \t]+name[ \t]+", V("HOST"))
_r(r"\baaa[ \t]+tacacs-servers\b[^\r\n]*?[ \t]key[ \t]+", SV)
_r(r"\brealname[ \t]+", DESCV)

# --- SonicWall SonicOS（show current-config） ---
_r(r"\bfirewall-name[ \t]+", V("HOST"))
_SW_BUILTIN = r'(?!"(?:X\d+[ \t][^"]*|(?:LAN|WAN|DMZ|VPN|WLAN|Firewalled)[ \t]Subnets|All[ \t][^"]*|Any)")'
_r(r"\b(?:address-object|address-group)[ \t]+(?:ipv4|ipv6|fqdn|mac)[ \t]+", _SW_BUILTIN, V("NAME"))
_r(r"\b(?:service-object|service-group)[ \t]+", _SW_BUILTIN, V("NAME"))
_r(r"\bvpn[ \t]+policy[ \t]+(?:site-to-site|tunnel-interface)[ \t]+", V("NAME"))
_r(r"^[ \t]*network[ \t]+(?:local|remote)[ \t]+name[ \t]+", _SW_BUILTIN, V("NAME"))
_r(r"\bike-id[ \t]+(?:local|peer)[ \t]+\S+[ \t]+", V("NAME"))
_r(r"\b(?:get|set|trap)-community[ \t]+", SV)

# --- IIJ SEIL ---
_rk(r"^[ \t]*(?:ppp|ike[ \t]+(?:peer|proposal)|ipsec[ \t]+security-association(?:[ \t]+proposal)?"
    r"|ipsec[ \t]+security-policy)[ \t]+add[ \t]+", V("NAME"))
_r(r"^[ \t]*ppp[ \t]+add\b[^\r\n]*?[ \t]identifier[ \t]+", V("USER"))
_r(r"\bike[ \t]+preshared-key[ \t]+(?:add|modify)[ \t]+", V("NAME"), r"[ \t]+", SV)
_rk(r"\b(?:my|peers)-identifier[ \t]+(?:fqdn|user-fqdn|keyid)[ \t]+", V("NAME"))
_r(r"^[ \t]*snmp[ \t]+(?:location|contact)[ \t]+", DESCV)

# --- F5 BIG-IP（tmsh / bigip.conf）: /パーティション/名前 の名前の部分 ---
_r(r"^[ \t]*(?:ltm[ \t]+(?:pool|virtual|node|virtual-address|snatpool|rule|policy"
   r"|(?:monitor|profile|persistence|data-group)[ \t]+\S+)|net[ \t]+(?:vlan|self|trunk|route|route-domain))"
   r"[ \t]+/[\w.-]+/(?P<NAME>[^\s/{]+)")
_r(r"^[ \t]*auth[ \t]+user[ \t]+", V("USER"))
_r(r"\bcommunity-name[ \t]+", SV)
_r(r"\b(?:auth|privacy)-password-encrypted[ \t]+", SV)
_r(r'(?P<SECRET>\$M\$[^\s";<]+)')                                    # F5 の暗号化文字列
_r(r"^[ \t]*sys-(?:contact|location)[ \t]+", DESCV)
_r(r"\bchassis-id[ \t]+(?P<SERIAL>[^\s;]+)")
_r(r"\bChassis[ \t]+Serial[ \t]+(?![Nn]um)(?P<SERIAL>\S+)")
_r(r"\bRegistration[ \t]+[Kk]ey[ \t]*:?[ \t]*(?P<SERIAL>[A-Z0-9]{5}(?:-[A-Z0-9]{5,7}){2,})")

# --- A10 Thunder（ACOS） ---
_r(r"^[ \t]*admin[ \t]+", W("USER"), r"(?=[ \t]+password\b)")
_rk(r"^[ \t]*(?:slb[ \t]+(?:server|service-group|virtual-server|template[ \t]+\S+)|health[ \t]+monitor"
    r"|ip[ \t]+nat[ \t]+pool)[ \t]+", W("NAME"))
_A10_TPL = (r"(?:client-ssl|server-ssl|http|tcp|tcp-proxy|udp|persist[ \t]+\S+|cache|connection-reuse"
            r"|virtual-port|virtual-server|port|server|policy|dns|smtp|cipher|dblb|diameter|sip|fix|imap-pop3"
            r"|external-service|logging)")
# member <サーバ名> <ポート>（NX-OS の member vni 5000 などは除く）
_rk(r"^[ \t]+member[ \t]+(?!(?:vni|evpn-instance|interface|vlan|\d+)[ \t])", V("NAME"), r"[ \t]+\d+(?![\w.])")
_rk(r"^[ \t]+(?:service-group|health-check|template[ \t]+", _A10_TPL, r")[ \t]+", V("NAME"), r"[ \t]*\r?$")
_rk(r"^[ \t]+key[ \t]+(?!/)", V("NAME"), r"(?=[ \t]+passphrase\b)")
_rk(r"^[ \t]+cert[ \t]+(?!/)(?![^\s.]*\.)", V("NAME"), r"[ \t]*\r?$")

# --- XML の設定ファイル（Sophos Firewall の Entities.xml、WatchGuard の config.xml） ---
_r(r"<(?P<xs2>Password|EncryptedPassword|PresharedKey|PreSharedKey|SharedSecret|Secret|CommunityName"
   r"|AuthenticationPassword|PrivacyPassword|pre-shared-key|shared-key|shared-secret|community"
   r"|snmp-community|read-community|write-community|wpa-passphrase)>"
   r"(?P<SECRET>[^<]+)</(?P=xs2)>")
_r(r"<(?P<xu2>Username|UserName|LoginName|user-name|login-name)>(?P<USER>[^<\s]+)</(?P=xu2)>")
_r(r"<(?P<xh2>HostName|system-name)>(?P<HOST>[^<\s]+)</(?P=xh2)>")
_r(r"<(?P<xn2>Name|name|LocalID|RemoteID)>"
   r"(?!(?:#[^<]*|Port\d+(?:\.\d+)?|Internet IPv[46]|LAN|WAN|DMZ|VPN|WiFi|LOCAL)<)"    # Sophos の最初からある名前
   r"(?P<NAME>[^<]+)</(?P=xn2)>")
_r(r"<(?P<xd2>Description|HostNameDesc|system-contact)>(?P<DESC>[^<]+)</(?P=xd2)>")
_r(r"<domain-name>(?P<DOMAIN>[^<\s]+)</domain-name>")

# PAN-OS の XML: <entry name="..."> のタグ（名前は Masker._xml_entries で親の要素から判断）
XML_TOKEN_RX = re.compile(
    r"<!--[\s\S]*?-->|<!\[CDATA\[[\s\S]*?\]\]>|<[?!][^>]*>"
    r"|<(?P<close>/)?(?P<tag>[A-Za-z_][\w.:-]*)(?P<attrs>(?:[^>\"']|\"[^\"]*\"|'[^']*')*?)(?P<self>/)?>")
XML_NAME_ATTR_RX = re.compile(r"""\bname=(?:"(?P<d>[^"]*)"|'(?P<s>[^']*)')""")

# { } の階層形式（PAN-OS の show config running、Juniper）: 親ブロック → (種類, 必要な祖先ブロック)
BRACE_CONTAINERS = {
    "address": ("NAME", None), "address-group": ("NAME", None), "service": ("NAME", None),
    "service-group": ("NAME", None), "zone": ("NAME", None), "tag": ("NAME", None),
    "rules": ("NAME", None), "application": ("NAME", None), "application-group": ("NAME", None),
    "application-filter": ("NAME", None), "schedule": ("NAME", None),
    "external-list": ("NAME", None), "profile-group": ("NAME", None), "region": ("NAME", None),
    "gateway": ("NAME", "ike"), "ipsec": ("NAME", "tunnel"),
    "virtual-router": ("NAME", None), "static-route": ("NAME", None),
    "peer-group": ("NAME", "bgp"), "peer": ("NAME", "bgp"),
    "users": ("USER", "mgt-config"), "user": ("USER", "local-user-database"),
    "ike-crypto-profiles": ("NAME", None), "ipsec-crypto-profiles": ("NAME", None),
    "global-protect-crypto-profiles": ("NAME", None), "authentication-profile": ("NAME", None),
    "certificate": ("NAME", None), "certificate-profile": ("NAME", None),
    "ssl-tls-service-profile": ("NAME", None), "interface-management-profile": ("NAME", None),
    "global-protect-portal": ("NAME", None), "global-protect-gateway": ("NAME", None),
    "device-group": ("NAME", None), "template": ("NAME", None), "template-stack": ("NAME", None),
    "virus": ("NAME", "profiles"), "spyware": ("NAME", "profiles"),
    "vulnerability": ("NAME", "profiles"), "url-filtering": ("NAME", "profiles"),
    "file-blocking": ("NAME", "profiles"), "wildfire-analysis": ("NAME", "profiles"),
    "data-filtering": ("NAME", "profiles"),
    "ldap": ("NAME", "server-profile"), "radius": ("NAME", "server-profile"),
    "tacplus": ("NAME", "server-profile"), "kerberos": ("NAME", "server-profile"),
    "server": ("NAME", "server-profile"),
    "syslog": ("NAME", "log-settings"), "snmptrap": ("NAME", "log-settings"),
    "email": ("NAME", "log-settings"), "http": ("NAME", "log-settings"),
    "routing-instances": ("NAME", None),
}

# --- FortiGate: config ブロック内の edit 名 ---
FORTI_EDIT_BLOCKS = {
    "system admin": "USER", "user local": "USER", "system snmp user": "USER",
    "firewall address": "NAME", "firewall address6": "NAME", "firewall addrgrp": "NAME",
    "firewall addrgrp6": "NAME", "firewall multicast-address": "NAME", "firewall vip": "NAME",
    "firewall vip6": "NAME", "firewall vipgrp": "NAME", "firewall ippool": "NAME",
    "firewall ippool6": "NAME", "firewall schedule recurring": "NAME",
    "firewall schedule onetime": "NAME", "firewall schedule group": "NAME",
    "user group": "NAME", "user ldap": "NAME", "user radius": "NAME", "user tacacs+": "NAME",
    "user peer": "NAME", "vpn ipsec phase1-interface": "NAME", "vpn ipsec phase2-interface": "NAME",
    "vpn ipsec phase1": "NAME", "vpn ipsec phase2": "NAME", "vpn ssl web portal": "NAME",
    "vpn certificate local": "NAME", "router route-map": "NAME", "router prefix-list": "NAME",
    "router access-list": "NAME", "router community-list": "NAME", "router aspath-list": "NAME",
    "system zone": "NAME", "system sdwan zone": "NAME", "firewall profile-group": "NAME",
    "webfilter profile": "NAME", "antivirus profile": "NAME", "ips sensor": "NAME",
    "application list": "NAME", "firewall ssl-ssh-profile": "NAME", "wireless-controller vap": "NAME",
}
FORTI_SETNAME_BLOCKS = {
    "firewall policy": "NAME", "firewall policy6": "NAME", "firewall proxy-policy": "NAME",
    "firewall shaping-policy": "NAME", "system snmp community": "SECRET",
}
FORTI_LINE_RX = re.compile(
    r'^[ \t]*(?:config[ \t]+(?P<path>[^\r\n]+?)|(?P<end>end)'
    r'|edit[ \t]+(?:"(?P<eq>[^"]*)"|(?P<e>\S+))'
    r'|set[ \t]+name[ \t]+(?:"(?P<nq>[^"]*)"|(?P<n>\S+)))[ \t]*\r?$', re.M)

# --- ネットワーク（サブネット構造を保つための制約）検出 ---
NET4_CIDR = re.compile(rf"(?P<a>{IPV4_RX})/(?P<l>\d{{1,2}})(?!\d)")
NET4_PAIR = re.compile(rf"(?P<a>{IPV4_RX})(?=(?:[ \t]+|/)(?P<m>{IPV4_RX}))")   # 「アドレス マスク」と「アドレス/マスク」
NET4_LEN = re.compile(rf"\b(?:ip[ \t]+address|ip[ \t]+route-static(?:[ \t]+vpn-instance[ \t]+\S+)?"
                      rf"|network)[ \t]+(?P<a>{IPV4_RX})[ \t]+(?P<l>\d{{1,2}})\b(?!\.)")
NET6_CIDR = re.compile(rf"(?P<a>{IPV6_RX})/(?P<l>\d{{1,3}})(?!\d)")


def group_category(gname: str) -> str | None:
    base = gname[:-2] if gname.endswith("_q") else gname
    base = base.rstrip("0123456789")
    return base if base in CATEGORIES else None


def lit_pattern(s: str) -> str:
    """固有値を全文検索する際の境界付きパターン。"""
    p = re.escape(s)
    if re.match(rf"[{AW}]", s[:1]):
        p = rf"(?<![{AW}-])" + p
    if re.match(rf"[{AW}]", s[-1:]):
        p = p + rf"(?![{AW}-])"
    return p


def is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


# インターフェース名（ethernet1/1、ae1、tunnel.1 など）と vsys1 は固有情報ではないのでマスクしない
IFACE_NAME_RX = re.compile(
    r"(?:ethernet\d+/\d+(?:/\d+)?|ae\d+|tunnel|loopback|vlan|mgt|ha\d(?:-[ab])?)(?:\.\d+)?|vsys\d+",
    re.I)


def looks_like_ip_value(v: str) -> bool:
    """10.0.0.0/24 や 10.0.0.1-10.0.0.9 のように、IP アドレスで書かれた値か（IP として別に置き換える）。"""
    if is_ip(v):
        return True
    if "/" in v:
        a, _, plen = v.partition("/")
        return plen.isdigit() and is_ip(a)
    if "-" in v:
        a, _, b = v.partition("-")
        return is_ip(a) and is_ip(b)
    return False


def trie_pattern(words) -> str:
    """多数の文字列を、共通の先頭部分をまとめた正規表現にする（候補が数千あっても速く照合できる）。
    長い候補を優先して照合する。"""
    words = list(words)
    # とても長い候補は木にせず先に並べる（木の深さ＝文字数だけ再帰するため）
    long_words = sorted((w for w in words if len(w) > 200), key=len, reverse=True)
    root: dict = {}
    for w in words:
        if len(w) > 200:
            continue
        node = root
        for ch in w:
            node = node.setdefault(ch, {})
        node[""] = {}

    def build(node) -> str:
        alts = [re.escape(ch) + build(child) for ch, child in sorted(node.items()) if ch]
        if not alts:
            return ""
        body = alts[0] if len(alts) == 1 else "(?:" + "|".join(alts) + ")"
        return f"(?:{body})?" if "" in node else body

    tree = build(root)
    if not long_words:
        return tree
    return "(?:" + "|".join([re.escape(w) for w in long_words] + ([tree] if tree else [])) + ")"


def is_public_asn(n: int) -> bool:
    return not (n == 0 or n == 23456 or 64496 <= n <= 131071 or n >= 4200000000)


def asn_int(s: str) -> int:
    """AS番号の文字列を整数にする。asdot 形式（0.65001 / 1.10）にも対応。不正な値は 0。"""
    hi, dot, lo = s.partition(".")
    if not dot:
        return int(hi)
    h, l = int(hi), int(lo)
    return h * 65536 + l if h <= 65535 and l <= 65535 else 0


def asn_text(n: int, asdot: bool) -> str:
    return f"{n >> 16}.{n & 0xFFFF}" if asdot else str(n)


# ---------------------------------------------------------------------------
# IP アドレスの匿名化（サブネット構造を保つ prefix-preserving 方式）
# ---------------------------------------------------------------------------
class IPAnonymizer:
    """
    鍵付きハッシュでビット単位に変換する prefix-preserving 匿名化。
      * 同じネットワークに属するアドレスは、変換後も同じネットワークに属する
      * プライベート帯（10/8 等）はプライベート帯のまま、グローバルはグローバルのまま
      * 末尾 host_bits ビット（既定: IPv4 は最終オクテット）はそのまま残す
      * コンフィグ中に現れたネットワークアドレス（10.1.0.0/16 等）はホスト部 0 を維持
      * サブネットマスク・ワイルドカード・0.0.0.0・ループバック・マルチキャストは変換しない
    """

    def __init__(self, key: bytes, v4_host_bits: int = 8, v6_host_bits: int = 16):
        self.key = key
        self.hb = {4: v4_host_bits, 6: v6_host_bits}
        self.forced: dict[int, set] = {4: set(), 6: set()}
        self.networks: set[str] = set()
        self._cache: dict = {}
        self.v4_blocks = [self._blk(n) for n in V4_BLOCKS]
        self.v4_pass = [self._blk(n) for n in V4_PASS]
        self.v6_blocks = [self._blk(n) for n in V6_BLOCKS]

    @staticmethod
    def _blk(cidr):
        n = ipaddress.ip_network(cidr)
        return int(n.network_address), n.prefixlen, n.max_prefixlen

    @staticmethod
    def _in(x, blk):
        net, plen, nb = blk
        return (x >> (nb - plen)) == (net >> (nb - plen))

    @staticmethod
    def is_mask_like(x: int) -> bool:
        inv = (~x) & 0xFFFFFFFF
        return (inv & (inv + 1)) == 0 or (x & (x + 1)) == 0

    def is_pass(self, ver: int, x: int) -> bool:
        if ver == 4:
            return self.is_mask_like(x) or any(self._in(x, b) for b in self.v4_pass)
        return not any(self._in(x, b) for b in self.v6_blocks)

    def block_of(self, ver, x):
        for b in (self.v4_blocks if ver == 4 else self.v6_blocks):
            if self._in(x, b):
                return b
        return None

    def _f(self, ver, j, prefix) -> int:
        k = (ver, j, prefix)
        v = self._cache.get(k)
        if v is None:
            d = hmac.new(self.key, f"{ver}|{j}|{prefix:x}".encode(), hashlib.sha256).digest()
            v = d[0] & 1
            self._cache[k] = v
        return v

    def _perm(self, ver, x, start, inverse=False, end=None):
        nb = 32 if ver == 4 else 128
        if end is None:
            end = nb - self.hb[ver]
        forced = self.forced[ver]
        y = x
        for j in range(start, end):
            prefix = (y if inverse else x) >> (nb - j)
            if (j, prefix) in forced:
                continue
            if self._f(ver, j, prefix):
                y ^= 1 << (nb - 1 - j)
        return y

    def add_network(self, ver: int, net: int, plen: int) -> None:
        nb = 32 if ver == 4 else 128
        end = nb - self.hb[ver]
        if plen >= end or plen <= 0:
            return
        net &= ((1 << nb) - 1) ^ ((1 << (nb - plen)) - 1)
        for j in range(plen, end):
            self.forced[ver].add((j, net >> (nb - j)))
        addr = ipaddress.IPv4Address(net) if ver == 4 else ipaddress.IPv6Address(net)
        self.networks.add(f"{addr}/{plen}")

    # IPv4 グローバルアドレスは上位16ビットだけを「グローバル空間に収まるまで」繰り返し変換し、
    # 下位ビットは元アドレスのプレフィックスで変換する（/16 より長いネットワーク構造を必ず保つ）
    def _top_end(self):
        return min(16, 32 - self.hb[4])

    def _public_top(self, y):
        return self.block_of(4, y) is None and not any(self._in(y, b) for b in self.v4_pass)

    def _walk_top(self, y, inverse=False):
        t = self._top_end()
        y = self._perm(4, y, 0, inverse=inverse, end=t)
        while not self._public_top(y):
            y = self._perm(4, y, 0, inverse=inverse, end=t)
        return y

    def mask(self, ver: int, x: int, used: dict) -> int:
        """x を変換する。used（変換後→変換前）と衝突したら更に変換を進める。"""
        blk = self.block_of(ver, x)
        if blk:
            y = self._perm(ver, x, blk[1])
            guard = 0
            while y in used and used[y] != x:
                y = self._perm(ver, y, blk[1])
                guard += 1
                if guard > 1_000_000:
                    raise RuntimeError("IPアドレスの変換先が見つかりません")
            return y
        t = self._top_end()
        lowmask = (1 << (32 - t)) - 1
        low = self._perm(4, x, t) & lowmask
        top = self._walk_top(x)
        y = (top & ~lowmask & 0xFFFFFFFF) | low
        guard = 0
        while self.is_mask_like(y) or (y in used and used[y] != x):
            top = self._walk_top(top)
            y = (top & ~lowmask & 0xFFFFFFFF) | low
            guard += 1
            if guard > 100_000:
                raise RuntimeError("IPアドレスの変換先が見つかりません")
        return y

    def v4_letter_octets(self, y: int) -> set:
        """英字の形式で書くオクテットの位置（0〜3）。変換で値が変わりうるビットを含むオクテット。"""
        blk = self.block_of(4, y)
        start, end = (blk[1] if blk else 0), 32 - self.hb[4]
        return {i for i in range(4) if i * 8 < end and (i + 1) * 8 > start}

    def v4_text(self, y: int, letters: bool) -> str:
        b = y.to_bytes(4, "big")
        if not letters:
            return ".".join(str(v) for v in b)
        lo = self.v4_letter_octets(y)
        return ".".join(oct_letters(v) if i in lo else str(v) for i, v in enumerate(b))

    def unmask(self, ver: int, y: int) -> int:
        if self.is_pass(ver, y):
            return y
        blk = self.block_of(ver, y)
        if blk:
            return self._perm(ver, y, blk[1], inverse=True)
        t = self._top_end()
        lowmask = (1 << (32 - t)) - 1
        top = self._walk_top(y, inverse=True)
        w = (top & ~lowmask & 0xFFFFFFFF) | (y & lowmask)
        return self._perm(4, w, t, inverse=True)


# ---------------------------------------------------------------------------
# 対応表
# ---------------------------------------------------------------------------
@dataclass
class Entry:
    category: str
    original: str
    masked: str
    scope: str = "global"      # global: 全文置換 / local: 検出位置のみ / span: 検出位置のみ（説明文等）
    count: int = 0
    first_seen: str = ""


def new_mapping(v4_host_bits=8, v6_host_bits=16, ipv4_style="digits") -> dict:
    now = datetime.now().isoformat(timespec="seconds")
    return {
        "tool": "confmask", "format": MAP_FORMAT, "created": now, "updated": now,
        "key": secrets.token_hex(32), "ipv4_host_bits": v4_host_bits,
        "ipv6_host_bits": v6_host_bits, "ipv4_style": ipv4_style,
        "networks": [], "counters": {}, "entries": [],
    }


def load_mapping(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, UnicodeDecodeError) as ex:
        raise SystemExit(f"エラー: 対応表 {path} が壊れているため読めません（{ex}）。\n"
                         f"  バックアップがあれば戻してください。この対応表で作ったファイルは、対応表がないと元に戻せません。")
    if not isinstance(data, dict) or data.get("tool") != "confmask" or "key" not in data:
        raise SystemExit(f"エラー: {path} は confmask の対応表ではありません")
    return data


def anonymizer_from_mapping(data: dict) -> IPAnonymizer:
    ipa = IPAnonymizer(bytes.fromhex(data["key"]), data.get("ipv4_host_bits", 8),
                       data.get("ipv6_host_bits", 16))
    for cidr in data.get("networks", []):
        n = ipaddress.ip_network(cidr, strict=False)
        ipa.add_network(n.version, int(n.network_address), n.prefixlen)
    return ipa


# ---------------------------------------------------------------------------
# マスク処理
# ---------------------------------------------------------------------------
class Masker:
    def __init__(self, mapping: dict, keep: set[str], user_rules: dict, corpus: str):
        self.map = mapping
        self.keep = set(keep)
        self.corpus = corpus
        self.corpus_tokens = set(re.findall(MASKED_TOKEN_RX, corpus))
        self.corpus_macs = {re.sub(r"[^0-9a-f]", "", m.group(0).lower())
                            for m in re.finditer(MAC_RX, corpus)}
        self.ipa = anonymizer_from_mapping(mapping)
        self.ip_letters = mapping.get("ipv4_style") == "letters"
        self.counters: dict[str, int] = dict(mapping.get("counters", {}))
        self.ignore_lower = {w.lower() for w in IGNORE_WORDS} | {
            w.lower() for w in user_rules.get("ignore", [])}

        self.entries: list[Entry] = []
        self.ent_by_orig: dict[str, Entry] = {}       # HOST/USER/NAME/... は値で一意
        self.span_entries: dict[tuple, Entry] = {}    # DESC/SECRET/CERT/ASN
        self.ip_entries: dict[tuple, Entry] = {}      # (category, 元の文字列)
        self.mac_entries: dict[str, Entry] = {}
        self.masked_set: set[str] = set()
        self.used_ip: dict[int, dict] = {4: {}, 6: {}}
        self.ip_val: dict[int, dict] = {4: {}, 6: {}}
        self.asn_map: dict[str, Entry] = {}
        for d in mapping.get("entries", []):
            self._add_entry(Entry(**d))
        self.run_counts: dict[str, int] = {}
        self.run_new: dict[str, int] = {}

        flags = re.M
        self.rules = [re.compile(r, flags) for r in RULES]
        for p in user_rules.get("patterns", []):
            rx = p["regex"] if isinstance(p, dict) else p
            self.rules.append(re.compile(rx, flags))
        self.user_words = user_rules.get("words", {})
        self.plans: dict[str, tuple] = {}
        self.gre = None
        self._ctx = ("", [0])
        self._xml = False

    # ---- 対応表 ----
    def _add_entry(self, e: Entry) -> None:
        self.entries.append(e)
        self.masked_set.add(e.masked)
        c = e.category
        if c in ("IPV4", "IPV6"):
            ver = 4 if c == "IPV4" else 6
            self.ip_entries[(c, e.original)] = e
            x = int(ipaddress.ip_address(e.original))
            y = ip_value(ver, e.masked)
            self.used_ip[ver].setdefault(y, x)
            self.ip_val[ver][x] = y
        elif c == "MAC":
            self.mac_entries[e.original] = e
        elif c in SPAN_ONLY:
            self.span_entries[(c, e.original)] = e
            if c == "ASN":
                self.asn_map[e.original] = e
        else:
            self.ent_by_orig.setdefault(e.original, e)

    def _placeholder(self, cat: str) -> str:
        while True:
            n = self.counters.get(cat, 0) + 1
            self.counters[cat] = n
            if cat == "UUID":
                p = f"00000000-0000-4000-8000-{n:012d}"
            elif cat == "ASN":
                p = str(4200000000 + n)
            else:
                p = PLACEHOLDER_FMT[cat].format(n)
            if p not in self.corpus_tokens and p not in self.masked_set:
                return p

    def _new(self, cat, original, masked=None, scope="global", where="") -> Entry:
        e = Entry(cat, original, masked or self._placeholder(cat), scope, 0, where)
        self._add_entry(e)
        self.run_new[cat] = self.run_new.get(cat, 0) + 1
        return e

    def _new_asn(self, val: str, where: str) -> Entry:
        """同じ AS は表記（2914 / 0.2914）が違っても同じ番号にし、表記は元に合わせる。"""
        num = asn_int(val)
        asdot = "." in val
        same = next((e for e in self.asn_map.values() if asn_int(e.original) == num), None)
        masked = asn_text(asn_int(same.masked), asdot) if same else None
        # 別の元の値と同じマスク値になると元に戻せないので、その場合は新しい番号にする
        while masked is None or masked in self.corpus_tokens or masked in self.masked_set:
            masked = asn_text(int(self._placeholder("ASN")), asdot)
        return self._new("ASN", val, masked, scope="span", where=where)

    def _hit(self, e: Entry) -> str:
        e.count += 1
        self.run_counts[e.category] = self.run_counts.get(e.category, 0) + 1
        return e.masked

    # ---- 位置情報 ----
    @staticmethod
    def _line_starts(text):
        return [0] + [m.end() for m in re.finditer(r"\n", text)]

    def _where(self, pos: int) -> str:
        fname, starts = self._ctx
        if starts is None:
            return fname
        return f"{fname}:{bisect.bisect_right(starts, pos)}"

    # ---- 収集フェーズ ----
    def _entity_scope(self, cat: str, v: str) -> str | None:
        if not v or not v.strip():
            return None
        low = v.lower()
        if low in self.ignore_lower or PLACEHOLDER_RX.fullmatch(v):
            return None
        if looks_like_ip_value(v) or MAC_FULL.fullmatch(v) or IFACE_NAME_RX.fullmatch(v):
            return None
        if not re.search(r"[A-Za-z0-9]", v) and not re.search(r"[^\x00-\x7f]", v):
            return None
        if v.isdigit():
            if cat == "SERIAL":
                return "global" if len(v) >= 6 else None
            # 電話番号などの長い数字の ID（例: ike name local 0311112222）は検出位置だけ
            return "local" if len(v) >= 8 else None
        if len(v) < 3 or low in COMMON_WORDS or (cat == "USER" and low in USER_KEYWORD_WORDS):
            return "local"
        return "global"

    def _forti(self, text):
        out = []
        if not re.search(r"^[ \t]*config[ \t]+\S", text, re.M):
            return out
        stack: list[str] = []
        for m in FORTI_LINE_RX.finditer(text):
            if m.group("path") is not None:
                stack.append(m.group("path").strip())
            elif m.group("end") is not None:
                if stack:
                    stack.pop()
            else:
                path = " ".join(stack)
                if m.group("eq") is not None or m.group("e") is not None:
                    g = "eq" if m.group("eq") is not None else "e"
                    cat = FORTI_EDIT_BLOCKS.get(path)
                else:
                    g = "nq" if m.group("nq") is not None else "n"
                    cat = FORTI_SETNAME_BLOCKS.get(path)
                if cat and cat not in self.keep:
                    out.append((m.start(g), m.end(g), cat, m.group(g)))
        return out

    def _xml_entries(self, text):
        """PAN-OS の XML: <entry name="..."> の名前を、親の要素から種類を判断して検出する。"""
        out = []
        if "<entry" not in text:
            return out
        stack: list[str] = []
        for m in XML_TOKEN_RX.finditer(text):
            tag = m.group("tag")
            if tag is None:
                continue
            if m.group("close"):
                if tag in stack:
                    while stack and stack.pop() != tag:
                        pass
                continue
            if tag == "entry":
                a = XML_NAME_ATTR_RX.search(m.group("attrs"))
                if a:
                    g = "d" if a.group("d") is not None else "s"
                    val = a.group(g)
                    parent = stack[-1] if stack else ""
                    if parent == "users" and "mgt-config" in stack:
                        cat = "USER"
                    elif parent == "user" and "local-user-database" in stack:
                        cat = "USER"
                    elif parent == "devices" and val.isdigit():
                        cat = "SERIAL"           # Panorama のコンフィグではシリアル番号
                    else:
                        cat = "NAME"
                    if cat not in self.keep:
                        start = m.start("attrs") + a.start(g)
                        out.append((start, start + len(val), cat, val))
            if not m.group("self"):
                stack.append(tag)
        return out

    def _brace_blocks(self, text):
        """{ } で書かれた階層形式（PAN-OS の show config running、Juniper）のブロック名を検出する。"""
        out = []
        if not re.search(r"\{[ \t]*\r?$", text, re.M):
            return out
        stack: list[str] = []
        for m in re.finditer(r"^[^\r\n]*", text, re.M):
            line = m.group(0)
            s = line.strip()
            if not s:
                continue
            opens, closes = s.count("{"), s.count("}")
            if s.endswith("{") and opens == 1 and closes == 0:
                head = s[:-1].strip()
                mm = re.fullmatch(r'"([^"]+)"|([^\s{};"]+)', head)
                if mm:
                    val = mm.group(1) if mm.group(1) is not None else mm.group(2)
                    rule = BRACE_CONTAINERS.get(stack[-1]) if stack else None
                    if rule and (rule[1] is None or rule[1] in stack) and rule[0] not in self.keep:
                        start = m.start() + line.index(val)
                        out.append((start, start + len(val), rule[0], val))
                    stack.append(val)
                else:
                    stack.append(head.split()[0].strip('"') if head else "")
            elif s.startswith("}") and closes == 1 and opens == 0 and stack:
                stack.pop()
        return out

    def _collect_networks(self, text):
        if "IPV4" not in self.keep:
            for m in NET4_CIDR.finditer(text):
                self._net(4, m.group("a"), int(m.group("l")))
            for m in NET4_LEN.finditer(text):
                self._net(4, m.group("a"), int(m.group("l")))
            for m in NET4_PAIR.finditer(text):
                mk = int(ipaddress.IPv4Address(m.group("m")))
                if mk in (0, 0xFFFFFFFF):
                    continue
                inv = (~mk) & 0xFFFFFFFF
                if (inv & (inv + 1)) == 0:          # サブネットマスク
                    self._net(4, m.group("a"), bin(mk).count("1"))
                elif (mk & (mk + 1)) == 0:          # ワイルドカード
                    self._net(4, m.group("a"), 32 - bin(mk).count("1"))
        if "IPV6" not in self.keep:
            for m in NET6_CIDR.finditer(text):
                if is_ip(m.group("a")):
                    self._net(6, m.group("a"), int(m.group("l")))

    def _net(self, ver, addr, plen):
        if plen > (32 if ver == 4 else 128):
            return
        self.ipa.add_network(ver, int(ipaddress.ip_address(addr)), plen)

    def collect(self, fname: str, text: str) -> None:
        self._ctx = (fname, self._line_starts(text))
        hard, ents, kw_local = [], [], set()
        xml_file = looks_like_xml(text)
        for i, rx in enumerate(self.rules):
            for m in rx.finditer(text):
                for g, val in m.groupdict().items():
                    if val is None:
                        continue
                    if xml_file and in_xml_tag_name(text, m.start(g), m.end(g)):
                        continue                 # XML のタグ名（行頭の <Configuration> など）は値ではない
                    cat = group_category(g)
                    if cat is None or cat in self.keep:
                        continue
                    if not val.strip():
                        continue
                    sp = (m.start(g), m.end(g), cat, val)
                    (hard if cat in SPAN_ONLY else ents).append(sp)
                    if i in KW_LOCAL_RULES and KW_LIKE_RX.fullmatch(val):
                        kw_local.add(sp)
        for sp in self._forti(text) + self._xml_entries(text) + self._brace_blocks(text):
            (hard if sp[2] in SPAN_ONLY else ents).append(sp)

        # 説明文・秘密情報・AS番号
        chosen = []
        hard.sort(key=lambda t: (t[0], SPAN_PRIORITY[t[2]], -(t[1] - t[0])))
        last = -1
        for s, e, cat, val in hard:
            if cat == "SECRET" and (val in SECRET_VALUE_IGNORE or not re.search(r"[A-Za-z0-9]", val)):
                continue
            if cat == "ASN" and not is_public_asn(asn_int(val)):
                continue
            if s >= last:
                chosen.append((s, e, cat, val))
                last = e
        for s, e, cat, val in chosen:
            if (cat, val) in self.span_entries:
                continue
            if cat == "ASN":
                self._new_asn(val, self._where(s))
            else:
                self._new(cat, val, scope="span", where=self._where(s))

        # ホスト名・ユーザ名・名称など
        hs = [h[0] for h in chosen]

        def overlaps_hard(s, e):
            i = bisect.bisect_right(hs, s) - 1
            for k in (i, i + 1):
                if 0 <= k < len(chosen) and chosen[k][0] < e and s < chosen[k][1]:
                    return True
            return False

        ent_spans = []
        for s, e, cat, val in ents:
            if overlaps_hard(s, e):
                continue
            scope = self._entity_scope(cat, val)
            if scope is None:
                continue
            if scope == "global" and (s, e, cat, val) in kw_local:
                scope = "local"
            if (cat == "HOST" and re.fullmatch(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}", val)
                    and "DOMAIN" not in self.keep):
                # FQDN 形式のホスト名は「ホスト部」と「ドメイン部」に分けて登録し、全文置換で処理
                head, _, dom = val.partition(".")
                for c, v in (("HOST", head), ("DOMAIN", dom)):
                    sc = self._entity_scope(c, v)
                    if sc and v not in self.ent_by_orig:
                        self._new(c, v, scope=sc, where=self._where(s))
                    elif sc == "global":
                        self.ent_by_orig[v].scope = "global"
                continue
            ent = self.ent_by_orig.get(val)
            if ent is None:
                ent = self._new(cat, val, scope=scope, where=self._where(s))
            elif ent.scope == "local" and scope == "global":
                ent.scope = "global"
            ent_spans.append((s, e, ent.category, val))

        allspans = sorted(chosen + ent_spans, key=lambda t: (t[0], -(t[1] - t[0])))
        spans, last = [], -1
        for sp in allspans:
            if sp[0] >= last:
                spans.append(sp)
                last = sp[1]
        self.plans[fname] = (text, spans)
        self._collect_networks(text)

    def add_user_words(self) -> None:
        for cat, words in self.user_words.items():
            cat = cat.upper()
            if cat not in CATEGORIES or cat in SPAN_ONLY or cat in self.keep:
                continue
            for w in words:
                if not w or w not in self.corpus:
                    continue
                e = self.ent_by_orig.get(w)
                if e is None:
                    self._new(cat, w, scope="global", where="rules")
                else:
                    e.scope = "global"

    # ---- 置換フェーズ ----
    def finalize(self) -> None:
        self.add_user_words()
        alts = []
        if "EMAIL" not in self.keep:
            alts.append(f"(?P<email>{EMAIL_RX})")
        if "FQDN" not in self.keep:
            alts.append(f"(?P<fqdn>{FQDN_RX})")
        lits = sorted({e.original for e in self.ent_by_orig.values() if e.scope == "global"},
                      key=len, reverse=True)
        if lits:
            simple = [x for x in lits if re.fullmatch(rf"[{AW}](?:.*[{AW}])?", x, re.S)]
            simple_set = set(simple)
            other = [x for x in lits if x not in simple_set]
            parts = []
            if simple:
                parts.append(rf"(?<![{AW}-])(?:{trie_pattern(simple)})(?![{AW}-])")
            parts += [lit_pattern(x) for x in other]
            alts.append("(?P<lit>" + "|".join(parts) + ")")
        if "UUID" not in self.keep:
            alts.append(f"(?P<uuid>{UUID_RX})")
        if "MAC" not in self.keep:
            alts.append(f"(?P<mac>{MAC_RX})")
        if "IPV4" not in self.keep:
            alts.append(f"(?P<ip4>{IPV4_RX})")
        self.asn_rx = None
        if self.asn_map:
            asns = "|".join(re.escape(a) for a in sorted(self.asn_map, key=len, reverse=True))
            asn_pat = rf"(?<![{AW}.:-])(?:{asns})(?=:\d{{1,10}}(?![{AW}.]))"
            self.asn_rx = re.compile(asn_pat)
            alts.append(f"(?P<asnp>{asn_pat})")
        if "IPV6" not in self.keep:
            alts.append(f"(?P<ip6>{IPV6_RX})")
        self.gre = re.compile("|".join(alts)) if alts else None

    def _repl(self, m: re.Match) -> str:
        s = m.group(0)
        gi = m.re.groupindex
        if "lit" in gi and m.group("lit") is not None:
            if self._xml and in_xml_tag_name(m.string, m.start(), m.end()):
                return s                     # XML のタグ名（<server> など）は名前と同じでも置き換えない
            return self._hit(self.ent_by_orig[s])
        for g in ("email", "fqdn", "uuid", "mac", "ip4", "asnp", "ip6"):
            if g in gi and m.group(g) is not None:
                return getattr(self, "_m_" + g)(s, m.start())
        return s

    def _get_or_new(self, cat, val, pos, scope="global"):
        e = self.ent_by_orig.get(val)
        if e is None:
            e = self._new(cat, val, scope=scope, where=self._where(pos))
        return e

    def _m_email(self, s, pos):
        return self._hit(self._get_or_new("EMAIL", s, pos))

    def _m_fqdn(self, s, pos):
        low = s.lower()
        if any(low == d or low.endswith("." + d) for d in WHITELIST_DOMAINS):
            return s
        if s in self.ent_by_orig:
            return self._hit(self.ent_by_orig[s])
        doms = [e for e in self.ent_by_orig.values()
                if e.category == "DOMAIN" and s.endswith("." + e.original)]
        if doms:
            d = max(doms, key=lambda e: len(e.original))
            head = s[: -len(d.original) - 1]
            h = self.ent_by_orig.get(head)
            if h is None:
                if head.lower() in self.ignore_lower or head.lower() in COMMON_WORDS:
                    return head + "." + self._hit(d)
                h = self._new("HOST", head, where=self._where(pos))
            return self._hit(h) + "." + self._hit(d)
        first, _, rest = s.partition(".")
        h = self.ent_by_orig.get(first)
        if h is not None and h.category == "HOST" and rest:
            return self._hit(h) + "." + self._hit(self._get_or_new("DOMAIN", rest, pos))
        return self._hit(self._get_or_new("FQDN", s, pos))

    def _m_uuid(self, s, pos):
        return self._hit(self._get_or_new("UUID", s, pos))

    def _m_mac(self, s, pos):
        e = self.mac_entries.get(s)
        if e:
            return self._hit(e)
        hexs = re.sub(r"[^0-9A-Fa-f]", "", s).lower()
        v = int(hexs, 16)
        if v == 0 or v == 0xFFFFFFFFFFFF or (v >> 40) & 1:   # 全0・ブロードキャスト・マルチキャスト
            return s
        upper = any(ch in "ABCDEF" for ch in s)   # 大文字の表記なら大文字で（表記が違えば別のマスク値になる）
        n = 0
        while True:
            d = hmac.new(self.ipa.key, f"mac|{hexs}|{n}".encode(), hashlib.sha256).digest()[:6]
            nb = bytes([(d[0] & 0xFC) | 0x02]) + d[1:]
            newhex = nb.hex()
            out, i = [], 0
            for ch in s:
                if ch in "0123456789abcdefABCDEF":
                    c = newhex[i]
                    out.append(c.upper() if upper else c)
                    i += 1
                else:
                    out.append(ch)
            masked = "".join(out)
            if masked not in self.masked_set and newhex not in self.corpus_macs:
                break
            n += 1
        return self._hit(self._new("MAC", s, masked, where=self._where(pos)))

    def _m_ip(self, ver, s, pos):
        cat = "IPV4" if ver == 4 else "IPV6"
        e = self.ip_entries.get((cat, s))
        if e:
            return self._hit(e)
        try:
            x = int(ipaddress.ip_address(s))
        except ValueError:
            return self.asn_rx.sub(lambda m: self._hit(self.asn_map[m.group(0)]), s) if self.asn_rx else s
        if self.ipa.is_pass(ver, x):
            return s
        y = self.ip_val[ver].get(x)
        if y is None:
            y = self.ipa.mask(ver, x, self.used_ip[ver])
        masked = self.ipa.v4_text(y, self.ip_letters) if ver == 4 else str(ipaddress.IPv6Address(y))
        if ver == 6 and any(ch in "ABCDEF" for ch in s):
            masked = masked.upper()          # 大文字の表記は大文字で（同じアドレスの別の表記を区別して戻せる）
        return self._hit(self._new(cat, s, masked, where=self._where(pos)))

    def _m_ip4(self, s, pos):
        return self._m_ip(4, s, pos)

    def _m_ip6(self, s, pos):
        return self._m_ip(6, s, pos)

    def _m_asnp(self, s, pos):
        return self._hit(self.asn_map[s])

    def _sub_range(self, text, start, end):
        if self.gre is None or start >= end:
            return text[start:end]
        out, last = [], start
        for m in self.gre.finditer(text, start, end):
            out.append(text[last:m.start()])
            out.append(self._repl(m))
            last = m.end()
        out.append(text[last:end])
        return "".join(out)

    def apply(self, fname: str) -> str:
        text, spans = self.plans[fname]
        self._ctx = (fname, self._line_starts(text))
        self._xml = looks_like_xml(text)
        out, pos = [], 0
        for s, e, cat, val in spans:
            out.append(self._sub_range(text, pos, s))
            if cat in SPAN_ONLY:
                out.append(self._hit(self.span_entries[(cat, val)]))
            else:
                out.append(self._hit(self.ent_by_orig[val]))
            pos = e
        out.append(self._sub_range(text, pos, len(text)))
        return "".join(out)

    def mask_in_name(self, base: str, label: str) -> str:
        """ファイル名に含まれる固有情報（ホスト名・IP など）も置き換える。AI にはファイル名も見えるため。"""
        self._ctx = (f"{label}（ファイル名）", None)
        if "IPV4" not in self.keep:
            base = re.sub(rf"(?<![\d.]){IPV4_CORE}(?![\d]|\.\d)",
                          lambda m: self._m_ip(4, m.group(0), 0), base)
        by_low: dict[str, Entry] = {}
        for e in sorted(self.ent_by_orig.values(), key=lambda e: len(e.original), reverse=True):
            if e.scope == "global" and len(e.original) >= 4 and e.category != "UUID":
                by_low.setdefault(e.original.lower(), e)
        if by_low:
            rx = re.compile("|".join(re.escape(o) for o in by_low), re.I)
            base = rx.sub(lambda m: by_low[m.group(0).lower()].masked, base)
        return base

    def to_mapping(self) -> dict:
        d = dict(self.map)
        d["updated"] = datetime.now().isoformat(timespec="seconds")
        d["networks"] = sorted(self.ipa.networks)
        d["counters"] = self.counters
        d["entries"] = [asdict(e) for e in self.entries]
        return d


# ---------------------------------------------------------------------------
# 復元処理
# ---------------------------------------------------------------------------
class Unmasker:
    """マスク値の「形」に一致するトークンを探し、対応表で元の値に戻す。"""

    def __init__(self, mapping: dict, derive_ips: bool = False):
        self.ipa = anonymizer_from_mapping(mapping)
        self.ip_letters = mapping.get("ipv4_style") == "letters"
        self.derive = derive_ips
        self.rev: dict[str, str] = {}
        self.rev_ip: dict[tuple, str] = {}
        self.rev_mac: dict[str, str] = {}
        self.rev_exact: dict[str, str] = {}     # IP・MAC は、まず表記どおりのマスク値で探す
        for e in mapping.get("entries", []):
            c, o, m = e["category"], e["original"], e["masked"]
            if c in ("IPV4", "IPV6"):
                ver = 4 if c == "IPV4" else 6
                self.rev_ip.setdefault((ver, ip_value(ver, m)), o)
                self.rev_exact.setdefault(m, o)
            elif c == "MAC":
                self.rev_mac.setdefault(re.sub(r"[^0-9a-f]", "", m.lower()), o)
                self.rev_exact.setdefault(m, o)
            else:
                self.rev.setdefault(m, o)
        l4 = f"|(?P<l4>{IPV4L_RX})" if self.ip_letters else ""
        self.rx = re.compile(f"(?P<tok>{MASKED_TOKEN_RX})|(?P<mac>{MAC_RX})"
                             f"|(?P<u4>{IPV4_RX}){l4}|(?P<u6>{IPV6_RX})")
        self.unknown: list[tuple[str, str]] = []

    def _repl(self, m):
        s = m.group(0)
        if m.group("tok") is not None:
            return self.rev.get(s, s)
        if s in self.rev_exact:
            return self.rev_exact[s]
        if m.group("mac") is not None:
            return self.rev_mac.get(re.sub(r"[^0-9a-f]", "", s.lower()), s)
        lettered = self.ip_letters and m.group("l4") is not None
        ver = 4 if (m.group("u4") is not None or lettered) else 6
        try:
            y = ip_value(ver, s)
        except ValueError:
            return s
        if lettered and {i for i, p in enumerate(s.split(".")) if not p.isdigit()} != self.ipa.v4_letter_octets(y):
            return s                     # 英字の位置が合わないもの（ab.cd.ef.gh などの単語）は IP ではない
        o = self.rev_ip.get((ver, y))
        if o is not None:
            return o
        if self.ipa.is_pass(ver, y):
            return s
        if self.derive:
            x = self.ipa.unmask(ver, y)
            orig = str(ipaddress.IPv4Address(x) if ver == 4 else ipaddress.IPv6Address(x))
            self.unknown.append((s, orig))
            return orig
        self.unknown.append((s, ""))
        return s

    def unmask(self, text: str) -> str:
        return self.rx.sub(self._repl, text)

    def restore_in_name(self, base: str) -> str:
        """ファイル名に含まれるマスク値（HOST-0001 など）を元に戻す。"""
        def ip(m):
            return self.rev_ip.get((4, ip_value(4, m.group(0))), m.group(0))
        base = re.sub(rf"(?<![\d.]){IPV4_CORE}(?![\d]|\.\d)", ip, base)
        if self.ip_letters:
            base = re.sub(IPV4L_RX, ip, base)
        base = re.sub(MASKED_TOKEN_RX, lambda m: self.rev.get(m.group(0), m.group(0)), base)
        return re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", base)   # ファイル名に使えない文字は _ に


# ---------------------------------------------------------------------------
# 入出力
# ---------------------------------------------------------------------------
def read_text(path: Path) -> tuple[str, str]:
    data = path.read_bytes()
    encs = ["utf-8-sig"] if data.startswith(b"\xef\xbb\xbf") else ["utf-8"]
    for enc in encs + ["cp932", "euc-jp"]:
        try:
            return data.decode(enc), enc
        except UnicodeDecodeError:
            continue
    return data.decode("latin-1"), "latin-1"


def write_text(path: Path, text: str, enc: str) -> None:
    try:
        data = text.encode(enc)
    except UnicodeEncodeError:
        data = text.encode("utf-8")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


WORD_CATEGORIES = ["HOST", "DOMAIN", "FQDN", "EMAIL", "USER", "SERIAL", "NAME"]   # rules.json の words に書ける種類
MAP_FILENAME = "mask_map.json"
MAP_CSV_FILENAME = "mask_map.csv"


def split_ext(name: str) -> tuple[str, str]:
    """'router1.ai.txt' → ('router1.ai', '.txt')。'10.1.1.1' のような名前は拡張子なしとして扱う。"""
    m = re.search(r"\.[A-Za-z][A-Za-z0-9]{0,9}$", name)
    return (name[:m.start()], m.group()) if m else (name, "")


def has_tag(name: str, tag: str) -> bool:
    base, _ = split_ext(name)
    return base.endswith("." + tag) or f".{tag}." in name


def disp(p: Path) -> str:
    """画面表示用のパス（今いるフォルダからの相対パス）。"""
    try:
        r = os.path.relpath(p)
    except ValueError:          # Windows でドライブが違う場合
        return str(p)
    return str(p.resolve()) if r.startswith("..") else r


def q(s: str) -> str:
    return f'"{s}"' if " " in s else s


def expand_inputs(patterns: list[str]) -> list[Path]:
    """*.cfg のような指定を展開する（Windows のコマンドプロンプトでも使えるように）。"""
    files: list[Path] = []
    for pat in patterns:
        if any(ch in pat for ch in "*?[") and not Path(pat).exists():
            hits = [Path(h) for h in sorted(glob.glob(pat)) if Path(h).is_file()]
            if not hits:
                raise SystemExit(f"エラー: 「{pat}」に一致するファイルがありません")
            files += hits
        else:
            p = Path(pat)
            if not p.is_file():
                raise SystemExit(f"エラー: ファイルが見つかりません: {pat}")
            files.append(p)
    seen, out = set(), []
    for f in files:
        if f.resolve() not in seen:
            seen.add(f.resolve())
            out.append(f)
    return out


def looks_like_xml(text: str) -> bool:
    """XML のファイルか（Huawei の <HOSTNAME> プロンプトで始まるファイルは除く）。"""
    return bool(re.match(r"\s*<\?xml", text)
                or (re.match(r"\s*<[A-Za-z][\w.:-]*[\s/>]", text) and "</" in text))


def in_xml_tag_name(text: str, s: int, e: int) -> bool:
    """text[s:e] が XML のタグ名（<server> や </server-profile> の server）の中にあるか。"""
    i = text.rfind("<", 0, s)
    if i < 0:
        return False
    head = text[i + 1:s]
    if head.startswith("/"):
        head = head[1:]
    return (re.fullmatch(r"[\w.:-]*", head) is not None
            and re.match(r"[\w.:-]*[\s/>]", text[e:e + 256]) is not None)


def xml_error(text: str) -> str | None:
    """XML として読めなければ、その理由を返す（XML でないファイルは None）。"""
    if not re.match(r"\s*(?:<\?xml|<[A-Za-z])", text):
        return None
    import xml.etree.ElementTree as ET
    try:
        ET.fromstring(text.encode("utf-8"))
        return None
    except ET.ParseError as ex:
        return str(ex)


def unique_path(dst: Path, used: set) -> Path:
    """同じ実行の中で出力ファイル名が重なったら、_2, _3 … を付けて上書きを防ぐ。"""
    base, ext = split_ext(dst.name)
    cand, n = dst, 1
    while cand.resolve() in used:
        n += 1
        cand = dst.with_name(f"{base}_{n}{ext}")
    used.add(cand.resolve())
    return cand


def _write_private(path: Path, write, encoding: str) -> None:
    """一時ファイルに書いてから置き換える（途中で止まっても前の対応表が壊れない）。
    元の値やパスワードが入るので、Mac / Linux では自分だけが読める権限にする。"""
    tmp = path.with_name(path.name + ".tmp")
    try:
        with tmp.open("w", encoding=encoding, newline="") as f:
            write(f)
        if os.name != "nt":
            os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()


def save_mapping(mapping: dict, json_path: Path) -> Path:
    json_path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(mapping, ensure_ascii=False, indent=1)
    _write_private(json_path, lambda f: f.write(text), "utf-8")
    csv_path = json_path.with_suffix(".csv")
    order = {c: i for i, c in enumerate(CATEGORIES)}
    rows = sorted(mapping["entries"], key=lambda e: (order.get(e["category"], 99), e["masked"]))
    scope_jp = {"global": "ファイル全体", "local": "見つかった箇所のみ", "span": "見つかった箇所のみ"}

    def write_csv(f):
        w = csv.writer(f)
        w.writerow(["種類", "種類の説明", "元の値", "マスク後の値", "置き換えた範囲",
                    "置き換えた回数（累計）", "最初に見つかった場所"])
        for e in rows:
            w.writerow([e["category"], CATEGORIES.get(e["category"], ""), e["original"],
                        e["masked"], scope_jp.get(e["scope"], e["scope"]), e["count"],
                        e["first_seen"]])

    try:
        _write_private(csv_path, write_csv, "utf-8-sig")
    except OSError as ex:
        print(f"[注意] {csv_path} を保存できませんでした（{ex.strerror or ex}）。"
              f"Excel などで開いている場合は閉じてください。{json_path.name} は保存したので、元に戻す作業はできます。")
    return csv_path


def leak_check(masker: Masker, results: list, limit: int = 20) -> list[str]:
    """マスク後のテキストに元の値が残っていないか確認する。"""
    skip = {"IPV4", "IPV6", "MAC", "ASN", "UUID"}
    targets = {e.original: e for e in masker.entries
               if e.category not in skip and e.scope != "local" and len(e.original) >= 4}
    if not targets:
        return []
    # 境界なしの部分一致で探す（例: TKY-SW01_backup のように別の語に埋もれた値も報告する）
    rx = re.compile(trie_pattern(targets))
    found, seen = [], set()
    for fname, masked_text in results:
        starts = Masker._line_starts(masked_text)
        xml = looks_like_xml(masked_text)
        for m in rx.finditer(masked_text):
            if (fname, m.group(0)) in seen:
                continue
            if xml and in_xml_tag_name(masked_text, m.start(), m.end()):
                continue
            seen.add((fname, m.group(0)))
            e = targets[m.group(0)]
            ln = bisect.bisect_right(starts, m.start())
            found.append(f"    {fname} の {ln} 行目: [{e.category}] 「{e.original[:40]}」")
            if len(found) >= limit:
                return found
    return found


def parse_categories(values) -> set[str]:
    """'DESC,ASN' や ['DESC', 'ASN'] を種類の集合にする。"""
    if not values:
        return set()
    if isinstance(values, str):
        values = values.split(",")
    cats = {str(c).strip().upper() for c in values if str(c).strip()}
    bad = cats - set(CATEGORIES)
    if bad:
        raise SystemExit(f"エラー: 「{', '.join(sorted(bad))}」という種類はありません。"
                         f"指定できる種類: {', '.join(CATEGORIES)}")
    return cats


def load_rules(path: str | None) -> dict:
    if not path:
        return {}
    p = Path(path)
    if not p.is_file():
        raise SystemExit(f"エラー: ルールファイルが見つかりません: {path}")
    try:
        rules = json.loads(p.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as ex:
        raise SystemExit(f"エラー: {path} の {ex.lineno} 行目の書き方に誤りがあります（{ex.msg}）")
    if not isinstance(rules, dict):
        raise SystemExit(f"エラー: {path} は {{ }} で囲んだ形で書いてください（README の rules.json の例を参照）")
    words = rules.get("words", {})
    if not isinstance(words, dict):
        raise SystemExit(f'エラー: {path} の words は {{"NAME": ["語1", "語2"]}} の形で書いてください')
    for cat, ws in words.items():
        if str(cat).upper() not in WORD_CATEGORIES:
            raise SystemExit(f"エラー: {path} の words に「{cat}」は書けません。書ける種類: {', '.join(WORD_CATEGORIES)}"
                             f"（パスワードや説明文の中の語も NAME に書いてください）")
        if not isinstance(ws, list) or not all(isinstance(w, str) for w in ws):
            raise SystemExit(f'エラー: {path} の words の「{cat}」は ["語1", "語2"] のように [ ] で囲んで書いてください')
    for key in ("ignore", "patterns"):
        if not isinstance(rules.get(key, []), list):
            raise SystemExit(f'エラー: {path} の {key} は ["…", "…"] のように [ ] で囲んで書いてください')
    for item in rules.get("patterns", []):
        rx = item.get("regex", "") if isinstance(item, dict) else item
        try:
            groups = re.compile(rx).groupindex
        except (re.error, TypeError) as ex:
            raise SystemExit(f"エラー: {path} の patterns の正規表現に誤りがあります: {rx}（{ex}）")
        if not any(group_category(g) for g in groups):
            raise SystemExit(f"エラー: {path} の patterns の正規表現に、(?P<SERIAL>…) のような"
                             f"種類の名前のグループがありません: {rx}")
    return rules


def cmd_mask(args) -> int:
    inputs = []
    for p in expand_inputs(args.inputs):
        if has_tag(p.name, "masked") or p.name in (MAP_FILENAME, MAP_CSV_FILENAME):
            print(f"（対象外）{disp(p)}: マスク済みのファイルと対応表はマスクしません")
        elif has_tag(p.name, "ai") or has_tag(p.name, "restored"):
            print(f"（対象外）{disp(p)}: AI の回答（.ai.）と元に戻したファイル（.restored.）はマスクしません")
        else:
            inputs.append(p)
    if not inputs:
        raise SystemExit("エラー: マスクするファイルがありません")

    rules = load_rules(args.rules)
    no_mask = parse_categories(args.no_mask) | parse_categories(
        list(rules.get("no_mask", [])) + list(rules.get("keep", [])))
    outdir = Path(args.out_dir) if args.out_dir else None
    map_path = Path(args.map) if args.map else (outdir or inputs[0].parent) / MAP_FILENAME
    reused = map_path.exists()
    style = "letters" if args.ip_letters else "digits"
    mapping = load_mapping(map_path) if reused else new_mapping(args.ipv4_host_bits, args.ipv6_host_bits, style)
    if reused and mapping.get("ipv4_style", "digits") != style:
        now = "英字" if mapping.get("ipv4_style") == "letters" else "数字"
        print(f"（お知らせ）既存の対応表 {disp(map_path)} は IPv4 アドレスを{now}の形式でマスクしているため、"
              f"{now}の形式で続けます。\n  形式を変えるときは、--map で別の対応表を指定してください。")

    loaded = [(p, *read_text(p)) for p in inputs]
    corpus = "\n".join(t for _, t, _ in loaded) + "\n" + "\n".join(p.name for p in inputs)
    masker = Masker(mapping, no_mask, rules, corpus)
    for p, text, _ in loaded:
        masker.collect(disp(p), text)
    masker.finalize()

    results, used = [], set()
    for p, text, enc in loaded:
        masked = masker.apply(disp(p))
        base, ext = split_ext(p.name)
        mbase = masker.mask_in_name(base, disp(p))
        dst = unique_path((outdir or p.parent) / f"{mbase}.masked{ext}", used)
        write_text(dst, masked, enc)
        results.append((p, text, masked, dst, mbase != base))
    new_map = masker.to_mapping()
    csv_path = save_mapping(new_map, map_path)

    print("\n[マスク完了]")
    if reused:
        print(f"  既存の対応表 {disp(map_path)} を引き継ぎました（前回と同じ値は同じマスク値になります）")
    for p, _, _, dst, renamed in results:
        note = "　※ファイル名の固有情報もマスク" if renamed else ""
        print(f"  {disp(p)}  →  {disp(dst)}{note}")
    print(f"  対応表: {disp(map_path)}、{disp(csv_path)}")

    print("\n[マスクした件数]  置き換えた箇所 / 対応表に追加した値")
    for c, desc in CATEGORIES.items():
        n, k = masker.run_counts.get(c, 0), masker.run_new.get(c, 0)
        if n or k:
            print(f"  {c:<7}{n:>6} 箇所 / {k:>4} 件   {desc}")

    if not args.no_check:
        print("\n[確認]")
        unm = Unmasker(new_map)
        for p, text, masked, dst, _ in results:
            if xml_error(text) is None and xml_error(masked) is not None:
                print(f"  [NG] {disp(dst)}: マスクしたら XML として読めなくなりました（{xml_error(masked)}）")
            back = unm.unmask(masked)
            if back == text:
                print(f"  [OK] {disp(dst)}: 元に戻すと、{disp(p)} と完全に一致します")
                continue
            for i, (x, y) in enumerate(zip(text.splitlines(), back.splitlines()), 1):
                if x != y:
                    print(f"  [NG] {disp(dst)}: 元に戻した結果が {i} 行目で一致しません"
                          f"\n         元のファイル: {x}\n         元に戻した結果: {y}")
                    break
        leaks = leak_check(masker, [(disp(dst), masked) for _, _, masked, dst, _ in results])
        if leaks:
            print("  [要確認] マスクしたファイルに、元の値が残っている可能性があります（目で確認してください）:")
            print("\n".join(leaks))
        else:
            print("  [OK] マスクしたファイルに、見つけた固有情報は残っていません")

    p0, _, _, dst0, _ = results[0]
    ai_file = dst0.parent / f"{split_ext(p0.name)[0]}.ai.txt"
    print("\n[次にやること]")
    print(f"  1. AI に渡す: {'、'.join(disp(r[3]) for r in results)}")
    print(f"     （{map_path.name} と {csv_path.name} は AI に渡さないでください）")
    print(f"  2. AI の回答を「{disp(ai_file)}」などの名前で保存する")
    print(f"  3. 元に戻す: python confmask.py restore {q(disp(ai_file))}")
    if map_path.parent.resolve() != ai_file.parent.resolve():
        print(f"     （対応表が別のフォルダにあるため、--map {q(disp(map_path))} も付けてください）")
    print("\n[注意] 自動では見つけられない固有情報もあります。AI に渡す前に、マスクしたファイルを目で確認してください。")
    print("       見落としがあれば rules.json に追加して、もう一度 mask を実行してください（README 参照）。")
    return 0


def find_map(p: Path, explicit: str | None) -> Path:
    if explicit:
        mp = Path(explicit)
        if not mp.is_file():
            raise SystemExit(f"エラー: 対応表が見つかりません: {explicit}")
        return mp
    cands = list(dict.fromkeys([p.parent / MAP_FILENAME, Path(MAP_FILENAME)]))
    for c in cands:
        if c.is_file():
            return c
    raise SystemExit(
        f"エラー: 対応表 {MAP_FILENAME} が見つかりません。\n"
        f"  探した場所: {'、'.join(str(c.resolve()) for c in cands)}\n"
        f"  AI の回答ファイルを mask を実行したフォルダに保存するか、--map で対応表を指定してください。\n"
        f"  例: python confmask.py restore {q(disp(p))} --map C:\\work\\{MAP_FILENAME}")


def cmd_restore(args) -> int:
    outdir = Path(args.out_dir) if args.out_dir else None
    cache: dict[Path, Unmasker] = {}
    print("\n[復元]")
    done, used = 0, set()
    for p in expand_inputs(args.inputs):
        if has_tag(p.name, "restored") or p.name in (MAP_FILENAME, MAP_CSV_FILENAME):
            print(f"（対象外）{disp(p)}: 復元済みのファイルと対応表は処理しません")
            continue
        mp = find_map(p, args.map)
        if mp.resolve() not in cache:
            cache[mp.resolve()] = Unmasker(load_mapping(mp), derive_ips=args.restore_new_ips)
        unm = cache[mp.resolve()]
        text, enc = read_text(p)
        unm.unknown = []
        restored = unm.unmask(text)
        base, ext = split_ext(p.name)
        rbase = unm.restore_in_name(base)
        rbase = rbase.replace(".masked", ".restored", 1) if ".masked" in rbase else rbase + ".restored"
        dst = unique_path((outdir or p.parent) / f"{rbase}{ext}", used)
        write_text(dst, restored, enc)
        done += 1
        print(f"  {disp(p)}  →  {disp(dst)}　（対応表: {disp(mp)}）")
        if unm.unknown:
            uniq = list(dict.fromkeys(unm.unknown))
            if args.restore_new_ips:
                print("    対応表にない IP アドレスを、元のアドレス体系に計算して戻しました（正しいか確認してください）:")
                for s, o in uniq[:50]:
                    print(f"      {s}  →  {o}")
            else:
                print("    [確認] 対応表にない IP アドレスがあります（AI が新しく書いた値の可能性があるため、そのまま残しています）:")
                for s, _ in uniq[:50]:
                    print(f"      {s}")
                print("    AI がマスク後のアドレス体系で書いた IP を元の体系に戻すには、--restore-new-ips を付けて実行してください。")
    if not done:
        raise SystemExit("エラー: 元に戻すファイルがありません")
    return 0


class JpHelpFormatter(argparse.RawDescriptionHelpFormatter):
    # 全角文字で桁がずれないよう、説明はオプション名の次の行に表示する
    def __init__(self, prog, indent_increment=2, max_help_position=6, width=None):
        super().__init__(prog, indent_increment, max_help_position, width)

    def add_usage(self, usage, actions, groups, prefix=None):
        return super().add_usage(usage, actions, groups, "使い方: " if prefix is None else prefix)


QUICK_USAGE = """confmask - コンフィグのマスク／復元ツール

  マスクする:  python confmask.py mask router1.cfg
               → router1.masked.cfg（AI に渡すファイル）と mask_map.json（対応表）ができます

  元に戻す:    python confmask.py restore router1.ai.txt
               → router1.ai.restored.txt（元の値に戻したファイル）ができます

  オプションの説明:  python confmask.py mask --help
                     python confmask.py restore --help
  詳しい使い方は README.md を参照してください。
"""

MASK_EXAMPLES = """例:
  python confmask.py mask router1.cfg
  python confmask.py mask router1.cfg fw1.conf          複数のファイルを共通の対応表でマスク
  python confmask.py mask *.cfg                         フォルダ内の .cfg をまとめてマスク
  python confmask.py mask router1.cfg --no-mask DESC    説明文（description など）は残す
  python confmask.py mask router1.cfg --rules rules.json

種類: """ + ", ".join(CATEGORIES)

RESTORE_EXAMPLES = """例:
  python confmask.py restore router1.ai.txt
  python confmask.py restore router1.ai.txt --restore-new-ips
  python confmask.py restore C:\\Users\\me\\Downloads\\router1.ai.txt --map C:\\work\\mask_map.json"""


def _parser(sub, name, **kw):
    p = sub.add_parser(name, add_help=False, formatter_class=JpHelpFormatter, **kw)
    p._positionals.title = "指定するもの"
    p._optionals.title = "オプション"
    p.add_argument("-h", "--help", action="help", help="この説明を表示する")
    return p


def bits_arg(lo: int, hi: int):
    """--ipv4-host-bits などの値の確認（範囲外だとアドレスがマスクされなくなるため）。"""
    def conv(s: str) -> int:
        try:
            v = int(s)
        except ValueError:
            raise argparse.ArgumentTypeError(f"{lo}〜{hi} の整数で指定してください")
        if not lo <= v <= hi:
            raise argparse.ArgumentTypeError(f"{lo}〜{hi} の整数で指定してください（指定された値: {v}）")
        return v
    return conv


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="python confmask.py", add_help=False,
                                 formatter_class=JpHelpFormatter,
                                 description="コンフィグのマスク／復元ツール")
    ap._positionals.title = "コマンド"
    ap._optionals.title = "オプション"
    ap.add_argument("-h", "--help", action="help", help="この説明を表示する")
    ap.add_argument("--version", action="version", version=f"confmask {__version__}",
                    help="バージョンを表示する")
    sub = ap.add_subparsers(dest="cmd", metavar="{mask,restore}")

    m = _parser(sub, "mask", help="コンフィグをマスクする",
                description="コンフィグをマスクして <元の名前>.masked.<拡張子> を作り、"
                            "対応表 mask_map.json に置き換えた値を記録します。",
                epilog=MASK_EXAMPLES)
    m.add_argument("inputs", nargs="+", metavar="コンフィグファイル",
                   help="マスクするファイル（複数指定や *.cfg のような指定もできます）")
    m.add_argument("--no-mask", metavar="種類",
                   help="マスクしない種類をカンマ区切りで指定（例: DESC,ASN）")
    m.add_argument("--rules", metavar="ファイル",
                   help="自動で見つからない固有名称などを書いたルールファイル（例: rules.json）")
    m.add_argument("--map", metavar="ファイル",
                   help="対応表のファイル（省略時: コンフィグと同じフォルダの mask_map.json。既にあれば引き継ぐ）")
    m.add_argument("--out-dir", metavar="フォルダ",
                   help="作ったファイルの保存先（省略時: コンフィグと同じフォルダ）")
    m.add_argument("--ipv4-host-bits", type=bits_arg(0, 8), default=8, metavar="ビット数",
                   help="IPv4 の末尾で置き換えずに残すビット数 0〜8（省略時: 8 = 最後の数字はそのまま）")
    m.add_argument("--ipv6-host-bits", type=bits_arg(0, 64), default=16, metavar="ビット数",
                   help="IPv6 の末尾で置き換えずに残すビット数 0〜64（省略時: 16）")
    m.add_argument("--ip-letters", action="store_true",
                   help="IPv4 アドレスの置き換えた部分を英字で書く（例: 10.1.1.24 → 10.dk.bf.24。"
                        "マスクしたことが一目で分かる。AI はアドレスの計算ができなくなる）")
    m.add_argument("--no-check", action="store_true", help="マスク後の確認を省略する")
    # 以前のオプション名（互換用・ヘルプには出さない）
    m.add_argument("-o", "--outdir", dest="out_dir", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    m.add_argument("-m", dest="map", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    m.add_argument("-r", dest="rules", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    m.add_argument("-k", "--keep", dest="no_mask", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    m.set_defaults(func=cmd_mask)

    r = _parser(sub, "restore", aliases=["unmask"], help="AI の回答などを元の値に戻す",
                description="マスク後の値（HOST-0001 など）を元の値に戻して "
                            "<元の名前>.restored.<拡張子> を作ります。\n"
                            "対応表は、ファイルと同じフォルダの mask_map.json を自動で使います。",
                epilog=RESTORE_EXAMPLES)
    r.add_argument("inputs", nargs="+", metavar="ファイル",
                   help="元に戻すファイル（AI の回答を保存したものなど）")
    r.add_argument("--map", metavar="ファイル",
                   help="対応表のファイル（省略時: ファイルと同じフォルダの mask_map.json）")
    r.add_argument("--out-dir", metavar="フォルダ",
                   help="作ったファイルの保存先（省略時: ファイルと同じフォルダ）")
    r.add_argument("--restore-new-ips", action="store_true",
                   help="対応表にない IP アドレス（AI が新しく書いたもの）も、元のアドレス体系に計算して戻す")
    r.add_argument("-o", "--outdir", dest="out_dir", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    r.add_argument("-m", dest="map", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    r.add_argument("--derive-ips", dest="restore_new_ips", action="store_true",
                   default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    r.set_defaults(func=cmd_restore)
    return ap


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")     # 表示できない文字があっても止まらないように
        except (AttributeError, ValueError):
            pass
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        print(QUICK_USAGE)
        return 0
    if argv[0] not in ("mask", "restore", "unmask") and not argv[0].startswith("-"):
        print(f"エラー: 最初に mask（マスクする）か restore（元に戻す）を指定してください。\n"
              f"  例: python confmask.py mask {q(argv[0])}\n")
        print(QUICK_USAGE)
        return 2
    args = build_parser().parse_args(argv)
    if not getattr(args, "func", None):
        print(QUICK_USAGE)
        return 0
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

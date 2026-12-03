# confmask — コンフィグのマスク／復元ツール

AI にコンフィグを見せる前に、ホスト名・IP アドレス・ユーザ名などの固有情報を別の値に置き換え（**マスク**）、
AI の回答を元の値に戻す（**復元**）ためのツールです。

- Python 3.8 以上があれば動きます（追加のインストールは不要です）
- Windows で `python` が見つからないと表示される場合は、`python` を `py` に読み替えてください
- このページのコマンドは Windows の例です。Mac / Linux では、フォルダ名を自分のものに、`\` を `/` に読み替えてください
- `confmask.py` を別のフォルダに置いた場合は、`python C:\tools\confmask.py mask router1.cfg` のように場所を付けて実行します

## 対応メーカーと機種

| メーカー | 対応シリーズ・機種 | マスクできる形式 |
|---|---|---|
| Cisco | IOS / IOS-XE / NX-OS / ASA | `show running-config` |
| Fortinet | FortiGate | `show full-configuration`・バックアップの .conf |
| Palo Alto Networks | PA シリーズ・VM シリーズ（PAN-OS） | XML、set 形式、`{ }` 形式、`show system info` |
| Juniper Networks | SRX / EX / MX など（Junos） | 階層形式、set 形式 |
| Huawei / H3C | AR / USG / S シリーズ、H3C MSR / S シリーズ | `display current-configuration` |
| 富士通（エフサステクノロジーズ） | Si-R / SR-S / SR-X / SR-M | `show candidate-config`・`show running-config` |
| ヤマハ | RTX / NVR / FWX / vRX（ルーター・ファイアウォール）、SWX（スイッチ） | `show config`、`show running-config`、`show environment` |
| NEC（NECプラットフォームズ） | UNIVERGE IX（ルーター）、UNIVERGE QX（スイッチ） | `show running-config`、`show current-configuration` |
| 古河電気工業 | FITELnet F70 / F71 / F200 / F220 / F221 / F2200 など | `show running-config` |
| バッファロー | 法人向け VPN ルーター VR-U500X | CLI のコマンド（設定を入力したコマンドやログ） |
| アライドテレシス | AlliedWare Plus（AR4050S / AR3050S / x シリーズなど）、AlliedWare（CentreCOM AR450S / AR260S などの旧機種） | `show running-config`、旧機種の設定スクリプト（.cfg） |
| Arista Networks | 7000 シリーズなど（EOS） | `show running-config`、`show version` |
| HPE Aruba Networking | AOS-CX（CX 6000 / 6300 / 8000 など）、AOS-Switch（2930F など。旧 ProCurve） | `show running-config` |
| アラクサラネットワークス | AX シリーズ | `show running-config` |
| APRESIA Systems（旧 日立電線） | ApresiaNP シリーズ（AEOS-NP）、Apresia13000 / 3400 / 5400 シリーズ（AEOS） | `show running-config` |
| Check Point | Quantum / Gaia OS | clish の `show configuration`（ファイアウォールのルールは SmartConsole で管理するため対象外） |
| SonicWall | TZ / NSa シリーズ（SonicOS 6.5 / 7） | `show current-config` |
| Sophos | Sophos Firewall（XGS / XG） | 設定のエクスポート（API の Entities.xml） |
| WatchGuard | Firebox（Fireware） | 設定ファイル（config.xml） |
| IIJ | SEIL シリーズ | `show config` |
| センチュリー・システムズ | FutureNet NXR / WXR / VXR シリーズ | `show config` |
| F5 | BIG-IP | `tmsh list` の表示、bigip.conf |
| A10 Networks | Thunder（ACOS） | `show running-config` |

- 上の表にない機器でも、IP アドレス・MAC アドレス・メールアドレス・FQDN と、`hostname` や `password` などのよくある書き方はマスクします。
  見落としがあれば `rules.json` に追加できます（「[自動で見つからない名前をマスクしたい](#自動で見つからない名前案件名拠点名顧客名などをマスクしたい)」参照）。
- 文字コード（UTF-8 / Shift_JIS / EUC-JP）と改行コード（CRLF / LF）は元のファイルと同じにします。

---

## 使い方（3 ステップ）

`C:\work` フォルダに、`confmask.py` とマスクしたいコンフィグ `router1.cfg` を置いた例で説明します。

```
C:\work
├─ confmask.py
└─ router1.cfg
```

### ステップ 1　マスクする

```
cd C:\work
python confmask.py mask router1.cfg
```

`router1.cfg` と同じフォルダに、次のファイルができます。

```
C:\work
├─ confmask.py
├─ router1.cfg           元のコンフィグ（変更されません）
├─ router1.masked.cfg    マスクしたコンフィグ     ← AI に渡すのはこれだけ
├─ mask_map.json         対応表（ステップ 3 で使う） ← AI に渡さない
└─ mask_map.csv          対応表を Excel で見る用     ← AI に渡さない
```

`router1.masked.cfg` の中は、次のように置き換わっています。

| router1.cfg（元） | router1.masked.cfg（マスク後） |
|---|---|
| `hostname TKY-CORE-SW01` | `hostname HOST-0001` |
| `enable secret 9 $9$abcDEFghiJKL$XyZ01…` | `enable secret 9 SECRET-0001` |
| `ip address 10.20.10.1 255.255.255.0` | `ip address 10.189.12.1 255.255.255.0` |
| `ip access-group ACL-SALES-IN in` | `ip access-group NAME-0001 in` |
| `description To TKY-DIST-SW02 Gi1/0/48 (東京本社 3F)` | `description DESC-0001` |

※ IP アドレスの置き換え先（この例では `10.189.…`）は、対応表を作るときにランダムに決まります。

画面には、作ったファイルと次にやることが表示されます（一部抜粋）。

```
[マスク完了]
  router1.cfg  →  router1.masked.cfg
  対応表: mask_map.json、mask_map.csv

[確認]
  [OK] router1.masked.cfg: 元に戻すと、router1.cfg と完全に一致します
  [OK] マスクしたファイルに、見つけた固有情報は残っていません

[次にやること]
  1. AI に渡す: router1.masked.cfg
     （mask_map.json と mask_map.csv は AI に渡さないでください）
  2. AI の回答を「router1.ai.txt」などの名前で保存する
  3. 元に戻す: python confmask.py restore router1.ai.txt
```

### ステップ 2　AI に渡して、回答を保存する

1. `router1.masked.cfg` を AI にアップロードして質問します。
2. AI の回答をメモ帳などに貼り付け、同じフォルダに `router1.ai.txt` という名前で保存します。
   （AI が修正後のコンフィグを返した場合は `router1.ai.cfg` のような名前でも構いません。
   名前に `.ai.` が入ったファイルは、`mask *.cfg` のようにまとめて指定してもマスクの対象になりません）

```
C:\work
├─ （ステップ 1 のファイル）
└─ router1.ai.txt        AI の回答（HOST-0001 などのマスク後の値で書かれている）
```

### ステップ 3　AI の回答を元に戻す

```
python confmask.py restore router1.ai.txt
```

同じフォルダの `mask_map.json` を自動で使って、元の値に戻したファイルを作ります。

```
C:\work
├─ （ステップ 1 のファイル）
├─ router1.ai.txt             AI の回答（マスク後の値のまま）
└─ router1.ai.restored.txt    元の値に戻した回答  ← これを読む
```

| router1.ai.txt（AI の回答） | router1.ai.restored.txt（元に戻した回答） |
|---|---|
| `HOST-0001 の Vlan10 (10.189.12.1/24) に適用している NAME-0001 は…` | `TKY-CORE-SW01 の Vlan10 (10.20.10.1/24) に適用している ACL-SALES-IN は…` |
| `SNMP コミュニティ SECRET-0006 は推測されやすいため…` | `SNMP コミュニティ AcmeR0nly は推測されやすいため…` |

---

## ファイル名の決まり

作るファイルには元のファイル名（`router1`）を先頭に付けるので、どのファイルから作ったかが分かります。

| ファイル | 作るのは | 中身 | AI に渡す |
|---|---|---|---|
| `router1.cfg` | あなた | 元のコンフィグ | × |
| `router1.masked.cfg` | ステップ 1（mask） | マスクしたコンフィグ | ○ |
| `mask_map.json` | ステップ 1（mask） | 対応表（元に戻すときに使う） | × |
| `mask_map.csv` | ステップ 1（mask） | 対応表（Excel で確認する用） | × |
| `router1.ai.txt` | あなた | AI の回答 | − |
| `router1.ai.restored.txt` | ステップ 3（restore） | 元の値に戻した AI の回答 | − |

対応表（`mask_map.json`）はフォルダに 1 つです。同じフォルダのコンフィグは、すべてこの対応表を使います。

---

## こんなときは

### 複数のコンフィグをまとめてマスクしたい

```
python confmask.py mask router1.cfg fw1.conf
```

`router1.masked.cfg` と `fw1.masked.conf` ができます。対応表 `mask_map.json` は 2 つで共通です。
たとえば `fw1.conf` の VPN 接続先 `203.0.113.10` は `router1.cfg` の WAN アドレスと同じなので、
どちらのファイルでも同じ値（例: `219.51.230.10`）に置き換わり、AI が装置間のつながりを読み取れます。

`*` を使って、フォルダ内のファイルをまとめて指定することもできます（Windows でも使えます）。

```
python confmask.py mask *.cfg
```

`router1.masked.cfg` のようなマスク済みのファイルは、自動で対象外になります。

### 後からコンフィグを追加したい

同じフォルダで実行すると、`mask_map.json` を引き継ぎます。

```
python confmask.py mask router2.cfg
```

`router1.cfg` と同じホスト名や IP アドレスは、`router1.masked.cfg` と同じ値に置き換わります。

### ファイル名にホスト名や IP アドレスが入っている

ファイル名も AI に見えるため、ファイル名の中の固有情報も自動でマスクします。

```
python confmask.py mask TKY-CORE-SW01.cfg
```

`HOST-0001.masked.cfg` ができます。AI の回答は `TKY-CORE-SW01.ai.txt` のように元の名前で保存して構いません。
`python confmask.py restore TKY-CORE-SW01.ai.txt` で `TKY-CORE-SW01.ai.restored.txt` ができます。

### Palo Alto のコンフィグをマスクしたい

Palo Alto（PAN-OS）のコンフィグは、次のどの取り出し方で保存したファイルでも、ほかの機器と同じコマンドでマスクできます。

| 取り出し方 | 保存されるファイル（サンプル） |
|---|---|
| Web 画面の Device > Setup > Operations で「Export named configuration snapshot」 | XML 形式（`samples\pa1.xml`） |
| CLI で `set cli config-output-format set` を実行してから `configure` → `show` の表示を保存 | set 形式（`samples\pa2.txt`） |
| CLI で `configure` → `show` の表示をそのまま保存 | `{ }` で囲まれた形式（`samples\pa3.txt`） |

```
python confmask.py mask pa1.xml
```

`pa1.masked.xml` ができます。XML の形はそのまま保つので、AI に XML として読ませることができます
（マスクしたあとも XML として読めるかを、自動で確認します）。

- アドレス・アドレスグループ・ゾーン・ルール・IKE ゲートウェイ・仮想ルータなどの名前は NAME、管理者とローカルユーザは USER としてマスクします
- `-AQ==` で始まる暗号化されたパスワードや事前共有鍵、パスワードのハッシュ（`phash`）は SECRET としてマスクします
- `ethernet1/1` や `tunnel.1` などのインターフェース名、`vsys1`、`default` などの既定の名前はそのまま残します

### 富士通（Si-R / SR-S / SR-X / SR-M）のコンフィグをマスクしたい

`show candidate-config` や `show running-config` の表示をテキストファイルに保存して、ほかの機器と同じコマンドでマスクします。
ターミナルのログのように、行の先頭に `#` のプロンプトが付いていても構いません。

```
python confmask.py mask sir1.txt
```

| 種類 | マスクするもの（例） |
|---|---|
| HOST | `sysname`、`snmp agent sysname`、`host 0 name` |
| NAME | `remote 1 name HQ-TOKYO` などの相手情報名・アクセスポイント名・テンプレート名、IKE の ID（`ike name local` / `ike name remote`）、VLAN 名、SSID |
| USER | `aaa 0 user 0 id`、PPPoE の認証 ID（`ppp auth send` の 1 つ目）、SNMPv3 のユーザ名 |
| SECRET | `password admin set`・`password user set` のパスワード、`aaa ... password`、IKE の事前共有鍵（`ike shared key text`）、PPPoE のパスワード、無線 LAN の事前共有キー（`wlan ... wpa psk text`）、`macauth password`、RADIUS の `secret`、`snmp manager` のコミュニティ名（`encrypted` 付きの暗号化された値も対象） |
| DESC | `ether`・`lan`・`wan`・`wlan`・`vlan` などの `description`、`snmp agent contact` / `snmp agent location` |
| ASN | `bgp as` / `bgp neighbor ... as` のパブリック AS 番号。`0.2914` のような asdot 表記は、表記を保ったまま置き換えます |
| DOMAIN | `proxydns domain` のワイルドカード（`*.corp.acme-tokyo.co.jp` → `*.domain0001.example`） |

- `password admin set` の `admin`、`password format common`、`password aaa 0` などのコマンドの単語は置き換えません
- 同じ AS 番号は、表記が違っても同じ番号に置き換えます。
  たとえば本社 Cisco の `router bgp 2914` は `4200000001`、Si-R の `bgp neighbor 0 as 0.2914` は `64086.59905`（asdot 表記の 4200000001）になり、
  AI が同じ AS だと判断できます
- `remote 0 name internet`、`remote 0 ap 0 name pppoe`、`remote 1 ap 0 name ipsec` のように、
  コマンドの単語と同じ一般的な名前はそのまま残します（`ipsec` を置き換えると `datalink type ipsec` のようなコマンドまで変わってしまうため）
- `vlan 40 name server` や `remote 1 name backup` のように英小文字と数字だけの名前は、名前を設定した行だけを置き換えます
  （`lan 0 ip dhcp service server` の `server` のようなコマンドの単語は置き換えません）

### ヤマハ（RTX / NVR / FWX / vRX / SWX）のコンフィグをマスクしたい

ルーター・ファイアウォール（RTX / NVR / FWX / vRX）は `show config`、スイッチ（SWX）は `show running-config` の表示をテキストファイルに保存して、ほかの機器と同じコマンドでマスクします。
`show environment` の表示（シリアル番号・装置 ID・MAC アドレス）が一緒に入っていても構いません。

```
python confmask.py mask rtx1.txt
```

| 種類 | マスクするもの（例） |
|---|---|
| HOST | `console prompt`、`snmp sysname`、プロンプト（`SPR-RTX1300#`）、`ip host` / `dns static` の名前、SWX の `hostname` |
| USER | `login user`、`user attribute`、PPPoE の認証 ID（`pp auth myname` の 1 つ目）、リモートアクセスのユーザ（`pp auth username`）、XAUTH / EAP の自分の ID（`ipsec ike xauth myname`・`ipsec ike eap myname`）、メールの `smtp-auth` / POP のユーザ、`snmpv3 usm user`、SWX の `username` / `snmp-server user` |
| SECRET | 上のユーザのパスワード、IKE の事前共有鍵（`ipsec ike pre-shared-key 1 text ...`）、`l2tp tunnel auth on` の鍵、BGP の鍵、RIP の認証キー（`ip lan1 rip auth key text ...`・16 進数の形式）、SNMP のコミュニティ（`snmp community read-only ...`・`snmp trap community`）、SWX の `password 8 ...`・RADIUS の `key` |
| NAME | IKE の ID（`ipsec ike local name` / `ipsec ike remote name`）、`tunnel multipoint local name`、FWX のポリシーのグループ名（`ip policy address group 101 name=...`）、VLAN 名（`vid=201 name=...`、SWX の `vlan 10 name ...`）、DHCP 予約の `text` 名 |
| DESC | `description lan1 ...`・`description pp ...`・`description tunnel ...`・`description 1 ...`、`snmp syslocation` / `snmp syscontact`、FWX の `pp name` / `provider lan2 name` |
| SERIAL | `show environment` の `serial=`・`Serial :`・`Device ID :`、DHCP 予約のクライアント ID（`dhcp scope bind 1 192.168.0.10 01 00 a0 de ...`） |
| ASN | `bgp neighbor 1 2914 ...` のパブリック AS 番号 |

- `description lan1 ...` の `lan1`、`pp`、`tunnel` のようなインタフェースの語は残し、その後ろの説明文だけを置き換えます
- `login user admin *` や `administrator password *` のように `*` で隠されたパスワードは、そのまま残します
- `ipsec ike local name 1 l2tpv3` のように、IKE の ID がコマンドの単語と同じ英小文字の名前のときは、名前を設定した行だけを置き換えます
  （`tunnel encapsulation l2tpv3` のようなコマンドは置き換えません）
- 初期設定のプロンプト `Yamaha#` の `Yamaha` は、見つけた行だけを置き換えます（`Yamaha Corporation` などの表記は残ります）

### NEC UNIVERGE（IX / QX）のコンフィグをマスクしたい

IX は `show running-config`、QX は `show current-configuration` の表示をテキストファイルに保存して、ほかの機器と同じコマンドでマスクします。

| 種類 | マスクするもの（例） |
|---|---|
| HOST | `hostname`（QX は `sysname`）、プロンプト（`HIR-IX2215#`） |
| USER | `username`、PPPoE の認証 ID（`authentication myname`・`authentication password` の 1 つ目）、QX の `local-user` |
| SECRET | `username ... password plain 1 ...` のパスワード、PPPoE のパスワード、IKE の事前共有鍵（`ike policy ... key ...`）、`radius host ... key`、SNMP のコミュニティ（`snmp-agent ip community`・`snmp-agent ip host`）、`nm account ... password` |
| NAME | `ppp profile` / `ppp binding`、`ike proposal` / `ike policy`、IKE の ID（`ike local-id ... keyid`・`ike remote-id ... fqdn`）、`ipsec autokey-proposal` / `autokey-map` / `dynamic-map`、`ip access-list`、`watch-group`、`ip dhcp profile` |
| DESC | `description`、`snmp-agent contact` / `snmp-agent location` |

- QX スイッチは H3C と同じ書き方なので、H3C の規則でマスクします

### 古河電工 FITELnet のコンフィグをマスクしたい

`show running-config` の表示をテキストファイルに保存して、ほかの機器と同じコマンドでマスクします。
F70 / F71 / F200 / F2200 の書き方と、F220 / F221 の書き方（`crypto isakmp profile`・`pppoe profile`）の両方に対応しています。

| 種類 | マスクするもの（例） |
|---|---|
| HOST | `hostname`、プロンプト |
| USER | PPPoE の認証 ID（`pppoe account` の 1 つ目、F220 は `pppoe profile` の中の `account`） |
| SECRET | PPPoE のパスワード、IKE の事前共有鍵（`key ascii ...`）、SNMP のコミュニティ |
| NAME | `pppoe server` の接続先名、`pppoe profile`、`crypto map`、IKE の ID（`my-identity`・`peer-identity host`・`self-identity user-fqdn`・`match identity`・`set peer host`）、`crypto isakmp profile`、`set ipsec-policy` |
| DESC | `description`、`snmp-server location` |

### バッファロー VR-U500X のコンフィグをマスクしたい

VR-U500X は、Web の設定画面で保存する設定ファイル（`.bin`）が暗号化されているため、そのままではマスクできません。
CLI（TELNET / SSH / コンソール）で設定を入力したコマンドや、その操作ログをテキストファイルに保存してマスクします。
行の先頭に `$ ` や `[edit]$ ` のプロンプトが付いていても構いません。

| 種類 | マスクするもの（例） |
|---|---|
| HOST | `setup apname`（ブロードステーション名。ログイン時に表示される名前も同じ値に置き換えます）、`ip ddns ... hostname` |
| USER | `setup username`、`setup authuser add`（内蔵 RADIUS のユーザ）、PPPoE の `username`、`ip ddns ... user`、`setup management proxy` のユーザ |
| SECRET | `setup password`・`setup username` の古いパスワードと新しいパスワード、PPPoE の `password`、拠点間 VPN とリモートアクセス VPN の `psk`、RADIUS の `secret`、SNMP の `get` / `set` / `comm` のコミュニティ、`rip2-auth` の `key` |
| NAME | PPPoE の接続先名（`name`・`servicename`・`ip wan pppoe connect`）、拠点間 VPN の接続名（`vpn ipsec add`・`ipsecname`）と `id`、RADIUS の `servername` |

- `lanaddress 192.168.70.0/255.255.255.0` のような「アドレス/サブネットマスク」の書き方も、ネットワークとして置き換えます
- `show config all` の表示はマニュアルに例がないため確認できていません。うまくマスクされない項目があれば `rules.json` に追加してください

### そのほかのメーカーのコンフィグをマスクしたい

アライドテレシス、Arista、HPE Aruba、アラクサラ、APRESIA、Check Point、SonicWall、Sophos、WatchGuard、IIJ SEIL、
FutureNet NXR、F5 BIG-IP、A10 も、ほかの機器と同じコマンドでマスクします。主にマスクするものは次のとおりです。

| メーカー | 主にマスクするもの |
|---|---|
| アライドテレシス | `ppp username` / `ppp password`、`crypto isakmp key ... hostname ...`、`tunnel local name` / `tunnel remote name`、`zone` / `network` / `host` / `application` の名前（ファイアウォールのルールの `from private.lan.web01` のような参照も同じ値に置き換えます）、内蔵 RADIUS の `user ... password`。旧機種の `SET SYSTEM NAME=`・`USER=`・`PASSWORD=`・`CREATE ENCO KEY=... VALUE=`・`LOCALID=` / `REMOTEID=`（大文字・小文字どちらでも） |
| Arista | `username ... secret`、BGP の `peer group` 名と `password`、MLAG の `domain-id`、CloudVision の `-cvauth=key,...`、`show version` のシリアル番号と MAC アドレス |
| HPE Aruba | AOS-CX の `user ... password ciphertext`・`snmpv3 user`・`radius-server ... key ciphertext`・`snmp-server system-location`、AOS-Switch の `password manager user-name ... sha1 ...`・`local-user`、両方の `snmp-server host ... community ...` |
| アラクサラ / APRESIA | Cisco と同じ書き方の項目に加えて、APRESIA の `snmp-server name`（装置名）、`snmp-server community rw ...`、`snmp-server host コミュニティ アドレス` |
| Check Point | `set hostname`、`set domainname`、`add user` / `set user ... password-hash`・`realname`、RADIUS の `secret`、TACACS+ の `key`、SNMP のコミュニティ（`traps receiver ... community` も）と `usm user` のパスフレーズ、`comments` |
| SonicWall | `firewall-name`、アドレスオブジェクト・サービスオブジェクト・VPN ポリシーの名前、`shared-secret`、`ike-id`（`X0 Subnet` のような最初からある名前は残します） |
| Sophos / WatchGuard | XML の `<Name>`・`<Username>`・`<Password>`・`<PresharedKey>`・`<LocalID>`・`<HostName>`、WatchGuard の `<system-name>`・`<name>`・`<pre-shared-key>`・`<user-name>`（`Any` や `Firebox` などは残します） |
| IIJ SEIL | `ppp add` の名前・`identifier`・`passphrase`、`ike preshared-key add`、`ike peer add` / `ike proposal add` / `ipsec security-association add` の名前、`my-identifier` / `peers-identifier` |
| FutureNet NXR | `ppp username ... password ...`、`ppp account username ...`、`authentication pre-share`、`self-identity` / `remote identity`、`ipsec access-list` の名前 |
| F5 BIG-IP | `/Common/名前` の名前の部分（pool / virtual / node / profile / monitor / self / vlan など）、`auth user`、`encrypted-password`、`passphrase`、`$M$...` の暗号化された値（SNMPv3 の `auth-password-encrypted` など）、`community-name`・`traps-community`・traps の `community`、`sys-contact` / `sys-location`、`chassis-id` |
| A10 | `admin ... password`、`slb server` / `service-group` / `virtual-server` / `template` / `health monitor` の名前、`passphrase`、`radius-server ... secret` |

- `/Common/` のようなパーティション名、`host ppp0` のようなインタフェース名、`zone public` のような一般的なゾーン名、`application isakmp` のようなプロトコル名は残します
- NEC IX・A10・SEIL などで、英小文字と数字だけの名前（`ike policy ikepol` など）は、コマンドの単語と区別できないため、名前として見つけた行だけを置き換えます
- Sophos・WatchGuard は、XML のファイル（`.xml`）のまま指定してください。WatchGuard の `config.xml.gz` は、先に展開してからマスクします

### マスクしたくない項目がある

`--no-mask` のあとに、マスクしない種類（「[マスクされるもの](#マスクされるもの)」の表の左の列）をカンマ区切りで書きます。

```
python confmask.py mask router1.cfg --no-mask DESC,ASN
```

この例では、説明文（DESC）と AS 番号（ASN）をそのまま残します。
説明文の中のホスト名はマスクされますが、拠点名などは残ります
（`To TKY-DIST-SW02 Gi1/0/48 (東京本社 3F)` → `To HOST-0002 Gi1/0/48 (東京本社 3F)`）。
残したくない語は、次の `rules.json` に追加してください。

### 自動で見つからない名前（案件名・拠点名・顧客名など）をマスクしたい

付属の `rules.json` に書いて、`--rules` を付けて実行します。

1. `rules.json` をメモ帳などで開き、`words` の中を自分のマスクしたい名前に書き換えて保存する
2. 次のコマンドを実行する

```
python confmask.py mask router1.cfg --rules rules.json
```

`rules.json` の中身:

```json
{
  "words": {
    "NAME": ["ProjectFalcon", "東京本社"],
    "HOST": ["peer-router-01"]
  },
  "patterns": [
    {"regex": "回線ID[:：]\\s*(?P<SERIAL>\\S+)"}
  ],
  "ignore": ["DATA", "VOICE"],
  "no_mask": []
}
```

| 項目 | 書くもの | この例の意味 |
|---|---|---|
| `words` | 必ずマスクする語。種類ごとに書く（大文字・小文字は区別します。日本語も使えます）。書ける種類は HOST・DOMAIN・FQDN・EMAIL・USER・SERIAL・NAME で、パスワードや説明文の中の語も NAME に書きます | `ProjectFalcon` と `東京本社` を NAME として、`peer-router-01` を HOST としてマスクする |
| `patterns` | 正規表現でマスクする場所を指定する場合。`(?P<種類>…)` で囲んだ部分をマスクします | `回線ID: KDDI-12345678` の `KDDI-12345678` を SERIAL としてマスクする |
| `ignore` | マスクしない語 | VLAN 名の `DATA` と `VOICE` はマスクしない |
| `no_mask` | マスクしない種類（`--no-mask` と同じ） | なし |

書ける種類や形が違うときは、どこが違うかを表示して止まります。
`rules.json` に実際の顧客名や拠点名を書いたら、対応表と同じように扱い、GitHub などにアップロードしないでください。

### AI が新しい IP アドレスを書いてきた

ステップ 3 で、対応表にない IP アドレスは書き換えずにそのまま残し、画面に一覧を表示します。

```
[復元]
  router1.ai.txt  →  router1.ai.restored.txt　（対応表: mask_map.json）
    [確認] 対応表にない IP アドレスがあります（AI が新しく書いた値の可能性があるため、そのまま残しています）:
      10.189.12.5
      8.8.8.8
```

AI がマスク後のアドレスを元に新しいアドレスを提案した場合（例: `10.189.12.1` と同じセグメントに `10.189.12.5` を追加）は、
`--restore-new-ips` を付けると元のアドレスに計算して戻せます（`10.189.12.5` → `10.20.10.5`）。

```
python confmask.py restore router1.ai.txt --restore-new-ips
```

ただし、`8.8.8.8` のように AI が書いた実在のアドレスまで別の値に変わってしまいます。画面に表示される一覧で確認してください。

### AI の回答を別のフォルダに保存した

restore は、回答ファイルと同じフォルダ（なければ今いるフォルダ）の `mask_map.json` を使います。
どちらにもない場合は、`--map` で対応表の場所を指定します。

```
python confmask.py restore C:\Users\me\Downloads\router1.ai.txt --map C:\work\mask_map.json
```

元に戻したファイル `router1.ai.restored.txt` は、回答ファイルと同じフォルダ（この例では `Downloads`）にできます。

### 対応表を作り直したい

`mask_map.json` と `mask_map.csv` を削除してから、もう一度 mask を実行します。
古い対応表でマスクしたファイルの回答は、古い対応表でしか元に戻せないので注意してください。

---

## マスクされるもの

| 種類 | 対象 | 例（元 → マスク後） |
|---|---|---|
| HOST | ホスト名（hostname、sysname など）、プロンプト、CDP/LLDP の隣接装置名 | `TKY-CORE-SW01` → `HOST-0001` |
| DOMAIN | ドメイン名（ip domain name など） | `corp.acme-tokyo.co.jp` → `domain0001.example` |
| FQDN | サーバ名などの FQDN（cisco.com などの公開ドメインは除く） | `syslog.acme-tokyo.co.jp` → `host0001.example` |
| EMAIL | メールアドレス | `noc@acme-tokyo.co.jp` → `user0001@example.invalid` |
| USER | ユーザ名（username、local-user、FortiGate・Palo Alto の管理者、富士通の aaa user id・PPPoE の認証 ID、ヤマハの login user、各社の PPPoE の認証 ID など） | `netadmin01` → `USER-0001` |
| SERIAL | シリアル番号（license udi、show inventory、Serial-Number など） | `FOC2345X0AB` → `SERIAL-0001` |
| UUID | FortiGate の uuid など | `0e1d2c3b-4a59-…` → `00000000-0000-4000-8000-000000000001` |
| NAME | 自分で付けた名前（ACL、prefix-list、route-map、VRF、object-group、VLAN 名、SSID、FortiGate・Palo Alto のアドレス名・ルール名、富士通の相手情報名、ヤマハの IKE の ID・FWX のグループ名など） | `ACL-SALES-IN` → `NAME-0001` |
| DESC | 説明文（description、remark、banner、snmp location など） | `To TKY-DIST-SW02 Gi1/0/48 (東京本社 3F)` → `DESC-0001` |
| SECRET | パスワード（暗号化・ハッシュ化されたものも含む）、事前共有鍵、無線 LAN の事前共有キー、SNMP コミュニティ | `$9$abcDEF…` → `SECRET-0001`、`-AQ==c2Vj…` → `SECRET-0005` |
| CERT | 証明書のデータ | 証明書の 16 進データ → `CERT-0001` |
| ASN | パブリック AS 番号（64512〜65534 などのプライベート AS は残す。asdot 表記は表記を保つ） | `2914` → `4200000001`、`0.2914` → `64086.59905` |
| IPV4 | IPv4 アドレス | `10.20.10.1` → `10.189.12.1` |
| IPV6 | IPv6 アドレス（大文字・小文字は元の書き方に合わせる） | `2001:DB8:ACE:1::1` → `3C86:3DC2:545A:517C::1` |
| MAC | MAC アドレス（`0011.22aa.bbcc` のような書き方の形式は残す） | `0011.22aa.bbcc` → `3665.b0f3.c90b` |

- 一度見つけた値は、ファイルのどこにあっても同じ値に置き換えます。
  たとえば ACL 名 `ACL-SALES-IN` は、定義している行（`ip access-list extended ACL-SALES-IN`）も、
  使っている行（`ip access-group ACL-SALES-IN in`）も `NAME-0001` になります。
- `admin` や `root` のようなよくある名前と 2 文字以下の名前は、見つけた行だけを置き換えます。
  たとえばユーザ名 `admin` は `username admin …` の行だけを置き換え、
  FortiGate の `config system admin` のようなコマンドの一部は置き換えません。
- 説明文（DESC）、パスワード（SECRET）、証明書（CERT）、AS 番号（ASN）も、見つけた行だけを置き換えます。
- `ipsec`、`pppoe`、`internet` のように、コマンドの単語と同じ一般的な名前は置き換えません。

対応している機器は、このページの先頭の「[対応メーカーと機種](#対応メーカーと機種)」を見てください。

---

## IP アドレスの置き換え方

AI がサブネットやルーティングの関係を正しく判断できるように、アドレスの関係を保ったまま置き換えます。
（例はステップ 1 の `router1.cfg` のものです）

| 保たれる関係 | 元 | マスク後 |
|---|---|---|
| 同じセグメントのアドレスは、同じセグメントのまま | `10.20.10.1` と `10.20.10.254`（Vlan10 と HSRP） | `10.189.12.1` と `10.189.12.254` |
| ネットワークアドレスの末尾の 0 はそのまま | `network 10.20.0.0 0.0.255.255` | `network 10.189.0.0 0.0.255.255` |
| 同じネットワークに入るアドレスは、置き換え後も同じネットワークに入る | `10.20.20.15`（`10.20.0.0/16` の中） | `10.189.27.15`（`10.189.0.0/16` の中） |
| プライベートはプライベート、グローバルはグローバルのまま | `203.0.113.10` | `219.51.230.10` |
| 最後の数字はそのまま（`.1` がゲートウェイだと分かるように） | `10.20.10.254` | `10.189.12.254` |

次のものは置き換えません: サブネットマスク（`255.255.255.0`）、ワイルドカード（`0.0.0.255`）、
`0.0.0.0`、`127.x.x.x`、マルチキャスト、IPv6 のリンクローカル（`fe80::`）。

最後の数字も置き換えたい場合は、最初に mask するとき（`mask_map.json` がまだないとき）に
`--ipv4-host-bits 0` を付けてください。

### マスクした IP アドレスを一目で分かるようにしたい（英字の形式）

`--ip-letters` を付けると、IPv4 アドレスの置き換えた部分を英字 2 文字で書きます。
数字のままだと本物のアドレスと見分けにくいときに使います。

```
python confmask.py mask router1.cfg --ip-letters
```

| 元 | 数字の形式（省略時） | 英字の形式（`--ip-letters`） |
|---|---|---|
| `10.20.10.1` | `10.189.12.1` | `10.hh.am.1` |
| `192.168.1.10` | `192.168.53.10` | `192.168.cb.10` |
| `203.0.113.10` | `219.51.230.10` | `il.bz.iw.10` |

- 英字は数字の別の書き方で、`aa`=0、`ab`=1 … `jv`=255 です。同じセグメントのアドレスは同じ英字になるので、
  同じセグメントかどうかは今まで通り分かります（上の表の値は説明用の例です）
- そのまま残す部分（`10.` や `192.168.`、最後の数字）、サブネットマスク、`/24` などは数字のままです
- 英字の形式にすると、AI はアドレスとして計算できなくなります（「このアドレスはこのサブネットに入るか」
  「/22 の境界か」など）。ルーティングや ACL の設計を相談するときは、数字の形式（省略時）をおすすめします
- 形式は対応表に記録されます。restore ではオプションは不要で、AI が英字の形式で新しいアドレスを書いてきても
  `--restore-new-ips` で元のアドレスに戻せます
- 対応表を引き継ぐときは、最初に作ったときの形式で続けます。形式を変えるときは `--map` で別の対応表を指定してください
- IPv6 はもともと英字（`a`〜`f`）を使うため、数字の形式のままです

---

## 画面の「確認」の見方

mask のあとに自動で確認し、結果を表示します。

| 表示 | 意味 | すること |
|---|---|---|
| `[OK] router1.masked.cfg: 元に戻すと、router1.cfg と完全に一致します` | マスクした値をすべて元に戻せる | なし |
| `[OK] マスクしたファイルに、見つけた固有情報は残っていません` | 見つけた固有情報は、すべて置き換わっている | なし |
| `[要確認] マスクしたファイルに、元の値が残っている可能性があります` と、ファイル名・行番号 | 別の語の一部（例: `TKY-CORE-SW01_backup`）として元の値が残っている | その行を確認し、必要なら `rules.json` の `words` に追加して mask をやり直す |
| `[NG] … 元に戻した結果が ○ 行目で一致しません` | 元に戻せない箇所がある（まれ） | 表示された行を確認する |
| `[NG] … マスクしたら XML として読めなくなりました` | マスクで XML の形が崩れた（まれ） | そのファイルは AI に渡さず、表示された内容を確認する |

---

## コマンドとオプション

### mask（マスクする）

```
python confmask.py mask <コンフィグファイル> [<コンフィグファイル> …] [オプション]
```

| オプション | 意味 | 例 |
|---|---|---|
| `--no-mask 種類` | マスクしない種類（カンマ区切り） | `--no-mask DESC,ASN` |
| `--rules ファイル` | ルールファイルを使う | `--rules rules.json` |
| `--map ファイル` | 対応表のファイル名と場所を指定する（省略時: コンフィグと同じフォルダの `mask_map.json`） | `--map C:\work\tokyo_map.json` |
| `--out-dir フォルダ` | 作ったファイルの保存先（省略時: コンフィグと同じフォルダ。対応表も同じ場所に作ります） | `--out-dir C:\work\output` |
| `--ipv4-host-bits 数` | IPv4 の末尾で置き換えずに残すビット数 0〜8（省略時: 8 = 最後の数字はそのまま）。対応表を新しく作るときだけ有効 | `--ipv4-host-bits 0` |
| `--ipv6-host-bits 数` | IPv6 の末尾で置き換えずに残すビット数 0〜64（省略時: 16）。対応表を新しく作るときだけ有効 | `--ipv6-host-bits 0` |
| `--ip-letters` | IPv4 アドレスの置き換えた部分を英字で書く（例: `10.20.10.1` → `10.hh.am.1`）。対応表を新しく作るときだけ有効 | `--ip-letters` |
| `--no-check` | マスク後の確認を省略する | |

`--map` で `mask_map.json` 以外の名前にした場合は、restore のときも `--map` で同じファイルを指定してください。

### restore（元に戻す）

```
python confmask.py restore <ファイル> [<ファイル> …] [オプション]
```

| オプション | 意味 | 例 |
|---|---|---|
| `--map ファイル` | 対応表を指定する（省略時: ファイルと同じフォルダ、なければ今いるフォルダの `mask_map.json`） | `--map C:\work\mask_map.json` |
| `--out-dir フォルダ` | 元に戻したファイルの保存先（省略時: ファイルと同じフォルダ） | `--out-dir C:\work\result` |
| `--restore-new-ips` | 対応表にない IP アドレスも、元のアドレスに計算して戻す | |

オプションの説明は `python confmask.py mask --help` や `python confmask.py restore --help` でも表示できます。
以前の書き方（`unmask`、`-o`、`-m`）もそのまま使えます。

---

## 注意事項

- **`mask_map.json` と `mask_map.csv` には、元の値やパスワードがそのまま入っています。** AI に渡したり、共有フォルダに置いたりしないでください。
  （Mac / Linux では、自分だけが読める権限で保存します）
- **自動では見つけられない固有情報もあります。** AI に渡す前に `router1.masked.cfg` を目で確認してください。
  見落としを見つけたら `rules.json` に追加して、もう一度 mask を実行します。
- AI がマスク後の値を書き換えた場合（`HOST-0001` → `HOST-1` など）は元に戻せません。IPv6 アドレスの大文字・小文字の違いは戻せます。
- `--no-mask DESC` を付けると、説明文の拠点名や回線 ID などが残ります。AI に渡す前に確認してください。
- AS パスの正規表現（`ip as-path access-list 1 permit _2914_` など）の中の AS 番号は置き換えません。

---

## サンプルで試す

`samples` フォルダに、テスト用のコンフィグがあります。

| ファイル | 機器 |
|---|---|
| `samples\router1.cfg` | Cisco IOS-XE（このページのステップ 1〜3 の例と同じもの） |
| `samples\router2.cfg` | Huawei |
| `samples\fw1.conf` | FortiGate（VPN 接続先が `router1.cfg` の WAN アドレス） |
| `samples\srx1.conf` | Juniper SRX |
| `samples\pa1.xml` | Palo Alto（XML 形式。VPN 接続先が `router1.cfg` の WAN アドレス） |
| `samples\pa2.txt` | Palo Alto（set 形式と `show system info` の表示） |
| `samples\pa3.txt` | Palo Alto（`{ }` で囲まれた形式） |
| `samples\sir1.txt` | 富士通 Si-R（PPPoE でインターネット接続し、`router1.cfg` の WAN アドレスへ IPsec VPN。BGP の相手は本社の AS） |
| `samples\srs1.txt` | 富士通 SR-S（SR-X も同じ書き方） |
| `samples\srm1.txt` | 富士通 SR-M（無線 LAN アクセスポイント） |
| `samples\rtx1.txt` | ヤマハ RTX1300（PPPoE でインターネット接続し、`router1.cfg` の WAN アドレスへ IPsec VPN。L2TP/IPsec のリモートアクセス） |
| `samples\swx1.txt` | ヤマハ SWX2310（`show running-config` と `show environment` の表示） |
| `samples\fwx1.txt` | ヤマハ FWX120（ポリシーフィルター） |
| `samples\ix1.txt` | NEC UNIVERGE IX2215（PPPoE でインターネット接続し、`router1.cfg` の WAN アドレスへ IPsec VPN） |
| `samples\fitel1.txt` | 古河電工 FITELnet F70（PPPoE でインターネット接続し、`router1.cfg` の WAN アドレスへ IPsec VPN） |
| `samples\vr1.txt` | バッファロー VR-U500X（CLI で設定を入力したときのログ） |
| `samples\at1.txt` / `samples\ar1.txt` | アライドテレシス AR4050S（AlliedWare Plus）/ AR450S（AlliedWare） |
| `samples\arista1.txt` | Arista 7050（DC のリーフスイッチ、`show version` 付き） |
| `samples\arubacx1.txt` / `samples\aruba1.txt` | HPE Aruba CX 6300（AOS-CX）/ 2930F（AOS-Switch） |
| `samples\ax1.txt` | アラクサラ AX3660S |
| `samples\apresia1.txt` | APRESIA ApresiaNP2100（AEOS-NP）と Apresia13200（AEOS） |
| `samples\checkpoint1.txt` | Check Point Gaia（clish の `show configuration`） |
| `samples\sonicwall1.txt` | SonicWall TZ370（`show current-config`） |
| `samples\sophos1.xml` / `samples\watchguard1.xml` | Sophos Firewall（Entities.xml）/ WatchGuard Firebox（config.xml） |
| `samples\seil1.txt` | IIJ SEIL/X4 |
| `samples\nxr1.txt` | FutureNet NXR |
| `samples\f5-1.conf` / `samples\a10-1.txt` | F5 BIG-IP（bigip.conf）/ A10 Thunder |

1. マスクする

   ```
   python confmask.py mask samples\router1.cfg
   ```

   `samples\router1.masked.cfg`、`samples\mask_map.json`、`samples\mask_map.csv` ができます。

2. `samples\router1.masked.cfg` から数行をコピーして、`samples\router1.ai.txt` という名前で保存する（AI の回答の代わり）

3. 元に戻す

   ```
   python confmask.py restore samples\router1.ai.txt
   ```

   `samples\router1.ai.restored.txt` が、元の `router1.cfg` と同じ値に戻っていることを確認できます。

ツールを改造したときは、`python -m unittest discover -s tests` で自動テストを実行できます。

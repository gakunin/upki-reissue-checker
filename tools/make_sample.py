#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""動作確認用の合成 TSV を生成する（実在の機関・人物・証明書は含まない）。

    python3 tools/make_sample.py            # sample/ に出力
    python3 tools/make_sample.py --bulk 2000

出力（Shift_JIS、タブ区切り。支援システムの一括ダウンロードと同じ列構成）:
    sample/serverAll_sample.tsv   サーバ証明書 一括ダウンロード相当
    sample/acme_sample.tsv        ACME 情報 一括ダウンロード相当
    sample/clientAll_sample.tsv   クライアント証明書 一括ダウンロード相当（S/MIME と、S/MIME 以外のクライアント証明書が混在）
    sample/certAll_sample.tsv     全証明書 一括ダウンロード相当（上の 2 つを合わせたもの。50 列、19 列目の見出しは dNSName）

証明書欄は、有効開始・有効期限・シリアル番号・公開鍵（ダミー）だけを持つ署名なしの合成データ。
日付は 2026-11-05 23:00 (JST) を修正完了日時とした場合に各分類が現れるよう固定している。
"""
import argparse
import base64
import datetime
import io
import os
import random

SERVER_HEADERS = [
    "発行・更新申請-申請ID", "発行・更新申請-操作ID", "ignoreInvalidRecordフラグ", "主体者DN", "ドメインID",
    "発行・更新申請-日時", "発行・更新申請-処理完了日時", "発行・更新申請-登録担当者ID", "申請種別", "業務モデル",
    "証明書プロファイルID", "状態", "利用管理者氏名", "利用管理者所属", "利用管理者mail", "利用管理者FQDN",
    "利用管理者ソフトウェア名・バージョン", "CSR", "dNSName", "発行・更新申請-確認項目フラグ",
    "発行・更新申請-トランザクションID", "発行・更新申請-認証局連携APIエラーコード", "発行・更新申請-証明書",
    "発行・更新申請-シリアル番号", "発行・更新申請-FingerPrint", "発行・更新申請-証明書有効開始",
    "発行・更新申請-証明書有効期限", "URL期限", "アクセスPIN", "その他送信先アドレス", "その他送信先アドレス2",
    "失効申請-申請ID", "失効申請-操作ID", "失効申請-日時", "失効申請-処理完了日時", "失効申請-登録担当者ID",
    "失効申請-失効理由コード", "失効申請-失効理由コメント", "失効申請-確認項目フラグ", "失効申請-トランザクションID",
    "失効申請-認証局連携APIエラーコード", "失効申請-利用管理者mail", "旧証明書シリアル番号",
    "証明書リプレース依頼メール送信フラグ", "ダウンロード方法", "最終更新日",
]
ACME_HEADERS = [
    "申請ID", "主体者DN", "ドメインID", "申請日時", "申請登録担当者ID", "申請種別", "証明書プロファイルID", "状態",
    "利用管理者氏名", "利用管理者所属", "利用管理者mail", "利用管理者FQDN", "利用管理者ソフトウェア名・バージョン",
    "dNSName", "申請トランザクションID", "ACMEアカウントID", "certbotコマンド", "失効理由コード", "失効理由コメント",
    "最終更新日",
]
# クライアント証明書 一括ダウンロード TSV（マニュアル 2-4 節、50 列）
CLIENT_HEADERS = SERVER_HEADERS[:18] + ["rfc822Name"] + SERVER_HEADERS[19:28] + SERVER_HEADERS[29:45] + [
    "利用者氏名", "P12ダウンロードファイル名", "利用者所属", "利用者mail", "失効申請-利用者mail", "最終更新日"]
assert len(CLIENT_HEADERS) == 50
# 全証明書 一括ダウンロード TSV（マニュアル 2-2 節）。クライアント TSV と同じ並びで、19 列目の見出しだけが違う
ALL_HEADERS = [("dNSName" if h == "rfc822Name" else h) for h in CLIENT_HEADERS]
JST = datetime.timezone(datetime.timedelta(hours=9))
ADMINS = [
    ("試験 太郎", "情報基盤センター", "taro@example.ac.jp"),
    ("見本 花子", "附属図書館", "hanako@example.ac.jp"),
    ("架空 次郎", "工学部 計算機室", "jiro@example.ac.jp"),
    ("例示 三郎", "事務局 情報企画課", "saburo@example.ac.jp"),
]
rng = random.Random(20261105)
_serial = [rng.getrandbits(120)]
_req = [5000000]


def der(tag, body):
    n = len(body)
    if n < 0x80:
        head = bytes([tag, n])
    elif n < 0x100:
        head = bytes([tag, 0x81, n])
    else:
        head = bytes([tag, 0x82, n >> 8, n & 0xFF])
    return head + body


def utc(ts):
    d = datetime.datetime.strptime(ts, "%Y-%m-%d %H:%M:%S").replace(tzinfo=JST).astimezone(datetime.timezone.utc)
    return der(0x17, d.strftime("%y%m%d%H%M%SZ").encode("ascii"))


# 発行者（Issuer）の CN。実際の UPKI の CA 名（判定条件で照合する）
ISSUER = {"3": "NII Open Domain CA - G8 RSA", "11": "NII Open Domain CA - G8 ECC",
          "7": "SECOM Passport for PublicID SMIME RSA CA 2023", "15": "SECOM Passport for PublicID SMIME RSA CA 2024",
          "16": "SECOM Passport for PublicID SMIME RSA CA 2024"}
CLIENT_ISSUER = "Synthetic Client CA"       # S/MIME ではないクライアント証明書（合成）


def fake_pem(not_before, not_after, serial, key=None, issuer="NII Open Domain CA - G8 RSA"):
    """key: 公開鍵を表す任意の文字列。省略時は証明書ごとに別の鍵。同じ key なら「同じ鍵」の証明書になる。"""
    raw = serial.to_bytes((serial.bit_length() + 8) // 8, "big")

    def name(cn):
        return der(0x30, der(0x31, der(0x30, der(0x06, bytes.fromhex("550403")) + der(0x0C, cn))))
    spki = der(0x30, der(0x30, bytes.fromhex("06092a864886f70d0101010500"))
               + der(0x03, b"\x00" + ("synthetic-key:" + (key or "serial-%d" % serial)).encode("ascii")))
    tbs = der(0x30, der(0xA0, der(0x02, b"\x02")) + der(0x02, raw)
              + der(0x30, bytes.fromhex("06092a864886f70d01010b0500")) + name(issuer.encode("utf-8"))
              + der(0x30, utc(not_before) + utc(not_after)) + name(b"synthetic.example") + spki)
    return "-----BEGIN CERTIFICATE-----" + base64.b64encode(der(0x30, tbs)).decode("ascii") + "-----END CERTIFICATE-----"


ORGS = ["Example University", "Sample Institute of Technology", "Fictional College", "Mihon University",
        "Kakuu Research Organization", "Test Medical University", "Imaginary Women's University"]
_org = ["Example University"]


def dn_of(cn):
    return "CN=%s,OU=Synthetic,O=%s,L=Academe,C=JP" % (cn, _org[0])


def cert(cn, issued, days=396, acme=False, state="5", admin=0, dns=None, old=None, completed=None,
         revoked="", domain="900001", software=None, key=None, profile="3", pem=None, issuer=None):
    """サーバ証明書レコード 1 件を dict で返す。"""
    _serial[0] += rng.randrange(1, 1 << 40)
    _req[0] += 1
    serial = _serial[0]
    nb = datetime.datetime.strptime(issued, "%Y-%m-%d %H:%M:%S")
    na = (nb + datetime.timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
    name, dept, mail = ADMINS[admin % len(ADMINS)]
    names = dns or [cn]
    return {
        "発行・更新申請-申請ID": _req[0], "発行・更新申請-操作ID": "111", "ignoreInvalidRecordフラグ": "0",
        "主体者DN": dn_of(cn), "ドメインID": domain, "発行・更新申請-日時": issued,
        "発行・更新申請-処理完了日時": issued if completed is None else completed,
        "発行・更新申請-登録担当者ID": "1", "申請種別": "2" if old else "1", "業務モデル": "1",
        "証明書プロファイルID": profile, "状態": state, "利用管理者氏名": name, "利用管理者所属": dept,
        "利用管理者mail": mail, "利用管理者FQDN": cn,
        "利用管理者ソフトウェア名・バージョン": software or ("certbot 2.11" if acme else "Apache 2.4"),
        "CSR": "" if acme else "SYNTHETIC-CSR-NOT-A-REAL-REQUEST",
        "dNSName": ",".join("dNSName=" + n for n in names),
        "発行・更新申請-確認項目フラグ": "1",
        "発行・更新申請-証明書": pem if pem is not None else fake_pem(issued, na, serial, key, issuer or ISSUER.get(profile, CLIENT_ISSUER)),
        "発行・更新申請-シリアル番号": serial,
        "発行・更新申請-証明書有効開始": issued[:10].replace("-", "/"),
        "発行・更新申請-証明書有効期限": na[:10].replace("-", "/"),
        "失効申請-処理完了日時": revoked, "旧証明書シリアル番号": old or "",
        "最終更新日": issued,
    }


def smime(user, issued, days=396, profile="16", state="5", admin=0, mails=None, old=None, completed=None,
          revoked="", domain="900001", key=None):
    """クライアント証明書 TSV のレコード 1 件。profile 7/15/16 = S/MIME、13/14 = S/MIME ではないクライアント証明書。"""
    r = cert(user, issued, days=days, state=state, admin=admin, old=old, completed=completed, revoked=revoked,
             domain=domain, key=key, profile=profile)
    r["主体者DN"] = "CN=%s,OU=Synthetic,O=%s,L=Academe,C=JP" % (user, _org[0])
    addrs = mails if mails is not None else ["%s@example.ac.jp" % user]
    r["rfc822Name"] = ",".join("rfc822Name=" + m for m in addrs) if profile in ("7", "15", "16") else ""
    r.update({"利用管理者FQDN": "", "利用管理者ソフトウェア名・バージョン": "", "CSR": "SYNTHETIC-SYSTEM-GENERATED-CSR",
              "ダウンロード方法": "1", "利用者氏名": "合成 利用者 " + user, "利用者所属": "合成学部",
              "利用者mail": addrs[0] if addrs else "%s@example.ac.jp" % user})
    return r


def acme_row(cn, state="1", admin=0, domain="900001"):
    name, dept, mail = ADMINS[admin % len(ADMINS)]
    _req[0] += 1
    return {
        "申請ID": _req[0], "主体者DN": dn_of(cn), "ドメインID": domain, "申請日時": "2026-08-01 10:00:00",
        "申請登録担当者ID": "1", "申請種別": "1", "証明書プロファイルID": "3", "状態": state,
        "利用管理者氏名": name, "利用管理者所属": dept, "利用管理者mail": mail, "利用管理者FQDN": cn,
        "利用管理者ソフトウェア名・バージョン": "certbot 2.11", "dNSName": "dNSName=" + cn,
        "ACMEアカウントID": "synthetic-acct-%06d" % (_req[0] % 1000000),
        "certbotコマンド": "certbot certonly --server https://acme.invalid/directory --eab-kid KID --eab-hmac-key KEY -d " + cn,
        "最終更新日": "2026-08-01 10:00:00",
    }


def build(bulk):
    certs, acme, clients = [], [], []
    # --- 分類ごとの代表例 ---
    certs.append(cert("www.example.ac.jp", "2026-03-10 10:15:00"))                                   # C1
    certs.append(cert("lab.example.ac.jp", "2026-04-02 14:00:00", admin=2,
                      dns=["lab.example.ac.jp", "www.lab.example.ac.jp"]))                             # C1 マルチドメイン + ACME 移行可
    acme.append(acme_row("lab.example.ac.jp", admin=2))
    old = cert("portal.example.ac.jp", "2026-02-01 09:00:00", state="8", admin=1)                    # B（更新申請で紐付け）
    certs += [old, cert("portal.example.ac.jp", "2026-11-10 11:00:00", state="6", admin=1,
                        old=old["発行・更新申請-シリアル番号"])]
    old = cert("mail.example.ac.jp", "2026-05-20 09:00:00", state="8", admin=3)                      # B（新証明書 未取得）
    certs += [old, cert("mail.example.ac.jp", "2026-11-12 16:00:00", state="4", admin=3,
                        old=old["発行・更新申請-シリアル番号"])]
    certs.append(cert("api.example.ac.jp", "2026-10-20 03:12:00", days=89, acme=True))               # C2
    acme.append(acme_row("api.example.ac.jp"))
    for issued in ("2026-09-08 03:00:00", "2026-11-07 03:00:00"):                                    # B（ACME 自動更新済み）
        certs.append(cert("repo.example.ac.jp", issued, days=89, acme=True, admin=1))
    acme.append(acme_row("repo.example.ac.jp", admin=1))
    certs.append(cert("moodle.example.ac.jp", "2026-01-15 10:00:00", admin=2))                       # C2（併存・最新が ACME）
    certs.append(cert("moodle.example.ac.jp", "2026-10-15 04:00:00", days=89, acme=True, admin=2))
    acme.append(acme_row("moodle.example.ac.jp", admin=2))
    certs.append(cert("lms.example.ac.jp", "2026-09-10 04:00:00", days=89, acme=True, admin=2))      # D（併存・最新が手動）
    certs.append(cert("lms.example.ac.jp", "2026-10-01 10:00:00", admin=2))
    acme.append(acme_row("lms.example.ac.jp", admin=2))
    certs.append(cert("vpn.example.ac.jp", "2026-11-05 22:40:00", completed="2026-11-05 23:10:00", admin=3))   # D（境界）
    certs.append(cert("old-acme.example.ac.jp", "2026-10-01 05:00:00", days=89, acme=True, admin=3))  # D（アカウント無効）
    acme.append(acme_row("old-acme.example.ac.jp", state="2", admin=3))
    certs.append(cert("sso.example.ac.jp", "2026-06-01 10:00:00", admin=1,
                      dns=["sso.example.ac.jp", "idp.example.ac.jp"]))                               # D（dNSName 不足）
    certs.append(cert("sso.example.ac.jp", "2026-11-09 10:00:00", admin=1, dns=["sso.example.ac.jp"]))
    certs.append(cert("wiki.example.ac.jp", "2026-07-01 10:00:00"))                                  # D（申請処理中）
    pending = cert("wiki.example.ac.jp", "2026-11-13 09:00:00", state="1")
    for k in ("発行・更新申請-証明書", "発行・更新申請-シリアル番号", "発行・更新申請-証明書有効開始",
              "発行・更新申請-証明書有効期限", "発行・更新申請-処理完了日時"):
        pending[k] = ""
    certs.append(pending)
    certs.append(cert("new.example.ac.jp", "2026-11-08 13:00:00", admin=2))                          # A
    certs.append(cert("gone.example.ac.jp", "2026-03-01 10:00:00", state="7",
                      revoked="2026-06-01 10:00:00"))                                                 # 失効済み（数えない）
    certs.append(cert("expired.example.ac.jp", "2025-06-01 10:00:00"))                               # 期限切れ（数えない）

    # --- 鍵の再利用（後継が旧証明書と同じ鍵。更新発行済みとはせず要確認になる）---
    old = cert("samekey.example.ac.jp", "2026-03-20 10:00:00", state="8", admin=1, key="reused-1")       # D（旧 CSR のまま更新）
    certs += [old, cert("samekey.example.ac.jp", "2026-11-10 10:00:00", state="6", admin=1, key="reused-1",
                        old=old["発行・更新申請-シリアル番号"])]
    for issued in ("2026-09-20 03:00:00", "2026-11-09 03:00:00"):                                    # D（ACME reuse_key で自動更新）
        certs.append(cert("acme-reuse.example.ac.jp", issued, days=89, acme=True, admin=2, key="reused-2"))
    acme.append(acme_row("acme-reuse.example.ac.jp", admin=2))
    old = cert("nopem.example.ac.jp", "2026-03-25 10:00:00", state="8", admin=3)                     # D（新証明書の本体が読めず鍵を確認できない）
    certs += [old, cert("nopem.example.ac.jp", "2026-11-11 10:00:00", state="6", admin=3, pem="BROKEN-PEM",
                        old=old["発行・更新申請-シリアル番号"])]
    certs.append(cert("ecc.example.ac.jp", "2026-05-01 10:00:00", profile="11"))                     # C1（ECDSA）
    # 確定した基準日時（TLS: notBefore < 2026-11-05 19:57:00 JST、S/MIME: < 22:00:00 JST）の前後
    certs.append(cert("edge-in.example.ac.jp", "2026-11-05 19:56:59"))                              # C1（閾値の 1 秒前）
    certs.append(cert("edge-on.example.ac.jp", "2026-11-05 19:57:00"))                              # A（閾値ちょうど）
    certs.append(cert("edge-gap.example.ac.jp", "2026-11-05 21:00:00", profile="11"))               # A（旧基準 22:00/23:00 なら誤って対象）
    certs.append(cert("g9.example.ac.jp", "2026-01-15 10:00:00", issuer="NII Open Domain CA - G9 RSA"))   # A（発行 CA が対象外）
    certs.append(cert("expired-target.example.ac.jp", "2025-10-01 10:00:00", days=30))              # 対象だが対応不要（満了済み）
    certs.append(cert("ecc-acme.example.ac.jp", "2026-10-22 03:00:00", days=89, acme=True, profile="11"))  # C2（ECDSA）
    acme.append(acme_row("ecc-acme.example.ac.jp"))

    # --- S/MIME（クライアント証明書 TSV）---
    clients.append(smime("smime-c1", "2026-04-10 10:00:00"))                                         # 要再発行
    clients.append(smime("smime-2130", "2026-11-05 21:30:00", admin=1))                              # 要再発行（S/MIME は 22:00 JST 基準）
    clients.append(smime("smime-2200", "2026-11-05 22:00:00", admin=1))                              # 対象外（閾値ちょうど）
    clients.append(smime("smime-a", "2026-11-10 10:00:00", admin=1))                                 # 対象外
    old = smime("smime-b", "2026-02-10 10:00:00", state="8", admin=1)                                # 更新発行済み（紐付け）
    clients += [old, smime("smime-b", "2026-11-12 10:00:00", state="6", admin=1, old=old["発行・更新申請-シリアル番号"])]
    clients.append(smime("smime-b2", "2026-03-10 10:00:00", admin=2))                                # 更新発行済み（DN・メール一致）
    clients.append(smime("smime-b2", "2026-11-13 10:00:00", admin=2))
    clients.append(smime("smime-edge", "2026-11-05 22:45:00", completed="2026-11-05 23:05:00", admin=2))   # 要確認（境界）
    clients.append(smime("smime-part", "2026-05-10 10:00:00", admin=3,
                         mails=["smime-part@example.ac.jp", "alias@example.ac.jp"]))                 # 要確認（メールアドレス不足）
    clients.append(smime("smime-part", "2026-11-10 10:00:00", admin=3, mails=["smime-part@example.ac.jp"]))
    clients.append(smime("smime-p7", "2025-06-01 10:00:00", days=823, profile="7"))                  # 要再発行（プロファイル 7）
    # 別件（中間 CA の失効）に伴う再発行で、修正後に出し直された分: 旧が残っていれば更新発行済み、失効済みなら対象外
    old = smime("smime-980a", "2025-09-01 10:00:00", days=761, state="8", admin=3)
    clients += [old, smime("smime-980a", "2026-11-12 14:00:00", days=761, state="6", admin=3, old=old["発行・更新申請-シリアル番号"])]
    old = smime("smime-980b", "2025-09-02 10:00:00", days=761, state="7", revoked="2026-11-14 10:00:00")
    clients += [old, smime("smime-980b", "2026-11-13 14:00:00", days=761, state="6", old=old["発行・更新申請-シリアル番号"])]
    # S/MIME ではないクライアント証明書（対象外。読み飛ばされる）
    clients.append(smime("client-13m", "2026-06-01 10:00:00", profile="13"))
    clients.append(smime("client-25m", "2026-01-15 10:00:00", days=761, profile="14", admin=1))

    # --- 件数を増やすための一括生成 ---
    for i in range(bulk):
        # 機関ごとに規模と進み具合を変える（機関別集計の確認用）
        k = min(int(rng.random() ** 2 * len(ORGS)), len(ORGS) - 1)
        _org[0] = ORGS[k]
        cn = "host%04d.dept%02d.org%d.example.ac.jp" % (i, i % 17, k)
        admin, r = (i + k) % len(ADMINS), rng.random() * (0.75 + 0.05 * k)
        domain = "90%02d%02d" % (k, 1 + i % 3)
        if r < 0.62:      # 手動・未対応（1 割は ECDSA）
            certs.append(cert(cn, "2026-%02d-%02d 10:00:00" % (rng.randint(1, 10), rng.randint(1, 28)), admin=admin, domain=domain,
                              profile="11" if i % 10 == 7 else "3"))
        elif r < 0.74:    # 手動・更新済み
            old = cert(cn, "2026-%02d-%02d 10:00:00" % (rng.randint(1, 9), rng.randint(1, 28)), state="8", admin=admin, domain=domain)
            certs += [old, cert(cn, "2026-11-%02d 10:00:00" % rng.randint(6, 12), state="6", admin=admin, domain=domain,
                                old=old["発行・更新申請-シリアル番号"])]
        elif r < 0.86:    # ACME・未更新
            certs.append(cert(cn, "2026-%02d-%02d 03:00:00" % (rng.randint(9, 10), rng.randint(1, 28)), days=89, acme=True, admin=admin, domain=domain))
            acme.append(acme_row(cn, admin=admin, domain=domain))
        elif r < 0.95:    # ACME・自動更新済み
            certs.append(cert(cn, "2026-09-%02d 03:00:00" % rng.randint(8, 28), days=89, acme=True, admin=admin, domain=domain))
            certs.append(cert(cn, "2026-11-%02d 03:00:00" % rng.randint(6, 12), days=89, acme=True, admin=admin, domain=domain))
            acme.append(acme_row(cn, admin=admin, domain=domain))
        else:             # 修正後の新規発行
            certs.append(cert(cn, "2026-11-%02d 10:00:00" % rng.randint(6, 12), admin=admin, domain=domain))
    # S/MIME の一括生成（サーバの 1/3 の件数。クライアント証明書も混ぜる）
    for i in range(bulk // 3):
        k = min(int(rng.random() ** 2 * len(ORGS)), len(ORGS) - 1)
        _org[0] = ORGS[k]
        user, admin, r = "user%04d-org%d" % (i, k), (i + k) % len(ADMINS), rng.random()
        domain = "90%02d01" % k
        if r < 0.15:      # S/MIME ではないクライアント証明書
            clients.append(smime(user, "2026-%02d-%02d 10:00:00" % (rng.randint(1, 10), rng.randint(1, 28)), profile="13", admin=admin, domain=domain))
        elif r < 0.70:    # S/MIME・未対応
            clients.append(smime(user, "2026-%02d-%02d 10:00:00" % (rng.randint(1, 10), rng.randint(1, 28)), admin=admin, domain=domain,
                                 profile="15" if i % 4 == 0 else "16"))
        elif r < 0.90:    # S/MIME・更新済み
            old = smime(user, "2026-%02d-%02d 10:00:00" % (rng.randint(1, 9), rng.randint(1, 28)), state="8", admin=admin, domain=domain)
            clients += [old, smime(user, "2026-11-%02d 10:00:00" % rng.randint(6, 12), state="6", admin=admin, domain=domain,
                                   old=old["発行・更新申請-シリアル番号"])]
        else:             # S/MIME・修正後の新規発行
            clients.append(smime(user, "2026-11-%02d 10:00:00" % rng.randint(6, 12), admin=admin, domain=domain))
    _org[0] = ORGS[0]
    return certs, acme, clients


def write(path, headers, rows):
    with io.open(path, "w", encoding="cp932", newline="") as f:
        f.write("\t".join(headers) + "\r\n")
        for r in rows:
            f.write("\t".join(str(r.get(h, "")) for h in headers) + "\r\n")


def main():
    p = argparse.ArgumentParser(description="動作確認用の合成 TSV を生成する")
    p.add_argument("--bulk", type=int, default=300, help="一括生成するサーバ数")
    p.add_argument("-o", "--outdir", default="sample")
    args = p.parse_args()
    certs, acme, clients = build(args.bulk)
    os.makedirs(args.outdir, exist_ok=True)
    write(os.path.join(args.outdir, "serverAll_sample.tsv"), SERVER_HEADERS, certs)
    write(os.path.join(args.outdir, "acme_sample.tsv"), ACME_HEADERS, acme)
    write(os.path.join(args.outdir, "clientAll_sample.tsv"), CLIENT_HEADERS, clients)
    # 全証明書: S/MIME の行は 19 列目（見出し dNSName）にメールアドレスが入る想定
    merged = certs + [dict(r, dNSName=r.get("rfc822Name", "")) for r in clients]
    write(os.path.join(args.outdir, "certAll_sample.tsv"), ALL_HEADERS, merged)
    print("サーバ証明書 %d 行 / ACME 情報 %d 行 / クライアント証明書 %d 行を %s/ に出力しました"
          % (len(certs), len(acme), len(clients), args.outdir))


if __name__ == "__main__":
    main()

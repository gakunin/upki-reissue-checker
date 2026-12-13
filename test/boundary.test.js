// 確定した判定条件の境界テスト（ビューアの判定コア）。
// 条件はこのファイルに直接書き、配布する index.html に同梱された条件がこれと一致することも確かめる。
//
//   サーバ（TLS）: 発行 CA が NII Open Domain CA - G7/G8 RSA/ECC（CN 完全一致）かつ notBefore < 2026-11-05T10:57:00Z
//   S/MIME:        発行 CA が SECOM Passport for PublicID SMIME RSA CA 2023/2024 かつ notBefore < 2026-11-05T13:00:00Z
//
// 実行: node --test test/
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { loadCore, SERVER_HEADERS, rowOf, fakePem } = require('./helpers');

const Core = loadCore();
const root = path.join(__dirname, '..');
const { CONFIRMED, CASES, VERDICT, G7, G8R, G8E, G7R, SM23, SM24 } = require('./confirmed');
const DEF = Core.normalizeDef(CONFIRMED);
const NOW = Date.parse('2026-12-12T12:00:00+09:00');

// 証明書 1 枚分のレコード（証明書本体を合成して certInfo で読む。読み取り経路も含めて確かめる）
let seq = 500000;
function rec(issuer, notBefore, o = {}) {
    const kind = issuer.indexOf('SMIME') >= 0 ? 'SMIME' : 'SERVER';
    const notAfter = o.notAfter || '2027-12-31T00:00:00Z';
    const info = Core.certInfo(fakePem(notBefore, notAfter, String(++seq), undefined, issuer));
    return { kind, serial: String(seq), profile: kind === 'SMIME' ? '16' : '3', issuerCN: info.issuerCN,
             pemNbT: info.nbT, nbT: info.nbT, nbHasTime: true, completedT: null, naT: info.naT, revoked: !!o.revoked };
}

const recs = CASES.map(([, issuer, nb, , o]) => rec(issuer, nb, o));
const verdictOf = j => j.verdict + (j.verdict === 'no-action' ? '/' + j.why : '');

test('確定条件の読み取り', () => {
    assert.equal(DEF.beforeT, Date.UTC(2026, 10, 5, 10, 57, 0));
    assert.equal(DEF.smimeBeforeT, Date.UTC(2026, 10, 5, 13, 0, 0));
    assert.deepEqual(Object.keys(DEF.tlsIssuers).sort(), [...G7].sort());
    assert.deepEqual(Object.keys(DEF.smimeIssuers).sort(), [SM23, SM24]);
    // JST 表記でも同じ時刻になる
    assert.equal(Core.toT('2026-11-05T19:57:00+09:00'), DEF.beforeT);
    assert.equal(Core.toT('2026-11-05 19:57:00'), DEF.beforeT, 'オフセットの無い表記は JST として読む（実行環境の時刻帯に依存しない）');
});

for (let i = 0; i < CASES.length; i++) {
    const [no, issuer, nb, expected] = CASES[i];
    test(`境界 #${no}: ${issuer} / notBefore ${nb} → ${expected}（ビューア）`, () => {
        assert.equal(recs[i].issuerCN, issuer, '証明書本体から発行 CA を読める');
        assert.equal(verdictOf(Core.judgeCert(recs[i], DEF, NOW)), VERDICT[expected]);
    });
}

test('秒の精度: 閾値の 1 秒前は対象、閾値ちょうどは対象外（分単位に丸めない）', () => {
    const a = rec(G8R, '2026-11-05T10:56:59Z'), b = rec(G8R, '2026-11-05T10:57:00Z'), c = rec(G8R, '2026-11-05T10:57:01Z');
    assert.deepEqual([a, b, c].map(r => Core.affectedOf(r, DEF)), ['yes', 'no', 'no']);
});

test('発行 CA は完全一致で照合する（前方一致・部分一致・大文字小文字の違いを拾わない）', () => {
    for (const cn of ['NII Open Domain CA - G8 RSA2', 'NII Open Domain CA - G8', 'nii open domain ca - g8 rsa', ' NII Open Domain CA - G8 RSA']) {
        const r = { ...rec(G8R, '2026-01-01T00:00:00Z'), issuerCN: cn };
        assert.equal(Core.judgeCert(r, DEF, NOW).verdict, 'not-affected', cn);
    }
    // S/MIME の CA で発行された証明書をサーバの基準で判定しない（種別ごとに CA を分ける）
    const crossed = { ...rec(SM24, '2026-01-01T00:00:00Z'), kind: 'SERVER' };
    assert.equal(Core.judgeCert(crossed, DEF, NOW).verdict, 'not-affected');
});

test('発行 CA を確認できない（証明書本体を読めない）場合は対象外にせず、判定不能とする', () => {
    const r = { ...rec(G8R, '2026-01-01T00:00:00Z'), issuerCN: '' };
    assert.deepEqual({ ...Core.judgeCert(r, DEF, NOW) }, { verdict: 'unknown', why: 'issuer' });
    // notBefore が基準以降なら、発行 CA が分からなくても対象外と決まる
    const late = { ...rec(G8R, '2026-11-20T00:00:00Z'), issuerCN: '' };
    assert.equal(Core.judgeCert(late, DEF, NOW).verdict, 'not-affected');
});

test('失効済みの判定: 失効申請の処理完了日時か状態 7・10。失効処理中（状態 2）は失効済みとしない', () => {
    const info = Core.detect(SERVER_HEADERS);
    const row = o => rowOf(SERVER_HEADERS, {
        '主体者DN': 'CN=r.example.ac.jp,O=Example University,C=JP', '証明書プロファイルID': '3', 'CSR': 'X',
        '発行・更新申請-証明書': fakePem('2026-03-01T00:00:00Z', '2027-03-01T00:00:00Z', '600001'), '発行・更新申請-シリアル番号': '600001',
        '発行・更新申請-証明書有効開始': '2026/03/01', '発行・更新申請-証明書有効期限': '2027/03/01', ...o });
    const j = o => verdictOf(Core.judgeCert(Core.readServerRow(row(o), info.map, NOW).rec, DEF, NOW));
    assert.equal(j({ '状態': '7' }), 'no-action/revoked');
    assert.equal(j({ '状態': '10' }), 'no-action/revoked');
    assert.equal(j({ '状態': '5', '失効申請-処理完了日時': '2026-12-01 10:00:00' }), 'no-action/revoked');
    assert.equal(j({ '状態': '2' }), 'reissue', '失効処理中は対応不要にしない');
    assert.equal(j({ '状態': '5' }), 'reissue');
});

test('有効期限は証明書本体（UTC、秒まで）で判定する', () => {
    const exp = rec(G8R, '2025-12-12T00:00:00Z', { notAfter: '2026-12-12T02:59:59Z' });   // NOW（03:00Z）の 1 秒前に満了
    const live = rec(G8R, '2025-12-12T00:00:00Z', { notAfter: '2026-12-12T03:00:01Z' });
    assert.equal(verdictOf(Core.judgeCert(exp, DEF, NOW)), 'no-action/expired');
    assert.equal(verdictOf(Core.judgeCert(live, DEF, NOW)), 'reissue');
});

test('分類と集計: 発行 CA で除外した件数と、対象だが対応不要の枚数を数える', () => {
    const si = Core.detect(SERVER_HEADERS), certs = [];
    const add = (cn, nb, o = {}) => {
        const serial = String(++seq);
        const r = Core.readServerRow(rowOf(SERVER_HEADERS, {
            '主体者DN': `CN=${cn},O=Example University,C=JP`, '証明書プロファイルID': '3', 'CSR': 'X', '状態': o.state || '5',
            '発行・更新申請-証明書': fakePem(nb, o.notAfter || '2027-12-31T00:00:00Z', serial, undefined, o.issuer || G8R),
            '発行・更新申請-シリアル番号': serial, '発行・更新申請-証明書有効開始': nb.slice(0, 10),
            '発行・更新申請-証明書有効期限': (o.notAfter || '2027-12-31').slice(0, 10) }), si.map, NOW);
        certs.push(r.rec);
    };
    add('in.example.ac.jp', '2026-11-05T10:56:59Z');
    add('gap.example.ac.jp', '2026-11-05T12:00:00Z');
    add('g9.example.ac.jp', '2026-01-01T00:00:00Z', { issuer: 'NII Open Domain CA - G9 RSA' });
    add('jprs.example.jp', '2026-01-01T00:00:00Z', { issuer: 'JPRS Domain Validation Authority - G4' });
    add('old.example.ac.jp', '2025-06-01T00:00:00Z', { notAfter: '2026-07-01T00:00:00Z' });
    add('rev.example.ac.jp', '2026-03-01T00:00:00Z', { state: '7' });
    const res = Core.classify({ certs, acme: null, def: DEF, now: NOW });
    const by = Object.fromEntries(res.servers.map(s => [s.cn, s.cls]));
    assert.deepEqual(by, { 'in.example.ac.jp': 'C1', 'gap.example.ac.jp': 'A', 'g9.example.ac.jp': 'A', 'jprs.example.jp': 'A' });
    assert.deepEqual({ ...res.summary.issuerExcluded.SERVER }, { 'NII Open Domain CA - G9 RSA': 1, 'JPRS Domain Validation Authority - G4': 1 });
    assert.deepEqual({ ...res.summary.noAction.SERVER }, { revoked: 1, expired: 1 });
    assert.ok(DEF.otherIssuers['JPRS Domain Validation Authority - G4'], 'UPKI 以外の影響 CA として表示に使う');
});

test('配布する index.html に同梱された条件が確定条件と一致する（条件を同梱していない場合は省略）', t => {
    const html = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
    const m = /<script id="bundled-def" type="application\/json">([\s\S]*?)<\/script>/.exec(html);
    const bundled = m ? JSON.parse(m[1]) : null;
    if (!bundled) { t.skip('条件を同梱していない'); return; }
    const b = Core.normalizeDef(bundled);
    assert.equal(b.beforeT, DEF.beforeT);
    assert.equal(b.smimeBeforeT, DEF.smimeBeforeT);
    assert.deepEqual(Object.keys(b.tlsIssuers).sort(), Object.keys(DEF.tlsIssuers).sort());
    assert.deepEqual(Object.keys(b.smimeIssuers).sort(), Object.keys(DEF.smimeIssuers).sort());
    for (let i = 0; i < CASES.length; i++) assert.equal(verdictOf(Core.judgeCert(recs[i], b, NOW)), VERDICT[CASES[i][3]], '#' + CASES[i][0]);
});

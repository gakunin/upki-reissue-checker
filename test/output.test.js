// 出力機能（フィンガープリント、申請下書き、コマンド、ZIP、進捗）のテスト。実行: node --test test/
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { loadCore, SERVER_HEADERS, ACME_HEADERS, rowOf, fakePem } = require('./helpers');

const Core = loadCore();
const NOW = Date.parse('2026-11-13T12:00:00+09:00');
const DEF = { affected: { issuedBefore: '2026-11-05T23:00:00+09:00' } };
const dn = cn => `CN=${cn},OU=Test,O=Example University,L=Academe,C=JP`;
let seq = 70000;

function cert(cn, issued, o = {}) {
    const serial = String(o.serial || ++seq);
    return {
        '主体者DN': dn(cn), 'ドメインID': '100', '発行・更新申請-日時': issued, '発行・更新申請-処理完了日時': issued,
        '証明書プロファイルID': o.profile || '3', '状態': o.state || '5',
        '利用管理者氏名': o.name || '試験 太郎', '利用管理者所属': '情報基盤センター', '利用管理者mail': o.mail || 'admin@example.ac.jp',
        '利用管理者FQDN': cn, '利用管理者ソフトウェア名・バージョン': 'Apache 2.4',
        'CSR': o.acme ? '' : 'OLD-CSR-MUST-NOT-BE-COPIED', 'dNSName': o.dns || '',
        '発行・更新申請-証明書': fakePem(issued, '2027-06-30 23:59:59', serial), '発行・更新申請-シリアル番号': serial,
        '発行・更新申請-証明書有効開始': issued.slice(0, 10), '発行・更新申請-証明書有効期限': '2027/06/30',
        '旧証明書シリアル番号': o.oldSerial || ''
    };
}
function classify(objs, acmeObjs) {
    const info = Core.detect(SERVER_HEADERS), certs = [];
    for (const o of objs) { const r = Core.readServerRow(rowOf(SERVER_HEADERS, o), info.map, NOW); if (r.rec) certs.push(r.rec); }
    let acme = null;
    if (acmeObjs) { const ai = Core.detect(ACME_HEADERS); acme = acmeObjs.map(o => Core.readAcmeRow(rowOf(ACME_HEADERS, o), ai.map)); }
    return Core.classify({ certs, acme, def: Core.normalizeDef(DEF), now: NOW });
}

test('SHA-256 は標準実装と一致する', () => {
    assert.equal(Core.sha256Hex(new TextEncoder().encode('abc')), 'BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD');
    for (const n of [0, 55, 56, 63, 64, 65, 1000, 4097]) {
        const buf = crypto.randomBytes(n);
        assert.equal(Core.sha256Hex(new Uint8Array(buf)), crypto.createHash('sha256').update(buf).digest('hex').toUpperCase(), 'len ' + n);
    }
});

test('証明書のフィンガープリントは DER 全体の SHA-256', () => {
    const pem = fakePem('2026-03-01 10:00:00', '2027-03-31 23:59:59', '424242');
    const der = Buffer.from(pem.replace(/-----[^-]+-----/g, ''), 'base64');
    assert.equal(Core.pemSha256(pem), crypto.createHash('sha256').update(der).digest('hex').toUpperCase());
    assert.equal(Core.pemSha256('X'), '');
    assert.equal(Core.colons('AABBCC'), 'AA:BB:CC');
    const { servers } = classify([cert('fp.example.ac.jp', '2026-03-01 10:00:00', { serial: '424243' })]);
    assert.equal(servers[0].fp256.length, 64);
    assert.equal(servers[0].certs[0].fp256, servers[0].fp256);
});

test('Shift_JIS への変換は内蔵デコーダと往復一致する', () => {
    const text = '試験 太郎\t情報基盤センター　（附属）ｶﾀｶﾅ～①㈱ABC~\\';
    const enc = Core.sjisEncode(text);
    assert.equal(enc.lost, 0);
    assert.equal(new TextDecoder('shift_jis').decode(enc.bytes), text);
    const bad = Core.sjisEncode('絵文字😀あり');
    assert.equal(bad.lost, 1);
    assert.equal(new TextDecoder('shift_jis').decode(bad.bytes), '絵文字?あり');
});

test('CRC32 と ZIP の構造', () => {
    assert.equal(Core.crc32(new TextEncoder().encode('123456789')), 0xCBF43926);
    const z = Core.zip([{ name: 'a/日本語.txt', data: new TextEncoder().encode('hello') }, { name: 'b.txt', data: new Uint8Array(0) }], NOW);
    const v = new DataView(z.buffer, z.byteOffset, z.byteLength);
    assert.equal(v.getUint32(0, true), 0x04034b50);
    assert.equal(v.getUint32(z.length - 22, true), 0x06054b50);
    assert.equal(v.getUint16(z.length - 22 + 10, true), 2);
    assert.equal(v.getUint32(v.getUint32(z.length - 22 + 16, true), true), 0x02014b50);
});

test('更新申請 TSV 下書き: 13 列、旧シリアルあり、CSR は空（旧 CSR を転記しない）', () => {
    const { servers } = classify([cert('www.example.ac.jp', '2026-03-01 10:00:00', { serial: '900001', dns: 'dNSName=www.example.ac.jp,dNSName=w2.example.ac.jp' })]);
    const cols = Core.draftRow(servers[0]).split('\t');
    assert.equal(cols.length, 13);
    assert.equal(cols[0], dn('www.example.ac.jp'));
    assert.equal(cols[1], '3');
    assert.equal(cols[3], '900001');
    assert.equal(cols[6], '');
    assert.deepEqual(cols.slice(7, 13), ['試験 太郎', '情報基盤センター', 'admin@example.ac.jp', 'www.example.ac.jp', 'Apache 2.4', 'dNSName=www.example.ac.jp,dNSName=w2.example.ac.jp']);
});

test('下書きの対象は「要再発行・手動」だけで、失効対象は対象証明書のシリアル', () => {
    const { servers } = classify([
        cert('c1.example.ac.jp', '2026-03-01 10:00:00'),
        cert('c2.example.ac.jp', '2026-10-20 10:00:00', { acme: true }),
        cert('b.example.ac.jp', '2026-02-01 10:00:00', { serial: '910001' }),
        cert('b.example.ac.jp', '2026-11-10 10:00:00', { serial: '910002', oldSerial: '910001' }),
        cert('a.example.ac.jp', '2026-11-10 10:00:00')
    ]);
    const files = Core.splitDraft(servers);
    assert.equal(files.length, 1);
    assert.deepEqual(Array.from(files[0], s => s.cn), ['c1.example.ac.jp']);
    const b = servers.find(s => s.cn === 'b.example.ac.jp');
    assert.equal(b.renew.serial, '910001');
});

test('下書きは 99 件以内に分割し、同じ利用管理者はまとめる', () => {
    const objs = [];
    const add = (mail, n) => { for (let i = 0; i < n; i++) objs.push(cert(`h${objs.length}.example.ac.jp`, '2026-03-01 10:00:00', { mail })); };
    add('a@example.ac.jp', 60); add('b@example.ac.jp', 60); add('c@example.ac.jp', 120); add('d@example.ac.jp', 10);
    const files = Core.splitDraft(classify(objs).servers);
    assert.deepEqual(Array.from(files, f => f.length), [60, 60, 99, 31]);
    assert.deepEqual([...new Set(Array.from(files[0], s => s.adminMail))], ['a@example.ac.jp']);
    assert.equal(Array.from(files).reduce((n, f) => n + f.length, 0), 250);
});

test('コマンド例: 主体者DN を openssl の -subj に並べ替える', () => {
    assert.equal(Core.subjOf('CN=www.example.ac.jp,OU=Test,O=Example University,L=Academe,C=JP'), '/C=JP/L=Academe/O=Example University/OU=Test/CN=www.example.ac.jp');
    assert.equal(Core.subjOf('C=JP,L=Academe,O=A/B Univ,CN=x.example.ac.jp'), '/C=JP/L=Academe/O=A\\/B Univ/CN=x.example.ac.jp');
    assert.equal(Core.subjOf('CN=x.example.ac.jp,O=Example\\, Inc.,C=JP'), '/C=JP/O=Example, Inc./CN=x.example.ac.jp');
    const { servers } = classify([cert('lab.example.ac.jp', '2026-03-01 10:00:00', { profile: '11' })]);
    const cmd = Core.csrCommand(servers[0]);
    assert.ok(cmd.includes("-keyout 'lab.example.ac.jp.key'"));
    assert.ok(cmd.includes('ec_paramgen_curve'));
    assert.ok(Core.checkCommand(servers[0]).includes('lab.example.ac.jp:443'));
    assert.deepEqual(Core.commandsOf(servers[0]).length, 2);
});

test('作業依頼パック: 利用管理者ごとのフォルダと全体フォルダ', () => {
    const acme = cn => ({ '主体者DN': dn(cn), '状態': '1', '申請日時': '2026-09-01 10:00:00' });
    const { servers } = classify([
        cert('m1.example.ac.jp', '2026-03-01 10:00:00', { mail: 'a@example.ac.jp' }),
        cert('m2.example.ac.jp', '2026-03-01 10:00:00', { mail: 'b@example.ac.jp', name: '見本 花子' }),
        cert('ac.example.ac.jp', '2026-10-20 10:00:00', { mail: 'b@example.ac.jp', acme: true }),
        cert('ok.example.ac.jp', '2026-11-10 10:00:00', { mail: 'c@example.ac.jp' })
    ], [acme('ac.example.ac.jp')]);
    const pack = Core.buildPack(servers, { ...DEF, revocationAt: '2026-12-01T00:00:00+09:00', title: '試験' }, NOW);
    const names = pack.files.map(f => f.name);
    assert.equal(pack.admins, 2);
    assert.equal(pack.servers, 3);
    assert.ok(names.includes('全体/対象サーバ一覧.tsv'));
    assert.ok(names.includes('利用管理者別/a@example.ac.jp/依頼文.txt'));
    assert.ok(!names.some(n => n.includes('c@example.ac.jp')), '対象外だけの利用管理者は含めない');
    assert.equal(names.filter(n => n.startsWith('全体/更新申請_下書き')).length, 1);
    const text = name => new TextDecoder().decode(pack.files.find(f => f.name === name).data);
    const req = text('利用管理者別/b@example.ac.jp/依頼文.txt');
    assert.ok(req.includes('見本 花子 様'));
    assert.ok(req.includes('2026年12月1日（火） 00:00（日本時間）'));
    assert.ok(req.includes('・1 件: 新しい鍵ペアで CSR を作成し') && req.includes('・1 件（ACME）: ACME クライアントで強制更新'));
    const cmds = text('利用管理者別/b@example.ac.jp/コマンド例.txt');
    assert.ok(cmds.includes('openssl req -new') && cmds.includes('certbot renew') && cmds.includes('--no-reuse-key'));
    const draft = pack.files.find(f => f.name.startsWith('利用管理者別/b@example.ac.jp/更新申請_下書き'));
    const rows = new TextDecoder('shift_jis').decode(draft.data).split('\r\n').filter(Boolean);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].split('\t')[7], '見本 花子');
    assert.ok(!new TextDecoder('shift_jis').decode(draft.data).includes('OLD-CSR'));
});

test('進捗スナップショット: 前回からの変化を数える', () => {
    const before = classify([
        cert('p1.example.ac.jp', '2026-03-01 10:00:00', { serial: '920001' }),
        cert('p2.example.ac.jp', '2026-03-01 10:00:00'),
        cert('p3.example.ac.jp', '2026-03-01 10:00:00')
    ]);
    const snap = JSON.parse(JSON.stringify(Core.makeSnapshot(before)));
    assert.equal(snap.kind, 'reissue-plan-snapshot');
    const after = classify([
        cert('p1.example.ac.jp', '2026-03-01 10:00:00', { serial: '920001' }),
        cert('p1.example.ac.jp', '2026-11-12 10:00:00', { oldSerial: '920001' }),
        cert('p2.example.ac.jp', '2026-03-01 10:00:00'),
        cert('p4.example.ac.jp', '2026-03-01 10:00:00')
    ]);
    const d = Core.applySnapshot(after, snap);
    assert.deepEqual({ done: d.done, changed: d.changed, added: d.added, gone: d.gone, regress: d.regress }, { done: 1, changed: 1, added: 1, gone: 1, regress: 0 });
    const by = Object.fromEntries(after.servers.map(s => [s.cn, s.prev]));
    assert.deepEqual(by, { 'p1.example.ac.jp': 'C1', 'p2.example.ac.jp': 'C1', 'p4.example.ac.jp': 'NEW' });
    assert.ok(Core.listTsv(after.servers).split('\r\n')[0].includes('前回の分類'));
});

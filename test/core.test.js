// 判定コアのテスト。実行: node --test test/
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { loadCore, SERVER_HEADERS, ACME_HEADERS, rowOf, fakePem } = require('./helpers');

const Core = loadCore();
const NOW = Date.parse('2026-11-13T12:00:00+09:00');
const DEF = { affected: { issuedBefore: '2026-11-05T23:00:00+09:00' } };
const dn = cn => `CN=${cn},OU=Test,O=Example University,L=Academe,C=JP`;

let serialSeq = 1000;
// 合成のサーバ証明書レコード。opts: acme, state, completed, oldSerial, dns, noPem, revoked, notAfter
function cert(cn, issued, opts = {}) {
    const serial = String(opts.serial || ++serialSeq);
    const notAfter = opts.notAfter || '2027-06-30 23:59:59';
    return {
        '発行・更新申請-申請ID': 'R' + serial,
        '主体者DN': dn(cn), 'ドメインID': opts.domain || '100',
        '発行・更新申請-日時': issued, '発行・更新申請-処理完了日時': opts.completed === undefined ? issued : opts.completed,
        '証明書プロファイルID': opts.profile || '3', '状態': opts.state || '5',
        '利用管理者氏名': '試験 太郎', '利用管理者所属': '情報基盤センター', '利用管理者mail': opts.mail || 'admin@example.ac.jp',
        'CSR': opts.acme ? '' : 'MIIC-SYNTHETIC-CSR', 'dNSName': opts.dns || '',
        '発行・更新申請-証明書': opts.noPem ? 'X' : fakePem(issued, notAfter, serial),
        '発行・更新申請-シリアル番号': serial,
        '発行・更新申請-証明書有効開始': opts.tsvNotBefore || issued.slice(0, 10).replace(/-/g, '/'),
        '発行・更新申請-証明書有効期限': notAfter.slice(0, 10).replace(/-/g, '/'),
        '失効申請-処理完了日時': opts.revoked || '',
        '旧証明書シリアル番号': opts.oldSerial || ''
    };
}
function acme(cn, state = '1') {
    return { '主体者DN': dn(cn), '申請日時': '2026-09-01 10:00:00', '申請種別': '1', '状態': state,
             'ACMEアカウントID': 'acct-' + cn, 'certbotコマンド': 'certbot certonly -d ' + cn, '最終更新日': '2026-09-01 10:00:00' };
}
function run(certObjs, acmeObjs, def = DEF, now = NOW) {
    const info = Core.detect(SERVER_HEADERS);
    assert.equal(info.type, 'SERVER');
    const certs = [];
    for (const o of certObjs) {
        const r = Core.readServerRow(rowOf(SERVER_HEADERS, o), info.map);
        if (r.rec) certs.push(r.rec);
    }
    let acmeRows = null;
    if (acmeObjs) {
        const ai = Core.detect(ACME_HEADERS);
        assert.equal(ai.type, 'ACME');
        acmeRows = acmeObjs.map(o => Core.readAcmeRow(rowOf(ACME_HEADERS, o), ai.map));
    }
    const res = Core.classify({ certs, acme: acmeRows, def: Core.normalizeDef(def), now });
    const by = {};
    res.servers.forEach(s => { by[s.cn] = s; });
    return { res, by };
}

test('日時は JST として解釈する', () => {
    assert.equal(Core.parseTime('2026-11-05 23:00:00').t, Date.parse('2026-11-05T23:00:00+09:00'));
    assert.equal(Core.parseTime('2026/11/05').hasTime, false);
    assert.equal(Core.toT('2026-11-05T23:00'), Date.parse('2026-11-05T23:00:00+09:00'));
    assert.equal(Core.toT('2026-11-05T14:00:00Z'), Date.parse('2026-11-05T23:00:00+09:00'));
    assert.equal(Core.fmt(Date.parse('2026-11-05T23:00:00+09:00'), true), '2026-11-05 23:00');
});

test('シリアル番号の 10 進・16 進変換', () => {
    assert.equal(Core.decToHex('255'), 'FF');
    assert.equal(Core.decToHex('4096'), '1000');
    assert.equal(Core.decToHex('123456789012345678901234567890'), '018EE90FF6C373E0EE4E3F0AD2');
    assert.equal(Core.hexToDec('01:8E:E9:0F:F6:C3:73:E0:EE:4E:3F:0A:D2'), '123456789012345678901234567890');
});

test('証明書本体から有効開始を読む', () => {
    const pem = fakePem('2026-11-05 22:59:30', '2027-11-30 23:59:59', '12345');
    assert.equal(Core.pemNotBefore(pem), Date.parse('2026-11-05T22:59:30+09:00'));
    assert.equal(Core.pemNotBefore('not a certificate'), null);
});

test('ファイル種別の判定', () => {
    assert.equal(Core.detect(ACME_HEADERS).type, 'ACME');
    const client = SERVER_HEADERS.map(h => (h === 'dNSName' ? 'rfc822Name' : h));
    assert.equal(Core.detect(client).type, 'CLIENT');
    assert.equal(Core.detect(['a', 'b', 'c']).type, 'UNKNOWN');
    // 列名が違っても 46 列なら位置で読み、警告を出す
    const renamed = SERVER_HEADERS.map(h => (h === '主体者DN' ? '証明書DN(仮)' : h));
    const info = Core.detect(renamed);
    assert.equal(info.type, 'SERVER');
    assert.equal(info.map.dn, 3);
    assert.ok(info.warnings.some(w => w.includes('主体者DN')));
});

test('A: 修正後に発行された証明書だけなら対象外', () => {
    const { by } = run([cert('a.example.ac.jp', '2026-11-07 10:00:00')]);
    assert.equal(by['a.example.ac.jp'].cls, 'A');
});

test('C1: 修正前の手動発行で後継なし', () => {
    const { by, res } = run([cert('c1.example.ac.jp', '2026-03-10 10:00:00')]);
    assert.equal(by['c1.example.ac.jp'].cls, 'C1');
    assert.equal(by['c1.example.ac.jp'].route, 'manual');
    assert.equal(res.summary.target, 1);
});

test('C2: 修正前の ACME 発行で、アカウントが有効', () => {
    const { by } = run([cert('c2.example.ac.jp', '2026-10-20 10:00:00', { acme: true, notAfter: '2027-01-17 10:00:00' })], [acme('c2.example.ac.jp')]);
    assert.equal(by['c2.example.ac.jp'].cls, 'C2');
    assert.equal(by['c2.example.ac.jp'].acme.accountId, 'acct-c2.example.ac.jp');
});

test('C2: ACME 情報 TSV が無くても C2 とし、未確認である旨を理由に出す', () => {
    const { by } = run([cert('c2b.example.ac.jp', '2026-10-20 10:00:00', { acme: true })], null);
    assert.equal(by['c2b.example.ac.jp'].cls, 'C2');
    assert.ok(by['c2b.example.ac.jp'].reasons[0].includes('未読込'));
});

test('B: 旧証明書シリアル番号で紐付く後継がある', () => {
    const { by } = run([
        cert('b1.example.ac.jp', '2026-02-01 10:00:00', { serial: '5001', state: '8' }),
        cert('b1.example.ac.jp', '2026-11-10 10:00:00', { serial: '5002', oldSerial: '5001', state: '6' })
    ]);
    const s = by['b1.example.ac.jp'];
    assert.equal(s.cls, 'B');
    assert.equal(s.successor.level, 'linked');
    assert.equal(s.successor.serialHex, Core.decToHex('5002'));
    assert.equal(s.nValid, 2);
    assert.equal(s.nAffected, 1);
});

test('B: ACME は主体者DN と dNSName の一致で後継とみなす（重複する旧証明書が複数あっても 1 サーバ）', () => {
    const { by, res } = run([
        cert('b2.example.ac.jp', '2026-09-01 10:00:00', { acme: true }),
        cert('b2.example.ac.jp', '2026-10-25 10:00:00', { acme: true }),
        cert('b2.example.ac.jp', '2026-11-08 10:00:00', { acme: true })
    ], [acme('b2.example.ac.jp')]);
    assert.equal(by['b2.example.ac.jp'].cls, 'B');
    assert.equal(by['b2.example.ac.jp'].successor.level, 'dn');
    assert.equal(res.servers.length, 1);
    assert.equal(res.summary.validAffectedCerts, 2);
});

test('B: 後継が未取得ならフラグを立てる', () => {
    const { by } = run([
        cert('b3.example.ac.jp', '2026-02-01 10:00:00', { serial: '5101' }),
        cert('b3.example.ac.jp', '2026-11-12 10:00:00', { serial: '5102', oldSerial: '5101', state: '4' })
    ]);
    assert.equal(by['b3.example.ac.jp'].cls, 'B');
    assert.ok(by['b3.example.ac.jp'].flags.includes('successor-unfetched'));
});

test('D: 後継の dNSName が旧証明書のホスト名を含まない', () => {
    const { by } = run([
        cert('d1.example.ac.jp', '2026-02-01 10:00:00', { dns: 'dNSName=d1.example.ac.jp,dNSName=www.d1.example.ac.jp' }),
        cert('d1.example.ac.jp', '2026-11-10 10:00:00', { dns: 'dNSName=d1.example.ac.jp' })
    ]);
    assert.equal(by['d1.example.ac.jp'].cls, 'D');
    assert.ok(by['d1.example.ac.jp'].reasons[0].includes('dNSName'));
});

test('ACME と手動発行が併存: 最新が ACME なら要再発行・ACME（旧手動証明書ありのフラグ）、最新が手動なら要確認', () => {
    const { by } = run([
        cert('d2.example.ac.jp', '2026-01-15 10:00:00'),
        cert('d2.example.ac.jp', '2026-10-15 10:00:00', { acme: true }),
        cert('d2m.example.ac.jp', '2026-08-15 10:00:00', { acme: true }),
        cert('d2m.example.ac.jp', '2026-10-01 10:00:00'),
        cert('d2x.example.ac.jp', '2026-01-15 10:00:00'),
        cert('d2x.example.ac.jp', '2026-10-15 10:00:00', { acme: true })
    ], [acme('d2.example.ac.jp'), acme('d2m.example.ac.jp'), acme('d2x.example.ac.jp', '2')]);
    const s = by['d2.example.ac.jp'];
    assert.equal(s.cls, 'C2');
    assert.equal(s.route, 'mixed');
    assert.ok(s.flags.includes('manual-remaining'));
    assert.ok(s.reasons.join('').includes('手動発行（CSR）の証明書も有効なまま'));
    assert.equal(by['d2m.example.ac.jp'].cls, 'D');
    assert.equal(by['d2m.example.ac.jp'].reason, 'mixed');
    assert.equal(by['d2x.example.ac.jp'].cls, 'D', '最新が ACME でもアカウントが無効なら要確認');
    assert.equal(by['d2x.example.ac.jp'].reason, 'acme-inactive');
    const { by: noAcme } = run([cert('d2.example.ac.jp', '2026-01-15 10:00:00'), cert('d2.example.ac.jp', '2026-10-15 10:00:00', { acme: true })], null);
    assert.equal(noAcme['d2.example.ac.jp'].cls, 'C2', 'ACME 情報 TSV が無ければ、単独の ACME と同じく未確認のまま要再発行・ACME');
});

test('D: ACME 発行だがアカウントが無効、または ACME 情報に無い', () => {
    const certs = [
        cert('d3.example.ac.jp', '2026-10-15 10:00:00', { acme: true }),
        cert('d4.example.ac.jp', '2026-10-15 10:00:00', { acme: true })
    ];
    const { by } = run(certs, [acme('d3.example.ac.jp', '2')]);
    assert.equal(by['d3.example.ac.jp'].cls, 'D');
    assert.equal(by['d4.example.ac.jp'].cls, 'D');
});

test('D: 更新申請が処理中', () => {
    const pending = { '主体者DN': dn('d5.example.ac.jp'), '状態': '1', '証明書プロファイルID': '3', '発行・更新申請-日時': '2026-11-12 09:00:00', 'CSR': 'X' };
    const { by } = run([cert('d5.example.ac.jp', '2026-03-01 10:00:00'), pending]);
    assert.equal(by['d5.example.ac.jp'].cls, 'D');
    assert.ok(by['d5.example.ac.jp'].reasons[0].includes('処理中'));
});

test('境界: 処理完了が修正前なら対象、有効開始が修正後なら対象外', () => {
    const { by } = run([
        cert('e1.example.ac.jp', '2026-11-05 22:59:00'),
        cert('e2.example.ac.jp', '2026-11-05 23:00:00')
    ]);
    assert.equal(by['e1.example.ac.jp'].cls, 'C1');
    assert.equal(by['e2.example.ac.jp'].cls, 'A');
});

test('境界: 証明書本体の notBefore だけで決める（処理完了日時が基準より後でも、notBefore が前なら対象）', () => {
    const { by } = run([cert('e3.example.ac.jp', '2026-11-05 22:40:00', { completed: '2026-11-05 23:10:00' })]);
    assert.equal(by['e3.example.ac.jp'].cls, 'C1');
    assert.equal(by['e3.example.ac.jp'].certs[0].aff, 'yes');
});

test('境界: 有効開始が十分前なら、処理完了（取得）が修正後でも対象', () => {
    const { by } = run([cert('e4.example.ac.jp', '2026-11-04 10:00:00', { completed: '2026-11-06 09:00:00' })]);
    assert.equal(by['e4.example.ac.jp'].cls, 'C1');
});

test('境界: 時刻が取れず日付が修正完了日と同じなら判定不能', () => {
    const base = { noPem: true, completed: '' };
    const { by } = run([
        cert('e5.example.ac.jp', '2026-11-05 00:00:00', base),
        cert('e6.example.ac.jp', '2026-11-04 00:00:00', base),
        cert('e7.example.ac.jp', '2026-11-06 00:00:00', base)
    ]);
    assert.equal(by['e5.example.ac.jp'].cls, 'D');
    assert.equal(by['e6.example.ac.jp'].cls, 'C1');
    assert.equal(by['e7.example.ac.jp'].cls, 'A');
});

test('失効済み・期限切れ・エラー・クライアント証明書は数えない', () => {
    const info = Core.detect(SERVER_HEADERS);
    const read = o => Core.readServerRow(rowOf(SERVER_HEADERS, o), info.map);
    const skip = o => read(o).skip;
    // 失効済みは「対象だが対応不要」の集計のために読み、分類には使わない
    assert.equal(read(cert('x.example.ac.jp', '2026-03-01 10:00:00', { revoked: '2026-04-01 10:00:00' })).revoked, true);
    assert.equal(read(cert('x.example.ac.jp', '2026-03-01 10:00:00', { state: '7' })).revoked, true);
    assert.equal(read(cert('x.example.ac.jp', '2026-03-01 10:00:00', { state: '2' })).revoked, undefined, '失効処理中（状態 2）は失効済みとしない');
    assert.equal(skip(cert('x.example.ac.jp', '2026-03-01 10:00:00', { profile: '13' })), 'nonserver');
    assert.equal(skip({ '主体者DN': dn('x.example.ac.jp'), '状態': '-2', '証明書プロファイルID': '3' }), 'error');
    const { res } = run([cert('old.example.ac.jp', '2025-03-01 10:00:00', { notAfter: '2026-04-01 23:59:59' })]);
    assert.equal(res.servers.length, 0);
    assert.equal(res.summary.expiredCerts, 1);
});

test('シリアル一覧があれば日時より優先する', () => {
    const def = { affected: { issuedBefore: '2026-11-05T23:00:00+09:00', serials: { format: 'hex', values: ['1F41'] } } };
    const { by } = run([
        cert('s1.example.ac.jp', '2026-11-07 10:00:00', { serial: '8001' }),   // 0x1F41: 修正後の発行だが一覧にある
        cert('s2.example.ac.jp', '2026-03-01 10:00:00', { serial: '8002' })    // 修正前の発行だが一覧にない
    ], null, def);
    assert.equal(by['s1.example.ac.jp'].cls, 'C1');
    assert.equal(by['s2.example.ac.jp'].cls, 'A');
});

test('補助フラグ: ACME 移行可、ARI 非対応の可能性、失効前に満了', () => {
    const def = { affected: { issuedBefore: '2026-11-05T23:00:00+09:00' }, ariStartedAt: '2026-11-08T00:00:00+09:00', revocationAt: '2026-12-01T00:00:00+09:00' };
    const { by } = run([
        cert('f1.example.ac.jp', '2026-03-01 10:00:00'),
        cert('f2.example.ac.jp', '2026-10-01 10:00:00', { acme: true, notAfter: '2026-12-29 10:00:00' }),
        cert('f3.example.ac.jp', '2025-12-01 10:00:00', { notAfter: '2026-11-25 23:59:59' })
    ], [acme('f1.example.ac.jp'), acme('f2.example.ac.jp')], def);
    assert.deepEqual([...by['f1.example.ac.jp'].flags].sort(), ['acme-available']);
    assert.ok(by['f2.example.ac.jp'].flags.includes('ari-suspect'));
    assert.ok(by['f2.example.ac.jp'].flags.includes('auto-renew-likely'));
    assert.ok(by['f3.example.ac.jp'].flags.includes('expires-before-revocation'));
});

test('対象条件が未設定なら ready にならない', () => {
    assert.equal(Core.normalizeDef(null).ready, false);
    assert.equal(Core.normalizeDef({ affected: { issuedBefore: '' } }).ready, false);
    assert.equal(Core.normalizeDef(DEF).ready, true);
});

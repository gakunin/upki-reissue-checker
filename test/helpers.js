// テスト用: index.html からコアを取り出し、合成データを作るための補助関数。
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');

function loadCore() {
    const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');
    const m = /<script id="core">([\s\S]*?)<\/script>/.exec(html);
    if (!m) throw new Error('core script not found');
    const ctx = { atob, BigInt, Date, Uint8Array, Int32Array, DataView, TextEncoder, TextDecoder, Object, Array, String, Math, isNaN };
    vm.createContext(ctx);
    vm.runInContext(m[1], ctx);
    return ctx.UPKICore;
}

// マニュアル 2-3 節の列名（サーバ証明書 一括ダウンロード TSV）
const SERVER_HEADERS = [
    '発行・更新申請-申請ID', '発行・更新申請-操作ID', 'ignoreInvalidRecordフラグ', '主体者DN', 'ドメインID',
    '発行・更新申請-日時', '発行・更新申請-処理完了日時', '発行・更新申請-登録担当者ID', '申請種別', '業務モデル',
    '証明書プロファイルID', '状態', '利用管理者氏名', '利用管理者所属', '利用管理者mail', '利用管理者FQDN',
    '利用管理者ソフトウェア名・バージョン', 'CSR', 'dNSName', '発行・更新申請-確認項目フラグ',
    '発行・更新申請-トランザクションID', '発行・更新申請-認証局連携APIエラーコード', '発行・更新申請-証明書',
    '発行・更新申請-シリアル番号', '発行・更新申請-FingerPrint', '発行・更新申請-証明書有効開始',
    '発行・更新申請-証明書有効期限', 'URL期限', 'アクセスPIN', 'その他送信先アドレス', 'その他送信先アドレス2',
    '失効申請-申請ID', '失効申請-操作ID', '失効申請-日時', '失効申請-処理完了日時', '失効申請-登録担当者ID',
    '失効申請-失効理由コード', '失効申請-失効理由コメント', '失効申請-確認項目フラグ', '失効申請-トランザクションID',
    '失効申請-認証局連携APIエラーコード', '失効申請-利用管理者mail', '旧証明書シリアル番号',
    '証明書リプレース依頼メール送信フラグ', 'ダウンロード方法', '最終更新日'
];
const ACME_HEADERS = [
    '申請ID', '主体者DN', 'ドメインID', '申請日時', '申請登録担当者ID', '申請種別', '証明書プロファイルID', '状態',
    '利用管理者氏名', '利用管理者所属', '利用管理者mail', '利用管理者FQDN', '利用管理者ソフトウェア名・バージョン',
    'dNSName', '申請トランザクションID', 'ACMEアカウントID', 'certbotコマンド', '失効理由コード', '失効理由コメント', '最終更新日'
];

function rowOf(headers, obj) {
    return headers.map(h => (h in obj ? String(obj[h]) : ''));
}

// 判定に必要な構造だけを持つ合成証明書（署名なし）。notBefore/notAfter は JST の 'YYYY-MM-DD HH:MM:SS'。
function der(tag, body) {
    const len = body.length;
    const head = len < 0x80 ? [tag, len] : len < 0x100 ? [tag, 0x81, len] : [tag, 0x82, len >> 8, len & 0xff];
    return Buffer.concat([Buffer.from(head), body]);
}
function utcTime(t) {
    const d = /(Z|[+-]\d\d:\d\d)$/.test(t) ? new Date(t) : new Date(t.replace(' ', 'T') + '+09:00');
    const s = d.toISOString().replace(/[-:T]/g, '').slice(2, 14) + 'Z';
    return der(0x17, Buffer.from(s, 'ascii'));
}
// key: 公開鍵を表す任意の文字列。省略時はシリアル番号ごとに別の鍵になる。同じ key を渡すと「同じ鍵」の証明書になる。
// issuer: 発行者（Issuer）の CN。notBefore / notAfter は JST の 'YYYY-MM-DD HH:MM:SS'、または ISO 8601（Z / +09:00 付き）。
function fakePem(notBefore, notAfter, serialDec, key, issuer = 'NII Open Domain CA - G8 RSA') {
    let hex = BigInt(serialDec).toString(16);
    if (hex.length % 2) hex = '0' + hex;
    const name = cn => der(0x30, der(0x31, der(0x30, Buffer.concat([der(0x06, Buffer.from('550403', 'hex')), der(0x0C, Buffer.from(cn))]))));
    const spki = der(0x30, Buffer.concat([
        der(0x30, Buffer.from('06092a864886f70d0101010500', 'hex')),
        der(0x03, Buffer.concat([Buffer.from([0]), Buffer.from('synthetic-key:' + (key === undefined ? 'serial-' + serialDec : key))]))
    ]));
    const tbs = der(0x30, Buffer.concat([
        der(0xA0, der(0x02, Buffer.from([2]))),
        der(0x02, Buffer.from(hex, 'hex')),
        der(0x30, Buffer.from('06092a864886f70d01010b0500', 'hex')),
        name(issuer),
        der(0x30, Buffer.concat([utcTime(notBefore), utcTime(notAfter)])),
        name('synthetic.example'),
        spki
    ]));
    const b64 = der(0x30, tbs).toString('base64');
    return '-----BEGIN CERTIFICATE-----' + b64 + '-----END CERTIFICATE-----';
}

module.exports = { loadCore, SERVER_HEADERS, ACME_HEADERS, rowOf, fakePem };

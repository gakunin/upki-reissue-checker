// 確定した判定条件と境界テストのケース（test/boundary.test.js と test/parity.test.js が使う）。
'use strict';
const G7 = ['NII Open Domain CA - G7 RSA', 'NII Open Domain CA - G7 ECC', 'NII Open Domain CA - G8 RSA', 'NII Open Domain CA - G8 ECC'];
// 確定した判定条件（事案定義の形式）
const CONFIRMED = {
    affected: {
        issuedBefore: '2026-11-05T10:57:00Z',
        smimeIssuedBefore: '2026-11-05T13:00:00Z',
        issuers: {
            tls: G7,
            smime: ['SECOM Passport for PublicID SMIME RSA CA 2023', 'SECOM Passport for PublicID SMIME RSA CA 2024'],
            other: ['JPRS Domain Validation Authority - G4']
        }
    }
};
const G8R = 'NII Open Domain CA - G8 RSA', G8E = 'NII Open Domain CA - G8 ECC', G7R = 'NII Open Domain CA - G7 RSA';
const SM23 = 'SECOM Passport for PublicID SMIME RSA CA 2023', SM24 = 'SECOM Passport for PublicID SMIME RSA CA 2024';

const VERDICT = { '対象': 'reissue', '対象外': 'not-affected', '対応不要（満了済み）': 'no-action/expired', '対応不要（失効済み）': 'no-action/revoked' };

const CASES = [
    [1, G8R, '2026-11-05T10:56:59Z', '対象'],
    [2, G8R, '2026-11-05T10:57:00Z', '対象外'],
    [3, G8E, '2026-11-05T12:00:00Z', '対象外'],          // 閾値を 13:00Z にしていると誤って「対象」になる
    [4, G7R, '2025-12-01T00:00:00Z', '対象'],
    [5, SM24, '2026-11-05T12:59:59Z', '対象'],
    [6, SM24, '2026-11-05T13:00:00Z', '対象外'],
    [7, SM23, '2026-11-05T11:00:00Z', '対象'],            // S/MIME は 13:00Z 基準
    [8, G8R, '2026-11-05T19:56:59+09:00', '対象'],        // JST 表記を UTC に換算できるか
    [9, G8R, '2026-11-05T19:57:00+09:00', '対象外'],
    [10, 'NII Open Domain CA - G9 RSA', '2026-01-01T00:00:00Z', '対象外'],   // 部分一致のバグ検出
    [11, G8R, '2025-06-01T00:00:00Z', '対応不要（満了済み）', { notAfter: '2026-07-01T00:00:00Z' }],
    [12, G8R, '2026-03-01T00:00:00Z', '対応不要（失効済み）', { revoked: true }]
];
module.exports = { CONFIRMED, CASES, VERDICT, G7, G8R, G8E, G7R, SM23, SM24 };

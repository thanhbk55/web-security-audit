# Webサイト セキュリティ設定診断サマリー

**診断サイト数：** 4  
**診断日時：** 2026-12-08T01:30:00.000Z

## 複数サイトに共通する主な対応事項

| 優先度 | 診断項目 | 該当サイト | サイト |
| --- | --- | ---: | --- |
| P1 | SPF（送信を許可するサーバーの指定） | 1 / 4 | www.example.ne.jp |
| P1 | 証明書の有効期間 | 1 / 4 | blog.example.org |
| P1 | 外部スクリプト | 1 / 4 | blog.example.org |
| P2 | Content Security Policy（CSP） | 2 / 4 | www.example.co.jp, www.example.ne.jp |
| P2 | HTTP Strict Transport Security（HSTS） | 2 / 4 | www.example.co.jp, www.example.ne.jp |
| P2 | CookieのSecure属性 | 1 / 4 | www.example.co.jp |
| P2 | ドメインの登録期限 | 1 / 4 | www.example.ne.jp |
| P2 | DMARC（なりすましメールの取り扱い） | 1 / 4 | www.example.co.jp |
| P2 | クリックジャッキング対策 | 1 / 4 | www.example.ne.jp |
| P2 | 古いコンポーネント | 1 / 4 | www.example.co.jp |
| P3 | CAA（証明書の発行を許可する認証局） | 2 / 4 | www.example.co.jp, blog.example.org |
| P3 | CookieのSameSite属性 | 1 / 4 | www.example.co.jp |
| P3 | DNSSEC | 1 / 4 | www.example.co.jp |
| P3 | DKIM（メールへの電子署名） | 1 / 4 | www.example.co.jp |
| P3 | MTA-STS（メール配送の暗号化） | 1 / 4 | www.example.co.jp |
| P3 | 廃止されたセキュリティヘッダー | 1 / 4 | www.example.co.jp |
| P3 | Permissions-Policy | 1 / 4 | www.example.co.jp |
| P3 | X-Content-Type-Options | 1 / 4 | www.example.co.jp |
| P3 | 旧式のTLSバージョン（1.0／1.1） | 1 / 4 | www.example.co.jp |
| P3 | サブリソース完全性（SRI） | 1 / 4 | www.example.co.jp |

## サイト別の結果

| サイト | 総合 | 確認済みの問題 | 潜在的リスク | 改善推奨 | 証明書の有効期限 | ドメインの有効期限 |
| --- | --- | ---: | ---: | ---: | --- | --- |
| blog.example.org (公式ブログ) | 対応が必要です | 0 | 2 | 1 | 2026-12-12 | 2028-03-31 |
| www.example.ne.jp (キャンペーンサイト) | 対応が必要です | 1 | 1 | 3 | 2027-01-30 | 2026-12-31 |
| www.example.co.jp (コーポレートサイト) | 改善を推奨します | 2 | 1 | 13 | 2027-02-16 | 2028-03-31 |
| shop.example.jp (オンラインショップ) | 診断範囲内で問題は見つかりませんでした | 0 | 0 | 0 | 2027-01-30 | 2028-03-31 |

---

本レポートは情報提供を目的としています。外部から確認できる設定のみに基づいており、Webサイトの安全性を保証するものではありません。

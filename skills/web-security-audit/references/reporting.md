# Writing the summary

The tool writes the full report files. This page is about the message you give the user in chat, and the optional analyst comments you add to a report with `--notes`.

## Shape of the chat answer

1. **One-line status**, using the tool's overall result (action required / improvements recommended / good with minor improvements / no issues found in the checked scope / incomplete).
2. **Limitations**, if any (`summary.limitations`): unreachable, bot challenge, redirect to another host.
3. **What to do**, P1 then P2: each with one sentence on why it matters and who usually fixes it. Then any P3 *confirmed issue*, briefly. Group the remaining P3 recommendations in one line.
4. **What is in good shape**, in one or two lines. People need to hear this too.
5. **Where the files are**, and an offer: a branded HTML report, another language, a re-check after fixes.

Keep it to what fits on one screen. The details are in the report.

For a batch: totals first, then the sites that need attention, then the fixes that apply to many sites at once, then upcoming certificate and domain expiry dates.

For a comparison: resolved items first (credit the work), then anything new, then what is still open.

## Which report file to point to

Reports come in four templates (`--template`): `full`, `executive` (short, for a decision-maker), `checklist` (tasks for whoever makes the changes) and `periodic` (recurring report built around changes since the last check). Offer the one that fits the reader instead of always the full report, and name the file you are pointing to. If the user asks for a monthly or regular report and no earlier result is stored, say that the first periodic report has nothing to compare with yet.

## Analyst comments (`--notes`)

Write three to six sentences, or a short list, covering what the generic texts cannot: the order to do things in for this site, the one item you would not postpone, anything you checked beyond the tool (with source), and any caveat about the result. Do not repeat the findings table. Do not make claims the evidence does not support.

## Language

Write in the user's language. Reports are available in English (`en`), Japanese (`ja`), Vietnamese (`vi`), Korean (`ko`), Simplified Chinese (`zh`), Spanish (`es`), French (`fr`) and German (`de`); for any other language, generate the English report and give your own summary in the user's language, noting that the report file is in English. When you summarise in one of the report languages, use the same terms for the classifications and priorities as the report does (read them from the report rather than translating them yourself).

## Japanese conventions (日本語で書く場合)

- 文体は「です・ます」調。断定しすぎず、確認できた事実と推奨を分けて書く。
- 分類の訳語はレポートと揃える: 確認済みの問題 / 潜在的リスク / 改善推奨 / 確認不可 / 参考情報 / 問題なし / 対象外。
- 優先度: P1 至急対応、P2 計画的に対応、P3 機会を見て対応。
- カタカナ語は長音を付ける表記で統一する（サーバー、ブラウザー、ヘッダー、リゾルバー、レジストラー）。
- 「安全です」「問題ありません（全体として）」とは書かない。「診断した範囲では問題は見つかりませんでした」と書く。
- 「脆弱性」は確認済みの問題に限って使う。ヘッダー未設定などは「未設定」「改善推奨」と表現する。
- 日付は「2026年12月8日」の形式。期限は残り日数も添える。
- 依頼先が分かるように書く（例: 「サーバー管理会社へ依頼」「DNS を管理している事業者の管理画面で設定」「メールサービスの管理者が設定」）。
- 参考として IPA「安全なウェブサイトの作り方」や「TLS暗号設定ガイドライン」に触れると、国内の読み手には根拠が伝わりやすい。

### 例

> **example.co.jp の診断結果: 改善を推奨します**
>
> 緊急の問題は見つかりませんでした。計画的な対応をおすすめする項目が 3 件あります。
>
> 1. **セッション Cookie に Secure 属性がありません（P2・確認済みの問題）** — ログイン状態を保持する Cookie が暗号化されていない通信でも送信され得る状態です。アプリケーション側（PHP の設定）で対応できます。
> 2. **PHP 7.4 の利用がうかがえます（P2・潜在的リスク）** — 公開されているバージョン情報によるものです。サポートは 2022年11月に終了しています。ホスティング事業者に実際の状況をご確認ください。
> 3. **DMARC が監視モードです（P2・改善推奨）** — なりすましメールは報告されますが、配信は止まりません。レポートを確認のうえ、quarantine への引き上げをご検討ください。
>
> そのほか、軽微な改善項目が 11 件あります（HSTS、CAA レコードなど）。証明書、HTTPS へのリダイレクト、SPF、ドメインの登録期限は問題ありませんでした。
>
> 詳細レポート: `wsa-results/www.example.co.jp/2026-12-08T01-30-00Z/report.ja.html`
> 貴社のロゴ入りでお客様向けのレポートを作成することもできます。

## English example

> **example.com: improvements recommended**
>
> Nothing urgent. Three items are worth scheduling:
>
> 1. **Session cookie without `Secure` (P2, confirmed issue)**: the login cookie can travel over unencrypted HTTP. Fixed in the application's session settings.
> 2. **PHP 7.4 announced by the server (P2, potential risk)**: out of security support since November 2022. Please confirm with your host whether fixes are back-ported, and plan the upgrade.
> 3. **DMARC in monitoring mode (P2, recommendation)**: forged mail is reported but still delivered. Review the reports, then move to `quarantine`.
>
> Eleven minor improvements are listed in the report (HSTS, CAA and others). Certificate, HTTPS redirect, SPF and domain registration are in good order.
>
> Full report: `wsa-results/www.example.com/2026-12-08T01-30-00Z/report.en.html`. I can also produce a branded version for your client.

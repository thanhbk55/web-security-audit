<div align="center">

<img src="tools/site/icon.svg" width="64" height="64" alt="">

# web-security-audit

**お客様にそのまま渡せる、Webサイトのセキュリティ設定診断。**

Claude Code、Codex など Agent Skills に対応したエージェント向けのスキルと、依存パッケージのない Node.js 製 CLI です。<br>
Webサイトの外部から確認できるセキュリティ設定を診断し、優先度と根拠の付いたレポートを作成します。

[**ライブデモ**](https://thanhbk55.github.io/web-security-audit/ja/) · [はじめ方](#はじめ方) · [レポートのテンプレート](#レポートのテンプレートを選ぶ) · [インストール](#インストール) · [English](README.md)

[![CI](https://github.com/thanhbk55/web-security-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/thanhbk55/web-security-audit/actions/workflows/ci.yml)
[![Pages](https://github.com/thanhbk55/web-security-audit/actions/workflows/pages.yml/badge.svg)](https://thanhbk55.github.io/web-security-audit/ja/)

`41 の診断項目` · `5 分野` · `8 言語` · `4 種類のテンプレート` · `依存関係なし` · `API キー不要`

</div>

<p align="center">
  <a href="https://thanhbk55.github.io/web-security-audit/ja/#templates"><img src="docs/images/demo.ja.webp" width="820" alt="デモサイトのライブプレビュー。4種類のテンプレートと複数の言語を切り替えている様子。"></a>
  <br><sub>1回の診断から、4種類の文書を8言語で。<a href="https://thanhbk55.github.io/web-security-audit/ja/#templates">ライブプレビューを試す</a></sub>
</p>

> [!IMPORTANT]
> ご自身が所有している、または診断の許可を得ている Webサイトにのみ使用してください。本ツールは外部から確認できる設定の診断であり、ペネトレーションテストではありません。また、サイトが「安全である」と保証することはありません。

## はじめ方

<p align="center"><img src="docs/images/how-it-works.ja.svg" width="900" alt="仕組み：エージェントに依頼（または CLI を実行）→ wsa CLI が DNS、TLS 接続、通常の Web リクエストで確認 → 41 項目の根拠と参考資料を含む result.json → full、executive、checklist、periodic のレポートを 8 言語で作成。"></p>

**1. スキルをインストール**（Claude Code、Codex など。[ほかの方法](#インストール)）

```bash
npx skills add thanhbk55/web-security-audit
```

**2. エージェントに、ふだんの言葉で依頼**

> *このWebサイトのセキュリティ設定を診断して、お客様向けの概要版レポートを作成してください。*<br>
> *診断結果から、開発会社に渡す対応チェックリストを作ってください。*<br>
> *sites.csv のサイトをすべて診断して、先月の結果と比較してください。*

エージェントが同梱の CLI を実行し、結果をサイトの状況に合わせて整理・説明し、レポートの保存場所を案内します。

**3. CLI を直接実行することもできます**（Node.js 20 以上、エージェント不要）

```bash
npx --yes github:thanhbk55/web-security-audit audit example.co.jp --lang ja --template full,executive
```

```text
example.co.jp
  診断日時：2026年12月8日 10:57 UTC · 41 項目
  総合：改善を推奨します
  確認済みの問題：2 · 潜在的リスク：0 · 改善推奨：5 · 問題なし：19 · 確認不可：1
  診断上の制約：なし

  推奨される対応（優先度順）
    P2  [確認済みの問題 / 中]  HTTPからHTTPSへのリダイレクト：…
    ...

  result.json         wsa-results/example.co.jp/2026-12-08T10-57-31Z/result.json
  report.ja.html      wsa-results/example.co.jp/2026-12-08T10-57-31Z/report.ja.html
  executive.ja.html   wsa-results/example.co.jp/2026-12-08T10-57-31Z/executive.ja.html
  ...
```

`.html` ファイルをブラウザーで開いてください。単一ファイルで完結しており、ブラウザーの印刷機能でそのまま PDF にできます。

<p align="center"><a href="https://thanhbk55.github.io/web-security-audit/demo/full.ja.html"><img src="docs/images/template-full.ja.webp" width="680" alt="詳細版レポートの1ページ目。総評、分類ごとの件数、担当者コメント、優先度順の対応事項。"></a></p>

## レポートのテンプレートを選ぶ

1 回の診断から、4 種類の文書を作成できます。どのテンプレートも同じ診断結果から作成されるため、内容が食い違うことはありません。テンプレートは表示する範囲を選ぶだけで、検出事項の分類を変えることはなく、診断の範囲・限界と免責事項は必ず含まれます。

| | テンプレート | 渡す相手 | 内容 |
| --- | --- | --- | --- |
| 📘 | `full`（既定） | 記録として全体を確認したい方 | 総評、優先度順の対応事項、前回からの変化、すべての検出事項の根拠・設定例・参考資料、問題のなかった項目 |
| 📄 | `executive` | 判断はするが設定作業はしない、お客様のご担当者や管理者 | 総合的な状況、判断が必要な項目とその理由・対応方法、軽微な項目の一覧。根拠の表は省略 |
| ✅ | `checklist` | 実際に設定を変更する方（開発者、ホスティング事業者、DNS 管理者） | 優先度 P1〜P3 別のタスク、対応方法、検出された環境向けの設定例、確認用の根拠。担当者・期限・完了日の記入欄付き。Markdown 版は GitHub、Jira、Backlog にタスクリストとして貼り付け可能 |
| 📅 | `periodic` | 保守契約などの月次・四半期報告 | 現在の状況、前回から解消・新規・変化した項目、証明書とドメインの有効期限、未対応の項目 |

<table>
  <tr>
    <td width="50%" valign="top"><a href="https://thanhbk55.github.io/web-security-audit/demo/full.ja.html"><img src="docs/images/card-full.ja.webp" alt="詳細版：総評と優先度順の対応事項"></a><br><b>full</b>：総評、優先度、すべての根拠 · <a href="https://thanhbk55.github.io/web-security-audit/demo/full.ja.html">サンプルを開く</a></td>
    <td width="50%" valign="top"><a href="https://thanhbk55.github.io/web-security-audit/demo/executive.ja.html"><img src="docs/images/card-executive.ja.webp" alt="概要版：対応をご検討いただきたい項目と、その理由・対応方法"></a><br><b>executive</b>：判断が必要な項目と理由 · <a href="https://thanhbk55.github.io/web-security-audit/demo/executive.ja.html">サンプルを開く</a></td>
  </tr>
  <tr>
    <td width="50%" valign="top"><a href="https://thanhbk55.github.io/web-security-audit/demo/checklist.ja.html"><img src="docs/images/card-checklist.ja.webp" alt="対応チェックリスト：優先度別のタスク、対応方法、設定例"></a><br><b>checklist</b>：対応方法と設定例付きのタスク · <a href="https://thanhbk55.github.io/web-security-audit/demo/checklist.ja.html">サンプルを開く</a></td>
    <td width="50%" valign="top"><a href="https://thanhbk55.github.io/web-security-audit/demo/periodic.ja.html"><img src="docs/images/card-periodic.ja.webp" alt="定期診断レポート：前回の診断から解消・新規・変化した項目"></a><br><b>periodic</b>：前回からの変化 · <a href="https://thanhbk55.github.io/web-security-audit/demo/periodic.ja.html">サンプルを開く</a></td>
  </tr>
</table>

**すべてのテンプレートを全 8 言語で**、[ライブデモ](https://thanhbk55.github.io/web-security-audit/ja/#templates)で切り替えながら確認できます。

### どれを渡せばよいか

| 場面 | テンプレート |
| --- | --- |
| 設定作業をしないお客様への報告 | `executive`（詳細として `full` を添付） |
| 開発会社やホスティング事業者への作業依頼 | `checklist` |
| 毎月の保守報告 | `periodic`（毎回同じ `--out` フォルダーで実行） |
| 診断内容の記録 | `full` |

```bash
# 1 回の診断から 3 種類の文書を作成
wsa audit example.co.jp --template full,executive,checklist --lang ja

# 保存済みの結果から、ネットワークに接続せずに再作成
# （テンプレート・言語の変更、自社ロゴ、担当者コメントの追加）
wsa report wsa-results/example.co.jp/<日時>/result.json --template periodic --lang ja \
  --brand-name "自社名" --brand-logo logo.png --brand-color "#0b5fff" \
  --client "お客様名 御中" --notes notes.md
```

`wsa` は、リポジトリを clone した場合は `node skills/web-security-audit/scripts/wsa.mjs`、clone しない場合は `npx --yes github:thanhbk55/web-security-audit` のことです。

### 複数サイトをまとめて診断

```bash
wsa audit --input sites.csv --format json,md,html,csv --lang ja
```

サイトのリストは、CSV（`url,label,dkim_selector`。`ドメイン`、`顧客名` などの日本語ヘッダーにも対応。例：[examples/sites.csv](examples/sites.csv)）、JSON、テキストで指定できます。サイトごとのレポートに加え、対応が必要なサイト、多くのサイトに共通する課題、期限が近い証明書とドメインをまとめたサマリーを作成します（[サンプル](https://thanhbk55.github.io/web-security-audit/demo/batch.ja.html)）。結果は毎回 `wsa-results/<ホスト名>/<日時>/` に保存され、次回のレポートには**解消**・**新規**・**変化**した項目が記載されます。データが外部に送信されることはありません。

<p align="center"><a href="https://thanhbk55.github.io/web-security-audit/demo/batch.ja.html"><img src="docs/images/batch.ja.webp" width="680" alt="複数サイトのサマリー。合計件数、サイトに共通する主な対応事項、サイトごとの証明書とドメインの有効期限。"></a></p>

## レポートの言語

<p align="center"><img src="docs/images/languages.webp" width="900" alt="同じレポートを英語、日本語、ベトナム語、韓国語、中国語（簡体字）、スペイン語、フランス語、ドイツ語で表示したもの。"></p>

| | `--lang` | サンプル | | `--lang` | サンプル |
| --- | --- | --- | --- | --- | --- |
| 日本語 | `ja` | [開く](https://thanhbk55.github.io/web-security-audit/demo/full.ja.html) | 简体中文 | `zh` | [開く](https://thanhbk55.github.io/web-security-audit/demo/full.zh.html) |
| English | `en` | [開く](https://thanhbk55.github.io/web-security-audit/demo/full.en.html) | Español | `es` | [開く](https://thanhbk55.github.io/web-security-audit/demo/full.es.html) |
| Tiếng Việt | `vi` | [開く](https://thanhbk55.github.io/web-security-audit/demo/full.vi.html) | Français | `fr` | [開く](https://thanhbk55.github.io/web-security-audit/demo/full.fr.html) |
| 한국어 | `ko` | [開く](https://thanhbk55.github.io/web-security-audit/demo/full.ko.html) | Deutsch | `de` | [開く](https://thanhbk55.github.io/web-security-audit/demo/full.de.html) |

本文、根拠の項目名、日付まで各言語に合わせています。エージェントの説明は、依頼に使った言語で行われます。英語・日本語以外の翻訳は、まだネイティブスピーカーによる確認を経ていません。修正のご提案を歓迎します（[手順](CONTRIBUTING.md#adding-a-language)、英語）。

## 診断項目

5 分野・41 項目。すべて公開情報（DNS、TLS ハンドシェイク、少数の通常の Web リクエスト）に基づきます。

| 分野 | 診断項目 |
| --- | --- |
| **HTTPSと証明書** | HTTPS 対応、証明書チェーンの信頼性、有効期間、ホスト名の一致、鍵強度、旧式の TLS（1.0／1.1）、TLS 1.2／1.3 対応、HTTP→HTTPS リダイレクト、HSTS、混在コンテンツ |
| **ブラウザーの保護機能** | Content-Security-Policy、X-Content-Type-Options、クリックジャッキング対策、Referrer-Policy、Permissions-Policy、クロスオリジン分離ヘッダー、CORS、Cookie の `Secure`／`HttpOnly`／`SameSite` 属性、廃止されたヘッダー、security.txt |
| **なりすましメール対策** | MX、SPF（DNS 参照 10 回の上限を含む）、DKIM（セレクターを特定できる場合）、DMARC（RFC 9989）、MTA-STS、TLS-RPT |
| **DNSとドメイン** | DNSSEC（DS と DNSKEY の整合性を含む）、CAA、ネームサーバーの冗長性と整合性、宙に浮いた CNAME、ドメインの登録期限（RDAP。.jp などは WHOIS）、レジストラーロック |
| **ソフトウェアとコンテンツ** | CMS・フレームワーク・サーバーの検出、バージョン情報の公開、サポート終了または既知の脆弱性があるコンポーネント、外部スクリプト、サブリソース完全性（SRI）、ページ内の認証情報やデバッグ出力 |

全項目と判定結果の一覧：[references/checks.md](skills/web-security-audit/references/checks.md)。分野ごとの診断方法と限界：[docs/methodology.md](docs/methodology.md)（英語）。

### 根拠を示せる結果

すべての検出事項に、確認した内容、確認日時、判定の理由、一次情報（IETF、MDN、OWASP、CA/Browser Forum、IPA、ベンダー公式文書）へのリンクが付きます。結果は点数ではなく、次のように分類されます。

| 分類 | 意味 |
| --- | --- |
| 確認済みの問題 | 直接の証拠により確認できた設定上の問題 |
| 潜在的リスク | 問題の可能性を示す情報があるが、外部からは確定できないもの |
| 改善推奨 | 導入が望ましい強化策。未導入であること自体は脆弱性ではない |
| 確認不可 | 結論を出せなかった項目。その旨を明記します |
| 参考情報／問題なし／対象外 | 補足情報と、問題がなかった項目 |

セキュリティヘッダーが未設定であることは「改善推奨」であり、「脆弱性」とは扱いません。DKIM の鍵が見つからない場合は、セレクターを外部から特定できないため「確認不可」とします。重要度は、ページにログインフォームがあるか、セッション Cookie を設定しているかといった状況を踏まえて判定します。A〜F のような総合評価は、意図的に設けていません。優先度は P1（至急対応）、P2（計画的に対応）、P3（機会を見て対応）の 3 段階で、対応方法には検出された技術（nginx、Apache、IIS、Cloudflare、Next.js、WordPress、PHP など）に合わせた設定例が付きます。

## インストール

**Node.js 20 以上**（22 以上を推奨）が必要です。その他の依存パッケージ、ビルド、アカウント登録は不要です。

<details open>
<summary><b>skills.sh</b>（Claude Code、Codex など）</summary>

```bash
npx skills add thanhbk55/web-security-audit
```

対話なしで、ユーザー全体に、両方のエージェントへ追加する場合：

```bash
npx skills add thanhbk55/web-security-audit --skill web-security-audit -g -a claude-code -a codex -y
```

</details>

<details>
<summary><b>Claude Code</b></summary>

Claude Code の中から、プラグインとして追加します。

```text
/plugin marketplace add thanhbk55/web-security-audit
/plugin install web-security-audit@web-security-audit
```

スキルのフォルダーをコピーする方法もあります（プロジェクト単位で使う場合は、プロジェクト内の `.claude/skills/` に配置）。

```bash
git clone https://github.com/thanhbk55/web-security-audit.git
cp -R web-security-audit/skills/web-security-audit ~/.claude/skills/
```

</details>

<details>
<summary><b>Codex</b></summary>

```bash
git clone https://github.com/thanhbk55/web-security-audit.git
mkdir -p ~/.agents/skills && cp -R web-security-audit/skills/web-security-audit ~/.agents/skills/
```

依頼内容に合えば自動で使われます。`$web-security-audit` で明示的に呼び出すこともできます。プロジェクト単位で使う場合は、リポジトリ内の `.agents/skills/` に配置してください。

</details>

<details>
<summary><b>その他のエージェント</b></summary>

Agent Skills 仕様に対応したエージェントであれば、`skills/web-security-audit/` フォルダーをそのまま利用できます。

</details>

## CLI リファレンス

| コマンド | 用途 |
| --- | --- |
| `wsa audit <ドメインまたはURL>...` | 1 つ以上のサイトを診断 |
| `wsa audit --input sites.csv` | CSV・JSON・テキストのリストから診断 |
| `wsa report <result.json>` | 保存済みの結果からレポートを再作成（テンプレート・言語の変更、自社ロゴ、コメントの追加）。ネットワーク接続なし |
| `wsa diff <old.json> <new.json>` | 2 つの結果を比較 |
| `wsa checks --lang ja` | 診断項目の一覧を表示 |

よく使うオプション：`--lang <コード>`、`--template full,executive,checklist,periodic`、`--format json,md,html,csv`、`--out <フォルダー>`、`--dkim-selector <名前>`、`--brand-name`、`--brand-logo`、`--client`、`--notes`、`--fail-on issue|risk|P1|P2|P3`。すべてのオプション：[references/cli.md](skills/web-security-audit/references/cli.md)（英語）、または `wsa --help`。

### CI での利用

```yaml
- uses: actions/setup-node@v4
  with: { node-version: 22 }
- run: npx --yes github:thanhbk55/web-security-audit audit example.co.jp --fail-on issue
```

`--fail-on` を指定すると、検出事項がそのレベルに達した場合に終了コード 2 で終了します。

## 安全性への配慮

- **低負荷。** 1 回の診断でサイトに送るのは、通常の HTTP リクエスト 5 回程度（対象ページ、HTTP 版、`Origin` ヘッダー付きのリクエスト 1 回、`/.well-known/security.txt`）と、証明書および対応プロトコルバージョンを確認するための TLS ハンドシェイク最大 4 回です。このほか、DNS 問い合わせを 50 回程度行います。クローリング、パスの推測、総当たり、脆弱性の悪用、認証の回避は行いません。
- **SSRF・DNS リバインディング対策。** プライベートアドレス、ループバック、リンクローカルなど、非公開アドレスに解決されるホストへは接続しません（ご自身のステージング環境を診断する場合は `--allow-private` を指定）。ホスト名は一度だけ解決して固定し、リダイレクトは毎回検証したうえで、ポート 80／443 に限定します。
- **プロンプトインジェクションへの配慮。** ページの内容や DNS のデータは信頼できないものとして扱います。証拠は無害化・長さ制限され、ページ本文は含まれません。スキルの指示でも、これらをデータとして扱うようエージェントに求めています。HTML レポートはすべての値をエスケープし、スクリプトと外部読み込みを禁止する Content-Security-Policy を設定しています。
- **プライバシー。** テレメトリー、プロジェクト側のサーバー、API キーはありません。Cookie の値は保存せず、検出した認証情報は伏せ字にし、WHOIS／RDAP の登録者情報は読み取りません。
- **サイトを変更しません。** 本ツールは読み取りのみを行います。修正方法は提示しますが、適用はしません。

詳細：[SECURITY.md](SECURITY.md)（英語）。

## 限界

本ツールが確認できるのは、インターネット上の誰もが見ることのできる情報を、ある時点で、あるネットワーク上の 1 か所から観測した結果です。SQL インジェクションやアクセス制御の不備といったアプリケーションの脆弱性は検出できません。ログイン後の画面は対象外です。暗号スイートの列挙やサブドメインの探索は行いません。ソフトウェアのバージョンは、サイトが公開している場合にのみ読み取ります。これらが必要な場合は、専門事業者による脆弱性診断やペネトレーションテストをご利用ください。各項目の限界は [docs/methodology.md](docs/methodology.md) に記載しています。

## 構成

```
skills/web-security-audit/
├── SKILL.md              AI エージェント向けの指示
├── references/           診断項目一覧、結果の読み解き方、報告の書き方、CLI リファレンス
└── scripts/
    ├── wsa.mjs           CLI のエントリーポイント
    └── lib/
        ├── net/          DNS クライアント、TLS プローブ、保護付き HTTP クライアント、WHOIS
        ├── collect/      証拠の収集（DNS、TLS、HTTP、メール、ドメイン、ページ）
        ├── rules/        判定ルール（証拠 → 検出事項の純粋関数）
        ├── data/         シグネチャ、サポート終了情報、参考資料、設定例
        ├── locales/      レポートのテキスト（en、ja、vi、ko、zh、es、fr、de）
        └── report/       テンプレート、Markdown、HTML、CSV、差分
```

診断エンジン、判定ルール、AI 向けの指示は、それぞれ独立した層になっています。診断項目の追加は、ルール 1 つ、テキスト、テストを追加するだけです。詳しくは [docs/design.md](docs/design.md) と [CONTRIBUTING.md](CONTRIBUTING.md)（いずれも英語）をご覧ください。

## 開発

```bash
npm test           # オフラインで動作するテスト一式（DNS・HTTP・TLS・RDAP・WHOIS のモックサーバーを使用）
npm run check      # Agent Skills 仕様に沿っているかを検証
npm run locales    # すべての翻訳を英語の原文と照合
npm run examples   # examples/ を再生成
npm run site       # プロジェクトサイトを _site/ に作成
npm run docs       # references/checks.md を再生成
```

実行時・開発時とも依存パッケージはありません。インストール作業や、第三者ライセンスの管理は不要です。`npm run previews` は `docs/images/` の画像（スクリーンショット、アニメーション、言語一覧、構成図）を再生成するスクリプトで、これだけは追加のソフトウェア（ヘッドレス Chrome と ImageMagick）が必要です。

## ライセンス

[MIT](LICENSE)

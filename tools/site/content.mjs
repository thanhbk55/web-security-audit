// Texts of the project site, in English and Japanese. Report samples come from
// the real renderers; only the landing pages are written here.

export const TEMPLATE_ORDER = ['full', 'executive', 'checklist', 'periodic'];

export const LANGUAGE_NAMES = {
  en: 'English',
  ja: '日本語',
  vi: 'Tiếng Việt',
  ko: '한국어',
  zh: '简体中文',
  es: 'Español',
  fr: 'Français',
  de: 'Deutsch',
};

export const PAGES = {
  en: {
    htmlLang: 'en',
    title: 'web-security-audit: website security checks your clients can read',
    description:
      'Open-source Agent Skill and zero-dependency CLI that audits the externally visible security configuration of websites and writes evidence-backed reports in eight languages and four formats.',
    nav: { how: 'How it works', templates: 'Templates', checks: 'Checks', install: 'Install', github: 'GitHub' },
    otherLang: { code: 'ja', label: '日本語' },
    hero: {
      eyebrow: 'Agent Skill · CLI · Open source (MIT)',
      title: 'Website security checks your clients can actually read',
      lead: 'Audit the externally visible security configuration of a website (HTTPS, headers, cookies, e-mail authentication, DNS and domain) from public information only, and get a prioritised, evidence-backed report.',
      primary: 'See the sample reports',
      secondary: 'Install',
      facts: ['41 checks', '5 areas', '8 languages', '4 report templates', 'No dependencies', 'No API key'],
      imageAlt: 'The first page of a full report: overall status, counts by classification, analyst comments and prioritised actions.',
    },
    how: {
      title: 'How it works',
      steps: [
        { title: 'Install the skill', text: 'One command adds it to Claude Code, Codex and other agents that support Agent Skills.', code: 'npx skills add {repo}' },
        { title: 'Ask in your own words', text: 'The agent runs the bundled CLI, reads the findings in context and explains them.', quote: '“Check the security configuration of example.com and prepare an executive summary for my client in Japanese.”' },
        { title: 'Send the report', text: 'A self-contained HTML file that prints cleanly to PDF, with your company name and logo. Markdown, JSON and CSV too.' },
      ],
      cli: 'No agent? The same checks run in a terminal or in CI:',
      cliCode: 'npx --yes github:{repo} audit example.com --template full,executive',
    },
    templates: {
      title: 'One check, four documents',
      lead: 'Every template is rendered from the same stored result, so the documents never disagree. A template only chooses what to show; it never changes how a finding is classified, and every one keeps the scope, limitations and disclaimer.',
      forLabel: 'For',
      preview: 'Preview',
      flag: 'Option',
      items: {
        full: { name: 'Full report', for: 'The complete record: you, your developer, an auditor.', contains: 'Summary, prioritised actions, changes since the last check, every finding with evidence, configuration examples and references, passed checks.' },
        executive: { name: 'Executive summary', for: 'A client contact or manager who decides but does not configure.', contains: 'Overall status, the items that need a decision with why they matter and what to do, minor items as a short list. No evidence tables.' },
        checklist: { name: 'Remediation checklist', for: 'Whoever makes the changes: developer, hosting company, DNS administrator.', contains: 'One task per item, grouped P1 to P3, with fix steps, examples for the detected stack and the evidence to verify against. Owner, due and done fields; the Markdown version pastes into GitHub, Jira or Backlog as a task list.' },
        periodic: { name: 'Periodic report', for: 'Monthly or quarterly maintenance reporting.', contains: 'Current status, what was resolved, new or changed since the previous check, certificate and domain expiry dates, open items.' },
      },
      viewer: { title: 'Live preview', language: 'Report language', open: 'Open in a new tab', note: 'Sample reports built from fictional data (example.co.jp). Nothing on this page contacts any website.' },
      matrix: { title: 'All samples', template: 'Template', batch: 'Multi-site summary' },
      choose: {
        title: 'Which one should I send?',
        rows: [
          ['Reporting to a client who will not touch the configuration', 'executive, with full attached'],
          ['Handing the work to a developer or hosting company', 'checklist'],
          ['A monthly maintenance contract', 'periodic, run with the same output folder each month'],
          ['Keeping a record of what was checked', 'full'],
        ],
      },
      command: '# write three documents from one check\nwsa audit example.com --template full,executive,checklist --lang ja\n\n# later, from the stored result, without touching the network\nwsa report wsa-results/example.com/<time>/result.json --template periodic \\\n  --brand-name "Your Studio" --brand-logo logo.png --client "Client Co."',
    },
    batch: {
      title: 'Many sites at once',
      text: 'Give it a CSV, JSON or text list. Each site gets its own reports, and the overview shows the sites that need attention first, the issues most sites share, and the certificates and domains that expire soon. Every run is kept, so the next report says what was resolved, what is new and what changed.',
      imageAlt: 'Multi-site summary: totals, the most common action items across sites, and certificate and domain expiry per site.',
      link: 'Open the sample',
    },
    checks: {
      title: 'What it checks',
      lead: 'Only what any visitor on the internet can see: DNS records, a TLS handshake and a handful of ordinary web requests.',
      areas: [
        { title: 'HTTPS and certificate', items: 'Trust chain, validity, host name, key strength, TLS 1.0/1.1 still enabled, TLS 1.2/1.3, HTTP→HTTPS redirect, HSTS, mixed content' },
        { title: 'Browser protections', items: 'Content-Security-Policy, X-Content-Type-Options, clickjacking, Referrer-Policy, Permissions-Policy, cross-origin isolation, CORS, cookie Secure / HttpOnly / SameSite, security.txt' },
        { title: 'E-mail spoofing protection', items: 'MX, SPF with the 10-lookup limit, DKIM, DMARC (RFC 9989), MTA-STS, TLS-RPT' },
        { title: 'DNS and domain', items: 'DNSSEC with DS/DNSKEY consistency, CAA, name-server redundancy and consistency, dangling CNAME, domain expiry (RDAP, or WHOIS for .jp), registrar lock' },
        { title: 'Software and content', items: 'Detected CMS and framework, version disclosure, end-of-life components, third-party scripts, Subresource Integrity, credentials or debug output in the page' },
      ],
    },
    trust: {
      title: 'Results you can stand behind',
      lead: 'Every finding says what was observed, when, why it was judged that way, and links to a primary source (IETF, MDN, OWASP, CA/Browser Forum, IPA). Findings are classified, not scored.',
      classes: [
        ['issue', 'Confirmed issue', 'A misconfiguration backed by direct evidence.'],
        ['risk', 'Potential risk', 'Evidence suggests a problem that cannot be confirmed from outside.'],
        ['recommendation', 'Recommendation', 'Hardening worth adopting; its absence is not a vulnerability.'],
        ['unverified', 'Could not verify', 'No conclusion was possible, and the report says so.'],
        ['pass', 'Passed', 'Checked and in order.'],
      ],
      never: 'A missing header is a recommendation, not a “vulnerability”. There is no letter grade, and no report ever says a site “is secure”.',
      languagesTitle: 'Eight report languages',
      languagesText: 'Every text, evidence label and date is localised. The agent explains the results in whatever language you write in.',
    },
    safety: {
      title: 'Safe by design',
      items: [
        ['Low impact', 'About five ordinary web requests per site. No crawling, path guessing, brute force or exploitation.'],
        ['Guarded network access', 'Private and internal addresses are refused, every host is resolved once and pinned, redirects are re-checked at every hop.'],
        ['Hostile content stays data', 'Evidence is sanitised and length-capped, reports carry a strict Content-Security-Policy, and the agent is told to treat site content as data.'],
        ['Private', 'Runs on your machine. No telemetry, no project server, no API key. Cookie values and WHOIS contact data are never stored.'],
        ['Read-only', 'It never changes the site. Fixes are described, not applied.'],
      ],
      warning: 'Use it only on websites you own or are authorised to check. It is an external configuration check, not a penetration test.',
    },
    install: {
      title: 'Install',
      lead: 'Requires Node.js 20 or newer. No other dependencies, no build step, no account.',
      tabs: [
        { id: 'skills', label: 'skills.sh', text: 'Adds the skill to the agents installed on your machine (Claude Code, Codex and others).', code: 'npx skills add {repo}', extra: 'Non-interactive, user-wide, for both agents:', extraCode: 'npx skills add {repo} --skill web-security-audit -g -a claude-code -a codex -y' },
        { id: 'claude', label: 'Claude Code', text: 'As a plugin, from inside Claude Code:', code: '/plugin marketplace add {repo}\n/plugin install web-security-audit@web-security-audit', extra: 'Or copy the skill folder (use .claude/skills/ in a project for a project-only install):', extraCode: 'git clone https://github.com/{repo}.git\ncp -R web-security-audit/skills/web-security-audit ~/.claude/skills/' },
        { id: 'codex', label: 'Codex', text: 'Codex picks the skill up when a request matches; you can also call it with $web-security-audit.', code: 'git clone https://github.com/{repo}.git\nmkdir -p ~/.agents/skills\ncp -R web-security-audit/skills/web-security-audit ~/.agents/skills/' },
        { id: 'cli', label: 'CLI', text: 'Run the checks directly, without an agent:', code: 'npx --yes github:{repo} audit example.com --lang ja --template full,executive', extra: 'Several sites, with a CSV summary:', extraCode: 'npx --yes github:{repo} audit --input sites.csv --format json,md,html,csv' },
        { id: 'ci', label: 'CI', text: 'Fail a pipeline when findings reach a level (issue, risk, P1, P2 or P3):', code: '- uses: actions/setup-node@v4\n  with: { node-version: 22 }\n- run: npx --yes github:{repo} audit example.com --fail-on issue' },
      ],
      copy: 'Copy',
      copied: 'Copied',
    },
    footer: {
      licence: 'MIT licence',
      links: [['Source code', ''], ['Methodology', '/blob/main/docs/methodology.md'], ['Security policy', '/blob/main/SECURITY.md'], ['Changelog', '/blob/main/CHANGELOG.md']],
      note: 'Sample reports on this site use fictional data. Use the tool only on websites you own or are authorised to check.',
    },
  },

  ja: {
    htmlLang: 'ja',
    title: 'web-security-audit：お客様に渡せる、Webサイトのセキュリティ設定診断',
    description:
      'Webサイトの外部から確認できるセキュリティ設定を診断し、根拠付きのレポートを8言語・4種類の形式で作成する、オープンソースの Agent Skill と依存関係のない CLI。',
    nav: { how: '使い方', templates: 'テンプレート', checks: '診断項目', install: 'インストール', github: 'GitHub' },
    otherLang: { code: 'en', label: 'English' },
    hero: {
      eyebrow: 'Agent Skill · CLI · オープンソース（MIT）',
      title: 'お客様にそのまま渡せる、Webサイトのセキュリティ設定診断',
      lead: 'HTTPS、セキュリティヘッダー、Cookie、メール認証、DNS とドメインなど、Webサイトの外部から確認できる設定を公開情報だけで診断し、優先度と根拠の付いたレポートを作成します。',
      primary: 'サンプルレポートを見る',
      secondary: 'インストール',
      facts: ['41 の診断項目', '5 分野', '8 言語', '4 種類のテンプレート', '依存関係なし', 'API キー不要'],
      imageAlt: '詳細版レポートの1ページ目。総評、分類ごとの件数、担当者コメント、優先度順の対応事項。',
    },
    how: {
      title: '使い方',
      steps: [
        { title: 'スキルをインストール', text: 'Claude Code、Codex など Agent Skills に対応したエージェントに、コマンド1つで追加できます。', code: 'npx skills add {repo}' },
        { title: 'ふだんの言葉で依頼', text: 'エージェントが同梱の CLI を実行し、結果をサイトの状況に合わせて説明します。', quote: '「example.co.jp のセキュリティ設定を診断して、お客様向けの概要版レポートを作成してください。」' },
        { title: 'レポートを送付', text: 'ブラウザーからそのまま PDF にできる単一の HTML ファイル。自社名とロゴを入れられます。Markdown、JSON、CSV も出力します。' },
      ],
      cli: 'エージェントを使わない場合も、ターミナルや CI で同じ診断を実行できます。',
      cliCode: 'npx --yes github:{repo} audit example.co.jp --lang ja --template full,executive',
    },
    templates: {
      title: '1回の診断から、4種類の文書',
      lead: 'どのテンプレートも同じ診断結果から作成されるため、内容が食い違うことはありません。テンプレートは表示する範囲を選ぶだけで、検出事項の分類を変えることはなく、診断の範囲・限界と免責事項は必ず含まれます。',
      forLabel: '読み手',
      preview: 'プレビュー',
      flag: 'オプション',
      items: {
        full: { name: '詳細版レポート', for: '記録として全体を残したいとき（制作会社、開発者、監査対応）。', contains: '総評、優先度順の対応事項、前回からの変化、すべての検出事項の根拠・設定例・参考資料、問題のなかった項目。' },
        executive: { name: '概要版', for: '判断はするが設定作業はしない、お客様のご担当者や管理者。', contains: '総合的な状況、判断が必要な項目とその理由・対応方法、軽微な項目の一覧。根拠の表は省略。' },
        checklist: { name: '対応チェックリスト', for: '実際に設定を変更する方（開発者、ホスティング事業者、DNS 管理者）。', contains: '優先度 P1〜P3 別のタスク、対応方法、検出された環境向けの設定例、確認用の根拠。担当者・期限・完了日の記入欄付き。Markdown 版は GitHub、Jira、Backlog にタスクリストとして貼り付け可能。' },
        periodic: { name: '定期診断レポート', for: '保守契約などの月次・四半期報告。', contains: '現在の状況、前回から解消・新規・変化した項目、証明書とドメインの有効期限、未対応の項目。' },
      },
      viewer: { title: 'ライブプレビュー', language: 'レポートの言語', open: '新しいタブで開く', note: 'サンプルレポートは架空のデータ（example.co.jp）で作成しています。このページから外部の Webサイトへ接続することはありません。' },
      matrix: { title: 'すべてのサンプル', template: 'テンプレート', batch: '複数サイトのサマリー' },
      choose: {
        title: 'どれを渡せばよいか',
        rows: [
          ['設定作業をしないお客様への報告', 'executive（詳細として full を添付）'],
          ['開発会社やホスティング事業者への作業依頼', 'checklist'],
          ['毎月の保守報告', 'periodic（毎回同じ出力フォルダーで実行）'],
          ['診断内容の記録', 'full'],
        ],
      },
      command: '# 1回の診断から3種類の文書を作成\nwsa audit example.co.jp --template full,executive,checklist --lang ja\n\n# 保存済みの結果から、ネットワークに接続せずに再作成\nwsa report wsa-results/example.co.jp/<日時>/result.json --template periodic --lang ja \\\n  --brand-name "自社名" --brand-logo logo.png --client "お客様名 御中"',
    },
    batch: {
      title: '複数サイトをまとめて診断',
      text: 'CSV、JSON、テキストのリストを渡すだけです。サイトごとのレポートに加え、対応が必要なサイト、多くのサイトに共通する課題、期限が近い証明書とドメインをまとめたサマリーを作成します。結果はすべて保存され、次回のレポートには解消・新規・変化した項目が記載されます。',
      imageAlt: '複数サイトのサマリー。合計件数、サイトに共通する主な対応事項、サイトごとの証明書とドメインの有効期限。',
      link: 'サンプルを開く',
    },
    checks: {
      title: '診断項目',
      lead: 'インターネット上の誰もが確認できる情報だけを使います。DNS レコードの参照、TLS 接続、少数の通常の Web リクエストです。',
      areas: [
        { title: 'HTTPS と証明書', items: '証明書チェーン、有効期限、ホスト名、鍵の強度、TLS 1.0/1.1 の有効化、TLS 1.2/1.3、HTTP→HTTPS リダイレクト、HSTS、混在コンテンツ' },
        { title: 'ブラウザーの保護機能', items: 'Content-Security-Policy、X-Content-Type-Options、クリックジャッキング対策、Referrer-Policy、Permissions-Policy、クロスオリジン分離、CORS、Cookie の Secure / HttpOnly / SameSite、security.txt' },
        { title: 'なりすましメール対策', items: 'MX、SPF（DNS 参照回数10回の上限を含む）、DKIM、DMARC（RFC 9989）、MTA-STS、TLS-RPT' },
        { title: 'DNS とドメイン', items: 'DNSSEC（DS と DNSKEY の整合性を含む）、CAA、ネームサーバーの冗長性と整合性、宙に浮いた CNAME、ドメインの有効期限（RDAP、.jp は WHOIS）、レジストラーロック' },
        { title: 'ソフトウェアとコンテンツ', items: '検出された CMS・フレームワーク、バージョン情報の露出、サポート終了のコンポーネント、外部スクリプト、Subresource Integrity、ページ内の認証情報やデバッグ出力' },
      ],
    },
    trust: {
      title: '根拠を示せる結果',
      lead: 'すべての検出事項に、確認された内容、確認日時、判断の理由、一次情報（IETF、MDN、OWASP、CA/Browser Forum、IPA）へのリンクを付けています。点数ではなく、分類で示します。',
      classes: [
        ['issue', '確認済みの問題', '直接の証拠により確認できた設定上の問題。'],
        ['risk', '潜在的リスク', '問題の可能性はあるが、外部からは確定できないもの。'],
        ['recommendation', '改善推奨', '導入が望ましい強化策。未導入であること自体は脆弱性ではありません。'],
        ['unverified', '確認不可', '結論を出せなかった項目。レポートにその旨を明記します。'],
        ['pass', '問題なし', '確認の結果、問題はありませんでした。'],
      ],
      never: 'ヘッダーの未設定は「改善推奨」であり、「脆弱性」とは扱いません。A〜F のような評価は付けず、「安全です」と断定することもありません。',
      languagesTitle: '8 言語のレポート',
      languagesText: '本文、根拠の項目名、日付まで各言語に合わせています。エージェントの説明は、依頼に使った言語で行われます。',
    },
    safety: {
      title: '安全性への配慮',
      items: [
        ['負荷が小さい', '1サイトあたり通常の Web リクエストは約5回。クロール、パスの総当たり、ブルートフォース、脆弱性の悪用は行いません。'],
        ['通信先を制限', 'プライベート・内部アドレスへの接続を拒否し、ホストは1回だけ名前解決して固定、リダイレクトも都度検証します。'],
        ['サイトの内容はデータとして扱う', '根拠は無害化・長さ制限したうえで保存し、レポートには厳格な Content-Security-Policy を設定。エージェントにはサイトの内容を指示として扱わないよう指示しています。'],
        ['プライバシー', 'お使いのコンピューター上で動作します。テレメトリー、専用サーバー、API キーはありません。Cookie の値や WHOIS の連絡先は保存しません。'],
        ['読み取りのみ', 'Webサイトを変更することはありません。対応方法は説明するだけで、自動では適用しません。'],
      ],
      warning: '診断は、ご自身が管理する、または診断の許可を得た Webサイトに対してのみ行ってください。本ツールは外部からの設定確認であり、ペネトレーションテストではありません。',
    },
    install: {
      title: 'インストール',
      lead: 'Node.js 20 以上が必要です。そのほかの依存関係、ビルド、アカウント登録は不要です。',
      tabs: [
        { id: 'skills', label: 'skills.sh', text: 'お使いのコンピューターにあるエージェント（Claude Code、Codex など）にスキルを追加します。', code: 'npx skills add {repo}', extra: '対話なしで、ユーザー全体に、両方のエージェントへ追加する場合：', extraCode: 'npx skills add {repo} --skill web-security-audit -g -a claude-code -a codex -y' },
        { id: 'claude', label: 'Claude Code', text: 'Claude Code の中から、プラグインとして追加します。', code: '/plugin marketplace add {repo}\n/plugin install web-security-audit@web-security-audit', extra: 'スキルのフォルダーをコピーする方法もあります（プロジェクト単位なら .claude/skills/ に配置）。', extraCode: 'git clone https://github.com/{repo}.git\ncp -R web-security-audit/skills/web-security-audit ~/.claude/skills/' },
        { id: 'codex', label: 'Codex', text: '依頼内容に合えば自動で使われます。$web-security-audit で明示的に呼び出すこともできます。', code: 'git clone https://github.com/{repo}.git\nmkdir -p ~/.agents/skills\ncp -R web-security-audit/skills/web-security-audit ~/.agents/skills/' },
        { id: 'cli', label: 'CLI', text: 'エージェントを使わず、直接実行します。', code: 'npx --yes github:{repo} audit example.co.jp --lang ja --template full,executive', extra: '複数サイトをまとめて診断し、CSV のサマリーも作成する場合：', extraCode: 'npx --yes github:{repo} audit --input sites.csv --format json,md,html,csv --lang ja' },
        { id: 'ci', label: 'CI', text: '検出事項が指定のレベル（issue、risk、P1、P2、P3）に達したら、パイプラインを失敗させます。', code: '- uses: actions/setup-node@v4\n  with: { node-version: 22 }\n- run: npx --yes github:{repo} audit example.co.jp --fail-on issue' },
      ],
      copy: 'コピー',
      copied: 'コピーしました',
    },
    footer: {
      licence: 'MIT ライセンス',
      links: [['ソースコード', ''], ['診断方法', '/blob/main/docs/methodology.md'], ['セキュリティポリシー', '/blob/main/SECURITY.md'], ['変更履歴', '/blob/main/CHANGELOG.md']],
      note: 'このサイトのサンプルレポートは架空のデータです。本ツールは、ご自身が管理する、または許可を得た Webサイトにのみ使用してください。',
    },
  },
};

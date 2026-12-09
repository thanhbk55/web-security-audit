# Webサイト セキュリティ設定 対応チェックリスト：www.example.co.jp

**コーポレートサイト**  
**対象サイト：** `https://www.example.co.jp/`  
**診断日時：** 2026年12月8日 01:30 UTC  
**提出先：** サンプル商事株式会社 御中  
**作成：** サンプルWeb制作株式会社

優先度の高い項目から順に対応してください。各項目には、確認された内容と変更すべき点を記載しています。対応後は、再度診断を実行して結果をご確認ください。

**P1** 至急対応：0 · **P2** 計画的に対応：5 · **P3** 機会を見て対応：11

## P2 · 計画的に対応 (5)

_数週間以内を目安に、対応を計画してください。_

- [ ] **CookieのSecure属性** (`cookies.secure`) · 確認済みの問題 · 中

  セッション用とみられるCookieに Secure 属性がありません：PHPSESSID

  **推奨される対応** セッション用・ログイン用のCookieを優先して、すべてのCookieに Secure 属性を付与してください。

  設定例（PHP）：

  ```
  ; php.ini
  session.cookie_secure = 1
  session.cookie_httponly = 1
  session.cookie_samesite = "Lax"
  ```

  設定例（Apache）：

  ```
  # when the application cannot be changed (mod_headers)
  Header always edit Set-Cookie ^(.*)$ "$1; Secure; HttpOnly; SameSite=Lax"
  ```

  **確認された内容**

  - Cookie PHPSESSID：`Secure なし; HttpOnly; SameSite なし`
  - 確認日時：2026年12月8日 01:30 UTC

  参考資料：[MDN: Set-Cookie](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie) · [IPA「安全なウェブサイトの作り方」](https://www.ipa.go.jp/security/vuln/websecurity/about.html) · [OWASP Cheat Sheet: Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)

- [ ] **古いコンポーネント** (`web.outdated-components`) · 潜在的リスク · 中

  サイトが公開しているバージョン番号から、古いコンポーネントの利用がうかがえます：PHP 7.4.33, Bootstrap 3.3.7。ベンダーがバージョン番号を変えずに修正を適用している場合もあるため、確認をお願いします。

  **推奨される対応** 該当するコンポーネントを、サポートされているバージョンへ更新してください。プラットフォームのベンダーが修正をバックポートして保守している場合は、その旨をベンダーに確認し、バージョン番号を非表示にすることも検討してください。

  **確認された内容**

  - PHP 7.4.33 (x-powered-by header)：`PHP 7.4 はセキュリティ修正の提供が終了しています`
  - Bootstrap 3.3.7 (asset URL)：`Bootstrap 3 and earlier はサポートが終了しています`
  - 確認日時：2026年12月8日 01:30 UTC

  参考資料：[OWASP Top 10 (2021) A06: Vulnerable and Outdated Components](https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/) · [endoflife.date](https://endoflife.date/) · [PHP: Supported Versions](https://www.php.net/supported-versions.php) · [Bootstrap release and support status](https://github.com/twbs/release)

- [ ] **DMARC（なりすましメールの取り扱い）** (`email.dmarc`) · 改善推奨 · 中

  DMARCが監視モード（p=none）です。偽装メールはレポートされますが、そのまま配信されます。

  **推奨される対応** DMARCレポートを確認し、正規のメール送信元がすべてSPFまたはDKIMの認証に合格していることを確かめたうえで、ポリシーを p=quarantine、続いて p=reject に引き上げてください。

  設定例（DNS）：

  ```
  _dmarc.example.co.jp.  IN TXT  "v=DMARC1; p=quarantine; rua=mailto:dmarc-reports@example.co.jp"
  ```

  **確認された内容**

  - TXT \_dmarc.example.co.jp：`v=DMARC1; p=none; rua=mailto:dmarc-reports@example.co.jp`
  - 確認日時：2026年12月8日 01:30 UTC

  参考資料：[RFC 9989: Domain-Based Message Authentication, Reporting, and Conformance (DMARC)](https://www.rfc-editor.org/rfc/rfc9989) · [Google: Email sender guidelines](https://support.google.com/a/answer/81126) · [総務省・警察庁・経済産業省「フィッシング対策の強化について（DMARC導入の要請）」](https://www.soumu.go.jp/menu_news/s-news/01kiban18_01000184.html)

- [ ] **Content Security Policy（CSP）** (`headers.csp`) · 改善推奨 · 中

  Content-Security-Policy が送信されていません。

  **推奨される対応** サイトに必要なスクリプトの読み込み元だけを許可する Content-Security-Policy を定義してください。まず Report-Only モードで導入し、レポートを確認したうえで強制適用に切り替えます。'unsafe-inline' ではなく、nonce またはハッシュの利用を推奨します。

  設定例（Apache）：

  ```
  Header always set Content-Security-Policy-Report-Only "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"
  ```

  **確認された内容**

  - https://www.example.co.jp/ の応答：`Content-Security-Policy ヘッダーなし`
  - 確認日時：2026年12月8日 01:30 UTC

  参考資料：[MDN: Content Security Policy (CSP)](https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP) · [OWASP Cheat Sheet: Content Security Policy](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html) · [W3C: Content Security Policy Level 3](https://www.w3.org/TR/CSP3/)

- [ ] **HTTP Strict Transport Security（HSTS）** (`https.hsts`) · 改善推奨 · 中

  Strict-Transport-Security ヘッダーが送信されていません。

  **推奨される対応** すべてのHTTPSレスポンスで Strict-Transport-Security ヘッダーを送信してください。最初は短い max-age で開始し、すべてがHTTPSで問題なく動作することを確認してから、6か月以上（一般的には1年）に延ばします。includeSubDomains は、すべてのサブドメインがHTTPSに対応している場合にのみ追加してください。

  設定例（Apache）：

  ```
  Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
  ```

  **確認された内容**

  - https://www.example.co.jp/ の応答：`Strict-Transport-Security ヘッダーなし`
  - 確認日時：2026年12月8日 01:30 UTC

  参考資料：[RFC 6797: HTTP Strict Transport Security (HSTS)](https://www.rfc-editor.org/rfc/rfc6797) · [MDN: Strict-Transport-Security](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security) · [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/) · [HSTS Preload List submission requirements](https://hstspreload.org/)

## P3 · 機会を見て対応 (11)

_次回のメンテナンス時などに改善してください。_

- [ ] **旧式のTLSバージョン（1.0／1.1）** (`tls.legacy-versions`) · 確認済みの問題 · 低

  サーバーが TLS 1.0, TLS 1.1 を現在も受け付けています。

  **推奨される対応** Webサーバー、ロードバランサー、またはCDNで、最低プロトコルバージョンを TLS 1.2 に設定してください。

  設定例（Apache）：

  ```
  SSLProtocol -all +TLSv1.2 +TLSv1.3
  ```

  **確認された内容**

  - TLS 1.0：`対応`
  - TLS 1.1：`対応`
  - 確認日時：2026年12月8日 01:30 UTC

  参考資料：[RFC 8996: Deprecating TLS 1.0 and TLS 1.1](https://www.rfc-editor.org/rfc/rfc8996) · [IPA / CRYPTREC「TLS暗号設定ガイドライン」](https://www.ipa.go.jp/security/crypto/guideline/ssl_crypt_config.html) · [MDN: Transport Layer Security](https://developer.mozilla.org/en-US/docs/Web/Security/Transport_Layer_Security)

- [ ] **CookieのSameSite属性** (`cookies.samesite`) · 改善推奨 · 低

  セッション用とみられるCookieに SameSite の指定がありません：PHPSESSID

  **推奨される対応** セッションCookieに SameSite=Lax（または Strict）を設定してください。SameSite=None; Secure は、クロスサイトで動作する必要があるCookieに限って使用します。

  設定例（PHP）：

  ```
  ; php.ini
  session.cookie_secure = 1
  session.cookie_httponly = 1
  session.cookie_samesite = "Lax"
  ```

  設定例（Apache）：

  ```
  # when the application cannot be changed (mod_headers)
  Header always edit Set-Cookie ^(.*)$ "$1; Secure; HttpOnly; SameSite=Lax"
  ```

  **確認された内容**

  - Cookie PHPSESSID：`Secure なし; HttpOnly; SameSite なし`
  - 確認日時：2026年12月8日 01:30 UTC

  参考資料：[MDN: Set-Cookie SameSite attribute](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie#samesitesamesite-value) · [OWASP Cheat Sheet: Cross-Site Request Forgery Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)

- [ ] **CAA（証明書の発行を許可する認証局）** (`dns.caa`) · 改善推奨 · 低

  example.co.jp にはCAAレコードがないため、どの認証局でも証明書を発行できます。

  **推奨される対応** 利用している認証局を指定したCAAレコードを公開してください。追加する前に、ホスティング、CDN、その他のサービスがどの認証局を使用しているかを確認してください。

  設定例（DNS）：

  ```
  example.co.jp.  IN CAA  0 issue "letsencrypt.org"
  example.co.jp.  IN CAA  0 iodef "mailto:security@example.co.jp"
  ; letsencrypt.org matches the issuer of the current certificate (Let's Encrypt). Add every other CA your services use.
  ```

  **確認された内容**

  - CAA www.example.co.jp … example.co.jp：`CAAレコードなし`
  - 確認日時：2026年12月8日 01:30 UTC

  参考資料：[RFC 8659: DNS Certification Authority Authorization (CAA) Resource Record](https://www.rfc-editor.org/rfc/rfc8659) · [CA/Browser Forum: Baseline Requirements for TLS Server Certificates](https://github.com/cabforum/servercert/blob/main/docs/BR.md)

- [ ] **DNSSEC** (`dns.dnssec`) · 改善推奨 · 低

  example.co.jp はDNSSECで署名されていません。

  **推奨される対応** DNS事業者でDNSSECを有効にし、ドメインのレジストラーでDSレコードを登録してください。DNSSEC が壊れている場合は、まずレジストラー側のDSレコードを修正または削除します。

  **確認された内容**

  - DS example.co.jp：`nodata`
  - DNSKEY example.co.jp：`nodata`
  - 確認日時：2026年12月8日 01:30 UTC

  参考資料：[RFC 9364: DNS Security Extensions (DNSSEC)](https://www.rfc-editor.org/rfc/rfc9364) · [RFC 9905: Deprecating the Use of SHA-1 in DNSSEC Signature Algorithms](https://www.rfc-editor.org/rfc/rfc9905) · [ICANN: DNSSEC – What Is It and Why Is It Important?](https://www.icann.org/resources/pages/dnssec-what-is-it-why-important-2019-03-05-en) · [JPRS: DNSSEC 関連情報](https://jprs.jp/dnssec/)

- [ ] **DKIM（メールへの電子署名）** (`email.dkim`) · 改善推奨 · 低

  1024 ビットのDKIM鍵が公開されています。現在は2048ビットが推奨されています。

  **推奨される対応** そのドメインでメールを送信する各サービスでDKIM署名を有効にし、サービスから提供される公開鍵をDNSに登録してください。鍵長は2048ビットのRSA鍵を使用します。

  **確認された内容**

  - google.\_domainkey.example.co.jp：`RSA 1024 ビット`
  - 確認日時：2026年12月8日 01:30 UTC

  参考資料：[RFC 6376: DomainKeys Identified Mail (DKIM) Signatures](https://www.rfc-editor.org/rfc/rfc6376) · [RFC 8301: Cryptographic Algorithm and Key Usage Update to DKIM](https://www.rfc-editor.org/rfc/rfc8301) · [Google: Email sender guidelines](https://support.google.com/a/answer/81126)

- [ ] **MTA-STS（メール配送の暗号化）** (`email.mta-sts`) · 改善推奨 · 低

  example.co.jp はメールを受信していますが、MTA-STSポリシーが公開されていません。

  **推奨される対応** MTA-STSポリシーを公開してください（\_mta-sts のTXTレコードと、https://mta-sts.\<ドメイン\>/.well-known/mta-sts.txt のポリシーファイル）。TLSレポートとあわせて testing モードで開始し、その後 enforce に切り替えます。

  設定例（DNS）：

  ```
  _mta-sts.example.co.jp.  IN TXT  "v=STSv1; id=20260101000000"

  # https://mta-sts.example.co.jp/.well-known/mta-sts.txt
  version: STSv1
  mode: testing
  mx: aspmx.l.google.com
  max_age: 86400
  ```

  **確認された内容**

  - TXT \_mta-sts.example.co.jp：`レコードなし`
  - 確認日時：2026年12月8日 01:30 UTC

  参考資料：[RFC 8461: SMTP MTA Strict Transport Security (MTA-STS)](https://www.rfc-editor.org/rfc/rfc8461)

- [ ] **廃止されたセキュリティヘッダー** (`headers.deprecated`) · 改善推奨 · 低

  廃止されたヘッダーが送信されています：X-XSS-Protection

  **推奨される対応** 廃止されたヘッダーを削除してください。X-XSS-Protection は Content-Security-Policy に、Feature-Policy は Permissions-Policy に置き換えます。

  **確認された内容**

  - X-XSS-Protection：`1; mode=block`
  - 確認日時：2026年12月8日 01:30 UTC

  参考資料：[OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/) · [MDN: X-XSS-Protection](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-XSS-Protection)

- [ ] **Permissions-Policy** (`headers.permissions-policy`) · 改善推奨 · 低

  Permissions-Policy が設定されておらず、ページは 2 件の外部ホストからスクリプトを読み込んでいます。

  **推奨される対応** 使用しない機能を無効化する Permissions-Policy を送信してください（例：「geolocation=(), camera=(), microphone=()」）。

  設定例（Apache）：

  ```
  Header always set Permissions-Policy "geolocation=(), camera=(), microphone=()"
  ```

  **確認された内容**

  - https://www.example.co.jp/ の応答：`Permissions-Policy ヘッダーなし`
  - 確認日時：2026年12月8日 01:30 UTC

  参考資料：[MDN: Permissions-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy) · [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/)

- [ ] **X-Content-Type-Options** (`headers.x-content-type-options`) · 改善推奨 · 低

  X-Content-Type-Options ヘッダーが送信されていません。

  **推奨される対応** すべてのレスポンスで「X-Content-Type-Options: nosniff」を送信してください。

  設定例（Apache）：

  ```
  Header always set X-Content-Type-Options "nosniff"
  ```

  **確認された内容**

  - https://www.example.co.jp/ の応答：`X-Content-Type-Options ヘッダーなし`
  - 確認日時：2026年12月8日 01:30 UTC

  参考資料：[MDN: X-Content-Type-Options](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options) · [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/)

- [ ] **サブリソース完全性（SRI）** (`web.sri`) · 改善推奨 · 低

  公開CDNから読み込んでいる 2 件のリソースのうち、2 件に integrity 属性がありません。

  **推奨される対応** 公開CDNからバージョン固定のファイルを読み込む \<script\> および \<link\> タグに、integrity 属性と crossorigin 属性を追加してください。または、それらのファイルを自社サーバーで配信します。

  **確認された内容**

  - integrity 属性なし：`https://maxcdn.bootstrapcdn.com/bootstrap/3.3.7/js/bootstrap.min.js`
  - integrity 属性なし：`https://maxcdn.bootstrapcdn.com/bootstrap/3.3.7/css/bootstrap.min.css`
  - 確認日時：2026年12月8日 01:30 UTC

  参考資料：[MDN: Subresource Integrity](https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity) · [W3C: Subresource Integrity](https://www.w3.org/TR/SRI/)

- [ ] **ソフトウェアバージョンの公開** (`web.version-disclosure`) · 改善推奨 · 低

  ソフトウェアのバージョンが公開されています：PHP 7.4.33, WordPress 6.4.3

  **推奨される対応** サーバーとアプリケーションの設定で、ヘッダーやページのHTMLにバージョン番号を出力しないようにしてください。

  設定例（WordPress）：

  ```
  // functions.php: remove the generator meta tag
  remove_action('wp_head', 'wp_generator');
  ```

  設定例（PHP）：

  ```
  ; php.ini
  expose_php = Off
  ```

  設定例（Apache）：

  ```
  ServerTokens Prod
  ServerSignature Off
  ```

  **確認された内容**

  - x-powered-by header：`PHP/7.4.33`
  - meta generator：`WordPress 6.4.3`
  - 確認日時：2026年12月8日 01:30 UTC

  参考資料：[OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/) · [OWASP WSTG: Fingerprint Web Server](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/02-Fingerprint_Web_Server)

## 診断の範囲と限界

本レポートは、インターネット上から誰でも確認できる情報をもとに、Webサイトのセキュリティに関する設定状況をまとめたものです。DNSレコードの参照、TLS接続の確立、および少数の通常のWebリクエストのみを行っています。ログインの試行、脆弱性の悪用、Webサイトへの変更は一切行っていません。

- 本診断はペネトレーションテストや脆弱性診断ではありません。SQLインジェクション、アクセス制御の不備、業務ロジックの欠陥など、アプリケーション内部の問題は対象外です。
- 確認したのは上記アドレス（リダイレクト後）のページのみで、サイト全体ではありません。
- 結果は診断時点、かつ診断を実行したネットワーク環境からの観測に基づきます。CDNやファイアウォールは、接続元によって異なる応答を返すことがあります。
- ソフトウェアのバージョンは、サイトが公開している情報から読み取っています。ベンダーがバージョン番号を変えずにセキュリティ修正を適用している場合があるため、バージョンに基づく指摘は「潜在的リスク」として、確認をお願いする位置づけです。
- 指摘事項がないことは、Webサイトが安全であることを意味しません。確認した項目の範囲で問題が見つからなかった、という意味です。

### 結果の分類

- **確認済みの問題**：直接の証拠により確認できた設定上の問題です。
- **潜在的リスク**：問題の可能性を示す情報がありますが、外部からは確定できないものです。
- **改善推奨**：導入が望ましい強化策です。未導入であること自体は脆弱性ではありません。
- **確認不可**：判定に必要な情報が得られず、結論を出せなかった項目です。
- **参考情報**：評価を伴わない、参考としての観測結果です。
- **問題なし**：確認の結果、問題はありませんでした。
- **対象外**：このWebサイトには当てはまらない項目です。

---

本レポートは情報提供を目的としています。外部から確認できる設定のみに基づいており、Webサイトの安全性を保証するものではありません。  
「確認された内容」の値は、診断対象サイトおよび公開レジストリの応答をそのまま引用したものです。  
web-security-audit により生成 0.1.0

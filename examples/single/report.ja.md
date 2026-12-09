# Webサイト セキュリティ設定診断レポート：www.example.co.jp

**コーポレートサイト**  
**対象サイト：** `https://www.example.co.jp/`  
**診断日時：** 2026年12月8日 01:30 UTC  
**提出先：** サンプル商事株式会社 御中  
**作成：** サンプルWeb制作株式会社

## 総評

**改善を推奨します**

緊急の問題は見つかりませんでしたが、計画的に改善すべき項目があります。

www.example.co.jp に対して 41 項目を診断しました。確認済みの問題 2 件、潜在的リスク 1 件、改善推奨 13 件、問題なし 17 件、確認不可 0 件です。

| 確認済みの問題 | 潜在的リスク | 改善推奨 | 問題なし | 確認不可 |
| ---: | ---: | ---: | ---: | ---: |
| 2 | 1 | 13 | 17 | 0 |

### 担当者コメント

先月の診断から改善が進んでいます。HTTP から HTTPS へのリダイレクトと、DMARC レポートの受信が設定されました。

- **次の対応：** HTTPS への統一が完了したため、同じメンテナンスの機会にセッション Cookie への `Secure` 属性の付与と HSTS の導入を実施することを推奨します。
- **PHP 7.4** は計画的な対応が必要です。2022年11月にセキュリティサポートが終了しています。ホスティング事業者が修正を独自に適用しているかをご確認のうえ、サポート対象バージョンへの更新をご計画ください。

## 推奨される対応（優先度順）

| 優先度 | 診断項目 | 分野 | 分類 | 重要度 |
| --- | --- | --- | --- | --- |
| P2 計画的に対応 | CookieのSecure属性：セッション用とみられるCookieに Secure 属性がありません：PHPSESSID | ブラウザーの保護機能 | 確認済みの問題 | 中 |
| P2 計画的に対応 | 古いコンポーネント：サイトが公開しているバージョン番号から、古いコンポーネントの利用がうかがえます：PHP 7.4.33, Bootstrap 3.3.7。ベンダーがバージョン番号を変えずに修正を適用している場合もあるため、確認をお願いします。 | ソフトウェアとコンテンツ | 潜在的リスク | 中 |
| P2 計画的に対応 | DMARC（なりすましメールの取り扱い）：DMARCが監視モード（p=none）です。偽装メールはレポートされますが、そのまま配信されます。 | なりすましメール対策 | 改善推奨 | 中 |
| P2 計画的に対応 | Content Security Policy（CSP）：Content-Security-Policy が送信されていません。 | ブラウザーの保護機能 | 改善推奨 | 中 |
| P2 計画的に対応 | HTTP Strict Transport Security（HSTS）：Strict-Transport-Security ヘッダーが送信されていません。 | HTTPSと証明書 | 改善推奨 | 中 |
| P3 機会を見て対応 | 旧式のTLSバージョン（1.0／1.1）：サーバーが TLS 1.0, TLS 1.1 を現在も受け付けています。 | HTTPSと証明書 | 確認済みの問題 | 低 |
| P3 機会を見て対応 | CookieのSameSite属性：セッション用とみられるCookieに SameSite の指定がありません：PHPSESSID | ブラウザーの保護機能 | 改善推奨 | 低 |
| P3 機会を見て対応 | CAA（証明書の発行を許可する認証局）：example.co.jp にはCAAレコードがないため、どの認証局でも証明書を発行できます。 | DNSとドメイン | 改善推奨 | 低 |
| P3 機会を見て対応 | DNSSEC：example.co.jp はDNSSECで署名されていません。 | DNSとドメイン | 改善推奨 | 低 |
| P3 機会を見て対応 | DKIM（メールへの電子署名）：1024 ビットのDKIM鍵が公開されています。現在は2048ビットが推奨されています。 | なりすましメール対策 | 改善推奨 | 低 |
| P3 機会を見て対応 | MTA-STS（メール配送の暗号化）：example.co.jp はメールを受信していますが、MTA-STSポリシーが公開されていません。 | なりすましメール対策 | 改善推奨 | 低 |
| P3 機会を見て対応 | 廃止されたセキュリティヘッダー：廃止されたヘッダーが送信されています：X-XSS-Protection | ブラウザーの保護機能 | 改善推奨 | 低 |
| P3 機会を見て対応 | Permissions-Policy：Permissions-Policy が設定されておらず、ページは 2 件の外部ホストからスクリプトを読み込んでいます。 | ブラウザーの保護機能 | 改善推奨 | 低 |
| P3 機会を見て対応 | X-Content-Type-Options：X-Content-Type-Options ヘッダーが送信されていません。 | ブラウザーの保護機能 | 改善推奨 | 低 |
| P3 機会を見て対応 | サブリソース完全性（SRI）：公開CDNから読み込んでいる 2 件のリソースのうち、2 件に integrity 属性がありません。 | ソフトウェアとコンテンツ | 改善推奨 | 低 |
| P3 機会を見て対応 | ソフトウェアバージョンの公開：ソフトウェアのバージョンが公開されています：PHP 7.4.33, WordPress 6.4.3 | ソフトウェアとコンテンツ | 改善推奨 | 低 |

## 前回診断からの変化

2026年11月10日 の診断結果と比較しています。

**解消 (2)**

- 証明書の有効期間：証明書は 2027年2月16日 まで有効です（残り 69 日）。
- HTTPからHTTPSへのリダイレクト：HTTPへのリクエストはHTTPSへリダイレクトされます。

**新規 (1)**

- サブリソース完全性（SRI）：改善推奨 / 公開CDNから読み込んでいる 2 件のリソースのうち、2 件に integrity 属性がありません。

**変化 (1)**

- DMARC（なりすましメールの取り扱い）：潜在的リスク (中) → 改善推奨 (中) / DMARCが監視モード（p=none）です。偽装メールはレポートされますが、そのまま配信されます。

**確認された設定の変更**

| | 前回 | 今回 |
| --- | --- | --- |
| `email.dmarc` | – | `v=DMARC1; p=none; rua=mailto:dmarc-reports@example.co.jp` |
| `web.third-party-script-hosts` | `www.googletagmanager.com` | `maxcdn.bootstrapcdn.com, www.googletagmanager.com` |

## 分野別の結果

| 分野 | 確認済みの問題 | 潜在的リスク | 改善推奨 | 問題なし | 確認不可 |
| --- | ---: | ---: | ---: | ---: | ---: |
| HTTPSと証明書 | 1 | 0 | 1 | 8 | 0 |
| ブラウザーの保護機能 | 1 | 0 | 5 | 3 | 0 |
| なりすましメール対策 | 0 | 0 | 3 | 1 | 0 |
| DNSとドメイン | 0 | 0 | 2 | 3 | 0 |
| ソフトウェアとコンテンツ | 0 | 1 | 2 | 2 | 0 |

## 検出事項の詳細

### HTTPSと証明書

#### HTTP Strict Transport Security（HSTS）

**改善推奨 · 中 · P2 計画的に対応** (`https.hsts`)

Strict-Transport-Security ヘッダーが送信されていません。

**確認された内容**

- https://www.example.co.jp/ の応答：`Strict-Transport-Security ヘッダーなし`
- 確認日時：2026年12月8日 01:30 UTC

**なぜ重要か** HSTS は、ブラウザーに対して常にHTTPSで接続するよう指示する仕組みです。設定がない場合、同じネットワーク上の攻撃者が、利用者の最初の暗号化されていないリクエストを横取りし、偽のHTTP版サイトに留めておくことができます。

**推奨される対応** すべてのHTTPSレスポンスで Strict-Transport-Security ヘッダーを送信してください。最初は短い max-age で開始し、すべてがHTTPSで問題なく動作することを確認してから、6か月以上（一般的には1年）に延ばします。includeSubDomains は、すべてのサブドメインがHTTPSに対応している場合にのみ追加してください。

設定例（Apache）：

```
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
```

参考資料：[RFC 6797: HTTP Strict Transport Security (HSTS)](https://www.rfc-editor.org/rfc/rfc6797) · [MDN: Strict-Transport-Security](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security) · [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/) · [HSTS Preload List submission requirements](https://hstspreload.org/)

#### 旧式のTLSバージョン（1.0／1.1）

**確認済みの問題 · 低 · P3 機会を見て対応** (`tls.legacy-versions`)

サーバーが TLS 1.0, TLS 1.1 を現在も受け付けています。

**確認された内容**

- TLS 1.0：`対応`
- TLS 1.1：`対応`
- 確認日時：2026年12月8日 01:30 UTC

**なぜ重要か** TLS 1.0 と 1.1 は2021年に正式に非推奨となり、現行のブラウザーでは使用されません。有効のままにすると、既知の弱い暗号方式が利用可能な状態が続き、PCI DSS や IPA「TLS暗号設定ガイドライン」の推奨セキュリティ型などの基準も満たせません。

**推奨される対応** Webサーバー、ロードバランサー、またはCDNで、最低プロトコルバージョンを TLS 1.2 に設定してください。

設定例（Apache）：

```
SSLProtocol -all +TLSv1.2 +TLSv1.3
```

参考資料：[RFC 8996: Deprecating TLS 1.0 and TLS 1.1](https://www.rfc-editor.org/rfc/rfc8996) · [IPA / CRYPTREC「TLS暗号設定ガイドライン」](https://www.ipa.go.jp/security/crypto/guideline/ssl_crypt_config.html) · [MDN: Transport Layer Security](https://developer.mozilla.org/en-US/docs/Web/Security/Transport_Layer_Security)

### ブラウザーの保護機能

#### CookieのSecure属性

**確認済みの問題 · 中 · P2 計画的に対応** (`cookies.secure`)

セッション用とみられるCookieに Secure 属性がありません：PHPSESSID

**確認された内容**

- Cookie PHPSESSID：`Secure なし; HttpOnly; SameSite なし`
- 確認日時：2026年12月8日 01:30 UTC

**なぜ重要か** Secure 属性のないCookieは、暗号化されていないHTTPでも送信されるため、盗聴されるおそれがあります。ログイン用のCookieの場合、アカウントの乗っ取りにつながります。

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

参考資料：[MDN: Set-Cookie](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie) · [IPA「安全なウェブサイトの作り方」](https://www.ipa.go.jp/security/vuln/websecurity/about.html) · [OWASP Cheat Sheet: Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)

#### Content Security Policy（CSP）

**改善推奨 · 中 · P2 計画的に対応** (`headers.csp`)

Content-Security-Policy が送信されていません。

**確認された内容**

- https://www.example.co.jp/ の応答：`Content-Security-Policy ヘッダーなし`
- 確認日時：2026年12月8日 01:30 UTC

**なぜ重要か** Content Security Policy は、ページが読み込めるスクリプトやリソースを制限する仕組みです。攻撃者がページにスクリプトを埋め込めてしまった場合（クロスサイトスクリプティング）に、被害を抑えるブラウザー側の主要な防御策です。

**推奨される対応** サイトに必要なスクリプトの読み込み元だけを許可する Content-Security-Policy を定義してください。まず Report-Only モードで導入し、レポートを確認したうえで強制適用に切り替えます。'unsafe-inline' ではなく、nonce またはハッシュの利用を推奨します。

設定例（Apache）：

```
Header always set Content-Security-Policy-Report-Only "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"
```

参考資料：[MDN: Content Security Policy (CSP)](https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP) · [OWASP Cheat Sheet: Content Security Policy](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html) · [W3C: Content Security Policy Level 3](https://www.w3.org/TR/CSP3/)

#### CookieのSameSite属性

**改善推奨 · 低 · P3 機会を見て対応** (`cookies.samesite`)

セッション用とみられるCookieに SameSite の指定がありません：PHPSESSID

**確認された内容**

- Cookie PHPSESSID：`Secure なし; HttpOnly; SameSite なし`
- 確認日時：2026年12月8日 01:30 UTC

**なぜ重要か** SameSite 属性は、他のWebサイトを起点とするリクエストにCookieを付与しないようにし、クロスサイトリクエストフォージェリ（CSRF）を防ぎます。未指定時の既定動作はブラウザーによって異なります。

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

参考資料：[MDN: Set-Cookie SameSite attribute](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie#samesitesamesite-value) · [OWASP Cheat Sheet: Cross-Site Request Forgery Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)

#### 廃止されたセキュリティヘッダー

**改善推奨 · 低 · P3 機会を見て対応** (`headers.deprecated`)

廃止されたヘッダーが送信されています：X-XSS-Protection

**確認された内容**

- X-XSS-Protection：`1; mode=block`
- 確認日時：2026年12月8日 01:30 UTC

**なぜ重要か** かつて推奨されていたヘッダーの一部は、現在ではブラウザーに無視されるか、かえって問題を引き起こすことがあります。残しておくと、保護されているという誤った安心感につながります。

**推奨される対応** 廃止されたヘッダーを削除してください。X-XSS-Protection は Content-Security-Policy に、Feature-Policy は Permissions-Policy に置き換えます。

参考資料：[OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/) · [MDN: X-XSS-Protection](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-XSS-Protection)

#### Permissions-Policy

**改善推奨 · 低 · P3 機会を見て対応** (`headers.permissions-policy`)

Permissions-Policy が設定されておらず、ページは 2 件の外部ホストからスクリプトを読み込んでいます。

**確認された内容**

- https://www.example.co.jp/ の応答：`Permissions-Policy ヘッダーなし`
- 確認日時：2026年12月8日 01:30 UTC

**なぜ重要か** Permissions-Policy は、サイトが使用しないブラウザー機能（カメラ、マイク、位置情報など）を無効にし、ページ上で動作する第三者のコードがそれらを要求できないようにします。

**推奨される対応** 使用しない機能を無効化する Permissions-Policy を送信してください（例：「geolocation=(), camera=(), microphone=()」）。

設定例（Apache）：

```
Header always set Permissions-Policy "geolocation=(), camera=(), microphone=()"
```

参考資料：[MDN: Permissions-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy) · [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/)

#### X-Content-Type-Options

**改善推奨 · 低 · P3 機会を見て対応** (`headers.x-content-type-options`)

X-Content-Type-Options ヘッダーが送信されていません。

**確認された内容**

- https://www.example.co.jp/ の応答：`X-Content-Type-Options ヘッダーなし`
- 確認日時：2026年12月8日 01:30 UTC

**なぜ重要か** 「nosniff」が指定されていない場合、ブラウザーがファイルの内容から種類を推測することがあり、アップロードされたファイルなどがスクリプトとして実行されるおそれがあります。

**推奨される対応** すべてのレスポンスで「X-Content-Type-Options: nosniff」を送信してください。

設定例（Apache）：

```
Header always set X-Content-Type-Options "nosniff"
```

参考資料：[MDN: X-Content-Type-Options](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options) · [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/)

### なりすましメール対策

#### DMARC（なりすましメールの取り扱い）

**改善推奨 · 中 · P2 計画的に対応** (`email.dmarc`)

DMARCが監視モード（p=none）です。偽装メールはレポートされますが、そのまま配信されます。

**確認された内容**

- TXT \_dmarc.example.co.jp：`v=DMARC1; p=none; rua=mailto:dmarc-reports@example.co.jp`
- 確認日時：2026年12月8日 01:30 UTC

**なぜ重要か** DMARC は、差出人（From）アドレスのドメインを偽装したメールをどう扱うかを受信側のメールサーバーに指示し、その状況をドメイン所有者にレポートする仕組みです。強制力のあるDMARCポリシーがなければ、誰でも組織名をかたった、もっともらしいメールを送信できます。主要なメールサービスは、大量送信者に対してDMARCの設定を必須としています。

**推奨される対応** DMARCレポートを確認し、正規のメール送信元がすべてSPFまたはDKIMの認証に合格していることを確かめたうえで、ポリシーを p=quarantine、続いて p=reject に引き上げてください。

設定例（DNS）：

```
_dmarc.example.co.jp.  IN TXT  "v=DMARC1; p=quarantine; rua=mailto:dmarc-reports@example.co.jp"
```

参考資料：[RFC 9989: Domain-Based Message Authentication, Reporting, and Conformance (DMARC)](https://www.rfc-editor.org/rfc/rfc9989) · [Google: Email sender guidelines](https://support.google.com/a/answer/81126) · [総務省・警察庁・経済産業省「フィッシング対策の強化について（DMARC導入の要請）」](https://www.soumu.go.jp/menu_news/s-news/01kiban18_01000184.html)

#### DKIM（メールへの電子署名）

**改善推奨 · 低 · P3 機会を見て対応** (`email.dkim`)

1024 ビットのDKIM鍵が公開されています。現在は2048ビットが推奨されています。

**確認された内容**

- google.\_domainkey.example.co.jp：`RSA 1024 ビット`
- 確認日時：2026年12月8日 01:30 UTC

**なぜ重要か** DKIM は送信メールに電子署名を付与し、そのメールが確かにそのドメインから送られ、途中で改ざんされていないことを受信側が検証できるようにします。DMARC はこの仕組みに依存しています。

**推奨される対応** そのドメインでメールを送信する各サービスでDKIM署名を有効にし、サービスから提供される公開鍵をDNSに登録してください。鍵長は2048ビットのRSA鍵を使用します。

参考資料：[RFC 6376: DomainKeys Identified Mail (DKIM) Signatures](https://www.rfc-editor.org/rfc/rfc6376) · [RFC 8301: Cryptographic Algorithm and Key Usage Update to DKIM](https://www.rfc-editor.org/rfc/rfc8301) · [Google: Email sender guidelines](https://support.google.com/a/answer/81126)

#### MTA-STS（メール配送の暗号化）

**改善推奨 · 低 · P3 機会を見て対応** (`email.mta-sts`)

example.co.jp はメールを受信していますが、MTA-STSポリシーが公開されていません。

**確認された内容**

- TXT \_mta-sts.example.co.jp：`レコードなし`
- 確認日時：2026年12月8日 01:30 UTC

**なぜ重要か** MTA-STS は、他のメールサーバーに対して、検証済みの暗号化接続でのみメールを配送するよう指示する仕組みです。受信メールの盗聴や、暗号化なしへのダウングレードを防ぎます。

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

参考資料：[RFC 8461: SMTP MTA Strict Transport Security (MTA-STS)](https://www.rfc-editor.org/rfc/rfc8461)

### DNSとドメイン

#### CAA（証明書の発行を許可する認証局）

**改善推奨 · 低 · P3 機会を見て対応** (`dns.caa`)

example.co.jp にはCAAレコードがないため、どの認証局でも証明書を発行できます。

**確認された内容**

- CAA www.example.co.jp … example.co.jp：`CAAレコードなし`
- 確認日時：2026年12月8日 01:30 UTC

**なぜ重要か** CAAレコードは、そのドメインの証明書を発行してよい認証局を指定します。手違いや不正により、別の認証局から証明書が発行される可能性を減らせます。

**推奨される対応** 利用している認証局を指定したCAAレコードを公開してください。追加する前に、ホスティング、CDN、その他のサービスがどの認証局を使用しているかを確認してください。

設定例（DNS）：

```
example.co.jp.  IN CAA  0 issue "letsencrypt.org"
example.co.jp.  IN CAA  0 iodef "mailto:security@example.co.jp"
; letsencrypt.org matches the issuer of the current certificate (Let's Encrypt). Add every other CA your services use.
```

参考資料：[RFC 8659: DNS Certification Authority Authorization (CAA) Resource Record](https://www.rfc-editor.org/rfc/rfc8659) · [CA/Browser Forum: Baseline Requirements for TLS Server Certificates](https://github.com/cabforum/servercert/blob/main/docs/BR.md)

#### DNSSEC

**改善推奨 · 低 · P3 機会を見て対応** (`dns.dnssec`)

example.co.jp はDNSSECで署名されていません。

**確認された内容**

- DS example.co.jp：`nodata`
- DNSKEY example.co.jp：`nodata`
- 確認日時：2026年12月8日 01:30 UTC

**なぜ重要か** DNSSEC はDNSの応答に署名を付け、利用者に届くまでの間に偽装されないようにします。なお、DNSSEC の設定が壊れている状態は未導入よりも深刻で、検証を行うリゾルバーではドメインをまったく名前解決できなくなります。

**推奨される対応** DNS事業者でDNSSECを有効にし、ドメインのレジストラーでDSレコードを登録してください。DNSSEC が壊れている場合は、まずレジストラー側のDSレコードを修正または削除します。

参考資料：[RFC 9364: DNS Security Extensions (DNSSEC)](https://www.rfc-editor.org/rfc/rfc9364) · [RFC 9905: Deprecating the Use of SHA-1 in DNSSEC Signature Algorithms](https://www.rfc-editor.org/rfc/rfc9905) · [ICANN: DNSSEC – What Is It and Why Is It Important?](https://www.icann.org/resources/pages/dnssec-what-is-it-why-important-2019-03-05-en) · [JPRS: DNSSEC 関連情報](https://jprs.jp/dnssec/)

### ソフトウェアとコンテンツ

#### 古いコンポーネント

**潜在的リスク · 中 · P2 計画的に対応** (`web.outdated-components`)

サイトが公開しているバージョン番号から、古いコンポーネントの利用がうかがえます：PHP 7.4.33, Bootstrap 3.3.7。ベンダーがバージョン番号を変えずに修正を適用している場合もあるため、確認をお願いします。

**確認された内容**

- PHP 7.4.33 (x-powered-by header)：`PHP 7.4 はセキュリティ修正の提供が終了しています`
- Bootstrap 3.3.7 (asset URL)：`Bootstrap 3 and earlier はサポートが終了しています`
- 確認日時：2026年12月8日 01:30 UTC

**なぜ重要か** セキュリティ修正の提供が終了したソフトウェアや、既知の脆弱性があるソフトウェアは、Webサイトが侵害される最も一般的な原因です。

**推奨される対応** 該当するコンポーネントを、サポートされているバージョンへ更新してください。プラットフォームのベンダーが修正をバックポートして保守している場合は、その旨をベンダーに確認し、バージョン番号を非表示にすることも検討してください。

参考資料：[OWASP Top 10 (2021) A06: Vulnerable and Outdated Components](https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/) · [endoflife.date](https://endoflife.date/) · [PHP: Supported Versions](https://www.php.net/supported-versions.php) · [Bootstrap release and support status](https://github.com/twbs/release)

#### サブリソース完全性（SRI）

**改善推奨 · 低 · P3 機会を見て対応** (`web.sri`)

公開CDNから読み込んでいる 2 件のリソースのうち、2 件に integrity 属性がありません。

**確認された内容**

- integrity 属性なし：`https://maxcdn.bootstrapcdn.com/bootstrap/3.3.7/js/bootstrap.min.js`
- integrity 属性なし：`https://maxcdn.bootstrapcdn.com/bootstrap/3.3.7/css/bootstrap.min.css`
- 確認日時：2026年12月8日 01:30 UTC

**なぜ重要か** integrity 属性を付けると、公開CDNから読み込んだファイルがサイトの意図したものと完全に一致することをブラウザーが検証し、改ざんされたファイルの実行を防げます。

**推奨される対応** 公開CDNからバージョン固定のファイルを読み込む \<script\> および \<link\> タグに、integrity 属性と crossorigin 属性を追加してください。または、それらのファイルを自社サーバーで配信します。

参考資料：[MDN: Subresource Integrity](https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity) · [W3C: Subresource Integrity](https://www.w3.org/TR/SRI/)

#### ソフトウェアバージョンの公開

**改善推奨 · 低 · P3 機会を見て対応** (`web.version-disclosure`)

ソフトウェアのバージョンが公開されています：PHP 7.4.33, WordPress 6.4.3

**確認された内容**

- x-powered-by header：`PHP/7.4.33`
- meta generator：`WordPress 6.4.3`
- 確認日時：2026年12月8日 01:30 UTC

**なぜ重要か** 正確なバージョン番号が分かると、攻撃者は既知の脆弱性の一覧と自動的に照合できます。非表示にしても問題自体は解決しませんが、攻撃対象として選別されにくくなります。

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

参考資料：[OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/) · [OWASP WSTG: Fingerprint Web Server](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/02-Fingerprint_Web_Server)

## 参考情報

| 診断項目 | 結果 |
| --- | --- |
| Referrer-Policy | Referrer-Policy は設定されていません。現行のブラウザーは安全な既定値（strict-origin-when-cross-origin）を適用しますが、明示的に設定すると動作が統一されます。 |
| クロスオリジン分離ヘッダー | Cross-Origin-Opener-Policy は設定されていません。任意の強化策です。 |
| security.txt（脆弱性の連絡先） | security.txt は公開されていません。必須ではありませんが、設置を推奨します。 |
| メールサーバー（MX） | example.co.jp は Google Workspace でメールを受信しています。 |
| メールのTLSレポート（TLS-RPT） | TLSレポートの送信先は公開されていません。MTA-STS を導入する際に有用になります。 |
| 検出された技術 | 公開されている情報から、次の技術の利用がうかがえます：Apache HTTP Server, PHP 7.4.33, WordPress 6.4.3 |
| 外部スクリプト | ページは 2 件の外部ホストからスクリプトを読み込んでいます。 |

## 問題がなかった項目

| 診断項目 | 結果 |
| --- | --- |
| HTTPS対応 | HTTPS接続を受け付けています（TLSv1.3）。 |
| 証明書の信頼性 | 証明書は公的に信頼されたルート証明書につながっています（発行者：Let's Encrypt）。 |
| 証明書の有効期間 | 証明書は 2027年2月16日 まで有効です（残り 69 日）。 |
| 証明書とホスト名の一致 | 証明書は、接続先のホスト名を対象に含んでいます。 |
| 証明書の鍵強度 | 証明書は EC 256 ビットの鍵を使用しています。 |
| 現行のTLSバージョン（1.2／1.3） | TLS 1.3 に対応しています。 |
| HTTPからHTTPSへのリダイレクト | HTTPへのリクエストはHTTPSへリダイレクトされます。 |
| 混在コンテンツ | ページはHTTPでリソースを読み込んでいません。 |
| クリックジャッキング対策 | 他サイトによるフレーム内表示が制限されています（X-Frame-Options）。 |
| オリジン間リソース共有（CORS） | 他のオリジンに対して、応答へのアクセスを許可していません。 |
| CookieのHttpOnly属性 | セッション用のCookieに HttpOnly 属性があります：PHPSESSID |
| SPF（送信を許可するサーバーの指定） | SPFレコードが公開されており、それ以外の送信元を疑わしいものとして扱う設定です（~all）。 |
| ネームサーバーの冗長性と整合性 | 2 台のネームサーバーすべてが一貫した応答を返しています。 |
| ドメインの登録期限 | example.co.jp の登録期限は 2028年3月31日 です（残り 478 日）。 |
| レジストラー移管ロック | example.co.jp には移管ロックが設定されています。 |
| ページのソースに含まれる認証情報 | 取得したページから、既知の認証情報のパターンは見つかりませんでした。 |
| エラー・デバッグ情報の出力 | 取得したページに、エラーメッセージやデバッグ出力は見つかりませんでした。 |

## 対象外の項目

| 診断項目 | 結果 |
| --- | --- |
| 宙に浮いたDNSエイリアス（CNAME） | このホストはDNSエイリアスではありません。 |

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

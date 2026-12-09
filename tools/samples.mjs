// Fictional sample data shared by tools/build-examples.mjs (the files in examples/)
// and tools/build-site.mjs (the project site). No network access: the evidence is
// hand-written and uses only domains and addresses reserved for documentation.

import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildResult } from '../skills/web-security-audit/scripts/lib/audit.mjs';
import { parseTarget } from '../skills/web-security-audit/scripts/lib/target.mjs';
import { diffResults } from '../skills/web-security-audit/scripts/lib/report/diff.mjs';
import { summarizeBatch } from '../skills/web-security-audit/scripts/lib/batch.mjs';
import { goodEvidence, page, cookie } from '../tests/helpers/evidence.mjs';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
export const NOW = '2026-12-08T01:30:00.000Z';
export const PREVIOUS = '2026-11-10T01:30:00.000Z';

function retarget(ev, host, at) {
  const apex = host.replace(/^(www|shop|blog)\./, '');
  ev.target = parseTarget(host);
  ev.startedAt = at;
  ev.finishedAt = at;
  const json = JSON.stringify(ev).replaceAll('www.example.co.jp', host).replaceAll('example.co.jp', apex).replaceAll('2026-12-08T10:00:00.000Z', at);
  return JSON.parse(json);
}

/** A typical small-business WordPress site: nothing alarming, plenty to tidy up. */
function corporateSite(at) {
  const ev = retarget(goodEvidence(), 'www.example.co.jp', at);
  const headers = {
    'content-type': ['text/html; charset=UTF-8'],
    server: ['Apache'],
    'x-powered-by': ['PHP/7.4.33'],
    'x-frame-options': ['SAMEORIGIN'],
    'x-xss-protection': ['1; mode=block'],
  };
  const cookies = [cookie('PHPSESSID=x; path=/; HttpOnly'), cookie('_ga=x; Path=/; Domain=example.co.jp; Max-Age=63072000')];
  const html = `<!doctype html><html lang="ja"><head><meta charset="utf-8"><title>サンプル商事株式会社</title>
    <meta name="generator" content="WordPress 6.4.3">
    <link rel="stylesheet" href="https://maxcdn.bootstrapcdn.com/bootstrap/3.3.7/css/bootstrap.min.css">
    <link rel="stylesheet" href="/wp-content/themes/corporate/style.css?ver=1.2">
    <script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>
    <script src="https://maxcdn.bootstrapcdn.com/bootstrap/3.3.7/js/bootstrap.min.js"></script>
    <script src="https://www.googletagmanager.com/gtag/js?id=G-XXXXXXX"></script></head>
    <body><form action="/contact/" method="post"><input name="email"><textarea name="body"></textarea></form></body></html>`;
  ev.http.https.headers = headers;
  ev.http.https.cookies = cookies;
  ev.http.https.hops[0].hsts = null;
  ev.http.page = page(html, { headers, cookies });
  ev.http.securityTxt = { url: 'https://www.example.co.jp/.well-known/security.txt', status: 'missing', httpStatus: 404, observedAt: at };
  ev.tls.versions.TLSv1.status = 'supported';
  ev.tls.versions['TLSv1.1'].status = 'supported';
  ev.tls.chain[0].validFrom = '2026-11-18T00:00:00.000Z';
  ev.tls.chain[0].validTo = '2027-02-16T00:00:00.000Z';
  ev.dns.dnssec = { ...ev.dns.dnssec, dsStatus: 'nodata', dnskeyStatus: 'nodata', ds: [], dnskeys: [], dsMatchesDnskey: null };
  ev.dns.apex.ad = false;
  ev.dns.caa = { status: 'missing', at: null, records: [], observedAt: at };
  ev.email.dmarc = {
    status: 'found', at: '_dmarc.example.co.jp', inherited: false, record: 'v=DMARC1; p=none; rua=mailto:dmarc-reports@example.co.jp', records: ['v=DMARC1; p=none; rua=mailto:dmarc-reports@example.co.jp'],
    parsed: { valid: true, errors: [], policy: 'none', subdomainPolicy: null, pct: null, testing: null, rua: ['mailto:dmarc-reports@example.co.jp'], ruf: [] }, externalReports: [], observedAt: at,
  };
  ev.email.dkim.keys[0].keyBits = 1024;
  ev.email.mtaSts = { status: 'missing', record: null, id: null, policy: null, policyError: null, mxMismatch: [], observedAt: at };
  ev.email.tlsRpt = { status: 'missing', record: null, observedAt: at };
  return ev;
}

/** The same site four weeks earlier: before the HTTPS redirect and DMARC were set up, with the certificate about to expire. */
function corporateSiteBefore(at) {
  const ev = corporateSite(at);
  ev.tls.chain[0].validFrom = '2026-08-20T00:00:00.000Z';
  ev.tls.chain[0].validTo = '2026-11-18T00:00:00.000Z';
  ev.http.plain = { ...ev.http.plain, endsOnHttps: false, finalUrl: 'http://www.example.co.jp/', status: 200, firstRedirect: null, firstRedirectSameHostHttps: null, hops: [{ url: 'http://www.example.co.jp/', status: 200, ip: '203.0.113.10', redirectTo: null, error: null, hsts: null, observedAt: at }] };
  ev.email.dmarc = { status: 'missing', at: null, inherited: false, record: null, records: [], parsed: null, externalReports: [], observedAt: at };
  // Before the redesign the theme shipped its own copy of Bootstrap.
  const html = '<!doctype html><html><head><title>サンプル商事株式会社</title><meta name="generator" content="WordPress 6.4.3"><script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script><script src="https://www.googletagmanager.com/gtag/js?id=G-XXXXXXX"></script></head><body><form action="/contact/" method="post"><input name="email"></form></body></html>';
  ev.http.page = page(html, { headers: ev.http.https.headers, cookies: ev.http.https.cookies });
  return ev;
}

function shopSite(at) {
  return retarget(goodEvidence(), 'shop.example.jp', at);
}

function blogSite(at) {
  const ev = retarget(goodEvidence(), 'blog.example.org', at);
  ev.tls.chain[0].validFrom = '2026-09-13T00:00:00.000Z';
  ev.tls.chain[0].validTo = '2026-12-12T00:00:00.000Z';
  const html = '<!doctype html><html><head><title>Blog</title><script src="https://cdn.polyfill.io/v3/polyfill.min.js"></script><script src="/assets/app.js"></script></head><body></body></html>';
  ev.http.https.cookies = [];
  ev.http.page = page(html, { headers: ev.http.https.headers, cookies: [], url: 'https://blog.example.org/', siteDomains: ['example.org'] });
  ev.dns.caa = { status: 'missing', at: null, records: [], observedAt: at };
  return ev;
}

function campaignSite(at) {
  const ev = retarget(goodEvidence(), 'www.example.ne.jp', at);
  ev.domain = { ...ev.domain, source: 'whois', expiresAt: '2026-12-31T00:00:00.000Z', statuses: [], registrar: null };
  ev.email.spf = { ...ev.email.spf, status: 'multiple', record: null, records: ['v=spf1 include:_spf.google.com ~all', 'v=spf1 include:spf.protection.outlook.com -all'] };
  delete ev.http.https.headers['strict-transport-security'];
  ev.http.https.hops[0].hsts = null;
  delete ev.http.https.headers['content-security-policy'];
  return ev;
}

export const SAMPLE_BRAND = {
  en: { name: 'Sample Web Studio Inc.', client: 'Sample Trading Co., Ltd.', color: '#1d4f7c' },
  ja: { name: 'サンプルWeb制作株式会社', client: 'サンプル商事株式会社 御中', color: '#1d4f7c' },
  vi: { name: 'Công ty TNHH Thiết kế Web Mẫu', client: 'Công ty CP Thương mại Mẫu', color: '#1d4f7c' },
  ko: { name: '샘플웹제작 주식회사', client: '샘플상사 주식회사 귀중', color: '#1d4f7c' },
  zh: { name: '示例网站制作有限公司', client: '示例商贸有限公司', color: '#1d4f7c' },
  es: { name: 'Estudio Web Ejemplo S.L.', client: 'Comercial Ejemplo S.A.', color: '#1d4f7c' },
  fr: { name: 'Studio Web Exemple SARL', client: 'Négoce Exemple SA', color: '#1d4f7c' },
  de: { name: 'Beispiel Webstudio GmbH', client: 'Beispiel Handels GmbH', color: '#1d4f7c' },
};
export const SAMPLE_LABELS = { en: 'Corporate website', ja: 'コーポレートサイト', vi: 'Website doanh nghiệp', ko: '기업 홈페이지', zh: '企业官网', es: 'Sitio web corporativo', fr: 'Site institutionnel', de: 'Unternehmenswebsite' };
export const SAMPLE_NOTES = {
  en: `The site has improved since last month: HTTP now redirects to HTTPS and DMARC reporting is in place.

- **Next step:** move the session cookie to \`Secure\` and add HSTS in the same maintenance window, since both depend on the HTTPS-only setup that is now working.
- **PHP 7.4** is the item to plan for: it has been out of security support since November 2022. Please confirm with the hosting provider whether the platform back-ports fixes, and schedule the upgrade to a supported version.`,
  ja: `先月の診断から改善が進んでいます。HTTP から HTTPS へのリダイレクトと、DMARC レポートの受信が設定されました。

- **次の対応：** HTTPS への統一が完了したため、同じメンテナンスの機会にセッション Cookie への \`Secure\` 属性の付与と HSTS の導入を実施することを推奨します。
- **PHP 7.4** は計画的な対応が必要です。2022年11月にセキュリティサポートが終了しています。ホスティング事業者が修正を独自に適用しているかをご確認のうえ、サポート対象バージョンへの更新をご計画ください。`,
  vi: `Website đã được cải thiện so với tháng trước: HTTP hiện đã chuyển hướng sang HTTPS và đã thiết lập địa chỉ nhận báo cáo DMARC.

- **Bước tiếp theo:** bổ sung thuộc tính \`Secure\` cho cookie phiên và bật HSTS trong cùng một đợt bảo trì, vì cả hai đều dựa trên việc website chỉ dùng HTTPS, điều hiện đã hoạt động ổn định.
- **PHP 7.4** là hạng mục cần lên kế hoạch: phiên bản này đã hết hỗ trợ bảo mật từ tháng 11/2022. Vui lòng xác nhận với nhà cung cấp hosting xem họ có tự áp dụng các bản vá hay không, và lên lịch nâng cấp lên phiên bản còn được hỗ trợ.`,
  ko: `지난달 점검 이후 개선이 이루어졌습니다. HTTP에서 HTTPS로의 리디렉션과 DMARC 보고서 수신이 설정되었습니다.

- **다음 단계:** HTTPS 전용 구성이 정상 동작하고 있으므로, 같은 유지보수 일정에 세션 쿠키의 \`Secure\` 속성 추가와 HSTS 적용을 함께 진행하시기를 권장합니다.
- **PHP 7.4**는 계획적인 대응이 필요한 항목입니다. 2022년 11월에 보안 지원이 종료되었습니다. 호스팅 사업자가 보안 수정을 자체적으로 적용하고 있는지 확인하신 후, 지원 중인 버전으로의 업그레이드 일정을 수립해 주시기 바랍니다.`,
  zh: `与上月检查相比，网站已有改善：HTTP 现已重定向至 HTTPS，并已配置 DMARC 报告接收地址。

- **下一步：** 目前全站 HTTPS 已正常运行，建议在同一次维护窗口内为会话 Cookie 添加 \`Secure\` 属性并启用 HSTS，这两项均以全站 HTTPS 为前提。
- **PHP 7.4** 需要纳入计划处理：该版本已于 2022 年 11 月停止安全支持。请向主机服务商确认其是否自行回移安全补丁，并安排升级至仍受支持的版本。`,
  es: `El sitio ha mejorado desde el mes pasado: HTTP ya redirige a HTTPS y se ha configurado la recepción de informes DMARC.

- **Siguiente paso:** añadir el atributo \`Secure\` a la cookie de sesión y activar HSTS en la misma ventana de mantenimiento, ya que ambos dependen de la configuración solo HTTPS que ya funciona.
- **PHP 7.4** es el elemento que conviene planificar: no recibe soporte de seguridad desde noviembre de 2022. Confirme con el proveedor de alojamiento si la plataforma aplica las correcciones por su cuenta y programe la actualización a una versión con soporte.`,
  fr: `Le site s’est amélioré depuis le mois dernier\u00a0: HTTP redirige désormais vers HTTPS et la réception des rapports DMARC est en place.

- **Prochaine étape\u00a0:** ajouter l’attribut \`Secure\` au cookie de session et activer HSTS lors de la même fenêtre de maintenance, les deux reposant sur la configuration tout HTTPS désormais opérationnelle.
- **PHP 7.4** est le point à planifier\u00a0: cette version ne reçoit plus de correctifs de sécurité depuis novembre 2022. Veuillez vérifier auprès de l’hébergeur si la plateforme applique elle-même les correctifs, et planifier la mise à niveau vers une version prise en charge.`,
  de: `Die Website hat sich seit dem letzten Monat verbessert: HTTP leitet jetzt auf HTTPS weiter, und der Empfang von DMARC-Berichten ist eingerichtet.

- **Nächster Schritt:** Versehen Sie das Sitzungs-Cookie mit dem Attribut \`Secure\` und aktivieren Sie HSTS im selben Wartungsfenster, da beides auf der inzwischen funktionierenden reinen HTTPS-Konfiguration aufbaut.
- **PHP 7.4** sollte eingeplant werden: Die Version erhält seit November 2022 keine Sicherheitsupdates mehr. Bitte klären Sie mit dem Hosting-Anbieter, ob die Plattform Korrekturen selbst zurückportiert, und planen Sie das Upgrade auf eine unterstützte Version.`,
};

const BATCH_LABELS = {
  'en': [
    'Corporate website',
    'Online shop',
    'Company blog',
    'Campaign site'
  ],
  'ja': [
    'コーポレートサイト',
    'オンラインショップ',
    '公式ブログ',
    'キャンペーンサイト'
  ],
  'vi': [
    'Website doanh nghiệp',
    'Cửa hàng trực tuyến',
    'Blog công ty',
    'Trang chiến dịch'
  ],
  'ko': [
    '기업 홈페이지',
    '온라인 쇼핑몰',
    '기업 블로그',
    '캠페인 사이트'
  ],
  'zh': [
    '企业官网',
    '网上商店',
    '企业博客',
    '活动网站'
  ],
  'es': [
    'Sitio web corporativo',
    'Tienda en línea',
    'Blog corporativo',
    'Sitio de campaña'
  ],
  'fr': [
    'Site institutionnel',
    'Boutique en ligne',
    'Blog de l’entreprise',
    'Site de campagne'
  ],
  'de': [
    'Unternehmenswebsite',
    'Onlineshop',
    'Unternehmensblog',
    'Kampagnenseite'
  ]
};

/** The sample agency logo as a data URI, as --brand-logo would embed it. */
export async function sampleLogo() {
  const logo = await readFile(path.join(ROOT, 'examples/logo.svg'));
  return `data:image/svg+xml;base64,${logo.toString('base64')}`;
}

/** The single-site sample: a result, compared with the check four weeks earlier, plus report options. */
export function sampleSite(lang, logoDataUri = '') {
  const previous = buildResult(corporateSiteBefore(PREVIOUS), { now: PREVIOUS });
  const result = buildResult(corporateSite(NOW), { now: NOW, label: SAMPLE_LABELS[lang] ?? SAMPLE_LABELS.en });
  const comparison = diffResults(previous, result);
  const options = { lang, comparison, brand: { ...(SAMPLE_BRAND[lang] ?? SAMPLE_BRAND.en), logoDataUri }, notes: SAMPLE_NOTES[lang] ?? '' };
  return { result, comparison, options };
}

/** The batch sample: four sites with different problems. */
export function sampleBatch(lang) {
  const labels = BATCH_LABELS[lang] ?? BATCH_LABELS.en;
  const sites = [corporateSite(NOW), shopSite(NOW), blogSite(NOW), campaignSite(NOW)];
  const results = sites.map((ev, i) => buildResult(ev, { now: NOW, label: labels[i] }));
  return { results, batch: summarizeBatch(results, [], { now: new Date(NOW) }) };
}

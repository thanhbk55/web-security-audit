// Detection data. Everything here is matched against information the site
// publishes in ordinary responses (headers, markup, DNS). Keep entries
// conservative: a wrong signature produces a wrong report.

/** Suffixes under which customers get a subdomain they do not register themselves. */
export const SHARED_PLATFORM_SUFFIXES = [
  'github.io', 'gitlab.io', 'pages.dev', 'workers.dev', 'vercel.app', 'netlify.app', 'herokuapp.com',
  'web.app', 'firebaseapp.com', 'appspot.com', 'azurewebsites.net', 'azurestaticapps.net', 'cloudfront.net',
  'amazonaws.com', 'elasticbeanstalk.com', 'onrender.com', 'fly.dev', 'railway.app', 'surge.sh',
  'wixsite.com', 'myshopify.com', 'squarespace.com', 'webflow.io', 'wordpress.com', 'blogspot.com',
  'hatenablog.com', 'hatenablog.jp', 'studio.site', 'jimdofree.com', 'thebase.in', 'stores.jp', 'peraichi.com',
  'sakura.ne.jp', 'xsrv.jp', 'lolipop.jp', 'heteml.net', 'main.jp', 'boo.jp',
];

/** Well-known DKIM selectors, tried when the user does not supply one. Order = likelihood. */
export const COMMON_DKIM_SELECTORS = [
  'google', 'selector1', 'selector2', 'default', 'k1', 'k2', 's1', 's2', 'dkim', 'mail', 'zmail',
  'smtp', 'key1', 'mandrill', 'mxvault', 'zoho', 'pm', 'fm1', 'sig1', 'protonmail', 'krs',
  'sendgrid', 'smtpapi', 'mte1', 'cm', 'email',
];

/** MX host patterns → mail provider (used for tailored guidance and selector ordering). */
export const MAIL_PROVIDERS = [
  { id: 'google', name: 'Google Workspace', mx: /(^|\.)(aspmx\.l\.google\.com|googlemail\.com|smtp\.google\.com)$|\.google\.com$/i, spf: 'include:_spf.google.com', selectors: ['google'] },
  { id: 'microsoft', name: 'Microsoft 365', mx: /\.mail\.protection\.outlook\.com$|\.mx\.microsoft$/i, spf: 'include:spf.protection.outlook.com', selectors: ['selector1', 'selector2'] },
  { id: 'zoho', name: 'Zoho Mail', mx: /(^|\.)zoho\.(com|eu|jp|in)$/i, spf: null, selectors: ['zmail', 'zoho'] },
  { id: 'proton', name: 'Proton Mail', mx: /\.protonmail\.ch$/i, spf: 'include:_spf.protonmail.ch', selectors: ['protonmail', 'protonmail2', 'protonmail3'] },
  { id: 'fastmail', name: 'Fastmail', mx: /\.messagingengine\.com$/i, spf: 'include:spf.messagingengine.com', selectors: ['fm1', 'fm2', 'fm3'] },
  { id: 'icloud', name: 'iCloud Mail', mx: /\.mail\.icloud\.com$/i, spf: 'include:icloud.com', selectors: ['sig1'] },
  { id: 'amazonses', name: 'Amazon SES', mx: /inbound-smtp\.[a-z0-9-]+\.amazonaws\.com$/i, spf: 'include:amazonses.com', selectors: [] },
  { id: 'sakura', name: 'さくらインターネット (SAKURA internet)', mx: /\.sakura\.ne\.jp$/i, spf: null, selectors: [] },
  { id: 'xserver', name: 'エックスサーバー (Xserver)', mx: /\.xserver\.jp$|\.xsrv\.jp$/i, spf: null, selectors: [] },
  { id: 'lolipop', name: 'ロリポップ (Lolipop)', mx: /\.lolipop\.jp$/i, spf: 'include:_spf.lolipop.jp', selectors: [] },
  { id: 'onamae', name: 'お名前.com / GMO', mx: /\.gmoserver\.jp$|\.onamae\.ne\.jp$/i, spf: null, selectors: [] },
  { id: 'proofpoint', name: 'Proofpoint', mx: /\.pphosted\.com$|\.ppe-hosted\.com$/i, spf: null, selectors: [] },
  { id: 'mimecast', name: 'Mimecast', mx: /\.mimecast\.com$/i, spf: null, selectors: [] },
];

/**
 * Technology signatures. Each entry may match on:
 *   header: [name, regex]   response header
 *   generator: regex        <meta name="generator">
 *   html: regex             markup
 *   asset: regex            script/stylesheet URLs
 *   cookie: regex           cookie names
 * The first capture group, when present, is the version.
 * `stack` links the technology to remediation snippets.
 */
export const TECH_SIGNATURES = [
  // Web servers / platforms
  { name: 'nginx', category: 'server', stack: 'nginx', header: ['server', /^nginx(?:\/(\d[\d.]*))?/i] },
  { name: 'Apache HTTP Server', category: 'server', stack: 'apache', header: ['server', /^Apache(?:\/(\d[\d.]*))?/i] },
  { name: 'Microsoft IIS', category: 'server', stack: 'iis', header: ['server', /Microsoft-IIS(?:\/(\d[\d.]*))?/i] },
  { name: 'LiteSpeed', category: 'server', stack: 'apache', header: ['server', /^LiteSpeed/i] },
  { name: 'Caddy', category: 'server', stack: 'caddy', header: ['server', /^Caddy/i] },
  { name: 'OpenResty', category: 'server', stack: 'nginx', header: ['server', /^openresty(?:\/(\d[\d.]*))?/i] },
  { name: 'Cloudflare', category: 'cdn', stack: 'cloudflare', header: ['server', /^cloudflare/i] },
  { name: 'Amazon CloudFront', category: 'cdn', stack: 'cloudfront', header: ['via', /cloudfront/i] },
  { name: 'Fastly', category: 'cdn', header: ['x-served-by', /cache-/i] },
  { name: 'Akamai', category: 'cdn', header: ['server', /^AkamaiGHost/i] },
  { name: 'Vercel', category: 'hosting', stack: 'vercel', header: ['server', /^Vercel/i] },
  { name: 'Netlify', category: 'hosting', stack: 'netlify', header: ['server', /^Netlify/i] },
  { name: 'GitHub Pages', category: 'hosting', header: ['server', /^GitHub\.com/i] },
  // Languages / runtimes
  { name: 'PHP', category: 'language', stack: 'php', header: ['x-powered-by', /PHP(?:\/(\d[\d.]*))?/i] },
  { name: 'ASP.NET', category: 'language', stack: 'iis', header: ['x-powered-by', /ASP\.NET/i] },
  { name: 'ASP.NET', category: 'language', stack: 'iis', header: ['x-aspnet-version', /^(\d[\d.]*)/] },
  { name: 'Express', category: 'framework', stack: 'express', header: ['x-powered-by', /^Express/i] },
  { name: 'Next.js', category: 'framework', stack: 'nextjs', header: ['x-powered-by', /^Next\.js/i] },
  { name: 'Next.js', category: 'framework', stack: 'nextjs', asset: /\/_next\/static\// },
  { name: 'Nuxt', category: 'framework', stack: 'nuxt', asset: /\/_nuxt\// },
  { name: 'Phusion Passenger', category: 'server', header: ['x-powered-by', /Phusion Passenger(?:\(R\))?(?:\s+(\d[\d.]*))?/i] },
  { name: 'Laravel', category: 'framework', stack: 'php', cookie: /^laravel_session$/i },
  // CMS / site builders
  { name: 'WordPress', category: 'cms', stack: 'wordpress', generator: /^WordPress(?:\s+(\d[\d.]*))?/i },
  { name: 'WordPress', category: 'cms', stack: 'wordpress', asset: /\/wp-(?:content|includes)\// },
  { name: 'Drupal', category: 'cms', stack: 'php', generator: /^Drupal(?:\s+(\d+))?/i },
  { name: 'Drupal', category: 'cms', stack: 'php', header: ['x-generator', /^Drupal(?:\s+(\d+))?/i] },
  { name: 'Joomla', category: 'cms', stack: 'php', generator: /^Joomla!?(?:\s+(\d[\d.]*))?/i },
  { name: 'TYPO3', category: 'cms', stack: 'php', generator: /^TYPO3(?:\s+CMS)?(?:\s+(\d[\d.]*))?/i },
  { name: 'Movable Type', category: 'cms', generator: /^Movable Type(?:\s+\w+)?(?:\s+(\d[\d.]*))?/i },
  { name: 'EC-CUBE', category: 'cms', stack: 'php', cookie: /^eccube$/i },
  { name: 'Concrete CMS', category: 'cms', stack: 'php', generator: /^concrete(?:5| CMS)(?:\s*-\s*(\d[\d.]*))?/i },
  { name: 'baserCMS', category: 'cms', stack: 'php', generator: /^basercms/i },
  { name: 'a-blog cms', category: 'cms', stack: 'php', generator: /^a-blog cms/i },
  { name: 'Ghost', category: 'cms', generator: /^Ghost(?:\s+(\d[\d.]*))?/i },
  { name: 'Hugo', category: 'static-site', generator: /^Hugo(?:\s+(\d[\d.]*))?/i },
  { name: 'Jekyll', category: 'static-site', generator: /^Jekyll(?:\s+v?(\d[\d.]*))?/i },
  { name: 'Gatsby', category: 'static-site', generator: /^Gatsby(?:\s+(\d[\d.]*))?/i },
  { name: 'Astro', category: 'static-site', generator: /^Astro(?:\s+v?(\d[\d.]*))?/i },
  { name: 'Shopify', category: 'ecommerce', asset: /cdn\.shopify\.com\// },
  { name: 'Wix', category: 'site-builder', generator: /^Wix\.com/i },
  { name: 'Squarespace', category: 'site-builder', asset: /static1\.squarespace\.com\// },
  { name: 'Webflow', category: 'site-builder', generator: /^Webflow/i },
  { name: 'STUDIO', category: 'site-builder', generator: /^STUDIO$/i },
  { name: 'HubSpot', category: 'cms', generator: /^HubSpot/i },
];

/** JavaScript/CSS libraries recognisable from asset URLs. First capture group = version. */
export const LIBRARY_PATTERNS = [
  { name: 'jQuery UI', patterns: [/jquery[-.]?ui[-./@](\d+\.\d+\.\d+)/i, /jqueryui\/(\d+\.\d+\.\d+)\//i, /jquery-ui(?:\.min)?\.js\?ver=(\d+\.\d+\.\d+)/i] },
  { name: 'jQuery', patterns: [/jquery[-.@](\d+\.\d+(?:\.\d+)?)(?:\.slim)?(?:\.min)?\.js/i, /\/jquery\/(\d+\.\d+\.\d+)\//i, /jquery@(\d+\.\d+\.\d+)/i, /\/jquery(?:\.slim)?(?:\.min)?\.js\?ver=(\d+\.\d+\.\d+)/i] },
  { name: 'Bootstrap', patterns: [/bootstrap[@/-](\d+\.\d+\.\d+)/i, /\/bootstrap\/(\d+\.\d+\.\d+)\//i, /bootstrap(?:\.bundle)?(?:\.min)?\.(?:js|css)\?ver=(\d+\.\d+\.\d+)/i] },
  { name: 'AngularJS', patterns: [/angular(?:\.js|js)?[@/-](1\.\d+\.\d+)/i, /\/angular\.js\/(1\.\d+\.\d+)\//i] },
  { name: 'Vue.js', patterns: [/\/vue[@/-](\d+\.\d+\.\d+)/i, /\/vue\/(\d+\.\d+\.\d+)\//i] },
  { name: 'Lodash', patterns: [/lodash(?:\.js)?[@/-](\d+\.\d+\.\d+)/i] },
];

/** Hosts tied to the 2024 polyfill.io supply-chain incident (domain changed hands and served malicious code). */
export const COMPROMISED_SCRIPT_HOSTS = ['polyfill.io', 'bootcdn.net', 'bootcss.com', 'staticfile.net', 'staticfile.org', 'unionadjs.com', 'xhsbpza.com', 'union.macoms.la', 'newcrbpc.com'];

/** CDNs that serve immutable, versioned files, where Subresource Integrity is practical. */
export const STATIC_CDN_HOSTS = [
  'cdnjs.cloudflare.com', 'cdn.jsdelivr.net', 'unpkg.com', 'code.jquery.com', 'ajax.googleapis.com',
  'stackpath.bootstrapcdn.com', 'maxcdn.bootstrapcdn.com', 'ajax.aspnetcdn.com', 'use.fontawesome.com',
];

const PLACEHOLDER_HOST = /^(localhost|127\.0\.0\.1|\[?::1\]?|host(name)?|server|db|database|mysql|postgres|mongo(db)?|redis|rabbitmq|your[-_.]?\w*|.*\.?example(\.(com|org|net|jp))?|.*\.(test|local|invalid|internal))$/i;
const PLACEHOLDER_SECRET = /^(pass(word|wd)?|pwd|secret|changeme|change_me|example|x{3,}|\*{3,}|your[-_]?\w*|my[-_]?\w*|user(name)?|root|admin|test|foo|bar)$/i;

/** Connection strings from documentation and tutorials (example hosts, placeholder credentials, template syntax). */
export function isPlaceholderDatabaseUrl(match) {
  const parts = /:\/\/([^:]+):([^@]+)@(.+)$/.exec(match);
  if (!parts) return true;
  const [, user, password, host] = parts;
  return PLACEHOLDER_HOST.test(host) || PLACEHOLDER_SECRET.test(password) || /[<>{}$%*[\]]/.test(user + password);
}

/** Patterns for credentials that must never appear in a public page. */
export const SECRET_PATTERNS = [
  // The header line alone appears in tutorials; a finding needs key material after it.
  { type: 'private-key', severity: 'critical', status: 'issue', regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----(?:\\[nr]|\s|<br ?\/?>){0,8}[A-Za-z0-9+/]{48,512}/g },
  { type: 'stripe-secret-key', severity: 'critical', status: 'issue', regex: /\b[sr]k_live_[0-9a-zA-Z]{20,200}\b/g },
  { type: 'github-token', severity: 'high', status: 'issue', regex: /\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{50,255})\b/g },
  { type: 'slack-token', severity: 'high', status: 'issue', regex: /\bxox[baprs]-[A-Za-z0-9-]{20,255}\b/g },
  { type: 'sendgrid-api-key', severity: 'high', status: 'issue', regex: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g },
  { type: 'ai-provider-api-key', severity: 'high', status: 'issue', regex: /\bsk-(?:ant|proj)-[A-Za-z0-9_-]{24,255}\b/g },
  // Cannot be confirmed as live from outside, and documentation is full of examples: a potential risk, minus obvious placeholders.
  { type: 'database-url-with-password', severity: 'high', status: 'risk', ignore: isPlaceholderDatabaseUrl, regex: /\b(?:mysql|postgres(?:ql)?|mongodb(?:\+srv)?|redis|amqps?):\/\/[^\s:@/"'<>]{1,64}:[^\s@/"'<>]{3,128}@[a-z0-9.-]{1,253}/gi },
  { type: 'aws-access-key-id', severity: 'medium', status: 'risk', regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { type: 'slack-webhook-url', severity: 'medium', status: 'risk', regex: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{1,20}\/B[A-Z0-9]{1,20}\/[A-Za-z0-9]{20,64}/g },
];

/** Output that indicates debug mode or unhandled errors reaching visitors. */
export const DEBUG_PATTERNS = [
  { type: 'php-error', regex: /<b>(?:Fatal error|Warning|Notice|Parse error|Deprecated)<\/b>:\s{1,8}[^<]{0,200} in <b>/i },
  { type: 'python-traceback', regex: /Traceback \(most recent call last\)/ },
  { type: 'django-debug-page', regex: /You're seeing this error because you have <code>DEBUG = True<\/code>/ },
  { type: 'java-stack-trace', regex: /\bat [\w.$]{1,200}\([\w$]{1,100}\.java:\d{1,7}\)/ },
  { type: 'php-stack-trace', regex: /Stack trace:\s{0,8}(?:<br ?\/?>)?\s{0,8}#0 / },
  { type: 'rails-exception-page', regex: /<title>Action Controller: Exception caught<\/title>/ },
  { type: 'aspnet-error-page', regex: /Server Error in '[^']{0,200}' Application\./ },
  { type: 'sql-error', regex: /You have an error in your SQL syntax|SQLSTATE\[\w+\]|\bORA-\d{5}\b|PG::\w+Error/ },
  { type: 'symfony-debug-toolbar', regex: /class="sf-toolbar/ },
  { type: 'php-debugbar', regex: /phpdebugbar/i },
  { type: 'directory-listing', regex: /<title>Index of \/[^<]{0,300}<\/title>/i },
];

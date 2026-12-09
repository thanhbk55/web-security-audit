// Remediation examples, selected by the technology detected on the site.
// These are starting points to adapt, never applied automatically.

const header = (name, value) => ({
  nginx: `add_header ${name} "${value}" always;`,
  apache: `Header always set ${name} "${value}"`,
  iis: `<!-- web.config: system.webServer/httpProtocol/customHeaders -->\n<add name="${name}" value="${value}" />`,
  caddy: `header ${name} "${value}"`,
  cloudflare: `Rules → Transform Rules → Modify Response Header\n  Set static: ${name} = ${value}`,
  netlify: `# _headers\n/*\n  ${name}: ${value}`,
  vercel: `// vercel.json\n{ "headers": [{ "source": "/(.*)", "headers": [\n  { "key": "${name}", "value": "${value}" }\n] }] }`,
  nextjs: `// next.config.js\nasync headers() {\n  return [{ source: '/(.*)', headers: [\n    { key: '${name}', value: "${value}" },\n  ] }];\n}`,
  express: `// or use the "helmet" package\napp.use((req, res, next) => {\n  res.setHeader('${name}', "${value}");\n  next();\n});`,
});

const SNIPPETS = {
  'https.hsts': {
    ...header('Strict-Transport-Security', 'max-age=31536000; includeSubDomains'),
    cloudflare: 'SSL/TLS → Edge Certificates → HTTP Strict Transport Security (HSTS) → Enable',
  },
  'headers.x-content-type-options': header('X-Content-Type-Options', 'nosniff'),
  'headers.clickjacking': header('Content-Security-Policy', "frame-ancestors 'self'"),
  'headers.referrer-policy': header('Referrer-Policy', 'strict-origin-when-cross-origin'),
  'headers.permissions-policy': header('Permissions-Policy', 'geolocation=(), camera=(), microphone=()'),
  'headers.csp': header('Content-Security-Policy-Report-Only', "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"),
  'https.redirect': {
    nginx: 'server {\n  listen 80;\n  server_name example.com;\n  return 301 https://$host$request_uri;\n}',
    apache: '<VirtualHost *:80>\n  ServerName example.com\n  Redirect permanent / https://example.com/\n</VirtualHost>',
    iis: '<!-- web.config (URL Rewrite module) -->\n<rule name="HTTPS" stopProcessing="true">\n  <match url="(.*)" />\n  <conditions><add input="{HTTPS}" pattern="off" /></conditions>\n  <action type="Redirect" url="https://{HTTP_HOST}/{R:1}" redirectType="Permanent" />\n</rule>',
    caddy: '# Caddy redirects HTTP to HTTPS automatically when a site address is configured.',
    cloudflare: 'SSL/TLS → Edge Certificates → Always Use HTTPS → On',
    express: "app.use((req, res, next) => {\n  if (req.secure) return next();\n  res.redirect(301, `https://${req.headers.host}${req.url}`);\n});",
  },
  'tls.legacy-versions': {
    nginx: 'ssl_protocols TLSv1.2 TLSv1.3;',
    apache: 'SSLProtocol -all +TLSv1.2 +TLSv1.3',
    iis: '# Disable TLS 1.0/1.1 in SCHANNEL (registry) or with IIS Crypto, then restart.',
    caddy: 'tls {\n  protocols tls1.2 tls1.3\n}',
    cloudflare: 'SSL/TLS → Edge Certificates → Minimum TLS Version → TLS 1.2',
  },
  'tls.modern-versions': {
    nginx: 'ssl_protocols TLSv1.2 TLSv1.3;   # requires nginx 1.13+ built with OpenSSL 1.1.1+',
    apache: 'SSLProtocol -all +TLSv1.2 +TLSv1.3   # requires Apache 2.4.37+ with OpenSSL 1.1.1+',
    cloudflare: 'SSL/TLS → Edge Certificates → TLS 1.3 → On',
  },
  'web.version-disclosure': {
    nginx: 'server_tokens off;',
    apache: 'ServerTokens Prod\nServerSignature Off',
    php: '; php.ini\nexpose_php = Off',
    iis: '<!-- web.config -->\n<security><requestFiltering removeServerHeader="true" /></security>\n<httpProtocol><customHeaders><remove name="X-Powered-By" /></customHeaders></httpProtocol>',
    express: "app.disable('x-powered-by');",
    nextjs: '// next.config.js\nmodule.exports = { poweredByHeader: false };',
    wordpress: "// functions.php: remove the generator meta tag\nremove_action('wp_head', 'wp_generator');",
  },
  'cookies.secure': {
    php: '; php.ini\nsession.cookie_secure = 1\nsession.cookie_httponly = 1\nsession.cookie_samesite = "Lax"',
    express: "// express-session\napp.set('trust proxy', 1);\napp.use(session({ cookie: { secure: true, httpOnly: true, sameSite: 'lax' } }));",
    nginx: '# when the application cannot be changed (nginx 1.19.3+)\nproxy_cookie_flags ~ secure httponly samesite=lax;',
    apache: '# when the application cannot be changed (mod_headers)\nHeader always edit Set-Cookie ^(.*)$ "$1; Secure; HttpOnly; SameSite=Lax"',
  },
};
SNIPPETS['cookies.httponly'] = SNIPPETS['cookies.secure'];
SNIPPETS['cookies.samesite'] = SNIPPETS['cookies.secure'];

export const STACK_LABELS = {
  nginx: 'nginx', apache: 'Apache', iis: 'IIS', caddy: 'Caddy', cloudflare: 'Cloudflare', netlify: 'Netlify',
  vercel: 'Vercel', nextjs: 'Next.js', express: 'Express', php: 'PHP', wordpress: 'WordPress', dns: 'DNS',
};

// CAA identifiers of widely used certificate authorities, matched on the issuer organisation.
const CAA_ISSUERS = [
  [/let's encrypt|ISRG/i, 'letsencrypt.org'],
  [/google trust services/i, 'pki.goog'],
  [/digicert/i, 'digicert.com'],
  [/sectigo|zerossl/i, 'sectigo.com'],
  [/globalsign/i, 'globalsign.com'],
  [/amazon/i, 'amazon.com'],
  [/SSL Corp/i, 'ssl.com'],
];

function dnsSnippet(finding, evidence) {
  const domain = evidence.email?.domain ?? evidence.dns?.apex?.name ?? 'example.com';
  const provider = evidence.email?.mx?.provider;
  switch (finding.id) {
    case 'email.spf': {
      if (finding.variant === 'missing_no_mail') return `${domain}.  IN TXT  "v=spf1 -all"`;
      if (finding.variant !== 'missing') return null;
      const include = provider?.spfInclude ? `${provider.spfInclude} ` : 'include:<your-mail-service> ';
      return `${domain}.  IN TXT  "v=spf1 ${include}~all"`;
    }
    case 'email.dmarc':
      if (finding.variant === 'missing' || finding.variant === 'monitoring_no_reports') {
        return `; step 1: monitor\n_dmarc.${domain}.  IN TXT  "v=DMARC1; p=none; rua=mailto:dmarc-reports@${domain}"\n; step 2, once legitimate mail passes: enforce\n_dmarc.${domain}.  IN TXT  "v=DMARC1; p=quarantine; rua=mailto:dmarc-reports@${domain}"`;
      }
      if (finding.variant === 'monitoring') return `_dmarc.${domain}.  IN TXT  "v=DMARC1; p=quarantine; rua=mailto:dmarc-reports@${domain}"`;
      return null;
    case 'email.mta-sts':
      if (finding.variant !== 'missing') return null;
      return `_mta-sts.${domain}.  IN TXT  "v=STSv1; id=20260101000000"\n\n# https://mta-sts.${domain}/.well-known/mta-sts.txt\nversion: STSv1\nmode: testing\n${(evidence.email?.mx?.records ?? []).slice(0, 4).map((r) => `mx: ${r.exchange}`).join('\n') || 'mx: <your-mx-host>'}\nmax_age: 86400`;
    case 'email.tls-rpt':
      return finding.variant === 'missing' ? `_smtp._tls.${domain}.  IN TXT  "v=TLSRPTv1; rua=mailto:tls-reports@${domain}"` : null;
    case 'dns.caa': {
      if (finding.variant !== 'missing') return null;
      const issuerOrg = evidence.tls?.chain?.[0]?.issuerOrg ?? '';
      const platform = (evidence.http?.page?.technologies ?? []).find((t) => t.category === 'cdn' || t.category === 'hosting' || t.category === 'site-builder' || t.category === 'ecommerce');
      if (platform) {
        // Platforms choose, and change, the certificate authority themselves.
        return `; The certificate for this site is obtained by ${platform.name}, which may use several\n; certificate authorities and switch between them. Use the CAA records that ${platform.name}\n; documents; a record that names only today's issuer can block the next renewal.\n${domain}.  IN CAA  0 issue "<CA required by ${platform.name}>"\n${domain}.  IN CAA  0 iodef "mailto:security@${domain}"`;
      }
      const known = CAA_ISSUERS.find(([pattern]) => pattern.test(issuerOrg))?.[1];
      return `${domain}.  IN CAA  0 issue "${known ?? '<your-certificate-authority>'}"\n${domain}.  IN CAA  0 iodef "mailto:security@${domain}"${known ? `\n; ${known} matches the issuer of the current certificate (${issuerOrg}). Add every other CA your services use.` : ''}`;
    }
    default:
      return null;
  }
}

const STACK_ORDER = ['nextjs', 'express', 'vercel', 'netlify', 'wordpress', 'php', 'nginx', 'apache', 'iis', 'caddy', 'cloudflare'];

/**
 * Examples for a finding, most specific technology first.
 * @returns {{stack: string, label: string, code: string}[]}
 */
export function remediationSnippets(finding, evidence, { max = 3 } = {}) {
  if (!['issue', 'risk', 'recommendation'].includes(finding.status)) return [];
  const dns = dnsSnippet(finding, evidence);
  if (dns) return [{ stack: 'dns', label: STACK_LABELS.dns, code: dns }];
  const table = SNIPPETS[finding.id];
  if (!table) return [];
  const detected = new Set((evidence.http?.page?.technologies ?? []).map((t) => t.stack).filter(Boolean));
  // A PHP application usually sits behind Apache or nginx even when the Server header is hidden.
  let stacks = STACK_ORDER.filter((s) => detected.has(s) && table[s]);
  if (stacks.length === 0) stacks = ['nginx', 'apache'].filter((s) => table[s]);
  return stacks.slice(0, max).map((stack) => ({ stack, label: STACK_LABELS[stack] ?? stack, code: table[stack] }));
}

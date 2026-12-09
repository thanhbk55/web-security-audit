// Minimal WHOIS (RFC 3912) client used only as a fallback for TLDs that do
// not offer RDAP (for example .jp). One short query, capped response size.

import net from 'node:net';

export function whoisQuery(server, query, { guard, timeoutMs = 8000, maxBytes = 64 * 1024 } = {}) {
  return new Promise((resolve) => {
    const observedAt = new Date().toISOString();
    guard
      .resolve(server)
      .then((pinned) => {
        const chunks = [];
        let size = 0;
        let settled = false;
        const socket = net.connect({ host: pinned.address, port: guard.mapPort(server, 43) });
        const done = (value) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          socket.destroy();
          resolve({ server, observedAt, ...value });
        };
        const timer = setTimeout(() => done({ error: { code: 'timeout', message: 'WHOIS query timed out' } }), timeoutMs);
        socket.on('connect', () => socket.write(`${query}\r\n`));
        socket.on('data', (chunk) => {
          size += chunk.length;
          chunks.push(chunk);
          if (size > maxBytes) done({ text: decode(Buffer.concat(chunks)) });
        });
        socket.on('end', () => done({ text: decode(Buffer.concat(chunks)) }));
        socket.on('error', (err) => done({ error: { code: err.code ?? 'network', message: err.message } }));
      })
      .catch((err) => resolve({ server, observedAt, error: { code: err.code ?? 'error', message: err.message } }));
  });
}

function decode(bytes) {
  const utf8 = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  if (!utf8.includes('�')) return utf8;
  // JPRS answers in ISO-2022-JP unless English output is requested.
  for (const charset of ['iso-2022-jp', 'shift_jis', 'euc-jp']) {
    try {
      return new TextDecoder(charset, { fatal: true }).decode(bytes);
    } catch {
      /* try the next one */
    }
  }
  return utf8;
}

const EXPIRY_PATTERNS = [
  /^[ \t]*Registry Expiry Date:[ \t]*(\S+)/im,
  /^[ \t]*Registrar Registration Expiration Date:[ \t]*(\S+)/im,
  /^[ \t]*\[Expires on\][ \t]*(\S+)/im, // JPRS general-use .jp (English)
  /^[ \t]*\[有効期限\][ \t]*(\S+)/im, // JPRS general-use .jp (Japanese)
  /^[ \t]*Expir(?:y|ation) Date:[ \t]*(\S+)/im,
  /^[ \t]*Expires(?: On)?:[ \t]*(\S+)/im,
  /^[ \t]*expire(?:s)?:[ \t]*(\S+)/im,
  /^[ \t]*paid-till:[ \t]*(\S+)/im,
  /^[ \t]*Renewal date:[ \t]*(.+)$/im,
];
// JPRS organisational-type domains (co.jp, or.jp, ...) carry the renewal date in the state line:
//   k. [State] Connected (2027/03/31)   /   k. [状態] Connected (2027/03/31)
const JP_STATE = /^[ \t]*(?:[a-z]\.[ \t]+)?\[(?:State|状態)\][ \t]*(\S{1,40})[ \t]*\((\d{4}\/\d{2}\/\d{2})\)/im;

function parseDate(value) {
  const v = String(value).trim().replace(/\.$/, '');
  let m = /^(\d{4})[/.-](\d{2})[/.-](\d{2})(?:[T ](\d{2}):(\d{2}):(\d{2}))?/.exec(v);
  if (m) {
    const iso = `${m[1]}-${m[2]}-${m[3]}T${m[4] ?? '00'}:${m[5] ?? '00'}:${m[6] ?? '00'}Z`;
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? null : d.toISOString();
  }
  m = /^(\d{2})[/.-](\w{3})[/.-](\d{4})/.exec(v); // 31-Mar-2027
  if (m) {
    const d = new Date(`${m[1]} ${m[2]} ${m[3]} 00:00:00 UTC`);
    return Number.isNaN(d.getTime()) ? null : d.toISOString();
  }
  m = /^(\d{2})\.(\d{2})\.(\d{4})/.exec(v); // 31.03.2027 (dotted dates are day-first)
  if (m) {
    const d = new Date(`${m[3]}-${m[2]}-${m[1]}T00:00:00Z`);
    return Number.isNaN(d.getTime()) ? null : d.toISOString();
  }
  // Numeric dates with slashes are ambiguous (day-first or month-first): no guess.
  if (!/[A-Za-z]{3}/.test(v)) return null;
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

/** Extract registration facts from WHOIS text. Personal data is never extracted. */
export function parseWhois(text) {
  const out = { expiresAt: null, registrar: null, statuses: [], found: true };
  if (/^[ \t]*(No match|NOT FOUND|No Data Found|No entries found|Domain not found|% No such domain)/im.test(text)) {
    out.found = false;
    return out;
  }
  const jp = JP_STATE.exec(text);
  if (jp) {
    out.expiresAt = parseDate(jp[2]);
    out.statuses.push(jp[1]);
  }
  if (!out.expiresAt) {
    for (const pattern of EXPIRY_PATTERNS) {
      const m = pattern.exec(text);
      if (m) {
        out.expiresAt = parseDate(m[1]);
        if (out.expiresAt) break;
      }
    }
  }
  const registrar = /^[ \t]*Registrar:[ \t]*(.+)$/im.exec(text) ?? /^[ \t]*Sponsoring Registrar:[ \t]*(.+)$/im.exec(text);
  if (registrar) out.registrar = registrar[1].trim().slice(0, 120);
  for (const m of text.matchAll(/^[ \t]*(?:Domain )?Status:[ \t]*([A-Za-z-]+)/gim)) out.statuses.push(m[1]);
  const jpStatus = /^[ \t]*(?:[a-z]\.[ \t]+)?\[(?:Status|状態)\][ \t]*([A-Za-z][A-Za-z ]{0,38})[ \t]*$/im.exec(text);
  if (jpStatus) out.statuses.push(jpStatus[1].trim());
  const lock = /^[ \t]*\[(?:Lock Status|ロック状態)\][ \t]*(\S+)/im.exec(text);
  if (lock) out.statuses.push(lock[1]);
  out.statuses = [...new Set(out.statuses)].slice(0, 20);
  return out;
}

/** Ask IANA which WHOIS server is authoritative for a TLD. */
export async function whoisServerFor(tld, options) {
  const res = await whoisQuery('whois.iana.org', tld, options);
  if (res.error) return { error: res.error };
  const m = /^[ \t]*whois:[ \t]*(\S+)/im.exec(res.text ?? '');
  return m ? { server: m[1].toLowerCase() } : { server: null };
}

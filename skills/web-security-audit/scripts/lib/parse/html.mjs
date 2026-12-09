// Tolerant, dependency-free HTML scanner. It does not build a DOM and never
// executes anything; it only extracts the handful of tags and attributes the
// checks need from the markup as served.
//
// The page is hostile input, so the scanner is a single forward pass: every
// character is looked at a bounded number of times, whatever the markup
// contains (unclosed comments, scripts or quotes simply end the scan, as they
// would swallow the rest of the document in a browser).

const ATTR = /([^\s"'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
const CLOSE = { script: /<\/script\s*>/gi, style: /<\/style\s*>/gi };
// Attribute text beyond this length (e.g. inline data: images) is not needed by any check.
const MAX_ATTR_SOURCE = 16_384;

const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", '#39': "'" };

export function decodeEntities(text) {
  return String(text).replace(/&(#x[0-9a-f]+|#\d+|[a-z]+\d*);/gi, (whole, body) => {
    const key = body.toLowerCase();
    if (key in ENTITIES) return ENTITIES[key];
    if (key.startsWith('#x')) return safeCodePoint(parseInt(key.slice(2), 16), whole);
    if (key.startsWith('#')) return safeCodePoint(parseInt(key.slice(1), 10), whole);
    return whole;
  });
}

function safeCodePoint(code, fallback) {
  try {
    return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : fallback;
  } catch {
    return fallback;
  }
}

export function parseAttributes(source) {
  const attrs = {};
  ATTR.lastIndex = 0;
  let m;
  while ((m = ATTR.exec(source ?? ''))) {
    const name = m[1].toLowerCase();
    if (!(name in attrs)) attrs[name] = decodeEntities(m[2] ?? m[3] ?? m[4] ?? '').trim();
  }
  return attrs;
}

const isLetter = (c) => (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
const isNameChar = (c) => isLetter(c) || (c >= 48 && c <= 57) || c === 45;

/**
 * Yield start tags in document order: { name, attrs (raw source), at, content? }.
 * `at` is the offset just after the tag; `content` is the raw text of <script> and <style> elements.
 */
export function* startTags(html) {
  const n = html.length;
  let i = 0;
  while (i < n) {
    const lt = html.indexOf('<', i);
    if (lt < 0) return;
    if (html.startsWith('<!--', lt)) {
      const end = html.indexOf('-->', lt + 4);
      if (end < 0) return;
      i = end + 3;
      continue;
    }
    if (!isLetter(html.charCodeAt(lt + 1))) {
      i = lt + 1; // end tag, doctype, or a literal "<"
      continue;
    }
    let nameEnd = lt + 1;
    while (nameEnd < n && isNameChar(html.charCodeAt(nameEnd))) nameEnd++;
    // Find the closing ">" of the tag, skipping quoted attribute values.
    let end = nameEnd;
    let quote = 0;
    for (; end < n; end++) {
      const c = html.charCodeAt(end);
      if (quote) {
        if (c === quote) quote = 0;
      } else if (c === 34 || c === 39) quote = c;
      else if (c === 62) break;
    }
    if (end >= n) return;
    const name = html.slice(lt + 1, nameEnd).toLowerCase();
    const attrs = end - nameEnd > MAX_ATTR_SOURCE ? '' : html.slice(nameEnd, end);
    i = end + 1;
    const closer = CLOSE[name];
    if (!closer) {
      yield { name, attrs, at: i };
      continue;
    }
    closer.lastIndex = i;
    const close = closer.exec(html);
    yield { name, attrs, at: i, content: html.slice(i, close ? close.index : n) };
    if (!close) return;
    i = close.index + close[0].length;
  }
}

/**
 * @param {string} html
 * @returns {{scripts: object[], inlineScripts: string[], links: object[], embeds: object[],
 *   forms: object[], metas: object[], baseHref: string|null, hasPasswordField: boolean, title: string|null}}
 */
export function scanHtml(html, { maxInlineChars = 400_000 } = {}) {
  const doc = {
    scripts: [],
    inlineScripts: [],
    links: [],
    embeds: [],
    forms: [],
    metas: [],
    baseHref: null,
    hasPasswordField: false,
    title: null,
  };
  let inlineBudget = maxInlineChars;

  for (const tag of startTags(html)) {
    switch (tag.name) {
      case 'title': {
        if (doc.title === null) {
          const stop = html.indexOf('<', tag.at);
          const text = html.slice(tag.at, Math.min(stop < 0 ? html.length : stop, tag.at + 300));
          doc.title = decodeEntities(text).replace(/\s+/g, ' ').trim();
        }
        break;
      }
      case 'script': {
        const attrs = parseAttributes(tag.attrs);
        if (attrs.src) {
          doc.scripts.push({ src: attrs.src, integrity: attrs.integrity || null, crossorigin: 'crossorigin' in attrs, type: attrs.type || null });
        } else if (tag.content && inlineBudget > 0) {
          const text = tag.content.slice(0, inlineBudget);
          inlineBudget -= text.length;
          doc.inlineScripts.push(text);
        }
        break;
      }
      case 'link': {
        const attrs = parseAttributes(tag.attrs);
        if (attrs.href) doc.links.push({ rel: (attrs.rel ?? '').toLowerCase(), href: attrs.href, integrity: attrs.integrity || null, as: attrs.as || null });
        break;
      }
      case 'img':
      case 'iframe':
      case 'audio':
      case 'video':
      case 'source':
      case 'embed':
      case 'track': {
        const attrs = parseAttributes(tag.attrs);
        if (attrs.src) doc.embeds.push({ tag: tag.name, src: attrs.src });
        break;
      }
      case 'object': {
        const attrs = parseAttributes(tag.attrs);
        if (attrs.data) doc.embeds.push({ tag: tag.name, src: attrs.data });
        break;
      }
      case 'form': {
        const attrs = parseAttributes(tag.attrs);
        doc.forms.push({ action: attrs.action ?? '', method: (attrs.method ?? 'get').toLowerCase() });
        break;
      }
      case 'input': {
        const attrs = parseAttributes(tag.attrs);
        if ((attrs.type ?? '').toLowerCase() === 'password') doc.hasPasswordField = true;
        break;
      }
      case 'meta': {
        const attrs = parseAttributes(tag.attrs);
        doc.metas.push({ name: (attrs.name ?? '').toLowerCase(), httpEquiv: (attrs['http-equiv'] ?? '').toLowerCase(), content: attrs.content ?? '' });
        break;
      }
      case 'base': {
        const attrs = parseAttributes(tag.attrs);
        if (attrs.href && !doc.baseHref) doc.baseHref = attrs.href;
        break;
      }
      default:
        break;
    }
  }
  return doc;
}

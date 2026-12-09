// Turn whatever the user typed (domain, host:port, URL) into a normalised target.

import net from 'node:net';
import { domainToUnicode } from 'node:url';
import { toAsciiHost } from './net/guard.mjs';

export class TargetError extends Error {
  constructor(message) {
    super(message);
    this.name = 'TargetError';
  }
}

/**
 * @param {string} input e.g. "example.com", "https://www.example.com/shop", "日本語.jp"
 * @param {{httpsPort?: number, httpPort?: number}} [ports] explicit ports (testing / non-standard setups)
 */
export function parseTarget(input, ports = {}) {
  const raw = String(input ?? '').trim();
  if (!raw) throw new TargetError('Empty target');
  if (raw.length > 2000) throw new TargetError('Target is too long');
  const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw);
  let url;
  try {
    url = new URL(hasScheme ? raw : `https://${raw}`);
  } catch {
    throw new TargetError(`Not a valid domain or URL: ${raw.slice(0, 100)}`);
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new TargetError(`Only http and https targets are supported (got ${url.protocol})`);
  }
  if (url.username || url.password) {
    throw new TargetError('URLs containing credentials are not accepted');
  }
  const host = toAsciiHost(url.hostname);
  if (!host) throw new TargetError(`Not a valid host name: ${url.hostname.slice(0, 100)}`);
  const isIp = net.isIP(host) !== 0;
  if (!isIp && !host.includes('.')) throw new TargetError(`"${host}" is not a fully qualified domain name`);

  const explicitPort = url.port ? Number(url.port) : null;
  let httpsPort = ports.httpsPort ?? 443;
  let httpPort = ports.httpPort ?? 80;
  if (explicitPort) {
    if (url.protocol === 'https:') httpsPort = explicitPort;
    else httpPort = explicitPort;
  }
  const path = `${url.pathname || '/'}${url.search}`;
  const hostForUrl = net.isIPv6(host) ? `[${host}]` : host;
  const origin = (scheme, port, standard) => `${scheme}://${hostForUrl}${port === standard ? '' : `:${port}`}`;
  return {
    input: raw.slice(0, 300),
    host,
    displayHost: isIp ? host : domainToUnicode(host) || host,
    isIp,
    path,
    httpsPort,
    httpPort,
    url: `${origin('https', httpsPort, 443)}${path}`,
    httpUrl: `${origin('http', httpPort, 80)}${path}`,
    customPorts: httpsPort !== 443 || httpPort !== 80,
  };
}

/**
 * Per-run in-memory cookie jar used by the AI engine's HTTP tooling and the
 * strict two-run verification requests. Supports parsing Set-Cookie headers
 * (including multiple cookies per response), domain/path/scheme matching,
 * expiry/max-age handling, explicit Cookie header overrides, and redacted
 * metadata listings so raw values never leave the jar.
 */

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

/** Return every Set-Cookie header value from a normalized headers object. */
export function getSetCookieValues(headers) {
  if (!headers || typeof headers !== 'object') return [];
  const out = [];
  for (const [key, value] of Object.entries(headers)) {
    if (String(key).toLowerCase() !== 'set-cookie') continue;
    if (Array.isArray(value)) {
      for (const item of value) {
        if (item !== undefined && item !== null) out.push(String(item));
      }
    } else if (value !== undefined && value !== null) {
      out.push(String(value));
    }
  }
  return out;
}

function parseUrl(url) {
  try {
    return url instanceof URL ? new URL(url.href) : new URL(String(url));
  } catch {
    return null;
  }
}

function defaultPathFor(url) {
  const pathname = url.pathname || '/';
  if (!pathname.startsWith('/')) return '/';
  const lastSlash = pathname.lastIndexOf('/');
  if (lastSlash <= 0) return '/';
  return pathname.slice(0, lastSlash);
}

/** True when `requestHost` domain-matches `cookieDomain` (RFC 6265 rules). */
function domainMatches(requestHost, cookieDomain) {
  const host = String(requestHost || '').toLowerCase();
  const domain = String(cookieDomain || '').toLowerCase();
  if (host === '' || domain === '') return false;
  if (host === domain) return true;
  // IP addresses only match exactly.
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || host.includes(':')) {
    return false;
  }
  return host.endsWith(`.${domain}`);
}

function pathMatches(requestPath, cookiePath) {
  const path = requestPath || '/';
  const prefix = cookiePath || '/';
  if (path === prefix) return true;
  if (!path.startsWith(prefix)) return false;
  if (prefix.endsWith('/')) return true;
  return path.charAt(prefix.length) === '/';
}

/**
 * Parse one Set-Cookie header line against the request URL that produced it.
 * Returns a normalized cookie record or null when malformed.
 */
export function parseSetCookie(headerLine, requestUrl, nowMs = Date.now()) {
  if (typeof headerLine !== 'string') return null;
  const url = parseUrl(requestUrl);
  if (!url) return null;
  const parts = headerLine.split(';');
  const pair = (parts.shift() ?? '').trim();
  const eq = pair.indexOf('=');
  if (eq <= 0) return null;
  const name = pair.slice(0, eq).trim();
  const value = pair.slice(eq + 1).trim();
  if (name === '') return null;

  const requestHost = url.hostname.toLowerCase();
  let domain = requestHost;
  let hostOnly = false;
  let path = defaultPathFor(url);
  let secure = false;
  let expiresAt = null;
  let maxAge = null;

  for (const rawAttr of parts) {
    const attr = rawAttr.trim();
    if (attr === '') continue;
    const attrEq = attr.indexOf('=');
    const attrName = (attrEq === -1 ? attr : attr.slice(0, attrEq)).trim().toLowerCase();
    const attrValue = attrEq === -1 ? '' : attr.slice(attrEq + 1).trim();
    if (attrName === 'domain' && attrValue !== '') {
      const candidate = attrValue.replace(/^\.+/, '').toLowerCase();
      if (candidate !== '' && domainMatches(requestHost, candidate)) {
        domain = candidate;
        hostOnly = false;
      }
    } else if (attrName === 'path' && attrValue.startsWith('/')) {
      path = attrValue;
    } else if (attrName === 'secure') {
      secure = true;
    } else if (attrName === 'max-age') {
      const seconds = Number(attrValue);
      if (Number.isFinite(seconds)) {
        maxAge = Math.floor(seconds);
        expiresAt =
          seconds <= 0 ? 0 : nowMs + Math.floor(seconds) * 1000;
      }
    } else if (attrName === 'expires' && maxAge === null) {
      const parsed = Date.parse(attrValue);
      if (Number.isFinite(parsed)) {
        expiresAt = parsed;
      }
    }
  }

  return { name, value, domain, hostOnly, path, secure, expiresAt };
}

function isValidCookie(cookie) {
  return (
    isPlainObject(cookie) &&
    typeof cookie.name === 'string' &&
    cookie.name !== '' &&
    typeof cookie.value === 'string' &&
    typeof cookie.domain === 'string' &&
    typeof cookie.path === 'string'
  );
}

function cookieKey(cookie) {
  return `${cookie.name}\u0000${cookie.domain}\u0000${cookie.path}`;
}

export function createCookieJar({ now = () => Date.now() } = {}) {
  const nowMs =
    typeof now === 'function'
      ? () => {
          const value = now();
          if (typeof value === 'number') return value;
          if (value instanceof Date) return value.getTime();
          if (typeof value === 'string') {
            const parsed = Date.parse(value);
            return Number.isNaN(parsed) ? Date.now() : parsed;
          }
          return Date.now();
        }
      : () => Date.now();
  const cookies = new Map();

  function isExpired(cookie) {
    return cookie.expiresAt !== null && cookie.expiresAt <= nowMs();
  }

  function pruneExpired() {
    for (const [key, cookie] of cookies) {
      if (isExpired(cookie)) cookies.delete(key);
    }
  }

  /**
   * Store a parsed cookie. An expired cookie (Max-Age<=0 or past Expires)
   * removes any matching stored cookie instead of being kept.
   */
  function storeCookie(cookie) {
    if (!isValidCookie(cookie)) return;
    const record = {
      name: cookie.name,
      value: String(cookie.value),
      domain: cookie.domain.toLowerCase(),
      hostOnly: cookie.hostOnly !== false,
      path: cookie.path || '/',
      secure: cookie.secure === true,
      expiresAt:
        typeof cookie.expiresAt === 'number' && Number.isFinite(cookie.expiresAt)
          ? cookie.expiresAt
          : null
    };
    const key = cookieKey(record);
    if (isExpired(record)) {
      cookies.delete(key);
      return;
    }
    cookies.set(key, record);
  }

  /**
   * Parse Set-Cookie header(s) from a response to a request URL and store
   * them. Accepts a headers object, an array of Set-Cookie lines, or a string.
   */
  function storeFromResponse(requestUrl, headersOrLines) {
    const lines = Array.isArray(headersOrLines)
      ? headersOrLines.map(String)
      : typeof headersOrLines === 'string'
        ? [headersOrLines]
        : getSetCookieValues(headersOrLines);
    const current = nowMs();
    for (const line of lines) {
      const parsed = parseSetCookie(line, requestUrl, current);
      if (parsed) storeCookie(parsed);
    }
    pruneExpired();
  }

  /**
   * Manually set cookies from a Cookie-header-style string
   * ("name=value; name2=value2"), scoped to an optional url (default '/'
   * for all paths on the cookie domain).
   */
  function setCookies(cookieString, { url } = {}) {
    if (typeof cookieString !== 'string' || cookieString.trim() === '') {
      return { added: 0 };
    }
    const parsedUrl = url ? parseUrl(url) : null;
    const domain = parsedUrl ? parsedUrl.hostname.toLowerCase() : '*';
    const path = '/';
    const secure = parsedUrl ? parsedUrl.protocol === 'https:' : false;
    let added = 0;
    for (const rawPair of cookieString.split(';')) {
      const pair = rawPair.trim();
      if (pair === '') continue;
      const eq = pair.indexOf('=');
      if (eq <= 0) continue;
      const name = pair.slice(0, eq).trim();
      const value = pair.slice(eq + 1).trim();
      if (name === '') continue;
      storeCookie({
        name,
        value,
        domain,
        hostOnly: parsedUrl ? false : true,
        path,
        secure,
        expiresAt: null
      });
      added += 1;
    }
    return { added };
  }

  /** Return non-expired cookies that match the URL, most specific first. */
  function getCookiesFor(url) {
    const parsed = parseUrl(url);
    if (!parsed) return [];
    pruneExpired();
    const host = parsed.hostname.toLowerCase();
    const path = parsed.pathname || '/';
    const isSecure = parsed.protocol === 'https:';
    const matches = [];
    for (const cookie of cookies.values()) {
      if (isExpired(cookie)) continue;
      if (cookie.domain === '*') {
        if (cookie.path !== '/' && !pathMatches(path, cookie.path)) continue;
        if (cookie.secure && !isSecure) continue;
        matches.push(cookie);
        continue;
      }
      if (!domainMatches(host, cookie.domain)) continue;
      if (!pathMatches(path, cookie.path)) continue;
      if (cookie.secure && !isSecure) continue;
      matches.push(cookie);
    }
    matches.sort((a, b) => b.path.length - a.path.length);
    return matches;
  }

  /** Build the Cookie header value for a URL, merging explicit overrides. */
  function cookieHeaderFor(url, explicitHeader) {
    const stored = getCookiesFor(url);
    const merged = new Map();
    for (const cookie of stored) {
      if (!merged.has(cookie.name)) merged.set(cookie.name, cookie.value);
    }
    if (typeof explicitHeader === 'string' && explicitHeader.trim() !== '') {
      for (const rawPair of explicitHeader.split(';')) {
        const pair = rawPair.trim();
        if (pair === '') continue;
        const eq = pair.indexOf('=');
        if (eq <= 0) {
          merged.set(pair, '');
          continue;
        }
        const name = pair.slice(0, eq).trim();
        const value = pair.slice(eq + 1).trim();
        // Explicit values win for the names they set.
        merged.set(name, value);
      }
    }
    if (merged.size === 0) return '';
    return [...merged.entries()].map(([name, value]) => `${name}=${value}`).join('; ');
  }

  /**
   * Apply the jar to request headers for a URL: sets/merges the Cookie header
   * and returns normalized headers. Never mutates the caller's object.
   */
  function applyToHeaders(url, headers) {
    const out = {};
    if (isPlainObject(headers)) {
      for (const [name, value] of Object.entries(headers)) {
        if (value === undefined || value === null) continue;
        out[String(name).toLowerCase()] = value;
      }
    }
    const explicit = out.cookie;
    const explicitText = Array.isArray(explicit)
      ? explicit.map(String).join('; ')
      : explicit !== undefined
        ? String(explicit)
        : '';
    const merged = cookieHeaderFor(url, explicitText);
    if (merged !== '') {
      out.cookie = merged;
    } else {
      delete out.cookie;
    }
    return out;
  }

  /** Redacted metadata list: names/domains/paths only, values never exposed. */
  function list({ includeExpired = false } = {}) {
    if (!includeExpired) pruneExpired();
    return [...cookies.values()].map((cookie) => ({
      name: cookie.name,
      value: '[REDACTED]',
      domain: cookie.domain,
      path: cookie.path,
      secure: cookie.secure,
      expiresAt:
        cookie.expiresAt === null ? null : new Date(cookie.expiresAt).toISOString()
    }));
  }

  function clear() {
    cookies.clear();
  }

  function size() {
    pruneExpired();
    return cookies.size;
  }

  return {
    parseSetCookie: (line, url) => parseSetCookie(line, url, nowMs()),
    storeCookie,
    storeFromResponse,
    setCookies,
    getCookiesFor,
    cookieHeaderFor,
    applyToHeaders,
    list,
    clear,
    size
  };
}

export default createCookieJar;

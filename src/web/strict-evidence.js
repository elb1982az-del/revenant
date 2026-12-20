import { isPlainObject } from './ai-merge.js';

function headerPairs(headers) {
  if (!headers) return [];
  if (Array.isArray(headers)) {
    return headers
      .map((item) => String(item))
      .map((line) => {
        const index = line.indexOf(':');
        if (index === -1) return null;
        return [line.slice(0, index).trim().toLowerCase(), line.slice(index + 1).trim()];
      })
      .filter(Boolean);
  }
  if (typeof headers.entries === 'function') {
    return [...headers.entries()].map(([key, value]) => [
      String(key).toLowerCase(),
      Array.isArray(value) ? value.map(String).join(', ') : String(value)
    ]);
  }
  if (isPlainObject(headers)) {
    const pairs = [];
    for (const [key, value] of Object.entries(headers)) {
      if (Array.isArray(value)) {
        for (const item of value) pairs.push([String(key).toLowerCase(), String(item)]);
      } else if (value !== undefined && value !== null) {
        pairs.push([String(key).toLowerCase(), String(value)]);
      }
    }
    return pairs;
  }
  return [];
}

export function normalizeHeadersObject(headers) {
  const out = {};
  for (const [key, value] of headerPairs(headers)) {
    if (out[key] === undefined) out[key] = value;
    else out[key] = `${out[key]}, ${value}`;
  }
  return out;
}

/** Header values kept as a list so multiple Set-Cookie headers survive. */
function headerValuesList(headers, name) {
  const wanted = String(name).toLowerCase();
  if (isPlainObject(headers)) {
    const value = headers[wanted] ?? headers[name];
    if (Array.isArray(value)) return value.map(String);
    if (value !== undefined && value !== null) return [String(value)];
    return [];
  }
  return headerPairs(headers)
    .filter(([key]) => key === wanted)
    .map(([, value]) => value);
}

export function headerValues(headers, name) {
  return headerValuesList(headers, name).join(', ');
}

function redactCookieHeader(line) {
  return String(line).replace(/^([^:]+:\s*)([^;,\s]+)/, (match, prefix, cookiePair) => {
    const eq = cookiePair.indexOf('=');
    if (eq === -1) return match;
    const cookieName = cookiePair.slice(0, eq);
    return `${prefix}${cookieName}=[REDACTED]`;
  });
}

export function redactHeaders(headers) {
  const pairs = headerPairs(headers);
  const out = {};
  for (const [name, value] of pairs) {
    let safe = String(value);
    if (name === 'set-cookie' || name === 'cookie') {
      safe = redactCookieHeader(`${name}: ${safe}`).replace(/^set-cookie:\s*/i, '').replace(/^cookie:\s*/i, '');
    } else if (name === 'authorization' || name === 'proxy-authorization') {
      safe = safe.replace(/^(bearer|basic)\s+.*$/i, '$1 [REDACTED]');
    }
    if (out[name] === undefined) out[name] = safe;
    else out[name] = `${out[name]}\n${safe}`;
  }
  return out;
}

export function redactText(value) {
  let text = String(value ?? '');
  // URL-encoded / form / .env style secrets: KEY=value -> KEY=[REDACTED]
  text = text.replace(
    /\b([A-Za-z0-9_.-]*(?:password|passwd|pwd|secret|api[_-]?key|token|session|cookie)[A-Za-z0-9_.-]*)=([^\s&;,"'<>]+)/gi,
    '$1=[REDACTED]'
  );
  // JSON secrets
  text = text.replace(
    /("(?:password|passwd|pwd|secret|api[_-]?key|apikey|token|access_token|refresh_token|session|cookie)"\s*:\s*)"[^"]*"/gi,
    '$1"[REDACTED]"'
  );
  // Git HEAD reference
  text = text.replace(/\b(ref:\s*)(?:refs\/\S+|[0-9a-f]{40})\b/gi, '$1[REDACTED]');
  // Authorization bearer values
  text = text.replace(/\b(Bearer)\s+[A-Za-z0-9._~+/=-]+/gi, '$1 [REDACTED]');
  return text;
}

export function redactResponse(response) {
  return {
    status: Number.isInteger(response?.status) ? response.status : 0,
    headers: redactHeaders(response?.headers || {}),
    body: redactText(typeof response?.body === 'string' ? response.body : '')
  };
}

export function redactRequest(request) {
  const out = {
    method: String(request?.method || 'GET').toUpperCase(),
    url: String(request?.url || ''),
    headers: redactHeaders(request?.headers || {})
  };
  if (request?.body !== undefined && request?.body !== null) {
    out.body = redactText(String(request.body));
  }
  return out;
}

export function isValidRawExchange(exchange) {
  if (!isPlainObject(exchange)) return false;
  const request = exchange.request;
  const response = exchange.response;
  if (!isPlainObject(request)) return false;
  if (typeof request.method !== 'string' || request.method.trim() === '') return false;
  if (typeof request.url !== 'string' || !/^(?:https?|tool):\/\//i.test(request.url)) return false;
  if (!isPlainObject(response)) return false;
  if (!Number.isInteger(response.status) || response.status <= 0) return false;
  const headers = response.headers;
  const hasHeaders =
    isPlainObject(headers) || Array.isArray(headers);
  const hasBody = typeof response.body === 'string';
  if (!hasHeaders && !hasBody) return false;
  if (hasHeaders && headerPairs(headers).length === 0 && hasBody && response.body === '') {
    return false;
  }
  return true;
}

function responseHeaderMatches(proof, response) {
  const headers = response.headers || {};
  const values = headerValuesList(headers, proof.name);
  if (proof.type === 'header-present') {
    return values.length > 0;
  }
  if (proof.type === 'header-missing') {
    return values.length === 0 || values.every((value) => String(value).trim() === '');
  }
  if (proof.type === 'header-value-includes') {
    const needle = String(proof.valueIncludes ?? proof.value ?? '');
    const found = values.some((value) =>
      proof.caseInsensitive === false
        ? String(value).includes(needle)
        : String(value).toLowerCase().includes(needle.toLowerCase())
    );
    return found;
  }
  return null;
}

/**
 * Evaluate a serializable proof descriptor against the REAL raw response.
 * Returns { matched, snippet, type } where snippet is taken from the raw data.
 */
export function proofInResponse(proof, response) {
  const descriptor = isPlainObject(proof) ? proof : null;
  if (!descriptor || !isPlainObject(response)) {
    return { matched: false, snippet: '', type: descriptor?.type || 'unknown' };
  }
  if (Number.isInteger(descriptor.status) && response.status !== descriptor.status) {
    return { matched: false, snippet: `HTTP ${response.status}`, type: descriptor.type || 'status' };
  }
  const type = descriptor.type;
  const body = typeof response.body === 'string' ? response.body : '';

  if (type === 'status') {
    return {
      matched: response.status === descriptor.status,
      snippet: `HTTP ${response.status}`,
      type
    };
  }
  if (type === 'body-includes') {
    const needle = String(descriptor.snippet ?? descriptor.text ?? '');
    const matched = needle !== '' && body.includes(needle);
    return { matched, snippet: matched ? needle : '', type };
  }
  if (type === 'body-key-present') {
    const key = String(descriptor.key ?? '');
    const matched = key !== '' && body.includes(key);
    return { matched, snippet: matched ? key : '', type };
  }
  if (type === 'body-regex') {
    let source = String(descriptor.source ?? descriptor.pattern ?? '');
    let flags = String(descriptor.flags ?? '');
    // Support inline leading flag groups such as "(?is)" for readability.
    const inline = source.match(/^\(\?([a-z]+)\)/i);
    if (inline) {
      flags += inline[1].toLowerCase();
      source = source.slice(inline[0].length);
    }
    if (source === '') return { matched: false, snippet: '', type };
    let re;
    try {
      re = new RegExp(source, flags);
    } catch {
      return { matched: false, snippet: '', type };
    }
    const match = re.exec(body);
    return {
      matched: Boolean(match),
      snippet: match ? match[0].slice(0, 240) : '',
      type
    };
  }
  if (type === 'header-present' || type === 'header-missing' || type === 'header-value-includes') {
    const matched = responseHeaderMatches(descriptor, response) === true;
    let snippet = '';
    if (matched) {
      if (type === 'header-missing') snippet = `${descriptor.name}: absent`;
      else {
        snippet = `${descriptor.name}: ${headerValuesList(response.headers || {}, descriptor.name).join(', ').slice(0, 240)}`;
      }
    }
    return { matched, snippet, type };
  }
  if (type === 'cookie-flags-missing') {
    const cookies = headerValuesList(response.headers || {}, 'set-cookie');
    if (cookies.length === 0) return { matched: false, snippet: '', type };
    const flags = Array.isArray(descriptor.flags) ? descriptor.flags.map(String) : [];
    const missingOnAny = new Set();
    let matched = false;
    for (const cookie of cookies) {
      for (const flag of flags) {
        const re = new RegExp(`;\\s*${flag}(?:\\s*=|\\s*;|\\s*$)`, 'i');
        if (!re.test(cookie)) {
          matched = true;
          missingOnAny.add(flag);
        }
      }
    }
    return {
      matched,
      snippet: matched ? `Set-Cookie missing: ${[...missingOnAny].join(', ')}` : '',
      type
    };
  }
  return { matched: false, snippet: '', type: type || 'unknown' };
}

export function computeStrictVerification({ first, second, proof, checkedAt }) {
  const timestamp = checkedAt || new Date().toISOString();
  const firstValid = isValidRawExchange(first);
  const secondValid = isValidRawExchange(second);
  let reproduced = false;
  let reason = '';
  if (!firstValid) reason = 'First raw request/response evidence is missing or invalid.';
  else if (!secondValid) reason = 'Second raw request/response evidence is missing or invalid.';
  else if (
    first.request.method !== second.request.method ||
    first.request.url !== second.request.url
  ) {
    reason = 'Second request did not use the same method and URL as the first request.';
  } else {
    const firstProof = proofInResponse(proof, first.response);
    const secondProof = proofInResponse(proof, second.response);
    if (!firstProof.matched) reason = 'Proof was not present in the first raw response.';
    else if (!secondProof.matched) reason = 'Proof was not reproduced in the second raw response.';
    else reproduced = true;
  }

  const verification = {
    attempts: 2,
    reproduced,
    verified: reproduced,
    evidence: [
      `Request 1: ${first?.request?.method || ''} ${first?.request?.url || ''} -> HTTP ${first?.response?.status || 0}`,
      `Request 2: ${second?.request?.method || ''} ${second?.request?.url || ''} -> HTTP ${second?.response?.status || 0}`
    ],
    checkedAt: timestamp,
    raw: {
      first: {
        request: redactRequest(first?.request || {}),
        response: redactResponse(first?.response || {})
      },
      second: {
        request: redactRequest(second?.request || {}),
        response: redactResponse(second?.response || {})
      }
    },
    proof: isPlainObject(proof) ? { ...proof } : null
  };
  if (!reproduced && reason) verification.reason = reason;
  if (reproduced && isPlainObject(proof)) {
    const match = proofInResponse(proof, first.response);
    verification.proof = { ...proof, matched_snippet: redactText(match.snippet) };
  }
  return verification;
}

/**
 * A finding is strictly verified only when its verification record carries
 * real first + second raw request/response exchanges and a proof descriptor
 * that matches BOTH raw responses. A bare `verified: true` label is rejected.
 */
export function findingStrictlyVerified(finding) {
  if (!isPlainObject(finding)) return false;
  if (finding.verified === false) return false;
  const verification = isPlainObject(finding.verification) ? finding.verification : null;
  if (!verification) return false;
  if (verification.attempts !== 2 || verification.reproduced !== true) return false;
  const raw = isPlainObject(verification.raw) ? verification.raw : null;
  if (!raw) return false;
  const first = {
    request: raw.first?.request ?? (raw.request && raw.response ? {
      request: raw.request,
      response: raw.response
    } : null)?.request,
    response: raw.first?.response ?? raw.response
  };
  const second = {
    request: raw.second?.request ?? raw.second_request,
    response: raw.second?.response ?? raw.second_response
  };
  if (!isValidRawExchange(first) || !isValidRawExchange(second)) return false;
  const proof = verification.proof;
  if (!isPlainObject(proof)) return false;
  const firstMatch = proofInResponse(proof, first.response);
  const secondMatch = proofInResponse(proof, second.response);
  return firstMatch.matched === true && secondMatch.matched === true;
}

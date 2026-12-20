import http from 'node:http';
import https from 'node:https';

export const RECON_USER_AGENT = 'Revenant-Recon/0.3';

const DEFAULT_TIMEOUT_MS = 5000;
const DEFAULT_MAX_BYTES = 1024 * 1024;
const MAX_REDIRECT_LIMIT = 2;
const MAX_REQUEST_BODY_BYTES = 4096;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

function normalizeNoTimeout(value) {
  if (value === undefined || value === null || value === '') {
    return 0;
  }
  const parsed =
    typeof value === 'number'
      ? value
      : typeof value === 'string'
        ? Number(value)
        : Number.NaN;
  if (!Number.isFinite(parsed) || parsed <= 0) {
    return 0;
  }
  return parsed;
}

function normalizeSizeLimit(value) {
  if (value === undefined || value === null || value === '') {
    return Infinity;
  }
  if (value === Infinity) {
    return Infinity;
  }
  const parsed =
    typeof value === 'number'
      ? value
      : typeof value === 'string'
        ? Number(value)
        : Number.NaN;
  if (!Number.isFinite(parsed) || parsed <= 0) {
    return Infinity;
  }
  return Math.floor(parsed);
}

function normalizeRedirectLimit(value) {
  if (value === undefined || value === null || value === '') {
    return Infinity;
  }
  if (value === Infinity) {
    return Infinity;
  }
  const parsed =
    typeof value === 'number'
      ? value
      : typeof value === 'string'
        ? Number(value)
        : Number.NaN;
  if (!Number.isFinite(parsed) || parsed < 0) {
    return Infinity;
  }
  return Math.floor(parsed);
}
const ALLOWED_POST_PATHS = new Set(['/graphql', '/login']);

function validateUrl(value) {
  let parsed;
  try {
    parsed = value instanceof URL ? new URL(value.href) : new URL(String(value));
  } catch {
    throw new Error('Invalid URL.');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Only http:// and https:// URLs are allowed.');
  }
  if (parsed.username !== '' || parsed.password !== '') {
    throw new Error('Credentials embedded in URLs are not allowed.');
  }
  if (parsed.hostname === '') {
    throw new Error('The URL must include a hostname.');
  }
  return parsed;
}

function normalizeHeaders(headers) {
  const result = {};
  if (!headers || typeof headers !== 'object') {
    return result;
  }

  for (const [rawName, rawValue] of Object.entries(headers)) {
    if (rawValue === undefined || rawValue === null) {
      continue;
    }
    const name = String(rawName).toLowerCase();
    result[name] = Array.isArray(rawValue) ? [...rawValue] : rawValue;
  }
  return result;
}

function buildRequestHeaders(headers) {
  const result = normalizeHeaders(headers);
  // Force the recon user agent for the deterministic HTTP helpers.
  result['user-agent'] = RECON_USER_AGENT;
  return result;
}

function normalizeResponseHeaders(headers) {
  const result = {};
  if (!headers || typeof headers !== 'object') {
    return result;
  }
  for (const [rawName, value] of Object.entries(headers)) {
    if (value === undefined) {
      continue;
    }
    result[String(rawName).toLowerCase()] = Array.isArray(value) ? [...value] : value;
  }
  return result;
}

function performRequest(
  urlObject,
  { method, headers, body, timeoutMs, maxBytes, insecureTls, truncate = false }
) {
  return new Promise((resolve, reject) => {
    const isHttps = urlObject.protocol === 'https:';
    const transport = isHttps ? https : http;
    // A fresh per-request agent guarantees TLS verification defaults and lets
    // us destroy every socket as soon as the request settles.
    const agent = isHttps
      ? new https.Agent({
          keepAlive: false,
          rejectUnauthorized: !insecureTls
        })
      : new http.Agent({ keepAlive: false });

    let settled = false;
    let req = null;
    let responseRef = null;

    const timer =
      Number.isFinite(timeoutMs) && timeoutMs > 0
        ? setTimeout(() => {
            const error = new Error(`Request timed out after ${timeoutMs}ms.`);
            error.code = 'ETIMEDOUT';
            settleReject(error);
          }, timeoutMs)
        : null;

    function cleanup() {
      if (timer !== null) {
        clearTimeout(timer);
      }
      if (responseRef) {
        try {
          responseRef.destroy();
        } catch {
          // Ignore cleanup errors.
        }
        responseRef = null;
      }
      if (req) {
        try {
          req.destroy();
        } catch {
          // Ignore cleanup errors.
        }
      }
      try {
        agent.destroy();
      } catch {
        // Ignore cleanup errors.
      }
    }

    function settleResolve(value) {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      resolve(value);
    }

    function settleReject(reason) {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      reject(reason instanceof Error ? reason : new Error(String(reason)));
    }

    const requestOptions = {
      method,
      headers,
      agent
    };
    if (isHttps) {
      requestOptions.rejectUnauthorized = !insecureTls;
    }

    try {
      req = transport.request(urlObject, requestOptions);
    } catch (error) {
      settleReject(error);
      return;
    }

    req.on('error', settleReject);

    req.on('upgrade', (response, socket) => {
      // Status 101 / Upgrade: destroy the socket immediately; never send frames.
      try {
        socket.destroy();
      } catch {
        // Ignore socket errors.
      }
      const status =
        typeof response?.statusCode === 'number' ? response.statusCode : 101;
      settleResolve({
        status,
        headers: normalizeResponseHeaders(response?.headers),
        body: ''
      });
    });

    req.on('response', (response) => {
      responseRef = response;
      const status =
        typeof response.statusCode === 'number' ? response.statusCode : 0;
      const responseHeaders = normalizeResponseHeaders(response.headers);

      if (status === 101) {
        try {
          response.socket?.destroy();
        } catch {
          // Ignore socket errors.
        }
        try {
          response.destroy();
        } catch {
          // Ignore response errors.
        }
        settleResolve({ status, headers: responseHeaders, body: '' });
        return;
      }

      const chunks = [];
      let totalBytes = 0;
      let truncated = false;
      const hasMaxBytes = Number.isFinite(maxBytes) && maxBytes > 0;

      response.on('data', (chunk) => {
        if (settled || truncated) {
          return;
        }
        const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        if (hasMaxBytes && totalBytes + buffer.length > maxBytes) {
          if (truncate) {
            const remaining = maxBytes - totalBytes;
            if (remaining > 0) {
              chunks.push(buffer.subarray(0, remaining));
            }
            totalBytes = maxBytes;
            truncated = true;
            return;
          }
          const error = new Error(
            `Response exceeded maximum size of ${maxBytes} bytes.`
          );
          error.code = 'EMAXBYTES';
          settleReject(error);
          return;
        }
        totalBytes += buffer.length;
        chunks.push(buffer);
      });

      response.on('end', () => {
        const body = method === 'HEAD' ? '' : Buffer.concat(chunks).toString('utf8');
        settleResolve({ status, headers: responseHeaders, body });
      });

      response.on('error', settleReject);
      response.on('aborted', () => {
        settleReject(new Error('Response aborted before completion.'));
      });
    });

    if (body !== undefined) {
      req.end(body);
    } else {
      req.end();
    }
  });
}

/**
 * Safe HTTP(S) client used by the exploit probes. Allows only
 * GET/HEAD/POST; bodies are permitted only for bounded POST requests to
 * /graphql or /login, with no credentials in URLs and the same
 * TLS/redirect/cleanup rules as safeGet.
 */
export async function safeRequest(url, options = {}) {
  const {
    headers,
    body,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    maxBytes = DEFAULT_MAX_BYTES,
    insecureTls = false,
    maxRedirects = MAX_REDIRECT_LIMIT,
    method: rawMethod = 'GET'
  } = options ?? {};

  const method = typeof rawMethod === 'string' ? rawMethod.toUpperCase() : '';
  if (method !== 'GET' && method !== 'HEAD' && method !== 'POST') {
    throw new Error('Only GET, HEAD, and POST requests are allowed.');
  }

  const hasBody =
    Object.prototype.hasOwnProperty.call(options ?? {}, 'body') &&
    options.body !== undefined &&
    options.body !== null;

  if (method !== 'POST' && hasBody) {
    throw new Error('Request body is only allowed for POST requests.');
  }

  let bodyBuffer;
  if (method === 'POST' && hasBody) {
    if (typeof body === 'string') {
      bodyBuffer = Buffer.from(body, 'utf8');
    } else if (Buffer.isBuffer(body)) {
      bodyBuffer = body;
    } else if (body instanceof Uint8Array) {
      bodyBuffer = Buffer.from(body);
    } else {
      throw new Error('Request body must be a string or Buffer.');
    }
    if (bodyBuffer.length > MAX_REQUEST_BODY_BYTES) {
      throw new Error(
        `Request body exceeds maximum size of ${MAX_REQUEST_BODY_BYTES} bytes.`
      );
    }
  }

  const effectiveTimeout =
    Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : DEFAULT_TIMEOUT_MS;
  const effectiveMaxBytes =
    Number.isFinite(maxBytes) && maxBytes > 0 ? Math.floor(maxBytes) : DEFAULT_MAX_BYTES;
  const requestedRedirects =
    Number.isInteger(maxRedirects) && maxRedirects >= 0
      ? maxRedirects
      : MAX_REDIRECT_LIMIT;
  let redirectsRemaining = Math.min(requestedRedirects, MAX_REDIRECT_LIMIT);

  let currentUrl = validateUrl(url);
  const requestHeaders = buildRequestHeaders(headers);
  if (method === 'POST' && bodyBuffer !== undefined) {
    if (!Object.prototype.hasOwnProperty.call(requestHeaders, 'content-length')) {
      requestHeaders['content-length'] = String(bodyBuffer.length);
    }
  }

  while (true) {
    if (method === 'POST' && !ALLOWED_POST_PATHS.has(currentUrl.pathname)) {
      throw new Error('POST requests are only allowed to /graphql or /login.');
    }

    const response = await performRequest(currentUrl, {
      method,
      headers: requestHeaders,
      body: bodyBuffer,
      timeoutMs: effectiveTimeout,
      maxBytes: effectiveMaxBytes,
      insecureTls: insecureTls === true
    });

    const location = response.headers.location;
    if (REDIRECT_STATUSES.has(response.status) && location) {
      if (redirectsRemaining <= 0) {
        // Return the redirect response verbatim when no redirects may be
        // followed (default rawRequest behaviour); callers inspecting 3xx
        // Location headers rely on this.
        return {
          status: response.status,
          headers: response.headers,
          body: response.body,
          url: currentUrl.href
        };
      }

      let nextUrl;
      try {
        nextUrl = new URL(String(location), currentUrl);
      } catch {
        throw new Error('Redirect location is not a valid URL.');
      }

      nextUrl = validateUrl(nextUrl);
      if (nextUrl.origin !== currentUrl.origin) {
        throw new Error('Cross-origin redirects are not allowed.');
      }

      if (method === 'POST') {
        // Keep POST redirect responses (for example the login 302 with its
        // session cookie) visible to probes instead of replaying the body.
        return {
          status: response.status,
          headers: response.headers,
          body: response.body,
          url: currentUrl.href
        };
      }

      nextUrl.hash = '';
      redirectsRemaining -= 1;
      currentUrl = nextUrl;
      continue;
    }

    return {
      status: response.status,
      headers: response.headers,
      body: response.body,
      url: currentUrl.href
    };
  }
}

/**
 * HTTP(S) helper used by the adaptive scan engine. Unlike safeRequest it
 * allows bounded POST bodies to arbitrary discovered form actions and returns
 * redirect responses verbatim (so Location headers can be inspected). It does
 * not impose any hostname/loopback restrictions.
 */
export async function scanRequest(url, options = {}) {
  const {
    headers,
    body,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    maxBytes = DEFAULT_MAX_BYTES,
    insecureTls = false,
    method: rawMethod = 'GET'
  } = options ?? {};

  const method = typeof rawMethod === 'string' ? rawMethod.toUpperCase() : '';
  if (method !== 'GET' && method !== 'HEAD' && method !== 'POST') {
    throw new Error('Only GET, HEAD, and POST requests are allowed.');
  }

  const hasBody =
    Object.prototype.hasOwnProperty.call(options ?? {}, 'body') &&
    options.body !== undefined &&
    options.body !== null;

  if (method !== 'POST' && hasBody) {
    throw new Error('Request body is only allowed for POST requests.');
  }

  let bodyBuffer;
  if (method === 'POST' && hasBody) {
    if (typeof body === 'string') {
      bodyBuffer = Buffer.from(body, 'utf8');
    } else if (Buffer.isBuffer(body)) {
      bodyBuffer = body;
    } else if (body instanceof Uint8Array) {
      bodyBuffer = Buffer.from(body);
    } else {
      throw new Error('Request body must be a string or Buffer.');
    }
    if (bodyBuffer.length > MAX_REQUEST_BODY_BYTES) {
      throw new Error(
        `Request body exceeds maximum size of ${MAX_REQUEST_BODY_BYTES} bytes.`
      );
    }
  }

  const effectiveTimeout =
    Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : DEFAULT_TIMEOUT_MS;
  const effectiveMaxBytes =
    Number.isFinite(maxBytes) && maxBytes > 0 ? Math.floor(maxBytes) : DEFAULT_MAX_BYTES;
  const currentUrl = validateUrl(url);
  const requestHeaders = buildRequestHeaders(headers);
  if (method === 'POST' && bodyBuffer !== undefined) {
    if (!Object.prototype.hasOwnProperty.call(requestHeaders, 'content-length')) {
      requestHeaders['content-length'] = String(bodyBuffer.length);
    }
  }

  const response = await performRequest(currentUrl, {
    method,
    headers: requestHeaders,
    body: bodyBuffer,
    timeoutMs: effectiveTimeout,
    maxBytes: effectiveMaxBytes,
    insecureTls: insecureTls === true
  });

  return {
    status: response.status,
    headers: response.headers,
    body: response.body,
    url: currentUrl.href
  };
}

/**
 * General-purpose HTTP(S) helper for the autonomous AI engine. Allows any
 * HTTP method and any http/https host (no loopback/host restrictions or
 * allowlists). Timeout, request body size, response size, and redirect count
 * are unlimited by default; callers may supply finite caps when desired.
 */
export async function rawRequest(url, options = {}) {
  const {
    headers,
    body,
    timeoutMs,
    maxBytes,
    maxBodyBytes,
    insecureTls = false,
    maxRedirects,
    method: rawMethod = 'GET'
  } = options ?? {};

  let method;
  if (rawMethod === undefined || rawMethod === null || rawMethod === '') {
    method = 'GET';
  } else if (typeof rawMethod === 'string') {
    method = rawMethod.trim().toUpperCase();
    if (!/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(method)) {
      throw new Error('Invalid HTTP method.');
    }
  } else {
    throw new Error('HTTP method must be a string.');
  }

  const hasBody =
    Object.prototype.hasOwnProperty.call(options ?? {}, 'body') &&
    options.body !== undefined &&
    options.body !== null;

  let bodyBuffer;
  if (hasBody) {
    if (typeof body === 'string') {
      bodyBuffer = Buffer.from(body, 'utf8');
    } else if (Buffer.isBuffer(body)) {
      bodyBuffer = body;
    } else if (body instanceof Uint8Array) {
      bodyBuffer = Buffer.from(body);
    } else {
      throw new Error('Request body must be a string or Buffer.');
    }
    const bodyLimit = normalizeSizeLimit(maxBodyBytes);
    if (bodyLimit !== Infinity && bodyBuffer.length > bodyLimit) {
      throw new Error(
        `Request body exceeds maximum size of ${bodyLimit} bytes.`
      );
    }
  }

  const effectiveTimeout = normalizeNoTimeout(timeoutMs);
  const effectiveMaxBytes = normalizeSizeLimit(maxBytes);
  const requestedRedirects = normalizeRedirectLimit(maxRedirects);
  let redirectsRemaining = requestedRedirects;

  let currentUrl = validateUrl(url);
  let requestHeaders = normalizeHeaders(headers);
  if (bodyBuffer !== undefined) {
    if (!Object.prototype.hasOwnProperty.call(requestHeaders, 'content-length')) {
      requestHeaders['content-length'] = String(bodyBuffer.length);
    }
  }

  while (true) {
    const response = await performRequest(currentUrl, {
      method,
      headers: requestHeaders,
      body: bodyBuffer,
      timeoutMs: effectiveTimeout,
      maxBytes: effectiveMaxBytes,
      insecureTls: insecureTls === true,
      truncate: true
    });

    const location = response.headers.location;
    if (REDIRECT_STATUSES.has(response.status) && location) {
      if (redirectsRemaining <= 0) {
        // Return the redirect response verbatim when no redirects may be
        // followed (default rawRequest behaviour); callers inspecting 3xx
        // Location headers rely on this.
        return {
          status: response.status,
          headers: response.headers,
          body: response.body,
          url: currentUrl.href
        };
      }

      let nextUrl;
      try {
        nextUrl = new URL(String(location), currentUrl);
      } catch {
        throw new Error('Redirect location is not a valid URL.');
      }
      nextUrl = validateUrl(nextUrl);
      nextUrl.hash = '';

      const switchToGet =
        response.status === 303 ||
        ((response.status === 301 || response.status === 302) &&
          method !== 'GET' &&
          method !== 'HEAD');
      if (switchToGet) {
        method = 'GET';
        bodyBuffer = undefined;
        if (requestHeaders['content-length'] !== undefined) {
          delete requestHeaders['content-length'];
        }
      }

      if (redirectsRemaining !== Infinity) {
        redirectsRemaining -= 1;
      }
      currentUrl = nextUrl;
      continue;
    }

    return {
      status: response.status,
      headers: response.headers,
      body: response.body,
      url: currentUrl.href
    };
  }
}

/**
 * Minimal safe HTTP(S) client. GET/HEAD only, no bodies, no credentials,
 * default TLS verification, same-origin redirects only.
 */
export async function safeGet(url, options = {}) {
  const {
    method: rawMethod = 'GET'
  } = options ?? {};

  const method = typeof rawMethod === 'string' ? rawMethod.toUpperCase() : '';
  if (method !== 'GET' && method !== 'HEAD') {
    throw new Error('Only GET and HEAD requests are allowed.');
  }
  if (
    Object.prototype.hasOwnProperty.call(options ?? {}, 'body') &&
    options.body !== undefined
  ) {
    throw new Error('Request body is not allowed.');
  }

  return safeRequest(url, { ...(options ?? {}), method });
}

export default safeGet;

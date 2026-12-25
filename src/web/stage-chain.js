/**
 * Hardcoded ten-stage kill chain for Revenant v4.1.
 *
 * The chain is enforced by engine code (not prompt guidance): every Intent
 * carries a `stage`, workers may only claim Intents from the active stage, and
 * the active stage advances deterministically only when its exit condition is
 * met. A dead end never skips a stage and never stops the run: the engine
 * deterministically creates "another door" Intents for the SAME stage from the
 * per-stage playbooks below.
 */

export const STAGE_ORDER = Object.freeze([
  'recon',
  'auth',
  'exploit',
  'authz',
  'proof',
  'persistence',
  'privesc',
  'lateral',
  'exfil',
  'c2'
]);

export const FINAL_STAGE = 'c2';

/** Human-friendly labels for the ten stages (used in prompts and telemetry). */
export const STAGE_LABELS = Object.freeze({
  recon: 'Recon',
  auth: 'Auth',
  exploit: 'Exploitation',
  authz: 'Authz escalation',
  proof: 'Proof of goal',
  persistence: 'Persistence',
  privesc: 'Privilege escalation',
  lateral: 'Lateral movement',
  exfil: 'Exfiltration',
  c2: 'Command & control'
});

const STAGE_OBJECTIVES = Object.freeze({
  recon: 'map endpoints, APIs, login entry points, and attack surface',
  auth: 'obtain or bypass authentication and a usable session',
  exploit: 'prove real impact by exploiting verified weaknesses',
  authz: 'escalate authorization to reach higher privilege',
  proof: 'assemble and verify the evidence that proves the engagement goal',
  persistence: 'maintain access on the compromised host/application',
  privesc: 'escalate privilege on the compromised host/OS',
  lateral: 'discover internal routes and pivot to other hosts',
  exfil: 'extract bounded verified data over the established access',
  c2: 'establish and control command & control (ligolo-ng tunnel, listener, session)'
});

export function isValidStage(value) {
  return typeof value === 'string' && STAGE_ORDER.includes(value);
}

export function normalizeStage(value) {
  return isValidStage(value) ? value : null;
}

export function stageIndex(stage) {
  return isValidStage(stage) ? STAGE_ORDER.indexOf(stage) : -1;
}

/**
 * Stage that follows `stage` in the linear chain, or null for the final stage.
 * Never skips a stage.
 */
export function nextStage(stage) {
  const index = stageIndex(stage);
  if (index < 0 || index >= STAGE_ORDER.length - 1) {
    return null;
  }
  return STAGE_ORDER[index + 1];
}

export function isFinalStage(stage) {
  return stage === FINAL_STAGE;
}

/**
 * Validate a value intended for the `stage` field of an Intent. Returns null
 * for absent values (legacy/untagged intents are treated as the active stage
 * by the engine) and throws for invalid non-empty stage names.
 */
export function validateIntentStage(value) {
  if (value === undefined || value === null || value === '') {
    return null;
  }
  if (!isValidStage(value)) {
    throw new Error(
      `Invalid stage "${String(value)}". Expected one of: ${STAGE_ORDER.join(', ')}.`
    );
  }
  return value;
}

/**
 * Per-stage door playbooks. Each door is an Intent template: `key` (dedupe
 * identity), `name` (short title), `rationale` (why this door exists),
 * `direction` (what to do), `hint` (suggested tool/action hint), `variations`
 * (payload/parameter/role/vector rotation for exhausted doors), and optional
 * `endpointDriven` (expand per discovered endpoint target).
 */
export const STAGE_DOORS = Object.freeze({
  recon: Object.freeze([
    Object.freeze({
      key: 'recon-robots-sitemap',
      name: 'Redundant surface: robots, sitemap, and well-known paths',
      rationale:
        'Redundant surface discovery: robots/sitemap/well-known files often leak hidden routes.',
      direction:
        'Probe /robots.txt, /sitemap.xml, /.well-known/security.txt, /humans.txt, and OpenAPI/Swagger paths for hidden routes and documentation, then request every discovered path.',
      hint: 'http_request GET; follow discovered routes',
      variations: Object.freeze([
        '/robots.txt and /sitemap.xml',
        '/openapi.json and /swagger.json',
        '/api-docs and /v3/api-docs',
        '/.well-known/ and /server-status'
      ])
    }),
    Object.freeze({
      key: 'recon-js-routes',
      name: 'Redundant surface: JS bundle route mining',
      rationale:
        'Redundant surface discovery: frontend bundles frequently embed API routes not linked in HTML.',
      direction:
        'Fetch discovered JS bundles and mine hidden routes/API endpoints (fetch/axios/template literals), then request each mined path and verify any concrete finding.',
      hint: 'http_request GET on JS bundles; verify_finding for confirmed issues',
      variations: Object.freeze([
        'static bundle strings',
        'fetch() and template-literal routes',
        'source map and lazy chunk routes'
      ])
    }),
    Object.freeze({
      key: 'recon-graphql-api',
      name: 'Redundant surface: GraphQL and API endpoint checks',
      rationale:
        'Redundant surface discovery: GraphQL/API endpoints expose schema and hidden fields.',
      direction:
        'Probe GraphQL/API endpoints (/graphql, /api/graphql, /api/v1, /api/v2) with introspection and field enumeration; inspect API responses for hidden fields.',
      hint: 'http_request POST introspection; GET API surface',
      variations: Object.freeze([
        'GraphQL introspection',
        'GraphQL field/user enumeration',
        '/api/v1 and /api/v2 surface',
        'OPTIONS and API root discovery'
      ])
    }),
    Object.freeze({
      key: 'recon-link-crawl',
      name: 'Redundant surface: link and form crawl',
      rationale:
        'Redundant surface discovery: crawling HTML links, forms, and redirects surfaces unlinked pages.',
      direction:
        'Crawl same-origin links, forms, and redirect targets from the target root and discovered pages; record new endpoints and probe them with http_request.',
      hint: 'http_request GET; inspect href/action/src attributes',
      endpointDriven: true,
      variations: Object.freeze([
        'anchor href links',
        'form actions and hidden fields',
        'redirect and Location targets'
      ])
    })
  ]),

  auth: Object.freeze([
    Object.freeze({
      key: 'auth-login-bypass',
      name: 'Login bypass',
      rationale:
        'Auth stage: login endpoints may be bypassable without valid credentials.',
      direction:
        'Attempt authentication bypass on login forms (SQLi/NoSQLi/JSON type confusion in username/password, missing-credential and empty-password submissions, auth-header tampering). Inspect Set-Cookie/JWT responses.',
      hint: 'http_request POST login; session list',
      variations: Object.freeze([
        'SQLi/NoSQLi login payloads',
        'JSON type confusion and empty credentials',
        'missing credentials and header spoofing'
      ])
    }),
    Object.freeze({
      key: 'auth-default-creds',
      name: 'Default and weak credentials',
      rationale:
        'Auth stage: default/weak credentials are a common way in.',
      direction:
        'Test default and weak credentials on login forms (admin:admin, admin:password, administrator:administrator, test:test, guest:guest) and inspect Set-Cookie/JWT responses for a usable session.',
      hint: 'http_request POST login; session set/list',
      variations: Object.freeze([
        'admin:admin and admin:password',
        'administrator:administrator and root:root',
        'test:test and guest:guest'
      ])
    }),
    Object.freeze({
      key: 'auth-jwt-weak',
      name: 'JWT none/weak secret',
      rationale:
        'Auth stage: JWT implementation weaknesses allow token forgery.',
      direction:
        'Test JWT weaknesses: alg:none and signature stripping, RS256->HS256 confusion, weak HMAC secret abuse, unsigned/expired tokens, and claim tampering (role/admin/sub).',
      hint: 'http_request with crafted Authorization header; session set',
      variations: Object.freeze([
        'alg:none and signature stripping',
        'weak-secret HMAC forging',
        'claim tampering and expiry bypass'
      ])
    }),
    Object.freeze({
      key: 'auth-session-fixation',
      name: 'Session fixation',
      rationale:
        'Auth stage: predictable or fixation-prone session identifiers allow hijacking.',
      direction:
        'Test session fixation and session handling: preset session IDs, predictable session IDs, cookies missing HttpOnly/Secure/SameSite, and stale-session acceptance after logout.',
      hint: 'http_request with Cookie header; session list/set',
      variations: Object.freeze([
        'preset session ID before login',
        'predictable/sequential session IDs',
        'cookie flag and logout invalidation checks'
      ])
    }),
    Object.freeze({
      key: 'auth-csrf-login',
      name: 'CSRF login',
      rationale:
        'Auth stage: login CSRF can attach a victim session to an attacker account.',
      direction:
        'Test for login CSRF: submit login forms without the CSRF token and with cross-origin style requests, and check whether the server accepts missing/invalid tokens.',
      hint: 'http_request GET form token then POST without/with token',
      variations: Object.freeze([
        'missing CSRF token',
        'invalid/static CSRF token',
        'cross-origin Origin/Referer headers'
      ])
    }),
    Object.freeze({
      key: 'auth-password-reset',
      name: 'Password reset flow',
      rationale:
        'Auth stage: flawed password reset flows allow account takeover.',
      direction:
        'Inspect and test password reset/forgot-password flows: token predictability, host header poisoning, token reuse, response leaks, and reset without verification.',
      hint: 'http_request POST reset request; inspect response and links',
      variations: Object.freeze([
        'token predictability and reuse',
        'Host/X-Forwarded-Host header poisoning',
        'account enumeration and reset without verification'
      ])
    })
  ]),

  exploit: Object.freeze([
    Object.freeze({
      key: 'exploit-sqli',
      name: 'SQL injection',
      rationale:
        'Exploit stage: injection flaws give direct impact and credential access.',
      direction:
        'Probe discovered endpoints and parameters for SQL injection (single-quote error, boolean/time-based, UNION, stacked queries) and confirm with verify_finding.',
      hint: 'http_request; verify_finding; installed kali adapters via kali_tool',
      endpointDriven: true,
      variations: Object.freeze([
        "' error-based",
        'boolean/time-based',
        'UNION and stacked queries'
      ])
    }),
    Object.freeze({
      key: 'exploit-xss',
      name: 'Cross-site scripting',
      rationale:
        'Exploit stage: reflected/stored XSS proves client-side execution impact.',
      direction:
        'Probe discovered endpoints and parameters for reflected/stored XSS with HTML-context, attribute-context, and JS-context payloads, and confirm with verify_finding.',
      hint: 'http_request; verify_finding',
      endpointDriven: true,
      variations: Object.freeze([
        '<script> HTML context',
        'attribute and quote breakout',
        'javascript: and SVG contexts'
      ])
    }),
    Object.freeze({
      key: 'exploit-ssti',
      name: 'Server-side template injection',
      rationale:
        'Exploit stage: SSTI can lead to server-side code execution.',
      direction:
        'Probe discovered endpoints and parameters for SSTI ({{7*7}}, ${7*7}, <%= 7*7 %>, #{7*7}) and confirm arithmetic evaluation with verify_finding.',
      hint: 'http_request; verify_finding',
      endpointDriven: true,
      variations: Object.freeze([
        '{{7*7}} Jinja/Twig',
        '${7*7} Freemarker/JSP EL',
        '<%= 7*7 %> ERB and #{7*7}'
      ])
    }),
    Object.freeze({
      key: 'exploit-cmd-injection',
      name: 'Command injection',
      rationale:
        'Exploit stage: OS command injection is direct remote code execution.',
      direction:
        'Probe discovered endpoints and parameters for OS command injection (;id, &&id, |id, $(id), backticks) with output or time-delay proof and confirm with verify_finding.',
      hint: 'http_request; verify_finding',
      endpointDriven: true,
      variations: Object.freeze([
        ';id and &&id',
        '|id and ||id',
        '$(id) and backtick substitution'
      ])
    }),
    Object.freeze({
      key: 'exploit-path-traversal',
      name: 'Path traversal and file read',
      rationale:
        'Exploit stage: traversal/LFI exposes files and credentials.',
      direction:
        'Probe discovered endpoints and parameters for path traversal/LFI (../../etc/passwd, encoded and double-encoded variants, Windows paths) and confirm with verify_finding.',
      hint: 'http_request; verify_finding',
      endpointDriven: true,
      variations: Object.freeze([
        '../../../etc/passwd',
        '..%2f and double-encoded variants',
        '/etc/passwd and win.ini variants'
      ])
    }),
    Object.freeze({
      key: 'exploit-file-upload',
      name: 'File upload',
      rationale:
        'Exploit stage: unrestricted upload leads to stored execution or defacement.',
      direction:
        'Probe file upload endpoints for unrestricted extension, content-type bypass, double extension, path traversal in filename, and stored execution; confirm with verify_finding.',
      hint: 'http_request multipart POST; verify_finding',
      variations: Object.freeze([
        'extension and content-type bypass',
        'double extension and filename traversal',
        'stored upload retrieval and execution'
      ])
    }),
    Object.freeze({
      key: 'exploit-rce',
      name: 'Remote code execution',
      rationale:
        'Exploit stage: RCE proves maximal impact on the target.',
      direction:
        'Look for direct remote code execution paths (deserialization, template eval, eval-style endpoints, exposed admin consoles) and confirm command/template evaluation with verify_finding.',
      hint: 'http_request; verify_finding',
      endpointDriven: true,
      variations: Object.freeze([
        'eval/template execution endpoints',
        'unsafe deserialization',
        'exposed debug/console endpoints'
      ])
    }),
    Object.freeze({
      key: 'exploit-ssrf',
      name: 'Server-side request forgery',
      rationale:
        'Exploit stage: SSRF reaches internal services and metadata endpoints.',
      direction:
        'Probe URL/fetch parameters for SSRF (127.0.0.1, localhost, metadata IPs, file://, gopher://) and confirm a controlled out-of-band or internal response with verify_finding.',
      hint: 'http_request; verify_finding',
      endpointDriven: true,
      variations: Object.freeze([
        '127.0.0.1 and localhost',
        '169.254.169.254 metadata',
        'file:// and gopher:// schemes'
      ])
    }),
    Object.freeze({
      key: 'exploit-xxe',
      name: 'XML external entity',
      rationale:
        'Exploit stage: XXE leaks files and can pivot to internal services.',
      direction:
        'Probe XML-consuming endpoints for XXE (external entity file read, parameter entities, blind/OOB) and confirm with verify_finding.',
      hint: 'http_request XML POST; verify_finding',
      endpointDriven: true,
      variations: Object.freeze([
        'external entity file read',
        'parameter entity OOB',
        'XInclude and SVG/SOAP vectors'
      ])
    })
  ]),

  authz: Object.freeze([
    Object.freeze({
      key: 'authz-idor',
      name: 'IDOR and horizontal authorization',
      rationale:
        'Authz stage: broken object-level authorization exposes other users\' data.',
      direction:
        'Test IDOR and horizontal authorization: swap object IDs, roles, and owner fields across discovered endpoints and compare responses for unauthorized data.',
      hint: 'http_request with session cookie; verify_finding',
      endpointDriven: true,
      variations: Object.freeze([
        'sequential object IDs',
        'role/owner field tampering',
        'header-based user/role spoofing'
      ])
    }),
    Object.freeze({
      key: 'authz-admin-endpoint',
      name: 'Admin endpoint access',
      rationale:
        'Authz stage: admin endpoints reachable by low-privilege users are vertical escalation.',
      direction:
        'Probe admin/management endpoints (/admin, /admin/, /admin/users, /administrator, /manage, /internal, /api/admin) for unauthenticated or low-privilege access.',
      hint: 'http_request with current session; verify_finding',
      variations: Object.freeze([
        '/admin and /administrator',
        '/admin/users and /manage',
        '/internal and /api/admin'
      ])
    }),
    Object.freeze({
      key: 'authz-role-escalation',
      name: 'Role escalation',
      rationale:
        'Authz stage: role/permission manipulation turns a user into an administrator.',
      direction:
        'Test role escalation: mass-assignment of role/isAdmin/permissions fields, self-promotion endpoints, and JWT/session role claims across profile and admin APIs.',
      hint: 'http_request PUT/PATCH/POST; session set; verify_finding',
      variations: Object.freeze([
        'mass-assignment role/isAdmin fields',
        'self-promotion and invite endpoints',
        'role claim tampering in tokens'
      ])
    }),
    Object.freeze({
      key: 'authz-forced-browsing',
      name: 'Forced browsing',
      rationale:
        'Authz stage: hidden or unlinked privileged routes may lack server-side checks.',
      direction:
        'Forced-browse privileged routes and alternate paths (/admin, /backup, /debug, /config, /internal, /api/*) using the current session and compare against anonymous access.',
      hint: 'http_request; auth diff comparison',
      endpointDriven: true,
      variations: Object.freeze([
        '/admin and /backup paths',
        '/debug and /config paths',
        '/internal and dotted variants'
      ])
    }),
    Object.freeze({
      key: 'authz-method-override',
      name: 'HTTP method override',
      rationale:
        'Authz stage: method override headers can bypass method-based authorization.',
      direction:
        'Test HTTP method override and alternate verbs (X-HTTP-Method-Override, _method, HEAD/OPTIONS/TRACE) on protected endpoints to bypass authorization checks.',
      hint: 'http_request with override headers/body',
      endpointDriven: true,
      variations: Object.freeze([
        'X-HTTP-Method-Override header',
        '_method query/body parameter',
        'HEAD/OPTIONS/TRACE verb switching'
      ])
    })
  ]),

  proof: Object.freeze([
    Object.freeze({
      key: 'proof-assemble-evidence',
      name: 'Goal-proof assembly',
      rationale:
        'Proof stage: assemble verified Facts into the engagement goal proof.',
      direction:
        'Review all verified Facts and assemble the goal proof. Re-verify any missing evidence with verify_finding, then call prove_goal with the existing verified Fact IDs.',
      hint: 'prove_goal with existing verified Fact IDs; verify_finding if evidence is missing',
      variations: Object.freeze([
        'single-Fact goal proof',
        'multi-Fact combined proof',
        're-verify missing evidence before prove_goal'
      ])
    })
  ]),

  persistence: Object.freeze([
    Object.freeze({
      key: 'persistence-webshell',
      name: 'Webshell and backdoor check',
      rationale:
        'Persistence stage: confirm and place durable web-level access.',
      direction:
        'Use verified access to check for or place a webshell/backdoor-capable upload or endpoint and confirm it survives a fresh request; verify the evidence.',
      hint: 'http_request upload/exec via verified access; verify_finding',
      variations: Object.freeze([
        'uploaded script execution check',
        'existing backdoor/debug endpoint check',
        'fresh-session access confirmation'
      ])
    }),
    Object.freeze({
      key: 'persistence-cron-service',
      name: 'Cron, startup, and service persistence',
      rationale:
        'Persistence stage: scheduled/startup mechanisms keep access after restarts.',
      direction:
        'Check for writable cron, systemd/init, authorized startup, or service configuration through verified command execution and verify the evidence of writable control.',
      hint: 'command execution via verified sink; http_request; verify_finding',
      variations: Object.freeze([
        'cron and systemd timers',
        'startup scripts and rc files',
        'writable service configs'
      ])
    }),
    Object.freeze({
      key: 'persistence-account',
      name: 'Account creation',
      rationale:
        'Persistence stage: a new privileged account maintains access.',
      direction:
        'Look for account creation or registration flows that can create a privileged or persistent user through verified access and verify the evidence.',
      hint: 'http_request account API; verify_finding',
      variations: Object.freeze([
        'privileged registration field',
        'invite/admin user creation',
        'existing default account reuse'
      ])
    }),
    Object.freeze({
      key: 'persistence-ssh-keys',
      name: 'SSH keys',
      rationale:
        'Persistence stage: planted SSH keys provide durable host access.',
      direction:
        'Check for writable authorized_keys/SSH configuration or exposed private keys through verified access and verify the evidence.',
      hint: 'command execution via verified sink; http_request; verify_finding',
      variations: Object.freeze([
        'authorized_keys writability',
        'exposed private key files',
        'SSH agent/config exposure'
      ])
    }),
    Object.freeze({
      key: 'persistence-token-session',
      name: 'Token and session persistence',
      rationale:
        'Persistence stage: long-lived tokens/sessions outlast the initial access.',
      direction:
        'Look for long-lived API tokens, refresh tokens, API keys, or session cookies that remain valid across logout/time and verify their persistence with fresh requests.',
      hint: 'http_request; session list/set; verify_finding',
      variations: Object.freeze([
        'API key/token issuance endpoints',
        'refresh token and remember-me cookies',
        'session survival after logout/relogin'
      ])
    })
  ]),

  privesc: Object.freeze([
    Object.freeze({
      key: 'privesc-suid-sudo',
      name: 'SUID/sudo checks',
      rationale:
        'Privesc stage: misconfigured SUID/sudoers entries escalate to root.',
      direction:
        'Through verified command execution or file read, enumerate SUID binaries and sudo rules for privilege escalation paths and verify the evidence.',
      hint: 'command execution via verified sink; verify_finding',
      variations: Object.freeze([
        'SUID binary enumeration',
        'sudo -l and NOPASSWD rules',
        'capabilities and getcap'
      ])
    }),
    Object.freeze({
      key: 'privesc-kernel-service',
      name: 'Kernel/service misconfiguration',
      rationale:
        'Privesc stage: unpatched kernels and weak service permissions allow root.',
      direction:
        'Check kernel version/patches, writable service binaries/units, docker socket access, and PATH hijack opportunities through verified access and verify the evidence.',
      hint: 'command execution via verified sink; verify_finding',
      variations: Object.freeze([
        'kernel version and patch level',
        'writable service binaries/units',
        'docker socket and cron PATH hijack'
      ])
    }),
    Object.freeze({
      key: 'privesc-credential-reuse',
      name: 'Credential reuse',
      rationale:
        'Privesc stage: discovered secrets frequently unlock privileged accounts.',
      direction:
        'Search discovered configuration/files/process arguments for reusable credentials and try them against privileged services and admin accounts; verify with fresh requests.',
      hint: 'http_request auth; verify_finding',
      variations: Object.freeze([
        'config/env file secrets',
        'database/app admin credential reuse',
        'SSH keys and agent credentials'
      ])
    }),
    Object.freeze({
      key: 'privesc-token-stealing',
      name: 'Token stealing',
      rationale:
        'Privesc stage: privileged tokens can be stolen from predictable storage.',
      direction:
        'Look for privileged session tokens, admin JWTs, or process environment secrets that can be read or predicted through verified access and verify their use.',
      hint: 'http_request; session set; verify_finding',
      variations: Object.freeze([
        'admin session/JWT storage',
        'process env and logs with tokens',
        'predictable/unsigned admin tokens'
      ])
    })
  ]),

  lateral: Object.freeze([
    Object.freeze({
      key: 'lateral-internal-discovery',
      name: 'Internal port/route discovery',
      rationale:
        'Lateral stage: internal services and routes expand the reachable target set.',
      direction:
        'Discover internal ports, hosts, and routes from the compromised context (localhost services, internal DNS names, network ranges) with bounded probes and verify the evidence.',
      hint: 'http_request internal targets; command execution; verify_finding',
      variations: Object.freeze([
        'localhost high ports',
        'internal DNS/hostnames',
        'private network ranges and routes'
      ])
    }),
    Object.freeze({
      key: 'lateral-ligolo-pivot',
      name: 'Pivot via ligolo-ng tunnel (ligolo tool)',
      rationale:
        'Lateral stage: a ligolo-ng tunnel turns one foothold into network access.',
      direction:
        'Pivot into the internal network with the ligolo tool: start_proxy with the ligolo action, start_agent with action start_agent, add the route for the discovered subnet, and confirm access to an internal endpoint.',
      hint: 'ligolo action start_proxy/start_agent/status/command',
      variations: Object.freeze([
        'proxy + agent tunnel to discovered subnet',
        'route via interface and internal port probe',
        'tunnel + internal HTTP route verification'
      ])
    }),
    Object.freeze({
      key: 'lateral-credential-reuse',
      name: 'Credential reuse across hosts',
      rationale:
        'Lateral stage: reused credentials move access to peer hosts.',
      direction:
        'Reuse discovered credentials, tokens, and sessions across discovered hosts and services within scope, and verify the resulting access with fresh requests.',
      hint: 'http_request; ligolo tunnel if needed; verify_finding',
      variations: Object.freeze([
        'reuse against sibling hosts',
        'reuse against internal admin services',
        'tunneled credential reuse'
      ])
    })
  ]),

  exfil: Object.freeze([
    Object.freeze({
      key: 'exfil-bounded-extraction',
      name: 'Bounded data extraction (verified access)',
      rationale:
        'Exfil stage: demonstrate impact by extracting a bounded sample of verified data.',
      direction:
        'Using verified access only, extract a bounded sample of sensitive data (never bulk), prove it with verify_finding, and record the exact request that produced it.',
      hint: 'http_request; verify_finding; kali_tool for bounded reads',
      variations: Object.freeze([
        'bounded sensitive record sample',
        'bounded credential/config sample',
        'bounded export endpoint sample'
      ])
    }),
    Object.freeze({
      key: 'exfil-blind-oob',
      name: 'Blind/OOB check',
      rationale:
        'Exfil stage: blind/OOB channels confirm data access when responses do not echo it.',
      direction:
        'Confirm blind or out-of-band data access (time delay, DNS/HTTP callback, error side channels) with a bounded payload and verify the observable evidence.',
      hint: 'http_request; verify_finding',
      variations: Object.freeze([
        'time-delay blind probe',
        'HTTP/DNS callback marker',
        'error-based data leak side channel'
      ])
    }),
    Object.freeze({
      key: 'exfil-over-tunnel',
      name: 'Exfil over tunnel (ligolo tool)',
      rationale:
        'Exfil stage: exfiltrate bounded data through the established pivot.',
      direction:
        'Exfiltrate a bounded data sample over the established ligolo-ng tunnel (check tunnel status with the ligolo tool), verify the evidence, and keep the extraction bounded.',
      hint: 'ligolo action status/command; http_request over tunnel; verify_finding',
      variations: Object.freeze([
        'HTTP fetch over tunnel',
        'proxy listener transfer',
        'tunneled database/API sample'
      ])
    })
  ]),

  c2: Object.freeze([
    Object.freeze({
      key: 'c2-ligolo-tunnel',
      name: 'ligolo-ng proxy and agent tunnel',
      rationale:
        'C2 stage: establish and verify the ligolo-ng proxy/agent command & control tunnel.',
      direction:
        'Establish the ligolo-ng C2 tunnel: start the proxy with ligolo action start_proxy (default 127.0.0.1:11601), start the agent with ligolo action start_agent, check status with the ligolo tool, and confirm the tunnel session.',
      hint: 'ligolo action start_proxy, start_agent, status, command; stop_proxy/stop_agent to clean up',
      variations: Object.freeze([
        'default proxy 127.0.0.1:11601 and agent -connect',
        'custom proxy addr and -ignore-cert agent',
        'status check and exact command record'
      ])
    }),
    Object.freeze({
      key: 'c2-listener',
      name: 'Listener setup',
      rationale:
        'C2 stage: a listener receives callbacks and maintains control.',
      direction:
        'Set up and verify a listener for callbacks (bind/connect checks through the ligolo tunnel or target-side command execution) and verify the observed evidence.',
      hint: 'ligolo action command/status; http_request; verify_finding',
      variations: Object.freeze([
        'HTTP callback listener check',
        'TCP listener reachability',
        'reverse connection over tunnel'
      ])
    }),
    Object.freeze({
      key: 'c2-session-control',
      name: 'Session control',
      rationale:
        'C2 stage: confirm interactive session control and cleanup.',
      direction:
        'Verify command & control session control: check ligolo proxy/agent status and last log lines, confirm session reachability, and record the exact ligolo-ng commands used.',
      hint: 'ligolo action status/command/stop_proxy/stop_agent',
      variations: Object.freeze([
        'proxy/agent status and log tail',
        'session reachability check',
        'clean stop and command record'
      ])
    })
  ])
});

export function getStageDoors(stage) {
  return isValidStage(stage) ? STAGE_DOORS[stage] : [];
}

export function getStageObjective(stage) {
  return isValidStage(stage) ? STAGE_OBJECTIVES[stage] : '';
}

/**
 * True when the stage's own Intents are all closed/done (no open or claimed
 * Intents remain in that stage). Untagged legacy intents are treated as the
 * active stage, so callers pass the active stage for legacy matching.
 */
export function isStageIntentsExhausted(intents, stage) {
  if (!Array.isArray(intents)) return true;
  return !intents.some(
    (intent) =>
      intent &&
      (intent.status === 'open' || intent.status === 'claimed') &&
      ((intent.stage ?? stage) === stage)
  );
}

/**
 * Door key builder used for per-stage dedupe: door key + target + variation
 * cycle. When every base variation has been tried, callers pass a deeper
 * cycle so exhausted doors rotate to new payload/parameter/role/vector
 * variations instead of stopping.
 */
export function buildDoorKey({ stage, doorKey, targetKey, variation, cycle = 0 }) {
  const base = `door:${stage}:${doorKey}:${variation}:${targetKey}`;
  return cycle > 0 ? `${base}:cycle${cycle}` : base;
}

export function listAllDoorKeys() {
  const keys = [];
  for (const stage of STAGE_ORDER) {
    for (const door of STAGE_DOORS[stage]) {
      keys.push(`${stage}:${door.key}`);
    }
  }
  return keys;
}

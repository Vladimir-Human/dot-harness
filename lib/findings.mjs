// START_MODULE_CONTRACT
// PURPOSE: Zero-dependency secret screening, redaction, safe relative path canonicalization, and structured review findings parser/validator.
// SCOPE: Pure in-memory text, path, and JSON findings utilities; zero disk, process, or network side effects.
// DEPENDS: JavaScript built-ins only.
// LINKS: ../scripts/stage-dot-pack.mjs; ../scripts/triage-dot-output.mjs; ../tests/findings.test.mjs.
// END_MODULE_CONTRACT
// START_MODULE_MAP
// parseFindings: Extract complete quote-aware JSON findings objects and pick the last complete answer regardless of fencing.
// stripUnsafeChars / sanitizeText: Strip ANSI/control/bidi characters and cap field lengths cleanly.
// hasSecret / scrubSecrets / scrubTaskSecrets / SCREEN_SECRET_PATTERNS: Screen and redact literal credentials, private keys, JWTs, OAuth tokens, cookies, and URL userinfo while allowing code references, type names, env placeholders, and unquoted function-call expressions.
// isSafeRelativeFilePath / canonicalizeFilePath / createKnownFiles: Reject unsafe/traversal/colon segments, clean diff prefixes, and resolve case-folded path inventory.
// isValidRawFinding / isValidFinding / normalize / validateParsedFindings: Validate and normalize structured findings entries against known manifest paths.
// END_MODULE_MAP

const MAX_FILE_LEN = 512;
const MAX_CATEGORY_LEN = 60;
const MAX_TITLE_LEN = 300;
const MAX_FIELD_LEN = 2_000;
const ANSI_ESCAPE_RE = /\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])/g;
const BIDI_RE = /[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]/g;
const CTRL_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/g;
const UNSAFE_PATH_CHARS = /[\x00-\x1f\x7f\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]/;

// START_BLOCK_JSON_FINDINGS_PARSER
function tryFindingsJson(raw) {
  try {
    const obj = JSON.parse(raw);
    if (obj && typeof obj === 'object' && Array.isArray(obj.findings)) return obj;
  } catch { /* try next candidate */ }
  return null;
}

function extractBalancedObject(s, start, budget) {
  let depth = 0;
  let inStr = false;
  let esc = false;
  for (let i = start; i < s.length; i += 1) {
    budget.steps += 1;
    if (budget.steps > budget.maxSteps) return null;
    const ch = s[i];
    if (inStr) {
      if (esc) esc = false;
      else if (ch === '\\') esc = true;
      else if (ch === '"') inStr = false;
      continue;
    }
    if (ch === '"') inStr = true;
    else if (ch === '{') depth += 1;
    else if (ch === '}') {
      depth -= 1;
      if (depth === 0) return s.slice(start, i + 1);
    }
  }
  return null;
}

export function parseFindings(answer) {
  const text = String(answer ?? '');
  if (!text) return null;
  const direct = tryFindingsJson(text.trim());
  if (direct) return direct;
  let searchEnd = text.length;
  const budget = { steps: 0, maxSteps: Math.max(256_000, text.length * 4) };
  while (searchEnd > 0 && budget.steps <= budget.maxSteps) {
    const markerIdx = text.lastIndexOf('"findings"', searchEnd - 1);
    if (markerIdx < 0) return null;
    for (let i = markerIdx - 1; i >= 0 && budget.steps <= budget.maxSteps; i -= 1) {
      if (text[i] !== '{') continue;
      let k = i + 1;
      while (k < text.length && /\s/.test(text[k])) k += 1;
      if (text[k] !== '"') continue;
      const slice = extractBalancedObject(text, i, budget);
      if (!slice) continue;
      if (i + slice.length <= markerIdx) continue;
      const obj = tryFindingsJson(slice);
      if (obj) return obj;
    }
    searchEnd = markerIdx;
  }
  return null;
}
// END_BLOCK_JSON_FINDINGS_PARSER

// START_BLOCK_TEXT_SANITIZATION
export function stripUnsafeChars(raw) {
  if (typeof raw !== 'string') return '';
  return raw
    .replace(ANSI_ESCAPE_RE, '')
    .replace(BIDI_RE, '')
    .replace(/\r\n?/g, '\n')
    .replace(CTRL_RE, '');
}

function sliceSurrogateSafe(str, maxChars) {
  if (maxChars <= 0) return '';
  if (str.length <= maxChars) return str;
  let cut = maxChars;
  const code = str.charCodeAt(cut - 1);
  if (code >= 0xD800 && code <= 0xDBFF) cut -= 1;
  return str.slice(0, cut);
}

export function sanitizeText(raw, { maxLen = MAX_FIELD_LEN, singleLine = false } = {}) {
  if (typeof raw !== 'string') return '';
  let s = stripUnsafeChars(raw);
  if (singleLine) s = s.replace(/[\n\t]+/g, ' ').replace(/ {2,}/g, ' ');
  s = s.trim();
  return s.length > maxLen ? `${sliceSurrogateSafe(s, maxLen - 1)}…` : s;
}
// END_BLOCK_TEXT_SANITIZATION

// START_BLOCK_SECRET_SCREENING
const TOKEN_SECRET_PATTERNS = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/,
  /\bAKIA[0-9A-Z]{16}\b/,
  /\bgh[pousr]_[A-Za-z0-9]{36,}\b/,
  /\bsk-[A-Za-z0-9_-]{20,}\b/,
  /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/,
  /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}:[0-9a-f]{16,}\b/i,
  /\bAIza[0-9A-Za-z_-]{30,}/,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/,
  /\b(Bearer|Key)\s+[A-Za-z0-9._~+/:-]{24,}/,
  /\bgithub_pat_[A-Za-z0-9_]{30,}/,
  /\b(sk|rk)_live_[A-Za-z0-9]{20,}/,
];

const QUOTED_ASSIGN_RE = /((?:api[_-]?key|apikey|secret|passw(?:or)?d|token|access[_-]?key|private[_-]?key)["']?\s*[:=]\s*)(['"])([^'"\s]{16,})\2/i;
const LINE_UNQUOTED_ASSIGN_RE = /^[+ -]?[ \t]*(?:-[ \t]+|export[ \t]+)?[A-Za-z0-9_.-]{0,80}(?:api[_-]?key|apikey|secret|passw(?:or)?d|token|access[_-]?key|private[_-]?key)[ \t]*[:=][ \t]*([A-Za-z0-9_~+/!@#%^&*.:=-]{16,})[ \t]*(?:#[^\r\n]*)?\r?$/im;
const INLINE_UNQUOTED_ASSIGN_RE = /((?:api[_-]?key|apikey|secret|passw(?:or)?d|token|access[_-]?key|private[_-]?key)[ \t]*[:=][ \t]*)([A-Za-z0-9_~+/!@#%^&*.:=-]{16,})/i;

export const SCREEN_SECRET_PATTERNS = [
  ...TOKEN_SECRET_PATTERNS,
  QUOTED_ASSIGN_RE,
  LINE_UNQUOTED_ASSIGN_RE,
];

const PEM_BLOCK_RE = /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----/g;
const URL_USERINFO_SCRUB_RE = /\b([a-z][a-z0-9+.-]{1,15}:\/\/)(?!\*\*\*@)([^/@\s]{1,256}@)/gi;
const URL_USERINFO_DETECT_RE = /\b[a-z][a-z0-9+.-]{1,15}:\/\/(?!\*\*\*@)[^/@\s]{1,256}@/i;

const PROSE_SCRUB_RULES = [
  [PEM_BLOCK_RE, '[redacted]'],
  [/-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----/g, '[redacted]'],
  [URL_USERINFO_SCRUB_RE, '$1***@'],
  [/([?&](?:api[_-]?key|apikey|key|token|access_token|auth|secret|passw(?:or)?d)=)(?!\[redacted\])[^&\s"'<>]{8,}/gi, '$1[redacted]'],
  [/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/:-]{16,}/gi, '$1 [redacted]'],
  [/\b(Key)\s+[A-Za-z0-9._~+/:-]{24,}/g, '$1 [redacted]'],
  ...TOKEN_SECRET_PATTERNS.slice(1).filter((re) => !re.source.startsWith('\\b(Bearer|Key)')).map((re) => [
    new RegExp(re.source, re.flags.includes('g') ? re.flags : `${re.flags}g`),
    '[redacted]',
  ]),
];

const NON_SECRET_REF_RE = /^(?:\$|\{env:|<(?=[A-Za-z0-9_.* -]+>)|\{\{|process\.env\.|import\.meta\.env\.|Deno\.env\.|Bun\.env\.|os\.environ|os\.getenv|System\.getenv|ENV\[|env\.|true$|false$|null$|none$|undefined$|https?:\/\/[^@\s]+$)/i;
const PASCAL_TYPE_RE = /^I?(?:[A-Z][a-z]{2,}){2,}(?:DTO|ID|VM|UI|API|SDK|URL|URI|JWT)?$/;
const DOTTED_ROOT_RE = /^(?:this|self|config|settings|options|opts|auth|process|import|os|env|System|state|ctx|req|res)\./i;
// Unquoted function/method call expressions (e.g. randomBytes(16).toString(...), generate_token(), state.token.clone(), std::env::var(...))
const UNQUOTED_CALL_EXPR_RE = /^(?:[A-Za-z_$][\w$]*(?:(?:\.|::)[A-Za-z_$][\w$]*)*)\(/;
const UNQUOTED_IDENT_CHAIN_RE = /^[A-Za-z_$][\w$]*(?:(?:\.|::)[A-Za-z_$][\w$]*)*$/;

function isReferenceOrTypeValue(val, { quoted = false, followedByParen = false } = {}) {
  if (typeof val !== 'string' || !val) return false;
  if (NON_SECRET_REF_RE.test(val)) return true;
  if (!quoted) {
    if (UNQUOTED_CALL_EXPR_RE.test(val)) return true;
    if (followedByParen && UNQUOTED_IDENT_CHAIN_RE.test(val)) return true;
  }
  if (val.includes('.') && !val.startsWith('eyJ')) {
    const segs = val.split('.');
    if (segs.every((s) => /^[A-Za-z_$][A-Za-z0-9_$]{0,30}$/.test(s) && /[A-Za-z]/.test(s))) {
      if (!quoted ? segs.length >= 2 : (segs.length >= 3 || DOTTED_ROOT_RE.test(val))) return true;
    }
  }
  if (!quoted && PASCAL_TYPE_RE.test(val)) {
    const upper = (val.match(/[A-Z]/g) || []).length;
    if (upper / val.length <= 0.35) return true;
  }
  return false;
}

const toGlobal = (re) => new RegExp(re.source, re.flags.includes('g') ? re.flags : `${re.flags}g`);

function hasAssignSecret(text, re, { quoted, valGroup }) {
  const g = toGlobal(re);
  let m;
  while ((m = g.exec(text)) !== null) {
    const afterChar = text[m.index + m[0].length] || '';
    const followedByParen = !quoted && afterChar === '(';
    if (!isReferenceOrTypeValue(m[valGroup], { quoted, followedByParen })) return true;
    if (m.index === g.lastIndex) g.lastIndex += 1;
  }
  return false;
}

export function hasSecret(text, { prose = false } = {}) {
  if (typeof text !== 'string' || !text) return false;
  if (prose) {
    if (PROSE_SCRUB_RULES.some(([re]) => { re.lastIndex = 0; return re.test(text); })) return true;
    return hasAssignSecret(text, QUOTED_ASSIGN_RE, { quoted: true, valGroup: 3 })
      || hasAssignSecret(text, INLINE_UNQUOTED_ASSIGN_RE, { quoted: false, valGroup: 2 });
  }
  if (TOKEN_SECRET_PATTERNS.some((re) => re.test(text))) return true;
  if (URL_USERINFO_DETECT_RE.test(text)) return true;
  return hasAssignSecret(text, QUOTED_ASSIGN_RE, { quoted: true, valGroup: 3 })
    || hasAssignSecret(text, LINE_UNQUOTED_ASSIGN_RE, { quoted: false, valGroup: 1 });
}

function scrubAssign(text, re, mode) {
  return text.replace(toGlobal(re), (...args) => {
    const full = args[0];
    const src = args[args.length - 1];
    const matchOffset = args[args.length - 2];
    const afterChar = typeof src === 'string' && typeof matchOffset === 'number'
      ? (src[matchOffset + full.length] || '')
      : '';
    if (mode === 'quoted') {
      const [, a, b, c] = args;
      return isReferenceOrTypeValue(c, { quoted: true }) ? full : `${a}${b}[redacted]${b}`;
    }
    if (mode === 'inline') {
      const [, a, b] = args;
      return isReferenceOrTypeValue(b, { quoted: false, followedByParen: afterChar === '(' }) ? full : `${a}[redacted]`;
    }
    const [, a] = args;
    return isReferenceOrTypeValue(a, { quoted: false, followedByParen: afterChar === '(' }) ? full : '[redacted]';
  });
}

export function scrubSecrets(text, { prose = true } = {}) {
  if (text == null) return '';
  let out = stripUnsafeChars(String(text));
  if (!out) return out;
  if (prose) {
    for (const [re, rep] of PROSE_SCRUB_RULES) {
      re.lastIndex = 0;
      out = out.replace(re, rep);
    }
    out = scrubAssign(out, QUOTED_ASSIGN_RE, 'quoted');
    out = scrubAssign(out, INLINE_UNQUOTED_ASSIGN_RE, 'inline');
    return hasSecret(out, { prose: true }) ? '[redacted]' : out;
  }
  if (!hasSecret(out, { prose: false })) return out;
  PEM_BLOCK_RE.lastIndex = 0;
  out = out.replace(PEM_BLOCK_RE, '[redacted]');
  URL_USERINFO_SCRUB_RE.lastIndex = 0;
  out = out.replace(URL_USERINFO_SCRUB_RE, '$1***@');
  for (const re of TOKEN_SECRET_PATTERNS) out = out.replace(toGlobal(re), '[redacted]');
  out = scrubAssign(out, QUOTED_ASSIGN_RE, 'quoted');
  out = scrubAssign(out, LINE_UNQUOTED_ASSIGN_RE, 'line');
  return hasSecret(out, { prose: false }) ? '[redacted]' : out;
}

const REDACT_SKIP_VAL = (val, { quoted = false, followedByParen = false } = {}) => (
  val === '[REDACTED]'
  || val === '[REDACTED_KEY]'
  || isReferenceOrTypeValue(val, { quoted, followedByParen })
);

// Standard public provider environment variable names (zero personal/private harness names).
const STANDARD_SECRET_ENV_RE = /\b((?:OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|GOOGLE_API_KEY|DEEPSEEK_API_KEY|OPENROUTER_API_KEY|AZURE_OPENAI_API_KEY|HUGGINGFACE_TOKEN|HF_TOKEN|GITHUB_TOKEN|GH_TOKEN|GITLAB_TOKEN|NPM_TOKEN|STRIPE_SECRET_KEY|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|CLOUDFLARE_API_TOKEN|SUPABASE_SERVICE_ROLE_KEY|SLACK_BOT_TOKEN|DISCORD_BOT_TOKEN)\s*[:=]\s*)(['"]?)([^\s'"\r\n]{8,})\2/g;

export function scrubTaskSecrets(text) {
  if (typeof text !== 'string' || !text) return text == null ? '' : String(text);
  return text
    .replace(/-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----/g, '[REDACTED_KEY]')
    .replace(/-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----(?:\r?\n(?:[ \t]*[A-Za-z0-9+/=]{8,}[ \t]*|(?:Proc-Type|DEK-Info):[^\r\n]*))*/g, '[REDACTED_KEY]')
    .replace(/\b([a-z][a-z0-9+.-]{0,31}:\/\/)([^/@\s]+)@/gi, '$1***@')
    .replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._:+/=-]{16,}/gi, '$1 [REDACTED]')
    .replace(/\b(Token)\s+([A-Za-z0-9._:+/=-]{16,})/gi, (full, scheme, val, offset, src) => (
      REDACT_SKIP_VAL(val, { quoted: false, followedByParen: src[offset + full.length] === '(' })
        ? full
        : `${scheme} [REDACTED]`
    ))
    .replace(/(Authorization\s*[:=]\s*["']?Key\s+)[A-Za-z0-9._:+/=-]{12,}/gi, '$1[REDACTED]')
    .replace(/\bKey\s+(?=[A-Za-z0-9._:+/=-]*\d)[A-Za-z0-9._:+/=-]{16,}/g, 'Key [REDACTED]')
    .replace(/\b((?:Set-)?Cookie\s*:\s*)[^\r\n]+/gi, '$1[REDACTED]')
    .replace(/(__Secure-next-auth\.session-token\s*=\s*)[^;\s"'<>]+/gi, '$1[REDACTED]')
    .replace(/\b((?:x-api-key|x-auth-token|proxy-authorization)\s*:\s*)[^\r\n"'`]+/gi, '$1[REDACTED]')
    .replace(/("(?:[A-Za-z0-9_.-]{0,64}token|client[-_]?secret|api[-_]?key|openai[-_]?api[-_]?key|private[-_]?key|authorization|password|passwd|cookie|set-cookie)"\s*:\s*")([^"\r\n]+)(")/gi, (full, pre, val, end) => (
      REDACT_SKIP_VAL(val, { quoted: true }) ? full : `${pre}[REDACTED]${end}`
    ))
    .replace(/(\\"(?:[A-Za-z0-9_.-]{0,64}token|client[-_]?secret|api[-_]?key|openai[-_]?api[-_]?key|private[-_]?key|authorization|password|passwd|cookie|set-cookie)\\"\s*:\s*\\")([^"\\\r\n]+)(\\")/gi, (full, pre, val, end) => (
      REDACT_SKIP_VAL(val, { quoted: true }) ? full : `${pre}[REDACTED]${end}`
    ))
    .replace(STANDARD_SECRET_ENV_RE, (full, pre, q, val, offset, src) => (
      REDACT_SKIP_VAL(val, { quoted: Boolean(q), followedByParen: !q && src[offset + full.length] === '(' })
        ? full
        : `${pre}${q}[REDACTED]${q}`
    ))
    .replace(/(?<![A-Za-z0-9_.-])([\w.-]{0,64}(?:token|secret|password|passwd|api[-_]?key|bearer))(\s*[:=]\s*)(['"]?)([^\s"'`,;{}[\]\r\n]{12,})\3/gi, (full, key, sep, q, val, offset, src) => {
      if (/tokens$/i.test(key) || /Env$/i.test(key)) return full;
      const followedByParen = !q && src[offset + full.length] === '(';
      if (REDACT_SKIP_VAL(val, { quoted: Boolean(q), followedByParen })) return full;
      return `${key}${sep}${q}[REDACTED]${q}`;
    })
    .replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}:[0-9a-f]{16,}\b/gi, '[REDACTED_KEY]')
    .replace(/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, '[REDACTED_KEY]')
    .replace(/\b(?:rt_[A-Za-z0-9._-]{15,}[A-Za-z0-9_-]|sess-[A-Za-z0-9_-]{16,})\b/g, '[REDACTED_KEY]')
    .replace(/\b(?:sk-(?:ant-|or-|proj-)?[A-Za-z0-9_-]{16,}|(?:sk|rk)_live_[A-Za-z0-9]{16,}|ya29\.[A-Za-z0-9._-]{16,}|AIza[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16})\b/g, '[REDACTED_KEY]')
    .replace(/([?&](?:api_?key|key|token|access_token|auth|secret|password)=)[^&\s"'<>]+/gi, '$1[REDACTED]');
}
// END_BLOCK_SECRET_SCREENING

// START_BLOCK_SAFE_PATHS_AND_VALIDATION
export function isSafeRelativeFilePath(raw) {
  if (typeof raw !== 'string') return false;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > MAX_FILE_LEN || UNSAFE_PATH_CHARS.test(trimmed)) return false;
  const slash = trimmed.replace(/\\/g, '/');
  if (slash.startsWith('/') || /^[A-Za-z]:/.test(slash) || /^~(?:\/|$)/.test(slash)) return false;
  const cleaned = slash.replace(/^(?:\.\/)+/, '');
  if (!cleaned || cleaned.startsWith('/')) return false;
  const parts = cleaned.split('/');
  if (parts.some((seg) => seg === '..' || seg === '' || seg.includes(':'))) return false;
  return parts.some((seg) => seg !== '.');
}

function cleanFilePath(raw) {
  return raw.trim().replace(/\\/g, '/').replace(/^(?:\.\/)+/, '');
}

const AMBIGUOUS_PATH = Symbol('ambiguous');

export function createKnownFiles(seedFiles = [], loadMore = null) {
  const exact = new Set(seedFiles || []);
  let loader = typeof loadMore === 'function' ? loadMore : null;
  let lowerMap = null;
  const ensureLower = () => {
    if (lowerMap) return lowerMap;
    lowerMap = new Map();
    for (const k of exact) {
      const low = k.toLowerCase();
      const prev = lowerMap.get(low);
      if (prev === undefined) lowerMap.set(low, k);
      else if (prev !== k) lowerMap.set(low, AMBIGUOUS_PATH);
    }
    return lowerMap;
  };
  const loadInventory = () => {
    if (!loader) return;
    const fn = loader;
    loader = null;
    const extra = fn() || [];
    let added = false;
    for (const k of extra) {
      if (k && !exact.has(k)) { exact.add(k); added = true; }
    }
    if (added) lowerMap = null;
  };
  return {
    has(p) {
      if (exact.has(p)) return true;
      if (loader) {
        loadInventory();
        return exact.has(p);
      }
      return false;
    },
    hasExact(p) {
      if (exact.has(p)) return true;
      if (loader) {
        loadInventory();
        return exact.has(p);
      }
      return false;
    },
    resolve(candidate) {
      if (!candidate) return null;
      if (exact.has(candidate)) return candidate;
      if (loader) {
        loadInventory();
        if (exact.has(candidate)) return candidate;
      }
      const hit = ensureLower().get(candidate.toLowerCase());
      return typeof hit === 'string' ? hit : null;
    },
    [Symbol.iterator]() {
      if (loader) loadInventory();
      return exact[Symbol.iterator]();
    },
  };
}

function matchKnownPath(candidate, knownFiles) {
  if (!candidate || !knownFiles) return null;
  if (typeof knownFiles.resolve === 'function') return knownFiles.resolve(candidate);
  if (typeof knownFiles.has === 'function' && knownFiles.has(candidate)) return candidate;
  const lower = candidate.toLowerCase();
  let exact = null;
  let match = null;
  let count = 0;
  for (const k of knownFiles) {
    if (k === candidate) { exact = k; break; }
    if (k.toLowerCase() === lower) {
      match = k;
      count += 1;
    }
  }
  if (exact) return exact;
  return count === 1 ? match : null;
}

export function canonicalizeFilePath(rawFile, knownFiles = null) {
  if (typeof rawFile !== 'string') return '';
  const file = cleanFilePath(rawFile);
  if (!file) return '';
  let resolved = file;
  if (knownFiles) {
    const hasPref = /^[ab]\//.test(file);
    const stripped = hasPref ? file.slice(2) : '';
    if (typeof knownFiles.hasExact === 'function') {
      if (knownFiles.hasExact(file)) resolved = file;
      else if (hasPref && knownFiles.hasExact(stripped)) resolved = stripped;
      else {
        const direct = matchKnownPath(file, knownFiles);
        if (direct) resolved = direct;
        else if (hasPref) {
          const matched = matchKnownPath(stripped, knownFiles);
          if (matched) resolved = matched;
        }
      }
    } else {
      const direct = matchKnownPath(file, knownFiles);
      if (direct) resolved = direct;
      else if (hasPref) {
        const matched = matchKnownPath(stripped, knownFiles);
        if (matched) resolved = matched;
      }
    }
  } else if (/^[ab]\//.test(file)) {
    resolved = file.slice(2);
  }
  return isSafeRelativeFilePath(resolved) ? resolved : '';
}

export function isValidRawFinding(f) {
  if (!f || typeof f !== 'object' || Array.isArray(f)) return false;
  if (typeof f.file !== 'string' || typeof f.title !== 'string' || typeof f.scenario !== 'string') return false;
  return Boolean(
    isSafeRelativeFilePath(f.file)
    && sanitizeText(f.title, { maxLen: MAX_TITLE_LEN, singleLine: true })
    && sanitizeText(f.scenario, { maxLen: MAX_FIELD_LEN }),
  );
}

export const isValidFinding = (f) => Boolean(
  f && typeof f === 'object' && !Array.isArray(f)
  && typeof f.file === 'string' && isSafeRelativeFilePath(f.file)
  && typeof f.title === 'string' && f.title.trim()
  && typeof f.scenario === 'string' && f.scenario.trim(),
);

export function normalize(f, reviewer = '', knownFiles = null) {
  const src = f && typeof f === 'object' && !Array.isArray(f) ? f : {};
  const rawPriority = typeof src.priority === 'string' ? src.priority : '';
  const pm = /^\s*P([0-3])\b/i.exec(rawPriority);
  const priority = pm ? `P${pm[1]}` : 'P3';
  const rawLines = typeof src.lines === 'string' || (typeof src.lines === 'number' && Number.isFinite(src.lines))
    ? String(src.lines).trim()
    : '';
  let start = 0;
  let end = 0;
  const lineRangeMatch = /^L?(\d+)(?:\s*[-–—:]\s*L?(\d+))?$/i.exec(rawLines);
  if (lineRangeMatch) {
    const sNum = Number(lineRangeMatch[1]);
    const eNum = lineRangeMatch[2] ? Number(lineRangeMatch[2]) : sNum;
    if (Number.isSafeInteger(sNum) && sNum > 0 && Number.isSafeInteger(eNum) && eNum >= sNum) {
      start = sNum;
      end = eNum;
    }
  }
  const file = canonicalizeFilePath(src.file, knownFiles);
  const rawConf = typeof src.confidence === 'number' || typeof src.confidence === 'string'
    ? String(src.confidence).trim()
    : '';
  const rawOrigin = typeof src.origin === 'string' ? src.origin.trim() : '';
  return {
    priority,
    category: sanitizeText(src.category, { maxLen: MAX_CATEGORY_LEN, singleLine: true }) || 'correctness',
    file,
    start,
    end,
    title: sanitizeText(src.title, { maxLen: MAX_TITLE_LEN, singleLine: true }),
    scenario: sanitizeText(src.scenario, { maxLen: MAX_FIELD_LEN }),
    evidence: sanitizeText(src.evidence, { maxLen: MAX_FIELD_LEN }),
    fix: sanitizeText(src.fix, { maxLen: MAX_FIELD_LEN }),
    confidence: (() => {
      const c = parseFloat(rawConf);
      if (!Number.isFinite(c)) return 50;
      const pct = !rawConf.includes('%') && c > 0 && c < 1 ? Math.round(c * 100) : c;
      return Math.max(0, Math.min(100, pct));
    })(),
    preExisting: /^pre[-_ ]?existing$/i.test(rawOrigin),
    reviewers: reviewer ? [reviewer] : [],
  };
}

const AUDIT_V2_PRIORITY_RE = /^P[0-3]$/i;
const AUDIT_V2_LINES_RE = /^L?([1-9]\d*)(?:\s*[-–—]\s*L?([1-9]\d*))?$/i;
const AUDIT_V2_SHA256_RE = /^(?:[0-9a-f]{12}|[0-9a-f]{64})$/i;

function isValidAuditV2Lines(raw) {
  if (typeof raw === 'number') {
    return Number.isSafeInteger(raw) && raw >= 1;
  }
  if (typeof raw !== 'string') return false;
  const m = AUDIT_V2_LINES_RE.exec(raw.trim());
  if (!m) return false;
  const start = Number(m[1]);
  const end = m[2] ? Number(m[2]) : start;
  return Number.isSafeInteger(start) && Number.isSafeInteger(end) && start >= 1 && end >= start;
}

export function validateAuditFindingsV2(parsed, knownFiles = null) {
  if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.findings)) {
    return { ok: false, total: 0, validCount: 0, invalidCount: 0, errors: ['findings must be an array'] };
  }
  const indexedKnown = knownFiles && typeof knownFiles.resolve !== 'function' ? createKnownFiles(knownFiles) : knownFiles;
  const total = parsed.findings.length;
  let validCount = 0;
  const errors = [];

  for (let i = 0; i < total; i += 1) {
    const item = parsed.findings[i];
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      errors.push(`findings[${i}] is not an object`);
      continue;
    }
    const itemErrors = [];
    if (typeof item.priority !== 'string' || !AUDIT_V2_PRIORITY_RE.test(item.priority.trim())) {
      itemErrors.push('priority (expected P0..P3)');
    }
    if (typeof item.category !== 'string' || !sanitizeText(item.category, { maxLen: MAX_CATEGORY_LEN, singleLine: true })) {
      itemErrors.push('category');
    }
    const canonFile = typeof item.file === 'string' ? canonicalizeFilePath(item.file, indexedKnown) : '';
    if (!canonFile || (indexedKnown && !indexedKnown.hasExact(canonFile))) {
      itemErrors.push('file');
    }
    if (!isValidAuditV2Lines(item.lines)) {
      itemErrors.push('lines');
    }
    if (typeof item.sha256 !== 'string' || !AUDIT_V2_SHA256_RE.test(item.sha256.trim())) {
      itemErrors.push('sha256 (expected 12-hex or 64-hex)');
    }
    if (typeof item.title !== 'string' || !sanitizeText(item.title, { maxLen: MAX_TITLE_LEN, singleLine: true })) {
      itemErrors.push('title');
    }
    if (typeof item.scenario !== 'string' || !sanitizeText(item.scenario, { maxLen: MAX_FIELD_LEN })) {
      itemErrors.push('scenario');
    }
    if (typeof item.evidence !== 'string' || !sanitizeText(item.evidence, { maxLen: MAX_FIELD_LEN })) {
      itemErrors.push('evidence');
    }
    if (typeof item.fix !== 'string' || !sanitizeText(item.fix, { maxLen: MAX_FIELD_LEN })) {
      itemErrors.push('fix');
    }
    if (typeof item.confidence !== 'number' || !Number.isFinite(item.confidence) || item.confidence < 0 || item.confidence > 100) {
      itemErrors.push('confidence (expected finite number 0..100)');
    }

    if (itemErrors.length > 0) {
      errors.push(`findings[${i}] invalid ${itemErrors.join(', ')}`);
    } else {
      validCount += 1;
    }
  }

  const invalidCount = total - validCount;
  return {
    ok: invalidCount === 0,
    total,
    validCount,
    invalidCount,
    errors,
  };
}

export function validateParsedFindings(parsed, reviewer = '', knownFiles = null) {
  if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.findings)) {
    return { ok: false, kept: [], dropped: 0, total: 0 };
  }
  const indexedKnown = knownFiles && typeof knownFiles.resolve !== 'function' ? createKnownFiles(knownFiles) : knownFiles;
  const total = parsed.findings.length;
  const kept = [];
  for (const item of parsed.findings) {
    if (!isValidRawFinding(item)) continue;
    const norm = normalize(item, reviewer, indexedKnown);
    if (!isValidFinding(norm)) continue;
    if (indexedKnown && !indexedKnown.hasExact(norm.file)) continue;
    kept.push(norm);
  }
  const dropped = total - kept.length;
  return { ok: total === 0 || kept.length > 0, kept, dropped, total };
}
// END_BLOCK_SAFE_PATHS_AND_VALIDATION

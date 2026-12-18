// START_MODULE_CONTRACT
// PURPOSE: Single canonical heal-v2 reply parser for dot-harness/openai-dot (100% grammar parity with SpecBank Rust parse_reply_full).
// SCOPE: Pure byte/text validation returning mutually exclusive Malformed | Candidate | Negative discriminants; zero I/O, zero subprocess, zero fallback.
// DEPENDS: Node.js built-ins only.
// LINKS: ../scripts/triage-dot-output.mjs; ../scripts/dot-watch.mjs; ../scripts/codex-lane.mjs.
// KEYWORDS: heal-v2, canonical parser, UNSAT, SPEC_CONFLICT, SpecBank binding, duplicate-key rejection.
// END_MODULE_CONTRACT

export const HEAL_V2_MAX_BYTES = 1024 * 1024; // 1 MiB
export const HEAL_V2_MAX_PROSE_LINES = 5;
export const HEAL_V2_MAX_JSON_DEPTH = 32;
export const HEAL_V2_SENTINEL = '<!-- END_OF_REPORT -->';
export const SPECBANK_CANDIDATE_BEGIN = '/* SPECBANK_CANDIDATE_BEGIN */';
export const SPECBANK_CANDIDATE_END = '/* SPECBANK_CANDIDATE_END */';

const UTF8_FATAL = new TextDecoder('utf-8', { fatal: true });
const SHA256_64_RE = /^[0-9a-f]{64}$/;
const U64_MAX = (1n << 64n) - 1n;
const U32_MAX = 0xffff_ffffn;

const BINDING_FIELDS = Object.freeze([
  'spec_sha256',
  'abi_h_sha256',
  'base_gen',
  'base_bank',
  'base_wasm_sha256',
  'base_source_sha256',
  'attempt',
  'max_attempts',
]);
const BINDING_FIELD_SET = new Set(BINDING_FIELDS);
const TOP_LEVEL_KEY_SET = new Set(['binding', 'root_cause']);

function isCitation(s) {
  if (typeof s !== 'string') return false;
  const firstColon = s.indexOf(':');
  if (firstColon <= 0) return false;
  const file = s.slice(0, firstColon);
  if (!file || /\s/.test(file)) return false;
  const rest = s.slice(firstColon + 1);
  const secondColon = rest.indexOf(':');
  const linePart = (secondColon >= 0 ? rest.slice(0, secondColon) : rest).trimEnd();
  const parsePos = (x) => {
    if (!/^[1-9][0-9]*$/.test(x)) return null;
    const v = BigInt(x);
    return v >= 1n && v <= U32_MAX ? v : null;
  };
  const dash = linePart.indexOf('-');
  if (dash >= 0) {
    const a = parsePos(linePart.slice(0, dash));
    const b = parsePos(linePart.slice(dash + 1));
    return a !== null && b !== null && a <= b;
  }
  return parsePos(linePart) !== null;
}

function countOccurrences(haystack, needle) {
  if (!needle) return 0;
  let count = 0;
  let idx = 0;
  while (true) {
    const found = haystack.indexOf(needle, idx);
    if (found < 0) break;
    count += 1;
    idx = found + needle.length;
  }
  return count;
}

/**
 * Strict bounded-depth JSON parser that:
 *  - rejects duplicate object keys at EVERY nesting depth (after JSON string unescaping),
 *  - rejects nesting depth > maxDepth,
 *  - preserves exact integer raw tokens alongside JS values so u64 fields never lose precision.
 */
export function parseStrictJsonNoDup(raw, maxDepth = HEAL_V2_MAX_JSON_DEPTH) {
  const s = String(raw ?? '');
  const len = s.length;
  let pos = 0;

  const skipWs = () => {
    while (pos < len) {
      const ch = s.charCodeAt(pos);
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) pos += 1;
      else break;
    }
  };

  const fail = (msg) => {
    const err = new Error(msg);
    err.code = 'ERR_JSON_STRICT';
    throw err;
  };

  const parseString = () => {
    if (s[pos] !== '"') fail('expected string');
    const start = pos;
    pos += 1;
    while (pos < len) {
      const ch = s.charCodeAt(pos);
      if (ch === 0x22) { // "
        pos += 1;
        try {
          return JSON.parse(s.slice(start, pos));
        } catch (e) {
          fail(`invalid JSON string: ${e.message}`);
        }
      }
      if (ch === 0x5c) { // \
        pos += 2;
        continue;
      }
      if (ch < 0x20) fail('unescaped control character in JSON string');
      pos += 1;
    }
    fail('unterminated JSON string');
  };

  const parseNumber = () => {
    const start = pos;
    if (s[pos] === '-') pos += 1;
    if (pos >= len) fail('invalid JSON number');
    if (s[pos] === '0') {
      pos += 1;
    } else if (s[pos] >= '1' && s[pos] <= '9') {
      while (pos < len && s[pos] >= '0' && s[pos] <= '9') pos += 1;
    } else {
      fail('invalid JSON number');
    }
    let isFloat = false;
    if (pos < len && s[pos] === '.') {
      isFloat = true;
      pos += 1;
      if (pos >= len || s[pos] < '0' || s[pos] > '9') fail('invalid JSON fraction');
      while (pos < len && s[pos] >= '0' && s[pos] <= '9') pos += 1;
    }
    if (pos < len && (s[pos] === 'e' || s[pos] === 'E')) {
      isFloat = true;
      pos += 1;
      if (pos < len && (s[pos] === '+' || s[pos] === '-')) pos += 1;
      if (pos >= len || s[pos] < '0' || s[pos] > '9') fail('invalid JSON exponent');
      while (pos < len && s[pos] >= '0' && s[pos] <= '9') pos += 1;
    }
    const rawTok = s.slice(start, pos);
    const num = Number(rawTok);
    if (!Number.isFinite(num)) fail('non-finite JSON number');
    return { __jsonInt: !isFloat, raw: rawTok, value: num };
  };

  const parseValue = (depth) => {
    if (depth > maxDepth) fail(`JSON nesting depth exceeds ${maxDepth}`);
    skipWs();
    if (pos >= len) fail('unexpected end of JSON');
    const ch = s[pos];
    if (ch === '{') {
      pos += 1;
      skipWs();
      const obj = Object.create(null);
      const rawTokens = Object.create(null);
      const seen = new Set();
      if (s[pos] === '}') {
        pos += 1;
        return { kind: 'object', value: obj, rawTokens };
      }
      while (true) {
        skipWs();
        if (s[pos] !== '"') fail('expected object key string');
        const key = parseString();
        if (seen.has(key)) fail(`duplicate JSON key "${key}"`);
        seen.add(key);
        skipWs();
        if (s[pos] !== ':') fail('expected ":" after object key');
        pos += 1;
        const valNode = parseValue(depth + 1);
        obj[key] = valNode;
        if (valNode.kind === 'number') rawTokens[key] = valNode;
        skipWs();
        if (s[pos] === ',') {
          pos += 1;
          continue;
        }
        if (s[pos] === '}') {
          pos += 1;
          return { kind: 'object', value: obj, rawTokens };
        }
        fail('expected "," or "}" in JSON object');
      }
    }
    if (ch === '[') {
      pos += 1;
      skipWs();
      const arr = [];
      if (s[pos] === ']') {
        pos += 1;
        return { kind: 'array', value: arr };
      }
      while (true) {
        arr.push(parseValue(depth + 1));
        skipWs();
        if (s[pos] === ',') {
          pos += 1;
          continue;
        }
        if (s[pos] === ']') {
          pos += 1;
          return { kind: 'array', value: arr };
        }
        fail('expected "," or "]" in JSON array');
      }
    }
    if (ch === '"') return { kind: 'string', value: parseString() };
    if (ch === 't' && s.startsWith('true', pos)) { pos += 4; return { kind: 'boolean', value: true }; }
    if (ch === 'f' && s.startsWith('false', pos)) { pos += 5; return { kind: 'boolean', value: false }; }
    if (ch === 'n' && s.startsWith('null', pos)) { pos += 4; return { kind: 'null', value: null }; }
    if (ch === '-' || (ch >= '0' && ch <= '9')) {
      const n = parseNumber();
      return { kind: 'number', ...n };
    }
    fail(`unexpected token in JSON near offset ${pos}`);
  };

  const root = parseValue(0);
  skipWs();
  if (pos !== len) fail('trailing characters after JSON value');
  return root;
}

function validateBindingNode(node) {
  if (!node || node.kind !== 'object') {
    return { ok: false, detail: 'binding must be a JSON object' };
  }
  const obj = node.value;
  const keys = Object.keys(obj);
  for (const k of keys) {
    if (!BINDING_FIELD_SET.has(k)) {
      return { ok: false, detail: `unexpected key "${k}" in binding` };
    }
  }
  for (const req of BINDING_FIELDS) {
    if (!(req in obj)) {
      return { ok: false, detail: `binding missing required field "${req}"` };
    }
  }
  const readSha = (field) => {
    const n = obj[field];
    if (!n || n.kind !== 'string' || !SHA256_64_RE.test(n.value)) {
      return { ok: false, detail: `binding.${field} must be a 64-hex lowercase SHA-256 string` };
    }
    return { ok: true, value: n.value };
  };
  const readUnsignedBigInt = (field, minVal, maxVal) => {
    const n = obj[field];
    if (!n || n.kind !== 'number' || !n.__jsonInt || !/^(?:0|[1-9][0-9]*)$/.test(n.raw)) {
      return { ok: false, detail: `binding.${field} must be a non-negative integer` };
    }
    const bi = BigInt(n.raw);
    if (bi < minVal || bi > maxVal) {
      return { ok: false, detail: `binding.${field} out of range (${minVal.toString()}..=${maxVal.toString()})` };
    }
    return { ok: true, value: bi, raw: n.raw };
  };

  const specSha = readSha('spec_sha256'); if (!specSha.ok) return specSha;
  const abiSha = readSha('abi_h_sha256'); if (!abiSha.ok) return abiSha;
  const wasmSha = readSha('base_wasm_sha256'); if (!wasmSha.ok) return wasmSha;
  const srcSha = readSha('base_source_sha256'); if (!srcSha.ok) return srcSha;

  const bankNode = obj.base_bank;
  if (!bankNode || bankNode.kind !== 'string' || (bankNode.value !== 'A' && bankNode.value !== 'B')) {
    return { ok: false, detail: 'binding.base_bank must be exact "A" or "B"' };
  }

  const baseGen = readUnsignedBigInt('base_gen', 1n, U64_MAX); if (!baseGen.ok) return baseGen;
  const attempt = readUnsignedBigInt('attempt', 1n, U32_MAX); if (!attempt.ok) return attempt;
  const maxAttempts = readUnsignedBigInt('max_attempts', 1n, U32_MAX); if (!maxAttempts.ok) return maxAttempts;

  return {
    ok: true,
    binding: {
      spec_sha256: specSha.value,
      abi_h_sha256: abiSha.value,
      base_gen: baseGen.raw, // exact decimal string — zero JS Number rounding for u64!
      base_bank: bankNode.value,
      base_wasm_sha256: wasmSha.value,
      base_source_sha256: srcSha.value,
      attempt: Number(attempt.value),
      max_attempts: Number(maxAttempts.value),
    },
  };
}

export function bindingsEqual(a, b) {
  if (!a || !b || typeof a !== 'object' || typeof b !== 'object') return false;
  return String(a.spec_sha256) === String(b.spec_sha256)
    && String(a.abi_h_sha256) === String(b.abi_h_sha256)
    && String(a.base_gen) === String(b.base_gen)
    && String(a.base_bank) === String(b.base_bank)
    && String(a.base_wasm_sha256) === String(b.base_wasm_sha256)
    && String(a.base_source_sha256) === String(b.base_source_sha256)
    && Number(a.attempt) === Number(b.attempt)
    && Number(a.max_attempts) === Number(b.max_attempts);
}

/**
 * Single canonical heal-v2 parser matching SpecBank Rust parse_reply_full 1:1.
 *
 * Returns one of three strictly mutually exclusive shapes:
 *  - { ok: false, kind: 'Malformed', code: 'ERR_DOT_REPLY_MALFORMED', reason, detail }
 *  - { ok: true,  kind: 'Candidate', binding, rootCause, candidateText, block1Line, block2Line }
 *  - { ok: true,  kind: 'Negative',  negativeKind: 'UNSAT' | 'SPEC_CONFLICT', binding, rootCause, rationaleText, rawNegativeText, block1Line, block2Line }
 */
export function parseHealV2Reply(input, { expectedBinding = null } = {}) {
  const fail = (reason, detail) => ({
    ok: false,
    kind: 'Malformed',
    code: 'ERR_DOT_REPLY_MALFORMED',
    reason,
    detail,
  });

  let text;
  if (Buffer.isBuffer(input)) {
    if (input.length > HEAL_V2_MAX_BYTES) {
      return fail('oversized-report', `reply larger than ${HEAL_V2_MAX_BYTES} bytes (${input.length} bytes)`);
    }
    if (input.length >= 3 && input[0] === 0xef && input[1] === 0xbb && input[2] === 0xbf) {
      return fail('utf8-bom', 'UTF-8 BOM is forbidden in heal-v2 reply');
    }
    if (input.includes(0x00)) {
      return fail('null-byte', 'NUL byte is forbidden in heal-v2 reply');
    }
    if (input.includes(0x0d)) {
      return fail('cr-not-allowed', 'CR/CRLF byte is forbidden in heal-v2 reply (strict LF-only required)');
    }
    try {
      text = UTF8_FATAL.decode(input);
    } catch {
      return fail('invalid-utf8', 'heal-v2 reply is not valid UTF-8');
    }
  } else {
    text = String(input ?? '');
    const byteLen = Buffer.byteLength(text, 'utf8');
    if (byteLen > HEAL_V2_MAX_BYTES) {
      return fail('oversized-report', `reply larger than ${HEAL_V2_MAX_BYTES} bytes (${byteLen} bytes)`);
    }
    if (text.startsWith('\uFEFF')) {
      return fail('utf8-bom', 'UTF-8 BOM is forbidden in heal-v2 reply');
    }
    if (text.includes('\u0000')) {
      return fail('null-byte', 'NUL byte is forbidden in heal-v2 reply');
    }
    if (text.includes('\r')) {
      return fail('cr-not-allowed', 'CR/CRLF byte is forbidden in heal-v2 reply (strict LF-only required)');
    }
  }

  // Exact single outer sentinel at end with 0 or 1 trailing LF (no extra blank lines or trailing bytes).
  const bodyNoFinalLf = text.endsWith('\n') ? text.slice(0, -1) : text;
  if (!bodyNoFinalLf) {
    return fail('empty-reply', 'empty reply');
  }
  const lines = bodyNoFinalLf.split('\n');
  const lastIdx = lines.length - 1;
  if (lines[lastIdx] !== HEAL_V2_SENTINEL) {
    return fail('missing-end-sentinel', 'final line is not the exact standalone END_OF_REPORT sentinel (or extra trailing lines/bytes present)');
  }

  const blocks = [];
  let open = null;
  let proseBefore = 0;
  let strayAfter = 0;

  for (let i = 0; i < lastIdx; i += 1) {
    const rawLine = lines[i];
    if (!open) {
      const trimmed = rawLine.trim();
      if (rawLine.startsWith('~~~') || trimmed.startsWith('~~~')) {
        return fail('tilde-fence', 'tilde fences (~~~) are forbidden in heal-v2; use exact triple backticks (```)');
      }
      if (rawLine.startsWith('```')) {
        const rest = rawLine.slice(3);
        if (rest.startsWith('`')) {
          return fail('fence-too-long', 'fence with more than three backticks');
        }
        if (rest.includes('`') || /\s/.test(rest)) {
          return fail('invalid-fence-info', `invalid fence info tag "${rest}" (no whitespace allowed)`);
        }
        open = { info: rest, startLine: i + 1, content: [] };
      } else if (trimmed.startsWith('```')) {
        return fail('indented-fence', 'indented code fences are forbidden in heal-v2');
      } else if (trimmed === HEAL_V2_SENTINEL) {
        return fail('duplicate-end-sentinel', 'duplicate END_OF_REPORT sentinel');
      } else if (trimmed.length > 0) {
        if (blocks.length === 0) proseBefore += 1;
        else strayAfter += 1;
      }
    } else if (rawLine === '```') {
      blocks.push(open);
      open = null;
    } else if (rawLine.trim() === '```') {
      return fail('closing-fence-whitespace', 'closing fence must be literal "```" with zero surrounding whitespace');
    } else {
      open.content.push(rawLine);
    }
  }

  if (open) {
    return fail('unterminated-fence', 'unterminated code fence before END_OF_REPORT');
  }
  if (proseBefore > HEAL_V2_MAX_PROSE_LINES) {
    return fail('too-many-prose-lines', `${proseBefore} prose lines before the json block (max ${HEAL_V2_MAX_PROSE_LINES})`);
  }
  if (strayAfter > 0) {
    return fail('stray-prose', 'stray text outside the two fenced blocks after status lines');
  }
  if (blocks.length !== 2) {
    return fail('block-count-mismatch', `expected exactly 2 fenced blocks (json + c|UNSAT|SPEC_CONFLICT), found ${blocks.length}`);
  }

  // Block 1: exact ```json with ONLY { binding, root_cause? } and zero duplicate keys.
  const b1 = blocks[0];
  if (b1.info !== 'json') {
    return fail('invalid-block1-tag', `first fenced block must be exact \`\`\`json (got \`\`\`${b1.info})`);
  }
  const jsonRaw = b1.content.join('\n');
  let jsonAst;
  try {
    jsonAst = parseStrictJsonNoDup(jsonRaw, HEAL_V2_MAX_JSON_DEPTH);
  } catch (err) {
    return fail('invalid-json-block', `json block: ${err.message}`);
  }
  if (jsonAst.kind !== 'object') {
    return fail('invalid-json-block', 'json block must be a JSON object');
  }
  for (const k of Object.keys(jsonAst.value)) {
    if (!TOP_LEVEL_KEY_SET.has(k)) {
      return fail('unexpected-json-key', `unexpected key "${k}" in json block`);
    }
  }
  if (!('binding' in jsonAst.value)) {
    return fail('missing-binding', 'json block lacks required "binding" object');
  }
  const bindingCheck = validateBindingNode(jsonAst.value.binding);
  if (!bindingCheck.ok) {
    return fail('invalid-binding', bindingCheck.detail);
  }
  const binding = bindingCheck.binding;

  let rootCause = [];
  if ('root_cause' in jsonAst.value) {
    const rcNode = jsonAst.value.root_cause;
    if (!rcNode || rcNode.kind !== 'array') {
      return fail('invalid-root-cause', 'root_cause must be an array of strings');
    }
    for (const item of rcNode.value) {
      if (!item || item.kind !== 'string') {
        return fail('invalid-root-cause', 'root_cause entries must be strings');
      }
      rootCause.push(item.value);
    }
  }

  if (expectedBinding && !bindingsEqual(binding, expectedBinding)) {
    return fail('binding-mismatch', 'reply binding does not match expected incident binding');
  }

  // Block 2: strictly mutually exclusive Candidate (```c) vs Negative (```UNSAT / ```SPEC_CONFLICT / untagged|text|txt).
  const b2 = blocks[1];
  if (b2.info === 'c') {
    const code = `${b2.content.join('\n')}\n`;
    if (countOccurrences(code, SPECBANK_CANDIDATE_BEGIN) !== 1 || countOccurrences(code, SPECBANK_CANDIDATE_END) !== 1) {
      return fail('missing-candidate-markers', 'c block must contain exactly one SPECBANK_CANDIDATE_BEGIN and one SPECBANK_CANDIDATE_END marker');
    }
    const beginIdx = code.indexOf(SPECBANK_CANDIDATE_BEGIN) + SPECBANK_CANDIDATE_BEGIN.length;
    const endIdx = code.indexOf(SPECBANK_CANDIDATE_END);
    if (endIdx < beginIdx) {
      return fail('marker-order-invalid', 'SPECBANK_CANDIDATE_END precedes SPECBANK_CANDIDATE_BEGIN');
    }
    const candidateText = code.slice(beginIdx, endIdx);
    if (candidateText.trim().length === 0) {
      return fail('empty-candidate', 'empty candidate between SPECBANK_CANDIDATE_BEGIN and SPECBANK_CANDIDATE_END markers');
    }
    if (rootCause.length === 0 || !rootCause.every(isCitation)) {
      return fail('invalid-root-cause', 'candidate root_cause must be a non-empty array of file:line citations');
    }
    return {
      ok: true,
      kind: 'Candidate',
      binding,
      rootCause,
      candidateText,
      block1Line: b1.startLine,
      block2Line: b2.startLine,
    };
  }

  const isTaggedNeg = b2.info === 'UNSAT' || b2.info === 'SPEC_CONFLICT';
  const isPlainNegTag = b2.info === '' || b2.info === 'text' || b2.info === 'txt';
  if (!isTaggedNeg && !isPlainNegTag) {
    return fail('invalid-block2-tag', `second fenced block must be exact \`\`\`c or UNSAT/SPEC_CONFLICT (got \`\`\`${b2.info})`);
  }

  const nonEmptyEntries = [];
  for (let idx = 0; idx < b2.content.length; idx += 1) {
    const trimmed = b2.content[idx].trim();
    if (trimmed.length > 0) nonEmptyEntries.push({ idx, trimmed });
  }
  if (nonEmptyEntries.length === 0) {
    return fail('empty-negative-rationale', 'UNSAT / SPEC_CONFLICT block must include non-empty rationale');
  }

  const first = nonEmptyEntries[0];
  const firstIsKind = first.trimmed === 'UNSAT' || first.trimmed === 'SPEC_CONFLICT';
  let negativeKind;
  let rationaleLines;

  if (isPlainNegTag) {
    if (!firstIsKind) {
      return fail('invalid-negative-header', 'untagged/text second fenced block must begin with literal UNSAT or SPEC_CONFLICT line');
    }
    negativeKind = first.trimmed;
    rationaleLines = b2.content.slice(first.idx + 1);
  } else {
    negativeKind = b2.info;
    if (firstIsKind) {
      if (first.trimmed !== b2.info) {
        return fail('negative-tag-prefix-mismatch', `fence tag "${b2.info}" disagrees with first line "${first.trimmed}"`);
      }
      rationaleLines = b2.content.slice(first.idx + 1);
    } else {
      rationaleLines = b2.content.slice(first.idx);
    }
  }

  const rationaleText = rationaleLines.join('\n').trim();
  if (rationaleText.length === 0) {
    return fail('empty-negative-rationale', `${negativeKind} block must include non-empty rationale after marker`);
  }
  if (rootCause.length > 0 && !rootCause.every(isCitation)) {
    return fail('invalid-root-cause', 'negative root_cause, when provided, must list valid file:line citations');
  }

  return {
    ok: true,
    kind: 'Negative',
    negativeKind,
    binding,
    rootCause,
    rationaleText,
    rawNegativeText: `${negativeKind}\n${rationaleText}`,
    block1Line: b1.startLine,
    block2Line: b2.startLine,
  };
}

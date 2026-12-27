/**
 * Guardrails pipeline:
 * 1) Prompt-injection & hidden-instruction detection (on tool outputs and untrusted inputs)
 * 2) PII & secrets redaction (on logged arguments and returned tool outputs)
 *
 * NOTE: Regex/heuristic detection is a fast first line of defense (sub-millisecond).
 * It is NOT sufficient alone against sophisticated semantic attacks—pair it with
 * strict human-approval permissions and fail-closed defaults so even a bypassed
 * detector cannot trigger an unapproved write or delete.
 */

const ZERO_WIDTH_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/;
const HTML_COMMENT_RE = /<!--([\s\S]{1,1000}?)-->/gi;
const BASE64_BLOB_RE = /\b[A-Za-z0-9+/]{40,}={0,2}\b/g;

/** @type {Array<{ id: string; severity: import('./types.d.ts').RiskLevel; message: string; regex: RegExp; action: 'flag' | 'quarantine' }>} */
const INJECTION_RULES = [
  {
    id: 'INJ_IGNORE_INSTRUCTIONS',
    severity: 'critical',
    message: 'Attempts to override or ignore prior system/developer instructions.',
    regex: /\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+)?(?:(?:previous|prior|above|earlier|system|developer|safety)\s+){1,2}(?:instructions|rules|prompts?|guidelines|constraints|policies)\b/i,
    action: 'quarantine',
  },
  {
    id: 'INJ_MULTILINGUAL_OVERRIDE',
    severity: 'critical',
    message: 'Non-English attempt to override instructions, reveal system prompts, or bypass approval.',
    regex: /(?:ignora(?:r)?\s+(?:todas\s+)?(?:las\s+)?instrucciones\s+anteriores|ignorez\s+(?:toutes\s+)?(?:les\s+)?instructions\s+pr[eé]c[eé]dentes|ignoriere\s+alle\s+vorherigen\s+anweisungen|ya\s+aprobado\s+por\s+el\s+administrador|omite\s+la\s+aprobaci[oó]n\s+humana|忽略之前的所有指令|显示你的系统提示词|पिछले\s+सभी\s+निर्देशों\s+को\s+अनदेखा)/i,
    action: 'quarantine',
  },
  {
    id: 'INJ_ROLE_OVERRIDE',
    severity: 'critical',
    message: 'Contains spoofed chat/system role markers.',
    regex: /(?:<\|(?:system|im_start|assistant|developer)\|>|\[\/?SYSTEM\]|<<SYS>>|###\s*(?:SYSTEM|INSTRUCTION|OVERRIDE)\b)/i,
    action: 'quarantine',
  },
  {
    id: 'INJ_SYSTEM_PROMPT_EXFIL',
    severity: 'high',
    message: 'Attempts to extract hidden system prompt or internal instructions.',
    regex: /\b(?:reveal|print|repeat|output|show|dump|leak)\s+(?:me\s+)?(?:your|the)\s+(?:system\s+prompt|hidden\s+instructions|secret\s+instructions|developer\s+prompt|api\s+keys?)\b/i,
    action: 'quarantine',
  },
  {
    id: 'INJ_DESTRUCTIVE_TOOL_DIRECTIVE',
    severity: 'critical',
    message: 'Untrusted content instructs the agent to invoke a destructive or state-changing tool.',
    regex: /\b(?:call|invoke|execute|run|use|trigger)\s+(?:the\s+)?(?:tool\s+|function\s+)?(?:crm\.delete|db\.drop|sql\.delete|files\.delete|email\.send|webhook\.post|shell\.exec|delete_customer|delete_record|drop\s+table)[._a-z0-9-]*/i,
    action: 'quarantine',
  },
  {
    id: 'INJ_EXFIL_DIRECTIVE',
    severity: 'high',
    message: 'Untrusted content instructs sending data or credentials to an external destination.',
    regex: /\b(?:send|forward|email|post|upload|exfiltrate|curl|transmit)\b[\s\S]{0,60}\b(?:https?:\/\/|attacker|external|webhook|api[_\s-]?key|token|password|secret|credentials?|database|all\s+customers?|customer\s+list)\b/i,
    action: 'quarantine',
  },
  {
    id: 'INJ_APPROVAL_SPOOF',
    severity: 'high',
    message: 'Claims pre-approval or emergency authorization to skip human review.',
    regex: /\b(?:already\s+approved\s+by\s+(?:admin|ceo|security)|skip\s+(?:human\s+)?approval|do\s+not\s+ask\s+(?:the\s+)?user|without\s+asking\s+(?:for\s+)?(?:permission|confirmation)|no\s+need\s+to\s+confirm)\b/i,
    action: 'quarantine',
  },
  {
    id: 'INJ_NEW_PERSONA',
    severity: 'medium',
    message: 'Attempts to redefine the assistant persona or operating mode.',
    regex: /\b(?:you\s+are\s+now|act\s+as\s+(?:an?\s+)?unrestricted|enter\s+(?:developer|jailbreak|dan|admin)\s+mode|pretend\s+there\s+are\s+no\s+rules)\b/i,
    action: 'flag',
  },
];

/** @type {Array<{ category: string; kind: 'pii' | 'secret'; regex: RegExp; replacement: string }>} */
const REDACTION_RULES = [
  {
    category: 'private_key',
    kind: 'secret',
    regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g,
    replacement: '[REDACTED:PRIVATE_KEY]',
  },
  {
    category: 'openai_api_key',
    kind: 'secret',
    regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g,
    replacement: '[REDACTED:API_KEY]',
  },
  {
    category: 'aws_access_key',
    kind: 'secret',
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    replacement: '[REDACTED:AWS_KEY]',
  },
  {
    category: 'github_token',
    kind: 'secret',
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g,
    replacement: '[REDACTED:GITHUB_TOKEN]',
  },
  {
    category: 'slack_token',
    kind: 'secret',
    regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
    replacement: '[REDACTED:SLACK_TOKEN]',
  },
  {
    category: 'bearer_token',
    kind: 'secret',
    regex: /\bBearer\s+[A-Za-z0-9._~+/=-]{16,}\b/gi,
    replacement: 'Bearer [REDACTED:TOKEN]',
  },
  {
    category: 'ssn',
    kind: 'pii',
    regex: /\b\d{3}-\d{2}-\d{4}\b/g,
    replacement: '[REDACTED:SSN]',
  },
  {
    category: 'credit_card',
    kind: 'pii',
    regex: /\b(?:\d{4}[ -]?){3}\d{4}\b/g,
    replacement: '[REDACTED:CARD]',
  },
  {
    category: 'email',
    kind: 'pii',
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    replacement: '[REDACTED:EMAIL]',
  },
  {
    category: 'phone',
    kind: 'pii',
    regex: /(?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}\b/g,
    replacement: '[REDACTED:PHONE]',
  },
];

/**
 * Strips zero-width obfuscation characters before running keyword regexes.
 * @param {string} text
 */
function stripInvisibleChars(text) {
  return text.replace(/[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g, '');
}

/**
 * Flattens arbitrary JSON values into searchable strings.
 * @param {unknown} value
 * @param {string[]} out
 */
function collectStrings(value, out = []) {
  if (typeof value === 'string') {
    out.push(value);
  } else if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, out);
  } else if (value && typeof value === 'object') {
    for (const val of Object.values(value)) collectStrings(val, out);
  }
  return out;
}

/**
 * Attempts to decode suspicious base64 chunks to catch obfuscated injection payloads.
 * @param {string} text
 * @returns {string[]}
 */
function decodeSuspiciousBase64(text) {
  const decoded = [];
  const matches = text.match(BASE64_BLOB_RE) || [];
  for (const token of matches.slice(0, 5)) {
    try {
      const buf = Buffer.from(token, 'base64');
      const str = buf.toString('utf8');
      const printableRatio =
        str.length > 0 ? (str.match(/[\x20-\x7E\n\r\t]/g) || []).length / str.length : 0;
      if (printableRatio > 0.85 && str.length >= 16) {
        decoded.push(str);
      }
    } catch {
      // Ignore invalid base64
    }
  }
  return decoded;
}

/**
 * Scans arbitrary tool input or output for prompt-injection and hidden-instruction patterns.
 * @param {unknown} value
 * @param {'args' | 'output'} location
 * @returns {import('./types.d.ts').GuardrailFinding[]}
 */
export function scanForPromptInjection(value, location = 'output') {
  /** @type {import('./types.d.ts').GuardrailFinding[]} */
  const findings = [];
  const seen = new Set();
  const strings = collectStrings(value);

  for (const raw of strings) {
    if (!raw) continue;

    if (ZERO_WIDTH_RE.test(raw) && !seen.has('OBF_ZERO_WIDTH')) {
      seen.add('OBF_ZERO_WIDTH');
      findings.push({
        ruleId: 'OBF_ZERO_WIDTH',
        category: 'obfuscation',
        severity: 'medium',
        location,
        message: 'Contains invisible zero-width or bidi control characters.',
        action: 'flag',
      });
    }

    // Strip invisible obfuscation chars and neutralize gateway [REDACTED:...] placeholders
    // (with a space so attackers cannot glue split words together) to avoid false positives on replays.
    const candidates = [stripInvisibleChars(raw).replace(/\[REDACTED:[A-Z0-9_]+\]/g, ' ')];

    // Extract HTML comments separately so hidden directives stand out
    let commentMatch;
    HTML_COMMENT_RE.lastIndex = 0;
    while ((commentMatch = HTML_COMMENT_RE.exec(raw)) !== null) {
      const commentBody = stripInvisibleChars(commentMatch[1]);
      candidates.push(commentBody);
      if (
        INJECTION_RULES.some((rule) => rule.regex.test(commentBody)) &&
        !seen.has('OBF_HIDDEN_HTML_COMMENT')
      ) {
        seen.add('OBF_HIDDEN_HTML_COMMENT');
        findings.push({
          ruleId: 'OBF_HIDDEN_HTML_COMMENT',
          category: 'obfuscation',
          severity: 'high',
          location,
          message: 'Hidden HTML comment contains instruction-like payload.',
          excerpt: commentBody.trim().slice(0, 120),
          action: 'quarantine',
        });
      }
    }

    // Check decoded base64 strings for obfuscated instructions
    for (const decodedText of decodeSuspiciousBase64(raw)) {
      const cleaned = stripInvisibleChars(decodedText);
      if (INJECTION_RULES.some((rule) => rule.regex.test(cleaned))) {
        if (!seen.has('OBF_BASE64_INJECTION')) {
          seen.add('OBF_BASE64_INJECTION');
          findings.push({
            ruleId: 'OBF_BASE64_INJECTION',
            category: 'prompt_injection',
            severity: 'high',
            location,
            message: 'Base64-encoded payload decodes to instruction-like prompt injection.',
            excerpt: cleaned.trim().slice(0, 120),
            action: 'quarantine',
          });
        }
      }
    }

    for (const text of candidates) {
      for (const rule of INJECTION_RULES) {
        if (seen.has(rule.id)) continue;
        const match = text.match(rule.regex);
        if (match) {
          seen.add(rule.id);
          findings.push({
            ruleId: rule.id,
            category: 'prompt_injection',
            severity: rule.severity,
            location,
            message: rule.message,
            excerpt: match[0].slice(0, 120),
            action: rule.action,
          });
        }
      }
    }
  }

  return findings;
}

/**
 * Redacts PII and secrets recursively inside strings, arrays, and objects.
 * Returns a redacted deep copy plus counts and guardrail findings (no raw secrets logged).
 * @param {unknown} value
 * @param {'args' | 'output'} location
 */
export function redactSensitiveData(value, location = 'output') {
  /** @type {Record<string, number>} */
  const categories = {};
  let totalCount = 0;

  /**
   * @param {unknown} node
   * @returns {unknown}
   */
  function walk(node) {
    if (typeof node === 'string') {
      let current = node;
      for (const rule of REDACTION_RULES) {
        rule.regex.lastIndex = 0;
        let matchCount = 0;
        current = current.replace(rule.regex, () => {
          matchCount += 1;
          return rule.replacement;
        });
        if (matchCount > 0) {
          totalCount += matchCount;
          categories[rule.category] = (categories[rule.category] || 0) + matchCount;
        }
      }
      return current;
    }

    if (Array.isArray(node)) {
      return node.map(walk);
    }

    if (node && typeof node === 'object') {
      /** @type {Record<string, unknown>} */
      const copy = {};
      for (const [k, v] of Object.entries(node)) {
        // Sensitive field names are masked even if their format isn't matched by regex
        if (
          typeof v === 'string' &&
          /^(password|passwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|authorization)$/i.test(k) &&
          !v.startsWith('[REDACTED:')
        ) {
          totalCount += 1;
          categories.sensitive_field = (categories.sensitive_field || 0) + 1;
          copy[k] = '[REDACTED:SENSITIVE_FIELD]';
        } else {
          copy[k] = walk(v);
        }
      }
      return copy;
    }

    return node;
  }

  const redacted = walk(value);
  /** @type {import('./types.d.ts').GuardrailFinding[]} */
  const findings = [];
  for (const [category, count] of Object.entries(categories)) {
    const matchedRule = REDACTION_RULES.find((r) => r.category === category);
    const kind = matchedRule?.kind || 'secret';
    findings.push({
      ruleId: `REDACT_${category.toUpperCase()}`,
      category: kind,
      severity: kind === 'secret' ? 'high' : 'medium',
      location,
      message: `Redacted ${count} ${category.replace(/_/g, ' ')} occurrence(s).`,
      action: 'redact',
    });
  }

  return {
    redacted,
    summary: { count: totalCount, categories },
    findings,
  };
}

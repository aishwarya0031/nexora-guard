import { scanForPromptInjection } from '../guardrails.mjs';

/**
 * Pluggable content scanner interface for prompt-injection / untrusted-content defense.
 *
 * Security boundary note:
 * - Deterministic controls (fail-closed permissions, single-use human approvals,
 *   upstream tool pinning, least-privilege DB roles, and tamper-evident audit logs)
 *   are the PRIMARY security boundary.
 * - Content scanners (default regex heuristic or optional external classifier) are
 *   defense-in-depth signals only.
 *
 * @typedef {{
 *   name: string;
 *   scan: (payload: unknown, source: 'args' | 'output') => Promise<import('../types.d.ts').GuardrailFinding[]> | import('../types.d.ts').GuardrailFinding[];
 * }} ContentScanner
 */

/**
 * Default fast regex/obfuscation scanner wrapping `guardrails.mjs`.
 * @returns {ContentScanner}
 */
export function createRegexScanner() {
  return {
    name: 'regex',
    scan(payload, source) {
      return scanForPromptInjection(payload, source);
    },
  };
}

/**
 * Safely serializes an unknown payload to text for external classifier inspection.
 * @param {unknown} payload
 * @param {number} maxChars
 */
function toScannableText(payload, maxChars = 16_000) {
  if (typeof payload === 'string') return payload.slice(0, maxChars);
  try {
    return JSON.stringify(payload ?? '').slice(0, maxChars);
  } catch {
    return String(payload ?? '').slice(0, maxChars);
  }
}

/**
 * Optional HTTP external-classifier adapter (e.g., ProtectAI DeBERTa, Llama Guard,
 * internal microservice). Supports configurable timeout and per-policy fail-closed
 * or fail-open behavior.
 *
 * @param {{
 *   url: string;
 *   timeoutMs?: number;
 *   failMode?: 'closed' | 'open';
 *   threshold?: number;
 *   apiKey?: string;
 *   headers?: Record<string, string>;
 *   maxTextChars?: number;
 *   fetchFn?: typeof fetch;
 * }} opts
 * @returns {ContentScanner}
 */
export function createExternalClassifierScanner(opts) {
  const parsed = new URL(String(opts.url || ''));
  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw new Error(`External classifier URL must use http: or https: (got ${parsed.protocol})`);
  }
  const timeoutMs = Math.max(Number(opts.timeoutMs) || 2000, 50);
  const failMode = opts.failMode === 'open' ? 'open' : 'closed';
  const threshold = Number.isFinite(opts.threshold) ? Number(opts.threshold) : 0.7;
  const maxTextChars = Math.max(Number(opts.maxTextChars) || 16_000, 256);
  const fetchFn = opts.fetchFn || globalThis.fetch;

  return {
    name: 'external_classifier',
    async scan(payload, source) {
      const text = toScannableText(payload, maxTextChars);
      const controller = new AbortController();
      const timer = setTimeout(
        () => controller.abort(new DOMException('Classifier request timed out', 'TimeoutError')),
        timeoutMs
      );
      try {
        const res = await fetchFn(parsed.toString(), {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...(opts.apiKey ? { Authorization: `Bearer ${opts.apiKey}` } : {}),
            ...(opts.headers || {}),
          },
          body: JSON.stringify({ text, source }),
          signal: controller.signal,
        });
        if (!res.ok) {
          throw new Error(`HTTP ${res.status}`);
        }
        const data = /** @type {any} */ (await res.json());
        if (Array.isArray(data?.findings)) {
          return data.findings.map((f) => ({
            ruleId: String(f.ruleId || 'CLASSIFIER_FLAG'),
            severity: /** @type {import('../types.d.ts').RiskLevel} */ (String(f.severity || 'high')),
            action: f.action === 'flag' ? 'flag' : 'quarantine',
            source,
            message: String(f.message || 'External classifier flagged untrusted content').slice(0, 240),
            excerpt: '[REDACTED_CLASSIFIER_EXCERPT]',
          }));
        }
        const score = typeof data?.score === 'number' ? data.score : null;
        const flagged = Boolean(data?.flagged === true || (score !== null && score >= threshold));
        if (!flagged) return [];
        const sev = /** @type {import('../types.d.ts').RiskLevel} */ (
          ['low', 'medium', 'high', 'critical'].includes(data?.severity) ? data.severity : 'critical'
        );
        return [
          {
            ruleId: String(data?.ruleId || 'CLASSIFIER_INJECTION_DETECTED'),
            severity: sev,
            action: data?.action === 'flag' ? 'flag' : 'quarantine',
            source,
            message: String(
              data?.message ||
                `External classifier flagged content${score !== null ? ` (score=${score.toFixed(2)})` : ''}.`
            ).slice(0, 240),
            excerpt: '[REDACTED_CLASSIFIER_EXCERPT]',
          },
        ];
      } catch (err) {
        if (failMode === 'open') {
          return [
            {
              ruleId: 'CLASSIFIER_UNAVAILABLE_OPEN',
              severity: 'low',
              action: 'flag',
              source,
              message: `External classifier unavailable (fail-open): ${err instanceof Error ? err.message.slice(0, 120) : 'error'}`,
              excerpt: '',
            },
          ];
        }
        return [
          {
            ruleId: 'CLASSIFIER_UNAVAILABLE_CLOSED',
            severity: 'critical',
            action: 'quarantine',
            source,
            message: `External classifier unavailable (fail-closed): ${err instanceof Error ? err.message.slice(0, 120) : 'error'}`,
            excerpt: '',
          },
        ];
      } finally {
        clearTimeout(timer);
      }
    },
  };
}

/**
 * Composes multiple scanners sequentially (fast regex first, optional classifiers after).
 * @param {ContentScanner[]} scanners
 * @returns {ContentScanner}
 */
export function createCompositeScanner(scanners) {
  return {
    name: `composite(${scanners.map((s) => s.name).join('+')})`,
    async scan(payload, source) {
      const merged = [];
      for (const s of scanners) {
        const out = await s.scan(payload, source);
        if (Array.isArray(out) && out.length > 0) {
          merged.push(...out);
        }
      }
      return merged;
    },
  };
}

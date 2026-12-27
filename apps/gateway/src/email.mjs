import crypto from 'node:crypto';

/**
 * Pluggable transactional email sender supporting `console` (dev default),
 * `resend` (HTTP API), and `smtp` (injectable transport adapter).
 *
 * Security invariant:
 * - The console driver NEVER logs tokens, verification links, reset links, or
 *   invitation links — only messageId, recipient domain, template, and subject.
 *
 * @param {{
 *   driver?: string;
 *   from?: string;
 *   resendApiKey?: string;
 *   smtpUrl?: string;
 *   smtpTransport?: (msg: { from: string; to: string; subject: string; text: string; html?: string }) => Promise<{ id?: string }>;
 *   fetchFn?: typeof fetch;
 *   logFn?: (line: string) => void;
 * }} [config]
 */
export function createEmailSender(config = {}) {
  const driver = String(config.driver || 'console').trim().toLowerCase();
  const from = String(config.from || 'NEXORA GUARD <no-reply@nexora-guard.local>').trim();
  const fetchFn = config.fetchFn || globalThis.fetch;
  const logFn = config.logFn || ((line) => console.log(line));

  if (!['console', 'resend', 'smtp'].includes(driver)) {
    throw new Error(`Unsupported EMAIL_DRIVER '${driver}': expected console, resend, or smtp`);
  }

  return {
    driver,
    from,
    /**
     * @param {{ to: string; subject: string; template: string; text: string; html?: string }} msg
     */
    async send(msg) {
      const id = `msg_${crypto.randomUUID()}`;
      if (driver === 'console') {
        const domain = String(msg.to || '').includes('@') ? String(msg.to).split('@')[1] : 'unknown';
        // Never emit msg.text or msg.html because they may contain single-use tokens/URLs.
        logFn(
          JSON.stringify({
            level: 'info',
            event: 'email_console_dispatched',
            messageId: id,
            template: msg.template,
            recipientDomain: domain,
            subject: msg.subject,
          })
        );
        return { id, driver: 'console' };
      }

      if (driver === 'resend') {
        if (!config.resendApiKey) {
          throw new Error('RESEND_API_KEY is required when EMAIL_DRIVER=resend');
        }
        const res = await fetchFn('https://api.resend.com/emails', {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${config.resendApiKey}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            from,
            to: [msg.to],
            subject: msg.subject,
            text: msg.text,
            ...(msg.html ? { html: msg.html } : {}),
          }),
          signal: AbortSignal.timeout(8000),
        });
        if (!res.ok) {
          throw new Error(`Resend email delivery failed: HTTP ${res.status}`);
        }
        const body = await res.json().catch(() => ({}));
        return { id: String(body?.id || id), driver: 'resend' };
      }

      // SMTP driver (requires injectable transport or external relay adapter)
      if (config.smtpTransport) {
        const out = await config.smtpTransport({
          from,
          to: msg.to,
          subject: msg.subject,
          text: msg.text,
          html: msg.html,
        });
        return { id: String(out?.id || id), driver: 'smtp' };
      }
      throw new Error(
        'EMAIL_DRIVER=smtp requires an SMTP transport adapter (use EMAIL_DRIVER=resend for zero-dependency HTTP delivery or EMAIL_DRIVER=console for local dev).'
      );
    },
  };
}

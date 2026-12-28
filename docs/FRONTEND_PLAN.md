# NEXORA GUARD: Frontend Audit and Antigravity Plan

Audit of `aishwarya0031/nexora-guard` at commit `3e8e164`, 28 December 2026. Planning only; no repository code was changed.

**How this was checked:** I read the `apps/web` source, built it, and screenshotted selected public and console pages at 1440 px and 390 px. Console screenshots used mock API data. I did not run the real gateway or the test suites. All paths below are under `apps/web/` unless noted. `apps/dashboard` is the legacy UI and should not be touched.

## 1. Executive assessment

The foundation is good: Next.js 15, React Query, shared tokens, a small primitive set, honest security copy and a clear three-signal colour idea. It does not need a rewrite. It looks unfinished mainly because of one styling defect, thin shared components and developer-facing presentation.

**The biggest finding:** most translucent colour styles do not exist in the built CSS. `tailwind.config.ts` maps colours to hex CSS variables (`'var(--allow)'`), so Tailwind 3 cannot apply `/10`, `/40` or `/90`. Classes such as `bg-allow/10`, `border-line/70` and `bg-bg/90` are silently dropped, about 140 usages. The results:

- Borders fall back to a near-white default (the harsh boxes on Approvals, heatmap and sidebar).
- Badges, alerts, the risk heatmap and active states have no tint.
- The sticky headers have no background.

Fix this first. Judge the design again afterwards, because every screen will change.

| Area | Rating | Main reason |
| --- | --- | --- |
| Landing page | 5/10 | Clear message, but flat, repetitive sections and an unreadable hero on phones |
| Product pages | 3/10 | Very thin; placeholder contact address |
| Authentication | 5/10 | Works, but plain and written for developers |
| Console | 4/10 | Broken colours, raw tables, weak error states |
| Responsive | 3/10 | No marketing menu on phones |
| Accessibility | 5/10 | Good labels and focus styles; dialogs and drawer incomplete |

## 2. Visual direction: “The Checkpoint”

Every agent action stops at a gate, gets a verdict and leaves a receipt. Use that in the hero, logo, empty states, approval screen and audit chain.

**Rules**

1. Teal, amber and red mean **allow, review, block** only.
2. Primary buttons become off-white (`#EAF2F8` with dark text), so teal stops meaning both “click me” and “allowed”.
3. Depth comes from surface steps and hairlines. No neon glows, glassmorphism or stock shield art.
4. Monospace is for IDs, hashes and tool names, not for labels or decoration.

**Tokens**

| Token | Value |
| --- | --- |
| Surfaces | bg `#070B10`, panel `#0D141C`, raised `#131C26` |
| Borders | subtle `#1C2835`, default `#2B3A4A`, control `#56708A` |
| Text | `#EAF2F8`, muted `#8FA3B5` |
| Signals | `#2DE2B1`, `#F5B544`, `#FF5C6C` |
| Type scale | 12, 13, 14, 16, 20, 24, 32, 48, 64 px |
| Spacing | 4 px base; 16 and 24 in console, 96 to 128 between landing sections |
| Radius | 6 controls, 10 cards, 16 marketing panels |
| Shadow | popovers, drawers and dialogs only |
| Icons | Lucide, 16 px console, 20 px marketing, one stroke width |

Keep Space Grotesk, Inter and JetBrains Mono. Stay dark-only for now.

**Logo.** A logo already exists (`components/Logo.tsx`, `brand/`): a shield, an N and a teal dot. The dot-in-the-gap idea is distinctive; the shield is generic. Explore three marks that keep the gapped N and replace the shield with a gate or rounded-square frame. Choose one, then export SVG, PNG, ICO and a PNG social image. Check that the name and mark are not already in use. `Logo.tsx` also repeats the gradient ID `ng-logo-grad`; use `useId()`.

## 3. Page-by-page audit

### Landing: `app/(marketing)/page.tsx`, `layout.tsx`, `components/marketing/*`

- **Critical:** the nav is `hidden md:flex` with no menu button, so phone users lose five links.
- **High:** `HeroGate.tsx` scales a 720 px SVG to phone width, leaving unreadable text. Build a vertical variant.
- **High:** the story is told three times with similar cards (hero, `ScrollStory`, feature grid). There is no console preview and no closing call to action.
- **Medium:** `ScrollStory` repeats each stage name in the pill and heading. Its only animation is two connector lines.
- **Medium:** the hero loops forever with no pause control. The blocked and review lanes are hard to follow.
- **Medium:** the `verifyAuditChainStreaming() → valid: true` label and sample hashes are static. Mark the block as an illustration.

New order: hero, the risk (one injected instruction), interactive gate simulator, Intercept / Decide / Prove, real console screenshots, controls as a bento grid, honest limitations with the measured numbers, closing CTA, full footer.

### Product pages

| Page | Findings | Change |
| --- | --- | --- |
| Features (`/how-it-works`) | Reuses two landing components; no page of its own substance | Add a pipeline diagram and one section per existing control. Do not add a second features route |
| Security | Good honest content; says Stripe billing is “planned Phase 4” while the README says it is implemented and tested with mocks | Correct the line; add threat model link and table of contents |
| Pricing | Visibly says “Placeholder tier” | Keep it honest: “Self-hosted: free” and “Managed: not yet available”. Invent no prices |
| Docs | Three cards, no copy buttons or side navigation | Add both, plus links to the real files in `docs/` |
| Contact | **Critical before launch:** `security@nexora-guard.example` cannot receive mail | Use a real address or GitHub Issues only |
| All | One shared page title; no `not-found.tsx`, sitemap or robots; SVG social image often fails to preview | Add per-page metadata, these files and a PNG social image |

### Authentication: `app/(auth)/*`

- **High:** copy exposes internals (`ALLOW_SELF_SIGNUP=true`, HttpOnly cookie notes). Keep server errors, but write for users.
- **Medium:** add a split layout on desktop (form plus a quiet gate illustration), password show/hide, a length hint and a spinner in buttons.
- **Medium:** forgot, reset, invite and verify pages put a `Button` inside a `Link`. Style the link as a button instead.
- **Low:** registration can be grouped as “You” and “Organization” without changing the single request.

### Console shell: `components/app/AppShell.tsx`

- **High:** nine flat nav items. Group them: Monitor (Overview, Activity, Sessions), Control (Approvals, Agents, Policies, Tools), Govern (Audit, Settings).
- **High:** the mobile drawer and command palette have no focus trap or focus return; the drawer has no dialog role; the palette has no arrow-key selection.
- **Medium:** the time range shows on every page but only affects some. It is also hidden on phones.
- **Medium:** show `Ctrl K` outside macOS instead of `⌘K`. Replace native selects with styled menus.

### Console pages: `app/(app)/app/*`

| Screen | Findings | Change |
| --- | --- | --- |
| Overview (`page.tsx`) | A failed metrics call shows zeros; dev labels (`/api/metrics`, `SSE live`); heatmap silently capped at 6 × 6; one bar dwarfs the rest | Error state; “Needs attention” strip first; horizontal decision bar with a text table; state the cap |
| Approvals | **Critical:** “Expires” shows `0s ago` for future times (`formatRelative` in `lib/utils.ts`) | Countdown; request detail as a “receipt”; sticky action bar; on phones list then detail |
| Agents | **High:** Rotate runs at once and breaks the old key | Confirm dialog; one-time key modal; row menu; search |
| Policies | Simulator and rule form stacked; revoke is one click; no error state | Tabs: Rules, Simulator, Templates; confirm revoke and template apply |
| Tools | Three similar tables; no error state | Put “needs review” first with old and new description side by side |
| Sessions | Plain list; errors look like empty results | Event timeline with verdict rail; error state |
| Audit | **Critical:** a failed load says “No audit entries”; export holds only the loaded 200 rows without saying so | Error state; label the export limit; copy hash; entry detail drawer |
| Activity | Dense table, no detail view | Sticky header, row drawer, clear filters |
| Settings | One long page; webhook delete and revoke-all have no confirmation | Tabs: Members, Webhooks, My sessions; confirmations; error states |
| Onboarding | Steps can be skipped by clicking; token has no copy button | Proper stepper, copy button, success screen. Label the dry run as a simulation |

**Critical, organization switching:** the live event stream (`hooks/useEventStream.ts`) connects once, and `liveEvents` in `AppContext.tsx` is never cleared. The gateway fixes the tenant when the stream connects, so after switching organizations the feed keeps showing the previous one. Reconnect the stream and clear the list when the active tenant changes.

## 4. Files to modify

| Purpose | Files |
| --- | --- |
| Tokens | `tailwind.config.ts`, `app/tokens.css`, `app/globals.css` |
| Primitives | `components/ui/primitives.tsx` (extend); add `Dialog`, `Drawer`, `Tabs`, `Menu`, `DataTable`, `EmptyState`, `ErrorState`, `PageHeader`, `StatCard`, `CopyButton` in `components/ui/` |
| Shell and state | `components/app/AppShell.tsx`, `AppContext.tsx`, `hooks/useEventStream.ts`, `components/Providers.tsx`, `lib/utils.ts` |
| Marketing | `app/(marketing)/**`, `components/marketing/**`, `app/layout.tsx` |
| Auth | `app/(auth)/**` |
| Console | `app/(app)/app/**` |
| Brand | `components/Logo.tsx`, `public/`, `../../brand/` |

**Do not change:** `lib/api.ts`, `lib/server-auth.ts`, `middleware.ts`, rewrites and `compress: false` in `next.config.mjs`, `apps/gateway`, `infra`.

## 5. Roadmap

| Stage | Priority | Work | Done when |
| --- | --- | --- | --- |
| 0 | Critical | Colour tokens, expiry time, tenant stream, false empty or zero states, mobile menu | Tinted classes appear in built CSS; each bug verified fixed |
| 1 | High | Primitives, confirmations, accessible dialogs | No page defines its own dialog or table styles |
| 2 | High | Logo, landing page, hero | Readable at 390 px; reduced motion works |
| 3 | High | Shell, Overview, Approvals | Keyboard-only approval works |
| 4 | Medium | Other console pages and auth | Every list has loading, empty and error states |
| 5 | Medium | Product pages, metadata, contact | No placeholders or internal wording |
| 6 | Low | Motion polish, performance, visual QA | Targets in sections 6 and 7 met |

Stages 0 to 3 give most of the visible gain.

## 6. Animation specification

Timings: 120 ms hover and press, 200 ms menus and tabs, 280 ms drawers and dialogs, 500 ms marketing reveals. Easing `cubic-bezier(0.2, 0.8, 0.2, 1)`. Animate transform and opacity only.

| Element | Behaviour |
| --- | --- |
| Hero gate | One 8 s sequence: packet travels, gate reads it, verdict stamps, receipt drops into the chain. Pause button; stops when off screen |
| Simulator | Choosing a call replays its path; verdict then reason then audit line, 80 ms apart |
| Scroll story | Sticky visual with three steps on desktop; simple stacked reveals on phones |
| Buttons | Press scale 0.98; spinner keeps the button width |
| Sidebar | Active indicator slides between items |
| Live rows | Fade and 8 px slide, one-time tint in the verdict colour; no list reshuffle while hovered |
| Approval resolved | Verdict stamp, row collapses, next item gets focus |
| Charts | Grow once on first load, not on each 15 s refetch |
| Loading | Skeletons shaped like the final layout |

Use GSAP on marketing pages only. `framer-motion` is installed but unused; use it with `LazyMotion` for console presence and layout animation. Under `prefers-reduced-motion`, show final states.

## 7. Responsive and accessibility

- Test 360, 390, 768, 1024, 1440 and 1920 px.
- Below 768: cards replace wide tables; filters open in a sheet; approval actions stick to the bottom; touch targets 44 px.
- 768 to 1023: icon rail sidebar and two-column stats.
- 1024 and up: full sidebar and split views.
- Add a skip link, `aria-current` on nav, `aria-pressed` on toggles and filters.
- Verdicts need text or an icon as well as colour, including the heatmap.
- Control borders need 3:1 contrast; the current `#2B3A4A` is about 1.7:1.
- Error toasts stay until dismissed and use `role="alert"`.
- Do not let single-key J and K shortcuts act while a dialog is open.

Performance targets on the production build: LCP under 2.5 s, CLS under 0.1, INP under 200 ms. These have not been measured. Lazy-load Recharts and the marketing animations.

## 8. Technical risks

| Risk | Protection |
| --- | --- |
| The colour fix changes every screen | Do it alone and compare screenshots before and after |
| New contrast failures once tints appear | Run the axe tests after stage 0 |
| Playwright tests depend on text | Keep “Work email”, “Password”, “Sign in”, “Security Overview”, “Approval Inbox”, “Audit & Integrity”, “Verify chain”, “Sign out”, “Verified intact” |
| Reconnecting the stream creates duplicates | Close the old connection first; key events by ID |
| New dialogs trigger actions twice | Reuse the existing mutations; disable while pending |
| UI suggests data the API does not provide | No trend lines or deltas: `/api/metrics` returns totals only |
| Sensitive data in new drawers | Show only the redacted fields; never store one-time keys |
| Marketing overclaims | Keep the 0/75 BIPIA disclaimer; no certifications or customer logos |

## 9. Antigravity master prompt

Save this document in the repo as `docs/FRONTEND_PLAN.md`, then paste the prompt.

```text
You are upgrading the NEXORA GUARD web app (apps/web: Next.js 15, React 19,
Tailwind 3, React Query, GSAP, framer-motion) into a polished enterprise SaaS
frontend. Read docs/FRONTEND_PLAN.md and every file you will change first.
If the plan and the code disagree, tell me before editing.

HARD RULES
- Edit apps/web and brand/ only. Never touch apps/gateway, apps/dashboard, infra.
- Do not change lib/api.ts, lib/server-auth.ts, middleware.ts, the /gw rewrite,
  compress:false, routes, API paths, payloads, roles or CSRF behaviour.
- No invented features, metrics, prices, customers or certifications. Keep the
  prompt-injection limitation disclaimer.
- No rewrites. Extend existing components. Ask before adding a dependency.
- Keep the text used by e2e tests: Work email, Password, Sign in, Security
  Overview, Approval Inbox, Audit & Integrity, Verify chain, Sign out,
  Verified intact.
- Keep visual commits separate from behaviour fixes.

WORK ONE STAGE AT A TIME. After each: run npm run typecheck, npm run lint,
npm run build and npm run test:e2e in apps/web, report results (including
skipped tests), list changed files, show screenshots at 390 and 1440, then STOP
and wait for my approval.

STAGE 0: defects
1. Add RGB channel variables and map Tailwind colours as
   rgb(var(--x-rgb) / <alpha-value>). Keep the hex variables. Verify
   bg-allow/10 and border-line/70 exist in the built CSS.
2. formatRelative must handle future times ("in 4m"; "expired" for past expiry).
3. On active tenant change, close and reopen the event stream and clear
   liveEvents.
4. Overview, Audit, Policies, Sessions, Tools, Settings: show an error state with
   retry, never zeros or "no data" when a request failed.
5. Add an accessible mobile menu to the marketing header.

STAGE 1: design system
Apply the plan's section 2 tokens. Primary buttons are off-white; teal, amber and
red mean allow, review and block only. Build Dialog (focus trap, Escape, focus
return), Drawer, Tabs, Menu, DataTable, EmptyState, ErrorState, PageHeader,
StatCard, CopyButton. Add confirmations for rotate key, revoke rule, apply
template, delete webhook and revoke all sessions.

STAGE 2: brand and landing
Show me three SVG logo options before replacing the logo (gapped N and teal dot,
no generic shield). Then rebuild the landing page in the plan's section order,
with a separate vertical hero for phones, a pause control and reduced-motion
final states.

STAGE 3: console core
Grouped sidebar (Monitor, Control, Govern), accessible command palette, Overview
with needs-attention strip and accessible decision chart, Approvals with expiry
countdown, receipt-style detail, sticky actions and mobile list-to-detail.

STAGE 4: remaining console and auth, following section 3.

STAGE 5: product pages, per-page metadata, not-found, sitemap, robots, PNG
social image. Ask me for a real contact address; do not make one up.

STAGE 6: apply sections 6 and 7, run axe on public AND signed-in pages, measure
performance and report actual numbers.

Start with Stage 0 only.
```

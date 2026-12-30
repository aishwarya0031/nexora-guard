import type { Metadata } from 'next';
import '@fontsource/space-grotesk/500.css';
import '@fontsource/space-grotesk/600.css';
import '@fontsource/space-grotesk/700.css';
import '@fontsource/inter/400.css';
import '@fontsource/inter/500.css';
import '@fontsource/inter/600.css';
import '@fontsource/jetbrains-mono/400.css';
import '@fontsource/jetbrains-mono/500.css';
import './globals.css';
import { Providers } from '@/components/Providers';

const SITE_URL = process.env.NEXT_PUBLIC_SITE_URL ?? 'http://localhost:3000';
const DEFAULT_TITLE = 'NEXORA GUARD — Control what your AI agents can do.';
const DEFAULT_DESC =
  'Deterministic MCP security gateway: fail-closed permissions, human approvals for risky actions, tool pinning on remote /mcp, tenant isolation, and tamper-evident audit chains.';

export const metadata: Metadata = {
  metadataBase: new URL(SITE_URL),
  title: {
    default: DEFAULT_TITLE,
    template: '%s — NEXORA GUARD',
  },
  description: DEFAULT_DESC,
  icons: { icon: '/favicon.svg' },
  openGraph: {
    type: 'website',
    siteName: 'NEXORA GUARD',
    title: DEFAULT_TITLE,
    description: DEFAULT_DESC,
    images: [
      {
        url: '/og-image.png',
        width: 1200,
        height: 630,
        alt: 'NEXORA GUARD — Control what your AI agents can do.',
      },
    ],
  },
  twitter: {
    card: 'summary_large_image',
    title: DEFAULT_TITLE,
    description: DEFAULT_DESC,
    images: ['/og-image.png'],
  },
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body className="min-h-screen bg-bg text-ink font-body">
        <Providers>{children}</Providers>
      </body>
    </html>
  );
}

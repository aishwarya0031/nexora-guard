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

export const metadata: Metadata = {
  metadataBase: new URL(process.env.NEXT_PUBLIC_SITE_URL ?? 'http://localhost:3000'),
  title: 'NEXORA GUARD — Control what your AI agents can do.',
  description:
    'Deterministic MCP security gateway: fail-closed permissions, human approvals for risky actions, tool pinning, tenant isolation, and tamper-evident audit chains.',
  icons: { icon: '/favicon.svg' },
  openGraph: {
    title: 'NEXORA GUARD',
    description: 'Control what your AI agents can do.',
    images: [{ url: '/og-image.svg', width: 1200, height: 630 }],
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

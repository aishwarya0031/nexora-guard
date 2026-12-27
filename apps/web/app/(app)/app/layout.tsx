import { redirect } from 'next/navigation';
import { getServerSession } from '@/lib/server-auth';
import { AppShell } from '@/components/app/AppShell';

export const dynamic = 'force-dynamic';

export default async function AppLayout({ children }: { children: React.ReactNode }) {
  const session = await getServerSession();
  if (!session) {
    redirect('/login');
  }
  return <AppShell initialSession={session}>{children}</AppShell>;
}

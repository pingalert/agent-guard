import type { Metadata } from 'next';
import { notFound } from 'next/navigation';
import './design-page.css';
import { designPageEnabled } from './enabled';
import { DesignShowcase } from './showcase';

export const metadata: Metadata = { title: 'Design system', robots: { index: false, follow: false } };

/** The visual approval page: tokens, components and three key screens from fixture data. 404 unless enabled. */
export default function DesignPage() {
  if (!designPageEnabled()) notFound();
  return <DesignShowcase />;
}

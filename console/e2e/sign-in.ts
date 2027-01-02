import type { Page } from '@playwright/test';

export type Persona = 'Avery Stone' | 'Priya Nair' | 'Olivia Park' | 'Sam Okafor' | 'Jordan Vale' | 'Morgan Ellis' | 'Taylor Reed';

export async function signInAs(page: Page, person: Persona): Promise<void> {
  await page.getByRole('button', { name: new RegExp(`^${person}\\b`) }).click();
}

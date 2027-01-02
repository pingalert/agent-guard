import { type Browser, type Locator, type Page, expect, test } from '@playwright/test';
import { approveHere, capture, expectStays, field, fillAll, openAs, railChildren, requestPath, skipUsedUp } from './browser';
import {
  AUDITOR, COPY, CR_CHECKER, HOOK_SECRET, HOOK_TYPE, ISSUER_LIFETIMES, REGISTRY, REVIEW_BOT, SECOND_ADMIN, SEED_CONNECTOR, SEED_HOOK, SEED_ISSUER,
  SEED_PIN, SEED_PLANES, SEED_SERVER, SETUP_ADMIN, SETUP_RAIL, TOOL_ARGUMENTS, TOOL_ENVIRONMENT, TOOL_MAKER, TOOL_OWNER, TOOL_SCHEMA, freshStack,
  pastedValue, runRecords,
} from './journey';

// Set up after the first run: tools and their approval by a second person, MCP servers, event subscriptions, connectors,
// trusted issuers and data planes. Every record made here is named after the run, so the file can run again on one stack.
test.skip(process.env.CONSOLE_E2E_LOCAL_IDP !== '1', 'Requires the local stack and its test identity provider');

const region = (page: Page, name: string) => page.getByRole('region', { name, exact: true });
const button = (scope: Page | Locator, name: string) => scope.getByRole('button', { name, exact: true });
const dialog = (page: Page, name: string) => page.getByRole('dialog', { name, exact: true });
const link = (scope: Page | Locator, name: string) => scope.getByRole('link', { name, exact: true });
const table = (page: Page, caption: string) => page.getByRole('table', { name: caption, exact: true });
const formOf = (page: Page, name: string) => page.getByRole('form', { name, exact: true });
const heading = (page: Page, name: string) => page.getByRole('heading', { level: 1, name, exact: true });
const notice = (page: Page, text: string) => page.getByRole('status').filter({ hasText: text });
const alert = (page: Page, text: string) => page.getByRole('alert').filter({ hasText: text });
const pathOf = (page: Page) => new URL(page.url()).pathname;
/** One fact of a review table: what is stored now, what is proposed, and what changes. */
const fact = (page: Page, caption: string, name: string) => table(page, caption).getByRole('row')
  .filter({ has: page.getByRole('rowheader', { name, exact: true }) }).getByRole('cell');

async function expectDenied(page: Page, capability: string) {
  await expect(page.getByText(COPY.denied.text)).toBeVisible();
  await expect(page.locator('code').getByText(capability, { exact: true })).toBeVisible();
}

/** Registers a tool from the list; leaves the page on the notice. */
async function registerTool(page: Page, name: string, shots: boolean, refused: string[]) {
  await link(page, COPY.newTool.text).click();
  await expect(heading(page, COPY.newTool.text)).toBeVisible();
  const form = formOf(page, COPY.registerToolForm.text);
  await fillAll(form, { Name: name, Description: 'Reads one file for a journey check.' });
  if (shots) await capture(page, 'tool-new', { refused });
  await button(form, COPY.registerTool.text).click();
  const registering = dialog(page, COPY.registerToolTitle.text);
  await expect(registering).toContainText(name);
  if (shots) await capture(page, 'tool-register-dialog', { refused });
  await button(registering, COPY.registerTool.text).click();
  await expect(notice(page, COPY.toolRegistered.text)).toBeVisible();
  if (shots) await capture(page, 'tool-registered', { refused });
}

/** From the notice of a new tool, adds its first version in the lowest class; leaves the page on the notice. */
async function addVersion(page: Page, shots: boolean, refused: string[]) {
  await link(page, COPY.firstVersion.text).click();
  await expect(heading(page, COPY.newVersionHeading.text)).toBeVisible();
  const form = formOf(page, COPY.addVersionForm.text);
  await fillAll(form, { 'Argument schema': TOOL_SCHEMA });
  await form.getByRole('combobox', { name: 'Base risk', exact: true }).selectOption({ label: 'Low' });
  await form.getByRole('combobox', { name: 'Reversibility', exact: true }).selectOption({ label: 'Reversible' });
  await form.getByRole('group', { name: 'Environments', exact: true }).getByRole('checkbox', { name: TOOL_ENVIRONMENT, exact: true }).check();
  if (shots) await capture(page, 'tool-version-new', { refused });
  await button(form, COPY.addVersion.text).click();
  const adding = dialog(page, COPY.addVersionTitle.text);
  await expect(adding).toBeVisible();
  if (shots) await capture(page, 'tool-version-dialog', { refused });
  await button(adding, COPY.addVersion.text).click();
  await expect(notice(page, 'Version 1 added.')).toBeVisible();
  if (shots) await capture(page, 'tool-version-added', { refused });
  await link(page, 'Open version 1 to request approval').click();
}

/** On the tool's page, deletes it. */
async function deleteTool(page: Page, name: string, shots: boolean, refused: string[]) {
  await button(region(page, COPY.deleteToolPanel.text), COPY.deleteTool.text).click();
  const deleting = dialog(page, COPY.deleteToolTitle.text);
  await expect(deleting).toContainText(name);
  if (shots) await capture(page, 'tool-delete-dialog', { refused });
  await button(deleting, COPY.deleteTool.text).click();
  await expect(notice(page, COPY.toolDeleted.text)).toBeVisible();
  if (shots) await capture(page, 'tool-deleted', { refused });
}

test('a tool is registered and its class and attributes approved by a second person', async ({ browser }) => {
  test.setTimeout(300_000);
  const { tool } = runRecords(Date.now());
  const O = await openAs(browser, TOOL_MAKER, '/setup/tools');
  const { page, refused } = O;
  await expect(heading(page, COPY.toolsHeading.text)).toBeVisible();
  await expect(link(table(page, COPY.toolsHeading.text), SEED_PIN.tool)).toBeVisible();
  await capture(page, 'tools-list', { refused });
  await registerTool(page, tool, true, refused);
  await addVersion(page, true, refused);

  // The lowest class lowers the tool's risk, so the version is held at the highest until a second person approves it.
  await expect(heading(page, `${tool} version 1`)).toBeVisible();
  const versionPath = pathOf(page);
  await expect(field(page, COPY.classRegion.text, 'State')).toHaveText(COPY.classWaiting.text);
  await expect(page.getByText(COPY.heldClass.text)).toBeVisible();
  await expect(page.getByText(COPY.attributesUnset.text)).toBeVisible();
  const checking = region(page, COPY.checkRegion.text);
  await checking.getByRole('textbox', { name: 'Arguments', exact: true }).fill(TOOL_ARGUMENTS);
  await button(checking, 'Check').click();
  await expect(notice(page, COPY.argumentsAccepted.text)).toBeVisible();
  await capture(page, 'tool-version-waiting', { refused });

  await button(page, COPY.requestApproval.text).click();
  const asking = dialog(page, COPY.requestApprovalTitle.text);
  await expect(asking).toContainText('low risk and reversible');
  await capture(page, 'tool-class-dialog', { refused });
  await button(asking, COPY.requestApproval.text).click();
  const classSent = notice(page, COPY.classSent.text);
  await expectStays(page, classSent);
  await expect(button(page, COPY.requestApproval.text)).toHaveCount(0);
  await capture(page, 'tool-class-sent', { refused });
  const classPath = await requestPath(classSent);

  const M = await openAs(browser, CR_CHECKER, classPath);
  await expect(field(M.page, COPY.classKind.text, 'Requested by')).toContainText(TOOL_MAKER);
  await expect(field(M.page, COPY.whatChanges.text, 'Tool')).toHaveText(tool);
  await expect(field(M.page, COPY.whatChanges.text, 'Base risk')).toHaveText('Low');
  await expect(field(M.page, COPY.whatChanges.text, 'Reversibility')).toHaveText('Reversible');
  await expect(region(M.page, COPY.classPanel.text)).toBeVisible();
  await expect(region(M.page, COPY.pinnedPanel.text)).toHaveCount(0);
  await capture(M.page, 'change-request-tool-class', { refused: M.refused });
  await approveHere(M.page, COPY.classKind.text);

  await page.goto(versionPath);
  await expect(field(page, COPY.classRegion.text, 'State')).toHaveText(COPY.classApproved.text);
  await expect(field(page, COPY.classRegion.text, 'Approved by')).toContainText(CR_CHECKER);
  await expect(page.getByText(COPY.heldClass.text)).toHaveCount(0);
  await capture(page, 'tool-version-approved', { refused });

  // The first attributes: nothing is stored yet, so every fact is new to the approver.
  const attributes = formOf(page, COPY.attributesForm.text);
  const does = attributes.getByRole('group', { name: COPY.whatACallDoes.text, exact: true });
  await attributes.getByRole('combobox', { name: 'Output classification', exact: true }).selectOption({ label: 'Confidential' });
  await does.getByRole('checkbox', { name: 'Reads private data', exact: true }).setChecked(true);
  await does.getByRole('checkbox', { name: 'Takes in untrusted content', exact: true }).setChecked(false);
  await does.getByRole('checkbox', { name: 'Sends data outside the organisation', exact: true }).setChecked(false);
  await button(attributes, COPY.sendForApproval.text).click();
  const sending = dialog(page, COPY.attributesTitle.text);
  await expect(sending).toBeVisible();
  await capture(page, 'tool-attributes-dialog', { refused });
  await button(sending, COPY.sendForApproval.text).click();
  const attributesSent = notice(page, COPY.classSent.text);
  await expectStays(page, attributesSent);
  await capture(page, 'tool-attributes-sent', { refused });

  await M.page.goto(await requestPath(attributesSent));
  await expect(field(M.page, COPY.nowAndProposed.text, COPY.storedRevision.text)).toHaveText('None');
  await expect(fact(M.page, COPY.attributesTable.text, 'Output classification')).toHaveText(['None', 'Confidential', 'New']);
  await capture(M.page, 'change-request-tool-attributes', { refused: M.refused });
  await approveHere(M.page, COPY.attributesKind.text);

  // A second change shows the approver what is stored beside what is proposed.
  await page.goto(versionPath);
  await expect(field(page, COPY.attributesRegion.text, 'Output classification')).toHaveText('Confidential');
  await expect(page.getByText(COPY.attributesUnset.text)).toHaveCount(0);
  await attributes.getByRole('combobox', { name: 'Output classification', exact: true }).selectOption({ label: 'Internal' });
  await button(attributes, COPY.sendForApproval.text).click();
  await button(sending, COPY.sendForApproval.text).click();
  await expect(attributesSent).toBeVisible();
  await M.page.goto(await requestPath(attributesSent));
  await expect(fact(M.page, COPY.attributesTable.text, 'Output classification')).toHaveText(['Confidential', 'Internal', 'Changed']);
  await expect(fact(M.page, COPY.attributesTable.text, 'Reads private data')).toHaveText(['Yes', 'Yes', 'Same']);
  await capture(M.page, 'change-request-attributes-again', { refused: M.refused });
  await approveHere(M.page, COPY.attributesKind.text);

  await page.goto(versionPath);
  await expect(field(page, COPY.attributesRegion.text, 'Output classification')).toHaveText('Internal');
  await link(page, `All versions of ${tool}`).click();
  await expect(heading(page, tool)).toBeVisible();
  await expect(link(table(page, COPY.versionsNewest.text), 'Version 1')).toBeVisible();
  await capture(page, 'tool-detail', { refused });
  await deleteTool(page, tool, true, refused);
  await page.goto('/setup/tools');
  await expect(link(table(page, COPY.toolsHeading.text), SEED_PIN.tool)).toBeVisible();
  await expect(link(table(page, COPY.toolsHeading.text), tool)).toHaveCount(0);

  await M.context.close();
  await O.context.close();
});

test('an agent owner adds a version and asks an operator to request its approval', async ({ browser }) => {
  test.setTimeout(300_000);
  const { ownerTool } = runRecords(Date.now());
  const T = await openAs(browser, TOOL_OWNER, '/setup/tools');
  const { page, refused } = T;
  await registerTool(page, ownerTool, false, refused);
  await addVersion(page, false, refused);
  await expect(field(page, COPY.classRegion.text, 'State')).toHaveText(COPY.classWaiting.text);
  await expect(page.getByText(COPY.heldClass.text)).toBeVisible();
  await expect(page.getByText(COPY.askOperator.text)).toBeVisible();
  await expect(button(page, COPY.requestApproval.text)).toHaveCount(0);
  await expect(formOf(page, COPY.attributesForm.text)).toHaveCount(0);
  await capture(page, 'tool-version-agent-owner', { refused });
  await link(page, `All versions of ${ownerTool}`).click();
  await deleteTool(page, ownerTool, false, refused);
  await T.context.close();
});

test('a change approver reads the whole pinned definition before deciding', async ({ browser }) => {
  test.setTimeout(300_000);
  const M = await openAs(browser, CR_CHECKER, '/govern/change-requests?state=pending');
  const { page, refused } = M;
  await expect(heading(page, COPY.changesHeading.text)).toBeVisible();
  const waiting = table(page, COPY.changesHeading.text).getByRole('row').filter({ hasText: SEED_PIN.tool })
    .filter({ has: page.getByRole('link', { name: COPY.classKind.text, exact: true }) });
  skipUsedUp('pinned', await waiting.count() === 0);
  await link(waiting.first(), COPY.classKind.text).click();
  await expect(field(page, COPY.whatChanges.text, 'Tool')).toHaveText(SEED_PIN.tool);
  const pinned = region(page, COPY.pinnedPanel.text);
  await expect(field(page, COPY.pinnedPanel.text, 'MCP server')).toHaveText(SEED_SERVER.name);
  await expect(field(page, COPY.pinnedPanel.text, 'Tool on the server')).toHaveText(SEED_PIN.name);
  await expect(field(page, COPY.pinnedPanel.text, 'Injection check')).toHaveText('Not flagged');
  await expect(field(page, COPY.pinnedPanel.text, 'Injection score')).toHaveText(/^\d+ of 100$/);
  for (const part of [`"title": "${SEED_PIN.title}"`, '"inputSchema"', '"description"']) await expect(pinned).toContainText(part);
  // Read only: the request stays waiting for the next run.
  await expect(button(page, COPY.approve.text)).toBeVisible();
  await capture(page, 'change-request-pinned-definition', { refused });
  await M.context.close();
});

test('MCP servers show what the operator must store and the pinned tool what it refuses', async ({ browser }) => {
  test.setTimeout(300_000);
  const O = await openAs(browser, TOOL_MAKER, '/setup/tools');
  const { page, refused } = O;
  await link(page, COPY.serversHeading.text).click();
  await expect(heading(page, COPY.serversHeading.text)).toBeVisible();
  // An MCP server can never be removed, so the form is only looked at.
  await expect(region(page, COPY.registerServer.text)).toBeVisible();
  await capture(page, 'mcp-servers-list', { refused });
  await link(table(page, COPY.serversHeading.text), SEED_SERVER.name).click();
  await expect(heading(page, SEED_SERVER.name)).toBeVisible();
  await expect(field(page, COPY.detailsRegion.text, 'Address reference')).toHaveText(SEED_SERVER.reference);
  await expect(field(page, COPY.detailsRegion.text, 'Tools it serves')).toContainText(SEED_PIN.tool);
  await expect(region(page, COPY.forOperator.text)).toBeVisible();
  await capture(page, 'mcp-server-detail', { refused });
  await page.goto(`/setup/tools/${SEED_PIN.tool}/versions/1`);
  await expect(field(page, COPY.pinnedRegion.text, 'Name on the server')).toHaveText(SEED_PIN.name);
  await expect(page.getByText(COPY.heldPin.text)).toBeVisible();
  await capture(page, 'tool-version-pinned', { refused });
  await O.context.close();
});

test('an event subscription is created and deleted and its secret is only ever a name', async ({ browser }) => {
  test.setTimeout(300_000);
  const { hook } = runRecords(Date.now());
  const A = await openAs(browser, SETUP_ADMIN, '/setup/events');
  const { page, refused } = A;
  const list = table(page, COPY.eventsHeading.text);
  await expect(heading(page, COPY.eventsHeading.text)).toBeVisible();
  await expect(link(list, SEED_HOOK)).toBeVisible();
  await capture(page, 'events-list', { refused });
  await link(page, COPY.newSubscription.text).click();
  await expect(heading(page, COPY.newEventHeading.text)).toBeVisible();
  const form = formOf(page, COPY.eventForm.text);
  await fillAll(form, { 'Event types': HOOK_TYPE, Address: hook });
  await capture(page, 'event-new', { refused });

  // A pasted secret is cleared and never sent; the rest of the form stays.
  const secret = form.getByRole('textbox', { name: COPY.signingSecret.text, exact: true });
  const pasted = pastedValue();
  const sent: string[] = [];
  page.on('request', request => { if (request.method() !== 'GET') sent.push(request.postData() ?? ''); });
  await secret.fill(pasted);
  await button(form, COPY.createSubscription.text).click();
  await expect(alert(page, COPY.secretRefused.text)).toBeVisible();
  // Compared as a boolean here and below, so a failure never prints the value.
  expect(await secret.inputValue() === '', 'the secret field is cleared').toBe(true);
  await expect(form.getByRole('textbox', { name: 'Address', exact: true })).toHaveValue(hook);
  expect(sent.some(body => body.includes(pasted)), 'the pasted value left the browser').toBe(false);
  expect((await page.content()).includes(pasted), 'the pasted value is still on the page').toBe(false);
  await capture(page, 'event-secret-refused', { refused });

  await secret.fill(HOOK_SECRET);
  await button(form, COPY.createSubscription.text).click();
  await expect(notice(page, COPY.subscriptionCreated.text)).toBeVisible();
  await capture(page, 'event-created', { refused });
  await link(page, COPY.openSubscription.text).click();
  await expect(heading(page, COPY.eventHeading.text)).toBeVisible();
  await expect(field(page, COPY.detailsRegion.text, 'Address')).toHaveText(hook);
  await expect(field(page, COPY.detailsRegion.text, 'Event types')).toHaveText(HOOK_TYPE);
  await expect(field(page, COPY.detailsRegion.text, COPY.signingSecret.text)).toHaveText(HOOK_SECRET);
  await capture(page, 'event-detail', { refused });

  await button(page, COPY.deleteSubscription.text).click();
  const deleting = dialog(page, COPY.deleteSubscriptionTitle.text);
  await expect(deleting).toContainText(hook);
  await capture(page, 'event-delete-dialog', { refused });
  await button(deleting, COPY.deleteSubscription.text).click();
  await expect(field(page, COPY.detailsRegion.text, 'State')).toHaveText(COPY.deletedState.text);
  await expectStays(page, notice(page, COPY.subscriptionDeleted.text));
  await capture(page, 'event-deleted', { refused });
  await page.goto('/setup/events');
  await expect(link(list, SEED_HOOK)).toBeVisible();
  await expect(link(list, hook)).toHaveCount(0);

  await link(page, 'Exports').click();
  await expect(heading(page, COPY.exportsHeading.text)).toBeVisible();
  await expect(page.getByText(COPY.exportsOff.text, { exact: true })).toBeVisible();
  await capture(page, 'exports-off', { refused });
  await A.context.close();
});

test('a failed delivery is replayed and an auditor reads the log without changing it', async ({ browser }) => {
  test.setTimeout(300_000);
  const A = await openAs(browser, SETUP_ADMIN, '/setup/events');
  const { page, refused } = A;
  await link(table(page, COPY.eventsHeading.text), SEED_HOOK).click();
  await expect(heading(page, COPY.eventHeading.text)).toBeVisible();
  const hookPath = pathOf(page);
  await page.getByRole('combobox', { name: /^State/ }).selectOption({ label: COPY.failedDelivery.text });
  await button(page, COPY.apply.text).click();
  await expect.poll(() => new URL(page.url()).searchParams.get('state')).toBe('dead');
  const rows = table(page, COPY.deliveries.text).locator('tbody tr');
  await expect(rows.first()).toBeVisible();
  for (const row of await rows.all()) await expect(row.getByRole('cell', { name: COPY.failedDelivery.text, exact: true })).toBeVisible();
  await capture(page, 'event-failed-filter', { refused });

  const J = await openAs(browser, AUDITOR, '/setup/events');
  await expect(link(table(J.page, COPY.eventsHeading.text), SEED_HOOK)).toBeVisible();
  await expect(link(J.page, COPY.newSubscription.text)).toHaveCount(0);
  await capture(J.page, 'events-auditor', { refused: J.refused });
  await J.page.goto(hookPath);
  await expect(table(J.page, COPY.deliveries.text)).toBeVisible();
  await expect(button(J.page, COPY.replayFrom.text)).toHaveCount(0);
  await expect(button(J.page, COPY.deleteSubscription.text)).toHaveCount(0);
  await capture(J.page, 'event-auditor', { refused: J.refused });
  await J.context.close();

  const replay = button(rows.first(), COPY.replayFrom.text);
  // A replay queues a new delivery and leaves the failed one and its button as they are, so an earlier run uses nothing up.
  await expect(replay).toBeVisible();
  await replay.click();
  const replaying = dialog(page, COPY.replayTitle.text);
  await expect(replaying).toBeVisible();
  await capture(page, 'event-replay-dialog', { refused });
  await button(replaying, COPY.replayFrom.text).click();
  // Nothing sends locally, so the replay of an earlier run still waits and no second one is queued. A fresh stack has none.
  const queued = notice(page, 'Queued 1 delivery.');
  await expectStays(page, freshStack() ? queued : queued.or(notice(page, COPY.replayNone.text)));
  await capture(page, 'event-replayed', { refused });
  await A.context.close();
});

test('a connector finds agents once and an operator can only sync it', async ({ browser }) => {
  test.setTimeout(300_000);
  const { connector } = runRecords(Date.now());
  const A = await openAs(browser, SETUP_ADMIN, '/setup/connectors');
  const { page, refused } = A;
  await expect(heading(page, COPY.connectorsHeading.text)).toBeVisible();
  await expect(link(table(page, COPY.connectorsHeading.text), SEED_CONNECTOR).first()).toBeVisible();
  await capture(page, 'connectors-list', { refused });
  await link(page, COPY.newConnector.text).click();
  await expect(heading(page, COPY.newConnector.text)).toBeVisible();
  const form = formOf(page, COPY.connectorForm.text);
  await form.getByRole('combobox', { name: 'Kind', exact: true }).selectOption({ label: REGISTRY.kind });
  await fillAll(form, { Name: connector, Project: REGISTRY.project, Location: REGISTRY.location, 'Credential name': REGISTRY.credential });
  await form.getByRole('checkbox', { name: COPY.turnOnNow.text, exact: true }).check();
  await capture(page, 'connector-new', { refused });
  await button(form, COPY.addConnector.text).click();
  await expect(notice(page, COPY.connectorAdded.text)).toBeVisible();
  await capture(page, 'connector-added', { refused });
  await link(page, COPY.openConnector.text).click();
  await expect(heading(page, connector)).toBeVisible();
  const connectorPath = pathOf(page);
  await expect(field(page, COPY.detailsRegion.text, 'State')).toHaveText(COPY.connectorOn.text);
  await expect(field(page, COPY.detailsRegion.text, 'Credential name')).toHaveText(REGISTRY.credential);
  await capture(page, 'connector-detail', { refused });
  await button(page, COPY.syncNow.text).click();
  // What was found is kept per connector, so the agents are new to this one on every run.
  await expect(notice(page, COPY.syncFinished.text)).toContainText(': 3 new, ', { timeout: 30_000 });
  await capture(page, 'connector-synced', { refused });
  await page.goto('/operate/agents?view=discovered');
  await expect(link(table(page, COPY.discoveredCaption.text), REGISTRY.agent).first()).toBeVisible();

  // The operator's sync finds the same agents and adds none again.
  const O = await openAs(browser, TOOL_MAKER, connectorPath);
  await expect(region(O.page, COPY.settingsRegion.text)).toHaveCount(0);
  await expect(button(O.page, COPY.deleteConnector.text)).toHaveCount(0);
  await button(O.page, COPY.syncNow.text).click();
  await expect(notice(O.page, COPY.syncFinished.text)).toContainText(': 0 new, ', { timeout: 30_000 });
  await capture(O.page, 'connector-operator', { refused: O.refused });
  await O.context.close();

  await page.goto(connectorPath);
  await button(region(page, COPY.settingsRegion.text), COPY.turnOff.text).click();
  await expectStays(page, notice(page, COPY.connectorOff.text));
  await expect(button(page, COPY.syncNow.text)).toHaveCount(0);
  await capture(page, 'connector-off', { refused });
  await button(page, COPY.deleteConnector.text).click();
  const deleting = dialog(page, COPY.deleteConnectorTitle.text);
  await expect(deleting).toContainText(connector);
  await capture(page, 'connector-delete-dialog', { refused });
  await button(deleting, COPY.deleteConnector.text).click();
  await expect(field(page, COPY.detailsRegion.text, 'State')).toHaveText(COPY.deletedState.text);
  await expectStays(page, notice(page, COPY.connectorDeleted.text));
  await capture(page, 'connector-deleted', { refused });
  await A.context.close();
});

/** Opens the request as the change approver, for the approver to read and approve. */
async function openRequest(browser: Browser, path: string) {
  const M = await openAs(browser, CR_CHECKER, path);
  await expect(region(M.page, COPY.issuerKind.text)).toBeVisible();
  return M;
}

test('a trusted issuer is added, changed and removed by two people', async ({ browser }) => {
  test.setTimeout(300_000);
  const { issuer } = runRecords(Date.now());
  const A = await openAs(browser, SETUP_ADMIN, '/setup/trusted-issuers');
  const { page, refused } = A;
  const list = table(page, COPY.issuersHeading.text);
  await expect(heading(page, COPY.issuersHeading.text)).toBeVisible();
  await expect(link(list, SEED_ISSUER)).toBeVisible();
  await capture(page, 'issuers-list', { refused });
  await link(page, COPY.newIssuer.text).click();
  await expect(heading(page, COPY.newIssuer.text)).toBeVisible();
  const adding = formOf(page, COPY.issuerForm.text);
  await fillAll(adding, { Name: issuer.name, Issuer: issuer.issuer, 'Key set address': issuer.keys, 'Subject 1': issuer.subject });
  await button(adding, COPY.ownAudience.text).click();
  await expect(adding.getByRole('textbox', { name: 'Audience', exact: true })).toHaveValue(/^tool-gw:/);
  await adding.getByRole('combobox', { name: 'Agent 1', exact: true }).selectOption({ label: REVIEW_BOT.name });
  await capture(page, 'issuer-new', { refused });
  await button(adding, COPY.sendForApproval.text).click();
  const confirming = dialog(page, COPY.addIssuerTitle.text);
  await expect(confirming).toContainText(issuer.name);
  await capture(page, 'issuer-dialog', { refused });
  await button(confirming, COPY.sendForApproval.text).click();
  const sent = notice(page, COPY.issuerSent.text);
  await expect(sent).toBeVisible();
  await capture(page, 'issuer-sent', { refused });

  const M = await openRequest(browser, await requestPath(sent));
  await expect(fact(M.page, COPY.issuerTable.text, 'Issuer')).toHaveText(['None', issuer.issuer, 'New']);
  await expect(fact(M.page, COPY.issuerTable.text, 'Subjects and their agents').nth(1)).toContainText(REVIEW_BOT.name);
  await capture(M.page, 'change-request-issuer-new', { refused: M.refused });
  await approveHere(M.page, COPY.issuerKind.text);

  const issuerPath = `/setup/trusted-issuers/${issuer.name}`;
  await page.goto(issuerPath);
  await expect(field(page, COPY.detailsRegion.text, 'Longest token lifetime')).toHaveText(`${ISSUER_LIFETIMES.added} seconds`);
  await capture(page, 'issuer-detail', { refused });

  // The first admin starts an edit, and a second one has another change approved before it is sent.
  const mine = formOf(page, COPY.changeIssuer.text);
  const typed = mine.getByRole('textbox', { name: 'Longest token lifetime, in seconds', exact: true });
  await typed.fill(ISSUER_LIFETIMES.stale);
  const P = await openAs(browser, SECOND_ADMIN, issuerPath);
  const theirs = formOf(P.page, COPY.changeIssuer.text);
  await fillAll(theirs, { 'Longest token lifetime, in seconds': ISSUER_LIFETIMES.changed });
  await button(theirs, COPY.sendForApproval.text).click();
  await button(dialog(P.page, COPY.changeIssuerTitle.text), COPY.sendForApproval.text).click();
  const theirsSent = notice(P.page, COPY.issuerSent.text);
  await expectStays(P.page, theirsSent);
  await capture(P.page, 'issuer-change-sent', { refused: P.refused });
  await M.page.goto(await requestPath(theirsSent));
  await expect(fact(M.page, COPY.issuerTable.text, 'Longest token lifetime'))
    .toHaveText([`${ISSUER_LIFETIMES.added} seconds`, `${ISSUER_LIFETIMES.changed} seconds`, 'Changed']);
  await expect(fact(M.page, COPY.issuerTable.text, 'Issuer')).toHaveText([issuer.issuer, issuer.issuer, 'Same']);
  await capture(M.page, 'change-request-issuer-change', { refused: M.refused });
  await approveHere(M.page, COPY.issuerKind.text);
  await P.context.close();

  await button(mine, COPY.sendForApproval.text).click();
  await button(dialog(page, COPY.changeIssuerTitle.text), COPY.sendForApproval.text).click();
  await expect(alert(page, COPY.issuerRefused.text)).toBeVisible();
  await expect(typed).toHaveValue(ISSUER_LIFETIMES.stale);
  await capture(page, 'issuer-stale-refused', { refused });
  await button(region(page, COPY.changeIssuer.text), COPY.reloadForm.text).click();
  await expect(field(page, COPY.detailsRegion.text, 'Longest token lifetime')).toHaveText(`${ISSUER_LIFETIMES.changed} seconds`);

  await page.goto(issuerPath);
  await expect(typed).toHaveValue(ISSUER_LIFETIMES.changed);
  await button(page, COPY.requestRemoval.text).click();
  const removing = dialog(page, COPY.removeIssuerTitle.text);
  await expect(removing).toContainText(issuer.name);
  await capture(page, 'issuer-remove-dialog', { refused });
  await button(removing, COPY.requestRemoval.text).click();
  await expectStays(page, sent);
  await capture(page, 'issuer-removal-sent', { refused });
  await M.page.goto(await requestPath(sent));
  await expect(field(M.page, COPY.whatChanges.text, 'Action')).toHaveText('Remove');
  await expect(fact(M.page, COPY.issuerTable.text, 'Issuer')).toHaveText([issuer.issuer, 'None', 'Removed']);
  await capture(M.page, 'change-request-issuer-removal', { refused: M.refused });
  await approveHere(M.page, COPY.issuerKind.text);
  await page.goto('/setup/trusted-issuers');
  await expect(link(list, SEED_ISSUER)).toBeVisible();
  await expect(link(list, issuer.name)).toHaveCount(0);

  await M.context.close();
  await A.context.close();
});

test('a data plane is registered and retired', async ({ browser }) => {
  test.setTimeout(300_000);
  const { plane } = runRecords(Date.now());
  const A = await openAs(browser, SETUP_ADMIN, '/setup/data-planes');
  const { page, refused } = A;
  await expect(heading(page, COPY.planesHeading.text)).toBeVisible();
  await expect(region(page, COPY.policyAndKeys.text)).toBeVisible();
  const row = (name: string) => table(page, COPY.planesHeading.text).locator('tbody tr').filter({ hasText: name });
  await expect(button(row(SEED_PLANES.active), COPY.retire.text)).toBeVisible();
  await expect(button(row(SEED_PLANES.retired), COPY.retire.text)).toHaveCount(0);
  await capture(page, 'data-planes-list', { refused });

  const form = formOf(page, COPY.planeForm.text);
  await fillAll(form, { ID: plane.id, Name: plane.name });
  await button(form, COPY.registerPlane.text).click();
  const registering = dialog(page, COPY.registerPlaneTitle.text);
  await expect(registering).toContainText(plane.name);
  await capture(page, 'data-plane-register-dialog', { refused });
  await button(registering, COPY.registerPlane.text).click();
  await expect(row(plane.name)).toContainText(COPY.planeActive.text);
  await expectStays(page, notice(page, COPY.planeRegistered.text));
  await capture(page, 'data-plane-registered', { refused });

  await button(row(plane.name), COPY.retire.text).click();
  const retiring = dialog(page, COPY.retireTitle.text);
  await expect(retiring).toContainText(plane.name);
  await capture(page, 'data-plane-retire-dialog', { refused });
  await button(retiring, COPY.retire.text).click();
  await expect(row(plane.name)).toContainText(COPY.retiredState.text);
  await expect(button(row(plane.name), COPY.retire.text)).toHaveCount(0);
  await expectStays(page, notice(page, COPY.planeRetired.text));
  await capture(page, 'data-plane-retired', { refused });
  await A.context.close();
});

test('Set up shows each person their part and refuses the rest by address', async ({ browser }) => {
  test.setTimeout(300_000);
  const A = await openAs(browser, SETUP_ADMIN, '/');
  await expect(A.page.getByRole('heading', { name: COPY.homeHeading.text })).toBeVisible();
  expect(await railChildren(A.page, COPY.setUp.text)).toEqual([...SETUP_RAIL['Avery Stone']]);
  await capture(A.page, 'rail-setup-admin', { refused: A.refused });
  await A.context.close();

  const O = await openAs(browser, TOOL_MAKER, '/');
  const { page, refused } = O;
  await expect(page.getByRole('heading', { name: COPY.homeHeading.text })).toBeVisible();
  expect(await railChildren(page, COPY.setUp.text)).toEqual([...SETUP_RAIL['Olivia Park']]);
  await capture(page, 'rail-setup-operator', { refused });
  await page.goto('/setup/events');
  await expectDenied(page, 'entitlement.manage');
  await capture(page, 'events-operator-denied', { refused });
  await page.goto('/setup/trusted-issuers');
  await expectDenied(page, 'entitlement.manage');
  await capture(page, 'issuers-operator-denied', { refused });
  await page.goto('/setup/data-planes');
  await expectDenied(page, 'entitlement.manage');
  await capture(page, 'data-planes-operator-denied', { refused });
  await O.context.close();
});

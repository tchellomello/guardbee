// Screenshots for the Generate lab (docs/guide/generate-lab.md), from data
// recorded on the Lab running lab/generate/orders.yaml under the visibility
// policy: two real captures (one quiet window, one the nightly audit job
// ran into) and the two real
// /api/verdict answers for the audit job's flows. Upload, generate and the
// Policy Editor's parsing run for real against the binary; only the
// endpoints that need a cluster (pods, verdict) are answered from those
// recordings. Run with `mise run docs-screenshots -- generate`.

import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import type { Page } from '@playwright/test'
import { expect, openTab, test, visibleForm } from '../fixtures/test'

const out = (name: string) => `../docs/images/${name}.png`
const fixture = (name: string) => readFileSync(fileURLToPath(new URL(`../fixtures/generate/${name}`, import.meta.url)))
const ORDERS = fixture('orders.flows.jsonl.gz')
const ORDERS_AUDIT_IN_TAIL = fixture('orders-audit-in-tail.flows.jsonl.gz')
const VERDICT_DROP = JSON.parse(fixture('verdict-audit-drop.json').toString())
const VERDICT_CLEAN = JSON.parse(fixture('verdict-audit-clean.json').toString())

const PODS: Record<string, { name: string; labels: Record<string, string> }[]> = {
  orders: [{ name: 'orders-776666f958-9p2sb', labels: { app: 'orders', 'pod-template-hash': '776666f958' } }],
  webapp: [
    { name: 'orders-client-bb46c875b-tpq49', labels: { app: 'orders-client', 'pod-template-hash': 'bb46c875b' } },
    { name: 'orders-audit-now-rqvc6', labels: { app: 'orders-audit', 'batch.kubernetes.io/job-name': 'orders-audit-now' } },
  ],
}

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    try { localStorage.clear() } catch { /* private mode */ }
  })
  await page.emulateMedia({ colorScheme: 'light', reducedMotion: 'reduce' })
  await page.route('**/api/pods?*', (r) => {
    const ns = new URL(r.request().url()).searchParams.get('namespace') ?? ''
    return r.fulfill({ json: { namespace: ns, pods: PODS[ns] ?? [] } })
  })
  await page.route('**/api/namespaces', (r) => r.fulfill({ json: { namespaces: ['default', 'observability', 'orders', 'postgres', 'webapp'] } }))
})

// Generates from a recorded capture through the live-record path: the SSE
// stream is answered with a "done" event for a capture really uploaded to
// the binary, so the checks and the policy are the real generator's.
async function generateFrom(page: Page, capture: Buffer) {
  await openTab(page, 'Generate')
  const stored = await (await page.request.post('/api/generate/capture', { data: capture })).json()
  await page.route('**/api/generate/record?*', (r) =>
    r.fulfill({ status: 200, headers: { 'content-type': 'text/event-stream' }, body: `event: done\ndata: ${JSON.stringify(stored)}\n\n` })
  )
  const form = visibleForm(page)
  await form.getByLabel('Namespace', { exact: true }).fill('orders')
  await form.getByLabel('Endpoint selector').fill('app=orders')
  await form.getByRole('button', { name: 'Record and generate' }).click()
  await expect(page.getByTestId('generated-yaml').or(page.getByTestId('generate-checks')).first()).toBeVisible()
}

async function frameAt(page: Page, el: import('@playwright/test').Locator) {
  await el.scrollIntoViewIfNeeded()
  await el.evaluate((n) => window.scrollBy(0, n.getBoundingClientRect().top - 24))
  await page.mouse.move(0, 0)
}

test('generate-01-workload', async ({ page }) => {
  await openTab(page, 'Generate')
  const form = visibleForm(page)
  await form.getByLabel('Namespace', { exact: true }).fill('orders')
  await form.getByLabel('Duration, seconds', { exact: false }).fill('300')
  await form.getByLabel('Endpoint selector').click()
  await expect(page.getByRole('option', { name: 'app=orders' })).toBeVisible()
  await form.screenshot({ path: out('generate-01-workload') })
})

test('generate-visibility', async ({ page }) => {
  await openTab(page, 'Generate')
  const form = visibleForm(page)
  await form.getByLabel('Namespace', { exact: true }).fill('orders')
  await form.getByLabel('Endpoint selector').fill('app=orders')
  const box = page.getByTestId('visibility-box')
  await box.getByText('Record DNS names and HTTP paths').click()
  await box.getByLabel('HTTP ports (optional)').fill('8080')
  await box.getByRole('button', { name: 'Show visibility policy' }).click()
  await expect(box.getByTestId('visibility-yaml')).toContainText('port: "8080"')
  await page.mouse.move(0, 0)
  await box.screenshot({ path: out('generate-visibility') })
})

test('generate-02-result', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 1100 })
  await generateFrom(page, ORDERS)
  await expect(page.getByText('Edges · 4 of 4 allowed')).toBeVisible()
  await frameAt(page, page.getByRole('heading', { name: 'Generated app-orders-generated' }))
  await page.screenshot({ path: out('generate-02-result') })
})

test('generate-03-window-warnings', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 1000 })
  await generateFrom(page, ORDERS_AUDIT_IN_TAIL)
  await expect(page.getByText(/peer\(s\) first appeared at the end of the window/)).toBeVisible()
  await frameAt(page, page.getByTestId('generate-checks'))
  await page.screenshot({ path: out('generate-03-window-warnings') })
})

test('generate-04-cli', async ({ page }) => {
  await openTab(page, 'Generate')
  const form = visibleForm(page)
  await form.getByLabel('Namespace', { exact: true }).fill('orders')
  await form.getByLabel('Endpoint selector').fill('app=orders')
  await form.getByRole('radio', { name: 'Upload capture' }).click()
  await page.mouse.move(0, 0)
  await page.getByTestId('cli-hint').screenshot({ path: out('generate-04-cli') })
})

// The walkthrough's second half: the generated policy goes to the Policy
// Editor, Verdict finds the audit job it drops, "+ Add to Policy" adds the
// missing rule, and Verdict comes back clean.
test('generate-05-to-07-verdict-and-edit', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 1000 })
  await generateFrom(page, ORDERS)
  await page.getByRole('button', { name: '✎ Edit in Policy Editor' }).click()
  await expect(page.getByRole('button', { name: 'Policy Editor', exact: true })).toHaveAttribute('aria-current', 'page')

  await page.route('**/api/verdict', (r) => r.fulfill({ json: VERDICT_DROP }))
  await page.getByRole('button', { name: /Test in Verdict Simulator/ }).click()
  await page.getByRole('button', { name: 'Run verdict' }).click()
  await expect(page.getByText('315 real flow(s) would BREAK')).toBeVisible()
  const run = page.getByText(/^Run #1$/i).first()
  await frameAt(page, run)
  await page.screenshot({ path: out('generate-05-verdict-drop') })

  const row = page.locator('table:visible tbody tr', { hasText: 'orders-audit-now-rqvc6' })
  await row.getByRole('button', { name: '+ Add to Policy' }).first().click()
  await expect(page.getByText(/Editing: Ingress Source/i)).toBeVisible()
  await expect(page.getByText('orders-audit-now-rqvc6').filter({ visible: true }).first()).toBeVisible()
  // The added rule opens all of 8080 to the job; narrow it to the one
  // request it makes, the rule lab/generate/orders-with-audit.yaml has.
  await page.getByLabel('L7 rules for port 8080').selectOption('http')
  await page.getByLabel('HTTP path 1').fill('/orders/export')
  await page.mouse.move(0, 0)
  await page.screenshot({ path: out('generate-06-add-rule'), animations: 'disabled', timeout: 10_000 })

  await page.getByRole('button', { name: /Close/ }).filter({ visible: true }).first().click()
  await page.unroute('**/api/verdict')
  await page.route('**/api/verdict', (r) => r.fulfill({ json: VERDICT_CLEAN }))
  await page.getByRole('button', { name: /Test in Verdict Simulator/ }).click()
  await page.getByRole('button', { name: 'Run verdict' }).click()
  // Nothing dropped; the HTTP-filtered ports show as L7_CHANGED, since the
  // baseline (the visibility policy) allowed any request on them.
  await expect(page.locator('table:visible tbody tr', { hasText: 'L7_CHANGED' }).first()).toBeVisible()
  await expect(page.getByText(/would BREAK/)).toHaveCount(0)
  await frameAt(page, page.getByText(/^Run #1$/i).first())
  await page.screenshot({ path: out('generate-07-verdict-clean') })
})

// Generate tab: a policy from a workload's observed traffic. Upload and
// generate run for real (they need no cluster), on a capture trimmed from a
// live Lab recording of postgres; only the live recording's SSE stream is
// mocked, and its "done" event points at a capture really uploaded first,
// so the policy and its checks always come from the real engine.

import { readFileSync } from 'node:fs'
import { gunzipSync } from 'node:zlib'
import { fileURLToPath } from 'node:url'
import { expect, openTab, test, visibleForm } from './fixtures/test'

const CAPTURE = readFileSync(fileURLToPath(new URL('./fixtures/postgres.flows.jsonl.gz', import.meta.url)))
// The Generate lab's orders workload recorded live under the visibility
// policy: DNS through the proxy, HTTP on 8080, example.com by name.
const VISIBLE = readFileSync(fileURLToPath(new URL('./fixtures/generate/orders.flows.jsonl.gz', import.meta.url)))

async function upload(page: import('@playwright/test').Page, buffer: Buffer, name = 'postgres.flows.jsonl.gz') {
  await page.getByRole('radio', { name: 'Upload capture' }).click()
  await visibleForm(page).locator('input[type=file]').setInputFiles({ name, mimeType: 'application/gzip', buffer })
}

test('an uploaded capture fills in the workload and generates a checked policy', async ({ page }) => {
  await openTab(page, 'Generate')
  await upload(page, CAPTURE)
  const form = visibleForm(page)
  await expect(form.getByLabel('Namespace')).toHaveValue('postgres')
  await expect(form.getByLabel('Endpoint selector')).toHaveValue('app=postgres')
  await expect(page.getByTestId('capture-summary')).toContainText('84 flows from postgres / app=postgres')
  await form.getByRole('button', { name: 'Generate', exact: true }).click()

  await expect(page.getByRole('heading', { name: 'Generated app-postgres-generated' })).toBeVisible()
  const checks = page.getByTestId('generate-checks')
  await expect(checks).toContainText('Self-check: 56 observed flows judged')
  await expect(checks).toContainText('0 dropped by the generated policy')
  const yaml = page.getByTestId('generated-yaml')
  await expect(yaml).toContainText('"app": "webapp"')
  await expect(yaml).toContainText('"app": "prometheus"')
  await expect(yaml).toContainText('- "host"')
})

test('unticking an edge regenerates the policy without it', async ({ page }) => {
  await openTab(page, 'Generate')
  await upload(page, CAPTURE)
  await visibleForm(page).getByRole('button', { name: 'Generate', exact: true }).click()
  const yaml = page.getByTestId('generated-yaml')
  await expect(yaml).toContainText('"app": "prometheus"')

  const generated = page.waitForResponse((r) => r.url().endsWith('/api/generate'))
  await page.getByRole('checkbox', { name: 'Allow ingress observability/app=prometheus TCP/9187' }).uncheck()
  const req = (await generated).request().postDataJSON()
  expect(req.exclude).toHaveLength(1)
  await expect(yaml).not.toContainText('"app": "prometheus"')
  await expect(yaml).toContainText('"app": "webapp"')
  await expect(page.getByText('Edges · 2 of 3 allowed')).toBeVisible()
})

test('Check in Verdict hands the generated policy to the Verdict tab', async ({ page }) => {
  await openTab(page, 'Generate')
  await upload(page, CAPTURE)
  await visibleForm(page).getByRole('button', { name: 'Generate', exact: true }).click()
  await page.getByRole('button', { name: 'Check in Verdict' }).click()
  const form = visibleForm(page)
  await expect(form.locator('textarea')).toHaveValue(/name: "app-postgres-generated"/)
})

// The Generate lab's hand-off: the generated policy becomes an editable
// draft, so rules the recording missed can be added before it ships.
test('Edit in Policy Editor opens the generated policy as a valid draft', async ({ page }) => {
  await openTab(page, 'Generate')
  await upload(page, CAPTURE)
  await visibleForm(page).getByRole('button', { name: 'Generate', exact: true }).click()
  await page.getByRole('button', { name: '✎ Edit in Policy Editor' }).click()
  await expect(page.getByRole('button', { name: 'Policy Editor', exact: true })).toHaveAttribute('aria-current', 'page')
  await expect(page.getByText(/Valid CiliumNetworkPolicy spec/).filter({ visible: true })).toBeVisible()
  await expect(page.getByText('app-postgres-generated').filter({ visible: true }).first()).toBeVisible()
})

test('a capture that was cut short is refused until the gap is accepted', async ({ page }) => {
  const lines = gunzipSync(CAPTURE).toString().trimEnd().split('\n')
  await openTab(page, 'Generate')
  await upload(page, Buffer.from(lines.slice(0, -1).join('\n') + '\n'), 'cut.jsonl')
  await visibleForm(page).getByRole('button', { name: 'Generate', exact: true }).click()
  const alert = page.getByRole('alert').filter({ hasText: 'missing traffic' })
  await expect(alert).toContainText('recording was cut short')
  await expect(page.getByTestId('generated-yaml')).toHaveCount(0)

  await alert.getByText('Generate anyway from an incomplete capture').click()
  await expect(page.getByTestId('generated-yaml')).toContainText('"app": "webapp"')
  await expect(page.getByTestId('generate-checks')).toContainText('recording was cut short')
})

test('live recording streams progress, then generates from the recorded capture', async ({ page, cluster }) => {
  await page.goto('/')
  const stored = await (await page.request.post('/api/generate/capture', { data: CAPTURE })).json()
  await page.route('**/api/generate/record?*', (r) => {
    cluster.requests.push(r.request())
    const body = `event: progress\ndata: {"flows":42}\n\nevent: done\ndata: ${JSON.stringify(stored)}\n\n`
    return r.fulfill({ status: 200, headers: { 'content-type': 'text/event-stream' }, body })
  })
  await page.getByRole('button', { name: 'Generate', exact: true }).click()
  const form = visibleForm(page)
  await expect(form.getByRole('button', { name: 'Record and generate' })).toBeDisabled()
  await form.getByLabel('Namespace').fill('postgres')
  await form.getByLabel('Endpoint selector').fill('app=postgres')
  await form.getByLabel(/Duration, seconds/).fill('30')
  await form.getByRole('button', { name: 'Record and generate' }).click()

  await expect(page.getByTestId('generated-yaml')).toContainText('"app": "webapp"')
  const q = new URL(cluster.requests.find((r) => r.url().includes('/api/generate/record'))!.url()).searchParams
  expect(Object.fromEntries(q)).toEqual({ namespace: 'postgres', selector: 'app=postgres', seconds: '30' })
  await expect(page.getByRole('link', { name: 'Download capture' })).toHaveAttribute('href', `/api/generate/capture/${stored.id}`)
})

test('a live recording the server rejects shows its error', async ({ page }) => {
  await page.route('**/api/generate/record?*', (r) =>
    r.fulfill({ status: 200, headers: { 'content-type': 'text/event-stream' }, body: 'event: error\ndata: {"error":"hubble-relay unreachable"}\n\n' })
  )
  await openTab(page, 'Generate')
  const form = visibleForm(page)
  await form.getByLabel('Namespace').fill('postgres')
  await form.getByLabel('Endpoint selector').fill('app=postgres')
  await form.getByRole('button', { name: 'Record and generate' }).click()
  await expect(page.getByRole('alert')).toHaveText('hubble-relay unreachable')
})

test('namespace, selector and peer label keys autocomplete from the cluster', async ({ page }) => {
  await page.route('**/api/pods?*', (r) => {
    const ns = new URL(r.request().url()).searchParams.get('namespace')
    const pods =
      ns === 'postgres'
        ? [
            { name: 'postgres-7b78999db8-zm5xz', labels: { app: 'postgres', tier: 'db', 'pod-template-hash': '7b78999db8' } },
            { name: 'postgres-7b78999db8-q2x9c', labels: { app: 'postgres', tier: 'db', 'pod-template-hash': '7b78999db8' } },
          ]
        : []
    return r.fulfill({ json: { namespace: ns, pods } })
  })
  await openTab(page, 'Generate')
  const form = visibleForm(page)

  await form.getByLabel('Namespace').click()
  await page.keyboard.type('postg', { delay: 25 })
  await page.getByRole('option', { name: 'postgres' }).click()
  await expect(form.getByLabel('Namespace')).toHaveValue('postgres')

  // Per-replica labels are never offered: a selector on them breaks at the next rollout.
  await form.getByLabel('Endpoint selector').click()
  const options = page.getByRole('listbox').getByRole('option')
  await expect(options).toHaveText(['app=postgres', 'tier=db'])
  await page.keyboard.press('Enter')
  await page.keyboard.type(',', { delay: 25 })
  await expect(options).toHaveText(['tier=db'])
  await page.keyboard.press('Enter')
  await expect(form.getByLabel('Endpoint selector')).toHaveValue('app=postgres, tier=db')

  await form.getByLabel('Peer label keys (optional)').click()
  await expect(options.first()).toHaveText('app.kubernetes.io/name')
  await page.keyboard.type('ti', { delay: 25 })
  await expect(options).toHaveText(['tier'])
})

test('the upload view shows the CLI commands that make a capture, filled in from the form', async ({ page }) => {
  await openTab(page, 'Generate')
  await page.getByRole('radio', { name: 'Upload capture' }).click()
  const hint = page.getByTestId('cli-hint')
  await expect(hint).toContainText('guardbee record -n <namespace> --selector <selector> --duration 24h -o workload.flows.jsonl.gz')

  const form = visibleForm(page)
  await form.getByLabel('Namespace').fill('postgres')
  await form.getByLabel('Endpoint selector').fill('app in (postgres)')
  await expect(hint).toContainText("guardbee record -n postgres --selector 'app in (postgres)' --duration 24h -o postgres.flows.jsonl.gz")
  await expect(hint).toContainText("guardbee generate -n postgres --selector 'app in (postgres)' --flows-file postgres.flows.jsonl.gz")

  await page.context().grantPermissions(['clipboard-read', 'clipboard-write'])
  await hint.getByRole('button', { name: 'Copy record command' }).click()
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(
    "guardbee record -n postgres --selector 'app in (postgres)' --duration 24h -o postgres.flows.jsonl.gz",
  )
})

test('a capture recorded under the visibility policy gives toFQDNs and HTTP rules', async ({ page }) => {
  await openTab(page, 'Generate')
  await upload(page, VISIBLE, 'orders.flows.jsonl.gz')
  await visibleForm(page).getByRole('button', { name: 'Generate', exact: true }).click()

  const yaml = page.getByTestId('generated-yaml')
  await expect(yaml).toContainText('- matchName: "example.com"')
  await expect(yaml).toContainText('- matchPattern: "*"')
  await expect(yaml).toContainText('path: "/orders(\\\\?.*)?"')
  await expect(yaml).toContainText('- method: "POST"')
  await expect(page.getByTestId('generate-checks')).toContainText('0 dropped by the generated policy')

  const fqdn = page.locator('tr', { hasText: 'example.com' })
  await expect(fqdn).toContainText('DNS name')
  await expect(page.locator('tr', { hasText: 'orders-client' }).getByTestId('edge-l7')).toHaveText('GET /orders?…POST /orders')
  await expect(page.locator('tr', { hasText: 'kube-dns' }).getByTestId('edge-l7')).toHaveText('DNS (any name, through the proxy)')

  // Without the toFQDNs edge the DNS rule has no reason to be there.
  await fqdn.getByRole('checkbox').click()
  await expect(yaml).not.toContainText('matchName')
  await expect(yaml).not.toContainText('matchPattern')
  await expect(page.locator('tr', { hasText: 'kube-dns' }).getByTestId('edge-l7')).toHaveText('')
})

// Regression: the editor took ports only, so a generated policy with names
// and paths was refused ("can't represent") and couldn't be extended there.
test('a generated policy with names and paths opens in the Policy Editor', async ({ page }) => {
  await openTab(page, 'Generate')
  await upload(page, VISIBLE, 'orders.flows.jsonl.gz')
  await visibleForm(page).getByRole('button', { name: 'Generate', exact: true }).click()
  await expect(page.getByTestId('generated-yaml')).toContainText('- matchName: "example.com"')
  await page.getByRole('button', { name: '✎ Edit in Policy Editor' }).click()
  await expect(page.getByRole('button', { name: 'Policy Editor', exact: true })).toHaveAttribute('aria-current', 'page')
  const out = page.locator('pre:visible').first()
  await expect(out).toContainText('- matchName: "example.com"')
  await expect(out).toContainText('path: "/orders(\\\\?.*)?"')
  await expect(out).toContainText('- matchPattern: "*"')
})

test('the visibility policy is rendered for the form and can be checked in Verdict', async ({ page }) => {
  await openTab(page, 'Generate')
  const form = visibleForm(page)
  const box = page.getByTestId('visibility-box')
  await box.getByText('Record DNS names and HTTP paths').click()
  await expect(box.getByRole('button', { name: 'Show visibility policy' })).toBeDisabled()
  await form.getByLabel('Namespace', { exact: true }).fill('orders')
  await form.getByLabel('Endpoint selector').fill('app=orders')
  await box.getByLabel('HTTP ports (optional)').fill('8080')
  await expect(box).toContainText('guardbee generate -n orders --selector app=orders --visibility-policy --http-port 8080 > visibility.yaml')
  await box.getByRole('button', { name: 'Show visibility policy' }).click()

  const yaml = box.getByTestId('visibility-yaml')
  await expect(yaml).toContainText('name: "app-orders-generated"')
  await expect(yaml).toContainText('port: "8080"')
  await expect(yaml).toContainText('- matchPattern: "*"')

  await box.getByLabel('HTTP ports (optional)').fill('http')
  await box.getByRole('button', { name: 'Show visibility policy' }).click()
  await expect(box.getByRole('alert')).toContainText('--http-port must be a port number')
  await box.getByLabel('HTTP ports (optional)').fill('8080')
  await box.getByRole('button', { name: 'Show visibility policy' }).click()

  await box.getByRole('button', { name: 'Check in Verdict' }).click()
  await expect(page.getByRole('button', { name: 'Verdict', exact: true })).toHaveAttribute('aria-current', 'page')
  await expect(visibleForm(page).locator('textarea')).toHaveValue(/Visibility policy for recording "app=orders"/)
})

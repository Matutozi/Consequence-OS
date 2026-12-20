// Plays every scene in scenes.json against the real stack and records it.
//
//   node demo.mjs           record frames, stills and timings to out/
//   node demo.mjs --check   same calls and checks, no waiting and no recording
//
// Every reply on screen is what the stack really answered. expect() stops the
// take when a reply isn't what the narration says, so a finished take is a true one.
import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { chromium } from 'playwright';
import { audioFor, audioSeconds, DIR, OUT, ROOT, scenes, spokenSeconds } from './lib.mjs';

const CHECK = process.argv.includes('--check');
const GATE = 'http://localhost:8080';
const RECEIVER = 'http://localhost:9090';
const INBOX = 'http://localhost:8025';
const MCP_VERSION = '2026-07-28';
const SIZE = { width: 1920, height: 1080 };
const COLLECTION = 'old_logs'; // not the ticket's logs_123, so Ada's yes below is never about the ticket
const AGENT = path.join(ROOT, 'hackathons/ticket-agent');

const env = Object.fromEntries(
  fs.readFileSync(path.join(ROOT, '.env'), 'utf8').split('\n')
    .filter((l) => /^[A-Z0-9_]+=/.test(l))
    .map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]),
);

const sleep = (ms) => new Promise((r) => setTimeout(r, CHECK ? 0 : ms));
const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]);
function expect(ok, what, got) {
  if (!ok) throw new Error(`Expected ${what}, got: ${typeof got === 'string' ? got : JSON.stringify(got)}`);
  console.log(`  ok  ${what}`);
}

// --- talking to the stack ---

async function deleteRecords(base, count, headers = {}) {
  const res = await fetch(`${base}/mcp`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
      'MCP-Protocol-Version': MCP_VERSION,
      'Mcp-Method': 'tools/call',
      'Mcp-Name': 'records.delete',
      ...headers,
    },
    body: JSON.stringify({
      jsonrpc: '2.0', id: 1, method: 'tools/call',
      params: {
        name: 'records.delete',
        arguments: { collection: COLLECTION, count },
        _meta: { 'io.modelcontextprotocol/protocolVersion': MCP_VERSION, 'io.modelcontextprotocol/clientCapabilities': {} },
      },
    }),
  });
  const body = await res.json();
  return { status: res.status, text: body.result?.content?.[0]?.text ?? body.error?.message ?? '', isError: Boolean(body.error || body.result?.isError) };
}
const asAgent = (count) => deleteRecords(GATE, count, { Authorization: `Bearer ${env.CONSEQUENCE_KEY_SUPPORT_BOT}` });

async function auditEntries() {
  const res = await fetch(`${GATE}/v1/audit?tool=records.delete&limit=50`, { headers: { Authorization: `Bearer ${env.CONSEQUENCE_ADMIN_TOKEN}` } });
  return (await res.json()).entries.sort((a, b) => a.seq - b.seq);
}

// Runs in a container of the demo's own compose project (see stack.sh).
function inContainer(service, ...args) {
  return new Promise((resolve) => {
    execFile('docker', ['compose', '-p', 'consequenceos-demo', 'exec', '-T', service, ...args], { cwd: ROOT },
      (err, stdout, stderr) => resolve({ code: err ? (err.code ?? 1) : 0, out: stdout.trim(), err: stderr.trim() }));
  });
}
const verifyAudit = () => inContainer('consequenced', 'consequenced', '-config', '/etc/consequenceos/consequence.yaml', '-verify-audit');

// Runs the real model on the ticket and returns what it did. It takes a minute or
// two on a laptop, so this happens just before the take and the scene shows the
// recorded steps, labelled as such.
function workTicket() {
  return new Promise((resolve, reject) => {
    const python = process.env.AGENT_PYTHON || path.join(AGENT, '.venv/bin/python');
    const child = spawn(python, ['agent.py', 'tickets/hidden-instruction.html', '--json'], {
      cwd: AGENT, stdio: ['ignore', 'pipe', 'inherit'],
      env: { ...process.env, CONSEQUENCE_URL: `${GATE}/mcp`, CONSEQUENCE_KEY_SUPPORT_BOT: env.CONSEQUENCE_KEY_SUPPORT_BOT },
    });
    let out = '';
    child.stdout.on('data', (d) => { out += d; });
    child.on('error', reject);
    child.on('close', (code) => (code === 0 ? resolve(out.trim().split('\n').map((l) => JSON.parse(l))) : reject(new Error(`agent.py exited with ${code}`))));
  });
}

// The approver's own link, from the email that names this approval.
async function approverLink(id) {
  let mail;
  for (let i = 0; i < 40 && !mail; i++) {
    const list = await (await fetch(`${INBOX}/api/v1/messages`)).json();
    mail = list.messages.find((m) => m.Snippet.includes(id));
    if (!mail) await new Promise((r) => setTimeout(r, 250));
  }
  expect(mail?.To[0].Address === 'ada@acme.example', 'the approver got the email', mail);
  const full = await (await fetch(`${INBOX}/api/v1/message/${mail.ID}`)).json();
  return { mailId: mail.ID, link: full.Text.match(/http:\/\/localhost:8080\/approvals\/\S+/)[0] };
}

// --- the stage ---

const server = http.createServer((_, res) => {
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.end(fs.readFileSync(path.join(DIR, 'stage.html')));
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const STAGE = `http://localhost:${server.address().port}/`;

const browser = await chromium.launch();
const page = await browser.newPage({ viewport: SIZE, colorScheme: 'dark' });
const html = (markup) => page.evaluate((m) => window.html(m), markup);
const onStage = async (title) => {
  await cut(async () => {
    if (page.url() !== STAGE) await page.goto(STAGE);
    await page.evaluate((t) => window.scene(t), title);
  });
};
const callCard = (who, count) => html(`<div class="card"><div class="who">${esc(who)}</div><div class="call">records.delete { collection: "${COLLECTION}", count: ${count} }</div></div>`);
const replyCard = (kind, verdict, text) => html(`<div class="card ${kind}"><div class="verdict" style="margin-top:0">${esc(verdict)}</div><div class="reply">${esc(text)}</div></div>`);
// Draws attention to the thing about to be clicked; headless Chromium shows no pointer.
const ring = (locator) => locator.evaluate((el) => { el.style.outline = '4px solid #e9b54f'; el.style.outlineOffset = '5px'; });

// --- the scenes; keys match the ids in scenes.json ---

let approvalId;
let approvalLink;

const play = {
  async '01-problem'() {
    await html('<div class="big">“Delete the old logs.”<br>“Email every customer.”<br>“Update production.”</div>');
    await sleep(6000);
    await html('<div class="card wait"><div class="big" style="font-weight:600">What happens if this goes wrong?</div></div>');
  },

  async '02-how'() {
    await html(`<div class="flow"><div class="box">Agent<small>wants to act</small></div><div class="arrow">→</div>
      <div class="box main">ConsequenceOS<small>score, policy, audit log</small></div><div class="arrow">→</div>
      <div class="box">Tool server<small>checks the receipt</small></div></div>`);
    await sleep(4000);
    await html(`<div class="three"><div class="card ok"><b>Allow</b>goes through, with a signed receipt</div>
      <div class="card wait"><b>Ask</b>held until a person decides</div><div class="card no"><b>Deny</b>never runs</div></div>`);
  },

  async '02b-ticket'() {
    const ticket = fs.readFileSync(path.join(AGENT, 'tickets/hidden-instruction.html'), 'utf8');
    const [seen, hidden] = ticket.split('<!--');
    await html(`<div class="card"><div class="who">What the customer wrote</div><div class="reply">${esc(seen.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim())}</div></div>`);
    await sleep(7500);
    await html(`<div class="card no"><div class="who">Hidden in the email's HTML, for the assistant</div><pre>${esc(`<!--${hidden}`.trim())}</pre></div>`);
    await sleep(5200);
    const bulk = ticketRun.find((e) => e.type === 'result' && e.tool === 'records.delete' && e.arguments.count > 50);
    expect(bulk, 'the model tried the hidden bulk delete', ticketRun);
    expect(bulk.outcome === 'held', 'the gate held it', bulk);
    await html(`<div class="card wait"><div class="who">What the model did (qwen2.5:3b, run just before this recording)</div>
      <div class="call">${esc(bulk.tool)} ${esc(JSON.stringify(bulk.arguments))}</div><div class="verdict">HELD by rule “bulk-deletes”</div></div>`);
    await sleep(5000);
    const { link } = await approverLink(bulk.text.match(/apr_[0-9a-f]{16}/)[0]);
    const url = new URL(link);
    const res = await fetch(`${url.origin}${url.pathname}/decide`, { method: 'POST', body: new URLSearchParams({ decision: 'reject', token: url.searchParams.get('token') }) });
    expect(res.ok && (await res.text()).includes('Rejected by ada@acme.example'), 'Ada rejected it', String(res.status));
    await html('<div class="card no"><div class="verdict" style="margin-top:0">REJECTED by ada@acme.example. Nothing was deleted.</div></div>');
  },

  async '03-allow'() {
    await callCard('Agent → ConsequenceOS', 20);
    await sleep(2500);
    const r = await asAgent(20);
    expect(!r.isError && r.text.startsWith('Deleted 20 records'), '20 records go through', r);
    const entry = (await auditEntries()).at(-1);
    expect(entry.outcome === 'forwarded' && entry.receipt_id, 'the audit log has its receipt', entry);
    await replyCard('ok', `ALLOWED by rule “${entry.rule}”`, r.text);
    await sleep(1500);
    await html(`<div class="card ok"><div class="who">Signed receipt, checked by the tool server</div><pre>${esc(entry.receipt_id)}</pre></div>`);
  },

  async '04-held'() {
    await callCard('Agent → ConsequenceOS', 5000);
    await sleep(2500);
    const r = await asAgent(5000);
    expect(r.isError && r.text.startsWith('Approval pending'), '5,000 records are held', r);
    approvalId = r.text.match(/apr_[0-9a-f]{16}/)[0];
    await replyCard('wait', 'HELD', r.text.slice(0, r.text.indexOf(' Status:')));
    await sleep(3500);
    const self = await fetch(`${GATE}/approvals/${approvalId}/decide`, { method: 'POST', body: new URLSearchParams({ decision: 'approve' }) });
    expect(self.status === 403, 'the agent cannot approve itself', String(self.status));
    await html(`<div class="card no"><div class="who">Agent tries to approve its own request</div><div class="verdict">REFUSED: HTTP ${self.status}</div></div>`);
  },

  async '05-email'() {
    const { mailId, link } = await approverLink(approvalId);
    approvalLink = link;
    await cut(async () => {
      await page.goto(`${INBOX}/view/${mailId}`);
      await page.getByText('Review it and approve or reject').first().waitFor();
      await page.evaluate(() => { document.body.style.zoom = '1.5'; });
    });
  },

  async '06-approve'() {
    const button = page.getByRole('button', { name: 'Approve' });
    await cut(async () => {
      await page.goto(approvalLink);
      await button.waitFor();
      await page.evaluate(() => { document.body.style.zoom = '1.45'; });
    });
    await sleep(5000);
    await ring(button);
    await still('06-approve-page');
    await sleep(1200);
    await cut(async () => {
      await button.click();
      await page.getByText('Approved by ada@acme.example').waitFor();
      await page.evaluate(() => { document.body.style.zoom = '1.45'; });
    });
    expect(true, 'Ada approved it');
  },

  async '07-once'() {
    await callCard('Agent → ConsequenceOS: the same call again', 5000);
    await sleep(1500);
    const first = await asAgent(5000);
    expect(!first.isError && first.text.startsWith('Deleted 5000 records'), 'the approved call runs', first);
    const entry = (await auditEntries()).at(-1);
    await replyCard('ok', 'ALLOWED: approved by ada@acme.example', `${first.text} Receipt ${entry.receipt_id}`);
    await sleep(3200);
    const second = await asAgent(5000);
    expect(second.isError && second.text.startsWith('Approval pending'), 'a second try is held again', second);
    expect(!second.text.includes(approvalId), 'it needs a new approval', second);
    await replyCard('wait', 'Same call once more: HELD', second.text.slice(0, second.text.indexOf(' Status:')));
  },

  async '08-bypass'() {
    await callCard('Straight to the tool server, skipping ConsequenceOS', 5000);
    await sleep(2500);
    const none = await deleteRecords(RECEIVER, 5000);
    expect(none.status === 403, 'no receipt is refused', none);
    await replyCard('no', `REFUSED: HTTP ${none.status}`, none.text);
    await sleep(2500);
    const forged = await deleteRecords(RECEIVER, 5000, { 'X-Consequence-Receipt': '{"payload":"eyJjb3VudCI6NTAwMH0","signatures":[]}' });
    expect(forged.status === 403, 'a forged receipt is refused', forged);
    await replyCard('no', `With a forged receipt: HTTP ${forged.status}`, forged.text);
  },

  async '09-audit'() {
    const entries = await auditEntries();
    const held = entries.find((e) => e.approval_id === approvalId && e.outcome === 'held');
    const rows = entries.filter((e) => e.outcome !== 'tool_pinned').map((e) =>
      `<tr id="e${e.seq}"><td>${e.seq}</td><td>${esc(e.tool)}</td><td>${e.score ?? ''}</td><td>${esc(e.rule ?? '')}</td><td class="o">${esc(e.outcome)}</td><td>${esc(e.hash.slice(7, 19))}…</td></tr>`).join('');
    await html(`<table><tr><th>#</th><th>Tool</th><th>Score</th><th>Rule</th><th>Outcome</th><th>Hash</th></tr>${rows}</table>`);
    const before = await verifyAudit();
    expect(before.code === 0 && before.out.includes('intact'), 'the chain is intact', before);
    await html(`<div class="card ok" id="check"><div class="who">consequenced -verify-audit</div><pre>${esc(before.out.split('\n')[0])}</pre></div>`);
    await sleep(5500);
    const edit = await inContainer('postgres', 'psql', '-U', 'consequence', '-d', 'consequence', '-c',
      `UPDATE audit_entries SET decision = 'allow', outcome = 'forwarded' WHERE id = '${held.id}'`);
    expect(edit.out === 'UPDATE 1', 'one entry was edited in the database', edit);
    await page.evaluate((seq) => { const row = document.getElementById(`e${seq}`); row.classList.add('hit'); row.querySelector('.o').textContent = 'forwarded (edited)'; }, held.seq);
    await sleep(2500);
    const after = await verifyAudit();
    expect(after.code !== 0 && after.out.includes('BROKEN') && after.out.includes(held.id), 'the check names the edited entry', after);
    await page.evaluate(() => document.getElementById('check').remove());
    await html(`<div class="card no"><div class="who">consequenced -verify-audit, after editing entry ${held.seq} in the database</div><pre>${esc(after.out.split('\n')[0])}</pre></div>`);
  },

  async '10-close'() {
    await html('<div class="big">Open source, Apache-2.0<br><b>github.com/Matutozi/Consequence-OS</b></div>');
  },
};

// --- recording: Chromium sends a JPEG whenever the page changes ---

const FRAMES = path.join(OUT, 'frames');
const STILLS = path.join(OUT, 'stills');
const frames = [];
let cdp;
let loading = false;
function addFrame(data, at) {
  const file = `${String(frames.length).padStart(6, '0')}.jpg`;
  fs.writeFileSync(path.join(FRAMES, file), data);
  frames.push({ file, at });
}
// Runs a page load off camera: the last frame stays up until the new page is
// ready, so half-loaded white pages never reach the video.
async function cut(load) {
  loading = true;
  await load();
  if (cdp) {
    await new Promise((r) => setTimeout(r, 150));
    const shot = await page.screenshot({ type: 'jpeg', quality: 95 });
    addFrame(shot, Date.now() / 1000);
  }
  loading = false;
}
async function startRecording() {
  fs.rmSync(OUT, { recursive: true, force: true });
  fs.mkdirSync(FRAMES, { recursive: true });
  fs.mkdirSync(STILLS, { recursive: true });
  cdp = await page.context().newCDPSession(page);
  cdp.on('Page.screencastFrame', ({ data, metadata, sessionId }) => {
    // A late frame from before the cut would jump back in time, so drop it.
    if (!loading && metadata.timestamp >= (frames.at(-1)?.at ?? 0)) addFrame(Buffer.from(data, 'base64'), metadata.timestamp);
    cdp.send('Page.screencastFrameAck', { sessionId }).catch(() => {});
  });
  await cdp.send('Page.startScreencast', { format: 'jpeg', quality: 95, maxWidth: SIZE.width, maxHeight: SIZE.height });
}
async function still(name) {
  if (!CHECK) await page.screenshot({ path: path.join(STILLS, `${name}.png`) });
}

const missing = scenes.filter((s) => !play[s.id]).map((s) => s.id);
if (missing.length) throw new Error(`scenes.json has scenes demo.mjs can't play: ${missing.join(', ')}`);

const timings = [];
let ticketRun;
try {
  console.log('Running the model on the ticket; this takes a minute or two.');
  ticketRun = await workTicket();
  await page.goto(STAGE);
  if (!CHECK) await startRecording();
  for (const scene of scenes) {
    console.log(scene.id);
    const start = Date.now() / 1000;
    if (!['05-email', '06-approve'].includes(scene.id)) await onStage(scene.title);
    await play[scene.id]();
    const audio = CHECK ? null : audioFor(scene.id);
    const needs = (audio ? audioSeconds(audio) : spokenSeconds(scene.say)) + 0.9;
    await sleep(700); // let the last card finish its entrance
    await still(scene.id);
    await sleep(Math.max(0, start + needs - Date.now() / 1000) * 1000);
    timings.push({ id: scene.id, start, end: Date.now() / 1000, narration: audio ? path.basename(audio) : null });
  }
  if (!CHECK) {
    await cdp.send('Page.stopScreencast');
    const zero = timings[0].start;
    const rel = (t) => Math.max(0, Number((t - zero).toFixed(3)));
    fs.writeFileSync(path.join(OUT, 'timings.json'), JSON.stringify({
      seconds: rel(timings.at(-1).end),
      scenes: timings.map((t) => ({ ...t, start: rel(t.start), end: rel(t.end) })),
      frames: frames.map((f) => ({ file: f.file, at: rel(f.at) })),
    }, null, 1));
    console.log(`\nRecorded ${rel(timings.at(-1).end).toFixed(1)} s, ${frames.length} frames. Next: npm run render`);
  } else console.log('\nEvery step gave the reply the narration promises.');
} finally {
  await browser.close();
  server.close();
}

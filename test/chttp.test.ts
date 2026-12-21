/**
 * The C SDK's HTTP client (sdk-c/src/platform.c), which reads untrusted replies from site licence servers:
 * known replies, a mutation fuzzer over the reply parser (built with AddressSanitizer where the compiler has it,
 * else the undefined-behaviour sanitizer), and the whole-reply deadline against servers that answer slowly.
 */
import * as assert from 'assert';
import { spawnSync, spawn } from 'child_process';
import * as net from 'net';
import * as path from 'path';
import { findCompiler, SDK } from './c.test';
import { test, tmpdir } from './harness';

let harness: string | null | undefined;

function buildHarness(): string | null {
  if (harness !== undefined) return harness;
  const cc = findCompiler();
  if (!cc) return (harness = null);
  const out = path.join(tmpdir(), process.platform === 'win32' ? 'http_fuzz.exe' : 'http_fuzz');
  const libs = process.platform === 'win32' ? ['-lbcrypt', '-lcrypt32', '-lncrypt', '-lws2_32'] : [];
  const flavours = [
    ...(process.platform === 'win32' ? [] : [['-g', '-fsanitize=address,undefined', '-fno-sanitize-recover=all', '-fno-omit-frame-pointer']]),
    ['-fsanitize=undefined', '-fsanitize-trap=undefined'],
    [],
  ];
  const errors: string[] = [];
  for (const san of flavours) {
    const r = spawnSync(cc[0], [...cc[1], '-std=c99', '-O1', '-Wall', '-Wextra', '-Werror', ...san, ...(process.platform === 'win32' ? [] : ['-D_POSIX_C_SOURCE=200809L']),
      '-I', path.join(SDK, 'src'), '-o', out, path.join(SDK, 'tests', 'http_fuzz.c'), path.join(SDK, 'src', 'platform.c'), ...libs], { encoding: 'utf8', timeout: 600_000 });
    if (r.status === 0) {
      console.log(`        (harness built with ${san.length ? san.filter((f) => f.startsWith('-fsanitize=')).join(' ') : 'no sanitizer'})`);
      return (harness = out);
    }
    errors.push(r.stderr);
  }
  assert.fail(`http_fuzz build failed:\n${errors.join('\n')}`);
}

const run = (args: string[]) => {
  const r = spawnSync(buildHarness()!, args, { encoding: 'utf8', timeout: 300_000 });
  assert.strictEqual(r.status, 0, `http_fuzz ${args[0]}: status ${r.status} ${r.signal}\n${r.stdout}\n${r.stderr}`);
  return JSON.parse(r.stdout.trim().split(/\r?\n/).pop()!);
};

/** Runs "http_fuzz post" against a TCP server whose connections are handled by onConn (the harness runs asynchronously so the server can answer). */
async function post(onConn: (s: net.Socket) => void, timeoutMs: number, url?: string): Promise<{ rc: number; status: number; body: number; ms: number; why: string }> {
  const server = net.createServer(onConn);
  const sockets = new Set<net.Socket>();
  server.on('connection', (s) => { sockets.add(s); s.on('close', () => sockets.delete(s)); s.on('error', () => undefined); });
  await new Promise<void>((res) => server.listen(0, '127.0.0.1', () => res()));
  const target = url || `http://127.0.0.1:${(server.address() as net.AddressInfo).port}`;
  try {
    const out = await new Promise<string>((resolve, reject) => {
      const p = spawn(buildHarness()!, ['post', target, String(timeoutMs)], { stdio: ['ignore', 'pipe', 'pipe'] });
      let s = '';
      p.stdout.on('data', (d) => (s += d));
      p.stderr.on('data', (d) => (s += d));
      const t = setTimeout(() => { p.kill(); reject(new Error(`http_fuzz post did not finish:\n${s}`)); }, 60_000);
      p.on('close', (code) => { clearTimeout(t); code === 0 ? resolve(s) : reject(new Error(`http_fuzz post exited ${code}:\n${s}`)); });
    });
    return JSON.parse(out.trim().split(/\r?\n/).pop()!);
  } finally {
    for (const s of sockets) s.destroy();
    await new Promise((res) => server.close(res));
  }
}

/** Reads the request, then calls reply. */
const onRequest = (reply: (s: net.Socket) => void) => (s: net.Socket) => {
  let got = '';
  s.on('data', (d) => {
    got += d.toString('latin1');
    if (got.includes('\r\n\r\n') && got.length >= got.indexOf('\r\n\r\n') + 5) reply(s);
  });
};

test('C SDK HTTP client: known replies, 200 000 fuzzed replies under the sanitizers, and a deadline for slow servers', async () => {
  if (!buildHarness()) {
    console.log('        (skipped: no C compiler found; set DPLS_CC)');
    return;
  }
  assert.deepStrictEqual(run(['cases']), { cases: 23, failures: 0 });
  const seed = String(Date.now() % 1000000);
  const f = run(['fuzz', '200000', seed]);
  assert.strictEqual(f.runs, 200000, `seed ${seed}`);
  assert.ok(f.ok > 0 && f.refused > 0, JSON.stringify(f));

  // A normal answer.
  const good = await post(onRequest((s) => s.end('HTTP/1.1 200 OK\r\nContent-Type: application/cbor\r\nContent-Length: 4\r\n\r\nabcd')), 5000);
  assert.deepStrictEqual([good.rc, good.status, good.body], [0, 200, 4], JSON.stringify(good));

  // A server that sends a byte every 200 ms never lets the per-read timeout expire; the deadline still ends it.
  const trickle = await post(onRequest((s) => {
    s.write('HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n');
    const iv = setInterval(() => (s.destroyed ? clearInterval(iv) : s.write('a')), 200);
    s.on('close', () => clearInterval(iv));
  }), 1500);
  assert.strictEqual(trickle.rc, -2, JSON.stringify(trickle));
  assert.ok(trickle.ms >= 1300 && trickle.ms < 5000, JSON.stringify(trickle));
  assert.ok(/timed out/.test(trickle.why), trickle.why);

  // A server that never answers, one that sends too much, and one that sends something else.
  const silent = await post(() => undefined, 1000);
  assert.strictEqual(silent.rc, -2, JSON.stringify(silent));
  assert.ok(silent.ms < 4000, JSON.stringify(silent));
  const flood = await post(onRequest((s) => { s.write('HTTP/1.1 200 OK\r\n\r\n'); s.end(Buffer.alloc(200 * 1024, 0x61)); }), 5000);
  assert.strictEqual(flood.rc, -3, JSON.stringify(flood));
  const ssh = await post(onRequest((s) => s.end('SSH-2.0-OpenSSH_9.0\r\n\r\n')), 5000);
  assert.strictEqual(ssh.rc, -3, JSON.stringify(ssh));

  // Malformed URLs are refused before any connection.
  for (const u of ['ftp://x', 'http://', 'http://user@host', 'http://host:99999', 'http://host:0', 'http://[::1']) {
    const r = await post(() => undefined, 1000, u);
    assert.strictEqual(r.rc, -1, `${u}: ${JSON.stringify(r)}`);
  }
});

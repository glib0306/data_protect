/** Minimal dependency-free test runner (Node 12 compatible, works fully offline). */
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

type Fn = () => void | Promise<void>;
const tests: { name: string; fn: Fn }[] = [];

export function test(name: string, fn: Fn): void {
  tests.push({ name, fn });
}

export function tmpdir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'dpls-test-'));
}

export function throwsCode(fn: () => unknown, code: string): void {
  try {
    fn();
  } catch (e) {
    const msg = (e as Error).message;
    if (!msg.includes(code)) throw new Error(`expected ${code}, got: ${msg}`);
    return;
  }
  throw new Error(`expected ${code}, but nothing was thrown`);
}

export async function rejectsCode(p: Promise<unknown>, code: string): Promise<void> {
  try {
    await p;
  } catch (e) {
    const msg = (e as Error).message;
    if (!msg.includes(code)) throw new Error(`expected ${code}, got: ${msg}`);
    return;
  }
  throw new Error(`expected ${code}, but promise resolved`);
}

export async function run(): Promise<void> {
  let failed = 0;
  const t0 = Date.now();
  // DPLS_TEST_ONLY=text runs only the tests whose name contains text (case-insensitive).
  const only = (process.env.DPLS_TEST_ONLY || '').toLowerCase();
  const selected = only ? tests.filter((t) => t.name.toLowerCase().includes(only)) : tests;
  for (const t of selected) {
    try {
      await t.fn();
      console.log(`  ok    ${t.name}`);
    } catch (e) {
      failed++;
      console.log(`  FAIL  ${t.name}\n        ${(e as Error).stack?.split('\n').slice(0, process.env.DPLS_TEST_VERBOSE ? 60 : 3).join('\n        ')}`);
    }
  }
  console.log(`\n${selected.length - failed}/${selected.length} passed in ${Date.now() - t0} ms`);
  if (failed) process.exitCode = 1;
}

/** Compiles sdk-java into DIR/classes with the first JDK found (JAVA_HOME, then the usual Windows folders); null when there is none. */
export function compileJavaSdk(dir: string): { jdk: string; classes: string } | null {
  const { spawnSync } = require('child_process') as typeof import('child_process');
  const ROOT = path.resolve(__dirname, '..', '..');
  const cands: string[] = [];
  if (process.env.JAVA_HOME) cands.push(path.join(process.env.JAVA_HOME, 'bin'));
  for (const base of ['C:/Program Files/Java', 'C:/Program Files (x86)/Java'])
    if (fs.existsSync(base)) for (const d of fs.readdirSync(base).filter((x) => x.startsWith('jdk')).sort().reverse()) cands.push(path.join(base, d, 'bin'));
  const jdk = cands.find((c) => fs.existsSync(path.join(c, process.platform === 'win32' ? 'javac.exe' : 'javac')));
  if (!jdk) return null;
  const classes = path.join(dir, 'classes');
  fs.mkdirSync(classes, { recursive: true });
  const sources: string[] = [];
  const walk = (d: string): void =>
    fs.readdirSync(d).forEach((f) => (fs.statSync(path.join(d, f)).isDirectory() ? walk(path.join(d, f)) : f.endsWith('.java') && sources.push(path.join(d, f))));
  walk(path.join(ROOT, 'sdk-java', 'src', 'main', 'java'));
  const jc = spawnSync(path.join(jdk, 'javac'), ['-encoding', 'UTF-8', '-source', '1.8', '-target', '1.8', '-nowarn', '-d', classes, ...sources], { encoding: 'utf8' });
  if (jc.status !== 0) throw new Error(`javac failed: ${jc.stderr}`);
  return { jdk, classes };
}

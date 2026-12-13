import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import test from 'node:test';
import rules from './rules.js';
import action from './index.js';
import comments from './comment.js';
import reports from './report.js';

const entry = fileURLToPath(new URL('./index.js', import.meta.url));
const unsafe = fileURLToPath(new URL('./fixtures/vulnerable/UnsafeVault.sol', import.meta.url));
const safe = fileURLToPath(new URL('./fixtures/safe/SafeVault.sol', import.meta.url));

const cases = [
  ['SWC-107', 'target.call{value: 1}(\"\");', 'target.transfer(1);'],
  ['SWC-115', 'require(tx.origin == owner);', 'require(msg.sender == owner);'],
  ['SWC-112', 'target.delegatecall(data);', 'target.staticcall(data);'],
  ['SWC-106', 'selfdestruct(payable(owner));', 'paused = true;'],
  ['CW-MINT', 'function mint(address to) external { }', 'function mint(address to) external onlyOwner { }'],
  ['SWC-101', 'pragma solidity ^0.7.6;', 'pragma solidity ^0.8.24;'],
  ['SWC-120', 'uint n = block.timestamp % 2;', 'uint n = vrfResult % 2;'],
  ['CW-ORACLE', 'pair.getReserves();', 'feed.latestRoundData();'],
  ['CW-UNCHECKED', 'recipient.send(1);', 'require(recipient.send(1));'],
  ['CW-DIV', 'amount / shares * rate;', 'amount * rate / shares;'],
];

for (const [id, positive, negative] of cases) {
  test(id, () => {
    assert.ok(rules.scanSource(positive).some((result) => result.id === id));
    assert.ok(!rules.scanSource(negative).some((result) => result.id === id));
    assert.deepEqual(rules.scanSource('// ' + positive), []);
  });
}

test('multiline calls, signatures and CRLF locations survive comment and literal masking', () => {
  const source = [
    '/* tx.origin',
    'selfdestruct(a); */',
    'string memory s = "escaped \\" target.call()";',
    'function initialize(',
    '    address owner',
    ') external { }',
    'require(tx',
    '    .origin == owner); selfdestruct(a);',
    'target.call{',
    '    value: 1',
    '}("");',
    'target.delegatecall(',
    '    payload',
    ');',
  ].join('\r\n');
  assert.deepEqual(rules.scanSource(source).map(({ id, line, column }) => [id, line, column]), [
    ['CW-MINT', 4, 1], ['SWC-115', 7, 9], ['SWC-106', 8, 24],
    ['SWC-107', 9, 7], ['CW-UNCHECKED', 9, 7], ['SWC-112', 12, 7],
  ]);
});

test('guarded entry points, interface declarations and checked sends have no findings', () => {
  for (const source of [
    'function initialize() external initializer {}',
    'function setOwner(address next) external { require(msg.sender == owner); owner = next; }',
    'function setOwner(address next) external { _checkOwner(); owner = next; }',
    'function mint(address next) external;',
    'function upgradeTo(address next) internal {}',
    'bool ok = target.send(value); require(ok);',
    'if (target.send(value)) return;',
  ]) assert.deepEqual(rules.scanSource(source), []);
});

function sandbox(t) {
  const directory = mkdtempSync(join(tmpdir(), 'cw-test-'));
  t.after(() => rmSync(directory, { recursive: true, force: true, maxRetries: 3 }));
  return directory;
}

function put(directory, relative, source) {
  const file = join(directory, relative);
  mkdirSync(join(file, '..'), { recursive: true });
  writeFileSync(file, source);
}

function run(root, temporary, inputs = {}) {
  const output = join(temporary, 'outputs');
  const summary = join(temporary, 'summary.md');
  const env = { ...process.env };
  for (const key of Object.keys(env)) {
    if (/^(GITHUB_|INPUT_)/i.test(key)) delete env[key];
  }
  writeFileSync(output, '');
  writeFileSync(summary, '');
  const result = spawnSync(process.execPath, [entry], {
    encoding: 'utf8',
    timeout: 40000,
    env: {
      ...env, GITHUB_WORKSPACE: root, RUNNER_TEMP: temporary,
      GITHUB_OUTPUT: output, GITHUB_STEP_SUMMARY: summary, ...inputs,
    },
  });
  assert.ifError(result.error);
  const outputs = Object.fromEntries(readFileSync(output, 'utf8').trim().split('\n').filter(Boolean).map((line) => {
    const separator = line.indexOf('=');
    return [line.slice(0, separator), line.slice(separator + 1)];
  }));
  return {
    ...result, outputs, summary: readFileSync(summary, 'utf8'),
    sarif: outputs['sarif-file'] && JSON.parse(readFileSync(outputs['sarif-file'], 'utf8')),
  };
}

test('workspace recursion, exclusions, explicit roots, duplicates and escapes', (t) => {
  const root = sandbox(t);
  for (const directory of ['contracts', 'node_modules', 'lib', 'test', 'out', 'artifacts', '.git']) {
    put(root, directory + '/One.sol', 'require(tx.origin == owner);');
  }
  put(root, 'contracts/ignore.txt', 'selfdestruct(a);');
  const scan = action.scanWorkspace(root, '.,contracts\ncontracts/One.sol');
  assert.equal(scan.files, 1);
  assert.deepEqual(scan.counts, { high: 1, medium: 0, low: 0 });
  assert.equal(scan.findings[0].file, 'contracts/One.sol');
  assert.equal(action.scanWorkspace(root, 'lib').files, 1);
  assert.throws(() => action.scanWorkspace(root, '../outside'), /inside the workspace/);
  assert.throws(() => action.scanWorkspace(root, root), /inside the workspace/);
  assert.throws(() => action.scanWorkspace(root, 'missing'), /missing from the checkout/);
});

test('workspace roots and intermediate symlinks cannot scan outside the checkout', (t) => {
  const root = sandbox(t);
  const outside = sandbox(t);
  put(outside, 'External.sol', 'tx.origin;');
  symlinkSync(outside, join(root, 'linked'), 'junction');
  assert.equal(action.scanWorkspace(root, '').files, 0);
  assert.equal(action.scanWorkspace(root, 'linked/External.sol').files, 0);
});

test('CLI reports the vulnerable fixture and writes SARIF before enforcing the gate', (t) => {
  const temp = sandbox(t);
  const name = 'contracts/unsafe #é%.sol';
  mkdirSync(join(temp, 'contracts'));
  copyFileSync(unsafe, join(temp, name));
  const result = run(temp, temp, { GITHUB_ACTIONS: 'true', 'INPUT_FAIL-ON-HIGH': 'true' });
  assert.equal(result.status, 1, result.stderr);
  assert.equal(result.stderr, '');
  assert.deepEqual([result.outputs.high, result.outputs.medium, result.outputs.low], ['5', '3', '1']);
  assert.match(result.summary, /tx\.origin[\s\S]*msg\.sender/);
  assert.match(result.stdout, /::error file=contracts\/unsafe #é%25.sol,line=17,col=13,title=SWC-115::/);
  assert.equal(result.sarif.version, '2.1.0');
  const runReport = result.sarif.runs[0];
  assert.equal(runReport.results.length, 9);
  const auth = runReport.results.find((finding) => finding.ruleId === 'SWC-115');
  assert.equal(runReport.tool.driver.rules[auth.ruleIndex].id, 'SWC-115');
  assert.equal(auth.level, 'error');
  assert.match(auth.message.text, /msg\.sender/);
  assert.deepEqual(auth.locations[0].physicalLocation, {
    artifactLocation: { uri: 'contracts/unsafe%20%23%C3%A9%25.sol' },
    region: { startLine: 17, startColumn: 13 },
  });
  assert.equal(run(temp, temp).status, 0);
});

test('safe fixture has zero findings and exits zero with the gate enabled', (t) => {
  const temp = sandbox(t);
  copyFileSync(safe, join(temp, 'Safe.sol'));
  const result = run(temp, temp, { 'INPUT_FAIL-ON-HIGH': 'true' });
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual([result.outputs['files-scanned'], result.outputs.high, result.outputs.medium, result.outputs.low],
    ['1', '0', '0', '0']);
  assert.deepEqual(result.sarif.runs[0].results, []);
  assert.match(result.summary, /\| 0 \| 0 \| 0 \|/);
  const invalid = run(temp, temp, { 'INPUT_FAIL-ON-HIGH': 'sometimes' });
  assert.equal(invalid.status, 1);
  assert.match(invalid.stderr, /must be true or false/);
});

function git(cwd, ...args) {
  return execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
}

test('PR diff handles shallow merge checkout, head checkout, deletion, rename and explicit paths', (t) => {
  const temp = sandbox(t);
  const origin = join(temp, 'origin');
  mkdirSync(origin);
  git(origin, 'init', '-b', 'base');
  git(origin, 'config', 'user.email', 'fixtures@example.invalid');
  git(origin, 'config', 'user.name', 'CI fixtures');
  for (const file of ['Existing.sol', 'Removed.sol', 'Rename.sol']) put(origin, file, 'tx.origin;\n');
  git(origin, 'add', '.');
  git(origin, 'commit', '-m', 'base');
  git(origin, 'switch', '-c', 'pr');
  rmSync(join(origin, 'Removed.sol'));
  renameSync(join(origin, 'Rename.sol'), join(origin, 'Renamed.sol'));
  put(origin, 'new, file.sol', 'tx.origin;\n');
  put(origin, 'other.txt', 'tx.origin;\n');
  git(origin, 'add', '-A');
  git(origin, 'commit', '-m', 'PR');
  const head = git(origin, 'rev-parse', 'HEAD');
  git(origin, 'switch', 'base');
  put(origin, 'BaseOnly.sol', 'tx.origin;\n');
  git(origin, 'add', '.');
  git(origin, 'commit', '-m', 'advance base');
  const base = git(origin, 'rev-parse', 'HEAD');
  git(origin, 'merge', '--no-ff', 'pr', '-m', 'merge PR');
  const merge = git(origin, 'rev-parse', 'HEAD');
  const checkout = join(temp, 'checkout');
  git(temp, 'clone', '--depth=1', pathToFileURL(origin).href, checkout);
  assert.equal(git(checkout, 'rev-parse', '--is-shallow-repository'), 'true');

  const event = join(temp, 'event.json');
  writeFileSync(event, JSON.stringify({ pull_request: { number: 7, base: { sha: base }, head: { sha: head } } }));
  const env = { GITHUB_EVENT_NAME: 'pull_request', GITHUB_EVENT_PATH: event, GITHUB_REF: 'refs/pull/7/merge', GITHUB_SHA: merge };
  for (const root of [checkout, origin]) {
    const result = run(root, temp, env);
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.outputs.high, '2');
    const uris = result.sarif.runs[0].results.map((finding) => finding.locations[0].physicalLocation.artifactLocation.uri);
    assert.deepEqual(uris.sort(), ['Renamed.sol', 'new%2C%20file.sol']);
    if (root === checkout) git(origin, 'switch', 'pr');
  }
  const explicit = run(checkout, temp, { ...env, INPUT_PATHS: 'Existing.sol' });
  assert.equal(explicit.outputs.high, '1');
  assert.match(explicit.summary, /Existing\.sol/);

  writeFileSync(event, JSON.stringify({ pull_request: { number: 7, base: { sha: merge }, head: { sha: head } } }));
  const empty = run(checkout, temp, env);
  assert.equal(empty.status, 0, empty.stderr);
  assert.equal(empty.outputs['files-scanned'], '0');
  assert.deepEqual(empty.sarif.runs[0].results, []);
});

test('Markdown and workflow command paths are escaped', () => {
  const summary = reports.summary({
    files: 1, counts: { high: 1, medium: 0, low: 0 },
    findings: [{ file: '<script>|@someone\n.sol', severity: 'high', line: 3, column: 1, id: 'X', title: 'Title', fix: 'Fix' }],
  });
  assert.match(summary, /&lt;script&gt;&#124;&#64;someone\\n\.sol:3:1/);
  assert.equal(reports.escapeCommand('a%,:\r\nb', true), 'a%25%2C%3A%0D%0Ab');
});

test('PR comments paginate, ignore lookalikes, update the bot comment and skip identical updates', async () => {
  const repository = 'owner/project';
  const env = { GITHUB_REPOSITORY: repository, 'INPUT_GITHUB-TOKEN': 'fake' };
  const event = { pull_request: { number: 42, head: { repo: { full_name: repository } }, base: { repo: { full_name: repository } } } };
  const requests = [];
  let botComment;
  const fakeFetch = async (url, options) => {
    requests.push({ url, ...options });
    if (url.endsWith('page=1')) {
      return Response.json([{ id: 1, body: '<!-- crypto-winter-solidity-check:v1 -->\n', user: { login: 'someone', type: 'User' } }],
        { headers: { link: '<https://api.github.com/next>; rel="next"' } });
    }
    if (url.endsWith('page=2')) return Response.json(botComment ? [botComment] : []);
    botComment = { id: 99, body: JSON.parse(options.body).body, user: { login: 'github-actions[bot]', type: 'Bot' } };
    return Response.json(botComment);
  };
  await comments.commentOnPullRequest(env, event, 'First\n', fakeFetch);
  assert.equal(requests.at(-1).method, 'POST');
  assert.match(botComment.body, /^<!-- crypto-winter-solidity-check:v1 -->\nFirst/);
  assert.match(botComment.body, /crypto-winter\.xyz\/portal\/.*0\.99\/1\.99 USDC.*No monthly subscription\.$/);
  await comments.commentOnPullRequest(env, event, 'Updated\n', fakeFetch);
  assert.equal(requests.at(-1).method, 'PATCH');
  assert.match(requests.at(-1).url, /issues\/comments\/99$/);
  await comments.commentOnPullRequest(env, event, 'Updated\n', fakeFetch);
  assert.deepEqual(requests.map(({ method }) => method), ['GET', 'GET', 'POST', 'GET', 'GET', 'PATCH', 'GET', 'GET']);

  const noRequest = () => assert.fail('Read-only PR runs should not call the API');
  await comments.commentOnPullRequest(env, { pull_request: { ...event.pull_request, head: { repo: { full_name: 'fork/project' } } } }, '', noRequest);
  await comments.commentOnPullRequest(env, { pull_request: { ...event.pull_request, user: { login: 'dependabot[bot]' } } }, '', noRequest);
  await assert.rejects(() => comments.commentOnPullRequest(env, event, '', async () => new Response('', { status: 403 })), /pull-requests: write/);
});

'use strict';

const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { scanSource } = require('./rules.js');
const { escapeCommand, report, summary } = require('./report.js');
const { commentOnPullRequest } = require('./comment.js');

const ignored = new Set(['node_modules', 'lib', 'test', 'out', 'artifacts', '.git']);
const sha = /^[a-f0-9]{40}$/i;

function git(root, args) {
  return execFileSync('git', args, {
    cwd: root,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: 30000,
    maxBuffer: 16 * 1024 * 1024,
    windowsHide: true,
    env: { ...process.env, GIT_TERMINAL_PROMPT: '0' },
  }).trimEnd();
}

function changedPaths(root, env, event) {
  const base = event.pull_request?.base?.sha;
  const head = event.pull_request?.head?.sha;
  if (!sha.test(base || '') || !sha.test(head || '')) {
    throw new Error('The pull_request event is missing valid base and head commit SHAs.');
  }

  try {
    const checkedOut = git(root, ['rev-parse', 'HEAD']);
    const mergeRef = 'refs/pull/' + event.pull_request.number + '/merge';
    const isMergeCheckout = env.GITHUB_REF === mergeRef && checkedOut === env.GITHUB_SHA;
    let comparison;
    if (isMergeCheckout) {
      try {
        git(root, ['cat-file', '-e', base + '^{commit}']);
      } catch {
        git(root, ['fetch', '--no-tags', '--depth=1', 'origin', base]);
      }
      comparison = base;
    } else if (checkedOut === head) {
      comparison = git(root, ['merge-base', base, head]);
    } else {
      throw new Error('Unexpected checkout.');
    }
    return git(root, ['diff', '--no-ext-diff', '--no-textconv', '--name-only', '-z',
      '--no-renames', '--diff-filter=ACMRT', comparison, checkedOut, '--'])
      .split('\0').filter((file) => file.endsWith('.sol'));
  } catch {
    throw new Error('Unable to determine PR changes. Use the default PR checkout with credentials for a shallow fetch, or checkout with fetch-depth: 0.');
  }
}

function scanWorkspace(workspace, input, prPaths) {
  const root = fs.realpathSync(workspace);
  const counts = { high: 0, medium: 0, low: 0 };
  const scanned = new Set();
  const findings = [];

  function walk(filename, info) {
    if (info.isSymbolicLink()) return;
    if (info.isDirectory()) {
      const entries = fs.readdirSync(filename, { withFileTypes: true }).sort((a, b) => {
        return a.name < b.name ? -1 : Number(a.name > b.name);
      });
      for (const entry of entries) {
        if (!ignored.has(entry.name.toLowerCase())) walk(path.join(filename, entry.name), entry);
      }
    } else if (info.isFile() && filename.endsWith('.sol')) {
      const key = process.platform === 'win32' ? filename.toLowerCase() : filename;
      if (scanned.has(key)) return;
      scanned.add(key);
      const file = path.relative(root, filename).split(path.sep).join('/');
      for (const finding of scanSource(fs.readFileSync(filename, 'utf8'))) {
        counts[finding.severity]++;
        findings.push({ ...finding, file });
      }
    }
  }

  const explicit = input.split(/[,\r\n]+/).map((part) => part.trim()).filter(Boolean);
  const entries = explicit.length ? explicit : prPaths ?? ['.'];
  for (const entry of entries) {
    const candidate = path.resolve(root, entry);
    const relative = path.relative(root, candidate);
    const parts = relative ? relative.split(path.sep) : [];
    if (path.isAbsolute(entry) || path.isAbsolute(relative) || parts[0] === '..') {
      throw new Error('All scan paths must be relative to and inside the workspace.');
    }
    if (parts.some((part) => part.toLowerCase() === '.git')) continue;
    if (!explicit.length && parts.some((part) => ignored.has(part.toLowerCase()))) continue;
    let current = root;
    let info = fs.lstatSync(root);
    for (const part of parts) {
      current = path.join(current, part);
      info = fs.lstatSync(current, { throwIfNoEntry: false });
      if (!info || info.isSymbolicLink()) break;
    }
    if (!info) throw new Error('A scan path is missing from the checkout: ' + JSON.stringify(entry));
    if (!info.isSymbolicLink() && (explicit.length || !prPaths || info.isFile())) walk(candidate, info);
  }
  return { files: scanned.size, counts, findings };
}

function booleanInput(env, name) {
  const value = (env['INPUT_' + name.toUpperCase()] || 'false').trim().toLowerCase();
  if (value !== 'true' && value !== 'false') throw new Error(name + ' must be true or false.');
  return value === 'true';
}

async function main(env = process.env) {
  const workspace = env.GITHUB_WORKSPACE || process.cwd();
  const paths = env.INPUT_PATHS || '';
  const failOnHigh = booleanInput(env, 'fail-on-high');
  const comment = booleanInput(env, 'comment-on-pr');
  const event = env.GITHUB_EVENT_NAME === 'pull_request'
    ? JSON.parse(fs.readFileSync(env.GITHUB_EVENT_PATH, 'utf8'))
    : null;
  const prPaths = event && !paths.split(/[,\r\n]+/).some((part) => part.trim())
    ? changedPaths(workspace, env, event)
    : undefined;
  const scan = scanWorkspace(workspace, paths, prPaths);
  const sarifFile = path.join(fs.mkdtempSync(path.join(env.RUNNER_TEMP || os.tmpdir(), 'solidity-check-')),
    'solidity-check.sarif');
  const markdown = summary(scan);
  fs.writeFileSync(sarifFile, JSON.stringify(report(scan.findings), null, 2) + '\n');
  if (env.GITHUB_STEP_SUMMARY) fs.appendFileSync(env.GITHUB_STEP_SUMMARY, markdown);
  if (env.GITHUB_OUTPUT) {
    fs.appendFileSync(env.GITHUB_OUTPUT, [
      'files-scanned=' + scan.files,
      'high=' + scan.counts.high,
      'medium=' + scan.counts.medium,
      'low=' + scan.counts.low,
      'sarif-file=' + sarifFile,
      '',
    ].join('\n'));
  }
  console.log('Solidity files scanned: %d | High: %d | Medium: %d | Low: %d',
    scan.files, scan.counts.high, scan.counts.medium, scan.counts.low);
  if (env.GITHUB_ACTIONS === 'true') {
    for (const [severity, command] of [['high', 'error'], ['medium', 'warning'], ['low', 'notice']]) {
      for (const finding of scan.findings.filter((item) => item.severity === severity).slice(0, 10)) {
        const file = escapeCommand(finding.file, true);
        const message = escapeCommand(finding.title + '. ' + finding.fix);
        console.log('::%s file=%s,line=%d,col=%d,title=%s::%s',
          command, file, finding.line, finding.column, finding.id, message);
      }
    }
  }
  if (comment && event) {
    try {
      await commentOnPullRequest(env, event, markdown);
    } catch (error) {
      console.log('::warning::' + escapeCommand('Solidity Check PR comment: ' + error.message));
    }
  }
  return Number(failOnHigh && scan.counts.high > 0);
}

if (require.main === module) {
  main().then((code) => { process.exitCode = code; }).catch((error) => {
    console.error('Solidity Check failed: ' + escapeCommand(error.message));
    process.exitCode = 1;
  });
}

module.exports = { main, scanWorkspace };

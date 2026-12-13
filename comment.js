'use strict';

const marker = '<!-- crypto-winter-solidity-check:v1 -->';
const portal = '[6-chain deep scans and AI fix patches](https://crypto-winter.xyz/portal/) · 0.99/1.99 USDC per run on Base · No monthly subscription.';

async function commentOnPullRequest(env, event, markdown, request = fetch) {
  const pr = event.pull_request;
  const repository = env.GITHUB_REPOSITORY;
  if (!repository || pr.head?.repo?.full_name?.toLowerCase() !== repository.toLowerCase() ||
      pr.base?.repo?.full_name?.toLowerCase() !== repository.toLowerCase() ||
      pr.user?.login === 'dependabot[bot]') return;

  const token = env['INPUT_GITHUB-TOKEN'];
  if (!token) throw new Error('a GitHub Actions token is required.');
  if (!/^[\w.-]+\/[\w.-]+$/.test(repository) || !Number.isSafeInteger(pr.number) || pr.number < 1) {
    throw new Error('invalid GitHub repository or pull request.');
  }

  const api = (env.GITHUB_API_URL || 'https://api.github.com').replace(/\/$/, '');
  const signal = AbortSignal.timeout(10000);
  const headers = { Authorization: 'Bearer ' + token, Accept: 'application/vnd.github+json', 'Content-Type': 'application/json' };
  const endpoint = api + '/repos/' + repository + '/issues/' + pr.number + '/comments';

  async function call(url, method, body) {
    const response = await request(url, { method, headers, body, signal, redirect: 'error' });
    if (!response.ok) {
      throw new Error('GitHub returned HTTP ' + response.status + '. Check pull-requests: write.');
    }
    return response;
  }

  const body = marker + '\n' + markdown + '\n' + portal;
  for (let page = 1; ; page++) {
    const response = await call(endpoint + '?per_page=100&page=' + page, 'GET');
    const comments = await response.json();
    const existing = comments.find((item) => item.user?.login === 'github-actions[bot]' &&
      item.user?.type === 'Bot' && item.body?.startsWith(marker + '\n') && Number.isSafeInteger(item.id));
    if (existing) {
      if (existing.body !== body) {
        await call(api + '/repos/' + repository + '/issues/comments/' + existing.id, 'PATCH', JSON.stringify({ body }));
      }
      return;
    }
    if (!response.headers.get('link')?.includes('rel="next"')) break;
  }
  await call(endpoint, 'POST', JSON.stringify({ body }));
}

module.exports = { commentOnPullRequest };

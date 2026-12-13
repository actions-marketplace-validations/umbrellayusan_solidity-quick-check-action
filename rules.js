'use strict';

const RULES = [
  {
    id: 'SWC-107', severity: 'high', score: '8.0',
    pattern: /\.\s*call\b(?:\s*\{[^{}]*\})?\s*\(/g,
    title: 'Low-level call may expose a reentrancy risk',
    fix: 'Update state before the external call, consider a reentrancy guard, and check the success flag.',
  },
  {
    id: 'SWC-115', severity: 'high', score: '8.0',
    pattern: /\btx\s*\.\s*origin\b/g,
    title: 'Use of tx.origin',
    fix: 'Use msg.sender or an audited trusted-forwarder scheme for authorization.',
  },
  {
    id: 'SWC-112', severity: 'high', score: '8.0',
    pattern: /\.\s*delegatecall\s*\(/g,
    title: 'Delegatecall executes code in the caller’s storage context',
    fix: 'Restrict the target to a trusted implementation and verify storage layout compatibility.',
  },
  {
    id: 'SWC-106', severity: 'high', score: '8.0',
    pattern: /\bselfdestruct\s*\(/g,
    title: 'Deprecated selfdestruct instruction',
    fix: 'Replace selfdestruct with an explicit lifecycle or withdrawal mechanism and review chain-specific semantics.',
  },
  {
    id: 'CW-MINT', severity: 'high', score: '8.0',
    pattern: /\bfunction\s+(?:mint|setOwner|upgradeTo|upgradeToAndCall|initialize)\s*(?=\()/g,
    title: 'Sensitive entry point has no recognized authorization guard',
    fix: 'Guard the entry point with appropriate authorization. Protect one-time setup with an initializer and lock implementation contracts.',
  },
  {
    id: 'SWC-101', severity: 'medium', score: '5.0',
    pattern: /\bpragma\s+solidity\s*(?:[~^<>=]+\s*)?0\.[0-7]\./g,
    title: 'Pragma allows a compiler without built-in overflow checks',
    fix: 'Set the minimum compiler version to Solidity 0.8 or higher and review arithmetic.',
  },
  {
    id: 'SWC-120', severity: 'medium', score: '5.0',
    pattern: /\bblock\s*\.\s*(?:timestamp|prevrandao|difficulty|number)\s*%|\bkeccak256\s*\([ \t\r\n]{0,128}(?:abi\s*\.\s*encode(?:Packed)?\s*\()?(?:[^();{}]{0,512})\bblock\s*\.\s*(?:timestamp|prevrandao|difficulty|number)\b/g,
    title: 'Possible randomness from block attributes',
    fix: 'Use a verifiable randomness source or a reviewed commit-reveal scheme for unpredictable outcomes.',
  },
  {
    id: 'CW-ORACLE', severity: 'medium', score: '5.0',
    pattern: /\.\s*(?:getReserves|slot0)\s*\(\s*\)/g,
    title: 'Spot AMM state may be unsafe as a price source',
    fix: 'For price-sensitive decisions, use a validated price feed or a suitable time-weighted average.',
  },
  {
    id: 'CW-UNCHECKED', severity: 'medium', score: '5.0',
    pattern: /\.\s*(?:call|send)\b(?:\s*\{[^{}]*\})?\s*(?=\()/g,
    title: 'Discarded low-level call success flag',
    fix: 'Capture the success flag and handle failure explicitly.',
  },
  {
    id: 'CW-DIV', severity: 'low', score: '2.0',
    pattern: /\/\s*(?:[a-zA-Z_$][\w$]*|\d[\d_]*)\s*\*/g,
    title: 'Integer division before multiplication may lose precision',
    fix: 'Multiply before dividing when safe, or use an audited full-precision mulDiv implementation.',
  },
];

function closeParen(source, start) {
  let depth = 1;
  for (let offset = start + 1; offset < source.length; offset++) {
    const character = source[offset];
    if (character === '(') depth++;
    if (character === ')' && --depth === 0) return offset;
    if (character === ';' || character === '{' || character === '}') break;
  }
  return -1;
}

function hasUnguardedEntryPoint(source, open) {
  const close = closeParen(source, open);
  if (close === -1) return false;
  const header = /^[^;{}]*\{/.exec(source.slice(close + 1))?.[0];
  if (!header || !/\b(?:public|external)\b/.test(header)) return false;
  if (/\b(?:onlyOwner|onlyRole|onlyAdmin|initializer|reinitializer)\b/.test(header)) return false;
  const body = source.slice(close + 1 + header.length).trimStart();
  return !/^(?:_checkOwner\s*\(\s*\)\s*;|_checkRole\s*\(|require\s*\(\s*(?:msg\s*\.\s*sender\s*==|[\w.]+\s*==\s*msg\s*\.\s*sender\b))/.test(body);
}

function discardsReturn(source, start, open) {
  const close = closeParen(source, open);
  if (close === -1 || !/^\s*;/.test(source.slice(close + 1))) return false;
  const boundary = Math.max(source.lastIndexOf(';', start), source.lastIndexOf('{', start), source.lastIndexOf('}', start));
  return /^\s*[\w$]+(?:\s*\.\s*[\w$]+|\s*\[[^\];]*\])*\s*$/.test(source.slice(boundary + 1, start));
}

function scanSource(source) {
  // Mask comments and literals without changing offsets or line breaks.
  const cleaned = source.replace(/\/\/[^\r\n]*|\/\*[\s\S]*?(?:\*\/|$)|"(?:\\[\s\S]|[^"\\\r\n])*"|'(?:\\[\s\S]|[^'\\\r\n])*'/g,
    (match) => match.replace(/[^\r\n]/g, ' '));
  const findings = [];
  for (const rule of RULES) {
    for (const match of cleaned.matchAll(rule.pattern)) {
      const end = match.index + match[0].length;
      if (rule.id === 'CW-MINT' && !hasUnguardedEntryPoint(cleaned, end)) continue;
      if (rule.id === 'CW-UNCHECKED' && !discardsReturn(cleaned, match.index, end)) continue;
      findings.push({ id: rule.id, severity: rule.severity, title: rule.title, fix: rule.fix, offset: match.index });
    }
  }

  let line = 1;
  let lineStart = 0;
  let offset = 0;
  return findings.sort((a, b) => a.offset - b.offset).map(({ offset: start, ...finding }) => {
    for (; offset < start; offset++) {
      if (source[offset] === '\n' || (source[offset] === '\r' && source[offset + 1] !== '\n')) {
        line++;
        lineStart = offset + 1;
      }
    }
    return { ...finding, line, column: start - lineStart + 1 };
  });
}

module.exports = { RULES, scanSource };

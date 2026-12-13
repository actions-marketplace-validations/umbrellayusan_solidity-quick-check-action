'use strict';

const { RULES } = require('./rules.js');

const levels = { high: 'error', medium: 'warning', low: 'note' };
const label = { high: 'High', medium: 'Medium', low: 'Low' };
const rank = { high: 0, medium: 1, low: 2 };

function escapeCommand(value, property = false) {
  const escaped = value.replaceAll('%', '%25').replaceAll('\r', '%0D').replaceAll('\n', '%0A');
  return property ? escaped.replaceAll(':', '%3A').replaceAll(',', '%2C') : escaped;
}

function displayPath(file) {
  return file.replace(/[\p{Cc}\p{Cf}]/gu, (character) => JSON.stringify(character).slice(1, -1))
    .replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
    .replaceAll('|', '&#124;').replaceAll('@', '&#64;');
}

function summary({ files, counts, findings }) {
  const limit = 25;
  const lines = [
    '## Crypto winter Solidity Check', '',
    'Solidity files scanned: ' + files, '',
    '| High | Medium | Low |',
    '| ---: | ---: | ---: |',
    '| ' + counts.high + ' | ' + counts.medium + ' | ' + counts.low + ' |',
  ];
  if (findings.length) {
    lines.push('', '| Severity | Location | Finding and suggested fix |', '| --- | --- | --- |');
    const sorted = [...findings].sort((a, b) => rank[a.severity] - rank[b.severity]);
    for (const finding of sorted.slice(0, limit)) {
      const location = '<code>' + displayPath(finding.file) + ':' + finding.line + ':' + finding.column + '</code>';
      lines.push('| ' + label[finding.severity] + ' | ' + location + ' | **' + finding.id + '** ' +
        finding.title + '. ' + finding.fix + ' |');
    }
    if (findings.length > limit) lines.push('', 'Showing ' + limit + ' of ' + findings.length + ' findings. See SARIF for the full list.');
  }
  return lines.join('\n') + '\n';
}

function report(findings) {
  const ruleIndex = new Map(RULES.map((rule, index) => [rule.id, index]));
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: 'Crypto winter Solidity Check',
          rules: RULES.map((rule) => ({
            id: rule.id,
            shortDescription: { text: rule.title },
            fullDescription: { text: rule.title },
            help: { text: rule.fix },
            defaultConfiguration: { level: levels[rule.severity] },
            properties: { tags: ['security'], 'security-severity': rule.score },
          })),
        },
      },
      columnKind: 'utf16CodeUnits',
      results: findings.map((finding) => ({
        ruleId: finding.id,
        ruleIndex: ruleIndex.get(finding.id),
        level: levels[finding.severity],
        message: { text: finding.title + '. ' + finding.fix },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: finding.file.split('/').map(encodeURIComponent).join('/') },
            region: { startLine: finding.line, startColumn: finding.column },
          },
        }],
      })),
    }],
  };
}

module.exports = { escapeCommand, report, summary };

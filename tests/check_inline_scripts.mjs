import { readFileSync, writeFileSync, rmSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
const scripts = [...html.matchAll(/<script(\s[^>]*)?>([\s\S]*?)<\/script>/gi)]
  .map((match) => ({ attrs: match[1] || '', content: match[2] }))
  .filter(({ content }) => content.trim());

if (scripts.length === 0) throw new Error('No inline scripts found in index.html');

for (const [index, { attrs, content }] of scripts.entries()) {
  if (/type\s*=\s*["']application\/ld\+json["']/i.test(attrs)) {
    JSON.parse(content);
    continue;
  }
  const file = join(root, `.inline-script-${index}.check.js`);
  try {
    writeFileSync(file, content, 'utf8');
    execFileSync(process.execPath, ['--check', file], { stdio: 'pipe' });
  } finally {
    rmSync(file, { force: true });
  }
}

console.log(`Inline script syntax check passed: ${scripts.length} scripts.`);

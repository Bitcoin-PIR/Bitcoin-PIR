import { readFileSync } from 'node:fs';

// @noble/curves pins @noble/hashes to an exact version, and @scure/bip32 (a
// dependency of @cashu/cashu-ts) pins both. When one of them moves and the
// others have not followed, npm installs a second copy under the dependant
// and the page ships two versions of the same curve and hash code.
const singleCopy = ['@noble/curves', '@noble/hashes'];

const lockUrl = new URL('../package-lock.json', import.meta.url);
const { packages } = JSON.parse(readFileSync(lockUrl, 'utf8'));

const problems = [];
for (const name of singleCopy) {
  const copies = Object.entries(packages).filter(
    ([path]) => path === `node_modules/${name}` || path.endsWith(`/node_modules/${name}`),
  );
  if (copies.length > 1) {
    problems.push(
      `package-lock.json holds ${copies.length} copies of ${name}:\n` +
        copies.map(([path, entry]) => `  ${entry.version}  ${path}`).join('\n'),
    );
  }
}

if (problems.length > 0) {
  throw new Error(
    `${problems.join('\n')}\n` +
      'Move the packages that pin it to releases that agree on one version, or hold the bump.',
  );
}

process.stdout.write(`verified the lockfile holds one copy of ${singleCopy.join(' and ')}\n`);

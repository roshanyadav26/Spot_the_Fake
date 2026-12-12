import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

test('extension account form stays enabled when account sign-in is available', async () => {
  const source = await readFile(new URL('../options.js', import.meta.url), 'utf8');

  assert.match(source, /const accountSignInAvailable = true;/);
  for (const control of ['accountLogin', 'accountEmail', 'accountPassword']) {
    const expectedAssignments = control === 'accountLogin' ? 3 : 2;
    assert.equal(source.match(new RegExp(`${control}\\.disabled = !accountSignInAvailable;`, 'g'))?.length, expectedAssignments);
    if (control !== 'accountLogin') {
      assert.doesNotMatch(source, new RegExp(`${control}\\.disabled = true;`));
    }
  }
});

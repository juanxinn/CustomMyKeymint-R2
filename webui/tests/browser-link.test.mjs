import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import vm from 'node:vm'
import ts from 'typescript'

function openBrowser(commands = []) {
  const source = readFileSync(new URL('../src/cli.ts', import.meta.url), 'utf8')
  const start = source.indexOf('  async openBrowser(url: string): Promise<void> {')
  assert.ok(start >= 0, 'Missing openBrowser')
  const end = source.indexOf('\n  }\n', start) + '\n  }'.length
  const declaration = source.slice(start, end)
    .replace(/^  /gm, '')
    .replace('async openBrowser', 'async function openBrowser')
  const javascript = `${ts.transpileModule(declaration, {
    compilerOptions: { target: ts.ScriptTarget.ES2022 },
  }).outputText}\nopenBrowser`
  return vm.runInNewContext(javascript, {
    URL,
    shellQuote: value => `'${value.replace(/'/g, `'\\''`)}'`,
    getCurrentAndroidUserId: async () => 10,
    exec: async command => {
      commands.push(command)
      return { errno: 0, stdout: '', stderr: '' }
    },
  })
}

test('only the allowlisted plan 3 HTTPS site is opened in the current Android user', async () => {
  const commands = []
  await openBrowser(commands)('https://keybox.kowx712.cc/')
  assert.deepEqual(commands, [
    "/system/bin/am start --user 10 -a android.intent.action.VIEW -d 'https://keybox.kowx712.cc/'",
  ])
})

test('arbitrary URLs never reach the shell', async () => {
  for (const url of [
    'http://keybox.kowx712.cc/',
    'https://keybox.kowx712.cc.evil.example/',
    'https://evil.example/?next=https://keybox.kowx712.cc/',
    'https://user@keybox.kowx712.cc/',
    'https://keybox.kowx712.cc:8443/',
    "https://keybox.kowx712.cc/';id;'",
    'not a url',
  ]) {
    const commands = []
    await assert.rejects(openBrowser(commands)(url), /Invalid browser URL|Browser URL is not allowed/)
    assert.deepEqual(commands, [])
  }
})

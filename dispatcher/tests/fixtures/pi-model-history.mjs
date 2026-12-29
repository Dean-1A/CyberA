// Exercise the production-pinned pi-ai history adapter, not a reimplementation.
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
const root = process.argv[2];
assert.equal(JSON.parse(readFileSync(`${root}/package.json`, 'utf8')).version, '1.4.0');
// npm may hoist pi-ai beside pi-coding-agent; do not assume a nested install.
const require = createRequire(`${root}/package.json`);
const aiRoot = (require.resolve.paths('@earendil-works/pi-ai') || [])
  .map(path => join(path, '@earendil-works/pi-ai'))
  .find(path => existsSync(join(path, 'package.json')));
assert(aiRoot, 'The pinned Pi installation must resolve pi-ai');
assert.equal(JSON.parse(readFileSync(join(aiRoot, 'package.json'), 'utf8')).version, '1.4.0');
const { transformMessages } = await import(pathToFileURL(
  join(aiRoot, 'dist/api/transform-messages.js')));
const original = [
  { role: 'user', content: 'Original task', timestamp: 1 },
  { role: 'assistant', provider: 'agent-dispatcher', api: 'openai-responses', model: 'a',
    stopReason: 'toolUse', content: [
      { type: 'thinking', thinking: 'Useful explanation', thinkingSignature: 'opaque-signature' },
      { type: 'thinking', thinking: '', redacted: true, thinkingSignature: 'encrypted-private' },
      { type: 'toolCall', id: 'call_id|fc_id', name: 'bash', arguments: {command: 'echo done'}, thoughtSignature: 'tool-signature' },
    ] },
  { role: 'toolResult', toolCallId: 'call_id|fc_id', toolName: 'bash', content: [{type: 'text', text: 'persisted-result'}], isError: false },
  { role: 'assistant', provider: 'agent-dispatcher', api: 'openai-responses', model: 'a', stopReason: 'error', content: [{type: 'text', text: 'partial-error-turn'}] },
  { role: 'assistant', provider: 'agent-dispatcher', api: 'openai-responses', model: 'a', stopReason: 'aborted', content: [{type: 'text', text: 'partial-aborted-turn'}] },
];
const snapshot = JSON.stringify(original);
for (const api of ['openai-responses', 'openai-completions', 'anthropic-messages']) {
  const adapted = transformMessages(original, {id: 'b', provider: 'agent-dispatcher', api, input: ['text']}, id => id.replaceAll('|', '_'));
  const serialized = JSON.stringify(adapted);
  // Since Pi 1.3, foreign-model thinking is omitted rather than replayed as
  // visible answer text. The tool call and its result survive across APIs.
  assert.equal(adapted[1].content[0].type, 'toolCall');
  assert(!serialized.includes('Useful explanation'));
  assert(serialized.includes('persisted-result'));
  for (const forbidden of ['opaque-signature', 'encrypted-private', 'tool-signature', 'partial-error-turn', 'partial-aborted-turn']) assert(!serialized.includes(forbidden));
  const call = adapted[1].content.find(block => block.type === 'toolCall');
  assert.equal(call.id, adapted[2].toolCallId);
  assert.equal(JSON.stringify(original), snapshot, 'adapter must not mutate persisted source');
}
console.log(JSON.stringify({version: '1.4.0', checked: ['thinking', 'redacted', 'tool-id', 'error', 'aborted', 'immutable-history']}));

// A fixed-Pi API probe, independent of the production budget implementation.
import type { ExtensionAPI } from '@earendil-works/pi-coding-agent';

export default function (pi: ExtensionAPI) {
  let completed = 0;
  let started = false;
  let stopping = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  pi.on('before_agent_start', (_event, ctx) => {
    if (started) return; // Automatic retries must not reset the clock.
    started = true;
    const ms = Number(process.env.TEST_BUDGET_MS || 0);
    if (ms) timer = setTimeout(() => {
      stopping = true;
      pi.appendEntry('budget-probe', {reason: 'time_budget', completed});
      ctx.abort();
    }, ms);
  });
  pi.on('message_end', (event, ctx) => {
    const m = event.message;
    if (stopping && ctx.signal?.aborted && m.role === 'assistant' && m.stopReason === 'error'
        && m.errorMessage === 'This operation was aborted') {
      return {message: {...m, stopReason: 'aborted' as const}};
    }
  });
  pi.on('turn_end', (event, ctx) => {
    if (event.message.stopReason === 'error' || event.message.stopReason === 'aborted') return;
    completed += 1;
    pi.appendEntry('budget-probe', {completed, tools: event.toolResults.length});
    const max = Number(process.env.TEST_MAX_TURNS || 0);
    if (max && completed >= max && !ctx.signal?.aborted) {
      stopping = true;
      pi.appendEntry('budget-probe', {reason: 'max_turns', completed});
      ctx.abort();
    }
  });
  pi.on('session_shutdown', () => { if (timer) clearTimeout(timer); });
}

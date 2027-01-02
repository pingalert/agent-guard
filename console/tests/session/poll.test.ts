import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import { startPoll } from '../../lib/session/poll';

const doc = Object.assign(new EventTarget(), { visibilityState: 'visible' as DocumentVisibilityState });
const advance = (ms: number) => vi.advanceTimersByTimeAsync(ms);
const poll = vi.fn<() => Promise<boolean>>();
let stop: () => void;

beforeEach(() => {
  vi.useFakeTimers();
  vi.stubGlobal('document', doc);
  poll.mockResolvedValue(true);
});
afterEach(() => {
  stop();
  doc.visibilityState = 'visible';
  poll.mockReset();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

function visibility(state: DocumentVisibilityState) {
  doc.visibilityState = state;
  doc.dispatchEvent(new Event('visibilitychange'));
}

async function next(ms: number, count: number) {
  await advance(ms - 1);
  expect(poll).toHaveBeenCalledTimes(count - 1);
  await advance(1);
  expect(poll).toHaveBeenCalledTimes(count);
}

test('usePoll polls every 10 s by default', async () => {
  stop = startPoll(poll);
  await next(10_000, 1);
  await next(10_000, 2);
});

test('usePoll stops when hidden and resumes when visible', async () => {
  stop = startPoll(poll);
  await next(10_000, 1);
  visibility('hidden');
  expect(vi.getTimerCount()).toBe(0);
  await advance(120_000);
  expect(poll).toHaveBeenCalledTimes(1);
  visibility('visible');
  expect(poll).toHaveBeenCalledTimes(2);
  await next(10_000, 3);
});

test('usePoll does not start while hidden', async () => {
  visibility('hidden');
  stop = startPoll(poll);
  expect(vi.getTimerCount()).toBe(0);
  await advance(120_000);
  expect(poll).not.toHaveBeenCalled();
  visibility('visible');
  expect(poll).toHaveBeenCalledTimes(1);
});

test('usePoll backs off and recovers', async () => {
  const start = Date.now();
  const seconds: number[] = [];
  poll.mockImplementation(async () => {
    seconds.push((Date.now() - start) / 1000);
    return seconds.length > 4;
  });
  stop = startPoll(poll);
  for (const [index, delay] of [10, 20, 40, 60, 60, 10].entries()) await next(delay * 1000, index + 1);
  expect(seconds).toEqual([10, 30, 70, 130, 190, 200]);
  console.log(`Poll calls in seconds: ${seconds.join(', ')}`);
});

test('usePoll treats a rejected call as a failure', async () => {
  poll.mockRejectedValueOnce(new Error());
  stop = startPoll(poll);
  await next(10_000, 1);
  await next(20_000, 2);
});

test('usePoll never overlaps calls', async () => {
  const pending = Promise.withResolvers<boolean>();
  poll.mockReturnValueOnce(pending.promise);
  stop = startPoll(poll);
  await next(10_000, 1);
  await advance(25_000);
  visibility('visible');
  expect(poll).toHaveBeenCalledTimes(1);
  pending.resolve(true);
  await next(10_000, 2);
});

test('usePoll stops after cleanup', async () => {
  const pending = Promise.withResolvers<boolean>();
  poll.mockReturnValueOnce(pending.promise);
  stop = startPoll(poll);
  await next(10_000, 1);
  stop();
  pending.resolve(true);
  await advance(0);
  expect(vi.getTimerCount()).toBe(0);
  await advance(120_000);
  visibility('visible');
  expect(poll).toHaveBeenCalledTimes(1);
});

test('usePoll honours intervalMs', async () => {
  poll.mockResolvedValueOnce(false);
  stop = startPoll(poll, { intervalMs: 30_000 });
  await next(30_000, 1);
  await next(60_000, 2);
});

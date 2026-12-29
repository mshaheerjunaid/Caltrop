// Runs before any script of every page and frame, when recording and when
// replaying. Pages that build URLs from Math.random or the current time
// would otherwise ask for different URLs on every load and miss the
// archive. Math.random becomes a seeded mulberry32 generator, a small
// public-domain PRNG, and Date starts at the moment the archive was
// recorded and then advances with the real monotonic clock, so timers and
// animations still run at the right speed. The seed and start time come
// from the archive; the harness replaces the two placeholders below.
(() => {
  let state = __SEED__ >>> 0;
  Math.random = function random() {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const RealDate = Date;
  const start = __CLOCK_MS__;
  const base = performance.now();
  const now = () => start + (performance.now() - base);
  function SteadyDate(...args) {
    if (!new.target) {
      return new RealDate(now()).toString();
    }
    return args.length ? new RealDate(...args) : new RealDate(now());
  }
  SteadyDate.prototype = RealDate.prototype;
  SteadyDate.now = now;
  SteadyDate.parse = RealDate.parse;
  SteadyDate.UTC = RealDate.UTC;
  Object.defineProperty(SteadyDate.prototype, 'constructor', { value: SteadyDate });
  globalThis.Date = SteadyDate;
})();

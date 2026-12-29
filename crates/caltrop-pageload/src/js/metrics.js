// Read once the page has loaded and the network has gone quiet. Every time
// is in milliseconds from the start of navigation, from the page's own
// Navigation Timing and Paint Timing entries; Lighthouse and WebPageTest
// report the same measures. Largest Contentful Paint is the last candidate
// the browser reported before the read.
(async () => {
  const nav = performance.getEntriesByType('navigation')[0];
  const paint = {};
  for (const p of performance.getEntriesByType('paint')) {
    paint[p.name] = p.startTime;
  }
  let lcp = null;
  try {
    const po = new PerformanceObserver(() => {});
    po.observe({ type: 'largest-contentful-paint', buffered: true });
    const entries = po.takeRecords();
    po.disconnect();
    if (entries.length) {
      lcp = entries[entries.length - 1].startTime;
    }
  } catch (e) {
    lcp = null;
  }
  if (lcp === null) {
    lcp = await new Promise((resolve) => {
      let last = null;
      try {
        const po = new PerformanceObserver((list) => {
          const e = list.getEntries();
          if (e.length) {
            last = e[e.length - 1].startTime;
          }
        });
        po.observe({ type: 'largest-contentful-paint', buffered: true });
        setTimeout(() => {
          po.disconnect();
          resolve(last);
        }, 200);
      } catch (e) {
        resolve(null);
      }
    });
  }
  const t = (v) => (typeof v === 'number' && v > 0 ? v : null);
  return JSON.stringify({
    ttfb: t(nav && nav.responseStart),
    dcl: t(nav && nav.domContentLoadedEventEnd),
    load: t(nav && nav.loadEventEnd),
    fcp: t(paint['first-contentful-paint']),
    lcp: t(lcp),
    resources: performance.getEntriesByType('resource').length,
    url: location.href,
  });
})()

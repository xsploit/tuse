// Tuse notifications: shows what the Pi pushes, and opens the right chat when tapped.
// It never talks to the Pi and holds no key; the push arrives already decrypted by the browser.
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', event => event.waitUntil(self.clients.claim()));

self.addEventListener('push', event => {
  let message = {};
  try { message = event.data ? event.data.json() : {}; } catch { message = {body: event.data?.text() || ''}; }
  event.waitUntil((async () => {
    // a reply you are looking at needs no notification; a question that waits for your OK always gets one
    const windows = await self.clients.matchAll({type: 'window', includeUncontrolled: true});
    const watching = windows.some(w => w.visibilityState === 'visible' && w.focused) && message.kind !== 'approval' && message.kind !== 'test';
    // Chrome allows a push with nothing shown while the app is in front; Safari and Firefox count it against the site
    if (watching && self.navigator.userAgentData) return;
    const answers = Array.isArray(message.answers) ? message.answers.filter(a => typeof a === 'string').slice(0, 2) : [];
    const icon = typeof message.icon === 'string' && message.icon.startsWith('/') ? message.icon : '/icon-192.png';
    await self.registration.showNotification(message.title || 'Tuse', {
      body: message.body || '',
      tag: message.tag || undefined,
      renotify: Boolean(message.tag),
      icon,                 // the agent's face, big on the left
      badge: '/badge.png',  // the small white T in the status bar
      requireInteraction: message.kind === 'approval',
      // the answers it offered, as buttons; tapping one sends it as your reply
      actions: answers.map((title, index) => ({action: 'answer-' + index, title})),
      data: {url: message.url || '/', chat: typeof message.chat === 'string' ? message.chat : '', answers},
    });
    // without a tag this would close every notification, approvals too
    if (watching && message.tag) (await self.registration.getNotifications({tag: message.tag})).forEach(n => n.close());
  })());
});

self.addEventListener('notificationclick', event => {
  event.notification.close();
  const data = event.notification.data || {};
  const url = new URL(data.url || '/', self.location.origin);
  if (url.origin !== self.location.origin) return;
  const index = /^answer-(\d)$/.exec(event.action || '');
  const say = index ? data.answers?.[Number(index[1])] : null;
  event.waitUntil((async () => {
    // an answer button: kept here for the app to send. Never in the address, so no link can send words for you.
    if (say) await (await caches.open('tuse-answer')).put('/answer', new Response(JSON.stringify({chat: data.chat || 'main', say, at: Date.now()})));
    const windows = await self.clients.matchAll({type: 'window', includeUncontrolled: true});
    // the app itself, not a leftover sign-in page from the same address
    const open = windows.find(w => { const u = new URL(w.url); return u.origin === url.origin && u.pathname === '/'; });
    if (open) {
      open.postMessage({open: url.pathname + url.search, answer: Boolean(say)});
      return open.focus();
    }
    return self.clients.openWindow(url.href);
  })());
});

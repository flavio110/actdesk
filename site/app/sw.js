/* ActDesk service worker.
 * Cache-first for the app shell (same-origin static files).
 * Network-only for agent calls: anything cross-origin (the agent lives on
 * another origin — the user's machine), any /mcp or /health request, and
 * any non-GET request is never cached and never served from cache.
 */
'use strict';

var CACHE = 'actdesk-app-v1';
var SHELL = [
  './',
  'index.html',
  'app.css',
  'app.js',
  'manifest.webmanifest',
  'icons/icon-192.png',
  'icons/icon-512.png',
  '../assets/logo.svg'
];

self.addEventListener('install', function (event) {
  event.waitUntil(
    caches.open(CACHE).then(function (cache) {
      return cache.addAll(SHELL);
    }).then(function () { return self.skipWaiting(); })
  );
});

self.addEventListener('activate', function (event) {
  event.waitUntil(
    caches.keys().then(function (keys) {
      return Promise.all(keys.map(function (k) {
        return k === CACHE ? null : caches.delete(k);
      }));
    }).then(function () { return self.clients.claim(); })
  );
});

self.addEventListener('fetch', function (event) {
  var req = event.request;
  var url = new URL(req.url);

  // Network-only: non-GET, agent endpoints, and anything cross-origin.
  if (req.method !== 'GET' ||
      url.origin !== self.location.origin ||
      url.pathname.indexOf('/mcp') !== -1 ||
      url.pathname.indexOf('/health') !== -1) {
    return; // default network handling, no respondWith
  }

  // Cache-first for the app shell and other same-origin static files.
  event.respondWith(
    caches.match(req, { ignoreSearch: true }).then(function (hit) {
      if (hit) return hit;
      return fetch(req).then(function (res) {
        if (res && res.ok && res.type === 'basic') {
          var copy = res.clone();
          caches.open(CACHE).then(function (cache) { cache.put(req, copy); });
        }
        return res;
      });
    })
  );
});

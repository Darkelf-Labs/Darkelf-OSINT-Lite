"use strict";
const CACHE = "darkelf-scribe-v4";
const ASSETS = ["./index.html", "./viewer.js", "./manifest.json"];
self.addEventListener("install", event => {
  event.waitUntil(caches.open(CACHE).then(cache => cache.addAll(ASSETS)));
});
self.addEventListener("fetch", event => {
  if (event.request.method !== "GET" || new URL(event.request.url).origin !== self.location.origin) return;
  const allowed = ASSETS.some(path => new URL(path, self.location.href).href === event.request.url);
  if (allowed) event.respondWith(caches.match(event.request).then(response => response || fetch(event.request)));
});

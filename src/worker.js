// Worker entry: /api/* goes to the API, everything else is served from ./public by the assets binding.
import { onRequest } from './api.js';

export default {
  fetch(request, env) {
    const { pathname } = new URL(request.url);
    if (pathname === '/api' || pathname.startsWith('/api/')) return onRequest({ request, env });
    return env.ASSETS.fetch(request);
  },
};

// Cloudflare Worker: forwards SMS requests from our server to SMSIndiaHub.
// Setup steps are in backend/README.md.
//
// Replace these with the server's public IPv4 and IPv6 addresses. List both:
// Node may connect to Cloudflare over either one. Delete the IPv6 line if the
// server has none.
const ALLOWED_IPS = [
  'YOUR_SERVER_IPV4',
  'YOUR_SERVER_IPV6',
];

export default {
  async fetch(request) {
    if (!ALLOWED_IPS.includes(request.headers.get('cf-connecting-ip') || '')) {
      return new Response('Forbidden', { status: 403 });
    }
    const { pathname, search } = new URL(request.url);
    if (request.method !== 'GET' || pathname !== '/api/mt/SendSMS') {
      return new Response('Not Found', { status: 404 });
    }
    return fetch(`https://cloud.smsindiahub.in/api/mt/SendSMS${search}`, {
      headers: { Accept: 'application/json' },
    });
  },
};

# MixPlus+ scrap prices

Cloudflare Worker for the MixPlus+ scrap buying prices page.

- Public page: /  (reads prices from KV via /api/prices)
- Admin: /admin (password set on first visit, stored as a PBKDF2 hash in KV)
- Images: uploaded per item, stored in KV, served from /img/<id>

Build and deploy:

    python3 build.py
    npx wrangler deploy

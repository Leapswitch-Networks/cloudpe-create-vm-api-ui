# CloudPe VM UI

Local Express app: web UI + CORS proxy for creating a VM via the CloudPe /
Virtuozzo OpenStack API.

## Run

```bash
npm install
npm start
```

Then open <http://localhost:8888/>.

Change the port with `PORT=9090 npm start`.

## How it works

- `GET /` &rarr; serves `public/index.html` (the form).
- `POST /api/proxy` &rarr; envelope `{ method, url, headers?, body? }`, forwards
  via `fetch` to the target CloudPe URL, returns `{ status, headers, body }`.
  Only `https://` URLs are accepted.

The browser talks only to `localhost`, so CORS is bypassed. The token
(`X-Subject-Token`) is read out of the proxied response headers.

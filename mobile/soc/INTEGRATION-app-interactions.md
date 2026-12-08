# Integrating `app-interactions.js` into the SOC console

> The module adds the **Response and interactions** page (graduated response, approvals, user confirmations,
> user reports, crisis drafts, IT feedback, audit trail). It is self-contained and is not loaded until these
> two edits are made by the console owner.

## 1. `index.html`

Add one line after the `app-admin.js` script tag (bump `?v=` on every change):

```html
<script src="/soc/app-interactions.js?v=2026120601"></script>
```

No other markup is needed: the module inserts its navigation entry after **SOAR** and creates its own
`<section id="p-interactions">`. It only appears when `GET /m/reponse/api/etat` answers (service installed,
analyst session open).

## 2. `sw.js`

- Add `"/soc/app-interactions.js?v=2026120601"` to the shell asset list.
- Bump `VERSION` so clients pick up the new shell.

## Constraints already met

- Strict CSP (`script-src 'self'`): no inline script, handlers use `data-onclick` with global `ix*` functions
  and integer arguments only.
- Calls go to `/m/reponse/api/*` (same origin) with the session cookie; writes send the `X-Omni-CSRF` header
  returned by `/m/reponse/api/etat`.
- Every security decision (role, separation of duties, safeguards, rate limits) is enforced server side by
  `omni-v5-reponse`.

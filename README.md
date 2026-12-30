# AppSouq

A small app store where developers submit an APK, a reviewer checks it, and
only approved apps appear in the public store.

- `index.html`, `admin.html`, `config.js` — the storefront and the review console (GitHub Pages).
- `data/apps.json` — the published catalogue.
- `apps/<slug>/` — approved APKs, icons and screenshots.
- `server/` — the API (Flask) that accepts submissions, runs the static
  inspection and publishes approved apps. Submissions wait in the private
  repository `appsouq-inbox`.

The store name lives in one place: `config.js` (`window.APPSOUQ.name`).

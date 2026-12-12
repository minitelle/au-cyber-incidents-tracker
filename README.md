# Australian cyber incidents tracker

A static GitHub Pages site. For each incident it shows what data was reported taken and which Australian legal frameworks that touches or does not touch.

## How it refreshes
`.github/workflows/refresh.yml` runs every 3 hours (and on every push, and on demand from the Actions tab). It runs `scripts/refresh.py`, which pulls Australian cyber headlines from news feeds into `data/news.json`, then redeploys the site. No keys or secrets needed.

## What is automatic and what is curated
- Automatic: the headline list, with guessed data types.
- Curated: the incident cards in `data/incidents.json` (data types taken / not taken, flags such as ASX-listed). The legal verdicts are computed from those fields by the rules in `app.js`. To add an incident, copy an existing entry.

Not legal advice. PCI DSS is a contractual industry standard, not legislation.

Licensed under the MIT License (see LICENSE). The design is original and uses no third-party design-kit assets.

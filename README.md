# Cyber incidents tracker, Q4 2026

**Live page: https://minitelle.github.io/au-cyber-incidents-tracker/**

I wanted to know how many cyber attacks and data breaches have been reported in Australia lately, and what the law says about each one. A lot hit in the same few weeks (Woolworths, Australia Post, Bunnings and plenty more), and then in December Maryland declared a state of emergency over a wave of attacks on US state unemployment systems. So I started tracking it, first for Australia and now for the world too.

## Time period

**Q4 2026: 1 October to 31 December 2026.** The page updates as the quarter goes on. The date on each record is when the incident was first reported publicly, or when the organisation says it became aware. If a source only gave a month, I kept just the month.

## What's on the page

Two tabs.

**Australia**
- A weekly timeline of tracked incidents, so you can see the spike from late November into December.
- A table with one row per incident. Click a row to see what data was reported taken, what was reported *not* taken, and which Australian laws and rules that touches, possibly touches, or doesn't touch, with the reason for each.

**World**
- A globe you can drag, with a marker for each notable incident outside Australia, plus one numbered marker for Australia.
- A timeline and a table, same idea as above, but using the laws of the country involved (for example US state breach laws, the UK GDPR, Korea's PIPA, Canada's Privacy Act). Services with a global audience also get the EU GDPR, which reaches companies that serve people in the EU.

The Woolworths record is a good example. Customer details were taken but no card data, so the Privacy Act is in play and PCI DSS isn't. (PCI DSS is the card industry's security standard. It's a contract between businesses and the card companies, not a law, and it only covers card data.)

## How it stays up to date

A GitHub Action runs every 3 hours. It pulls recent cyber headlines from news feeds for each tab and redeploys the site. No API keys needed.

Only the headline lists update themselves. The incident records are ones I add by hand:
- `data/incidents.json` for Australia
- `data/global.json` for the rest of the world

To add one, copy an existing entry and change it. The legal rules live in `app.js`.

## Things to keep in mind

- **The counts are a sample, not a census.** Other public trackers count more incidents than I do, and my coverage is better for December than for October. The world tab is a hand-picked selection, so it can't show a trend.
- Everything comes from public sources: company and government statements and news reports. Early reports are often wrong and attackers often exaggerate, so each record says whether it was confirmed by the organisation or is only a claim.
- It isn't legal advice. The legal mapping is a simple set of rules, so check anything that matters with a lawyer.
- No affiliation with any company or agency listed.

## Licence and credits

MIT. See `LICENSE`. The design is my own plain CSS and uses no third-party design kit. The globe's land outlines come from Natural Earth (public domain), via the `world-atlas` package. Headings use Source Serif 4 (SIL Open Font License, copy in `fonts/OFL.txt`), hosted in this repo.

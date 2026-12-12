# Australian cyber incidents tracker

**Live page: https://minitelle.github.io/au-cyber-incidents-tracker/**

I got curious about how many cyber attacks and data breaches have actually been reported in Australia lately. A bunch hit in the same week in December 2026 (Woolworths, Australia Post, Bunnings and plenty more), and the news coverage was hard to keep straight. So I started a small tracker for myself.

## What it does

For each incident it lists what data was reported taken, and what was reported *not* taken. Then it works out which Australian laws and rules that touches, and which it doesn't.

The Woolworths case is a good example. Customer details were taken but no card data, so the Privacy Act is in play and PCI DSS isn't. (PCI DSS is the card industry's security standard. It's a contract between businesses and the card companies, not a law, and it only covers card data.)

Click any row in the table to see the reasoning for each framework.

## How it stays up to date

A GitHub Action runs every 3 hours. It pulls recent Australian cyber headlines from a few news feeds, saves them to `data/news.json`, and redeploys the site. No API keys needed.

Only the headline list updates itself. The incident rows are ones I add by hand in `data/incidents.json`, so a brand new incident shows up as a headline first and gets a proper row later. To add one, copy an existing entry and change it. The legal rules live in `app.js`.

## Things to keep in mind

- It's a personal project built from news reports and company statements. Early reports are often wrong, and numbers change fast.
- It isn't legal advice. The legal mapping is a simple set of rules, so check anything that matters with a lawyer.
- No affiliation with any company listed.

## What's next

I'd like to count how many incidents get reported over time, not just list the latest ones. Reference cases from 2022 to 2025 are in there for comparison, but it's thin so far.

## Licence

MIT. See `LICENSE`. The design is my own plain CSS and doesn't use any third-party design kit.

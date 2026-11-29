# Funding: donations that pay contributors directly

Clodfa is free and open source. Good developers deserve to be paid, so the goal is simple: **donations go to a transparent fund, not to any person, and contributors are paid from it for the work they do.** The project's founder takes nothing from the fund.

## How it works

1. **Donations go to an Open Collective** hosted by a fiscal host (planned: [Open Source Collective](https://opencollective.com/opensource), a non-profit that hosts thousands of open source projects). The host holds the money, handles the legal and tax side, and keeps a fee (currently 10%). Every donation and every payment is **public**: anyone can see where each euro went.
2. **Contributors are paid in two ways:**
   - **Bounties on specific issues.** An issue gets a price *before* work starts (for example "Nginx config importer: 400 €"). Whoever delivers a merged pull request that solves it gets paid. Bounties can be posted through a platform such as [Algora](https://algora.io), which pays contributors in 120+ countries when the pull request is merged; several donors can pool money on the same issue.
   - **Agreed larger work.** For bigger pieces (the Rust core, the admin panel), a contributor and the maintainers agree on scope and amount in a public issue first; the contributor then submits an expense to the collective, and it is paid once the work is merged.
3. **Fairness rules**
   - Prices are set **before** work starts, in public, never after.
   - Payment follows **merged, reviewed work**, not hours claimed.
   - Nobody approves a payment to themselves; a maintainer with a conflict of interest steps aside.
   - Unpaid contributions are just as welcome: funding is a bonus for those who need it, not a ticket to participate.
   - Once a year, a short public report: money in, money out, what it built.

## Status

Not set up yet. Steps:
- [ ] Create the collective and apply to Open Source Collective.
- [ ] Add a `.github/FUNDING.yml` so GitHub shows a "Sponsor" button.
- [ ] Label first bounty-ready issues (`bounty`) with clear acceptance criteria.

Platforms and fees change; check each platform's current terms before relying on these numbers.

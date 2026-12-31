# ReUseMarket

[![tests](https://github.com/ameniarouri-ops/ReUseMarket/actions/workflows/test.yml/badge.svg)](https://github.com/ameniarouri-ops/ReUseMarket/actions/workflows/test.yml)

A community reuse marketplace built with Ruby, Sinatra and SQLite. People can create accounts, publish items they no longer need, discover available items, and contact owners through private requests.

## Features

- Account registration and login with salted PBKDF2-HMAC-SHA256 password hashes.
- Session-based authentication and logout.
- Publish, browse, search and category-filter giveaway listings.
- Private item requests: contact details and request messages are not exposed on public item pages.
- Owners can review requests, accept or decline them, and mark their own listings as given.
- Parameterised SQL, escaped ERB output, input limits and CSRF-protected forms outside the test environment.

## Requirements

- Ruby 3.1 or newer
- Bundler

## Run locally

```bash
bundle install
ruby test/app_test.rb
bundle exec rackup -p 9292
```

Open http://localhost:9292.

For a stable session secret, generate one with:

```bash
ruby -rsecurerandom -e 'puts SecureRandom.hex(64)'
```

Set it as SESSION_SECRET before starting the app. The SQLite database is stored in reuse.db by default; set DB_PATH to change its location. Keep both the database and session secret out of version control.

## Tests

The Minitest suite covers account creation, password hashing, duplicate accounts, login/logout, listing creation and search, private request visibility, request status changes, and owner-only item management.

## Security and deployment notes

This is a learning MVP, not yet production-ready. Before public deployment, add email verification, password reset, request and registration rate limits, moderation/reporting, security headers, operational logging, backups, dependency updates, and a deployment-specific session-secret/HTTPS configuration. Consider a database migration strategy before upgrading an existing database. Do not collect unnecessary personal data.

The app does not include image uploads, real-time messaging, external contact integrations, or a live hosted deployment.

## Suggested next development steps

1. Add safe image uploads with file type and size validation.
2. Add listing reports and moderator review tools.
3. Add an impact dashboard for items successfully reused.
4. Add account recovery and email verification.

Make one change at a time and add tests. Never claim a test passes unless it has been run.

## License

MIT

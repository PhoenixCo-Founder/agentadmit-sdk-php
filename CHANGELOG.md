# Changelog

Versions before 1.16.0 are listed under the repository's tags and releases.

## 1.16.0 (2026-12)

### Added

- A choice per route, the last middleware parameter: `report_outcome` or `skip_outcome`. Left out, the app-wide switch decides as before. It is there for the consent gate too.
- `confirm_each_time.money` and `confirm_each_time.action_money`: amount, currency and payee of a confirm-each-time action (`ActionMoneyOptionException`, `ActionFieldsRejectedException`), and `IntrospectionClient::verifyWithMoney()`.
- `confirm_each_time.max_body_bytes`: on a route with a summary or money the body is limited, 10 MiB by default (HTTP 413).

### Changed

- **Automatic outcome reports: a response status of 500 to 599 is reported as `unknown`** (before: `failed`); 400 to 499 stays `failed`. A server error does not say whether the change was stored. Rows written from this version on differ from earlier ones.
- **`agentadmit.caller_consent` with `caller_consent.scope_group` asks the Consent Ledger for that group** after a verify answer that permits external agents as a whole (one more hosted call, counted like any consent check). Before, a group the user had switched off could be served.
- `agentadmit.scope`, `agentadmit.scope_if_agent` and `agentadmit.presence` behind the consent gate use its verify answer when they would ask the same. Before, the call was verified and counted twice. When they verify for themselves, they ask for consent first. A call that two gates share has one outcome report.
- A manual outcome report fails when a success answer does not name the stored row and repeat the outcome; the report may have been stored.
- A consent check answer without a true or false `granted` is refused.
- `classify_non_agent` returning an unknown value is still treated as a person, now with one log line that does not print the value.
- Verify calls, consent checks and outcome reports follow no redirect. A configured address has to be the final one.
- Each middleware removes the agent attributes an earlier verification left on the request.
- What the route throws leaves the middlewares as it is; an `AgentAdmitException` of the app's own became an answer about the token.
- README: every example of a route that serves a user's data uses the consent gate.

### Fixed

- An agent token after extra spaces or a tab was taken for a person's call by the consent gate.

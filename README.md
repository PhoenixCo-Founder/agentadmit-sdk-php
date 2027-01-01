# AgentAdmit SDK for PHP (Laravel)

User-mediated AI agent authorization. Plug-and-play for any Laravel app.

> **Get started:** Sign up at [agentadmit.com](https://agentadmit.com) → Get your test keys → Install the SDK → Build.
> Test keys are available immediately after signup. Live keys become available when you subscribe an app.

> **Where the consent step runs (live keys).** The agent grant is approved on the AgentAdmit **hosted consent page**, opened on your app's behalf: your backend creates a consent session (`POST /api/v1/apps/{app_id}/consent-sessions`) with your live key and sends the signed-in user to the returned `session_url`. Scope selection, duration, intent, existing-grant review, the passkey ceremony, and the one-time token all happen there. **Direct token issuance (`POST /api/v1/apps/{app_id}/token`, and this SDK's issue-token helpers and any SDK-mounted `generate-token` route) is a sandbox facility for `aa_test_` keys only; a live key receives `403 hosted_consent_required`.** Verification (`/verify`) is unchanged and is the core of this SDK. Full walkthrough: [App Owner Guide, Step 4](https://agentadmit.com/docs/app-owner-guide).

## Quick Start

Requires PHP 8.2 or newer (PHP 8.1 reached end of security support on December 31, 2025 and receives no fixes; keep your runtime on a currently patched 8.2+ release).

```bash
composer require agentadmit/agentadmit-sdk
php artisan vendor:publish --tag=agentadmit-config
```

Add your credentials to `.env`:

```env
AGENTADMIT_APP_ID=app_yourappid
AGENTADMIT_API_KEY=aa_test_yourkey
```

Put the consent gate on every route an agent may call:

```php
// routes/api.php
// Agents: the data owner's consent for external agents, then the scope.
// People: passed through, so the controller asks your own sign-in.
// Keep these routes out of an "auth" group: it would refuse the agent's token.
Route::middleware('agentadmit.caller_consent:read:orders')
    ->get('/orders', [OrderController::class, 'index']);

// A route that changes something: also report how an agent's call ended.
Route::middleware('agentadmit.caller_consent:create:orders,,report_outcome')
    ->post('/orders', [OrderController::class, 'store']);

// app/Http/Controllers/OrderController.php
class OrderController extends Controller
{
    public function index(Request $request)
    {
        return response()->json(['orders' => Order::where('user_id', $this->ownerId($request))->get()]);
    }

    public function store(Request $request)
    {
        $data = $request->validate(['item' => 'required|string']);

        return response()->json(Order::create($data + ['user_id' => $this->ownerId($request)]), 201);
    }

    // Whose records: the user in the agent's token, or your own signed-in user.
    private function ownerId(Request $request): string|int
    {
        $userId = $request->attributes->get('agentadmit.auth_type') === 'agent'
            ? $request->attributes->get('agentadmit.user_id')
            : $request->user()?->id; // name your guard here if it is not the default
        abort_unless($userId, 401);

        return $userId;
    }
}
```

`agentadmit.caller_consent` is the gate for a route an agent may call. `agentadmit.scope` and `agentadmit.scope_if_agent` check the scope only: they do not read whether the data owner allows external agents, so do not use one of them alone on a route that serves a user's data. The gate does not sign people in; your controller does. Its parameters are the scope, a confirm-each-time summary key (left empty above), and since 1.16.0 the outcome choice for the route (see [Outcome reporting](#outcome-reporting)).

Your app now supports AI agent connections with:
- Scoped access control (you define the scopes)
- User-controlled connection duration
- Token generation and exchange
- Mandatory introspection (every agent request validated through AgentAdmit)
- Revocation and remote audit logging (via the AgentAdmit hosted service)

## How It Works

1. User clicks "AgentAdmit" in your app
2. Selects scopes and connection duration
3. Gets a token to give to their AI agent
4. Agent exchanges the token for scoped API access
5. User revokes anytime

The token is shown to the user, who gives it to the agent. It does not travel through an automated channel such as a redirect or a webhook, where an injected prompt could intercept it.

## Important

**Mandatory introspection.** All token validation goes through api.agentadmit.com. There is no self-hosted mode. No local JWT validation. No bypass. This is required for security, audit logging, and scope enforcement.

**Admin revocation.** As the app operator, you can revoke any user's agent connection by calling `TokensClient::revoke($connectionId)` from your backend (requires your operator API key). The returned array holds the hosted answer as sent; once the hosted service issues one it includes `revocation_receipt`: a signed record of when the app revoked the agent's access (a JWS signed with your app's key, pointing at the revoke's row on the consent trail). Give it to the person who revoked; anyone can check it with `verify-revocation-receipt.mjs` from [agentadmit-verifiers](https://github.com/PhoenixCo-Founder/agentadmit-verifiers) and the keys at `GET /api/v1/apps/{app_id}/signing-keys`. It does not prove the agent stopped: a call already past verification when the revoke lands still finishes. When none came back, `revocation_receipt_unavailable` says why; the connection is revoked either way.

**Embeddable admin panel.** Drop the `<AgentAdmitAdminPanel>` React component into your admin section to view all agent connections, usage metrics, billing status, and revoke any connection without leaving your app. See the React SDK for details.

**In-app AI scopes.** If your app has built-in AI features (analysis, plan generation, photo recognition), do not expose those as agent scopes. The user's AI agent can read the raw data and do the analysis itself. Exposing in-app AI endpoints to agents creates double cost.

## Consent Ledger (Caller-Identity Consent)

AgentAdmit can host per-user consent switches for three independent caller classes: `human_session`, `in_app_ai`, and `external_agent`. No class's setting implies another's.

**External agents:** the verify result already carries the verdict:

```php
$result = $introspectionClient->verify($token);
if (!$result->consentGranted()) {
    abort(403, 'The data owner has not enabled external agent access.');
}
```

`consentGranted()` fails closed when the verdict is absent (the hosted service leaves it out when it could not read the consent state). Ask `ConsentClient::checkConsent($result->userId, 'external_agent')` then; the `CallerConsent` middleware does this for you.

**Human sessions and in-app AI** never hold AgentAdmit tokens, so ask directly:

```php
use AgentAdmit\ConsentClient;

$consent = new ConsentClient(config('agentadmit'));
$verdict = $consent->checkConsent('user_8842', ConsentClient::CALLER_CLASS_IN_APP_AI);
if (!$verdict['granted']) {
    // do not run AI over this user's data
}
```

Consent is orthogonal to revocation: a denied verdict means your app returns its own 403; the connection and token stay valid so the user can flip consent back on without re-connecting. Write switches through `PUT /api/v1/consent/settings` from your backend; export the audit trail with `GET /api/v1/consent/export` (every plan).

**One-middleware drop-in.** Instead of wiring the three paths by hand, the `agentadmit.caller_consent` middleware classifies the caller from the credential and evaluates the right independent path:

```php
// config/agentadmit.php
'caller_consent' => [
    // derive the class from your own credential structure, never caller input
    'classify_non_agent' => fn ($request) => $request->headers->get('x-internal-ai') === env('INTERNAL_AI_SECRET')
        ? 'in_app_ai' : 'human_session',
    'resolve_data_owner_id' => fn ($request) => $request->route('owner_id'),
],

// routes: the middleware parameter is the required scope for external agents
Route::middleware('agentadmit.caller_consent:read:records')
    ->get('/api/records/{owner_id}', ...);
// Downstream: $request->attributes->get('agentadmit.caller_class' / 'agentadmit.consent')
```

In-app AI goes through the Consent Ledger and is refused when that gives no clear answer; the human path defers to your own permission model unless `caller_consent.gate_human` is true. For an agent the data owner is the user in its token (`agentadmit.user_id`), not the id in the address: check in your controller that the two agree. It is a consent gate, not an authenticator, so register it after your own authentication.

What the gate does with an agent's call:

- **Consent first, then scope.** When the data owner has switched external agents off, the agent gets 403 `consent_not_granted` and learns nothing about scopes. When the verify answer carries no clear verdict, the Consent Ledger is asked; when that gives no clear answer either, the call is refused with 503 `consent_unavailable`.
- **One verify call.** Since 1.16.0, an `agentadmit.scope`, `agentadmit.scope_if_agent` or `agentadmit.presence` middleware behind this gate on the same route uses its answer when it would ask the hosted service nothing new. It verifies again when it enforces another scope, or a scope this gate did not name, or when it sends a summary, a body digest or money the gate did not send. Each successful verify counts toward the daily limit on calls the user set.
- **Scope groups.** The verdict in a verify answer covers external agents as a whole, not a single group. With `caller_consent.scope_group` set, since 1.16.0 a permitted agent call also asks the Consent Ledger for that group: one more hosted call, counted like any consent check. Earlier versions did not ask when verify had answered, so a group the user had switched off could still be served.
- **A scope group on a confirm-each-time route.** Give the group to this gate and the scope to a scope gate behind it. The group can only be asked for after the verify call, which names the owner. With both on this gate, the user can be asked to confirm, or a confirmation can be used up, for a call the group then refuses. The refused call never reaches your handler.
- **Your own classifier.** `classify_non_agent` answers `human_session` or `in_app_ai`, from the credential, never from a value the caller can set. Any other answer is treated as a person's call, and since 1.16.0 logged once as an error, without the value.
- **An inner gate that verifies for itself.** Such a call asks for consent first again and runs the route only on a grant in that answer; `agentadmit.consent` is then the verdict of that answer. A denial is 403 `consent_not_granted`. An answer without a verdict is 503 `consent_unavailable`, also when the outer gate had settled its own missing verdict through the Consent Ledger.

## Presence Verification (WebAuthn Step-Up)

The consent page runs a WebAuthn presence ceremony before the token is generated. This step is on by default; the app owner can turn it off, and that change is on the record. The verify result carries the outcome as an additive `presence` block, and the SDK surfaces it next to the consent verdict:

```php
$result = $introspectionClient->verify($token);
if (!$result->presenceVerified()) {
    abort(403, 'This action requires a connection authorized with human presence verification.');
}
```

Or enforce it per route with the fail-closed middleware:

```php
// routes/api.php
Route::middleware(['agentadmit.caller_consent:create:orders', 'agentadmit.presence'])
    ->post('/orders', [OrderController::class, 'store']);
```

`presenceVerified()` is strict: it returns `true` only when the platform reports `verified: true`. Connections minted without a ceremony, malformed blocks, and older servers that omit the block entirely all count as not verified, so guarded routes return a 403 with `error: presence_required`. An absent block does not count as a completed ceremony.

## Declared Purpose

Declared purpose: the user-facing reason recorded on the grant at the consent moment. Review-time record only, never an enforcement input; authorization decisions ride scopes, connection status, and consent.

Pass an optional `purpose` (max 300 characters) when issuing a connection token. AgentAdmit shows it to the human on the consent page ("Declared purpose: …"), records it on the grant, stamps it into every audit log row, and returns it from `/verify` introspection:

```php
$issued = $tokens->issueToken(
    'user_42',
    ['read:orders'],
    purpose: 'Reorder the usual weekly groceries',
);
```

The SDK rejects purposes longer than 300 characters client-side with an `InvalidArgumentException`; when you pass no purpose, the field is omitted from the request entirely.

On the verify side, the result carries the nullable purpose for display and review:

```php
$result = $introspectionClient->verify($token);
$result->purpose; // 'Reorder the usual weekly groceries', or null when none was declared
```

`purpose` is `null` for connections minted without one and on older servers that omit the field. Do not branch authorization on it  -  `/verify` never gates on the purpose, and neither should your app.

## User-Declared Intent

User-declared intent: the user's own words, typed by the human at the consent moment. It is distinct from `purpose`  -  `purpose` is the app's words, `user_intent` is the user's. Like the declared purpose, it is a review-time record only, never an enforcement input; authorization decisions ride scopes, connection status, and consent.

Pass an optional `user_intent` (1-300 characters) when issuing a connection token. It flows exactly like the declared purpose: recorded on the grant, returned from `/verify` introspection, stamped into audit log rows, and carried on ledger events. When the hosted presence ceremony runs, the user-declared intent is included in the verifiable-consent-evidence commitment.

```php
$issued = $tokens->issueToken(
    'user_42',
    ['read:orders'],
    purpose: 'Reorder the usual weekly groceries', // the app's words
    userIntent: 'get my usual Tuesday order',      // the user's own words
);
```

Outbound validation mirrors `purpose`: a `user_intent` longer than 300 characters, or any non-string, non-null value, throws `InvalidArgumentException` client-side before any request is sent  -  the user's own typed words are never silently discarded. `null` and the empty string are simply omitted from the request. (Verify-side parsing stays tolerant: a malformed `user_intent` in the `/verify` response is normalized to `null`, never a failure.)

On the verify side, the result carries the nullable user-declared intent for display and review:

```php
$result = $introspectionClient->verify($token);
$result->userIntent; // 'get my usual Tuesday order', or null when none was declared
```

`userIntent` is `null` for connections minted without one and on older servers that omit the field. Do not branch authorization on it  -  like the purpose, `/verify` never gates on it, and neither should your app.

## Agent Designation

On AgentAdmit's consent page the user says which agent app a connection is for and, optionally, which AI model family it mainly uses. That is the user's statement, recorded with the grant; it is not a verified identity of the agent. Separately, an agent may report its own platform and model when it redeems the connection token; that is unverified too.

The verify response reports both on every introspection. The SDK surfaces them on the result as `designatedAgent` and `agentReported` (`null` when the connection carries none), and the middleware sets the request attributes `agentadmit.designated_agent` and `agentadmit.agent_reported` when they are present:

```php
$result = $introspectionClient->verify($token);

// ['agent_id' => ..., 'name' => ..., 'source' => 'user_declared',
//  'model' => ['model_id' => ..., 'name' => ...] or null]
$named = $result->designatedAgent;
// ['platform' => ..., 'model' => ['id' => ..., 'version' => ...] or null]
$reported = $result->agentReported;

// Inside a route behind the middleware:
$named = $request->attributes->get('agentadmit.designated_agent');
```

Use `designatedAgent['name']` when you tell a user which of their connections did something: it is the name they chose. `agent_id` and `model['model_id']` are the ids of your list entries, or `null` when the user typed a name that is not on your list.

If your code redeems connection tokens with `TokensClient::exchange()`, pass `agentPlatform:` and `agentModel:` to send along what the agent says it runs on (since 1.14.1).

Do not branch authorization on either field. They are records for people reviewing a connection, not a gate. Scope checks, connection status, and consent verdicts remain the only decision inputs. To act on a designation, use the hosted revoke API (`designated_agent_id`, `designated_model_id`) or your list's block setting in the dashboard.

## App-Attested Presence

If your app gates token minting behind its own embedded passkey/WebAuthn ceremony, AgentAdmit never witnesses that ceremony (it is origin-bound), so by default the hosted service reports `presence.verified: false` for those connections. Attest the ceremony fact at issuance to close that gap  -  AFTER verifying and consuming your own fresh, purpose-bound attestation:

```php
use AgentAdmit\AppAttestedPresence;

$issued = $tokensClient->issueToken(
    'user_42',
    ['read:orders'],
    presence: new AppAttestedPresence('my_webauthn', $attestation->createdAt)
);
```

The SDK sends it as `presence: {verified: true, uv: true, method, verified_at}`  -  `verified`/`uv` are literal true by construction and the class cannot represent anything else. The hosted service validates freshness (10-minute window, 60 s future clock-skew slack) and stores the method provenance-marked `app:<method>` so app-attested facts stay distinct from ceremonies AgentAdmit witnessed itself. Introspection, the grant-event ledger, and the evidence API then carry `presence.verified: true` for the connection.

Honesty ceiling: this is your app's attestation, recorded and provenance-marked. It is not witnessed by AgentAdmit and not independently verifiable. Only attest a ceremony that verified the user with UV (biometric or PIN user verification); a ceremony without UV carries no presence fact, so pass `null` (the default). An out-of-contract method (`^[a-z0-9_]+$`, 1-60) throws `InvalidArgumentException` at construction, before any request; `verified_at` serializes RFC 3339 with an explicit offset because `DateTimeInterface` always carries a timezone.

## Per-Call Audit Telemetry

Every verified call reports what it actually exercised. On each introspection the SDK sends, alongside the token, the scope the middleware enforced for that call (`scope_used`), the request path (`endpoint`), and the HTTP method (`method`), and the hosted service records them in the app's tamper-evident audit log — so an audit row answers "which scope, which endpoint, which method" per call, not just "a token was checked".

The consent gate and the scope middlewares (`agentadmit.scope`, `agentadmit.scope_if_agent`) report all three automatically — the middleware parameter is the enforced scope:

```php
Route::middleware('agentadmit.caller_consent:read:orders')->get('/orders', ...);
// verify body: {token, scope_used: "read:orders", endpoint: "/orders", method: "GET", consent_first: true}
```

`agentadmit.presence` reports endpoint and method only. `agentadmit.caller_consent:<scope>` also sets the hosted consent-first guard automatically, so denied caller classes receive no scope-state disclosure. Direct client calls send whatever you provide — every telemetry argument is optional and the signature stays backward-compatible:

```php
$result = $introspectionClient->verify($token, 'read:orders', $request->getPathInfo(), $request->method());
```

The verify result also exposes the hosted audit row id when the service returns it:

```php
$result->auditRowId; // e.g. "019..."
```

If the hosted service returns a replay diagnostic, the SDK surfaces it as `$result->consumedReceipt` only when it is a strict `already_consumed` receipt. This is a diagnostic record for review and debugging; it is not authorization to run the downstream action again.

Honesty rules:

- **Omitted means omitted.** A field that is not known is left out of the request entirely (never `null` or an empty string), and the hosted audit row honestly records it as "not reported" rather than inventing a value.
- **No query strings.** The endpoint is the path only  -  the SDK strips everything from the first `?` or `#` client-side before sending, because query strings can carry PII. Paths are truncated to 500 characters; methods are uppercased and capped at 20.
- `scope_used` is the single declared scope the integration point enforced for that call, never a joined list of everything granted.

### Hosted refusals fail closed

As of 1.10.0 the SDK also treats an `active: true` introspection response that carries a string `error` field as a refusal of that call, never a pass-through:

- `insufficient_scope` → the middleware returns `403 {error, required_scope, granted_scopes}` (the standard step-up shape).
- `bound_exceeded` → `403` with the hosted `error_description`, `bound`, and `renewal` fields passed through verbatim (the connection's bounded capability is exhausted; the token itself stays valid).
- `confirmation_required` → `403` with the hosted `error_description` and the strictly parsed `confirmation` block (`attestation_status`, `attestation_description`, and `renewal` ride along when sent); surfaced to custom gates as the typed `ConfirmationRequiredException`. See [Confirm Each Time](#confirm-each-time-exercise-time-human-confirmation) below.
- `confirmation_declined` → `403` with the strictly parsed `declined` block (the user said no on the hosted page; hold until `declined.hold_until`); typed `ConfirmationDeclinedException` for custom gates.
- Any refusal code this SDK version does not recognize → `403 {error: <code>, error_description: "Call refused by the authorization service."}` — unknown hosted verdicts never become an allow.

`IntrospectionClient::verify()` surfaces these as `VerificationDeniedException` (a 403 `AgentAdmitException` subclass); `getDenialBody()` is the exact JSON body the middlewares return.

### Outcome reporting

After your app handles a verified request, you can append the observed downstream outcome to the AgentAdmit audit trail:

```php
use AgentAdmit\AgentAdmitException;
use AgentAdmit\IntrospectionClient;
use Illuminate\Support\Facades\Log;

// Behind a middleware; after a verify call of your own it is $result->auditRowId.
// null for a person's call, and when the hosted service named no row.
$auditRowId = $request->attributes->get('agentadmit.audit_row_id');

if (is_string($auditRowId) && trim($auditRowId) !== '') {
    try {
        app(IntrospectionClient::class)->reportOutcome(
            $auditRowId,
            'executed', // executed, failed, or unknown
            '2xx',      // optional status class: 1xx, 2xx, 3xx, 4xx, 5xx, or null
        );
    } catch (AgentAdmitException $e) {
        // A failed report must not change the answer your app gives.
        Log::warning('Outcome report failed: ' . $e->getMessage());
    }
}
```

This posts to `POST {api_url}/api/v1/audit/{row}/outcome` with:

```json
{"outcome":"executed","status_class":"2xx"}
```

Report the calls that change something: a payment, a write, a delete. A read needs no report. The report says what your app says happened; it is not proof that the action happened.

- `executed`: the change is stored.
- `failed`: the change did not happen.
- `unknown`: your app cannot tell, for example because a service you called did not answer in time.

**Let the SDK report.** Off unless you ask for it. Since 1.16.0 each route chooses with the middleware's last parameter, `report_outcome` or `skip_outcome`; an empty parameter names no summary key (`agentadmit.presence` has this one parameter only: `agentadmit.presence:report_outcome`):

```php
Route::middleware('agentadmit.caller_consent:create:orders,,report_outcome')->post('/orders', ...);
Route::middleware('agentadmit.caller_consent:delete:orders,,report_outcome')->delete('/orders/{id}', ...);
Route::middleware('agentadmit.caller_consent:read:orders,,skip_outcome')->get('/orders', ...);
```

A route that does not choose goes by the app-wide switch, which is off by default and covers every guarded route, reads included:

```env
AGENTADMIT_OUTCOME_REPORTING=true
```

The report goes out after the route has returned a response and never changes it. By the HTTP status: below 400 is `executed`, 400 to 499 is `failed`, and since 1.16.0 500 to 599 is `unknown`, because a server error does not say whether the change was stored (before, it was `failed`, so rows written from 1.16.0 on differ). Nothing is reported for a person, for in-app AI, or for an exception that leaves the route without a response. A failed report is logged as a warning.

A report belongs to one verify call. A gate reports nothing for a call it refuses itself. Gates that share a verify call (see [Consent Ledger](#consent-ledger-caller-identity-consent)) send one report, and none when either of them says `skip_outcome`. When a gate behind the reporting gate verifies for itself and refuses the call, the reporting gate's row is reported by the status of that refusal: `failed` for a 403, `unknown` for a 503. On a route where two gates verify for themselves, turn the option on at the last gate only. When a layer between the gates runs the route again, the inner gate verifies each further attempt itself: it reports that attempt only when it has the option on too.

Report by hand, and leave the option off, in these cases:

- **Queued and slow work.** If the route only accepts the job, answer the agent "accepted" and keep the audit row id with the job. Report when the job ends. Never report `executed` for work that is only queued: the first report stands, and a different one for the same call is refused with 409.
- **A route that can fail after its write is stored.** The option can only say `unknown` for a server error. Your app may know that the change is stored: then report `executed` yourself.
- **A gate of your own.** If your code calls `IntrospectionClient::verify` itself, report with `$result->auditRowId`.

`reportOutcome` throws when the report fails, so catch it as above: an uncaught one would turn a stored change into an error answer. Since 1.16.0 a report also fails when the hosted service answers with a success status but does not name the stored row: the report may have been stored then. Sending the same outcome and status class again is safe, because it returns the row that is already there. The SDK sends a report once and does not retry it.

## Confirm Each Time (Exercise-Time Human Confirmation)

Some actions should never run on a standing grant alone: moving money, sending or publishing on the user's behalf, deleting data, or touching production. Mark those scopes `confirm_each_time: true` when you register them in the AgentAdmit dashboard — this SDK publishes no scope catalog, so the flag lives on the hosted scope definition and the hosted service enforces it. Every call that exercises one then requires a fresh human confirmation, even inside a valid connection.

Optionally describe the action for the human. Configure a plain-language summary hook and name it as the second middleware parameter (`agentadmit.scope`, `agentadmit.scope_if_agent`, and `agentadmit.caller_consent` all accept it):

```php
// config/agentadmit.php
'confirm_each_time' => [
    'action_summary' => null, // app-wide default hook, or null for none
    'summaries' => [
        'pay' => fn ($request) => 'Pay ' . $request->input('trainer')
            . ' $' . $request->input('amount'),
    ],
],

// routes/api.php
// The consent gate sends the summary itself, and the body digest when the request
// has raw bytes (a multipart form usually has none), so it is the one gate. People pass through it: your controller checks their sign-in.
Route::middleware('agentadmit.caller_consent:write:payments,pay')->post('/payments', ...);
```

How a call flows:

1. The agent calls your route. The middleware verifies the token as usual, carrying the exercised scope. With a summary hook configured it also sends the summary (`action_summary`) and, when the request has raw body bytes, a `sha256:` digest of them (`request_digest`), so the ceremony commits to the words the human sees and to the exact payload. A multipart form that PHP parsed usually leaves no raw bytes: no digest is sent then, and a change to the body that leaves the summary as it was is not noticed. Take JSON where the exact body matters.
2. The hosted service refuses the first call with `confirmation_required` and stages a one-time ceremony for exactly that action. Your route returns `403` with a `confirmation` block; the agent gives `confirmation.action_session_url` to the user.
3. The user confirms on AgentAdmit's hosted page with their passkey. The signature commits to the scope, method, endpoint, the summary they saw, the request digest when one was sent, and to the amount, currency and payee when your app sends them (next section). Only a signature from a passkey already on file for that user produces an attestation; the link alone confirms nothing.
4. The agent retries the same request with the header `X-AgentAdmit-Action-Attestation: <action_session_id>`. Every AgentAdmit middleware (including `agentadmit.presence`) forwards it as `action_attestation_id`; the hosted service consumes the attestation once (exact action only) and the call proceeds. The audit row names the confirmation.

The 403 body an agent receives on the first call:

```json
{
  "error": "confirmation_required",
  "error_description": "Scope \"write:payments\" requires a fresh human confirmation for each call. ...",
  "confirmation": {
    "action_session_id": "asess_...",
    "action_session_url": "https://agentadmit.com/confirm/action/asess_...",
    "expires_at": "2026-09-02T18:30:00.000Z",
    "scope": "write:payments",
    "method": "POST",
    "endpoint": "/api/payments",
    "request_digest": "sha256:...",
    "summary": "Pay Alex $50"
  }
}
```

Notes:

- The summary is yours. AgentAdmit shows it as the headline of the confirmation page and commits to the text shown; it does not verify the description against the request. A hook that throws or returns an empty value does not block the call: the summary is omitted, and the digest is still sent when there are raw bytes.
- A confirmation covers exactly one call. A retry with a different route, method, summary, or (when a digest was sent) body is refused again with `attestation_status: "action_mismatch"`.
- Custom gates: `IntrospectionClient::verify()` throws `ConfirmationRequiredException` (a `VerificationDeniedException`, so existing fail-closed handlers already return the right 403) exposing `getActionSessionUrl()`, `getActionSessionId()`, `getConfirmation()`, and `getAttestationStatus()`; `getDenialBody()` is the exact 403 body above. Direct callers pass the new optional arguments after `$consentFirst`: `verify($token, $scope, $endpoint, $method, false, $actionAttestationId, $requestDigest, $actionSummary)` — each is trimmed, capped (120 / 128 / 200 chars), and omitted when empty.
- Strict parsing, fail closed: a `confirmation` block missing any of `action_session_id`, `action_session_url`, `expires_at`, or `scope` as strings degrades to a plain `VerificationDeniedException` 403 with no `confirmation` key. The SDK never relays a half-parsed ceremony to a human.
- **The user can decline.** If the user taps Decline on the hosted page, the hosted service answers the agent's retry with `confirmation_declined` and holds that answer until `declined.hold_until`; no new ceremony is staged and the user is not notified again. Middlewares return 403 with the strictly typed `declined` block (`action_session_id`, `declined_at`, `hold_until`, `scope`, plus nullable `method`, `endpoint`, `request_digest`, `summary`) and `renewal`; custom gates get `ConfirmationDeclinedException` (a `VerificationDeniedException`) exposing `getDeclined()`, `getActionSessionId()`, `getHoldUntil()`, and `getAttestationStatus()`. Agents should relay the decline to the user and not retry unless the user asks; only the user can lift a decline, and after the hold ends a retry stages a fresh confirmation. A malformed `declined` block degrades to a plain 403 with no `declined` key.
- On an accepted retry, `$result->actionConfirmation` (`['action_session_id' => ..., 'consumed' => true]`) and the `agentadmit.action_confirmation` request attribute expose the consumed ceremony, so your own transaction step-up can avoid asking the human twice. Absent or malformed blocks are `null`, never partially populated.

### Confirm each time: amount, currency and payee

Since 1.16.0. When a confirm-each-time call moves money, give the SDK the amount, its currency and the payee with a money option, next to the summary hook. The SDK sends them as `action_amount`, `action_currency` and `action_payee` on the verify call. The hosted page shows them in a block of their own above your summary, under the caption "Amount and payee as reported by {your app}.", and the amount, currency and payee the person approved are part of what their passkey signs. An option returns `null` for a call that is not a payment, and no money fields are sent for it.

```php
// app/Payments/ConfirmHooks.php
namespace App\Payments;

use Illuminate\Http\Request;

class ConfirmHooks
{
    public static function summary(Request $request): string
    {
        return 'Pay invoice ' . $request->input('invoice');
    }

    public static function money(Request $request): ?array
    {
        return [
            'amount'   => $request->input('amount_text'), // "50.00"
            'currency' => $request->input('currency'),    // "USD"
            'payee'    => $request->input('payee_name'),  // "Alex Rivera", or null
        ];
    }
}

// config/agentadmit.php
'confirm_each_time' => [
    'summaries' => [
        'pay' => [\App\Payments\ConfirmHooks::class, 'summary'],
    ],
    'money' => [
        // Same key as the summary: the middleware's second parameter.
        'pay' => [\App\Payments\ConfirmHooks::class, 'money'],
    ],
    'action_money' => null, // app-wide default option, or null for none
],

// routes/api.php
// The consent gate takes the summary and the money itself, so it is the one gate.
// People pass through it: your controller checks their sign-in.
Route::middleware('agentadmit.caller_consent:write:payments,pay')->post('/payments', ...);
```

The hooks here are static method callables because `php artisan config:cache` writes the configuration out as PHP values, and a closure in a config file cannot be written that way. A closure works when the configuration is not cached, or when you set it at boot (`config(['agentadmit.confirm_each_time.money.pay' => fn ($request) => ...])` in a service provider).

- Each value is a string in one accepted form, and the SDK sends it exactly as you give it: nothing is trimmed, re-cased, rounded or converted. The currency is a capital ISO 4217 code (`USD`, `JPY`, `KWD`); the amount has exactly the currency's number of decimals (`"50.00"` USD, `"5000"` JPY, `"1.250"` KWD) and is greater than zero; the payee is 1 to 140 characters. Leave `payee` out, or give `null`, when there is no payee. The App Owner Guide ("Amount, currency and payee") has the full rules.
- A value in another form is refused by the hosted service with HTTP 400 `invalid_request` and an `invalid_fields` list. `IntrospectionClient::verifyWithMoney()` throws `ActionFieldsRejectedException` (`getInvalidFields()`, `getDescription()`), and every middleware answers the agent with HTTP 500 `server_error` naming the field: it is your app's value, not the agent's token. The hosted description is on `getDescription()` for your own logs; the answer to the agent and the exception message carry the field names only. When the values come from the agent's request, check them in a middleware in front of the gate and answer your own 400 there: the gate runs before your controller's validation, so a badly written amount would otherwise end as that 500.
- Return `null` for an action without money. An option that throws, or that returns anything other than `null`, an `AgentAdmit\ActionMoney`, or an array with `amount` and `currency` as non-empty strings, an optional `payee` string and no other key, fails the call with `ActionMoneyOptionException` (HTTP 500 `server_error` from every middleware), and so does a value that is not valid UTF-8. The call is not sent. Unlike a summary, the money is not left out silently. The answer to the agent is a fixed sentence; what your function threw is on the exception's `getAppError()` and on the `agentadmit.action_money_error` request attribute.
- A route with a money option also sends the `sha256:` digest of the raw request body, as a route with a summary hook does when the request has raw bytes. The option is called once per call, and the same values go out on every rate-limit retry.
- Money needs the scope the call exercises (a direct `verifyWithMoney()` call without a scope throws before any request). `agentadmit.scope` and `agentadmit.scope_if_agent` take it as their first parameter; on `agentadmit.caller_consent` the scope parameter is optional, so give it on a route that sends money, or the call is refused with the same HTTP 500.
- On a route with a summary hook or a money option the SDK reads the request body before the agent's token is checked (its digest goes on the verify call), so on a request that carries an AgentAdmit token it accepts a body of at most `confirm_each_time.max_body_bytes` (default 10 MiB). A larger body, by its `Content-Length` or by its bytes, is refused before the SDK hashes it or calls a hook: HTTP 413 `request_too_large`, and your handler does not run. PHP has received the body by then, and the framework may already hold it in memory, so this bounds what the SDK hashes and hands to your hooks, not memory use and not what your web server accepts. The limit is new in 1.16.0 and applies to summary-only routes too; set `max_body_bytes` higher for an app that takes larger bodies on such routes. A body stream that cannot be read to its end is HTTP 400 `invalid_request` on a summary-only route and HTTP 500 `server_error` on a route with a money option. A body stream your app gave the request itself is read once, and the request then holds those bytes for your hooks and your handler; when something parses such a stream before the gate, it has to give the same bytes each time.
- PHP parses a `multipart/form-data` body itself and then leaves no raw bytes to digest. On a route with a money option, a request that had a body but whose raw bytes are empty (a multipart form that PHP parsed is the usual case) is refused with that HTTP 500 and your option is not called: send the payment as JSON or as a URL-encoded form. A multipart request whose raw bytes the request object does hold is digested like any other body. On a summary-only route a request without raw bytes is verified as before 1.16.0, with the summary and without a digest.
- Direct callers use `verifyWithMoney($token, $money, ...)`: the money (an `ActionMoney` or the same array) is the second argument, and the remaining arguments are those of `verify()` in the same order. The same checks apply before any request. `verify()` keeps its 1.15 signature. If your app extends `IntrospectionClient` and overrides `verify()`, override `verifyWithMoney()` too: a call that carries money does not pass through `verify()`.
- On the retry, give the same three values: a retry whose values differ is refused with `attestation_status: "action_mismatch"`.
- The `confirmation` and `declined` blocks carry `amount`, `currency` and `payee` as strings when the action has them, and are unchanged when it has none.
- Since 1.16.0 each AgentAdmit middleware removes the agent attributes an earlier verification left on the request before it verifies, so `agentadmit.audit_row_id`, `agentadmit.action_confirmation` and the other agent attributes are those of the middleware that verified last, also after a refusal. A middleware that finds no agent token on the request removes what an agent call left on it.
- **The amount is the one you report.** AgentAdmit does not see the request itself, and the fields decide nothing: whether a call needs a confirmation is still the mark on the scope, and AgentAdmit sets no limit on the amount. Build the values from the same payload you are about to charge.

### Confirm each time: when the user has no passkey yet

A confirmation link handed to an agent can only ask a passkey that is
already on file to sign. When the user has no passkey for your app yet, the
refusal says so: `confirmation.enrollment_required` is `true`, and the 403
body tells the agent that the link alone cannot be used and that the user
should open the request from inside your app. `false` means a passkey is on
file and the link works as before. The key is left out when the hosted
service did not state it. On the typed exception it is
`ConfirmationRequiredException::isEnrollmentRequired(): ?bool` (`null` when
not stated; only a JSON boolean is kept, nothing is coerced), and the key in
`getConfirmation()` is present only when stated.

Your app then opens the request for its signed-in user with
`TokensClient::createOwnerLink()`. The user creates a passkey and confirms on
the page it opens; on a computer that page can show a QR code to continue on
the user's phone.

```php
use AgentAdmit\AgentAdmitException;
use AgentAdmit\TokensClient;

// Inside a route your signed-in user calls, not an agent-facing route.
Route::post('/account/pending-confirmations/{actionSessionId}/open', function (string $actionSessionId) {
    try {
        $link = app(TokensClient::class)->createOwnerLink($actionSessionId, (string) auth()->id());
    } catch (AgentAdmitException $e) {
        abort($e->getStatusCode()); // 404, 409, 410, ...
    }
    return redirect()->away($link->ownerSessionUrl);
})->middleware('auth');
```

Two rules:

- Call it only from a route your signed-in human uses, and pass that user's
  own id. The hosted service answers 404 when the request belongs to a
  different user than the one you name.
- Do not return `$link->ownerSessionUrl` to an agent, and do not log it. Send
  it to the signed-in user's browser only. The SDK logs this call's path and
  status only, and `var_dump` / `print_r` of the result show the URL hidden.

The result is an `AgentAdmit\OwnerLink` (`actionSessionId`,
`ownerSessionUrl`, `enrollmentRequired`, `enrollmentReason` of `no_passkey`
or `no_eligible_authenticator` when enrollment is required, `expiresAt`). An
id that is not an `asess_` id of at least 20 characters, or an empty user id
or one longer than 255 characters, throws `InvalidArgumentException` before
any request is made. Hosted errors (401 `invalid_api_key`, 403
`api_key_not_app_linked`, 404 `not_found`, 409 `already_consumed` or
`already_verified`, 410 `session_expired`, 429, 5xx) throw
`AgentAdmitException` with `getStatusCode()` and `getErrorCode()`, and are not
retried. A network failure, or a 2xx body without a string
`owner_session_url` and a boolean `enrollment_required`, throws
`AgentAdmitException` with status 502. Calling it again for the same request
is safe: a new link replaces the previous one.

When your app removes a user's passkeys through the API, AgentAdmit sends an
`agentadmit.passkey_removed` webhook event (it carries `removal_id` and,
under `data`, `app_user_id`, `credential_ids`, `removed`, `remaining`,
`wait_sec`, `removed_at`, `reenrollment_not_before` and `removed_by`); verify
it with the
same `Webhook::verifySignature()` helper as every other event.

## Rate Limiting

The AgentAdmit introspection endpoint enforces rate limits. The PHP SDK handles HTTP 429 responses **automatically** with exponential backoff and jitter  -  no changes needed in your middleware code.

### Retry behavior

| Parameter | Default | Description |
|-----------|---------|-------------|
| Initial delay | 1 second | First retry wait |
| Backoff multiplier | 2× | Doubles each retry |
| Cap | 30 seconds | Maximum wait per retry |
| Jitter | 0–500 ms | Random addition to each delay |
| Max retries | **3** | Configurable |

The SDK also respects the `Retry-After` response header  -  if present, it overrides the computed backoff delay.

### Configuring max retries

In `config/agentadmit.php` or `.env`:

```php
// config/agentadmit.php
'max_retries' => 5, // default: 3
```

```env
AGENTADMIT_MAX_RETRIES=5
```

### Handling exhausted retries

When all retries are exhausted, `IntrospectionClient::verify()` throws `RateLimitException`:

```php
use AgentAdmit\RateLimitException;

try {
    $result = $client->verify($token);
} catch (RateLimitException $e) {
    return response()->json(['error' => 'rate_limited'], 429)
        ->header('Retry-After', $e->getRetryAfter() ?? 60);
}
```

`RateLimitException` methods:
- `getRetryAfter()`  -  seconds from `Retry-After` header (`null` if absent)
- `getLimit()`  -  `X-RateLimit-Limit` header value (`null` if absent)
- `getRemaining()`  -  `X-RateLimit-Remaining` header value (`null` if absent)
- `getReset()`  -  `X-RateLimit-Reset` Unix timestamp (`null` if absent)

## Documentation

Full integration guide: https://agentadmit.com/docs/app-owner-guide


## Data Collection & Privacy

The AgentAdmit PHP SDK runs server-side and does not interact with app stores or end-user devices directly.

### What the SDK does
- Validates AgentAdmit tokens by calling AgentAdmit's hosted introspection endpoint (`https://api.agentadmit.com/api/v1/verify`) on every agent request  -  this is mandatory introspection; there is no local or offline validation mode
- Enforces scope-based access control on your API routes
- Manages connection lifecycle (issue, exchange, revoke) via the AgentAdmit hosted service

### What the SDK does NOT do
- Does not collect end-user PII (such as name, email, or device identifiers) on its own  -  each introspection request sends the opaque access token and your API key, plus what the SDK reads from the request (the enforced scope, the request path with the query string stripped client-side, the HTTP method, and a digest of the raw body, if there is one, when a route has a summary hook or a money option) and the values your app chooses to give it: the action summary text (trimmed and cut to at most 200 UTF-16 code units, the unit the hosted limit is counted in, never inside a surrogate pair) and the action money amount, currency and payee (sent unchanged), both of which can name a person
- Does not perform passive background telemetry or analytics  -  network calls occur only when an agent's token is validated, a consent switch is checked, an outcome is reported, or your own code calls one of the SDK's clients
- Does not maintain its own persistent storage; connection state and audit logs are held by the AgentAdmit hosted service

### What the AgentAdmit hosted service records
On every token validation, AgentAdmit's `/api/v1/verify` endpoint receives the access token and API key, resolves the token to its `user_id`, `connection_id`, granted `scopes`, and `agent_label`, and records per-call metadata (including the endpoint and timestamp) for billing, audit logging, the security alerts engine, and usage metering. This is integral to how AgentAdmit works and applies to both test and live keys. See the "Mandatory introspection" notes above and the [compliance guide](https://agentadmit.com/docs/compliance) for the full data-handling description.

### Privacy impact
Since this SDK runs on your server, it has no direct App Store or Play Store compliance surface. Your client-side integration (e.g., the AgentAdmit React SDK) handles privacy manifest and data safety requirements.

For complete compliance guidance, see our [compliance guide](https://agentadmit.com/docs/compliance).

## License

All rights reserved. Patent pending.

## Security Alerts

```php
use AgentAdmit\AlertsClient;
$alerts = new AlertsClient(config('agentadmit'));
```

Six alert type constants on `AlertsClient`. The hosted service has a seventh, `boundary_deviation` (use that drifts from the connection's own pattern; for review only, no kill switch): set it in the dashboard.

### Configure

```php
$alerts->configureAlerts('app_abc123', AlertsClient::ALERT_TYPE_VOLUME_SPIKE, [
    'enabled' => true, 'threshold_value' => 3, 'threshold_window_minutes' => 60,
    'kill_switch_enabled' => true, 'kill_switch_threshold_value' => 10,
]);
```

For `volume_spike` the two thresholds are multiples of the connection's own average over the last 7 days: 3 alerts at three times the average (and at least 10 calls in the window), 10 revokes at ten times. A kill switch without `kill_switch_threshold_value` revokes nothing. With an API key you can only tighten: a value looser than the current one is refused with 403 `weakening_requires_human`. The client throws an `AgentAdmitException` with the status and writes the code to the log. Settings for the whole app, like this example, take the live key or the dashboard; a test key sets those of one of its test connections (give its connection id).

### List Events

```php
$events = $alerts->listAlerts(appId: 'app_abc123', alertType: AlertsClient::ALERT_TYPE_VOLUME_SPIKE);
```

### Get Config

```php
$config = $alerts->getAlertConfig(appId: 'app_abc123');
```


### Notifying Your Users

AgentAdmit detects anomalies, fires alerts, and (with kill switch) auto-revokes connections. **How you notify your own users is up to you.** AgentAdmit provides the data  -  you deliver it through your own system (in-app notifications, email, push, etc.).

- **Poll alerts**  -  Use the SDK methods above from your backend to check for new events, then notify users through your existing system.
- **Webhook delivery**  -  Configure a webhook URL in your AgentAdmit dashboard. When an alert fires, AgentAdmit POSTs the payload to your server, signed with your `whsec_…` secret. The payload carries `alert_id`, `alert_type`, `severity`, the connection's `agent_label`, and the grant's declared `purpose`; the full shape is documented in the Webhook Delivery section of the MCP guide at https://agentadmit.com/docs/mcp-guide. Always verify the signature against the raw request body before trusting the payload:

  ```php
  use AgentAdmit\Webhook;
  use AgentAdmit\AgentAdmitException;

  Route::post('/agentadmit/alerts', function (Request $request) {
      try {
          Webhook::verifySignature(
              $request->getContent(),
              $request->header('X-AgentAdmit-Signature', ''),
              config('agentadmit.webhook_secret'), // whsec_… from AGENTADMIT_WEBHOOK_SECRET
          );
      } catch (AgentAdmitException $e) {
          return response()->json(['error' => 'invalid_signature'], 400);
      }
      $event = $request->json()->all();
      // ...
  });
  ```

  The header format is `t=<unix_ts>,v1=<hex>`  -  an HMAC-SHA256 of `{t}.{rawBody}` keyed with your signing secret. Verification uses `hash_equals()` (constant time) and rejects timestamps more than 5 minutes off (replay protection).
- **React SDK**  -  Embed the `<AlertsPanel>` component so users can view their own alert history and tighten thresholds.

### Issuing & Exchanging Tokens

```php
use AgentAdmit\TokensClient;

$tokens = app(TokensClient::class);

// Duration is tri-state:
//   omit the argument                     → AgentAdmit default (30 days)
//   null                                  → until the user revokes
//   int seconds (60–31536000)             → explicit duration
// The optional purpose (max 300 chars) is shown to the human at the consent
// moment and recorded on the grant — see "Declared Purpose" above. The
// optional userIntent (1-300 chars) is the user's own words — see
// "User-Declared Intent" above.
$issued = $tokens->issueToken(
    'user_42',
    ['read:orders'],
    role: 'user',
    durationSeconds: null,
    purpose: 'Reorder the usual weekly groceries',
    userIntent: 'get my usual Tuesday order',
);
$connectionToken = $issued['token']; // ag_ct_…

// Agent side  -  no API key needed; the connection token is the credential.
$granted = $tokens->exchange($connectionToken, agentLabel: 'MyAssistant');

// Revoke when the user disconnects the agent.
$tokens->revoke($granted['connection_id'], reason: 'user_requested');
```

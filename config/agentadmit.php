<?php

/*
 * IMPORTANT: AgentAdmit uses MANDATORY hosted introspection.
 * All token validation goes through api.agentadmit.com.
 * There is no self-hosted mode. No local JWT validation. No bypass.
 * This is required for security, audit logging, and scope enforcement.
 */

return [
    // From your AgentAdmit dashboard (agentadmit.com)
    'app_id' => env('AGENTADMIT_APP_ID', ''),
    'api_key' => env('AGENTADMIT_API_KEY', ''),

    // AgentAdmit hosted service URLs (do not change unless instructed).
    // One origin, not two: if you point AGENTADMIT_API_URL at another service
    // (staging, a local rig) and leave the verify URL at its default, verify
    // follows the API URL automatically. An explicitly set AGENTADMIT_VERIFY_URL
    // always wins.
    'verify_url' => env('AGENTADMIT_VERIFY_URL', 'https://api.agentadmit.com/api/v1/verify'),
    'api_url' => env('AGENTADMIT_API_URL', 'https://api.agentadmit.com'),

    // Confirm each time (1.11): scopes you registered with confirm_each_time
    // require a fresh human confirmation for EVERY call. The action summary is
    // the plain-language description of THIS action shown to the human on the
    // hosted confirmation page and committed into their passkey signature —
    // AgentAdmit does not verify it against the request; the signature commits
    // to the text as sent. Each hook is callable(Illuminate\Http\Request): ?string.
    'confirm_each_time' => [
        // App-wide default hook, used by any AgentAdmit gate that does not
        // name one. Leave null to send no summary.
        //   'action_summary' => fn ($request) => 'Pay ' . $request->input('trainer'),
        'action_summary' => null,

        // Per-route hooks, selected by the middleware's second parameter:
        //   Route::middleware('agentadmit.scope:write:payments,pay')
        //   'summaries' => ['pay' => fn ($request) => 'Pay ' . $request->input('trainer')],
        'summaries' => [],

        // 1.16: the amount, currency and payee of an action that moves money,
        // shown on the hosted confirmation page in a block of their own and
        // part of what the person's passkey signs. Each option is
        // callable(Illuminate\Http\Request): ?array and returns
        //   ['amount' => '50.00', 'currency' => 'USD', 'payee' => 'Alex Rivera']
        // (payee optional), or null for an action without money. The strings
        // are sent exactly as given. `money` is keyed like `summaries` (the
        // middleware's second parameter); `action_money` is the app-wide
        // default. An option that throws or returns anything else stops the
        // call with HTTP 500: money is never left out silently. With
        // `php artisan config:cache`, use a callable that can be written out
        // as a PHP value, such as [App\Payments\ConfirmHooks::class, 'money'].
        'action_money' => null,
        'money' => [],

        // 1.16: the largest request body, in bytes, an AgentAdmit gate reads
        // on a route that has a summary hook or a money option (it digests
        // the body before the agent's token is checked). Null = 10 MiB.
        'max_body_bytes' => null,
    ],

    // Optional post-handler outcome reporting. When enabled, the Laravel
    // AgentAdmit middlewares append an outcome row only after your route
    // returns a response. HTTP <400 maps to executed, 400-499 to failed and,
    // since 1.16, 500-599 to unknown: a server error does not say whether the
    // action happened. A route decides for itself with the middleware's last
    // parameter, report_outcome or skip_outcome (1.16). Aborted requests and missing responses are not reported, and
    // reporting failures are logged without replacing your app response.
    'outcome_reporting' => [
        'enabled' => (bool) env('AGENTADMIT_OUTCOME_REPORTING', false),
    ],

    // Webhook signing secret (whsec_…) — shown once when you configure the
    // alert webhook URL in the dashboard. Used to verify inbound alert
    // webhooks via AgentAdmit\Webhook::verifySignature().
    'webhook_secret' => env('AGENTADMIT_WEBHOOK_SECRET', ''),

    // Token prefixes
    'token_prefix_access' => 'ag_at_',
    'token_prefix_connection' => 'ag_ct_',

    // Rate limiting — introspection retry policy
    // Max retries on HTTP 429 before throwing RateLimitException. Default: 3.
    'max_retries' => (int) env('AGENTADMIT_MAX_RETRIES', 3),
];

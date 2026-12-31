<?php

namespace AgentAdmit\Middleware;

use AgentAdmit\ConsentClient;
use AgentAdmit\IntrospectionClient;
use AgentAdmit\IntrospectionResult;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Symfony\Component\HttpFoundation\Response;

/**
 * Optional post-handler outcome reporting for Laravel middleware.
 *
 * The report is sent only after the downstream app returns a Response, and
 * failures are logged without replacing that app response.
 *
 * SDK 1.16: the last middleware parameter decides per route, whatever the
 * app-wide `agentadmit.outcome_reporting.enabled` says: `report_outcome` or
 * `skip_outcome`. Left out, the app-wide switch decides. When several gates
 * of a route go by one verify call, that call has one report: none when any
 * of them says `skip_outcome`, otherwise one when any says `report_outcome`
 * or the app-wide switch is on.
 */
trait ReportsOutcome
{
    /**
     * SDK 1.16: every request attribute an agent verification can write.
     * `agentadmit.consent` and `agentadmit.caller_class` are not in it: only
     * a decision about consent writes them: the CallerConsent middleware, and
     * a pass inside it for the same agent token ({@see clearForAgentPass()}).
     *
     * @return string[]
     */
    protected static function agentVerificationAttributes(): array
    {
        return [
            'agentadmit.auth_type',
            'agentadmit.user_id',
            'agentadmit.scopes',
            'agentadmit.connection_id',
            'agentadmit.agent_label',
            'agentadmit.audit_row_id',
            'agentadmit.consumed_receipt',
            'agentadmit.action_confirmation',
            'agentadmit.designated_agent',
            'agentadmit.agent_reported',
            'agentadmit.action_money_error',
        ];
    }

    /**
     * SDK 1.16: remove what an earlier agent verification left on this
     * request. Every pass that verifies calls it first, before any app hook
     * runs, so neither a hook nor a refusal of this pass can read the audit
     * row, the consumed confirmation or the identity of an earlier pass (a
     * second AgentAdmit middleware on the route, or the same Request object
     * dispatched again). A pass without an agent token uses
     * {@see clearAgentStateForTokenlessPass()}.
     */
    protected function clearAgentVerificationAttributes(Request $request): void
    {
        foreach (self::agentVerificationAttributes() as $name) {
            $request->attributes->remove($name);
        }
    }

    /**
     * SDK 1.16: the request attribute that says which agent tokens a
     * CallerConsent granted and is calling the route for now: a list with
     * the SHA-256 of each, outermost first (one entry, unless one
     * CallerConsent runs inside another). CallerConsent alone writes it, and
     * takes its own entry off when the route returns or throws. Private to
     * the SDK's middlewares.
     */
    protected static function consentBindingAttribute(): string
    {
        return 'agentadmit.consent_binding';
    }

    /** @return string[] */
    protected static function consentBindings(Request $request): array
    {
        $bindings = $request->attributes->get(self::consentBindingAttribute());

        return is_array($bindings) ? $bindings : [];
    }

    protected static function consentBindingFor(string $token): string
    {
        return hash('sha256', $token);
    }

    /**
     * SDK 1.16: the start of every pass of the scope and presence
     * middlewares that carries an agent token, before any app hook and
     * before verify. Everything an earlier verification left goes, the
     * caller class and the consent verdict too.
     *
     * @return bool true inside a CallerConsent that decided for this same
     *              token. The pass then asks for consent first on its own
     *              verify call, runs the route only on an explicit grant in
     *              that answer ({@see consentRefusal()}) and publishes that
     *              verdict ({@see attachConsentVerdict()}): the owner may have
     *              switched agent access off since the earlier verify.
     */
    protected function clearForAgentPass(Request $request, string $token): bool
    {
        $this->clearAgentVerificationAttributes($request);
        $request->attributes->remove('agentadmit.caller_class');
        $request->attributes->remove('agentadmit.consent');

        return in_array(self::consentBindingFor($token), self::consentBindings($request), true);
    }

    /**
     * SDK 1.16: the refusal of a pass that asked for consent first, or null
     * when the answer carries an explicit grant. Checked before the scope,
     * so a caller whose class the owner has denied learns no scope state.
     */
    protected function consentRefusal(IntrospectionResult $result): ?Response
    {
        $granted = $result->consent['granted'] ?? null;
        if ($granted === true) {
            return null;
        }
        if ($granted === false) {
            return response()->json([
                'error' => 'consent_not_granted',
                'caller_class' => ConsentClient::CALLER_CLASS_EXTERNAL_AGENT,
                'message' => 'The data owner has not enabled external agent access.',
            ], 403);
        }

        return response()->json([
            'error' => 'consent_unavailable',
            'error_description' => 'Consent check failed',
        ], 503);
    }

    /**
     * SDK 1.16: the agent token of this request, or null when it carries
     * none. The scheme is read without regard to case, and any number of
     * spaces or tabs may stand around the token.
     */
    protected static function agentTokenOf(Request $request): ?string
    {
        $prefix = (string) config('agentadmit.token_prefix_access', 'ag_at_');
        $token = trim((string) $request->bearerToken());
        if ($token !== '' && str_starts_with($token, $prefix)) {
            return $token;
        }

        $header = $request->headers->get('Authorization');
        if (is_string($header) && preg_match('/^\s*bearer[ \t]+(\S+)\s*$/i', $header, $match) === 1
            && str_starts_with($match[1], $prefix)) {
            return $match[1];
        }

        return null;
    }

    /**
     * SDK 1.16: the running call of a CallerConsent further out when this
     * pass would ask the hosted service nothing new, otherwise null. A pass
     * that verifies for itself ends that call: its own answer is the newer
     * one, and nothing further in goes by the older.
     *
     * @param array{0: ?string, 1: ?string, 2: ?\AgentAdmit\ActionMoney} $fields
     */
    protected function consentedCallFor(
        Request $request,
        IntrospectionClient $client,
        string $token,
        ?string $scope,
        array $fields = [null, null, null],
        bool $bodyChecked = false
    ): ?ConsentedCall {
        $call = ConsentedCall::on($request);
        if ($call === null || $call->answers($client, $request, $token, $scope, $fields, $bodyChecked)) {
            return $call;
        }
        $call->end();

        return null;
    }

    /** SDK 1.16: the verdict of an accepted pass that asked for consent first. */
    protected function attachConsentVerdict(Request $request, array $verdict): void
    {
        $request->attributes->set('agentadmit.caller_class', ConsentClient::CALLER_CLASS_EXTERNAL_AGENT);
        $request->attributes->set('agentadmit.consent', $verdict);
    }

    /**
     * SDK 1.16: for a pass that finds no agent token on the request. Nothing
     * an agent call left may reach what runs next: every agent-only
     * attribute goes (also the ones a refused pass left without an
     * `auth_type`), `auth_type` goes when it says agent, and the caller class
     * and consent verdict go when they are the external-agent ones. A
     * human-session or in-app-AI decision the CallerConsent middleware made
     * for this request stays. So does the binding of a CallerConsent that is
     * calling the route: a later pass with its token still asks for consent.
     */
    protected function clearAgentStateForTokenlessPass(Request $request): void
    {
        foreach (self::agentVerificationAttributes() as $name) {
            if ($name !== 'agentadmit.auth_type') {
                $request->attributes->remove($name);
            }
        }
        if ($request->attributes->get('agentadmit.auth_type') === 'agent') {
            $request->attributes->remove('agentadmit.auth_type');
        }
        if ($request->attributes->get('agentadmit.caller_class') === ConsentClient::CALLER_CLASS_EXTERNAL_AGENT) {
            $request->attributes->remove('agentadmit.caller_class');
            $request->attributes->remove('agentadmit.consent');
        }
    }

    protected function attachAgentAdmitAttributes(Request $request, IntrospectionResult $result): void
    {
        $request->attributes->set('agentadmit.auth_type', 'agent');
        $request->attributes->set('agentadmit.user_id', $result->userId);
        $request->attributes->set('agentadmit.scopes', $result->scopes);
        $request->attributes->set('agentadmit.connection_id', $result->connectionId);
        $request->attributes->set('agentadmit.agent_label', $result->agentLabel);
        if ($result->auditRowId !== null) {
            $request->attributes->set('agentadmit.audit_row_id', $result->auditRowId);
        }
        if ($result->consumedReceipt !== null) {
            $request->attributes->set('agentadmit.consumed_receipt', $result->consumedReceipt);
        }
        if ($result->actionConfirmation !== null) {
            $request->attributes->set('agentadmit.action_confirmation', $result->actionConfirmation);
        }
        if ($result->designatedAgent !== null) {
            $request->attributes->set('agentadmit.designated_agent', $result->designatedAgent);
        }
        if ($result->agentReported !== null) {
            $request->attributes->set('agentadmit.agent_reported', $result->agentReported);
        }
    }

    /**
     * @param string|null        $outcome the route's choice, see {@see reportsOutcome()}
     * @param ConsentedCall|null $shared  the call this middleware goes by
     *                                    instead of a verify call of its own
     */
    protected function withOutcomeReport(
        Request $request,
        \Closure $next,
        IntrospectionClient $client,
        IntrospectionResult $result,
        ?string $outcome = null,
        ?ConsentedCall $shared = null
    ): Response {
        if ($shared !== null) {
            // CallerConsent, whose call it is, reports it.
            $response = null;
            try {
                return $response = $next($request);
            } finally {
                $shared->settle($response, $outcome);
            }
        }

        $response = $next($request);
        if (self::reportsOutcome($outcome) && $response instanceof Response) {
            $this->reportOutcomeAfterResponse($client, $result, $response->getStatusCode());
        }

        return $response;
    }

    /**
     * SDK 1.16: whether this route reports its outcome.
     *
     * @throws \InvalidArgumentException for any other value: a misspelled
     *                                   choice must not pass for "no report"
     */
    protected static function reportsOutcome(?string $outcome): bool
    {
        return match ($outcome) {
            null, '' => config('agentadmit.outcome_reporting.enabled', false) === true,
            'report_outcome' => true,
            'skip_outcome' => false,
            default => throw new \InvalidArgumentException(
                'The AgentAdmit outcome parameter must be report_outcome or skip_outcome.'
            ),
        };
    }

    private function reportOutcomeAfterResponse(IntrospectionClient $client, IntrospectionResult $result, int $status): void
    {
        if ($result->auditRowId === null) {
            return;
        }

        $statusClass = self::statusClassFor($status);
        if ($statusClass === null) {
            return;
        }

        // SDK 1.16: a server error does not say whether the action happened.
        $outcome = match (true) {
            $status < 400 => IntrospectionClient::OUTCOME_EXECUTED,
            $status < 500 => IntrospectionClient::OUTCOME_FAILED,
            default => IntrospectionClient::OUTCOME_UNKNOWN,
        };

        try {
            $client->reportOutcome($result->auditRowId, $outcome, $statusClass);
        } catch (\Throwable $e) {
            Log::warning('AgentAdmit outcome report failed after response: ' . $e->getMessage());
        }
    }

    private static function statusClassFor(int $statusCode): ?string
    {
        if ($statusCode < 100 || $statusCode > 599) {
            return null;
        }

        return intdiv($statusCode, 100) . 'xx';
    }
}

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

    /** SDK 1.16: the verdict of an accepted pass that asked for consent first. */
    protected function attachConsentVerdict(Request $request, IntrospectionResult $result): void
    {
        $request->attributes->set('agentadmit.caller_class', ConsentClient::CALLER_CLASS_EXTERNAL_AGENT);
        $request->attributes->set('agentadmit.consent', $result->consent);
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

    protected function withOutcomeReport(Request $request, \Closure $next, IntrospectionClient $client, IntrospectionResult $result): Response
    {
        $response = $next($request);

        if (!$response instanceof Response) {
            return $response;
        }

        $this->reportOutcomeAfterResponse($client, $result, $response);

        return $response;
    }

    private function reportOutcomeAfterResponse(IntrospectionClient $client, IntrospectionResult $result, Response $response): void
    {
        if (config('agentadmit.outcome_reporting.enabled', false) !== true) {
            return;
        }

        if ($result->auditRowId === null) {
            return;
        }

        $statusClass = self::statusClassFor($response->getStatusCode());
        if ($statusClass === null) {
            return;
        }

        $outcome = $response->getStatusCode() < 400
            ? IntrospectionClient::OUTCOME_EXECUTED
            : IntrospectionClient::OUTCOME_FAILED;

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

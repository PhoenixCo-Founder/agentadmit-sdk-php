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
     * the CallerConsent middleware writes them, and it clears them itself.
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
     * SDK 1.16: for a pass that finds no agent token on the request. Nothing
     * an agent call left may reach what runs next: every agent-only
     * attribute goes (also the ones a refused pass left without an
     * `auth_type`), `auth_type` goes when it says agent, and the caller class
     * and consent verdict go when they are the external-agent ones. A
     * human-session or in-app-AI decision the CallerConsent middleware made
     * for this request stays.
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

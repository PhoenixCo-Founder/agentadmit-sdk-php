<?php

namespace AgentAdmit\Middleware;

use AgentAdmit\AgentAdmitException;
use AgentAdmit\IntrospectionClient;
use AgentAdmit\VerificationDeniedException;
use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Symfony\Component\HttpFoundation\Response;

/**
 * Laravel middleware that enforces scope ONLY for agent tokens.
 * Regular user requests pass through without scope enforcement.
 *
 * Usage in routes:
 *   Route::middleware('agentadmit.scope_if_agent:read:orders')->get('/api/orders', ...);
 *
 * Confirm-each-time (1.11): an optional SECOND parameter names an action
 * summary hook under `agentadmit.confirm_each_time.summaries`; the agent's
 * `X-AgentAdmit-Action-Attestation` header is always forwarded, and a
 * `confirmation_required` refusal becomes a 403 carrying the confirmation link.
 */
class RequireScopeIfAgent
{
    use ConfirmsAction;
    use ReportsOutcome;

    private IntrospectionClient $client;

    public function __construct(IntrospectionClient $client)
    {
        $this->client = $client;
    }

    public function handle(Request $request, Closure $next, string $scope, ?string $summaryKey = null, ?string $outcome = null): Response
    {
        self::reportsOutcome($outcome);
        $token = self::agentTokenOf($request);

        // Not an agent token — pass through
        if ($token === null) {
            // SDK 1.16: this request carries no agent token now, so nothing
            // an earlier agent verification left on it may reach the handler.
            $this->clearAgentStateForTokenlessPass($request);

            return $next($request);
        }

        try {
            // SDK 1.10: the scope this middleware enforces IS known at verify
            // time, so it rides in the verify body as scope_used, alongside
            // the request path (query stripped client-side) and method, for
            // the hosted per-call audit log.
            // SDK 1.11 confirm-each-time: the agent's attestation header is
            // always forwarded; the body digest and the app's action summary
            // ride along when a summary hook is configured for this route.
            // SDK 1.16: the action money option, the body limit that comes
            // with a summary hook or a money option, and nothing left on the
            // request from an earlier verification. Inside a CallerConsent
            // that decided for this same token, consent is asked for first
            // and decided on this answer, not on the earlier one, unless this
            // pass would ask nothing new: then the earlier answer is the
            // answer to this very call.
            $insideConsent = $this->clearForAgentPass($request, $token);
            [$requestDigest, $actionSummary, $actionMoney] = $this->confirmEachTimeCall($request, $summaryKey);

            $fields = [$requestDigest, $actionSummary, $actionMoney];
            $shared = $this->consentedCallFor($request, $this->client, $token, $scope, $fields, $this->checksActionBody($summaryKey));
            $result = $shared?->result ?? $this->verifyAction(
                $this->client,
                $token,
                $scope,
                $request,
                $insideConsent,
                $requestDigest,
                $actionSummary,
                $actionMoney
            );

            if ($shared === null && $insideConsent && ($refusal = $this->consentRefusal($result)) !== null) {
                return $refusal;
            }

            if (!$result->hasScope($scope)) {
                // The route does not run: nothing to report for a shared call.
                $shared?->settle(null, $outcome);

                return response()->json([
                    'error' => 'insufficient_scope',
                    'required_scope' => $scope,
                    'granted_scopes' => $result->scopes,
                    'message' => "This action requires '{$scope}' scope.",
                ], 403);
            }

            $this->attachAgentAdmitAttributes($request, $result);
            if ($insideConsent) {
                $this->attachConsentVerdict($request, $shared?->verdict ?? $result->consent);
            }
        } catch (VerificationDeniedException $e) {
            // SDK 1.10: the hosted service refused this otherwise-active call
            // (active: true + error). Return the typed 403 denial body -
            // step-up shape for insufficient_scope, hosted fields verbatim
            // for bound_exceeded, generic fail-closed for unknown codes.
            Log::warning('AgentAdmit RequireScopeIfAgent hosted denial: ' . $e->getMessage());

            return response()->json($e->getDenialBody(), 403);
        } catch (AgentAdmitException $e) {
            // SDK 1.16: the app's own action fields or the request body, not
            // the agent's token: its own status, code and fixed sentence.
            $actionError = $this->actionErrorResponse($request, $e);
            if ($actionError !== null) {
                return $actionError;
            }

            // M8: Log internal detail server-side; return a generic message to the caller
            // to avoid leaking verify URLs, cURL errors, or other internal information.
            Log::error('AgentAdmit RequireScopeIfAgent error: ' . $e->getMessage());

            $is401 = $e->getStatusCode() === 401;
            return response()->json([
                'error' => $is401 ? 'invalid_token' : 'introspection_failed',
                'error_description' => $is401
                    ? 'Token is invalid or not authorized.'
                    : 'Token verification failed. Please try again.',
            ], $e->getStatusCode());
        }

        // Outside the handlers above: what the route throws is the app's own.
        return $this->withOutcomeReport($request, $next, $this->client, $result, $outcome, $shared);
    }
}

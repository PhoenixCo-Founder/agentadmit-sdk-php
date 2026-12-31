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
 * Laravel middleware that requires a presence-verified connection (agent-only).
 * Agent MUST be on a connection authorized with a completed WebAuthn presence
 * ceremony or gets 403 presence_required. Fail closed: connections minted
 * without a ceremony, malformed presence blocks, and older servers that omit
 * the block entirely are all rejected.
 *
 * Usage in routes:
 *   Route::middleware('agentadmit.presence')->post('/api/orders', ...);
 */
class RequirePresence
{
    use ConfirmsAction;
    use ReportsOutcome;

    private IntrospectionClient $client;

    public function __construct(IntrospectionClient $client)
    {
        $this->client = $client;
    }

    public function handle(Request $request, Closure $next, ?string $outcome = null): Response
    {
        self::reportsOutcome($outcome);
        $token = self::agentTokenOf($request);

        if ($token === null) {
            $this->clearAgentStateForTokenlessPass($request);

            return response()->json([
                'error' => 'invalid_token',
                'error_description' => 'AgentAdmit token required',
            ], 401);
        }

        // SDK 1.16: nothing of an earlier verification stays on the request.
        // Inside a CallerConsent that decided for this same token, consent is
        // asked for first and decided on this answer.
        $insideConsent = $this->clearForAgentPass($request, $token);

        try {
            // SDK 1.10: a presence gate enforces no single scope, so
            // scope_used is omitted - but the request path (query stripped
            // client-side) and method still ride along for the hosted
            // per-call audit log.
            // SDK 1.16: a CallerConsent further out that verified this very
            // call has the presence block already.
            $shared = $this->consentedCallFor($request, $this->client, $token, null);
            $result = $shared?->result ?? $this->client->verify(
                $token,
                null,
                $request->getPathInfo(),
                $request->method(),
                $insideConsent,
                // SDK 1.11: a presence gate declares no scope and no action
                // summary, but the agent's attestation header still rides
                // along so a confirmed retry is recognized here too.
                $this->actionAttestationId($request)
            );

            if ($shared === null && $insideConsent && ($refusal = $this->consentRefusal($result)) !== null) {
                return $refusal;
            }

            if (!$result->presenceVerified()) {
                // The route does not run: nothing to report for a shared call.
                $shared?->settle(null, $outcome);

                return response()->json([
                    'error' => 'presence_required',
                    'error_description' => 'This action requires a connection authorized with human presence verification.',
                ], 403);
            }

            $this->attachAgentAdmitAttributes($request, $result);
            if ($insideConsent) {
                $this->attachConsentVerdict($request, $shared?->verdict ?? $result->consent);
            }
        } catch (VerificationDeniedException $e) {
            // SDK 1.10: the hosted service refused this otherwise-active call
            // (active: true + error). Return the typed 403 denial body -
            // hosted fields verbatim for bound_exceeded, generic fail-closed
            // for unknown codes.
            Log::warning('AgentAdmit RequirePresence hosted denial: ' . $e->getMessage());

            return response()->json($e->getDenialBody(), 403);
        } catch (AgentAdmitException $e) {
            // M8: Log internal detail server-side; return a generic message to the caller
            // to avoid leaking verify URLs, cURL errors, or other internal information.
            Log::error('AgentAdmit RequirePresence error: ' . $e->getMessage());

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

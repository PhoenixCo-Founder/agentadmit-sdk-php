<?php

namespace AgentAdmit\Middleware;

use AgentAdmit\AgentAdmitException;
use AgentAdmit\ConsentClient;
use AgentAdmit\IntrospectionClient;
use AgentAdmit\VerificationDeniedException;
use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Symfony\Component\HttpFoundation\Response;

/**
 * Caller-Identity Consent middleware: the "classify caller, then gate the
 * right independent path" recipe as one Laravel middleware, so an app owner
 * does not have to hand-roll it.
 *
 * One endpoint serves every caller class. On each request the middleware:
 *
 *  1. classifies the caller from the STRUCTURE of the credential (a class the
 *     caller cannot self-select), before any consent check;
 *  2. routes to that class's ISOLATED consent path; no path reads or inherits
 *     another class's preference;
 *  3. permits or denies, and sets request attributes
 *     (agentadmit.caller_class, agentadmit.consent, plus the standard agent
 *     attributes on the external-agent path).
 *
 *  - external_agent: an ag_at_ access token -> hosted introspection, which
 *    returns the external-agent consent verdict inline plus the granted
 *    scopes. Consent is evaluated BEFORE scope (a denied class must not learn
 *    scope state or step-up guidance). A missing or malformed verdict is
 *    resolved through the Consent Ledger, fail closed - absence is never a
 *    grant.
 *  - in_app_ai: your application's own server-side AI code path -> the
 *    Consent Ledger /consent/check for the in-app-AI class.
 *  - human_session: your application's own permission model (sharing, roles,
 *    grants). Deferred to your existing authorization by default; opt in to a
 *    stored human-session switch with the gate_human config flag.
 *
 * The three decisions are independent: granting one never grants another.
 *
 * SECURITY: this is a consent gate, not an authenticator. It classifies the
 * caller and enforces the per-class CONSENT decision; it does not by itself
 * authenticate a human session. Register it AFTER your own authentication.
 * On the human_session path it defers to your application's permission model
 * and continues the pipeline without re-authenticating. The external_agent
 * path is always authenticated (hosted introspection); the in_app_ai path
 * always evaluates the ledger.
 *
 * Configuration (config/agentadmit.php):
 *   'caller_consent' => [
 *       // Given the Request, return your app's identifier for the data owner.
 *       // Required for the in_app_ai path (and human_session under gate_human).
 *       'resolve_data_owner_id' => fn ($request) => $request->route('owner_id'),
 *       // Given the Request, return 'in_app_ai' or 'human_session' from the
 *       // STRUCTURE of the credential (e.g. an internal service token), never
 *       // a value the caller can set. Defaults to 'human_session'.
 *       'classify_non_agent' => fn ($request) => 'human_session',
 *       // Optional finer-than-class consent group. Since 1.16 an external
 *       // agent is checked against it too (one consent check per call).
 *       'scope_group' => null,
 *       // Also gate human sessions against a stored switch. Default false.
 *       'gate_human' => false,
 *   ],
 *
 * Usage in routes (scope is the optional middleware parameter; an optional
 * second parameter names a confirm-each-time action summary hook, 1.11):
 *   Route::middleware('agentadmit.caller_consent:read:records')
 *       ->get('/api/records/{owner_id}', ...);
 *   Route::middleware('agentadmit.caller_consent:write:payments,pay')
 *       ->post('/api/records/{owner_id}/pay', ...);
 *
 * SDK 1.16: a third parameter decides per route whether the outcome of a
 * permitted agent call is reported (`report_outcome` or `skip_outcome`); an
 * empty second one names no summary hook:
 *   Route::middleware('agentadmit.caller_consent:write:records,,report_outcome')
 *       ->post('/api/records/{owner_id}', ...);
 *
 * SDK 1.16, with a scope or presence middleware behind this one: a call both
 * see is verified, counted and reported once when the inner one names the
 * same scope (or none) and sends no summary or money this one did not.
 *
 * With a scope_group configured, give a confirm-each-time scope to the
 * middleware behind this one and leave it out here. The group is asked for
 * after the verify call, whose answer names the owner, so with both here a
 * confirmation can be asked for, or spent, on a call the group then refuses
 * (the refused call never reaches the route).
 */
class CallerConsent
{
    use ConfirmsAction;
    use ReportsOutcome;

    private IntrospectionClient $introspection;
    private ConsentClient $consent;
    private static bool $unknownClassLogged = false;

    public function __construct(IntrospectionClient $introspection, ConsentClient $consent)
    {
        $this->introspection = $introspection;
        $this->consent = $consent;
    }

    /**
     * Classify the caller from credential structure, before any consent
     * check. An ag_at_ bearer token is an external agent; anything else is
     * resolved by the classify_non_agent callable (default: human_session).
     * The class is derived, never self-selected by the caller.
     */
    public function classifyCaller(Request $request): string
    {
        if (self::agentTokenOf($request) !== null) {
            return ConsentClient::CALLER_CLASS_EXTERNAL_AGENT;
        }

        $classify = config('agentadmit.caller_consent.classify_non_agent');
        if (is_callable($classify)) {
            $said = $classify($request);
            if ($said === ConsentClient::CALLER_CLASS_IN_APP_AI) {
                return ConsentClient::CALLER_CLASS_IN_APP_AI;
            }
            if ($said !== ConsentClient::CALLER_CLASS_HUMAN_SESSION && !self::$unknownClassLogged) {
                // Once per process. The value may come from a credential, so
                // it is not printed.
                self::$unknownClassLogged = true;
                Log::error('AgentAdmit: classify_non_agent returned neither human_session nor in_app_ai; '
                    . 'such callers are treated as human sessions');
            }
        }

        return ConsentClient::CALLER_CLASS_HUMAN_SESSION;
    }

    public function handle(Request $request, Closure $next, ?string $scope = null, ?string $summaryKey = null, ?string $outcome = null): Response
    {
        self::reportsOutcome($outcome);
        // `agentadmit.caller_consent:,,report_outcome` names no scope.
        $scope = $scope === '' ? null : $scope;

        // SDK 1.16: this middleware decides for every caller class, so it
        // starts from a request that holds nothing of an earlier decision:
        // cleared before classifyCaller() runs the app's classify_non_agent.
        // The tokens of a CallerConsent further out that is still calling the
        // route are no decision of this pass and stay.
        $this->clearAgentVerificationAttributes($request);
        $request->attributes->remove('agentadmit.consent');
        $request->attributes->remove('agentadmit.caller_class');

        $callerClass = $this->classifyCaller($request);
        $request->attributes->set('agentadmit.caller_class', $callerClass);

        if ($callerClass === ConsentClient::CALLER_CLASS_EXTERNAL_AGENT) {
            return $this->handleExternalAgent($request, $next, $scope, $summaryKey, $outcome);
        }

        if ($callerClass === ConsentClient::CALLER_CLASS_IN_APP_AI) {
            return $this->handleLedgerGated(
                $request,
                $next,
                ConsentClient::CALLER_CLASS_IN_APP_AI,
                'in_app_ai',
                'The data owner has not enabled in-app AI analysis.'
            );
        }

        if (config('agentadmit.caller_consent.gate_human', false)) {
            return $this->handleLedgerGated(
                $request,
                $next,
                ConsentClient::CALLER_CLASS_HUMAN_SESSION,
                'user',
                'The data owner has not enabled this access.'
            );
        }

        // Default: defer the human path to the app's existing authorization.
        $request->attributes->set('agentadmit.auth_type', 'user');

        return $next($request);
    }

    /**
     * External-agent path: hosted introspection carries the verdict and the
     * scopes. Consent is evaluated BEFORE scope (Patent FIG. 3: the class
     * consent decision precedes scope evaluation), so a caller whose class the
     * owner has denied never learns scope state. An absent or malformed
     * verdict is resolved through the Consent Ledger, fail closed - the hosted
     * service omits the block when its consent-store read fails (designed
     * degraded mode), so absence is never a grant.
     */
    private function handleExternalAgent(Request $request, Closure $next, ?string $scope, ?string $summaryKey, ?string $outcome): Response
    {
        // SDK 1.16: the credential is read once, before any app hook. This
        // value is what is verified and what the verdict is bound to,
        // whatever a hook, an overridden verify() or a ledger client does to
        // the request's Authorization header meanwhile.
        $token = (string) self::agentTokenOf($request);
        // A CallerConsent further out has its own verify call; nothing behind
        // this one goes by that.
        ConsentedCall::on($request)?->end();

        try {
            // SDK 1.11 confirm-each-time: attestation header always, digest
            // and summary when a summary hook is configured for this route.
            // SDK 1.16: the action money option and the body limit.
            [$requestDigest, $actionSummary, $actionMoney] = $this->confirmEachTimeCall($request, $summaryKey);

            $address = ConsentedCall::addressOf($request);
            // Declare the exact exercised scope in the same hosted round trip.
            // consent_first guarantees a denied caller class cannot learn
            // scope state before this middleware returns its consent 403.
            $result = $this->verifyAction(
                $this->introspection,
                $token,
                $scope,
                $request,
                true,
                $requestDigest,
                $actionSummary,
                $actionMoney
            );
        } catch (VerificationDeniedException $e) {
            // SDK 1.10: the hosted service refused this otherwise-active call
            // (active: true + error, e.g. bound_exceeded). Fail closed with
            // the typed denial body.
            Log::warning('AgentAdmit CallerConsent hosted denial: ' . $e->getMessage());

            return response()->json($e->getDenialBody(), 403);
        } catch (AgentAdmitException $e) {
            // SDK 1.16: the app's own action fields or the request body.
            $actionError = $this->actionErrorResponse($request, $e);
            if ($actionError !== null) {
                return $actionError;
            }

            Log::error('AgentAdmit CallerConsent verify error: ' . $e->getMessage());
            $is401 = $e->getStatusCode() === 401;

            return response()->json([
                'error' => $is401 ? 'invalid_token' : 'introspection_failed',
                'error_description' => $is401
                    ? 'Token is invalid or not authorized.'
                    : 'Token verification failed. Please try again.',
            ], $e->getStatusCode());
        }

        // Consent first (Patent FIG. 3: the class consent decision precedes
        // scope evaluation). Checking scope first leaked granted-scope state
        // to callers whose class the owner had denied.
        //
        // The inline verdict is class-wide. A refusal there stands; a grant
        // does not speak for a named scope group, so since SDK 1.16 the
        // Ledger is asked for that group too.
        $verdict = $result->consent;
        $inline = is_array($verdict) ? ($verdict['granted'] ?? null) : null;
        if (!is_bool($inline) || ($inline && self::scopeGroup() !== null)) {
            // Absent or malformed verdict: the hosted service omits the block
            // when its consent-store read fails (designed degraded mode).
            // Resolve through the Consent Ledger; never treat absence as a
            // grant. Fail closed when the owner is unresolvable or the ledger
            // errors.
            $owner = $result->userId;
            if ($owner === '') {
                return response()->json([
                    'error' => 'consent_unavailable',
                    'error_description' => 'Introspection carried no resolvable data owner for the consent check.',
                ], 503);
            }

            try {
                $verdict = $this->consent->checkConsent(
                    $owner,
                    ConsentClient::CALLER_CLASS_EXTERNAL_AGENT,
                    self::scopeGroup()
                );
                self::requireVerdict($verdict);
            } catch (\Throwable $e) {
                Log::warning('AgentAdmit CallerConsent ledger unavailable: ' . $e->getMessage());

                return response()->json([
                    'error' => 'consent_unavailable',
                    'error_description' => 'Consent check failed',
                ], 503);
            }
        }

        if (($verdict['granted'] ?? null) !== true) {
            return response()->json([
                'error' => 'consent_not_granted',
                'caller_class' => ConsentClient::CALLER_CLASS_EXTERNAL_AGENT,
                'message' => 'The data owner has not enabled external agent access.',
            ], 403);
        }

        if ($scope !== null && !$result->hasScope($scope)) {
            return response()->json([
                'error' => 'insufficient_scope',
                'required_scope' => $scope,
                'granted_scopes' => $result->scopes,
                'message' => "This action requires '{$scope}' scope.",
            ], 403);
        }

        $this->attachAgentAdmitAttributes($request, $result);
        $request->attributes->set('agentadmit.consent', $verdict);
        // SDK 1.16: while the route runs, every AgentAdmit middleware further
        // in that sees the token verified here asks for consent on its own
        // verify call ({@see clearForAgentPass()}).
        $outer = self::consentBindings($request);
        $request->attributes->set(self::consentBindingAttribute(), [...$outer, self::consentBindingFor($token)]);
        // A middleware further in that would ask nothing new goes by this
        // very answer instead ({@see consentedCallFor()}).
        $call = new ConsentedCall(
            $this->introspection,
            $address,
            $token,
            $scope,
            [$requestDigest, $actionSummary, $actionMoney],
            $result,
            $verdict
        );
        $response = null;
        try {
            return $response = $call->during($request, $next);
        } finally {
            $call->settle($response, $outcome);
            // Back to what a CallerConsent further out had written, if any.
            if ($outer === []) {
                $request->attributes->remove(self::consentBindingAttribute());
            } else {
                $request->attributes->set(self::consentBindingAttribute(), $outer);
            }
            // By the answer of the run this call was verified for, whatever a
            // layer in between made of it.
            if ($call->status() !== null && self::reportsSharedOutcome($call->outcomeChoices())) {
                $this->reportOutcomeAfterResponse($this->introspection, $result, $call->status());
            }
        }
    }

    /** @param array<?string> $choices */
    private static function reportsSharedOutcome(array $choices): bool
    {
        return !in_array('skip_outcome', $choices, true)
            && (in_array('report_outcome', $choices, true) || self::reportsOutcome(null));
    }

    /** The configured consent group, or null when none is named. */
    private static function scopeGroup(): ?string
    {
        $group = config('agentadmit.caller_consent.scope_group');

        return is_string($group) && trim($group) !== '' ? $group : null;
    }

    /** An answer that states no true or false is no answer. */
    private static function requireVerdict(array $verdict): void
    {
        if (!is_bool($verdict['granted'] ?? null)) {
            throw new AgentAdmitException('The consent check answered without a verdict', 502);
        }
    }

    /**
     * Token-less caller class (in_app_ai, or human_session under gate_human),
     * gated on the Consent Ledger. Fail closed: an unreachable or erroring
     * ledger denies, never allows.
     */
    private function handleLedgerGated(
        Request $request,
        Closure $next,
        string $callerClass,
        string $authType,
        string $deniedMessage
    ): Response {
        $resolver = config('agentadmit.caller_consent.resolve_data_owner_id');
        $owner = is_callable($resolver) ? $resolver($request) : null;

        if (!$owner) {
            return response()->json([
                'error' => 'server_error',
                'error_description' => 'caller_consent.resolve_data_owner_id is required for this caller class',
            ], 500);
        }

        try {
            $verdict = $this->consent->checkConsent(
                $owner,
                $callerClass,
                self::scopeGroup()
            );
            self::requireVerdict($verdict);
        } catch (\Throwable $e) {
            Log::warning('AgentAdmit CallerConsent ledger unavailable: ' . $e->getMessage());

            return response()->json([
                'error' => 'consent_unavailable',
                'error_description' => 'Consent check failed',
            ], 503);
        }

        if (($verdict['granted'] ?? null) !== true) {
            return response()->json([
                'error' => 'consent_not_granted',
                'caller_class' => $callerClass,
                'message' => $deniedMessage,
            ], 403);
        }

        $request->attributes->set('agentadmit.auth_type', $authType);
        $request->attributes->set('agentadmit.consent', $verdict);

        return $next($request);
    }
}

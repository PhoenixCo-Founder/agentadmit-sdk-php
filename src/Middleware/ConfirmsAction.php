<?php

namespace AgentAdmit\Middleware;

use AgentAdmit\ActionFieldsRejectedException;
use AgentAdmit\ActionMoney;
use AgentAdmit\ActionMoneyOptionException;
use AgentAdmit\AgentAdmitException;
use AgentAdmit\IntrospectionClient;
use AgentAdmit\RequestBodyException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Symfony\Component\HttpFoundation\Response;

/**
 * SDK 1.11 confirm-each-time: the per-request pieces every AgentAdmit
 * middleware contributes to the verify call.
 *
 *  - The agent's `X-AgentAdmit-Action-Attestation` header is ALWAYS forwarded
 *    when present, with or without an action summary — it is how the agent's
 *    retry proves the human confirmed.
 *  - When an action-summary hook is configured for the route, the middleware
 *    also digests the RAW request body (`sha256:<hex>`) and sends the summary,
 *    so the hosted ceremony commits to the exact payload and to the words the
 *    human was shown.
 *
 * Configuration (config/agentadmit.php):
 *
 *   'confirm_each_time' => [
 *       // Default hook: callable(Request $request): ?string
 *       'action_summary' => fn ($request) => 'Pay ' . $request->input('trainer')
 *           . ' $' . $request->input('amount'),
 *       // Per-route hooks, selected by the middleware's second parameter:
 *       //   Route::middleware('agentadmit.scope:write:payments,pay')
 *       'summaries' => [
 *           'pay' => fn ($request) => 'Pay ' . $request->input('trainer'),
 *       ],
 *   ],
 *
 * A hook that throws, or returns a non-string / empty value, never blocks the
 * call: the summary is simply omitted (the digest still rides along, so the
 * confirmation still covers the exact payload).
 *
 * SDK 1.16 adds the action money option (`action_money`, `money.<key>`): the
 * amount, currency and payee of an action that moves money. Unlike a summary
 * it is never left out silently: an option that throws or returns an unusable
 * value stops the call before verify ({@see ActionMoneyOptionException}).
 * A route with a summary hook or a money option also gets a body limit
 * ({@see IntrospectionClient::DEFAULT_MAX_ACTION_BODY_BYTES}).
 */
trait ConfirmsAction
{
    /**
     * SDK 1.16: the body bytes the limit read for a request, held only while
     * confirmEachTimeFields() runs for it. Keyed by the request object, so
     * two requests in flight on one middleware instance never share bytes.
     *
     * @var \WeakMap<Request, string>|null
     */
    private ?\WeakMap $boundedBodies = null;

    /**
     * The agent's attestation id from the inbound request, or null. Always
     * forwarded, on every gate, summary hook or not.
     */
    protected function actionAttestationId(Request $request): ?string
    {
        return IntrospectionClient::attestationFromRequest($request);
    }

    /**
     * The confirm-each-time body pair for this request: [$requestDigest,
     * $actionSummary]. Both null when no summary hook is configured for the
     * route — an app that has not opted in sends exactly what 1.10 sent.
     *
     * @param  string|null $summaryKey Optional route parameter naming a hook
     *                                 under `agentadmit.confirm_each_time.summaries`.
     * @return array{0: ?string, 1: ?string}
     */
    protected function confirmEachTimeFields(Request $request, ?string $summaryKey = null): array
    {
        $hook = $this->actionSummaryHook($summaryKey);
        if ($hook === null) {
            return [null, null];
        }

        // Laravel returns the raw body without consuming it, so the route
        // handler still reads the same payload. Called from a gate (1.16),
        // the bytes are the ones the body limit already read and checked.
        $bounded = $this->boundedBodies !== null && isset($this->boundedBodies[$request])
            ? $this->boundedBodies[$request]
            : null;
        $digest = IntrospectionClient::requestDigestFor($bounded ?? $request->getContent());

        $summary = null;
        try {
            $summary = $hook($request);
        } catch (\Throwable $e) {
            // A broken summary hook must not take the endpoint down; the call
            // still verifies, just without the human-readable description.
            $summary = null;
        }

        if (!is_string($summary) || trim($summary) === '') {
            return [$digest, null];
        }

        return [$digest, substr(trim($summary), 0, IntrospectionClient::MAX_SUMMARY_LENGTH)];
    }

    /**
     * SDK 1.16: everything a gate sends for confirm each time, in the order
     * that keeps each promise: the body limit first (before the body is
     * copied or digested and before any app hook), then
     * {@see confirmEachTimeFields()} as before, then the money option.
     *
     * A route with a money option sends the body digest even when it has no
     * summary hook. Money needs the scope this call exercises: verify()
     * itself refuses money on a call that names none, before any request.
     *
     * @return array{0: ?string, 1: ?string, 2: ?ActionMoney} [$requestDigest, $actionSummary, $actionMoney]
     * @throws ActionMoneyOptionException
     * @throws RequestBodyException
     */
    protected function confirmEachTimeCall(Request $request, ?string $summaryKey = null): array
    {
        $moneyOption = $this->actionMoneyOption($summaryKey);
        $body = null;
        if ($moneyOption !== null || $this->actionSummaryHook($summaryKey) !== null) {
            $body = $this->boundedActionBody($request, $moneyOption !== null);
        }

        // The default confirmEachTimeFields() digests these same bytes and
        // does not read the request a second time; a subclass that overrides
        // it still decides digest and summary itself.
        if ($body !== null) {
            $this->boundedBodies ??= new \WeakMap();
            $this->boundedBodies[$request] = $body;
        }
        try {
            [$digest, $summary] = $this->confirmEachTimeFields($request, $summaryKey);
        } finally {
            if ($this->boundedBodies !== null) {
                unset($this->boundedBodies[$request]);
            }
        }

        $money = null;
        if ($moneyOption !== null) {
            // The body was read above and no app hook has run since on a
            // route without a summary hook, so this digest is of the bytes
            // PHP received.
            if ($digest === null) {
                $digest = IntrospectionClient::requestDigestFor($body);
            }
            $money = $this->readActionMoney($moneyOption, $request);
        }

        return [$digest, $summary, $money];
    }

    /**
     * SDK 1.16: the request body, read with a limit. A declared
     * Content-Length over the limit is refused unread; otherwise at most the
     * limit plus one byte is read from the body stream, which is enough to
     * tell a longer body. PHP has received the body before any middleware
     * runs, so the limit bounds what this SDK hashes and hands to app hooks
     * before the token is checked, not what the web server accepted. It is
     * not a bound on memory: when the framework already holds the body as a
     * string (Laravel parses a JSON body at capture), Symfony's
     * getContent(true) writes that whole string to a php://temp stream before
     * the bounded read, and only the declared-length check comes before that.
     *
     * A declared length is not compared with the bytes read: a server that
     * decompresses request bodies hands PHP more bytes than were declared.
     *
     * @throws RequestBodyException
     */
    protected function boundedActionBody(Request $request, bool $moneyRoute): string
    {
        $max = $this->maxActionBodyBytes();

        $declared = $request->headers->get('Content-Length');
        if (is_string($declared) && $declared !== '' && ctype_digit($declared)) {
            $digits = ltrim($declared, '0');
            if (strlen($digits) > 18 || (int) $digits > $max) {
                throw RequestBodyException::tooLarge($max);
            }
        }

        $body = false;
        try {
            // Not closed here: when the app gave the request a stream of its
            // own, this is that same stream and the handler reads it next.
            $stream = $request->getContent(true);
            if (is_resource($stream)) {
                $body = stream_get_contents($stream, $max + 1);
            }
        } catch (\Throwable $e) {
            $body = false;
        }

        if (!is_string($body)) {
            throw RequestBodyException::unreadable($moneyRoute);
        }
        if (strlen($body) > $max) {
            throw RequestBodyException::tooLarge($max);
        }

        return $body;
    }

    /** The configured body limit in bytes, or the default for anything that is not a positive whole number. */
    protected function maxActionBodyBytes(): int
    {
        $configured = config('agentadmit.confirm_each_time.max_body_bytes');
        if (is_string($configured) && $configured !== '' && ctype_digit($configured) && strlen(ltrim($configured, '0')) <= 18) {
            $configured = (int) $configured;
        }

        return is_int($configured) && $configured > 0 && $configured < PHP_INT_MAX
            ? $configured
            : IntrospectionClient::DEFAULT_MAX_ACTION_BODY_BYTES;
    }

    /**
     * SDK 1.16: the JSON answer for an error of the app's own action fields
     * or of the request body on such a route, or null for any other error
     * (the caller's existing handling then applies). Built by the JSON
     * encoder; the text is the exception's own fixed sentence, never the
     * app's exception text. The app's own error, when there is one, is put on
     * the `agentadmit.action_money_error` request attribute for the app's
     * error reporting.
     */
    protected function actionErrorResponse(Request $request, AgentAdmitException $e): ?Response
    {
        if ($e instanceof ActionMoneyOptionException) {
            $appError = $e->getAppError();
            $request->attributes->set('agentadmit.action_money_error', $appError ?? $e);
            Log::error('AgentAdmit action money option error (' . $e->getReason() . ')'
                . ($appError !== null ? ': ' . get_class($appError) : ''));
        } elseif ($e instanceof ActionFieldsRejectedException) {
            Log::error('AgentAdmit action fields refused: ' . implode(', ', $e->getInvalidFields()));
        } elseif ($e instanceof RequestBodyException) {
            Log::warning('AgentAdmit request body refused: ' . $e->getErrorCode());
        } else {
            return null;
        }

        return response()->json([
            'error' => $e->getErrorCode(),
            'error_description' => $e->getMessage(),
        ], $e->getStatusCode());
    }

    /**
     * SDK 1.16: the configured money option for this route: the named one
     * when the route names a key that has one, otherwise the app-wide
     * default. Null when neither is set.
     */
    private function actionMoneyOption(?string $summaryKey): mixed
    {
        if (is_string($summaryKey) && $summaryKey !== '') {
            $named = config('agentadmit.confirm_each_time.money.' . $summaryKey);
            if ($named !== null) {
                return $named;
            }
        }

        return config('agentadmit.confirm_each_time.action_money');
    }

    /**
     * SDK 1.16: one protected step around the app's money option. A callable
     * is called once with the request; any other configured value is taken
     * as the money itself. Whatever the app's code throws (any Throwable)
     * becomes an {@see ActionMoneyOptionException} that keeps it privately.
     *
     * @throws ActionMoneyOptionException
     */
    private function readActionMoney(mixed $option, Request $request): ?ActionMoney
    {
        if ($option instanceof ActionMoney) {
            return $option;
        }

        if (is_callable($option)) {
            try {
                $option = $option($request);
            } catch (\Throwable $e) {
                throw new ActionMoneyOptionException(ActionMoneyOptionException::REASON_THREW, $e);
            }
        }

        return ActionMoney::from($option);
    }

    /**
     * Resolve the configured summary callable: the named per-route hook when
     * the route names one, otherwise the app-wide default. Null when neither
     * is configured (or the configured value is not callable).
     */
    private function actionSummaryHook(?string $summaryKey): ?callable
    {
        if (is_string($summaryKey) && $summaryKey !== '') {
            $named = config('agentadmit.confirm_each_time.summaries.' . $summaryKey);
            if (is_callable($named)) {
                return $named;
            }
        }

        $default = config('agentadmit.confirm_each_time.action_summary');

        return is_callable($default) ? $default : null;
    }
}

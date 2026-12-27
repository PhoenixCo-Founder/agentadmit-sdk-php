<?php

namespace AgentAdmit\Middleware;

use AgentAdmit\ActionMoney;
use AgentAdmit\IntrospectionClient;
use AgentAdmit\IntrospectionResult;
use Illuminate\Http\Request;

/**
 * SDK 1.16: one agent call CallerConsent verified and permitted, kept beside
 * its Request object while the route behind it runs (a duplicate of the
 * request carries none). An AgentAdmit middleware further in
 * whose verify call would ask nothing new goes by this answer, so the call is
 * verified, counted and reported once.
 *
 * It is good for one run of the route: when a middleware that went by it has
 * returned, another attempt (a layer in between that calls the route again)
 * is verified anew.
 *
 * @internal
 */
final class ConsentedCall
{
    /** @var \WeakMap<Request, self>|null the innermost running call per request */
    private static ?\WeakMap $running = null;

    private string $binding;
    private string $method;
    private string $uri;
    private ?string $attestation;
    private bool $ended = false;
    private bool $claimed = false;

    /**
     * @param array                                          $verdict the consent verdict the route reads
     * @param array{0: ?string, 1: ?string, 2: ?ActionMoney} $fields  digest, summary and money as sent
     */
    public function __construct(
        private IntrospectionClient $client,
        Request $request,
        string $token,
        private ?string $scope,
        private array $fields,
        public readonly IntrospectionResult $result,
        public readonly array $verdict
    ) {
        $this->binding = hash('sha256', $token);
        $this->method = $request->method();
        $this->uri = $request->getRequestUri();
        $this->attestation = IntrospectionClient::attestationFromRequest($request);
    }

    /** The call on this request that is still running, or null. */
    public static function on(Request $request): ?self
    {
        $call = self::$running[$request] ?? null;

        return $call !== null && !$call->ended ? $call : null;
    }

    /** Run the route with this call beside its request, and end the call with it. */
    public function during(Request $request, \Closure $next): mixed
    {
        self::$running ??= new \WeakMap();
        self::$running[$request] = $this;
        try {
            return $next($request);
        } finally {
            $this->end();
        }
    }

    /**
     * Whether a verify call with these values would ask nothing this one did
     * not: the same client, token, method, address and confirmation header,
     * the same scope or none, and the same digest, summary and money or none.
     *
     * @param array{0: ?string, 1: ?string, 2: ?ActionMoney} $fields
     */
    public function answers(IntrospectionClient $client, Request $request, string $token, ?string $scope, array $fields): bool
    {
        return $client === $this->client
            && hash_equals($this->binding, hash('sha256', $token))
            && $request->method() === $this->method
            && $request->getRequestUri() === $this->uri
            && IntrospectionClient::attestationFromRequest($request) === $this->attestation
            && ($scope === null || $scope === '' || $scope === $this->scope)
            && ($fields === [null, null, null] || $fields == $this->fields);
    }

    /** True once: the audit row of this call has one reporter. */
    public function claimReport(): bool
    {
        return !$this->claimed && ($this->claimed = true);
    }

    /** From here on the call answers for nothing. */
    public function end(): void
    {
        $this->ended = true;
    }
}

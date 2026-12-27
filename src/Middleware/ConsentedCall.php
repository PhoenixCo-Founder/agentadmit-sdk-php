<?php

namespace AgentAdmit\Middleware;

use AgentAdmit\ActionMoney;
use AgentAdmit\IntrospectionClient;
use AgentAdmit\IntrospectionResult;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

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
    private bool $ended = false;
    private bool $settled = false;
    private ?Response $answer = null;
    /** @var array<?string> the outcome choice of every gate that went by this call */
    private array $choices = [];

    /**
     * @param array{0: string, 1: string, 2: ?string}        $address {@see addressOf()} from before the verify call
     * @param array{0: ?string, 1: ?string, 2: ?ActionMoney} $fields  digest, summary and money as sent
     * @param array                                          $verdict the consent verdict the route reads
     */
    public function __construct(
        private IntrospectionClient $client,
        private array $address,
        string $token,
        private ?string $scope,
        private array $fields,
        public readonly IntrospectionResult $result,
        public readonly array $verdict
    ) {
        $this->binding = hash('sha256', $token);
    }

    /**
     * Method, address and confirmation header of a request.
     *
     * @return array{0: string, 1: string, 2: ?string}
     */
    public static function addressOf(Request $request): array
    {
        return [$request->method(), $request->getRequestUri(), IntrospectionClient::attestationFromRequest($request)];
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
     * the same scope or none, and of digest, summary and money each the same
     * or none.
     *
     * @param array{0: ?string, 1: ?string, 2: ?ActionMoney} $fields
     */
    public function answers(IntrospectionClient $client, Request $request, string $token, ?string $scope, array $fields): bool
    {
        return $client === $this->client
            && hash_equals($this->binding, hash('sha256', $token))
            && self::addressOf($request) === $this->address
            && ($scope === null || $scope === '' || $scope === $this->scope)
            && ($fields[0] === null || $fields[0] === $this->fields[0])
            && ($fields[1] === null || $fields[1] === $this->fields[1])
            && ($fields[2] === null || $fields[2]->toVerifyFields() === $this->fields[2]?->toVerifyFields());
    }

    /**
     * The run of the route this call was verified for is over, with $answer
     * or, when it threw, with null. The first gate to say so, the innermost,
     * saw that very run: a layer further out may have run the route again, on
     * a call with an audit row of its own.
     *
     * @param string|null $outcome the gate's outcome choice for its route
     */
    public function settle(?Response $answer, ?string $outcome): void
    {
        $this->choices[] = $outcome;
        if (!$this->settled) {
            $this->settled = true;
            $this->answer = $answer;
        }
        $this->end();
    }

    /** The answer of the run this call was verified for, or null when there is none. */
    public function answer(): ?Response
    {
        return $this->answer;
    }

    /** @return array<?string> */
    public function outcomeChoices(): array
    {
        return $this->choices;
    }

    /** From here on the call answers for nothing. */
    public function end(): void
    {
        $this->ended = true;
    }
}

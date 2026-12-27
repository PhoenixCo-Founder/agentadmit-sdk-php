<?php

namespace {
    if (!function_exists('config')) {
        function config(?string $key = null, $default = null)
        {
            return $GLOBALS['__agentadmit_test_config'][$key] ?? $default;
        }
    }

    if (!function_exists('response')) {
        function response()
        {
            return new class {
                public function json(array $data = [], int $status = 200): \Illuminate\Http\JsonResponse
                {
                    return new \Illuminate\Http\JsonResponse($data, $status);
                }
            };
        }
    }
}

namespace AgentAdmit\Tests {

    use AgentAdmit\ActionFieldsRejectedException;
    use AgentAdmit\ActionMoney;
    use AgentAdmit\ActionMoneyOptionException;
    use AgentAdmit\AgentAdmitException;
    use AgentAdmit\ConfirmationDeclinedException;
    use AgentAdmit\ConfirmationRequiredException;
    use AgentAdmit\ConsentClient;
    use AgentAdmit\IntrospectionClient;
    use AgentAdmit\IntrospectionResult;
    use AgentAdmit\Middleware\CallerConsent;
    use AgentAdmit\Middleware\RequirePresence;
    use AgentAdmit\Middleware\RequireScope;
    use AgentAdmit\Middleware\RequireScopeIfAgent;
    use AgentAdmit\RequestBodyException;
    use AgentAdmit\VerificationDeniedException;
    use Illuminate\Http\Client\Factory;
    use Illuminate\Http\JsonResponse;
    use Illuminate\Http\Request;
    use Illuminate\Support\Facades\Http;
    use Illuminate\Support\Facades\Log;
    use PHPUnit\Framework\Attributes\DataProvider;
    use PHPUnit\Framework\TestCase;
    use Symfony\Component\HttpFoundation\Response;

    /**
     * A body stream that returns its reads from a script per pass (the last
     * one again after that); '' is a read that returns nothing although the
     * stream has not ended.
     */
    class PausingStream
    {
        /** @var array<int, array<int, string>> */
        public static array $passes = [];
        /** Passes in which something was read. */
        public static int $begun = 0;
        public $context;
        private int $i = 0;

        private function script(): array
        {
            return self::$passes[min(max(self::$begun, 1), count(self::$passes)) - 1];
        }

        public function stream_open(string $path, string $mode, int $options, ?string &$opened): bool
        {
            self::$begun = 0;

            return true;
        }

        public function stream_read(int $count): string
        {
            if ($this->i === 0) {
                self::$begun++;
            }

            return $this->script()[$this->i++] ?? '';
        }

        public function stream_eof(): bool
        {
            return $this->i >= count($this->script());
        }

        public function stream_seek(int $offset, int $whence): bool
        {
            if ($offset === 0 && $whence === SEEK_SET) {
                $this->i = 0;

                return true;
            }

            return false;
        }

        public function stream_tell(): int
        {
            return 0;
        }

        public function stream_stat(): array
        {
            return [];
        }
    }

    /** A subclass as an app wrote it against 1.15: verify() with its eight parameters. */
    class LegacyVerifyClient extends IntrospectionClient
    {
        public array $calls = [];
        public ?\Closure $during = null;

        public function verify(
            string $token,
            ?string $scopeUsed = null,
            ?string $endpoint = null,
            ?string $method = null,
            bool $consentFirst = false,
            ?string $actionAttestationId = null,
            ?string $requestDigest = null,
            ?string $actionSummary = null
        ): IntrospectionResult {
            $this->calls[] = func_get_args();
            if ($this->during !== null) {
                ($this->during)();
            }

            return parent::verify(...func_get_args());
        }

        protected function waitBeforeRetry(int $totalMs): void {}
    }

    /**
     * SDK 1.16: amount, currency and payee on confirm each time.
     */
    class ActionMoneyTest extends TestCase
    {
        private const RAW = '{"invoice":1042,"amount_text":"50.00","currency":"USD","payee_name":"Alex Rivera"}';

        protected function setUp(): void
        {
            parent::setUp();
            Http::swap(new Factory());
            Log::swap(new class {
                public array $lines = [];
                public function __call($method, $args) { $this->lines[] = (string) ($args[0] ?? ''); return null; }
            });
            $GLOBALS['__agentadmit_test_config'] = ['agentadmit.token_prefix_access' => 'ag_at_'];
        }

        private function client(): IntrospectionClient
        {
            return new class(['api_key' => 'aa_test_dummy']) extends IntrospectionClient {
                protected function waitBeforeRetry(int $totalMs): void {}
            };
        }

        private function active(array $extra = []): array
        {
            return array_merge([
                'active' => true,
                'user_id' => 'user_1',
                'connection_id' => 'conn_1',
                'scopes' => ['write:payments'],
                'agent_label' => 'Test Agent',
                'consent' => ['granted' => true],
            ], $extra);
        }

        private function config(array $extra): void
        {
            $GLOBALS['__agentadmit_test_config'] = array_merge($GLOBALS['__agentadmit_test_config'], $extra);
        }

        private function moneyHook(): \Closure
        {
            return function (Request $request): array {
                $p = json_decode($request->getContent(), true);

                return ['amount' => $p['amount_text'], 'currency' => $p['currency'], 'payee' => $p['payee_name']];
            };
        }

        private function agentRequest(string $raw = self::RAW, string $method = 'POST'): Request
        {
            $request = Request::create('/api/payments', $method, [], [], [], [], $raw);
            $request->headers->set('Authorization', 'Bearer ag_at_dummy');

            return $request;
        }

        /** @return array{0: Response, 1: bool} */
        private function pass(object $middleware, Request $request, ?string $scope = 'write:payments', ?string $key = 'pay'): array
        {
            $ran = false;
            $next = function () use (&$ran): JsonResponse {
                $ran = true;

                return new JsonResponse(['ok' => true]);
            };
            $response = $middleware instanceof RequirePresence
                ? $middleware->handle($request, $next)
                : $middleware->handle($request, $next, $scope, $key);

            return [$response, $ran];
        }

        private function json(Response $response): array
        {
            return json_decode($response->getContent(), true);
        }

        /** @return object[] one of each gate that takes a summary key */
        private function gates(): array
        {
            return [
                new RequireScope($this->client()),
                new RequireScopeIfAgent($this->client()),
                new CallerConsent($this->client(), new ConsentClient(['api_key' => 'aa_test_dummy', 'app_id' => 'app_test'])),
            ];
        }

        // ---------------------------------------------------------------
        // The client
        // ---------------------------------------------------------------

        public function testVerifySendsTheThreeFieldsExactlyAsGiven(): void
        {
            Http::fake(['*' => Http::response($this->active(), 200)]);

            $this->client()->verifyWithMoney('ag_at_dummy', [
                'amount' => ' 50.00 ', 'currency' => 'usd', 'payee' => " Alex\u{00A0}Rivera ",
            ], 'write:payments', '/p', 'POST', false, null, 'sha256:aa', 'Pay invoice 1042');

            $body = Http::recorded()[0][0]->data();
            $this->assertSame(' 50.00 ', $body['action_amount']);
            $this->assertSame('usd', $body['action_currency']);
            $this->assertSame(" Alex\u{00A0}Rivera ", $body['action_payee']);
        }

        public function testNoMoneyLeavesTheBodyAsItWasAndPayeeIsOptional(): void
        {
            Http::fake(['*' => Http::response($this->active(), 200)]);

            $this->client()->verify('ag_at_dummy', 'write:payments', '/p', 'POST');
            $this->client()->verifyWithMoney('ag_at_dummy', new ActionMoney('5000', 'JPY'), 'write:payments', '/p', 'POST', false, null, null, null);
            $this->client()->verifyWithMoney('ag_at_dummy', ['amount' => '1.250', 'currency' => 'KWD', 'payee' => null], 'write:payments', '/p', 'POST', false, null, null, null);

            $recorded = Http::recorded();
            $this->assertSame(['token' => 'ag_at_dummy', 'scope_used' => 'write:payments', 'endpoint' => '/p', 'method' => 'POST'], $recorded[0][0]->data());
            $this->assertSame('5000', $recorded[1][0]->data()['action_amount']);
            $this->assertArrayNotHasKey('action_payee', $recorded[1][0]->data());
            $this->assertSame('KWD', $recorded[2][0]->data()['action_currency']);
            $this->assertArrayNotHasKey('action_payee', $recorded[2][0]->data());
        }

        public static function unusableMoney(): array
        {
            return [
                'false' => [false],
                'zero' => [0],
                'empty array' => [[]],
                'a list' => [['50.00', 'USD']],
                'no currency' => [['amount' => '50.00']],
                'no amount' => [['currency' => 'USD']],
                'empty amount' => [['amount' => '', 'currency' => 'USD']],
                'empty currency' => [['amount' => '50.00', 'currency' => '']],
                'number amount' => [['amount' => 50, 'currency' => 'USD']],
                'float amount' => [['amount' => 50.0, 'currency' => 'USD']],
                'null amount' => [['amount' => null, 'currency' => 'USD']],
                'payee number' => [['amount' => '50.00', 'currency' => 'USD', 'payee' => 7]],
                'payee array' => [['amount' => '50.00', 'currency' => 'USD', 'payee' => ['Alex']]],
                'misspelled key' => [['amount' => '50.00', 'currency' => 'USD', 'payee_name' => 'Alex']],
                'the verify names' => [['action_amount' => '50.00', 'action_currency' => 'USD']],
                'invalid utf-8 payee' => [['amount' => '50.00', 'currency' => 'USD', 'payee' => "Alex\xff"]],
                'invalid utf-8 amount' => [['amount' => "5\xff", 'currency' => 'USD']],
            ];
        }

        #[DataProvider('unusableMoney')]
        public function testAnUnusableValueFailsBeforeAnyRequest(mixed $value): void
        {
            Http::fake(['*' => Http::response($this->active(), 200)]);

            try {
                $this->client()->verifyWithMoney('ag_at_dummy', $value, 'write:payments', '/p', 'POST', false, null, null, null);
                $this->fail('expected ActionMoneyOptionException');
            } catch (ActionMoneyOptionException $e) {
                $this->assertSame(500, $e->getStatusCode());
                $this->assertSame('server_error', $e->getErrorCode());
                $this->assertSame(ActionMoneyOptionException::MESSAGES[ActionMoneyOptionException::REASON_UNUSABLE], $e->getMessage());
                $this->assertNull($e->getPrevious());
            }
            $this->assertCount(0, Http::recorded());
        }

        public function testMoneyWithoutAScopeFailsInTheClientBeforeAnyRequest(): void
        {
            Http::fake(['*' => Http::response($this->active(), 200)]);

            foreach ([null, '', '   ', "\t\n"] as $scope) {
                try {
                    $this->client()->verifyWithMoney('ag_at_dummy', ['amount' => '50.00', 'currency' => 'USD'], $scope, '/p', 'POST', false, null, null, null);
                    $this->fail('expected ActionMoneyOptionException');
                } catch (ActionMoneyOptionException $e) {
                    $this->assertSame('no_scope', $e->getReason());
                    $this->assertSame(500, $e->getStatusCode());
                }
            }
            $this->assertCount(0, Http::recorded());

            // Without money a call that names no scope is what it was.
            $this->client()->verify('ag_at_dummy', null, '/p', 'POST');
            $this->assertCount(1, Http::recorded());
        }

        public static function convertedConstructorValues(): array
        {
            $stringable = new class {
                public function __toString(): string { return '50.00'; }
            };

            return [
                'true amount' => [true, 'JPY', null],
                'int amount' => [50, 'USD', null],
                'float amount' => [50.0, 'USD', null],
                'stringable amount' => [$stringable, 'USD', null],
                'null amount' => [null, 'USD', null],
                'int currency' => ['50.00', 840, null],
                'true currency' => ['50.00', true, null],
                'int payee' => ['50.00', 'USD', 7],
                'false payee' => ['50.00', 'USD', false],
                'stringable payee' => ['50.00', 'USD', $stringable],
            ];
        }

        /** This file declares no strict_types, so PHP would convert these for a string parameter. */
        #[DataProvider('convertedConstructorValues')]
        public function testTheObjectConvertsNothingEither(mixed $amount, mixed $currency, mixed $payee): void
        {
            Http::fake(['*' => Http::response($this->active(), 200)]);

            try {
                $money = new ActionMoney($amount, $currency, $payee);
                $this->client()->verifyWithMoney('ag_at_dummy', $money, 'write:payments', '/p', 'POST', false, null, null, null);
                $this->fail('expected ActionMoneyOptionException');
            } catch (ActionMoneyOptionException $e) {
                $this->assertSame('unusable_value', $e->getReason());
            }
            $this->assertCount(0, Http::recorded());

            $ok = new ActionMoney('50.00', 'USD', 'Alex Rivera');
            $this->assertSame(['50.00', 'USD', 'Alex Rivera'], [$ok->amount, $ok->currency, $ok->payee]);
        }

        public function testEveryRetrySendsTheSameBody(): void
        {
            Http::fake(['*' => Http::sequence()
                ->push(['error' => 'rate_limited'], 429)
                ->push($this->active(), 200)]);

            $this->client()->verifyWithMoney('ag_at_dummy', [
                'amount' => '50.00', 'currency' => 'USD', 'payee' => 'Alex Rivera',
            ], 'write:payments', '/p', 'POST', false, null, 'sha256:aa', null);

            $recorded = Http::recorded();
            $this->assertCount(2, $recorded);
            $this->assertSame($recorded[0][0]->data(), $recorded[1][0]->data());
            $this->assertSame('Alex Rivera', $recorded[1][0]->data()['action_payee']);
        }

        public function testHostedRefusalOfAnActionFieldIsItsOwnError(): void
        {
            Http::fake(['*' => Http::response([
                'error' => 'invalid_request',
                'error_description' => 'DIAG-7731 action_amount must have exactly 2 decimals for USD.',
                'invalid_fields' => ['action_amount'],
            ], 400)]);

            try {
                $this->client()->verifyWithMoney('ag_at_dummy', ['amount' => '50', 'currency' => 'USD'], 'write:payments', '/p', 'POST', false, null, null, null);
                $this->fail('expected ActionFieldsRejectedException');
            } catch (ActionFieldsRejectedException $e) {
                $this->assertSame(500, $e->getStatusCode());
                $this->assertSame('server_error', $e->getErrorCode());
                $this->assertSame(['action_amount'], $e->getInvalidFields());
                $this->assertSame('DIAG-7731 action_amount must have exactly 2 decimals for USD.', $e->getDescription());
                $this->assertSame('The authorization service refused action field(s) action_amount', $e->getMessage());
            }
        }

        public static function otherBadRequests(): array
        {
            return [
                'another field' => [['error' => 'invalid_request', 'invalid_fields' => ['token']]],
                'mixed list' => [['error' => 'invalid_request', 'invalid_fields' => ['action_amount', 'token']]],
                'empty list' => [['error' => 'invalid_request', 'invalid_fields' => []]],
                'a map' => [['error' => 'invalid_request', 'invalid_fields' => ['a' => 'action_amount']]],
                'not strings' => [['error' => 'invalid_request', 'invalid_fields' => [1]]],
                'another code' => [['error' => 'bad', 'invalid_fields' => ['action_amount']]],
                'no list' => [['error' => 'invalid_request']],
                'null body' => [null],
            ];
        }

        #[DataProvider('otherBadRequests')]
        public function testAnyOtherBadRequestKeepsTheEarlierPath(?array $body): void
        {
            Http::fake(['*' => $body === null ? Http::response('null', 400) : Http::response($body, 400)]);

            try {
                $this->client()->verify('ag_at_dummy', 'write:payments');
                $this->fail('expected AgentAdmitException');
            } catch (AgentAdmitException $e) {
                $this->assertNotInstanceOf(ActionFieldsRejectedException::class, $e);
                $this->assertSame(502, $e->getStatusCode());
                $this->assertSame('Verification service returned 400', $e->getMessage());
            }
        }

        public function testAHostedAnswerWithoutAUsableDescriptionOrCodeStillFailsAsBefore(): void
        {
            foreach ([['error_description' => ['x']], ['error_description' => null], 'null'] as $body) {
                Http::fake(['*' => Http::response($body, 401)]);
                try {
                    $this->client()->verify('ag_at_dummy');
                    $this->fail('expected AgentAdmitException');
                } catch (AgentAdmitException $e) {
                    $this->assertSame(401, $e->getStatusCode());
                    $this->assertSame('Token validation failed', $e->getMessage());
                }
                Http::swap(new Factory());
            }

            foreach ([['active' => false, 'error' => ['x']], 'null', '"text"'] as $body) {
                Http::fake(['*' => Http::response($body, 200)]);
                try {
                    $this->client()->verify('ag_at_dummy');
                    $this->fail('expected AgentAdmitException');
                } catch (AgentAdmitException $e) {
                    $this->assertSame(401, $e->getStatusCode());
                    $this->assertSame('invalid_token', $e->getErrorCode());
                }
                Http::swap(new Factory());
            }
        }

        public function testConfirmationAndDeclinedBlocksCarryMoneyOnlyWhenTheActionHasIt(): void
        {
            $base = [
                'action_session_id' => 'asess_abc',
                'action_session_url' => 'https://agentadmit.com/confirm/action/asess_abc',
                'expires_at' => '2026-12-23T22:00:00Z',
                'declined_at' => '2026-12-23T21:00:00Z',
                'hold_until' => '2026-12-23T21:15:00Z',
                'scope' => 'write:payments',
            ];
            $money = ['amount' => '50.00', 'currency' => 'USD', 'payee' => 'Alex Rivera'];

            $plain = ConfirmationRequiredException::parseConfirmation($base);
            $this->assertSame(
                ['action_session_id', 'action_session_url', 'expires_at', 'scope', 'method', 'endpoint', 'request_digest', 'summary'],
                array_keys($plain)
            );
            $with = ConfirmationRequiredException::parseConfirmation($base + $money);
            $this->assertSame($money, array_intersect_key($with, $money));
            $noPayee = ConfirmationRequiredException::parseConfirmation($base + ['amount' => '5000', 'currency' => 'JPY', 'payee' => null]);
            $this->assertArrayNotHasKey('payee', $noPayee);
            $notStrings = ConfirmationRequiredException::parseConfirmation($base + ['amount' => 50, 'currency' => ['USD'], 'payee' => false]);
            $this->assertSame(array_keys($plain), array_keys($notStrings));

            $plainDecline = ConfirmationDeclinedException::parseDeclined($base);
            $this->assertSame(
                ['action_session_id', 'declined_at', 'hold_until', 'scope', 'method', 'endpoint', 'request_digest', 'summary'],
                array_keys($plainDecline)
            );
            $this->assertSame($money, array_intersect_key(ConfirmationDeclinedException::parseDeclined($base + $money), $money));

            // Through verify: the 403 body the agent gets.
            Http::fake(['*' => Http::response($this->active([
                'error' => 'confirmation_required',
                'confirmation' => $base + $money,
            ]), 200)]);
            try {
                $this->client()->verify('ag_at_dummy', 'write:payments');
                $this->fail('expected ConfirmationRequiredException');
            } catch (ConfirmationRequiredException $e) {
                $this->assertSame('50.00', $e->getDenialBody()['confirmation']['amount']);
                $this->assertSame('Alex Rivera', $e->getConfirmation()['payee']);
            }
        }

        // ---------------------------------------------------------------
        // The middlewares
        // ---------------------------------------------------------------

        public function testEachGateSendsMoneyAndTheDigestWithoutASummaryHook(): void
        {
            $this->config(['agentadmit.confirm_each_time.money.pay' => $this->moneyHook()]);

            foreach ($this->gates() as $gate) {
                Http::swap(new Factory());
                Http::fake(['*' => Http::response($this->active(), 200)]);

                [$response, $ran] = $this->pass($gate, $this->agentRequest());

                $this->assertSame(200, $response->getStatusCode(), get_class($gate));
                $this->assertTrue($ran);
                $body = Http::recorded()[0][0]->data();
                $this->assertSame('50.00', $body['action_amount']);
                $this->assertSame('USD', $body['action_currency']);
                $this->assertSame('Alex Rivera', $body['action_payee']);
                $this->assertSame('sha256:' . hash('sha256', self::RAW), $body['request_digest']);
                $this->assertArrayNotHasKey('action_summary', $body);
            }
        }

        public function testTheDefaultOptionAppliesAndTheNamedOneWins(): void
        {
            $calls = 0;
            $this->config([
                'agentadmit.confirm_each_time.action_money' => function () use (&$calls): array {
                    $calls++;

                    return ['amount' => '1.00', 'currency' => 'EUR'];
                },
                'agentadmit.confirm_each_time.money.pay' => new ActionMoney('2.00', 'GBP', 'Sam'),
            ]);
            Http::fake(['*' => Http::response($this->active(), 200)]);

            $this->pass(new RequireScope($this->client()), $this->agentRequest(), 'write:payments', null);
            $this->pass(new RequireScope($this->client()), $this->agentRequest(), 'write:payments', 'other');
            $this->pass(new RequireScope($this->client()), $this->agentRequest(), 'write:payments', 'pay');

            $recorded = Http::recorded();
            $this->assertSame('EUR', $recorded[0][0]->data()['action_currency']);
            $this->assertSame('EUR', $recorded[1][0]->data()['action_currency']);
            $this->assertSame('GBP', $recorded[2][0]->data()['action_currency']);
            $this->assertSame('Sam', $recorded[2][0]->data()['action_payee']);
            $this->assertSame(2, $calls, 'the option is called once per call');
        }

        public function testAnOptionThatReturnsNullSendsNoMoney(): void
        {
            $this->config(['agentadmit.confirm_each_time.money.pay' => fn () => null]);
            Http::fake(['*' => Http::response($this->active(), 200)]);

            [$response, $ran] = $this->pass(new RequireScope($this->client()), $this->agentRequest());

            $this->assertTrue($ran);
            $body = Http::recorded()[0][0]->data();
            $this->assertArrayNotHasKey('action_amount', $body);
            $this->assertArrayNotHasKey('action_currency', $body);
            $this->assertArrayNotHasKey('action_payee', $body);
        }

        public function testARouteWithoutAnyOptionSendsWhatItSentBefore(): void
        {
            Http::fake(['*' => Http::response($this->active(), 200)]);

            $big = str_repeat('a', 64);
            $this->config(['agentadmit.confirm_each_time.max_body_bytes' => 8]);
            [$response, $ran] = $this->pass(new RequireScope($this->client()), $this->agentRequest($big), 'write:payments', null);

            $this->assertTrue($ran, 'no summary hook and no money option: no body limit');
            $this->assertSame(
                ['token' => 'ag_at_dummy', 'scope_used' => 'write:payments', 'endpoint' => '/api/payments', 'method' => 'POST'],
                Http::recorded()[0][0]->data()
            );
        }

        public static function failingOptions(): array
        {
            return [
                'throws an exception' => [fn () => throw new \RuntimeException('card 4242 for Alex Rivera'), 'threw'],
                'throws an error' => [fn () => throw new \TypeError('card 4242 for Alex Rivera'), 'threw'],
                'returns false' => [fn () => false, 'unusable_value'],
                'returns a string' => [fn () => '50.00 USD', 'unusable_value'],
                'returns an object' => [fn () => (object) ['amount' => '50.00', 'currency' => 'USD'], 'unusable_value'],
                'returns no currency' => [fn () => ['amount' => '50.00'], 'unusable_value'],
                'a plain value that is not money' => ['fifty dollars', 'unusable_value'],
                'a plain array with a misspelled key' => [['amount' => '50.00', 'currency' => 'USD', 'to' => 'Alex'], 'unusable_value'],
            ];
        }

        #[DataProvider('failingOptions')]
        public function testAFailingOptionStopsTheCallInEveryGate(mixed $option, string $reason): void
        {
            $this->config(['agentadmit.confirm_each_time.money.pay' => $option]);

            foreach ($this->gates() as $gate) {
                Http::swap(new Factory());
                Http::fake(['*' => Http::response($this->active(), 200)]);
                $request = $this->agentRequest();

                [$response, $ran] = $this->pass($gate, $request);

                $this->assertSame(500, $response->getStatusCode(), get_class($gate));
                $this->assertFalse($ran);
                $this->assertCount(0, Http::recorded(), 'nothing is sent to verify');
                $this->assertSame([
                    'error' => 'server_error',
                    'error_description' => ActionMoneyOptionException::MESSAGES[$reason],
                ], $this->json($response));
                $this->assertStringNotContainsString('4242', $response->getContent());
                $error = $request->attributes->get('agentadmit.action_money_error');
                $this->assertInstanceOf(\Throwable::class, $error);
                if ($reason === 'threw') {
                    $this->assertSame('card 4242 for Alex Rivera', $error->getMessage());
                }
                $this->assertNull($request->attributes->get('agentadmit.auth_type'));
            }
            $this->assertStringNotContainsString('4242', implode("\n", Log::getFacadeRoot()->lines));
        }

        public function testWhatTheAppThrewIsKeptOffThePreviousChain(): void
        {
            $thrown = new \RuntimeException('card 4242');
            $this->config(['agentadmit.confirm_each_time.money.pay' => fn () => throw $thrown]);
            $gate = new class($this->client()) extends RequireScope {
                public function call(Request $request): array
                {
                    return $this->confirmEachTimeCall($request, 'pay');
                }
            };

            try {
                $gate->call($this->agentRequest());
                $this->fail('expected ActionMoneyOptionException');
            } catch (ActionMoneyOptionException $e) {
                $this->assertSame($thrown, $e->getAppError());
                $this->assertNull($e->getPrevious());
                $this->assertSame('threw', $e->getReason());
                $this->assertStringNotContainsString('4242', $e->getMessage());
            }
        }

        public function testMoneyOnACallThatNamesNoScopeIsRefused(): void
        {
            $this->config(['agentadmit.confirm_each_time.money.pay' => $this->moneyHook()]);
            Http::fake(['*' => Http::response($this->active(), 200)]);
            $gate = $this->gates()[2];

            [$response, $ran] = $this->pass($gate, $this->agentRequest(), null, 'pay');

            $this->assertSame(500, $response->getStatusCode());
            $this->assertFalse($ran);
            $this->assertCount(0, Http::recorded());
            $this->assertSame(ActionMoneyOptionException::MESSAGES['no_scope'], $this->json($response)['error_description']);
        }

        public function testAHostedRefusalOfAFieldIsAServerErrorInEveryGate(): void
        {
            $this->config(['agentadmit.confirm_each_time.money.pay' => fn () => ['amount' => '50', 'currency' => 'USD']]);

            foreach ($this->gates() as $gate) {
                Http::swap(new Factory());
                Http::fake(['*' => Http::response([
                    'error' => 'invalid_request',
                    'error_description' => 'DIAG-7731 you sent 50 for card 4111111111111111.',
                    'invalid_fields' => ['action_amount'],
                ], 400)]);

                [$response, $ran] = $this->pass($gate, $this->agentRequest());

                $this->assertSame(500, $response->getStatusCode(), get_class($gate));
                $this->assertFalse($ran);
                $this->assertSame([
                    'error' => 'server_error',
                    'error_description' => 'The authorization service refused action field(s) action_amount',
                ], $this->json($response));
                // The hosted description is free text: it reaches neither the agent nor the log.
                $this->assertStringNotContainsString('DIAG-7731', $response->getContent());
                $this->assertStringNotContainsString('DIAG-7731', implode("\n", Log::getFacadeRoot()->lines));
            }
        }

        // ---------------------------------------------------------------
        // The body limit
        // ---------------------------------------------------------------

        public static function limitedRoutes(): array
        {
            return [
                'money option' => ['agentadmit.confirm_each_time.money.pay'],
                'summary hook only' => ['agentadmit.confirm_each_time.summaries.pay'],
            ];
        }

        #[DataProvider('limitedRoutes')]
        public function testABodyOverTheLimitIsRefusedBeforeAnyHookInEveryGate(string $configKey): void
        {
            $called = 0;
            $this->config([
                $configKey => function () use (&$called) {
                    $called++;

                    return null;
                },
                'agentadmit.confirm_each_time.max_body_bytes' => 16,
            ]);

            foreach ($this->gates() as $gate) {
                foreach (['declared' => true, 'undeclared' => false] as $declared) {
                    Http::swap(new Factory());
                    Http::fake(['*' => Http::response($this->active(), 200)]);
                    $request = $this->agentRequest(str_repeat('a', 17));
                    if ($declared) {
                        $request->headers->set('Content-Length', '17');
                    } else {
                        $request->headers->remove('Content-Length');
                    }

                    [$response, $ran] = $this->pass($gate, $request);

                    $this->assertSame(413, $response->getStatusCode(), get_class($gate));
                    $this->assertSame('request_too_large', $this->json($response)['error']);
                    $this->assertFalse($ran);
                    $this->assertCount(0, Http::recorded());
                }
            }
            $this->assertSame(0, $called);

            // Exactly at the limit is accepted, and the handler still reads the body.
            Http::swap(new Factory());
            Http::fake(['*' => Http::response($this->active(), 200)]);
            $request = $this->agentRequest(str_repeat('a', 16));
            [$response, $ran] = $this->pass(new RequireScope($this->client()), $request);
            $this->assertTrue($ran);
            $this->assertSame(str_repeat('a', 16), $request->getContent());
            $this->assertSame('sha256:' . hash('sha256', str_repeat('a', 16)), Http::recorded()[0][0]->data()['request_digest']);
        }

        public function testADeclaredLengthOverTheLimitIsRefusedUnread(): void
        {
            $this->config([
                'agentadmit.confirm_each_time.money.pay' => $this->moneyHook(),
                'agentadmit.confirm_each_time.max_body_bytes' => '16',
            ]);
            Http::fake(['*' => Http::response($this->active(), 200)]);
            $request = new class extends Request {
                public int $reads = 0;
                public function getContent(bool $asResource = false)
                {
                    $this->reads++;

                    return parent::getContent($asResource);
                }
            };
            $request->initialize([], [], [], [], [], ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/api/payments'], 'short');
            $request->headers->set('Authorization', 'Bearer ag_at_dummy');

            foreach (['17', '0017', '99999999999999999999999999'] as $declared) {
                $request->headers->set('Content-Length', $declared);
                [$response] = $this->pass(new RequireScope($this->client()), $request);
                $this->assertSame(413, $response->getStatusCode(), $declared);
            }
            $this->assertSame(0, $request->reads);
            $this->assertCount(0, Http::recorded());
        }

        public function testTheDefaultLimitAppliesWhenTheConfiguredOneIsNotAPositiveWholeNumber(): void
        {
            $gate = new class($this->client()) extends RequireScope {
                public function limit(): int
                {
                    return $this->maxActionBodyBytes();
                }
            };

            foreach ([null, 0, -5, 'abc', '', 1.5, [], true, '0'] as $configured) {
                $this->config(['agentadmit.confirm_each_time.max_body_bytes' => $configured]);
                $this->assertSame(IntrospectionClient::DEFAULT_MAX_ACTION_BODY_BYTES, $gate->limit(), var_export($configured, true));
            }
            $this->assertSame(10 * 1024 * 1024, IntrospectionClient::DEFAULT_MAX_ACTION_BODY_BYTES);
            foreach ([[2048, 2048], ['2048', 2048]] as [$configured, $expected]) {
                $this->config(['agentadmit.confirm_each_time.max_body_bytes' => $configured]);
                $this->assertSame($expected, $gate->limit());
            }
        }

        public function testABodyThatCannotBeReadFailsLocally(): void
        {
            foreach ([
                'agentadmit.confirm_each_time.money.pay' => [500, 'server_error'],
                'agentadmit.confirm_each_time.summaries.pay' => [400, 'invalid_request'],
            ] as $configKey => [$status, $code]) {
                foreach (['throws', 'not a stream'] as $mode) {
                    $called = 0;
                    $GLOBALS['__agentadmit_test_config'] = [
                        'agentadmit.token_prefix_access' => 'ag_at_',
                        $configKey => function () use (&$called) {
                            $called++;

                            return null;
                        },
                    ];
                    Http::swap(new Factory());
                    Http::fake(['*' => Http::response($this->active(), 200)]);
                    $request = new class extends Request {
                        public string $mode = '';
                        public function getContent(bool $asResource = false)
                        {
                            if ($asResource && $this->mode === 'throws') {
                                throw new \LogicException('stream gone');
                            }

                            return $asResource ? 'not a stream' : parent::getContent(false);
                        }
                    };
                    $request->initialize([], [], [], [], [], ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/api/payments'], self::RAW);
                    $request->mode = $mode;
                    $request->headers->set('Authorization', 'Bearer ag_at_dummy');

                    [$response, $ran] = $this->pass(new RequireScope($this->client()), $request);

                    $this->assertSame($status, $response->getStatusCode(), $configKey . ' ' . $mode);
                    $this->assertSame($code, $this->json($response)['error']);
                    $this->assertStringNotContainsString('stream gone', $response->getContent());
                    $this->assertFalse($ran);
                    $this->assertSame(0, $called);
                    $this->assertCount(0, Http::recorded());
                }
            }
        }

        // ---------------------------------------------------------------
        // Nothing of an earlier verification stays on the request
        // ---------------------------------------------------------------

        private function withEarlierAgentState(Request $request): Request
        {
            foreach ([
                'agentadmit.auth_type' => 'agent',
                'agentadmit.user_id' => 'user_earlier',
                'agentadmit.scopes' => ['write:payments', 'admin'],
                'agentadmit.connection_id' => 'conn_earlier',
                'agentadmit.agent_label' => 'Earlier Agent',
                'agentadmit.audit_row_id' => 'row_earlier',
                'agentadmit.consumed_receipt' => ['already_consumed' => true],
                'agentadmit.action_confirmation' => ['action_session_id' => 'asess_earlier', 'consumed' => true],
                'agentadmit.designated_agent' => ['name' => 'Earlier'],
                'agentadmit.agent_reported' => ['platform' => 'earlier'],
                'agentadmit.action_money_error' => new \RuntimeException('earlier'),
            ] as $name => $value) {
                $request->attributes->set($name, $value);
            }

            return $request;
        }

        private function agentAttributeNames(Request $request): array
        {
            $names = array_filter(array_keys($request->attributes->all()), fn ($n) => str_starts_with($n, 'agentadmit.'));
            sort($names);

            return array_values($names);
        }

        /** @return object[] */
        private function allGates(): array
        {
            return array_merge($this->gates(), [new RequirePresence($this->client())]);
        }

        public function testAnAcceptedPassPublishesOnlyItsOwnVerification(): void
        {
            foreach ($this->allGates() as $gate) {
                $seenByHooks = null;
                $GLOBALS['__agentadmit_test_config'] = [
                    'agentadmit.token_prefix_access' => 'ag_at_',
                    'agentadmit.confirm_each_time.summaries.pay' => function (Request $r) use (&$seenByHooks) {
                        $seenByHooks = $this->agentAttributeNames($r);

                        return 'Pay invoice 1042';
                    },
                    'agentadmit.confirm_each_time.money.pay' => function (Request $r) use (&$seenByHooks) {
                        $seenByHooks = array_merge($seenByHooks ?? [], $this->agentAttributeNames($r));

                        return null;
                    },
                ];
                Http::swap(new Factory());
                Http::fake(['*' => Http::response($this->active(['presence' => ['verified' => true]]), 200)]);
                $request = $this->withEarlierAgentState($this->agentRequest());

                [$response, $ran] = $this->pass($gate, $request);

                $this->assertTrue($ran, get_class($gate));
                if (!$gate instanceof RequirePresence) {
                    // The caller class CallerConsent published for THIS pass is not earlier state.
                    $this->assertSame([], array_values(array_diff($seenByHooks, ['agentadmit.caller_class'])), get_class($gate));
                }
                if ($gate instanceof CallerConsent) {
                    $this->assertSame('external_agent', $request->attributes->get('agentadmit.caller_class'));
                }
                $this->assertSame('user_1', $request->attributes->get('agentadmit.user_id'));
                foreach (['audit_row_id', 'consumed_receipt', 'action_confirmation', 'designated_agent', 'agent_reported', 'action_money_error'] as $name) {
                    $this->assertFalse($request->attributes->has('agentadmit.' . $name), get_class($gate) . ' ' . $name);
                }
            }
        }

        public function testARefusedPassLeavesNothingOfTheEarlierOne(): void
        {
            $answers = [
                'hosted denial' => [Http::response($this->active(['error' => 'bound_exceeded']), 200), 403],
                'inactive' => [Http::response(['active' => false, 'error' => 'token_revoked'], 200), 401],
                'service error' => [Http::response('', 503), 502],
            ];
            foreach ($this->allGates() as $gate) {
                foreach ($answers as $label => [$answer, $status]) {
                    Http::swap(new Factory());
                    Http::fake(['*' => $answer]);
                    $request = $this->withEarlierAgentState($this->agentRequest());

                    [$response, $ran] = $this->pass($gate, $request, 'write:payments', null);

                    $this->assertSame($status, $response->getStatusCode(), get_class($gate) . ' ' . $label);
                    $this->assertFalse($ran);
                    $left = array_diff($this->agentAttributeNames($request), ['agentadmit.caller_class']);
                    $this->assertSame([], array_values($left), get_class($gate) . ' ' . $label);
                }
            }
        }

        public function testAPassWithoutAnAgentTokenDoesNotRunOnAnEarlierAgentVerification(): void
        {
            Http::fake(['*' => Http::response($this->active(), 200)]);
            $tokenless = function (): Request {
                return $this->withEarlierAgentState(Request::create('/api/payments', 'POST', [], [], [], [], self::RAW));
            };

            foreach ([new RequireScope($this->client()), new RequirePresence($this->client())] as $gate) {
                $request = $tokenless();
                [$response, $ran] = $this->pass($gate, $request);
                $this->assertSame(401, $response->getStatusCode());
                $this->assertFalse($ran);
                $this->assertSame([], $this->agentAttributeNames($request), get_class($gate));
            }

            // The optional gate passes a request without a token on, without the earlier agent state.
            $request = $tokenless();
            [$response, $ran] = $this->pass(new RequireScopeIfAgent($this->client()), $request);
            $this->assertTrue($ran);
            $this->assertSame([], $this->agentAttributeNames($request));

            // A non-agent decision made earlier in the same pipeline stays.
            $request = Request::create('/api/payments', 'POST');
            $request->attributes->set('agentadmit.auth_type', 'user');
            $request->attributes->set('agentadmit.consent', ['granted' => true]);
            $request->attributes->set('agentadmit.caller_class', 'human_session');
            [$response, $ran] = $this->pass(new RequireScopeIfAgent($this->client()), $request);
            $this->assertTrue($ran);
            $this->assertSame(
                ['agentadmit.auth_type', 'agentadmit.caller_class', 'agentadmit.consent'],
                $this->agentAttributeNames($request)
            );
            $this->assertCount(0, Http::recorded());
        }

        public function testConsecutivePassesOnOneRequestWhenTheTokenIsGone(): void
        {
            $optional = new RequireScopeIfAgent($this->client());

            // Pass 1: CallerConsent accepts an external agent. Pass 2: the same
            // Request, now without the token, through the optional gate.
            Http::fake(['*' => Http::response($this->active(['audit_row_id' => 'row_1']), 200)]);
            $request = $this->agentRequest();
            [$response, $ran] = $this->pass($this->gates()[2], $request, 'write:payments', null);
            $this->assertTrue($ran);
            $this->assertSame('external_agent', $request->attributes->get('agentadmit.caller_class'));
            $this->assertSame(['granted' => true], $request->attributes->get('agentadmit.consent'));
            $this->assertSame('row_1', $request->attributes->get('agentadmit.audit_row_id'));

            $request->headers->remove('Authorization');
            [$response, $ran] = $this->pass($optional, $request);
            $this->assertTrue($ran);
            $this->assertSame([], $this->agentAttributeNames($request));

            // The same through the gates that answer 401 without a token.
            foreach ([new RequireScope($this->client()), new RequirePresence($this->client())] as $gate) {
                $request = $this->agentRequest();
                $this->pass($this->gates()[2], $request, 'write:payments', null);
                $request->headers->remove('Authorization');
                [$response, $ran] = $this->pass($gate, $request);
                $this->assertSame(401, $response->getStatusCode());
                $this->assertSame([], $this->agentAttributeNames($request), get_class($gate));
            }

            // Pass 1 refused by a failing money option: it leaves its own error
            // and no auth_type. Pass 2 without the token still removes it.
            $this->config(['agentadmit.confirm_each_time.money.pay' => fn () => throw new \RuntimeException('x')]);
            $request = $this->agentRequest();
            [$response] = $this->pass(new RequireScope($this->client()), $request);
            $this->assertSame(500, $response->getStatusCode());
            $this->assertSame(['agentadmit.action_money_error'], $this->agentAttributeNames($request));
            $request->headers->remove('Authorization');
            [$response, $ran] = $this->pass($optional, $request);
            $this->assertTrue($ran);
            $this->assertSame([], $this->agentAttributeNames($request));

            // Pass 1: CallerConsent decides a human session. Pass 2 keeps that decision.
            $request = Request::create('/api/payments', 'POST');
            [$response, $ran] = $this->pass($this->gates()[2], $request, null, null);
            $this->assertTrue($ran);
            [$response, $ran] = $this->pass($optional, $request);
            $this->assertTrue($ran);
            $this->assertSame('user', $request->attributes->get('agentadmit.auth_type'));
            $this->assertSame('human_session', $request->attributes->get('agentadmit.caller_class'));
        }

        public function testTheDigestIsOfTheBytesTheLimitReadWithoutASecondRead(): void
        {
            $this->config(['agentadmit.confirm_each_time.summaries.pay' => fn () => 'Pay invoice 1042']);
            Http::fake(['*' => Http::response($this->active(), 200)]);
            $request = new class extends Request {
                public int $reads = 0;
                public function getContent(bool $asResource = false)
                {
                    if (++$this->reads > 1) {
                        throw new \LogicException('second read');
                    }

                    return parent::getContent($asResource);
                }
            };

            foreach ($this->gates() as $gate) {
                Http::swap(new Factory());
                Http::fake(['*' => Http::response($this->active(), 200)]);
                $request->initialize([], [], [], [], [], ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/api/payments'], self::RAW);
                $request->headers->set('Authorization', 'Bearer ag_at_dummy');
                $request->reads = 0;

                [$response, $ran] = $this->pass($gate, $request);

                $this->assertTrue($ran, get_class($gate));
                $this->assertSame(1, $request->reads);
                $body = Http::recorded()[0][0]->data();
                $this->assertSame('sha256:' . hash('sha256', self::RAW), $body['request_digest']);
                $this->assertSame('Pay invoice 1042', $body['action_summary']);
            }
        }

        public function testCallerConsentClearsBeforeTheAppClassifiesTheCaller(): void
        {
            $seen = null;
            $this->config([
                'agentadmit.caller_consent.classify_non_agent' => function (Request $r) use (&$seen): string {
                    $seen = $this->agentAttributeNames($r);

                    return 'human_session';
                },
            ]);
            $request = $this->withEarlierAgentState(Request::create('/api/payments', 'POST'));
            $request->attributes->set('agentadmit.consent', ['granted' => true]);
            $request->attributes->set('agentadmit.caller_class', 'external_agent');

            [$response, $ran] = $this->pass($this->gates()[2], $request, null, null);

            $this->assertTrue($ran);
            $this->assertSame([], $seen);
            $this->assertSame(['agentadmit.auth_type', 'agentadmit.caller_class'], $this->agentAttributeNames($request));
            $this->assertSame('user', $request->attributes->get('agentadmit.auth_type'));
            $this->assertSame('human_session', $request->attributes->get('agentadmit.caller_class'));

            // A classifier that throws leaves nothing behind either.
            $this->config(['agentadmit.caller_consent.classify_non_agent' => fn () => throw new \RuntimeException('boom')]);
            $request = $this->withEarlierAgentState(Request::create('/api/payments', 'POST'));
            $request->attributes->set('agentadmit.consent', ['granted' => true]);
            try {
                $this->pass($this->gates()[2], $request, null, null);
                $this->fail('the classifier error is the app\'s own and is not swallowed');
            } catch (\RuntimeException $e) {
                $this->assertSame('boom', $e->getMessage());
            }
            $this->assertSame([], $this->agentAttributeNames($request));
        }

        public function testAnOverriddenSummaryMethodStillDecidesTheSummary(): void
        {
            $gate = new class($this->client()) extends RequireScope {
                protected function confirmEachTimeFields(Request $request, ?string $summaryKey = null): array
                {
                    return ['sha256:fromtheapp', 'Summary from the subclass'];
                }
            };
            $this->config(['agentadmit.confirm_each_time.money.pay' => $this->moneyHook()]);
            Http::fake(['*' => Http::response($this->active(), 200)]);

            [$response, $ran] = $this->pass($gate, $this->agentRequest());

            $this->assertTrue($ran);
            $body = Http::recorded()[0][0]->data();
            $this->assertSame('sha256:fromtheapp', $body['request_digest']);
            $this->assertSame('Summary from the subclass', $body['action_summary']);
            $this->assertSame('50.00', $body['action_amount']);
        }

        public function testADenialStillReachesTheAgentAsBefore(): void
        {
            $this->config(['agentadmit.confirm_each_time.money.pay' => $this->moneyHook()]);
            Http::fake(['*' => Http::response($this->active([
                'error' => 'confirmation_required',
                'confirmation' => [
                    'action_session_id' => 'asess_abc',
                    'action_session_url' => 'https://agentadmit.com/confirm/action/asess_abc',
                    'expires_at' => '2026-12-23T22:00:00Z',
                    'scope' => 'write:payments',
                    'amount' => '50.00',
                    'currency' => 'USD',
                    'payee' => 'Alex Rivera',
                ],
            ]), 200)]);

            [$response, $ran] = $this->pass(new RequireScope($this->client()), $this->agentRequest());

            $this->assertSame(403, $response->getStatusCode());
            $this->assertFalse($ran);
            $confirmation = $this->json($response)['confirmation'];
            $this->assertSame(['50.00', 'USD', 'Alex Rivera'], [$confirmation['amount'], $confirmation['currency'], $confirmation['payee']]);
        }

        // ---------------------------------------------------------------
        // Second read 2
        // ---------------------------------------------------------------

        /** @return object[] the gates that verify an agent token and decide no consent */
        private function agentGates(): array
        {
            return [
                new RequireScope($this->client()),
                new RequireScopeIfAgent($this->client()),
                new RequirePresence($this->client()),
            ];
        }

        private function resetConfig(array $extra = []): void
        {
            $GLOBALS['__agentadmit_test_config'] = array_merge(['agentadmit.token_prefix_access' => 'ag_at_'], $extra);
        }

        private function fakeVerify(array $body): void
        {
            Http::swap(new Factory());
            Http::fake(['*' => Http::response($body, 200)]);
        }

        public function testAnEarlierConsentVerdictDoesNotStayForAnotherCredential(): void
        {
            $pair = ['agentadmit.consent', 'agentadmit.caller_class', 'agentadmit.consent_binding'];

            foreach ($this->agentGates() as $gate) {
                foreach (['accepted', 'refused'] as $outcome) {
                    $label = get_class($gate) . ' ' . $outcome;

                    // CallerConsent decides for one credential.
                    $this->resetConfig();
                    $this->fakeVerify($this->active(['presence' => ['verified' => true]]));
                    $request = $this->agentRequest();
                    [, $ran] = $this->pass($this->gates()[2], $request);
                    $this->assertTrue($ran, $label);
                    $this->assertSame(['granted' => true], $request->attributes->get('agentadmit.consent'));
                    $this->assertSame(ConsentClient::CALLER_CLASS_EXTERNAL_AGENT, $request->attributes->get('agentadmit.caller_class'));

                    // The same Request object with another agent credential.
                    $request->headers->set('Authorization', 'Bearer ag_at_other');
                    $seen = null;
                    $this->resetConfig(['agentadmit.confirm_each_time.summaries.pay' => function (Request $r) use (&$seen) {
                        $seen = $this->agentAttributeNames($r);

                        return 'Pay invoice 1042';
                    }]);
                    $this->fakeVerify($outcome === 'accepted'
                        ? $this->active(['user_id' => 'user_2', 'presence' => ['verified' => true]])
                        : ['active' => false, 'error' => 'token_revoked']);

                    [, $ran] = $this->pass($gate, $request);

                    $this->assertSame($outcome === 'accepted', $ran, $label);
                    if (!$gate instanceof RequirePresence) {
                        $this->assertSame([], $seen, $label . ': what the hook read');
                    }
                    foreach ($pair as $name) {
                        $this->assertFalse($request->attributes->has($name), $label . ' ' . $name);
                    }
                    if ($outcome === 'accepted') {
                        $this->assertSame('user_2', $request->attributes->get('agentadmit.user_id'));
                    } else {
                        $this->assertSame([], $this->agentAttributeNames($request), $label);
                    }
                }

                // A decision for a caller without an agent token does not stay for an agent token.
                $this->resetConfig();
                $this->fakeVerify($this->active(['presence' => ['verified' => true]]));
                $request = $this->agentRequest();
                $request->attributes->set('agentadmit.auth_type', 'user');
                $request->attributes->set('agentadmit.caller_class', ConsentClient::CALLER_CLASS_HUMAN_SESSION);
                $request->attributes->set('agentadmit.consent', ['granted' => true]);
                [, $ran] = $this->pass($gate, $request);
                $this->assertTrue($ran);
                $this->assertSame('agent', $request->attributes->get('agentadmit.auth_type'));
                foreach ($pair as $name) {
                    $this->assertFalse($request->attributes->has($name), get_class($gate) . ' ' . $name);
                }
            }
        }

        public function testTheVerdictOfTheLastPassGoesWithTheCredential(): void
        {
            foreach ($this->agentGates() as $gate) {
                // CallerConsent and a second gate stacked on one route, one credential.
                $this->resetConfig();
                $this->fakeVerify($this->active(['presence' => ['verified' => true]]));
                $this->insideConsent($this->agentRequest(), function (Request $request) use ($gate): void {
                    [, $ran] = $this->pass($gate, $request);

                    $this->assertTrue($ran, get_class($gate));
                    $this->assertSame(['granted' => true], $request->attributes->get('agentadmit.consent'));
                    $this->assertSame(ConsentClient::CALLER_CLASS_EXTERNAL_AGENT, $request->attributes->get('agentadmit.caller_class'));

                    // The credential is gone: so is everything decided for it.
                    $request->headers->remove('Authorization');
                    $this->pass($gate, $request);
                    $this->assertSame(['agentadmit.consent_binding'], $this->agentAttributeNames($request), get_class($gate));
                });
            }

        }

        public function testAGateAfterANestedCallerConsentStillAsksForConsent(): void
        {
            $grant = $this->active(['presence' => ['verified' => true]]);
            $denial = ['consent' => ['granted' => false]] + $grant;
            // What a CallerConsent run inside the outer one does before it is over.
            $nested = [
                'accepted' => ['ag_at_dummy', $grant],
                'accepted, its route throws' => ['ag_at_dummy', $grant],
                'denied' => ['ag_at_dummy', $denial],
                'refused by the service' => ['ag_at_dummy', ['active' => false, 'error' => 'token_revoked']],
                'for another agent token' => ['ag_at_other', $grant],
                'for a human session' => ['session_jwt', null],
            ];
            foreach ($this->agentGates() as $gate) {
                foreach ($nested as $name => [$token, $answer]) {
                    $label = get_class($gate) . ' ' . $name;
                    $this->resetConfig();
                    Http::swap(new Factory());
                    $sequence = Http::fakeSequence('*')->push($grant, 200);
                    if ($answer !== null) {
                        $sequence->push($answer, 200);
                    }
                    $sequence->push($denial, 200)->push($denial, 200);
                    $request = $this->agentRequest();

                    $this->insideConsent($request, function (Request $r) use ($gate, $name, $token, $label): void {
                        $original = function () use ($gate, $r, $label): void {
                            $r->headers->set('Authorization', 'Bearer ag_at_dummy');
                            [$response, $ran] = $this->pass($gate, $r, 'write:payments', null);
                            $this->assertFalse($ran, $label);
                            $this->assertSame('consent_not_granted', $this->json($response)['error'], $label);
                            $this->assertFalse($r->attributes->has('agentadmit.consent'), $label);
                        };
                        $r->headers->set('Authorization', 'Bearer ' . $token);
                        try {
                            $this->gates()[2]->handle($r, function () use ($name, $original): JsonResponse {
                                if ($name === 'accepted, its route throws') {
                                    throw new \LogicException('from the route');
                                }
                                // The outer token, inside the nested one.
                                if ($name !== 'accepted') {
                                    $original();
                                }

                                return new JsonResponse(['ok' => true]);
                            });
                        } catch (\LogicException) {
                        }
                        $original();
                    });

                    $this->assertFalse($request->attributes->has('agentadmit.consent_binding'), $label);
                }
            }
        }

        /** Run $inside while a CallerConsent that granted ag_at_dummy is calling the route. */
        private function insideConsent(Request $request, \Closure $inside, ?string $scope = null): Response
        {
            return $this->gates()[2]->handle($request, function (Request $r) use ($inside): Response {
                $answer = $inside($r);

                return $answer instanceof Response ? $answer : new JsonResponse(['ok' => true]);
            }, $scope);
        }

        public function testAGateInsideCallerConsentDecidesOnItsOwnConsentAnswer(): void
        {
            $denied = ['granted' => false, 'source' => 'user'];
            $cases = [
                'a denial made in between' => [['consent' => $denied, 'scopes' => []], 403, 'consent_not_granted'],
                'no verdict' => [['consent' => null], 503, 'consent_unavailable'],
                'a malformed verdict' => [['consent' => ['granted' => 'yes']], 503, 'consent_unavailable'],
                'a verdict that is not an object' => [['consent' => 'granted'], 503, 'consent_unavailable'],
                'a new grant' => [['consent' => ['granted' => true, 'source' => 'newer']], 200, null],
            ];
            foreach ($this->agentGates() as $gate) {
                foreach ($cases as $name => [$extra, $status, $error]) {
                    $label = get_class($gate) . ' ' . $name;
                    $seen = null;
                    $this->resetConfig(['agentadmit.confirm_each_time.summaries.pay' => function (Request $r) use (&$seen) {
                        $seen = $this->agentAttributeNames($r);

                        return 'Pay invoice 1042';
                    }]);
                    Http::swap(new Factory());
                    $verified = ['presence' => ['verified' => true]];
                    Http::fakeSequence('*')
                        ->push($this->active($verified + ['audit_row_id' => 'row_1']), 200)
                        ->push($this->active($extra + $verified), 200);
                    $request = $this->agentRequest();
                    $ran = null;
                    $published = null;

                    $response = $this->insideConsent($request, function (Request $r) use ($gate, &$ran, &$published): Response {
                        $response = null;
                        [$response, $ran] = $this->pass($gate, $r);
                        $published = $r->attributes->all();

                        return $response;
                    });

                    $this->assertSame($status, $response->getStatusCode(), $label);
                    $this->assertSame($status === 200, $ran, $label);
                    $this->assertCount(2, Http::recorded(), $label);
                    $this->assertTrue(Http::recorded()[1][0]->data()['consent_first'] ?? null, $label);
                    unset($published['agentadmit.consent_binding']);
                    if ($error === null) {
                        $this->assertSame($extra['consent'], $published['agentadmit.consent'], $label);
                        $this->assertSame(ConsentClient::CALLER_CLASS_EXTERNAL_AGENT, $published['agentadmit.caller_class'], $label);
                    } else {
                        $this->assertSame($error, $this->json($response)['error'], $label);
                        $this->assertArrayNotHasKey('granted_scopes', $this->json($response), $label);
                        $this->assertSame([], array_keys($published), $label);
                    }
                    if (!$gate instanceof RequirePresence) {
                        $this->assertSame(['agentadmit.consent_binding'], $seen, $label . ': what the hook read');
                    }
                }
            }
        }

        public function testEveryPassInsideCallerConsentAsksAgain(): void
        {
            $grant = $this->active(['presence' => ['verified' => true]]);
            foreach ($this->agentGates() as $gate) {
                // Refused once, tried again by a layer in between, also after
                // a pass that carried another token or none.
                foreach (['at once', 'after another token', 'after no token'] as $between) {
                    $label = get_class($gate) . ' ' . $between;
                    $this->resetConfig();
                    Http::swap(new Factory());
                    $sequence = Http::fakeSequence('*')->push($grant, 200)->push(['consent' => ['granted' => false]] + $grant, 200);
                    if ($between === 'after another token') {
                        $sequence->push($grant, 200);
                    }
                    $sequence->push(['consent' => ['granted' => false]] + $grant, 200);
                    $first = $last = null;

                    $this->insideConsent($this->agentRequest(), function (Request $r) use ($gate, $between, &$first, &$last): void {
                        [$first] = $this->pass($gate, $r, 'write:payments', null);
                        if ($between === 'after another token') {
                            $r->headers->set('Authorization', 'Bearer ag_at_other');
                            [, $ran] = $this->pass($gate, $r, 'write:payments', null);
                            $this->assertTrue($ran);
                            $this->assertFalse($r->attributes->has('agentadmit.consent'));
                            $this->assertArrayNotHasKey('consent_first', Http::recorded()[2][0]->data());
                        } elseif ($between === 'after no token') {
                            $r->headers->remove('Authorization');
                            $this->pass($gate, $r, 'write:payments', null);
                        }
                        $r->headers->set('Authorization', 'Bearer ag_at_dummy');
                        $last = $this->pass($gate, $r, 'write:payments', null);
                    });

                    $this->assertSame(403, $first->getStatusCode(), $label);
                    $this->assertSame('consent_not_granted', $this->json($last[0])['error'], $label);
                    $this->assertFalse($last[1], $label);
                }

                // Two gates inside one CallerConsent: the second asks too.
                Http::swap(new Factory());
                Http::fakeSequence('*')->push($grant, 200)->push($grant, 200)->push(['consent' => ['granted' => false]] + $grant, 200);
                $response = $this->insideConsent($this->agentRequest(), function (Request $r) use ($gate): Response {
                    $scope = new RequireScope($this->client());
                    $next = fn (Request $q) => $scope->handle($q, fn () => new JsonResponse(['ok' => true]), 'write:payments');

                    return $gate instanceof RequirePresence ? $gate->handle($r, $next) : $gate->handle($r, $next, 'write:payments');
                });
                $this->assertSame(403, $response->getStatusCode(), get_class($gate));
                $this->assertCount(3, Http::recorded());
            }
        }

        public function testConsentIsAskedForOnlyWhileCallerConsentIsCallingTheRoute(): void
        {
            foreach (['returned', 'threw'] as $end) {
                $this->resetConfig();
                $this->fakeVerify($this->active());
                $request = $this->agentRequest();
                try {
                    $this->insideConsent($request, function () use ($end): void {
                        if ($end === 'threw') {
                            throw new \LogicException('from the route');
                        }
                    });
                } catch (\LogicException) {
                }
                $this->assertFalse($request->attributes->has('agentadmit.consent_binding'), $end);

                $this->fakeVerify($this->active(['consent' => ['granted' => false]]));
                [, $ran] = $this->pass(new RequireScope($this->client()), $request);
                $this->assertTrue($ran, $end);
                $this->assertArrayNotHasKey('consent_first', Http::recorded()[0][0]->data());
                $this->assertFalse($request->attributes->has('agentadmit.consent'));
            }
        }

        public static function bodiesWithoutRawBytes(): array
        {
            return [
                'parsed form fields' => [['amount_text' => '50.00'], false, []],
                'an uploaded file' => [[], true, []],
                'a multipart content type' => [[], false, ['CONTENT_TYPE' => 'Multipart/Form-Data; boundary=x']],
                'a declared length' => [[], false, ['CONTENT_LENGTH' => '726']],
            ];
        }

        #[DataProvider('bodiesWithoutRawBytes')]
        public function testABodyThatLeftNoRawBytesIsRefusedOnAMoneyRoute(array $fields, bool $file, array $server): void
        {
            foreach ($this->gates() as $gate) {
                $called = 0;
                $this->resetConfig(['agentadmit.confirm_each_time.money.pay' => function () use (&$called) {
                    $called++;

                    return ['amount' => '50.00', 'currency' => 'USD'];
                }]);
                $this->fakeVerify($this->active());
                $files = $file
                    ? ['doc' => new \Symfony\Component\HttpFoundation\File\UploadedFile(__FILE__, 'doc.txt', null, null, true)]
                    : [];
                $request = Request::create('/api/payments', 'POST', $fields, [], $files, $server);
                $request->headers->set('Authorization', 'Bearer ag_at_dummy');
                $this->assertSame('', $request->getContent());

                [$response, $ran] = $this->pass($gate, $request);

                $this->assertSame(500, $response->getStatusCode(), get_class($gate));
                $this->assertSame('server_error', $this->json($response)['error']);
                $this->assertFalse($ran);
                $this->assertSame(0, $called);
                $this->assertCount(0, Http::recorded());
            }
        }

        public function testARequestWithoutABodyAndASummaryOnlyRouteAreAsBefore(): void
        {
            // A money route called without any body: money, no digest.
            $this->resetConfig(['agentadmit.confirm_each_time.money.pay' => fn () => ['amount' => '50.00', 'currency' => 'USD']]);
            // A GET whose request bag is the same object as its query bag: not a body.
            $get = Request::create('/api/payments?invoice=1042', 'GET');
            $get->request = $get->query;
            foreach ([
                Request::create('/api/payments/7/capture', 'POST'),
                Request::create('/api/payments/7/capture', 'POST', [], [], [], ['CONTENT_LENGTH' => '0']),
                $get,
            ] as $request) {
                $this->fakeVerify($this->active());
                $request->headers->set('Authorization', 'Bearer ag_at_dummy');

                [, $ran] = $this->pass(new RequireScope($this->client()), $request);

                $this->assertTrue($ran, $request->getRequestUri());
                $body = Http::recorded()[0][0]->data();
                $this->assertSame('50.00', $body['action_amount']);
                $this->assertArrayNotHasKey('request_digest', $body);
            }

            // A summary-only route with a parsed form: the summary without a digest, as on 1.15.
            $this->resetConfig(['agentadmit.confirm_each_time.summaries.pay' => fn (Request $r) => 'Pay ' . $r->input('payee_name')]);
            $this->fakeVerify($this->active());
            $request = Request::create('/api/payments', 'POST', ['payee_name' => 'Alex Rivera']);
            $request->headers->set('Authorization', 'Bearer ag_at_dummy');

            [, $ran] = $this->pass(new RequireScope($this->client()), $request);

            $this->assertTrue($ran);
            $body = Http::recorded()[0][0]->data();
            $this->assertSame('Pay Alex Rivera', $body['action_summary']);
            $this->assertArrayNotHasKey('request_digest', $body);
        }

        public function testABodyStreamThatPausesIsReadToItsEndOrRefused(): void
        {
            if (!in_array('aapause', stream_get_wrappers(), true)) {
                stream_wrapper_register('aapause', PausingStream::class);
            }
            $first = substr(self::RAW, 0, 30);
            $rest = substr(self::RAW, 30);

            foreach ([
                'agentadmit.confirm_each_time.money.pay' => [['amount' => '50.00', 'currency' => 'USD'], 500, 'server_error'],
                'agentadmit.confirm_each_time.summaries.pay' => ['Pay invoice 1042', 400, 'invalid_request'],
            ] as $configKey => [$value, $status, $code]) {
                $make = function () use ($configKey, $value): Request {
                    $this->resetConfig([$configKey => fn () => $value]);
                    $this->fakeVerify($this->active());
                    $request = new Request([], [], [], [], [], ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/api/payments'], fopen('aapause://body', 'r'));
                    $request->headers->set('Authorization', 'Bearer ag_at_dummy');

                    return $request;
                };

                // The hook and the handler read the bytes that were digested, whatever the
                // stream would give the next time: the rest never comes, other bytes, too many.
                foreach ([
                    'in two pieces' => [[$first, $rest]],
                    'a pause' => [[$first, '', $rest]],
                    'a pause only later' => [[$first, $rest], [$first, '', $rest]],
                    'other bytes later' => [[$first, $rest], ['{"amount":"9000.00"}']],
                    'no end later' => [[$first, $rest], array_fill(0, 3000, str_repeat('x', 8192))],
                ] as $name => $passes) {
                    PausingStream::$passes = $passes;
                    $read = [];
                    $request = $make();
                    $this->resetConfig(['agentadmit.confirm_each_time.max_body_bytes' => 4096, $configKey => function (Request $r) use ($value, &$read) {
                        $read[] = $r->getContent();

                        return $value;
                    }]);
                    (new RequireScope($this->client()))->handle($request, function (Request $r) use (&$read) {
                        $read[] = $r->getContent();
                        $read[] = stream_get_contents($r->getContent(true));

                        return new Response('{}');
                    }, 'write:payments', 'pay');
                    $this->assertSame([self::RAW, self::RAW, self::RAW], $read, "$configKey: $name");
                    $this->assertSame('sha256:' . hash('sha256', self::RAW), Http::recorded()[0][0]->data()['request_digest']);
                    $this->assertSame(1, PausingStream::$begun, 'the stream is read once');
                }

                foreach ([
                    // No progress before the end: unreadable, never a shorter body.
                    'a pause this read stops at' => [$first, '', '', $rest],
                ] as $name => $script) {
                    PausingStream::$passes = [$script];
                    [$response, $ran] = $this->pass(new RequireScope($this->client()), $make());
                    $this->assertFalse($ran, "$configKey: $name");
                    $this->assertSame($status, $response->getStatusCode());
                    $this->assertSame($code, $this->json($response)['error']);
                    $this->assertCount(0, Http::recorded());
                }
            }
        }

        public function testASubclassThatOverridesVerifyAsIn115StillLoadsAndDecides(): void
        {
            // Without money every gate calls verify() with the arguments 1.15 passed.
            $this->resetConfig(['agentadmit.confirm_each_time.summaries.pay' => fn () => 'Pay invoice 1042']);
            foreach (['scope', 'scope_if_agent', 'caller_consent', 'presence'] as $kind) {
                $client = new LegacyVerifyClient(['api_key' => 'aa_test_dummy']);
                $gate = match ($kind) {
                    'scope' => new RequireScope($client),
                    'scope_if_agent' => new RequireScopeIfAgent($client),
                    'caller_consent' => new CallerConsent($client, new ConsentClient(['api_key' => 'aa_test_dummy', 'app_id' => 'app_test'])),
                    'presence' => new RequirePresence($client),
                };
                $this->fakeVerify($this->active(['presence' => ['verified' => true]]));

                [, $ran] = $this->pass($gate, $this->agentRequest());

                $this->assertTrue($ran, $kind);
                $this->assertCount(1, $client->calls, $kind);
                $this->assertLessThanOrEqual(8, count($client->calls[0]), $kind);
                $this->assertSame('ag_at_dummy', $client->calls[0][0]);
            }

            // With money the gate calls verifyWithMoney(), which does not pass through verify().
            $this->resetConfig(['agentadmit.confirm_each_time.money.pay' => $this->moneyHook()]);
            $this->fakeVerify($this->active());
            $client = new LegacyVerifyClient(['api_key' => 'aa_test_dummy']);
            [, $ran] = $this->pass(new RequireScope($client), $this->agentRequest());
            $this->assertTrue($ran);
            $this->assertCount(0, $client->calls);
            $this->assertSame('50.00', Http::recorded()[0][0]->data()['action_amount']);

            // verifyWithMoney() with null money is verify() itself.
            $this->fakeVerify($this->active());
            $client = new LegacyVerifyClient(['api_key' => 'aa_test_dummy']);
            $client->verifyWithMoney('ag_at_dummy', null, 'write:payments', '/p', 'POST');
            $this->assertSame([['ag_at_dummy', 'write:payments', '/p', 'POST', false, null, null, null]], $client->calls);
            $this->assertArrayNotHasKey('action_amount', Http::recorded()[0][0]->data());

            // A ninth argument given to verify() is not money: PHP drops it, and nothing is sent as money.
            $this->fakeVerify($this->active());
            $this->client()->verify('ag_at_dummy', 'write:payments', '/p', 'POST', false, null, null, null, ['amount' => '50.00', 'currency' => 'USD']);
            $this->assertSame(
                ['endpoint', 'method', 'scope_used', 'token'],
                collect(Http::recorded()[0][0]->data())->keys()->sort()->values()->all()
            );
            $this->assertSame(8, (new \ReflectionMethod(IntrospectionClient::class, 'verify'))->getNumberOfParameters());
        }

        public function testTheSummaryIsCutBetweenCharactersInTheHostedUnit(): void
        {
            $a = str_repeat('a', 199);
            $cases = [
                'an accent at the boundary' => [$a . 'é' . 'zzz', $a . 'é'],
                'an emoji across the boundary' => [$a . "\u{1F600}" . 'z', $a],
                'an emoji inside counts as two' => ["\u{1F600}" . $a, "\u{1F600}" . str_repeat('a', 198)],
                'accents only' => [str_repeat('é', 201), str_repeat('é', 200)],
                'short and trimmed' => ['  Pay invoice 1042  ', 'Pay invoice 1042'],
                // Both entry points send the same words: the gate caps, then the client caps again.
                'a space at the boundary' => [$a . ' next word', $a],
                'not valid before the cut' => ["\xC3" . str_repeat('a', 300), "\xC3" . str_repeat('a', 199)],
            ];

            foreach ($cases as $name => [$given, $expected]) {
                $this->assertSame($expected, IntrospectionClient::capSummary($given), $name);
                $this->assertSame($expected, IntrospectionClient::capSummary(IntrospectionClient::capSummary($given)), $name);
                if ($name === 'not valid before the cut') {
                    continue; // the byte cut of 1.15; such text cannot be sent as JSON, as before
                }
                $this->assertSame(1, preg_match('//u', IntrospectionClient::capSummary($given)), $name);

                // A direct caller.
                $this->fakeVerify($this->active());
                $this->client()->verify('ag_at_dummy', 'write:payments', '/p', 'POST', false, null, null, $given);
                $this->assertSame($expected, Http::recorded()[0][0]->data()['action_summary'], $name);

                // A gate's summary hook.
                $this->resetConfig(['agentadmit.confirm_each_time.summaries.pay' => fn () => $given]);
                $this->fakeVerify($this->active());
                $this->pass(new RequireScope($this->client()), $this->agentRequest());
                $this->assertSame($expected, Http::recorded()[0][0]->data()['action_summary'], $name);
            }

            // Text that is not valid UTF-8 after the cut does not matter.
            $this->assertSame(str_repeat('a', 200), IntrospectionClient::capSummary(str_repeat('a', 250) . "\xC3"));
        }

        public function testABlankSummaryIsNoneAndARefusedBodyStaysWhole(): void
        {
            $fields = new \ReflectionMethod(RequireScope::class, 'confirmEachTimeFields');
            foreach (['', " \n\t ", 7, null] as $blank) {
                $this->resetConfig(['agentadmit.confirm_each_time.summaries.pay' => fn () => $blank]);
                $this->assertNull($fields->invoke(new RequireScope($this->client()), $this->agentRequest(), 'pay')[1]);
            }

            $this->resetConfig([
                'agentadmit.confirm_each_time.max_body_bytes' => 10,
                'agentadmit.confirm_each_time.summaries.pay' => fn () => 'Pay',
            ]);
            $this->fakeVerify($this->active());
            $request = $this->agentRequest();
            [$response, $ran] = $this->pass(new RequireScope($this->client()), $request);
            $this->assertSame([413, false], [$response->getStatusCode(), $ran]);
            $this->assertSame(self::RAW, $request->getContent());
        }

        public function testASummaryOfSeveralMegabytesCostsNoMoreThanAShortOne(): void
        {
            foreach ([str_repeat('a', 9 * 1024 * 1024), str_repeat('é', 3 * 1024 * 1024), ' ' . str_repeat('a', 9 * 1024 * 1024) . ' '] as $big) {
                memory_reset_peak_usage();
                $before = memory_get_usage();

                $cut = IntrospectionClient::capSummary($big);

                // No copy of the text and no value per character.
                $this->assertLessThan(1024 * 1024, memory_get_peak_usage() - $before);
                $this->assertSame(200, mb_strlen($cut, 'UTF-8'));

                // Through a gate's summary hook as well.
                $this->resetConfig(['agentadmit.confirm_each_time.summaries.pay' => fn () => $big]);
                $this->fakeVerify($this->active());
                $gate = new RequireScope($this->client());
                $request = $this->agentRequest();
                memory_reset_peak_usage();
                $before = memory_get_usage();
                [, $ran] = $this->pass($gate, $request);
                $this->assertTrue($ran);
                $this->assertLessThan(2 * 1024 * 1024, memory_get_peak_usage() - $before);
            }
        }

        public function testTheVerdictIsBoundToTheCredentialThatWasVerified(): void
        {
            $replace = fn (Request $r) => $r->headers->set('Authorization', 'Bearer ag_at_replacement');

            foreach (['a summary hook', 'an overridden verify()'] as $who) {
                $client = new LegacyVerifyClient(['api_key' => 'aa_test_dummy']);
                $request = $this->agentRequest();
                $this->resetConfig($who === 'a summary hook' ? ['agentadmit.confirm_each_time.summaries.pay' => function (Request $r) use ($replace) {
                    $replace($r);

                    return 'Pay invoice 1042';
                }] : []);
                if ($who !== 'a summary hook') {
                    $client->during = fn () => $replace($request);
                }
                $this->fakeVerify($this->active());

                // The Authorization header is replaced while CallerConsent runs.
                $gate = new CallerConsent($client, new ConsentClient(['api_key' => 'aa_test_dummy', 'app_id' => 'app_test']));
                $binding = null;
                $gate->handle($request, function (Request $r) use (&$binding): JsonResponse {
                    $binding = $r->attributes->get('agentadmit.consent_binding');

                    return new JsonResponse(['ok' => true]);
                }, 'write:payments', 'pay');

                $this->assertSame('ag_at_dummy', $client->calls[0][0], $who);
                $this->assertSame('ag_at_dummy', Http::recorded()[0][0]->data()['token'], $who);
                $this->assertSame([hash('sha256', 'ag_at_dummy')], $binding, $who);

                // The next gate reads the replacement: the verdict was not decided for it.
                $this->resetConfig();
                $this->fakeVerify($this->active(['user_id' => 'user_2']));
                [, $ran] = $this->pass(new RequireScope($this->client()), $request);
                $this->assertTrue($ran, $who);
                $this->assertSame('ag_at_replacement', Http::recorded()[0][0]->data()['token']);
                foreach (['agentadmit.consent', 'agentadmit.caller_class', 'agentadmit.consent_binding'] as $name) {
                    $this->assertFalse($request->attributes->has($name), $who . ' ' . $name);
                }
            }
        }

        public function testAMultipartRequestWhoseRawBytesAreThereIsDigestedLikeAnyOther(): void
        {
            $this->resetConfig(['agentadmit.confirm_each_time.money.pay' => fn () => ['amount' => '50.00', 'currency' => 'USD']]);
            $this->fakeVerify($this->active());
            $request = Request::create('/api/payments', 'POST', [], [], [], ['CONTENT_TYPE' => 'multipart/form-data; boundary=x'], self::RAW);
            $request->headers->set('Authorization', 'Bearer ag_at_dummy');

            [, $ran] = $this->pass(new RequireScope($this->client()), $request);

            $this->assertTrue($ran);
            $this->assertSame('sha256:' . hash('sha256', self::RAW), Http::recorded()[0][0]->data()['request_digest']);
        }
    }
}

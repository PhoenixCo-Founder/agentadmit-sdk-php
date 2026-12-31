<?php

/**
 * CallerConsent alone and in front of the scope and presence middlewares
 * (SDK 1.16): one verify per call, one outcome report per verified call, the
 * per-route outcome choice, a named scope group always asked for, and nothing
 * shared with any other call.
 */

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

    use AgentAdmit\AgentAdmitException;
    use AgentAdmit\ConsentClient;
    use AgentAdmit\IntrospectionClient;
    use AgentAdmit\Middleware\CallerConsent;
    use AgentAdmit\Middleware\RequirePresence;
    use AgentAdmit\Middleware\RequireScope;
    use AgentAdmit\Middleware\RequireScopeIfAgent;
    use Illuminate\Http\Client\Factory;
    use Illuminate\Http\JsonResponse;
    use Illuminate\Http\Request;
    use Illuminate\Support\Facades\Http;
    use Illuminate\Support\Facades\Log;
    use PHPUnit\Framework\Attributes\DataProvider;
    use PHPUnit\Framework\TestCase;
    use Symfony\Component\HttpFoundation\Response;

    class ConsentGateOutcomeTest extends TestCase
    {
        private const SCOPE = 'write:x';
        private const GRANTED = ['granted' => true, 'source' => 'setting'];
        private const DENIED = ['granted' => false, 'source' => 'setting'];

        /** What the hosted service answers. */
        private array $verify;
        private mixed $group;
        private int $groupStatus;
        private int $verifyStatus = 200;
        private int $outcomeStatus;

        /** What it was asked. */
        private array $verifies;
        private array $checks;
        private array $outcomes;
        private array $outcomeOptions;

        private array $logged = [];
        private IntrospectionClient $client;

        protected function setUp(): void
        {
            parent::setUp();
            $logged = &$this->logged;
            Log::swap(new class($logged) {
                public function __construct(private array &$logged) {}
                public function __call($method, $args) { $this->logged[] = $method . ': ' . $args[0]; }
            });
            (new \ReflectionProperty(CallerConsent::class, 'unknownClassLogged'))->setValue(null, false);
            $this->fresh();
        }

        private function fresh(array $config = []): void
        {
            $GLOBALS['__agentadmit_test_config'] = $config;
            $this->verify = ['active' => true, 'user_id' => 'u1', 'connection_id' => 'c1',
                'scopes' => [self::SCOPE, 'other:x'], 'consent' => self::GRANTED, 'presence' => ['verified' => true]];
            $this->group = self::GRANTED;
            $this->groupStatus = 200;
            $this->outcomeStatus = 201;
            $this->verifies = $this->checks = $this->outcomes = $this->outcomeOptions = $this->logged = [];
            $this->client = $this->newClient();
            Http::swap(new Factory());
            Http::fake(function ($request, $options) {
                if (str_ends_with($request->url(), '/consent/check')) {
                    $this->checks[] = $request->data();
                    $this->assertFalse($options['allow_redirects']);

                    return Http::response($this->group, $this->groupStatus);
                }
                if (preg_match('#/audit/(.+)/outcome$#', $request->url(), $row) === 1) {
                    $this->outcomes[] = $row[1] . ' ' . $request->data()['outcome'] . ' ' . $request->data()['status_class'];
                    $this->outcomeOptions = $options;

                    return Http::response(['outcome_row_id' => 'o1', 'outcome' => $request->data()['outcome']], $this->outcomeStatus);
                }
                $this->verifies[] = $request->data();
                $this->assertFalse($options['allow_redirects']);

                return Http::response($this->verify + ['audit_row_id' => 'row-' . count($this->verifies)], $this->verifyStatus);
            });
        }

        private function newClient(): IntrospectionClient
        {
            return new class(['api_key' => 'aa_test_dummy', 'api_url' => 'http://127.0.0.1:3003']) extends IntrospectionClient {
                protected function waitBeforeRetry(int $totalMs): void {}
            };
        }

        private function call(string $authorization = 'Bearer ag_at_one'): Request
        {
            $request = Request::create('/x?a=1', 'POST', [], [], [], [], 'body');
            $request->headers->set('Authorization', $authorization);

            return $request;
        }

        /** A gate as a step: the middleware with its route parameters. */
        private function consent(?string $scope = self::SCOPE, ?string $summary = null, ?string $outcome = null, ?ConsentClient $ledger = null): \Closure
        {
            $gate = new CallerConsent($this->client, $ledger ?? new ConsentClient(['api_key' => 'k', 'app_id' => 'a', 'api_url' => 'http://127.0.0.1:3003']));

            return fn (Request $r, \Closure $next) => $gate->handle($r, $next, $scope, $summary, $outcome);
        }

        private function scope(string $scope = self::SCOPE, ?string $summary = null, ?string $outcome = null, string $class = RequireScope::class): \Closure
        {
            $gate = new $class($this->client);

            return fn (Request $r, \Closure $next) => $gate->handle($r, $next, $scope, $summary, $outcome);
        }

        private function presence(?string $outcome = null): \Closure
        {
            $gate = new RequirePresence($this->client);

            return fn (Request $r, \Closure $next) => $gate->handle($r, $next, $outcome);
        }

        private function answer(int $status = 200): \Closure
        {
            return fn (Request $r): Response => new JsonResponse([], $status);
        }

        private function run_(\Closure $route, \Closure ...$steps): Response
        {
            return $this->send($this->call(), $route, ...$steps);
        }

        private function send(Request $request, \Closure $route, \Closure ...$steps): Response
        {
            foreach (array_reverse($steps) as $step) {
                $rest = $route;
                $route = fn (Request $r) => $step($r, $rest);
            }

            return $route($request);
        }

        // --- the report ------------------------------------------------------

        public function testEveryGateReportsTheStatus(): void
        {
            foreach ([200 => 'executed 2xx', 302 => 'executed 3xx', 399 => 'executed 3xx', 400 => 'failed 4xx',
                499 => 'failed 4xx', 500 => 'unknown 5xx', 599 => 'unknown 5xx'] as $status => $expected) {
                foreach ([$this->consent(...), $this->scope(...)] as $gate) {
                    $this->fresh();
                    $this->run_($this->answer($status), $gate(self::SCOPE, null, 'report_outcome'));
                    $this->assertSame(["row-1 $expected"], $this->outcomes);
                }
            }
        }

        public function testTheRouteDecidesAndTheAppWideSwitchFillsIn(): void
        {
            foreach ([[false, null, 0], [false, '', 0], [false, 'report_outcome', 1], [false, 'skip_outcome', 0],
                [true, null, 1], [true, '', 1], [true, 'report_outcome', 1], [true, 'skip_outcome', 0]] as [$appWide, $route, $reports]) {
                foreach (['consent', 'scope', 'if_agent', 'presence'] as $kind) {
                    $this->fresh(['agentadmit.outcome_reporting.enabled' => $appWide]);
                    $this->run_($this->answer(), match ($kind) {
                        'consent' => $this->consent(self::SCOPE, null, $route),
                        'scope' => $this->scope(self::SCOPE, null, $route),
                        'if_agent' => $this->scope(self::SCOPE, null, $route, RequireScopeIfAgent::class),
                        'presence' => $this->presence($route),
                    });
                    $this->assertCount($reports, $this->outcomes, $kind . json_encode([$appWide, $route]));
                }
            }
        }

        public function testAMisspelledChoiceIsAnErrorBeforeAnyCall(): void
        {
            foreach ([$this->consent(self::SCOPE, null, 'report'), $this->scope(self::SCOPE, null, 'report'),
                $this->scope(self::SCOPE, null, 'report', RequireScopeIfAgent::class), $this->presence('report')] as $gate) {
                try {
                    $this->send($this->call('Bearer session'), $this->answer(), $gate);
                    $this->fail('accepted');
                } catch (\InvalidArgumentException) {
                }
            }
            $this->assertSame([], $this->verifies);
        }

        public function testAnEmptyScopeParameterNamesNone(): void
        {
            $this->assertSame(200, $this->run_($this->answer(), $this->consent('', '', 'report_outcome'))->getStatusCode());
            $this->assertArrayNotHasKey('scope_used', $this->verifies[0]);
            $this->assertCount(1, $this->outcomes);
        }

        public function testARefusedCallAPersonsCallAndAnExceptionAreNotReported(): void
        {
            $steps = [$this->consent(self::SCOPE, null, 'report_outcome'), $this->scope(self::SCOPE, null, 'report_outcome', RequireScopeIfAgent::class)];
            $this->send($this->call('Bearer session'), $this->answer(), ...$steps);
            try {
                $this->run_(fn () => throw new \RuntimeException('x'), ...$steps);
                $this->fail('swallowed');
            } catch (\RuntimeException) {
            }
            $this->verify['consent'] = self::DENIED;
            $this->assertSame(403, $this->run_($this->answer(), ...$steps)->getStatusCode());
            $this->assertSame([], $this->outcomes);
        }

        public function testAFailedReportIsAWarningAndFollowsNoRedirect(): void
        {
            $this->outcomeStatus = 302;
            $this->assertSame(201, $this->run_($this->answer(201), $this->consent(self::SCOPE, null, 'report_outcome'))->getStatusCode());
            $this->assertStringStartsWith('warning: AgentAdmit outcome report failed', $this->logged[0]);
            $this->assertFalse($this->outcomeOptions['allow_redirects']);
        }

        // --- one verify, one report ------------------------------------------

        public function testTwoGatesVerifyAndReportOnce(): void
        {
            foreach (['scope', 'if_agent', 'presence'] as $kind) {
                foreach ([['report_outcome', 'report_outcome', 1], ['report_outcome', null, 1], [null, 'report_outcome', 1], [null, null, 0]] as [$outer, $inner, $reports]) {
                    $this->fresh();
                    $this->run_($this->answer(), $this->consent(self::SCOPE, null, $outer), match ($kind) {
                        'scope' => $this->scope(self::SCOPE, null, $inner),
                        'if_agent' => $this->scope(self::SCOPE, null, $inner, RequireScopeIfAgent::class),
                        'presence' => $this->presence($inner),
                    });
                    $this->assertCount(1, $this->verifies, $kind);
                    $this->assertSame($reports === 1 ? ['row-1 executed 2xx'] : [], $this->outcomes, $kind);
                }
            }
        }

        public function testTheRouteReadsTheConsentGatesValuesBehindAll(): void
        {
            // The verdict that counted is the group's, not the inline one.
            $this->fresh(['agentadmit.caller_consent.scope_group' => 'money']);
            $this->group = ['granted' => true, 'source' => 'group'];
            $seen = null;
            $meddle = function (Request $r, \Closure $next) {
                $r->attributes->set('agentadmit.user_id', 'someone else');
                $r->attributes->remove('agentadmit.consent');

                return $next($r);
            };
            $this->run_(function (Request $r) use (&$seen) {
                $seen = $r->attributes->all();

                return new JsonResponse([]);
            }, $this->consent(), $meddle, $this->scope(), $meddle, $this->presence());
            $this->assertCount(1, $this->verifies);
            $this->assertSame(['agent', 'u1', 'row-1', 'external_agent', $this->group], [
                $seen['agentadmit.auth_type'], $seen['agentadmit.user_id'], $seen['agentadmit.audit_row_id'],
                $seen['agentadmit.caller_class'], $seen['agentadmit.consent'],
            ]);
        }

        public function testAGrantOfTheLedgerCountsForTheGatesBehind(): void
        {
            foreach ([$this->scope(...), fn () => $this->scope(self::SCOPE, null, null, RequireScopeIfAgent::class), fn () => $this->presence()] as $gate) {
                $this->fresh();
                $this->verify['consent'] = null;
                $this->group = ['granted' => true, 'source' => 'ledger'];
                $request = $this->call();
                $this->assertSame(200, $this->send($request, $this->answer(), $this->consent(), $gate())->getStatusCode());
                $this->assertSame($this->group, $request->attributes->get('agentadmit.consent'));
                $this->assertCount(1, $this->verifies);
            }
        }

        public function testAPresenceGateStillAsksForPresence(): void
        {
            unset($this->verify['presence']);
            $response = $this->run_($this->answer(), $this->consent(), $this->presence());
            $this->assertSame(403, $response->getStatusCode());
            $this->assertCount(1, $this->verifies);
        }

        public function testAnotherScopeIsAnotherCallWithItsOwnReport(): void
        {
            $this->run_($this->answer(), $this->consent(self::SCOPE, null, 'report_outcome'),
                $this->scope('other:x', null, 'report_outcome'), $this->scope());
            $this->assertSame([self::SCOPE, 'other:x', self::SCOPE], array_column($this->verifies, 'scope_used'),
                'nothing goes by the first call once a gate verified for itself');
            $this->assertSame(['row-2 executed 2xx', 'row-1 executed 2xx'], $this->outcomes);
        }

        public function testARefusalBehindTheReportingGateIsItsFailedCall(): void
        {
            $refused = $this->run_($this->answer(), $this->consent(self::SCOPE, null, 'report_outcome'), $this->scope('delete:x', null, 'report_outcome'));
            $this->assertSame(403, $refused->getStatusCode());
            $this->assertCount(2, $this->verifies);
            $this->assertSame(['row-1 failed 4xx'], $this->outcomes);
        }

        public function testA503BehindTheReportingGateIsUnknown(): void
        {
            $this->run_($this->answer(), $this->consent(self::SCOPE, null, 'report_outcome'), function (Request $r, \Closure $next) {
                unset($this->verify['consent']);
                $refused = $this->send($r, $next, $this->scope('other:x'));
                $this->assertSame(503, $refused->getStatusCode());

                return $refused;
            });
            $this->assertSame(['row-1 unknown 5xx'], $this->outcomes);
        }

        public function testAGateWithoutAScopeDoesNotAnswerForOne(): void
        {
            $this->run_($this->answer(), $this->consent(null), $this->scope());
            $this->assertCount(2, $this->verifies);
        }

        public function testTheSameSummaryAndMoneyAreOneCallAnotherIsNot(): void
        {
            $money = fn () => ['amount' => '1.00', 'currency' => 'USD', 'payee' => '123'];
            foreach ([['pay', 'pay', 1], ['pay', null, 1], ['pay', 'words', 1], ['pay', 'zeros', 2], ['words', 'pay', 2], [null, 'pay', 2], ['pay', 'other', 2], ['pay', 'more', 2]] as [$outer, $inner, $verifies]) {
                $this->fresh([
                    'agentadmit.confirm_each_time.summaries.pay' => fn () => 'Pay Alex',
                    'agentadmit.confirm_each_time.summaries.other' => fn () => 'Pay Sam',
                    'agentadmit.confirm_each_time.summaries.more' => fn () => 'Pay Alex',
                    'agentadmit.confirm_each_time.summaries.words' => fn () => 'Pay Alex',
                    'agentadmit.confirm_each_time.summaries.zeros' => fn () => 'Pay Alex',
                    // Equal to PHP's ==, not to a reader.
                    'agentadmit.confirm_each_time.money.zeros' => fn () => ['amount' => '1.00', 'currency' => 'USD', 'payee' => '00123'],
                    'agentadmit.confirm_each_time.money.pay' => $money,
                    'agentadmit.confirm_each_time.money.other' => $money,
                    'agentadmit.confirm_each_time.money.more' => fn () => ['amount' => '2.00', 'currency' => 'USD'],
                ]);
                $this->run_($this->answer(), $this->consent(self::SCOPE, $outer), $this->scope(self::SCOPE, $inner));
                $this->assertCount($verifies, $this->verifies, json_encode([$outer, $inner]));
            }
        }

        public function testNothingElseGoesByTheConsentGatesCall(): void
        {
            foreach (['token', 'method', 'path', 'query', 'attestation', 'client', 'duplicate', 'nothing'] as $difference) {
                $this->fresh();
                $consent = $this->consent();
                if ($difference === 'client') {
                    $this->client = $this->newClient();
                }
                $change = function (Request $r, \Closure $next) use ($difference) {
                    match ($difference) {
                        'token' => $r->headers->set('Authorization', 'Bearer ag_at_two'),
                        'method' => $r->setMethod('DELETE'),
                        'path' => $r = $this->moved($r, '/y?a=1'),
                        'query' => $r = $this->moved($r, '/x?a=2'),
                        'attestation' => $r->headers->set('X-AgentAdmit-Action-Attestation', 'att_1'),
                        'duplicate' => $r = $r->duplicate(),
                        default => null,
                    };

                    return $next($r);
                };
                $this->run_($this->answer(), $consent, $change, $this->scope());
                $this->assertCount($difference === 'nothing' ? 1 : 2, $this->verifies, $difference);
            }
        }

        public function testAnotherBodyIsAnotherCall(): void
        {
            foreach (['Pay Alex', null] as $summary) {
                foreach (['other', ''] as $body) {
                    foreach ([RequireScope::class, RequireScopeIfAgent::class] as $gate) {
                        $this->fresh(['agentadmit.confirm_each_time.summaries.pay' => fn () => $summary]);
                        $this->run_($this->answer(), $this->consent(self::SCOPE, 'pay'), function (Request $r, \Closure $next) use ($body) {
                            (new \ReflectionProperty(\Symfony\Component\HttpFoundation\Request::class, 'content'))->setValue($r, $body);

                            return $next($r);
                        }, $this->scope(self::SCOPE, 'pay', null, $gate));
                        $this->assertCount(2, $this->verifies);
                    }
                }
            }
        }

        public function testADigestASubclassGivesIsSentWhateverTheConsentGateSent(): void
        {
            $gates = fn () => [
                new class($this->client) extends RequireScope {
                    protected function confirmEachTimeFields(Request $request, ?string $summaryKey = null): array
                    {
                        return ['sha256:own', null];
                    }
                },
                new class($this->client) extends RequireScopeIfAgent {
                    protected function confirmEachTimeFields(Request $request, ?string $summaryKey = null): array
                    {
                        return ['sha256:own', null];
                    }
                },
            ];
            foreach ([0, 1] as $which) {
                foreach (['none' => null, 'one' => 'pay'] as $label => $summary) {
                    $this->fresh(['agentadmit.confirm_each_time.summaries.pay' => fn () => 'Pay Alex']);
                    $gate = $gates()[$which];
                    $response = $this->run_($this->answer(), $this->consent(self::SCOPE, $summary), function (Request $r, \Closure $next) use ($gate) {
                        $this->verify['error'] = 'confirmation_required';

                        return $gate->handle($r, $next, self::SCOPE);
                    });
                    $this->assertCount(2, $this->verifies, $label);
                    $this->assertSame('sha256:own', $this->verifies[1]['request_digest']);
                    $this->assertSame(403, $response->getStatusCode(), 'the answer to that digest decides');
                }
            }
        }

        public function testAnEmptyScopeRefusalOfASharedCallIsNotReported(): void
        {
            foreach ([RequireScope::class, RequireScopeIfAgent::class] as $gate) {
                foreach ([null, 'skip_outcome', 'report_outcome'] as $choice) {
                    $this->fresh(['agentadmit.outcome_reporting.enabled' => true]);
                    $this->assertSame(403, $this->run_($this->answer(), $this->consent(), $this->scope('', null, $choice, $gate))->getStatusCode());
                    $this->assertCount(1, $this->verifies);
                    $this->assertSame([], $this->outcomes);
                }
            }
        }

        public function testARedirectIsNoVerifyAnswer(): void
        {
            foreach ([301, 302, 303, 307, 308] as $status) {
                $this->fresh();
                $this->verifyStatus = $status;
                $ran = false;
                $response = $this->run_(function () use (&$ran): Response {
                    $ran = true;

                    return new JsonResponse([]);
                }, $this->consent());
                $this->assertFalse($ran);
                $this->assertGreaterThanOrEqual(500, $response->getStatusCode());
            }
        }

        public function testAStatusChangedAfterwardsIsNotTheOneReported(): void
        {
            $this->run_($this->answer(503), $this->consent(self::SCOPE, null, 'report_outcome'),
                fn (Request $r, \Closure $next) => $next($r)->setStatusCode(200), $this->scope());
            $this->assertSame(['row-1 unknown 5xx'], $this->outcomes);
        }

        public function testAPresenceRefusalOfASharedCallIsNotReported(): void
        {
            foreach ([null, 'skip_outcome', 'report_outcome'] as $choice) {
                $this->fresh(['agentadmit.outcome_reporting.enabled' => true]);
                unset($this->verify['presence']);
                $this->assertSame(403, $this->run_($this->answer(), $this->consent(), $this->presence($choice))->getStatusCode());
                $this->assertSame([], $this->outcomes);
            }
        }

        public function testARouteThatReturnsNoResponseEndsTheCallToo(): void
        {
            foreach ([[], [$this->scope()]] as $inner) {
                $request = $this->call();
                try {
                    $this->consent(self::SCOPE, null, 'report_outcome')($request, fn (Request $r) => $inner === [] ? [] : $inner[0]($r, fn () => []));
                    $this->fail('accepted');
                } catch (\TypeError) {
                }
                $this->assertFalse($request->attributes->has('agentadmit.consent_binding'));
                $this->assertNull(\AgentAdmit\Middleware\ConsentedCall::on($request));
                $this->assertSame([], $this->outcomes);
            }
        }

        public function testWhatWasSentIsComparedNotWhatTheRequestHoldsAfterwards(): void
        {
            foreach (['method', 'attestation'] as $change) {
                $this->fresh();
                $request = $this->call();
                $this->client = new class($request, $change) extends IntrospectionClient {
                    private bool $changed = false;

                    public function __construct(private Request $request, private string $change)
                    {
                        parent::__construct(['api_key' => 'aa_test_dummy', 'api_url' => 'http://127.0.0.1:3003']);
                    }

                    public function verify(string $token, ?string $scopeUsed = null, ?string $endpoint = null, ?string $method = null, bool $consentFirst = false, ?string $actionAttestationId = null, ?string $requestDigest = null, ?string $actionSummary = null): \AgentAdmit\IntrospectionResult
                    {
                        $result = parent::verify(...func_get_args());
                        if (!$this->changed) {
                            $this->changed = true;
                            $this->change === 'method' ? $this->request->setMethod('DELETE')
                                : $this->request->headers->set('X-AgentAdmit-Action-Attestation', 'att_1');
                        }

                        return $result;
                    }
                };
                $this->send($request, $this->answer(), $this->consent(), $this->scope());
                $this->assertCount(2, $this->verifies, $change);
            }
        }

        public function testAnExplicitChoiceOfAnyGateComesBeforeTheAppWideSwitch(): void
        {
            foreach ([false, true] as $appWide) {
                foreach ([['skip_outcome', null, 0], [null, 'skip_outcome', 0], ['skip_outcome', 'report_outcome', 0],
                    ['report_outcome', 'skip_outcome', 0], [null, 'report_outcome', 1], ['report_outcome', null, 1], [null, null, (int) $appWide]] as [$outer, $inner, $reports]) {
                    $this->fresh(['agentadmit.outcome_reporting.enabled' => $appWide]);
                    $this->run_($this->answer(), $this->consent(self::SCOPE, null, $outer), $this->scope(self::SCOPE, null, $inner));
                    $this->assertCount($reports, $this->outcomes, json_encode([$appWide, $outer, $inner]));
                }
            }
        }

        /** The same Request object, now for another address. */
        private function moved(Request $request, string $uri): Request
        {
            (new \ReflectionProperty(\Symfony\Component\HttpFoundation\Request::class, 'requestUri'))->setValue($request, $uri);

            return $request;
        }

        public function testACallThatIsOverAnswersForNothing(): void
        {
            foreach ([$this->answer(), fn () => throw new \RuntimeException('x')] as $route) {
                $this->fresh();
                $request = $this->call();
                try {
                    $this->send($request, $route, $this->consent());
                } catch (\RuntimeException) {
                }
                $this->send($request, $this->answer(), $this->scope());
                $this->assertCount(2, $this->verifies);
            }
        }

        public function testEachAttemptOfARetryIsVerifiedAndReportsItsOwnAnswer(): void
        {
            foreach (['report_outcome', null] as $inner) {
                $this->fresh();
                $said = [503, 200];
                $retry = function (Request $r, \Closure $next) {
                    $first = $next($r);

                    return $first->getStatusCode() === 503 ? $next($r) : $first;
                };
                $response = $this->run_(function () use (&$said) {
                    return new JsonResponse([], array_shift($said));
                }, $this->consent(self::SCOPE, null, 'report_outcome'), $retry, $this->scope(self::SCOPE, null, $inner));
                $this->assertSame(200, $response->getStatusCode());
                $this->assertCount(2, $this->verifies);
                $this->assertSame($inner ? ['row-2 executed 2xx', 'row-1 unknown 5xx'] : ['row-1 unknown 5xx'], $this->outcomes);
            }
        }

        public function testAReporterOutsideTheRetryLeavesTheRowToTheOneInside(): void
        {
            $outcome = 'report_outcome';
            foreach (['answers' => ['row-2 executed 2xx', 'row-1 unknown 5xx'], 'throws' => ['row-2 executed 2xx']] as $first => $expected) {
                foreach ([false, true] as $reporterBetween) {
                    $this->fresh();
                    $attempts = 0;
                    $retry = function (Request $r, \Closure $next) {
                        try {
                            $response = $next($r);
                        } catch (\RuntimeException) {
                            return $next($r);
                        }

                        return $response->getStatusCode() === 503 ? $next($r) : $response;
                    };
                    $between = $reporterBetween ? [$this->scope(self::SCOPE, null, $outcome)] : [];
                    $response = $this->run_(function () use (&$attempts, $first) {
                        if (++$attempts > 1) {
                            return new JsonResponse([]);
                        }

                        return $first === 'throws' ? throw new \RuntimeException('x') : new JsonResponse([], 503);
                    }, ...[$this->consent(self::SCOPE, null, $outcome), ...$between, $retry, $this->scope(self::SCOPE, null, $outcome)]);
                    $this->assertSame(200, $response->getStatusCode());
                    $this->assertSame($expected, $this->outcomes);
                }
            }
        }

        public function testAConsentGateInsideAnotherVerifiesForItself(): void
        {
            $this->run_($this->answer(), $this->consent(), $this->consent(), $this->scope());
            $this->assertCount(2, $this->verifies);
            $this->fresh();
            $this->run_($this->answer(), $this->consent(), function (Request $r, \Closure $next) {
                $this->verify['consent'] = self::DENIED;
                $this->assertSame(403, $this->send($r, $this->answer(), $this->consent())->getStatusCode());

                return $next($r);
            }, $this->scope());
            $this->assertCount(3, $this->verifies, 'the outer call ended when the inner gate verified');
        }

        public function testANestedConsentGateLeavesTheOuterBindingAlone(): void
        {
            $bindings = fn (Request $r) => $r->attributes->get('agentadmit.consent_binding');
            $one = hash('sha256', 'ag_at_one');
            $this->run_(function (Request $r) use ($bindings, $one) {
                $this->send($r, function (Request $q) use ($bindings, $one) {
                    $this->assertSame([$one, $one], $bindings($q));

                    return new JsonResponse([]);
                }, $this->consent());
                $this->assertSame([$one], $bindings($r));
                $r->headers->set('Authorization', 'Bearer ag_at_two');
                try {
                    $this->send($r, fn () => throw new \RuntimeException('x'), $this->consent());
                    $this->fail('swallowed');
                } catch (\RuntimeException) {
                }
                $this->assertSame([$one], $bindings($r));

                return new JsonResponse([]);
            }, $this->consent());
        }

        public function testWhatTheRouteThrowsIsTheAppsOwn(): void
        {
            foreach ([$this->scope(), $this->scope(self::SCOPE, null, null, RequireScopeIfAgent::class), $this->presence()] as $gate) {
                foreach ([[$gate], [$this->consent(), $gate]] as $steps) {
                    $own = new AgentAdmitException('from the route', 401);
                    try {
                        $this->run_(fn () => throw $own, ...$steps);
                        $this->fail('swallowed');
                    } catch (AgentAdmitException $e) {
                        $this->assertSame($own, $e);
                    }
                }
            }
        }

        // --- the scope group -------------------------------------------------

        public static function groupAnswers(): array
        {
            return [
                [self::GRANTED, self::GRANTED, 200, 204, 1], [self::GRANTED, self::DENIED, 200, 403, 1],
                [self::GRANTED, ['granted' => 'true'], 200, 503, 1], [self::GRANTED, [], 200, 503, 1],
                [self::GRANTED, 'null', 200, 503, 1], [self::GRANTED, self::GRANTED, 302, 503, 1],
                [self::GRANTED, self::GRANTED, 500, 503, 1], [self::DENIED, self::GRANTED, 200, 403, 0],
                [null, self::GRANTED, 200, 204, 1], [null, self::DENIED, 200, 403, 1],
            ];
        }

        #[DataProvider('groupAnswers')]
        public function testANamedGroupIsAskedForAfterAnInlineGrant(?array $inline, mixed $group, int $groupStatus, int $status, int $checks): void
        {
            $GLOBALS['__agentadmit_test_config']['agentadmit.caller_consent.scope_group'] = 'money';
            $this->verify['consent'] = $inline;
            $this->group = $group;
            $this->groupStatus = $groupStatus;
            $this->assertSame($status, $this->run_($this->answer(204), $this->consent())->getStatusCode());
            $this->assertSame($checks === 1 ? [['app_user_id' => 'u1', 'caller_class' => 'external_agent', 'scope_group' => 'money']] : [], $this->checks);
        }

        public function testWithoutAGroupTheInlineGrantIsEnough(): void
        {
            foreach ([null, '', ' '] as $none) {
                $this->fresh(['agentadmit.caller_consent.scope_group' => $none]);
                $this->assertSame(204, $this->run_($this->answer(204), $this->consent())->getStatusCode());
                $this->assertSame([], $this->checks);
            }
        }

        public function testAGroupWithoutAnOwnerIsRefused(): void
        {
            $this->fresh(['agentadmit.caller_consent.scope_group' => 'money']);
            $this->verify['user_id'] = '';
            $this->assertNotSame(204, $this->run_($this->answer(204), $this->consent())->getStatusCode());
            $this->assertSame([], $this->checks);
        }

        public function testAConfirmedCallTheGroupRefusesNeverReachesTheRoute(): void
        {
            $this->fresh(['agentadmit.caller_consent.scope_group' => 'money']);
            $this->verify['action_confirmation'] = ['action_session_id' => 'a', 'consumed' => true];
            $this->group = self::DENIED;
            $response = $this->run_(fn () => $this->fail('ran'), $this->consent(self::SCOPE, null, 'report_outcome'), $this->scope());
            $this->assertSame(403, $response->getStatusCode());
            $this->assertSame([], $this->outcomes);
        }

        public function testALedgerClientOfTheAppsOwnWithoutAVerdictIsRefused(): void
        {
            $own = new class(['api_url' => 'http://127.0.0.1:3003']) extends ConsentClient {
                public function checkConsent(string $appUserId, string $callerClass, ?string $scopeGroup = null): array
                {
                    return [];
                }
            };
            foreach (['Bearer ag_at_one', 'Bearer session'] as $authorization) {
                $this->fresh(['agentadmit.caller_consent.scope_group' => 'money', 'agentadmit.caller_consent.gate_human' => true,
                    'agentadmit.caller_consent.resolve_data_owner_id' => fn () => 'u1']);
                $response = $this->send($this->call($authorization), $this->answer(), $this->consent(self::SCOPE, null, null, $own));
                $this->assertSame(503, $response->getStatusCode());
            }
        }

        // --- the credential and the class ------------------------------------

        public function testAnAgentTokenIsSeenHoweverItIsSpaced(): void
        {
            foreach (['bearer ag_at_one', 'Bearer  ag_at_one', "Bearer \t ag_at_one ", "BEARER\tag_at_one", 'Bearer ag_at_one, x', 'Bearer ag_at_one '] as $authorization) {
                foreach ([$this->consent(...), $this->scope(...), fn () => $this->scope(self::SCOPE, null, null, RequireScopeIfAgent::class),
                    fn () => $this->presence()] as $gate) {
                    $this->fresh();
                    $seen = null;
                    $this->send($this->call($authorization), function (Request $r) use (&$seen) {
                        $seen = $r->attributes->get('agentadmit.auth_type');

                        return new JsonResponse([]);
                    }, $gate());
                    $this->assertSame(['agent', ['ag_at_one']], [$seen, array_column($this->verifies, 'token')], $authorization);
                }
            }
        }

        public function testAnUnknownClassIsAPersonAndLoggedOnce(): void
        {
            foreach (['human_session', 'in_app_ai', 'robot', null] as $said) {
                $GLOBALS['__agentadmit_test_config'] = [
                    'agentadmit.caller_consent.classify_non_agent' => fn () => $said,
                    'agentadmit.caller_consent.resolve_data_owner_id' => fn () => 'u1',
                ];
                $request = $this->call('Bearer session');
                $this->assertSame(200, $this->send($request, $this->answer(), $this->consent())->getStatusCode());
                $this->assertSame($said === 'in_app_ai' ? 'in_app_ai' : 'human_session', $request->attributes->get('agentadmit.caller_class'));
                $this->assertCount(in_array($said, ['robot', null], true) ? 1 : 0, $this->logged);
            }
            $this->assertStringContainsString('classify_non_agent', $this->logged[0]);
            $this->assertStringNotContainsString('robot', $this->logged[0]);
        }
    }
}

<?php

namespace AgentAdmit;

/**
 * SDK 1.16: the app's action money option failed or gave a value the SDK
 * cannot send. The call is not sent to verify: unlike a summary, money is
 * never left out silently.
 *
 * Status 500, error code `server_error`: it is the app's own value, not the
 * agent's token. The message is one of a fixed set of sentences and holds
 * nothing from the app; an error the app's own function threw is kept on
 * {@see getAppError()} and is deliberately NOT this exception's `previous`,
 * so code that walks the previous chain never takes an exception from inside
 * the app's function (a nested AgentAdmit refusal, for example) for this
 * call's own.
 */
class ActionMoneyOptionException extends AgentAdmitException
{
    public const ERROR_CODE = 'server_error';

    /** The app's function threw. */
    public const REASON_THREW = 'threw';
    /** The value is not null, an ActionMoney, or a well-formed array. */
    public const REASON_UNUSABLE = 'unusable_value';
    /** Money was given on a call that names no scope. */
    public const REASON_NO_SCOPE = 'no_scope';

    public const MESSAGES = [
        self::REASON_THREW => 'The action money option failed, so this call was not sent for verification.',
        self::REASON_UNUSABLE => 'The action money option returned an unusable value: it must be null, or an '
            . 'amount and a currency as non-empty strings with an optional payee string.',
        self::REASON_NO_SCOPE => 'Action money was given for a call that names no scope.',
    ];

    private string $reason;
    private ?\Throwable $appError;

    public function __construct(string $reason, ?\Throwable $appError = null)
    {
        $reason = isset(self::MESSAGES[$reason]) ? $reason : self::REASON_UNUSABLE;
        parent::__construct(self::MESSAGES[$reason], 500, self::ERROR_CODE);
        $this->reason = $reason;
        $this->appError = $appError;
    }

    /** One of the REASON_* constants. */
    public function getReason(): string
    {
        return $this->reason;
    }

    /** What the app's own function threw, or null. Never sent to the agent. */
    public function getAppError(): ?\Throwable
    {
        return $this->appError;
    }
}

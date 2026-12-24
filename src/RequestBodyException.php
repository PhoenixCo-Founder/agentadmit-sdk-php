<?php

namespace AgentAdmit;

/**
 * SDK 1.16: on a route with an action summary or an action money option the
 * middleware reads the request body before the agent's token is checked (its
 * digest goes on the verify call). This is the local refusal of a body it
 * will not or cannot read. Nothing is sent to verify, no app hook is called
 * and the route handler does not run.
 *
 *  - too large: the declared Content-Length, or the body itself, is over the
 *    limit (`agentadmit.confirm_each_time.max_body_bytes`). HTTP 413
 *    `request_too_large`.
 *  - unreadable: the body stream could not be read. HTTP 400
 *    `invalid_request` on a summary-only route; HTTP 500 `server_error` on a
 *    route with an action money option, because the money could not be sent.
 */
class RequestBodyException extends AgentAdmitException
{
    public const ERROR_TOO_LARGE = 'request_too_large';
    public const ERROR_UNREADABLE = 'invalid_request';
    public const ERROR_UNREADABLE_MONEY = 'server_error';

    public static function tooLarge(int $maxBytes): self
    {
        return new self(
            'The request body is larger than the ' . $maxBytes . ' bytes this route accepts.',
            413,
            self::ERROR_TOO_LARGE
        );
    }

    public static function unreadable(bool $moneyRoute): self
    {
        return $moneyRoute
            ? new self(
                'The request body could not be read, so this call was not sent for verification.',
                500,
                self::ERROR_UNREADABLE_MONEY
            )
            : new self('The request body could not be read.', 400, self::ERROR_UNREADABLE);
    }
}

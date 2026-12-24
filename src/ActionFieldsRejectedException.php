<?php

namespace AgentAdmit;

/**
 * SDK 1.16: the hosted service refused the form of an action field the app
 * sent on the verify call: HTTP 400 `invalid_request` with an
 * `invalid_fields` list, for example an amount with the wrong number of
 * decimals for its currency. The fields are stored and shown exactly as sent,
 * so nothing is corrected: fix the value in the app.
 *
 * The agent's token was never looked at, so this is not an invalid-token or
 * a service condition. Status 500, error code `server_error`; before 1.16
 * this answer was a 502 "Verification service returned 400".
 */
class ActionFieldsRejectedException extends AgentAdmitException
{
    public const ERROR_CODE = 'server_error';

    /**
     * The names the hosted verify route can list for an action field: its own
     * three, and the action-sessions names it refuses on verify. A 400 naming
     * anything else keeps the earlier path.
     */
    public const ACTION_FIELD_NAMES = [
        'action_amount', 'action_currency', 'action_payee',
        'amount', 'currency', 'payee',
    ];

    /** @var string[] */
    private array $invalidFields;
    private ?string $description;

    /** @param string[] $invalidFields */
    public function __construct(array $invalidFields, ?string $description = null)
    {
        // The message is what a middleware answers the agent with: the fixed
        // words and the field names only. The hosted description is free
        // text and stays on getDescription() for the app.
        parent::__construct(
            'The authorization service refused action field(s) ' . implode(', ', $invalidFields),
            500,
            self::ERROR_CODE
        );
        $this->invalidFields = $invalidFields;
        $this->description = $description;
    }

    /** @return string[] The refused field names as the hosted service named them. */
    public function getInvalidFields(): array
    {
        return $this->invalidFields;
    }

    /**
     * The hosted service's description of the accepted form, or null. For
     * the app's own logs: it is not part of getMessage() and no middleware
     * passes it to the agent.
     */
    public function getDescription(): ?string
    {
        return $this->description;
    }

    /**
     * The typed error for a decoded hosted 400 body
     * `{"error":"invalid_request","invalid_fields":[...]}` whose list is
     * non-empty and names only action fields, or null for anything else (a
     * null or non-array body included).
     */
    public static function fromResponseBody(mixed $data): ?self
    {
        if (!is_array($data) || ($data['error'] ?? null) !== 'invalid_request') {
            return null;
        }
        $list = $data['invalid_fields'] ?? null;
        if (!is_array($list) || $list === [] || !array_is_list($list)) {
            return null;
        }
        foreach ($list as $name) {
            if (!is_string($name) || !in_array($name, self::ACTION_FIELD_NAMES, true)) {
                return null;
            }
        }

        return new self(
            $list,
            is_string($data['error_description'] ?? null) ? $data['error_description'] : null
        );
    }
}

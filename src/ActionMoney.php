<?php

namespace AgentAdmit;

/**
 * SDK 1.16 confirm-each-time: the amount, currency and payee of an action
 * that moves money. The SDK sends them as `action_amount`, `action_currency`
 * and `action_payee` on the verify call, exactly as given: nothing is
 * trimmed, re-cased, rounded or converted. The hosted service stores and
 * shows the characters it receives and refuses any other form with HTTP 400
 * `invalid_fields` ({@see ActionFieldsRejectedException}).
 *
 * Immutable, so the values checked are the values sent on every rate-limit
 * retry, whatever the app does with its own array afterwards.
 */
final class ActionMoney
{
    /** The only keys an action money array may hold. */
    public const KEYS = ['amount', 'currency', 'payee'];

    public readonly string $amount;
    public readonly string $currency;
    public readonly ?string $payee;

    /**
     * @throws ActionMoneyOptionException When amount or currency is empty or
     *                                    a value is not valid UTF-8.
     */
    public function __construct(string $amount, string $currency, ?string $payee = null)
    {
        if ($amount === '' || $currency === '') {
            throw new ActionMoneyOptionException(ActionMoneyOptionException::REASON_UNUSABLE);
        }
        foreach ([$amount, $currency, $payee] as $value) {
            // json_encode cannot carry invalid UTF-8: the value would be
            // dropped or changed on the wire, so it is refused here.
            if ($value !== null && !mb_check_encoding($value, 'UTF-8')) {
                throw new ActionMoneyOptionException(ActionMoneyOptionException::REASON_UNUSABLE);
            }
        }

        $this->amount = $amount;
        $this->currency = $currency;
        $this->payee = $payee;
    }

    /**
     * The one reader of an app-supplied money value. Only null means "this
     * action moves no money". An ActionMoney is returned as it is. An array
     * must hold `amount` and `currency` as non-empty strings, may hold `payee`
     * as a string or null, and may hold no other key (a misspelled key would
     * otherwise drop a value the app meant the person to sign). Anything else
     * is refused: false, a number, a string, an object, a list.
     *
     * @throws ActionMoneyOptionException
     */
    public static function from(mixed $value): ?self
    {
        if ($value === null) {
            return null;
        }
        if ($value instanceof self) {
            return $value;
        }
        if (!is_array($value) || array_diff(array_keys($value), self::KEYS) !== []) {
            throw new ActionMoneyOptionException(ActionMoneyOptionException::REASON_UNUSABLE);
        }

        $amount = $value['amount'] ?? null;
        $currency = $value['currency'] ?? null;
        $payee = $value['payee'] ?? null;
        if (!is_string($amount) || !is_string($currency) || ($payee !== null && !is_string($payee))) {
            throw new ActionMoneyOptionException(ActionMoneyOptionException::REASON_UNUSABLE);
        }

        return new self($amount, $currency, $payee);
    }

    /**
     * The verify-body members: `action_amount`, `action_currency`, and
     * `action_payee` only when there is a payee.
     *
     * @return array<string, string>
     */
    public function toVerifyFields(): array
    {
        $fields = ['action_amount' => $this->amount, 'action_currency' => $this->currency];
        if ($this->payee !== null) {
            $fields['action_payee'] = $this->payee;
        }

        return $fields;
    }
}

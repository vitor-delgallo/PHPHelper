<?php

namespace VD\PHPHelper;

/**
 * Thrown by Validator::isPasswordPwned() when the breached-password lookup gives no answer: the
 * range API could not be reached, timed out, answered with a status other than 200, or sent a body
 * that is not a range response (an HTML page from a proxy, an empty body).
 *
 * It says nothing about the password itself. The caller decides what an unanswered lookup means:
 * let the password through (fail open, so an outage of the service never blocks a sign-up) or
 * refuse it for now (fail closed). See Validator::isPasswordPwned().
 *
 * getCode() is the HTTP status of the response when one was received, 0 otherwise.
 */
final class PwnedPasswordLookupException extends \RuntimeException
{
}

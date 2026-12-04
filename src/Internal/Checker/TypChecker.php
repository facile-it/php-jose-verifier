<?php

declare(strict_types=1);

namespace Facile\JoseVerifier\Internal\Checker;

use Jose\Component\Checker\HeaderChecker;
use Jose\Component\Checker\InvalidHeaderException;

use function is_string;
use function str_starts_with;
use function strtolower;
use function substr;

/**
 * This class is a header parameter checker.
 * It checks the "typ" header parameter against an expected token type,
 * accepting both the short form ("at+jwt") and the media type form
 * ("application/at+jwt"), as per RFC 9068 §2.1.
 *
 * @internal
 */
final readonly class TypChecker implements HeaderChecker
{
    private const HEADER_NAME = 'typ';

    public function __construct(
        private string $expectedTyp,
    ) {}

    /**
     * @param mixed $value
     *
     * @throws InvalidHeaderException if the header is invalid
     */
    public function checkHeader($value): void
    {
        if (! is_string($value) || self::normalize($value) !== self::normalize($this->expectedTyp)) {
            throw new InvalidHeaderException('Invalid typ header', self::HEADER_NAME, $value);
        }
    }

    public function supportedHeader(): string
    {
        return self::HEADER_NAME;
    }

    public function protectedHeaderOnly(): bool
    {
        return false;
    }

    private static function normalize(string $typ): string
    {
        $typ = strtolower($typ);

        return str_starts_with($typ, 'application/') ? substr($typ, 12) : $typ;
    }
}

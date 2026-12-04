<?php

declare(strict_types=1);

namespace Facile\JoseVerifier\Internal\Checker;

use Jose\Component\Checker\ClaimChecker;
use Jose\Component\Checker\InvalidClaimException;

/**
 * @internal
 */
final readonly class AzpChecker implements ClaimChecker
{
    private const CLAIM_NAME = 'azp';

    public function __construct(
        private string $azp,
    ) {}

    /**
     * @param mixed $value
     *
     * @throws InvalidClaimException
     */
    public function checkClaim($value): void
    {
        if ($value !== $this->azp) {
            throw new InvalidClaimException('azp must be the client_id', self::CLAIM_NAME, $value);
        }
    }

    public function supportedClaim(): string
    {
        return self::CLAIM_NAME;
    }
}

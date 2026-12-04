<?php

declare(strict_types=1);

namespace Facile\JoseVerifier\Internal\Checker;

use Base64Url\Base64Url;
use Jose\Component\Checker\ClaimChecker;
use Jose\Component\Checker\InvalidClaimException;

use function hash;
use function in_array;
use function round;
use function sprintf;
use function str_ends_with;
use function strlen;
use function substr;

/**
 * @internal
 */
abstract class AbstractHashChecker implements ClaimChecker
{
    public function __construct(
        private readonly string $valueToCheck,
        private readonly string $alg,
    ) {}

    /**
     * OIDC Core 3.1.3.8: the hash algorithm is the one used in the JWS alg Header Parameter.
     * EdDSA/Ed25519 uses SHA-512 internally (RFC 8037). Ed448 uses SHAKE256, which is not
     * supported by hash(); "none" has no hash algorithm at all: no silent fallback.
     */
    private function getHashAlgorithm(string $alg): string
    {
        if (in_array($alg, ['EdDSA', 'Ed25519'], true)) {
            return 'sha512';
        }

        if (str_ends_with($alg, '512')) {
            return 'sha512';
        }

        if (str_ends_with($alg, '384')) {
            return 'sha384';
        }

        if (str_ends_with($alg, '256')) {
            return 'sha256';
        }

        if ('Ed448' === $alg) {
            throw new InvalidClaimException('The hash algorithm for the JWS alg Ed448 (SHAKE256) is not supported', $this->supportedClaim(), $alg);
        }

        throw new InvalidClaimException(sprintf('No hash algorithm is defined for the JWS alg %s', $alg), $this->supportedClaim(), $alg);
    }

    /**
     * @param mixed $value
     *
     * @throws InvalidClaimException
     */
    public function checkClaim($value): void
    {
        $hash = hash($this->getHashAlgorithm($this->alg), $this->valueToCheck, true);
        $generated = Base64Url::encode(substr($hash, 0, (int) round(strlen($hash) / 2)));

        if ($value !== $generated) {
            throw new InvalidClaimException(sprintf($this->supportedClaim() . ' mismatch, expected %s, got: %s', $generated, (string) $value), $this->supportedClaim(), $value);
        }
    }
}

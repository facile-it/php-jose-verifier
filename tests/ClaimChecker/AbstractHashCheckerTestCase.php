<?php

declare(strict_types=1);

namespace Facile\JoseVerifier\Test\ClaimChecker;

use Jose\Component\Checker\ClaimChecker;
use Jose\Component\Checker\InvalidClaimException;
use PHPUnit\Framework\TestCase;

use function sprintf;

abstract class AbstractHashCheckerTestCase extends TestCase
{
    protected const FOO_HASH_512 = '9_u6bgY2-JDlb7vzKD5STG-jIErimDgtYkdB0NxmODI';

    protected const FOO_HASH_384 = 'mMEf_f3VQGdrGhN8saIrKnA1DJpEFx1r';

    protected const FOO_HASH_256 = 'LCa0a2j_xo_5m0U8HTBBNA';

    abstract protected function getSupportedClaim(): string;

    abstract protected function getChecker(string $alg): ClaimChecker;

    public function testSupportedClaim(): void
    {
        self::assertSame($this->getSupportedClaim(), $this->getChecker('RS256')->supportedClaim());
    }

    public function testCheckClaimWith512(): void
    {
        $this->getChecker('RS512')->checkClaim(static::FOO_HASH_512);

        self::assertTrue(true);
    }

    public function testCheckClaimWith384(): void
    {
        $this->getChecker('RS384')->checkClaim(static::FOO_HASH_384);

        self::assertTrue(true);
    }

    public function testCheckClaimWith256(): void
    {
        $this->getChecker('RS256')->checkClaim(static::FOO_HASH_256);

        self::assertTrue(true);
    }

    public function testCheckClaimWithWrongValue(): void
    {
        $this->expectException(InvalidClaimException::class);
        $this->expectExceptionMessageMatches(sprintf('/%s mismatch/', $this->getSupportedClaim()));
        $this->getChecker('RS256')->checkClaim('bar');

        self::assertTrue(true);
    }

    /**
     * EdDSA/Ed25519 uses SHA-512 (RFC 8037).
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('edDsaAlgProvider')]
    public function testCheckClaimWithEdDsa(string $alg): void
    {
        $this->getChecker($alg)->checkClaim(static::FOO_HASH_512);

        self::assertTrue(true);
    }

    public static function edDsaAlgProvider(): iterable
    {
        yield 'EdDSA' => ['EdDSA'];
        yield 'Ed25519' => ['Ed25519'];
    }

    /**
     * Algs without a defined hash (none) or unsupported (Ed448/SHAKE256) must not
     * fall back to a wrong hash silently.
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('unsupportedAlgProvider')]
    public function testCheckClaimFailsWithUnsupportedAlg(string $alg): void
    {
        $this->expectException(InvalidClaimException::class);
        $this->expectExceptionMessageMatches('/No hash algorithm is defined/');

        $this->getChecker($alg)->checkClaim(static::FOO_HASH_256);
    }

    public static function unsupportedAlgProvider(): iterable
    {
        yield 'none' => ['none'];
        yield 'unknown' => ['FOO'];
    }

    public function testCheckClaimFailsWithEd448AsShake256IsUnsupported(): void
    {
        $this->expectException(InvalidClaimException::class);
        $this->expectExceptionMessageMatches('/SHAKE256.*not supported/');

        $this->getChecker('Ed448')->checkClaim(static::FOO_HASH_256);
    }
}

<?php

declare(strict_types=1);

namespace Facile\JoseVerifier\Test;

use Base64Url\Base64Url;
use Facile\JoseVerifier\AbstractTokenVerifier;
use Facile\JoseVerifier\Decrypter\TokenDecrypterInterface;
use Facile\JoseVerifier\Exception\InvalidTokenException;
use Facile\JoseVerifier\JWK\JwksProviderInterface;
use Facile\JoseVerifier\JWK\MemoryJwksProvider;
use Jose\Component\Checker\InvalidHeaderException;
use Jose\Component\KeyManagement\JWKFactory;
use PHPUnit\Framework\Attributes\DataProvider;
use Prophecy\PhpUnit\ProphecyTrait;
use Throwable;

use function explode;
use function hash_hmac;
use function json_encode;
use function time;

abstract class AbstractTokenVerifierTestCase extends AbstractJwtTestCase
{
    use ProphecyTrait;

    protected bool $authTimeRequired = false;

    protected ?string $expectedAlg = null;

    protected ?string $expectedAzp = null;

    protected ?string $clientSecret = null;

    protected ?JwksProviderInterface $jwksProvider = null;

    protected ?TokenDecrypterInterface $tokenDecrypter = null;

    protected function setUp(): void
    {
        $this->authTimeRequired = false;
        $this->expectedAlg = null;
        $this->expectedAzp = null;
        $this->clientSecret = null;
        $this->jwksProvider = null;
        $this->tokenDecrypter = null;
    }

    abstract protected function buildVerifier(): AbstractTokenVerifier;

    public function testShouldReloadJwksWhenKidNotFound(): void
    {
        $jwk1 = JWKFactory::createRSAKey(2_048, [
            'alg' => 'RS256',
            'use' => 'sig',
            'kid' => 'kid1',
        ]);
        $jwk2 = JWKFactory::createRSAKey(2_048, [
            'alg' => 'RS256',
            'use' => 'sig',
            'kid' => 'kid2',
        ]);
        $payload = [
            'iss' => 'https://issuer.com',
            'sub' => 'client-id',
            'aud' => 'client-id',
            'exp' => time() + 600,
            'iat' => time(),
            'auth_time' => time() - 100,
        ];
        $token = $this->createSignedToken($payload, [
            'alg' => 'RS256',
            'kid' => 'kid2',
        ], $jwk2);

        $jwks = ['keys' => [
            $jwk1->toPublic()->all(),
        ]];

        $jwks2 = ['keys' => [
            $jwk1->toPublic()->all(),
            $jwk2->toPublic()->all(),
        ]];

        $jwksProvider = $this->prophesize(JwksProviderInterface::class);
        $jwksProvider->getJwks()->shouldBeCalled()->willReturn($jwks);
        $jwksProvider->reload()->shouldBeCalled()->will(function () use ($jwksProvider, $jwks2) {
            $jwksProvider->getJwks()->shouldBeCalled()->willReturn($jwks2);

            return $jwksProvider->reveal();
        });

        $this->authTimeRequired = true;
        $this->expectedAlg = 'RS256';
        $this->jwksProvider = $jwksProvider->reveal();

        $result = $this->buildVerifier()
            ->withNonce('nonce')
            ->verify($token);

        self::assertSame($payload, $result);
    }

    public function testShouldUseDecrypter(): void
    {
        $decrypter = $this->prophesize(TokenDecrypterInterface::class);

        $jwk = JWKFactory::createRSAKey(2_048, [
            'alg' => 'RS256',
            'use' => 'sig',
        ]);
        $payload = [
            'iss' => 'https://issuer.com',
            'sub' => 'client-id',
            'aud' => 'client-id',
            'exp' => time() + 600,
            'iat' => time(),
            'auth_time' => time() - 100,
        ];
        $token = $this->createSignedToken($payload, [
            'alg' => 'RS256',
        ], $jwk);

        $jwks = ['keys' => [
            $jwk->toPublic()->all(),
        ]];

        $decrypter->decrypt('foo')->shouldBeCalled()->willReturn($token);

        $this->authTimeRequired = true;
        $this->expectedAlg = 'RS256';
        $this->jwksProvider = new MemoryJwksProvider($jwks);
        $this->tokenDecrypter = $decrypter->reveal();

        $result = $this->buildVerifier()->verify('foo');

        self::assertSame($payload, $result);
    }

    public function testShouldFailValidateSignatureOnNoKidFound(): void
    {
        $this->expectException(InvalidTokenException::class);
        $this->expectExceptionMessage('Unable to find the jwk with the provided kid: kid2');

        $jwk1 = JWKFactory::createRSAKey(2_048, [
            'alg' => 'RS256',
            'use' => 'sig',
            'kid' => 'kid1',
        ]);
        $payload = [
            'iss' => 'https://issuer.com',
            'sub' => 'client-id',
            'aud' => 'client-id',
            'exp' => time() + 600,
            'iat' => time(),
            'auth_time' => time() - 100,
        ];
        $token = $this->createSignedToken($payload, [
            'alg' => 'RS256',
            'kid' => 'kid2',
        ], $jwk1);

        $jwks = ['keys' => [
            $jwk1->toPublic()->all(),
        ]];

        $this->authTimeRequired = true;
        $this->expectedAlg = 'RS256';
        $this->jwksProvider = new MemoryJwksProvider($jwks);

        $this->buildVerifier()->verify($token);
    }

    /**
     * @return iterable<string, array{?string, array<string, string>}>
     */
    public static function unsecuredTokenProvider(): iterable
    {
        foreach ([null, 'RS256'] as $expectedAlg) {
            foreach (['no kid' => [], 'with kid' => ['kid' => 'k1']] as $label => $header) {
                yield 'expectedAlg=' . ($expectedAlg ?? 'null') . ', ' . $label => [$expectedAlg, $header];
            }
        }
    }

    /**
     * @param array<string, string> $header
     */
    #[DataProvider('unsecuredTokenProvider')]
    public function testShouldRejectUnsecuredToken(?string $expectedAlg, array $header): void
    {
        $jwk = JWKFactory::createRSAKey(2_048, ['use' => 'sig', 'kid' => 'k1']);
        $token = $this->createUnsecuredToken([
            'iss' => 'https://issuer.com',
            'sub' => 'client-id',
            'aud' => 'client-id',
            'exp' => time() + 600,
            'iat' => time(),
        ], $header);

        $this->expectedAlg = $expectedAlg;
        $this->jwksProvider = new MemoryJwksProvider(['keys' => [$jwk->toPublic()->all()]]);

        try {
            $this->buildVerifier()->verify($token);
        } catch (InvalidTokenException|InvalidHeaderException) {
            $this->addToAssertionCount(1);

            return;
        }

        self::fail('Unsecured token was accepted');
    }

    public function testShouldRejectUnsecuredTokenReturnedByDecrypter(): void
    {
        $jwk = JWKFactory::createRSAKey(2_048, ['use' => 'sig']);
        $token = $this->createUnsecuredToken([
            'iss' => 'https://issuer.com',
            'sub' => 'client-id',
            'aud' => 'client-id',
            'exp' => time() + 600,
            'iat' => time(),
        ]);

        $decrypter = $this->prophesize(TokenDecrypterInterface::class);
        $decrypter->decrypt('foo')->shouldBeCalled()->willReturn($token);

        $this->jwksProvider = new MemoryJwksProvider(['keys' => [$jwk->toPublic()->all()]]);
        $this->tokenDecrypter = $decrypter->reveal();

        $this->expectException(InvalidTokenException::class);

        $this->buildVerifier()->verify('foo');
    }

    /**
     * @return array<string, mixed>
     */
    private function securityPayload(): array
    {
        return [
            'iss' => 'https://issuer.com',
            'sub' => 'client-id',
            'aud' => 'client-id',
            'exp' => time() + 600,
            'iat' => time(),
        ];
    }

    private function assertTokenRejected(string $token): void
    {
        try {
            $claims = $this->buildVerifier()->verify($token);
        } catch (Throwable) {
            $this->addToAssertionCount(1);

            return;
        }

        self::fail('Token has been accepted, claims: ' . json_encode($claims));
    }

    private function createHs256Token(array $payload, string $secret, array $header = []): string
    {
        $input = Base64Url::encode((string) json_encode($header + ['alg' => 'HS256', 'typ' => 'JWT']))
            . '.' . Base64Url::encode((string) json_encode($payload));

        return $input . '.' . Base64Url::encode(hash_hmac('sha256', $input, $secret, true));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function noneAlgVariantsProvider(): iterable
    {
        foreach (['none', 'None', 'NONE', 'nOnE', ' none', 'none ', 'none\0'] as $alg) {
            yield 'alg=' . json_encode($alg) => [$alg];
        }
    }

    #[DataProvider('noneAlgVariantsProvider')]
    public function testSecurityShouldRejectNoneAlgVariants(string $alg): void
    {
        $jwk = JWKFactory::createRSAKey(2_048, ['use' => 'sig']);
        $this->jwksProvider = new MemoryJwksProvider(['keys' => [$jwk->toPublic()->all()]]);

        $this->assertTokenRejected($this->createUnsecuredToken($this->securityPayload(), ['alg' => $alg]));
    }

    public function testSecurityShouldRejectUnsecuredTokenWhenClientSecretIsConfigured(): void
    {
        $this->clientSecret = 'a-very-long-client-secret-0123456789';

        $this->assertTokenRejected($this->createUnsecuredToken($this->securityPayload()));
    }

    public function testSecurityShouldRejectUnsecuredTokenWithEmptyJwks(): void
    {
        $this->jwksProvider = new MemoryJwksProvider(['keys' => []]);

        $this->assertTokenRejected($this->createUnsecuredToken($this->securityPayload()));
    }

    public function testSecurityShouldRejectStrippedSignature(): void
    {
        $jwk = JWKFactory::createRSAKey(2_048, ['alg' => 'RS256', 'use' => 'sig']);
        $this->jwksProvider = new MemoryJwksProvider(['keys' => [$jwk->toPublic()->all()]]);
        $this->expectedAlg = 'RS256';

        $token = $this->createSignedToken($this->securityPayload(), ['alg' => 'RS256'], $jwk);
        [$header, $payload] = explode('.', $token);

        $this->assertTokenRejected($header . '.' . $payload . '.');
    }

    public function testSecurityShouldRejectTamperedPayload(): void
    {
        $jwk = JWKFactory::createRSAKey(2_048, ['alg' => 'RS256', 'use' => 'sig']);
        $this->jwksProvider = new MemoryJwksProvider(['keys' => [$jwk->toPublic()->all()]]);
        $this->expectedAlg = 'RS256';

        $token = $this->createSignedToken($this->securityPayload(), ['alg' => 'RS256'], $jwk);
        [$header, , $signature] = explode('.', $token);
        $forged = Base64Url::encode((string) json_encode(['sub' => 'victim-admin'] + $this->securityPayload()));

        $this->assertTokenRejected($header . '.' . $forged . '.' . $signature);
    }

    public function testSecurityShouldRejectRsaTokenRewrittenAsNoneKeepingSignature(): void
    {
        $jwk = JWKFactory::createRSAKey(2_048, ['use' => 'sig']);
        $this->jwksProvider = new MemoryJwksProvider(['keys' => [$jwk->toPublic()->all()]]);

        $token = $this->createSignedToken($this->securityPayload(), ['alg' => 'RS256'], $jwk);
        [, $payload, $signature] = explode('.', $token);
        $header = Base64Url::encode((string) json_encode(['alg' => 'none', 'typ' => 'JWT']));

        $this->assertTokenRejected($header . '.' . $payload . '.' . $signature);
    }

    public function testSecurityShouldRejectHmacTokenSignedWithPublicKeyMaterial(): void
    {
        $jwk = JWKFactory::createRSAKey(2_048, ['use' => 'sig']);
        $public = $jwk->toPublic();
        $this->jwksProvider = new MemoryJwksProvider(['keys' => [$public->all()]]);
        $this->clientSecret = 'a-very-long-client-secret-0123456789';

        foreach ([(string) json_encode($public->all()), (string) $public->get('n')] as $secret) {
            $this->assertTokenRejected($this->createHs256Token($this->securityPayload(), $secret));
        }
    }

    public function testSecurityShouldRejectHmacTokenWithoutClientSecret(): void
    {
        $this->clientSecret = null;

        $this->assertTokenRejected($this->createHs256Token($this->securityPayload(), ''));
    }

    public function testSecurityShouldRejectHmacTokenSignedWithEmptyClientSecret(): void
    {
        $this->clientSecret = '';

        $this->assertTokenRejected($this->createHs256Token($this->securityPayload(), ''));
    }

    public function testSecurityShouldRejectHmacTokenWhenRs256IsExpected(): void
    {
        $this->clientSecret = 'a-very-long-client-secret-0123456789';
        $this->expectedAlg = 'RS256';

        $this->assertTokenRejected($this->createHs256Token($this->securityPayload(), $this->clientSecret));
    }

    public function testSecurityShouldRejectKeyNotIntendedForSignatures(): void
    {
        $jwk = JWKFactory::createRSAKey(2_048);
        $this->jwksProvider = new MemoryJwksProvider(['keys' => [['use' => 'enc'] + $jwk->toPublic()->all()]]);

        $token = $this->createSignedToken($this->securityPayload(), ['alg' => 'RS256'], $jwk);

        $this->assertTokenRejected($token);
    }

    public function testSecurityShouldRejectKeyBoundToDifferentAlgorithm(): void
    {
        $jwk = JWKFactory::createRSAKey(2_048);
        $this->jwksProvider = new MemoryJwksProvider(['keys' => [['alg' => 'RS512', 'use' => 'sig'] + $jwk->toPublic()->all()]]);

        $token = $this->createSignedToken($this->securityPayload(), ['alg' => 'RS256'], $jwk);

        $this->assertTokenRejected($token);
    }

    /**
     * RFC 7515 section 4.1.11: a recipient that does not understand a "crit" extension MUST reject the JWS.
     */
    public function testSecurityShouldRejectUnknownCriticalHeader(): void
    {
        $jwk = JWKFactory::createRSAKey(2_048, ['alg' => 'RS256', 'use' => 'sig']);
        $this->jwksProvider = new MemoryJwksProvider(['keys' => [$jwk->toPublic()->all()]]);
        $this->expectedAlg = 'RS256';

        $token = $this->createSignedToken($this->securityPayload(), [
            'alg' => 'RS256',
            'crit' => ['https://example.com/unknown-extension'],
            'https://example.com/unknown-extension' => true,
        ], $jwk);

        $this->assertTokenRejected($token);
    }

    public function testSecurityShouldRejectUnsecuredTokenWithCritHeader(): void
    {
        $this->assertTokenRejected($this->createUnsecuredToken($this->securityPayload(), ['crit' => ['exp']]));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function edDsaAlgorithmsProvider(): iterable
    {
        yield 'Ed25519' => ['Ed25519', 'Ed25519'];
        yield 'legacy EdDSA' => ['EdDSA', 'Ed25519'];
    }

    #[DataProvider('edDsaAlgorithmsProvider')]
    public function testShouldValidateEdDsaToken(string $alg, string $curve): void
    {
        $jwk = JWKFactory::createOKPKey($curve, ['use' => 'sig']);
        $payload = $this->securityPayload();

        $this->expectedAlg = $alg;
        $this->jwksProvider = new MemoryJwksProvider(['keys' => [$jwk->toPublic()->all()]]);

        self::assertSame($payload, $this->buildVerifier()->verify($this->createEdDsaToken($payload, $alg, $jwk)));
    }

    /**
     * OIDC Core 3.1.3.7 / RFC 7519 section 6: an Unsecured JWS is valid when the client explicitly asked for "none".
     */
    public function testSecurityUnsecuredTokenShouldBeAcceptedOnlyWhenExplicitlyExpected(): void
    {
        $payload = $this->securityPayload();
        $jwk = JWKFactory::createRSAKey(2_048, ['alg' => 'RS256', 'use' => 'sig']);
        $this->expectedAlg = 'none';
        $this->jwksProvider = new MemoryJwksProvider(['keys' => [$jwk->toPublic()->all()]]);

        self::assertSame($payload, $this->buildVerifier()->verify($this->createUnsecuredToken($payload)));
    }

    public function testSecurityUnsecuredTokenShouldBeRejectedWhenSignedAlgIsExpected(): void
    {
        $this->expectedAlg = 'RS256';
        $this->jwksProvider = new MemoryJwksProvider(['keys' => []]);

        $this->assertTokenRejected($this->createUnsecuredToken($this->securityPayload()));
    }

    public function testSecuritySignedTokenShouldBeRejectedWhenNoneIsExpected(): void
    {
        $jwk = JWKFactory::createRSAKey(2_048, ['alg' => 'RS256', 'use' => 'sig']);
        $this->expectedAlg = 'none';
        $this->jwksProvider = new MemoryJwksProvider(['keys' => [$jwk->toPublic()->all()]]);

        $this->assertTokenRejected($this->createSignedToken($this->securityPayload(), ['alg' => 'RS256'], $jwk));
    }

    public function testFailWithInvalidJWT(): void
    {
        $this->expectException(InvalidTokenException::class);
        $this->expectExceptionMessage('Invalid JWT provided');

        $jwk = JWKFactory::createRSAKey(2_048, ['alg' => 'RS256', 'use' => 'sig']);
        $jwks = ['keys' => [$jwk->toPublic()->all()]];

        $this->jwksProvider = new MemoryJwksProvider($jwks);

        $this->buildVerifier()->verify('');
    }

    public function testFailWithInvalidJWTPayload(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        $jwk = JWKFactory::createRSAKey(2_048, ['alg' => 'RS256', 'use' => 'sig']);
        $token = $this->createRawSignedToken('foo', [
            'alg' => 'RS256',
        ], $jwk);

        $jwks = ['keys' => [$jwk->toPublic()->all()]];

        $this->jwksProvider = new MemoryJwksProvider($jwks);

        $this->buildVerifier()->verify($token);
    }
}

<?php

declare(strict_types=1);

namespace Facile\JoseVerifier\Test;

use Facile\JoseVerifier\Builder\AbstractTokenVerifierBuilder;
use Facile\JoseVerifier\JWK\JwksProviderInterface;
use Facile\JoseVerifier\JWK\MemoryJwksProvider;
use Facile\JoseVerifier\JWK\RemoteJwksProvider;
use PHPUnit\Framework\TestCase;
use ReflectionClass;

abstract class AbstractVerifierBuilderTestCase extends TestCase
{
    abstract protected function getBuilder(array $issuerMetadata, array $clientMetadata): AbstractTokenVerifierBuilder;

    abstract protected function getExpectedVerifierClass(): string;

    /**
     * @return mixed
     */
    protected function getPropertyValue(object $instance, string $propertyName)
    {
        $reflectionClass = new ReflectionClass($instance::class);
        $property = $reflectionClass->getProperty($propertyName);

        return $property->getValue($instance);
    }

    public function testShouldBuildWithMinimalInfo(): void
    {
        $issuerMetadata = [
            'issuer' => 'https://issuer',
        ];
        $clientMetadata = [
            'client_id' => 'client-id',
        ];

        $builder = $this->getBuilder($issuerMetadata, $clientMetadata);

        $verifier = $builder->build();

        $this->assertInstanceOf($this->getExpectedVerifierClass(), $verifier);
        $this->assertSame('client-id', $this->getPropertyValue($verifier, 'clientId'));
        $this->assertSame('https://issuer', $this->getPropertyValue($verifier, 'issuer'));

        /** @var JwksProviderInterface $jwksProvider */
        $jwksProvider = $this->getPropertyValue($verifier, 'jwksProvider');
        $this->assertInstanceOf(MemoryJwksProvider::class, $jwksProvider);
        $this->assertSame(['keys' => []], $jwksProvider->getJwks());
    }

    public function testShouldBuildWithProvidedJwks(): void
    {
        $issuerJwks = ['keys' => [['foo' => 'bar']]];
        $issuerMetadata = [
            'issuer' => 'https://issuer',
        ];
        $clientMetadata = [
            'client_id' => 'client-id',
            'jwks' => $issuerJwks,
        ];

        $builder = $this->getBuilder($issuerMetadata, $clientMetadata)
            ->withJwksProvider(new MemoryJwksProvider($issuerJwks));

        $verifier = $builder->build();

        $this->assertInstanceOf($this->getExpectedVerifierClass(), $verifier);
        $this->assertSame('client-id', $this->getPropertyValue($verifier, 'clientId'));
        $this->assertSame('https://issuer', $this->getPropertyValue($verifier, 'issuer'));
        $this->assertSame($this->getDefaultExpectedAlg(), $this->getPropertyValue($verifier, 'expectedAlg'));

        /** @var JwksProviderInterface $jwksProvider */
        $jwksProvider = $this->getPropertyValue($verifier, 'jwksProvider');
        $this->assertInstanceOf(MemoryJwksProvider::class, $jwksProvider);
        $this->assertSame($issuerJwks, $jwksProvider->getJwks());
    }

    public function testShouldBuildWithExpectedTyp(): void
    {
        $builder = $this->getBuilder(
            ['issuer' => 'https://issuer'],
            ['client_id' => 'client-id'],
        );

        $newBuilder = $builder->withExpectedTyp('at+jwt');

        $this->assertNotSame($builder, $newBuilder);
        $this->assertNull($this->getPropertyValue($builder, 'expectedTyp'));
        $this->assertSame('at+jwt', $this->getPropertyValue($newBuilder, 'expectedTyp'));

        $verifier = $newBuilder->build();

        $this->assertSame('at+jwt', $this->getPropertyValue($verifier, 'expectedTyp'));
    }

    protected function getDefaultExpectedAlg(): ?string
    {
        return null;
    }

    public function testShouldBuildWithCompleteInfo(): void
    {
        $issuerJwks = ['keys' => [['foo' => 'bar']]];
        $issuerMetadata = [
            'issuer' => 'https://issuer',
            'jwks_uri' => 'https://jwks_uri',
        ];
        $clientMetadata = [
            'client_id' => 'client-id',
            'client_secret' => 'foo',
            'require_auth_time' => true,
            'jwks' => $issuerJwks,
        ];

        $builder = $this->getBuilder($issuerMetadata, $clientMetadata)
            ->withClockTolerance(6)
            ->withAadIssValidation(true)
            ->withAadAllowedTenants(['tenant-a', 'tenant-b']);

        $verifier = $builder->build();

        $this->assertInstanceOf($this->getExpectedVerifierClass(), $verifier);
        $this->assertSame('client-id', $this->getPropertyValue($verifier, 'clientId'));
        $this->assertSame('https://issuer', $this->getPropertyValue($verifier, 'issuer'));
        $this->assertSame('foo', $this->getPropertyValue($verifier, 'clientSecret'));
        $this->assertTrue($this->getPropertyValue($verifier, 'authTimeRequired'));
        $this->assertSame(6, $this->getPropertyValue($verifier, 'clockTolerance'));
        $this->assertTrue($this->getPropertyValue($verifier, 'aadIssValidation'));
        $this->assertSame(['tenant-a', 'tenant-b'], $this->getPropertyValue($verifier, 'allowedTenants'));

        /** @var JwksProviderInterface $jwksProvider */
        $jwksProvider = $this->getPropertyValue($verifier, 'jwksProvider');
        $this->assertInstanceOf(RemoteJwksProvider::class, $jwksProvider);
        $this->assertSame('https://jwks_uri', $this->getPropertyValue($jwksProvider, 'uri'));
    }
}

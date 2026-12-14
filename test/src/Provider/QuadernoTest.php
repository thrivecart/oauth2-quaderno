<?php

namespace marcfowler\OAuth2\Client\Test\Provider;

use GuzzleHttp\Psr7\Response;
use League\OAuth2\Client\Provider\Exception\IdentityProviderException;
use marcfowler\OAuth2\Client\Provider\Quaderno;
use PHPUnit\Framework\TestCase;

class QuadernoTest extends TestCase
{
    /**
     * @dataProvider errorResponses
     */
    public function testErrorResponseThrowsIdentityProviderException(int $status, string $body, string $expectedMessage, array $headers = []): void
    {
        try {
            $this->checkResponse(new Response($status, $headers, $body));
            self::fail('Expected IdentityProviderException');
        } catch (IdentityProviderException $e) {
            self::assertSame($expectedMessage, $e->getMessage());
            self::assertSame($status, $e->getCode());
        }
    }

    public static function errorResponses(): array
    {
        return [
            'non-JSON 4xx' => [403, '<html>Forbidden by proxy</html>', 'Forbidden'],
            'non-JSON 500' => [500, '<html>Internal Server Error</html>', 'Internal Server Error'],
            'non-JSON 502' => [502, '<html>Bad Gateway</html>', 'Bad Gateway'],
            'HTML body with JSON content type' => [502, '<html>Bad Gateway</html>', 'Bad Gateway', ['Content-Type' => 'application/json']],
            'non-JSON 503' => [503, 'upstream unavailable', 'Service Unavailable'],
            'empty body' => [404, '', 'Not Found'],
            'JSON scalar' => [400, '"oops"', 'Bad Request'],
            'JSON error' => [401, '{"error":"invalid_token"}', 'invalid_token'],
            'JSON error not a string' => [400, '{"error":{"code":1}}', 'Bad Request'],
            'JSON errors with string values' => [422, '{"errors":{"email":"is invalid"}}', 'email: is invalid'],
            'JSON errors with array values' => [422, '{"errors":{"country":["is blank","is invalid"]}}', 'country: is blank, is invalid'],
            'JSON errors empty' => [422, '{"errors":{}}', 'Unprocessable Entity'],
        ];
    }

    public function testMalformedJsonSuccessStillThrowsUnexpectedValueException(): void
    {
        $this->expectException(\UnexpectedValueException::class);

        $this->checkResponse(new Response(200, ['Content-Type' => 'application/json'], '<html>ok</html>'));
    }

    public function testSuccessResponseDoesNotThrow(): void
    {
        $this->checkResponse(new Response(200, [], '<html>ok</html>'));

        $this->addToAssertionCount(1);
    }

    private function checkResponse(Response $response): void
    {
        $provider = new class extends Quaderno {
            public function check(Response $response): void
            {
                $this->checkResponse($response, $this->parseResponse($response));
            }
        };

        $provider->check($response);
    }
}

<?php

declare(strict_types=1);

namespace Iberfacil\EidasCertAuth\Tests\Unit;

use DOMDocument;
use DOMElement;
use DOMXPath;
use Iberfacil\EidasCertAuth\Exceptions\TrustListRejected;
use Iberfacil\EidasCertAuth\Tests\Support\SignedLists;
use Iberfacil\EidasCertAuth\Tests\Support\TestPki;
use Iberfacil\EidasCertAuth\Trust\XmlSignatureVerifier;
use PHPUnit\Framework\TestCase;

final class SignedListTamperTest extends TestCase
{
    public function testValidSignedListIsAccepted(): void
    {
        $signed = self::signedList();

        $document = (new XmlSignatureVerifier())->verify($signed['xml'], $signed['pins']);

        self::assertSame('Prueba TSP', $document->getElementsByTagNameNS('http://uri.etsi.org/02231/v2#', 'Name')->item(0)?->textContent);
    }

    public function testListWithChangedTspNameIsRejected(): void
    {
        $signed = self::signedList();
        $tampered = str_replace('Prueba TSP', 'Otra TSP', $signed['xml'], $replacements);
        self::assertSame(1, $replacements);

        $this->expectException(TrustListRejected::class);
        (new XmlSignatureVerifier())->verify($tampered, $signed['pins']);
    }

    public function testListWithAlteredSignatureValueIsRejected(): void
    {
        $signed = self::signedList();
        $document = new DOMDocument();
        self::assertTrue($document->loadXML($signed['xml'], LIBXML_NONET));
        $xpath = new DOMXPath($document);
        $xpath->registerNamespace('ds', 'http://www.w3.org/2000/09/xmldsig#');
        $signatureValues = $xpath->query('//ds:SignatureValue');
        self::assertNotFalse($signatureValues);
        $signatureValue = $signatureValues->item(0);
        self::assertInstanceOf(DOMElement::class, $signatureValue);
        $bytes = base64_decode($signatureValue->textContent, true);
        self::assertNotFalse($bytes);
        self::assertNotSame('', $bytes);
        $last = strlen($bytes) - 1;
        $bytes[$last] = chr(ord($bytes[$last]) ^ 1);
        $signatureValue->nodeValue = base64_encode($bytes);
        $tampered = $document->saveXML();
        self::assertNotFalse($tampered);

        $this->expectException(TrustListRejected::class);
        (new XmlSignatureVerifier())->verify($tampered, $signed['pins']);
    }

    /** @return array{xml: string, pins: list<string>} */
    private static function signedList(): array
    {
        $pki = new TestPki();
        $signer = $pki->issue(['CN' => 'Signer']);
        $ca = $pki->issue(['CN' => 'CA'], profile: 'ca');
        $xml = SignedLists::tsl('ES', [$ca['pem']]);
        $xml = str_replace(
            '<TrustServiceProvider><TSPServices>',
            '<TrustServiceProvider><TSPInformation><TSPName><Name xml:lang="en">Prueba TSP</Name></TSPName></TSPInformation><TSPServices>',
            $xml,
            $replacements,
        );
        self::assertSame(1, $replacements);

        return [
            'xml' => SignedLists::sign($xml, $signer),
            'pins' => [hash('sha256', TestPki::der($signer['pem']))],
        ];
    }
}

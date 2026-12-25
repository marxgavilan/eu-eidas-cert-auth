<?php

declare(strict_types=1);

namespace Iberfacil\EidasCertAuth\Tests\Unit;

use Iberfacil\EidasCertAuth\Certificate\QualificationCriteria;
use Iberfacil\EidasCertAuth\Tests\Support\TestPki;
use PHPUnit\Framework\TestCase;

final class QualificationCriteriaTest extends TestCase
{
    public function testNestedAndNoneCriteriaApplyOnlyToMatchingCertificates(): void
    {
        $pem = (new TestPki())->issue(['CN' => 'Citizen'], profile: 'client')['pem'];
        $wrap = static fn(string $criteria): string => '<root xmlns:sie="http://uri.etsi.org/TrstSvc/SvcInfoExt/eSigDir-1999-93-EC-TrustedList/#">' . $criteria . '</root>';
        $digitalSignature = '<sie:KeyUsage><sie:KeyUsageBit name="digitalSignature">true</sie:KeyUsageBit></sie:KeyUsage>';
        $keyEncipherment = '<sie:KeyUsage><sie:KeyUsageBit name="keyEncipherment">true</sie:KeyUsageBit></sie:KeyUsage>';
        self::assertTrue(QualificationCriteria::excludes($pem, [$wrap('<sie:CriteriaList assert="atLeastOne"><sie:CriteriaList assert="all">' . $digitalSignature . '</sie:CriteriaList>' . $keyEncipherment . '</sie:CriteriaList>')]));
        self::assertFalse(QualificationCriteria::excludes($pem, [$wrap('<sie:CriteriaList assert="none">' . $digitalSignature . '</sie:CriteriaList>')]));
        self::assertTrue(QualificationCriteria::excludes($pem, [$wrap('<sie:CriteriaList assert="none">' . $keyEncipherment . '</sie:CriteriaList>')]));
        self::assertTrue(QualificationCriteria::excludes($pem, [$wrap('<sie:CriteriaList assert="none"><sie:otherCriteriaList/></sie:CriteriaList>')]));
    }

    public function testPolicySetSupportsBareAndUrnOidIdentifiersAndFailsClosedOnUnsupportedFormats(): void
    {
        $pki = new TestPki();
        $qualified = $pki->issue(['CN' => 'Qualified'], profile: 'client', certificatePolicies: '1.3.6.1.4.1.5734.1.1')['pem'];
        $excluded = $pki->issue(['CN' => 'Excluded'], profile: 'client', certificatePolicies: '1.3.6.1.4.1.13177.10.1.5.1')['pem'];
        $both = $pki->issue(['CN' => 'Both'], profile: 'client', certificatePolicies: '1.3.6.1.4.1.5734.1.1,1.3.6.1.4.1.13177.10.1.5.1')['pem'];
        $cpsOnly = $pki->issue(['CN' => 'Cps'], profile: 'client', certificatePolicies: '@policy_with_cps')['pem'];
        $withoutPolicies = $pki->issue(['CN' => 'NoPolicies'], profile: 'client')['pem'];

        $wrap = static fn(string $criteria): string => '<root xmlns:sie="http://uri.etsi.org/TrstSvc/SvcInfoExt/eSigDir-1999-93-EC-TrustedList/#" xmlns:xades="http://uri.etsi.org/01903/v1.3.2#">' . $criteria . '</root>';

        $bareRule = $wrap('<sie:CriteriaList assert="atLeastOne"><sie:PolicySet><sie:PolicyIdentifier><xades:Identifier>1.3.6.1.4.1.13177.10.1.5.1</xades:Identifier></sie:PolicyIdentifier></sie:PolicySet></sie:CriteriaList>');
        $urnRule = $wrap('<sie:CriteriaList assert="atLeastOne"><sie:PolicySet><sie:PolicyIdentifier><xades:Identifier Qualifier="OIDAsURN">urn:oid:1.3.6.1.4.1.13177.10.1.5.1</xades:Identifier><xades:Description>Non-qualified policy</xades:Description></sie:PolicyIdentifier></sie:PolicySet></sie:CriteriaList>');
        $upperUrnRule = $wrap('<sie:CriteriaList assert="atLeastOne"><sie:PolicySet><sie:PolicyIdentifier><xades:Identifier Qualifier="OIDAsURN">URN:OID:1.3.6.1.4.1.13177.10.1.5.1</xades:Identifier></sie:PolicyIdentifier></sie:PolicySet></sie:CriteriaList>');
        $unqualifiedUrnRule = $wrap('<sie:CriteriaList assert="atLeastOne"><sie:PolicySet><sie:PolicyIdentifier><xades:Identifier>urn:oid:1.3.6.1.4.1.13177.10.1.5.1</xades:Identifier></sie:PolicyIdentifier></sie:PolicySet></sie:CriteriaList>');

        foreach ([$bareRule, $urnRule, $upperUrnRule, $unqualifiedUrnRule] as $rule) {
            self::assertFalse(QualificationCriteria::excludes($qualified, [$rule]));
            self::assertTrue(QualificationCriteria::excludes($excluded, [$rule]));
            self::assertTrue(QualificationCriteria::excludes($both, [$rule]));
            self::assertFalse(QualificationCriteria::excludes($cpsOnly, [$rule]));
            self::assertFalse(QualificationCriteria::excludes($withoutPolicies, [$rule]));
        }

        $allPoliciesRule = $wrap('<sie:CriteriaList assert="all"><sie:PolicySet><sie:PolicyIdentifier><xades:Identifier Qualifier="OIDAsURN">urn:oid:1.3.6.1.4.1.5734.1.1</xades:Identifier></sie:PolicyIdentifier><sie:PolicyIdentifier><xades:Identifier Qualifier="OIDAsURN">urn:oid:1.3.6.1.4.1.13177.10.1.5.1</xades:Identifier></sie:PolicyIdentifier></sie:PolicySet></sie:CriteriaList>');
        self::assertFalse(QualificationCriteria::excludes($qualified, [$allPoliciesRule]));
        self::assertFalse(QualificationCriteria::excludes($excluded, [$allPoliciesRule]));
        self::assertTrue(QualificationCriteria::excludes($both, [$allPoliciesRule]));

        $unsupported = [
            $wrap('<sie:CriteriaList assert="atLeastOne"><sie:PolicySet><sie:PolicyIdentifier><xades:Identifier Qualifier="OIDAsURI">https://policies.example.test/not-qualified</xades:Identifier></sie:PolicyIdentifier></sie:PolicySet></sie:CriteriaList>'),
            $wrap('<sie:CriteriaList assert="atLeastOne"><sie:PolicySet><sie:PolicyIdentifier><xades:Identifier Qualifier="OIDAsURN">1.3.6.1.4.1.13177.10.1.5.1</xades:Identifier></sie:PolicyIdentifier></sie:PolicySet></sie:CriteriaList>'),
            $wrap('<sie:CriteriaList assert="atLeastOne"><sie:PolicySet/></sie:CriteriaList>'),
            $wrap('<sie:CriteriaList assert="atLeastOne"><sie:PolicySet><sie:UnknownChild/></sie:PolicySet></sie:CriteriaList>'),
            $wrap('<sie:CriteriaList assert="atLeastOne"><sie:PolicySet><sie:PolicyIdentifier><xades:Identifier Qualifier="OIDAsURN">urn:oid:not-an-oid</xades:Identifier></sie:PolicyIdentifier></sie:PolicySet></sie:CriteriaList>'),
        ];
        foreach ($unsupported as $rule) {
            self::assertTrue(QualificationCriteria::excludes($qualified, [$rule]));
            self::assertTrue(QualificationCriteria::excludes($withoutPolicies, [$rule]));
        }
    }
}

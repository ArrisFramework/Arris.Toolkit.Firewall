<?php

use Arris\Toolkit\FireWall;

class IPTest extends \PHPUnit\Framework\TestCase
{
    private \Arris\Toolkit\FireWall $firewall;

    public function __construct($name = null, array $data = [], $dataName = '')
    {
        parent::__construct($name, $data, $dataName);
        $this->firewall = new \Arris\Toolkit\FireWall(deferred_range_sorting: true);
    }

    /**
     * @return void
     * @testdox Test white range over default black state
     */
    public function testWhiteRangeOverBlackDefault(): void
    {
        $whitelist = '192.168.0.40-192.168.0.50';
        $i = $this->firewall
            ->reset(/*\Arris\Toolkit\FireWall\FireWallState::FORBIDDEN*/ false)
            ->addWhiteList($whitelist);

        $equals = [
            '192.168.0.0'   =>  false,
            '192.168.0.1'   =>  false,
            '192.168.0.10'  =>  false,
            '192.168.0.42'  =>  true,
            '192.168.0.255' =>  false,
        ];

        foreach ($equals as $ip => $expected) {
            $actual = $i->validate($ip)->isAllowed();
            $actual_s = $actual ? 'TRUE' : 'FALSE';
            $this->assertEquals(
                $expected,
                $actual,
                "{$ip} is {$actual_s} for {$whitelist}"
            );
        }
    }

    /**
     * @return void
     * @testdox Test white range over default white state
     */
    public function testWhiteRangeOverWhiteDefault(): void
    {
        $whitelist = '192.168.0.40-192.168.0.50';
        $i = $this->firewall
            ->reset(/*\Arris\Toolkit\FireWall\FireWallState::FORBIDDEN*/ true)
            ->addWhiteList($whitelist);

        $equals = [
            '192.168.0.0'   =>  true,
            '192.168.0.1'   =>  true,
            '192.168.0.10'  =>  true,
            '192.168.0.42'  =>  true,
            '192.168.0.255' =>  true,
        ];

        foreach ($equals as $ip => $expected) {
            $actual = $i->validate($ip)->isAllowed();
            $actual_s = $actual ? 'TRUE' : 'FALSE';
            $this->assertEquals(
                $expected,
                $actual,
                "{$ip} is {$actual_s} for {$whitelist}"
            );
        }
    }

    /**
     * @return void
     * @testdox Test CIDR
     */
    public function testCIDR()
    {
        $whitelist = '192.168.0.0/24'; // 192.168.0.0 - 192.168.0.255
        $i = $this->firewall
            ->reset()
            ->addWhiteList($whitelist);

        $equals = [
            '192.168.0.0'   =>  true,
            '192.168.1.1'   =>  false,
            '192.168.0.10'  =>  true,
            '192.168.4.42'  =>  false,
            '192.168.0.255' =>  true,
        ];

        foreach ($equals as $ip => $expected) {
            $actual = $i->validate($ip)->isAllowed();
            $actual_s = $actual ? 'TRUE' : 'FALSE';
            $this->assertEquals(
                $expected,
                $actual,
                "{$ip} is {$actual_s} for {$whitelist}"
            );
        }
    }

    /**
     * @return void
     * @testdox Test with mask
     */
    public function testMask()
    {
        $whitelist = '192.168.0.*'; // 192.168.0.0 - 192.168.0.255
        $i = $this->firewall
            ->reset()
            ->addWhiteList($whitelist);

        $equals = [
            '192.168.0.0'   =>  true,
            '192.168.1.1'   =>  false,
            '192.168.0.10'  =>  true,
            '192.168.4.42'  =>  false,
            '192.168.0.255' =>  true,
        ];

        foreach ($equals as $ip => $expected) {
            $actual = $i->validate($ip)->isAllowed();
            $actual_s = $actual ? 'TRUE' : 'FALSE';
            $this->assertEquals(
                $expected,
                $actual,
                "{$ip} is {$actual_s} for {$whitelist}"
            );
        }
    }

    /**
     * @return void
     * @testdox Test single IP to matching
     */
    public function testEqual()
    {
        $whitelist = '192.168.0.0'; // 192.168.0.0 - 192.168.0.255
        $i = $this->firewall
            ->reset()
            ->addWhiteList($whitelist);

        $equals = [
            '192.168.0.0'   =>  true,
            '192.168.1.1'   =>  false,
            '192.168.0.10'  =>  false,
            '192.168.4.42'  =>  false,
            '192.168.0.255' =>  false,
        ];

        foreach ($equals as $ip => $expected) {
            $actual = $i->validate($ip)->isAllowed();
            $actual_s = $actual ? 'TRUE' : 'FALSE';
            $this->assertEquals(
                $expected,
                $actual,
                "{$ip} is {$actual_s} for {$whitelist}"
            );
        }
    }

    /**
     * @return void
     * @testdox Test CIDR white list and Range black list
     */
    public function testBlackAndWhite()
    {
        $whitelist = '192.168.0.0/24'; // 192.168.0.0 - 192.168.0.255
        $blacklist = '192.168.0.10-192.168.0.50';

        $i = $this->firewall
            ->reset(false)
            ->addWhiteList($whitelist)
            ->addBlackList($blacklist)
        ;

        $equals = [
            '192.168.0.0'   =>  true,
            '192.168.0.1'   =>  true,
            '192.168.0.10'  =>  false,
            '192.168.0.42'  =>  false,
            '192.168.0.255' =>  true,
        ];

        foreach ($equals as $ip => $expected) {
            $actual = $i->validate($ip)->isAllowed();
            $actual_s = $actual ? 'TRUE' : 'FALSE';
            $this->assertEquals(
                $expected,
                $actual,
                "{$ip} is {$actual_s} for {$whitelist} except {$blacklist}"
            );
        }
    }

    /**
     * @return void
     * @testdox Test global blacklist exclude one IP
     */
    public function testBlackExcludeOneAllowed()
    {
        $i = $this->firewall
            ->reset(false)
            ->addWhiteList('192.168.0.42')
            /*->addBlackList('192.168.0.0/24')*/
        ;

        $equals = [
            '192.168.0.0'   =>  false,
            '192.168.0.1'   =>  false,
            '192.168.0.10'  =>  false,
            '192.168.0.42'  =>  true,
            '192.168.0.255' =>  false,
        ];

        foreach ($equals as $ip => $expected) {
            $actual = $i->validate($ip)->isAllowed();
            $actual_s = $actual ? 'TRUE' : 'FALSE';
            $this->assertEquals(
                $expected,
                $actual,
                "{$ip} is {$actual_s}"
            );
        }
    }

    /**
     * @return void
     * @testdox Test global white exclude one IP blocked
     */
    public function testWhiteExcludeOneBlack()
    {
        $i = $this->firewall
            ->reset(true)
            ->addBlackList('192.168.0.42')
        ;

        $equals = [
            '192.168.0.0'   =>  true,
            '192.168.0.1'   =>  true,
            '192.168.0.10'  =>  true,
            '192.168.0.42'  =>  false,
            '192.168.0.255' =>  true,
        ];

        foreach ($equals as $ip => $expected) {
            $actual = $i->validate($ip)->isAllowed();
            $actual_s = $actual ? 'TRUE' : 'FALSE';
            $this->assertEquals(
                $expected,
                $actual,
                "{$ip} is {$actual_s}"
            );
        }
    }

    /**
     * @return void
     * @testdox Test Five ranges (3 black 2 white) and IPs from different ranges
     */
    public function testFiveRanges()
    {
        $i = $this->firewall
            ->reset(true)
            ->addBlackList('192.168.0.0/16')            // 192.168.0.0 - 192.168.255.255
            ->addWhiteList('192.168.0.0/24')            // + 0-255
            ->addBlackList('192.168.0.10-192.168.0.80') // - 10-80
            ->addBlackList('192.168.0.100-192.168.0.121') // - 100-121
            ->addWhiteList('192.168.0.42')  // + 42
            ->addWhiteList('192.168.0.120') // + 120
            ->addBlackList('192.168.0.5')   // - 5
        ;

        $equals = [
            '192.168.0.0'   =>  true,
            '192.168.0.1'   =>  true,
            '192.168.0.10'  =>  false,
            '192.168.0.42'  =>  true,
            '192.168.0.99'  =>  true,
            '192.168.0.100' =>  false,
            '192.168.0.5'   =>  false,
            '192.168.0.200' =>  true,
            '192.168.0.70'  =>  false
        ];

        foreach ($equals as $ip => $expected) {
            $actual = $i->validate($ip)->isAllowed();
            $actual_s = $actual ? 'TRUE' : 'FALSE';
            $this->assertEquals(
                $expected,
                $actual,
                "{$ip} is {$actual_s}"
            );
        }
    }

    /**
     * @return void
     * @testdox Test invalid CIDR prefix throws InvalidArgumentException
     */
    public function testInvalidCidrThrows(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        $this->firewall->addWhiteList('192.168.0.0/33');
    }

    /**
     * @return void
     * @testdox Test non-numeric CIDR prefix throws InvalidArgumentException
     */
    public function testInvalidCidrNonNumericThrows(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        $this->firewall->addWhiteList('192.168.0.0/abc');
    }

    /**
     * @return void
     * @testdox Test invalid CIDR subnet throws InvalidArgumentException
     */
    public function testInvalidCidrSubnetThrows(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        $this->firewall->addWhiteList('192.168.0.999/24');
    }

    /**
     * @return void
     * @testdox Test valid CIDR edge cases are accepted
     */
    public function testValidCidrEdgeCases(): void
    {
        $this->firewall->addWhiteList('0.0.0.0/0');
        $this->firewall->addWhiteList('192.168.0.1/32');

        $this->assertTrue($this->firewall->validate('10.0.0.0')->isAllowed());
    }

    /**
     * @return void
     * @testdox Test allowed/forbidden invariant holds across state changes and validation
     */
    public function testAllowedForbiddenInvariant(): void
    {
        $this->firewall->reset(true);
        $this->assertNotEquals($this->firewall->isAllowed(), $this->firewall->isForbidden());
        $this->assertTrue($this->firewall->isAllowed());

        $this->firewall->validate('10.0.0.1');
        $this->assertNotEquals($this->firewall->isAllowed(), $this->firewall->isForbidden());
        $this->assertTrue($this->firewall->isAllowed());

        $this->firewall->reset(false);
        $this->assertNotEquals($this->firewall->isAllowed(), $this->firewall->isForbidden());
        $this->assertTrue($this->firewall->isForbidden());

        $this->firewall->validate('10.0.0.1');
        $this->assertNotEquals($this->firewall->isAllowed(), $this->firewall->isForbidden());
        $this->assertTrue($this->firewall->isForbidden());
    }

    /**
     * @return void
     * @testdox Test fresh firewall with allowed default state is not forbidden
     */
    public function testFreshFirewallAllowedDefault(): void
    {
        $fw = new \Arris\Toolkit\FireWall(true);
        $this->assertTrue($fw->isAllowed());
        $this->assertFalse($fw->isForbidden());
    }

    /**
     * @return void
     * @testdox Test reversed IP range throws InvalidArgumentException
     */
    public function testReversedRangeThrows(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        $this->firewall->addWhiteList('10.0.0.1-10.0.0.0');
    }

    /**
     * @return void
     * @testdox Test garbage range throws InvalidArgumentException
     */
    public function testGarbageRangeThrows(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        $this->firewall->addWhiteList('foo-bar');
    }

    /**
     * @return void
     * @testdox Test invalid single IP throws InvalidArgumentException
     */
    public function testInvalidSingleIpThrows(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        $this->firewall->addWhiteList('999.999.999.999');
    }

    /**
     * @return void
     * @testdox Test malformed wildcard throws InvalidArgumentException
     */
    public function testInvalidWildcardThrows(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        $this->firewall->addWhiteList('192.168.*');
    }

    /**
     * @return void
     * @testdox Test valid single IP is accepted
     */
    public function testValidSingleIpAccepted(): void
    {
        $this->firewall->addWhiteList('10.0.0.1');

        $this->assertTrue($this->firewall->validate('10.0.0.1')->isAllowed());
    }

    /**
     * @return void
     * @testdox Test valid wildcards are accepted
     */
    public function testValidWildcardAccepted(): void
    {
        $this->firewall->addWhiteList('*');
        $this->firewall->addWhiteList('192.168.0.*');

        $this->assertContains('*', array_column($this->firewall->getRanges(), 'range'));
        $this->assertTrue($this->firewall->validate('192.168.0.77')->isAllowed());
        $this->assertFalse($this->firewall->validate('192.168.1.1')->isAllowed());
    }

    /**
     * @return void
     * @testdox Test valid explicit range is accepted
     */
    public function testValidRangeAccepted(): void
    {
        $this->firewall->addWhiteList('10.0.0.5-10.0.0.10');

        $this->assertTrue($this->firewall->validate('10.0.0.7')->isAllowed());
        $this->assertFalse($this->firewall->validate('10.0.0.4')->isAllowed());
    }

    /**
     * @return void
     * @testdox Test IP not in range of rules, default state is forbidden
     */
    public function testIPNotInRange()
    {
        $i = $this->firewall
            ->reset(false)
            ->addWhiteList('192.168.0.0/24') // + 192.168.0.0 - 192.168.0.255
        ;

        $equals = [
            '10.16.4.2'     =>  false,
            '192.168.0.42'  =>  true,
            '192.168.44.1'  =>  false,
        ];

        foreach ($equals as $ip => $expected) {
            $actual = $i->validate($ip)->isAllowed();
            $actual_s = $actual ? 'TRUE' : 'FALSE';
            $this->assertEquals(
                $expected,
                $actual,
                "{$ip} is {$actual_s}"
            );
        }
    }

}
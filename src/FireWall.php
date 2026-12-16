<?php

namespace Arris\Toolkit;

use Arris\Toolkit\FireWall\FireWallState;

class FireWall implements FireWallInterface
{
    private array $allowed_list;
    private array $forbidden_list;

    private array $united_list;

    public bool $allowed = false;
    public bool $forbidden = true;
    public bool $default_state = false;

    /**
     * Когда сортировать диапазоны айпишников:
     * TRUE - на этапе validate (сортирует диапазоны каждый раз при проверке, имеет смысл, если тестируем айпишник 1 раз)
     * FALSE - на этапе добавления (имеет смысл, если мы тестируем несколько айпишников по одному набору правил)
     * @var bool
     */
    private bool $deferred_range_sorting;

    public function __construct(FireWallState|bool|null $defaultState = null, bool $deferred_range_sorting = true)
    {
        $this->deferred_range_sorting = $deferred_range_sorting;
        $this->reset($defaultState);
    }

    /**
     * Резет правил (используется в тестах)
     *
     * @param bool|FireWallState|null $defaultState
     * @return FireWall
     */
    public function reset(FireWallState|bool|null $defaultState = null):static
    {
        $this->allowed_list = [];
        $this->forbidden_list = [];
        $this->united_list = [];

        $this->setDefaultState($defaultState);

        return $this;
    }

    public function setDefaultState(FireWallState|bool|null $state):static
    {
        if (is_null($state)) {
            $state = FireWallState::FORBIDDEN;
        }

        if (is_bool($state)) {
            $state = FireWallState::toEnum($state);
        }

        // if ($state instanceof FireWallState) { /* в остальном случае $state - инстанс FireWallState */}

        if ($state === FireWallState::ALLOWED) {
            $this->allowed = $this->default_state = true;
            $this->addWhiteList('*.*.*.*');
        } else {
            $this->allowed = $this->default_state = false;
            $this->addBlackList('*.*.*.*');
        }

        $this->forbidden = !$this->allowed;

        return $this;
    }


    public function addWhiteList(array|string $list):static
    {
        if (is_array($list)) {
            foreach ($list as $l) {
                $this->addRange($l, FireWallState::ALLOWED);
            }
        }
        if (is_string($list)) {
            $this->addRange($list, FireWallState::ALLOWED);
        }

        return $this;
    }

    public function addAllowed(array|string $list):static
    {
        return $this->addWhiteList($list);
    }

    public function addBlackList(array|string $list):static
    {
        if (is_array($list)) {
            foreach ($list as $l) {
                $this->addRange($l, FireWallState::FORBIDDEN);
            }
        }
        if (is_string($list)) {
            $this->addRange($list, FireWallState::FORBIDDEN);
        }

        return $this;
    }

    public function addDenied(array|string $list):static
    {
        return $this->addBlackList($list);
    }

    public function addRange(array|string $range, FireWallState $type):static
    {
        if (is_array($range)) {
            foreach ($range as $r) {
                $this->addRange($r, $type);
            }
            return $this;
        }

        $this->validateRange($range);

        $this->united_list[] = [
            'range'     =>  $range,
            'type'      =>  $type,
            'capacity'  =>  $this->getRangeCapacity($range)
        ];

        if ($type == FireWallState::ALLOWED) {
            $this->allowed_list[] = $range;
        } else {
            $this->forbidden_list[] = $range;
        }

        if (!$this->deferred_range_sorting) {
            $this->sortRanges();
        }

        return $this;
    }

    public function getRanges():array
    {
        $this->sortRanges();
        return $this->united_list;
    }

    public function validate(?string $ip = null):static
    {
        if (is_null($ip)) {
            $ip = $this->getIP();

            if (empty($ip)) {
                $this->allowed = $this->default_state;
                $this->forbidden = !$this->allowed;
                return $this;
            }
        }

        // Если используется отложенная сортировка списков - сортируем их сейчас
        if ($this->deferred_range_sorting) {
            $this->sortRanges();
        }

        // потом найти диапазон
        $found_range_definition = $this->findShortedRange($ip);

        if (empty($found_range_definition)) {
            // диапазон не найден, то есть айпишник регулируется правилом по-умолчанию для списка '*.*.*.*.'
            $this->allowed = $this->default_state;
        } else {
            $this->allowed = $found_range_definition['type'] === FireWallState::ALLOWED;
        }

        $this->forbidden = !$this->allowed;

        return $this;
    }

    public function isAllowed():bool
    {
        return $this->allowed;
    }

    public function isForbidden():bool
    {
        return $this->forbidden;
    }

    /**
     * Сортирует диапазоны перед поиском
     *
     * @return bool
     */
    private function sortRanges():bool
    {
        return usort($this->united_list, function ($left, $right){
            return $right['capacity'] - $left['capacity'];
        });
    }

    /**
     * Валидирует строку диапазона; кидает исключение для нераспознанного формата
     *
     * @param string $range
     * @return void
     */
    private function validateRange(string $range):void
    {
        if (str_contains($range, '/')) {
            $this->validateCidr($range);
            return;
        }

        if (str_contains($range, '-')) {
            [$start, $end] = explode('-', $range, 2);

            if (!$this->isValidIpv4($start) || !$this->isValidIpv4($end)) {
                throw new \InvalidArgumentException("Invalid IP range: '{$range}'");
            }

            if (ip2long($start) > ip2long($end)) {
                throw new \InvalidArgumentException("Reversed IP range: '{$range}'");
            }

            return;
        }

        if ($range === '*') {
            return;
        }

        if (str_contains($range, '*')) {
            if (!$this->isValidIpv4(str_replace('*', '0', $range))) {
                throw new \InvalidArgumentException("Invalid wildcard range: '{$range}'");
            }

            return;
        }

        if (!$this->isValidIpv4($range)) {
            throw new \InvalidArgumentException("Invalid IP address: '{$range}'");
        }
    }

    /**
     * Валидирует CIDR-строку вида 'a.b.c.d/prefix'
     *
     * @param string $range
     * @return void
     */
    private function validateCidr(string $range):void
    {
        [$subnet, $prefix] = explode('/', $range, 2);

        $ip_ok = $this->isValidIpv4($subnet);
        $mask_ok = filter_var($prefix, FILTER_VALIDATE_INT, ['options' => ['min_range' => 0, 'max_range' => 32]]) !== false;

        if (!$ip_ok || !$mask_ok) {
            throw new \InvalidArgumentException("Invalid CIDR range: '{$range}'");
        }
    }

    private function isValidIpv4(string $ip): bool
    {
        return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
    }

    /**
     * Вычисляет мощность диапазона адресов
     *
     * @param $range
     * @return int
     */
    private function getRangeCapacity($range):int
    {
        if (empty($range)) {
            return 0;
        }

        if ($range === '*' || $range === '0.0.0.0/0') {
            return 4_294_967_296;
        }

        // Обработка CIDR-нотации
        if (str_contains($range, '/')) {
            list($ip, $prefix) = explode('/', $range);
            return (int)pow(2, 32 - (int)$prefix);
        }

        // Обработка диапазона '192.168.1.20-192.168.1.40'
        if (str_contains($range, '-')) {
            list($start, $end) = explode('-', $range);
            return (int)ip2long($end) - (int)ip2long($start) + 1;
        }

        // Одиночный айпишник или строка с маской *
        return match (substr_count($range, '*')) {
            4   =>  4_294_967_296,
            3   =>  16_777_216,
            2   =>  65_536,
            1   =>  256,
            // маски нет, одиночный айпишник
            default =>  1
        };
    }

    /**
     * Ищем кратчайший диапазон, содержащий айпишник
     *
     * @param $ip
     * @return array
     */
    private function findShortedRange($ip):array
    {
        $min_range = [];
        foreach ($this->united_list as $range_rule) {
            if ($this->isIpInRange($ip, $range_rule)) {
                $min_range = $range_rule;
            }
        }
        return $min_range; // Если диапазон не найден
    }

    /**
     * Определяем наличие айпишника в диапазоне
     *
     * @param $ip
     * @param $range_rule
     * @return bool
     */
    private function isIpInRange($ip, $range_rule): bool
    {
        $range = $range_rule['range'];

        if ($ip === $range) {
            return true;
        }

        // Проверка формата CIDR
        if (str_contains($range, '/')) {
            list($subnet, $mask) = explode('/', $range);
            $subnetLong = $this->ipToLong($subnet);
            $ipLong = $this->ipToLong($ip);
            $maskLong = ~((1 << (32 - $mask)) - 1);
            return ($ipLong & $maskLong) === ($subnetLong & $maskLong);
        }

        // Проверка диапазона
        if (str_contains($range, '-')) {
            list($start, $end) = explode('-', $range);
            return $this->ipToLong($ip) >= $this->ipToLong($start) && $this->ipToLong($ip) <= $this->ipToLong($end);
        }

        // Проверяем, является ли диапазон wildcard
        if (str_contains($range, '*')) {
            $range = trim($range);
            $range_0 = str_replace('*', '0', $range);
            $range_255 = str_replace('*', '255', $range);
            return $this->ipToLong($ip) >= $this->ipToLong($range_0) && $this->ipToLong($ip) <= $this->ipToLong($range_255);
        }

        return false;
    }

    /**
     * Превращаем signed int IP в беззнаковое число
     * (скорее всего не нужно для операций сравнения)
     *
     * @param $ip
     * @return string
     */
    private function ipToLong($ip): string
    {
        return sprintf('%u', ip2long($ip));
    }

    public function getIP(): string
    {
        if (PHP_SAPI === 'cli') {
            return '127.0.0.1';
        }

        if (!isset ($_SERVER['REMOTE_ADDR'])) {
            return '';
        }

        if (\array_key_exists("HTTP_X_FORWARDED_FOR", $_SERVER)) {
            $http_x_forwarded_for = \explode(",", $_SERVER["HTTP_X_FORWARDED_FOR"]);
            $client_ip = \trim(\end($http_x_forwarded_for));
            if (\filter_var($client_ip, FILTER_VALIDATE_IP)) {
                return $client_ip;
            }
        }

        return \filter_var($_SERVER['REMOTE_ADDR'], FILTER_VALIDATE_IP) ? $_SERVER['REMOTE_ADDR'] : '';
    }

}

#-eof-#

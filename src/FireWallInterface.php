<?php

namespace Arris\Toolkit;

use Arris\Toolkit\FireWall\FireWallState;

interface FireWallInterface
{
    /**
     * Instantiate FireWall
     *
     * @param bool|FireWallState|null $defaultState
     * @param bool $deferred_range_sorting
     */
    public function __construct(FireWallState|bool|null $defaultState = null, bool $deferred_range_sorting = true);

    /**
     * Состояние по-умолчанию для диапазона `*.*.*.*`
     *
     * @param FireWallState|bool|null $state
     * @return $this
     */
    public function setDefaultState(FireWallState|bool|null $state):static;

    /**
     * Добавляем диапазон в белый список
     *
     * @param $list
     * @return $this
     */
    public function addWhiteList(array|string $list):static;

    /**
     * Alias of addWhiteList()
     *
     * @param $list
     * @return $this
     */
    public function addAllowed(array|string $list):static;

    /**
     * Добавляем диапазон в черный список
     *
     * @param $list
     * @return $this
     */
    public function addBlackList(array|string $list):static;

    /**
     * Alias of addBlackList()
     *
     * @param $list
     * @return $this
     */
    public function addDenied(array|string $list):static;

    /**
     * Добавляем диапазон в конкретный список
     *
     * @param array|string $range
     * @param FireWallState $type
     * @return $this
     */
    public function addRange(array|string $range, FireWallState $type):static;

    /**
     * Возвращает список правил, отсортированных по мощности
     *
     * @return array
     */
    public function getRanges():array;

    /**
     * Тестируем айпишник
     *
     * @param string|null $ip
     * @return $this
     */
    public function validate(?string $ip = null):static;

    /**
     * Проверяем, в белом списке ли тестирумый айпишник?
     *
     * @return bool
     */
    public function isAllowed():bool;

    /**
     * Проверяем, в черном списке ли тестирумый айпишник?
     *
     * @return bool
     */
    public function isForbidden():bool;

    /**
     * Get IP. Empty if not found or not valid
     *
     * @return string
     */
    public function getIP(): string;

}
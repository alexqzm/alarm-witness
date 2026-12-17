# Этап 2: сводные таблицы

## Juliet, вариант потока 01: истинные предупреждения в bad-половинах, читающих stdin

| Начальные входы | Фаззер | Бюджет, с | Повторов | Истинных | Подтверждено (P) | Опасных (N1), только падение | Опасных (N1), условие |
|---|---|---|---|---|---|---|---|
| S0 | AFL++ с ASan (этап 1) | 0 | 1 | 152 | 15 | 137 | 127 |
| S0 | AFL++ с ASan (этап 1) | 10 | 3 | 152 | 34–37 (медиана 36) | 127–130 (медиана 128) | 115–116 (медиана 116) |
| S0 | AFL++ с ASan (этап 1) | 60 | 1 | 152 | 34 | 130 | 118 |
| S0 | условие как цель | 10 | 3 | 152 | 84–89 (медиана 84) | 130–131 (медиана 130) | 63–68 (медиана 66) |
| S0 | условие как цель | 60 | 1 | 152 | 94 | 132 | 58 |
| S0 | условие как цель + CmpLog | 10 | 1 | 152 | 89 | 129 | 63 |
| S0 | условие как цель + CmpLog | 60 | 1 | 152 | 93 | 127 | 59 |
| S0 | условие как цель + CmpLog + словарь класса | 10 | 3 | 152 | 128–131 (медиана 128) | 131–138 (медиана 134) | 21–24 (медиана 24) |
| S0 | условие как цель + CmpLog + словарь класса | 60 | 1 | 152 | 134 | 128 | 18 |
| S1 | AFL++ с ASan (этап 1) | 60 | 1 | 152 | 105 | 127 | 47 |

### Причины оставшихся N1 (условие как цель + CmpLog + словарь, 60 с)

| Причина | Число |
|---|---|
| поиск: вход, выполняющий условие, не найден за бюджет | 7 |
| место: событие есть в той же функции, но не на строке и не на шагах трассы | 6 |
| нет оракула для класса на этапе 1 | 5 |

## libpng из Magma

### cond_cmplog_2700: условие как цель + CmpLog, 2700 с, входов 1516

Сработали канарейки Magma: PNG003, PNG006, PNG007; достигнуты места канареек: PNG001, PNG003, PNG004, PNG005, PNG006, PNG007.

| Анализатор | Правило | Место | Класс | Рядом с ошибкой Magma | Достигнуто | Только падение | Условие |
|---|---|---|---|---|---|---|---|
| clang-sa | `alpha.security.ArrayBoundV2` | pngerror.c:140 | BUF | – | нет | U | U |
| codeql | `cpp/memory-may-not-be-freed` | pngread.c:1321 | LEAK | – | нет | U | U |
| clang-sa | `alpha.security.ArrayBoundV2` | pngrtran.c:702 | BUF | – | нет | U | U |
| codeql | `cpp/missing-null-test` | pngrtran.c:769 | NULL | – | нет | U | U |
| clang-sa | `core.UndefinedBinaryOperatorResult` | pngrutil.c:3194 | DIV0 | PNG001 | да | N1 | N1 |
| clang-sa | `core.NonNullParamChecker` | pngset.c:933 | NULL | – | да | N1 | N1 |
| clang-sa | `core.NonNullParamChecker` | pngset.c:936 | NULL | – | да | N1 | N1 |
| codeql | `cpp/memory-may-not-be-freed` | pngset.c:1470 | LEAK | – | нет | U | U |
| codeql | `cpp/missing-null-test` | pngset.c:1474 | NULL | – | нет | U | U |

### plain_2700: AFL++ с ASan (этап 1), 2700 с, входов 913

Сработали канарейки Magma: PNG003; достигнуты места канареек: PNG001, PNG003, PNG004, PNG005, PNG006, PNG007.

| Анализатор | Правило | Место | Класс | Рядом с ошибкой Magma | Достигнуто | Только падение | Условие |
|---|---|---|---|---|---|---|---|
| clang-sa | `alpha.security.ArrayBoundV2` | pngerror.c:140 | BUF | – | нет | U | U |
| codeql | `cpp/memory-may-not-be-freed` | pngread.c:1321 | LEAK | – | нет | U | U |
| clang-sa | `alpha.security.ArrayBoundV2` | pngrtran.c:702 | BUF | – | нет | U | U |
| codeql | `cpp/missing-null-test` | pngrtran.c:769 | NULL | – | нет | U | U |
| clang-sa | `core.UndefinedBinaryOperatorResult` | pngrutil.c:3194 | DIV0 | PNG001 | да | N1 | N1 |
| clang-sa | `core.NonNullParamChecker` | pngset.c:933 | NULL | – | нет | U | U |
| clang-sa | `core.NonNullParamChecker` | pngset.c:936 | NULL | – | нет | U | U |
| codeql | `cpp/memory-may-not-be-freed` | pngset.c:1470 | LEAK | – | нет | U | U |
| codeql | `cpp/missing-null-test` | pngset.c:1474 | NULL | – | нет | U | U |


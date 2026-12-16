/* Небольшая программа для тестов alarm-witness: читает число из stdin.
 * add_one: переполнение int при 2147483647 (без падения);
 * pick: выход за границы массива при индексе 10..15 (падение под ASan; дальние индексы ASan может не заметить). */
#include <stdio.h>
#include <stdlib.h>

int add_one(int x) {
    int r = x + 1;
    return r;
}

int pick(int i) {
    int buf[10] = {0};
    return buf[i];
}

int main(void) {
    char line[64];
    if (!fgets(line, sizeof line, stdin)) return 0;
    int x = atoi(line);
    printf("%d\n", add_one(x));
    if (x > 0 && x < 1000) printf("%d\n", pick(x));
    return 0;
}

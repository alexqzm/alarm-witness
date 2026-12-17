/* Канарейки Magma для alarm-witness: при выполнении условия известной внесённой ошибки
 * печатается строка "AW-MAGMA <id>" в stderr (один раз на ошибку за запуск).
 * Подключается через -include; заменяет canary.h из Magma, которому нужен монитор и общая память. */
#ifndef AW_CANARY_H
#define AW_CANARY_H
#ifdef __cplusplus
extern "C" {
#endif
void aw_magma_log(const char *bug);
#ifdef __cplusplus
}
#endif
#define MAGMA_LOG(b, c) do { if (c) aw_magma_log(b); } while (0)
#define MAGMA_LOG_V(b, c) ((c) ? (aw_magma_log(b), 1) : 0)
#define MAGMA_AND(a, b) ((a) && (b))
#define MAGMA_OR(a, b) ((a) || (b))
#endif

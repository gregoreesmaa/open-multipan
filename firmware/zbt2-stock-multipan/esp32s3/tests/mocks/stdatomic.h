/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/*
 * Strict C99 single-threaded host-test mock for <stdatomic.h>.
 * Allows ESP-IDF C11 _Atomic code to compile cleanly under
 * `-std=c99 -Wall -Wextra -Werror -Wpedantic`.
 */

#ifndef ESP32S3_MOCK_STDATOMIC_H
#define ESP32S3_MOCK_STDATOMIC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define _Atomic

typedef enum {
    memory_order_relaxed = 0,
    memory_order_consume = 1,
    memory_order_acquire = 2,
    memory_order_release = 3,
    memory_order_acq_rel = 4,
    memory_order_seq_cst = 5
} memory_order;

static inline uint64_t esp32s3_mock_atomic_fetch_add(void *p, size_t sz, uint64_t val)
{
    uint64_t old = 0U;
    if (sz == 1U) {
        uint8_t v = 0U;
        memcpy(&v, p, 1U);
        old = v;
        v = (uint8_t)(v + (uint8_t)val);
        memcpy(p, &v, 1U);
    } else if (sz == 2U) {
        uint16_t v = 0U;
        memcpy(&v, p, 2U);
        old = v;
        v = (uint16_t)(v + (uint16_t)val);
        memcpy(p, &v, 2U);
    } else if (sz == 4U) {
        uint32_t v = 0U;
        memcpy(&v, p, 4U);
        old = v;
        v += (uint32_t)val;
        memcpy(p, &v, 4U);
    } else if (sz == 8U) {
        uint64_t v = 0U;
        memcpy(&v, p, 8U);
        old = v;
        v += val;
        memcpy(p, &v, 8U);
    }
    return old;
}

#define atomic_load_explicit(ptr, mo) ((void)(mo), *(ptr))
#define atomic_store_explicit(ptr, val, mo) do { (void)(mo); *(ptr) = (val); } while (0)
#define atomic_fetch_add_explicit(ptr, val, mo) \
    ((void)(mo), esp32s3_mock_atomic_fetch_add((ptr), sizeof(*(ptr)), (uint64_t)(val)))

static inline uint64_t esp32s3_mock_atomic_xchg(void *p, size_t sz, uint64_t val)
{
    uint64_t old = 0U;
    if (sz == 1U) {
        uint8_t v = 0U;
        memcpy(&v, p, 1U);
        old = v;
        v = (uint8_t)val;
        memcpy(p, &v, 1U);
    } else if (sz == 2U) {
        uint16_t v = 0U;
        memcpy(&v, p, 2U);
        old = v;
        v = (uint16_t)val;
        memcpy(p, &v, 2U);
    } else if (sz == 4U) {
        uint32_t v = 0U;
        memcpy(&v, p, 4U);
        old = v;
        v = (uint32_t)val;
        memcpy(p, &v, 4U);
    } else if (sz == 8U) {
        memcpy(&old, p, sizeof(old));
        memcpy(p, &val, sizeof(val));
    }
    return old;
}

static inline bool esp32s3_mock_atomic_cas(void *p, void *exp, size_t sz, uint64_t desired)
{
    if (sz == 1U) {
        uint8_t cur = 0U;
        uint8_t e = 0U;
        memcpy(&cur, p, 1U);
        memcpy(&e, exp, 1U);
        if (cur == e) {
            uint8_t d = (uint8_t)desired;
            memcpy(p, &d, 1U);
            return true;
        }
        memcpy(exp, &cur, 1U);
        return false;
    } else if (sz == 2U) {
        uint16_t cur = 0U;
        uint16_t e = 0U;
        memcpy(&cur, p, 2U);
        memcpy(&e, exp, 2U);
        if (cur == e) {
            uint16_t d = (uint16_t)desired;
            memcpy(p, &d, 2U);
            return true;
        }
        memcpy(exp, &cur, 2U);
        return false;
    } else if (sz == 4U) {
        uint32_t cur = 0U;
        uint32_t e = 0U;
        memcpy(&cur, p, 4U);
        memcpy(&e, exp, 4U);
        if (cur == e) {
            uint32_t d = (uint32_t)desired;
            memcpy(p, &d, 4U);
            return true;
        }
        memcpy(exp, &cur, 4U);
        return false;
    } else if (sz == 8U) {
        uint64_t cur = 0U;
        uint64_t e = 0U;
        memcpy(&cur, p, 8U);
        memcpy(&e, exp, 8U);
        if (cur == e) {
            memcpy(p, &desired, 8U);
            return true;
        }
        memcpy(exp, &cur, 8U);
        return false;
    }
    return false;
}

#define atomic_exchange_explicit(ptr, val, mo) \
    ((void)(mo), esp32s3_mock_atomic_xchg((ptr), sizeof(*(ptr)), (uint64_t)(val)))

#define atomic_compare_exchange_strong_explicit(ptr, exp, des, s, f) \
    ((void)(s), (void)(f), esp32s3_mock_atomic_cas((ptr), (exp), sizeof(*(ptr)), (uint64_t)(des)))

#define atomic_compare_exchange_weak_explicit(ptr, exp, des, s, f) \
    ((void)(s), (void)(f), esp32s3_mock_atomic_cas((ptr), (exp), sizeof(*(ptr)), (uint64_t)(des)))

#endif /* ESP32S3_MOCK_STDATOMIC_H */

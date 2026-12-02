/**
 * SMS Gateway Pro
 *
 * Limits - the sizes of the message store's RAM tables (design 7): one
 * place to change them. Each costs RAM statically:
 * outbox 64 B, report table 24 B, idempotency index 12 B per entry.
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#pragma once

#include <cstddef>

namespace Store
{
constexpr size_t OUTBOX_CAPACITY = 150;      // fallback: 100 (-3.2 kB)
constexpr size_t REPORTS_CAPACITY = 384;     // fallback: 256 (-3.1 kB)
constexpr size_t IDEMPOTENCY_CAPACITY = 500; // fallback: 250 (-3 kB)
} // namespace Store

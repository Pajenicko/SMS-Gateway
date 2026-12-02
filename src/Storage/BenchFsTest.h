/**
 * SMS Gateway Pro
 *
 * BenchFsTest - the five-minute LittleFS write cost test of design 4 (M1),
 * compiled only into bench builds (-D SMSGW_BENCH_TESTS). It runs in the
 * loop task one operation per pass (the loop keeps serving) under the
 * flash write permit:
 *   1. creates /bench/f64 (64 kB) and /bench/f500 (500 kB)
 *   2. for 2 minutes each: rewrites one 16-byte record in the middle of the
 *      file in place (open "r+", seek, write, close)
 *   3. for 1 minute: appends a 24-byte record to /bench/log and flushes it
 *      (the file stays open), and every 10th record also closes and reopens
 *   4. removes the files
 * Every operation is timed (count, average, maximum). Started by
 * POST /diag/fstest, results at GET /diag/fstest (JSON).
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#pragma once

#include <Arduino.h>

namespace BenchFsTest
{
bool start();           // any task; false = running or no storage
void process();         // loop task, every pass
void printJson(Print &out);
} // namespace BenchFsTest

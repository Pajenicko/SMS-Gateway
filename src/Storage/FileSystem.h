/**
 * SMS Gateway Pro
 *
 * FileSystem - the LittleFS partition ("spiffs", ~7.9 MB). From M3 it holds
 * the stored messages, so it is never formatted automatically: a partition
 * that does not mount (three tries) is reported loudly, the gateway runs
 * without storage (settings are the defaults and cannot be saved), and
 * /diag/heap and the Status page show it. Formatting is an explicit admin
 * action (System page, confirmed), run by the loop task.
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

namespace FileSystem
{
// setup(): mount, three tries, never formats
bool mount();
bool mounted();

// Loop task, admin action: format the partition and mount it. false = failed
bool format();

// Loop task: samples used / total bytes (LittleFS walks the file system
// under its lock - never from the AsyncTCP task). main.cpp calls it at
// start and every 60 s; saves and format() call it too
void refresh();
// The longest refresh() since boot (ms)
uint32_t refreshMaxMs();

// "mounted, 12 kB of 7.9 MB used" / "NOT MOUNTED - ..." from the last
// sample (any task, no file system access)
String stateText();
// The partition's use in percent from the last sample (0 = no sample yet)
uint32_t usedPercent();
} // namespace FileSystem

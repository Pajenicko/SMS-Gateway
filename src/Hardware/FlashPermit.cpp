/**
 * SMS Gateway Pro
 *
 * Flash write permit - see FlashPermit.h
 *
 * Copyright Pajenicko s.r.o., Igor Sverma (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#include "FlashPermit.h"

#include <esp_timer.h>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
#include <freertos/task.h>

namespace FlashPermit
{

static StaticSemaphore_t permitBuffer;
static SemaphoreHandle_t permit = nullptr;
static portMUX_TYPE lock = portMUX_INITIALIZER_UNLOCKED; // everything below
static Logger *log_ = nullptr;
static uint32_t sectionsOpen = 0;
static uint32_t sectionsClosed = 0;
static uint32_t waits = 0;
static uint32_t timeouts = 0;
static int64_t sectionStartUs = 0;
static uint32_t longestMs = 0;
static uint32_t chunksUnpermitted = 0;

// Quiesce (OTA)
static bool quiesceOn = false;
static uint32_t quiesceIdleMs = 0;
static uint32_t quiesceTouchedMs = 0;
static uint32_t quiescePeriods = 0;

// Tasks currently writing without the permit (after a timeout) and their
// nesting depth: nested guards must not wait another WRITER_TIMEOUT_MS
struct Unpermitted
{
    TaskHandle_t task;
    uint32_t depth;
};
static Unpermitted unpermitted[4] = {};

// Created on first use: writers run before setup() finishes (file system
// recovery, settings load)
static SemaphoreHandle_t handle()
{
    if (permit == nullptr)
    {
        portENTER_CRITICAL(&lock);
        if (permit == nullptr)
        {
            permit = xSemaphoreCreateRecursiveMutexStatic(&permitBuffer);
        }
        portEXIT_CRITICAL(&lock);
    }
    return permit;
}

void setLogger(Logger *logger)
{
    log_ = logger;
}

// Caller holds lock
static void openSection()
{
    if (sectionsOpen++ == 0)
    {
        sectionStartUs = esp_timer_get_time();
    }
}

static void closeSection()
{
    if (sectionsOpen == 0)
    {
        return;
    }
    sectionsClosed++;
    if (--sectionsOpen == 0)
    {
        uint32_t ms = (uint32_t)((esp_timer_get_time() - sectionStartUs) / 1000);
        if (ms > longestMs)
        {
            longestMs = ms;
        }
    }
}

// Caller holds lock: entry of this task in the unpermitted table, or nullptr
static Unpermitted *findUnpermitted(TaskHandle_t self)
{
    for (Unpermitted &u : unpermitted)
    {
        if (u.task == self && u.depth > 0)
        {
            return &u;
        }
    }
    return nullptr;
}

bool acquireForWrite(uint32_t timeoutMs)
{
    SemaphoreHandle_t h = handle();
    TaskHandle_t self = xTaskGetCurrentTaskHandle();

    // Already writing without the permit in this task: no second wait
    portENTER_CRITICAL(&lock);
    Unpermitted *u = findUnpermitted(self);
    if (u != nullptr)
    {
        u->depth++;
        openSection();
        portEXIT_CRITICAL(&lock);
        return false;
    }
    portEXIT_CRITICAL(&lock);

    bool got = xSemaphoreTakeRecursive(h, 0) == pdTRUE;
    if (!got)
    {
        portENTER_CRITICAL(&lock);
        waits++;
        portEXIT_CRITICAL(&lock);
        got = xSemaphoreTakeRecursive(h, pdMS_TO_TICKS(timeoutMs)) == pdTRUE;
    }

    portENTER_CRITICAL(&lock);
    openSection();
    if (!got)
    {
        timeouts++;
        for (Unpermitted &slot : unpermitted)
        {
            if (slot.depth == 0)
            {
                slot.task = self;
                slot.depth = 1;
                break;
            }
        }
    }
    portEXIT_CRITICAL(&lock);

    if (!got && log_)
    {
        log_->warning("Flash write permit not granted within " + String(timeoutMs) + " ms - writing anyway");
    }
    return got;
}

bool tryAcquireForWrite()
{
    const bool got = xSemaphoreTakeRecursive(handle(), 0) == pdTRUE;
    portENTER_CRITICAL(&lock);
    openSection();
    if (!got)
    {
        chunksUnpermitted++;
    }
    portEXIT_CRITICAL(&lock);
    return got;
}

bool acquireForModem(uint32_t timeoutMs, bool &waited)
{
    SemaphoreHandle_t h = handle();
    waited = false;
    if (xSemaphoreTakeRecursive(h, 0) == pdTRUE)
    {
        return true;
    }
    waited = true;
    return xSemaphoreTakeRecursive(h, pdMS_TO_TICKS(timeoutMs)) == pdTRUE;
}

void releaseForModem()
{
    xSemaphoreGiveRecursive(handle());
}

void releaseAfterWrite(bool permitHeld)
{
    portENTER_CRITICAL(&lock);
    closeSection();
    if (!permitHeld)
    {
        Unpermitted *u = findUnpermitted(xTaskGetCurrentTaskHandle());
        if (u != nullptr)
        {
            u->depth--;
        }
    }
    portEXIT_CRITICAL(&lock);
    if (permitHeld)
    {
        xSemaphoreGiveRecursive(handle());
    }
}

template <class T> static T locked(const T &v)
{
    portENTER_CRITICAL(&lock);
    T copy = v;
    portEXIT_CRITICAL(&lock);
    return copy;
}

uint32_t writeSectionsOpen()
{
    return locked(sectionsOpen);
}

uint32_t writeSectionsClosed()
{
    return locked(sectionsClosed);
}

uint32_t writerWaits()
{
    return locked(waits);
}

uint32_t writerTimeouts()
{
    return locked(timeouts);
}

uint32_t longestSectionMs()
{
    return locked(longestMs);
}

uint32_t unpermittedChunks()
{
    return locked(chunksUnpermitted);
}

uint32_t beginQuiesce(uint32_t idleMs)
{
    const uint32_t now = millis();
    portENTER_CRITICAL(&lock);
    quiescePeriods++; // also the token (never 0 after the first begin)
    const uint32_t token = quiescePeriods;
    quiesceOn = true;
    quiesceIdleMs = idleMs;
    quiesceTouchedMs = now;
    portEXIT_CRITICAL(&lock);
    return token;
}

void touchQuiesce()
{
    const uint32_t now = millis();
    portENTER_CRITICAL(&lock);
    quiesceTouchedMs = now;
    portEXIT_CRITICAL(&lock);
}

void endQuiesce(uint32_t token)
{
    portENTER_CRITICAL(&lock);
    if (token == quiescePeriods)
    {
        quiesceOn = false;
    }
    portEXIT_CRITICAL(&lock);
}

bool quiesced()
{
    const uint32_t now = millis();
    portENTER_CRITICAL(&lock);
    if (quiesceOn && now - quiesceTouchedMs >= quiesceIdleMs)
    {
        quiesceOn = false; // a stalled upload does not hold the gateway for good
    }
    bool on = quiesceOn;
    portEXIT_CRITICAL(&lock);
    return on;
}

uint32_t quiesceCount()
{
    return locked(quiescePeriods);
}

} // namespace FlashPermit

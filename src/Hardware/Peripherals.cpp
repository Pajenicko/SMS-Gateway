/**
 * SMS Gateway Pro
 *
 * Board peripherals - see Peripherals.h
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#include "Peripherals.h"

#include <SPI.h>
#include "../config.h"

namespace Peripherals
{
namespace
{
constexpr uint8_t OP_GET_STATUS = 0xC0;
constexpr uint8_t OP_SET_SLEEP = 0x84;
constexpr uint8_t SLEEP_COLD_START = 0x00;
constexpr uint32_t BUSY_TIMEOUT_MS = 20;
constexpr uint32_t SPI_HZ = 1000000;

uint8_t bootStatus = 0;

bool waitNotBusy()
{
    const uint32_t start = millis();
    while (digitalRead(LORA_BUSY) == HIGH)
    {
        if (millis() - start > BUSY_TIMEOUT_MS)
        {
            return false;
        }
        delay(1);
    }
    return true;
}

// One command; returns the byte clocked in with the second byte
uint8_t command(SPIClass &spi, uint8_t op, uint8_t arg)
{
    spi.beginTransaction(SPISettings(SPI_HZ, MSBFIRST, SPI_MODE0));
    digitalWrite(LORA_CS, LOW);
    spi.transfer(op);
    uint8_t in = spi.transfer(arg);
    digitalWrite(LORA_CS, HIGH);
    spi.endTransaction();
    return in;
}
} // namespace

void modemOff()
{
#if defined(HAS_LTE)
    pinMode(LTE_PWR_PIN, OUTPUT); // the output latch is low after reset
    digitalWrite(LTE_PWR_PIN, LOW);
    pinMode(LTE_RX_PIN, INPUT);
    pinMode(LTE_TX_PIN, INPUT);
    pinMode(LTE_NET_PIN, INPUT);
#endif
}

uint8_t loraSleep(Logger &logger)
{
    pinMode(LORA_RXEN, OUTPUT);
    digitalWrite(LORA_RXEN, LOW);
    pinMode(LORA_CS, OUTPUT);
    digitalWrite(LORA_CS, HIGH);
    pinMode(LORA_BUSY, INPUT);
    pinMode(LORA_DIO1, INPUT);

    pinMode(LORA_RST, OUTPUT);
    digitalWrite(LORA_RST, LOW);
    delay(2);
    digitalWrite(LORA_RST, HIGH);
    delay(1);
    const bool ready = waitNotBusy();

    SPIClass spi(HSPI);
    spi.begin(SPI_SCK_PIN, SPI_MISO_PIN, SPI_MOSI_PIN, -1);
    bootStatus = command(spi, OP_GET_STATUS, 0x00);
    const uint8_t mode = (bootStatus >> 4) & 0x07;
    waitNotBusy();
    command(spi, OP_SET_SLEEP, SLEEP_COLD_START);
    delay(1);
    // BUSY stays HIGH while the chip sleeps
    const bool asleep = digitalRead(LORA_BUSY) == HIGH;
    spi.end();

    logger.logf(ready && mode == 2 && asleep ? LogLevel::INFO : LogLevel::WARNING,
                "LoRa radio put to sleep (status before 0x%02X, mode %u%s%s)", bootStatus, mode,
                ready ? "" : ", BUSY stayed high after reset", asleep ? "" : ", BUSY low after the sleep command");
    return bootStatus;
}

uint8_t loraStatusAtBoot()
{
    return bootStatus;
}
} // namespace Peripherals

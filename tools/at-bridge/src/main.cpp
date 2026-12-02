// SPDX-License-Identifier: GPL-3.0-or-later
// M0 bench tool for the Gateway Pro: bridges the USB console (UART0) to the
// A7682E modem (UART2) so AT commands can be driven from the host.
//
// Local commands (a whole line starting with '#', case-insensitive, never
// forwarded; a line starts after CR, LF, Ctrl-Z or ESC):
//   #ON    power the modem (GPIO2 high) and open UART2; refused until the
//          supply has been off for MODEM_OFF_MIN_MS (the modem does not boot
//          when it is switched on again sooner, docs/design.md 3.1)
//   #OFF   ESC, AT+CPOF, wait for POWERD DOWN (max 5 s), cut the supply,
//          UART pins back to input
//   #STAT  supply state, NETLIGHT level, uptime, bytes forwarded, bytes
//          dropped while the modem was off, UART2 receive errors (one is
//          normal at every modem power-up: line noise while it boots), heap
// Every other byte is forwarded unchanged in both directions.

#include <Arduino.h>
#include <driver/gpio.h>

static const int LTE_PWR_PIN = 2;  // TPS22965 ON, 100k pull-down
static const int LTE_RX_PIN = 17;  // UART2 RX <- modem TX
static const int LTE_TX_PIN = 5;   // UART2 TX -> modem RX, input while off
static const int LTE_NET_PIN = 39; // NETLIGHT, input only
static const int ETH_OSC_EN_PIN = 16;

static const uint32_t MODEM_OFF_MIN_MS = 12000;  // measured: 8 s fails, 12 s boots
static const uint32_t POWER_DOWN_MAX_MS = 5000;  // POWERD DOWN came after ~2.5 s

static bool modemOn = false;
// The supply is off since boot too (an ESP32 reset drops GPIO2), so the
// first #ON also waits MODEM_OFF_MIN_MS from boot
static uint32_t offSince = 0;
static uint32_t toModem = 0, fromModem = 0, dropped = 0;
static volatile uint32_t rxErrors = 0;
static char line[128];
static size_t lineLen = 0;
static bool lineLocal = false;   // current console line started with '#'
static bool atLineStart = true;
static bool swallowLf = false;   // LF right after the CR that ended a local line
static bool droppedNoticeDue = false;

static void modemPinsIdle()
{
    pinMode(LTE_RX_PIN, INPUT);
    pinMode(LTE_TX_PIN, INPUT);
}

static void onUart2Error(hardwareSerial_error_t err)
{
    (void)err; // UART_BREAK / BUFFER_FULL / FIFO_OVF / FRAME / PARITY
    rxErrors = rxErrors + 1;
}

static void powerOn()
{
    if (modemOn)
    {
        Serial.println("\r\n#BRIDGE modem already ON");
        return;
    }
    uint32_t offFor = millis() - offSince;
    if (offFor < MODEM_OFF_MIN_MS)
    {
        Serial.printf("\r\n#BRIDGE wait %lu s (the modem needs %lu s off)\r\n",
                      (unsigned long)((MODEM_OFF_MIN_MS - offFor + 999) / 1000),
                      (unsigned long)(MODEM_OFF_MIN_MS / 1000));
        return;
    }
    // Order from the hardware brief: UART first, then the supply. TX idles
    // high for a moment before the modem is powered - that is the prescribed
    // sequence, not a bug
    Serial2.setRxBufferSize(4096);
    Serial2.begin(115200, SERIAL_8N1, LTE_RX_PIN, LTE_TX_PIN);
    Serial2.onReceiveError(onUart2Error);
    digitalWrite(LTE_PWR_PIN, HIGH);
    modemOn = true;
    Serial.println("\r\n#BRIDGE modem supply ON");
}

static void powerOff()
{
    if (!modemOn)
    {
        Serial.println("\r\n#BRIDGE modem already OFF");
        return;
    }
    // Leave a possible "> " prompt first, or AT+CPOF would become PDU text
    Serial2.write((uint8_t)0x1B);
    Serial2.flush();
    delay(200);
    Serial2.print("AT+CPOF\r");
    Serial2.flush();
    // Console input meanwhile stays in the 2 kB receive buffer and is
    // handled (dropped, with a notice) once the supply is off
    char tail[16] = {0};
    size_t tailLen = 0;
    bool down = false;
    uint32_t t = millis();
    while (!down && millis() - t < POWER_DOWN_MAX_MS)
    {
        while (Serial2.available())
        {
            char c = (char)Serial2.read();
            Serial.write(c);
            fromModem++;
            if (tailLen == sizeof(tail) - 1)
            {
                memmove(tail, tail + 1, tailLen - 1);
                tailLen--;
            }
            tail[tailLen++] = c;
            tail[tailLen] = 0;
            if (strstr(tail, "POWERD DOWN"))
                down = true;
        }
        delay(5);
    }
    Serial2.end();
    digitalWrite(LTE_PWR_PIN, LOW);
    modemPinsIdle();
    modemOn = false;
    offSince = millis();
    Serial.printf("\r\n#BRIDGE modem supply OFF (%s)\r\n", down ? "POWERD DOWN seen" : "no POWERD DOWN within 5 s");
}

static void localCommand(char *cmd)
{
    size_t n = strlen(cmd);
    while (n > 0 && (cmd[n - 1] == ' ' || cmd[n - 1] == '\t'))
        cmd[--n] = 0;
    if (strcasecmp(cmd, "#ON") == 0)
        powerOn();
    else if (strcasecmp(cmd, "#OFF") == 0)
        powerOff();
    else if (strcasecmp(cmd, "#STAT") == 0)
        Serial.printf("\r\n#BRIDGE on=%d net=%d up=%lus tx=%lu rx=%lu dropped=%lu rxerr=%lu heap=%u\r\n", modemOn,
                      digitalRead(LTE_NET_PIN), (unsigned long)(millis() / 1000), (unsigned long)toModem,
                      (unsigned long)fromModem, (unsigned long)dropped, (unsigned long)rxErrors,
                      (unsigned)ESP.getFreeHeap());
    else
        Serial.printf("\r\n#BRIDGE unknown command %s\r\n", cmd);
}

void setup()
{
    // Modem off and its UART pins floating until #ON (avoids back-feeding).
    // Latch LOW before the pin becomes an output (the 100k pull-down holds
    // it low until then)
    gpio_set_level((gpio_num_t)LTE_PWR_PIN, 0);
    pinMode(LTE_PWR_PIN, OUTPUT);
    digitalWrite(LTE_PWR_PIN, LOW);
    modemPinsIdle();
    pinMode(LTE_NET_PIN, INPUT);
    // Ethernet oscillator stays off (its pull-down already holds it low)
    pinMode(ETH_OSC_EN_PIN, INPUT);

    Serial.setRxBufferSize(2048);
    Serial.begin(115200);
    delay(200);
    Serial.println("\r\n#BRIDGE ready (#ON, #OFF, #STAT)");
}

void loop()
{
    while (Serial.available())
    {
        char c = (char)Serial.read();
        if (swallowLf)
        {
            swallowLf = false;
            if (c == '\n')
                continue;
        }
        bool endsLine = (c == '\r' || c == '\n' || c == 0x1A || c == 0x1B);
        if (atLineStart)
        {
            lineLocal = (c == '#');
            lineLen = 0;
        }
        atLineStart = endsLine;
        if (lineLocal)
        {
            if (endsLine)
            {
                line[lineLen] = 0;
                lineLocal = false;
                swallowLf = (c == '\r');
                localCommand(line);
            }
            else if (lineLen < sizeof(line) - 1)
            {
                line[lineLen++] = c;
            }
            continue;
        }
        if (modemOn)
        {
            Serial2.write((uint8_t)c);
            toModem++;
        }
        else
        {
            dropped++;
            if (endsLine)
                droppedNoticeDue = true;
        }
    }
    if (droppedNoticeDue)
    {
        droppedNoticeDue = false;
        Serial.println("\r\n#BRIDGE modem is OFF, input dropped (#ON first)");
    }
    if (modemOn)
    {
        while (Serial2.available())
        {
            Serial.write(Serial2.read());
            fromModem++;
        }
    }
    delay(1);
}

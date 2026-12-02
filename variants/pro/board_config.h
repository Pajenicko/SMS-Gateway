#ifndef BOARD_CONFIG_H_
#define BOARD_CONFIG_H_

// Gateway Pro board (ESP32-WROOM-32E-N16, 16 MB flash, no PSRAM)
#define BOARD_NAME "Gateway Pro"

// Board id in a firmware signature block (Security/SigBlock.h): the Gateway
// Pro running this firmware, deliberately not one of the expLORA board ids
#define BOARD_SIGN_TARGET 16

// LoRa E22-900M22S = SX1262 on its own SPI pins. Unused by this firmware:
// the radio is put to sleep at boot (Hardware/Peripherals.h)
#define LORA_CS 15   // NSS (strap MTDO)
#define LORA_RST 32  // NRST
#define LORA_DIO1 35 // DIO1, input only
#define LORA_BUSY 34 // BUSY, input only
#define LORA_RXEN 4  // RXEN; TXEN is driven by DIO2
#define SPI_MISO_PIN 33
#define SPI_MOSI_PIN 14
#define SPI_SCK_PIN 13

// Ethernet LAN8720A (RMII), REF_CLK from the 50 MHz oscillator X1 on GPIO0
#define HAS_ETHERNET
#define ETH_OSC_EN_PIN 16 // X1 OE, 2k2 pull-down: oscillator off during boot (GPIO0 strap)
#define ETH_NRST_PIN 12   // LAN8720A nRST (strap MTDI, low at boot)
#define ETH_MDC_PIN 23
#define ETH_MDIO_PIN 18
#define ETH_PHY_ADDRESS 0 // PHYAD0 internal pull-down

// LTE A7682E on UART2 (kept powered off in M1)
#define HAS_LTE
#define LTE_PWR_PIN 2  // TPS22965 ON (+5V_LTE) + LED D301, 100k pull-down
#define LTE_RX_PIN 17  // UART2 RX <- modem TX
#define LTE_TX_PIN 5   // UART2 TX -> modem RX (keep as input while the modem is off)
#define LTE_NET_PIN 39 // NETLIGHT, input only

// Power source: TPS2116 ST, H = PoE (IN1), L = USB (IN2)
#define HAS_PWR_SRC
#define PWR_SRC_PIN 36 // input only, read by polling (ESP32 errata GPIO-3.14)

// Log ring: ~95 typical entries (an entry takes ~86 B)
#define LOG_RING_BYTES 8192
#define LOG_MESSAGE_CAPACITY 160
// Pages sent at once, more get 503 (Hardware/HeapGuard.h)
#define WEB_HEAVY_RESPONSES_MAX 3

#endif

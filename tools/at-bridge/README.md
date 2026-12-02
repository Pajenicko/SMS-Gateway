# AT bridge (bench tool)

Transparent bridge between the USB console (UART0, 115200 Bd) and the A7682E
modem (UART2) of the Gateway Pro, used for the modem measurements (design 3).

Build: `pio run` in this directory.

Flash only at explicit offsets; `pio run -t upload` would also write the
bootloader, which must never be touched on the board:

    esptool.py --chip esp32 -p <port> -b 460800 write_flash \
        0xE000 <framework>/tools/partitions/boot_app0.bin \
        0x10000 .pio/build/at-bridge/firmware.bin

Console commands (whole line starting with `#`): `#ON`, `#OFF`, `#STAT`.
Everything else is forwarded to the modem.

`#ON` is refused until the supply has been off for 12 s (also counted from
boot): the modem does not boot when it is powered again sooner.

`atd.py` (needs pyserial) holds the serial port, logs every line with a
timestamp and accepts writes over a unix socket. Opening the port resets the
ESP32, which also cuts the modem supply without `AT+CPOF`.

    atd.py serve <port> modem.log atd.sock &
    atd.py send atd.sock modem.log 'AT+CSQ'
    atd.py send atd.sock modem.log '#OFF' --timeout 8
    atd.py send atd.sock modem.log '<pdu>\x1a' --timeout 60 --raw

`send` stops at a final result, the `> ` prompt or a `#BRIDGE` reply; use
`--until REGEX` to wait for something else (for example `'SMS DONE'`).

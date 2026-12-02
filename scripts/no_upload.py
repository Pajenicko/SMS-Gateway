"""
Refuse PlatformIO's flashing targets for the Gateway Pro

`pio run -t upload` writes the bootloader at 0x1000 together with the app,
and the boards' bootloader (with app rollback) must never be rewritten.
Flash the app with esptool at explicit offsets instead (README.md):

  esptool.py --chip esp32 -p PORT -b 460800 write_flash \\
      0xE000 boot_app0.bin 0x10000 .pio/build/pro/firmware.bin
"""

Import("env")  # noqa: F821

REFUSED = {"upload", "uploadfs", "uploadfsota", "erase", "erase_upload"}

hit = sorted(REFUSED.intersection(COMMAND_LINE_TARGETS))  # noqa: F821
if hit:
    print(
        "no_upload.py: ERROR - target(s) %s refused for this board: they would write the bootloader "
        "(0x1000) or erase the flash. Flash with esptool at explicit offsets:\n"
        "  esptool.py --chip esp32 -p PORT -b 460800 write_flash 0xE000 boot_app0.bin "
        "0x10000 .pio/build/pro/firmware.bin" % ", ".join(hit)
    )
    env.Exit(1)  # noqa: F821

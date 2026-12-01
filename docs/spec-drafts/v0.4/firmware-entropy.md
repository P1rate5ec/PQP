# Cairn v0.4 draft: firmware entropy source on the ESP32-S3

**Status: DRAFT, not frozen.** AI-written, no human review. Written for plan
unit P3-FLASH on 2026-11-30, after the AI council's finding that the ESP32-S3
RNG is pseudo-random in a LoRa-only node (scratchpad
`council/member-impl.md`, finding 1). It is not part of the frozen
specification `docs/spec/cairn-wire-v0.3.md`, which is not edited. No
register address, bit name or rate below is typed from memory: each is quoted
from the source named beside it.

## Sources

- [TRM] Espressif, *ESP32-S3 Technical Reference Manual*, Version 1.8,
  Chapter 25 "Random Number Generator (RNG)", pages 920 to 922.
  <https://www.espressif.com/sites/default/files/documentation/esp32-s3_technical_reference_manual_en.pdf>
  (downloaded 2026-11-30, SHA-256
  `4484bf8a69035ec42a731c58c64ada6fbd1f1618c5559409f134d9ea083f444f`).
- [IDF] ESP-IDF documentation, ESP32-S3, "Random Number Generation".
  <https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/api-reference/system/random.html>
  (read 2026-11-30; a web page, no stable hash).

## What the vendor says

[TRM] §25.3: the values read from `RNG_DATA_REG` are "generated based on the
thermal noise in the system and the asynchronous clock mismatch". "Thermal
noise comes from the high-speed ADC or SAR ADC or both." When `RC_FAST_CLK`
is enabled for the digital core it is also sampled, but "to ensure maximum
entropy, it's recommended to always enable an ADC source as well". With SAR
ADC noise, "it is advisable to read the RNG_DATA_REG register at a maximum
rate of 500 kHz"; with high-speed ADC noise, "at a maximum rate of 5 MHz".

[TRM] §25.4: "make sure at least either the SAR ADC, high-speed ADC, or
RC_FAST_CLK is enabled. Otherwise, pseudo-random numbers will be returned."
The high-speed ADC "is enabled automatically when the Wi-Fi or Bluetooth
modules is enabled"; the SAR ADC "can be enabled by using the DIG ADC
controller" (TRM Chapter 39); `RC_FAST_CLK` "is enabled by setting the
RTC_CNTL_DIG_CLK8M_EN bit in the RTC_CNTL_CLK_CONF_REG register". The note
there: with Wi-Fi on, the high-speed ADC "can be saturated in some extreme
cases", so "it is advisable to also enable the SAR ADC as the noise source".

[IDF]: true random numbers only while the RF subsystem (Wi-Fi or Bluetooth)
is enabled, or while the SAR ADC source is enabled by
`bootloader_random_enable()` and not yet disabled, or in the second-stage
bootloader; "If none of the above conditions are true, the output of the RNG
should be considered as pseudo-random only." The page warns that
`bootloader_random_enable()` "is not safe if any other subsystem is
accessing the RF subsystem or the ADC at the same time".

## Requirement (proposed for §15, platform)

A Cairn node on the ESP32-S3 uses neither Wi-Fi nor Bluetooth, so the
high-speed ADC source is off. Therefore:

1. **E-1.** Every draw through the node's entropy source (the one
   `CheckedEntropy` that `Node::boot` wraps: ratchet secrets, Braid KeyGen and
   Encaps, the store's `wk_0` and reseeds, pairing randomness) is made while
   the **SAR ADC** noise source is enabled ([TRM] §25.4, [IDF]). `RC_FAST_CLK`
   alone does not meet E-1: [TRM] recommends an ADC source as well.
2. **E-2.** The platform `Entropy` implementation refuses (`PrimError::Entropy`)
   a draw when it cannot show that the SAR ADC source is on at that moment.
   A refused draw is a refused operation (R9); it never falls back to the
   pseudo-random output.
3. **E-3.** Reads of `RNG_DATA_REG` are paced at or below the SAR ADC rate
   [TRM] §25.3 gives (500 kHz).
4. **E-4.** The SAR ADC is not shared with another user (a battery voltage
   reading, for example) while a draw is in progress ([IDF] warning); the
   firmware serialises the two.
5. **E-5.** A test on the device shows E-2: with the source off, a draw is
   refused. Tests on the host cannot show any of E-1 to E-4.

`CheckedEntropy`'s continuous test (repeated or constant output) cannot tell
a pseudo-random generator from a true one, so it does not meet E-1 on its own.

## Open for the owner

- Whether the RF subsystem may be switched on only to gather entropy (the
  node has no Wi-Fi or Bluetooth use; [IDF] names it as a source).
- Whether to seed a DRBG from the hardware source at boot instead of drawing
  every secret from `RNG_DATA_REG`, and its reseed interval.
- The health tests (startup and continuous) for the SAR ADC source beyond
  `CheckedEntropy`'s; their parameters are a Phase 3 choice (`node.rs`).

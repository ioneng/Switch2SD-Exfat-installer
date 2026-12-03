#pragma once

#include <stdbool.h>
#include <switch.h>

/**
 * Extract the 32-byte SystemDeliveryInfo HMAC-SHA256 key strictly in RAM from
 * user-supplied Switch 1 `prod.keys` and an unpacked Switch 1 firmware folder
 * (`nx1_fw/`, `NX1_FW/`, or `nx1_firmware/`) on the Switch 2 SD card.
 *
 * When `local_info != NULL`, verifies the extracted key against `local_info`
 * using HMAC-SHA256. Wipes all key material from RAM before returning.
 */
bool KeyExtractorGetHmacKeyFromSd(u8 out_key[32],
                                  const char *data_dir,
                                  const NsSystemDeliveryInfo *local_info);

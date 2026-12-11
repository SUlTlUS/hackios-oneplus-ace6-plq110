/* SPDX-License-Identifier: MIT
 * Use the v57 DT property tables from this workspace's XNU 26 loader.
 * This header is only used when building the PLQ110 EFI application.
 */
struct identity_prop { const char *name; unsigned offset, length; };
#include "identity_v57.h"
#define identity_root v57_identity_root
#define identity_root_data v57_identity_root_data
#define identity_product v57_identity_product
#define identity_product_data v57_identity_product_data
#define identity_haptics v57_identity_haptics
#define identity_haptics_data v57_identity_haptics_data
#define identity_camera v57_identity_camera
#define identity_camera_data v57_identity_camera_data

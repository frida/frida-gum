/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __GUM_STALKER_ARM64_PRIV_H__
#define __GUM_STALKER_ARM64_PRIV_H__

#include "gumstalker.h"

#define GUM_STALKER_PRIVATE_BRANCH_TARGET_INDEX_BITS 14
#define GUM_STALKER_SHARED_BRANCH_TARGET_INDEX_BITS  20

G_BEGIN_DECLS

G_GNUC_INTERNAL void _gum_stalker_enumerate_current_code (
    GumFoundRangeFunc func, gpointer user_data);
G_GNUC_INTERNAL guint _gum_stalker_get_current_branch_target_index_bits (void);
G_GNUC_INTERNAL void _gum_stalker_set_code_range_size (GumStalker * self,
    gsize size);

G_END_DECLS

#endif

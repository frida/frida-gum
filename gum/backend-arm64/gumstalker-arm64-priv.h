/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __GUM_STALKER_ARM64_PRIV_H__
#define __GUM_STALKER_ARM64_PRIV_H__

#include "gumstalker.h"

G_BEGIN_DECLS

G_GNUC_INTERNAL void _gum_stalker_enumerate_current_code (
    GumFoundRangeFunc func, gpointer user_data);
G_GNUC_INTERNAL void _gum_stalker_set_code_range_size (GumStalker * self,
    gsize size);

G_END_DECLS

#endif

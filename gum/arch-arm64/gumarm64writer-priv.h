/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __GUM_ARM64_WRITER_PRIV_H__
#define __GUM_ARM64_WRITER_PRIV_H__

#include "gumarm64writer.h"

G_BEGIN_DECLS

G_GNUC_INTERNAL guint _gum_arm64_writer_count_pending_literals (
    GumArm64Writer * self);
G_GNUC_INTERNAL void _gum_arm64_writer_log_pending_literals (
    GumArm64Writer * self, guint start, GumMetalArray * log);

G_END_DECLS

#endif

/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __GUM_ARM_WRITER_PRIV_H__
#define __GUM_ARM_WRITER_PRIV_H__

#include "gumarmwriter.h"

G_BEGIN_DECLS

G_GNUC_INTERNAL void _gum_arm_writer_log_pending_literals (
    GumArmWriter * self, GumMetalArray * log);
G_GNUC_INTERNAL void _gum_arm_writer_put_address (GumArmWriter * self,
    GumAddress address);

G_END_DECLS

#endif

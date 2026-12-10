/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __GUM_X86_RELOCATOR_PRIV_H__
#define __GUM_X86_RELOCATOR_PRIV_H__

#include "gumx86relocator.h"

G_BEGIN_DECLS

G_GNUC_INTERNAL gboolean _gum_x86_relocator_write_one_no_label_spilling_to (
    GumX86Relocator * self, x86_reg segment, guint32 offset);

G_END_DECLS

#endif

/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __GUM_DARWIN_SYMBOLICATOR_PRIV_H__
#define __GUM_DARWIN_SYMBOLICATOR_PRIV_H__

#include "gum/gumdarwinsymbolicator.h"

G_BEGIN_DECLS

G_GNUC_INTERNAL gboolean _gum_darwin_symbolicator_add_modules (
    GumDarwinSymbolicator * self, GPtrArray * paths);

G_END_DECLS

#endif

/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __GUM_THUMB_WRITER_PRIV_H__
#define __GUM_THUMB_WRITER_PRIV_H__

#include "gumthumbwriter.h"

G_BEGIN_DECLS

G_GNUC_INTERNAL void _gum_thumb_writer_log_pending_literals (
    GumThumbWriter * self, GumMetalArray * log);
G_GNUC_INTERNAL void _gum_thumb_writer_put_address (GumThumbWriter * self,
    GumAddress address);

G_END_DECLS

#endif

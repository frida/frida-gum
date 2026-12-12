/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __GUM_FREEBSD_PRIV_H__
#define __GUM_FREEBSD_PRIV_H__

#include <glib.h>
#include <sys/types.h>
#include <sys/user.h>

G_BEGIN_DECLS

typedef gboolean (* GumFoundVmEntryFunc) (const struct kinfo_vmentry * entry,
    gpointer user_data);

G_GNUC_INTERNAL void _gum_freebsd_enumerate_vm_entries (pid_t pid,
    GumFoundVmEntryFunc func, gpointer user_data);
G_GNUC_INTERNAL gboolean _gum_freebsd_reserve_static_tls (
    const guint8 * thread_pointer, gsize size, gssize * offset);

G_END_DECLS

#endif

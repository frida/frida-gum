/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __GUM_STALKER_CACHE_PRIV_H__
#define __GUM_STALKER_CACHE_PRIV_H__

#include "gumstalkercache.h"

G_BEGIN_DECLS

typedef struct _GumStalkerCacheModuleTracker GumStalkerCacheModuleTracker;
typedef struct _GumStalkerCacheModule GumStalkerCacheModule;
typedef void (* GumFoundStalkerCacheModuleFunc) (
    const GumStalkerCacheModule * module, gpointer user_data);

struct _GumStalkerCacheModule
{
  const guint8 * id;
  GumAddress base;
  gsize size;
};

G_GNUC_INTERNAL GumStalkerCacheModuleTracker *
    _gum_stalker_cache_module_tracker_new (void);
G_GNUC_INTERNAL void _gum_stalker_cache_module_tracker_free (
    GumStalkerCacheModuleTracker * self);
G_GNUC_INTERNAL gboolean _gum_stalker_cache_module_tracker_has_changed (
    GumStalkerCacheModuleTracker * self);
G_GNUC_INTERNAL gboolean _gum_stalker_cache_module_tracker_enumerate_modules (
    GumStalkerCacheModuleTracker * self, GumFoundStalkerCacheModuleFunc func,
    gpointer user_data);
G_GNUC_INTERNAL gboolean _gum_stalker_cache_module_tracker_identify_module (
    GumStalkerCacheModuleTracker * self, GumAddress base, guint8 * id);

G_END_DECLS

#endif

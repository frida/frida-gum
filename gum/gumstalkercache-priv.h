/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __GUM_STALKER_CACHE_PRIV_H__
#define __GUM_STALKER_CACHE_PRIV_H__

#include "gumprocess.h"
#include "gumstalkercache.h"

#define GUM_STALKER_CACHE_IMAGE_ID_SIZE 16

G_BEGIN_DECLS

typedef struct _GumStalkerCacheModuleTracker GumStalkerCacheModuleTracker;
typedef struct _GumStalkerCacheModule GumStalkerCacheModule;
typedef void (* GumFoundStalkerCacheModuleFunc) (
    const GumStalkerCacheModule * module, gpointer user_data);
typedef struct _GumStalkerCacheTarget GumStalkerCacheTarget;
typedef struct _GumStalkerCacheImageHeader GumStalkerCacheImageHeader;
typedef struct _GumStalkerCacheContainer GumStalkerCacheContainer;

struct _GumStalkerCacheModule
{
  const guint8 * id;
  GumAddress base;
  gsize size;
};

struct _GumStalkerCacheTarget
{
  GumOS os;
  guint32 os_version;
};

struct _GumStalkerCacheImageHeader
{
  guint32 magic;
  guint32 version;
  guint64 payload_offset;
  guint64 payload_size;
  guint64 manifest_offset;
  guint32 n_live_entries;
  guint32 n_dead_entries;
  guint8 id[GUM_STALKER_CACHE_IMAGE_ID_SIZE];
};

struct _GumStalkerCacheContainer
{
  void (* wrap) (const GumStalkerCacheImage * image,
      const GumStalkerCacheImageHeader * header,
      const GumStalkerCacheTarget * target, const guint8 * id,
      GumMetalArray * prefix, GumMetalArray * suffix, guint64 * suffix_offset);
  gboolean (* find_header) (gconstpointer file, gsize size,
      GumStalkerCacheImageHeader * header);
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

G_GNUC_INTERNAL void _gum_stalker_cache_query_target (
    GumStalkerCacheTarget * target);

G_GNUC_INTERNAL extern const GumStalkerCacheContainer
    _gum_stalker_cache_macho_container;
G_GNUC_INTERNAL extern const GumStalkerCacheContainer
    _gum_stalker_cache_elf_container;

G_END_DECLS

#endif

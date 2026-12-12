/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __GUM_STALKER_CACHE_PRIV_H__
#define __GUM_STALKER_CACHE_PRIV_H__

#include "gumprocess.h"
#include "gumstalkercache.h"

#ifndef HAVE_WINDOWS
# include <limits.h>
#endif

#define GUM_STALKER_CACHE_IMAGE_ID_SIZE 16
#if defined (HAVE_WINDOWS)
# define GUM_STALKER_CACHE_FS_INVALID_HANDLE GSIZE_TO_POINTER (G_MAXSIZE)
# define GUM_STALKER_CACHE_FS_UTF16_PATH_MAX 260
# define GUM_STALKER_CACHE_FS_PATH_MAX (3 * GUM_STALKER_CACHE_FS_UTF16_PATH_MAX)
#elif defined (G_OS_NONE)
# define GUM_STALKER_CACHE_FS_INVALID_HANDLE NULL
# define GUM_STALKER_CACHE_FS_PATH_MAX PATH_MAX
#else
# define GUM_STALKER_CACHE_FS_INVALID_HANDLE -1
# define GUM_STALKER_CACHE_FS_PATH_MAX PATH_MAX
#endif

G_BEGIN_DECLS

typedef struct _GumStalkerCacheModuleTracker GumStalkerCacheModuleTracker;
typedef struct _GumStalkerCacheModule GumStalkerCacheModule;
typedef void (* GumFoundStalkerCacheModuleFunc) (
    const GumStalkerCacheModule * module, gpointer user_data);
typedef struct _GumStalkerCacheTarget GumStalkerCacheTarget;
typedef struct _GumStalkerCacheImageHeader GumStalkerCacheImageHeader;
typedef struct _GumStalkerCacheContainer GumStalkerCacheContainer;
typedef struct _GumStalkerCacheCodePatch GumStalkerCacheCodePatch;
#if defined (HAVE_WINDOWS) || defined (G_OS_NONE)
typedef gpointer GumStalkerCacheFsHandle;
#else
typedef gint GumStalkerCacheFsHandle;
#endif
typedef enum _GumStalkerCacheFsMode GumStalkerCacheFsMode;
typedef enum _GumStalkerCacheFsAccess GumStalkerCacheFsAccess;

struct _GumStalkerCacheModule
{
  const guint8 * id;
  GumAddress base;
  gsize size;
  const GumStalkerCacheSegment * segments;
  guint n_segments;
};

struct _GumStalkerCacheTarget
{
  GumOS os;
  guint32 os_version;
  guint32 page_size;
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

enum _GumStalkerCacheFsMode
{
  GUM_STALKER_CACHE_FS_READ,
  GUM_STALKER_CACHE_FS_EXECUTE,
  GUM_STALKER_CACHE_FS_UPDATE,
  GUM_STALKER_CACHE_FS_REPLACE,
};

enum _GumStalkerCacheFsAccess
{
  GUM_STALKER_CACHE_FS_CODE,
  GUM_STALKER_CACHE_FS_DATA,
};

struct _GumStalkerCacheContainer
{
  void (* wrap) (const GumStalkerCacheImage * image,
      const GumStalkerCacheImageHeader * header,
      const GumStalkerCacheTarget * target, const guint8 * id,
      GumMetalArray * prefix, GumMetalArray * suffix, guint64 * suffix_offset);
  gboolean (* find_header) (gconstpointer file, gsize size,
      GumStalkerCacheImageHeader * header);
  gboolean (* prepare_mapping) (GumStalkerCacheFsHandle handle,
      gconstpointer file, gsize size);
};

struct _GumStalkerCacheCodePatch
{
  guint32 * location;
  guint32 value;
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
#ifdef HAVE_LINUX
G_GNUC_INTERNAL gboolean _gum_stalker_cache_identify_mapping (
    const gchar * line, guint8 * id);
#endif

G_GNUC_INTERNAL gboolean _gum_stalker_cache_describe_own_module (
    GumFoundStalkerCacheModuleFunc func, gpointer user_data);

G_GNUC_INTERNAL void _gum_stalker_cache_query_target (
    GumStalkerCacheTarget * target);
#ifdef HAVE_DARWIN
G_GNUC_INTERNAL gboolean _gum_stalker_cache_runs_translated (void);
#endif
G_GNUC_INTERNAL void _gum_stalker_cache_hash_identity (gconstpointer identity,
    gsize size, guint8 * id);

G_GNUC_INTERNAL gboolean _gum_stalker_cache_fs_check_support (
    GError ** error);
G_GNUC_INTERNAL GumStalkerCacheFsHandle _gum_stalker_cache_fs_open (
    const gchar * path, GumStalkerCacheFsMode mode);
G_GNUC_INTERNAL void _gum_stalker_cache_fs_close (
    GumStalkerCacheFsHandle handle);
G_GNUC_INTERNAL void _gum_stalker_cache_fs_lock (
    GumStalkerCacheFsHandle handle);
G_GNUC_INTERNAL void _gum_stalker_cache_fs_unlock (
    GumStalkerCacheFsHandle handle);
G_GNUC_INTERNAL gboolean _gum_stalker_cache_fs_read (
    GumStalkerCacheFsHandle handle, gpointer buffer, gsize size,
    guint64 offset);
G_GNUC_INTERNAL gboolean _gum_stalker_cache_fs_write (
    GumStalkerCacheFsHandle handle, gconstpointer buffer, gsize size,
    guint64 offset);
G_GNUC_INTERNAL gboolean _gum_stalker_cache_fs_query_size (
    GumStalkerCacheFsHandle handle, guint64 * size);
G_GNUC_INTERNAL gpointer _gum_stalker_cache_fs_map (
    GumStalkerCacheFsHandle handle, gsize size);
G_GNUC_INTERNAL void _gum_stalker_cache_fs_unmap (gpointer data, gsize size);
#ifdef HAVE_DARWIN
G_GNUC_INTERNAL gboolean _gum_stalker_cache_fs_attach_signature (
    GumStalkerCacheFsHandle handle, guint64 offset, gsize size);
#endif
G_GNUC_INTERNAL gpointer _gum_stalker_cache_fs_map_private (
    GumStalkerCacheFsHandle handle, guint64 offset, gsize size,
    gpointer address, GumStalkerCacheView * view);
G_GNUC_INTERNAL gboolean _gum_stalker_cache_fs_protect (gpointer address,
    gsize size, GumStalkerCacheFsAccess access);
G_GNUC_INTERNAL void _gum_stalker_cache_fs_patch_code (gpointer page,
    gsize page_size, const GumStalkerCacheCodePatch * patches,
    guint n_patches);
G_GNUC_INTERNAL gboolean _gum_stalker_cache_fs_sync (
    GumStalkerCacheFsHandle handle);
G_GNUC_INTERNAL gboolean _gum_stalker_cache_fs_remove (const gchar * path);

G_GNUC_INTERNAL extern const GumStalkerCacheContainer
    _gum_stalker_cache_macho_container;
G_GNUC_INTERNAL extern const GumStalkerCacheContainer
    _gum_stalker_cache_elf_container;

G_END_DECLS

#endif

/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumstalkercache-priv.h"

#include "gum/gumbarebone.h"

#define GUM_MODULE_DIGEST_INITIAL G_GUINT64_CONSTANT (0xcbf29ce484222325)
#define GUM_MODULE_DIGEST_PRIME   G_GUINT64_CONSTANT (0x100000001b3)

typedef struct _GumModuleMeasurement GumModuleMeasurement;
typedef struct _GumEmitCacheModulesContext GumEmitCacheModulesContext;

struct _GumModuleMeasurement
{
  guint count;
  guint64 digest;
};

struct _GumStalkerCacheModuleTracker
{
  GumModuleMeasurement measurement;
};

struct _GumEmitCacheModulesContext
{
  GumFoundStalkerCacheModuleFunc func;
  gpointer user_data;
  GumModuleMeasurement measurement;
};

static void gum_measure_modules (GumModuleMeasurement * measurement);
static gboolean gum_measure_module (GumModule * module, gpointer user_data);
static void gum_module_measurement_init (GumModuleMeasurement * self);
static void gum_module_measurement_add (GumModuleMeasurement * self,
    GumModule * module);
static gboolean gum_emit_cache_module (GumModule * module, gpointer user_data);
static void gum_describe_module (GumModule * module, guint8 * id,
    GumStalkerCacheSegment * segment, GumStalkerCacheModule * cache_module);
static gboolean gum_identify_module (GumModule * module, guint8 * id);

GumStalkerCacheModuleTracker *
_gum_stalker_cache_module_tracker_new (void)
{
  return g_new0 (GumStalkerCacheModuleTracker, 1);
}

void
_gum_stalker_cache_module_tracker_free (GumStalkerCacheModuleTracker * self)
{
  g_free (self);
}

gboolean
_gum_stalker_cache_module_tracker_has_changed (
    GumStalkerCacheModuleTracker * self)
{
  GumModuleMeasurement measurement;

  gum_measure_modules (&measurement);

  return measurement.count != self->measurement.count ||
      measurement.digest != self->measurement.digest;
}

static void
gum_measure_modules (GumModuleMeasurement * measurement)
{
  gum_module_measurement_init (measurement);
  gum_process_enumerate_modules (gum_measure_module, measurement);
}

static gboolean
gum_measure_module (GumModule * module,
                    gpointer user_data)
{
  GumModuleMeasurement * measurement = user_data;

  gum_module_measurement_add (measurement, module);

  return TRUE;
}

static void
gum_module_measurement_init (GumModuleMeasurement * self)
{
  self->count = 0;
  self->digest = GUM_MODULE_DIGEST_INITIAL;
}

static void
gum_module_measurement_add (GumModuleMeasurement * self,
                            GumModule * module)
{
  const GumMemoryRange * range = gum_module_get_range (module);

  self->count++;
  self->digest = (self->digest ^ GUM_ADDRESS (module)) *
      GUM_MODULE_DIGEST_PRIME;
  self->digest = (self->digest ^ range->base_address) *
      GUM_MODULE_DIGEST_PRIME;
  self->digest = (self->digest ^ range->size) * GUM_MODULE_DIGEST_PRIME;
}

gboolean
_gum_stalker_cache_module_tracker_enumerate_modules (
    GumStalkerCacheModuleTracker * self,
    GumFoundStalkerCacheModuleFunc func,
    gpointer user_data)
{
  GumEmitCacheModulesContext ctx;

  ctx.func = func;
  ctx.user_data = user_data;
  gum_module_measurement_init (&ctx.measurement);

  gum_process_enumerate_modules (gum_emit_cache_module, &ctx);

  self->measurement = ctx.measurement;

  return TRUE;
}

static gboolean
gum_emit_cache_module (GumModule * module,
                       gpointer user_data)
{
  GumEmitCacheModulesContext * ctx = user_data;
  guint8 id[GUM_STALKER_CACHE_UNIT_ID_SIZE];
  GumStalkerCacheSegment segment;
  GumStalkerCacheModule cache_module;

  gum_describe_module (module, id, &segment, &cache_module);
  ctx->func (&cache_module, ctx->user_data);

  gum_module_measurement_add (&ctx->measurement, module);

  return TRUE;
}

static void
gum_describe_module (GumModule * module,
                     guint8 * id,
                     GumStalkerCacheSegment * segment,
                     GumStalkerCacheModule * cache_module)
{
  const GumMemoryRange * range = gum_module_get_range (module);

  segment->offset = 0;
  segment->size = range->size;

  cache_module->id = gum_identify_module (module, id) ? id : NULL;
  cache_module->base = range->base_address;
  cache_module->size = range->size;
  cache_module->segments = segment;
  cache_module->n_segments = 1;
}

static gboolean
gum_identify_module (GumModule * module,
                     guint8 * id)
{
  GBytes * identity;
  gconstpointer data;
  gsize size;

  identity = gum_barebone_query_module_identity (module);
  if (identity == NULL)
    return FALSE;

  data = g_bytes_get_data (identity, &size);
  _gum_stalker_cache_hash_identity (data, size, id);

  g_bytes_unref (identity);

  return TRUE;
}

gboolean
_gum_stalker_cache_module_tracker_identify_module (
    GumStalkerCacheModuleTracker * self,
    GumAddress base,
    guint8 * id)
{
  GumModule * module;
  gboolean identified;

  module = gum_process_find_module_by_address (base);
  if (module == NULL)
    return FALSE;

  identified = gum_identify_module (module, id);

  g_object_unref (module);

  return identified;
}

gboolean
_gum_stalker_cache_describe_own_module (GumFoundStalkerCacheModuleFunc func,
                                        gpointer user_data)
{
  GumModule * module;
  guint8 id[GUM_STALKER_CACHE_UNIT_ID_SIZE];
  GumStalkerCacheSegment segment;
  GumStalkerCacheModule cache_module;

  module = gum_process_find_module_by_address (GUM_ADDRESS (
      GUM_FUNCPTR_TO_POINTER (_gum_stalker_cache_describe_own_module)));
  if (module == NULL)
    return FALSE;

  gum_describe_module (module, id, &segment, &cache_module);

  g_object_unref (module);

  if (cache_module.id == NULL)
    return FALSE;

  func (&cache_module, user_data);

  return TRUE;
}

void
_gum_stalker_cache_query_target (GumStalkerCacheTarget * target)
{
  target->os = gum_process_get_native_os ();
  target->os_version = 0;
  target->page_size = gum_query_page_size ();
}

gboolean
_gum_stalker_cache_fs_check_support (GError ** error)
{
  if (gum_barebone_query_file_ops () != NULL)
    return TRUE;

  g_set_error (error, GUM_ERROR, GUM_ERROR_NOT_SUPPORTED,
      "Stalker's code cache is unavailable in this process: no file "
      "operations were provided through gum_barebone_query_file_ops()");
  return FALSE;
}

GumStalkerCacheFsHandle
_gum_stalker_cache_fs_open (const gchar * path,
                            GumStalkerCacheFsMode mode)
{
  GumBareboneFileMode file_mode;

  switch (mode)
  {
    case GUM_STALKER_CACHE_FS_READ:
    case GUM_STALKER_CACHE_FS_EXECUTE:
      file_mode = GUM_BAREBONE_FILE_READ;
      break;
    case GUM_STALKER_CACHE_FS_UPDATE:
      file_mode = GUM_BAREBONE_FILE_UPDATE;
      break;
    case GUM_STALKER_CACHE_FS_REPLACE:
    default:
      file_mode = GUM_BAREBONE_FILE_REPLACE;
      break;
  }

  return gum_barebone_query_file_ops ()->open (path, file_mode);
}

void
_gum_stalker_cache_fs_close (GumStalkerCacheFsHandle handle)
{
  gum_barebone_query_file_ops ()->close (handle);
}

void
_gum_stalker_cache_fs_lock (GumStalkerCacheFsHandle handle)
{
  gum_barebone_query_file_ops ()->lock (handle);
}

void
_gum_stalker_cache_fs_unlock (GumStalkerCacheFsHandle handle)
{
  gum_barebone_query_file_ops ()->unlock (handle);
}

gboolean
_gum_stalker_cache_fs_read (GumStalkerCacheFsHandle handle,
                            gpointer buffer,
                            gsize size,
                            guint64 offset)
{
  return gum_barebone_query_file_ops ()->read (handle, buffer, size, offset);
}

gboolean
_gum_stalker_cache_fs_write (GumStalkerCacheFsHandle handle,
                             gconstpointer buffer,
                             gsize size,
                             guint64 offset)
{
  return gum_barebone_query_file_ops ()->write (handle, buffer, size, offset);
}

gboolean
_gum_stalker_cache_fs_query_size (GumStalkerCacheFsHandle handle,
                                  guint64 * size)
{
  return gum_barebone_query_file_ops ()->query_size (handle, size);
}

gpointer
_gum_stalker_cache_fs_map (GumStalkerCacheFsHandle handle,
                           gsize size)
{
  gpointer data;

  data = gum_memory_allocate (NULL, size, gum_query_page_size (),
      GUM_PAGE_RW);
  if (data == NULL)
    return NULL;

  if (!_gum_stalker_cache_fs_read (handle, data, size, 0))
  {
    gum_memory_free (data, size);
    return NULL;
  }

  return data;
}

void
_gum_stalker_cache_fs_unmap (gpointer data,
                             gsize size)
{
  gum_memory_free (data, size);
}

gpointer
_gum_stalker_cache_fs_map_private (GumStalkerCacheFsHandle handle,
                                   guint64 offset,
                                   gsize size,
                                   gpointer address,
                                   GumStalkerCacheView * view)
{
  view->base = NULL;
  view->size = 0;

  return NULL;
}

gboolean
_gum_stalker_cache_fs_protect (gpointer address,
                               gsize size,
                               GumStalkerCacheFsAccess access)
{
  return gum_try_mprotect (address, size,
      (access == GUM_STALKER_CACHE_FS_CODE) ? GUM_PAGE_RX : GUM_PAGE_RW);
}

void
_gum_stalker_cache_fs_patch_code (gpointer page,
                                  gsize page_size,
                                  const GumStalkerCacheCodePatch * patches,
                                  guint n_patches)
{
  guint i;

  gum_mprotect (page, page_size, GUM_PAGE_RWX);
  for (i = 0; i != n_patches; i++)
    g_atomic_int_set ((gint *) patches[i].location, patches[i].value);
  gum_mprotect (page, page_size, GUM_PAGE_RX);
  gum_clear_cache (page, page_size);
}

gboolean
_gum_stalker_cache_fs_sync (GumStalkerCacheFsHandle handle)
{
  return gum_barebone_query_file_ops ()->sync (handle);
}

gboolean
_gum_stalker_cache_fs_remove (const gchar * path)
{
  return gum_barebone_query_file_ops ()->remove (path);
}

G_GNUC_WEAK GBytes *
gum_barebone_query_module_identity (GumModule * module)
{
  return NULL;
}

G_GNUC_WEAK const GumBareboneFileOps *
gum_barebone_query_file_ops (void)
{
  return NULL;
}

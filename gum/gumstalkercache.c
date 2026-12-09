/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumstalkercache-priv.h"

#include "gummemory-priv.h"
#include "gummetalarray.h"
#include "gummetalhash.h"

#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>

#define GUM_STALKER_CACHE_FILE_MAGIC   0x6b6c7473
#define GUM_STALKER_CACHE_FILE_VERSION 1
#define GUM_STALKER_CACHE_RECORD_MAGIC 0x64726372
#define GUM_STALKER_CACHE_INDEX_MAGIC  0x78646e69
#define GUM_STALKER_CACHE_INDEX_MAX_DEPTH 16
#define GUM_STALKER_CACHE_FLUSH_THRESHOLD (512 * 1024)
#define GUM_STALKER_CACHE_RECIPE_NAME_LENGTH 32
#define GUM_STALKER_CACHE_IMAGE_MAGIC  0x67616d69
#define GUM_STALKER_CACHE_IMAGE_VERSION 3
#define GUM_STALKER_CACHE_IMAGE_PAYLOAD_OFFSET (16 * 1024)
#define GUM_STALKER_CACHE_RECORDS_SUFFIX ".cache"
#define GUM_STALKER_CACHE_IMAGE_SUFFIX ".image"
#define GUM_STALKER_CACHE_IMAGE_TEMP_SUFFIX ".image.tmp"
#define GUM_STALKER_CACHE_IMAGE_ID_LANES 2

#ifdef HAVE_DARWIN
# define GUM_STALKER_CACHE_CONTAINER _gum_stalker_cache_macho_container
#else
# define GUM_STALKER_CACHE_CONTAINER _gum_stalker_cache_elf_container
#endif

typedef struct _GumStalkerCacheUnidentifiedModule
    GumStalkerCacheUnidentifiedModule;
typedef struct _GumStalkerCacheFile GumStalkerCacheFile;
typedef struct _GumStalkerCacheFileHeader GumStalkerCacheFileHeader;
typedef struct _GumStalkerCacheRecordHeader GumStalkerCacheRecordHeader;
typedef struct _GumStalkerCacheIndexHeader GumStalkerCacheIndexHeader;
typedef struct _GumStalkerCacheIndexEntry GumStalkerCacheIndexEntry;
typedef struct _GumStalkerCacheImageIdentity GumStalkerCacheImageIdentity;

struct _GumStalkerCache
{
  gint ref_count;

  GMutex mutex;
  gchar * directory;

  GumMetalHashTable * units;
  GumMetalArray loaded_units;
  GumMetalArray unidentified_modules;
  GumStalkerCacheModuleTracker * tracker;
  GumMetalArray discovered_units;
  GumMetalArray discovered_unidentified_modules;
  gint unit_generation;

  GumMetalArray recipes;
};

struct _GumStalkerCacheUnidentifiedModule
{
  GumAddress base;
  gsize size;
  gboolean unidentifiable;
};

struct _GumStalkerCacheRecipe
{
  gchar name[GUM_STALKER_CACHE_RECIPE_NAME_LENGTH + 1];
  guint8 * data;
  gsize size;
  GumStalkerCacheBuildImageFunc build_image;
  GumMetalHashTable * files;
};

struct _GumStalkerCacheFile
{
  GumStalkerCacheRecipe * recipe;
  const GumStalkerCacheUnit * unit;
  gint fd;
  guint64 committed_size;
  GumStalkerCacheBlob * mapping;
  GumMetalHashTable * index;
  guint64 last_index;
  guint32 index_depth;

  GumMetalHashTable * pending;
  gsize pending_size;

  gboolean image_outdated;
};

struct _GumStalkerCacheFileHeader
{
  guint32 magic;
  guint32 version;
  guint64 committed_size;
  guint64 last_index;
};

struct _GumStalkerCacheBlob
{
  gint ref_count;
  gboolean is_mapped;
  gpointer data;
  gsize size;
};

struct _GumStalkerCacheRecordHeader
{
  guint32 magic;
  guint32 size;
  guint64 key;
  guint64 checksum;
};

struct _GumStalkerCacheIndexHeader
{
  guint32 magic;
  guint32 n_entries;
  guint64 previous;
  guint32 depth;
  guint32 padding;
  guint64 checksum;
};

struct _GumStalkerCacheIndexEntry
{
  guint64 key;
  guint64 position;
};

struct _GumStalkerCacheImageIdentity
{
  guint64 lane;
  guint32 version;
  guint8 unit_id[GUM_STALKER_CACHE_UNIT_ID_SIZE];
  gchar recipe[GUM_STALKER_CACHE_RECIPE_NAME_LENGTH];
  GumStalkerCacheTarget target;
  guint64 manifest[GUM_STALKER_CACHE_IMAGE_ID_LANES];
};

static guint gum_hash_unit_id (gconstpointer id);
static gboolean gum_unit_ids_equal (gconstpointer a, gconstpointer b);
static void gum_stalker_cache_discover_units (GumStalkerCache * self);
static void gum_stalker_cache_collect_module (
    const GumStalkerCacheModule * module, gpointer user_data);
static void gum_stalker_cache_flush_files (GumStalkerCache * self);
static GumStalkerCacheUnit * gum_stalker_cache_lookup_loaded_unit (
    GumStalkerCache * self, GumAddress address);
static GumStalkerCacheUnit * gum_stalker_cache_discover_unit_at (
    GumStalkerCache * self, GumAddress address);
static GumStalkerCacheUnidentifiedModule *
    gum_stalker_cache_lookup_unidentified_module (GumStalkerCache * self,
    GumAddress address);
static GumStalkerCacheUnit * gum_stalker_cache_identify_module (
    GumStalkerCache * self, GumStalkerCacheUnidentifiedModule * module);
static void gum_stalker_cache_insert_loaded_unit (GumStalkerCache * self,
    GumStalkerCacheUnit * unit);
static GumStalkerCacheUnit * gum_stalker_cache_lookup_unit_by_id (
    GumStalkerCache * self, const guint8 * id);
static void gum_stalker_cache_identify_remaining_modules (
    GumStalkerCache * self);
static GumStalkerCacheFile * gum_stalker_cache_obtain_file (
    GumStalkerCache * self, GumStalkerCacheRecipe * recipe,
    const GumStalkerCacheUnit * unit);
static gboolean gum_stalker_cache_format_path (GumStalkerCache * self,
    GumStalkerCacheRecipe * recipe, const GumStalkerCacheUnit * unit,
    const gchar * suffix, gchar * path);
static gpointer gum_stalker_cache_map_image_file (const gchar * path,
    GumStalkerCacheImageHeader * header, gsize * size);
static gint gum_compare_units (gconstpointer a, gconstpointer b);
static gint gum_compare_unidentified_modules (gconstpointer a,
    gconstpointer b);
static GumStalkerCacheUnit * gum_stalker_cache_obtain_unit (
    GumStalkerCache * self, const guint8 * id);

static void gum_stalker_cache_recipe_free (GumStalkerCacheRecipe * recipe);

static GumStalkerCacheFile * gum_stalker_cache_file_open (const gchar * path,
    GumStalkerCacheRecipe * recipe, const GumStalkerCacheUnit * unit);
static void gum_stalker_cache_file_close (GumStalkerCacheFile * self);
static void gum_stalker_cache_file_store (GumStalkerCacheFile * self,
    guint64 key, gconstpointer data, gsize size);
static gboolean gum_stalker_cache_file_lookup (GumStalkerCacheFile * self,
    guint64 key, GumStalkerCacheRecord * record);
static gboolean gum_stalker_cache_file_read_record (GumStalkerCacheFile * self,
    guint64 key, guint64 position, GumStalkerCacheEntry * entry);
static void gum_stalker_cache_file_flush (GumStalkerCacheFile * self);
static void gum_stalker_cache_file_update_image (GumStalkerCacheFile * self,
    GumStalkerCache * cache);
static void gum_stalker_cache_file_maybe_build_image (
    GumStalkerCacheFile * self, GumStalkerCache * cache);
static gboolean gum_stalker_cache_file_extend_image (GumStalkerCacheFile * self,
    const guint8 * base, const GumStalkerCacheImageHeader * header,
    const GumMetalArray * entries, GumStalkerCacheImage * image);
static void gum_stalker_cache_file_collect_entries (GumStalkerCacheFile * self,
    GumMetalArray * entries);
static gint gum_compare_entries_by_position (gconstpointer a,
    gconstpointer b);
static void gum_stalker_cache_file_write_image (GumStalkerCacheFile * self,
    GumStalkerCache * cache, GumStalkerCacheImage * image);
static void gum_stalker_cache_file_derive_image_id (GumStalkerCacheFile * self,
    const GumStalkerCacheImage * image, const GumStalkerCacheTarget * target,
    guint8 * id);
static gboolean gum_stalker_cache_file_read_header (GumStalkerCacheFile * self,
    GumStalkerCacheFileHeader * header);
static void gum_stalker_cache_file_write_initial_header (
    GumStalkerCacheFile * self);
static void gum_stalker_cache_file_map (GumStalkerCacheFile * self,
    guint64 committed_size);
static void gum_stalker_cache_file_read_index (GumStalkerCacheFile * self,
    guint64 newest, guint64 known, GumMetalHashTable * entries,
    guint32 * depth);
static void gum_stalker_cache_file_drop_committed_pending (
    GumStalkerCacheFile * self, GumMetalHashTable * committed);
static gsize gum_stalker_cache_file_measure_pending (GumStalkerCacheFile * self,
    gboolean write_full_index, guint * n_entries);
static guint8 * gum_stalker_cache_file_put_pending (GumStalkerCacheFile * self,
    guint8 * cursor, guint64 base_position, GumMetalHashTable * positions);
static void gum_stalker_cache_file_put_index (GumStalkerCacheFile * self,
    guint8 * cursor, guint n_entries, guint32 depth,
    GumMetalHashTable * positions, gboolean write_full_index);
static void gum_stalker_cache_file_clear_pending (GumStalkerCacheFile * self);

static void gum_stalker_cache_image_init (GumStalkerCacheImage * image);
static void gum_stalker_cache_image_put_manifest (GumStalkerCacheImage * self,
    GumStalkerCacheImageHeader * header);
static gint gum_compare_manifest_entries (gconstpointer a, gconstpointer b);
static const GumStalkerCacheManifestEntry * gum_find_manifest_entry (
    const GumStalkerCacheManifestEntry * entries, guint n_entries, guint64 key);
static gboolean gum_manifest_contains (
    const GumStalkerCacheManifestEntry * entries, guint n_entries,
    const GumStalkerCacheEntry * entry);
static guint gum_find_first_manifest_entry (
    const GumStalkerCacheManifestEntry * entries, guint n_entries,
    guint64 key);
static void gum_stalker_cache_image_inherit_manifest (
    GumStalkerCacheImage * self, const GumStalkerCacheManifestEntry * live,
    guint n_live, const GumStalkerCacheManifestEntry * dead, guint n_dead,
    const GumMetalArray * killed);
static gint gum_compare_keys (gconstpointer a, gconstpointer b);
static void gum_stalker_cache_image_sort_code_markers (
    GumStalkerCacheImage * self);
static gint gum_compare_function_starts (gconstpointer a, gconstpointer b);
static gint gum_compare_image_data (gconstpointer a, gconstpointer b);
static void gum_stalker_cache_image_clear (GumStalkerCacheImage * image);

static gboolean gum_stalker_cache_image_header_is_valid (
    const GumStalkerCacheImageHeader * header, guint64 file_size);

static GumStalkerCacheBlob * gum_stalker_cache_blob_new_copy (
    gconstpointer data, gsize size);
static GumStalkerCacheBlob * gum_stalker_cache_blob_new_mapping (
    gpointer data, gsize size);
static GumStalkerCacheBlob * gum_stalker_cache_blob_ref (
    GumStalkerCacheBlob * blob);
static void gum_stalker_cache_blob_unref (GumStalkerCacheBlob * blob);

static guint64 gum_compute_checksum (gconstpointer data, gsize size);
static guint64 gum_mix (guint64 value);
static gsize gum_pad_size (gsize size);

GumStalkerCache *
_gum_stalker_cache_new (const gchar * directory)
{
  GumStalkerCache * self;

  self = g_new0 (GumStalkerCache, 1);
  self->ref_count = 1;

  g_mutex_init (&self->mutex);
  self->directory = g_strdup (directory);
  g_mkdir_with_parents (directory, 0700);

  self->units = gum_metal_hash_table_new_full (gum_hash_unit_id,
      gum_unit_ids_equal, NULL, gum_internal_free);
  gum_metal_array_init (&self->loaded_units, sizeof (GumStalkerCacheUnit *));
  gum_metal_array_init (&self->unidentified_modules,
      sizeof (GumStalkerCacheUnidentifiedModule));
  self->tracker = _gum_stalker_cache_module_tracker_new ();
  gum_metal_array_init (&self->discovered_units, sizeof (GumStalkerCacheUnit));
  gum_metal_array_init (&self->discovered_unidentified_modules,
      sizeof (GumStalkerCacheUnidentifiedModule));

  gum_stalker_cache_discover_units (self);

  gum_metal_array_init (&self->recipes, sizeof (GumStalkerCacheRecipe *));

  return self;
}

GumStalkerCache *
_gum_stalker_cache_ref (GumStalkerCache * self)
{
  g_atomic_int_inc (&self->ref_count);

  return self;
}

void
_gum_stalker_cache_unref (GumStalkerCache * self)
{
  guint i;

  if (!g_atomic_int_dec_and_test (&self->ref_count))
    return;

  gum_stalker_cache_flush_files (self);

  for (i = 0; i != self->recipes.length; i++)
  {
    gum_stalker_cache_recipe_free (*((GumStalkerCacheRecipe **)
        gum_metal_array_element_at (&self->recipes, i)));
  }
  gum_metal_array_free (&self->recipes);

  gum_metal_array_free (&self->discovered_unidentified_modules);
  gum_metal_array_free (&self->discovered_units);
  _gum_stalker_cache_module_tracker_free (self->tracker);
  gum_metal_array_free (&self->unidentified_modules);
  gum_metal_array_free (&self->loaded_units);
  gum_metal_hash_table_unref (self->units);

  g_free (self->directory);
  g_mutex_clear (&self->mutex);

  g_free (self);
}

const GumStalkerCacheUnit *
_gum_stalker_cache_find_unit (GumStalkerCache * self,
                              GumAddress address)
{
  GumStalkerCacheUnit * unit;

  g_mutex_lock (&self->mutex);

  unit = gum_stalker_cache_lookup_loaded_unit (self, address);
  if (unit == NULL)
    unit = gum_stalker_cache_discover_unit_at (self, address);

  g_mutex_unlock (&self->mutex);

  return unit;
}

const GumStalkerCacheUnit *
_gum_stalker_cache_find_unit_by_id (GumStalkerCache * self,
                                    const guint8 * id)
{
  GumStalkerCacheUnit * unit;

  g_mutex_lock (&self->mutex);

  unit = gum_stalker_cache_lookup_unit_by_id (self, id);
  if (unit == NULL &&
      _gum_stalker_cache_module_tracker_has_changed (self->tracker))
  {
    gum_stalker_cache_discover_units (self);
    unit = gum_stalker_cache_lookup_unit_by_id (self, id);
  }

  if (unit == NULL)
  {
    gum_stalker_cache_identify_remaining_modules (self);
    unit = gum_stalker_cache_lookup_unit_by_id (self, id);
  }

  g_mutex_unlock (&self->mutex);

  return unit;
}

guint
_gum_stalker_cache_get_unit_generation (GumStalkerCache * self)
{
  return g_atomic_int_get (&self->unit_generation);
}

GumStalkerCacheRecipe *
_gum_stalker_cache_obtain_recipe (GumStalkerCache * self,
                                  gconstpointer recipe,
                                  gsize size,
                                  GumStalkerCacheBuildImageFunc build_image)
{
  GumStalkerCacheRecipe * result = NULL;
  gchar * digest;
  guint i;

  digest = g_compute_checksum_for_data (G_CHECKSUM_SHA256, recipe, size);
  digest[GUM_STALKER_CACHE_RECIPE_NAME_LENGTH] = '\0';

  g_mutex_lock (&self->mutex);

  for (i = 0; i != self->recipes.length; i++)
  {
    GumStalkerCacheRecipe * candidate = *((GumStalkerCacheRecipe **)
        gum_metal_array_element_at (&self->recipes, i));

    if (strcmp (candidate->name, digest) == 0)
    {
      result = candidate;
      break;
    }
  }

  if (result == NULL)
  {
    result = gum_internal_calloc (1, sizeof (GumStalkerCacheRecipe));
    strcpy (result->name, digest);
    result->data = gum_internal_malloc (size);
    memcpy (result->data, recipe, size);
    result->size = size;
    result->build_image = build_image;
    result->files = gum_metal_hash_table_new_full (NULL, NULL, NULL,
        (GDestroyNotify) gum_stalker_cache_file_close);

    *((GumStalkerCacheRecipe **) gum_metal_array_append (&self->recipes)) =
        result;
  }

  g_mutex_unlock (&self->mutex);

  g_free (digest);

  return result;
}

gboolean
_gum_stalker_cache_lookup (GumStalkerCache * self,
                           GumStalkerCacheRecipe * recipe,
                           const GumStalkerCacheUnit * unit,
                           guint64 key,
                           GumStalkerCacheRecord * record)
{
  gboolean found;

  g_mutex_lock (&self->mutex);

  found = gum_stalker_cache_file_lookup (
      gum_stalker_cache_obtain_file (self, recipe, unit), key, record);

  g_mutex_unlock (&self->mutex);

  return found;
}

void
_gum_stalker_cache_record_release (GumStalkerCacheRecord * record)
{
  gum_stalker_cache_blob_unref (record->blob);
}

void
_gum_stalker_cache_store (GumStalkerCache * self,
                          GumStalkerCacheRecipe * recipe,
                          const GumStalkerCacheUnit * unit,
                          guint64 key,
                          gconstpointer data,
                          gsize size)
{
  g_mutex_lock (&self->mutex);

  gum_stalker_cache_file_store (
      gum_stalker_cache_obtain_file (self, recipe, unit), key, data, size);

  g_mutex_unlock (&self->mutex);
}

void
_gum_stalker_cache_outdate_image (GumStalkerCache * self,
                                  GumStalkerCacheRecipe * recipe,
                                  const GumStalkerCacheUnit * unit)
{
  g_mutex_lock (&self->mutex);

  gum_stalker_cache_obtain_file (self, recipe, unit)->image_outdated = TRUE;

  g_mutex_unlock (&self->mutex);
}

void
_gum_stalker_cache_flush (GumStalkerCache * self)
{
  g_mutex_lock (&self->mutex);
  gum_stalker_cache_flush_files (self);
  g_mutex_unlock (&self->mutex);
}

gboolean
_gum_stalker_cache_map_image (GumStalkerCache * self,
                              GumStalkerCacheRecipe * recipe,
                              const GumStalkerCacheUnit * unit,
                              GumStalkerCacheRecord * image)
{
  gchar path[PATH_MAX];
  GumStalkerCacheImageHeader header;
  gsize size;
  gpointer data;

  if (!gum_stalker_cache_format_path (self, recipe, unit,
      GUM_STALKER_CACHE_IMAGE_SUFFIX, path))
  {
    return FALSE;
  }

  data = gum_stalker_cache_map_image_file (path, &header, &size);
  if (data == NULL)
    return FALSE;

  image->data = (guint8 *) data + header.payload_offset;
  image->size = header.payload_size;
  image->blob = gum_stalker_cache_blob_new_mapping (data, size);

  return TRUE;
}

static guint
gum_hash_unit_id (gconstpointer id)
{
  guint hash;

  memcpy (&hash, id, sizeof (hash));

  return hash;
}

static gboolean
gum_unit_ids_equal (gconstpointer a,
                    gconstpointer b)
{
  return memcmp (a, b, GUM_STALKER_CACHE_UNIT_ID_SIZE) == 0;
}

static void
gum_stalker_cache_discover_units (GumStalkerCache * self)
{
  GumMetalArray unidentified_modules;
  guint i;

  gum_metal_array_remove_all (&self->discovered_units);
  gum_metal_array_remove_all (&self->discovered_unidentified_modules);

  if (!_gum_stalker_cache_module_tracker_enumerate_modules (self->tracker,
      gum_stalker_cache_collect_module, self))
  {
    return;
  }

  gum_metal_array_remove_all (&self->loaded_units);

  for (i = 0; i != self->discovered_units.length; i++)
  {
    const GumStalkerCacheUnit * discovered =
        gum_metal_array_element_at (&self->discovered_units, i);
    GumStalkerCacheUnit * unit;

    unit = gum_stalker_cache_obtain_unit (self, discovered->id);
    unit->base = discovered->base;
    unit->size = discovered->size;

    *((GumStalkerCacheUnit **) gum_metal_array_append (&self->loaded_units)) =
        unit;
  }

  qsort (self->loaded_units.data, self->loaded_units.length,
      sizeof (GumStalkerCacheUnit *), gum_compare_units);

  unidentified_modules = self->unidentified_modules;
  self->unidentified_modules = self->discovered_unidentified_modules;
  self->discovered_unidentified_modules = unidentified_modules;

  qsort (self->unidentified_modules.data, self->unidentified_modules.length,
      sizeof (GumStalkerCacheUnidentifiedModule),
      gum_compare_unidentified_modules);

  g_atomic_int_inc (&self->unit_generation);
}

static void
gum_stalker_cache_collect_module (const GumStalkerCacheModule * module,
                                  gpointer user_data)
{
  GumStalkerCache * self = user_data;

  if (module->id != NULL)
  {
    GumStalkerCacheUnit * unit =
        gum_metal_array_append (&self->discovered_units);

    memcpy (unit->id, module->id, sizeof (unit->id));
    unit->base = module->base;
    unit->size = module->size;
  }
  else
  {
    GumStalkerCacheUnidentifiedModule * unidentified =
        gum_metal_array_append (&self->discovered_unidentified_modules);

    unidentified->base = module->base;
    unidentified->size = module->size;
    unidentified->unidentifiable = FALSE;
  }
}

static void
gum_stalker_cache_flush_files (GumStalkerCache * self)
{
  guint i;

  for (i = 0; i != self->recipes.length; i++)
  {
    GumStalkerCacheRecipe * recipe = *((GumStalkerCacheRecipe **)
        gum_metal_array_element_at (&self->recipes, i));
    GumMetalHashTableIter iter;
    GumStalkerCacheFile * file;

    gum_metal_hash_table_iter_init (&iter, recipe->files);
    while (gum_metal_hash_table_iter_next (&iter, NULL, (gpointer *) &file))
    {
      gum_stalker_cache_file_flush (file);
      gum_stalker_cache_file_update_image (file, self);
    }
  }
}

static GumStalkerCacheUnit *
gum_stalker_cache_lookup_loaded_unit (GumStalkerCache * self,
                                      GumAddress address)
{
  GumStalkerCacheUnit ** units = self->loaded_units.data;
  guint low, high;

  low = 0;
  high = self->loaded_units.length;
  while (low != high)
  {
    guint middle = low + ((high - low) / 2);
    GumStalkerCacheUnit * unit = units[middle];

    if (address < unit->base)
      high = middle;
    else if (address >= unit->base + unit->size)
      low = middle + 1;
    else
      return unit;
  }

  return NULL;
}

static GumStalkerCacheUnit *
gum_stalker_cache_discover_unit_at (GumStalkerCache * self,
                                    GumAddress address)
{
  GumStalkerCacheUnidentifiedModule * module;

  module = gum_stalker_cache_lookup_unidentified_module (self, address);
  if (module != NULL && module->unidentifiable)
    return NULL;

  if (_gum_stalker_cache_module_tracker_has_changed (self->tracker))
  {
    GumStalkerCacheUnit * unit;

    gum_stalker_cache_discover_units (self);

    unit = gum_stalker_cache_lookup_loaded_unit (self, address);
    if (unit != NULL)
      return unit;

    module = gum_stalker_cache_lookup_unidentified_module (self, address);
  }

  if (module == NULL)
    return NULL;

  return gum_stalker_cache_identify_module (self, module);
}

static GumStalkerCacheUnidentifiedModule *
gum_stalker_cache_lookup_unidentified_module (GumStalkerCache * self,
                                              GumAddress address)
{
  GumStalkerCacheUnidentifiedModule * modules =
      self->unidentified_modules.data;
  guint low, high;

  low = 0;
  high = self->unidentified_modules.length;
  while (low != high)
  {
    guint middle = low + ((high - low) / 2);
    GumStalkerCacheUnidentifiedModule * module = &modules[middle];

    if (address < module->base)
      high = middle;
    else if (address >= module->base + module->size)
      low = middle + 1;
    else
      return module;
  }

  return NULL;
}

static GumStalkerCacheUnit *
gum_stalker_cache_identify_module (GumStalkerCache * self,
                                   GumStalkerCacheUnidentifiedModule * module)
{
  guint8 id[GUM_STALKER_CACHE_UNIT_ID_SIZE];
  GumStalkerCacheUnit * unit;

  if (!_gum_stalker_cache_module_tracker_identify_module (self->tracker,
      module->base, id))
  {
    module->unidentifiable = TRUE;
    return NULL;
  }

  unit = gum_stalker_cache_obtain_unit (self, id);
  unit->base = module->base;
  unit->size = module->size;

  gum_stalker_cache_insert_loaded_unit (self, unit);

  gum_metal_array_remove_at (&self->unidentified_modules,
      module - (GumStalkerCacheUnidentifiedModule *)
          self->unidentified_modules.data);

  return unit;
}

static void
gum_stalker_cache_insert_loaded_unit (GumStalkerCache * self,
                                      GumStalkerCacheUnit * unit)
{
  GumStalkerCacheUnit ** units = self->loaded_units.data;
  guint low, high;

  low = 0;
  high = self->loaded_units.length;
  while (low != high)
  {
    guint middle = low + ((high - low) / 2);

    if (unit->base < units[middle]->base)
      high = middle;
    else
      low = middle + 1;
  }

  *((GumStalkerCacheUnit **) gum_metal_array_insert_at (&self->loaded_units,
      low)) = unit;
}

static GumStalkerCacheUnit *
gum_stalker_cache_lookup_unit_by_id (GumStalkerCache * self,
                                     const guint8 * id)
{
  GumStalkerCacheUnit * unit;

  unit = gum_metal_hash_table_lookup (self->units, id);
  if (unit == NULL ||
      gum_stalker_cache_lookup_loaded_unit (self, unit->base) != unit)
  {
    return NULL;
  }

  return unit;
}

static void
gum_stalker_cache_identify_remaining_modules (GumStalkerCache * self)
{
  guint i;

  i = 0;
  while (i != self->unidentified_modules.length)
  {
    GumStalkerCacheUnidentifiedModule * module =
        gum_metal_array_element_at (&self->unidentified_modules, i);

    if (module->unidentifiable ||
        gum_stalker_cache_identify_module (self, module) == NULL)
    {
      i++;
    }
  }
}

static GumStalkerCacheFile *
gum_stalker_cache_obtain_file (GumStalkerCache * self,
                               GumStalkerCacheRecipe * recipe,
                               const GumStalkerCacheUnit * unit)
{
  GumStalkerCacheFile * file;
  gchar path[PATH_MAX];

  file = gum_metal_hash_table_lookup (recipe->files, unit);
  if (file != NULL)
    return file;

  file = gum_stalker_cache_file_open (
      gum_stalker_cache_format_path (self, recipe, unit,
          GUM_STALKER_CACHE_RECORDS_SUFFIX, path)
        ? path
        : NULL,
      recipe, unit);
  gum_metal_hash_table_insert (recipe->files, (gpointer) unit, file);

  return file;
}

static gboolean
gum_stalker_cache_format_path (GumStalkerCache * self,
                               GumStalkerCacheRecipe * recipe,
                               const GumStalkerCacheUnit * unit,
                               const gchar * suffix,
                               gchar * path)
{
  gsize directory_length;
  gchar * cursor;
  guint i;

  directory_length = strlen (self->directory);
  if (directory_length + 1 + (2 * GUM_STALKER_CACHE_UNIT_ID_SIZE) + 1 +
      GUM_STALKER_CACHE_RECIPE_NAME_LENGTH +
      sizeof (GUM_STALKER_CACHE_IMAGE_TEMP_SUFFIX) > PATH_MAX)
  {
    return FALSE;
  }

  cursor = path;
  memcpy (cursor, self->directory, directory_length);
  cursor += directory_length;
  *cursor++ = '/';
  for (i = 0; i != GUM_STALKER_CACHE_UNIT_ID_SIZE; i++)
  {
    *cursor++ = "0123456789abcdef"[unit->id[i] >> 4];
    *cursor++ = "0123456789abcdef"[unit->id[i] & 0xf];
  }
  *cursor++ = '-';
  memcpy (cursor, recipe->name, GUM_STALKER_CACHE_RECIPE_NAME_LENGTH);
  cursor += GUM_STALKER_CACHE_RECIPE_NAME_LENGTH;
  strcpy (cursor, suffix);

  return TRUE;
}

static gpointer
gum_stalker_cache_map_image_file (const gchar * path,
                                  GumStalkerCacheImageHeader * header,
                                  gsize * size)
{
  gint fd;
  gpointer data;
  struct stat st;

  fd = open (path, O_RDONLY | O_CLOEXEC);
  if (fd == -1)
    return NULL;

  data = MAP_FAILED;
  if (fstat (fd, &st) == 0 && st.st_size != 0)
    data = mmap (NULL, st.st_size, PROT_READ, MAP_SHARED, fd, 0);

  close (fd);

  if (data == MAP_FAILED)
    return NULL;

  if (!GUM_STALKER_CACHE_CONTAINER.find_header (data, st.st_size, header) ||
      !gum_stalker_cache_image_header_is_valid (header, st.st_size))
  {
    munmap (data, st.st_size);
    return NULL;
  }

  *size = st.st_size;

  return data;
}

static gint
gum_compare_units (gconstpointer a,
                   gconstpointer b)
{
  const GumStalkerCacheUnit * unit_a = *((GumStalkerCacheUnit **) a);
  const GumStalkerCacheUnit * unit_b = *((GumStalkerCacheUnit **) b);

  if (unit_a->base < unit_b->base)
    return -1;
  if (unit_a->base > unit_b->base)
    return 1;
  return 0;
}

static gint
gum_compare_unidentified_modules (gconstpointer a,
                                  gconstpointer b)
{
  const GumStalkerCacheUnidentifiedModule * module_a = a;
  const GumStalkerCacheUnidentifiedModule * module_b = b;

  if (module_a->base < module_b->base)
    return -1;
  if (module_a->base > module_b->base)
    return 1;
  return 0;
}

static GumStalkerCacheUnit *
gum_stalker_cache_obtain_unit (GumStalkerCache * self,
                               const guint8 * id)
{
  GumStalkerCacheUnit * unit;

  unit = gum_metal_hash_table_lookup (self->units, id);
  if (unit == NULL)
  {
    unit = gum_internal_calloc (1, sizeof (GumStalkerCacheUnit));
    memcpy (unit->id, id, sizeof (unit->id));
    gum_metal_hash_table_insert (self->units, unit->id, unit);
  }

  return unit;
}

static void
gum_stalker_cache_recipe_free (GumStalkerCacheRecipe * recipe)
{
  gum_metal_hash_table_unref (recipe->files);
  gum_internal_free (recipe->data);
  gum_internal_free (recipe);
}

static GumStalkerCacheFile *
gum_stalker_cache_file_open (const gchar * path,
                             GumStalkerCacheRecipe * recipe,
                             const GumStalkerCacheUnit * unit)
{
  GumStalkerCacheFile * self;
  GumStalkerCacheFileHeader header;

  self = gum_internal_calloc (1, sizeof (GumStalkerCacheFile));
  self->recipe = recipe;
  self->unit = unit;
  self->fd = (path != NULL)
      ? open (path, O_RDWR | O_CREAT | O_CLOEXEC, 0600)
      : -1;
  self->index = gum_metal_hash_table_new (NULL, NULL);

  if (self->fd != -1)
  {
    flock (self->fd, LOCK_EX);

    if (!gum_stalker_cache_file_read_header (self, &header))
    {
      gum_stalker_cache_file_write_initial_header (self);
      gum_stalker_cache_file_read_header (self, &header);
    }

    gum_stalker_cache_file_map (self, header.committed_size);
    gum_stalker_cache_file_read_index (self, header.last_index, 0, self->index,
        &self->index_depth);
    self->last_index = header.last_index;

    flock (self->fd, LOCK_UN);
  }

  self->pending = gum_metal_hash_table_new_full (NULL, NULL, NULL,
      (GDestroyNotify) gum_stalker_cache_blob_unref);

  return self;
}

static void
gum_stalker_cache_file_close (GumStalkerCacheFile * self)
{
  gum_metal_hash_table_unref (self->pending);
  gum_metal_hash_table_unref (self->index);

  if (self->mapping != NULL)
    gum_stalker_cache_blob_unref (self->mapping);

  if (self->fd != -1)
    close (self->fd);

  gum_internal_free (self);
}

static void
gum_stalker_cache_file_store (GumStalkerCacheFile * self,
                              guint64 key,
                              gconstpointer data,
                              gsize size)
{
  GumStalkerCacheRecord existing;
  gboolean already_stored;

  if (self->fd == -1 || size > G_MAXUINT32)
    return;

  if (gum_stalker_cache_file_lookup (self, key, &existing))
  {
    already_stored = existing.size == size &&
        memcmp (existing.data, data, size) == 0;
    _gum_stalker_cache_record_release (&existing);

    if (already_stored)
      return;
  }

  gum_metal_hash_table_insert (self->pending, GSIZE_TO_POINTER (key),
      gum_stalker_cache_blob_new_copy (data, size));
  self->pending_size += size;

  if (self->pending_size >= GUM_STALKER_CACHE_FLUSH_THRESHOLD)
    gum_stalker_cache_file_flush (self);
}

static gboolean
gum_stalker_cache_file_lookup (GumStalkerCacheFile * self,
                               guint64 key,
                               GumStalkerCacheRecord * record)
{
  GumStalkerCacheBlob * pending;
  guint64 position;
  GumStalkerCacheEntry entry;

  pending = gum_metal_hash_table_lookup (self->pending, GSIZE_TO_POINTER (key));
  if (pending != NULL)
  {
    record->data = pending->data;
    record->size = pending->size;
    record->blob = gum_stalker_cache_blob_ref (pending);
    return TRUE;
  }

  position = GPOINTER_TO_SIZE (gum_metal_hash_table_lookup (self->index,
      GSIZE_TO_POINTER (key)));
  if (!gum_stalker_cache_file_read_record (self, key, position, &entry))
    return FALSE;

  record->data = entry.data;
  record->size = entry.size;
  record->blob = gum_stalker_cache_blob_ref (self->mapping);

  return TRUE;
}

static gboolean
gum_stalker_cache_file_read_record (GumStalkerCacheFile * self,
                                    guint64 key,
                                    guint64 position,
                                    GumStalkerCacheEntry * entry)
{
  const guint8 * data;
  gsize size;
  const GumStalkerCacheRecordHeader * header;
  const guint8 * body;

  if (position == 0 || self->mapping == NULL)
    return FALSE;

  data = self->mapping->data;
  size = self->mapping->size;

  if (position % 8 != 0 || position > size ||
      size - position < sizeof (*header))
  {
    return FALSE;
  }

  header = (const GumStalkerCacheRecordHeader *) (data + position);
  if (header->magic != GUM_STALKER_CACHE_RECORD_MAGIC || header->key != key ||
      size - position - sizeof (*header) < header->size)
  {
    return FALSE;
  }

  body = (const guint8 *) (header + 1);
  if (gum_compute_checksum (body, header->size) != header->checksum)
    return FALSE;

  entry->key = key;
  entry->data = body;
  entry->size = header->size;
  entry->checksum = header->checksum;

  return TRUE;
}

static void
gum_stalker_cache_file_flush (GumStalkerCacheFile * self)
{
  GumStalkerCacheFileHeader header;
  struct stat st;
  GumMetalHashTableIter iter;
  gpointer key, position;
  guint32 depth;
  gboolean write_full_index;
  guint n_entries;
  gsize buffer_size;
  guint8 * buffer, * cursor;
  GumMetalHashTable * positions;
  guint64 index_position;

  if (gum_metal_hash_table_size (self->pending) == 0)
    return;

  flock (self->fd, LOCK_EX);

  if (!gum_stalker_cache_file_read_header (self, &header) ||
      fstat (self->fd, &st) != 0)
  {
    goto beach;
  }

  if ((guint64) st.st_size > header.committed_size &&
      ftruncate (self->fd, header.committed_size) != 0)
  {
    goto beach;
  }

  if (header.last_index != self->last_index ||
      header.committed_size != self->committed_size)
  {
    GumMetalHashTable * fresh_entries;

    gum_stalker_cache_file_map (self, header.committed_size);

    fresh_entries = gum_metal_hash_table_new (NULL, NULL);
    gum_stalker_cache_file_read_index (self, header.last_index,
        self->last_index, fresh_entries, &self->index_depth);

    gum_metal_hash_table_iter_init (&iter, fresh_entries);
    while (gum_metal_hash_table_iter_next (&iter, &key, &position))
      gum_metal_hash_table_insert (self->index, key, position);

    gum_stalker_cache_file_drop_committed_pending (self, fresh_entries);

    gum_metal_hash_table_unref (fresh_entries);

    self->last_index = header.last_index;

    if (gum_metal_hash_table_size (self->pending) == 0)
      goto beach;
  }

  depth = (self->last_index != 0) ? self->index_depth + 1 : 0;
  write_full_index = depth >= GUM_STALKER_CACHE_INDEX_MAX_DEPTH;
  if (write_full_index)
    depth = 0;

  buffer_size = gum_stalker_cache_file_measure_pending (self, write_full_index,
      &n_entries);
  buffer = gum_internal_malloc (buffer_size);
  positions = gum_metal_hash_table_new (NULL, NULL);

  cursor = gum_stalker_cache_file_put_pending (self, buffer,
      header.committed_size, positions);
  index_position = header.committed_size + (cursor - buffer);
  gum_stalker_cache_file_put_index (self, cursor, n_entries, depth, positions,
      write_full_index);

  header.committed_size += buffer_size;
  header.last_index = index_position;

  if (pwrite (self->fd, buffer, buffer_size, index_position -
        (cursor - buffer)) == (gssize) buffer_size &&
      pwrite (self->fd, (guint8 *) &header +
          G_STRUCT_OFFSET (GumStalkerCacheFileHeader, committed_size),
        2 * sizeof (guint64),
        G_STRUCT_OFFSET (GumStalkerCacheFileHeader, committed_size)) ==
        2 * sizeof (guint64))
  {
    gum_metal_hash_table_iter_init (&iter, positions);
    while (gum_metal_hash_table_iter_next (&iter, &key, &position))
      gum_metal_hash_table_insert (self->index, key, position);

    self->last_index = index_position;
    self->index_depth = depth;

    gum_stalker_cache_file_map (self, header.committed_size);
  }

  gum_metal_hash_table_unref (positions);
  gum_internal_free (buffer);

beach:
  flock (self->fd, LOCK_UN);

  gum_stalker_cache_file_clear_pending (self);
}

static void
gum_stalker_cache_file_update_image (GumStalkerCacheFile * self,
                                     GumStalkerCache * cache)
{
  GumStalkerCacheFileHeader header;

  if (self->fd == -1)
    return;

  flock (self->fd, LOCK_EX);

  if (gum_stalker_cache_file_read_header (self, &header) &&
      header.committed_size == self->committed_size)
  {
    gum_stalker_cache_file_maybe_build_image (self, cache);
  }

  flock (self->fd, LOCK_UN);
}

static void
gum_stalker_cache_file_maybe_build_image (GumStalkerCacheFile * self,
                                          GumStalkerCache * cache)
{
  gchar path[PATH_MAX];
  GumStalkerCacheImageHeader header;
  gsize size;
  guint8 * base;
  GumMetalArray entries;
  GumStalkerCacheImage image;

  base = NULL;
  if (gum_stalker_cache_format_path (cache, self->recipe, self->unit,
      GUM_STALKER_CACHE_IMAGE_SUFFIX, path))
  {
    base = gum_stalker_cache_map_image_file (path, &header, &size);
  }

  if (base != NULL &&
      !self->image_outdated &&
      header.records_size != 0 &&
      self->committed_size >= header.records_size &&
      self->committed_size - header.records_size <= header.records_size / 8)
  {
    munmap (base, size);
    return;
  }

  gum_metal_array_init (&entries, sizeof (GumStalkerCacheEntry));
  gum_stalker_cache_file_collect_entries (self, &entries);

  gum_stalker_cache_image_init (&image);
  if (base == NULL ||
      !gum_stalker_cache_file_extend_image (self, base, &header, &entries,
        &image))
  {
    gum_stalker_cache_image_clear (&image);
    gum_stalker_cache_image_init (&image);

    if (entries.length != 0)
    {
      self->recipe->build_image (self->recipe->data, self->recipe->size,
          self->unit->id, NULL, entries.data, entries.length, &image);
    }
  }

  if (image.payload.length != 0)
    gum_stalker_cache_file_write_image (self, cache, &image);
  self->image_outdated = FALSE;

  gum_stalker_cache_image_clear (&image);
  gum_metal_array_free (&entries);

  if (base != NULL)
    munmap (base, size);
}

static gboolean
gum_stalker_cache_file_extend_image (GumStalkerCacheFile * self,
                                     const guint8 * base,
                                     const GumStalkerCacheImageHeader * header,
                                     const GumMetalArray * entries,
                                     GumStalkerCacheImage * image)
{
  const GumStalkerCacheManifestEntry * live, * dead;
  GumMetalArray fresh, killed;
  const GumStalkerCacheEntry * entry;
  GumStalkerCacheImageBase description;
  gboolean extended;
  guint i;

  live = (const GumStalkerCacheManifestEntry *)
      (base + header->payload_offset + header->manifest_offset);
  dead = live + header->n_live_entries;

  gum_metal_array_init (&fresh, sizeof (GumStalkerCacheEntry));
  gum_metal_array_init (&killed, sizeof (guint64));

  entry = entries->data;
  for (i = 0; i != entries->length; i++, entry++)
  {
    const GumStalkerCacheManifestEntry * known;

    known = gum_find_manifest_entry (live, header->n_live_entries,
        entry->key);
    if (known != NULL && known->checksum == entry->checksum)
      continue;

    if (known != NULL)
      *((guint64 *) gum_metal_array_append (&killed)) = entry->key;
    else if (gum_manifest_contains (dead, header->n_dead_entries, entry))
      continue;

    *((GumStalkerCacheEntry *) gum_metal_array_append (&fresh)) = *entry;
  }

  extended = TRUE;

  if (fresh.length != 0 || killed.length != 0)
  {
    qsort (killed.data, killed.length, sizeof (guint64), gum_compare_keys);

    description.payload = base + header->payload_offset;
    description.payload_size = header->manifest_offset;
    description.killed_keys = killed.data;
    description.n_killed_keys = killed.length;

    extended = self->recipe->build_image (self->recipe->data,
        self->recipe->size, self->unit->id, &description, fresh.data,
        fresh.length, image);
    if (extended)
    {
      gum_stalker_cache_image_inherit_manifest (image, live,
          header->n_live_entries, dead, header->n_dead_entries, &killed);
    }
  }

  gum_metal_array_free (&killed);
  gum_metal_array_free (&fresh);

  return extended;
}

static void
gum_stalker_cache_file_collect_entries (GumStalkerCacheFile * self,
                                        GumMetalArray * entries)
{
  GumMetalHashTableIter iter;
  gpointer key, position;
  GumStalkerCacheEntry entry;

  gum_metal_array_ensure_capacity (entries,
      gum_metal_hash_table_size (self->index));

  gum_metal_hash_table_iter_init (&iter, self->index);
  while (gum_metal_hash_table_iter_next (&iter, &key, &position))
  {
    if (!gum_stalker_cache_file_read_record (self, GPOINTER_TO_SIZE (key),
        GPOINTER_TO_SIZE (position), &entry))
    {
      continue;
    }

    *((GumStalkerCacheEntry *) gum_metal_array_append (entries)) = entry;
  }

  qsort (entries->data, entries->length, sizeof (GumStalkerCacheEntry),
      gum_compare_entries_by_position);
}

static gint
gum_compare_entries_by_position (gconstpointer a,
                                 gconstpointer b)
{
  const GumStalkerCacheEntry * entry_a = a;
  const GumStalkerCacheEntry * entry_b = b;

  if (entry_a->data < entry_b->data)
    return -1;
  if (entry_a->data > entry_b->data)
    return 1;
  return 0;
}

static void
gum_stalker_cache_file_write_image (GumStalkerCacheFile * self,
                                    GumStalkerCache * cache,
                                    GumStalkerCacheImage * image)
{
  gchar path[PATH_MAX], temp_path[PATH_MAX];
  GumStalkerCacheImageHeader header;
  GumStalkerCacheTarget target;
  guint8 id[GUM_STALKER_CACHE_IMAGE_ID_SIZE];
  GumMetalArray prefix, suffix;
  guint64 suffix_offset;
  gint fd;
  gboolean written;

  if (!gum_stalker_cache_format_path (cache, self->recipe, self->unit,
        GUM_STALKER_CACHE_IMAGE_SUFFIX, path) ||
      !gum_stalker_cache_format_path (cache, self->recipe, self->unit,
        GUM_STALKER_CACHE_IMAGE_TEMP_SUFFIX, temp_path))
  {
    return;
  }

  memset (&header, 0, sizeof (header));
  header.magic = GUM_STALKER_CACHE_IMAGE_MAGIC;
  header.version = GUM_STALKER_CACHE_IMAGE_VERSION;
  header.records_size = self->committed_size;
  header.payload_offset = GUM_STALKER_CACHE_IMAGE_PAYLOAD_OFFSET;
  gum_stalker_cache_image_put_manifest (image, &header);
  header.payload_size = image->payload.length;
  gum_stalker_cache_image_sort_code_markers (image);

  _gum_stalker_cache_query_target (&target);
  gum_stalker_cache_file_derive_image_id (self, image, &target, id);

  gum_metal_array_init (&prefix, sizeof (guint8));
  gum_metal_array_init (&suffix, sizeof (guint8));
  GUM_STALKER_CACHE_CONTAINER.wrap (image, &header, &target, id, &prefix,
      &suffix, &suffix_offset);

  fd = open (temp_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
      0600);
  if (fd != -1)
  {
    written = pwrite (fd, prefix.data, prefix.length, 0) ==
          (gssize) prefix.length &&
        pwrite (fd, image->payload.data, image->payload.length,
          header.payload_offset) == (gssize) image->payload.length &&
        pwrite (fd, suffix.data, suffix.length, suffix_offset) ==
          (gssize) suffix.length;

    close (fd);

    if (!written || rename (temp_path, path) != 0)
      unlink (temp_path);
  }

  gum_metal_array_free (&suffix);
  gum_metal_array_free (&prefix);
}

static void
gum_stalker_cache_file_derive_image_id (GumStalkerCacheFile * self,
                                        const GumStalkerCacheImage * image,
                                        const GumStalkerCacheTarget * target,
                                        guint8 * id)
{
  GumStalkerCacheImageIdentity identity;
  const GumStalkerCacheManifestEntry * entries;
  guint64 lanes[GUM_STALKER_CACHE_IMAGE_ID_LANES];
  guint i;

  memset (&identity, 0, sizeof (identity));
  identity.version = GUM_STALKER_CACHE_IMAGE_VERSION;
  memcpy (identity.unit_id, self->unit->id, sizeof (identity.unit_id));
  memcpy (identity.recipe, self->recipe->name, sizeof (identity.recipe));
  identity.target = *target;

  entries = image->live_manifest.data;
  for (i = 0; i != image->live_manifest.length; i++)
  {
    guint64 mixed = gum_mix (entries[i].key ^ gum_mix (entries[i].checksum));

    identity.manifest[0] += mixed;
    identity.manifest[1] += gum_mix (mixed ^ entries[i].checksum);
  }

  for (i = 0; i != GUM_STALKER_CACHE_IMAGE_ID_LANES; i++)
  {
    identity.lane = i;
    lanes[i] = gum_mix (gum_compute_checksum (&identity, sizeof (identity)));
  }

  memcpy (id, lanes, GUM_STALKER_CACHE_IMAGE_ID_SIZE);
}

static gboolean
gum_stalker_cache_file_read_header (GumStalkerCacheFile * self,
                                    GumStalkerCacheFileHeader * header)
{
  struct stat st;

  if (fstat (self->fd, &st) != 0)
    return FALSE;

  if (pread (self->fd, header, sizeof (*header), 0) != sizeof (*header))
    return FALSE;

  return header->magic == GUM_STALKER_CACHE_FILE_MAGIC &&
      header->version == GUM_STALKER_CACHE_FILE_VERSION &&
      header->committed_size >= sizeof (*header) &&
      header->committed_size <= (guint64) st.st_size &&
      header->last_index < header->committed_size;
}

static void
gum_stalker_cache_file_write_initial_header (GumStalkerCacheFile * self)
{
  GumStalkerCacheFileHeader header;

  header.magic = GUM_STALKER_CACHE_FILE_MAGIC;
  header.version = GUM_STALKER_CACHE_FILE_VERSION;
  header.committed_size = sizeof (header);
  header.last_index = 0;

  if (ftruncate (self->fd, 0) != 0 ||
      pwrite (self->fd, &header, sizeof (header), 0) != sizeof (header))
  {
    close (self->fd);
    self->fd = -1;
  }
}

static void
gum_stalker_cache_file_map (GumStalkerCacheFile * self,
                            guint64 committed_size)
{
  gpointer data;

  self->committed_size = committed_size;

  if (self->mapping != NULL)
  {
    gum_stalker_cache_blob_unref (self->mapping);
    self->mapping = NULL;
  }

  data = mmap (NULL, committed_size, PROT_READ, MAP_SHARED, self->fd, 0);
  if (data == MAP_FAILED)
    return;

  self->mapping = gum_stalker_cache_blob_new_mapping (data, committed_size);
}

static void
gum_stalker_cache_file_read_index (GumStalkerCacheFile * self,
                                   guint64 newest,
                                   guint64 known,
                                   GumMetalHashTable * entries,
                                   guint32 * depth)
{
  gboolean is_newest;
  guint64 position;

  if (self->mapping == NULL)
    return;

  is_newest = TRUE;

  for (position = newest; position > known; )
  {
    const guint8 * data = self->mapping->data;
    const gsize size = self->mapping->size;
    const GumStalkerCacheIndexHeader * header;
    const GumStalkerCacheIndexEntry * chunk_entries;
    gsize entries_size;
    guint i;

    if (position % 8 != 0 || size - position < sizeof (*header))
      break;

    header = (const GumStalkerCacheIndexHeader *) (data + position);
    if (header->magic != GUM_STALKER_CACHE_INDEX_MAGIC ||
        header->previous >= position)
    {
      break;
    }

    entries_size = (gsize) header->n_entries * sizeof (*chunk_entries);
    if (size - position - sizeof (*header) < entries_size)
      break;

    chunk_entries = (const GumStalkerCacheIndexEntry *) (header + 1);
    if (gum_compute_checksum (chunk_entries, entries_size) !=
        header->checksum)
    {
      break;
    }

    if (is_newest)
    {
      *depth = header->depth;
      is_newest = FALSE;
    }

    for (i = 0; i != header->n_entries; i++)
    {
      gpointer key = GSIZE_TO_POINTER (chunk_entries[i].key);

      if (!gum_metal_hash_table_contains (entries, key))
      {
        gum_metal_hash_table_insert (entries, key,
            GSIZE_TO_POINTER (chunk_entries[i].position));
      }
    }

    if (header->depth == 0)
      break;

    position = header->previous;
  }
}

static void
gum_stalker_cache_file_drop_committed_pending (GumStalkerCacheFile * self,
                                               GumMetalHashTable * committed)
{
  GumMetalHashTableIter iter;
  gpointer key;
  GumStalkerCacheBlob * blob;
  GumStalkerCacheEntry entry;

  gum_metal_hash_table_iter_init (&iter, self->pending);
  while (gum_metal_hash_table_iter_next (&iter, &key, (gpointer *) &blob))
  {
    guint64 position = GPOINTER_TO_SIZE (
        gum_metal_hash_table_lookup (committed, key));

    if (gum_stalker_cache_file_read_record (self, GPOINTER_TO_SIZE (key),
          position, &entry) &&
        entry.size == blob->size &&
        memcmp (entry.data, blob->data, blob->size) == 0)
    {
      gum_metal_hash_table_iter_remove (&iter);
    }
  }
}

static gsize
gum_stalker_cache_file_measure_pending (GumStalkerCacheFile * self,
                                        gboolean write_full_index,
                                        guint * n_entries)
{
  gsize size = 0;
  GumMetalHashTableIter iter;
  gpointer key;
  GumStalkerCacheBlob * blob;

  *n_entries = gum_metal_hash_table_size (self->pending);

  gum_metal_hash_table_iter_init (&iter, self->pending);
  while (gum_metal_hash_table_iter_next (&iter, &key, (gpointer *) &blob))
  {
    size += sizeof (GumStalkerCacheRecordHeader) +
        gum_pad_size (blob->size);

    if (write_full_index && gum_metal_hash_table_contains (self->index, key))
      (*n_entries)--;
  }

  if (write_full_index)
    *n_entries += gum_metal_hash_table_size (self->index);

  return size + sizeof (GumStalkerCacheIndexHeader) +
      (*n_entries * sizeof (GumStalkerCacheIndexEntry));
}

static guint8 *
gum_stalker_cache_file_put_pending (GumStalkerCacheFile * self,
                                    guint8 * cursor,
                                    guint64 base_position,
                                    GumMetalHashTable * positions)
{
  guint8 * start = cursor;
  GumMetalHashTableIter iter;
  gpointer key;
  GumStalkerCacheBlob * blob;

  gum_metal_hash_table_iter_init (&iter, self->pending);
  while (gum_metal_hash_table_iter_next (&iter, &key, (gpointer *) &blob))
  {
    GumStalkerCacheRecordHeader * header =
        (GumStalkerCacheRecordHeader *) cursor;
    gsize padded_size = gum_pad_size (blob->size);

    gum_metal_hash_table_insert (positions, key,
        GSIZE_TO_POINTER (base_position + (cursor - start)));

    header->magic = GUM_STALKER_CACHE_RECORD_MAGIC;
    header->size = blob->size;
    header->key = GPOINTER_TO_SIZE (key);
    header->checksum = gum_compute_checksum (blob->data, blob->size);
    cursor += sizeof (*header);

    memcpy (cursor, blob->data, blob->size);
    memset (cursor + blob->size, 0, padded_size - blob->size);
    cursor += padded_size;
  }

  return cursor;
}

static void
gum_stalker_cache_file_put_index (GumStalkerCacheFile * self,
                                  guint8 * cursor,
                                  guint n_entries,
                                  guint32 depth,
                                  GumMetalHashTable * positions,
                                  gboolean write_full_index)
{
  GumStalkerCacheIndexHeader * header = (GumStalkerCacheIndexHeader *) cursor;
  GumStalkerCacheIndexEntry * entry =
      (GumStalkerCacheIndexEntry *) (header + 1);
  GumMetalHashTableIter iter;
  gpointer key, position;

  header->magic = GUM_STALKER_CACHE_INDEX_MAGIC;
  header->n_entries = n_entries;
  header->previous = write_full_index ? 0 : self->last_index;
  header->depth = depth;
  header->padding = 0;

  gum_metal_hash_table_iter_init (&iter, positions);
  while (gum_metal_hash_table_iter_next (&iter, &key, &position))
  {
    entry->key = GPOINTER_TO_SIZE (key);
    entry->position = GPOINTER_TO_SIZE (position);
    entry++;
  }

  if (write_full_index)
  {
    gum_metal_hash_table_iter_init (&iter, self->index);
    while (gum_metal_hash_table_iter_next (&iter, &key, &position))
    {
      if (gum_metal_hash_table_contains (positions, key))
        continue;

      entry->key = GPOINTER_TO_SIZE (key);
      entry->position = GPOINTER_TO_SIZE (position);
      entry++;
    }
  }

  header->checksum = gum_compute_checksum (header + 1,
      n_entries * sizeof (GumStalkerCacheIndexEntry));
}

static void
gum_stalker_cache_file_clear_pending (GumStalkerCacheFile * self)
{
  gum_metal_hash_table_remove_all (self->pending);
  self->pending_size = 0;
}

static void
gum_stalker_cache_image_init (GumStalkerCacheImage * image)
{
  image->cpu_type = GUM_CPU_INVALID;
  gum_metal_array_init (&image->payload, sizeof (guint8));
  image->code.offset = 0;
  image->code.size = 0;
  gum_metal_array_init (&image->tables, sizeof (GumStalkerCacheImageTable));
  gum_metal_array_init (&image->function_starts, sizeof (guint32));
  gum_metal_array_init (&image->data_in_code,
      sizeof (GumStalkerCacheImageData));
  gum_metal_array_init (&image->live_manifest,
      sizeof (GumStalkerCacheManifestEntry));
  gum_metal_array_init (&image->dead_manifest,
      sizeof (GumStalkerCacheManifestEntry));
}

void
_gum_stalker_cache_image_add_table (GumStalkerCacheImage * self,
                                    const gchar * name,
                                    guint32 offset,
                                    guint32 size)
{
  GumStalkerCacheImageTable * table;

  table = gum_metal_array_append (&self->tables);
  table->name = name;
  table->range.offset = offset;
  table->range.size = size;
}

void
_gum_stalker_cache_image_add_function_start (GumStalkerCacheImage * self,
                                             guint32 offset)
{
  *((guint32 *) gum_metal_array_append (&self->function_starts)) = offset;
}

void
_gum_stalker_cache_image_add_data_in_code (GumStalkerCacheImage * self,
                                           GumStalkerCacheImageDataKind kind,
                                           guint32 offset,
                                           guint32 size)
{
  GumStalkerCacheImageData * data;

  if (size == 0)
    return;

  data = gum_metal_array_append (&self->data_in_code);
  data->kind = kind;
  data->range.offset = offset;
  data->range.size = size;
}

void
_gum_stalker_cache_image_add_manifest_entry (GumStalkerCacheImage * self,
                                             guint64 key,
                                             guint64 checksum,
                                             gboolean dead)
{
  GumStalkerCacheManifestEntry * entry;

  entry = gum_metal_array_append (
      dead ? &self->dead_manifest : &self->live_manifest);
  entry->key = key;
  entry->checksum = checksum;
}

static void
gum_stalker_cache_image_put_manifest (GumStalkerCacheImage * self,
                                      GumStalkerCacheImageHeader * header)
{
  gsize live_size, dead_size;
  guint8 * manifest;

  qsort (self->live_manifest.data, self->live_manifest.length,
      sizeof (GumStalkerCacheManifestEntry), gum_compare_manifest_entries);
  qsort (self->dead_manifest.data, self->dead_manifest.length,
      sizeof (GumStalkerCacheManifestEntry), gum_compare_manifest_entries);

  live_size = self->live_manifest.length *
      sizeof (GumStalkerCacheManifestEntry);
  dead_size = self->dead_manifest.length *
      sizeof (GumStalkerCacheManifestEntry);

  header->manifest_offset = GUM_ALIGN_SIZE (self->payload.length, 8);
  header->n_live_entries = self->live_manifest.length;
  header->n_dead_entries = self->dead_manifest.length;

  gum_metal_array_ensure_capacity (&self->payload,
      header->manifest_offset + live_size + dead_size);
  memset ((guint8 *) self->payload.data + self->payload.length, 0,
      header->manifest_offset - self->payload.length);
  self->payload.length = header->manifest_offset + live_size + dead_size;

  manifest = (guint8 *) self->payload.data + header->manifest_offset;
  memcpy (manifest, self->live_manifest.data, live_size);
  memcpy (manifest + live_size, self->dead_manifest.data, dead_size);

  _gum_stalker_cache_image_add_table (self, "manifest",
      header->manifest_offset, live_size + dead_size);
}

static gint
gum_compare_manifest_entries (gconstpointer a,
                              gconstpointer b)
{
  const GumStalkerCacheManifestEntry * entry_a = a;
  const GumStalkerCacheManifestEntry * entry_b = b;

  if (entry_a->key < entry_b->key)
    return -1;
  if (entry_a->key > entry_b->key)
    return 1;
  return 0;
}

static const GumStalkerCacheManifestEntry *
gum_find_manifest_entry (const GumStalkerCacheManifestEntry * entries,
                         guint n_entries,
                         guint64 key)
{
  guint index;

  index = gum_find_first_manifest_entry (entries, n_entries, key);
  if (index == n_entries || entries[index].key != key)
    return NULL;

  return &entries[index];
}

static gboolean
gum_manifest_contains (const GumStalkerCacheManifestEntry * entries,
                       guint n_entries,
                       const GumStalkerCacheEntry * entry)
{
  guint i;

  for (i = gum_find_first_manifest_entry (entries, n_entries, entry->key);
      i != n_entries && entries[i].key == entry->key;
      i++)
  {
    if (entries[i].checksum == entry->checksum)
      return TRUE;
  }

  return FALSE;
}

static guint
gum_find_first_manifest_entry (const GumStalkerCacheManifestEntry * entries,
                               guint n_entries,
                               guint64 key)
{
  guint low, high;

  low = 0;
  high = n_entries;
  while (low != high)
  {
    guint middle = low + ((high - low) / 2);

    if (entries[middle].key < key)
      low = middle + 1;
    else
      high = middle;
  }

  return low;
}

static void
gum_stalker_cache_image_inherit_manifest (
    GumStalkerCacheImage * self,
    const GumStalkerCacheManifestEntry * live,
    guint n_live,
    const GumStalkerCacheManifestEntry * dead,
    guint n_dead,
    const GumMetalArray * killed)
{
  const guint64 * killed_keys = killed->data;
  guint i, j;

  j = 0;
  for (i = 0; i != n_live; i++)
  {
    const GumStalkerCacheManifestEntry * entry = &live[i];
    gboolean was_killed;

    while (j != killed->length && killed_keys[j] < entry->key)
      j++;
    was_killed = j != killed->length && killed_keys[j] == entry->key;

    _gum_stalker_cache_image_add_manifest_entry (self, entry->key,
        entry->checksum, was_killed);
  }

  for (i = 0; i != n_dead; i++)
  {
    _gum_stalker_cache_image_add_manifest_entry (self, dead[i].key,
        dead[i].checksum, TRUE);
  }
}

static gint
gum_compare_keys (gconstpointer a,
                  gconstpointer b)
{
  guint64 key_a = *((const guint64 *) a);
  guint64 key_b = *((const guint64 *) b);

  if (key_a < key_b)
    return -1;
  if (key_a > key_b)
    return 1;
  return 0;
}

static void
gum_stalker_cache_image_sort_code_markers (GumStalkerCacheImage * self)
{
  qsort (self->function_starts.data, self->function_starts.length,
      sizeof (guint32), gum_compare_function_starts);
  qsort (self->data_in_code.data, self->data_in_code.length,
      sizeof (GumStalkerCacheImageData), gum_compare_image_data);
}

static gint
gum_compare_function_starts (gconstpointer a,
                             gconstpointer b)
{
  guint32 start_a = *((const guint32 *) a);
  guint32 start_b = *((const guint32 *) b);

  if (start_a < start_b)
    return -1;
  if (start_a > start_b)
    return 1;
  return 0;
}

static gint
gum_compare_image_data (gconstpointer a,
                        gconstpointer b)
{
  const GumStalkerCacheImageData * data_a = a;
  const GumStalkerCacheImageData * data_b = b;

  if (data_a->range.offset < data_b->range.offset)
    return -1;
  if (data_a->range.offset > data_b->range.offset)
    return 1;
  return 0;
}

static void
gum_stalker_cache_image_clear (GumStalkerCacheImage * image)
{
  gum_metal_array_free (&image->dead_manifest);
  gum_metal_array_free (&image->live_manifest);
  gum_metal_array_free (&image->data_in_code);
  gum_metal_array_free (&image->function_starts);
  gum_metal_array_free (&image->tables);
  gum_metal_array_free (&image->payload);
}

static gboolean
gum_stalker_cache_image_header_is_valid (
    const GumStalkerCacheImageHeader * header,
    guint64 file_size)
{
  return header->magic == GUM_STALKER_CACHE_IMAGE_MAGIC &&
      header->version == GUM_STALKER_CACHE_IMAGE_VERSION &&
      header->payload_offset <= file_size &&
      header->payload_size <= file_size - header->payload_offset &&
      header->manifest_offset % 8 == 0 &&
      header->manifest_offset <= header->payload_size &&
      ((guint64) header->n_live_entries + header->n_dead_entries) *
        sizeof (GumStalkerCacheManifestEntry) <=
        header->payload_size - header->manifest_offset;
}

static GumStalkerCacheBlob *
gum_stalker_cache_blob_new_copy (gconstpointer data,
                                 gsize size)
{
  GumStalkerCacheBlob * blob;

  blob = gum_internal_malloc (sizeof (GumStalkerCacheBlob) + size);
  blob->ref_count = 1;
  blob->is_mapped = FALSE;
  blob->data = blob + 1;
  blob->size = size;
  memcpy (blob->data, data, size);

  return blob;
}

static GumStalkerCacheBlob *
gum_stalker_cache_blob_new_mapping (gpointer data,
                                    gsize size)
{
  GumStalkerCacheBlob * blob;

  blob = gum_internal_malloc (sizeof (GumStalkerCacheBlob));
  blob->ref_count = 1;
  blob->is_mapped = TRUE;
  blob->data = data;
  blob->size = size;

  return blob;
}

static GumStalkerCacheBlob *
gum_stalker_cache_blob_ref (GumStalkerCacheBlob * blob)
{
  g_atomic_int_inc (&blob->ref_count);

  return blob;
}

static void
gum_stalker_cache_blob_unref (GumStalkerCacheBlob * blob)
{
  if (!g_atomic_int_dec_and_test (&blob->ref_count))
    return;

  if (blob->is_mapped)
    munmap (blob->data, blob->size);

  gum_internal_free (blob);
}

static guint64
gum_compute_checksum (gconstpointer data,
                      gsize size)
{
  const guint8 * cursor = data;
  const guint8 * end = cursor + size;
  guint64 hash = G_GUINT64_CONSTANT (0xcbf29ce484222325);
  const guint64 prime = G_GUINT64_CONSTANT (0x100000001b3);

  for (; end - cursor >= 8; cursor += 8)
  {
    guint64 word;

    memcpy (&word, cursor, sizeof (word));
    hash = (hash ^ word) * prime;
    hash ^= hash >> 29;
  }

  for (; cursor != end; cursor++)
    hash = (hash ^ *cursor) * prime;

  return hash ^ size;
}

static guint64
gum_mix (guint64 value)
{
  value ^= value >> 33;
  value *= G_GUINT64_CONSTANT (0xff51afd7ed558ccd);
  value ^= value >> 33;
  value *= G_GUINT64_CONSTANT (0xc4ceb9fe1a85ec53);
  value ^= value >> 33;

  return value;
}

static gsize
gum_pad_size (gsize size)
{
  return (size + 7) & ~((gsize) 7);
}

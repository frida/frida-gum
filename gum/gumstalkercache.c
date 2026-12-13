/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumstalkercache-priv.h"

#include "gummemory-priv.h"
#include "gummetalarray.h"
#include "gummetalhash.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#define GUM_STALKER_CACHE_HEAD_MAGIC   0x64616568
#define GUM_STALKER_CACHE_HEAD_VERSION 1
#define GUM_STALKER_CACHE_HEAD_SIZE 4096
#define GUM_STALKER_CACHE_HEAD_N_SLOTS 2
#define GUM_STALKER_CACHE_HEAD_SLOT_STRIDE 512
#define GUM_STALKER_CACHE_JOURNAL_MAGIC 0x6b6c7473
#define GUM_STALKER_CACHE_JOURNAL_VERSION 2
#define GUM_STALKER_CACHE_RECORD_MAGIC 0x64726372
#define GUM_STALKER_CACHE_INDEX_MAGIC  0x78646e69
#define GUM_STALKER_CACHE_INDEX_MAX_DEPTH 16
#define GUM_STALKER_CACHE_FLUSH_THRESHOLD (512 * 1024)
#define GUM_STALKER_CACHE_RECIPE_NAME_LENGTH 32
#define GUM_STALKER_CACHE_IMAGE_MAGIC  0x67616d69
#define GUM_STALKER_CACHE_IMAGE_VERSION 4
#define GUM_STALKER_CACHE_IMAGE_PAYLOAD_OFFSET (16 * 1024)
#define GUM_STALKER_CACHE_HEAD_SUFFIX ".head"
#define GUM_STALKER_CACHE_JOURNAL_SUFFIX ".journal"
#define GUM_STALKER_CACHE_IMAGE_SUFFIX ".image"
#define GUM_STALKER_CACHE_GENERATION_DIGITS 20
#define GUM_STALKER_CACHE_IMAGE_ID_LANES 2
#define GUM_STALKER_CACHE_IDENTITY_C1 G_GUINT64_CONSTANT (0x87c37b91114253d5)
#define GUM_STALKER_CACHE_IDENTITY_C2 G_GUINT64_CONSTANT (0x4cf5ad432745937f)

#ifdef HAVE_DARWIN
# define GUM_STALKER_CACHE_CONTAINER _gum_stalker_cache_macho_container
#else
# define GUM_STALKER_CACHE_CONTAINER _gum_stalker_cache_elf_container
#endif

typedef struct _GumStalkerCacheLoadedSegment GumStalkerCacheLoadedSegment;
typedef struct _GumStalkerCacheDiscoveredUnit GumStalkerCacheDiscoveredUnit;
typedef struct _GumStalkerCacheUnidentifiedModule
    GumStalkerCacheUnidentifiedModule;
typedef struct _GumStalkerCacheFile GumStalkerCacheFile;
typedef struct _GumStalkerCacheHeadSlot GumStalkerCacheHeadSlot;
typedef struct _GumStalkerCacheJournalHeader GumStalkerCacheJournalHeader;
typedef struct _GumStalkerCacheRecordHeader GumStalkerCacheRecordHeader;
typedef struct _GumStalkerCacheIndexHeader GumStalkerCacheIndexHeader;
typedef struct _GumStalkerCacheIndexEntry GumStalkerCacheIndexEntry;
typedef struct _GumStalkerCacheImageIdentity GumStalkerCacheImageIdentity;

struct _GumStalkerCache
{
  gint ref_count;

  GMutex mutex;
  gchar * directory;
  GumStalkerCacheTarget target;
  gsize journal_threshold;
  gsize image_growth_limit;

  GumMetalHashTable * units;
  guint claim;
  GumStalkerCacheUnit * own_unit;
  GumMetalArray loaded_units;
  GumMetalArray loaded_segments;
  GumMetalArray unidentified_modules;
  GumMetalArray unidentified_segments;
  GumStalkerCacheModuleTracker * tracker;
  GumMetalArray discovered_units;
  GumMetalArray discovered_unidentified_modules;
  GumMetalArray discovered_segments;
  gint unit_generation;

  GumMetalArray recipes;
};

struct _GumStalkerCacheLoadedSegment
{
  GumAddress start;
  GumAddress end;
  GumStalkerCacheUnit * unit;
};

struct _GumStalkerCacheDiscoveredUnit
{
  guint8 id[GUM_STALKER_CACHE_UNIT_ID_SIZE];
  GumAddress base;
  gsize size;
  guint first_segment;
  guint n_segments;
};

struct _GumStalkerCacheUnidentifiedModule
{
  GumAddress base;
  gsize size;
  guint first_segment;
  guint n_segments;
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
  GumStalkerCache * cache;
  GumStalkerCacheRecipe * recipe;
  const GumStalkerCacheUnit * unit;
  gchar prefix[GUM_STALKER_CACHE_FS_PATH_MAX];

  GumStalkerCacheFsHandle head;
  guint current_slot;
  guint64 seq;
  guint64 generation;
  guint64 oldest_generation;

  GumStalkerCacheBlob * image;
  GumStalkerCacheImageHeader image_header;

  GumStalkerCacheFsHandle journal;
  guint64 residue_size;
  guint64 attempted_size;
  guint64 committed_size;
  GumStalkerCacheBlob * mapping;
  GumMetalHashTable * index;
  guint64 last_index;
  guint32 index_depth;

  GumMetalHashTable * pending;
  gsize pending_size;

  gboolean image_outdated;
};

struct _GumStalkerCacheHeadSlot
{
  guint32 magic;
  guint32 version;
  guint64 seq;
  guint64 generation;
  guint64 oldest_generation;
  guint8 image_id[GUM_STALKER_CACHE_IMAGE_ID_SIZE];
  guint64 checksum;
};

struct _GumStalkerCacheJournalHeader
{
  guint32 magic;
  guint32 version;
  guint64 generation;
  guint64 residue_size;
  guint64 committed_size;
  guint64 last_index;
};

struct _GumStalkerCacheBlob
{
  gint ref_count;
  gboolean is_mapped;
  gpointer data;
  gsize size;
  GumStalkerCacheFsHandle handle;
  gboolean code_mappable;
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

static void gum_ignore_module (const GumStalkerCacheModule * module,
    gpointer user_data);
static gboolean gum_directories_are_implicit (gint mkdir_error);
static void gum_stalker_cache_unit_free_copies (GumStalkerCacheUnit * unit);
static guint gum_hash_unit_id (gconstpointer id);
static gboolean gum_unit_ids_equal (gconstpointer a, gconstpointer b);
static void gum_stalker_cache_claim_own_unit (
    const GumStalkerCacheModule * module, gpointer user_data);
static void gum_stalker_cache_index_loaded_unit (GumStalkerCache * self,
    GumStalkerCacheUnit * unit);
static void gum_stalker_cache_discover_units (GumStalkerCache * self);
static void gum_stalker_cache_collect_module (
    const GumStalkerCacheModule * module, gpointer user_data);
static guint gum_stalker_cache_collect_segments (GumStalkerCache * self,
    const GumStalkerCacheModule * module);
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
static GumStalkerCacheUnit * gum_stalker_cache_lookup_unit_by_id (
    GumStalkerCache * self, const guint8 * id);
static void gum_stalker_cache_identify_remaining_modules (
    GumStalkerCache * self);
static GumStalkerCacheFile * gum_stalker_cache_obtain_file (
    GumStalkerCache * self, GumStalkerCacheRecipe * recipe,
    const GumStalkerCacheUnit * unit);
static gboolean gum_stalker_cache_format_prefix (GumStalkerCache * self,
    GumStalkerCacheRecipe * recipe, const GumStalkerCacheUnit * unit,
    gchar * prefix);
static GumStalkerCacheBlob * gum_stalker_cache_map_image_file (
    const gchar * path, const guint8 * id, GumStalkerCacheImageHeader * header);
static gint gum_compare_loaded_segments (gconstpointer a, gconstpointer b);
static gint gum_compare_unidentified_modules (gconstpointer a, gconstpointer b);
static GumStalkerCacheUnit * gum_stalker_cache_claim_unit (
    GumStalkerCache * self, const guint8 * id, GumAddress base, gsize size,
    const GumStalkerCacheSegment * segments, guint n_segments);
static void gum_stalker_cache_mark_duplicates (GumStalkerCache * self,
    const guint8 * id);

static void gum_stalker_cache_recipe_free (GumStalkerCacheRecipe * recipe);

static GumStalkerCacheFile * gum_stalker_cache_file_open (
    GumStalkerCache * cache, GumStalkerCacheRecipe * recipe,
    const GumStalkerCacheUnit * unit);
static void gum_stalker_cache_file_close (GumStalkerCacheFile * self);
static gboolean gum_stalker_cache_file_read_head (GumStalkerCacheFile * self,
    GumStalkerCacheHeadSlot * slot);
static void gum_stalker_cache_file_create_head (GumStalkerCacheFile * self,
    GumStalkerCacheHeadSlot * slot);
static void gum_stalker_cache_file_adopt_generation (GumStalkerCacheFile * self,
    const GumStalkerCacheHeadSlot * slot);
static void gum_stalker_cache_file_drop_image (GumStalkerCacheFile * self);
static gboolean gum_stalker_cache_file_read_journal (GumStalkerCacheFile * self,
    GumStalkerCacheJournalHeader * header);
static void gum_stalker_cache_file_write_initial_journal_header (
    GumStalkerCacheFile * self);
static gboolean gum_stalker_cache_file_refresh (GumStalkerCacheFile * self);
static void gum_stalker_cache_file_store (GumStalkerCacheFile * self,
    guint64 key, gconstpointer data, gsize size);
static gboolean gum_stalker_cache_file_lookup (GumStalkerCacheFile * self,
    guint64 key, GumStalkerCacheRecord * record);
static gboolean gum_stalker_cache_file_read_record (GumStalkerCacheFile * self,
    guint64 key, guint64 position, GumStalkerCacheEntry * entry);
static void gum_stalker_cache_file_flush (GumStalkerCacheFile * self,
    gboolean build);
static gboolean gum_stalker_cache_file_needs_image (
    GumStalkerCacheFile * self);
static gboolean gum_stalker_cache_file_warrants_image (
    GumStalkerCacheFile * self);
static void gum_stalker_cache_file_drop_pending_served_by_image (
    GumStalkerCacheFile * self);
static const GumStalkerCacheManifestEntry *
    gum_stalker_cache_file_get_live_manifest (GumStalkerCacheFile * self);
static gboolean gum_stalker_cache_file_append_pending (
    GumStalkerCacheFile * self);
static void gum_stalker_cache_file_maybe_build_image (
    GumStalkerCacheFile * self);
static gboolean gum_stalker_cache_file_extend_image (GumStalkerCacheFile * self,
    const GumMetalArray * entries, GumStalkerCacheImage * image);
static void gum_stalker_cache_file_collect_entries (GumStalkerCacheFile * self,
    GumMetalArray * entries);
static gint gum_compare_entries_by_position (gconstpointer a, gconstpointer b);
static void gum_stalker_cache_file_publish_image (GumStalkerCacheFile * self,
    GumStalkerCacheImage * image, const GumMetalArray * entries);
static gboolean gum_stalker_cache_file_write_image (GumStalkerCacheFile * self,
    guint64 generation, GumStalkerCacheImage * image, guint8 * id);
static void gum_stalker_cache_file_derive_image_id (GumStalkerCacheFile * self,
    const GumStalkerCacheImage * image, const GumStalkerCacheTarget * target,
    guint8 * id);
static gboolean gum_stalker_cache_file_write_residue (
    GumStalkerCacheFile * self, guint64 generation,
    const GumMetalArray * entries, const GumStalkerCacheImage * image);
static guint64 gum_stalker_cache_file_remove_generations (
    GumStalkerCacheFile * self, guint64 first, guint64 end);
static gboolean gum_stalker_cache_file_remove_generation (
    GumStalkerCacheFile * self, guint64 generation);
static void gum_stalker_cache_file_format_path (GumStalkerCacheFile * self,
    const gchar * suffix, gchar * path);
static void gum_stalker_cache_file_format_generation_path (
    GumStalkerCacheFile * self, guint64 generation, const gchar * suffix,
    gchar * path);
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

static void gum_stalker_cache_head_slot_seal (GumStalkerCacheHeadSlot * self);
static gboolean gum_stalker_cache_head_slot_is_valid (
    const GumStalkerCacheHeadSlot * self);
static void gum_stalker_cache_journal_header_init (
    GumStalkerCacheJournalHeader * self, guint64 generation,
    guint64 committed_size, guint64 last_index);
static GumMetalHashTable * gum_cache_key_table_new (
    GDestroyNotify value_destroy);
static gpointer gum_cache_key_new (guint64 key);
static gpointer gum_cache_key_copy (gconstpointer key);
static gconstpointer gum_cache_key_ref (const guint64 * key);
static guint64 gum_cache_key_get (gconstpointer key);
#if GLIB_SIZEOF_VOID_P == 4
static guint gum_cache_key_hash (gconstpointer key);
static gboolean gum_cache_key_equal (gconstpointer a, gconstpointer b);
#endif
static guint8 * gum_put_record (guint8 * cursor, guint64 key,
    gconstpointer data, gsize size, guint64 checksum);
static void gum_put_index_header (guint8 * cursor, guint n_entries,
    guint64 previous, guint32 depth);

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
    const GumStalkerCacheManifestEntry * entries, guint n_entries, guint64 key);
static void gum_stalker_cache_image_inherit_manifest (
    GumStalkerCacheImage * self, const GumStalkerCacheManifestEntry * live,
    guint n_live, const GumStalkerCacheManifestEntry * dead, guint n_dead,
    const GumMetalArray * killed);
static gint gum_compare_keys (gconstpointer a, gconstpointer b);
static void gum_stalker_cache_image_sort_code_markers (
    GumStalkerCacheImage * self);
static gint gum_compare_function_starts (gconstpointer a, gconstpointer b);
static gint gum_compare_image_data (gconstpointer a, gconstpointer b);
static gint gum_compare_image_ranges (gconstpointer a, gconstpointer b);
static void gum_stalker_cache_image_clear (GumStalkerCacheImage * image);

static gboolean gum_stalker_cache_image_header_is_valid (
    const GumStalkerCacheImageHeader * header, guint64 file_size);

static GumStalkerCacheBlob * gum_stalker_cache_blob_new_copy (
    gconstpointer data, gsize size);
static GumStalkerCacheBlob * gum_stalker_cache_blob_new_mapping (
    GumStalkerCacheFsHandle handle, gpointer data,
    gsize size);
static GumStalkerCacheBlob * gum_stalker_cache_blob_ref (
    GumStalkerCacheBlob * blob);
static void gum_stalker_cache_blob_unref (GumStalkerCacheBlob * blob);

static guint64 gum_rotate_left (guint64 value, guint n);
static guint64 gum_compute_checksum (gconstpointer data, gsize size);
static guint64 gum_mix (guint64 value);
static gsize gum_pad_size (gsize size);

gboolean
_gum_stalker_cache_can_identify_own_unit (void)
{
  return _gum_stalker_cache_describe_own_module (gum_ignore_module, NULL);
}

GumStalkerCache *
_gum_stalker_cache_new (const gchar * directory,
                        GError ** error)
{
  GumStalkerCache * self;

  if (g_mkdir_with_parents (directory, 0700) != 0 &&
      !gum_directories_are_implicit (errno))
  {
    g_set_error (error, GUM_ERROR, GUM_ERROR_FAILED,
        "Unable to create cache directory: %s", g_strerror (errno));
    return NULL;
  }

  self = g_new0 (GumStalkerCache, 1);
  self->ref_count = 1;

  g_mutex_init (&self->mutex);
  self->directory = g_strdup (directory);
  _gum_stalker_cache_query_target (&self->target);
  self->image_growth_limit = G_MAXSIZE;

  self->units = gum_metal_hash_table_new_full (gum_hash_unit_id,
      gum_unit_ids_equal, NULL,
      (GDestroyNotify) gum_stalker_cache_unit_free_copies);
  self->claim = 1;
  _gum_stalker_cache_describe_own_module (gum_stalker_cache_claim_own_unit,
      self);
  gum_metal_array_init (&self->loaded_units, sizeof (GumStalkerCacheUnit *));
  gum_metal_array_init (&self->loaded_segments,
      sizeof (GumStalkerCacheLoadedSegment));
  gum_stalker_cache_index_loaded_unit (self, self->own_unit);
  gum_metal_array_init (&self->unidentified_modules,
      sizeof (GumStalkerCacheUnidentifiedModule));
  gum_metal_array_init (&self->unidentified_segments,
      sizeof (GumStalkerCacheSegment));
  self->tracker = _gum_stalker_cache_module_tracker_new ();
  gum_metal_array_init (&self->discovered_units,
      sizeof (GumStalkerCacheDiscoveredUnit));
  gum_metal_array_init (&self->discovered_unidentified_modules,
      sizeof (GumStalkerCacheUnidentifiedModule));
  gum_metal_array_init (&self->discovered_segments,
      sizeof (GumStalkerCacheSegment));

  gum_stalker_cache_discover_units (self);

  gum_metal_array_init (&self->recipes, sizeof (GumStalkerCacheRecipe *));

  return self;
}

static gboolean
gum_directories_are_implicit (gint mkdir_error)
{
#if defined (HAVE_QNX)
  return mkdir_error == ENOSYS;
#elif defined (G_OS_NONE)
  return TRUE;
#else
  return FALSE;
#endif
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

  gum_metal_array_free (&self->discovered_segments);
  gum_metal_array_free (&self->discovered_unidentified_modules);
  gum_metal_array_free (&self->discovered_units);
  _gum_stalker_cache_module_tracker_free (self->tracker);
  gum_metal_array_free (&self->unidentified_segments);
  gum_metal_array_free (&self->unidentified_modules);
  gum_metal_array_free (&self->loaded_segments);
  gum_metal_array_free (&self->loaded_units);
  gum_metal_hash_table_unref (self->units);

  g_free (self->directory);
  g_mutex_clear (&self->mutex);

  g_free (self);
}

void
_gum_stalker_cache_set_journal_threshold (GumStalkerCache * self,
                                          gsize size)
{
  g_mutex_lock (&self->mutex);
  self->journal_threshold = size;
  g_mutex_unlock (&self->mutex);
}

void
_gum_stalker_cache_set_image_growth_limit (GumStalkerCache * self,
                                           gsize size)
{
  g_mutex_lock (&self->mutex);
  self->image_growth_limit = size;
  g_mutex_unlock (&self->mutex);
}

const GumStalkerCacheUnit *
_gum_stalker_cache_get_own_unit (GumStalkerCache * self)
{
  return self->own_unit;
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

gboolean
_gum_stalker_cache_unit_covers (const GumStalkerCacheUnit * unit,
                                guint64 offset,
                                guint64 size)
{
  guint low, high;

  low = 0;
  high = unit->n_segments;
  while (low != high)
  {
    guint middle = low + ((high - low) / 2);
    const GumStalkerCacheSegment * segment = &unit->segments[middle];

    if (offset < segment->offset)
      high = middle;
    else if (offset - segment->offset >= segment->size)
      low = middle + 1;
    else
      return size <= segment->size - (offset - segment->offset);
  }

  return FALSE;
}

const GumStalkerCacheUnit *
_gum_stalker_cache_resolve_unit (GumStalkerCache * self,
                                 const GumStalkerCacheUnit * home,
                                 const guint8 * id)
{
  GumStalkerCacheUnit * unit;

  if (gum_unit_ids_equal (id, self->own_unit->id))
    return self->own_unit;

  g_mutex_lock (&self->mutex);

  if (gum_unit_ids_equal (id, home->id))
  {
    unit = (home->claim == self->claim) ? (GumStalkerCacheUnit *) home : NULL;
    g_mutex_unlock (&self->mutex);
    return unit;
  }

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
  GChecksum * checksum;
  gchar digest[GUM_STALKER_CACHE_RECIPE_NAME_LENGTH + 1];
  guint i;

  checksum = g_checksum_new (G_CHECKSUM_SHA256);
  g_checksum_update (checksum, recipe, size);
  g_checksum_update (checksum, (const guchar *) &self->target.page_size,
      sizeof (self->target.page_size));
  g_strlcpy (digest, g_checksum_get_string (checksum), sizeof (digest));
  g_checksum_free (checksum);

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
    result->files = gum_metal_hash_table_new_full (gum_hash_unit_id,
        gum_unit_ids_equal, NULL,
        (GDestroyNotify) gum_stalker_cache_file_close);

    *((GumStalkerCacheRecipe **) gum_metal_array_append (&self->recipes)) =
        result;
  }

  g_mutex_unlock (&self->mutex);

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

gpointer
_gum_stalker_cache_record_map_private (const GumStalkerCacheRecord * record,
                                       gconstpointer data,
                                       gsize size,
                                       gpointer address,
                                       GumStalkerCacheView * view)
{
  const GumStalkerCacheBlob * blob = record->blob;

  if (!blob->code_mappable)
    return NULL;

  return _gum_stalker_cache_fs_map_private (blob->handle,
      (const guint8 *) data - (const guint8 *) blob->data, size, address,
      view);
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
  GumStalkerCacheFile * file;
  gboolean available;

  g_mutex_lock (&self->mutex);

  file = gum_stalker_cache_obtain_file (self, recipe, unit);

  available = file->image != NULL;
  if (available)
  {
    image->data = (guint8 *) file->image->data +
        file->image_header.payload_offset;
    image->size = file->image_header.payload_size;
    image->blob = gum_stalker_cache_blob_ref (file->image);
  }

  g_mutex_unlock (&self->mutex);

  return available;
}

void
_gum_stalker_cache_reject_image (GumStalkerCache * self,
                                 GumStalkerCacheRecipe * recipe,
                                 const GumStalkerCacheUnit * unit)
{
  g_mutex_lock (&self->mutex);

  gum_stalker_cache_file_drop_image (
      gum_stalker_cache_obtain_file (self, recipe, unit));

  g_mutex_unlock (&self->mutex);
}

static void
gum_ignore_module (const GumStalkerCacheModule * module,
                   gpointer user_data)
{
}

static void
gum_stalker_cache_unit_free_copies (GumStalkerCacheUnit * unit)
{
  while (unit != NULL)
  {
    GumStalkerCacheUnit * next = unit->next_copy;

    gum_internal_free (unit->segments);
    gum_internal_free (unit);
    unit = next;
  }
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
gum_stalker_cache_claim_own_unit (const GumStalkerCacheModule * module,
                                  gpointer user_data)
{
  GumStalkerCache * self = user_data;

  self->own_unit = gum_stalker_cache_claim_unit (self, module->id,
      module->base, module->size, module->segments, module->n_segments);
}

static void
gum_stalker_cache_index_loaded_unit (GumStalkerCache * self,
                                     GumStalkerCacheUnit * unit)
{
  guint i;

  *((GumStalkerCacheUnit **) gum_metal_array_append (&self->loaded_units)) =
      unit;

  for (i = 0; i != unit->n_segments; i++)
  {
    const GumStalkerCacheSegment * segment = &unit->segments[i];
    GumStalkerCacheLoadedSegment * loaded =
        gum_metal_array_append (&self->loaded_segments);

    loaded->start = unit->base + segment->offset;
    loaded->end = loaded->start + segment->size;
    loaded->unit = unit;
  }
}

static void
gum_stalker_cache_discover_units (GumStalkerCache * self)
{
  GumMetalArray swapped;
  guint i;

  gum_metal_array_remove_all (&self->discovered_units);
  gum_metal_array_remove_all (&self->discovered_unidentified_modules);
  gum_metal_array_remove_all (&self->discovered_segments);

  if (!_gum_stalker_cache_module_tracker_enumerate_modules (self->tracker,
      gum_stalker_cache_collect_module, self))
  {
    return;
  }

  gum_metal_array_remove_all (&self->loaded_units);
  gum_metal_array_remove_all (&self->loaded_segments);
  self->claim++;
  self->own_unit->claim = self->claim;
  gum_stalker_cache_index_loaded_unit (self, self->own_unit);

  for (i = 0; i != self->discovered_units.length; i++)
  {
    const GumStalkerCacheDiscoveredUnit * discovered =
        gum_metal_array_element_at (&self->discovered_units, i);

    gum_stalker_cache_index_loaded_unit (self,
        gum_stalker_cache_claim_unit (self, discovered->id, discovered->base,
            discovered->size,
            gum_metal_array_element_at (&self->discovered_segments,
                discovered->first_segment),
            discovered->n_segments));
  }

  for (i = 0; i != self->loaded_units.length; i++)
  {
    gum_stalker_cache_mark_duplicates (self, (*((GumStalkerCacheUnit **)
        gum_metal_array_element_at (&self->loaded_units, i)))->id);
  }

  qsort (self->loaded_segments.data, self->loaded_segments.length,
      sizeof (GumStalkerCacheLoadedSegment), gum_compare_loaded_segments);

  swapped = self->unidentified_modules;
  self->unidentified_modules = self->discovered_unidentified_modules;
  self->discovered_unidentified_modules = swapped;

  swapped = self->unidentified_segments;
  self->unidentified_segments = self->discovered_segments;
  self->discovered_segments = swapped;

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

  if (module->base == self->own_unit->base)
    return;

  if (module->id != NULL)
  {
    GumStalkerCacheDiscoveredUnit * unit =
        gum_metal_array_append (&self->discovered_units);

    memcpy (unit->id, module->id, sizeof (unit->id));
    unit->base = module->base;
    unit->size = module->size;
    unit->first_segment = gum_stalker_cache_collect_segments (self, module);
    unit->n_segments = module->n_segments;
  }
  else
  {
    GumStalkerCacheUnidentifiedModule * unidentified =
        gum_metal_array_append (&self->discovered_unidentified_modules);

    unidentified->base = module->base;
    unidentified->size = module->size;
    unidentified->first_segment =
        gum_stalker_cache_collect_segments (self, module);
    unidentified->n_segments = module->n_segments;
    unidentified->unidentifiable = FALSE;
  }
}

static guint
gum_stalker_cache_collect_segments (GumStalkerCache * self,
                                    const GumStalkerCacheModule * module)
{
  guint first, i;

  first = self->discovered_segments.length;

  for (i = 0; i != module->n_segments; i++)
  {
    *((GumStalkerCacheSegment *)
        gum_metal_array_append (&self->discovered_segments)) =
        module->segments[i];
  }

  return first;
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
      gum_stalker_cache_file_flush (file, TRUE);
  }
}

static GumStalkerCacheUnit *
gum_stalker_cache_lookup_loaded_unit (GumStalkerCache * self,
                                      GumAddress address)
{
  GumStalkerCacheLoadedSegment * segments = self->loaded_segments.data;
  guint low, high;

  low = 0;
  high = self->loaded_segments.length;
  while (low != high)
  {
    guint middle = low + ((high - low) / 2);
    GumStalkerCacheLoadedSegment * segment = &segments[middle];

    if (address < segment->start)
      high = middle;
    else if (address >= segment->end)
      low = middle + 1;
    else
      return segment->unit;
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

  if (module == NULL ||
      gum_stalker_cache_identify_module (self, module) == NULL)
  {
    return NULL;
  }

  return gum_stalker_cache_lookup_loaded_unit (self, address);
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

  unit = gum_stalker_cache_claim_unit (self, id, module->base, module->size,
      gum_metal_array_element_at (&self->unidentified_segments,
          module->first_segment),
      module->n_segments);
  gum_stalker_cache_index_loaded_unit (self, unit);
  qsort (self->loaded_segments.data, self->loaded_segments.length,
      sizeof (GumStalkerCacheLoadedSegment), gum_compare_loaded_segments);
  gum_stalker_cache_mark_duplicates (self, id);

  gum_metal_array_remove_at (&self->unidentified_modules,
      module - (GumStalkerCacheUnidentifiedModule *)
          self->unidentified_modules.data);

  return unit;
}

static GumStalkerCacheUnit *
gum_stalker_cache_lookup_unit_by_id (GumStalkerCache * self,
                                     const guint8 * id)
{
  GumStalkerCacheUnit * unit;

  for (unit = gum_metal_hash_table_lookup (self->units, id);
      unit != NULL;
      unit = unit->next_copy)
  {
    if (unit->claim == self->claim)
      return unit->duplicated ? NULL : unit;
  }

  return NULL;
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

  file = gum_metal_hash_table_lookup (recipe->files, unit->id);
  if (file != NULL)
    return file;

  file = gum_stalker_cache_file_open (self, recipe, unit);
  gum_metal_hash_table_insert (recipe->files, (gpointer) unit->id, file);

  return file;
}

static gboolean
gum_stalker_cache_format_prefix (GumStalkerCache * self,
                                 GumStalkerCacheRecipe * recipe,
                                 const GumStalkerCacheUnit * unit,
                                 gchar * prefix)
{
  gsize directory_length;
  gchar * cursor;
  guint i;

  directory_length = strlen (self->directory);
  if (directory_length + 1 + (2 * GUM_STALKER_CACHE_UNIT_ID_SIZE) + 1 +
      GUM_STALKER_CACHE_RECIPE_NAME_LENGTH + 1 +
      GUM_STALKER_CACHE_GENERATION_DIGITS +
      sizeof (GUM_STALKER_CACHE_JOURNAL_SUFFIX) > GUM_STALKER_CACHE_FS_PATH_MAX)
  {
    return FALSE;
  }

  cursor = prefix;
  memcpy (cursor, self->directory, directory_length);
  cursor += directory_length;
  *cursor++ = G_DIR_SEPARATOR;
  for (i = 0; i != GUM_STALKER_CACHE_UNIT_ID_SIZE; i++)
  {
    *cursor++ = "0123456789abcdef"[unit->id[i] >> 4];
    *cursor++ = "0123456789abcdef"[unit->id[i] & 0xf];
  }
  *cursor++ = '-';
  memcpy (cursor, recipe->name, GUM_STALKER_CACHE_RECIPE_NAME_LENGTH);
  cursor += GUM_STALKER_CACHE_RECIPE_NAME_LENGTH;
  *cursor = '\0';

  return TRUE;
}

static GumStalkerCacheBlob *
gum_stalker_cache_map_image_file (const gchar * path,
                                  const guint8 * id,
                                  GumStalkerCacheImageHeader * header)
{
  GumStalkerCacheFsHandle handle;
  guint64 size;
  gpointer data;
  GumStalkerCacheBlob * blob;

  handle = _gum_stalker_cache_fs_open (path, GUM_STALKER_CACHE_FS_EXECUTE);
  if (handle == GUM_STALKER_CACHE_FS_INVALID_HANDLE)
    return NULL;

  data = NULL;
  if (_gum_stalker_cache_fs_query_size (handle, &size) &&
      size != 0 && size <= G_MAXSIZE)
  {
    data = _gum_stalker_cache_fs_map (handle, size);
  }

  if (data == NULL)
  {
    _gum_stalker_cache_fs_close (handle);
    return NULL;
  }

  if (!GUM_STALKER_CACHE_CONTAINER.find_header (data, size, header) ||
      !gum_stalker_cache_image_header_is_valid (header, size) ||
      memcmp (header->id, id, sizeof (header->id)) != 0)
  {
    _gum_stalker_cache_fs_unmap (data, size);
    _gum_stalker_cache_fs_close (handle);
    return NULL;
  }

  blob = gum_stalker_cache_blob_new_mapping (handle, data, size);
  blob->code_mappable =
      GUM_STALKER_CACHE_CONTAINER.prepare_mapping (handle, data, size);

  return blob;
}

static gint
gum_compare_loaded_segments (gconstpointer a,
                             gconstpointer b)
{
  const GumStalkerCacheLoadedSegment * segment_a = a;
  const GumStalkerCacheLoadedSegment * segment_b = b;

  if (segment_a->start < segment_b->start)
    return -1;
  if (segment_a->start > segment_b->start)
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
gum_stalker_cache_claim_unit (GumStalkerCache * self,
                              const guint8 * id,
                              GumAddress base,
                              gsize size,
                              const GumStalkerCacheSegment * segments,
                              guint n_segments)
{
  GumStalkerCacheUnit * head, * unit, * unclaimed, * last;

  head = gum_metal_hash_table_lookup (self->units, id);

  unclaimed = NULL;
  last = NULL;
  for (unit = head; unit != NULL; unit = unit->next_copy)
  {
    if (unit->claim != self->claim &&
        (unclaimed == NULL || unit->base == base))
    {
      unclaimed = unit;
    }
    last = unit;
  }

  if (unclaimed == NULL)
  {
    unclaimed = gum_internal_calloc (1, sizeof (GumStalkerCacheUnit));
    memcpy (unclaimed->id, id, sizeof (unclaimed->id));
    if (last != NULL)
      last->next_copy = unclaimed;
    else
      gum_metal_hash_table_insert (self->units, unclaimed->id, unclaimed);
  }

  unclaimed->base = base;
  unclaimed->size = size;
  if (unclaimed->n_segments != n_segments)
  {
    unclaimed->segments = gum_internal_realloc (unclaimed->segments,
        n_segments * sizeof (GumStalkerCacheSegment));
    unclaimed->n_segments = n_segments;
  }
  memcpy (unclaimed->segments, segments,
      n_segments * sizeof (GumStalkerCacheSegment));
  unclaimed->claim = self->claim;

  return unclaimed;
}

static void
gum_stalker_cache_mark_duplicates (GumStalkerCache * self,
                                   const guint8 * id)
{
  GumStalkerCacheUnit * head, * unit;
  guint n_copies;

  head = gum_metal_hash_table_lookup (self->units, id);

  n_copies = 0;
  for (unit = head; unit != NULL; unit = unit->next_copy)
  {
    if (unit->claim == self->claim)
      n_copies++;
  }

  for (unit = head; unit != NULL; unit = unit->next_copy)
    unit->duplicated = n_copies > 1;
}

static void
gum_stalker_cache_recipe_free (GumStalkerCacheRecipe * recipe)
{
  gum_metal_hash_table_unref (recipe->files);
  gum_internal_free (recipe->data);
  gum_internal_free (recipe);
}

static GumStalkerCacheFile *
gum_stalker_cache_file_open (GumStalkerCache * cache,
                             GumStalkerCacheRecipe * recipe,
                             const GumStalkerCacheUnit * unit)
{
  GumStalkerCacheFile * self;
  gchar path[GUM_STALKER_CACHE_FS_PATH_MAX];
  GumStalkerCacheHeadSlot slot;

  self = gum_internal_calloc (1, sizeof (GumStalkerCacheFile));
  self->cache = cache;
  self->recipe = recipe;
  self->unit = unit;
  self->head = GUM_STALKER_CACHE_FS_INVALID_HANDLE;
  self->journal = GUM_STALKER_CACHE_FS_INVALID_HANDLE;
  self->index = gum_cache_key_table_new (NULL);
  self->pending = gum_cache_key_table_new (
      (GDestroyNotify) gum_stalker_cache_blob_unref);

  if (!gum_stalker_cache_format_prefix (cache, recipe, unit, self->prefix))
    return self;

  gum_stalker_cache_file_format_path (self, GUM_STALKER_CACHE_HEAD_SUFFIX,
      path);
  self->head = _gum_stalker_cache_fs_open (path, GUM_STALKER_CACHE_FS_UPDATE);
  if (self->head == GUM_STALKER_CACHE_FS_INVALID_HANDLE)
    return self;

  _gum_stalker_cache_fs_lock (self->head);

  if (!gum_stalker_cache_file_read_head (self, &slot))
    gum_stalker_cache_file_create_head (self, &slot);
  gum_stalker_cache_file_adopt_generation (self, &slot);

  _gum_stalker_cache_fs_unlock (self->head);

  return self;
}

static void
gum_stalker_cache_file_close (GumStalkerCacheFile * self)
{
  gum_metal_hash_table_unref (self->pending);
  gum_metal_hash_table_unref (self->index);

  if (self->mapping != NULL)
    gum_stalker_cache_blob_unref (self->mapping);

  if (self->journal != GUM_STALKER_CACHE_FS_INVALID_HANDLE)
    _gum_stalker_cache_fs_close (self->journal);

  if (self->image != NULL)
    gum_stalker_cache_blob_unref (self->image);

  if (self->head != GUM_STALKER_CACHE_FS_INVALID_HANDLE)
    _gum_stalker_cache_fs_close (self->head);

  gum_internal_free (self);
}

static gboolean
gum_stalker_cache_file_read_head (GumStalkerCacheFile * self,
                                  GumStalkerCacheHeadSlot * slot)
{
  gboolean found = FALSE;
  guint i;

  for (i = 0; i != GUM_STALKER_CACHE_HEAD_N_SLOTS; i++)
  {
    GumStalkerCacheHeadSlot candidate;

    if (!_gum_stalker_cache_fs_read (self->head, &candidate, sizeof (candidate),
          i * GUM_STALKER_CACHE_HEAD_SLOT_STRIDE) ||
        !gum_stalker_cache_head_slot_is_valid (&candidate) ||
        (found && candidate.seq <= slot->seq))
    {
      continue;
    }

    *slot = candidate;
    self->current_slot = i;
    found = TRUE;
  }

  return found;
}

static void
gum_stalker_cache_file_create_head (GumStalkerCacheFile * self,
                                    GumStalkerCacheHeadSlot * slot)
{
  guint8 page[GUM_STALKER_CACHE_HEAD_SIZE];

  memset (slot, 0, sizeof (*slot));
  slot->magic = GUM_STALKER_CACHE_HEAD_MAGIC;
  slot->version = GUM_STALKER_CACHE_HEAD_VERSION;
  slot->seq = 1;
  gum_stalker_cache_head_slot_seal (slot);

  memset (page, 0, sizeof (page));
  memcpy (page, slot, sizeof (*slot));
  _gum_stalker_cache_fs_write (self->head, page, sizeof (page), 0);

  self->current_slot = 0;
}

static void
gum_stalker_cache_file_adopt_generation (GumStalkerCacheFile * self,
                                         const GumStalkerCacheHeadSlot * slot)
{
  gchar path[GUM_STALKER_CACHE_FS_PATH_MAX];
  GumStalkerCacheJournalHeader header;

  self->seq = slot->seq;
  self->generation = slot->generation;
  self->oldest_generation = slot->oldest_generation;

  gum_stalker_cache_file_drop_image (self);
  if (self->generation != 0)
  {
    gum_stalker_cache_file_format_generation_path (self, self->generation,
        GUM_STALKER_CACHE_IMAGE_SUFFIX, path);
    self->image = gum_stalker_cache_map_image_file (path, slot->image_id,
        &self->image_header);
  }

  if (self->journal != GUM_STALKER_CACHE_FS_INVALID_HANDLE)
    _gum_stalker_cache_fs_close (self->journal);
  if (self->mapping != NULL)
  {
    gum_stalker_cache_blob_unref (self->mapping);
    self->mapping = NULL;
  }
  gum_metal_hash_table_remove_all (self->index);
  self->residue_size = 0;
  self->attempted_size = 0;
  self->committed_size = 0;
  self->last_index = 0;
  self->index_depth = 0;

  gum_stalker_cache_file_format_generation_path (self, self->generation,
      GUM_STALKER_CACHE_JOURNAL_SUFFIX, path);
  self->journal =
      _gum_stalker_cache_fs_open (path, GUM_STALKER_CACHE_FS_UPDATE);
  if (self->journal == GUM_STALKER_CACHE_FS_INVALID_HANDLE)
    return;

  if (!gum_stalker_cache_file_read_journal (self, &header))
    gum_stalker_cache_file_write_initial_journal_header (self);

  if (self->journal != GUM_STALKER_CACHE_FS_INVALID_HANDLE)
    gum_stalker_cache_file_refresh (self);
}

static void
gum_stalker_cache_file_drop_image (GumStalkerCacheFile * self)
{
  if (self->image == NULL)
    return;

  gum_stalker_cache_blob_unref (self->image);
  self->image = NULL;
}

static gboolean
gum_stalker_cache_file_read_journal (GumStalkerCacheFile * self,
                                     GumStalkerCacheJournalHeader * header)
{
  guint64 size;

  if (!_gum_stalker_cache_fs_query_size (self->journal, &size) ||
      !_gum_stalker_cache_fs_read (self->journal, header, sizeof (*header), 0))
  {
    return FALSE;
  }

  return header->magic == GUM_STALKER_CACHE_JOURNAL_MAGIC &&
      header->version == GUM_STALKER_CACHE_JOURNAL_VERSION &&
      header->generation == self->generation &&
      header->residue_size >= sizeof (*header) &&
      header->committed_size >= header->residue_size &&
      header->committed_size <= size &&
      header->committed_size <= G_MAXSIZE &&
      header->last_index < header->committed_size;
}

static void
gum_stalker_cache_file_write_initial_journal_header (GumStalkerCacheFile * self)
{
  GumStalkerCacheJournalHeader header;

  gum_stalker_cache_journal_header_init (&header, self->generation,
      sizeof (header), 0);

  if (!_gum_stalker_cache_fs_write (self->journal, &header, sizeof (header), 0))
  {
    _gum_stalker_cache_fs_close (self->journal);
    self->journal = GUM_STALKER_CACHE_FS_INVALID_HANDLE;
  }
}

static gboolean
gum_stalker_cache_file_refresh (GumStalkerCacheFile * self)
{
  GumStalkerCacheJournalHeader header;
  GumMetalHashTable * fresh_entries;
  GumMetalHashTableIter iter;
  gpointer key, position;

  if (!gum_stalker_cache_file_read_journal (self, &header))
    return FALSE;

  self->residue_size = header.residue_size;

  if (header.last_index == self->last_index &&
      header.committed_size == self->committed_size)
  {
    return TRUE;
  }

  gum_stalker_cache_file_map (self, header.committed_size);

  fresh_entries = gum_cache_key_table_new (NULL);
  gum_stalker_cache_file_read_index (self, header.last_index, self->last_index,
      fresh_entries, &self->index_depth);

  gum_metal_hash_table_iter_init (&iter, fresh_entries);
  while (gum_metal_hash_table_iter_next (&iter, &key, &position))
  {
    gum_metal_hash_table_insert (self->index, gum_cache_key_copy (key),
        position);
  }

  gum_stalker_cache_file_drop_committed_pending (self, fresh_entries);

  gum_metal_hash_table_unref (fresh_entries);

  self->last_index = header.last_index;

  return TRUE;
}

static void
gum_stalker_cache_file_store (GumStalkerCacheFile * self,
                              guint64 key,
                              gconstpointer data,
                              gsize size)
{
  GumStalkerCacheRecord existing;
  gboolean already_stored;

  if (self->journal == GUM_STALKER_CACHE_FS_INVALID_HANDLE ||
      size > G_MAXUINT32)
  {
    return;
  }

  if (gum_stalker_cache_file_lookup (self, key, &existing))
  {
    already_stored = existing.size == size &&
        memcmp (existing.data, data, size) == 0;
    _gum_stalker_cache_record_release (&existing);

    if (already_stored)
      return;
  }

  gum_metal_hash_table_insert (self->pending, gum_cache_key_new (key),
      gum_stalker_cache_blob_new_copy (data, size));
  self->pending_size += size;

  if (self->pending_size >= GUM_STALKER_CACHE_FLUSH_THRESHOLD)
    gum_stalker_cache_file_flush (self, FALSE);
}

static gboolean
gum_stalker_cache_file_lookup (GumStalkerCacheFile * self,
                               guint64 key,
                               GumStalkerCacheRecord * record)
{
  GumStalkerCacheBlob * pending;
  guint64 position;
  GumStalkerCacheEntry entry;

  pending = gum_metal_hash_table_lookup (self->pending,
      gum_cache_key_ref (&key));
  if (pending != NULL)
  {
    record->data = pending->data;
    record->size = pending->size;
    record->blob = gum_stalker_cache_blob_ref (pending);
    return TRUE;
  }

  position = GPOINTER_TO_SIZE (gum_metal_hash_table_lookup (self->index,
      gum_cache_key_ref (&key)));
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
gum_stalker_cache_file_flush (GumStalkerCacheFile * self,
                              gboolean build)
{
  GumStalkerCacheHeadSlot slot;
  gboolean appended;

  if (gum_metal_hash_table_size (self->pending) == 0 &&
      !(build && gum_stalker_cache_file_needs_image (self)))
  {
    return;
  }

  _gum_stalker_cache_fs_lock (self->head);

  if (!gum_stalker_cache_file_read_head (self, &slot))
    goto beach;

  if (slot.generation != self->generation)
    gum_stalker_cache_file_adopt_generation (self, &slot);

  if (self->journal == GUM_STALKER_CACHE_FS_INVALID_HANDLE ||
      !gum_stalker_cache_file_refresh (self))
  {
    goto beach;
  }

  gum_stalker_cache_file_drop_pending_served_by_image (self);

  appended = gum_metal_hash_table_size (self->pending) != 0 &&
      gum_stalker_cache_file_append_pending (self);

  if (build && (appended || gum_stalker_cache_file_needs_image (self)))
    gum_stalker_cache_file_maybe_build_image (self);

beach:
  _gum_stalker_cache_fs_unlock (self->head);

  gum_stalker_cache_file_clear_pending (self);
}

static gboolean
gum_stalker_cache_file_needs_image (GumStalkerCacheFile * self)
{
  if (self->journal == GUM_STALKER_CACHE_FS_INVALID_HANDLE)
    return FALSE;

  if (self->image != NULL)
    return self->image_outdated;

  return gum_stalker_cache_file_warrants_image (self) &&
      self->committed_size != self->attempted_size;
}

static gboolean
gum_stalker_cache_file_warrants_image (GumStalkerCacheFile * self)
{
  guint64 threshold;

  if (self->image != NULL && self->image_outdated)
    return TRUE;

  threshold = (self->image != NULL)
      ? MIN (self->image_header.payload_size / 8,
          self->cache->image_growth_limit)
      : 0;

  return self->committed_size - self->residue_size >
      MAX (threshold, self->cache->journal_threshold);
}

static void
gum_stalker_cache_file_drop_pending_served_by_image (GumStalkerCacheFile * self)
{
  const GumStalkerCacheManifestEntry * live;
  GumMetalHashTableIter iter;
  gpointer key;
  GumStalkerCacheBlob * blob;

  if (self->image == NULL)
    return;

  live = gum_stalker_cache_file_get_live_manifest (self);

  gum_metal_hash_table_iter_init (&iter, self->pending);
  while (gum_metal_hash_table_iter_next (&iter, &key, (gpointer *) &blob))
  {
    GumStalkerCacheEntry entry;

    entry.key = gum_cache_key_get (key);
    entry.checksum = gum_compute_checksum (blob->data, blob->size);

    if (gum_manifest_contains (live, self->image_header.n_live_entries,
        &entry))
    {
      gum_metal_hash_table_iter_remove (&iter);
    }
  }
}

static const GumStalkerCacheManifestEntry *
gum_stalker_cache_file_get_live_manifest (GumStalkerCacheFile * self)
{
  return (const GumStalkerCacheManifestEntry *) ((const guint8 *)
      self->image->data + self->image_header.payload_offset +
      self->image_header.manifest_offset);
}

static gboolean
gum_stalker_cache_file_append_pending (GumStalkerCacheFile * self)
{
  gboolean appended;
  guint32 depth;
  gboolean write_full_index;
  guint n_entries;
  gsize buffer_size;
  guint8 * buffer, * cursor;
  GumMetalHashTable * positions;
  guint64 records_position, index_position;
  guint64 commit[2];

  depth = (self->last_index != 0) ? self->index_depth + 1 : 0;
  write_full_index = depth >= GUM_STALKER_CACHE_INDEX_MAX_DEPTH;
  if (write_full_index)
    depth = 0;

  buffer_size = gum_stalker_cache_file_measure_pending (self, write_full_index,
      &n_entries);
  buffer = gum_internal_malloc (buffer_size);
  positions = gum_cache_key_table_new (NULL);

  records_position = self->committed_size;
  cursor = gum_stalker_cache_file_put_pending (self, buffer, records_position,
      positions);
  index_position = records_position + (cursor - buffer);
  gum_stalker_cache_file_put_index (self, cursor, n_entries, depth, positions,
      write_full_index);

  commit[0] = records_position + buffer_size;
  commit[1] = index_position;

  appended = _gum_stalker_cache_fs_write (self->journal, buffer, buffer_size,
        records_position) &&
      _gum_stalker_cache_fs_write (self->journal, commit, sizeof (commit),
        G_STRUCT_OFFSET (GumStalkerCacheJournalHeader, committed_size));
  if (appended)
  {
    GumMetalHashTableIter iter;
    gpointer key, position;

    gum_metal_hash_table_iter_init (&iter, positions);
    while (gum_metal_hash_table_iter_next (&iter, &key, &position))
    {
      gum_metal_hash_table_insert (self->index, gum_cache_key_copy (key),
          position);
    }

    self->last_index = index_position;
    self->index_depth = depth;

    gum_stalker_cache_file_map (self, commit[0]);
  }

  gum_metal_hash_table_unref (positions);
  gum_internal_free (buffer);

  return appended;
}

static void
gum_stalker_cache_file_maybe_build_image (GumStalkerCacheFile * self)
{
  GumMetalArray entries;
  GumStalkerCacheImage image;

  if (!gum_stalker_cache_file_warrants_image (self))
    return;

  gum_metal_array_init (&entries, sizeof (GumStalkerCacheEntry));
  gum_stalker_cache_file_collect_entries (self, &entries);

  gum_stalker_cache_image_init (&image);
  if (self->image == NULL ||
      !gum_stalker_cache_file_extend_image (self, &entries, &image))
  {
    gum_stalker_cache_image_clear (&image);
    gum_stalker_cache_image_init (&image);

    if (entries.length != 0)
    {
      self->recipe->build_image (self->recipe->data, self->recipe->size,
          self->unit->id, NULL, entries.data, entries.length, &image);
    }
  }
  self->image_outdated = FALSE;
  self->attempted_size = self->committed_size;

  if (image.payload.length != 0)
    gum_stalker_cache_file_publish_image (self, &image, &entries);

  gum_stalker_cache_image_clear (&image);
  gum_metal_array_free (&entries);
}

static gboolean
gum_stalker_cache_file_extend_image (GumStalkerCacheFile * self,
                                     const GumMetalArray * entries,
                                     GumStalkerCacheImage * image)
{
  const GumStalkerCacheImageHeader * header = &self->image_header;
  const GumStalkerCacheManifestEntry * live, * dead;
  GumMetalArray fresh, killed;
  const GumStalkerCacheEntry * entry;
  GumStalkerCacheImageBase description;
  gboolean extended;
  guint i;

  live = gum_stalker_cache_file_get_live_manifest (self);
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

    description.payload =
        (const guint8 *) self->image->data + header->payload_offset;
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
    if (!gum_stalker_cache_file_read_record (self, gum_cache_key_get (key),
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
gum_stalker_cache_file_publish_image (GumStalkerCacheFile * self,
                                      GumStalkerCacheImage * image,
                                      const GumMetalArray * entries)
{
  GumStalkerCacheHeadSlot slot;

  memset (&slot, 0, sizeof (slot));
  slot.magic = GUM_STALKER_CACHE_HEAD_MAGIC;
  slot.version = GUM_STALKER_CACHE_HEAD_VERSION;
  slot.seq = self->seq + 1;
  slot.generation = self->generation + 1;

  if (!gum_stalker_cache_file_write_image (self, slot.generation, image,
        slot.image_id) ||
      !gum_stalker_cache_file_write_residue (self, slot.generation, entries,
        image))
  {
    return;
  }

  slot.oldest_generation = gum_stalker_cache_file_remove_generations (self,
      self->oldest_generation, self->generation);
  gum_stalker_cache_head_slot_seal (&slot);

  if (!_gum_stalker_cache_fs_write (self->head, &slot, sizeof (slot),
      (self->current_slot ^ 1) * GUM_STALKER_CACHE_HEAD_SLOT_STRIDE))
  {
    return;
  }
  self->current_slot ^= 1;

  _gum_stalker_cache_fs_sync (self->head);

  gum_stalker_cache_file_adopt_generation (self, &slot);

  gum_stalker_cache_file_remove_generations (self, slot.oldest_generation,
      slot.generation);
}

static gboolean
gum_stalker_cache_file_write_image (GumStalkerCacheFile * self,
                                    guint64 generation,
                                    GumStalkerCacheImage * image,
                                    guint8 * id)
{
  GumStalkerCacheImageHeader header;
  const GumStalkerCacheTarget * target = &self->cache->target;
  GumMetalArray prefix, suffix;
  guint64 suffix_offset;
  gchar path[GUM_STALKER_CACHE_FS_PATH_MAX];
  GumStalkerCacheFsHandle handle;
  gboolean written;

  memset (&header, 0, sizeof (header));
  header.magic = GUM_STALKER_CACHE_IMAGE_MAGIC;
  header.version = GUM_STALKER_CACHE_IMAGE_VERSION;
  header.payload_offset = GUM_STALKER_CACHE_IMAGE_PAYLOAD_OFFSET;
  gum_stalker_cache_image_put_manifest (image, &header);
  header.payload_size = image->payload.length;
  gum_stalker_cache_image_sort_code_markers (image);

  gum_stalker_cache_file_derive_image_id (self, image, target, header.id);
  memcpy (id, header.id, sizeof (header.id));

  gum_metal_array_init (&prefix, sizeof (guint8));
  gum_metal_array_init (&suffix, sizeof (guint8));
  GUM_STALKER_CACHE_CONTAINER.wrap (image, &header, target, header.id,
      &prefix, &suffix, &suffix_offset);

  gum_stalker_cache_file_format_generation_path (self, generation,
      GUM_STALKER_CACHE_IMAGE_SUFFIX, path);
  handle = _gum_stalker_cache_fs_open (path, GUM_STALKER_CACHE_FS_REPLACE);

  written = FALSE;
  if (handle != GUM_STALKER_CACHE_FS_INVALID_HANDLE)
  {
    written = _gum_stalker_cache_fs_write (handle, prefix.data, prefix.length,
          0) &&
        _gum_stalker_cache_fs_write (handle, image->payload.data,
          image->payload.length, header.payload_offset) &&
        _gum_stalker_cache_fs_write (handle, suffix.data, suffix.length,
          suffix_offset) &&
        _gum_stalker_cache_fs_sync (handle);

    _gum_stalker_cache_fs_close (handle);
  }

  gum_metal_array_free (&suffix);
  gum_metal_array_free (&prefix);

  return written;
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
gum_stalker_cache_file_write_residue (GumStalkerCacheFile * self,
                                      guint64 generation,
                                      const GumMetalArray * entries,
                                      const GumStalkerCacheImage * image)
{
  const GumStalkerCacheEntry * entry = entries->data;
  GumMetalArray residue;
  gsize records_size, size;
  guint8 * buffer, * cursor;
  GumStalkerCacheIndexEntry * index_entry;
  guint64 index_position;
  guint i;
  gchar path[GUM_STALKER_CACHE_FS_PATH_MAX];
  GumStalkerCacheFsHandle handle;
  gboolean written;

  gum_metal_array_init (&residue, sizeof (GumStalkerCacheEntry));
  records_size = 0;
  for (i = 0; i != entries->length; i++, entry++)
  {
    if (gum_manifest_contains (image->live_manifest.data,
        image->live_manifest.length, entry))
    {
      continue;
    }

    *((GumStalkerCacheEntry *) gum_metal_array_append (&residue)) = *entry;
    records_size += sizeof (GumStalkerCacheRecordHeader) +
        gum_pad_size (entry->size);
  }

  index_position = sizeof (GumStalkerCacheJournalHeader) + records_size;
  size = index_position + sizeof (GumStalkerCacheIndexHeader) +
      (residue.length * sizeof (GumStalkerCacheIndexEntry));
  buffer = gum_internal_malloc (size);

  gum_stalker_cache_journal_header_init (
      (GumStalkerCacheJournalHeader *) buffer, generation, size,
      index_position);

  cursor = buffer + sizeof (GumStalkerCacheJournalHeader);
  index_entry = (GumStalkerCacheIndexEntry *) (buffer + index_position +
      sizeof (GumStalkerCacheIndexHeader));
  entry = residue.data;
  for (i = 0; i != residue.length; i++, entry++)
  {
    index_entry[i].key = entry->key;
    index_entry[i].position = cursor - buffer;
    cursor = gum_put_record (cursor, entry->key, entry->data, entry->size,
        entry->checksum);
  }
  gum_put_index_header (cursor, residue.length, 0, 0);

  gum_stalker_cache_file_format_generation_path (self, generation,
      GUM_STALKER_CACHE_JOURNAL_SUFFIX, path);
  handle = _gum_stalker_cache_fs_open (path, GUM_STALKER_CACHE_FS_REPLACE);

  written = FALSE;
  if (handle != GUM_STALKER_CACHE_FS_INVALID_HANDLE)
  {
    written = _gum_stalker_cache_fs_write (handle, buffer, size, 0) &&
        _gum_stalker_cache_fs_sync (handle);

    _gum_stalker_cache_fs_close (handle);
  }

  gum_internal_free (buffer);
  gum_metal_array_free (&residue);

  return written;
}

static guint64
gum_stalker_cache_file_remove_generations (GumStalkerCacheFile * self,
                                           guint64 first,
                                           guint64 end)
{
  guint64 oldest, generation;

  oldest = end;
  for (generation = first; generation != end; generation++)
  {
    if (!gum_stalker_cache_file_remove_generation (self, generation) &&
        oldest == end)
    {
      oldest = generation;
    }
  }

  return oldest;
}

static gboolean
gum_stalker_cache_file_remove_generation (GumStalkerCacheFile * self,
                                          guint64 generation)
{
  gchar path[GUM_STALKER_CACHE_FS_PATH_MAX];
  gboolean image_removed, journal_removed;

  gum_stalker_cache_file_format_generation_path (self, generation,
      GUM_STALKER_CACHE_IMAGE_SUFFIX, path);
  image_removed = _gum_stalker_cache_fs_remove (path);

  gum_stalker_cache_file_format_generation_path (self, generation,
      GUM_STALKER_CACHE_JOURNAL_SUFFIX, path);
  journal_removed = _gum_stalker_cache_fs_remove (path);

  return image_removed && journal_removed;
}

static void
gum_stalker_cache_file_format_path (GumStalkerCacheFile * self,
                                    const gchar * suffix,
                                    gchar * path)
{
  gsize prefix_length = strlen (self->prefix);

  memcpy (path, self->prefix, prefix_length);
  strcpy (path + prefix_length, suffix);
}

static void
gum_stalker_cache_file_format_generation_path (GumStalkerCacheFile * self,
                                               guint64 generation,
                                               const gchar * suffix,
                                               gchar * path)
{
  gchar digits[GUM_STALKER_CACHE_GENERATION_DIGITS];
  guint n_digits;
  gchar * cursor;

  n_digits = 0;
  do
  {
    digits[n_digits++] = '0' + (generation % 10);
    generation /= 10;
  }
  while (generation != 0);

  cursor = path + strlen (self->prefix);
  memcpy (path, self->prefix, cursor - path);
  *cursor++ = '.';
  while (n_digits != 0)
    *cursor++ = digits[--n_digits];
  strcpy (cursor, suffix);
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

  data = _gum_stalker_cache_fs_map (self->journal, committed_size);
  if (data == NULL)
    return;

  self->mapping = gum_stalker_cache_blob_new_mapping (
      GUM_STALKER_CACHE_FS_INVALID_HANDLE, data, committed_size);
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
    guint64 entries_size;
    guint i;

    if (position % 8 != 0 || size - position < sizeof (*header))
      break;

    header = (const GumStalkerCacheIndexHeader *) (data + position);
    if (header->magic != GUM_STALKER_CACHE_INDEX_MAGIC ||
        header->previous >= position)
    {
      break;
    }

    entries_size = (guint64) header->n_entries * sizeof (*chunk_entries);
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
      const guint64 key = chunk_entries[i].key;

      if (!gum_metal_hash_table_contains (entries, gum_cache_key_ref (&key)))
      {
        gum_metal_hash_table_insert (entries, gum_cache_key_new (key),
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

    if (gum_stalker_cache_file_read_record (self, gum_cache_key_get (key),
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
    gum_metal_hash_table_insert (positions, gum_cache_key_copy (key),
        GSIZE_TO_POINTER (base_position + (cursor - start)));

    cursor = gum_put_record (cursor, gum_cache_key_get (key), blob->data,
        blob->size, gum_compute_checksum (blob->data, blob->size));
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
  GumStalkerCacheIndexEntry * entry = (GumStalkerCacheIndexEntry *)
      (cursor + sizeof (GumStalkerCacheIndexHeader));
  GumMetalHashTableIter iter;
  gpointer key, position;

  gum_metal_hash_table_iter_init (&iter, positions);
  while (gum_metal_hash_table_iter_next (&iter, &key, &position))
  {
    entry->key = gum_cache_key_get (key);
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

      entry->key = gum_cache_key_get (key);
      entry->position = GPOINTER_TO_SIZE (position);
      entry++;
    }
  }

  gum_put_index_header (cursor, n_entries,
      write_full_index ? 0 : self->last_index, depth);
}

static void
gum_stalker_cache_file_clear_pending (GumStalkerCacheFile * self)
{
  gum_metal_hash_table_remove_all (self->pending);
  self->pending_size = 0;
}

static void
gum_stalker_cache_head_slot_seal (GumStalkerCacheHeadSlot * self)
{
  self->checksum = gum_compute_checksum (self,
      G_STRUCT_OFFSET (GumStalkerCacheHeadSlot, checksum));
}

static gboolean
gum_stalker_cache_head_slot_is_valid (const GumStalkerCacheHeadSlot * self)
{
  return self->magic == GUM_STALKER_CACHE_HEAD_MAGIC &&
      self->version == GUM_STALKER_CACHE_HEAD_VERSION &&
      self->checksum == gum_compute_checksum (self,
        G_STRUCT_OFFSET (GumStalkerCacheHeadSlot, checksum));
}

static void
gum_stalker_cache_journal_header_init (GumStalkerCacheJournalHeader * self,
                                       guint64 generation,
                                       guint64 committed_size,
                                       guint64 last_index)
{
  self->magic = GUM_STALKER_CACHE_JOURNAL_MAGIC;
  self->version = GUM_STALKER_CACHE_JOURNAL_VERSION;
  self->generation = generation;
  self->residue_size = committed_size;
  self->committed_size = committed_size;
  self->last_index = last_index;
}

static GumMetalHashTable *
gum_cache_key_table_new (GDestroyNotify value_destroy)
{
#if GLIB_SIZEOF_VOID_P == 8
  return gum_metal_hash_table_new_full (NULL, NULL, NULL, value_destroy);
#else
  return gum_metal_hash_table_new_full (gum_cache_key_hash,
      gum_cache_key_equal, gum_internal_free, value_destroy);
#endif
}

static gpointer
gum_cache_key_new (guint64 key)
{
#if GLIB_SIZEOF_VOID_P == 8
  return GSIZE_TO_POINTER (key);
#else
  guint64 * boxed;

  boxed = gum_internal_malloc (sizeof (guint64));
  *boxed = key;

  return boxed;
#endif
}

static gpointer
gum_cache_key_copy (gconstpointer key)
{
  return gum_cache_key_new (gum_cache_key_get (key));
}

static gconstpointer
gum_cache_key_ref (const guint64 * key)
{
#if GLIB_SIZEOF_VOID_P == 8
  return GSIZE_TO_POINTER (*key);
#else
  return key;
#endif
}

static guint64
gum_cache_key_get (gconstpointer key)
{
#if GLIB_SIZEOF_VOID_P == 8
  return GPOINTER_TO_SIZE (key);
#else
  return *((const guint64 *) key);
#endif
}

#if GLIB_SIZEOF_VOID_P == 4

static guint
gum_cache_key_hash (gconstpointer key)
{
  const guint64 value = gum_cache_key_get (key);

  return (guint) (value ^ (value >> 32));
}

static gboolean
gum_cache_key_equal (gconstpointer a,
                     gconstpointer b)
{
  return gum_cache_key_get (a) == gum_cache_key_get (b);
}

#endif

static guint8 *
gum_put_record (guint8 * cursor,
                guint64 key,
                gconstpointer data,
                gsize size,
                guint64 checksum)
{
  GumStalkerCacheRecordHeader * header = (GumStalkerCacheRecordHeader *) cursor;
  gsize padded_size = gum_pad_size (size);

  header->magic = GUM_STALKER_CACHE_RECORD_MAGIC;
  header->size = size;
  header->key = key;
  header->checksum = checksum;
  cursor += sizeof (*header);

  memcpy (cursor, data, size);
  memset (cursor + size, 0, padded_size - size);

  return cursor + padded_size;
}

static void
gum_put_index_header (guint8 * cursor,
                      guint n_entries,
                      guint64 previous,
                      guint32 depth)
{
  GumStalkerCacheIndexHeader * header = (GumStalkerCacheIndexHeader *) cursor;

  header->magic = GUM_STALKER_CACHE_INDEX_MAGIC;
  header->n_entries = n_entries;
  header->previous = previous;
  header->depth = depth;
  header->padding = 0;
  header->checksum = gum_compute_checksum (header + 1,
      n_entries * sizeof (GumStalkerCacheIndexEntry));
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
  gum_metal_array_init (&image->thumb_code,
      sizeof (GumStalkerCacheImageRange));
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
_gum_stalker_cache_image_add_thumb_code (GumStalkerCacheImage * self,
                                         guint32 offset,
                                         guint32 size)
{
  GumStalkerCacheImageRange * range;

  if (size == 0)
    return;

  range = gum_metal_array_append (&self->thumb_code);
  range->offset = offset;
  range->size = size;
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
  qsort (self->thumb_code.data, self->thumb_code.length,
      sizeof (GumStalkerCacheImageRange), gum_compare_image_ranges);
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

static gint
gum_compare_image_ranges (gconstpointer a,
                          gconstpointer b)
{
  const GumStalkerCacheImageRange * range_a = a;
  const GumStalkerCacheImageRange * range_b = b;

  if (range_a->offset < range_b->offset)
    return -1;
  if (range_a->offset > range_b->offset)
    return 1;
  return 0;
}

static void
gum_stalker_cache_image_clear (GumStalkerCacheImage * image)
{
  gum_metal_array_free (&image->dead_manifest);
  gum_metal_array_free (&image->live_manifest);
  gum_metal_array_free (&image->thumb_code);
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
  blob->handle = GUM_STALKER_CACHE_FS_INVALID_HANDLE;
  blob->code_mappable = FALSE;
  memcpy (blob->data, data, size);

  return blob;
}

static GumStalkerCacheBlob *
gum_stalker_cache_blob_new_mapping (GumStalkerCacheFsHandle handle,
                                    gpointer data,
                                    gsize size)
{
  GumStalkerCacheBlob * blob;

  blob = gum_internal_malloc (sizeof (GumStalkerCacheBlob));
  blob->ref_count = 1;
  blob->is_mapped = TRUE;
  blob->data = data;
  blob->size = size;
  blob->handle = handle;
  blob->code_mappable = FALSE;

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
    _gum_stalker_cache_fs_unmap (blob->data, blob->size);
  if (blob->handle != GUM_STALKER_CACHE_FS_INVALID_HANDLE)
    _gum_stalker_cache_fs_close (blob->handle);

  gum_internal_free (blob);
}

void
_gum_stalker_cache_hash_identity (gconstpointer identity,
                                  gsize size,
                                  guint8 * id)
{
  const guint8 * bytes = identity;
  guint64 h1 = 0;
  guint64 h2 = 0;
  gsize offset;

  for (offset = 0; offset < size; offset += sizeof (guint64[2]))
  {
    guint64 words[2] = { 0, 0 };

    memcpy (words, bytes + offset, MIN (size - offset, sizeof (words)));

    h1 ^= gum_rotate_left (words[0] * GUM_STALKER_CACHE_IDENTITY_C1, 31) *
        GUM_STALKER_CACHE_IDENTITY_C2;
    h1 = (gum_rotate_left (h1, 27) + h2) * 5 + 0x52dce729;

    h2 ^= gum_rotate_left (words[1] * GUM_STALKER_CACHE_IDENTITY_C2, 33) *
        GUM_STALKER_CACHE_IDENTITY_C1;
    h2 = (gum_rotate_left (h2, 31) + h1) * 5 + 0x38495ab5;
  }

  h1 ^= size;
  h2 ^= size;

  h1 += h2;
  h2 += h1;

  h1 = gum_mix (h1);
  h2 = gum_mix (h2);

  h1 += h2;
  h2 += h1;

  memcpy (id, &h1, sizeof (h1));
  memcpy (id + sizeof (h1), &h2, sizeof (h2));
}

static guint64
gum_rotate_left (guint64 value,
                 guint n)
{
  return (value << n) | (value >> (64 - n));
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

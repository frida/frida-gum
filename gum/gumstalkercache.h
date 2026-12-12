/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __GUM_STALKER_CACHE_H__
#define __GUM_STALKER_CACHE_H__

#include "gummemory.h"
#include "gummetalarray.h"

G_BEGIN_DECLS

#define GUM_STALKER_CACHE_UNIT_ID_SIZE 16

typedef struct _GumStalkerCache GumStalkerCache;
typedef struct _GumStalkerCacheRecipe GumStalkerCacheRecipe;
typedef struct _GumStalkerCacheUnit GumStalkerCacheUnit;
typedef struct _GumStalkerCacheSegment GumStalkerCacheSegment;
typedef struct _GumStalkerCacheRecord GumStalkerCacheRecord;
typedef struct _GumStalkerCacheBlob GumStalkerCacheBlob;
typedef struct _GumStalkerCacheView GumStalkerCacheView;
typedef struct _GumStalkerCacheEntry GumStalkerCacheEntry;
typedef struct _GumStalkerCacheImage GumStalkerCacheImage;
typedef struct _GumStalkerCacheImageBase GumStalkerCacheImageBase;
typedef struct _GumStalkerCacheImageRange GumStalkerCacheImageRange;
typedef struct _GumStalkerCacheImageTable GumStalkerCacheImageTable;
typedef struct _GumStalkerCacheImageData GumStalkerCacheImageData;
typedef struct _GumStalkerCacheManifestEntry GumStalkerCacheManifestEntry;
typedef gboolean (* GumStalkerCacheBuildImageFunc) (gconstpointer recipe,
    gsize recipe_size, const guint8 * unit_id,
    const GumStalkerCacheImageBase * base, GumStalkerCacheEntry * entries,
    guint n_entries, GumStalkerCacheImage * image);

struct _GumStalkerCacheUnit
{
  guint8 id[GUM_STALKER_CACHE_UNIT_ID_SIZE];
  GumAddress base;
  gsize size;
  GumStalkerCacheSegment * segments;
  guint n_segments;
  gboolean duplicated;

  GumStalkerCacheUnit * next_copy;
  guint claim;
};

struct _GumStalkerCacheSegment
{
  gsize offset;
  gsize size;
};

struct _GumStalkerCacheRecord
{
  gconstpointer data;
  gsize size;
  GumStalkerCacheBlob * blob;
};

struct _GumStalkerCacheView
{
  gpointer base;
  gsize size;
};

struct _GumStalkerCacheEntry
{
  guint64 key;
  gconstpointer data;
  gsize size;
  guint64 checksum;
};

struct _GumStalkerCacheImageBase
{
  gconstpointer payload;
  gsize payload_size;
  const guint64 * killed_keys;
  guint n_killed_keys;
};

struct _GumStalkerCacheImageRange
{
  guint32 offset;
  guint32 size;
};

struct _GumStalkerCacheImageTable
{
  const gchar * name;
  GumStalkerCacheImageRange range;
};

typedef enum {
  GUM_STALKER_CACHE_IMAGE_DATA_LITERAL_POOL,
  GUM_STALKER_CACHE_IMAGE_DATA_CODE_SNAPSHOT,
} GumStalkerCacheImageDataKind;

struct _GumStalkerCacheImageData
{
  GumStalkerCacheImageDataKind kind;
  GumStalkerCacheImageRange range;
};

struct _GumStalkerCacheManifestEntry
{
  guint64 key;
  guint64 checksum;
};

struct _GumStalkerCacheImage
{
  GumCpuType cpu_type;
  GumMetalArray payload;
  GumStalkerCacheImageRange code;
  GumMetalArray tables;
  GumMetalArray function_starts;
  GumMetalArray data_in_code;
  GumMetalArray thumb_code;
  GumMetalArray live_manifest;
  GumMetalArray dead_manifest;
};

G_GNUC_INTERNAL void _gum_stalker_cache_image_add_table (
    GumStalkerCacheImage * self, const gchar * name, guint32 offset,
    guint32 size);
G_GNUC_INTERNAL void _gum_stalker_cache_image_add_function_start (
    GumStalkerCacheImage * self, guint32 offset);
G_GNUC_INTERNAL void _gum_stalker_cache_image_add_data_in_code (
    GumStalkerCacheImage * self, GumStalkerCacheImageDataKind kind,
    guint32 offset, guint32 size);
G_GNUC_INTERNAL void _gum_stalker_cache_image_add_thumb_code (
    GumStalkerCacheImage * self, guint32 offset, guint32 size);
G_GNUC_INTERNAL void _gum_stalker_cache_image_add_manifest_entry (
    GumStalkerCacheImage * self, guint64 key, guint64 checksum,
    gboolean dead);

G_GNUC_INTERNAL gboolean _gum_stalker_cache_can_identify_own_unit (void);

G_GNUC_INTERNAL GumStalkerCache * _gum_stalker_cache_new (
    const gchar * directory, GError ** error);
G_GNUC_INTERNAL GumStalkerCache * _gum_stalker_cache_ref (
    GumStalkerCache * self);
G_GNUC_INTERNAL void _gum_stalker_cache_unref (GumStalkerCache * self);
G_GNUC_INTERNAL void _gum_stalker_cache_set_journal_threshold (
    GumStalkerCache * self, gsize size);
G_GNUC_INTERNAL void _gum_stalker_cache_set_image_growth_limit (
    GumStalkerCache * self, gsize size);

G_GNUC_INTERNAL const GumStalkerCacheUnit * _gum_stalker_cache_get_own_unit (
    GumStalkerCache * self);
G_GNUC_INTERNAL const GumStalkerCacheUnit * _gum_stalker_cache_find_unit (
    GumStalkerCache * self, GumAddress address);
G_GNUC_INTERNAL gboolean _gum_stalker_cache_unit_covers (
    const GumStalkerCacheUnit * unit, guint64 offset, guint64 size);
G_GNUC_INTERNAL const GumStalkerCacheUnit * _gum_stalker_cache_resolve_unit (
    GumStalkerCache * self, const GumStalkerCacheUnit * home,
    const guint8 * id);
G_GNUC_INTERNAL guint _gum_stalker_cache_get_unit_generation (
    GumStalkerCache * self);

G_GNUC_INTERNAL GumStalkerCacheRecipe * _gum_stalker_cache_obtain_recipe (
    GumStalkerCache * self, gconstpointer recipe, gsize size,
    GumStalkerCacheBuildImageFunc build_image);

G_GNUC_INTERNAL gboolean _gum_stalker_cache_lookup (GumStalkerCache * self,
    GumStalkerCacheRecipe * recipe, const GumStalkerCacheUnit * unit,
    guint64 key, GumStalkerCacheRecord * record);
G_GNUC_INTERNAL void _gum_stalker_cache_record_release (
    GumStalkerCacheRecord * record);
G_GNUC_INTERNAL gpointer _gum_stalker_cache_record_map_private (
    const GumStalkerCacheRecord * record, gconstpointer data, gsize size,
    gpointer address, GumStalkerCacheView * view);
G_GNUC_INTERNAL void _gum_stalker_cache_store (GumStalkerCache * self,
    GumStalkerCacheRecipe * recipe, const GumStalkerCacheUnit * unit,
    guint64 key, gconstpointer data, gsize size);
G_GNUC_INTERNAL void _gum_stalker_cache_outdate_image (GumStalkerCache * self,
    GumStalkerCacheRecipe * recipe, const GumStalkerCacheUnit * unit);
G_GNUC_INTERNAL void _gum_stalker_cache_flush (GumStalkerCache * self);

G_GNUC_INTERNAL gboolean _gum_stalker_cache_map_image (GumStalkerCache * self,
    GumStalkerCacheRecipe * recipe, const GumStalkerCacheUnit * unit,
    GumStalkerCacheRecord * image);
G_GNUC_INTERNAL void _gum_stalker_cache_reject_image (GumStalkerCache * self,
    GumStalkerCacheRecipe * recipe, const GumStalkerCacheUnit * unit);

G_END_DECLS

#endif

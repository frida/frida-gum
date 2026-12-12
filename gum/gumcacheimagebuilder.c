/*
 * Copyright (C) 2014-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumcodestore-priv.h"

#include "gummemory-priv.h"

#include <stdlib.h>
#include <string.h>

#ifdef GUM_HAVE_STALKER_CACHE

#define GUM_CACHE_IMAGE_ENTRY_LEAD \
    ((GUM_STALKER_FIELD_ALIGNMENT - ((GUM_STALKER_TRAMPOLINE_SIZE + \
        GUM_STALKER_ENTRY_FIELD_OFFSET) % GUM_STALKER_FIELD_ALIGNMENT)) % \
      GUM_STALKER_FIELD_ALIGNMENT)

typedef struct _GumCacheImageBuilder GumCacheImageBuilder;
typedef struct _GumCacheImagePlan GumCacheImagePlan;
typedef struct _GumCacheImageTarget GumCacheImageTarget;
typedef struct _GumCacheImageFarTarget GumCacheImageFarTarget;
typedef guint GumCacheImageFarTargetFlags;
typedef struct _GumCacheImageLinkRequest GumCacheImageLinkRequest;
typedef struct _GumCacheImageLateLinkStub GumCacheImageLateLinkStub;

struct _GumCacheImageBuilder
{
  const GumCacheRecipe * recipe;
  gsize ic_size;
  GumStalkerCacheImage * image;

  const GumCacheImageHeader * base;
  const GumCacheImageBlock * base_blocks;
  guint32 n_base_blocks;
  guint8 * base_dead;
  guint n_base_spans;
  guint n_base_chunks;
  guint first_open_span;
  guint n_base_link_stubs;

  GumMetalArray plans;
  GumMetalArray spans;
  GumMetalArray chunks;
  GumMetalArray lookup;
  GumMetalArray data_groups;
  GumMetalArray far_targets;
  GumMetalArray link_requests;
  GumMetalArray links;
  GumMetalArray late_flags;
  GumMetalArray late_links;
  GumMetalArray late_link_stubs;
  GumMetalArray data_runs;
  GumMetalArray unit_ids;
  GumMetalArray region_names;
  guint64 region_extents[GUM_CACHE_IMAGE_MAX_REGIONS];

  GumCacheImageTemplates templates;
  guint32 libgum_unit;
  guint invalidator_literal_kind;
  guint32 invalidator_literal;
  GumCacheSlot invalidator_literal_value;
  gboolean links_enabled;
  guint own_unit;
  guint32 code_size;
  guint32 span_stub_reserve;

  guint8 * payload;
  GumCacheImageHeader * header;
  guint32 ic_table_cursor;
  guint32 excluded_call_cursor;
  guint32 cache_data_cursor;

  guint32 n_blocks;
  guint32 n_ic_tables;
  guint32 n_excluded_calls;
  guint32 cache_data_size;
  guint32 n_link_stubs;
  guint n_slot_args;
  guint32 n_slot_groups;
  guint32 n_slots;
  guint32 * slot_counts;
  guint32 * slot_cursors;
};

struct _GumCacheImagePlan
{
  guint64 real_offset;
  guint64 checksum;
  GumCachedBlock cached;
  guint8 units[GUM_CACHED_BLOCK_MAX_UNITS];
  guint8 regions[GUM_CACHED_BLOCK_MAX_REGIONS];
  guint64 unit_mask;
  guint64 region_mask;
  gboolean included;
  guint32 index;
  guint data_group;
  guint32 first_late_flag;
  guint n_late_sites;

  guint span;
  guint chunk;
  guint32 offsets[GUM_N_CODE_PARTS];
};

struct _GumCacheImageTarget
{
  guint32 index;
  guint span;
  guint32 position;
  GumExecBlockFlags mode;
};

struct _GumCacheImageFarTarget
{
  guint64 key;
  guint32 offset;
  guint32 literal;
  GumCacheImageFarTargetFlags flags;
  GumExecBlockFlags mode;
};

enum _GumCacheImageFarTargetFlags
{
  GUM_FAR_TARGET_REQUIRED = 1 << 0,
  GUM_FAR_TARGET_EXISTING = 1 << 1,
};

struct _GumCacheImageLinkRequest
{
  guint32 source;
  guint32 field;
  guint64 target_offset;
  guint plan;
  guint span;
  guint32 late_index;
};

struct _GumCacheImageLateLinkStub
{
  guint32 field;
  guint32 stub;
  guint32 cell;
};

static void gum_cache_image_builder_init (GumCacheImageBuilder * self,
    gconstpointer recipe, GumStalkerCacheImage * image, guint n_entries);
static gboolean gum_cache_image_builder_adopt_base (GumCacheImageBuilder * self,
    const GumStalkerCacheImageBase * base);
static void gum_cache_image_builder_adopt_table (GumCacheImageBuilder * self,
    GumMetalArray * array, GumCacheImageSectionId id);
static guint gum_cache_image_builder_find_span (GumCacheImageBuilder * self,
    guint32 code_offset);
static gboolean gum_cache_image_builder_find_base_block (
    GumCacheImageBuilder * self, guint64 real_offset, guint32 * index);
static void gum_cache_image_builder_clear (GumCacheImageBuilder * self);
static gboolean gum_cache_image_builder_note_invalidator_literal (
    GumCacheImageBuilder * self);
static gboolean gum_cache_image_builder_map_unit (GumCacheImageBuilder * self,
    const guint8 * id, guint * index);
static gboolean gum_cache_image_builder_find_unit (GumCacheImageBuilder * self,
    const guint8 * id, guint * index);
static gboolean gum_cache_image_builder_matches_base (
    GumCacheImageBuilder * self);
static gint gum_compare_entries_by_key (gconstpointer a, gconstpointer b);
static void gum_cache_image_builder_plan_block (GumCacheImageBuilder * self,
    const GumStalkerCacheEntry * entry);
static gboolean gum_cache_image_builder_accepts_fixups (
    GumCacheImageBuilder * self, const GumCachedBlock * cached);
static gboolean gum_cache_image_part_holds_slots (GumCodePart part);
static gboolean gum_cache_image_builder_map_units (GumCacheImageBuilder * self,
    GumCacheImagePlan * plan);
static gboolean gum_cache_image_builder_map_regions (
    GumCacheImageBuilder * self, GumCacheImagePlan * plan);
static void gum_cache_image_builder_note_region_extents (
    GumCacheImageBuilder * self, const GumCacheImagePlan * plan);
static void gum_cache_image_builder_revise_base (GumCacheImageBuilder * self);
static void gum_cache_image_builder_sort_plans (GumCacheImageBuilder * self);
static gint gum_compare_lookup_entries (gconstpointer a, gconstpointer b);
static void gum_cache_image_builder_flag_late_sites (
    GumCacheImageBuilder * self);
static const GumCacheImagePlan * gum_cache_image_builder_find_plan (
    GumCacheImageBuilder * self, guint64 real_offset);
static void gum_cache_image_builder_lay_out (GumCacheImageBuilder * self);
static guint32 gum_cache_image_measure_block_body (
    const GumCachedBlockHeader * header);
static gboolean gum_cache_image_builder_chunk_can_take (
    GumCacheImageBuilder * self, const GumCacheImageChunk * chunk,
    const GumCacheImagePlan * plan, const guint32 * sizes);
static guint32 gum_cache_image_builder_measure_chunk (const guint32 * sizes);
static guint64 gum_cache_image_builder_measure_stub_area (
    GumCacheImageBuilder * self, guint64 stubs_size);
static guint32 gum_cache_image_builder_measure_far_link_stubs (
    GumCacheImageBuilder * self, const GumCacheImagePlan * plan, guint span);
static void gum_cache_image_builder_close_chunk (GumCacheImageBuilder * self,
    GumCacheImageChunk * chunk);
static GumCacheImageChunk * gum_cache_image_builder_open_chunk (
    GumCacheImageBuilder * self, const GumCacheImagePlan * plan,
    const guint32 * sizes);
static guint32 gum_cache_image_builder_measure_helpers (
    GumCacheImageBuilder * self);
static void gum_cache_image_builder_open_span (GumCacheImageBuilder * self);
static gboolean gum_cache_image_builder_can_relocate (
    GumCacheImageBuilder * self, const GumCacheImagePlan * plan);
static void gum_cache_image_builder_locate_parts (GumCacheImageBuilder * self,
    const GumCacheImagePlan * plan, guint32 * positions);
static guint32 gum_cache_image_builder_locate_helpers (
    GumCacheImageBuilder * self, guint span);
static gboolean gum_cache_image_builder_relocate (GumCacheImageBuilder * self,
    const GumCacheImagePlan * plan, const guint32 * positions,
    const GumCachedFixup * fixup, guint8 * field);
static guint32 gum_cache_image_builder_locate_helper (
    GumCacheImageBuilder * self, guint span, guint helper);
static void gum_cache_image_builder_index_blocks (GumCacheImageBuilder * self);
static void gum_cache_image_builder_group_data (GumCacheImageBuilder * self);
static void gum_cache_image_builder_request_links (GumCacheImageBuilder * self);
static GumCacheImageLinkRequest * gum_cache_image_builder_request_link (
    GumCacheImageBuilder * self, guint32 source, guint32 field,
    guint64 target_offset, guint plan, guint span);
static void gum_cache_image_builder_plan_far_links (
    GumCacheImageBuilder * self);
static gboolean gum_cache_image_builder_find_target (
    GumCacheImageBuilder * self, guint64 real_offset,
    GumCacheImageTarget * target);
static gint gum_compare_far_targets (gconstpointer a, gconstpointer b);
static void gum_cache_image_builder_place_far_link_stubs (
    GumCacheImageBuilder * self);
static guint gum_cache_image_builder_append_stubs (GumCacheImageBuilder * self,
    const GumCacheImageSpan * span, GumCacheImageFarTarget * targets,
    guint n_targets, GumCacheImageFarTargetFlags flags, guint n_stubs);
static void gum_cache_image_builder_assign_stub_literals (
    GumCacheImageBuilder * self, GumCacheImageFarTarget * targets,
    guint n_targets, guint32 stubs_offset, guint32 literals_offset);
static void gum_cache_image_builder_add_data_run (GumCacheImageBuilder * self,
    guint32 offset, guint32 size);
static void gum_cache_image_builder_resolve_links (GumCacheImageBuilder * self);
static void gum_cache_image_builder_add_late_link (GumCacheImageBuilder * self,
    const GumCacheImageLinkRequest * request, const GumCacheImagePlan * plan,
    const guint32 * positions, guint32 field);
static const GumCacheImageFarTarget * gum_cache_image_builder_find_far_target (
    GumCacheImageBuilder * self, guint64 key);
static gint gum_compare_links (gconstpointer a, gconstpointer b);
static void gum_cache_image_builder_count (GumCacheImageBuilder * self);
static guint gum_cache_image_builder_index_slot_group (
    GumCacheImageBuilder * self, guint span, guint kind, guint arg);
static guint gum_cache_image_builder_find_data_group (
    GumCacheImageBuilder * self, guint32 block);
static void gum_cache_image_builder_emit (GumCacheImageBuilder * self);
static void gum_cache_image_builder_collect_data_runs (
    GumCacheImageBuilder * self);
#ifdef GUM_HAVE_SLOTS_IN_CODE
static void gum_cache_image_builder_collect_inline_data (
    GumCacheImageBuilder * self);
static void gum_cache_image_builder_add_data_words (
    GumCacheImageBuilder * self, guint32 base, const guint32 * offsets,
    guint n);
#endif
static gint gum_compare_data_runs (gconstpointer a, gconstpointer b);
#ifdef GUM_HAVE_SLOTS_IN_CODE
static void gum_cache_image_builder_merge_data_runs (
    GumCacheImageBuilder * self);
#endif
static guint gum_cache_image_builder_count_base_lookup (
    GumCacheImageBuilder * self);
static void gum_cache_image_builder_emit_base (GumCacheImageBuilder * self);
static void gum_cache_image_builder_emit_lookup (GumCacheImageBuilder * self);
static void gum_cache_image_builder_emit_link_stub_table (
    GumCacheImageBuilder * self);
static gint gum_compare_link_stubs (gconstpointer a, gconstpointer b);
static void gum_cache_image_builder_emit_base_slots (
    GumCacheImageBuilder * self);
static void gum_cache_image_builder_add_slot (GumCacheImageBuilder * self,
    guint span, guint kind, guint arg, guint32 location);
static void gum_cache_image_builder_emit_span (GumCacheImageBuilder * self,
    guint index);
static void gum_cache_image_builder_emit_far_link_stubs (
    GumCacheImageBuilder * self);
static void gum_cache_image_builder_emit_block (GumCacheImageBuilder * self,
    const GumCacheImagePlan * plan);
static void gum_cache_image_builder_write_trampoline (
    GumCacheImageBuilder * self, const GumCacheImagePlan * plan,
    const guint32 * positions);
static void gum_cache_image_builder_fill_slot (GumCacheImageBuilder * self,
    const GumCacheImagePlan * plan, const guint32 * positions,
    const GumCachedFixup * fixup);
static void gum_cache_image_builder_bake_links (GumCacheImageBuilder * self);
static void gum_cache_image_builder_emit_late_link_stubs (
    GumCacheImageBuilder * self);
static void gum_cache_image_builder_describe (GumCacheImageBuilder * self);
static guint64 gum_cache_image_far_target_make (guint span, guint32 block);
static guint gum_cache_image_far_target_get_span (guint64 target);
static gboolean gum_cache_image_far_target_is_new (
    const GumCacheImageFarTarget * self);
static guint32 gum_cache_image_far_target_get_block (guint64 target);
static const guint8 * gum_cache_image_plan_get_source (
    const GumCacheImagePlan * self, GumCodePart part);
static guint gum_cache_image_plan_map_arg (const GumCacheImagePlan * self,
    const GumCachedFixup * fixup);

gboolean
_gum_cache_image_builder_build_image (gconstpointer recipe,
                                      gsize recipe_size,
                                      const guint8 * unit_id,
                                      const GumStalkerCacheImageBase * base,
                                      GumStalkerCacheEntry * entries,
                                      guint n_entries,
                                      GumStalkerCacheImage * image)
{
  GumCacheImageBuilder builder;
  guint i;

  gum_cache_image_builder_init (&builder, recipe, image, n_entries);

  if (base != NULL && !gum_cache_image_builder_adopt_base (&builder, base))
  {
    gum_cache_image_builder_clear (&builder);
    return FALSE;
  }

  _gum_cache_image_write_templates (builder.recipe, &builder.templates);
  if (!gum_cache_image_builder_note_invalidator_literal (&builder))
  {
    gum_cache_image_builder_clear (&builder);
    return TRUE;
  }

  if (base != NULL && !gum_cache_image_builder_matches_base (&builder))
  {
    gum_cache_image_builder_clear (&builder);
    return FALSE;
  }

  qsort (entries, n_entries, sizeof (GumStalkerCacheEntry),
      gum_compare_entries_by_key);
  for (i = 0; i != n_entries; i++)
    gum_cache_image_builder_plan_block (&builder, &entries[i]);

  builder.links_enabled = builder.recipe->trust_class >= 0 &&
      gum_cache_image_builder_find_unit (&builder, unit_id, &builder.own_unit);

  if (base != NULL)
    gum_cache_image_builder_revise_base (&builder);

  gum_cache_image_builder_sort_plans (&builder);
  gum_cache_image_builder_flag_late_sites (&builder);
  gum_cache_image_builder_lay_out (&builder);
  gum_cache_image_builder_index_blocks (&builder);
  gum_cache_image_builder_group_data (&builder);
  gum_cache_image_builder_request_links (&builder);
  gum_cache_image_builder_plan_far_links (&builder);
  gum_cache_image_builder_place_far_link_stubs (&builder);
  gum_cache_image_builder_resolve_links (&builder);
  gum_cache_image_builder_count (&builder);

  if (builder.n_blocks != 0)
  {
    gum_cache_image_builder_emit (&builder);
    gum_cache_image_builder_describe (&builder);
  }

  gum_cache_image_builder_clear (&builder);

  return TRUE;
}

static void
gum_cache_image_builder_init (GumCacheImageBuilder * self,
                              gconstpointer recipe,
                              GumStalkerCacheImage * image,
                              guint n_entries)
{
  memset (self, 0, sizeof (GumCacheImageBuilder));

  self->recipe = recipe;
  self->ic_size = self->recipe->ic_entries * sizeof (GumIcEntry *);
  self->image = image;

  gum_metal_array_init (&self->plans, sizeof (GumCacheImagePlan));
  gum_metal_array_ensure_capacity (&self->plans, n_entries);
  gum_metal_array_init (&self->spans, sizeof (GumCacheImageSpan));
  gum_metal_array_init (&self->chunks, sizeof (GumCacheImageChunk));
  gum_metal_array_init (&self->lookup, sizeof (GumCacheImageLookupEntry));
  gum_metal_array_init (&self->data_groups, sizeof (GumCacheImageDataGroup));
  gum_metal_array_init (&self->far_targets, sizeof (GumCacheImageFarTarget));
  gum_metal_array_init (&self->link_requests,
      sizeof (GumCacheImageLinkRequest));
  gum_metal_array_init (&self->links, sizeof (GumCacheImageLink));
  gum_metal_array_init (&self->late_flags, sizeof (guint8));
  gum_metal_array_init (&self->late_links, sizeof (GumCacheImageLateLink));
  gum_metal_array_init (&self->late_link_stubs,
      sizeof (GumCacheImageLateLinkStub));
  gum_metal_array_init (&self->data_runs, sizeof (GumCacheImageDataRun));
  gum_metal_array_init (&self->unit_ids, GUM_STALKER_CACHE_UNIT_ID_SIZE);
  gum_metal_array_init (&self->region_names, sizeof (const gchar *));
  gum_metal_array_init (&self->templates.helpers_code, sizeof (guint8));
  gum_metal_array_init (&self->templates.helper_references,
      sizeof (GumCodeReference));
}

static gboolean
gum_cache_image_builder_adopt_base (GumCacheImageBuilder * self,
                                    const GumStalkerCacheImageBase * base)
{
  const GumCacheImageHeader * header = base->payload;
  const gchar * name, * names_end;
  const GumCacheImageLinkStub * stubs;
  guint n_stubs, i;

  if (base->payload_size % 8 != 0 ||
      !_gum_cache_image_header_is_valid (header, base->payload_size))
  {
    return FALSE;
  }

  self->base = header;
  self->base_blocks =
      _gum_cache_image_section_data (header, GUM_CACHE_IMAGE_SECTION_BLOCKS);
  self->n_base_blocks = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_BLOCKS, sizeof (GumCacheImageBlock));
  self->base_dead = gum_internal_calloc (self->n_base_blocks, sizeof (guint8));
  for (i = 0; i != self->n_base_blocks; i++)
  {
    self->base_dead[i] =
        (self->base_blocks[i].flags & GUM_CACHED_BLOCK_DEAD) != 0;
  }

  gum_cache_image_builder_adopt_table (self, &self->spans,
      GUM_CACHE_IMAGE_SECTION_SPANS);
  gum_cache_image_builder_adopt_table (self, &self->chunks,
      GUM_CACHE_IMAGE_SECTION_CHUNKS);
  gum_cache_image_builder_adopt_table (self, &self->data_groups,
      GUM_CACHE_IMAGE_SECTION_DATA_GROUPS);
  gum_cache_image_builder_adopt_table (self, &self->unit_ids,
      GUM_CACHE_IMAGE_SECTION_UNITS);
  gum_cache_image_builder_adopt_table (self, &self->data_runs,
      GUM_CACHE_IMAGE_SECTION_DATA_RUNS);
  self->n_base_spans = self->spans.length;
  self->n_base_chunks = self->chunks.length;
  self->first_open_span = self->n_base_spans - 1;

  name = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_REGION_NAMES);
  names_end = name +
      header->sections[GUM_CACHE_IMAGE_SECTION_REGION_NAMES].size;
  for (; name != names_end; name += strlen (name) + 1)
    *((const gchar **) gum_metal_array_append (&self->region_names)) = name;
  memcpy (self->region_extents, _gum_cache_image_section_data (header,
        GUM_CACHE_IMAGE_SECTION_REGION_EXTENTS),
      header->sections[GUM_CACHE_IMAGE_SECTION_REGION_EXTENTS].size);

  stubs = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_LINK_STUBS);
  n_stubs = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_LINK_STUBS, sizeof (GumCacheImageLinkStub));
  self->n_base_link_stubs = n_stubs;
  gum_metal_array_ensure_capacity (&self->far_targets, n_stubs);
  for (i = 0; i != n_stubs; i++)
  {
    GumCacheImageFarTarget * target =
        gum_metal_array_append (&self->far_targets);

    target->key = gum_cache_image_far_target_make (
        gum_cache_image_builder_find_span (self, stubs[i].offset),
        stubs[i].target);
    target->offset = stubs[i].offset;
    target->literal = G_MAXUINT32;
    target->flags = GUM_FAR_TARGET_EXISTING;
    target->mode = 0;
  }

  self->code_size = header->sections[GUM_CACHE_IMAGE_SECTION_CODE].size;
  self->n_blocks = self->n_base_blocks;
  self->n_ic_tables = header->n_ic_tables;
  self->n_excluded_calls = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_EXCLUDED_CALLS, sizeof (GumCachedExcludedCall));
  self->cache_data_size =
      header->sections[GUM_CACHE_IMAGE_SECTION_CACHE_DATA].size;
  self->ic_table_cursor = self->n_ic_tables;
  self->excluded_call_cursor = self->n_excluded_calls;
  self->cache_data_cursor = self->cache_data_size;

  for (i = 0; i != base->n_killed_keys; i++)
  {
    guint32 index;

    if (gum_cache_image_builder_find_base_block (self, base->killed_keys[i],
        &index))
    {
      self->base_dead[index] = TRUE;
    }
  }

  return TRUE;
}

static void
gum_cache_image_builder_adopt_table (GumCacheImageBuilder * self,
                                     GumMetalArray * array,
                                     GumCacheImageSectionId id)
{
  const GumCacheImageSection * section = &self->base->sections[id];

  gum_metal_array_ensure_capacity (array,
      section->size / array->element_size);
  memcpy (array->data, _gum_cache_image_section_data (self->base, id),
      section->size);
  array->length = section->size / array->element_size;
}

static guint
gum_cache_image_builder_find_span (GumCacheImageBuilder * self,
                                   guint32 code_offset)
{
  const GumCacheImageSpan * spans = self->spans.data;
  guint i = self->spans.length - 1;

  while (code_offset < spans[i].code_offset)
    i--;

  return i;
}

static gboolean
gum_cache_image_builder_find_base_block (GumCacheImageBuilder * self,
                                         guint64 real_offset,
                                         guint32 * index)
{
  const GumCacheImageLookupEntry * entries;
  guint low, high;

  if (self->base == NULL)
    return FALSE;

  entries = _gum_cache_image_section_data (self->base,
      GUM_CACHE_IMAGE_SECTION_LOOKUP);
  low = 0;
  high = _gum_cache_image_section_length (self->base,
      GUM_CACHE_IMAGE_SECTION_LOOKUP, sizeof (GumCacheImageLookupEntry));

  while (low != high)
  {
    guint mid = low + ((high - low) / 2);
    const GumCacheImageLookupEntry * entry = &entries[mid];

    if (entry->real_offset == real_offset)
    {
      *index = entry->block;
      return !self->base_dead[entry->block];
    }

    if (entry->real_offset < real_offset)
      low = mid + 1;
    else
      high = mid;
  }

  return FALSE;
}

static void
gum_cache_image_builder_clear (GumCacheImageBuilder * self)
{
  gum_internal_free (self->slot_cursors);
  gum_internal_free (self->slot_counts);
  gum_metal_array_free (&self->templates.helper_references);
  gum_metal_array_free (&self->templates.helpers_code);
  gum_metal_array_free (&self->region_names);
  gum_metal_array_free (&self->unit_ids);
  gum_metal_array_free (&self->data_runs);
  gum_metal_array_free (&self->late_link_stubs);
  gum_metal_array_free (&self->late_links);
  gum_metal_array_free (&self->late_flags);
  gum_metal_array_free (&self->links);
  gum_metal_array_free (&self->link_requests);
  gum_metal_array_free (&self->far_targets);
  gum_metal_array_free (&self->data_groups);
  gum_metal_array_free (&self->lookup);
  gum_metal_array_free (&self->chunks);
  gum_metal_array_free (&self->spans);
  gum_metal_array_free (&self->plans);
  gum_internal_free (self->base_dead);
}

static gboolean
gum_cache_image_builder_note_invalidator_literal (GumCacheImageBuilder * self)
{
  const GumMetalArray * references = &self->templates.helper_references;
  const GumAddress value = _gum_stalker_get_recompile_impl ();
  gboolean found;
  guint i;

  if (!gum_cache_image_builder_map_unit (self, self->recipe->libgum_id,
      &self->libgum_unit))
  {
    return FALSE;
  }

  found = FALSE;
  for (i = 0; i != references->length; i++)
  {
    const GumCodeReference * reference =
        gum_metal_array_element_at ((GumMetalArray *) references, i);

    if (reference->kind != GUM_CODE_REFERENCE_ADDRESS)
      continue;

    if (found || reference->target != value)
      return FALSE;

    self->invalidator_literal = reference->field;
    self->invalidator_literal_kind = GUM_CACHE_SLOT_KIND (
        GUM_CACHED_FIXUP_TARGET_IMAGE,
        (gum_strip_code_address (value) != value)
          ? GUM_CACHED_FIXUP_FORM_SIGNED_SLOT
          : GUM_CACHED_FIXUP_FORM_SLOT);
    self->invalidator_literal_value = self->recipe->recompile_impl_offset;
    found = TRUE;
  }

  return found;
}

static gboolean
gum_cache_image_builder_map_unit (GumCacheImageBuilder * self,
                                  const guint8 * id,
                                  guint * index)
{
  if (gum_cache_image_builder_find_unit (self, id, index))
    return TRUE;

  if (self->unit_ids.length == GUM_CACHE_IMAGE_MAX_UNITS)
    return FALSE;

  *index = self->unit_ids.length;
  memcpy (gum_metal_array_append (&self->unit_ids), id,
      GUM_STALKER_CACHE_UNIT_ID_SIZE);

  return TRUE;
}

static gboolean
gum_cache_image_builder_find_unit (GumCacheImageBuilder * self,
                                   const guint8 * id,
                                   guint * index)
{
  guint i;

  for (i = 0; i != self->unit_ids.length; i++)
  {
    if (memcmp (gum_metal_array_element_at (&self->unit_ids, i), id,
        GUM_STALKER_CACHE_UNIT_ID_SIZE) == 0)
    {
      *index = i;
      return TRUE;
    }
  }

  return FALSE;
}

static gboolean
gum_cache_image_builder_matches_base (GumCacheImageBuilder * self)
{
  const GumCacheImageHeader * base = self->base;

  const GumCacheImageTemplates * templates = &self->templates;

  return memcmp (base->helpers, templates->helpers,
        sizeof (templates->helpers)) == 0 &&
      base->helpers_size == templates->helpers_code.length &&
      base->helpers_literals == templates->helpers_literals &&
      base->invalidator_literal == self->invalidator_literal &&
      base->far_link_stub_size == templates->far_link_stub_size &&
      memcmp (
        _gum_cache_image_section_data (base, GUM_CACHE_IMAGE_SECTION_CODE),
        templates->helpers_code.data, self->invalidator_literal) == 0;
}

static gint
gum_compare_entries_by_key (gconstpointer a,
                            gconstpointer b)
{
  const GumStalkerCacheEntry * entry_a = a;
  const GumStalkerCacheEntry * entry_b = b;

  if (entry_a->key < entry_b->key)
    return -1;
  if (entry_a->key > entry_b->key)
    return 1;
  return 0;
}

static void
gum_cache_image_builder_plan_block (GumCacheImageBuilder * self,
                                    const GumStalkerCacheEntry * entry)
{
  GumCacheImagePlan plan;

  memset (&plan, 0, sizeof (plan));
  plan.real_offset = entry->key;
  plan.checksum = entry->checksum;
  plan.unit_mask = G_GUINT64_CONSTANT (1) << self->libgum_unit;

  if (entry->key > G_MAXUINT32 ||
      !_gum_cached_block_parse (&plan.cached, entry->data, entry->size) ||
      !_gum_cached_block_is_well_formed (&plan.cached) ||
      !gum_cache_image_builder_accepts_fixups (self, &plan.cached) ||
      !gum_cache_image_builder_map_units (self, &plan) ||
      !gum_cache_image_builder_map_regions (self, &plan))
  {
    _gum_stalker_cache_image_add_manifest_entry (self->image, entry->key,
        entry->checksum, TRUE);
    return;
  }

  gum_cache_image_builder_note_region_extents (self, &plan);

  plan.included = TRUE;

  *((GumCacheImagePlan *) gum_metal_array_append (&self->plans)) = plan;
}

static gboolean
gum_cache_image_builder_accepts_fixups (GumCacheImageBuilder * self,
                                        const GumCachedBlock * cached)
{
  const GumCachedBlockHeader * header = cached->header;
  guint32 part_sizes[GUM_N_CODE_PARTS];
  guint i;

  part_sizes[GUM_CODE_PART_FAST] = header->code_size;
  part_sizes[GUM_CODE_PART_SLOW] = header->slow_size;
  part_sizes[GUM_CODE_PART_POOL] = header->pool_size;

  for (i = 0; i != header->n_fixups; i++)
  {
    const GumCachedFixup * fixup = &cached->fixups[i];
    const gboolean is_slot = _gum_cached_fixup_is_slot (fixup);
    gboolean valid;
    guint32 part_size, field_size, field_alignment;

    switch (fixup->target)
    {
      case GUM_CACHED_FIXUP_TARGET_BLOCK:
        valid = fixup->value <= sizeof (GumExecBlock);
        break;
      case GUM_CACHED_FIXUP_TARGET_IC:
        valid = fixup->arg < header->n_ic_tables &&
            fixup->value <= self->ic_size;
        break;
      case GUM_CACHED_FIXUP_TARGET_CODE:
        valid = fixup->arg < GUM_N_CODE_PARTS &&
            fixup->value <= part_sizes[fixup->arg];
        break;
      case GUM_CACHED_FIXUP_TARGET_IMAGE:
        valid = is_slot && fixup->arg < header->n_units;
        break;
      case GUM_CACHED_FIXUP_TARGET_REGION:
        valid = is_slot && fixup->arg < header->n_regions;
        break;
      case GUM_CACHED_FIXUP_TARGET_USER_DATA:
        valid = TRUE;
        break;
      case GUM_CACHED_FIXUP_TARGET_HELPER:
        valid = fixup->arg < GUM_STALKER_N_HELPERS;
        break;
      default:
        valid = FALSE;
        break;
    }
    if (!valid || !_gum_cached_fixup_form_suits_target (fixup) ||
        fixup->part >= GUM_N_CODE_PARTS ||
        (is_slot && !gum_cache_image_part_holds_slots (fixup->part)))
    {
      return FALSE;
    }

    part_size = part_sizes[fixup->part];
    field_size = _gum_cached_fixup_measure (fixup);
    field_alignment = is_slot
        ? GUM_STALKER_SLOT_ALIGNMENT
        : GUM_STALKER_CODE_ALIGNMENT;
    if (field_size == 0 ||
        fixup->offset % field_alignment != 0 ||
        fixup->offset > part_size ||
        part_size - fixup->offset < field_size)
    {
      return FALSE;
    }
  }

  return TRUE;
}

static gboolean
gum_cache_image_part_holds_slots (GumCodePart part)
{
#ifdef GUM_HAVE_SLOTS_IN_CODE
  return TRUE;
#else
  return part == GUM_CODE_PART_POOL;
#endif
}

static gboolean
gum_cache_image_builder_map_units (GumCacheImageBuilder * self,
                                   GumCacheImagePlan * plan)
{
  const GumCachedBlock * cached = &plan->cached;
  guint i;

  for (i = 0; i != cached->header->n_units; i++)
  {
    guint index;

    if (!gum_cache_image_builder_map_unit (self,
        cached->unit_ids + (i * GUM_STALKER_CACHE_UNIT_ID_SIZE), &index))
    {
      return FALSE;
    }

    plan->units[i] = index;
    plan->unit_mask |= G_GUINT64_CONSTANT (1) << index;
  }

  return TRUE;
}

static gboolean
gum_cache_image_builder_map_regions (GumCacheImageBuilder * self,
                                     GumCacheImagePlan * plan)
{
  const GumCachedBlock * cached = &plan->cached;
  const gchar * name = cached->region_names;
  const gchar * end = name + cached->header->region_names_size;
  guint i;

  for (i = 0; i != cached->header->n_regions; i++)
  {
    const gchar * terminator;
    guint j;

    terminator = memchr (name, '\0', end - name);
    if (terminator == NULL)
      return FALSE;

    for (j = 0; j != self->region_names.length; j++)
    {
      if (strcmp (*((const gchar **) gum_metal_array_element_at (
          &self->region_names, j)), name) == 0)
      {
        break;
      }
    }

    if (j == self->region_names.length)
    {
      if (j == GUM_CACHE_IMAGE_MAX_REGIONS)
        return FALSE;
      *((const gchar **) gum_metal_array_append (&self->region_names)) = name;
    }

    plan->regions[i] = j;
    plan->region_mask |= G_GUINT64_CONSTANT (1) << j;

    name = terminator + 1;
  }

  return TRUE;
}

static void
gum_cache_image_builder_note_region_extents (GumCacheImageBuilder * self,
                                             const GumCacheImagePlan * plan)
{
  const GumCachedBlock * cached = &plan->cached;
  guint i;

  for (i = 0; i != cached->header->n_fixups; i++)
  {
    const GumCachedFixup * fixup = &cached->fixups[i];
    guint64 * extent;

    if (fixup->target != GUM_CACHED_FIXUP_TARGET_REGION ||
        !_gum_cached_fixup_is_slot (fixup))
    {
      continue;
    }

    extent = &self->region_extents[plan->regions[fixup->arg]];
    *extent = MAX (*extent, fixup->value);
  }
}

static void
gum_cache_image_builder_revise_base (GumCacheImageBuilder * self)
{
  const GumCacheImageHeader * header = self->base;
  const GumCacheImageLink * links;
  const GumCacheImageLateLink * late_links;
  guint n, i;

  links = _gum_cache_image_section_data (header, GUM_CACHE_IMAGE_SECTION_LINKS);
  n = _gum_cache_image_section_length (header, GUM_CACHE_IMAGE_SECTION_LINKS,
      sizeof (GumCacheImageLink));
  gum_metal_array_ensure_capacity (&self->links, n);
  for (i = 0; i != n; i++)
  {
    if (self->base_dead[links[i].source])
      continue;

    *((GumCacheImageLink *) gum_metal_array_append (&self->links)) = links[i];
  }

  late_links = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_LATE_LINKS);
  n = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_LATE_LINKS, sizeof (GumCacheImageLateLink));
  gum_metal_array_ensure_capacity (&self->late_links, n);
  for (i = 0; i != n; i++)
  {
    if (self->base_dead[late_links[i].source])
      continue;

    *((GumCacheImageLateLink *) gum_metal_array_append (&self->late_links)) =
        late_links[i];
  }
}

static void
gum_cache_image_builder_sort_plans (GumCacheImageBuilder * self)
{
  guint i;

  gum_metal_array_ensure_capacity (&self->lookup, self->plans.length);

  for (i = 0; i != self->plans.length; i++)
  {
    const GumCacheImagePlan * plan =
        gum_metal_array_element_at (&self->plans, i);
    GumCacheImageLookupEntry * entry;

    if (!plan->included)
      continue;

    entry = gum_metal_array_append (&self->lookup);
    entry->real_offset = plan->real_offset;
    entry->block = i;
  }

  qsort (self->lookup.data, self->lookup.length,
      sizeof (GumCacheImageLookupEntry), gum_compare_lookup_entries);
}

static gint
gum_compare_lookup_entries (gconstpointer a,
                            gconstpointer b)
{
  const GumCacheImageLookupEntry * entry_a = a;
  const GumCacheImageLookupEntry * entry_b = b;

  if (entry_a->real_offset < entry_b->real_offset)
    return -1;
  if (entry_a->real_offset > entry_b->real_offset)
    return 1;
  return 0;
}

static void
gum_cache_image_builder_flag_late_sites (GumCacheImageBuilder * self)
{
  guint i, j;

  if (!self->links_enabled)
    return;

  for (i = 0; i != self->plans.length; i++)
  {
    GumCacheImagePlan * plan = gum_metal_array_element_at (&self->plans, i);
    const GumCachedBlock * cached = &plan->cached;

    plan->first_late_flag = self->late_flags.length;

    for (j = 0; j != cached->header->n_links; j++)
    {
      const GumCachedLink * link = &cached->links[j];
      guint8 * flag = gum_metal_array_append (&self->late_flags);
      GumExecBlockFlags mode;
      guint64 real_start;
      guint32 index;

      real_start = _gum_stalker_decode_code_address (link->target_offset,
          &mode);

      *flag = plan->units[link->target_unit] != self->own_unit ||
          (gum_cache_image_builder_find_plan (self, real_start) == NULL &&
          !gum_cache_image_builder_find_base_block (self, real_start,
            &index));
      plan->n_late_sites += *flag;
    }
  }
}

static const GumCacheImagePlan *
gum_cache_image_builder_find_plan (GumCacheImageBuilder * self,
                                   guint64 real_offset)
{
  const GumCacheImageLookupEntry * entries = self->lookup.data;
  guint low, high;

  low = 0;
  high = self->lookup.length;

  while (low != high)
  {
    guint mid = low + ((high - low) / 2);
    const GumCacheImageLookupEntry * entry = &entries[mid];

    if (entry->real_offset == real_offset)
      return gum_metal_array_element_at (&self->plans, entry->block);

    if (entry->real_offset < real_offset)
      low = mid + 1;
    else
      high = mid;
  }

  return NULL;
}

static void
gum_cache_image_builder_lay_out (GumCacheImageBuilder * self)
{
  GumCacheImageChunk * chunk;
  guint i, part;

  chunk = NULL;
  for (i = 0; i != self->lookup.length; i++)
  {
    const GumCacheImageLookupEntry * entry =
        gum_metal_array_element_at (&self->lookup, i);
    GumCacheImagePlan * plan =
        gum_metal_array_element_at (&self->plans, entry->block);
    const GumCachedBlockHeader * header = plan->cached.header;
    guint32 sizes[GUM_N_CODE_PARTS];

    sizes[GUM_CODE_PART_FAST] = GUM_ALIGN_SIZE (GUM_CACHE_IMAGE_ENTRY_LEAD +
        GUM_STALKER_TRAMPOLINE_SIZE +
        gum_cache_image_measure_block_body (header) +
        (plan->n_late_sites * self->templates.late_link_stub_size),
        GUM_STALKER_FIELD_ALIGNMENT);
    sizes[GUM_CODE_PART_SLOW] = header->slow_size;
    sizes[GUM_CODE_PART_POOL] = GUM_CACHE_SLOT_SIZE +
        GUM_ALIGN_SIZE (header->pool_size, GUM_STALKER_SLOT_ALIGNMENT) +
        (plan->n_late_sites * GUM_CACHE_SLOT_SIZE);

    if (chunk != NULL &&
        !gum_cache_image_builder_chunk_can_take (self, chunk, plan, sizes))
    {
      gum_cache_image_builder_close_chunk (self, chunk);
      chunk = NULL;
    }

    if (chunk == NULL)
    {
      chunk = gum_cache_image_builder_open_chunk (self, plan, sizes);
      if (chunk == NULL)
      {
        plan->included = FALSE;
        continue;
      }
    }

    plan->span = self->spans.length - 1;
    self->span_stub_reserve +=
        gum_cache_image_builder_measure_far_link_stubs (self, plan, plan->span);
    plan->chunk = self->chunks.length - 1;
    for (part = 0; part != GUM_N_CODE_PARTS; part++)
    {
      plan->offsets[part] = chunk->sizes[part];
      chunk->sizes[part] += sizes[part];
    }
    plan->offsets[GUM_CODE_PART_FAST] += GUM_CACHE_IMAGE_ENTRY_LEAD;
  }

  if (chunk != NULL)
    gum_cache_image_builder_close_chunk (self, chunk);

  for (i = 0; i != self->plans.length; i++)
  {
    GumCacheImagePlan * plan = gum_metal_array_element_at (&self->plans, i);

    if (plan->included)
      plan->included = gum_cache_image_builder_can_relocate (self, plan);
  }
}

static guint32
gum_cache_image_measure_block_body (const GumCachedBlockHeader * header)
{
  return GUM_ALIGN_SIZE (header->code_size +
      GUM_ALIGN_SIZE (header->real_size, GUM_STALKER_CODE_ALIGNMENT),
      GUM_STALKER_STUB_ALIGNMENT);
}

static gboolean
gum_cache_image_builder_chunk_can_take (GumCacheImageBuilder * self,
                                        const GumCacheImageChunk * chunk,
                                        const GumCacheImagePlan * plan,
                                        const guint32 * sizes)
{
  const guint32 part_limits[GUM_N_CODE_PARTS] = {
    GUM_STALKER_CODE_SLAB_SIZE_DYNAMIC,
    GUM_STALKER_SLOW_SLAB_SIZE_DYNAMIC,
    GUM_STALKER_POOL_SLAB_SIZE_DYNAMIC,
  };
  const GumCacheImageSpan * span;
  guint32 grown[GUM_N_CODE_PARTS];
  guint part;

  for (part = 0; part != GUM_N_CODE_PARTS; part++)
  {
    grown[part] = chunk->sizes[part] + sizes[part];
    if (grown[part] > part_limits[part])
      return FALSE;
  }

  span = gum_metal_array_element_at (&self->spans, self->spans.length - 1);

  return (guint64) self->code_size +
      gum_cache_image_builder_measure_chunk (grown) +
      gum_cache_image_builder_measure_stub_area (self,
        (guint64) self->span_stub_reserve +
        gum_cache_image_builder_measure_far_link_stubs (self, plan,
          self->spans.length - 1)) <=
      (guint64) span->code_offset + self->recipe->image_span_size;
}

static guint32
gum_cache_image_builder_measure_chunk (const guint32 * sizes)
{
  guint32 size;
  guint part;

  size = 0;
  for (part = 0; part != GUM_N_CODE_PARTS; part++)
    size += GUM_ALIGN_SIZE (sizes[part], GUM_CACHE_IMAGE_PAGE_SIZE);

  return size;
}

static guint64
gum_cache_image_builder_measure_stub_area (GumCacheImageBuilder * self,
                                           guint64 stubs_size)
{
  return GUM_ALIGN_SIZE (stubs_size, GUM_CACHE_IMAGE_PAGE_SIZE) +
      GUM_ALIGN_SIZE (stubs_size / self->templates.far_link_stub_size *
        GUM_CACHE_SLOT_SIZE, GUM_CACHE_IMAGE_PAGE_SIZE);
}

static guint32
gum_cache_image_builder_measure_far_link_stubs (GumCacheImageBuilder * self,
                                                const GumCacheImagePlan * plan,
                                                guint span)
{
  const GumCachedBlock * cached = &plan->cached;
  guint n_stubs, i;

  if (!self->links_enabled)
    return 0;

  n_stubs = 0;
  for (i = 0; i != cached->header->n_links; i++)
  {
    const GumCachedLink * link = &cached->links[i];
    GumExecBlockFlags mode;
    guint64 real_start;
    const GumCacheImagePlan * target;
    guint32 index;

    if (plan->units[link->target_unit] != self->own_unit)
      continue;

    real_start = _gum_stalker_decode_code_address (link->target_offset,
        &mode);

    target = gum_cache_image_builder_find_plan (self, real_start);
    if (target == NULL)
    {
      if (gum_cache_image_builder_find_base_block (self, real_start,
            &index) &&
          gum_cache_image_builder_find_span (self,
            self->base_blocks[index].code_offset) != span)
      {
        n_stubs++;
      }
      continue;
    }

    if (target == plan)
      continue;

    if (target->real_offset < plan->real_offset &&
        (!target->included || target->span == span))
    {
      continue;
    }

    n_stubs++;
  }

  return n_stubs * self->templates.far_link_stub_size;
}

static void
gum_cache_image_builder_close_chunk (GumCacheImageBuilder * self,
                                     GumCacheImageChunk * chunk)
{
  const GumCodePart part_order[GUM_N_CODE_PARTS] = {
    GUM_CODE_PART_FAST,
    GUM_CODE_PART_POOL,
    GUM_CODE_PART_SLOW,
  };
  GumCacheImageSpan * span;
  guint part;

  for (part = 0; part != GUM_N_CODE_PARTS; part++)
  {
    GumCodePart id = part_order[part];

    chunk->bases[id] = self->code_size;
    self->code_size +=
        GUM_ALIGN_SIZE (chunk->sizes[id], GUM_CACHE_IMAGE_PAGE_SIZE);
  }

  span = gum_metal_array_element_at (&self->spans, self->spans.length - 1);
  span->code_size = self->code_size - span->code_offset;
}

static GumCacheImageChunk *
gum_cache_image_builder_open_chunk (GumCacheImageBuilder * self,
                                    const GumCacheImagePlan * plan,
                                    const guint32 * sizes)
{
  guint64 chunk_size, span_end, stubs_size;
  GumCacheImageChunk * chunk;

  chunk_size = gum_cache_image_builder_measure_chunk (sizes);

  span_end = 0;
  stubs_size = 0;
  if (self->spans.length != 0)
  {
    const GumCacheImageSpan * span = gum_metal_array_element_at (&self->spans,
        self->spans.length - 1);

    span_end = (guint64) span->code_offset + self->recipe->image_span_size;
    stubs_size = (guint64) self->span_stub_reserve +
        gum_cache_image_builder_measure_far_link_stubs (self, plan,
          self->spans.length - 1);
  }

  if (self->code_size + chunk_size +
      gum_cache_image_builder_measure_stub_area (self, stubs_size) > span_end)
  {
    stubs_size = gum_cache_image_builder_measure_far_link_stubs (self, plan,
        self->spans.length);

    if (gum_cache_image_builder_measure_helpers (self) + chunk_size +
        gum_cache_image_builder_measure_stub_area (self, stubs_size) >
        self->recipe->image_span_size)
    {
      return NULL;
    }

    gum_cache_image_builder_open_span (self);
  }

  chunk = gum_metal_array_append (&self->chunks);
  memset (chunk, 0, sizeof (GumCacheImageChunk));

  return chunk;
}

static guint32
gum_cache_image_builder_measure_helpers (GumCacheImageBuilder * self)
{
  return GUM_ALIGN_SIZE (self->templates.helpers_code.length,
      GUM_CACHE_IMAGE_PAGE_SIZE);
}

static void
gum_cache_image_builder_open_span (GumCacheImageBuilder * self)
{
  GumCacheImageSpan * span;

  span = gum_metal_array_append (&self->spans);
  span->code_offset = self->code_size;
  span->code_size = gum_cache_image_builder_measure_helpers (self);

  self->code_size += span->code_size;
  self->span_stub_reserve = 0;
}

static gboolean
gum_cache_image_builder_can_relocate (GumCacheImageBuilder * self,
                                      const GumCacheImagePlan * plan)
{
  const GumCachedBlock * cached = &plan->cached;
  guint32 positions[GUM_N_CODE_PARTS];
  guint8 trampoline[GUM_STALKER_TRAMPOLINE_SIZE];
  guint32 field;
  guint i;

  gum_cache_image_builder_locate_parts (self, plan, positions);

  if (!_gum_cache_image_put_trampoline (&self->templates, trampoline,
      positions[GUM_CODE_PART_FAST] - GUM_STALKER_TRAMPOLINE_SIZE,
      positions[GUM_CODE_PART_POOL] - GUM_CACHE_SLOT_SIZE,
      gum_cache_image_builder_locate_helpers (self, plan->span),
      _gum_cached_block_flags_to_mode (cached->header->flags)))
  {
    return FALSE;
  }

  for (i = 0; i != cached->header->n_fixups; i++)
  {
    const GumCachedFixup * fixup = &cached->fixups[i];

    if (_gum_cached_fixup_is_slot (fixup))
      continue;

    memcpy (&field, gum_cache_image_plan_get_source (plan, fixup->part) +
        fixup->offset, sizeof (field));
    if (!gum_cache_image_builder_relocate (self, plan, positions, fixup,
        (guint8 *) &field))
    {
      return FALSE;
    }
  }

  return TRUE;
}

static void
gum_cache_image_builder_locate_parts (GumCacheImageBuilder * self,
                                      const GumCacheImagePlan * plan,
                                      guint32 * positions)
{
  const GumCacheImageChunk * chunk =
      gum_metal_array_element_at (&self->chunks, plan->chunk);

  positions[GUM_CODE_PART_FAST] = chunk->bases[GUM_CODE_PART_FAST] +
      plan->offsets[GUM_CODE_PART_FAST] + GUM_STALKER_TRAMPOLINE_SIZE;
  positions[GUM_CODE_PART_SLOW] = chunk->bases[GUM_CODE_PART_SLOW] +
      plan->offsets[GUM_CODE_PART_SLOW];
  positions[GUM_CODE_PART_POOL] = chunk->bases[GUM_CODE_PART_POOL] +
      plan->offsets[GUM_CODE_PART_POOL] + GUM_CACHE_SLOT_SIZE;
}

static guint32
gum_cache_image_builder_locate_helpers (GumCacheImageBuilder * self,
                                        guint span)
{
  const GumCacheImageSpan * entry =
      gum_metal_array_element_at (&self->spans, span);

  return entry->code_offset;
}

static gboolean
gum_cache_image_builder_relocate (GumCacheImageBuilder * self,
                                  const GumCacheImagePlan * plan,
                                  const guint32 * positions,
                                  const GumCachedFixup * fixup,
                                  guint8 * field)
{
  GumAddress target = (fixup->target == GUM_CACHED_FIXUP_TARGET_CODE)
      ? positions[fixup->arg] + fixup->value
      : gum_cache_image_builder_locate_helper (self, plan->span, fixup->arg);

  return _gum_stalker_apply_fixup_form (fixup->form, field,
      positions[fixup->part] + fixup->offset, target);
}

static guint32
gum_cache_image_builder_locate_helper (GumCacheImageBuilder * self,
                                       guint span,
                                       guint helper)
{
  return gum_cache_image_builder_locate_helpers (self, span) +
      self->templates.helpers[helper];
}

static void
gum_cache_image_builder_index_blocks (GumCacheImageBuilder * self)
{
  GumCacheImagePlan * plans = self->plans.data;
  GumCacheImageLookupEntry * lookup = self->lookup.data;
  guint i, n;

  for (i = 0; i != self->plans.length; i++)
  {
    if (plans[i].included)
      plans[i].index = self->n_blocks++;
  }

  n = 0;
  for (i = 0; i != self->lookup.length; i++)
  {
    if (plans[lookup[i].block].included)
      lookup[n++] = lookup[i];
  }
  self->lookup.length = n;
}

static void
gum_cache_image_builder_group_data (GumCacheImageBuilder * self)
{
  GumCacheImageDataGroup * group;
  guint64 group_size;
  guint32 n_ic_tables;
  guint i;

  group = NULL;
  group_size = 0;
  if (self->data_groups.length != 0)
  {
    group = gum_metal_array_element_at (&self->data_groups,
        self->data_groups.length - 1);
    group_size = ((guint64) group->n_blocks * sizeof (GumExecBlock)) +
        ((guint64) group->n_ic_tables * self->ic_size);
  }
  n_ic_tables = self->n_ic_tables;

  for (i = 0; i != self->plans.length; i++)
  {
    GumCacheImagePlan * plan = gum_metal_array_element_at (&self->plans, i);
    const GumCachedBlockHeader * header = plan->cached.header;
    guint64 size;

    if (!plan->included)
      continue;

    size = sizeof (GumExecBlock) +
        ((guint64) header->n_ic_tables * self->ic_size);

    if (group == NULL ||
        group_size + size > self->recipe->image_data_group_size)
    {
      group = gum_metal_array_append (&self->data_groups);
      group->first_block = plan->index;
      group->n_blocks = 0;
      group->first_ic_table = n_ic_tables;
      group->n_ic_tables = 0;
      group_size = 0;
    }

    plan->data_group = self->data_groups.length - 1;
    group->n_blocks++;
    group->n_ic_tables += header->n_ic_tables;
    group_size += size;
    n_ic_tables += header->n_ic_tables;
  }
}

static void
gum_cache_image_builder_request_links (GumCacheImageBuilder * self)
{
  const guint8 * late_flags = self->late_flags.data;
  guint i, j;

  if (!self->links_enabled)
    return;

  for (i = 0; i != self->plans.length; i++)
  {
    const GumCacheImagePlan * plan =
        gum_metal_array_element_at (&self->plans, i);
    const GumCachedBlock * cached = &plan->cached;
    const GumCachedBlockHeader * header = cached->header;
    guint32 n_late;

    if (!plan->included)
      continue;

    n_late = 0;
    for (j = 0; j != header->n_links; j++)
    {
      const GumCachedLink * link = &cached->links[j];
      GumCacheImageLinkRequest * request;

      request = gum_cache_image_builder_request_link (self, plan->index,
          link->code_offset,
          (plan->units[link->target_unit] == self->own_unit)
            ? link->target_offset
            : G_MAXUINT32,
          i, plan->span);

      if (late_flags[plan->first_late_flag + j])
        request->late_index = n_late++;
    }
  }
}

static GumCacheImageLinkRequest *
gum_cache_image_builder_request_link (GumCacheImageBuilder * self,
                                      guint32 source,
                                      guint32 field,
                                      guint64 target_offset,
                                      guint plan,
                                      guint span)
{
  GumCacheImageLinkRequest * request;

  request = gum_metal_array_append (&self->link_requests);
  request->source = source;
  request->field = field;
  request->target_offset = target_offset;
  request->plan = plan;
  request->span = span;
  request->late_index = G_MAXUINT32;

  return request;
}

static void
gum_cache_image_builder_plan_far_links (GumCacheImageBuilder * self)
{
  const GumCacheImageLinkRequest * requests = self->link_requests.data;
  GumCacheImageFarTarget * targets;
  guint n, i;

  for (i = 0; i != self->link_requests.length; i++)
  {
    const GumCacheImageLinkRequest * request = &requests[i];
    GumCacheImageTarget target;
    GumCacheImageFarTarget * far_target;

    if (request->late_index != G_MAXUINT32 ||
        !gum_cache_image_builder_find_target (self, request->target_offset,
          &target) ||
        target.span == request->span)
    {
      continue;
    }

    far_target = gum_metal_array_append (&self->far_targets);
    far_target->key =
        gum_cache_image_far_target_make (request->span, target.index);
    far_target->offset = G_MAXUINT32;
    far_target->literal = G_MAXUINT32;
    far_target->flags = (request->plan != G_MAXUINT)
        ? GUM_FAR_TARGET_REQUIRED
        : 0;
    far_target->mode = target.mode;
  }

  targets = self->far_targets.data;
  qsort (targets, self->far_targets.length, sizeof (GumCacheImageFarTarget),
      gum_compare_far_targets);

  n = 0;
  for (i = 0; i != self->far_targets.length; i++)
  {
    GumCacheImageFarTarget * target = &targets[i];

    if (n != 0 && target->key == targets[n - 1].key)
    {
      targets[n - 1].flags |= target->flags;
      continue;
    }

    targets[n++] = *target;
  }
  self->far_targets.length = n;
}

static gboolean
gum_cache_image_builder_find_target (GumCacheImageBuilder * self,
                                     guint64 real_offset,
                                     GumCacheImageTarget * target)
{
  GumExecBlockFlags mode;
  guint64 real_start;
  const GumCacheImagePlan * plan;
  guint32 positions[GUM_N_CODE_PARTS];

  real_start = _gum_stalker_decode_code_address (real_offset, &mode);
  target->mode = mode;

  plan = gum_cache_image_builder_find_plan (self, real_start);
  if (plan != NULL)
  {
    if (_gum_cached_block_flags_to_mode (plan->cached.header->flags) != mode)
      return FALSE;

    gum_cache_image_builder_locate_parts (self, plan, positions);

    target->index = plan->index;
    target->span = plan->span;
    target->position = positions[GUM_CODE_PART_FAST];

    return TRUE;
  }

  if (!gum_cache_image_builder_find_base_block (self, real_start,
      &target->index) ||
      _gum_cached_block_flags_to_mode (
        self->base_blocks[target->index].flags) != mode)
  {
    return FALSE;
  }

  target->position = self->base_blocks[target->index].code_offset;
  target->span = gum_cache_image_builder_find_span (self, target->position);

  return TRUE;
}

static gint
gum_compare_far_targets (gconstpointer a,
                         gconstpointer b)
{
  const GumCacheImageFarTarget * target_a = a;
  const GumCacheImageFarTarget * target_b = b;

  if (target_a->key < target_b->key)
    return -1;
  if (target_a->key > target_b->key)
    return 1;
  return target_b->flags - target_a->flags;
}

static void
gum_cache_image_builder_place_far_link_stubs (GumCacheImageBuilder * self)
{
  GumCacheImageSpan * spans = self->spans.data;
  GumCacheImageChunk * chunks = self->chunks.data;
  GumCacheImageFarTarget * targets = self->far_targets.data;
  guint32 delta;
  guint chunk_index, target_index, i, part;

  delta = 0;
  chunk_index = self->n_base_chunks;
  target_index = 0;

  for (i = 0; i != self->spans.length; i++)
  {
    GumCacheImageSpan * span = &spans[i];
    const guint32 span_end = span->code_offset + span->code_size;
    guint first_target, n_stubs;
    guint32 stubs_offset, stubs_size, literals_offset, literals_size;

    first_target = target_index;
    while (target_index != self->far_targets.length &&
        gum_cache_image_far_target_get_span (targets[target_index].key) == i)
    {
      target_index++;
    }

    if (i < self->first_open_span)
      continue;

    for (; chunk_index != self->chunks.length &&
        chunks[chunk_index].bases[GUM_CODE_PART_FAST] < span_end;
        chunk_index++)
    {
      for (part = 0; part != GUM_N_CODE_PARTS; part++)
        chunks[chunk_index].bases[part] += delta;
    }

    span->code_offset += delta;

    n_stubs = gum_cache_image_builder_append_stubs (self, span,
        targets + first_target, target_index - first_target,
        GUM_FAR_TARGET_REQUIRED, 0);
    n_stubs = gum_cache_image_builder_append_stubs (self, span,
        targets + first_target, target_index - first_target, 0, n_stubs);
    if (n_stubs == 0)
      continue;

    stubs_offset = span->code_offset + span->code_size;
    stubs_size = GUM_ALIGN_SIZE (
        n_stubs * self->templates.far_link_stub_size,
        GUM_CACHE_IMAGE_PAGE_SIZE);
    literals_offset = stubs_offset + stubs_size;
    literals_size = GUM_ALIGN_SIZE (n_stubs * GUM_CACHE_SLOT_SIZE,
        GUM_CACHE_IMAGE_PAGE_SIZE);

    gum_cache_image_builder_assign_stub_literals (self,
        targets + first_target, target_index - first_target, stubs_offset,
        literals_offset);
    gum_cache_image_builder_add_data_run (self, literals_offset,
        literals_size);

    span->code_size += stubs_size + literals_size;
    delta += stubs_size + literals_size;
  }

  self->code_size += delta;
}

static guint
gum_cache_image_builder_append_stubs (GumCacheImageBuilder * self,
                                      const GumCacheImageSpan * span,
                                      GumCacheImageFarTarget * targets,
                                      guint n_targets,
                                      GumCacheImageFarTargetFlags flags,
                                      guint n_stubs)
{
  const guint32 stubs_offset = span->code_offset + span->code_size;
  guint i;

  for (i = 0; i != n_targets; i++)
  {
    GumCacheImageFarTarget * target = &targets[i];

    if (target->offset != G_MAXUINT32 ||
        (target->flags & GUM_FAR_TARGET_REQUIRED) != flags)
    {
      continue;
    }

    if (flags == 0 &&
        (guint64) span->code_size + gum_cache_image_builder_measure_stub_area (
          self,
          (guint64) (n_stubs + 1) * self->templates.far_link_stub_size) >
        self->recipe->image_span_size)
    {
      continue;
    }

    target->offset = stubs_offset +
        (n_stubs * self->templates.far_link_stub_size);
    n_stubs++;
  }

  return n_stubs;
}

static void
gum_cache_image_builder_assign_stub_literals (GumCacheImageBuilder * self,
                                              GumCacheImageFarTarget * targets,
                                              guint n_targets,
                                              guint32 stubs_offset,
                                              guint32 literals_offset)
{
  guint i;

  for (i = 0; i != n_targets; i++)
  {
    GumCacheImageFarTarget * target = &targets[i];

    if (!gum_cache_image_far_target_is_new (target))
      continue;

    target->literal = literals_offset + ((target->offset - stubs_offset) /
        self->templates.far_link_stub_size * GUM_CACHE_SLOT_SIZE);
  }
}

static void
gum_cache_image_builder_add_data_run (GumCacheImageBuilder * self,
                                      guint32 offset,
                                      guint32 size)
{
  GumCacheImageDataRun * run;

  if (size == 0)
    return;

  run = gum_metal_array_append (&self->data_runs);
  run->offset = offset;
  run->size = size;
}

static void
gum_cache_image_builder_resolve_links (GumCacheImageBuilder * self)
{
  const GumCacheImageLinkRequest * requests = self->link_requests.data;
  GumCacheImageLateLink * late_links;
  guint i;

  gum_metal_array_ensure_capacity (&self->links,
      self->links.length + self->link_requests.length);

  late_links = self->late_links.data;
  for (i = 0; i != self->late_links.length; i++)
  {
    GumCacheImageLateLink * late = &late_links[i];
    GumCacheImageTarget target;

    late->target = gum_cache_image_builder_find_target (self,
          late->target_offset, &target)
        ? target.index
        : G_MAXUINT32;
  }

  for (i = 0; i != self->link_requests.length; i++)
  {
    const GumCacheImageLinkRequest * request = &requests[i];
    guint32 field, destination;
    GumCacheImageTarget target;
    GumCacheImageLink * resolved;

    field = request->field;
    if (request->plan != G_MAXUINT)
    {
      const GumCacheImagePlan * plan =
          gum_metal_array_element_at (&self->plans, request->plan);
      guint32 positions[GUM_N_CODE_PARTS];

      gum_cache_image_builder_locate_parts (self, plan, positions);
      field += positions[GUM_CODE_PART_FAST];

      if (request->late_index != G_MAXUINT32)
      {
        gum_cache_image_builder_add_late_link (self, request, plan,
            positions, field);
        continue;
      }
    }

    if (!gum_cache_image_builder_find_target (self, request->target_offset,
        &target))
    {
      continue;
    }

    if (target.span == request->span)
    {
      destination = _gum_stalker_encode_code_address (
          target.position + GUM_STALKER_BODY_OFFSET, target.mode);
    }
    else
    {
      const GumCacheImageFarTarget * stub =
          gum_cache_image_builder_find_far_target (self,
            gum_cache_image_far_target_make (request->span, target.index));

      if (stub->offset == G_MAXUINT32)
        continue;

      destination = stub->offset;
    }

    if (!_gum_stalker_can_jump (field, destination))
      continue;

    resolved = gum_metal_array_append (&self->links);
    resolved->field = field;
    resolved->original = _gum_stalker_encode_jump (field, destination);
    resolved->source = request->source;
    resolved->target = target.index;
  }

  qsort (self->links.data, self->links.length, sizeof (GumCacheImageLink),
      gum_compare_links);
  qsort (self->late_links.data, self->late_links.length,
      sizeof (GumCacheImageLateLink), _gum_cache_image_compare_late_links);
}

static void
gum_cache_image_builder_add_late_link (GumCacheImageBuilder * self,
                                       const GumCacheImageLinkRequest * request,
                                       const GumCacheImagePlan * plan,
                                       const guint32 * positions,
                                       guint32 field)
{
  const GumCachedBlockHeader * header = plan->cached.header;
  GumCacheImageLateLink * late;
  GumCacheImageLateLinkStub * stub;

  late = gum_metal_array_append (&self->late_links);
  late->source = request->source;
  late->field = field;
  late->cell = positions[GUM_CODE_PART_POOL] +
      GUM_ALIGN_SIZE (header->pool_size, GUM_STALKER_SLOT_ALIGNMENT) +
      (request->late_index * GUM_CACHE_SLOT_SIZE);
  late->target_offset = request->target_offset;
  late->target = G_MAXUINT32;

  stub = gum_metal_array_append (&self->late_link_stubs);
  stub->field = field;
  stub->stub = positions[GUM_CODE_PART_FAST] +
      gum_cache_image_measure_block_body (header) +
      (request->late_index * self->templates.late_link_stub_size);
  stub->cell = late->cell;
}

static const GumCacheImageFarTarget *
gum_cache_image_builder_find_far_target (GumCacheImageBuilder * self,
                                         guint64 key)
{
  const GumCacheImageFarTarget * targets = self->far_targets.data;
  guint low, high;

  low = 0;
  high = self->far_targets.length;

  while (low != high)
  {
    guint mid = low + ((high - low) / 2);

    if (targets[mid].key < key)
      low = mid + 1;
    else
      high = mid;
  }

  return &targets[low];
}

static gint
gum_compare_links (gconstpointer a,
                   gconstpointer b)
{
  const GumCacheImageLink * link_a = a;
  const GumCacheImageLink * link_b = b;

  if (link_a->source != link_b->source)
    return (link_a->source < link_b->source) ? -1 : 1;
  if (link_a->field != link_b->field)
    return (link_a->field < link_b->field) ? -1 : 1;
  return 0;
}

static void
gum_cache_image_builder_count (GumCacheImageBuilder * self)
{
  const GumCacheImageFarTarget * targets = self->far_targets.data;
  guint n_groups, i, j;

  self->n_slot_args =
      MAX (GUM_CACHE_IMAGE_MAX_UNITS, self->data_groups.length);
  n_groups = self->spans.length * GUM_CACHE_N_SLOT_KINDS * self->n_slot_args;
  self->slot_counts = gum_internal_calloc (n_groups, sizeof (guint32));
  self->slot_cursors = gum_internal_calloc (n_groups, sizeof (guint32));

  if (self->base != NULL)
  {
    const GumCacheImageSlotGroup * groups;
    guint n_base_groups;

    groups = _gum_cache_image_section_data (self->base,
        GUM_CACHE_IMAGE_SECTION_SLOT_GROUPS);
    n_base_groups = _gum_cache_image_section_length (self->base,
        GUM_CACHE_IMAGE_SECTION_SLOT_GROUPS, sizeof (GumCacheImageSlotGroup));
    for (i = 0; i != n_base_groups; i++)
    {
      self->slot_counts[gum_cache_image_builder_index_slot_group (self,
          groups[i].span, groups[i].kind, groups[i].arg)] +=
          groups[i].n_slots;
    }
  }

  for (i = 0; i != self->plans.length; i++)
  {
    const GumCacheImagePlan * plan =
        gum_metal_array_element_at (&self->plans, i);
    const GumCachedBlock * cached = &plan->cached;
    const GumCachedBlockHeader * header = cached->header;

    if (!plan->included)
      continue;

    self->n_ic_tables += header->n_ic_tables;
    self->n_excluded_calls += header->n_excluded_calls;
    self->cache_data_size += GUM_ALIGN_SIZE (header->cache_data_size, 8);

    self->slot_counts[gum_cache_image_builder_index_slot_group (self,
        plan->span, GUM_CACHE_SLOT_KIND (GUM_CACHED_FIXUP_TARGET_BLOCK,
          GUM_CACHED_FIXUP_FORM_SLOT), plan->data_group)]++;

    for (j = 0; j != header->n_fixups; j++)
    {
      const GumCachedFixup * fixup = &cached->fixups[j];

      if (_gum_cached_block_owns_slot (cached, j))
      {
        self->slot_counts[gum_cache_image_builder_index_slot_group (self,
            plan->span, _gum_cached_fixup_get_slot_kind (fixup),
            gum_cache_image_plan_map_arg (plan, fixup))]++;
      }
    }
  }

  for (i = self->n_base_spans; i != self->spans.length; i++)
  {
    self->slot_counts[gum_cache_image_builder_index_slot_group (self, i,
        self->invalidator_literal_kind, self->libgum_unit)]++;
  }

  for (i = 0; i != self->far_targets.length; i++)
  {
    const GumCacheImageFarTarget * target = &targets[i];

    if (!gum_cache_image_far_target_is_new (target))
      continue;

    self->slot_counts[gum_cache_image_builder_index_slot_group (self,
        gum_cache_image_far_target_get_span (target->key),
        GUM_CACHE_SLOT_KIND (GUM_CACHED_FIXUP_TARGET_BLOCK,
          GUM_CACHED_FIXUP_FORM_SLOT),
        gum_cache_image_builder_find_data_group (self,
          gum_cache_image_far_target_get_block (target->key)))]++;
    self->n_link_stubs++;
  }

  self->n_link_stubs += self->n_base_link_stubs;

  for (i = 0; i != n_groups; i++)
  {
    guint32 count = self->slot_counts[i];

    if (count == 0)
      continue;

    self->slot_cursors[i] = self->n_slots;
    self->n_slot_groups++;
    self->n_slots += count;
  }
}

static guint
gum_cache_image_builder_index_slot_group (GumCacheImageBuilder * self,
                                          guint span,
                                          guint kind,
                                          guint arg)
{
  return (((span * GUM_CACHE_N_SLOT_KINDS) + kind) * self->n_slot_args) + arg;
}

static guint
gum_cache_image_builder_find_data_group (GumCacheImageBuilder * self,
                                         guint32 block)
{
  const GumCacheImageDataGroup * groups = self->data_groups.data;
  guint i = self->data_groups.length - 1;

  while (block < groups[i].first_block)
    i--;

  return i;
}

static void
gum_cache_image_builder_emit (GumCacheImageBuilder * self)
{
  GumStalkerCacheImage * image = self->image;
  guint32 region_names_size;
  guint i;
  GumCacheImageSection sections[GUM_CACHE_IMAGE_N_SECTIONS];
  guint32 offset;
  GumCacheImageHeader * header;
  const GumCacheImageTemplates * templates = &self->templates;
  guint8 * cursor;
  GumCacheImageSlotGroup * group;
  guint n_groups;
  const GumCacheImagePlan * plans;

  gum_cache_image_builder_collect_data_runs (self);

  region_names_size = 0;
  for (i = 0; i != self->region_names.length; i++)
  {
    region_names_size += strlen (*((const gchar **)
        gum_metal_array_element_at (&self->region_names, i))) + 1;
  }

  memset (sections, 0, sizeof (sections));

  sections[GUM_CACHE_IMAGE_SECTION_BLOCKS].size =
      self->n_blocks * sizeof (GumCacheImageBlock);
  sections[GUM_CACHE_IMAGE_SECTION_LOOKUP].size =
      (self->lookup.length + gum_cache_image_builder_count_base_lookup (self)) *
      sizeof (GumCacheImageLookupEntry);
  sections[GUM_CACHE_IMAGE_SECTION_SPANS].size =
      self->spans.length * sizeof (GumCacheImageSpan);
  sections[GUM_CACHE_IMAGE_SECTION_DATA_GROUPS].size =
      self->data_groups.length * sizeof (GumCacheImageDataGroup);
  sections[GUM_CACHE_IMAGE_SECTION_CHUNKS].size =
      self->chunks.length * sizeof (GumCacheImageChunk);
  sections[GUM_CACHE_IMAGE_SECTION_UNITS].size =
      self->unit_ids.length * GUM_STALKER_CACHE_UNIT_ID_SIZE;
  sections[GUM_CACHE_IMAGE_SECTION_REGION_NAMES].size = region_names_size;
  sections[GUM_CACHE_IMAGE_SECTION_REGION_EXTENTS].size =
      self->region_names.length * sizeof (guint64);
  sections[GUM_CACHE_IMAGE_SECTION_EXCLUDED_CALLS].size =
      self->n_excluded_calls * sizeof (GumCachedExcludedCall);
  sections[GUM_CACHE_IMAGE_SECTION_LINKS].size =
      self->links.length * sizeof (GumCacheImageLink);
  sections[GUM_CACHE_IMAGE_SECTION_LATE_LINKS].size =
      self->late_links.length * sizeof (GumCacheImageLateLink);
  sections[GUM_CACHE_IMAGE_SECTION_LINK_STUBS].size =
      self->n_link_stubs * sizeof (GumCacheImageLinkStub);
  sections[GUM_CACHE_IMAGE_SECTION_DATA_RUNS].size =
      self->data_runs.length * sizeof (GumCacheImageDataRun);
  sections[GUM_CACHE_IMAGE_SECTION_CACHE_DATA].size = self->cache_data_size;
  sections[GUM_CACHE_IMAGE_SECTION_SLOT_GROUPS].size =
      self->n_slot_groups * sizeof (GumCacheImageSlotGroup);
  sections[GUM_CACHE_IMAGE_SECTION_SLOTS].size =
      self->n_slots * sizeof (guint32);
  sections[GUM_CACHE_IMAGE_SECTION_CODE].size = self->code_size;

  offset = GUM_ALIGN_SIZE (sizeof (GumCacheImageHeader),
      GUM_CACHE_IMAGE_PAGE_SIZE);
  sections[GUM_CACHE_IMAGE_SECTION_CODE].offset = offset;
  offset += self->code_size;
  for (i = 0; i != GUM_CACHE_IMAGE_SECTION_CODE; i++)
  {
    sections[i].offset = offset;
    offset += GUM_ALIGN_SIZE (sections[i].size, 8);
  }

  gum_metal_array_ensure_capacity (&image->payload, offset);
  image->payload.length = offset;
  memset (image->payload.data, 0, offset);

  header = image->payload.data;
  header->magic = GUM_CACHE_IMAGE_MAGIC;
  header->format_version = GUM_CACHE_IMAGE_FORMAT_VERSION;
  header->code_version = GUM_STALKER_CODE_VERSION;
  header->page_size = GUM_CACHE_IMAGE_PAGE_SIZE;
  memcpy (header->helpers, templates->helpers, sizeof (header->helpers));
  header->helpers_size = templates->helpers_code.length;
  header->helpers_literals = templates->helpers_literals;
  header->invalidator_literal = self->invalidator_literal;
  header->far_link_stub_size = templates->far_link_stub_size;
  header->n_ic_tables = self->n_ic_tables;
  memcpy (header->sections, sections, sizeof (header->sections));

  self->payload = image->payload.data;
  self->header = header;

  if (self->base != NULL)
    gum_cache_image_builder_emit_base (self);

  memcpy (self->payload + sections[GUM_CACHE_IMAGE_SECTION_SPANS].offset,
      self->spans.data, sections[GUM_CACHE_IMAGE_SECTION_SPANS].size);

  memcpy (self->payload + sections[GUM_CACHE_IMAGE_SECTION_DATA_GROUPS].offset,
      self->data_groups.data,
      sections[GUM_CACHE_IMAGE_SECTION_DATA_GROUPS].size);

  memcpy (self->payload + sections[GUM_CACHE_IMAGE_SECTION_CHUNKS].offset,
      self->chunks.data, sections[GUM_CACHE_IMAGE_SECTION_CHUNKS].size);

  gum_cache_image_builder_emit_lookup (self);

  memcpy (self->payload + sections[GUM_CACHE_IMAGE_SECTION_UNITS].offset,
      self->unit_ids.data, sections[GUM_CACHE_IMAGE_SECTION_UNITS].size);

  cursor = self->payload +
      sections[GUM_CACHE_IMAGE_SECTION_REGION_NAMES].offset;
  for (i = 0; i != self->region_names.length; i++)
  {
    const gchar * name = *((const gchar **)
        gum_metal_array_element_at (&self->region_names, i));
    gsize size = strlen (name) + 1;

    memcpy (cursor, name, size);
    cursor += size;
  }

  memcpy (self->payload +
      sections[GUM_CACHE_IMAGE_SECTION_REGION_EXTENTS].offset,
      self->region_extents, self->region_names.length * sizeof (guint64));

  memcpy (self->payload + sections[GUM_CACHE_IMAGE_SECTION_LINKS].offset,
      self->links.data, sections[GUM_CACHE_IMAGE_SECTION_LINKS].size);

  memcpy (self->payload + sections[GUM_CACHE_IMAGE_SECTION_LATE_LINKS].offset,
      self->late_links.data, sections[GUM_CACHE_IMAGE_SECTION_LATE_LINKS].size);

  memcpy (self->payload + sections[GUM_CACHE_IMAGE_SECTION_DATA_RUNS].offset,
      self->data_runs.data, sections[GUM_CACHE_IMAGE_SECTION_DATA_RUNS].size);

  gum_cache_image_builder_emit_link_stub_table (self);

  group = (GumCacheImageSlotGroup *)
      (self->payload + sections[GUM_CACHE_IMAGE_SECTION_SLOT_GROUPS].offset);
  n_groups = self->spans.length * GUM_CACHE_N_SLOT_KINDS * self->n_slot_args;
  for (i = 0; i != n_groups; i++)
  {
    if (self->slot_counts[i] == 0)
      continue;

    group->kind = (i / self->n_slot_args) % GUM_CACHE_N_SLOT_KINDS;
    group->span = i / (GUM_CACHE_N_SLOT_KINDS * self->n_slot_args);
    group->arg = i % self->n_slot_args;
    group->n_slots = self->slot_counts[i];
    group++;
  }

  if (self->base != NULL)
    gum_cache_image_builder_emit_base_slots (self);

  for (i = self->n_base_spans; i != self->spans.length; i++)
    gum_cache_image_builder_emit_span (self, i);

  gum_cache_image_builder_emit_far_link_stubs (self);

  plans = self->plans.data;
  for (i = 0; i != self->plans.length; i++)
  {
    const GumCacheImagePlan * plan = &plans[i];

    if (plan->included)
    {
      gum_cache_image_builder_emit_block (self, plan);
    }
    else
    {
      _gum_stalker_cache_image_add_manifest_entry (image, plan->real_offset,
          plan->checksum, TRUE);
    }
  }

  gum_cache_image_builder_bake_links (self);
  gum_cache_image_builder_emit_late_link_stubs (self);
}

static void
gum_cache_image_builder_collect_data_runs (GumCacheImageBuilder * self)
{
  const GumCacheImageChunk * chunks = self->chunks.data;
  GumCacheImageSpan * spans = self->spans.data;
  const GumCacheImageDataRun * runs;
  guint i, run;

  for (i = self->n_base_spans; i != self->spans.length; i++)
  {
    gum_cache_image_builder_add_data_run (self,
        spans[i].code_offset + self->templates.helpers_literals,
        gum_cache_image_builder_measure_helpers (self) -
          self->templates.helpers_literals);
  }

  for (i = self->n_base_chunks; i != self->chunks.length; i++)
  {
    gum_cache_image_builder_add_data_run (self,
        chunks[i].bases[GUM_CODE_PART_POOL],
        GUM_ALIGN_SIZE (chunks[i].sizes[GUM_CODE_PART_POOL],
          GUM_CACHE_IMAGE_PAGE_SIZE));
  }

#ifdef GUM_HAVE_SLOTS_IN_CODE
  gum_cache_image_builder_collect_inline_data (self);
#endif

  qsort (self->data_runs.data, self->data_runs.length,
      sizeof (GumCacheImageDataRun), gum_compare_data_runs);
#ifdef GUM_HAVE_SLOTS_IN_CODE
  gum_cache_image_builder_merge_data_runs (self);
#endif

  runs = self->data_runs.data;
  run = 0;
  for (i = 0; i != self->spans.length; i++)
  {
    GumCacheImageSpan * span = &spans[i];
    const guint32 span_end = span->code_offset + span->code_size;

    span->first_data_run = run;
    while (run != self->data_runs.length && runs[run].offset < span_end)
      run++;
    span->n_data_runs = run - span->first_data_run;
  }
}

#ifdef GUM_HAVE_SLOTS_IN_CODE

static void
gum_cache_image_builder_collect_inline_data (GumCacheImageBuilder * self)
{
  static const guint32 trampoline_words[] = GUM_STALKER_TRAMPOLINE_DATA_WORDS;
  static const guint32 far_link_stub_words[] =
      GUM_STALKER_FAR_LINK_STUB_DATA_WORDS;
  static const guint32 late_link_stub_words[] =
      GUM_STALKER_LATE_LINK_STUB_DATA_WORDS;
  const GumCacheImagePlan * plans = self->plans.data;
  const GumCacheImageFarTarget * targets = self->far_targets.data;
  const GumCacheImageLateLinkStub * stubs = self->late_link_stubs.data;
  guint i;

  for (i = 0; i != self->plans.length; i++)
  {
    const GumCacheImagePlan * plan = &plans[i];
    const GumCachedBlock * cached = &plan->cached;
    guint32 positions[GUM_N_CODE_PARTS];
    guint j;

    if (!plan->included)
      continue;

    gum_cache_image_builder_locate_parts (self, plan, positions);

    gum_cache_image_builder_add_data_words (self,
        positions[GUM_CODE_PART_FAST] - GUM_STALKER_TRAMPOLINE_SIZE,
        trampoline_words, G_N_ELEMENTS (trampoline_words));

    for (j = 0; j != cached->header->n_data_ranges; j++)
    {
      const GumCachedDataRange * range = &cached->data_ranges[j];

      gum_cache_image_builder_add_data_run (self,
          positions[range->part] + range->offset, range->size);
    }

    for (j = 0; j != cached->header->n_links; j++)
    {
      gum_cache_image_builder_add_data_run (self,
          positions[GUM_CODE_PART_FAST] + cached->links[j].code_offset,
          sizeof (guint32));
    }
  }

  for (i = 0; i != self->far_targets.length; i++)
  {
    if (!gum_cache_image_far_target_is_new (&targets[i]))
      continue;

    gum_cache_image_builder_add_data_words (self, targets[i].offset,
        far_link_stub_words, G_N_ELEMENTS (far_link_stub_words));
  }

  for (i = 0; i != self->late_link_stubs.length; i++)
  {
    gum_cache_image_builder_add_data_words (self, stubs[i].stub,
        late_link_stub_words, G_N_ELEMENTS (late_link_stub_words));
  }
}

static void
gum_cache_image_builder_add_data_words (GumCacheImageBuilder * self,
                                        guint32 base,
                                        const guint32 * offsets,
                                        guint n)
{
  guint i;

  for (i = 0; i != n; i++)
  {
    gum_cache_image_builder_add_data_run (self, base + offsets[i],
        sizeof (guint32));
  }
}

#endif

static gint
gum_compare_data_runs (gconstpointer a,
                       gconstpointer b)
{
  const GumCacheImageDataRun * run_a = a;
  const GumCacheImageDataRun * run_b = b;

  if (run_a->offset < run_b->offset)
    return -1;
  if (run_a->offset > run_b->offset)
    return 1;
  return 0;
}

#ifdef GUM_HAVE_SLOTS_IN_CODE

static void
gum_cache_image_builder_merge_data_runs (GumCacheImageBuilder * self)
{
  GumCacheImageDataRun * runs = self->data_runs.data;
  guint n, i;

  n = 0;
  for (i = 0; i != self->data_runs.length; i++)
  {
    const GumCacheImageDataRun * run = &runs[i];
    GumCacheImageDataRun * last = (n != 0) ? &runs[n - 1] : NULL;

    if (last != NULL && run->offset <= last->offset + last->size)
    {
      last->size = MAX (last->size, run->offset + run->size - last->offset);
      continue;
    }

    runs[n++] = *run;
  }

  self->data_runs.length = n;
}

#endif

static guint
gum_cache_image_builder_count_base_lookup (GumCacheImageBuilder * self)
{
  const GumCacheImageLookupEntry * entries;
  guint n_entries, n, i;

  if (self->base == NULL)
    return 0;

  entries = _gum_cache_image_section_data (self->base,
      GUM_CACHE_IMAGE_SECTION_LOOKUP);
  n_entries = _gum_cache_image_section_length (self->base,
      GUM_CACHE_IMAGE_SECTION_LOOKUP, sizeof (GumCacheImageLookupEntry));

  n = 0;
  for (i = 0; i != n_entries; i++)
  {
    if (!self->base_dead[entries[i].block])
      n++;
  }

  return n;
}

static void
gum_cache_image_builder_emit_base (GumCacheImageBuilder * self)
{
  const GumCacheImageHeader * base = self->base;
  guint8 * payload = self->payload;
  const GumCacheImageSection * sections = self->header->sections;
  GumCacheImageBlock * blocks;
  guint i;

  memcpy (payload + sections[GUM_CACHE_IMAGE_SECTION_CODE].offset,
      _gum_cache_image_section_data (base, GUM_CACHE_IMAGE_SECTION_CODE),
      base->sections[GUM_CACHE_IMAGE_SECTION_CODE].size);

  blocks = (GumCacheImageBlock *)
      (payload + sections[GUM_CACHE_IMAGE_SECTION_BLOCKS].offset);
  memcpy (blocks, self->base_blocks,
      self->n_base_blocks * sizeof (GumCacheImageBlock));
  for (i = 0; i != self->n_base_blocks; i++)
  {
    if (self->base_dead[i])
      blocks[i].flags |= GUM_CACHED_BLOCK_DEAD;
  }

  memcpy (payload + sections[GUM_CACHE_IMAGE_SECTION_EXCLUDED_CALLS].offset,
      _gum_cache_image_section_data (base,
        GUM_CACHE_IMAGE_SECTION_EXCLUDED_CALLS),
      base->sections[GUM_CACHE_IMAGE_SECTION_EXCLUDED_CALLS].size);
  memcpy (payload + sections[GUM_CACHE_IMAGE_SECTION_CACHE_DATA].offset,
      _gum_cache_image_section_data (base, GUM_CACHE_IMAGE_SECTION_CACHE_DATA),
      base->sections[GUM_CACHE_IMAGE_SECTION_CACHE_DATA].size);
}

static void
gum_cache_image_builder_emit_lookup (GumCacheImageBuilder * self)
{
  const GumCacheImagePlan * plans = self->plans.data;
  const GumCacheImageLookupEntry * fresh = self->lookup.data;
  const GumCacheImageLookupEntry * base;
  guint n_base, i, j;
  GumCacheImageLookupEntry * entry;

  base = NULL;
  n_base = 0;
  if (self->base != NULL)
  {
    base = _gum_cache_image_section_data (self->base,
        GUM_CACHE_IMAGE_SECTION_LOOKUP);
    n_base = _gum_cache_image_section_length (self->base,
        GUM_CACHE_IMAGE_SECTION_LOOKUP, sizeof (GumCacheImageLookupEntry));
  }

  entry = (GumCacheImageLookupEntry *) (self->payload +
      self->header->sections[GUM_CACHE_IMAGE_SECTION_LOOKUP].offset);

  i = 0;
  j = 0;
  while (i != n_base || j != self->lookup.length)
  {
    if (i != n_base && self->base_dead[base[i].block])
    {
      i++;
      continue;
    }

    if (j == self->lookup.length ||
        (i != n_base && base[i].real_offset < fresh[j].real_offset))
    {
      *entry++ = base[i++];
    }
    else
    {
      entry->real_offset = fresh[j].real_offset;
      entry->block = plans[fresh[j].block].index;
      entry++;
      j++;
    }
  }
}

static void
gum_cache_image_builder_emit_link_stub_table (GumCacheImageBuilder * self)
{
  const GumCacheImageFarTarget * targets = self->far_targets.data;
  GumCacheImageLinkStub * stubs, * stub;
  guint i;

  stubs = (GumCacheImageLinkStub *) (self->payload +
      self->header->sections[GUM_CACHE_IMAGE_SECTION_LINK_STUBS].offset);

  stub = stubs;
  for (i = 0; i != self->far_targets.length; i++)
  {
    if (targets[i].offset == G_MAXUINT32)
      continue;

    stub->offset = targets[i].offset;
    stub->target = gum_cache_image_far_target_get_block (targets[i].key);
    stub++;
  }

  qsort (stubs, self->n_link_stubs, sizeof (GumCacheImageLinkStub),
      gum_compare_link_stubs);
}

static gint
gum_compare_link_stubs (gconstpointer a,
                        gconstpointer b)
{
  const GumCacheImageLinkStub * stub_a = a;
  const GumCacheImageLinkStub * stub_b = b;

  if (stub_a->offset < stub_b->offset)
    return -1;
  if (stub_a->offset > stub_b->offset)
    return 1;
  return 0;
}

static void
gum_cache_image_builder_emit_base_slots (GumCacheImageBuilder * self)
{
  const GumCacheImageSlotGroup * groups;
  const guint32 * slots;
  guint n_groups, i, j;

  groups = _gum_cache_image_section_data (self->base,
      GUM_CACHE_IMAGE_SECTION_SLOT_GROUPS);
  n_groups = _gum_cache_image_section_length (self->base,
      GUM_CACHE_IMAGE_SECTION_SLOT_GROUPS, sizeof (GumCacheImageSlotGroup));
  slots = _gum_cache_image_section_data (self->base,
      GUM_CACHE_IMAGE_SECTION_SLOTS);

  for (i = 0; i != n_groups; i++)
  {
    const GumCacheImageSlotGroup * group = &groups[i];

    for (j = 0; j != group->n_slots; j++)
    {
      gum_cache_image_builder_add_slot (self, group->span, group->kind,
          group->arg, *slots++);
    }
  }
}

static void
gum_cache_image_builder_add_slot (GumCacheImageBuilder * self,
                                  guint span,
                                  guint kind,
                                  guint arg,
                                  guint32 location)
{
  guint32 * slots = (guint32 *) (self->payload +
      self->header->sections[GUM_CACHE_IMAGE_SECTION_SLOTS].offset);

  slots[self->slot_cursors[gum_cache_image_builder_index_slot_group (self,
      span, kind, arg)]++] = location;
}

static void
gum_cache_image_builder_emit_span (GumCacheImageBuilder * self,
                                   guint index)
{
  const GumCacheImageSpan * span =
      gum_metal_array_element_at (&self->spans, index);
  guint8 * code;

  code = self->payload +
      self->header->sections[GUM_CACHE_IMAGE_SECTION_CODE].offset +
      span->code_offset;

  memcpy (code, self->templates.helpers_code.data,
      self->templates.helpers_code.length);
  memcpy (code + self->invalidator_literal, &self->invalidator_literal_value,
      sizeof (self->invalidator_literal_value));
  gum_cache_image_builder_add_slot (self, index,
      self->invalidator_literal_kind, self->libgum_unit,
      span->code_offset + self->invalidator_literal);
}

static void
gum_cache_image_builder_emit_far_link_stubs (GumCacheImageBuilder * self)
{
  const GumCacheImageFarTarget * targets = self->far_targets.data;
  guint8 * code;
  guint i;

  code = self->payload +
      self->header->sections[GUM_CACHE_IMAGE_SECTION_CODE].offset;

  for (i = 0; i != self->far_targets.length; i++)
  {
    const GumCacheImageFarTarget * target = &targets[i];
    const guint32 block = gum_cache_image_far_target_get_block (target->key);
    GumCacheSlot value;

    if (!gum_cache_image_far_target_is_new (target))
      continue;

    _gum_cache_image_put_far_link_stub (&self->templates,
        code + target->offset, target->offset, target->literal,
        target->mode);

    value = ((GumCacheSlot) block * sizeof (GumExecBlock)) +
        G_STRUCT_OFFSET (GumExecBlock, code_start);
    memcpy (code + target->literal, &value, sizeof (value));
    gum_cache_image_builder_add_slot (self,
        gum_cache_image_far_target_get_span (target->key),
        GUM_CACHE_SLOT_KIND (GUM_CACHED_FIXUP_TARGET_BLOCK,
          GUM_CACHED_FIXUP_FORM_SLOT),
        gum_cache_image_builder_find_data_group (self, block),
        target->literal);
  }
}

static void
gum_cache_image_builder_emit_block (GumCacheImageBuilder * self,
                                    const GumCacheImagePlan * plan)
{
  const GumCachedBlock * cached = &plan->cached;
  const GumCachedBlockHeader * header = cached->header;
  const GumCacheImageSection * sections = self->header->sections;
  guint8 * code;
  guint32 positions[GUM_N_CODE_PARTS];
  GumCacheImageBlock * entry;
  guint i;

  code = self->payload + sections[GUM_CACHE_IMAGE_SECTION_CODE].offset;
  gum_cache_image_builder_locate_parts (self, plan, positions);

  memcpy (code + positions[GUM_CODE_PART_FAST], cached->code,
      header->code_size);
  memcpy (code + positions[GUM_CODE_PART_FAST] + header->code_size,
      cached->real_code, header->real_size);
  memcpy (code + positions[GUM_CODE_PART_SLOW], cached->slow_code,
      header->slow_size);
  memcpy (code + positions[GUM_CODE_PART_POOL], cached->pool,
      header->pool_size);

  gum_cache_image_builder_write_trampoline (self, plan, positions);

  for (i = 0; i != header->n_fixups; i++)
  {
    const GumCachedFixup * fixup = &cached->fixups[i];

    if (!_gum_cached_fixup_is_slot (fixup))
    {
      gum_cache_image_builder_relocate (self, plan, positions, fixup,
          code + positions[fixup->part] + fixup->offset);
    }
    else if (_gum_cached_block_owns_slot (cached, i))
    {
      gum_cache_image_builder_fill_slot (self, plan, positions, fixup);
    }
  }

  entry = (GumCacheImageBlock *)
      (self->payload + sections[GUM_CACHE_IMAGE_SECTION_BLOCKS].offset) +
      plan->index;
  entry->real_offset = plan->real_offset;
  entry->call_target_offset = header->call_target_offset;
  entry->unit_mask = plan->unit_mask;
  entry->region_mask = plan->region_mask;
  entry->real_size = header->real_size;
  entry->code_offset = positions[GUM_CODE_PART_FAST];
  entry->code_size = header->code_size;
  entry->slow_offset = positions[GUM_CODE_PART_SLOW];
  entry->slow_size = header->slow_size;
  entry->last_callout_offset =
      (header->last_callout_offset != GUM_CACHED_BLOCK_NO_CALLOUT)
      ? positions[GUM_CODE_PART_POOL] + header->last_callout_offset
      : GUM_CACHED_BLOCK_NO_CALLOUT;
  entry->first_ic_table = self->ic_table_cursor;
  entry->n_ic_tables = header->n_ic_tables;
  entry->flags = header->flags;
  entry->call_target_unit =
      ((header->flags & GUM_CACHED_BLOCK_CALL_CHECKED) != 0)
      ? plan->units[header->call_target_unit]
      : 0;
  entry->first_excluded_call = self->excluded_call_cursor;
  entry->n_excluded_calls = header->n_excluded_calls;
  entry->cache_data_offset = self->cache_data_cursor;
  entry->cache_data_size = header->cache_data_size;

  memcpy ((GumCachedExcludedCall *) (self->payload +
        sections[GUM_CACHE_IMAGE_SECTION_EXCLUDED_CALLS].offset) +
      self->excluded_call_cursor,
      cached->excluded_calls,
      header->n_excluded_calls * sizeof (GumCachedExcludedCall));
  memcpy (self->payload + sections[GUM_CACHE_IMAGE_SECTION_CACHE_DATA].offset +
      self->cache_data_cursor, cached->cache_data, header->cache_data_size);

  self->ic_table_cursor += header->n_ic_tables;
  self->excluded_call_cursor += header->n_excluded_calls;
  self->cache_data_cursor += GUM_ALIGN_SIZE (header->cache_data_size, 8);

  _gum_stalker_cache_image_add_manifest_entry (self->image, plan->real_offset,
      plan->checksum, FALSE);
}

static void
gum_cache_image_builder_write_trampoline (GumCacheImageBuilder * self,
                                          const GumCacheImagePlan * plan,
                                          const guint32 * positions)
{
  guint8 * code;
  guint32 trampoline, literal;
  GumCacheSlot value;

  code = self->payload +
      self->header->sections[GUM_CACHE_IMAGE_SECTION_CODE].offset;
  trampoline = positions[GUM_CODE_PART_FAST] - GUM_STALKER_TRAMPOLINE_SIZE;
  literal = positions[GUM_CODE_PART_POOL] - GUM_CACHE_SLOT_SIZE;

  _gum_cache_image_put_trampoline (&self->templates, code + trampoline,
      trampoline, literal,
      gum_cache_image_builder_locate_helpers (self, plan->span),
      _gum_cached_block_flags_to_mode (plan->cached.header->flags));

  value = (GumCacheSlot) plan->index * sizeof (GumExecBlock);
  memcpy (code + literal, &value, sizeof (value));
  gum_cache_image_builder_add_slot (self, plan->span,
      GUM_CACHE_SLOT_KIND (GUM_CACHED_FIXUP_TARGET_BLOCK,
        GUM_CACHED_FIXUP_FORM_SLOT),
      plan->data_group, literal);
}

static void
gum_cache_image_builder_fill_slot (GumCacheImageBuilder * self,
                                   const GumCacheImagePlan * plan,
                                   const guint32 * positions,
                                   const GumCachedFixup * fixup)
{
  guint8 * code;
  guint32 location;
  GumCacheSlot value;

  code = self->payload +
      self->header->sections[GUM_CACHE_IMAGE_SECTION_CODE].offset;
  location = positions[fixup->part] + fixup->offset;

  switch (fixup->target)
  {
    case GUM_CACHED_FIXUP_TARGET_BLOCK:
      value = ((GumCacheSlot) plan->index * sizeof (GumExecBlock)) +
          fixup->value;
      break;
    case GUM_CACHED_FIXUP_TARGET_IC:
      value = ((GumCacheSlot) (self->ic_table_cursor + fixup->arg) *
          self->ic_size) + fixup->value;
      break;
    case GUM_CACHED_FIXUP_TARGET_CODE:
      value = positions[fixup->arg] + fixup->value;
      break;
    case GUM_CACHED_FIXUP_TARGET_HELPER:
      value = gum_cache_image_builder_locate_helper (self, plan->span,
          fixup->arg);
      break;
    case GUM_CACHED_FIXUP_TARGET_IMAGE:
    case GUM_CACHED_FIXUP_TARGET_REGION:
      value = fixup->value;
      break;
    default:
      value = 0;
      break;
  }

  memcpy (code + location, &value, sizeof (value));
  gum_cache_image_builder_add_slot (self, plan->span,
      _gum_cached_fixup_get_slot_kind (fixup),
      gum_cache_image_plan_map_arg (plan, fixup), location);
}

static void
gum_cache_image_builder_bake_links (GumCacheImageBuilder * self)
{
  guint8 * code;
  GumCacheImageLink * links;
  guint n, i;

  code = self->payload +
      self->header->sections[GUM_CACHE_IMAGE_SECTION_CODE].offset;
  links = (GumCacheImageLink *) (self->payload +
      self->header->sections[GUM_CACHE_IMAGE_SECTION_LINKS].offset);
  n = self->links.length;

  for (i = 0; i != n; i++)
  {
    GumCacheImageLink * link = &links[i];
    guint32 * field;
    guint32 linked;

    if (link->source < self->n_base_blocks)
      continue;

    field = (guint32 *) (code + link->field);
    linked = link->original;
    link->original = *field;
    *field = linked;
  }
}

static void
gum_cache_image_builder_emit_late_link_stubs (GumCacheImageBuilder * self)
{
  const GumCacheImageLateLinkStub * stubs = self->late_link_stubs.data;
  guint8 * code;
  guint i;

  code = self->payload +
      self->header->sections[GUM_CACHE_IMAGE_SECTION_CODE].offset;

  for (i = 0; i != self->late_link_stubs.length; i++)
  {
    const GumCacheImageLateLinkStub * stub = &stubs[i];
    guint32 * field = (guint32 *) (code + stub->field);

    _gum_cache_image_put_late_link_stub (&self->templates, code + stub->stub,
        stub->stub, stub->cell, _gum_stalker_decode_jump (*field, stub->field));

    *field = _gum_stalker_encode_jump (stub->field, stub->stub);
  }
}

static void
gum_cache_image_builder_describe (GumCacheImageBuilder * self)
{
  static const gchar * section_names[GUM_CACHE_IMAGE_SECTION_CODE] = {
    "blocks",
    "lookup",
    "spans",
    "data_groups",
    "chunks",
    "units",
    "region_names",
    "region_extents",
    "excluded_calls",
    "links",
    "late_links",
    "link_stubs",
    "data_runs",
    "cache_data",
    "slot_groups",
    "slots",
  };
  const GumCacheImageHeader * header = self->header;
  const GumCacheImageSection * sections = header->sections;
  const GumCacheImageSection * code = &sections[GUM_CACHE_IMAGE_SECTION_CODE];
  const GumCacheImageSpan * spans = self->spans.data;
  const GumCacheImageFarTarget * targets = self->far_targets.data;
  const GumCacheImageDataRun * runs = self->data_runs.data;
  const GumCacheImageBlock * blocks;
  GumStalkerCacheImage * image = self->image;
  guint i, j;

  image->cpu_type = GUM_STALKER_CPU_TYPE;
  image->code.offset = code->offset;
  image->code.size = code->size;

  gum_metal_array_ensure_capacity (&image->function_starts,
      (self->spans.length * GUM_STALKER_N_HELPERS) + (2 * self->n_blocks) +
      self->n_link_stubs);
  gum_metal_array_ensure_capacity (&image->data_in_code,
      self->data_runs.length + self->n_blocks);
  gum_metal_array_ensure_capacity (&image->thumb_code, 2 * self->n_blocks);

  _gum_stalker_cache_image_add_table (image, "header", 0,
      sizeof (GumCacheImageHeader));
  for (i = 0; i != GUM_CACHE_IMAGE_SECTION_CODE; i++)
  {
    _gum_stalker_cache_image_add_table (image, section_names[i],
        sections[i].offset, sections[i].size);
  }

  for (i = 0; i != self->spans.length; i++)
  {
    const guint32 span_start = code->offset + spans[i].code_offset;

    for (j = 0; j != GUM_STALKER_N_HELPERS; j++)
    {
      _gum_stalker_cache_image_add_function_start (image,
          span_start + header->helpers[j]);
    }
  }

  for (i = 0; i != self->far_targets.length; i++)
  {
    if (targets[i].offset == G_MAXUINT32)
      continue;

    _gum_stalker_cache_image_add_function_start (image,
        code->offset + targets[i].offset);
  }

  for (i = 0; i != self->data_runs.length; i++)
  {
    _gum_stalker_cache_image_add_data_in_code (image,
        GUM_STALKER_CACHE_IMAGE_DATA_LITERAL_POOL,
        code->offset + runs[i].offset, runs[i].size);
  }

  blocks = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_BLOCKS);
  for (i = 0; i != self->n_blocks; i++)
  {
    const GumCacheImageBlock * block = &blocks[i];

    _gum_stalker_cache_image_add_function_start (image,
        code->offset + block->code_offset);
    _gum_stalker_cache_image_add_data_in_code (image,
        GUM_STALKER_CACHE_IMAGE_DATA_CODE_SNAPSHOT,
        code->offset + block->code_offset + block->code_size,
        GUM_ALIGN_SIZE (block->real_size, GUM_STALKER_CODE_ALIGNMENT));
    if (block->slow_size != 0)
    {
      _gum_stalker_cache_image_add_function_start (image,
          code->offset + block->slow_offset);
    }

    if ((block->flags & GUM_CACHED_BLOCK_THUMB) != 0)
    {
      _gum_stalker_cache_image_add_thumb_code (image,
          code->offset + block->code_offset - GUM_STALKER_TRAMPOLINE_SIZE,
          GUM_STALKER_TRAMPOLINE_SIZE + block->code_size);
      _gum_stalker_cache_image_add_thumb_code (image,
          code->offset + block->slow_offset, block->slow_size);
    }
  }
}

static guint64
gum_cache_image_far_target_make (guint span,
                                 guint32 block)
{
  return ((guint64) span << 32) | block;
}

static guint
gum_cache_image_far_target_get_span (guint64 target)
{
  return target >> 32;
}

static gboolean
gum_cache_image_far_target_is_new (const GumCacheImageFarTarget * self)
{
  return self->offset != G_MAXUINT32 &&
      (self->flags & GUM_FAR_TARGET_EXISTING) == 0;
}

static guint32
gum_cache_image_far_target_get_block (guint64 target)
{
  return target & G_MAXUINT32;
}

static const guint8 *
gum_cache_image_plan_get_source (const GumCacheImagePlan * self,
                                 GumCodePart part)
{
  switch (part)
  {
    case GUM_CODE_PART_FAST:
      return self->cached.code;
    case GUM_CODE_PART_SLOW:
      return self->cached.slow_code;
    default:
      return self->cached.pool;
  }
}

static guint
gum_cache_image_plan_map_arg (const GumCacheImagePlan * self,
                              const GumCachedFixup * fixup)
{
  switch (fixup->target)
  {
    case GUM_CACHED_FIXUP_TARGET_BLOCK:
    case GUM_CACHED_FIXUP_TARGET_IC:
      return self->data_group;
    case GUM_CACHED_FIXUP_TARGET_IMAGE:
      return self->units[fixup->arg];
    case GUM_CACHED_FIXUP_TARGET_REGION:
      return self->regions[fixup->arg];
    default:
      return 0;
  }
}

#endif

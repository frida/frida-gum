/*
 * Copyright (C) 2014-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumcodestore-priv.h"

#include "gummemory-priv.h"

#include <string.h>

#ifdef GUM_HAVE_STALKER_CACHE

struct _GumStoreImageDataGroup
{
  guint32 first_block;
  guint32 first_ic_table;
  GumExecBlock * exec_blocks;
  guint8 * ic_tables;
};

static gboolean gum_store_image_can_place (GumCodeStore * store,
    const GumCacheImageHeader * header);
static guint64 gum_store_image_measure_data_group (GumCodeStore * store,
    const GumCacheImageDataGroup * entry);
static void gum_store_image_resolve_units (GumStoreImage * self,
    GumStalkerCache * cache, const GumCacheImageHeader * header);
static void gum_store_image_resolve_regions (GumStoreImage * self,
    GumCodeStore * store, const GumCacheImageHeader * header);
static void gum_store_image_place_data_group (GumCodeStore * store,
    const GumCacheImageDataGroup * entry, GumStoreImageDataGroup * group);
static GumStoreRange * gum_store_image_find_range (GumCodeStore * store,
    gsize code_size, gsize data_size);
static gboolean gum_store_image_map_spans (GumStoreImage * self,
    GumCodeStore * store, const GumCacheImageHeader * header,
    const GumCacheImageSpan * entries);
static gboolean gum_store_image_code_holds_slots (void);
static guint8 * gum_store_image_map_span (GumStoreImage * self,
    GumCodeStore * store, const GumCacheImageHeader * header,
    const GumCacheImageSpan * entry, GumStalkerCacheView * view);
static gboolean gum_store_image_protect_span (guint8 * code,
    const GumCacheImageHeader * header, const GumCacheImageSpan * entry);
static void gum_store_image_unmap_span (guint8 * code, gsize size,
    const GumStalkerCacheView * view);
static void gum_store_image_add_view_range (GumCodeStore * store, guint8 * code,
    gsize size, const GumStalkerCacheView * view);
static void gum_store_image_place_span (GumStoreImage * self,
    GumCodeStore * store, const GumCacheImageHeader * header,
    const GumCacheImageSpan * entry, GumStoreImageSpan * span);
static void gum_store_image_unlink (GumStoreImage * self,
    const GumCacheImageHeader * header);
static void gum_store_image_apply_slots (GumStoreImage * self,
    GumCodeStore * store, const GumCacheImageHeader * header);
static gboolean gum_store_image_resolve_slot_base (GumStoreImage * self,
    GumCodeStore * store, const GumCacheImageSlotGroup * group,
    GumAddress * base);
static void gum_store_image_prepare_blocks (GumStoreImage * self,
    GumExecCtx * ctx, gconstpointer requested_address);
static GumStoreImageDataGroup * gum_store_image_find_data_group (
    GumStoreImage * self, guint index);
static GumStoreImageSpan * gum_store_image_find_span (GumStoreImage * self,
    guint32 code_offset);
static void gum_store_image_prepare_block (GumStoreImage * self,
    GumStoreImageSpan * span, GumStoreImageDataGroup * data,
    const GumCacheImageBlock * entry, GumExecBlock * block,
    GumCodeStore * store, gpointer real_address);
static gboolean gum_store_image_block_is_valid (GumStoreImage * self,
    GumStoreImageSpan * span, const GumCacheImageBlock * entry,
    GumCodeStore * store, gpointer real_address);
static guint8 gum_store_image_block_flags_for_restore_result (
    GumStalkerRestoreResult result);
static void gum_store_image_activate_block (GumStoreImage * self, guint index,
    GumCodeStore * store);
static void gum_store_image_divert_failed_blocks (GumStoreImage * self,
    GumCodeStore * store);
static gconstpointer gum_store_image_find_diversion (GumStoreImage * self,
    guint index);
static gboolean gum_store_image_find_replacement (GumStoreImage * self,
    guint index, guint * replacement);
static void gum_store_image_route_activation_targets (GumStoreImage * self,
    GumCodeStore * store);
static void gum_store_image_apply_late_links (GumStoreImage * self,
    const GumCacheImageHeader * header);
static void gum_store_image_publish_branch_targets (GumStoreImage * self,
    GumCodeStore * store);
static void gum_store_image_publish_branch_target (GumStoreImage * self,
    guint index, GumCodeStore * store);
static void gum_store_image_invalidate_units (GumStoreImage * self,
    guint64 unit_mask);
static gboolean gum_store_image_retire_block (GumStoreImage * self, guint index,
    GumExecCtx * ctx);
static void gum_store_image_admit_block (GumStoreImage * self, guint index,
    GumCodeStore * store);
static guint gum_store_image_find_first_late_link (GumStoreImage * self,
    guint source);
static guint gum_store_image_find_first_link (GumStoreImage * self,
    guint source);
static void gum_store_image_mark_exclusive_successor (GumStoreImage * self,
    guint index, guint depth);
static guint gum_store_image_follow_diversion (GumStoreImage * self,
    guint index);
static void gum_store_image_span_init (GumStoreImageSpan * self,
    GumCodeStore * store, const GumCacheImageHeader * header,
    const GumCacheImageSpan * entry, guint8 * code, gssize writable_delta,
    gboolean is_mapped);

void
_gum_store_image_load (GumStoreImage * self,
                       GumCodeStore * store,
                       GumExecCtx * ctx,
                       gconstpointer requested_address)
{
  GumStalker * stalker = store->stalker;
  const GumCacheImageHeader * header;
  gboolean intact;
  const GumCacheImageDataGroup * group_entries;
  const GumCacheImageSpan * span_entries;
  guint i;

  if (!_gum_stalker_cache_map_image (store->cache, store->cache_recipe,
      self->unit, &self->file))
  {
    return;
  }

  header = self->file.data;
  intact = _gum_cache_image_header_is_valid (header, self->file.size);
  if (!intact)
  {
    _gum_stalker_cache_reject_image (store->cache, store->cache_recipe,
        self->unit);
  }

  if (!intact || !gum_store_image_can_place (store, header))
  {
    _gum_stalker_cache_record_release (&self->file);
    self->file.blob = NULL;
    return;
  }

  self->unit_base = self->unit->base;

  self->blocks =
      _gum_cache_image_section_data (header, GUM_CACHE_IMAGE_SECTION_BLOCKS);
  self->n_blocks = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_BLOCKS, sizeof (GumCacheImageBlock));
  self->lookup =
      _gum_cache_image_section_data (header, GUM_CACHE_IMAGE_SECTION_LOOKUP);
  self->n_lookup_entries = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_LOOKUP, sizeof (GumCacheImageLookupEntry));
  self->excluded_calls = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_EXCLUDED_CALLS);
  self->cache_data = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_CACHE_DATA);

  gum_store_image_resolve_units (self, store->cache, header);
  gum_store_image_resolve_regions (self, store, header);

  group_entries = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_DATA_GROUPS);
  self->n_data_groups = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_DATA_GROUPS, sizeof (GumCacheImageDataGroup));
  self->data_groups = gum_internal_calloc (self->n_data_groups,
      sizeof (GumStoreImageDataGroup));
  for (i = 0; i != self->n_data_groups; i++)
  {
    gum_store_image_place_data_group (store, &group_entries[i],
        &self->data_groups[i]);
  }

  self->writable_code = !_gum_exec_ctx_may_link_image (ctx);

  span_entries =
      _gum_cache_image_section_data (header, GUM_CACHE_IMAGE_SECTION_SPANS);
  self->n_spans = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_SPANS, sizeof (GumCacheImageSpan));
  self->spans = gum_internal_calloc (self->n_spans,
      sizeof (GumStoreImageSpan));
  if (!gum_store_image_map_spans (self, store, header, span_entries))
  {
    for (i = 0; i != self->n_spans; i++)
    {
      gum_store_image_place_span (self, store, header, &span_entries[i],
          &self->spans[i]);
    }
  }

  if (self->writable_code)
    gum_store_image_unlink (self, header);
  gum_store_image_apply_slots (self, store, header);

  self->block_flags = gum_internal_calloc (self->n_blocks, sizeof (guint8));
  gum_store_image_prepare_blocks (self, ctx, requested_address);
  gum_store_image_divert_failed_blocks (self, store);
  gum_store_image_route_activation_targets (self, store);

  if (!self->writable_code)
    gum_store_image_apply_late_links (self, header);

  for (i = 0; i != self->n_spans; i++)
  {
    const GumStoreImageSpan * span = &self->spans[i];

    if (span->code_slab.slab.is_mapped)
      continue;

    _gum_stalker_seal_code (stalker, span->code, span->size);
    _gum_stalker_freeze (stalker, span->code, span->size);
  }

  if ((store->key.sink_mask & GUM_COMPILE) == 0)
    gum_store_image_publish_branch_targets (self, store);
}

static gboolean
gum_store_image_can_place (GumCodeStore * store,
                           const GumCacheImageHeader * header)
{
  GumStalker * stalker = store->stalker;
  GumStoreRange * range = store->range;
  const GumCacheImageSpan * spans;
  const GumCacheImageDataGroup * groups;
  guint n_spans, n_groups, i;

  spans = _gum_cache_image_section_data (header, GUM_CACHE_IMAGE_SECTION_SPANS);
  n_spans = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_SPANS, sizeof (GumCacheImageSpan));
  for (i = 0; i != n_spans; i++)
  {
    if (spans[i].code_size > range->code_size)
      return FALSE;
  }

  groups = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_DATA_GROUPS);
  n_groups = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_DATA_GROUPS, sizeof (GumCacheImageDataGroup));
  for (i = 0; i != n_groups; i++)
  {
    if (gum_store_image_measure_data_group (store, &groups[i]) >
        range->data_size - stalker->range_header_size)
    {
      return FALSE;
    }
  }

  return TRUE;
}

static guint64
gum_store_image_measure_data_group (GumCodeStore * store,
                                    const GumCacheImageDataGroup * entry)
{
  GumStalker * stalker = store->stalker;

  return GUM_ALIGN_UINT64 (
      ((guint64) entry->n_blocks * sizeof (GumExecBlock)) +
      ((guint64) entry->n_ic_tables * _gum_stalker_get_ic_entry_size (stalker)),
      stalker->page_size);
}

static void
gum_store_image_resolve_units (GumStoreImage * self,
                               GumStalkerCache * cache,
                               const GumCacheImageHeader * header)
{
  const guint8 * ids;
  guint n_units, i;

  ids = _gum_cache_image_section_data (header, GUM_CACHE_IMAGE_SECTION_UNITS);
  n_units = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_UNITS, GUM_STALKER_CACHE_UNIT_ID_SIZE);

  self->unit_ids = ids;
  self->n_units = n_units;
  self->unit_generation = _gum_stalker_cache_get_unit_generation (cache);
  self->unresolved_units = G_MAXUINT64;

  for (i = 0; i != n_units; i++)
  {
    const GumStalkerCacheUnit * unit;

    unit = _gum_stalker_cache_resolve_unit (cache, self->unit,
        ids + (i * GUM_STALKER_CACHE_UNIT_ID_SIZE));
    if (unit == NULL)
      continue;

    self->units[i] = unit;
    self->unit_bases[i] = unit->base;
    self->unresolved_units &= ~(G_GUINT64_CONSTANT (1) << i);
  }
}

static void
gum_store_image_resolve_regions (GumStoreImage * self,
                                 GumCodeStore * store,
                                 const GumCacheImageHeader * header)
{
  const gchar * name, * end;
  const guint64 * extents;
  guint i;

  name = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_REGION_NAMES);
  end = name + header->sections[GUM_CACHE_IMAGE_SECTION_REGION_NAMES].size;
  extents = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_REGION_EXTENTS);

  self->unresolved_regions = G_MAXUINT64;

  for (i = 0; name != end; i++)
  {
    guint j;

    for (j = 0; j != store->key.n_cache_regions; j++)
    {
      const GumStalkerCacheRegion * region = &store->key.cache_regions[j];

      if (strcmp (region->name, name) == 0 &&
          extents[i] <= region->range.size)
      {
        self->regions[i] = region;
        self->unresolved_regions &= ~(G_GUINT64_CONSTANT (1) << i);
        break;
      }
    }

    name += strlen (name) + 1;
  }
}

static void
gum_store_image_place_data_group (GumCodeStore * store,
                                  const GumCacheImageDataGroup * entry,
                                  GumStoreImageDataGroup * group)
{
  gsize size;
  guint8 * data;

  size = (gsize) gum_store_image_measure_data_group (store, entry);
  data = _gum_store_range_take_data (
      gum_store_image_find_range (store, 0, size), size);
  memset (data, 0, size);

  group->first_block = entry->first_block;
  group->first_ic_table = entry->first_ic_table;
  group->exec_blocks = (GumExecBlock *) data;
  group->ic_tables = data + (entry->n_blocks * sizeof (GumExecBlock));
#ifdef GUM_HAVE_VACANT_IC_ENTRY
  _gum_code_store_vacate_ic_slots ((GumIcEntry **) group->ic_tables,
      (gsize) entry->n_ic_tables * store->stalker->ic_entries);
#endif
}

static GumStoreRange *
gum_store_image_find_range (GumCodeStore * store,
                            gsize code_size,
                            gsize data_size)
{
  GumStoreRange * current = store->range;
  GumStoreRange * range;

  for (range = current; range != NULL; range = range->next)
  {
    if (range->code_size - range->code_used >= code_size &&
        range->data_size - range->data_used >= data_size)
    {
      return range;
    }
  }

  range = _gum_store_range_new (store->stalker, current->code_size);
  range->next = current->next;
  g_atomic_pointer_set (&current->next, range);

  return range;
}

static gboolean
gum_store_image_map_spans (GumStoreImage * self,
                           GumCodeStore * store,
                           const GumCacheImageHeader * header,
                           const GumCacheImageSpan * entries)
{
  GumStalker * stalker = store->stalker;
  guint8 ** codes;
  GumStalkerCacheView * views;
  gboolean mapped;
  guint i;

  if (gum_store_image_code_holds_slots () ||
      self->writable_code ||
      stalker->cache_load_mode != GUM_STALKER_CACHE_LOAD_AUTOMATIC ||
      GUM_CACHE_IMAGE_PAGE_SIZE % stalker->page_size != 0)
  {
    return FALSE;
  }

  codes = gum_internal_calloc (self->n_spans, sizeof (guint8 *));
  views = gum_internal_calloc (self->n_spans, sizeof (GumStalkerCacheView));

  for (i = 0; i != self->n_spans; i++)
  {
    codes[i] = gum_store_image_map_span (self, store, header,
        &entries[i], &views[i]);
    if (codes[i] == NULL)
      break;
  }

  mapped = i == self->n_spans;
  if (mapped)
  {
    for (i = 0; i != self->n_spans; i++)
    {
      if (views[i].base != NULL)
      {
        gum_store_image_add_view_range (store, codes[i], entries[i].code_size,
            &views[i]);
      }
      gum_store_image_span_init (&self->spans[i], store, header, &entries[i],
          codes[i], 0, TRUE);
    }
  }
  else
  {
    while (i != 0)
    {
      i--;
      gum_store_image_unmap_span (codes[i], entries[i].code_size, &views[i]);
    }
  }

  gum_internal_free (views);
  gum_internal_free (codes);

  return mapped;
}

static gboolean
gum_store_image_code_holds_slots (void)
{
#ifdef GUM_HAVE_SLOTS_IN_CODE
  return TRUE;
#else
  return FALSE;
#endif
}

static guint8 *
gum_store_image_map_span (GumStoreImage * self,
                          GumCodeStore * store,
                          const GumCacheImageHeader * header,
                          const GumCacheImageSpan * entry,
                          GumStalkerCacheView * view)
{
  GumStoreRange * range;
  guint8 * code;

  range = gum_store_image_find_range (store, entry->code_size, 0);

  code = _gum_stalker_cache_record_map_private (&self->file,
      (const guint8 *) _gum_cache_image_section_data (header,
        GUM_CACHE_IMAGE_SECTION_CODE) + entry->code_offset,
      entry->code_size, range->base + range->code_used, view);
  if (code == NULL)
    return NULL;

  if (view->base == NULL)
    range->code_used += entry->code_size;

  if (!gum_store_image_protect_span (code, header, entry))
  {
    gum_store_image_unmap_span (code, entry->code_size, view);
    return NULL;
  }

  return code;
}

static gboolean
gum_store_image_protect_span (guint8 * code,
                              const GumCacheImageHeader * header,
                              const GumCacheImageSpan * entry)
{
  const GumCacheImageDataRun * runs;
  guint32 cursor;
  guint i;

  runs = (const GumCacheImageDataRun *) _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_DATA_RUNS) + entry->first_data_run;
  cursor = 0;
  for (i = 0; i <= entry->n_data_runs; i++)
  {
    guint32 run_start, run_end;

    if (i != entry->n_data_runs)
    {
      run_start = runs[i].offset - entry->code_offset;
      run_end = run_start + runs[i].size;
    }
    else
    {
      run_start = entry->code_size;
      run_end = entry->code_size;
    }

    if ((run_start != cursor && !_gum_stalker_cache_fs_protect (code + cursor,
          run_start - cursor, GUM_STALKER_CACHE_FS_CODE)) ||
        (run_end != run_start && !_gum_stalker_cache_fs_protect (
          code + run_start, run_end - run_start, GUM_STALKER_CACHE_FS_DATA)))
    {
      return FALSE;
    }

    cursor = run_end;
  }

  return TRUE;
}

static void
gum_store_image_unmap_span (guint8 * code,
                            gsize size,
                            const GumStalkerCacheView * view)
{
  if (view->base != NULL)
    _gum_stalker_cache_fs_unmap (view->base, view->size);
  else
    gum_memory_decommit (code, size);
}

static void
gum_store_image_add_view_range (GumCodeStore * store,
                                guint8 * code,
                                gsize size,
                                const GumStalkerCacheView * view)
{
  GumStoreRange * head = store->range;
  GumStoreRange * range;

  range = gum_internal_calloc (1, sizeof (GumStoreRange));
  range->base = code;
  range->code_size = size;
  range->code_prot = GUM_PAGE_RX;
  range->code_used = size;
  range->view = *view;
  range->next = head->next;
  g_atomic_pointer_set (&head->next, range);
}

static void
gum_store_image_place_span (GumStoreImage * self,
                            GumCodeStore * store,
                            const GumCacheImageHeader * header,
                            const GumCacheImageSpan * entry,
                            GumStoreImageSpan * span)
{
  GumStoreRange * range;
  guint8 * code;

  range = gum_store_image_find_range (store, entry->code_size, 0);

  code = _gum_store_range_take_code (range, entry->code_size);

  memcpy (code + range->writable_delta,
      (const guint8 *) _gum_cache_image_section_data (header,
        GUM_CACHE_IMAGE_SECTION_CODE) + entry->code_offset,
      entry->code_size);

  gum_store_image_span_init (span, store, header, entry, code,
      range->writable_delta, FALSE);
}

static void
gum_store_image_unlink (GumStoreImage * self,
                        const GumCacheImageHeader * header)
{
  const GumCacheImageLink * links;
  guint n_links, i;
  GumCodeWriteBatch batch;

  links = _gum_cache_image_section_data (header, GUM_CACHE_IMAGE_SECTION_LINKS);
  n_links = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_LINKS, sizeof (GumCacheImageLink));

  _gum_code_write_batch_init (&batch);

  for (i = 0; i != n_links; i++)
  {
    const GumCacheImageLink * link = &links[i];
    GumStoreImageSpan * span = gum_store_image_find_span (self, link->field);

    _gum_code_write_batch_write_code (&batch, &span->code_slab.slab,
        span->origin + link->field, link->original);
  }

  _gum_code_write_batch_finish (&batch);
}

static void
gum_store_image_apply_slots (GumStoreImage * self,
                             GumCodeStore * store,
                             const GumCacheImageHeader * header)
{
  const GumCacheImageSlotGroup * groups;
  guint n_groups, i;
  const guint32 * slots;

  groups = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_SLOT_GROUPS);
  n_groups = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_SLOT_GROUPS, sizeof (GumCacheImageSlotGroup));
  slots = _gum_cache_image_section_data (header, GUM_CACHE_IMAGE_SECTION_SLOTS);

  for (i = 0; i != n_groups; i++)
  {
    const GumCacheImageSlotGroup * group = &groups[i];
    GumStoreImageSpan * span = &self->spans[group->span];
    guint8 * code;
    GumAddress base;

    code = span->origin + span->code_slab.slab.writable_delta;

    if (gum_store_image_resolve_slot_base (self, store, group, &base))
    {
      gboolean is_signed;
      guint j;

      is_signed = GUM_CACHE_SLOT_KIND_IS_SIGNED (group->kind);

      for (j = 0; j != group->n_slots; j++)
      {
        GumCacheSlot * slot = (GumCacheSlot *) (code + slots[j]);
        GumCacheSlot value = *slot + base;

        *slot = is_signed ? gum_sign_code_address (value) : value;
      }
    }

    slots += group->n_slots;
  }
}

static gboolean
gum_store_image_resolve_slot_base (GumStoreImage * self,
                                   GumCodeStore * store,
                                   const GumCacheImageSlotGroup * group,
                                   GumAddress * base)
{
  const GumStoreImageDataGroup * data;

  switch (GUM_CACHE_SLOT_KIND_TARGET (group->kind))
  {
    case GUM_CACHED_FIXUP_TARGET_BLOCK:
      data = &self->data_groups[group->arg];
      *base = GUM_ADDRESS (data->exec_blocks) -
          ((GumAddress) data->first_block * sizeof (GumExecBlock));
      return TRUE;
    case GUM_CACHED_FIXUP_TARGET_IC:
      data = &self->data_groups[group->arg];
      *base = GUM_ADDRESS (data->ic_tables) -
          ((GumAddress) data->first_ic_table *
           _gum_stalker_get_ic_entry_size (store->stalker));
      return TRUE;
    case GUM_CACHED_FIXUP_TARGET_CODE:
      *base = GUM_ADDRESS (self->spans[group->span].origin);
      return TRUE;
    case GUM_CACHED_FIXUP_TARGET_IMAGE:
      if (((self->unresolved_units >> group->arg) & 1) != 0)
        return FALSE;
      *base = self->units[group->arg]->base;
      return TRUE;
    case GUM_CACHED_FIXUP_TARGET_REGION:
      if (((self->unresolved_regions >> group->arg) & 1) != 0)
        return FALSE;
      *base = self->regions[group->arg]->range.base_address;
      return TRUE;
    default:
      *base = GUM_ADDRESS (store->key.user_data);
      return TRUE;
  }
}

static void
gum_store_image_prepare_blocks (GumStoreImage * self,
                                GumExecCtx * ctx,
                                gconstpointer requested_address)
{
  GumCodeStore * store = ctx->store;
  GumStalkerCachedBlock * available_blocks;
  GumStalkerRestoreResult * results;
  guint n_available, i;
  const GumStalkerCachedBlock * requested_block;

  available_blocks =
      gum_internal_malloc (self->n_blocks * sizeof (GumStalkerCachedBlock));
  results =
      gum_internal_malloc (self->n_blocks * sizeof (GumStalkerRestoreResult));
  n_available = 0;
  requested_block = NULL;

  for (i = 0; i != self->n_blocks; i++)
  {
    const GumCacheImageBlock * entry = &self->blocks[i];
    GumStoreImageDataGroup * data;
    GumExecBlock * block;
    GumStoreImageSpan * span;
    gpointer real_address;

    data = gum_store_image_find_data_group (self, i);
    block = &data->exec_blocks[i - data->first_block];
    span = gum_store_image_find_span (self, entry->code_offset);
    real_address = GSIZE_TO_POINTER (self->unit_base + entry->real_offset);

    gum_store_image_prepare_block (self, span, data, entry, block, store,
        real_address);

    if ((entry->flags & GUM_CACHED_BLOCK_DEAD) != 0 ||
        !gum_store_image_block_is_valid (self, span, entry, store,
          real_address))
    {
      self->block_flags[i] = GUM_IMAGE_BLOCK_FAILED;
      continue;
    }

    _gum_exec_block_describe_cached (block,
        self->cache_data + entry->cache_data_offset, entry->cache_data_size,
        &available_blocks[n_available]);
    if (_gum_exec_block_get_real_address (block) == requested_address)
      requested_block = &available_blocks[n_available];
    results[n_available] = GUM_STALKER_RESTORE_ACCEPTED;
    n_available++;
  }

  _gum_exec_ctx_restore_blocks (ctx, available_blocks, n_available,
      requested_block, results);

  n_available = 0;
  for (i = 0; i != self->n_blocks; i++)
  {
    guint8 * flags = &self->block_flags[i];
    GumExecBlock * block;

    if (*flags == 0)
    {
      *flags = gum_store_image_block_flags_for_restore_result (
          results[n_available++]);
    }

    if (*flags == 0)
    {
      gum_store_image_activate_block (self, i, store);
      continue;
    }

    block = _gum_store_image_get_block (self, i);
    if ((*flags & GUM_IMAGE_BLOCK_DEFERRED) == 0)
      block->last_callout = NULL;
    block->invalidated = TRUE;
  }

  gum_internal_free (results);
  gum_internal_free (available_blocks);
}

static GumStoreImageDataGroup *
gum_store_image_find_data_group (GumStoreImage * self,
                                 guint index)
{
  guint i = self->n_data_groups - 1;

  while (index < self->data_groups[i].first_block)
    i--;

  return &self->data_groups[i];
}

static GumStoreImageSpan *
gum_store_image_find_span (GumStoreImage * self,
                           guint32 code_offset)
{
  guint i;

  for (i = self->n_spans - 1; i != 0; i--)
  {
    const GumStoreImageSpan * span = &self->spans[i];

    if (code_offset >= (guint32) (span->code - span->origin))
      break;
  }

  return &self->spans[i];
}

static void
gum_store_image_prepare_block (GumStoreImage * self,
                               GumStoreImageSpan * span,
                               GumStoreImageDataGroup * data,
                               const GumCacheImageBlock * entry,
                               GumExecBlock * block,
                               GumCodeStore * store,
                               gpointer real_address)
{
  GumStalker * stalker = store->stalker;

  block->next = NULL;
  block->store = store;
  block->code_slab = &span->code_slab;
  block->slow_slab = &span->slow_slab;
  block->storage_block = NULL;
  block->real_start = real_address;
  block->code_start = span->origin + entry->code_offset;
  block->slow_start = span->origin + entry->slow_offset;
  block->real_size = entry->real_size;
  block->code_size = entry->code_size;
  block->slow_size = entry->slow_size;
  block->capacity = entry->code_size +
      _gum_stalker_snapshot_space_needed_for (stalker, entry->real_size);
  block->last_callout =
      (entry->last_callout_offset != GUM_CACHED_BLOCK_NO_CALLOUT)
      ? (GumCalloutEntry *) (span->origin + entry->last_callout_offset)
      : NULL;
  block->flags = _gum_cached_block_flags_to_mode (entry->flags);
#ifdef GUM_HAVE_ENCODED_IC_ENTRIES
  _gum_exec_block_encode_ic_entry (block);
#endif
  block->recycle_count = 0;
  block->invalidated = FALSE;
  block->ic_entries = (entry->n_ic_tables != 0)
      ? (GumIcEntry **) (data->ic_tables +
          ((entry->first_ic_table - data->first_ic_table +
            entry->n_ic_tables - 1) *
           _gum_stalker_get_ic_entry_size (stalker)))
      : NULL;
}

static gboolean
gum_store_image_block_is_valid (GumStoreImage * self,
                                GumStoreImageSpan * span,
                                const GumCacheImageBlock * entry,
                                GumCodeStore * store,
                                gpointer real_address)
{
  GumStalker * stalker = store->stalker;
  const GumStalkerCacheUnit * unit = self->unit;

  if (!_gum_stalker_cache_unit_covers (unit, entry->real_offset,
        entry->real_size) ||
      (entry->unit_mask & self->unresolved_units) != 0 ||
      (entry->region_mask & self->unresolved_regions) != 0)
  {
    return FALSE;
  }

  gum_ensure_code_readable (real_address, stalker->page_size);
  if (memcmp (real_address,
      span->origin + entry->code_offset + entry->code_size,
      entry->real_size) != 0)
  {
    return FALSE;
  }

  if ((entry->flags & GUM_CACHED_BLOCK_CALL_CHECKED) != 0 &&
      !_gum_store_image_call_verdict_holds (store, entry->flags,
        self->units[entry->call_target_unit]->base +
        entry->call_target_offset))
  {
    return FALSE;
  }

  return !_gum_stalker_has_call_probes_at (stalker,
      GSIZE_TO_POINTER (_gum_stalker_encode_code_address (
        GUM_ADDRESS (real_address),
        _gum_cached_block_flags_to_mode (entry->flags))));
}

gboolean
_gum_store_image_call_verdict_holds (GumCodeStore * store,
                                     GumCachedBlockFlags flags,
                                     GumAddress target)
{
  gboolean was_excluded = (flags & GUM_CACHED_BLOCK_CALL_EXCLUDED) != 0;

  return _gum_code_store_is_excluding_call (store, GSIZE_TO_POINTER (target)) ==
      was_excluded;
}

static guint8
gum_store_image_block_flags_for_restore_result (GumStalkerRestoreResult result)
{
  if (result == GUM_STALKER_RESTORE_ACCEPTED)
    return 0;

  if (result == GUM_STALKER_RESTORE_REJECTED)
    return GUM_IMAGE_BLOCK_FAILED | GUM_IMAGE_BLOCK_REJECTED;

  return GUM_IMAGE_BLOCK_FAILED | GUM_IMAGE_BLOCK_DEFERRED;
}

static void
gum_store_image_activate_block (GumStoreImage * self,
                                guint index,
                                GumCodeStore * store)
{
  const GumCacheImageBlock * entry = &self->blocks[index];
  GumExecBlock * block = _gum_store_image_get_block (self, index);

  block->recycle_count = MAX (store->stalker->trust_threshold, 0);

  _gum_exec_block_restore_excluded_calls (block,
      self->excluded_calls + entry->first_excluded_call,
      entry->n_excluded_calls);
}

GumExecBlock *
_gum_store_image_get_block (GumStoreImage * self,
                            guint index)
{
  GumStoreImageDataGroup * data = gum_store_image_find_data_group (self, index);

  return &data->exec_blocks[index - data->first_block];
}

static void
gum_store_image_divert_failed_blocks (GumStoreImage * self,
                                      GumCodeStore * store)
{
  GumCodeWriteBatch batch;
  guint i;

  _gum_code_write_batch_init (&batch);

  for (i = 0; i != self->n_blocks; i++)
  {
    if ((self->block_flags[i] & GUM_IMAGE_BLOCK_FAILED) == 0)
      continue;

    _gum_exec_block_route_entry (_gum_store_image_get_block (self, i),
        gum_store_image_find_diversion (self, i), GUM_FIELD_WRITE_DIRECT,
        &batch);
  }

  _gum_code_write_batch_finish (&batch);
}

static gconstpointer
gum_store_image_find_diversion (GumStoreImage * self,
                                guint index)
{
  guint replacement;

  if (!gum_store_image_find_replacement (self, index, &replacement))
    return _gum_exec_block_get_trampoline (_gum_store_image_get_block (self,
        index));

  return _gum_exec_block_get_body (
      _gum_store_image_get_block (self, replacement));
}

static gboolean
gum_store_image_find_replacement (GumStoreImage * self,
                                  guint index,
                                  guint * replacement)
{
  return (self->blocks[index].flags & GUM_CACHED_BLOCK_DEAD) != 0 &&
      (self->block_flags[index] & GUM_IMAGE_BLOCK_FAILED) != 0 &&
      _gum_store_image_find_block (self, self->blocks[index].real_offset,
        replacement) &&
      (self->block_flags[*replacement] &
        (GUM_IMAGE_BLOCK_FAILED | GUM_IMAGE_BLOCK_DEFERRED)) !=
        GUM_IMAGE_BLOCK_FAILED;
}

gboolean
_gum_store_image_find_code (GumStoreImage * self,
                            GumAddress offset,
                            guint * index)
{
  GumExecBlockFlags mode;
  guint64 real_offset;

  real_offset = _gum_stalker_decode_code_address (offset, &mode);

  return _gum_store_image_find_block (self, real_offset, index) &&
      _gum_cached_block_flags_to_mode (self->blocks[*index].flags) == mode;
}

gboolean
_gum_store_image_find_block (GumStoreImage * self,
                             guint64 real_offset,
                             guint * index)
{
  guint low, high;

  low = 0;
  high = self->n_lookup_entries;

  while (low != high)
  {
    guint mid = low + ((high - low) / 2);
    const GumCacheImageLookupEntry * entry = &self->lookup[mid];

    if (entry->real_offset == real_offset)
    {
      *index = entry->block;
      return TRUE;
    }

    if (entry->real_offset < real_offset)
      low = mid + 1;
    else
      high = mid;
  }

  return FALSE;
}

static void
gum_store_image_route_activation_targets (GumStoreImage * self,
                                          GumCodeStore * store)
{
  GumMetalArray * activations = &store->pending_activations;
  GumCodeWriteBatch batch;
  guint i;

  _gum_code_write_batch_init (&batch);

  for (i = 0; i != activations->length; i++)
  {
    const GumPendingActivation * activation =
        gum_metal_array_element_at (activations, i);
    guint index;
    GumExecBlock * block;

    if (!_gum_store_image_find_code (self,
        GUM_ADDRESS (activation->target) - self->unit_base, &index))
    {
      continue;
    }

    block = _gum_store_image_get_block (self, index);

    _gum_exec_block_route_entry (block, _gum_exec_block_get_trampoline (block),
        GUM_FIELD_WRITE_DIRECT, &batch);
  }

  _gum_code_write_batch_finish (&batch);
}

static void
gum_store_image_apply_late_links (GumStoreImage * self,
                                  const GumCacheImageHeader * header)
{
  guint i;

  self->links =
      _gum_cache_image_section_data (header, GUM_CACHE_IMAGE_SECTION_LINKS);
  self->n_links = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_LINKS, sizeof (GumCacheImageLink));
  self->late_links = _gum_cache_image_section_data (header,
      GUM_CACHE_IMAGE_SECTION_LATE_LINKS);
  self->n_late_links = _gum_cache_image_section_length (header,
      GUM_CACHE_IMAGE_SECTION_LATE_LINKS, sizeof (GumCacheImageLateLink));

  for (i = 0; i != self->n_late_links; i++)
  {
    const GumCacheImageLateLink * link = &self->late_links[i];
    GumStoreImageSpan * span;
    gpointer * cell;

    if (link->target == G_MAXUINT32 ||
        (self->block_flags[link->target] & GUM_IMAGE_BLOCK_FAILED) != 0)
    {
      continue;
    }

    span = gum_store_image_find_span (self, link->cell);
    cell = (gpointer *) (span->origin + link->cell +
        span->code_slab.slab.writable_delta);
    *cell = _gum_exec_block_get_entry (
        _gum_store_image_get_block (self, link->target));
  }
}

static void
gum_store_image_publish_branch_targets (GumStoreImage * self,
                                        GumCodeStore * store)
{
  guint i;

  for (i = 0; i != self->n_blocks; i++)
  {
    if ((self->block_flags[i] & GUM_IMAGE_BLOCK_FAILED) != 0)
      continue;

    gum_store_image_publish_branch_target (self, i, store);
  }
}

static void
gum_store_image_publish_branch_target (GumStoreImage * self,
                                       guint index,
                                       GumCodeStore * store)
{
  GumIcEntry * entry;
  GumIcEntry ** slot;

  entry =
      _gum_exec_block_get_ic_entry (_gum_store_image_get_block (self, index));
  slot = &store->branch_targets[_gum_code_store_branch_target_index (store,
      entry->real_start)];
  if (g_atomic_pointer_get (slot) == GUM_VACANT_IC_ENTRY)
    g_atomic_pointer_set (slot, entry);
}

void
_gum_store_image_free (GumStoreImage * self)
{
  if (self->file.blob != NULL)
    _gum_stalker_cache_record_release (&self->file);

  gum_internal_free (self->block_flags);
  gum_internal_free (self->data_groups);
  gum_internal_free (self->spans);
  gum_internal_free (self);
}

void
_gum_store_image_list_block (GumStoreImage * self,
                             guint index,
                             GumCodeStore * store)
{
  guint8 * flags = &self->block_flags[index];
  GumExecBlock * block;

  if ((*flags & GUM_IMAGE_BLOCK_LISTED) != 0)
    return;

  block = _gum_store_image_get_block (self, index);
  block->next = store->block_list;
  store->block_list = block;
  *flags |= GUM_IMAGE_BLOCK_LISTED;
}

void
_gum_store_image_verify_units (GumStoreImage * self,
                               GumStalkerCache * cache)
{
  guint generation;
  guint64 moved_units;
  guint i;

  generation = _gum_stalker_cache_get_unit_generation (cache);
  if (generation == self->unit_generation)
    return;
  self->unit_generation = generation;

  moved_units = 0;
  for (i = 0; i != self->n_units; i++)
  {
    const guint64 bit = G_GUINT64_CONSTANT (1) << i;
    const GumStalkerCacheUnit * unit;

    if ((self->unresolved_units & bit) != 0)
      continue;

    unit = _gum_stalker_cache_resolve_unit (cache, self->unit,
        self->unit_ids + (i * GUM_STALKER_CACHE_UNIT_ID_SIZE));
    if (unit != self->units[i] || unit->base != self->unit_bases[i])
      moved_units |= bit;
  }

  if (moved_units != 0)
  {
    self->unresolved_units |= moved_units;
    gum_store_image_invalidate_units (self, moved_units);
  }
}

static void
gum_store_image_invalidate_units (GumStoreImage * self,
                                  guint64 unit_mask)
{
  GumCodeWriteBatch batch;
  guint i;

  _gum_code_write_batch_init (&batch);

  for (i = 0; i != self->n_blocks; i++)
  {
    GumExecBlock * block;

    if ((self->blocks[i].unit_mask & unit_mask) == 0 ||
        (self->block_flags[i] & GUM_IMAGE_BLOCK_FAILED) != 0)
    {
      continue;
    }

    block = _gum_store_image_get_block (self, i);

    block->invalidated = TRUE;
    _gum_exec_block_route_entry (block,
        _gum_exec_block_compute_entry_target (block), GUM_FIELD_WRITE_PATCH,
        &batch);
  }

  _gum_code_write_batch_finish (&batch);
}

gboolean
_gum_store_image_reconsider_block (GumStoreImage * self,
                                   guint index,
                                   GumExecCtx * ctx)
{
  GumCodeStore * store = ctx->store;
  const GumCacheImageBlock * entry = &self->blocks[index];
  GumExecBlock * block = _gum_store_image_get_block (self, index);
  GumExecBlock * stand_in = block->storage_block;
  GumStalkerRestoreResult result;

  _gum_store_image_verify_units (self, store->cache);

  if (!gum_store_image_block_is_valid (self,
        gum_store_image_find_span (self, entry->code_offset), entry, store,
        block->real_start) ||
      (stand_in != NULL &&
       (stand_in->flags & GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS) != 0))
  {
    return gum_store_image_retire_block (self, index, ctx);
  }

  result = _gum_exec_block_restore (block, ctx,
      self->cache_data + entry->cache_data_offset, entry->cache_data_size);

  if (result == GUM_STALKER_RESTORE_ACCEPTED)
  {
    gum_store_image_admit_block (self, index, store);
    g_atomic_int_inc (&ctx->stalker->cached_block_loads);
    return FALSE;
  }

  if (result == GUM_STALKER_RESTORE_REJECTED)
  {
    self->block_flags[index] |= GUM_IMAGE_BLOCK_REJECTED;
    return gum_store_image_retire_block (self, index, ctx);
  }

  if (stand_in != NULL)
    return FALSE;

  block->storage_block = _gum_exec_ctx_compile_storage_block (ctx, block);

  return TRUE;
}

static gboolean
gum_store_image_retire_block (GumStoreImage * self,
                              guint index,
                              GumExecCtx * ctx)
{
  GumExecBlock * block = _gum_store_image_get_block (self, index);

  self->block_flags[index] &= ~GUM_IMAGE_BLOCK_DEFERRED;
  block->last_callout = NULL;

  if (block->storage_block != NULL)
  {
    _gum_exec_block_forward (block, block->storage_block);
    return FALSE;
  }

  _gum_exec_block_replace (block, ctx);

  return TRUE;
}

static void
gum_store_image_admit_block (GumStoreImage * self,
                             guint index,
                             GumCodeStore * store)
{
  GumExecBlock * block = _gum_store_image_get_block (self, index);

  self->block_flags[index] &=
      ~(GUM_IMAGE_BLOCK_FAILED | GUM_IMAGE_BLOCK_DEFERRED);
  gum_store_image_activate_block (self, index, store);
  _gum_store_image_list_block (self, index, store);

  block->storage_block = NULL;
  block->invalidated = FALSE;
  _gum_exec_block_update_patch_point (block);

  if ((store->key.sink_mask & GUM_COMPILE) == 0)
    gum_store_image_publish_branch_target (self, index, store);
}

gboolean
_gum_store_image_link_late (GumStoreImage * self,
                            guint source,
                            gsize code_offset,
                            gpointer target,
                            GumCodeStore * store)
{
  const guint32 field = self->blocks[source].code_offset + code_offset;
  guint i;
  GumStoreImageSpan * span;
  gpointer * cell;

  for (i = gum_store_image_find_first_late_link (self, source);
      i != self->n_late_links && self->late_links[i].source == source;
      i++)
  {
    if (self->late_links[i].field == field)
      break;
  }
  if (i == self->n_late_links || self->late_links[i].field != field)
    return FALSE;

  span = gum_store_image_find_span (self, self->late_links[i].cell);
  cell = (gpointer *) (span->origin + self->late_links[i].cell);

  if (span->code_slab.slab.is_mapped)
  {
    g_atomic_pointer_set (cell, target);
    return TRUE;
  }

  _gum_stalker_thaw (store->stalker, cell, sizeof (gpointer));
  g_atomic_pointer_set (
      (gpointer *) _gum_slab_writable (&span->code_slab.slab, cell), target);
  _gum_stalker_freeze (store->stalker, cell, sizeof (gpointer));

  return TRUE;
}

static guint
gum_store_image_find_first_late_link (GumStoreImage * self,
                                      guint source)
{
  guint low, high;

  low = 0;
  high = self->n_late_links;

  while (low != high)
  {
    guint mid = low + ((high - low) / 2);

    if (self->late_links[mid].source < source)
      low = mid + 1;
    else
      high = mid;
  }

  return low;
}

void
_gum_store_image_mark_exclusive_successors (GumStoreImage * self,
                                            guint index,
                                            guint depth)
{
  guint i;

  if (depth == GUM_EXCLUSIVE_ACCESS_MAX_DEPTH)
    return;

  for (i = gum_store_image_find_first_link (self, index);
      i != self->n_links && self->links[i].source == index;
      i++)
  {
    gum_store_image_mark_exclusive_successor (self,
        gum_store_image_follow_diversion (self, self->links[i].target), depth);
  }

  for (i = gum_store_image_find_first_late_link (self, index);
      i != self->n_late_links && self->late_links[i].source == index;
      i++)
  {
    const guint target = self->late_links[i].target;

    if (target != G_MAXUINT32)
      gum_store_image_mark_exclusive_successor (self, target, depth);
  }
}

static guint
gum_store_image_find_first_link (GumStoreImage * self,
                                 guint source)
{
  guint low, high;

  low = 0;
  high = self->n_links;

  while (low != high)
  {
    guint mid = low + ((high - low) / 2);

    if (self->links[mid].source < source)
      low = mid + 1;
    else
      high = mid;
  }

  return low;
}

static void
gum_store_image_mark_exclusive_successor (GumStoreImage * self,
                                          guint index,
                                          guint depth)
{
  GumExecBlock * successor = _gum_store_image_get_block (self, index);
  guint8 * flags = &self->block_flags[index];

  if ((successor->flags & GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS) != 0)
    return;

  if ((*flags & GUM_IMAGE_BLOCK_DEFERRED) == 0 &&
      ((*flags & GUM_IMAGE_BLOCK_FAILED) != 0 ||
       successor->invalidated ||
       successor->storage_block != NULL))
  {
    return;
  }

  *flags &= ~GUM_IMAGE_BLOCK_DEFERRED;
  _gum_exec_block_add_flags (successor, GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS);
  _gum_exec_block_invalidate (successor);
  _gum_code_store_withhold_block (successor->store, successor);

  _gum_store_image_mark_exclusive_successors (self, index, depth + 1);
}

static guint
gum_store_image_follow_diversion (GumStoreImage * self,
                                  guint index)
{
  guint replacement;

  if (gum_store_image_find_replacement (self, index, &replacement))
    return replacement;

  return index;
}

static void
gum_store_image_span_init (GumStoreImageSpan * self,
                           GumCodeStore * store,
                           const GumCacheImageHeader * header,
                           const GumCacheImageSpan * entry,
                           guint8 * code,
                           gssize writable_delta,
                           gboolean is_mapped)
{
  GumSlab * code_slab = &self->code_slab.slab;
  GumSlab * slow = &self->slow_slab.slab;
  GumSlab * pool = &self->pool.slab;
  GumSlab * head = &store->code_slab->slab;
  guint i;

  self->code = code;
  self->origin = code - entry->code_offset;
  self->size = entry->code_size;

  pool->data = code;
  pool->writable_delta = 0;
  pool->offset = 0;
  pool->size = 0;
  pool->next = NULL;
  pool->is_mapped = is_mapped;

  code_slab->data = code;
  code_slab->writable_delta = writable_delta;
  code_slab->offset = entry->code_size;
  code_slab->size = entry->code_size;
  code_slab->is_mapped = is_mapped;
  self->code_slab.pool = &self->pool;

  *slow = *code_slab;
  slow->next = NULL;
  self->slow_slab.pool = &self->pool;

  for (i = 0; i != GUM_STALKER_N_INVALIDATORS; i++)
  {
    gpointer invalidator =
        code + header->helpers[GUM_STALKER_FIRST_INVALIDATOR + i];

    self->code_slab.invalidators[i] = invalidator;
    self->slow_slab.invalidators[i] = invalidator;
  }

  code_slab->next = head->next;
  head->next = code_slab;
}

#endif

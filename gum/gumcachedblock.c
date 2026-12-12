/*
 * Copyright (C) 2014-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumcodestore-priv.h"

#include <string.h>

#ifdef GUM_HAVE_STALKER_CACHE

typedef struct _GumCacheLoad GumCacheLoad;

struct _GumCacheLoad
{
  GumCodeStore * store;
  GumExecBlock * block;
  const GumStalkerCacheUnit * unit;
  const GumCachedBlock * cached;

  const GumStalkerCacheUnit * units[GUM_CACHED_BLOCK_MAX_UNITS];
  const GumStalkerCacheRegion * regions[GUM_CACHED_BLOCK_MAX_REGIONS];
  guint8 * ic_tables;
  guint8 * parts[GUM_N_CODE_PARTS];
  gsize part_sizes[GUM_N_CODE_PARTS];
  gssize writable_deltas[GUM_N_CODE_PARTS];
};

G_STATIC_ASSERT (sizeof (GumCachedBlockHeader) == 72);
G_STATIC_ASSERT (G_STRUCT_OFFSET (GumCachedBlockHeader, call_target_offset) ==
    64);

static GumCachedBlockLookup gum_cached_block_place (const GumCachedBlock * self,
    GumExecCtx * ctx, GumExecBlock * block, const GumStalkerCacheUnit * unit);
static gboolean gum_cache_load_init (GumCacheLoad * self, GumExecBlock * block,
    const GumStalkerCacheUnit * unit, const GumCachedBlock * cached);
static gboolean gum_cache_load_resolve_units (GumCacheLoad * self);
static gboolean gum_cache_load_resolve_regions (GumCacheLoad * self);
static gboolean gum_cache_load_apply_fixup (GumCacheLoad * self,
    const GumCachedFixup * fixup);
static gboolean gum_cache_load_resolve (GumCacheLoad * self,
    const GumCachedFixup * fixup, GumAddress * value);

GumCachedBlockLookup
_gum_cached_block_load (GumExecCtx * ctx,
                        GumExecBlock * block,
                        const GumStalkerCacheUnit * unit)
{
  GumCachedBlockLookup lookup;
  GumCodeStore * store = ctx->store;
  GumStalkerCacheRecord record;
  GumCachedBlock cached;

  if (!_gum_stalker_cache_lookup (store->cache, store->cache_recipe, unit,
      GUM_ADDRESS (block->real_start) - unit->base, &record))
  {
    return GUM_CACHED_BLOCK_MISSING;
  }

  if (!_gum_cached_block_parse (&cached, record.data, record.size) ||
      _gum_cached_block_flags_to_mode (cached.header->flags) !=
        (block->flags & GUM_EXEC_BLOCK_MODE_MASK))
  {
    lookup = GUM_CACHED_BLOCK_MISSING;
  }
  else if ((cached.header->flags & GUM_CACHED_BLOCK_WITHHELD) != 0)
    lookup = GUM_CACHED_BLOCK_WITHHOLDING;
  else
    lookup = gum_cached_block_place (&cached, ctx, block, unit);

  _gum_stalker_cache_record_release (&record);

  return lookup;
}

gboolean
_gum_cached_block_parse (GumCachedBlock * self,
                         gconstpointer data,
                         gsize size)
{
  const GumCachedBlockHeader * header = data;
  const guint8 * cursor;

  if (size < sizeof (GumCachedBlockHeader) ||
      _gum_cached_block_measure (header) != size)
  {
    return FALSE;
  }

  cursor = (const guint8 *) (header + 1);

  self->header = header;

  self->unit_ids = cursor;
  cursor += header->n_units * GUM_STALKER_CACHE_UNIT_ID_SIZE;

  self->region_names = (const gchar *) cursor;
  cursor += GUM_ALIGN_SIZE (header->region_names_size, 8);

  self->fixups = (const GumCachedFixup *) cursor;
  cursor += header->n_fixups * sizeof (GumCachedFixup);

  self->excluded_calls = (const GumCachedExcludedCall *) cursor;
  cursor += header->n_excluded_calls * sizeof (GumCachedExcludedCall);

  self->links = (const GumCachedLink *) cursor;
  cursor += header->n_links * sizeof (GumCachedLink);

  self->data_ranges = (const GumCachedDataRange *) cursor;
  cursor += header->n_data_ranges * sizeof (GumCachedDataRange);

  self->cache_data = cursor;
  cursor += GUM_ALIGN_SIZE (header->cache_data_size, 8);

  self->real_code = cursor;
  cursor += GUM_ALIGN_SIZE (header->real_size, 8);

  self->code = cursor;
  cursor += GUM_ALIGN_SIZE (header->code_size, 8);

  self->slow_code = cursor;
  cursor += GUM_ALIGN_SIZE (header->slow_size, 8);

  self->pool = cursor;

  return TRUE;
}

guint64
_gum_cached_block_measure (const GumCachedBlockHeader * header)
{
  return sizeof (GumCachedBlockHeader) +
      ((guint64) header->n_units * GUM_STALKER_CACHE_UNIT_ID_SIZE) +
      GUM_ALIGN_UINT64 (header->region_names_size, 8) +
      ((guint64) header->n_fixups * sizeof (GumCachedFixup)) +
      ((guint64) header->n_excluded_calls * sizeof (GumCachedExcludedCall)) +
      ((guint64) header->n_links * sizeof (GumCachedLink)) +
      ((guint64) header->n_data_ranges * sizeof (GumCachedDataRange)) +
      GUM_ALIGN_UINT64 (header->cache_data_size, 8) +
      GUM_ALIGN_UINT64 (header->real_size, 8) +
      GUM_ALIGN_UINT64 (header->code_size, 8) +
      GUM_ALIGN_UINT64 (header->slow_size, 8) +
      header->pool_size;
}

static GumCachedBlockLookup
gum_cached_block_place (const GumCachedBlock * self,
                        GumExecCtx * ctx,
                        GumExecBlock * block,
                        const GumStalkerCacheUnit * unit)
{
  const GumCachedBlockHeader * header = self->header;
  GumCacheLoad load;
  guint i;
  GumStalkerRestoreResult result;

  if (!gum_cache_load_init (&load, block, unit, self))
    return GUM_CACHED_BLOCK_MISSING;

  memcpy (block->code_start + load.writable_deltas[GUM_CODE_PART_FAST],
      self->code, header->code_size);
  memcpy (block->slow_start + load.writable_deltas[GUM_CODE_PART_SLOW],
      self->slow_code, header->slow_size);
  memcpy (load.parts[GUM_CODE_PART_POOL], self->pool, header->pool_size);

  for (i = 0; i != header->n_fixups; i++)
  {
    if (!gum_cache_load_apply_fixup (&load, &self->fixups[i]))
      return GUM_CACHED_BLOCK_MISSING;
  }

  block->real_size = header->real_size;
  block->code_size = header->code_size;
  block->slow_size = header->slow_size;

  result = _gum_exec_block_restore (block, ctx, self->cache_data,
      header->cache_data_size);
  if (result == GUM_STALKER_RESTORE_REJECTED)
    return GUM_CACHED_BLOCK_MISSING;
  if (result == GUM_STALKER_RESTORE_DEFERRED)
    return GUM_CACHED_BLOCK_DEFERRED;

  block->last_callout =
      (header->last_callout_offset != GUM_CACHED_BLOCK_NO_CALLOUT)
      ? (GumCalloutEntry *) (load.parts[GUM_CODE_PART_POOL] +
          header->last_callout_offset)
      : NULL;
  _gum_slab_reserve (&block->code_slab->pool->slab, header->pool_size);

  for (i = 0; i != header->n_ic_tables; i++)
    block->ic_entries = _gum_code_store_new_ic_table (block->store);

  _gum_exec_block_restore_excluded_calls (block, self->excluded_calls,
      header->n_excluded_calls);

  return GUM_CACHED_BLOCK_LOADED;
}

gboolean
_gum_cached_block_is_well_formed (const GumCachedBlock * self)
{
  const GumCachedBlockHeader * header = self->header;
  guint i;

  if (header->real_size == 0 ||
      header->code_size % GUM_STALKER_CODE_ALIGNMENT != 0 ||
      header->slow_size % GUM_STALKER_CODE_ALIGNMENT != 0 ||
      header->pool_size % GUM_STALKER_SLOT_ALIGNMENT != 0)
  {
    return FALSE;
  }

  if (header->last_callout_offset != GUM_CACHED_BLOCK_NO_CALLOUT &&
      (header->last_callout_offset % GUM_STALKER_SLOT_ALIGNMENT != 0 ||
       header->last_callout_offset > header->pool_size ||
       header->pool_size - header->last_callout_offset <
          sizeof (GumCalloutEntry)))
  {
    return FALSE;
  }

  if (header->n_units > GUM_CACHED_BLOCK_MAX_UNITS ||
      header->n_regions > GUM_CACHED_BLOCK_MAX_REGIONS)
  {
    return FALSE;
  }

  if ((header->flags & GUM_CACHED_BLOCK_CALL_CHECKED) != 0 &&
      header->call_target_unit >= header->n_units)
  {
    return FALSE;
  }

  for (i = 0; i != header->n_excluded_calls; i++)
  {
    const GumCachedExcludedCall * call = &self->excluded_calls[i];

    if (call->code_offset > header->code_size ||
        call->real_offset > header->real_size)
    {
      return FALSE;
    }
  }

  for (i = 0; i != header->n_links; i++)
  {
    const GumCachedLink * link = &self->links[i];

    if ((link->code_offset - GUM_STALKER_ENTRY_FIELD_OFFSET) %
          GUM_STALKER_FIELD_ALIGNMENT != 0 ||
        link->code_offset >= header->code_size ||
        link->target_unit >= header->n_units)
    {
      return FALSE;
    }
  }

  for (i = 0; i != header->n_data_ranges; i++)
  {
    const GumCachedDataRange * range = &self->data_ranges[i];
    guint32 part_size;

    if (range->part == GUM_CODE_PART_FAST)
      part_size = header->code_size;
    else if (range->part == GUM_CODE_PART_SLOW)
      part_size = header->slow_size;
    else
      return FALSE;

    if (range->offset % GUM_STALKER_SLOT_ALIGNMENT != 0 ||
        range->offset > part_size ||
        part_size - range->offset < range->size)
    {
      return FALSE;
    }
  }

  return TRUE;
}

GumExecBlockFlags
_gum_cached_block_flags_to_mode (guint32 flags)
{
  return ((flags & GUM_CACHED_BLOCK_THUMB) != 0) ? GUM_EXEC_BLOCK_THUMB : 0;
}

guint32
_gum_cached_block_flags_from_mode (GumExecBlockFlags mode)
{
  return ((mode & GUM_EXEC_BLOCK_THUMB) != 0) ? GUM_CACHED_BLOCK_THUMB : 0;
}

gboolean
_gum_cached_block_owns_slot (const GumCachedBlock * self,
                             guint fixup_index)
{
  const GumCachedFixup * fixup = &self->fixups[fixup_index];
  guint i;

  if (!_gum_cached_fixup_is_slot (fixup))
    return FALSE;

  for (i = 0; i != fixup_index; i++)
  {
    const GumCachedFixup * other = &self->fixups[i];

    if (other->part == fixup->part && other->offset == fixup->offset)
      return FALSE;
  }

  return TRUE;
}

static gboolean
gum_cache_load_init (GumCacheLoad * self,
                     GumExecBlock * block,
                     const GumStalkerCacheUnit * unit,
                     const GumCachedBlock * cached)
{
  GumCodeStore * store = block->store;
  GumStalker * stalker = store->stalker;
  const GumCachedBlockHeader * header = cached->header;
  const gsize ic_size = _gum_stalker_get_ic_entry_size (stalker);
  GumAddress real_offset;

  self->store = store;
  self->block = block;
  self->unit = unit;
  self->cached = cached;

  real_offset = GUM_ADDRESS (block->real_start) - unit->base;
  if (!_gum_cached_block_is_well_formed (cached) ||
      !_gum_stalker_cache_unit_covers (unit, real_offset, header->real_size))
  {
    return FALSE;
  }

  if ((guint64) header->code_size +
      _gum_stalker_snapshot_space_needed_for (stalker, header->real_size) >
      _gum_slab_available (&block->code_slab->slab))
  {
    return FALSE;
  }

  if (header->slow_size > _gum_slab_available (&block->slow_slab->slab))
    return FALSE;

  if (block->slow_slab->pool != block->code_slab->pool ||
      header->pool_size > _gum_slab_available (&block->code_slab->pool->slab))
  {
    return FALSE;
  }

  if ((guint64) header->n_ic_tables * ic_size >
      _gum_slab_available (&store->data_slab->slab))
  {
    return FALSE;
  }

  gum_ensure_code_readable (block->real_start, stalker->page_size);
  if (memcmp (block->real_start, cached->real_code, header->real_size) != 0)
    return FALSE;

  if (!gum_cache_load_resolve_units (self) ||
      !gum_cache_load_resolve_regions (self))
  {
    return FALSE;
  }

  if ((header->flags & GUM_CACHED_BLOCK_CALL_CHECKED) != 0)
  {
    const GumStalkerCacheUnit * target_unit;

    target_unit = self->units[header->call_target_unit];
    if (!_gum_stalker_cache_unit_covers (target_unit,
          header->call_target_offset, 1) ||
        !_gum_store_image_call_verdict_holds (store, header->flags,
          target_unit->base + header->call_target_offset))
    {
      return FALSE;
    }
  }

  self->ic_tables = _gum_slab_cursor (&store->data_slab->slab);

  self->parts[GUM_CODE_PART_FAST] = block->code_start;
  self->part_sizes[GUM_CODE_PART_FAST] = header->code_size;
  self->writable_deltas[GUM_CODE_PART_FAST] =
      block->code_slab->slab.writable_delta;
  self->parts[GUM_CODE_PART_SLOW] = block->slow_start;
  self->part_sizes[GUM_CODE_PART_SLOW] = header->slow_size;
  self->writable_deltas[GUM_CODE_PART_SLOW] =
      block->slow_slab->slab.writable_delta;
  self->parts[GUM_CODE_PART_POOL] =
      _gum_slab_cursor (&block->code_slab->pool->slab);
  self->part_sizes[GUM_CODE_PART_POOL] = header->pool_size;
  self->writable_deltas[GUM_CODE_PART_POOL] = 0;

  return TRUE;
}

static gboolean
gum_cache_load_resolve_units (GumCacheLoad * self)
{
  const GumCachedBlock * cached = self->cached;
  guint n_units = cached->header->n_units;
  guint i;

  for (i = 0; i != n_units; i++)
  {
    self->units[i] = _gum_stalker_cache_resolve_unit (self->store->cache,
        self->unit, cached->unit_ids + (i * GUM_STALKER_CACHE_UNIT_ID_SIZE));
    if (self->units[i] == NULL)
      return FALSE;
  }

  return TRUE;
}

static gboolean
gum_cache_load_resolve_regions (GumCacheLoad * self)
{
  GumCodeStore * store = self->store;
  const GumCachedBlockHeader * header = self->cached->header;
  const gchar * name = self->cached->region_names;
  const gchar * end = name + header->region_names_size;
  guint i;

  for (i = 0; i != header->n_regions; i++)
  {
    const gchar * terminator;
    guint j;

    terminator = memchr (name, '\0', end - name);
    if (terminator == NULL)
      return FALSE;

    self->regions[i] = NULL;
    for (j = 0; j != store->key.n_cache_regions; j++)
    {
      const GumStalkerCacheRegion * region = &store->key.cache_regions[j];

      if (strcmp (region->name, name) == 0)
      {
        self->regions[i] = region;
        break;
      }
    }
    if (self->regions[i] == NULL)
      return FALSE;

    name = terminator + 1;
  }

  return TRUE;
}

static gboolean
gum_cache_load_apply_fixup (GumCacheLoad * self,
                            const GumCachedFixup * fixup)
{
  guint8 * part;
  gsize part_size;
  gssize writable_delta;
  guint field_size;
  GumAddress value;
  guint8 * field;

  if (fixup->part >= GUM_N_CODE_PARTS ||
      !_gum_cached_fixup_form_suits_target (fixup))
  {
    return FALSE;
  }

  part = self->parts[fixup->part];
  part_size = self->part_sizes[fixup->part];
  writable_delta = self->writable_deltas[fixup->part];

  field_size = _gum_cached_fixup_measure (fixup);
  if (field_size == 0 ||
      (!_gum_cached_fixup_is_slot (fixup) &&
       fixup->offset % GUM_STALKER_CODE_ALIGNMENT != 0) ||
      fixup->offset > part_size ||
      part_size - fixup->offset < field_size ||
      !gum_cache_load_resolve (self, fixup, &value))
  {
    return FALSE;
  }

  field = part + writable_delta + fixup->offset;

  if (_gum_cached_fixup_is_slot (fixup))
  {
    GumCacheSlot slot;

    if (fixup->form == GUM_CACHED_FIXUP_FORM_SIGNED_SLOT)
      value = gum_sign_code_address (value);
    slot = GSIZE_TO_LE (value);
    memcpy (field, &slot, sizeof (slot));

    return TRUE;
  }

  return _gum_stalker_apply_fixup_form (fixup->form, field,
      GUM_ADDRESS (part + fixup->offset), value);
}

static gboolean
gum_cache_load_resolve (GumCacheLoad * self,
                        const GumCachedFixup * fixup,
                        GumAddress * value)
{
  const GumCachedBlockHeader * header = self->cached->header;
  const gsize ic_size = _gum_stalker_get_ic_entry_size (self->store->stalker);

  switch (fixup->target)
  {
    case GUM_CACHED_FIXUP_TARGET_BLOCK:
      if (fixup->value > sizeof (GumExecBlock))
        return FALSE;
      *value = GUM_ADDRESS (self->block) + fixup->value;
      return TRUE;
    case GUM_CACHED_FIXUP_TARGET_IC:
      if (fixup->arg >= header->n_ic_tables || fixup->value > ic_size)
        return FALSE;
      *value = GUM_ADDRESS (self->ic_tables) + (fixup->arg * ic_size) +
          fixup->value;
      return TRUE;
    case GUM_CACHED_FIXUP_TARGET_CODE:
      if (fixup->arg >= GUM_N_CODE_PARTS ||
          fixup->value > self->part_sizes[fixup->arg])
      {
        return FALSE;
      }
      *value = GUM_ADDRESS (self->parts[fixup->arg]) + fixup->value;
      return TRUE;
    case GUM_CACHED_FIXUP_TARGET_IMAGE:
    {
      const GumStalkerCacheUnit * unit;

      if (fixup->arg >= header->n_units)
        return FALSE;
      unit = self->units[fixup->arg];
      if (!_gum_stalker_cache_unit_covers (unit, fixup->value, 1))
        return FALSE;
      *value = unit->base + fixup->value;
      return TRUE;
    }
    case GUM_CACHED_FIXUP_TARGET_REGION:
    {
      const GumStalkerCacheRegion * region;

      if (fixup->arg >= header->n_regions)
        return FALSE;
      region = self->regions[fixup->arg];
      if (fixup->value > region->range.size)
        return FALSE;
      *value = region->range.base_address + fixup->value;
      return TRUE;
    }
    case GUM_CACHED_FIXUP_TARGET_USER_DATA:
      *value = GUM_ADDRESS (self->store->key.user_data);
      return TRUE;
    case GUM_CACHED_FIXUP_TARGET_HELPER:
      if (fixup->arg >= GUM_STALKER_N_HELPERS)
        return FALSE;
      *value = GUM_ADDRESS (self->store->helpers[fixup->arg]);
      return TRUE;
    default:
      return FALSE;
  }
}

gboolean
_gum_cached_fixup_is_slot (const GumCachedFixup * self)
{
  return self->form == GUM_CACHED_FIXUP_FORM_SLOT ||
      self->form == GUM_CACHED_FIXUP_FORM_SIGNED_SLOT;
}

guint
_gum_cached_fixup_get_slot_kind (const GumCachedFixup * self)
{
  if (self->target == GUM_CACHED_FIXUP_TARGET_HELPER)
    return GUM_CACHE_SLOT_KIND (GUM_CACHED_FIXUP_TARGET_CODE, self->form);

  return GUM_CACHE_SLOT_KIND (self->target, self->form);
}

gboolean
_gum_cached_fixup_form_suits_target (const GumCachedFixup * self)
{
  switch (self->target)
  {
    case GUM_CACHED_FIXUP_TARGET_BLOCK:
    case GUM_CACHED_FIXUP_TARGET_IC:
    case GUM_CACHED_FIXUP_TARGET_USER_DATA:
      return self->form == GUM_CACHED_FIXUP_FORM_SLOT;
    case GUM_CACHED_FIXUP_TARGET_CODE:
    case GUM_CACHED_FIXUP_TARGET_HELPER:
      return self->form != GUM_CACHED_FIXUP_FORM_SIGNED_SLOT;
    case GUM_CACHED_FIXUP_TARGET_IMAGE:
    case GUM_CACHED_FIXUP_TARGET_REGION:
      return TRUE;
    default:
      return FALSE;
  }
}

guint
_gum_cached_fixup_measure (const GumCachedFixup * self)
{
  if (_gum_cached_fixup_is_slot (self))
    return GUM_CACHE_SLOT_SIZE;

  return _gum_stalker_measure_fixup_form (self->form);
}

#endif

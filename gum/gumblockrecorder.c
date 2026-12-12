/*
 * Copyright (C) 2014-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumcodestore-priv.h"

#include <string.h>

#ifdef GUM_HAVE_STALKER_CACHE

#define GUM_CACHE_CONSTANT_LIMIT (1024 * 1024)

static guint gum_count_matching_references (GumMetalArray * references,
    const GumCodeReference * reference);
static gboolean gum_block_recorder_can_resolve_reference (
    GumBlockRecorder * self, const GumCodeReference * reference);
static gboolean gum_block_recorder_owns_address (GumBlockRecorder * self,
    GumAddress address);
static gboolean gum_block_recorder_classify_references (GumBlockRecorder * self,
    GumExecBlock * block);
#ifdef GUM_HAVE_SLOTS_IN_CODE
static void gum_block_recorder_add_data_word (GumBlockRecorder * self,
    GumCodePart part, gsize offset);
#endif
static gboolean gum_block_recorder_classify_address (GumBlockRecorder * self,
    GumExecBlock * block, GumAddress value, GumCachedFixup * fixup);
static gboolean gum_block_recorder_find_ic_table (GumBlockRecorder * self,
    GumAddress address, guint * index, gsize * offset);
static gboolean gum_block_recorder_find_cache_region (GumBlockRecorder * self,
    GumAddress address, guint * index, gsize * offset);
static gboolean gum_block_recorder_lookup_cache_region (GumBlockRecorder * self,
    GumAddress address, guint * key_index, gsize * offset);
static gboolean gum_block_recorder_index_cache_unit (GumBlockRecorder * self,
    const GumStalkerCacheUnit * unit, guint * index);
static gboolean gum_block_recorder_classify_branch_target (
    GumBlockRecorder * self, GumExecBlock * block, GumCodePart part,
    const GumCodeReference * reference, GumCachedFixup * fixup);
static gboolean gum_block_recorder_find_helper (GumBlockRecorder * self,
    GumAddress address, guint * index);
static void gum_block_recorder_serialize (GumBlockRecorder * self,
    GumExecBlock * block);
static void gum_block_recorder_resolve_links (GumBlockRecorder * self);

void
_gum_block_recorder_start (GumBlockRecorder * self,
                           const GumStalkerCacheUnit * unit)
{
  GumCodeStore * store = self->store;

  self->active = TRUE;
  self->cacheable = TRUE;
  self->unit = unit;
  self->pool_start = _gum_slab_cursor (&store->code_slab->pool->slab);
  self->pool_size = 0;
  self->flags = 0;
  self->call_target = NULL;

  gum_metal_array_remove_all (&self->kept_references);
  gum_metal_array_remove_all (&self->ic_tables);
  gum_metal_array_remove_all (&self->excluded_calls);
  gum_metal_array_remove_all (&self->links);
  gum_metal_array_remove_all (&self->data_ranges);
  gum_metal_array_remove_all (&self->cache_data);
  gum_metal_array_remove_all (&self->fixups);
  gum_metal_array_remove_all (&self->units);
  gum_metal_array_remove_all (&self->regions);
  gum_metal_array_remove_all (&self->record);

  _gum_code_store_start_logging_references (store);
}

void
_gum_block_recorder_note_callout (GumBlockRecorder * self,
                                  GumAddress location,
                                  const GumCalloutEntry * entry)
{
  GumCodeStore * store = self->store;

  if (!self->active)
    return;

  if (entry->data_destroy != NULL)
  {
    self->cacheable = FALSE;
    return;
  }

  _gum_code_store_log_address (store,
      location + G_STRUCT_OFFSET (GumCalloutEntry, callout),
      GUM_ADDRESS (entry->callout));
  _gum_code_store_log_address (store,
      location + G_STRUCT_OFFSET (GumCalloutEntry, data),
      GUM_ADDRESS (entry->data));
  _gum_code_store_log_address (store,
      location + G_STRUCT_OFFSET (GumCalloutEntry, pc),
      GUM_ADDRESS (entry->pc));
  _gum_code_store_log_address (store,
      location + G_STRUCT_OFFSET (GumCalloutEntry, next),
      GUM_ADDRESS (entry->next));
}

gboolean
_gum_block_recorder_note_address (GumBlockRecorder * self,
                                  GumAddress location,
                                  GumAddress value)
{
  GumCodeReference reference;

  if (!self->active)
    return TRUE;

  _gum_code_store_log_address (self->store, location, value);

  reference.kind = GUM_CODE_REFERENCE_ADDRESS;
  reference.form = GUM_CACHED_FIXUP_FORM_SLOT;
  reference.field = location;
  reference.target = value;

  return gum_block_recorder_can_resolve_reference (self, &reference);
}

void
_gum_block_recorder_note_call_check (GumBlockRecorder * self,
                                     gconstpointer target,
                                     gboolean is_excluded)
{
  if (!self->active)
    return;

  if ((self->flags & GUM_CACHED_BLOCK_CALL_CHECKED) != 0)
  {
    self->cacheable = FALSE;
    return;
  }

  self->flags |= GUM_CACHED_BLOCK_CALL_CHECKED;
  if (is_excluded)
    self->flags |= GUM_CACHED_BLOCK_CALL_EXCLUDED;
  self->call_target = target;
}

void
_gum_block_recorder_note_link (GumBlockRecorder * self,
                               GumExecBlock * block,
                               GumAddress field,
                               gconstpointer target)
{
  GumCachedLink * link;

  if (!self->active)
    return;

  link = gum_metal_array_append (&self->links);
  link->code_offset = field - GUM_ADDRESS (block->code_start);
  link->target_unit = 0;
  link->target_offset = GUM_ADDRESS (target);
}

void
_gum_block_recorder_note_ic_table (GumBlockRecorder * self,
                                   GumIcEntry ** table)
{
  if (!self->active)
    return;

  *((GumIcEntry ***) gum_metal_array_append (&self->ic_tables)) = table;
}

void
_gum_block_recorder_set_cache_data (GumBlockRecorder * self,
                                    gconstpointer data,
                                    gsize size)
{
  if (!self->active)
    return;

  if (size > G_MAXUINT32)
  {
    self->cacheable = FALSE;
    return;
  }

  gum_metal_array_ensure_capacity (&self->cache_data, size);
  memcpy (self->cache_data.data, data, size);
  self->cache_data.length = size;
}

void
_gum_block_recorder_mark_uncacheable (GumBlockRecorder * self)
{
  self->cacheable = FALSE;
}

void
_gum_block_recorder_begin_kept_instruction (GumBlockRecorder * self)
{
  if (!self->active)
    return;

  _gum_code_store_mark_references (self->store, &self->kept_mark);
}

void
_gum_block_recorder_end_kept_instruction (GumBlockRecorder * self)
{
  if (!self->active)
    return;

  _gum_code_store_collect_references_since (self->store, &self->kept_mark,
      &self->kept_references);
}

gboolean
_gum_block_recorder_find_uncacheable_address (GumBlockRecorder * self,
                                              GumAddress * address)
{
  GumMetalArray * references = &self->references;
  guint i;

  if (!self->active || !self->cacheable)
    return FALSE;

  _gum_code_store_peek_references (self->store, references);

  for (i = 0; i != references->length; i++)
  {
    const GumCodeReference * reference =
        gum_metal_array_element_at (references, i);

    if (!gum_block_recorder_can_resolve_reference (self, reference) &&
        gum_count_matching_references (references, reference) >
        gum_count_matching_references (&self->kept_references, reference))
    {
      *address = reference->target;
      return TRUE;
    }
  }

  return FALSE;
}

static guint
gum_count_matching_references (GumMetalArray * references,
                               const GumCodeReference * reference)
{
  guint count, i;

  count = 0;

  for (i = 0; i != references->length; i++)
  {
    const GumCodeReference * candidate =
        gum_metal_array_element_at (references, i);

    if (candidate->kind == reference->kind &&
        candidate->target == reference->target)
    {
      count++;
    }
  }

  return count;
}

static gboolean
gum_block_recorder_can_resolve_reference (GumBlockRecorder * self,
                                          const GumCodeReference * reference)
{
  const GumAddress value = reference->target;
  const GumAddress address = gum_strip_code_address (value);
  GumCodeStore * store = self->store;
  guint key_index;
  gsize offset;
  GumPageProtection prot;

  if (reference->kind == GUM_CODE_REFERENCE_INTEGER)
    return TRUE;

  if (gum_block_recorder_owns_address (self, address) ||
      gum_block_recorder_lookup_cache_region (self, address, &key_index,
          &offset) ||
      _gum_stalker_cache_find_unit (store->cache, address) != NULL)
  {
    return TRUE;
  }

  if (reference->kind == GUM_CODE_REFERENCE_PC_RELATIVE)
    return FALSE;

  if (store->key.user_data_use == GUM_STALKER_USER_DATA_EMBEDDED &&
      store->key.user_data != NULL &&
      value == GUM_ADDRESS (store->key.user_data))
  {
    return TRUE;
  }

  if (address < GUM_CACHE_CONSTANT_LIMIT)
    return TRUE;

  return address == value &&
      !gum_memory_query_protection (GSIZE_TO_POINTER (address), &prot);
}

static gboolean
gum_block_recorder_owns_address (GumBlockRecorder * self,
                                 GumAddress address)
{
  GumStoreRange * range;

  for (range = g_atomic_pointer_get (&self->store->range);
      range != NULL;
      range = range->next)
  {
    const GumAddress base = GUM_ADDRESS (range->base);

    if (address >= base &&
        address - base < range->code_size + range->data_size)
    {
      return TRUE;
    }
  }

  return FALSE;
}

void
_gum_block_recorder_finish (GumBlockRecorder * self,
                            GumExecBlock * block)
{
  self->active = FALSE;

  _gum_code_store_stop_logging_references (self->store, &self->references);

  if (!self->cacheable || (block->flags & ~GUM_EXEC_BLOCK_MODE_MASK) != 0)
    return;

  self->pool_size =
      (guint8 *) _gum_slab_cursor (&block->code_slab->pool->slab) -
      self->pool_start;

  if (!gum_block_recorder_classify_references (self, block))
    return;

  gum_block_recorder_serialize (self, block);
}

static gboolean
gum_block_recorder_classify_references (GumBlockRecorder * self,
                                        GumExecBlock * block)
{
  GumMetalArray * references = &self->references;
  guint i, j;

  for (i = 0; i != references->length; i++)
  {
    const GumCodeReference * reference =
        gum_metal_array_element_at (references, i);
    GumCodePart part;
    gsize offset;
    GumCachedFixup fixup;
    gboolean classified;

    if (!_gum_exec_block_find_code_part (block, reference->field, &part,
          &offset))
    {
      return FALSE;
    }

#ifdef GUM_HAVE_SLOTS_IN_CODE
    if (reference->kind != GUM_CODE_REFERENCE_PC_RELATIVE &&
        part != GUM_CODE_PART_POOL)
    {
      gum_block_recorder_add_data_word (self, part, offset);
    }
#endif

    fixup.target = GUM_CACHED_FIXUP_TARGET_NONE;
    fixup.form = GUM_CACHED_FIXUP_FORM_SLOT;
    fixup.part = part;
    fixup.arg = 0;
    fixup.offset = offset;
    fixup.value = 0;

    switch (reference->kind)
    {
      case GUM_CODE_REFERENCE_ADDRESS:
        classified = gum_block_recorder_classify_address (self, block,
            reference->target, &fixup);
        break;
      case GUM_CODE_REFERENCE_INTEGER:
        classified = TRUE;
        break;
      case GUM_CODE_REFERENCE_PC_RELATIVE:
        classified = gum_block_recorder_classify_branch_target (self, block,
            part, reference, &fixup);
        break;
      default:
        classified = FALSE;
        break;
    }

    if (!classified)
      return FALSE;

    if (fixup.target != GUM_CACHED_FIXUP_TARGET_NONE)
      *((GumCachedFixup *) gum_metal_array_append (&self->fixups)) = fixup;
  }

  for (i = 0; i != references->length; i++)
  {
    const GumCodeReference * reference =
        gum_metal_array_element_at (references, i);
    GumCodePart part;
    gsize offset;

    if (reference->kind != GUM_CODE_REFERENCE_INTEGER)
      continue;

    _gum_exec_block_find_code_part (block, reference->field, &part, &offset);

    for (j = 0; j != self->fixups.length; j++)
    {
      const GumCachedFixup * fixup =
          gum_metal_array_element_at (&self->fixups, j);

      if (fixup->part == part && fixup->offset == offset)
        return FALSE;
    }
  }

  return TRUE;
}

#ifdef GUM_HAVE_SLOTS_IN_CODE
static void
gum_block_recorder_add_data_word (GumBlockRecorder * self,
                                  GumCodePart part,
                                  gsize offset)
{
  GumMetalArray * ranges = &self->data_ranges;
  GumCachedDataRange * range;

  if (ranges->length != 0)
  {
    range = gum_metal_array_element_at (ranges, ranges->length - 1);
    if (range->part == part && range->offset + range->size == offset)
    {
      range->size += sizeof (guint32);
      return;
    }
  }

  range = gum_metal_array_append (ranges);
  range->offset = offset;
  range->size = sizeof (guint32);
  range->part = part;
  range->padding = 0;
}
#endif

static gboolean
gum_block_recorder_classify_address (GumBlockRecorder * self,
                                     GumExecBlock * block,
                                     GumAddress value,
                                     GumCachedFixup * fixup)
{
  const GumAddress address = gum_strip_code_address (value);
  const gboolean is_signed = address != value;
  GumCodeStore * store = self->store;
  guint index;
  gsize offset;
  GumCodePart part;
  const GumStalkerCacheUnit * unit;
  GumPageProtection prot;

  if (address >= GUM_ADDRESS (block) &&
      address - GUM_ADDRESS (block) < sizeof (GumExecBlock))
  {
    fixup->target = GUM_CACHED_FIXUP_TARGET_BLOCK;
    fixup->value = address - GUM_ADDRESS (block);
    return !is_signed;
  }

  if (gum_block_recorder_find_ic_table (self, address, &index, &offset))
  {
    fixup->target = GUM_CACHED_FIXUP_TARGET_IC;
    fixup->arg = index;
    fixup->value = offset;
    return !is_signed;
  }

  if (_gum_exec_block_find_code_part (block, address, &part, &offset))
  {
    fixup->target = GUM_CACHED_FIXUP_TARGET_CODE;
    fixup->arg = part;
    fixup->value = offset;
    return !is_signed;
  }

  if (gum_block_recorder_find_helper (self, address, &index))
  {
    fixup->target = GUM_CACHED_FIXUP_TARGET_HELPER;
    fixup->arg = index;
    return !is_signed;
  }

  if (store->key.user_data_use == GUM_STALKER_USER_DATA_EMBEDDED &&
      store->key.user_data != NULL &&
      value == GUM_ADDRESS (store->key.user_data))
  {
    fixup->target = GUM_CACHED_FIXUP_TARGET_USER_DATA;
    return value >= GUM_CACHE_CONSTANT_LIMIT;
  }

  if (address < GUM_CACHE_CONSTANT_LIMIT)
    return TRUE;

  if (gum_block_recorder_find_cache_region (self, address, &index, &offset))
  {
    fixup->target = GUM_CACHED_FIXUP_TARGET_REGION;
    fixup->form = is_signed
        ? GUM_CACHED_FIXUP_FORM_SIGNED_SLOT
        : GUM_CACHED_FIXUP_FORM_SLOT;
    fixup->arg = index;
    fixup->value = offset;
    return TRUE;
  }

  unit = _gum_stalker_cache_find_unit (store->cache, address);
  if (unit != NULL)
  {
    if (!gum_block_recorder_index_cache_unit (self, unit, &index))
      return FALSE;

    fixup->target = GUM_CACHED_FIXUP_TARGET_IMAGE;
    fixup->form = is_signed
        ? GUM_CACHED_FIXUP_FORM_SIGNED_SLOT
        : GUM_CACHED_FIXUP_FORM_SLOT;
    fixup->arg = index;
    fixup->value = address - unit->base;
    return TRUE;
  }

  return !is_signed &&
      !gum_memory_query_protection (GSIZE_TO_POINTER (address), &prot);
}

static gboolean
gum_block_recorder_find_ic_table (GumBlockRecorder * self,
                                  GumAddress address,
                                  guint * index,
                                  gsize * offset)
{
  GumMetalArray * tables = &self->ic_tables;
  const gsize ic_size = _gum_stalker_get_ic_entry_size (self->store->stalker);
  guint i;

  for (i = 0; i != tables->length; i++)
  {
    GumIcEntry *** element = gum_metal_array_element_at (tables, i);
    GumAddress table = GUM_ADDRESS (*element);

    if (address >= table && address - table <= ic_size)
    {
      *index = i;
      *offset = address - table;
      return TRUE;
    }
  }

  return FALSE;
}

static gboolean
gum_block_recorder_find_cache_region (GumBlockRecorder * self,
                                      GumAddress address,
                                      guint * index,
                                      gsize * offset)
{
  GumMetalArray * regions = &self->regions;
  guint key_index, i;

  if (!gum_block_recorder_lookup_cache_region (self, address, &key_index,
      offset))
  {
    return FALSE;
  }

  for (i = 0; i != regions->length; i++)
  {
    if (*((guint *) gum_metal_array_element_at (regions, i)) == key_index)
    {
      *index = i;
      return TRUE;
    }
  }

  if (regions->length == GUM_CACHED_BLOCK_MAX_REGIONS)
    return FALSE;

  *index = regions->length;
  *((guint *) gum_metal_array_append (regions)) = key_index;
  return TRUE;
}

static gboolean
gum_block_recorder_lookup_cache_region (GumBlockRecorder * self,
                                        GumAddress address,
                                        guint * key_index,
                                        gsize * offset)
{
  GumCodeStore * store = self->store;
  guint i;

  for (i = 0; i != store->key.n_cache_regions; i++)
  {
    const GumMemoryRange * range = &store->key.cache_regions[i].range;

    if (address >= range->base_address &&
        address - range->base_address <= range->size)
    {
      *key_index = i;
      *offset = address - range->base_address;
      return TRUE;
    }
  }

  return FALSE;
}

static gboolean
gum_block_recorder_index_cache_unit (GumBlockRecorder * self,
                                     const GumStalkerCacheUnit * unit,
                                     guint * index)
{
  GumMetalArray * units = &self->units;
  guint i;

  if (unit->duplicated && unit != self->unit &&
      unit != _gum_stalker_cache_get_own_unit (self->store->cache))
  {
    return FALSE;
  }

  for (i = 0; i != units->length; i++)
  {
    if (*((const GumStalkerCacheUnit **)
          gum_metal_array_element_at (units, i)) == unit)
    {
      *index = i;
      return TRUE;
    }
  }

  if (units->length == GUM_CACHED_BLOCK_MAX_UNITS)
    return FALSE;

  *index = units->length;
  *((const GumStalkerCacheUnit **) gum_metal_array_append (units)) = unit;
  return TRUE;
}

static gboolean
gum_block_recorder_classify_branch_target (GumBlockRecorder * self,
                                           GumExecBlock * block,
                                           GumCodePart part,
                                           const GumCodeReference * reference,
                                           GumCachedFixup * fixup)
{
  const GumAddress target = reference->target;
  GumCodePart target_part;
  gsize offset;
  guint index;
  const GumStalkerCacheUnit * unit;

  if (_gum_exec_block_find_code_part (block, target, &target_part, &offset))
  {
    if (target_part != part)
    {
      fixup->target = GUM_CACHED_FIXUP_TARGET_CODE;
      fixup->form = reference->form;
      fixup->arg = target_part;
      fixup->value = offset;
    }
    return TRUE;
  }

  if (gum_block_recorder_find_helper (self, target, &index))
  {
    fixup->target = GUM_CACHED_FIXUP_TARGET_HELPER;
    fixup->form = reference->form;
    fixup->arg = index;
    return TRUE;
  }

  if (gum_block_recorder_find_cache_region (self, target, &index, &offset))
  {
    fixup->target = GUM_CACHED_FIXUP_TARGET_REGION;
    fixup->form = reference->form;
    fixup->arg = index;
    fixup->value = offset;
    return TRUE;
  }

  unit = _gum_stalker_cache_find_unit (self->store->cache, target);
  if (unit != NULL)
  {
    if (!gum_block_recorder_index_cache_unit (self, unit, &index))
      return FALSE;

    fixup->target = GUM_CACHED_FIXUP_TARGET_IMAGE;
    fixup->form = reference->form;
    fixup->arg = index;
    fixup->value = target - unit->base;
    return TRUE;
  }

  return FALSE;
}

static gboolean
gum_block_recorder_find_helper (GumBlockRecorder * self,
                                GumAddress address,
                                guint * index)
{
  guint i;

  for (i = 0; i != GUM_STALKER_N_HELPERS; i++)
  {
    const gpointer helper = self->store->helpers[i];

    if (helper != NULL && GUM_ADDRESS (helper) == address)
    {
      *index = i;
      return TRUE;
    }
  }

  return FALSE;
}

static void
gum_block_recorder_serialize (GumBlockRecorder * self,
                              GumExecBlock * block)
{
  GumCodeStore * store = self->store;
  guint call_target_unit = 0;
  guint64 call_target_offset = 0;
  GumCachedBlockHeader header = { 0, };
  guint i;
  guint64 size;
  guint8 * cursor;
  guint8 * parts[GUM_N_CODE_PARTS];
  GumAddress part_starts[GUM_N_CODE_PARTS];

  if (!_gum_stalker_cache_unit_covers (self->unit,
      GUM_ADDRESS (block->real_start) - self->unit->base, block->real_size))
  {
    return;
  }

  if ((self->flags & GUM_CACHED_BLOCK_CALL_CHECKED) != 0)
  {
    const GumStalkerCacheUnit * unit;

    unit = _gum_stalker_cache_find_unit (store->cache,
        GUM_ADDRESS (self->call_target));
    if (unit == NULL ||
        !gum_block_recorder_index_cache_unit (self, unit, &call_target_unit))
    {
      return;
    }
    call_target_offset = GUM_ADDRESS (self->call_target) - unit->base;
  }

  gum_block_recorder_resolve_links (self);

  header.real_size = block->real_size;
  header.code_size = block->code_size;
  header.slow_size = block->slow_size;
  header.pool_size = self->pool_size;
  header.last_callout_offset = (block->last_callout != NULL)
      ? (guint8 *) block->last_callout - self->pool_start
      : GUM_CACHED_BLOCK_NO_CALLOUT;
  header.flags = self->flags | _gum_cached_block_flags_from_mode (block->flags);
  header.n_ic_tables = self->ic_tables.length;
  header.n_units = self->units.length;
  header.n_regions = self->regions.length;
  header.region_names_size = 0;
  for (i = 0; i != self->regions.length; i++)
  {
    guint region_index =
        *((guint *) gum_metal_array_element_at (&self->regions, i));

    header.region_names_size +=
        strlen (store->key.cache_regions[region_index].name) + 1;
  }
  header.n_fixups = self->fixups.length;
  header.n_excluded_calls = self->excluded_calls.length;
  header.n_links = self->links.length;
  header.cache_data_size = self->cache_data.length;
  header.call_target_unit = call_target_unit;
  header.n_data_ranges = self->data_ranges.length;
  header.call_target_offset = call_target_offset;

  size = _gum_cached_block_measure (&header);
  if (size > G_MAXUINT32)
    return;

  gum_metal_array_ensure_capacity (&self->record, size);
  cursor = self->record.data;
  memset (cursor, 0, size);

  memcpy (cursor, &header, sizeof (header));
  cursor += sizeof (header);

  for (i = 0; i != self->units.length; i++)
  {
    const GumStalkerCacheUnit * unit = *((const GumStalkerCacheUnit **)
        gum_metal_array_element_at (&self->units, i));

    memcpy (cursor, unit->id, GUM_STALKER_CACHE_UNIT_ID_SIZE);
    cursor += GUM_STALKER_CACHE_UNIT_ID_SIZE;
  }

  for (i = 0; i != self->regions.length; i++)
  {
    guint region_index =
        *((guint *) gum_metal_array_element_at (&self->regions, i));
    const gchar * name = store->key.cache_regions[region_index].name;
    gsize length = strlen (name) + 1;

    memcpy (cursor, name, length);
    cursor += length;
  }
  cursor = GUM_ALIGN_POINTER (guint8 *, cursor, 8);

  memcpy (cursor, self->fixups.data,
      self->fixups.length * sizeof (GumCachedFixup));
  cursor += self->fixups.length * sizeof (GumCachedFixup);

  memcpy (cursor, self->excluded_calls.data,
      self->excluded_calls.length * sizeof (GumCachedExcludedCall));
  cursor += self->excluded_calls.length * sizeof (GumCachedExcludedCall);

  memcpy (cursor, self->links.data,
      self->links.length * sizeof (GumCachedLink));
  cursor += self->links.length * sizeof (GumCachedLink);

  memcpy (cursor, self->data_ranges.data,
      self->data_ranges.length * sizeof (GumCachedDataRange));
  cursor += self->data_ranges.length * sizeof (GumCachedDataRange);

  memcpy (cursor, self->cache_data.data, self->cache_data.length);
  cursor += GUM_ALIGN_SIZE (self->cache_data.length, 8);

  memcpy (cursor, block->real_start, block->real_size);
  cursor += GUM_ALIGN_SIZE (block->real_size, 8);

  parts[GUM_CODE_PART_FAST] = cursor;
  part_starts[GUM_CODE_PART_FAST] = GUM_ADDRESS (block->code_start);
  memcpy (cursor, block->code_start, block->code_size);
  cursor += GUM_ALIGN_SIZE (block->code_size, 8);

  parts[GUM_CODE_PART_SLOW] = cursor;
  part_starts[GUM_CODE_PART_SLOW] = GUM_ADDRESS (block->slow_start);
  memcpy (cursor, block->slow_start, block->slow_size);
  cursor += GUM_ALIGN_SIZE (block->slow_size, 8);

  parts[GUM_CODE_PART_POOL] = cursor;
  part_starts[GUM_CODE_PART_POOL] = GUM_ADDRESS (self->pool_start);
  memcpy (cursor, self->pool_start, self->pool_size);

  for (i = 0; i != self->fixups.length; i++)
  {
    const GumCachedFixup * fixup =
        gum_metal_array_element_at (&self->fixups, i);
    guint8 * field = parts[fixup->part] + fixup->offset;

    if (_gum_cached_fixup_is_slot (fixup))
    {
      memset (field, 0, GUM_CACHE_SLOT_SIZE);
    }
    else
    {
      GumAddress field_address = part_starts[fixup->part] + fixup->offset;

      if (!_gum_stalker_apply_fixup_form (fixup->form, field, field_address,
          field_address))
      {
        return;
      }
    }
  }

  self->record.length = size;
}

static void
gum_block_recorder_resolve_links (GumBlockRecorder * self)
{
  GumMetalArray * links = &self->links;
  guint n, i;

  n = 0;
  for (i = 0; i != links->length; i++)
  {
    GumCachedLink link = *((GumCachedLink *)
        gum_metal_array_element_at (links, i));
    const GumStalkerCacheUnit * unit;

    unit = _gum_stalker_cache_find_unit (self->store->cache,
        link.target_offset);
    if (unit != self->unit ||
        !gum_block_recorder_index_cache_unit (self, unit, &link.target_unit))
    {
      continue;
    }
    link.target_offset -= unit->base;

    *((GumCachedLink *) gum_metal_array_element_at (links, n++)) = link;
  }
  links->length = n;
}

void
_gum_block_recorder_maybe_store (GumBlockRecorder * self,
                                 GumExecBlock * block)
{
  GumCodeStore * store = self->store;

  if (store->cache == NULL || self->record.length == 0)
    return;

  _gum_stalker_cache_store (store->cache, store->cache_recipe, self->unit,
      GUM_ADDRESS (block->real_start) - self->unit->base,
      self->record.data, self->record.length);

  self->record.length = 0;
}

#endif

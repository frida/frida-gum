/*
 * Copyright (C) 2014-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumcodestore-priv.h"

#include <string.h>

static GumExecBlockFlags gum_exec_block_query_inherited_flags (
    GumExecBlock * reference, gconstpointer real_address);
static void gum_exec_block_propagate_exclusive_access_state (
    GumExecBlock * block);

GumExecBlock *
_gum_exec_block_build (GumExecCtx * ctx,
                       gpointer real_address,
                       GumExecBlockFlags flags)
{
  GumExecBlock * block;
#ifdef GUM_HAVE_STALKER_CACHE
  const GumStalkerCacheUnit * unit;
  GumImageAdoption adoption;
  GumExecBlock * image_block;
  GumCachedBlockLookup lookup;
#endif

  flags |= gum_exec_block_query_inherited_flags (ctx->store->block_list,
      real_address);

#ifdef GUM_HAVE_STALKER_CACHE
  unit = _gum_code_store_find_cache_unit (ctx->store, ctx, real_address,
      flags);
  adoption = (unit != NULL)
      ? _gum_code_store_adopt_image_block (ctx->store, ctx, unit,
          GSIZE_TO_POINTER (_gum_stalker_encode_code_address (
            GUM_ADDRESS (real_address), flags)),
          &image_block)
      : GUM_IMAGE_ADOPTION_UNAVAILABLE;
  if (adoption == GUM_IMAGE_ADOPTION_DONE)
  {
    block = image_block;
    g_atomic_int_inc (&ctx->stalker->cached_block_loads);
  }
  else if (adoption == GUM_IMAGE_ADOPTION_DEFERRED)
  {
    block = image_block;
  }
  else
  {
    block = _gum_exec_block_new (ctx, real_address, flags);

    lookup = (unit != NULL && adoption != GUM_IMAGE_ADOPTION_REJECTED)
        ? _gum_cached_block_load (ctx, block, unit)
        : GUM_CACHED_BLOCK_MISSING;
    if (unit == NULL ||
        lookup == GUM_CACHED_BLOCK_WITHHOLDING ||
        lookup == GUM_CACHED_BLOCK_DEFERRED)
    {
      _gum_exec_ctx_compile_new_block (ctx, block);
    }
    else if (lookup == GUM_CACHED_BLOCK_MISSING)
    {
      _gum_block_recorder_start (&ctx->store->recorder, unit);
      _gum_exec_ctx_compile_new_block (ctx, block);
      _gum_block_recorder_finish (&ctx->store->recorder, block);
    }
    else
    {
      g_atomic_int_inc (&ctx->stalker->cached_block_loads);
    }

    _gum_exec_block_commit (block);

    if (adoption != GUM_IMAGE_ADOPTION_UNAVAILABLE)
      _gum_exec_block_forward (image_block, block);
  }
#else
  block = _gum_exec_block_new (ctx, real_address, flags);
  _gum_exec_ctx_compile_new_block (ctx, block);
  _gum_exec_block_commit (block);
#endif

  gum_exec_block_propagate_exclusive_access_state (block);

  return block;
}

static GumExecBlockFlags
gum_exec_block_query_inherited_flags (GumExecBlock * reference,
                                      gconstpointer real_address)
{
  GumExecBlock * cur;

  for (cur = reference; cur != NULL; cur = cur->next)
  {
    if ((cur->flags & GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS) == 0)
      return 0;

    if ((const guint8 *) real_address >= cur->real_start &&
        (const guint8 *) real_address < cur->real_start + cur->real_size)
    {
      return GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS;
    }
  }

  return 0;
}

GumExecBlock *
_gum_exec_block_new (GumExecCtx * ctx,
                     gpointer real_address,
                     GumExecBlockFlags flags)
{
  GumCodeStore * store = ctx->store;
  GumStalker * stalker = store->stalker;
  GumExecBlock * block;
  GumCodeSlab * code_slab;
  GumSlowSlab * slow_slab;
  GumDataSlab * data_slab;
  gpointer trampoline;
  gsize code_available, slow_available;

  _gum_code_store_maybe_create_new_code_slabs (store, ctx);
  _gum_code_store_maybe_create_new_data_slab (store);

  code_slab = store->code_slab;
  slow_slab = store->slow_slab;
  data_slab = store->data_slab;

  _gum_slab_reserve (&code_slab->slab,
      _gum_code_slab_compute_entry_padding (code_slab));
  trampoline =
      _gum_slab_reserve (&code_slab->slab, GUM_STALKER_TRAMPOLINE_SIZE);

  code_available = _gum_slab_available (&code_slab->slab);
  slow_available = _gum_slab_available (&slow_slab->slab);

  block = _gum_slab_reserve (&data_slab->slab, sizeof (GumExecBlock));

  block->next = store->block_list;
  store->block_list = block;

  block->store = store;
  block->code_slab = code_slab;
  block->slow_slab = slow_slab;

  block->real_start = real_address;
  block->code_start = _gum_slab_cursor (&code_slab->slab);
  block->slow_start = _gum_slab_cursor (&slow_slab->slab);

  block->flags = flags;
#ifdef GUM_HAVE_ENCODED_IC_ENTRIES
  _gum_exec_block_encode_ic_entry (block);
#endif

  _gum_stalker_thaw (stalker, trampoline,
      GUM_STALKER_TRAMPOLINE_SIZE + code_available);
  _gum_stalker_thaw (stalker, block->slow_start, slow_available);

  _gum_exec_block_write_trampoline (block);

  return block;
}

void
_gum_exec_block_commit (GumExecBlock * block)
{
  GumStalker * stalker = block->store->stalker;
  gsize snapshot_size;

  snapshot_size =
      _gum_stalker_snapshot_space_needed_for (stalker, block->real_size);
  memcpy (_gum_slab_writable (&block->code_slab->slab,
        _gum_exec_block_get_snapshot_start (block)),
      block->real_start, snapshot_size);

  block->capacity = block->code_size + snapshot_size;

  _gum_slab_reserve (&block->code_slab->slab, block->capacity);
  _gum_stalker_freeze (stalker, _gum_exec_block_get_trampoline (block),
      GUM_STALKER_TRAMPOLINE_SIZE + block->code_size);

  _gum_slab_reserve (&block->slow_slab->slab, block->slow_size);
  _gum_stalker_freeze (stalker, block->slow_start, block->slow_size);
}

gpointer
_gum_exec_block_get_snapshot_start (GumExecBlock * block)
{
  return block->code_start + block->code_size;
}

gpointer
_gum_exec_block_get_trampoline (GumExecBlock * block)
{
  return block->code_start - GUM_STALKER_TRAMPOLINE_SIZE;
}

#ifdef GUM_HAVE_STALKER_CACHE
void
_gum_exec_block_forward (GumExecBlock * block,
                         GumExecBlock * target)
{
  block->storage_block = target;
  block->invalidated = FALSE;
  _gum_exec_block_update_patch_point (block);
}
#endif

void
_gum_exec_block_update_patch_point (GumExecBlock * block)
{
  _gum_exec_block_route_entry (block,
      _gum_exec_block_compute_entry_target (block), GUM_FIELD_WRITE_PATCH,
      NULL);
}

gconstpointer
_gum_exec_block_compute_entry_target (GumExecBlock * block)
{
  if (block->invalidated ||
      _gum_code_store_awaits_activation_at (block->store,
          _gum_exec_block_get_real_address (block)))
  {
    return _gum_exec_block_get_trampoline (block);
  }

  if (block->storage_block == NULL)
    return NULL;

  return _gum_exec_block_get_body (block->storage_block);
}

gpointer
_gum_exec_block_get_body (GumExecBlock * block)
{
  return block->code_start + GUM_STALKER_BODY_OFFSET;
}

static void
gum_exec_block_propagate_exclusive_access_state (GumExecBlock * block)
{
  GumExecBlock * block_containing_load, * cur;
  guint i;

  if ((block->flags & GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS) != 0)
    return;

  if ((block->flags & GUM_EXEC_BLOCK_HAS_EXCLUSIVE_STORE) == 0)
    return;

  block_containing_load = NULL;
  for (cur = block, i = 0;
      cur != NULL && i != GUM_EXCLUSIVE_ACCESS_MAX_DEPTH;
      cur = cur->next, i++)
  {
    if ((cur->flags & GUM_EXEC_BLOCK_HAS_EXCLUSIVE_LOAD) != 0)
    {
      block_containing_load = cur;
      break;
    }
  }
  if (block_containing_load == NULL)
    return;

  for (cur = block; TRUE; cur = cur->next)
  {
    _gum_exec_block_add_flags (cur, GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS);
    _gum_exec_block_invalidate (cur);
#ifdef GUM_HAVE_STALKER_CACHE
    _gum_code_store_withhold_block (cur->store, cur);
    _gum_code_store_spread_exclusive_access (cur->store, cur);
#endif

    if (cur == block_containing_load)
      break;
  }
}

void
_gum_exec_block_add_flags (GumExecBlock * block,
                           GumExecBlockFlags flags)
{
  g_atomic_int_or (&block->flags, flags);
}

void
_gum_exec_block_invalidate (GumExecBlock * block)
{
  block->invalidated = TRUE;
  _gum_exec_block_update_patch_point (block);
}

void
_gum_exec_block_clear (GumExecBlock * block)
{
  _gum_exec_block_release_callouts (block);

  block->storage_block = NULL;
}

void
_gum_exec_block_release_callouts (GumExecBlock * block)
{
  const GumCalloutEntry * entry;

  for (entry = block->last_callout; entry != NULL; entry = entry->next)
  {
    if (entry->data_destroy != NULL)
      entry->data_destroy (entry->data);
  }
  block->last_callout = NULL;
}

void
_gum_exec_block_replace (GumExecBlock * block,
                         GumExecCtx * ctx)
{
  block->storage_block = _gum_exec_ctx_compile_storage_block (ctx, block);
  block->invalidated = FALSE;
  _gum_exec_block_update_patch_point (block);
}

gconstpointer
_gum_exec_block_resolve_entry (GumExecBlock * block,
                               gconstpointer target)
{
  GumCodeStore * store = block->store;
  gpointer trampoline = _gum_exec_block_get_trampoline (block);
  gconstpointer far_target = NULL;

  if (target != NULL && target != trampoline &&
      !_gum_code_store_can_enter_directly (store,
        _gum_exec_block_get_patch_point (block), target))
  {
    far_target = target;
    target = trampoline;
  }

  g_atomic_pointer_set (&block->far_target, far_target);

  return target;
}

gpointer
_gum_exec_block_get_patch_point (GumExecBlock * block)
{
  return block->code_start + GUM_STALKER_ENTRY_FIELD_OFFSET;
}

gboolean
_gum_exec_block_matches_real_code (GumExecBlock * block)
{
  GumExecBlock * version = (block->storage_block != NULL)
      ? block->storage_block
      : block;

  return memcmp (block->real_start,
      _gum_exec_block_get_snapshot_start (version), version->real_size) == 0;
}

GumIcEntry *
_gum_exec_block_get_ic_entry (GumExecBlock * block)
{
#ifdef GUM_HAVE_ENCODED_IC_ENTRIES
  return &block->ic_entry;
#else
  G_STATIC_ASSERT (G_STRUCT_OFFSET (GumExecBlock, code_start) ==
      G_STRUCT_OFFSET (GumExecBlock, real_start) +
      G_STRUCT_OFFSET (GumIcEntry, code_start));

  return (GumIcEntry *) &block->real_start;
#endif
}

#ifdef GUM_HAVE_ENCODED_IC_ENTRIES

void
_gum_exec_block_encode_ic_entry (GumExecBlock * block)
{
  block->ic_entry.real_start = GSIZE_TO_POINTER (
      _gum_stalker_encode_code_address (GUM_ADDRESS (block->real_start),
          block->flags));
  block->ic_entry.code_start = GSIZE_TO_POINTER (
      _gum_stalker_encode_code_address (GUM_ADDRESS (block->code_start),
          block->flags));
}

#endif

#ifdef GUM_HAVE_UNWIND_PC_TRANSLATION
void
_gum_exec_block_add_excluded_call (GumExecBlock * block,
                                   GumAddress return_address,
                                   gsize code_offset,
                                   gpointer real_return_address)
{
  GumCodeStore * store = block->store;

  _gum_address_map_insert (&store->excluded_calls,
      GSIZE_TO_POINTER (return_address), real_return_address);

#ifdef GUM_HAVE_STALKER_CACHE
  if (store->recorder.active)
  {
    GumCachedExcludedCall * call;

    call = gum_metal_array_append (&store->recorder.excluded_calls);
    call->code_offset = code_offset;
    call->real_offset = (guint8 *) real_return_address - block->real_start;
  }
#endif
}
#endif

#ifdef GUM_HAVE_STALKER_CACHE
GumStalkerRestoreResult
_gum_exec_block_restore (GumExecBlock * block,
                         GumExecCtx * ctx,
                         gconstpointer cache_data,
                         gsize cache_data_size)
{
  GumStalkerRestoreResult result;
  GumStalkerCachedBlock details;

  _gum_exec_block_describe_cached (block, cache_data, cache_data_size,
      &details);
  result = GUM_STALKER_RESTORE_ACCEPTED;

  _gum_exec_ctx_restore_blocks (ctx, &details, 1, &details, &result);

  return result;
}

void
_gum_exec_block_describe_cached (GumExecBlock * block,
                                 gconstpointer cache_data,
                                 gsize cache_data_size,
                                 GumStalkerCachedBlock * details)
{
  details->real_start = block->real_start;
  details->real_size = block->real_size;
  details->code_start = block->code_start;
  details->code_size = block->code_size;
  details->cache_data = (cache_data_size != 0) ? cache_data : NULL;
  details->cache_data_size = cache_data_size;
}

void
_gum_exec_block_restore_excluded_calls (GumExecBlock * block,
                                        const GumCachedExcludedCall * calls,
                                        guint n_calls)
{
#ifdef GUM_HAVE_UNWIND_PC_TRANSLATION
  guint i;

  for (i = 0; i != n_calls; i++)
  {
    const GumCachedExcludedCall * call = &calls[i];

    _gum_address_map_insert (&block->store->excluded_calls,
        block->code_start + call->code_offset,
        block->real_start + call->real_offset);
  }
#endif
}

gboolean
_gum_exec_block_find_code_part (GumExecBlock * block,
                                GumAddress address,
                                GumCodePart * part,
                                gsize * offset)
{
  const GumBlockRecorder * recorder = &block->store->recorder;
  const GumAddress code_start = GUM_ADDRESS (block->code_start);
  const GumAddress slow_start = GUM_ADDRESS (block->slow_start);
  const GumAddress pool_start = GUM_ADDRESS (recorder->pool_start);

  if (address >= code_start && address - code_start <= block->code_size)
  {
    *part = GUM_CODE_PART_FAST;
    *offset = address - code_start;
    return TRUE;
  }

  if (address >= slow_start && address - slow_start <= block->slow_size)
  {
    *part = GUM_CODE_PART_SLOW;
    *offset = address - slow_start;
    return TRUE;
  }

  if (address >= pool_start && address - pool_start <= recorder->pool_size)
  {
    *part = GUM_CODE_PART_POOL;
    *offset = address - pool_start;
    return TRUE;
  }

  return FALSE;
}

gpointer
_gum_exec_block_get_entry (GumExecBlock * block)
{
  return GSIZE_TO_POINTER (_gum_stalker_encode_code_address (
      GUM_ADDRESS (block->code_start), block->flags));
}
#endif

gconstpointer
_gum_exec_block_get_real_address (GumExecBlock * block)
{
  return GSIZE_TO_POINTER (_gum_stalker_encode_code_address (
      GUM_ADDRESS (block->real_start), block->flags));
}

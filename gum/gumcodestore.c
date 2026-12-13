/*
 * Copyright (C) 2014-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumcodestore-priv.h"

#include "gummemory-priv.h"

#include <stdlib.h>
#include <string.h>

#define GUM_DATA_BLOCK_MIN_CAPACITY (sizeof (GumExecBlock) + 1024)
#define GUM_DEPARTURE_HOLD_MSEC 100
#ifdef GUM_STALKER_EXCLUDED_CALL_RETURN_INDEX_BITS
# define GUM_EXCLUDED_CALL_RETURNS_SIZE \
    (((gsize) 1 << GUM_STALKER_EXCLUDED_CALL_RETURN_INDEX_BITS) * \
     sizeof (GumExcludedCallReturn *))
#endif

static GumCodeStore * gum_code_store_find_shared (GumStalker * stalker,
    const GumCodeStoreKey * key);
static GumCodeStore * gum_code_store_new (GumStalker * stalker,
    GumCodeStoreKey * key, GumExecCtx * owner);
static void gum_code_store_setup_cache (GumCodeStore * store);
static GumCodeSlab * gum_code_store_add_code_slab (GumCodeStore * store,
    GumCodeSlab * code_slab);
static GumSlowSlab * gum_code_store_add_slow_slab (GumCodeStore * store,
    GumSlowSlab * slow_slab);
static GumDataSlab * gum_code_store_add_data_slab (GumCodeStore * store,
    GumDataSlab * data_slab);
static void gum_code_store_write_helpers (GumCodeStore * store,
    GumExecCtx * ctx);
static void gum_code_store_dispose (GumCodeStore * store);
static void gum_code_store_clear_image_blocks (GumCodeStore * store);
static void gum_code_store_free (GumCodeStore * store);
static void gum_code_store_teardown_cache (GumCodeStore * store);
static void gum_code_store_try_summon (GumCodeStore * store);
static void gum_code_store_summon_blocks (GumCodeStore * store);
static void gum_code_store_summon_blocks_on_thread (GumThreadId thread_id,
    GumCpuContext * cpu_context, gpointer user_data);
static void gum_code_store_patch_summons (GumCodeStore * store);
static void gum_code_store_start_departure_hold_clock (GumCodeStore * store);
static void gum_code_store_ensure_data_capacity (GumCodeStore * store,
    gsize size);
static void gum_code_store_summon_image_blocks (GumCodeStore * store);
static GumStoreImage * gum_code_store_find_image_block (GumCodeStore * store,
    gconstpointer address, guint * index);
static gboolean gum_tail_slot_can_reach (gconstpointer code, gsize size,
    gconstpointer target);
static gboolean gum_code_store_is_excluding (GumCodeStore * store,
    gconstpointer address);
static gboolean gum_code_store_has_exclusions (GumCodeStore * store);
static gboolean gum_code_store_ic_table_contains (GumCodeStore * store,
    GumIcEntry ** table, gconstpointer real_start);
static void gum_code_store_insert_ic_entry (GumCodeStore * store,
    GumIcEntry ** table, GumIcEntry * entry);
static gpointer gum_code_store_write_far_link_stub (GumCodeStore * store,
    GumExecCtx * ctx, gconstpointer link_site, gpointer target);
static void gum_code_store_patch_field (GumCodeStore * store, GumSlab * slab,
    gpointer location, guint32 value);
static void gum_code_store_write_field (GumCodeStore * store, GumSlab * slab,
    gpointer location, guint32 value);
static void gum_code_store_write_code (GumSlab * slab, gconstpointer location,
    guint32 value);
static void gum_code_store_update_entries_at (GumCodeStore * store,
    gconstpointer address);
static gpointer gum_code_store_take_data (GumCodeStore * store, gsize size);
static void gum_code_store_add_range (GumCodeStore * store,
    gsize min_code_size);
static gpointer gum_code_store_take_code (GumCodeStore * store, gsize size);
static gboolean gum_code_store_is_foreign_libgum (GumCodeStore * store,
    const GumStalkerCacheUnit * unit);
static GumStoreImage * gum_code_store_obtain_image (GumCodeStore * store,
    GumExecCtx * ctx, const GumStalkerCacheUnit * unit,
    gconstpointer requested_address);
static gboolean gum_code_store_key_is_shareable (const GumCodeStoreKey * self,
    GumStalker * stalker);
static void gum_code_store_key_clear (GumCodeStoreKey * self);
static gboolean gum_code_store_key_equals (const GumCodeStoreKey * self,
    const GumCodeStoreKey * other);
static gboolean gum_code_store_key_cache_regions_equal (
    const GumStalkerCacheRegion * a, guint n_a, const GumStalkerCacheRegion * b,
    guint n_b);
static gboolean gum_code_store_key_exclusions_equal (const GumMemoryRange * a,
    guint n_a, const GumMemoryRange * b, guint n_b);
static gint gum_code_store_key_classify_trust (gint trust_threshold);
static void gum_store_range_commit (gpointer address, gsize size,
    GumPageProtection prot);
static void gum_store_range_free (GumStoreRange * self);
static void gum_data_slab_init (GumDataSlab * data_slab, gsize slab_size);
static GumDataSlab * gum_data_slab_new (GumCodeStore * store, gsize slab_size);
static void gum_code_slab_init (GumCodeSlab * code_slab, gsize slab_size,
    gssize writable_delta, GumDataSlab * pool, GumStalker * stalker);
static GumCodeSlab * gum_code_slab_new (GumCodeStore * store);
static void gum_slow_slab_init (GumSlowSlab * slow_slab, gsize slab_size,
    gssize writable_delta, GumDataSlab * pool, GumStalker * stalker);
static void gum_address_map_init (GumAddressMap * self, GumCodeStore * store);
static GumAddressMapEntry * gum_address_map_find (GumAddressMap * self,
    gconstpointer key);
static gsize gum_address_map_hash (GumAddressMap * self, gconstpointer key);
static void gum_address_map_grow (GumAddressMap * self);
static GumAddressMapEntry * gum_address_map_new_entry (GumAddressMap * self);
static gpointer gum_slab_try_reserve (GumSlab * self, gsize size);
static gpointer gum_slab_start (GumSlab * self);
static void gum_slab_init (GumSlab * slab, gsize slab_size, gsize header_size);
static gint gum_compare_code_patches (gconstpointer a, gconstpointer b);
static gpointer gum_code_write_batch_find_page (GumCodeWriteBatch * self,
    const GumStalkerCacheCodePatch * patch);
static void gum_code_write_batch_queue (GumCodeWriteBatch * self,
    gconstpointer location, guint32 value);

#ifdef GUM_HAVE_VACANT_IC_ENTRY
GumIcEntry _gum_vacant_ic_entry = { GSIZE_TO_POINTER (G_MAXSIZE), NULL };
#endif

void
_gum_code_store_join (GumStalker * stalker,
                      GumExecCtx * ctx,
                      GumCodeStoreKey * key)
{
  GumCodeStore * store;
  gboolean shareable;

  shareable = gum_code_store_key_is_shareable (key, stalker);

  GUM_STALKER_LOCK (stalker);

  store = shareable ? gum_code_store_find_shared (stalker, key) : NULL;
  if (store != NULL)
  {
    store->ref_count++;
    ctx->store = store;

    gum_code_store_key_clear (key);
  }
  else
  {
    store = gum_code_store_new (stalker, key, shareable ? NULL : ctx);
    ctx->store = store;

    gum_code_store_write_helpers (store, ctx);

    if (shareable)
      stalker->shared_stores = g_slist_prepend (stalker->shared_stores, store);
  }

  GUM_STALKER_UNLOCK (stalker);
}

static GumCodeStore *
gum_code_store_find_shared (GumStalker * stalker,
                            const GumCodeStoreKey * key)
{
  GSList * cur;

  for (cur = stalker->shared_stores; cur != NULL; cur = cur->next)
  {
    GumCodeStore * store = cur->data;

    if (gum_code_store_key_equals (&store->key, key))
      return store;
  }

  return NULL;
}

static GumCodeStore *
gum_code_store_new (GumStalker * stalker,
                    GumCodeStoreKey * key,
                    GumExecCtx * owner)
{
  GumCodeStore * store;
  GumPoolGeometry pool_geometry;
  goffset slow_slab_offset, scratch_slab_offset;
  GumStoreRange * range;
  guint8 * base;
  GumDataSlab * pool_slab;
  GumCodeSlab * code_slab;
  GumSlowSlab * slow_slab;

  _gum_stalker_compute_pool_geometry (stalker, key, &pool_geometry);
  slow_slab_offset = stalker->pool_slab_offset + pool_geometry.initial_size;
  scratch_slab_offset = slow_slab_offset + stalker->slow_slab_size_initial;

  range = _gum_store_range_new (stalker, (owner == NULL)
      ? stalker->shared_code_range_size
      : stalker->private_code_range_size);
  base = _gum_store_range_take_code (range,
      scratch_slab_offset + stalker->scratch_slab_size);

  store = (GumCodeStore *) base;

  store->stalker = g_object_ref (stalker);
  store->key = *key;
  store->owner = owner;
  store->ref_count = 1;
  store->ctx_slot = &_gum_stalker_exec_ctx_slot;

  _gum_code_store_writers_init (&store->writers, stalker, key);

  store->transform_block_impl =
      GUM_STALKER_TRANSFORMER_GET_IFACE (key->transformer)->transform_block;
  store->branch_target_index_bits = (owner == NULL)
      ? GUM_STALKER_SHARED_BRANCH_TARGET_INDEX_BITS
      : GUM_STALKER_PRIVATE_BRANCH_TARGET_INDEX_BITS;
  store->range = range;
  store->unit_size = stalker->code_slab_size_dynamic +
      pool_geometry.dynamic_size + stalker->slow_slab_size_dynamic;
  store->pool_slab_size_dynamic = pool_geometry.dynamic_size;
  store->block_pool_reserve = pool_geometry.block_reserve;
  gum_code_store_setup_cache (store);

  gum_spinlock_init (&store->code_lock);

  pool_slab = (GumDataSlab *) (base + stalker->pool_slab_offset);
  gum_data_slab_init (pool_slab, pool_geometry.initial_size);

  code_slab = (GumCodeSlab *) (base + stalker->code_slab_offset);
  gum_code_slab_init (code_slab, stalker->code_slab_size_initial,
      range->writable_delta, pool_slab, stalker);
  gum_code_store_add_code_slab (store, code_slab);

  slow_slab = (GumSlowSlab *) (base + slow_slab_offset);
  gum_slow_slab_init (slow_slab, stalker->slow_slab_size_initial,
      range->writable_delta, pool_slab, stalker);
  gum_code_store_add_slow_slab (store, slow_slab);

  gum_code_store_add_data_slab (store,
      gum_data_slab_new (store, stalker->data_slab_size_initial));

  store->scratch_slab = (GumCodeSlab *) (base + scratch_slab_offset);
  _gum_code_slab_init_scratch (store->scratch_slab, stalker->scratch_slab_size);

  gum_address_map_init (&store->mappings, store);
  gum_address_map_init (&store->detached_blocks, store);
  store->branch_targets = gum_memory_allocate (NULL,
      _gum_code_store_compute_branch_targets_size (
        store->branch_target_index_bits),
      stalker->page_size, GUM_PAGE_RW);
  _gum_code_store_vacate_ic_slots (store->branch_targets,
      ((gsize) 1 << store->branch_target_index_bits) + 1);
  gum_address_map_init (&store->excluded_call_targets, store);
#ifdef GUM_STALKER_EXCLUDED_CALL_RETURN_INDEX_BITS
  store->excluded_call_returns = gum_memory_allocate (NULL,
      GUM_EXCLUDED_CALL_RETURNS_SIZE, stalker->page_size, GUM_PAGE_RW);
#endif

  gum_metal_array_init (&store->pending_activations,
      sizeof (GumPendingActivation));
  store->tails = NULL;
  store->free_tails = NULL;

#ifdef GUM_HAVE_UNWIND_PC_TRANSLATION
  gum_address_map_init (&store->excluded_calls, store);
#endif

  return store;
}

static void
gum_code_store_setup_cache (GumCodeStore * store)
{
  GumCodeStoreKey * key = &store->key;
  GumBlockRecorder * recorder = &store->recorder;
  GumStalker * stalker = store->stalker;
  const GumStalkerCacheUnit * libgum;
  GumCacheRecipe recipe;
  guint i;
  GByteArray * recipe_bytes;

  store->cache = NULL;
  recorder->store = store;
  recorder->active = FALSE;

  if (key->cache == NULL || key->cache_key == NULL)
    return;

  libgum = _gum_stalker_cache_get_own_unit (key->cache);

  memset (&recipe, 0, sizeof (recipe));
  recipe.format_version = GUM_CACHED_BLOCK_FORMAT_VERSION;
  recipe.cpu_type = GUM_STALKER_CPU_TYPE;
  recipe.code_version = GUM_STALKER_CODE_VERSION;
  memcpy (recipe.libgum_id, libgum->id, sizeof (recipe.libgum_id));
  recipe.sink_mask = key->sink_mask & ~GUM_COMPILE;
  recipe.user_data_use = key->user_data_use;
  recipe.ic_entries = stalker->ic_entries;
  recipe.branch_target_index_bits = store->branch_target_index_bits;
  recipe.trust_class = key->trust_class;
  recipe.code_features = _gum_stalker_query_code_features (stalker);
  recipe.n_exec_ctx_cells = store->ctx_slot->n_cells;
  for (i = 0; i != store->ctx_slot->n_cells; i++)
    recipe.exec_ctx_cells[i] = store->ctx_slot->cells[i].layout;
  recipe.recompile_impl_offset =
      gum_strip_code_address (_gum_stalker_get_recompile_impl ()) -
      libgum->base;
  recipe.image_span_size =
      MIN (stalker->cache_image_span_size, store->range->code_size);
  recipe.image_data_group_size =
      (recipe.image_span_size / 2) - stalker->range_header_size;

  recipe_bytes = g_byte_array_new ();
  g_byte_array_append (recipe_bytes, (const guint8 *) &recipe,
      sizeof (recipe));
  g_byte_array_append (recipe_bytes, (const guint8 *) key->cache_key,
      strlen (key->cache_key));

  store->cache = key->cache;
  store->cache_recipe = _gum_stalker_cache_obtain_recipe (key->cache,
      recipe_bytes->data, recipe_bytes->len,
      _gum_cache_image_builder_build_image);
  store->images = gum_metal_hash_table_new_full (NULL, NULL, NULL,
      (GDestroyNotify) _gum_store_image_free);

  g_byte_array_unref (recipe_bytes);

  _gum_code_store_writers_init_logs (&store->writers);
  gum_metal_array_init (&recorder->references, sizeof (GumCodeReference));
  gum_metal_array_init (&recorder->kept_references, sizeof (GumCodeReference));
  gum_metal_array_init (&recorder->ic_tables, sizeof (GumIcEntry **));
  gum_metal_array_init (&recorder->excluded_calls,
      sizeof (GumCachedExcludedCall));
  gum_metal_array_init (&recorder->links, sizeof (GumCachedLink));
  gum_metal_array_init (&recorder->data_ranges, sizeof (GumCachedDataRange));
  gum_metal_array_init (&recorder->cache_data, sizeof (guint8));
  gum_metal_array_init (&recorder->fixups, sizeof (GumCachedFixup));
  gum_metal_array_init (&recorder->units, sizeof (GumStalkerCacheUnit *));
  gum_metal_array_init (&recorder->regions, sizeof (guint));
  gum_metal_array_init (&recorder->record, sizeof (guint8));
}

static GumCodeSlab *
gum_code_store_add_code_slab (GumCodeStore * store,
                              GumCodeSlab * code_slab)
{
  code_slab->slab.next = &store->code_slab->slab;
  g_atomic_pointer_set (&store->code_slab, code_slab);
  return code_slab;
}

static GumSlowSlab *
gum_code_store_add_slow_slab (GumCodeStore * store,
                              GumSlowSlab * slow_slab)
{
  slow_slab->slab.next = &store->slow_slab->slab;
  g_atomic_pointer_set (&store->slow_slab, slow_slab);
  return slow_slab;
}

static GumDataSlab *
gum_code_store_add_data_slab (GumCodeStore * store,
                              GumDataSlab * data_slab)
{
  data_slab->slab.next = &store->data_slab->slab;
  g_atomic_pointer_set (&store->data_slab, data_slab);
  return data_slab;
}

gsize
_gum_code_store_compute_branch_targets_size (guint index_bits)
{
  return GUM_ALIGN_SIZE ((((gsize) 1 << index_bits) + 1) *
      sizeof (GumIcEntry *), gum_query_page_size ());
}

static void
gum_code_store_write_helpers (GumCodeStore * store,
                              GumExecCtx * ctx)
{
  GumCodeSlab * code_slab = store->code_slab;
  GumSlab * slab = &code_slab->slab;
  guint i;

  for (i = 0; i != GUM_STALKER_N_HELPERS; i++)
  {
    gpointer start = _gum_slab_cursor (slab);
    gsize size;

    _gum_stalker_thaw (store->stalker, start, _gum_slab_available (slab));

    size = _gum_exec_ctx_put_helper (ctx, i, code_slab, start);
    store->helpers[i] = (size != 0) ? start : NULL;

    _gum_stalker_freeze (store->stalker, start, size);
    _gum_slab_reserve (slab, size);
  }

  for (i = 0; i != GUM_STALKER_N_INVALIDATORS; i++)
  {
    gpointer invalidator = store->helpers[GUM_STALKER_FIRST_INVALIDATOR + i];

    code_slab->invalidators[i] = invalidator;
    store->slow_slab->invalidators[i] = invalidator;
  }
}

void
_gum_code_store_leave (GumStalker * stalker,
                       GumExecCtx * ctx)
{
  _gum_code_store_unref (stalker, ctx->store);
}

void
_gum_code_store_unref (GumStalker * stalker,
                       GumCodeStore * store)
{
  gboolean was_last_user;

  GUM_STALKER_LOCK (stalker);

  was_last_user = --store->ref_count == 0;
  if (was_last_user && store->owner == NULL)
    stalker->shared_stores = g_slist_remove (stalker->shared_stores, store);

  GUM_STALKER_UNLOCK (stalker);

  if (!was_last_user)
    return;

  gum_code_store_dispose (store);
  gum_code_store_free (store);
}

static void
gum_code_store_dispose (GumCodeStore * store)
{
  GumStalker * stalker = store->stalker;
  GumSlab * slab;
  GumExecBlock * block;

  for (slab = &store->code_slab->slab; slab != NULL; slab = slab->next)
  {
    _gum_stalker_thaw (stalker, gum_slab_start (slab), slab->offset);
  }

  for (slab = &store->slow_slab->slab; slab != NULL; slab = slab->next)
  {
    _gum_stalker_thaw (stalker, gum_slab_start (slab), slab->offset);
  }

  for (block = store->block_list; block != NULL; block = block->next)
  {
    _gum_exec_block_clear (block);
  }

  gum_code_store_clear_image_blocks (store);
}

static void
gum_code_store_clear_image_blocks (GumCodeStore * store)
{
  GumMetalHashTableIter iter;
  GumStoreImage * image;

  if (store->cache == NULL)
    return;

  gum_metal_hash_table_iter_init (&iter, store->images);
  while (gum_metal_hash_table_iter_next (&iter, NULL, (gpointer *) &image))
  {
    guint i;

    if (image->spans == NULL)
      continue;

    for (i = 0; i != image->n_blocks; i++)
      _gum_exec_block_clear (_gum_store_image_get_block (image, i));
  }
}

static void
gum_code_store_free (GumCodeStore * store)
{
  GumStalker * stalker = store->stalker;
  GumStoreRange * range;

  gum_code_store_teardown_cache (store);

  gum_code_store_key_clear (&store->key);

  gum_metal_array_free (&store->pending_activations);

  while (store->tails != NULL)
  {
    GumTailSlot * slot = store->tails;

    store->tails = slot->sibling;
    g_free (slot);
  }

  _gum_code_store_writers_clear (&store->writers);

  gum_memory_free (store->branch_targets,
      _gum_code_store_compute_branch_targets_size (
        store->branch_target_index_bits));
#ifdef GUM_STALKER_EXCLUDED_CALL_RETURN_INDEX_BITS
  gum_memory_free (store->excluded_call_returns,
      GUM_EXCLUDED_CALL_RETURNS_SIZE);
#endif

  range = store->range;
  while (range != NULL)
  {
    GumStoreRange * next = range->next;
    gum_store_range_free (range);
    range = next;
  }

  g_object_unref (stalker);
}

static void
gum_code_store_teardown_cache (GumCodeStore * store)
{
  GumBlockRecorder * recorder = &store->recorder;

  if (store->cache == NULL)
    return;

  gum_metal_array_free (&recorder->record);
  gum_metal_array_free (&recorder->regions);
  gum_metal_array_free (&recorder->units);
  gum_metal_array_free (&recorder->fixups);
  gum_metal_array_free (&recorder->cache_data);
  gum_metal_array_free (&recorder->data_ranges);
  gum_metal_array_free (&recorder->links);
  gum_metal_array_free (&recorder->excluded_calls);
  gum_metal_array_free (&recorder->ic_tables);
  gum_metal_array_free (&recorder->kept_references);
  gum_metal_array_free (&recorder->references);
  _gum_code_store_writers_clear_logs (&store->writers);

  gum_metal_hash_table_unref (store->images);

  _gum_stalker_cache_flush (store->cache);
  store->cache = NULL;
}

gboolean
_gum_code_store_is_shareable (GumCodeStore * store)
{
  return store->owner == NULL;
}

#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE
gboolean
_gum_code_store_is_thread_agnostic (GumCodeStore * store)
{
  if (store->cache != NULL)
    return TRUE;

  return _gum_code_store_is_shareable (store);
}
#endif

void
_gum_code_store_unlock (GumCodeStore * store)
{
  gum_spinlock_release (&store->code_lock);

  if (g_atomic_int_get (&store->summon_requested))
    gum_code_store_try_summon (store);
}

static void
gum_code_store_try_summon (GumCodeStore * store)
{
  if (!gum_spinlock_try_acquire (&store->code_lock))
    return;

  if (g_atomic_int_compare_and_exchange (&store->summon_requested, TRUE,
        FALSE))
  {
    gum_code_store_summon_blocks (store);
  }

  gum_spinlock_release (&store->code_lock);
}

static void
gum_code_store_summon_blocks (GumCodeStore * store)
{
  GumExecCtx * owner = store->owner;

  if (owner != NULL &&
      owner->thread_id != gum_process_get_current_thread_id ())
  {
    gum_process_modify_thread (owner->thread_id,
        gum_code_store_summon_blocks_on_thread, store,
        GUM_MODIFY_THREAD_FLAGS_NONE);
  }
  else
  {
    gum_code_store_patch_summons (store);
  }
}

static void
gum_code_store_summon_blocks_on_thread (GumThreadId thread_id,
                                        GumCpuContext * cpu_context,
                                        gpointer user_data)
{
  GumCodeStore * store = user_data;

  gum_code_store_patch_summons (store);
}

static void
gum_code_store_patch_summons (GumCodeStore * store)
{
  GumExecBlock * block;
  GumSlab * slab;

  gum_code_store_summon_image_blocks (store);

  for (block = store->block_list; block != NULL; block = block->next)
  {
    _gum_exec_block_route_entry (block, _gum_exec_block_get_trampoline (block),
        GUM_FIELD_WRITE_THAW, NULL);
  }

  for (slab = &store->code_slab->slab; slab != NULL; slab = slab->next)
    _gum_stalker_freeze (store->stalker, gum_slab_start (slab), slab->offset);

  gum_code_store_start_departure_hold_clock (store);
}

static void
gum_code_store_start_departure_hold_clock (GumCodeStore * store)
{
  gint unsummoned;

  unsummoned = g_atomic_int_get (&store->unsummoned_departure_holds);
  if (unsummoned == 0)
    return;

  g_atomic_int_set (&store->departure_hold_expiry,
      (guint) (g_get_monotonic_time () / 1000) + GUM_DEPARTURE_HOLD_MSEC);
  g_atomic_int_add (&store->unsummoned_departure_holds, -unsummoned);
}

static void
gum_code_store_summon_image_blocks (GumCodeStore * store)
{
  GumCodeWriteBatch batch;
  GumMetalHashTableIter iter;
  GumStoreImage * image;

  if (store->cache == NULL)
    return;

  _gum_code_write_batch_init (&batch);

  gum_metal_hash_table_iter_init (&iter, store->images);
  while (gum_metal_hash_table_iter_next (&iter, NULL, (gpointer *) &image))
  {
    guint i;

    if (image->spans == NULL)
      continue;

    for (i = 0; i != image->n_blocks; i++)
    {
      GumExecBlock * block = _gum_store_image_get_block (image, i);

      _gum_exec_block_route_entry (block,
          _gum_exec_block_get_trampoline (block), GUM_FIELD_WRITE_THAW,
          &batch);
    }
  }

  _gum_code_write_batch_finish (&batch);
}

void
_gum_code_store_request_summon (GumCodeStore * store)
{
  g_atomic_int_set (&store->summon_requested, TRUE);

  gum_code_store_try_summon (store);
}

void
_gum_code_store_hold_departure (GumCodeStore * store)
{
  _gum_code_store_renew_departure_hold (store);
  g_atomic_int_inc (&store->held_departures);
}

void
_gum_code_store_renew_departure_hold (GumCodeStore * store)
{
  g_atomic_int_inc (&store->unsummoned_departure_holds);
}

void
_gum_code_store_release_departure (GumCodeStore * store)
{
  g_atomic_int_dec_and_test (&store->held_departures);
}

gboolean
_gum_code_store_is_holding_departures (GumCodeStore * store)
{
  guint expiry, now;

  if (g_atomic_int_get (&store->held_departures) == 0)
    return FALSE;

  if (g_atomic_int_get (&store->unsummoned_departure_holds) != 0)
    return TRUE;

  expiry = g_atomic_int_get (&store->departure_hold_expiry);
  now = g_get_monotonic_time () / 1000;

  return (gint) (expiry - now) > 0;
}

void
_gum_code_store_maybe_create_new_code_slabs (GumCodeStore * store,
                                             GumExecCtx * ctx)
{
  gsize code_available, pool_available, slow_available;
  gboolean enough_code, enough_pool, enough_slow;

  code_available = _gum_slab_available (&store->code_slab->slab);
  pool_available = _gum_slab_available (&store->code_slab->pool->slab);
  slow_available = _gum_slab_available (&store->slow_slab->slab);

  /*
   * Whilst we don't write the inline cache entry into the code slab any more,
   * we do write an unrolled loop which walks the table looking for the right
   * entry, so we need to ensure we have some extra space for that anyway.
   */
  enough_code = code_available >=
      _gum_code_slab_compute_entry_padding (store->code_slab) +
      GUM_STALKER_TRAMPOLINE_SIZE +
      GUM_STALKER_BLOCK_WORST_CASE_CAPACITY +
      _gum_stalker_get_ic_entry_size (store->stalker);
  enough_pool = pool_available >= store->block_pool_reserve;
  enough_slow = slow_available >= GUM_STALKER_BLOCK_WORST_CASE_CAPACITY;
  if (enough_code && enough_pool && enough_slow)
    return;

  gum_code_store_add_code_slab (store, gum_code_slab_new (store));
  gum_code_store_add_slow_slab (store,
      _gum_slab_end (&store->code_slab->pool->slab));

  gum_code_store_write_helpers (store, ctx);
}

gpointer
_gum_code_store_reserve_data (GumCodeStore * store,
                              gsize size)
{
  gum_code_store_ensure_data_capacity (store, size);

  return _gum_slab_reserve (&store->data_slab->slab, size);
}

void
_gum_code_store_maybe_create_new_data_slab (GumCodeStore * store)
{
  gum_code_store_ensure_data_capacity (store, 0);
}

static void
gum_code_store_ensure_data_capacity (GumCodeStore * store,
                                     gsize size)
{
  GumDataSlab * data_slab = store->data_slab;
  gsize data_available;

  data_available = _gum_slab_available (&data_slab->slab);

  if (data_available >= size + GUM_DATA_BLOCK_MIN_CAPACITY +
      _gum_stalker_get_ic_entry_size (store->stalker))
    return;

  gum_code_store_add_data_slab (store,
      gum_data_slab_new (store, store->stalker->data_slab_size_dynamic));
}

GumExecBlock *
_gum_code_store_lookup_block (GumCodeStore * store,
                              gconstpointer address)
{
  GumExecBlock * block;

  block = _gum_address_map_lookup (&store->mappings, address);
  if (block == NULL)
    block = _gum_code_store_lookup_image_block (store, address);

  return block;
}

GumExecBlock *
_gum_code_store_lookup_image_block (GumCodeStore * store,
                                    gconstpointer address)
{
  GumStoreImage * image;
  guint index;

  image = gum_code_store_find_image_block (store, address, &index);
  if (image == NULL)
    return NULL;

  return _gum_store_image_get_block (image, index);
}

static GumStoreImage *
gum_code_store_find_image_block (GumCodeStore * store,
                                 gconstpointer address,
                                 guint * index)
{
  const GumStalkerCacheUnit * unit;
  GumStoreImage * image;

  if (store->cache == NULL)
    return NULL;

  unit = _gum_stalker_cache_find_unit (store->cache, GUM_ADDRESS (address));
  if (unit == NULL)
    return NULL;

  image = gum_metal_hash_table_lookup (store->images, unit);
  if (image == NULL || image->spans == NULL || unit->base != image->unit_base)
    return NULL;

  if (!_gum_store_image_find_code (image, GUM_ADDRESS (address) - unit->base,
      index))
  {
    return NULL;
  }

  return image;
}

gboolean
_gum_code_store_is_replacing_block (GumCodeStore * store,
                                    GumExecBlock * block,
                                    GumExecBlock * replaced)
{
  if (_gum_address_map_lookup (&store->mappings,
        _gum_exec_block_get_real_address (block)) != NULL)
  {
    return TRUE;
  }

  return replaced != NULL &&
      _gum_code_store_lookup_image_block (store,
          _gum_exec_block_get_real_address (block)) ==
          replaced;
}

gboolean
_gum_code_store_contains (GumCodeStore * store,
                          gconstpointer address)
{
  GumStoreRange * range;

  for (range = g_atomic_pointer_get (&store->range);
      range != NULL;
      range = range->next)
  {
    if (_gum_store_range_contains_code (range, address))
      return TRUE;
  }

  return FALSE;
}

GumTailSlot *
_gum_code_store_try_take_tail (GumCodeStore * store,
                               gconstpointer target,
                               gsize size,
                               GumTailSlot ** spare)
{
  GumTailSlot ** link, * slot;
  GumSlab * slab;

  for (link = &store->free_tails; *link != NULL; link = &(*link)->next)
  {
    slot = *link;

    if (gum_tail_slot_can_reach (slot->code, size, target))
    {
      *link = slot->next;
      return slot;
    }
  }

  for (slab = &store->code_slab->slab; slab != NULL; slab = slab->next)
  {
    GumCodeSlab * code_slab = (GumCodeSlab *) slab;
    guint8 * cursor = _gum_slab_cursor (slab);
    gsize padding = GUM_ALIGN_SIZE (GPOINTER_TO_SIZE (cursor), 8) -
        GPOINTER_TO_SIZE (cursor);

    if (_gum_slab_available (slab) < padding + size ||
        _gum_slab_available (&code_slab->pool->slab) < padding + size ||
        !gum_tail_slot_can_reach (cursor + padding, size, target))
    {
      continue;
    }

    slot = g_steal_pointer (spare);
    slot->next = NULL;
    slot->sibling = store->tails;
    slot->code = (guint8 *) _gum_slab_reserve (slab, padding + size) + padding;
    slot->writable_delta = slab->writable_delta;
    store->tails = slot;

    return slot;
  }

  return NULL;
}

static gboolean
gum_tail_slot_can_reach (gconstpointer code,
                         gsize size,
                         gconstpointer target)
{
  return _gum_stalker_can_jump (GUM_ADDRESS (code), GUM_ADDRESS (target)) &&
      _gum_stalker_can_jump (GUM_ADDRESS (code) + size, GUM_ADDRESS (target));
}

void
_gum_code_store_give_back_tail (GumCodeStore * store,
                                GumTailSlot * slot)
{
  gum_spinlock_acquire (&store->code_lock);
  slot->next = store->free_tails;
  store->free_tails = slot;
  gum_spinlock_release (&store->code_lock);
}

gboolean
_gum_code_store_has_tail_at (GumCodeStore * store,
                             gconstpointer address,
                             gsize size)
{
  GumTailSlot * slot;

  for (slot = store->tails; slot != NULL; slot = slot->sibling)
  {
    if ((const guint8 *) address >= (const guint8 *) slot->code &&
        (const guint8 *) address < (const guint8 *) slot->code + size)
    {
      return TRUE;
    }
  }

  return FALSE;
}

gboolean
_gum_code_store_is_excluding_call (GumCodeStore * store,
                                   gconstpointer target)
{
  gpointer stub_target;

  if (gum_code_store_is_excluding (store, target))
    return TRUE;

  if (!gum_code_store_has_exclusions (store))
    return FALSE;

  stub_target = gum_strip_code_pointer (
      _gum_stalker_resolve_indirect_jump (target));

  return stub_target != NULL &&
      gum_code_store_is_excluding (store, stub_target);
}

static gboolean
gum_code_store_is_excluding (GumCodeStore * store,
                             gconstpointer address)
{
  guint i;

  if (_gum_stalker_is_excluding (store->stalker, address))
    return TRUE;

  for (i = 0; i != store->key.n_exclusions; i++)
  {
    if (GUM_MEMORY_RANGE_INCLUDES (&store->key.exclusions[i],
        GUM_ADDRESS (address)))
    {
      return TRUE;
    }
  }

  return FALSE;
}

static gboolean
gum_code_store_has_exclusions (GumCodeStore * store)
{
  return store->stalker->exclusions->len != 0 || store->key.n_exclusions != 0;
}

GumIcEntry *
_gum_code_store_obtain_excluded_call_target (GumCodeStore * store,
                                             gpointer target)
{
  GumIcEntry * entry;

  gum_spinlock_acquire (&store->code_lock);

  entry = _gum_address_map_lookup (&store->excluded_call_targets, target);
  if (entry == NULL)
  {
    entry = gum_slab_try_reserve (&store->data_slab->slab, sizeof (GumIcEntry));
    if (entry != NULL)
    {
      entry->real_start = target;
      entry->code_start = GUM_STALKER_TAG_EXCLUDED_CALL (target);
      _gum_address_map_insert (&store->excluded_call_targets, target, entry);
    }
  }

  _gum_code_store_unlock (store);

  return entry;
}

GumIcEntry **
_gum_code_store_new_ic_table (GumCodeStore * store)
{
  GumStalker * stalker = store->stalker;
  GumIcEntry ** table;

  table = _gum_slab_reserve (&store->data_slab->slab,
      _gum_stalker_get_ic_entry_size (stalker));

  _gum_code_store_vacate_ic_slots (table, stalker->ic_entries);

  return table;
}

void
_gum_code_store_vacate_ic_slots (GumIcEntry ** slots,
                                 gsize n)
{
  gsize i;

  for (i = 0; i != n; i++)
    slots[i] = GUM_VACANT_IC_ENTRY;
}

gboolean
_gum_code_store_publish_ic_entry (GumCodeStore * store,
                                  GumIcEntry ** table,
                                  GumIcEntry * entry)
{
  gboolean published;

  gum_spinlock_acquire (&store->code_lock);

  published =
      !gum_code_store_ic_table_contains (store, table, entry->real_start);
  if (published)
    gum_code_store_insert_ic_entry (store, table, entry);

  _gum_code_store_unlock (store);

  return published;
}

static gboolean
gum_code_store_ic_table_contains (GumCodeStore * store,
                                  GumIcEntry ** table,
                                  gconstpointer real_start)
{
  const guint n = store->stalker->ic_entries;
  guint i;

  for (i = 0; i != n && table[i] != GUM_VACANT_IC_ENTRY; i++)
  {
    if (table[i]->real_start == real_start)
      return TRUE;
  }

  return FALSE;
}

static void
gum_code_store_insert_ic_entry (GumCodeStore * store,
                                GumIcEntry ** table,
                                GumIcEntry * entry)
{
  guint i;

  for (i = store->stalker->ic_entries - 1; i != 0; i--)
  {
    if (table[i - 1] != GUM_VACANT_IC_ENTRY)
      g_atomic_pointer_set (&table[i], table[i - 1]);
  }

  g_atomic_pointer_set (&table[0], entry);
}

gboolean
_gum_code_store_publish_new_ic_entry (GumCodeStore * store,
                                      GumIcEntry ** table,
                                      gpointer real_start,
                                      gpointer code_start)
{
  GumIcEntry * entry = NULL;
  gboolean table_has_room;

  gum_spinlock_acquire (&store->code_lock);

  table_has_room =
      table[store->stalker->ic_entries - 1] == GUM_VACANT_IC_ENTRY;
  if (table_has_room &&
      !gum_code_store_ic_table_contains (store, table, real_start))
  {
    entry = gum_slab_try_reserve (&store->data_slab->slab,
        sizeof (GumIcEntry));
    if (entry != NULL)
    {
      entry->real_start = real_start;
      entry->code_start = code_start;
      gum_code_store_insert_ic_entry (store, table, entry);
    }
  }

  _gum_code_store_unlock (store);

  return entry != NULL;
}

gboolean
_gum_code_store_link (GumCodeStore * store,
                      GumExecCtx * ctx,
                      GumExecBlock * from,
                      gsize code_offset,
                      gpointer target)
{
  guint8 * link_site = from->code_start + code_offset;
  const GumAddress body = GUM_ADDRESS (target) + GUM_STALKER_BODY_OFFSET;
  gboolean linked;
  gpointer destination;
  GumStoreImage * image;
  guint index;

  gum_spinlock_acquire (&store->code_lock);

  image = gum_code_store_find_image_block (store,
      _gum_exec_block_get_real_address (from), &index);
  if (image != NULL && !image->writable_code &&
      _gum_store_image_get_block (image, index) == from)
  {
    linked = _gum_store_image_link_late (image, index, code_offset, target,
        store);
    _gum_code_store_unlock (store);

    return linked;
  }

  if (_gum_stalker_can_jump (GUM_ADDRESS (link_site), body))
  {
    destination = GSIZE_TO_POINTER (body);
  }
  else
  {
    destination = gum_code_store_write_far_link_stub (store, ctx, link_site,
        target);
  }

  linked = destination != NULL;
  if (linked)
  {
    gum_code_store_patch_field (store, &from->code_slab->slab, link_site,
        _gum_stalker_encode_jump (GUM_ADDRESS (link_site),
          GUM_ADDRESS (destination)));
  }

  _gum_code_store_unlock (store);

  return linked;
}

static gpointer
gum_code_store_write_far_link_stub (GumCodeStore * store,
                                    GumExecCtx * ctx,
                                    gconstpointer link_site,
                                    gpointer target)
{
  GumStalker * stalker = store->stalker;
  GumSlab * slab;

  for (slab = &store->code_slab->slab; slab != NULL; slab = slab->next)
  {
    gpointer stub = _gum_slab_cursor (slab);
    GumCodeSlab * code_slab = (GumCodeSlab *) slab;
    gsize size;

    if (_gum_slab_available (slab) < GUM_STALKER_FAR_LINK_STUB_MAX_SIZE ||
        _gum_slab_available (&code_slab->pool->slab) <
          GUM_STALKER_FAR_LINK_STUB_MAX_SIZE ||
        !_gum_stalker_can_jump (GUM_ADDRESS (link_site), GUM_ADDRESS (stub)))
    {
      continue;
    }

    _gum_stalker_thaw (stalker, stub, GUM_STALKER_FAR_LINK_STUB_MAX_SIZE);
    size = _gum_exec_ctx_put_far_link_stub (ctx, code_slab, stub, target);
    _gum_stalker_freeze (stalker, stub, size);

    _gum_slab_reserve (slab, size);

    return stub;
  }

  return NULL;
}

static void
gum_code_store_patch_field (GumCodeStore * store,
                            GumSlab * slab,
                            gpointer location,
                            guint32 value)
{
  gum_code_store_write_field (store, slab, location, value);
  _gum_stalker_freeze (store->stalker, location, sizeof (value));
}

static void
gum_code_store_write_field (GumCodeStore * store,
                            GumSlab * slab,
                            gpointer location,
                            guint32 value)
{
  if (!slab->is_mapped)
    _gum_stalker_thaw (store->stalker, location, sizeof (value));
  gum_code_store_write_code (slab, location, value);
}

static void
gum_code_store_write_code (GumSlab * slab,
                           gconstpointer location,
                           guint32 value)
{
  if (slab->is_mapped)
  {
    const gsize page_size = gum_query_page_size ();
    GumStalkerCacheCodePatch patch;

    if (*((const guint32 *) location) == value)
      return;

    patch.location = (guint32 *) location;
    patch.value = value;

    _gum_stalker_cache_fs_patch_code (
        GSIZE_TO_POINTER (GPOINTER_TO_SIZE (location) & ~(page_size - 1)),
        page_size, &patch, 1);
    return;
  }

  g_atomic_int_set ((gint *) _gum_slab_writable (slab, (gpointer) location),
      value);
}

void
_gum_code_store_withhold_block (GumCodeStore * store,
                                GumExecBlock * block)
{
  const GumStalkerCacheUnit * unit;
  GumCachedBlockHeader header;

  if (store->cache == NULL)
    return;

  unit = _gum_stalker_cache_find_unit (store->cache,
      GUM_ADDRESS (block->real_start));
  if (unit == NULL)
    return;

  memset (&header, 0, sizeof (header));
  header.flags = GUM_CACHED_BLOCK_WITHHELD |
      _gum_cached_block_flags_from_mode (block->flags);

  _gum_stalker_cache_store (store->cache, store->cache_recipe, unit,
      GUM_ADDRESS (block->real_start) - unit->base, &header, sizeof (header));

  if (_gum_code_store_lookup_image_block (store,
        _gum_exec_block_get_real_address (block)) != NULL)
  {
    _gum_stalker_cache_outdate_image (store->cache, store->cache_recipe, unit);
  }
}

gboolean
_gum_code_store_can_enter_directly (GumCodeStore * store,
                                    gconstpointer field,
                                    gconstpointer target)
{
  const gint64 distance = (gint64) GPOINTER_TO_SIZE (target) -
      (gint64) GPOINTER_TO_SIZE (field);

  return _gum_stalker_can_jump (GUM_ADDRESS (field), GUM_ADDRESS (target)) &&
      (guint64) ABS (distance) < store->stalker->entry_reach;
}

void
_gum_code_store_update_field (GumCodeStore * store,
                              GumSlab * slab,
                              gpointer location,
                              guint32 value,
                              GumFieldWriteMode mode,
                              GumCodeWriteBatch * batch)
{
  if (batch != NULL && slab->is_mapped)
  {
    gum_code_write_batch_queue (batch, location, value);
    return;
  }

  switch (mode)
  {
    case GUM_FIELD_WRITE_PATCH:
      gum_code_store_patch_field (store, slab, location, value);
      break;
    case GUM_FIELD_WRITE_THAW:
      gum_code_store_write_field (store, slab, location, value);
      break;
    case GUM_FIELD_WRITE_DIRECT:
      gum_code_store_write_code (slab, location, value);
      break;
  }
}

void
_gum_code_store_await_activation (GumCodeStore * store,
                                  GumExecCtx * ctx,
                                  gconstpointer target)
{
  GumPendingActivation * activation;

  _gum_code_store_forget_activation (store, ctx);

  activation = gum_metal_array_append (&store->pending_activations);
  activation->ctx = ctx;
  activation->target = target;

  gum_code_store_update_entries_at (store, target);
}

void
_gum_code_store_forget_activation (GumCodeStore * store,
                                   GumExecCtx * ctx)
{
  GumMetalArray * activations = &store->pending_activations;
  guint i;

  for (i = 0; i != activations->length; i++)
  {
    const GumPendingActivation * activation =
        gum_metal_array_element_at (activations, i);
    gconstpointer target = activation->target;

    if (activation->ctx != ctx)
      continue;

    gum_metal_array_remove_at (activations, i);
    gum_code_store_update_entries_at (store, target);
    return;
  }
}

static void
gum_code_store_update_entries_at (GumCodeStore * store,
                                  gconstpointer address)
{
  GumExecBlock * block;
  GumExecBlock * image_block;

  block = _gum_address_map_lookup (&store->mappings, address);
  if (block != NULL)
    _gum_exec_block_update_patch_point (block);

  image_block = _gum_code_store_lookup_image_block (store, address);
  if (image_block != NULL && image_block != block)
    _gum_exec_block_update_patch_point (image_block);
}

gboolean
_gum_code_store_awaits_activation_at (GumCodeStore * store,
                                      gconstpointer address)
{
  GumMetalArray * activations = &store->pending_activations;
  guint i;

  for (i = 0; i != activations->length; i++)
  {
    const GumPendingActivation * activation =
        gum_metal_array_element_at (activations, i);

    if (activation->target == address)
      return TRUE;
  }

  return FALSE;
}

GumExecBlock *
_gum_code_store_lookup_detached_block (GumCodeStore * store,
                                       gconstpointer address)
{
  const gint trust_threshold = store->stalker->trust_threshold;
  GumExecBlock * block;
  gboolean still_up_to_date;

  block = _gum_address_map_lookup (&store->detached_blocks, address);
  if (block == NULL)
    return NULL;

  still_up_to_date =
      (trust_threshold >= 0 && block->recycle_count >= trust_threshold) ||
      _gum_exec_block_matches_real_code (block);
  if (!still_up_to_date)
    return NULL;

  return block;
}

void
_gum_code_store_add_detached_block (GumCodeStore * store,
                                    GumExecBlock * block)
{
  _gum_address_map_insert (&store->detached_blocks,
      _gum_exec_block_get_real_address (block), block);
}

void
_gum_code_store_forget_detached_block (GumCodeStore * store,
                                       gconstpointer address)
{
  if (_gum_address_map_lookup (&store->detached_blocks, address) != NULL)
    _gum_address_map_insert (&store->detached_blocks, address, NULL);
}

gboolean
_gum_code_store_publish_branch_target (GumCodeStore * store,
                                       GumIcEntry ** targets,
                                       GumIcEntry * entry)
{
  GumIcEntry ** slot;

  slot =
      &targets[_gum_code_store_branch_target_index (store, entry->real_start)];
  if (g_atomic_pointer_get (slot) == entry)
    return FALSE;

  g_atomic_pointer_set (slot, entry);

  return TRUE;
}

gsize
_gum_code_store_branch_target_index (GumCodeStore * store,
                                     gconstpointer real_address)
{
  return (GPOINTER_TO_SIZE (real_address) >>
      GUM_STALKER_BRANCH_TARGET_SHIFT) &
      (((gsize) 1 << store->branch_target_index_bits) - 1);
}

gboolean
_gum_code_store_reconsider_image_block (GumCodeStore * store,
                                        GumExecBlock * block,
                                        GumExecCtx * ctx,
                                        gboolean * compiled)
{
  GumStoreImage * image;
  guint index;

  image = gum_code_store_find_image_block (store,
      _gum_exec_block_get_real_address (block), &index);
  if (image == NULL ||
      _gum_store_image_get_block (image, index) != block ||
      (image->block_flags[index] & GUM_IMAGE_BLOCK_DEFERRED) == 0)
  {
    return FALSE;
  }

  *compiled = _gum_store_image_reconsider_block (image, index, ctx);

  return TRUE;
}

void
_gum_code_store_enumerate_image_spans (GumCodeStore * store,
                                       GumFoundStalkerCacheSpanFunc func,
                                       gpointer user_data)
{
  GumMetalHashTableIter iter;
  GumStoreImage * image;
  gboolean carry_on = TRUE;

  gum_spinlock_acquire (&store->code_lock);

  gum_metal_hash_table_iter_init (&iter, store->images);
  while (carry_on &&
      gum_metal_hash_table_iter_next (&iter, NULL, (gpointer *) &image))
  {
    guint i;

    if (image->spans == NULL)
      continue;

    for (i = 0; carry_on && i != image->n_spans; i++)
    {
      const GumStoreImageSpan * span = &image->spans[i];
      GumStalkerCacheSpanDetails details;

      details.unit_base = image->unit_base;
      details.code = span->code;
      details.code_offset = span->code - span->origin;
      details.size = span->size;
      details.mapped = span->code_slab.slab.is_mapped;

      carry_on = func (&details, user_data);
    }
  }

  _gum_code_store_unlock (store);
}

static gpointer
gum_code_store_take_data (GumCodeStore * store,
                          gsize size)
{
  gpointer data;

  data = _gum_store_range_take_data (store->range, size);
  if (data == NULL)
  {
    gum_code_store_add_range (store,
        2 * (store->stalker->range_header_size + size));
    data = _gum_store_range_take_data (store->range, size);
  }

  return data;
}

static void
gum_code_store_add_range (GumCodeStore * store,
                          gsize min_code_size)
{
  GumStalker * stalker = store->stalker;
  GumStoreRange * range;

  range = _gum_store_range_new (stalker, MAX (store->range->code_size,
      GUM_ALIGN_SIZE (min_code_size, 2 * stalker->page_size)));
  range->next = store->range;
  g_atomic_pointer_set (&store->range, range);
}

static gpointer
gum_code_store_take_code (GumCodeStore * store,
                          gsize size)
{
  gpointer code;

  code = _gum_store_range_take_code (store->range, size);
  if (code == NULL)
  {
    gum_code_store_add_range (store, size);
    code = _gum_store_range_take_code (store->range, size);
  }

  return code;
}

const GumStalkerCacheUnit *
_gum_code_store_find_cache_unit (GumCodeStore * store,
                                 GumExecCtx * ctx,
                                 gconstpointer real_start,
                                 GumExecBlockFlags flags)
{
  GumStalker * stalker = store->stalker;
  const GumStalkerCacheUnit * unit;

  if (store->cache == NULL ||
      ctx->activation_target != NULL ||
      (flags & ~GUM_EXEC_BLOCK_MODE_MASK) != 0 ||
      gum_code_store_key_classify_trust (stalker->trust_threshold) !=
          store->key.trust_class)
  {
    return NULL;
  }

  if (_gum_stalker_has_call_probes_at (stalker,
      GSIZE_TO_POINTER (_gum_stalker_encode_code_address (
        GUM_ADDRESS (real_start), flags))))
  {
    return NULL;
  }

  unit = _gum_stalker_cache_find_unit (store->cache, GUM_ADDRESS (real_start));
  if (unit == NULL || gum_code_store_is_foreign_libgum (store, unit))
    return NULL;

  return unit;
}

static gboolean
gum_code_store_is_foreign_libgum (GumCodeStore * store,
                                  const GumStalkerCacheUnit * unit)
{
  const GumStalkerCacheUnit * libgum =
      _gum_stalker_cache_get_own_unit (store->cache);

  return unit != libgum &&
      memcmp (unit->id, libgum->id, sizeof (unit->id)) == 0;
}

GumImageAdoption
_gum_code_store_adopt_image_block (GumCodeStore * store,
                                   GumExecCtx * ctx,
                                   const GumStalkerCacheUnit * unit,
                                   gpointer real_address,
                                   GumExecBlock ** block)
{
  GumStoreImage * image;
  guint index;
  GumExecBlock * candidate;
  guint8 flags;

  image = gum_code_store_obtain_image (store, ctx, unit, real_address);
  if (image == NULL || unit->base != image->unit_base)
    return GUM_IMAGE_ADOPTION_UNAVAILABLE;

  _gum_store_image_verify_units (image, store->cache);

  if (!_gum_store_image_find_code (image,
      GUM_ADDRESS (real_address) - unit->base, &index))
  {
    return GUM_IMAGE_ADOPTION_UNAVAILABLE;
  }

  candidate = _gum_store_image_get_block (image, index);
  flags = image->block_flags[index];

  *block = candidate;

  if ((flags & (GUM_IMAGE_BLOCK_FAILED | GUM_IMAGE_BLOCK_DEFERRED)) ==
      GUM_IMAGE_BLOCK_FAILED &&
      candidate->storage_block == NULL)
  {
    return ((flags & GUM_IMAGE_BLOCK_REJECTED) != 0)
        ? GUM_IMAGE_ADOPTION_REJECTED
        : GUM_IMAGE_ADOPTION_FAILED;
  }

  _gum_store_image_list_block (image, index, store);

  return ((flags & GUM_IMAGE_BLOCK_DEFERRED) != 0)
      ? GUM_IMAGE_ADOPTION_DEFERRED
      : GUM_IMAGE_ADOPTION_DONE;
}

static GumStoreImage *
gum_code_store_obtain_image (GumCodeStore * store,
                             GumExecCtx * ctx,
                             const GumStalkerCacheUnit * unit,
                             gconstpointer requested_address)
{
  GumStoreImage * image;

  image = gum_metal_hash_table_lookup (store->images, unit);
  if (image == NULL)
  {
    image = gum_internal_calloc (1, sizeof (GumStoreImage));
    image->unit = unit;
    gum_metal_hash_table_insert (store->images, (gpointer) unit, image);

    _gum_store_image_load (image, store, ctx, requested_address);
  }

  return (image->spans != NULL) ? image : NULL;
}

void
_gum_code_store_spread_exclusive_access (GumCodeStore * store,
                                         GumExecBlock * block)
{
  GumStoreImage * image;
  guint index;

  image = gum_code_store_find_image_block (store,
      _gum_exec_block_get_real_address (block), &index);
  if (image == NULL || _gum_store_image_get_block (image, index) != block)
    return;

  _gum_store_image_mark_exclusive_successors (image, index, 0);
}

static gboolean
gum_code_store_key_is_shareable (const GumCodeStoreKey * self,
                                 GumStalker * stalker)
{
  return self->cache_key != NULL && _gum_stalker_shares_code_stores (stalker);
}

static void
gum_code_store_key_clear (GumCodeStoreKey * self)
{
  if (self->cache != NULL)
    _gum_stalker_cache_unref (self->cache);

  g_object_unref (self->transformer);
}

static gboolean
gum_code_store_key_equals (const GumCodeStoreKey * self,
                           const GumCodeStoreKey * other)
{
  if (self->transformer != other->transformer &&
      (strcmp (self->cache_key, other->cache_key) != 0 ||
       !gum_code_store_key_cache_regions_equal (self->cache_regions,
          self->n_cache_regions, other->cache_regions,
          other->n_cache_regions)))
  {
    return FALSE;
  }

  return gum_code_store_key_exclusions_equal (self->exclusions,
          self->n_exclusions, other->exclusions, other->n_exclusions) &&
      self->sink_mask == other->sink_mask &&
      self->user_data_use == other->user_data_use &&
      (self->user_data_use == GUM_STALKER_USER_DATA_INDIRECT ||
       self->user_data == other->user_data) &&
      self->trust_class == other->trust_class
      && self->cache == other->cache
      ;
}

static gboolean
gum_code_store_key_cache_regions_equal (const GumStalkerCacheRegion * a,
                                        guint n_a,
                                        const GumStalkerCacheRegion * b,
                                        guint n_b)
{
  guint i;

  if (n_a != n_b)
    return FALSE;

  for (i = 0; i != n_a; i++)
  {
    if (strcmp (a[i].name, b[i].name) != 0 ||
        a[i].range.base_address != b[i].range.base_address ||
        a[i].range.size != b[i].range.size)
    {
      return FALSE;
    }
  }

  return TRUE;
}

static gboolean
gum_code_store_key_exclusions_equal (const GumMemoryRange * a,
                                     guint n_a,
                                     const GumMemoryRange * b,
                                     guint n_b)
{
  if (n_a != n_b)
    return FALSE;

  return n_a == 0 || memcmp (a, b, n_a * sizeof (GumMemoryRange)) == 0;
}

void
_gum_code_store_key_init (GumCodeStoreKey * self,
                          GumStalker * stalker,
                          GumStalkerTransformer * transformer,
                          GumEventType sink_mask,
                          GumThreadId thread_id)
{
  GumStalkerTransformerInterface * iface;

  self->transformer = (transformer != NULL)
      ? g_object_ref (transformer)
      : gum_stalker_transformer_make_default ();
  iface = GUM_STALKER_TRANSFORMER_GET_IFACE (self->transformer);

  self->cache_key = gum_stalker_transformer_get_cache_key (self->transformer);

  self->cache_regions = NULL;
  self->n_cache_regions = 0;
  if (iface->get_cache_regions != NULL)
  {
    self->cache_regions = iface->get_cache_regions (self->transformer,
        &self->n_cache_regions);
  }

  self->exclusions = NULL;
  self->n_exclusions = 0;
  if (iface->get_exclusions != NULL)
  {
    self->exclusions = iface->get_exclusions (self->transformer, thread_id,
        &self->n_exclusions);
  }

  self->sink_mask = sink_mask &
      (GUM_EXEC | GUM_CALL | GUM_RET | GUM_BLOCK | GUM_COMPILE);

  self->user_data_use = (iface->get_user_data_use != NULL)
      ? iface->get_user_data_use (self->transformer)
      : GUM_STALKER_USER_DATA_EMBEDDED;
  self->user_data = (iface->get_user_data != NULL)
      ? iface->get_user_data (self->transformer, thread_id)
      : NULL;

  self->trust_class =
      gum_code_store_key_classify_trust (stalker->trust_threshold);

  GUM_STALKER_LOCK (stalker);
  self->cache = (stalker->cache != NULL)
      ? _gum_stalker_cache_ref (stalker->cache)
      : NULL;
  GUM_STALKER_UNLOCK (stalker);
}

static gint
gum_code_store_key_classify_trust (gint trust_threshold)
{
  if (trust_threshold < 0)
    return -1;

  return (trust_threshold == 0) ? 0 : 1;
}

GumStoreRange *
_gum_store_range_new (GumStalker * stalker,
                      gsize code_size)
{
  GumStoreRange * range;
  GumPageProtection code_prot, reservation_prot;
  gsize data_size;
  guint8 * base;

  code_prot = (stalker->code_write_mode == GUM_CODE_WRITE_IN_PLACE)
      ? GUM_PAGE_RWX
      : GUM_PAGE_RW;
  reservation_prot = _gum_memory_is_allocation_hooked (code_prot)
      ? code_prot
      : GUM_PAGE_NO_ACCESS;
  data_size = code_size / 2;

  base = gum_memory_allocate (NULL, code_size + data_size, stalker->page_size,
      reservation_prot);

  range = (GumStoreRange *) (base + code_size);
  gum_store_range_commit (range, stalker->range_header_size, GUM_PAGE_RW);

  range->base = base;
  range->code_size = code_size;
  range->data_size = data_size;
  range->writable_delta = _gum_stalker_alias_code (stalker, base, code_size);
  range->code_prot = code_prot;
  range->code_used = 0;
  range->data_used = stalker->range_header_size;
  range->view.base = NULL;
  range->view.size = 0;
  range->next = NULL;

  return range;
}

static void
gum_store_range_commit (gpointer address,
                        gsize size,
                        GumPageProtection prot)
{
  gum_memory_recommit (address, size, prot);
  gum_mprotect (address, size, prot);
}

gpointer
_gum_store_range_take_code (GumStoreRange * self,
                            gsize size)
{
  guint8 * code;

  if (self->code_size - self->code_used < size)
    return NULL;

  code = self->base + self->code_used;
  gum_store_range_commit (code, size, self->code_prot);
  self->code_used += size;

  return code;
}

static void
gum_store_range_free (GumStoreRange * self)
{
  guint8 * base = self->base;
  gsize code_size = self->code_size;
  gsize data_size = self->data_size;

  if (self->view.base != NULL)
  {
    _gum_stalker_cache_fs_unmap (self->view.base, self->view.size);
    gum_internal_free (self);
    return;
  }

  _gum_stalker_unalias_code (base, code_size, self->writable_delta);
  gum_memory_free (base, code_size + data_size);
}

gboolean
_gum_store_range_contains_code (GumStoreRange * self,
                                gconstpointer address)
{
  return (const guint8 *) address >= self->base &&
      (const guint8 *) address < self->base + self->code_size;
}

gpointer
_gum_store_range_take_data (GumStoreRange * self,
                            gsize size)
{
  guint8 * data;

  if (self->data_size - self->data_used < size)
    return NULL;

  data = self->base + self->code_size + self->data_used;
  gum_store_range_commit (data, size, GUM_PAGE_RW);
  self->data_used += size;

  return data;
}

static void
gum_data_slab_init (GumDataSlab * data_slab,
                    gsize slab_size)
{
  GumSlab * slab = &data_slab->slab;
  const gsize header_size = sizeof (GumDataSlab);

  gum_slab_init (slab, slab_size, header_size);
}

static GumDataSlab *
gum_data_slab_new (GumCodeStore * store,
                   gsize slab_size)
{
  GumDataSlab * slab;

  slab = gum_code_store_take_data (store, slab_size);
  gum_data_slab_init (slab, slab_size);

  return slab;
}

static void
gum_code_slab_init (GumCodeSlab * code_slab,
                    gsize slab_size,
                    gssize writable_delta,
                    GumDataSlab * pool,
                    GumStalker * stalker)
{
  /*
   * We don't want to thaw and freeze the header just to update the offset,
   * so we trade a little memory for speed.
   */
  const gsize header_size =
      GUM_ALIGN_SIZE (sizeof (GumCodeSlab), stalker->page_size);
  GumSlab * slab = &code_slab->slab;

  gum_slab_init (slab, slab_size, header_size);
  slab->writable_delta = writable_delta;
  _gum_stalker_seal_code (stalker, gum_slab_start (slab), slab->size);

  code_slab->pool = pool;
  memset (code_slab->invalidators, 0, sizeof (code_slab->invalidators));
}

void
_gum_code_slab_init_scratch (GumCodeSlab * scratch_slab,
                             gsize slab_size)
{
  const gsize header_size = sizeof (GumCodeSlab);

  gum_slab_init (&scratch_slab->slab, slab_size, header_size);

  scratch_slab->pool = NULL;
  memset (scratch_slab->invalidators, 0, sizeof (scratch_slab->invalidators));
}

gsize
_gum_code_slab_compute_entry_padding (GumCodeSlab * self)
{
  guint8 * entry_field = (guint8 *) _gum_slab_cursor (&self->slab) +
      GUM_STALKER_TRAMPOLINE_SIZE + GUM_STALKER_ENTRY_FIELD_OFFSET;

  return GUM_ALIGN_POINTER (guint8 *, entry_field, 4) - entry_field;
}

static GumCodeSlab *
gum_code_slab_new (GumCodeStore * store)
{
  GumStalker * stalker = store->stalker;
  guint8 * base;
  gssize writable_delta;
  GumDataSlab * pool_slab;
  GumCodeSlab * code_slab;
  GumSlowSlab * slow_slab;

  base = gum_code_store_take_code (store, store->unit_size);
  writable_delta = store->range->writable_delta;

  pool_slab = (GumDataSlab *) (base + stalker->code_slab_size_dynamic);
  gum_data_slab_init (pool_slab, store->pool_slab_size_dynamic);

  code_slab = (GumCodeSlab *) base;
  gum_code_slab_init (code_slab, stalker->code_slab_size_dynamic,
      writable_delta, pool_slab, stalker);

  slow_slab = _gum_slab_end (&pool_slab->slab);
  gum_slow_slab_init (slow_slab, stalker->slow_slab_size_dynamic,
      writable_delta, pool_slab, stalker);

  return code_slab;
}

static void
gum_slow_slab_init (GumSlowSlab * slow_slab,
                    gsize slab_size,
                    gssize writable_delta,
                    GumDataSlab * pool,
                    GumStalker * stalker)
{
  /*
   * We don't want to thaw and freeze the header just to update the offset,
   * so we trade a little memory for speed.
   */
  const gsize header_size =
      GUM_ALIGN_SIZE (sizeof (GumCodeSlab), stalker->page_size);
  GumSlab * slab = &slow_slab->slab;

  gum_slab_init (slab, slab_size, header_size);
  slab->writable_delta = writable_delta;
  _gum_stalker_seal_code (stalker, gum_slab_start (slab), slab->size);

  slow_slab->pool = pool;
  memset (slow_slab->invalidators, 0, sizeof (slow_slab->invalidators));
}

static void
gum_address_map_init (GumAddressMap * self,
                      GumCodeStore * store)
{
  self->store = store;
  self->buckets = NULL;
  self->mask = 0;
  self->size = 0;
  self->spare_entries = NULL;
  self->n_spare_entries = 0;
}

gpointer
_gum_address_map_lookup (GumAddressMap * self,
                         gconstpointer key)
{
  GumAddressMapEntry * entry;

  entry = gum_address_map_find (self, key);
  if (entry == NULL)
    return NULL;

  return entry->value;
}

static GumAddressMapEntry *
gum_address_map_find (GumAddressMap * self,
                      gconstpointer key)
{
  GumAddressMapEntry * entry;

  if (self->buckets == NULL)
    return NULL;

  for (entry = self->buckets[gum_address_map_hash (self, key)];
      entry != NULL;
      entry = entry->next)
  {
    if (entry->key == key)
      return entry;
  }

  return NULL;
}

static gsize
gum_address_map_hash (GumAddressMap * self,
                      gconstpointer key)
{
  guint64 hash;

  hash = (GPOINTER_TO_SIZE (key) >> 2) *
      G_GUINT64_CONSTANT (0x9e3779b97f4a7c15);

  return (hash >> 32) & self->mask;
}

void
_gum_address_map_insert (GumAddressMap * self,
                         gconstpointer key,
                         gpointer value)
{
  GumAddressMapEntry * entry;
  GumAddressMapEntry ** bucket;

  entry = gum_address_map_find (self, key);
  if (entry != NULL)
  {
    entry->value = value;
    return;
  }

  if (self->buckets == NULL || self->size > self->mask)
    gum_address_map_grow (self);

  bucket = &self->buckets[gum_address_map_hash (self, key)];

  entry = gum_address_map_new_entry (self);
  entry->key = key;
  entry->value = value;
  entry->next = *bucket;
  *bucket = entry;

  self->size++;
}

static void
gum_address_map_grow (GumAddressMap * self)
{
  GumAddressMapEntry ** old_buckets = self->buckets;
  gsize old_n_buckets = (old_buckets != NULL) ? self->mask + 1 : 0;
  gsize page_size = self->store->stalker->page_size;
  gsize n_buckets, i;

  n_buckets = MAX (old_n_buckets * 2,
      page_size / sizeof (GumAddressMapEntry *));

  self->buckets = gum_code_store_take_data (self->store,
      n_buckets * sizeof (GumAddressMapEntry *));
  self->mask = n_buckets - 1;

  for (i = 0; i != old_n_buckets; i++)
  {
    GumAddressMapEntry * entry = old_buckets[i];

    while (entry != NULL)
    {
      GumAddressMapEntry * next = entry->next;
      GumAddressMapEntry ** bucket =
          &self->buckets[gum_address_map_hash (self, entry->key)];

      entry->next = *bucket;
      *bucket = entry;

      entry = next;
    }
  }
}

static GumAddressMapEntry *
gum_address_map_new_entry (GumAddressMap * self)
{
  if (self->n_spare_entries == 0)
  {
    gsize page_size = self->store->stalker->page_size;

    self->spare_entries = gum_code_store_take_data (self->store, page_size);
    self->n_spare_entries = page_size / sizeof (GumAddressMapEntry);
  }

  self->n_spare_entries--;

  return self->spare_entries++;
}

gpointer
_gum_slab_cursor (GumSlab * self)
{
  return self->data + self->offset;
}

gsize
_gum_slab_available (GumSlab * self)
{
  return self->size - self->offset;
}

gpointer
_gum_slab_reserve (GumSlab * self,
                   gsize size)
{
  gpointer cursor;

  cursor = gum_slab_try_reserve (self, size);
  g_assert (cursor != NULL);

  return cursor;
}

static gpointer
gum_slab_try_reserve (GumSlab * self,
                      gsize size)
{
  gpointer cursor;

  if (_gum_slab_available (self) < size)
    return NULL;

  cursor = _gum_slab_cursor (self);
  self->offset += size;

  return cursor;
}

static gpointer
gum_slab_start (GumSlab * self)
{
  return self->data;
}

gpointer
_gum_slab_end (GumSlab * self)
{
  return self->data + self->size;
}

gpointer
_gum_slab_writable (GumSlab * self,
                    gconstpointer code)
{
  return (guint8 *) code + self->writable_delta;
}

static void
gum_slab_init (GumSlab * slab,
               gsize slab_size,
               gsize header_size)
{
  slab->data = (guint8 *) slab + header_size;
  slab->writable_delta = 0;
  slab->offset = 0;
  slab->size = slab_size - header_size;
  slab->next = NULL;
  slab->is_mapped = FALSE;
}

gboolean
_gum_slab_list_enumerate (GumSlab * head,
                          GumFoundRangeFunc func,
                          gpointer user_data)
{
  GumSlab * cur;

  for (cur = head; cur != NULL; cur = cur->next)
  {
    GumMemoryRange range;
    GumRangeDetails details;

    range.base_address = GUM_ADDRESS (gum_slab_start (cur));
    range.size = cur->offset;

    details.range = &range;
    details.protection = GUM_PAGE_RX;
    details.file = NULL;

    if (!func (&details, user_data))
      return FALSE;
  }

  return TRUE;
}

void
_gum_code_write_batch_init (GumCodeWriteBatch * self)
{
  self->page_size = gum_query_page_size ();
  gum_metal_array_init (&self->patches, sizeof (GumStalkerCacheCodePatch));
}

void
_gum_code_write_batch_finish (GumCodeWriteBatch * self)
{
  GumStalkerCacheCodePatch * patches = self->patches.data;
  const guint n_patches = self->patches.length;
  guint first, end;

  qsort (patches, n_patches, sizeof (GumStalkerCacheCodePatch),
      gum_compare_code_patches);

  for (first = 0; first != n_patches; first = end)
  {
    gpointer page = gum_code_write_batch_find_page (self, &patches[first]);

    end = first + 1;
    while (end != n_patches &&
        gum_code_write_batch_find_page (self, &patches[end]) == page)
    {
      end++;
    }

    _gum_stalker_cache_fs_patch_code (page, self->page_size, &patches[first],
        end - first);
  }

  gum_metal_array_free (&self->patches);
}

static gint
gum_compare_code_patches (gconstpointer a,
                          gconstpointer b)
{
  const GumStalkerCacheCodePatch * patch_a = a;
  const GumStalkerCacheCodePatch * patch_b = b;

  if (patch_a->location < patch_b->location)
    return -1;
  if (patch_a->location > patch_b->location)
    return 1;
  return 0;
}

static gpointer
gum_code_write_batch_find_page (GumCodeWriteBatch * self,
                                const GumStalkerCacheCodePatch * patch)
{
  return GSIZE_TO_POINTER (
      GPOINTER_TO_SIZE (patch->location) & ~(self->page_size - 1));
}

static void
gum_code_write_batch_queue (GumCodeWriteBatch * self,
                            gconstpointer location,
                            guint32 value)
{
  GumStalkerCacheCodePatch * patch;

  if (*((const guint32 *) location) == value)
    return;

  patch = gum_metal_array_append (&self->patches);
  patch->location = (guint32 *) location;
  patch->value = value;
}

void
_gum_code_write_batch_write_code (GumCodeWriteBatch * self,
                                  GumSlab * slab,
                                  gconstpointer location,
                                  guint32 value)
{
  if (slab->is_mapped)
    gum_code_write_batch_queue (self, location, value);
  else
    gum_code_store_write_code (slab, location, value);
}

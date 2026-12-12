/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __GUM_CODE_STORE_PRIV_H__
#define __GUM_CODE_STORE_PRIV_H__

#include "gumcacheimage-priv.h"
#include "gummetalarray.h"
#include "gumspinlock.h"
#ifdef GUM_HAVE_STALKER_CACHE
# include "gummetalhash.h"
#endif

#define GUM_EXCLUSIVE_ACCESS_MAX_DEPTH 8

G_BEGIN_DECLS

#ifdef GUM_HAVE_STALKER_CACHE
typedef struct _GumBlockRecorder GumBlockRecorder;
#endif
typedef struct _GumPoolGeometry GumPoolGeometry;
typedef struct _GumAddressMap GumAddressMap;
typedef struct _GumAddressMapEntry GumAddressMapEntry;
typedef struct _GumPendingActivation GumPendingActivation;
typedef struct _GumStoreRange GumStoreRange;
typedef struct _GumSlowSlab GumSlowSlab;
typedef struct _GumDataSlab GumDataSlab;
typedef struct _GumSlab GumSlab;
typedef struct _GumCalloutEntry GumCalloutEntry;
#ifdef GUM_HAVE_STALKER_CACHE
typedef guint GumCachedBlockLookup;
typedef struct _GumCachedBlock GumCachedBlock;
typedef struct _GumStoreImage GumStoreImage;
typedef guint GumImageBlockFlags;
typedef guint GumImageAdoption;
typedef struct _GumStoreImageSpan GumStoreImageSpan;
typedef struct _GumStoreImageDataGroup GumStoreImageDataGroup;
#endif

enum _GumCodeWriteMode
{
  GUM_CODE_WRITE_IN_PLACE,
  GUM_CODE_WRITE_VIA_ALIAS,
  GUM_CODE_WRITE_WHILE_THAWED,
};

#ifdef GUM_HAVE_STALKER_CACHE

struct _GumBlockRecorder
{
  GumCodeStore * store;
  gboolean active;
  gboolean cacheable;
  const GumStalkerCacheUnit * unit;
  guint8 * pool_start;
  gsize pool_size;

  GumMetalArray references;
  GumCodeReferenceMark kept_mark;
  GumMetalArray kept_references;
  GumMetalArray ic_tables;
  GumMetalArray excluded_calls;
  GumMetalArray links;
  GumMetalArray data_ranges;
  GumMetalArray cache_data;
  guint flags;
  gconstpointer call_target;

  GumMetalArray fixups;
  GumMetalArray units;
  GumMetalArray regions;
  GumMetalArray record;
};

#endif

struct _GumCodeStoreKey
{
  GumStalkerTransformer * transformer;
  const gchar * cache_key;
  const GumStalkerCacheRegion * cache_regions;
  guint n_cache_regions;
  const GumMemoryRange * exclusions;
  guint n_exclusions;
  GumEventType sink_mask;
  GumStalkerUserDataUse user_data_use;
  gpointer user_data;
  gint trust_class;
#ifdef GUM_HAVE_STALKER_CACHE
  GumStalkerCache * cache;
#endif
};

struct _GumPoolGeometry
{
  gsize initial_size;
  gsize dynamic_size;
  gsize block_reserve;
};

struct _GumAddressMap
{
  GumCodeStore * store;
  GumAddressMapEntry ** buckets;
  gsize mask;
  gsize size;
  GumAddressMapEntry * spare_entries;
  gsize n_spare_entries;
};

struct _GumAddressMapEntry
{
  gconstpointer key;
  gpointer value;
  GumAddressMapEntry * next;
};

struct _GumCodeStore
{
  GumStalker * stalker;
  GumCodeStoreKey key;
  GumExecCtx * owner;
  guint ref_count;
  const GumExecCtxSlot * ctx_slot;

  GumCodeStoreWriters writers;

  void (* transform_block_impl) (GumStalkerTransformer * self,
      GumStalkerIterator * iterator, GumStalkerOutput * output);

  GumSpinlock code_lock;
  volatile gint summon_requested;
  volatile gint held_departures;
  volatile gint unsummoned_departure_holds;
  volatile gint departure_hold_expiry;
  GumStoreRange * range;
  gsize unit_size;
  gsize pool_slab_size_dynamic;
  gsize block_pool_reserve;
  GumCodeSlab * code_slab;
  GumSlowSlab * slow_slab;
  GumDataSlab * data_slab;
  GumCodeSlab * scratch_slab;
  GumAddressMap mappings;
  GumAddressMap detached_blocks;
  guint branch_target_index_bits;
  GumIcEntry ** branch_targets;
  GumAddressMap excluded_call_targets;
#ifdef GUM_STALKER_EXCLUDED_CALL_RETURN_INDEX_BITS
  GumExcludedCallReturn ** excluded_call_returns;
#endif

  gpointer helpers[GUM_STALKER_N_HELPERS];

  /*
   * GumExecBlocks are attached to a singly linked list when they are generated,
   * this allows us to store other data in the data slab (rather than relying on
   * them being found in there in sequential order).
   */
  GumExecBlock * block_list;

  GumMetalArray pending_activations;

#ifdef GUM_HAVE_UNWIND_PC_TRANSLATION
  GumAddressMap excluded_calls;
#endif

#ifdef GUM_HAVE_STALKER_CACHE
  GumStalkerCache * cache;
  GumStalkerCacheRecipe * cache_recipe;
  GumBlockRecorder recorder;
  GumMetalHashTable * images;
#endif
};

struct _GumPendingActivation
{
  GumExecCtx * ctx;
  gconstpointer target;
};

struct _GumStoreRange
{
  guint8 * base;
  gsize code_size;
  gsize data_size;
  gssize writable_delta;
  GumPageProtection code_prot;
  gsize code_used;
  gsize data_used;
#ifdef GUM_HAVE_STALKER_CACHE
  GumStalkerCacheView view;
#endif
  GumStoreRange * next;
};

struct _GumIcEntry
{
  gpointer real_start;
  gpointer code_start;
};

#ifdef GUM_HAVE_VACANT_IC_ENTRY
# define GUM_VACANT_IC_ENTRY (&_gum_vacant_ic_entry)
#else
# define GUM_VACANT_IC_ENTRY NULL
#endif

struct _GumExecBlock
{
  /*
   * GumExecBlock instances are held in a singly linked list to allow them to be
   * disposed. This is necessary since other data may also be stored in the data
   * slab (e.g. inline caches) and hence we cannot simply rely on them being
   * contiguous.
   */
  GumExecBlock * next;

  GumCodeStore * store;
  GumCodeSlab * code_slab;
  GumSlowSlab * slow_slab;
  GumExecBlock * storage_block;
  gconstpointer far_target;

  guint8 * real_start;
  guint8 * code_start;
  guint8 * slow_start;
  guint real_size;
  guint code_size;
  guint slow_size;
  guint capacity;
  GumCalloutEntry * last_callout;

  GumExecBlockFlags flags;
  gint recycle_count;
  gboolean invalidated;

  GumIcEntry ** ic_entries;
#ifdef GUM_HAVE_ENCODED_IC_ENTRIES
  GumIcEntry ic_entry;
#endif
};

enum _GumExecBlockFlags
{
  GUM_EXEC_BLOCK_ACTIVATION_TARGET     = 1 << 0,
  GUM_EXEC_BLOCK_HAS_EXCLUSIVE_LOAD    = 1 << 1,
  GUM_EXEC_BLOCK_HAS_EXCLUSIVE_STORE   = 1 << 2,
  GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS = 1 << 3,
  GUM_EXEC_BLOCK_FOLLOWS_EXCLUDED_CALL = 1 << 4,
  GUM_EXEC_BLOCK_DETACHED              = 1 << 5,
  GUM_EXEC_BLOCK_THUMB                 = 1 << 6,
};

#define GUM_EXEC_BLOCK_MODE_MASK GUM_EXEC_BLOCK_THUMB

enum _GumFieldWriteMode
{
  GUM_FIELD_WRITE_PATCH,
  GUM_FIELD_WRITE_THAW,
  GUM_FIELD_WRITE_DIRECT,
};

struct _GumSlab
{
  guint8 * data;
  gssize writable_delta;
  guint offset;
  guint size;
  GumSlab * next;
#ifdef GUM_HAVE_STALKER_CACHE
  gboolean is_mapped;
#endif
};

struct _GumCodeSlab
{
  GumSlab slab;

  GumDataSlab * pool;
  gpointer invalidators[GUM_STALKER_N_INVALIDATORS];
};

struct _GumSlowSlab
{
  GumSlab slab;

  GumDataSlab * pool;
  gpointer invalidators[GUM_STALKER_N_INVALIDATORS];
};

struct _GumDataSlab
{
  GumSlab slab;
};

struct _GumCalloutEntry
{
  GumStalkerCallout callout;
  gpointer data;
  GDestroyNotify data_destroy;
  gboolean uses_user_data;

  gpointer pc;

  GumCalloutEntry * next;
};

#ifdef GUM_STALKER_EXCLUDED_CALL_RETURN_INDEX_BITS
struct _GumExcludedCallReturn
{
  gpointer real_address;
  gpointer continuation;
  GumExcludedCallReturn * next;
};
#endif

#ifdef GUM_HAVE_STALKER_CACHE

enum _GumCachedBlockLookup
{
  GUM_CACHED_BLOCK_MISSING,
  GUM_CACHED_BLOCK_LOADED,
  GUM_CACHED_BLOCK_WITHHOLDING,
  GUM_CACHED_BLOCK_DEFERRED,
};

struct _GumCachedBlock
{
  const GumCachedBlockHeader * header;
  const guint8 * unit_ids;
  const gchar * region_names;
  const GumCachedFixup * fixups;
  const GumCachedExcludedCall * excluded_calls;
  const GumCachedLink * links;
  const GumCachedDataRange * data_ranges;
  const guint8 * cache_data;
  const guint8 * real_code;
  const guint8 * code;
  const guint8 * slow_code;
  const guint8 * pool;
};

enum _GumImageBlockFlags
{
  GUM_IMAGE_BLOCK_FAILED   = 1 << 0,
  GUM_IMAGE_BLOCK_REJECTED = 1 << 1,
  GUM_IMAGE_BLOCK_LISTED   = 1 << 2,
  GUM_IMAGE_BLOCK_DEFERRED = 1 << 3,
};

enum _GumImageAdoption
{
  GUM_IMAGE_ADOPTION_UNAVAILABLE,
  GUM_IMAGE_ADOPTION_FAILED,
  GUM_IMAGE_ADOPTION_REJECTED,
  GUM_IMAGE_ADOPTION_DEFERRED,
  GUM_IMAGE_ADOPTION_DONE,
};

struct _GumStoreImage
{
  const GumStalkerCacheUnit * unit;
  GumAddress unit_base;
  GumStalkerCacheRecord file;

  const GumCacheImageBlock * blocks;
  guint n_blocks;
  const GumCacheImageLookupEntry * lookup;
  guint n_lookup_entries;
  const GumCacheImageLink * links;
  guint n_links;
  const GumCacheImageLateLink * late_links;
  guint n_late_links;
  gboolean writable_code;
  const GumCachedExcludedCall * excluded_calls;
  const guint8 * cache_data;

  GumStoreImageSpan * spans;
  guint n_spans;
  GumStoreImageDataGroup * data_groups;
  guint n_data_groups;
  guint8 * block_flags;

  const guint8 * unit_ids;
  guint n_units;
  guint unit_generation;
  const GumStalkerCacheUnit * units[GUM_CACHE_IMAGE_MAX_UNITS];
  GumAddress unit_bases[GUM_CACHE_IMAGE_MAX_UNITS];
  const GumStalkerCacheRegion * regions[GUM_CACHE_IMAGE_MAX_REGIONS];
  guint64 unresolved_units;
  guint64 unresolved_regions;
};

struct _GumStoreImageSpan
{
  guint8 * code;
  guint8 * origin;
  guint32 size;

  GumCodeSlab code_slab;
  GumSlowSlab slow_slab;
  GumDataSlab pool;
};

struct _GumCodeWriteBatch
{
  gsize page_size;
  GumMetalArray patches;
};

#endif

#ifdef GUM_HAVE_VACANT_IC_ENTRY
G_GNUC_INTERNAL extern GumIcEntry _gum_vacant_ic_entry;
#endif

G_GNUC_INTERNAL void _gum_stalker_compute_pool_geometry (GumStalker * self,
    const GumCodeStoreKey * key, GumPoolGeometry * geometry);

G_GNUC_INTERNAL void _gum_code_store_join (GumStalker * stalker,
    GumExecCtx * ctx, GumCodeStoreKey * key);
G_GNUC_INTERNAL void _gum_code_store_leave (GumStalker * stalker,
    GumExecCtx * ctx);
#ifdef GUM_HAVE_STALKER_CACHE
G_GNUC_INTERNAL const GumStalkerCacheUnit * _gum_code_store_find_cache_unit (
    GumCodeStore * store, GumExecCtx * ctx, gconstpointer real_start,
    GumExecBlockFlags flags);
G_GNUC_INTERNAL GumImageAdoption _gum_code_store_adopt_image_block (
    GumCodeStore * store, GumExecCtx * ctx, const GumStalkerCacheUnit * unit,
    gpointer real_address, GumExecBlock ** block);
#endif
G_GNUC_INTERNAL gboolean _gum_code_store_link (GumCodeStore * store,
    GumExecCtx * ctx, GumExecBlock * from, gsize code_offset, gpointer target);
G_GNUC_INTERNAL gboolean _gum_code_store_publish_ic_entry (GumCodeStore * store,
    GumIcEntry ** table, GumIcEntry * entry);
G_GNUC_INTERNAL gboolean _gum_code_store_publish_new_ic_entry (
    GumCodeStore * store, GumIcEntry ** table, gpointer real_start,
    gpointer code_start);
G_GNUC_INTERNAL gboolean _gum_code_store_is_shareable (GumCodeStore * store);
#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE
G_GNUC_INTERNAL gboolean _gum_code_store_is_thread_agnostic (
    GumCodeStore * store);
#endif
G_GNUC_INTERNAL void _gum_code_store_unlock (GumCodeStore * store);
G_GNUC_INTERNAL void _gum_code_store_request_summon (GumCodeStore * store);
G_GNUC_INTERNAL void _gum_code_store_hold_departure (GumCodeStore * store);
G_GNUC_INTERNAL void _gum_code_store_renew_departure_hold (
    GumCodeStore * store);
G_GNUC_INTERNAL void _gum_code_store_release_departure (GumCodeStore * store);
G_GNUC_INTERNAL gboolean _gum_code_store_is_holding_departures (
    GumCodeStore * store);
#ifdef GUM_HAVE_STALKER_CACHE
G_GNUC_INTERNAL GumExecBlock * _gum_code_store_lookup_image_block (
    GumCodeStore * store, gconstpointer address);
#endif
G_GNUC_INTERNAL GumExecBlock * _gum_code_store_lookup_block (
    GumCodeStore * store, gconstpointer address);
G_GNUC_INTERNAL gboolean _gum_code_store_is_replacing_block (
    GumCodeStore * store, GumExecBlock * block, GumExecBlock * replaced);
G_GNUC_INTERNAL gboolean _gum_code_store_contains (GumCodeStore * store,
    gconstpointer address);
G_GNUC_INTERNAL gboolean _gum_code_store_is_excluding_call (
    GumCodeStore * store, gconstpointer target);
G_GNUC_INTERNAL GumIcEntry * _gum_code_store_obtain_excluded_call_target (
    GumCodeStore * store, gpointer target);
#ifdef GUM_HAVE_STALKER_CACHE
G_GNUC_INTERNAL void _gum_code_store_withhold_block (GumCodeStore * store,
    GumExecBlock * block);
G_GNUC_INTERNAL void _gum_code_store_spread_exclusive_access (
    GumCodeStore * store, GumExecBlock * block);
G_GNUC_INTERNAL gboolean _gum_code_store_reconsider_image_block (
    GumCodeStore * store, GumExecBlock * block, GumExecCtx * ctx,
    gboolean * compiled);
G_GNUC_INTERNAL void _gum_code_store_enumerate_image_spans (
    GumCodeStore * store, GumFoundStalkerCacheSpanFunc func,
    gpointer user_data);
#endif
G_GNUC_INTERNAL gboolean _gum_code_store_can_enter_directly (
    GumCodeStore * store, gconstpointer field, gconstpointer target);
G_GNUC_INTERNAL void _gum_code_store_update_field (GumCodeStore * store,
    GumSlab * slab, gpointer location, guint32 value, GumFieldWriteMode mode,
    GumCodeWriteBatch * batch);
#ifdef GUM_HAVE_STALKER_CACHE
G_GNUC_INTERNAL void _gum_code_write_batch_init (GumCodeWriteBatch * self);
G_GNUC_INTERNAL void _gum_code_write_batch_write_code (GumCodeWriteBatch * self,
    GumSlab * slab, gconstpointer location, guint32 value);
G_GNUC_INTERNAL void _gum_code_write_batch_finish (GumCodeWriteBatch * self);
#endif
G_GNUC_INTERNAL void _gum_code_store_await_activation (GumCodeStore * store,
    GumExecCtx * ctx, gconstpointer target);
G_GNUC_INTERNAL void _gum_code_store_forget_activation (GumCodeStore * store,
    GumExecCtx * ctx);
G_GNUC_INTERNAL gboolean _gum_code_store_awaits_activation_at (
    GumCodeStore * store, gconstpointer address);
G_GNUC_INTERNAL GumExecBlock * _gum_code_store_lookup_detached_block (
    GumCodeStore * store, gconstpointer address);
G_GNUC_INTERNAL void _gum_code_store_add_detached_block (GumCodeStore * store,
    GumExecBlock * block);
G_GNUC_INTERNAL void _gum_code_store_forget_detached_block (
    GumCodeStore * store, gconstpointer address);
G_GNUC_INTERNAL GumIcEntry ** _gum_code_store_new_ic_table (
    GumCodeStore * store);
G_GNUC_INTERNAL void _gum_code_store_vacate_ic_slots (GumIcEntry ** slots,
    gsize n);
G_GNUC_INTERNAL void _gum_code_store_key_init (GumCodeStoreKey * self,
    GumStalker * stalker, GumStalkerTransformer * transformer,
    GumEventType sink_mask, GumThreadId thread_id);
G_GNUC_INTERNAL void _gum_code_store_maybe_create_new_code_slabs (
    GumCodeStore * store, GumExecCtx * ctx);
G_GNUC_INTERNAL gpointer _gum_code_store_reserve_data (GumCodeStore * store,
    gsize size);
G_GNUC_INTERNAL void _gum_code_store_maybe_create_new_data_slab (
    GumCodeStore * store);
G_GNUC_INTERNAL void _gum_code_slab_init_scratch (GumCodeSlab * scratch_slab,
    gsize slab_size);
G_GNUC_INTERNAL gsize _gum_code_slab_compute_entry_padding (
    GumCodeSlab * self);
G_GNUC_INTERNAL gsize _gum_slab_available (GumSlab * self);
G_GNUC_INTERNAL gpointer _gum_slab_end (GumSlab * self);
G_GNUC_INTERNAL gpointer _gum_slab_cursor (GumSlab * self);
G_GNUC_INTERNAL gpointer _gum_slab_writable (GumSlab * self,
    gconstpointer code);
G_GNUC_INTERNAL gpointer _gum_slab_reserve (GumSlab * self, gsize size);
G_GNUC_INTERNAL gboolean _gum_slab_list_enumerate (GumSlab * head,
    GumFoundRangeFunc func, gpointer user_data);
G_GNUC_INTERNAL gpointer _gum_address_map_lookup (GumAddressMap * self,
    gconstpointer key);
G_GNUC_INTERNAL void _gum_address_map_insert (GumAddressMap * self,
    gconstpointer key, gpointer value);
G_GNUC_INTERNAL GumStoreRange * _gum_store_range_new (GumStalker * stalker,
    gsize code_size);
G_GNUC_INTERNAL gpointer _gum_store_range_take_code (GumStoreRange * self,
    gsize size);
G_GNUC_INTERNAL gpointer _gum_store_range_take_data (GumStoreRange * self,
    gsize size);
G_GNUC_INTERNAL gboolean _gum_store_range_contains_code (GumStoreRange * self,
    gconstpointer address);
G_GNUC_INTERNAL gboolean _gum_code_store_publish_branch_target (
    GumCodeStore * store, GumIcEntry ** targets, GumIcEntry * entry);
G_GNUC_INTERNAL gsize _gum_code_store_branch_target_index (GumCodeStore * store,
    gconstpointer real_address);
G_GNUC_INTERNAL gsize _gum_code_store_compute_branch_targets_size (
    guint index_bits);

G_GNUC_INTERNAL void _gum_exec_block_replace (GumExecBlock * block,
    GumExecCtx * ctx);
#ifdef GUM_HAVE_STALKER_CACHE
G_GNUC_INTERNAL void _gum_exec_block_forward (GumExecBlock * block,
    GumExecBlock * target);
G_GNUC_INTERNAL GumStalkerRestoreResult _gum_exec_block_restore (
    GumExecBlock * block, GumExecCtx * ctx, gconstpointer cache_data,
    gsize cache_data_size);
G_GNUC_INTERNAL void _gum_exec_block_describe_cached (GumExecBlock * block,
    gconstpointer cache_data, gsize cache_data_size,
    GumStalkerCachedBlock * details);
G_GNUC_INTERNAL void _gum_exec_block_restore_excluded_calls (
    GumExecBlock * block, const GumCachedExcludedCall * calls, guint n_calls);
G_GNUC_INTERNAL gboolean _gum_exec_block_find_code_part (GumExecBlock * block,
    GumAddress address, GumCodePart * part, gsize * offset);
G_GNUC_INTERNAL gpointer _gum_exec_block_get_entry (GumExecBlock * block);
#endif
G_GNUC_INTERNAL gconstpointer _gum_exec_block_get_real_address (
    GumExecBlock * block);
G_GNUC_INTERNAL GumExecBlock * _gum_exec_block_build (GumExecCtx * ctx,
    gpointer real_address, GumExecBlockFlags flags);
G_GNUC_INTERNAL GumExecBlock * _gum_exec_block_new (GumExecCtx * ctx,
    gpointer real_address, GumExecBlockFlags flags);
G_GNUC_INTERNAL gpointer _gum_exec_block_get_trampoline (GumExecBlock * block);
G_GNUC_INTERNAL void _gum_exec_block_clear (GumExecBlock * block);
G_GNUC_INTERNAL void _gum_exec_block_release_callouts (GumExecBlock * block);
G_GNUC_INTERNAL void _gum_exec_block_commit (GumExecBlock * block);
G_GNUC_INTERNAL void _gum_exec_block_invalidate (GumExecBlock * block);
G_GNUC_INTERNAL void _gum_exec_block_update_patch_point (GumExecBlock * block);
G_GNUC_INTERNAL gconstpointer _gum_exec_block_compute_entry_target (
    GumExecBlock * block);
G_GNUC_INTERNAL gconstpointer _gum_exec_block_resolve_entry (
    GumExecBlock * block, gconstpointer target);
G_GNUC_INTERNAL gpointer _gum_exec_block_get_patch_point (GumExecBlock * block);
G_GNUC_INTERNAL gpointer _gum_exec_block_get_body (GumExecBlock * block);
G_GNUC_INTERNAL gpointer _gum_exec_block_get_snapshot_start (
    GumExecBlock * block);
G_GNUC_INTERNAL gboolean _gum_exec_block_matches_real_code (
    GumExecBlock * block);
G_GNUC_INTERNAL void _gum_exec_block_add_flags (GumExecBlock * block,
    GumExecBlockFlags flags);
G_GNUC_INTERNAL GumIcEntry * _gum_exec_block_get_ic_entry (
    GumExecBlock * block);
#ifdef GUM_HAVE_ENCODED_IC_ENTRIES
G_GNUC_INTERNAL void _gum_exec_block_encode_ic_entry (GumExecBlock * block);
#endif
#ifdef GUM_HAVE_UNWIND_PC_TRANSLATION
G_GNUC_INTERNAL void _gum_exec_block_add_excluded_call (GumExecBlock * block,
    GumAddress return_address, gsize code_offset, gpointer real_return_address);
#endif

#ifdef GUM_HAVE_STALKER_CACHE
G_GNUC_INTERNAL void _gum_store_image_load (GumStoreImage * self,
    GumCodeStore * store, GumExecCtx * ctx, gconstpointer requested_address);
G_GNUC_INTERNAL void _gum_store_image_free (GumStoreImage * self);
G_GNUC_INTERNAL gboolean _gum_store_image_find_block (GumStoreImage * self,
    guint64 real_offset, guint * index);
G_GNUC_INTERNAL gboolean _gum_store_image_find_code (GumStoreImage * self,
    GumAddress offset, guint * index);
G_GNUC_INTERNAL GumExecBlock * _gum_store_image_get_block (GumStoreImage * self,
    guint index);
G_GNUC_INTERNAL void _gum_store_image_list_block (GumStoreImage * self,
    guint index, GumCodeStore * store);
G_GNUC_INTERNAL void _gum_store_image_verify_units (GumStoreImage * self,
    GumStalkerCache * cache);
G_GNUC_INTERNAL gboolean _gum_store_image_reconsider_block (
    GumStoreImage * self, guint index, GumExecCtx * ctx);
G_GNUC_INTERNAL gboolean _gum_store_image_link_late (GumStoreImage * self,
    guint source, gsize code_offset, gpointer target, GumCodeStore * store);
G_GNUC_INTERNAL gboolean _gum_store_image_call_verdict_holds (
    GumCodeStore * store, GumCachedBlockFlags flags, GumAddress target);
G_GNUC_INTERNAL void _gum_store_image_mark_exclusive_successors (
    GumStoreImage * self, guint index, guint depth);
#endif

#ifdef GUM_HAVE_STALKER_CACHE
G_GNUC_INTERNAL GumCachedBlockLookup _gum_cached_block_load (GumExecCtx * ctx,
    GumExecBlock * block, const GumStalkerCacheUnit * unit);
G_GNUC_INTERNAL gboolean _gum_cached_block_parse (GumCachedBlock * self,
    gconstpointer data, gsize size);
G_GNUC_INTERNAL guint64 _gum_cached_block_measure (
    const GumCachedBlockHeader * header);
G_GNUC_INTERNAL gboolean _gum_cached_block_is_well_formed (
    const GumCachedBlock * self);
G_GNUC_INTERNAL GumExecBlockFlags _gum_cached_block_flags_to_mode (
    guint32 flags);
G_GNUC_INTERNAL guint32 _gum_cached_block_flags_from_mode (
    GumExecBlockFlags mode);
G_GNUC_INTERNAL gboolean _gum_cached_block_owns_slot (
    const GumCachedBlock * self, guint fixup_index);
G_GNUC_INTERNAL gboolean _gum_cached_fixup_form_suits_target (
    const GumCachedFixup * self);
G_GNUC_INTERNAL gboolean _gum_cached_fixup_is_slot (
    const GumCachedFixup * self);
G_GNUC_INTERNAL guint _gum_cached_fixup_get_slot_kind (
    const GumCachedFixup * self);
G_GNUC_INTERNAL guint _gum_cached_fixup_measure (const GumCachedFixup * self);
#endif

#ifdef GUM_HAVE_STALKER_CACHE
G_GNUC_INTERNAL void _gum_block_recorder_start (GumBlockRecorder * self,
    const GumStalkerCacheUnit * unit);
G_GNUC_INTERNAL void _gum_block_recorder_note_callout (GumBlockRecorder * self,
    GumAddress location, const GumCalloutEntry * entry);
G_GNUC_INTERNAL gboolean _gum_block_recorder_note_address (
    GumBlockRecorder * self, GumAddress location, GumAddress value);
G_GNUC_INTERNAL void _gum_block_recorder_note_call_check (
    GumBlockRecorder * self, gconstpointer target, gboolean is_excluded);
G_GNUC_INTERNAL void _gum_block_recorder_note_link (GumBlockRecorder * self,
    GumExecBlock * block, GumAddress field, gconstpointer target);
G_GNUC_INTERNAL void _gum_block_recorder_note_ic_table (GumBlockRecorder * self,
    GumIcEntry ** table);
G_GNUC_INTERNAL void _gum_block_recorder_set_cache_data (
    GumBlockRecorder * self, gconstpointer data, gsize size);
G_GNUC_INTERNAL void _gum_block_recorder_mark_uncacheable (
    GumBlockRecorder * self);
G_GNUC_INTERNAL void _gum_block_recorder_begin_kept_instruction (
    GumBlockRecorder * self);
G_GNUC_INTERNAL void _gum_block_recorder_end_kept_instruction (
    GumBlockRecorder * self);
G_GNUC_INTERNAL gboolean _gum_block_recorder_find_uncacheable_address (
    GumBlockRecorder * self, GumAddress * address);
G_GNUC_INTERNAL void _gum_block_recorder_finish (GumBlockRecorder * self,
    GumExecBlock * block);
G_GNUC_INTERNAL void _gum_block_recorder_maybe_store (GumBlockRecorder * self,
    GumExecBlock * block);
#endif

G_END_DECLS

#endif

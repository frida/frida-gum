/*
 * Copyright (C) 2024-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __GUM_STALKER_PRIV_H__
#define __GUM_STALKER_PRIV_H__

#include "gumstalker.h"

#ifdef HAVE_ARM
# define GUM_STALKER_PRIVATE_BRANCH_TARGET_INDEX_BITS 14
# define GUM_STALKER_SHARED_BRANCH_TARGET_INDEX_BITS  18

# if defined (HAVE_GLIBC) || (defined (HAVE_ANDROID) && __ARM_ARCH >= 7) || \
    defined (HAVE_QNX)
#  define GUM_HAVE_THREAD_AGNOSTIC_CODE 1
#  define GUM_HAVE_SHARED_CODE_STORES 1
# endif
# if defined (HAVE_WINDOWS) || defined (HAVE_DARWIN) || \
    defined (HAVE_LINUX) || defined (HAVE_FREEBSD) || defined (HAVE_QNX) || \
    defined (G_OS_NONE)
#  define GUM_HAVE_STALKER_CACHE 1
# endif
#endif

#ifdef HAVE_ARM64
# define GUM_STALKER_PRIVATE_BRANCH_TARGET_INDEX_BITS 14
# define GUM_STALKER_SHARED_BRANCH_TARGET_INDEX_BITS  20

# if defined (HAVE_WINDOWS) || defined (HAVE_DARWIN) || \
    defined (HAVE_GLIBC) || defined (HAVE_ANDROID) || defined (HAVE_FREEBSD)
#  define GUM_HAVE_THREAD_AGNOSTIC_CODE 1
# endif
# if defined (HAVE_WINDOWS) || defined (HAVE_DARWIN) || \
    defined (HAVE_LINUX) || defined (HAVE_FREEBSD) || defined (HAVE_QNX) || \
    defined (G_OS_NONE)
#  define GUM_HAVE_STALKER_CACHE 1
# endif
# define GUM_HAVE_SHARED_CODE_STORES 1
# define GUM_HAVE_EXCLUSIVE_ACCESS_REGIONS 1
#endif

#ifdef HAVE_I386
# if GLIB_SIZEOF_VOID_P == 8
#  define GUM_STALKER_PRIVATE_BRANCH_TARGET_INDEX_BITS 16
# else
#  define GUM_STALKER_PRIVATE_BRANCH_TARGET_INDEX_BITS 14
# endif
# define GUM_STALKER_SHARED_BRANCH_TARGET_INDEX_BITS  20

# if GLIB_SIZEOF_VOID_P == 8 && \
    (defined (HAVE_PROSPERO) || defined (GUM_VALIDATE_SEGMENT_BASE_CELLS))
#  define GUM_HAVE_SEGMENT_BASE_CELLS 1
# endif
# if defined (HAVE_WINDOWS) || defined (HAVE_DARWIN) || \
    defined (HAVE_GLIBC) || defined (HAVE_FREEBSD)
#  define GUM_HAVE_THREAD_AGNOSTIC_CODE 1
# endif
# if defined (HAVE_WINDOWS) || defined (HAVE_DARWIN) || \
    defined (HAVE_LINUX) || defined (HAVE_FREEBSD) || defined (HAVE_QNX) || \
    defined (G_OS_NONE)
#  define GUM_HAVE_STALKER_CACHE 1
# endif
# define GUM_HAVE_SHARED_CODE_STORES 1
#endif

#define GUM_STALKER_INSTRUCTION_DATA_CAPACITY 4096

G_BEGIN_DECLS

#ifdef GUM_HAVE_STALKER_CACHE
typedef enum {
  GUM_STALKER_CACHE_LOAD_AUTOMATIC,
  GUM_STALKER_CACHE_LOAD_COPY,
} GumStalkerCacheLoadMode;

typedef enum {
  GUM_STALKER_CACHE_OBSTACLE_NONE,
  GUM_STALKER_CACHE_OBSTACLE_EXEC_CTX_SLOT_LAYOUT,
  GUM_STALKER_CACHE_OBSTACLE_OWN_UNIT,
} GumStalkerCacheObstacle;

typedef struct _GumStalkerCacheSpanDetails GumStalkerCacheSpanDetails;
typedef gboolean (* GumFoundStalkerCacheSpanFunc) (
    const GumStalkerCacheSpanDetails * details, gpointer user_data);

struct _GumStalkerCacheSpanDetails
{
  GumAddress unit_base;
  gconstpointer code;
  guint32 code_offset;
  guint32 size;
  gboolean mapped;
};
#endif

G_GNUC_INTERNAL void _gum_stalker_modify_to_run_on_thread (GumStalker * self,
    GumThreadId thread_id, GumCpuContext * cpu_context,
    GumStalkerRunOnThreadFunc func, gpointer data);
G_GNUC_INTERNAL GumStalkerTransformer * _gum_stalker_get_current_transformer (
    void);
G_GNUC_INTERNAL GumStalkerTransformer *
    _gum_stalker_get_current_store_transformer (void);
G_GNUC_INTERNAL GumThreadId _gum_stalker_iterator_get_thread_id (
    GumStalkerIterator * self);
G_GNUC_INTERNAL gpointer _gum_stalker_iterator_reserve_data (
    GumStalkerIterator * self, gsize size);
G_GNUC_INTERNAL gboolean _gum_stalker_iterator_note_address (
    GumStalkerIterator * self, gconstpointer * field);

G_GNUC_INTERNAL gboolean gum_stalker_get_current_stack_range (GumStalker * self,
    gpointer * base, gpointer * top);

#ifdef HAVE_ARM
G_GNUC_INTERNAL void _gum_stalker_enumerate_code (GumStalker * self,
    GumThreadId thread_id, cs_mode mode, GumFoundRangeFunc func,
    gpointer user_data);
G_GNUC_INTERNAL void _gum_stalker_enumerate_exec_ctx_memory (
    GumStalker * self, GumThreadId thread_id, GumFoundRangeFunc func,
    gpointer user_data);
G_GNUC_INTERNAL void _gum_stalker_route_entry (GumStalker * self,
    GumThreadId thread_id, gconstpointer address, gconstpointer target);
G_GNUC_INTERNAL guint _gum_stalker_count_code_ranges (GumStalker * self,
    GumThreadId thread_id);
G_GNUC_INTERNAL void _gum_stalker_set_code_range_size (GumStalker * self,
    gsize size);
G_GNUC_INTERNAL void _gum_stalker_set_entry_reach (GumStalker * self,
    gsize reach);
G_GNUC_INTERNAL guint _gum_stalker_get_entry_gate_visits (GumStalker * self);
G_GNUC_INTERNAL guint _gum_stalker_get_current_branch_target_index_bits (void);
G_GNUC_INTERNAL gboolean _gum_stalker_is_holding_departures (
    GumStalker * self);
G_GNUC_INTERNAL gboolean _gum_stalker_generated_code_is_thread_agnostic (
    void);
G_GNUC_INTERNAL void _gum_stalker_force_thumb1_code (GumStalker * self);
G_GNUC_INTERNAL void _gum_stalker_force_absolute_addressing (
    GumStalker * self);
#endif

#ifdef HAVE_ARM64
G_GNUC_INTERNAL void _gum_stalker_enumerate_current_code (
    GumFoundRangeFunc func, gpointer user_data);
G_GNUC_INTERNAL guint _gum_stalker_get_current_branch_target_index_bits (void);
G_GNUC_INTERNAL void _gum_stalker_set_code_range_size (GumStalker * self,
    gsize size);
G_GNUC_INTERNAL void _gum_stalker_force_embedded_cells (GumStalker * self);
G_GNUC_INTERNAL void _gum_stalker_set_entry_reach (GumStalker * self,
    gsize reach);
G_GNUC_INTERNAL guint _gum_stalker_get_entry_gate_visits (GumStalker * self);
G_GNUC_INTERNAL guint _gum_stalker_get_block_revivals (GumStalker * self);
G_GNUC_INTERNAL gboolean _gum_stalker_is_holding_departures (
    GumStalker * self);
G_GNUC_INTERNAL guint _gum_stalker_get_pending_calls (GumStalker * self,
    GumThreadId thread_id);
G_GNUC_INTERNAL gboolean _gum_stalker_generated_code_is_thread_agnostic (
    void);
#endif

#ifdef HAVE_I386
G_GNUC_INTERNAL void _gum_stalker_enumerate_code (GumStalker * self,
    GumThreadId thread_id, GumFoundRangeFunc func, gpointer user_data);
G_GNUC_INTERNAL void _gum_stalker_enumerate_exec_ctx_memory (
    GumStalker * self, GumThreadId thread_id, GumFoundRangeFunc func,
    gpointer user_data);
G_GNUC_INTERNAL void _gum_stalker_route_entry (GumStalker * self,
    GumThreadId thread_id, gconstpointer address, gconstpointer target);
G_GNUC_INTERNAL void _gum_stalker_set_code_range_size (GumStalker * self,
    gsize size);
G_GNUC_INTERNAL void _gum_stalker_set_jump_reach (gsize reach);
G_GNUC_INTERNAL void _gum_stalker_set_entry_reach (GumStalker * self,
    gsize reach);
G_GNUC_INTERNAL void _gum_stalker_force_embedded_cells (GumStalker * self);
G_GNUC_INTERNAL void _gum_stalker_force_slotted_code (GumStalker * self);
G_GNUC_INTERNAL guint _gum_stalker_count_code_ranges (GumStalker * self,
    GumThreadId thread_id);
G_GNUC_INTERNAL guint _gum_stalker_get_entry_gate_visits (GumStalker * self);
G_GNUC_INTERNAL guint _gum_stalker_get_current_entry_gate_visits (void);
G_GNUC_INTERNAL guint _gum_stalker_get_current_branch_target_index_bits (void);
G_GNUC_INTERNAL gboolean _gum_stalker_is_holding_departures (
    GumStalker * self);
G_GNUC_INTERNAL guint _gum_stalker_get_pending_calls (GumStalker * self,
    GumThreadId thread_id);
G_GNUC_INTERNAL void _gum_stalker_acquire_code_lock (GumStalker * self,
    GumThreadId thread_id);
G_GNUC_INTERNAL void _gum_stalker_release_code_lock (GumStalker * self,
    GumThreadId thread_id);
G_GNUC_INTERNAL gboolean _gum_stalker_generated_code_is_thread_agnostic (
    void);
#endif

#ifdef GUM_HAVE_STALKER_CACHE
G_GNUC_INTERNAL void _gum_stalker_finalize_cache (GumStalker * self);
G_GNUC_INTERNAL void _gum_stalker_flush_caches (GumStalker * self);
G_GNUC_INTERNAL void _gum_stalker_set_cache_image_span_size (
    GumStalker * self, gsize size);
G_GNUC_INTERNAL void _gum_stalker_set_cache_journal_threshold (
    GumStalker * self, gsize size);
G_GNUC_INTERNAL void _gum_stalker_set_cache_image_growth_limit (
    GumStalker * self, gsize size);
G_GNUC_INTERNAL void _gum_stalker_set_cache_load_mode (GumStalker * self,
    GumStalkerCacheLoadMode mode);
G_GNUC_INTERNAL void _gum_stalker_set_cache_obstacle (GumStalker * self,
    GumStalkerCacheObstacle obstacle);
G_GNUC_INTERNAL guint _gum_stalker_get_cached_block_loads (GumStalker * self);
G_GNUC_INTERNAL gboolean _gum_stalker_iterator_find_uncacheable_address (
    GumStalkerIterator * self, GumAddress * address);
G_GNUC_INTERNAL gboolean _gum_stalker_can_cache_generated_code (
    GError ** error);
G_GNUC_INTERNAL guint _gum_stalker_count_summoned_image_blocks (
    GumStalker * self, GumThreadId thread_id, guint * n_blocks);
G_GNUC_INTERNAL void _gum_stalker_enumerate_current_cache_spans (
    GumFoundStalkerCacheSpanFunc func, gpointer user_data);
#endif

G_GNUC_INTERNAL gboolean _gum_stalker_shares_code_stores (GumStalker * self);

G_END_DECLS

#endif

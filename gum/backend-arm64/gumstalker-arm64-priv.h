/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __GUM_STALKER_ARM64_PRIV_H__
#define __GUM_STALKER_ARM64_PRIV_H__

#include "gumstalker.h"

#define GUM_STALKER_PRIVATE_BRANCH_TARGET_INDEX_BITS 14
#define GUM_STALKER_SHARED_BRANCH_TARGET_INDEX_BITS  20

#if defined (HAVE_WINDOWS) || defined (HAVE_DARWIN) || \
    defined (HAVE_GLIBC) || defined (HAVE_ANDROID)
# define GUM_HAVE_THREAD_AGNOSTIC_CODE 1
#endif
#if defined (HAVE_WINDOWS) || defined (HAVE_DARWIN) || \
    defined (HAVE_GLIBC) || defined (HAVE_ANDROID)
# define GUM_HAVE_STALKER_CACHE 1
#endif

G_BEGIN_DECLS

#ifdef GUM_HAVE_STALKER_CACHE
typedef enum _GumStalkerCacheLoadMode GumStalkerCacheLoadMode;
typedef enum _GumStalkerCacheObstacle GumStalkerCacheObstacle;
typedef struct _GumStalkerCacheSpanDetails GumStalkerCacheSpanDetails;
typedef gboolean (* GumFoundStalkerCacheSpanFunc) (
    const GumStalkerCacheSpanDetails * details, gpointer user_data);

enum _GumStalkerCacheLoadMode
{
  GUM_STALKER_CACHE_LOAD_AUTOMATIC,
  GUM_STALKER_CACHE_LOAD_COPY,
};

enum _GumStalkerCacheObstacle
{
  GUM_STALKER_CACHE_OBSTACLE_NONE,
  GUM_STALKER_CACHE_OBSTACLE_EXEC_CTX_SLOT_LAYOUT,
  GUM_STALKER_CACHE_OBSTACLE_OWN_UNIT,
};

struct _GumStalkerCacheSpanDetails
{
  GumAddress unit_base;
  gconstpointer code;
  guint32 code_offset;
  guint32 size;
  gboolean mapped;
};
#endif

G_GNUC_INTERNAL void _gum_stalker_enumerate_current_code (
    GumFoundRangeFunc func, gpointer user_data);
G_GNUC_INTERNAL guint _gum_stalker_get_current_branch_target_index_bits (void);
G_GNUC_INTERNAL void _gum_stalker_set_code_range_size (GumStalker * self,
    gsize size);
G_GNUC_INTERNAL void _gum_stalker_set_entry_reach (GumStalker * self,
    gsize reach);
G_GNUC_INTERNAL guint _gum_stalker_get_entry_gate_visits (GumStalker * self);
#ifdef GUM_HAVE_STALKER_CACHE
G_GNUC_INTERNAL void _gum_stalker_set_cache_image_span_size (
    GumStalker * self, gsize size);
G_GNUC_INTERNAL void _gum_stalker_set_cache_journal_threshold (
    GumStalker * self, gsize size);
G_GNUC_INTERNAL void _gum_stalker_set_cache_load_mode (GumStalker * self,
    GumStalkerCacheLoadMode mode);
G_GNUC_INTERNAL void _gum_stalker_set_cache_obstacle (GumStalker * self,
    GumStalkerCacheObstacle obstacle);
G_GNUC_INTERNAL guint _gum_stalker_get_cached_block_loads (GumStalker * self);
G_GNUC_INTERNAL guint _gum_stalker_count_summoned_image_blocks (
    GumStalker * self, GumThreadId thread_id, guint * n_blocks);
G_GNUC_INTERNAL void _gum_stalker_enumerate_current_cache_spans (
    GumFoundStalkerCacheSpanFunc func, gpointer user_data);
#endif
G_GNUC_INTERNAL gboolean _gum_stalker_generated_code_is_thread_agnostic (
    void);

G_END_DECLS

#endif

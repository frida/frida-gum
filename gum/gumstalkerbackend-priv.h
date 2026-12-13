/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __GUM_STALKER_BACKEND_PRIV_H__
#define __GUM_STALKER_BACKEND_PRIV_H__

#include "gumstalker-priv.h"
#include "gumtls.h"
#include "gumstalkercache-priv.h"

#define GUM_STALKER_LOCK(o) g_mutex_lock (&(o)->mutex)
#define GUM_STALKER_UNLOCK(o) g_mutex_unlock (&(o)->mutex)

#define GUM_EXEC_CTX_SLOT_MAX_CELLS 3
#define GUM_THREAD_CELL_MAX_HOPS 2

G_BEGIN_DECLS

typedef guint GumCodeWriteMode;
typedef struct _GumCodeReference GumCodeReference;
typedef guint GumCodeReferenceKind;
typedef struct _GumCodeReferenceMark GumCodeReferenceMark;
typedef struct _GumExecCtx GumExecCtx;
typedef struct _GumThreadCellLayout GumThreadCellLayout;
typedef struct _GumThreadCell GumThreadCell;
typedef struct _GumExecCtxSlot GumExecCtxSlot;
typedef struct _GumCodeStore GumCodeStore;
typedef struct _GumTailSlot GumTailSlot;
typedef struct _GumCodeStoreKey GumCodeStoreKey;
typedef struct _GumCodeStoreWriters GumCodeStoreWriters;
typedef struct _GumExecBlock GumExecBlock;
typedef guint GumExecBlockFlags;
typedef guint GumFieldWriteMode;
typedef struct _GumCodeWriteBatch GumCodeWriteBatch;
typedef struct _GumCodeSlab GumCodeSlab;
typedef struct _GumIcEntry GumIcEntry;
typedef struct _GumExcludedCallReturn GumExcludedCallReturn;
typedef struct _GumCacheRecipe GumCacheRecipe;
typedef guint GumCachedFixupForm;
typedef struct _GumCacheImageTemplates GumCacheImageTemplates;

struct _GumCodeReference
{
  GumCodeReferenceKind kind;
  GumCachedFixupForm form;
  GumAddress field;
  GumAddress target;
};

struct _GumCodeReferenceMark
{
  guint code_references;
  guint slow_references;
  guint code_literals;
  guint slow_literals;
};

enum _GumCodeReferenceKind
{
  GUM_CODE_REFERENCE_ADDRESS,
  GUM_CODE_REFERENCE_INTEGER,
  GUM_CODE_REFERENCE_PC_RELATIVE,
};

struct _GumThreadCellLayout
{
  gint32 thread_pointer_bias;
  guint32 value_offset;
#ifdef HAVE_QNX
  guint32 cpupage;
#endif
#ifdef G_OS_NONE
  guint32 anchor;
  guint32 n_hops;
  guint64 anchor_value;
  guint64 anchor_clear_bits;
  gint32 hops[GUM_THREAD_CELL_MAX_HOPS];
#endif
};

struct _GumThreadCell
{
  GumTlsKey key;
  GumThreadCellLayout layout;
#if defined (HAVE_GLIBC) || defined (HAVE_ANDROID)
  gsize key_sequence;
#endif
};

struct _GumExecCtxSlot
{
  guint n_cells;
  gboolean has_layout;
  GumThreadCell cells[GUM_EXEC_CTX_SLOT_MAX_CELLS];
#ifdef G_OS_NONE
  const gchar * obstacle;
#endif
};

G_END_DECLS

#ifdef HAVE_ARM
# define GUM_STALKER_BIONIC_TLS_SLOT_OFFSET (-4)
#endif
#ifdef HAVE_I386
# include "backend-x86/gumstalker-x86-priv.h"
#endif
#ifdef HAVE_ARM
# include "backend-arm/gumstalker-arm-priv.h"
#endif
#ifdef HAVE_ARM64
# include "backend-arm64/gumstalker-arm64-priv.h"
#endif

G_BEGIN_DECLS

G_GNUC_INTERNAL extern GumExecCtxSlot _gum_stalker_exec_ctx_slot;

G_GNUC_INTERNAL void _gum_exec_ctx_slot_claim (GumExecCtxSlot * self,
    guint n_cells);
G_GNUC_INTERNAL void _gum_exec_ctx_slot_set_value (const GumExecCtxSlot * self,
    guint cell, gpointer value);
G_GNUC_INTERNAL gpointer _gum_exec_ctx_slot_get_value (
    const GumExecCtxSlot * self, guint cell);
#if defined (GUM_HAVE_THREAD_AGNOSTIC_CODE) && defined (G_OS_NONE)
G_GNUC_INTERNAL gboolean _gum_exec_ctx_slot_check_layout (
    const GumExecCtxSlot * self, GError ** error);
#endif
#ifdef GUM_HAVE_SEGMENT_BASE_CELLS
G_GNUC_INTERNAL gboolean _gum_exec_ctx_slot_attach (
    const GumExecCtxSlot * self);
G_GNUC_INTERNAL gboolean _gum_exec_ctx_slot_adopt_segment_base (
    const GumExecCtxSlot * self, gsize * base);
#endif

G_GNUC_INTERNAL void _gum_stalker_thaw (GumStalker * self, gpointer code,
    gsize size);
G_GNUC_INTERNAL void _gum_stalker_freeze (GumStalker * self, gpointer code,
    gsize size);
G_GNUC_INTERNAL void _gum_stalker_seal_code (GumStalker * self, gpointer code,
    gsize size);
G_GNUC_INTERNAL gssize _gum_stalker_alias_code (GumStalker * self,
    gpointer code, gsize size);
G_GNUC_INTERNAL void _gum_stalker_unalias_code (gpointer code, gsize size,
    gssize writable_delta);

G_GNUC_INTERNAL gsize _gum_stalker_snapshot_space_needed_for (GumStalker * self,
    gsize real_size);
G_GNUC_INTERNAL gsize _gum_stalker_get_ic_entry_size (GumStalker * self);
G_GNUC_INTERNAL gboolean _gum_stalker_backpatch_links_blocks (
    const GumBackpatch * backpatch);
G_GNUC_INTERNAL void _gum_code_store_writers_init (GumCodeStoreWriters * self,
    GumStalker * stalker, const GumCodeStoreKey * key);
G_GNUC_INTERNAL void _gum_code_store_writers_clear (GumCodeStoreWriters * self);

G_GNUC_INTERNAL void _gum_exec_ctx_compile_new_block (GumExecCtx * ctx,
    GumExecBlock * block);
G_GNUC_INTERNAL GumExecBlock * _gum_exec_ctx_compile_storage_block (
    GumExecCtx * ctx, GumExecBlock * block);
G_GNUC_INTERNAL void _gum_exec_block_write_trampoline (GumExecBlock * block);
G_GNUC_INTERNAL void _gum_exec_block_route_entry (GumExecBlock * block,
    gconstpointer target, GumFieldWriteMode mode, GumCodeWriteBatch * batch);

G_GNUC_INTERNAL guint32 _gum_stalker_encode_jump (GumAddress field,
    GumAddress target);
G_GNUC_INTERNAL gboolean _gum_stalker_can_jump (GumAddress field,
    GumAddress target);
G_GNUC_INTERNAL gsize _gum_exec_ctx_put_helper (GumExecCtx * ctx, guint helper,
    GumCodeSlab * code_slab, gpointer code);
G_GNUC_INTERNAL gsize _gum_exec_ctx_put_far_link_stub (GumExecCtx * ctx,
    GumCodeSlab * code_slab, gpointer code, gpointer target);

G_GNUC_INTERNAL gboolean _gum_stalker_is_excluding (GumStalker * self,
    gconstpointer address);
G_GNUC_INTERNAL gpointer _gum_stalker_resolve_indirect_jump (
    gconstpointer code);

#if defined (HAVE_GLIBC) || defined (HAVE_ANDROID) || \
    (defined (HAVE_FREEBSD) && !defined (HAVE_PROSPERO))
G_GNUC_INTERNAL const guint8 * _gum_stalker_get_thread_pointer (void);
#endif
#if defined (GUM_HAVE_THREAD_AGNOSTIC_CODE) && defined (G_OS_NONE)
G_GNUC_INTERNAL const gchar * _gum_stalker_explain_unusable_thread_cell (
    const GumThreadCellLayout * layout);
#elif defined (GUM_HAVE_THREAD_AGNOSTIC_CODE)
G_GNUC_INTERNAL gboolean _gum_stalker_can_use_thread_cell (
    const GumThreadCellLayout * layout);
#endif
G_GNUC_INTERNAL gpointer _gum_stalker_toggle_thread_cell_mask (gpointer value);
G_GNUC_INTERNAL GumAddress _gum_stalker_decode_code_address (
    GumAddress address, GumExecBlockFlags * mode);
G_GNUC_INTERNAL GumAddress _gum_stalker_encode_code_address (
    GumAddress address, GumExecBlockFlags mode);

G_GNUC_INTERNAL GumCpuFeatures _gum_stalker_query_code_features (
    GumStalker * self);
G_GNUC_INTERNAL GumAddress _gum_stalker_get_recompile_impl (void);
G_GNUC_INTERNAL gboolean _gum_stalker_has_call_probes_at (GumStalker * self,
    gconstpointer address);

G_GNUC_INTERNAL void _gum_code_store_writers_init_logs (
    GumCodeStoreWriters * self);
G_GNUC_INTERNAL void _gum_code_store_writers_clear_logs (
    GumCodeStoreWriters * self);
G_GNUC_INTERNAL void _gum_code_store_start_logging_references (
    GumCodeStore * self);
G_GNUC_INTERNAL void _gum_code_store_stop_logging_references (
    GumCodeStore * self, GumMetalArray * references);
G_GNUC_INTERNAL void _gum_code_store_peek_references (GumCodeStore * self,
    GumMetalArray * references);
G_GNUC_INTERNAL void _gum_code_store_mark_references (GumCodeStore * self,
    GumCodeReferenceMark * mark);
G_GNUC_INTERNAL void _gum_code_store_collect_references_since (
    GumCodeStore * self, const GumCodeReferenceMark * mark,
    GumMetalArray * references);
G_GNUC_INTERNAL void _gum_code_store_log_address (GumCodeStore * self,
    GumAddress field, GumAddress target);

G_GNUC_INTERNAL guint _gum_stalker_measure_fixup_form (GumCachedFixupForm form);
G_GNUC_INTERNAL gboolean _gum_stalker_apply_fixup_form (GumCachedFixupForm form,
    guint8 * field, GumAddress field_address, GumAddress target);
G_GNUC_INTERNAL GumAddress _gum_stalker_decode_jump (guint32 value,
    GumAddress field);

G_GNUC_INTERNAL void _gum_exec_ctx_restore_blocks (GumExecCtx * ctx,
    const GumStalkerCachedBlock * available_blocks, guint n_blocks,
    const GumStalkerCachedBlock * requested_block,
    GumStalkerRestoreResult * results);
G_GNUC_INTERNAL gboolean _gum_exec_ctx_may_link_image (GumExecCtx * ctx);
G_GNUC_INTERNAL gboolean _gum_exec_block_enters_through (GumExecBlock * block,
    gconstpointer target);

G_GNUC_INTERNAL void _gum_cache_image_write_templates (
    const GumCacheRecipe * recipe, GumCacheImageTemplates * templates);
G_GNUC_INTERNAL void _gum_cache_image_put_late_link_stub (
    const GumCacheImageTemplates * self, guint8 * code, GumAddress pc,
    GumAddress cell, GumAddress miss_target);
G_GNUC_INTERNAL void _gum_cache_image_put_far_link_stub (
    const GumCacheImageTemplates * self, guint8 * code, GumAddress pc,
    GumAddress literal, GumExecBlockFlags mode);
G_GNUC_INTERNAL gboolean _gum_cache_image_put_trampoline (
    const GumCacheImageTemplates * self, guint8 * code, GumAddress pc,
    GumAddress literal, GumAddress helpers, GumExecBlockFlags mode);

G_END_DECLS

#endif

/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __GUM_STALKER_X86_PRIV_H__
#define __GUM_STALKER_X86_PRIV_H__

#include "gumspinlock.h"
#include "gumunwindbroker.h"
#include "gumx86relocator.h"
#include "gumx86writer.h"
#ifdef HAVE_WINDOWS
# include "gumexceptor.h"
#endif

#ifdef HAVE_WINDOWS
# define VC_EXTRALEAN
# include <windows.h>
#endif

#define GUM_HAVE_UNWIND_PC_TRANSLATION 1

#define GUM_STALKER_CODE_SLAB_SIZE_DYNAMIC         (4 * 1024 * 1024)
#if GLIB_SIZEOF_VOID_P == 8
# define GUM_STALKER_POOL_SLAB_SIZE_DYNAMIC        (1024 * 1024)
#else
# define GUM_STALKER_POOL_SLAB_SIZE_DYNAMIC        4096
#endif
#define GUM_STALKER_SLOW_SLAB_SIZE_DYNAMIC         (4 * 1024 * 1024)
/*
 * If we encounter the `clone` syscall, then we have to burn a page to prevent
 * issues with both threads running in the same page.
 */
#define GUM_STALKER_BLOCK_WORST_CASE_CAPACITY      (1024 + 8192)
#if GLIB_SIZEOF_VOID_P == 8
# define GUM_STALKER_BLOCK_WORST_CASE_POOL_CAPACITY (32 * 1024)
#else
# define GUM_STALKER_BLOCK_WORST_CASE_POOL_CAPACITY 0
#endif
#define GUM_STALKER_CODE_ALIGNMENT                 1
#define GUM_STALKER_BRANCH_TARGET_SHIFT            0
#define GUM_STALKER_SLOT_ALIGNMENT                 8
#define GUM_STALKER_EXCLUDED_CALL_RETURN_INDEX_BITS 10
#define GUM_STALKER_TAG_EXCLUDED_CALL(t)           ((guint8 *) (t) + 1)
#if GLIB_SIZEOF_VOID_P == 8
# define GUM_STALKER_CPU_TYPE                      GUM_CPU_AMD64
#else
# define GUM_STALKER_CPU_TYPE                      GUM_CPU_IA32
#endif
#define GUM_STALKER_CODE_VERSION                   1
#define GUM_STALKER_N_HELPERS                      7
#define GUM_STALKER_N_INVALIDATORS                 1
#define GUM_STALKER_FIRST_INVALIDATOR              GUM_HELPER_INVALIDATOR
#if GLIB_SIZEOF_VOID_P == 8
# define GUM_STALKER_TRAMPOLINE_SIZE               24
#else
# define GUM_STALKER_TRAMPOLINE_SIZE               18
#endif
#define GUM_STALKER_FAR_LINK_STUB_MAX_SIZE         40
#define GUM_STALKER_BODY_OFFSET                    0
#define GUM_STALKER_ENTRY_FIELD_OFFSET             1
#define GUM_STALKER_FIELD_ALIGNMENT                4
#define GUM_STALKER_STUB_ALIGNMENT                 1

#define GUM_LATE_LINK_STUB_MAX_SIZE                64

G_BEGIN_DECLS

typedef guint GumExecCtxMode;
typedef guint GumExecCtxPurpose;
typedef struct _GumEmbeddedCells GumEmbeddedCells;
typedef struct _GumCacheImageStubTemplates GumCacheImageStubTemplates;
#ifdef HAVE_WINDOWS
# if GLIB_SIZEOF_VOID_P == 8
typedef DWORD64 GumNativeRegisterValue;
# else
typedef DWORD GumNativeRegisterValue;
# endif
#endif

struct _GumStalker
{
  GObject parent;

  guint ic_entries;
  /*
   * Stalker compiles each block on demand. However, when we reach the end of a
   * given block, we may encounter an instruction (e.g. a Jcc or a CALL) which
   * means whilst we have reached the end of the block, another block of code
   * will immediately follow it. In the event of a Jcc, we know that if the
   * branch is not taken, then control flow will continue immediately to that
   * adjacent block.
   *
   * By fetching these adjacent blocks ahead of time, before they are needed to
   * be executed, we can ensure that they will also occur adjacently in their
   * instrumented form in the code_slab. Therefore when we come to backpatch
   * between such adjacent blocks, we can instead replace the usual JMP
   * statement with a NOP slide and gain a bit of performance.
   */
  guint adj_blocks;

  gsize ctx_size;
  gsize ctx_header_size;

  goffset thunks_offset;
  gsize thunks_size;

  gsize shared_code_range_size;
  gsize private_code_range_size;
  gsize entry_reach;
  volatile gint entry_gate_visits;
  gsize range_header_size;

  gsize store_header_size;

  goffset code_slab_offset;
  gsize code_slab_size_initial;
  gsize code_slab_size_dynamic;

  goffset pool_slab_offset;

  /*
   * The instrumented code which Stalker generates is split into two parts.
   * There is the part which is always run (the fast path) and the part which
   * is run only when attempting to find the next block and call the backpatcher
   * (the slow path). Backpatching is applied to the fast path so that
   * subsequent executions no longer need to transit the slow path.
   *
   * By separating the code in this way, we can improve the locality of the code
   * executing in the fast path. This has a performance benefit as well as
   * making the backpatched code much easier to read when working in the
   * debugger.
   *
   * The slow path makes use of its own slab and its own code writer.
   */
  gsize slow_slab_size_initial;
  gsize slow_slab_size_dynamic;

  gsize data_slab_size_initial;
  gsize data_slab_size_dynamic;

  gsize scratch_slab_size;

  gsize page_size;
  GumCpuFeatures cpu_features;
  GumCodeWriteMode code_write_mode;
  gboolean uses_thread_cells;
  gboolean forces_slotted_code;
  gchar * cache_dir;
  GumStalkerCache * cache;
  gsize cache_image_span_size;
  gsize cache_journal_threshold;
  gsize cache_image_growth_limit;
  GumStalkerCacheLoadMode cache_load_mode;
  GumStalkerCacheObstacle cache_obstacle;
  volatile gint cached_block_loads;

  GMutex mutex;
  GSList * contexts;
  GSList * shared_stores;

  GArray * exclusions;
  gint trust_threshold;
  volatile gboolean any_probes_attached;
  volatile gint last_probe_id;
  GumSpinlock probe_lock;
  GHashTable * probe_target_by_id;
  GHashTable * probe_array_by_address;

#ifdef HAVE_WINDOWS
  GumExceptor * exceptor;
# if GLIB_SIZEOF_VOID_P == 8
  gboolean continue_ignores_debug_registers;
# else
  gpointer user32_start, user32_end;
  gpointer ki_user_callback_dispatcher_impl;
  GArray * wow_transition_impls;
# endif
#endif

  GumUnwindBroker * unwind_broker;
};

struct _GumEmbeddedCells
{
  gpointer spill;
  guint64 user_data_save;
};

struct _GumExecCtx
{
  volatile gint state;
  GumExecCtx * successor;
  volatile gint departure_held;
  gconstpointer departure_hold_pc;
  GumExecCtxMode mode;

  GumStalker * stalker;
  GumThreadId thread_id;
  GumExecCtxPurpose purpose;
#ifdef HAVE_WINDOWS
  GumNativeRegisterValue previous_pc;
  GumNativeRegisterValue previous_sp;
  GumNativeRegisterValue previous_dr0;
  GumNativeRegisterValue previous_dr1;
  GumNativeRegisterValue previous_dr2;
  GumNativeRegisterValue previous_dr7;
#endif

  GumStalkerTransformer * transformer;
  GumCodeStore * store;
  GumIcEntry ** jump_targets;
  GumIcEntry ** call_targets;
  GumExcludedCallReturn ** excluded_call_returns;

  gpointer user_data;
  GumEventSink * sink;
  gboolean sink_started;
  GumEventType sink_mask;
  void (* sink_process_impl) (GumEventSink * self, const GumEvent * event,
      GumCpuContext * cpu_context);
  GumStalkerObserver * observer;
  gboolean branch_targets_pending;
  guint entry_gate_visits;

  gboolean unfollow_called_while_still_following;
  GumExecBlock * current_block;
  guint pending_calls;
  guint run_holds;

  gpointer resume_at;
  gpointer departure_target;
  gpointer return_at;
  gpointer stack_base;
  gpointer stack_top;
  gpointer * frame;
  gconstpointer activation_target;

  gpointer continue_excluded_call_impl;
  gpointer return_from_excluded_call_impl;

  gpointer thunks;
  gpointer departure_thunk;
  gpointer infect_thunk;
  GumAddress infect_body;
  GumEmbeddedCells thunk_cells;
  GumCpuContext interrupted_context;
#ifdef GUM_HAVE_SEGMENT_BASE_CELLS
  gpointer thunk_target;
#endif

  /*
   * Stalker for x86 no longer makes use of a shadow stack for handling CALL/RET
   * instructions, so we instead keep a count of the depth of the stack here
   * when GUM_CALL or GUM_RET events are enabled.
   */
  gint * depth;
};

struct _GumCodeStoreWriters
{
  GumX86Writer code_writer;
  GumX86Writer slow_writer;
  GumX86Relocator relocator;

  struct _GumStoreRange * range;
  struct _GumDataSlab * pool;
  guint pool_scope;

  GumMetalArray code_references;
  GumMetalArray slow_references;
};

enum
{
  GUM_HELPER_PROLOG_MINIMAL,
  GUM_HELPER_EPILOG_MINIMAL,
  GUM_HELPER_PROLOG_FULL,
  GUM_HELPER_EPILOG_FULL,
  GUM_HELPER_INVALIDATOR,
  GUM_HELPER_EXCLUDED_CALL_CONTINUATION,
  GUM_HELPER_EXCLUDED_CALL,
};

struct _GumCacheImageStubTemplates
{
  guint8 trampoline[GUM_STALKER_TRAMPOLINE_SIZE];
  guint32 trampoline_literal_reference;
  guint32 trampoline_invalidator_reference;
  guint8 far_link_stub[GUM_STALKER_FAR_LINK_STUB_MAX_SIZE];
  guint32 far_link_stub_reference;
  guint8 late_link_stub[GUM_LATE_LINK_STUB_MAX_SIZE];
  guint32 late_link_stub_cell_loads[2];
  guint32 late_link_stub_miss;
};

G_END_DECLS

#endif

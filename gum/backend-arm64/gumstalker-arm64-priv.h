/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __GUM_STALKER_ARM64_PRIV_H__
#define __GUM_STALKER_ARM64_PRIV_H__

#include "gumarm64relocator.h"
#include "gumarm64writer.h"
#include "gummetalarray.h"
#include "gumspinlock.h"
#include "gumunwindbroker.h"

#if defined (HAVE_DARWIN) || defined (HAVE_LINUX)
# define GUM_HAVE_UNWIND_PC_TRANSLATION 1
#endif

#define GUM_STALKER_CODE_SLAB_SIZE_DYNAMIC         (320 * 1024)
#define GUM_STALKER_POOL_SLAB_SIZE_DYNAMIC         (256 * 1024)
#define GUM_STALKER_SLOW_SLAB_SIZE_DYNAMIC         (768 * 1024)
#define GUM_STALKER_BLOCK_WORST_CASE_CAPACITY      (64 * 1024)
#define GUM_STALKER_BLOCK_WORST_CASE_POOL_CAPACITY (32 * 1024)
#define GUM_STALKER_CODE_ALIGNMENT                 4
#define GUM_STALKER_BRANCH_TARGET_SHIFT            2
#define GUM_STALKER_SLOT_ALIGNMENT                 8
#define GUM_STALKER_TAG_EXCLUDED_CALL(t)           ((guint8 *) (t) + 1)
#define GUM_STALKER_CPU_TYPE                       GUM_CPU_ARM64
#define GUM_STALKER_CODE_VERSION                   1
#define GUM_STALKER_N_HELPERS                      5
#define GUM_STALKER_N_INVALIDATORS                 1
#define GUM_STALKER_FIRST_INVALIDATOR              GUM_HELPER_INVALIDATOR
#define GUM_STALKER_TRAMPOLINE_SIZE                16
#define GUM_STALKER_FAR_LINK_STUB_MAX_SIZE         64
#define GUM_STALKER_BODY_OFFSET                    GUM_RESTORATION_PROLOG_SIZE
#define GUM_STALKER_ENTRY_FIELD_OFFSET             GUM_RESTORATION_PROLOG_SIZE

#define GUM_SCRATCH_SPILL_COUNT (ARM64_REG_X28 - ARM64_REG_X0 + 1)
#define GUM_SCRATCH_REG_BOTTOM ARM64_REG_X21
#define GUM_SCRATCH_REG_TOP ARM64_REG_X28
#define GUM_SCRATCH_REG_COUNT \
    (GUM_SCRATCH_REG_TOP - GUM_SCRATCH_REG_BOTTOM + 1)

#if defined (HAVE_WINDOWS)
# define GUM_LOAD_CURRENT_CTX_SIZE         8
# define GUM_PREFERRED_EXEC_CTX_KEY        63
# define GUM_EXEC_CTX_KEY_LIMIT            TLS_MINIMUM_AVAILABLE
# define GUM_TEB_TLS_SLOTS_OFFSET          0x1480
#elif defined (HAVE_DARWIN)
# define GUM_LOAD_CURRENT_CTX_SIZE         16
# define GUM_PREFERRED_EXEC_CTX_KEY        700
# define GUM_EXEC_CTX_KEY_LIMIT            G_MAXUINT
#elif defined (HAVE_GLIBC)
# define GUM_LOAD_CURRENT_CTX_SIZE         16
# define GUM_PREFERRED_EXEC_CTX_KEY        31
# define GUM_EXEC_CTX_KEY_LIMIT            32
# define GUM_SUB_IMM_LIMIT                 4096
#elif defined (HAVE_ANDROID)
# define GUM_LOAD_CURRENT_CTX_SIZE         16
# define GUM_PREFERRED_EXEC_CTX_KEY        128
# define GUM_EXEC_CTX_KEY_LIMIT            G_MAXUINT
# define GUM_BIONIC_TLS_SLOT_OFFSET        (-8)
# define GUM_BIONIC_TLS_SEARCH_SIZE        4096
#else
# define GUM_LOAD_CURRENT_CTX_SIZE         4
#endif
#define GUM_RESTORATION_PROLOG_SIZE        (GUM_LOAD_CURRENT_CTX_SIZE + 8)
#define GUM_LATE_LINK_STUB_MAX_SIZE        64

G_BEGIN_DECLS

typedef struct _GumCodeStoreWriters GumCodeStoreWriters;
#ifdef GUM_HAVE_STALKER_CACHE
typedef struct _GumCacheImageStubTemplates GumCacheImageStubTemplates;
#endif

struct _GumStalker
{
  GObject parent;

  guint ic_entries;

  gsize ctx_size;
  gsize ctx_header_size;

  goffset thunks_offset;
  gsize thunks_size;

  gsize shared_code_range_size;
  gsize private_code_range_size;
  gsize entry_reach;
  gsize range_header_size;

  gsize store_size;
  gsize store_header_size;

  goffset code_slab_offset;
  gsize code_slab_size_initial;
  gsize code_slab_size_dynamic;

  goffset pool_slab_offset;
  gsize pool_slab_size_initial;
  gsize pool_slab_size_dynamic;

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
  goffset slow_slab_offset;
  gsize slow_slab_size_initial;
  gsize slow_slab_size_dynamic;

  gsize data_slab_size_initial;
  gsize data_slab_size_dynamic;

  goffset scratch_slab_offset;
  gsize scratch_slab_size;

  gsize unit_size;

  gsize page_size;
  GumCpuFeatures cpu_features;
  GumCodeWriteMode code_write_mode;

  GMutex mutex;
  GSList * contexts;
  GSList * shared_stores;

  GArray * exclusions;
  gint trust_threshold;
  gchar * cache_dir;
#ifdef GUM_HAVE_STALKER_CACHE
  GumStalkerCache * cache;
  gsize cache_image_span_size;
  gsize cache_journal_threshold;
  GumStalkerCacheLoadMode cache_load_mode;
  GumStalkerCacheObstacle cache_obstacle;
  volatile gint cached_block_loads;
#endif
  volatile gboolean any_probes_attached;
  volatile gint last_probe_id;
  volatile gint entry_gate_visits;
  GumSpinlock probe_lock;
  GHashTable * probe_target_by_id;
  GHashTable * probe_array_by_address;

  GumUnwindBroker * unwind_broker;
};

struct _GumExecCtx
{
  volatile gint state;
  GumExecCtx * successor;

  GumStalker * stalker;
  GumThreadId thread_id;

  GumStalkerTransformer * transformer;
  GumCodeStore * store;
  GumIcEntry ** jump_targets;
  GumIcEntry ** call_targets;

  gpointer user_data;
  guint64 scratch_shadow[GUM_SCRATCH_REG_COUNT];
  gpointer follow_return_address;
  guint64 scratch_spill[GUM_SCRATCH_SPILL_COUNT];
  gpointer stack_base;
  gpointer stack_top;
  gpointer prolog_sp;
  GumEventSink * sink;
  GumEventType sink_mask;
  gboolean sink_started;
  void (* sink_process_impl) (GumEventSink * self, const GumEvent * event,
      GumCpuContext * cpu_context);
  GumStalkerObserver * observer;
  gboolean branch_targets_pending;

  gboolean unfollow_called_while_still_following;
  GumExecBlock * current_block;
  gpointer pending_return_location;
  gsize pending_calls;

  gpointer resume_at;
  gpointer departure_target;
  gpointer return_at;
  gconstpointer activation_target;

  gpointer thunks;
  gssize thunks_writable_delta;
  gpointer thunk_prolog;
  gpointer thunk_epilog;
  gpointer departure_thunk;
  gpointer infect_thunk;
  GumAddress infect_body;

  /*
   * Stalker for AArch64 no longer makes use of a shadow stack for handling
   * CALL/RET instructions, so we instead keep a count of the depth of the stack
   * here when GUM_CALL or GUM_RET events are enabled.
   */
  gsize depth;
};

struct _GumCodeStoreWriters
{
  GumArm64Writer code_writer;
  GumArm64Writer slow_writer;
  GumArm64Relocator relocator;
#ifdef GUM_HAVE_STALKER_CACHE
  GumMetalArray code_references;
  GumMetalArray slow_references;
#endif
};

enum
{
  GUM_HELPER_PROLOG_MINIMAL,
  GUM_HELPER_EPILOG_MINIMAL,
  GUM_HELPER_PROLOG_FULL,
  GUM_HELPER_EPILOG_FULL,
  GUM_HELPER_INVALIDATOR,
};

#ifdef GUM_HAVE_STALKER_CACHE

struct _GumCacheImageStubTemplates
{
  guint8 far_link_stub[GUM_STALKER_FAR_LINK_STUB_MAX_SIZE];
  guint32 far_link_stub_reference;
  guint8 late_link_stub[GUM_LATE_LINK_STUB_MAX_SIZE];
  guint32 late_link_stub_cell_load;
  guint32 late_link_stub_miss;
};

#endif

G_END_DECLS

#endif

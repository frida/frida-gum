/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __GUM_STALKER_ARM_PRIV_H__
#define __GUM_STALKER_ARM_PRIV_H__

#include "gumarmrelocator.h"
#include "gumarmwriter.h"
#include "gumspinlock.h"
#include "gumthumbrelocator.h"
#include "gumthumbwriter.h"
#include "gumunwindbroker.h"

#if defined (HAVE_DARWIN) || defined (HAVE_LINUX)
# define GUM_HAVE_UNWIND_PC_TRANSLATION 1
#endif

#if defined (GUM_HAVE_THREAD_AGNOSTIC_CODE) && \
    (defined (HAVE_QNX) || defined (G_OS_NONE)) && __ARM_ARCH_ISA_THUMB < 2
# define GUM_INVALIDATE_STUB_SIZE 44
#elif defined (GUM_HAVE_THREAD_AGNOSTIC_CODE) && \
    (defined (HAVE_QNX) || defined (G_OS_NONE))
# define GUM_INVALIDATE_STUB_SIZE 40
#elif defined (GUM_HAVE_THREAD_AGNOSTIC_CODE) && \
    (defined (HAVE_ANDROID) || __ARM_ARCH_ISA_THUMB < 2)
# define GUM_INVALIDATE_STUB_SIZE 28
#else
# define GUM_INVALIDATE_STUB_SIZE 24
#endif
#if __ARM_ARCH_ISA_THUMB >= 2
# define GUM_ENTRY_VENEER_SIZE 8
#else
# define GUM_ENTRY_VENEER_SIZE 12
#endif

#define GUM_STALKER_CODE_SLAB_SIZE_DYNAMIC         (4 * 1024 * 1024)
#define GUM_STALKER_POOL_SLAB_SIZE_DYNAMIC         (64 * 1024)
#define GUM_STALKER_SLOW_SLAB_SIZE_DYNAMIC         (4 * 1024 * 1024)
#define GUM_STALKER_BLOCK_WORST_CASE_CAPACITY      4096
#define GUM_STALKER_BLOCK_WORST_CASE_POOL_CAPACITY (8 * 1024)
#define GUM_STALKER_CODE_ALIGNMENT                 2
#define GUM_STALKER_BRANCH_TARGET_SHIFT            1
#define GUM_STALKER_SLOT_ALIGNMENT                 4
#define GUM_STALKER_FIELD_ALIGNMENT                4
#define GUM_STALKER_STUB_ALIGNMENT                 4
#define GUM_STALKER_TAG_EXCLUDED_CALL(t)           ((guint8 *) (t) + 1)
#define GUM_STALKER_CPU_TYPE                       GUM_CPU_ARM
#define GUM_STALKER_CODE_VERSION                   1
#define GUM_STALKER_N_HELPERS                      6
#define GUM_STALKER_N_INVALIDATORS                 2
#define GUM_STALKER_FIRST_INVALIDATOR              GUM_HELPER_ARM_INVALIDATOR
#define GUM_STALKER_TRAMPOLINE_SIZE \
    (GUM_INVALIDATE_STUB_SIZE + GUM_ENTRY_VENEER_SIZE)
#define GUM_STALKER_FAR_LINK_STUB_MAX_SIZE         32
#define GUM_STALKER_BODY_OFFSET                    0
#define GUM_STALKER_ENTRY_FIELD_OFFSET             0

#define GUM_HAVE_SLOTS_IN_CODE 1
#define GUM_HAVE_VACANT_IC_ENTRY 1
#define GUM_HAVE_ENCODED_IC_ENTRIES 1
#define GUM_STALKER_TRAMPOLINE_DATA_WORDS \
    { GUM_INVALIDATE_STUB_SIZE - 4, GUM_STALKER_TRAMPOLINE_SIZE - 4 }
#define GUM_STALKER_FAR_LINK_STUB_DATA_WORDS { 24 }
#define GUM_STALKER_LATE_LINK_STUB_DATA_WORDS { 24, 56, 60 }

G_BEGIN_DECLS

typedef struct _GumExecCtxFrame GumExecCtxFrame;
typedef struct _GumExecFrame GumExecFrame;
typedef struct _GumCacheImageStubTemplates GumCacheImageStubTemplates;
typedef guint GumExecCtxPurpose;
typedef enum _GumThumbStubState GumThumbStubState;

struct _GumStalker
{
  GObject parent;

  guint ic_entries;

  gsize ctx_size;
  gsize ctx_header_size;

  goffset frames_offset;
  gsize frames_size;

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

  gsize slow_slab_size_initial;
  gsize slow_slab_size_dynamic;

  gsize data_slab_size_initial;
  gsize data_slab_size_dynamic;

  gsize scratch_slab_size;

  gsize page_size;
  GumCpuFeatures cpu_features;
  GumCodeWriteMode code_write_mode;
  gboolean uses_thread_cells;
  gboolean forces_absolute_addressing;

  GMutex mutex;
  GSList * contexts;
  GSList * shared_stores;

  GArray * exclusions;
  gint trust_threshold;
  gchar * cache_dir;
  GumStalkerCache * cache;
  gsize cache_image_span_size;
  gsize cache_journal_threshold;
  gsize cache_image_growth_limit;
  GumStalkerCacheLoadMode cache_load_mode;
  GumStalkerCacheObstacle cache_obstacle;
  volatile gint cached_block_loads;
  volatile gboolean any_probes_attached;
  volatile gint last_probe_id;
  GumSpinlock probe_lock;
  GHashTable * probe_target_by_id;
  GHashTable * probe_array_by_address;

  GumUnwindBroker * unwind_broker;
};

struct _GumExecCtx
{
  volatile gint state;
  GumExecCtx * successor;
  GumExecBlock * current_block;
  GumExecCtxFrame * frame;
  gpointer stack_base;
  gpointer stack_top;

  GumStalker * stalker;
  GumThreadId thread_id;
  GumExecCtxPurpose purpose;

  GumStalkerTransformer * transformer;
  GumCodeStore * store;

  GumEventSink * sink;
  gboolean sink_started;
  GumEventType sink_mask;
  gpointer last_exec_location;
  void (* sink_process_impl) (GumEventSink * self, const GumEvent * event,
      GumCpuContext * cpu_context);
  GumStalkerObserver * observer;
  gboolean branch_targets_pending;

  gboolean unfollow_called_while_still_following;
  gpointer pending_return_location;
  guint pending_calls;
  guint run_holds;
  GumExecFrame * current_frame;
  GumExecFrame * first_frame;
  GumExecFrame * frames;

  gconstpointer activation_target;

  gpointer departure_target;
  gpointer departure_mark;
  gconstpointer departure_hold_pc;
  volatile gboolean departure_held;

  gpointer thunks;
  gpointer departure_thunk;
  gpointer infect_thunk;
  GumAddress infect_body;
  GumCpuContext interrupted_context;
  gpointer * departure_literal;
};

struct _GumCodeStoreWriters
{
  GumArmWriter arm_writer;
  GumArmWriter arm_slow_writer;
  GumArmRelocator arm_relocator;

  GumThumbWriter thumb_writer;
  GumThumbWriter thumb_slow_writer;
  GumThumbRelocator thumb_relocator;

  GumArmAddressing call_addressing;

  GumMetalArray code_references;
  GumMetalArray slow_references;
  GumMetalArray pending_references;
  GumMetalArray marked_literals;
};

enum
{
  GUM_HELPER_THUMB_PROLOG,
  GUM_HELPER_THUMB_EPILOG,
  GUM_HELPER_THUMB_EPILOG_AND_RESUME,
  GUM_HELPER_ARM_INVALIDATOR,
  GUM_HELPER_THUMB_INVALIDATOR,
  GUM_HELPER_KUSER_STUBS,
};

enum
{
  GUM_INVALIDATOR_ARM,
  GUM_INVALIDATOR_THUMB,
};

enum _GumThumbStubState
{
  GUM_THUMB_STUB_IN_THUMB,
  GUM_THUMB_STUB_IN_ARM
};

struct _GumCacheImageStubTemplates
{
  guint8 arm_trampoline[GUM_STALKER_TRAMPOLINE_SIZE];
  guint8 thumb_trampoline[GUM_STALKER_TRAMPOLINE_SIZE];
  GumThumbStubState thumb_stub_state;
};

G_END_DECLS

#endif

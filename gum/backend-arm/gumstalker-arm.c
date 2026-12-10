/*
 * Copyright (C) 2009-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2023 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumstalker.h"

#include "gumarmreg.h"
#include "gumarmreader.h"
#include "gumarmrelocator.h"
#include "gumarmwriter.h"
#include "gummemory.h"
#include "gummetalhash.h"
#include "gumspinlock.h"
#include "gumstalkerbackend-priv.h"
#include "gumunwindbroker.h"
#include "gumunwindbroker-priv.h"
#include "gumthumbreader.h"
#include "gumthumbrelocator.h"
#include "gumthumbwriter.h"

#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#ifdef HAVE_LINUX
# include <unwind.h>
# include <sys/syscall.h>
# ifndef __NR_clone3
#  define __NR_clone3 435
# endif
#endif

#if defined (HAVE_DARWIN) || defined (HAVE_LINUX)
# define GUM_HAVE_UNWIND_PC_TRANSLATION 1
#endif

#define GUM_CODE_SLAB_SIZE_INITIAL  (128 * 1024)
#define GUM_CODE_SLAB_SIZE_DYNAMIC  (4 * 1024 * 1024)
#define GUM_SLOW_SLAB_SIZE_INITIAL  (128 * 1024)
#define GUM_SLOW_SLAB_SIZE_DYNAMIC  (4 * 1024 * 1024)
#define GUM_DATA_SLAB_SIZE_INITIAL  (GUM_CODE_SLAB_SIZE_INITIAL / 5)
#define GUM_DATA_SLAB_SIZE_DYNAMIC  (GUM_CODE_SLAB_SIZE_DYNAMIC / 5)
#define GUM_SCRATCH_SLAB_SIZE       16384
#define GUM_EXEC_BLOCK_MIN_CAPACITY 1024
#define GUM_EXEC_BLOCK_MIN_SLOW_CAPACITY 4096

#if defined (GUM_HAVE_THREAD_AGNOSTIC_CODE) && defined (HAVE_ANDROID)
# define GUM_INVALIDATE_STUB_SIZE 28
#elif defined (GUM_HAVE_THREAD_AGNOSTIC_CODE)
# define GUM_INVALIDATE_STUB_SIZE 24
#else
# define GUM_INVALIDATE_STUB_SIZE 20
#endif
#define GUM_ENTRY_VENEER_SIZE 8
#define GUM_TRAMPOLINE_SIZE (GUM_INVALIDATE_STUB_SIZE + GUM_ENTRY_VENEER_SIZE)
#if __ARM_ARCH >= 7
# define GUM_ARM_ENTRY_NOP 0xe320f000
#else
# define GUM_ARM_ENTRY_NOP 0xe1a00000
#endif
#define GUM_ARM_ENTRY_TO_VENEER   0xeafffffc
#define GUM_THUMB_ENTRY_NOP       0xbf00
#define GUM_THUMB_ENTRY_TO_VENEER 0xe7fa
#define GUM_EXCLUSIVE_ACCESS_MAX_DEPTH  8

#define GUM_INSTRUCTION_OFFSET_NONE (-1)

#define GUM_EXEC_CTX_CELL 0
#define GUM_THREAD_CELL_OFFSET_LIMIT 4096

typedef struct _GumInfectContext GumInfectContext;
typedef struct _GumDisinfectContext GumDisinfectContext;
typedef struct _GumActivation GumActivation;
typedef struct _GumCallProbe GumCallProbe;

typedef struct _GumExecCtxFrame GumExecCtxFrame;
typedef void (* GumArmHelperWriteFunc) (GumExecCtx * ctx, GumArmWriter * cw);
typedef void (* GumThumbHelperWriteFunc) (GumExecCtx * ctx,
    GumThumbWriter * cw);

typedef guint GumExecBlockFlags;

typedef struct _GumExecFrame GumExecFrame;

typedef struct _GumSlowSlab GumSlowSlab;
typedef struct _GumDataSlab GumDataSlab;
typedef struct _GumSlab GumSlab;

typedef guint GumArmPrologMode;
typedef guint GumPrologState;
typedef guint GumIteratorState;
typedef struct _GumGeneratorContext GumGeneratorContext;
typedef struct _GumCalloutEntry GumCalloutEntry;
typedef struct _GumInstruction GumInstruction;
typedef guint GumBranchTargetType;
typedef guint GumArmMode;
typedef struct _GumBranchTarget GumBranchTarget;
typedef struct _GumBranchDirectAddress GumBranchDirectAddress;
typedef struct _GumBranchDirectRegOffset GumBranchDirectRegOffset;
typedef struct _GumBranchDirectRegShift GumBranchDirectRegShift;
typedef struct _GumBranchIndirectRegOffset GumBranchIndirectRegOffset;
typedef struct _GumBranchIndirectRegShift GumBranchIndirectRegShift;
typedef struct _GumBranchIndirectPcrelTable GumBranchIndirectPcrelTable;
typedef struct _GumWriteback GumWriteback;
typedef guint GumBackpatchType;

typedef gboolean (* GumCheckExcludedFunc) (GumExecCtx * ctx,
    gconstpointer address);

struct _GumStalker
{
  GObject parent;

  gsize ctx_size;
  gsize ctx_header_size;

  goffset frames_offset;
  gsize frames_size;

  goffset thunks_offset;
  gsize thunks_size;

  goffset code_slab_offset;
  gsize code_slab_size_initial;
  gsize code_slab_size_dynamic;

  goffset slow_slab_offset;
  gsize slow_slab_size_initial;
  gsize slow_slab_size_dynamic;

  goffset data_slab_offset;
  gsize data_slab_size_initial;
  gsize data_slab_size_dynamic;

  goffset scratch_slab_offset;
  gsize scratch_slab_size;

  gsize page_size;
  GumCpuFeatures cpu_features;
  gboolean is_rwx_supported;

  GMutex mutex;
  GSList * contexts;

  GArray * exclusions;
  gint trust_threshold;
  volatile gboolean any_probes_attached;
  volatile gint last_probe_id;
  GumSpinlock probe_lock;
  GHashTable * probe_target_by_id;
  GHashTable * probe_array_by_address;

  GumUnwindBroker * unwind_broker;
};

struct _GumInfectContext
{
  GumStalker * stalker;
  GumStalkerTransformer * transformer;
  GumEventSink * sink;
};

struct _GumDisinfectContext
{
  GumExecCtx * exec_ctx;
  gboolean success;
};

struct _GumActivation
{
  GumExecCtx * ctx;
  gboolean pending;
  gconstpointer target;
};

struct _GumCallProbe
{
  gint ref_count;
  GumProbeId id;
  GumCallProbeCallback callback;
  gpointer user_data;
  GDestroyNotify user_notify;
};

#define GUM_SCRATCH_REG_COUNT 4
#define GUM_STALKER_STACK_SIZE (256 * 1024)
#define GUM_FRAME_OFFSET_FROM_CPU_CONTEXT sizeof (GumCpuContext)

static const GumMemoryRange * gum_exec_ctx_query_exclusions (
    GumStalkerTransformer * transformer, GumThreadId thread_id,
    guint * n_exclusions);
static gpointer gum_exec_ctx_query_user_data (
    GumStalkerTransformer * transformer, GumThreadId thread_id);
static void gum_generator_context_release_user_data_reg (GumExecBlock * block,
    GumGeneratorContext * gc);
static void gum_generator_context_write_through_insn (GumExecBlock * block,
    GumGeneratorContext * gc);
static void gum_generator_context_write_through_mask (GumExecBlock * block,
    GumGeneratorContext * gc, guint16 mask);
static void gum_generator_context_write_through (GumExecBlock * block,
    GumGeneratorContext * gc, const arm_reg * written, guint num_written);
static arm_reg gum_generator_context_pick_write_through_base (
    GumExecBlock * block, GumGeneratorContext * gc, const arm_reg * written,
    guint num_written);
static arm_reg gum_find_write_through_base (GumGeneratorContext * gc,
    const arm_reg * written, guint num_written);
static arm_reg gum_generator_context_pick_user_data_reg (
    GumGeneratorContext * gc);
static csh gum_instruction_capstone (GumGeneratorContext * gc);
static guint16 gum_insn_written_scratch_mask (GumGeneratorContext * gc,
    const cs_insn * insn);
static gboolean gum_insn_writes_reg (GumGeneratorContext * gc,
    const cs_insn * insn, arm_reg reg);
static arm_reg gum_insn_writeback_base (const cs_insn * insn);
static gboolean gum_instruction_touches_reg (GumGeneratorContext * gc,
    arm_reg reg);
static void gum_generator_context_put_load_frame (GumGeneratorContext * gc,
    GumExecCtx * ctx, arm_reg reg);
static void gum_generator_context_put_ldr_offset (GumGeneratorContext * gc,
    arm_reg dst_reg, arm_reg base_reg, gint offset);
static void gum_generator_context_put_str_offset (GumGeneratorContext * gc,
    arm_reg src_reg, arm_reg base_reg, gint offset);
static void gum_generator_context_put_add_reg_reg_imm (GumGeneratorContext * gc,
    arm_reg dst_reg, arm_reg src_reg, guint imm);
static void gum_generator_context_put_sub_reg_reg_imm (GumGeneratorContext * gc,
    arm_reg dst_reg, arm_reg src_reg, guint imm);
static void gum_generator_context_put_load_real_register (
    GumGeneratorContext * gc, arm_reg value_reg, arm_reg source_register);
static void gum_generator_context_put_store_real_register (
    GumGeneratorContext * gc, arm_reg target_register, arm_reg value_reg);
static void gum_generator_context_put_pop_into_cpu_context (
    GumGeneratorContext * gc, arm_reg base_reg, guint16 mask,
    gboolean write_back);
static gint gum_scratch_shadow_offset (arm_reg reg);
static gboolean gum_is_scratch_reg (arm_reg reg);
static gint gum_cpu_context_offset_of (arm_reg reg);
static arm_reg gum_arm_reg_from_index (guint index);
static gboolean gum_exec_ctx_is_excluding (GumExecCtx * ctx,
    gconstpointer address);
static gboolean gum_exec_ctx_has_exclusions (GumExecCtx * ctx);
static void gum_exec_ctx_seed_scratch_shadow_from_cpu_context (
    GumExecCtx * ctx, const GumCpuContext * cpu_context);
static void gum_exec_ctx_seed_scratch_shadow (GumExecCtx * ctx,
    const guint32 * scratch_values);
static gboolean gum_mask_has_all_scratch_regs (guint16 mask);

static const arm_reg gum_scratch_regs[GUM_SCRATCH_REG_COUNT] = {
  ARM_REG_R3, ARM_REG_R6, ARM_REG_R9, ARM_REG_R11
};

struct _GumExecCtx
{
  volatile gint state;
  GumExecBlock * current_block;
  GumExecCtxFrame * frame;
  gpointer stack_base;
  gpointer stack_top;
  gint64 destroy_pending_since;

  GumStalker * stalker;
  GumThreadId thread_id;

  GumArmWriter arm_writer;
  GumArmWriter arm_slow_writer;
  GumArmRelocator arm_relocator;

  GumThumbWriter thumb_writer;
  GumThumbWriter thumb_slow_writer;
  GumThumbRelocator thumb_relocator;

  GumStalkerTransformer * transformer;
  void (* transform_block_impl) (GumStalkerTransformer * self,
      GumStalkerIterator * iterator, GumStalkerOutput * output);
  const GumMemoryRange * exclusions;
  guint n_exclusions;
  GumEventSink * sink;
  gboolean sink_started;
  GumEventType sink_mask;
  gpointer last_exec_location;
  void (* sink_process_impl) (GumEventSink * self, const GumEvent * event,
      GumCpuContext * cpu_context);
  GumStalkerObserver * observer;

  gboolean unfollow_called_while_still_following;
  volatile gint summon_requested;
  gpointer pending_return_location;
  guint pending_calls;
  GumExecFrame * current_frame;
  GumExecFrame * first_frame;
  GumExecFrame * frames;

  gconstpointer activation_target;
  guint32 cpsr;

  gpointer departure_target;

  gpointer thunks;
  gpointer departure_thunk;
  gpointer infect_thunk;

  GumSpinlock code_lock;
  GumCodeSlab * code_slab;
  GumSlowSlab * slow_slab;
  GumDataSlab * data_slab;
  GumCodeSlab * scratch_slab;
  GumMetalHashTable * mappings;
  gpointer last_arm_invalidator;
  gpointer last_thumb_invalidator;

  GumExecBlock * block_list;

#ifdef GUM_HAVE_UNWIND_PC_TRANSLATION
  GumMetalHashTable * excluded_calls;
#endif
};

struct _GumExecCtxFrame
{
  guint32 scratch_shadow[GUM_SCRATCH_REG_COUNT];
  gpointer app_stack;
  gpointer resume_at;
  gpointer spill_lr;
  guint32 spill_r1;
  gpointer kuh_target;
  gpointer user_data;
  GumExecCtx * ctx;
};

enum _GumExecCtxState
{
  GUM_EXEC_CTX_ACTIVE,
  GUM_EXEC_CTX_UNFOLLOW_PENDING,
  GUM_EXEC_CTX_DESTROY_PENDING
};

struct _GumExecBlock
{
  GumExecBlock * next;

  GumExecCtx * ctx;
  GumCodeSlab * code_slab;
  GumSlowSlab * slow_slab;
  GumExecBlock * storage_block;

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
};

enum _GumExecBlockFlags
{
  GUM_EXEC_BLOCK_THUMB                 = 1 << 0,
  GUM_EXEC_BLOCK_ACTIVATION_TARGET     = 1 << 1,
  GUM_EXEC_BLOCK_HAS_EXCLUSIVE_LOAD    = 1 << 2,
  GUM_EXEC_BLOCK_HAS_EXCLUSIVE_STORE   = 1 << 3,
  GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS = 1 << 4,
};

struct _GumExecFrame
{
  gpointer real_address;
};

struct _GumSlab
{
  guint8 * data;
  guint offset;
  guint size;
  GumSlab * next;
};

struct _GumCodeSlab
{
  GumSlab slab;

  gpointer arm_invalidator;
  gpointer thumb_invalidator;
};

struct _GumSlowSlab
{
  GumSlab slab;
};

struct _GumDataSlab
{
  GumSlab slab;
};

enum _GumArmPrologMode
{
  GUM_ARM_PROLOG_ATTACHED,
  GUM_ARM_PROLOG_ATTACHING,
  GUM_ARM_PROLOG_IN_PLACE
};

enum _GumPrologState
{
  GUM_PROLOG_CLOSED,
  GUM_PROLOG_OPEN
};

enum _GumIteratorState
{
  GUM_ITERATOR_OPEN,
  GUM_ITERATOR_CLOSED
};

struct _GumGeneratorContext
{
  GumExecCtx * ctx;
  GumInstruction * instruction;
  gboolean is_thumb;

  GumArmRelocator * arm_relocator;
  GumArmWriter * arm_writer;
  GumArmWriter * arm_slow_writer;

  GumThumbRelocator * thumb_relocator;
  GumThumbWriter * thumb_writer;
  GumThumbWriter * thumb_slow_writer;

  gpointer continuation_real_address;
  arm_reg user_data_reg;
};

struct _GumInstruction
{
  const cs_insn * ci;
  guint8 * start;
  guint8 * end;
};

struct _GumStalkerIterator
{
  GumExecCtx * exec_context;
  GumExecBlock * exec_block;
  GumGeneratorContext * generator_context;

  GumInstruction instruction;
  GumIteratorState state;
};

struct _GumCalloutEntry
{
  GumStalkerCallout callout;
  gpointer data;
  GDestroyNotify data_destroy;

  gpointer pc;

  GumCalloutEntry * next;
};

enum _GumBranchTargetType
{
  GUM_TARGET_DIRECT_ADDRESS,
  GUM_TARGET_DIRECT_REG_OFFSET,
  GUM_TARGET_DIRECT_REG_SHIFT,
  GUM_TARGET_INDIRECT_REG_OFFSET,
  GUM_TARGET_INDIRECT_REG_SHIFT,
  GUM_TARGET_INDIRECT_PCREL_TABLE
};

enum _GumArmMode
{
  GUM_ARM_MODE_AUTO,
  GUM_ARM_MODE_CURRENT
};

struct _GumBranchDirectAddress
{
  gpointer address;
};

struct _GumBranchDirectRegOffset
{
  arm_reg reg;
  gssize offset;
  GumArmMode mode;
};

struct _GumBranchDirectRegShift
{
  arm_reg base;
  arm_reg index;
  arm_shifter shifter;
  guint32 shift_value;
};

struct _GumBranchIndirectRegOffset
{
  arm_reg reg;
  gssize offset;
  gboolean write_back;
};

struct _GumBranchIndirectRegShift
{
  arm_reg base;
  arm_reg index;
  arm_shifter shifter;
  guint32 shift_value;
};

struct _GumBranchIndirectPcrelTable
{
  arm_reg base;
  arm_reg index;
  guint element_size;
};

struct _GumBranchTarget
{
  GumBranchTargetType type;

  union
  {
    GumBranchDirectAddress direct_address;
    GumBranchDirectRegOffset direct_reg_offset;
    GumBranchDirectRegShift direct_reg_shift;
    GumBranchIndirectRegOffset indirect_reg_offset;
    GumBranchIndirectRegShift indirect_reg_shift;
    GumBranchIndirectPcrelTable indirect_pcrel_table;
  } value;
};

struct _GumWriteback
{
  arm_reg target;
  gssize offset;
};

enum _GumBackpatchType
{
  GUM_BACKPATCH_ARM,
  GUM_BACKPATCH_THUMB,
};

struct _GumBackpatch
{
  GumBackpatchType type;
  gpointer to;
  gpointer from;
  gpointer from_insn;
  gsize code_offset;
  GumPrologState opened_prolog;
};

static void gum_stalker_unwind_translator_iface_init (gpointer iface,
    gpointer iface_data);
static void gum_stalker_dispose (GObject * object);
static void gum_stalker_finalize (GObject * object);

G_GNUC_INTERNAL gpointer _gum_stalker_do_follow_me (GumStalker * self,
    GumStalkerTransformer * transformer, GumEventSink * sink,
    gpointer ret_addr, const guint32 * scratch_values);
static void gum_stalker_infect (GumThreadId thread_id,
    GumCpuContext * cpu_context, gpointer user_data);
static void gum_stalker_disinfect (GumThreadId thread_id,
    GumCpuContext * cpu_context, gpointer user_data);
static void gum_exec_ctx_release_code_lock (GumExecCtx * ctx);
static void gum_exec_ctx_try_summon (GumExecCtx * ctx);
static void gum_exec_ctx_summon_blocks (GumExecCtx * ctx);
static void gum_stalker_summon_blocks_on_thread (GumThreadId thread_id,
    GumCpuContext * cpu_context, gpointer user_data);
static void gum_exec_ctx_patch_summons (GumExecCtx * ctx);
static void gum_exec_ctx_request_summon (GumExecCtx * ctx);
G_GNUC_INTERNAL gpointer _gum_stalker_do_activate (GumStalker * self,
    gconstpointer target, gpointer ret_addr, const guint32 * scratch_values);
G_GNUC_INTERNAL gpointer _gum_stalker_do_deactivate (GumStalker * self,
    gpointer ret_addr);
static void gum_stalker_do_invalidate (GumExecCtx * ctx,
    gconstpointer address, GumActivation * activation);
static void gum_stalker_invalidate_block_owned_by_thread (GumThreadId thread_id,
    GumCpuContext * cpu_context, gpointer user_data);

static GumCallProbe * gum_call_probe_ref (GumCallProbe * probe);
static void gum_call_probe_unref (GumCallProbe * probe);

static GumExecCtx * gum_stalker_create_exec_ctx (GumStalker * self,
    GumThreadId thread_id, GumStalkerTransformer * transformer,
    GumEventSink * sink);
static void gum_stalker_destroy_exec_ctx (GumStalker * self, GumExecCtx * ctx);
static void gum_stalker_attach_exec_ctx (GumExecCtx * ctx);
static void gum_stalker_detach_exec_ctx (void);
static GumExecCtx * gum_stalker_get_exec_ctx (void);
#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE
static gint32 gum_thread_cell_get_frame_offset (
    const GumThreadCellLayout * layout);
#endif
static GumExecCtx * gum_stalker_find_exec_ctx_by_thread_id (GumStalker * self,
    GumThreadId thread_id);

static gsize gum_stalker_snapshot_space_needed_for (GumStalker * self,
    gsize real_size);

static void gum_stalker_thaw (GumStalker * self, gpointer code, gsize size);
static void gum_stalker_freeze (GumStalker * self, gpointer code, gsize size);

static GumAddress gum_stalker_translate_unwind_pc (
    GumUnwindPcTranslator * translator, GumAddress code_address);
static gboolean gum_stalker_install_unwind_resume_context (
    GumUnwindPcTranslator * translator, gpointer unwind_context,
    GumAddress real_resume_ip);

static GumExecCtx * gum_exec_ctx_new (GumStalker * self, GumThreadId thread_id,
    GumStalkerTransformer * transformer, GumEventSink * sink);
static void gum_exec_ctx_write_departure_thunk (GumExecCtx * ctx);
static void gum_exec_ctx_free (GumExecCtx * ctx);
static void gum_exec_ctx_dispose (GumExecCtx * ctx);
static GumCodeSlab * gum_exec_ctx_add_code_slab (GumExecCtx * ctx,
    GumCodeSlab * code_slab);
static GumSlowSlab * gum_exec_ctx_add_slow_slab (GumExecCtx * ctx,
    GumSlowSlab * slow_slab);
static gpointer gum_exec_ctx_reserve_data (GumExecCtx * ctx, gsize size);
static GumDataSlab * gum_exec_ctx_add_data_slab (GumExecCtx * ctx,
    GumDataSlab * data_slab);
static void gum_exec_ctx_compute_code_address_spec (GumExecCtx * ctx,
    gsize slab_size, GumAddressSpec * spec);
static void gum_exec_ctx_compute_data_address_spec (GumExecCtx * ctx,
    gsize slab_size, GumAddressSpec * spec);
static gboolean gum_exec_ctx_maybe_unfollow (GumExecCtx * ctx,
    gpointer resume_at);
static void gum_exec_ctx_unfollow (GumExecCtx * ctx, gpointer resume_at);
static gboolean gum_exec_ctx_has_executed (GumExecCtx * ctx);
static gboolean gum_exec_ctx_contains (GumExecCtx * ctx, gconstpointer address);
static gpointer gum_exec_ctx_switch_block (GumExecCtx * ctx,
    GumExecBlock * block, gpointer start_address, gpointer from_insn);
static void gum_exec_ctx_query_block_switch_callback (GumExecCtx * ctx,
    GumExecBlock * block, gpointer start_address, gpointer from_insn,
    gpointer * target);
static GumExecBlock * gum_exec_ctx_obtain_block_for (GumExecCtx * ctx,
    gpointer real_address, gpointer * code_address);
static void gum_exec_ctx_recompile_block (GumExecCtx * ctx,
    GumExecBlock * block);
static void gum_exec_ctx_do_recompile_block (GumExecCtx * ctx,
    GumExecBlock * block);
static GumExecBlock * gum_exec_ctx_compile_storage_block (GumExecCtx * ctx,
    GumExecBlock * block);
static void gum_exec_ctx_rewrite_block (GumExecCtx * ctx,
    GumExecBlock * block);
static void gum_exec_ctx_compile_block (GumExecCtx * ctx, GumExecBlock * block,
    gconstpointer input_code, gpointer output_code, GumAddress output_pc,
    guint * input_size, guint * output_size);
static void gum_exec_ctx_compile_arm_block (GumExecCtx * ctx,
    GumExecBlock * block, gconstpointer input_code, gpointer output_code,
    GumAddress output_pc, guint * input_size, guint * output_size);
static void gum_exec_ctx_compile_thumb_block (GumExecCtx * ctx,
    GumExecBlock * block, gconstpointer input_code, gpointer output_code,
    GumAddress output_pc, guint * input_size, guint * output_size);
static void gum_exec_ctx_maybe_emit_compile_event (GumExecCtx * ctx,
    GumExecBlock * block);

static void gum_exec_ctx_begin_call (GumExecCtx * ctx, gpointer ret_addr);
static void gum_exec_ctx_end_call (GumExecCtx * ctx);

static gboolean gum_stalker_iterator_arm_next (GumStalkerIterator * self,
    const cs_insn ** insn);
static gboolean gum_stalker_iterator_thumb_next (GumStalkerIterator * self,
    const cs_insn ** insn);
static gboolean gum_stalker_iterator_is_out_of_space (
    GumStalkerIterator * self);
static void gum_stalker_iterator_arm_keep (GumStalkerIterator * self);
static void gum_stalker_iterator_thumb_keep (GumStalkerIterator * self);
static void gum_stalker_iterator_handle_thumb_branch_insn (
    GumStalkerIterator * self, const cs_insn * insn);
static void gum_stalker_iterator_handle_thumb_it_insn (
    GumStalkerIterator * self);

static void gum_stalker_save_cpsr (GumCpuContext * cpu_context,
    GumExecCtx * ctx);
static void gum_stalker_restore_cpsr (GumCpuContext * cpu_context,
    GumExecCtx * ctx);

static void gum_stalker_get_target_address (const cs_insn * insn,
    gboolean thumb, GumBranchTarget * target, guint16 * mask);
static void gum_stalker_get_writeback (const cs_insn * insn,
    GumWriteback * writeback);

static void gum_stalker_invoke_callout (GumExecCtx * ctx,
    GumCalloutEntry * entry, GumCpuContext * cpu_context);

static void gum_exec_ctx_write_arm_prolog (GumExecCtx * ctx, GumArmWriter * cw,
    GumArmPrologMode mode);
static void gum_exec_ctx_write_arm_epilog (GumExecCtx * ctx, GumArmWriter * cw);
static void gum_exec_ctx_write_arm_epilog_and_resume (GumExecCtx * ctx,
    GumArmWriter * cw);
static void gum_exec_ctx_write_arm_restore_registers (GumExecCtx * ctx,
    GumArmWriter * cw);
static void gum_exec_ctx_write_thumb_epilog (GumExecCtx * ctx,
    GumThumbWriter * cw);
static void gum_exec_ctx_write_thumb_epilog_and_resume (GumExecCtx * ctx,
    GumThumbWriter * cw);
static void gum_exec_ctx_write_thumb_restore_registers (GumExecCtx * ctx,
    GumThumbWriter * cw);
static void gum_exec_ctx_write_arm_load_frame (GumExecCtx * ctx,
    GumArmWriter * cw, arm_reg reg);
static void gum_exec_ctx_write_thumb_load_frame (GumExecCtx * ctx,
    GumThumbWriter * cw, arm_reg reg);
#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE
static void gum_exec_ctx_write_arm_load_frame_from_cell (
    const GumThreadCellLayout * layout, GumArmWriter * cw, arm_reg reg);
static void gum_exec_ctx_write_thumb_load_frame_from_cell (
    const GumThreadCellLayout * layout, GumThumbWriter * cw, arm_reg reg);
#endif
static void gum_exec_ctx_write_arm_embed_frame (GumExecCtx * ctx,
    GumArmWriter * cw, arm_reg reg);
static void gum_exec_ctx_write_thumb_embed_frame (GumExecCtx * ctx,
    GumThumbWriter * cw, arm_reg reg);
static void gum_exec_ctx_write_arm_load_ctx (GumArmWriter * cw, arm_reg reg);
static void gum_exec_ctx_write_thumb_load_ctx (GumThumbWriter * cw,
    arm_reg reg);
static void gum_exec_ctx_write_arm_sync_shadow_from_live_regs (GumExecCtx * ctx,
    GumArmWriter * cw);
static void gum_exec_ctx_write_thumb_sync_shadow_from_live_regs (
    GumExecCtx * ctx, GumThumbWriter * cw);
#ifdef HAVE_LINUX
# if __ARM_ARCH >= 7
static void gum_exec_ctx_write_arm_restore_svc_state (GumExecCtx * ctx,
    GumArmWriter * cw);
static void gum_exec_ctx_write_arm_leave_if_cloned_child (GumArmWriter * cw,
    gconstpointer child_resume_at);
# endif
static void gum_exec_ctx_write_thumb_restore_svc_state (GumExecCtx * ctx,
    GumThumbWriter * cw);
#endif

static void gum_exec_ctx_ensure_inline_helpers_reachable (GumExecCtx * ctx);
static void gum_exec_ctx_write_arm_invalidator (GumExecCtx * ctx,
    GumArmWriter * cw);
static void gum_exec_ctx_write_thumb_invalidator (GumExecCtx * ctx,
    GumThumbWriter * cw);
static void gum_exec_ctx_ensure_arm_helper_reachable (GumExecCtx * ctx,
    gpointer * helper_ptr, GumArmHelperWriteFunc write);
static void gum_exec_ctx_ensure_thumb_helper_reachable (GumExecCtx * ctx,
    gpointer * helper_ptr, GumThumbHelperWriteFunc write);
static gboolean gum_exec_ctx_is_arm_helper_reachable (GumExecCtx * ctx,
    gpointer * helper_ptr);
static gboolean gum_exec_ctx_is_thumb_helper_reachable (GumExecCtx * ctx,
    gpointer * helper_ptr);

static void gum_exec_ctx_arm_load_real_register_into (GumExecCtx * ctx,
    arm_reg target_register, arm_reg source_register, GumGeneratorContext * gc);
static void gum_exec_ctx_thumb_load_real_register_into (GumExecCtx * ctx,
    arm_reg target_register, arm_reg source_register, GumGeneratorContext * gc);

static GumExecBlock * gum_exec_block_new (GumExecCtx * ctx,
    gpointer real_address);
static void gum_exec_block_write_trampoline (GumExecBlock * block);
static void gum_exec_block_begin_slow_code (GumExecBlock * block);
static void gum_exec_block_commit_slow_code (GumExecBlock * block);
static void gum_exec_block_clear (GumExecBlock * block);
static void gum_exec_block_release_callouts (GumExecBlock * block);
static void gum_exec_block_commit (GumExecBlock * block);
static gboolean gum_exec_block_matches_real_code (GumExecBlock * block);
static void gum_exec_block_invalidate (GumExecBlock * block);
static void gum_exec_block_replace (GumExecBlock * block, GumExecCtx * ctx);
static void gum_exec_block_update_patch_point (GumExecBlock * block);
static gconstpointer gum_exec_block_compute_entry_target (
    GumExecBlock * block);
static void gum_exec_block_route_entry (GumExecBlock * block,
    gconstpointer target);
static guint8 * gum_exec_block_get_trampoline (GumExecBlock * block);
static void gum_exec_block_write_arm_invalidate_stub (GumExecBlock * block,
    GumArmWriter * cw);
static gpointer gum_exec_block_encode_instruction_pointer (
    const GumExecBlock * block, gpointer ptr);
static gpointer gum_exec_block_get_snapshot_start (GumExecBlock * block);

static void gum_exec_ctx_backpatch_arm_branch_to_current (GumExecBlock * block,
    GumExecCtx * ctx, GumExecBlock * from, gpointer from_insn,
    gsize code_offset);
static void gum_exec_ctx_backpatch_thumb_branch_to_current (
    GumExecBlock * block, GumExecCtx * ctx, GumExecBlock * from,
    gpointer from_insn, gsize code_offset);
static void gum_exec_ctx_write_link (GumExecCtx * ctx, GumExecBlock * from,
    gsize code_offset, gpointer target);

static void gum_exec_block_virtualize_arm_branch_insn (GumExecBlock * block,
    const GumBranchTarget * target, arm_cc cc, GumWriteback * writeback,
    GumGeneratorContext * gc);
static void gum_exec_block_virtualize_thumb_branch_insn (GumExecBlock * block,
    const GumBranchTarget * target, arm_cc cc, arm_reg cc_reg,
    GumWriteback * writeback, GumGeneratorContext * gc);
static void gum_exec_block_virtualize_arm_call_insn (GumExecBlock * block,
    const GumBranchTarget * target, arm_cc cc, GumGeneratorContext * gc);
static void gum_exec_block_virtualize_thumb_call_insn (GumExecBlock * block,
    const GumBranchTarget * target, GumGeneratorContext * gc);
static void gum_exec_block_virtualize_arm_ret_insn (GumExecBlock * block,
    const GumBranchTarget * target, arm_cc cc, gboolean pop, guint16 mask,
    GumGeneratorContext * gc);
static void gum_exec_block_virtualize_thumb_ret_insn (GumExecBlock * block,
    const GumBranchTarget * target, gboolean pop, guint16 mask,
    GumGeneratorContext * gc);
static void gum_exec_block_virtualize_arm_svc_insn (GumExecBlock * block,
    GumGeneratorContext * gc);
static void gum_exec_block_virtualize_thumb_svc_insn (GumExecBlock * block,
    GumGeneratorContext * gc);

static void gum_exec_block_write_arm_handle_kuser_helper (GumExecBlock * block,
    const GumBranchTarget * target, GumGeneratorContext * gc);
static void gum_exec_block_write_thumb_handle_kuser_helper (
    GumExecBlock * block, const GumBranchTarget * target,
    GumGeneratorContext * gc);
static void gum_exec_block_write_arm_call_switch_block (GumExecBlock * block,
    const GumBranchTarget * target, GumGeneratorContext * gc);
static void gum_exec_block_write_thumb_call_switch_block (GumExecBlock * block,
    const GumBranchTarget * target, GumGeneratorContext * gc);

static void gum_exec_block_dont_virtualize_arm_insn (GumExecBlock * block,
    GumGeneratorContext * gc);
static void gum_exec_block_dont_virtualize_thumb_insn (GumExecBlock * block,
    GumGeneratorContext * gc);

static void gum_exec_block_write_arm_handle_excluded (GumExecBlock * block,
    const GumBranchTarget * target, gboolean call, GumGeneratorContext * gc);
static void gum_exec_block_write_thumb_handle_excluded (GumExecBlock * block,
    const GumBranchTarget * target, gboolean call, GumGeneratorContext * gc);
static void gum_exec_block_write_arm_handle_not_taken (GumExecBlock * block,
    arm_cc cc, GumGeneratorContext * gc);
static void gum_exec_block_write_thumb_handle_not_taken (GumExecBlock * block,
    arm_cc cc, arm_reg cc_reg, GumGeneratorContext * gc);
static gsize gum_exec_block_write_arm_exit (GumExecBlock * block,
    GumGeneratorContext * gc);
static gsize gum_exec_block_write_thumb_exit (GumExecBlock * block,
    GumGeneratorContext * gc);
static gsize gum_exec_block_write_arm_link_site (GumExecBlock * block,
    GumGeneratorContext * gc);
static gsize gum_exec_block_write_thumb_link_site (GumExecBlock * block,
    GumGeneratorContext * gc);
static void gum_exec_block_write_arm_backpatch_call (GumExecBlock * block,
    gsize link_offset, GumGeneratorContext * gc);
static void gum_exec_block_write_thumb_backpatch_call (GumExecBlock * block,
    gsize link_offset, GumGeneratorContext * gc);
static void gum_exec_block_write_arm_handle_continue (GumExecBlock * block,
    GumGeneratorContext * gc);
static void gum_exec_block_write_thumb_handle_continue (GumExecBlock * block,
    GumGeneratorContext * gc);
static void gum_exec_block_write_arm_handle_writeback (GumExecBlock * block,
    const GumWriteback * writeback, GumGeneratorContext * gc);
static void gum_exec_block_write_thumb_handle_writeback (GumExecBlock * block,
    const GumWriteback * writeback, GumGeneratorContext * gc);

static void gum_exec_block_write_arm_call_event_code (GumExecBlock * block,
    const GumBranchTarget * target, GumGeneratorContext * gc);
static void gum_exec_block_write_thumb_call_event_code (GumExecBlock * block,
    const GumBranchTarget * target, GumGeneratorContext * gc);
static void gum_exec_block_write_arm_ret_event_code (GumExecBlock * block,
    const GumBranchTarget * target, GumGeneratorContext * gc);
static void gum_exec_block_write_thumb_ret_event_code (GumExecBlock * block,
    const GumBranchTarget * target, GumGeneratorContext * gc);
static void gum_exec_block_write_arm_exec_event_code (GumExecBlock * block,
    GumGeneratorContext * gc);
static void gum_exec_block_write_thumb_exec_event_code (GumExecBlock * block,
    GumGeneratorContext * gc);
static void gum_exec_block_write_arm_block_event_code (GumExecBlock * block,
    GumGeneratorContext * gc);
static void gum_exec_block_write_thumb_block_event_code (GumExecBlock * block,
    GumGeneratorContext * gc);

static void gum_exec_block_write_arm_push_stack_frame (GumExecBlock * block,
    gpointer ret_real_address, GumGeneratorContext * gc);
static void gum_exec_block_write_thumb_push_stack_frame (GumExecBlock * block,
    gpointer ret_real_address, GumGeneratorContext * gc);
static void gum_exec_block_push_stack_frame (GumExecCtx * ctx,
    gpointer ret_real_address);
static void gum_exec_block_write_arm_pop_stack_frame (GumExecBlock * block,
    const GumBranchTarget * target, GumGeneratorContext * gc);
static void gum_exec_block_write_thumb_pop_stack_frame (GumExecBlock * block,
    const GumBranchTarget * target, GumGeneratorContext * gc);
static void gum_exec_block_pop_stack_frame (GumExecCtx * ctx,
    gpointer ret_real_address);

static void gum_exec_block_maybe_write_call_probe_code (GumExecBlock * block,
    GumGeneratorContext * gc);
static void gum_exec_block_write_arm_call_probe_code (GumExecBlock * block,
    GumGeneratorContext * gc);
static void gum_exec_block_write_thumb_call_probe_code (GumExecBlock * block,
    GumGeneratorContext * gc);
static void gum_exec_block_invoke_call_probes (GumExecBlock * block,
    GumExecCtx * ctx, GumCpuContext * cpu_context);

static void gum_exec_block_arm_open_prolog (GumExecBlock * block,
    GumGeneratorContext * gc);
static void gum_exec_block_thumb_open_prolog (GumExecBlock * block,
    GumGeneratorContext * gc);
static void gum_exec_block_arm_close_prolog (GumExecBlock * block,
    GumGeneratorContext * gc);
static void gum_exec_block_thumb_close_prolog (GumExecBlock * block,
    GumGeneratorContext * gc);
static void gum_exec_block_arm_close_prolog_and_resume (GumExecBlock * block,
    GumGeneratorContext * gc);
static void gum_exec_block_thumb_close_prolog_and_resume (
    GumExecBlock * block, GumGeneratorContext * gc);

static void gum_exec_block_maybe_inherit_exclusive_access_state (
    GumExecBlock * block, GumExecBlock * reference);
static void gum_exec_block_propagate_exclusive_access_state (
    GumExecBlock * block);

static GumCodeSlab * gum_code_slab_new (GumExecCtx * ctx);
static void gum_code_slab_free (GumCodeSlab * code_slab);
static void gum_code_slab_init (GumCodeSlab * code_slab, gsize slab_size,
    gsize page_size);

static GumSlowSlab * gum_slow_slab_new (GumExecCtx * ctx);
static void gum_slow_slab_free (GumSlowSlab * slow_slab);
static void gum_slow_slab_init (GumSlowSlab * slow_slab, gsize slab_size,
    gsize page_size);

static GumDataSlab * gum_data_slab_new (GumExecCtx * ctx);
static void gum_data_slab_free (GumDataSlab * data_slab);
static void gum_data_slab_init (GumDataSlab * data_slab, gsize slab_size);

static void gum_scratch_slab_init (GumCodeSlab * scratch_slab, gsize slab_size);

static void gum_slab_free (GumSlab * slab);
static void gum_slab_init (GumSlab * slab, gsize slab_size, gsize header_size);
static gsize gum_slab_available (GumSlab * self);
static gpointer gum_slab_start (GumSlab * self);
static gpointer gum_slab_end (GumSlab * self);
static gpointer gum_slab_cursor (GumSlab * self);
static gpointer gum_slab_align_cursor (GumSlab * self, guint alignment);
static gpointer gum_slab_reserve (GumSlab * self, gsize size);
static gpointer gum_slab_try_reserve (GumSlab * self, gsize size);
static gboolean gum_slab_list_contains (GumSlab * head, gconstpointer address);

static gpointer gum_find_thread_exit_implementation (void);

static gpointer gum_strip_thumb_bit (gpointer address);
static gboolean gum_is_thumb (gconstpointer address);
static gboolean gum_is_kuser_helper (gconstpointer address);
static gboolean gum_is_exclusive_load_insn (const cs_insn * insn);
static gboolean gum_is_exclusive_store_insn (const cs_insn * insn);

static guint gum_count_bits_set (guint16 value);

G_DEFINE_TYPE_WITH_CODE (GumStalker, gum_stalker, G_TYPE_OBJECT,
                         G_IMPLEMENT_INTERFACE (GUM_TYPE_UNWIND_PC_TRANSLATOR,
                             gum_stalker_unwind_translator_iface_init))

static gpointer gum_thread_exit_address;

gboolean
gum_stalker_is_supported (void)
{
  return TRUE;
}

static const GumMemoryRange *
gum_exec_ctx_query_exclusions (GumStalkerTransformer * transformer,
                               GumThreadId thread_id,
                               guint * n_exclusions)
{
  GumStalkerTransformerInterface * iface =
      GUM_STALKER_TRANSFORMER_GET_IFACE (transformer);

  if (iface->get_exclusions == NULL)
  {
    *n_exclusions = 0;
    return NULL;
  }

  return iface->get_exclusions (transformer, thread_id, n_exclusions);
}

static gpointer
gum_exec_ctx_query_user_data (GumStalkerTransformer * transformer,
                              GumThreadId thread_id)
{
  GumStalkerTransformerInterface * iface =
      GUM_STALKER_TRANSFORMER_GET_IFACE (transformer);

  if (iface->get_user_data == NULL)
    return NULL;

  return iface->get_user_data (transformer, thread_id);
}

static void
gum_generator_context_release_user_data_reg (GumExecBlock * block,
                                             GumGeneratorContext * gc)
{
  arm_reg reg = gc->user_data_reg;

  if (reg == ARM_REG_INVALID)
    return;

  gum_generator_context_put_load_frame (gc, gc->ctx, reg);
  gum_generator_context_put_ldr_offset (gc, reg, reg,
      gum_scratch_shadow_offset (reg));
  gc->user_data_reg = ARM_REG_INVALID;
}

static void
gum_generator_context_write_through_insn (GumExecBlock * block,
                                          GumGeneratorContext * gc)
{
  gum_generator_context_write_through_mask (block, gc,
      gum_insn_written_scratch_mask (gc, gc->instruction->ci));
}

static void
gum_generator_context_write_through_mask (GumExecBlock * block,
                                          GumGeneratorContext * gc,
                                          guint16 mask)
{
  arm_reg written[GUM_SCRATCH_REG_COUNT];
  guint num_written = 0;
  guint i;

  for (i = 0; i != GUM_SCRATCH_REG_COUNT; i++)
  {
    arm_reg reg = gum_scratch_regs[i];

    if ((mask & (1 << (reg - ARM_REG_R0))) != 0)
      written[num_written++] = reg;
  }

  gum_generator_context_write_through (block, gc, written, num_written);
}

static void
gum_generator_context_write_through (GumExecBlock * block,
                                     GumGeneratorContext * gc,
                                     const arm_reg * written,
                                     guint num_written)
{
  arm_reg base;
  guint i;

  if (num_written == 0)
    return;

  base = gum_generator_context_pick_write_through_base (block, gc, written,
      num_written);

  gum_generator_context_put_load_frame (gc, gc->ctx, base);
  for (i = 0; i != num_written; i++)
  {
    gum_generator_context_put_str_offset (gc, written[i], base,
        gum_scratch_shadow_offset (written[i]));
  }
  gum_generator_context_put_ldr_offset (gc, base, base,
      gum_scratch_shadow_offset (base));
}

static void
gum_generator_context_write_through_load_pre (GumGeneratorContext * gc,
                                              GumExecBlock * block,
                                              arm_reg source_reg,
                                              guint16 mask,
                                              gint first_offset)
{
  arm_reg candidates[16];
  guint num_candidates = 0;
  arm_reg address_reg, value_reg, base_reg;
  guint i;

  for (i = 0; i != 16; i++)
  {
    arm_reg reg = ARM_REG_R0 + i;

    if ((mask & (1 << i)) != 0 && reg != source_reg)
      candidates[num_candidates++] = reg;
  }

  if (first_offset != 0)
  {
      address_reg = candidates[0];
    value_reg = candidates[1];
    base_reg = candidates[2];

    if (first_offset < 0)
    {
      gum_generator_context_put_sub_reg_reg_imm (gc, address_reg, source_reg,
          -first_offset);
    }
    else
    {
      gum_generator_context_put_add_reg_reg_imm (gc, address_reg, source_reg,
          first_offset);
    }
  }
  else
  {
      address_reg = source_reg;
    value_reg = candidates[0];
    base_reg = candidates[1];
  }

  gum_generator_context_put_load_frame (gc, gc->ctx, base_reg);
  for (i = 0; i != GUM_SCRATCH_REG_COUNT; i++)
  {
    arm_reg reg = gum_scratch_regs[i];
    guint bit = reg - ARM_REG_R0;
    guint offset;

    if ((mask & (1 << bit)) == 0)
      continue;

    offset = 4 * gum_count_bits_set (mask & ((1 << bit) - 1));
    gum_generator_context_put_ldr_offset (gc, value_reg, address_reg, offset);
    gum_generator_context_put_str_offset (gc, value_reg, base_reg,
        gum_scratch_shadow_offset (reg));
  }
}

static arm_reg
gum_generator_context_pick_write_through_base (GumExecBlock * block,
                                               GumGeneratorContext * gc,
                                               const arm_reg * written,
                                               guint num_written)
{
  arm_reg base = gum_find_write_through_base (gc, written, num_written);

  if (base == ARM_REG_INVALID)
  {
    gum_generator_context_release_user_data_reg (block, gc);
    base = gum_find_write_through_base (gc, written, num_written);
  }

  return base;
}

static arm_reg
gum_find_write_through_base (GumGeneratorContext * gc,
                             const arm_reg * written,
                             guint num_written)
{
  guint i, j;

  for (i = 0; i != GUM_SCRATCH_REG_COUNT; i++)
  {
    arm_reg candidate = gum_scratch_regs[i];
    gboolean is_written = FALSE;

    for (j = 0; j != num_written; j++)
    {
      if (written[j] == candidate)
        is_written = TRUE;
    }

    if (!is_written && candidate != gc->user_data_reg)
      return candidate;
  }

  return ARM_REG_INVALID;
}

static arm_reg
gum_generator_context_pick_user_data_reg (GumGeneratorContext * gc)
{
  guint i;

  for (i = 0; i != GUM_SCRATCH_REG_COUNT; i++)
  {
    if (!gum_instruction_touches_reg (gc, gum_scratch_regs[i]))
      return gum_scratch_regs[i];
  }

  g_assert_not_reached ();
  return ARM_REG_INVALID;
}

static csh
gum_instruction_capstone (GumGeneratorContext * gc)
{
  return gc->is_thumb ? gc->thumb_relocator->capstone
      : gc->arm_relocator->capstone;
}

static guint16
gum_insn_written_scratch_mask (GumGeneratorContext * gc,
                               const cs_insn * insn)
{
  guint16 mask = 0;
  guint i;

  for (i = 0; i != GUM_SCRATCH_REG_COUNT; i++)
  {
    arm_reg reg = gum_scratch_regs[i];

    if (gum_insn_writes_reg (gc, insn, reg))
      mask |= 1 << (reg - ARM_REG_R0);
  }

  return mask;
}

static gboolean
gum_insn_writes_reg (GumGeneratorContext * gc,
                     const cs_insn * insn,
                     arm_reg reg)
{
  cs_regs regs_read, regs_written;
  uint8_t num_regs_read, num_regs_written;
  guint i;

  cs_regs_access (gum_instruction_capstone (gc), insn, regs_read,
      &num_regs_read, regs_written, &num_regs_written);

  for (i = 0; i != num_regs_written; i++)
  {
    if (regs_written[i] == reg)
      return TRUE;
  }

  return gum_insn_writeback_base (insn) == reg;
}

static arm_reg
gum_insn_writeback_base (const cs_insn * insn)
{
  const cs_arm * arm = &insn->detail->arm;
  guint i;

  if (!arm->writeback)
    return ARM_REG_INVALID;

  for (i = 0; i != arm->op_count; i++)
  {
    if (arm->operands[i].type == ARM_OP_MEM)
      return arm->operands[i].mem.base;
  }

  if (arm->op_count != 0 && arm->operands[0].type == ARM_OP_REG)
    return arm->operands[0].reg;

  return ARM_REG_INVALID;
}

static gboolean
gum_instruction_touches_reg (GumGeneratorContext * gc,
                             arm_reg reg)
{
  cs_regs regs_read, regs_written;
  uint8_t num_regs_read, num_regs_written;
  guint i;

  cs_regs_access (gum_instruction_capstone (gc), gc->instruction->ci,
      regs_read, &num_regs_read, regs_written, &num_regs_written);

  for (i = 0; i != num_regs_read; i++)
  {
    if (regs_read[i] == reg)
      return TRUE;
  }

  return gum_insn_writes_reg (gc, gc->instruction->ci, reg);
}

static gboolean
gum_instruction_pre_write_through (GumExecBlock * block,
                                   GumGeneratorContext * gc)
{
  const cs_insn * ci = gc->instruction->ci;
  const cs_arm * arm = &ci->detail->arm;
  arm_reg base;
  guint16 mask = 0;
  gint first_offset = 0;
  guint num_regs, i;

  if (arm->cc != ARM_CC_AL)
    return FALSE;

  if (ci->id == ARM_INS_POP)
  {
    base = ARM_REG_SP;
    for (i = 0; i != arm->op_count; i++)
    {
      if (arm->operands[i].type == ARM_OP_REG)
        mask |= 1 << (arm->operands[i].reg - ARM_REG_R0);
    }
  }
  else if ((ci->id == ARM_INS_LDM || ci->id == ARM_INS_LDMDA ||
      ci->id == ARM_INS_LDMDB || ci->id == ARM_INS_LDMIB) &&
      arm->op_count >= 2 && arm->operands[0].type == ARM_OP_REG)
  {
    base = arm->operands[0].reg;
    for (i = 1; i != arm->op_count; i++)
    {
      if (arm->operands[i].type == ARM_OP_REG)
        mask |= 1 << (arm->operands[i].reg - ARM_REG_R0);
    }
  }
  else
  {
    return FALSE;
  }

  if (!gum_mask_has_all_scratch_regs (mask))
    return FALSE;

  if (arm->writeback && (mask & (1 << (base - ARM_REG_R0))) != 0)
    return FALSE;

  num_regs = gum_count_bits_set (mask);
  switch (ci->id)
  {
    case ARM_INS_LDMIB:
      first_offset = 4;
      break;
    case ARM_INS_LDMDA:
      first_offset = -4 * ((gint) num_regs - 1);
      break;
    case ARM_INS_LDMDB:
      first_offset = -4 * (gint) num_regs;
      break;
    default:
      first_offset = 0;
      break;
  }

  gum_generator_context_write_through_load_pre (gc, block, base, mask,
      first_offset);
  return TRUE;
}

static void
gum_generator_context_put_load_frame (GumGeneratorContext * gc,
                                      GumExecCtx * ctx,
                                      arm_reg reg)
{
  if (gc->is_thumb)
    gum_exec_ctx_write_thumb_load_frame (ctx, gc->thumb_writer, reg);
  else
    gum_exec_ctx_write_arm_load_frame (ctx, gc->arm_writer, reg);
}

static void
gum_generator_context_put_ldr_offset (GumGeneratorContext * gc,
                                      arm_reg dst_reg,
                                      arm_reg base_reg,
                                      gint offset)
{
  if (gc->is_thumb)
    gum_thumb_writer_put_ldr_reg_reg_offset (gc->thumb_writer, dst_reg,
        base_reg, offset);
  else
    gum_arm_writer_put_ldr_reg_reg_offset (gc->arm_writer, dst_reg, base_reg,
        offset);
}

static void
gum_generator_context_put_str_offset (GumGeneratorContext * gc,
                                      arm_reg src_reg,
                                      arm_reg base_reg,
                                      gint offset)
{
  if (gc->is_thumb)
    gum_thumb_writer_put_str_reg_reg_offset (gc->thumb_writer, src_reg,
        base_reg, offset);
  else
    gum_arm_writer_put_str_reg_reg_offset (gc->arm_writer, src_reg, base_reg,
        offset);
}

static void
gum_generator_context_put_add_reg_reg_imm (GumGeneratorContext * gc,
                                           arm_reg dst_reg,
                                           arm_reg src_reg,
                                           guint imm)
{
  if (gc->is_thumb)
    gum_thumb_writer_put_add_reg_reg_imm (gc->thumb_writer, dst_reg, src_reg,
        imm);
  else
    gum_arm_writer_put_add_reg_reg_imm (gc->arm_writer, dst_reg, src_reg, imm);
}

static void
gum_generator_context_put_sub_reg_reg_imm (GumGeneratorContext * gc,
                                           arm_reg dst_reg,
                                           arm_reg src_reg,
                                           guint imm)
{
  if (gc->is_thumb)
    gum_thumb_writer_put_sub_reg_reg_imm (gc->thumb_writer, dst_reg, src_reg,
        imm);
  else
    gum_arm_writer_put_sub_reg_reg_imm (gc->arm_writer, dst_reg, src_reg, imm);
}

static void
gum_generator_context_put_load_real_register (GumGeneratorContext * gc,
                                              arm_reg value_reg,
                                              arm_reg source_register)
{
  gum_generator_context_put_ldr_offset (gc, value_reg, ARM_REG_R10,
      gum_cpu_context_offset_of (source_register));
}

static void
gum_generator_context_put_store_real_register (GumGeneratorContext * gc,
                                               arm_reg target_register,
                                               arm_reg value_reg)
{
  gum_generator_context_put_str_offset (gc, value_reg, ARM_REG_R10,
      gum_cpu_context_offset_of (target_register));

  if (gum_is_scratch_reg (target_register))
  {
    gum_generator_context_put_str_offset (gc, value_reg, ARM_REG_R10,
        GUM_FRAME_OFFSET_FROM_CPU_CONTEXT +
        gum_scratch_shadow_offset (target_register));
  }
}

static void
gum_generator_context_put_pop_into_cpu_context (GumGeneratorContext * gc,
                                                arm_reg base_reg,
                                                guint16 mask,
                                                gboolean write_back)
{
  guint offset = 0;
  guint i;

  gum_generator_context_put_load_real_register (gc, ARM_REG_R1, base_reg);

  for (i = 0; i != 16; i++)
  {
    if ((mask & (1 << i)) == 0)
      continue;

    gum_generator_context_put_ldr_offset (gc, ARM_REG_R0, ARM_REG_R1, offset);
    gum_generator_context_put_store_real_register (gc,
        gum_arm_reg_from_index (i), ARM_REG_R0);
    offset += 4;
  }

  if (write_back)
  {
    gum_generator_context_put_add_reg_reg_imm (gc, ARM_REG_R1, ARM_REG_R1,
        offset + 4);
    gum_generator_context_put_store_real_register (gc, base_reg, ARM_REG_R1);
  }
}

static gint
gum_scratch_shadow_offset (arm_reg reg)
{
  guint i;

  for (i = 0; i != GUM_SCRATCH_REG_COUNT; i++)
  {
    if (gum_scratch_regs[i] == reg)
      break;
  }

  return G_STRUCT_OFFSET (GumExecCtxFrame, scratch_shadow) +
      i * sizeof (guint32);
}

static gboolean
gum_is_scratch_reg (arm_reg reg)
{
  guint i;

  for (i = 0; i != GUM_SCRATCH_REG_COUNT; i++)
  {
    if (gum_scratch_regs[i] == reg)
      return TRUE;
  }

  return FALSE;
}

static gint
gum_cpu_context_offset_of (arm_reg reg)
{
  if (reg >= ARM_REG_R0 && reg <= ARM_REG_R7)
    return G_STRUCT_OFFSET (GumCpuContext, r) + ((reg - ARM_REG_R0) * 4);

  if (reg >= ARM_REG_R8 && reg <= ARM_REG_R12)
    return G_STRUCT_OFFSET (GumCpuContext, r8) + ((reg - ARM_REG_R8) * 4);

  if (reg == ARM_REG_SP)
    return G_STRUCT_OFFSET (GumCpuContext, sp);

  g_assert (reg == ARM_REG_LR);

  return G_STRUCT_OFFSET (GumCpuContext, lr);
}

static arm_reg
gum_arm_reg_from_index (guint index)
{
  if (index <= 12)
    return ARM_REG_R0 + index;

  if (index == 13)
    return ARM_REG_SP;

  g_assert (index == 14);

  return ARM_REG_LR;
}

static void
gum_stalker_class_init (GumStalkerClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = gum_stalker_dispose;
  object_class->finalize = gum_stalker_finalize;

  gum_thread_exit_address = gum_find_thread_exit_implementation ();

  _gum_exec_ctx_slot_claim (&_gum_stalker_exec_ctx_slot, 1);
}

static void
gum_stalker_unwind_translator_iface_init (gpointer iface,
                                          gpointer iface_data)
{
  GumUnwindPcTranslatorInterface * pc_iface = iface;

  pc_iface->translate = gum_stalker_translate_unwind_pc;
  pc_iface->install_resume_context = gum_stalker_install_unwind_resume_context;
}

static void
gum_stalker_init (GumStalker * self)
{
  gsize page_size;

  self->exclusions = g_array_new (FALSE, FALSE, sizeof (GumMemoryRange));
  self->trust_threshold = 1;

  gum_spinlock_init (&self->probe_lock);
  self->probe_target_by_id = g_hash_table_new_full (NULL, NULL, NULL, NULL);
  self->probe_array_by_address = g_hash_table_new_full (NULL, NULL, NULL,
      (GDestroyNotify) g_ptr_array_unref);

  page_size = gum_query_page_size ();

  self->frames_size = page_size;
  g_assert (self->frames_size % sizeof (GumExecFrame) == 0);
  self->thunks_size = page_size;
  self->code_slab_size_initial =
      GUM_ALIGN_SIZE (GUM_CODE_SLAB_SIZE_INITIAL, page_size);
  self->slow_slab_size_initial =
      GUM_ALIGN_SIZE (GUM_SLOW_SLAB_SIZE_INITIAL, page_size);
  self->data_slab_size_initial =
      GUM_ALIGN_SIZE (GUM_DATA_SLAB_SIZE_INITIAL, page_size);
  self->code_slab_size_dynamic =
      GUM_ALIGN_SIZE (GUM_CODE_SLAB_SIZE_DYNAMIC, page_size);
  self->slow_slab_size_dynamic =
      GUM_ALIGN_SIZE (GUM_SLOW_SLAB_SIZE_DYNAMIC, page_size);
  self->data_slab_size_dynamic =
      GUM_ALIGN_SIZE (GUM_DATA_SLAB_SIZE_DYNAMIC, page_size);
  self->scratch_slab_size = GUM_ALIGN_SIZE (GUM_SCRATCH_SLAB_SIZE, page_size);
  self->ctx_header_size = GUM_ALIGN_SIZE (sizeof (GumExecCtx), page_size);
  self->ctx_size =
      self->ctx_header_size +
      self->frames_size +
      self->thunks_size +
      self->code_slab_size_initial +
      self->slow_slab_size_initial +
      self->data_slab_size_initial +
      self->scratch_slab_size +
      0;

  self->frames_offset = self->ctx_header_size;
  self->thunks_offset = self->frames_offset + self->frames_size;
  self->code_slab_offset = self->thunks_offset + self->thunks_size;
  self->slow_slab_offset =
      self->code_slab_offset + self->code_slab_size_initial;
  self->data_slab_offset =
      self->slow_slab_offset + self->slow_slab_size_initial;
  self->scratch_slab_offset =
      self->data_slab_offset + self->data_slab_size_initial;

  self->page_size = page_size;
  self->cpu_features = gum_query_cpu_features ();
  self->is_rwx_supported = gum_query_rwx_support () != GUM_RWX_NONE;

  g_mutex_init (&self->mutex);
  self->contexts = NULL;

  self->unwind_broker = gum_unwind_broker_obtain ();
  gum_unwind_broker_add_pc_translator (self->unwind_broker,
      GUM_UNWIND_PC_TRANSLATOR (self));
}

static void
gum_stalker_dispose (GObject * object)
{
  GumStalker * self = GUM_STALKER (object);

  if (self->unwind_broker != NULL)
  {
    gum_unwind_broker_remove_pc_translator (self->unwind_broker,
        GUM_UNWIND_PC_TRANSLATOR (self));
    g_object_unref (self->unwind_broker);
    self->unwind_broker = NULL;
  }

  G_OBJECT_CLASS (gum_stalker_parent_class)->dispose (object);
}

static void
gum_stalker_finalize (GObject * object)
{
  GumStalker * self = GUM_STALKER (object);

  g_hash_table_unref (self->probe_array_by_address);
  g_hash_table_unref (self->probe_target_by_id);

  g_array_free (self->exclusions, TRUE);

  g_assert (self->contexts == NULL);
  g_mutex_clear (&self->mutex);

  G_OBJECT_CLASS (gum_stalker_parent_class)->finalize (object);
}

GumStalker *
gum_stalker_new (void)
{
  return g_object_new (GUM_TYPE_STALKER, NULL);
}

void
gum_stalker_exclude (GumStalker * self,
                     const GumMemoryRange * range)
{
  g_array_append_val (self->exclusions, *range);
}

static gboolean
gum_stalker_is_call_excluding (GumExecCtx * ctx,
                               gconstpointer address)
{
  gpointer stub_target;

  if (ctx->activation_target != NULL)
    return FALSE;

  if (gum_is_kuser_helper (address))
    return TRUE;

  if (gum_exec_ctx_is_excluding (ctx, address))
    return TRUE;

  if (!gum_exec_ctx_has_exclusions (ctx) || gum_is_thumb (address))
    return FALSE;

  stub_target = gum_arm_reader_try_get_indirect_jump_target (address);

  return stub_target != NULL && gum_exec_ctx_is_excluding (ctx, stub_target);
}

static gboolean
gum_exec_ctx_is_excluding (GumExecCtx * ctx,
                           gconstpointer address)
{
  GArray * exclusions = ctx->stalker->exclusions;
  guint i;

  for (i = 0; i != exclusions->len; i++)
  {
    GumMemoryRange * r = &g_array_index (exclusions, GumMemoryRange, i);

    if (GUM_MEMORY_RANGE_INCLUDES (r, GUM_ADDRESS (address)))
      return TRUE;
  }

  for (i = 0; i != ctx->n_exclusions; i++)
  {
    if (GUM_MEMORY_RANGE_INCLUDES (&ctx->exclusions[i], GUM_ADDRESS (address)))
      return TRUE;
  }

  return FALSE;
}

static gboolean
gum_exec_ctx_has_exclusions (GumExecCtx * ctx)
{
  return ctx->stalker->exclusions->len != 0 || ctx->n_exclusions != 0;
}

static gboolean
gum_stalker_is_branch_excluding (GumExecCtx * ctx,
                                 gconstpointer address)
{
  return FALSE;
}

gint
gum_stalker_get_trust_threshold (GumStalker * self)
{
  return self->trust_threshold;
}

void
gum_stalker_set_trust_threshold (GumStalker * self,
                                 gint trust_threshold)
{
  self->trust_threshold = trust_threshold;
}

void
gum_stalker_flush (GumStalker * self)
{
  GSList * sinks, * cur;

  GUM_STALKER_LOCK (self);

  sinks = NULL;
  for (cur = self->contexts; cur != NULL; cur = cur->next)
  {
    GumExecCtx * ctx = cur->data;

    sinks = g_slist_prepend (sinks, g_object_ref (ctx->sink));
  }

  GUM_STALKER_UNLOCK (self);

  for (cur = sinks; cur != NULL; cur = cur->next)
  {
    GumEventSink * sink = cur->data;

    gum_event_sink_flush (sink);
  }

  g_slist_free_full (sinks, g_object_unref);
}

void
gum_stalker_stop (GumStalker * self)
{
  GSList * cur;

  gum_spinlock_acquire (&self->probe_lock);
  g_hash_table_remove_all (self->probe_target_by_id);
  g_hash_table_remove_all (self->probe_array_by_address);
  self->any_probes_attached = FALSE;
  gum_spinlock_release (&self->probe_lock);

rescan:
  GUM_STALKER_LOCK (self);

  for (cur = self->contexts; cur != NULL; cur = cur->next)
  {
    GumExecCtx * ctx = cur->data;

    if (g_atomic_int_get (&ctx->state) == GUM_EXEC_CTX_ACTIVE)
    {
      GumThreadId thread_id = ctx->thread_id;

      GUM_STALKER_UNLOCK (self);

      gum_stalker_unfollow (self, thread_id);

      goto rescan;
    }
  }

  GUM_STALKER_UNLOCK (self);

  gum_stalker_garbage_collect (self);
}

gboolean
gum_stalker_garbage_collect (GumStalker * self)
{
  gboolean have_pending_garbage;
  GumThreadId current_thread_id;
  gint64 now;
  GSList * cur;

  current_thread_id = gum_process_get_current_thread_id ();
  now = g_get_monotonic_time ();

rescan:
  GUM_STALKER_LOCK (self);

  for (cur = self->contexts; cur != NULL; cur = cur->next)
  {
    GumExecCtx * ctx = cur->data;
    gboolean destroy_pending_and_thread_likely_back_in_original_code;

    destroy_pending_and_thread_likely_back_in_original_code =
        g_atomic_int_get (&ctx->state) == GUM_EXEC_CTX_DESTROY_PENDING &&
        (ctx->thread_id == current_thread_id ||
        now - ctx->destroy_pending_since > 20000);

    if (destroy_pending_and_thread_likely_back_in_original_code ||
        !gum_process_has_thread (ctx->thread_id))
    {
      GUM_STALKER_UNLOCK (self);

      gum_stalker_destroy_exec_ctx (self, ctx);

      goto rescan;
    }
  }

  have_pending_garbage = self->contexts != NULL;

  GUM_STALKER_UNLOCK (self);

  return have_pending_garbage;
}

gpointer
_gum_stalker_do_follow_me (GumStalker * self,
                           GumStalkerTransformer * transformer,
                           GumEventSink * sink,
                           gpointer ret_addr,
                           const guint32 * scratch_values)
{
  GumExecCtx * ctx;
  gpointer code_address;

  ctx = gum_stalker_create_exec_ctx (self, gum_process_get_current_thread_id (),
      transformer, sink);
  gum_exec_ctx_seed_scratch_shadow (ctx, scratch_values);
  gum_stalker_attach_exec_ctx (ctx);

  ctx->current_block = gum_exec_ctx_obtain_block_for (ctx, ret_addr,
      &code_address);

  if (gum_exec_ctx_maybe_unfollow (ctx, ret_addr))
  {
    gum_stalker_destroy_exec_ctx (self, ctx);
    return ret_addr;
  }

  gum_event_sink_start (ctx->sink);
  ctx->sink_started = TRUE;

  return code_address;
}

void
gum_stalker_unfollow_me (GumStalker * self)
{
  GumExecCtx * ctx;

  ctx = gum_stalker_get_exec_ctx ();
  if (ctx == NULL)
    return;

  g_atomic_int_set (&ctx->state, GUM_EXEC_CTX_UNFOLLOW_PENDING);

  if (!gum_exec_ctx_maybe_unfollow (ctx, NULL))
  {
    gum_exec_ctx_request_summon (ctx);
    return;
  }

  g_assert (ctx->unfollow_called_while_still_following);

  gum_stalker_destroy_exec_ctx (self, ctx);
}

gboolean
gum_stalker_is_following_me (GumStalker * self)
{
  return gum_stalker_get_exec_ctx () != NULL;
}

void
gum_stalker_follow (GumStalker * self,
                    GumThreadId thread_id,
                    GumStalkerTransformer * transformer,
                    GumEventSink * sink)
{
  if (thread_id == gum_process_get_current_thread_id ())
  {
    gum_stalker_follow_me (self, transformer, sink);
  }
  else
  {
    GumInfectContext ctx;

    ctx.stalker = self;
    ctx.transformer = transformer;
    ctx.sink = sink;

    gum_process_modify_thread (thread_id, gum_stalker_infect, &ctx,
        GUM_MODIFY_THREAD_FLAGS_NONE);
  }
}

void
gum_stalker_unfollow (GumStalker * self,
                      GumThreadId thread_id)
{
  if (thread_id == gum_process_get_current_thread_id ())
  {
    gum_stalker_unfollow_me (self);
  }
  else
  {
    GumExecCtx * ctx;

    ctx = gum_stalker_find_exec_ctx_by_thread_id (self, thread_id);
    if (ctx == NULL)
      return;

    if (!g_atomic_int_compare_and_exchange (&ctx->state, GUM_EXEC_CTX_ACTIVE,
        GUM_EXEC_CTX_UNFOLLOW_PENDING))
      return;

    if (!gum_exec_ctx_has_executed (ctx))
    {
      GumDisinfectContext dc;

      dc.exec_ctx = ctx;
      dc.success = FALSE;

      gum_process_modify_thread (thread_id, gum_stalker_disinfect, &dc,
          GUM_MODIFY_THREAD_FLAGS_NONE);

      if (dc.success)
        gum_stalker_destroy_exec_ctx (self, ctx);
    }
    else
    {
      gum_exec_ctx_request_summon (ctx);
    }
  }
}

static void
gum_stalker_infect (GumThreadId thread_id,
                    GumCpuContext * cpu_context,
                    gpointer user_data)
{
  GumInfectContext * infect_context = user_data;
  GumStalker * self = infect_context->stalker;
  GumExecCtx * ctx;
  guint32 pc;
  GumArmWriter * cw;

  ctx = gum_stalker_create_exec_ctx (self, thread_id,
      infect_context->transformer, infect_context->sink);
  gum_exec_ctx_seed_scratch_shadow_from_cpu_context (ctx, cpu_context);

  if ((cpu_context->cpsr & GUM_PSR_T_BIT) == 0)
    pc = cpu_context->pc;
  else
    pc = cpu_context->pc + 1;

  ctx->current_block = gum_exec_ctx_obtain_block_for (ctx,
      GSIZE_TO_POINTER (pc), &ctx->frame->resume_at);

  if (gum_exec_ctx_maybe_unfollow (ctx, NULL))
  {
    gum_stalker_destroy_exec_ctx (self, ctx);
    return;
  }

  cpu_context->cpsr &= ~GUM_PSR_T_BIT;
  cpu_context->pc = GPOINTER_TO_SIZE (ctx->infect_thunk);

  gum_spinlock_acquire (&ctx->code_lock);

  gum_stalker_thaw (self, ctx->thunks, self->thunks_size);
  cw = &ctx->arm_writer;
  gum_arm_writer_reset (cw, ctx->infect_thunk);

  gum_exec_ctx_write_arm_prolog (ctx, cw, GUM_ARM_PROLOG_ATTACHING);
  gum_arm_writer_put_call_address_with_arguments (cw,
      GUM_ADDRESS (gum_stalker_attach_exec_ctx), 1,
      GUM_ARG_ADDRESS, GUM_ADDRESS (ctx));
  gum_exec_ctx_write_arm_epilog_and_resume (ctx, cw);

  gum_arm_writer_flush (cw);
  gum_stalker_freeze (self, cw->base, gum_arm_writer_offset (cw));

  gum_spinlock_release (&ctx->code_lock);

  gum_event_sink_start (ctx->sink);
  ctx->sink_started = TRUE;
}

static void
gum_stalker_disinfect (GumThreadId thread_id,
                       GumCpuContext * cpu_context,
                       gpointer user_data)
{
  GumDisinfectContext * disinfect_context = user_data;
  GumExecCtx * ctx = disinfect_context->exec_ctx;
  gboolean infection_not_active_yet;

  infection_not_active_yet =
      cpu_context->pc == GPOINTER_TO_SIZE (ctx->infect_thunk);
  if (infection_not_active_yet)
  {
    GumExecBlock * block = ctx->current_block;

    cpu_context->pc = GPOINTER_TO_SIZE (
        gum_exec_block_encode_instruction_pointer (block, block->real_start));

    disinfect_context->success = TRUE;
  }
}

static void
gum_exec_ctx_release_code_lock (GumExecCtx * ctx)
{
  gum_spinlock_release (&ctx->code_lock);

  if (g_atomic_int_get (&ctx->summon_requested))
    gum_exec_ctx_try_summon (ctx);
}

static void
gum_exec_ctx_try_summon (GumExecCtx * ctx)
{
  if (!gum_spinlock_try_acquire (&ctx->code_lock))
    return;

  if (g_atomic_int_compare_and_exchange (&ctx->summon_requested, TRUE, FALSE))
    gum_exec_ctx_summon_blocks (ctx);

  gum_spinlock_release (&ctx->code_lock);
}

static void
gum_exec_ctx_summon_blocks (GumExecCtx * ctx)
{
  if (ctx->thread_id != gum_process_get_current_thread_id ())
  {
    gum_process_modify_thread (ctx->thread_id,
        gum_stalker_summon_blocks_on_thread, ctx,
        GUM_MODIFY_THREAD_FLAGS_NONE);
  }
  else
  {
    gum_exec_ctx_patch_summons (ctx);
  }
}

static void
gum_stalker_summon_blocks_on_thread (GumThreadId thread_id,
                                     GumCpuContext * cpu_context,
                                     gpointer user_data)
{
  GumExecCtx * ctx = user_data;

  gum_exec_ctx_patch_summons (ctx);
}

static void
gum_exec_ctx_patch_summons (GumExecCtx * ctx)
{
  GumExecBlock * block;

  for (block = ctx->block_list; block != NULL; block = block->next)
    gum_exec_block_route_entry (block, gum_exec_block_get_trampoline (block));
}

static void
gum_exec_ctx_request_summon (GumExecCtx * ctx)
{
  g_atomic_int_set (&ctx->summon_requested, TRUE);

  gum_exec_ctx_try_summon (ctx);
}

static void
gum_exec_ctx_seed_scratch_shadow_from_cpu_context (
    GumExecCtx * ctx,
    const GumCpuContext * cpu_context)
{
  guint32 values[GUM_SCRATCH_REG_COUNT];

  values[0] = cpu_context->r[3];
  values[1] = cpu_context->r[6];
  values[2] = cpu_context->r9;
  values[3] = cpu_context->r11;

  gum_exec_ctx_seed_scratch_shadow (ctx, values);
}

gpointer
_gum_stalker_do_activate (GumStalker * self,
                          gconstpointer target,
                          gpointer ret_addr,
                          const guint32 * scratch_values)
{
  GumExecCtx * ctx;

  ctx = gum_stalker_get_exec_ctx ();
  if (ctx == NULL)
    return ret_addr;

  gum_exec_ctx_seed_scratch_shadow (ctx, scratch_values);

  ctx->unfollow_called_while_still_following = FALSE;
  ctx->activation_target = target;

  if (!gum_exec_ctx_contains (ctx, ret_addr))
  {
    gpointer code_address;

    ctx->current_block =
        gum_exec_ctx_obtain_block_for (ctx, ret_addr, &code_address);

    if (gum_exec_ctx_maybe_unfollow (ctx, ret_addr))
      return ret_addr;

    return code_address;
  }

  return ret_addr;
}

static void
gum_exec_ctx_seed_scratch_shadow (GumExecCtx * ctx,
                                  const guint32 * scratch_values)
{
  memcpy (ctx->frame->scratch_shadow, scratch_values,
      sizeof (ctx->frame->scratch_shadow));
}

gpointer
_gum_stalker_do_deactivate (GumStalker * self,
                            gpointer ret_addr)
{
  GumExecCtx * ctx;

  ctx = gum_stalker_get_exec_ctx ();
  if (ctx == NULL)
    return ret_addr;

  ctx->unfollow_called_while_still_following = TRUE;
  ctx->activation_target = NULL;

  if (gum_exec_ctx_contains (ctx, ret_addr))
  {
    ctx->pending_calls--;

    return ctx->pending_return_location;
  }

  return ret_addr;
}

static void
gum_stalker_maybe_deactivate (GumStalker * self,
                              GumActivation * activation)
{
  GumExecCtx * ctx;

  ctx = gum_stalker_get_exec_ctx ();
  activation->ctx = ctx;

  if (ctx != NULL && ctx->pending_calls == 0)
  {
    activation->pending = TRUE;
    activation->target = ctx->activation_target;

    gum_stalker_deactivate (self);
  }
  else
  {
    activation->pending = FALSE;
    activation->target = NULL;
  }
}

static void
gum_stalker_maybe_reactivate (GumStalker * self,
                              GumActivation * activation)
{
  if (activation->pending)
    gum_stalker_activate (self, activation->target);
}

void
gum_stalker_set_observer (GumStalker * self,
                          GumStalkerObserver * observer)
{
  GumExecCtx * ctx;

  ctx = gum_stalker_get_exec_ctx ();
  g_assert (ctx != NULL);

  if (observer != NULL)
    g_object_ref (observer);
  if (ctx->observer != NULL)
    g_object_unref (ctx->observer);
  ctx->observer = observer;
}

void
gum_stalker_prefetch (GumStalker * self,
                      gconstpointer address,
                      gint recycle_count)
{
  GumExecCtx * ctx;
  GumExecBlock * block;
  gpointer code_address;

  ctx = gum_stalker_get_exec_ctx ();
  g_assert (ctx != NULL);

  block = gum_exec_ctx_obtain_block_for (ctx, (gpointer) address,
      &code_address);
  block->recycle_count = recycle_count;
}

void
gum_stalker_prefetch_backpatch (GumStalker * self,
                                const GumBackpatch * backpatch)
{
  GumExecCtx * ctx;
  GumExecBlock * block_to, * block_from;
  gpointer code_address_to, code_address_from;
  gpointer from_insn = backpatch->from_insn;

  ctx = gum_stalker_get_exec_ctx ();
  g_assert (ctx != NULL);

  block_to = gum_exec_ctx_obtain_block_for (ctx, backpatch->to,
      &code_address_to);
  block_from = gum_exec_ctx_obtain_block_for (ctx, backpatch->from,
      &code_address_from);

  block_to->recycle_count = self->trust_threshold;
  block_from->recycle_count = self->trust_threshold;

  switch (backpatch->type)
  {
    case GUM_BACKPATCH_ARM:
    {
      gum_exec_ctx_backpatch_arm_branch_to_current (block_to, ctx, block_from,
          from_insn, backpatch->code_offset);
      break;
    }
    case GUM_BACKPATCH_THUMB:
    {
      gum_exec_ctx_backpatch_thumb_branch_to_current (block_to, ctx, block_from,
          from_insn, backpatch->code_offset);
      break;
    }
    default:
      g_assert_not_reached ();
      break;
  }
}

void
gum_stalker_recompile (GumStalker * self,
                       gconstpointer address)
{
  GumExecCtx * ctx;
  GumExecBlock * block;

  ctx = gum_stalker_get_exec_ctx ();
  g_assert (ctx != NULL);

  block = gum_metal_hash_table_lookup (ctx->mappings, address);
  if (block == NULL)
    return;

  gum_exec_ctx_recompile_block (ctx, block);
}

gpointer
gum_stalker_backpatch_get_from (const GumBackpatch * backpatch)
{
  return backpatch->from;
}

gpointer
gum_stalker_backpatch_get_to (const GumBackpatch * backpatch)
{
  return backpatch->to;
}

void
gum_stalker_invalidate (GumStalker * self,
                        gconstpointer address)
{
  GumActivation activation;

  gum_stalker_maybe_deactivate (self, &activation);
  if (activation.ctx == NULL)
    return;

  gum_stalker_do_invalidate (activation.ctx, address, &activation);

  gum_stalker_maybe_reactivate (self, &activation);
}

void
gum_stalker_invalidate_for_thread (GumStalker * self,
                                   GumThreadId thread_id,
                                   gconstpointer address)
{
  GumActivation activation;
  GumExecCtx * ctx;

  gum_stalker_maybe_deactivate (self, &activation);

  ctx = gum_stalker_find_exec_ctx_by_thread_id (self, thread_id);
  if (ctx != NULL)
    gum_stalker_do_invalidate (ctx, address, &activation);

  gum_stalker_maybe_reactivate (self, &activation);
}

static void
gum_stalker_invalidate_for_all_threads (GumStalker * self,
                                        gconstpointer address,
                                        GumActivation * activation)
{
  GSList * contexts, * cur;

  GUM_STALKER_LOCK (self);
  contexts = g_slist_copy (self->contexts);
  GUM_STALKER_UNLOCK (self);

  for (cur = contexts; cur != NULL; cur = cur->next)
    gum_stalker_do_invalidate (cur->data, address, activation);

  g_slist_free (contexts);
}

static void
gum_stalker_do_invalidate (GumExecCtx * ctx,
                           gconstpointer address,
                           GumActivation * activation)
{
  GumExecBlock * block;

  gum_spinlock_acquire (&ctx->code_lock);

  if ((block = gum_metal_hash_table_lookup (ctx->mappings, address)) != NULL)
  {
    if (ctx == activation->ctx)
    {
      gum_exec_block_invalidate (block);
    }
    else if (g_atomic_int_get (&ctx->state) < GUM_EXEC_CTX_DESTROY_PENDING)
    {
      gum_process_modify_thread (ctx->thread_id,
          gum_stalker_invalidate_block_owned_by_thread, block,
          GUM_MODIFY_THREAD_FLAGS_NONE);
    }
  }

  gum_exec_ctx_release_code_lock (ctx);
}

static void
gum_stalker_invalidate_block_owned_by_thread (GumThreadId thread_id,
                                              GumCpuContext * cpu_context,
                                              gpointer user_data)
{
  GumExecBlock * block = user_data;

  gum_exec_block_invalidate (block);
}

GumProbeId
gum_stalker_add_call_probe (GumStalker * self,
                            gpointer target_address,
                            GumCallProbeCallback callback,
                            gpointer data,
                            GDestroyNotify notify)
{
  GumActivation activation;
  GumCallProbe * probe;
  GPtrArray * probes;
  gboolean is_first_for_target;

  gum_stalker_maybe_deactivate (self, &activation);

  target_address = gum_strip_code_pointer (target_address);
  is_first_for_target = FALSE;

  probe = g_slice_new (GumCallProbe);
  probe->ref_count = 1;
  probe->id = g_atomic_int_add (&self->last_probe_id, 1) + 1;
  probe->callback = callback;
  probe->user_data = data;
  probe->user_notify = notify;

  gum_spinlock_acquire (&self->probe_lock);

  g_hash_table_insert (self->probe_target_by_id, GSIZE_TO_POINTER (probe->id),
      target_address);

  probes = g_hash_table_lookup (self->probe_array_by_address, target_address);
  if (probes == NULL)
  {
    probes =
        g_ptr_array_new_with_free_func ((GDestroyNotify) gum_call_probe_unref);
    g_hash_table_insert (self->probe_array_by_address, target_address, probes);

    is_first_for_target = TRUE;
  }

  g_ptr_array_add (probes, probe);

  self->any_probes_attached = TRUE;

  gum_spinlock_release (&self->probe_lock);

  if (is_first_for_target)
    gum_stalker_invalidate_for_all_threads (self, target_address, &activation);

  gum_stalker_maybe_reactivate (self, &activation);

  return probe->id;
}

void
gum_stalker_remove_call_probe (GumStalker * self,
                               GumProbeId id)
{
  GumActivation activation;
  gpointer target_address;
  gboolean is_last_for_target;

  gum_stalker_maybe_deactivate (self, &activation);

  gum_spinlock_acquire (&self->probe_lock);

  target_address =
      g_hash_table_lookup (self->probe_target_by_id, GSIZE_TO_POINTER (id));
  is_last_for_target = FALSE;

  if (target_address != NULL)
  {
    GPtrArray * probes;
    gint match_index = -1;
    guint i;

    g_hash_table_remove (self->probe_target_by_id, GSIZE_TO_POINTER (id));

    probes = g_hash_table_lookup (self->probe_array_by_address, target_address);
    g_assert (probes != NULL);

    for (i = 0; i != probes->len; i++)
    {
      GumCallProbe * probe = g_ptr_array_index (probes, i);
      if (probe->id == id)
      {
        match_index = i;
        break;
      }
    }
    g_assert (match_index != -1);

    g_ptr_array_remove_index (probes, match_index);

    if (probes->len == 0)
    {
      g_hash_table_remove (self->probe_array_by_address, target_address);

      is_last_for_target = TRUE;
    }

    self->any_probes_attached =
        g_hash_table_size (self->probe_array_by_address) != 0;
  }

  gum_spinlock_release (&self->probe_lock);

  if (is_last_for_target)
    gum_stalker_invalidate_for_all_threads (self, target_address, &activation);

  gum_stalker_maybe_reactivate (self, &activation);
}

static void
gum_call_probe_finalize (GumCallProbe * probe)
{
  if (probe->user_notify != NULL)
    probe->user_notify (probe->user_data);
}

static GumCallProbe *
gum_call_probe_ref (GumCallProbe * probe)
{
  g_atomic_int_inc (&probe->ref_count);

  return probe;
}

static void
gum_call_probe_unref (GumCallProbe * probe)
{
  if (g_atomic_int_dec_and_test (&probe->ref_count))
  {
    gum_call_probe_finalize (probe);
  }
}

void
_gum_stalker_modify_to_run_on_thread (GumStalker * self,
                                      GumThreadId thread_id,
                                      GumCpuContext * cpu_context,
                                      GumStalkerRunOnThreadFunc func,
                                      gpointer data)
{
  GumExecCtx * ctx;
  guint32 pc;
  GumArmWriter * cw;
  GumAddress cpu_context_copy, infect_body;

  ctx = gum_stalker_create_exec_ctx (self, thread_id, NULL, NULL);
  gum_exec_ctx_seed_scratch_shadow_from_cpu_context (ctx, cpu_context);

  if ((cpu_context->cpsr & GUM_PSR_T_BIT) == 0)
    pc = cpu_context->pc;
  else
    pc = cpu_context->pc + 1;

  gum_spinlock_acquire (&ctx->code_lock);

  gum_stalker_thaw (self, ctx->thunks, self->thunks_size);
  cw = &ctx->arm_writer;
  gum_arm_writer_reset (cw, ctx->infect_thunk);

  cpu_context_copy = GUM_ADDRESS (gum_arm_writer_cur (cw));
  gum_arm_writer_put_bytes (cw, (guint8 *) cpu_context, sizeof (GumCpuContext));

  infect_body = GUM_ADDRESS (gum_arm_writer_cur (cw));

  gum_exec_ctx_write_arm_prolog (ctx, cw, GUM_ARM_PROLOG_IN_PLACE);

  gum_arm_writer_put_call_address_with_arguments (cw,
      GUM_ADDRESS (func), 2,
      GUM_ARG_ADDRESS, GUM_ADDRESS (cpu_context_copy),
      GUM_ARG_ADDRESS, GUM_ADDRESS (data));

  gum_arm_writer_put_call_address_with_arguments (cw,
      GUM_ADDRESS (gum_exec_ctx_unfollow), 2,
      GUM_ARG_ADDRESS, GUM_ADDRESS (ctx),
      GUM_ARG_ADDRESS, GUM_ADDRESS (pc));

  gum_exec_ctx_write_arm_epilog (ctx, cw);

  gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_PC, pc);

  gum_arm_writer_flush (cw);
  gum_stalker_freeze (self, cw->base, gum_arm_writer_offset (cw));

  gum_spinlock_release (&ctx->code_lock);

  cpu_context->cpsr &= ~GUM_PSR_T_BIT;
  cpu_context->pc = infect_body;
}

static GumExecCtx *
gum_stalker_create_exec_ctx (GumStalker * self,
                             GumThreadId thread_id,
                             GumStalkerTransformer * transformer,
                             GumEventSink * sink)
{
  GumExecCtx * ctx = gum_exec_ctx_new (self, thread_id, transformer, sink);

  GUM_STALKER_LOCK (self);
  self->contexts = g_slist_prepend (self->contexts, ctx);
  GUM_STALKER_UNLOCK (self);

  return ctx;
}

static void
gum_stalker_destroy_exec_ctx (GumStalker * self,
                              GumExecCtx * ctx)
{
  GSList * entry;

  GUM_STALKER_LOCK (self);
  entry = g_slist_find (self->contexts, ctx);
  if (entry != NULL)
    self->contexts = g_slist_delete_link (self->contexts, entry);
  GUM_STALKER_UNLOCK (self);

  /* Racy due to garbage-collection. */
  if (entry == NULL)
    return;

  if (_gum_exec_ctx_slot_get_value (&_gum_stalker_exec_ctx_slot,
      GUM_EXEC_CTX_CELL) == ctx->frame)
  {
    gum_stalker_detach_exec_ctx ();
  }

  gum_exec_ctx_dispose (ctx);

  if (ctx->sink_started)
  {
    gum_event_sink_stop (ctx->sink);

    ctx->sink_started = FALSE;
  }

  gum_exec_ctx_free (ctx);
}

static void
gum_stalker_attach_exec_ctx (GumExecCtx * ctx)
{
  _gum_exec_ctx_slot_set_value (&_gum_stalker_exec_ctx_slot,
      GUM_EXEC_CTX_CELL, ctx->frame);
}

static void
gum_stalker_detach_exec_ctx (void)
{
  _gum_exec_ctx_slot_set_value (&_gum_stalker_exec_ctx_slot,
      GUM_EXEC_CTX_CELL, NULL);
}

static GumExecCtx *
gum_stalker_get_exec_ctx (void)
{
  GumExecCtxFrame * frame;

  frame = _gum_exec_ctx_slot_get_value (&_gum_stalker_exec_ctx_slot,
      GUM_EXEC_CTX_CELL);
  if (frame == NULL)
    return NULL;

  return frame->ctx;
}

#if defined (HAVE_GLIBC) || defined (HAVE_ANDROID)
const guint8 *
_gum_stalker_get_thread_pointer (void)
{
# ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE
  const guint8 * thread_pointer;

  asm volatile ("mrc p15, 0, %0, c13, c0, 3" : "=r" (thread_pointer));

  return thread_pointer;
# else
  return __builtin_thread_pointer ();
# endif
}
#endif

#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE
gboolean
_gum_stalker_can_use_thread_cell (const GumThreadCellLayout * layout)
{
  gint32 offset = gum_thread_cell_get_frame_offset (layout);

# if defined (HAVE_GLIBC)
  return gum_thread_exit_address != NULL &&
      offset < 0 && offset > -GUM_THREAD_CELL_OFFSET_LIMIT && offset % 4 == 0;
# else
  return gum_thread_exit_address != NULL &&
      layout->thread_pointer_bias == 0 &&
      offset >= 0 && offset < GUM_THREAD_CELL_OFFSET_LIMIT && offset % 4 == 0;
# endif
}
#endif

#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE
static gint32
gum_thread_cell_get_frame_offset (const GumThreadCellLayout * layout)
{
# if defined (HAVE_GLIBC)
  return layout->thread_pointer_bias + (gint32) layout->value_offset;
# else
  return layout->value_offset;
# endif
}
#endif

gpointer
_gum_stalker_toggle_thread_cell_mask (gpointer value)
{
  return GSIZE_TO_POINTER (GUINT32_SWAP_LE_BE (GPOINTER_TO_SIZE (value)));
}

static GumExecCtx *
gum_stalker_find_exec_ctx_by_thread_id (GumStalker * self,
                                        GumThreadId thread_id)
{
  GumExecCtx * ctx = NULL;
  GSList * cur;

  GUM_STALKER_LOCK (self);

  for (cur = self->contexts; cur != NULL; cur = cur->next)
  {
    GumExecCtx * candidate = cur->data;

    if (candidate->thread_id == thread_id)
    {
      ctx = candidate;
      break;
    }
  }

  GUM_STALKER_UNLOCK (self);

  return ctx;
}

void
_gum_stalker_enumerate_code (GumStalker * self,
                             GumThreadId thread_id,
                             cs_mode mode,
                             GumFoundRangeFunc func,
                             gpointer user_data)
{
  GumExecCtx * ctx;
  GumExecBlockFlags thumb_flag;
  GumExecBlock * block;

  ctx = gum_stalker_find_exec_ctx_by_thread_id (self, thread_id);

  thumb_flag = (mode == CS_MODE_THUMB) ? GUM_EXEC_BLOCK_THUMB : 0;

  gum_spinlock_acquire (&ctx->code_lock);

  for (block = ctx->block_list; block != NULL; block = block->next)
  {
    GumMemoryRange range;
    GumRangeDetails details;

    if ((block->flags & GUM_EXEC_BLOCK_THUMB) != thumb_flag)
      continue;

    details.range = &range;
    details.protection = GUM_PAGE_RX;
    details.file = NULL;

    range.base_address = GUM_ADDRESS (block->code_start);
    range.size = block->code_size;
    if (!func (&details, user_data))
      break;

    if (block->slow_size == 0)
      continue;

    range.base_address = GUM_ADDRESS (block->slow_start);
    range.size = block->slow_size;
    if (!func (&details, user_data))
      break;
  }

  gum_spinlock_release (&ctx->code_lock);
}

void
_gum_stalker_enumerate_exec_ctx_memory (GumStalker * self,
                                        GumThreadId thread_id,
                                        GumFoundRangeFunc func,
                                        gpointer user_data)
{
  GumExecCtx * ctx;
  GumMemoryRange ranges[3];
  guint i;

  ctx = gum_stalker_find_exec_ctx_by_thread_id (self, thread_id);

  ranges[0].base_address = GUM_ADDRESS (ctx);
  ranges[0].size = self->thunks_offset + self->thunks_size;

  ranges[1].base_address = GUM_ADDRESS (ctx->scratch_slab);
  ranges[1].size = self->scratch_slab_size;

  ranges[2].base_address = GUM_ADDRESS (ctx->stack_base);
  ranges[2].size = GUM_STALKER_STACK_SIZE;

  for (i = 0; i != G_N_ELEMENTS (ranges); i++)
  {
    GumRangeDetails details;

    details.range = &ranges[i];
    details.protection = GUM_PAGE_RW;
    details.file = NULL;

    if (!func (&details, user_data))
      return;
  }
}

void
_gum_stalker_route_entry (GumStalker * self,
                          GumThreadId thread_id,
                          gconstpointer address,
                          gconstpointer target)
{
  GumExecCtx * ctx;
  GumExecBlock * block, * target_block;

  ctx = gum_stalker_find_exec_ctx_by_thread_id (self, thread_id);

  gum_spinlock_acquire (&ctx->code_lock);

  block = gum_metal_hash_table_lookup (ctx->mappings, address);
  target_block = gum_metal_hash_table_lookup (ctx->mappings, target);
  gum_exec_block_route_entry (block, (target_block != block)
      ? target_block->code_start
      : NULL);

  gum_spinlock_release (&ctx->code_lock);
}

gboolean
_gum_stalker_generated_code_is_thread_agnostic (void)
{
  return _gum_stalker_exec_ctx_slot.has_layout;
}

static gsize
gum_stalker_snapshot_space_needed_for (GumStalker * self,
                                       gsize real_size)
{
  return (self->trust_threshold != 0) ? real_size : 0;
}

static void
gum_stalker_thaw (GumStalker * self,
                  gpointer code,
                  gsize size)
{
  if (!self->is_rwx_supported)
    gum_mprotect (code, size, GUM_PAGE_RW);
}

static void
gum_stalker_freeze (GumStalker * self,
                    gpointer code,
                    gsize size)
{
  if (!self->is_rwx_supported)
    gum_memory_mark_code (code, size);

  gum_clear_cache (code, size);
}

static GumAddress
gum_stalker_translate_unwind_pc (GumUnwindPcTranslator * translator,
                                 GumAddress code_address)
{
#ifdef GUM_HAVE_UNWIND_PC_TRANSLATION
  GumExecCtx * ctx;
  gpointer real_address;

  ctx = gum_stalker_get_exec_ctx ();
  if (ctx == NULL)
    return 0;

  real_address = gum_metal_hash_table_lookup (ctx->excluded_calls,
      GSIZE_TO_POINTER (code_address));
  if (real_address == NULL)
    return 0;

  return GUM_ADDRESS (real_address);
#else
  return 0;
#endif
}

static gboolean
gum_stalker_install_unwind_resume_context (GumUnwindPcTranslator * translator,
                                           gpointer unwind_context,
                                           GumAddress real_resume_ip)
{
#ifdef HAVE_LINUX
  GumExecCtx * ctx;
  gpointer resume_ip;
  guint i;

  ctx = gum_stalker_get_exec_ctx ();
  if (ctx == NULL)
    return FALSE;

  resume_ip = gum_exec_ctx_switch_block (ctx, NULL,
      GSIZE_TO_POINTER (real_resume_ip), NULL);
  _gum_unwind_broker_set_ip (unwind_context, GPOINTER_TO_SIZE (resume_ip));

  for (i = 0; i != GUM_SCRATCH_REG_COUNT; i++)
  {
    ctx->frame->scratch_shadow[i] = _gum_unwind_broker_get_gr (unwind_context,
        gum_scratch_regs[i] - ARM_REG_R0);
  }

  ctx->pending_calls--;

  return TRUE;
#else
  return FALSE;
#endif
}

static GumExecCtx *
gum_exec_ctx_new (GumStalker * stalker,
                  GumThreadId thread_id,
                  GumStalkerTransformer * transformer,
                  GumEventSink * sink)
{
  GumExecCtx * ctx;
  guint8 * base;
  GumCodeSlab * code_slab;
  GumSlowSlab * slow_slab;
  GumDataSlab * data_slab;

  base = gum_memory_allocate (NULL, stalker->ctx_size, stalker->page_size,
      stalker->is_rwx_supported ? GUM_PAGE_RWX : GUM_PAGE_RW);

  ctx = (GumExecCtx *) base;

  ctx->state = GUM_EXEC_CTX_ACTIVE;

  ctx->stalker = g_object_ref (stalker);

  ctx->stack_base = gum_memory_allocate (NULL, GUM_STALKER_STACK_SIZE,
      stalker->page_size, GUM_PAGE_RW);
  ctx->stack_top = (guint8 *) ctx->stack_base + GUM_STALKER_STACK_SIZE;
  ctx->frame = (GumExecCtxFrame *)
      ((guint8 *) ctx->stack_top - sizeof (GumExecCtxFrame));
  ctx->frame->ctx = ctx;
  ctx->thread_id = thread_id;

  gum_arm_writer_init (&ctx->arm_writer, NULL);
  ctx->arm_writer.cpu_features = gum_query_cpu_features ();
  gum_arm_writer_init (&ctx->arm_slow_writer, NULL);
  ctx->arm_slow_writer.cpu_features = ctx->arm_writer.cpu_features;
  gum_arm_relocator_init (&ctx->arm_relocator, NULL, &ctx->arm_writer);

  gum_thumb_writer_init (&ctx->thumb_writer, NULL);
  gum_thumb_writer_init (&ctx->thumb_slow_writer, NULL);
  gum_thumb_relocator_init (&ctx->thumb_relocator, NULL, &ctx->thumb_writer);
  gum_thumb_relocator_set_it_branch_type (&ctx->thumb_relocator,
      GUM_IT_BRANCH_LONG);

  if (transformer != NULL)
    ctx->transformer = g_object_ref (transformer);
  else
    ctx->transformer = gum_stalker_transformer_make_default ();
  ctx->transform_block_impl =
      GUM_STALKER_TRANSFORMER_GET_IFACE (ctx->transformer)->transform_block;
  ctx->exclusions = gum_exec_ctx_query_exclusions (ctx->transformer, thread_id,
      &ctx->n_exclusions);
  ctx->frame->user_data =
      gum_exec_ctx_query_user_data (ctx->transformer, thread_id);

  if (sink != NULL)
    ctx->sink = g_object_ref (sink);
  else
    ctx->sink = gum_event_sink_make_default ();

  ctx->sink_mask = gum_event_sink_query_mask (ctx->sink);
  ctx->sink_process_impl = GUM_EVENT_SINK_GET_IFACE (ctx->sink)->process;

  ctx->observer = NULL;

  ctx->frames = (GumExecFrame *) (base + stalker->frames_offset);
  ctx->first_frame =
      ctx->frames + (stalker->frames_size / sizeof (GumExecFrame)) - 1;
  ctx->current_frame = ctx->first_frame;

  ctx->thunks = base + stalker->thunks_offset;

  gum_spinlock_init (&ctx->code_lock);

  code_slab = (GumCodeSlab *) (base + stalker->code_slab_offset);
  gum_code_slab_init (code_slab, stalker->code_slab_size_initial,
      stalker->page_size);
  gum_exec_ctx_add_code_slab (ctx, code_slab);

  slow_slab = (GumSlowSlab *) (base + stalker->slow_slab_offset);
  gum_slow_slab_init (slow_slab, stalker->slow_slab_size_initial,
      stalker->page_size);
  gum_exec_ctx_add_slow_slab (ctx, slow_slab);

  data_slab = (GumDataSlab *) (base + stalker->data_slab_offset);
  gum_data_slab_init (data_slab, stalker->data_slab_size_initial);
  gum_exec_ctx_add_data_slab (ctx, data_slab);

  ctx->scratch_slab = (GumCodeSlab *) (base + stalker->scratch_slab_offset);
  gum_scratch_slab_init (ctx->scratch_slab, stalker->scratch_slab_size);

  ctx->mappings = gum_metal_hash_table_new (NULL, NULL);

#ifdef GUM_HAVE_UNWIND_PC_TRANSLATION
  ctx->excluded_calls = gum_metal_hash_table_new (NULL, NULL);
#endif

  gum_exec_ctx_write_departure_thunk (ctx);

  gum_exec_ctx_ensure_inline_helpers_reachable (ctx);

  return ctx;
}

static void
gum_exec_ctx_write_departure_thunk (GumExecCtx * ctx)
{
  GumStalker * stalker = ctx->stalker;
  GumArmWriter * cw = &ctx->arm_writer;

  gum_stalker_thaw (stalker, ctx->thunks, stalker->thunks_size);
  gum_arm_writer_reset (cw, ctx->thunks);

  ctx->departure_thunk = gum_arm_writer_cur (cw);
  gum_arm_writer_put_sub_reg_u16 (cw, ARM_REG_SP, 8);
  gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_R3,
      GUM_ADDRESS (&ctx->departure_target));
  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R3, 0);
  gum_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_SP, 4);
  gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_R3,
      GUM_ADDRESS (ctx->frame));
  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R3,
      gum_scratch_shadow_offset (ARM_REG_R3));
  gum_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_SP, 0);
  gum_arm_writer_put_pop_regs (cw, 2, ARM_REG_R3, ARM_REG_PC);
  gum_arm_writer_flush (cw);

  ctx->infect_thunk = gum_arm_writer_cur (cw);

  gum_stalker_freeze (stalker, cw->base, gum_arm_writer_offset (cw));
}

static void
gum_exec_ctx_free (GumExecCtx * ctx)
{
  GumStalker * stalker = ctx->stalker;
  GumDataSlab * data_slab;
  GumSlowSlab * slow_slab;
  GumCodeSlab * code_slab;

  gum_metal_hash_table_unref (ctx->mappings);

  gum_memory_free (ctx->stack_base, GUM_STALKER_STACK_SIZE);

#ifdef GUM_HAVE_UNWIND_PC_TRANSLATION
  gum_metal_hash_table_unref (ctx->excluded_calls);
#endif

  data_slab = ctx->data_slab;
  while (TRUE)
  {
    GumDataSlab * next = (GumDataSlab *) data_slab->slab.next;
    gboolean is_initial;

    is_initial = next == NULL;
    if (is_initial)
      break;

    gum_data_slab_free (data_slab);

    data_slab = next;
  }

  slow_slab = ctx->slow_slab;
  while (TRUE)
  {
    GumSlowSlab * next = (GumSlowSlab *) slow_slab->slab.next;
    gboolean is_initial;

    is_initial = next == NULL;
    if (is_initial)
      break;

    gum_slow_slab_free (slow_slab);

    slow_slab = next;
  }

  code_slab = ctx->code_slab;
  while (TRUE)
  {
    GumCodeSlab * next = (GumCodeSlab *) code_slab->slab.next;
    gboolean is_initial;

    is_initial = next == NULL;
    if (is_initial)
      break;

    gum_code_slab_free (code_slab);

    code_slab = next;
  }

  g_object_unref (ctx->sink);
  g_object_unref (ctx->transformer);
  g_clear_object (&ctx->observer);

  gum_thumb_relocator_clear (&ctx->thumb_relocator);
  gum_thumb_writer_clear (&ctx->thumb_slow_writer);
  gum_thumb_writer_clear (&ctx->thumb_writer);

  gum_arm_relocator_clear (&ctx->arm_relocator);
  gum_arm_writer_clear (&ctx->arm_slow_writer);
  gum_arm_writer_clear (&ctx->arm_writer);

  g_object_unref (stalker);

  gum_memory_free (ctx, stalker->ctx_size);
}

static void
gum_exec_ctx_dispose (GumExecCtx * ctx)
{
  GumStalker * stalker = ctx->stalker;
  GumSlab * slab;
  GumExecBlock * block;

  for (slab = &ctx->code_slab->slab; slab != NULL; slab = slab->next)
  {
    gum_stalker_thaw (stalker, gum_slab_start (slab), slab->offset);
  }

  for (slab = &ctx->slow_slab->slab; slab != NULL; slab = slab->next)
  {
    gum_stalker_thaw (stalker, gum_slab_start (slab), slab->offset);
  }

  for (block = ctx->block_list; block != NULL; block = block->next)
  {
    gum_exec_block_clear (block);
  }
}

static GumCodeSlab *
gum_exec_ctx_add_code_slab (GumExecCtx * ctx,
                            GumCodeSlab * code_slab)
{
  code_slab->slab.next = &ctx->code_slab->slab;
  ctx->code_slab = code_slab;
  return code_slab;
}

static GumSlowSlab *
gum_exec_ctx_add_slow_slab (GumExecCtx * ctx,
                            GumSlowSlab * slow_slab)
{
  slow_slab->slab.next = &ctx->slow_slab->slab;
  ctx->slow_slab = slow_slab;
  return slow_slab;
}

static gpointer
gum_exec_ctx_reserve_data (GumExecCtx * ctx,
                           gsize size)
{
  gpointer data;

  data = gum_slab_try_reserve (&ctx->data_slab->slab, size);
  if (data == NULL)
  {
    data = gum_slab_reserve (
        &gum_exec_ctx_add_data_slab (ctx, gum_data_slab_new (ctx))->slab,
        size);
  }

  return data;
}

static GumDataSlab *
gum_exec_ctx_add_data_slab (GumExecCtx * ctx,
                            GumDataSlab * data_slab)
{
  data_slab->slab.next = &ctx->data_slab->slab;
  ctx->data_slab = data_slab;
  return data_slab;
}

static void
gum_exec_ctx_compute_code_address_spec (GumExecCtx * ctx,
                                        gsize slab_size,
                                        GumAddressSpec * spec)
{
  GumStalker * stalker = ctx->stalker;

  /* Code must be able to reference ExecCtx fields using 32-bit offsets. */
  spec->near_address = ctx;
  spec->max_distance = G_MAXINT32 - stalker->ctx_size - slab_size;
}

static void
gum_exec_ctx_compute_data_address_spec (GumExecCtx * ctx,
                                        gsize slab_size,
                                        GumAddressSpec * spec)
{
  GumStalker * stalker = ctx->stalker;

  /* Code must be able to reference ExecBlock fields using 32-bit offsets. */
  spec->near_address = ctx->code_slab;
  spec->max_distance = G_MAXINT32 - stalker->code_slab_size_dynamic - slab_size;
}

static gboolean
gum_exec_ctx_maybe_unfollow (GumExecCtx * ctx,
                             gpointer resume_at)
{
  if (g_atomic_int_get (&ctx->state) != GUM_EXEC_CTX_UNFOLLOW_PENDING)
    return FALSE;

  if (ctx->pending_calls > 0)
    return FALSE;

  gum_exec_ctx_unfollow (ctx, resume_at);

  return TRUE;
}

static void
gum_exec_ctx_unfollow (GumExecCtx * ctx,
                       gpointer resume_at)
{
  ctx->current_block = NULL;

  ctx->departure_target = resume_at;
  ctx->frame->resume_at = ctx->departure_thunk;

  gum_stalker_detach_exec_ctx ();

  ctx->destroy_pending_since = g_get_monotonic_time ();
  g_atomic_int_set (&ctx->state, GUM_EXEC_CTX_DESTROY_PENDING);
}

static gboolean
gum_exec_ctx_has_executed (GumExecCtx * ctx)
{
  return ctx->frame->resume_at != NULL;
}

static gboolean
gum_exec_ctx_contains (GumExecCtx * ctx,
                       gconstpointer address)
{
  return gum_slab_list_contains (&ctx->code_slab->slab, address) ||
      gum_slab_list_contains (&ctx->slow_slab->slab, address);
}

static gboolean
gum_exec_ctx_may_now_backpatch (GumExecCtx * ctx,
                                GumExecBlock * target_block)
{
  if (g_atomic_int_get (&ctx->state) != GUM_EXEC_CTX_ACTIVE)
    return FALSE;

  if ((target_block->flags & GUM_EXEC_BLOCK_ACTIVATION_TARGET) != 0)
    return FALSE;

  if (target_block->recycle_count < ctx->stalker->trust_threshold)
    return FALSE;

  return TRUE;
}

static gpointer
gum_exec_ctx_switch_block (GumExecCtx * ctx,
                           GumExecBlock * block,
                           gpointer start_address,
                           gpointer from_insn)
{
  gpointer * target;

  if (ctx->observer != NULL)
    gum_stalker_observer_increment_total (ctx->observer);

  if (start_address == gum_stalker_unfollow_me ||
      start_address == gum_stalker_deactivate)
  {
    ctx->unfollow_called_while_still_following = TRUE;
    ctx->current_block = NULL;
    ctx->frame->resume_at = start_address;
  }
  else if (start_address == NULL || start_address == gum_thread_exit_address)
  {
    gum_exec_ctx_unfollow (ctx, start_address);
  }
  else if (gum_exec_ctx_maybe_unfollow (ctx, start_address))
  {
  }
  else if (gum_exec_ctx_contains (ctx, start_address))
  {
    ctx->current_block = NULL;
    ctx->frame->resume_at = start_address;
  }
  else
  {
    ctx->current_block = gum_exec_ctx_obtain_block_for (ctx, start_address,
        &ctx->frame->resume_at);

    if (start_address == ctx->activation_target)
    {
      ctx->activation_target = NULL;
      ctx->current_block->flags |= GUM_EXEC_BLOCK_ACTIVATION_TARGET;
    }

    gum_exec_ctx_maybe_unfollow (ctx, start_address);
  }

  target = (g_atomic_int_get (&ctx->state) == GUM_EXEC_CTX_DESTROY_PENDING)
      ? &ctx->departure_target
      : &ctx->frame->resume_at;
  gum_exec_ctx_query_block_switch_callback (ctx, block, start_address,
      from_insn, target);

  return ctx->frame->resume_at;
}

static void
gum_exec_ctx_query_block_switch_callback (GumExecCtx * ctx,
                                          GumExecBlock * block,
                                          gpointer start_address,
                                          gpointer from_insn,
                                          gpointer * target)
{
  gpointer from;

  if (ctx->observer == NULL)
    return;

  from = (block != NULL) ? block->real_start : NULL;

  gum_stalker_observer_switch_callback (ctx->observer, from, start_address,
      from_insn, target);
}

static void
gum_exec_ctx_recompile_and_switch_block (GumExecCtx * ctx,
                                         gpointer trampoline_return_address)
{
  GumExecBlock ** block_ptr, * block;
  gpointer start_address;
  gboolean compiled;

  block_ptr = gum_strip_thumb_bit (trampoline_return_address);
  block = *block_ptr;

  start_address =
      gum_exec_block_encode_instruction_pointer (block, block->real_start);

  if (gum_exec_ctx_maybe_unfollow (ctx, start_address))
    return;

  gum_spinlock_acquire (&ctx->code_lock);

  if (block->invalidated)
  {
    gum_exec_ctx_do_recompile_block (ctx, block);
    compiled = TRUE;
  }
  else
  {
    gum_exec_block_update_patch_point (block);
    compiled = FALSE;
  }

  ctx->current_block = block;
  ctx->frame->resume_at = gum_exec_block_encode_instruction_pointer (block,
      (block->storage_block != NULL)
          ? block->storage_block->code_start
          : block->code_start);

  if (start_address == ctx->activation_target)
  {
    ctx->activation_target = NULL;
    ctx->current_block->flags |= GUM_EXEC_BLOCK_ACTIVATION_TARGET;
  }

  gum_exec_ctx_release_code_lock (ctx);

  if (compiled)
    gum_exec_ctx_maybe_emit_compile_event (ctx, block);

  gum_exec_ctx_maybe_unfollow (ctx, start_address);
}

static void
gum_exec_ctx_begin_call (GumExecCtx * ctx,
                         gpointer ret_addr)
{
  ctx->pending_return_location = ret_addr;
  ctx->pending_calls++;
}

static void
gum_exec_ctx_end_call (GumExecCtx * ctx)
{
  ctx->pending_calls--;
}

static GumExecBlock *
gum_exec_ctx_obtain_block_for (GumExecCtx * ctx,
                               gpointer real_address,
                               gpointer * code_address)
{
  GumExecBlock * block;

  gum_spinlock_acquire (&ctx->code_lock);

  block = gum_metal_hash_table_lookup (ctx->mappings, real_address);
  if (block != NULL)
  {
    const gint trust_threshold = ctx->stalker->trust_threshold;
    gboolean still_up_to_date;

    still_up_to_date =
        (trust_threshold >= 0 && block->recycle_count >= trust_threshold) ||
        gum_exec_block_matches_real_code (block);

    gum_exec_ctx_release_code_lock (ctx);

    if (still_up_to_date)
    {
      if (trust_threshold > 0)
        block->recycle_count++;
    }
    else
    {
      gum_exec_ctx_recompile_block (ctx, block);
    }
  }
  else
  {
    block = gum_exec_block_new (ctx, real_address);
    gum_exec_block_maybe_inherit_exclusive_access_state (block, block->next);
    gum_exec_ctx_compile_block (ctx, block, block->real_start,
        block->code_start, GUM_ADDRESS (block->code_start), &block->real_size,
        &block->code_size);
    gum_exec_block_commit (block);
    gum_exec_block_propagate_exclusive_access_state (block);

    gum_metal_hash_table_insert (ctx->mappings, real_address, block);

    gum_exec_ctx_release_code_lock (ctx);

    gum_exec_ctx_maybe_emit_compile_event (ctx, block);
  }

  *code_address =
      gum_exec_block_encode_instruction_pointer (block, block->code_start);

  return block;
}

static void
gum_exec_ctx_recompile_block (GumExecCtx * ctx,
                              GumExecBlock * block)
{
  gum_spinlock_acquire (&ctx->code_lock);
  gum_exec_ctx_do_recompile_block (ctx, block);
  gum_exec_ctx_release_code_lock (ctx);

  gum_exec_ctx_maybe_emit_compile_event (ctx, block);
}

static void
gum_exec_ctx_do_recompile_block (GumExecCtx * ctx,
                                 GumExecBlock * block)
{
  if (_gum_stalker_generated_code_is_thread_agnostic ())
    gum_exec_block_replace (block, ctx);
  else
    gum_exec_ctx_rewrite_block (ctx, block);
}

static GumExecBlock *
gum_exec_ctx_compile_storage_block (GumExecCtx * ctx,
                                    GumExecBlock * block)
{
  GumExecBlock * storage_block;

  storage_block = gum_exec_block_new (ctx,
      gum_exec_block_encode_instruction_pointer (block, block->real_start));
  storage_block->flags |=
      block->flags & GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS;
  gum_exec_ctx_compile_block (ctx, storage_block, block->real_start,
      storage_block->code_start, GUM_ADDRESS (storage_block->code_start),
      &storage_block->real_size, &storage_block->code_size);
  gum_exec_block_commit (storage_block);

  return storage_block;
}

static void
gum_exec_ctx_rewrite_block (GumExecCtx * ctx,
                            GumExecBlock * block)
{
  GumStalker * stalker = ctx->stalker;
  guint8 * internal_code = block->code_start;
  GumCodeSlab * slab;
  guint8 * scratch_base;
  guint input_size, output_size;
  gsize new_snapshot_size, new_block_size;

  if (block->storage_block != NULL)
    gum_exec_block_clear (block->storage_block);
  gum_exec_block_clear (block);

  gum_exec_block_begin_slow_code (block);

  slab = block->code_slab;
  block->code_slab = ctx->scratch_slab;
  scratch_base = ctx->scratch_slab->slab.data;
  ctx->scratch_slab->arm_invalidator = slab->arm_invalidator;
  ctx->scratch_slab->thumb_invalidator = slab->thumb_invalidator;

  gum_exec_ctx_compile_block (ctx, block, block->real_start, scratch_base,
      GUM_ADDRESS (internal_code), &input_size, &output_size);

  block->code_slab = slab;
  block->invalidated = FALSE;

  new_snapshot_size =
      gum_stalker_snapshot_space_needed_for (stalker, input_size);

  new_block_size = output_size + new_snapshot_size;

  if (new_block_size <= block->capacity)
  {
    block->real_size = input_size;
    block->code_size = output_size;

    gum_stalker_thaw (stalker, internal_code, block->capacity);
    memcpy (internal_code, scratch_base, output_size);
    memcpy (gum_exec_block_get_snapshot_start (block), block->real_start,
        new_snapshot_size);
    gum_stalker_freeze (stalker, internal_code, new_block_size);
  }
  else
  {
    gum_exec_block_release_callouts (block);

    gum_exec_block_replace (block, ctx);
  }

  gum_exec_block_commit_slow_code (block);
}

static void
gum_exec_ctx_compile_block (GumExecCtx * ctx,
                            GumExecBlock * block,
                            gconstpointer input_code,
                            gpointer output_code,
                            GumAddress output_pc,
                            guint * input_size,
                            guint * output_size)
{
  if ((block->flags & GUM_EXEC_BLOCK_THUMB) != 0)
  {
    gum_exec_ctx_compile_thumb_block (ctx, block, input_code, output_code,
        output_pc, input_size, output_size);
  }
  else
  {
    gum_exec_ctx_compile_arm_block (ctx, block, input_code, output_code,
        output_pc, input_size, output_size);
  }
}

static void
gum_exec_ctx_compile_arm_block (GumExecCtx * ctx,
                                GumExecBlock * block,
                                gconstpointer input_code,
                                gpointer output_code,
                                GumAddress output_pc,
                                guint * input_size,
                                guint * output_size)
{
  GumArmWriter * cw = &ctx->arm_writer;
  GumArmWriter * cws = &ctx->arm_slow_writer;
  GumArmRelocator * rl = &ctx->arm_relocator;
  GumGeneratorContext gc;
  GumStalkerIterator iterator;
  GumStalkerOutput output;
  gboolean all_labels_resolved;

  gum_arm_writer_reset (cw, output_code);
  cw->pc = output_pc;
  gum_arm_writer_reset (cws, block->slow_start);
  gum_arm_relocator_reset (rl, input_code, cw);

  gum_ensure_code_readable (input_code, ctx->stalker->page_size);

  gc.ctx = ctx;
  gc.instruction = NULL;
  gc.is_thumb = FALSE;
  gc.arm_relocator = rl;
  gc.arm_writer = cw;
  gc.arm_slow_writer = cws;
  gc.continuation_real_address = NULL;
  gc.user_data_reg = ARM_REG_INVALID;

  iterator.exec_context = ctx;
  iterator.exec_block = block;
  iterator.generator_context = &gc;

  iterator.instruction.ci = NULL;
  iterator.instruction.start = NULL;
  iterator.instruction.end = NULL;
  iterator.state = GUM_ITERATOR_OPEN;

  output.writer.arm = cw;
  output.encoding = GUM_INSTRUCTION_DEFAULT;

  gum_arm_writer_put_instruction (cw, GUM_ARM_ENTRY_NOP);

  gum_exec_ctx_write_arm_load_frame (ctx, cw, ARM_REG_R3);
  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R3,
      gum_scratch_shadow_offset (ARM_REG_R3));

  gum_exec_block_maybe_write_call_probe_code (block, &gc);

  ctx->pending_calls++;

  ctx->transform_block_impl (ctx->transformer, &iterator, &output);

  ctx->pending_calls--;

  if (gc.continuation_real_address != NULL)
  {
    gum_exec_block_arm_open_prolog (block, &gc);

    gum_exec_ctx_write_arm_load_ctx (cw, ARM_REG_R0);
    gum_arm_writer_put_call_address_with_arguments (cw,
        GUM_ADDRESS (gum_exec_ctx_switch_block), 4,
        GUM_ARG_REGISTER, ARM_REG_R0,
        GUM_ARG_ADDRESS, GUM_ADDRESS (block),
        GUM_ARG_ADDRESS, GUM_ADDRESS (gc.continuation_real_address),
        GUM_ARG_ADDRESS, GUM_ADDRESS (gc.instruction->start));

    gum_exec_block_arm_close_prolog_and_resume (block, &gc);
  }

  gum_arm_writer_put_breakpoint (cw);

  all_labels_resolved = gum_arm_writer_flush (cw);
  if (!all_labels_resolved)
    gum_panic ("Failed to resolve labels");

  all_labels_resolved = gum_arm_writer_flush (cws);
  if (!all_labels_resolved)
    gum_panic ("Failed to resolve slow labels");

  *input_size = rl->input_cur - rl->input_start;
  *output_size = gum_arm_writer_offset (cw);
  block->slow_size = gum_arm_writer_offset (cws);
}

static void
gum_exec_ctx_compile_thumb_block (GumExecCtx * ctx,
                                  GumExecBlock * block,
                                  gconstpointer input_code,
                                  gpointer output_code,
                                  GumAddress output_pc,
                                  guint * input_size,
                                  guint * output_size)
{
  GumThumbWriter * cw = &ctx->thumb_writer;
  GumThumbWriter * cws = &ctx->thumb_slow_writer;
  GumThumbRelocator * rl = &ctx->thumb_relocator;
  GumGeneratorContext gc;
  GumStalkerIterator iterator;
  GumStalkerOutput output;
  gboolean all_labels_resolved;

  gum_thumb_writer_reset (cw, output_code);
  cw->pc = output_pc;
  gum_thumb_writer_reset (cws, block->slow_start);
  gum_thumb_relocator_reset (rl, input_code, cw);

  gum_ensure_code_readable (input_code, ctx->stalker->page_size);

  gc.ctx = ctx;
  gc.instruction = NULL;
  gc.is_thumb = TRUE;
  gc.thumb_relocator = rl;
  gc.thumb_writer = cw;
  gc.thumb_slow_writer = cws;
  gc.continuation_real_address = NULL;
  gc.user_data_reg = ARM_REG_INVALID;

  iterator.exec_context = ctx;
  iterator.exec_block = block;
  iterator.generator_context = &gc;

  iterator.instruction.ci = NULL;
  iterator.instruction.start = NULL;
  iterator.instruction.end = NULL;
  iterator.state = GUM_ITERATOR_OPEN;

  output.writer.thumb = cw;
  output.encoding = GUM_INSTRUCTION_SPECIAL;

  gum_thumb_writer_put_instruction (cw, GUM_THUMB_ENTRY_NOP);

  gum_exec_ctx_write_thumb_load_frame (ctx, cw, ARM_REG_R3);
  gum_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R3,
      gum_scratch_shadow_offset (ARM_REG_R3));

  gum_exec_block_maybe_write_call_probe_code (block, &gc);

  ctx->pending_calls++;

  ctx->transform_block_impl (ctx->transformer, &iterator, &output);

  ctx->pending_calls--;

  if (gc.continuation_real_address != NULL)
  {
    gum_exec_block_thumb_open_prolog (block, &gc);

    gum_exec_ctx_write_thumb_load_ctx (cw, ARM_REG_R0);
    gum_thumb_writer_put_call_address_with_arguments (cw,
        GUM_ADDRESS (gum_exec_ctx_switch_block), 4,
        GUM_ARG_REGISTER, ARM_REG_R0,
        GUM_ARG_ADDRESS, GUM_ADDRESS (block),
        GUM_ARG_ADDRESS, GUM_ADDRESS (gc.continuation_real_address) + 1,
        GUM_ARG_ADDRESS, GUM_ADDRESS (gc.instruction->start) + 1);

    gum_exec_block_thumb_close_prolog_and_resume (block, &gc);
  }

  gum_thumb_writer_put_breakpoint (cw);

  all_labels_resolved = gum_thumb_writer_flush (cw);
  if (!all_labels_resolved)
    gum_panic ("Failed to resolve labels");

  all_labels_resolved = gum_thumb_writer_flush (cws);
  if (!all_labels_resolved)
    gum_panic ("Failed to resolve slow labels");

  *input_size = rl->input_cur - rl->input_start;
  *output_size = gum_thumb_writer_offset (cw);
  block->slow_size = gum_thumb_writer_offset (cws);
}

static void
gum_exec_ctx_maybe_emit_compile_event (GumExecCtx * ctx,
                                       GumExecBlock * block)
{
  if ((ctx->sink_mask & GUM_COMPILE) != 0)
  {
    GumEvent ev;

    ev.type = GUM_COMPILE;
    ev.compile.start = gum_exec_block_encode_instruction_pointer (block,
        block->real_start);
    ev.compile.end = gum_exec_block_encode_instruction_pointer (block,
        block->real_start + block->real_size);

    ctx->sink_process_impl (ctx->sink, &ev, NULL);
  }
}

gboolean
gum_stalker_iterator_next (GumStalkerIterator * self,
                           const cs_insn ** insn)
{
  GumGeneratorContext * gc = self->generator_context;
  gboolean has_next;

  if (self->state == GUM_ITERATOR_CLOSED)
    return FALSE;

  if (gc->is_thumb)
    has_next = gum_stalker_iterator_thumb_next (self, insn);
  else
    has_next = gum_stalker_iterator_arm_next (self, insn);

  if (!has_next)
    gum_generator_context_release_user_data_reg (self->exec_block, gc);

  return has_next;
}

static gboolean
gum_stalker_iterator_arm_next (GumStalkerIterator * self,
                               const cs_insn ** insn)
{
  GumGeneratorContext * gc = self->generator_context;
  GumArmRelocator * rl = gc->arm_relocator;
  GumInstruction * instruction;
  gboolean is_first_instruction;
  guint n_read;

  instruction = self->generator_context->instruction;
  is_first_instruction = instruction == NULL;

  if (instruction != NULL)
  {
    gboolean skip_implicitly_requested;

    skip_implicitly_requested = rl->outpos != rl->inpos;
    if (skip_implicitly_requested)
    {
      gum_arm_relocator_skip_one (rl);
    }

    if (gum_stalker_iterator_is_out_of_space (self))
    {
      gc->continuation_real_address = instruction->end;
      return FALSE;
    }

    if (!skip_implicitly_requested && gum_arm_relocator_eob (rl))
      return FALSE;
  }

  instruction = &self->instruction;

  n_read = gum_arm_relocator_read_one (rl, &instruction->ci);
  if (n_read == 0)
    return FALSE;

  instruction->start = GSIZE_TO_POINTER (instruction->ci->address);
  instruction->end = (guint8 *) rl->input_cur;

  self->generator_context->instruction = instruction;

  if (gc->user_data_reg != ARM_REG_INVALID &&
      gum_instruction_touches_reg (gc, gc->user_data_reg))
  {
    gum_generator_context_release_user_data_reg (self->exec_block, gc);
  }

  if (is_first_instruction && (self->exec_context->sink_mask & GUM_BLOCK) != 0)
  {
    GumExecBlock * block = self->exec_block;

    gum_exec_block_arm_open_prolog (block, gc);
    gum_exec_block_write_arm_block_event_code (block, gc);
    gum_exec_block_arm_close_prolog (block, gc);
  }

  if (insn != NULL)
    *insn = instruction->ci;

  return TRUE;
}

static gboolean
gum_stalker_iterator_thumb_next (GumStalkerIterator * self,
                                 const cs_insn ** insn)
{
  GumGeneratorContext * gc = self->generator_context;
  GumThumbRelocator * rl = gc->thumb_relocator;
  GumInstruction * instruction;
  gboolean is_first_instruction;
  guint n_read;

  instruction = self->generator_context->instruction;
  is_first_instruction = instruction == NULL;

  if (instruction != NULL)
  {
    gboolean skip_implicitly_requested;

    skip_implicitly_requested = rl->outpos != rl->inpos;
    if (skip_implicitly_requested)
    {
      gum_thumb_relocator_skip_one (rl);
    }

    if (gum_stalker_iterator_is_out_of_space (self))
    {
      gc->continuation_real_address = instruction->end;
      return FALSE;
    }

    if (!skip_implicitly_requested && gum_thumb_relocator_eob (rl))
      return FALSE;
  }

  instruction = &self->instruction;

  n_read = gum_thumb_relocator_read_one (rl, &instruction->ci);
  if (n_read == 0)
    return FALSE;

  instruction->start = GSIZE_TO_POINTER (instruction->ci->address);
  instruction->end = (guint8 *) rl->input_cur;

  self->generator_context->instruction = instruction;

  if (gc->user_data_reg != ARM_REG_INVALID &&
      gum_instruction_touches_reg (gc, gc->user_data_reg))
  {
    gum_generator_context_release_user_data_reg (self->exec_block, gc);
  }

  if (is_first_instruction && (self->exec_context->sink_mask & GUM_BLOCK) != 0)
  {
    GumExecBlock * block = self->exec_block;

    gum_exec_block_thumb_open_prolog (block, gc);
    gum_exec_block_write_thumb_block_event_code (block, gc);
    gum_exec_block_thumb_close_prolog (block, gc);
  }

  if (insn != NULL)
    *insn = instruction->ci;

  return TRUE;
}

static gboolean
gum_stalker_iterator_is_out_of_space (GumStalkerIterator * self)
{
  GumExecBlock * block = self->exec_block;
  GumGeneratorContext * gc = self->generator_context;
  GumSlab * slab = &block->code_slab->slab;
  guint8 * cursor;
  gsize capacity, snapshot_size, pending_literals_size;

  cursor = gc->is_thumb
      ? gum_thumb_writer_cur (gc->thumb_writer)
      : gum_arm_writer_cur (gc->arm_writer);

  capacity = (guint8 *) gum_slab_end (slab) - cursor;

  snapshot_size = gum_stalker_snapshot_space_needed_for (
      self->exec_context->stalker,
      gc->instruction->end - block->real_start);

  if (gc->is_thumb)
  {
    GumThumbWriter * tw = gc->thumb_writer;
    gsize alignment_padding = sizeof (guint16);

    pending_literals_size = (tw->literal_refs.data != NULL)
        ? (tw->literal_refs.length * sizeof (guint32)) + alignment_padding
        : 0;
  }
  else
  {
    GumArmWriter * aw = gc->arm_writer;

    pending_literals_size = (aw->literal_refs.data != NULL)
        ? aw->literal_refs.length * sizeof (guint32)
        : 0;
  }

  return capacity < GUM_EXEC_BLOCK_MIN_CAPACITY + snapshot_size +
      pending_literals_size;
}

void
gum_stalker_iterator_keep (GumStalkerIterator * self)
{
  GumGeneratorContext * gc = self->generator_context;
  const cs_insn * insn = gc->instruction->ci;

  if (gum_is_exclusive_load_insn (insn))
    self->exec_block->flags |= GUM_EXEC_BLOCK_HAS_EXCLUSIVE_LOAD;
  else if (gum_is_exclusive_store_insn (insn))
    self->exec_block->flags |= GUM_EXEC_BLOCK_HAS_EXCLUSIVE_STORE;

  if (gc->is_thumb)
    gum_stalker_iterator_thumb_keep (self);
  else
    gum_stalker_iterator_arm_keep (self);
}

GumMemoryAccess
gum_stalker_iterator_get_memory_access (GumStalkerIterator * self)
{
  return ((self->exec_block->flags & GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS) != 0)
      ? GUM_MEMORY_ACCESS_EXCLUSIVE
      : GUM_MEMORY_ACCESS_OPEN;
}

static void
gum_stalker_iterator_arm_keep (GumStalkerIterator * self)
{
  GumExecBlock * block = self->exec_block;
  GumGeneratorContext * gc = self->generator_context;
  const cs_insn * insn = gc->instruction->ci;

  if (gum_arm_relocator_eob (gc->arm_relocator) || insn->id == ARM_INS_SVC)
    gum_generator_context_release_user_data_reg (block, gc);

  if (gum_arm_relocator_eob (gc->arm_relocator))
  {
    GumBranchTarget target;
    guint16 mask;
    cs_arm * arm = &insn->detail->arm;
    GumWriteback writeback = { .target = ARM_REG_INVALID };

    mask = 0;

    gum_stalker_get_target_address (insn, FALSE, &target, &mask);

    switch (insn->id)
    {
      case ARM_INS_LDR:
        gum_stalker_get_writeback (insn, &writeback);
        /* Deliberate fall-through */
      case ARM_INS_SUB:
      case ARM_INS_ADD:
      case ARM_INS_B:
      case ARM_INS_BX:
        gum_exec_block_virtualize_arm_branch_insn (block, &target, arm->cc,
            &writeback, gc);
        break;
      case ARM_INS_BL:
      case ARM_INS_BLX:
        gum_exec_block_virtualize_arm_call_insn (block, &target, arm->cc, gc);
        break;
      case ARM_INS_MOV:
        gum_exec_block_virtualize_arm_ret_insn (block, &target, arm->cc, FALSE,
            0, gc);
        break;
      case ARM_INS_POP:
      case ARM_INS_LDM:
        gum_exec_block_virtualize_arm_ret_insn (block, &target, arm->cc, TRUE,
            mask, gc);
        break;
      case ARM_INS_SMC:
      case ARM_INS_HVC:
        gum_panic ("not implemented");
        break;
      default:
        g_assert_not_reached ();
        break;
    }
  }
  else if (insn->id == ARM_INS_SVC)
  {
    gum_exec_block_virtualize_arm_svc_insn (block, gc);
  }
  else
  {
    gum_exec_block_dont_virtualize_arm_insn (block, gc);
  }
}

static void
gum_stalker_iterator_thumb_keep (GumStalkerIterator * self)
{
  GumExecBlock * block = self->exec_block;
  GumGeneratorContext * gc = self->generator_context;
  const cs_insn * insn = gc->instruction->ci;

  if (gum_thumb_relocator_eob (gc->thumb_relocator) || insn->id == ARM_INS_SVC)
    gum_generator_context_release_user_data_reg (block, gc);

  if (gum_thumb_relocator_eob (gc->thumb_relocator))
    gum_stalker_iterator_handle_thumb_branch_insn (self, insn);
  else if (insn->id == ARM_INS_SVC)
    gum_exec_block_virtualize_thumb_svc_insn (block, gc);
  else
    gum_exec_block_dont_virtualize_thumb_insn (block, gc);
}

static void
gum_stalker_iterator_handle_thumb_branch_insn (GumStalkerIterator * self,
                                               const cs_insn * insn)
{
  GumExecBlock * block = self->exec_block;
  GumGeneratorContext * gc = self->generator_context;
  cs_arm * arm = &insn->detail->arm;
  GumBranchTarget target;
  guint16 mask;
  GumWriteback writeback = { .target = ARM_REG_INVALID };

  switch (insn->id)
  {
    case ARM_INS_LDR:
      gum_stalker_get_writeback (insn, &writeback);
      /* Deliberate fall-through */
    case ARM_INS_B:
    case ARM_INS_BX:
    case ARM_INS_TBB:
    case ARM_INS_TBH:
      gum_stalker_get_target_address (insn, TRUE, &target, &mask);
      gum_exec_block_virtualize_thumb_branch_insn (block, &target, arm->cc,
          ARM_REG_INVALID, &writeback, gc);
      break;
    case ARM_INS_CBZ:
      g_assert (arm->operands[0].type == ARM_OP_REG);
      gum_stalker_get_target_address (insn, TRUE, &target, &mask);
      gum_exec_block_virtualize_thumb_branch_insn (block, &target, ARM_CC_EQ,
          arm->operands[0].reg, &writeback, gc);
      break;
    case ARM_INS_CBNZ:
      g_assert (arm->operands[0].type == ARM_OP_REG);
      gum_stalker_get_target_address (insn, TRUE, &target, &mask);
      gum_exec_block_virtualize_thumb_branch_insn (block, &target, ARM_CC_NE,
          arm->operands[0].reg, &writeback, gc);
      break;
    case ARM_INS_BL:
    case ARM_INS_BLX:
      gum_stalker_get_target_address (insn, TRUE, &target, &mask);
      gum_exec_block_virtualize_thumb_call_insn (block, &target, gc);
      break;
    case ARM_INS_MOV:
      gum_stalker_get_target_address (insn, TRUE, &target, &mask);
      gum_exec_block_virtualize_thumb_ret_insn (block, &target, FALSE, 0, gc);
      gum_thumb_relocator_skip_one (gc->thumb_relocator);
      break;
    case ARM_INS_POP:
    case ARM_INS_LDM:
      gum_stalker_get_target_address (insn, TRUE, &target, &mask);
      gum_exec_block_virtualize_thumb_ret_insn (block, &target, TRUE, mask, gc);
      gum_thumb_relocator_skip_one (gc->thumb_relocator);
      break;
    case ARM_INS_SMC:
    case ARM_INS_HVC:
      gum_panic ("Unsupported");
      break;
    case ARM_INS_IT:
      gum_stalker_iterator_handle_thumb_it_insn (self);
      break;
    default:
      g_assert_not_reached ();
      break;
  }
}

static void
gum_stalker_iterator_handle_thumb_it_insn (GumStalkerIterator * self)
{
  GumExecBlock * block = self->exec_block;
  GumGeneratorContext * gc = self->generator_context;
  GumThumbRelocator * rl = gc->thumb_relocator;
  const cs_insn * insn;
  guint16 scratch_written = 0;

  /*
   * This function needs only to handle IT blocks which terminate with a branch
   * instruction. Those which contain no branches will not set the EOB condition
   * when read by the relocator and will be handled without the need for
   * virtualization. The block will simply be processed as usual by the
   * relocator.
   */

  /*
   * We emit a single EXEC event for an IT block. Execution of a final branch
   * instruction contained within it can result in additional events being
   * generated. We cannot emit one event for each instruction that is contained
   * within the IT block since they are re-ordered by the relocator. This is
   * necessary since the original IT block must be replaced with branches and
   * labels as individual instructions may need to be replaced by multiple
   * instructions as a result of relocation.
   */
  if ((gc->ctx->sink_mask & GUM_EXEC) != 0)
  {
    gum_exec_block_thumb_open_prolog (block, gc);
    gum_exec_block_write_thumb_exec_event_code (block, gc);
    gum_exec_block_thumb_close_prolog (block, gc);
  }

  for (insn = gum_thumb_relocator_peek_next_write_insn (rl);
      insn != NULL;
      insn = gum_thumb_relocator_peek_next_write_insn (rl))
  {
    if (gum_thumb_relocator_is_eob_instruction (insn))
    {
      /*
       * Remove unnecessary conditional execution of the instruction since it is
       * wrapped within a series of branches by the relocator to handle the
       * if/then/else conditional execution.
       */
      insn->detail->arm.cc = ARM_CC_AL;
      gum_generator_context_write_through_mask (block, gc, scratch_written);
      gum_stalker_iterator_handle_thumb_branch_insn (self, insn);
    }
    else
    {
      gboolean preserve_flags;

      switch (insn->id)
      {
        case ARM_INS_CMN:
        case ARM_INS_CMP:
        case ARM_INS_TST:
          preserve_flags = FALSE;
          break;
        default:
          preserve_flags = TRUE;
          break;
      }

      /*
       * If the instruction in the IT block is not a branch, then just emit the
       * relocated instruction as normal. We must preserve the flags in the CPSR
       * unless we are executing a CMN, CMP or TST instruction:
       *
       * https://developer.arm.com/documentation/dui0489/c/
       *     arm-and-thumb-instructions/branch-and-control-instructions/it
       */

      if (preserve_flags)
      {
        gum_generator_context_write_through_mask (block, gc, scratch_written);
        gum_exec_block_thumb_open_prolog (block, gc);

        gum_exec_ctx_write_thumb_load_ctx (gc->thumb_writer, ARM_REG_R1);
        gum_thumb_writer_put_call_address_with_arguments (gc->thumb_writer,
            GUM_ADDRESS (gum_stalker_save_cpsr), 2,
            GUM_ARG_REGISTER, ARM_REG_R10,
            GUM_ARG_REGISTER, ARM_REG_R1);

        gum_exec_block_thumb_close_prolog (block, gc);
      }

      scratch_written |= gum_insn_written_scratch_mask (gc, insn);
      gum_thumb_relocator_write_one (gc->thumb_relocator);

      if (preserve_flags)
      {
        gum_generator_context_write_through_mask (block, gc, scratch_written);
        gum_exec_block_thumb_open_prolog (block, gc);

        gum_exec_ctx_write_thumb_load_ctx (gc->thumb_writer, ARM_REG_R1);
        gum_thumb_writer_put_call_address_with_arguments (gc->thumb_writer,
            GUM_ADDRESS (gum_stalker_restore_cpsr), 2,
            GUM_ARG_REGISTER, ARM_REG_R10,
            GUM_ARG_REGISTER, ARM_REG_R1);

        gum_exec_block_thumb_close_prolog (block, gc);
      }
    }
  }

  /*
   * Should we reach the end of the IT block (e.g. we did not take the branch)
   * we write code here to continue with the next instruction after the IT block
   * just as we do following a branch or call instruction. (We do this for
   * branches too as we cannot detect tail-calls and we can't be sure the callee
   * won't return). This results in the continuation code being written twice,
   * which is not strictly necessary. However, attempting to optimize this is
   * likely to be quite tricky.
   */
  gum_generator_context_write_through_mask (block, gc, scratch_written);
  gum_exec_block_thumb_open_prolog (block, gc);
  gum_exec_block_write_thumb_handle_continue (block, gc);
}

static void
gum_stalker_save_cpsr (GumCpuContext * cpu_context,
                       GumExecCtx * ctx)
{
  ctx->cpsr = cpu_context->cpsr;
}

static void
gum_stalker_restore_cpsr (GumCpuContext * cpu_context,
                          GumExecCtx * ctx)
{
  cpu_context->cpsr = ctx->cpsr;
}

static void
gum_stalker_get_target_address (const cs_insn * insn,
                                gboolean thumb,
                                GumBranchTarget * target,
                                guint16 * mask)
{
  cs_arm * arm = &insn->detail->arm;
  cs_arm_op * op1 = &arm->operands[0];

  /*
   * The complex nature of the ARM32 instruction set means that determining the
   * target address for an instruction which affects control flow is also
   * complex.
   *
   * Instructions such as 'BL label' will make use of the absolute_address
   * field. 'BL reg' and 'BLX' reg will make use of the reg field. 'LDR pc,
   * [reg]' however makes use of the reg field and sets is_indirect to TRUE.
   * This means that the reg field doesn't contain the target itself, but the
   * address in memory where the target is stored. 'LDR pc, [reg, #x]'
   * additionally sets the offset field which needs to be added to the register
   * before it is dereferenced.
   *
   * The POP and LDM instructions both read multiple values from where a base
   * register points, and store them into a listed set of registers. In the case
   * of the POP instruction, this base register is always SP, i.e. the stack
   * pointer. Again the is_indirect field is set and the value of the offset
   * field is determined by how many registers are included in the register list
   * before PC.
   *
   * Finally, ADD and SUB instructions can be used to modify control flow. ADD
   * instructions have two main forms. Firstly 'ADD pc, reg, #x', in this case
   * the reg and offset fields are both set accordingly. Secondly, if the form
   * 'ADD pc, reg, reg2' is used, then the values of reg and reg2 are set
   * accordingly. This form has the additional complexity of allowing a suffix
   * which can describe a shift operation (one of 4 types) and a value
   * indicating how many places to shift to be applied to reg2 before it is
   * added. This information is encoded in the shifter and shift_value fields
   * accordingly. Lastly the SUB instruction is identical to ADD except the
   * offset is negative, to indicate that reg2 should be subtracted rather than
   * added.
   *
   * This complex target field is processed by write_$mode_mov_branch_target()
   * in order to write instructions into the instrumented block to recover the
   * target address from these different forms of instruction.
   *
   * Lastly, we should note that many of these instructions can be conditionally
   * executed depending on the status of processor flags. For example, BLEQ will
   * only take affect if the previous instruction which set the flags indicated
   * the result of the operation was equal.
   */

  /*
   * The mask is used when POP or LDMIA instructions are encountered. This is
   * used to encode the other registers which are included in the operation.
   * Note, however, that the register PC is omitted from this mask.
   *
   * This is processed by virtualize_ret_insn() so that after the epilogue has
   * been executed and the application registers are restored. A replacement POP
   * or LDMIA instruction can be generated to restore the values of the other
   * registers from the stack. Note that we don't restore the value of PC from
   * the stack and instead simply increment the stack pointer since we instead
   * want to pass control back into Stalker to instrument the next block.
   */
  *mask = 0;

  switch (insn->id)
  {
    case ARM_INS_B:
    case ARM_INS_BL:
    {
      GumBranchDirectAddress * value = &target->value.direct_address;

      g_assert (op1->type == ARM_OP_IMM);

      target->type = GUM_TARGET_DIRECT_ADDRESS;

      /*
       * If the case of the B and BL instructions, the instruction mode never
       * changes from ARM to Thumb or vice-versa and hence the low bit of the
       * target address should be retained.
       */
      if (thumb)
        value->address = GSIZE_TO_POINTER (op1->imm + 1);
      else
        value->address = GSIZE_TO_POINTER (op1->imm);

      break;
    }
    case ARM_INS_BX:
    case ARM_INS_BLX:
    {
      if (op1->type == ARM_OP_REG)
      {
        GumBranchDirectRegOffset * value = &target->value.direct_reg_offset;

        target->type = GUM_TARGET_DIRECT_REG_OFFSET;

        value->reg = op1->reg;
        value->offset = 0;
        value->mode = GUM_ARM_MODE_AUTO;
      }
      else
      {
        GumBranchDirectAddress * value = &target->value.direct_address;

        target->type = GUM_TARGET_DIRECT_ADDRESS;

        /*
         * In the case of the BX and BLX instructions, the instruction mode
         * always changes from ARM to Thumb or vice-versa and hence the low
         * bit of the target address should be inverted.
         */
        if (thumb)
          value->address = GSIZE_TO_POINTER (op1->imm);
        else
          value->address = GSIZE_TO_POINTER (op1->imm) + 1;
      }

      break;
    }
    case ARM_INS_CBZ:
    case ARM_INS_CBNZ:
    {
      GumBranchDirectAddress * value = &target->value.direct_address;
      cs_arm_op * op2 = &arm->operands[1];

      /*
       * If the case of the CBZ and CBNZ instructions, the instruction mode
       * never changes and hence the low bit of the target address should be
       * retained. These are only supported in Thumb mode.
       */
      g_assert (thumb);

      target->type = GUM_TARGET_DIRECT_ADDRESS;

      value->address = GSIZE_TO_POINTER (op2->imm + 1);

      break;
    }
    case ARM_INS_POP:
    {
      GumBranchIndirectRegOffset * value = &target->value.indirect_reg_offset;
      guint8 i;

      target->type = GUM_TARGET_INDIRECT_REG_OFFSET;

      value->reg = ARM_REG_SP;
      value->offset = 0;
      value->write_back = TRUE;

      for (i = 0; i != insn->detail->arm.op_count; i++)
      {
        cs_arm_op * op = &arm->operands[i];

        if (op->reg == ARM_REG_PC)
        {
          value->offset = i * 4;
        }
        else
        {
          GumArmRegInfo ri;
          gum_arm_reg_describe (op->reg, &ri);
          *mask |= 1 << ri.index;
        }
      }

      break;
    }
    case ARM_INS_LDM:
    {
      GumBranchIndirectRegOffset * value = &target->value.indirect_reg_offset;
      guint8 i;

      target->type = GUM_TARGET_INDIRECT_REG_OFFSET;

      value->reg = op1->reg;
      value->offset = 0;
      value->write_back = insn->detail->arm.writeback;

      for (i = 1; i != insn->detail->arm.op_count; i++)
      {
        cs_arm_op * op = &arm->operands[i];

        if (op->reg == ARM_REG_PC)
        {
          value->offset = (i - 1) * 4;
        }
        else
        {
          GumArmRegInfo ri;
          gum_arm_reg_describe (op->reg, &ri);
          *mask |= 1 << ri.index;
        }
      }

      break;
    }
    case ARM_INS_LDR:
    {
      cs_arm_op * op2 = &arm->operands[1];
      g_assert (op2->type == ARM_OP_MEM);

      if (op2->shift.value == 0)
      {
        GumBranchIndirectRegOffset * value = &target->value.indirect_reg_offset;

        target->type = GUM_TARGET_INDIRECT_REG_OFFSET;

        value->reg = op2->mem.base;
        g_assert (op2->mem.index == ARM_REG_INVALID);
        value->offset = op2->mem.disp;
        value->write_back = FALSE;
      }
      else
      {
        GumBranchIndirectRegShift * value = &target->value.indirect_reg_shift;

        target->type = GUM_TARGET_INDIRECT_REG_SHIFT;

        value->base = op2->mem.base;
        value->index = op2->mem.index;
        value->shifter = op2->shift.type;
        value->shift_value = op2->shift.value;
      }

      break;
    }
    case ARM_INS_MOV:
    {
      GumBranchDirectRegOffset * value = &target->value.direct_reg_offset;

      cs_arm_op * op2 = &arm->operands[1];

      target->type = GUM_TARGET_DIRECT_REG_OFFSET;

      value->reg = op2->reg;
      value->offset = 0;
      value->mode = GUM_ARM_MODE_CURRENT;

      break;
    }
    case ARM_INS_ADD:
    case ARM_INS_SUB:
    {
      cs_arm_op * base = &arm->operands[1];
      cs_arm_op * index = &arm->operands[2];

      g_assert (base->type == ARM_OP_REG);

      if (index->type == ARM_OP_REG)
      {
        GumBranchDirectRegShift * value = &target->value.direct_reg_shift;

        target->type = GUM_TARGET_DIRECT_REG_SHIFT;

        value->base = base->reg;
        value->index = index->reg;
        value->shifter = index->shift.type;
        value->shift_value = index->shift.value;
      }
      else
      {
        GumBranchDirectRegOffset * value = &target->value.direct_reg_offset;

        target->type = GUM_TARGET_DIRECT_REG_OFFSET;

        value->reg = base->reg;
        value->offset = (insn->id == ARM_INS_SUB) ? -index->imm : index->imm;
        value->mode = GUM_ARM_MODE_CURRENT;
      }

      break;
    }
    case ARM_INS_TBB:
    case ARM_INS_TBH:
    {
      arm_op_mem * op = &arm->operands[0].mem;
      GumBranchIndirectPcrelTable * value = &target->value.indirect_pcrel_table;

      target->type = GUM_TARGET_INDIRECT_PCREL_TABLE;

      value->base = op->base;
      value->index = op->index;

      value->element_size = (insn->id == ARM_INS_TBB)
          ? sizeof (guint8)
          : sizeof (guint16);

      break;
    }
    default:
      g_assert_not_reached ();
  }
}

static void
gum_stalker_get_writeback (const cs_insn * insn,
                           GumWriteback * writeback)
{
  cs_arm * arm = &insn->detail->arm;
  cs_arm_op * op2 = &arm->operands[1];

  writeback->target = ARM_REG_INVALID;
  writeback->offset = 0;

  if (!arm->writeback)
    return;

  if (insn->id != ARM_INS_LDR)
    gum_panic ("Writeback for unexpected op-code: %d", insn->id);

  if (op2->type != ARM_OP_MEM)
    gum_panic ("Writeback for unexpected operand");

  if (op2->mem.index != ARM_REG_INVALID)
    gum_panic ("Writeback for register operands not supported");

  writeback->target = op2->mem.base;

  switch (arm->op_count)
  {
    case 2: /* pre-increment/decrement */
    {
      writeback->offset = op2->mem.disp;
      break;
    }
    case 3: /* post-increment/decrement */
    {
      cs_arm_op * op3 = &arm->operands[2];

      g_assert (op3->type == ARM_OP_IMM);

      writeback->offset = op3->subtracted ? -op3->imm : op3->imm;

      break;
    }
    default:
    {
      g_assert_not_reached ();
    }
  }
}

static void
gum_exec_ctx_emit_call_event (GumExecCtx * ctx,
                              gpointer location,
                              gpointer target,
                              GumCpuContext * cpu_context)
{
  GumEvent ev;
  GumCallEvent * call = &ev.call;

  ev.type = GUM_CALL;

  call->location = location;
  call->target = target;
  call->depth = ctx->first_frame - ctx->current_frame;

  cpu_context->pc = GPOINTER_TO_SIZE (location);

  ctx->sink_process_impl (ctx->sink, &ev, cpu_context);

  gum_exec_ctx_seed_scratch_shadow_from_cpu_context (ctx, cpu_context);
}

static void
gum_exec_ctx_emit_ret_event (GumExecCtx * ctx,
                             gpointer location,
                             gpointer target,
                             GumCpuContext * cpu_context)
{
  GumEvent ev;
  GumRetEvent * ret = &ev.ret;

  ev.type = GUM_RET;

  ret->location = location;
  ret->target = target;
  ret->depth = ctx->first_frame - ctx->current_frame;

  cpu_context->pc = GPOINTER_TO_SIZE (location);

  ctx->sink_process_impl (ctx->sink, &ev, cpu_context);

  gum_exec_ctx_seed_scratch_shadow_from_cpu_context (ctx, cpu_context);
}

static void
gum_exec_ctx_emit_exec_event (GumExecCtx * ctx,
                              gpointer location,
                              GumCpuContext * cpu_context)
{
  GumEvent ev;
  GumExecEvent * exec = &ev.exec;

  /*
   * Suppress generation of multiple EXEC events for IT blocks. An exec event
   * is already generated for the IT block, but a subsequent one may be
   * generated by the handling of a virtualized branch instruction if it is
   * taken. We simply ignore the request if the location is the same as the
   * previously emitted event.
   */
  if (location == ctx->last_exec_location)
    return;

  ctx->last_exec_location = location;

  ev.type = GUM_EXEC;

  exec->location = location;

  cpu_context->pc = GPOINTER_TO_SIZE (location);

  ctx->sink_process_impl (ctx->sink, &ev, cpu_context);

  gum_exec_ctx_seed_scratch_shadow_from_cpu_context (ctx, cpu_context);
}

static void
gum_exec_ctx_emit_block_event (GumExecCtx * ctx,
                               const GumExecBlock * block,
                               GumCpuContext * cpu_context)
{
  GumEvent ev;
  GumBlockEvent * bev = &ev.block;

  ev.type = GUM_BLOCK;

  bev->start = gum_exec_block_encode_instruction_pointer (block,
      block->real_start);
  bev->end = gum_exec_block_encode_instruction_pointer (block,
      block->real_start + block->real_size);

  cpu_context->pc = GPOINTER_TO_SIZE (block->real_start);

  ctx->sink_process_impl (ctx->sink, &ev, cpu_context);

  gum_exec_ctx_seed_scratch_shadow_from_cpu_context (ctx, cpu_context);
}

void
gum_stalker_iterator_put_callout (GumStalkerIterator * self,
                                  GumStalkerCallout callout,
                                  gpointer data,
                                  GDestroyNotify data_destroy)
{
  GumExecBlock * block = self->exec_block;
  GumGeneratorContext * gc = self->generator_context;
  GumCalloutEntry * entry;

  entry = gum_exec_ctx_reserve_data (gc->ctx, sizeof (GumCalloutEntry));
  entry->callout = callout;
  entry->data = data;
  entry->data_destroy = data_destroy;
  entry->pc = gc->instruction->start;
  entry->next = block->last_callout;

  block->last_callout = entry;

  if (gc->is_thumb)
  {
    GumThumbWriter * cw = gc->thumb_writer;

    gum_exec_block_thumb_open_prolog (block, gc);
    gum_exec_ctx_write_thumb_load_ctx (cw, ARM_REG_R0);
    gum_thumb_writer_put_call_address_with_arguments (cw,
        GUM_ADDRESS (gum_stalker_invoke_callout), 3,
        GUM_ARG_REGISTER, ARM_REG_R0,
        GUM_ARG_ADDRESS, GUM_ADDRESS (entry),
        GUM_ARG_REGISTER, ARM_REG_R10);
    gum_exec_block_thumb_close_prolog (block, gc);
  }
  else
  {
    GumArmWriter * cw = gc->arm_writer;

    gum_exec_block_arm_open_prolog (block, gc);
    gum_exec_ctx_write_arm_load_ctx (cw, ARM_REG_R0);
    gum_arm_writer_put_call_address_with_arguments (cw,
        GUM_ADDRESS (gum_stalker_invoke_callout), 3,
        GUM_ARG_REGISTER, ARM_REG_R0,
        GUM_ARG_ADDRESS, GUM_ADDRESS (entry),
        GUM_ARG_REGISTER, ARM_REG_R10);
    gum_exec_block_arm_close_prolog (block, gc);
  }
}

static void
gum_stalker_invoke_callout (GumExecCtx * ctx,
                            GumCalloutEntry * entry,
                            GumCpuContext * cpu_context)
{
  cpu_context->pc = GPOINTER_TO_SIZE (entry->pc);

  ctx->pending_calls++;
  entry->callout (cpu_context, entry->data);
  ctx->pending_calls--;

  gum_exec_ctx_seed_scratch_shadow_from_cpu_context (ctx, cpu_context);
}

void
gum_stalker_iterator_put_chaining_jump (GumStalkerIterator * self,
                                        gconstpointer target)
{
  GumExecBlock * block = self->exec_block;
  GumGeneratorContext * gc = self->generator_context;
  GumBranchTarget branch_target;
  GumWriteback writeback = { .target = ARM_REG_INVALID };

  gum_generator_context_release_user_data_reg (block, gc);

  branch_target.type = GUM_TARGET_DIRECT_ADDRESS;
  branch_target.value.direct_address.address = (gpointer) target;

  if (gc->is_thumb)
  {
    gum_exec_block_virtualize_thumb_branch_insn (block, &branch_target,
        ARM_CC_AL, ARM_REG_INVALID, &writeback, gc);
  }
  else
  {
    gum_arm_relocator_skip_one (gc->arm_relocator);
    gum_exec_block_virtualize_arm_branch_insn (block, &branch_target,
        ARM_CC_AL, &writeback, gc);
  }

  self->state = GUM_ITERATOR_CLOSED;
}

void
gum_stalker_iterator_put_chaining_return (GumStalkerIterator * self)
{
   GumExecBlock * block = self->exec_block;
   GumGeneratorContext * gc = self->generator_context;
   GumBranchTarget target;
   GumBranchDirectRegOffset * value;

   target.type = GUM_TARGET_DIRECT_REG_OFFSET;
   value = &target.value.direct_reg_offset;
   value->reg = ARM_REG_LR;
   value->offset = 0;
   value->mode = GUM_ARM_MODE_CURRENT;

  if (gc->is_thumb)
  {
    gum_exec_block_virtualize_thumb_ret_insn (block, &target, FALSE, 0, gc);
  }
  else
  {
    gum_exec_block_virtualize_arm_ret_insn (block, &target, ARM_CC_AL, FALSE, 0,
        gc);
  }
}

GumCpuReg
gum_stalker_iterator_get_user_data_reg (GumStalkerIterator * self)
{
  GumGeneratorContext * gc = self->generator_context;
  arm_reg reg;

  if (gc->user_data_reg != ARM_REG_INVALID)
    return gc->user_data_reg;

  reg = gum_generator_context_pick_user_data_reg (gc);
  gum_generator_context_put_load_frame (gc, gc->ctx, reg);
  gum_generator_context_put_ldr_offset (gc, reg, reg,
      G_STRUCT_OFFSET (GumExecCtxFrame, user_data));
  gc->user_data_reg = reg;

  return reg;
}

void
gum_stalker_iterator_release_user_data_reg (GumStalkerIterator * self)
{
  gum_generator_context_release_user_data_reg (self->exec_block,
      self->generator_context);
}

void
gum_stalker_iterator_set_cache_data (GumStalkerIterator * self,
                                     gconstpointer data,
                                     gsize size)
{
}

void
gum_stalker_iterator_mark_uncacheable (GumStalkerIterator * self)
{
}

csh
gum_stalker_iterator_get_capstone (GumStalkerIterator * self)
{
  const GumGeneratorContext * gc = self->generator_context;

  return gc->is_thumb
      ? gc->thumb_relocator->capstone
      : gc->arm_relocator->capstone;
}

static void
gum_exec_ctx_write_arm_prolog (GumExecCtx * ctx,
                               GumArmWriter * cw,
                               GumArmPrologMode mode)
{
  const GumCpuFeatures cpu_features = ctx->stalker->cpu_features;
  gboolean switch_stack = mode != GUM_ARM_PROLOG_IN_PLACE;

  if (mode == GUM_ARM_PROLOG_ATTACHED)
    gum_exec_ctx_write_arm_load_frame (ctx, cw, ARM_REG_R3);
  else
    gum_exec_ctx_write_arm_embed_frame (ctx, cw, ARM_REG_R3);
  if (switch_stack)
  {
    gum_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_SP, ARM_REG_R3,
        G_STRUCT_OFFSET (GumExecCtxFrame, app_stack));
    gum_arm_writer_put_mov_reg_reg (cw, ARM_REG_SP, ARM_REG_R3);
  }
  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R3,
      gum_scratch_shadow_offset (ARM_REG_R3));

  /*
   * For our context, we want to build up the following structure so that
   * Stalker can read the register state of the application.
   *
   * struct _GumArmCpuContext
   * {
   *   guint32 pc;
   *   guint32 sp;
   *   guint32 cpsr;
   *
   *   guint32 r8;
   *   guint32 r9;
   *   guint32 r10;
   *   guint32 r11;
   *   guint32 r12;
   *
   *   GumArmVectorReg q[16];
   *
   *   guint32 _padding;
   *
   *   guint32 r[8];
   *   guint32 lr;
   * };
   */

  /* Store R0 through R7 and LR */
  gum_arm_writer_put_push_regs (cw, 9,
      ARM_REG_R0, ARM_REG_R1, ARM_REG_R2,
      ARM_REG_R3, ARM_REG_R4, ARM_REG_R5,
      ARM_REG_R6, ARM_REG_R7, ARM_REG_LR);

  gum_arm_writer_put_mov_reg_cpsr (cw, ARM_REG_R5);
  if (switch_stack)
  {
    gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R4, ARM_REG_SP,
        (9 * 4) + G_STRUCT_OFFSET (GumExecCtxFrame, app_stack));
  }
  else
  {
    gum_arm_writer_put_add_reg_reg_imm (cw, ARM_REG_R4, ARM_REG_SP, 9 * 4);
  }

  /* Add padding followed by VFP registers */
  if ((cpu_features & GUM_CPU_VFP2) != 0)
  {
    if ((cpu_features & GUM_CPU_VFPD32) != 0)
    {
      gum_arm_writer_put_sub_reg_u16 (cw, ARM_REG_SP, 4);
      gum_arm_writer_put_vpush_range (cw, ARM_REG_Q8, ARM_REG_Q15);
    }
    else
    {
      gum_arm_writer_put_sub_reg_u16 (cw, ARM_REG_SP,
          (8 * sizeof (GumArmVectorReg)) + 4);
    }

    gum_arm_writer_put_vpush_range (cw, ARM_REG_Q0, ARM_REG_Q7);
  }
  else
  {
    gum_arm_writer_put_sub_reg_u16 (cw, ARM_REG_SP,
        (16 * sizeof (GumArmVectorReg)) + 4);
  }

  /* Store SP, CPSR, followed by R8-R12 */
  gum_arm_writer_put_push_regs (cw, 7,
      ARM_REG_R4, ARM_REG_R5,
      ARM_REG_R8, ARM_REG_R9, ARM_REG_R10, ARM_REG_R11, ARM_REG_R12);

  /* Reserve space for the PC placeholder */
  gum_arm_writer_put_sub_reg_u16 (cw, ARM_REG_SP, 4);

  /*
   * Now that the context structure has been pushed onto the stack, we store the
   * address of this structure on the stack into register R10. This register can
   * be chosen fairly arbitrarily but it should be a callee saved register so
   * that any C code called from our instrumented code is obliged by the calling
   * convention to preserve its value across the function call. In particular
   * register R12 is a caller saved register and as such any C function can
   * modify its value and not restore it. Similary registers R0 through R3
   * contain the arguments to the function and the return result and are
   * accordingly not preserved.
   *
   * We have elected not to use R11 since this can be used as a frame pointer by
   * some compilers and as such can confuse some debuggers. The function
   * load_real_register_into() makes use of this register R10 in order to access
   * this context structure.
   */
  gum_arm_writer_put_mov_reg_reg (cw, ARM_REG_R10, ARM_REG_SP);

  /*
   * We must now ensure that the stack is 8 byte aligned, since this is expected
   * by the ABI. Since the context was on the top of the stack and we retain
   * this address in R10, we don't need to save the original stack pointer for
   * re-alignment in the epilogue since we can simply restore SP from R10.
   */
  gum_arm_writer_put_ands_reg_reg_imm (cw, ARM_REG_R0, ARM_REG_SP, 7);
  gum_arm_writer_put_sub_reg_reg_reg (cw, ARM_REG_SP, ARM_REG_SP, ARM_REG_R0);
}

static void
gum_exec_ctx_write_thumb_prolog (GumExecCtx * ctx,
                                 GumThumbWriter * cw)
{
  const GumCpuFeatures cpu_features = ctx->stalker->cpu_features;

  gum_exec_ctx_write_thumb_load_frame (ctx, cw, ARM_REG_R3);
  gum_thumb_writer_put_mov_reg_reg (cw, ARM_REG_R6, ARM_REG_SP);
  gum_thumb_writer_put_str_reg_reg_offset (cw, ARM_REG_R6, ARM_REG_R3,
      G_STRUCT_OFFSET (GumExecCtxFrame, app_stack));
  gum_thumb_writer_put_mov_reg_reg (cw, ARM_REG_SP, ARM_REG_R3);
  gum_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_SP,
      gum_scratch_shadow_offset (ARM_REG_R3));
  gum_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R6, ARM_REG_SP,
      gum_scratch_shadow_offset (ARM_REG_R6));

  gum_thumb_writer_put_push_regs (cw, 9,
      ARM_REG_R0, ARM_REG_R1, ARM_REG_R2,
      ARM_REG_R3, ARM_REG_R4, ARM_REG_R5,
      ARM_REG_R6, ARM_REG_R7, ARM_REG_LR);

  /*
   * Note that we stash the CPSR (flags) here first since the Thumb instruction
   * set doesn't support short form instructions for SUB. Hence, the ADD/SUB
   * instructions below where the destination is not SP are actually ADDS/SUBS
   * and will clobber the flags.
   */
  gum_thumb_writer_put_mov_reg_cpsr (cw, ARM_REG_R5);
  gum_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R4, ARM_REG_SP,
      (9 * 4) + G_STRUCT_OFFSET (GumExecCtxFrame, app_stack));

  if ((cpu_features & GUM_CPU_VFP2) != 0)
  {
    if ((cpu_features & GUM_CPU_VFPD32) != 0)
    {
      gum_thumb_writer_put_sub_reg_imm (cw, ARM_REG_SP, 4);
      gum_thumb_writer_put_vpush_range (cw, ARM_REG_Q8, ARM_REG_Q15);
    }
    else
    {
      gum_thumb_writer_put_sub_reg_imm (cw, ARM_REG_SP,
          (8 * sizeof (GumArmVectorReg)) + 4);
    }

    gum_thumb_writer_put_vpush_range (cw, ARM_REG_Q0, ARM_REG_Q7);
  }
  else
  {
    gum_thumb_writer_put_sub_reg_imm (cw, ARM_REG_SP,
        (16 * sizeof (GumArmVectorReg)) + 4);
  }

  gum_thumb_writer_put_push_regs (cw, 7,
      ARM_REG_R4, ARM_REG_R5,
      ARM_REG_R8, ARM_REG_R9, ARM_REG_R10, ARM_REG_R11, ARM_REG_R12);

  gum_thumb_writer_put_sub_reg_imm (cw, ARM_REG_SP, 4);

  gum_thumb_writer_put_mov_reg_reg (cw, ARM_REG_R10, ARM_REG_SP);

  /*
   * Like in the ARM prolog we must now ensure that the stack is 8 byte aligned.
   * Note that unlike the ARM prolog, which simply rounds down the stack
   * pointer, the Thumb instruction set often requires wide, or Thumb v2
   * instructions to work with registers other than R0-R7. We therefore retard
   * the stack by 8, before rounding back up. This works as we know the stack
   * must be 4 byte aligned since ARM architecture does not support unaligned
   * data access. e.g. if the stack was already aligned, we simply retard the
   * pointer by 8 (although wasting a few bytes of stack space, this still
   * retains alignment), if it was misaligned, we retard the pointer by 8 before
   * advancing back 4 bytes.
   */
  gum_thumb_writer_put_and_reg_reg_imm (cw, ARM_REG_R0, ARM_REG_SP, 7);
  gum_thumb_writer_put_sub_reg_reg_imm (cw, ARM_REG_SP, ARM_REG_SP, 8);
  gum_thumb_writer_put_add_reg_reg_reg (cw, ARM_REG_SP, ARM_REG_SP, ARM_REG_R0);
}

static void
gum_exec_ctx_write_arm_epilog (GumExecCtx * ctx,
                               GumArmWriter * cw)
{
  gum_exec_ctx_write_arm_restore_registers (ctx, cw);

  gum_arm_writer_put_sub_reg_u16 (cw, ARM_REG_SP, 324);
  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_SP, ARM_REG_SP, 0);
}

static void
gum_exec_ctx_write_arm_epilog_and_resume (GumExecCtx * ctx,
                                          GumArmWriter * cw)
{
  gum_exec_ctx_write_arm_restore_registers (ctx, cw);

  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_SP,
      G_STRUCT_OFFSET (GumExecCtxFrame, resume_at));
  gum_arm_writer_put_sub_reg_u16 (cw, ARM_REG_SP, 324);
  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_SP, ARM_REG_SP, 0);
  gum_arm_writer_put_bx_reg (cw, ARM_REG_R3);
}

static void
gum_exec_ctx_write_arm_restore_registers (GumExecCtx * ctx,
                                          GumArmWriter * cw)
{
  const GumCpuFeatures cpu_features = ctx->stalker->cpu_features;

  /*
   * We know that the context structure was at the top of the stack at the end
   * of the prolog, before the stack was aligned. Rather than working out how
   * much alignment was needed, we can simply restore R10 back into SP to
   * retrieve our stack pointer pre-alignment before we continue restoring the
   * rest of the context.
   */
  gum_arm_writer_put_mov_reg_reg (cw, ARM_REG_SP, ARM_REG_R10);

  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R5, ARM_REG_SP,
      G_STRUCT_OFFSET (GumCpuContext, cpsr));

  /* Skip PC, SP, and CPSR */
  gum_arm_writer_put_add_reg_u16 (cw, ARM_REG_SP, 3 * 4);

  gum_arm_writer_put_pop_regs (cw, 5,
      ARM_REG_R8, ARM_REG_R9, ARM_REG_R10, ARM_REG_R11, ARM_REG_R12);

  if ((cpu_features & GUM_CPU_VFP2) != 0)
  {
    gum_arm_writer_put_vpop_range (cw, ARM_REG_Q0, ARM_REG_Q7);

    if ((cpu_features & GUM_CPU_VFPD32) != 0)
    {
      gum_arm_writer_put_vpop_range (cw, ARM_REG_Q8, ARM_REG_Q15);
      gum_arm_writer_put_add_reg_u16 (cw, ARM_REG_SP, 4);
    }
    else
    {
      gum_arm_writer_put_add_reg_u16 (cw, ARM_REG_SP,
          (8 * sizeof (GumArmVectorReg)) + 4);
    }
  }
  else
  {
    gum_arm_writer_put_add_reg_u16 (cw, ARM_REG_SP,
        (16 * sizeof (GumArmVectorReg)) + 4);
  }

  gum_arm_writer_put_mov_cpsr_reg (cw, ARM_REG_R5);

  gum_arm_writer_put_pop_regs (cw, 9,
      ARM_REG_R0, ARM_REG_R1, ARM_REG_R2,
      ARM_REG_R3, ARM_REG_R4, ARM_REG_R5,
      ARM_REG_R6, ARM_REG_R7, ARM_REG_LR);
}

static void
gum_exec_ctx_write_thumb_epilog (GumExecCtx * ctx,
                                 GumThumbWriter * cw)
{
  gum_exec_ctx_write_thumb_restore_registers (ctx, cw);

  gum_thumb_writer_put_sub_reg_imm (cw, ARM_REG_SP, 324);
  gum_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_SP, ARM_REG_SP, 0);
}

static void
gum_exec_ctx_write_thumb_epilog_and_resume (GumExecCtx * ctx,
                                            GumThumbWriter * cw)
{
  gum_exec_ctx_write_thumb_restore_registers (ctx, cw);

  gum_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_SP,
      G_STRUCT_OFFSET (GumExecCtxFrame, resume_at));
  gum_thumb_writer_put_sub_reg_imm (cw, ARM_REG_SP, 324);
  gum_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_SP, ARM_REG_SP, 0);
  gum_thumb_writer_put_bx_reg (cw, ARM_REG_R3);
}

static void
gum_exec_ctx_write_thumb_restore_registers (GumExecCtx * ctx,
                                            GumThumbWriter * cw)
{
  const GumCpuFeatures cpu_features = ctx->stalker->cpu_features;

  gum_thumb_writer_put_mov_reg_reg (cw, ARM_REG_SP, ARM_REG_R10);

  gum_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R5, ARM_REG_SP,
      G_STRUCT_OFFSET (GumCpuContext, cpsr));

  gum_thumb_writer_put_add_reg_imm (cw, ARM_REG_SP, 3 * 4);

  gum_thumb_writer_put_pop_regs (cw, 5,
      ARM_REG_R8, ARM_REG_R9, ARM_REG_R10, ARM_REG_R11, ARM_REG_R12);

  if ((cpu_features & GUM_CPU_VFP2) != 0)
  {
    gum_thumb_writer_put_vpop_range (cw, ARM_REG_Q0, ARM_REG_Q7);

    if ((cpu_features & GUM_CPU_VFPD32) != 0)
    {
      gum_thumb_writer_put_vpop_range (cw, ARM_REG_Q8, ARM_REG_Q15);
      gum_thumb_writer_put_add_reg_imm (cw, ARM_REG_SP, 4);
    }
    else
    {
      gum_thumb_writer_put_add_reg_imm (cw, ARM_REG_SP,
          (8 * sizeof (GumArmVectorReg)) + 4);
    }
  }
  else
  {
    gum_thumb_writer_put_add_reg_imm (cw, ARM_REG_SP,
        (16 * sizeof (GumArmVectorReg)) + 4);
  }

  gum_thumb_writer_put_mov_cpsr_reg (cw, ARM_REG_R5);

  gum_thumb_writer_put_pop_regs (cw, 9,
      ARM_REG_R0, ARM_REG_R1, ARM_REG_R2,
      ARM_REG_R3, ARM_REG_R4, ARM_REG_R5,
      ARM_REG_R6, ARM_REG_R7, ARM_REG_LR);
}

static void
gum_exec_ctx_write_arm_load_frame (GumExecCtx * ctx,
                                   GumArmWriter * cw,
                                   arm_reg reg)
{
#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE
  const GumExecCtxSlot * slot = &_gum_stalker_exec_ctx_slot;

  if (slot->has_layout)
  {
    gum_exec_ctx_write_arm_load_frame_from_cell (
        &slot->cells[GUM_EXEC_CTX_CELL].layout, cw, reg);
    return;
  }
#endif

  gum_exec_ctx_write_arm_embed_frame (ctx, cw, reg);
}

static void
gum_exec_ctx_write_thumb_load_frame (GumExecCtx * ctx,
                                     GumThumbWriter * cw,
                                     arm_reg reg)
{
#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE
  const GumExecCtxSlot * slot = &_gum_stalker_exec_ctx_slot;

  if (slot->has_layout)
  {
    gum_exec_ctx_write_thumb_load_frame_from_cell (
        &slot->cells[GUM_EXEC_CTX_CELL].layout, cw, reg);
    return;
  }
#endif

  gum_exec_ctx_write_thumb_embed_frame (ctx, cw, reg);
}

#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE

static void
gum_exec_ctx_write_arm_load_frame_from_cell (const GumThreadCellLayout * layout,
                                             GumArmWriter * cw,
                                             arm_reg reg)
{
  gum_arm_writer_put_mrc (cw, 15, 0, reg, 13, 0, 3);
# ifdef HAVE_ANDROID
  gum_arm_writer_put_ldr_reg_reg_offset (cw, reg, reg,
      GUM_STALKER_BIONIC_TLS_SLOT_OFFSET);
# endif
  gum_arm_writer_put_ldr_reg_reg_offset (cw, reg, reg,
      gum_thread_cell_get_frame_offset (layout));
  gum_arm_writer_put_rev_reg_reg (cw, reg, reg);
}

static void
gum_exec_ctx_write_thumb_load_frame_from_cell (
    const GumThreadCellLayout * layout,
    GumThumbWriter * cw,
    arm_reg reg)
{
  gum_thumb_writer_put_mrc (cw, 15, 0, reg, 13, 0, 3);
# if defined (HAVE_GLIBC)
  gum_thumb_writer_put_subw_reg_reg_imm (cw, reg, reg,
      -gum_thread_cell_get_frame_offset (layout));
  gum_thumb_writer_put_ldr_reg_reg (cw, reg, reg);
# else
  gum_thumb_writer_put_subw_reg_reg_imm (cw, reg, reg,
      -GUM_STALKER_BIONIC_TLS_SLOT_OFFSET);
  gum_thumb_writer_put_ldr_reg_reg (cw, reg, reg);
  gum_thumb_writer_put_ldr_reg_reg_offset (cw, reg, reg,
      gum_thread_cell_get_frame_offset (layout));
# endif
  gum_thumb_writer_put_rev_reg_reg (cw, reg, reg);
}

#endif

static void
gum_exec_ctx_write_arm_embed_frame (GumExecCtx * ctx,
                                    GumArmWriter * cw,
                                    arm_reg reg)
{
  gum_arm_writer_put_ldr_reg_address (cw, reg, GUM_ADDRESS (ctx->frame));
}

static void
gum_exec_ctx_write_thumb_embed_frame (GumExecCtx * ctx,
                                      GumThumbWriter * cw,
                                      arm_reg reg)
{
  gum_thumb_writer_put_ldr_reg_address (cw, reg, GUM_ADDRESS (ctx->frame));
}

static void
gum_exec_ctx_write_arm_load_ctx (GumArmWriter * cw,
                                 arm_reg reg)
{
  gum_arm_writer_put_ldr_reg_reg_offset (cw, reg, ARM_REG_R10,
      GUM_FRAME_OFFSET_FROM_CPU_CONTEXT +
      G_STRUCT_OFFSET (GumExecCtxFrame, ctx));
}

static void
gum_exec_ctx_write_thumb_load_ctx (GumThumbWriter * cw,
                                   arm_reg reg)
{
  gum_thumb_writer_put_ldr_reg_reg_offset (cw, reg, ARM_REG_R10,
      GUM_FRAME_OFFSET_FROM_CPU_CONTEXT +
      G_STRUCT_OFFSET (GumExecCtxFrame, ctx));
}

static void
gum_exec_ctx_write_arm_sync_shadow_from_live_regs (GumExecCtx * ctx,
                                                   GumArmWriter * cw)
{
  guint i;

  gum_arm_writer_put_push_regs (cw, 1, ARM_REG_LR);
  gum_exec_ctx_write_arm_load_frame (ctx, cw, ARM_REG_LR);
  for (i = 0; i != GUM_SCRATCH_REG_COUNT; i++)
  {
    arm_reg reg = gum_scratch_regs[i];

    gum_arm_writer_put_str_reg_reg_offset (cw, reg, ARM_REG_LR,
        gum_scratch_shadow_offset (reg));
  }
  gum_arm_writer_put_pop_regs (cw, 1, ARM_REG_LR);
}

static void
gum_exec_ctx_write_thumb_sync_shadow_from_live_regs (GumExecCtx * ctx,
                                                     GumThumbWriter * cw)
{
  guint i;

  gum_thumb_writer_put_push_regs (cw, 1, ARM_REG_LR);
  gum_exec_ctx_write_thumb_load_frame (ctx, cw, ARM_REG_LR);
  for (i = 0; i != GUM_SCRATCH_REG_COUNT; i++)
  {
    arm_reg reg = gum_scratch_regs[i];

    gum_thumb_writer_put_str_reg_reg_offset (cw, reg, ARM_REG_LR,
        gum_scratch_shadow_offset (reg));
  }
  gum_thumb_writer_put_pop_regs (cw, 1, ARM_REG_LR);
}

#ifdef HAVE_LINUX

# if __ARM_ARCH >= 7

static void
gum_exec_ctx_write_arm_restore_svc_state (GumExecCtx * ctx,
                                          GumArmWriter * cw)
{
  gum_arm_writer_put_mov_cpsr_reg (cw, ARM_REG_R6);
  gum_exec_ctx_write_arm_load_frame (ctx, cw, ARM_REG_R3);
  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R6, ARM_REG_R3,
      gum_scratch_shadow_offset (ARM_REG_R6));
  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R3,
      gum_scratch_shadow_offset (ARM_REG_R3));
}

static void
gum_exec_ctx_write_arm_leave_if_cloned_child (GumArmWriter * cw,
                                              gconstpointer child_resume_at)
{
  guint32 resume_at = GPOINTER_TO_SIZE (child_resume_at);
  const guint16 code[] = {
    GUINT16_TO_LE (0xf003), GUINT16_TO_LE (0xe24f), /* sub pc, pc, #3 */
    GUINT16_TO_LE (0xb920),                         /* cbnz r0, parent */
    GUINT16_TO_LE (0xf8df), GUINT16_TO_LE (0xf004), /* ldr.w pc, resume_at */
    GUINT16_TO_LE (0xbf00),                         /* nop */
    /* resume_at: */
    GUINT16_TO_LE (resume_at & 0xffff), GUINT16_TO_LE (resume_at >> 16),
    /* parent: */
    GUINT16_TO_LE (0x4778),                         /* bx pc */
    GUINT16_TO_LE (0xbf00),                         /* nop */
  };

  gum_arm_writer_put_bytes (cw, (const guint8 *) code, sizeof (code));
}

# endif

static void
gum_exec_ctx_write_thumb_restore_svc_state (GumExecCtx * ctx,
                                            GumThumbWriter * cw)
{
  gum_thumb_writer_put_mov_cpsr_reg (cw, ARM_REG_R6);
  gum_exec_ctx_write_thumb_load_frame (ctx, cw, ARM_REG_R3);
  gum_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R6, ARM_REG_R3,
      gum_scratch_shadow_offset (ARM_REG_R6));
  gum_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R3,
      gum_scratch_shadow_offset (ARM_REG_R3));
}

#endif

static void
gum_exec_ctx_ensure_inline_helpers_reachable (GumExecCtx * ctx)
{
  gum_exec_ctx_ensure_arm_helper_reachable (ctx, &ctx->last_arm_invalidator,
      gum_exec_ctx_write_arm_invalidator);
  gum_exec_ctx_ensure_thumb_helper_reachable (ctx, &ctx->last_thumb_invalidator,
      gum_exec_ctx_write_thumb_invalidator);
  ctx->code_slab->arm_invalidator = ctx->last_arm_invalidator;
  ctx->code_slab->thumb_invalidator = ctx->last_thumb_invalidator;
}

static void
gum_exec_ctx_write_arm_invalidator (GumExecCtx * ctx,
                                    GumArmWriter * cw)
{
  gum_exec_ctx_write_arm_prolog (ctx, cw, GUM_ARM_PROLOG_ATTACHED);

  gum_exec_ctx_write_arm_load_ctx (cw, ARM_REG_R0);
  gum_arm_writer_put_call_address_with_arguments (cw,
      GUM_ADDRESS (gum_exec_ctx_recompile_and_switch_block), 2,
      GUM_ARG_REGISTER, ARM_REG_R0,
      GUM_ARG_REGISTER, ARM_REG_LR);

  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R0, ARM_REG_R10,
      GUM_FRAME_OFFSET_FROM_CPU_CONTEXT +
      G_STRUCT_OFFSET (GumExecCtxFrame, spill_lr));
  gum_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_R0, ARM_REG_R10,
      G_STRUCT_OFFSET (GumCpuContext, lr));

  gum_exec_ctx_write_arm_epilog_and_resume (ctx, cw);
}

static void
gum_exec_ctx_write_thumb_invalidator (GumExecCtx * ctx,
                                      GumThumbWriter * cw)
{
  gum_exec_ctx_write_thumb_prolog (ctx, cw);

  gum_exec_ctx_write_thumb_load_ctx (cw, ARM_REG_R0);
  gum_thumb_writer_put_call_address_with_arguments (cw,
      GUM_ADDRESS (gum_exec_ctx_recompile_and_switch_block), 2,
      GUM_ARG_REGISTER, ARM_REG_R0,
      GUM_ARG_REGISTER, ARM_REG_LR);

  gum_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R1, ARM_REG_R10,
      G_STRUCT_OFFSET (GumCpuContext, sp));
  gum_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R0, ARM_REG_R1, 0);
  gum_thumb_writer_put_str_reg_reg_offset (cw, ARM_REG_R0, ARM_REG_R10,
      G_STRUCT_OFFSET (GumCpuContext, r));
  gum_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R0, ARM_REG_R1, 4);
  gum_thumb_writer_put_str_reg_reg_offset (cw, ARM_REG_R0, ARM_REG_R10,
      G_STRUCT_OFFSET (GumCpuContext, lr));
  gum_thumb_writer_put_add_reg_imm (cw, ARM_REG_R1, 8);
  gum_thumb_writer_put_str_reg_reg_offset (cw, ARM_REG_R1, ARM_REG_R10,
      G_STRUCT_OFFSET (GumCpuContext, sp));

  gum_exec_ctx_write_thumb_epilog_and_resume (ctx, cw);
}

static void
gum_exec_ctx_ensure_arm_helper_reachable (GumExecCtx * ctx,
                                          gpointer * helper_ptr,
                                          GumArmHelperWriteFunc write)
{
  GumSlab * slab = &ctx->code_slab->slab;
  GumArmWriter * cw = &ctx->arm_writer;
  gpointer start;

  if (gum_exec_ctx_is_arm_helper_reachable (ctx, helper_ptr))
    return;

  start = gum_slab_align_cursor (slab, 4);
  gum_stalker_thaw (ctx->stalker, start, gum_slab_available (slab));
  gum_arm_writer_reset (cw, start);
  *helper_ptr = gum_arm_writer_cur (cw);

  write (ctx, cw);

  gum_arm_writer_flush (cw);
  gum_stalker_freeze (ctx->stalker, cw->base, gum_arm_writer_offset (cw));

  gum_slab_reserve (slab, gum_arm_writer_offset (cw));
}

static void
gum_exec_ctx_ensure_thumb_helper_reachable (GumExecCtx * ctx,
                                            gpointer * helper_ptr,
                                            GumThumbHelperWriteFunc write)
{
  GumSlab * slab = &ctx->code_slab->slab;
  GumThumbWriter * cw = &ctx->thumb_writer;
  gpointer start;

  if (gum_exec_ctx_is_thumb_helper_reachable (ctx, helper_ptr))
    return;

  start = gum_slab_align_cursor (slab, 2);
  gum_stalker_thaw (ctx->stalker, start, gum_slab_available (slab));
  gum_thumb_writer_reset (cw, start);
  *helper_ptr = gum_thumb_writer_cur (cw);

  write (ctx, cw);

  gum_thumb_writer_flush (cw);
  gum_stalker_freeze (ctx->stalker, cw->base, gum_thumb_writer_offset (cw));

  gum_slab_reserve (slab, gum_thumb_writer_offset (cw));
}

static gboolean
gum_exec_ctx_is_arm_helper_reachable (GumExecCtx * ctx,
                                      gpointer * helper_ptr)
{
  GumSlab * slab = &ctx->code_slab->slab;
  GumArmWriter * cw = &ctx->arm_writer;
  GumAddress helper, start, end;

  helper = GUM_ADDRESS (*helper_ptr);
  if (helper == 0)
    return FALSE;

  start = GUM_ADDRESS (gum_slab_start (slab));
  end = GUM_ADDRESS (gum_slab_end (slab));

  if (!gum_arm_writer_can_branch_directly_between (cw, start, helper))
    return FALSE;

  return gum_arm_writer_can_branch_directly_between (cw, end, helper);
}

static gboolean
gum_exec_ctx_is_thumb_helper_reachable (GumExecCtx * ctx,
                                        gpointer * helper_ptr)
{
  GumSlab * slab = &ctx->code_slab->slab;
  GumThumbWriter * cw = &ctx->thumb_writer;
  GumAddress helper, start, end;

  helper = GUM_ADDRESS (*helper_ptr);
  if (helper == 0)
    return FALSE;

  start = GUM_ADDRESS (gum_slab_start (slab));
  end = GUM_ADDRESS (gum_slab_end (slab));

  if (!gum_thumb_writer_can_branch_directly_between (cw, start, helper))
    return FALSE;

  return gum_thumb_writer_can_branch_directly_between (cw, end, helper);
}

static void
gum_exec_ctx_write_arm_mov_branch_target (GumExecCtx * ctx,
                                          const GumBranchTarget * target,
                                          arm_reg reg,
                                          GumGeneratorContext * gc)
{
  GumArmWriter * cw = gc->arm_writer;

  switch (target->type)
  {
    case GUM_TARGET_DIRECT_ADDRESS: /* E.g. 'B #1234' */
    {
      const GumBranchDirectAddress * value = &target->value.direct_address;

      gum_arm_writer_put_ldr_reg_address (cw, reg,
          GUM_ADDRESS (value->address));

      break;
    }
    case GUM_TARGET_DIRECT_REG_OFFSET: /* E.g. 'ADD/SUB pc, r1, #32' */
    {
      const GumBranchDirectRegOffset * value = &target->value.direct_reg_offset;

      gum_exec_ctx_arm_load_real_register_into (ctx, reg, value->reg, gc);

      if (value->offset >= 0)
        gum_arm_writer_put_add_reg_reg_imm (cw, reg, reg, value->offset);
      else
        gum_arm_writer_put_sub_reg_reg_imm (cw, reg, reg, -value->offset);

      break;
    }
    case GUM_TARGET_DIRECT_REG_SHIFT: /* E.g. 'ADD pc, r1, r2 lsl #4' */
    {
      const GumBranchDirectRegShift * value = &target->value.direct_reg_shift;

      gum_exec_ctx_arm_load_real_register_into (ctx, reg, value->base, gc);

      /*
       * Here we are going to use R12 as additional scratch space. Since we
       * typically use this function to load the target into a register so that
       * it can be used as a function parameter, R12 is unlikely to be our
       * target register. Although R12 is not callee saved, the instruction
       * being handled may not represent a function call or return, but rather a
       * transition between blocks within a function and therefore we store and
       * restore its contents. Note that we do this above the redzone to avoid
       * clobbering any data stored there, and also do so without modifying SP
       * since that may be one of the operands of the branch instruction.
       */
      if (reg == ARM_REG_R12)
      {
        gum_panic ("Cannot support ADD/SUB reg, reg, reg when target is "
            "ARM_REG_R12");
      }

      gum_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_R12, ARM_REG_SP,
          -GUM_RED_ZONE_SIZE - 4);

      /*
       * Load the second register value from the context into R12 before adding
       * to the original and applying any necessary shift.
       */
      gum_exec_ctx_arm_load_real_register_into (ctx, ARM_REG_R12, value->index,
          gc);

      gum_arm_writer_put_add_reg_reg_reg_shift (cw, reg, reg, ARM_REG_R12,
          value->shifter, value->shift_value);

      gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R12, ARM_REG_SP,
          -GUM_RED_ZONE_SIZE - 4);

      break;
    }
    case GUM_TARGET_INDIRECT_REG_OFFSET: /* E.g. 'LDR pc, [r3, #4]' */
    {
      const GumBranchIndirectRegOffset * value =
          &target->value.indirect_reg_offset;

      gum_exec_ctx_arm_load_real_register_into (ctx, reg, value->reg, gc);

      /*
       * If the target is indirect, then we need to dereference it.
       * E.g. LDR pc, [r3, #4]
       */
      gum_arm_writer_put_ldr_reg_reg_offset (cw, reg, reg, value->offset);

      break;
    }
    case GUM_TARGET_INDIRECT_REG_SHIFT: /* E.g. 'LDR pc, [pc, r0, lsl #2]' */
    {
      const GumBranchIndirectRegShift * value =
          &target->value.indirect_reg_shift;

      gum_exec_ctx_arm_load_real_register_into (ctx, reg, value->base, gc);

      /*
       * Here we are going to use R12 as additional scratch space. Since we
       * typically use this function to load the target into a register so that
       * it can be used as a function parameter, R12 is unlikely to be our
       * target register. Although R12 is not callee saved, the instruction
       * being handled may not represent a function call or return, but rather a
       * transition between blocks within a function and therefore we store and
       * restore its contents. Note that we do this above the redzone to avoid
       * clobbering any data stored there, and also do so without modifying SP
       * since that may be one of the operands of the branch instruction.
       */
      if (reg == ARM_REG_R12)
      {
        gum_panic ("Cannot support LDR reg, reg, SHIFT when target is "
            "ARM_REG_R12");
      }

      gum_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_R12, ARM_REG_SP,
          -GUM_RED_ZONE_SIZE - 4);

      /*
       * Load the second register value from the context into R12 before adding
       * to the original and applying any necessary shift.
       */
      gum_exec_ctx_arm_load_real_register_into (ctx, ARM_REG_R12, value->index,
          gc);

      gum_arm_writer_put_add_reg_reg_reg_shift (cw, reg, reg, ARM_REG_R12,
          value->shifter, value->shift_value);

      gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R12, ARM_REG_SP,
          -GUM_RED_ZONE_SIZE - 4);

      gum_arm_writer_put_ldr_reg_reg (cw, reg, reg);

      break;
    }
    default:
      g_assert_not_reached ();
  }
}

static void
gum_exec_ctx_write_thumb_mov_branch_target (GumExecCtx * ctx,
                                            const GumBranchTarget * target,
                                            arm_reg reg,
                                            GumGeneratorContext * gc)
{
  GumThumbWriter * cw = gc->thumb_writer;

  switch (target->type)
  {
    case GUM_TARGET_DIRECT_ADDRESS:
    {
      const GumBranchDirectAddress * value = &target->value.direct_address;

      gum_thumb_writer_put_ldr_reg_address (cw, reg,
          GUM_ADDRESS (value->address));

      break;
    }
    case GUM_TARGET_DIRECT_REG_OFFSET:
    {
      const GumBranchDirectRegOffset * value = &target->value.direct_reg_offset;

      g_assert (value->offset >= 0);

      gum_exec_ctx_thumb_load_real_register_into (ctx, reg, value->reg, gc);

      gum_thumb_writer_put_add_reg_reg_imm (cw, reg, reg, value->offset);

      if (value->mode == GUM_ARM_MODE_CURRENT)
        gum_thumb_writer_put_or_reg_reg_imm (cw, reg, reg, 0x1);

      break;
    }
    case GUM_TARGET_DIRECT_REG_SHIFT:
    {
      g_assert_not_reached ();
      break;
    }
    case GUM_TARGET_INDIRECT_REG_OFFSET:
    {
      const GumBranchIndirectRegOffset * value =
          &target->value.indirect_reg_offset;

      g_assert (value->offset >= 0);

      gum_exec_ctx_thumb_load_real_register_into (ctx, reg, value->reg, gc);

      /*
       * If the target is indirect, then we need to dereference it.
       * E.g. LDR pc, [r3, #4]
       */
      gum_thumb_writer_put_ldr_reg_reg_offset (cw, reg, reg, value->offset);

      break;
    }
    case GUM_TARGET_INDIRECT_PCREL_TABLE:
    {
      const GumBranchIndirectPcrelTable * value =
          &target->value.indirect_pcrel_table;
      arm_reg offset_reg;

      gum_exec_ctx_thumb_load_real_register_into (ctx, reg, value->base, gc);

      offset_reg = (reg != ARM_REG_R0) ? ARM_REG_R0 : ARM_REG_R1;
      gum_thumb_writer_put_push_regs (cw, 1, offset_reg);

      gum_exec_ctx_thumb_load_real_register_into (ctx, offset_reg, value->index,
          gc);
      if (value->element_size == 2)
      {
        /* Transform index to offset. */
        gum_thumb_writer_put_lsl_reg_reg_imm (cw, offset_reg, offset_reg, 1);
      }

      /* Add base address. */
      gum_thumb_writer_put_add_reg_reg (cw, offset_reg, reg);

      /* Read the uint8 or uint16 at the given index. */
      if (value->element_size == 1)
        gum_thumb_writer_put_ldrb_reg_reg (cw, offset_reg, offset_reg);
      else
        gum_thumb_writer_put_ldrh_reg_reg (cw, offset_reg, offset_reg);
      /* Transform index to offset. */
      gum_thumb_writer_put_lsl_reg_reg_imm (cw, offset_reg, offset_reg, 1);

      /* Add Thumb bit. */
      gum_thumb_writer_put_add_reg_imm (cw, offset_reg, 1);

      /* Now we have an offset we can add to the base. */
      gum_thumb_writer_put_add_reg_reg_reg (cw, reg, reg, offset_reg);

      gum_thumb_writer_put_pop_regs (cw, 1, offset_reg);

      break;
    }
    case GUM_TARGET_INDIRECT_REG_SHIFT: /* E.g. 'LDR pc, [pc, r0, lsl #2]' */
    {
      g_assert_not_reached ();
      break;
    }
    default:
      g_assert_not_reached ();
  }
}

static void
gum_exec_ctx_arm_load_real_register_into (GumExecCtx * ctx,
                                          arm_reg target_register,
                                          arm_reg source_register,
                                          GumGeneratorContext * gc)
{
  GumArmWriter * cw = gc->arm_writer;

  /*
   * For the most part, we simply need to identify the offset of the
   * source_register within the GumCpuContext structure and load the value
   * accordingly. However, in the case of the PC, we instead load the address of
   * the current instruction in the iterator. Note that we add the fixed offset
   * of 8 since the value of PC is always interpreted in ARM32 as being 8 bytes
   * past the start of the instruction.
   */
  if (source_register >= ARM_REG_R0 && source_register <= ARM_REG_R7)
  {
    gum_arm_writer_put_ldr_reg_reg_offset (cw, target_register, ARM_REG_R10,
        G_STRUCT_OFFSET (GumCpuContext, r) +
        ((source_register - ARM_REG_R0) * 4));
  }
  else if (source_register >= ARM_REG_R8 && source_register <= ARM_REG_R12)
  {
    gum_arm_writer_put_ldr_reg_reg_offset (cw, target_register, ARM_REG_R10,
        G_STRUCT_OFFSET (GumCpuContext, r8) +
        ((source_register - ARM_REG_R8) * 4));
  }
  else if (source_register == ARM_REG_LR)
  {
    gum_arm_writer_put_ldr_reg_reg_offset (cw, target_register, ARM_REG_R10,
        G_STRUCT_OFFSET (GumCpuContext, lr));
  }
  else if (source_register == ARM_REG_SP)
  {
    gum_arm_writer_put_ldr_reg_reg_offset (cw, target_register, ARM_REG_R10,
        G_STRUCT_OFFSET (GumCpuContext, sp));
  }
  else if (source_register == ARM_REG_PC)
  {
    gum_arm_writer_put_ldr_reg_address (cw, target_register,
        GUM_ADDRESS (gc->instruction->start + 8));
  }
  else
  {
    g_assert_not_reached ();
  }
}

static void
gum_exec_ctx_thumb_load_real_register_into (GumExecCtx * ctx,
                                            arm_reg target_register,
                                            arm_reg source_register,
                                            GumGeneratorContext * gc)
{
  GumThumbWriter * cw = gc->thumb_writer;

  if (source_register >= ARM_REG_R0 && source_register <= ARM_REG_R7)
  {
    gum_thumb_writer_put_ldr_reg_reg_offset (cw, target_register, ARM_REG_R10,
        G_STRUCT_OFFSET (GumCpuContext, r) +
        ((source_register - ARM_REG_R0) * 4));
  }
  else if (source_register >= ARM_REG_R8 && source_register <= ARM_REG_R12)
  {
    gum_thumb_writer_put_ldr_reg_reg_offset (cw, target_register, ARM_REG_R10,
        G_STRUCT_OFFSET (GumCpuContext, r8) +
        ((source_register - ARM_REG_R8) * 4));
  }
  else if (source_register == ARM_REG_LR)
  {
    gum_thumb_writer_put_ldr_reg_reg_offset (cw, target_register, ARM_REG_R10,
        G_STRUCT_OFFSET (GumCpuContext, lr));
  }
  else if (source_register == ARM_REG_SP)
  {
    gum_thumb_writer_put_ldr_reg_reg_offset (cw, target_register, ARM_REG_R10,
        G_STRUCT_OFFSET (GumCpuContext, sp));
  }
  else if (source_register == ARM_REG_PC)
  {
    gum_thumb_writer_put_ldr_reg_address (cw, target_register,
        GUM_ADDRESS (gc->instruction->start + 4));
  }
  else
  {
    g_assert_not_reached ();
  }
}

static GumExecBlock *
gum_exec_block_new (GumExecCtx * ctx,
                    gpointer real_address)
{
  GumExecBlock * block;
  GumStalker * stalker = ctx->stalker;
  GumCodeSlab * code_slab = ctx->code_slab;
  GumDataSlab * data_slab = ctx->data_slab;
  gsize code_available;

  code_available = gum_slab_available (&code_slab->slab);
  if (code_available <
      GUM_TRAMPOLINE_SIZE + GUM_EXEC_BLOCK_MIN_CAPACITY)
  {
    GumAddressSpec data_spec;

    code_slab = gum_exec_ctx_add_code_slab (ctx, gum_code_slab_new (ctx));

    gum_exec_ctx_compute_data_address_spec (ctx, data_slab->slab.size,
        &data_spec);
    if (!gum_address_spec_is_satisfied_by (&data_spec,
            gum_slab_start (&data_slab->slab)))
    {
      data_slab = gum_exec_ctx_add_data_slab (ctx, gum_data_slab_new (ctx));
    }

    gum_exec_ctx_ensure_inline_helpers_reachable (ctx);

    code_available = gum_slab_available (&code_slab->slab);
  }

  block = gum_slab_try_reserve (&data_slab->slab, sizeof (GumExecBlock));
  if (block == NULL)
  {
    data_slab = gum_exec_ctx_add_data_slab (ctx, gum_data_slab_new (ctx));
    block = gum_slab_reserve (&data_slab->slab, sizeof (GumExecBlock));
  }

  /*
   * Instrumented ARM code needs to be 4 byte aligned. We will make all code
   * blocks (both ARM and Thumb) 4 byte aligned for simplicity.
   */
  gum_slab_align_cursor (&code_slab->slab, 4);
  gum_stalker_thaw (stalker, gum_slab_cursor (&code_slab->slab),
      gum_slab_available (&code_slab->slab));
  gum_slab_reserve (&code_slab->slab, GUM_TRAMPOLINE_SIZE);

  block->next = ctx->block_list;
  ctx->block_list = block;

  block->ctx = ctx;
  block->code_slab = code_slab;

  if (gum_is_thumb (real_address))
  {
    block->flags |= GUM_EXEC_BLOCK_THUMB;
    block->real_start = gum_strip_thumb_bit (real_address);
  }
  else
  {
    block->real_start = real_address;
  }

  block->code_start = gum_slab_cursor (&code_slab->slab);

  gum_exec_block_write_trampoline (block);

  gum_exec_block_begin_slow_code (block);

  return block;
}

static void
gum_exec_block_write_trampoline (GumExecBlock * block)
{
  GumExecCtx * ctx = block->ctx;
  guint8 * trampoline = gum_exec_block_get_trampoline (block);
  guint32 stub = GPOINTER_TO_SIZE (
      gum_exec_block_encode_instruction_pointer (block, trampoline));

  if ((block->flags & GUM_EXEC_BLOCK_THUMB) != 0)
  {
    GumThumbWriter * cw = &ctx->thumb_writer;

    gum_thumb_writer_reset (cw, trampoline);

    gum_thumb_writer_put_nop (cw);
    gum_thumb_writer_put_push_regs (cw, 2, ARM_REG_R0, ARM_REG_LR);
    gum_thumb_writer_put_bl_imm (cw,
        GUM_ADDRESS (block->code_slab->thumb_invalidator));
    gum_thumb_writer_put_bytes (cw, (guint8 *) &block, sizeof (GumExecBlock *));
    while (gum_thumb_writer_offset (cw) != GUM_INVALIDATE_STUB_SIZE)
      gum_thumb_writer_put_nop (cw);

    gum_thumb_writer_put_instruction_wide (cw, 0xf8df, 0xf000);
    gum_thumb_writer_put_bytes (cw, (guint8 *) &stub, sizeof (stub));

    gum_thumb_writer_flush (cw);
    g_assert (gum_thumb_writer_offset (cw) == GUM_TRAMPOLINE_SIZE);
  }
  else
  {
    GumArmWriter * cw = &ctx->arm_writer;

    gum_arm_writer_reset (cw, trampoline);

    gum_exec_block_write_arm_invalidate_stub (block, cw);

    gum_arm_writer_put_instruction (cw, 0xe51ff004); /* ldr pc, [pc, #-4] */
    gum_arm_writer_put_bytes (cw, (guint8 *) &stub, sizeof (stub));

    gum_arm_writer_flush (cw);
    g_assert (gum_arm_writer_offset (cw) == GUM_TRAMPOLINE_SIZE);
  }
}

static void
gum_exec_block_begin_slow_code (GumExecBlock * block)
{
  GumExecCtx * ctx = block->ctx;
  GumSlowSlab * slow_slab = ctx->slow_slab;
  gsize slow_available;

  slow_available = gum_slab_available (&slow_slab->slab);
  if (slow_available < GUM_EXEC_BLOCK_MIN_SLOW_CAPACITY)
  {
    slow_slab = gum_exec_ctx_add_slow_slab (ctx, gum_slow_slab_new (ctx));
    slow_available = gum_slab_available (&slow_slab->slab);
  }

  block->slow_slab = slow_slab;
  block->slow_start = gum_slab_cursor (&slow_slab->slab);
  block->slow_size = 0;

  gum_stalker_thaw (ctx->stalker, block->slow_start, slow_available);
}

static void
gum_exec_block_commit_slow_code (GumExecBlock * block)
{
  gum_slab_reserve (&block->slow_slab->slab, block->slow_size);
  gum_stalker_freeze (block->ctx->stalker, block->slow_start,
      block->slow_size);
}

static void
gum_exec_block_clear (GumExecBlock * block)
{
  gum_exec_block_release_callouts (block);

  block->storage_block = NULL;
}

static void
gum_exec_block_release_callouts (GumExecBlock * block)
{
  const GumCalloutEntry * entry;

  for (entry = block->last_callout; entry != NULL; entry = entry->next)
  {
    if (entry->data_destroy != NULL)
      entry->data_destroy (entry->data);
  }
  block->last_callout = NULL;
}

static void
gum_exec_block_commit (GumExecBlock * block)
{
  GumStalker * stalker = block->ctx->stalker;
  gsize snapshot_size;

  snapshot_size =
      gum_stalker_snapshot_space_needed_for (stalker, block->real_size);
  memcpy (gum_exec_block_get_snapshot_start (block), block->real_start,
      snapshot_size);

  block->capacity = block->code_size + snapshot_size;

  gum_slab_reserve (&block->code_slab->slab, block->capacity);

  gum_stalker_freeze (stalker, gum_exec_block_get_trampoline (block),
      GUM_TRAMPOLINE_SIZE + block->code_size);

  gum_exec_block_commit_slow_code (block);
}

static gboolean
gum_exec_block_matches_real_code (GumExecBlock * block)
{
  GumExecBlock * version = (block->storage_block != NULL)
      ? block->storage_block
      : block;

  return memcmp (version->real_start,
      gum_exec_block_get_snapshot_start (version), version->real_size) == 0;
}

static void
gum_exec_block_invalidate (GumExecBlock * block)
{
  block->invalidated = TRUE;
  gum_exec_block_update_patch_point (block);
}

static void
gum_exec_block_replace (GumExecBlock * block,
                        GumExecCtx * ctx)
{
  block->storage_block = gum_exec_ctx_compile_storage_block (ctx, block);
  block->invalidated = FALSE;
  gum_exec_block_update_patch_point (block);
}

static void
gum_exec_block_update_patch_point (GumExecBlock * block)
{
  gum_exec_block_route_entry (block,
      gum_exec_block_compute_entry_target (block));
}

static gconstpointer
gum_exec_block_compute_entry_target (GumExecBlock * block)
{
  if (block->invalidated)
    return gum_exec_block_get_trampoline (block);

  if (block->storage_block == NULL)
    return NULL;

  return block->storage_block->code_start;
}

static void
gum_exec_block_route_entry (GumExecBlock * block,
                            gconstpointer target)
{
  GumStalker * stalker = block->ctx->stalker;
  guint32 * veneer_literal = (guint32 *) block->code_start - 1;
  guint32 * entry = (guint32 *) block->code_start;
  guint32 entry_word;

  if ((block->flags & GUM_EXEC_BLOCK_THUMB) != 0)
  {
    guint16 body_head = GUINT16_FROM_LE (((guint16 *) block->code_start)[1]);

    entry_word = (body_head << 16) | ((target != NULL)
        ? GUM_THUMB_ENTRY_TO_VENEER
        : GUM_THUMB_ENTRY_NOP);
  }
  else
  {
    entry_word = (target != NULL)
        ? GUM_ARM_ENTRY_TO_VENEER
        : GUM_ARM_ENTRY_NOP;
  }

  gum_stalker_thaw (stalker, veneer_literal, 2 * sizeof (guint32));

  if (target != NULL)
  {
    g_atomic_int_set ((gint *) veneer_literal, GPOINTER_TO_SIZE (
        gum_exec_block_encode_instruction_pointer (block, (gpointer) target)));
  }
  g_atomic_int_set ((gint *) entry, GUINT32_TO_LE (entry_word));

  gum_stalker_freeze (stalker, veneer_literal, 2 * sizeof (guint32));
}

static guint8 *
gum_exec_block_get_trampoline (GumExecBlock * block)
{
  return block->code_start - GUM_TRAMPOLINE_SIZE;
}

static void
gum_exec_block_write_arm_invalidate_stub (GumExecBlock * block,
                                          GumArmWriter * cw)
{
  GumExecCtxFrame * frame = block->ctx->frame;
#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE
  const GumExecCtxSlot * slot = &_gum_stalker_exec_ctx_slot;

  if (slot->has_layout)
  {
    gum_exec_ctx_write_arm_load_frame_from_cell (
        &slot->cells[GUM_EXEC_CTX_CELL].layout, cw, ARM_REG_R3);
    gum_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_LR, ARM_REG_R3,
        G_STRUCT_OFFSET (GumExecCtxFrame, spill_lr));
    while (gum_arm_writer_offset (cw) != GUM_INVALIDATE_STUB_SIZE - 8)
      gum_arm_writer_put_nop (cw);
    gum_arm_writer_put_bl_imm (cw,
        GUM_ADDRESS (block->code_slab->arm_invalidator));
    gum_arm_writer_put_bytes (cw, (guint8 *) &block, sizeof (GumExecBlock *));
    return;
  }
#endif

  gum_arm_writer_put_instruction (cw, 0xe59f3008);
  gum_arm_writer_put_instruction (cw,
      0xe583e000 | G_STRUCT_OFFSET (GumExecCtxFrame, spill_lr));
  gum_arm_writer_put_bl_imm (cw,
      GUM_ADDRESS (block->code_slab->arm_invalidator));
  gum_arm_writer_put_bytes (cw, (guint8 *) &block, sizeof (GumExecBlock *));
  gum_arm_writer_put_bytes (cw, (guint8 *) &frame, sizeof (gpointer));
  while (gum_arm_writer_offset (cw) != GUM_INVALIDATE_STUB_SIZE)
    gum_arm_writer_put_nop (cw);
}

static gpointer
gum_exec_block_encode_instruction_pointer (const GumExecBlock * block,
                                           gpointer ptr)
{
  gpointer result = ptr;

  if ((block->flags & GUM_EXEC_BLOCK_THUMB) != 0)
    result = GSIZE_TO_POINTER (GPOINTER_TO_SIZE (result) | 1);

  return result;
}

static gpointer
gum_exec_block_get_snapshot_start (GumExecBlock * block)
{
  return block->code_start + block->code_size;
}

static void
gum_exec_ctx_backpatch_arm_branch_to_current (GumExecBlock * block,
                                              GumExecCtx * ctx,
                                              GumExecBlock * from,
                                              gpointer from_insn,
                                              gsize code_offset)
{
  gboolean just_unfollowed;
  gpointer target;

  just_unfollowed = block == NULL;
  if (just_unfollowed)
    return;

  if (!gum_exec_ctx_may_now_backpatch (ctx, block))
    return;

  target = block->code_start;
  gum_exec_ctx_query_block_switch_callback (ctx, block, block->real_start,
      from_insn, &target);

  gum_spinlock_acquire (&ctx->code_lock);
  gum_exec_ctx_write_link (ctx, from, code_offset, target);
  gum_exec_ctx_release_code_lock (ctx);

  if (ctx->observer)
  {
    GumBackpatch p;

    p.type = GUM_BACKPATCH_ARM;
    p.to = block->real_start;
    p.from = from->real_start;
    p.from_insn = from_insn;
    p.code_offset = code_offset;
    p.opened_prolog = GUM_PROLOG_CLOSED;

    gum_stalker_observer_notify_backpatch (ctx->observer, &p, sizeof (p));
  }
}

static void
gum_exec_ctx_backpatch_thumb_branch_to_current (GumExecBlock * block,
                                                GumExecCtx * ctx,
                                                GumExecBlock * from,
                                                gpointer from_insn,
                                                gsize code_offset)
{
  gboolean just_unfollowed;
  gpointer target;

  just_unfollowed = block == NULL;
  if (just_unfollowed)
    return;

  if (!gum_exec_ctx_may_now_backpatch (ctx, block))
    return;

  target = block->code_start;
  gum_exec_ctx_query_block_switch_callback (ctx, block, block->real_start,
      from_insn, &target);

  gum_spinlock_acquire (&ctx->code_lock);
  gum_exec_ctx_write_link (ctx, from, code_offset,
      gum_exec_block_encode_instruction_pointer (block, target));
  gum_exec_ctx_release_code_lock (ctx);

  if (ctx->observer)
  {
    GumBackpatch p;

    p.type = GUM_BACKPATCH_THUMB;
    p.to = block->real_start;
    p.from = from->real_start;
    p.from_insn = from_insn;
    p.code_offset = code_offset;
    p.opened_prolog = GUM_PROLOG_CLOSED;

    gum_stalker_observer_notify_backpatch (ctx->observer, &p, sizeof (p));
  }
}

static void
gum_exec_ctx_write_link (GumExecCtx * ctx,
                         GumExecBlock * from,
                         gsize code_offset,
                         gpointer target)
{
  guint32 * literal = (guint32 *) (from->code_start + code_offset);

  gum_stalker_thaw (ctx->stalker, literal, sizeof (guint32));
  g_atomic_int_set ((gint *) literal, GPOINTER_TO_SIZE (target));
  gum_stalker_freeze (ctx->stalker, literal, sizeof (guint32));
}

static void
gum_exec_block_virtualize_arm_branch_insn (GumExecBlock * block,
                                           const GumBranchTarget * target,
                                           arm_cc cc,
                                           GumWriteback * writeback,
                                           GumGeneratorContext * gc)
{
  GumExecCtx * ec = gc->ctx;
  GumArmWriter * cw = gc->arm_writer;
  gsize link_offset;

  gum_exec_block_write_arm_handle_not_taken (block, cc, gc);

  link_offset = gum_exec_block_write_arm_exit (block, gc);

  gc->arm_writer = gc->arm_slow_writer;

  gum_exec_block_arm_open_prolog (block, gc);

  gum_exec_block_write_arm_handle_excluded (block, target, FALSE, gc);
  gum_exec_block_write_arm_handle_kuser_helper (block, target, gc);
  gum_exec_block_write_arm_call_switch_block (block, target, gc);
  gum_exec_block_write_arm_pop_stack_frame (block, target, gc);

  if (ec->stalker->trust_threshold >= 0 &&
      target->type == GUM_TARGET_DIRECT_ADDRESS)
  {
    gum_exec_block_write_arm_backpatch_call (block, link_offset, gc);
  }

  gum_exec_block_write_arm_handle_writeback (block, writeback, gc);

  gum_exec_block_arm_close_prolog_and_resume (block, gc);

  gc->arm_writer = cw;
}

static void
gum_exec_block_virtualize_thumb_branch_insn (GumExecBlock * block,
                                             const GumBranchTarget * target,
                                             arm_cc cc,
                                             arm_reg cc_reg,
                                             GumWriteback * writeback,
                                             GumGeneratorContext * gc)
{
  GumExecCtx * ec = gc->ctx;
  GumThumbWriter * cw = gc->thumb_writer;
  gsize link_offset;

  gum_exec_block_write_thumb_handle_not_taken (block, cc, cc_reg, gc);

  link_offset = gum_exec_block_write_thumb_exit (block, gc);

  gc->thumb_writer = gc->thumb_slow_writer;

  gum_exec_block_thumb_open_prolog (block, gc);

  gum_exec_block_write_thumb_handle_excluded (block, target, FALSE, gc);
  gum_exec_block_write_thumb_handle_kuser_helper (block, target, gc);

  gum_exec_block_write_thumb_call_switch_block (block, target, gc);
  gum_exec_block_write_thumb_pop_stack_frame (block, target, gc);

  if (ec->stalker->trust_threshold >= 0 &&
      target->type == GUM_TARGET_DIRECT_ADDRESS)
  {
    gum_exec_block_write_thumb_backpatch_call (block, link_offset, gc);
  }

  gum_exec_block_write_thumb_handle_writeback (block, writeback, gc);

  gum_exec_block_thumb_close_prolog_and_resume (block, gc);

  gc->thumb_writer = cw;

  /*
   * We MUST do this last to account for IT blocks.
   * gum_thumb_relocator_skip_one() will complete the IT branch, so if we do
   * this early (like on ARM), then the end branch will be relocated into the
   * middle of the relocated branch.
   */
  gum_thumb_relocator_skip_one (gc->thumb_relocator);
}

static void
gum_exec_block_virtualize_arm_call_insn (GumExecBlock * block,
                                         const GumBranchTarget * target,
                                         arm_cc cc,
                                         GumGeneratorContext * gc)
{
  GumExecCtx * ec = gc->ctx;
  gpointer ret_real_address = gc->instruction->end;

  gum_exec_block_write_arm_handle_not_taken (block, cc, gc);

  gum_exec_block_arm_open_prolog (block, gc);

  if ((ec->sink_mask & GUM_EXEC) != 0)
    gum_exec_block_write_arm_exec_event_code (block, gc);

  if ((ec->sink_mask & GUM_CALL) != 0)
    gum_exec_block_write_arm_call_event_code (block, target, gc);

  gum_exec_block_write_arm_handle_excluded (block, target, TRUE, gc);
  gum_exec_block_write_arm_push_stack_frame (block, ret_real_address, gc);
  gum_exec_block_write_arm_call_switch_block (block, target, gc);

  gum_arm_writer_put_ldr_reg_address (gc->arm_writer, ARM_REG_R0,
      GUM_ADDRESS (ret_real_address));
  gum_generator_context_put_store_real_register (gc, ARM_REG_LR, ARM_REG_R0);

  gum_exec_block_arm_close_prolog_and_resume (block, gc);
}

static void
gum_exec_block_virtualize_thumb_call_insn (GumExecBlock * block,
                                           const GumBranchTarget * target,
                                           GumGeneratorContext * gc)
{
  GumExecCtx * ec = gc->ctx;
  gpointer ret_real_address = gc->instruction->end + 1;

  gum_exec_block_thumb_open_prolog (block, gc);

  if ((ec->sink_mask & GUM_EXEC) != 0)
    gum_exec_block_write_thumb_exec_event_code (block, gc);

  if ((ec->sink_mask & GUM_CALL) != 0)
    gum_exec_block_write_thumb_call_event_code (block, target, gc);

  gum_exec_block_write_thumb_handle_excluded (block, target, TRUE, gc);
  gum_exec_block_write_thumb_push_stack_frame (block, ret_real_address, gc);
  gum_exec_block_write_thumb_call_switch_block (block, target, gc);

  gum_thumb_writer_put_ldr_reg_address (gc->thumb_writer, ARM_REG_R0,
      GUM_ADDRESS (ret_real_address));
  gum_generator_context_put_store_real_register (gc, ARM_REG_LR, ARM_REG_R0);

  gum_exec_block_thumb_close_prolog_and_resume (block, gc);

  /*
   * We MUST do this last to account for IT blocks.
   * gum_thumb_relocator_skip_one() will complete the IT branch, so if we do
   * this early (like on ARM), then the end branch will be relocated into the
   * middle of the relocated branch.
   */
  gum_thumb_relocator_skip_one (gc->thumb_relocator);
}

static gboolean
gum_mask_has_all_scratch_regs (guint16 mask)
{
  guint i;

  for (i = 0; i != GUM_SCRATCH_REG_COUNT; i++)
  {
    arm_reg reg = gum_scratch_regs[i];

    if ((mask & (1 << (reg - ARM_REG_R0))) == 0)
      return FALSE;
  }

  return TRUE;
}

static void
gum_exec_block_virtualize_arm_ret_insn (GumExecBlock * block,
                                        const GumBranchTarget * target,
                                        arm_cc cc,
                                        gboolean pop,
                                        guint16 mask,
                                        GumGeneratorContext * gc)
{
  GumExecCtx * ec = gc->ctx;

  gum_exec_block_write_arm_handle_not_taken (block, cc, gc);

  gum_exec_block_arm_open_prolog (block, gc);

  if ((ec->sink_mask & GUM_EXEC) != 0)
    gum_exec_block_write_arm_exec_event_code (block, gc);

  gum_exec_block_write_arm_pop_stack_frame (block, target, gc);

  if ((ec->sink_mask & GUM_RET) != 0)
    gum_exec_block_write_arm_ret_event_code (block, target, gc);

  gum_exec_block_write_arm_call_switch_block (block, target, gc);

  if (pop)
  {
    const GumBranchIndirectRegOffset * tv = &target->value.indirect_reg_offset;

    g_assert (target->type == GUM_TARGET_INDIRECT_REG_OFFSET);

    gum_generator_context_put_pop_into_cpu_context (gc, tv->reg, mask,
        tv->write_back);
  }

  gum_exec_block_arm_close_prolog_and_resume (block, gc);

  gum_arm_relocator_skip_one (gc->arm_relocator);
}

static void
gum_exec_block_virtualize_thumb_ret_insn (GumExecBlock * block,
                                          const GumBranchTarget * target,
                                          gboolean pop,
                                          guint16 mask,
                                          GumGeneratorContext * gc)
{
  GumExecCtx * ec = gc->ctx;

  gum_exec_block_thumb_open_prolog (block, gc);

  if ((ec->sink_mask & GUM_EXEC) != 0)
    gum_exec_block_write_thumb_exec_event_code (block, gc);

  gum_exec_block_write_thumb_pop_stack_frame (block, target, gc);

  if ((ec->sink_mask & GUM_RET) != 0)
    gum_exec_block_write_thumb_ret_event_code (block, target, gc);

  gum_exec_block_write_thumb_call_switch_block (block, target, gc);

  if (pop)
  {
    const GumBranchIndirectRegOffset * tv = &target->value.indirect_reg_offset;

    g_assert (target->type == GUM_TARGET_INDIRECT_REG_OFFSET);

    gum_generator_context_put_pop_into_cpu_context (gc, tv->reg, mask, TRUE);
  }

  gum_exec_block_thumb_close_prolog_and_resume (block, gc);
}

static void
gum_exec_block_virtualize_arm_svc_insn (GumExecBlock * block,
                                        GumGeneratorContext * gc)
{
#if defined (HAVE_LINUX) && __ARM_ARCH >= 7
  GumExecCtx * ctx = gc->ctx;
  GumArmWriter * cw = gc->arm_writer;
  const cs_insn * insn = gc->instruction->ci;
  arm_cc cc = insn->detail->arm.cc;
  gconstpointer check_number = cw->code + 1;
  gconstpointer clone = cw->code + 2;
  gconstpointer done = cw->code + 3;

  if ((ctx->sink_mask & GUM_EXEC) != 0)
  {
    gum_exec_block_arm_open_prolog (block, gc);
    gum_exec_block_write_arm_exec_event_code (block, gc);
    gum_exec_block_arm_close_prolog (block, gc);
  }

  if (cc != ARM_CC_AL)
  {
    gum_arm_writer_put_b_cond_label (cw, cc, check_number);
    gum_arm_writer_put_b_label (cw, done);
    gum_arm_writer_put_label (cw, check_number);
  }

  gum_arm_writer_put_mov_reg_cpsr (cw, ARM_REG_R6);
  gum_arm_writer_put_cmp_reg_imm (cw, ARM_REG_R7, __NR_clone);
  gum_arm_writer_put_b_cond_label (cw, ARM_CC_EQ, clone);
  gum_arm_writer_put_ldr_reg_u32 (cw, ARM_REG_R3, __NR_clone3);
  gum_arm_writer_put_sub_reg_reg_reg (cw, ARM_REG_R3, ARM_REG_R7, ARM_REG_R3);
  gum_arm_writer_put_cmp_reg_imm (cw, ARM_REG_R3, 0);
  gum_arm_writer_put_b_cond_label (cw, ARM_CC_EQ, clone);

  gum_exec_ctx_write_arm_restore_svc_state (ctx, cw);
  gum_arm_writer_put_bytes (cw, insn->bytes, insn->size);
  gum_arm_writer_put_b_label (cw, done);

  gum_arm_writer_put_label (cw, clone);
  gum_exec_ctx_write_arm_restore_svc_state (ctx, cw);
  gum_arm_writer_put_bytes (cw, insn->bytes, insn->size);
  gum_exec_ctx_write_arm_leave_if_cloned_child (cw, gc->instruction->end);

  gum_arm_writer_put_label (cw, done);

  gum_arm_relocator_skip_one (gc->arm_relocator);
#else
  gum_exec_block_dont_virtualize_arm_insn (block, gc);

# ifdef HAVE_LINUX
  {
    GumArmWriter * cw = gc->arm_writer;
    GumExecCtx * ctx = gc->ctx;
    gconstpointer not_cloned_child = cw->code + 1;
    gconstpointer check_tid = cw->code + 2;

    gum_generator_context_release_user_data_reg (block, gc);

    /* Save the flags */
    gum_exec_ctx_write_arm_load_frame (ctx, cw, ARM_REG_R3);
    gum_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_R1, ARM_REG_R3,
        G_STRUCT_OFFSET (GumExecCtxFrame, spill_r1));
    gum_arm_writer_put_mov_reg_cpsr (cw, ARM_REG_R1);

    /* Check the SVC number */
    gum_arm_writer_put_cmp_reg_imm (cw, ARM_REG_R7, __NR_clone);
    gum_arm_writer_put_b_cond_label (cw, ARM_CC_EQ, check_tid);
    gum_arm_writer_put_ldr_reg_u32 (cw, ARM_REG_R3, __NR_clone3);
    gum_arm_writer_put_sub_reg_reg_reg (cw, ARM_REG_R3, ARM_REG_R7, ARM_REG_R3);
    gum_arm_writer_put_cmp_reg_imm (cw, ARM_REG_R3, 0);
    gum_arm_writer_put_b_cond_label (cw, ARM_CC_NE, not_cloned_child);

    /* Check the returned TID */
    gum_arm_writer_put_label (cw, check_tid);
    gum_arm_writer_put_cmp_reg_imm (cw, ARM_REG_R0, 0);
    gum_arm_writer_put_b_cond_label (cw, ARM_CC_NE, not_cloned_child);

    /* Restore the flags */
    gum_arm_writer_put_mov_cpsr_reg (cw, ARM_REG_R1);
    gum_exec_ctx_write_arm_load_frame (ctx, cw, ARM_REG_R3);
    gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R1, ARM_REG_R3,
        G_STRUCT_OFFSET (GumExecCtxFrame, spill_r1));
    gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R3,
        gum_scratch_shadow_offset (ARM_REG_R3));

    /* Vector to the original next instruction */
    gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_PC,
        GUM_ADDRESS (gc->instruction->end));

    gum_arm_writer_put_label (cw, not_cloned_child);

    /* Restore the flags */
    gum_arm_writer_put_mov_cpsr_reg (cw, ARM_REG_R1);
    gum_exec_ctx_write_arm_load_frame (ctx, cw, ARM_REG_R3);
    gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R1, ARM_REG_R3,
        G_STRUCT_OFFSET (GumExecCtxFrame, spill_r1));
    gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R3,
        gum_scratch_shadow_offset (ARM_REG_R3));
  }
# endif
#endif
}

static void
gum_exec_block_virtualize_thumb_svc_insn (GumExecBlock * block,
                                          GumGeneratorContext * gc)
{
#ifdef HAVE_LINUX
  GumExecCtx * ctx = gc->ctx;
  GumThumbWriter * cw = gc->thumb_writer;
  const cs_insn * insn = gc->instruction->ci;
  gconstpointer clone = cw->code + 1;
  gconstpointer done = cw->code + 2;

  if ((ctx->sink_mask & GUM_EXEC) != 0)
  {
    gum_exec_block_thumb_open_prolog (block, gc);
    gum_exec_block_write_thumb_exec_event_code (block, gc);
    gum_exec_block_thumb_close_prolog (block, gc);
  }

  gum_thumb_writer_put_mov_reg_cpsr (cw, ARM_REG_R6);
  gum_thumb_writer_put_cmp_reg_imm (cw, ARM_REG_R7, __NR_clone);
  gum_thumb_writer_put_b_cond_label (cw, ARM_CC_EQ, clone);
  gum_thumb_writer_put_subw_reg_reg_imm (cw, ARM_REG_R3, ARM_REG_R7,
      __NR_clone3);
  gum_thumb_writer_put_cbz_reg_label (cw, ARM_REG_R3, clone);

  gum_exec_ctx_write_thumb_restore_svc_state (ctx, cw);
  gum_thumb_writer_put_bytes (cw, insn->bytes, insn->size);
  gum_thumb_writer_put_b_label (cw, done);

  gum_thumb_writer_put_label (cw, clone);
  gum_exec_ctx_write_thumb_restore_svc_state (ctx, cw);
  gum_thumb_writer_put_bytes (cw, insn->bytes, insn->size);
  gum_thumb_writer_put_cbnz_reg_label (cw, ARM_REG_R0, done);
  gum_thumb_writer_put_ldr_reg_address (cw, ARM_REG_PC,
      GUM_ADDRESS (gc->instruction->end + 1));

  gum_thumb_writer_put_label (cw, done);

  gum_thumb_relocator_skip_one (gc->thumb_relocator);
#else
  gum_exec_block_dont_virtualize_thumb_insn (block, gc);
#endif
}

static void
gum_exec_block_write_arm_handle_kuser_helper (GumExecBlock * block,
                                              const GumBranchTarget * target,
                                              GumGeneratorContext * gc)
{
#ifdef HAVE_LINUX
  GumExecCtx * ctx = gc->ctx;
  GumArmWriter * cw = gc->arm_writer;
  gconstpointer not_kuh = cw->code + 1;
  GumBranchTarget ret_target;

  /*
   * The kuser_helper is a mechanism implemented by the Linux kernel to expose a
   * page of code into the user address space so that it can be used by glibc in
   * order to carry out a number of heavily architecture specific operations
   * without having to perform architecture detection of its own (see
   * https://www.kernel.org/doc/Documentation/arm/kernel_user_helpers.txt).
   *
   * When running in qemu-user (which is useful for running target code on the
   * bench, or simply testing when you don't have access to a target), since
   * qemu-user is emulating the ARM instructions on an alterative architecture
   * (likely x86_64) then the code page exposed by the host kernel will be of
   * the native architecture accordingly. Rather than attempting to emulate this
   * very machine specific code, QEMU instead detects when the application
   * attempts to execute one of these handlers (see the function do_kernel_trap
   * in https://github.com/qemu/qemu/blob/master/linux-user/arm/cpu_loop.c) and
   * performs the necessary emulation on behalf of the application. Thus it is
   * not possible to read the page at this address and retrieve ARM code to be
   * instrumented.
   *
   * Rather than attempt to detect the target on which we are running, as it is
   * vanishingly unlikely that a user will care to stalk this platform specific
   * code we simply execute it outside of the Stalker engine, similar to the way
   * in which an excluded range is handled.
   */

  /*
   * If the branch target is deterministic (e.g. not based on register
   * contents), we can perform the check during instrumentation rather than at
   * runtime and omit this code if we can determine we will not enter a
   * kuser_helper.
   */
  if (target->type == GUM_TARGET_DIRECT_ADDRESS)
  {
    if (!gum_is_kuser_helper (target->value.direct_address.address))
      return;
  }

  if (target->type != GUM_TARGET_DIRECT_ADDRESS)
  {
    gum_exec_ctx_write_arm_mov_branch_target (gc->ctx, target, ARM_REG_R0,
        gc);
    gum_arm_writer_put_call_address_with_arguments (cw,
        GUM_ADDRESS (gum_is_kuser_helper), 1,
        GUM_ARG_REGISTER, ARM_REG_R0);
    gum_arm_writer_put_cmp_reg_imm (cw, ARM_REG_R0, 0);
    gum_arm_writer_put_b_cond_label (cw, ARM_CC_EQ, not_kuh);
  }

  gum_exec_ctx_write_arm_mov_branch_target (gc->ctx, target, ARM_REG_R0, gc);
  gum_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_R0, ARM_REG_R10,
      GUM_FRAME_OFFSET_FROM_CPU_CONTEXT +
      G_STRUCT_OFFSET (GumExecCtxFrame, kuh_target));
  gum_generator_context_put_load_real_register (gc, ARM_REG_R0, ARM_REG_LR);
  gum_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_R0, ARM_REG_R10,
      GUM_FRAME_OFFSET_FROM_CPU_CONTEXT +
      G_STRUCT_OFFSET (GumExecCtxFrame, spill_lr));

  gum_exec_block_arm_close_prolog (block, gc);

  /*
   * Unlike an excluded range, where the function is executed by a call
   * instruction. It is quite common for kuser_helpers to instead be executed by
   * the following instruction sequence.
   *
   * mvn r0, #0xf000
   * sub pc, r0, #0x1f
   *
   * This is effectively a tail call within a thunk function. But as we can see
   * when we vector to the kuser_helper we actually find a branch instruction
   * and not a call and hence were we to simply emit it, then we would not be
   * able to return to the Stalker engine after it has completed in order to
   * continue stalking. We must therefore emit a call instead.
   *
   * Note, however that per the documentation at kernel.org, the helpers are in
   * fact functions and so we can simply call and they will return control back
   * to the address contained in LR. One last thing to note here, is that we
   * store and restore the application LR value either side of our call so that
   * we can preserve it. This does have the effect of changing the normal
   * application stack pointer during the duration of the call, but the
   * documentation states that all of the input and output make use of registers
   * rather than the stack.
   */
  gum_exec_ctx_write_arm_load_frame (ctx, cw, ARM_REG_LR);
  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_LR, ARM_REG_LR,
      G_STRUCT_OFFSET (GumExecCtxFrame, kuh_target));
  gum_arm_writer_put_call_reg (cw, ARM_REG_LR);
  gum_exec_ctx_write_arm_load_frame (ctx, cw, ARM_REG_LR);
  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_LR, ARM_REG_LR,
      G_STRUCT_OFFSET (GumExecCtxFrame, spill_lr));

  gum_exec_block_arm_open_prolog (block, gc);

  ret_target.type = GUM_TARGET_DIRECT_REG_OFFSET;
  ret_target.value.direct_reg_offset.reg = ARM_REG_LR;
  ret_target.value.direct_reg_offset.offset = 0;
  ret_target.value.direct_reg_offset.mode = GUM_ARM_MODE_AUTO;

  /*
   * We pop the stack frame here since the actual kuser_helper will have been
   * called by a thunk which looks like this:
   *
   * thunk_EXT_FUN_ffff0fe0:
   *     mvn r0, #0xf000
   *     sub pc => SUB_ffff0fe0, r0, #0x1f
   *
   * This will result in the stack frame being pushed for the call to this
   * thunk. Since this performs a tail call, and we don't stalk the actual
   * helper, we don't instrument the eventual return instruction and hence
   * include the stack pop at that point. We therefore pop the stack here
   * to make things line up.
   */
  gum_exec_block_write_arm_pop_stack_frame (block, &ret_target, gc);
  gum_exec_block_write_arm_call_switch_block (block, &ret_target, gc);
  gum_exec_block_arm_close_prolog_and_resume (block, gc);

  gum_arm_writer_put_breakpoint (cw);

  /*
   * This label is only required if we weren't able to determine at
   * instrumentation time whether the target was a kuser_helper. If we could
   * then we either emit the handler if it is, or do nothing if not.
   */
  if (target->type != GUM_TARGET_DIRECT_ADDRESS)
    gum_arm_writer_put_label (cw, not_kuh);
#endif
}

static void
gum_exec_block_write_thumb_handle_kuser_helper (GumExecBlock * block,
                                                const GumBranchTarget * target,
                                                GumGeneratorContext * gc)
{
#ifdef HAVE_LINUX
  GumExecCtx * ctx = gc->ctx;
  GumThumbWriter * cw = gc->thumb_writer;
  gconstpointer kuh = cw->code + 1;
  gconstpointer not_kuh = cw->code + 2;
  GumBranchTarget ret_target;

  if (target->type == GUM_TARGET_DIRECT_ADDRESS)
  {
    if (!gum_is_kuser_helper (target->value.direct_address.address))
      return;
  }

  if (target->type != GUM_TARGET_DIRECT_ADDRESS)
  {
    gum_exec_ctx_write_thumb_mov_branch_target (gc->ctx,
        target, ARM_REG_R0, gc);
    gum_thumb_writer_put_call_address_with_arguments (cw,
        GUM_ADDRESS (gum_is_kuser_helper), 1,
        GUM_ARG_REGISTER, ARM_REG_R0);
    gum_thumb_writer_put_cbnz_reg_label (cw, ARM_REG_R0, kuh);
    gum_thumb_writer_put_b_label (cw, not_kuh);
    gum_thumb_writer_put_label (cw, kuh);
  }

  gum_exec_ctx_write_thumb_mov_branch_target (gc->ctx, target, ARM_REG_R0,
      gc);
  gum_thumb_writer_put_str_reg_reg_offset (cw, ARM_REG_R0, ARM_REG_R10,
      GUM_FRAME_OFFSET_FROM_CPU_CONTEXT +
      G_STRUCT_OFFSET (GumExecCtxFrame, kuh_target));
  gum_generator_context_put_load_real_register (gc, ARM_REG_R0, ARM_REG_LR);
  gum_thumb_writer_put_str_reg_reg_offset (cw, ARM_REG_R0, ARM_REG_R10,
      GUM_FRAME_OFFSET_FROM_CPU_CONTEXT +
      G_STRUCT_OFFSET (GumExecCtxFrame, spill_lr));

  gum_exec_block_thumb_close_prolog (block, gc);

  gum_exec_ctx_write_thumb_load_frame (ctx, cw, ARM_REG_LR);
  gum_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_LR, ARM_REG_LR,
      G_STRUCT_OFFSET (GumExecCtxFrame, kuh_target));
  gum_thumb_writer_put_blx_reg (cw, ARM_REG_LR);
  gum_exec_ctx_write_thumb_load_frame (ctx, cw, ARM_REG_LR);
  gum_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_LR, ARM_REG_LR,
      G_STRUCT_OFFSET (GumExecCtxFrame, spill_lr));

  gum_exec_block_thumb_open_prolog (block, gc);

  ret_target.type = GUM_TARGET_DIRECT_REG_OFFSET;
  ret_target.value.direct_reg_offset.reg = ARM_REG_LR;
  ret_target.value.direct_reg_offset.offset = 0;
  ret_target.value.direct_reg_offset.mode = GUM_ARM_MODE_AUTO;

  gum_exec_block_write_thumb_pop_stack_frame (block, &ret_target, gc);
  gum_exec_block_write_thumb_call_switch_block (block, &ret_target,
      gc);
  gum_exec_block_thumb_close_prolog_and_resume (block, gc);

  gum_thumb_writer_put_breakpoint (cw);

  if (target->type != GUM_TARGET_DIRECT_ADDRESS)
    gum_thumb_writer_put_label (cw, not_kuh);
#endif
}

static void
gum_exec_block_write_arm_call_switch_block (GumExecBlock * block,
                                            const GumBranchTarget * target,
                                            GumGeneratorContext * gc)
{
  gum_exec_ctx_write_arm_mov_branch_target (gc->ctx, target, ARM_REG_R2, gc);
  gum_exec_ctx_write_arm_load_ctx (gc->arm_writer, ARM_REG_R0);
  gum_arm_writer_put_call_address_with_arguments (gc->arm_writer,
      GUM_ADDRESS (gum_exec_ctx_switch_block), 4,
      GUM_ARG_REGISTER, ARM_REG_R0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_REGISTER, ARM_REG_R2,
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));
}

static void
gum_exec_block_write_thumb_call_switch_block (GumExecBlock * block,
                                              const GumBranchTarget * target,
                                              GumGeneratorContext * gc)
{
  gum_exec_ctx_write_thumb_mov_branch_target (gc->ctx, target, ARM_REG_R2,
      gc);
  gum_exec_ctx_write_thumb_load_ctx (gc->thumb_writer, ARM_REG_R0);
  gum_thumb_writer_put_call_address_with_arguments (gc->thumb_writer,
      GUM_ADDRESS (gum_exec_ctx_switch_block), 4,
      GUM_ARG_REGISTER, ARM_REG_R0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_REGISTER, ARM_REG_R2,
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start) + 1);
}

static void
gum_exec_block_dont_virtualize_arm_insn (GumExecBlock * block,
                                         GumGeneratorContext * gc)
{
  GumExecCtx * ec = gc->ctx;
  gboolean pre_written;

  if ((ec->sink_mask & GUM_EXEC) != 0)
  {
    gum_exec_block_arm_open_prolog (block, gc);
    gum_exec_block_write_arm_exec_event_code (block, gc);
    gum_exec_block_arm_close_prolog (block, gc);
  }

  pre_written = gum_instruction_pre_write_through (block, gc);

  gum_arm_relocator_write_all (gc->arm_relocator);

  if (!pre_written)
    gum_generator_context_write_through_insn (block, gc);
}

static void
gum_exec_block_dont_virtualize_thumb_insn (GumExecBlock * block,
                                           GumGeneratorContext * gc)
{
  GumExecCtx * ec = gc->ctx;
  gboolean pre_written;

  if ((ec->sink_mask & GUM_EXEC) != 0)
  {
    gum_exec_block_thumb_open_prolog (block, gc);
    gum_exec_block_write_thumb_exec_event_code (block, gc);
    gum_exec_block_thumb_close_prolog (block, gc);
  }

  pre_written = gum_instruction_pre_write_through (block, gc);

  gum_thumb_relocator_write_all (gc->thumb_relocator);

  if (!pre_written)
    gum_generator_context_write_through_insn (block, gc);
}

static void
gum_exec_block_write_arm_handle_excluded (GumExecBlock * block,
                                          const GumBranchTarget * target,
                                          gboolean call,
                                          GumGeneratorContext * gc)
{
  GumArmWriter * cw = gc->arm_writer;
  gconstpointer not_excluded = cw->code + 1;
  GumCheckExcludedFunc check;

  if (call)
    check = gum_stalker_is_call_excluding;
  else
    check = gum_stalker_is_branch_excluding;

  /*
   * If the branch target is deterministic (e.g. not based on register
   * contents). We can perform the check during instrumentation rather than at
   * runtime and omit this code if we can determine we will not enter an
   * excluded range.
   */
  if (target->type == GUM_TARGET_DIRECT_ADDRESS)
  {
    if (!check (gc->ctx, target->value.direct_address.address))
    {
      gum_arm_relocator_skip_one (gc->arm_relocator);
      return;
    }
  }

  if (target->type != GUM_TARGET_DIRECT_ADDRESS)
  {
    gum_exec_ctx_write_arm_mov_branch_target (gc->ctx, target, ARM_REG_R1,
        gc);
    gum_exec_ctx_write_arm_load_ctx (cw, ARM_REG_R0);
    gum_arm_writer_put_call_address_with_arguments (cw,
        GUM_ADDRESS (check), 2,
        GUM_ARG_REGISTER, ARM_REG_R0,
        GUM_ARG_REGISTER, ARM_REG_R1);
    gum_arm_writer_put_cmp_reg_imm (cw, ARM_REG_R0, 0);
    gum_arm_writer_put_b_cond_label (cw, ARM_CC_EQ, not_excluded);
  }

  if (call)
  {
    gum_exec_ctx_write_arm_load_ctx (cw, ARM_REG_R0);
    gum_arm_writer_put_call_address_with_arguments (cw,
        GUM_ADDRESS (gum_exec_ctx_begin_call), 2,
        GUM_ARG_REGISTER, ARM_REG_R0,
        GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->end));
  }

  gum_exec_block_arm_close_prolog (block, gc);

  /* Emit the original instruction (relocated) */
  gum_arm_relocator_write_one (gc->arm_relocator);

#ifdef GUM_HAVE_UNWIND_PC_TRANSLATION
  if (call)
  {
    gum_metal_hash_table_insert (gc->ctx->excluded_calls, cw->code,
        gc->instruction->end);
  }
#endif

  if (call)
    gum_exec_ctx_write_arm_sync_shadow_from_live_regs (gc->ctx, cw);

  gum_exec_block_arm_open_prolog (block, gc);

  if (call)
  {
    gum_exec_ctx_write_arm_load_ctx (cw, ARM_REG_R0);
    gum_arm_writer_put_call_address_with_arguments (cw,
        GUM_ADDRESS (gum_exec_ctx_end_call), 1,
        GUM_ARG_REGISTER, ARM_REG_R0);
  }

  gum_exec_block_write_arm_handle_continue (block, gc);

  if (target->type != GUM_TARGET_DIRECT_ADDRESS)
    gum_arm_writer_put_label (cw, not_excluded);
}

static void
gum_exec_block_write_thumb_handle_excluded (GumExecBlock * block,
                                            const GumBranchTarget * target,
                                            gboolean call,
                                            GumGeneratorContext * gc)
{
  GumThumbWriter * cw = gc->thumb_writer;
  gsize unique_id = GPOINTER_TO_SIZE (cw->code) << 1;
  gconstpointer is_excluded = GSIZE_TO_POINTER (unique_id | 1);
  gconstpointer not_excluded = GSIZE_TO_POINTER (unique_id | 0);
  GumCheckExcludedFunc check;

  if (call)
    check = gum_stalker_is_call_excluding;
  else
    check = gum_stalker_is_branch_excluding;

  if (target->type == GUM_TARGET_DIRECT_ADDRESS)
  {
    if (!check (gc->ctx, target->value.direct_address.address))
      return;
  }

  if (target->type != GUM_TARGET_DIRECT_ADDRESS)
  {
    gum_exec_ctx_write_thumb_mov_branch_target (gc->ctx, target, ARM_REG_R1,
        gc);
    gum_exec_ctx_write_thumb_load_ctx (cw, ARM_REG_R0);
    gum_thumb_writer_put_call_address_with_arguments (cw,
        GUM_ADDRESS (check), 2,
        GUM_ARG_REGISTER, ARM_REG_R0,
        GUM_ARG_REGISTER, ARM_REG_R1);
    gum_thumb_writer_put_cbnz_reg_label (cw, ARM_REG_R0, is_excluded);
    gum_thumb_writer_put_b_label (cw, not_excluded);
    gum_thumb_writer_put_label (cw, is_excluded);
  }

  if (call)
  {
    gum_exec_ctx_write_thumb_load_ctx (cw, ARM_REG_R0);
    gum_thumb_writer_put_call_address_with_arguments (cw,
        GUM_ADDRESS (gum_exec_ctx_begin_call), 2,
        GUM_ARG_REGISTER, ARM_REG_R0,
        GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->end + 1));
  }

  gum_exec_block_thumb_close_prolog (block, gc);

  gum_thumb_relocator_copy_one (gc->thumb_relocator);

#ifdef GUM_HAVE_UNWIND_PC_TRANSLATION
  if (call)
  {
    gum_metal_hash_table_insert (gc->ctx->excluded_calls, cw->code,
        gc->instruction->end);
  }
#endif

  if (call)
    gum_exec_ctx_write_thumb_sync_shadow_from_live_regs (gc->ctx, cw);

  gum_exec_block_thumb_open_prolog (block, gc);

  if (call)
  {
    gum_exec_ctx_write_thumb_load_ctx (cw, ARM_REG_R0);
    gum_thumb_writer_put_call_address_with_arguments (cw,
        GUM_ADDRESS (gum_exec_ctx_end_call), 1,
        GUM_ARG_REGISTER, ARM_REG_R0);
  }

  gum_exec_block_write_thumb_handle_continue (block, gc);

  if (target->type != GUM_TARGET_DIRECT_ADDRESS)
    gum_thumb_writer_put_label (cw, not_excluded);
}

static void
gum_exec_block_write_arm_handle_not_taken (GumExecBlock * block,
                                           arm_cc cc,
                                           GumGeneratorContext * gc)
{
  GumExecCtx * ec = gc->ctx;
  GumArmWriter * cw = gc->arm_writer;
  gconstpointer taken = cw->code + 1;
  gsize link_offset;

  /*
   * Many ARM instructions can be conditionally executed based upon the state of
   * register flags. If our instruction is not always executed (ARM_CC_AL), we
   * emit a branch with the same condition code as the original instruction to
   * bypass the continuation handler.
   */

  if (cc == ARM_CC_AL)
    return;

  gum_arm_writer_put_b_cond_label (cw, cc, taken);

  /*
   * If the branch is not taken on account that the instruction is conditionally
   * executed, then emit any necessary events and continue execution by
   * instrumenting and vectoring to the block immediately after the conditional
   * instruction.
   */

  link_offset = gum_exec_block_write_arm_exit (block, gc);

  gc->arm_writer = gc->arm_slow_writer;

  gum_exec_block_arm_open_prolog (block, gc);

  gum_exec_ctx_write_arm_load_ctx (gc->arm_writer, ARM_REG_R0);
  gum_arm_writer_put_call_address_with_arguments (gc->arm_writer,
      GUM_ADDRESS (gum_exec_ctx_switch_block), 4,
      GUM_ARG_REGISTER, ARM_REG_R0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->end),
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));

  if (ec->stalker->trust_threshold >= 0)
    gum_exec_block_write_arm_backpatch_call (block, link_offset, gc);

  gum_exec_block_arm_close_prolog_and_resume (block, gc);

  gc->arm_writer = cw;

  gum_arm_writer_put_label (cw, taken);
}

static void
gum_exec_block_write_thumb_handle_not_taken (GumExecBlock * block,
                                             arm_cc cc,
                                             arm_reg cc_reg,
                                             GumGeneratorContext * gc)
{
  GumExecCtx * ec = gc->ctx;
  GumThumbWriter * cw = gc->thumb_writer;
  gconstpointer cb_not_taken = cw->code + 1;
  gconstpointer taken = cw->code + 2;
  gsize link_offset;

  if (cc_reg != ARM_REG_INVALID)
  {
    if (cc == ARM_CC_EQ)
      gum_thumb_writer_put_cbnz_reg_label (cw, cc_reg, cb_not_taken);
    else if (cc == ARM_CC_NE)
      gum_thumb_writer_put_cbz_reg_label (cw, cc_reg, cb_not_taken);
    else
      g_assert_not_reached ();

    gum_thumb_writer_put_b_label_wide (cw, taken);

    gum_thumb_writer_put_label (cw, cb_not_taken);
  }
  else if (cc != ARM_CC_AL)
  {
    gum_thumb_writer_put_b_cond_label_wide (cw, cc, taken);
  }

  if (cc == ARM_CC_AL)
    return;

  link_offset = gum_exec_block_write_thumb_exit (block, gc);

  gc->thumb_writer = gc->thumb_slow_writer;

  gum_exec_block_thumb_open_prolog (block, gc);

  gum_exec_ctx_write_thumb_load_ctx (gc->thumb_writer, ARM_REG_R0);
  gum_thumb_writer_put_call_address_with_arguments (gc->thumb_writer,
      GUM_ADDRESS (gum_exec_ctx_switch_block), 4,
      GUM_ARG_REGISTER, ARM_REG_R0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->end + 1),
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start + 1));

  if (ec->stalker->trust_threshold >= 0)
    gum_exec_block_write_thumb_backpatch_call (block, link_offset, gc);

  gum_exec_block_thumb_close_prolog_and_resume (block, gc);

  gc->thumb_writer = cw;

  gum_thumb_writer_put_label (cw, taken);
}

static gsize
gum_exec_block_write_arm_exit (GumExecBlock * block,
                               GumGeneratorContext * gc)
{
  if ((gc->ctx->sink_mask & GUM_EXEC) != 0 &&
      (block->flags & GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS) == 0)
  {
    gum_exec_block_arm_open_prolog (block, gc);
    gum_exec_block_write_arm_exec_event_code (block, gc);
    gum_exec_block_arm_close_prolog (block, gc);
  }
  else
  {
    gum_generator_context_release_user_data_reg (block, gc);
  }

  return gum_exec_block_write_arm_link_site (block, gc);
}

static gsize
gum_exec_block_write_thumb_exit (GumExecBlock * block,
                                 GumGeneratorContext * gc)
{
  if ((gc->ctx->sink_mask & GUM_EXEC) != 0 &&
      (block->flags & GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS) == 0)
  {
    gum_exec_block_thumb_open_prolog (block, gc);
    gum_exec_block_write_thumb_exec_event_code (block, gc);
    gum_exec_block_thumb_close_prolog (block, gc);
  }
  else
  {
    gum_generator_context_release_user_data_reg (block, gc);
  }

  return gum_exec_block_write_thumb_link_site (block, gc);
}

static gsize
gum_exec_block_write_arm_link_site (GumExecBlock * block,
                                    GumGeneratorContext * gc)
{
  GumArmWriter * cw = gc->arm_writer;
  guint32 slow_code = gc->arm_slow_writer->pc;
  gsize link_offset;

  gum_arm_writer_commit_literals (cw);

  gum_arm_writer_put_instruction (cw, 0xe51ff004); /* ldr pc, [pc, #-4] */
  link_offset = cw->pc - GUM_ADDRESS (block->code_start);
  gum_arm_writer_put_bytes (cw, (const guint8 *) &slow_code,
      sizeof (slow_code));

  return link_offset;
}

static gsize
gum_exec_block_write_thumb_link_site (GumExecBlock * block,
                                      GumGeneratorContext * gc)
{
  GumThumbWriter * cw = gc->thumb_writer;
  guint32 slow_code = gc->thumb_slow_writer->pc | 1;
  gsize link_offset;

  gum_thumb_writer_commit_literals (cw);

  if (cw->pc % 4 != 0)
    gum_thumb_writer_put_nop (cw);
  gum_thumb_writer_put_instruction_wide (cw, 0xf8df, 0xf000); /* ldr pc, [pc] */
  link_offset = cw->pc - GUM_ADDRESS (block->code_start);
  gum_thumb_writer_put_bytes (cw, (const guint8 *) &slow_code,
      sizeof (slow_code));

  return link_offset;
}

static void
gum_exec_block_write_arm_backpatch_call (GumExecBlock * block,
                                         gsize link_offset,
                                         GumGeneratorContext * gc)
{
  GumArmWriter * cw = gc->arm_writer;

  gum_exec_ctx_write_arm_load_ctx (cw, ARM_REG_R4);
  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R5, ARM_REG_R4,
      G_STRUCT_OFFSET (GumExecCtx, current_block));

  gum_arm_writer_put_call_address_with_arguments (cw,
      GUM_ADDRESS (gum_exec_ctx_backpatch_arm_branch_to_current), 5,
      GUM_ARG_REGISTER, ARM_REG_R5,
      GUM_ARG_REGISTER, ARM_REG_R4,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start),
      GUM_ARG_ADDRESS, GUM_ADDRESS (link_offset));
}

static void
gum_exec_block_write_thumb_backpatch_call (GumExecBlock * block,
                                           gsize link_offset,
                                           GumGeneratorContext * gc)
{
  GumThumbWriter * cw = gc->thumb_writer;

  gum_exec_ctx_write_thumb_load_ctx (cw, ARM_REG_R4);
  gum_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R5, ARM_REG_R4,
      G_STRUCT_OFFSET (GumExecCtx, current_block));

  gum_thumb_writer_put_call_address_with_arguments (cw,
      GUM_ADDRESS (gum_exec_ctx_backpatch_thumb_branch_to_current), 5,
      GUM_ARG_REGISTER, ARM_REG_R5,
      GUM_ARG_REGISTER, ARM_REG_R4,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start),
      GUM_ARG_ADDRESS, GUM_ADDRESS (link_offset));
}

static void
gum_exec_block_write_arm_handle_continue (GumExecBlock * block,
                                          GumGeneratorContext * gc)
{
  /*
   * Use the address of the end of the current instruction as the address of the
   * next block to execute. This is the case after handling a call instruction
   * to an excluded range whereby upon return you want to continue with the next
   * instruction, or when a conditional instruction is not executed resulting in
   * a branch not being taken. Instrument the block and then vector to it.
   */

  gum_exec_ctx_write_arm_load_ctx (gc->arm_writer, ARM_REG_R0);
  gum_arm_writer_put_call_address_with_arguments (gc->arm_writer,
      GUM_ADDRESS (gum_exec_ctx_switch_block), 4,
      GUM_ARG_REGISTER, ARM_REG_R0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->end),
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));

  gum_exec_block_arm_close_prolog_and_resume (block, gc);
}

static void
gum_exec_block_write_thumb_handle_continue (GumExecBlock * block,
                                            GumGeneratorContext * gc)
{
  gum_exec_ctx_write_thumb_load_ctx (gc->thumb_writer, ARM_REG_R0);
  gum_thumb_writer_put_call_address_with_arguments (gc->thumb_writer,
      GUM_ADDRESS (gum_exec_ctx_switch_block), 4,
      GUM_ARG_REGISTER, ARM_REG_R0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->end + 1),
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start + 1));

  gum_exec_block_thumb_close_prolog_and_resume (block, gc);
}

static void
gum_exec_block_write_arm_handle_writeback (GumExecBlock * block,
                                           const GumWriteback * writeback,
                                           GumGeneratorContext * gc)
{
  GumArmWriter * cw = gc->arm_writer;
  gssize offset;

  if (writeback->target == ARM_REG_INVALID)
    return;

  offset = writeback->offset;
  gum_generator_context_put_load_real_register (gc, ARM_REG_R0,
      writeback->target);
  if (offset >= 0)
    gum_arm_writer_put_add_reg_u32 (cw, ARM_REG_R0, offset);
  else
    gum_arm_writer_put_sub_reg_u32 (cw, ARM_REG_R0, -offset);
  gum_generator_context_put_store_real_register (gc, writeback->target,
      ARM_REG_R0);
}

static void
gum_exec_block_write_thumb_handle_writeback (GumExecBlock * block,
                                             const GumWriteback * writeback,
                                             GumGeneratorContext * gc)
{
  GumThumbWriter * cw = gc->thumb_writer;
  gssize offset;

  if (writeback->target == ARM_REG_INVALID)
    return;

  offset = writeback->offset;

  gum_generator_context_put_load_real_register (gc, ARM_REG_R0,
      writeback->target);
  if (offset >= 0)
    gum_thumb_writer_put_add_reg_imm (cw, ARM_REG_R0, offset);
  else
    gum_thumb_writer_put_sub_reg_imm (cw, ARM_REG_R0, -offset);
  gum_generator_context_put_store_real_register (gc, writeback->target,
      ARM_REG_R0);
}

static void
gum_exec_block_write_arm_call_event_code (GumExecBlock * block,
                                          const GumBranchTarget * target,
                                          GumGeneratorContext * gc)
{
  gum_exec_ctx_write_arm_mov_branch_target (gc->ctx, target, ARM_REG_R2, gc);
  gum_exec_ctx_write_arm_load_ctx (gc->arm_writer, ARM_REG_R0);
  gum_arm_writer_put_call_address_with_arguments (gc->arm_writer,
      GUM_ADDRESS (gum_exec_ctx_emit_call_event), 4,
      GUM_ARG_REGISTER, ARM_REG_R0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start),
      GUM_ARG_REGISTER, ARM_REG_R2,
      GUM_ARG_REGISTER, ARM_REG_R10);
}

static void
gum_exec_block_write_thumb_call_event_code (GumExecBlock * block,
                                            const GumBranchTarget * target,
                                            GumGeneratorContext * gc)
{
  gum_exec_ctx_write_thumb_mov_branch_target (gc->ctx, target, ARM_REG_R2,
      gc);
  gum_exec_ctx_write_thumb_load_ctx (gc->thumb_writer, ARM_REG_R0);
  gum_thumb_writer_put_call_address_with_arguments (gc->thumb_writer,
      GUM_ADDRESS (gum_exec_ctx_emit_call_event), 4,
      GUM_ARG_REGISTER, ARM_REG_R0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start + 1),
      GUM_ARG_REGISTER, ARM_REG_R2,
      GUM_ARG_REGISTER, ARM_REG_R10);
}

static void
gum_exec_block_write_arm_ret_event_code (GumExecBlock * block,
                                         const GumBranchTarget * target,
                                         GumGeneratorContext * gc)
{
  gum_exec_ctx_write_arm_mov_branch_target (gc->ctx, target, ARM_REG_R2, gc);
  gum_exec_ctx_write_arm_load_ctx (gc->arm_writer, ARM_REG_R0);
  gum_arm_writer_put_call_address_with_arguments (gc->arm_writer,
      GUM_ADDRESS (gum_exec_ctx_emit_ret_event), 4,
      GUM_ARG_REGISTER, ARM_REG_R0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start),
      GUM_ARG_REGISTER, ARM_REG_R2,
      GUM_ARG_REGISTER, ARM_REG_R10);
}

static void
gum_exec_block_write_thumb_ret_event_code (GumExecBlock * block,
                                           const GumBranchTarget * target,
                                           GumGeneratorContext * gc)
{
  gum_exec_ctx_write_thumb_mov_branch_target (gc->ctx, target, ARM_REG_R2,
      gc);
  gum_exec_ctx_write_thumb_load_ctx (gc->thumb_writer, ARM_REG_R0);
  gum_thumb_writer_put_call_address_with_arguments (gc->thumb_writer,
      GUM_ADDRESS (gum_exec_ctx_emit_ret_event), 4,
      GUM_ARG_REGISTER, ARM_REG_R0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start + 1),
      GUM_ARG_REGISTER, ARM_REG_R2,
      GUM_ARG_REGISTER, ARM_REG_R10);
}

static void
gum_exec_block_write_arm_exec_event_code (GumExecBlock * block,
                                          GumGeneratorContext * gc)
{
  if ((block->flags & GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS) != 0)
    return;

  gum_exec_ctx_write_arm_load_ctx (gc->arm_writer, ARM_REG_R0);
  gum_arm_writer_put_call_address_with_arguments (gc->arm_writer,
      GUM_ADDRESS (gum_exec_ctx_emit_exec_event), 3,
      GUM_ARG_REGISTER, ARM_REG_R0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start),
      GUM_ARG_REGISTER, ARM_REG_R10);
}

static void
gum_exec_block_write_thumb_exec_event_code (GumExecBlock * block,
                                            GumGeneratorContext * gc)
{
  if ((block->flags & GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS) != 0)
    return;

  gum_exec_ctx_write_thumb_load_ctx (gc->thumb_writer, ARM_REG_R0);
  gum_thumb_writer_put_call_address_with_arguments (gc->thumb_writer,
      GUM_ADDRESS (gum_exec_ctx_emit_exec_event), 3,
      GUM_ARG_REGISTER, ARM_REG_R0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start + 1),
      GUM_ARG_REGISTER, ARM_REG_R10);
}

static void
gum_exec_block_write_arm_block_event_code (GumExecBlock * block,
                                           GumGeneratorContext * gc)
{
  gum_exec_ctx_write_arm_load_ctx (gc->arm_writer, ARM_REG_R0);
  gum_arm_writer_put_call_address_with_arguments (gc->arm_writer,
      GUM_ADDRESS (gum_exec_ctx_emit_block_event), 3,
      GUM_ARG_REGISTER, ARM_REG_R0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_REGISTER, ARM_REG_R10);
}

static void
gum_exec_block_write_thumb_block_event_code (GumExecBlock * block,
                                             GumGeneratorContext * gc)
{
  gum_exec_ctx_write_thumb_load_ctx (gc->thumb_writer, ARM_REG_R0);
  gum_thumb_writer_put_call_address_with_arguments (gc->thumb_writer,
      GUM_ADDRESS (gum_exec_ctx_emit_block_event), 3,
      GUM_ARG_REGISTER, ARM_REG_R0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_REGISTER, ARM_REG_R10);
}

static void
gum_exec_block_write_arm_push_stack_frame (GumExecBlock * block,
                                           gpointer ret_real_address,
                                           GumGeneratorContext * gc)
{
  gum_exec_ctx_write_arm_load_ctx (gc->arm_writer, ARM_REG_R0);
  gum_arm_writer_put_call_address_with_arguments (gc->arm_writer,
      GUM_ADDRESS (gum_exec_block_push_stack_frame), 2,
      GUM_ARG_REGISTER, ARM_REG_R0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (ret_real_address));
}

static void
gum_exec_block_write_thumb_push_stack_frame (GumExecBlock * block,
                                             gpointer ret_real_address,
                                             GumGeneratorContext * gc)
{
  gum_exec_ctx_write_thumb_load_ctx (gc->thumb_writer, ARM_REG_R0);
  gum_thumb_writer_put_call_address_with_arguments (gc->thumb_writer,
      GUM_ADDRESS (gum_exec_block_push_stack_frame), 2,
      GUM_ARG_REGISTER, ARM_REG_R0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (ret_real_address));
}

static void
gum_exec_block_push_stack_frame (GumExecCtx * ctx,
                                 gpointer ret_real_address)
{
  if (ctx->current_frame != ctx->frames)
  {
    ctx->current_frame->real_address = ret_real_address;
    ctx->current_frame--;
  }
}

static void
gum_exec_block_write_arm_pop_stack_frame (GumExecBlock * block,
                                          const GumBranchTarget * target,
                                          GumGeneratorContext * gc)
{
  gum_exec_ctx_write_arm_mov_branch_target (gc->ctx, target, ARM_REG_R1, gc);
  gum_exec_ctx_write_arm_load_ctx (gc->arm_writer, ARM_REG_R0);
  gum_arm_writer_put_call_address_with_arguments (gc->arm_writer,
      GUM_ADDRESS (gum_exec_block_pop_stack_frame), 2,
      GUM_ARG_REGISTER, ARM_REG_R0,
      GUM_ARG_REGISTER, ARM_REG_R1);
}

static void
gum_exec_block_write_thumb_pop_stack_frame (GumExecBlock * block,
                                            const GumBranchTarget * target,
                                            GumGeneratorContext * gc)
{
  gum_exec_ctx_write_thumb_mov_branch_target (gc->ctx, target, ARM_REG_R1,
      gc);
  gum_exec_ctx_write_thumb_load_ctx (gc->thumb_writer, ARM_REG_R0);
  gum_thumb_writer_put_call_address_with_arguments (gc->thumb_writer,
      GUM_ADDRESS (gum_exec_block_pop_stack_frame), 2,
      GUM_ARG_REGISTER, ARM_REG_R0,
      GUM_ARG_REGISTER, ARM_REG_R1);
}

static void
gum_exec_block_pop_stack_frame (GumExecCtx * ctx,
                                gpointer ret_real_address)
{
  /*
   * Since with ARM32, there is no clear CALL and RET instructions, it is
   * difficult to determine the difference between instructions being used to
   * perform a CALL, a BRANCH or a RETURN. We therefore check to see if the
   * target address is the return address from a previous call instruction to
   * determine whether to pop the frame from the stack. Note, however, that this
   * approach may not work in the event that the user be allowed to make
   * call-outs to modify the control flow.
   */
  if (ctx->current_frame != ctx->first_frame)
  {
    GumExecFrame * next_frame = ctx->current_frame + 1;
    if (next_frame->real_address == ret_real_address)
      ctx->current_frame = next_frame;
  }
}

static void
gum_exec_block_maybe_write_call_probe_code (GumExecBlock * block,
                                            GumGeneratorContext * gc)
{
  GumStalker * stalker = gc->ctx->stalker;

  if (!stalker->any_probes_attached)
    return;

  gum_spinlock_acquire (&stalker->probe_lock);

  if (g_hash_table_contains (stalker->probe_array_by_address,
          gum_exec_block_encode_instruction_pointer (block, block->real_start)))
  {
    if ((block->flags & GUM_EXEC_BLOCK_THUMB) != 0)
      gum_exec_block_write_thumb_call_probe_code (block, gc);
    else
      gum_exec_block_write_arm_call_probe_code (block, gc);
  }

  gum_spinlock_release (&stalker->probe_lock);
}

static void
gum_exec_block_write_arm_call_probe_code (GumExecBlock * block,
                                          GumGeneratorContext * gc)
{
  gum_exec_block_arm_open_prolog (block, gc);
  gum_exec_ctx_write_arm_load_ctx (gc->arm_writer, ARM_REG_R4);
  gum_arm_writer_put_call_address_with_arguments (gc->arm_writer,
      GUM_ADDRESS (gum_exec_block_invoke_call_probes), 3,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_REGISTER, ARM_REG_R4,
      GUM_ARG_REGISTER, ARM_REG_R10);
  gum_exec_block_arm_close_prolog (block, gc);
}

static void
gum_exec_block_write_thumb_call_probe_code (GumExecBlock * block,
                                            GumGeneratorContext * gc)
{
  gum_exec_block_thumb_open_prolog (block, gc);
  gum_exec_ctx_write_thumb_load_ctx (gc->thumb_writer, ARM_REG_R4);
  gum_thumb_writer_put_call_address_with_arguments (gc->thumb_writer,
      GUM_ADDRESS (gum_exec_block_invoke_call_probes), 3,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_REGISTER, ARM_REG_R4,
      GUM_ARG_REGISTER, ARM_REG_R10);
  gum_exec_block_thumb_close_prolog (block, gc);
}

static void
gum_exec_block_invoke_call_probes (GumExecBlock * block,
                                   GumExecCtx * ctx,
                                   GumCpuContext * cpu_context)
{
  GumStalker * stalker = ctx->stalker;
  gpointer target_address;
  GumCallProbe ** probes_copy;
  guint num_probes, i;
  GumCallDetails d;

  target_address =
      gum_exec_block_encode_instruction_pointer (block, block->real_start);

  probes_copy = NULL;
  num_probes = 0;
  {
    GPtrArray * probes;

    gum_spinlock_acquire (&stalker->probe_lock);

    probes =
        g_hash_table_lookup (stalker->probe_array_by_address, target_address);
    if (probes != NULL)
    {
      num_probes = probes->len;
      probes_copy = g_newa (GumCallProbe *, num_probes);
      for (i = 0; i != num_probes; i++)
      {
        probes_copy[i] = gum_call_probe_ref (g_ptr_array_index (probes, i));
      }
    }

    gum_spinlock_release (&stalker->probe_lock);
  }
  if (num_probes == 0)
    return;

  d.target_address = target_address;
  d.return_address = GSIZE_TO_POINTER (cpu_context->lr);
  d.stack_data = GSIZE_TO_POINTER (cpu_context->sp);
  d.cpu_context = cpu_context;

  cpu_context->pc = GPOINTER_TO_SIZE (block->real_start);

  for (i = 0; i != num_probes; i++)
  {
    GumCallProbe * probe = probes_copy[i];

    probe->callback (&d, probe->user_data);

    gum_call_probe_unref (probe);
  }

  gum_exec_ctx_seed_scratch_shadow_from_cpu_context (ctx, cpu_context);
}

static void
gum_exec_block_arm_open_prolog (GumExecBlock * block,
                                GumGeneratorContext * gc)
{
  gum_generator_context_release_user_data_reg (block, gc);
  gum_exec_ctx_write_arm_prolog (gc->ctx, gc->arm_writer,
      GUM_ARM_PROLOG_ATTACHED);
}

static void
gum_exec_block_thumb_open_prolog (GumExecBlock * block,
                                  GumGeneratorContext * gc)
{
  gum_generator_context_release_user_data_reg (block, gc);
  gum_exec_ctx_write_thumb_prolog (gc->ctx, gc->thumb_writer);
}

static void
gum_exec_block_arm_close_prolog (GumExecBlock * block,
                                 GumGeneratorContext * gc)
{
  gum_exec_ctx_write_arm_epilog (gc->ctx, gc->arm_writer);
}

static void
gum_exec_block_thumb_close_prolog (GumExecBlock * block,
                                   GumGeneratorContext * gc)
{
  gum_exec_ctx_write_thumb_epilog (gc->ctx, gc->thumb_writer);
}

static void
gum_exec_block_arm_close_prolog_and_resume (GumExecBlock * block,
                                            GumGeneratorContext * gc)
{
  gum_exec_ctx_write_arm_epilog_and_resume (gc->ctx, gc->arm_writer);
}

static void
gum_exec_block_thumb_close_prolog_and_resume (GumExecBlock * block,
                                              GumGeneratorContext * gc)
{
  gum_exec_ctx_write_thumb_epilog_and_resume (gc->ctx, gc->thumb_writer);
}

static void
gum_exec_block_maybe_inherit_exclusive_access_state (GumExecBlock * block,
                                                     GumExecBlock * reference)
{
  const guint8 * real_address = block->real_start;
  GumExecBlock * cur;

  for (cur = reference; cur != NULL; cur = cur->next)
  {
    if ((cur->flags & GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS) == 0)
      return;

    if (real_address >= cur->real_start &&
        real_address < cur->real_start + cur->real_size)
    {
      block->flags |= GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS;
      return;
    }
  }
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
    cur->flags |= GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS;
    gum_exec_block_invalidate (cur);

    if (cur == block_containing_load)
      break;
  }
}

static GumCodeSlab *
gum_code_slab_new (GumExecCtx * ctx)
{
  GumCodeSlab * slab;
  GumStalker * stalker = ctx->stalker;
  const gsize slab_size = stalker->code_slab_size_dynamic;
  GumAddressSpec spec;

  gum_exec_ctx_compute_code_address_spec (ctx, slab_size, &spec);

  slab = gum_memory_allocate_near (&spec, slab_size, stalker->page_size,
      stalker->is_rwx_supported ? GUM_PAGE_RWX : GUM_PAGE_RW);

  gum_code_slab_init (slab, slab_size, stalker->page_size);

  return slab;
}

static void
gum_code_slab_free (GumCodeSlab * code_slab)
{
  gum_slab_free (&code_slab->slab);
}

static void
gum_code_slab_init (GumCodeSlab * code_slab,
                    gsize slab_size,
                    gsize page_size)
{
  /*
   * We don't want to thaw and freeze the header just to update the offset,
   * so we trade a little memory for speed.
   */
  const gsize header_size = GUM_ALIGN_SIZE (sizeof (GumCodeSlab), page_size);

  gum_slab_init (&code_slab->slab, slab_size, header_size);

  code_slab->arm_invalidator = NULL;
  code_slab->thumb_invalidator = NULL;
}

static GumSlowSlab *
gum_slow_slab_new (GumExecCtx * ctx)
{
  GumSlowSlab * slab;
  GumStalker * stalker = ctx->stalker;
  const gsize slab_size = stalker->slow_slab_size_dynamic;

  slab = gum_memory_allocate (NULL, slab_size, stalker->page_size,
      stalker->is_rwx_supported ? GUM_PAGE_RWX : GUM_PAGE_RW);

  gum_slow_slab_init (slab, slab_size, stalker->page_size);

  return slab;
}

static void
gum_slow_slab_free (GumSlowSlab * slow_slab)
{
  gum_slab_free (&slow_slab->slab);
}

static void
gum_slow_slab_init (GumSlowSlab * slow_slab,
                    gsize slab_size,
                    gsize page_size)
{
  const gsize header_size = GUM_ALIGN_SIZE (sizeof (GumSlowSlab), page_size);

  gum_slab_init (&slow_slab->slab, slab_size, header_size);
}

static GumDataSlab *
gum_data_slab_new (GumExecCtx * ctx)
{
  GumDataSlab * slab;
  GumStalker * stalker = ctx->stalker;
  const gsize slab_size = stalker->data_slab_size_dynamic;
  GumAddressSpec spec;

  gum_exec_ctx_compute_data_address_spec (ctx, slab_size, &spec);

  slab = gum_memory_allocate_near (&spec, slab_size, stalker->page_size,
      GUM_PAGE_RW);

  gum_data_slab_init (slab, slab_size);

  return slab;
}

static void
gum_data_slab_free (GumDataSlab * data_slab)
{
  gum_slab_free (&data_slab->slab);
}

static void
gum_data_slab_init (GumDataSlab * data_slab,
                    gsize slab_size)
{
  GumSlab * slab = &data_slab->slab;
  const gsize header_size = sizeof (GumDataSlab);

  gum_slab_init (slab, slab_size, header_size);
}

static void
gum_scratch_slab_init (GumCodeSlab * scratch_slab,
                       gsize slab_size)
{
  const gsize header_size = sizeof (GumCodeSlab);

  gum_slab_init (&scratch_slab->slab, slab_size, header_size);

  scratch_slab->arm_invalidator = NULL;
  scratch_slab->thumb_invalidator = NULL;
}

static void
gum_slab_free (GumSlab * slab)
{
  const gsize header_size = slab->data - (guint8 *) slab;

  gum_memory_free (slab, header_size + slab->size);
}

static void
gum_slab_init (GumSlab * slab,
               gsize slab_size,
               gsize header_size)
{
  slab->data = (guint8 *) slab + header_size;
  slab->offset = 0;
  slab->size = slab_size - header_size;
  slab->next = NULL;
}

static gsize
gum_slab_available (GumSlab * self)
{
  return self->size - self->offset;
}

static gpointer
gum_slab_start (GumSlab * self)
{
  return self->data;
}

static gpointer
gum_slab_end (GumSlab * self)
{
  return self->data + self->size;
}

static gpointer
gum_slab_cursor (GumSlab * self)
{
  return self->data + self->offset;
}

static gpointer
gum_slab_align_cursor (GumSlab * self,
                       guint alignment)
{
  self->offset = GUM_ALIGN_SIZE (self->offset, alignment);

  return gum_slab_cursor (self);
}

static gpointer
gum_slab_reserve (GumSlab * self,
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

  if (gum_slab_available (self) < size)
    return NULL;

  cursor = gum_slab_cursor (self);
  self->offset += size;

  return cursor;
}

static gboolean
gum_slab_list_contains (GumSlab * head,
                        gconstpointer address)
{
  GumSlab * cur;

  for (cur = head; cur != NULL; cur = cur->next)
  {
    if ((const guint8 *) address >= cur->data &&
        (const guint8 *) address < (guint8 *) gum_slab_cursor (cur))
    {
      return TRUE;
    }
  }

  return FALSE;
}

static gpointer
gum_find_thread_exit_implementation (void)
{
#if defined (HAVE_GLIBC)
  return GSIZE_TO_POINTER (gum_module_find_export_by_name (
        gum_process_get_libc_module (),
        "__call_tls_dtors"));
#elif defined (HAVE_ANDROID)
  return GSIZE_TO_POINTER (gum_module_find_export_by_name (
        gum_process_get_libc_module (),
        "pthread_exit"));
#else
  return NULL;
#endif
}

static gpointer
gum_strip_thumb_bit (gpointer address)
{
  return GSIZE_TO_POINTER (GPOINTER_TO_SIZE (address) & ~0x1);
}

static gboolean
gum_is_thumb (gconstpointer address)
{
  return (GPOINTER_TO_SIZE (address) & 0x1) != 0;
}

static gboolean
gum_is_kuser_helper (gconstpointer address)
{
#ifdef HAVE_LINUX
  switch (GPOINTER_TO_SIZE (address))
  {
    case 0xffff0fa0: /* __kernel_memory_barrier */
    case 0xffff0fc0: /* __kernel_cmpxchg */
    case 0xffff0fe0: /* __kernel_get_tls */
    case 0xffff0f60: /* __kernel_cmpxchg64 */
      return TRUE;
    default:
      return FALSE;
  }
#else
  return FALSE;
#endif
}

static gboolean
gum_is_exclusive_load_insn (const cs_insn * insn)
{
  switch (insn->id)
  {
    case ARM_INS_LDAEX:
    case ARM_INS_LDAEXB:
    case ARM_INS_LDAEXD:
    case ARM_INS_LDAEXH:
    case ARM_INS_LDREX:
    case ARM_INS_LDREXB:
    case ARM_INS_LDREXD:
    case ARM_INS_LDREXH:
      return TRUE;
    default:
      return FALSE;
  }
}

static gboolean
gum_is_exclusive_store_insn (const cs_insn * insn)
{
  switch (insn->id)
  {
    case ARM_INS_STREX:
    case ARM_INS_STREXB:
    case ARM_INS_STREXD:
    case ARM_INS_STREXH:
    case ARM_INS_STLEX:
    case ARM_INS_STLEXB:
    case ARM_INS_STLEXD:
    case ARM_INS_STLEXH:
      return TRUE;
    default:
      return FALSE;
  }
}

static guint
gum_count_bits_set (guint16 value)
{
#if defined (HAVE_POPCOUNT)
  return __builtin_popcount (value);
#else
  guint num_ones = 0;
  guint16 bits = value;
  guint i;

  for (i = 0; i != 16; i++)
  {
    if ((bits & 1) == 1)
      num_ones++;
    bits >>= 1;
  }

  return num_ones;
#endif
}

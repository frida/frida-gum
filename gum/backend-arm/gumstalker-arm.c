/*
 * Copyright (C) 2009-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2023 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumstalker.h"

#include "gum-init.h"
#include "gumarmreg.h"
#include "gumarmreader.h"
#include "gumarmwriter-priv.h"
#include "gumcodestore-priv.h"
#include "gummemory.h"
#include "gummemory-priv.h"
#include "gumunwindbroker-priv.h"
#ifdef HAVE_GLIBC
# include "backend-linux/gumlinux-priv.h"
#endif
#include "gumthumbreader.h"
#include "gumthumbwriter-priv.h"

#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#ifdef HAVE_SYS_AUXV_H
# include <sys/auxv.h>
#endif
#ifdef HAVE_QNX
# include <sys/storage.h>
# include <sys/syspage.h>
#endif
#ifdef G_OS_NONE
# include "gum/gumbarebone.h"
#endif
#ifdef HAVE_LINUX
# include <unwind.h>
# include <sys/syscall.h>
# ifndef __NR_clone3
#  define __NR_clone3 435
# endif
#endif

#define GUM_CODE_SLAB_SIZE_INITIAL  (128 * 1024)
#define GUM_POOL_SLAB_SIZE_INITIAL  (64 * 1024)
#define GUM_SLOW_SLAB_SIZE_INITIAL  (128 * 1024)
#define GUM_DATA_SLAB_SIZE_INITIAL  (GUM_CODE_SLAB_SIZE_INITIAL / 5)
#define GUM_DATA_SLAB_SIZE_DYNAMIC  (GUM_STALKER_CODE_SLAB_SIZE_DYNAMIC / 5)
#define GUM_SCRATCH_SLAB_SIZE       16384
#define GUM_SHARED_CODE_RANGE_SIZE  (32 * 1024 * 1024)
#define GUM_PRIVATE_CODE_RANGE_SIZE (384 * 1024)
#define GUM_EXEC_BLOCK_MIN_CAPACITY 1024
#define GUM_EXEC_BLOCK_MIN_SLOW_CAPACITY 2048
#define GUM_EXEC_BLOCK_MIN_POOL_CAPACITY 2048
#define GUM_CLONE_SVC_STANZA_COUNT  32

#if __ARM_ARCH >= 7
# define GUM_ARM_ENTRY_NOP 0xe320f000
#else
# define GUM_ARM_ENTRY_NOP 0xe1a00000
#endif
#define GUM_ARM_ENTRY_HINT_NOP    0xe320f000
#define GUM_ARM_ENTRY_TO_BODY     0xeaffffff
#define GUM_ARM_ENTRY_TO_VENEER   0xeafffffc
#define GUM_CACHE_IMAGE_SPAN_SIZE (16 * 1024 * 1024)
#if __ARM_ARCH_ISA_THUMB >= 2
# define GUM_THUMB_ENTRY_NOP      0xbf00
#else
# define GUM_THUMB_ENTRY_NOP      0x46c0
#endif
#define GUM_THUMB_ENTRY_HINT_NOP  0xbf00
#define GUM_THUMB_ENTRY_TO_BODY   0xe7ff
#define GUM_THUMB_ENTRY_TO_VENEER \
    (0xe000 | (0x800 - ((GUM_ENTRY_VENEER_SIZE + 4) / 2)))

#define GUM_INSTRUCTION_OFFSET_NONE (-1)

#define GUM_ARM_DMB_ISH 0xf57ff05b
#define GUM_ARM_CP15_DMB_R3 0xee073fba
#define GUM_ARM_CODE_ALU_WRITES_INTERWORK (1U << 31)
#define GUM_HWCAP_TLS (1U << 15)

#define GUM_EXEC_CTX_CELL 0
#define GUM_THREAD_CELL_OFFSET_LIMIT 4096
#define GUM_THUMB1_LOAD_OFFSET_LIMIT 128
#define GUM_ARM_MVN_REG_REG 0xe1e00000
#define GUM_THUMB2_MVN_REG_REG 0xea6f
#define GUM_THUMB2_THREAD_WALK_SIZE_LIMIT \
    (GUM_INVALIDATE_STUB_SIZE - 12)
#define GUM_KERNEL_CALL_ERROR_RETURN_OFFSET 4
#define GUM_PSR_IT_MASK 0x0600fc00
#define GUM_INFECT_MAX_ATTEMPTS 100

typedef enum _GumSuccession GumSuccession;
typedef enum _GumLookupKeyForm GumLookupKeyForm;
typedef enum _GumIcFallback GumIcFallback;
typedef struct _GumInfectContext GumInfectContext;
typedef struct _GumDisinfectContext GumDisinfectContext;
typedef enum _GumRunHijackOutcome GumRunHijackOutcome;
typedef struct _GumRunHijack GumRunHijack;
typedef struct _GumActivation GumActivation;
typedef struct _GumCallProbe GumCallProbe;

typedef guint GumArmPrologMode;
typedef guint GumPrologState;
typedef guint GumIteratorState;
typedef struct _GumGeneratorContext GumGeneratorContext;
typedef struct _GumInstruction GumInstruction;
typedef guint GumBranchTargetType;
typedef guint GumArmMode;
typedef struct _GumBranchTarget GumBranchTarget;
typedef struct _GumBranchDirectAddress GumBranchDirectAddress;
typedef struct _GumBranchDirectRegOffset GumBranchDirectRegOffset;
typedef struct _GumBranchDirectRegShift GumBranchDirectRegShift;
typedef struct _GumBranchDirectAlu GumBranchDirectAlu;
typedef struct _GumBranchIndirectRegOffset GumBranchIndirectRegOffset;
typedef struct _GumBranchIndirectRegShift GumBranchIndirectRegShift;
typedef struct _GumBranchIndirectPcrelTable GumBranchIndirectPcrelTable;
typedef struct _GumWriteback GumWriteback;
typedef guint GumBackpatchType;

typedef gboolean (* GumCheckExcludedFunc) (GumExecCtx * ctx,
    gconstpointer address);
typedef gpointer (* GumExecCtxReplaceCurrentBlockFunc) (GumExecCtx * ctx,
    GumExecBlock * block, gpointer start_address, gpointer from_insn);
typedef void (* GumExecCtxBackpatchFunc) (GumExecBlock * block,
    GumExecCtx * ctx, GumExecBlock * from, gpointer from_insn);

enum
{
  PROP_0,
  PROP_IC_ENTRIES,
};

enum _GumSuccession
{
  GUM_SUCCESSION_NONE,
  GUM_SUCCESSION_QUEUED,
  GUM_SUCCESSION_AWAITING_UNFOLLOW,
  GUM_SUCCESSION_AWAITING_DEPARTURE
};

enum _GumLookupKeyForm
{
  GUM_LOOKUP_KEY_AS_IS,
  GUM_LOOKUP_KEY_WORD_ALIGNED,
  GUM_LOOKUP_KEY_THUMB
};

enum _GumIcFallback
{
  GUM_IC_FALLBACK_JUMP_TARGETS,
  GUM_IC_FALLBACK_CALL_TARGETS
};

struct _GumInfectContext
{
  GumExecCtx * exec_ctx;
  gboolean busy;
};

struct _GumDisinfectContext
{
  GumExecCtx * exec_ctx;
  gboolean success;
};

enum _GumRunHijackOutcome
{
  GUM_RUN_HIJACKED,
  GUM_RUN_BUSY,
};

struct _GumRunHijack
{
  GumExecCtx * ctx;
  GumExecCtx * follow_ctx;
  GumRunHijackOutcome outcome;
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

static void gum_generator_context_release_borrowed_regs (GumExecBlock * block,
    GumGeneratorContext * gc);
static void gum_generator_context_release_regs (GumExecBlock * block,
    GumGeneratorContext * gc, guint16 mask);
static void gum_generator_context_lend_scratch_regs (GumGeneratorContext * gc,
    guint16 withheld);
static void gum_generator_context_withhold_scratch_regs (
    GumGeneratorContext * gc);
static void gum_generator_context_collect_clobbered_regs (
    GumGeneratorContext * gc);
static void gum_generator_context_put_load_user_data (
    GumGeneratorContext * gc, arm_reg reg);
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
static guint16 gum_insn_touched_scratch_mask (GumGeneratorContext * gc,
    const cs_insn * insn);
static void gum_insn_get_scratch_access (GumGeneratorContext * gc,
    const cs_insn * insn, guint16 * read, guint16 * written);
static guint16 gum_scratch_mask_of_regs (const uint16_t * regs,
    guint n_regs);
static guint16 gum_scratch_mask_of_unannotated_operands (
    const cs_insn * insn);
static arm_reg gum_insn_writeback_base (const cs_insn * insn);
static gboolean gum_insn_is_post_indexed_by_register (const cs_insn * insn);
static guint16 gum_instruction_written_scratch_mask (
    GumGeneratorContext * gc);
static guint16 gum_instruction_touched_scratch_mask (
    GumGeneratorContext * gc);
static void gum_instruction_ensure_scratch_access (GumGeneratorContext * gc);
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
    GumGeneratorContext * gc, const GumBranchIndirectRegOffset * value,
    guint16 mask);
static void gum_generator_context_put_adjust_reg (GumGeneratorContext * gc,
    arm_reg reg, gssize delta);
static gint gum_scratch_shadow_offset (arm_reg reg);
static gboolean gum_is_scratch_reg (arm_reg reg);
static gint gum_cpu_context_offset_of (arm_reg reg);
static arm_reg gum_arm_reg_from_index (guint index);
static void gum_exec_ctx_seed_scratch_shadow_from_cpu_context (
    GumExecCtx * ctx, const GumCpuContext * cpu_context);
static void gum_exec_ctx_seed_scratch_shadow (GumExecCtx * ctx,
    const guint32 * scratch_values);
static void gum_exec_ctx_complete_activation (GumExecCtx * ctx);
static gboolean gum_mask_has_all_scratch_regs (guint16 mask);

static const arm_reg gum_scratch_regs[GUM_SCRATCH_REG_COUNT] = {
  ARM_REG_R3, ARM_REG_R6, ARM_REG_R9, ARM_REG_R11
};

static const guint32 gum_cache_image_far_link_stub[] = {
  GUINT32_TO_LE (0xe59f3010), /* ldr r3, [pc, #16] */
  GUINT32_TO_LE (0xe08f3003), /* add r3, pc, r3    */
  GUINT32_TO_LE (0xe5933000), /* ldr r3, [r3]      */
  GUINT32_TO_LE (0xe5933000), /* ldr r3, [r3]      */
  GUINT32_TO_LE (0xe1a00000), /* nop               */
  GUINT32_TO_LE (0xe12fff13), /* bx r3             */
  0x00000000,                 /* literal offset    */
  0x00000000,                 /* padding           */
};

static const guint32 gum_cache_image_late_link_stub[] = {
  GUINT32_TO_LE (0xe59f3010), /* ldr r3, [pc, #16]       */
  GUINT32_TO_LE (0xe08f3003), /* add r3, pc, r3          */
  GUINT32_TO_LE (0xe5933000), /* ldr r3, [r3]            */
  GUINT32_TO_LE (0xe16f3f13), /* clz r3, r3              */
  GUINT32_TO_LE (0xe1a032a3), /* lsr r3, r3, #5          */
  GUINT32_TO_LE (0xe08ff203), /* add pc, pc, r3, lsl #4  */
  0x00000000,                 /* cell offset             */
  GUINT32_TO_LE (0xe59f3014), /* ldr r3, [pc, #20]       */
  GUINT32_TO_LE (0xe08f3003), /* add r3, pc, r3          */
  GUINT32_TO_LE (0xe5933000), /* ldr r3, [r3]            */
  GUINT32_TO_LE (0xe12fff13), /* bx r3                   */
  GUINT32_TO_LE (0xe59f3008), /* ldr r3, [pc, #8]        */
  GUINT32_TO_LE (0xe08f3003), /* add r3, pc, r3          */
  GUINT32_TO_LE (0xe12fff13), /* bx r3                   */
  0x00000000,                 /* cell offset             */
  0x00000000,                 /* miss offset             */
};

struct _GumExecCtxFrame
{
  guint32 scratch_shadow[GUM_SCRATCH_REG_COUNT];
  gpointer app_stack;
  gpointer resume_at;
  gpointer spill_lr;
  guint32 svc_cpsr;
  gpointer kuh_target;
  gpointer user_data;
  GumExecCtx * ctx;
  gpointer prolog_lr;
  gpointer epilog_return;
  GumIcEntry ** jump_targets;
  GumIcEntry ** call_targets;
  gpointer lookup_key;
};

enum _GumExecCtxState
{
  GUM_EXEC_CTX_ACTIVE,
  GUM_EXEC_CTX_UNFOLLOW_PENDING,
  GUM_EXEC_CTX_DESTROY_PENDING
};

enum _GumExecCtxPurpose
{
  GUM_EXEC_CTX_FOR_FOLLOW,
  GUM_EXEC_CTX_FOR_RUN_ON_THREAD
};

struct _GumExecFrame
{
  gpointer real_address;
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

  gconstpointer activation_target;
  gpointer continuation_real_address;
  arm_reg user_data_reg;
  guint16 borrowed_regs;
};

struct _GumInstruction
{
  const cs_insn * ci;
  guint8 * start;
  guint8 * end;

  gboolean scratch_access_known;
  guint16 scratch_read;
  guint16 scratch_written;
};

struct _GumStalkerIterator
{
  GumExecCtx * exec_context;
  GumExecBlock * exec_block;
  GumGeneratorContext * generator_context;

  GumInstruction instruction;
  GumIteratorState state;
  gsize data_size;
};

enum _GumBranchTargetType
{
  GUM_TARGET_DIRECT_ADDRESS,
  GUM_TARGET_DIRECT_REG_OFFSET,
  GUM_TARGET_DIRECT_REG_SHIFT,
  GUM_TARGET_DIRECT_ALU,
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
  gboolean subtracted;
  arm_shifter shifter;
  guint32 shift_value;
};

struct _GumBranchDirectAlu
{
  guint32 instruction;
};

struct _GumBranchIndirectRegOffset
{
  arm_reg reg;
  gssize offset;
  gssize write_back_offset;
};

struct _GumBranchIndirectRegShift
{
  arm_reg base;
  arm_reg index;
  gboolean subtracted;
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
    GumBranchDirectAlu direct_alu;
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
  GUM_BACKPATCH_INLINE_CACHE,
  GUM_BACKPATCH_CALL_INLINE_CACHE,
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

enum _GumArmFixupForm
{
  GUM_ARM_FIXUP_FORM_UNRELOCATABLE = GUM_CACHED_FIXUP_FORM_BACKEND_FIRST,
};

static void gum_stalker_unwind_translator_iface_init (gpointer iface,
    gpointer iface_data);
static void gum_stalker_dispose (GObject * object);
static void gum_stalker_finalize (GObject * object);
static void gum_stalker_get_property (GObject * object, guint property_id,
    GValue * value, GParamSpec * pspec);
static void gum_stalker_set_property (GObject * object, guint property_id,
    const GValue * value, GParamSpec * pspec);

static gboolean gum_exec_ctx_is_leaving (GumExecCtx * ctx);
static gboolean gum_exec_ctx_has_left (GumExecCtx * ctx);
static void gum_exec_ctx_check_left (GumThreadId thread_id,
    GumCpuContext * cpu_context, gpointer user_data);
static gboolean gum_stalker_is_resuming_into (GumStalker * self,
    GumExecCtx * ctx);
static gboolean gum_exec_ctx_is_in_use_by (GumExecCtx * ctx,
    const GumCpuContext * cpu_context);
G_GNUC_INTERNAL gpointer _gum_stalker_do_follow_me (GumStalker * self,
    GumStalkerTransformer * transformer, GumEventSink * sink,
    gpointer ret_addr, const guint32 * scratch_values);
static void gum_stalker_unfollow_exec_ctx (GumStalker * self,
    GumExecCtx * ctx);
static gboolean gum_stalker_queue_behind_departing_exec_ctx (
    GumStalker * self, GumExecCtx * ctx);
static GumSuccession gum_stalker_try_queue_exec_ctx (GumStalker * self,
    GumExecCtx * ctx, GumExecCtx ** active);
static void gum_stalker_infect (GumThreadId thread_id,
    GumCpuContext * cpu_context, gpointer user_data);
static gpointer gum_exec_ctx_write_infect_thunk (GumExecCtx * ctx);
static void gum_stalker_disinfect (GumThreadId thread_id,
    GumCpuContext * cpu_context, gpointer user_data);
static void gum_exec_ctx_request_departure (GumExecCtx * ctx);
static void gum_exec_ctx_hold_imminent_departure (GumThreadId thread_id,
    GumCpuContext * cpu_context, gpointer user_data);
static gboolean gum_is_next_to_system_call (gconstpointer pc,
    GumExecBlockFlags mode);
G_GNUC_INTERNAL gpointer _gum_stalker_do_activate (GumStalker * self,
    gconstpointer target, gpointer ret_addr, const guint32 * scratch_values);
G_GNUC_INTERNAL gpointer _gum_stalker_do_deactivate (GumStalker * self,
    gpointer ret_addr);
static void gum_stalker_do_invalidate (GumExecCtx * ctx,
    gconstpointer address, GumActivation * activation);
static void gum_stalker_invalidate_block (GumExecCtx * ctx,
    GumExecBlock * block, GumActivation * activation);
static void gum_stalker_invalidate_block_owned_by_thread (GumThreadId thread_id,
    GumCpuContext * cpu_context, gpointer user_data);

static GumCallProbe * gum_call_probe_ref (GumCallProbe * probe);
static void gum_call_probe_unref (GumCallProbe * probe);

static void gum_exec_ctx_write_run_thunk (GumExecCtx * ctx,
    GumStalkerRunOnThreadFunc func, gpointer data);
static void gum_run_hijack_init (GumRunHijack * hijack, GumExecCtx * ctx);
static void gum_run_hijack_release_holds (GumRunHijack * hijack);
static void gum_exec_ctx_hijack_for_run (GumThreadId thread_id,
    GumCpuContext * cpu_context, gpointer user_data);
static gboolean gum_run_hijack_is_busy (GumRunHijack * hijack,
    gconstpointer pc, gconstpointer sp);
static gboolean gum_is_within (gconstpointer base, gsize size,
    gconstpointer address);
static void gum_exec_ctx_retire_run (GumExecCtx * ctx);

static GumExecCtx * gum_stalker_create_exec_ctx (GumStalker * self,
    GumThreadId thread_id, GumExecCtxPurpose purpose,
    GumStalkerTransformer * transformer, GumEventSink * sink);
static void gum_stalker_destroy_exec_ctx (GumStalker * self, GumExecCtx * ctx);
static void gum_stalker_destroy_unlinked_exec_ctx (GumStalker * self,
    GumExecCtx * ctx);
static void gum_stalker_await_run_holds (GumStalker * self, GumExecCtx * ctx);
static void gum_stalker_attach_exec_ctx (GumExecCtx * ctx);
static void gum_stalker_detach_exec_ctx (void);
static GumExecCtx * gum_stalker_get_exec_ctx (void);
static gint32 gum_thread_cell_get_frame_offset (
    const GumThreadCellLayout * layout);
static GumExecCtx * gum_stalker_find_exec_ctx_by_thread_id (GumStalker * self,
    GumThreadId thread_id);
static GumExecCtx * gum_stalker_find_exec_ctx_by_stack_address (
    GumStalker * self, GumThreadId thread_id, gsize address);

static GumArmAddressing gum_stalker_choose_call_addressing (
    GumStalker * self, const GumCodeStoreKey * key);
static void gum_copy_arm_references (GumMetalArray * references,
    GumMetalArray * log, guint start);
static void gum_remove_matching_arm_reference (GumMetalArray * references,
    const GumArmReference * reference);
static void gum_append_code_references (GumMetalArray * references,
    GumMetalArray * log, guint start);

static GumAddress gum_stalker_translate_unwind_pc (
    GumUnwindPcTranslator * translator, GumAddress code_address);
static gboolean gum_stalker_install_unwind_resume_context (
    GumUnwindPcTranslator * translator, gpointer unwind_context,
    GumAddress real_resume_ip);

static GumExecCtx * gum_exec_ctx_new (GumStalker * self, GumThreadId thread_id,
    GumStalkerTransformer * transformer, GumEventSink * sink);
static void gum_exec_ctx_select_branch_targets (GumExecCtx * ctx);
static gboolean gum_exec_ctx_consults_switch_callback (GumExecCtx * ctx);
static void gum_exec_ctx_withhold_branch_targets (GumExecCtx * ctx);
static gboolean gum_exec_ctx_uses_branch_targets (GumExecCtx * ctx);
static void gum_exec_ctx_write_thunks (GumExecCtx * ctx);
static void gum_exec_ctx_put_departure_thunk (GumExecCtx * ctx,
    GumArmWriter * cw);
#ifdef HAVE_LINUX
static void gum_exec_ctx_put_kuser_stubs (GumExecCtx * ctx,
    GumArmWriter * cw);
static void gum_exec_ctx_put_kuser_stub (GumExecCtx * ctx, guint32 helper,
    gconstpointer miss, GumArmWriter * cw);
static void gum_exec_ctx_put_kuser_return_miss (GumExecCtx * ctx,
    GumArmWriter * cw);
static void gum_exec_ctx_publish_kuser_stubs (GumExecCtx * ctx);
static void gum_exec_ctx_publish_return_target (GumExecCtx * ctx);
#endif
static gpointer gum_stalker_obtain_departure_gate (GumStalker * self);
static gpointer gum_stalker_create_departure_gate (GumStalker * self);
static gboolean gum_cpu_implements_armv7 (void);
static gboolean gum_cpu_has_thread_register (void);
static void gum_stalker_deinit_departure_gate (void);
static void gum_exec_ctx_free (GumExecCtx * ctx);
static void gum_exec_ctx_dispose (GumExecCtx * ctx);
static gboolean gum_exec_ctx_maybe_unfollow (GumExecCtx * ctx,
    gpointer resume_at);
static void gum_exec_ctx_unfollow (GumExecCtx * ctx, gpointer resume_at);
static void gum_exec_ctx_retire (GumExecCtx * ctx, gpointer resume_at);
static void gum_exec_ctx_release_departure_hold (GumExecCtx * ctx);
static GumExecCtx * gum_exec_ctx_close_succession (GumExecCtx * ctx);
static gpointer gum_exec_ctx_take_over (GumExecCtx * ctx,
    GumExecCtx * predecessor, gpointer real_address);
static void gum_exec_ctx_retire_unentered (GumExecCtx * ctx);
static void gum_exec_ctx_mark_departed (GumExecCtx * ctx);
static gboolean gum_exec_ctx_has_departed (GumExecCtx * ctx);
static gboolean gum_exec_ctx_has_executed (GumExecCtx * ctx);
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
static GumExecBlock * gum_exec_ctx_build_block (GumExecCtx * ctx,
    gpointer real_address);
static void gum_exec_ctx_rewrite_block (GumExecCtx * ctx,
    GumExecBlock * block);
static void gum_exec_ctx_write_scratch_slab (GumExecCtx * ctx,
    GumExecBlock * block, guint * input_size, guint * output_size);
static void gum_exec_ctx_compile_block (GumExecCtx * ctx, GumExecBlock * block,
    GumExecBlock * replaced, gconstpointer input_code, gpointer output_code,
    GumAddress output_pc, guint * input_size, guint * output_size);
static gconstpointer gum_exec_ctx_query_activation_target (GumExecCtx * ctx,
    GumExecBlock * block, GumExecBlock * replaced);
static void gum_exec_ctx_compile_arm_block (GumExecCtx * ctx,
    GumExecBlock * block, GumExecBlock * replaced, gconstpointer input_code,
    gpointer output_code, GumAddress output_pc, guint * input_size,
    guint * output_size);
static void gum_exec_ctx_compile_thumb_block (GumExecCtx * ctx,
    GumExecBlock * block, GumExecBlock * replaced, gconstpointer input_code,
    gpointer output_code, GumAddress output_pc, guint * input_size,
    guint * output_size);
static void gum_pad_thumb_code_to_word (GumThumbWriter * cw);
static void gum_exec_ctx_maybe_emit_compile_event (GumExecCtx * ctx,
    GumExecBlock * block);

static gboolean gum_exec_ctx_revive_block (GumExecCtx * ctx,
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
static guint16 gum_it_block_touched_scratch_mask (GumGeneratorContext * gc,
    const GumITBlock * it_block);

static void gum_stalker_get_target_address (const cs_insn * insn,
    gboolean thumb, GumBranchTarget * target, guint16 * mask);
static void gum_stalker_get_alu_target_address (const cs_insn * insn,
    GumBranchTarget * target);
static void gum_stalker_get_writeback (const cs_insn * insn,
    GumWriteback * writeback);

static void gum_stalker_invoke_callout (GumExecCtx * ctx,
    GumCalloutEntry * entry, GumCpuContext * cpu_context);
static gpointer gum_exec_block_reserve_pool_data (GumExecBlock * block,
    gsize size);

static void gum_exec_ctx_write_arm_prolog (GumExecCtx * ctx, GumArmWriter * cw,
    GumArmPrologMode mode);
static void gum_exec_ctx_write_arm_epilog (GumExecCtx * ctx, GumArmWriter * cw);
static void gum_exec_ctx_write_arm_epilog_and_resume (GumExecCtx * ctx,
    GumArmWriter * cw);
static void gum_exec_ctx_write_arm_store_app_stack (GumArmWriter * cw);
static void gum_exec_ctx_write_arm_restore_registers (GumExecCtx * ctx,
    GumArmWriter * cw);
static void gum_exec_ctx_write_thumb_prolog_in_arm (GumExecCtx * ctx,
    GumThumbWriter * cw);
static void gum_exec_ctx_write_thumb_epilog (GumExecCtx * ctx,
    GumThumbWriter * cw);
static void gum_exec_ctx_write_thumb_epilog_in_arm (GumExecCtx * ctx,
    GumThumbWriter * cw);
static void gum_exec_ctx_write_thumb_epilog_and_resume (GumExecCtx * ctx,
    GumThumbWriter * cw);
static void gum_exec_ctx_write_thumb_epilog_and_resume_in_arm (
    GumExecCtx * ctx, GumThumbWriter * cw);
static void gum_arm_writer_init_within_thumb (GumArmWriter * aw,
    GumThumbWriter * tw);
static void gum_exec_ctx_write_arm_helper_call (GumArmWriter * cw,
    gconstpointer helper);
static void gum_exec_ctx_write_arm_helper_jump (GumArmWriter * cw,
    gconstpointer helper);
static void gum_exec_ctx_write_thumb_store_app_stack (GumThumbWriter * cw);
static void gum_exec_ctx_write_thumb_restore_registers (GumExecCtx * ctx,
    GumThumbWriter * cw);
static void gum_exec_ctx_write_arm_load_frame (GumExecCtx * ctx,
    GumArmWriter * cw, arm_reg reg);
static void gum_exec_ctx_write_thumb_load_frame (GumExecCtx * ctx,
    GumThumbWriter * cw, arm_reg reg);
static void gum_exec_ctx_write_arm_load_frame_from_cell (
    const GumThreadCellLayout * layout, GumArmWriter * cw, arm_reg reg);
#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE
static void gum_exec_ctx_write_thumb_load_frame_from_cell (
    const GumThreadCellLayout * layout, GumThumbWriter * cw, arm_reg reg);
static void gum_exec_ctx_write_thumb_load_frame_from_cell_in_arm (
    const GumThreadCellLayout * layout, GumThumbWriter * cw, arm_reg reg);
#endif
static void gum_exec_ctx_write_thumb2_load_frame_from_cell (
    const GumThreadCellLayout * layout, GumThumbWriter * cw, arm_reg reg);
#if defined (GUM_HAVE_THREAD_AGNOSTIC_CODE) && defined (G_OS_NONE)
static void gum_write_arm_load_thread_words_base (
    const GumThreadCellLayout * layout, GumArmWriter * cw, arm_reg reg);
static void gum_write_thumb2_load_thread_words_base (
    const GumThreadCellLayout * layout, GumThumbWriter * cw, arm_reg reg);
static void gum_write_thumb2_load_reg_reg_offset (GumThumbWriter * cw,
    arm_reg reg, gint32 offset);
#endif
#if defined (GUM_HAVE_THREAD_AGNOSTIC_CODE) && defined (HAVE_QNX)
static void gum_write_arm_load_tls_key_array (
    const GumThreadCellLayout * layout, GumArmWriter * cw, arm_reg reg);
static void gum_write_thumb2_load_tls_key_array (
    const GumThreadCellLayout * layout, GumThumbWriter * cw, arm_reg reg);
#endif
#if defined (GUM_HAVE_THREAD_AGNOSTIC_CODE) && \
    (defined (HAVE_QNX) || defined (G_OS_NONE))
static void gum_write_arm_mov_reg_u32 (GumArmWriter * cw, arm_reg reg,
    guint32 value);
static guint32 gum_encode_arm_mov_wide (guint32 opcode, guint index,
    guint16 imm);
static void gum_write_thumb2_mov_reg_u32 (GumThumbWriter * cw, arm_reg reg,
    guint32 value);
static void gum_put_thumb2_mov_wide (GumThumbWriter * cw, guint16 opcode,
    guint index, guint16 imm);
#endif
static void gum_write_arm_unmask_cell_value (GumArmWriter * cw, arm_reg reg);
static void gum_write_thumb_unmask_cell_value (GumThumbWriter * cw,
    arm_reg reg);
static void gum_exec_ctx_write_arm_embed_frame (GumExecCtx * ctx,
    GumArmWriter * cw, arm_reg reg);
static void gum_exec_ctx_write_thumb_embed_frame (GumExecCtx * ctx,
    GumThumbWriter * cw, arm_reg reg);
static void gum_exec_ctx_write_arm_load_ctx (GumArmWriter * cw, arm_reg reg);
static void gum_exec_ctx_write_thumb_load_ctx (GumThumbWriter * cw,
    arm_reg reg);
static void gum_exec_ctx_write_arm_sync_shadow_from_live_regs (GumExecCtx * ctx,
    GumArmWriter * cw, GumAddress return_address);
static void gum_exec_ctx_write_thumb_sync_shadow_from_live_regs (
    GumExecCtx * ctx, GumThumbWriter * cw, GumAddress return_address);
static void gum_exec_ctx_write_thumb_arm_sync_shadow (GumExecCtx * ctx,
    GumThumbWriter * cw, GumAddress return_address);
#ifdef HAVE_LINUX
static void gum_exec_ctx_write_arm_restore_svc_state (GumExecCtx * ctx,
    GumArmWriter * cw);
# if __ARM_ARCH >= 7
static void gum_exec_ctx_write_arm_leave_if_cloned_child (GumArmWriter * cw,
    gconstpointer child_resume_at);
# endif
static void gum_exec_ctx_write_thumb_restore_svc_state (GumExecCtx * ctx,
    GumThumbWriter * cw);
#endif

static void gum_exec_ctx_write_thumb_prolog_helper (GumExecCtx * ctx,
    GumArmWriter * cw);
static gsize gum_exec_ctx_arm_frame_literal_size (GumExecCtx * ctx);
static void gum_exec_ctx_write_thumb_epilog_helper (GumExecCtx * ctx,
    GumArmWriter * cw);
static void gum_exec_ctx_write_thumb_epilog_and_resume_helper (
    GumExecCtx * ctx, GumArmWriter * cw);
static void gum_exec_ctx_write_arm_invalidator (GumExecCtx * ctx,
    GumArmWriter * cw);
static void gum_exec_ctx_write_thumb_invalidator (GumExecCtx * ctx,
    GumThumbWriter * cw);

static void gum_exec_ctx_arm_load_real_register_into (GumExecCtx * ctx,
    arm_reg target_register, arm_reg source_register, GumGeneratorContext * gc);
static void gum_exec_ctx_thumb_load_real_register_into (GumExecCtx * ctx,
    arm_reg target_register, arm_reg source_register, GumGeneratorContext * gc);

static void gum_exec_block_write_thumb_invalidate_stub (GumExecBlock * block,
    GumThumbWriter * cw);
#if __ARM_ARCH_ISA_THUMB < 2
static void gum_write_thumb_cell_invalidate_stub_in_arm (
    const GumThreadCellLayout * layout, GumThumbWriter * cw,
    GumAddress invalidator);
#endif
static void gum_exec_block_write_thumb_invalidate_stub_in_arm (
    GumExecBlock * block, GumThumbWriter * cw);
static void gum_exec_block_write_arm_invalidate_stub (GumExecBlock * block,
    GumArmWriter * cw);
static guint32 gum_exec_block_compute_arm_fresh_entry (GumExecBlock * block);
static guint16 gum_exec_block_compute_thumb_fresh_entry (
    GumExecBlock * block);
static guint32 gum_exec_block_compute_arm_resting_entry (
    GumExecBlock * block, guint32 current);
static guint16 gum_exec_block_compute_thumb_resting_entry (
    GumExecBlock * block, guint16 current);
static gpointer gum_exec_block_encode_instruction_pointer (
    const GumExecBlock * block, gpointer ptr);

static void gum_cache_image_write_helpers (const GumCacheRecipe * recipe,
    GumCacheImageTemplates * templates);
static void gum_cache_image_write_invalidator (GumExecCtx * ctx,
    GumArmWriter * cw);
static void gum_cache_image_write_trampolines (const GumCacheRecipe * recipe,
    GumCacheImageTemplates * templates);
static gboolean gum_encode_arm_bl (guint32 * insn, GumAddress pc,
    GumAddress target);
static gboolean gum_encode_arm_blx (guint32 * insn, GumAddress pc,
    GumAddress target);
static gboolean gum_encode_thumb_bl (guint32 * insn, GumAddress pc,
    GumAddress target);
static void gum_put_pc_relative_word (guint8 * code, GumAddress pc,
    gsize offset, gsize base, GumAddress target);
static void gum_exec_ctx_backpatch_arm_branch_to_current (GumExecBlock * block,
    GumExecCtx * ctx, GumExecBlock * from, gpointer from_insn,
    gsize code_offset);
static void gum_exec_ctx_backpatch_thumb_branch_to_current (
    GumExecBlock * block, GumExecCtx * ctx, GumExecBlock * from,
    gpointer from_insn, gsize code_offset);
static gboolean gum_exec_ctx_query_link_target (GumExecCtx * ctx,
    GumExecBlock * block, gpointer from_insn, gpointer * target);

static void gum_exec_block_virtualize_arm_branch_insn (GumExecBlock * block,
    const GumBranchTarget * target, arm_cc cc, GumWriteback * writeback,
    GumGeneratorContext * gc);
static void gum_exec_block_virtualize_thumb_branch_insn (GumExecBlock * block,
    const GumBranchTarget * target, arm_cc cc, arm_reg cc_reg,
    GumWriteback * writeback, GumGeneratorContext * gc);
static gboolean gum_exec_block_can_look_up_branch (GumExecBlock * block,
    const GumBranchTarget * target, const GumWriteback * writeback,
    GumGeneratorContext * gc);
static void gum_exec_block_write_arm_jmp_lookup (GumExecBlock * block,
    const GumBranchTarget * target, const GumWriteback * writeback,
    GumGeneratorContext * gc);
static void gum_exec_block_write_thumb_jmp_lookup (GumExecBlock * block,
    const GumBranchTarget * target, const GumWriteback * writeback,
    GumGeneratorContext * gc);
static void gum_branch_target_skip_writeback (const GumBranchTarget * target,
    const GumWriteback * writeback, GumBranchTarget * skipped);
static void gum_exec_block_write_arm_jmp_events (GumExecBlock * block,
    const GumBranchTarget * target, GumGeneratorContext * gc);
static void gum_exec_block_write_thumb_jmp_events (GumExecBlock * block,
    const GumBranchTarget * target, GumGeneratorContext * gc);
static GumLookupKeyForm gum_exec_block_branch_key_form (GumExecBlock * block,
    const GumBranchTarget * target, GumGeneratorContext * gc);
static void gum_exec_block_write_arm_branch_key (
    const GumBranchTarget * target, GumAddress pc, GumLookupKeyForm key_form,
    GumArmWriter * cw);
static arm_reg gum_exec_block_write_arm_branch_base (arm_reg base,
    arm_reg index, GumAddress pc, GumArmWriter * cw);
static void gum_exec_block_write_thumb_branch_key (
    const GumBranchTarget * target, GumAddress pc, GumLookupKeyForm key_form,
    GumThumbWriter * cw);
static arm_reg gum_exec_block_write_thumb_pc_into_temp (arm_reg index,
    GumAddress pc, GumThumbWriter * cw);
static void gum_exec_block_write_thumb_add_into_key (arm_reg base,
    arm_reg index, guint shift, GumThumbWriter * cw);
static void gum_exec_block_write_arm_writeback (
    const GumWriteback * writeback, GumArmWriter * cw);
static void gum_exec_block_write_thumb_writeback (
    const GumWriteback * writeback, GumThumbWriter * cw);
static void gum_exec_block_virtualize_arm_call_insn (GumExecBlock * block,
    const GumBranchTarget * target, arm_cc cc, GumGeneratorContext * gc);
static void gum_exec_block_virtualize_thumb_call_insn (GumExecBlock * block,
    const GumBranchTarget * target, GumGeneratorContext * gc);
static void gum_exec_block_write_arm_linked_call (GumExecBlock * block,
    const GumBranchTarget * target, gpointer ret_real_address,
    GumGeneratorContext * gc);
static void gum_exec_block_write_thumb_linked_call (GumExecBlock * block,
    const GumBranchTarget * target, gpointer ret_real_address,
    GumGeneratorContext * gc);
static gboolean gum_exec_block_can_link_call (GumExecBlock * block,
    const GumBranchTarget * target, GumGeneratorContext * gc);
static gboolean gum_exec_block_excludes_call (GumExecBlock * block,
    gconstpointer address, GumGeneratorContext * gc);
static gboolean gum_exec_block_can_look_up_call (GumExecBlock * block,
    const GumBranchTarget * target, GumGeneratorContext * gc);
static void gum_exec_block_write_arm_call_lookup (GumExecBlock * block,
    const GumBranchTarget * target, gpointer ret_real_address,
    GumGeneratorContext * gc);
static void gum_exec_block_write_thumb_call_lookup (GumExecBlock * block,
    const GumBranchTarget * target, gpointer ret_real_address,
    GumGeneratorContext * gc);
static void gum_exec_block_write_arm_call_events (GumExecBlock * block,
    const GumBranchTarget * target, gpointer ret_real_address,
    GumGeneratorContext * gc);
static void gum_exec_block_write_thumb_call_events (GumExecBlock * block,
    const GumBranchTarget * target, gpointer ret_real_address,
    GumGeneratorContext * gc);
static void gum_exec_block_write_arm_drop_stack_frame (GumExecBlock * block,
    gpointer ret_real_address, GumGeneratorContext * gc);
static void gum_exec_block_write_thumb_drop_stack_frame (GumExecBlock * block,
    gpointer ret_real_address, GumGeneratorContext * gc);
static void gum_exec_block_virtualize_arm_ret_insn (GumExecBlock * block,
    const GumBranchTarget * target, arm_cc cc, gboolean pop, guint16 mask,
    GumGeneratorContext * gc);
static void gum_exec_block_virtualize_thumb_ret_insn (GumExecBlock * block,
    const GumBranchTarget * target, gboolean pop, guint16 mask,
    GumGeneratorContext * gc);
static gboolean gum_exec_block_can_look_up_ret (GumExecBlock * block,
    const GumBranchTarget * target, gboolean pop, guint16 mask,
    GumGeneratorContext * gc);
static void gum_exec_block_write_arm_ret_lookup (GumExecBlock * block,
    const GumBranchTarget * target, gboolean pop, guint16 mask,
    GumGeneratorContext * gc);
static void gum_exec_block_write_thumb_ret_lookup (GumExecBlock * block,
    const GumBranchTarget * target, gboolean pop, guint16 mask,
    GumGeneratorContext * gc);
static void gum_exec_block_write_arm_ret_lookup_code (GumExecCtx * ctx,
    GumExecBlock * block, const GumBranchTarget * target, gboolean pop,
    guint16 mask, GumLookupKeyForm key_form, GumArmWriter * cw);
static void gum_exec_block_write_thumb_ret_lookup_code (GumExecCtx * ctx,
    GumExecBlock * block, const GumBranchTarget * target, gboolean pop,
    guint16 mask, GumLookupKeyForm key_form, GumThumbWriter * cw);
static void gum_exec_block_write_arm_lookup_key (
    const GumBranchTarget * target, GumLookupKeyForm key_form,
    GumArmWriter * cw);
static void gum_exec_block_write_thumb_lookup_key (
    const GumBranchTarget * target, GumLookupKeyForm key_form,
    GumThumbWriter * cw);
static void gum_exec_block_write_arm_pop_to_shadow (guint16 mask,
    GumArmWriter * cw);
static void gum_exec_block_write_thumb_pop_to_shadow (guint16 mask,
    GumThumbWriter * cw);
static void gum_exec_block_write_thumb_pop_run (guint16 run,
    GumThumbWriter * cw);
static void gum_exec_block_begin_thumb1_lookup (GumThumbWriter * cw,
    GumArmWriter * aw);
static void gum_exec_block_end_thumb1_lookup (GumArmWriter * aw,
    GumGeneratorContext * gc);
static void gum_exec_block_write_arm_ic_lookup (GumExecBlock * block,
    GumIcFallback fallback, GumArmWriter * cw);
static void gum_write_arm_branch_target_lookup (GumCodeStore * store,
    GumIcFallback fallback, gconstpointer miss, GumArmWriter * cw);
static void gum_exec_block_write_thumb_ic_lookup (GumExecBlock * block,
    GumIcFallback fallback, GumThumbWriter * cw);
static gsize gum_ic_fallback_offset (GumIcFallback fallback);
static GumIcEntry ** gum_exec_block_new_ic_table (GumExecBlock * block,
    guint * n);
static void gum_exec_block_write_arm_ic_compare (gconstpointer miss,
    GumArmWriter * cw);
static void gum_exec_block_write_thumb_ic_compare (gconstpointer miss,
    GumThumbWriter * cw);
static void gum_exec_block_write_arm_ic_hit (GumArmWriter * cw);
static void gum_exec_block_write_thumb_ic_hit (GumThumbWriter * cw);
static void gum_exec_block_write_arm_ic_miss (GumArmWriter * cw);
static void gum_exec_block_write_thumb_ic_miss (GumThumbWriter * cw);
static void gum_exec_block_write_arm_ret_miss (GumExecBlock * block,
    GumGeneratorContext * gc);
static void gum_exec_block_write_thumb_ret_miss (GumExecBlock * block,
    GumGeneratorContext * gc);
static void gum_exec_block_write_arm_backpatch_inline_cache (
    GumExecBlock * block, GumIcFallback fallback, GumGeneratorContext * gc);
static void gum_exec_block_write_thumb_backpatch_inline_cache (
    GumExecBlock * block, GumIcFallback fallback, GumGeneratorContext * gc);
static GumExecCtxBackpatchFunc gum_ic_fallback_backpatch_func (
    GumIcFallback fallback);
static void gum_exec_ctx_backpatch_inline_cache (GumExecBlock * block,
    GumExecCtx * ctx, GumExecBlock * from, gpointer from_insn);
static void gum_exec_ctx_backpatch_call_inline_cache (GumExecBlock * block,
    GumExecCtx * ctx, GumExecBlock * from, gpointer from_insn);
static void gum_exec_ctx_publish_ic_target (GumExecCtx * ctx,
    GumExecBlock * block, GumExecBlock * from, gpointer from_insn,
    GumIcFallback fallback);
static void gum_exec_block_virtualize_arm_svc_insn (GumExecBlock * block,
    GumGeneratorContext * gc);
#if defined (HAVE_LINUX) && __ARM_ARCH < 7
static void gum_exec_block_write_arm_svc_dispatch (GumExecCtx * ctx,
    GumArmWriter * cw, guint32 svc, GumAddress clone_code,
    gconstpointer not_clone);
static void gum_exec_block_write_arm_clone_svc (GumExecCtx * ctx,
    GumArmWriter * cw, guint32 svc, GumAddress done, GumAddress child_resume);
#endif
static void gum_exec_block_virtualize_thumb_svc_insn (GumExecBlock * block,
    GumGeneratorContext * gc);
#ifdef HAVE_QNX
static void gum_exec_block_write_arm_kernel_call_return (GumExecBlock * block,
    GumGeneratorContext * gc);
static void gum_exec_block_write_thumb_kernel_call_return (
    GumExecBlock * block, GumGeneratorContext * gc);
#endif
#if defined (HAVE_LINUX) && __ARM_ARCH < 7
static void gum_exec_block_write_thumb_svc_in_arm (GumExecBlock * block,
    GumGeneratorContext * gc);
#endif

static void gum_exec_block_write_arm_handle_kuser_helper (GumExecBlock * block,
    const GumBranchTarget * target, GumGeneratorContext * gc);
static void gum_exec_block_write_thumb_handle_kuser_helper (
    GumExecBlock * block, const GumBranchTarget * target,
    GumGeneratorContext * gc);
static void gum_exec_block_write_arm_call_switch_block (GumExecBlock * block,
    const GumBranchTarget * target, GumExecCtxReplaceCurrentBlockFunc gate,
    GumGeneratorContext * gc);
static void gum_exec_block_write_thumb_call_switch_block (GumExecBlock * block,
    const GumBranchTarget * target, GumExecCtxReplaceCurrentBlockFunc gate,
    GumGeneratorContext * gc);
static GumExecCtxReplaceCurrentBlockFunc gum_select_entry_gate (
    const GumBranchTarget * target,
    GumExecCtxReplaceCurrentBlockFunc direct_gate,
    GumExecCtxReplaceCurrentBlockFunc indirect_gate);

static void gum_exec_block_dont_virtualize_arm_insn (GumExecBlock * block,
    GumGeneratorContext * gc);
static void gum_exec_block_dont_virtualize_thumb_insn (GumExecBlock * block,
    GumGeneratorContext * gc);

static void gum_exec_block_write_arm_handle_excluded (GumExecBlock * block,
    const GumBranchTarget * target, gboolean call, GumGeneratorContext * gc);
static void gum_exec_block_write_arm_divert_excluded_call (
    GumExecBlock * block, const GumBranchTarget * target,
    GumArmWriter * fast_writer, GumGeneratorContext * gc);
static void gum_exec_block_write_arm_check_excluded (
    const GumBranchTarget * target, GumCheckExcludedFunc check,
    gconstpointer not_excluded, GumGeneratorContext * gc);
static void gum_exec_block_write_arm_excluded_call (GumExecBlock * block,
    GumGeneratorContext * gc);
static void gum_exec_block_write_arm_excluded_jump (GumExecBlock * block,
    GumGeneratorContext * gc);
static void gum_exec_block_write_thumb_handle_excluded (GumExecBlock * block,
    const GumBranchTarget * target, gboolean call, GumGeneratorContext * gc);
static void gum_exec_block_write_thumb_divert_excluded_call (
    GumExecBlock * block, const GumBranchTarget * target,
    GumThumbWriter * fast_writer, GumGeneratorContext * gc);
static void gum_exec_block_write_thumb_check_excluded (
    const GumBranchTarget * target, GumCheckExcludedFunc check,
    gconstpointer not_excluded, GumGeneratorContext * gc);
static void gum_exec_block_write_thumb_excluded_call (GumExecBlock * block,
    GumGeneratorContext * gc);
static void gum_exec_block_write_arm_departure_check (GumExecBlock * block,
    GumGeneratorContext * gc);
static void gum_exec_block_write_thumb_departure_check (GumExecBlock * block,
    GumGeneratorContext * gc);
static void gum_exec_block_write_thumb_excluded_jump (GumExecBlock * block,
    GumGeneratorContext * gc);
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
static gsize gum_exec_block_write_arm_call_link_site (GumExecBlock * block,
    gpointer ret_real_address, GumGeneratorContext * gc);
static gsize gum_exec_block_write_thumb_call_link_site (GumExecBlock * block,
    gpointer ret_real_address, GumGeneratorContext * gc);
static void gum_exec_block_write_arm_backpatch_call (GumExecBlock * block,
    gsize link_offset, gconstpointer target, GumGeneratorContext * gc);
static void gum_exec_block_write_thumb_backpatch_call (GumExecBlock * block,
    gsize link_offset, gconstpointer target, GumGeneratorContext * gc);
static void gum_exec_block_note_link (GumExecBlock * block, gsize link_offset,
    gconstpointer target);
static void gum_exec_block_write_arm_handle_continue (GumExecBlock * block,
    GumGeneratorContext * gc);
static void gum_exec_block_write_thumb_handle_continue (GumExecBlock * block,
    GumGeneratorContext * gc);
static void gum_exec_block_write_arm_continuation (GumExecBlock * block,
    gpointer real_address, GumGeneratorContext * gc);
static void gum_exec_block_write_thumb_continuation (GumExecBlock * block,
    gpointer real_address, GumGeneratorContext * gc);
static void gum_exec_block_write_arm_call_continuation_gate (
    GumExecBlock * block, gpointer real_address, GumGeneratorContext * gc);
static void gum_exec_block_write_thumb_call_continuation_gate (
    GumExecBlock * block, gpointer real_address, GumGeneratorContext * gc);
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

static gboolean gum_exec_ctx_tracks_depth (GumExecCtx * ctx);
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
static GumIcEntry ** gum_no_branch_targets;
static gpointer gum_departure_gate;

#ifdef HAVE_LINUX
static const guint32 gum_kuser_helpers[] =
{
  0xffff0fa0, /* __kernel_memory_barrier */
  0xffff0fc0, /* __kernel_cmpxchg */
  0xffff0fe0, /* __kernel_get_tls */
  0xffff0f60, /* __kernel_cmpxchg64 */
};
#endif

gboolean
gum_stalker_is_supported (void)
{
  return TRUE;
}

static void
gum_generator_context_put_adjust_reg (GumGeneratorContext * gc,
                                      arm_reg reg,
                                      gssize delta)
{
  if (delta > 0)
    gum_generator_context_put_add_reg_reg_imm (gc, reg, reg, delta);
  else if (delta < 0)
    gum_generator_context_put_sub_reg_reg_imm (gc, reg, reg, -delta);
}

static void
gum_generator_context_release_borrowed_regs (GumExecBlock * block,
                                             GumGeneratorContext * gc)
{
  gum_generator_context_release_regs (block, gc, gc->borrowed_regs);
}

static void
gum_generator_context_release_regs (GumExecBlock * block,
                                    GumGeneratorContext * gc,
                                    guint16 mask)
{
  guint16 released = gc->borrowed_regs & mask;
  arm_reg base = ARM_REG_INVALID;
  guint i;

  if (released == 0)
    return;

  for (i = 0; i != GUM_SCRATCH_REG_COUNT; i++)
  {
    arm_reg reg = gum_scratch_regs[i];

    if ((released & (1 << (reg - ARM_REG_R0))) == 0)
      continue;

    if (base == ARM_REG_INVALID)
    {
      base = reg;
      gum_generator_context_put_load_frame (gc, gc->ctx, base);
    }
    else
    {
      gum_generator_context_put_ldr_offset (gc, reg, base,
          gum_scratch_shadow_offset (reg));
    }
  }
  gum_generator_context_put_ldr_offset (gc, base, base,
      gum_scratch_shadow_offset (base));

  gc->borrowed_regs &= ~released;
  if (gc->user_data_reg != ARM_REG_INVALID &&
      (released & (1 << (gc->user_data_reg - ARM_REG_R0))) != 0)
  {
    gc->user_data_reg = ARM_REG_INVALID;
  }
}

static void
gum_generator_context_lend_scratch_regs (GumGeneratorContext * gc,
                                         guint16 withheld)
{
  arm_reg lent[GUM_SCRATCH_REG_COUNT];
  guint n_lent = 0;
  guint i;

  for (i = 0; i != GUM_SCRATCH_REG_COUNT; i++)
  {
    arm_reg reg = gum_scratch_regs[i];

    if ((withheld & (1 << (reg - ARM_REG_R0))) == 0 &&
        reg != gc->user_data_reg)
    {
      lent[n_lent++] = reg;
    }
  }

  if (gc->user_data_reg != ARM_REG_INVALID &&
      (withheld & (1 << (gc->user_data_reg - ARM_REG_R0))) == 0)
  {
    lent[n_lent++] = gc->user_data_reg;
  }

  if (gc->is_thumb)
    gum_thumb_relocator_set_scratch_regs (gc->thumb_relocator, lent, n_lent);
  else
    gum_arm_relocator_set_scratch_regs (gc->arm_relocator, lent, n_lent);
}

static void
gum_generator_context_withhold_scratch_regs (GumGeneratorContext * gc)
{
  if (gc->is_thumb)
    gum_thumb_relocator_set_scratch_regs (gc->thumb_relocator, NULL, 0);
  else
    gum_arm_relocator_set_scratch_regs (gc->arm_relocator, NULL, 0);
}

static void
gum_generator_context_collect_clobbered_regs (GumGeneratorContext * gc)
{
  guint16 clobbered;
  arm_reg user_data_reg = gc->user_data_reg;

  if (gc->is_thumb)
    clobbered = gum_thumb_relocator_get_clobbered_regs (gc->thumb_relocator);
  else
    clobbered = gum_arm_relocator_get_clobbered_regs (gc->arm_relocator);

  gc->borrowed_regs |= clobbered;

  if (user_data_reg != ARM_REG_INVALID &&
      (clobbered & (1 << (user_data_reg - ARM_REG_R0))) != 0)
  {
    gum_generator_context_put_load_user_data (gc, user_data_reg);
  }
}

static void
gum_generator_context_put_load_user_data (GumGeneratorContext * gc,
                                          arm_reg reg)
{
  gum_generator_context_put_load_frame (gc, gc->ctx, reg);
  gum_generator_context_put_ldr_offset (gc, reg, reg,
      G_STRUCT_OFFSET (GumExecCtxFrame, user_data));
}

static void
gum_generator_context_write_through_insn (GumExecBlock * block,
                                          GumGeneratorContext * gc)
{
  gum_generator_context_write_through_mask (block, gc,
      gum_instruction_written_scratch_mask (gc));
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
    gum_generator_context_release_borrowed_regs (block, gc);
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
  guint16 touched = gum_instruction_touched_scratch_mask (gc);
  guint i;

  for (i = 0; i != GUM_SCRATCH_REG_COUNT; i++)
  {
    arm_reg reg = gum_scratch_regs[i];

    if ((touched & (1 << (reg - ARM_REG_R0))) == 0)
      return reg;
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
  guint16 read, written;

  gum_insn_get_scratch_access (gc, insn, &read, &written);

  return written;
}

static guint16
gum_insn_touched_scratch_mask (GumGeneratorContext * gc,
                               const cs_insn * insn)
{
  guint16 read, written;

  gum_insn_get_scratch_access (gc, insn, &read, &written);

  return read | written;
}

static void
gum_insn_get_scratch_access (GumGeneratorContext * gc,
                             const cs_insn * insn,
                             guint16 * read,
                             guint16 * written)
{
  cs_regs regs_read, regs_written;
  uint8_t num_regs_read, num_regs_written;
  guint16 unannotated;
  uint16_t writeback_base;

  cs_regs_access (gum_instruction_capstone (gc), insn, regs_read,
      &num_regs_read, regs_written, &num_regs_written);

  unannotated = gum_scratch_mask_of_unannotated_operands (insn);

  *read = gum_scratch_mask_of_regs (regs_read, num_regs_read) | unannotated;
  *written = gum_scratch_mask_of_regs (regs_written, num_regs_written) |
      unannotated;

  writeback_base = gum_insn_writeback_base (insn);
  if (writeback_base != (uint16_t) ARM_REG_INVALID)
    *written |= gum_scratch_mask_of_regs (&writeback_base, 1);
}

static guint16
gum_scratch_mask_of_regs (const uint16_t * regs,
                          guint n_regs)
{
  guint16 mask = 0;
  guint i, j;

  for (i = 0; i != n_regs; i++)
  {
    for (j = 0; j != GUM_SCRATCH_REG_COUNT; j++)
    {
      if (regs[i] == gum_scratch_regs[j])
        mask |= 1 << (regs[i] - ARM_REG_R0);
    }
  }

  return mask;
}

static guint16
gum_scratch_mask_of_unannotated_operands (const cs_insn * insn)
{
  const cs_arm * arm = &insn->detail->arm;
  guint16 mask = 0;
  guint i;

  for (i = 0; i != arm->op_count; i++)
  {
    const cs_arm_op * op = &arm->operands[i];
    uint16_t reg;

    if (op->type != ARM_OP_REG || op->access != 0)
      continue;

    reg = op->reg;
    mask |= gum_scratch_mask_of_regs (&reg, 1);
  }

  return mask;
}

static arm_reg
gum_insn_writeback_base (const cs_insn * insn)
{
  const cs_arm * arm = &insn->detail->arm;
  guint i;

  if (!arm->writeback && !gum_insn_is_post_indexed_by_register (insn))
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
gum_insn_is_post_indexed_by_register (const cs_insn * insn)
{
  const cs_arm * arm = &insn->detail->arm;

  switch (insn->id)
  {
    case ARM_INS_VLD1:
    case ARM_INS_VLD2:
    case ARM_INS_VLD3:
    case ARM_INS_VLD4:
    case ARM_INS_VST1:
    case ARM_INS_VST2:
    case ARM_INS_VST3:
    case ARM_INS_VST4:
      return arm->op_count >= 2 &&
          arm->operands[arm->op_count - 2].type == ARM_OP_MEM &&
          arm->operands[arm->op_count - 1].type == ARM_OP_REG;
    default:
      return FALSE;
  }
}

static guint16
gum_instruction_written_scratch_mask (GumGeneratorContext * gc)
{
  gum_instruction_ensure_scratch_access (gc);

  return gc->instruction->scratch_written;
}

static guint16
gum_instruction_touched_scratch_mask (GumGeneratorContext * gc)
{
  gum_instruction_ensure_scratch_access (gc);

  return gc->instruction->scratch_read | gc->instruction->scratch_written;
}

static void
gum_instruction_ensure_scratch_access (GumGeneratorContext * gc)
{
  GumInstruction * instruction = gc->instruction;

  if (instruction->scratch_access_known)
    return;

  gum_insn_get_scratch_access (gc, instruction->ci,
      &instruction->scratch_read, &instruction->scratch_written);
  instruction->scratch_access_known = TRUE;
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
gum_generator_context_put_pop_into_cpu_context (
    GumGeneratorContext * gc,
    const GumBranchIndirectRegOffset * value,
    guint16 mask)
{
  gssize first_offset, write_back_delta;
  guint offset = 0;
  guint i;

  gum_generator_context_put_load_real_register (gc, ARM_REG_R1, value->reg);

  first_offset = value->offset - (4 * (gssize) gum_count_bits_set (mask));
  gum_generator_context_put_adjust_reg (gc, ARM_REG_R1, first_offset);

  for (i = 0; i != 16; i++)
  {
    if ((mask & (1 << i)) == 0)
      continue;

    gum_generator_context_put_ldr_offset (gc, ARM_REG_R0, ARM_REG_R1, offset);
    gum_generator_context_put_store_real_register (gc,
        gum_arm_reg_from_index (i), ARM_REG_R0);
    offset += 4;
  }

  if (value->write_back_offset != 0)
  {
    write_back_delta = value->write_back_offset - first_offset;
    gum_generator_context_put_adjust_reg (gc, ARM_REG_R1, write_back_delta);
    gum_generator_context_put_store_real_register (gc, value->reg,
        ARM_REG_R1);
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
  object_class->get_property = gum_stalker_get_property;
  object_class->set_property = gum_stalker_set_property;

  g_object_class_install_property (object_class, PROP_IC_ENTRIES,
      g_param_spec_uint ("ic-entries", "IC Entries", "Inline Cache Entries",
      2, 32, 2, G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY |
      G_PARAM_STATIC_STRINGS));

  gum_thread_exit_address = gum_find_thread_exit_implementation ();
  gum_no_branch_targets = gum_memory_allocate (NULL,
      _gum_code_store_compute_branch_targets_size (
        GUM_STALKER_SHARED_BRANCH_TARGET_INDEX_BITS),
      gum_query_page_size (), GUM_PAGE_RW);
  _gum_code_store_vacate_ic_slots (gum_no_branch_targets,
      ((gsize) 1 << GUM_STALKER_SHARED_BRANCH_TARGET_INDEX_BITS) + 1);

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
      GUM_ALIGN_SIZE (GUM_STALKER_CODE_SLAB_SIZE_DYNAMIC, page_size);
  self->slow_slab_size_dynamic =
      GUM_ALIGN_SIZE (GUM_STALKER_SLOW_SLAB_SIZE_DYNAMIC, page_size);
  self->data_slab_size_dynamic =
      GUM_ALIGN_SIZE (GUM_DATA_SLAB_SIZE_DYNAMIC, page_size);
  self->scratch_slab_size = GUM_ALIGN_SIZE (GUM_SCRATCH_SLAB_SIZE, page_size);
  self->ctx_header_size = GUM_ALIGN_SIZE (sizeof (GumExecCtx), page_size);
  self->ctx_size =
      self->ctx_header_size +
      self->frames_size +
      self->thunks_size +
      0;
  self->shared_code_range_size = GUM_SHARED_CODE_RANGE_SIZE;
  self->private_code_range_size = GUM_PRIVATE_CODE_RANGE_SIZE;
  self->entry_reach = G_MAXSIZE;
  self->cache_image_span_size = GUM_CACHE_IMAGE_SPAN_SIZE;
  self->cache_image_growth_limit = G_MAXSIZE;
  self->cache_load_mode = GUM_STALKER_CACHE_LOAD_AUTOMATIC;
  self->range_header_size = GUM_ALIGN_SIZE (sizeof (GumStoreRange), page_size);
  self->store_header_size = GUM_ALIGN_SIZE (sizeof (GumCodeStore), page_size);

  self->frames_offset = self->ctx_header_size;
  self->thunks_offset = self->frames_offset + self->frames_size;
  self->code_slab_offset = self->store_header_size;
  self->pool_slab_offset =
      self->code_slab_offset + self->code_slab_size_initial;

  self->page_size = page_size;
  self->cpu_features = gum_query_cpu_features ();
  if (gum_cpu_implements_armv7 ())
    self->cpu_features |= GUM_ARM_CODE_ALU_WRITES_INTERWORK;
  if (gum_query_rwx_support () != GUM_RWX_NONE)
    self->code_write_mode = GUM_CODE_WRITE_IN_PLACE;
  else
    self->code_write_mode = GUM_CODE_WRITE_WHILE_THAWED;
  self->uses_thread_cells = _gum_stalker_exec_ctx_slot.has_layout;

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

  _gum_stalker_finalize_cache (self);

  g_assert (self->contexts == NULL);
  g_mutex_clear (&self->mutex);

  G_OBJECT_CLASS (gum_stalker_parent_class)->finalize (object);
}

static void
gum_stalker_get_property (GObject * object,
                          guint property_id,
                          GValue * value,
                          GParamSpec * pspec)
{
  GumStalker * self = GUM_STALKER (object);

  switch (property_id)
  {
    case PROP_IC_ENTRIES:
      g_value_set_uint (value, self->ic_entries);
      break;
    default:
      G_OBJECT_WARN_INVALID_PROPERTY_ID (object, property_id, pspec);
  }
}

static void
gum_stalker_set_property (GObject * object,
                          guint property_id,
                          const GValue * value,
                          GParamSpec * pspec)
{
  GumStalker * self = GUM_STALKER (object);

  switch (property_id)
  {
    case PROP_IC_ENTRIES:
      self->ic_entries = g_value_get_uint (value);
      break;
    default:
      G_OBJECT_WARN_INVALID_PROPERTY_ID (object, property_id, pspec);
  }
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
  if (ctx->activation_target != NULL)
    return FALSE;

  if (gum_is_kuser_helper (address))
    return TRUE;

  return _gum_code_store_is_excluding_call (ctx->store, address);
}

gboolean
_gum_stalker_is_excluding (GumStalker * self,
                           gconstpointer address)
{
  GArray * exclusions = self->exclusions;
  guint i;

  for (i = 0; i != exclusions->len; i++)
  {
    GumMemoryRange * r = &g_array_index (exclusions, GumMemoryRange, i);

    if (GUM_MEMORY_RANGE_INCLUDES (r, GUM_ADDRESS (address)))
      return TRUE;
  }

  return FALSE;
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

  _gum_stalker_flush_caches (self);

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
  GSList * cur;

rescan:
  GUM_STALKER_LOCK (self);

  for (cur = self->contexts; cur != NULL; cur = cur->next)
  {
    GumExecCtx * ctx = cur->data;

    if (ctx->run_holds == 0 &&
        (gum_exec_ctx_has_departed (ctx) ||
         !gum_process_has_thread (ctx->thread_id) ||
         (gum_exec_ctx_is_leaving (ctx) &&
          gum_exec_ctx_has_left (ctx) &&
          !gum_stalker_is_resuming_into (self, ctx))))
    {
      self->contexts = g_slist_delete_link (self->contexts, cur);
      GUM_STALKER_UNLOCK (self);

      gum_stalker_destroy_unlinked_exec_ctx (self, ctx);

      goto rescan;
    }

    if (g_atomic_int_get (&ctx->state) == GUM_EXEC_CTX_UNFOLLOW_PENDING &&
        ctx->purpose == GUM_EXEC_CTX_FOR_FOLLOW &&
        _gum_code_store_is_shareable (ctx->store))
    {
      gum_exec_ctx_request_departure (ctx);
    }
  }

  have_pending_garbage = self->contexts != NULL;

  GUM_STALKER_UNLOCK (self);

  return have_pending_garbage;
}

static gboolean
gum_exec_ctx_is_leaving (GumExecCtx * ctx)
{
  return g_atomic_int_get (&ctx->state) == GUM_EXEC_CTX_DESTROY_PENDING &&
      ctx->purpose == GUM_EXEC_CTX_FOR_RUN_ON_THREAD;
}

static gboolean
gum_exec_ctx_has_left (GumExecCtx * ctx)
{
  GumDisinfectContext dc;

  if (ctx->thread_id == gum_process_get_current_thread_id ())
    return TRUE;

  dc.exec_ctx = ctx;
  dc.success = FALSE;

  gum_process_modify_thread (ctx->thread_id, gum_exec_ctx_check_left, &dc,
      GUM_MODIFY_THREAD_FLAGS_NONE);

  return dc.success;
}

static void
gum_exec_ctx_check_left (GumThreadId thread_id,
                         GumCpuContext * cpu_context,
                         gpointer user_data)
{
  GumDisinfectContext * dc = user_data;

  dc->success = !gum_exec_ctx_is_in_use_by (dc->exec_ctx, cpu_context);
}

static gboolean
gum_stalker_is_resuming_into (GumStalker * self,
                              GumExecCtx * ctx)
{
  GSList * cur;

  for (cur = self->contexts; cur != NULL; cur = cur->next)
  {
    GumExecCtx * other = cur->data;

    if (other != ctx &&
        other->thread_id == ctx->thread_id &&
        other->purpose == GUM_EXEC_CTX_FOR_RUN_ON_THREAD &&
        gum_exec_ctx_is_in_use_by (ctx, &other->interrupted_context))
    {
      return TRUE;
    }
  }

  return FALSE;
}

static gboolean
gum_exec_ctx_is_in_use_by (GumExecCtx * ctx,
                           const GumCpuContext * cpu_context)
{
  const guint8 * pc = GSIZE_TO_POINTER (cpu_context->pc);
  const guint8 * sp = GSIZE_TO_POINTER (cpu_context->sp);
  const guint8 * thunks = ctx->thunks;

  return (pc >= thunks && pc < thunks + ctx->stalker->thunks_size) ||
      (sp >= (guint8 *) ctx->stack_base && sp < (guint8 *) ctx->stack_top);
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
      GUM_EXEC_CTX_FOR_FOLLOW, transformer, sink);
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
    _gum_code_store_request_summon (ctx->store);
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

GumStalkerTransformer *
_gum_stalker_get_current_transformer (void)
{
  return gum_stalker_get_exec_ctx ()->transformer;
}

GumStalkerTransformer *
_gum_stalker_get_current_store_transformer (void)
{
  return gum_stalker_get_exec_ctx ()->store->key.transformer;
}

GumThreadId
_gum_stalker_iterator_get_thread_id (GumStalkerIterator * self)
{
  return self->exec_context->thread_id;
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
    guint attempt;

    ctx.exec_ctx = gum_stalker_create_exec_ctx (self, thread_id,
        GUM_EXEC_CTX_FOR_FOLLOW, transformer, sink);

    if (gum_stalker_queue_behind_departing_exec_ctx (self, ctx.exec_ctx))
      return;

    for (attempt = 0; attempt != GUM_INFECT_MAX_ATTEMPTS; attempt++)
    {
      ctx.busy = FALSE;

      if (!gum_process_modify_thread (thread_id, gum_stalker_infect, &ctx,
          GUM_MODIFY_THREAD_FLAGS_NONE))
      {
        break;
      }

      if (!ctx.busy)
        break;

      g_usleep (G_USEC_PER_SEC / 1000);
    }

    if (ctx.exec_ctx != NULL)
      gum_stalker_destroy_exec_ctx (self, ctx.exec_ctx);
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

    gum_stalker_unfollow_exec_ctx (self, ctx);
  }
}

static void
gum_stalker_unfollow_exec_ctx (GumStalker * self,
                               GumExecCtx * ctx)
{
  if (!g_atomic_int_compare_and_exchange (&ctx->state, GUM_EXEC_CTX_ACTIVE,
      GUM_EXEC_CTX_UNFOLLOW_PENDING))
    return;

  if (ctx->purpose == GUM_EXEC_CTX_FOR_RUN_ON_THREAD)
    return;

  if (!gum_exec_ctx_has_executed (ctx))
  {
    GumDisinfectContext dc;

    dc.exec_ctx = ctx;
    dc.success = FALSE;

    gum_process_modify_thread (ctx->thread_id, gum_stalker_disinfect, &dc,
        GUM_MODIFY_THREAD_FLAGS_NONE);

    if (dc.success)
    {
      gum_stalker_destroy_exec_ctx (self, ctx);
      return;
    }
  }

  gum_exec_ctx_request_departure (ctx);
}

static gboolean
gum_stalker_queue_behind_departing_exec_ctx (GumStalker * self,
                                             GumExecCtx * ctx)
{
  GumSuccession succession;
  GumExecCtx * active;

  while ((succession = gum_stalker_try_queue_exec_ctx (self, ctx, &active)) !=
      GUM_SUCCESSION_NONE && succession != GUM_SUCCESSION_QUEUED)
  {
    if (succession == GUM_SUCCESSION_AWAITING_UNFOLLOW)
    {
      gum_stalker_unfollow_exec_ctx (self, active);
    }
    else
    {
      gum_stalker_garbage_collect (self);
      g_thread_yield ();
    }
  }

  return succession == GUM_SUCCESSION_QUEUED;
}

static GumSuccession
gum_stalker_try_queue_exec_ctx (GumStalker * self,
                                GumExecCtx * ctx,
                                GumExecCtx ** active)
{
  GumSuccession succession;
  GumExecCtx * latest, * predecessor;
  gboolean departing;
  GSList * cur;

  latest = NULL;
  predecessor = NULL;
  departing = FALSE;

  GUM_STALKER_LOCK (self);

  for (cur = self->contexts; cur != NULL; cur = cur->next)
  {
    GumExecCtx * candidate = cur->data;

    if (candidate == ctx || candidate->thread_id != ctx->thread_id)
      continue;

    if (gum_exec_ctx_has_departed (candidate))
      continue;

    if (g_atomic_int_get (&candidate->state) == GUM_EXEC_CTX_DESTROY_PENDING)
      departing = TRUE;

    if (latest == NULL)
      latest = candidate;
    else if (g_atomic_pointer_get (&candidate->successor) == latest)
      predecessor = candidate;
  }

  if (departing)
  {
    succession = GUM_SUCCESSION_AWAITING_DEPARTURE;
  }
  else if (latest == NULL)
  {
    succession = GUM_SUCCESSION_NONE;
  }
  else if (g_atomic_int_get (&latest->state) == GUM_EXEC_CTX_UNFOLLOW_PENDING)
  {
    if (g_atomic_pointer_compare_and_exchange (&latest->successor, NULL, ctx))
      succession = GUM_SUCCESSION_QUEUED;
    else
      succession = GUM_SUCCESSION_AWAITING_DEPARTURE;
  }
  else if (predecessor != NULL)
  {
    if (g_atomic_pointer_compare_and_exchange (&predecessor->successor, latest,
        ctx))
    {
      gum_exec_ctx_retire_unentered (latest);
      succession = GUM_SUCCESSION_QUEUED;
    }
    else
    {
      succession = GUM_SUCCESSION_AWAITING_DEPARTURE;
    }
  }
  else
  {
    *active = latest;
    succession = GUM_SUCCESSION_AWAITING_UNFOLLOW;
  }

  GUM_STALKER_UNLOCK (self);

  if (succession == GUM_SUCCESSION_AWAITING_DEPARTURE &&
      !gum_process_has_thread (ctx->thread_id))
  {
    succession = GUM_SUCCESSION_NONE;
  }

  return succession;
}

static void
gum_stalker_infect (GumThreadId thread_id,
                    GumCpuContext * cpu_context,
                    gpointer user_data)
{
  GumInfectContext * infect_context = user_data;
  GumExecCtx * ctx;
  guint32 pc;

  if ((cpu_context->cpsr & GUM_PSR_IT_MASK) != 0)
  {
    infect_context->busy = TRUE;
    return;
  }

  ctx = g_steal_pointer (&infect_context->exec_ctx);
  gum_exec_ctx_seed_scratch_shadow_from_cpu_context (ctx, cpu_context);

  if ((cpu_context->cpsr & GUM_PSR_T_BIT) == 0)
    pc = cpu_context->pc;
  else
    pc = cpu_context->pc + 1;

  ctx->current_block = gum_exec_ctx_obtain_block_for (ctx,
      GSIZE_TO_POINTER (pc), &ctx->frame->resume_at);

  if (gum_exec_ctx_maybe_unfollow (ctx, NULL))
  {
    infect_context->exec_ctx = ctx;
    return;
  }

  gum_exec_ctx_write_infect_thunk (ctx);

  gum_event_sink_start (ctx->sink);
  ctx->sink_started = TRUE;

  cpu_context->cpsr &= ~GUM_PSR_T_BIT;
  cpu_context->pc = GPOINTER_TO_SIZE (ctx->infect_thunk);
}

static gpointer
gum_exec_ctx_write_infect_thunk (GumExecCtx * ctx)
{
  GumStalker * stalker = ctx->stalker;
  GumArmWriter * cw;

  gum_spinlock_acquire (&ctx->store->code_lock);

  _gum_stalker_thaw (stalker, ctx->thunks, stalker->thunks_size);
  cw = &ctx->store->writers.arm_writer;
  gum_arm_writer_reset (cw, ctx->infect_thunk);

  gum_exec_ctx_write_arm_prolog (ctx, cw, GUM_ARM_PROLOG_ATTACHING);
  gum_arm_writer_put_call_address_with_arguments (cw,
      GUM_ADDRESS (gum_stalker_attach_exec_ctx), 1,
      GUM_ARG_ADDRESS, GUM_ADDRESS (ctx));
  gum_exec_ctx_write_arm_epilog_and_resume (ctx, cw);

  gum_arm_writer_flush (cw);
  _gum_stalker_freeze (stalker, cw->base, gum_arm_writer_offset (cw));

  _gum_code_store_unlock (ctx->store);

  return ctx->infect_thunk;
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
gum_exec_ctx_request_departure (GumExecCtx * ctx)
{
  if (ctx->thread_id != gum_process_get_current_thread_id ())
  {
    gum_process_modify_thread (ctx->thread_id,
        gum_exec_ctx_hold_imminent_departure, ctx,
        GUM_MODIFY_THREAD_FLAGS_NONE);
  }

  _gum_code_store_request_summon (ctx->store);
}

static void
gum_exec_ctx_hold_imminent_departure (GumThreadId thread_id,
                                      GumCpuContext * cpu_context,
                                      gpointer user_data)
{
  GumExecCtx * ctx = user_data;
  gconstpointer pc;
  GumExecBlockFlags mode;

  pc = GSIZE_TO_POINTER (cpu_context->pc & ~1);
  mode = ((cpu_context->cpsr & GUM_PSR_T_BIT) != 0) ? GUM_EXEC_BLOCK_THUMB : 0;

  if (g_atomic_int_get (&ctx->state) != GUM_EXEC_CTX_UNFOLLOW_PENDING ||
      !_gum_code_store_contains (ctx->store, pc) ||
      gum_is_next_to_system_call (pc, mode) ||
      pc == ctx->departure_hold_pc)
  {
    return;
  }

  ctx->departure_hold_pc = pc;

  if (g_atomic_int_compare_and_exchange (&ctx->departure_held, FALSE, TRUE))
    _gum_code_store_hold_departure (ctx->store);
  else
    _gum_code_store_renew_departure_hold (ctx->store);
}

static gboolean
gum_is_next_to_system_call (gconstpointer pc,
                            GumExecBlockFlags mode)
{
  if (mode == GUM_EXEC_BLOCK_THUMB)
  {
    const guint16 * insn = pc;

    return (GUINT16_FROM_LE (insn[-1]) & 0xff00) == 0xdf00 ||
        (GUINT16_FROM_LE (insn[0]) & 0xff00) == 0xdf00;
  }
  else
  {
    const guint32 * insn = pc;

    return (GUINT32_FROM_LE (insn[-1]) & 0x0f000000) == 0x0f000000 ||
        (GUINT32_FROM_LE (insn[0]) & 0x0f000000) == 0x0f000000;
  }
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

  gum_spinlock_acquire (&ctx->store->code_lock);
  _gum_code_store_await_activation (ctx->store, ctx, target);
  _gum_code_store_unlock (ctx->store);

  if (!_gum_code_store_contains (ctx->store, ret_addr))
  {
    gpointer code_address;

    ctx->current_block =
        gum_exec_ctx_obtain_block_for (ctx, ret_addr, &code_address);

    if (gum_exec_ctx_maybe_unfollow (ctx, ret_addr))
    {
      gum_exec_ctx_mark_departed (ctx);
      return ret_addr;
    }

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
  gum_exec_ctx_complete_activation (ctx);

  if (_gum_code_store_contains (ctx->store, ret_addr))
  {
    ctx->pending_calls--;

    return ctx->pending_return_location;
  }

  return ret_addr;
}

static void
gum_exec_ctx_complete_activation (GumExecCtx * ctx)
{
  GumCodeStore * store = ctx->store;

  gum_spinlock_acquire (&store->code_lock);
  ctx->activation_target = NULL;
  _gum_code_store_forget_activation (store, ctx);
  _gum_code_store_unlock (store);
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

  gum_exec_ctx_withhold_branch_targets (ctx);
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
    case GUM_BACKPATCH_INLINE_CACHE:
    {
      gum_exec_ctx_publish_ic_target (ctx, block_to, block_from, from_insn,
          GUM_IC_FALLBACK_JUMP_TARGETS);
      break;
    }
    case GUM_BACKPATCH_CALL_INLINE_CACHE:
    {
      gum_exec_ctx_publish_ic_target (ctx, block_to, block_from, from_insn,
          GUM_IC_FALLBACK_CALL_TARGETS);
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

  block = _gum_code_store_lookup_block (ctx->store, address);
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

gboolean
_gum_stalker_backpatch_links_blocks (const GumBackpatch * backpatch)
{
  return backpatch->type == GUM_BACKPATCH_ARM ||
      backpatch->type == GUM_BACKPATCH_THUMB;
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
  GumCodeStore * store = ctx->store;
  GumExecBlock * block;
  GumExecBlock * image_block;

  gum_spinlock_acquire (&store->code_lock);

  block = _gum_address_map_lookup (&store->mappings, address);
  if (block != NULL)
    gum_stalker_invalidate_block (ctx, block, activation);
  _gum_code_store_forget_detached_block (store, address);

  image_block = _gum_code_store_lookup_image_block (store, address);
  if (image_block != NULL && image_block != block)
    gum_stalker_invalidate_block (ctx, image_block, activation);

  _gum_code_store_unlock (store);
}

static void
gum_stalker_invalidate_block (GumExecCtx * ctx,
                              GumExecBlock * block,
                              GumActivation * activation)
{
  if (_gum_code_store_is_shareable (ctx->store) || ctx == activation->ctx)
  {
    _gum_exec_block_invalidate (block);
  }
  else if (g_atomic_int_get (&ctx->state) < GUM_EXEC_CTX_DESTROY_PENDING)
  {
    gum_process_modify_thread (ctx->thread_id,
        gum_stalker_invalidate_block_owned_by_thread, block,
        GUM_MODIFY_THREAD_FLAGS_NONE);
  }
}

static void
gum_stalker_invalidate_block_owned_by_thread (GumThreadId thread_id,
                                              GumCpuContext * cpu_context,
                                              gpointer user_data)
{
  GumExecBlock * block = user_data;

  _gum_exec_block_invalidate (block);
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

gboolean
_gum_stalker_run_on_thread (GumStalker * self,
                            GumThreadId thread_id,
                            GumStalkerRunOnThreadFunc func,
                            gpointer data)
{
  GumExecCtx * ctx;
  gint64 started;
  guint attempts;

  ctx = gum_stalker_create_exec_ctx (self, thread_id,
      GUM_EXEC_CTX_FOR_RUN_ON_THREAD, NULL, NULL);
  gum_exec_ctx_write_run_thunk (ctx, func, data);

  started = g_get_monotonic_time ();
  attempts = 0;
  do
  {
    GumRunHijack hijack;
    gboolean modified;

    gum_run_hijack_init (&hijack, ctx);
    modified = gum_process_modify_thread (thread_id,
        gum_exec_ctx_hijack_for_run, &hijack, GUM_MODIFY_THREAD_FLAGS_NONE);
    gum_run_hijack_release_holds (&hijack);

    if (!modified)
      break;

    if (hijack.outcome == GUM_RUN_HIJACKED)
      return TRUE;

    _gum_stalker_back_off_run_retry (started);
  }
  while (!_gum_stalker_run_retry_has_expired (started, ++attempts));

  gum_stalker_destroy_exec_ctx (self, ctx);

  return FALSE;
}

static void
gum_exec_ctx_write_run_thunk (GumExecCtx * ctx,
                              GumStalkerRunOnThreadFunc func,
                              gpointer data)
{
  GumStalker * stalker = ctx->stalker;
  GumArmWriter cw;
  const guint32 no_target = 0;

  _gum_stalker_thaw (stalker, ctx->thunks, stalker->thunks_size);
  gum_arm_writer_init (&cw, ctx->infect_thunk);
  cw.cpu_features = stalker->cpu_features;
  cw.call_addressing = ctx->store->writers.call_addressing;

  ctx->infect_body = GUM_ADDRESS (gum_arm_writer_cur (&cw));

  gum_exec_ctx_write_arm_prolog (ctx, &cw, GUM_ARM_PROLOG_ATTACHING);

  gum_arm_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (func), 2,
      GUM_ARG_ADDRESS, GUM_ADDRESS (&ctx->interrupted_context),
      GUM_ARG_ADDRESS, GUM_ADDRESS (data));

  gum_arm_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (gum_exec_ctx_retire_run), 1,
      GUM_ARG_ADDRESS, GUM_ADDRESS (ctx));

  gum_exec_ctx_write_arm_epilog (ctx, &cw);

  gum_arm_writer_put_ldr_reg_reg_offset (&cw, ARM_REG_PC, ARM_REG_PC, -4);
  ctx->departure_literal = gum_arm_writer_cur (&cw);
  gum_arm_writer_put_bytes (&cw, (const guint8 *) &no_target,
      sizeof (no_target));

  gum_arm_writer_flush (&cw);
  _gum_stalker_freeze (stalker, cw.base, gum_arm_writer_offset (&cw));
  gum_arm_writer_clear (&cw);
}

static void
gum_run_hijack_init (GumRunHijack * hijack,
                     GumExecCtx * ctx)
{
  GumStalker * stalker = ctx->stalker;
  GSList * cur;

  hijack->ctx = ctx;
  hijack->follow_ctx = NULL;
  hijack->outcome = GUM_RUN_BUSY;

  GUM_STALKER_LOCK (stalker);

  for (cur = stalker->contexts; cur != NULL; cur = cur->next)
  {
    GumExecCtx * other = cur->data;
    gint state;

    if (other->thread_id != ctx->thread_id ||
        other->purpose != GUM_EXEC_CTX_FOR_FOLLOW)
    {
      continue;
    }

    state = g_atomic_int_get (&other->state);
    if (state != GUM_EXEC_CTX_ACTIVE && state != GUM_EXEC_CTX_UNFOLLOW_PENDING)
      continue;

    other->run_holds++;
    hijack->follow_ctx = other;
    break;
  }

  GUM_STALKER_UNLOCK (stalker);
}

static void
gum_run_hijack_release_holds (GumRunHijack * hijack)
{
  GumExecCtx * follow_ctx = hijack->follow_ctx;
  GumStalker * stalker = hijack->ctx->stalker;

  if (follow_ctx == NULL)
    return;

  GUM_STALKER_LOCK (stalker);
  follow_ctx->run_holds--;
  GUM_STALKER_UNLOCK (stalker);
}

static void
gum_exec_ctx_hijack_for_run (GumThreadId thread_id,
                             GumCpuContext * cpu_context,
                             gpointer user_data)
{
  GumRunHijack * hijack = user_data;
  GumExecCtx * ctx = hijack->ctx;

  if ((cpu_context->cpsr & GUM_PSR_IT_MASK) != 0 ||
      gum_run_hijack_is_busy (hijack, GSIZE_TO_POINTER (cpu_context->pc),
          GSIZE_TO_POINTER (cpu_context->sp)))
  {
    return;
  }

  gum_exec_ctx_seed_scratch_shadow_from_cpu_context (ctx, cpu_context);
  ctx->interrupted_context = *cpu_context;

  if ((cpu_context->cpsr & GUM_PSR_T_BIT) == 0)
    ctx->departure_target = GSIZE_TO_POINTER (cpu_context->pc);
  else
    ctx->departure_target = GSIZE_TO_POINTER (cpu_context->pc + 1);

  cpu_context->cpsr &= ~GUM_PSR_T_BIT;
  cpu_context->pc = ctx->infect_body;

  hijack->outcome = GUM_RUN_HIJACKED;
}

static gboolean
gum_run_hijack_is_busy (GumRunHijack * hijack,
                        gconstpointer pc,
                        gconstpointer sp)
{
  GumExecCtx * follow_ctx = hijack->follow_ctx;

  return follow_ctx != NULL &&
      gum_is_within (follow_ctx->stack_base, GUM_STALKER_STACK_SIZE, sp) &&
      !_gum_code_store_contains (follow_ctx->store, pc) &&
      !gum_is_within (follow_ctx->thunks, follow_ctx->stalker->thunks_size,
          pc);
}

static gboolean
gum_is_within (gconstpointer base,
               gsize size,
               gconstpointer address)
{
  return (const guint8 *) address >= (const guint8 *) base &&
      (const guint8 *) address < (const guint8 *) base + size;
}

static void
gum_exec_ctx_retire_run (GumExecCtx * ctx)
{
  GumStalker * stalker = ctx->stalker;

  gum_exec_ctx_retire (ctx, ctx->departure_target);

  _gum_stalker_thaw (stalker, ctx->thunks, stalker->thunks_size);
  *ctx->departure_literal = ctx->departure_target;
  _gum_stalker_freeze (stalker, ctx->thunks, stalker->thunks_size);
}

static GumExecCtx *
gum_stalker_create_exec_ctx (GumStalker * self,
                             GumThreadId thread_id,
                             GumExecCtxPurpose purpose,
                             GumStalkerTransformer * transformer,
                             GumEventSink * sink)
{
  GumExecCtx * ctx = gum_exec_ctx_new (self, thread_id, transformer, sink);

  ctx->purpose = purpose;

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

  gum_stalker_destroy_unlinked_exec_ctx (self, ctx);
}

static void
gum_stalker_destroy_unlinked_exec_ctx (GumStalker * self,
                                       GumExecCtx * ctx)
{
  gum_stalker_await_run_holds (self, ctx);

  if (_gum_exec_ctx_slot_get_value (&_gum_stalker_exec_ctx_slot,
      GUM_EXEC_CTX_CELL) == ctx->frame)
  {
    gum_stalker_detach_exec_ctx ();
  }

  gum_exec_ctx_release_departure_hold (ctx);

  gum_exec_ctx_dispose (ctx);

  if (ctx->sink_started)
  {
    gum_event_sink_stop (ctx->sink);

    ctx->sink_started = FALSE;
  }

  gum_exec_ctx_free (ctx);
}

static void
gum_stalker_await_run_holds (GumStalker * self,
                             GumExecCtx * ctx)
{
  gboolean held;

  while (TRUE)
  {
    GUM_STALKER_LOCK (self);
    held = ctx->run_holds != 0;
    GUM_STALKER_UNLOCK (self);

    if (!held)
      break;

    g_usleep (G_USEC_PER_SEC / 1000);
  }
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

  if (!gum_cpu_has_thread_register ())
    return __builtin_thread_pointer ();

  asm volatile ("mrc p15, 0, %0, c13, c0, 3" : "=r" (thread_pointer));

  return thread_pointer;
# else
  return __builtin_thread_pointer ();
# endif
}
#endif

#if defined (GUM_HAVE_THREAD_AGNOSTIC_CODE) && defined (G_OS_NONE)
const gchar *
_gum_stalker_explain_unusable_thread_cell (const GumThreadCellLayout * layout)
{
  const gint32 offset = gum_thread_cell_get_frame_offset (layout);
  guint thumb2_size, i;

  if (gum_thread_exit_address == NULL)
  {
    return "no thread exit routine was provided through "
        "gum_barebone_query_thread_exit_routine()";
  }

  switch (layout->anchor)
  {
    case GUM_BAREBONE_THREAD_ANCHOR_ARM_COPROCESSOR:
      if ((layout->anchor_value & ~G_GUINT64_CONSTANT (0xf7ff7)) != 0)
      {
        return "the coprocessor register is not encoded as by "
            "GUM_BAREBONE_ARM_CP15()";
      }
      if (layout->anchor_clear_bits != 0)
      {
        return "32-bit ARM cannot clear bits from a coprocessor register "
            "in the space its stubs leave";
      }
      thumb2_size = 4;
      break;
    case GUM_BAREBONE_THREAD_ANCHOR_ADDRESS:
      if ((layout->anchor_value & ~layout->anchor_clear_bits) > G_MAXUINT32)
        return "the thread words' anchor address is beyond 4 GiB";
      thumb2_size = 8;
      break;
    default:
      return "32-bit ARM can only find the thread words through a "
          "coprocessor register or a fixed address";
  }

  for (i = 0; i != layout->n_hops; i++)
  {
    const gint32 hop = layout->hops[i];

    if (hop <= -GUM_THREAD_CELL_OFFSET_LIMIT ||
        hop >= GUM_THREAD_CELL_OFFSET_LIMIT ||
        hop % 4 != 0)
    {
      return "a hop to the thread words is not a multiple of 4 from -4092 "
          "to 4092";
    }

    thumb2_size += (hop < 0) ? 8 : 4;
  }

  if (offset <= -GUM_THREAD_CELL_OFFSET_LIMIT ||
      offset >= GUM_THREAD_CELL_OFFSET_LIMIT ||
      offset % 4 != 0)
  {
    return "a thread word is not at a multiple of 4 from -4092 to 4092";
  }

  thumb2_size += ((offset < 0) ? 8 : 4) + 4;
  if (thumb2_size > GUM_THUMB2_THREAD_WALK_SIZE_LIMIT)
  {
    return "the walk to the thread words takes more Thumb-2 code than "
        "Stalker's stubs leave room for";
  }

  return NULL;
}
#elif defined (GUM_HAVE_THREAD_AGNOSTIC_CODE)
gboolean
_gum_stalker_can_use_thread_cell (const GumThreadCellLayout * layout)
{
  gint32 offset = gum_thread_cell_get_frame_offset (layout);

# if defined (HAVE_GLIBC)
  return gum_cpu_has_thread_register () && gum_thread_exit_address != NULL &&
      offset < 0 && offset > -GUM_THREAD_CELL_OFFSET_LIMIT && offset % 4 == 0;
# elif defined (HAVE_QNX)
  return gum_thread_exit_address != NULL &&
      offset >= 0 && offset < GUM_THUMB1_LOAD_OFFSET_LIMIT && offset % 4 == 0;
# else
  return gum_thread_exit_address != NULL &&
      layout->thread_pointer_bias == 0 &&
      offset >= 0 && offset < GUM_THREAD_CELL_OFFSET_LIMIT && offset % 4 == 0;
# endif
}
#endif

static gint32
gum_thread_cell_get_frame_offset (const GumThreadCellLayout * layout)
{
#if defined (HAVE_GLIBC) || defined (G_OS_NONE)
  return layout->thread_pointer_bias + (gint32) layout->value_offset;
#else
  return layout->value_offset;
#endif
}

gpointer
_gum_stalker_toggle_thread_cell_mask (gpointer value)
{
#ifdef G_OS_NONE
  return GSIZE_TO_POINTER (~GPOINTER_TO_SIZE (value));
#else
  return GSIZE_TO_POINTER (GUINT32_SWAP_LE_BE (GPOINTER_TO_SIZE (value)));
#endif
}

gboolean
gum_stalker_get_current_stack_range (GumStalker * self,
                                     gpointer * base,
                                     gpointer * top,
                                     gpointer * suspended_sp)
{
  GumExecCtx * ctx;
  volatile guint8 marker = 0;
  gsize here;

  if (g_type_class_peek (GUM_TYPE_STALKER) == NULL)
    return FALSE;

  here = GPOINTER_TO_SIZE (&marker);

  ctx = gum_stalker_get_exec_ctx ();
  if (ctx == NULL && self != NULL)
  {
    ctx = gum_stalker_find_exec_ctx_by_stack_address (self,
        gum_process_get_current_thread_id (), here);
  }
  if (ctx == NULL)
    return FALSE;

  if (here < GPOINTER_TO_SIZE (ctx->stack_base) ||
      here >= GPOINTER_TO_SIZE (ctx->stack_top))
    return FALSE;

  *base = ctx->stack_base;
  *top = ctx->stack_top;
  *suspended_sp = ctx->frame->app_stack;

  return TRUE;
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

    if (candidate->thread_id == thread_id &&
        candidate->purpose == GUM_EXEC_CTX_FOR_FOLLOW &&
        g_atomic_int_get (&candidate->state) < GUM_EXEC_CTX_DESTROY_PENDING)
    {
      ctx = candidate;
      break;
    }
  }

  GUM_STALKER_UNLOCK (self);

  return ctx;
}

static GumExecCtx *
gum_stalker_find_exec_ctx_by_stack_address (GumStalker * self,
                                            GumThreadId thread_id,
                                            gsize address)
{
  GumExecCtx * ctx = NULL;
  GSList * cur;

  GUM_STALKER_LOCK (self);

  for (cur = self->contexts; cur != NULL; cur = cur->next)
  {
    GumExecCtx * candidate = cur->data;

    if (candidate->thread_id == thread_id &&
        address >= GPOINTER_TO_SIZE (candidate->stack_base) &&
        address < GPOINTER_TO_SIZE (candidate->stack_top))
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
  GumCodeStore * store;
  GumExecBlockFlags thumb_flag;
  GumExecBlock * block;

  store = gum_stalker_find_exec_ctx_by_thread_id (self, thread_id)->store;

  thumb_flag = (mode == CS_MODE_THUMB) ? GUM_EXEC_BLOCK_THUMB : 0;

  gum_spinlock_acquire (&store->code_lock);

  for (block = store->block_list; block != NULL; block = block->next)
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

  gum_spinlock_release (&store->code_lock);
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

  ranges[1].base_address = GUM_ADDRESS (ctx->store->scratch_slab);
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
  GumCodeStore * store;
  GumExecBlock * block, * target_block;

  store = gum_stalker_find_exec_ctx_by_thread_id (self, thread_id)->store;

  gum_spinlock_acquire (&store->code_lock);

  block = _gum_code_store_lookup_block (store, address);
  target_block = _gum_code_store_lookup_block (store, target);
  _gum_exec_block_route_entry (block, (target_block != block)
      ? _gum_exec_block_get_body (target_block)
      : NULL, GUM_FIELD_WRITE_PATCH, NULL);

  gum_spinlock_release (&store->code_lock);
}

guint
_gum_stalker_count_code_ranges (GumStalker * self,
                                GumThreadId thread_id)
{
  guint n;
  GumStoreRange * range;

  n = 0;
  for (range = gum_stalker_find_exec_ctx_by_thread_id (self, thread_id)
        ->store->range;
      range != NULL;
      range = range->next)
  {
    n++;
  }

  return n;
}

void
_gum_stalker_set_code_range_size (GumStalker * self,
                                  gsize size)
{
  self->shared_code_range_size = size;
  self->private_code_range_size = size;
}

void
_gum_stalker_set_entry_reach (GumStalker * self,
                              gsize reach)
{
  self->entry_reach = reach;
}

guint
_gum_stalker_get_entry_gate_visits (GumStalker * self)
{
  return g_atomic_int_get (&self->entry_gate_visits);
}

guint
_gum_stalker_get_current_branch_target_index_bits (void)
{
  return gum_stalker_get_exec_ctx ()->store->branch_target_index_bits;
}

gboolean
_gum_stalker_is_holding_departures (GumStalker * self)
{
  gboolean holding = FALSE;
  GSList * cur;

  GUM_STALKER_LOCK (self);

  for (cur = self->contexts; cur != NULL && !holding; cur = cur->next)
  {
    GumExecCtx * ctx = cur->data;

    holding = _gum_code_store_is_holding_departures (ctx->store);
  }

  GUM_STALKER_UNLOCK (self);

  return holding;
}

gboolean
_gum_stalker_generated_code_is_thread_agnostic (void)
{
  return _gum_stalker_exec_ctx_slot.has_layout;
}

gboolean
_gum_stalker_can_cache_generated_code (GError ** error)
{
#if defined (GUM_HAVE_THREAD_AGNOSTIC_CODE) && defined (G_OS_NONE)
  if (!_gum_exec_ctx_slot_check_layout (&_gum_stalker_exec_ctx_slot, error))
    return FALSE;
#elif defined (GUM_HAVE_THREAD_AGNOSTIC_CODE) && !defined (HAVE_QNX)
  if (!gum_cpu_has_thread_register ())
  {
    g_set_error (error, GUM_ERROR, GUM_ERROR_NOT_SUPPORTED,
        "Stalker's code cache needs thread cells, which need the TLS "
        "register (ARMv6K or newer)");
    return FALSE;
  }
#endif

  return TRUE;
}

void
_gum_stalker_force_thumb1_code (GumStalker * self)
{
  self->cpu_features &= ~GUM_CPU_THUMB2;
}

void
_gum_stalker_force_absolute_addressing (GumStalker * self)
{
  self->forces_absolute_addressing = TRUE;
}

gsize
_gum_stalker_snapshot_space_needed_for (GumStalker * self,
                                        gsize real_size)
{
  return (self->trust_threshold != 0) ? real_size : 0;
}

gsize
_gum_stalker_get_ic_entry_size (GumStalker * self)
{
  return self->ic_entries * sizeof (GumIcEntry *);
}

void
_gum_stalker_compute_pool_geometry (GumStalker * self,
                                    const GumCodeStoreKey * key,
                                    GumPoolGeometry * geometry)
{
  geometry->initial_size =
      GUM_ALIGN_SIZE (GUM_POOL_SLAB_SIZE_INITIAL, self->page_size);
  geometry->dynamic_size =
      GUM_ALIGN_SIZE (GUM_STALKER_POOL_SLAB_SIZE_DYNAMIC, self->page_size);
  geometry->block_reserve = GUM_STALKER_BLOCK_WORST_CASE_POOL_CAPACITY;
}

void
_gum_stalker_thaw (GumStalker * self,
                   gpointer code,
                   gsize size)
{
  if (size == 0)
    return;

  if (self->code_write_mode == GUM_CODE_WRITE_WHILE_THAWED)
    gum_mprotect (code, size, GUM_PAGE_RW);
}

void
_gum_stalker_freeze (GumStalker * self,
                     gpointer code,
                     gsize size)
{
  if (size == 0)
  {
    if (self->code_write_mode == GUM_CODE_WRITE_WHILE_THAWED)
    {
      guint page_offset = GPOINTER_TO_SIZE (code) & (self->page_size - 1);
      if (page_offset != 0)
      {
        gum_memory_mark_code ((guint8 *) code - page_offset,
            self->page_size - page_offset);
      }
    }

    return;
  }

  if (self->code_write_mode == GUM_CODE_WRITE_WHILE_THAWED)
    gum_memory_mark_code (code, size);

  gum_clear_cache (code, size);
}

void
_gum_stalker_seal_code (GumStalker * self,
                        gpointer code,
                        gsize size)
{
}

gssize
_gum_stalker_alias_code (GumStalker * self,
                         gpointer code,
                         gsize size)
{
  return 0;
}

void
_gum_stalker_unalias_code (gpointer code,
                           gsize size,
                           gssize writable_delta)
{
}

gpointer
_gum_stalker_resolve_indirect_jump (gconstpointer code)
{
  if (gum_is_thumb (code))
    return gum_thumb_reader_try_get_indirect_jump_target (code);

  return gum_arm_reader_try_get_indirect_jump_target (code);
}

void
_gum_code_store_writers_init (GumCodeStoreWriters * self,
                              GumStalker * stalker,
                              const GumCodeStoreKey * key)
{
  GumCpuFeatures cpu_features = stalker->cpu_features;
  GumArmAddressing addressing =
      gum_stalker_choose_call_addressing (stalker, key);

  self->call_addressing = addressing;

  gum_arm_writer_init (&self->arm_writer, NULL);
  self->arm_writer.cpu_features = cpu_features;
  self->arm_writer.call_addressing = addressing;
  gum_arm_writer_init (&self->arm_slow_writer, NULL);
  self->arm_slow_writer.cpu_features = cpu_features;
  self->arm_slow_writer.call_addressing = addressing;
  gum_arm_relocator_init (&self->arm_relocator, NULL, &self->arm_writer);

  gum_thumb_writer_init (&self->thumb_writer, NULL);
  self->thumb_writer.cpu_features = cpu_features;
  self->thumb_writer.call_addressing = addressing;
  gum_thumb_writer_init (&self->thumb_slow_writer, NULL);
  self->thumb_slow_writer.cpu_features = cpu_features;
  self->thumb_slow_writer.call_addressing = addressing;
  gum_thumb_relocator_init (&self->thumb_relocator, NULL, &self->thumb_writer);
  gum_thumb_relocator_set_it_branch_type (&self->thumb_relocator,
      GUM_IT_BRANCH_LONG);
}

void
_gum_code_store_writers_clear (GumCodeStoreWriters * self)
{
  gum_thumb_relocator_clear (&self->thumb_relocator);
  gum_thumb_writer_clear (&self->thumb_slow_writer);
  gum_thumb_writer_clear (&self->thumb_writer);

  gum_arm_relocator_clear (&self->arm_relocator);
  gum_arm_writer_clear (&self->arm_slow_writer);
  gum_arm_writer_clear (&self->arm_writer);
}

static GumArmAddressing
gum_stalker_choose_call_addressing (GumStalker * self,
                                    const GumCodeStoreKey * key)
{
  if (self->forces_absolute_addressing)
    return GUM_ARM_ADDRESSING_ABSOLUTE;

  if (key->cache != NULL && key->cache_key != NULL)
    return GUM_ARM_ADDRESSING_ABSOLUTE;

  return GUM_ARM_ADDRESSING_RELATIVE;
}

void
_gum_code_store_writers_init_logs (GumCodeStoreWriters * self)
{
  gum_metal_array_init (&self->code_references, sizeof (GumArmReference));
  gum_metal_array_init (&self->slow_references, sizeof (GumArmReference));
  gum_metal_array_init (&self->pending_references, sizeof (GumArmReference));
  gum_metal_array_init (&self->marked_literals, sizeof (GumArmReference));
}

void
_gum_code_store_writers_clear_logs (GumCodeStoreWriters * self)
{
  gum_metal_array_free (&self->marked_literals);
  gum_metal_array_free (&self->pending_references);
  gum_metal_array_free (&self->slow_references);
  gum_metal_array_free (&self->code_references);
}

void
_gum_code_store_start_logging_references (GumCodeStore * self)
{
  GumCodeStoreWriters * writers = &self->writers;

  gum_metal_array_remove_all (&writers->code_references);
  gum_metal_array_remove_all (&writers->slow_references);

  writers->arm_writer.reference_log = &writers->code_references;
  writers->thumb_writer.reference_log = &writers->code_references;
  writers->arm_slow_writer.reference_log = &writers->slow_references;
  writers->thumb_slow_writer.reference_log = &writers->slow_references;
}

void
_gum_code_store_stop_logging_references (GumCodeStore * self,
                                         GumMetalArray * references)
{
  GumCodeStoreWriters * writers = &self->writers;

  writers->arm_writer.reference_log = NULL;
  writers->thumb_writer.reference_log = NULL;
  writers->arm_slow_writer.reference_log = NULL;
  writers->thumb_slow_writer.reference_log = NULL;

  gum_metal_array_remove_all (references);
  gum_append_code_references (references, &writers->code_references, 0);
  gum_append_code_references (references, &writers->slow_references, 0);
}

void
_gum_code_store_peek_references (GumCodeStore * self,
                                 GumMetalArray * references)
{
  GumCodeReferenceMark start = { 0, };

  gum_metal_array_remove_all (references);
  _gum_code_store_collect_references_since (self, &start, references);
}

void
_gum_code_store_mark_references (GumCodeStore * self,
                                 GumCodeReferenceMark * mark)
{
  GumCodeStoreWriters * writers = &self->writers;
  GumMetalArray * marked = &writers->marked_literals;

  mark->code_references = writers->code_references.length;
  mark->slow_references = writers->slow_references.length;

  gum_metal_array_remove_all (marked);
  _gum_arm_writer_log_pending_literals (&writers->arm_writer, marked);
  _gum_thumb_writer_log_pending_literals (&writers->thumb_writer, marked);
  mark->code_literals = marked->length;
  _gum_arm_writer_log_pending_literals (&writers->arm_slow_writer, marked);
  _gum_thumb_writer_log_pending_literals (&writers->thumb_slow_writer, marked);
  mark->slow_literals = marked->length - mark->code_literals;
}

void
_gum_code_store_collect_references_since (GumCodeStore * self,
                                          const GumCodeReferenceMark * mark,
                                          GumMetalArray * references)
{
  GumCodeStoreWriters * writers = &self->writers;
  GumMetalArray * collected = &writers->pending_references;
  guint n_marked, i;

  gum_metal_array_remove_all (collected);
  gum_copy_arm_references (collected, &writers->code_references,
      mark->code_references);
  gum_copy_arm_references (collected, &writers->slow_references,
      mark->slow_references);
  _gum_arm_writer_log_pending_literals (&writers->arm_writer, collected);
  _gum_thumb_writer_log_pending_literals (&writers->thumb_writer, collected);
  _gum_arm_writer_log_pending_literals (&writers->arm_slow_writer, collected);
  _gum_thumb_writer_log_pending_literals (&writers->thumb_slow_writer,
      collected);

  n_marked = mark->code_literals + mark->slow_literals;
  for (i = 0; i != n_marked; i++)
  {
    gum_remove_matching_arm_reference (collected,
        gum_metal_array_element_at (&writers->marked_literals, i));
  }

  gum_append_code_references (references, collected, 0);
}

static void
gum_copy_arm_references (GumMetalArray * references,
                         GumMetalArray * log,
                         guint start)
{
  guint i;

  for (i = start; i != log->length; i++)
  {
    GumArmReference * reference = gum_metal_array_append (references);

    *reference = *(const GumArmReference *) gum_metal_array_element_at (log,
        i);
  }
}

static void
gum_remove_matching_arm_reference (GumMetalArray * references,
                                   const GumArmReference * reference)
{
  guint i;

  for (i = 0; i != references->length; i++)
  {
    const GumArmReference * candidate =
        gum_metal_array_element_at (references, i);

    if (candidate->kind == reference->kind &&
        candidate->target == reference->target)
    {
      gum_metal_array_remove_at (references, i);
      return;
    }
  }
}

static void
gum_append_code_references (GumMetalArray * references,
                            GumMetalArray * log,
                            guint start)
{
  guint i;

  gum_metal_array_ensure_capacity (references,
      references->length + log->length - start);

  for (i = start; i != log->length; i++)
  {
    const GumArmReference * entry = gum_metal_array_element_at (log, i);
    GumCodeReference * reference = gum_metal_array_append (references);

    switch (entry->kind)
    {
      case GUM_ARM_REFERENCE_ADDRESS_LITERAL:
        reference->kind = GUM_CODE_REFERENCE_ADDRESS;
        reference->form = GUM_CACHED_FIXUP_FORM_SLOT;
        break;
      case GUM_ARM_REFERENCE_INTEGER_LITERAL:
        reference->kind = GUM_CODE_REFERENCE_INTEGER;
        reference->form = GUM_CACHED_FIXUP_FORM_SLOT;
        break;
      case GUM_ARM_REFERENCE_PC_RELATIVE:
        reference->kind = GUM_CODE_REFERENCE_PC_RELATIVE;
        reference->form = GUM_ARM_FIXUP_FORM_UNRELOCATABLE;
        break;
    }
    reference->field = entry->pc;
    reference->target = entry->target;
  }
}

void
_gum_code_store_log_address (GumCodeStore * self,
                             GumAddress field,
                             GumAddress target)
{
  GumArmReference * reference;

  reference = gum_metal_array_append (&self->writers.code_references);
  reference->kind = GUM_ARM_REFERENCE_ADDRESS_LITERAL;
  reference->pc = field;
  reference->target = target;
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

  real_address = _gum_address_map_lookup (&ctx->store->excluded_calls,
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
  GumCodeStoreKey key;

  ctx = gum_memory_allocate (NULL, stalker->ctx_size, stalker->page_size,
      (stalker->code_write_mode == GUM_CODE_WRITE_IN_PLACE)
          ? GUM_PAGE_RWX
          : GUM_PAGE_RW);

  ctx->state = GUM_EXEC_CTX_ACTIVE;

  ctx->stalker = g_object_ref (stalker);

  ctx->stack_base = gum_memory_allocate (NULL, GUM_STALKER_STACK_SIZE,
      stalker->page_size, GUM_PAGE_RW);
  ctx->stack_top = (guint8 *) ctx->stack_base + GUM_STALKER_STACK_SIZE;
  ctx->frame = (GumExecCtxFrame *)
      ((guint8 *) ctx->stack_top - sizeof (GumExecCtxFrame));
  ctx->frame->ctx = ctx;
  ctx->thread_id = thread_id;

  if (sink != NULL)
    ctx->sink = g_object_ref (sink);
  else
    ctx->sink = gum_event_sink_make_default ();

  ctx->sink_mask = gum_event_sink_query_mask (ctx->sink);
  ctx->sink_process_impl = GUM_EVENT_SINK_GET_IFACE (ctx->sink)->process;

  ctx->observer = NULL;

  ctx->frames = (GumExecFrame *) ((guint8 *) ctx + stalker->frames_offset);
  ctx->first_frame =
      ctx->frames + (stalker->frames_size / sizeof (GumExecFrame)) - 1;
  ctx->current_frame = ctx->first_frame;

  ctx->thunks = (guint8 *) ctx + stalker->thunks_offset;

  _gum_code_store_key_init (&key, stalker, transformer, ctx->sink_mask,
      thread_id);
  ctx->transformer = g_object_ref (key.transformer);
  ctx->frame->user_data = key.user_data;
  _gum_code_store_join (stalker, ctx, &key);
  gum_exec_ctx_write_thunks (ctx);
  gum_exec_ctx_select_branch_targets (ctx);

  return ctx;
}

static void
gum_exec_ctx_select_branch_targets (GumExecCtx * ctx)
{
  GumIcEntry ** targets;

  targets = gum_exec_ctx_consults_switch_callback (ctx)
      ? gum_no_branch_targets
      : ctx->store->branch_targets;

  ctx->frame->jump_targets = targets;
  ctx->frame->call_targets = targets + 1;
  ctx->branch_targets_pending = FALSE;

#ifdef HAVE_LINUX
  gum_exec_ctx_publish_kuser_stubs (ctx);
#endif
}

static gboolean
gum_exec_ctx_consults_switch_callback (GumExecCtx * ctx)
{
  return ctx->observer != NULL &&
      GUM_STALKER_OBSERVER_GET_IFACE (ctx->observer)->switch_callback != NULL;
}

static void
gum_exec_ctx_withhold_branch_targets (GumExecCtx * ctx)
{
  ctx->frame->jump_targets = gum_no_branch_targets;
  ctx->frame->call_targets = gum_no_branch_targets + 1;
  ctx->branch_targets_pending = TRUE;
}

static gboolean
gum_exec_ctx_uses_branch_targets (GumExecCtx * ctx)
{
  return ctx->frame->jump_targets != gum_no_branch_targets;
}

static void
gum_exec_ctx_write_thunks (GumExecCtx * ctx)
{
  GumStalker * stalker = ctx->stalker;
  GumCodeStore * store = ctx->store;
  GumArmWriter * cw = &store->writers.arm_writer;

  gum_spinlock_acquire (&store->code_lock);

  _gum_stalker_thaw (stalker, ctx->thunks, stalker->thunks_size);
  gum_arm_writer_reset (cw, ctx->thunks);

  ctx->departure_thunk = gum_arm_writer_cur (cw);
  gum_exec_ctx_put_departure_thunk (ctx, cw);

  ctx->infect_thunk = gum_arm_writer_cur (cw);

  _gum_stalker_freeze (stalker, cw->base, gum_arm_writer_offset (cw));

  _gum_code_store_unlock (store);
}

static void
gum_exec_ctx_put_departure_thunk (GumExecCtx * ctx,
                                  GumArmWriter * cw)
{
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
  if (!gum_cpu_implements_armv7 () && gum_cpu_has_thread_register ())
  {
    gum_arm_writer_put_instruction (cw, 0xe3a03000); /* mov r3, #0 */
    gum_arm_writer_put_instruction (cw, GUM_ARM_CP15_DMB_R3);
  }
  gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_R3,
      GUM_ADDRESS (&ctx->departure_mark));
  gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_PC,
      GUM_ADDRESS (gum_stalker_obtain_departure_gate (ctx->stalker)));
  gum_arm_writer_flush (cw);
}

static gpointer
gum_stalker_obtain_departure_gate (GumStalker * self)
{
  static gsize gonce_value;

  if (g_once_init_enter (&gonce_value))
  {
    gum_departure_gate = gum_stalker_create_departure_gate (self);

    _gum_register_destructor (gum_stalker_deinit_departure_gate);

    g_once_init_leave (&gonce_value, TRUE);
  }

  return gum_departure_gate;
}

static gpointer
gum_stalker_create_departure_gate (GumStalker * self)
{
  gpointer gate;
  GumArmWriter cw;

  gate = gum_memory_allocate (NULL, self->page_size, self->page_size,
      (self->code_write_mode == GUM_CODE_WRITE_IN_PLACE)
          ? GUM_PAGE_RWX
          : GUM_PAGE_RW);

  _gum_stalker_thaw (self, gate, self->page_size);
  gum_arm_writer_init (&cw, gate);

  if (gum_cpu_implements_armv7 ())
    gum_arm_writer_put_instruction (&cw, GUM_ARM_DMB_ISH);
  gum_arm_writer_put_str_reg_reg_offset (&cw, ARM_REG_R3, ARM_REG_R3, 0);
  gum_arm_writer_put_pop_regs (&cw, 2, ARM_REG_R3, ARM_REG_PC);

  gum_arm_writer_flush (&cw);
  _gum_stalker_freeze (self, gate, gum_arm_writer_offset (&cw));
  gum_arm_writer_clear (&cw);

  return gate;
}

static gboolean
gum_cpu_implements_armv7 (void)
{
#if __ARM_ARCH >= 7
  return TRUE;
#elif defined (HAVE_GETAUXVAL)
  const gchar * platform = (const gchar *) getauxval (AT_PLATFORM);

  return platform != NULL && platform[0] == 'v' && atoi (platform + 1) >= 7;
#elif defined (HAVE_QNX)
  return (SYSPAGE_ENTRY (cpuinfo)->flags & ARM_CPU_FLAG_V7) != 0;
#else
  return FALSE;
#endif
}

static gboolean
gum_cpu_has_thread_register (void)
{
#if __ARM_ARCH >= 7
  return TRUE;
#elif defined (HAVE_GETAUXVAL)
  return (getauxval (AT_HWCAP) & GUM_HWCAP_TLS) != 0;
#else
  return FALSE;
#endif
}

static void
gum_stalker_deinit_departure_gate (void)
{
  gum_memory_free (gum_departure_gate, gum_query_page_size ());
}

static void
gum_exec_ctx_free (GumExecCtx * ctx)
{
  GumStalker * stalker = ctx->stalker;

  g_object_unref (ctx->transformer);
  g_object_unref (ctx->sink);
  g_clear_object (&ctx->observer);

  gum_memory_free (ctx->stack_base, GUM_STALKER_STACK_SIZE);

  gum_memory_free (ctx, stalker->ctx_size);

  g_object_unref (stalker);
}

static void
gum_exec_ctx_dispose (GumExecCtx * ctx)
{
  _gum_code_store_leave (ctx->stalker, ctx);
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
  gum_stalker_detach_exec_ctx ();

  gum_exec_ctx_retire (ctx, resume_at);
}

static void
gum_exec_ctx_retire (GumExecCtx * ctx,
                     gpointer resume_at)
{
  GumExecCtx * successor;

  ctx->current_block = NULL;

  successor = gum_exec_ctx_close_succession (ctx);
  ctx->departure_target = (successor != NULL)
      ? gum_exec_ctx_take_over (successor, ctx, resume_at)
      : resume_at;
  ctx->frame->resume_at = ctx->departure_thunk;

  gum_exec_ctx_release_departure_hold (ctx);

  g_atomic_int_set (&ctx->state, GUM_EXEC_CTX_DESTROY_PENDING);
}

static void
gum_exec_ctx_release_departure_hold (GumExecCtx * ctx)
{
  if (g_atomic_int_compare_and_exchange (&ctx->departure_held, TRUE, FALSE))
    _gum_code_store_release_departure (ctx->store);
}

static GumExecCtx *
gum_exec_ctx_close_succession (GumExecCtx * ctx)
{
  return g_atomic_pointer_exchange (&ctx->successor, ctx);
}

static gpointer
gum_exec_ctx_take_over (GumExecCtx * ctx,
                        GumExecCtx * predecessor,
                        gpointer real_address)
{
  if (real_address == NULL)
  {
    gum_exec_ctx_retire_unentered (ctx);
    return NULL;
  }

  if (real_address == gum_thread_exit_address)
  {
    gum_exec_ctx_retire (ctx, real_address);
    return ctx->frame->resume_at;
  }

  gum_exec_ctx_seed_scratch_shadow (ctx, predecessor->frame->scratch_shadow);

  ctx->current_block = gum_exec_ctx_obtain_block_for (ctx, real_address,
      &ctx->frame->resume_at);

  if (gum_exec_ctx_maybe_unfollow (ctx, real_address))
    return ctx->frame->resume_at;

  gum_event_sink_start (ctx->sink);
  ctx->sink_started = TRUE;

  return gum_exec_ctx_write_infect_thunk (ctx);
}

static void
gum_exec_ctx_retire_unentered (GumExecCtx * ctx)
{
  gum_exec_ctx_retire (ctx, NULL);
  gum_exec_ctx_mark_departed (ctx);
}

static void
gum_exec_ctx_mark_departed (GumExecCtx * ctx)
{
  g_atomic_pointer_set (&ctx->departure_mark, &ctx->departure_mark);
}

static gboolean
gum_exec_ctx_has_departed (GumExecCtx * ctx)
{
  return g_atomic_pointer_get (&ctx->departure_mark) == &ctx->departure_mark;
}

static gboolean
gum_exec_ctx_has_executed (GumExecCtx * ctx)
{
  return ctx->frame->resume_at != NULL;
}

static gboolean
gum_exec_ctx_may_now_backpatch (GumExecCtx * ctx,
                                GumExecBlock * target_block)
{
  const GumExecBlockFlags unlinkable_flags =
      GUM_EXEC_BLOCK_ACTIVATION_TARGET | GUM_EXEC_BLOCK_DETACHED;

  if (g_atomic_int_get (&ctx->state) != GUM_EXEC_CTX_ACTIVE)
    return FALSE;

  if ((g_atomic_int_get (&target_block->flags) & unlinkable_flags) != 0)
    return FALSE;

  if (target_block->recycle_count < ctx->stalker->trust_threshold)
    return FALSE;

  return TRUE;
}

#define GUM_ENTRYGATE(name) \
    gum_exec_ctx_replace_current_block_from_##name
#define GUM_COUNTING_ENTRYGATE(name) \
    gum_exec_ctx_count_and_replace_current_block_from_##name
#define GUM_DEFINE_ENTRYGATE(name) \
    static GUM_NOINLINE gpointer \
    GUM_COUNTING_ENTRYGATE (name) ( \
        GumExecCtx * ctx, \
        GumExecBlock * block, \
        gpointer start_address, \
        gpointer from_insn) \
    { \
      gum_stalker_observer_increment_##name (ctx->observer); \
      \
      return gum_exec_ctx_switch_block (ctx, block, start_address, from_insn); \
    } \
    \
    static gpointer \
    GUM_ENTRYGATE (name) ( \
        GumExecCtx * ctx, \
        GumExecBlock * block, \
        gpointer start_address, \
        gpointer from_insn) \
    { \
      if (ctx->observer != NULL) \
      { \
        return GUM_COUNTING_ENTRYGATE (name) (ctx, block, start_address, \
            from_insn); \
      } \
      \
      return gum_exec_ctx_switch_block (ctx, block, start_address, from_insn); \
    }

GUM_DEFINE_ENTRYGATE (call_imm)
GUM_DEFINE_ENTRYGATE (call_reg)
GUM_DEFINE_ENTRYGATE (ret)
GUM_DEFINE_ENTRYGATE (jmp_imm)
GUM_DEFINE_ENTRYGATE (jmp_reg)
GUM_DEFINE_ENTRYGATE (jmp_continuation)

static gpointer
gum_exec_ctx_switch_block (GumExecCtx * ctx,
                           GumExecBlock * block,
                           gpointer start_address,
                           gpointer from_insn)
{
  gpointer * target;

  if (ctx->branch_targets_pending)
    gum_exec_ctx_select_branch_targets (ctx);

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
  else if (_gum_code_store_contains (ctx->store, start_address))
  {
    ctx->current_block = NULL;
    ctx->frame->resume_at = start_address;
  }
  else
  {
    const gboolean reached_activation_target =
        start_address == ctx->activation_target;

    if (reached_activation_target)
      gum_exec_ctx_complete_activation (ctx);

    ctx->current_block = gum_exec_ctx_obtain_block_for (ctx, start_address,
        &ctx->frame->resume_at);

    if (reached_activation_target)
    {
      _gum_exec_block_add_flags (ctx->current_block,
          GUM_EXEC_BLOCK_ACTIVATION_TARGET);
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
  gboolean compiled, holding = FALSE;

  block_ptr = gum_strip_thumb_bit (trampoline_return_address);
  block = *block_ptr;

  g_atomic_int_inc (&ctx->stalker->entry_gate_visits);

  start_address =
      gum_exec_block_encode_instruction_pointer (block, block->real_start);

  if (gum_exec_ctx_maybe_unfollow (ctx, start_address))
    return;

  gum_spinlock_acquire (&ctx->store->code_lock);

  if (block->invalidated)
  {
    compiled = gum_exec_ctx_revive_block (ctx, block);
  }
  else
  {
    holding = _gum_code_store_is_holding_departures (ctx->store);
    if (!holding)
      _gum_exec_block_update_patch_point (block);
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
    _gum_exec_block_add_flags (block, GUM_EXEC_BLOCK_ACTIVATION_TARGET);
    _gum_code_store_forget_activation (ctx->store, ctx);
  }

  _gum_code_store_unlock (ctx->store);

  if (compiled)
    gum_exec_ctx_maybe_emit_compile_event (ctx, block);

  if (holding)
    g_thread_yield ();

  gum_exec_ctx_maybe_unfollow (ctx, start_address);
}

static gboolean
gum_exec_ctx_revive_block (GumExecCtx * ctx,
                           GumExecBlock * block)
{
  gboolean compiled;

  if (_gum_code_store_reconsider_image_block (block->store, block, ctx,
        &compiled))
  {
    return compiled;
  }

  gum_exec_ctx_do_recompile_block (ctx, block);

  return TRUE;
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
  GumCodeStore * store = ctx->store;
  GumExecBlock * block;

  gum_spinlock_acquire (&store->code_lock);

  block = _gum_address_map_lookup (&store->mappings, real_address);
  if (block == NULL && ctx->activation_target != NULL)
    block = _gum_code_store_lookup_detached_block (store, real_address);
  if (block != NULL)
  {
    const gint trust_threshold = ctx->stalker->trust_threshold;
    gboolean still_up_to_date;

    still_up_to_date =
        (trust_threshold >= 0 && block->recycle_count >= trust_threshold) ||
        _gum_exec_block_matches_real_code (block);

    _gum_code_store_unlock (store);

    if (still_up_to_date)
    {
      if (trust_threshold > 0)
        g_atomic_int_inc (&block->recycle_count);
    }
    else
    {
      gum_exec_ctx_recompile_block (ctx, block);
    }
  }
  else
  {
    block = gum_exec_ctx_build_block (ctx, real_address);

    if (_gum_code_store_awaits_activation_at (store, real_address))
      _gum_exec_block_update_patch_point (block);

    _gum_code_store_unlock (store);

    gum_exec_ctx_maybe_emit_compile_event (ctx, block);
  }

  *code_address =
      gum_exec_block_encode_instruction_pointer (block, block->code_start);

  return block;
}

static GumExecBlock *
gum_exec_ctx_build_block (GumExecCtx * ctx,
                          gpointer real_address)
{
  GumExecBlock * block;

  block = _gum_exec_block_build (ctx, gum_strip_thumb_bit (real_address),
      gum_is_thumb (real_address) ? GUM_EXEC_BLOCK_THUMB : 0);

  if ((block->flags & GUM_EXEC_BLOCK_FOLLOWS_EXCLUDED_CALL) != 0)
  {
    _gum_exec_block_add_flags (block, GUM_EXEC_BLOCK_DETACHED);
    _gum_code_store_add_detached_block (ctx->store, block);
  }
  else
  {
    _gum_address_map_insert (&ctx->store->mappings, real_address, block);
  }

  _gum_block_recorder_maybe_store (&ctx->store->recorder, block);

  return block;
}

static void
gum_exec_ctx_recompile_block (GumExecCtx * ctx,
                              GumExecBlock * block)
{
  GumCodeStore * store = block->store;

  gum_spinlock_acquire (&store->code_lock);
  gum_exec_ctx_do_recompile_block (ctx, block);
  _gum_code_store_unlock (store);

  gum_exec_ctx_maybe_emit_compile_event (ctx, block);
}

static void
gum_exec_ctx_do_recompile_block (GumExecCtx * ctx,
                                 GumExecBlock * block)
{
  if (_gum_stalker_generated_code_is_thread_agnostic ())
    _gum_exec_block_replace (block, ctx);
  else
    gum_exec_ctx_rewrite_block (ctx, block);
}

void
_gum_exec_ctx_compile_new_block (GumExecCtx * ctx,
                                 GumExecBlock * block)
{
  gum_exec_ctx_compile_block (ctx, block, NULL, block->real_start,
      block->code_start, GUM_ADDRESS (block->code_start), &block->real_size,
      &block->code_size);
}

GumExecBlock *
_gum_exec_ctx_compile_storage_block (GumExecCtx * ctx,
                                     GumExecBlock * block)
{
  GumExecBlock * storage_block;

  storage_block = _gum_exec_block_new (ctx, block->real_start, block->flags &
      (GUM_EXEC_BLOCK_THUMB | GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS));
  gum_exec_ctx_compile_block (ctx, storage_block, block, block->real_start,
      storage_block->code_start, GUM_ADDRESS (storage_block->code_start),
      &storage_block->real_size, &storage_block->code_size);
  _gum_exec_block_commit (storage_block);

  return storage_block;
}

static void
gum_exec_ctx_rewrite_block (GumExecCtx * ctx,
                            GumExecBlock * block)
{
  GumCodeStore * store = ctx->store;
  GumStalker * stalker = ctx->stalker;
  guint8 * internal_code = block->code_start;
  guint8 * scratch_base = store->scratch_slab->slab.data;
  guint input_size, output_size;
  gsize new_snapshot_size, new_block_size;

  _gum_code_store_maybe_create_new_code_slabs (store, ctx);
  _gum_code_store_maybe_create_new_data_slab (store);

  gum_exec_ctx_write_scratch_slab (ctx, block, &input_size, &output_size);
  block->invalidated = FALSE;

  new_snapshot_size =
      _gum_stalker_snapshot_space_needed_for (stalker, input_size);

  new_block_size = output_size + new_snapshot_size;

  if (new_block_size <= block->capacity)
  {
    block->real_size = input_size;
    block->code_size = output_size;

    _gum_stalker_thaw (stalker, internal_code, block->capacity);
    memcpy (internal_code, scratch_base, output_size);
    memcpy (_gum_exec_block_get_snapshot_start (block), block->real_start,
        new_snapshot_size);
    _gum_stalker_freeze (stalker, internal_code, new_block_size);
  }
  else
  {
    _gum_exec_block_release_callouts (block);

    _gum_exec_block_replace (block, ctx);
  }
}

static void
gum_exec_ctx_write_scratch_slab (GumExecCtx * ctx,
                                 GumExecBlock * block,
                                 guint * input_size,
                                 guint * output_size)
{
  GumCodeStore * store = ctx->store;
  GumStalker * stalker = ctx->stalker;
  GumSlowSlab * slow_slab;
  gpointer slow_start;
  gsize slow_available;
  GumCodeSlab * prev_code_slab;
  GumSlowSlab * prev_slow_slab;

  slow_slab = store->slow_slab;

  _gum_code_slab_init_scratch (store->scratch_slab, stalker->scratch_slab_size);

  slow_start = _gum_slab_cursor (&slow_slab->slab);
  slow_available = _gum_slab_available (&slow_slab->slab);
  _gum_stalker_thaw (stalker, slow_start, slow_available);

  if (block->storage_block != NULL)
    _gum_exec_block_clear (block->storage_block);
  _gum_exec_block_clear (block);

  prev_code_slab = block->code_slab;
  prev_slow_slab = block->slow_slab;

  block->code_slab = store->scratch_slab;
  block->slow_slab = slow_slab;
  block->slow_start = slow_start;
  store->scratch_slab->pool = prev_code_slab->pool;
  memcpy (store->scratch_slab->invalidators, prev_code_slab->invalidators,
      sizeof (prev_code_slab->invalidators));

  gum_exec_ctx_compile_block (ctx, block, NULL, block->real_start,
      store->scratch_slab->slab.data, GUM_ADDRESS (block->code_start),
      input_size, output_size);
  _gum_slab_reserve (&slow_slab->slab, block->slow_size);
  _gum_stalker_freeze (stalker, slow_start, block->slow_size);

  block->code_slab = prev_code_slab;
  block->slow_slab = prev_slow_slab;
}

static void
gum_exec_ctx_compile_block (GumExecCtx * ctx,
                            GumExecBlock * block,
                            GumExecBlock * replaced,
                            gconstpointer input_code,
                            gpointer output_code,
                            GumAddress output_pc,
                            guint * input_size,
                            guint * output_size)
{
  if ((block->flags & GUM_EXEC_BLOCK_THUMB) != 0)
  {
    gum_exec_ctx_compile_thumb_block (ctx, block, replaced, input_code,
        output_code, output_pc, input_size, output_size);
  }
  else
  {
    gum_exec_ctx_compile_arm_block (ctx, block, replaced, input_code,
        output_code, output_pc, input_size, output_size);
  }
}

static gconstpointer
gum_exec_ctx_query_activation_target (GumExecCtx * ctx,
                                      GumExecBlock * block,
                                      GumExecBlock * replaced)
{
  gboolean compiling_replacement;

  if (ctx->activation_target == NULL)
    return NULL;

  compiling_replacement =
      _gum_code_store_is_replacing_block (block->store, block, replaced);
  if (compiling_replacement)
    return NULL;

  return ctx->activation_target;
}

static void
gum_exec_ctx_compile_arm_block (GumExecCtx * ctx,
                                GumExecBlock * block,
                                GumExecBlock * replaced,
                                gconstpointer input_code,
                                gpointer output_code,
                                GumAddress output_pc,
                                guint * input_size,
                                guint * output_size)
{
  GumArmWriter * cw = &ctx->store->writers.arm_writer;
  GumArmWriter * cws = &ctx->store->writers.arm_slow_writer;
  GumArmRelocator * rl = &ctx->store->writers.arm_relocator;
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
  gc.activation_target =
      gum_exec_ctx_query_activation_target (ctx, block, replaced);
  gc.continuation_real_address = NULL;
  gc.user_data_reg = ARM_REG_INVALID;
  gc.borrowed_regs = 0;

  iterator.exec_context = ctx;
  iterator.exec_block = block;
  iterator.generator_context = &gc;
  iterator.data_size = 0;

  iterator.instruction.ci = NULL;
  iterator.instruction.start = NULL;
  iterator.instruction.end = NULL;
  iterator.state = GUM_ITERATOR_OPEN;

  output.writer.arm = cw;
  output.encoding = GUM_INSTRUCTION_DEFAULT;

  gum_arm_writer_put_instruction (cw,
      gum_exec_block_compute_arm_fresh_entry (block));

  gum_exec_ctx_write_arm_load_frame (ctx, cw, ARM_REG_R3);
  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R3,
      gum_scratch_shadow_offset (ARM_REG_R3));

  gum_exec_block_maybe_write_call_probe_code (block, &gc);

  ctx->pending_calls++;

  ctx->store->transform_block_impl (ctx->store->key.transformer, &iterator,
      &output);

  ctx->pending_calls--;

  if (gc.continuation_real_address != NULL)
  {
    block->store->recorder.cacheable = FALSE;

    gum_generator_context_release_borrowed_regs (block, &gc);
    gum_exec_block_write_arm_continuation (block,
        gc.continuation_real_address, &gc);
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
                                  GumExecBlock * replaced,
                                  gconstpointer input_code,
                                  gpointer output_code,
                                  GumAddress output_pc,
                                  guint * input_size,
                                  guint * output_size)
{
  GumThumbWriter * cw = &ctx->store->writers.thumb_writer;
  GumThumbWriter * cws = &ctx->store->writers.thumb_slow_writer;
  GumThumbRelocator * rl = &ctx->store->writers.thumb_relocator;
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
  gc.activation_target =
      gum_exec_ctx_query_activation_target (ctx, block, replaced);
  gc.continuation_real_address = NULL;
  gc.user_data_reg = ARM_REG_INVALID;
  gc.borrowed_regs = 0;

  iterator.exec_context = ctx;
  iterator.exec_block = block;
  iterator.generator_context = &gc;
  iterator.data_size = 0;

  iterator.instruction.ci = NULL;
  iterator.instruction.start = NULL;
  iterator.instruction.end = NULL;
  iterator.state = GUM_ITERATOR_OPEN;

  output.writer.thumb = cw;
  output.encoding = GUM_INSTRUCTION_SPECIAL;

  gum_thumb_writer_put_instruction (cw,
      gum_exec_block_compute_thumb_fresh_entry (block));

  gum_exec_ctx_write_thumb_load_frame (ctx, cw, ARM_REG_R3);
  gum_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R3,
      gum_scratch_shadow_offset (ARM_REG_R3));

  gum_exec_block_maybe_write_call_probe_code (block, &gc);

  ctx->pending_calls++;

  ctx->store->transform_block_impl (ctx->store->key.transformer, &iterator,
      &output);

  ctx->pending_calls--;

  if (gc.continuation_real_address != NULL)
  {
    block->store->recorder.cacheable = FALSE;

    gum_generator_context_release_borrowed_regs (block, &gc);
    gum_exec_block_write_thumb_continuation (block,
        (guint8 *) gc.continuation_real_address + 1, &gc);
  }

  gum_thumb_writer_put_breakpoint (cw);

  all_labels_resolved = gum_thumb_writer_flush (cw);
  if (!all_labels_resolved)
    gum_panic ("Failed to resolve labels");

  all_labels_resolved = gum_thumb_writer_flush (cws);
  if (!all_labels_resolved)
    gum_panic ("Failed to resolve slow labels");

  gum_pad_thumb_code_to_word (cw);
  gum_pad_thumb_code_to_word (cws);

  *input_size = rl->input_cur - rl->input_start;
  *output_size = gum_thumb_writer_offset (cw);
  block->slow_size = gum_thumb_writer_offset (cws);
}

static void
gum_pad_thumb_code_to_word (GumThumbWriter * cw)
{
  if (cw->pc % 4 != 0)
    gum_thumb_writer_put_breakpoint (cw);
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

  if (gc->instruction != NULL)
    self->data_size = 0;

  if (gc->is_thumb)
    has_next = gum_stalker_iterator_thumb_next (self, insn);
  else
    has_next = gum_stalker_iterator_arm_next (self, insn);

  if (!has_next)
    gum_generator_context_release_borrowed_regs (self->exec_block, gc);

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

  instruction->scratch_access_known = FALSE;

  if (gc->borrowed_regs != 0)
  {
    gum_generator_context_release_regs (self->exec_block, gc,
        gum_instruction_touched_scratch_mask (gc));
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

  instruction->scratch_access_known = FALSE;

  if (gc->borrowed_regs != 0)
  {
    gum_generator_context_release_regs (self->exec_block, gc,
        gum_instruction_touched_scratch_mask (gc));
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
  gsize capacity, snapshot_size, pending_literals_size, slow_size;

  slow_size = gc->is_thumb
      ? gum_thumb_writer_offset (gc->thumb_slow_writer)
      : gum_arm_writer_offset (gc->arm_slow_writer);
  if (slow_size > GUM_STALKER_BLOCK_WORST_CASE_CAPACITY -
      GUM_EXEC_BLOCK_MIN_SLOW_CAPACITY)
  {
    return TRUE;
  }

  cursor = gc->is_thumb
      ? gum_thumb_writer_cur (gc->thumb_writer)
      : gum_arm_writer_cur (gc->arm_writer);

  capacity = (guint8 *) _gum_slab_end (slab) - cursor;

  snapshot_size = _gum_stalker_snapshot_space_needed_for (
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
      pending_literals_size ||
      _gum_slab_available (&block->code_slab->pool->slab) <
      GUM_EXEC_BLOCK_MIN_POOL_CAPACITY + GUM_STALKER_INSTRUCTION_DATA_CAPACITY;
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

  _gum_block_recorder_begin_kept_instruction (
      &self->exec_block->store->recorder);

  if (gc->is_thumb)
    gum_stalker_iterator_thumb_keep (self);
  else
    gum_stalker_iterator_arm_keep (self);

  _gum_block_recorder_end_kept_instruction (&self->exec_block->store->recorder);
}

GumMemoryAccess
gum_stalker_iterator_get_memory_access (GumStalkerIterator * self)
{
  return ((self->exec_block->flags & GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS) != 0)
      ? GUM_MEMORY_ACCESS_EXCLUSIVE
      : GUM_MEMORY_ACCESS_OPEN;
}

gboolean
_gum_stalker_iterator_find_uncacheable_address (GumStalkerIterator * self,
                                                GumAddress * address)
{
  return _gum_block_recorder_find_uncacheable_address (
      &self->exec_block->store->recorder, address);
}

static void
gum_stalker_iterator_arm_keep (GumStalkerIterator * self)
{
  GumExecBlock * block = self->exec_block;
  GumGeneratorContext * gc = self->generator_context;
  const cs_insn * insn = gc->instruction->ci;

  if (gum_arm_relocator_eob (gc->arm_relocator) || insn->id == ARM_INS_SVC)
    gum_generator_context_release_borrowed_regs (block, gc);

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
        gum_exec_block_virtualize_arm_branch_insn (block, &target, arm->cc,
            &writeback, gc);
        break;
      case ARM_INS_BX:
        if (target.value.direct_reg_offset.reg == ARM_REG_LR)
        {
          gum_exec_block_virtualize_arm_ret_insn (block, &target, arm->cc,
              FALSE, 0, gc);
          break;
        }
        /* Deliberate fall-through */
      case ARM_INS_SUB:
      case ARM_INS_ADD:
      case ARM_INS_B:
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
      case ARM_INS_LDMIB:
      case ARM_INS_LDMDA:
      case ARM_INS_LDMDB:
        gum_exec_block_virtualize_arm_ret_insn (block, &target, arm->cc, TRUE,
            mask, gc);
        break;
      case ARM_INS_AND:
      case ARM_INS_EOR:
      case ARM_INS_RSB:
      case ARM_INS_ADC:
      case ARM_INS_SBC:
      case ARM_INS_RSC:
      case ARM_INS_ORR:
      case ARM_INS_BIC:
      case ARM_INS_MVN:
      case ARM_INS_LSL:
      case ARM_INS_LSR:
      case ARM_INS_ASR:
      case ARM_INS_ROR:
      case ARM_INS_RRX:
        gum_exec_block_virtualize_arm_branch_insn (block, &target, arm->cc,
            &writeback, gc);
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
    gum_generator_context_release_borrowed_regs (block, gc);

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
    case ARM_INS_BX:
      gum_stalker_get_target_address (insn, TRUE, &target, &mask);
      if (target.value.direct_reg_offset.reg == ARM_REG_LR &&
          arm->cc == ARM_CC_AL)
      {
        gum_exec_block_virtualize_thumb_ret_insn (block, &target, FALSE, 0,
            gc);
        gum_thumb_relocator_skip_one (gc->thumb_relocator);
        break;
      }
      gum_exec_block_virtualize_thumb_branch_insn (block, &target, arm->cc,
          ARM_REG_INVALID, &writeback, gc);
      break;
    case ARM_INS_LDR:
      gum_stalker_get_writeback (insn, &writeback);
      /* Deliberate fall-through */
    case ARM_INS_B:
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
    case ARM_INS_ADD:
      gum_stalker_get_target_address (insn, TRUE, &target, &mask);
      gum_exec_block_virtualize_thumb_branch_insn (block, &target, arm->cc,
          ARM_REG_INVALID, &writeback, gc);
      break;
    case ARM_INS_POP:
    case ARM_INS_LDM:
    case ARM_INS_LDMDB:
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
  guint16 borrowed;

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
      borrowed = gc->borrowed_regs;
      gum_stalker_iterator_handle_thumb_branch_insn (self, insn);
      gc->borrowed_regs |= borrowed;
    }
    else
    {
      scratch_written |= gum_insn_written_scratch_mask (gc, insn);
      if (rl->it_block.active)
      {
        gum_generator_context_lend_scratch_regs (gc,
            gum_it_block_touched_scratch_mask (gc, &rl->it_block));
      }
      else
      {
        gum_generator_context_withhold_scratch_regs (gc);
      }
      gum_thumb_relocator_write_one (gc->thumb_relocator);
      gum_generator_context_collect_clobbered_regs (gc);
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
  gum_generator_context_release_borrowed_regs (block, gc);
  gum_exec_block_write_thumb_continuation (block, gc->instruction->end + 1,
      gc);
}

static guint16
gum_it_block_touched_scratch_mask (GumGeneratorContext * gc,
                                   const GumITBlock * it_block)
{
  guint16 mask = 0;
  guint i;

  for (i = 0; i != it_block->size; i++)
    mask |= gum_insn_touched_scratch_mask (gc, it_block->insns[i]);

  return mask;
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
      value->write_back_offset = 4 * insn->detail->arm.op_count;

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
    case ARM_INS_LDMIB:
    case ARM_INS_LDMDA:
    case ARM_INS_LDMDB:
    {
      GumBranchIndirectRegOffset * value = &target->value.indirect_reg_offset;
      gssize size, write_back_offset;
      guint8 i;

      target->type = GUM_TARGET_INDIRECT_REG_OFFSET;

      value->reg = op1->reg;

      for (i = 1; i != insn->detail->arm.op_count; i++)
      {
        cs_arm_op * op = &arm->operands[i];

        if (op->reg != ARM_REG_PC)
        {
          GumArmRegInfo ri;
          gum_arm_reg_describe (op->reg, &ri);
          *mask |= 1 << ri.index;
        }
      }

      size = 4 * (insn->detail->arm.op_count - 1);
      switch (insn->id)
      {
        case ARM_INS_LDM:
          value->offset = size - 4;
          write_back_offset = size;
          break;
        case ARM_INS_LDMIB:
          value->offset = size;
          write_back_offset = size;
          break;
        case ARM_INS_LDMDA:
          value->offset = 0;
          write_back_offset = -size;
          break;
        default:
          value->offset = -4;
          write_back_offset = -size;
          break;
      }
      value->write_back_offset =
          insn->detail->arm.writeback ? write_back_offset : 0;

      break;
    }
    case ARM_INS_LDR:
    {
      cs_arm_op * op2 = &arm->operands[1];
      g_assert (op2->type == ARM_OP_MEM);

      if (op2->mem.index == ARM_REG_INVALID)
      {
        GumBranchIndirectRegOffset * value = &target->value.indirect_reg_offset;

        target->type = GUM_TARGET_INDIRECT_REG_OFFSET;

        value->reg = op2->mem.base;
        value->offset = op2->mem.disp;
        value->write_back_offset = 0;
      }
      else
      {
        GumBranchIndirectRegShift * value = &target->value.indirect_reg_shift;

        target->type = GUM_TARGET_INDIRECT_REG_SHIFT;

        value->base = op2->mem.base;
        value->index = op2->mem.index;
        value->subtracted = op2->subtracted;
        value->shifter = op2->shift.type;
        value->shift_value = op2->shift.value;
      }

      break;
    }
    case ARM_INS_MOV:
    {
      GumBranchDirectRegOffset * value = &target->value.direct_reg_offset;

      cs_arm_op * op2 = &arm->operands[1];

      if (op2->type != ARM_OP_REG)
      {
        gum_stalker_get_alu_target_address (insn, target);
        break;
      }

      target->type = GUM_TARGET_DIRECT_REG_OFFSET;

      value->reg = op2->reg;
      value->offset = 0;
      value->mode = GUM_ARM_MODE_CURRENT;

      break;
    }
    case ARM_INS_ADD:
    case ARM_INS_SUB:
    {
      cs_arm_op * base = &arm->operands[(arm->op_count == 2) ? 0 : 1];
      cs_arm_op * index = &arm->operands[(arm->op_count == 2) ? 1 : 2];

      g_assert (base->type == ARM_OP_REG);

      if (arm->op_count > 3 || index->shift.type >= ARM_SFT_RRX)
      {
        gum_stalker_get_alu_target_address (insn, target);
      }
      else if (index->type == ARM_OP_REG)
      {
        GumBranchDirectRegShift * value = &target->value.direct_reg_shift;

        target->type = GUM_TARGET_DIRECT_REG_SHIFT;

        value->base = base->reg;
        value->index = index->reg;
        value->subtracted = insn->id == ARM_INS_SUB;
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
      gum_stalker_get_alu_target_address (insn, target);
      break;
  }
}

static void
gum_stalker_get_alu_target_address (const cs_insn * insn,
                                    GumBranchTarget * target)
{
  GumBranchDirectAlu * value = &target->value.direct_alu;
  guint32 word;

  memcpy (&word, insn->bytes, sizeof (word));

  target->type = GUM_TARGET_DIRECT_ALU;

  value->instruction = GUINT32_FROM_LE (word);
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

  entry = gum_exec_block_reserve_pool_data (block, sizeof (GumCalloutEntry));
  entry->callout = callout;
  entry->uses_user_data = data != NULL &&
      data == block->store->key.user_data &&
      data_destroy == NULL;
  entry->data = entry->uses_user_data ? NULL : data;
  entry->data_destroy = data_destroy;
  entry->pc = gc->instruction->start;
  entry->next = block->last_callout;
  _gum_block_recorder_note_callout (&block->store->recorder,
      GUM_ADDRESS (entry), entry);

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
  entry->callout (cpu_context,
      entry->uses_user_data ? ctx->frame->user_data : entry->data);
  ctx->pending_calls--;

  gum_exec_ctx_seed_scratch_shadow_from_cpu_context (ctx, cpu_context);
}

gpointer
_gum_stalker_iterator_reserve_data (GumStalkerIterator * self,
                                    gsize size)
{
  gpointer data;

  size = GUM_ALIGN_SIZE (size, 8);
  if (self->data_size + size > GUM_STALKER_INSTRUCTION_DATA_CAPACITY)
    return NULL;
  self->data_size += size;

  data = gum_exec_block_reserve_pool_data (self->exec_block, size);
  memset (data, 0, size);

  return data;
}

static gpointer
gum_exec_block_reserve_pool_data (GumExecBlock * block,
                                  gsize size)
{
  return _gum_slab_reserve (&block->code_slab->pool->slab,
      GUM_ALIGN_SIZE (size, 8));
}

gboolean
_gum_stalker_iterator_note_address (GumStalkerIterator * self,
                                    gconstpointer * field)
{
  return _gum_block_recorder_note_address (
      &self->exec_block->store->recorder, GUM_ADDRESS (field),
      GUM_ADDRESS (*field));
}

void
gum_stalker_iterator_put_chaining_jump (GumStalkerIterator * self,
                                        gconstpointer target)
{
  GumExecBlock * block = self->exec_block;
  GumGeneratorContext * gc = self->generator_context;
  GumBranchTarget branch_target;
  GumWriteback writeback = { .target = ARM_REG_INVALID };

  gum_generator_context_release_borrowed_regs (block, gc);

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
  gum_generator_context_put_load_user_data (gc, reg);
  gc->user_data_reg = reg;
  gc->borrowed_regs |= 1 << (reg - ARM_REG_R0);

  return reg;
}

void
gum_stalker_iterator_release_user_data_reg (GumStalkerIterator * self)
{
  gum_generator_context_release_borrowed_regs (self->exec_block,
      self->generator_context);
}

void
gum_stalker_iterator_set_cache_data (GumStalkerIterator * self,
                                     gconstpointer data,
                                     gsize size)
{
  _gum_block_recorder_set_cache_data (&self->exec_block->store->recorder,
      data, size);
}

void
gum_stalker_iterator_mark_uncacheable (GumStalkerIterator * self)
{
  _gum_block_recorder_mark_uncacheable (&self->exec_block->store->recorder);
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

  if ((cpu_features & GUM_CPU_THUMB2) == 0)
  {
    gum_exec_ctx_write_thumb_prolog_in_arm (ctx, cw);
    return;
  }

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
gum_exec_ctx_write_thumb_prolog_in_arm (GumExecCtx * ctx,
                                        GumThumbWriter * cw)
{
  GumArmWriter aw;

  gum_thumb_writer_put_arm_veneer_entry (cw);

  gum_arm_writer_init_within_thumb (&aw, cw);

  gum_exec_ctx_write_arm_load_frame (ctx, &aw, ARM_REG_R3);
  gum_arm_writer_put_str_reg_reg_offset (&aw, ARM_REG_LR, ARM_REG_R3,
      G_STRUCT_OFFSET (GumExecCtxFrame, prolog_lr));
  gum_exec_ctx_write_arm_helper_call (&aw,
      ctx->store->helpers[GUM_HELPER_THUMB_PROLOG]);
  gum_arm_writer_flush (&aw);

  gum_thumb_writer_skip (cw, gum_arm_writer_offset (&aw));
  gum_arm_writer_clear (&aw);
}

static void
gum_exec_ctx_write_arm_epilog (GumExecCtx * ctx,
                               GumArmWriter * cw)
{
  gum_exec_ctx_write_arm_store_app_stack (cw);
  gum_exec_ctx_write_arm_restore_registers (ctx, cw);

  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_SP, ARM_REG_SP,
      G_STRUCT_OFFSET (GumExecCtxFrame, app_stack));
}

static void
gum_exec_ctx_write_arm_epilog_and_resume (GumExecCtx * ctx,
                                          GumArmWriter * cw)
{
  gum_exec_ctx_write_arm_store_app_stack (cw);
  gum_exec_ctx_write_arm_restore_registers (ctx, cw);

  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_SP,
      G_STRUCT_OFFSET (GumExecCtxFrame, resume_at));
  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_SP, ARM_REG_SP,
      G_STRUCT_OFFSET (GumExecCtxFrame, app_stack));
  gum_arm_writer_put_bx_reg (cw, ARM_REG_R3);
}

static void
gum_exec_ctx_write_arm_store_app_stack (GumArmWriter * cw)
{
  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R4, ARM_REG_R10,
      G_STRUCT_OFFSET (GumCpuContext, sp));
  gum_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_R4, ARM_REG_R10,
      GUM_FRAME_OFFSET_FROM_CPU_CONTEXT +
      G_STRUCT_OFFSET (GumExecCtxFrame, app_stack));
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
  if ((ctx->stalker->cpu_features & GUM_CPU_THUMB2) == 0)
  {
    gum_exec_ctx_write_thumb_epilog_in_arm (ctx, cw);
    return;
  }

  gum_exec_ctx_write_thumb_store_app_stack (cw);
  gum_exec_ctx_write_thumb_restore_registers (ctx, cw);

  gum_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_SP, ARM_REG_SP,
      G_STRUCT_OFFSET (GumExecCtxFrame, app_stack));
}

static void
gum_exec_ctx_write_thumb_epilog_in_arm (GumExecCtx * ctx,
                                        GumThumbWriter * cw)
{
  GumArmWriter aw;

  gum_thumb_writer_put_arm_veneer_entry (cw);

  gum_arm_writer_init_within_thumb (&aw, cw);

  gum_exec_ctx_write_arm_helper_call (&aw,
      ctx->store->helpers[GUM_HELPER_THUMB_EPILOG]);
  gum_arm_writer_put_ldr_reg_reg_offset (&aw, ARM_REG_SP, ARM_REG_SP,
      G_STRUCT_OFFSET (GumExecCtxFrame, app_stack));
  gum_arm_writer_put_ldr_reg_address (&aw, ARM_REG_PC, (aw.pc + 8) | 1);
  gum_arm_writer_flush (&aw);

  gum_thumb_writer_skip (cw, gum_arm_writer_offset (&aw));
  gum_arm_writer_clear (&aw);
}

static void
gum_exec_ctx_write_thumb_epilog_and_resume (GumExecCtx * ctx,
                                            GumThumbWriter * cw)
{
  if ((ctx->stalker->cpu_features & GUM_CPU_THUMB2) == 0)
  {
    gum_exec_ctx_write_thumb_epilog_and_resume_in_arm (ctx, cw);
    return;
  }

  gum_exec_ctx_write_thumb_store_app_stack (cw);
  gum_exec_ctx_write_thumb_restore_registers (ctx, cw);

  gum_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_SP,
      G_STRUCT_OFFSET (GumExecCtxFrame, resume_at));
  gum_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_SP, ARM_REG_SP,
      G_STRUCT_OFFSET (GumExecCtxFrame, app_stack));
  gum_thumb_writer_put_bx_reg (cw, ARM_REG_R3);
}

static void
gum_exec_ctx_write_thumb_epilog_and_resume_in_arm (GumExecCtx * ctx,
                                                   GumThumbWriter * cw)
{
  GumArmWriter aw;

  gum_thumb_writer_put_arm_veneer_entry (cw);

  gum_arm_writer_init_within_thumb (&aw, cw);

  gum_exec_ctx_write_arm_helper_jump (&aw,
      ctx->store->helpers[GUM_HELPER_THUMB_EPILOG_AND_RESUME]);
  gum_arm_writer_flush (&aw);

  gum_thumb_writer_skip (cw, gum_arm_writer_offset (&aw));
  gum_arm_writer_clear (&aw);
}

static void
gum_arm_writer_init_within_thumb (GumArmWriter * aw,
                                  GumThumbWriter * tw)
{
  gum_arm_writer_init (aw, tw->code);
  aw->pc = tw->pc;
  aw->cpu_features = tw->cpu_features;
  aw->reference_log = tw->reference_log;
  aw->call_addressing = tw->call_addressing;
}

static void
gum_exec_ctx_write_arm_helper_call (GumArmWriter * cw,
                                    gconstpointer helper)
{
  if (cw->call_addressing == GUM_ARM_ADDRESSING_RELATIVE)
  {
    gum_arm_writer_put_bl_imm (cw, GUM_ADDRESS (helper));
    return;
  }

  cw->literal_commit_inhibit++;
  gum_arm_writer_put_instruction (cw, 0xe28fe004); /* add lr, pc, #4    */
  gum_arm_writer_put_instruction (cw, 0xe51ff004); /* ldr pc, [pc, #-4] */
  _gum_arm_writer_put_address (cw, GUM_ADDRESS (helper));
  cw->literal_commit_inhibit--;
}

static void
gum_exec_ctx_write_arm_helper_jump (GumArmWriter * cw,
                                    gconstpointer helper)
{
  if (cw->call_addressing == GUM_ARM_ADDRESSING_RELATIVE)
  {
    gum_arm_writer_put_b_imm (cw, GUM_ADDRESS (helper));
    return;
  }

  cw->literal_commit_inhibit++;
  gum_arm_writer_put_instruction (cw, 0xe51ff004); /* ldr pc, [pc, #-4] */
  _gum_arm_writer_put_address (cw, GUM_ADDRESS (helper));
  cw->literal_commit_inhibit--;
}

static void
gum_exec_ctx_write_thumb_store_app_stack (GumThumbWriter * cw)
{
  gum_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R4, ARM_REG_R10,
      G_STRUCT_OFFSET (GumCpuContext, sp));
  gum_thumb_writer_put_str_reg_reg_offset (cw, ARM_REG_R4, ARM_REG_R10,
      GUM_FRAME_OFFSET_FROM_CPU_CONTEXT +
      G_STRUCT_OFFSET (GumExecCtxFrame, app_stack));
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
  const GumExecCtxSlot * slot = ctx->store->ctx_slot;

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
  const GumExecCtxSlot * slot = ctx->store->ctx_slot;

  if (slot->has_layout)
  {
    gum_exec_ctx_write_thumb_load_frame_from_cell (
        &slot->cells[GUM_EXEC_CTX_CELL].layout, cw, reg);
    return;
  }
#endif

  gum_exec_ctx_write_thumb_embed_frame (ctx, cw, reg);
}

static void
gum_exec_ctx_write_arm_load_frame_from_cell (const GumThreadCellLayout * layout,
                                             GumArmWriter * cw,
                                             arm_reg reg)
{
#if defined (G_OS_NONE)
  gum_write_arm_load_thread_words_base (layout, cw, reg);
#elif defined (HAVE_QNX)
  gum_write_arm_load_tls_key_array (layout, cw, reg);
#else
  gum_arm_writer_put_mrc (cw, 15, 0, reg, 13, 0, 3);
#endif
#ifdef HAVE_ANDROID
  gum_arm_writer_put_ldr_reg_reg_offset (cw, reg, reg,
      GUM_STALKER_BIONIC_TLS_SLOT_OFFSET);
#endif
  gum_arm_writer_put_ldr_reg_reg_offset (cw, reg, reg,
      gum_thread_cell_get_frame_offset (layout));
  gum_write_arm_unmask_cell_value (cw, reg);
}

#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE

static void
gum_exec_ctx_write_thumb_load_frame_from_cell (
    const GumThreadCellLayout * layout,
    GumThumbWriter * cw,
    arm_reg reg)
{
  if ((cw->cpu_features & GUM_CPU_THUMB2) == 0)
  {
    gum_thumb_writer_put_arm_veneer_entry (cw);
    gum_exec_ctx_write_thumb_load_frame_from_cell_in_arm (layout, cw, reg);
    gum_thumb_writer_put_arm_instruction (cw,
        0xe51ff004); /* ldr pc, [pc, #-4] */
    _gum_thumb_writer_put_address (cw, (cw->pc + 4) | 1);
    return;
  }

  gum_exec_ctx_write_thumb2_load_frame_from_cell (layout, cw, reg);
}

static void
gum_exec_ctx_write_thumb_load_frame_from_cell_in_arm (
    const GumThreadCellLayout * layout,
    GumThumbWriter * cw,
    arm_reg reg)
{
  GumArmWriter aw;

  gum_arm_writer_init (&aw, cw->code);
  aw.pc = cw->pc;
  aw.cpu_features = cw->cpu_features;
  gum_exec_ctx_write_arm_load_frame_from_cell (layout, &aw, reg);
  gum_arm_writer_flush (&aw);
  gum_thumb_writer_skip (cw, gum_arm_writer_offset (&aw));
  gum_arm_writer_clear (&aw);
}

#endif

static void
gum_exec_ctx_write_thumb2_load_frame_from_cell (
    const GumThreadCellLayout * layout,
    GumThumbWriter * cw,
    arm_reg reg)
{
#if defined (G_OS_NONE)
  gum_write_thumb2_load_thread_words_base (layout, cw, reg);
  gum_write_thumb2_load_reg_reg_offset (cw, reg,
      gum_thread_cell_get_frame_offset (layout));
#elif defined (HAVE_QNX)
  gum_write_thumb2_load_tls_key_array (layout, cw, reg);
  gum_thumb_writer_put_ldr_reg_reg_offset (cw, reg, reg,
      gum_thread_cell_get_frame_offset (layout));
#elif defined (HAVE_GLIBC)
  gum_thumb_writer_put_mrc (cw, 15, 0, reg, 13, 0, 3);
  gum_thumb_writer_put_subw_reg_reg_imm (cw, reg, reg,
      -gum_thread_cell_get_frame_offset (layout));
  gum_thumb_writer_put_ldr_reg_reg (cw, reg, reg);
#else
  gum_thumb_writer_put_mrc (cw, 15, 0, reg, 13, 0, 3);
  gum_thumb_writer_put_subw_reg_reg_imm (cw, reg, reg,
      -GUM_STALKER_BIONIC_TLS_SLOT_OFFSET);
  gum_thumb_writer_put_ldr_reg_reg (cw, reg, reg);
  gum_thumb_writer_put_ldr_reg_reg_offset (cw, reg, reg,
      gum_thread_cell_get_frame_offset (layout));
#endif
  gum_write_thumb_unmask_cell_value (cw, reg);
}

#if defined (GUM_HAVE_THREAD_AGNOSTIC_CODE) && defined (G_OS_NONE)

static void
gum_write_arm_load_thread_words_base (const GumThreadCellLayout * layout,
                                      GumArmWriter * cw,
                                      arm_reg reg)
{
  const guint32 value = layout->anchor_value & ~layout->anchor_clear_bits;
  guint i;

  if (layout->anchor == GUM_BAREBONE_THREAD_ANCHOR_ARM_COPROCESSOR)
  {
    gum_arm_writer_put_mrc (cw, (value >> 16) & 0xf, (value >> 12) & 0x7,
        reg, (value >> 8) & 0xf, (value >> 4) & 0xf, value & 0x7);
  }
  else
  {
    gum_write_arm_mov_reg_u32 (cw, reg, value);
  }

  for (i = 0; i != layout->n_hops; i++)
    gum_arm_writer_put_ldr_reg_reg_offset (cw, reg, reg, layout->hops[i]);
}

static void
gum_write_thumb2_load_thread_words_base (const GumThreadCellLayout * layout,
                                         GumThumbWriter * cw,
                                         arm_reg reg)
{
  const guint32 value = layout->anchor_value & ~layout->anchor_clear_bits;
  guint i;

  if (layout->anchor == GUM_BAREBONE_THREAD_ANCHOR_ARM_COPROCESSOR)
  {
    gum_thumb_writer_put_mrc (cw, (value >> 16) & 0xf, (value >> 12) & 0x7,
        reg, (value >> 8) & 0xf, (value >> 4) & 0xf, value & 0x7);
  }
  else
  {
    gum_write_thumb2_mov_reg_u32 (cw, reg, value);
  }

  for (i = 0; i != layout->n_hops; i++)
    gum_write_thumb2_load_reg_reg_offset (cw, reg, layout->hops[i]);
}

static void
gum_write_thumb2_load_reg_reg_offset (GumThumbWriter * cw,
                                      arm_reg reg,
                                      gint32 offset)
{
  if (offset < 0)
  {
    gum_thumb_writer_put_subw_reg_reg_imm (cw, reg, reg, -offset);
    gum_thumb_writer_put_ldr_reg_reg (cw, reg, reg);
  }
  else
  {
    gum_thumb_writer_put_ldr_reg_reg_offset (cw, reg, reg, offset);
  }
}

#endif

#if defined (GUM_HAVE_THREAD_AGNOSTIC_CODE) && defined (HAVE_QNX)

static void
gum_write_arm_load_tls_key_array (const GumThreadCellLayout * layout,
                                  GumArmWriter * cw,
                                  arm_reg reg)
{
  gum_write_arm_mov_reg_u32 (cw, reg, layout->cpupage);
  gum_arm_writer_put_ldr_reg_reg_offset (cw, reg, reg,
      G_STRUCT_OFFSET (struct cpupage_entry, tls));
  gum_arm_writer_put_ldr_reg_reg_offset (cw, reg, reg,
      G_STRUCT_OFFSET (struct _thread_local_storage, __keydata));
}

static void
gum_write_thumb2_load_tls_key_array (const GumThreadCellLayout * layout,
                                     GumThumbWriter * cw,
                                     arm_reg reg)
{
  gum_write_thumb2_mov_reg_u32 (cw, reg, layout->cpupage);
  gum_thumb_writer_put_ldr_reg_reg_offset (cw, reg, reg,
      G_STRUCT_OFFSET (struct cpupage_entry, tls));
  gum_thumb_writer_put_ldr_reg_reg_offset (cw, reg, reg,
      G_STRUCT_OFFSET (struct _thread_local_storage, __keydata));
}

#endif

#if defined (GUM_HAVE_THREAD_AGNOSTIC_CODE) && \
    (defined (HAVE_QNX) || defined (G_OS_NONE))

static void
gum_write_arm_mov_reg_u32 (GumArmWriter * cw,
                           arm_reg reg,
                           guint32 value)
{
  GumArmRegInfo ri;

  gum_arm_reg_describe (reg, &ri);

  if ((cw->cpu_features & GUM_CPU_THUMB2) != 0)
  {
    gum_arm_writer_put_instruction (cw, gum_encode_arm_mov_wide (0xe3000000,
        ri.index, value & 0xffff)); /* movw reg, #lo */
    gum_arm_writer_put_instruction (cw, gum_encode_arm_mov_wide (0xe3400000,
        ri.index, value >> 16)); /* movt reg, #hi */
  }
  else
  {
    gum_arm_writer_put_instruction (cw,
        0xe59f0000 | (ri.index << 12)); /* ldr reg, [pc] */
    gum_arm_writer_put_instruction (cw, 0xea000000); /* b .+8 */
    gum_arm_writer_put_bytes (cw, (const guint8 *) &value, sizeof (value));
  }
}

static guint32
gum_encode_arm_mov_wide (guint32 opcode,
                         guint index,
                         guint16 imm)
{
  return opcode | ((imm & 0xf000) << 4) | (index << 12) | (imm & 0xfff);
}

static void
gum_write_thumb2_mov_reg_u32 (GumThumbWriter * cw,
                              arm_reg reg,
                              guint32 value)
{
  GumArmRegInfo ri;

  gum_arm_reg_describe (reg, &ri);

  gum_put_thumb2_mov_wide (cw, 0xf240, ri.index,
      value & 0xffff); /* movw reg, #lo */
  gum_put_thumb2_mov_wide (cw, 0xf2c0, ri.index,
      value >> 16); /* movt reg, #hi */
}

static void
gum_put_thumb2_mov_wide (GumThumbWriter * cw,
                         guint16 opcode,
                         guint index,
                         guint16 imm)
{
  gum_thumb_writer_put_instruction_wide (cw,
      opcode | ((imm >> 1) & 0x400) | (imm >> 12),
      ((imm << 4) & 0x7000) | (index << 8) | (imm & 0xff));
}

#endif

static void
gum_write_arm_unmask_cell_value (GumArmWriter * cw,
                                 arm_reg reg)
{
#ifdef G_OS_NONE
  GumArmRegInfo ri;

  gum_arm_reg_describe (reg, &ri);

  gum_arm_writer_put_instruction (cw,
      GUM_ARM_MVN_REG_REG | (ri.index << 12) | ri.index);
#else
  gum_arm_writer_put_rev_reg_reg (cw, reg, reg);
#endif
}

static void
gum_write_thumb_unmask_cell_value (GumThumbWriter * cw,
                                   arm_reg reg)
{
#ifdef G_OS_NONE
  GumArmRegInfo ri;

  gum_arm_reg_describe (reg, &ri);

  gum_thumb_writer_put_instruction_wide (cw, GUM_THUMB2_MVN_REG_REG,
      (ri.index << 8) | ri.index);
#else
  gum_thumb_writer_put_rev_reg_reg (cw, reg, reg);
#endif
}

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
                                                   GumArmWriter * cw,
                                                   GumAddress return_address)
{
  guint i;

  gum_exec_ctx_write_arm_load_frame (ctx, cw, ARM_REG_LR);
  for (i = 0; i != GUM_SCRATCH_REG_COUNT; i++)
  {
    arm_reg reg = gum_scratch_regs[i];

    gum_arm_writer_put_str_reg_reg_offset (cw, reg, ARM_REG_LR,
        gum_scratch_shadow_offset (reg));
  }
  gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_LR, return_address);
}

static void
gum_exec_ctx_write_thumb_sync_shadow_from_live_regs (GumExecCtx * ctx,
                                                     GumThumbWriter * cw,
                                                     GumAddress return_address)
{
  guint i;

  if ((cw->cpu_features & GUM_CPU_THUMB2) == 0)
  {
    gum_exec_ctx_write_thumb_arm_sync_shadow (ctx, cw, return_address);
    return;
  }

  gum_exec_ctx_write_thumb_load_frame (ctx, cw, ARM_REG_LR);
  for (i = 0; i != GUM_SCRATCH_REG_COUNT; i++)
  {
    arm_reg reg = gum_scratch_regs[i];

    gum_thumb_writer_put_str_reg_reg_offset (cw, reg, ARM_REG_LR,
        gum_scratch_shadow_offset (reg));
  }
  gum_thumb_writer_put_ldr_reg_address (cw, ARM_REG_LR, return_address);
}

static void
gum_exec_ctx_write_thumb_arm_sync_shadow (GumExecCtx * ctx,
                                          GumThumbWriter * cw,
                                          GumAddress return_address)
{
  GumAddress resume;
  guint i;

  gum_thumb_writer_put_arm_veneer_entry (cw);

  gum_thumb_writer_put_arm_instruction (cw,
      0xe59fe014); /* ldr lr, [pc, #20] */
  for (i = 0; i != GUM_SCRATCH_REG_COUNT; i++)
  {
    arm_reg reg = gum_scratch_regs[i];

    gum_thumb_writer_put_arm_instruction (cw, 0xe58e0000 |
        ((reg - ARM_REG_R0) << 12) | gum_scratch_shadow_offset (reg));
  }
  gum_thumb_writer_put_arm_instruction (cw,
      0xe59fe004); /* ldr lr, [pc, #4] */
  gum_thumb_writer_put_arm_instruction (cw,
      0xe59ff004); /* ldr pc, [pc, #4] */

  resume = (cw->pc + (3 * sizeof (guint32))) | 1;
  _gum_thumb_writer_put_address (cw, GUM_ADDRESS (ctx->frame));
  _gum_thumb_writer_put_address (cw, return_address);
  _gum_thumb_writer_put_address (cw, resume);
}

#ifdef HAVE_LINUX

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

# if __ARM_ARCH >= 7

static void
gum_exec_ctx_write_arm_leave_if_cloned_child (GumArmWriter * cw,
                                              gconstpointer child_resume_at)
{
  const guint16 head[] = {
    GUINT16_TO_LE (0xf003), GUINT16_TO_LE (0xe24f), /* sub pc, pc, #3 */
    GUINT16_TO_LE (0xb920),                         /* cbnz r0, parent */
    GUINT16_TO_LE (0xf8df), GUINT16_TO_LE (0xf004), /* ldr.w pc, resume_at */
    GUINT16_TO_LE (0xbf00),                         /* nop */
  };
  const guint16 parent[] = {
    GUINT16_TO_LE (0x4778),                         /* bx pc */
    GUINT16_TO_LE (0xbf00),                         /* nop */
  };

  cw->literal_commit_inhibit++;
  gum_arm_writer_put_bytes (cw, (const guint8 *) head, sizeof (head));
  _gum_arm_writer_put_address (cw, GUM_ADDRESS (child_resume_at));
  gum_arm_writer_put_bytes (cw, (const guint8 *) parent, sizeof (parent));
  cw->literal_commit_inhibit--;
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

gsize
_gum_exec_ctx_put_helper (GumExecCtx * ctx,
                          guint helper,
                          GumCodeSlab * code_slab,
                          gpointer code)
{
  GumCodeStoreWriters * writers = &ctx->store->writers;

  if (helper < GUM_HELPER_ARM_INVALIDATOR)
  {
    GumArmWriter * cw = &writers->arm_writer;

    if ((ctx->stalker->cpu_features & GUM_CPU_THUMB2) != 0)
      return 0;

    gum_arm_writer_reset (cw, code);
    if (helper == GUM_HELPER_THUMB_PROLOG)
      gum_exec_ctx_write_thumb_prolog_helper (ctx, cw);
    else if (helper == GUM_HELPER_THUMB_EPILOG)
      gum_exec_ctx_write_thumb_epilog_helper (ctx, cw);
    else
      gum_exec_ctx_write_thumb_epilog_and_resume_helper (ctx, cw);
    gum_arm_writer_flush (cw);

    return gum_arm_writer_offset (cw);
  }
  else if (helper == GUM_HELPER_ARM_INVALIDATOR)
  {
    GumArmWriter * cw = &writers->arm_writer;

    gum_arm_writer_reset (cw, code);
    gum_exec_ctx_write_arm_invalidator (ctx, cw);
    gum_arm_writer_flush (cw);

    return gum_arm_writer_offset (cw);
  }
  else if (helper == GUM_HELPER_THUMB_INVALIDATOR)
  {
    GumThumbWriter * cw = &writers->thumb_writer;

    gum_thumb_writer_reset (cw, code);
    gum_exec_ctx_write_thumb_invalidator (ctx, cw);
    gum_thumb_writer_flush (cw);

    return gum_thumb_writer_offset (cw);
  }
  else
  {
#ifdef HAVE_LINUX
    GumArmWriter * cw = &writers->arm_writer;

    gum_arm_writer_reset (cw, code);
    gum_exec_ctx_put_kuser_stubs (ctx, cw);

    return gum_arm_writer_offset (cw);
#else
    return 0;
#endif
  }
}

static void
gum_exec_ctx_write_thumb_prolog_helper (GumExecCtx * ctx,
                                        GumArmWriter * cw)
{
  gum_exec_ctx_write_arm_prolog (ctx, cw, GUM_ARM_PROLOG_ATTACHED);

  gum_arm_writer_put_add_reg_reg_imm (cw, ARM_REG_R0, ARM_REG_LR,
      gum_exec_ctx_arm_frame_literal_size (ctx) | 1);
  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_LR, ARM_REG_R10,
      GUM_FRAME_OFFSET_FROM_CPU_CONTEXT +
      G_STRUCT_OFFSET (GumExecCtxFrame, prolog_lr));
  gum_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_LR, ARM_REG_R10,
      G_STRUCT_OFFSET (GumCpuContext, lr));
  gum_arm_writer_put_bx_reg (cw, ARM_REG_R0);
}

static gsize
gum_exec_ctx_arm_frame_literal_size (GumExecCtx * ctx)
{
#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE
  if (ctx->store->ctx_slot->has_layout)
    return 0;
#endif

  return sizeof (gpointer);
}

static void
gum_exec_ctx_write_thumb_epilog_helper (GumExecCtx * ctx,
                                        GumArmWriter * cw)
{
  gum_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_LR, ARM_REG_R10,
      GUM_FRAME_OFFSET_FROM_CPU_CONTEXT +
      G_STRUCT_OFFSET (GumExecCtxFrame, epilog_return));
  gum_exec_ctx_write_arm_store_app_stack (cw);
  gum_exec_ctx_write_arm_restore_registers (ctx, cw);

  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_PC, ARM_REG_SP,
      G_STRUCT_OFFSET (GumExecCtxFrame, epilog_return));
}

static void
gum_exec_ctx_write_thumb_epilog_and_resume_helper (GumExecCtx * ctx,
                                                   GumArmWriter * cw)
{
  gum_exec_ctx_write_arm_epilog_and_resume (ctx, cw);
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

  gum_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R0, ARM_REG_R10,
      GUM_FRAME_OFFSET_FROM_CPU_CONTEXT +
      G_STRUCT_OFFSET (GumExecCtxFrame, spill_lr));
  gum_thumb_writer_put_str_reg_reg_offset (cw, ARM_REG_R0, ARM_REG_R10,
      G_STRUCT_OFFSET (GumCpuContext, lr));

  gum_exec_ctx_write_thumb_epilog_and_resume (ctx, cw);
}

static gboolean
gum_branch_target_is_alu_write (const GumBranchTarget * target)
{
  switch (target->type)
  {
    case GUM_TARGET_DIRECT_REG_OFFSET:
      return target->value.direct_reg_offset.mode == GUM_ARM_MODE_CURRENT;
    case GUM_TARGET_DIRECT_REG_SHIFT:
    case GUM_TARGET_DIRECT_ALU:
      return TRUE;
    default:
      return FALSE;
  }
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
       * restore its contents.
       */
      if (reg == ARM_REG_R12)
      {
        gum_panic ("Cannot support ADD/SUB reg, reg, reg when target is "
            "ARM_REG_R12");
      }

      gum_arm_writer_put_push_regs (cw, 1, ARM_REG_R12);

      /*
       * Load the second register value from the context into R12 before adding
       * to the original and applying any necessary shift.
       */
      gum_exec_ctx_arm_load_real_register_into (ctx, ARM_REG_R12, value->index,
          gc);

      if (value->subtracted)
      {
        gum_arm_writer_put_mov_reg_reg_shift (cw, ARM_REG_R12, ARM_REG_R12,
            value->shifter, value->shift_value);
        gum_arm_writer_put_sub_reg_reg_reg (cw, reg, reg, ARM_REG_R12);
      }
      else
      {
        gum_arm_writer_put_add_reg_reg_reg_shift (cw, reg, reg, ARM_REG_R12,
            value->shifter, value->shift_value);
      }

      gum_arm_writer_put_pop_regs (cw, 1, ARM_REG_R12);

      break;
    }
    case GUM_TARGET_DIRECT_ALU: /* E.g. 'EOR pc, r1, r2' */
    {
      const GumBranchDirectAlu * value = &target->value.direct_alu;
      const guint field_shifts[] = { 16, 0, 8 };
      const arm_reg candidates[] = {
        ARM_REG_R0, ARM_REG_R1, ARM_REG_R2, ARM_REG_R3, ARM_REG_R12
      };
      arm_reg temps[G_N_ELEMENTS (field_shifts)];
      guint32 insn, opcode;
      GumArmRegInfo ri;
      guint n_temps, i, source;

      n_temps = 0;
      for (i = 0; n_temps != G_N_ELEMENTS (temps); i++)
      {
        if (candidates[i] != reg)
          temps[n_temps++] = candidates[i];
      }

      gum_arm_writer_put_push_regs (cw, 3, temps[0], temps[1], temps[2]);

      gum_arm_writer_put_ldr_reg_reg_offset (cw, temps[0], ARM_REG_R10,
          G_STRUCT_OFFSET (GumCpuContext, cpsr));
      gum_arm_writer_put_mov_cpsr_reg (cw, temps[0]);

      gum_arm_reg_describe (reg, &ri);
      insn = (value->instruction & 0x0fef0fff) | 0xe0000000 | (ri.index << 12);
      opcode = (insn >> 21) & 0xf;

      for (i = 0; i != G_N_ELEMENTS (field_shifts); i++)
      {
        guint shift = field_shifts[i];
        gboolean is_register_field;

        switch (shift)
        {
          case 16:
            is_register_field = opcode != 0xd && opcode != 0xf;
            break;
          case 0:
            is_register_field = (insn & (1 << 25)) == 0;
            break;
          default:
            is_register_field = (insn & ((1 << 25) | (1 << 4))) == (1 << 4);
            break;
        }
        if (!is_register_field)
          continue;

        source = (insn >> shift) & 0xf;
        gum_exec_ctx_arm_load_real_register_into (ctx, temps[i],
            (source == 15) ? ARM_REG_PC : gum_arm_reg_from_index (source), gc);
        gum_arm_reg_describe (temps[i], &ri);
        insn = (insn & ~(0xfU << shift)) | (ri.index << shift);
      }

      gum_arm_writer_put_instruction (cw, insn);

      gum_arm_writer_put_pop_regs (cw, 3, temps[0], temps[1], temps[2]);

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
       * restore its contents.
       */
      if (reg == ARM_REG_R12)
      {
        gum_panic ("Cannot support LDR reg, reg, SHIFT when target is "
            "ARM_REG_R12");
      }

      gum_arm_writer_put_push_regs (cw, 1, ARM_REG_R12);

      /*
       * Load the second register value from the context into R12 before adding
       * to the original and applying any necessary shift.
       */
      gum_exec_ctx_arm_load_real_register_into (ctx, ARM_REG_R12, value->index,
          gc);

      if (value->subtracted)
      {
        gum_arm_writer_put_mov_reg_reg_shift (cw, ARM_REG_R12, ARM_REG_R12,
            value->shifter, value->shift_value);
        gum_arm_writer_put_sub_reg_reg_reg (cw, reg, reg, ARM_REG_R12);
      }
      else
      {
        gum_arm_writer_put_add_reg_reg_reg_shift (cw, reg, reg, ARM_REG_R12,
            value->shifter, value->shift_value);
      }

      gum_arm_writer_put_pop_regs (cw, 1, ARM_REG_R12);

      gum_arm_writer_put_ldr_reg_reg (cw, reg, reg);

      break;
    }
    default:
      g_assert_not_reached ();
  }

  if (gum_branch_target_is_alu_write (target) &&
      (ctx->stalker->cpu_features & GUM_ARM_CODE_ALU_WRITES_INTERWORK) == 0)
  {
    const guint32 r = reg - ARM_REG_R0;

    gum_arm_writer_put_instruction (cw,
        0xe3c00003 | (r << 16) | (r << 12)); /* bic r, r, #3 */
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
      const GumBranchDirectRegShift * value = &target->value.direct_reg_shift;
      arm_reg index_reg;

      g_assert (value->shifter == ARM_SFT_INVALID);

      gum_exec_ctx_thumb_load_real_register_into (ctx, reg, value->base, gc);

      index_reg = (reg != ARM_REG_R0) ? ARM_REG_R0 : ARM_REG_R1;
      gum_thumb_writer_put_push_regs (cw, 1, index_reg);
      gum_exec_ctx_thumb_load_real_register_into (ctx, index_reg, value->index,
          gc);
      gum_thumb_writer_put_add_reg_reg (cw, reg, index_reg);
      gum_thumb_writer_put_pop_regs (cw, 1, index_reg);

      gum_thumb_writer_put_or_reg_reg_imm (cw, reg, reg, 0x1);

      break;
    }
    case GUM_TARGET_INDIRECT_REG_OFFSET:
    {
      const GumBranchIndirectRegOffset * value =
          &target->value.indirect_reg_offset;

      if (value->reg == ARM_REG_PC)
      {
        gum_thumb_writer_put_ldr_reg_address (cw, reg,
            ((GUM_ADDRESS (gc->instruction->start) + 4) &
            ~((GumAddress) (4 - 1))) + value->offset);
        gum_thumb_writer_put_ldr_reg_reg (cw, reg, reg);
        break;
      }

      gum_exec_ctx_thumb_load_real_register_into (ctx, reg, value->reg, gc);

      /*
       * If the target is indirect, then we need to dereference it.
       * E.g. LDR pc, [r3, #4]
       */
      if (value->offset >= 0)
      {
        gum_thumb_writer_put_ldr_reg_reg_offset (cw, reg, reg, value->offset);
      }
      else
      {
        gum_thumb_writer_put_sub_reg_reg_imm (cw, reg, reg, -value->offset);
        gum_thumb_writer_put_ldr_reg_reg (cw, reg, reg);
      }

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

      /* Now we have an offset we can add to the PC. */
      gum_exec_ctx_thumb_load_real_register_into (ctx, reg, ARM_REG_PC, gc);
      gum_thumb_writer_put_add_reg_reg_reg (cw, reg, reg, offset_reg);

      gum_thumb_writer_put_pop_regs (cw, 1, offset_reg);

      break;
    }
    case GUM_TARGET_INDIRECT_REG_SHIFT: /* E.g. 'LDR pc, [r1, r0, lsl #2]' */
    {
      const GumBranchIndirectRegShift * value =
          &target->value.indirect_reg_shift;
      arm_reg index_reg;

      gum_exec_ctx_thumb_load_real_register_into (ctx, reg, value->base, gc);

      index_reg = (reg != ARM_REG_R0) ? ARM_REG_R0 : ARM_REG_R1;
      gum_thumb_writer_put_push_regs (cw, 1, index_reg);
      gum_exec_ctx_thumb_load_real_register_into (ctx, index_reg, value->index,
          gc);
      if (value->shift_value != 0)
      {
        gum_thumb_writer_put_lsl_reg_reg_imm (cw, index_reg, index_reg,
            value->shift_value);
      }
      gum_thumb_writer_put_add_reg_reg (cw, reg, index_reg);
      gum_thumb_writer_put_pop_regs (cw, 1, index_reg);

      gum_thumb_writer_put_ldr_reg_reg (cw, reg, reg);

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

void
_gum_exec_block_write_trampoline (GumExecBlock * block)
{
  GumCodeStoreWriters * writers = &block->store->writers;
  gpointer trampoline = _gum_exec_block_get_trampoline (block);
  guint32 stub = GPOINTER_TO_SIZE (
      gum_exec_block_encode_instruction_pointer (block, trampoline));

  if ((block->flags & GUM_EXEC_BLOCK_THUMB) != 0)
  {
    GumThumbWriter * cw = &writers->thumb_writer;

    gum_thumb_writer_reset (cw, trampoline);

    gum_exec_block_write_thumb_invalidate_stub (block, cw);

#if __ARM_ARCH_ISA_THUMB >= 2
    gum_thumb_writer_put_instruction_wide (cw, 0xf8df, 0xf000);
#else
    gum_thumb_writer_put_arm_veneer_entry (cw);
    gum_thumb_writer_put_arm_instruction (cw,
        0xe51ff004); /* ldr pc, [pc, #-4] */
#endif
    gum_thumb_writer_put_bytes (cw, (guint8 *) &stub, sizeof (stub));

    gum_thumb_writer_flush (cw);
    g_assert (gum_thumb_writer_offset (cw) == GUM_STALKER_TRAMPOLINE_SIZE);
  }
  else
  {
    GumArmWriter * cw = &writers->arm_writer;

    gum_arm_writer_reset (cw, trampoline);

    gum_exec_block_write_arm_invalidate_stub (block, cw);

    while (gum_arm_writer_offset (cw) != GUM_STALKER_TRAMPOLINE_SIZE - 8)
      gum_arm_writer_put_nop (cw);
    gum_arm_writer_put_instruction (cw, 0xe51ff004); /* ldr pc, [pc, #-4] */
    gum_arm_writer_put_bytes (cw, (guint8 *) &stub, sizeof (stub));

    gum_arm_writer_flush (cw);
    g_assert (gum_arm_writer_offset (cw) == GUM_STALKER_TRAMPOLINE_SIZE);
  }
}

static void
gum_exec_block_write_thumb_invalidate_stub (GumExecBlock * block,
                                            GumThumbWriter * cw)
{
#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE
  const GumExecCtxSlot * slot = block->store->ctx_slot;

# if __ARM_ARCH_ISA_THUMB < 2
  if (slot->has_layout && (cw->cpu_features & GUM_CPU_THUMB2) == 0)
  {
    gum_write_thumb_cell_invalidate_stub_in_arm (
        &slot->cells[GUM_EXEC_CTX_CELL].layout, cw, GUM_ADDRESS (
            block->code_slab->invalidators[GUM_INVALIDATOR_THUMB]));
    gum_thumb_writer_put_bytes (cw, (guint8 *) &block, sizeof (GumExecBlock *));
    return;
  }
# endif

  if (slot->has_layout)
  {
    gum_exec_ctx_write_thumb2_load_frame_from_cell (
        &slot->cells[GUM_EXEC_CTX_CELL].layout, cw, ARM_REG_R3);
    gum_thumb_writer_put_instruction_wide (cw, 0xf8c3,
        0xe000 | G_STRUCT_OFFSET (GumExecCtxFrame, spill_lr)); /* str.w lr */
    while (gum_thumb_writer_offset (cw) != GUM_INVALIDATE_STUB_SIZE - 8)
      gum_thumb_writer_put_nop (cw);
    gum_thumb_writer_put_bl_imm (cw, GUM_ADDRESS (
        block->code_slab->invalidators[GUM_INVALIDATOR_THUMB]));
    gum_thumb_writer_put_bytes (cw, (guint8 *) &block, sizeof (GumExecBlock *));
    return;
  }
#endif

  if ((cw->cpu_features & GUM_CPU_THUMB2) == 0)
  {
    gum_exec_block_write_thumb_invalidate_stub_in_arm (block, cw);
    return;
  }

  gum_thumb_writer_put_nop (cw);
  gum_thumb_writer_put_instruction (cw, 0x4b03); /* ldr r3, [pc, #12] */
  gum_thumb_writer_put_str_reg_reg_offset (cw, ARM_REG_LR, ARM_REG_R3,
      G_STRUCT_OFFSET (GumExecCtxFrame, spill_lr));
  gum_thumb_writer_put_bl_imm (cw, GUM_ADDRESS (
      block->code_slab->invalidators[GUM_INVALIDATOR_THUMB]));
  gum_thumb_writer_put_bytes (cw, (guint8 *) &block, sizeof (GumExecBlock *));
  gum_thumb_writer_put_bytes (cw, (guint8 *) &block->store->owner->frame,
      sizeof (gpointer));
  while (gum_thumb_writer_offset (cw) != GUM_INVALIDATE_STUB_SIZE)
    gum_thumb_writer_put_nop (cw);
}

#if __ARM_ARCH_ISA_THUMB < 2

static void
gum_write_thumb_cell_invalidate_stub_in_arm (const GumThreadCellLayout * layout,
                                             GumThumbWriter * cw,
                                             GumAddress invalidator)
{
  GumArmWriter aw;

  g_assert ((cw->pc & 3) == 0);

  gum_thumb_writer_put_instruction (cw, 0x4778); /* bx pc      */
  gum_thumb_writer_put_instruction (cw, 0x46c0); /* mov r8, r8 */

  gum_arm_writer_init (&aw, cw->code);
  aw.pc = cw->pc;
  aw.cpu_features = cw->cpu_features;
  gum_exec_ctx_write_arm_load_frame_from_cell (layout, &aw, ARM_REG_R3);
  gum_arm_writer_put_str_reg_reg_offset (&aw, ARM_REG_LR, ARM_REG_R3,
      G_STRUCT_OFFSET (GumExecCtxFrame, spill_lr));
  while (gum_arm_writer_offset (&aw) + 4 != GUM_INVALIDATE_STUB_SIZE - 8)
    gum_arm_writer_put_nop (&aw);
  gum_arm_writer_put_blx_imm (&aw, invalidator & ~1);
  gum_arm_writer_flush (&aw);
  gum_thumb_writer_skip (cw, gum_arm_writer_offset (&aw));
  gum_arm_writer_clear (&aw);
}

#endif

static void
gum_exec_block_write_thumb_invalidate_stub_in_arm (GumExecBlock * block,
                                                   GumThumbWriter * cw)
{
  GumExecCtxFrame * frame = block->store->owner->frame;
  GumAddress invalidator = GUM_ADDRESS (gum_strip_thumb_bit (
      block->code_slab->invalidators[GUM_INVALIDATOR_THUMB]));
  gssize distance;

  g_assert ((cw->pc & 3) == 0);

  gum_thumb_writer_put_instruction (cw, 0x4778); /* bx pc      */
  gum_thumb_writer_put_instruction (cw, 0x46c0); /* mov r8, r8 */

  gum_thumb_writer_put_arm_instruction (cw,
      0xe59f3008); /* ldr r3, [pc, #8] */
  gum_thumb_writer_put_arm_instruction (cw,
      0xe583e000 | G_STRUCT_OFFSET (GumExecCtxFrame, spill_lr));
  distance = (gssize) (invalidator - (cw->pc + 8));
  gum_thumb_writer_put_arm_instruction (cw,
      0xfa000000 | (((distance >> 1) & 1) << 24) |
      ((distance >> 2) & 0xffffff));
  gum_thumb_writer_put_bytes (cw, (guint8 *) &block, sizeof (GumExecBlock *));
  gum_thumb_writer_put_bytes (cw, (guint8 *) &frame, sizeof (gpointer));
  while (gum_thumb_writer_offset (cw) != GUM_INVALIDATE_STUB_SIZE)
    gum_thumb_writer_put_nop (cw);
}

static void
gum_exec_block_write_arm_invalidate_stub (GumExecBlock * block,
                                          GumArmWriter * cw)
{
  gpointer invalidator =
      block->code_slab->invalidators[GUM_INVALIDATOR_ARM];
#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE
  const GumExecCtxSlot * slot = block->store->ctx_slot;

  if (slot->has_layout)
  {
    gum_exec_ctx_write_arm_load_frame_from_cell (
        &slot->cells[GUM_EXEC_CTX_CELL].layout, cw, ARM_REG_R3);
    gum_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_LR, ARM_REG_R3,
        G_STRUCT_OFFSET (GumExecCtxFrame, spill_lr));
    while (gum_arm_writer_offset (cw) != GUM_INVALIDATE_STUB_SIZE - 8)
      gum_arm_writer_put_nop (cw);
    gum_arm_writer_put_bl_imm (cw, GUM_ADDRESS (invalidator));
    gum_arm_writer_put_bytes (cw, (guint8 *) &block, sizeof (GumExecBlock *));
    return;
  }
#endif

  gum_arm_writer_put_instruction (cw, 0xe59f3008);
  gum_arm_writer_put_instruction (cw,
      0xe583e000 | G_STRUCT_OFFSET (GumExecCtxFrame, spill_lr));
  gum_arm_writer_put_bl_imm (cw, GUM_ADDRESS (invalidator));
  gum_arm_writer_put_bytes (cw, (guint8 *) &block, sizeof (GumExecBlock *));
  gum_arm_writer_put_bytes (cw, (guint8 *) &block->store->owner->frame,
      sizeof (gpointer));
  while (gum_arm_writer_offset (cw) != GUM_INVALIDATE_STUB_SIZE)
    gum_arm_writer_put_nop (cw);
}

void
_gum_exec_block_route_entry (GumExecBlock * block,
                             gconstpointer target,
                             GumFieldWriteMode mode,
                             GumCodeWriteBatch * batch)
{
  GumCodeStore * store = block->store;
  GumSlab * slab = &block->code_slab->slab;
  guint32 * veneer_literal = (guint32 *) block->code_start - 1;
  guint32 * patch_point = _gum_exec_block_get_patch_point (block);
  guint32 current_word = GUINT32_FROM_LE (*patch_point);
  guint32 entry_word;

  if ((block->flags & GUM_EXEC_BLOCK_THUMB) != 0)
  {
    entry_word = (current_word & 0xffff0000) | ((target != NULL)
        ? GUM_THUMB_ENTRY_TO_VENEER
        : gum_exec_block_compute_thumb_resting_entry (block,
            current_word & 0xffff));
  }
  else
  {
    entry_word = (target != NULL)
        ? GUM_ARM_ENTRY_TO_VENEER
        : gum_exec_block_compute_arm_resting_entry (block, current_word);
  }

  if (target != NULL)
  {
    _gum_code_store_update_field (store, slab, veneer_literal,
        GPOINTER_TO_SIZE (gum_exec_block_encode_instruction_pointer (block,
          (gpointer) target)), mode, batch);
  }
  _gum_code_store_update_field (store, slab, patch_point,
      GUINT32_TO_LE (entry_word), mode, batch);
}

static guint32
gum_exec_block_compute_arm_fresh_entry (GumExecBlock * block)
{
  return _gum_code_store_is_shareable (block->store)
      ? GUM_ARM_ENTRY_HINT_NOP
      : GUM_ARM_ENTRY_NOP;
}

static guint16
gum_exec_block_compute_thumb_fresh_entry (GumExecBlock * block)
{
  if (!_gum_code_store_is_shareable (block->store))
    return GUM_THUMB_ENTRY_NOP;

  return ((block->store->stalker->cpu_features & GUM_CPU_THUMB2) != 0)
      ? GUM_THUMB_ENTRY_HINT_NOP
      : GUM_THUMB_ENTRY_TO_BODY;
}

static guint32
gum_exec_block_compute_arm_resting_entry (GumExecBlock * block,
                                          guint32 current)
{
  guint32 fresh = gum_exec_block_compute_arm_fresh_entry (block);

  return (_gum_code_store_is_shareable (block->store) && current != fresh)
      ? GUM_ARM_ENTRY_TO_BODY
      : fresh;
}

static guint16
gum_exec_block_compute_thumb_resting_entry (GumExecBlock * block,
                                            guint16 current)
{
  guint16 fresh = gum_exec_block_compute_thumb_fresh_entry (block);

  return (_gum_code_store_is_shareable (block->store) && current != fresh)
      ? GUM_THUMB_ENTRY_TO_BODY
      : fresh;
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

guint32
_gum_stalker_encode_jump (GumAddress field,
                          GumAddress target)
{
  return (guint32) target;
}

gboolean
_gum_stalker_can_jump (GumAddress field,
                       GumAddress target)
{
  return TRUE;
}

gsize
_gum_exec_ctx_put_far_link_stub (GumExecCtx * ctx,
                                 GumCodeSlab * code_slab,
                                 gpointer code,
                                 gpointer target)
{
  GumArmWriter * cw = &ctx->store->writers.arm_writer;

  gum_arm_writer_reset (cw, code);

  gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_PC, GUM_ADDRESS (target));
  gum_arm_writer_flush (cw);

  return gum_arm_writer_offset (cw);
}

GumAddress
_gum_stalker_decode_code_address (GumAddress address,
                                  GumExecBlockFlags * mode)
{
  *mode = ((address & 1) != 0) ? GUM_EXEC_BLOCK_THUMB : 0;

  return address & ~GUM_ADDRESS (1);
}

GumAddress
_gum_stalker_encode_code_address (GumAddress address,
                                  GumExecBlockFlags mode)
{
  return ((mode & GUM_EXEC_BLOCK_THUMB) != 0) ? address | 1 : address;
}

void
_gum_stalker_enumerate_current_cache_spans (GumFoundStalkerCacheSpanFunc func,
                                            gpointer user_data)
{
  _gum_code_store_enumerate_image_spans (gum_stalker_get_exec_ctx ()->store,
      func, user_data);
}

gboolean
_gum_stalker_has_call_probes_at (GumStalker * self,
                                 gconstpointer address)
{
  gboolean has_probes;

  if (!self->any_probes_attached)
    return FALSE;

  gum_spinlock_acquire (&self->probe_lock);
  has_probes = g_hash_table_contains (self->probe_array_by_address, address);
  gum_spinlock_release (&self->probe_lock);

  return has_probes;
}

guint
_gum_stalker_measure_fixup_form (GumCachedFixupForm form)
{
  return 0;
}

gboolean
_gum_stalker_apply_fixup_form (GumCachedFixupForm form,
                               guint8 * field,
                               GumAddress field_address,
                               GumAddress target)
{
  return FALSE;
}

GumAddress
_gum_stalker_decode_jump (guint32 value,
                          GumAddress field)
{
  return value;
}

gboolean
_gum_exec_block_enters_through (GumExecBlock * block,
                                gconstpointer target)
{
  const guint32 * patch_point = _gum_exec_block_get_patch_point (block);
  const guint32 * veneer_literal = (const guint32 *) block->code_start - 1;
  guint32 entry_word;

  if ((block->flags & GUM_EXEC_BLOCK_THUMB) != 0)
  {
    entry_word = (GUINT32_FROM_LE (*patch_point) & 0xffff0000) |
        GUM_THUMB_ENTRY_TO_VENEER;
  }
  else
  {
    entry_word = GUM_ARM_ENTRY_TO_VENEER;
  }

  return GUINT32_FROM_LE (*patch_point) == entry_word &&
      *veneer_literal == GPOINTER_TO_SIZE (
        gum_exec_block_encode_instruction_pointer (block, (gpointer) target));
}

void
_gum_exec_ctx_restore_blocks (GumExecCtx * ctx,
                              const GumStalkerCachedBlock * available_blocks,
                              guint n_blocks,
                              const GumStalkerCachedBlock * requested_block,
                              GumStalkerRestoreResult * results)
{
  GumStalkerTransformer * transformer = ctx->store->key.transformer;
  GumStalkerTransformerInterface * iface;

  iface = GUM_STALKER_TRANSFORMER_GET_IFACE (transformer);
  if (iface->restore_blocks == NULL || n_blocks == 0)
    return;

  ctx->pending_calls++;
  iface->restore_blocks (transformer, available_blocks, n_blocks,
      requested_block, results);
  ctx->pending_calls--;
}

GumCpuFeatures
_gum_stalker_query_code_features (GumStalker * self)
{
  return self->cpu_features & (GUM_CPU_VFP2 | GUM_CPU_VFP3 | GUM_CPU_VFPD32 |
      GUM_CPU_THUMB2 | GUM_ARM_CODE_ALU_WRITES_INTERWORK);
}

GumAddress
_gum_stalker_get_recompile_impl (void)
{
  return GUM_ADDRESS (gum_exec_ctx_recompile_and_switch_block);
}

gboolean
_gum_exec_ctx_may_link_image (GumExecCtx * ctx)
{
  return (ctx->store->key.sink_mask & GUM_COMPILE) == 0 &&
      !gum_exec_ctx_consults_switch_callback (ctx);
}

void
_gum_cache_image_write_templates (const GumCacheRecipe * recipe,
                                  GumCacheImageTemplates * templates)
{
  gum_cache_image_write_helpers (recipe, templates);
  gum_cache_image_write_trampolines (recipe, templates);

  templates->far_link_stub_size = sizeof (gum_cache_image_far_link_stub);
  templates->late_link_stub_size = sizeof (gum_cache_image_late_link_stub);
}

static void
gum_cache_image_write_helpers (const GumCacheRecipe * recipe,
                               GumCacheImageTemplates * templates)
{
  GumMetalArray * code = &templates->helpers_code;
  GumStalker * stalker;
  GumExecCtxSlot * slot;
  GumCodeStore * store;
  GumExecCtx * ctx;
  GumMetalArray references;
  GumArmWriter cw;
  GumArmReference * literal;
  guint i;

  stalker = gum_internal_calloc (1, sizeof (GumStalker));
  stalker->cpu_features = recipe->code_features;

  slot = gum_internal_calloc (1, sizeof (GumExecCtxSlot));
  slot->n_cells = recipe->n_exec_ctx_cells;
  slot->has_layout = TRUE;
  for (i = 0; i != recipe->n_exec_ctx_cells; i++)
    slot->cells[i].layout = recipe->exec_ctx_cells[i];

  store = gum_internal_calloc (1, sizeof (GumCodeStore));
  store->stalker = stalker;
  store->ctx_slot = slot;

  ctx = gum_internal_calloc (1, sizeof (GumExecCtx));
  ctx->stalker = stalker;
  ctx->store = store;

  gum_metal_array_ensure_capacity (code, 2 * GUM_CACHE_IMAGE_PAGE_SIZE);
  memset (code->data, 0, 2 * GUM_CACHE_IMAGE_PAGE_SIZE);

  gum_metal_array_init (&references, sizeof (GumArmReference));

  gum_arm_writer_init (&cw, code->data);
  cw.pc = 0;
  cw.cpu_features = recipe->code_features | GUM_CPU_THUMB_INTERWORK;
  cw.call_addressing = GUM_ARM_ADDRESSING_ABSOLUTE;
  cw.reference_log = &references;

  templates->helpers[GUM_HELPER_THUMB_PROLOG] = gum_arm_writer_offset (&cw);
  templates->helpers[GUM_HELPER_THUMB_EPILOG] = gum_arm_writer_offset (&cw);
  templates->helpers[GUM_HELPER_THUMB_EPILOG_AND_RESUME] =
      gum_arm_writer_offset (&cw);
  if ((recipe->code_features & GUM_CPU_THUMB2) == 0)
  {
    templates->helpers[GUM_HELPER_THUMB_PROLOG] = gum_arm_writer_offset (&cw);
    gum_exec_ctx_write_thumb_prolog_helper (ctx, &cw);

    templates->helpers[GUM_HELPER_THUMB_EPILOG] = gum_arm_writer_offset (&cw);
    gum_exec_ctx_write_thumb_epilog_helper (ctx, &cw);

    templates->helpers[GUM_HELPER_THUMB_EPILOG_AND_RESUME] =
        gum_arm_writer_offset (&cw);
    gum_exec_ctx_write_thumb_epilog_and_resume_helper (ctx, &cw);

    gum_arm_writer_flush (&cw);
  }

  templates->helpers[GUM_HELPER_ARM_INVALIDATOR] = gum_arm_writer_offset (&cw);
  gum_cache_image_write_invalidator (ctx, &cw);

  templates->helpers[GUM_HELPER_THUMB_INVALIDATOR] =
      gum_arm_writer_offset (&cw);
  gum_arm_writer_put_instruction (&cw, 0x46c04778); /* bx pc; mov r8, r8 */
  gum_arm_writer_put_b_imm (&cw,
      templates->helpers[GUM_HELPER_ARM_INVALIDATOR]);
  gum_arm_writer_flush (&cw);

  templates->helpers[GUM_HELPER_KUSER_STUBS] = gum_arm_writer_offset (&cw);

  templates->helpers_literals = GUM_CACHE_IMAGE_PAGE_SIZE;
  literal = gum_metal_array_append (&references);
  literal->kind = GUM_ARM_REFERENCE_ADDRESS_LITERAL;
  literal->pc = GUM_CACHE_IMAGE_PAGE_SIZE;
  literal->target = _gum_stalker_get_recompile_impl ();
  code->length = GUM_CACHE_IMAGE_PAGE_SIZE + sizeof (guint32);

  gum_append_code_references (&templates->helper_references, &references, 0);

  cw.reference_log = NULL;
  gum_arm_writer_clear (&cw);
  gum_metal_array_free (&references);

  gum_internal_free (ctx);
  gum_internal_free (store);
  gum_internal_free (slot);
  gum_internal_free (stalker);
}

static void
gum_cache_image_write_invalidator (GumExecCtx * ctx,
                                   GumArmWriter * cw)
{
  guint32 distance;

  gum_exec_ctx_write_arm_prolog (ctx, cw, GUM_ARM_PROLOG_ATTACHED);

  gum_exec_ctx_write_arm_load_ctx (cw, ARM_REG_R0);
  gum_arm_writer_put_instruction (cw, 0xe3ce1001); /* bic r1, lr, #1    */
  gum_arm_writer_put_instruction (cw, 0xe5912000); /* ldr r2, [r1]      */
  gum_arm_writer_put_instruction (cw, 0xe0811002); /* add r1, r1, r2    */
  distance = GUM_CACHE_IMAGE_PAGE_SIZE - (cw->pc + 8);
  gum_arm_writer_put_instruction (cw,
      0xe28fca00 | (distance >> 12));              /* add ip, pc, #hi   */
  gum_arm_writer_put_instruction (cw, 0xe1a0e00f); /* mov lr, pc        */
  gum_arm_writer_put_instruction (cw,
      0xe59cf000 | (distance & 0xfff));            /* ldr pc, [ip, #lo] */

  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R0, ARM_REG_R10,
      GUM_FRAME_OFFSET_FROM_CPU_CONTEXT +
      G_STRUCT_OFFSET (GumExecCtxFrame, spill_lr));
  gum_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_R0, ARM_REG_R10,
      G_STRUCT_OFFSET (GumCpuContext, lr));

  gum_exec_ctx_write_arm_epilog_and_resume (ctx, cw);
}

static void
gum_cache_image_write_trampolines (const GumCacheRecipe * recipe,
                                   GumCacheImageTemplates * templates)
{
  const GumThreadCellLayout * layout =
      &recipe->exec_ctx_cells[GUM_EXEC_CTX_CELL];
  GumCacheImageStubTemplates * stubs = &templates->stubs;
  GumArmWriter aw;
  GumThumbWriter tw;

  gum_arm_writer_init (&aw, stubs->arm_trampoline);
  aw.pc = 0;
  aw.cpu_features = recipe->code_features;
  gum_exec_ctx_write_arm_load_frame_from_cell (layout, &aw, ARM_REG_R3);
  gum_arm_writer_put_str_reg_reg_offset (&aw, ARM_REG_LR, ARM_REG_R3,
      G_STRUCT_OFFSET (GumExecCtxFrame, spill_lr));
  while (gum_arm_writer_offset (&aw) != GUM_STALKER_TRAMPOLINE_SIZE - 8)
    gum_arm_writer_put_nop (&aw);
  gum_arm_writer_put_instruction (&aw, 0xe51ff004); /* ldr pc, [pc, #-4] */
  gum_arm_writer_put_instruction (&aw, 0);
  gum_arm_writer_flush (&aw);
  g_assert (gum_arm_writer_offset (&aw) == GUM_STALKER_TRAMPOLINE_SIZE);
  gum_arm_writer_clear (&aw);

  gum_thumb_writer_init (&tw, stubs->thumb_trampoline);
  tw.pc = 0;
  tw.cpu_features = recipe->code_features;
#if __ARM_ARCH_ISA_THUMB >= 2
  stubs->thumb_stub_state = GUM_THUMB_STUB_IN_THUMB;
  gum_exec_ctx_write_thumb2_load_frame_from_cell (layout, &tw, ARM_REG_R3);
  gum_thumb_writer_put_instruction_wide (&tw, 0xf8c3,
      0xe000 | G_STRUCT_OFFSET (GumExecCtxFrame, spill_lr)); /* str.w lr */
#else
  if ((recipe->code_features & GUM_CPU_THUMB2) == 0)
  {
    stubs->thumb_stub_state = GUM_THUMB_STUB_IN_ARM;
    gum_write_thumb_cell_invalidate_stub_in_arm (layout, &tw, 0);
    gum_thumb_writer_put_instruction_wide (&tw, 0, 0);
  }
  else
  {
    stubs->thumb_stub_state = GUM_THUMB_STUB_IN_THUMB;
    gum_exec_ctx_write_thumb2_load_frame_from_cell (layout, &tw, ARM_REG_R3);
    gum_thumb_writer_put_instruction_wide (&tw, 0xf8c3,
        0xe000 | G_STRUCT_OFFSET (GumExecCtxFrame, spill_lr)); /* str.w lr */
  }
#endif
#if __ARM_ARCH_ISA_THUMB >= 2
  while (gum_thumb_writer_offset (&tw) != GUM_STALKER_TRAMPOLINE_SIZE - 8)
    gum_thumb_writer_put_nop (&tw);
  gum_thumb_writer_put_instruction_wide (&tw, 0xf8df, 0xf000); /* ldr pc */
#else
  while (gum_thumb_writer_offset (&tw) != GUM_INVALIDATE_STUB_SIZE)
    gum_thumb_writer_put_nop (&tw);
  gum_thumb_writer_put_arm_veneer_entry (&tw);
  gum_thumb_writer_put_arm_instruction (&tw,
      0xe51ff004); /* ldr pc, [pc, #-4] */
#endif
  gum_thumb_writer_put_instruction_wide (&tw, 0, 0);
  gum_thumb_writer_flush (&tw);
  g_assert (gum_thumb_writer_offset (&tw) == GUM_STALKER_TRAMPOLINE_SIZE);
  gum_thumb_writer_clear (&tw);
}

void
_gum_cache_image_put_late_link_stub (const GumCacheImageTemplates * self,
                                     guint8 * code,
                                     GumAddress pc,
                                     GumAddress cell,
                                     GumAddress miss_target)
{
  memcpy (code, gum_cache_image_late_link_stub,
      sizeof (gum_cache_image_late_link_stub));

  gum_put_pc_relative_word (code, pc, 24, 12, cell);
  gum_put_pc_relative_word (code, pc, 56, 40, cell);
  gum_put_pc_relative_word (code, pc, 60, 56, miss_target);
}

void
_gum_cache_image_put_far_link_stub (const GumCacheImageTemplates * self,
                                    guint8 * code,
                                    GumAddress pc,
                                    GumAddress literal,
                                    GumExecBlockFlags mode)
{
  memcpy (code, gum_cache_image_far_link_stub,
      sizeof (gum_cache_image_far_link_stub));

  if ((mode & GUM_EXEC_BLOCK_THUMB) != 0)
  {
    const guint32 orr = GUINT32_TO_LE (0xe3833001); /* orr r3, r3, #1 */

    memcpy (code + 16, &orr, sizeof (orr));
  }

  gum_put_pc_relative_word (code, pc, 24, 12, literal);
}

gboolean
_gum_cache_image_put_trampoline (const GumCacheImageTemplates * self,
                                 guint8 * code,
                                 GumAddress pc,
                                 GumAddress literal,
                                 GumAddress helpers,
                                 GumExecBlockFlags mode)
{
  const GumCacheImageStubTemplates * stubs = &self->stubs;
  const gsize call = GUM_INVALIDATE_STUB_SIZE - 8;
  guint8 trampoline[GUM_STALKER_TRAMPOLINE_SIZE];
  guint32 bl;

  if ((mode & GUM_EXEC_BLOCK_THUMB) != 0 &&
      stubs->thumb_stub_state == GUM_THUMB_STUB_IN_ARM)
  {
    memcpy (trampoline, stubs->thumb_trampoline, sizeof (trampoline));
    if (!gum_encode_arm_blx (&bl, pc + call,
        helpers + self->helpers[GUM_HELPER_THUMB_INVALIDATOR]))
    {
      return FALSE;
    }
  }
  else if ((mode & GUM_EXEC_BLOCK_THUMB) != 0)
  {
    memcpy (trampoline, stubs->thumb_trampoline, sizeof (trampoline));
    if (!gum_encode_thumb_bl (&bl, pc + call,
        helpers + self->helpers[GUM_HELPER_THUMB_INVALIDATOR]))
    {
      return FALSE;
    }
  }
  else
  {
    memcpy (trampoline, stubs->arm_trampoline, sizeof (trampoline));
    if (!gum_encode_arm_bl (&bl, pc + call,
        helpers + self->helpers[GUM_HELPER_ARM_INVALIDATOR]))
    {
      return FALSE;
    }
  }
  memcpy (trampoline + call, &bl, sizeof (bl));
  gum_put_pc_relative_word (trampoline, pc, call + 4, call + 4, literal);

  memcpy (code, trampoline, sizeof (trampoline));

  return TRUE;
}

static gboolean
gum_encode_arm_bl (guint32 * insn,
                   GumAddress pc,
                   GumAddress target)
{
  const gint64 distance = (gint64) target - (gint64) (pc + 8);

  if (!GUM_IS_WITHIN_INT26_RANGE (distance))
    return FALSE;

  *insn = GUINT32_TO_LE (0xeb000000 | ((distance >> 2) & 0x00ffffff));

  return TRUE;
}

static gboolean
gum_encode_arm_blx (guint32 * insn,
                    GumAddress pc,
                    GumAddress target)
{
  const gint64 distance = (gint64) target - (gint64) (pc + 8);

  if (!GUM_IS_WITHIN_INT26_RANGE (distance))
    return FALSE;

  *insn = GUINT32_TO_LE (0xfa000000 | (((distance >> 1) & 1) << 24) |
      ((distance >> 2) & 0x00ffffff));

  return TRUE;
}

static gboolean
gum_encode_thumb_bl (guint32 * insn,
                     GumAddress pc,
                     GumAddress target)
{
  const gint64 distance = (gint64) target - (gint64) (pc + 4);
  guint32 s, j1, j2, imm10, imm11;
  guint16 halves[2];

  if (!GUM_IS_WITHIN_INT24_RANGE (distance / 2))
    return FALSE;

  s = (distance >> 24) & 1;
  j1 = (~(distance >> 23) ^ s) & 1;
  j2 = (~(distance >> 22) ^ s) & 1;
  imm10 = (distance >> 12) & 0x3ff;
  imm11 = (distance >> 1) & 0x7ff;

  halves[0] = GUINT16_TO_LE (0xf000 | (s << 10) | imm10);
  halves[1] = GUINT16_TO_LE (0xd000 | (j1 << 13) | (j2 << 11) | imm11);
  memcpy (insn, halves, sizeof (halves));

  return TRUE;
}

static void
gum_put_pc_relative_word (guint8 * code,
                          GumAddress pc,
                          gsize offset,
                          gsize base,
                          GumAddress target)
{
  const guint32 word = target - (pc + base);

  memcpy (code + offset, &word, sizeof (word));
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

  if (!gum_exec_ctx_query_link_target (ctx, block, from_insn, &target))
    return;

  if (!_gum_code_store_link (ctx->store, ctx, from, code_offset,
        gum_exec_block_encode_instruction_pointer (block, target)))
  {
    return;
  }

  if (ctx->observer)
  {
    GumBackpatch p;

    p.type = GUM_BACKPATCH_ARM;
    p.to = gum_exec_block_encode_instruction_pointer (block,
        block->real_start);
    p.from = gum_exec_block_encode_instruction_pointer (from,
        from->real_start);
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

  if (!gum_exec_ctx_query_link_target (ctx, block, from_insn, &target))
    return;

  if (!_gum_code_store_link (ctx->store, ctx, from, code_offset,
        gum_exec_block_encode_instruction_pointer (block, target)))
  {
    return;
  }

  if (ctx->observer)
  {
    GumBackpatch p;

    p.type = GUM_BACKPATCH_THUMB;
    p.to = gum_exec_block_encode_instruction_pointer (block,
        block->real_start);
    p.from = gum_exec_block_encode_instruction_pointer (from,
        from->real_start);
    p.from_insn = from_insn;
    p.code_offset = code_offset;
    p.opened_prolog = GUM_PROLOG_CLOSED;

    gum_stalker_observer_notify_backpatch (ctx->observer, &p, sizeof (p));
  }
}

static gboolean
gum_exec_ctx_query_link_target (GumExecCtx * ctx,
                                GumExecBlock * block,
                                gpointer from_insn,
                                gpointer * target)
{
  *target = block->code_start;
  gum_exec_ctx_query_block_switch_callback (ctx, block, block->real_start,
      from_insn, target);

  return *target == block->code_start ||
      !_gum_code_store_is_shareable (ctx->store);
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

  if (gum_exec_block_can_look_up_branch (block, target, writeback, gc))
  {
    gum_exec_block_write_arm_jmp_lookup (block, target, writeback, gc);
    return;
  }

  link_offset = gum_exec_block_write_arm_exit (block, gc);

  gc->arm_writer = gc->arm_slow_writer;

  gum_exec_block_arm_open_prolog (block, gc);

  gum_exec_block_write_arm_handle_excluded (block, target, FALSE, gc);
  gum_exec_block_write_arm_handle_kuser_helper (block, target, gc);
  gum_exec_block_write_arm_call_switch_block (block, target,
      gum_select_entry_gate (target, GUM_ENTRYGATE (jmp_imm),
      GUM_ENTRYGATE (jmp_reg)), gc);
  gum_exec_block_write_arm_pop_stack_frame (block, target, gc);

  if (ec->stalker->trust_threshold >= 0 &&
      target->type == GUM_TARGET_DIRECT_ADDRESS)
  {
    gum_exec_block_write_arm_backpatch_call (block, link_offset,
        target->value.direct_address.address, gc);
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

  if (cc == ARM_CC_AL && cc_reg == ARM_REG_INVALID &&
      gum_exec_block_can_look_up_branch (block, target, writeback, gc))
  {
    gum_exec_block_write_thumb_jmp_lookup (block, target, writeback, gc);
    gum_thumb_relocator_skip_one (gc->thumb_relocator);
    return;
  }

  gum_exec_block_write_thumb_handle_not_taken (block, cc, cc_reg, gc);

  link_offset = gum_exec_block_write_thumb_exit (block, gc);

  gc->thumb_writer = gc->thumb_slow_writer;

  gum_exec_block_thumb_open_prolog (block, gc);

  gum_exec_block_write_thumb_handle_excluded (block, target, FALSE, gc);
  gum_exec_block_write_thumb_handle_kuser_helper (block, target, gc);

  gum_exec_block_write_thumb_call_switch_block (block, target,
      gum_select_entry_gate (target, GUM_ENTRYGATE (jmp_imm),
      GUM_ENTRYGATE (jmp_reg)), gc);
  gum_exec_block_write_thumb_pop_stack_frame (block, target, gc);

  if (ec->stalker->trust_threshold >= 0 &&
      target->type == GUM_TARGET_DIRECT_ADDRESS)
  {
    gum_exec_block_write_thumb_backpatch_call (block, link_offset,
        target->value.direct_address.address, gc);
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

static gboolean
gum_exec_block_can_look_up_branch (GumExecBlock * block,
                                   const GumBranchTarget * target,
                                   const GumWriteback * writeback,
                                   GumGeneratorContext * gc)
{
  gboolean thumb, thumb1;

  if (gc->ctx->stalker->trust_threshold < 0)
    return FALSE;

  if (writeback->target == ARM_REG_SP || gum_is_scratch_reg (writeback->target))
    return FALSE;

  thumb = (block->flags & GUM_EXEC_BLOCK_THUMB) != 0;
  thumb1 = thumb && (gc->thumb_writer->cpu_features & GUM_CPU_THUMB2) == 0;

  switch (target->type)
  {
    case GUM_TARGET_DIRECT_REG_OFFSET:
    {
      const GumBranchDirectRegOffset * value = &target->value.direct_reg_offset;

      if (value->reg == ARM_REG_PC)
        return FALSE;

      return value->offset == 0 ||
          (!thumb && ABS (value->offset) <= G_MAXUINT8);
    }
    case GUM_TARGET_DIRECT_REG_SHIFT:
    {
      const GumBranchDirectRegShift * value = &target->value.direct_reg_shift;

      if (value->subtracted || value->index == ARM_REG_PC)
        return FALSE;

      if (thumb)
        return value->base == ARM_REG_PC && value->shifter == ARM_SFT_INVALID;

      return TRUE;
    }
    case GUM_TARGET_INDIRECT_REG_OFFSET:
      return !thumb1;
    case GUM_TARGET_INDIRECT_REG_SHIFT:
    {
      const GumBranchIndirectRegShift * value =
          &target->value.indirect_reg_shift;

      if (thumb1 || value->subtracted || value->index == ARM_REG_PC)
        return FALSE;

      if (thumb)
        return value->base != ARM_REG_PC;

      return value->shifter <= ARM_SFT_ROR;
    }
    case GUM_TARGET_INDIRECT_PCREL_TABLE:
      return !thumb1 &&
          target->value.indirect_pcrel_table.index != ARM_REG_PC;
    default:
      return FALSE;
  }
}

static void
gum_exec_block_write_arm_jmp_lookup (GumExecBlock * block,
                                     const GumBranchTarget * target,
                                     const GumWriteback * writeback,
                                     GumGeneratorContext * gc)
{
  GumExecCtx * ec = gc->ctx;
  GumArmWriter * cw = gc->arm_writer;
  GumBranchTarget slow_target;

  gum_exec_block_write_arm_jmp_events (block, target, gc);

  gum_exec_block_write_arm_branch_key (target,
      GUM_ADDRESS (gc->instruction->start) + 8,
      gum_exec_block_branch_key_form (block, target, gc), cw);
  gum_exec_block_write_arm_writeback (writeback, cw);
  gum_exec_ctx_write_arm_load_frame (ec, cw, ARM_REG_R11);
  gum_exec_block_write_arm_ic_lookup (block, GUM_IC_FALLBACK_JUMP_TARGETS,
      cw);
  gum_exec_block_write_arm_ic_miss (cw);
  gum_exec_block_write_arm_link_site (block, gc);

  gc->arm_writer = gc->arm_slow_writer;
  gc->arm_relocator->output = gc->arm_slow_writer;

  gum_branch_target_skip_writeback (target, writeback, &slow_target);

  gum_exec_block_arm_open_prolog (block, gc);

  gum_exec_block_write_arm_handle_excluded (block, &slow_target, FALSE, gc);
  gum_exec_block_write_arm_handle_kuser_helper (block, &slow_target, gc);
  gum_exec_block_write_arm_call_switch_block (block, &slow_target,
      GUM_ENTRYGATE (jmp_reg), gc);
  gum_exec_block_write_arm_backpatch_inline_cache (block,
      GUM_IC_FALLBACK_JUMP_TARGETS, gc);

  gum_exec_block_arm_close_prolog_and_resume (block, gc);

  gc->arm_writer = cw;
  gc->arm_relocator->output = cw;
}

static void
gum_exec_block_write_thumb_jmp_lookup (GumExecBlock * block,
                                       const GumBranchTarget * target,
                                       const GumWriteback * writeback,
                                       GumGeneratorContext * gc)
{
  GumExecCtx * ec = gc->ctx;
  GumThumbWriter * cw = gc->thumb_writer;
  const GumAddress pc = GUM_ADDRESS (gc->instruction->start) + 4;
  GumLookupKeyForm key_form;
  GumBranchTarget slow_target;

  gum_exec_block_write_thumb_jmp_events (block, target, gc);

  key_form = gum_exec_block_branch_key_form (block, target, gc);

  if ((cw->cpu_features & GUM_CPU_THUMB2) != 0)
  {
    gum_exec_block_write_thumb_branch_key (target, pc, key_form, cw);
    gum_exec_block_write_thumb_writeback (writeback, cw);
    gum_exec_ctx_write_thumb_load_frame (ec, cw, ARM_REG_R11);
    gum_exec_block_write_thumb_ic_lookup (block,
        GUM_IC_FALLBACK_JUMP_TARGETS, cw);
    gum_exec_block_write_thumb_ic_miss (cw);
    gum_exec_block_write_thumb_link_site (block, gc);
  }
  else
  {
    GumArmWriter aw;

    gum_exec_block_begin_thumb1_lookup (cw, &aw);
    gum_exec_block_write_arm_branch_key (target, pc, key_form, &aw);
    gum_exec_block_write_arm_writeback (writeback, &aw);
    gum_exec_ctx_write_arm_load_frame (ec, &aw, ARM_REG_R11);
    gum_exec_block_write_arm_ic_lookup (block, GUM_IC_FALLBACK_JUMP_TARGETS,
        &aw);
    gum_exec_block_write_arm_ic_miss (&aw);
    gum_exec_block_end_thumb1_lookup (&aw, gc);
  }

  gc->thumb_writer = gc->thumb_slow_writer;
  gc->thumb_relocator->output = gc->thumb_slow_writer;

  gum_branch_target_skip_writeback (target, writeback, &slow_target);

  gum_exec_block_thumb_open_prolog (block, gc);

  gum_exec_block_write_thumb_handle_excluded (block, &slow_target, FALSE, gc);
  gum_exec_block_write_thumb_handle_kuser_helper (block, &slow_target, gc);
  gum_exec_block_write_thumb_call_switch_block (block, &slow_target,
      GUM_ENTRYGATE (jmp_reg), gc);
  gum_exec_block_write_thumb_backpatch_inline_cache (block,
      GUM_IC_FALLBACK_JUMP_TARGETS, gc);

  gum_exec_block_thumb_close_prolog_and_resume (block, gc);

  gc->thumb_writer = cw;
  gc->thumb_relocator->output = cw;
}

static void
gum_branch_target_skip_writeback (const GumBranchTarget * target,
                                  const GumWriteback * writeback,
                                  GumBranchTarget * skipped)
{
  *skipped = *target;

  if (writeback->target != ARM_REG_INVALID)
    skipped->value.indirect_reg_offset.offset -= writeback->offset;
}

static void
gum_exec_block_write_arm_jmp_events (GumExecBlock * block,
                                     const GumBranchTarget * target,
                                     GumGeneratorContext * gc)
{
  GumExecCtx * ec = gc->ctx;
  gboolean emits_exec_event;

  emits_exec_event = (ec->sink_mask & GUM_EXEC) != 0 &&
      (block->flags & GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS) == 0;

  if (!emits_exec_event && !gum_exec_ctx_tracks_depth (ec))
  {
    gum_generator_context_release_borrowed_regs (block, gc);
    return;
  }

  gum_exec_block_arm_open_prolog (block, gc);

  if (emits_exec_event)
    gum_exec_block_write_arm_exec_event_code (block, gc);

  gum_exec_block_write_arm_pop_stack_frame (block, target, gc);

  gum_exec_block_arm_close_prolog (block, gc);
}

static void
gum_exec_block_write_thumb_jmp_events (GumExecBlock * block,
                                       const GumBranchTarget * target,
                                       GumGeneratorContext * gc)
{
  GumExecCtx * ec = gc->ctx;
  gboolean emits_exec_event;

  emits_exec_event = (ec->sink_mask & GUM_EXEC) != 0 &&
      (block->flags & GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS) == 0;

  if (!emits_exec_event && !gum_exec_ctx_tracks_depth (ec))
  {
    gum_generator_context_release_borrowed_regs (block, gc);
    return;
  }

  gum_exec_block_thumb_open_prolog (block, gc);

  if (emits_exec_event)
    gum_exec_block_write_thumb_exec_event_code (block, gc);

  gum_exec_block_write_thumb_pop_stack_frame (block, target, gc);

  gum_exec_block_thumb_close_prolog (block, gc);
}

static GumLookupKeyForm
gum_exec_block_branch_key_form (GumExecBlock * block,
                                const GumBranchTarget * target,
                                GumGeneratorContext * gc)
{
  if (target->type == GUM_TARGET_INDIRECT_PCREL_TABLE)
    return GUM_LOOKUP_KEY_THUMB;

  if (!gum_branch_target_is_alu_write (target))
    return GUM_LOOKUP_KEY_AS_IS;

  if ((block->flags & GUM_EXEC_BLOCK_THUMB) != 0)
    return GUM_LOOKUP_KEY_THUMB;

  return ((gc->ctx->stalker->cpu_features &
      GUM_ARM_CODE_ALU_WRITES_INTERWORK) != 0)
      ? GUM_LOOKUP_KEY_AS_IS
      : GUM_LOOKUP_KEY_WORD_ALIGNED;
}

static void
gum_exec_block_write_arm_branch_key (const GumBranchTarget * target,
                                     GumAddress pc,
                                     GumLookupKeyForm key_form,
                                     GumArmWriter * cw)
{
  switch (target->type)
  {
    case GUM_TARGET_DIRECT_REG_OFFSET:
    {
      const GumBranchDirectRegOffset * value = &target->value.direct_reg_offset;

      if (value->offset == 0)
      {
        gum_exec_block_write_arm_lookup_key (target, key_form, cw);
        return;
      }

      if (value->offset > 0)
      {
        gum_arm_writer_put_add_reg_reg_imm (cw, ARM_REG_R9, value->reg,
            value->offset);
      }
      else
      {
        gum_arm_writer_put_sub_reg_reg_imm (cw, ARM_REG_R9, value->reg,
            -value->offset);
      }

      break;
    }
    case GUM_TARGET_DIRECT_REG_SHIFT:
    {
      const GumBranchDirectRegShift * value = &target->value.direct_reg_shift;

      gum_arm_writer_put_add_reg_reg_reg_shift (cw, ARM_REG_R9,
          gum_exec_block_write_arm_branch_base (value->base, value->index, pc,
              cw),
          value->index, value->shifter, value->shift_value);

      break;
    }
    case GUM_TARGET_INDIRECT_REG_OFFSET:
    {
      const GumBranchIndirectRegOffset * value =
          &target->value.indirect_reg_offset;

      if (value->reg == ARM_REG_PC)
      {
        gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_R9,
            pc + value->offset);
        gum_arm_writer_put_ldr_reg_reg (cw, ARM_REG_R9, ARM_REG_R9);
      }
      else
      {
        gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R9, value->reg,
            value->offset);
      }

      break;
    }
    case GUM_TARGET_INDIRECT_REG_SHIFT:
    {
      const GumBranchIndirectRegShift * value =
          &target->value.indirect_reg_shift;

      gum_arm_writer_put_add_reg_reg_reg_shift (cw, ARM_REG_R9,
          gum_exec_block_write_arm_branch_base (value->base, value->index, pc,
              cw),
          value->index, value->shifter, value->shift_value);
      gum_arm_writer_put_ldr_reg_reg (cw, ARM_REG_R9, ARM_REG_R9);

      break;
    }
    default:
      g_assert_not_reached ();
  }

  switch (key_form)
  {
    case GUM_LOOKUP_KEY_AS_IS:
      break;
    case GUM_LOOKUP_KEY_WORD_ALIGNED:
      gum_arm_writer_put_instruction (cw, 0xe3c99003); /* bic r9, r9, #3 */
      break;
    case GUM_LOOKUP_KEY_THUMB:
      gum_arm_writer_put_instruction (cw, 0xe3899001); /* orr r9, r9, #1 */
      break;
  }
}

static arm_reg
gum_exec_block_write_arm_branch_base (arm_reg base,
                                      arm_reg index,
                                      GumAddress pc,
                                      GumArmWriter * cw)
{
  arm_reg temp;

  if (base != ARM_REG_PC)
    return base;

  temp = (index != ARM_REG_R9) ? ARM_REG_R9 : ARM_REG_R6;
  gum_arm_writer_put_ldr_reg_address (cw, temp, pc);

  return temp;
}

static void
gum_exec_block_write_thumb_branch_key (const GumBranchTarget * target,
                                       GumAddress pc,
                                       GumLookupKeyForm key_form,
                                       GumThumbWriter * cw)
{
  switch (target->type)
  {
    case GUM_TARGET_DIRECT_REG_OFFSET:
      gum_exec_block_write_thumb_lookup_key (target, key_form, cw);
      return;
    case GUM_TARGET_DIRECT_REG_SHIFT:
    {
      const GumBranchDirectRegShift * value = &target->value.direct_reg_shift;

      gum_exec_block_write_thumb_add_into_key (
          gum_exec_block_write_thumb_pc_into_temp (value->index, pc, cw),
          value->index, 0, cw);

      break;
    }
    case GUM_TARGET_INDIRECT_REG_OFFSET:
    {
      const GumBranchIndirectRegOffset * value =
          &target->value.indirect_reg_offset;
      GumArmRegInfo rn;

      if (value->reg == ARM_REG_PC)
      {
        gum_thumb_writer_put_ldr_reg_address (cw, ARM_REG_R9,
            (pc & ~((GumAddress) 3)) + value->offset);
        gum_thumb_writer_put_instruction_wide (cw,
            0xf8d9, 0x9000); /* ldr r9, [r9] */
        break;
      }

      gum_arm_reg_describe (value->reg, &rn);
      if (value->offset >= 0)
      {
        gum_thumb_writer_put_instruction_wide (cw, 0xf8d0 | rn.index,
            0x9000 | value->offset); /* ldr r9, [rN, #offset] */
      }
      else
      {
        gum_thumb_writer_put_instruction_wide (cw, 0xf850 | rn.index,
            0x9c00 | -value->offset); /* ldr r9, [rN, #-offset] */
      }

      break;
    }
    case GUM_TARGET_INDIRECT_REG_SHIFT:
    {
      const GumBranchIndirectRegShift * value =
          &target->value.indirect_reg_shift;

      gum_exec_block_write_thumb_add_into_key (value->base, value->index,
          value->shift_value, cw);
      gum_thumb_writer_put_instruction_wide (cw,
          0xf8d9, 0x9000); /* ldr r9, [r9] */

      break;
    }
    case GUM_TARGET_INDIRECT_PCREL_TABLE:
    {
      const GumBranchIndirectPcrelTable * value =
          &target->value.indirect_pcrel_table;
      arm_reg base;
      GumArmRegInfo rn, rm;

      base = (value->base == ARM_REG_PC)
          ? gum_exec_block_write_thumb_pc_into_temp (value->index, pc, cw)
          : value->base;

      gum_arm_reg_describe (base, &rn);
      gum_arm_reg_describe (value->index, &rm);
      if (value->element_size == sizeof (guint8))
      {
        gum_thumb_writer_put_instruction_wide (cw, 0xf810 | rn.index,
            0x9000 | rm.index); /* ldrb r9, [rN, rM] */
      }
      else
      {
        gum_thumb_writer_put_instruction_wide (cw, 0xf830 | rn.index,
            0x9010 | rm.index); /* ldrh r9, [rN, rM, lsl #1] */
      }

      if (value->base != ARM_REG_PC)
      {
        base = gum_exec_block_write_thumb_pc_into_temp (ARM_REG_INVALID, pc,
            cw);
      }

      gum_exec_block_write_thumb_add_into_key (base, ARM_REG_R9, 1, cw);

      break;
    }
    default:
      g_assert_not_reached ();
  }

  if (key_form == GUM_LOOKUP_KEY_THUMB)
  {
    gum_thumb_writer_put_instruction_wide (cw,
        0xf049, 0x0901); /* orr r9, r9, #1 */
  }
}

static arm_reg
gum_exec_block_write_thumb_pc_into_temp (arm_reg index,
                                         GumAddress pc,
                                         GumThumbWriter * cw)
{
  arm_reg temp;

  temp = (index != ARM_REG_R3) ? ARM_REG_R3 : ARM_REG_R6;
  gum_thumb_writer_put_ldr_reg_address (cw, temp, pc);

  return temp;
}

static void
gum_exec_block_write_thumb_add_into_key (arm_reg base,
                                         arm_reg index,
                                         guint shift,
                                         GumThumbWriter * cw)
{
  GumArmRegInfo rn, rm;

  gum_arm_reg_describe (base, &rn);
  gum_arm_reg_describe (index, &rm);

  gum_thumb_writer_put_instruction_wide (cw, 0xeb00 | rn.index,
      ((shift >> 2) << 12) | 0x0900 | ((shift & 3) << 6) |
      rm.index); /* add r9, rN, rM, lsl #shift */
}

static void
gum_exec_block_write_arm_writeback (const GumWriteback * writeback,
                                    GumArmWriter * cw)
{
  if (writeback->target == ARM_REG_INVALID)
    return;

  if (writeback->offset >= 0)
    gum_arm_writer_put_add_reg_u32 (cw, writeback->target, writeback->offset);
  else
    gum_arm_writer_put_sub_reg_u32 (cw, writeback->target, -writeback->offset);
}

static void
gum_exec_block_write_thumb_writeback (const GumWriteback * writeback,
                                      GumThumbWriter * cw)
{
  GumArmRegInfo rn;
  guint imm;

  if (writeback->target == ARM_REG_INVALID)
    return;

  gum_arm_reg_describe (writeback->target, &rn);
  imm = ABS (writeback->offset);

  gum_thumb_writer_put_instruction_wide (cw,
      ((writeback->offset >= 0) ? 0xf200 : 0xf2a0) | ((imm >> 11) << 10) |
          rn.index,
      (((imm >> 8) & 7) << 12) | (rn.index << 8) | (imm & 0xff));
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

  if (gum_exec_block_can_link_call (block, target, gc))
  {
    gum_exec_block_write_arm_linked_call (block, target, ret_real_address, gc);
    return;
  }

  if (gum_exec_block_can_look_up_call (block, target, gc))
  {
    gum_exec_block_write_arm_call_lookup (block, target, ret_real_address, gc);
    return;
  }

  gum_exec_block_arm_open_prolog (block, gc);

  if ((ec->sink_mask & GUM_EXEC) != 0)
    gum_exec_block_write_arm_exec_event_code (block, gc);

  if ((ec->sink_mask & GUM_CALL) != 0)
    gum_exec_block_write_arm_call_event_code (block, target, gc);

  gum_exec_block_write_arm_handle_excluded (block, target, TRUE, gc);
  gum_exec_block_write_arm_push_stack_frame (block, ret_real_address, gc);
  gum_exec_block_write_arm_call_switch_block (block, target,
      gum_select_entry_gate (target, GUM_ENTRYGATE (call_imm),
      GUM_ENTRYGATE (call_reg)), gc);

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

  if (gum_exec_block_can_link_call (block, target, gc))
  {
    gum_exec_block_write_thumb_linked_call (block, target, ret_real_address,
        gc);
    gum_thumb_relocator_skip_one (gc->thumb_relocator);
    return;
  }

  if (gc->instruction->ci->detail->arm.cc == ARM_CC_AL &&
      gum_exec_block_can_look_up_call (block, target, gc))
  {
    gum_exec_block_write_thumb_call_lookup (block, target, ret_real_address,
        gc);
    gum_thumb_relocator_skip_one (gc->thumb_relocator);
    return;
  }

  gum_exec_block_thumb_open_prolog (block, gc);

  if ((ec->sink_mask & GUM_EXEC) != 0)
    gum_exec_block_write_thumb_exec_event_code (block, gc);

  if ((ec->sink_mask & GUM_CALL) != 0)
    gum_exec_block_write_thumb_call_event_code (block, target, gc);

  gum_exec_block_write_thumb_handle_excluded (block, target, TRUE, gc);
  gum_exec_block_write_thumb_push_stack_frame (block, ret_real_address, gc);
  gum_exec_block_write_thumb_call_switch_block (block, target,
      gum_select_entry_gate (target, GUM_ENTRYGATE (call_imm),
      GUM_ENTRYGATE (call_reg)), gc);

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

static void
gum_exec_block_write_arm_linked_call (GumExecBlock * block,
                                      const GumBranchTarget * target,
                                      gpointer ret_real_address,
                                      GumGeneratorContext * gc)
{
  GumExecCtx * ec = gc->ctx;
  GumArmWriter * cw = gc->arm_writer;
  gsize link_offset;

  if ((ec->sink_mask & (GUM_EXEC | GUM_CALL | GUM_RET)) != 0)
  {
    gum_exec_block_arm_open_prolog (block, gc);

    if ((ec->sink_mask & GUM_EXEC) != 0)
      gum_exec_block_write_arm_exec_event_code (block, gc);

    if ((ec->sink_mask & GUM_CALL) != 0)
      gum_exec_block_write_arm_call_event_code (block, target, gc);

    gum_exec_block_write_arm_push_stack_frame (block, ret_real_address, gc);

    gum_exec_block_arm_close_prolog (block, gc);
  }
  else
  {
    gum_generator_context_release_borrowed_regs (block, gc);
  }

  link_offset = gum_exec_block_write_arm_call_link_site (block,
      ret_real_address, gc);

  gc->arm_writer = gc->arm_slow_writer;

  gum_exec_block_arm_open_prolog (block, gc);

  gum_exec_block_write_arm_call_switch_block (block, target,
      GUM_ENTRYGATE (call_imm), gc);
  gum_exec_block_write_arm_backpatch_call (block, link_offset,
      target->value.direct_address.address, gc);

  gum_exec_block_arm_close_prolog_and_resume (block, gc);

  gc->arm_writer = cw;
}

static void
gum_exec_block_write_thumb_linked_call (GumExecBlock * block,
                                        const GumBranchTarget * target,
                                        gpointer ret_real_address,
                                        GumGeneratorContext * gc)
{
  GumExecCtx * ec = gc->ctx;
  GumThumbWriter * cw = gc->thumb_writer;
  gsize link_offset;

  if ((ec->sink_mask & (GUM_EXEC | GUM_CALL | GUM_RET)) != 0)
  {
    gum_exec_block_thumb_open_prolog (block, gc);

    if ((ec->sink_mask & GUM_EXEC) != 0)
      gum_exec_block_write_thumb_exec_event_code (block, gc);

    if ((ec->sink_mask & GUM_CALL) != 0)
      gum_exec_block_write_thumb_call_event_code (block, target, gc);

    gum_exec_block_write_thumb_push_stack_frame (block, ret_real_address, gc);

    gum_exec_block_thumb_close_prolog (block, gc);
  }
  else
  {
    gum_generator_context_release_borrowed_regs (block, gc);
  }

  link_offset = gum_exec_block_write_thumb_call_link_site (block,
      ret_real_address, gc);

  gc->thumb_writer = gc->thumb_slow_writer;

  gum_exec_block_thumb_open_prolog (block, gc);

  gum_exec_block_write_thumb_call_switch_block (block, target,
      GUM_ENTRYGATE (call_imm), gc);
  gum_exec_block_write_thumb_backpatch_call (block, link_offset,
      target->value.direct_address.address, gc);

  gum_exec_block_thumb_close_prolog_and_resume (block, gc);

  gc->thumb_writer = cw;
}

static gboolean
gum_exec_block_can_link_call (GumExecBlock * block,
                              const GumBranchTarget * target,
                              GumGeneratorContext * gc)
{
  if (gc->ctx->stalker->trust_threshold < 0)
    return FALSE;

  if (target->type != GUM_TARGET_DIRECT_ADDRESS)
    return FALSE;

  return !gum_exec_block_excludes_call (block,
      target->value.direct_address.address, gc);
}

static gboolean
gum_exec_block_excludes_call (GumExecBlock * block,
                              gconstpointer address,
                              GumGeneratorContext * gc)
{
  gboolean excluded;

  excluded = gum_is_kuser_helper (address) ||
      _gum_code_store_is_excluding_call (block->store, address);
  if (gc->activation_target == NULL)
    return excluded;

  if (excluded)
    block->flags |= GUM_EXEC_BLOCK_FOLLOWS_EXCLUDED_CALL;

  return FALSE;
}

static gboolean
gum_exec_block_can_look_up_call (GumExecBlock * block,
                                 const GumBranchTarget * target,
                                 GumGeneratorContext * gc)
{
  const GumBranchDirectRegOffset * value = &target->value.direct_reg_offset;

  if (gc->ctx->stalker->trust_threshold < 0)
    return FALSE;

  if (target->type != GUM_TARGET_DIRECT_REG_OFFSET)
    return FALSE;

  return value->reg != ARM_REG_PC && value->reg != ARM_REG_LR;
}

static void
gum_exec_block_write_arm_call_lookup (GumExecBlock * block,
                                      const GumBranchTarget * target,
                                      gpointer ret_real_address,
                                      GumGeneratorContext * gc)
{
  GumExecCtx * ec = gc->ctx;
  GumArmWriter * cw = gc->arm_writer;

  gum_exec_block_write_arm_call_events (block, target, ret_real_address, gc);

  gum_exec_block_write_arm_lookup_key (target, GUM_LOOKUP_KEY_AS_IS, cw);
  gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_LR,
      GUM_ADDRESS (ret_real_address));
  gum_exec_ctx_write_arm_load_frame (ec, cw, ARM_REG_R11);
  gum_exec_block_write_arm_ic_lookup (block, GUM_IC_FALLBACK_CALL_TARGETS,
      cw);
  gum_exec_block_write_arm_ic_miss (cw);
  gum_exec_block_write_arm_link_site (block, gc);

  gc->arm_writer = gc->arm_slow_writer;

  gum_exec_block_arm_open_prolog (block, gc);

  gum_exec_block_write_arm_drop_stack_frame (block, ret_real_address, gc);
  gum_exec_block_write_arm_divert_excluded_call (block, target, cw, gc);
  gum_exec_block_write_arm_push_stack_frame (block, ret_real_address, gc);
  gum_exec_block_write_arm_call_switch_block (block, target,
      GUM_ENTRYGATE (call_reg), gc);
  gum_exec_block_write_arm_backpatch_inline_cache (block,
      GUM_IC_FALLBACK_CALL_TARGETS, gc);

  gum_exec_block_arm_close_prolog_and_resume (block, gc);

  gc->arm_writer = cw;
}

static void
gum_exec_block_write_thumb_call_lookup (GumExecBlock * block,
                                        const GumBranchTarget * target,
                                        gpointer ret_real_address,
                                        GumGeneratorContext * gc)
{
  GumExecCtx * ec = gc->ctx;
  GumThumbWriter * cw = gc->thumb_writer;

  gum_exec_block_write_thumb_call_events (block, target, ret_real_address,
      gc);

  if ((cw->cpu_features & GUM_CPU_THUMB2) != 0)
  {
    gum_exec_block_write_thumb_lookup_key (target, GUM_LOOKUP_KEY_AS_IS, cw);
    gum_thumb_writer_put_ldr_reg_address (cw, ARM_REG_LR,
        GUM_ADDRESS (ret_real_address));
    gum_exec_ctx_write_thumb_load_frame (ec, cw, ARM_REG_R11);
    gum_exec_block_write_thumb_ic_lookup (block,
        GUM_IC_FALLBACK_CALL_TARGETS, cw);
    gum_exec_block_write_thumb_ic_miss (cw);
    gum_exec_block_write_thumb_link_site (block, gc);
  }
  else
  {
    GumArmWriter aw;

    gum_exec_block_begin_thumb1_lookup (cw, &aw);
    gum_exec_block_write_arm_lookup_key (target, GUM_LOOKUP_KEY_AS_IS, &aw);
    gum_arm_writer_put_ldr_reg_address (&aw, ARM_REG_LR,
        GUM_ADDRESS (ret_real_address));
    gum_exec_ctx_write_arm_load_frame (ec, &aw, ARM_REG_R11);
    gum_exec_block_write_arm_ic_lookup (block, GUM_IC_FALLBACK_CALL_TARGETS,
        &aw);
    gum_exec_block_write_arm_ic_miss (&aw);
    gum_exec_block_end_thumb1_lookup (&aw, gc);
  }

  gc->thumb_writer = gc->thumb_slow_writer;

  gum_exec_block_thumb_open_prolog (block, gc);

  gum_exec_block_write_thumb_drop_stack_frame (block, ret_real_address, gc);
  gum_exec_block_write_thumb_divert_excluded_call (block, target, cw, gc);
  gum_exec_block_write_thumb_push_stack_frame (block, ret_real_address, gc);
  gum_exec_block_write_thumb_call_switch_block (block, target,
      GUM_ENTRYGATE (call_reg), gc);
  gum_exec_block_write_thumb_backpatch_inline_cache (block,
      GUM_IC_FALLBACK_CALL_TARGETS, gc);

  gum_exec_block_thumb_close_prolog_and_resume (block, gc);

  gc->thumb_writer = cw;
}

static void
gum_exec_block_write_arm_call_events (GumExecBlock * block,
                                      const GumBranchTarget * target,
                                      gpointer ret_real_address,
                                      GumGeneratorContext * gc)
{
  GumExecCtx * ec = gc->ctx;

  if ((ec->sink_mask & (GUM_EXEC | GUM_CALL | GUM_RET)) == 0)
  {
    gum_generator_context_release_borrowed_regs (block, gc);
    return;
  }

  gum_exec_block_arm_open_prolog (block, gc);

  if ((ec->sink_mask & GUM_EXEC) != 0)
    gum_exec_block_write_arm_exec_event_code (block, gc);

  if ((ec->sink_mask & GUM_CALL) != 0)
    gum_exec_block_write_arm_call_event_code (block, target, gc);

  gum_exec_block_write_arm_push_stack_frame (block, ret_real_address, gc);

  gum_exec_block_arm_close_prolog (block, gc);
}

static void
gum_exec_block_write_thumb_call_events (GumExecBlock * block,
                                        const GumBranchTarget * target,
                                        gpointer ret_real_address,
                                        GumGeneratorContext * gc)
{
  GumExecCtx * ec = gc->ctx;

  if ((ec->sink_mask & (GUM_EXEC | GUM_CALL | GUM_RET)) == 0)
  {
    gum_generator_context_release_borrowed_regs (block, gc);
    return;
  }

  gum_exec_block_thumb_open_prolog (block, gc);

  if ((ec->sink_mask & GUM_EXEC) != 0)
    gum_exec_block_write_thumb_exec_event_code (block, gc);

  if ((ec->sink_mask & GUM_CALL) != 0)
    gum_exec_block_write_thumb_call_event_code (block, target, gc);

  gum_exec_block_write_thumb_push_stack_frame (block, ret_real_address, gc);

  gum_exec_block_thumb_close_prolog (block, gc);
}

static void
gum_exec_block_write_arm_drop_stack_frame (GumExecBlock * block,
                                           gpointer ret_real_address,
                                           GumGeneratorContext * gc)
{
  if (!gum_exec_ctx_tracks_depth (gc->ctx))
    return;

  gum_exec_ctx_write_arm_load_ctx (gc->arm_writer, ARM_REG_R0);
  gum_arm_writer_put_call_address_with_arguments (gc->arm_writer,
      GUM_ADDRESS (gum_exec_block_pop_stack_frame), 2,
      GUM_ARG_REGISTER, ARM_REG_R0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (ret_real_address));
}

static void
gum_exec_block_write_thumb_drop_stack_frame (GumExecBlock * block,
                                             gpointer ret_real_address,
                                             GumGeneratorContext * gc)
{
  if (!gum_exec_ctx_tracks_depth (gc->ctx))
    return;

  gum_exec_ctx_write_thumb_load_ctx (gc->thumb_writer, ARM_REG_R0);
  gum_thumb_writer_put_call_address_with_arguments (gc->thumb_writer,
      GUM_ADDRESS (gum_exec_block_pop_stack_frame), 2,
      GUM_ARG_REGISTER, ARM_REG_R0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (ret_real_address));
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

  if (gum_exec_block_can_look_up_ret (block, target, pop, mask, gc))
  {
    gum_exec_block_write_arm_ret_lookup (block, target, pop, mask, gc);
    gum_arm_relocator_skip_one (gc->arm_relocator);
    return;
  }

  gum_exec_block_arm_open_prolog (block, gc);

  if ((ec->sink_mask & GUM_EXEC) != 0)
    gum_exec_block_write_arm_exec_event_code (block, gc);

  gum_exec_block_write_arm_pop_stack_frame (block, target, gc);

  if ((ec->sink_mask & GUM_RET) != 0)
    gum_exec_block_write_arm_ret_event_code (block, target, gc);

  gum_exec_block_write_arm_call_switch_block (block, target,
      GUM_ENTRYGATE (ret), gc);

  if (pop)
  {
    const GumBranchIndirectRegOffset * tv = &target->value.indirect_reg_offset;

    g_assert (target->type == GUM_TARGET_INDIRECT_REG_OFFSET);

    gum_generator_context_put_pop_into_cpu_context (gc, tv, mask);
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

  if (gum_exec_block_can_look_up_ret (block, target, pop, mask, gc))
  {
    gum_exec_block_write_thumb_ret_lookup (block, target, pop, mask, gc);
    return;
  }

  gum_exec_block_thumb_open_prolog (block, gc);

  if ((ec->sink_mask & GUM_EXEC) != 0)
    gum_exec_block_write_thumb_exec_event_code (block, gc);

  gum_exec_block_write_thumb_pop_stack_frame (block, target, gc);

  if ((ec->sink_mask & GUM_RET) != 0)
    gum_exec_block_write_thumb_ret_event_code (block, target, gc);

  gum_exec_block_write_thumb_call_switch_block (block, target,
      GUM_ENTRYGATE (ret), gc);

  if (pop)
  {
    const GumBranchIndirectRegOffset * tv = &target->value.indirect_reg_offset;

    g_assert (target->type == GUM_TARGET_INDIRECT_REG_OFFSET);

    gum_generator_context_put_pop_into_cpu_context (gc, tv, mask);
  }

  gum_exec_block_thumb_close_prolog_and_resume (block, gc);
}

static gboolean
gum_exec_block_can_look_up_ret (GumExecBlock * block,
                                const GumBranchTarget * target,
                                gboolean pop,
                                guint16 mask,
                                GumGeneratorContext * gc)
{
  if (gc->ctx->stalker->trust_threshold < 0)
    return FALSE;

  if (pop)
  {
    const GumBranchIndirectRegOffset * value =
        &target->value.indirect_reg_offset;
    const gssize n = gum_count_bits_set (mask);

    return value->reg == ARM_REG_SP &&
        (mask & (1 << 13)) == 0 &&
        value->offset == 4 * n &&
        value->write_back_offset == 4 * (n + 1);
  }

  return target->type == GUM_TARGET_DIRECT_REG_OFFSET &&
      target->value.direct_reg_offset.reg != ARM_REG_PC &&
      target->value.direct_reg_offset.offset == 0;
}

static void
gum_exec_block_write_arm_ret_lookup (GumExecBlock * block,
                                     const GumBranchTarget * target,
                                     gboolean pop,
                                     guint16 mask,
                                     GumGeneratorContext * gc)
{
  GumExecCtx * ec = gc->ctx;
  GumArmWriter * cw = gc->arm_writer;
  GumLookupKeyForm key_form;

  if ((ec->sink_mask & (GUM_EXEC | GUM_CALL | GUM_RET)) != 0)
  {
    gum_exec_block_arm_open_prolog (block, gc);

    if ((ec->sink_mask & GUM_EXEC) != 0)
      gum_exec_block_write_arm_exec_event_code (block, gc);

    gum_exec_block_write_arm_pop_stack_frame (block, target, gc);

    if ((ec->sink_mask & GUM_RET) != 0)
      gum_exec_block_write_arm_ret_event_code (block, target, gc);

    gum_exec_block_arm_close_prolog (block, gc);
  }
  else
  {
    gum_generator_context_release_borrowed_regs (block, gc);
  }

  if (gum_branch_target_is_alu_write (target) &&
      (ec->stalker->cpu_features & GUM_ARM_CODE_ALU_WRITES_INTERWORK) == 0)
  {
    key_form = GUM_LOOKUP_KEY_WORD_ALIGNED;
  }
  else
  {
    key_form = GUM_LOOKUP_KEY_AS_IS;
  }

  gum_exec_block_write_arm_ret_lookup_code (ec, block, target, pop, mask,
      key_form, cw);
  gum_exec_block_write_arm_link_site (block, gc);

  gc->arm_writer = gc->arm_slow_writer;
  gum_exec_block_write_arm_ret_miss (block, gc);
  gc->arm_writer = cw;
}

static void
gum_exec_block_write_thumb_ret_lookup (GumExecBlock * block,
                                       const GumBranchTarget * target,
                                       gboolean pop,
                                       guint16 mask,
                                       GumGeneratorContext * gc)
{
  GumExecCtx * ec = gc->ctx;
  GumThumbWriter * cw = gc->thumb_writer;
  GumLookupKeyForm key_form;

  if ((ec->sink_mask & (GUM_EXEC | GUM_CALL | GUM_RET)) != 0)
  {
    gum_exec_block_thumb_open_prolog (block, gc);

    if ((ec->sink_mask & GUM_EXEC) != 0)
      gum_exec_block_write_thumb_exec_event_code (block, gc);

    gum_exec_block_write_thumb_pop_stack_frame (block, target, gc);

    if ((ec->sink_mask & GUM_RET) != 0)
      gum_exec_block_write_thumb_ret_event_code (block, target, gc);

    gum_exec_block_thumb_close_prolog (block, gc);
  }
  else
  {
    gum_generator_context_release_borrowed_regs (block, gc);
  }

  key_form = gum_branch_target_is_alu_write (target)
      ? GUM_LOOKUP_KEY_THUMB
      : GUM_LOOKUP_KEY_AS_IS;

  if ((cw->cpu_features & GUM_CPU_THUMB2) != 0)
  {
    gum_exec_block_write_thumb_ret_lookup_code (ec, block, target, pop,
        mask, key_form, cw);
    gum_exec_block_write_thumb_link_site (block, gc);
  }
  else
  {
    GumArmWriter aw;

    gum_exec_block_begin_thumb1_lookup (cw, &aw);
    gum_exec_block_write_arm_ret_lookup_code (ec, block, target, pop, mask,
        key_form, &aw);
    gum_exec_block_end_thumb1_lookup (&aw, gc);
  }

  gc->thumb_writer = gc->thumb_slow_writer;
  gum_exec_block_write_thumb_ret_miss (block, gc);
  gc->thumb_writer = cw;
}

static void
gum_exec_block_write_arm_ret_lookup_code (GumExecCtx * ctx,
                                          GumExecBlock * block,
                                          const GumBranchTarget * target,
                                          gboolean pop,
                                          guint16 mask,
                                          GumLookupKeyForm key_form,
                                          GumArmWriter * cw)
{
  if (pop)
  {
    gum_exec_ctx_write_arm_load_frame (ctx, cw, ARM_REG_R11);
    gum_exec_block_write_arm_pop_to_shadow (mask, cw);
  }
  else
  {
    gum_exec_block_write_arm_lookup_key (target, key_form, cw);
    gum_exec_ctx_write_arm_load_frame (ctx, cw, ARM_REG_R11);
  }

  gum_exec_block_write_arm_ic_lookup (block, GUM_IC_FALLBACK_JUMP_TARGETS,
      cw);

  gum_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_R9, ARM_REG_R11,
      G_STRUCT_OFFSET (GumExecCtxFrame, lookup_key));
  gum_exec_block_write_arm_ic_miss (cw);
}

static void
gum_exec_block_write_thumb_ret_lookup_code (GumExecCtx * ctx,
                                            GumExecBlock * block,
                                            const GumBranchTarget * target,
                                            gboolean pop,
                                            guint16 mask,
                                            GumLookupKeyForm key_form,
                                            GumThumbWriter * cw)
{
  if (pop)
  {
    gum_exec_ctx_write_thumb_load_frame (ctx, cw, ARM_REG_R11);
    gum_exec_block_write_thumb_pop_to_shadow (mask, cw);
  }
  else
  {
    gum_exec_block_write_thumb_lookup_key (target, key_form, cw);
    gum_exec_ctx_write_thumb_load_frame (ctx, cw, ARM_REG_R11);
  }

  gum_exec_block_write_thumb_ic_lookup (block, GUM_IC_FALLBACK_JUMP_TARGETS,
      cw);

  gum_thumb_writer_put_str_reg_reg_offset (cw, ARM_REG_R9, ARM_REG_R11,
      G_STRUCT_OFFSET (GumExecCtxFrame, lookup_key));
  gum_exec_block_write_thumb_ic_miss (cw);
}

static void
gum_exec_block_write_arm_lookup_key (const GumBranchTarget * target,
                                     GumLookupKeyForm key_form,
                                     GumArmWriter * cw)
{
  GumArmRegInfo source;

  gum_arm_reg_describe (target->value.direct_reg_offset.reg, &source);

  switch (key_form)
  {
    case GUM_LOOKUP_KEY_AS_IS:
      gum_arm_writer_put_instruction (cw,
          0xe1a09000 | source.index); /* mov r9, rN */
      break;
    case GUM_LOOKUP_KEY_WORD_ALIGNED:
      gum_arm_writer_put_instruction (cw,
          0xe3c09003 | (source.index << 16)); /* bic r9, rN, #3 */
      break;
    case GUM_LOOKUP_KEY_THUMB:
      gum_arm_writer_put_instruction (cw,
          0xe3809001 | (source.index << 16)); /* orr r9, rN, #1 */
      break;
  }
}

static void
gum_exec_block_write_thumb_lookup_key (const GumBranchTarget * target,
                                       GumLookupKeyForm key_form,
                                       GumThumbWriter * cw)
{
  const arm_reg source = target->value.direct_reg_offset.reg;
  GumArmRegInfo ri;

  if (key_form == GUM_LOOKUP_KEY_AS_IS)
  {
    gum_thumb_writer_put_mov_reg_reg (cw, ARM_REG_R9, source);
    return;
  }

  gum_arm_reg_describe (source, &ri);
  gum_thumb_writer_put_instruction_wide (cw,
      0xf040 | ri.index, 0x0901); /* orr r9, rN, #1 */
}

static void
gum_exec_block_write_arm_pop_to_shadow (guint16 mask,
                                        GumArmWriter * cw)
{
  guint16 run = 0;
  guint i;

  for (i = 0; i != 16; i++)
  {
    if ((mask & (1 << i)) == 0)
      continue;

    if (i > 12 || !gum_is_scratch_reg (ARM_REG_R0 + i))
    {
      run |= 1 << i;
      continue;
    }

    if (run != 0)
    {
      gum_arm_writer_put_ldmia_reg_mask_wb (cw, ARM_REG_SP, run);
      run = 0;
    }

    gum_arm_writer_put_instruction (cw, 0xe49d6004); /* ldr r6, [sp], #4 */
    gum_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_R6, ARM_REG_R11,
        gum_scratch_shadow_offset (ARM_REG_R0 + i));
  }

  if (run != 0)
    gum_arm_writer_put_ldmia_reg_mask_wb (cw, ARM_REG_SP, run);

  gum_arm_writer_put_instruction (cw, 0xe49d9004); /* ldr r9, [sp], #4 */
}

static void
gum_exec_block_write_thumb_pop_to_shadow (guint16 mask,
                                          GumThumbWriter * cw)
{
  guint16 run = 0;
  guint i;

  for (i = 0; i != 16; i++)
  {
    if ((mask & (1 << i)) == 0)
      continue;

    if (i > 12 || !gum_is_scratch_reg (ARM_REG_R0 + i))
    {
      run |= 1 << i;
      continue;
    }

    gum_exec_block_write_thumb_pop_run (run, cw);
    run = 0;

    gum_thumb_writer_put_instruction_wide (cw,
        0xf85d, 0x6b04); /* ldr r6, [sp], #4 */
    gum_thumb_writer_put_str_reg_reg_offset (cw, ARM_REG_R6, ARM_REG_R11,
        gum_scratch_shadow_offset (ARM_REG_R0 + i));
  }

  gum_exec_block_write_thumb_pop_run (run, cw);

  gum_thumb_writer_put_instruction_wide (cw,
      0xf85d, 0x9b04); /* ldr r9, [sp], #4 */
}

static void
gum_exec_block_write_thumb_pop_run (guint16 run,
                                    GumThumbWriter * cw)
{
  if (run == 0)
    return;

  if (gum_count_bits_set (run) == 1)
  {
    gum_thumb_writer_put_instruction_wide (cw, 0xf85d,
        (g_bit_nth_lsf (run, -1) << 12) | 0x0b04); /* ldr rN, [sp], #4 */
  }
  else
  {
    gum_thumb_writer_put_instruction_wide (cw, 0xe8bd, run); /* pop.w */
  }
}

static void
gum_exec_block_begin_thumb1_lookup (GumThumbWriter * cw,
                                    GumArmWriter * aw)
{
  gum_thumb_writer_commit_literals (cw);
  gum_thumb_writer_put_arm_veneer_entry (cw);

  gum_arm_writer_init_within_thumb (aw, cw);
}

static void
gum_exec_block_end_thumb1_lookup (GumArmWriter * aw,
                                  GumGeneratorContext * gc)
{
  gum_arm_writer_commit_literals (aw);
  gum_arm_writer_put_instruction (aw, 0xe51ff004); /* ldr pc, [pc, #-4] */
  _gum_arm_writer_put_address (aw, gc->thumb_slow_writer->pc | 1);
  gum_arm_writer_flush (aw);

  gum_thumb_writer_skip (gc->thumb_writer, gum_arm_writer_offset (aw));
  gum_arm_writer_clear (aw);
}

static void
gum_exec_block_write_arm_ic_lookup (GumExecBlock * block,
                                    GumIcFallback fallback,
                                    GumArmWriter * cw)
{
  GumIcEntry ** table;
  guint n, i;

  table = gum_exec_block_new_ic_table (block, &n);

  for (i = 0; i != n; i++)
  {
    gconstpointer next = (guint8 *) &table[i] + 1;

    gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_R3,
        GUM_ADDRESS (&table[i]));
    gum_arm_writer_put_ldr_reg_reg (cw, ARM_REG_R3, ARM_REG_R3);
    gum_exec_block_write_arm_ic_compare (next, cw);
    gum_exec_block_write_arm_ic_hit (cw);
    gum_arm_writer_put_label (cw, next);
  }

  gum_write_arm_branch_target_lookup (block->store, fallback,
      (guint8 *) table + 2, cw);

  gum_arm_writer_put_label (cw, (guint8 *) table + 2);
}

static void
gum_write_arm_branch_target_lookup (GumCodeStore * store,
                                    GumIcFallback fallback,
                                    gconstpointer miss,
                                    GumArmWriter * cw)
{
  const guint bits = store->branch_target_index_bits;

  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R6, ARM_REG_R11,
      gum_ic_fallback_offset (fallback));
  if ((cw->cpu_features & GUM_CPU_THUMB2) != 0)
  {
    gum_arm_writer_put_instruction (cw, 0xe7e030d9 |
        ((bits - 1) << 16)); /* ubfx r3, r9, #1, #bits */
  }
  else
  {
    gum_arm_writer_put_instruction (cw, 0xe1a03009 |
        ((31 - bits) << 7)); /* lsl r3, r9, #(31 - bits) */
    gum_arm_writer_put_instruction (cw, 0xe1a03023 |
        ((32 - bits) << 7)); /* lsr r3, r3, #(32 - bits) */
  }
  gum_arm_writer_put_instruction (cw, 0xe7963103); /* ldr r3, [r6, r3, lsl #2] */
  gum_exec_block_write_arm_ic_compare (miss, cw);
  gum_exec_block_write_arm_ic_hit (cw);
}

static void
gum_exec_block_write_thumb_ic_lookup (GumExecBlock * block,
                                      GumIcFallback fallback,
                                      GumThumbWriter * cw)
{
  GumCodeStore * store = block->store;
  const guint bits = store->branch_target_index_bits;
  GumIcEntry ** table;
  guint n, i;

  table = gum_exec_block_new_ic_table (block, &n);

  for (i = 0; i != n; i++)
  {
    gconstpointer next = (guint8 *) &table[i] + 1;

    gum_thumb_writer_put_ldr_reg_address (cw, ARM_REG_R3,
        GUM_ADDRESS (&table[i]));
    gum_thumb_writer_put_ldr_reg_reg (cw, ARM_REG_R3, ARM_REG_R3);
    gum_exec_block_write_thumb_ic_compare (next, cw);
    gum_exec_block_write_thumb_ic_hit (cw);
    gum_thumb_writer_put_label (cw, next);
  }

  gum_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R6, ARM_REG_R11,
      gum_ic_fallback_offset (fallback));
  gum_thumb_writer_put_instruction_wide (cw, 0xf3c9,
      0x0340 | (bits - 1)); /* ubfx r3, r9, #1, #bits */
  gum_thumb_writer_put_instruction_wide (cw, 0xf856,
      0x3023); /* ldr r3, [r6, r3, lsl #2] */
  gum_exec_block_write_thumb_ic_compare ((guint8 *) table + 2, cw);
  gum_exec_block_write_thumb_ic_hit (cw);

  gum_thumb_writer_put_label (cw, (guint8 *) table + 2);
}

static gsize
gum_ic_fallback_offset (GumIcFallback fallback)
{
  return (fallback == GUM_IC_FALLBACK_CALL_TARGETS)
      ? G_STRUCT_OFFSET (GumExecCtxFrame, call_targets)
      : G_STRUCT_OFFSET (GumExecCtxFrame, jump_targets);
}

static GumIcEntry **
gum_exec_block_new_ic_table (GumExecBlock * block,
                             guint * n)
{
  GumCodeStore * store = block->store;
  GumIcEntry ** table;

  table = _gum_code_store_new_ic_table (store);
  block->ic_entries = table;
  _gum_block_recorder_note_ic_table (&store->recorder, table);

  *n = store->stalker->ic_entries;

  return table;
}

static void
gum_exec_block_write_arm_ic_compare (gconstpointer miss,
                                     GumArmWriter * cw)
{
  gum_arm_writer_put_ldr_reg_reg (cw, ARM_REG_R6, ARM_REG_R3);
  gum_arm_writer_put_instruction (cw, 0xe0266009); /* eor r6, r6, r9 */
  gum_arm_writer_put_instruction (cw, 0xe16f6f16); /* clz r6, r6 */
  gum_arm_writer_put_instruction (cw, 0xe1a062a6); /* lsr r6, r6, #5 */
  gum_arm_writer_put_instruction (cw,
      0xe08ff106); /* add pc, pc, r6, lsl #2 */
  gum_arm_writer_put_breakpoint (cw);
  gum_arm_writer_put_b_label (cw, miss);
}

static void
gum_exec_block_write_thumb_ic_compare (gconstpointer miss,
                                       GumThumbWriter * cw)
{
  gum_thumb_writer_put_ldr_reg_reg (cw, ARM_REG_R6, ARM_REG_R3);
  gum_thumb_writer_put_instruction_wide (cw,
      0xea86, 0x0609); /* eor r6, r6, r9 */
  gum_thumb_writer_put_cbnz_reg_label (cw, ARM_REG_R6, miss);
}

static void
gum_exec_block_write_arm_ic_hit (GumArmWriter * cw)
{
  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R3,
      G_STRUCT_OFFSET (GumIcEntry, code_start));
  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R6, ARM_REG_R11,
      gum_scratch_shadow_offset (ARM_REG_R6));
  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R9, ARM_REG_R11,
      gum_scratch_shadow_offset (ARM_REG_R9));
  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R11, ARM_REG_R11,
      gum_scratch_shadow_offset (ARM_REG_R11));
  gum_arm_writer_put_bx_reg (cw, ARM_REG_R3);
}

static void
gum_exec_block_write_thumb_ic_hit (GumThumbWriter * cw)
{
  gum_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R3,
      G_STRUCT_OFFSET (GumIcEntry, code_start));
  gum_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R6, ARM_REG_R11,
      gum_scratch_shadow_offset (ARM_REG_R6));
  gum_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R9, ARM_REG_R11,
      gum_scratch_shadow_offset (ARM_REG_R9));
  gum_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R11, ARM_REG_R11,
      gum_scratch_shadow_offset (ARM_REG_R11));
  gum_thumb_writer_put_bx_reg (cw, ARM_REG_R3);
}

static void
gum_exec_block_write_arm_ic_miss (GumArmWriter * cw)
{
  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R11,
      gum_scratch_shadow_offset (ARM_REG_R3));
  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R6, ARM_REG_R11,
      gum_scratch_shadow_offset (ARM_REG_R6));
  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R9, ARM_REG_R11,
      gum_scratch_shadow_offset (ARM_REG_R9));
  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R11, ARM_REG_R11,
      gum_scratch_shadow_offset (ARM_REG_R11));
}

static void
gum_exec_block_write_thumb_ic_miss (GumThumbWriter * cw)
{
  gum_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R11,
      gum_scratch_shadow_offset (ARM_REG_R3));
  gum_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R6, ARM_REG_R11,
      gum_scratch_shadow_offset (ARM_REG_R6));
  gum_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R9, ARM_REG_R11,
      gum_scratch_shadow_offset (ARM_REG_R9));
  gum_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R11, ARM_REG_R11,
      gum_scratch_shadow_offset (ARM_REG_R11));
}

static void
gum_exec_block_write_arm_ret_miss (GumExecBlock * block,
                                   GumGeneratorContext * gc)
{
  GumArmWriter * cw;

  gum_exec_block_arm_open_prolog (block, gc);
  cw = gc->arm_writer;

  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R2, ARM_REG_R10,
      GUM_FRAME_OFFSET_FROM_CPU_CONTEXT +
      G_STRUCT_OFFSET (GumExecCtxFrame, lookup_key));
  gum_exec_ctx_write_arm_load_ctx (cw, ARM_REG_R0);
  gum_arm_writer_put_call_address_with_arguments (cw,
      GUM_ADDRESS (GUM_ENTRYGATE (ret)), 4,
      GUM_ARG_REGISTER, ARM_REG_R0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_REGISTER, ARM_REG_R2,
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));

  gum_exec_block_write_arm_backpatch_inline_cache (block,
      GUM_IC_FALLBACK_JUMP_TARGETS, gc);

  gum_exec_block_arm_close_prolog_and_resume (block, gc);
}

static void
gum_exec_block_write_thumb_ret_miss (GumExecBlock * block,
                                     GumGeneratorContext * gc)
{
  GumThumbWriter * cw;

  gum_exec_block_thumb_open_prolog (block, gc);
  cw = gc->thumb_writer;

  gum_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R2, ARM_REG_R10,
      GUM_FRAME_OFFSET_FROM_CPU_CONTEXT +
      G_STRUCT_OFFSET (GumExecCtxFrame, lookup_key));
  gum_exec_ctx_write_thumb_load_ctx (cw, ARM_REG_R0);
  gum_thumb_writer_put_call_address_with_arguments (cw,
      GUM_ADDRESS (GUM_ENTRYGATE (ret)), 4,
      GUM_ARG_REGISTER, ARM_REG_R0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_REGISTER, ARM_REG_R2,
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start) + 1);

  gum_exec_block_write_thumb_backpatch_inline_cache (block,
      GUM_IC_FALLBACK_JUMP_TARGETS, gc);

  gum_exec_block_thumb_close_prolog_and_resume (block, gc);
}

static void
gum_exec_block_write_arm_backpatch_inline_cache (GumExecBlock * block,
                                                 GumIcFallback fallback,
                                                 GumGeneratorContext * gc)
{
  GumArmWriter * cw = gc->arm_writer;

  gum_exec_ctx_write_arm_load_ctx (cw, ARM_REG_R4);
  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R5, ARM_REG_R4,
      G_STRUCT_OFFSET (GumExecCtx, current_block));
  gum_arm_writer_put_call_address_with_arguments (cw,
      GUM_ADDRESS (gum_ic_fallback_backpatch_func (fallback)), 4,
      GUM_ARG_REGISTER, ARM_REG_R5,
      GUM_ARG_REGISTER, ARM_REG_R4,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));
}

static void
gum_exec_block_write_thumb_backpatch_inline_cache (GumExecBlock * block,
                                                   GumIcFallback fallback,
                                                   GumGeneratorContext * gc)
{
  GumThumbWriter * cw = gc->thumb_writer;

  gum_exec_ctx_write_thumb_load_ctx (cw, ARM_REG_R4);
  gum_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R5, ARM_REG_R4,
      G_STRUCT_OFFSET (GumExecCtx, current_block));
  gum_thumb_writer_put_call_address_with_arguments (cw,
      GUM_ADDRESS (gum_ic_fallback_backpatch_func (fallback)), 4,
      GUM_ARG_REGISTER, ARM_REG_R5,
      GUM_ARG_REGISTER, ARM_REG_R4,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start) + 1);
}

static GumExecCtxBackpatchFunc
gum_ic_fallback_backpatch_func (GumIcFallback fallback)
{
  return (fallback == GUM_IC_FALLBACK_CALL_TARGETS)
      ? gum_exec_ctx_backpatch_call_inline_cache
      : gum_exec_ctx_backpatch_inline_cache;
}

static void
gum_exec_ctx_backpatch_inline_cache (GumExecBlock * block,
                                     GumExecCtx * ctx,
                                     GumExecBlock * from,
                                     gpointer from_insn)
{
  gboolean just_unfollowed;

  just_unfollowed = block == NULL;
  if (just_unfollowed)
    return;

  if (ctx->frame->resume_at != _gum_exec_block_get_ic_entry (block)->code_start)
    return;

  gum_exec_ctx_publish_ic_target (ctx, block, from, from_insn,
      GUM_IC_FALLBACK_JUMP_TARGETS);
}

static void
gum_exec_ctx_backpatch_call_inline_cache (GumExecBlock * block,
                                          GumExecCtx * ctx,
                                          GumExecBlock * from,
                                          gpointer from_insn)
{
  gboolean just_unfollowed, exclusions_suspended;

  just_unfollowed = block == NULL;
  if (just_unfollowed)
    return;

  if (ctx->frame->resume_at != _gum_exec_block_get_ic_entry (block)->code_start)
    return;

  exclusions_suspended = ctx->activation_target != NULL;
  if (exclusions_suspended)
    return;

  gum_exec_ctx_publish_ic_target (ctx, block, from, from_insn,
      GUM_IC_FALLBACK_CALL_TARGETS);
}

static void
gum_exec_ctx_publish_ic_target (GumExecCtx * ctx,
                                GumExecBlock * block,
                                GumExecBlock * from,
                                gpointer from_insn,
                                GumIcFallback fallback)
{
  GumIcEntry * entry;
  gboolean published;

  if (!gum_exec_ctx_may_now_backpatch (ctx, block))
    return;

  entry = _gum_exec_block_get_ic_entry (block);

  published = _gum_code_store_publish_ic_entry (ctx->store, from->ic_entries,
      entry);
  if (gum_exec_ctx_uses_branch_targets (ctx) &&
      _gum_code_store_publish_branch_target (ctx->store,
          (fallback == GUM_IC_FALLBACK_CALL_TARGETS)
              ? ctx->frame->call_targets
              : ctx->frame->jump_targets,
          entry))
  {
    published = TRUE;
  }
  if (!published)
    return;

  if (ctx->observer != NULL)
  {
    GumBackpatch p;

    p.type = (fallback == GUM_IC_FALLBACK_CALL_TARGETS)
        ? GUM_BACKPATCH_CALL_INLINE_CACHE
        : GUM_BACKPATCH_INLINE_CACHE;
    p.to = entry->real_start;
    p.from = gum_exec_block_encode_instruction_pointer (from,
        from->real_start);
    p.from_insn = from_insn;
    p.code_offset = 0;
    p.opened_prolog = GUM_PROLOG_CLOSED;

    gum_stalker_observer_notify_backpatch (ctx->observer, &p, sizeof (p));
  }
}

static void
gum_exec_block_virtualize_arm_svc_insn (GumExecBlock * block,
                                        GumGeneratorContext * gc)
{
#ifdef HAVE_LINUX
  GumExecCtx * ctx = gc->ctx;
  GumArmWriter * cw = gc->arm_writer;
  const cs_insn * insn = gc->instruction->ci;
  arm_cc cc = insn->detail->arm.cc;
  gconstpointer check_number = cw->code + 1;
  gconstpointer done = cw->code + 2;
# if __ARM_ARCH >= 7
  gconstpointer clone = cw->code + 3;
# else
  gconstpointer not_clone = cw->code + 3;
  GumArmWriter * cws = gc->arm_slow_writer;
  GumAddress clone_code;
  guint32 svc;
# endif

  if ((ctx->sink_mask & GUM_EXEC) != 0)
  {
    gum_exec_block_arm_open_prolog (block, gc);
    gum_exec_block_write_arm_exec_event_code (block, gc);
    gum_exec_block_arm_close_prolog (block, gc);
  }

  gum_generator_context_release_borrowed_regs (block, gc);

  if (cc != ARM_CC_AL)
  {
    gum_arm_writer_put_b_cond_label (cw, cc, check_number);
    gum_arm_writer_put_b_label (cw, done);
    gum_arm_writer_put_label (cw, check_number);
  }

# if __ARM_ARCH >= 7
  gum_arm_writer_put_mov_reg_cpsr (cw, ARM_REG_R6);
  gum_arm_writer_put_cmp_reg_imm (cw, ARM_REG_R7, __NR_clone);
  gum_arm_writer_put_b_cond_label (cw, ARM_CC_EQ, clone);
  gum_arm_writer_put_cmp_reg_imm (cw, ARM_REG_R7, __NR_vfork);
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
# else
  gum_arm_writer_commit_literals (cws);
  clone_code = cws->pc;

  svc = (GUINT32_FROM_LE (*(const guint32 *) insn->bytes) & 0x0fffffff) |
      0xe0000000;
  gum_exec_block_write_arm_svc_dispatch (ctx, cw, svc, clone_code,
      not_clone);

  gum_arm_writer_put_label (cw, done);

  gum_exec_block_write_arm_clone_svc (ctx, cws, svc, cw->pc,
      GUM_ADDRESS (gc->instruction->end));
# endif

  if (_gum_code_store_is_shareable (block->store))
  {
    gum_exec_block_arm_open_prolog (block, gc);
    gum_exec_block_write_arm_departure_check (block, gc);
    gum_exec_block_arm_close_prolog (block, gc);
  }

  gum_arm_relocator_skip_one (gc->arm_relocator);
#elif defined (HAVE_QNX)
  GumArmWriter * cw = gc->arm_writer;
  gconstpointer succeeded = cw->code + 1;

  gum_exec_block_dont_virtualize_arm_insn (block, gc);
  gum_arm_writer_put_b_label (cw, succeeded);

  gum_exec_block_write_arm_kernel_call_return (block, gc);
  gum_exec_block_write_arm_continuation (block,
      gc->instruction->end + GUM_KERNEL_CALL_ERROR_RETURN_OFFSET, gc);

  gum_arm_writer_put_label (cw, succeeded);
  gum_exec_block_write_arm_kernel_call_return (block, gc);
#else
  gum_exec_block_dont_virtualize_arm_insn (block, gc);
#endif
}

#if defined (HAVE_LINUX) && __ARM_ARCH < 7

static void
gum_exec_block_write_arm_svc_dispatch (GumExecCtx * ctx,
                                       GumArmWriter * cw,
                                       guint32 svc,
                                       GumAddress clone_code,
                                       gconstpointer not_clone)
{
  gum_arm_writer_put_mov_reg_cpsr (cw, ARM_REG_R6);
  gum_arm_writer_put_cmp_reg_imm (cw, ARM_REG_R7, __NR_clone);
  gum_arm_writer_put_instruction (cw, 0x135700be); /* cmpne r7, #190 */
  gum_arm_writer_put_instruction (cw, 0x12473e1b); /* subne r3, r7, #0x1b0 */
  gum_arm_writer_put_instruction (cw, 0x13530003); /* cmpne r3, #3 */
  gum_arm_writer_put_b_cond_label (cw, ARM_CC_NE, not_clone);
  gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_PC, clone_code);

  gum_arm_writer_put_label (cw, not_clone);
  gum_exec_ctx_write_arm_restore_svc_state (ctx, cw);
  gum_arm_writer_put_instruction (cw, svc);
}

static void
gum_exec_block_write_arm_clone_svc (GumExecCtx * ctx,
                                    GumArmWriter * cw,
                                    guint32 svc,
                                    GumAddress done,
                                    GumAddress child_resume)
{
  gconstpointer parent = cw->code + 1;
  gconstpointer child_exit = cw->code + 2;
  guint i;

  gum_exec_ctx_write_arm_load_frame (ctx, cw, ARM_REG_R3);
  gum_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_R6, ARM_REG_R3,
      G_STRUCT_OFFSET (GumExecCtxFrame, svc_cpsr));
  gum_arm_writer_put_mov_reg_reg_shift (cw, ARM_REG_R6, ARM_REG_R6,
      ARM_SFT_LSR, 27);
  gum_arm_writer_commit_literals (cw);

  gum_arm_writer_put_instruction (cw, 0xe08ff286); /* add pc, pc, r6, lsl #5 */
  gum_arm_writer_put_nop (cw);

  for (i = 0; i != GUM_CLONE_SVC_STANZA_COUNT; i++)
  {
    guint32 restore_flags = 0xe328f400 | (i << 3); /* msr cpsr_f, #i << 27 */

    gum_arm_writer_put_instruction (cw, restore_flags);
    gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R6, ARM_REG_R3,
        gum_scratch_shadow_offset (ARM_REG_R6));
    gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R3,
        gum_scratch_shadow_offset (ARM_REG_R3));
    gum_arm_writer_put_instruction (cw, svc);
    gum_arm_writer_put_cmp_reg_imm (cw, ARM_REG_R0, 0);
    gum_arm_writer_put_b_cond_label (cw, ARM_CC_NE, parent);
    gum_arm_writer_put_instruction (cw, restore_flags);
    gum_arm_writer_put_b_label (cw, child_exit);
  }

  gum_arm_writer_put_label (cw, parent);
  gum_exec_ctx_write_arm_load_frame (ctx, cw, ARM_REG_R3);
  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R3,
      G_STRUCT_OFFSET (GumExecCtxFrame, svc_cpsr));
  gum_arm_writer_put_mov_cpsr_reg (cw, ARM_REG_R3);
  gum_exec_ctx_write_arm_load_frame (ctx, cw, ARM_REG_R3);
  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R3,
      gum_scratch_shadow_offset (ARM_REG_R3));
  gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_PC, done);

  gum_arm_writer_put_label (cw, child_exit);
  gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_PC, child_resume);
}

#endif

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

  gum_generator_context_release_borrowed_regs (block, gc);

# if __ARM_ARCH < 7
  if ((cw->cpu_features & GUM_CPU_THUMB2) == 0)
  {
    gum_exec_block_write_thumb_svc_in_arm (block, gc);
    gum_thumb_relocator_skip_one (gc->thumb_relocator);
    return;
  }
# endif

  gum_thumb_writer_put_mov_reg_cpsr (cw, ARM_REG_R6);
  gum_thumb_writer_put_cmp_reg_imm (cw, ARM_REG_R7, __NR_clone);
  gum_thumb_writer_put_b_cond_label (cw, ARM_CC_EQ, clone);
  gum_thumb_writer_put_cmp_reg_imm (cw, ARM_REG_R7, __NR_vfork);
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

  if (_gum_code_store_is_shareable (block->store))
  {
    gum_exec_block_thumb_open_prolog (block, gc);
    gum_exec_block_write_thumb_departure_check (block, gc);
    gum_exec_block_thumb_close_prolog (block, gc);
  }

  gum_thumb_relocator_skip_one (gc->thumb_relocator);
#elif defined (HAVE_QNX)
  GumThumbWriter * cw = gc->thumb_writer;
  gconstpointer succeeded = cw->code + 1;

  gum_exec_block_dont_virtualize_thumb_insn (block, gc);
  gum_thumb_writer_put_b_label (cw, succeeded);
  gum_thumb_writer_put_nop (cw);

  gum_exec_block_write_thumb_kernel_call_return (block, gc);
  gum_exec_block_write_thumb_continuation (block,
      gc->instruction->end + GUM_KERNEL_CALL_ERROR_RETURN_OFFSET + 1, gc);

  gum_thumb_writer_put_label (cw, succeeded);
  gum_exec_block_write_thumb_kernel_call_return (block, gc);
#else
  gum_exec_block_dont_virtualize_thumb_insn (block, gc);
#endif
}

#ifdef HAVE_QNX

static void
gum_exec_block_write_arm_kernel_call_return (GumExecBlock * block,
                                             GumGeneratorContext * gc)
{
  if (!_gum_code_store_is_shareable (block->store))
    return;

  gum_exec_block_arm_open_prolog (block, gc);
  gum_exec_block_write_arm_departure_check (block, gc);
  gum_exec_block_arm_close_prolog (block, gc);
}

static void
gum_exec_block_write_thumb_kernel_call_return (GumExecBlock * block,
                                               GumGeneratorContext * gc)
{
  if (!_gum_code_store_is_shareable (block->store))
    return;

  gum_exec_block_thumb_open_prolog (block, gc);
  gum_exec_block_write_thumb_departure_check (block, gc);
  gum_exec_block_thumb_close_prolog (block, gc);
}

#endif

#if defined (HAVE_LINUX) && __ARM_ARCH < 7

static void
gum_exec_block_write_thumb_svc_in_arm (GumExecBlock * block,
                                       GumGeneratorContext * gc)
{
  GumExecCtx * ctx = gc->ctx;
  GumThumbWriter * cw = gc->thumb_writer;
  GumThumbWriter * cws = gc->thumb_slow_writer;
  const cs_insn * insn = gc->instruction->ci;
  GumArmWriter aw, asw;
  guint32 svc;
  GumAddress clone_code, done;

  svc = 0xef000000 | (GUINT16_FROM_LE (*(const guint16 *) insn->bytes) & 0xff);

  gum_thumb_writer_commit_literals (cws);
  if ((cws->pc & 3) != 0)
    gum_thumb_writer_put_nop (cws);
  clone_code = cws->pc;

  gum_thumb_writer_commit_literals (cw);
  gum_thumb_writer_put_arm_veneer_entry (cw);

  gum_arm_writer_init_within_thumb (&aw, cw);

  gum_exec_block_write_arm_svc_dispatch (ctx, &aw, svc, clone_code,
      aw.code + 1);
  done = aw.pc;
  gum_arm_writer_commit_literals (&aw);
  gum_arm_writer_put_ldr_reg_address (&aw, ARM_REG_PC, (aw.pc + 8) | 1);
  gum_arm_writer_flush (&aw);

  gum_thumb_writer_skip (cw, gum_arm_writer_offset (&aw));
  gum_arm_writer_clear (&aw);

  gum_arm_writer_init_within_thumb (&asw, cws);

  gum_exec_block_write_arm_clone_svc (ctx, &asw, svc, done,
      GUM_ADDRESS (gc->instruction->end + 1));
  gum_arm_writer_flush (&asw);

  gum_thumb_writer_skip (cws, gum_arm_writer_offset (&asw));
  gum_arm_writer_clear (&asw);
}

#endif

#ifdef HAVE_LINUX

static void
gum_exec_ctx_put_kuser_stubs (GumExecCtx * ctx,
                              GumArmWriter * cw)
{
  GumIcEntry * entries = (GumIcEntry *) cw->base;
  gconstpointer miss = cw->code + 1;
  guint i;

  gum_arm_writer_skip (cw,
      G_N_ELEMENTS (gum_kuser_helpers) * sizeof (GumIcEntry));

  for (i = 0; i != G_N_ELEMENTS (gum_kuser_helpers); i++)
  {
    entries[i].real_start = GSIZE_TO_POINTER (gum_kuser_helpers[i]);
    entries[i].code_start = GSIZE_TO_POINTER (cw->pc);
    gum_exec_ctx_put_kuser_stub (ctx, gum_kuser_helpers[i], miss, cw);
  }

  gum_arm_writer_put_label (cw, miss);
  gum_exec_ctx_put_kuser_return_miss (ctx, cw);
  gum_arm_writer_flush (cw);
}

static void
gum_exec_ctx_put_kuser_stub (GumExecCtx * ctx,
                             guint32 helper,
                             gconstpointer miss,
                             GumArmWriter * cw)
{
  gum_arm_writer_put_mov_reg_reg (cw, ARM_REG_R9, ARM_REG_LR);
  gum_exec_ctx_write_arm_load_frame (ctx, cw, ARM_REG_R3);
  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R3,
      gum_scratch_shadow_offset (ARM_REG_R3));
  gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_R11, helper);
  gum_arm_writer_put_call_reg (cw, ARM_REG_R11);
  gum_arm_writer_put_mov_reg_reg (cw, ARM_REG_LR, ARM_REG_R9);

  gum_exec_ctx_write_arm_load_frame (ctx, cw, ARM_REG_R11);
  gum_write_arm_branch_target_lookup (ctx->store,
      GUM_IC_FALLBACK_JUMP_TARGETS, miss, cw);
}

static void
gum_exec_ctx_put_kuser_return_miss (GumExecCtx * ctx,
                                    GumArmWriter * cw)
{
  gum_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_R9, ARM_REG_R11,
      G_STRUCT_OFFSET (GumExecCtxFrame, lookup_key));
  gum_exec_block_write_arm_ic_miss (cw);

  gum_exec_ctx_write_arm_prolog (ctx, cw, GUM_ARM_PROLOG_ATTACHED);

  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R2, ARM_REG_R10,
      GUM_FRAME_OFFSET_FROM_CPU_CONTEXT +
      G_STRUCT_OFFSET (GumExecCtxFrame, lookup_key));
  gum_exec_ctx_write_arm_load_ctx (cw, ARM_REG_R0);
  gum_arm_writer_put_call_address_with_arguments (cw,
      GUM_ADDRESS (GUM_ENTRYGATE (ret)), 4,
      GUM_ARG_REGISTER, ARM_REG_R0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (0),
      GUM_ARG_REGISTER, ARM_REG_R2,
      GUM_ARG_ADDRESS, GUM_ADDRESS (0));

  gum_exec_ctx_write_arm_load_ctx (cw, ARM_REG_R0);
  gum_arm_writer_put_call_address_with_arguments (cw,
      GUM_ADDRESS (gum_exec_ctx_publish_return_target), 1,
      GUM_ARG_REGISTER, ARM_REG_R0);

  gum_exec_ctx_write_arm_epilog_and_resume (ctx, cw);
}

static void
gum_exec_ctx_publish_kuser_stubs (GumExecCtx * ctx)
{
  GumIcEntry * entries;
  guint i;

  if (!gum_exec_ctx_uses_branch_targets (ctx) ||
      gum_exec_ctx_tracks_depth (ctx))
  {
    return;
  }

  entries = ctx->store->helpers[GUM_HELPER_KUSER_STUBS];

  for (i = 0; i != G_N_ELEMENTS (gum_kuser_helpers); i++)
  {
    GumIcEntry * entry = &entries[i];

    _gum_code_store_publish_branch_target (ctx->store,
        ctx->frame->jump_targets, entry);
    _gum_code_store_publish_branch_target (ctx->store,
        ctx->frame->call_targets, entry);
  }
}

static void
gum_exec_ctx_publish_return_target (GumExecCtx * ctx)
{
  GumExecBlock * block = ctx->current_block;
  GumIcEntry * entry;
  gboolean just_unfollowed;

  just_unfollowed = block == NULL;
  if (just_unfollowed)
    return;

  entry = _gum_exec_block_get_ic_entry (block);
  if (ctx->frame->resume_at != entry->code_start)
    return;

  if (!gum_exec_ctx_may_now_backpatch (ctx, block) ||
      !gum_exec_ctx_uses_branch_targets (ctx))
  {
    return;
  }

  _gum_code_store_publish_branch_target (ctx->store, ctx->frame->jump_targets,
      entry);
}

#endif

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

  gum_exec_ctx_write_arm_load_ctx (cw, ARM_REG_R0);
  gum_arm_writer_put_call_address_with_arguments (cw,
      GUM_ADDRESS (gum_exec_ctx_publish_kuser_stubs), 1,
      GUM_ARG_REGISTER, ARM_REG_R0);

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
  gum_exec_block_write_arm_call_switch_block (block, &ret_target,
      GUM_ENTRYGATE (ret), gc);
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
    if ((cw->cpu_features & GUM_CPU_THUMB2) == 0)
    {
      gum_thumb_writer_put_cmp_reg_imm (cw, ARM_REG_R0, 0);
      gum_thumb_writer_put_b_cond_label (cw, ARM_CC_NE, kuh);
    }
    else
    {
      gum_thumb_writer_put_cbnz_reg_label (cw, ARM_REG_R0, kuh);
    }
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

  gum_exec_ctx_write_thumb_load_ctx (cw, ARM_REG_R0);
  gum_thumb_writer_put_call_address_with_arguments (cw,
      GUM_ADDRESS (gum_exec_ctx_publish_kuser_stubs), 1,
      GUM_ARG_REGISTER, ARM_REG_R0);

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
      GUM_ENTRYGATE (ret), gc);
  gum_exec_block_thumb_close_prolog_and_resume (block, gc);

  gum_thumb_writer_put_breakpoint (cw);

  if (target->type != GUM_TARGET_DIRECT_ADDRESS)
    gum_thumb_writer_put_label (cw, not_kuh);
#endif
}

static void
gum_exec_block_write_arm_call_switch_block (
    GumExecBlock * block,
    const GumBranchTarget * target,
    GumExecCtxReplaceCurrentBlockFunc gate,
    GumGeneratorContext * gc)
{
  gum_exec_ctx_write_arm_mov_branch_target (gc->ctx, target, ARM_REG_R2, gc);
  gum_exec_ctx_write_arm_load_ctx (gc->arm_writer, ARM_REG_R0);
  gum_arm_writer_put_call_address_with_arguments (gc->arm_writer,
      GUM_ADDRESS (gate), 4,
      GUM_ARG_REGISTER, ARM_REG_R0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_REGISTER, ARM_REG_R2,
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));
}

static void
gum_exec_block_write_thumb_call_switch_block (
    GumExecBlock * block,
    const GumBranchTarget * target,
    GumExecCtxReplaceCurrentBlockFunc gate,
    GumGeneratorContext * gc)
{
  gum_exec_ctx_write_thumb_mov_branch_target (gc->ctx, target, ARM_REG_R2,
      gc);
  gum_exec_ctx_write_thumb_load_ctx (gc->thumb_writer, ARM_REG_R0);
  gum_thumb_writer_put_call_address_with_arguments (gc->thumb_writer,
      GUM_ADDRESS (gate), 4,
      GUM_ARG_REGISTER, ARM_REG_R0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_REGISTER, ARM_REG_R2,
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start) + 1);
}

static GumExecCtxReplaceCurrentBlockFunc
gum_select_entry_gate (const GumBranchTarget * target,
                       GumExecCtxReplaceCurrentBlockFunc direct_gate,
                       GumExecCtxReplaceCurrentBlockFunc indirect_gate)
{
  return (target->type == GUM_TARGET_DIRECT_ADDRESS)
      ? direct_gate
      : indirect_gate;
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

  gum_generator_context_lend_scratch_regs (gc,
      gum_instruction_written_scratch_mask (gc));
  gum_arm_relocator_write_all (gc->arm_relocator);
  gum_generator_context_collect_clobbered_regs (gc);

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

  gum_generator_context_lend_scratch_regs (gc,
      gum_instruction_touched_scratch_mask (gc));
  gum_thumb_relocator_write_all (gc->thumb_relocator);
  gum_generator_context_collect_clobbered_regs (gc);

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
    gconstpointer address = target->value.direct_address.address;

    if (call ? !gum_exec_block_excludes_call (block, address, gc)
        : !check (gc->ctx, address))
    {
      gum_arm_relocator_skip_one (gc->arm_relocator);
      return;
    }
  }

  if (target->type != GUM_TARGET_DIRECT_ADDRESS)
    gum_exec_block_write_arm_check_excluded (target, check, not_excluded, gc);

  if (call)
    gum_exec_block_write_arm_excluded_call (block, gc);
  else
    gum_exec_block_write_arm_excluded_jump (block, gc);

  if (target->type != GUM_TARGET_DIRECT_ADDRESS)
    gum_arm_writer_put_label (cw, not_excluded);
}

static void
gum_exec_block_write_arm_divert_excluded_call (GumExecBlock * block,
                                               const GumBranchTarget * target,
                                               GumArmWriter * fast_writer,
                                               GumGeneratorContext * gc)
{
  GumArmWriter * cw = gc->arm_writer;
  gconstpointer not_excluded = cw->code + 1;

  gum_exec_block_write_arm_check_excluded (target,
      gum_stalker_is_call_excluding, not_excluded, gc);
  gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_PC, fast_writer->pc);

  gc->arm_writer = fast_writer;
  gum_exec_block_write_arm_excluded_call (block, gc);
  gc->arm_writer = cw;

  gum_arm_writer_put_label (cw, not_excluded);
}

static void
gum_exec_block_write_arm_check_excluded (const GumBranchTarget * target,
                                         GumCheckExcludedFunc check,
                                         gconstpointer not_excluded,
                                         GumGeneratorContext * gc)
{
  GumArmWriter * cw = gc->arm_writer;

  gum_exec_ctx_write_arm_mov_branch_target (gc->ctx, target, ARM_REG_R1, gc);
  gum_exec_ctx_write_arm_load_ctx (cw, ARM_REG_R0);
  gum_arm_writer_put_call_address_with_arguments (cw,
      GUM_ADDRESS (check), 2,
      GUM_ARG_REGISTER, ARM_REG_R0,
      GUM_ARG_REGISTER, ARM_REG_R1);
  gum_arm_writer_put_cmp_reg_imm (cw, ARM_REG_R0, 0);
  gum_arm_writer_put_b_cond_label (cw, ARM_CC_EQ, not_excluded);
}

static void
gum_exec_block_write_arm_excluded_call (GumExecBlock * block,
                                        GumGeneratorContext * gc)
{
  GumArmWriter * cw = gc->arm_writer;

  gum_exec_ctx_write_arm_load_ctx (cw, ARM_REG_R0);
  gum_arm_writer_put_call_address_with_arguments (cw,
      GUM_ADDRESS (gum_exec_ctx_begin_call), 2,
      GUM_ARG_REGISTER, ARM_REG_R0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->end));

  gum_exec_block_arm_close_prolog (block, gc);

  /* Emit the original instruction (relocated) */
  gum_generator_context_withhold_scratch_regs (gc);
  gum_arm_relocator_write_one (gc->arm_relocator);

#ifdef GUM_HAVE_UNWIND_PC_TRANSLATION
  _gum_exec_block_add_excluded_call (block, cw->pc,
      cw->pc - GUM_ADDRESS (block->code_start), gc->instruction->end);
#endif

  gum_exec_ctx_write_arm_sync_shadow_from_live_regs (gc->ctx, cw,
      GUM_ADDRESS (gc->instruction->end));

  gum_exec_block_arm_open_prolog (block, gc);

  gum_exec_ctx_write_arm_load_ctx (cw, ARM_REG_R0);
  gum_arm_writer_put_call_address_with_arguments (cw,
      GUM_ADDRESS (gum_exec_ctx_end_call), 1,
      GUM_ARG_REGISTER, ARM_REG_R0);

  if (_gum_code_store_is_shareable (block->store))
    gum_exec_block_write_arm_departure_check (block, gc);

  gum_exec_block_write_arm_handle_continue (block, gc);
}

static void
gum_exec_block_write_arm_excluded_jump (GumExecBlock * block,
                                        GumGeneratorContext * gc)
{
  gum_exec_block_arm_close_prolog (block, gc);

  gum_generator_context_withhold_scratch_regs (gc);
  gum_arm_relocator_write_one (gc->arm_relocator);

  gum_exec_block_arm_open_prolog (block, gc);

  gum_exec_block_write_arm_handle_continue (block, gc);
}

static void
gum_exec_block_write_thumb_handle_excluded (GumExecBlock * block,
                                            const GumBranchTarget * target,
                                            gboolean call,
                                            GumGeneratorContext * gc)
{
  GumThumbWriter * cw = gc->thumb_writer;
  gsize unique_id = GPOINTER_TO_SIZE (cw->code) << 1;
  gconstpointer not_excluded = GSIZE_TO_POINTER (unique_id | 0);
  GumCheckExcludedFunc check;

  if (call)
    check = gum_stalker_is_call_excluding;
  else
    check = gum_stalker_is_branch_excluding;

  if (target->type == GUM_TARGET_DIRECT_ADDRESS)
  {
    gconstpointer address = target->value.direct_address.address;

    if (call ? !gum_exec_block_excludes_call (block, address, gc)
        : !check (gc->ctx, address))
    {
      return;
    }
  }

  if (target->type != GUM_TARGET_DIRECT_ADDRESS)
    gum_exec_block_write_thumb_check_excluded (target, check, not_excluded, gc);

  if (call)
    gum_exec_block_write_thumb_excluded_call (block, gc);
  else
    gum_exec_block_write_thumb_excluded_jump (block, gc);

  if (target->type != GUM_TARGET_DIRECT_ADDRESS)
    gum_thumb_writer_put_label (cw, not_excluded);
}

static void
gum_exec_block_write_thumb_divert_excluded_call (
    GumExecBlock * block,
    const GumBranchTarget * target,
    GumThumbWriter * fast_writer,
    GumGeneratorContext * gc)
{
  GumThumbWriter * cw = gc->thumb_writer;
  gsize unique_id = GPOINTER_TO_SIZE (cw->code) << 1;
  gconstpointer not_excluded = GSIZE_TO_POINTER (unique_id | 0);

  gum_exec_block_write_thumb_check_excluded (target,
      gum_stalker_is_call_excluding, not_excluded, gc);
  gum_thumb_writer_put_ldr_reg_address (cw, ARM_REG_R0,
      fast_writer->pc | 1);
  gum_thumb_writer_put_bx_reg (cw, ARM_REG_R0);

  gc->thumb_writer = fast_writer;
  gum_exec_block_write_thumb_excluded_call (block, gc);
  gc->thumb_writer = cw;

  gum_thumb_writer_put_label (cw, not_excluded);
}

static void
gum_exec_block_write_thumb_check_excluded (const GumBranchTarget * target,
                                           GumCheckExcludedFunc check,
                                           gconstpointer not_excluded,
                                           GumGeneratorContext * gc)
{
  GumThumbWriter * cw = gc->thumb_writer;
  gsize unique_id = GPOINTER_TO_SIZE (cw->code) << 1;
  gconstpointer is_excluded = GSIZE_TO_POINTER (unique_id | 1);

  gum_exec_ctx_write_thumb_mov_branch_target (gc->ctx, target, ARM_REG_R1,
      gc);
  gum_exec_ctx_write_thumb_load_ctx (cw, ARM_REG_R0);
  gum_thumb_writer_put_call_address_with_arguments (cw,
      GUM_ADDRESS (check), 2,
      GUM_ARG_REGISTER, ARM_REG_R0,
      GUM_ARG_REGISTER, ARM_REG_R1);
  if ((cw->cpu_features & GUM_CPU_THUMB2) == 0)
  {
    gum_thumb_writer_put_cmp_reg_imm (cw, ARM_REG_R0, 0);
    gum_thumb_writer_put_b_cond_label (cw, ARM_CC_NE, is_excluded);
  }
  else
  {
    gum_thumb_writer_put_cbnz_reg_label (cw, ARM_REG_R0, is_excluded);
  }
  gum_thumb_writer_put_b_label (cw, not_excluded);
  gum_thumb_writer_put_label (cw, is_excluded);
}

static void
gum_exec_block_write_thumb_excluded_call (GumExecBlock * block,
                                          GumGeneratorContext * gc)
{
  GumThumbWriter * cw = gc->thumb_writer;

  gum_exec_ctx_write_thumb_load_ctx (cw, ARM_REG_R0);
  gum_thumb_writer_put_call_address_with_arguments (cw,
      GUM_ADDRESS (gum_exec_ctx_begin_call), 2,
      GUM_ARG_REGISTER, ARM_REG_R0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->end + 1));

  gum_exec_block_thumb_close_prolog (block, gc);

  gum_generator_context_withhold_scratch_regs (gc);
  gum_thumb_relocator_copy_one (gc->thumb_relocator);

#ifdef GUM_HAVE_UNWIND_PC_TRANSLATION
  _gum_exec_block_add_excluded_call (block, cw->pc,
      cw->pc - GUM_ADDRESS (block->code_start), gc->instruction->end);
#endif

  gum_exec_ctx_write_thumb_sync_shadow_from_live_regs (gc->ctx, cw,
      GUM_ADDRESS (gc->instruction->end) + 1);

  gum_exec_block_thumb_open_prolog (block, gc);

  gum_exec_ctx_write_thumb_load_ctx (cw, ARM_REG_R0);
  gum_thumb_writer_put_call_address_with_arguments (cw,
      GUM_ADDRESS (gum_exec_ctx_end_call), 1,
      GUM_ARG_REGISTER, ARM_REG_R0);

  if (_gum_code_store_is_shareable (block->store))
    gum_exec_block_write_thumb_departure_check (block, gc);

  gum_exec_block_write_thumb_handle_continue (block, gc);
}

static void
gum_exec_block_write_arm_departure_check (GumExecBlock * block,
                                          GumGeneratorContext * gc)
{
  GumArmWriter * cw = gc->arm_writer;
  gconstpointer keep_following = cw->code + 1;

  gum_exec_ctx_write_arm_load_ctx (cw, ARM_REG_R0);
  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R1, ARM_REG_R0,
      G_STRUCT_OFFSET (GumExecCtx, state));
  gum_arm_writer_put_cmp_reg_imm (cw, ARM_REG_R1,
      GUM_EXEC_CTX_UNFOLLOW_PENDING);
  gum_arm_writer_put_b_cond_label (cw, ARM_CC_NE, keep_following);

  gum_arm_writer_put_call_address_with_arguments (cw,
      GUM_ADDRESS (GUM_ENTRYGATE (jmp_imm)), 4,
      GUM_ARG_REGISTER, ARM_REG_R0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->end),
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));
  gum_exec_block_arm_close_prolog_and_resume (block, gc);

  gum_arm_writer_put_label (cw, keep_following);
}

static void
gum_exec_block_write_thumb_departure_check (GumExecBlock * block,
                                            GumGeneratorContext * gc)
{
  GumThumbWriter * cw = gc->thumb_writer;
  gconstpointer depart = cw->code + 1;
  gconstpointer keep_following = cw->code + 2;

  gum_exec_ctx_write_thumb_load_ctx (cw, ARM_REG_R0);
  gum_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R1, ARM_REG_R0,
      G_STRUCT_OFFSET (GumExecCtx, state));
  gum_thumb_writer_put_cmp_reg_imm (cw, ARM_REG_R1,
      GUM_EXEC_CTX_UNFOLLOW_PENDING);
  gum_thumb_writer_put_b_cond_label (cw, ARM_CC_EQ, depart);
  gum_thumb_writer_put_b_label (cw, keep_following);

  gum_thumb_writer_put_label (cw, depart);
  gum_thumb_writer_put_call_address_with_arguments (cw,
      GUM_ADDRESS (GUM_ENTRYGATE (jmp_imm)), 4,
      GUM_ARG_REGISTER, ARM_REG_R0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->end + 1),
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));
  gum_exec_block_thumb_close_prolog_and_resume (block, gc);

  gum_thumb_writer_put_label (cw, keep_following);
}

static void
gum_exec_block_write_thumb_excluded_jump (GumExecBlock * block,
                                          GumGeneratorContext * gc)
{
  gum_exec_block_thumb_close_prolog (block, gc);

  gum_generator_context_withhold_scratch_regs (gc);
  gum_thumb_relocator_copy_one (gc->thumb_relocator);

  gum_exec_block_thumb_open_prolog (block, gc);

  gum_exec_block_write_thumb_handle_continue (block, gc);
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
      GUM_ADDRESS (GUM_ENTRYGATE (jmp_imm)), 4,
      GUM_ARG_REGISTER, ARM_REG_R0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->end),
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));

  if (ec->stalker->trust_threshold >= 0)
  {
    gum_exec_block_write_arm_backpatch_call (block, link_offset,
        gc->instruction->end, gc);
  }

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
  gconstpointer not_taken = cw->code + 3;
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
  else if (cc != ARM_CC_AL && (cw->cpu_features & GUM_CPU_THUMB2) == 0)
  {
    gum_thumb_writer_commit_literals (cw);
    gum_thumb_writer_put_b_cond_label (cw, ((cc - 1) ^ 1) + 1, not_taken);
    gum_thumb_writer_put_b_label (cw, taken);
    gum_thumb_writer_put_label (cw, not_taken);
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
      GUM_ADDRESS (GUM_ENTRYGATE (jmp_imm)), 4,
      GUM_ARG_REGISTER, ARM_REG_R0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->end + 1),
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start + 1));

  if (ec->stalker->trust_threshold >= 0)
  {
    gum_exec_block_write_thumb_backpatch_call (block, link_offset,
        gc->instruction->end + 1, gc);
  }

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
    gum_generator_context_release_borrowed_regs (block, gc);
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
    gum_generator_context_release_borrowed_regs (block, gc);
  }

  return gum_exec_block_write_thumb_link_site (block, gc);
}

static gsize
gum_exec_block_write_arm_link_site (GumExecBlock * block,
                                    GumGeneratorContext * gc)
{
  GumArmWriter * cw = gc->arm_writer;
  GumAddress slow_code = gc->arm_slow_writer->pc;
  gsize link_offset;

  gum_arm_writer_commit_literals (cw);

  gum_arm_writer_put_instruction (cw, 0xe51ff004); /* ldr pc, [pc, #-4] */
  link_offset = cw->pc - GUM_ADDRESS (block->code_start);
  _gum_arm_writer_put_address (cw, slow_code);

  return link_offset;
}

static gsize
gum_exec_block_write_thumb_link_site (GumExecBlock * block,
                                      GumGeneratorContext * gc)
{
  GumThumbWriter * cw = gc->thumb_writer;
  GumAddress slow_code = gc->thumb_slow_writer->pc | 1;
  gsize link_offset;

  gum_thumb_writer_commit_literals (cw);

  if ((cw->cpu_features & GUM_CPU_THUMB2) == 0)
  {
    gum_thumb_writer_put_arm_veneer_entry (cw);
    gum_thumb_writer_put_arm_instruction (cw,
        0xe51ff004); /* ldr pc, [pc, #-4] */
  }
  else
  {
    if (cw->pc % 4 != 0)
      gum_thumb_writer_put_nop (cw);
    gum_thumb_writer_put_instruction_wide (cw,
        0xf8df, 0xf000); /* ldr pc, [pc] */
  }
  link_offset = cw->pc - GUM_ADDRESS (block->code_start);
  _gum_thumb_writer_put_address (cw, slow_code);

  return link_offset;
}

static gsize
gum_exec_block_write_arm_call_link_site (GumExecBlock * block,
                                         gpointer ret_real_address,
                                         GumGeneratorContext * gc)
{
  GumArmWriter * cw = gc->arm_writer;
  GumAddress slow_code = gc->arm_slow_writer->pc;
  gsize link_offset;

  gum_arm_writer_commit_literals (cw);

  gum_arm_writer_put_instruction (cw, 0xe59fe004); /* ldr lr, [pc, #4]  */
  gum_arm_writer_put_instruction (cw, 0xe51ff004); /* ldr pc, [pc, #-4] */
  link_offset = cw->pc - GUM_ADDRESS (block->code_start);
  _gum_arm_writer_put_address (cw, slow_code);
  _gum_arm_writer_put_address (cw, GUM_ADDRESS (ret_real_address));

  return link_offset;
}

static gsize
gum_exec_block_write_thumb_call_link_site (GumExecBlock * block,
                                           gpointer ret_real_address,
                                           GumGeneratorContext * gc)
{
  GumThumbWriter * cw = gc->thumb_writer;
  GumAddress slow_code = gc->thumb_slow_writer->pc | 1;
  gsize link_offset;

  gum_thumb_writer_commit_literals (cw);

  if ((cw->cpu_features & GUM_CPU_THUMB2) == 0)
  {
    gum_thumb_writer_put_arm_veneer_entry (cw);
    gum_thumb_writer_put_arm_instruction (cw,
        0xe59fe004); /* ldr lr, [pc, #4]  */
    gum_thumb_writer_put_arm_instruction (cw,
        0xe51ff004); /* ldr pc, [pc, #-4] */
  }
  else
  {
    if (cw->pc % 4 != 0)
      gum_thumb_writer_put_nop (cw);
    gum_thumb_writer_put_instruction_wide (cw,
        0xf8df, 0xe008); /* ldr lr, [pc, #8] */
    gum_thumb_writer_put_instruction_wide (cw,
        0xf8df, 0xf000); /* ldr pc, [pc] */
  }
  link_offset = cw->pc - GUM_ADDRESS (block->code_start);
  _gum_thumb_writer_put_address (cw, slow_code);
  _gum_thumb_writer_put_address (cw, GUM_ADDRESS (ret_real_address));

  return link_offset;
}

static void
gum_exec_block_write_arm_backpatch_call (GumExecBlock * block,
                                         gsize link_offset,
                                         gconstpointer target,
                                         GumGeneratorContext * gc)
{
  GumArmWriter * cw = gc->arm_writer;

  gum_exec_block_note_link (block, link_offset, target);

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
                                           gconstpointer target,
                                           GumGeneratorContext * gc)
{
  GumThumbWriter * cw = gc->thumb_writer;

  gum_exec_block_note_link (block, link_offset, target);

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
gum_exec_block_note_link (GumExecBlock * block,
                          gsize link_offset,
                          gconstpointer target)
{
  _gum_block_recorder_note_link (&block->store->recorder, block,
      GUM_ADDRESS (block->code_start) + link_offset, target);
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

  if (gc->arm_writer != gc->arm_slow_writer)
  {
    gum_exec_block_arm_close_prolog (block, gc);
    gum_exec_block_write_arm_continuation (block, gc->instruction->end, gc);
    return;
  }

  gum_exec_block_write_arm_call_continuation_gate (block,
      gc->instruction->end, gc);

  gum_exec_block_arm_close_prolog_and_resume (block, gc);
}

static void
gum_exec_block_write_thumb_handle_continue (GumExecBlock * block,
                                            GumGeneratorContext * gc)
{
  if (gc->thumb_writer != gc->thumb_slow_writer)
  {
    gum_exec_block_thumb_close_prolog (block, gc);
    gum_exec_block_write_thumb_continuation (block, gc->instruction->end + 1,
        gc);
    return;
  }

  gum_exec_block_write_thumb_call_continuation_gate (block,
      gc->instruction->end + 1, gc);

  gum_exec_block_thumb_close_prolog_and_resume (block, gc);
}

static void
gum_exec_block_write_arm_continuation (GumExecBlock * block,
                                       gpointer real_address,
                                       GumGeneratorContext * gc)
{
  GumArmWriter * cw = gc->arm_writer;
  gsize link_offset;

  link_offset = gum_exec_block_write_arm_link_site (block, gc);

  gc->arm_writer = gc->arm_slow_writer;

  gum_exec_block_arm_open_prolog (block, gc);

  gum_exec_block_write_arm_call_continuation_gate (block, real_address, gc);

  if (gc->ctx->stalker->trust_threshold >= 0)
  {
    gum_exec_block_write_arm_backpatch_call (block, link_offset, real_address,
        gc);
  }

  gum_exec_block_arm_close_prolog_and_resume (block, gc);

  gc->arm_writer = cw;
}

static void
gum_exec_block_write_thumb_continuation (GumExecBlock * block,
                                         gpointer real_address,
                                         GumGeneratorContext * gc)
{
  GumThumbWriter * cw = gc->thumb_writer;
  gsize link_offset;

  link_offset = gum_exec_block_write_thumb_link_site (block, gc);

  gc->thumb_writer = gc->thumb_slow_writer;

  gum_exec_block_thumb_open_prolog (block, gc);

  gum_exec_block_write_thumb_call_continuation_gate (block, real_address, gc);

  if (gc->ctx->stalker->trust_threshold >= 0)
  {
    gum_exec_block_write_thumb_backpatch_call (block, link_offset,
        real_address, gc);
  }

  gum_exec_block_thumb_close_prolog_and_resume (block, gc);

  gc->thumb_writer = cw;
}

static void
gum_exec_block_write_arm_call_continuation_gate (GumExecBlock * block,
                                                 gpointer real_address,
                                                 GumGeneratorContext * gc)
{
  gum_exec_ctx_write_arm_load_ctx (gc->arm_writer, ARM_REG_R0);
  gum_arm_writer_put_call_address_with_arguments (gc->arm_writer,
      GUM_ADDRESS (GUM_ENTRYGATE (jmp_continuation)), 4,
      GUM_ARG_REGISTER, ARM_REG_R0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_ADDRESS, GUM_ADDRESS (real_address),
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));
}

static void
gum_exec_block_write_thumb_call_continuation_gate (GumExecBlock * block,
                                                   gpointer real_address,
                                                   GumGeneratorContext * gc)
{
  gum_exec_ctx_write_thumb_load_ctx (gc->thumb_writer, ARM_REG_R0);
  gum_thumb_writer_put_call_address_with_arguments (gc->thumb_writer,
      GUM_ADDRESS (GUM_ENTRYGATE (jmp_continuation)), 4,
      GUM_ARG_REGISTER, ARM_REG_R0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_ADDRESS, GUM_ADDRESS (real_address),
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start + 1));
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

static gboolean
gum_exec_ctx_tracks_depth (GumExecCtx * ctx)
{
  return (ctx->sink_mask & (GUM_CALL | GUM_RET)) != 0;
}

static void
gum_exec_block_write_arm_push_stack_frame (GumExecBlock * block,
                                           gpointer ret_real_address,
                                           GumGeneratorContext * gc)
{
  if (!gum_exec_ctx_tracks_depth (gc->ctx))
    return;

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
  if (!gum_exec_ctx_tracks_depth (gc->ctx))
    return;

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
  if (!gum_exec_ctx_tracks_depth (gc->ctx))
    return;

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
  if (!gum_exec_ctx_tracks_depth (gc->ctx))
    return;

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
    block->store->recorder.cacheable = FALSE;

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
  gum_generator_context_release_borrowed_regs (block, gc);
  gum_exec_ctx_write_arm_prolog (gc->ctx, gc->arm_writer,
      GUM_ARM_PROLOG_ATTACHED);
}

static void
gum_exec_block_thumb_open_prolog (GumExecBlock * block,
                                  GumGeneratorContext * gc)
{
  gum_generator_context_release_borrowed_regs (block, gc);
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

static gpointer
gum_find_thread_exit_implementation (void)
{
#if defined (HAVE_GLIBC)
  return _gum_linux_find_thread_terminate_impl ();
#elif defined (HAVE_ANDROID) || defined (HAVE_QNX)
  return GSIZE_TO_POINTER (gum_module_find_export_by_name (
        gum_process_get_libc_module (),
        "pthread_exit"));
#elif defined (G_OS_NONE)
  return gum_barebone_query_thread_exit_routine ();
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
  guint i;

  for (i = 0; i != G_N_ELEMENTS (gum_kuser_helpers); i++)
  {
    if (GPOINTER_TO_SIZE (address) == gum_kuser_helpers[i])
      return TRUE;
  }
#endif

  return FALSE;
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

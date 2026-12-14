/*
 * Copyright (C) 2014-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2017 Antonio Ken Iannillo <ak.iannillo@gmail.com>
 * Copyright (C) 2019 John Coates <john@johncoates.dev>
 * Copyright (C) 2023 Håvard Sørbø <havard@hsorbo.no>
 * Copyright (C) 2024 Francesco Tamagni <mrmacete@protonmail.ch>
 * Copyright (C) 2024 Alex Soler <asoler@nowsecure.com>
 * Copyright (C) 2024 Sai Cao <1665673333@qq.com>
 * Copyright (C) 2026 Christopher Pruijsen <christopher.pruijsen@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumstalker.h"

#include "gum-init.h"
#include "gumarm64reader.h"
#include "gumarm64relocator.h"
#include "gumarm64writer.h"
#include "gumarm64writer-priv.h"
#include "gumcodestore-priv.h"
#include "gummemory-priv.h"
#include "gummemory.h"
#include "gumspinlock.h"
#include "gumstalker-priv.h"
#include "gumstalkerbackend-priv.h"
#include "gumstalkercache-priv.h"
#include "gumunwindbroker.h"

#ifdef HAVE_PTRAUTH
# include <ptrauth.h>
#endif
#include "gummetalhash.h"
#include "gumstalkercache.h"
#ifdef HAVE_LINUX
# include "guminterceptor.h"
#endif
#ifdef G_OS_NONE
# include "gum/gumbarebone.h"
#endif

#include <stdlib.h>
#include <string.h>
#ifdef HAVE_LINUX
# include <unwind.h>
# include <sys/syscall.h>
# ifndef __NR_clone3
#  define __NR_clone3 435
# endif
#endif

#define GUM_STALKER_STACK_SIZE (256 * 1024)
#define GUM_USER_DATA_REG_BOTTOM ARM64_REG_X23
#define PROLOG_SAVED_X19_OFFSET 0
#define PROLOG_SAVED_X20_OFFSET 8
#define PROLOG_SAVED_LR_OFFSET 16
#define PROLOG_SAVED_SP_OFFSET 32
#define PROLOG_SAVED_CTX_OFFSET 40
#define GUM_CODE_SLAB_SIZE_INITIAL  (128 * 1024)
#define GUM_POOL_SLAB_SIZE_INITIAL  (64 * 1024)
#define GUM_SLOW_SLAB_SIZE_INITIAL  (128 * 1024)
#define GUM_LITERAL_MAX_DISTANCE    (1024 * 1024)
#define GUM_DATA_SLAB_SIZE_INITIAL  (GUM_CODE_SLAB_SIZE_INITIAL / 5)
#define GUM_DATA_SLAB_SIZE_DYNAMIC  (4 * 1024 * 1024 / 5)
#define GUM_SCRATCH_SLAB_SIZE       16384
#define GUM_DIRECT_BRANCH_REACH     (128 * 1024 * 1024)
#define GUM_SHARED_CODE_RANGE_SIZE  GUM_DIRECT_BRANCH_REACH
#define GUM_PRIVATE_CODE_RANGE_SIZE (32 * 1024 * 1024)
#define GUM_EXEC_BLOCK_MIN_CAPACITY 2048
#define GUM_TAIL_SIZE               32

#define GUM_EXEC_CTX_CELL           0
#define GUM_EXEC_CTX_CELL_SPILL     1
#define GUM_EXEC_CTX_N_CELLS        2
#define GUM_EXEC_CTX_COOKIE         G_GUINT64_CONSTANT (0xffffffffff0000)
#define GUM_SUB_IMM_LIMIT           4096
#define GUM_LDR_OFFSET_LIMIT        (4096 * 8)
#define GUM_ARM64_MOVN_IMM          0x92800000
#define GUM_ARM64_MOVZ_IMM          0xd2800000

#define GUM_INSTRUCTION_OFFSET_NONE (-1)

#define GUM_LDR_X22_LITERAL             0x58000016
#define GUM_LDR_X16_LITERAL             0x58000010
#define GUM_ADRP_X17                    0x90000011
#define GUM_LDR_X17_X17_OFFSET          0xf9400231
#define GUM_B_IMM                       0x14000000
#define GUM_NOP                         0xd503201f
#define GUM_STLR_W17_X16                0x889ffe11
#define GUM_STLR_WZR_X17                0x889ffe3f
#define GUM_LDR_X16_TAIL_LITERAL        0x58000090
#define GUM_LDR_X17_TAIL_LITERAL        0x580000b1
#define GUM_BRK                         0xd4200000
#define GUM_ADR_X16                     0x10000010
#define GUM_PACIASP                     0xd503233f
#define GUM_PACIBSP                     0xd503237f
#define GUM_PACIB_X16_SP                0xdac107f0
#define GUM_XPACLRI                     0xd50320ff
#if defined (HAVE_WINDOWS) || defined (HAVE_DARWIN)
# define GUM_PAC_RETURN_ADDRESS         GUM_PACIBSP
# define GUM_PAC_RETURN_ADDRESS_ASM     "hint #27"
#else
# define GUM_PAC_RETURN_ADDRESS         GUM_PACIASP
# define GUM_PAC_RETURN_ADDRESS_ASM     "hint #25"
#endif

typedef enum _GumSuccession GumSuccession;
typedef struct _GumInfectContext GumInfectContext;
typedef struct _GumDisinfectContext GumDisinfectContext;
typedef struct _GumResumeCheck GumResumeCheck;
typedef struct _GumActivation GumActivation;
typedef enum _GumRunHijackOutcome GumRunHijackOutcome;
typedef struct _GumRunHijack GumRunHijack;
typedef struct _GumRunNeighbor GumRunNeighbor;
typedef struct _GumTailPage GumTailPage;
typedef struct _GumCallProbe GumCallProbe;

typedef void (* GumExecHelperWriteFunc) (GumExecCtx * ctx, GumArm64Writer * cw);
typedef gpointer (* GumExecCtxReplaceCurrentBlockFunc) (GumExecCtx * ctx,
    GumExecBlock * block, gpointer start_address, gpointer from_insn);

typedef guint GumPrologType;
typedef guint GumCodeContext;
typedef guint GumIteratorState;
typedef struct _GumGeneratorContext GumGeneratorContext;
typedef struct _GumInstruction GumInstruction;
typedef struct _GumBranchTarget GumBranchTarget;

typedef guint GumVirtualizationRequirements;
typedef guint GumBackpatchType;
typedef guint GumInlineCacheFallback;

typedef struct _GumBackpatchCall GumBackpatchCall;
typedef struct _GumBackpatchJmp GumBackpatchJmp;
typedef struct _GumBackpatchInlineCache GumBackpatchInlineCache;
typedef struct _GumBackpatchExcludedCall GumBackpatchExcludedCall;
typedef struct _GumBackpatchJumpTarget GumBackpatchJumpTarget;
typedef struct _GumBackpatchCallTarget GumBackpatchCallTarget;

typedef struct _GumFollowResult GumFollowResult;
typedef struct _GumGlueResult GumGlueResult;

#ifdef HAVE_LINUX
typedef struct _Unwind_Exception _Unwind_Exception;
typedef struct _Unwind_Context _Unwind_Context;
struct dwarf_eh_bases;
#endif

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

struct _GumInfectContext
{
  GumStalker * stalker;
  GumExecCtx * exec_ctx;
};

struct _GumDisinfectContext
{
  GumExecCtx * exec_ctx;
  gboolean success;
};

struct _GumResumeCheck
{
  GumExecCtx * exec_ctx;
  gboolean resuming;
};

enum _GumRunHijackOutcome
{
  GUM_RUN_HIJACKED,
  GUM_RUN_BUSY,
  GUM_RUN_NEEDS_TAIL_PAGE,
};

struct _GumRunHijack
{
  GumExecCtx * ctx;
  GumExecCtx * follow_ctx;
  GArray * neighbors;
  GPtrArray * stores;
  gboolean may_fall_back;
  GumRunHijackOutcome outcome;
  gconstpointer wanted_tail_site;
};

struct _GumRunNeighbor
{
  GumExecCtx * ctx;
  gconstpointer thunks;
  gconstpointer infect_body;
  GumExecCtxPurpose purpose;
  gpointer tail_slot;
  gssize writable_delta;
};

struct _GumTailPage
{
  gpointer base;
  gssize writable_delta;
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

enum _GumExecCtxState
{
  GUM_EXEC_CTX_DEPARTED,
  GUM_EXEC_CTX_ACTIVE,
  GUM_EXEC_CTX_UNFOLLOW_PENDING,
  GUM_EXEC_CTX_DESTROY_PENDING,
};

enum _GumExecCtxPurpose
{
  GUM_EXEC_CTX_FOR_FOLLOW,
  GUM_EXEC_CTX_FOR_RUN_ON_THREAD
};

enum _GumPrologType
{
  GUM_PROLOG_NONE,
  GUM_PROLOG_MINIMAL,
  GUM_PROLOG_FULL
};

enum _GumCodeContext
{
  GUM_CODE_INTERRUPTIBLE,
  GUM_CODE_UNINTERRUPTIBLE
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
  GumArm64Relocator * relocator;
  GumArm64Writer * code_writer;
  GumArm64Writer * slow_writer;
  gpointer continuation_real_address;
  GumPrologType opened_prolog;
  arm64_reg user_data_reg;
  gconstpointer activation_target;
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
  GumVirtualizationRequirements requirements;
  GumIteratorState state;
  gsize data_size;
};

struct _GumBranchTarget
{
  gpointer origin_ip;

  gpointer absolute_address;
  gssize relative_offset;

  arm64_reg reg;
};

enum _GumVirtualizationRequirements
{
  GUM_REQUIRE_NOTHING          = 0,
  GUM_REQUIRE_RELOCATION       = 1 << 0,
};

enum _GumBackpatchType
{
  GUM_BACKPATCH_CALL,
  GUM_BACKPATCH_JMP,
  GUM_BACKPATCH_INLINE_CACHE,
  /*
   * On AArch64, immediate branches have limited range, and therefore indirect
   * branches are common. We therefore need to check dynamically whether these
   * are to excluded ranges to avoid stalking large amounts of code
   * unnecessarily.
   *
   * However, calling _gum_stalker_is_excluding() repeatedly whenever an
   * indirect call is encountered would be expensive since it would be necessary
   * to open and close a prolog to preserve the register state. We therefore
   * backpatch any excluded calls into the same inline cache used for
   * translating real addresses into their instrumented blocks. We do this by
   * setting the real and instrumented addresses the same.
   *
   * However, since all instructions in AArch64 are 32-bits in length and 32-bit
   * aligned, we use the low bit of the instrumented address as a marker that
   * the call is to an excluded range, and we can therefore handle it
   * accordingly.
   *
   * Note, however, that unlike when we do something similar to handle returns
   * into the slab, we are dealing with real rather than instrumented addresses
   * for our excluded calls. Since the forkserver and it's child both share the
   * same address space, we can be certain that these real addresses will be the
   * same. Therefore unlike returns into the slab, these can also be prefetched.
   */
  GUM_BACKPATCH_EXCLUDED_CALL,
  GUM_BACKPATCH_JUMP_TARGET,
  GUM_BACKPATCH_CALL_TARGET,
};

struct _GumBackpatchCall
{
  gsize code_offset;
  GumPrologType opened_prolog;
  gpointer ret_real_address;
};

struct _GumBackpatchJmp
{
  gsize code_offset;
  GumPrologType opened_prolog;
};

struct _GumBackpatchInlineCache
{
  guint8 dummy;
};

struct _GumBackpatchExcludedCall
{
  guint8 dummy;
};

struct _GumBackpatchJumpTarget
{
  guint8 dummy;
};

struct _GumBackpatchCallTarget
{
  guint8 dummy;
};

struct _GumBackpatch
{
  GumBackpatchType type;
  gpointer to;
  gpointer from;
  gpointer from_insn;

  union
  {
    GumBackpatchCall call;
    GumBackpatchJmp jmp;
    GumBackpatchInlineCache inline_cache;
    GumBackpatchExcludedCall excluded_call;
    GumBackpatchJumpTarget jump_target;
    GumBackpatchCallTarget call_target;
  };
};

enum _GumInlineCacheFallback
{
  GUM_INLINE_CACHE_FALLBACK_JUMP_TARGETS,
  GUM_INLINE_CACHE_FALLBACK_CALL_TARGETS,
};

struct _GumFollowResult
{
  gpointer scratch_shadow;
  gpointer resume_at;
};

struct _GumGlueResult
{
  gpointer resume_at;
  gpointer return_address;
};

enum _GumArm64FixupForm
{
  GUM_ARM64_FIXUP_FORM_INSN = GUM_CACHED_FIXUP_FORM_BACKEND_FIRST,
  GUM_ARM64_FIXUP_FORM_PAGE_OFFSET,
};

static void gum_stalker_unwind_translator_iface_init (gpointer iface,
    gpointer iface_data);
static gboolean gum_query_return_addresses_are_signed (void);
static guint64 gum_sign_return_address (guint64 address);
static guint gum_query_code_address_bits (void);
#ifdef HAVE_WINDOWS
static guint64 gum_apply_to_link_register (guint32 insn, guint64 value);
#endif
static void gum_stalker_dispose (GObject * object);
static void gum_stalker_finalize (GObject * object);
static void gum_stalker_get_property (GObject * object, guint property_id,
    GValue * value, GParamSpec * pspec);
static void gum_stalker_set_property (GObject * object, guint property_id,
    const GValue * value, GParamSpec * pspec);

G_STATIC_ASSERT (G_STRUCT_OFFSET (GumExecCtx, follow_return_address) ==
    G_STRUCT_OFFSET (GumExecCtx, scratch_shadow) + 8 * GUM_SCRATCH_REG_COUNT);
G_STATIC_ASSERT (GUM_CODE_SLAB_SIZE_INITIAL + GUM_POOL_SLAB_SIZE_INITIAL <=
    GUM_LITERAL_MAX_DISTANCE);
G_STATIC_ASSERT (GUM_POOL_SLAB_SIZE_INITIAL + GUM_SLOW_SLAB_SIZE_INITIAL <=
    GUM_LITERAL_MAX_DISTANCE);
G_STATIC_ASSERT (GUM_STALKER_CODE_SLAB_SIZE_DYNAMIC +
    GUM_STALKER_POOL_SLAB_SIZE_DYNAMIC <= GUM_LITERAL_MAX_DISTANCE);
G_STATIC_ASSERT (GUM_STALKER_POOL_SLAB_SIZE_DYNAMIC +
    GUM_STALKER_SLOW_SLAB_SIZE_DYNAMIC <= GUM_LITERAL_MAX_DISTANCE);
G_STATIC_ASSERT (GUM_SHARED_CODE_RANGE_SIZE <= GUM_DIRECT_BRANCH_REACH);
G_STATIC_ASSERT (GUM_PRIVATE_CODE_RANGE_SIZE <= GUM_DIRECT_BRANCH_REACH);

G_GNUC_INTERNAL GumFollowResult _gum_stalker_do_follow_me (GumStalker * self,
    GumStalkerTransformer * transformer, GumEventSink * sink,
    gpointer ret_addr);
static void gum_stalker_unfollow_exec_ctx (GumStalker * self,
    GumExecCtx * ctx);
static gboolean gum_stalker_queue_behind_departing_exec_ctx (
    GumStalker * self, GumExecCtx * ctx);
static GumSuccession gum_stalker_try_queue_exec_ctx (GumStalker * self,
    GumExecCtx * ctx, GumExecCtx ** active);
static void gum_stalker_infect (GumThreadId thread_id,
    GumCpuContext * cpu_context, gpointer user_data);
static gpointer gum_exec_ctx_write_infect_thunk (GumExecCtx * ctx,
    gconstpointer svc, gpointer code_address);
static void gum_stalker_disinfect (GumThreadId thread_id,
    GumCpuContext * cpu_context, gpointer user_data);
static gboolean gum_stalker_is_resuming_into (GumStalker * self,
    GumExecCtx * ctx);
static gboolean gum_exec_ctx_is_resuming (GumExecCtx * ctx);
static void gum_exec_ctx_check_resuming (GumThreadId thread_id,
    GumCpuContext * cpu_context, gpointer user_data);
static gboolean gum_exec_ctx_owns_run_code (GumExecCtx * ctx,
    gconstpointer code);
static gboolean gum_is_within (gconstpointer base, gsize size,
    gconstpointer address);
static void gum_exec_ctx_request_departure (GumExecCtx * ctx);
static void gum_exec_ctx_hold_imminent_departure (GumThreadId thread_id,
    GumCpuContext * cpu_context, gpointer user_data);
static gboolean gum_is_next_to_system_call (const guint32 * pc);
static gboolean gum_is_system_call (guint32 insn);
G_GNUC_INTERNAL GumGlueResult _gum_stalker_do_activate (GumStalker * self,
    gconstpointer target, gpointer ret_addr, const guint64 * scratch_values);
G_GNUC_INTERNAL GumGlueResult _gum_stalker_do_deactivate (GumStalker * self,
    gpointer ret_addr);
static void gum_stalker_do_invalidate (GumExecCtx * ctx,
    gconstpointer address, GumActivation * activation);
static void gum_stalker_invalidate_block (GumExecCtx * ctx,
    GumExecBlock * block, GumActivation * activation);
static void gum_stalker_invalidate_block_owned_by_thread (GumThreadId thread_id,
    GumCpuContext * cpu_context, gpointer user_data);
static gboolean gum_exec_ctx_is_following (GumExecCtx * ctx);

static GumCallProbe * gum_call_probe_ref (GumCallProbe * probe);
static void gum_call_probe_unref (GumCallProbe * probe);

static void gum_exec_ctx_write_run_thunk (GumExecCtx * ctx,
    GumStalkerRunOnThreadFunc func, gpointer data);
static void gum_run_hijack_init (GumRunHijack * hijack, GumExecCtx * ctx);
static void gum_run_hijack_release_holds (GumRunHijack * hijack);
static void gum_run_hijack_clear (GumRunHijack * hijack);
static void gum_release_run_snapshot (GumStalker * stalker,
    GArray * neighbors, GPtrArray * stores);
static void gum_exec_ctx_hijack_for_run (GumThreadId thread_id,
    GumCpuContext * cpu_context, gpointer user_data);
static gboolean gum_run_hijack_is_busy (GumRunHijack * hijack,
    gconstpointer pc, gconstpointer sp);
static gpointer gum_exec_ctx_obtain_run_tail (GumExecCtx * ctx,
    GumRunHijack * hijack, const GumCpuContext * cpu_context,
    gconstpointer pc);
static GumTailSlot * gum_exec_ctx_take_store_tail (GumExecCtx * ctx,
    GumCodeStore * store, gconstpointer pc);
static const GumRunNeighbor * gum_run_hijack_find_neighbor (
    GumRunHijack * hijack, gconstpointer pc);
static GumCodeStore * gum_run_hijack_find_store (GumRunHijack * hijack,
    gconstpointer pc);
static gboolean gum_stalker_has_tail_page_at (GumStalker * self,
    gconstpointer address);
static GumTailSlot * gum_stalker_try_take_tail (GumStalker * self,
    gconstpointer target);
static gboolean gum_stalker_add_tail_page_near (GumStalker * self,
    gconstpointer target);
static void gum_stalker_give_back_tail (GumStalker * self, GumTailSlot * slot);
static void gum_stalker_free_tail_pages (GumStalker * self);
static void gum_write_tail (gpointer code, gssize writable_delta,
    const GumCpuContext * cpu_context, gconstpointer target);
static void gum_exec_ctx_rewind_run (GumExecCtx * ctx);
static void gum_exec_ctx_retire_run (GumExecCtx * ctx);
static void gum_exec_ctx_release_run_tail (GumExecCtx * ctx);

static GumExecCtx * gum_stalker_create_exec_ctx (GumStalker * self,
    GumThreadId thread_id, GumExecCtxPurpose purpose,
    GumStalkerTransformer * transformer, GumEventSink * sink);
static void gum_stalker_destroy_exec_ctx (GumStalker * self, GumExecCtx * ctx);
static void gum_stalker_destroy_unlinked_exec_ctx (GumStalker * self,
    GumExecCtx * ctx);
static void gum_stalker_await_run_holds (GumStalker * self, GumExecCtx * ctx);
static void gum_stalker_attach_exec_ctx (GumExecCtx * ctx);
static void gum_stalker_detach_exec_ctx (GumExecCtx * ctx);
static GumExecCtx * gum_stalker_get_exec_ctx (void);
#if defined (GUM_HAVE_THREAD_AGNOSTIC_CODE) && defined (G_OS_NONE)
static gboolean gum_can_clear_bits_from_register (guint64 bits);
#endif
static GumExecCtx * gum_stalker_find_exec_ctx_by_thread_id (GumStalker * self,
    GumThreadId thread_id);
static GumExecCtx * gum_stalker_find_exec_ctx_by_stack_address (
    GumStalker * self, GumThreadId thread_id, gsize address);

static gpointer gum_stalker_obtain_departure_gate (GumStalker * self);
static gpointer gum_stalker_create_departure_gate (GumStalker * self);
static void gum_write_stack_departure_gate (GumArm64Writer * cw);
static void gum_write_tail_departure_gate (GumArm64Writer * cw);
#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE
static void gum_write_cell_departure_gate (GumArm64Writer * cw);
#endif
static void gum_stalker_deinit_departure_gate (void);

static GumAddress gum_stalker_translate_unwind_pc (
    GumUnwindPcTranslator * translator, GumAddress code_address);
static gboolean gum_stalker_install_unwind_resume_context (
    GumUnwindPcTranslator * translator, gpointer unwind_context,
    GumAddress real_resume_ip);

static GumExecCtx * gum_exec_ctx_new (GumStalker * self, GumThreadId thread_id,
    GumStalkerTransformer * transformer, GumEventSink * sink);
static void gum_exec_ctx_dispose (GumExecCtx * ctx);
static void gum_exec_ctx_complete_activation (GumExecCtx * ctx);
static void gum_exec_ctx_free (GumExecCtx * ctx);
static void gum_exec_ctx_select_branch_targets (GumExecCtx * ctx);
static gboolean gum_exec_ctx_consults_switch_callback (GumExecCtx * ctx);
static void gum_exec_ctx_withhold_branch_targets (GumExecCtx * ctx);
static gboolean gum_exec_ctx_uses_branch_targets (GumExecCtx * ctx);
static void gum_exec_ctx_write_thunk_helpers (GumExecCtx * ctx);
static void gum_exec_ctx_write_departure_thunk (GumExecCtx * ctx,
    GumArm64Writer * cw);
static void gum_exec_ctx_seed_scratch_shadow (GumExecCtx * ctx,
    const guint64 * scratch_values);
static gboolean gum_exec_ctx_maybe_unfollow (GumExecCtx * ctx,
    gpointer resume_at);
static void gum_exec_ctx_unfollow (GumExecCtx * ctx, gpointer resume_at);
static void gum_exec_ctx_retire (GumExecCtx * ctx, gpointer resume_at);
static void gum_exec_ctx_retire_to (GumExecCtx * ctx,
    gpointer departure_target);
static void gum_exec_ctx_release_departure_hold (GumExecCtx * ctx);
static GumExecCtx * gum_exec_ctx_close_succession (GumExecCtx * ctx);
static gpointer gum_exec_ctx_take_over (GumExecCtx * ctx,
    GumExecCtx * predecessor, gpointer real_address);
static void gum_exec_ctx_retire_unentered (GumExecCtx * ctx);
static gboolean gum_exec_ctx_has_executed (GumExecCtx * ctx);
static gpointer gum_exec_ctx_switch_block (GumExecCtx * ctx,
    GumExecBlock * block, gpointer start_address, gpointer from_insn);
static gboolean gum_exec_ctx_query_link_target (GumExecCtx * ctx,
    GumExecBlock * block, gpointer from_insn, gpointer * target);
static void gum_exec_ctx_query_block_switch_callback (GumExecCtx * ctx,
    GumExecBlock * block, gpointer start_address, gpointer from_insn,
    gpointer * target);

static gboolean gum_exec_ctx_revive_block (GumExecCtx * ctx,
    GumExecBlock * block);
static GumExecBlock * gum_exec_ctx_obtain_block_for (GumExecCtx * ctx,
    gpointer real_address, gpointer * code_address);
static void gum_exec_ctx_recompile_block (GumExecCtx * ctx,
    GumExecBlock * block);
static void gum_exec_ctx_do_recompile_block (GumExecCtx * ctx,
    GumExecBlock * block);
static void gum_exec_ctx_rewrite_block (GumExecCtx * ctx,
    GumExecBlock * block);
static void gum_exec_ctx_write_scratch_slab (GumExecCtx * ctx,
    GumExecBlock * block, guint * input_size, guint * output_size,
    guint * slow_size);
static gboolean gum_encode_pc_relative (guint32 * location, GumAddress pc,
    GumAddress target);
static void gum_encode_page_offset (guint32 * location, GumAddress target);
static void gum_exec_ctx_compile_block (GumExecCtx * ctx, GumExecBlock * block,
    GumExecBlock * replaced, gconstpointer input_code, gpointer output_code,
    GumAddress output_pc, guint * input_size, guint * output_size,
    guint * slow_size);
static gconstpointer gum_exec_ctx_query_activation_target (GumExecCtx * ctx,
    GumExecBlock * block, GumExecBlock * replaced);
static void gum_exec_ctx_maybe_emit_compile_event (GumExecCtx * ctx,
    GumExecBlock * block);

static gboolean gum_stalker_iterator_is_out_of_space (
    GumStalkerIterator * self);
static gsize gum_measure_pending_literals (GumArm64Writer * cw);
static void gum_generator_context_release_user_data_reg (
    GumGeneratorContext * gc, GumArm64Writer * cw);
static void gum_exec_block_write_scratch_write_through (GumExecBlock * block,
    GumGeneratorContext * gc);
static arm64_reg gum_generator_context_pick_scratch_reg (
    GumGeneratorContext * gc, arm64_reg lowest);
static gboolean gum_instruction_touches_reg (GumGeneratorContext * gc,
    arm64_reg reg);
static arm64_reg gum_to_x_register (arm64_reg reg);
static gsize gum_scratch_shadow_offset (arm64_reg reg);
static void gum_exec_ctx_write_restore_scratch_reg (GumExecCtx * ctx,
    GumArm64Writer * cw, arm64_reg reg);
static void gum_exec_ctx_write_load_current_ctx (GumExecCtx * ctx,
    GumArm64Writer * cw, arm64_reg reg);
static void gum_write_load_ctx_from_slot (const GumThreadCellLayout * layout,
    GumArm64Writer * cw, arm64_reg reg);
static arm64_reg gum_write_load_thread_cells_base (
    const GumThreadCellLayout * layout, GumArm64Writer * cw, arm64_reg reg);
#if defined (GUM_HAVE_THREAD_AGNOSTIC_CODE) && defined (G_OS_NONE)
static arm64_reg gum_write_load_thread_words_base (
    const GumThreadCellLayout * layout, GumArm64Writer * cw, arm64_reg reg);
static void gum_write_mov_reg_u64 (GumArm64Writer * cw, arm64_reg reg,
    guint64 value);
#endif
static void gum_write_load_ctx_from_prolog_frame (GumArm64Writer * cw,
    arm64_reg reg);
static void gum_stalker_invoke_callout (GumCalloutEntry * entry,
    GumExecCtx * ctx, GumCpuContext * cpu_context);
static gsize gum_scratch_spill_offset (arm64_reg reg);
static void gum_exec_ctx_write_spill_pair (GumExecCtx * ctx,
    GumArm64Writer * cw, arm64_reg reg_a, arm64_reg reg_b);
static void gum_exec_ctx_write_restore_pair (GumExecCtx * ctx,
    GumArm64Writer * cw, arm64_reg reg_a, arm64_reg reg_b);
static void gum_exec_ctx_write_block_prefix (GumExecCtx * ctx,
    GumArm64Writer * cw);
static void gum_exec_block_write_patch_point (GumArm64Writer * cw);

static void gum_exec_ctx_write_thunk_prolog (GumExecCtx * ctx,
    GumArm64Writer * cw);
static void gum_exec_ctx_write_thunk_epilog (GumExecCtx * ctx,
    GumArm64Writer * cw);
static void gum_exec_ctx_write_thunk_jmp_to_block (GumExecCtx * ctx,
    GumArm64Writer * cw, gpointer block_start);
static void gum_exec_ctx_write_prolog (GumExecCtx * ctx, GumPrologType type,
    GumArm64Writer * cw);

static void gum_write_minimal_prolog_helper (GumExecCtx * ctx,
    GumArm64Writer * cw);
static void gum_write_minimal_epilog_helper (GumExecCtx * ctx,
    GumArm64Writer * cw);
static void gum_write_full_prolog_helper (GumExecCtx * ctx,
    GumArm64Writer * cw);
static void gum_write_full_epilog_helper (GumExecCtx * ctx,
    GumArm64Writer * cw);
static void gum_write_prolog_helper (GumPrologType type, GumArm64Writer * cw);
static void gum_write_epilog_helper (GumPrologType type, GumArm64Writer * cw);
static void gum_exec_ctx_write_invalidator (GumExecCtx * ctx,
    GumArm64Writer * cw);
static void gum_write_far_entry (GumArm64Writer * cw);

static void gum_exec_ctx_write_jmp_to_block_start (GumExecCtx * ctx,
    gpointer block_start);
static gboolean gum_exec_ctx_publish_excluded_call_target (GumExecCtx * ctx,
    gpointer target);

static void gum_cache_image_write_helpers (const GumCacheRecipe * recipe,
    GumCacheImageTemplates * templates);
static void gum_cache_image_write_invalidator (const GumCacheRecipe * recipe,
    const GumCacheImageTemplates * templates, GumArm64Writer * cw);
static void gum_cache_image_write_far_link_stub (const GumCacheRecipe * recipe,
    GumCacheImageTemplates * templates);
static void gum_cache_image_write_late_link_stub (
    const GumCacheRecipe * recipe, GumCacheImageTemplates * templates);
static void gum_append_code_references (GumMetalArray * references,
    GumMetalArray * log, guint start);
static void gum_code_store_write_prolog_with_loaded_ctx (GumCodeStore * store,
    GumPrologType type, GumArm64Writer * cw);
static void gum_write_prolog_with_helper (gpointer helper, GumArm64Writer * cw);
static void gum_code_store_write_epilog (GumCodeStore * store,
    GumPrologType type, GumArm64Writer * cw);
static void gum_write_epilog_with_helper (gpointer helper, GumArm64Writer * cw);
static void gum_code_store_write_epilog_loading_resume_at (GumCodeStore * store,
    GumPrologType type, gboolean spill_x16_x17, GumArm64Writer * cw);
static void gum_write_pop_prolog_frame (gpointer epilog_helper,
    GumArm64Writer * cw);
static void gum_write_restore_prolog_scratch_regs (GumArm64Writer * cw);

static gconstpointer gum_exec_ctx_check_address_for_exclusion (
    GumExecCtx * ctx, gconstpointer address);

static void gum_exec_block_backpatch_call (GumExecBlock * block,
    GumExecCtx * ctx, GumExecBlock * from, gpointer from_insn,
    gsize code_offset, gpointer ret_real_address);
static void gum_exec_block_backpatch_jmp (GumExecBlock * block,
    GumExecCtx * ctx, GumExecBlock * from, gpointer from_insn,
    gsize code_offset);
static void gum_exec_block_backpatch_inline_cache (GumExecBlock * block,
    GumExecCtx * ctx, GumExecBlock * from, gpointer from_insn);
static void gum_exec_block_backpatch_call_inline_cache (GumExecBlock * block,
    GumExecCtx * ctx, GumExecBlock * from, gpointer from_insn);
static void gum_exec_block_backpatch_jump_target (GumExecBlock * block,
    GumExecCtx * ctx, GumExecBlock * from, gpointer from_insn);
static void gum_exec_block_backpatch_call_target (GumExecBlock * block,
    GumExecCtx * ctx, GumExecBlock * from, gpointer from_insn);
static void gum_exec_block_backpatch_branch_target (GumExecBlock * block,
    GumExecCtx * ctx, GumExecBlock * from, gpointer from_insn,
    GumIcEntry ** targets, GumBackpatchType type);

static GumVirtualizationRequirements gum_exec_block_virtualize_branch_insn (
    GumExecBlock * block, GumGeneratorContext * gc);
static GumVirtualizationRequirements gum_exec_block_virtualize_ret_insn (
    GumExecBlock * block, GumGeneratorContext * gc);
static GumVirtualizationRequirements gum_exec_block_virtualize_sysenter_insn (
    GumExecBlock * block, GumGeneratorContext * gc);
#ifdef HAVE_LINUX
static GumVirtualizationRequirements gum_exec_block_virtualize_linux_sysenter (
    GumExecBlock * block, GumGeneratorContext * gc);
static void gum_exec_block_put_aligned_syscall (GumExecBlock * block,
    GumGeneratorContext * gc, const cs_insn * insn);
#endif

static void gum_exec_block_write_call_invoke_code (GumExecBlock * block,
    const GumBranchTarget * target, GumGeneratorContext * gc);
static void gum_exec_ctx_write_begin_call (GumExecCtx * ctx,
    GumArm64Writer * cw, gpointer ret_addr);
static void gum_exec_ctx_write_end_call (GumExecCtx * ctx,
    GumArm64Writer * cw, gpointer ret_addr);
static void gum_exec_ctx_write_end_call_bookkeeping (GumExecCtx * ctx,
    GumArm64Writer * cw, arm64_reg ctx_reg);
#ifdef HAVE_WINDOWS
static void gum_write_adr_x16 (GumArm64Writer * cw, GumAddress target);
#endif
static void gum_write_scratch_regs_to_shadow (GumArm64Writer * cw,
    arm64_reg ctx_reg);
static void gum_exec_block_write_departure_check (GumExecBlock * block,
    GumExecCtxReplaceCurrentBlockFunc gate, GumGeneratorContext * gc);
static void gum_exec_block_write_load_branch_target (GumExecBlock * block,
    const GumBranchTarget * target, GumGeneratorContext * gc,
    GumArm64Writer * cw);
static void gum_load_real_register_into (arm64_reg target_register,
    arm64_reg source_register, GumGeneratorContext * gc, GumArm64Writer * cw);
static void gum_load_real_register_from_minimal_frame_into (
    arm64_reg target_register, arm64_reg source_register,
    GumGeneratorContext * gc, GumArm64Writer * cw);
static void gum_load_real_register_from_full_frame_into (
    arm64_reg target_register, arm64_reg source_register,
    GumGeneratorContext * gc, GumArm64Writer * cw);
static void gum_exec_block_backpatch_excluded_call (GumExecBlock * block,
    GumExecCtx * ctx, gpointer target, gpointer from_insn);
static void gum_exec_block_write_jmp_transfer_code (GumExecBlock * block,
    const GumBranchTarget * target, GumExecCtxReplaceCurrentBlockFunc func,
    GumGeneratorContext * gc);
static void gum_exec_block_write_ret_transfer_code (GumExecBlock * block,
    GumGeneratorContext * gc, arm64_reg ret_reg);
static void gum_exec_block_write_chaining_return_code (GumExecBlock * block,
    GumGeneratorContext * gc, arm64_reg ret_reg);
static void gum_exec_block_write_slab_transfer_code (GumArm64Writer * from,
    GumArm64Writer * to);
static void gum_exec_block_backpatch_slab (GumExecBlock * block,
    GumExecCtx * ctx, gpointer target);
static void gum_exec_ctx_write_adjust_depth (GumExecCtx * ctx,
    GumArm64Writer * cw, gssize adj);
static arm64_reg gum_exec_block_write_inline_cache_code (GumExecBlock * block,
    arm64_reg target_reg, GumInlineCacheFallback fallback,
    GumGeneratorContext * gc, GumArm64Writer * cw, GumArm64Writer * cws);
static void gum_write_branch_target_lookup (guint index_bits,
    GumInlineCacheFallback fallback, arm64_reg lookup_reg, gconstpointer hit,
    GumArm64Writer * cw);
static void gum_write_restore_ic_scratch_regs (GumArm64Writer * cw);

static void gum_exec_block_write_call_event_code (GumExecBlock * block,
    const GumBranchTarget * target, GumGeneratorContext * gc,
    GumCodeContext cc);
static void gum_exec_block_write_ret_event_code (GumExecBlock * block,
    GumGeneratorContext * gc, GumCodeContext cc);
static void gum_exec_block_write_exec_event_code (GumExecBlock * block,
    GumGeneratorContext * gc, GumCodeContext cc);
static void gum_exec_block_write_block_event_code (GumExecBlock * block,
    GumGeneratorContext * gc, GumCodeContext cc);
static void gum_exec_block_write_unfollow_check_code (GumExecBlock * block,
    GumGeneratorContext * gc, GumCodeContext cc);

static void gum_exec_block_maybe_write_call_probe_code (GumExecBlock * block,
    GumGeneratorContext * gc);
static void gum_exec_block_write_call_probe_code (GumExecBlock * block,
    GumGeneratorContext * gc);
static void gum_exec_block_invoke_call_probes (GumExecBlock * block,
    GumExecCtx * ctx, GumCpuContext * cpu_context);

static void gum_exec_block_open_prolog (GumExecBlock * block,
    GumPrologType type, GumGeneratorContext * gc, GumArm64Writer * cw);
static void gum_exec_block_close_prolog (GumExecBlock * block,
    GumGeneratorContext * gc, GumArm64Writer * cw);
static void gum_exec_block_close_prolog_loading_resume_at (
    GumExecBlock * block, GumGeneratorContext * gc, GumArm64Writer * cw);

static gpointer gum_find_thread_exit_implementation (void);
static void gum_reset_code_writer (GumArm64Writer * cw, gpointer code,
    gssize writable_delta, GumDataSlab * pool);
static void gum_sync_literal_pool (GumArm64Writer * cw, GumDataSlab * pool);
static gpointer gum_reserve_literal_pool_data (GumArm64Writer * cw, gsize size,
    GumAddress * address);

G_DEFINE_TYPE_WITH_CODE (GumStalker, gum_stalker, G_TYPE_OBJECT,
                         G_IMPLEMENT_INTERFACE (GUM_TYPE_UNWIND_PC_TRANSLATOR,
                             gum_stalker_unwind_translator_iface_init))

static gpointer gum_unfollow_me_address;
static gpointer gum_deactivate_address;
static gpointer gum_thread_exit_address;

static GumIcEntry ** gum_no_branch_targets;
static gpointer gum_departure_gate;
static gpointer gum_tail_departure_gate;
#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE
static gpointer gum_cell_departure_gate;
#endif

gboolean
gum_stalker_is_supported (void)
{
  return TRUE;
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

  gum_unfollow_me_address = gum_strip_code_pointer (gum_stalker_unfollow_me);
  gum_deactivate_address = gum_strip_code_pointer (gum_stalker_deactivate);
  gum_thread_exit_address = gum_find_thread_exit_implementation ();
  gum_no_branch_targets = gum_memory_allocate (NULL,
      _gum_code_store_compute_branch_targets_size (
        GUM_STALKER_SHARED_BRANCH_TARGET_INDEX_BITS),
      gum_query_page_size (), GUM_PAGE_READ);

  _gum_exec_ctx_slot_claim (&_gum_stalker_exec_ctx_slot, GUM_EXEC_CTX_N_CELLS);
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
      self->thunks_size +
      0;
  self->shared_code_range_size = GUM_SHARED_CODE_RANGE_SIZE;
  self->private_code_range_size = GUM_PRIVATE_CODE_RANGE_SIZE;
  self->entry_reach = GUM_DIRECT_BRANCH_REACH;
  self->cache_image_span_size = GUM_DIRECT_BRANCH_REACH;
  self->cache_image_growth_limit = G_MAXSIZE;
  self->cache_load_mode = GUM_STALKER_CACHE_LOAD_AUTOMATIC;
  self->range_header_size = GUM_ALIGN_SIZE (sizeof (GumStoreRange), page_size);
  self->store_header_size = GUM_ALIGN_SIZE (sizeof (GumCodeStore), page_size);

  self->thunks_offset = self->ctx_header_size;
  self->code_slab_offset = self->store_header_size;
  self->pool_slab_offset =
      self->code_slab_offset + self->code_slab_size_initial;

  self->page_size = page_size;
  self->cpu_features = gum_query_cpu_features ();
#ifndef HAVE_WINDOWS
  if ((self->cpu_features & GUM_CPU_PTRAUTH) != 0)
#endif
  {
    self->signs_return_addresses = gum_query_return_addresses_are_signed ();
    self->code_address_bits = gum_query_code_address_bits ();
  }
  if (gum_query_rwx_support () != GUM_RWX_NONE)
    self->code_write_mode = GUM_CODE_WRITE_IN_PLACE;
  else if (gum_memory_can_alias_writable ())
    self->code_write_mode = GUM_CODE_WRITE_VIA_ALIAS;
  else
    self->code_write_mode = GUM_CODE_WRITE_WHILE_THAWED;
  self->uses_thread_cells = _gum_stalker_exec_ctx_slot.has_layout;

  g_mutex_init (&self->mutex);
  self->contexts = NULL;
  gum_spinlock_init (&self->tail_lock);
  self->tail_pages = NULL;
  self->free_tails = NULL;

  self->unwind_broker = gum_unwind_broker_obtain ();
  gum_unwind_broker_add_pc_translator (self->unwind_broker,
      GUM_UNWIND_PC_TRANSLATOR (self));
}

static gboolean
gum_query_return_addresses_are_signed (void)
{
  const guint64 addresses[] = { 0x10000, 0x20000 };
  guint i;

  for (i = 0; i != G_N_ELEMENTS (addresses); i++)
  {
    if (gum_sign_return_address (addresses[i]) != addresses[i])
      return TRUE;
  }

  return FALSE;
}

static guint64
gum_sign_return_address (guint64 address)
{
#ifdef HAVE_WINDOWS
  return gum_apply_to_link_register (GUM_PAC_RETURN_ADDRESS, address);
#else
  register guint64 lr asm ("x30") = address;

  asm volatile (GUM_PAC_RETURN_ADDRESS_ASM : "+r" (lr));

  return lr;
#endif
}

static guint
gum_query_code_address_bits (void)
{
#ifdef HAVE_WINDOWS
  return g_bit_storage (gum_apply_to_link_register (GUM_XPACLRI,
      G_MAXUINT64 >> 9));
#else
  register guint64 lr asm ("x30") = G_MAXUINT64 >> 9;

  asm volatile ("hint #7" : "+r" (lr));

  return g_bit_storage (lr);
#endif
}

#ifdef HAVE_WINDOWS

static guint64
gum_apply_to_link_register (guint32 insn,
                            guint64 value)
{
  gsize page_size;
  gpointer code;
  GumArm64Writer cw;
  guint64 (* apply) (guint64 value);
  guint64 result;

  page_size = gum_query_page_size ();
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);

  gum_arm64_writer_init (&cw, code);
  gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_X16, ARM64_REG_LR);
  gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_LR, ARM64_REG_X0);
  gum_arm64_writer_put_instruction (&cw, insn);
  gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_X0, ARM64_REG_LR);
  gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_LR, ARM64_REG_X16);
  gum_arm64_writer_put_ret (&cw);
  gum_arm64_writer_flush (&cw);
  gum_memory_mark_code (code, gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);

  apply = GUM_POINTER_TO_FUNCPTR (guint64 (*) (guint64), code);
  result = apply (value);

  gum_memory_free (code, page_size);

  return result;
}

#endif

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
  g_assert (self->shared_stores == NULL);
  gum_stalker_free_tail_pages (self);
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
        ((g_atomic_int_get (&ctx->state) == GUM_EXEC_CTX_DEPARTED &&
          !gum_stalker_is_resuming_into (self, ctx) &&
          !gum_exec_ctx_is_resuming (ctx)) ||
         !gum_process_has_thread (ctx->thread_id)))
    {
      self->contexts = g_slist_delete_link (self->contexts, cur);
      GUM_STALKER_UNLOCK (self);

      gum_stalker_destroy_unlinked_exec_ctx (self, ctx);

      goto rescan;
    }

    if (g_atomic_int_get (&ctx->state) == GUM_EXEC_CTX_UNFOLLOW_PENDING &&
        ctx->store->owner == NULL)
    {
      gum_exec_ctx_request_departure (ctx);
    }
  }

  have_pending_garbage = self->contexts != NULL;

  GUM_STALKER_UNLOCK (self);

  return have_pending_garbage;
}

GumFollowResult
_gum_stalker_do_follow_me (GumStalker * self,
                           GumStalkerTransformer * transformer,
                           GumEventSink * sink,
                           gpointer ret_addr)
{
  GumExecCtx * ctx;
  gpointer code_address;
  GumFollowResult result;

  ctx = gum_stalker_create_exec_ctx (self, gum_process_get_current_thread_id (),
      GUM_EXEC_CTX_FOR_FOLLOW, transformer, sink);
  gum_stalker_attach_exec_ctx (ctx);

  ctx->current_block = gum_exec_ctx_obtain_block_for (ctx, ret_addr,
      &code_address);

  if (gum_exec_ctx_maybe_unfollow (ctx, ret_addr))
  {
    gum_stalker_destroy_exec_ctx (self, ctx);
    result.scratch_shadow = NULL;
    result.resume_at = ret_addr;
    return result;
  }

  gum_event_sink_start (ctx->sink);
  ctx->sink_started = TRUE;

  ctx->follow_return_address = ret_addr;
  result.scratch_shadow = ctx->scratch_shadow;
  result.resume_at = (guint8 *) code_address + GUM_RESTORATION_PROLOG_SIZE;
  return result;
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
    return;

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

    ctx.stalker = self;
    ctx.exec_ctx = gum_stalker_create_exec_ctx (self, thread_id,
        GUM_EXEC_CTX_FOR_FOLLOW, transformer, sink);

    if (gum_stalker_queue_behind_departing_exec_ctx (self, ctx.exec_ctx))
      return;

    gum_process_modify_thread (thread_id, gum_stalker_infect, &ctx,
        GUM_MODIFY_THREAD_FLAGS_NONE);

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

  if (ctx->purpose == GUM_EXEC_CTX_FOR_FOLLOW &&
      !gum_exec_ctx_has_executed (ctx))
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
      gum_stalker_unfollow_exec_ctx (self, active);
    else
      g_thread_yield ();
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
    gint state;

    if (candidate == ctx || candidate->thread_id != ctx->thread_id)
      continue;

    state = g_atomic_int_get (&candidate->state);
    if (state == GUM_EXEC_CTX_DEPARTED)
      continue;

    if (state == GUM_EXEC_CTX_DESTROY_PENDING)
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
  GumStalker * self = infect_context->stalker;
  GumExecCtx * ctx;
  guint8 * pc;
  gpointer code_address;
  const guint potential_svc_size = 4;
  GumPageProtection prot;
  gconstpointer svc;

  ctx = g_steal_pointer (&infect_context->exec_ctx);
  gum_exec_ctx_seed_scratch_shadow (ctx,
      &cpu_context->x[GUM_SCRATCH_REG_BOTTOM - ARM64_REG_X0]);

  pc = GSIZE_TO_POINTER (gum_strip_code_address (cpu_context->pc));

  ctx->current_block = gum_exec_ctx_obtain_block_for (ctx, pc, &code_address);

  if (gum_exec_ctx_maybe_unfollow (ctx, NULL))
  {
    infect_context->exec_ctx = ctx;
    return;
  }

  /*
   * In case the thread is blocked in a system call that the kernel restarts
   * by moving PC back after we have redirected it, we bring along the SVC
   * instruction so the call is restarted before we enter the infect body.
   */
  if (GPOINTER_TO_SIZE (pc) % self->page_size != 0 ||
      (gum_memory_query_protection (pc - potential_svc_size, &prot) &&
       (prot & GUM_PAGE_READ) != 0))
  {
    svc = pc - potential_svc_size;
  }
  else
  {
    svc = NULL;
  }

  gum_exec_ctx_write_infect_thunk (ctx, svc, code_address);

  gum_event_sink_start (ctx->sink);
  ctx->sink_started = TRUE;

  cpu_context->pc = ctx->infect_body;
}

static gpointer
gum_exec_ctx_write_infect_thunk (GumExecCtx * ctx,
                                 gconstpointer svc,
                                 gpointer code_address)
{
  GumStalker * stalker = ctx->stalker;
  GumArm64Writer cw;
  gpointer body;

  _gum_stalker_thaw (stalker, ctx->thunks, stalker->thunks_size);
  gum_arm64_writer_init (&cw, NULL);
  gum_reset_code_writer (&cw, ctx->infect_thunk, ctx->thunks_writable_delta,
      NULL);

  if (svc != NULL)
    gum_arm64_writer_put_bytes (&cw, svc, 4);

  body = GSIZE_TO_POINTER (cw.pc);
  ctx->infect_body = cw.pc;
#ifdef HAVE_PTRAUTH
  ctx->infect_body = GPOINTER_TO_SIZE (ptrauth_sign_unauthenticated (
      GSIZE_TO_POINTER (ctx->infect_body), ptrauth_key_process_independent_code,
      ptrauth_string_discriminator ("pc")));
#endif
  gum_exec_ctx_write_thunk_prolog (ctx, &cw);
  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (gum_stalker_attach_exec_ctx), 1,
      GUM_ARG_ADDRESS, GUM_ADDRESS (ctx));
  gum_exec_ctx_write_thunk_epilog (ctx, &cw);

  gum_exec_ctx_write_thunk_jmp_to_block (ctx, &cw, code_address);

  gum_arm64_writer_flush (&cw);
  _gum_stalker_freeze (stalker, ctx->infect_thunk,
      gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);

  return body;
}

static void
gum_stalker_disinfect (GumThreadId thread_id,
                       GumCpuContext * cpu_context,
                       gpointer user_data)
{
  GumDisinfectContext * disinfect_context = user_data;
  GumExecCtx * ctx = disinfect_context->exec_ctx;
  gboolean infection_not_active_yet;

  infection_not_active_yet = cpu_context->pc == ctx->infect_body;
  if (infection_not_active_yet)
  {
    cpu_context->pc = gum_sign_code_address (
        GPOINTER_TO_SIZE (ctx->current_block->real_start));

    disinfect_context->success = TRUE;
  }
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
        (gum_exec_ctx_owns_run_code (ctx, other->resume_pc) ||
         gum_exec_ctx_owns_run_code (ctx, other->run_target)))
    {
      return TRUE;
    }
  }

  return FALSE;
}

static gboolean
gum_exec_ctx_is_resuming (GumExecCtx * ctx)
{
  GumResumeCheck check;

  if (ctx->purpose != GUM_EXEC_CTX_FOR_RUN_ON_THREAD ||
      ctx->thread_id == gum_process_get_current_thread_id ())
  {
    return FALSE;
  }

  check.exec_ctx = ctx;
  check.resuming = FALSE;

  gum_process_modify_thread (ctx->thread_id, gum_exec_ctx_check_resuming,
      &check, GUM_MODIFY_THREAD_FLAGS_NONE);

  return check.resuming;
}

static void
gum_exec_ctx_check_resuming (GumThreadId thread_id,
                             GumCpuContext * cpu_context,
                             gpointer user_data)
{
  GumResumeCheck * check = user_data;
  GumExecCtx * ctx = check->exec_ctx;
  GumStalker * stalker = ctx->stalker;
  gconstpointer pc;

  pc = GSIZE_TO_POINTER (gum_strip_code_address (cpu_context->pc));

  check->resuming = gum_exec_ctx_owns_run_code (ctx, pc) ||
      gum_is_within (gum_departure_gate, stalker->page_size, pc);
}

static gboolean
gum_exec_ctx_owns_run_code (GumExecCtx * ctx,
                            gconstpointer code)
{
  return gum_is_within (ctx->thunks, ctx->stalker->thunks_size, code) ||
      (ctx->run_tail != NULL &&
        gum_is_within (ctx->run_tail->code, GUM_TAIL_SIZE, code));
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
  const guint32 * pc;

  pc = gum_strip_code_pointer (GSIZE_TO_POINTER (cpu_context->pc));

  if (g_atomic_int_get (&ctx->state) != GUM_EXEC_CTX_UNFOLLOW_PENDING ||
      !_gum_code_store_contains (ctx->store, pc) ||
      gum_is_next_to_system_call (pc) ||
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
gum_is_next_to_system_call (const guint32 * pc)
{
  return gum_is_system_call (GUINT32_FROM_LE (pc[-1])) ||
      gum_is_system_call (GUINT32_FROM_LE (pc[0]));
}

static gboolean
gum_is_system_call (guint32 insn)
{
  return (insn & 0xffe0001f) == 0xd4000001;
}

GumGlueResult
_gum_stalker_do_activate (GumStalker * self,
                          gconstpointer target,
                          gpointer ret_addr,
                          const guint64 * scratch_values)
{
  GumExecCtx * ctx;
  GumGlueResult result;

  result.resume_at = ret_addr;
  result.return_address = ret_addr;

  ctx = gum_stalker_get_exec_ctx ();
  if (ctx == NULL)
    return result;

  gum_exec_ctx_seed_scratch_shadow (ctx, scratch_values);

  ctx->unfollow_called_while_still_following = FALSE;
  ctx->activation_target = gum_strip_code_pointer ((gpointer) target);

  gum_spinlock_acquire (&ctx->store->code_lock);
  _gum_code_store_await_activation (ctx->store, ctx, ctx->activation_target);
  _gum_code_store_unlock (ctx->store);

  if (!_gum_code_store_contains (ctx->store, ret_addr))
  {
    gpointer code_address;

    ctx->current_block =
        gum_exec_ctx_obtain_block_for (ctx, ret_addr, &code_address);

    if (gum_exec_ctx_maybe_unfollow (ctx, ret_addr))
    {
      g_atomic_int_set (&ctx->state, GUM_EXEC_CTX_DEPARTED);
      return result;
    }

    result.resume_at = (guint8 *) code_address + GUM_RESTORATION_PROLOG_SIZE;
  }

  return result;
}

GumGlueResult
_gum_stalker_do_deactivate (GumStalker * self,
                            gpointer ret_addr)
{
  GumExecCtx * ctx;
  GumGlueResult result;

  result.resume_at = ret_addr;
  result.return_address = ret_addr;

  ctx = gum_stalker_get_exec_ctx ();
  if (ctx == NULL)
    return result;

  ctx->unfollow_called_while_still_following = TRUE;
  gum_exec_ctx_complete_activation (ctx);

  if (_gum_code_store_contains (ctx->store, ret_addr))
  {
    ctx->pending_calls--;

    result.resume_at = ctx->pending_return_location;
  }

  return result;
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

  gum_spinlock_acquire (&ctx->store->code_lock);
  block->recycle_count = recycle_count;
  _gum_code_store_unlock (ctx->store);
}

/*
 * This function is intended to be called in the forkserver parent when fuzzing
 * to apply backpatches which have been learnt by the child process (so that we
 * don't lose and have to regenerate those patches each time a new child is
 * spawned). The child will call a function of the Observer providing the opaque
 * GumBackpatch structure containing the necessary information to allow the
 * patch to be re-created in the parent. The mechanics of how these GumBackpatch
 * structures are communictated from the Observer running in the child back to
 * code running in the parent are left to the integrator.
 */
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

  if (backpatch->type == GUM_BACKPATCH_EXCLUDED_CALL)
  {
    block_from = gum_exec_ctx_obtain_block_for (ctx, backpatch->from,
        &code_address_from);

    gum_spinlock_acquire (&ctx->store->code_lock);
    block_from->recycle_count = self->trust_threshold;
    _gum_code_store_unlock (ctx->store);

    /*
     * Note that for excluded calls we don't have a target block as our
     * destination. We don't compile a GumExecBlock for an excluded range, but
     * rather allow the target to execute the original real code instead. Thus
     * the arguments here are little asymmetric to those below.
     */
    gum_exec_block_backpatch_excluded_call (block_from, ctx, backpatch->to,
        from_insn);
    return;
  }

  block_to = gum_exec_ctx_obtain_block_for (ctx, backpatch->to,
      &code_address_to);
  block_from = gum_exec_ctx_obtain_block_for (ctx, backpatch->from,
      &code_address_from);

  gum_spinlock_acquire (&ctx->store->code_lock);
  block_to->recycle_count = self->trust_threshold;
  block_from->recycle_count = self->trust_threshold;
  _gum_code_store_unlock (ctx->store);

  switch (backpatch->type)
  {
    case GUM_BACKPATCH_CALL:
    {
      const GumBackpatchCall * call = &backpatch->call;
      gum_exec_block_backpatch_call (block_to, ctx, block_from, from_insn,
          call->code_offset, call->ret_real_address);
      break;
    }
    case GUM_BACKPATCH_JMP:
    {
      const GumBackpatchJmp * jmp = &backpatch->jmp;
      gum_exec_block_backpatch_jmp (block_to, ctx, block_from, from_insn,
          jmp->code_offset);
      break;
    }
    case GUM_BACKPATCH_INLINE_CACHE:
    {
      gum_exec_block_backpatch_inline_cache (block_to, ctx, block_from,
          from_insn);
      break;
    }
    case GUM_BACKPATCH_JUMP_TARGET:
    {
      gum_exec_block_backpatch_jump_target (block_to, ctx, block_from,
          from_insn);
      break;
    }
    case GUM_BACKPATCH_CALL_TARGET:
    {
      gum_exec_block_backpatch_call_target (block_to, ctx, block_from,
          from_insn);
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
  GumCodeStore * store;
  GumExecBlock * block;

  ctx = gum_stalker_get_exec_ctx ();
  g_assert (ctx != NULL);

  store = ctx->store;

  gum_spinlock_acquire (&store->code_lock);
  block = _gum_code_store_lookup_block (store, address);
  _gum_code_store_unlock (store);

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
  return backpatch->type == GUM_BACKPATCH_CALL ||
      backpatch->type == GUM_BACKPATCH_JMP;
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
  GHashTable * visited_stores;

  GUM_STALKER_LOCK (self);
  contexts = g_slist_copy (self->contexts);
  GUM_STALKER_UNLOCK (self);

  visited_stores = g_hash_table_new (NULL, NULL);

  for (cur = contexts; cur != NULL; cur = cur->next)
  {
    GumExecCtx * ctx = cur->data;

    if (g_hash_table_add (visited_stores, ctx->store))
      gum_stalker_do_invalidate (ctx, address, activation);
  }

  g_hash_table_unref (visited_stores);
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

  address = gum_strip_code_pointer ((gpointer) address);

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
  if (ctx->store->owner == NULL || ctx == activation->ctx)
  {
    _gum_exec_block_invalidate (block);
  }
  else if (gum_exec_ctx_is_following (ctx))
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

static gboolean
gum_exec_ctx_is_following (GumExecCtx * ctx)
{
  gint state = g_atomic_int_get (&ctx->state);

  return state == GUM_EXEC_CTX_ACTIVE || state == GUM_EXEC_CTX_UNFOLLOW_PENDING;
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
  gboolean may_fall_back;
  gint64 started;
  guint attempts;

  ctx = gum_stalker_create_exec_ctx (self, thread_id,
      GUM_EXEC_CTX_FOR_RUN_ON_THREAD, NULL, NULL);
  gum_exec_ctx_write_run_thunk (ctx, func, data);

  may_fall_back = self->code_write_mode == GUM_CODE_WRITE_WHILE_THAWED;

  started = g_get_monotonic_time ();
  attempts = 0;
  do
  {
    GumRunHijack hijack;
    gboolean modified;
    GumRunHijackOutcome outcome;
    gconstpointer wanted_tail_site;

    gum_run_hijack_init (&hijack, ctx);
    hijack.may_fall_back = may_fall_back;

    modified = gum_process_modify_thread (thread_id,
        gum_exec_ctx_hijack_for_run, &hijack, GUM_MODIFY_THREAD_FLAGS_NONE);
    gum_run_hijack_release_holds (&hijack);
    outcome = hijack.outcome;
    wanted_tail_site = hijack.wanted_tail_site;

    if (modified && outcome == GUM_RUN_HIJACKED)
    {
      ctx->run_neighbors = hijack.neighbors;
      ctx->run_stores = hijack.stores;
      return TRUE;
    }

    if (!modified)
    {
      ctx->run_neighbors = hijack.neighbors;
      ctx->run_stores = hijack.stores;
      break;
    }

    gum_run_hijack_clear (&hijack);

    if (outcome == GUM_RUN_NEEDS_TAIL_PAGE)
    {
      if (!gum_stalker_add_tail_page_near (self, wanted_tail_site))
        may_fall_back = TRUE;
    }
    else
    {
      _gum_stalker_back_off_run_retry (started);
    }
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
  GumArm64Writer cw;
  gconstpointer restart, body;

  gum_stalker_obtain_departure_gate (stalker);

  _gum_stalker_thaw (stalker, ctx->thunks, stalker->thunks_size);
  gum_arm64_writer_init (&cw, NULL);
  gum_reset_code_writer (&cw, ctx->infect_thunk, ctx->thunks_writable_delta,
      NULL);
  restart = cw.code + 1;
  body = cw.code + 2;

  gum_arm64_writer_put_label (&cw, restart);
  gum_exec_ctx_write_thunk_prolog (ctx, &cw);
  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (gum_exec_ctx_rewind_run), 1,
      GUM_ARG_ADDRESS, GUM_ADDRESS (ctx));
  gum_arm64_writer_put_b_label (&cw, body);

  gum_arm64_writer_put_b_label (&cw, restart);
  ctx->infect_body = cw.pc;
#ifdef HAVE_PTRAUTH
  ctx->infect_body = GPOINTER_TO_SIZE (ptrauth_sign_unauthenticated (
      GSIZE_TO_POINTER (ctx->infect_body),
      ptrauth_key_process_independent_code,
      ptrauth_string_discriminator ("pc")));
#endif
  gum_exec_ctx_write_thunk_prolog (ctx, &cw);

  gum_arm64_writer_put_label (&cw, body);
  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (func), 2,
      GUM_ARG_ADDRESS, GUM_ADDRESS (&ctx->interrupted_context),
      GUM_ARG_ADDRESS, GUM_ADDRESS (data));

  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (gum_exec_ctx_retire_run), 1,
      GUM_ARG_ADDRESS, GUM_ADDRESS (ctx));

  gum_exec_ctx_write_thunk_epilog (ctx, &cw);

  gum_arm64_writer_put_ldr_reg_address (&cw, ARM64_REG_X17,
      GUM_ADDRESS (&ctx->state));
  gum_arm64_writer_put_ldr_reg_address (&cw, ARM64_REG_X16,
      GUM_ADDRESS (gum_tail_departure_gate));
  gum_arm64_writer_put_br_reg_no_auth (&cw, ARM64_REG_X16);

  ctx->run_fallback = GSIZE_TO_POINTER (cw.pc);
  gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X16, ARM64_REG_X17,
      G_STRUCT_OFFSET (GumExecCtx, interrupted_context.x[16]) -
      G_STRUCT_OFFSET (GumExecCtx, state));
  gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X17, ARM64_REG_X17,
      G_STRUCT_OFFSET (GumExecCtx, fallback_target) -
      G_STRUCT_OFFSET (GumExecCtx, state));
  gum_arm64_writer_put_br_reg_no_auth (&cw, ARM64_REG_X17);

  gum_arm64_writer_flush (&cw);
  _gum_stalker_freeze (stalker, ctx->infect_thunk,
      gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);

  ctx->spare_tail = g_new0 (GumTailSlot, 1);
}

static void
gum_run_hijack_init (GumRunHijack * hijack,
                     GumExecCtx * ctx)
{
  GumStalker * stalker = ctx->stalker;
  GSList * cur;

  hijack->ctx = ctx;
  hijack->follow_ctx = NULL;
  hijack->neighbors = g_array_new (FALSE, FALSE, sizeof (GumRunNeighbor));
  hijack->stores = g_ptr_array_new ();
  hijack->may_fall_back = FALSE;
  hijack->outcome = GUM_RUN_BUSY;
  hijack->wanted_tail_site = NULL;

  GUM_STALKER_LOCK (stalker);

  for (cur = stalker->contexts; cur != NULL; cur = cur->next)
  {
    GumExecCtx * other = cur->data;
    GumRunNeighbor neighbor;

    if (other == ctx || other->thread_id != ctx->thread_id)
      continue;

    other->run_holds++;

    if (other->purpose == GUM_EXEC_CTX_FOR_FOLLOW)
    {
      gint state = g_atomic_int_get (&other->state);

      if (state == GUM_EXEC_CTX_ACTIVE ||
          state == GUM_EXEC_CTX_UNFOLLOW_PENDING)
      {
        hijack->follow_ctx = other;
      }
    }

    neighbor.ctx = other;
    neighbor.thunks = other->thunks;
    neighbor.infect_body = GSIZE_TO_POINTER (
        gum_strip_code_address (other->infect_body));
    neighbor.purpose = other->purpose;
    neighbor.tail_slot = other->tail_slot;
    neighbor.writable_delta = other->thunks_writable_delta;
    g_array_append_val (hijack->neighbors, neighbor);

    if (!g_ptr_array_find (hijack->stores, other->store, NULL))
    {
      other->store->ref_count++;
      g_ptr_array_add (hijack->stores, other->store);
    }
  }

  GUM_STALKER_UNLOCK (stalker);
}

static void
gum_run_hijack_release_holds (GumRunHijack * hijack)
{
  GumStalker * stalker = hijack->ctx->stalker;
  guint i;

  GUM_STALKER_LOCK (stalker);

  for (i = 0; i != hijack->neighbors->len; i++)
    g_array_index (hijack->neighbors, GumRunNeighbor, i).ctx->run_holds--;

  GUM_STALKER_UNLOCK (stalker);
}

static void
gum_run_hijack_clear (GumRunHijack * hijack)
{
  gum_release_run_snapshot (hijack->ctx->stalker, hijack->neighbors,
      hijack->stores);
}

static void
gum_release_run_snapshot (GumStalker * stalker,
                          GArray * neighbors,
                          GPtrArray * stores)
{
  guint i;

  for (i = 0; i != stores->len; i++)
    _gum_code_store_unref (stalker, g_ptr_array_index (stores, i));

  g_ptr_array_unref (stores);
  g_array_free (neighbors, TRUE);
}

static void
gum_exec_ctx_hijack_for_run (GumThreadId thread_id,
                             GumCpuContext * cpu_context,
                             gpointer user_data)
{
  GumRunHijack * hijack = user_data;
  GumExecCtx * ctx = hijack->ctx;
  gconstpointer pc, sp;
  gpointer tail;

  pc = GSIZE_TO_POINTER (gum_strip_code_address (cpu_context->pc));
  sp = GSIZE_TO_POINTER (gum_strip_code_address (cpu_context->sp));

  if (gum_run_hijack_is_busy (hijack, pc, sp))
    return;

  tail = gum_exec_ctx_obtain_run_tail (ctx, hijack, cpu_context, pc);
  if (tail == NULL)
    return;

  gum_exec_ctx_seed_scratch_shadow (ctx,
      &cpu_context->x[GUM_SCRATCH_REG_BOTTOM - ARM64_REG_X0]);
  ctx->interrupted_context = *cpu_context;
  ctx->resume_pc = (gpointer) pc;
  ctx->run_target = tail;

  cpu_context->pc = ctx->infect_body;

  hijack->outcome = GUM_RUN_HIJACKED;
}

static gboolean
gum_run_hijack_is_busy (GumRunHijack * hijack,
                        gconstpointer pc,
                        gconstpointer sp)
{
  GumExecCtx * follow_ctx = hijack->follow_ctx;
  GumStalker * stalker = hijack->ctx->stalker;

  return follow_ctx != NULL &&
      gum_is_within (follow_ctx->stack_base, GUM_STALKER_STACK_SIZE, sp) &&
      !_gum_code_store_contains (follow_ctx->store, pc) &&
      !gum_is_within (follow_ctx->thunks, stalker->thunks_size, pc) &&
      !gum_is_within (gum_departure_gate, stalker->page_size, pc);
}

static gpointer
gum_exec_ctx_obtain_run_tail (GumExecCtx * ctx,
                              GumRunHijack * hijack,
                              const GumCpuContext * cpu_context,
                              gconstpointer pc)
{
  GumStalker * stalker = ctx->stalker;
  const GumRunNeighbor * neighbor;
  GumCodeStore * store;
  GumTailSlot * slot;

  ctx->fallback_target = (gpointer) pc;

  if (stalker->code_write_mode == GUM_CODE_WRITE_WHILE_THAWED)
    return ctx->run_fallback;

  neighbor = gum_run_hijack_find_neighbor (hijack, pc);
  if (neighbor != NULL)
  {
    if (pc != neighbor->infect_body)
      return NULL;

    if (neighbor->purpose == GUM_EXEC_CTX_FOR_RUN_ON_THREAD)
      return ctx->run_fallback;

    ctx->run_tail_writable_delta = neighbor->writable_delta;
    gum_write_tail (neighbor->tail_slot, neighbor->writable_delta,
        cpu_context, pc);
    return neighbor->tail_slot;
  }

  if (gum_is_within (gum_departure_gate, stalker->page_size, pc))
    return NULL;

  store = gum_run_hijack_find_store (hijack, pc);
  if (store != NULL)
  {
    gboolean in_tail;

    if (!gum_spinlock_try_acquire (&store->code_lock))
      return NULL;
    in_tail = _gum_code_store_has_tail_at (store, pc, GUM_TAIL_SIZE);
    slot = !in_tail ? gum_exec_ctx_take_store_tail (ctx, store, pc) : NULL;
    gum_spinlock_release (&store->code_lock);
    if (in_tail)
      return NULL;

    if (slot != NULL)
    {
      ctx->run_tail_writable_delta = slot->writable_delta;
      gum_write_tail (slot->code, slot->writable_delta, cpu_context, pc);
      return slot->code;
    }
  }

  if (!gum_spinlock_try_acquire (&stalker->tail_lock))
    return NULL;
  if (gum_stalker_has_tail_page_at (stalker, pc))
  {
    gum_spinlock_release (&stalker->tail_lock);
    return NULL;
  }
  slot = gum_stalker_try_take_tail (stalker, pc);
  gum_spinlock_release (&stalker->tail_lock);
  if (slot != NULL)
  {
    ctx->run_tail = slot;
  }
  else
  {
    if (!gum_spinlock_try_acquire (&ctx->store->code_lock))
      return NULL;
    slot = gum_exec_ctx_take_store_tail (ctx, ctx->store, pc);
    gum_spinlock_release (&ctx->store->code_lock);
  }

  if (slot == NULL)
  {
    if (hijack->may_fall_back)
      return ctx->run_fallback;

    hijack->outcome = GUM_RUN_NEEDS_TAIL_PAGE;
    hijack->wanted_tail_site = pc;
    return NULL;
  }

  ctx->run_tail_writable_delta = slot->writable_delta;
  gum_write_tail (slot->code, slot->writable_delta, cpu_context, pc);
  return slot->code;
}

static GumTailSlot *
gum_exec_ctx_take_store_tail (GumExecCtx * ctx,
                              GumCodeStore * store,
                              gconstpointer pc)
{
  GumTailSlot * slot;

  slot = _gum_code_store_try_take_tail (store, pc, GUM_TAIL_SIZE,
      &ctx->spare_tail);
  if (slot == NULL)
    return NULL;

  ctx->run_tail = slot;
  ctx->run_tail_store = store;

  return slot;
}

static const GumRunNeighbor *
gum_run_hijack_find_neighbor (GumRunHijack * hijack,
                              gconstpointer pc)
{
  gsize thunks_size = hijack->ctx->stalker->thunks_size;
  guint i;

  for (i = 0; i != hijack->neighbors->len; i++)
  {
    const GumRunNeighbor * neighbor =
        &g_array_index (hijack->neighbors, GumRunNeighbor, i);

    if (gum_is_within (neighbor->thunks, thunks_size, pc))
      return neighbor;
  }

  return NULL;
}

static GumCodeStore *
gum_run_hijack_find_store (GumRunHijack * hijack,
                           gconstpointer pc)
{
  guint i;

  for (i = 0; i != hijack->stores->len; i++)
  {
    GumCodeStore * store = g_ptr_array_index (hijack->stores, i);

    if (_gum_code_store_contains (store, pc))
      return store;
  }

  return NULL;
}

static gboolean
gum_stalker_has_tail_page_at (GumStalker * self,
                              gconstpointer address)
{
  GSList * cur;

  for (cur = self->tail_pages; cur != NULL; cur = cur->next)
  {
    GumTailPage * page = cur->data;

    if (gum_is_within (page->base, self->page_size, address))
      return TRUE;
  }

  return FALSE;
}

static GumTailSlot *
gum_stalker_try_take_tail (GumStalker * self,
                           gconstpointer target)
{
  GumTailSlot ** link;

  for (link = &self->free_tails; *link != NULL; link = &(*link)->next)
  {
    GumTailSlot * slot = *link;

    if (_gum_stalker_can_jump (GUM_ADDRESS (slot->code),
          GUM_ADDRESS (target)) &&
        _gum_stalker_can_jump (GUM_ADDRESS (slot->code) + GUM_TAIL_SIZE,
          GUM_ADDRESS (target)))
    {
      *link = slot->next;
      return slot;
    }
  }

  return NULL;
}

static gboolean
gum_stalker_add_tail_page_near (GumStalker * self,
                                gconstpointer target)
{
  GumAddressSpec spec;
  GumTailPage * page;
  gsize offset;

  spec.near_address = (gpointer) target;
  spec.max_distance = GUM_ARM64_B_MAX_DISTANCE - self->page_size;

  page = g_new (GumTailPage, 1);
  page->base = gum_memory_allocate_near (&spec, self->page_size,
      self->page_size, (self->code_write_mode == GUM_CODE_WRITE_IN_PLACE)
          ? GUM_PAGE_RWX
          : GUM_PAGE_RW);
  if (page->base == NULL)
  {
    g_free (page);
    return FALSE;
  }
  _gum_stalker_seal_code (self, page->base, self->page_size);
  page->writable_delta = _gum_stalker_alias_code (self, page->base,
      self->page_size);

  gum_spinlock_acquire (&self->tail_lock);

  self->tail_pages = g_slist_prepend (self->tail_pages, page);

  for (offset = 0; offset != self->page_size; offset += GUM_TAIL_SIZE)
  {
    GumTailSlot * slot = g_new (GumTailSlot, 1);

    slot->next = self->free_tails;
    slot->sibling = NULL;
    slot->code = (guint8 *) page->base + offset;
    slot->writable_delta = page->writable_delta;
    self->free_tails = slot;
  }

  gum_spinlock_release (&self->tail_lock);

  return TRUE;
}

static void
gum_stalker_give_back_tail (GumStalker * self,
                            GumTailSlot * slot)
{
  gum_spinlock_acquire (&self->tail_lock);
  slot->next = self->free_tails;
  self->free_tails = slot;
  gum_spinlock_release (&self->tail_lock);
}

static void
gum_stalker_free_tail_pages (GumStalker * self)
{
  while (self->free_tails != NULL)
  {
    GumTailSlot * slot = self->free_tails;

    self->free_tails = slot->next;
    g_free (slot);
  }

  while (self->tail_pages != NULL)
  {
    GumTailPage * page = self->tail_pages->data;

    _gum_stalker_unalias_code (page->base, self->page_size,
        page->writable_delta);
    gum_memory_free (page->base, self->page_size);
    g_free (page);

    self->tail_pages = g_slist_delete_link (self->tail_pages,
        self->tail_pages);
  }
}

static void
gum_write_tail (gpointer code,
                gssize writable_delta,
                const GumCpuContext * cpu_context,
                gconstpointer target)
{
  guint32 * insns = (guint32 *) ((guint8 *) code + writable_delta);
  guint64 * literals = (guint64 *) (insns + 4);
  gint64 distance;

  literals[0] = GUINT64_TO_LE (cpu_context->x[16]);
  literals[1] = GUINT64_TO_LE (cpu_context->x[17]);

  distance = (gint64) GPOINTER_TO_SIZE (target) -
      (gint64) (GPOINTER_TO_SIZE (code) + 8);

  insns[0] = GUINT32_TO_LE (GUM_LDR_X16_TAIL_LITERAL);
  insns[1] = GUINT32_TO_LE (GUM_LDR_X17_TAIL_LITERAL);
  insns[2] = GUINT32_TO_LE (GUM_B_IMM | ((distance / 4) & GUM_INT26_MASK));
  insns[3] = GUINT32_TO_LE (GUM_BRK);

  gum_clear_cache (code, GUM_TAIL_SIZE);
}

static void
gum_exec_ctx_rewind_run (GumExecCtx * ctx)
{
  ctx->resume_pc = (guint8 *) ctx->resume_pc - sizeof (guint32);

  if (ctx->run_target == ctx->run_fallback)
  {
    ctx->fallback_target = ctx->resume_pc;
    return;
  }

  gum_write_tail (ctx->run_target, ctx->run_tail_writable_delta,
      &ctx->interrupted_context, ctx->resume_pc);
}

static void
gum_exec_ctx_retire_run (GumExecCtx * ctx)
{
  GumExecCtx * successor;
  gpointer entry;

  successor = gum_exec_ctx_close_succession (ctx);
  if (successor == NULL)
  {
    gum_exec_ctx_retire_to (ctx, ctx->run_target);
    return;
  }

  entry = gum_exec_ctx_take_over (successor, ctx, ctx->resume_pc);
  if (entry == ctx->resume_pc)
  {
    gum_exec_ctx_retire_to (ctx, ctx->run_target);
  }
  else if (entry == successor->infect_thunk &&
      ctx->stalker->code_write_mode != GUM_CODE_WRITE_WHILE_THAWED)
  {
    gum_write_tail (successor->tail_slot, successor->thunks_writable_delta,
        &ctx->interrupted_context, entry);
    gum_exec_ctx_retire_to (ctx, successor->tail_slot);
  }
  else
  {
    ctx->fallback_target = entry;
    gum_exec_ctx_retire_to (ctx, ctx->run_fallback);
  }
}

static void
gum_exec_ctx_release_run_tail (GumExecCtx * ctx)
{
  GumTailSlot * slot = g_steal_pointer (&ctx->run_tail);

  g_free (g_steal_pointer (&ctx->spare_tail));

  if (slot != NULL)
  {
    if (ctx->run_tail_store != NULL)
      _gum_code_store_give_back_tail (ctx->run_tail_store, slot);
    else
      gum_stalker_give_back_tail (ctx->stalker, slot);
  }

  if (ctx->run_stores != NULL)
  {
    gum_release_run_snapshot (ctx->stalker,
        g_steal_pointer (&ctx->run_neighbors),
        g_steal_pointer (&ctx->run_stores));
  }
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
  const GumExecCtxSlot * slot = ctx->store->ctx_slot;

  _gum_exec_ctx_slot_set_value (&_gum_stalker_exec_ctx_slot, GUM_EXEC_CTX_CELL,
      ctx);
  if (slot != &_gum_stalker_exec_ctx_slot)
    _gum_exec_ctx_slot_set_value (slot, GUM_EXEC_CTX_CELL, ctx);
}

static void
gum_stalker_detach_exec_ctx (GumExecCtx * ctx)
{
  const GumExecCtxSlot * slot = ctx->store->ctx_slot;

  if (slot != &_gum_stalker_exec_ctx_slot)
    _gum_exec_ctx_slot_set_value (slot, GUM_EXEC_CTX_CELL, NULL);
  _gum_exec_ctx_slot_set_value (&_gum_stalker_exec_ctx_slot, GUM_EXEC_CTX_CELL,
      NULL);
}

static GumExecCtx *
gum_stalker_get_exec_ctx (void)
{
  return _gum_exec_ctx_slot_get_value (&_gum_stalker_exec_ctx_slot,
      GUM_EXEC_CTX_CELL);
}

#if defined (HAVE_GLIBC) || defined (HAVE_ANDROID) || defined (HAVE_FREEBSD)
const guint8 *
_gum_stalker_get_thread_pointer (void)
{
  return __builtin_thread_pointer ();
}
#endif

#if defined (GUM_HAVE_THREAD_AGNOSTIC_CODE) && defined (G_OS_NONE)
const gchar *
_gum_stalker_explain_unusable_thread_cell (const GumThreadCellLayout * layout)
{
  guint i;

  if (gum_thread_exit_address == NULL)
  {
    return "no thread exit routine was provided through "
        "gum_barebone_query_thread_exit_routine()";
  }

  switch (layout->anchor)
  {
    case GUM_BAREBONE_THREAD_ANCHOR_ARM64_SYSTEM_REGISTER:
      if (layout->anchor_value > 0x7fff)
      {
        return "the system register is not encoded as by "
            "GUM_BAREBONE_ARM64_SYSREG()";
      }
      if (layout->anchor_clear_bits != 0 &&
          !gum_can_clear_bits_from_register (layout->anchor_clear_bits))
      {
        return "the bits to clear from the system register do not form a "
            "logical immediate";
      }
      break;
    case GUM_BAREBONE_THREAD_ANCHOR_ARM64_REGISTER:
      if (layout->anchor_value != 18)
      {
        return "arm64 can only use x18 as the anchor register, as Stalker's "
            "code uses the others";
      }
      if (layout->anchor_clear_bits != 0)
        return "arm64 cannot clear bits from x18, as it never copies it";
      break;
    case GUM_BAREBONE_THREAD_ANCHOR_ADDRESS:
      break;
    default:
      return "arm64 can only find the thread words through a system "
          "register, x18 or a fixed address";
  }

  for (i = 0; i != layout->n_hops; i++)
  {
    const gint32 hop = layout->hops[i];

    if (hop < -256 || hop >= GUM_LDR_OFFSET_LIMIT || hop % 8 != 0)
      return "a hop to the thread words is not a multiple of 8 from -256 to "
          "32760";
  }

  if (-layout->thread_pointer_bias >= GUM_SUB_IMM_LIMIT ||
      layout->thread_pointer_bias % 8 != 0 ||
      layout->value_offset >= GUM_LDR_OFFSET_LIMIT ||
      layout->value_offset % 8 != 0)
  {
    return "a thread word is not at a multiple of 8 from -4088 to 32760";
  }

  return NULL;
}

static gboolean
gum_can_clear_bits_from_register (guint64 bits)
{
  guint32 insn;
  GumArm64Writer cw;
  gboolean encodable;

  gum_arm64_writer_init (&cw, &insn);
  encodable = gum_arm64_writer_put_and_reg_reg_imm (&cw, ARM64_REG_X0,
      ARM64_REG_X0, ~bits);
  gum_arm64_writer_clear (&cw);

  return encodable;
}
#elif defined (GUM_HAVE_THREAD_AGNOSTIC_CODE)
gboolean
_gum_stalker_can_use_thread_cell (const GumThreadCellLayout * layout)
{
  gssize base_offset = -(gssize) layout->thread_pointer_bias;

  return gum_thread_exit_address != NULL &&
      base_offset >= 0 && base_offset < GUM_SUB_IMM_LIMIT &&
      layout->value_offset % sizeof (gpointer) == 0 &&
      layout->value_offset < GUM_LDR_OFFSET_LIMIT;
}
#endif

gpointer
_gum_stalker_toggle_thread_cell_mask (gpointer value)
{
  return GSIZE_TO_POINTER (GPOINTER_TO_SIZE (value) ^ GUM_EXEC_CTX_COOKIE);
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
  *suspended_sp = ctx->prolog_sp;

  return TRUE;
}

void
_gum_stalker_enumerate_current_code (GumFoundRangeFunc func,
                                     gpointer user_data)
{
  GumCodeStore * store = gum_stalker_get_exec_ctx ()->store;

  gum_spinlock_acquire (&store->code_lock);

  if (_gum_slab_list_enumerate (&store->code_slab->slab, func, user_data))
    _gum_slab_list_enumerate (&store->slow_slab->slab, func, user_data);

  _gum_code_store_unlock (store);
}

guint
_gum_stalker_get_current_branch_target_index_bits (void)
{
  return gum_stalker_get_exec_ctx ()->store->branch_target_index_bits;
}

void
_gum_stalker_set_code_range_size (GumStalker * self,
                                  gsize size)
{
  self->shared_code_range_size = size;
  self->private_code_range_size = size;
}

void
_gum_stalker_force_embedded_cells (GumStalker * self)
{
  self->uses_thread_cells = FALSE;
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
_gum_stalker_get_block_revivals (GumStalker * self)
{
  return g_atomic_int_get (&self->block_revivals);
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

guint
_gum_stalker_get_pending_calls (GumStalker * self,
                                GumThreadId thread_id)
{
  guint pending_calls = 0;
  GSList * cur;

  GUM_STALKER_LOCK (self);

  for (cur = self->contexts; cur != NULL; cur = cur->next)
  {
    GumExecCtx * ctx = cur->data;

    if (ctx->thread_id == thread_id &&
        ctx->purpose == GUM_EXEC_CTX_FOR_FOLLOW)
    {
      pending_calls = ctx->pending_calls;
      break;
    }
  }

  GUM_STALKER_UNLOCK (self);

  return pending_calls;
}

void
_gum_stalker_enumerate_current_cache_spans (GumFoundStalkerCacheSpanFunc func,
                                            gpointer user_data)
{
  _gum_code_store_enumerate_image_spans (gum_stalker_get_exec_ctx ()->store,
      func, user_data);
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
        gum_exec_ctx_is_following (candidate))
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
  gssize writable_delta;
  GumArm64Writer cw;

  gate = gum_memory_allocate (NULL, self->page_size, self->page_size,
      (self->code_write_mode == GUM_CODE_WRITE_IN_PLACE)
          ? GUM_PAGE_RWX
          : GUM_PAGE_RW);
  _gum_stalker_seal_code (self, gate, self->page_size);
  writable_delta = _gum_stalker_alias_code (self, gate, self->page_size);

  _gum_stalker_thaw (self, gate, self->page_size);
  gum_arm64_writer_init (&cw, NULL);
  gum_reset_code_writer (&cw, gate, writable_delta, NULL);

  gum_write_stack_departure_gate (&cw);
  gum_tail_departure_gate = GSIZE_TO_POINTER (cw.pc);
  gum_write_tail_departure_gate (&cw);
#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE
  if (_gum_stalker_exec_ctx_slot.has_layout)
  {
    gum_cell_departure_gate = GSIZE_TO_POINTER (cw.pc);
    gum_write_cell_departure_gate (&cw);
  }
#endif

  gum_arm64_writer_flush (&cw);
  _gum_stalker_freeze (self, gate, gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);

  _gum_stalker_unalias_code (gate, self->page_size, writable_delta);

  return gate;
}

static void
gum_write_stack_departure_gate (GumArm64Writer * cw)
{
  gum_arm64_writer_put_ldr_reg_u32 (cw, ARM64_REG_W17, GUM_EXEC_CTX_DEPARTED);
  gum_arm64_writer_put_instruction (cw, GUM_STLR_W17_X16);
  gum_arm64_writer_put_ldp_reg_reg_reg_offset (cw, ARM64_REG_X16,
      ARM64_REG_X17, ARM64_REG_SP, 0, GUM_INDEX_SIGNED_OFFSET);
  gum_arm64_writer_put_add_reg_reg_imm (cw, ARM64_REG_SP, ARM64_REG_SP,
      GUM_RED_ZONE_SIZE + 16);
  gum_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_X17);
}

static void
gum_write_tail_departure_gate (GumArm64Writer * cw)
{
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X16, ARM64_REG_X17,
      G_STRUCT_OFFSET (GumExecCtx, departure_target) -
      G_STRUCT_OFFSET (GumExecCtx, state));
  gum_arm64_writer_put_instruction (cw, GUM_STLR_WZR_X17);
  gum_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_X16);
}

#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE

static void
gum_write_cell_departure_gate (GumArm64Writer * cw)
{
  const GumThreadCellLayout * spill =
      &_gum_stalker_exec_ctx_slot.cells[GUM_EXEC_CTX_CELL_SPILL].layout;
  arm64_reg base;

  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X16, ARM64_REG_X17,
      G_STRUCT_OFFSET (GumExecCtx, departure_target) -
      G_STRUCT_OFFSET (GumExecCtx, state));
  gum_arm64_writer_put_instruction (cw, GUM_STLR_WZR_X17);
  gum_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_X17, ARM64_REG_X16);
  base = gum_write_load_thread_cells_base (spill, cw, ARM64_REG_X16);
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X16, base,
      spill->value_offset);
  gum_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_X17);
}

#endif

static void
gum_stalker_deinit_departure_gate (void)
{
  gum_memory_free (gum_departure_gate, gum_query_page_size ());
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
  if (self->code_write_mode == GUM_CODE_WRITE_VIA_ALIAS)
    gum_mprotect (code, size, GUM_PAGE_RX);
}

gssize
_gum_stalker_alias_code (GumStalker * self,
                         gpointer code,
                         gsize size)
{
  gpointer writable;

  if (self->code_write_mode != GUM_CODE_WRITE_VIA_ALIAS)
    return 0;

  writable = gum_memory_try_remap_writable_pages (code,
      size / self->page_size);

  return (guint8 *) writable - (guint8 *) code;
}

void
_gum_stalker_unalias_code (gpointer code,
                           gsize size,
                           gssize writable_delta)
{
  if (writable_delta == 0)
    return;

  gum_memory_dispose_writable_pages ((guint8 *) code + writable_delta,
      size / gum_query_page_size ());
}

static GumAddress
gum_stalker_translate_unwind_pc (GumUnwindPcTranslator * translator,
                                 GumAddress code_address)
{
#ifdef GUM_HAVE_UNWIND_PC_TRANSLATION
  GumExecCtx * ctx;
  GumCodeStore * store;
  gpointer real_address;

  ctx = gum_stalker_get_exec_ctx ();
  if (ctx == NULL)
    return 0;

  store = ctx->store;

  gum_spinlock_acquire (&store->code_lock);
  real_address = _gum_address_map_lookup (&store->excluded_calls,
      GSIZE_TO_POINTER (code_address));
  _gum_code_store_unlock (store);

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

  resume_ip = (guint8 *) gum_exec_ctx_switch_block (ctx, NULL,
      GSIZE_TO_POINTER (real_resume_ip), NULL) + GUM_RESTORATION_PROLOG_SIZE;
  _Unwind_SetIP ((struct _Unwind_Context *) unwind_context,
      GPOINTER_TO_SIZE (resume_ip));

  for (i = 0; i != GUM_SCRATCH_REG_COUNT; i++)
  {
    ctx->scratch_shadow[i] = _Unwind_GetGR (unwind_context,
        GUM_SCRATCH_REG_BOTTOM - ARM64_REG_X0 + i);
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
  ctx->thread_id = thread_id;

  ctx->stack_base = gum_memory_allocate (NULL, GUM_STALKER_STACK_SIZE,
      stalker->page_size, GUM_PAGE_RW);
  ctx->stack_top = (guint8 *) ctx->stack_base + GUM_STALKER_STACK_SIZE;

  ctx->sink = (sink != NULL)
      ? g_object_ref (sink)
      : gum_event_sink_make_default ();
  ctx->sink_mask = gum_event_sink_query_mask (ctx->sink);
  ctx->sink_process_impl = GUM_EVENT_SINK_GET_IFACE (ctx->sink)->process;

  ctx->observer = NULL;

  ctx->thunks = (guint8 *) ctx + stalker->thunks_offset;
  ctx->tail_slot =
      (guint8 *) ctx->thunks + stalker->thunks_size - GUM_TAIL_SIZE;
  _gum_stalker_seal_code (stalker, ctx->thunks, stalker->thunks_size);
  ctx->thunks_writable_delta = _gum_stalker_alias_code (stalker, ctx->thunks,
      stalker->thunks_size);
  gum_exec_ctx_write_thunk_helpers (ctx);

  _gum_code_store_key_init (&key, stalker, transformer, ctx->sink_mask,
      thread_id);
  ctx->transformer = g_object_ref (key.transformer);
  ctx->user_data = key.user_data;
  _gum_code_store_join (stalker, ctx, &key);
  gum_exec_ctx_select_branch_targets (ctx);

  ctx->depth = 0;

  return ctx;
}

static void
gum_exec_ctx_dispose (GumExecCtx * ctx)
{
  gum_exec_ctx_complete_activation (ctx);

  gum_exec_ctx_release_run_tail (ctx);

  _gum_code_store_leave (ctx->stalker, ctx);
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
gum_exec_ctx_free (GumExecCtx * ctx)
{
  GumStalker * stalker = ctx->stalker;

  g_object_unref (ctx->transformer);
  g_object_unref (ctx->sink);
  g_clear_object (&ctx->observer);

  gum_memory_free (ctx->stack_base, GUM_STALKER_STACK_SIZE);

  _gum_stalker_unalias_code (ctx->thunks, stalker->thunks_size,
      ctx->thunks_writable_delta);
  gum_memory_free (ctx, stalker->ctx_size);

  g_object_unref (stalker);
}

static void
gum_exec_ctx_select_branch_targets (GumExecCtx * ctx)
{
  GumIcEntry ** targets;

  targets = gum_exec_ctx_consults_switch_callback (ctx)
      ? gum_no_branch_targets
      : ctx->store->branch_targets;

  ctx->jump_targets = targets;
  ctx->call_targets = targets + 1;
  ctx->branch_targets_pending = FALSE;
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
  ctx->jump_targets = gum_no_branch_targets;
  ctx->call_targets = gum_no_branch_targets + 1;
  ctx->branch_targets_pending = TRUE;
}

static gboolean
gum_exec_ctx_uses_branch_targets (GumExecCtx * ctx)
{
  return ctx->jump_targets != gum_no_branch_targets;
}

static void
gum_exec_ctx_write_thunk_helpers (GumExecCtx * ctx)
{
  GumStalker * stalker = ctx->stalker;
  GumArm64Writer cw;

  _gum_stalker_thaw (stalker, ctx->thunks, stalker->thunks_size);
  gum_arm64_writer_init (&cw, NULL);
  gum_reset_code_writer (&cw, ctx->thunks, ctx->thunks_writable_delta, NULL);

  ctx->thunk_prolog = GSIZE_TO_POINTER (cw.pc);
  gum_write_prolog_helper (GUM_PROLOG_MINIMAL, &cw);

  ctx->thunk_epilog = GSIZE_TO_POINTER (cw.pc);
  gum_write_epilog_helper (GUM_PROLOG_MINIMAL, &cw);

  gum_exec_ctx_write_departure_thunk (ctx, &cw);

  gum_arm64_writer_flush (&cw);
  ctx->infect_thunk = GSIZE_TO_POINTER (cw.pc);

  _gum_stalker_freeze (stalker, ctx->thunks, gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);
}

static void
gum_exec_ctx_write_departure_thunk (GumExecCtx * ctx,
                                    GumArm64Writer * cw)
{
  gpointer stack_gate;

  ctx->departure_thunk = GSIZE_TO_POINTER (cw->pc);

  stack_gate = gum_stalker_obtain_departure_gate (ctx->stalker);

#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE
  if (ctx->stalker->uses_thread_cells)
  {
    const GumThreadCellLayout * spill =
        &_gum_stalker_exec_ctx_slot.cells[GUM_EXEC_CTX_CELL_SPILL].layout;
    arm64_reg base;

    base = gum_write_load_thread_cells_base (spill, cw, ARM64_REG_X17);
    gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X16, base,
        spill->value_offset);
    gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X17,
        GUM_ADDRESS (&ctx->state));
    gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X16,
        GUM_ADDRESS (gum_cell_departure_gate));
    gum_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_X16);
    return;
  }
#endif

  gum_arm64_writer_put_sub_reg_reg_imm (cw, ARM64_REG_SP, ARM64_REG_SP,
      GUM_RED_ZONE_SIZE + 16);
  gum_arm64_writer_put_stp_reg_reg_reg_offset (cw, ARM64_REG_X16,
      ARM64_REG_X17, ARM64_REG_SP, 0, GUM_INDEX_SIGNED_OFFSET);
  gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X17,
      GUM_ADDRESS (&ctx->departure_target));
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X17,
      0);
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_SP,
      8);
  gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X16,
      GUM_ADDRESS (&ctx->state));
  gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X17,
      GUM_ADDRESS (stack_gate));
  gum_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_X17);
}

static void
gum_exec_ctx_seed_scratch_shadow (GumExecCtx * ctx,
                                  const guint64 * scratch_values)
{
  memcpy (ctx->scratch_shadow, scratch_values, sizeof (ctx->scratch_shadow));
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
  gum_stalker_detach_exec_ctx (ctx);

  gum_exec_ctx_retire (ctx, resume_at);
}

static void
gum_exec_ctx_retire (GumExecCtx * ctx,
                     gpointer resume_at)
{
  GumExecCtx * successor;

  successor = gum_exec_ctx_close_succession (ctx);
  gum_exec_ctx_retire_to (ctx, (successor != NULL)
      ? gum_exec_ctx_take_over (successor, ctx, resume_at)
      : resume_at);
}

static void
gum_exec_ctx_retire_to (GumExecCtx * ctx,
                        gpointer departure_target)
{
  ctx->current_block = NULL;

  ctx->departure_target = departure_target;
  ctx->resume_at = ctx->departure_thunk;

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
  gpointer code_address;

  if (real_address == NULL)
  {
    gum_exec_ctx_retire_unentered (ctx);
    return NULL;
  }

  if (real_address == gum_thread_exit_address)
  {
    gum_exec_ctx_retire (ctx, real_address);
    return ctx->resume_at;
  }

  gum_exec_ctx_seed_scratch_shadow (ctx, predecessor->scratch_shadow);

  ctx->current_block = gum_exec_ctx_obtain_block_for (ctx, real_address,
      &code_address);

  if (gum_exec_ctx_maybe_unfollow (ctx, real_address))
    return ctx->resume_at;

  gum_event_sink_start (ctx->sink);
  ctx->sink_started = TRUE;

  return gum_exec_ctx_write_infect_thunk (ctx, NULL, code_address);
}

static void
gum_exec_ctx_retire_unentered (GumExecCtx * ctx)
{
  gum_exec_ctx_retire (ctx, NULL);
  g_atomic_int_set (&ctx->state, GUM_EXEC_CTX_DEPARTED);
}

static gboolean
gum_exec_ctx_has_executed (GumExecCtx * ctx)
{
  return ctx->resume_at != NULL;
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

  if (g_atomic_int_get (&target_block->recycle_count) <
      ctx->stalker->trust_threshold)
  {
    return FALSE;
  }

  return TRUE;
}

#define GUM_ENTRYGATE(name) \
    gum_exec_ctx_replace_current_block_from_##name
#define GUM_DEFINE_ENTRYGATE(name) \
    static gpointer \
    GUM_ENTRYGATE (name) ( \
        GumExecCtx * ctx, \
        GumExecBlock * block, \
        gpointer start_address, \
        gpointer from_insn) \
    { \
      if (ctx->observer != NULL) \
        gum_stalker_observer_increment_##name (ctx->observer); \
      \
      return gum_exec_ctx_switch_block (ctx, block, start_address, from_insn); \
    }

GUM_DEFINE_ENTRYGATE (call_imm)
GUM_DEFINE_ENTRYGATE (call_reg)
GUM_DEFINE_ENTRYGATE (excluded_call_imm)
GUM_DEFINE_ENTRYGATE (excluded_call_reg)
GUM_DEFINE_ENTRYGATE (ret)

GUM_DEFINE_ENTRYGATE (jmp_imm)
GUM_DEFINE_ENTRYGATE (jmp_reg)

GUM_DEFINE_ENTRYGATE (jmp_cond_cc)
GUM_DEFINE_ENTRYGATE (jmp_cond_cbz)
GUM_DEFINE_ENTRYGATE (jmp_cond_cbnz)
GUM_DEFINE_ENTRYGATE (jmp_cond_tbz)
GUM_DEFINE_ENTRYGATE (jmp_cond_tbnz)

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

  if (start_address == gum_unfollow_me_address ||
      start_address == gum_deactivate_address)
  {
    ctx->unfollow_called_while_still_following = TRUE;
    ctx->current_block = NULL;
    ctx->resume_at = start_address;
  }
  else if (start_address == gum_thread_exit_address)
  {
    gum_exec_ctx_unfollow (ctx, start_address);
  }
  else if (gum_exec_ctx_maybe_unfollow (ctx, start_address))
  {
  }
  else if (_gum_code_store_contains (ctx->store, start_address))
  {
    ctx->current_block = NULL;
    ctx->resume_at = start_address;
  }
  else
  {
    const gboolean reached_activation_target =
        start_address == ctx->activation_target;

    if (reached_activation_target)
      gum_exec_ctx_complete_activation (ctx);

    ctx->current_block = gum_exec_ctx_obtain_block_for (ctx, start_address,
        &ctx->resume_at);

    if (reached_activation_target)
    {
      _gum_exec_block_add_flags (ctx->current_block,
          GUM_EXEC_BLOCK_ACTIVATION_TARGET);
    }

    gum_exec_ctx_maybe_unfollow (ctx, start_address);
  }

  /*
   * When we fetch a block to be executed, before we make use of the
   * code_address, we first call-back to the observer to allow the user to make
   * any modifications to it. We also pass the user the instruction which was
   * executed immediately before the transition as well as the real address of
   * the target for the branch which resulted in this transition.
   *
   * The user can observe or modify the code being written to a given
   * instrumented address by making use of a transformer. This callback gives
   * the user the ability to modify control-flow rather than just the
   * instructions being executed.
   *
   * It should be noted that as well as making an instantaneous change to the
   * control flow, in the event that backpatching is enabled, this will result
   * in any backpatches being modified accordingly. It is therefore expected
   * that if the user is making use of backpatching that any callback should
   * provide a consistent result when called multiple times with the same
   * inputs.
   *
   *
   *
   * This is necessary since if we must reach the block with an indirect branch
   * (e.g. it is too far away for an immediate branch) then we must clobber a
   * register since AArch64 only has limited range for direct calls. If however,
   *
   * This peculiarity may cause issues for integrators which wish to optionally
   * skip a preamble emitted at the start of a block.
   */
  target = (g_atomic_int_get (&ctx->state) == GUM_EXEC_CTX_DESTROY_PENDING)
      ? &ctx->departure_target
      : &ctx->resume_at;
  gum_exec_ctx_query_block_switch_callback (ctx, block, start_address,
      from_insn, target);

  return ctx->resume_at;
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
                                         GumExecBlock * block)
{
  GumCodeStore * store = block->store;
  const gpointer start_address = block->real_start;
  gboolean compiled, holding = FALSE;

  g_atomic_int_inc (&ctx->stalker->entry_gate_visits);

  if (gum_exec_ctx_maybe_unfollow (ctx, start_address))
    return;

  gum_spinlock_acquire (&store->code_lock);

  if (block->invalidated)
  {
    compiled = gum_exec_ctx_revive_block (ctx, block);
    if (compiled)
      g_atomic_int_inc (&ctx->stalker->block_revivals);
  }
  else
  {
    holding = _gum_code_store_is_holding_departures (store);
    if (!holding)
      _gum_exec_block_update_patch_point (block);
    compiled = FALSE;
  }

  ctx->current_block = block;
  ctx->resume_at = (block->storage_block != NULL)
      ? block->storage_block->code_start
      : block->code_start;

  if (start_address == ctx->activation_target)
  {
    ctx->activation_target = NULL;
    _gum_exec_block_add_flags (block, GUM_EXEC_BLOCK_ACTIVATION_TARGET);
    _gum_code_store_forget_activation (store, ctx);
  }

  _gum_code_store_unlock (store);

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
    if (still_up_to_date && trust_threshold > 0)
      g_atomic_int_inc (&block->recycle_count);

    _gum_code_store_unlock (store);

    if (!still_up_to_date)
      gum_exec_ctx_recompile_block (ctx, block);
  }
  else
  {
    block = _gum_exec_block_build (ctx, real_address, 0);

    if ((block->flags & GUM_EXEC_BLOCK_FOLLOWS_EXCLUDED_CALL) != 0)
    {
      _gum_exec_block_add_flags (block, GUM_EXEC_BLOCK_DETACHED);
      _gum_code_store_add_detached_block (store, block);
    }
    else
    {
      _gum_address_map_insert (&store->mappings, real_address, block);
    }

    if (_gum_code_store_awaits_activation_at (store, real_address))
      _gum_exec_block_update_patch_point (block);

    _gum_block_recorder_maybe_store (&store->recorder, block);

    _gum_code_store_unlock (store);

    gum_exec_ctx_maybe_emit_compile_event (ctx, block);
  }

  *code_address = block->code_start;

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
  if (_gum_code_store_is_shareable (block->store))
    _gum_exec_block_replace (block, ctx);
  else
    gum_exec_ctx_rewrite_block (ctx, block);
}

GumExecBlock *
_gum_exec_ctx_compile_storage_block (GumExecCtx * ctx,
                                     GumExecBlock * block)
{
  GumExecBlock * storage_block;

  storage_block = _gum_exec_block_new (ctx, block->real_start,
      block->flags & GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS);
  gum_exec_ctx_compile_block (ctx, storage_block, block, block->real_start,
      _gum_slab_writable (&storage_block->code_slab->slab,
        storage_block->code_start),
      GUM_ADDRESS (storage_block->code_start),
      &storage_block->real_size, &storage_block->code_size,
      &storage_block->slow_size);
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
  GumSlab * code_slab = &block->code_slab->slab;
  guint8 * scratch_base = store->scratch_slab->slab.data;
  gboolean helpers_in_reach, pool_has_room;
  guint input_size, output_size, slow_size;
  gsize new_snapshot_size, new_block_size;

  _gum_code_store_maybe_create_new_code_slabs (store, ctx);
  _gum_code_store_maybe_create_new_data_slab (store);

  helpers_in_reach =
      _gum_store_range_contains_code (store->range, internal_code);
  pool_has_room = _gum_slab_available (&block->code_slab->pool->slab) >=
      store->block_pool_reserve;
  if (!helpers_in_reach || !pool_has_room)
  {
    _gum_exec_block_replace (block, ctx);
    return;
  }

  gum_exec_ctx_write_scratch_slab (ctx, block, &input_size, &output_size,
      &slow_size);
  block->invalidated = FALSE;

  new_snapshot_size =
      _gum_stalker_snapshot_space_needed_for (stalker, input_size);

  new_block_size = output_size + new_snapshot_size;

  if (new_block_size <= block->capacity)
  {
    block->real_size = input_size;
    block->code_size = output_size;

    _gum_stalker_thaw (stalker, internal_code, block->capacity);
    memcpy (_gum_slab_writable (code_slab, internal_code), scratch_base,
        output_size);
    memcpy (_gum_slab_writable (code_slab,
          _gum_exec_block_get_snapshot_start (block)),
        block->real_start, new_snapshot_size);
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
                                 guint * output_size,
                                 guint * slow_size)
{
  GumCodeStore * store = ctx->store;
  GumStalker * stalker = ctx->stalker;
  guint8 * internal_code = block->code_start;
  GumSlowSlab * slow_slab;
  gsize slow_available;
  gpointer slow_start;
  GumCodeSlab * prev_code_slab;
  GumSlowSlab * prev_slow_slab;
  guint8 * scratch_base;

  slow_slab = store->slow_slab;

  slow_available = _gum_slab_available (&slow_slab->slab);

  _gum_code_slab_init_scratch (store->scratch_slab, GUM_SCRATCH_SLAB_SIZE);

  slow_start = _gum_slab_cursor (&slow_slab->slab);
  slow_available = _gum_slab_available (&slow_slab->slab);
  _gum_stalker_thaw (stalker, slow_start, slow_available);

  if (block->storage_block != NULL)
    _gum_exec_block_clear (block->storage_block);
  _gum_exec_block_clear (block);

  prev_code_slab = block->code_slab;
  prev_slow_slab = block->slow_slab;

  block->code_slab = store->scratch_slab;
  block->slow_slab = store->slow_slab;
  block->slow_start = _gum_slab_cursor (&slow_slab->slab);
  scratch_base = store->scratch_slab->slab.data;
  store->scratch_slab->pool = prev_code_slab->pool;
  memcpy (store->scratch_slab->invalidators, prev_code_slab->invalidators,
      sizeof (prev_code_slab->invalidators));

  gum_exec_ctx_compile_block (ctx, block, NULL, block->real_start,
      scratch_base,
      GUM_ADDRESS (internal_code), input_size, output_size, slow_size);
  _gum_slab_reserve (&slow_slab->slab, *slow_size);
  _gum_stalker_freeze (stalker, slow_start, *slow_size);

  block->code_slab = prev_code_slab;
  block->slow_slab = prev_slow_slab;
}

GumAddress
_gum_stalker_decode_code_address (GumAddress address,
                                  GumExecBlockFlags * mode)
{
  *mode = 0;
  return address;
}

GumAddress
_gum_stalker_encode_code_address (GumAddress address,
                                  GumExecBlockFlags mode)
{
  return address;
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
  switch (form)
  {
    case GUM_ARM64_FIXUP_FORM_INSN:
    case GUM_ARM64_FIXUP_FORM_PAGE_OFFSET:
      return sizeof (guint32);
    default:
      return 0;
  }
}

gboolean
_gum_stalker_apply_fixup_form (GumCachedFixupForm form,
                               guint8 * field,
                               GumAddress field_address,
                               GumAddress target)
{
  switch (form)
  {
    case GUM_ARM64_FIXUP_FORM_INSN:
      return gum_encode_pc_relative ((guint32 *) field, field_address,
          target);
    case GUM_ARM64_FIXUP_FORM_PAGE_OFFSET:
      gum_encode_page_offset ((guint32 *) field, target);
      return TRUE;
    default:
      return FALSE;
  }
}

static gboolean
gum_encode_pc_relative (guint32 * location,
                        GumAddress pc,
                        GumAddress target)
{
  guint32 insn;
  gint64 distance, imm;

  insn = GUINT32_FROM_LE (*location);
  distance = (gint64) target - (gint64) pc;

  if ((insn & 0x7c000000) == 0x14000000)
  {
    imm = distance / 4;
    if (distance % 4 != 0 || !GUM_IS_WITHIN_INT26_RANGE (imm))
      return FALSE;
    insn = (insn & 0xfc000000) | (imm & GUM_INT26_MASK);
  }
  else if ((insn & 0xff000010) == 0x54000000 ||
      (insn & 0x7e000000) == 0x34000000 ||
      (insn & 0x3b000000) == 0x18000000)
  {
    imm = distance / 4;
    if (distance % 4 != 0 || !GUM_IS_WITHIN_INT19_RANGE (imm))
      return FALSE;
    insn = (insn & 0xff00001f) | ((imm & GUM_INT19_MASK) << 5);
  }
  else if ((insn & 0x7e000000) == 0x36000000)
  {
    imm = distance / 4;
    if (distance % 4 != 0 || !GUM_IS_WITHIN_INT14_RANGE (imm))
      return FALSE;
    insn = (insn & 0xfff8001f) | ((imm & GUM_INT14_MASK) << 5);
  }
  else if ((insn & 0x9f000000) == 0x10000000 ||
      (insn & 0x9f000000) == 0x90000000)
  {
    imm = ((insn & 0x80000000) != 0)
        ? (gint64) (target & ~G_GUINT64_CONSTANT (0xfff)) / 4096 -
          (gint64) (pc & ~G_GUINT64_CONSTANT (0xfff)) / 4096
        : distance;
    if (!GUM_IS_WITHIN_INT21_RANGE (imm))
      return FALSE;
    insn = (insn & 0x9f00001f) | ((imm & 0x3) << 29) |
        (((imm >> 2) & GUM_INT19_MASK) << 5);
  }
  else
  {
    return FALSE;
  }

  *location = GUINT32_TO_LE (insn);

  return TRUE;
}

static void
gum_encode_page_offset (guint32 * location,
                        GumAddress target)
{
  guint32 insn = GUINT32_FROM_LE (*location);

  insn = (insn & 0xffc003ff) | (((target & 0xfff) / 8) << 10);

  *location = GUINT32_TO_LE (insn);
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

void
_gum_exec_ctx_compile_new_block (GumExecCtx * ctx,
                                 GumExecBlock * block)
{
  gum_exec_ctx_compile_block (ctx, block, NULL, block->real_start,
      _gum_slab_writable (&block->code_slab->slab, block->code_start),
      GUM_ADDRESS (block->code_start), &block->real_size, &block->code_size,
      &block->slow_size);
}

static void
gum_exec_ctx_compile_block (GumExecCtx * ctx,
                            GumExecBlock * block,
                            GumExecBlock * replaced,
                            gconstpointer input_code,
                            gpointer output_code,
                            GumAddress output_pc,
                            guint * input_size,
                            guint * output_size,
                            guint * slow_size)
{
  GumCodeStore * store = block->store;
  GumArm64Writer * cw = &store->writers.code_writer;
  GumArm64Writer * cws = &store->writers.slow_writer;
  GumArm64Relocator * rl = &store->writers.relocator;
  GumDataSlab * code_pool = block->code_slab->pool;
  GumDataSlab * slow_pool = block->slow_slab->pool;
  GumGeneratorContext gc;
  GumStalkerIterator iterator;
  GumStalkerOutput output;
  gboolean all_labels_resolved;
  gboolean all_slow_labels_resolved;

  gum_reset_code_writer (cw, output_code, 0, code_pool);
  cw->pc = output_pc;

  gum_reset_code_writer (cws, block->slow_start,
      block->slow_slab->slab.writable_delta, slow_pool);

  gum_arm64_relocator_reset (rl, input_code, cw);
  rl->addressing = GUM_ARM64_ADDRESSING_ABSOLUTE;

  gum_ensure_code_readable (input_code, store->stalker->page_size);

  gc.ctx = ctx;
  gc.instruction = NULL;
  gc.relocator = rl;
  gc.code_writer = cw;
  gc.slow_writer = cws;
  gc.continuation_real_address = NULL;
  gc.opened_prolog = GUM_PROLOG_NONE;
  gc.user_data_reg = ARM64_REG_INVALID;
  gc.activation_target =
      gum_exec_ctx_query_activation_target (ctx, block, replaced);

  iterator.exec_context = ctx;
  iterator.exec_block = block;
  iterator.generator_context = &gc;
  iterator.data_size = 0;

  iterator.instruction.ci = NULL;
  iterator.instruction.start = NULL;
  iterator.instruction.end = NULL;
  iterator.requirements = GUM_REQUIRE_NOTHING;
  iterator.state = GUM_ITERATOR_OPEN;

  output.writer.arm64 = cw;
  output.encoding = GUM_INSTRUCTION_DEFAULT;

  gum_exec_ctx_write_block_prefix (ctx, cw);
  gum_exec_block_write_patch_point (cw);

  gum_exec_block_maybe_write_call_probe_code (block, &gc);

  ctx->pending_calls++;
  store->transform_block_impl (store->key.transformer, &iterator, &output);
  ctx->pending_calls--;

  if (gc.continuation_real_address != NULL)
  {
    GumBranchTarget continue_target = { 0, };

    store->recorder.cacheable = FALSE;

    continue_target.absolute_address = gc.continuation_real_address;
    continue_target.reg = ARM64_REG_INVALID;
    gum_exec_block_write_jmp_transfer_code (block, &continue_target,
        GUM_ENTRYGATE (jmp_continuation), &gc);
  }

  gum_arm64_writer_put_brk_imm (cw, 14);

  all_labels_resolved = gum_arm64_writer_flush (cw);
  if (!all_labels_resolved)
    gum_panic ("Failed to resolve labels");
  gum_sync_literal_pool (cw, code_pool);

  cws->literal_pool = _gum_slab_cursor (&slow_pool->slab);
  cws->literal_pool_pc = GUM_ADDRESS (cws->literal_pool);
  all_slow_labels_resolved = gum_arm64_writer_flush (cws);
  if (!all_slow_labels_resolved)
    gum_panic ("Failed to resolve slow labels");
  gum_sync_literal_pool (cws, slow_pool);

  *input_size = rl->input_cur - rl->input_start;
  *output_size = gum_arm64_writer_offset (cw);
  *slow_size = gum_arm64_writer_offset (cws);
}

static gconstpointer
gum_exec_ctx_query_activation_target (GumExecCtx * ctx,
                                      GumExecBlock * block,
                                      GumExecBlock * replaced)
{
  GumCodeStore * store = block->store;
  gboolean compiling_replacement;

  if (ctx->activation_target == NULL)
    return NULL;

  compiling_replacement =
      _gum_code_store_is_replacing_block (store, block, replaced);
  if (compiling_replacement)
    return NULL;

  return ctx->activation_target;
}

static void
gum_exec_ctx_maybe_emit_compile_event (GumExecCtx * ctx,
                                       GumExecBlock * block)
{
  if ((ctx->sink_mask & GUM_COMPILE) != 0)
  {
    GumEvent ev;

    ev.type = GUM_COMPILE;
    ev.compile.start = block->real_start;
    ev.compile.end = block->real_start + block->real_size;

    ctx->sink_process_impl (ctx->sink, &ev, NULL);
  }
}

gboolean
gum_stalker_iterator_next (GumStalkerIterator * self,
                           const cs_insn ** insn)
{
  GumGeneratorContext * gc = self->generator_context;
  GumArm64Relocator * rl = gc->relocator;
  GumInstruction * instruction;
  gboolean is_first_instruction;
  guint n_read;

  if (self->state == GUM_ITERATOR_CLOSED)
    return FALSE;

  instruction = self->generator_context->instruction;
  is_first_instruction = instruction == NULL;

  if (instruction != NULL)
  {
    gboolean skip_implicitly_requested;

    skip_implicitly_requested = rl->outpos != rl->inpos;
    if (skip_implicitly_requested)
    {
      gum_arm64_relocator_skip_one (rl);
    }

    if (gum_stalker_iterator_is_out_of_space (self))
    {
      gc->continuation_real_address = instruction->end;
      gum_generator_context_release_user_data_reg (gc, gc->code_writer);
      return FALSE;
    }

    self->data_size = 0;

    if (!skip_implicitly_requested && gum_arm64_relocator_eob (rl))
    {
      gum_generator_context_release_user_data_reg (gc, gc->code_writer);
      return FALSE;
    }
  }

  instruction = &self->instruction;

  n_read = gum_arm64_relocator_read_one (rl, &instruction->ci);
  if (n_read == 0)
  {
    gum_generator_context_release_user_data_reg (gc, gc->code_writer);
    return FALSE;
  }

  instruction->start = GSIZE_TO_POINTER (instruction->ci->address);
  instruction->end = instruction->start + instruction->ci->size;

  self->generator_context->instruction = instruction;

  if (gc->user_data_reg != ARM64_REG_INVALID &&
      gum_instruction_touches_reg (gc, gc->user_data_reg))
  {
    gum_generator_context_release_user_data_reg (gc, gc->code_writer);
  }

  if (is_first_instruction &&
     (self->exec_block->store->key.sink_mask & GUM_BLOCK) != 0 &&
     (self->exec_block->flags & GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS) == 0)
  {
    gum_exec_block_write_block_event_code (self->exec_block, gc,
        GUM_CODE_INTERRUPTIBLE);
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
  GumArm64Writer * cw = gc->code_writer;
  gsize capacity, snapshot_size, pool_capacity, pending_literals_size;

  capacity = (guint8 *) _gum_slab_writable (slab, _gum_slab_end (slab)) -
      (guint8 *) gum_arm64_writer_cur (cw);

  snapshot_size = _gum_stalker_snapshot_space_needed_for (block->store->stalker,
      gc->instruction->end - block->real_start);

  pool_capacity = (guint8 *) _gum_slab_end (&block->code_slab->pool->slab) -
      (guint8 *) cw->literal_pool;

  pending_literals_size = gum_measure_pending_literals (cw) +
      gum_measure_pending_literals (gc->slow_writer);

  return capacity < GUM_EXEC_BLOCK_MIN_CAPACITY + snapshot_size ||
      pool_capacity < GUM_EXEC_BLOCK_MIN_CAPACITY + pending_literals_size +
      GUM_STALKER_INSTRUCTION_DATA_CAPACITY + 8;
}

static gsize
gum_measure_pending_literals (GumArm64Writer * cw)
{
  if (cw->literal_refs.data == NULL)
    return 0;

  return cw->literal_refs.length * sizeof (guint64);
}

void
gum_stalker_iterator_keep (GumStalkerIterator * self)
{
  GumExecBlock * block = self->exec_block;
  GumGeneratorContext * gc = self->generator_context;
  GumArm64Relocator * rl = gc->relocator;
  const cs_insn * insn = gc->instruction->ci;
  GumVirtualizationRequirements requirements;

  _gum_block_recorder_begin_kept_instruction (&block->store->recorder);

  requirements = GUM_REQUIRE_NOTHING;

  switch (insn->id)
  {
    case ARM64_INS_LDAXR:
    case ARM64_INS_LDAXP:
    case ARM64_INS_LDAXRB:
    case ARM64_INS_LDAXRH:
    case ARM64_INS_LDXR:
    case ARM64_INS_LDXP:
    case ARM64_INS_LDXRB:
    case ARM64_INS_LDXRH:
      block->flags |= GUM_EXEC_BLOCK_HAS_EXCLUSIVE_LOAD;
      break;
    case ARM64_INS_STXR:
    case ARM64_INS_STXP:
    case ARM64_INS_STXRB:
    case ARM64_INS_STXRH:
    case ARM64_INS_STLXR:
    case ARM64_INS_STLXP:
    case ARM64_INS_STLXRB:
    case ARM64_INS_STLXRH:
      block->flags |= GUM_EXEC_BLOCK_HAS_EXCLUSIVE_STORE;
      break;
    default:
      break;
  }

  if ((block->store->key.sink_mask & GUM_EXEC) != 0 &&
      (block->flags & GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS) == 0)
  {
    gum_exec_block_write_exec_event_code (block, gc, GUM_CODE_INTERRUPTIBLE);
  }

  switch (insn->id)
  {
    case ARM64_INS_B:
    case ARM64_INS_BR:
    case ARM64_INS_BRAA:
    case ARM64_INS_BRAAZ:
    case ARM64_INS_BRAB:
    case ARM64_INS_BRABZ:
    case ARM64_INS_BL:
    case ARM64_INS_BLR:
    case ARM64_INS_BLRAA:
    case ARM64_INS_BLRAAZ:
    case ARM64_INS_BLRAB:
    case ARM64_INS_BLRABZ:
    case ARM64_INS_CBZ:
    case ARM64_INS_CBNZ:
    case ARM64_INS_TBZ:
    case ARM64_INS_TBNZ:
      gum_generator_context_release_user_data_reg (gc, gc->code_writer);
      requirements = gum_exec_block_virtualize_branch_insn (block, gc);
      break;
    case ARM64_INS_RET:
    case ARM64_INS_RETAA:
    case ARM64_INS_RETAB:
      gum_generator_context_release_user_data_reg (gc, gc->code_writer);
      requirements = gum_exec_block_virtualize_ret_insn (block, gc);
      break;
    case ARM64_INS_SVC:
      requirements = gum_exec_block_virtualize_sysenter_insn (block, gc);
      break;
    case ARM64_INS_SMC:
    case ARM64_INS_HVC:
      g_assert_not_reached ();
      break;
    default:
      requirements = GUM_REQUIRE_RELOCATION;
  }

  gum_exec_block_close_prolog (block, gc, gc->code_writer);

  if ((requirements & GUM_REQUIRE_RELOCATION) != 0)
  {
    gum_arm64_relocator_write_one (rl);
    gum_exec_block_write_scratch_write_through (block, gc);
  }

  self->requirements = requirements;

  _gum_block_recorder_end_kept_instruction (&block->store->recorder);
}

GumCpuReg
gum_stalker_iterator_get_user_data_reg (GumStalkerIterator * self)
{
  GumGeneratorContext * gc = self->generator_context;
  GumArm64Writer * cw = gc->code_writer;
  arm64_reg reg;

  if (gc->user_data_reg != ARM64_REG_INVALID)
    return gc->user_data_reg;

  reg = gum_generator_context_pick_scratch_reg (gc, GUM_USER_DATA_REG_BOTTOM);
  gum_exec_ctx_write_load_current_ctx (self->exec_context, cw, reg);
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, reg, reg,
      G_STRUCT_OFFSET (GumExecCtx, user_data));
  gc->user_data_reg = reg;

  return reg;
}

void
gum_stalker_iterator_release_user_data_reg (GumStalkerIterator * self)
{
  GumGeneratorContext * gc = self->generator_context;

  gum_generator_context_release_user_data_reg (gc, gc->code_writer);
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

gboolean
_gum_stalker_iterator_find_uncacheable_address (GumStalkerIterator * self,
                                                GumAddress * address)
{
  return _gum_block_recorder_find_uncacheable_address (
      &self->exec_block->store->recorder, address);
}

static void
gum_generator_context_release_user_data_reg (GumGeneratorContext * gc,
                                             GumArm64Writer * cw)
{
  arm64_reg reg = gc->user_data_reg;

  if (reg == ARM64_REG_INVALID)
    return;

  gum_exec_ctx_write_restore_scratch_reg (gc->ctx, cw, reg);
  gc->user_data_reg = ARM64_REG_INVALID;
}

static void
gum_exec_block_write_scratch_write_through (GumExecBlock * block,
                                            GumGeneratorContext * gc)
{
  GumArm64Writer * cw = gc->code_writer;
  cs_regs regs_read, regs_written;
  uint8_t num_regs_read, num_regs_written;
  arm64_reg written_scratch_regs[GUM_SCRATCH_REG_COUNT];
  guint num_written_scratch_regs = 0;
  arm64_reg base;
  guint i;

  cs_regs_access (gc->relocator->capstone, gc->instruction->ci,
      regs_read, &num_regs_read, regs_written, &num_regs_written);

  for (i = 0; i != num_regs_written; i++)
  {
    arm64_reg reg = gum_to_x_register (regs_written[i]);

    if (reg >= GUM_SCRATCH_REG_BOTTOM && reg <= GUM_SCRATCH_REG_TOP)
      written_scratch_regs[num_written_scratch_regs++] = reg;
  }

  if (num_written_scratch_regs == 0)
    return;

  base = gum_generator_context_pick_scratch_reg (gc, GUM_SCRATCH_REG_BOTTOM);
  gum_exec_ctx_write_load_current_ctx (gc->ctx, cw, base);
  for (i = 0; i != num_written_scratch_regs; i++)
  {
    arm64_reg reg = written_scratch_regs[i];

    gum_arm64_writer_put_str_reg_reg_offset (cw, reg, base,
        gum_scratch_shadow_offset (reg));
  }
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, base, base,
      gum_scratch_shadow_offset (base));
}

static arm64_reg
gum_generator_context_pick_scratch_reg (GumGeneratorContext * gc,
                                        arm64_reg lowest)
{
  arm64_reg candidate;

  for (candidate = GUM_SCRATCH_REG_TOP;
      candidate >= lowest;
      candidate--)
  {
    if (candidate != gc->user_data_reg &&
        !gum_instruction_touches_reg (gc, candidate))
    {
      return candidate;
    }
  }

  g_assert_not_reached ();
}

static gboolean
gum_instruction_touches_reg (GumGeneratorContext * gc,
                             arm64_reg reg)
{
  cs_regs regs_read, regs_written;
  uint8_t num_regs_read, num_regs_written;
  guint i;

  cs_regs_access (gc->relocator->capstone, gc->instruction->ci,
      regs_read, &num_regs_read, regs_written, &num_regs_written);

  for (i = 0; i != num_regs_read; i++)
  {
    if (gum_to_x_register (regs_read[i]) == reg)
      return TRUE;
  }

  for (i = 0; i != num_regs_written; i++)
  {
    if (gum_to_x_register (regs_written[i]) == reg)
      return TRUE;
  }

  return FALSE;
}

static arm64_reg
gum_to_x_register (arm64_reg reg)
{
  if (reg >= ARM64_REG_W0 && reg <= ARM64_REG_W28)
    return ARM64_REG_X0 + (reg - ARM64_REG_W0);

  return reg;
}

static gsize
gum_scratch_shadow_offset (arm64_reg reg)
{
  return G_STRUCT_OFFSET (GumExecCtx, scratch_shadow) +
      (reg - GUM_SCRATCH_REG_BOTTOM) * sizeof (guint64);
}

static void
gum_exec_ctx_write_restore_scratch_reg (GumExecCtx * ctx,
                                        GumArm64Writer * cw,
                                        arm64_reg reg)
{
  gum_exec_ctx_write_load_current_ctx (ctx, cw, reg);
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, reg, reg,
      gum_scratch_shadow_offset (reg));
}

static void
gum_exec_ctx_write_load_current_ctx (GumExecCtx * ctx,
                                     GumArm64Writer * cw,
                                     arm64_reg reg)
{
#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE
  GumCodeStore * store = ctx->store;

  if (_gum_code_store_is_thread_agnostic (store))
  {
    gum_write_load_ctx_from_slot (
        &store->ctx_slot->cells[GUM_EXEC_CTX_CELL].layout, cw, reg);
    return;
  }
#endif

  gum_arm64_writer_put_ldr_reg_address (cw, reg, GUM_ADDRESS (ctx));
}

static void
gum_write_load_ctx_from_slot (const GumThreadCellLayout * layout,
                              GumArm64Writer * cw,
                              arm64_reg reg)
{
  arm64_reg base;

  base = gum_write_load_thread_cells_base (layout, cw, reg);
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, reg, base,
      layout->value_offset);
  gum_arm64_writer_put_eor_reg_reg_imm (cw, reg, reg, GUM_EXEC_CTX_COOKIE);
}

static arm64_reg
gum_write_load_thread_cells_base (const GumThreadCellLayout * layout,
                                  GumArm64Writer * cw,
                                  arm64_reg reg)
{
#if defined (HAVE_WINDOWS)
  return ARM64_REG_X18;
#else
# if defined (G_OS_NONE)
  arm64_reg base;

  base = gum_write_load_thread_words_base (layout, cw, reg);
  if (layout->thread_pointer_bias == 0)
    return base;
  gum_arm64_writer_put_sub_reg_reg_imm (cw, reg, base,
      -layout->thread_pointer_bias);
# elif defined (HAVE_DARWIN)
  gum_arm64_writer_put_mrs (cw, reg, GUM_ARM64_SYSREG_TPIDRRO_EL0);
  gum_arm64_writer_put_and_reg_reg_imm (cw, reg, reg, (guint64) -8);
# elif defined (HAVE_ANDROID)
  gum_arm64_writer_put_mrs (cw, reg, GUM_ARM64_SYSREG_TPIDR_EL0);
  gum_arm64_writer_put_ldur_reg_reg_offset (cw, reg, reg,
      GUM_STALKER_BIONIC_TLS_SLOT_OFFSET);
# else
  gum_arm64_writer_put_mrs (cw, reg, GUM_ARM64_SYSREG_TPIDR_EL0);
  gum_arm64_writer_put_sub_reg_reg_imm (cw, reg, reg,
      -layout->thread_pointer_bias);
# endif
  return reg;
#endif
}

#if defined (GUM_HAVE_THREAD_AGNOSTIC_CODE) && defined (G_OS_NONE)

static arm64_reg
gum_write_load_thread_words_base (const GumThreadCellLayout * layout,
                                  GumArm64Writer * cw,
                                  arm64_reg reg)
{
  arm64_reg base;
  guint i;

  switch (layout->anchor)
  {
    case GUM_BAREBONE_THREAD_ANCHOR_ARM64_SYSTEM_REGISTER:
      gum_arm64_writer_put_mrs (cw, reg, layout->anchor_value);
      if (layout->anchor_clear_bits != 0)
      {
        gum_arm64_writer_put_and_reg_reg_imm (cw, reg, reg,
            ~layout->anchor_clear_bits);
      }
      base = reg;
      break;
    case GUM_BAREBONE_THREAD_ANCHOR_ARM64_REGISTER:
      base = ARM64_REG_X18;
      break;
    default:
      gum_write_mov_reg_u64 (cw, reg,
          layout->anchor_value & ~layout->anchor_clear_bits);
      base = reg;
      break;
  }

  for (i = 0; i != layout->n_hops; i++)
  {
    const gint32 hop = layout->hops[i];

    if (hop < 0)
      gum_arm64_writer_put_ldur_reg_reg_offset (cw, reg, base, hop);
    else
      gum_arm64_writer_put_ldr_reg_reg_offset (cw, reg, base, hop);
    base = reg;
  }

  return base;
}

static void
gum_write_mov_reg_u64 (GumArm64Writer * cw,
                       arm64_reg reg,
                       guint64 value)
{
  guint n_ones, shift, index;
  guint16 fill;
  gboolean first;

  n_ones = 0;
  for (shift = 0; shift != 64; shift += 16)
  {
    if (((value >> shift) & 0xffff) == 0xffff)
      n_ones++;
  }
  fill = (n_ones > 2) ? 0xffff : 0x0000;

  index = reg - ARM64_REG_X0;
  first = TRUE;
  for (shift = 0; shift != 64; shift += 16)
  {
    const guint16 chunk = (value >> shift) & 0xffff;
    const guint32 hw = (shift / 16) << 21;

    if (chunk == fill && !(first && shift == 48))
      continue;

    if (first)
    {
      if (fill == 0xffff)
      {
        gum_arm64_writer_put_instruction (cw, GUM_ARM64_MOVN_IMM | hw |
            ((guint16) ~chunk << 5) | index);
      }
      else
      {
        gum_arm64_writer_put_instruction (cw, GUM_ARM64_MOVZ_IMM | hw |
            (chunk << 5) | index);
      }
      first = FALSE;
    }
    else
    {
      gum_arm64_writer_put_movk_reg_imm (cw, reg, chunk, shift);
    }
  }
}

#endif

gboolean
_gum_stalker_generated_code_is_thread_agnostic (void)
{
  return _gum_stalker_exec_ctx_slot.has_layout;
}

gboolean
_gum_stalker_can_cache_generated_code (GError ** error)
{
#ifdef G_OS_NONE
  return _gum_exec_ctx_slot_check_layout (&_gum_stalker_exec_ctx_slot, error);
#else
  return TRUE;
#endif
}

GumMemoryAccess
gum_stalker_iterator_get_memory_access (GumStalkerIterator * self)
{
  return ((self->exec_block->flags & GUM_EXEC_BLOCK_USES_EXCLUSIVE_ACCESS) != 0)
      ? GUM_MEMORY_ACCESS_EXCLUSIVE
      : GUM_MEMORY_ACCESS_OPEN;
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
  call->depth = ctx->depth;

  cpu_context->pc = GPOINTER_TO_SIZE (location);

  ctx->sink_process_impl (ctx->sink, &ev, cpu_context);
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
  ret->depth = ctx->depth;

  cpu_context->pc = GPOINTER_TO_SIZE (location);

  ctx->sink_process_impl (ctx->sink, &ev, cpu_context);
}

static void
gum_exec_ctx_emit_exec_event (GumExecCtx * ctx,
                              gpointer location,
                              GumCpuContext * cpu_context)
{
  GumEvent ev;
  GumExecEvent * exec = &ev.exec;

  ev.type = GUM_EXEC;

  exec->location = location;

  cpu_context->pc = GPOINTER_TO_SIZE (location);

  ctx->sink_process_impl (ctx->sink, &ev, cpu_context);
}

static void
gum_exec_ctx_emit_block_event (GumExecCtx * ctx,
                               const GumExecBlock * block,
                               GumCpuContext * cpu_context)
{
  GumEvent ev;
  GumBlockEvent * bev = &ev.block;

  ev.type = GUM_BLOCK;

  bev->start = block->real_start;
  bev->end = block->real_start + block->real_size;

  cpu_context->pc = GPOINTER_TO_SIZE (block->real_start);

  ctx->sink_process_impl (ctx->sink, &ev, cpu_context);
}

void
gum_stalker_iterator_put_callout (GumStalkerIterator * self,
                                  GumStalkerCallout callout,
                                  gpointer data,
                                  GDestroyNotify data_destroy)
{
  GumExecBlock * block = self->exec_block;
  GumGeneratorContext * gc = self->generator_context;
  GumArm64Writer * cw = gc->code_writer;
  GumCalloutEntry * entry;
  GumAddress entry_address;

  entry = gum_reserve_literal_pool_data (cw, sizeof (GumCalloutEntry),
      &entry_address);
  entry->callout = callout;
  entry->uses_user_data = data != NULL &&
      data == block->store->key.user_data &&
      data_destroy == NULL;
  entry->data = entry->uses_user_data ? NULL : data;
  entry->data_destroy = data_destroy;
  entry->pc = gc->instruction->start;
  entry->next = block->last_callout;
  _gum_block_recorder_note_callout (&block->store->recorder, entry_address,
      entry);

  block->last_callout = entry;

  gum_exec_block_open_prolog (block, GUM_PROLOG_FULL, gc, gc->code_writer);
  gum_write_load_ctx_from_prolog_frame (gc->code_writer, ARM64_REG_X1);
  gum_arm64_writer_put_call_address_with_arguments (gc->code_writer,
      GUM_ADDRESS (gum_stalker_invoke_callout), 3,
      GUM_ARG_ADDRESS, entry_address,
      GUM_ARG_REGISTER, ARM64_REG_X1,
      GUM_ARG_REGISTER, ARM64_REG_X20);
  gum_exec_block_close_prolog (block, gc, gc->code_writer);
}

static void
gum_write_load_ctx_from_prolog_frame (GumArm64Writer * cw,
                                      arm64_reg reg)
{
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, reg, ARM64_REG_X20,
      sizeof (GumCpuContext) + PROLOG_SAVED_CTX_OFFSET);
}

static void
gum_stalker_invoke_callout (GumCalloutEntry * entry,
                            GumExecCtx * ctx,
                            GumCpuContext * cpu_context)
{
  cpu_context->pc = GPOINTER_TO_SIZE (entry->pc);

  ctx->pending_calls++;
  entry->callout (cpu_context,
      entry->uses_user_data ? ctx->user_data : entry->data);
  ctx->pending_calls--;
}

gpointer
_gum_stalker_iterator_reserve_data (GumStalkerIterator * self,
                                    gsize size)
{
  GumArm64Writer * cw = self->generator_context->code_writer;
  guint8 * location;
  GumAddress address;

  size = GUM_ALIGN_SIZE (size, 8);
  if (self->data_size + size > GUM_STALKER_INSTRUCTION_DATA_CAPACITY)
    return NULL;
  self->data_size += size;

  location = gum_reserve_literal_pool_data (cw, size, &address);
  memset (location, 0, size);

  return location;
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
  GumBranchTarget branch_target = { 0, };

  gum_generator_context_release_user_data_reg (gc, gc->code_writer);

  gum_arm64_relocator_skip_one (gc->relocator);

  branch_target.origin_ip = gc->instruction->end;
  branch_target.absolute_address = gum_strip_code_pointer ((gpointer) target);
  branch_target.reg = ARM64_REG_INVALID;

  gum_exec_block_write_jmp_transfer_code (block, &branch_target,
      GUM_ENTRYGATE (jmp_imm), gc);
  gum_exec_block_close_prolog (block, gc, gc->code_writer);

  self->state = GUM_ITERATOR_CLOSED;
}

void
gum_stalker_iterator_put_chaining_return (GumStalkerIterator * self)
{
  GumExecBlock * block = self->exec_block;
  GumGeneratorContext * gc = self->generator_context;

  if ((block->store->key.sink_mask & GUM_RET) != 0)
    gum_exec_block_write_ret_event_code (block, gc, GUM_CODE_INTERRUPTIBLE);

  gum_exec_block_write_chaining_return_code (block, gc, ARM64_REG_X30);
}

csh
gum_stalker_iterator_get_capstone (GumStalkerIterator * self)
{
  return self->exec_block->store->writers.relocator.capstone;
}

/*
 * Note that as well as providing a GumArm64Writer to the functions for writing
 * a prolog or epilog, we must also provide a parameter indicating whether it is
 * being written to the code (fast) or slow slabs. This is necessary since we
 * have a separate copy of these inline helpers in each slab to mitigate the
 * issue of AArch64 not being able to make immediate branches larger than a
 * 28-bit signed offset. Note that we cannot provide the GeneratorContext here
 * since not all places where such a prolog or epilog is written is provided
 * with one.
 */
static gsize
gum_scratch_spill_offset (arm64_reg reg)
{
  return G_STRUCT_OFFSET (GumExecCtx, scratch_spill) +
      (reg - ARM64_REG_X0) * sizeof (guint64);
}

static void
gum_exec_ctx_write_spill_pair (GumExecCtx * ctx,
                               GumArm64Writer * cw,
                               arm64_reg reg_a,
                               arm64_reg reg_b)
{
  gum_exec_ctx_write_load_current_ctx (ctx, cw, ARM64_REG_X21);
  gum_arm64_writer_put_str_reg_reg_offset (cw, reg_a, ARM64_REG_X21,
      gum_scratch_spill_offset (reg_a));
  gum_arm64_writer_put_str_reg_reg_offset (cw, reg_b, ARM64_REG_X21,
      gum_scratch_spill_offset (reg_b));
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X21, ARM64_REG_X21,
      gum_scratch_shadow_offset (ARM64_REG_X21));
}

static void
gum_exec_ctx_write_restore_pair (GumExecCtx * ctx,
                                 GumArm64Writer * cw,
                                 arm64_reg reg_a,
                                 arm64_reg reg_b)
{
  gum_exec_ctx_write_load_current_ctx (ctx, cw, ARM64_REG_X21);
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, reg_a, ARM64_REG_X21,
      gum_scratch_spill_offset (reg_a));
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, reg_b, ARM64_REG_X21,
      gum_scratch_spill_offset (reg_b));
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X21, ARM64_REG_X21,
      gum_scratch_shadow_offset (ARM64_REG_X21));
}

static void
gum_exec_ctx_write_block_prefix (GumExecCtx * ctx,
                                 GumArm64Writer * cw)
{
  const GumAddress ctx_loaded = cw->pc + GUM_LOAD_CURRENT_CTX_SIZE;

  gum_exec_ctx_write_load_current_ctx (ctx, cw, ARM64_REG_X16);
  while (cw->pc != ctx_loaded)
    gum_arm64_writer_put_nop (cw);
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X16,
      gum_scratch_spill_offset (ARM64_REG_X17));
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X16, ARM64_REG_X16,
      gum_scratch_spill_offset (ARM64_REG_X16));
}

static void
gum_exec_block_write_patch_point (GumArm64Writer * cw)
{
  gum_arm64_writer_put_nop (cw);
}

static void
gum_exec_ctx_write_thunk_prolog (GumExecCtx * ctx,
                                 GumArm64Writer * cw)
{
  gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X21, GUM_ADDRESS (ctx));
  gum_write_prolog_with_helper (ctx->thunk_prolog, cw);
}

static void
gum_exec_ctx_write_thunk_epilog (GumExecCtx * ctx,
                                 GumArm64Writer * cw)
{
  gum_write_epilog_with_helper (ctx->thunk_epilog, cw);
}

static void
gum_exec_ctx_write_thunk_jmp_to_block (GumExecCtx * ctx,
                                       GumArm64Writer * cw,
                                       gpointer block_start)
{
  gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X21, GUM_ADDRESS (ctx));
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X16, ARM64_REG_X21,
      gum_scratch_spill_offset (ARM64_REG_X16));
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X21,
      gum_scratch_spill_offset (ARM64_REG_X17));
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X21, ARM64_REG_X21,
      gum_scratch_shadow_offset (ARM64_REG_X21));

  gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X17,
      GUM_ADDRESS (block_start));
  gum_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_X17);
}

static void
gum_exec_ctx_write_prolog (GumExecCtx * ctx,
                           GumPrologType type,
                           GumArm64Writer * cw)
{
  gum_exec_ctx_write_load_current_ctx (ctx, cw, ARM64_REG_X21);
  gum_code_store_write_prolog_with_loaded_ctx (ctx->store, type, cw);
}

gsize
_gum_exec_ctx_put_helper (GumExecCtx * ctx,
                          guint helper,
                          GumCodeSlab * code_slab,
                          gpointer code)
{
  static const GumExecHelperWriteFunc writers[GUM_STALKER_N_HELPERS] = {
    gum_write_minimal_prolog_helper,
    gum_write_minimal_epilog_helper,
    gum_write_full_prolog_helper,
    gum_write_full_epilog_helper,
    gum_exec_ctx_write_invalidator,
  };
  GumArm64Writer * cw = &ctx->store->writers.code_writer;

  gum_reset_code_writer (cw, code, code_slab->slab.writable_delta,
      code_slab->pool);

  writers[helper] (ctx, cw);

  gum_arm64_writer_flush (cw);
  gum_sync_literal_pool (cw, code_slab->pool);

  return gum_arm64_writer_offset (cw);
}

static void
gum_write_minimal_prolog_helper (GumExecCtx * ctx,
                                 GumArm64Writer * cw)
{
  gum_write_prolog_helper (GUM_PROLOG_MINIMAL, cw);
}

static void
gum_write_minimal_epilog_helper (GumExecCtx * ctx,
                                 GumArm64Writer * cw)
{
  gum_write_epilog_helper (GUM_PROLOG_MINIMAL, cw);
}

static void
gum_write_full_prolog_helper (GumExecCtx * ctx,
                              GumArm64Writer * cw)
{
  gum_write_prolog_helper (GUM_PROLOG_FULL, cw);
}

static void
gum_write_full_epilog_helper (GumExecCtx * ctx,
                              GumArm64Writer * cw)
{
  gum_write_epilog_helper (GUM_PROLOG_FULL, cw);
}

static void
gum_write_prolog_helper (GumPrologType type,
                         GumArm64Writer * cw)
{
  gint i;

  gum_arm64_writer_put_sub_reg_reg_imm (cw, ARM64_REG_SP, ARM64_REG_SP,
      sizeof (GumCpuContext));
  gum_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_X19, ARM64_REG_SP);

#ifndef G_OS_NONE
  for (i = 0; i != 32; i += 2)
  {
    gum_arm64_writer_put_stp_reg_reg_reg_offset (cw,
        ARM64_REG_Q0 + i, ARM64_REG_Q1 + i,
        ARM64_REG_X19,
        G_STRUCT_OFFSET (GumCpuContext, v) + i * sizeof (GumArm64VectorReg),
        GUM_INDEX_SIGNED_OFFSET);
  }
#endif

  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_FP, ARM64_REG_X19,
      G_STRUCT_OFFSET (GumCpuContext, fp));

  for (i = 0; i != 18; i += 2)
  {
    gum_arm64_writer_put_stp_reg_reg_reg_offset (cw,
        ARM64_REG_X0 + i, ARM64_REG_X0 + i + 1,
        ARM64_REG_X19, G_STRUCT_OFFSET (GumCpuContext, x[i]),
        GUM_INDEX_SIGNED_OFFSET);
  }

  if (type == GUM_PROLOG_FULL)
  {
    for (i = ARM64_REG_X21; i <= ARM64_REG_X28; i += 2)
    {
      gum_arm64_writer_put_stp_reg_reg_reg_offset (cw,
          i, i + 1,
          ARM64_REG_X19, G_STRUCT_OFFSET (GumCpuContext, x[i - ARM64_REG_X0]),
          GUM_INDEX_SIGNED_OFFSET);
    }
  }

  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X18, ARM64_REG_X19,
      G_STRUCT_OFFSET (GumCpuContext, x[18]));

  gum_arm64_writer_put_mov_reg_nzcv (cw, ARM64_REG_X0);
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X0, ARM64_REG_X19,
      G_STRUCT_OFFSET (GumCpuContext, nzcv));

  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_XZR, ARM64_REG_X19,
      G_STRUCT_OFFSET (GumCpuContext, pc));

  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X0, ARM64_REG_SP,
      sizeof (GumCpuContext) + PROLOG_SAVED_SP_OFFSET);
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X0, ARM64_REG_X19,
      G_STRUCT_OFFSET (GumCpuContext, sp));

  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X0, ARM64_REG_SP,
      sizeof (GumCpuContext) + PROLOG_SAVED_LR_OFFSET);
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X0, ARM64_REG_X19,
      G_STRUCT_OFFSET (GumCpuContext, lr));

  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X0, ARM64_REG_SP,
      sizeof (GumCpuContext) + PROLOG_SAVED_X19_OFFSET);
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X0, ARM64_REG_X19,
      G_STRUCT_OFFSET (GumCpuContext, x[19]));
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X0, ARM64_REG_SP,
      sizeof (GumCpuContext) + PROLOG_SAVED_X20_OFFSET);
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X0, ARM64_REG_X19,
      G_STRUCT_OFFSET (GumCpuContext, x[20]));

  gum_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_X20, ARM64_REG_X19);

  gum_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_LR);
}

static void
gum_write_epilog_helper (GumPrologType type,
                         GumArm64Writer * cw)
{
  gint i;

  gum_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_X19, ARM64_REG_LR);

#ifndef G_OS_NONE
  for (i = 0; i != 32; i += 2)
  {
    gum_arm64_writer_put_ldp_reg_reg_reg_offset (cw,
        ARM64_REG_Q0 + i, ARM64_REG_Q1 + i,
        ARM64_REG_X20,
        G_STRUCT_OFFSET (GumCpuContext, v) + i * sizeof (GumArm64VectorReg),
        GUM_INDEX_SIGNED_OFFSET);
  }
#endif

  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_FP, ARM64_REG_X20,
      G_STRUCT_OFFSET (GumCpuContext, fp));
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_LR, ARM64_REG_X20,
      G_STRUCT_OFFSET (GumCpuContext, lr));

  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X1, ARM64_REG_X20,
      G_STRUCT_OFFSET (GumCpuContext, nzcv));
  gum_arm64_writer_put_mov_nzcv_reg (cw, ARM64_REG_X1);

  for (i = 0; i != 18; i += 2)
  {
    gum_arm64_writer_put_ldp_reg_reg_reg_offset (cw,
        ARM64_REG_X0 + i, ARM64_REG_X0 + i + 1,
        ARM64_REG_X20, G_STRUCT_OFFSET (GumCpuContext, x[i]),
        GUM_INDEX_SIGNED_OFFSET);
  }

  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X18, ARM64_REG_X20,
      G_STRUCT_OFFSET (GumCpuContext, x[18]));

  if (type == GUM_PROLOG_FULL)
  {
    gum_write_load_ctx_from_prolog_frame (cw, ARM64_REG_X21);
    for (i = ARM64_REG_X21; i <= ARM64_REG_X28; i += 2)
    {
      gum_arm64_writer_put_ldp_reg_reg_reg_offset (cw,
          ARM64_REG_X22, ARM64_REG_X23,
          ARM64_REG_X20, G_STRUCT_OFFSET (GumCpuContext, x[i - ARM64_REG_X0]),
          GUM_INDEX_SIGNED_OFFSET);
      gum_arm64_writer_put_stp_reg_reg_reg_offset (cw,
          ARM64_REG_X22, ARM64_REG_X23,
          ARM64_REG_X21, gum_scratch_shadow_offset (i),
          GUM_INDEX_SIGNED_OFFSET);
    }

    for (i = ARM64_REG_X21; i <= ARM64_REG_X28; i += 2)
    {
      gum_arm64_writer_put_ldp_reg_reg_reg_offset (cw,
          i, i + 1,
          ARM64_REG_X20, G_STRUCT_OFFSET (GumCpuContext, x[i - ARM64_REG_X0]),
          GUM_INDEX_SIGNED_OFFSET);
    }
  }

  gum_arm64_writer_put_add_reg_reg_imm (cw, ARM64_REG_SP, ARM64_REG_X20,
      sizeof (GumCpuContext));

  gum_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_X19);
}

static void
gum_exec_ctx_write_invalidator (GumExecCtx * ctx,
                                GumArm64Writer * cw)
{
  gum_write_far_entry (cw);

  gum_exec_ctx_write_spill_pair (ctx, cw, ARM64_REG_X16, ARM64_REG_X17);
  gum_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_X17, ARM64_REG_X22);
  gum_exec_ctx_write_load_current_ctx (ctx, cw, ARM64_REG_X22);
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X22, ARM64_REG_X22,
      gum_scratch_shadow_offset (ARM64_REG_X22));

  gum_exec_ctx_write_prolog (ctx, GUM_PROLOG_MINIMAL, cw);

  gum_write_load_ctx_from_prolog_frame (cw, ARM64_REG_X0);
  gum_arm64_writer_put_call_address_with_arguments (cw,
      GUM_ADDRESS (gum_exec_ctx_recompile_and_switch_block), 2,
      GUM_ARG_REGISTER, ARM64_REG_X0,
      GUM_ARG_REGISTER, ARM64_REG_X17);

  gum_code_store_write_epilog_loading_resume_at (ctx->store,
      GUM_PROLOG_MINIMAL, FALSE, cw);
  gum_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_X17);
}

static void
gum_write_far_entry (GumArm64Writer * cw)
{
  gconstpointer gate = cw->code + 1;

  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X21, ARM64_REG_X22,
      G_STRUCT_OFFSET (GumExecBlock, far_target));
  gum_arm64_writer_put_cbz_reg_label (cw, ARM64_REG_X21, gate);
  gum_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_X21);
  gum_arm64_writer_put_label (cw, gate);
}

gsize
_gum_exec_ctx_put_far_link_stub (GumExecCtx * ctx,
                                 GumCodeSlab * code_slab,
                                 gpointer code,
                                 gpointer target)
{
  GumArm64Writer * cw = &ctx->store->writers.code_writer;

  gum_reset_code_writer (cw, code, code_slab->slab.writable_delta,
      code_slab->pool);
  gum_exec_ctx_write_jmp_to_block_start (ctx, target);
  gum_arm64_writer_flush (cw);
  gum_sync_literal_pool (cw, code_slab->pool);

  return gum_arm64_writer_offset (cw);
}

static void
gum_exec_ctx_write_jmp_to_block_start (GumExecCtx * ctx,
                                       gpointer block_start)
{
  GumArm64Writer * cw = &ctx->store->writers.code_writer;
  const GumAddress address = GUM_ADDRESS (block_start);
  const GumAddress body_address = address + GUM_RESTORATION_PROLOG_SIZE;

  if (gum_arm64_writer_can_branch_directly_between (cw, cw->pc, body_address))
  {
    gum_arm64_writer_put_b_imm (cw, body_address);
  }
  else
  {
    gum_exec_ctx_write_spill_pair (ctx, cw, ARM64_REG_X16, ARM64_REG_X17);
    gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X17, address);
    gum_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_X17);
  }
}

static gboolean
gum_exec_ctx_publish_excluded_call_target (GumExecCtx * ctx,
                                           gpointer target)
{
  GumIcEntry * entry;

  if (!gum_exec_ctx_uses_branch_targets (ctx))
    return FALSE;

  entry = _gum_code_store_obtain_excluded_call_target (ctx->store, target);
  if (entry == NULL)
    return FALSE;

  return _gum_code_store_publish_branch_target (ctx->store, ctx->call_targets,
      entry);
}

void
_gum_code_store_writers_init (GumCodeStoreWriters * self,
                              GumStalker * stalker,
                              const GumCodeStoreKey * key)
{
  gum_arm64_writer_init (&self->code_writer, NULL);
  self->code_writer.call_addressing = GUM_ARM64_ADDRESSING_ABSOLUTE;
  gum_arm64_writer_init (&self->slow_writer, NULL);
  self->slow_writer.call_addressing = GUM_ARM64_ADDRESSING_ABSOLUTE;
  gum_arm64_relocator_init (&self->relocator, NULL, &self->code_writer);
}

void
_gum_code_store_writers_clear (GumCodeStoreWriters * self)
{
  gum_arm64_relocator_clear (&self->relocator);
  gum_arm64_writer_clear (&self->slow_writer);
  gum_arm64_writer_clear (&self->code_writer);
}

GumCpuFeatures
_gum_stalker_query_code_features (GumStalker * self)
{
  return self->cpu_features & GUM_CPU_PTRAUTH;
}

GumAddress
_gum_stalker_get_recompile_impl (void)
{
  return GUM_ADDRESS (gum_exec_ctx_recompile_and_switch_block);
}

void
_gum_code_store_writers_init_logs (GumCodeStoreWriters * self)
{
  gum_metal_array_init (&self->code_references, sizeof (GumArm64Reference));
  gum_metal_array_init (&self->slow_references, sizeof (GumArm64Reference));
  gum_metal_array_init (&self->pending_references,
      sizeof (GumArm64Reference));
}

void
_gum_code_store_writers_clear_logs (GumCodeStoreWriters * self)
{
  gum_metal_array_free (&self->pending_references);
  gum_metal_array_free (&self->slow_references);
  gum_metal_array_free (&self->code_references);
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
  gum_cache_image_write_far_link_stub (recipe, templates);
  gum_cache_image_write_late_link_stub (recipe, templates);
}

static void
gum_cache_image_write_helpers (const GumCacheRecipe * recipe,
                               GumCacheImageTemplates * templates)
{
  GumMetalArray * code = &templates->helpers_code;
  GumMetalArray references;
  GumArm64Writer cw;

  gum_metal_array_init (&references, sizeof (GumArm64Reference));

  gum_metal_array_ensure_capacity (code, 2 * GUM_CACHE_IMAGE_PAGE_SIZE);
  memset (code->data, 0, 2 * GUM_CACHE_IMAGE_PAGE_SIZE);
  gum_arm64_writer_init (&cw, code->data);
  cw.pc = 0;
  cw.call_addressing = GUM_ARM64_ADDRESSING_ABSOLUTE;
  cw.literal_pool = (guint8 *) code->data + GUM_CACHE_IMAGE_PAGE_SIZE;
  cw.literal_pool_pc = GUM_CACHE_IMAGE_PAGE_SIZE;
  cw.reference_log = &references;

  templates->helpers[GUM_HELPER_PROLOG_MINIMAL] = gum_arm64_writer_offset (&cw);
  gum_write_prolog_helper (GUM_PROLOG_MINIMAL, &cw);

  templates->helpers[GUM_HELPER_EPILOG_MINIMAL] = gum_arm64_writer_offset (&cw);
  gum_write_epilog_helper (GUM_PROLOG_MINIMAL, &cw);

  templates->helpers[GUM_HELPER_PROLOG_FULL] = gum_arm64_writer_offset (&cw);
  gum_write_prolog_helper (GUM_PROLOG_FULL, &cw);

  templates->helpers[GUM_HELPER_EPILOG_FULL] = gum_arm64_writer_offset (&cw);
  gum_write_epilog_helper (GUM_PROLOG_FULL, &cw);

  templates->helpers[GUM_HELPER_INVALIDATOR] = gum_arm64_writer_offset (&cw);
  gum_cache_image_write_invalidator (recipe, templates, &cw);
  templates->helpers_literals = GUM_CACHE_IMAGE_PAGE_SIZE;
  gum_arm64_writer_flush (&cw);

  code->length = (guint8 *) cw.literal_pool - (guint8 *) code->data;

  gum_append_code_references (&templates->helper_references, &references, 0);

  cw.reference_log = NULL;
  gum_arm64_writer_clear (&cw);
  gum_metal_array_free (&references);
}

static void
gum_cache_image_write_invalidator (const GumCacheRecipe * recipe,
                                   const GumCacheImageTemplates * templates,
                                   GumArm64Writer * cw)
{
  const GumThreadCellLayout * layout =
      &recipe->exec_ctx_cells[GUM_EXEC_CTX_CELL];

  gum_write_far_entry (cw);

  gum_write_load_ctx_from_slot (layout, cw, ARM64_REG_X21);
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X16, ARM64_REG_X21,
      gum_scratch_spill_offset (ARM64_REG_X16));
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X21,
      gum_scratch_spill_offset (ARM64_REG_X17));
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X21, ARM64_REG_X21,
      gum_scratch_shadow_offset (ARM64_REG_X21));

  gum_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_X17, ARM64_REG_X22);
  gum_write_load_ctx_from_slot (layout, cw, ARM64_REG_X22);
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X22, ARM64_REG_X22,
      gum_scratch_shadow_offset (ARM64_REG_X22));

  gum_write_load_ctx_from_slot (layout, cw, ARM64_REG_X21);
  gum_write_prolog_with_helper (
      GSIZE_TO_POINTER (templates->helpers[GUM_HELPER_PROLOG_MINIMAL]), cw);

  gum_write_load_ctx_from_prolog_frame (cw, ARM64_REG_X0);
  gum_arm64_writer_put_call_address_with_arguments (cw,
      _gum_stalker_get_recompile_impl (), 2,
      GUM_ARG_REGISTER, ARM64_REG_X0,
      GUM_ARG_REGISTER, ARM64_REG_X17);

  gum_write_pop_prolog_frame (
      GSIZE_TO_POINTER (templates->helpers[GUM_HELPER_EPILOG_MINIMAL]), cw);
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X21,
      G_STRUCT_OFFSET (GumExecCtx, resume_at));
  gum_write_restore_prolog_scratch_regs (cw);
  gum_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_X17);
}

static void
gum_cache_image_write_far_link_stub (const GumCacheRecipe * recipe,
                                     GumCacheImageTemplates * templates)
{
  const GumThreadCellLayout * layout =
      &recipe->exec_ctx_cells[GUM_EXEC_CTX_CELL];
  GumCacheImageStubTemplates * stubs = &templates->stubs;
  GumArm64Writer cw;

  gum_arm64_writer_init (&cw, stubs->far_link_stub);
  cw.pc = 0;

  gum_write_load_ctx_from_slot (layout, &cw, ARM64_REG_X21);
  gum_arm64_writer_put_str_reg_reg_offset (&cw, ARM64_REG_X16, ARM64_REG_X21,
      gum_scratch_spill_offset (ARM64_REG_X16));
  gum_arm64_writer_put_str_reg_reg_offset (&cw, ARM64_REG_X17, ARM64_REG_X21,
      gum_scratch_spill_offset (ARM64_REG_X17));
  gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X21, ARM64_REG_X21,
      gum_scratch_shadow_offset (ARM64_REG_X21));
  stubs->far_link_stub_reference = gum_arm64_writer_offset (&cw);
  gum_arm64_writer_put_instruction (&cw, GUM_ADRP_X17);
  gum_arm64_writer_put_instruction (&cw, GUM_LDR_X17_X17_OFFSET);
  gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X17, ARM64_REG_X17,
      0);
  gum_arm64_writer_put_br_reg_no_auth (&cw, ARM64_REG_X17);
  gum_arm64_writer_flush (&cw);

  templates->far_link_stub_size =
      GUM_ALIGN_SIZE (gum_arm64_writer_offset (&cw), GUM_CACHE_SLOT_SIZE);

  gum_arm64_writer_clear (&cw);
}

static void
gum_cache_image_write_late_link_stub (const GumCacheRecipe * recipe,
                                      GumCacheImageTemplates * templates)
{
  const GumThreadCellLayout * layout =
      &recipe->exec_ctx_cells[GUM_EXEC_CTX_CELL];
  GumCacheImageStubTemplates * stubs = &templates->stubs;
  GumArm64Writer cw;
  gconstpointer unresolved;

  gum_arm64_writer_init (&cw, stubs->late_link_stub);
  cw.pc = 0;
  unresolved = cw.code + 1;

  gum_write_load_ctx_from_slot (layout, &cw, ARM64_REG_X21);
  gum_arm64_writer_put_str_reg_reg_offset (&cw, ARM64_REG_X16, ARM64_REG_X21,
      gum_scratch_spill_offset (ARM64_REG_X16));
  stubs->late_link_stub_cell_load = gum_arm64_writer_offset (&cw);
  gum_arm64_writer_put_instruction (&cw, GUM_LDR_X16_LITERAL);
  gum_arm64_writer_put_cbz_reg_label (&cw, ARM64_REG_X16, unresolved);
  gum_arm64_writer_put_str_reg_reg_offset (&cw, ARM64_REG_X17, ARM64_REG_X21,
      gum_scratch_spill_offset (ARM64_REG_X17));
  gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X21, ARM64_REG_X21,
      gum_scratch_shadow_offset (ARM64_REG_X21));
  gum_arm64_writer_put_br_reg_no_auth (&cw, ARM64_REG_X16);

  gum_arm64_writer_put_label (&cw, unresolved);
  gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X16, ARM64_REG_X21,
      gum_scratch_spill_offset (ARM64_REG_X16));
  gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X21, ARM64_REG_X21,
      gum_scratch_shadow_offset (ARM64_REG_X21));
  stubs->late_link_stub_miss = gum_arm64_writer_offset (&cw);
  gum_arm64_writer_put_instruction (&cw, GUM_B_IMM);
  gum_arm64_writer_flush (&cw);

  templates->late_link_stub_size = gum_arm64_writer_offset (&cw);

  gum_arm64_writer_clear (&cw);
}

void
_gum_cache_image_put_late_link_stub (const GumCacheImageTemplates * self,
                                     guint8 * code,
                                     GumAddress pc,
                                     GumAddress cell,
                                     GumAddress miss_target)
{
  const GumCacheImageStubTemplates * stubs = &self->stubs;
  const GumAddress miss = pc + stubs->late_link_stub_miss;
  guint32 jump;

  memcpy (code, stubs->late_link_stub, self->late_link_stub_size);

  _gum_stalker_apply_fixup_form (GUM_ARM64_FIXUP_FORM_INSN,
      code + stubs->late_link_stub_cell_load,
      pc + stubs->late_link_stub_cell_load, cell);

  jump = _gum_stalker_encode_jump (miss, miss_target);
  memcpy (code + stubs->late_link_stub_miss, &jump, sizeof (jump));
}

void
_gum_cache_image_put_far_link_stub (const GumCacheImageTemplates * self,
                                    guint8 * code,
                                    GumAddress pc,
                                    GumAddress literal,
                                    GumExecBlockFlags mode)
{
  const GumCacheImageStubTemplates * stubs = &self->stubs;
  const guint32 reference = stubs->far_link_stub_reference;

  memcpy (code, stubs->far_link_stub, self->far_link_stub_size);

  _gum_stalker_apply_fixup_form (GUM_ARM64_FIXUP_FORM_INSN,
      code + reference, pc + reference, literal);
  _gum_stalker_apply_fixup_form (GUM_ARM64_FIXUP_FORM_PAGE_OFFSET,
      code + reference + sizeof (guint32), pc + reference + sizeof (guint32),
      literal);
}

gboolean
_gum_cache_image_put_trampoline (const GumCacheImageTemplates * self,
                                 guint8 * code,
                                 GumAddress pc,
                                 GumAddress literal,
                                 GumAddress helpers,
                                 GumExecBlockFlags mode)
{
  guint32 insns[2];
  gboolean encoded;

  insns[0] = GUINT32_TO_LE (GUM_LDR_X22_LITERAL);
  insns[1] = GUINT32_TO_LE (GUM_B_IMM);
  encoded = _gum_stalker_apply_fixup_form (GUM_ARM64_FIXUP_FORM_INSN,
        (guint8 *) &insns[0], pc, literal) &&
      _gum_stalker_apply_fixup_form (GUM_ARM64_FIXUP_FORM_INSN,
        (guint8 *) &insns[1], pc + sizeof (guint32),
        helpers + self->helpers[GUM_HELPER_INVALIDATOR]);

  memcpy (code, insns, sizeof (insns));

  return encoded;
}

gpointer
_gum_stalker_resolve_indirect_jump (gconstpointer code)
{
  return gum_arm64_reader_try_get_indirect_jump_target (code);
}

void
_gum_code_store_start_logging_references (GumCodeStore * self)
{
  GumCodeStoreWriters * writers = &self->writers;

  gum_metal_array_remove_all (&writers->code_references);
  gum_metal_array_remove_all (&writers->slow_references);

  writers->code_writer.reference_log = &writers->code_references;
  writers->slow_writer.reference_log = &writers->slow_references;
}

void
_gum_code_store_stop_logging_references (GumCodeStore * self,
                                         GumMetalArray * references)
{
  GumCodeStoreWriters * writers = &self->writers;

  writers->code_writer.reference_log = NULL;
  writers->slow_writer.reference_log = NULL;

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

  mark->code_references = writers->code_references.length;
  mark->slow_references = writers->slow_references.length;
  mark->code_literals =
      _gum_arm64_writer_count_pending_literals (&writers->code_writer);
  mark->slow_literals =
      _gum_arm64_writer_count_pending_literals (&writers->slow_writer);
}

void
_gum_code_store_collect_references_since (GumCodeStore * self,
                                          const GumCodeReferenceMark * mark,
                                          GumMetalArray * references)
{
  GumCodeStoreWriters * writers = &self->writers;
  GumMetalArray * pending = &writers->pending_references;

  gum_metal_array_remove_all (pending);
  _gum_arm64_writer_log_pending_literals (&writers->code_writer,
      mark->code_literals, pending);
  _gum_arm64_writer_log_pending_literals (&writers->slow_writer,
      mark->slow_literals, pending);

  gum_append_code_references (references, &writers->code_references,
      mark->code_references);
  gum_append_code_references (references, &writers->slow_references,
      mark->slow_references);
  gum_append_code_references (references, pending, 0);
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
    const GumArm64Reference * entry = gum_metal_array_element_at (log, i);
    GumCodeReference * reference = gum_metal_array_append (references);

    switch (entry->kind)
    {
      case GUM_ARM64_REFERENCE_ADDRESS_LITERAL:
        reference->kind = GUM_CODE_REFERENCE_ADDRESS;
        reference->form = GUM_CACHED_FIXUP_FORM_SLOT;
        break;
      case GUM_ARM64_REFERENCE_INTEGER_LITERAL:
        reference->kind = GUM_CODE_REFERENCE_INTEGER;
        reference->form = GUM_CACHED_FIXUP_FORM_SLOT;
        break;
      case GUM_ARM64_REFERENCE_PC_RELATIVE:
        reference->kind = GUM_CODE_REFERENCE_PC_RELATIVE;
        reference->form = GUM_ARM64_FIXUP_FORM_INSN;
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
  GumArm64Reference * reference;

  reference = gum_metal_array_append (&self->writers.code_references);
  reference->kind = GUM_ARM64_REFERENCE_ADDRESS_LITERAL;
  reference->pc = field;
  reference->target = target;
}

static void
gum_code_store_write_prolog_with_loaded_ctx (GumCodeStore * store,
                                             GumPrologType type,
                                             GumArm64Writer * cw)
{
  gpointer helper;

  helper = (type == GUM_PROLOG_MINIMAL)
      ? store->helpers[GUM_HELPER_PROLOG_MINIMAL]
      : store->helpers[GUM_HELPER_PROLOG_FULL];

  gum_write_prolog_with_helper (helper, cw);
}

static void
gum_write_prolog_with_helper (gpointer helper,
                              GumArm64Writer * cw)
{
  gum_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_X22, ARM64_REG_SP);
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X22, ARM64_REG_X21,
      G_STRUCT_OFFSET (GumExecCtx, prolog_sp));
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X22, ARM64_REG_X21,
      G_STRUCT_OFFSET (GumExecCtx, stack_top));
  gum_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_SP, ARM64_REG_X22);

  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X22, ARM64_REG_X21,
      G_STRUCT_OFFSET (GumExecCtx, prolog_sp));
  gum_arm64_writer_put_stp_reg_reg_reg_offset (cw, ARM64_REG_X22,
      ARM64_REG_X21, ARM64_REG_SP, -16, GUM_INDEX_PRE_ADJUST);
  gum_arm64_writer_put_stp_reg_reg_reg_offset (cw, ARM64_REG_LR,
      ARM64_REG_XZR, ARM64_REG_SP, -16, GUM_INDEX_PRE_ADJUST);
  gum_arm64_writer_put_stp_reg_reg_reg_offset (cw, ARM64_REG_X19,
      ARM64_REG_X20, ARM64_REG_SP, -16, GUM_INDEX_PRE_ADJUST);

  gum_write_restore_prolog_scratch_regs (cw);

  gum_arm64_writer_put_bl_imm (cw, GUM_ADDRESS (helper));
}

static void
gum_code_store_write_epilog (GumCodeStore * store,
                             GumPrologType type,
                             GumArm64Writer * cw)
{
  gpointer helper;

  helper = (type == GUM_PROLOG_MINIMAL)
      ? store->helpers[GUM_HELPER_EPILOG_MINIMAL]
      : store->helpers[GUM_HELPER_EPILOG_FULL];

  gum_write_epilog_with_helper (helper, cw);
}

static void
gum_write_epilog_with_helper (gpointer helper,
                              GumArm64Writer * cw)
{
  gum_write_pop_prolog_frame (helper, cw);
  gum_write_restore_prolog_scratch_regs (cw);
}

static void
gum_code_store_write_epilog_loading_resume_at (GumCodeStore * store,
                                               GumPrologType type,
                                               gboolean spill_x16_x17,
                                               GumArm64Writer * cw)
{
  gpointer helper;

  helper = (type == GUM_PROLOG_MINIMAL)
      ? store->helpers[GUM_HELPER_EPILOG_MINIMAL]
      : store->helpers[GUM_HELPER_EPILOG_FULL];

  gum_write_pop_prolog_frame (helper, cw);

  if (spill_x16_x17)
  {
    gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X16, ARM64_REG_X21,
        gum_scratch_spill_offset (ARM64_REG_X16));
    gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X21,
        gum_scratch_spill_offset (ARM64_REG_X17));
  }

  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X21,
      G_STRUCT_OFFSET (GumExecCtx, resume_at));

  gum_write_restore_prolog_scratch_regs (cw);
}

static void
gum_write_pop_prolog_frame (gpointer epilog_helper,
                            GumArm64Writer * cw)
{
  gum_arm64_writer_put_bl_imm (cw, GUM_ADDRESS (epilog_helper));
  gum_arm64_writer_put_ldp_reg_reg_reg_offset (cw, ARM64_REG_X19,
      ARM64_REG_X20, ARM64_REG_SP, 2 * 16, GUM_INDEX_POST_ADJUST);
  gum_arm64_writer_put_ldp_reg_reg_reg_offset (cw, ARM64_REG_X22,
      ARM64_REG_X21, ARM64_REG_SP, 16, GUM_INDEX_POST_ADJUST);
  gum_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_SP, ARM64_REG_X22);
}

static void
gum_write_restore_prolog_scratch_regs (GumArm64Writer * cw)
{
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X22, ARM64_REG_X21,
      gum_scratch_shadow_offset (ARM64_REG_X22));
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X21, ARM64_REG_X21,
      gum_scratch_shadow_offset (ARM64_REG_X21));
}

guint32
_gum_stalker_encode_jump (GumAddress field,
                          GumAddress target)
{
  if (target == 0)
    return GUINT32_TO_LE (GUM_NOP);

  return GUINT32_TO_LE (GUM_B_IMM |
      ((((gint64) target - (gint64) field) / 4) & GUM_INT26_MASK));
}

gboolean
_gum_stalker_can_jump (GumAddress field,
                       GumAddress target)
{
  return GUM_IS_WITHIN_INT28_RANGE ((gint64) target - (gint64) field);
}

GumAddress
_gum_stalker_decode_jump (guint32 value,
                          GumAddress field)
{
  gint32 imm = (gint32) (GUINT32_FROM_LE (value) << 6) >> 6;

  return field + ((gint64) imm * 4);
}

void
_gum_exec_block_write_trampoline (GumExecBlock * block)
{
  GumArm64Writer * cw = &block->store->writers.code_writer;

  gum_reset_code_writer (cw, _gum_exec_block_get_trampoline (block),
      block->code_slab->slab.writable_delta, block->code_slab->pool);
  gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X22, GUM_ADDRESS (block));
  gum_arm64_writer_put_b_imm (cw,
      GUM_ADDRESS (block->code_slab->invalidators[0]));
  gum_arm64_writer_flush (cw);
  gum_sync_literal_pool (cw, block->code_slab->pool);
}

static gconstpointer
gum_exec_ctx_check_address_for_exclusion (GumExecCtx * ctx,
                                          gconstpointer address)
{
  if (ctx->activation_target != NULL)
    return address;

  if (_gum_code_store_is_excluding_call (ctx->store, address))
    return NULL;

  return address;
}

void
_gum_exec_block_route_entry (GumExecBlock * block,
                             gconstpointer target,
                             GumFieldWriteMode mode,
                             GumCodeWriteBatch * batch)
{
  gpointer field = _gum_exec_block_get_patch_point (block);

  _gum_code_store_update_field (block->store, &block->code_slab->slab, field,
      _gum_stalker_encode_jump (GUM_ADDRESS (field),
        GUM_ADDRESS (_gum_exec_block_resolve_entry (block, target))),
      mode, batch);
}

gboolean
_gum_exec_block_enters_through (GumExecBlock * block,
                                gconstpointer target)
{
  const guint32 * field = _gum_exec_block_get_patch_point (block);

  return *field ==
      _gum_stalker_encode_jump (GUM_ADDRESS (field), GUM_ADDRESS (target));
}

static void
gum_exec_block_backpatch_call (GumExecBlock * block,
                               GumExecCtx * ctx,
                               GumExecBlock * from,
                               gpointer from_insn,
                               gsize code_offset,
                               gpointer ret_real_address)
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

  if (!_gum_code_store_link (ctx->store, ctx, from, code_offset, target))
    return;

  if (ctx->observer != NULL)
  {
    GumBackpatch p;

    p.type = GUM_BACKPATCH_CALL;
    p.to = block->real_start;
    p.from = from->real_start;
    p.from_insn = from_insn;
    p.call.code_offset = code_offset;
    p.call.opened_prolog = GUM_PROLOG_NONE;
    p.call.ret_real_address = ret_real_address;

    gum_stalker_observer_notify_backpatch (ctx->observer, &p, sizeof (p));
  }
}

static void
gum_exec_block_backpatch_jmp (GumExecBlock * block,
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

  if (!_gum_code_store_link (ctx->store, ctx, from, code_offset, target))
    return;

  if (ctx->observer != NULL)
  {
    GumBackpatch p;

    p.type = GUM_BACKPATCH_JMP;
    p.to = block->real_start;
    p.from = from->real_start;
    p.from_insn = from_insn;
    p.jmp.code_offset = code_offset;
    p.jmp.opened_prolog = GUM_PROLOG_NONE;

    gum_stalker_observer_notify_backpatch (ctx->observer, &p, sizeof (p));
  }
}

static void
gum_exec_block_backpatch_inline_cache (GumExecBlock * block,
                                       GumExecCtx * ctx,
                                       GumExecBlock * from,
                                       gpointer from_insn)
{
  gboolean just_unfollowed;
  gpointer target;
  gboolean published;

  just_unfollowed = block == NULL;
  if (just_unfollowed)
    return;

  if (!gum_exec_ctx_may_now_backpatch (ctx, block))
    return;

  if (!gum_exec_ctx_query_link_target (ctx, block, from_insn, &target))
    return;

  if (from->ic_entries == NULL)
    return;

  if (target == block->code_start)
  {
    published = _gum_code_store_publish_ic_entry (ctx->store, from->ic_entries,
        _gum_exec_block_get_ic_entry (block));
  }
  else
  {
    published = _gum_code_store_publish_new_ic_entry (ctx->store,
        from->ic_entries, block->real_start, target);
  }
  if (!published)
    return;

  if (ctx->observer != NULL)
  {
    GumBackpatch p;

    p.type = GUM_BACKPATCH_INLINE_CACHE;
    p.to = block->real_start;
    p.from = from->real_start;
    p.from_insn = from_insn;

    gum_stalker_observer_notify_backpatch (ctx->observer, &p, sizeof (p));
  }
}

static void
gum_exec_block_backpatch_call_inline_cache (GumExecBlock * block,
                                            GumExecCtx * ctx,
                                            GumExecBlock * from,
                                            gpointer from_insn)
{
  gboolean exclusions_suspended;

  exclusions_suspended = ctx->activation_target != NULL;
  if (exclusions_suspended && block != NULL &&
      _gum_code_store_is_excluding_call (ctx->store, block->real_start))
  {
    return;
  }

  gum_exec_block_backpatch_inline_cache (block, ctx, from, from_insn);
}

static void
gum_exec_block_backpatch_jump_target (GumExecBlock * block,
                                      GumExecCtx * ctx,
                                      GumExecBlock * from,
                                      gpointer from_insn)
{
  gum_exec_block_backpatch_branch_target (block, ctx, from, from_insn,
      ctx->jump_targets, GUM_BACKPATCH_JUMP_TARGET);
}

static void
gum_exec_block_backpatch_call_target (GumExecBlock * block,
                                      GumExecCtx * ctx,
                                      GumExecBlock * from,
                                      gpointer from_insn)
{
  gboolean exclusions_suspended;

  exclusions_suspended = ctx->activation_target != NULL;
  if (exclusions_suspended)
    return;

  gum_exec_block_backpatch_branch_target (block, ctx, from, from_insn,
      ctx->call_targets, GUM_BACKPATCH_CALL_TARGET);
}

static void
gum_exec_block_backpatch_branch_target (GumExecBlock * block,
                                        GumExecCtx * ctx,
                                        GumExecBlock * from,
                                        gpointer from_insn,
                                        GumIcEntry ** targets,
                                        GumBackpatchType type)
{
  gboolean just_unfollowed;
  gpointer target;

  just_unfollowed = block == NULL;
  if (just_unfollowed)
    return;

  if (!gum_exec_ctx_uses_branch_targets (ctx))
    return;

  if (!gum_exec_ctx_may_now_backpatch (ctx, block))
    return;

  if (!gum_exec_ctx_query_link_target (ctx, block, from_insn, &target))
    return;

  if (target != block->code_start)
    return;

  if (!_gum_code_store_publish_branch_target (ctx->store, targets,
      _gum_exec_block_get_ic_entry (block)))
  {
    return;
  }

  if (ctx->observer != NULL)
  {
    GumBackpatch p;

    p.type = type;
    p.to = block->real_start;
    p.from = from->real_start;
    p.from_insn = from_insn;

    gum_stalker_observer_notify_backpatch (ctx->observer, &p, sizeof (p));
  }
}

static GumVirtualizationRequirements
gum_exec_block_virtualize_branch_insn (GumExecBlock * block,
                                       GumGeneratorContext * gc)
{
  GumCodeStore * store = block->store;
  GumExecCtx * ctx = gc->ctx;
  GumInstruction * insn = gc->instruction;
  const guint id = insn->ci->id;
  GumArm64Writer * cw = gc->code_writer;
  cs_arm64 * arm64 = &insn->ci->detail->arm64;
  cs_arm64_op * op = &arm64->operands[0];
  cs_arm64_op * op2 = NULL;
  cs_arm64_op * op3 = NULL;
  arm64_cc cc = arm64->cc;
  gboolean is_conditional;
  GumBranchTarget target = { 0, };

  g_assert (arm64->op_count != 0);

  is_conditional = (id == ARM64_INS_B && cc != ARM64_CC_INVALID) ||
      (id == ARM64_INS_CBZ) || (id == ARM64_INS_CBNZ) ||
      (id == ARM64_INS_TBZ) || (id == ARM64_INS_TBNZ);

  target.origin_ip = insn->end;

  switch (id)
  {
    case ARM64_INS_B:
    case ARM64_INS_BL:
      g_assert (op->type == ARM64_OP_IMM);

      target.absolute_address = GSIZE_TO_POINTER (op->imm);
      target.reg = ARM64_REG_INVALID;

      break;
    case ARM64_INS_BR:
    case ARM64_INS_BRAA:
    case ARM64_INS_BRAAZ:
    case ARM64_INS_BRAB:
    case ARM64_INS_BRABZ:
    case ARM64_INS_BLR:
    case ARM64_INS_BLRAA:
    case ARM64_INS_BLRAAZ:
    case ARM64_INS_BLRAB:
    case ARM64_INS_BLRABZ:
      g_assert (op->type == ARM64_OP_REG);

      target.reg = op->reg;

      break;
    case ARM64_INS_CBZ:
    case ARM64_INS_CBNZ:
      op2 = &arm64->operands[1];

      g_assert (op->type == ARM64_OP_REG);
      g_assert (op2->type == ARM64_OP_IMM);

      target.absolute_address = GSIZE_TO_POINTER (op2->imm);
      target.reg = ARM64_REG_INVALID;

      break;
    case ARM64_INS_TBZ:
    case ARM64_INS_TBNZ:
      op2 = &arm64->operands[1];
      op3 = &arm64->operands[2];

      g_assert (op->type == ARM64_OP_REG);
      g_assert (op2->type == ARM64_OP_IMM);
      g_assert (op3->type == ARM64_OP_IMM);

      target.absolute_address = GSIZE_TO_POINTER (op3->imm);
      target.reg = ARM64_REG_INVALID;

      break;
    default:
      g_assert_not_reached ();
  }

  switch (id)
  {
    case ARM64_INS_B:
    case ARM64_INS_BR:
    case ARM64_INS_BRAA:
    case ARM64_INS_BRAAZ:
    case ARM64_INS_BRAB:
    case ARM64_INS_BRABZ:
    case ARM64_INS_CBZ:
    case ARM64_INS_CBNZ:
    case ARM64_INS_TBZ:
    case ARM64_INS_TBNZ:
    {
      gpointer is_false;
      GumExecCtxReplaceCurrentBlockFunc regular_entry_func, cond_entry_func;

      gum_arm64_relocator_skip_one (gc->relocator);

      is_false =
          GUINT_TO_POINTER ((GPOINTER_TO_UINT (insn->start) << 16) | 0xbeef);

      if (is_conditional)
      {
        gum_exec_block_close_prolog (block, gc, gc->code_writer);

        regular_entry_func = NULL;

        /* jump to is_false if is_false */
        switch (id)
        {
          case ARM64_INS_B:
          {
            arm64_cc not_cc;

            g_assert (cc != ARM64_CC_INVALID);
            g_assert (cc > ARM64_CC_INVALID);
            g_assert (cc <= ARM64_CC_NV);

            not_cc = cc + 2 * (cc % 2) - 1;
            gum_arm64_writer_put_b_cond_label (cw, not_cc, is_false);

            cond_entry_func = GUM_ENTRYGATE (jmp_cond_cc);

            break;
          }
          case ARM64_INS_CBZ:
            gum_arm64_writer_put_cbnz_reg_label (cw, op->reg, is_false);
            cond_entry_func = GUM_ENTRYGATE (jmp_cond_cbz);
            break;
          case ARM64_INS_CBNZ:
            gum_arm64_writer_put_cbz_reg_label (cw, op->reg, is_false);
            cond_entry_func = GUM_ENTRYGATE (jmp_cond_cbnz);
            break;
          case ARM64_INS_TBZ:
            gum_arm64_writer_put_tbnz_reg_imm_label (cw, op->reg, op2->imm,
                is_false);
            cond_entry_func = GUM_ENTRYGATE (jmp_cond_tbz);
            break;
          case ARM64_INS_TBNZ:
            gum_arm64_writer_put_tbz_reg_imm_label (cw, op->reg, op2->imm,
                is_false);
            cond_entry_func = GUM_ENTRYGATE (jmp_cond_tbnz);
            break;
          default:
            cond_entry_func = NULL;
            g_assert_not_reached ();
        }
      }
      else
      {
        if (target.reg != ARM64_REG_INVALID)
          regular_entry_func = GUM_ENTRYGATE (jmp_reg);
        else
          regular_entry_func = GUM_ENTRYGATE (jmp_imm);
        cond_entry_func = NULL;
      }

      gum_exec_block_write_jmp_transfer_code (block, &target,
          is_conditional ? cond_entry_func : regular_entry_func, gc);

      if (is_conditional)
      {
        GumBranchTarget cond_target = { 0, };

        cond_target.absolute_address = insn->end;
        cond_target.reg = ARM64_REG_INVALID;

        gum_arm64_writer_put_label (cw, is_false);

        gum_exec_block_write_jmp_transfer_code (block, &cond_target,
            cond_entry_func, gc);
      }

      break;
    }
    case ARM64_INS_BL:
    case ARM64_INS_BLR:
    case ARM64_INS_BLRAA:
    case ARM64_INS_BLRAAZ:
    case ARM64_INS_BLRAB:
    case ARM64_INS_BLRABZ:
    {
      gboolean target_is_excluded = FALSE;

      if ((store->key.sink_mask & GUM_CALL) != 0)
      {
        gum_exec_block_write_call_event_code (block, &target, gc,
            GUM_CODE_INTERRUPTIBLE);
      }

      if (target.reg == ARM64_REG_INVALID)
      {
        gboolean call_is_excluded = _gum_code_store_is_excluding_call (store,
            target.absolute_address);

        if (gc->activation_target != NULL)
        {
          if (call_is_excluded)
            block->flags |= GUM_EXEC_BLOCK_FOLLOWS_EXCLUDED_CALL;
        }
        else
        {
          target_is_excluded = call_is_excluded;
          _gum_block_recorder_note_call_check (&store->recorder,
              target.absolute_address, target_is_excluded);
        }
      }

      if (target_is_excluded)
      {
        GumBranchTarget next_instruction = { 0, };

        gum_exec_block_close_prolog (block, gc, gc->code_writer);

        /*
         * Since write_begin_call() and write_end_call() are implemented as
         * generated code, we can make the necessary updates to the ExecCtx
         * without the overhead of opening and closing a prolog.
         */
        gum_exec_ctx_write_begin_call (ctx, cw, insn->end);
        gum_arm64_relocator_write_one (gc->relocator);
#ifdef GUM_HAVE_UNWIND_PC_TRANSLATION
        _gum_exec_block_add_excluded_call (block, cw->pc,
            gum_arm64_writer_offset (cw), insn->end);
#endif
        gum_exec_ctx_write_end_call (ctx, cw, insn->end);
        gum_exec_block_write_departure_check (block,
            GUM_ENTRYGATE (excluded_call_imm), gc);

        next_instruction.absolute_address = insn->end;
        next_instruction.reg = ARM64_REG_INVALID;
        gum_exec_block_write_jmp_transfer_code (block, &next_instruction,
            GUM_ENTRYGATE (excluded_call_imm), gc);

        return GUM_REQUIRE_NOTHING;
      }

      gum_arm64_relocator_skip_one (gc->relocator);
      gum_exec_block_write_call_invoke_code (block, &target, gc);

      break;
    }
    default:
      g_assert_not_reached ();
  }

  return GUM_REQUIRE_NOTHING;
}

static GumVirtualizationRequirements
gum_exec_block_virtualize_ret_insn (GumExecBlock * block,
                                    GumGeneratorContext * gc)
{
  GumInstruction * insn;
  cs_arm64 * arm64;
  cs_arm64_op * op;
  arm64_reg ret_reg;

  if ((block->store->key.sink_mask & GUM_RET) != 0)
    gum_exec_block_write_ret_event_code (block, gc, GUM_CODE_INTERRUPTIBLE);

  insn = gc->instruction;
  arm64 = &insn->ci->detail->arm64;

  if (arm64->op_count == 0)
  {
    ret_reg = ARM64_REG_X30;
  }
  else
  {
    g_assert (arm64->op_count == 1);

    op = &arm64->operands[0];
    g_assert (op->type == ARM64_OP_REG);

    ret_reg = op->reg;
  }
  gum_arm64_relocator_skip_one (gc->relocator);
  gum_exec_block_write_ret_transfer_code (block, gc, ret_reg);

  return GUM_REQUIRE_NOTHING;
}

static GumVirtualizationRequirements
gum_exec_block_virtualize_sysenter_insn (GumExecBlock * block,
                                         GumGeneratorContext * gc)
{
#ifdef HAVE_LINUX
  return gum_exec_block_virtualize_linux_sysenter (block, gc);
#else
  return GUM_REQUIRE_RELOCATION;
#endif
}

#ifdef HAVE_LINUX
static GumVirtualizationRequirements
gum_exec_block_virtualize_linux_sysenter (GumExecBlock * block,
                                          GumGeneratorContext * gc)
{
  GumArm64Writer * cw = gc->code_writer;
  const cs_insn * insn = gc->instruction->ci;
  gconstpointer perform_clone_syscall = cw->code + 1;
  gconstpointer perform_regular_syscall = cw->code + 2;
  gconstpointer perform_next_instruction = cw->code + 3;

  gum_arm64_relocator_skip_one (gc->relocator);

  if (gc->opened_prolog != GUM_PROLOG_NONE)
    gum_exec_block_close_prolog (block, gc, cw);

  gum_exec_ctx_write_spill_pair (gc->ctx, cw, ARM64_REG_X15, ARM64_REG_X17);
  gum_arm64_writer_put_mov_reg_nzcv (cw, ARM64_REG_X15);

  gum_arm64_writer_put_sub_reg_reg_imm (cw, ARM64_REG_X17,
      ARM64_REG_X8, __NR_clone);
  gum_arm64_writer_put_cbz_reg_label (cw, ARM64_REG_X17,
      perform_clone_syscall);
  gum_arm64_writer_put_sub_reg_reg_imm (cw, ARM64_REG_X17,
      ARM64_REG_X8, __NR_clone3);
  gum_arm64_writer_put_cbz_reg_label (cw, ARM64_REG_X17,
      perform_clone_syscall);
  gum_arm64_writer_put_b_label (cw, perform_regular_syscall);

  gum_arm64_writer_put_label (cw, perform_clone_syscall);
  gum_arm64_writer_put_mov_nzcv_reg (cw, ARM64_REG_X15);
  gum_exec_ctx_write_restore_pair (gc->ctx, cw, ARM64_REG_X15, ARM64_REG_X17);
  gum_exec_block_put_aligned_syscall (block, gc, insn);
  gum_arm64_writer_put_b_label (cw, perform_next_instruction);

  gum_arm64_writer_put_label (cw, perform_regular_syscall);
  gum_arm64_writer_put_mov_nzcv_reg (cw, ARM64_REG_X15);
  gum_exec_ctx_write_restore_pair (gc->ctx, cw, ARM64_REG_X15, ARM64_REG_X17);
  gum_arm64_writer_put_bytes (cw, insn->bytes, 4);

  gum_arm64_writer_put_label (cw, perform_next_instruction);

  gum_exec_block_write_departure_check (block, GUM_ENTRYGATE (jmp_imm), gc);

  return GUM_REQUIRE_NOTHING;
}

static void
gum_exec_block_put_aligned_syscall (GumExecBlock * block,
                                    GumGeneratorContext * gc,
                                    const cs_insn * insn)
{
  GumArm64Writer * cw = gc->code_writer;
  gboolean thaws_code;
  gsize page_size, page_mask;
  guint page_offset_start, pad_start;
  guint page_offset_end, pad_end;
  guint i;
  gconstpointer start = cw->code + 1;
  gconstpointer not_child = cw->code + 2;
  gconstpointer end = cw->code + 3;

  /*
   * If we have reached this point, then we know that the syscall being
   * performed was a clone. This means that both the calling thread and the
   * newly spawned thread will begin execution from the point immediately after
   * the SVC instruction. However, this causes a potential race condition, if
   * the calling thread attempts to either compile a new block, or backpatch
   * an existing one in the same page. During patching the block may be thawed
   * leading to the target thread (which may be stalled at the mercy of the
   * scheduler) attempting to execute a non-executable page.
   */

  thaws_code = gc->ctx->stalker->code_write_mode ==
      GUM_CODE_WRITE_WHILE_THAWED;
  page_size = gum_query_page_size ();
  page_mask = page_size - 1;

  page_offset_start = GPOINTER_TO_SIZE (cw->code) & page_mask;
  g_assert ((page_offset_start % 4) == 0);
  pad_start = thaws_code ? (page_size - page_offset_start) / 4 : 0;

  if (pad_start != 0)
  {
    gum_arm64_writer_put_b_label (cw, start);

    for (i = 0; i != pad_start; i++)
      gum_arm64_writer_put_brk_imm (cw, 15);

    gum_arm64_writer_put_label (cw, start);
  }

  gum_arm64_writer_put_bytes (cw, insn->bytes, insn->size);
  gum_arm64_writer_put_cbnz_reg_label (cw, ARM64_REG_X0, not_child);

  gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X17,
      GUM_ADDRESS (gc->instruction->end));
  gum_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_X17);

  gum_arm64_writer_put_label (cw, not_child);

  page_offset_end = GPOINTER_TO_SIZE (cw->code) & page_mask;
  g_assert ((page_offset_end % 4) == 0);
  pad_end = thaws_code ? (page_size - page_offset_end) / 4 : 0;

  if (pad_end != 0)
  {
    gum_arm64_writer_put_b_label (cw, end);

    for (i = 0; i != pad_end; i++)
      gum_arm64_writer_put_brk_imm (cw, 16);

    gum_arm64_writer_put_label (cw, end);
  }
}
#endif

static void
gum_exec_block_write_call_invoke_code (GumExecBlock * block,
                                       const GumBranchTarget * target,
                                       GumGeneratorContext * gc)
{
  GumExecCtx * ctx = gc->ctx;
  GumStalker * stalker = block->store->stalker;
  const gint trust_threshold = stalker->trust_threshold;
  GumArm64Writer * cw = gc->code_writer;
  GumArm64Writer * cws = gc->slow_writer;
  GumAddress ret_real_address = GUM_ADDRESS (gc->instruction->end);
  gconstpointer is_excluded = cw->code + 1;
  gconstpointer keep_this_blr = cw->code + 2;
  gboolean can_backpatch_statically;
  GumAddress link_site;
  GumPrologType second_prolog;
  GumExecCtxReplaceCurrentBlockFunc entry_func;

  can_backpatch_statically =
      trust_threshold >= 0 &&
      target->reg == ARM64_REG_INVALID;

  if (can_backpatch_statically)
  {
    gum_exec_block_close_prolog (block, gc, cw);
    gum_exec_ctx_write_adjust_depth (ctx, cw, 1);
    gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_LR, ret_real_address);

    link_site = cw->pc;
    _gum_block_recorder_note_link (&block->store->recorder, block, link_site,
        target->absolute_address);
    gum_exec_block_write_slab_transfer_code (cw, cws);
  }
  else if (trust_threshold >= 0)
  {
    arm64_reg result_reg;

    gum_exec_ctx_write_adjust_depth (ctx, cw, 1);
    gum_exec_block_close_prolog (block, gc, cw);

    /*
     * The call invoke code will transfer control to the slow slab in the event
     * of a cache miss. Otherwise, it will return control to the code (fast)
     *
     * If the low bit of the target address is set, then this denotes an
     * excluded call and we therefore branch further down the fast slab to
     * handle it.
     */
    result_reg = gum_exec_block_write_inline_cache_code (block, target->reg,
        GUM_INLINE_CACHE_FALLBACK_CALL_TARGETS, gc, cw, cws);

    gum_arm64_writer_put_tbnz_reg_imm_label (cw, result_reg, 0, is_excluded);

    gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_LR, ret_real_address);
    gum_arm64_writer_put_br_reg_no_auth (cw, result_reg);

    /* Handle excluded call */
    gum_arm64_writer_put_label (cw, is_excluded);
    gum_exec_ctx_write_restore_pair (ctx, cw, ARM64_REG_X16, ARM64_REG_X17);
  }
  else
  {
    gum_exec_ctx_write_adjust_depth (ctx, cw, 1);
    gum_exec_block_write_slab_transfer_code (cw, cws);
  }

  /* Slow Path */

  gum_exec_block_open_prolog (block, GUM_PROLOG_MINIMAL, gc, cws);
  second_prolog = gc->opened_prolog;

  if (target->reg == ARM64_REG_INVALID)
  {
    entry_func = GUM_ENTRYGATE (call_imm);
  }
  else
  {
    /*
     * Check if the call target is excluded, and branch further down the slow
     * slab to perform any necessary backpatching before it is called.
     */
    gum_exec_block_write_load_branch_target (block, target, gc, cws);
    gum_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X0);

    gum_arm64_writer_put_call_address_with_arguments (cws,
        GUM_ADDRESS (gum_exec_ctx_check_address_for_exclusion), 2,
        GUM_ARG_REGISTER, ARM64_REG_X0,
        GUM_ARG_REGISTER, ARM64_REG_X15);

    gum_arm64_writer_put_cbz_reg_label (cws, ARM64_REG_X0, keep_this_blr);

    entry_func = GUM_ENTRYGATE (call_reg);
  }

  /*
   * Fetch the relevant block using the entry gate.
   */
  gum_exec_block_write_load_branch_target (block, target, gc, cws);
  gum_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X0);

  gum_arm64_writer_put_call_address_with_arguments (cws,
      GUM_ADDRESS (entry_func), 4,
      GUM_ARG_REGISTER, ARM64_REG_X0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_REGISTER, ARM64_REG_X15,
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));

  /* Perform any relevant backpatching */
  if (trust_threshold >= 0)
  {
    gum_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X1);
    gum_arm64_writer_put_ldr_reg_reg_offset (cws, ARM64_REG_X0, ARM64_REG_X1,
        G_STRUCT_OFFSET (GumExecCtx, current_block));
  }

  if (can_backpatch_statically)
  {
    gum_arm64_writer_put_call_address_with_arguments (cws,
        GUM_ADDRESS (gum_exec_block_backpatch_call), 6,
        GUM_ARG_REGISTER, ARM64_REG_X0,
        GUM_ARG_REGISTER, ARM64_REG_X1,
        GUM_ARG_ADDRESS, GUM_ADDRESS (block),
        GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start),
        GUM_ARG_ADDRESS, link_site - GUM_ADDRESS (block->code_start),
        GUM_ARG_ADDRESS, ret_real_address);
  }
  else if (trust_threshold >= 0)
  {
    gum_arm64_writer_put_call_address_with_arguments (cws,
        GUM_ADDRESS (gum_exec_block_backpatch_call_inline_cache), 4,
        GUM_ARG_REGISTER, ARM64_REG_X0,
        GUM_ARG_REGISTER, ARM64_REG_X1,
        GUM_ARG_ADDRESS, GUM_ADDRESS (block),
        GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));

    gum_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X1);
    gum_arm64_writer_put_ldr_reg_reg_offset (cws, ARM64_REG_X0, ARM64_REG_X1,
        G_STRUCT_OFFSET (GumExecCtx, current_block));
    gum_arm64_writer_put_call_address_with_arguments (cws,
        GUM_ADDRESS (gum_exec_block_backpatch_call_target), 4,
        GUM_ARG_REGISTER, ARM64_REG_X0,
        GUM_ARG_REGISTER, ARM64_REG_X1,
        GUM_ARG_ADDRESS, GUM_ADDRESS (block),
        GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));
  }

  /* Branch to the target block */
  gum_exec_block_close_prolog_loading_resume_at (block, gc, cws);
  if (!can_backpatch_statically)
  {
    gum_arm64_writer_put_ldr_reg_address (cws, ARM64_REG_LR,
        ret_real_address);
  }
  gum_arm64_writer_put_br_reg_no_auth (cws, ARM64_REG_X17);

  if (target->reg != ARM64_REG_INVALID)
  {
    GumInstruction * insn = gc->instruction;
    GumBranchTarget next_insn_as_target = { 0, };

    next_insn_as_target.absolute_address = insn->end;
    next_insn_as_target.reg = ARM64_REG_INVALID;

    /* Handle excluded calls */
    gum_arm64_writer_put_label (cws, keep_this_blr);

    gc->opened_prolog = second_prolog;

    if (trust_threshold >= 0)
    {
      gum_exec_block_write_load_branch_target (block, target, gc, cws);
      gum_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X1);

      /*
       * Backpatch the excluded call into the same inline cache used for
       * non-excluded calls above. We set the low bit of the code_address to
       * denote that this should be handled as an excluded call.
       */
      gum_arm64_writer_put_call_address_with_arguments (cws,
          GUM_ADDRESS (gum_exec_block_backpatch_excluded_call), 4,
          GUM_ARG_ADDRESS, GUM_ADDRESS (block),
          GUM_ARG_REGISTER, ARM64_REG_X1,
          GUM_ARG_REGISTER, ARM64_REG_X15,
          GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));
    }

    gum_exec_block_close_prolog (block, gc, cws);

    /* Branch back to the fast slab to actually execute the target function */
    gum_exec_block_write_slab_transfer_code (cws, cw);

    /* Fast Path */
    gum_exec_ctx_write_adjust_depth (ctx, cw, -1);
    gum_exec_ctx_write_begin_call (ctx, cw, gc->instruction->end);

    /*
     * We use the original target register as the target for the branch and
     * therefore don't have to strip the low bit from the target address
     * returned from the inline cache code.
     */
    gum_arm64_writer_put_bytes (cw, insn->start, insn->ci->size);

#ifdef GUM_HAVE_UNWIND_PC_TRANSLATION
    _gum_exec_block_add_excluded_call (block, cw->pc,
        gum_arm64_writer_offset (cw), insn->end);
#endif

    gum_exec_ctx_write_end_call (ctx, cw, gc->instruction->end);
    gum_exec_block_write_departure_check (block,
        GUM_ENTRYGATE (excluded_call_reg), gc);

    /*
     * Write the standard jmp transfer code to vector to the instruction
     * immediately following the call.
     */
    gum_exec_block_write_jmp_transfer_code (block, &next_insn_as_target,
        GUM_ENTRYGATE (excluded_call_reg), gc);
  }
}

static void
gum_exec_ctx_write_begin_call (GumExecCtx * ctx,
                               GumArm64Writer * cw,
                               gpointer ret_addr)
{
  gum_exec_ctx_write_spill_pair (ctx, cw, ARM64_REG_X16, ARM64_REG_X17);
  gum_exec_ctx_write_load_current_ctx (ctx, cw, ARM64_REG_X16);

  /* ctx->pending_return_location = ret_addr; */
  gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X17,
      GUM_ADDRESS (ret_addr));
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X16,
      G_STRUCT_OFFSET (GumExecCtx, pending_return_location));

  /* ctx->pending_calls++ */
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X16,
      G_STRUCT_OFFSET (GumExecCtx, pending_calls));
  gum_arm64_writer_put_add_reg_reg_imm (cw, ARM64_REG_X17, ARM64_REG_X17, 1);
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X16,
      G_STRUCT_OFFSET (GumExecCtx, pending_calls));

  gum_exec_ctx_write_restore_pair (ctx, cw, ARM64_REG_X16, ARM64_REG_X17);
}

static void
gum_exec_ctx_write_end_call (GumExecCtx * ctx,
                             GumArm64Writer * cw,
                             gpointer ret_addr)
{
  gconstpointer signed_return = cw->code + 1;
  gconstpointer done = cw->code + 2;
  guint bit;

#ifdef HAVE_WINDOWS
  if (ctx->stalker->uses_thread_cells)
  {
    const gsize spill_offset =
        ctx->store->ctx_slot->cells[GUM_EXEC_CTX_CELL_SPILL].layout
        .value_offset;
    const GumAddress generated_return = cw->pc;
    gconstpointer plain_return = cw->code + 3;

    gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X16, ARM64_REG_X18,
        spill_offset);
    gum_exec_ctx_write_end_call_bookkeeping (ctx, cw, ARM64_REG_X16);
    gum_write_adr_x16 (cw, generated_return);
    gum_arm64_writer_put_eor_reg_reg_reg (cw, ARM64_REG_X16, ARM64_REG_X16,
        ARM64_REG_LR);
    if (ctx->stalker->signs_return_addresses)
    {
      gum_arm64_writer_put_cbz_reg_label (cw, ARM64_REG_X16, plain_return);
      gum_write_adr_x16 (cw, generated_return);
      gum_arm64_writer_put_instruction (cw, GUM_PACIB_X16_SP);
      gum_arm64_writer_put_eor_reg_reg_reg (cw, ARM64_REG_X16, ARM64_REG_X16,
          ARM64_REG_LR);
      gum_arm64_writer_put_cbnz_reg_label (cw, ARM64_REG_X16, done);
      gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_LR,
          GUM_ADDRESS (ret_addr));
      gum_arm64_writer_put_instruction (cw, GUM_PAC_RETURN_ADDRESS);
      gum_arm64_writer_put_b_label (cw, done);
    }
    else
    {
      gum_arm64_writer_put_cbnz_reg_label (cw, ARM64_REG_X16, done);
    }
    gum_arm64_writer_put_label (cw, plain_return);
    gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_LR,
        GUM_ADDRESS (ret_addr));
    gum_arm64_writer_put_label (cw, done);
    gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X16, ARM64_REG_X18,
        spill_offset);
    return;
  }
#endif

  if (!ctx->stalker->signs_return_addresses)
  {
    gum_exec_ctx_write_end_call_bookkeeping (ctx, cw, ARM64_REG_LR);
    gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_LR,
        GUM_ADDRESS (ret_addr));
    return;
  }

  for (bit = ctx->stalker->code_address_bits; bit != 64; bit++)
  {
    gum_arm64_writer_put_tbnz_reg_imm_label (cw, ARM64_REG_LR, bit,
        signed_return);
  }
  gum_exec_ctx_write_end_call_bookkeeping (ctx, cw, ARM64_REG_LR);
  gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_LR,
      GUM_ADDRESS (ret_addr));
  gum_arm64_writer_put_b_label (cw, done);

  gum_arm64_writer_put_label (cw, signed_return);
  gum_exec_ctx_write_end_call_bookkeeping (ctx, cw, ARM64_REG_LR);
  gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_LR,
      GUM_ADDRESS (ret_addr));
  gum_arm64_writer_put_instruction (cw, GUM_PAC_RETURN_ADDRESS);

  gum_arm64_writer_put_label (cw, done);
}

static void
gum_exec_ctx_write_end_call_bookkeeping (GumExecCtx * ctx,
                                         GumArm64Writer * cw,
                                         arm64_reg ctx_reg)
{
  gum_exec_ctx_write_load_current_ctx (ctx, cw, ctx_reg);
  gum_write_scratch_regs_to_shadow (cw, ctx_reg);

  /* ctx->pending_calls-- */
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X21, ctx_reg,
      G_STRUCT_OFFSET (GumExecCtx, pending_calls));
  gum_arm64_writer_put_sub_reg_reg_imm (cw, ARM64_REG_X21, ARM64_REG_X21, 1);
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X21, ctx_reg,
      G_STRUCT_OFFSET (GumExecCtx, pending_calls));
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X21, ctx_reg,
      gum_scratch_shadow_offset (ARM64_REG_X21));
}

#ifdef HAVE_WINDOWS

static void
gum_write_adr_x16 (GumArm64Writer * cw,
                   GumAddress target)
{
  gint64 distance = (gint64) target - (gint64) cw->pc;

  gum_arm64_writer_put_instruction (cw, GUM_ADR_X16 |
      (((distance >> 2) & GUM_INT19_MASK) << 5));
}

#endif

static void
gum_write_scratch_regs_to_shadow (GumArm64Writer * cw,
                                  arm64_reg ctx_reg)
{
  arm64_reg reg;

  for (reg = GUM_SCRATCH_REG_BOTTOM; reg <= GUM_SCRATCH_REG_TOP; reg += 2)
  {
    gum_arm64_writer_put_stp_reg_reg_reg_offset (cw, reg, reg + 1, ctx_reg,
        gum_scratch_shadow_offset (reg), GUM_INDEX_SIGNED_OFFSET);
  }
}

static void
gum_exec_block_write_departure_check (GumExecBlock * block,
                                      GumExecCtxReplaceCurrentBlockFunc gate,
                                      GumGeneratorContext * gc)
{
  GumArm64Writer * cw = gc->code_writer;
  GumArm64Writer * cws = gc->slow_writer;
  gconstpointer keep_following = cw->code + 1;
  GumBranchTarget next_instruction = { 0, };

  gum_exec_ctx_write_spill_pair (gc->ctx, cw, ARM64_REG_X16, ARM64_REG_X17);
  gum_exec_ctx_write_load_current_ctx (gc->ctx, cw, ARM64_REG_X16);
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_W17, ARM64_REG_X16,
      G_STRUCT_OFFSET (GumExecCtx, state));
  gum_arm64_writer_put_sub_reg_reg_imm (cw, ARM64_REG_W17, ARM64_REG_W17,
      GUM_EXEC_CTX_UNFOLLOW_PENDING);
  gum_arm64_writer_put_cbnz_reg_label (cw, ARM64_REG_W17, keep_following);
  gum_exec_ctx_write_restore_pair (gc->ctx, cw, ARM64_REG_X16, ARM64_REG_X17);
  gum_exec_block_write_slab_transfer_code (cw, cws);
  gum_arm64_writer_put_label (cw, keep_following);
  gum_exec_ctx_write_restore_pair (gc->ctx, cw, ARM64_REG_X16, ARM64_REG_X17);

  gum_exec_block_open_prolog (block, GUM_PROLOG_MINIMAL, gc, cws);
  next_instruction.absolute_address = gc->instruction->end;
  next_instruction.reg = ARM64_REG_INVALID;
  gum_exec_block_write_load_branch_target (block, &next_instruction, gc, cws);
  gum_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X0);
  gum_arm64_writer_put_call_address_with_arguments (cws, GUM_ADDRESS (gate), 4,
      GUM_ARG_REGISTER, ARM64_REG_X0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_REGISTER, ARM64_REG_X15,
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));
  gum_exec_block_close_prolog_loading_resume_at (block, gc, cws);
  gum_arm64_writer_put_br_reg_no_auth (cws, ARM64_REG_X17);
}

static void
gum_exec_block_write_load_branch_target (GumExecBlock * block,
                                         const GumBranchTarget * target,
                                         GumGeneratorContext * gc,
                                         GumArm64Writer * cw)
{
  if (target->reg == ARM64_REG_INVALID)
  {
    gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X15,
        GUM_ADDRESS (target->absolute_address));
  }
  else
  {
    gum_load_real_register_into (ARM64_REG_X15, target->reg, gc, cw);
    if ((block->store->stalker->cpu_features & GUM_CPU_PTRAUTH) != 0)
      gum_arm64_writer_put_xpaci_reg (cw, ARM64_REG_X15);
  }
}

static void
gum_load_real_register_into (arm64_reg target_register,
                             arm64_reg source_register,
                             GumGeneratorContext * gc,
                             GumArm64Writer * cw)
{
  if (gc->opened_prolog == GUM_PROLOG_MINIMAL)
  {
    gum_load_real_register_from_minimal_frame_into (target_register,
        source_register, gc, cw);
    return;
  }
  else if (gc->opened_prolog == GUM_PROLOG_FULL)
  {
    gum_load_real_register_from_full_frame_into (target_register,
        source_register, gc, cw);
    return;
  }

  g_assert_not_reached ();
}

/*
 * The layout of the MINIMAL context is actually the same as the FULL context,
 * except that the callee saved registers are not stored into the GumCpuContext.
 * Instead we must retrieve these directly from the register itself. With the
 * are not restored from the MINIMAL context. Since they are callee saved, any
 * C functions which are called from Stalker will be guaranteed not to clobber
 * them either.
 */
static void
gum_load_real_register_from_minimal_frame_into (arm64_reg target_register,
                                                arm64_reg source_register,
                                                GumGeneratorContext * gc,
                                                GumArm64Writer * cw)
{
  if (source_register >= ARM64_REG_X0 && source_register <= ARM64_REG_X18)
  {
    gum_arm64_writer_put_ldr_reg_reg_offset (cw, target_register, ARM64_REG_X20,
        G_STRUCT_OFFSET (GumCpuContext, x) +
        ((source_register - ARM64_REG_X0) * 8));
  }
  else if (source_register == ARM64_REG_X19 || source_register == ARM64_REG_X20)
  {
    gum_arm64_writer_put_ldr_reg_reg_offset (cw, target_register, ARM64_REG_X20,
        sizeof (GumCpuContext) + ((source_register - ARM64_REG_X19) * 8));
  }
  else if (source_register == ARM64_REG_X29)
  {
    gum_arm64_writer_put_ldr_reg_reg_offset (cw, target_register, ARM64_REG_X20,
        G_STRUCT_OFFSET (GumCpuContext, fp));
  }
  else if (source_register == ARM64_REG_X30)
  {
    gum_arm64_writer_put_ldr_reg_reg_offset (cw, target_register, ARM64_REG_X20,
        G_STRUCT_OFFSET (GumCpuContext, lr));
  }
  else
  {
    gum_arm64_writer_put_mov_reg_reg (cw, target_register, source_register);
  }
}

static void
gum_load_real_register_from_full_frame_into (arm64_reg target_register,
                                             arm64_reg source_register,
                                             GumGeneratorContext * gc,
                                             GumArm64Writer * cw)
{
  if (source_register >= ARM64_REG_X0 && source_register <= ARM64_REG_X28)
  {
    gum_arm64_writer_put_ldr_reg_reg_offset (cw, target_register, ARM64_REG_X20,
        G_STRUCT_OFFSET (GumCpuContext, x) +
        ((source_register - ARM64_REG_X0) * 8));
  }
  else if (source_register == ARM64_REG_X29)
  {
    gum_arm64_writer_put_ldr_reg_reg_offset (cw, target_register, ARM64_REG_X20,
        G_STRUCT_OFFSET (GumCpuContext, fp));
  }
  else if (source_register == ARM64_REG_X30)
  {
    gum_arm64_writer_put_ldr_reg_reg_offset (cw, target_register, ARM64_REG_X20,
        G_STRUCT_OFFSET (GumCpuContext, lr));
  }
  else
  {
    gum_arm64_writer_put_mov_reg_reg (cw, target_register, source_register);
  }
}

static void
gum_exec_block_backpatch_excluded_call (GumExecBlock * block,
                                        GumExecCtx * ctx,
                                        gpointer target,
                                        gpointer from_insn)
{
  gboolean just_unfollowed, published_to_ic, published_to_call_targets;

  just_unfollowed = block == NULL;
  if (just_unfollowed)
    return;

  if (!gum_exec_ctx_may_now_backpatch (ctx, block))
    return;

  published_to_ic = _gum_code_store_publish_new_ic_entry (ctx->store,
      block->ic_entries, target, (guint8 *) target + 1);
  published_to_call_targets =
      gum_exec_ctx_publish_excluded_call_target (ctx, target);
  if (!published_to_ic && !published_to_call_targets)
    return;

  /*
   * We can prefetch backpatches to excluded calls since we are dealing with
   * real rather than instrumented addresses. Whilst blocks may not necessarily
   * be instrumented in the same location in the forkserver and its child
   * (block may not be compiled in the same order for example, or allocators may
   * be non-deterministic), since the address space is the same for each, the
   * real addresses which we are dealing with here will be the same. Note that
   * this is contrary to backpatches for returns into the slab.
   */
  if (ctx->observer != NULL)
  {
    GumBackpatch p;

    p.type = GUM_BACKPATCH_EXCLUDED_CALL;
    p.to = target;
    p.from = block->real_start;
    p.from_insn = from_insn;

    gum_stalker_observer_notify_backpatch (ctx->observer, &p, sizeof (p));
  }
}

static void
gum_exec_block_write_jmp_transfer_code (GumExecBlock * block,
                                        const GumBranchTarget * target,
                                        GumExecCtxReplaceCurrentBlockFunc func,
                                        GumGeneratorContext * gc)
{
  GumStalker * stalker = block->store->stalker;
  const gint trust_threshold = stalker->trust_threshold;
  GumArm64Writer * cw = gc->code_writer;
  GumArm64Writer * cws = gc->slow_writer;
  gboolean can_backpatch_statically;
  GumAddress link_site;

  can_backpatch_statically =
      trust_threshold >= 0 &&
      target->reg == ARM64_REG_INVALID;

  if (can_backpatch_statically)
  {
    gum_exec_block_close_prolog (block, gc, cw);

    link_site = cw->pc;
    _gum_block_recorder_note_link (&block->store->recorder, block, link_site,
        target->absolute_address);
    gum_exec_block_write_slab_transfer_code (cw, cws);
  }
  else if (trust_threshold >= 0)
  {
    arm64_reg result_reg;

    gum_exec_block_close_prolog (block, gc, cw);

    /*
     * The call invoke code will transfer control to the slow slab in the event
     * of a cache miss. Otherwise, it will return control to the code (fast)
     */
    result_reg = gum_exec_block_write_inline_cache_code (block, target->reg,
        GUM_INLINE_CACHE_FALLBACK_JUMP_TARGETS, gc, cw, cws);
    gum_arm64_writer_put_br_reg_no_auth (cw, result_reg);
  }
  else
  {
    gum_exec_block_write_slab_transfer_code (cw, cws);
  }

  gum_exec_block_open_prolog (block, GUM_PROLOG_MINIMAL, gc, cws);

  gum_exec_block_write_load_branch_target (block, target, gc, cws);
  gum_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X0);

  gum_arm64_writer_put_call_address_with_arguments (cws,
      GUM_ADDRESS (func), 4,
      GUM_ARG_REGISTER, ARM64_REG_X0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_REGISTER, ARM64_REG_X15,
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));

  if (trust_threshold >= 0)
  {
    gum_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X1);
    gum_arm64_writer_put_ldr_reg_reg_offset (cws, ARM64_REG_X0, ARM64_REG_X1,
        G_STRUCT_OFFSET (GumExecCtx, current_block));
  }

  if (can_backpatch_statically)
  {
    gum_arm64_writer_put_call_address_with_arguments (cws,
        GUM_ADDRESS (gum_exec_block_backpatch_jmp), 5,
        GUM_ARG_REGISTER, ARM64_REG_X0,
        GUM_ARG_REGISTER, ARM64_REG_X1,
        GUM_ARG_ADDRESS, GUM_ADDRESS (block),
        GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start),
        GUM_ARG_ADDRESS, link_site - GUM_ADDRESS (block->code_start));
  }
  else if (trust_threshold >= 0)
  {
    gum_arm64_writer_put_call_address_with_arguments (cws,
        GUM_ADDRESS (gum_exec_block_backpatch_inline_cache), 4,
        GUM_ARG_REGISTER, ARM64_REG_X0,
        GUM_ARG_REGISTER, ARM64_REG_X1,
        GUM_ARG_ADDRESS, GUM_ADDRESS (block),
        GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));

    gum_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X1);
    gum_arm64_writer_put_ldr_reg_reg_offset (cws, ARM64_REG_X0, ARM64_REG_X1,
        G_STRUCT_OFFSET (GumExecCtx, current_block));
    gum_arm64_writer_put_call_address_with_arguments (cws,
        GUM_ADDRESS (gum_exec_block_backpatch_jump_target), 4,
        GUM_ARG_REGISTER, ARM64_REG_X0,
        GUM_ARG_REGISTER, ARM64_REG_X1,
        GUM_ARG_ADDRESS, GUM_ADDRESS (block),
        GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));
  }

  gum_exec_block_close_prolog_loading_resume_at (block, gc, cws);
  gum_arm64_writer_put_br_reg_no_auth (cws, ARM64_REG_X17);
}

static void
gum_exec_block_write_ret_transfer_code (GumExecBlock * block,
                                        GumGeneratorContext * gc,
                                        arm64_reg ret_reg)
{
  gum_exec_block_write_chaining_return_code (block, gc, ret_reg);
}

static void
gum_exec_block_write_chaining_return_code (GumExecBlock * block,
                                           GumGeneratorContext  * gc,
                                           arm64_reg ret_reg)
{
  GumArm64Writer * cw = gc->code_writer;
  GumArm64Writer * cws = gc->slow_writer;
  GumStalker * stalker = block->store->stalker;
  const gint trust_threshold = stalker->trust_threshold;
  GumExecCtx * ctx = gc->ctx;
  arm64_reg result_reg;

  gum_exec_ctx_write_adjust_depth (ctx, cw, -1);

  gum_exec_block_close_prolog (block, gc, cw);

  if (trust_threshold >= 0)
  {
    /*
     * The call invoke code will transfer control to the slow slab in the event
     * of a cache miss. Otherwise, it will return control to the code (fast)
     */
    result_reg = gum_exec_block_write_inline_cache_code (block, ret_reg,
        GUM_INLINE_CACHE_FALLBACK_JUMP_TARGETS, gc, cw, cws);
    gum_arm64_writer_put_br_reg_no_auth (cw, result_reg);
  }
  else
  {
    /*
     * If we don't have an inline cache, or we have a cache miss, we branch to
     * to the slow slab, never to return.
     */
    gum_exec_block_write_slab_transfer_code (cw, cws);
  }

  /* Slow Path */

  gum_exec_ctx_write_spill_pair (ctx, cws, ARM64_REG_X16, ARM64_REG_X17);

  if (ret_reg != ARM64_REG_X16)
    gum_arm64_writer_put_mov_reg_reg (cws, ARM64_REG_X16, ret_reg);

  if ((stalker->cpu_features & GUM_CPU_PTRAUTH) != 0)
    gum_arm64_writer_put_xpaci_reg (cws, ARM64_REG_X16);

  gum_exec_ctx_write_load_current_ctx (ctx, cws, ARM64_REG_X17);
  gum_arm64_writer_put_str_reg_reg_offset (cws, ARM64_REG_X16, ARM64_REG_X17,
      G_STRUCT_OFFSET (GumExecCtx, return_at));

   gum_exec_ctx_write_restore_pair (ctx, cws, ARM64_REG_X16, ARM64_REG_X17);

  gum_exec_block_open_prolog (block, GUM_PROLOG_MINIMAL, gc, cws);

  gum_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X0);
  gum_arm64_writer_put_ldr_reg_reg_offset (cws, ARM64_REG_X2, ARM64_REG_X0,
      G_STRUCT_OFFSET (GumExecCtx, return_at));

  /* Fetch the target block */
  gum_arm64_writer_put_call_address_with_arguments (cws,
      GUM_ADDRESS (GUM_ENTRYGATE (ret)), 4,
      GUM_ARG_REGISTER, ARM64_REG_X0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_REGISTER, ARM64_REG_X2,
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));

  if (trust_threshold >= 0)
  {
    gum_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X1);
    gum_arm64_writer_put_ldr_reg_reg_offset (cws, ARM64_REG_X0, ARM64_REG_X1,
        G_STRUCT_OFFSET (GumExecCtx, current_block));

    gum_arm64_writer_put_call_address_with_arguments (cws,
        GUM_ADDRESS (gum_exec_block_backpatch_inline_cache), 4,
        GUM_ARG_REGISTER, ARM64_REG_X0,
        GUM_ARG_REGISTER, ARM64_REG_X1,
        GUM_ARG_ADDRESS, GUM_ADDRESS (block),
        GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));

    gum_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X1);
    gum_arm64_writer_put_ldr_reg_reg_offset (cws, ARM64_REG_X0, ARM64_REG_X1,
        G_STRUCT_OFFSET (GumExecCtx, current_block));
    gum_arm64_writer_put_call_address_with_arguments (cws,
        GUM_ADDRESS (gum_exec_block_backpatch_jump_target), 4,
        GUM_ARG_REGISTER, ARM64_REG_X0,
        GUM_ARG_REGISTER, ARM64_REG_X1,
        GUM_ARG_ADDRESS, GUM_ADDRESS (block),
        GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));

    /*
     * If the user emits a BL instruction from within their transformer, then
     * this will result in control flow returning back to the code slab when
     * that function returns. The target address for this RET is therefore not
     * an instrumented block (e.g. a real address within the application which
     * has been instrumented), but actually a code address within an
     * instrumented block itself. This therefore needs to be treated as a
     * special case.
     *
     * Also since we cannot guarantee that code addresses between a Stalker
     * instance and an observer are identical (hence prefetched backpatches are
     * communicated in terms of their real address), whilst these can be
     * backpatched by adding them to the inline cache, they cannot be
     * prefetched.
     *
     * This block handles the backpatching of the entry into the inline cache,
     * but the block is still fetched by the call to `ret_slow_path` above, but
     * since ctx->current_block is not set and therefore the block is not
     * backpatched by backpatch_inline_cache() in the traditional way.
     */
    gum_load_real_register_into (ARM64_REG_X2, ret_reg, gc, cws);
    gum_write_load_ctx_from_prolog_frame (cws, ARM64_REG_X1);
    gum_arm64_writer_put_call_address_with_arguments (cws,
        GUM_ADDRESS (gum_exec_block_backpatch_slab), 3,
        GUM_ARG_ADDRESS, GUM_ADDRESS (block),
        GUM_ARG_REGISTER, ARM64_REG_X1,
        GUM_ARG_REGISTER, ARM64_REG_X2);
  }

  gum_exec_block_close_prolog_loading_resume_at (block, gc, cws);
  gum_arm64_writer_put_br_reg_no_auth (cws, ARM64_REG_X17);
}

static void
gum_exec_block_write_slab_transfer_code (GumArm64Writer * from,
                                         GumArm64Writer * to)
{
  /*
   * We ensure that our code (fast) and slow slabs are allocated so that we can
   * perform an immediate branch between them. Otherwise Arm64Writer is forced
   * to perform an indirect branch and clobber a register (which is obviously
   * undesirable).
   */
  g_assert (gum_arm64_writer_can_branch_directly_between (from, from->pc,
      to->pc));
  gum_arm64_writer_put_branch_address (from, to->pc);
}

/*
 * This function is responsible for backpatching code_slab addresses into the
 * inline cache. This may be encountered, for example when control flow returns
 * following execution of a CALL instruction emitted by a transformer. Note that
 * these cannot be prefetched, since there is no guarantee that the address of
 * instrumented blocks will be the same between the forkserver and its child.
 * This may be because, for example, blocks are compiled in a different order,
 * or the allocators are non-deterministic.
 */
static void
gum_exec_block_backpatch_slab (GumExecBlock * block,
                               GumExecCtx * ctx,
                               gpointer target)
{
  gboolean just_unfollowed;

  just_unfollowed = block == NULL;
  if (just_unfollowed)
    return;

  if (!gum_exec_ctx_may_now_backpatch (ctx, block))
    return;
  if (!_gum_code_store_contains (block->store, target))
    return;

  _gum_code_store_publish_new_ic_entry (ctx->store, block->ic_entries, target,
      target);
}

static void
gum_exec_ctx_write_adjust_depth (GumExecCtx * ctx,
                                 GumArm64Writer * cw,
                                 gssize adj)
{
  /* ctx->depth += adj */
  if ((ctx->store->key.sink_mask & (GUM_CALL | GUM_RET)) == 0)
    return;

  gum_exec_ctx_write_spill_pair (ctx, cw, ARM64_REG_X16, ARM64_REG_X17);

  gum_exec_ctx_write_load_current_ctx (ctx, cw, ARM64_REG_X16);
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X16,
      G_STRUCT_OFFSET (GumExecCtx, depth));
  if (adj > 0)
  {
    gum_arm64_writer_put_add_reg_reg_imm (cw, ARM64_REG_X17,
        ARM64_REG_X17, adj);
  }
  else
  {
    gum_arm64_writer_put_sub_reg_reg_imm (cw, ARM64_REG_X17,
        ARM64_REG_X17, -adj);
  }
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X16,
      G_STRUCT_OFFSET (GumExecCtx, depth));

  gum_exec_ctx_write_restore_pair (ctx, cw, ARM64_REG_X16, ARM64_REG_X17);
}

/*
 * This function generates code required to search the inline cache stored in
 *
 * If there is a cache miss, however, control passes to the slow slab, and the
 */
static arm64_reg
gum_exec_block_write_inline_cache_code (GumExecBlock * block,
                                        arm64_reg target_reg,
                                        GumInlineCacheFallback fallback,
                                        GumGeneratorContext * gc,
                                        GumArm64Writer * cw,
                                        GumArm64Writer * cws)
{
  GumCodeStore * store = block->store;
  GumStalker * stalker = store->stalker;
  GumExecCtx * ctx = gc->ctx;
  GumIcEntry ** table;
  gconstpointer miss, hit;
  arm64_reg lookup_reg;
  guint i;

  table = _gum_code_store_new_ic_table (store);
  block->ic_entries = table;
  _gum_block_recorder_note_ic_table (&store->recorder, table);

  miss = table;
  hit = (guint8 *) table + 1;

  gum_exec_ctx_write_load_current_ctx (ctx, cw, ARM64_REG_X21);
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X16, ARM64_REG_X21,
      gum_scratch_spill_offset (ARM64_REG_X16));
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X21,
      gum_scratch_spill_offset (ARM64_REG_X17));

  lookup_reg = target_reg;
  if (target_reg == ARM64_REG_X21)
  {
    gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X21,
        gum_scratch_shadow_offset (ARM64_REG_X21));
    lookup_reg = ARM64_REG_X17;
  }
  else if (target_reg == ARM64_REG_X16 || target_reg == ARM64_REG_X22 ||
      (stalker->cpu_features & GUM_CPU_PTRAUTH) != 0)
  {
    gum_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_X17, target_reg);
    lookup_reg = ARM64_REG_X17;
  }
  if ((stalker->cpu_features & GUM_CPU_PTRAUTH) != 0)
    gum_arm64_writer_put_xpaci_reg (cw, ARM64_REG_X17);

  for (i = 0; i != stalker->ic_entries; i++)
  {
    gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X16,
        GUM_ADDRESS (&table[i]));
    gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X16,
        ARM64_REG_X16, 0);
    gum_arm64_writer_put_cbz_reg_label (cw, ARM64_REG_X16, miss);
    gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X22,
        ARM64_REG_X16, G_STRUCT_OFFSET (GumIcEntry, real_start));
    gum_arm64_writer_put_eor_reg_reg_reg (cw, ARM64_REG_X22, ARM64_REG_X22,
        lookup_reg);
    gum_arm64_writer_put_cbz_reg_label (cw, ARM64_REG_X22, hit);
  }

  gum_arm64_writer_put_label (cw, miss);
  gum_write_branch_target_lookup (store->branch_target_index_bits, fallback,
      lookup_reg, hit, cw);
  gum_write_restore_ic_scratch_regs (cw);
  gum_exec_block_write_slab_transfer_code (cw, cws);
  gum_exec_ctx_write_restore_pair (ctx, cws, ARM64_REG_X16, ARM64_REG_X17);

  gum_arm64_writer_put_label (cw, hit);
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X17, ARM64_REG_X16,
      G_STRUCT_OFFSET (GumIcEntry, code_start));
  gum_write_restore_ic_scratch_regs (cw);

  return ARM64_REG_X17;
}

static void
gum_write_branch_target_lookup (guint index_bits,
                                GumInlineCacheFallback fallback,
                                arm64_reg lookup_reg,
                                gconstpointer hit,
                                GumArm64Writer * cw)
{
  gconstpointer miss = cw->code + 1;
  gsize targets_offset;

  targets_offset = (fallback == GUM_INLINE_CACHE_FALLBACK_CALL_TARGETS)
      ? G_STRUCT_OFFSET (GumExecCtx, call_targets)
      : G_STRUCT_OFFSET (GumExecCtx, jump_targets);

  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X22, ARM64_REG_X21,
      targets_offset);
  gum_arm64_writer_put_ubfm (cw, ARM64_REG_X16, lookup_reg, 2,
      2 + index_bits - 1);
  gum_arm64_writer_put_lsl_reg_imm (cw, ARM64_REG_X16, ARM64_REG_X16, 3);
  gum_arm64_writer_put_add_reg_reg_reg (cw, ARM64_REG_X16, ARM64_REG_X22,
      ARM64_REG_X16);
  gum_arm64_writer_put_ldr_reg_reg (cw, ARM64_REG_X16, ARM64_REG_X16);
  gum_arm64_writer_put_cbz_reg_label (cw, ARM64_REG_X16, miss);
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X22, ARM64_REG_X16,
      G_STRUCT_OFFSET (GumIcEntry, real_start));
  gum_arm64_writer_put_eor_reg_reg_reg (cw, ARM64_REG_X22, ARM64_REG_X22,
      lookup_reg);
  gum_arm64_writer_put_cbz_reg_label (cw, ARM64_REG_X22, hit);
  gum_arm64_writer_put_label (cw, miss);
}

static void
gum_write_restore_ic_scratch_regs (GumArm64Writer * cw)
{
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X22, ARM64_REG_X21,
      gum_scratch_shadow_offset (ARM64_REG_X22));
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X21, ARM64_REG_X21,
      gum_scratch_shadow_offset (ARM64_REG_X21));
}

static void
gum_exec_block_write_call_event_code (GumExecBlock * block,
                                      const GumBranchTarget * target,
                                      GumGeneratorContext * gc,
                                      GumCodeContext cc)
{
  GumArm64Writer * cw = gc->code_writer;

  gum_exec_block_open_prolog (block, GUM_PROLOG_FULL, gc, cw);

  gum_exec_block_write_load_branch_target (block, target, gc, gc->code_writer);
  gum_write_load_ctx_from_prolog_frame (cw, ARM64_REG_X0);

  gum_arm64_writer_put_call_address_with_arguments (cw,
      GUM_ADDRESS (gum_exec_ctx_emit_call_event), 4,
      GUM_ARG_REGISTER, ARM64_REG_X0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start),
      GUM_ARG_REGISTER, ARM64_REG_X15,
      GUM_ARG_REGISTER, ARM64_REG_X20);

  gum_exec_block_write_unfollow_check_code (block, gc, cc);
}

static void
gum_exec_block_write_ret_event_code (GumExecBlock * block,
                                     GumGeneratorContext * gc,
                                     GumCodeContext cc)
{
  gum_exec_block_open_prolog (block, GUM_PROLOG_FULL, gc, gc->code_writer);

  gum_load_real_register_into (ARM64_REG_X2, ARM64_REG_LR, gc,
      gc->code_writer);
  gum_write_load_ctx_from_prolog_frame (gc->code_writer, ARM64_REG_X0);

  gum_arm64_writer_put_call_address_with_arguments (gc->code_writer,
      GUM_ADDRESS (gum_exec_ctx_emit_ret_event), 4,
      GUM_ARG_REGISTER, ARM64_REG_X0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start),
      GUM_ARG_REGISTER, ARM64_REG_X2,
      GUM_ARG_REGISTER, ARM64_REG_X20);

  gum_exec_block_write_unfollow_check_code (block, gc, cc);
}

static void
gum_exec_block_write_exec_event_code (GumExecBlock * block,
                                      GumGeneratorContext * gc,
                                      GumCodeContext cc)
{
  gum_exec_block_open_prolog (block, GUM_PROLOG_FULL, gc, gc->code_writer);
  gum_write_load_ctx_from_prolog_frame (gc->code_writer, ARM64_REG_X0);

  gum_arm64_writer_put_call_address_with_arguments (gc->code_writer,
      GUM_ADDRESS (gum_exec_ctx_emit_exec_event), 3,
      GUM_ARG_REGISTER, ARM64_REG_X0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start),
      GUM_ARG_REGISTER, ARM64_REG_X20);

  gum_exec_block_write_unfollow_check_code (block, gc, cc);
}

static void
gum_exec_block_write_block_event_code (GumExecBlock * block,
                                       GumGeneratorContext * gc,
                                       GumCodeContext cc)
{
  gum_exec_block_open_prolog (block, GUM_PROLOG_FULL, gc, gc->code_writer);
  gum_write_load_ctx_from_prolog_frame (gc->code_writer, ARM64_REG_X0);

  gum_arm64_writer_put_call_address_with_arguments (gc->code_writer,
      GUM_ADDRESS (gum_exec_ctx_emit_block_event), 3,
      GUM_ARG_REGISTER, ARM64_REG_X0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_REGISTER, ARM64_REG_X20);

  gum_exec_block_write_unfollow_check_code (block, gc, cc);
}

static void
gum_exec_block_write_unfollow_check_code (GumExecBlock * block,
                                          GumGeneratorContext * gc,
                                          GumCodeContext cc)
{
  GumArm64Writer * cw = gc->code_writer;
  gconstpointer beach = cw->code + 1;

  if (cc != GUM_CODE_INTERRUPTIBLE)
    return;

  if (gum_arm64_relocator_is_ip_reg_live_at (gc->relocator,
        GUM_ADDRESS (gc->instruction->start)))
  {
    return;
  }

  gum_write_load_ctx_from_prolog_frame (cw, ARM64_REG_X0);
  gum_arm64_writer_put_call_address_with_arguments (cw,
      GUM_ADDRESS (gum_exec_ctx_maybe_unfollow), 2,
      GUM_ARG_REGISTER, ARM64_REG_X0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));
  gum_arm64_writer_put_cbz_reg_label (cw, ARM64_REG_X0, beach);

  gum_code_store_write_epilog_loading_resume_at (block->store,
      gc->opened_prolog, FALSE, cw);
  gum_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_X17);

  gum_arm64_writer_put_label (cw, beach);
}

static void
gum_exec_block_maybe_write_call_probe_code (GumExecBlock * block,
                                            GumGeneratorContext * gc)
{
  GumStalker * stalker = block->store->stalker;

  if (!stalker->any_probes_attached)
    return;

  gum_spinlock_acquire (&stalker->probe_lock);

  if (g_hash_table_contains (stalker->probe_array_by_address,
          block->real_start))
  {
    gum_exec_block_write_call_probe_code (block, gc);
  }

  gum_spinlock_release (&stalker->probe_lock);
}

static void
gum_exec_block_write_call_probe_code (GumExecBlock * block,
                                      GumGeneratorContext * gc)
{
  g_assert (gc->opened_prolog == GUM_PROLOG_NONE);

  block->store->recorder.cacheable = FALSE;

  gum_exec_block_open_prolog (block, GUM_PROLOG_FULL, gc, gc->code_writer);
  gum_write_load_ctx_from_prolog_frame (gc->code_writer, ARM64_REG_X1);

  gum_arm64_writer_put_call_address_with_arguments (gc->code_writer,
      GUM_ADDRESS (gum_exec_block_invoke_call_probes), 3,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_REGISTER, ARM64_REG_X1,
      GUM_ARG_REGISTER, ARM64_REG_X20);
}

static void
gum_exec_block_invoke_call_probes (GumExecBlock * block,
                                   GumExecCtx * ctx,
                                   GumCpuContext * cpu_context)
{
  GumStalker * stalker = ctx->stalker;
  const gpointer target_address = block->real_start;
  GumCallProbe ** probes_copy;
  guint num_probes, i;
  GumCallDetails d;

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

  cpu_context->pc = GPOINTER_TO_SIZE (target_address);

  for (i = 0; i != num_probes; i++)
  {
    GumCallProbe * probe = probes_copy[i];

    probe->callback (&d, probe->user_data);

    gum_call_probe_unref (probe);
  }
}

static void
gum_exec_block_open_prolog (GumExecBlock * block,
                            GumPrologType type,
                            GumGeneratorContext * gc,
                            GumArm64Writer * cw)
{
  if (gc->opened_prolog >= type)
    return;

  /* We don't want to handle this case for performance reasons */
  g_assert (gc->opened_prolog == GUM_PROLOG_NONE);

  if (type == GUM_PROLOG_FULL)
    gum_generator_context_release_user_data_reg (gc, cw);

  gc->opened_prolog = type;

  gum_exec_ctx_write_prolog (gc->ctx, type, cw);
}

static void
gum_exec_block_close_prolog (GumExecBlock * block,
                             GumGeneratorContext * gc,
                             GumArm64Writer * cw)
{
  if (gc->opened_prolog == GUM_PROLOG_NONE)
    return;

  gum_code_store_write_epilog (block->store, gc->opened_prolog, cw);

  gc->opened_prolog = GUM_PROLOG_NONE;
}

static void
gum_exec_block_close_prolog_loading_resume_at (GumExecBlock * block,
                                               GumGeneratorContext * gc,
                                               GumArm64Writer * cw)
{
  gum_code_store_write_epilog_loading_resume_at (block->store,
      gc->opened_prolog, TRUE, cw);

  gc->opened_prolog = GUM_PROLOG_NONE;
}

static gpointer
gum_find_thread_exit_implementation (void)
{
#if defined (HAVE_DARWIN)
  return gum_arm64_reader_find_next_bl_target (GSIZE_TO_POINTER (
        gum_strip_code_address (gum_module_find_export_by_name (
            gum_process_get_libc_module (), "pthread_exit"))));
#elif defined (HAVE_GLIBC)
  return GSIZE_TO_POINTER (gum_module_find_export_by_name (
        gum_process_get_libc_module (),
        "__call_tls_dtors"));
#elif defined (HAVE_ANDROID)
  return GSIZE_TO_POINTER (gum_module_find_export_by_name (
        gum_process_get_libc_module (),
        "pthread_exit"));
#elif defined (HAVE_FREEBSD)
  GumAddress result;
  GumModule * libthr;

  libthr = gum_process_find_module_by_name ("/lib/libthr.so.3");
  g_assert (libthr != NULL);
  result = gum_module_find_export_by_name (libthr, "_pthread_exit");
  g_object_unref (libthr);

  return GSIZE_TO_POINTER (result);
#elif defined (HAVE_WINDOWS)
  GumAddress result;
  GumModule * ntdll;

  ntdll = gum_process_find_module_by_name ("ntdll.dll");
  g_assert (ntdll != NULL);
  result = gum_module_find_export_by_name (ntdll, "RtlExitUserThread");
  g_object_unref (ntdll);

  return GSIZE_TO_POINTER (result);
#elif defined (G_OS_NONE)
  return gum_strip_code_pointer (gum_barebone_query_thread_exit_routine ());
#else
  return NULL;
#endif
}

static void
gum_reset_code_writer (GumArm64Writer * cw,
                       gpointer code,
                       gssize writable_delta,
                       GumDataSlab * pool)
{
  gum_arm64_writer_reset (cw, (guint8 *) code + writable_delta);
  cw->pc = GUM_ADDRESS (code);

  if (pool != NULL)
  {
    cw->literal_pool = _gum_slab_cursor (&pool->slab);
    cw->literal_pool_pc = GUM_ADDRESS (cw->literal_pool);
  }
  else
  {
    cw->literal_pool = NULL;
    cw->literal_pool_pc = 0;
  }
}

static void
gum_sync_literal_pool (GumArm64Writer * cw,
                       GumDataSlab * pool)
{
  gsize used = (guint8 *) cw->literal_pool - pool->slab.data;

  pool->slab.offset = GUM_ALIGN_SIZE (used, 8);
}

static gpointer
gum_reserve_literal_pool_data (GumArm64Writer * cw,
                               gsize size,
                               GumAddress * address)
{
  guint8 * location;

  location = GUM_ALIGN_POINTER (guint8 *, cw->literal_pool, 8);
  *address = cw->literal_pool_pc + (location - (guint8 *) cw->literal_pool);

  cw->literal_pool = location + size;
  cw->literal_pool_pc = *address + size;

  return location;
}

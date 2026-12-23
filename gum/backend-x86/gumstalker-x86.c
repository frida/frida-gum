/*
 * Copyright (C) 2009-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2010-2013 Karl Trygve Kalleberg <karltk@boblycat.org>
 * Copyright (C) 2020      Duy Phan Thanh <phanthanhduypr@gmail.com>
 * Copyright (C) 2026 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumstalker.h"

#include "gum-init.h"
#include "gumcodestore-priv.h"
#include "gumx86reader.h"
#include "gumx86writer.h"
#include "gummemory-priv.h"
#include "gummemory.h"
#include "gumx86relocator.h"
#include "gumx86relocator-priv.h"
#include "gumspinlock.h"
#include "gumprocess-priv.h"
#include "gumtls.h"
#include "gumstalkercache-priv.h"
#ifdef HAVE_LINUX
# include "gumelfmodule.h"
#endif
#ifdef HAVE_LINUX
# include "guminterceptor.h"
#endif

#include <stdlib.h>
#include <string.h>
#ifdef HAVE_WINDOWS
# define VC_EXTRALEAN
# include <windows.h>
# include <psapi.h>
#endif
#ifdef HAVE_LINUX
# include <sys/syscall.h>
# include <unwind.h>
# ifndef __NR_clone3
#  define __NR_clone3 435
# endif
#endif
#ifdef GUM_HAVE_SEGMENT_BASE_CELLS
# include <sys/syscall.h>
# include <sys/ucontext.h>
# include <machine/sysarch.h>
#endif
#ifdef G_OS_NONE
# include "gum/gumbarebone.h"
#endif

#define GUM_CODE_SLAB_SIZE_INITIAL  (128 * 1024)
#define GUM_STALKER_STACK_SIZE      (256 * 1024)
#define GUM_POOL_SLAB_SIZE          4096
#define GUM_SLOTTED_POOL_SLAB_SIZE_INITIAL (64 * 1024)
#define GUM_EXEC_BLOCK_MIN_POOL_CAPACITY 2048
#define GUM_SLOW_SLAB_SIZE_INITIAL  (128 * 1024)
#define GUM_DATA_SLAB_SIZE_INITIAL  (GUM_CODE_SLAB_SIZE_INITIAL / 5)
#define GUM_DATA_SLAB_SIZE_DYNAMIC  (GUM_STALKER_CODE_SLAB_SIZE_DYNAMIC / 5)
#define GUM_SCRATCH_SLAB_SIZE       16384
#define GUM_REL32_REACH             ((gsize) G_MAXINT32)
#define GUM_SHARED_CODE_RANGE_SIZE  (128 * 1024 * 1024)
#if GLIB_SIZEOF_VOID_P == 8
# define GUM_PRIVATE_CODE_RANGE_SIZE (32 * 1024 * 1024)
#else
# define GUM_PRIVATE_CODE_RANGE_SIZE (384 * 1024)
#endif
#define GUM_EMBEDDED_CELLS_OFFSET \
    GUM_ALIGN_SIZE (sizeof (GumStoreRange), sizeof (guint64))

#if GLIB_SIZEOF_VOID_P == 4 && \
    (defined (HAVE_WINDOWS) || defined (HAVE_DARWIN) || \
     defined (HAVE_LINUX) || defined (HAVE_FREEBSD))
# define GUM_HAVE_SYSENTER_VIRTUALIZATION 1
#endif

#if GLIB_SIZEOF_VOID_P == 4
# define GUM_STATE_PRESERVE_TOPMOST_REGISTER_INDEX 3
#else
# define GUM_STATE_PRESERVE_TOPMOST_REGISTER_INDEX 9
#endif
#define GUM_JMP_FIELD_OFFSET GUM_STALKER_ENTRY_FIELD_OFFSET
#define GUM_JCC_FIELD_OFFSET 2
#define GUM_JMP_REL32_SIZE 5
#define GUM_RIP_DISP32_OFFSET 3
#define GUM_MINIMAL_PROLOG_RETURN_OFFSET \
    ((GUM_STATE_PRESERVE_TOPMOST_REGISTER_INDEX + 2) * sizeof (gpointer))
#define GUM_FULL_PROLOG_GPR_TOP_OFFSET \
    (GUM_CPU_CONTEXT_OFFSET_XAX + sizeof (gpointer))
#define GUM_FULL_PROLOG_RETURN_OFFSET \
    (sizeof (GumCpuContext) + sizeof (gpointer))
#define GUM_X86_THUNK_ARGLIST_STACK_RESERVE 64 /* x64 ABI compatibility */
#define GUM_IC_PROLOG_APP_STACK_OFFSET (3 * sizeof (gpointer))
#define GUM_MINIMAL_PROLOG_APP_STACK_OFFSET \
    (GUM_MINIMAL_PROLOG_RETURN_OFFSET + sizeof (gpointer))
#define GUM_FULL_PROLOG_APP_STACK_OFFSET \
    (GUM_FULL_PROLOG_RETURN_OFFSET + sizeof (gpointer))
#define GUM_FRAME_DEPTH_OFFSET (2 * sizeof (gpointer))
#define GUM_SYSTEM_CALL_RESTART_SIZE 2
#define GUM_ERESTARTSYS 512
#define GUM_ERESTARTNOINTR 513
#define GUM_ERESTARTNOHAND 514
#define GUM_ERESTART_RESTARTBLOCK 516
#define GUM_FRAME_SCRATCH_OFFSET (3 * sizeof (gpointer))
#define GUM_FRAME_NATIVE_RETURN_OFFSET (4 * sizeof (gpointer))
#define GUM_FRAME_SIZE \
    GUM_ALIGN_SIZE (GUM_FRAME_NATIVE_RETURN_OFFSET + sizeof (gpointer), 16)
#if GLIB_SIZEOF_VOID_P == 8
# define GUM_X86_CTX_ARG_REG GUM_X86_R10
# define GUM_X86_INS_JXCXZ X86_INS_JRCXZ
#else
# define GUM_X86_CTX_ARG_REG GUM_X86_ECX
# define GUM_X86_INS_JXCXZ X86_INS_JECXZ
#endif

#if (defined (HAVE_WINDOWS) && GLIB_SIZEOF_VOID_P == 4) || \
    ((defined (HAVE_GLIBC) || \
      (defined (HAVE_FREEBSD) && !defined (GUM_HAVE_SEGMENT_BASE_CELLS))) && \
     GLIB_SIZEOF_VOID_P == 8)
# define GUM_THREAD_SEGMENT X86_REG_FS
#else
# define GUM_THREAD_SEGMENT X86_REG_GS
#endif

typedef enum _GumSuccession GumSuccession;
typedef struct _GumInfectContext GumInfectContext;
typedef enum _GumRunHijackOutcome GumRunHijackOutcome;
typedef struct _GumRunHijack GumRunHijack;
typedef struct _GumDisinfectContext GumDisinfectContext;
typedef struct _GumActivation GumActivation;
typedef struct _GumCallProbe GumCallProbe;

typedef guint GumExecCtxCell;
typedef void (* GumExecHelperWriteFunc) (GumExecCtx * ctx, GumX86Writer * cw);
typedef gpointer (* GumExecCtxReplaceCurrentBlockFunc) (GumExecCtx * ctx,
    GumExecBlock * block, gpointer start_address, gpointer from_insn);

typedef guint GumPrologType;
typedef guint GumStackPolicy;
typedef guint GumCodeContext;
typedef struct _GumGeneratorContext GumGeneratorContext;
typedef struct _GumInstruction GumInstruction;
typedef struct _GumBranchTarget GumBranchTarget;
typedef guint GumBackpatchType;
typedef struct _GumBackpatchCall GumBackpatchCall;
typedef struct _GumBackpatchRet GumBackpatchRet;
typedef struct _GumBackpatchJmp GumBackpatchJmp;
typedef struct _GumBackpatchInlineCache GumBackpatchInlineCache;
typedef struct _GumBackpatchExcludedCall GumBackpatchExcludedCall;
typedef struct _GumBackpatchJumpTarget GumBackpatchJumpTarget;
typedef struct _GumBackpatchCallTarget GumBackpatchCallTarget;
typedef guint GumInlineCacheFallback;

typedef guint GumVirtualizationRequirements;
typedef guint GumIteratorState;

#ifdef HAVE_LINUX
typedef struct _GumCheckElfSection GumCheckElfSection;
#endif

#ifdef HAVE_LINUX
typedef struct _Unwind_Exception _Unwind_Exception;
typedef struct _Unwind_Context _Unwind_Context;
struct dwarf_eh_bases;
#endif

enum
{
  PROP_0,
  PROP_IC_ENTRIES,
  PROP_ADJACENT_BLOCKS,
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

enum _GumExecCtxCell
{
  GUM_EXEC_CTX_CELL_FRAME,
  GUM_EXEC_CTX_CELL_SPILL,
  GUM_EXEC_CTX_CELL_USER_DATA_SAVE,
  GUM_EXEC_CTX_N_CELLS
};

enum _GumExecCtxState
{
  GUM_EXEC_CTX_ACTIVE,
  GUM_EXEC_CTX_UNFOLLOW_PENDING,
  GUM_EXEC_CTX_DESTROY_PENDING,
  GUM_EXEC_CTX_DEPARTED,
#ifdef GUM_HAVE_SEGMENT_BASE_CELLS
  GUM_EXEC_CTX_LEAVING,
#endif
};

enum _GumExecCtxPurpose
{
  GUM_EXEC_CTX_FOR_FOLLOW,
  GUM_EXEC_CTX_FOR_RUN_ON_THREAD
};

enum _GumExecCtxMode
{
  GUM_EXEC_CTX_NORMAL,
  GUM_EXEC_CTX_SINGLE_STEPPING_ON_CALL,
  GUM_EXEC_CTX_SINGLE_STEPPING_THROUGH_CALL
};

enum _GumPrologType
{
  GUM_PROLOG_NONE,
  GUM_PROLOG_IC,
  GUM_PROLOG_MINIMAL,
  GUM_PROLOG_FULL
};

enum _GumStackPolicy
{
  GUM_STACK_SWITCH,
  GUM_STACK_SWITCH_TO_LITERAL_FRAME
};

enum _GumCodeContext
{
  GUM_CODE_INTERRUPTIBLE,
  GUM_CODE_UNINTERRUPTIBLE
};

struct _GumGeneratorContext
{
  GumExecCtx * ctx;
  GumInstruction * instruction;
  GumX86Relocator * relocator;
  GumX86Writer * code_writer;
  GumX86Writer * slow_writer;
  gpointer continuation_real_address;
  gconstpointer activation_target;
  GumPrologType opened_prolog;
  GumX86Reg user_data_reg;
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

  gboolean is_indirect;
  uint8_t pfx_seg;
  x86_reg base;
  x86_reg index;
  guint8 scale;
};

enum _GumBackpatchType
{
  GUM_BACKPATCH_CALL,
  GUM_BACKPATCH_JMP,
  GUM_BACKPATCH_INLINE_CACHE,
  GUM_BACKPATCH_EXCLUDED_CALL,
  GUM_BACKPATCH_JUMP_TARGET,
  GUM_BACKPATCH_CALL_TARGET,
};

struct _GumBackpatchCall
{
  gsize code_offset;
  GumPrologType opened_prolog;
  gpointer ret_real_address;
  gsize ret_code_offset;
};

struct _GumBackpatchRet
{
  gsize code_offset;
};

struct _GumBackpatchJmp
{
  guint id;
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
    GumBackpatchRet ret;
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

enum _GumVirtualizationRequirements
{
  GUM_REQUIRE_NOTHING         = 0,

  GUM_REQUIRE_RELOCATION      = 1 << 0,
  GUM_REQUIRE_SINGLE_STEP     = 1 << 1
};

enum _GumIteratorState
{
  GUM_ITERATOR_OPEN,
  GUM_ITERATOR_CLOSED
};

#ifdef HAVE_LINUX

struct _GumCheckElfSection
{
  gchar name[PATH_MAX];
  GumBranchTarget * target;
  gboolean found;
};

#endif

enum _GumX86FixupForm
{
  GUM_X86_FIXUP_FORM_REL8 = GUM_CACHED_FIXUP_FORM_BACKEND_FIRST,
  GUM_X86_FIXUP_FORM_REL32,
};

typedef struct _GumHelperLiterals GumHelperLiterals;

struct _GumHelperLiterals
{
  guint8 * data;
  GumAddress pc;
  gsize size;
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
G_GNUC_INTERNAL void _gum_stalker_do_follow_me (GumStalker * self,
    GumStalkerTransformer * transformer, GumEventSink * sink,
    gpointer * ret_addr_ptr);
static void gum_stalker_unfollow_exec_ctx (GumStalker * self,
    GumExecCtx * ctx);
static gboolean gum_stalker_queue_behind_departing_exec_ctx (
    GumStalker * self, GumExecCtx * ctx);
static GumSuccession gum_stalker_try_queue_exec_ctx (GumStalker * self,
    GumExecCtx * ctx, GumExecCtx ** active);
static void gum_stalker_infect (GumThreadId thread_id,
    GumCpuContext * cpu_context, gpointer user_data);
static gpointer gum_exec_ctx_write_infect_thunk (GumExecCtx * ctx,
    gconstpointer syscall, gpointer code_address);
static void gum_exec_ctx_write_unattached_prolog (GumExecCtx * ctx,
    GumX86Writer * cw);
#ifdef GUM_HAVE_SEGMENT_BASE_CELLS
static void gum_exec_ctx_attach_or_leave (GumExecCtx * ctx);
static void gum_exec_ctx_leave (GumExecCtx * ctx);
#endif
#ifdef HAVE_WINDOWS
static gboolean gum_is_probably_in_system_call (const guint8 * pc);
static gboolean gum_exec_ctx_deploy_breakpoint (GumExecCtx * ctx,
    const GumCpuContext * cpu_context);
#endif
static void gum_stalker_disinfect (GumThreadId thread_id,
    GumCpuContext * cpu_context, gpointer user_data);
#ifdef HAVE_WINDOWS
static gboolean gum_exec_ctx_breakpoint_is_armed_for (GumExecCtx * ctx,
    GumNativeRegisterValue pc, GumNativeRegisterValue sp);
static GumExecCtx * gum_stalker_find_exec_ctx_stacked_on (GumStalker * self,
    GumExecCtx * ctx);
static gboolean gum_breakpoint_has_fired (const CONTEXT * tc);
#endif
static void gum_exec_ctx_request_departure (GumExecCtx * ctx);
static void gum_exec_ctx_hold_imminent_departure (GumThreadId thread_id,
    GumCpuContext * cpu_context, gpointer user_data);
static gboolean gum_is_next_to_system_call (const guint8 * pc);
static gboolean gum_is_system_call (const guint8 * code);
G_GNUC_INTERNAL void _gum_stalker_do_activate (GumStalker * self,
    gconstpointer target, gpointer * ret_addr_ptr);
G_GNUC_INTERNAL void _gum_stalker_do_deactivate (GumStalker * self,
    gpointer * ret_addr_ptr);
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
#ifndef HAVE_LINUX
static void gum_exec_ctx_write_run_restart (GumExecCtx * ctx,
    gconstpointer restart, gconstpointer body, GumX86Writer * cw);
static void gum_exec_ctx_rewind_run (GumExecCtx * ctx);
#endif
static void gum_run_hijack_init (GumRunHijack * hijack, GumExecCtx * ctx);
static void gum_run_hijack_release_holds (GumRunHijack * hijack);
static void gum_exec_ctx_hijack_for_run (GumThreadId thread_id,
    GumCpuContext * cpu_context, gpointer user_data);
static gboolean gum_run_hijack_is_busy (GumRunHijack * hijack,
    gconstpointer pc, gconstpointer sp);
static gboolean gum_is_within (gconstpointer base, gsize size,
    gconstpointer address);
#ifdef HAVE_LINUX
static gboolean gum_is_restarting_system_call (
    const GumCpuContext * cpu_context);
#endif
#ifndef GUM_HAVE_SEGMENT_BASE_CELLS
static void gum_exec_ctx_retire_run (GumExecCtx * ctx);
#endif

static GumExecCtx * gum_stalker_create_exec_ctx (GumStalker * self,
    GumThreadId thread_id, GumExecCtxPurpose purpose,
    GumStalkerTransformer * transformer, GumEventSink * sink);
static void gum_stalker_destroy_exec_ctx (GumStalker * self, GumExecCtx * ctx);
static void gum_stalker_destroy_unlinked_exec_ctx (GumStalker * self,
    GumExecCtx * ctx);
static void gum_stalker_await_run_holds (GumStalker * self, GumExecCtx * ctx);
static gboolean gum_stalker_attach_exec_ctx (GumExecCtx * ctx);
static void gum_stalker_detach_exec_ctx (void);
static GumExecCtx * gum_stalker_get_exec_ctx (void);
static GumExecCtx * gum_stalker_find_exec_ctx_by_thread_id (GumStalker * self,
    GumThreadId thread_id);
static GumExecCtx * gum_stalker_find_exec_ctx_by_stack_address (
    GumStalker * self, GumThreadId thread_id, gsize address);
static gint gum_compare_memory_ranges (gconstpointer a, gconstpointer b);
static gboolean gum_slab_list_enumerate (GumSlab * slab, GArray * holes,
    GumFoundRangeFunc func, gpointer user_data);
static gboolean gum_emit_code_range (GumAddress start, GumAddress end,
    GumFoundRangeFunc func, gpointer user_data);

static GumAddress gum_stalker_translate_unwind_pc (
    GumUnwindPcTranslator * translator, GumAddress code_address);
static gboolean gum_stalker_install_unwind_resume_context (
    GumUnwindPcTranslator * translator, gpointer unwind_context,
    GumAddress real_resume_ip);

static gboolean gum_stalker_should_slot_code (GumStalker * self,
    const GumCodeStoreKey * key);
static gpointer gum_stalker_obtain_departure_gate (GumStalker * self);
static gpointer gum_stalker_create_departure_gate (GumStalker * self);
static void gum_stalker_deinit_departure_gate (void);

static void gum_reset_store_writer (GumX86Writer * cw, GumCodeStore * store,
    GumDataSlab * pool, gpointer code);
static gboolean gum_code_store_uses_slots (GumCodeStore * store);
static GumAddress gum_take_pool_slot (GumX86Writer * cw, GumAddress value,
    gpointer user_data);
static gpointer gum_reserve_pool_data (GumCodeStore * store, gsize size);
static GumExecCtx * gum_exec_ctx_new (GumStalker * self, GumThreadId thread_id,
    GumStalkerTransformer * transformer, GumEventSink * sink);
static void gum_exec_ctx_write_departure_thunk (GumExecCtx * ctx);
static void gum_exec_ctx_free (GumExecCtx * ctx);
static void gum_exec_ctx_select_branch_targets (GumExecCtx * ctx);
static gboolean gum_exec_ctx_consults_switch_callback (GumExecCtx * ctx);
static void gum_exec_ctx_withhold_branch_targets (GumExecCtx * ctx);
static gboolean gum_exec_ctx_uses_branch_targets (GumExecCtx * ctx);
static void gum_exec_ctx_dispose (GumExecCtx * ctx);
static void gum_exec_ctx_complete_activation (GumExecCtx * ctx);
static gboolean gum_exec_ctx_maybe_unfollow (GumExecCtx * ctx,
    gpointer resume_at);
static void gum_exec_ctx_unfollow (GumExecCtx * ctx, gpointer resume_at);
static void gum_exec_ctx_retire (GumExecCtx * ctx, gpointer resume_at);
static GumExecCtx * gum_exec_ctx_close_succession (GumExecCtx * ctx);
static gpointer gum_exec_ctx_take_over (GumExecCtx * ctx,
    GumExecCtx * predecessor, gpointer real_address);
static void gum_exec_ctx_retire_unentered (GumExecCtx * ctx);
static void gum_exec_ctx_release_departure_hold (GumExecCtx * ctx);
static gboolean gum_exec_ctx_has_executed (GumExecCtx * ctx);
static gboolean gum_exec_ctx_is_excluding_call (GumExecCtx * ctx,
    gconstpointer target);
static gpointer gum_exec_ctx_enter_excluded_call (GumExecCtx * ctx,
    GumExecBlock * block, gpointer target, gpointer from_insn);
static GumIcEntry * gum_exec_ctx_obtain_excluded_call_entry (GumExecCtx * ctx,
    gpointer target);
static gpointer gum_exec_ctx_write_excluded_call_stub (GumExecCtx * ctx,
    gpointer target);
static void gum_exec_ctx_prepare_excluded_call_return (GumExecCtx * ctx,
    gconstpointer from_insn);
static void gum_exec_ctx_continue_excluded_call (GumExecCtx * ctx,
    gpointer * return_slot);
static gpointer gum_exec_ctx_obtain_excluded_call_return (GumExecCtx * ctx,
    gpointer real_address);
static gpointer gum_exec_ctx_write_excluded_call_return_stub (GumExecCtx * ctx,
    gpointer real_address);
static gpointer gum_exec_ctx_resolve_excluded_call_return (GumExecCtx * ctx,
    gconstpointer continuation);
static void gum_exec_ctx_return_from_excluded_call (GumExecCtx * ctx);
static gpointer gum_exec_ctx_switch_block (GumExecCtx * ctx,
    GumExecBlock * block, gpointer start_address, gpointer from_insn);
static gboolean gum_exec_ctx_query_link_target (GumExecCtx * ctx,
    GumExecBlock * from, GumExecBlock * block, gpointer from_insn,
    gpointer * target);
static void gum_exec_ctx_query_block_switch_callback (GumExecCtx * ctx,
    GumExecBlock * block, gpointer start_address, gpointer from_insn,
    gpointer * target);
static gboolean gum_exec_ctx_revive_block (GumExecCtx * ctx,
    GumExecBlock * block);

static GumExecBlock * gum_exec_ctx_obtain_block_for (GumExecCtx * ctx,
    gpointer real_address, gpointer * code_address);
static GumExecBlock * gum_exec_ctx_build_block (GumExecCtx * ctx,
    gpointer real_address);
static void gum_exec_ctx_recompile_block (GumExecCtx * ctx,
    GumExecBlock * block);
static void gum_exec_ctx_do_recompile_block (GumExecCtx * ctx,
    GumExecBlock * block);
static void gum_exec_ctx_rewrite_block (GumExecCtx * ctx,
    GumExecBlock * block);
static void gum_exec_ctx_write_scratch_slab (GumExecCtx * ctx,
    GumExecBlock * block, guint * input_size, guint * output_size,
    guint * slow_size);
static void gum_exec_ctx_compile_block (GumExecCtx * ctx, GumExecBlock * block,
    gconstpointer input_code, gpointer output_code, GumAddress output_pc,
    guint * input_size, guint * output_size, guint * slow_size);
static gconstpointer gum_exec_ctx_query_activation_target (GumExecCtx * ctx,
    GumExecBlock * block);
static void gum_exec_ctx_maybe_emit_compile_event (GumExecCtx * ctx,
    GumExecBlock * block);

static gboolean gum_stalker_iterator_is_out_of_space (
    GumStalkerIterator * self);

static void gum_stalker_invoke_callout (GumExecCtx * ctx,
    GumCalloutEntry * entry, GumCpuContext * cpu_context);

static void gum_exec_ctx_write_save_user_data_reg (GumExecCtx * ctx,
    GumX86Reg reg, GumX86Writer * cw);
static void gum_exec_ctx_write_restore_user_data_reg (GumExecCtx * ctx,
    GumX86Reg reg, GumX86Writer * cw);
static const GumThreadCellLayout * gum_thread_cell_layout (
    const GumExecCtxSlot * slot, GumExecCtxCell cell);

static void gum_exec_ctx_write_prolog (GumExecCtx * ctx, GumPrologType type,
    GumStackPolicy policy, GumX86Writer * cw);
static void gum_exec_ctx_write_epilog (GumExecCtx * ctx, GumPrologType type,
    GumStackPolicy policy, GumX86Writer * cw);
static void gum_exec_ctx_write_stack_switch (GumExecCtx * ctx,
    GumStackPolicy policy, GumX86Writer * cw);
static void gum_exec_ctx_write_stack_restore (GumStackPolicy policy,
    GumX86Writer * cw);
static void gum_exec_ctx_write_load_frame (GumExecCtx * ctx, GumX86Reg reg,
    GumX86Writer * cw);
static void gum_exec_ctx_write_load_current_ctx (GumExecCtx * ctx,
    GumX86Reg reg, GumX86Writer * cw);
static void gum_exec_ctx_write_load_ctx_from_frame (GumPrologType type,
    GumX86Reg reg, GumX86Writer * cw);
static void gum_exec_ctx_write_load_app_stack_from_frame (GumPrologType type,
    GumX86Reg reg, GumX86Writer * cw);
static void gum_exec_ctx_write_load_native_return_from_frame (
    GumPrologType type, GumX86Reg reg, GumX86Writer * cw);
static gsize gum_prolog_app_stack_offset (GumPrologType type);
static void gum_exec_ctx_write_push_real_return_address_in_frame (
    GumPrologType type, GumX86Reg frame_reg, GumX86Reg scratch_reg,
    GumAddress ret_address, GumX86Writer * cw);
static void gum_exec_ctx_write_spill (GumExecCtx * ctx, GumX86Reg reg,
    GumX86Writer * cw);
static void gum_exec_ctx_write_unspill (GumExecCtx * ctx, GumX86Reg reg,
    GumX86Writer * cw);
static void gum_exec_ctx_write_jmp_spilled (GumExecCtx * ctx,
    GumX86Writer * cw);
static void gum_exec_ctx_write_jmp_user_data_saved (GumExecCtx * ctx,
    GumX86Writer * cw);
static GumEmbeddedCells * gum_exec_ctx_get_embedded_cells (GumExecCtx * ctx,
    GumX86Writer * cw);
static void gum_exec_ctx_write_resume (GumExecCtx * ctx, GumPrologType type,
    GumStackPolicy policy, GumX86Writer * cw);
static void gum_write_relocated_insn (GumExecCtx * ctx, GumX86Relocator * rl);

static void gum_exec_ctx_write_minimal_prolog_helper (GumExecCtx * ctx,
    GumX86Writer * cw);
static void gum_exec_ctx_write_minimal_epilog_helper (GumExecCtx * ctx,
    GumX86Writer * cw);
static void gum_exec_ctx_write_full_prolog_helper (GumExecCtx * ctx,
    GumX86Writer * cw);
static void gum_exec_ctx_write_full_epilog_helper (GumExecCtx * ctx,
    GumX86Writer * cw);
static void gum_exec_ctx_write_prolog_helper (GumExecCtx * ctx,
    GumPrologType type, GumX86Writer * cw);
static void gum_exec_ctx_write_epilog_helper (GumExecCtx * ctx,
    GumPrologType type, GumX86Writer * cw);
static void gum_exec_ctx_write_invalidator (GumExecCtx * ctx,
    GumX86Writer * cw);
static void gum_exec_ctx_write_far_entry (GumExecCtx * ctx, GumX86Writer * cw);
static void gum_exec_ctx_write_excluded_call_continuation (GumExecCtx * ctx,
    GumX86Writer * cw);
static void gum_exec_ctx_write_excluded_call_helper (GumExecCtx * ctx,
    GumX86Writer * cw);

static void gum_exec_ctx_get_branch_target_address (GumExecCtx * ctx,
    const GumBranchTarget * target, GumGeneratorContext * gc,
    GumX86Writer * cw);
static void gum_exec_ctx_load_real_register_into (GumExecCtx * ctx,
    GumX86Reg target_register, GumX86Reg source_register,
    gpointer ip, GumGeneratorContext * gc, GumX86Writer * cw);
static void gum_exec_ctx_load_real_register_from_minimal_frame_into (
    GumExecCtx * ctx, GumX86Reg target_register, GumX86Reg source_register,
    gpointer ip, GumGeneratorContext * gc, GumX86Writer * cw);
static void gum_exec_ctx_load_real_register_from_full_frame_into (
    GumExecCtx * ctx, GumX86Reg target_register, GumX86Reg source_register,
    gpointer ip, GumGeneratorContext * gc, GumX86Writer * cw);
static void gum_exec_ctx_load_real_register_from_ic_frame_into (
    GumExecCtx * ctx, GumX86Reg target_register, GumX86Reg source_register,
    gpointer ip, GumGeneratorContext * gc, GumX86Writer * cw);

static void gum_append_code_references (GumMetalArray * references,
    GumMetalArray * log, guint start);
static void gum_cache_image_write_helpers (const GumCacheRecipe * recipe,
    GumCacheImageTemplates * templates);
static GumAddress gum_take_helper_literal (GumX86Writer * cw, GumAddress value,
    gpointer user_data);
static void gum_cache_image_write_trampoline (const GumCacheRecipe * recipe,
    GumCacheImageTemplates * templates);
static void gum_cache_image_write_far_link_stub (
    const GumCacheRecipe * recipe, GumCacheImageTemplates * templates);
static void gum_cache_image_write_late_link_stub (const GumCacheRecipe * recipe,
    GumCacheImageTemplates * templates);
static const GumThreadCellLayout * gum_recipe_cell_layout (
    const GumCacheRecipe * recipe, GumExecCtxCell cell);

static void gum_exec_block_backpatch_call (GumExecBlock * block,
    GumExecCtx * ctx, GumExecBlock * from, gpointer from_insn,
    gsize code_offset,
    GumPrologType opened_prolog, gpointer ret_real_address,
    gsize ret_code_offset);
static void gum_exec_block_backpatch_jmp (GumExecBlock * block,
    GumExecCtx * ctx, GumExecBlock * from, gpointer from_insn, guint id,
    gsize code_offset, GumPrologType opened_prolog);
static void gum_exec_block_backpatch_inline_cache (GumExecBlock * block,
    GumExecCtx * ctx, GumExecBlock * from, gpointer from_insn);
static void gum_exec_block_backpatch_call_inline_cache (GumExecBlock * block,
    GumExecCtx * ctx, GumExecBlock * from, gpointer from_insn);
static void gum_exec_block_backpatch_excluded_call (GumExecBlock * block,
    GumExecCtx * ctx, GumIcEntry * entry, gpointer from_insn);
static void gum_exec_block_backpatch_jump_target (GumExecBlock * block,
    GumExecCtx * ctx, GumExecBlock * from, gpointer from_insn);
static void gum_exec_block_backpatch_call_target (GumExecBlock * block,
    GumExecCtx * ctx, GumExecBlock * from, gpointer from_insn);
static void gum_exec_block_backpatch_branch_target (GumExecBlock * block,
    GumExecCtx * ctx, GumExecBlock * from, gpointer from_insn,
    GumIcEntry ** targets, GumBackpatchType type);

static GumVirtualizationRequirements gum_exec_block_virtualize_branch_insn (
    GumExecBlock * block, GumGeneratorContext * gc);
static GumVirtualizationRequirements
    gum_exec_block_virtualize_far_branch_insn (GumExecBlock * block,
    GumGeneratorContext * gc);
static void gum_exec_block_write_departure_check (GumExecBlock * block,
    GumExecCtxReplaceCurrentBlockFunc gate, GumGeneratorContext * gc);
static void gum_exec_block_write_departure (GumExecBlock * block,
    GumExecCtxReplaceCurrentBlockFunc gate, GumGeneratorContext * gc);
static gboolean gum_exec_block_is_direct_jmp_to_plt_got (GumExecBlock * block,
    GumGeneratorContext * gc, GumBranchTarget * target);
#ifdef HAVE_LINUX
static GArray * gum_exec_ctx_get_plt_got_ranges (void);
static void gum_exec_ctx_deinit_plt_got_ranges (void);
static gboolean gum_collect_plt_got_in_module (GumModule * module,
    gpointer user_data);
static gboolean gum_collect_if_plt_got_section (
    const GumSectionDetails * details, gpointer user_data);
#endif
static void gum_exec_block_handle_direct_jmp_to_plt_got (GumExecBlock * block,
    GumGeneratorContext * gc, GumBranchTarget * target);
static GumVirtualizationRequirements gum_exec_block_virtualize_ret_insn (
    GumExecBlock * block, GumGeneratorContext * gc);
static void gum_exec_block_write_adjust_depth (GumExecBlock * block,
    GumGeneratorContext * gc, gssize adj);
static GumVirtualizationRequirements gum_exec_block_virtualize_sysenter_insn (
    GumExecBlock * block, GumGeneratorContext * gc);
static void gum_exec_ctx_write_save_native_return (GumExecCtx * ctx,
    GumX86Reg base, gssize offset, GumX86Writer * cw);
static GumVirtualizationRequirements gum_exec_block_virtualize_syscall_insn (
    GumExecBlock * block, GumGeneratorContext * gc);
static GumVirtualizationRequirements gum_exec_block_virtualize_int_insn (
    GumExecBlock * block, GumGeneratorContext * gc);
#ifdef HAVE_LINUX
static GumVirtualizationRequirements gum_exec_block_virtualize_linux_syscall (
    GumExecBlock * block, GumGeneratorContext * gc);
static void gum_exec_block_write_syscall_departure_check (GumExecBlock * block,
    GumGeneratorContext * gc);
#endif
#ifdef GUM_HAVE_SEGMENT_BASE_CELLS
static void gum_exec_block_put_segment_base_guard (GumExecBlock * block,
    GumGeneratorContext * gc);
static gboolean gum_exec_ctx_guard_segment_base (GumExecCtx * ctx,
    gpointer syscall_address, GumCpuContext * cpu_context);
static gboolean gum_system_call_keeps_segment_base (gsize number,
    const gsize * args);
static gboolean gum_adopt_context_segment_base (gsize context_address);
static gboolean gum_instruction_loads_segment_base (const cs_insn * insn);
static GumVirtualizationRequirements
    gum_exec_block_virtualize_segment_base_load (GumExecBlock * block,
    GumGeneratorContext * gc);
#endif
#if defined (HAVE_LINUX) || defined (GUM_HAVE_SEGMENT_BASE_CELLS)
static void gum_exec_block_put_syscall_check (GumExecBlock * block,
    GumGeneratorContext * gc, const gsize * numbers, guint n_numbers,
    gconstpointer matched, gconstpointer unmatched);
#endif
#ifdef HAVE_LINUX
static void gum_exec_block_put_aligned_syscall (GumExecBlock * block,
    GumGeneratorContext * gc, const guint8 * syscall_insn,
    gsize syscall_size, gconstpointer child_resume_at);
static void gum_exec_block_put_page_padding (GumExecBlock * block,
    GumGeneratorContext * gc);
#endif
#if GLIB_SIZEOF_VOID_P == 4 && defined (HAVE_WINDOWS)
static GumVirtualizationRequirements
    gum_exec_block_virtualize_wow64_transition (GumExecBlock * block,
    GumGeneratorContext * gc, gpointer impl);
#endif

static void gum_exec_block_write_call_invoke_code (GumExecBlock * block,
    const GumBranchTarget * target, GumGeneratorContext * gc);
static void gum_exec_ctx_write_push_real_return_address (GumExecCtx * ctx,
    GumX86Writer * cw, GumAddress ret_real_address);
static void gum_exec_block_write_jmp_transfer_code (GumExecBlock * block,
    const GumBranchTarget * target, GumExecCtxReplaceCurrentBlockFunc func,
    GumGeneratorContext * gc, guint id, GumAddress jcc_address);
static void gum_exec_block_write_ret_transfer_code (GumExecBlock * block,
    GumGeneratorContext * gc);
static void gum_exec_block_write_chaining_return_code (GumExecBlock * block,
    GumGeneratorContext * gc, guint16 npop);
static void gum_exec_block_write_inline_cache_code (GumExecBlock * block,
    GumInlineCacheFallback fallback, GumGeneratorContext * gc,
    GumX86Writer * cw, GumX86Writer * cws);
static void gum_write_branch_target_lookup (guint index_bits,
    GumInlineCacheFallback fallback, gconstpointer hit, GumX86Writer * cw);
static void gum_exec_block_write_branch_target_backpatch (
    GumExecBlock * block, GumInlineCacheFallback fallback,
    GumGeneratorContext * gc, GumX86Writer * cw);
static void gum_exec_block_write_entry_gate_call (GumExecBlock * block,
    GumExecCtxReplaceCurrentBlockFunc gate, GumX86Reg start_address_reg,
    GumGeneratorContext * gc, GumX86Writer * cw);
static void gum_exec_block_write_resume (GumExecBlock * block,
    GumGeneratorContext * gc, GumX86Writer * cw);
static void gum_exec_block_backpatch_slab (GumExecBlock * block,
    GumExecCtx * ctx, gpointer target);
static void gum_exec_block_write_single_step_transfer_code (
    GumExecBlock * block, GumGeneratorContext * gc);
#ifdef GUM_HAVE_SYSENTER_VIRTUALIZATION
static void gum_exec_block_write_sysenter_continuation_code (
    GumExecBlock * block, GumGeneratorContext * gc);
#endif
static void gum_exec_block_write_native_return_continuation_code (
    GumExecBlock * block, GumExecCtxReplaceCurrentBlockFunc gate,
    GumGeneratorContext * gc);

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

static gboolean gum_instruction_touches_reg (GumGeneratorContext * gc,
    GumX86Reg reg);
static void gum_generator_context_release_user_data_reg (GumExecBlock * block,
    GumGeneratorContext * gc, GumX86Writer * cw);
static void gum_exec_block_open_prolog (GumExecBlock * block,
    GumPrologType type, GumGeneratorContext * gc, GumX86Writer * cw);
static void gum_exec_block_close_prolog (GumExecBlock * block,
    GumGeneratorContext * gc, GumX86Writer * cw);

static void gum_write_segment_prefix (uint8_t segment, GumX86Writer * cw);
static void gum_write_mov_reg_thread_ptr (GumX86Writer * cw, GumX86Reg reg,
    const GumThreadCellLayout * cell);
static void gum_write_mov_thread_ptr_reg (GumX86Writer * cw,
    const GumThreadCellLayout * cell, GumX86Reg reg);
static void gum_write_jmp_thread_ptr (GumX86Writer * cw,
    const GumThreadCellLayout * cell);
static void gum_write_thread_segment_prefix (const GumThreadCellLayout * cell,
    GumX86Writer * cw);
static x86_reg gum_thread_cell_segment (const GumThreadCellLayout * cell);
static guint32 gum_thread_cell_displacement (const GumThreadCellLayout * cell);
static GumAddress gum_write_jmp_field (GumX86Writer * cw, GumAddress target);
static void gum_write_jmp_rel32 (GumX86Writer * cw, GumAddress target);
static void gum_log_reference (GumX86Writer * cw, GumX86ReferenceKind kind,
    GumAddress field, guint size, GumAddress target);
static void gum_write_mov_reg_data_ptr (GumX86Writer * cw, GumX86Reg reg,
    GumAddress address);
static void gum_write_field_alignment (GumX86Writer * cw, guint field_offset);
static gboolean gum_compute_rel32 (gconstpointer from, gconstpointer target,
    gint32 * distance);
#if GLIB_SIZEOF_VOID_P == 8
static void gum_write_jmp_far (GumX86Writer * cw, GumAddress target);
static void gum_write_lea_xax_near_address (GumX86Writer * cw,
    GumAddress address);
#endif

static GumX86Reg gum_x86_meta_reg_from_real_reg (GumX86Reg reg);

#ifdef HAVE_WINDOWS
static gboolean gum_stalker_on_exception (GumExceptionDetails * details,
    gpointer user_data);
static GumExecCtx * gum_stalker_find_exec_ctx_by_breakpoint (
    GumStalker * self, GumThreadId thread_id, GumNativeRegisterValue pc,
    GumNativeRegisterValue sp);
static void gum_stalker_restore_debug_registers (GumStalker * self,
    CONTEXT * tc, GumExecCtx * ctx);
static GumExecCtx * gum_stalker_find_exec_ctx_first_armed_at (
    GumStalker * self, GumThreadId thread_id, GumNativeRegisterValue pc);
# if GLIB_SIZEOF_VOID_P == 8
static void gum_set_current_thread_debug_registers (const CONTEXT * tc);
# endif
static void gum_enable_hardware_breakpoint (GumNativeRegisterValue * dr7_reg,
    guint index);
# if GLIB_SIZEOF_VOID_P == 8
static gboolean gum_continue_ignores_debug_registers (void);
# else
static void gum_collect_export (GArray * impls, const WCHAR * module_name,
    const gchar * export_name);
static void gum_collect_export_by_handle (GArray * impls,
    HMODULE module_handle, const gchar * export_name);
static gpointer gum_find_system_call_above_us (GumStalker * stalker,
    gpointer * start_esp);
# endif
#endif

static gpointer gum_find_thread_exit_implementation (void);
#ifdef HAVE_DARWIN
static gboolean gum_store_thread_exit_match (GumAddress address, gsize size,
    gpointer user_data);
#endif

G_DEFINE_TYPE_WITH_CODE (GumStalker, gum_stalker, G_TYPE_OBJECT,
                         G_IMPLEMENT_INTERFACE (GUM_TYPE_UNWIND_PC_TRANSLATOR,
                             gum_stalker_unwind_translator_iface_init))

static GumIcEntry ** gum_no_branch_targets;
static gpointer gum_departure_gate;
static gpointer gum_cell_departure_gate;
static gsize gum_jump_reach = GUM_REL32_REACH;

static const GumExecHelperWriteFunc gum_helper_writers[GUM_STALKER_N_HELPERS] =
{
  gum_exec_ctx_write_minimal_prolog_helper,
  gum_exec_ctx_write_minimal_epilog_helper,
  gum_exec_ctx_write_full_prolog_helper,
  gum_exec_ctx_write_full_epilog_helper,
  gum_exec_ctx_write_invalidator,
  gum_exec_ctx_write_excluded_call_continuation,
  gum_exec_ctx_write_excluded_call_helper,
};

static gpointer _gum_thread_exit_impl;

#ifdef HAVE_LINUX
static const guint8 gum_int80_code[] = { 0xcd, 0x80 };
static const guint8 gum_syscall_code[] = { 0x0f, 0x05 };
# if GLIB_SIZEOF_VOID_P == 8
static const guint8 gum_xchg_xax_xcx_code[] = { 0x48, 0x91 };
# else
static const guint8 gum_xchg_xax_xcx_code[] = { 0x91 };
# endif
#endif
#ifdef GUM_HAVE_SYSENTER_VIRTUALIZATION
static const guint8 gum_sysenter_code[] = { 0x0f, 0x34 };
#endif
#if defined (GUM_HAVE_SYSENTER_VIRTUALIZATION) && defined (HAVE_LINUX)
static const guint8 gum_vdso_sysenter_restart_code[] = { 0xcd, 0x80 };
#endif
#ifdef HAVE_LINUX
static const gsize gum_clone_system_calls[] =
{
  __NR_clone,
  __NR_clone3,
  __NR_vfork,
};
#endif
#ifdef GUM_HAVE_SEGMENT_BASE_CELLS
static const gsize gum_segment_base_system_calls[] =
{
  SYS_syscall,
  SYS___syscall,
  SYS_sysarch,
  SYS_sigreturn,
  SYS_setcontext,
  SYS_swapcontext,
};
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
      2, 32, 2,
      G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY | G_PARAM_STATIC_STRINGS));

  g_object_class_install_property (object_class, PROP_ADJACENT_BLOCKS,
      g_param_spec_uint ("adjacent-blocks", "Adjacent Blocks",
      "Prefetch Adjacent Blocks", 0, 32, 0,
      G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY | G_PARAM_STATIC_STRINGS));

  _gum_thread_exit_impl = gum_find_thread_exit_implementation ();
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
  self->entry_reach = GUM_REL32_REACH;
  self->cache_image_span_size = GUM_REL32_REACH;
  self->cache_image_growth_limit = G_MAXSIZE;
  self->cache_load_mode = GUM_STALKER_CACHE_LOAD_AUTOMATIC;
  self->range_header_size = GUM_ALIGN_SIZE (
      GUM_EMBEDDED_CELLS_OFFSET + sizeof (GumEmbeddedCells),
      page_size);
  self->store_header_size = GUM_ALIGN_SIZE (sizeof (GumCodeStore), page_size);

  self->thunks_offset = self->ctx_header_size;
  self->code_slab_offset = self->store_header_size;
  self->pool_slab_offset =
      self->code_slab_offset + self->code_slab_size_initial;

  self->page_size = page_size;
  self->cpu_features = gum_query_cpu_features ();
#ifdef HAVE_WINDOWS
  /*
   * Skip the YMM upper-half save on Windows 7 32-bit (WoW64) processes.
   * The AVX2 save/restore corrupts the wow64 transition layer's per-thread
   * state when emitted from a JIT page on that OS, causing the next
   * syscall to fault. The lower 128 bits of YMM are still preserved by
   * fxsave, and the Windows x86 ABI does not preserve the upper halves
   * across calls.
   */
  if (_gum_windows_is_win7_wow64 ())
    self->cpu_features &= ~GUM_CPU_AVX2;
#endif
  if (gum_query_rwx_support () != GUM_RWX_NONE)
    self->code_write_mode = GUM_CODE_WRITE_IN_PLACE;
  else
    self->code_write_mode = GUM_CODE_WRITE_WHILE_THAWED;
  self->uses_thread_cells = _gum_stalker_exec_ctx_slot.has_layout;

  g_mutex_init (&self->mutex);
  self->contexts = NULL;

#ifdef HAVE_WINDOWS
  self->exceptor = gum_exceptor_obtain ();
  gum_exceptor_add (self->exceptor, gum_stalker_on_exception, self);

# if GLIB_SIZEOF_VOID_P == 8
  self->continue_ignores_debug_registers =
      gum_continue_ignores_debug_registers ();
# else
  {
    HMODULE ntmod, usermod;
    MODULEINFO mi;
    BOOL success G_GNUC_UNUSED;
    gboolean found_user32_code G_GNUC_UNUSED;
    guint8 * p;
    GArray * impls;

    ntmod = GetModuleHandleW (L"ntdll.dll");
    usermod = GetModuleHandleW (L"user32.dll");
    g_assert (ntmod != NULL && usermod != NULL);

    success = GetModuleInformation (GetCurrentProcess (), usermod,
        &mi, sizeof (mi));
    g_assert (success);
    self->user32_start = mi.lpBaseOfDll;
    self->user32_end = (guint8 *) mi.lpBaseOfDll + mi.SizeOfImage;

    found_user32_code = FALSE;
    for (p = self->user32_start; p < (guint8 *) self->user32_end;)
    {
      MEMORY_BASIC_INFORMATION mbi;

      success = VirtualQuery (p, &mbi, sizeof (mbi)) == sizeof (mbi);
      g_assert (success);

      if (mbi.Protect == PAGE_EXECUTE_READ ||
          mbi.Protect == PAGE_EXECUTE_READWRITE ||
          mbi.Protect == PAGE_EXECUTE_WRITECOPY)
      {
        self->user32_start = mbi.BaseAddress;
        self->user32_end = (guint8 *) mbi.BaseAddress + mbi.RegionSize;

        found_user32_code = TRUE;
      }

      p = (guint8 *) mbi.BaseAddress + mbi.RegionSize;
    }
    g_assert (found_user32_code);

    self->ki_user_callback_dispatcher_impl = GUM_FUNCPTR_TO_POINTER (
        GetProcAddress (ntmod, "KiUserCallbackDispatcher"));
    g_assert (self->ki_user_callback_dispatcher_impl != NULL);

    impls = g_array_sized_new (FALSE, FALSE, sizeof (gpointer), 5);
    self->wow_transition_impls = impls;
    gum_collect_export_by_handle (impls, ntmod, "Wow64Transition");
    gum_collect_export_by_handle (impls, usermod, "Wow64Transition");
    gum_collect_export (impls, L"kernel32.dll", "Wow64Transition");
    gum_collect_export (impls, L"kernelbase.dll", "Wow64Transition");
    gum_collect_export (impls, L"win32u.dll", "Wow64Transition");
  }
# endif
#endif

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

#ifdef HAVE_WINDOWS
  {
    GumExceptor * exceptor;

    exceptor = g_steal_pointer (&self->exceptor);
    if (exceptor != NULL)
    {
      gum_exceptor_remove (exceptor, gum_stalker_on_exception, self);

      g_object_unref (exceptor);
    }
  }
#endif

  G_OBJECT_CLASS (gum_stalker_parent_class)->dispose (object);
}

static void
gum_stalker_finalize (GObject * object)
{
  GumStalker * self = GUM_STALKER (object);

#if defined (HAVE_WINDOWS) && GLIB_SIZEOF_VOID_P == 4
  g_array_unref (self->wow_transition_impls);
#endif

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
    case PROP_ADJACENT_BLOCKS:
      g_value_set_uint (value, self->adj_blocks);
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
    case PROP_ADJACENT_BLOCKS:
      self->adj_blocks = g_value_get_uint (value);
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
        (g_atomic_int_get (&ctx->state) == GUM_EXEC_CTX_DEPARTED ||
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
  gint state = g_atomic_int_get (&ctx->state);

#ifdef GUM_HAVE_SEGMENT_BASE_CELLS
  if (state == GUM_EXEC_CTX_LEAVING)
    return TRUE;
#endif

  return state == GUM_EXEC_CTX_DESTROY_PENDING &&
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
  const guint8 * pc = GSIZE_TO_POINTER (GUM_CPU_CONTEXT_XIP (cpu_context));
  const guint8 * sp = GSIZE_TO_POINTER (GUM_CPU_CONTEXT_XSP (cpu_context));
  const guint8 * thunks = ctx->thunks;

  return (pc >= thunks && pc < thunks + ctx->stalker->thunks_size) ||
      (sp >= (guint8 *) ctx->stack_base && sp < (guint8 *) ctx->stack_top);
}

#ifdef _MSC_VER

#define RETURN_ADDRESS_POINTER_FROM_FIRST_ARGUMENT(arg)   \
    ((gpointer *) ((volatile guint8 *) &arg - sizeof (gpointer)))

GUM_NOINLINE void
gum_stalker_follow_me (GumStalker * self,
                       GumStalkerTransformer * transformer,
                       GumEventSink * sink)
{
  gpointer * ret_addr_ptr;

  ret_addr_ptr = RETURN_ADDRESS_POINTER_FROM_FIRST_ARGUMENT (self);

  _gum_stalker_do_follow_me (self, transformer, sink, ret_addr_ptr);
}

#endif

void
_gum_stalker_do_follow_me (GumStalker * self,
                           GumStalkerTransformer * transformer,
                           GumEventSink * sink,
                           gpointer * ret_addr_ptr)
{
  GumExecCtx * ctx;
  gpointer code_address;

  ctx = gum_stalker_create_exec_ctx (self, gum_process_get_current_thread_id (),
      GUM_EXEC_CTX_FOR_FOLLOW, transformer, sink);
  if (!gum_stalker_attach_exec_ctx (ctx))
  {
    gum_stalker_destroy_exec_ctx (self, ctx);
    return;
  }

  ctx->current_block = gum_exec_ctx_obtain_block_for (ctx, *ret_addr_ptr,
      &code_address);

  if (gum_exec_ctx_maybe_unfollow (ctx, *ret_addr_ptr))
  {
    gum_stalker_destroy_exec_ctx (self, ctx);
    return;
  }

  gum_event_sink_start (ctx->sink);
  ctx->sink_started = TRUE;

  *ret_addr_ptr = code_address;
}

GUM_NOINLINE void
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
    gint state;

    if (candidate == ctx || candidate->thread_id != ctx->thread_id)
      continue;

    state = g_atomic_int_get (&candidate->state);
    if (state == GUM_EXEC_CTX_DEPARTED)
      continue;
#ifdef GUM_HAVE_SEGMENT_BASE_CELLS
    if (state == GUM_EXEC_CTX_LEAVING)
      continue;
#endif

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
  GumInfectContext * infect_context = (GumInfectContext *) user_data;
  GumStalker * self = infect_context->stalker;
  GumExecCtx * ctx;
  guint8 * pc;
  const guint max_syscall_size = 2;
  GumPageProtection prot;
  gpointer code_address;
  gconstpointer syscall;

  ctx = g_steal_pointer (&infect_context->exec_ctx);

  pc = GSIZE_TO_POINTER (GUM_CPU_CONTEXT_XIP (cpu_context));

  ctx->current_block = gum_exec_ctx_obtain_block_for (ctx, pc, &code_address);

  if (gum_exec_ctx_maybe_unfollow (ctx, NULL))
  {
    infect_context->exec_ctx = ctx;
    return;
  }

  /*
   * In case the thread is blocked in a system call that the kernel restarts
   * by moving PC back after we have redirected it, we bring along the syscall
   * instruction so the call is restarted before we enter the infect body.
   */
  if (GPOINTER_TO_SIZE (pc) % self->page_size >= max_syscall_size ||
      (gum_memory_query_protection (pc - max_syscall_size, &prot) &&
       (prot & GUM_PAGE_READ) != 0))
  {
    syscall = pc - max_syscall_size;
  }
  else
  {
    syscall = NULL;
  }

  gum_exec_ctx_write_infect_thunk (ctx, syscall, code_address);

  gum_event_sink_start (ctx->sink);
  ctx->sink_started = TRUE;

#ifdef HAVE_WINDOWS
  if (gum_is_probably_in_system_call (pc))
  {
    if (!gum_exec_ctx_deploy_breakpoint (ctx, cpu_context))
      infect_context->exec_ctx = ctx;

    return;
  }
#endif

  GUM_CPU_CONTEXT_XIP (cpu_context) = ctx->infect_body;
}

static gpointer
gum_exec_ctx_write_infect_thunk (GumExecCtx * ctx,
                                 gconstpointer syscall,
                                 gpointer code_address)
{
  GumStalker * stalker = ctx->stalker;
  GumX86Writer * cw;
  gpointer body;

  gum_spinlock_acquire (&ctx->store->code_lock);

  _gum_stalker_thaw (stalker, ctx->thunks, stalker->thunks_size);
  cw = &ctx->store->writers.code_writer;
  gum_x86_writer_reset (cw, ctx->infect_thunk);

  if (syscall != NULL)
    gum_x86_writer_put_bytes (cw, syscall, 2);

  body = gum_x86_writer_cur (cw);
  ctx->infect_body = GUM_ADDRESS (body);
#ifdef GUM_HAVE_SEGMENT_BASE_CELLS
  ctx->thunk_target = code_address;
  gum_exec_ctx_write_unattached_prolog (ctx, cw);
  gum_x86_writer_put_call_address_with_aligned_arguments (cw, GUM_CALL_CAPI,
      GUM_ADDRESS (gum_exec_ctx_attach_or_leave), 1,
      GUM_ARG_ADDRESS, GUM_ADDRESS (ctx));
  gum_exec_ctx_write_epilog (ctx, GUM_PROLOG_MINIMAL,
      GUM_STACK_SWITCH_TO_LITERAL_FRAME, cw);

  gum_x86_writer_put_jmp_near_ptr (cw, GUM_ADDRESS (&ctx->thunk_target));
#else
  gum_exec_ctx_write_prolog (ctx, GUM_PROLOG_MINIMAL,
      GUM_STACK_SWITCH_TO_LITERAL_FRAME, cw);
  gum_x86_writer_put_call_address_with_aligned_arguments (cw, GUM_CALL_CAPI,
      GUM_ADDRESS (gum_stalker_attach_exec_ctx), 1,
      GUM_ARG_ADDRESS, GUM_ADDRESS (ctx));
  gum_exec_ctx_write_epilog (ctx, GUM_PROLOG_MINIMAL,
      GUM_STACK_SWITCH_TO_LITERAL_FRAME, cw);

  gum_x86_writer_put_jmp_address (cw, GUM_ADDRESS (code_address));
#endif

  gum_x86_writer_flush (cw);
  _gum_stalker_freeze (stalker, cw->base, gum_x86_writer_offset (cw));

  _gum_code_store_unlock (ctx->store);

  return body;
}

static void
gum_exec_ctx_write_unattached_prolog (GumExecCtx * ctx,
                                      GumX86Writer * cw)
{
  const GumAddress spill = GUM_ADDRESS (&ctx->thunk_cells.spill);

  if (!gum_x86_writer_put_mov_near_ptr_reg (cw, spill, GUM_X86_XAX))
    g_assert_not_reached ();
  gum_x86_writer_put_mov_reg_address (cw, GUM_X86_XAX,
      GUM_ADDRESS (ctx->frame));
  gum_x86_writer_put_mov_reg_ptr_reg (cw, GUM_X86_XAX, GUM_X86_XSP);
  gum_x86_writer_put_mov_reg_reg (cw, GUM_X86_XSP, GUM_X86_XAX);
  if (!gum_x86_writer_put_mov_reg_near_ptr (cw, GUM_X86_XAX, spill))
    g_assert_not_reached ();

  gum_x86_writer_put_call_address (cw,
      GUM_ADDRESS (ctx->store->helpers[GUM_HELPER_PROLOG_MINIMAL]));
}

#ifdef GUM_HAVE_SEGMENT_BASE_CELLS

static void
gum_exec_ctx_attach_or_leave (GumExecCtx * ctx)
{
  if (gum_stalker_attach_exec_ctx (ctx))
    return;

  ctx->thunk_target = ctx->current_block->real_start;
  gum_exec_ctx_leave (ctx);
}

static void
gum_exec_ctx_leave (GumExecCtx * ctx)
{
  g_atomic_int_set (&ctx->state, GUM_EXEC_CTX_LEAVING);
}

#endif

#ifdef HAVE_WINDOWS

static gboolean
gum_is_probably_in_system_call (const guint8 * pc)
{
# if GLIB_SIZEOF_VOID_P == 8
  return pc[0] == 0xc3 && pc[-2] == 0x0f && pc[-1] == 0x05;
# else
  return ((pc[0] == 0xc2 || pc[0] == 0xc3) &&
          pc[-2] == 0xff && (pc[-1] & 0xf8) == 0xd0) ||
      _gum_windows_follows_wow64_transition_call (pc);
# endif
}

static gboolean
gum_exec_ctx_deploy_breakpoint (GumExecCtx * ctx,
                                const GumCpuContext * cpu_context)
{
  gboolean deployed = FALSE;
  HANDLE thread;

  thread = OpenThread (THREAD_QUERY_INFORMATION | THREAD_GET_CONTEXT |
      THREAD_SET_CONTEXT, FALSE, ctx->thread_id);
  if (thread != NULL)
  {
#ifdef _MSC_VER
    __declspec (align (64))
#endif
        CONTEXT tc
#ifndef _MSC_VER
          __attribute__ ((aligned (64)))
#endif
          = { 0, };

    tc.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (GetThreadContext (thread, &tc))
    {
      ctx->previous_dr0 = tc.Dr0;
      ctx->previous_dr7 = tc.Dr7;

      tc.Dr0 = GUM_CPU_CONTEXT_XIP (cpu_context);
      tc.Dr6 = 0;
      tc.Dr7 = 0x00000700;
      gum_enable_hardware_breakpoint (&tc.Dr7, 0);

      if (SetThreadContext (thread, &tc))
      {
        ctx->previous_pc = GUM_CPU_CONTEXT_XIP (cpu_context);
        ctx->previous_sp = GUM_CPU_CONTEXT_XSP (cpu_context);
        deployed = TRUE;
      }
    }

    CloseHandle (thread);
  }

  return deployed;
}

#endif

static void
gum_stalker_disinfect (GumThreadId thread_id,
                       GumCpuContext * cpu_context,
                       gpointer user_data)
{
  GumDisinfectContext * disinfect_context = user_data;
  GumExecCtx * ctx = disinfect_context->exec_ctx;
  gboolean infection_not_active_yet;

#ifdef HAVE_WINDOWS
  infection_not_active_yet = gum_exec_ctx_breakpoint_is_armed_for (ctx,
      GUM_CPU_CONTEXT_XIP (cpu_context), GUM_CPU_CONTEXT_XSP (cpu_context));
  if (infection_not_active_yet)
  {
    GumExecCtx * stacked;
    HANDLE thread;

    stacked = gum_stalker_find_exec_ctx_stacked_on (ctx->stalker, ctx);
    if (stacked != NULL)
    {
      stacked->previous_dr0 = ctx->previous_dr0;
      stacked->previous_dr7 = ctx->previous_dr7;

      ctx->previous_pc = 0;
      ctx->previous_sp = 0;

      disinfect_context->success = TRUE;

      return;
    }

    thread = OpenThread (THREAD_QUERY_INFORMATION | THREAD_GET_CONTEXT |
        THREAD_SET_CONTEXT, FALSE, thread_id);
    if (thread != NULL)
    {
#ifdef _MSC_VER
      __declspec (align (64))
#endif
          CONTEXT tc
#ifndef _MSC_VER
            __attribute__ ((aligned (64)))
#endif
            = { 0, };

      tc.ContextFlags = CONTEXT_DEBUG_REGISTERS;
      if (GetThreadContext (thread, &tc) && !gum_breakpoint_has_fired (&tc))
      {
        tc.Dr0 = ctx->previous_dr0;
        tc.Dr7 = ctx->previous_dr7;

        ctx->previous_pc = 0;
        ctx->previous_sp = 0;

        disinfect_context->success = SetThreadContext (thread, &tc);
      }

      CloseHandle (thread);
    }
  }
#else
  infection_not_active_yet =
      GUM_CPU_CONTEXT_XIP (cpu_context) == ctx->infect_body;
  if (infection_not_active_yet)
  {
    GUM_CPU_CONTEXT_XIP (cpu_context) =
        GPOINTER_TO_SIZE (ctx->current_block->real_start);

    disinfect_context->success = TRUE;
  }
#endif
}

#ifdef HAVE_WINDOWS

static gboolean
gum_exec_ctx_breakpoint_is_armed_for (GumExecCtx * ctx,
                                      GumNativeRegisterValue pc,
                                      GumNativeRegisterValue sp)
{
  return ctx->previous_pc == pc && ctx->previous_sp == sp;
}

static GumExecCtx *
gum_stalker_find_exec_ctx_stacked_on (GumStalker * self,
                                      GumExecCtx * ctx)
{
  GumExecCtx * stacked = NULL;
  GSList * cur;

  GUM_STALKER_LOCK (self);

  for (cur = self->contexts; cur->data != ctx; cur = cur->next)
  {
    GumExecCtx * candidate = cur->data;

    if (candidate->thread_id == ctx->thread_id &&
        gum_exec_ctx_breakpoint_is_armed_for (candidate, ctx->previous_pc,
            ctx->previous_sp))
    {
      stacked = candidate;
    }
  }

  GUM_STALKER_UNLOCK (self);

  return stacked;
}

static gboolean
gum_breakpoint_has_fired (const CONTEXT * tc)
{
  return (tc->Dr6 & 1) != 0;
}

#endif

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
  const guint8 * pc;

  pc = GSIZE_TO_POINTER (GUM_CPU_CONTEXT_XIP (cpu_context));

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
gum_is_next_to_system_call (const guint8 * pc)
{
  return gum_is_system_call (pc - 2) || gum_is_system_call (pc);
}

static gboolean
gum_is_system_call (const guint8 * code)
{
  switch ((code[0] << 8) | code[1])
  {
    case 0x0f05:
    case 0x0f34:
    case 0xcd80:
    case 0xcd2e:
      return TRUE;
    default:
      return FALSE;
  }
}

#ifdef _MSC_VER

GUM_NOINLINE void
gum_stalker_activate (GumStalker * self,
                      gconstpointer target)
{
  gpointer * ret_addr_ptr;

  ret_addr_ptr = RETURN_ADDRESS_POINTER_FROM_FIRST_ARGUMENT (self);

  _gum_stalker_do_activate (self, target, ret_addr_ptr);
}

GUM_NOINLINE void
gum_stalker_deactivate (GumStalker * self)
{
  gpointer * ret_addr_ptr;

  ret_addr_ptr = RETURN_ADDRESS_POINTER_FROM_FIRST_ARGUMENT (self);

  _gum_stalker_do_deactivate (self, ret_addr_ptr);
}

#endif

void
_gum_stalker_do_activate (GumStalker * self,
                          gconstpointer target,
                          gpointer * ret_addr_ptr)
{
  guint8 * ret_addr = *ret_addr_ptr;
  GumExecCtx * ctx;

  ctx = gum_stalker_get_exec_ctx ();
  if (ctx == NULL)
    return;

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
      g_atomic_int_set (&ctx->state, GUM_EXEC_CTX_DEPARTED);
      return;
    }

    *ret_addr_ptr = code_address;
  }
}

void
_gum_stalker_do_deactivate (GumStalker * self,
                            gpointer * ret_addr_ptr)
{
  GumExecCtx * ctx;

  ctx = gum_stalker_get_exec_ctx ();
  if (ctx == NULL)
    return;

  ctx->unfollow_called_while_still_following = TRUE;
  gum_exec_ctx_complete_activation (ctx);

  if (_gum_code_store_contains (ctx->store, *ret_addr_ptr))
  {
    ctx->pending_calls--;

    *ret_addr_ptr = gum_exec_ctx_resolve_excluded_call_return (ctx,
        *ret_addr_ptr);
  }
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

    gum_exec_ctx_prepare_excluded_call_return (ctx, from_insn);
    gum_exec_block_backpatch_excluded_call (block_from, ctx,
        gum_exec_ctx_obtain_excluded_call_entry (ctx, backpatch->to),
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
          call->code_offset, call->opened_prolog, call->ret_real_address,
          call->ret_code_offset);
      break;
    }
    case GUM_BACKPATCH_JMP:
    {
      const GumBackpatchJmp * jmp = &backpatch->jmp;
      gum_exec_block_backpatch_jmp (block_to, ctx, block_from, from_insn,
          jmp->id, jmp->code_offset, jmp->opened_prolog);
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
  GumX86Writer cw;
  gconstpointer body;

  _gum_stalker_thaw (stalker, ctx->thunks, stalker->thunks_size);
  gum_x86_writer_init (&cw, ctx->infect_thunk);
  body = cw.code + 1;

#ifdef HAVE_LINUX
  /*
   * In case the thread is in a Linux system call we prefix with a couple of
   * NOPs so that when we restart, we don't re-attempt the syscall. We will
   * drop ourselves back to the syscall once we are done.
   */
  gum_x86_writer_put_nop_padding (&cw, MAX (sizeof (gum_int80_code),
      sizeof (gum_syscall_code)));
#else
  gum_exec_ctx_write_run_restart (ctx, cw.code + 2, body, &cw);
#endif

  ctx->infect_body = GUM_ADDRESS (gum_x86_writer_cur (&cw));
  gum_exec_ctx_write_unattached_prolog (ctx, &cw);

  gum_x86_writer_put_label (&cw, body);
  gum_x86_writer_put_call_address_with_aligned_arguments (&cw, GUM_CALL_CAPI,
      GUM_ADDRESS (func), 2,
      GUM_ARG_ADDRESS, GUM_ADDRESS (&ctx->interrupted_context),
      GUM_ARG_ADDRESS, GUM_ADDRESS (data));
  gum_x86_writer_put_call_address_with_aligned_arguments (&cw, GUM_CALL_CAPI,
#ifdef GUM_HAVE_SEGMENT_BASE_CELLS
      GUM_ADDRESS (gum_exec_ctx_leave), 1,
#else
      GUM_ADDRESS (gum_exec_ctx_retire_run), 1,
#endif
      GUM_ARG_ADDRESS, GUM_ADDRESS (ctx));
  gum_exec_ctx_write_epilog (ctx, GUM_PROLOG_MINIMAL,
      GUM_STACK_SWITCH_TO_LITERAL_FRAME, &cw);

  gum_x86_writer_put_jmp_near_ptr (&cw, GUM_ADDRESS (&ctx->departure_target));

  gum_x86_writer_flush (&cw);
  _gum_stalker_freeze (stalker, cw.base, gum_x86_writer_offset (&cw));
  gum_x86_writer_clear (&cw);
}

#ifndef HAVE_LINUX

static void
gum_exec_ctx_write_run_restart (GumExecCtx * ctx,
                                gconstpointer restart,
                                gconstpointer body,
                                GumX86Writer * cw)
{
  gum_x86_writer_put_label (cw, restart);
  gum_exec_ctx_write_unattached_prolog (ctx, cw);
  gum_x86_writer_put_call_address_with_aligned_arguments (cw, GUM_CALL_CAPI,
      GUM_ADDRESS (gum_exec_ctx_rewind_run), 1,
      GUM_ARG_ADDRESS, GUM_ADDRESS (ctx));
  gum_x86_writer_put_jmp_near_label (cw, body);

  gum_x86_writer_put_jmp_short_label (cw, restart);
}

static void
gum_exec_ctx_rewind_run (GumExecCtx * ctx)
{
  ctx->departure_target =
      (guint8 *) ctx->departure_target - GUM_SYSTEM_CALL_RESTART_SIZE;
}

#endif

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
  guint8 * pc;

  pc = GSIZE_TO_POINTER (GUM_CPU_CONTEXT_XIP (cpu_context));

  if (gum_run_hijack_is_busy (hijack, pc,
      GSIZE_TO_POINTER (GUM_CPU_CONTEXT_XSP (cpu_context))))
    return;

  hijack->outcome = GUM_RUN_HIJACKED;

  ctx->interrupted_context = *cpu_context;
#ifdef HAVE_LINUX
  ctx->departure_target = gum_is_restarting_system_call (cpu_context)
      ? pc - GUM_SYSTEM_CALL_RESTART_SIZE
      : pc;
#else
  ctx->departure_target = pc;
#endif

#if defined (HAVE_WINDOWS) && GLIB_SIZEOF_VOID_P == 4
  if (gum_is_probably_in_system_call (pc) &&
      gum_exec_ctx_deploy_breakpoint (ctx, cpu_context))
  {
    return;
  }
#endif

  GUM_CPU_CONTEXT_XIP (cpu_context) = ctx->infect_body;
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

#ifdef HAVE_LINUX

static gboolean
gum_is_restarting_system_call (const GumCpuContext * cpu_context)
{
  switch ((gssize) GUM_CPU_CONTEXT_XAX (cpu_context))
  {
    case -GUM_ERESTARTSYS:
    case -GUM_ERESTARTNOINTR:
    case -GUM_ERESTARTNOHAND:
    case -GUM_ERESTART_RESTARTBLOCK:
      return TRUE;
    default:
      return FALSE;
  }
}

#endif

#ifndef GUM_HAVE_SEGMENT_BASE_CELLS

static void
gum_exec_ctx_retire_run (GumExecCtx * ctx)
{
  gum_exec_ctx_retire (ctx, ctx->departure_target);
}

#endif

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
  gpointer current_frame;

  gum_stalker_await_run_holds (self, ctx);

  gum_exec_ctx_release_departure_hold (ctx);

  current_frame = _gum_exec_ctx_slot_get_value (&_gum_stalker_exec_ctx_slot,
      GUM_EXEC_CTX_CELL_FRAME);
  if (current_frame == ctx->frame)
    gum_stalker_detach_exec_ctx ();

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

static gboolean
gum_stalker_attach_exec_ctx (GumExecCtx * ctx)
{
#ifdef GUM_HAVE_SEGMENT_BASE_CELLS
  if (!_gum_exec_ctx_slot_attach (&_gum_stalker_exec_ctx_slot))
    return FALSE;
#endif

  _gum_exec_ctx_slot_set_value (&_gum_stalker_exec_ctx_slot,
      GUM_EXEC_CTX_CELL_FRAME, ctx->frame);

  return TRUE;
}

static void
gum_stalker_detach_exec_ctx (void)
{
  _gum_exec_ctx_slot_set_value (&_gum_stalker_exec_ctx_slot,
      GUM_EXEC_CTX_CELL_FRAME, NULL);
}

static GumExecCtx *
gum_stalker_get_exec_ctx (void)
{
  gpointer * frame;

  frame = _gum_exec_ctx_slot_get_value (&_gum_stalker_exec_ctx_slot,
      GUM_EXEC_CTX_CELL_FRAME);
  if (frame == NULL)
    return NULL;

  return frame[1];
}

#if defined (HAVE_GLIBC) || \
    (defined (HAVE_FREEBSD) && !defined (HAVE_PROSPERO))
const guint8 *
_gum_stalker_get_thread_pointer (void)
{
  const guint8 * thread_pointer;

# if GLIB_SIZEOF_VOID_P == 8
  asm ("movq %%fs:0, %0" : "=r" (thread_pointer));
# else
  asm ("movl %%gs:0, %0" : "=r" (thread_pointer));
# endif

  return thread_pointer;
}
#endif

#if defined (GUM_HAVE_THREAD_AGNOSTIC_CODE) && defined (G_OS_NONE)
const gchar *
_gum_stalker_explain_unusable_thread_cell (const GumThreadCellLayout * layout)
{
  const gint64 offset =
      (gint64) layout->thread_pointer_bias + layout->value_offset;
  guint64 address;

  if (_gum_thread_exit_impl == NULL)
  {
    return "no thread exit routine was provided through "
        "gum_barebone_query_thread_exit_routine()";
  }

  switch (layout->anchor)
  {
    case GUM_BAREBONE_THREAD_ANCHOR_X86_FS:
    case GUM_BAREBONE_THREAD_ANCHOR_X86_GS:
      if (layout->anchor_clear_bits != 0)
      {
        return "x86 cannot clear bits from a segment base, as the code "
            "never reads it";
      }
      break;
    case GUM_BAREBONE_THREAD_ANCHOR_ADDRESS:
      address = (layout->anchor_value & ~layout->anchor_clear_bits) +
          (guint64) offset;
# if GLIB_SIZEOF_VOID_P == 8
      if ((gint64) address != (gint32) address)
      {
        return "the thread words are not within the lowest or the highest "
            "2 GiB, which x86_64 code cannot address without a register";
      }
# else
      if (address > G_MAXUINT32)
        return "the thread words are beyond 4 GiB";
# endif
      break;
    default:
      return "x86 can only find the thread words through FS, GS or a fixed "
          "address";
  }

  if (layout->n_hops != 0)
  {
    return "x86 can only find the thread words without hops, as FS, GS or a "
        "fixed address must lead straight to them";
  }

  return NULL;
}
#elif defined (GUM_HAVE_THREAD_AGNOSTIC_CODE)
gboolean
_gum_stalker_can_use_thread_cell (const GumThreadCellLayout * layout)
{
  gint64 offset = (gint64) layout->thread_pointer_bias + layout->value_offset;

  return _gum_thread_exit_impl != NULL &&
      offset >= G_MININT32 && offset <= G_MAXINT32;
}
#endif

gpointer
_gum_stalker_toggle_thread_cell_mask (gpointer value)
{
#if GLIB_SIZEOF_VOID_P == 8
  return GSIZE_TO_POINTER (GUINT64_SWAP_LE_BE (GPOINTER_TO_SIZE (value)));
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
  *suspended_sp = *ctx->frame;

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
                             GumFoundRangeFunc func,
                             gpointer user_data)
{
  GumCodeStore * store;
  GArray * snapshots;
  GumExecBlock * block;

  store = gum_stalker_find_exec_ctx_by_thread_id (self, thread_id)->store;

  gum_spinlock_acquire (&store->code_lock);

  snapshots = g_array_new (FALSE, FALSE, sizeof (GumMemoryRange));
  for (block = store->block_list; block != NULL; block = block->next)
  {
    GumMemoryRange snapshot;

    snapshot.base_address =
        GUM_ADDRESS (_gum_exec_block_get_snapshot_start (block));
    snapshot.size = block->capacity - block->code_size;
    g_array_append_val (snapshots, snapshot);
  }
  g_array_sort (snapshots, gum_compare_memory_ranges);

  if (gum_slab_list_enumerate (&store->code_slab->slab, snapshots, func,
      user_data))
  {
    g_array_set_size (snapshots, 0);
    gum_slab_list_enumerate (&store->slow_slab->slab, snapshots, func,
        user_data);
  }

  g_array_free (snapshots, TRUE);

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

void
_gum_stalker_set_code_range_size (GumStalker * self,
                                  gsize size)
{
  self->shared_code_range_size = size;
  self->private_code_range_size = size;
}

void
_gum_stalker_set_jump_reach (gsize reach)
{
  gum_jump_reach = reach;
}

void
_gum_stalker_set_entry_reach (GumStalker * self,
                              gsize reach)
{
  self->entry_reach = reach;
}

void
_gum_stalker_force_embedded_cells (GumStalker * self)
{
  self->uses_thread_cells = FALSE;
}

void
_gum_stalker_force_slotted_code (GumStalker * self)
{
  self->forces_slotted_code = TRUE;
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

guint
_gum_stalker_get_entry_gate_visits (GumStalker * self)
{
  return g_atomic_int_get (&self->entry_gate_visits);
}

guint
_gum_stalker_get_current_entry_gate_visits (void)
{
  return gum_stalker_get_exec_ctx ()->entry_gate_visits;
}

guint
_gum_stalker_get_current_branch_target_index_bits (void)
{
  return gum_stalker_get_exec_ctx ()->store->branch_target_index_bits;
}

void
_gum_stalker_enumerate_current_cache_spans (GumFoundStalkerCacheSpanFunc func,
                                            gpointer user_data)
{
  _gum_code_store_enumerate_image_spans (gum_stalker_get_exec_ctx ()->store,
      func, user_data);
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
_gum_stalker_acquire_code_lock (GumStalker * self,
                                GumThreadId thread_id)
{
  gum_spinlock_acquire (
      &gum_stalker_find_exec_ctx_by_thread_id (self, thread_id)->store
          ->code_lock);
}

void
_gum_stalker_release_code_lock (GumStalker * self,
                                GumThreadId thread_id)
{
  _gum_code_store_unlock (
      gum_stalker_find_exec_ctx_by_thread_id (self, thread_id)->store);
}

gboolean
_gum_stalker_generated_code_is_thread_agnostic (void)
{
  return _gum_stalker_exec_ctx_slot.has_layout;
}

gboolean
_gum_stalker_can_cache_generated_code (GError ** error)
{
#if GLIB_SIZEOF_VOID_P == 8 && defined (G_OS_NONE)
  return _gum_exec_ctx_slot_check_layout (&_gum_stalker_exec_ctx_slot, error);
#elif GLIB_SIZEOF_VOID_P == 8
  return TRUE;
#else
  g_set_error (error, GUM_ERROR, GUM_ERROR_NOT_SUPPORTED,
      "Stalker's code cache is not supported on 32-bit x86");
  return FALSE;
#endif
}

static gint
gum_compare_memory_ranges (gconstpointer a,
                           gconstpointer b)
{
  const GumMemoryRange * ra = a;
  const GumMemoryRange * rb = b;

  if (ra->base_address < rb->base_address)
    return -1;
  if (ra->base_address > rb->base_address)
    return 1;
  return 0;
}

static gboolean
gum_slab_list_enumerate (GumSlab * slab,
                         GArray * holes,
                         GumFoundRangeFunc func,
                         gpointer user_data)
{
  for (; slab != NULL; slab = slab->next)
  {
    GumAddress cursor, end;
    guint i;

    cursor = GUM_ADDRESS (slab->data);
    end = GUM_ADDRESS (_gum_slab_cursor (slab));

    for (i = 0; i != holes->len; i++)
    {
      const GumMemoryRange * hole =
          &g_array_index (holes, GumMemoryRange, i);

      if (hole->base_address < cursor || hole->base_address >= end)
        continue;

      if (!gum_emit_code_range (cursor, hole->base_address, func, user_data))
        return FALSE;
      cursor = hole->base_address + hole->size;
    }

    if (!gum_emit_code_range (cursor, end, func, user_data))
      return FALSE;
  }

  return TRUE;
}

static gboolean
gum_emit_code_range (GumAddress start,
                     GumAddress end,
                     GumFoundRangeFunc func,
                     gpointer user_data)
{
  GumMemoryRange range;
  GumRangeDetails details;

  if (start >= end)
    return TRUE;

  range.base_address = start;
  range.size = end - start;

  details.range = &range;
  details.protection = GUM_PAGE_RX;
  details.file = NULL;

  return func (&details, user_data);
}

static GumAddress
gum_stalker_translate_unwind_pc (GumUnwindPcTranslator * translator,
                                 GumAddress code_address)
{
#ifdef HAVE_LINUX
  GumExecCtx * ctx;

  ctx = gum_stalker_get_exec_ctx ();
  if (ctx == NULL)
    return 0;

  return GUM_ADDRESS (gum_exec_ctx_resolve_excluded_call_return (ctx,
      GSIZE_TO_POINTER (code_address)));
#else
  return 0;
#endif
}

static gboolean
gum_stalker_install_unwind_resume_context (
    GumUnwindPcTranslator * translator,
    gpointer unwind_context,
    GumAddress real_resume_ip)
{
#ifdef HAVE_LINUX
  GumExecCtx * ctx;
  gpointer resume_ip;

  ctx = gum_stalker_get_exec_ctx ();
  if (ctx == NULL)
    return FALSE;

  resume_ip = gum_exec_ctx_switch_block (ctx, NULL,
      GSIZE_TO_POINTER (real_resume_ip), NULL);
  _Unwind_SetIP ((struct _Unwind_Context *) unwind_context,
      GPOINTER_TO_SIZE (resume_ip));

  ctx->pending_calls--;

  return TRUE;
#else
  return FALSE;
#endif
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
  if (gum_stalker_should_slot_code (self, key))
  {
    geometry->initial_size =
        GUM_ALIGN_SIZE (GUM_SLOTTED_POOL_SLAB_SIZE_INITIAL, self->page_size);
    geometry->dynamic_size =
        GUM_ALIGN_SIZE (GUM_STALKER_POOL_SLAB_SIZE_DYNAMIC, self->page_size);
    geometry->block_reserve = GUM_STALKER_BLOCK_WORST_CASE_POOL_CAPACITY;
  }
  else
  {
    geometry->initial_size =
        GUM_ALIGN_SIZE (GUM_POOL_SLAB_SIZE, self->page_size);
    geometry->dynamic_size = geometry->initial_size;
    geometry->block_reserve = 0;
  }
}

static gboolean
gum_stalker_should_slot_code (GumStalker * self,
                              const GumCodeStoreKey * key)
{
#if GLIB_SIZEOF_VOID_P == 8
  if (self->code_write_mode == GUM_CODE_WRITE_WHILE_THAWED)
    return FALSE;

  if (self->forces_slotted_code)
    return TRUE;

  return key->cache != NULL && key->cache_key != NULL;
#else
  return FALSE;
#endif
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
  GumX86Writer cw;

  gate = gum_memory_allocate (NULL, self->page_size, self->page_size,
      (self->code_write_mode == GUM_CODE_WRITE_IN_PLACE)
          ? GUM_PAGE_RWX
          : GUM_PAGE_RW);

  gum_x86_writer_init (&cw, gate);

  gum_x86_writer_put_xchg_reg_reg_ptr (&cw, GUM_X86_XAX, GUM_X86_XSP);
  gum_x86_writer_put_mov_reg_ptr_u32 (&cw, GUM_X86_XAX, GUM_EXEC_CTX_DEPARTED);
  gum_x86_writer_put_pop_reg (&cw, GUM_X86_XAX);
  gum_x86_writer_put_ret_imm (&cw, GUM_RED_ZONE_SIZE);

  if (_gum_stalker_exec_ctx_slot.has_layout)
  {
    gum_cell_departure_gate = gum_x86_writer_cur (&cw);
    gum_x86_writer_put_mov_reg_ptr_u32 (&cw, GUM_X86_XAX,
        GUM_EXEC_CTX_DEPARTED);
    gum_write_mov_reg_thread_ptr (&cw, GUM_X86_XAX,
        gum_thread_cell_layout (&_gum_stalker_exec_ctx_slot,
            GUM_EXEC_CTX_CELL_SPILL));
    gum_write_jmp_thread_ptr (&cw,
        gum_thread_cell_layout (&_gum_stalker_exec_ctx_slot,
            GUM_EXEC_CTX_CELL_USER_DATA_SAVE));
  }

  gum_x86_writer_flush (&cw);
  _gum_stalker_freeze (self, cw.base, gum_x86_writer_offset (&cw));
  gum_x86_writer_clear (&cw);

  return gate;
}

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
  return gum_x86_reader_try_get_indirect_jump_target (code);
}

void
_gum_code_store_writers_init (GumCodeStoreWriters * self,
                              GumStalker * stalker,
                              const GumCodeStoreKey * key)
{
  gum_x86_writer_init (&self->code_writer, NULL);
  gum_x86_writer_init (&self->slow_writer, NULL);
  gum_x86_relocator_init (&self->relocator, NULL, &self->code_writer);
}

void
_gum_code_store_writers_clear (GumCodeStoreWriters * self)
{
  gum_x86_relocator_clear (&self->relocator);
  gum_x86_writer_clear (&self->slow_writer);
  gum_x86_writer_clear (&self->code_writer);
}

static void
gum_reset_store_writer (GumX86Writer * cw,
                        GumCodeStore * store,
                        GumDataSlab * pool,
                        gpointer code)
{
  GumCodeStoreWriters * writers = &store->writers;
  GumStoreRange * range;

  gum_x86_writer_reset (cw, code);

  if (!gum_code_store_uses_slots (store))
    return;

  for (range = store->range;
      !_gum_store_range_contains_code (range, pool);
      range = range->next)
  {
  }

  writers->range = range;
  writers->pool = pool;
  writers->pool_scope = pool->slab.offset;

  cw->addressing = GUM_X86_ADDRESSING_SLOTTED;
  cw->slot_func = gum_take_pool_slot;
  cw->slot_data = writers;
}

static gboolean
gum_code_store_uses_slots (GumCodeStore * store)
{
  return store->block_pool_reserve != 0;
}

static GumAddress
gum_take_pool_slot (GumX86Writer * cw,
                    GumAddress value,
                    gpointer user_data)
{
  GumCodeStoreWriters * writers = user_data;
  GumSlab * slab = &writers->pool->slab;
  guint64 * slot, * end;

  if (_gum_store_range_contains_code (writers->range,
        GSIZE_TO_POINTER (value)) &&
      _gum_stalker_can_jump (cw->pc + 1, value))
  {
    return 0;
  }

  end = _gum_slab_cursor (slab);
  for (slot = (guint64 *) (slab->data + writers->pool_scope);
      slot != end;
      slot++)
  {
    if (*slot == value)
      return GUM_ADDRESS (slot);
  }

  slot = _gum_slab_reserve (slab, sizeof (guint64));
  *slot = value;
  gum_log_reference (cw, GUM_X86_REFERENCE_ADDRESS, GUM_ADDRESS (slot),
      sizeof (guint64), value);

  return GUM_ADDRESS (slot);
}

static gpointer
gum_reserve_pool_data (GumCodeStore * store,
                       gsize size)
{
  GumCodeStoreWriters * writers = &store->writers;
  GumSlab * slab = &writers->pool->slab;
  gpointer data;

  data = _gum_slab_reserve (slab, GUM_ALIGN_SIZE (size, sizeof (guint64)));
  writers->pool_scope = slab->offset;

  return data;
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
  ctx->mode = GUM_EXEC_CTX_NORMAL;

  ctx->stalker = g_object_ref (stalker);
  ctx->thread_id = thread_id;

  ctx->stack_base = gum_memory_allocate (NULL, GUM_STALKER_STACK_SIZE,
      stalker->page_size, GUM_PAGE_RW);
  ctx->stack_top = (guint8 *) ctx->stack_base + GUM_STALKER_STACK_SIZE;
  ctx->frame = (gpointer *) ((guint8 *) ctx->stack_top - GUM_FRAME_SIZE);
  ctx->frame[1] = ctx;

  if (sink != NULL)
    ctx->sink = g_object_ref (sink);
  else
    ctx->sink = gum_event_sink_make_default ();

  ctx->sink_mask = gum_event_sink_query_mask (ctx->sink);
  ctx->sink_process_impl = GUM_EVENT_SINK_GET_IFACE (ctx->sink)->process;

  ctx->observer = NULL;

  ctx->continue_excluded_call_impl = gum_exec_ctx_continue_excluded_call;
  ctx->return_from_excluded_call_impl = gum_exec_ctx_return_from_excluded_call;

  ctx->thunks = (guint8 *) ctx + stalker->thunks_offset;

  _gum_code_store_key_init (&key, stalker, transformer, ctx->sink_mask,
      thread_id);
  ctx->transformer = g_object_ref (key.transformer);
  ctx->user_data = key.user_data;
  _gum_code_store_join (stalker, ctx, &key);
  ctx->excluded_call_returns = ctx->store->excluded_call_returns;
  gum_exec_ctx_select_branch_targets (ctx);

  gum_exec_ctx_write_departure_thunk (ctx);

  ctx->depth = (gint *) ((guint8 *) ctx->frame + GUM_FRAME_DEPTH_OFFSET);
  *ctx->depth = 0;

#ifdef HAVE_LINUX
  /*
   * We need to build an array of ranges in which the .plt.got and .plt.sec
   * sections of the loaded modules reside to allow us to treat tail calls into
   * them as excluded calls (even though they use a JMP instruction). However,
   * calling into the dynamic loader or even just allocating data on the heap is
   * dangerous when actually stalking a target since we could cause the target
   * to re-enter a section of code which is not designed to be. We will
   * therefore build up our picture of the memory map when Stalker is first
   * instantiated to avoid this potential problem. Should the memory map change
   * afterwards (e.g. another library is loaded) then we will not notice and
   * tail calls into the .plt.got and .plt.sec will not be optimized. However,
   * the application should continue to function as expected.
   */
  gum_exec_ctx_get_plt_got_ranges ();
#endif

  return ctx;
}

static void
gum_exec_ctx_write_departure_thunk (GumExecCtx * ctx)
{
  GumStalker * stalker = ctx->stalker;
  GumCodeStore * store = ctx->store;
  GumX86Writer * cw = &store->writers.code_writer;
  gpointer state_location;
  gconstpointer state_location_slot;

  gum_spinlock_acquire (&store->code_lock);

  _gum_stalker_thaw (stalker, ctx->thunks, stalker->thunks_size);
  gum_x86_writer_reset (cw, ctx->thunks);

  state_location = (gpointer) &ctx->state;
  state_location_slot = gum_x86_writer_cur (cw);
  gum_x86_writer_put_bytes (cw, (const guint8 *) &state_location,
      sizeof (state_location));

  ctx->departure_thunk = gum_x86_writer_cur (cw);
  if (stalker->uses_thread_cells)
  {
    gum_stalker_obtain_departure_gate (stalker);

    gum_write_mov_thread_ptr_reg (cw,
        gum_thread_cell_layout (ctx->store->ctx_slot,
            GUM_EXEC_CTX_CELL_SPILL), GUM_X86_XAX);
    if (!gum_x86_writer_put_mov_reg_near_ptr (cw, GUM_X86_XAX,
        GUM_ADDRESS (&ctx->departure_target)))
    {
      g_assert_not_reached ();
    }
    gum_write_mov_thread_ptr_reg (cw,
        gum_thread_cell_layout (ctx->store->ctx_slot,
            GUM_EXEC_CTX_CELL_USER_DATA_SAVE),
        GUM_X86_XAX);
    gum_x86_writer_put_mov_reg_address (cw, GUM_X86_XAX,
        GUM_ADDRESS (state_location));
    gum_x86_writer_put_jmp_address (cw,
        GUM_ADDRESS (gum_cell_departure_gate));
  }
  else
  {
    gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_XSP, GUM_X86_XSP,
        -GUM_RED_ZONE_SIZE);
    gum_x86_writer_put_push_near_ptr (cw,
        GUM_ADDRESS (&ctx->departure_target));
    gum_x86_writer_put_push_near_ptr (cw, GUM_ADDRESS (state_location_slot));
    gum_x86_writer_put_jmp_address (cw,
        GUM_ADDRESS (gum_stalker_obtain_departure_gate (stalker)));
  }

  ctx->infect_thunk = gum_x86_writer_cur (cw);

  gum_x86_writer_flush (cw);
  _gum_stalker_freeze (stalker, cw->base, gum_x86_writer_offset (cw));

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
gum_exec_ctx_dispose (GumExecCtx * ctx)
{
  gum_exec_ctx_complete_activation (ctx);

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
  ctx->resume_at = ctx->departure_thunk;

  gum_exec_ctx_release_departure_hold (ctx);

  g_atomic_int_set (&ctx->state, GUM_EXEC_CTX_DESTROY_PENDING);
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

  if (real_address == _gum_thread_exit_impl)
  {
    gum_exec_ctx_retire (ctx, real_address);
    return ctx->resume_at;
  }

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

static void
gum_exec_ctx_release_departure_hold (GumExecCtx * ctx)
{
  if (g_atomic_int_compare_and_exchange (&ctx->departure_held, TRUE, FALSE))
    _gum_code_store_release_departure (ctx->store);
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
      ctx->entry_gate_visits++; \
      \
      if (ctx->observer != NULL) \
        gum_stalker_observer_increment_##name (ctx->observer); \
      \
      return gum_exec_ctx_switch_block (ctx, block, start_address, from_insn); \
    }

#define GUM_DEFINE_INDIRECT_CALL_ENTRYGATE(name) \
    static gpointer \
    GUM_ENTRYGATE (name) ( \
        GumExecCtx * ctx, \
        GumExecBlock * block, \
        gpointer start_address, \
        gpointer from_insn) \
    { \
      if (gum_exec_ctx_is_excluding_call (ctx, start_address)) \
      { \
        return gum_exec_ctx_enter_excluded_call (ctx, block, start_address, \
            from_insn); \
      } \
      \
      ctx->entry_gate_visits++; \
      \
      if (ctx->observer != NULL) \
        gum_stalker_observer_increment_##name (ctx->observer); \
      \
      return gum_exec_ctx_switch_block (ctx, block, start_address, from_insn); \
    }

GUM_DEFINE_ENTRYGATE (call_imm)
GUM_DEFINE_INDIRECT_CALL_ENTRYGATE (call_reg)
GUM_DEFINE_INDIRECT_CALL_ENTRYGATE (call_mem)
GUM_DEFINE_ENTRYGATE (excluded_call_imm)
GUM_DEFINE_ENTRYGATE (excluded_call_reg)
GUM_DEFINE_ENTRYGATE (ret_slow_path)

GUM_DEFINE_ENTRYGATE (jmp_imm)
GUM_DEFINE_ENTRYGATE (jmp_mem)
GUM_DEFINE_ENTRYGATE (jmp_reg)

GUM_DEFINE_ENTRYGATE (jmp_cond_imm)
GUM_DEFINE_ENTRYGATE (jmp_cond_mem)
GUM_DEFINE_ENTRYGATE (jmp_cond_reg)
GUM_DEFINE_ENTRYGATE (jmp_cond_jcxz)

GUM_DEFINE_ENTRYGATE (jmp_continuation)

#ifdef GUM_HAVE_SYSENTER_VIRTUALIZATION
GUM_DEFINE_ENTRYGATE (sysenter_slow_path)
#endif

static gboolean
gum_exec_ctx_is_excluding_call (GumExecCtx * ctx,
                                gconstpointer target)
{
  return ctx->activation_target == NULL &&
      _gum_code_store_is_excluding_call (ctx->store, target);
}

static gpointer
gum_exec_ctx_enter_excluded_call (GumExecCtx * ctx,
                                  GumExecBlock * block,
                                  gpointer target,
                                  gpointer from_insn)
{
  GumIcEntry * entry;

  ctx->entry_gate_visits++;

  entry = gum_exec_ctx_obtain_excluded_call_entry (ctx, target);
  gum_exec_ctx_prepare_excluded_call_return (ctx, from_insn);

  gum_exec_block_backpatch_excluded_call (block, ctx, entry, from_insn);

  ctx->current_block = NULL;
  ctx->resume_at = entry->code_start;

  return ctx->resume_at;
}

static GumIcEntry *
gum_exec_ctx_obtain_excluded_call_entry (GumExecCtx * ctx,
                                         gpointer target)
{
  GumCodeStore * store = ctx->store;
  GumIcEntry * entry;

  gum_spinlock_acquire (&store->code_lock);

  entry = _gum_address_map_lookup (&store->excluded_call_targets, target);
  if (entry == NULL)
  {
    _gum_code_store_maybe_create_new_code_slabs (store, ctx);
    _gum_code_store_maybe_create_new_data_slab (store);

    entry = _gum_slab_reserve (&store->data_slab->slab, sizeof (GumIcEntry));
    entry->real_start = target;
    entry->code_start = gum_exec_ctx_write_excluded_call_stub (ctx, target);

    _gum_address_map_insert (&store->excluded_call_targets, target, entry);
  }

  _gum_code_store_unlock (store);

  return entry;
}

static gpointer
gum_exec_ctx_write_excluded_call_stub (GumExecCtx * ctx,
                                       gpointer target)
{
  GumCodeStore * store = ctx->store;
  GumSlab * slab = &store->code_slab->slab;
  GumX86Writer * cw = &store->writers.code_writer;
  gpointer stub;
  gsize size;

  stub = _gum_slab_cursor (slab);
  _gum_stalker_thaw (ctx->stalker, stub, _gum_slab_available (slab));

  gum_reset_store_writer (cw, store, store->code_slab->pool, stub);
  gum_exec_ctx_write_prolog (ctx, GUM_PROLOG_IC, GUM_STACK_SWITCH, cw);
  gum_x86_writer_put_mov_reg_address (cw, GUM_X86_XAX, GUM_ADDRESS (target));
  gum_x86_writer_put_jmp_address (cw,
      GUM_ADDRESS (store->helpers[GUM_HELPER_EXCLUDED_CALL]));
  gum_x86_writer_flush (cw);
  size = gum_x86_writer_offset (cw);

  _gum_stalker_freeze (ctx->stalker, stub, size);
  _gum_slab_reserve (slab, size);

  return stub;
}

static void
gum_exec_ctx_prepare_excluded_call_return (GumExecCtx * ctx,
                                           gconstpointer from_insn)
{
  gum_exec_ctx_obtain_excluded_call_return (ctx,
      (guint8 *) from_insn + gum_x86_reader_insn_length ((guint8 *) from_insn));
}

static void
gum_exec_ctx_continue_excluded_call (GumExecCtx * ctx,
                                     gpointer * return_slot)
{
  ctx->entry_gate_visits++;

  *return_slot = gum_exec_ctx_obtain_excluded_call_return (ctx, *return_slot);
}

static gpointer
gum_exec_ctx_obtain_excluded_call_return (GumExecCtx * ctx,
                                          gpointer real_address)
{
  GumCodeStore * store = ctx->store;
  GumExcludedCallReturn ** bucket;
  GumExcludedCallReturn * entry;

  bucket = &store->excluded_call_returns[GPOINTER_TO_SIZE (real_address) &
      (((gsize) 1 << GUM_STALKER_EXCLUDED_CALL_RETURN_INDEX_BITS) - 1)];

  gum_spinlock_acquire (&store->code_lock);

  for (entry = *bucket;
      entry != NULL && entry->real_address != real_address;
      entry = entry->next)
  {
  }

  if (entry == NULL)
  {
    _gum_code_store_maybe_create_new_code_slabs (store, ctx);
    _gum_code_store_maybe_create_new_data_slab (store);

    entry = _gum_slab_reserve (&store->data_slab->slab,
        sizeof (GumExcludedCallReturn));
    entry->real_address = real_address;
    entry->continuation =
        gum_exec_ctx_write_excluded_call_return_stub (ctx, real_address);
    entry->next = *bucket;

    _gum_address_map_insert (&store->excluded_calls, entry->continuation,
        real_address);

    g_atomic_pointer_set (bucket, entry);
  }

  _gum_code_store_unlock (store);

  return entry->continuation;
}

static gpointer
gum_exec_ctx_write_excluded_call_return_stub (GumExecCtx * ctx,
                                              gpointer real_address)
{
  GumCodeStore * store = ctx->store;
  GumSlab * slab = &store->code_slab->slab;
  GumX86Writer * cw = &store->writers.code_writer;
  gpointer stub;
  gsize size;

  stub = _gum_slab_cursor (slab);
  _gum_stalker_thaw (ctx->stalker, stub, _gum_slab_available (slab));

  gum_reset_store_writer (cw, store, store->code_slab->pool, stub);
  gum_exec_ctx_write_prolog (ctx, GUM_PROLOG_IC, GUM_STACK_SWITCH, cw);
  gum_x86_writer_put_mov_reg_address (cw, GUM_X86_XAX,
      GUM_ADDRESS (real_address));
  gum_x86_writer_put_jmp_address (cw,
      GUM_ADDRESS (store->helpers[GUM_HELPER_EXCLUDED_CALL_CONTINUATION]));
  gum_x86_writer_flush (cw);
  size = gum_x86_writer_offset (cw);

  _gum_stalker_freeze (ctx->stalker, stub, size);
  _gum_slab_reserve (slab, size);

  return stub;
}

static gpointer
gum_exec_ctx_resolve_excluded_call_return (GumExecCtx * ctx,
                                           gconstpointer continuation)
{
  GumCodeStore * store = ctx->store;
  gpointer real_address;

  gum_spinlock_acquire (&store->code_lock);
  real_address = _gum_address_map_lookup (&store->excluded_calls,
      continuation);
  _gum_code_store_unlock (store);

  return real_address;
}

static void
gum_exec_ctx_return_from_excluded_call (GumExecCtx * ctx)
{
  GUM_ENTRYGATE (excluded_call_reg) (ctx, NULL, ctx->resume_at, NULL);

  gum_exec_block_backpatch_jump_target (ctx->current_block, ctx, NULL, NULL);
}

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
    ctx->resume_at = start_address;
  }
  else if (start_address == _gum_thread_exit_impl)
  {
    gum_exec_ctx_unfollow (ctx, start_address);
  }
  else if (gum_exec_ctx_maybe_unfollow (ctx, start_address))
  {
  }
  else if (_gum_code_store_contains (ctx->store, start_address))
  {
    ctx->resume_at = start_address;
    ctx->current_block = NULL;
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
                                GumExecBlock * from,
                                GumExecBlock * block,
                                gpointer from_insn,
                                gpointer * target)
{
  *target = block->code_start;
  gum_exec_ctx_query_block_switch_callback (ctx, from, block->real_start,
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

  ctx->entry_gate_visits++;
  g_atomic_int_inc (&ctx->stalker->entry_gate_visits);

  if (gum_exec_ctx_maybe_unfollow (ctx, start_address))
    return;

  gum_spinlock_acquire (&store->code_lock);

  if (block->invalidated)
  {
    compiled = gum_exec_ctx_revive_block (ctx, block);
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
    GumExecBlock * cur;
    guint i;

    block = gum_exec_ctx_build_block (ctx, real_address);
    cur = block;

    /*
     * Fetch the next `n` blocks which are adjacent in the target application so
     * that they are more likely to also appear adjacently in the code_slab.
     * This allows us to transfer control-flow between adjacent blocks using a
     * NOP slide rather than a branch instruction giving an increase in
     * performance.
     */
    for (i = 0; i != ctx->stalker->adj_blocks; i++)
    {
      /*
       * If we reach the end of input (e.g. a RET instruction or a JMP) we
       * cannot be sure that what follows is actually code (it could just be
       * data, or we might reach the end of mapped memory), we must therefore
       * stop fetching blocks.
       */
      if (gum_x86_relocator_eoi (&store->writers.relocator))
        break;

      real_address = cur->real_start + cur->real_size;

      /*
       * Don't prefetch adjacent blocks which are in the excluded range, as
       * their treatment depends on whether we have reached the
       * activation_target as to whether they are actually treated as excluded.
       * We don't know this unless we wait to compile the block until it is
       * actually run. This means we can't speculatively compile it early.
       */
      if (_gum_code_store_is_excluding_call (store, real_address))
        break;

      /* Don't fetch any duplicates */
      /* TODO: Consider whether fetching duplicates will improve performance */
      if (_gum_address_map_lookup (&store->mappings, real_address) != NULL)
        break;

      cur = gum_exec_ctx_build_block (ctx, real_address);
    }

    _gum_code_store_unlock (store);
  }

  *code_address = block->code_start;

  return block;
}

static GumExecBlock *
gum_exec_ctx_build_block (GumExecCtx * ctx,
                          gpointer real_address)
{
  GumCodeStore * store = ctx->store;
  GumExecBlock * block;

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

  gum_exec_ctx_maybe_emit_compile_event (ctx, block);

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

void
_gum_exec_ctx_compile_new_block (GumExecCtx * ctx,
                                 GumExecBlock * block)
{
  gum_exec_ctx_compile_block (ctx, block, block->real_start,
      block->code_start, GUM_ADDRESS (block->code_start), &block->real_size,
      &block->code_size, &block->slow_size);
}

GumExecBlock *
_gum_exec_ctx_compile_storage_block (GumExecCtx * ctx,
                                     GumExecBlock * block)
{
  GumExecBlock * storage_block;

  storage_block = _gum_exec_block_new (ctx, block->real_start, 0);
  gum_exec_ctx_compile_block (ctx, storage_block, block->real_start,
      storage_block->code_start, GUM_ADDRESS (storage_block->code_start),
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
  guint8 * scratch_base = store->scratch_slab->slab.data;
  guint input_size, output_size, slow_size;
  gsize new_snapshot_size, new_block_size;

  _gum_code_store_maybe_create_new_code_slabs (store, ctx);
  _gum_code_store_maybe_create_new_data_slab (store);

  if (!_gum_store_range_contains_code (store->range, internal_code) ||
      _gum_slab_available (&block->code_slab->pool->slab) <
        store->block_pool_reserve)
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
                                 guint * output_size,
                                 guint * slow_size)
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

  store->scratch_slab->pool = prev_code_slab->pool;
  block->code_slab = store->scratch_slab;
  block->slow_slab = slow_slab;
  block->slow_start = slow_start;
  memcpy (store->scratch_slab->invalidators, prev_code_slab->invalidators,
      sizeof (prev_code_slab->invalidators));

  gum_exec_ctx_compile_block (ctx, block, block->real_start,
      store->scratch_slab->slab.data, GUM_ADDRESS (block->code_start),
      input_size, output_size, slow_size);
  _gum_slab_reserve (&slow_slab->slab, *slow_size);
  _gum_stalker_freeze (stalker, slow_start, *slow_size);

  block->code_slab = prev_code_slab;
  block->slow_slab = prev_slow_slab;
}

static void
gum_exec_ctx_compile_block (GumExecCtx * ctx,
                            GumExecBlock * block,
                            gconstpointer input_code,
                            gpointer output_code,
                            GumAddress output_pc,
                            guint * input_size,
                            guint * output_size,
                            guint * slow_size)
{
  GumCodeStore * store = block->store;
  GumX86Writer * cw = &store->writers.code_writer;
  GumX86Writer * cws = &store->writers.slow_writer;
  GumX86Relocator * rl = &store->writers.relocator;
  GumGeneratorContext gc;
  GumStalkerIterator iterator;
  GumStalkerOutput output;
  gboolean all_labels_resolved;
  gboolean all_slow_labels_resolved;

  gum_reset_store_writer (cws, store, block->code_slab->pool,
      block->slow_start);

  gum_reset_store_writer (cw, store, block->code_slab->pool, output_code);
  cw->pc = output_pc;

  gum_x86_relocator_reset (rl, input_code, cw);
  if (!ctx->stalker->uses_thread_cells)
  {
    gum_x86_relocator_set_scratch_spill_slot (rl,
        &gum_exec_ctx_get_embedded_cells (ctx, cw)->spill);
  }

  gum_ensure_code_readable (input_code, ctx->stalker->page_size);

  gc.ctx = ctx;
  gc.instruction = NULL;
  gc.relocator = rl;
  gc.code_writer = cw;
  gc.slow_writer = cws;
  gc.continuation_real_address = NULL;
  gc.activation_target = gum_exec_ctx_query_activation_target (ctx, block);
  gc.user_data_reg = GUM_X86_NONE;
  gc.opened_prolog = GUM_PROLOG_NONE;

  iterator.exec_context = ctx;
  iterator.exec_block = block;
  iterator.generator_context = &gc;
  iterator.data_size = 0;

  iterator.instruction.ci = NULL;
  iterator.instruction.start = NULL;
  iterator.instruction.end = NULL;
  iterator.requirements = GUM_REQUIRE_NOTHING;
  iterator.state = GUM_ITERATOR_OPEN;

  output.writer.x86 = cw;
  output.encoding = GUM_INSTRUCTION_DEFAULT;

  gum_write_jmp_field (cw, cw->pc + GUM_STALKER_ENTRY_FIELD_OFFSET +
      sizeof (gint32));

  gum_exec_block_maybe_write_call_probe_code (block, &gc);

  ctx->pending_calls++;
  store->transform_block_impl (store->key.transformer, &iterator, &output);
  ctx->pending_calls--;

  if (gc.continuation_real_address != NULL)
  {
    GumBranchTarget continue_target = { 0, };

    store->recorder.cacheable = FALSE;

    continue_target.is_indirect = FALSE;
    continue_target.absolute_address = gc.continuation_real_address;

    gum_exec_block_write_jmp_transfer_code (block, &continue_target,
        GUM_ENTRYGATE (jmp_continuation), &gc, X86_INS_JMP, GUM_ADDRESS (0));
  }

  gum_x86_writer_put_breakpoint (cw); /* Should never get here */

  if (cws->addressing == GUM_X86_ADDRESSING_SLOTTED)
  {
    gum_x86_writer_put_padding (cws,
        (4 - (gum_x86_writer_offset (cws) & 3)) & 3);
  }

  all_labels_resolved = gum_x86_writer_flush (cw);
  if (!all_labels_resolved)
    gum_panic ("Failed to resolve labels");

  all_slow_labels_resolved = gum_x86_writer_flush (cws);
  if (!all_slow_labels_resolved)
    gum_panic ("Failed to resolve slow labels");

  *input_size = rl->input_cur - rl->input_start;
  *output_size = gum_x86_writer_offset (cw);
  *slow_size = gum_x86_writer_offset (cws);
}

static gconstpointer
gum_exec_ctx_query_activation_target (GumExecCtx * ctx,
                                      GumExecBlock * block)
{
  GumCodeStore * store = block->store;
  gboolean compiling_replacement;

  if (ctx->activation_target == NULL)
    return NULL;

  compiling_replacement =
      _gum_code_store_is_replacing_block (store, block, NULL);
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
  GumX86Relocator * rl = gc->relocator;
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
      gum_x86_relocator_skip_one_no_label (rl);
    }

    if (gum_stalker_iterator_is_out_of_space (self))
    {
      gc->continuation_real_address = instruction->end;
      gum_generator_context_release_user_data_reg (self->exec_block, gc,
          gc->code_writer);
      return FALSE;
    }

    self->data_size = 0;

    if (!skip_implicitly_requested && gum_x86_relocator_eob (rl))
    {
      gum_generator_context_release_user_data_reg (self->exec_block, gc,
          gc->code_writer);
      return FALSE;
    }
  }

  instruction = &self->instruction;

  n_read = gum_x86_relocator_read_one (rl, &instruction->ci);
  if (n_read == 0)
  {
    gum_generator_context_release_user_data_reg (self->exec_block, gc,
        gc->code_writer);
    return FALSE;
  }

  instruction->start = GSIZE_TO_POINTER (instruction->ci->address);
  instruction->end = instruction->start + instruction->ci->size;

  self->generator_context->instruction = instruction;

  if (gc->user_data_reg != GUM_X86_NONE &&
      gum_instruction_touches_reg (gc, gc->user_data_reg))
  {
    gum_generator_context_release_user_data_reg (self->exec_block, gc,
        gc->code_writer);
  }

  if (is_first_instruction &&
      (self->exec_block->store->key.sink_mask & GUM_BLOCK) != 0)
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
  GumSlab * slab = &block->code_slab->slab;
  gsize capacity, snapshot_size;

  capacity = (guint8 *) _gum_slab_end (slab) -
      (guint8 *) gum_x86_writer_cur (self->generator_context->code_writer);

  snapshot_size = _gum_stalker_snapshot_space_needed_for (
      self->exec_context->stalker,
      self->generator_context->instruction->end - block->real_start);

  return capacity < GUM_STALKER_BLOCK_WORST_CASE_CAPACITY + snapshot_size +
      _gum_stalker_get_ic_entry_size (self->exec_context->stalker) ||
      (gum_code_store_uses_slots (block->store) &&
       _gum_slab_available (&block->code_slab->pool->slab) <
         GUM_EXEC_BLOCK_MIN_POOL_CAPACITY +
         GUM_STALKER_INSTRUCTION_DATA_CAPACITY);
}

void
gum_stalker_iterator_keep (GumStalkerIterator * self)
{
  GumExecBlock * block = self->exec_block;
  GumGeneratorContext * gc = self->generator_context;
  GumX86Relocator * rl = gc->relocator;
  const cs_insn * insn = gc->instruction->ci;
  GumVirtualizationRequirements requirements;

  _gum_block_recorder_begin_kept_instruction (&block->store->recorder);

  if ((block->store->key.sink_mask & GUM_EXEC) != 0)
  {
    gum_generator_context_release_user_data_reg (block, gc, gc->code_writer);
    gum_exec_block_write_exec_event_code (block, gc, GUM_CODE_INTERRUPTIBLE);
  }

  switch (insn->id)
  {
    case X86_INS_CALL:
    case X86_INS_JMP:
    case X86_INS_LCALL:
    case X86_INS_LJMP:
    case X86_INS_RET:
    case X86_INS_SYSENTER:
    case X86_INS_SYSCALL:
    case X86_INS_INT:
    case X86_INS_LOOP:
    case X86_INS_LOOPE:
    case X86_INS_LOOPNE:
    case X86_INS_JECXZ:
    case X86_INS_JRCXZ:
      gum_generator_context_release_user_data_reg (block, gc, gc->code_writer);
      break;
    default:
      if (gum_x86_reader_insn_is_jcc (insn) ||
          (gc->user_data_reg != GUM_X86_NONE &&
           gum_instruction_touches_reg (gc, gc->user_data_reg)))
      {
        gum_generator_context_release_user_data_reg (block, gc,
            gc->code_writer);
      }
      break;
  }

  switch (insn->id)
  {
    case X86_INS_CALL:
    case X86_INS_JMP:
    case X86_INS_LCALL:
    case X86_INS_LJMP:
      requirements = gum_exec_block_virtualize_branch_insn (block, gc);
      break;
    case X86_INS_RET:
      requirements = gum_exec_block_virtualize_ret_insn (block, gc);
      break;
    case X86_INS_SYSENTER:
      requirements = gum_exec_block_virtualize_sysenter_insn (block, gc);
      break;
    case X86_INS_SYSCALL:
      requirements = gum_exec_block_virtualize_syscall_insn (block, gc);
      break;
    case X86_INS_INT:
      requirements = gum_exec_block_virtualize_int_insn (block, gc);
      break;
    case X86_INS_LOOP:
    case X86_INS_LOOPE:
    case X86_INS_LOOPNE:
    case X86_INS_JECXZ:
    case X86_INS_JRCXZ:
      requirements = gum_exec_block_virtualize_branch_insn (block, gc);
      break;
    default:
      if (gum_x86_reader_insn_is_jcc (insn))
        requirements = gum_exec_block_virtualize_branch_insn (block, gc);
#ifdef GUM_HAVE_SEGMENT_BASE_CELLS
      else if (gc->ctx->stalker->uses_thread_cells &&
          gum_instruction_loads_segment_base (insn))
        requirements = gum_exec_block_virtualize_segment_base_load (block, gc);
#endif
      else
        requirements = GUM_REQUIRE_RELOCATION;
      break;
  }

  gum_exec_block_close_prolog (block, gc, gc->code_writer);

  if ((requirements & GUM_REQUIRE_RELOCATION) != 0)
  {
    gum_write_relocated_insn (self->exec_context, rl);
  }
  else if ((requirements & GUM_REQUIRE_SINGLE_STEP) != 0)
  {
    gum_x86_relocator_skip_one_no_label (rl);
    gum_exec_block_write_single_step_transfer_code (block, gc);
  }

  self->requirements = requirements;

  _gum_block_recorder_end_kept_instruction (&block->store->recorder);
}

GumMemoryAccess
gum_stalker_iterator_get_memory_access (GumStalkerIterator * self)
{
  return GUM_MEMORY_ACCESS_OPEN;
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
  call->depth = *ctx->depth;

  GUM_CPU_CONTEXT_XIP (cpu_context) = GPOINTER_TO_SIZE (location);

  ctx->sink_process_impl (ctx->sink, &ev, cpu_context);
}

static void
gum_exec_ctx_emit_ret_event (GumExecCtx * ctx,
                             gpointer location,
                             GumCpuContext * cpu_context)
{
  GumEvent ev;
  GumRetEvent * ret = &ev.ret;

  ev.type = GUM_RET;

  ret->location = location;
  ret->target = *((gpointer *) GUM_CPU_CONTEXT_XSP (cpu_context));
  ret->depth = *ctx->depth;

  GUM_CPU_CONTEXT_XIP (cpu_context) = GPOINTER_TO_SIZE (location);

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

  GUM_CPU_CONTEXT_XIP (cpu_context) = GPOINTER_TO_SIZE (location);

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

  GUM_CPU_CONTEXT_XIP (cpu_context) = GPOINTER_TO_SIZE (block->real_start);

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
  GumX86Writer * cw = gc->code_writer;
  GumCalloutEntry * entry;

  if (cw->addressing == GUM_X86_ADDRESSING_SLOTTED)
  {
    entry = gum_reserve_pool_data (block->store, sizeof (GumCalloutEntry));
  }
  else
  {
    _gum_code_store_maybe_create_new_data_slab (block->store);
    entry = _gum_slab_reserve (&block->store->data_slab->slab,
        sizeof (GumCalloutEntry));
  }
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

  gum_exec_block_open_prolog (block, GUM_PROLOG_FULL, gc, gc->code_writer);
  gum_exec_ctx_write_load_ctx_from_frame (GUM_PROLOG_FULL, GUM_X86_CTX_ARG_REG,
      cw);
  gum_x86_writer_put_call_address_with_aligned_arguments (cw,
      GUM_CALL_CAPI, GUM_ADDRESS (gum_stalker_invoke_callout), 3,
      GUM_ARG_REGISTER, GUM_X86_CTX_ARG_REG,
      GUM_ARG_ADDRESS, GUM_ADDRESS (entry),
      GUM_ARG_REGISTER, GUM_X86_XBX);
  gum_exec_block_close_prolog (block, gc, gc->code_writer);
}

static void
gum_stalker_invoke_callout (GumExecCtx * ctx,
                            GumCalloutEntry * entry,
                            GumCpuContext * cpu_context)
{
  GUM_CPU_CONTEXT_XIP (cpu_context) = GPOINTER_TO_SIZE (entry->pc);

  ctx->pending_calls++;
  entry->callout (cpu_context,
      entry->uses_user_data ? ctx->user_data : entry->data);
  ctx->pending_calls--;
}

gpointer
_gum_stalker_iterator_reserve_data (GumStalkerIterator * self,
                                    gsize size)
{
  GumCodeStore * store = self->exec_block->store;
  gpointer data;

  size = GUM_ALIGN_SIZE (size, 8);
  if (self->data_size + size > GUM_STALKER_INSTRUCTION_DATA_CAPACITY)
    return NULL;
  self->data_size += size;

  if (gum_code_store_uses_slots (store))
    data = gum_reserve_pool_data (store, size);
  else
    data = _gum_code_store_reserve_data (store, size);
  memset (data, 0, size);

  return data;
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

  gum_generator_context_release_user_data_reg (block, gc, gc->code_writer);

  gum_x86_relocator_skip_one_no_label (gc->relocator);

  branch_target.origin_ip = gc->instruction->end;
  branch_target.absolute_address = (gpointer) target;
  branch_target.is_indirect = FALSE;
  branch_target.pfx_seg = X86_REG_INVALID;
  branch_target.base = X86_REG_INVALID;
  branch_target.index = X86_REG_INVALID;
  branch_target.scale = 0;

  gum_exec_block_write_jmp_transfer_code (block, &branch_target,
      GUM_ENTRYGATE (jmp_imm), gc, X86_INS_JMP, GUM_ADDRESS (0));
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

  gum_exec_block_write_adjust_depth (block, gc, -1);

  gum_exec_block_write_chaining_return_code (block, gc, 0);
}

static x86_reg
gum_x86_capstone_full_reg (x86_reg reg)
{
  switch (reg)
  {
    case X86_REG_R12B:
    case X86_REG_R12W:
    case X86_REG_R12D:
      return X86_REG_R12;
    case X86_REG_R13B:
    case X86_REG_R13W:
    case X86_REG_R13D:
      return X86_REG_R13;
    case X86_REG_R14B:
    case X86_REG_R14W:
    case X86_REG_R14D:
      return X86_REG_R14;
    case X86_REG_R15B:
    case X86_REG_R15W:
    case X86_REG_R15D:
      return X86_REG_R15;
    case X86_REG_SI:
      return X86_REG_ESI;
    case X86_REG_DI:
      return X86_REG_EDI;
    default:
      return reg;
  }
}

static x86_reg
gum_x86_capstone_full_reg_for (GumX86Reg reg)
{
  switch (reg)
  {
    case GUM_X86_R12: return X86_REG_R12;
    case GUM_X86_R13: return X86_REG_R13;
    case GUM_X86_R14: return X86_REG_R14;
    case GUM_X86_R15: return X86_REG_R15;
    case GUM_X86_ESI: return X86_REG_ESI;
    case GUM_X86_EDI: return X86_REG_EDI;
    default:
      return X86_REG_INVALID;
  }
}

static gboolean
gum_instruction_touches_reg (GumGeneratorContext * gc,
                             GumX86Reg reg)
{
  cs_regs regs_read, regs_written;
  uint8_t num_regs_read, num_regs_written;
  x86_reg target;
  guint i;

  target = gum_x86_capstone_full_reg_for (reg);

  cs_regs_access (gc->relocator->capstone, gc->instruction->ci,
      regs_read, &num_regs_read, regs_written, &num_regs_written);

  for (i = 0; i != num_regs_read; i++)
  {
    if (gum_x86_capstone_full_reg (regs_read[i]) == target)
      return TRUE;
  }

  for (i = 0; i != num_regs_written; i++)
  {
    if (gum_x86_capstone_full_reg (regs_written[i]) == target)
      return TRUE;
  }

  return FALSE;
}

static GumX86Reg
gum_generator_context_pick_user_data_reg (GumGeneratorContext * gc)
{
#if GLIB_SIZEOF_VOID_P == 8
  static const GumX86Reg candidates[] = {
    GUM_X86_R12, GUM_X86_R13, GUM_X86_R14, GUM_X86_R15
  };
#else
  static const GumX86Reg candidates[] = { GUM_X86_ESI, GUM_X86_EDI };
#endif
  guint i;

  for (i = 0; i != G_N_ELEMENTS (candidates); i++)
  {
    if (!gum_instruction_touches_reg (gc, candidates[i]))
      return candidates[i];
  }

  return candidates[0];
}

GumCpuReg
gum_stalker_iterator_get_user_data_reg (GumStalkerIterator * self)
{
  GumGeneratorContext * gc = self->generator_context;
  GumX86Writer * cw = gc->code_writer;
  GumX86Reg reg;

  if (gc->user_data_reg != GUM_X86_NONE)
    return gum_x86_capstone_full_reg_for (gc->user_data_reg);

  reg = gum_generator_context_pick_user_data_reg (gc);

  gum_exec_ctx_write_save_user_data_reg (self->exec_context, reg, cw);
  gum_exec_ctx_write_load_current_ctx (self->exec_context, reg, cw);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, reg, reg,
      G_STRUCT_OFFSET (GumExecCtx, user_data));

  gc->user_data_reg = reg;

  return gum_x86_capstone_full_reg_for (reg);
}

void
gum_stalker_iterator_release_user_data_reg (GumStalkerIterator * self)
{
  GumGeneratorContext * gc = self->generator_context;

  gum_generator_context_release_user_data_reg (self->exec_block, gc,
      gc->code_writer);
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
gum_generator_context_release_user_data_reg (GumExecBlock * block,
                                             GumGeneratorContext * gc,
                                             GumX86Writer * cw)
{
  GumX86Reg reg = gc->user_data_reg;

  if (reg == GUM_X86_NONE)
    return;

  gum_exec_ctx_write_restore_user_data_reg (gc->ctx, reg, cw);
  gc->user_data_reg = GUM_X86_NONE;
}

static void
gum_exec_ctx_write_save_user_data_reg (GumExecCtx * ctx,
                                       GumX86Reg reg,
                                       GumX86Writer * cw)
{
  if (ctx->stalker->uses_thread_cells)
  {
    gum_write_mov_thread_ptr_reg (cw,
        gum_thread_cell_layout (ctx->store->ctx_slot,
            GUM_EXEC_CTX_CELL_USER_DATA_SAVE), reg);
  }
  else if (!gum_x86_writer_put_mov_near_ptr_reg (cw,
      GUM_ADDRESS (&gum_exec_ctx_get_embedded_cells (ctx, cw)->user_data_save),
      reg))
  {
    g_assert_not_reached ();
  }
}

static void
gum_exec_ctx_write_restore_user_data_reg (GumExecCtx * ctx,
                                          GumX86Reg reg,
                                          GumX86Writer * cw)
{
  if (ctx->stalker->uses_thread_cells)
  {
    gum_write_mov_reg_thread_ptr (cw, reg,
        gum_thread_cell_layout (ctx->store->ctx_slot,
            GUM_EXEC_CTX_CELL_USER_DATA_SAVE));
  }
  else if (!gum_x86_writer_put_mov_reg_near_ptr (cw, reg,
      GUM_ADDRESS (&gum_exec_ctx_get_embedded_cells (ctx, cw)
        ->user_data_save)))
  {
    g_assert_not_reached ();
  }
}

static const GumThreadCellLayout *
gum_thread_cell_layout (const GumExecCtxSlot * slot,
                        GumExecCtxCell cell)
{
  return &slot->cells[cell].layout;
}

csh
gum_stalker_iterator_get_capstone (GumStalkerIterator * self)
{
  return self->exec_context->store->writers.relocator.capstone;
}

static void
gum_exec_ctx_write_prolog (GumExecCtx * ctx,
                           GumPrologType type,
                           GumStackPolicy policy,
                           GumX86Writer * cw)
{
  switch (type)
  {
    case GUM_PROLOG_MINIMAL:
    case GUM_PROLOG_FULL:
    {
      gpointer helper;

      helper = ctx->store->helpers[(type == GUM_PROLOG_MINIMAL)
          ? GUM_HELPER_PROLOG_MINIMAL
          : GUM_HELPER_PROLOG_FULL];

      gum_exec_ctx_write_stack_switch (ctx, policy, cw);
      gum_x86_writer_put_call_address (cw, GUM_ADDRESS (helper));

      break;
    }
    case GUM_PROLOG_IC:
    {
      const guint8 seto_al[] = { 0x0f, 0x90, 0xc0 };

      gum_exec_ctx_write_stack_switch (ctx, policy, cw);

      gum_x86_writer_put_push_reg (cw, GUM_X86_XAX);
      gum_x86_writer_put_lahf (cw);
      gum_x86_writer_put_bytes (cw, seto_al, sizeof (seto_al));
      gum_x86_writer_put_push_reg (cw, GUM_X86_XAX);

      gum_x86_writer_put_push_reg (cw, GUM_X86_XBX);
      gum_x86_writer_put_mov_reg_reg (cw, GUM_X86_XBX, GUM_X86_XSP);

      break;
    }
    default:
    {
      g_assert_not_reached ();
      break;
    }
  }
}

static void
gum_exec_ctx_write_epilog (GumExecCtx * ctx,
                           GumPrologType type,
                           GumStackPolicy policy,
                           GumX86Writer * cw)
{
  switch (type)
  {
    case GUM_PROLOG_MINIMAL:
    case GUM_PROLOG_FULL:
    {
      gpointer helper;

      helper = ctx->store->helpers[(type == GUM_PROLOG_MINIMAL)
          ? GUM_HELPER_EPILOG_MINIMAL
          : GUM_HELPER_EPILOG_FULL];

      gum_x86_writer_put_call_address (cw, GUM_ADDRESS (helper));

      break;
    }
    case GUM_PROLOG_IC:
    {
      const guint8 add_al_0x7f[] = { 0x04, 0x7f };

      gum_x86_writer_put_pop_reg (cw, GUM_X86_XBX);

      gum_x86_writer_put_pop_reg (cw, GUM_X86_XAX);
      gum_x86_writer_put_bytes (cw, add_al_0x7f, sizeof (add_al_0x7f));
      gum_x86_writer_put_sahf (cw);
      gum_x86_writer_put_pop_reg (cw, GUM_X86_XAX);

      break;
    }
    default:
    {
      g_assert_not_reached ();
      break;
    }
  }

  gum_exec_ctx_write_stack_restore (policy, cw);
}

static void
gum_exec_ctx_write_stack_switch (GumExecCtx * ctx,
                                 GumStackPolicy policy,
                                 GumX86Writer * cw)
{
  gum_exec_ctx_write_spill (ctx, GUM_X86_XAX, cw);
  if (policy == GUM_STACK_SWITCH)
  {
    gum_exec_ctx_write_load_frame (ctx, GUM_X86_XAX, cw);
  }
  else
  {
    gum_x86_writer_put_mov_reg_address (cw, GUM_X86_XAX,
        GUM_ADDRESS (ctx->frame));
  }
  gum_x86_writer_put_mov_reg_ptr_reg (cw, GUM_X86_XAX, GUM_X86_XSP);
  gum_x86_writer_put_mov_reg_reg (cw, GUM_X86_XSP, GUM_X86_XAX);
  gum_exec_ctx_write_unspill (ctx, GUM_X86_XAX, cw);
}

static void
gum_exec_ctx_write_stack_restore (GumStackPolicy policy,
                                  GumX86Writer * cw)
{
  gum_x86_writer_put_pop_reg (cw, GUM_X86_XSP);
}

static void
gum_exec_ctx_write_load_frame (GumExecCtx * ctx,
                               GumX86Reg reg,
                               GumX86Writer * cw)
{
  if (ctx->stalker->uses_thread_cells)
  {
    gum_write_mov_reg_thread_ptr (cw, reg,
        gum_thread_cell_layout (ctx->store->ctx_slot,
            GUM_EXEC_CTX_CELL_FRAME));
    gum_x86_writer_put_bswap_reg (cw, reg);
  }
  else
  {
    gum_x86_writer_put_mov_reg_address (cw, reg, GUM_ADDRESS (ctx->frame));
  }
}

static void
gum_exec_ctx_write_load_current_ctx (GumExecCtx * ctx,
                                     GumX86Reg reg,
                                     GumX86Writer * cw)
{
  gum_exec_ctx_write_load_frame (ctx, reg, cw);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, reg, reg, sizeof (gpointer));
}

static void
gum_exec_ctx_write_load_ctx_from_frame (GumPrologType type,
                                        GumX86Reg reg,
                                        GumX86Writer * cw)
{
  gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, reg, GUM_X86_XBX,
      gum_prolog_app_stack_offset (type) + sizeof (gpointer));
}

static void
gum_exec_ctx_write_load_app_stack_from_frame (GumPrologType type,
                                              GumX86Reg reg,
                                              GumX86Writer * cw)
{
  gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, reg, GUM_X86_XBX,
      gum_prolog_app_stack_offset (type));
}

static void
gum_exec_ctx_write_load_native_return_from_frame (GumPrologType type,
                                                  GumX86Reg reg,
                                                  GumX86Writer * cw)
{
  gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, reg, GUM_X86_XBX,
      gum_prolog_app_stack_offset (type) + GUM_FRAME_NATIVE_RETURN_OFFSET);
}

static gsize
gum_prolog_app_stack_offset (GumPrologType type)
{
  switch (type)
  {
    case GUM_PROLOG_IC:
      return GUM_IC_PROLOG_APP_STACK_OFFSET;
    case GUM_PROLOG_MINIMAL:
      return GUM_MINIMAL_PROLOG_APP_STACK_OFFSET;
    case GUM_PROLOG_FULL:
      return GUM_FULL_PROLOG_APP_STACK_OFFSET;
    default:
      g_assert_not_reached ();
      return 0;
  }
}

static void
gum_exec_ctx_write_push_real_return_address_in_frame (GumPrologType type,
                                                      GumX86Reg frame_reg,
                                                      GumX86Reg scratch_reg,
                                                      GumAddress ret_address,
                                                      GumX86Writer * cw)
{
  const gsize app_stack_offset = gum_prolog_app_stack_offset (type);

  gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_XAX, frame_reg,
      app_stack_offset);
  gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_XAX, GUM_X86_XAX,
      -(gssize) sizeof (gpointer));
  gum_x86_writer_put_mov_reg_offset_ptr_reg (cw, frame_reg, app_stack_offset,
      GUM_X86_XAX);
  gum_x86_writer_put_mov_reg_address (cw, scratch_reg, ret_address);
  gum_x86_writer_put_mov_reg_ptr_reg (cw, GUM_X86_XAX, scratch_reg);
}

static void
gum_exec_ctx_write_spill (GumExecCtx * ctx,
                          GumX86Reg reg,
                          GumX86Writer * cw)
{
  if (ctx->stalker->uses_thread_cells)
  {
    gum_write_mov_thread_ptr_reg (cw,
        gum_thread_cell_layout (ctx->store->ctx_slot,
            GUM_EXEC_CTX_CELL_SPILL), reg);
  }
  else if (!gum_x86_writer_put_mov_near_ptr_reg (cw,
      GUM_ADDRESS (&gum_exec_ctx_get_embedded_cells (ctx, cw)->spill), reg))
  {
    g_assert_not_reached ();
  }
}

static void
gum_exec_ctx_write_unspill (GumExecCtx * ctx,
                            GumX86Reg reg,
                            GumX86Writer * cw)
{
  if (ctx->stalker->uses_thread_cells)
  {
    gum_write_mov_reg_thread_ptr (cw, reg,
        gum_thread_cell_layout (ctx->store->ctx_slot,
            GUM_EXEC_CTX_CELL_SPILL));
  }
  else if (!gum_x86_writer_put_mov_reg_near_ptr (cw, reg,
      GUM_ADDRESS (&gum_exec_ctx_get_embedded_cells (ctx, cw)->spill)))
  {
    g_assert_not_reached ();
  }
}

static void
gum_exec_ctx_write_jmp_spilled (GumExecCtx * ctx,
                                GumX86Writer * cw)
{
  if (ctx->stalker->uses_thread_cells)
  {
    gum_write_jmp_thread_ptr (cw,
        gum_thread_cell_layout (ctx->store->ctx_slot,
            GUM_EXEC_CTX_CELL_SPILL));
  }
  else
  {
    gum_x86_writer_put_jmp_near_ptr (cw,
        GUM_ADDRESS (&gum_exec_ctx_get_embedded_cells (ctx, cw)->spill));
  }
}

static void
gum_exec_ctx_write_jmp_user_data_saved (GumExecCtx * ctx,
                                        GumX86Writer * cw)
{
  if (ctx->stalker->uses_thread_cells)
  {
    gum_write_jmp_thread_ptr (cw,
        gum_thread_cell_layout (ctx->store->ctx_slot,
            GUM_EXEC_CTX_CELL_USER_DATA_SAVE));
  }
  else
  {
    gum_x86_writer_put_jmp_near_ptr (cw, GUM_ADDRESS (
        &gum_exec_ctx_get_embedded_cells (ctx, cw)->user_data_save));
  }
}

static GumEmbeddedCells *
gum_exec_ctx_get_embedded_cells (GumExecCtx * ctx,
                                 GumX86Writer * cw)
{
  const guint8 * code = GSIZE_TO_POINTER (cw->pc);
  const guint8 * thunks = ctx->thunks;
  GumStoreRange * range;

  if (code >= thunks && code < thunks + ctx->stalker->thunks_size)
    return &ctx->thunk_cells;

  range = ctx->store->range;
  while (!_gum_store_range_contains_code (range, code))
    range = range->next;

  return (GumEmbeddedCells *) ((guint8 *) range + GUM_EMBEDDED_CELLS_OFFSET);
}

static void
gum_exec_ctx_write_resume (GumExecCtx * ctx,
                           GumPrologType type,
                           GumStackPolicy policy,
                           GumX86Writer * cw)
{
  gum_exec_ctx_write_load_ctx_from_frame (type, GUM_X86_XAX, cw);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_XAX, GUM_X86_XAX,
      G_STRUCT_OFFSET (GumExecCtx, resume_at));
  gum_exec_ctx_write_spill (ctx, GUM_X86_XAX, cw);
  gum_exec_ctx_write_epilog (ctx, type, policy, cw);
}

static void
gum_write_relocated_insn (GumExecCtx * ctx,
                          GumX86Relocator * rl)
{
  if (ctx->stalker->uses_thread_cells)
  {
    const GumThreadCellLayout * spill = gum_thread_cell_layout (
        ctx->store->ctx_slot, GUM_EXEC_CTX_CELL_SPILL);

    _gum_x86_relocator_write_one_no_label_spilling_to (rl,
        gum_thread_cell_segment (spill), gum_thread_cell_displacement (spill));
  }
  else
  {
    gum_x86_relocator_write_one_no_label (rl);
  }
}

gsize
_gum_exec_ctx_put_helper (GumExecCtx * ctx,
                          guint helper,
                          GumCodeSlab * code_slab,
                          gpointer code)
{
  GumX86Writer * cw = &ctx->store->writers.code_writer;

  gum_reset_store_writer (cw, ctx->store, code_slab->pool, code);

  gum_helper_writers[helper] (ctx, cw);

  gum_x86_writer_flush (cw);

  return gum_x86_writer_offset (cw);
}

static void
gum_exec_ctx_write_minimal_prolog_helper (GumExecCtx * ctx,
                                          GumX86Writer * cw)
{
  gum_exec_ctx_write_prolog_helper (ctx, GUM_PROLOG_MINIMAL, cw);
}

static void
gum_exec_ctx_write_minimal_epilog_helper (GumExecCtx * ctx,
                                          GumX86Writer * cw)
{
  gum_exec_ctx_write_epilog_helper (ctx, GUM_PROLOG_MINIMAL, cw);
}

static void
gum_exec_ctx_write_full_prolog_helper (GumExecCtx * ctx,
                                       GumX86Writer * cw)
{
  gum_exec_ctx_write_prolog_helper (ctx, GUM_PROLOG_FULL, cw);
}

static void
gum_exec_ctx_write_full_epilog_helper (GumExecCtx * ctx,
                                       GumX86Writer * cw)
{
  gum_exec_ctx_write_epilog_helper (ctx, GUM_PROLOG_FULL, cw);
}

static void
gum_exec_ctx_write_prolog_helper (GumExecCtx * ctx,
                                  GumPrologType type,
                                  GumX86Writer * cw)
{
  guint8 fxsave[] = {
    0x0f, 0xae, 0x04, 0x24 /* fxsave [esp] */
  };
  guint8 upper_ymm_saver[] = {
#if GLIB_SIZEOF_VOID_P == 8
    /* vextracti128 ymm0..ymm15, [rsp+0x0]..[rsp+0xF0], 1 */
    0xc4, 0xe3, 0x7d, 0x39, 0x04, 0x24, 0x01,
    0xc4, 0xe3, 0x7d, 0x39, 0x4c, 0x24, 0x10, 0x01,
    0xc4, 0xe3, 0x7d, 0x39, 0x54, 0x24, 0x20, 0x01,
    0xc4, 0xe3, 0x7d, 0x39, 0x5c, 0x24, 0x30, 0x01,
    0xc4, 0xe3, 0x7d, 0x39, 0x64, 0x24, 0x40, 0x01,
    0xc4, 0xe3, 0x7d, 0x39, 0x6c, 0x24, 0x50, 0x01,
    0xc4, 0xe3, 0x7d, 0x39, 0x74, 0x24, 0x60, 0x01,
    0xc4, 0xe3, 0x7d, 0x39, 0x7c, 0x24, 0x70, 0x01,
    0xc4, 0x63, 0x7d, 0x39, 0x84, 0x24, 0x80, 0x00, 0x00, 0x00, 0x01,
    0xc4, 0x63, 0x7d, 0x39, 0x8c, 0x24, 0x90, 0x00, 0x00, 0x00, 0x01,
    0xc4, 0x63, 0x7d, 0x39, 0x94, 0x24, 0xa0, 0x00, 0x00, 0x00, 0x01,
    0xc4, 0x63, 0x7d, 0x39, 0x9c, 0x24, 0xb0, 0x00, 0x00, 0x00, 0x01,
    0xc4, 0x63, 0x7d, 0x39, 0xa4, 0x24, 0xc0, 0x00, 0x00, 0x00, 0x01,
    0xc4, 0x63, 0x7d, 0x39, 0xac, 0x24, 0xd0, 0x00, 0x00, 0x00, 0x01,
    0xc4, 0x63, 0x7d, 0x39, 0xb4, 0x24, 0xe0, 0x00, 0x00, 0x00, 0x01,
    0xc4, 0x63, 0x7d, 0x39, 0xbc, 0x24, 0xf0, 0x00, 0x00, 0x00, 0x01
#else
    /* vextracti128 ymm0..ymm7, [esp+0x0]..[esp+0x70], 1 */
    0xc4, 0xe3, 0x7d, 0x39, 0x04, 0x24, 0x01,
    0xc4, 0xe3, 0x7d, 0x39, 0x4c, 0x24, 0x10, 0x01,
    0xc4, 0xe3, 0x7d, 0x39, 0x54, 0x24, 0x20, 0x01,
    0xc4, 0xe3, 0x7d, 0x39, 0x5c, 0x24, 0x30, 0x01,
    0xc4, 0xe3, 0x7d, 0x39, 0x64, 0x24, 0x40, 0x01,
    0xc4, 0xe3, 0x7d, 0x39, 0x6c, 0x24, 0x50, 0x01,
    0xc4, 0xe3, 0x7d, 0x39, 0x74, 0x24, 0x60, 0x01,
    0xc4, 0xe3, 0x7d, 0x39, 0x7c, 0x24, 0x70, 0x01
#endif
  };

  gum_x86_writer_put_pushfx (cw);
  gum_x86_writer_put_cld (cw); /* C ABI mandates this */

  if (type == GUM_PROLOG_MINIMAL)
  {
    gum_x86_writer_put_push_reg (cw, GUM_X86_XAX);

    gum_x86_writer_put_push_reg (cw, GUM_X86_XCX);
    gum_x86_writer_put_push_reg (cw, GUM_X86_XDX);
    gum_x86_writer_put_push_reg (cw, GUM_X86_XBX);

#if GLIB_SIZEOF_VOID_P == 8
    gum_x86_writer_put_push_reg (cw, GUM_X86_XSI);
    gum_x86_writer_put_push_reg (cw, GUM_X86_XDI);
    gum_x86_writer_put_push_reg (cw, GUM_X86_R8);
    gum_x86_writer_put_push_reg (cw, GUM_X86_R9);
    gum_x86_writer_put_push_reg (cw, GUM_X86_R10);
    gum_x86_writer_put_push_reg (cw, GUM_X86_R11);
#endif
  }
  else /* GUM_PROLOG_FULL */
  {
    gum_x86_writer_put_sub_reg_imm (cw, GUM_X86_XSP,
        sizeof (((GumCpuContext *) NULL)->xmm)); /* GumCpuContext.xmm */
    gum_x86_writer_put_pushax (cw); /* All of GumCpuContext except xip/xmm */
    /* GumCpuContext.xip gets filled out later */
    gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_XSP, GUM_X86_XSP,
        -(gssize) sizeof (gpointer));

    gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_XAX,
        GUM_X86_XSP, GUM_FULL_PROLOG_APP_STACK_OFFSET);
    gum_x86_writer_put_mov_reg_offset_ptr_reg (cw,
        GUM_X86_XSP, GUM_CPU_CONTEXT_OFFSET_XSP,
        GUM_X86_XAX);
  }

  gum_x86_writer_put_mov_reg_reg (cw, GUM_X86_XBX, GUM_X86_XSP);
  gum_x86_writer_put_and_reg_u32 (cw, GUM_X86_XSP, (guint32) ~(16 - 1));
  gum_x86_writer_put_sub_reg_imm (cw, GUM_X86_XSP, 512);
  gum_x86_writer_put_bytes (cw, fxsave, sizeof (fxsave));

  if (type == GUM_PROLOG_FULL)
  {
    gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_XAX,
        GUM_X86_XSP, GUM_FXSAVE_OFFSET_XMM);
    gum_x86_writer_put_mov_reg_offset_ptr_reg (cw,
        GUM_X86_XBX, G_STRUCT_OFFSET (GumCpuContext, xmm),
        GUM_X86_XAX);
  }

  if ((ctx->stalker->cpu_features & GUM_CPU_AVX2) != 0)
  {
    gum_x86_writer_put_sub_reg_imm (cw, GUM_X86_XSP, 0x100);
    gum_x86_writer_put_bytes (cw, upper_ymm_saver, sizeof (upper_ymm_saver));

#if GLIB_SIZEOF_VOID_P == 8
    if ((ctx->stalker->cpu_features & GUM_CPU_AVX512) != 0)
    {
      guint i;

      gum_x86_writer_put_sub_reg_imm (cw, GUM_X86_XSP, 16 * 32);
      for (i = 0; i != 16; i++)
        gum_x86_writer_put_vextracti64x4_reg_offset_ptr_zmm (cw, GUM_X86_XSP,
            i * 32, i, 1);

      gum_x86_writer_put_sub_reg_imm (cw, GUM_X86_XSP, 16 * 64);
      for (i = 16; i != 32; i++)
        gum_x86_writer_put_vmovdqu64_reg_offset_ptr_zmm (cw, GUM_X86_XSP,
            (i - 16) * 64, i);

      gum_x86_writer_put_sub_reg_imm (cw, GUM_X86_XSP, 8 * 8);
      for (i = 0; i != 8; i++)
        gum_x86_writer_put_kmovq_reg_offset_ptr_kreg (cw, GUM_X86_XSP,
            i * 8, i);
    }
#endif
  }

  /* Jump to our caller but leave it on the stack */
  gum_x86_writer_put_jmp_reg_offset_ptr (cw,
      GUM_X86_XBX, (type == GUM_PROLOG_MINIMAL)
          ? GUM_MINIMAL_PROLOG_RETURN_OFFSET
          : GUM_FULL_PROLOG_RETURN_OFFSET);
}

static void
gum_exec_ctx_write_epilog_helper (GumExecCtx * ctx,
                                  GumPrologType type,
                                  GumX86Writer * cw)
{
  guint8 fxrstor[] = {
    0x0f, 0xae, 0x0c, 0x24 /* fxrstor [esp] */
  };
  guint8 upper_ymm_restorer[] = {
#if GLIB_SIZEOF_VOID_P == 8
    /* vinserti128 ymm0..ymm15, ymm0..ymm15, [rsp+0x0]..[rsp+0xF0], 1 */
    0xc4, 0xe3, 0x7d, 0x38, 0x04, 0x24, 0x01,
    0xc4, 0xe3, 0x75, 0x38, 0x4c, 0x24, 0x10, 0x01,
    0xc4, 0xe3, 0x6d, 0x38, 0x54, 0x24, 0x20, 0x01,
    0xc4, 0xe3, 0x65, 0x38, 0x5c, 0x24, 0x30, 0x01,
    0xc4, 0xe3, 0x5d, 0x38, 0x64, 0x24, 0x40, 0x01,
    0xc4, 0xe3, 0x55, 0x38, 0x6c, 0x24, 0x50, 0x01,
    0xc4, 0xe3, 0x4d, 0x38, 0x74, 0x24, 0x60, 0x01,
    0xc4, 0xe3, 0x45, 0x38, 0x7c, 0x24, 0x70, 0x01,
    0xc4, 0x63, 0x3d, 0x38, 0x84, 0x24, 0x80, 0x00, 0x00, 0x00, 0x01,
    0xc4, 0x63, 0x35, 0x38, 0x8c, 0x24, 0x90, 0x00, 0x00, 0x00, 0x01,
    0xc4, 0x63, 0x2d, 0x38, 0x94, 0x24, 0xa0, 0x00, 0x00, 0x00, 0x01,
    0xc4, 0x63, 0x25, 0x38, 0x9c, 0x24, 0xb0, 0x00, 0x00, 0x00, 0x01,
    0xc4, 0x63, 0x1d, 0x38, 0xa4, 0x24, 0xc0, 0x00, 0x00, 0x00, 0x01,
    0xc4, 0x63, 0x15, 0x38, 0xac, 0x24, 0xd0, 0x00, 0x00, 0x00, 0x01,
    0xc4, 0x63, 0x0d, 0x38, 0xb4, 0x24, 0xe0, 0x00, 0x00, 0x00, 0x01,
    0xc4, 0x63, 0x05, 0x38, 0xbc, 0x24, 0xf0, 0x00, 0x00, 0x00, 0x01
#else
    /* vinserti128 ymm0..ymm7, ymm0..ymm7, [esp+0x0]..[esp+0x70], 1 */
    0xc4, 0xe3, 0x7d, 0x38, 0x04, 0x24, 0x01,
    0xc4, 0xe3, 0x75, 0x38, 0x4c, 0x24, 0x10, 0x01,
    0xc4, 0xe3, 0x6d, 0x38, 0x54, 0x24, 0x20, 0x01,
    0xc4, 0xe3, 0x65, 0x38, 0x5c, 0x24, 0x30, 0x01,
    0xc4, 0xe3, 0x5d, 0x38, 0x64, 0x24, 0x40, 0x01,
    0xc4, 0xe3, 0x55, 0x38, 0x6c, 0x24, 0x50, 0x01,
    0xc4, 0xe3, 0x4d, 0x38, 0x74, 0x24, 0x60, 0x01,
    0xc4, 0xe3, 0x45, 0x38, 0x7c, 0x24, 0x70, 0x01
#endif
  };

  /* Store our caller in the return address created by the prolog */
  gum_x86_writer_put_pop_reg (cw, GUM_X86_XAX);
  gum_x86_writer_put_mov_reg_offset_ptr_reg (cw,
      GUM_X86_XBX, (type == GUM_PROLOG_MINIMAL)
          ? GUM_MINIMAL_PROLOG_RETURN_OFFSET
          : GUM_FULL_PROLOG_RETURN_OFFSET,
      GUM_X86_XAX);

  if ((ctx->stalker->cpu_features & GUM_CPU_AVX2) != 0)
  {
#if GLIB_SIZEOF_VOID_P == 8
    if ((ctx->stalker->cpu_features & GUM_CPU_AVX512) != 0)
    {
      guint i;

      for (i = 0; i != 8; i++)
        gum_x86_writer_put_kmovq_kreg_reg_offset_ptr (cw, i, GUM_X86_XSP,
            i * 8);
      gum_x86_writer_put_add_reg_imm (cw, GUM_X86_XSP, 8 * 8);

      for (i = 16; i != 32; i++)
        gum_x86_writer_put_vmovdqu64_zmm_reg_offset_ptr (cw, i, GUM_X86_XSP,
            (i - 16) * 64);
      gum_x86_writer_put_add_reg_imm (cw, GUM_X86_XSP, 16 * 64);

      for (i = 0; i != 16; i++)
        gum_x86_writer_put_vinserti64x4_zmm_reg_offset_ptr (cw, i, GUM_X86_XSP,
            i * 32, 1);
      gum_x86_writer_put_add_reg_imm (cw, GUM_X86_XSP, 16 * 32);
    }
#endif
    gum_x86_writer_put_bytes (cw, upper_ymm_restorer,
        sizeof (upper_ymm_restorer));
    gum_x86_writer_put_add_reg_imm (cw, GUM_X86_XSP, 0x100);
  }

  gum_x86_writer_put_bytes (cw, fxrstor, sizeof (fxrstor));
  gum_x86_writer_put_mov_reg_reg (cw, GUM_X86_XSP, GUM_X86_XBX);

  if (type == GUM_PROLOG_MINIMAL)
  {
#if GLIB_SIZEOF_VOID_P == 8
    gum_x86_writer_put_pop_reg (cw, GUM_X86_R11);
    gum_x86_writer_put_pop_reg (cw, GUM_X86_R10);
    gum_x86_writer_put_pop_reg (cw, GUM_X86_R9);
    gum_x86_writer_put_pop_reg (cw, GUM_X86_R8);
    gum_x86_writer_put_pop_reg (cw, GUM_X86_XDI);
    gum_x86_writer_put_pop_reg (cw, GUM_X86_XSI);
#endif

    gum_x86_writer_put_pop_reg (cw, GUM_X86_XBX);
    gum_x86_writer_put_pop_reg (cw, GUM_X86_XDX);
    gum_x86_writer_put_pop_reg (cw, GUM_X86_XCX);
    gum_x86_writer_put_pop_reg (cw, GUM_X86_XAX);
  }
  else /* GUM_PROLOG_FULL */
  {
    gum_x86_writer_put_pop_reg (cw, GUM_X86_XAX); /* Discard
                                                     GumCpuContext.xip */
    gum_x86_writer_put_popax (cw);
    gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_XSP, GUM_X86_XSP,
        sizeof (((GumCpuContext *) NULL)->xmm)); /* Discard GumCpuContext.xmm */
  }

  gum_x86_writer_put_popfx (cw);
  gum_x86_writer_put_ret (cw);
}

static void
gum_exec_ctx_write_invalidator (GumExecCtx * ctx,
                                GumX86Writer * cw)
{
  gum_exec_ctx_write_far_entry (ctx, cw);

  gum_exec_ctx_write_unspill (ctx, GUM_X86_XAX, cw);

  gum_exec_ctx_write_prolog (ctx, GUM_PROLOG_MINIMAL, GUM_STACK_SWITCH, cw);

  gum_exec_ctx_write_restore_user_data_reg (ctx, GUM_X86_XAX, cw);
  gum_exec_ctx_write_load_ctx_from_frame (GUM_PROLOG_MINIMAL,
      GUM_X86_CTX_ARG_REG, cw);
  gum_x86_writer_put_call_address_with_aligned_arguments (cw,
      GUM_CALL_CAPI, GUM_ADDRESS (gum_exec_ctx_recompile_and_switch_block), 2,
      GUM_ARG_REGISTER, GUM_X86_CTX_ARG_REG,
      GUM_ARG_REGISTER, GUM_X86_XAX);

  gum_exec_ctx_write_resume (ctx, GUM_PROLOG_MINIMAL, GUM_STACK_SWITCH, cw);
  gum_exec_ctx_write_jmp_spilled (ctx, cw);
}

static void
gum_exec_ctx_write_far_entry (GumExecCtx * ctx,
                              GumX86Writer * cw)
{
  gconstpointer gate = cw->code + 1;

  gum_exec_ctx_write_save_user_data_reg (ctx, GUM_X86_XAX, cw);
  gum_exec_ctx_write_load_frame (ctx, GUM_X86_XAX, cw);
  gum_x86_writer_put_mov_reg_ptr_reg (cw, GUM_X86_XAX, GUM_X86_XSP);
  gum_x86_writer_put_mov_reg_reg (cw, GUM_X86_XSP, GUM_X86_XAX);
  gum_x86_writer_put_push_reg (cw, GUM_X86_XCX);

  gum_exec_ctx_write_restore_user_data_reg (ctx, GUM_X86_XCX, cw);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_XCX, GUM_X86_XCX,
      G_STRUCT_OFFSET (GumExecBlock, far_target));
  gum_x86_writer_put_jcc_short_label (cw, X86_INS_JRCXZ, gate, GUM_NO_HINT);

  gum_exec_ctx_write_save_user_data_reg (ctx, GUM_X86_XCX, cw);
  gum_x86_writer_put_pop_reg (cw, GUM_X86_XCX);
  gum_x86_writer_put_pop_reg (cw, GUM_X86_XSP);
  gum_exec_ctx_write_unspill (ctx, GUM_X86_XAX, cw);
  gum_exec_ctx_write_jmp_user_data_saved (ctx, cw);

  gum_x86_writer_put_label (cw, gate);
  gum_x86_writer_put_pop_reg (cw, GUM_X86_XCX);
  gum_x86_writer_put_pop_reg (cw, GUM_X86_XSP);
}

static void
gum_exec_ctx_write_excluded_call_continuation (GumExecCtx * ctx,
                                               GumX86Writer * cw)
{
  gconstpointer hit = cw->code + 1;
  gconstpointer slow = cw->code + 2;
  const gssize frame_offset = GUM_IC_PROLOG_APP_STACK_OFFSET;

  gum_x86_writer_put_mov_reg_offset_ptr_reg (cw, GUM_X86_XBX,
      frame_offset + GUM_FRAME_SCRATCH_OFFSET, GUM_X86_XAX);

  gum_exec_ctx_write_load_ctx_from_frame (GUM_PROLOG_IC, GUM_X86_XAX, cw);
  gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_XAX, GUM_X86_XAX,
      G_STRUCT_OFFSET (GumExecCtx, pending_calls));
  gum_x86_writer_put_dec_reg_ptr (cw, GUM_X86_PTR_DWORD, GUM_X86_XAX);

  gum_exec_ctx_write_load_ctx_from_frame (GUM_PROLOG_IC, GUM_X86_XAX, cw);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_EAX, GUM_X86_XAX,
      G_STRUCT_OFFSET (GumExecCtx, state));
  gum_x86_writer_put_cmp_reg_i32 (cw, GUM_X86_EAX,
      GUM_EXEC_CTX_UNFOLLOW_PENDING);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_XAX, GUM_X86_XBX,
      frame_offset + GUM_FRAME_SCRATCH_OFFSET);
  gum_x86_writer_put_jcc_near_label (cw, X86_INS_JE, slow, GUM_NO_HINT);

  gum_write_branch_target_lookup (ctx->store->branch_target_index_bits,
      GUM_INLINE_CACHE_FALLBACK_JUMP_TARGETS, hit, cw);

  gum_x86_writer_put_label (cw, slow);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_XBX, GUM_X86_XSP,
      frame_offset + sizeof (gpointer));
  gum_x86_writer_put_mov_reg_offset_ptr_reg (cw, GUM_X86_XBX,
      G_STRUCT_OFFSET (GumExecCtx, resume_at), GUM_X86_XAX);
  gum_exec_ctx_write_epilog (ctx, GUM_PROLOG_IC, GUM_STACK_SWITCH, cw);
  gum_exec_ctx_write_prolog (ctx, GUM_PROLOG_MINIMAL, GUM_STACK_SWITCH, cw);
  gum_exec_ctx_write_load_ctx_from_frame (GUM_PROLOG_MINIMAL,
      GUM_X86_CTX_ARG_REG, cw);
  gum_x86_writer_put_call_reg_offset_ptr_with_aligned_arguments (cw,
      GUM_CALL_CAPI, GUM_X86_CTX_ARG_REG,
      G_STRUCT_OFFSET (GumExecCtx, return_from_excluded_call_impl), 1,
      GUM_ARG_REGISTER, GUM_X86_CTX_ARG_REG);
  gum_exec_ctx_write_resume (ctx, GUM_PROLOG_MINIMAL, GUM_STACK_SWITCH, cw);
  gum_exec_ctx_write_jmp_spilled (ctx, cw);

  gum_x86_writer_put_label (cw, hit);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_XAX, GUM_X86_XBX,
      G_STRUCT_OFFSET (GumIcEntry, code_start));
  gum_exec_ctx_write_spill (ctx, GUM_X86_XAX, cw);
  gum_exec_ctx_write_epilog (ctx, GUM_PROLOG_IC, GUM_STACK_SWITCH, cw);
  gum_exec_ctx_write_jmp_spilled (ctx, cw);
}

static void
gum_exec_ctx_write_excluded_call_helper (GumExecCtx * ctx,
                                         GumX86Writer * cw)
{
  GumCodeStore * store = ctx->store;
  gconstpointer probe = cw->code + 1;
  gconstpointer hit = cw->code + 2;
  gconstpointer miss = cw->code + 3;

  gum_exec_ctx_write_spill (ctx, GUM_X86_XAX, cw);
  gum_x86_writer_put_push_reg (cw, GUM_X86_XCX);
  gum_x86_writer_put_push_reg (cw, GUM_X86_XDX);

  gum_exec_ctx_write_load_ctx_from_frame (GUM_PROLOG_IC, GUM_X86_XAX, cw);
  gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_XAX, GUM_X86_XAX,
      G_STRUCT_OFFSET (GumExecCtx, pending_calls));
  gum_x86_writer_put_inc_reg_ptr (cw, GUM_X86_PTR_DWORD, GUM_X86_XAX);

  if ((store->key.sink_mask & (GUM_CALL | GUM_RET)) != 0)
  {
    gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_XAX, GUM_X86_XBX,
        gum_prolog_app_stack_offset (GUM_PROLOG_IC) + GUM_FRAME_DEPTH_OFFSET);
    gum_x86_writer_put_dec_reg_ptr (cw, GUM_X86_PTR_DWORD, GUM_X86_XAX);
  }

  gum_exec_ctx_write_load_app_stack_from_frame (GUM_PROLOG_IC, GUM_X86_XCX,
      cw);
  gum_x86_writer_put_mov_reg_reg_ptr (cw, GUM_X86_XCX, GUM_X86_XCX);
  gum_x86_writer_put_mov_reg_reg (cw, GUM_X86_EDX, GUM_X86_ECX);
  gum_x86_writer_put_and_reg_u32 (cw, GUM_X86_EDX,
      ((guint32) 1 << GUM_STALKER_EXCLUDED_CALL_RETURN_INDEX_BITS) - 1);
  gum_exec_ctx_write_load_ctx_from_frame (GUM_PROLOG_IC, GUM_X86_XAX, cw);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_XAX, GUM_X86_XAX,
      G_STRUCT_OFFSET (GumExecCtx, excluded_call_returns));
  gum_x86_writer_put_mov_reg_base_index_scale_offset_ptr (cw, GUM_X86_XAX,
      GUM_X86_XAX, GUM_X86_XDX, sizeof (gpointer), 0);

  gum_x86_writer_put_label (cw, probe);
  gum_x86_writer_put_test_reg_reg (cw, GUM_X86_XAX, GUM_X86_XAX);
  gum_x86_writer_put_jcc_short_label (cw, X86_INS_JE, miss, GUM_NO_HINT);
  gum_x86_writer_put_cmp_reg_offset_ptr_reg (cw, GUM_X86_XAX,
      G_STRUCT_OFFSET (GumExcludedCallReturn, real_address), GUM_X86_XCX);
  gum_x86_writer_put_jcc_short_label (cw, X86_INS_JE, hit, GUM_NO_HINT);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_XAX, GUM_X86_XAX,
      G_STRUCT_OFFSET (GumExcludedCallReturn, next));
  gum_x86_writer_put_jmp_short_label (cw, probe);

  gum_x86_writer_put_label (cw, hit);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_XCX, GUM_X86_XAX,
      G_STRUCT_OFFSET (GumExcludedCallReturn, continuation));
  gum_exec_ctx_write_load_app_stack_from_frame (GUM_PROLOG_IC, GUM_X86_XAX,
      cw);
  gum_x86_writer_put_mov_reg_ptr_reg (cw, GUM_X86_XAX, GUM_X86_XCX);
  gum_x86_writer_put_pop_reg (cw, GUM_X86_XDX);
  gum_x86_writer_put_pop_reg (cw, GUM_X86_XCX);
  gum_exec_ctx_write_epilog (ctx, GUM_PROLOG_IC, GUM_STACK_SWITCH, cw);
  gum_exec_ctx_write_jmp_spilled (ctx, cw);

  gum_x86_writer_put_label (cw, miss);
  gum_exec_ctx_write_load_ctx_from_frame (GUM_PROLOG_IC, GUM_X86_XCX, cw);
  gum_exec_ctx_write_unspill (ctx, GUM_X86_XAX, cw);
  gum_x86_writer_put_mov_reg_offset_ptr_reg (cw, GUM_X86_XCX,
      G_STRUCT_OFFSET (GumExecCtx, resume_at), GUM_X86_XAX);
  gum_x86_writer_put_pop_reg (cw, GUM_X86_XDX);
  gum_x86_writer_put_pop_reg (cw, GUM_X86_XCX);
  gum_exec_ctx_write_epilog (ctx, GUM_PROLOG_IC, GUM_STACK_SWITCH, cw);
  gum_exec_ctx_write_prolog (ctx, GUM_PROLOG_MINIMAL, GUM_STACK_SWITCH, cw);
  gum_exec_ctx_write_load_ctx_from_frame (GUM_PROLOG_MINIMAL,
      GUM_X86_CTX_ARG_REG, cw);
  gum_exec_ctx_write_load_app_stack_from_frame (GUM_PROLOG_MINIMAL,
      GUM_X86_XAX, cw);
  gum_x86_writer_put_call_reg_offset_ptr_with_aligned_arguments (cw,
      GUM_CALL_CAPI, GUM_X86_CTX_ARG_REG,
      G_STRUCT_OFFSET (GumExecCtx, continue_excluded_call_impl), 2,
      GUM_ARG_REGISTER, GUM_X86_CTX_ARG_REG,
      GUM_ARG_REGISTER, GUM_X86_XAX);
  gum_exec_ctx_write_resume (ctx, GUM_PROLOG_MINIMAL, GUM_STACK_SWITCH, cw);
  gum_exec_ctx_write_jmp_spilled (ctx, cw);
}

static void
gum_exec_ctx_get_branch_target_address (GumExecCtx * ctx,
                                        const GumBranchTarget * target,
                                        GumGeneratorContext * gc,
                                        GumX86Writer * cw)
{
  if (!target->is_indirect)
  {
    if (target->base == X86_REG_INVALID)
    {
      gum_x86_writer_put_mov_reg_address (cw, GUM_X86_XAX,
          GUM_ADDRESS (target->absolute_address));
    }
    else
    {
      gum_exec_ctx_load_real_register_into (ctx, GUM_X86_XAX,
          gum_x86_reg_from_capstone (target->base), target->origin_ip, gc, cw);
    }
  }
  else if (target->base == X86_REG_INVALID && target->index == X86_REG_INVALID)
  {
    g_assert (target->scale == 1);
    g_assert (target->absolute_address != NULL);
    g_assert (target->relative_offset == 0);

#if GLIB_SIZEOF_VOID_P == 8
    if (target->pfx_seg == X86_REG_FS || target->pfx_seg == X86_REG_GS)
    {
      const guint8 mov_rax_sib_disp32[] = { 0x48, 0x8b, 0x04, 0x25 };
      const gint32 disp_le = GINT32_TO_LE ((gint32) GPOINTER_TO_SIZE (
          target->absolute_address));

      gum_write_segment_prefix (target->pfx_seg, cw);
      gum_x86_writer_put_bytes (cw, mov_rax_sib_disp32,
          sizeof (mov_rax_sib_disp32));
      gum_x86_writer_put_bytes (cw, (const guint8 *) &disp_le,
          sizeof (disp_le));
    }
    else
    {
      gum_x86_writer_put_mov_reg_address (cw, GUM_X86_XAX,
          GUM_ADDRESS (target->absolute_address));
      gum_x86_writer_put_mov_reg_reg_ptr (cw, GUM_X86_RAX, GUM_X86_RAX);
    }
#else
    gum_write_segment_prefix (target->pfx_seg, cw);
    gum_x86_writer_put_u8 (cw, 0xa1);
    gum_x86_writer_put_bytes (cw, (guint8 *) &target->absolute_address,
        sizeof (target->absolute_address));
#endif
  }
  else
  {
    gum_x86_writer_put_push_reg (cw, GUM_X86_XDX);

    gum_exec_ctx_load_real_register_into (ctx, GUM_X86_XAX,
        gum_x86_reg_from_capstone (target->base), target->origin_ip, gc, cw);
    gum_exec_ctx_load_real_register_into (ctx, GUM_X86_XDX,
        gum_x86_reg_from_capstone (target->index), target->origin_ip, gc, cw);
    gum_write_segment_prefix (target->pfx_seg, cw);
    gum_x86_writer_put_mov_reg_base_index_scale_offset_ptr (cw, GUM_X86_XAX,
        GUM_X86_XAX, GUM_X86_XDX, target->scale,
        target->relative_offset);

    gum_x86_writer_put_pop_reg (cw, GUM_X86_XDX);
  }
}

static void
gum_exec_ctx_load_real_register_into (GumExecCtx * ctx,
                                      GumX86Reg target_register,
                                      GumX86Reg source_register,
                                      gpointer ip,
                                      GumGeneratorContext * gc,
                                      GumX86Writer * cw)
{
  switch (gc->opened_prolog)
  {
    case GUM_PROLOG_MINIMAL:
      gum_exec_ctx_load_real_register_from_minimal_frame_into (ctx,
          target_register, source_register, ip, gc, cw);
      break;
    case GUM_PROLOG_FULL:
      gum_exec_ctx_load_real_register_from_full_frame_into (ctx,
          target_register, source_register, ip, gc, cw);
      break;
    case GUM_PROLOG_IC:
      gum_exec_ctx_load_real_register_from_ic_frame_into (ctx, target_register,
          source_register, ip, gc, cw);
      break;
    default:
      g_assert_not_reached ();
      break;
  }
}

static void
gum_exec_ctx_load_real_register_from_minimal_frame_into (
    GumExecCtx * ctx,
    GumX86Reg target_register,
    GumX86Reg source_register,
    gpointer ip,
    GumGeneratorContext * gc,
    GumX86Writer * cw)
{
  GumX86Reg source_meta;

  source_meta = gum_x86_meta_reg_from_real_reg (source_register);

  if (source_meta >= GUM_X86_XAX && source_meta <= GUM_X86_XBX)
  {
    gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, target_register,
        GUM_X86_XBX,
        GUM_STATE_PRESERVE_TOPMOST_REGISTER_INDEX * sizeof (gpointer) -
        ((source_meta - GUM_X86_XAX) * sizeof (gpointer)));
  }
#if GLIB_SIZEOF_VOID_P == 8
  else if (source_meta >= GUM_X86_XSI && source_meta <= GUM_X86_XDI)
  {
    gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, target_register,
        GUM_X86_XBX,
        GUM_STATE_PRESERVE_TOPMOST_REGISTER_INDEX * sizeof (gpointer) -
        ((source_meta - 2 - GUM_X86_XAX) * sizeof (gpointer)));
  }
  else if (source_meta >= GUM_X86_R8 && source_meta <= GUM_X86_R11)
  {
    gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, target_register,
        GUM_X86_XBX,
        GUM_STATE_PRESERVE_TOPMOST_REGISTER_INDEX * sizeof (gpointer) -
        ((source_meta - 2 - GUM_X86_RAX) * sizeof (gpointer)));
  }
#endif
  else if (source_meta == GUM_X86_XSP)
  {
    gum_exec_ctx_write_load_app_stack_from_frame (GUM_PROLOG_MINIMAL,
        target_register, cw);
  }
  else if (source_meta == GUM_X86_XIP)
  {
    gum_x86_writer_put_mov_reg_address (cw, target_register, GUM_ADDRESS (ip));
  }
  else if (source_meta == GUM_X86_NONE)
  {
    gum_x86_writer_put_xor_reg_reg (cw, target_register, target_register);
  }
  else
  {
    gum_x86_writer_put_mov_reg_reg (cw, target_register, source_register);
  }
}

static void
gum_exec_ctx_load_real_register_from_full_frame_into (GumExecCtx * ctx,
                                                      GumX86Reg target_register,
                                                      GumX86Reg source_register,
                                                      gpointer ip,
                                                      GumGeneratorContext * gc,
                                                      GumX86Writer * cw)
{
  GumX86Reg source_meta;

  source_meta = gum_x86_meta_reg_from_real_reg (source_register);

  if (source_meta >= GUM_X86_XAX && source_meta <= GUM_X86_XBX)
  {
    gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, target_register,
        GUM_X86_XBX, GUM_FULL_PROLOG_GPR_TOP_OFFSET -
        ((source_meta - GUM_X86_XAX + 1) * sizeof (gpointer)));
  }
  else if (source_meta >= GUM_X86_XBP && source_meta <= GUM_X86_XDI)
  {
    gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, target_register,
        GUM_X86_XBX, GUM_FULL_PROLOG_GPR_TOP_OFFSET -
        ((source_meta - GUM_X86_XAX + 1) * sizeof (gpointer)));
  }
#if GLIB_SIZEOF_VOID_P == 8
  else if (source_meta >= GUM_X86_R8 && source_meta <= GUM_X86_R15)
  {
    gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, target_register,
        GUM_X86_XBX, GUM_FULL_PROLOG_GPR_TOP_OFFSET -
        ((source_meta - GUM_X86_RAX + 1) * sizeof (gpointer)));
  }
#endif
  else if (source_meta == GUM_X86_XSP)
  {
    gum_exec_ctx_write_load_app_stack_from_frame (GUM_PROLOG_FULL,
        target_register, cw);
  }
  else if (source_meta == GUM_X86_XIP)
  {
    gum_x86_writer_put_mov_reg_address (cw, target_register, GUM_ADDRESS (ip));
  }
  else if (source_meta == GUM_X86_NONE)
  {
    gum_x86_writer_put_xor_reg_reg (cw, target_register, target_register);
  }
  else
  {
    gum_x86_writer_put_mov_reg_reg (cw, target_register, source_register);
  }
}

static void
gum_exec_ctx_load_real_register_from_ic_frame_into (GumExecCtx * ctx,
                                                    GumX86Reg target_register,
                                                    GumX86Reg source_register,
                                                    gpointer ip,
                                                    GumGeneratorContext * gc,
                                                    GumX86Writer * cw)
{
  GumX86Reg source_meta;

  source_meta = gum_x86_meta_reg_from_real_reg (source_register);

  if (source_meta == GUM_X86_XAX)
  {
    gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, target_register, GUM_X86_XBX,
        2 * sizeof (gpointer));
  }
  else if (source_meta == GUM_X86_XBX)
  {
    gum_x86_writer_put_mov_reg_reg_ptr (cw, target_register, GUM_X86_XBX);
  }
  else if (source_meta == GUM_X86_XSP)
  {
    gum_exec_ctx_write_load_app_stack_from_frame (GUM_PROLOG_IC,
        target_register, cw);
  }
  else if (source_meta == GUM_X86_XIP)
  {
    gum_x86_writer_put_mov_reg_address (cw, target_register, GUM_ADDRESS (ip));
  }
  else if (source_meta == GUM_X86_NONE)
  {
    gum_x86_writer_put_xor_reg_reg (cw, target_register, target_register);
  }
  else
  {
    gum_x86_writer_put_mov_reg_reg (cw, target_register, source_register);
  }
}

void
_gum_exec_block_write_trampoline (GumExecBlock * block)
{
  GumCodeStore * store = block->store;
  GumX86Writer * cw = &store->writers.code_writer;
  gpointer trampoline = _gum_exec_block_get_trampoline (block);

  gum_reset_store_writer (cw, store, block->code_slab->pool, trampoline);

  if (store->stalker->uses_thread_cells)
  {
    gum_write_mov_thread_ptr_reg (cw,
        gum_thread_cell_layout (block->store->ctx_slot,
            GUM_EXEC_CTX_CELL_SPILL), GUM_X86_XAX);
  }
  else
  {
    gum_exec_ctx_write_spill (store->owner, GUM_X86_XAX, cw);
  }
#if GLIB_SIZEOF_VOID_P == 8
  if (cw->addressing == GUM_X86_ADDRESSING_SLOTTED)
    gum_x86_writer_put_mov_reg_address (cw, GUM_X86_RAX, GUM_ADDRESS (block));
  else if (_gum_stalker_can_jump (cw->pc + GUM_RIP_DISP32_OFFSET,
        GUM_ADDRESS (block)))
    gum_write_lea_xax_near_address (cw, GUM_ADDRESS (block));
  else
    gum_x86_writer_put_mov_reg_u64 (cw, GUM_X86_RAX, GUM_ADDRESS (block));
#else
  gum_x86_writer_put_mov_reg_address (cw, GUM_X86_EAX, GUM_ADDRESS (block));
#endif
  gum_x86_writer_put_nop_padding (cw, GUM_STALKER_TRAMPOLINE_SIZE -
      GUM_JMP_REL32_SIZE - gum_x86_writer_offset (cw));
  gum_write_jmp_rel32 (cw, GUM_ADDRESS (block->code_slab->invalidators[0]));

  gum_x86_writer_flush (cw);
  g_assert (gum_x86_writer_offset (cw) == GUM_STALKER_TRAMPOLINE_SIZE);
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

guint32
_gum_stalker_encode_jump (GumAddress field,
                          GumAddress target)
{
  if (target == 0)
    return 0;

  return GUINT32_TO_LE ((guint32) (target - (field + sizeof (guint32))));
}

gboolean
_gum_stalker_can_jump (GumAddress field,
                       GumAddress target)
{
#if GLIB_SIZEOF_VOID_P == 8
  const gint64 distance =
      (gint64) target - (gint64) (field + sizeof (guint32));

  return (guint64) ABS (distance) <= gum_jump_reach;
#else
  const gint32 distance = (gint32) (target - (field + sizeof (guint32)));

  return (guint32) ABS (distance) <= gum_jump_reach;
#endif
}

gsize
_gum_exec_ctx_put_far_link_stub (GumExecCtx * ctx,
                                 GumCodeSlab * code_slab,
                                 gpointer code,
                                 gpointer target)
{
  GumX86Writer * cw = &ctx->store->writers.code_writer;
  GumAddress body = GUM_ADDRESS (target) + GUM_STALKER_BODY_OFFSET;

  gum_reset_store_writer (cw, ctx->store, code_slab->pool, code);

#if GLIB_SIZEOF_VOID_P == 8
  if (cw->addressing == GUM_X86_ADDRESSING_SLOTTED ||
      _gum_stalker_can_jump (cw->pc + 1, body))
    gum_x86_writer_put_jmp_address (cw, body);
  else
    gum_write_jmp_far (cw, body);
#else
  gum_x86_writer_put_jmp_address (cw, body);
#endif

  gum_x86_writer_flush (cw);

  return gum_x86_writer_offset (cw);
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

GumCpuFeatures
_gum_stalker_query_code_features (GumStalker * self)
{
  return self->cpu_features & (GUM_CPU_AVX2 | GUM_CPU_AVX512);
}

GumAddress
_gum_stalker_get_recompile_impl (void)
{
  return GUM_ADDRESS (gum_exec_ctx_recompile_and_switch_block);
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

void
_gum_code_store_writers_init_logs (GumCodeStoreWriters * self)
{
  gum_metal_array_init (&self->code_references, sizeof (GumX86Reference));
  gum_metal_array_init (&self->slow_references, sizeof (GumX86Reference));
}

void
_gum_code_store_writers_clear_logs (GumCodeStoreWriters * self)
{
  gum_metal_array_free (&self->slow_references);
  gum_metal_array_free (&self->code_references);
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
  mark->code_literals = 0;
  mark->slow_literals = 0;
}

void
_gum_code_store_collect_references_since (GumCodeStore * self,
                                          const GumCodeReferenceMark * mark,
                                          GumMetalArray * references)
{
  GumCodeStoreWriters * writers = &self->writers;

  gum_append_code_references (references, &writers->code_references,
      mark->code_references);
  gum_append_code_references (references, &writers->slow_references,
      mark->slow_references);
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
    const GumX86Reference * entry = gum_metal_array_element_at (log, i);
    GumCodeReference * reference = gum_metal_array_append (references);

    if (entry->kind == GUM_X86_REFERENCE_ADDRESS)
    {
      reference->kind = GUM_CODE_REFERENCE_ADDRESS;
      reference->form = GUM_CACHED_FIXUP_FORM_SLOT;
    }
    else
    {
      reference->kind = GUM_CODE_REFERENCE_PC_RELATIVE;
      reference->form = (entry->size == 1)
          ? GUM_X86_FIXUP_FORM_REL8
          : GUM_X86_FIXUP_FORM_REL32;
    }
    reference->field = entry->field;
    reference->target = entry->target;
  }
}

void
_gum_code_store_log_address (GumCodeStore * self,
                             GumAddress field,
                             GumAddress target)
{
  GumX86Reference * reference;

  reference = gum_metal_array_append (&self->writers.code_references);
  reference->kind = GUM_X86_REFERENCE_ADDRESS;
  reference->size = sizeof (guint64);
  reference->field = field;
  reference->pc = field + sizeof (guint64);
  reference->target = target;
}

guint
_gum_stalker_measure_fixup_form (GumCachedFixupForm form)
{
  switch (form)
  {
    case GUM_X86_FIXUP_FORM_REL8:
      return sizeof (gint8);
    case GUM_X86_FIXUP_FORM_REL32:
      return sizeof (gint32);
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
  gint64 distance;

  switch (form)
  {
    case GUM_X86_FIXUP_FORM_REL8:
      distance = (gint64) target - (gint64) (field_address + sizeof (gint8));
      if (!GUM_IS_WITHIN_INT8_RANGE (distance))
        return FALSE;
      *field = (guint8) distance;
      return TRUE;
    case GUM_X86_FIXUP_FORM_REL32:
    {
      gint32 raw;

      distance = (gint64) target - (gint64) (field_address + sizeof (gint32));
      if (!GUM_IS_WITHIN_INT32_RANGE (distance))
        return FALSE;
      raw = GINT32_TO_LE ((gint32) distance);
      memcpy (field, &raw, sizeof (raw));
      return TRUE;
    }
    default:
      return FALSE;
  }
}

GumAddress
_gum_stalker_decode_jump (guint32 value,
                          GumAddress field)
{
  return field + sizeof (guint32) + (gint64) (gint32) GUINT32_FROM_LE (value);
}

gboolean
_gum_exec_block_enters_through (GumExecBlock * block,
                                gconstpointer target)
{
  const guint32 * field = _gum_exec_block_get_patch_point (block);

  return *field ==
      _gum_stalker_encode_jump (GUM_ADDRESS (field), GUM_ADDRESS (target));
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
  gum_cache_image_write_trampoline (recipe, templates);
  gum_cache_image_write_far_link_stub (recipe, templates);
  gum_cache_image_write_late_link_stub (recipe, templates);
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
  GumHelperLiterals literals;
  GumMetalArray references;
  GumX86Writer cw;
  guint i;

  stalker = gum_internal_calloc (1, sizeof (GumStalker));
  stalker->cpu_features = recipe->code_features;
  stalker->uses_thread_cells = TRUE;

  slot = gum_internal_calloc (1, sizeof (GumExecCtxSlot));
  slot->n_cells = recipe->n_exec_ctx_cells;
  slot->has_layout = TRUE;
  for (i = 0; i != recipe->n_exec_ctx_cells; i++)
    slot->cells[i].layout = recipe->exec_ctx_cells[i];

  store = gum_internal_calloc (1, sizeof (GumCodeStore));
  store->stalker = stalker;
  store->ctx_slot = slot;
  store->key.sink_mask = recipe->sink_mask;
  store->key.user_data_use = recipe->user_data_use;
  store->branch_target_index_bits = recipe->branch_target_index_bits;

  ctx = gum_internal_calloc (1, sizeof (GumExecCtx));
  ctx->stalker = stalker;
  ctx->store = store;

  gum_metal_array_ensure_capacity (code, 2 * GUM_CACHE_IMAGE_PAGE_SIZE);
  memset (code->data, 0, 2 * GUM_CACHE_IMAGE_PAGE_SIZE);

  literals.data = (guint8 *) code->data + GUM_CACHE_IMAGE_PAGE_SIZE;
  literals.pc = GUM_CACHE_IMAGE_PAGE_SIZE;
  literals.size = 0;

  gum_metal_array_init (&references, sizeof (GumX86Reference));

  gum_x86_writer_init (&cw, code->data);
  cw.pc = 0;
  cw.addressing = GUM_X86_ADDRESSING_SLOTTED;
  cw.slot_func = gum_take_helper_literal;
  cw.slot_data = &literals;
  cw.reference_log = &references;

  for (i = 0; i != GUM_STALKER_N_HELPERS; i++)
  {
    templates->helpers[i] = gum_x86_writer_offset (&cw);
    store->helpers[i] = GSIZE_TO_POINTER (templates->helpers[i]);
    gum_helper_writers[i] (ctx, &cw);
  }
  gum_x86_writer_flush (&cw);

  templates->helpers_literals = GUM_CACHE_IMAGE_PAGE_SIZE;
  code->length = GUM_CACHE_IMAGE_PAGE_SIZE + literals.size;

  gum_append_code_references (&templates->helper_references, &references, 0);

  cw.reference_log = NULL;
  gum_x86_writer_clear (&cw);
  gum_metal_array_free (&references);

  gum_internal_free (ctx);
  gum_internal_free (store);
  gum_internal_free (slot);
  gum_internal_free (stalker);
}

static GumAddress
gum_take_helper_literal (GumX86Writer * cw,
                         GumAddress value,
                         gpointer user_data)
{
  GumHelperLiterals * literals = user_data;
  GumAddress slot;
  guint64 raw;

  if (value < GUM_CACHE_IMAGE_PAGE_SIZE)
    return 0;

  slot = literals->pc + literals->size;
  raw = GUINT64_TO_LE (value);
  memcpy (literals->data + literals->size, &raw, sizeof (raw));
  literals->size += sizeof (raw);

  gum_log_reference (cw, GUM_X86_REFERENCE_ADDRESS, slot, sizeof (raw), value);

  return slot;
}

static void
gum_cache_image_write_trampoline (const GumCacheRecipe * recipe,
                                  GumCacheImageTemplates * templates)
{
  GumCacheImageStubTemplates * stubs = &templates->stubs;
  const guint8 mov_rax_rip[] = { 0x48, 0x8b, 0x05, 0x00, 0x00, 0x00, 0x00 };
  const guint8 jmp_rel32[] = { 0xe9, 0x00, 0x00, 0x00, 0x00 };
  GumX86Writer cw;

  gum_x86_writer_init (&cw, stubs->trampoline);
  cw.pc = 0;

  gum_write_mov_thread_ptr_reg (&cw,
      gum_recipe_cell_layout (recipe, GUM_EXEC_CTX_CELL_SPILL), GUM_X86_RAX);
  gum_x86_writer_put_bytes (&cw, mov_rax_rip, sizeof (mov_rax_rip));
  stubs->trampoline_literal_reference =
      gum_x86_writer_offset (&cw) - sizeof (guint32);
  gum_x86_writer_put_nop_padding (&cw, GUM_STALKER_TRAMPOLINE_SIZE -
      sizeof (jmp_rel32) - gum_x86_writer_offset (&cw));
  gum_x86_writer_put_bytes (&cw, jmp_rel32, sizeof (jmp_rel32));
  stubs->trampoline_invalidator_reference =
      gum_x86_writer_offset (&cw) - sizeof (guint32);
  gum_x86_writer_flush (&cw);

  gum_x86_writer_clear (&cw);
}

static void
gum_cache_image_write_far_link_stub (const GumCacheRecipe * recipe,
                                     GumCacheImageTemplates * templates)
{
  GumCacheImageStubTemplates * stubs = &templates->stubs;
  const GumThreadCellLayout * spill = gum_recipe_cell_layout (recipe,
      GUM_EXEC_CTX_CELL_SPILL);
  const guint8 mov_rcx_rip[] = { 0x48, 0x8b, 0x0d, 0x00, 0x00, 0x00, 0x00 };
  const guint8 mov_rcx_rcx_ptr[] = { 0x48, 0x8b, 0x09 };
  const guint8 xchg_rcx_sib_disp32[] = { 0x48, 0x87, 0x0c, 0x25 };
  const guint32 spill_le = GUINT32_TO_LE (gum_thread_cell_displacement (spill));
  GumX86Writer cw;

  gum_x86_writer_init (&cw, stubs->far_link_stub);
  cw.pc = 0;

  gum_write_mov_thread_ptr_reg (&cw, spill, GUM_X86_RCX);
  gum_x86_writer_put_bytes (&cw, mov_rcx_rip, sizeof (mov_rcx_rip));
  stubs->far_link_stub_reference =
      gum_x86_writer_offset (&cw) - sizeof (guint32);
  gum_x86_writer_put_bytes (&cw, mov_rcx_rcx_ptr, sizeof (mov_rcx_rcx_ptr));
  gum_write_thread_segment_prefix (spill, &cw);
  gum_x86_writer_put_bytes (&cw, xchg_rcx_sib_disp32,
      sizeof (xchg_rcx_sib_disp32));
  gum_x86_writer_put_bytes (&cw, (const guint8 *) &spill_le,
      sizeof (spill_le));
  gum_write_jmp_thread_ptr (&cw, spill);
  gum_x86_writer_flush (&cw);

  templates->far_link_stub_size =
      GUM_ALIGN_SIZE (gum_x86_writer_offset (&cw), GUM_CACHE_SLOT_SIZE);

  gum_x86_writer_clear (&cw);
}

static void
gum_cache_image_write_late_link_stub (const GumCacheRecipe * recipe,
                                      GumCacheImageTemplates * templates)
{
  GumCacheImageStubTemplates * stubs = &templates->stubs;
  const GumThreadCellLayout * spill = gum_recipe_cell_layout (recipe,
      GUM_EXEC_CTX_CELL_SPILL);
  const guint8 mov_rcx_rip[] = { 0x48, 0x8b, 0x0d, 0x00, 0x00, 0x00, 0x00 };
  const guint8 jmp_rip[] = { 0xff, 0x25, 0x00, 0x00, 0x00, 0x00 };
  const guint8 jmp_rel32[] = { 0xe9, 0x00, 0x00, 0x00, 0x00 };
  GumX86Writer cw;
  gconstpointer unresolved;

  gum_x86_writer_init (&cw, stubs->late_link_stub);
  cw.pc = 0;
  unresolved = cw.code + 1;

  gum_write_mov_thread_ptr_reg (&cw, spill, GUM_X86_RCX);
  gum_x86_writer_put_bytes (&cw, mov_rcx_rip, sizeof (mov_rcx_rip));
  stubs->late_link_stub_cell_loads[0] =
      gum_x86_writer_offset (&cw) - sizeof (guint32);
  gum_x86_writer_put_jcc_short_label (&cw, X86_INS_JRCXZ, unresolved,
      GUM_NO_HINT);
  gum_write_mov_reg_thread_ptr (&cw, GUM_X86_RCX, spill);
  gum_x86_writer_put_bytes (&cw, jmp_rip, sizeof (jmp_rip));
  stubs->late_link_stub_cell_loads[1] =
      gum_x86_writer_offset (&cw) - sizeof (guint32);

  gum_x86_writer_put_label (&cw, unresolved);
  gum_write_mov_reg_thread_ptr (&cw, GUM_X86_RCX, spill);
  gum_x86_writer_put_bytes (&cw, jmp_rel32, sizeof (jmp_rel32));
  stubs->late_link_stub_miss = gum_x86_writer_offset (&cw) - sizeof (guint32);
  gum_x86_writer_flush (&cw);

  templates->late_link_stub_size = gum_x86_writer_offset (&cw);

  gum_x86_writer_clear (&cw);
}

static const GumThreadCellLayout *
gum_recipe_cell_layout (const GumCacheRecipe * recipe,
                        GumExecCtxCell cell)
{
  return &recipe->exec_ctx_cells[cell];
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
  guint i;
  guint32 jump;

  memcpy (code, stubs->late_link_stub, self->late_link_stub_size);

  for (i = 0; i != G_N_ELEMENTS (stubs->late_link_stub_cell_loads); i++)
  {
    const guint32 load = stubs->late_link_stub_cell_loads[i];

    _gum_stalker_apply_fixup_form (GUM_X86_FIXUP_FORM_REL32, code + load,
        pc + load, cell);
  }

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

  _gum_stalker_apply_fixup_form (GUM_X86_FIXUP_FORM_REL32, code + reference,
      pc + reference, literal);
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
  const guint32 literal_reference = stubs->trampoline_literal_reference;
  const guint32 invalidator_reference = stubs->trampoline_invalidator_reference;
  guint8 trampoline[GUM_STALKER_TRAMPOLINE_SIZE];
  gboolean encoded;

  memcpy (trampoline, stubs->trampoline, sizeof (trampoline));
  encoded = _gum_stalker_apply_fixup_form (GUM_X86_FIXUP_FORM_REL32,
        trampoline + literal_reference, pc + literal_reference, literal) &&
      _gum_stalker_apply_fixup_form (GUM_X86_FIXUP_FORM_REL32,
        trampoline + invalidator_reference, pc + invalidator_reference,
        helpers + self->helpers[GUM_HELPER_INVALIDATOR]);

  memcpy (code, trampoline, sizeof (trampoline));

  return encoded;
}

static void
gum_exec_block_backpatch_call (GumExecBlock * block,
                               GumExecCtx * ctx,
                               GumExecBlock * from,
                               gpointer from_insn,
                               gsize code_offset,
                               GumPrologType opened_prolog,
                               gpointer ret_real_address,
                               gsize ret_code_offset)
{
  gboolean just_unfollowed;
  gpointer target;

  just_unfollowed = block == NULL;
  if (just_unfollowed)
    return;

  if (!gum_exec_ctx_may_now_backpatch (ctx, block))
    return;

  if (!gum_exec_ctx_query_link_target (ctx, block, block, from_insn, &target))
    return;

  if (!_gum_code_store_link (ctx->store, ctx, from,
        code_offset + GUM_JMP_FIELD_OFFSET, target))
  {
    return;
  }

  if (ctx->observer != NULL)
  {
    GumBackpatch p;

    p.type = GUM_BACKPATCH_CALL;
    p.to = block->real_start;
    p.from = from->real_start;
    p.from_insn = from_insn;
    p.call.code_offset = code_offset;
    p.call.opened_prolog = opened_prolog;
    p.call.ret_real_address = ret_real_address;
    p.call.ret_code_offset = ret_code_offset;

    gum_stalker_observer_notify_backpatch (ctx->observer, &p, sizeof (p));
  }
}

static void
gum_exec_block_backpatch_jmp (GumExecBlock * block,
                              GumExecCtx * ctx,
                              GumExecBlock * from,
                              gpointer from_insn,
                              guint id,
                              gsize code_offset,
                              GumPrologType opened_prolog)
{
  gboolean just_unfollowed;
  gpointer target;

  just_unfollowed = block == NULL;
  if (just_unfollowed)
    return;

  if (!gum_exec_ctx_may_now_backpatch (ctx, block))
    return;

  if (!gum_exec_ctx_query_link_target (ctx, from, block, from_insn, &target))
    return;

  if (!_gum_code_store_link (ctx->store, ctx, from, code_offset +
        ((id == X86_INS_JMP) ? GUM_JMP_FIELD_OFFSET : GUM_JCC_FIELD_OFFSET),
        target))
  {
    return;
  }

  if (ctx->observer != NULL)
  {
    GumBackpatch p;

    p.type = GUM_BACKPATCH_JMP;
    p.to = block->real_start;
    p.from = from->real_start;
    p.from_insn = from_insn;
    p.jmp.id = id;
    p.jmp.code_offset = code_offset;
    p.jmp.opened_prolog = opened_prolog;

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

  if (!gum_exec_ctx_query_link_target (ctx, from, block, from_insn, &target))
    return;

  if (from->ic_entries == NULL)
    return;

  if (target == block->code_start)
  {
    published = _gum_code_store_publish_ic_entry (ctx->store,
        from->ic_entries, _gum_exec_block_get_ic_entry (block));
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
gum_exec_block_backpatch_excluded_call (GumExecBlock * block,
                                        GumExecCtx * ctx,
                                        GumIcEntry * entry,
                                        gpointer from_insn)
{
  gboolean exclusions_suspended, published_to_ic, published_to_call_targets;

  exclusions_suspended = ctx->activation_target != NULL;
  if (exclusions_suspended)
    return;

  if (!gum_exec_ctx_may_now_backpatch (ctx, block))
    return;

  published_to_ic = block->ic_entries != NULL &&
      _gum_code_store_publish_ic_entry (ctx->store, block->ic_entries, entry);
  published_to_call_targets = gum_exec_ctx_uses_branch_targets (ctx) &&
      _gum_code_store_publish_branch_target (ctx->store, ctx->call_targets,
          entry);
  if (!published_to_ic && !published_to_call_targets)
    return;

  if (ctx->observer != NULL)
  {
    GumBackpatch p;

    p.type = GUM_BACKPATCH_EXCLUDED_CALL;
    p.to = entry->real_start;
    p.from = block->real_start;
    p.from_insn = from_insn;

    gum_stalker_observer_notify_backpatch (ctx->observer, &p, sizeof (p));
  }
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

  if (!gum_exec_ctx_query_link_target (ctx, from, block, from_insn, &target))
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
    p.from = (from != NULL) ? from->real_start : block->real_start;
    p.from_insn = from_insn;

    gum_stalker_observer_notify_backpatch (ctx->observer, &p, sizeof (p));
  }
}

static GumVirtualizationRequirements
gum_exec_block_virtualize_branch_insn (GumExecBlock * block,
                                       GumGeneratorContext * gc)
{
  GumExecCtx * ctx = gc->ctx;
  GumInstruction * insn = gc->instruction;
  GumX86Writer * cw = gc->code_writer;
  gboolean is_conditional;
  cs_x86 * x86 = &insn->ci->detail->x86;
  cs_x86_op * op = &x86->operands[0];
  GumBranchTarget target = { 0, };

  if (gum_x86_reader_insn_is_far_branch (insn->ci))
    return gum_exec_block_virtualize_far_branch_insn (block, gc);

  is_conditional =
      (insn->ci->id != X86_INS_CALL && insn->ci->id != X86_INS_JMP);

  target.origin_ip = insn->end;

  if (op->type == X86_OP_IMM)
  {
    target.absolute_address = GSIZE_TO_POINTER (op->imm);
    target.is_indirect = FALSE;
    target.pfx_seg = X86_REG_INVALID;
    target.base = X86_REG_INVALID;
    target.index = X86_REG_INVALID;
    target.scale = 0;
  }
  else if (op->type == X86_OP_MEM)
  {
#if GLIB_SIZEOF_VOID_P == 4 && defined (HAVE_WINDOWS)
    if (op->mem.segment == X86_REG_INVALID &&
        op->mem.base == X86_REG_INVALID &&
        op->mem.index == X86_REG_INVALID)
    {
      GArray * impls = ctx->stalker->wow_transition_impls;
      guint i;

      for (i = 0; i != impls->len; i++)
      {
        gpointer impl = g_array_index (impls, gpointer, i);

        if (GSIZE_TO_POINTER (op->mem.disp) == impl)
          return gum_exec_block_virtualize_wow64_transition (block, gc, impl);
      }
    }
#endif

#ifdef HAVE_WINDOWS
    /* Can't follow WoW64 */
    if (op->mem.segment == X86_REG_FS && op->mem.disp == 0xc0)
      return GUM_REQUIRE_SINGLE_STEP;
#endif

    if (op->mem.base == X86_REG_INVALID && op->mem.index == X86_REG_INVALID)
      target.absolute_address = GSIZE_TO_POINTER (op->mem.disp);
    else
      target.relative_offset = op->mem.disp;

    target.is_indirect = TRUE;
    target.pfx_seg = op->mem.segment;
    target.base = op->mem.base;
    target.index = op->mem.index;
    target.scale = op->mem.scale;
  }
  else if (op->type == X86_OP_REG)
  {
    target.is_indirect = FALSE;
    target.pfx_seg = X86_REG_INVALID;
    target.base = op->reg;
    target.index = X86_REG_INVALID;
    target.scale = 0;
  }
  else
  {
    g_assert_not_reached ();
  }

  if (insn->ci->id == X86_INS_CALL)
  {
    gboolean target_is_excluded = FALSE;

    if ((block->store->key.sink_mask & GUM_CALL) != 0)
    {
      gum_exec_block_write_call_event_code (block, &target, gc,
          GUM_CODE_INTERRUPTIBLE);
    }

    if (!target.is_indirect && target.base == X86_REG_INVALID)
    {
      gboolean call_is_excluded = _gum_code_store_is_excluding_call (
          ctx->store, target.absolute_address);

      if (gc->activation_target != NULL)
      {
        if (call_is_excluded)
          block->flags |= GUM_EXEC_BLOCK_FOLLOWS_EXCLUDED_CALL;
      }
      else
      {
        target_is_excluded = call_is_excluded;
        _gum_block_recorder_note_call_check (&ctx->store->recorder,
            target.absolute_address, target_is_excluded);
      }
    }

    if (target_is_excluded)
    {
      GumBranchTarget next_instruction = { 0, };
      gpointer start_of_call;
      gconstpointer call_insn;
      guint call_length;
      gpointer end_of_call;

      gum_exec_block_open_prolog (block, GUM_PROLOG_IC, gc, gc->code_writer);
      gum_exec_ctx_write_load_ctx_from_frame (GUM_PROLOG_IC, GUM_X86_XAX, cw);
      gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_XAX, GUM_X86_XAX,
          G_STRUCT_OFFSET (GumExecCtx, pending_calls));
      gum_x86_writer_put_inc_reg_ptr (cw, GUM_X86_PTR_DWORD, GUM_X86_XAX);
      gum_exec_block_close_prolog (block, gc, gc->code_writer);

      start_of_call = GSIZE_TO_POINTER (cw->pc);
      call_insn = cw->code;

      gum_write_relocated_insn (ctx, gc->relocator);

      call_length = gum_x86_reader_insn_length ((guint8 *) call_insn);

      /*
       * We can't just write the instruction and then use cw->pc to get the
       * end of the call instruction since the relocator may need to embed the
       * target address in the code stream. In which case it is written
       * immediately after the instruction.
       */
      end_of_call =
          GSIZE_TO_POINTER (GPOINTER_TO_SIZE (start_of_call) + call_length);

      /*
       * We insert into our hashtable the real address of the next instruction
       * using the code address of the next instrumented instruction as a key.
       */
      _gum_exec_block_add_excluded_call (block, GUM_ADDRESS (end_of_call),
          (guint8 *) end_of_call - block->code_start, insn->end);

      gum_exec_block_open_prolog (block, GUM_PROLOG_IC, gc, gc->code_writer);

      gum_exec_ctx_write_load_ctx_from_frame (GUM_PROLOG_IC, GUM_X86_XAX, cw);
      gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_XAX, GUM_X86_XAX,
          G_STRUCT_OFFSET (GumExecCtx, pending_calls));
      gum_x86_writer_put_dec_reg_ptr (cw, GUM_X86_PTR_DWORD, GUM_X86_XAX);

      gum_exec_block_write_departure_check (block,
          GUM_ENTRYGATE (excluded_call_imm), gc);

      next_instruction.is_indirect = FALSE;
      next_instruction.absolute_address = insn->end;
      gum_exec_block_write_jmp_transfer_code (block, &next_instruction,
          GUM_ENTRYGATE (excluded_call_imm), gc, X86_INS_JMP, GUM_ADDRESS (0));

      return GUM_REQUIRE_NOTHING;
    }

    gum_exec_block_write_adjust_depth (block, gc, 1);

    gum_x86_relocator_skip_one_no_label (gc->relocator);
    gum_exec_block_write_call_invoke_code (block, &target, gc);
  }
  else if (insn->ci->id == X86_INS_LOOP || insn->ci->id == X86_INS_LOOPE ||
      insn->ci->id == X86_INS_LOOPNE || insn->ci->id == X86_INS_JECXZ ||
      insn->ci->id == X86_INS_JRCXZ)
  {
    gpointer is_true;
    GumBranchTarget false_target = { 0, };

    gum_x86_relocator_skip_one_no_label (gc->relocator);

    is_true =
        GUINT_TO_POINTER ((GPOINTER_TO_UINT (insn->start) << 16) | 0xbeef);

    gum_exec_block_close_prolog (block, gc, gc->code_writer);

    if (insn->ci->detail->x86.prefix[3] == X86_PREFIX_ADDRSIZE)
      gum_x86_writer_put_u8 (cw, X86_PREFIX_ADDRSIZE);
    gum_x86_writer_put_jcc_short_label (cw, insn->ci->id, is_true,
        GUM_NO_HINT);

    false_target.is_indirect = FALSE;
    false_target.absolute_address = insn->end;
    gum_exec_block_write_jmp_transfer_code (block, &false_target,
        GUM_ENTRYGATE (jmp_cond_jcxz), gc, X86_INS_JMP, GUM_ADDRESS (0));

    gum_x86_writer_put_label (cw, is_true);

    /*
     * x86/64 only supports short jumps for the LOOP family, JECXZ and JRCXZ,
     * so we can't backpatch the branch instruction itself.
     */
    gum_exec_block_write_jmp_transfer_code (block, &target,
        GUM_ENTRYGATE (jmp_cond_jcxz), gc, X86_INS_JMP, GUM_ADDRESS (0));
  }
  else if (gum_exec_block_is_direct_jmp_to_plt_got (block, gc, &target))
  {
    /*
     * Functions in Linux typically call thunks in the `.plt.got` or `.plt.sec`
     * to invoke functions located in other shared libraries. However, in the
     * event of a tail-call, rather than using a CALL instruction, a JMP
     * instruction will be used instead.
     *
     * We normally only handle CALLs to excluded ranges and therefore such
     * tail-calls will result in execution being followed into the excluded
     * range until a subsequent CALL instruction is encountered. Generally,
     * however, we cannot differentiate these tail-calls from a JMP to an
     * excluded range and therefore we must accept this additional overhead or
     * risk losing control of the target execution.
     *
     * However, if the tail-call is to the `.plt.got` or `.plt.sec`, then we
     * know that this is in fact a function call and can be treated as such. We
     * pop the return value from the stack and stash it in the thread's frame,
     * then emit a call into the target function from the instrumented code so
     * that control returns there after the excluded function, and continue at
     * the stashed return address.
     */
    gum_exec_block_handle_direct_jmp_to_plt_got (block, gc, &target);
    return GUM_REQUIRE_NOTHING;
  }
  else
  {
    gpointer is_true;
    GumAddress jcc_address = 0;
    GumExecCtxReplaceCurrentBlockFunc regular_entry_func, cond_entry_func;

    gum_x86_relocator_skip_one_no_label (gc->relocator);

    is_true =
        GUINT_TO_POINTER ((GPOINTER_TO_UINT (insn->start) << 16) | 0xbeef);

    if (is_conditional)
    {
      g_assert (!target.is_indirect);

      gum_exec_block_close_prolog (block, gc, gc->code_writer);

      gum_write_field_alignment (cw, GUM_JCC_FIELD_OFFSET);
      jcc_address = cw->pc;
      gum_x86_writer_put_jcc_near_label (cw, insn->ci->id, is_true,
          GUM_NO_HINT);
    }

    if (target.is_indirect)
    {
      regular_entry_func = GUM_ENTRYGATE (jmp_mem);
      cond_entry_func = GUM_ENTRYGATE (jmp_cond_mem);
    }
    else if (target.base != X86_REG_INVALID)
    {
      regular_entry_func = GUM_ENTRYGATE (jmp_reg);
      cond_entry_func = GUM_ENTRYGATE (jmp_cond_reg);
    }
    else
    {
      regular_entry_func = GUM_ENTRYGATE (jmp_imm);
      cond_entry_func = GUM_ENTRYGATE (jmp_cond_imm);
    }

    if (is_conditional)
    {
      GumBranchTarget cond_target = { 0, };

      cond_target.is_indirect = FALSE;
      cond_target.absolute_address = insn->end;

      gum_exec_block_write_jmp_transfer_code (block, &cond_target,
          cond_entry_func, gc, X86_INS_JMP, GUM_ADDRESS (0));

      gum_x86_writer_put_label (cw, is_true);

      gum_exec_block_write_jmp_transfer_code (block, &target, cond_entry_func,
          gc, insn->ci->id, jcc_address);
    }
    else
    {
      gum_exec_block_write_jmp_transfer_code (block, &target,
          regular_entry_func, gc, insn->ci->id, GUM_ADDRESS (0));
    }
  }

  return GUM_REQUIRE_NOTHING;
}

static GumVirtualizationRequirements
gum_exec_block_virtualize_far_branch_insn (GumExecBlock * block,
                                           GumGeneratorContext * gc)
{
  GumX86Writer * cw = gc->code_writer;

  gum_exec_block_close_prolog (block, gc, cw);

  gum_x86_relocator_skip_one_no_label (gc->relocator);
  gum_x86_writer_put_jmp_address (cw, GUM_ADDRESS (gc->instruction->start));

  return GUM_REQUIRE_NOTHING;
}

static void
gum_exec_block_write_departure_check (GumExecBlock * block,
                                      GumExecCtxReplaceCurrentBlockFunc gate,
                                      GumGeneratorContext * gc)
{
  GumX86Writer * cw = gc->code_writer;
  GumX86Writer * cws = gc->slow_writer;
  const GumPrologType opened_prolog = gc->opened_prolog;

  gum_exec_ctx_write_load_ctx_from_frame (opened_prolog, GUM_X86_XAX, cw);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_EAX, GUM_X86_XAX,
      G_STRUCT_OFFSET (GumExecCtx, state));
  gum_x86_writer_put_cmp_reg_i32 (cw, GUM_X86_EAX,
      GUM_EXEC_CTX_UNFOLLOW_PENDING);
  gum_x86_writer_put_jcc_near (cw, X86_INS_JE, GSIZE_TO_POINTER (cws->pc),
      GUM_NO_HINT);

  gum_exec_block_close_prolog (block, gc, cws);
  gum_exec_block_open_prolog (block, GUM_PROLOG_MINIMAL, gc, cws);
  gum_exec_block_write_departure (block, gate, gc);
  gc->opened_prolog = opened_prolog;
}

static void
gum_exec_block_write_departure (GumExecBlock * block,
                                GumExecCtxReplaceCurrentBlockFunc gate,
                                GumGeneratorContext * gc)
{
  GumX86Writer * cws = gc->slow_writer;
  const GumPrologType opened_prolog = gc->opened_prolog;
  GumBranchTarget next_instruction = { 0, };

  next_instruction.is_indirect = FALSE;
  next_instruction.absolute_address = gc->instruction->end;
  gum_exec_ctx_get_branch_target_address (gc->ctx, &next_instruction, gc,
      cws);
  gum_exec_block_write_entry_gate_call (block, gate, GUM_X86_XAX, gc, cws);
  gum_exec_block_write_resume (block, gc, cws);
  gum_exec_ctx_write_jmp_spilled (gc->ctx, cws);

  gc->opened_prolog = opened_prolog;
}

static gboolean
gum_exec_block_is_direct_jmp_to_plt_got (GumExecBlock * block,
                                         GumGeneratorContext * gc,
                                         GumBranchTarget * target)
{
#ifdef HAVE_LINUX
  GumExecCtx * ctx = gc->ctx;
  const cs_insn * insn = gc->instruction->ci;
  GArray * ranges;
  guint i;

  if (target->is_indirect)
    return FALSE;

  if (target->base != X86_REG_INVALID)
    return FALSE;

  if (!_gum_code_store_is_excluding_call (ctx->store,
        target->absolute_address))
  {
    return FALSE;
  }

  if (insn->id != X86_INS_JMP)
    return FALSE;

  ranges = gum_exec_ctx_get_plt_got_ranges ();

  for (i = 0; i != ranges->len; i++)
  {
    GumMemoryRange * range = &g_array_index (ranges, GumMemoryRange, i);

    if (GUM_MEMORY_RANGE_INCLUDES (range,
        GPOINTER_TO_SIZE (target->absolute_address)))
    {
      if (gc->activation_target == NULL)
        return TRUE;

      block->flags |= GUM_EXEC_BLOCK_FOLLOWS_EXCLUDED_CALL;
      return FALSE;
    }
  }
#endif

  return FALSE;
}

#ifdef HAVE_LINUX

static GArray *
gum_exec_ctx_get_plt_got_ranges (void)
{
  static gsize gonce_value;

  if (g_once_init_enter (&gonce_value))
  {
    GArray * ranges = g_array_new (FALSE, FALSE, sizeof (GumMemoryRange));

    gum_process_enumerate_modules (gum_collect_plt_got_in_module, ranges);

    _gum_register_early_destructor (gum_exec_ctx_deinit_plt_got_ranges);

    g_once_init_leave (&gonce_value, GPOINTER_TO_SIZE (ranges));
  }

  return GSIZE_TO_POINTER (gonce_value);
}

static void
gum_exec_ctx_deinit_plt_got_ranges (void)
{
  g_array_free (gum_exec_ctx_get_plt_got_ranges (), TRUE);
}

static gboolean
gum_collect_plt_got_in_module (GumModule * module,
                               gpointer user_data)
{
  GArray * ranges = user_data;

  gum_module_enumerate_sections (module, gum_collect_if_plt_got_section,
      ranges);

  return TRUE;
}

static gboolean
gum_collect_if_plt_got_section (const GumSectionDetails * details,
                                gpointer user_data)
{
  GArray * ranges = user_data;
  GumMemoryRange range;

  if (strcmp (details->name, ".plt.got") != 0 &&
      strcmp (details->name, ".plt.sec") != 0)
  {
    return TRUE;
  }

  range.base_address = details->address;
  range.size = details->size;
  g_array_append_val (ranges, range);

  return TRUE;
}

#endif

static void
gum_exec_block_handle_direct_jmp_to_plt_got (GumExecBlock * block,
                                             GumGeneratorContext * gc,
                                             GumBranchTarget * target)
{
  GumX86Writer * cw = gc->code_writer;

  gum_exec_block_close_prolog (block, gc, cw);

  gum_exec_ctx_write_save_native_return (gc->ctx, GUM_X86_XSP, 0, cw);
  gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_XSP, GUM_X86_XSP,
      sizeof (gpointer));

  gum_x86_writer_put_call_address (cw, GUM_ADDRESS (target->absolute_address));

  gum_exec_block_write_native_return_continuation_code (block,
      GUM_ENTRYGATE (excluded_call_imm), gc);
}

static GumVirtualizationRequirements
gum_exec_block_virtualize_ret_insn (GumExecBlock * block,
                                    GumGeneratorContext * gc)
{
  if ((block->store->key.sink_mask & GUM_RET) != 0)
    gum_exec_block_write_ret_event_code (block, gc, GUM_CODE_INTERRUPTIBLE);

  gum_exec_block_write_adjust_depth (block, gc, -1);

  gum_x86_relocator_skip_one_no_label (gc->relocator);

  gum_exec_block_write_ret_transfer_code (block, gc);

  return GUM_REQUIRE_NOTHING;
}

static void
gum_exec_block_write_adjust_depth (GumExecBlock * block,
                                   GumGeneratorContext * gc,
                                   gssize adj)
{
  GumExecCtx * ctx = gc->ctx;
  GumX86Writer * cw = gc->code_writer;

  if ((block->store->key.sink_mask & (GUM_CALL | GUM_RET)) == 0)
    return;

  if (gc->opened_prolog != GUM_PROLOG_NONE)
  {
    const gsize depth_offset =
        gum_prolog_app_stack_offset (gc->opened_prolog) +
        GUM_FRAME_DEPTH_OFFSET;

    gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_EAX, GUM_X86_XBX,
        depth_offset);
    gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_EAX, GUM_X86_EAX, adj);
    gum_x86_writer_put_mov_reg_offset_ptr_reg (cw, GUM_X86_XBX, depth_offset,
        GUM_X86_EAX);
    return;
  }

  gum_exec_ctx_write_spill (ctx, GUM_X86_XAX, cw);
  gum_exec_ctx_write_load_frame (ctx, GUM_X86_XAX, cw);
  gum_x86_writer_put_mov_reg_offset_ptr_reg (cw, GUM_X86_XAX,
      GUM_FRAME_SCRATCH_OFFSET, GUM_X86_XCX);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_ECX, GUM_X86_XAX,
      GUM_FRAME_DEPTH_OFFSET);
  gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_ECX, GUM_X86_ECX, adj);
  gum_x86_writer_put_mov_reg_offset_ptr_reg (cw, GUM_X86_XAX,
      GUM_FRAME_DEPTH_OFFSET, GUM_X86_ECX);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_XCX, GUM_X86_XAX,
      GUM_FRAME_SCRATCH_OFFSET);
  gum_exec_ctx_write_unspill (ctx, GUM_X86_XAX, cw);
}

static GumVirtualizationRequirements
gum_exec_block_virtualize_sysenter_insn (GumExecBlock * block,
                                         GumGeneratorContext * gc)
{
#ifdef GUM_HAVE_SYSENTER_VIRTUALIZATION
  GumExecCtx * ctx = gc->ctx;
  GumX86Writer * cw = gc->code_writer;
  guint32 * continuation;
#ifdef HAVE_LINUX
  const guint8 * landing_pad = gc->instruction->end +
      sizeof (gum_vdso_sysenter_restart_code);
  gconstpointer perform_clone_syscall = cw->code + 1;
  gconstpointer perform_sysenter = cw->code + 2;
#endif

  gum_exec_block_close_prolog (block, gc, cw);

#ifdef HAVE_LINUX
  if (memcmp (gc->instruction->end, gum_vdso_sysenter_restart_code,
        sizeof (gum_vdso_sysenter_restart_code)) == 0)
  {
    GumBranchTarget target = { 0, };

    gum_exec_block_put_syscall_check (block, gc, gum_clone_system_calls,
        G_N_ELEMENTS (gum_clone_system_calls), perform_clone_syscall,
        perform_sysenter);
    gum_exec_block_put_aligned_syscall (block, gc,
        gum_vdso_sysenter_restart_code,
        sizeof (gum_vdso_sysenter_restart_code), landing_pad);

    target.origin_ip = gc->instruction->end;
    target.absolute_address = (gpointer) landing_pad;
    target.is_indirect = FALSE;
    target.pfx_seg = X86_REG_INVALID;
    target.base = X86_REG_INVALID;
    target.index = X86_REG_INVALID;
    target.scale = 0;
    gum_exec_block_write_jmp_transfer_code (block, &target,
        GUM_ENTRYGATE (jmp_imm), gc, X86_INS_JMP, GUM_ADDRESS (0));
    gum_exec_block_close_prolog (block, gc, cw);

    gum_x86_writer_put_label (cw, perform_sysenter);
  }
#endif

#if defined (HAVE_WINDOWS)
  gum_exec_ctx_write_save_native_return (ctx, GUM_X86_EDX, 0, cw);
  gum_x86_writer_put_mov_reg_ptr_u32 (cw, GUM_X86_EDX, 0);
#elif defined (HAVE_DARWIN)
  gum_exec_ctx_write_spill (ctx, GUM_X86_XAX, cw);
  gum_exec_ctx_write_load_frame (ctx, GUM_X86_XAX, cw);
  gum_x86_writer_put_mov_reg_offset_ptr_reg (cw, GUM_X86_EAX,
      GUM_FRAME_NATIVE_RETURN_OFFSET, GUM_X86_EDX);
  gum_exec_ctx_write_unspill (ctx, GUM_X86_XAX, cw);
  gum_x86_writer_put_mov_reg_u32 (cw, GUM_X86_EDX, 0);
#elif defined (HAVE_LINUX) || defined (HAVE_FREEBSD)
  gum_exec_ctx_write_save_native_return (ctx, GUM_X86_ESP,
      3 * sizeof (gpointer), cw);
  gum_x86_writer_put_mov_reg_offset_ptr_u32 (cw, GUM_X86_ESP,
      3 * sizeof (gpointer), 0);
#endif
  continuation = (guint32 *) (cw->code - sizeof (guint32));
  gum_x86_writer_put_bytes (cw, gum_sysenter_code, sizeof (gum_sysenter_code));
  *continuation = GUINT32_TO_LE (cw->pc);

  gum_exec_block_write_sysenter_continuation_code (block, gc);

  return GUM_REQUIRE_NOTHING;
#else
  return GUM_REQUIRE_RELOCATION;
#endif
}

static void
gum_exec_ctx_write_save_native_return (GumExecCtx * ctx,
                                       GumX86Reg base,
                                       gssize offset,
                                       GumX86Writer * cw)
{
  gum_exec_ctx_write_spill (ctx, GUM_X86_XAX, cw);
  gum_exec_ctx_write_load_frame (ctx, GUM_X86_XAX, cw);
  gum_x86_writer_put_mov_reg_offset_ptr_reg (cw, GUM_X86_XAX,
      GUM_FRAME_SCRATCH_OFFSET, GUM_X86_XDX);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_XDX, base, offset);
  gum_x86_writer_put_mov_reg_offset_ptr_reg (cw, GUM_X86_XAX,
      GUM_FRAME_NATIVE_RETURN_OFFSET, GUM_X86_XDX);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_XDX, GUM_X86_XAX,
      GUM_FRAME_SCRATCH_OFFSET);
  gum_exec_ctx_write_unspill (ctx, GUM_X86_XAX, cw);
}

static GumVirtualizationRequirements
gum_exec_block_virtualize_syscall_insn (GumExecBlock * block,
                                        GumGeneratorContext * gc)
{
#if GLIB_SIZEOF_VOID_P == 8 && defined (HAVE_LINUX)
  return gum_exec_block_virtualize_linux_syscall (block, gc);
#else
# ifdef GUM_HAVE_SEGMENT_BASE_CELLS
  if (gc->ctx->stalker->uses_thread_cells)
    gum_exec_block_put_segment_base_guard (block, gc);
# endif
  return GUM_REQUIRE_RELOCATION;
#endif
}

static GumVirtualizationRequirements
gum_exec_block_virtualize_int_insn (GumExecBlock * block,
                                    GumGeneratorContext * gc)
{
#if GLIB_SIZEOF_VOID_P == 4 && defined (HAVE_LINUX)
  const cs_insn * insn = gc->instruction->ci;
  cs_x86 * x86 = &insn->detail->x86;
  cs_x86_op * op = &x86->operands[0];

  g_assert (x86->op_count == 1);
  g_assert (op->type == X86_OP_IMM);

  if (op->imm != 0x80)
    return GUM_REQUIRE_RELOCATION;

  return gum_exec_block_virtualize_linux_syscall (block, gc);
#else
  return GUM_REQUIRE_RELOCATION;
#endif
}

#ifdef HAVE_LINUX

static GumVirtualizationRequirements
gum_exec_block_virtualize_linux_syscall (GumExecBlock * block,
                                         GumGeneratorContext * gc)
{
  GumX86Writer * cw = gc->code_writer;
  const cs_insn * insn = gc->instruction->ci;
  gconstpointer perform_clone_syscall = cw->code + 1;
  gconstpointer perform_regular_syscall = cw->code + 2;
  gconstpointer perform_next_instruction = cw->code + 3;

  gum_x86_relocator_skip_one (gc->relocator);

  if (gc->opened_prolog != GUM_PROLOG_NONE)
    gum_exec_block_close_prolog (block, gc, cw);

  g_assert (insn->size == 2);

  gum_exec_block_put_syscall_check (block, gc, gum_clone_system_calls,
      G_N_ELEMENTS (gum_clone_system_calls), perform_clone_syscall,
      perform_regular_syscall);
  gum_exec_block_put_aligned_syscall (block, gc, insn->bytes, insn->size,
      gc->instruction->end);
  gum_x86_writer_put_jmp_near_label (cw, perform_next_instruction);

  gum_x86_writer_put_label (cw, perform_regular_syscall);
  gum_x86_writer_put_bytes (cw, insn->bytes, insn->size);

  gum_x86_writer_put_label (cw, perform_next_instruction);

  gum_exec_block_write_syscall_departure_check (block, gc);

  return GUM_REQUIRE_NOTHING;
}

static void
gum_exec_block_write_syscall_departure_check (GumExecBlock * block,
                                              GumGeneratorContext * gc)
{
  GumX86Writer * cw = gc->code_writer;
  GumX86Writer * cws = gc->slow_writer;
  gconstpointer depart = cw->code + 1;
  gconstpointer keep_following = cw->code + 2;

  gum_exec_ctx_write_spill (gc->ctx, GUM_X86_XCX, cw);
  gum_exec_ctx_write_load_current_ctx (gc->ctx, GUM_X86_XCX, cw);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_ECX, GUM_X86_XCX,
      G_STRUCT_OFFSET (GumExecCtx, state));
  gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_XCX, GUM_X86_XCX,
      -GUM_EXEC_CTX_UNFOLLOW_PENDING);
  gum_x86_writer_put_jcc_short_label (cw, X86_INS_JRCXZ, depart, GUM_NO_HINT);
  gum_exec_ctx_write_unspill (gc->ctx, GUM_X86_XCX, cw);
  gum_x86_writer_put_jmp_short_label (cw, keep_following);

  gum_x86_writer_put_label (cw, depart);
  gum_exec_ctx_write_unspill (gc->ctx, GUM_X86_XCX, cw);
  gum_x86_writer_put_jmp_address (cw, cws->pc);

  gum_x86_writer_put_label (cw, keep_following);

  gum_exec_block_open_prolog (block, GUM_PROLOG_MINIMAL, gc, cws);
  gum_exec_block_write_departure (block, GUM_ENTRYGATE (jmp_imm), gc);
  gc->opened_prolog = GUM_PROLOG_NONE;
}

#endif

#ifdef GUM_HAVE_SEGMENT_BASE_CELLS

static void
gum_exec_block_put_segment_base_guard (GumExecBlock * block,
                                       GumGeneratorContext * gc)
{
  GumX86Writer * cw = gc->code_writer;
  gconstpointer guarded = cw->code + 1;
  gconstpointer perform = cw->code + 2;
  gconstpointer keep_following = cw->code + 3;

  gum_exec_block_close_prolog (block, gc, cw);

  gum_exec_block_put_syscall_check (block, gc, gum_segment_base_system_calls,
      G_N_ELEMENTS (gum_segment_base_system_calls), guarded, perform);

  gum_exec_block_open_prolog (block, GUM_PROLOG_FULL, gc, cw);
  gum_exec_ctx_write_load_ctx_from_frame (GUM_PROLOG_FULL, GUM_X86_CTX_ARG_REG,
      cw);
  gum_x86_writer_put_call_address_with_aligned_arguments (cw, GUM_CALL_CAPI,
      GUM_ADDRESS (gum_exec_ctx_guard_segment_base), 3,
      GUM_ARG_REGISTER, GUM_X86_CTX_ARG_REG,
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start),
      GUM_ARG_REGISTER, GUM_X86_XBX);
  gum_x86_writer_put_test_reg_reg (cw, GUM_X86_EAX, GUM_X86_EAX);
  gum_x86_writer_put_jcc_near_label (cw, X86_INS_JE, keep_following,
      GUM_LIKELY);

  gum_exec_ctx_write_resume (gc->ctx, GUM_PROLOG_FULL, GUM_STACK_SWITCH, cw);
  gum_exec_ctx_write_jmp_spilled (gc->ctx, cw);

  gum_x86_writer_put_label (cw, keep_following);
  gum_exec_block_close_prolog (block, gc, cw);

  gum_x86_writer_put_label (cw, perform);
}

static gboolean
gum_exec_ctx_guard_segment_base (GumExecCtx * ctx,
                                 gpointer syscall_address,
                                 GumCpuContext * cpu_context)
{
  gsize number, args[2];

  number = cpu_context->rax;
  args[0] = cpu_context->rdi;
  args[1] = cpu_context->rsi;
  if (number == SYS_syscall || number == SYS___syscall)
  {
    number = cpu_context->rdi;
    args[0] = cpu_context->rsi;
    args[1] = cpu_context->rdx;
  }

  if (gum_system_call_keeps_segment_base (number, args))
    return FALSE;

  gum_exec_ctx_unfollow (ctx, syscall_address);

  return TRUE;
}

static gboolean
gum_system_call_keeps_segment_base (gsize number,
                                    const gsize * args)
{
  switch (number)
  {
    case SYS_sysarch:
      return args[0] != AMD64_SET_GSBASE;
    case SYS_sigreturn:
    case SYS_setcontext:
      return gum_adopt_context_segment_base (args[0]);
    case SYS_swapcontext:
      return gum_adopt_context_segment_base (args[1]);
    default:
      return TRUE;
  }
}

static gboolean
gum_adopt_context_segment_base (gsize context_address)
{
  ucontext_t * uc = GSIZE_TO_POINTER (context_address);
  mcontext_t * mc = &uc->uc_mcontext;
  gsize base;
  GumPageProtection prot;

  if (!gum_memory_is_readable (uc, sizeof (ucontext_t)))
    return FALSE;

  if ((mc->mc_flags & _MC_HASBASES) == 0)
    return TRUE;

  base = mc->mc_gsbase;
  if (!_gum_exec_ctx_slot_adopt_segment_base (&_gum_stalker_exec_ctx_slot,
        &base))
  {
    return FALSE;
  }

  if (base == (gsize) mc->mc_gsbase)
    return TRUE;

  if (!gum_memory_query_protection (&mc->mc_gsbase, &prot) ||
      (prot & GUM_PAGE_WRITE) == 0)
  {
    return FALSE;
  }

  mc->mc_gsbase = base;

  return TRUE;
}

static gboolean
gum_instruction_loads_segment_base (const cs_insn * insn)
{
  const cs_x86 * x86 = &insn->detail->x86;

  switch (insn->id)
  {
    case X86_INS_WRGSBASE:
    case X86_INS_LGS:
      return TRUE;
    case X86_INS_MOV:
    case X86_INS_POP:
      return x86->op_count != 0 &&
          x86->operands[0].type == X86_OP_REG &&
          x86->operands[0].reg == X86_REG_GS;
    default:
      return FALSE;
  }
}

static GumVirtualizationRequirements
gum_exec_block_virtualize_segment_base_load (GumExecBlock * block,
                                             GumGeneratorContext * gc)
{
  GumX86Writer * cw = gc->code_writer;

  gum_exec_block_open_prolog (block, GUM_PROLOG_MINIMAL, gc, cw);
  gum_exec_ctx_write_load_ctx_from_frame (gc->opened_prolog,
      GUM_X86_CTX_ARG_REG, cw);
  gum_x86_writer_put_call_address_with_aligned_arguments (cw, GUM_CALL_CAPI,
      GUM_ADDRESS (gum_exec_ctx_unfollow), 2,
      GUM_ARG_REGISTER, GUM_X86_CTX_ARG_REG,
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));
  gum_exec_ctx_write_resume (gc->ctx, gc->opened_prolog, GUM_STACK_SWITCH,
      cw);
  gum_exec_ctx_write_jmp_spilled (gc->ctx, cw);
  gc->opened_prolog = GUM_PROLOG_NONE;

  return GUM_REQUIRE_RELOCATION;
}

#endif

#if defined (HAVE_LINUX) || defined (GUM_HAVE_SEGMENT_BASE_CELLS)

static void
gum_exec_block_put_syscall_check (GumExecBlock * block,
                                  GumGeneratorContext * gc,
                                  const gsize * numbers,
                                  guint n_numbers,
                                  gconstpointer matched,
                                  gconstpointer unmatched)
{
  GumExecCtx * ctx = gc->ctx;
  GumX86Writer * cw = gc->code_writer;
  guint i;

  gum_exec_ctx_write_spill (ctx, GUM_X86_XCX, cw);
  for (i = 0; i != n_numbers; i++)
  {
    gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_XCX, GUM_X86_XAX,
        -(gssize) numbers[i]);
    gum_x86_writer_put_jcc_short_label (cw, GUM_X86_INS_JXCXZ, matched,
        GUM_NO_HINT);
  }
  gum_exec_ctx_write_unspill (ctx, GUM_X86_XCX, cw);
  gum_x86_writer_put_jmp_near_label (cw, unmatched);

  gum_x86_writer_put_label (cw, matched);
  gum_exec_ctx_write_unspill (ctx, GUM_X86_XCX, cw);
}

#endif

#ifdef HAVE_LINUX

static void
gum_exec_block_put_aligned_syscall (GumExecBlock * block,
                                    GumGeneratorContext * gc,
                                    const guint8 * syscall_insn,
                                    gsize syscall_size,
                                    gconstpointer child_resume_at)
{
  GumX86Writer * cw = gc->code_writer;
  gconstpointer child = cw->code + 2;
  gconstpointer end = cw->code + 3;

  gum_exec_block_put_page_padding (block, gc);

  gum_x86_writer_put_bytes (cw, syscall_insn, syscall_size);
  gum_x86_writer_put_bytes (cw, gum_xchg_xax_xcx_code,
      sizeof (gum_xchg_xax_xcx_code));
  gum_x86_writer_put_jcc_short_label (cw, GUM_X86_INS_JXCXZ, child,
      GUM_NO_HINT);
  gum_x86_writer_put_bytes (cw, gum_xchg_xax_xcx_code,
      sizeof (gum_xchg_xax_xcx_code));
  gum_x86_writer_put_jmp_near_label (cw, end);

  gum_x86_writer_put_label (cw, child);
  gum_x86_writer_put_bytes (cw, gum_xchg_xax_xcx_code,
      sizeof (gum_xchg_xax_xcx_code));
  gum_x86_writer_put_jmp_address (cw, GUM_ADDRESS (child_resume_at));

  gum_exec_block_put_page_padding (block, gc);

  gum_x86_writer_put_label (cw, end);
}

static void
gum_exec_block_put_page_padding (GumExecBlock * block,
                                 GumGeneratorContext * gc)
{
  GumX86Writer * cw = gc->code_writer;
  GumStalker * stalker = gc->ctx->stalker;
  gsize page_mask;
  guint pad, i;
  gconstpointer page_start = cw->code + 1;

  if (stalker->code_write_mode != GUM_CODE_WRITE_WHILE_THAWED)
    return;

  page_mask = stalker->page_size - 1;

  gum_x86_writer_put_jmp_near_label (cw, page_start);

  pad = (page_mask + 1 - (cw->pc & page_mask)) & page_mask;
  for (i = 0; i != pad; i++)
    gum_x86_writer_put_breakpoint (cw);

  gum_x86_writer_put_label (cw, page_start);
}

#endif

#if GLIB_SIZEOF_VOID_P == 4 && defined (HAVE_WINDOWS)

static GumVirtualizationRequirements
gum_exec_block_virtualize_wow64_transition (GumExecBlock * block,
                                            GumGeneratorContext * gc,
                                            gpointer impl)
{
  GumX86Writer * cw = gc->code_writer;
  guint32 * continuation;

  gum_exec_block_close_prolog (block, gc, cw);

  gum_exec_ctx_write_save_native_return (gc->ctx, GUM_X86_ESP, 0, cw);
  gum_x86_writer_put_mov_reg_ptr_u32 (cw, GUM_X86_ESP, 0);
  continuation = (guint32 *) (cw->code - sizeof (guint32));
  gum_x86_writer_put_jmp_near_ptr (cw, GUM_ADDRESS (impl));
  *continuation = GUINT32_TO_LE (cw->pc);

  gum_exec_block_write_sysenter_continuation_code (block, gc);

  return GUM_REQUIRE_NOTHING;
}

#endif

/*
 * We handle CALL instructions much like a JMP instruction, but we must push the
 * real return address onto the stack immediately before we branch so that the
 * application code sees the correct value on its stack (should it make use of
 * it). We don't need to emit a landing pad, since RET instructions are handled
 * in the same way as an indirect branch.
 */
static void
gum_exec_block_write_call_invoke_code (GumExecBlock * block,
                                       const GumBranchTarget * target,
                                       GumGeneratorContext * gc)
{
  GumStalker * stalker = gc->ctx->stalker;
  const gint trust_threshold = stalker->trust_threshold;
  GumX86Writer * cw = gc->code_writer;
  GumX86Writer * cws = gc->slow_writer;
  const GumPrologType opened_prolog = gc->opened_prolog;
  gboolean can_backpatch_statically;
  GumExecCtxReplaceCurrentBlockFunc entry_func;
  GumAddress jmp_address = 0;
  GumAddress ret_real_address = GUM_ADDRESS (gc->instruction->end);

  can_backpatch_statically =
      trust_threshold >= 0 &&
      !target->is_indirect &&
      target->base == X86_REG_INVALID;

  if (trust_threshold >= 0 && !can_backpatch_statically)
  {
    gum_exec_block_close_prolog (block, gc, gc->code_writer);

    gum_exec_block_open_prolog (block, GUM_PROLOG_IC, gc, gc->code_writer);
    gum_exec_ctx_get_branch_target_address (gc->ctx, target, gc,
        gc->code_writer);

    gum_exec_block_write_inline_cache_code (block,
        GUM_INLINE_CACHE_FALLBACK_CALL_TARGETS, gc, cw, cws);

    /* Push the real return address */
    gum_exec_ctx_write_push_real_return_address_in_frame (GUM_PROLOG_IC,
        GUM_X86_XSP, GUM_X86_XBX, GUM_ADDRESS (ret_real_address), cw);

    gum_exec_ctx_write_epilog (gc->ctx, GUM_PROLOG_IC, GUM_STACK_SWITCH,
        cw);
    gum_exec_ctx_write_jmp_spilled (gc->ctx, cw);
  }
  else
  {
    gum_exec_block_close_prolog (block, gc, cw);

    if (can_backpatch_statically)
    {
      gum_exec_ctx_write_push_real_return_address (gc->ctx, cw,
          ret_real_address);
    }

    jmp_address = gum_write_jmp_field (cw, cws->pc);
    if (can_backpatch_statically)
    {
      _gum_block_recorder_note_link (&block->store->recorder, block,
          jmp_address + GUM_STALKER_ENTRY_FIELD_OFFSET,
          target->absolute_address);
    }
  }

  gum_exec_block_close_prolog (block, gc, cws);

  if (target->is_indirect)
  {
    entry_func = GUM_ENTRYGATE (call_mem);
  }
  else if (target->base != X86_REG_INVALID)
  {
    entry_func = GUM_ENTRYGATE (call_reg);
  }
  else
  {
    entry_func = GUM_ENTRYGATE (call_imm);
  }

  gum_exec_block_open_prolog (block, GUM_PROLOG_MINIMAL, gc, cws);

  /* Generate code for the target */
  gum_exec_ctx_get_branch_target_address (gc->ctx, target, gc, cws);

  gum_exec_block_write_entry_gate_call (block, entry_func, GUM_X86_XAX, gc,
      cws);

  if (can_backpatch_statically)
  {
    gum_exec_ctx_write_load_ctx_from_frame (gc->opened_prolog,
        GUM_X86_CTX_ARG_REG, cws);
    gum_x86_writer_put_call_address_with_aligned_arguments (cws, GUM_CALL_CAPI,
        GUM_ADDRESS (gum_exec_block_backpatch_call), 8,
        GUM_ARG_REGISTER, GUM_X86_XAX,
        GUM_ARG_REGISTER, GUM_X86_CTX_ARG_REG,
        GUM_ARG_ADDRESS, GUM_ADDRESS (block),
        GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start),
        GUM_ARG_ADDRESS, jmp_address - GUM_ADDRESS (block->code_start),
        GUM_ARG_ADDRESS, GUM_ADDRESS (opened_prolog),
        GUM_ARG_ADDRESS, GUM_ADDRESS (ret_real_address),
        GUM_ARG_ADDRESS, jmp_address - GUM_ADDRESS (block->code_start));
  }

  if (block->ic_entries != NULL)
  {
    gum_exec_ctx_write_load_ctx_from_frame (gc->opened_prolog,
        GUM_X86_CTX_ARG_REG, cws);
    gum_x86_writer_put_call_address_with_aligned_arguments (cws, GUM_CALL_CAPI,
        GUM_ADDRESS (gum_exec_block_backpatch_call_inline_cache), 4,
        GUM_ARG_REGISTER, GUM_X86_XAX,
        GUM_ARG_REGISTER, GUM_X86_CTX_ARG_REG,
        GUM_ARG_ADDRESS, GUM_ADDRESS (block),
        GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));

    gum_exec_block_write_branch_target_backpatch (block,
        GUM_INLINE_CACHE_FALLBACK_CALL_TARGETS, gc, cws);
  }

  if (!can_backpatch_statically)
  {
    gum_exec_ctx_write_push_real_return_address_in_frame (GUM_PROLOG_MINIMAL,
        GUM_X86_XBX, GUM_X86_XCX, GUM_ADDRESS (ret_real_address), cws);
  }

  gum_exec_block_write_resume (block, gc, cws);
  gum_exec_ctx_write_jmp_spilled (gc->ctx, cws);
}

static void
gum_exec_ctx_write_push_real_return_address (GumExecCtx * ctx,
                                             GumX86Writer * cw,
                                             GumAddress ret_real_address)
{
  gum_exec_ctx_write_spill (ctx, GUM_X86_XAX, cw);
  gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_XSP, GUM_X86_XSP,
      -(gssize) sizeof (gpointer));
  gum_x86_writer_put_mov_reg_address (cw, GUM_X86_XAX, ret_real_address);
  gum_x86_writer_put_mov_reg_offset_ptr_reg (cw, GUM_X86_XSP, 0, GUM_X86_XAX);
  gum_exec_ctx_write_unspill (ctx, GUM_X86_XAX, cw);
}

static void
gum_exec_block_write_jmp_transfer_code (GumExecBlock * block,
                                        const GumBranchTarget * target,
                                        GumExecCtxReplaceCurrentBlockFunc func,
                                        GumGeneratorContext * gc,
                                        guint id,
                                        GumAddress jcc_address)
{
  const gint trust_threshold = gc->ctx->stalker->trust_threshold;
  GumX86Writer * cw = gc->code_writer;
  GumX86Writer * cws = gc->slow_writer;
  const GumPrologType opened_prolog = gc->opened_prolog;
  gboolean can_backpatch_statically;
  GumAddress jmp_address = 0;

  can_backpatch_statically =
      trust_threshold >= 0 &&
      !target->is_indirect &&
      target->base == X86_REG_INVALID;

  if (trust_threshold >= 0 && !can_backpatch_statically)
  {
    gum_exec_block_close_prolog (block, gc, gc->code_writer);

    gum_exec_block_open_prolog (block, GUM_PROLOG_IC, gc, gc->code_writer);
    gum_exec_ctx_get_branch_target_address (gc->ctx, target, gc,
        gc->code_writer);
    gum_exec_block_write_inline_cache_code (block,
        GUM_INLINE_CACHE_FALLBACK_JUMP_TARGETS, gc, cw, cws);

    gum_exec_ctx_write_epilog (gc->ctx, GUM_PROLOG_IC, GUM_STACK_SWITCH,
        cw);
    gum_exec_ctx_write_jmp_spilled (gc->ctx, cw);
  }
  else
  {
    gum_exec_block_close_prolog (block, gc, cw);

    jmp_address = gum_write_jmp_field (cw, cws->pc);
    if (can_backpatch_statically)
    {
      _gum_block_recorder_note_link (&block->store->recorder, block,
          jmp_address + GUM_STALKER_ENTRY_FIELD_OFFSET,
          target->absolute_address);
    }
  }

  /* Cache miss, do it the hard way */
  gum_exec_block_close_prolog (block, gc, cws);

  /* Slow path */
  gum_exec_block_open_prolog (block, GUM_PROLOG_MINIMAL, gc, cws);
  gum_exec_ctx_get_branch_target_address (gc->ctx, target, gc, cws);
  gum_exec_block_write_entry_gate_call (block, func, GUM_X86_XAX, gc, cws);

  if (can_backpatch_statically)
  {
    gum_exec_ctx_write_load_ctx_from_frame (gc->opened_prolog,
        GUM_X86_CTX_ARG_REG, cws);

    switch (id)
    {
      case X86_INS_JMP:
      case X86_INS_CALL:
        gum_x86_writer_put_call_address_with_aligned_arguments (cws,
            GUM_CALL_CAPI, GUM_ADDRESS (gum_exec_block_backpatch_jmp), 7,
            GUM_ARG_REGISTER, GUM_X86_XAX,
            GUM_ARG_REGISTER, GUM_X86_CTX_ARG_REG,
            GUM_ARG_ADDRESS, GUM_ADDRESS (block),
            GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start),
            GUM_ARG_ADDRESS, GUM_ADDRESS (id),
            GUM_ARG_ADDRESS, jmp_address - GUM_ADDRESS (block->code_start),
            GUM_ARG_ADDRESS, GUM_ADDRESS (opened_prolog));
        break;
      default:
        gum_x86_writer_put_call_address_with_aligned_arguments (cws,
            GUM_CALL_CAPI, GUM_ADDRESS (gum_exec_block_backpatch_jmp), 7,
            GUM_ARG_REGISTER, GUM_X86_XAX,
            GUM_ARG_REGISTER, GUM_X86_CTX_ARG_REG,
            GUM_ARG_ADDRESS, GUM_ADDRESS (block),
            GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start),
            GUM_ARG_ADDRESS, GUM_ADDRESS (id),
            GUM_ARG_ADDRESS, jcc_address - GUM_ADDRESS (block->code_start),
            GUM_ARG_ADDRESS, GUM_ADDRESS (opened_prolog));
        break;
    }
  }

  if (block->ic_entries != NULL)
  {
    gum_exec_ctx_write_load_ctx_from_frame (gc->opened_prolog,
        GUM_X86_CTX_ARG_REG, cws);
    gum_x86_writer_put_call_address_with_aligned_arguments (cws, GUM_CALL_CAPI,
        GUM_ADDRESS (gum_exec_block_backpatch_inline_cache), 4,
        GUM_ARG_REGISTER, GUM_X86_XAX,
        GUM_ARG_REGISTER, GUM_X86_CTX_ARG_REG,
        GUM_ARG_ADDRESS, GUM_ADDRESS (block),
        GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));

    gum_exec_block_write_branch_target_backpatch (block,
        GUM_INLINE_CACHE_FALLBACK_JUMP_TARGETS, gc, cws);
  }

  gum_exec_block_write_resume (block, gc, cws);
  gum_exec_ctx_write_jmp_spilled (gc->ctx, cws);
}

/*
 * Return instructions are handled in a similar way to indirect branches using
 * an inline cache to determine the target. This avoids the overhead associated
 * with maintaining a shadow stack, and since most functions will have a very
 * limited number of call-sites, the inline cache should work very effectively.
 */
static void
gum_exec_block_write_ret_transfer_code (GumExecBlock * block,
                                        GumGeneratorContext * gc)
{
  GumInstruction * insn = gc->instruction;
  cs_x86 * x86 = &insn->ci->detail->x86;
  cs_x86_op * op = &x86->operands[0];
  guint16 npop = 0;

  if (x86->op_count != 0)
  {
    g_assert (x86->op_count == 1);
    g_assert (op->type == X86_OP_IMM);
    g_assert (op->imm <= G_MAXUINT16);
    npop = op->imm;
  }

  gum_exec_block_write_chaining_return_code (block, gc, npop);
}

static void
gum_exec_block_write_chaining_return_code (GumExecBlock * block,
                                           GumGeneratorContext * gc,
                                           guint16 npop)
{
  const gint trust_threshold = gc->ctx->stalker->trust_threshold;
  GumX86Writer * cw = gc->code_writer;
  GumX86Writer * cws = gc->slow_writer;

  if (trust_threshold >= 0)
  {
    gum_exec_block_close_prolog (block, gc, gc->code_writer);

    gum_exec_block_open_prolog (block, GUM_PROLOG_IC, gc, gc->code_writer);

    gum_exec_ctx_write_load_app_stack_from_frame (GUM_PROLOG_IC, GUM_X86_XAX,
        cw);
    gum_x86_writer_put_mov_reg_reg_ptr (cw, GUM_X86_XAX, GUM_X86_XAX);

    gum_exec_block_write_inline_cache_code (block,
        GUM_INLINE_CACHE_FALLBACK_JUMP_TARGETS, gc, cw, cws);

    gum_exec_ctx_write_epilog (gc->ctx, GUM_PROLOG_IC, GUM_STACK_SWITCH,
        cw);
    gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_XSP, GUM_X86_XSP,
        npop + sizeof (gpointer));
    gum_exec_ctx_write_jmp_spilled (gc->ctx, cw);
  }
  else
  {
    gum_x86_writer_put_jmp_address (cw, GUM_ADDRESS (cws->code));
  }

  /* Cache miss, do it the hard way */
  gum_exec_block_close_prolog (block, gc, cws);

  /* Slow path */
  gum_exec_block_open_prolog (block, GUM_PROLOG_MINIMAL, gc, cws);

  /*
   * If the user emits a CALL instruction from within their transformer, then
   * this will result in control flow returning back to the code slab when that
   * function returns. The target address for this RET is therefore not an
   * instrumented block (e.g. a real address within the application which has
   * been instrumented), but actually a code address within an instrumented
   * block itself. This therefore needs to be treated as a special case.
   *
   * Also since we cannot guarantee that code addresses between a stalker
   * instance and an observer are identical (hence prefetched backpatches are
   * communicated in terms of their real address), whilst these can be
   * backpatched by adding them to the inline cache, they cannot be prefetched.
   *
   * This block handles the backpatching of the entry into the inline cache, but
   * the block is still fetched by the call to `ret_slow_path` below, but the
   * ctx->current_block is not set and therefore the block is not backpatched by
   * gum_exec_block_backpatch_inline_cache in the traditional way.
   */
  if (trust_threshold >= 0)
  {
    gum_exec_ctx_write_load_app_stack_from_frame (GUM_PROLOG_MINIMAL,
        GUM_X86_XAX, cws);
    gum_x86_writer_put_mov_reg_reg_ptr (cws, GUM_X86_THUNK_REG_ARG1,
        GUM_X86_XAX);

    gum_exec_ctx_write_load_ctx_from_frame (gc->opened_prolog,
        GUM_X86_CTX_ARG_REG, cws);
    gum_x86_writer_put_call_address_with_aligned_arguments (cws, GUM_CALL_CAPI,
        GUM_ADDRESS (gum_exec_block_backpatch_slab), 3,
        GUM_ARG_ADDRESS, GUM_ADDRESS (block),
        GUM_ARG_REGISTER, GUM_X86_CTX_ARG_REG,
        GUM_ARG_REGISTER, GUM_X86_THUNK_REG_ARG1);
  }

  gum_exec_ctx_write_load_app_stack_from_frame (GUM_PROLOG_MINIMAL,
      GUM_X86_XAX, cws);
  gum_x86_writer_put_mov_reg_reg_ptr (cws, GUM_X86_THUNK_REG_ARG1, GUM_X86_XAX);

  gum_exec_block_write_entry_gate_call (block, GUM_ENTRYGATE (ret_slow_path),
      GUM_X86_THUNK_REG_ARG1, gc, cws);

  if (trust_threshold >= 0)
  {
    gum_exec_ctx_write_load_ctx_from_frame (gc->opened_prolog,
        GUM_X86_CTX_ARG_REG, cws);
    gum_x86_writer_put_call_address_with_aligned_arguments (cws, GUM_CALL_CAPI,
        GUM_ADDRESS (gum_exec_block_backpatch_inline_cache), 4,
        GUM_ARG_REGISTER, GUM_X86_XAX,
        GUM_ARG_REGISTER, GUM_X86_CTX_ARG_REG,
        GUM_ARG_ADDRESS, GUM_ADDRESS (block),
        GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));

    gum_exec_block_write_branch_target_backpatch (block,
        GUM_INLINE_CACHE_FALLBACK_JUMP_TARGETS, gc, cws);
  }

  gum_exec_block_write_resume (block, gc, cws);
  gum_x86_writer_put_lea_reg_reg_offset (cws, GUM_X86_XSP, GUM_X86_XSP,
      npop + sizeof (gpointer));
  gum_exec_ctx_write_jmp_spilled (gc->ctx, cws);
}

static void
gum_exec_block_write_inline_cache_code (GumExecBlock * block,
                                        GumInlineCacheFallback fallback,
                                        GumGeneratorContext * gc,
                                        GumX86Writer * cw,
                                        GumX86Writer * cws)
{
  GumExecCtx * ctx = gc->ctx;
  GumIcEntry ** table;
  gconstpointer miss = cw->code + 1;
  gconstpointer hit = cw->code + 2;
  guint i;

  table = _gum_code_store_new_ic_table (ctx->store);
  block->ic_entries = table;
  _gum_block_recorder_note_ic_table (&ctx->store->recorder, table);

  for (i = 0; i != ctx->stalker->ic_entries; i++)
  {
    if (cw->addressing == GUM_X86_ADDRESSING_SLOTTED)
    {
      gum_x86_writer_put_mov_reg_address (cw, GUM_X86_XBX,
          GUM_ADDRESS (table));
      gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_XBX,
          GUM_X86_XBX, i * sizeof (GumIcEntry *));
    }
    else
    {
      gum_write_mov_reg_data_ptr (cw, GUM_X86_XBX, GUM_ADDRESS (&table[i]));
    }
    gum_x86_writer_put_test_reg_reg (cw, GUM_X86_XBX, GUM_X86_XBX);
    gum_x86_writer_put_jcc_near_label (cw, X86_INS_JE, miss, GUM_NO_HINT);
    gum_x86_writer_put_cmp_reg_offset_ptr_reg (cw, GUM_X86_XBX,
        G_STRUCT_OFFSET (GumIcEntry, real_start), GUM_X86_XAX);
    gum_x86_writer_put_jcc_near_label (cw, X86_INS_JE, hit, GUM_NO_HINT);
  }

  gum_x86_writer_put_label (cw, miss);
  gum_write_branch_target_lookup (ctx->store->branch_target_index_bits,
      fallback, hit, cw);
  gum_x86_writer_put_jmp_address (cw, GUM_ADDRESS (cws->code));

  gum_x86_writer_put_label (cw, hit);

  gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_XAX, GUM_X86_XBX,
      G_STRUCT_OFFSET (GumIcEntry, code_start));
  gum_exec_ctx_write_spill (gc->ctx, GUM_X86_XAX, cw);
}

static void
gum_write_branch_target_lookup (guint index_bits,
                                GumInlineCacheFallback fallback,
                                gconstpointer hit,
                                GumX86Writer * cw)
{
  gconstpointer miss = cw->code + 1;
  const gssize frame_offset = GUM_IC_PROLOG_APP_STACK_OFFSET;
  const gssize scratch_offset = frame_offset + GUM_FRAME_SCRATCH_OFFSET;
  gsize targets_offset;

  targets_offset = (fallback == GUM_INLINE_CACHE_FALLBACK_CALL_TARGETS)
      ? G_STRUCT_OFFSET (GumExecCtx, call_targets)
      : G_STRUCT_OFFSET (GumExecCtx, jump_targets);

  gum_x86_writer_put_mov_reg_offset_ptr_reg (cw, GUM_X86_XSP, scratch_offset,
      GUM_X86_XAX);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_XBX, GUM_X86_XSP,
      frame_offset + sizeof (gpointer));
  gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_XBX, GUM_X86_XBX,
      targets_offset);
  gum_x86_writer_put_and_reg_u32 (cw, GUM_X86_EAX,
      ((guint32) 1 << index_bits) - 1);
  gum_x86_writer_put_mov_reg_base_index_scale_offset_ptr (cw, GUM_X86_XBX,
      GUM_X86_XBX, GUM_X86_XAX, sizeof (gpointer), 0);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_XAX, GUM_X86_XSP,
      scratch_offset);
  gum_x86_writer_put_test_reg_reg (cw, GUM_X86_XBX, GUM_X86_XBX);
  gum_x86_writer_put_jcc_short_label (cw, X86_INS_JE, miss, GUM_NO_HINT);
  gum_x86_writer_put_cmp_reg_offset_ptr_reg (cw, GUM_X86_XBX,
      G_STRUCT_OFFSET (GumIcEntry, real_start), GUM_X86_XAX);
  gum_x86_writer_put_jcc_short_label (cw, X86_INS_JE, hit, GUM_NO_HINT);
  gum_x86_writer_put_label (cw, miss);
}

static void
gum_exec_block_write_branch_target_backpatch (
    GumExecBlock * block,
    GumInlineCacheFallback fallback,
    GumGeneratorContext * gc,
    GumX86Writer * cw)
{
  GumAddress backpatch;

  backpatch = (fallback == GUM_INLINE_CACHE_FALLBACK_CALL_TARGETS)
      ? GUM_ADDRESS (gum_exec_block_backpatch_call_target)
      : GUM_ADDRESS (gum_exec_block_backpatch_jump_target);

  gum_exec_ctx_write_load_ctx_from_frame (gc->opened_prolog,
      GUM_X86_CTX_ARG_REG, cw);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_XAX,
      GUM_X86_CTX_ARG_REG, G_STRUCT_OFFSET (GumExecCtx, current_block));
  gum_x86_writer_put_call_address_with_aligned_arguments (cw, GUM_CALL_CAPI,
      backpatch, 4,
      GUM_ARG_REGISTER, GUM_X86_XAX,
      GUM_ARG_REGISTER, GUM_X86_CTX_ARG_REG,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));
}

static void
gum_exec_block_write_entry_gate_call (GumExecBlock * block,
                                      GumExecCtxReplaceCurrentBlockFunc gate,
                                      GumX86Reg start_address_reg,
                                      GumGeneratorContext * gc,
                                      GumX86Writer * cw)
{
  gum_exec_ctx_write_load_ctx_from_frame (gc->opened_prolog,
      GUM_X86_CTX_ARG_REG, cw);
  gum_x86_writer_put_call_address_with_aligned_arguments (cw, GUM_CALL_CAPI,
      GUM_ADDRESS (gate), 4,
      GUM_ARG_REGISTER, GUM_X86_CTX_ARG_REG,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_REGISTER, start_address_reg,
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));

  if (gc->ctx->stalker->trust_threshold >= 0)
  {
    gum_exec_ctx_write_load_ctx_from_frame (gc->opened_prolog, GUM_X86_XAX,
        cw);
    gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_XAX, GUM_X86_XAX,
        G_STRUCT_OFFSET (GumExecCtx, current_block));
  }
}

static void
gum_exec_block_write_resume (GumExecBlock * block,
                             GumGeneratorContext * gc,
                             GumX86Writer * cw)
{
  gum_exec_ctx_write_resume (gc->ctx, gc->opened_prolog, GUM_STACK_SWITCH,
      cw);
  gc->opened_prolog = GUM_PROLOG_NONE;
}

/*
 * This function is responsible for backpatching code_slab addresses into the
 * inline cache. This may be encountered, for example when control flow returns
 * following execution of a CALL instruction emitted by a transformer.
 */
static void
gum_exec_block_backpatch_slab (GumExecBlock * block,
                               GumExecCtx * ctx,
                               gpointer target)
{
  if (!_gum_code_store_contains (ctx->store, target))
    return;

  _gum_code_store_publish_new_ic_entry (ctx->store, block->ic_entries, target,
      target);
}

static void
gum_exec_block_write_single_step_transfer_code (GumExecBlock * block,
                                                GumGeneratorContext * gc)
{
  guint8 code[] = {
    0xc6, 0x40, 0x00,                         /* mov byte [xax+X], state */
          GUM_EXEC_CTX_SINGLE_STEPPING_ON_CALL,
  };
  guint8 trap_code[] = {
    0x9c,                                     /* pushfd              */
    0x81, 0x0c, 0x24, 0x00, 0x01, 0x00, 0x00, /* or [esp], 0x100     */
    0x9d                                      /* popfd               */
  };
  GumX86Writer * cw = gc->code_writer;

  code[2] = G_STRUCT_OFFSET (GumExecCtx, mode);

  gum_exec_ctx_write_spill (gc->ctx, GUM_X86_XAX, cw);
  gum_exec_ctx_write_load_current_ctx (gc->ctx, GUM_X86_XAX, cw);
  gum_x86_writer_put_bytes (cw, code, sizeof (code));
  gum_exec_ctx_write_unspill (gc->ctx, GUM_X86_XAX, cw);
  gum_x86_writer_put_bytes (cw, trap_code, sizeof (trap_code));
  gum_x86_writer_put_jmp_address (cw, GUM_ADDRESS (gc->instruction->start));
}

#ifdef GUM_HAVE_SYSENTER_VIRTUALIZATION

static void
gum_exec_block_write_sysenter_continuation_code (GumExecBlock * block,
                                                 GumGeneratorContext * gc)
{
  if (gc->ctx->stalker->trust_threshold >= 0 &&
      (block->store->key.sink_mask & GUM_RET) != 0)
  {
    gum_exec_block_write_ret_event_code (block, gc, GUM_CODE_UNINTERRUPTIBLE);
  }

  gum_exec_block_write_native_return_continuation_code (block,
      GUM_ENTRYGATE (sysenter_slow_path), gc);
}

#endif

static void
gum_exec_block_write_native_return_continuation_code (
    GumExecBlock * block,
    GumExecCtxReplaceCurrentBlockFunc gate,
    GumGeneratorContext * gc)
{
  GumStalker * stalker = gc->ctx->stalker;
  const gint trust_threshold = stalker->trust_threshold;
  GumX86Writer * cw = gc->code_writer;
  GumX86Writer * cws = gc->slow_writer;

  if (trust_threshold >= 0)
  {
    gum_exec_block_open_prolog (block, GUM_PROLOG_IC, gc, gc->code_writer);

    /*
     * But first, check if we've been asked to unfollow, in which case we'll
     * enter the Stalker so the unfollow can be completed...
     */
    gum_exec_ctx_write_load_ctx_from_frame (gc->opened_prolog, GUM_X86_XAX,
        cw);
    gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_EAX, GUM_X86_XAX,
        G_STRUCT_OFFSET (GumExecCtx, state));
    gum_x86_writer_put_cmp_reg_i32 (cw, GUM_X86_EAX,
        GUM_EXEC_CTX_UNFOLLOW_PENDING);
    gum_x86_writer_put_jcc_near (cw, X86_INS_JE, cws->code, GUM_UNLIKELY);

    gum_exec_ctx_write_load_native_return_from_frame (gc->opened_prolog,
        GUM_X86_XAX, cw);

    gum_exec_block_write_inline_cache_code (block,
        GUM_INLINE_CACHE_FALLBACK_JUMP_TARGETS, gc, cw, cws);

    gum_exec_ctx_write_epilog (gc->ctx, gc->opened_prolog,
        GUM_STACK_SWITCH, cw);
    gum_exec_ctx_write_jmp_spilled (gc->ctx, cw);
  }
  else
  {
    gum_x86_writer_put_jmp_address (cw, GUM_ADDRESS (cws->code));
  }

  /* Cache miss, do it the hard way */
  gum_exec_block_close_prolog (block, gc, cws);

  /*
   * Slow path (resolve dynamically)
   */
  gum_exec_block_open_prolog (block, GUM_PROLOG_MINIMAL, gc, cws);

  gum_exec_ctx_write_load_native_return_from_frame (gc->opened_prolog,
      GUM_X86_THUNK_REG_ARG1, cws);
  gum_exec_block_write_entry_gate_call (block, gate, GUM_X86_THUNK_REG_ARG1,
      gc, cws);

  if (trust_threshold >= 0)
  {
    gum_exec_ctx_write_load_ctx_from_frame (gc->opened_prolog,
        GUM_X86_CTX_ARG_REG, cws);
    gum_x86_writer_put_call_address_with_aligned_arguments (cws, GUM_CALL_CAPI,
        GUM_ADDRESS (gum_exec_block_backpatch_inline_cache), 4,
        GUM_ARG_REGISTER, GUM_X86_XAX,
        GUM_ARG_REGISTER, GUM_X86_CTX_ARG_REG,
        GUM_ARG_ADDRESS, GUM_ADDRESS (block),
        GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));

    gum_exec_block_write_branch_target_backpatch (block,
        GUM_INLINE_CACHE_FALLBACK_JUMP_TARGETS, gc, cws);
  }

  gum_exec_block_write_resume (block, gc, cws);
  gum_exec_ctx_write_jmp_spilled (gc->ctx, cws);

  gum_x86_relocator_skip_one_no_label (gc->relocator);
}

static void
gum_exec_block_write_call_event_code (GumExecBlock * block,
                                      const GumBranchTarget * target,
                                      GumGeneratorContext * gc,
                                      GumCodeContext cc)
{
  GumX86Writer * cw = gc->code_writer;

  gum_exec_block_open_prolog (block, GUM_PROLOG_FULL, gc, gc->code_writer);

  gum_exec_ctx_get_branch_target_address (gc->ctx, target, gc,
      gc->code_writer);

  gum_exec_ctx_write_load_ctx_from_frame (gc->opened_prolog,
      GUM_X86_CTX_ARG_REG, cw);
  gum_x86_writer_put_call_address_with_aligned_arguments (cw, GUM_CALL_CAPI,
      GUM_ADDRESS (gum_exec_ctx_emit_call_event), 4,
      GUM_ARG_REGISTER, GUM_X86_CTX_ARG_REG,
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start),
      GUM_ARG_REGISTER, GUM_X86_XAX,
      GUM_ARG_REGISTER, GUM_X86_XBX);

  gum_exec_block_write_unfollow_check_code (block, gc, cc);
  gum_exec_block_close_prolog (block, gc, gc->code_writer);
}

static void
gum_exec_block_write_ret_event_code (GumExecBlock * block,
                                     GumGeneratorContext * gc,
                                     GumCodeContext cc)
{
  gum_exec_block_open_prolog (block, GUM_PROLOG_FULL, gc, gc->code_writer);

  gum_exec_ctx_write_load_ctx_from_frame (gc->opened_prolog,
      GUM_X86_CTX_ARG_REG, gc->code_writer);
  gum_x86_writer_put_call_address_with_aligned_arguments (gc->code_writer,
      GUM_CALL_CAPI, GUM_ADDRESS (gum_exec_ctx_emit_ret_event), 3,
      GUM_ARG_REGISTER, GUM_X86_CTX_ARG_REG,
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start),
      GUM_ARG_REGISTER, GUM_X86_XBX);

  gum_exec_block_write_unfollow_check_code (block, gc, cc);
  gum_exec_block_close_prolog (block, gc, gc->code_writer);
}

static void
gum_exec_block_write_exec_event_code (GumExecBlock * block,
                                      GumGeneratorContext * gc,
                                      GumCodeContext cc)
{
  gum_exec_block_open_prolog (block, GUM_PROLOG_FULL, gc, gc->code_writer);

  gum_exec_ctx_write_load_ctx_from_frame (gc->opened_prolog,
      GUM_X86_CTX_ARG_REG, gc->code_writer);
  gum_x86_writer_put_call_address_with_aligned_arguments (gc->code_writer,
      GUM_CALL_CAPI, GUM_ADDRESS (gum_exec_ctx_emit_exec_event), 3,
      GUM_ARG_REGISTER, GUM_X86_CTX_ARG_REG,
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start),
      GUM_ARG_REGISTER, GUM_X86_XBX);

  gum_exec_block_write_unfollow_check_code (block, gc, cc);
  gum_exec_block_close_prolog (block, gc, gc->code_writer);
}

static void
gum_exec_block_write_block_event_code (GumExecBlock * block,
                                       GumGeneratorContext * gc,
                                       GumCodeContext cc)
{
  gum_exec_block_open_prolog (block, GUM_PROLOG_FULL, gc, gc->code_writer);

  gum_exec_ctx_write_load_ctx_from_frame (gc->opened_prolog,
      GUM_X86_CTX_ARG_REG, gc->code_writer);
  gum_x86_writer_put_call_address_with_aligned_arguments (gc->code_writer,
      GUM_CALL_CAPI, GUM_ADDRESS (gum_exec_ctx_emit_block_event), 3,
      GUM_ARG_REGISTER, GUM_X86_CTX_ARG_REG,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_REGISTER, GUM_X86_XBX);

  gum_exec_block_write_unfollow_check_code (block, gc, cc);
  gum_exec_block_close_prolog (block, gc, gc->code_writer);
}

static void
gum_exec_block_write_unfollow_check_code (GumExecBlock * block,
                                          GumGeneratorContext * gc,
                                          GumCodeContext cc)
{
  GumX86Writer * cw = gc->code_writer;
  gconstpointer beach = cw->code + 1;

  if (cc != GUM_CODE_INTERRUPTIBLE)
    return;

  gum_exec_ctx_write_load_ctx_from_frame (gc->opened_prolog,
      GUM_X86_CTX_ARG_REG, cw);
  gum_x86_writer_put_call_address_with_aligned_arguments (cw, GUM_CALL_CAPI,
      GUM_ADDRESS (gum_exec_ctx_maybe_unfollow), 2,
      GUM_ARG_REGISTER, GUM_X86_CTX_ARG_REG,
      GUM_ARG_ADDRESS, GUM_ADDRESS (gc->instruction->start));
  gum_x86_writer_put_test_reg_reg (cw, GUM_X86_EAX, GUM_X86_EAX);
  gum_x86_writer_put_jcc_near_label (cw, X86_INS_JE, beach, GUM_LIKELY);

  gum_exec_ctx_write_resume (gc->ctx, gc->opened_prolog, GUM_STACK_SWITCH,
      cw);
  gum_exec_ctx_write_jmp_spilled (gc->ctx, cw);

  gum_x86_writer_put_label (cw, beach);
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

  gum_exec_ctx_write_load_ctx_from_frame (GUM_PROLOG_FULL, GUM_X86_CTX_ARG_REG,
      gc->code_writer);
  gum_x86_writer_put_call_address_with_aligned_arguments (gc->code_writer,
      GUM_CALL_CAPI, GUM_ADDRESS (gum_exec_block_invoke_call_probes), 3,
      GUM_ARG_ADDRESS, GUM_ADDRESS (block),
      GUM_ARG_REGISTER, GUM_X86_CTX_ARG_REG,
      GUM_ARG_REGISTER, GUM_X86_XBX);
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
  gpointer * return_address_slot;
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

  return_address_slot = GSIZE_TO_POINTER (GUM_CPU_CONTEXT_XSP (cpu_context));

  d.target_address = target_address;
  d.return_address = *return_address_slot;
  d.stack_data = return_address_slot;
  d.cpu_context = cpu_context;

  GUM_CPU_CONTEXT_XIP (cpu_context) = GPOINTER_TO_SIZE (target_address);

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
                            GumX86Writer * cw)
{
  if (gc->opened_prolog >= type)
    return;

  /* We don't want to handle this case for performance reasons */
  g_assert (gc->opened_prolog == GUM_PROLOG_NONE);

  gum_generator_context_release_user_data_reg (block, gc, cw);

  gc->opened_prolog = type;

  gum_exec_ctx_write_prolog (gc->ctx, type, GUM_STACK_SWITCH, cw);
}

static void
gum_exec_block_close_prolog (GumExecBlock * block,
                             GumGeneratorContext * gc,
                             GumX86Writer * cw)
{
  if (gc->opened_prolog == GUM_PROLOG_NONE)
    return;

  gum_exec_ctx_write_epilog (gc->ctx, gc->opened_prolog,
      GUM_STACK_SWITCH, cw);

  gc->opened_prolog = GUM_PROLOG_NONE;
}

static void
gum_write_segment_prefix (uint8_t segment,
                          GumX86Writer * cw)
{
  switch (segment)
  {
    case X86_REG_INVALID: break;

    case X86_REG_CS: gum_x86_writer_put_u8 (cw, 0x2e); break;
    case X86_REG_SS: gum_x86_writer_put_u8 (cw, 0x36); break;
    case X86_REG_DS: gum_x86_writer_put_u8 (cw, 0x3e); break;
    case X86_REG_ES: gum_x86_writer_put_u8 (cw, 0x26); break;
    case X86_REG_FS: gum_x86_writer_put_u8 (cw, 0x64); break;
    case X86_REG_GS: gum_x86_writer_put_u8 (cw, 0x65); break;

    default:
      g_assert_not_reached ();
      break;
  }
}

static void
gum_write_mov_reg_thread_ptr (GumX86Writer * cw,
                              GumX86Reg reg,
                              const GumThreadCellLayout * cell)
{
  const guint32 displacement = gum_thread_cell_displacement (cell);

  switch (gum_thread_cell_segment (cell))
  {
    case X86_REG_FS:
      gum_x86_writer_put_mov_reg_fs_u32_ptr (cw, reg, displacement);
      break;
    case X86_REG_GS:
      gum_x86_writer_put_mov_reg_gs_u32_ptr (cw, reg, displacement);
      break;
    default:
      gum_x86_writer_put_mov_reg_u32_ptr (cw, reg, displacement);
      break;
  }
}

static void
gum_write_mov_thread_ptr_reg (GumX86Writer * cw,
                              const GumThreadCellLayout * cell,
                              GumX86Reg reg)
{
  const guint32 displacement = gum_thread_cell_displacement (cell);

  switch (gum_thread_cell_segment (cell))
  {
    case X86_REG_FS:
      gum_x86_writer_put_mov_fs_u32_ptr_reg (cw, displacement, reg);
      break;
    case X86_REG_GS:
      gum_x86_writer_put_mov_gs_u32_ptr_reg (cw, displacement, reg);
      break;
    default:
      gum_x86_writer_put_mov_u32_ptr_reg (cw, displacement, reg);
      break;
  }
}

static void
gum_write_jmp_thread_ptr (GumX86Writer * cw,
                          const GumThreadCellLayout * cell)
{
  const guint8 jmp_sib_disp32[] = { 0xff, 0x24, 0x25 };
  const guint32 displacement_le =
      GUINT32_TO_LE (gum_thread_cell_displacement (cell));

  gum_write_thread_segment_prefix (cell, cw);
  gum_x86_writer_put_bytes (cw, jmp_sib_disp32, sizeof (jmp_sib_disp32));
  gum_x86_writer_put_bytes (cw, (const guint8 *) &displacement_le,
      sizeof (displacement_le));
}

static void
gum_write_thread_segment_prefix (const GumThreadCellLayout * cell,
                                 GumX86Writer * cw)
{
  const x86_reg segment = gum_thread_cell_segment (cell);

  if (segment != X86_REG_DS)
    gum_write_segment_prefix (segment, cw);
}

static x86_reg
gum_thread_cell_segment (const GumThreadCellLayout * cell)
{
#ifdef G_OS_NONE
  switch (cell->anchor)
  {
    case GUM_BAREBONE_THREAD_ANCHOR_X86_FS:
      return X86_REG_FS;
    case GUM_BAREBONE_THREAD_ANCHOR_X86_GS:
      return X86_REG_GS;
    default:
      return X86_REG_DS;
  }
#else
  return GUM_THREAD_SEGMENT;
#endif
}

static guint32
gum_thread_cell_displacement (const GumThreadCellLayout * cell)
{
  guint32 displacement = cell->thread_pointer_bias + cell->value_offset;

#ifdef G_OS_NONE
  if (cell->anchor == GUM_BAREBONE_THREAD_ANCHOR_ADDRESS)
    displacement += (guint32) (cell->anchor_value & ~cell->anchor_clear_bits);
#endif

  return displacement;
}

static GumAddress
gum_write_jmp_field (GumX86Writer * cw,
                     GumAddress target)
{
  GumAddress jmp;

  gum_write_field_alignment (cw, GUM_JMP_FIELD_OFFSET);
  jmp = cw->pc;

  gum_write_jmp_rel32 (cw, target);

  return jmp;
}

static void
gum_write_jmp_rel32 (GumX86Writer * cw,
                     GumAddress target)
{
  guint8 code[GUM_JMP_REL32_SIZE];
  gint32 distance;

  if (!gum_compute_rel32 (GSIZE_TO_POINTER (cw->pc + sizeof (code)),
        GSIZE_TO_POINTER (target), &distance))
  {
    g_assert_not_reached ();
  }

  code[0] = 0xe9;
  distance = GINT32_TO_LE (distance);
  memcpy (code + 1, &distance, sizeof (distance));
  gum_x86_writer_put_bytes (cw, code, sizeof (code));
  gum_log_reference (cw, GUM_X86_REFERENCE_PC_RELATIVE,
      cw->pc - sizeof (guint32), sizeof (guint32), target);
}

static void
gum_log_reference (GumX86Writer * cw,
                   GumX86ReferenceKind kind,
                   GumAddress field,
                   guint size,
                   GumAddress target)
{
  GumX86Reference * reference;

  if (cw->reference_log == NULL)
    return;

  reference = gum_metal_array_append (cw->reference_log);
  reference->kind = kind;
  reference->size = size;
  reference->field = field;
  reference->pc = field + size;
  reference->target = target;
}

static void
gum_write_mov_reg_data_ptr (GumX86Writer * cw,
                            GumX86Reg reg,
                            GumAddress address)
{
#if GLIB_SIZEOF_VOID_P == 8
  if (!_gum_stalker_can_jump (cw->pc + GUM_RIP_DISP32_OFFSET, address))
  {
    gum_x86_writer_put_mov_reg_u64 (cw, reg, address);
    gum_x86_writer_put_mov_reg_reg_ptr (cw, reg, reg);
    return;
  }
#endif

  gum_x86_writer_put_mov_reg_near_ptr (cw, reg, address);
}

static void
gum_write_field_alignment (GumX86Writer * cw,
                           guint field_offset)
{
  gum_x86_writer_put_nop_padding (cw,
      (4 - ((cw->pc + field_offset) & 3)) & 3);
}

static gboolean
gum_compute_rel32 (gconstpointer from,
                   gconstpointer target,
                   gint32 * distance)
{
#if GLIB_SIZEOF_VOID_P == 8
  gint64 d;

  d = (gint64) GPOINTER_TO_SIZE (target) - (gint64) GPOINTER_TO_SIZE (from);
  if (!GUM_IS_WITHIN_INT32_RANGE (d))
    return FALSE;

  *distance = d;
#else
  *distance = GPOINTER_TO_SIZE (target) - GPOINTER_TO_SIZE (from);
#endif

  return TRUE;
}

#if GLIB_SIZEOF_VOID_P == 8

static void
gum_write_jmp_far (GumX86Writer * cw,
                   GumAddress target)
{
  const guint8 jmp_rip_disp32[] = { 0xff, 0x25, 0x00, 0x00, 0x00, 0x00 };
  guint64 target_le = GUINT64_TO_LE (target);

  gum_x86_writer_put_bytes (cw, jmp_rip_disp32, sizeof (jmp_rip_disp32));
  gum_x86_writer_put_bytes (cw, (const guint8 *) &target_le,
      sizeof (target_le));
}

static void
gum_write_lea_xax_near_address (GumX86Writer * cw,
                                GumAddress address)
{
  const guint8 lea_rax_rip_disp32[] = { 0x48, 0x8d, 0x05 };
  gint32 distance;

  if (!gum_compute_rel32 (
        GSIZE_TO_POINTER (cw->pc + sizeof (lea_rax_rip_disp32) +
            sizeof (distance)),
        GSIZE_TO_POINTER (address), &distance))
  {
    g_assert_not_reached ();
  }

  distance = GINT32_TO_LE (distance);
  gum_x86_writer_put_bytes (cw, lea_rax_rip_disp32,
      sizeof (lea_rax_rip_disp32));
  gum_x86_writer_put_bytes (cw, (const guint8 *) &distance,
      sizeof (distance));
}

#endif

static GumX86Reg
gum_x86_meta_reg_from_real_reg (GumX86Reg reg)
{
  if (reg >= GUM_X86_EAX && reg <= GUM_X86_EDI)
    return (GumX86Reg) (GUM_X86_XAX + reg - GUM_X86_EAX);
  else if (reg >= GUM_X86_RAX && reg <= GUM_X86_RDI)
    return (GumX86Reg) (GUM_X86_XAX + reg - GUM_X86_RAX);
#if GLIB_SIZEOF_VOID_P == 8
  else if (reg >= GUM_X86_R8D && reg <= GUM_X86_R15D)
    return reg;
  else if (reg >= GUM_X86_R8 && reg <= GUM_X86_R15)
    return reg;
#endif
  else if (reg == GUM_X86_RIP)
    return GUM_X86_XIP;
  else if (reg != GUM_X86_NONE)
    g_assert_not_reached ();

  return GUM_X86_NONE;
}

#ifdef HAVE_WINDOWS

static gboolean
gum_stalker_on_exception (GumExceptionDetails * details,
                          gpointer user_data)
{
  GumStalker * self = GUM_STALKER (user_data);
  GumCpuContext * cpu_context = &details->context;
  CONTEXT * tc = details->native_context;
  GumNativeRegisterValue pc, sp;
  GumExecCtx * pending_ctx, * dispatching_ctx;

  if (details->type != GUM_EXCEPTION_SINGLE_STEP)
    return FALSE;

  pc = GUM_CPU_CONTEXT_XIP (cpu_context);
  sp = GUM_CPU_CONTEXT_XSP (cpu_context);

  pending_ctx = gum_stalker_find_exec_ctx_by_breakpoint (self,
      details->thread_id, pc, sp);
  if (pending_ctx != NULL)
  {
    gum_stalker_restore_debug_registers (self, tc, pending_ctx);

    pending_ctx->previous_pc = 0;
    pending_ctx->previous_sp = 0;

    GUM_CPU_CONTEXT_XIP (cpu_context) = pending_ctx->infect_body;

    return TRUE;
  }

  dispatching_ctx = gum_stalker_find_exec_ctx_first_armed_at (self,
      details->thread_id, pc);
  if (dispatching_ctx != NULL)
  {
    gum_stalker_restore_debug_registers (self, tc, dispatching_ctx);

    return TRUE;
  }

# if GLIB_SIZEOF_VOID_P == 8
  return FALSE;
# else
  {
    GumExecCtx * ctx;

    ctx = gum_stalker_get_exec_ctx ();
    if (ctx == NULL)
      return FALSE;

    switch (ctx->mode)
    {
      case GUM_EXEC_CTX_NORMAL:
      case GUM_EXEC_CTX_SINGLE_STEPPING_ON_CALL:
      {
        DWORD instruction_after_call_here;
        DWORD instruction_after_call_above_us;

        ctx->previous_dr0 = tc->Dr0;
        ctx->previous_dr1 = tc->Dr1;
        ctx->previous_dr2 = tc->Dr2;
        ctx->previous_dr7 = tc->Dr7;

        tc->Dr7 = 0x00000700;

        instruction_after_call_here = cpu_context->eip +
            gum_x86_reader_insn_length ((guint8 *) cpu_context->eip);
        tc->Dr0 = instruction_after_call_here;
        gum_enable_hardware_breakpoint (&tc->Dr7, 0);

        tc->Dr1 = (DWORD) self->ki_user_callback_dispatcher_impl;
        gum_enable_hardware_breakpoint (&tc->Dr7, 1);

        instruction_after_call_above_us =
            (DWORD) gum_find_system_call_above_us (self,
                (gpointer *) cpu_context->esp);
        if (instruction_after_call_above_us != 0)
        {
          tc->Dr2 = instruction_after_call_above_us;
          gum_enable_hardware_breakpoint (&tc->Dr7, 2);
        }

        ctx->mode = GUM_EXEC_CTX_SINGLE_STEPPING_THROUGH_CALL;

        break;
      }
      case GUM_EXEC_CTX_SINGLE_STEPPING_THROUGH_CALL:
      {
        tc->Dr0 = ctx->previous_dr0;
        tc->Dr1 = ctx->previous_dr1;
        tc->Dr2 = ctx->previous_dr2;
        tc->Dr7 = ctx->previous_dr7;

        gum_exec_ctx_switch_block (ctx, NULL,
            GSIZE_TO_POINTER (cpu_context->eip),
            GSIZE_TO_POINTER (cpu_context->eip));
        cpu_context->eip = (DWORD) ctx->resume_at;

        ctx->mode = GUM_EXEC_CTX_NORMAL;

        break;
      }
      default:
        g_assert_not_reached ();
    }

    return TRUE;
  }
#endif
}

static GumExecCtx *
gum_stalker_find_exec_ctx_by_breakpoint (GumStalker * self,
                                         GumThreadId thread_id,
                                         GumNativeRegisterValue pc,
                                         GumNativeRegisterValue sp)
{
  GumExecCtx * ctx = NULL;
  GSList * cur;

  GUM_STALKER_LOCK (self);

  for (cur = self->contexts; cur != NULL; cur = cur->next)
  {
    GumExecCtx * candidate = cur->data;

    if (candidate->thread_id == thread_id &&
        gum_exec_ctx_breakpoint_is_armed_for (candidate, pc, sp))
    {
      ctx = candidate;
      break;
    }
  }

  GUM_STALKER_UNLOCK (self);

  return ctx;
}

static void
gum_stalker_restore_debug_registers (GumStalker * self,
                                     CONTEXT * tc,
                                     GumExecCtx * ctx)
{
  tc->Dr0 = ctx->previous_dr0;
  tc->Dr7 = ctx->previous_dr7;
# if GLIB_SIZEOF_VOID_P == 8
  if (self->continue_ignores_debug_registers)
    gum_set_current_thread_debug_registers (tc);
# endif
}

static GumExecCtx *
gum_stalker_find_exec_ctx_first_armed_at (GumStalker * self,
                                          GumThreadId thread_id,
                                          GumNativeRegisterValue pc)
{
  GumExecCtx * ctx = NULL;
  GSList * cur;

  GUM_STALKER_LOCK (self);

  for (cur = self->contexts; cur != NULL; cur = cur->next)
  {
    GumExecCtx * candidate = cur->data;

    if (candidate->thread_id == thread_id && candidate->previous_pc == pc)
      ctx = candidate;
  }

  GUM_STALKER_UNLOCK (self);

  return ctx;
}

# if GLIB_SIZEOF_VOID_P == 8

static void
gum_set_current_thread_debug_registers (const CONTEXT * tc)
{
#ifdef _MSC_VER
  __declspec (align (64))
#endif
      CONTEXT dc
#ifndef _MSC_VER
        __attribute__ ((aligned (64)))
#endif
        = { 0, };

  dc.ContextFlags = CONTEXT_DEBUG_REGISTERS;
  dc.Dr0 = tc->Dr0;
  dc.Dr1 = tc->Dr1;
  dc.Dr2 = tc->Dr2;
  dc.Dr3 = tc->Dr3;
  dc.Dr7 = tc->Dr7;

  SetThreadContext (GetCurrentThread (), &dc);
}

# endif

static void
gum_enable_hardware_breakpoint (GumNativeRegisterValue * dr7_reg,
                                guint index)
{
  /* Set both RWn and LENn to 00. */
  *dr7_reg &= ~((GumNativeRegisterValue) 0xf << (16 + (2 * index)));

  /* Set LE bit. */
  *dr7_reg |= (GumNativeRegisterValue) (1 << (2 * index));
}

# if GLIB_SIZEOF_VOID_P == 8

static gboolean
gum_continue_ignores_debug_registers (void)
{
  NTSTATUS (WINAPI * rtl_get_version) (PRTL_OSVERSIONINFOW info);
  RTL_OSVERSIONINFOW info = { 0, };

  rtl_get_version = (NTSTATUS (WINAPI *) (PRTL_OSVERSIONINFOW))
      GetProcAddress (GetModuleHandleW (L"ntdll.dll"), "RtlGetVersion");

  info.dwOSVersionInfoSize = sizeof (info);
  rtl_get_version (&info);

  return info.dwMajorVersion < 6 ||
      (info.dwMajorVersion == 6 && info.dwMinorVersion < 2);
}

# else

static void
gum_collect_export (GArray * impls,
                    const WCHAR * module_name,
                    const gchar * export_name)
{
  HMODULE module_handle;

  module_handle = GetModuleHandleW (module_name);
  if (module_handle == NULL)
    return;

  gum_collect_export_by_handle (impls, module_handle, export_name);
}

static void
gum_collect_export_by_handle (GArray * impls,
                              HMODULE module_handle,
                              const gchar * export_name)
{
  gsize impl;

  impl = GPOINTER_TO_SIZE (GetProcAddress (module_handle, export_name));
  if (impl == 0)
    return;

  g_array_append_val (impls, impl);
}

static gpointer
gum_find_system_call_above_us (GumStalker * stalker,
                               gpointer * start_esp)
{
  gpointer * top_esp, * cur_esp;
  guint8 call_fs_c0_code[] = { 0x64, 0xff, 0x15, 0xc0, 0x00, 0x00, 0x00 };
  guint8 call_ebp_8_code[] = { 0xff, 0x55, 0x08 };
  guint8 * minimum_address, * maximum_address;

#ifdef _MSC_VER
  __asm
  {
    mov eax, fs:[4];
    mov [top_esp], eax;
  }
#else
  asm volatile (
      "movl %%fs:4, %k0"
      : "=q" (top_esp)
  );
#endif

  if ((guint) ABS (top_esp - start_esp) > stalker->page_size)
  {
    top_esp = (gpointer *) ((GPOINTER_TO_SIZE (start_esp) +
        (stalker->page_size - 1)) & ~(stalker->page_size - 1));
  }

  /* These boundaries are quite artificial... */
  minimum_address = (guint8 *) stalker->user32_start + sizeof (call_fs_c0_code);
  maximum_address = (guint8 *) stalker->user32_end - 1;

  for (cur_esp = start_esp + 1; cur_esp < top_esp; cur_esp++)
  {
    guint8 * address = (guint8 *) *cur_esp;

    if (address >= minimum_address && address <= maximum_address)
    {
      if (memcmp (address - sizeof (call_fs_c0_code), call_fs_c0_code,
          sizeof (call_fs_c0_code)) == 0
          || memcmp (address - sizeof (call_ebp_8_code), call_ebp_8_code,
          sizeof (call_ebp_8_code)) == 0)
      {
        return address;
      }
    }
  }

  return NULL;
}

# endif

#endif

static gpointer
gum_find_thread_exit_implementation (void)
{
#if defined (HAVE_DARWIN)
  GumAddress result = 0;
  GumModule * pthread;
  GumMatchPattern * pattern;

  pthread = gum_process_find_module_by_name (
      "/usr/lib/system/libsystem_pthread.dylib");

  pattern = gum_match_pattern_new_from_string (
#if GLIB_SIZEOF_VOID_P == 8
      /*
       * Verified on macOS:
       * - 10.14.6
       * - 10.15.6
       * - 11.0 Beta 3
       */
      "55 "            /* push rbp                       */
      "48 89 e5 "      /* mov rbp, rsp                   */
      "41 57 "         /* push r15                       */
      "41 56 "         /* push r14                       */
      "53 "            /* push rbx                       */
      "50 "            /* push rax                       */
      "49 89 f6 "      /* mov r14, rsi                   */
      "49 89 ff"       /* mov r15, rdi                   */
      "bf 01 00 00 00" /* mov edi, 0x1                   */
#else
      /*
       * Verified on macOS:
       * - 10.14.6
       */
      "55 "            /* push ebp                       */
      "89 e5 "         /* mov ebp, esp                   */
      "53 "            /* push ebx                       */
      "57 "            /* push edi                       */
      "56 "            /* push esi                       */
      "83 ec 0c "      /* sub esp, 0xc                   */
      "89 d6 "         /* mov esi, edx                   */
      "89 cf"          /* mov edi, ecx                   */
#endif
  );

  gum_memory_scan (gum_module_get_range (pthread), pattern,
      gum_store_thread_exit_match, &result);

  gum_match_pattern_unref (pattern);

  /* Non-public symbols are all <redacted> on iOS. */
#ifndef HAVE_IOS
  if (result == 0)
    result = gum_module_find_symbol_by_name (pthread, "_pthread_exit");
#endif

  g_object_unref (pthread);

  return GSIZE_TO_POINTER (result);
#elif defined (HAVE_GLIBC)
  return GSIZE_TO_POINTER (gum_module_find_export_by_name (
        gum_process_get_libc_module (),
        "__call_tls_dtors"));
#elif defined (HAVE_ANDROID)
  return GSIZE_TO_POINTER (gum_module_find_export_by_name (
        gum_process_get_libc_module (),
        "pthread_exit"));
#elif defined (HAVE_PROSPERO)
  return GSIZE_TO_POINTER (
      gum_module_find_global_export_by_name ("pthread_exit"));
#elif defined (HAVE_FREEBSD)
  GumAddress result;
  GumModule * libthr;

  libthr = gum_process_find_module_by_name ("libthr.so.3");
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
  return gum_barebone_query_thread_exit_routine ();
#else
  return NULL;
#endif
}

#ifdef HAVE_DARWIN

static gboolean
gum_store_thread_exit_match (GumAddress address,
                             gsize size,
                             gpointer user_data)
{
  GumAddress * result = user_data;

  *result = address;

  return FALSE;
}

#endif

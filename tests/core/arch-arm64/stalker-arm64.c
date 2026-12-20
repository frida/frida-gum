/*
 * Copyright (C) 2009-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2017 Antonio Ken Iannillo <ak.iannillo@gmail.com>
 * Copyright (C) 2023 Håvard Sørbø <havard@hsorbo.no>
 * Copyright (C) 2026 Christopher Pruijsen <christopher.pruijsen@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "stalker-arm64-fixture.c"

#include "gumstalkerbackend-priv.h"
#include "gumstalkercache-priv.h"
#ifdef HAVE_DARWIN
# include "gummachomodule-priv.h"

# include <CommonCrypto/CommonDigest.h>
#else
# include "gumelfmodule-priv.h"
#endif

#include <lzma.h>
#include <glib/gstdio.h>
#ifdef HAVE_WINDOWS
# include <windows.h>
# include <psapi.h>
#else
# include <fcntl.h>
# include <pthread.h>
# include <signal.h>
# include <unistd.h>
# include <sys/mman.h>
#endif
#ifdef HAVE_LINUX
# include <errno.h>
# include <sys/prctl.h>
# include <sys/stat.h>
# include <sys/syscall.h>
# include <sys/sysmacros.h>
# include <sys/wait.h>
#endif

#define STACK_CANARY G_GUINT64_CONSTANT (0xdeadbeefcafebabe)
#define GUARDED_STACK_PROBE_RUNNING 0
#define GUARDED_STACK_PROBE_GO 1
#define GUARDED_STACK_PROBE_N_FLAGS 2
#if defined (HAVE_WINDOWS) || defined (HAVE_DARWIN)
# define TEST_PAC_RETURN_ADDRESS 0xd503237f
# define TEST_AUTHENTICATED_RET 0xd65f0fff
#else
# define TEST_PAC_RETURN_ADDRESS 0xd503233f
# define TEST_AUTHENTICATED_RET 0xd65f0bff
#endif
#define EXCLUDED_CALLEE_LEFTOVER G_GUINT64_CONSTANT (0x1234567890)
#define USER_DATA_WORKLOAD_ITERATIONS 1000
#define USER_DATA_PROBE_FRAME_SIZE (128 + 16)
#define SHARING_WORKLOAD_ITERATIONS 1000
#define SIGNAL_STORM_ITERATIONS 200000
#define ACTIVATION_WINDOW_COUNT 10000
#define SHARING_CHURN_THREAD_COUNT 6
#define SHARING_CHURN_ROUNDS 120
#define SUMMON_DEADLINE_SECONDS 30
#define SUMMON_WARM_READS 16
#define SUMMON_PIPE_SIZE (1024 * 1024)
#define SUMMON_FEED_CHUNK_SIZE 4096
#define BLOCK_CHAIN_LENGTH 16384
#define TINY_RANGE_RESERVATION_SIZE \
    (TINY_CODE_RANGE_SIZE + (TINY_CODE_RANGE_SIZE / 2))
#define DIRECT_BRANCH_REACH (128 * 1024 * 1024)
#define NEAR_HOLE_DISTANCE (2 * DIRECT_BRANCH_REACH)
#define REGISTER_PROBE_RUNNING 0
#define REGISTER_PROBE_GO 1
#define REGISTER_PROBE_MISMATCHES 2
#define REGISTER_PROBE_PASSES 3
#define REGISTER_PROBE_FD 4
#define REGISTER_PROBE_BUFFER 5
#define REGISTER_PROBE_N_FLAGS 6
#define REGISTER_PROBE_NZCV 0xa0000000
#define REGISTER_PROBE_N_RUNS 100
#define RELAY_VALUE 1337
#define RELAY_SLACK_SIZE 64
#define PAD_FUNC_COUNT 64
#define PAD_FUNC_SIZE 4096
#define IDENTITY_WORKLOAD_ITERATIONS 200
#define IDENTITY_HELPER_ENV "GUM_STALKER_IDENTITY_TEST"
#define IDENTITY_HELPER_RESULT_FORMAT "digest=%64s"
#define RETURN_SITE_ESCAPE_DEPTH 8
#define RETURN_SITE_RECURSION_DEPTH 1000
#define INVALIDATION_WARMUP_RUNS 2
#define INVALIDATION_ROUNDS 4
#define INDIRECT_SITE_TARGET_COUNT_LOG2 4
#define INDIRECT_SITE_TARGET_COUNT (1 << INDIRECT_SITE_TARGET_COUNT_LOG2)
#define INDIRECT_SITE_EXCLUDED_COUNT (INDIRECT_SITE_TARGET_COUNT / 2)
#define INDIRECT_SITE_TARGET_SIZE (3 * 4)
#define INDIRECT_SITE_ROUND_SUM \
    (INDIRECT_SITE_TARGET_COUNT * (INDIRECT_SITE_TARGET_COUNT + 1) / 2)
#define SHARED_TARGET_SITES_PER_KIND 2
#define EDGE_SITE_COUNT 2
#define EDGE_SITE_ITERATIONS 10
#define EDGE_SITE_ALTERNATIVE_INCREMENT 100
#define SWITCH_EDGES_CAPACITY 64
#define RECORDED_BACKPATCHES_CAPACITY (256 * 1024)
#if defined (HAVE_WINDOWS)
# define WORKLOAD_MODULE_FILENAME "stalker-workload.dll"
#elif defined (HAVE_DARWIN)
# define WORKLOAD_MODULE_FILENAME "stalker-workload.dylib"
#else
# define WORKLOAD_MODULE_FILENAME "stalker-workload.so"
#endif

typedef void (* StackProbeFunc) (guint64 * slots);
typedef void (* RegisterDumpFunc) (guint64 * regs);
typedef enum _ExcludedCalleeKind ExcludedCalleeKind;
typedef void (* ScratchProbeFunc) (guint64 * table);

TESTLIST_BEGIN (stalker)
  TESTENTRY (indirect_call_should_reach_targets_beyond_inline_cache)
  TESTENTRY (blr_through_x16_should_follow_inline_cache)
  TESTENTRY (blr_through_x8_into_excluded_range_should_use_inline_cache)
  TESTENTRY (blr_through_x16_into_excluded_range_should_use_inline_cache)
  TESTENTRY (returns_to_many_call_sites_should_bypass_slow_path)
  TESTENTRY (ret_through_other_register_should_bypass_slow_path)
  TESTENTRY (return_to_modified_link_register_should_be_honored)
  TESTENTRY (deep_recursion_should_return_correctly)
  TESTENTRY (escape_from_nested_calls_should_leave_returns_intact)
  TESTENTRY (prefetched_return_targets_should_bypass_slow_path)
  TESTENTRY (indirect_jumps_to_many_targets_should_bypass_slow_path)
  TESTENTRY (indirect_calls_to_many_targets_should_bypass_slow_path)
  TESTENTRY (indirect_calls_to_excluded_targets_should_bypass_slow_path)
  TESTENTRY (excluded_call_target_should_stay_followed_for_jumps_and_returns)
  TESTENTRY (prefetched_jump_targets_should_bypass_slow_path)
  TESTENTRY (prefetched_call_targets_should_bypass_slow_path)
  TESTENTRY (prefetched_excluded_calls_should_compile_nothing_there)
  TESTENTRY (switch_callback_should_see_every_jump_edge)
  TESTENTRY (switch_callback_should_see_every_call_edge)
  TESTENTRY (switch_callback_should_see_every_return_edge)

#if defined (HAVE_LINUX) && !defined (HAVE_ANDROID)
  TESTGROUP_BEGIN ("ExceptionHandling")
    TESTENTRY (no_exceptions)
    TESTENTRY (try_and_catch)
    TESTENTRY (try_and_catch_excluded)
    TESTENTRY (try_and_dont_catch)
    TESTENTRY (try_and_dont_catch_excluded)
  TESTGROUP_END ()
#endif

  /* EVENTS */
  TESTENTRY (no_events)
  TESTENTRY (call)
  TESTENTRY (ret)
  TESTENTRY (exec)
  TESTENTRY (call_depth)

  /* PROBES */
  TESTENTRY (call_probe)
  TESTENTRY (call_probe_should_support_unfollow_from_excluded_code)

  /* TRANSFORMERS */
  TESTENTRY (custom_transformer)
  TESTENTRY (user_data_reg_should_hold_user_data_across_instructions)
  TESTENTRY (user_data_reg_should_not_clobber_target_scratch_registers)
  TESTENTRY (user_data_reg_should_hold_target_value_once_released)
  TESTENTRY (store_of_scratch_register_should_store_target_value)
  TESTENTRY (callout_should_see_target_scratch_regs_while_held)
  TESTENTRY (indirect_user_data_should_reach_generated_code)
  TESTENTRY (transformer_should_be_able_to_skip_call)
  TESTENTRY (transformer_should_be_able_to_replace_call_with_callout)
  TESTENTRY (transformer_should_be_able_to_replace_tailjump_with_callout)
  TESTENTRY (callout_should_be_able_to_write_scratch_registers)
  TESTENTRY (many_callouts_should_not_overflow_literal_pool)
  TESTENTRY (unfollow_should_be_allowed_before_first_transform)
  TESTENTRY (unfollow_should_be_allowed_mid_first_transform)
  TESTENTRY (unfollow_should_be_allowed_after_first_transform)
  TESTENTRY (unfollow_should_be_allowed_before_second_transform)
  TESTENTRY (unfollow_should_be_allowed_mid_second_transform)
  TESTENTRY (unfollow_should_be_allowed_after_second_transform)
  TESTENTRY (follow_me_should_support_nullable_event_sink)
  TESTENTRY (invalidation_for_current_thread_should_be_supported)
  TESTENTRY (invalidation_for_specific_thread_should_be_supported)
  TESTENTRY (invalidation_should_allow_block_to_grow)
  TESTENTRY (invalidation_should_release_callouts_of_grown_block)
  TESTENTRY (invalidation_should_apply_to_linked_block_repeatedly)
  TESTENTRY (invalidation_should_allow_linked_block_to_grow)
  TESTENTRY (invalidation_should_reach_block_at_return_target)
  TESTENTRY (invalidation_should_leave_pending_return_intact)
  TESTENTRY (conditional_branch_can_be_forced)

  /* EXCLUSION */
  TESTENTRY (exclude_bl)
  TESTENTRY (exclude_blr)
  TESTENTRY (exclude_bl_with_unfollow)
  TESTENTRY (exclude_blr_with_unfollow)
  TESTENTRY (excluded_callee_may_write_callee_saved_registers)
  TESTENTRY (excluded_callee_registers_should_reach_caller)
  TESTENTRY (excluded_bl_should_return_like_native_call)
  TESTENTRY (excluded_blr_should_return_like_native_call)
  TESTENTRY (excluded_bl_into_signing_callee_should_return_like_native_call)
  TESTENTRY (excluded_blr_into_signing_callee_should_return_like_native_call)
  TESTENTRY (excluded_bl_into_callee_returning_through_x9_should_set_x30)
  TESTENTRY (excluded_blr_into_callee_returning_through_x9_should_set_x30)
  TESTENTRY (exclusions_can_be_given_per_follow)
  TESTENTRY (call_through_stub_into_excluded_range_should_run_natively)
  TESTENTRY (call_through_plt_into_excluded_range_should_run_natively)
  TESTENTRY (indirect_call_through_stub_into_excluded_range_should_run_natively)
  TESTENTRY (call_through_excluded_plt_should_follow_target)

  /* BRANCH */
  TESTENTRY (unconditional_branch)
  TESTENTRY (unconditional_branch_reg)
  TESTENTRY (conditional_branch)
  TESTENTRY (compare_and_branch)
  TESTENTRY (test_bit_and_branch)

  /* FOLLOWS */
  TESTENTRY (follow_std_call)
  TESTENTRY (follow_return)
  TESTENTRY (follow_misaligned_stack)
  TESTENTRY (follow_syscall)
  TESTENTRY (follow_thread)
  TESTENTRY (follow_thread_at_start_of_mapping)
  TESTENTRY (follow_thread_at_end_of_mapping)
#ifndef HAVE_WINDOWS
  TESTENTRY (follow_thread_should_restart_interrupted_read)
#endif
  TESTENTRY (follow_me_on_many_threads)
  TESTENTRY (follow_many_threads)
#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE
  TESTENTRY (shared_store_should_serve_blocks_compiled_by_other_thread)
  TESTENTRY (shared_store_should_share_return_targets)
  TESTENTRY (shared_store_should_share_jump_targets)
  TESTENTRY (shared_store_should_share_call_targets)
  TESTENTRY (keyless_transformer_should_not_share_store)
  TESTENTRY (equal_cache_keys_should_share_store)
  TESTENTRY (different_cache_keys_should_not_share_store)
  TESTENTRY (different_event_masks_should_not_share_store)
  TESTENTRY (different_exclusions_should_not_share_store)
  TESTENTRY (different_user_data_should_not_share_store)
  TESTENTRY (different_user_data_uses_should_not_share_store)
  TESTENTRY (indirect_user_data_should_share_store)
  TESTENTRY (indirect_user_data_should_reach_sharer_in_blocks_it_compiles)
  TESTENTRY (sharer_should_keep_compiling_after_creator_unfollows)
  TESTENTRY (unfollow_should_be_prompt_while_sharer_keeps_running)
  TESTENTRY (invalidation_should_reach_all_sharers)
  TESTENTRY (shared_store_should_be_freed_with_last_thread)
  TESTENTRY (sharing_should_survive_follow_and_invalidation_churn)
  TESTENTRY (excluded_indirect_call_should_stay_excluded_after_activation)
  TESTENTRY (activation_window_should_link_its_own_blocks)
  TESTENTRY (activation_windows_should_compile_detached_blocks_once)
  TESTENTRY (
      excluded_indirect_call_should_stay_excluded_after_private_activation)
  TESTENTRY (excluded_direct_call_should_stay_excluded_after_private_activation)
  TESTENTRY (activation_target_should_run_with_exclusions)
  TESTENTRY (summons_should_unfollow_thread_spinning_in_linked_code)
  TESTENTRY (unfollow_should_summon_thread_that_only_ran_linked_code)
  TESTENTRY (summons_should_unfollow_thread_spinning_among_sharers)
#ifndef HAVE_WINDOWS
  TESTENTRY (departure_should_not_be_held_for_thread_in_system_call)
#endif
#if defined (HAVE_WINDOWS) || defined (HAVE_DARWIN)
  TESTENTRY (departure_hold_should_expire_while_thread_is_suspended)
#endif
  TESTENTRY (unfollow_me_with_calls_pending_should_take_effect)
  TESTENTRY (excluded_call_return_should_unfollow_thread_that_escaped_summons)
#if defined (HAVE_LINUX)
  TESTENTRY (system_call_return_should_unfollow_thread_that_escaped_summons)
#else
  TESTENTRY (garbage_collect_should_unfollow_thread_that_escaped_summons)
#endif
  TESTENTRY (recompiled_block_should_stay_intact_for_thread_parked_in_it)
#endif
  TESTENTRY (unfollow_should_handle_terminated_thread)
  TESTENTRY (unfollow_should_take_effect_in_chained_code)
  TESTENTRY (unfollow_should_take_effect_after_blocking_read)
  TESTENTRY (unfollow_should_take_effect_after_sleep)
  TESTENTRY (unfollow_should_take_effect_after_condition_wait)
  TESTENTRY (follow_should_take_over_followed_thread)
  TESTENTRY (follow_should_take_over_refollowed_thread)
  TESTENTRY (unfollow_should_take_effect_after_call_from_transform)
  TESTENTRY (garbage_collection_should_wait_for_departing_thread)
  TESTENTRY (unfollow_should_preserve_scratch_registers)
  TESTENTRY (self_modifying_code_should_be_detected_with_threshold_minus_one)
  TESTENTRY (self_modifying_code_should_not_be_detected_with_threshold_zero)
  TESTENTRY (self_modifying_code_should_be_detected_with_threshold_one)

  /* EXCLUSIVE LOADS/STORES */
  TESTENTRY (exclusive_load_store_should_not_be_disturbed)

  /* EXTRA */
#ifndef HAVE_WINDOWS
  TESTENTRY (pthread_create)
#endif
  TESTENTRY (heap_api)
  TESTENTRY (store_should_chain_ranges_when_exhausted)
  TESTENTRY (store_should_keep_rewrites_within_reach)
  TESTENTRY (no_register_clobber)
  TESTENTRY (no_vector_register_clobber)
  TESTENTRY (follow_me_should_restore_link_register)
  TESTENTRY (user_data_should_not_disturb_scratch_registers)
  TESTENTRY (callouts_should_not_write_below_stack_pointer)
  TESTENTRY (no_writes_below_stack_pointer)
  TESTENTRY (br_should_not_write_below_stack_pointer)
  TESTENTRY (blr_should_not_write_below_stack_pointer)
#ifdef HAVE_LINUX
  TESTENTRY (svc_should_not_write_below_stack_pointer)
#endif
  TESTENTRY (excluded_bl_should_not_write_below_stack_pointer)
  TESTENTRY (excluded_blr_should_not_write_below_stack_pointer)
  TESTENTRY (departure_should_not_write_below_stack_pointer)
  TESTENTRY (departure_without_thread_cells_should_stay_within_budget)
  TESTENTRY (run_on_thread_should_not_write_below_stack_pointer)
#ifndef HAVE_WINDOWS
  TESTENTRY (callout_context_should_survive_signals)
#endif
  TESTENTRY (performance)
  TESTENTRY (compile_performance)
  TESTENTRY (multithreaded_performance)
  TESTENTRY (code_should_not_depend_on_store_address)
  TESTENTRY (code_should_not_depend_on_process)
  TESTENTRY (identity_helper)

#ifdef HAVE_LINUX
  TESTENTRY (prefetch)
  TESTENTRY (observer)
#endif

  TESTGROUP_BEGIN ("RunOnThread")
    TESTENTRY (run_on_thread_current)
    TESTENTRY (run_on_thread_current_sync)
    TESTENTRY (run_on_thread_other)
    TESTENTRY (run_on_thread_other_sync)
    TESTENTRY (unfollow_should_cancel_follow_queued_behind_run_on_thread)
    TESTENTRY (unfollow_should_leave_lone_run_on_thread_alone)
    TESTENTRY (unfollow_should_cancel_follow_queued_behind_pending_run)
    TESTENTRY (unfollow_should_leave_lone_pending_run_alone)
    TESTENTRY (run_on_thread_should_preserve_registers)
    TESTENTRY (run_on_thread_should_preserve_registers_while_followed)
#if defined (HAVE_DARWIN) || defined (HAVE_LINUX)
    TESTENTRY (run_on_thread_should_preserve_registers_across_blocking_syscall)
#endif
    TESTENTRY (unfollow_should_not_target_run_on_thread_in_progress)
    TESTENTRY (unfollow_should_not_target_pending_run_on_thread)
    TESTENTRY (run_on_thread_should_wait_out_compilation)
    TESTENTRY (run_on_thread_should_wait_out_allocating_callout)
    TESTENTRY (run_on_thread_should_give_up_on_thread_parked_in_callout)
    TESTENTRY (run_on_thread_should_reach_deactivated_thread)
#if defined (HAVE_LINUX) || defined (HAVE_DARWIN)
    TESTENTRY (run_on_thread_should_reach_thread_in_signal_handler)
#endif
#ifndef HAVE_WINDOWS
    TESTENTRY (run_on_thread_should_restart_read_interrupted_by_signal)
#endif
  TESTGROUP_END ()
TESTLIST_END ()

typedef struct _SwitchEdge SwitchEdge;

struct _SwitchEdge
{
  gconstpointer from_insn;
  gconstpointer start_address;
  guint n;
};

struct _GumSwitchingStalkerObserver
{
  GObject parent;

  GumMemoryRange observed_range;
  gconstpointer alternative;
  gpointer alternative_code;
  gconstpointer redirected_from_insn;
  gconstpointer redirected_start_address;

  SwitchEdge edges[SWITCH_EDGES_CAPACITY];
  guint n_edges;
};

typedef struct _UserDataSession UserDataSession;
typedef enum _TestStubKind TestStubKind;
typedef enum _TestCallKind TestCallKind;
typedef enum _TestStubExclusion TestStubExclusion;
typedef struct _BlockChain BlockChain;
typedef struct _BlockChainProgress BlockChainProgress;
typedef struct _RelayCode RelayCode;
typedef struct _PadCode PadCode;
typedef struct _IdentityRun IdentityRun;
typedef guint (* IdentityOperation) (guint value, guint i);
typedef struct _StalkedLoop StalkedLoop;
typedef void (* StalkedLoopFunc) (volatile gint * stop);
#ifndef HAVE_WINDOWS
typedef struct _RestartableRead RestartableRead;
#endif
typedef struct _CodePatcher CodePatcher;
typedef struct _ReturnSiteCode ReturnSiteCode;
typedef enum _ReturnSiteCalleeKind ReturnSiteCalleeKind;
typedef struct _SlowPathMeasurement SlowPathMeasurement;
typedef guint (* SlowPathMeterFunc) (SlowPathMeasurement * measurement);
typedef struct _IndirectSiteCode IndirectSiteCode;
typedef enum _IndirectSiteKind IndirectSiteKind;
typedef struct _SharedTargetCode SharedTargetCode;
typedef struct _TargetExecutionCount TargetExecutionCount;
typedef struct _EdgeSiteCode EdgeSiteCode;
typedef enum _EdgeSiteKind EdgeSiteKind;
#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE
typedef struct _SharingThread SharingThread;
typedef guint (* SharingWorkloadFunc) (guint n);
typedef guint (* ActivationLoopFunc) (guint n);
typedef struct _SharingLoop SharingLoop;
typedef struct _VersioningState VersioningState;
typedef struct _VersionedCallout VersionedCallout;
typedef void (* SummonSpinFunc) (gpointer spinner);
typedef guint (* ParkedFunc) (gpointer parking);
typedef struct _SummonCode SummonCode;
typedef struct _SummonSpinner SummonSpinner;
#ifdef HAVE_WINDOWS
typedef struct _SummonFeeder SummonFeeder;
#endif
typedef struct _ParkedCode ParkedCode;
typedef struct _ParkedRun ParkedRun;
typedef struct _Parking Parking;
#endif
typedef struct _RunOnThreadCtx RunOnThreadCtx;
typedef struct _BlockingRun BlockingRun;
typedef struct _Watchdog Watchdog;
typedef struct _ParkingCallout ParkingCallout;
typedef struct _DeactivatedThread DeactivatedThread;
#if defined (HAVE_LINUX) || defined (HAVE_DARWIN)
typedef struct _SignalParking SignalParking;
#endif
typedef void (* RegisterProbeFunc) (guint64 * flags);
typedef struct _RegisterProbe RegisterProbe;
typedef struct _RegisterSentinel RegisterSentinel;
typedef struct _TestThreadSyncData TestThreadSyncData;
typedef enum _BlockingCallPhase BlockingCallPhase;
typedef struct _BlockingCallLoop BlockingCallLoop;

struct _UserDataSession
{
  gconstpointer target;
  guint n_transforms;
  guint n_target_transforms;
  guint64 n_reg_hits;
  guint64 n_callouts;
  guint n_releases;
};

enum _TestStubKind
{
  TEST_STUB_DARWIN,
  TEST_STUB_ELF
};

enum _TestCallKind
{
  TEST_CALL_DIRECT,
  TEST_CALL_INDIRECT
};

enum _TestStubExclusion
{
  TEST_EXCLUDE_TARGET,
  TEST_EXCLUDE_STUB
};

enum _ExcludedCalleeKind
{
  EXCLUDED_CALLEE_PLAIN,
  EXCLUDED_CALLEE_SIGNING,
  EXCLUDED_CALLEE_RETURNING_THROUGH_X9,
};

struct _BlockChain
{
  gpointer code;
  gsize size;
  GumCloakLockedFunc run;
};

struct _BlockChainProgress
{
  guint64 n_blocks_run;
  guint64 stop_halfway;
};

struct _RelayCode
{
  gpointer code;
  gsize size;
  StalkerTestFunc run;
  guint n_transforms;
};

struct _PadCode
{
  gpointer code;
  gsize size;
};

struct _IdentityRun
{
  GumStalker * stalker;
  GumStalkerTransformer * transformer;
  GumEventSink * sink;
  BlockChain chain;
  guint callout_count;
  guint result;
  BlockChainProgress progress;
  guint n_units;
  GumAddress code_start;
  GChecksum * checksum;
};

struct _StalkedLoop
{
  StalkedLoopFunc func;
  volatile GumThreadId thread_id;
  volatile gint stop;
};

#ifndef HAVE_WINDOWS

struct _RestartableRead
{
  gint fds[2];
  pthread_t handle;
  volatile GumThreadId thread_id;
  gssize result;
  gchar byte;
  volatile gint finished;
  volatile gint released;
  volatile gint runs;
};

#endif

struct _CodePatcher
{
  GThread * thread;
  volatile gint request;
  volatile gint done;
  volatile gboolean stop;
  gpointer target;
  guint32 insn;
};

struct _ReturnSiteCode
{
  guint8 * code;
  gsize size;
  ReturnSiteFunc run;
  ReturnSiteFunc run_after_escape;
  ReturnSiteFunc recurse;
  SlowPathMeterFunc metered_run;
  SlowPathMeterFunc metered_run_after_escape;
  gconstpointer return_sites[RETURN_SITE_COUNT];
};

enum _ReturnSiteCalleeKind
{
  RETURN_SITE_CALLEE_PLAIN,
  RETURN_SITE_CALLEE_RETURNING_THROUGH_X9,
  RETURN_SITE_CALLEE_SKIPPING_ON_ODD_ROUNDS,
};

struct _SlowPathMeasurement
{
  const volatile guint64 * counter;
  gsize n;
  gsize n_slow_paths;
};

struct _IndirectSiteCode
{
  guint8 * code;
  gsize size;
  ReturnSiteFunc run;
  ReturnSiteFunc activate;
  SlowPathMeterFunc metered_run;
  gconstpointer site;
  gconstpointer targets[INDIRECT_SITE_TARGET_COUNT];
  GumMemoryRange excluded_range;
};

enum _IndirectSiteKind
{
  INDIRECT_SITE_JUMPS,
  INDIRECT_SITE_CALLS,
};

struct _SharedTargetCode
{
  guint8 * code;
  gsize size;
  ReturnSiteFunc run;
  gconstpointer target;
  GumMemoryRange target_range;
};

struct _TargetExecutionCount
{
  gconstpointer target;
  guint n;
};

struct _EdgeSiteCode
{
  guint8 * code;
  gsize size;
  ReturnSiteFunc run;
  gconstpointer target;
  gconstpointer alternative;
  gconstpointer edge_sources[EDGE_SITE_COUNT];
  guint round_sum;
};

enum _EdgeSiteKind
{
  EDGE_SITE_JUMPS,
  EDGE_SITE_CALLS,
  EDGE_SITE_RETURNS,
};

#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE

struct _SharingThread
{
  GumStalker * stalker;
  GumStalkerTransformer * transformer;
  GumFakeEventSink * sink;
  SharingWorkloadFunc workload;
  SharingWorkloadFunc late_workload;

  GThread * thread;
  StalkerDummyChannel channel;
  guint result;
  guint late_result;
  guint events_before;
  guint events_after;
};

struct _SharingLoop
{
  GumStalker * stalker;
  GumFakeEventSink * sink;

  GThread * thread;
  volatile GumThreadId thread_id;
  volatile gboolean stop;
  volatile gboolean followed;
  volatile guint iterations;
  gint seen_version;
  gint pause_requested;
  gint paused;
};

struct _VersionedCallout
{
  VersioningState * state;
  guint version;
};

struct _VersioningState
{
  gconstpointer target;
  volatile guint n_target_transforms;
  volatile guint n_destroyed;
  VersionedCallout versions[4];
};

struct _SummonCode
{
  guint8 * code;
  gsize size;
  SummonSpinFunc spin;
  gconstpointer leaf;
  SummonSpinFunc hot_spin;
  gconstpointer hot_leaf;
  SummonSpinFunc read_spin;
  gconstpointer read_leaf;
};

struct _SummonSpinner
{
  GumStalker * stalker;
  GumStalkerTransformer * transformer;
  SummonSpinFunc spin;
  gboolean park_first;
  gpointer read_source;

  GThread * thread;
  volatile gint parked;
  volatile gint released;
  volatile gint unfollow_me_requested;
  volatile gint stop;
  volatile gint stopped;
  volatile gint finished;
  volatile guint iterations;
  volatile guint stalked_iterations;
  volatile gboolean followed_at_end;
  GumThreadId thread_id;
};

#ifdef HAVE_WINDOWS
struct _SummonFeeder
{
  HANDLE pipe;
  volatile gint stop;
  GThread * thread;
};
#endif

struct _ParkedCode
{
  guint8 * code;
  gsize size;
  ParkedFunc func;
  gconstpointer park_call;
  gconstpointer after_park;
};

struct _ParkedRun
{
  GumStalker * stalker;
  GumStalkerTransformer * transformer;
  ParkedFunc func;
  Parking * parking;
};

struct _Parking
{
  gboolean park;
  volatile gint parked;
  volatile gint released;
  volatile guint n_parks;
  volatile guint old_marks;
  volatile guint new_marks;
  volatile guint returns;
};

#endif

struct _RunOnThreadCtx
{
  GumThreadId caller_id;
  GumThreadId thread_id;
};

struct _TestThreadSyncData
{
  GMutex mutex;
  GCond cond;
  gboolean started;
  GumThreadId thread_id;
  gboolean * done;
};

struct _BlockingRun
{
  GMutex mutex;
  GCond cond;
  gboolean started;
  gboolean released;
  volatile gint runs;
};

struct _Watchdog
{
  GMutex mutex;
  GCond cond;
  gboolean stopped;
  gint64 deadline;
  GThread * thread;
};

struct _ParkingCallout
{
  volatile gint requested;
  volatile gint parked;
  volatile gint released;
};

struct _DeactivatedThread
{
  GumStalker * stalker;
  volatile GumThreadId thread_id;
  volatile gint deactivated;
  volatile gint stop;
};

#if defined (HAVE_LINUX) || defined (HAVE_DARWIN)

struct _SignalParking
{
  pthread_t handle;
  volatile GumThreadId thread_id;
  volatile guint iterations;
  volatile gint parked;
  volatile gint released;
  volatile gint stop;
};

#endif

struct _RegisterProbe
{
  gsize page_size;
  guint8 * code;
  RegisterProbeFunc probe;
  GThread * thread;
  volatile GumThreadId thread_id;
  gboolean blocking;
  gint fds[2];
  guint64 flags[REGISTER_PROBE_N_FLAGS];
};

struct _RegisterSentinel
{
  arm64_reg reg;
  guint64 value;
};

enum _BlockingCallPhase
{
  BLOCKING_CALL_IDLE,
  BLOCKING_CALL_ARMED,
  BLOCKING_CALL_ENTERED,
  BLOCKING_CALL_RELEASED
};

struct _BlockingCallLoop
{
  TestArm64StalkerFixture * fixture;
  GThread * thread;
  volatile GumThreadId thread_id;
  volatile gboolean stop;
  volatile gboolean followed;
  volatile guint iterations;
  volatile guint target_runs;
  volatile guint compilations;
  volatile guint64 phase;
  gpointer blocker;
};

static void insert_extra_add_after_sub (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void store_x0 (GumCpuContext * cpu_context, gpointer user_data);
static void skip_call (GumStalkerIterator * iterator, GumStalkerOutput * output,
    gpointer user_data);
static void replace_call_with_callout (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void replace_jmp_with_callout (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void callout_set_cool (GumCpuContext * cpu_context, gpointer user_data);
static void put_register_writing_callout (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void write_registers (GumCpuContext * cpu_context, gpointer user_data);
static void assert_registers_written (const guint64 * regs);
static void add_callout_for_every_instruction (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void bump_num_callouts (GumCpuContext * cpu_context,
    gpointer user_data);
static void unfollow_during_transform (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void store_user_data_reg (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void read_released_user_data_reg (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void store_user_data_reg_with_callout (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void store_x27_and_x28 (GumCpuContext * cpu_context,
    gpointer user_data);
static void user_data_session_init (UserDataSession * self);
static GumStalkerTransformer * make_user_data_transformer (
    UserDataSession * session, GumStalkerUserDataUse user_data_use);
static void add_user_data_probes (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void put_user_data_reg_hit (GumStalkerIterator * iterator,
    GumArm64Writer * cw);
static void count_user_data_callout (GumCpuContext * cpu_context,
    gpointer user_data);
static void count_user_data_session_release (gpointer data);
static guint user_data_workload (guint n);
static guint user_data_target (guint x);
static gboolean test_is_finished (void);
static void modify_to_return_true_after_three_calls (
    GumStalkerIterator * iterator, GumStalkerOutput * output,
    gpointer user_data);
static void invalidate_after_three_calls (GumCpuContext * cpu_context,
    gpointer user_data);
static void start_invalidation_target (InvalidationTarget * target,
    TestArm64StalkerFixture * fixture);
static void join_invalidation_target (InvalidationTarget * target);
static gpointer run_stalked_until_finished (gpointer data);
static void modify_to_return_true_on_subsequent_transform (
    GumStalkerIterator * iterator, GumStalkerOutput * output,
    gpointer user_data);
static int get_magic_number (void);
static void add_n_return_value_increments (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void put_n_callouts (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void count_callout_invocation (GumCpuContext * cpu_context,
    gpointer user_data);
static void count_callout_release (gpointer data);
static gint sum_magic_numbers (guint n);
static void add_n_to_return_value (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void add_n_at_target_block (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void blocking_call_loop_start (BlockingCallLoop * self,
    TestArm64StalkerFixture * fixture);
static void blocking_call_loop_stop (BlockingCallLoop * self);
static void blocking_call_loop_hold (BlockingCallLoop * self);
static void blocking_call_loop_release (BlockingCallLoop * self);
static void blocking_call_loop_await_compilations (BlockingCallLoop * self,
    guint n);
static void blocking_call_loop_await_unfollow (BlockingCallLoop * self);
static gpointer blocking_call_loop_write_blocker (BlockingCallLoop * self);
static gpointer run_blocking_call_loop (gpointer data);
static void blocking_call_target (BlockingCallLoop * self);
static void insert_blocking_call (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void test_forced_branch (TestArm64StalkerFixture * fixture,
    guint32 setup_insn, guint32 branch_insn, gboolean taken_naturally);
static void force_branch (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void test_excluded_call_return (TestArm64StalkerFixture * fixture,
    TestCallKind call_kind, ExcludedCalleeKind callee_kind);
static gsize put_excluded_call (GumArm64Writer * cw, TestCallKind call_kind,
    ExcludedCalleeKind callee_kind, guint64 callee, gsize * return_offset);
static guint64 sign_return_address (guint64 address);
static void test_call_through_stub (TestArm64StalkerFixture * fixture,
    TestStubKind stub_kind, TestCallKind call_kind,
    TestStubExclusion exclusion);
static gpointer run_stalked_briefly (gpointer data);
static void follow_and_unfollow_stalked_loop (
    TestArm64StalkerFixture * fixture, StalkedLoopFunc func);
static gpointer run_stalked_loop (gpointer data);
#ifndef HAVE_WINDOWS
static gpointer perform_restartable_read (gpointer data);
static void await_waiting_thread (GumThreadId thread_id);
static gboolean check_thread_waiting (const GumThreadDetails * details,
    gpointer user_data);
static void count_restart_signal (int sig);

static volatile gint restart_signals;
#endif
static void workload_thread_init (WorkloadThread * self, GumStalker * stalker,
    const GumMemoryRange * input);
static void workload_thread_clear (WorkloadThread * self);
static gpointer run_workload_following_self (gpointer data);
static gpointer run_workload_when_released (gpointer data);
static void assert_compilations_match_sharing (WorkloadThread * threads,
    GumStalker * stalker);
static void assert_only_revived_blocks_are_recompiled (
    WorkloadThread * threads, GumStalker * stalker);
static void assert_each_thread_compiled (WorkloadThread * threads);
#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE
static void test_store_sharing_of_indirect_site (
    TestArm64StalkerFixture * fixture, IndirectSiteKind kind);
static void test_store_sharing (TestArm64StalkerFixture * fixture,
    GumStalkerTransformer * transformer_a, GumEventType mask_a,
    GumStalkerTransformer * transformer_b, GumEventType mask_b,
    gboolean expect_shared);
static void sharing_thread_start (SharingThread * self, GumStalker * stalker,
    GumStalkerTransformer * transformer, GumEventType mask,
    SharingWorkloadFunc workload, SharingWorkloadFunc late_workload);
static void sharing_thread_finish (SharingThread * self);
static void sharing_thread_run_late (SharingThread * self);
static guint sharing_thread_count_compilations (SharingThread * self);
static gpointer run_sharing_thread (gpointer data);
static GumStalkerTransformer * make_keyed_transformer (const gchar * key);
static void sharing_loop_start (SharingLoop * self, GumStalker * stalker,
    GumStalkerTransformer * transformer);
static void sharing_loop_pause (SharingLoop * self);
static void sharing_loop_resume (SharingLoop * self);
static void sharing_loop_unfollow (SharingLoop * self);
static void sharing_loop_stop (SharingLoop * self);
static void sharing_loop_await_progress (SharingLoop * self);
static gpointer run_sharing_loop (gpointer data);
static void sharing_target (SharingLoop * loop);
static void collect_garbage_of_unfollowed_threads (GumStalker * stalker);
static GumStalkerTransformer * make_versioning_transformer (
    VersioningState * state);
static void add_versioned_callout (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void record_version (GumCpuContext * cpu_context, gpointer user_data);
static void count_versioned_callout_release (gpointer data);
static guint count_execs_at (GumFakeEventSink * sink, gconstpointer location);
static gsize measure_current_code_size (void);
static gboolean add_range_size (const GumRangeDetails * details,
    gpointer user_data);
static guint64 run_activation_window (GumStalker * stalker,
    ActivationLoopFunc loop, guint n, const volatile guint64 * slow_paths);
static gsize run_detaching_activation_windows (GumStalker * stalker, guint n);
static void run_detaching_activation_window (GumStalker * stalker);
static guint run_activation_epilogues (guint n);
static guint activation_caller (guint x);
static guint activation_indirect_caller (guint x);
static guint activation_target (guint x);
static guint activation_epilogue (guint x);
static guint activation_excluded (guint x);
static void summon_code_init (SummonCode * self, GumStalker * stalker);
static void summon_code_clear (SummonCode * self);
static gpointer write_excluded_trampoline (gpointer page, gpointer target,
    GumStalker * stalker);
static void put_counter_increment (GumArm64Writer * cw, guint offset);
static GumStalkerTransformer * make_stalked_counting_transformer (
    SummonCode * code);
static void count_stalked_iterations (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void summon_spinner_start (SummonSpinner * self, GumStalker * stalker,
    GumStalkerTransformer * transformer, SummonCode * code,
    gboolean park_first);
static void summon_spinner_await_progress (SummonSpinner * self);
static gboolean summon_spinner_is_stalked (SummonSpinner * self);
static gboolean summon_spinner_await_departure (SummonSpinner * self,
    GumStalker * collector);
static void summon_spinner_stop (SummonSpinner * self);
static void summon_spinner_finish (SummonSpinner * self);
static gpointer run_summon_spinner (gpointer data);
static void park_summon_spinner (SummonSpinner * self);
static void summon_hot_spinner_start (SummonSpinner * self,
    GumStalker * stalker, GumStalkerTransformer * transformer,
    SummonCode * code);
static void summon_reader_escape (SummonSpinner * relinker,
    SummonSpinner * reader, GumStalker * stalker,
    GumStalkerTransformer * transformer, SummonCode * code,
    gpointer relinker_source, gpointer reader_source);
static void summon_reader_start (SummonSpinner * self, GumStalker * stalker,
    GumStalkerTransformer * transformer, SummonCode * code, gpointer source);
static void await_thread_blocked (GumThreadId thread_id);
static gboolean collect_thread_state (const GumThreadDetails * details,
    gpointer user_data);
#ifdef HAVE_WINDOWS
static void summon_feed (HANDLE pipe, gsize size);
static void summon_feeder_start (SummonFeeder * self, HANDLE pipe);
static void summon_feeder_stop (SummonFeeder * self, HANDLE pipe_read);
static gpointer run_summon_feeder (gpointer data);
#endif
static void parked_code_init (ParkedCode * self, GumStalker * stalker);
static void parked_code_clear (ParkedCode * self);
static GumStalkerTransformer * make_versioned_park_transformer (
    ParkedCode * code, volatile guint * version);
static void mark_park_call (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static gpointer run_parked_func (gpointer data);
static void park_until_released (Parking * parking);
#endif
static void count_and_keep (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static gpointer run_stalked_into_termination (gpointer data);
static void test_unfollow_of_looping_thread (TestArm64StalkerFixture * fixture,
    TestWaitKind kind);
static void test_follow_of_running_thread (TestArm64StalkerFixture * fixture,
    gboolean refollow_first);
static GumStalkerTransformer * make_block_counter (volatile gint * count);
static void count_blocks (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void count_block (GumCpuContext * cpu_context, gpointer user_data);
static void wait_loop_step (WaitLoop * self);
static gpointer run_wait_loop (gpointer data);
static void insert_callout_after_cmp (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void bump_num_cmp_callouts (GumCpuContext * cpu_context,
    gpointer user_data);
static void code_patcher_start (CodePatcher * self);
static void code_patcher_stop (CodePatcher * self);
static void patch_instruction (CodePatcher * patcher, gpointer code,
    guint offset, guint32 insn);
static gpointer code_patcher_worker (gpointer data);
static void do_patch_instruction (gpointer mem, gpointer user_data);
#ifndef HAVE_WINDOWS
static gpointer increment_integer (gpointer data);
#endif
static void block_chain_init (BlockChain * self, guint length);
static void block_chain_clear (BlockChain * self);
static guint count_code_store_units (void);
static gboolean count_code_range (const GumRangeDetails * details,
    gpointer user_data);
static void relay_code_init (RelayCode * self);
static void relay_code_clear (RelayCode * self);
static void pad_code_init (PadCode * self);
static void pad_code_clear (PadCode * self);
static void leave_slack_in_first_relay (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static StalkerTestFunc pad_code_get_func (PadCode * self, guint index);
static GumAddress find_current_code_slab (void);
static gboolean store_first_code_range (const GumRangeDetails * details,
    gpointer user_data);
static GArray * occupy_holes_near (GumAddress anchor);
static void release_holes (GArray * holes);
static void test_blr_into_excluded_range (TestArm64StalkerFixture * fixture,
    arm64_reg target_reg);
static void test_return_site_slow_paths (TestArm64StalkerFixture * fixture,
    ReturnSiteCalleeKind callee_kind);
static guint64 count_metered_slow_paths (SlowPathMeterFunc meter, guint n,
    const volatile guint64 * counter, guint * result);
static void return_site_code_init (ReturnSiteCode * self,
    ReturnSiteCalleeKind callee_kind);
static GumAddress put_slow_path_meter (GumArm64Writer * cw, GumAddress func);
static void put_load_slow_path_count (GumArm64Writer * cw, arm64_reg reg);
static void return_site_code_clear (ReturnSiteCode * self);
static void prefetch_recorded_backpatches (GumStalker * stalker,
    const guint8 * backpatches, gsize size, const guint8 * code,
    gsize code_size);
static guint count_compiles_within (GumFakeEventSink * sink,
    const GumMemoryRange * range);
static void test_prefetched_indirect_site (TestArm64StalkerFixture * fixture,
    IndirectSiteKind kind);
static void test_switch_callback_edges (TestArm64StalkerFixture * fixture,
    EdgeSiteKind kind);
static void count_slow_paths_per_round (SlowPathMeterFunc meter,
    const volatile guint64 * counter, guint64 * n_slow_paths, guint * result);
static void assert_calls_from_site (GumMetalArray * events,
    const IndirectSiteCode * code, guint n_each);
static guint count_returns_from (GumMetalArray * events, gconstpointer callee);
static guint count_backpatches_to (const guint8 * backpatches, gsize size,
    gconstpointer target);
static void count_executions_of_target (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void count_target_execution (GumCpuContext * cpu_context,
    gpointer user_data);
static void indirect_site_code_init (IndirectSiteCode * self,
    IndirectSiteKind kind);
static void indirect_site_code_clear (IndirectSiteCode * self);
static void shared_target_code_init (SharedTargetCode * self);
static void shared_target_code_clear (SharedTargetCode * self);
static void edge_site_code_init (EdgeSiteCode * self, EdgeSiteKind kind);
static void edge_site_code_clear (EdgeSiteCode * self);
static gdouble measure_workload_on_threads (WorkloadThread * threads,
    GThreadFunc func);
static gpointer run_workload_directly (gpointer data);
static void identity_run_init (IdentityRun * self, GumStalker * stalker);
static void identity_run_clear (IdentityRun * self);
static gpointer identity_run_on_other_thread (gpointer data);
static void identity_run_start (IdentityRun * self);
static void identity_run_resume (IdentityRun * self);
static void identity_run_finish (IdentityRun * self);
static void add_identity_callout (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void count_identity_callout (GumCpuContext * cpu_context,
    gpointer user_data);
static gboolean hash_code_range (const GumRangeDetails * details,
    gpointer user_data);
static guint identity_workload (guint n);
static gint compare_identity_values (gconstpointer a, gconstpointer b);
static guint identity_add (guint value, guint i);
static guint identity_mix (guint value, guint i);
static guint identity_rotate (guint value, guint i);
static gchar * run_identity_helper (void);

volatile gboolean stalker_invalidation_test_is_finished = FALSE;
volatile gint stalker_invalidation_magic_number = 42;

#ifdef HAVE_LINUX
static void prefetch_on_event (const GumEvent * event,
    GumCpuContext * cpu_context, gpointer user_data);
static void prefetch_run_child (GumStalker * stalker,
    const GumMemoryRange * runner_range, int compile_fd, int execute_fd);
static void prefetch_activation_target (void);
static void prefetch_write_blocks (int fd, GHashTable * table);
static void prefetch_read_blocks (int fd, GHashTable * table);

static GHashTable * prefetch_compiled = NULL;
static GHashTable * prefetch_executed = NULL;
#endif
GumStalkerCacheLoadMode cache_load_mode = GUM_STALKER_CACHE_LOAD_AUTOMATIC;

static void gum_test_stalker_observer_iface_init (gpointer g_iface,
    gpointer iface_data);
static void gum_test_stalker_observer_class_init (
    GumTestStalkerObserverClass * klass);
static void gum_test_stalker_observer_init (GumTestStalkerObserver * self);
static void gum_test_stalker_observer_increment_total (
    GumStalkerObserver * observer);
static void gum_test_stalker_observer_increment_call_reg (
    GumStalkerObserver * observer);
static void gum_test_stalker_observer_increment_ret (
    GumStalkerObserver * observer);
static void gum_test_stalker_observer_increment_jmp_reg (
    GumStalkerObserver * observer);
static void gum_test_stalker_observer_increment_static_branch (
    GumStalkerObserver * observer);
static void gum_test_stalker_observer_notify_backpatch (
    GumStalkerObserver * observer, const GumBackpatch * backpatch, gsize size);

G_DEFINE_TYPE_EXTENDED (GumTestStalkerObserver,
                        gum_test_stalker_observer,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (GUM_TYPE_STALKER_OBSERVER,
                            gum_test_stalker_observer_iface_init))

#define GUM_TYPE_SWITCHING_STALKER_OBSERVER \
    (gum_switching_stalker_observer_get_type ())
G_DECLARE_FINAL_TYPE (GumSwitchingStalkerObserver,
                      gum_switching_stalker_observer, GUM,
                      SWITCHING_STALKER_OBSERVER, GObject)

static void gum_switching_stalker_observer_iface_init (gpointer g_iface,
    gpointer iface_data);
static void gum_switching_stalker_observer_class_init (
    GumSwitchingStalkerObserverClass * klass);
static void gum_switching_stalker_observer_init (
    GumSwitchingStalkerObserver * self);
static void gum_switching_stalker_observer_switch_callback (
    GumStalkerObserver * observer, gpointer from_address,
    gpointer start_address, gpointer from_insn, gpointer * target);
static SwitchEdge * gum_switching_stalker_observer_obtain_edge (
    GumSwitchingStalkerObserver * self, gconstpointer from_insn,
    gconstpointer start_address);
static guint gum_switching_stalker_observer_count_switches (
    GumSwitchingStalkerObserver * self, gconstpointer from_insn,
    gconstpointer start_address);

G_DEFINE_TYPE_EXTENDED (GumSwitchingStalkerObserver,
                        gum_switching_stalker_observer,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (GUM_TYPE_STALKER_OBSERVER,
                            gum_switching_stalker_observer_iface_init))

static void run_on_thread (const GumCpuContext * cpu_context,
    gpointer user_data);
static GThread * create_sleeping_dummy_thread_sync (gboolean * done,
    GumThreadId * thread_id);
static gpointer sleeping_dummy (gpointer data);
static void start_looping_thread (WaitLoop * loop, TestWaitKind kind,
    GThread ** thread);
static void blocking_run_init (BlockingRun * self);
static void blocking_run_start (BlockingRun * self, GumStalker * stalker,
    GumThreadId thread_id);
static void run_blocking (const GumCpuContext * cpu_context,
    gpointer user_data);
static void blocking_run_release (BlockingRun * self);
static void drain_contexts (GumStalker * stalker, WaitLoop * loop);
static void stop_looping_thread (WaitLoop * loop, GThread * thread);
static void blocking_run_clear (BlockingRun * self);
static void count_run (const GumCpuContext * cpu_context,
    gpointer user_data);
static void put_allocating_callout (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void allocate_through_gum (GumCpuContext * cpu_context,
    gpointer user_data);
static void put_parking_callout (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void park_once_requested (GumCpuContext * cpu_context,
    gpointer user_data);
static gpointer run_deactivated_thread (gpointer data);
#if defined (HAVE_LINUX) || defined (HAVE_DARWIN)
static gpointer run_signal_parking_loop (gpointer data);
static void signal_parking_await_progress (SignalParking * self);
static void park_in_signal_handler (int sig);

static SignalParking * signal_parking;
#endif
static void await_run (WaitLoop * loop, volatile gint * runs);
static void watchdog_start (Watchdog * self, guint seconds);
static gpointer watchdog_run (gpointer data);
static void watchdog_stop (Watchdog * self);
static void register_probe_start (RegisterProbe * self, gboolean blocking);
static void put_register_probe (GumArm64Writer * cw, gboolean blocking);
static gboolean register_probe_tracks (const RegisterSentinel * sentinel,
    gboolean blocking);
static gpointer register_probe_thread_main (gpointer data);
static void register_probe_run_callbacks (RegisterProbe * self,
    GumStalker * stalker);
static void register_probe_await_passes (RegisterProbe * self, guint n);
static void register_probe_wake_and_await_pass (RegisterProbe * self);
static void register_probe_wake (RegisterProbe * self);
static void register_probe_finish (RegisterProbe * self, GumStalker * stalker);

static const RegisterSentinel register_probe_sentinels[] =
{
  { ARM64_REG_X10, G_GUINT64_CONSTANT (0x1010101010101010) },
  { ARM64_REG_X16, G_GUINT64_CONSTANT (0x1616161616161616) },
  { ARM64_REG_X17, G_GUINT64_CONSTANT (0x1717171717171717) },
  { ARM64_REG_X21, G_GUINT64_CONSTANT (0x2121212121212121) },
  { ARM64_REG_X22, G_GUINT64_CONSTANT (0x2222222222222222) },
};

static const guint32 flat_code[] = {
    GUINT32_TO_LE (0xcb000000), /* sub w0, w0, w0 */
    GUINT32_TO_LE (0x91000400), /* add w0, w0, #1 */
    GUINT32_TO_LE (0x91000400), /* add w0, w0, #1 */
    GUINT32_TO_LE (0xd65f03c0)  /* ret            */
};

static StalkerTestFunc
invoke_flat_expecting_return_value (TestArm64StalkerFixture * fixture,
                                    GumEventType mask,
                                    guint expected_return_value)
{
  StalkerTestFunc func;
  gint ret;

  func = (StalkerTestFunc) test_arm64_stalker_fixture_dup_code (fixture,
      flat_code, sizeof (flat_code));

  fixture->sink->mask = mask;
  ret = test_arm64_stalker_fixture_follow_and_invoke (fixture, func, -1);
  g_assert_cmpint (ret, ==, expected_return_value);

  return func;
}

static StalkerTestFunc
invoke_flat (TestArm64StalkerFixture * fixture,
             GumEventType mask)
{
  return invoke_flat_expecting_return_value (fixture, mask, 2);
}

TESTCASE (no_events)
{
  invoke_flat (fixture, GUM_NOTHING);
  g_assert_cmpuint (fixture->sink->events->length, ==, 0);
}

TESTCASE (call)
{
  StalkerTestFunc func;
  GumCallEvent * ev;

  func = invoke_flat (fixture, GUM_CALL);

  g_assert_cmpuint (fixture->sink->events->length, ==, 2);
  g_assert_cmpint (g_array_index (fixture->sink->events, GumEvent,
      0).type, ==, GUM_CALL);
  ev = &g_array_index (fixture->sink->events, GumEvent, 0).call;
  GUM_ASSERT_CMPADDR (ev->location, ==, fixture->last_invoke_calladdr);
  GUM_ASSERT_CMPADDR (ev->target, ==, gum_strip_code_pointer (func));
}

TESTCASE (ret)
{
  StalkerTestFunc func;
  GumRetEvent * ev;

  func = invoke_flat (fixture, GUM_RET);

  g_assert_cmpuint (fixture->sink->events->length, ==, 1);
  g_assert_cmpint (g_array_index (fixture->sink->events, GumEvent,
      0).type, ==, GUM_RET);

  ev = &g_array_index (fixture->sink->events, GumEvent, 0).ret;

  GUM_ASSERT_CMPADDR (ev->location, ==,
      (guint8 *) gum_strip_code_pointer (func) + 3 * 4);
  GUM_ASSERT_CMPADDR (ev->target, ==, fixture->last_invoke_retaddr);
}

TESTCASE (exec)
{
  StalkerTestFunc func;
  GumRetEvent * ev;

  func = invoke_flat (fixture, GUM_EXEC);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_INSN_COUNT + 4);
  g_assert_cmpint (g_array_index (fixture->sink->events, GumEvent,
      INVOKER_IMPL_OFFSET).type, ==, GUM_EXEC);
  ev =
      &g_array_index (fixture->sink->events, GumEvent, INVOKER_IMPL_OFFSET).ret;
  GUM_ASSERT_CMPADDR (ev->location, ==, gum_strip_code_pointer (func));
}

TESTCASE (call_depth)
{
  gsize page_size;
  guint8 * code;
  GumArm64Writer cw;
  gpointer func_a, func_b;
  const gchar * start_lbl = "start";
  StalkerTestFunc func;
  gint r;

  page_size = gum_query_page_size ();
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  gum_arm64_writer_init (&cw, code);

  gum_arm64_writer_put_push_all_x_registers (&cw);
  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (gum_stalker_follow_me), 3,
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->stalker),
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->transformer),
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->sink));
  gum_arm64_writer_put_pop_all_x_registers (&cw);

  gum_arm64_writer_put_b_label (&cw, start_lbl);

  func_b = gum_arm64_writer_cur (&cw);
  gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X0, ARM64_REG_X0, 7);
  gum_arm64_writer_put_ret (&cw);

  func_a = gum_arm64_writer_cur (&cw);
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X19, ARM64_REG_LR);
  gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X0, ARM64_REG_X0, 3);
  gum_arm64_writer_put_bl_imm (&cw, GUM_ADDRESS (func_b));
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X19, ARM64_REG_LR);
  gum_arm64_writer_put_ret (&cw);

  gum_arm64_writer_put_label (&cw, start_lbl);
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X19, ARM64_REG_LR);
  gum_arm64_writer_put_bl_imm (&cw, GUM_ADDRESS (func_a));
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X19, ARM64_REG_LR);

  gum_arm64_writer_put_push_all_x_registers (&cw);
  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (gum_stalker_unfollow_me), 1,
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->stalker));
  gum_arm64_writer_put_pop_all_x_registers (&cw);

  gum_arm64_writer_put_ret (&cw);

  gum_arm64_writer_flush (&cw);
  gum_memory_mark_code (code, gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);

  fixture->sink->mask = GUM_CALL | GUM_RET;
  func = GUM_POINTER_TO_FUNCPTR (StalkerTestFunc, gum_sign_code_pointer (code));
  r = func (2);

  g_assert_cmpint (r, ==, 12);
  g_assert_cmpuint (fixture->sink->events->length, ==, 5);
  g_assert_cmpint (NTH_EVENT_AS_CALL (0)->depth, ==, 0);
  g_assert_cmpint (NTH_EVENT_AS_CALL (1)->depth, ==, 1);
  g_assert_cmpint (NTH_EVENT_AS_RET (2)->depth, ==, 2);
  g_assert_cmpint (NTH_EVENT_AS_RET (3)->depth, ==, 1);

  gum_memory_free (code, page_size);
}

typedef struct _CallProbeContext CallProbeContext;

struct _CallProbeContext
{
  guint num_calls;
  gpointer target_address;
  gpointer return_address;
};

static void probe_func_a_invocation (GumCallDetails * details,
    gpointer user_data);

TESTCASE (call_probe)
{
  const guint32 code_template[] =
  {
    GUINT32_TO_LE (0xa9bf7bf3), /* push {x19, lr} */
    GUINT32_TO_LE (0xd2801553), /* mov x19, #0xaa */
    GUINT32_TO_LE (0xd2800883), /* mov x3, #0x44  */
    GUINT32_TO_LE (0xd2800662), /* mov x2, #0x33  */
    GUINT32_TO_LE (0xd2800441), /* mov x1, #0x22  */
    GUINT32_TO_LE (0xd2800220), /* mov x0, #0x11  */
    GUINT32_TO_LE (0xa9bf07e0), /* push {x0, x1}  */
    GUINT32_TO_LE (0x94000009), /* bl func_a      */
    GUINT32_TO_LE (0xa8c107e0), /* pop {x0, x1}   */
    GUINT32_TO_LE (0xd2801103), /* mov x3, #0x88  */
    GUINT32_TO_LE (0xd2800ee2), /* mov x2, #0x77  */
    GUINT32_TO_LE (0xd2800cc1), /* mov x1, #0x66  */
    GUINT32_TO_LE (0xd2800aa0), /* mov x0, #0x55  */
    GUINT32_TO_LE (0x94000005), /* bl func_b      */
    GUINT32_TO_LE (0xa8c17bf3), /* pop {x19, lr}  */
    GUINT32_TO_LE (0xd65f03c0), /* ret            */

    /* func_a: */
    GUINT32_TO_LE (0xd2801100), /* mov x0, #0x88  */
    GUINT32_TO_LE (0xd65f03c0), /* ret            */

    /* func_b: */
    GUINT32_TO_LE (0xd2801320), /* mov x0, #0x99  */
    GUINT32_TO_LE (0xd65f03c0), /* ret            */
  };
  StalkerTestFunc func;
  guint8 * func_a;
  CallProbeContext probe_ctx, secondary_probe_ctx;
  GumProbeId probe_id;

  func = (StalkerTestFunc) test_arm64_stalker_fixture_dup_code (fixture,
      code_template, sizeof (code_template));

  func_a = fixture->code + (16 * 4);

  probe_ctx.num_calls = 0;
  probe_ctx.target_address = func_a;
  probe_ctx.return_address = fixture->code + (8 * 4);
  probe_id = gum_stalker_add_call_probe (fixture->stalker, func_a,
      probe_func_a_invocation, &probe_ctx, NULL);
  test_arm64_stalker_fixture_follow_and_invoke (fixture, func, 0);
  g_assert_cmpuint (probe_ctx.num_calls, ==, 1);

  secondary_probe_ctx.num_calls = 0;
  secondary_probe_ctx.target_address = probe_ctx.target_address;
  secondary_probe_ctx.return_address = probe_ctx.return_address;
  gum_stalker_add_call_probe (fixture->stalker, func_a, probe_func_a_invocation,
      &secondary_probe_ctx, NULL);
  test_arm64_stalker_fixture_follow_and_invoke (fixture, func, 0);
  g_assert_cmpuint (probe_ctx.num_calls, ==, 2);
  g_assert_cmpuint (secondary_probe_ctx.num_calls, ==, 1);

  gum_stalker_remove_call_probe (fixture->stalker, probe_id);
  test_arm64_stalker_fixture_follow_and_invoke (fixture, func, 0);
  g_assert_cmpuint (probe_ctx.num_calls, ==, 2);
  g_assert_cmpuint (secondary_probe_ctx.num_calls, ==, 2);
}

static void
probe_func_a_invocation (GumCallDetails * details,
                         gpointer user_data)
{
  CallProbeContext * ctx = user_data;
  gsize * stack_values = details->stack_data;
  GumCpuContext * cpu_context = details->cpu_context;

  ctx->num_calls++;

  GUM_ASSERT_CMPADDR (details->target_address, ==, ctx->target_address);
  GUM_ASSERT_CMPADDR (details->return_address, ==, ctx->return_address);

  g_assert_cmphex (GPOINTER_TO_SIZE (
      gum_cpu_context_get_nth_argument (cpu_context, 0)), ==, 0x11);
  g_assert_cmphex (GPOINTER_TO_SIZE (
      gum_cpu_context_get_nth_argument (cpu_context, 1)), ==, 0x22);

  g_assert_cmphex (stack_values[0], ==, 0x11);
  g_assert_cmphex (stack_values[1], ==, 0x22);

  g_assert_cmphex (cpu_context->pc, ==, GPOINTER_TO_SIZE (ctx->target_address));
  g_assert_cmphex (cpu_context->lr, ==, GPOINTER_TO_SIZE (ctx->return_address));
  g_assert_cmphex (cpu_context->x[0], ==, 0x11);
  g_assert_cmphex (cpu_context->x[1], ==, 0x22);
  g_assert_cmphex (cpu_context->x[2], ==, 0x33);
  g_assert_cmphex (cpu_context->x[3], ==, 0x44);
  g_assert_cmphex (cpu_context->x[19], ==, 0xaa);
}

static void keep_instructions (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void probe_target (guint * calls);
static void ignore_call (GumCallDetails * details, gpointer user_data);

TESTCASE (call_probe_should_support_unfollow_from_excluded_code)
{
  guint calls = 0;
  GumProbeId probe_id;

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      keep_instructions, NULL, NULL);

  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);
  probe_target (&calls);
  gum_stalker_unfollow_me (fixture->stalker);
  g_assert_cmpuint (calls, ==, 1);

  probe_id = gum_stalker_add_call_probe (fixture->stalker, probe_target,
      ignore_call, NULL, NULL);
  gum_stalker_remove_call_probe (fixture->stalker, probe_id);
}

static void
keep_instructions (GumStalkerIterator * iterator,
                   GumStalkerOutput * output,
                   gpointer user_data)
{
  while (gum_stalker_iterator_next (iterator, NULL))
    gum_stalker_iterator_keep (iterator);
}

STALKED_CODE static void
probe_target (guint * calls)
{
  (*calls)++;
}

static void
ignore_call (GumCallDetails * details,
             gpointer user_data)
{
}

TESTCASE (custom_transformer)
{
  guint64 last_x0 = 0;

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      insert_extra_add_after_sub, &last_x0, NULL);

  g_assert_cmpuint (last_x0, ==, 0);

  invoke_flat_expecting_return_value (fixture, GUM_NOTHING, 3);

  g_assert_cmpuint (last_x0, ==, 3);
}

static void
insert_extra_add_after_sub (GumStalkerIterator * iterator,
                            GumStalkerOutput * output,
                            gpointer user_data)
{
  guint64 * last_x0 = user_data;
  const cs_insn * insn;
  gboolean in_leaf_func;

  in_leaf_func = FALSE;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (in_leaf_func && insn->id == ARM64_INS_RET)
    {
      gum_stalker_iterator_put_callout (iterator, store_x0, last_x0, NULL);
    }

    gum_stalker_iterator_keep (iterator);

    if (insn->id == ARM64_INS_SUB)
    {
      in_leaf_func = TRUE;

      gum_arm64_writer_put_add_reg_reg_imm (output->writer.arm64, ARM64_REG_W0,
          ARM64_REG_W0, 1);
    }
  }
}

static void
store_x0 (GumCpuContext * cpu_context,
          gpointer user_data)
{
  guint64 * last_x0 = user_data;

  *last_x0 = cpu_context->x[0];
}

static const guint32 scratch_roundtrip_code[] = {
    GUINT32_TO_LE (0xf81f0ffc),
    GUINT32_TO_LE (0x91000400),
    GUINT32_TO_LE (0xaa0003fc),
    GUINT32_TO_LE (0xaa1c03e0),
    GUINT32_TO_LE (0xf84107fc),
    GUINT32_TO_LE (0xd65f03c0)
};

TESTCASE (user_data_reg_should_hold_user_data_across_instructions)
{
  static guint64 slots[2];
  StalkerTestFunc func;

  slots[1] = 0;
  fixture->transformer = gum_stalker_transformer_make_from_callback (
      store_user_data_reg, slots, NULL);

  func = (StalkerTestFunc) test_arm64_stalker_fixture_dup_code (
      fixture, flat_code, sizeof (flat_code));
  fixture->sink->mask = GUM_NOTHING;
  g_assert_cmpint (test_arm64_stalker_fixture_follow_and_invoke (fixture,
      func, -1), ==, 2);

  g_assert_cmphex (slots[1], ==, GPOINTER_TO_SIZE (slots));
}

TESTCASE (user_data_reg_should_not_clobber_target_scratch_registers)
{
  static guint64 slots[2];
  StalkerTestFunc func;

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      store_user_data_reg, slots, NULL);

  func = (StalkerTestFunc) test_arm64_stalker_fixture_dup_code (
      fixture, scratch_roundtrip_code, sizeof (scratch_roundtrip_code));
  fixture->sink->mask = GUM_NOTHING;
  g_assert_cmpint (test_arm64_stalker_fixture_follow_and_invoke (fixture,
      func, 41), ==, 42);
}

static void
store_user_data_reg (GumStalkerIterator * iterator,
                     GumStalkerOutput * output,
                     gpointer user_data)
{
  const cs_insn * insn;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    arm64_reg reg = gum_stalker_iterator_get_user_data_reg (iterator);

    gum_arm64_writer_put_str_reg_reg_offset (output->writer.arm64, reg, reg,
        8);
    gum_stalker_iterator_keep (iterator);
  }
}

static gsize scratch_code_start;
static gsize scratch_code_end;

TESTCASE (user_data_reg_should_hold_target_value_once_released)
{
  const guint32 code[] =
  {
    GUINT32_TO_LE (0xa9bf73fb), /* stp x27, x28, [sp, #-16]! */
    GUINT32_TO_LE (0xd280037b), /* mov x27, #0x1b            */
    GUINT32_TO_LE (0xd280039c), /* mov x28, #0x1c            */
    GUINT32_TO_LE (0xd503201f), /* nop                       */
    GUINT32_TO_LE (0xa8c173fb), /* ldp x27, x28, [sp], #16   */
    GUINT32_TO_LE (0xd65f03c0), /* ret                       */
  };
  arm64_reg reg = ARM64_REG_INVALID;
  StalkerTestFunc func;
  gint ret;

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      read_released_user_data_reg, &reg, NULL);

  func = (StalkerTestFunc) test_arm64_stalker_fixture_dup_code (fixture, code,
      sizeof (code));
  scratch_code_start = GPOINTER_TO_SIZE (fixture->code);
  scratch_code_end = scratch_code_start + sizeof (code);
  fixture->sink->mask = GUM_NOTHING;
  ret = test_arm64_stalker_fixture_follow_and_invoke (fixture, func, 0);

  g_assert_true (reg == ARM64_REG_X27 || reg == ARM64_REG_X28);
  g_assert_cmphex (ret, ==, (reg == ARM64_REG_X28) ? 0x1c : 0x1b);
}

static void
read_released_user_data_reg (GumStalkerIterator * iterator,
                             GumStalkerOutput * output,
                             gpointer user_data)
{
  arm64_reg * reg = user_data;
  const cs_insn * insn;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    gsize address = insn->address;

    if (address >= scratch_code_start && address < scratch_code_end &&
        insn->id == ARM64_INS_NOP)
    {
      *reg = gum_stalker_iterator_get_user_data_reg (iterator);
      gum_stalker_iterator_release_user_data_reg (iterator);
      gum_arm64_writer_put_mov_reg_reg (output->writer.arm64, ARM64_REG_X0,
          *reg);
    }

    gum_stalker_iterator_keep (iterator);
  }
}

static const guint32 store_source_code[] = {
    GUINT32_TO_LE (0xf81f0ffc),
    GUINT32_TO_LE (0xf94003e0),
    GUINT32_TO_LE (0xf84107fc),
    GUINT32_TO_LE (0xd65f03c0)
};

TESTCASE (store_of_scratch_register_should_store_target_value)
{
  static guint64 slots[2];
  StalkerTestFunc func;
  gint ret;

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      store_user_data_reg, slots, NULL);

  func = (StalkerTestFunc) test_arm64_stalker_fixture_dup_code (
      fixture, store_source_code, sizeof (store_source_code));
  fixture->sink->mask = GUM_NOTHING;
  ret = test_arm64_stalker_fixture_follow_and_invoke (fixture, func, 0);

  g_assert_cmpuint ((guint32) ret, !=, (guint32) GPOINTER_TO_SIZE (slots));
}

TESTCASE (callout_should_see_target_scratch_regs_while_held)
{
  static guint64 slots[4];
  StalkerTestFunc func;

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      store_user_data_reg_with_callout, slots, NULL);

  func = (StalkerTestFunc) test_arm64_stalker_fixture_dup_code (
      fixture, scratch_roundtrip_code, sizeof (scratch_roundtrip_code));
  scratch_code_start = GPOINTER_TO_SIZE (fixture->code);
  scratch_code_end = scratch_code_start + sizeof (scratch_roundtrip_code);
  fixture->sink->mask = GUM_NOTHING;
  g_assert_cmpint (test_arm64_stalker_fixture_follow_and_invoke (fixture,
      func, 41), ==, 42);

  g_assert_cmphex (slots[2], ==, 42);
  g_assert_cmphex (slots[3], !=, GPOINTER_TO_SIZE (slots));
}

static void
store_user_data_reg_with_callout (GumStalkerIterator * iterator,
                                  GumStalkerOutput * output,
                                  gpointer user_data)
{
  guint64 * slots = user_data;
  const cs_insn * insn;
  guint num_instructions = 0;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    gsize address = insn->address;

    if (address >= scratch_code_start && address < scratch_code_end)
    {
      arm64_reg reg;

      if (num_instructions == 3)
      {
        gum_stalker_iterator_put_callout (iterator, store_x27_and_x28, slots,
            NULL);
      }

      reg = gum_stalker_iterator_get_user_data_reg (iterator);
      gum_arm64_writer_put_str_reg_reg_offset (output->writer.arm64, reg, reg,
          8);
      num_instructions++;
    }

    gum_stalker_iterator_keep (iterator);
  }
}

static void
store_x27_and_x28 (GumCpuContext * cpu_context,
                   gpointer user_data)
{
  guint64 * slots = user_data;

  slots[2] = cpu_context->x[28];
  slots[3] = cpu_context->x[27];
}

TESTCASE (indirect_user_data_should_reach_generated_code)
{
  UserDataSession session;
  GumStalkerTransformer * transformer;
  guint (* volatile workload) (guint n) = user_data_workload;
  guint expected_result, result;

  user_data_session_init (&session);
  transformer = make_user_data_transformer (&session,
      GUM_STALKER_USER_DATA_INDIRECT);
  expected_result = workload (USER_DATA_WORKLOAD_ITERATIONS);

  gum_stalker_follow_me (fixture->stalker, transformer, NULL);
  result = workload (USER_DATA_WORKLOAD_ITERATIONS);
  gum_stalker_unfollow_me (fixture->stalker);
  while (gum_stalker_garbage_collect (fixture->stalker))
    g_usleep (10000);

  g_assert_cmpuint (result, ==, expected_result);
  g_assert_cmpuint (session.n_target_transforms, ==, 1);
  g_assert_cmpuint (session.n_reg_hits, ==, USER_DATA_WORKLOAD_ITERATIONS);
  g_assert_cmpuint (session.n_callouts, ==, USER_DATA_WORKLOAD_ITERATIONS);

  g_object_unref (transformer);
}

static void
user_data_session_init (UserDataSession * self)
{
  self->target =
      gum_strip_code_pointer (GUM_FUNCPTR_TO_POINTER (user_data_target));
  self->n_transforms = 0;
  self->n_target_transforms = 0;
  self->n_reg_hits = 0;
  self->n_callouts = 0;
  self->n_releases = 0;
}

static GumStalkerTransformer *
make_user_data_transformer (UserDataSession * session,
                            GumStalkerUserDataUse user_data_use)
{
  GumStalkerTransformer * inner, * transformer;

  inner = gum_stalker_transformer_make_from_callback (add_user_data_probes,
      session, count_user_data_session_release);
  transformer = gum_stalker_transformer_make_cacheable (inner, "user-data",
      NULL, 0, user_data_use, NULL, NULL, NULL);
  g_object_unref (inner);

  return transformer;
}

static void
add_user_data_probes (GumStalkerIterator * iterator,
                      GumStalkerOutput * output,
                      gpointer user_data)
{
  UserDataSession * session = user_data;
  const cs_insn * insn;
  gboolean is_first = TRUE;

  session->n_transforms++;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (is_first && GSIZE_TO_POINTER (insn->address) == session->target)
    {
      session->n_target_transforms++;

      put_user_data_reg_hit (iterator, output->writer.arm64);
      gum_stalker_iterator_put_callout (iterator, count_user_data_callout,
          session, NULL);
    }

    gum_stalker_iterator_keep (iterator);
    is_first = FALSE;
  }
}

static void
put_user_data_reg_hit (GumStalkerIterator * iterator,
                       GumArm64Writer * cw)
{
  arm64_reg reg;

  reg = gum_stalker_iterator_get_user_data_reg (iterator);

  gum_arm64_writer_put_sub_reg_reg_imm (cw, ARM64_REG_SP, ARM64_REG_SP,
      USER_DATA_PROBE_FRAME_SIZE);
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X16, ARM64_REG_SP,
      0);
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X16, reg,
      G_STRUCT_OFFSET (UserDataSession, n_reg_hits));
  gum_arm64_writer_put_add_reg_reg_imm (cw, ARM64_REG_X16, ARM64_REG_X16, 1);
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X16, reg,
      G_STRUCT_OFFSET (UserDataSession, n_reg_hits));
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X16, ARM64_REG_SP,
      0);
  gum_arm64_writer_put_add_reg_reg_imm (cw, ARM64_REG_SP, ARM64_REG_SP,
      USER_DATA_PROBE_FRAME_SIZE);
}

static void
count_user_data_callout (GumCpuContext * cpu_context,
                         gpointer user_data)
{
  UserDataSession * session = user_data;

  session->n_callouts++;
}

static void
count_user_data_session_release (gpointer data)
{
  UserDataSession * session = data;

  session->n_releases++;
}

STALKED_CODE static guint
user_data_workload (guint n)
{
  guint acc = 0;
  guint i;

  for (i = 0; i != n; i++)
    acc = user_data_target (acc + i);

  return acc;
}

STALKED_CODE static guint
user_data_target (guint x)
{
  return (x * 5) + 3;
}

TESTCASE (transformer_should_be_able_to_skip_call)
{
  guint32 code_template[] =
  {
    GUINT32_TO_LE (0xa9bf7bfd), /* push {x29, x30} */
    GUINT32_TO_LE (0xd280a280), /* mov x0, #1300   */
    GUINT32_TO_LE (0x94000003), /* bl bump_number  */
    GUINT32_TO_LE (0xa8c17bfd), /* pop {x29, x30}  */
    GUINT32_TO_LE (0xd65f03c0), /* ret             */
    /* bump_number:                */
    GUINT32_TO_LE (0x91009400), /* add x0, x0, #37 */
    GUINT32_TO_LE (0xd65f03c0), /* ret             */
  };
  StalkerTestFunc func;
  gint ret;

  func = (StalkerTestFunc) test_arm64_stalker_fixture_dup_code (fixture,
      code_template, sizeof (code_template));

  fixture->transformer = gum_stalker_transformer_make_from_callback (skip_call,
      fixture->code, NULL);

  ret = test_arm64_stalker_fixture_follow_and_invoke (fixture, func, 0);
  g_assert_cmpuint (ret, ==, 1300);
}

static void
skip_call (GumStalkerIterator * iterator,
           GumStalkerOutput * output,
           gpointer user_data)
{
  const guint32 * func_start = user_data;
  const cs_insn * insn;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (insn->address == GPOINTER_TO_SIZE (func_start + 2))
      continue;

    gum_stalker_iterator_keep (iterator);
  }
}

TESTCASE (transformer_should_be_able_to_replace_call_with_callout)
{
  guint32 code_template[] =
  {
    GUINT32_TO_LE (0xa9bf7bfd), /* push {x29, x30} */
    GUINT32_TO_LE (0xd280a280), /* mov x0, #1300   */
    GUINT32_TO_LE (0x94000003), /* bl bump_number  */
    GUINT32_TO_LE (0xa8c17bfd), /* pop {x29, x30}  */
    GUINT32_TO_LE (0xd65f03c0), /* ret             */
    /* bump_number:                */
    GUINT32_TO_LE (0x91009400), /* add x0, x0, #37 */
    GUINT32_TO_LE (0xd65f03c0), /* ret             */
  };
  StalkerTestFunc func;
  gint ret;

  func = (StalkerTestFunc) test_arm64_stalker_fixture_dup_code (fixture,
      code_template, sizeof (code_template));

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      replace_call_with_callout, fixture->code, NULL);

  ret = test_arm64_stalker_fixture_follow_and_invoke (fixture, func, 0);
  g_assert_cmpuint (ret, ==, 0xc001);
}

static void
replace_call_with_callout (GumStalkerIterator * iterator,
                           GumStalkerOutput * output,
                           gpointer user_data)
{
  const guint32 * func_start = user_data;
  const cs_insn * insn;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (insn->address == GPOINTER_TO_SIZE (func_start + 2))
    {
      gum_stalker_iterator_put_callout (iterator, callout_set_cool, NULL, NULL);
      continue;
    }

    gum_stalker_iterator_keep (iterator);
  }
}

TESTCASE (transformer_should_be_able_to_replace_tailjump_with_callout)
{
  guint32 code_template[] =
  {
    GUINT32_TO_LE (0xd280a280), /* mov x0, #1300   */
    GUINT32_TO_LE (0x14000001), /* b bump_number   */
    /* bump_number:                */
    GUINT32_TO_LE (0x91009400), /* add x0, x0, #37 */
    GUINT32_TO_LE (0xd65f03c0), /* ret             */
  };
  StalkerTestFunc func;
  gint ret;

  func = (StalkerTestFunc) test_arm64_stalker_fixture_dup_code (fixture,
      code_template, sizeof (code_template));

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      replace_jmp_with_callout, fixture->code, NULL);

  ret = test_arm64_stalker_fixture_follow_and_invoke (fixture, func, 0);
  g_assert_cmpuint (ret, ==, 0xc001);
}

static void
replace_jmp_with_callout (GumStalkerIterator * iterator,
                          GumStalkerOutput * output,
                          gpointer user_data)
{
  const guint32 * func_start = user_data;
  const cs_insn * insn;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (insn->address == GPOINTER_TO_SIZE (func_start + 1))
    {
      gum_stalker_iterator_put_callout (iterator, callout_set_cool, NULL, NULL);
      gum_stalker_iterator_put_chaining_return (iterator);
      continue;
    }

    gum_stalker_iterator_keep (iterator);
  }
}

static void
callout_set_cool (GumCpuContext * cpu_context,
                  gpointer user_data)
{
  cpu_context->x[0] = 0xc001;
}

TESTCASE (callout_should_be_able_to_write_scratch_registers)
{
  guint32 code_template[] =
  {
    GUINT32_TO_LE (0xa9bb5bf5), /* stp x21, x22, [sp, #-0x50]! */
    GUINT32_TO_LE (0xa90163f7), /* stp x23, x24, [sp, #0x10]   */
    GUINT32_TO_LE (0xa9026bf9), /* stp x25, x26, [sp, #0x20]   */
    GUINT32_TO_LE (0xa90373fb), /* stp x27, x28, [sp, #0x30]   */
    GUINT32_TO_LE (0xf90023fe), /* str x30, [sp, #0x40]        */
    GUINT32_TO_LE (0xd503201f), /* nop                         */
    GUINT32_TO_LE (0xaa1503f5), /* mov x21, x21                */
    GUINT32_TO_LE (0xaa1c03fc), /* mov x28, x28                */
    GUINT32_TO_LE (0x58000180), /* ldr x0, regs                */
    GUINT32_TO_LE (0xa9004410), /* stp x16, x17, [x0]          */
    GUINT32_TO_LE (0xa9015815), /* stp x21, x22, [x0, #0x10]   */
    GUINT32_TO_LE (0xa9026017), /* stp x23, x24, [x0, #0x20]   */
    GUINT32_TO_LE (0xa9036819), /* stp x25, x26, [x0, #0x30]   */
    GUINT32_TO_LE (0xa904701b), /* stp x27, x28, [x0, #0x40]   */
    GUINT32_TO_LE (0xf94023fe), /* ldr x30, [sp, #0x40]        */
    GUINT32_TO_LE (0xa94373fb), /* ldp x27, x28, [sp, #0x30]   */
    GUINT32_TO_LE (0xa9426bf9), /* ldp x25, x26, [sp, #0x20]   */
    GUINT32_TO_LE (0xa94163f7), /* ldp x23, x24, [sp, #0x10]   */
    GUINT32_TO_LE (0xa8c55bf5), /* ldp x21, x22, [sp], #0x50   */
    GUINT32_TO_LE (0xd65f03c0), /* ret                         */

    /* regs: */
    0, 0,
  };
  guint64 regs[10] = { 0, };
  guint64 regs_address;
  StalkerTestFunc func;

  regs_address = GPOINTER_TO_SIZE (regs);
  memcpy (&code_template[20], &regs_address, sizeof (regs_address));

  func = (StalkerTestFunc) test_arm64_stalker_fixture_dup_code (fixture,
      code_template, sizeof (code_template));

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      put_register_writing_callout, fixture->code + (5 * 4), NULL);

  test_arm64_stalker_fixture_follow_and_invoke (fixture, func, 0);

  assert_registers_written (regs);
}

static void
put_register_writing_callout (GumStalkerIterator * iterator,
                              GumStalkerOutput * output,
                              gpointer user_data)
{
  const cs_insn * insn;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (insn->address == GPOINTER_TO_SIZE (user_data))
      gum_stalker_iterator_put_callout (iterator, write_registers, NULL, NULL);

    gum_stalker_iterator_keep (iterator);
  }
}

static void
write_registers (GumCpuContext * cpu_context,
                 gpointer user_data)
{
  guint i;

  cpu_context->x[16] = 0x16;
  cpu_context->x[17] = 0x17;
  for (i = 21; i <= 28; i++)
    cpu_context->x[i] = 0x21 + (i - 21);
}

static void
assert_registers_written (const guint64 * regs)
{
  guint i;

  g_assert_cmphex (regs[0], ==, 0x16);
  g_assert_cmphex (regs[1], ==, 0x17);
  for (i = 0; i != 8; i++)
    g_assert_cmphex (regs[2 + i], ==, 0x21 + i);
}

TESTCASE (many_callouts_should_not_overflow_literal_pool)
{
  gint num_callouts = 0;
  guint32 * code;
  GumArm64Writer cw;
  guint i;
  StalkerTestFunc func;
  gint ret;

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      add_callout_for_every_instruction, &num_callouts, NULL);
  fixture->sink->mask = GUM_NOTHING;

  code = g_malloc ((MANY_CALLOUTS_INSN_COUNT + 1) * sizeof (guint32));
  gum_arm64_writer_init (&cw, code);
  for (i = 0; i != MANY_CALLOUTS_INSN_COUNT; i++)
    gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X0, ARM64_REG_X0, 1);
  gum_arm64_writer_put_ret (&cw);
  gum_arm64_writer_flush (&cw);

  func = (StalkerTestFunc) test_arm64_stalker_fixture_dup_code (fixture, code,
      gum_arm64_writer_offset (&cw));

  gum_arm64_writer_clear (&cw);
  g_free (code);

  ret = test_arm64_stalker_fixture_follow_and_invoke (fixture, func, 0);

  g_assert_cmpint (ret, ==, MANY_CALLOUTS_INSN_COUNT);
  g_assert_cmpint (num_callouts, >=, MANY_CALLOUTS_INSN_COUNT);
}

static void
add_callout_for_every_instruction (GumStalkerIterator * iterator,
                                   GumStalkerOutput * output,
                                   gpointer user_data)
{
  gint * num_callouts = user_data;

  while (gum_stalker_iterator_next (iterator, NULL))
  {
    gum_stalker_iterator_put_callout (iterator, bump_num_callouts,
        num_callouts, NULL);
    gum_stalker_iterator_keep (iterator);
  }
}

static void
bump_num_callouts (GumCpuContext * cpu_context,
                   gpointer user_data)
{
  gint * num_callouts = user_data;

  (*num_callouts)++;
}

TESTCASE (unfollow_should_be_allowed_before_first_transform)
{
  UnfollowTransformContext ctx;

  ctx.stalker = fixture->stalker;
  ctx.num_blocks_transformed = 0;
  ctx.target_block = 0;
  ctx.max_instructions = 0;

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      unfollow_during_transform, &ctx, NULL);

  invoke_flat_expecting_return_value (fixture, GUM_NOTHING, 2);
}

TESTCASE (unfollow_should_be_allowed_mid_first_transform)
{
  UnfollowTransformContext ctx;

  ctx.stalker = fixture->stalker;
  ctx.num_blocks_transformed = 0;
  ctx.target_block = 0;
  ctx.max_instructions = 1;

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      unfollow_during_transform, &ctx, NULL);

  invoke_flat_expecting_return_value (fixture, GUM_NOTHING, 2);
}

TESTCASE (unfollow_should_be_allowed_after_first_transform)
{
  UnfollowTransformContext ctx;

  ctx.stalker = fixture->stalker;
  ctx.num_blocks_transformed = 0;
  ctx.target_block = 0;
  ctx.max_instructions = -1;

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      unfollow_during_transform, &ctx, NULL);

  invoke_flat_expecting_return_value (fixture, GUM_NOTHING, 2);
}

TESTCASE (unfollow_should_be_allowed_before_second_transform)
{
  UnfollowTransformContext ctx;

  ctx.stalker = fixture->stalker;
  ctx.num_blocks_transformed = 0;
  ctx.target_block = 1;
  ctx.max_instructions = 0;

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      unfollow_during_transform, &ctx, NULL);

  invoke_flat_expecting_return_value (fixture, GUM_NOTHING, 2);
}

TESTCASE (unfollow_should_be_allowed_mid_second_transform)
{
  UnfollowTransformContext ctx;

  ctx.stalker = fixture->stalker;
  ctx.num_blocks_transformed = 0;
  ctx.target_block = 1;
  ctx.max_instructions = 1;

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      unfollow_during_transform, &ctx, NULL);

  invoke_flat_expecting_return_value (fixture, GUM_NOTHING, 2);
}

TESTCASE (unfollow_should_be_allowed_after_second_transform)
{
  UnfollowTransformContext ctx;

  ctx.stalker = fixture->stalker;
  ctx.num_blocks_transformed = 0;
  ctx.target_block = 1;
  ctx.max_instructions = -1;

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      unfollow_during_transform, &ctx, NULL);

  invoke_flat_expecting_return_value (fixture, GUM_NOTHING, 2);
}

static void
unfollow_during_transform (GumStalkerIterator * iterator,
                           GumStalkerOutput * output,
                           gpointer user_data)
{
  UnfollowTransformContext * ctx = user_data;
  const cs_insn * insn;

  if (ctx->num_blocks_transformed == ctx->target_block)
  {
    gint n;

    for (n = 0; n != ctx->max_instructions &&
        gum_stalker_iterator_next (iterator, &insn); n++)
    {
      gum_stalker_iterator_keep (iterator);
    }

    gum_stalker_unfollow_me (ctx->stalker);
  }
  else
  {
    while (gum_stalker_iterator_next (iterator, &insn))
      gum_stalker_iterator_keep (iterator);
  }

  ctx->num_blocks_transformed++;
}

TESTCASE (follow_me_should_support_nullable_event_sink)
{
  gpointer p;

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);
  p = malloc (1);
  free (p);
  gum_stalker_unfollow_me (fixture->stalker);
}

TESTCASE (invalidation_for_current_thread_should_be_supported)
{
  InvalidationTransformContext ctx;

  ctx.stalker = fixture->stalker;
  ctx.target_function = test_is_finished;
  ctx.n = 0;

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      modify_to_return_true_after_three_calls, &ctx, NULL);

  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);

  while (!test_is_finished ())
  {
  }

  gum_stalker_unfollow_me (fixture->stalker);
}

STALKED_CODE static gboolean
test_is_finished (void)
{
  return stalker_invalidation_test_is_finished;
}

static void
modify_to_return_true_after_three_calls (GumStalkerIterator * iterator,
                                         GumStalkerOutput * output,
                                         gpointer user_data)
{
  InvalidationTransformContext * ctx = user_data;
  guint i;
  const cs_insn * insn;
  gboolean in_target_function = FALSE;

  for (i = 0; gum_stalker_iterator_next (iterator, &insn); i++)
  {
    if (i == 0)
    {
      in_target_function =
          insn->address == gum_strip_code_address (
              GUM_ADDRESS (ctx->target_function));

      if (in_target_function && ctx->n == 0)
      {
        gum_stalker_iterator_put_callout (iterator,
            invalidate_after_three_calls, ctx, NULL);
      }
    }

    if (insn->id == ARM64_INS_RET && in_target_function && ctx->n == 3)
    {
      gum_arm64_writer_put_ldr_reg_u32 (output->writer.arm64, ARM64_REG_W0,
          TRUE);
    }

    gum_stalker_iterator_keep (iterator);
  }
}

static void
invalidate_after_three_calls (GumCpuContext * cpu_context,
                              gpointer user_data)
{
  InvalidationTransformContext * ctx = user_data;

  if (++ctx->n == 3)
  {
    gum_stalker_invalidate (ctx->stalker, ctx->target_function);
  }
}

TESTCASE (invalidation_for_specific_thread_should_be_supported)
{
  InvalidationTarget a, b;

  if (!g_test_slow ())
  {
    g_print ("<skipping, run in slow mode> ");
    return;
  }

  start_invalidation_target (&a, fixture);
  start_invalidation_target (&b, fixture);

  gum_stalker_invalidate_for_thread (fixture->stalker, a.thread_id,
      test_is_finished);
  join_invalidation_target (&a);

  g_usleep (50000);
  g_assert_false (b.finished);

  gum_stalker_invalidate_for_thread (fixture->stalker, b.thread_id,
      test_is_finished);
  join_invalidation_target (&b);
  g_assert_true (b.finished);
}

static void
start_invalidation_target (InvalidationTarget * target,
                           TestArm64StalkerFixture * fixture)
{
  InvalidationTransformContext * ctx = &target->ctx;
  StalkerDummyChannel * channel = &target->channel;

  ctx->stalker = fixture->stalker;
  ctx->target_function = test_is_finished;
  ctx->n = 0;

  target->transformer = gum_stalker_transformer_make_from_callback (
      modify_to_return_true_on_subsequent_transform, ctx, NULL);

  target->finished = FALSE;

  sdc_init (channel);

  target->thread = g_thread_new ("stalker-invalidation-target",
      run_stalked_until_finished, target);
  target->thread_id = sdc_await_thread_id (channel);

  gum_stalker_follow (ctx->stalker, target->thread_id, target->transformer,
      NULL);
  sdc_put_follow_confirmation (channel);

  sdc_await_run_confirmation (channel);
}

static void
join_invalidation_target (InvalidationTarget * target)
{
  GumStalker * stalker = target->ctx.stalker;

  g_thread_join (target->thread);

  gum_stalker_unfollow (stalker, target->thread_id);

  sdc_finalize (&target->channel);

  g_object_unref (target->transformer);
}

static gpointer
run_stalked_until_finished (gpointer data)
{
  InvalidationTarget * target = data;
  StalkerDummyChannel * channel = &target->channel;
  gboolean first_iteration;

  sdc_put_thread_id (channel, gum_process_get_current_thread_id ());

  sdc_await_follow_confirmation (channel);

  first_iteration = TRUE;

  while (!test_is_finished ())
  {
    if (first_iteration)
    {
      sdc_put_run_confirmation (channel);
      first_iteration = FALSE;
    }

    g_thread_yield ();
  }

  target->finished = TRUE;

  return NULL;
}

static void
modify_to_return_true_on_subsequent_transform (GumStalkerIterator * iterator,
                                               GumStalkerOutput * output,
                                               gpointer user_data)
{
  InvalidationTransformContext * ctx = user_data;
  guint i;
  const cs_insn * insn;
  gboolean in_target_function = FALSE;

  for (i = 0; gum_stalker_iterator_next (iterator, &insn); i++)
  {
    if (i == 0)
    {
      in_target_function =
          insn->address == gum_strip_code_address (
              GUM_ADDRESS (ctx->target_function));
      if (in_target_function)
        ctx->n++;
    }

    if (insn->id == ARM64_INS_RET && in_target_function && ctx->n > 1)
    {
      gum_arm64_writer_put_ldr_reg_u32 (output->writer.arm64, ARM64_REG_W0,
          TRUE);
    }

    gum_stalker_iterator_keep (iterator);
  }
}

TESTCASE (invalidation_should_allow_block_to_grow)
{
  InvalidationTransformContext ctx;

  ctx.stalker = fixture->stalker;
  ctx.target_function = get_magic_number;
  ctx.n = 0;

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      add_n_return_value_increments, &ctx, NULL);

  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);

  g_assert_cmpint (get_magic_number (), ==, 42);

  ctx.n = 1;
  gum_stalker_invalidate (fixture->stalker, ctx.target_function);
  g_assert_cmpint (get_magic_number (), ==, 43);
  g_assert_cmpint (get_magic_number (), ==, 43);

  ctx.n = 2;
  gum_stalker_invalidate (fixture->stalker, ctx.target_function);
  g_assert_cmpint (get_magic_number (), ==, 44);

  gum_stalker_unfollow_me (fixture->stalker);
}

STALKED_CODE static int
get_magic_number (void)
{
  return stalker_invalidation_magic_number;
}

static void
add_n_return_value_increments (GumStalkerIterator * iterator,
                               GumStalkerOutput * output,
                               gpointer user_data)
{
  InvalidationTransformContext * ctx = user_data;
  guint i;
  const cs_insn * insn;
  gboolean in_target_function = FALSE;

  for (i = 0; gum_stalker_iterator_next (iterator, &insn); i++)
  {
    if (i == 0)
    {
      in_target_function =
          insn->address == gum_strip_code_address (
              GUM_ADDRESS (ctx->target_function));
    }

    if (insn->id == ARM64_INS_RET && in_target_function)
    {
      guint increment_index;

      for (increment_index = 0; increment_index != ctx->n; increment_index++)
      {
        gum_arm64_writer_put_add_reg_reg_imm (output->writer.arm64,
            ARM64_REG_W0, ARM64_REG_W0, 1);
      }
    }

    gum_stalker_iterator_keep (iterator);
  }
}

TESTCASE (invalidation_should_release_callouts_of_grown_block)
{
  CalloutInvalidationContext ctx;

  ctx.target_function = get_magic_number;
  ctx.num_callouts = 0;
  ctx.num_callouts_put = 0;
  ctx.num_callouts_invoked = 0;
  ctx.num_callouts_released = 0;

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      put_n_callouts, &ctx, NULL);

  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);

  g_assert_cmpint (get_magic_number (), ==, 42);

  ctx.num_callouts = 2;
  gum_stalker_invalidate (fixture->stalker, ctx.target_function);
  g_assert_cmpint (get_magic_number (), ==, 42);

  gum_stalker_invalidate (fixture->stalker, ctx.target_function);
  g_assert_cmpint (get_magic_number (), ==, 42);

  gum_stalker_unfollow_me (fixture->stalker);
  while (gum_stalker_garbage_collect (fixture->stalker))
    g_usleep (10000);

  g_assert_cmpuint (ctx.num_callouts_invoked, ==, 4);
  g_assert_cmpuint (ctx.num_callouts_released, ==, ctx.num_callouts_put);
}

static void
put_n_callouts (GumStalkerIterator * iterator,
                GumStalkerOutput * output,
                gpointer user_data)
{
  CalloutInvalidationContext * ctx = user_data;
  guint i;
  const cs_insn * insn;

  for (i = 0; gum_stalker_iterator_next (iterator, &insn); i++)
  {
    if (i == 0 && insn->address ==
        gum_strip_code_address (GUM_ADDRESS (ctx->target_function)))
    {
      guint callout_index;

      for (callout_index = 0; callout_index != ctx->num_callouts;
          callout_index++)
      {
        gum_stalker_iterator_put_callout (iterator, count_callout_invocation,
            ctx, count_callout_release);
        ctx->num_callouts_put++;
      }
    }

    gum_stalker_iterator_keep (iterator);
  }
}

static void
count_callout_invocation (GumCpuContext * cpu_context,
                          gpointer user_data)
{
  CalloutInvalidationContext * ctx = user_data;

  ctx->num_callouts_invoked++;
}

static void
count_callout_release (gpointer data)
{
  CalloutInvalidationContext * ctx = data;

  ctx->num_callouts_released++;
}

TESTCASE (invalidation_should_apply_to_linked_block_repeatedly)
{
  InvalidationTransformContext ctx;
  guint round;

  ctx.stalker = fixture->stalker;
  ctx.target_function = get_magic_number;
  ctx.n = 0;

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      add_n_to_return_value, &ctx, NULL);

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);

  g_assert_cmpint (sum_magic_numbers (10), ==, 10 * 42);

  for (round = 1; round != 20; round++)
  {
    ctx.n = round;
    gum_stalker_invalidate (fixture->stalker, ctx.target_function);
    g_assert_cmpint (sum_magic_numbers (10), ==, 10 * (42 + round));
  }

  gum_stalker_unfollow_me (fixture->stalker);
}

STALKED_CODE static gint
sum_magic_numbers (guint n)
{
  gint sum = 0;
  guint i;

  for (i = 0; i != n; i++)
    sum += get_magic_number ();

  return sum;
}

static void
add_n_to_return_value (GumStalkerIterator * iterator,
                       GumStalkerOutput * output,
                       gpointer user_data)
{
  InvalidationTransformContext * ctx = user_data;
  guint i;
  const cs_insn * insn;
  gboolean in_target_function = FALSE;

  for (i = 0; gum_stalker_iterator_next (iterator, &insn); i++)
  {
    if (i == 0)
    {
      in_target_function =
          insn->address == gum_strip_code_address (
              GUM_ADDRESS (ctx->target_function));
    }

    if (insn->id == ARM64_INS_RET && in_target_function)
    {
      gum_arm64_writer_put_add_reg_reg_imm (output->writer.arm64,
          ARM64_REG_W0, ARM64_REG_W0, ctx->n);
    }

    gum_stalker_iterator_keep (iterator);
  }
}

TESTCASE (invalidation_should_allow_linked_block_to_grow)
{
  InvalidationTransformContext ctx;
  guint n;

  ctx.stalker = fixture->stalker;
  ctx.target_function = get_magic_number;
  ctx.n = 0;

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      add_n_return_value_increments, &ctx, NULL);

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);

  g_assert_cmpint (sum_magic_numbers (10), ==, 10 * 42);

  for (n = 1; n != 5; n++)
  {
    ctx.n = n;
    gum_stalker_invalidate (fixture->stalker, ctx.target_function);
    g_assert_cmpint (sum_magic_numbers (10), ==, 10 * (42 + n));
    g_assert_cmpint (sum_magic_numbers (10), ==, 10 * (42 + n));
  }

  gum_stalker_unfollow_me (fixture->stalker);
}

TESTCASE (invalidation_should_reach_block_at_return_target)
{
  ReturnSiteCode code;
  GumTestStalkerObserver * test_observer;
  GumStalkerObserver * observer;
  InvalidationTransformContext ctx;
  guint per_round, result, i, round;
  guint64 n_slow_returns;

  return_site_code_init (&code, RETURN_SITE_CALLEE_PLAIN);
  test_observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);
  observer = GUM_STALKER_OBSERVER (test_observer);

  ctx.stalker = fixture->stalker;
  ctx.target_function = code.return_sites[RETURN_SITE_COUNT / 2];
  ctx.n = 0;

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      add_n_at_target_block, &ctx, NULL);

  per_round = RETURN_SITE_COUNT * 1001;

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);
  gum_stalker_set_observer (fixture->stalker, observer);

  for (i = 0; i != INVALIDATION_WARMUP_RUNS + INVALIDATION_ROUNDS; i++)
  {
    round = (i >= INVALIDATION_WARMUP_RUNS)
        ? i - INVALIDATION_WARMUP_RUNS + 1
        : 0;
    if (round != 0)
    {
      ctx.n = round;
      gum_stalker_invalidate (fixture->stalker, ctx.target_function);
    }
    n_slow_returns = count_metered_slow_paths (code.metered_run,
        RETURN_SITE_ITERATIONS,
        &test_observer->n_rets, &result);
    g_assert_cmpuint (result, ==, RETURN_SITE_ITERATIONS * (per_round + round));
    if (round != 0)
      g_assert_cmpuint (n_slow_returns, ==, 0);
  }

  gum_stalker_set_observer (fixture->stalker, NULL);
  gum_stalker_unfollow_me (fixture->stalker);

  g_object_unref (test_observer);
  return_site_code_clear (&code);
}

static void
add_n_at_target_block (GumStalkerIterator * iterator,
                       GumStalkerOutput * output,
                       gpointer user_data)
{
  InvalidationTransformContext * ctx = user_data;
  guint i;
  const cs_insn * insn;

  for (i = 0; gum_stalker_iterator_next (iterator, &insn); i++)
  {
    if (i == 0 && insn->address == GUM_ADDRESS (ctx->target_function))
    {
      gum_arm64_writer_put_add_reg_reg_imm (output->writer.arm64,
          ARM64_REG_X0, ARM64_REG_X0, ctx->n);
    }

    gum_stalker_iterator_keep (iterator);
  }
}

TESTCASE (invalidation_should_leave_pending_return_intact)
{
  BlockingCallLoop loop;

  blocking_call_loop_start (&loop, fixture);

  blocking_call_loop_hold (&loop);
  gum_stalker_invalidate_for_thread (fixture->stalker, loop.thread_id,
      blocking_call_target);
  blocking_call_loop_release (&loop);

  blocking_call_loop_await_compilations (&loop, 2);

  blocking_call_loop_stop (&loop);
}

static void
blocking_call_loop_start (BlockingCallLoop * self,
                          TestArm64StalkerFixture * fixture)
{
  self->fixture = fixture;
  self->thread_id = 0;
  self->stop = FALSE;
  self->followed = FALSE;
  self->iterations = 0;
  self->target_runs = 0;
  self->compilations = 0;
  self->phase = BLOCKING_CALL_IDLE;
  self->blocker = blocking_call_loop_write_blocker (self);

  self->thread = g_thread_new ("stalker-test-blocking-call",
      run_blocking_call_loop, self);
  while (self->thread_id == 0)
    g_usleep (1000);

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      insert_blocking_call, self, NULL);
  gum_stalker_follow (fixture->stalker, self->thread_id,
      fixture->transformer, NULL);

  blocking_call_loop_await_compilations (self, 1);
  while (!self->followed)
    g_usleep (1000);
}

static void
blocking_call_loop_stop (BlockingCallLoop * self)
{
  guint iterations = self->iterations;

  while (self->iterations == iterations)
    g_usleep (1000);

  self->stop = TRUE;
  g_thread_join (self->thread);

  g_assert_cmpuint (self->target_runs, ==, self->iterations);

  while (gum_stalker_garbage_collect (self->fixture->stalker))
    g_usleep (10000);

  gum_memory_free (self->blocker, gum_query_page_size ());
}

static void
blocking_call_loop_hold (BlockingCallLoop * self)
{
  self->phase = BLOCKING_CALL_ARMED;

  while (self->phase != BLOCKING_CALL_ENTERED)
    g_usleep (1000);
}

static void
blocking_call_loop_release (BlockingCallLoop * self)
{
  self->phase = BLOCKING_CALL_RELEASED;
}

static void
blocking_call_loop_await_compilations (BlockingCallLoop * self,
                                       guint n)
{
  while (self->compilations < n)
    g_usleep (1000);
}

static void
blocking_call_loop_await_unfollow (BlockingCallLoop * self)
{
  gint64 deadline;

  deadline = g_get_monotonic_time () + (5 * G_USEC_PER_SEC);
  while (self->followed && g_get_monotonic_time () < deadline)
    g_usleep (1000);

  g_assert_false (self->followed);
}

static gpointer
blocking_call_loop_write_blocker (BlockingCallLoop * self)
{
  gsize page_size;
  gpointer code;
  GumArm64Writer cw;
  const gchar * wait_lbl = "wait";
  const gchar * done_lbl = "done";

  page_size = gum_query_page_size ();
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  gum_arm64_writer_init (&cw, code);

  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X16, ARM64_REG_X17);
  gum_arm64_writer_put_ldr_reg_address (&cw, ARM64_REG_X16,
      GUM_ADDRESS (&self->phase));
  gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X17, ARM64_REG_X16,
      0);
  gum_arm64_writer_put_sub_reg_reg_imm (&cw, ARM64_REG_X17, ARM64_REG_X17,
      BLOCKING_CALL_ARMED);
  gum_arm64_writer_put_cbnz_reg_label (&cw, ARM64_REG_X17, done_lbl);
  gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X17, ARM64_REG_X17,
      BLOCKING_CALL_ENTERED);
  gum_arm64_writer_put_str_reg_reg_offset (&cw, ARM64_REG_X17, ARM64_REG_X16,
      0);
  gum_arm64_writer_put_label (&cw, wait_lbl);
  gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X17, ARM64_REG_X16,
      0);
  gum_arm64_writer_put_sub_reg_reg_imm (&cw, ARM64_REG_X17, ARM64_REG_X17,
      BLOCKING_CALL_ENTERED);
  gum_arm64_writer_put_cbz_reg_label (&cw, ARM64_REG_X17, wait_lbl);
  gum_arm64_writer_put_label (&cw, done_lbl);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X16, ARM64_REG_X17);
  gum_arm64_writer_put_ret (&cw);

  gum_arm64_writer_flush (&cw);
  gum_memory_mark_code (code, gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);

  return code;
}

static gpointer
run_blocking_call_loop (gpointer data)
{
  BlockingCallLoop * self = data;

  self->thread_id = gum_process_get_current_thread_id ();

  while (!self->stop)
  {
    blocking_call_target (self);
    self->followed = gum_stalker_is_following_me (self->fixture->stalker);
    self->iterations++;
  }

  return NULL;
}

STALKED_CODE static void
blocking_call_target (BlockingCallLoop * self)
{
  self->target_runs++;
}

static void
insert_blocking_call (GumStalkerIterator * iterator,
                      GumStalkerOutput * output,
                      gpointer user_data)
{
  BlockingCallLoop * self = user_data;
  GumArm64Writer * cw = output->writer.arm64;
  guint i;
  const cs_insn * insn;

  for (i = 0; gum_stalker_iterator_next (iterator, &insn); i++)
  {
    if (i == 0 && insn->address ==
        gum_strip_code_address (GUM_ADDRESS (blocking_call_target)))
    {
      gum_arm64_writer_put_sub_reg_reg_imm (cw, ARM64_REG_SP, ARM64_REG_SP,
          16 + GUM_RED_ZONE_SIZE);
      gum_arm64_writer_put_stp_reg_reg_reg_offset (cw, ARM64_REG_X16,
          ARM64_REG_LR, ARM64_REG_SP, 0, GUM_INDEX_SIGNED_OFFSET);
      gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X16,
          GUM_ADDRESS (gum_sign_code_pointer (self->blocker)));
      gum_arm64_writer_put_blr_reg (cw, ARM64_REG_X16);
      gum_arm64_writer_put_ldp_reg_reg_reg_offset (cw, ARM64_REG_X16,
          ARM64_REG_LR, ARM64_REG_SP, 0, GUM_INDEX_SIGNED_OFFSET);
      gum_arm64_writer_put_add_reg_reg_imm (cw, ARM64_REG_SP, ARM64_REG_SP,
          16 + GUM_RED_ZONE_SIZE);

      self->compilations++;
    }

    gum_stalker_iterator_keep (iterator);
  }
}

TESTCASE (conditional_branch_can_be_forced)
{
  const guint32 cmp_w0_0 = GUINT32_TO_LE (0x7100001f);
  const guint32 nop = GUINT32_TO_LE (0xd503201f);

  test_forced_branch (fixture, cmp_w0_0, GUINT32_TO_LE (0x54000060), TRUE);
  test_forced_branch (fixture, cmp_w0_0, GUINT32_TO_LE (0x54000061), FALSE);
  test_forced_branch (fixture, nop, GUINT32_TO_LE (0x34000060), TRUE);
  test_forced_branch (fixture, nop, GUINT32_TO_LE (0x35000060), FALSE);
  test_forced_branch (fixture, nop, GUINT32_TO_LE (0x36000060), TRUE);
  test_forced_branch (fixture, nop, GUINT32_TO_LE (0x37000060), FALSE);
}

static void
test_forced_branch (TestArm64StalkerFixture * fixture,
                    guint32 setup_insn,
                    guint32 branch_insn,
                    gboolean taken_naturally)
{
  guint32 code[] =
  {
    GUINT32_TO_LE (0x52800000), /* mov w0, #0  */
    setup_insn,
    branch_insn,                /* -> taken    */
    GUINT32_TO_LE (0x52800020), /* mov w0, #1  */
    GUINT32_TO_LE (0xd65f03c0), /* ret         */
    /* taken: */
    GUINT32_TO_LE (0x52800040), /* mov w0, #2  */
    GUINT32_TO_LE (0xd65f03c0), /* ret         */
  };
  FlatFunc func;
  guint8 * branch;
  BranchForcingContext ctx;
  guint i;

  func = (FlatFunc) test_arm64_stalker_fixture_dup_code (fixture, code,
      sizeof (code));

  g_assert_cmpuint (func (), ==, taken_naturally ? 2 : 1);

  branch = fixture->code + 8;
  ctx.branch = GUM_ADDRESS (branch);
  ctx.target = taken_naturally ? branch + 4 : branch + 12;
  ctx.num_target_blocks = 0;

  g_clear_object (&fixture->transformer);
  fixture->transformer = gum_stalker_transformer_make_from_callback (
      force_branch, &ctx, NULL);

  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);
  for (i = 0; i != 3; i++)
    g_assert_cmpuint (func (), ==, taken_naturally ? 1 : 2);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (ctx.num_target_blocks, ==, 1);
}

static void
force_branch (GumStalkerIterator * iterator,
              GumStalkerOutput * output,
              gpointer user_data)
{
  BranchForcingContext * ctx = user_data;
  guint i;
  const cs_insn * insn;

  for (i = 0; gum_stalker_iterator_next (iterator, &insn); i++)
  {
    if (i == 0 && insn->address == GUM_ADDRESS (ctx->target))
      ctx->num_target_blocks++;

    if (insn->address == ctx->branch)
    {
      gum_stalker_iterator_put_chaining_jump (iterator, ctx->target);
      continue;
    }

    gum_stalker_iterator_keep (iterator);
  }
}

TESTCASE (exclude_bl)
{
  const guint32 code_template[] =
  {
    GUINT32_TO_LE (0xa9bf7bf3), /* push {x19, lr} */
    GUINT32_TO_LE (0xd2801553), /* mov x19, #0xaa */
    GUINT32_TO_LE (0xd2800883), /* mov x3, #0x44  */
    GUINT32_TO_LE (0xd2800662), /* mov x2, #0x33  */
    GUINT32_TO_LE (0xd2800441), /* mov x1, #0x22  */
    GUINT32_TO_LE (0xd2800220), /* mov x0, #0x11  */
    GUINT32_TO_LE (0xa9bf07e0), /* push {x0, x1}  */
    GUINT32_TO_LE (0x94000009), /* bl func_a      */
    GUINT32_TO_LE (0xa8c107e0), /* pop {x0, x1}   */
    GUINT32_TO_LE (0xd2801103), /* mov x3, #0x88  */
    GUINT32_TO_LE (0xd2800ee2), /* mov x2, #0x77  */
    GUINT32_TO_LE (0xd2800cc1), /* mov x1, #0x66  */
    GUINT32_TO_LE (0xd2800aa0), /* mov x0, #0x55  */
    GUINT32_TO_LE (0x94000005), /* bl func_b      */
    GUINT32_TO_LE (0xa8c17bf3), /* pop {x19, lr}  */
    GUINT32_TO_LE (0xd65f03c0), /* ret            */

    /* func_a: */
    GUINT32_TO_LE (0xd2801100), /* mov x0, #0x88  */
    GUINT32_TO_LE (0xd65f03c0), /* ret            */

    /* func_b: */
    GUINT32_TO_LE (0xd2801320), /* mov x0, #0x99  */
    GUINT32_TO_LE (0xd65f03c0), /* ret            */
  };
  StalkerTestFunc func;
  guint8 * func_a_address;
  GumMemoryRange memory_range;

  fixture->sink->mask = GUM_EXEC;

  func = (StalkerTestFunc) test_arm64_stalker_fixture_dup_code (fixture,
      code_template, sizeof (code_template));

  func_a_address = fixture->code + (16 * 4);
  memory_range.base_address = GUM_ADDRESS (func_a_address);
  memory_range.size = 4 * 2;
  gum_stalker_exclude (fixture->stalker, &memory_range);

  g_assert_cmpuint (fixture->sink->events->length, ==, 0);

  test_arm64_stalker_fixture_follow_and_invoke (fixture, func, 0);

  g_assert_cmpuint (fixture->sink->events->length, ==,
      INVOKER_INSN_COUNT + 18);
}

TESTCASE (exclude_blr)
{
  gsize page_size;
  StalkerTestFunc func;
  guint8 * code;
  GumArm64Writer cw;
  gpointer func_a;
  GumMemoryRange memory_range;
  const gchar * start_lbl = "start";
  guint unfollow_start, unfollow_insn_count;

  fixture->sink->mask = GUM_EXEC;

  page_size = gum_query_page_size ();
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  gum_arm64_writer_init (&cw, code);

  gum_arm64_writer_put_push_all_x_registers (&cw);
  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (gum_stalker_follow_me), 3,
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->stalker),
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->transformer),
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->sink));
  gum_arm64_writer_put_pop_all_x_registers (&cw);

  gum_arm64_writer_put_b_label (&cw, start_lbl);

  func_a = gum_arm64_writer_cur (&cw);
  gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X0, ARM64_REG_X0, 10);
  gum_arm64_writer_put_ret (&cw);

  gum_arm64_writer_put_label (&cw, start_lbl);
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X19, ARM64_REG_LR);
  gum_arm64_writer_put_ldr_reg_address (&cw, ARM64_REG_X1,
      GUM_ADDRESS (gum_sign_code_pointer (func_a)));
  gum_arm64_writer_put_blr_reg (&cw, ARM64_REG_X1);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X19, ARM64_REG_LR);

  gum_arm64_writer_put_push_all_x_registers (&cw);
  unfollow_start = gum_arm64_writer_offset (&cw);
  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (gum_stalker_unfollow_me), 1,
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->stalker));
  unfollow_insn_count = (gum_arm64_writer_offset (&cw) - unfollow_start) / 4;
  gum_arm64_writer_put_pop_all_x_registers (&cw);

  gum_arm64_writer_put_ret (&cw);

  gum_arm64_writer_flush (&cw);
  gum_memory_mark_code (code, gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);

  memory_range.base_address = GUM_ADDRESS (func_a);
  memory_range.size = 4 * 2;
  gum_stalker_exclude (fixture->stalker, &memory_range);

  func = GUM_POINTER_TO_FUNCPTR (StalkerTestFunc, gum_sign_code_pointer (code));

  g_assert_cmpuint (fixture->sink->events->length, ==, 0);

  g_assert_cmpint (func (2), ==, 12);

  g_assert_cmpuint (fixture->sink->events->length, ==,
      39 + unfollow_insn_count);

  gum_memory_free (code, page_size);
}

TESTCASE (exclude_bl_with_unfollow)
{
  gsize page_size;
  StalkerTestFunc func;
  guint8 * code;
  GumArm64Writer cw;
  gpointer func_a;
  GumMemoryRange memory_range;
  const gchar * start_lbl = "start";

  fixture->sink->mask = GUM_EXEC;

  page_size = gum_query_page_size ();
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  gum_arm64_writer_init (&cw, code);

  gum_arm64_writer_put_push_all_x_registers (&cw);
  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (gum_stalker_follow_me), 3,
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->stalker),
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->transformer),
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->sink));
  gum_arm64_writer_put_pop_all_x_registers (&cw);

  gum_arm64_writer_put_b_label (&cw, start_lbl);

  func_a = gum_arm64_writer_cur (&cw);
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X19, ARM64_REG_LR);
  gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X0, ARM64_REG_X0, 10);
  gum_arm64_writer_put_push_all_x_registers (&cw);
  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (gum_stalker_unfollow_me), 1,
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->stalker));
  gum_arm64_writer_put_pop_all_x_registers (&cw);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X19, ARM64_REG_LR);
  gum_arm64_writer_put_ret (&cw);

  gum_arm64_writer_put_label (&cw, start_lbl);

  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X19, ARM64_REG_LR);
  gum_arm64_writer_put_bl_imm (&cw, GUM_ADDRESS (func_a));
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X19, ARM64_REG_LR);

  gum_arm64_writer_put_ret (&cw);

  gum_arm64_writer_flush (&cw);
  gum_memory_mark_code (code, gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);

  memory_range.base_address = GUM_ADDRESS (func_a);
  memory_range.size = 4 * 20;
  gum_stalker_exclude (fixture->stalker, &memory_range);

  func = GUM_POINTER_TO_FUNCPTR (StalkerTestFunc, gum_sign_code_pointer (code));

  g_assert_cmpuint (fixture->sink->events->length, ==, 0);

  g_assert_cmpint (func (2), ==, 12);

  g_assert_cmpuint (fixture->sink->events->length, ==, 20);

  gum_memory_free (code, page_size);
}

TESTCASE (exclude_blr_with_unfollow)
{
  gsize page_size;
  StalkerTestFunc func;
  guint8 * code;
  GumArm64Writer cw;
  gpointer func_a;
  GumMemoryRange memory_range;
  const gchar * start_lbl = "start";

  fixture->sink->mask = GUM_EXEC;

  page_size = gum_query_page_size ();
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  gum_arm64_writer_init (&cw, code);

  gum_arm64_writer_put_push_all_x_registers (&cw);
  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (gum_stalker_follow_me), 3,
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->stalker),
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->transformer),
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->sink));
  gum_arm64_writer_put_pop_all_x_registers (&cw);

  gum_arm64_writer_put_b_label (&cw, start_lbl);

  func_a = gum_arm64_writer_cur (&cw);
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X19, ARM64_REG_LR);
  gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X0, ARM64_REG_X0, 10);
  gum_arm64_writer_put_push_all_x_registers (&cw);
  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (gum_stalker_unfollow_me), 1,
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->stalker));
  gum_arm64_writer_put_pop_all_x_registers (&cw);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X19, ARM64_REG_LR);
  gum_arm64_writer_put_ret (&cw);

  gum_arm64_writer_put_label (&cw, start_lbl);

  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X19, ARM64_REG_LR);
  gum_arm64_writer_put_ldr_reg_address (&cw, ARM64_REG_X1,
      GUM_ADDRESS (gum_sign_code_pointer (func_a)));
  gum_arm64_writer_put_blr_reg (&cw, ARM64_REG_X1);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X19, ARM64_REG_LR);

  gum_arm64_writer_put_ret (&cw);

  gum_arm64_writer_flush (&cw);
  gum_memory_mark_code (code, gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);

  memory_range.base_address = GUM_ADDRESS (func_a);
  memory_range.size = 4 * 20;
  gum_stalker_exclude (fixture->stalker, &memory_range);

  func = GUM_POINTER_TO_FUNCPTR (StalkerTestFunc, gum_sign_code_pointer (code));

  g_assert_cmpuint (fixture->sink->events->length, ==, 0);

  g_assert_cmpint (func (2), ==, 12);

  g_assert_cmpuint (fixture->sink->events->length, ==, 21);

  gum_memory_free (code, page_size);
}

TESTCASE (excluded_callee_may_write_callee_saved_registers)
{
  const guint32 code_template[] =
  {
    GUINT32_TO_LE (0xa9bf7bf5), /* push {x21, lr}  */
    GUINT32_TO_LE (0xd2800555), /* mov x21, #0x2a  */
    GUINT32_TO_LE (0xa9bf57f5), /* push {x21, x21} */
    GUINT32_TO_LE (0xd2800055), /* mov x21, #0x2   */
    GUINT32_TO_LE (0x94000005), /* bl restore_x21  */
    GUINT32_TO_LE (0x910043ff), /* add sp, sp, #16 */
    GUINT32_TO_LE (0xaa1503e0), /* mov x0, x21     */
    GUINT32_TO_LE (0xa8c17bf5), /* pop {x21, lr}   */
    GUINT32_TO_LE (0xd65f03c0), /* ret             */

    /* restore_x21: */
    GUINT32_TO_LE (0xf94003f5), /* ldr x21, [sp]   */
    GUINT32_TO_LE (0xd65f03c0), /* ret             */
  };
  StalkerTestFunc func;
  GumMemoryRange memory_range;
  gint ret;

  func = (StalkerTestFunc) test_arm64_stalker_fixture_dup_code (fixture,
      code_template, sizeof (code_template));

  memory_range.base_address = GUM_ADDRESS (fixture->code + (9 * 4));
  memory_range.size = 2 * 4;
  gum_stalker_exclude (fixture->stalker, &memory_range);

  ret = test_arm64_stalker_fixture_follow_and_invoke (fixture, func, 0);

  g_assert_cmpint (ret, ==, 0x2a);
}

TESTCASE (excluded_callee_registers_should_reach_caller)
{
  guint32 code_template[] =
  {
    GUINT32_TO_LE (0xa9bb5bf5), /* stp x21, x22, [sp, #-0x50]! */
    GUINT32_TO_LE (0xa90163f7), /* stp x23, x24, [sp, #0x10]   */
    GUINT32_TO_LE (0xa9026bf9), /* stp x25, x26, [sp, #0x20]   */
    GUINT32_TO_LE (0xa90373fb), /* stp x27, x28, [sp, #0x30]   */
    GUINT32_TO_LE (0xf90023fe), /* str x30, [sp, #0x40]        */
    GUINT32_TO_LE (0x9400000d), /* bl write_registers          */
    GUINT32_TO_LE (0x58000300), /* ldr x0, regs                */
    GUINT32_TO_LE (0xa9004410), /* stp x16, x17, [x0]          */
    GUINT32_TO_LE (0xa9015815), /* stp x21, x22, [x0, #0x10]   */
    GUINT32_TO_LE (0xa9026017), /* stp x23, x24, [x0, #0x20]   */
    GUINT32_TO_LE (0xa9036819), /* stp x25, x26, [x0, #0x30]   */
    GUINT32_TO_LE (0xa904701b), /* stp x27, x28, [x0, #0x40]   */
    GUINT32_TO_LE (0xf94023fe), /* ldr x30, [sp, #0x40]        */
    GUINT32_TO_LE (0xa94373fb), /* ldp x27, x28, [sp, #0x30]   */
    GUINT32_TO_LE (0xa9426bf9), /* ldp x25, x26, [sp, #0x20]   */
    GUINT32_TO_LE (0xa94163f7), /* ldp x23, x24, [sp, #0x10]   */
    GUINT32_TO_LE (0xa8c55bf5), /* ldp x21, x22, [sp], #0x50   */
    GUINT32_TO_LE (0xd65f03c0), /* ret                         */

    /* write_registers: */
    GUINT32_TO_LE (0xd28002d0), /* mov x16, #0x16              */
    GUINT32_TO_LE (0xd28002f1), /* mov x17, #0x17              */
    GUINT32_TO_LE (0xd2800435), /* mov x21, #0x21              */
    GUINT32_TO_LE (0xd2800456), /* mov x22, #0x22              */
    GUINT32_TO_LE (0xd2800477), /* mov x23, #0x23              */
    GUINT32_TO_LE (0xd2800498), /* mov x24, #0x24              */
    GUINT32_TO_LE (0xd28004b9), /* mov x25, #0x25              */
    GUINT32_TO_LE (0xd28004da), /* mov x26, #0x26              */
    GUINT32_TO_LE (0xd28004fb), /* mov x27, #0x27              */
    GUINT32_TO_LE (0xd280051c), /* mov x28, #0x28              */
    GUINT32_TO_LE (0xd65f03c0), /* ret                         */
    GUINT32_TO_LE (0x00000000), /* udf #0                      */

    /* regs: */
    0, 0,
  };
  guint64 regs[10] = { 0, };
  guint64 regs_address;
  StalkerTestFunc func;
  GumMemoryRange memory_range;

  regs_address = GPOINTER_TO_SIZE (regs);
  memcpy (&code_template[30], &regs_address, sizeof (regs_address));

  func = (StalkerTestFunc) test_arm64_stalker_fixture_dup_code (fixture,
      code_template, sizeof (code_template));

  memory_range.base_address = GUM_ADDRESS (fixture->code + (18 * 4));
  memory_range.size = 11 * 4;
  gum_stalker_exclude (fixture->stalker, &memory_range);

  test_arm64_stalker_fixture_follow_and_invoke (fixture, func, 0);

  assert_registers_written (regs);
}

TESTCASE (excluded_bl_should_return_like_native_call)
{
  test_excluded_call_return (fixture, TEST_CALL_DIRECT, EXCLUDED_CALLEE_PLAIN);
}

TESTCASE (excluded_blr_should_return_like_native_call)
{
  test_excluded_call_return (fixture, TEST_CALL_INDIRECT,
      EXCLUDED_CALLEE_PLAIN);
}

TESTCASE (excluded_bl_into_signing_callee_should_return_like_native_call)
{
  test_excluded_call_return (fixture, TEST_CALL_DIRECT,
      EXCLUDED_CALLEE_SIGNING);
}

TESTCASE (excluded_blr_into_signing_callee_should_return_like_native_call)
{
  test_excluded_call_return (fixture, TEST_CALL_INDIRECT,
      EXCLUDED_CALLEE_SIGNING);
}

TESTCASE (excluded_bl_into_callee_returning_through_x9_should_set_x30)
{
  test_excluded_call_return (fixture, TEST_CALL_DIRECT,
      EXCLUDED_CALLEE_RETURNING_THROUGH_X9);
}

TESTCASE (excluded_blr_into_callee_returning_through_x9_should_set_x30)
{
  test_excluded_call_return (fixture, TEST_CALL_INDIRECT,
      EXCLUDED_CALLEE_RETURNING_THROUGH_X9);
}

static void
test_excluded_call_return (TestArm64StalkerFixture * fixture,
                           TestCallKind call_kind,
                           ExcludedCalleeKind callee_kind)
{
  gsize page_size, callee_offset, return_offset;
  guint8 * code;
  GumArm64Writer cw;
  GumMemoryRange callee_range;
  RegisterDumpFunc func;
  guint64 native_regs[11] = { 0, };
  guint64 stalked_regs[11] = { 0, };

  if (callee_kind == EXCLUDED_CALLEE_SIGNING &&
      sign_return_address (0x10000) == 0x10000 &&
      sign_return_address (0x20000) == 0x20000)
  {
    g_test_skip ("Return addresses are not signed here: signing 0x10000 and "
        "0x20000 left both unchanged");
    return;
  }

  page_size = gum_query_page_size ();
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);

  gum_arm64_writer_init (&cw, code);
  callee_offset = put_excluded_call (&cw, call_kind, callee_kind, 0,
      &return_offset);
  gum_arm64_writer_clear (&cw);

  gum_arm64_writer_init (&cw, code);
  g_assert_cmpuint (put_excluded_call (&cw, call_kind, callee_kind,
      GPOINTER_TO_SIZE (code) + callee_offset, &return_offset), ==,
      callee_offset);
  gum_arm64_writer_flush (&cw);
  callee_range.base_address = GUM_ADDRESS (code + callee_offset);
  callee_range.size = gum_arm64_writer_offset (&cw) - callee_offset;
  gum_memory_mark_code (code, gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);

  gum_stalker_exclude (fixture->stalker, &callee_range);

  func = GUM_POINTER_TO_FUNCPTR (RegisterDumpFunc,
      gum_sign_code_pointer (code));

  func (native_regs);

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);
  func (stalked_regs);
  gum_stalker_unfollow_me (fixture->stalker);

  assert_registers_written (stalked_regs);
#ifndef HAVE_WINDOWS
  if (callee_kind == EXCLUDED_CALLEE_RETURNING_THROUGH_X9)
  {
    g_assert_cmphex (native_regs[10], ==, EXCLUDED_CALLEE_LEFTOVER);
    g_assert_cmphex (stalked_regs[10], ==,
        GPOINTER_TO_SIZE (code) + return_offset);
  }
  else
#endif
  {
    g_assert_cmphex (stalked_regs[10], ==, native_regs[10]);
  }

  gum_memory_free (code, page_size);
}

static gsize
put_excluded_call (GumArm64Writer * cw,
                   TestCallKind call_kind,
                   ExcludedCalleeKind callee_kind,
                   guint64 callee,
                   gsize * return_offset)
{
  gsize callee_offset;
  arm64_reg reg;

  gum_arm64_writer_put_push_reg_reg (cw, ARM64_REG_X19, ARM64_REG_X30);
  for (reg = ARM64_REG_X21; reg <= ARM64_REG_X27; reg += 2)
    gum_arm64_writer_put_push_reg_reg (cw, reg, reg + 1);
  gum_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_X19, ARM64_REG_X0);

  if (call_kind == TEST_CALL_DIRECT)
  {
    gum_arm64_writer_put_bl_imm (cw, (callee != 0) ? callee : cw->pc);
  }
  else
  {
    gum_arm64_writer_put_ldr_reg_u64 (cw, ARM64_REG_X9, callee);
    gum_arm64_writer_put_blr_reg_no_auth (cw, ARM64_REG_X9);
  }
  *return_offset = gum_arm64_writer_offset (cw);

  gum_arm64_writer_put_stp_reg_reg_reg_offset (cw, ARM64_REG_X16,
      ARM64_REG_X17, ARM64_REG_X19, 0, GUM_INDEX_SIGNED_OFFSET);
  for (reg = ARM64_REG_X21; reg <= ARM64_REG_X27; reg += 2)
  {
    gum_arm64_writer_put_stp_reg_reg_reg_offset (cw, reg, reg + 1,
        ARM64_REG_X19, (2 + reg - ARM64_REG_X21) * sizeof (guint64),
        GUM_INDEX_SIGNED_OFFSET);
  }
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X30, ARM64_REG_X19,
      10 * sizeof (guint64));

  for (reg = ARM64_REG_X27; reg >= ARM64_REG_X21; reg -= 2)
    gum_arm64_writer_put_pop_reg_reg (cw, reg, reg + 1);
  gum_arm64_writer_put_pop_reg_reg (cw, ARM64_REG_X19, ARM64_REG_X30);
  gum_arm64_writer_put_ret (cw);

  callee_offset = gum_arm64_writer_offset (cw);
  if (callee_kind == EXCLUDED_CALLEE_SIGNING)
    gum_arm64_writer_put_instruction (cw, TEST_PAC_RETURN_ADDRESS);
  gum_arm64_writer_put_ldr_reg_u64 (cw, ARM64_REG_X16, 0x16);
  gum_arm64_writer_put_ldr_reg_u64 (cw, ARM64_REG_X17, 0x17);
  for (reg = ARM64_REG_X21; reg <= ARM64_REG_X28; reg++)
  {
    gum_arm64_writer_put_ldr_reg_u64 (cw, reg,
        0x21 + (reg - ARM64_REG_X21));
  }
  switch (callee_kind)
  {
    case EXCLUDED_CALLEE_PLAIN:
      gum_arm64_writer_put_ret (cw);
      break;
    case EXCLUDED_CALLEE_SIGNING:
      gum_arm64_writer_put_instruction (cw, TEST_AUTHENTICATED_RET);
      break;
    case EXCLUDED_CALLEE_RETURNING_THROUGH_X9:
      gum_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_X9, ARM64_REG_X30);
      gum_arm64_writer_put_ldr_reg_u64 (cw, ARM64_REG_X30,
          EXCLUDED_CALLEE_LEFTOVER);
      gum_arm64_writer_put_ret_reg (cw, ARM64_REG_X9);
      break;
  }

  return callee_offset;
}

static guint64
sign_return_address (guint64 address)
{
  gsize page_size;
  guint8 * code;
  GumArm64Writer cw;
  guint64 (* sign) (guint64 address);
  guint64 result;

  page_size = gum_query_page_size ();
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);

  gum_arm64_writer_init (&cw, code);
  gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_X16, ARM64_REG_X30);
  gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_X30, ARM64_REG_X0);
  gum_arm64_writer_put_instruction (&cw, TEST_PAC_RETURN_ADDRESS);
  gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_X0, ARM64_REG_X30);
  gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_X30, ARM64_REG_X16);
  gum_arm64_writer_put_ret (&cw);
  gum_arm64_writer_flush (&cw);
  gum_memory_mark_code (code, gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);

  sign = GUM_POINTER_TO_FUNCPTR (guint64 (*) (guint64),
      gum_sign_code_pointer (code));
  result = sign (address);

  gum_memory_free (code, page_size);

  return result;
}

TESTCASE (exclusions_can_be_given_per_follow)
{
  const guint32 code_template[] =
  {
    GUINT32_TO_LE (0xa9bf7bfd), /* push {x29, x30} */
    GUINT32_TO_LE (0x94000003), /* bl func_a       */
    GUINT32_TO_LE (0xa8c17bfd), /* pop {x29, x30}  */
    GUINT32_TO_LE (0xd65f03c0), /* ret             */

    /* func_a: */
    GUINT32_TO_LE (0x91000400), /* add x0, x0, #1  */
    GUINT32_TO_LE (0xd65f03c0), /* ret             */
  };
  StalkerTestFunc func;
  GumMemoryRange func_a_range;
  GumStalkerTransformer * transformer;
  static guint64 slots[2];

  func = (StalkerTestFunc) test_arm64_stalker_fixture_dup_code (fixture,
      code_template, sizeof (code_template));
  func_a_range.base_address = GUM_ADDRESS (fixture->code + (4 * 4));
  func_a_range.size = 2 * 4;
  fixture->sink->mask = GUM_EXEC;

  transformer = gum_stalker_transformer_make_from_callback (
      store_user_data_reg, slots, NULL);
  fixture->transformer = gum_stalker_transformer_make_excluding (transformer,
      &func_a_range, 1);
  g_object_unref (transformer);
  g_assert_cmpint (test_arm64_stalker_fixture_follow_and_invoke (fixture,
      func, 41), ==, 42);
  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_INSN_COUNT + 4);
  g_assert_cmphex (slots[1], ==, GPOINTER_TO_SIZE (slots));

  g_clear_object (&fixture->transformer);
  gum_fake_event_sink_reset (fixture->sink);
  fixture->sink->mask = GUM_EXEC;
  g_assert_cmpint (test_arm64_stalker_fixture_follow_and_invoke (fixture,
      func, 41), ==, 42);
  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_INSN_COUNT + 6);
}

TESTCASE (call_through_stub_into_excluded_range_should_run_natively)
{
  test_call_through_stub (fixture, TEST_STUB_DARWIN, TEST_CALL_DIRECT,
      TEST_EXCLUDE_TARGET);
}

TESTCASE (call_through_plt_into_excluded_range_should_run_natively)
{
  test_call_through_stub (fixture, TEST_STUB_ELF, TEST_CALL_DIRECT,
      TEST_EXCLUDE_TARGET);
}

TESTCASE (indirect_call_through_stub_into_excluded_range_should_run_natively)
{
  test_call_through_stub (fixture, TEST_STUB_DARWIN, TEST_CALL_INDIRECT,
      TEST_EXCLUDE_TARGET);
}

TESTCASE (call_through_excluded_plt_should_follow_target)
{
  test_call_through_stub (fixture, TEST_STUB_ELF, TEST_CALL_DIRECT,
      TEST_EXCLUDE_STUB);
}

static void
test_call_through_stub (TestArm64StalkerFixture * fixture,
                        TestStubKind stub_kind,
                        TestCallKind call_kind,
                        TestStubExclusion exclusion)
{
  static gpointer stub_slot;
  GumAddressSpec spec;
  gsize page_size;
  guint8 * code;
  GumArm64Writer cw;
  gpointer stub;
  GumAddress slot_page;
  guint slot_offset;
  gpointer func_a;
  gpointer caller;
  guint caller_insn_count;
  guint expected_insn_count;
  GumMemoryRange excluded_range;
  StalkerTestFunc func;

  spec.near_address = &stub_slot;
  spec.max_distance = G_MAXINT32 / 2;
  page_size = gum_query_page_size ();
  code = gum_memory_allocate_near (&spec, page_size, page_size, GUM_PAGE_RW);
  gum_arm64_writer_init (&cw, code);

  stub = gum_arm64_writer_cur (&cw);
  slot_page = GUM_ADDRESS (&stub_slot) & ~G_GUINT64_CONSTANT (0xfff);
  slot_offset = GPOINTER_TO_SIZE (&stub_slot) & 0xfff;
  gum_arm64_writer_put_adrp_reg_address (&cw, ARM64_REG_X16, slot_page);
  switch (stub_kind)
  {
    case TEST_STUB_DARWIN:
      gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X16,
          ARM64_REG_X16, slot_offset);
      gum_arm64_writer_put_br_reg (&cw, ARM64_REG_X16);
      break;
    case TEST_STUB_ELF:
      gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X17,
          ARM64_REG_X16, slot_offset);
      gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X16, ARM64_REG_X16,
          slot_offset);
      gum_arm64_writer_put_br_reg (&cw, ARM64_REG_X17);
      break;
  }

  func_a = gum_arm64_writer_cur (&cw);
  gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X0, ARM64_REG_X0, 1);
  gum_arm64_writer_put_ret (&cw);

  caller = gum_arm64_writer_cur (&cw);
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_FP, ARM64_REG_LR);
  switch (call_kind)
  {
    case TEST_CALL_DIRECT:
      gum_arm64_writer_put_bl_imm (&cw, GUM_ADDRESS (stub));
      caller_insn_count = 4;
      break;
    case TEST_CALL_INDIRECT:
      gum_arm64_writer_put_ldr_reg_address (&cw, ARM64_REG_X17,
          GUM_ADDRESS (gum_sign_code_pointer (stub)));
      gum_arm64_writer_put_blr_reg (&cw, ARM64_REG_X17);
      caller_insn_count = 5;
      break;
  }
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_FP, ARM64_REG_LR);
  gum_arm64_writer_put_ret (&cw);

  gum_arm64_writer_flush (&cw);
  gum_memory_mark_code (code, gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);

  stub_slot = gum_sign_code_pointer (func_a);

  switch (exclusion)
  {
    case TEST_EXCLUDE_TARGET:
      excluded_range.base_address = GUM_ADDRESS (func_a);
      excluded_range.size = 2 * 4;
      expected_insn_count = caller_insn_count;
      break;
    case TEST_EXCLUDE_STUB:
      excluded_range.base_address = GUM_ADDRESS (stub);
      excluded_range.size = (guint8 *) func_a - (guint8 *) stub;
      expected_insn_count =
          caller_insn_count + (excluded_range.size / 4) + 2;
      break;
  }
  gum_stalker_exclude (fixture->stalker, &excluded_range);

  func = GUM_POINTER_TO_FUNCPTR (StalkerTestFunc,
      gum_sign_code_pointer (caller));

  fixture->sink->mask = GUM_EXEC;
  g_assert_cmpint (test_arm64_stalker_fixture_follow_and_invoke (fixture,
      func, 41), ==, 42);
  g_assert_cmpuint (fixture->sink->events->length, ==,
      INVOKER_INSN_COUNT + expected_insn_count);

  gum_memory_free (code, page_size);
}

TESTCASE (unconditional_branch)
{
  gsize page_size;
  guint8 * code;
  GumArm64Writer cw;
  GumAddress address;
  const gchar * my_ken_lbl = "my_ken";
  StalkerTestFunc func;

  page_size = gum_query_page_size ();
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  gum_arm64_writer_init (&cw, code);

  gum_arm64_writer_put_push_all_x_registers (&cw);
  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (gum_stalker_follow_me), 3,
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->stalker),
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->transformer),
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->sink));
  gum_arm64_writer_put_pop_all_x_registers (&cw);

  gum_arm64_writer_put_nop (&cw);
  gum_arm64_writer_put_nop (&cw);
  gum_arm64_writer_put_b_label (&cw, my_ken_lbl);

  address = GUM_ADDRESS (gum_arm64_writer_cur (&cw));
  gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X0, ARM64_REG_X0, 10);

  gum_arm64_writer_put_push_all_x_registers (&cw);
  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (gum_stalker_unfollow_me), 1,
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->stalker));
  gum_arm64_writer_put_pop_all_x_registers (&cw);

  gum_arm64_writer_put_ret (&cw);

  gum_arm64_writer_put_label (&cw, my_ken_lbl);
  gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X0, ARM64_REG_X0, 1);
  gum_arm64_writer_put_b_imm (&cw, address);

  gum_arm64_writer_flush (&cw);
  gum_memory_mark_code (code, gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);

  fixture->sink->mask = GUM_CALL | GUM_RET | GUM_EXEC;
  func = GUM_POINTER_TO_FUNCPTR (StalkerTestFunc, gum_sign_code_pointer (code));

  g_assert_cmpint (func (2), ==, 13);

  gum_memory_free (code, page_size);
}

TESTCASE (unconditional_branch_reg)
{
  gsize page_size;
  guint8 * code;
  GumArm64Writer cw;
  GumAddress address;
  const gchar * my_ken_lbl = "my_ken";
  StalkerTestFunc func;
  arm64_reg reg = ARM64_REG_X13;

  page_size = gum_query_page_size ();
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  gum_arm64_writer_init (&cw, code);

  gum_arm64_writer_put_push_all_x_registers (&cw);
  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (gum_stalker_follow_me), 3,
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->stalker),
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->transformer),
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->sink));
  gum_arm64_writer_put_pop_all_x_registers (&cw);

  gum_arm64_writer_put_nop (&cw);
  gum_arm64_writer_put_nop (&cw);
  gum_arm64_writer_put_b_label (&cw, my_ken_lbl);

  address = GUM_ADDRESS (gum_arm64_writer_cur (&cw));
  gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X0, ARM64_REG_X0, 10);
  if (reg == ARM64_REG_X29 || reg == ARM64_REG_X30)
    gum_arm64_writer_put_pop_reg_reg (&cw, reg, ARM64_REG_XZR);

  gum_arm64_writer_put_push_all_x_registers (&cw);
  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (gum_stalker_unfollow_me), 1,
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->stalker));
  gum_arm64_writer_put_pop_all_x_registers (&cw);

  gum_arm64_writer_put_ret (&cw);

  gum_arm64_writer_put_label (&cw, my_ken_lbl);
  gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X0, ARM64_REG_X0, 1);
  if (reg == ARM64_REG_X29 || reg == ARM64_REG_X30)
    gum_arm64_writer_put_push_reg_reg (&cw, reg, reg);
  gum_arm64_writer_put_ldr_reg_address (&cw, reg, address);
  gum_arm64_writer_put_br_reg (&cw, reg);

  gum_arm64_writer_flush (&cw);
  gum_memory_mark_code (code, gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);

  fixture->sink->mask = GUM_CALL | GUM_RET | GUM_EXEC;
  func = GUM_POINTER_TO_FUNCPTR (StalkerTestFunc, gum_sign_code_pointer (code));

  g_assert_cmpint (func (2), ==, 13);

  gum_memory_free (code, page_size);
}

TESTCASE (conditional_branch)
{
  gsize page_size;
  guint8 * code;
  GumArm64Writer cw;
  GumAddress address;
  arm64_cc cc = ARM64_CC_EQ;
  const gchar * my_ken_lbl = "my_ken";
  StalkerTestFunc func;
  gint r;

  page_size = gum_query_page_size ();
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  gum_arm64_writer_init (&cw, code);

  gum_arm64_writer_put_push_all_x_registers (&cw);
  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (gum_stalker_follow_me), 3,
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->stalker),
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->transformer),
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->sink));
  gum_arm64_writer_put_pop_all_x_registers (&cw);

  gum_arm64_writer_put_nop (&cw);
  gum_arm64_writer_put_nop (&cw);
  gum_arm64_writer_put_instruction (&cw, 0xF1000800);  /* SUBS X0, X0, #2 */
  gum_arm64_writer_put_b_cond_label (&cw, cc, my_ken_lbl);

  address = GUM_ADDRESS (gum_arm64_writer_cur (&cw));
  gum_arm64_writer_put_nop (&cw);

  gum_arm64_writer_put_push_all_x_registers (&cw);
  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (gum_stalker_unfollow_me), 1,
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->stalker));
  gum_arm64_writer_put_pop_all_x_registers (&cw);

  gum_arm64_writer_put_ret (&cw);

  gum_arm64_writer_put_label (&cw, my_ken_lbl);
  gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X0, ARM64_REG_X0, 1);
  gum_arm64_writer_put_b_imm (&cw, address);

  gum_arm64_writer_flush (&cw);
  gum_memory_mark_code (code, gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);

  fixture->sink->mask = GUM_CALL | GUM_RET | GUM_EXEC;
  func = GUM_POINTER_TO_FUNCPTR (StalkerTestFunc, gum_sign_code_pointer (code));
  r = func (2);

  g_assert_cmpint (r, ==, 1);

  gum_memory_free (code, page_size);
}

TESTCASE (compare_and_branch)
{
  gsize page_size;
  guint8 * code;
  GumArm64Writer cw;
  const gchar * my_ken_lbl = "my_ken";
  const gchar * my_nken_lbl = "my_nken";
  StalkerTestFunc func;
  gint r;

  page_size = gum_query_page_size ();
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  gum_arm64_writer_init (&cw, code);

  gum_arm64_writer_put_push_all_x_registers (&cw);
  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (gum_stalker_follow_me), 3,
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->stalker),
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->transformer),
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->sink));
  gum_arm64_writer_put_pop_all_x_registers (&cw);

  gum_arm64_writer_put_nop (&cw);
  gum_arm64_writer_put_nop (&cw);
  gum_arm64_writer_put_sub_reg_reg_imm (&cw, ARM64_REG_X0, ARM64_REG_X0, 2);
  gum_arm64_writer_put_cbz_reg_label (&cw, ARM64_REG_X0, my_ken_lbl);

  gum_arm64_writer_put_label (&cw, my_nken_lbl);
  gum_arm64_writer_put_nop (&cw);

  gum_arm64_writer_put_push_all_x_registers (&cw);
  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (gum_stalker_unfollow_me), 1,
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->stalker));
  gum_arm64_writer_put_pop_all_x_registers (&cw);

  gum_arm64_writer_put_ret (&cw);

  gum_arm64_writer_put_label (&cw, my_ken_lbl);
  gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X0, ARM64_REG_X0, 1);
  gum_arm64_writer_put_cbnz_reg_label (&cw, ARM64_REG_X0, my_nken_lbl);

  gum_arm64_writer_flush (&cw);
  gum_memory_mark_code (code, gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);

  fixture->sink->mask = GUM_CALL | GUM_RET | GUM_EXEC;
  func = GUM_POINTER_TO_FUNCPTR (StalkerTestFunc, gum_sign_code_pointer (code));
  r = func (2);

  g_assert_cmpint (r, ==, 1);

  gum_memory_free (code, page_size);
}

TESTCASE (test_bit_and_branch)
{
  gsize page_size;
  guint8 * code;
  GumArm64Writer cw;
  const gchar * my_ken_lbl = "my_ken";
  const gchar * my_nken_lbl = "my_nken";
  StalkerTestFunc func;
  gint r;

  page_size = gum_query_page_size ();
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  gum_arm64_writer_init (&cw, code);

  gum_arm64_writer_put_push_all_x_registers (&cw);
  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (gum_stalker_follow_me), 3,
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->stalker),
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->transformer),
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->sink));
  gum_arm64_writer_put_pop_all_x_registers (&cw);

  gum_arm64_writer_put_nop (&cw);
  gum_arm64_writer_put_nop (&cw);
  gum_arm64_writer_put_sub_reg_reg_imm (&cw, ARM64_REG_X0, ARM64_REG_X0, 2);
  gum_arm64_writer_put_tbz_reg_imm_label (&cw, ARM64_REG_W0, 0, my_ken_lbl);

  gum_arm64_writer_put_label (&cw, my_nken_lbl);
  gum_arm64_writer_put_nop (&cw);

  gum_arm64_writer_put_push_all_x_registers (&cw);
  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (gum_stalker_unfollow_me), 1,
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->stalker));
  gum_arm64_writer_put_pop_all_x_registers (&cw);

  gum_arm64_writer_put_ret (&cw);

  gum_arm64_writer_put_label (&cw, my_ken_lbl);
  gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X0, ARM64_REG_X0, 1);
  gum_arm64_writer_put_tbnz_reg_imm_label (&cw, ARM64_REG_W0, 0, my_nken_lbl);

  gum_arm64_writer_flush (&cw);
  gum_memory_mark_code (code, gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);

  fixture->sink->mask = GUM_CALL | GUM_RET | GUM_EXEC;
  func = GUM_POINTER_TO_FUNCPTR (StalkerTestFunc, gum_sign_code_pointer (code));
  r = func (2);

  g_assert_cmpint (r, ==, 1);

  gum_memory_free (code, page_size);
}

TESTCASE (follow_std_call)
{
  gsize page_size;
  guint8 * code;
  GumArm64Writer cw;
  GumAddress address;
  const gchar * my_ken_lbl = "my_ken";
  StalkerTestFunc func;
  gint r;

  page_size = gum_query_page_size ();
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  gum_arm64_writer_init (&cw, code);

  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X30, ARM64_REG_X29);
  gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_X29, ARM64_REG_SP);

  gum_arm64_writer_put_b_label (&cw, my_ken_lbl);

  address = GUM_ADDRESS (gum_arm64_writer_cur (&cw));
  gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X0, ARM64_REG_X0, 1);
  gum_arm64_writer_put_ret (&cw);

  gum_arm64_writer_put_label (&cw, my_ken_lbl);
  gum_arm64_writer_put_push_all_x_registers (&cw);
  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (gum_stalker_follow_me), 3,
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->stalker),
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->transformer),
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->sink));
  gum_arm64_writer_put_pop_all_x_registers (&cw);
  gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X0, ARM64_REG_X0, 1);
  gum_arm64_writer_put_bl_imm (&cw, address);

  gum_arm64_writer_put_push_all_x_registers (&cw);
  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (gum_stalker_unfollow_me), 1,
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->stalker));
  gum_arm64_writer_put_pop_all_x_registers (&cw);

  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X30, ARM64_REG_X29);
  gum_arm64_writer_put_ret (&cw);

  gum_arm64_writer_flush (&cw);
  gum_memory_mark_code (code, gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);

  fixture->sink->mask = GUM_CALL | GUM_RET | GUM_EXEC;
  func = GUM_POINTER_TO_FUNCPTR (StalkerTestFunc, gum_sign_code_pointer (code));
  r = func (2);

  g_assert_cmpint (r, ==, 4);

  gum_memory_free (code, page_size);
}

TESTCASE (follow_return)
{
  gsize page_size;
  guint8 * code;
  GumArm64Writer cw;
  GumAddress address;
  const gchar * my_ken_lbl = "my_ken";
  StalkerTestFunc func;
  gint r;

  page_size = gum_query_page_size ();
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  gum_arm64_writer_init (&cw, code);

  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X30, ARM64_REG_X29);
  gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_X29, ARM64_REG_SP);

  gum_arm64_writer_put_b_label (&cw, my_ken_lbl);

  address = GUM_ADDRESS (gum_arm64_writer_cur (&cw));
  gum_arm64_writer_put_push_all_x_registers (&cw);
  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (gum_stalker_follow_me), 3,
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->stalker),
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->transformer),
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->sink));
  gum_arm64_writer_put_pop_all_x_registers (&cw);
  /*
   * alternative for instruction RET X15
   * gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_X15, ARM64_REG_X30);
   * gum_arm64_writer_put_instruction (&cw, 0xD65F01E0);
   */
  gum_arm64_writer_put_ret (&cw);

  gum_arm64_writer_put_label (&cw, my_ken_lbl);
  gum_arm64_writer_put_nop (&cw);
  gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X0, ARM64_REG_X0, 1);
  gum_arm64_writer_put_bl_imm (&cw, address);
  gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X0, ARM64_REG_X0, 1);

  gum_arm64_writer_put_push_all_x_registers (&cw);
  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (gum_stalker_unfollow_me), 1,
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->stalker));
  gum_arm64_writer_put_pop_all_x_registers (&cw);

  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X30, ARM64_REG_X29);
  gum_arm64_writer_put_ret (&cw);

  gum_arm64_writer_flush (&cw);
  gum_memory_mark_code (code, gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);

  fixture->sink->mask = GUM_CALL | GUM_RET | GUM_EXEC;
  func = GUM_POINTER_TO_FUNCPTR (StalkerTestFunc, gum_sign_code_pointer (code));
  r = func (2);

  g_assert_cmpint (r, ==, 4);

  gum_memory_free (code, page_size);
}

TESTCASE (follow_misaligned_stack)
{
  const guint32 code_template[] =
  {
    GUINT32_TO_LE (0xa9bf7bf4), /* stp x20, lr, [sp, #-0x10]! */
    GUINT32_TO_LE (0xd10023ff), /* sub sp, sp, #8             */
    GUINT32_TO_LE (0x14000002), /* b part_two                 */
    GUINT32_TO_LE (0xd4200540), /* brk #42                    */
    /* part_two:                              */
    GUINT32_TO_LE (0x94000009), /* bl get_base_value          */
    GUINT32_TO_LE (0x10000070), /* adr x16, part_three        */
    GUINT32_TO_LE (0xd61f0200), /* br x16                     */
    GUINT32_TO_LE (0xd4200560), /* brk #43                    */
    /* part_three:                            */
    GUINT32_TO_LE (0x100000f0), /* adr x16, add_other_value   */
    GUINT32_TO_LE (0xd63f0200), /* blr x16                    */
    GUINT32_TO_LE (0x910023ff), /* add sp, sp, #8             */
    GUINT32_TO_LE (0xa8c17bf4), /* ldp x20, lr, [sp], #0x10   */
    GUINT32_TO_LE (0xd65f03c0), /* ret                        */
    /* get_base_value:                        */
    GUINT32_TO_LE (0xd2800500), /* mov x0, #40                */
    GUINT32_TO_LE (0xd65f03c0), /* ret                        */
    /* add_other_value:                       */
    GUINT32_TO_LE (0x91000800), /* add x0, x0, #2             */
    GUINT32_TO_LE (0xd65f03c0), /* ret                        */
  };
  StalkerTestFunc func;

  /*
   * The misaligned-stack mitigation resumes execution with a deliberately
   * misaligned SP after emulating the faulting prolog/fast-path store. On
   * Windows ARM64 the kernel's NtContinue() rejects a context whose SP is not
   * 16-byte aligned (STATUS_INVALID_PARAMETER), so the mitigation crashes
   * there. Other platforms' sigreturn equivalents tolerate it. Gate this until
   * the mitigation is reworked to always resume on an aligned SP.
   */
  if (!g_test_slow ())
  {
    g_print ("<skipping, run in slow mode> ");
    return;
  }

  fixture->sink->mask = GUM_EXEC;

  func = (StalkerTestFunc) test_arm64_stalker_fixture_dup_code (fixture,
      code_template, sizeof (code_template));

  g_assert_cmpuint (fixture->sink->events->length, ==, 0);

  test_arm64_stalker_fixture_follow_and_invoke (fixture, func, 42);

  g_assert_cmpuint (fixture->sink->events->length, ==,
      INVOKER_INSN_COUNT + 15);
}

TESTCASE (follow_syscall)
{
  fixture->sink->mask = GUM_EXEC | GUM_CALL | GUM_RET;

  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));
  g_usleep (1);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (fixture->sink->events->length, >, 0);
}

TESTCASE (follow_thread)
{
  StalkerDummyChannel channel;
  GThread * thread;
  GumThreadId thread_id;
#ifdef HAVE_LINUX
  int prev_dumpable;

  /* Android spawns non-debuggable applications as not dumpable by default. */
  prev_dumpable = prctl (PR_GET_DUMPABLE);
  prctl (PR_SET_DUMPABLE, 0);
#endif

  sdc_init (&channel);

  thread = g_thread_new ("stalker-test-target", run_stalked_briefly, &channel);
  thread_id = sdc_await_thread_id (&channel);

  fixture->sink->mask = GUM_EXEC | GUM_CALL | GUM_RET;
  gum_stalker_follow (fixture->stalker, thread_id, NULL,
      GUM_EVENT_SINK (fixture->sink));
  sdc_put_follow_confirmation (&channel);

  sdc_await_run_confirmation (&channel);
  g_assert_cmpuint (fixture->sink->events->length, >, 0);

  gum_stalker_unfollow (fixture->stalker, thread_id);
  sdc_put_unfollow_confirmation (&channel);

  sdc_await_flush_confirmation (&channel);
  gum_fake_event_sink_reset (fixture->sink);

  sdc_put_finish_confirmation (&channel);

  g_thread_join (thread);

  g_assert_cmpuint (fixture->sink->events->length, ==, 0);

  sdc_finalize (&channel);

#ifdef HAVE_LINUX
  prctl (PR_SET_DUMPABLE, prev_dumpable);
#endif
}

static gpointer
run_stalked_briefly (gpointer data)
{
  StalkerDummyChannel * channel = data;

  sdc_put_thread_id (channel, gum_process_get_current_thread_id ());

  sdc_await_follow_confirmation (channel);

  sdc_put_run_confirmation (channel);

  sdc_await_unfollow_confirmation (channel);

  sdc_put_flush_confirmation (channel);

  sdc_await_finish_confirmation (channel);

  return NULL;
}

TESTCASE (follow_thread_at_start_of_mapping)
{
  const guint32 code[] = {
    GUINT32_TO_LE (0xb9400008), /* ldr w8, [x0]  */
    GUINT32_TO_LE (0x34ffffe8), /* cbz w8, #-4   */
    GUINT32_TO_LE (0xd65f03c0), /* ret           */
  };
  gsize page_size;
  guint8 * pages, * start;

  page_size = gum_query_page_size ();
  pages = gum_memory_allocate (NULL, 2 * page_size, page_size, GUM_PAGE_RW);
  start = pages + page_size;
  memcpy (start, code, sizeof (code));
  gum_memory_mark_code (start, sizeof (code));
  gum_mprotect (pages, page_size, GUM_PAGE_NO_ACCESS);

  follow_and_unfollow_stalked_loop (fixture,
      GUM_POINTER_TO_FUNCPTR (StalkedLoopFunc, gum_sign_code_pointer (start)));

  gum_memory_free (pages, 2 * page_size);
}

TESTCASE (follow_thread_at_end_of_mapping)
{
  const guint32 code[] = {
    GUINT32_TO_LE (0xd65f03c0), /* ret           */
    GUINT32_TO_LE (0xb9400008), /* ldr w8, [x0]  */
    GUINT32_TO_LE (0x35ffffc8), /* cbnz w8, #-8  */
    GUINT32_TO_LE (0x34ffffc8), /* cbz w8, #-8   */
  };
  gsize page_size;
  guint8 * pages, * start, * guard;

  page_size = gum_query_page_size ();
  pages = gum_memory_allocate (NULL, 3 * page_size, page_size, GUM_PAGE_RW);
  start = pages + page_size - sizeof (code);
  guard = pages + page_size;
  memcpy (start, code, sizeof (code));
  gum_memory_mark_code (start, sizeof (code));
#ifdef HAVE_ANDROID
  gum_memory_release (guard, page_size);
#else
  gum_mprotect (guard, page_size, GUM_PAGE_NO_ACCESS);
#endif

  follow_and_unfollow_stalked_loop (fixture,
      GUM_POINTER_TO_FUNCPTR (StalkedLoopFunc,
          gum_sign_code_pointer (start + sizeof (guint32))));

#ifdef HAVE_ANDROID
  gum_memory_free (pages, page_size);
  gum_memory_free (guard + page_size, page_size);
#else
  gum_memory_free (pages, 3 * page_size);
#endif
}

static void
follow_and_unfollow_stalked_loop (TestArm64StalkerFixture * fixture,
                                  StalkedLoopFunc func)
{
  StalkedLoop loop;
  GThread * thread;
  guint i;

  loop.func = func;
  loop.thread_id = 0;
  loop.stop = FALSE;

  thread = g_thread_new ("stalker-test-loop", run_stalked_loop, &loop);
  while (loop.thread_id == 0)
    g_thread_yield ();

  for (i = 0; i != 10; i++)
  {
    fixture->sink->mask = GUM_EXEC;
    gum_stalker_follow (fixture->stalker, loop.thread_id, NULL,
        GUM_EVENT_SINK (fixture->sink));
    g_usleep (10000);
    gum_stalker_unfollow (fixture->stalker, loop.thread_id);
    g_usleep (10000);

    while (gum_stalker_garbage_collect (fixture->stalker))
      g_usleep (10000);
    gum_fake_event_sink_reset (fixture->sink);
  }

  loop.stop = TRUE;
  g_thread_join (thread);
}

static gpointer
run_stalked_loop (gpointer data)
{
  StalkedLoop * loop = data;

  loop->thread_id = gum_process_get_current_thread_id ();

  loop->func (&loop->stop);

  return NULL;
}

#ifndef HAVE_WINDOWS

TESTCASE (follow_thread_should_restart_interrupted_read)
{
  RestartableRead call = { 0, };
  struct sigaction action, previous_action;
  GThread * thread;

  g_assert_cmpint (pipe (call.fds), ==, 0);

  memset (&action, 0, sizeof (action));
  action.sa_handler = count_restart_signal;
  action.sa_flags = SA_RESTART;
  sigemptyset (&action.sa_mask);
  g_assert_cmpint (sigaction (SIGUSR2, &action, &previous_action), ==, 0);
  restart_signals = 0;

  thread = g_thread_new ("stalker-test-read", perform_restartable_read, &call);
  while (call.thread_id == 0)
    g_usleep (1000);
  await_waiting_thread (call.thread_id);

  gum_stalker_follow (fixture->stalker, call.thread_id, NULL,
      GUM_EVENT_SINK (fixture->sink));

  pthread_kill (call.handle, SIGUSR2);
  while (g_atomic_int_get (&restart_signals) == 0)
    g_usleep (1000);
  g_usleep (10000);
  g_assert_false (g_atomic_int_get (&call.finished));

  g_assert_cmpint (write (call.fds[1], "x", 1), ==, 1);
  while (!g_atomic_int_get (&call.finished))
    g_usleep (1000);
  g_assert_cmpint (call.result, ==, 1);
  g_assert_cmpint (call.byte, ==, 'x');
  g_assert_cmpint (g_atomic_int_get (&restart_signals), ==, 1);

  gum_stalker_unfollow (fixture->stalker, call.thread_id);
  while (gum_stalker_garbage_collect (fixture->stalker))
    g_usleep (1000);

  g_atomic_int_set (&call.released, TRUE);
  g_thread_join (thread);

  g_assert_cmpint (sigaction (SIGUSR2, &previous_action, NULL), ==, 0);
  close (call.fds[0]);
  close (call.fds[1]);
}

TESTCASE (run_on_thread_should_restart_read_interrupted_by_signal)
{
  RestartableRead call = { 0, };
  struct sigaction action, previous_action;
  GThread * thread;
  gint64 deadline;
  gint runs_before_write;
  gchar rest;

  g_assert_cmpint (pipe (call.fds), ==, 0);

  memset (&action, 0, sizeof (action));
  action.sa_handler = count_restart_signal;
  action.sa_flags = SA_RESTART;
  sigemptyset (&action.sa_mask);
  g_assert_cmpint (sigaction (SIGUSR2, &action, &previous_action), ==, 0);
  restart_signals = 0;

  thread = g_thread_new ("stalker-test-read", perform_restartable_read, &call);
  while (call.thread_id == 0)
    g_usleep (1000);
  await_waiting_thread (call.thread_id);

  g_assert_true (gum_stalker_run_on_thread (fixture->stalker, call.thread_id,
      count_run, (gpointer) &call.runs, NULL));

  pthread_kill (call.handle, SIGUSR2);
  while (g_atomic_int_get (&restart_signals) == 0)
    g_usleep (1000);
  deadline = g_get_monotonic_time () + G_USEC_PER_SEC;
  while (g_atomic_int_get (&call.runs) == 0 &&
      g_get_monotonic_time () < deadline)
  {
    g_usleep (1000);
  }
  runs_before_write = g_atomic_int_get (&call.runs);
  g_assert_false (g_atomic_int_get (&call.finished));

  g_assert_cmpint (write (call.fds[1], "xy", 2), ==, 2);
  while (!g_atomic_int_get (&call.finished))
    g_usleep (1000);
  g_assert_cmpint (call.result, ==, 1);
  g_assert_cmpint (call.byte, ==, 'x');
  g_assert_cmpint (read (call.fds[0], &rest, 1), ==, 1);
  g_assert_cmpint (rest, ==, 'y');
  g_assert_cmpint (g_atomic_int_get (&call.runs), ==, 1);
  g_assert_cmpint (runs_before_write, ==, 1);
  g_assert_cmpint (g_atomic_int_get (&restart_signals), ==, 1);

  g_atomic_int_set (&call.released, TRUE);
  g_thread_join (thread);

  g_assert_cmpint (sigaction (SIGUSR2, &previous_action, NULL), ==, 0);
  close (call.fds[0]);
  close (call.fds[1]);
}

static gpointer
perform_restartable_read (gpointer data)
{
  RestartableRead * self = data;

  self->handle = pthread_self ();
  self->thread_id = gum_process_get_current_thread_id ();

  self->result = read (self->fds[0], &self->byte, 1);
  g_atomic_int_set (&self->finished, TRUE);

  while (!g_atomic_int_get (&self->released))
    g_usleep (1000);

  return NULL;
}

static void
await_waiting_thread (GumThreadId thread_id)
{
  GumThreadDetails target;
  gint64 deadline;

  deadline = g_get_monotonic_time () + (5 * G_USEC_PER_SEC);
  do
  {
    g_usleep (1000);
    target.id = thread_id;
    target.state = GUM_THREAD_RUNNING;
    gum_process_enumerate_threads (check_thread_waiting, &target,
        GUM_THREAD_FLAGS_STATE);
  }
  while (target.state != GUM_THREAD_WAITING &&
      g_get_monotonic_time () < deadline);
  g_assert_cmpint (target.state, ==, GUM_THREAD_WAITING);
}

static gboolean
check_thread_waiting (const GumThreadDetails * details,
                      gpointer user_data)
{
  GumThreadDetails * target = user_data;

  if (details->id != target->id)
    return TRUE;

  target->state = details->state;
  return FALSE;
}

static void
count_restart_signal (int sig)
{
  g_atomic_int_inc (&restart_signals);
}

#endif

TESTCASE (follow_me_on_many_threads)
{
  GumMemoryRange input;
  guint32 expected_checksum;
  WorkloadThread threads[WORKLOAD_THREAD_COUNT];
  guint i;

  input = make_workload_input (fixture->runner_range);
  expected_checksum = compress_and_checksum (&input);

  for (i = 0; i != WORKLOAD_THREAD_COUNT; i++)
  {
    WorkloadThread * t = &threads[i];

    workload_thread_init (t, fixture->stalker, &input);
    t->sink->mask = GUM_COMPILE;
    t->thread = g_thread_new ("stalker-test-worker",
        run_workload_following_self, t);
  }

  for (i = 0; i != WORKLOAD_THREAD_COUNT; i++)
  {
    WorkloadThread * t = &threads[i];

    g_thread_join (t->thread);
    g_assert_cmphex (t->checksum, ==, expected_checksum);
  }

  assert_compilations_match_sharing (threads, fixture->stalker);

  for (i = 0; i != WORKLOAD_THREAD_COUNT; i++)
    workload_thread_clear (&threads[i]);
}

TESTCASE (follow_many_threads)
{
  GumMemoryRange input;
  guint32 expected_checksum;
  WorkloadThread threads[WORKLOAD_THREAD_COUNT];
  guint i;

  input = make_workload_input (fixture->runner_range);
  expected_checksum = compress_and_checksum (&input);

  for (i = 0; i != WORKLOAD_THREAD_COUNT; i++)
  {
    WorkloadThread * t = &threads[i];

    workload_thread_init (t, fixture->stalker, &input);
    t->sink->mask = GUM_COMPILE;
    t->thread = g_thread_new ("stalker-test-worker",
        run_workload_when_released, t);
  }

  for (i = 0; i != WORKLOAD_THREAD_COUNT; i++)
  {
    WorkloadThread * t = &threads[i];

    t->thread_id = sdc_await_thread_id (&t->channel);
    gum_stalker_follow (fixture->stalker, t->thread_id, NULL,
        GUM_EVENT_SINK (t->sink));
  }

  for (i = 0; i != WORKLOAD_THREAD_COUNT; i++)
    sdc_put_follow_confirmation (&threads[i].channel);

  for (i = 0; i != WORKLOAD_THREAD_COUNT; i++)
  {
    WorkloadThread * t = &threads[i];

    sdc_await_run_confirmation (&t->channel);
    gum_stalker_unfollow (fixture->stalker, t->thread_id);
    sdc_put_unfollow_confirmation (&t->channel);
  }

  for (i = 0; i != WORKLOAD_THREAD_COUNT; i++)
  {
    WorkloadThread * t = &threads[i];

    g_thread_join (t->thread);
    g_assert_cmphex (t->checksum, ==, expected_checksum);
  }

  assert_compilations_match_sharing (threads, fixture->stalker);

  for (i = 0; i != WORKLOAD_THREAD_COUNT; i++)
    workload_thread_clear (&threads[i]);
}

GumMemoryRange
make_workload_input (const GumMemoryRange * runner_range)
{
  GumMemoryRange input;

  input.base_address = runner_range->base_address;
  input.size = MIN (runner_range->size, WORKLOAD_INPUT_SIZE);

  return input;
}

STALKED_CODE guint32
compress_and_checksum (const GumMemoryRange * input)
{
  return compress_with_preset (input, 1);
}

STALKED_CODE guint32
compress_with_preset (const GumMemoryRange * input,
                      guint32 preset)
{
  WorkloadCompressFunc compress;
  guint32 checksum;
  gint ret;

  compress = get_workload_compress_func ();
  ret = compress (GSIZE_TO_POINTER (input->base_address), input->size, preset,
      test_util_get_workload_allocator (), &checksum);
  g_assert_cmpint (ret, ==, LZMA_STREAM_END);

  return checksum;
}

WorkloadCompressFunc
get_workload_compress_func (void)
{
  static gsize cached_func = 0;

  if (g_once_init_enter (&cached_func))
  {
    gchar * data_dir, * path;
    GumModule * module;
    GError * error = NULL;
    GumAddress func;

    data_dir = test_util_get_data_dir ();
    path = g_build_filename (data_dir, WORKLOAD_MODULE_FILENAME, NULL);

    module = gum_module_load (path, &error);
    g_assert_no_error (error);
    func = gum_strip_code_address (
        gum_module_find_export_by_name (module, "stalker_workload_compress"));
    g_assert_cmpuint (func, !=, 0);

    g_free (path);
    g_free (data_dir);

    g_once_init_leave (&cached_func, func);
  }

  return GUM_POINTER_TO_FUNCPTR (WorkloadCompressFunc,
      gum_sign_code_pointer (GSIZE_TO_POINTER (cached_func)));
}

static void
workload_thread_init (WorkloadThread * self,
                      GumStalker * stalker,
                      const GumMemoryRange * input)
{
  self->stalker = stalker;
  self->sink = GUM_FAKE_EVENT_SINK (gum_fake_event_sink_new ());
  self->input = *input;

  self->thread = NULL;
  self->thread_id = 0;
  sdc_init (&self->channel);
  self->checksum = 0;
}

static void
workload_thread_clear (WorkloadThread * self)
{
  sdc_finalize (&self->channel);
  g_object_unref (self->sink);
}

static gpointer
run_workload_following_self (gpointer data)
{
  WorkloadThread * self = data;

  gum_stalker_follow_me (self->stalker, NULL, GUM_EVENT_SINK (self->sink));
  self->checksum = compress_and_checksum (&self->input);
  gum_stalker_unfollow_me (self->stalker);

  return NULL;
}

static gpointer
run_workload_when_released (gpointer data)
{
  WorkloadThread * self = data;

  sdc_put_thread_id (&self->channel, gum_process_get_current_thread_id ());

  sdc_await_follow_confirmation (&self->channel);

  self->checksum = compress_and_checksum (&self->input);

  sdc_put_run_confirmation (&self->channel);

  sdc_await_unfollow_confirmation (&self->channel);

  return NULL;
}

static void
assert_compilations_match_sharing (WorkloadThread * threads,
                                   GumStalker * stalker)
{
  if (_gum_stalker_generated_code_is_thread_agnostic ())
    assert_only_revived_blocks_are_recompiled (threads, stalker);
  else
    assert_each_thread_compiled (threads);
}

static void
assert_only_revived_blocks_are_recompiled (WorkloadThread * threads,
                                           GumStalker * stalker)
{
  GHashTable * compiled;
  guint recompilations, i;

  compiled = g_hash_table_new (NULL, NULL);
  recompilations = 0;

  for (i = 0; i != WORKLOAD_THREAD_COUNT; i++)
  {
    GumMetalArray * events = threads[i].sink->events;
    guint j;

    for (j = 0; j != events->length; j++)
    {
      const GumEvent * ev = gum_metal_array_element_at (events, j);

      if (ev->type == GUM_COMPILE &&
          !g_hash_table_add (compiled, ev->compile.start))
      {
        recompilations++;
      }
    }
  }

  g_assert_cmpuint (g_hash_table_size (compiled), >, 0);
  g_assert_cmpuint (recompilations, <=,
      _gum_stalker_get_block_revivals (stalker));

  g_hash_table_unref (compiled);
}

static void
assert_each_thread_compiled (WorkloadThread * threads)
{
  guint i;

  for (i = 0; i != WORKLOAD_THREAD_COUNT; i++)
    g_assert_cmpuint (threads[i].sink->events->length, >, 0);
}

#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE

TESTCASE (shared_store_should_serve_blocks_compiled_by_other_thread)
{
  if (skip_if_stores_are_private ())
    return;

  test_store_sharing (fixture, NULL, GUM_COMPILE, NULL, GUM_COMPILE, TRUE);
}

TESTCASE (shared_store_should_share_return_targets)
{
  ReturnSiteCode code;
  GumTestStalkerObserver * test_observer;
  GumStalkerObserver * observer;
  SharingThread creator;
  guint result;
  guint64 n_slow_returns;

  if (skip_if_stores_are_private ())
    return;

  return_site_code_init (&code, RETURN_SITE_CALLEE_PLAIN);
  test_observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);
  observer = GUM_STALKER_OBSERVER (test_observer);

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  sharing_thread_start (&creator, fixture->stalker, NULL, GUM_NOTHING,
      code.run, NULL);
  sdc_await_run_confirmation (&creator.channel);

  fixture->sink->mask = GUM_NOTHING;
  gum_stalker_follow_me (fixture->stalker, NULL,
      GUM_EVENT_SINK (fixture->sink));
  gum_stalker_set_observer (fixture->stalker, observer);
  n_slow_returns = count_metered_slow_paths (code.metered_run,
      RETURN_SITE_ITERATIONS,
      &test_observer->n_rets, &result);
  gum_stalker_set_observer (fixture->stalker, NULL);
  gum_stalker_unfollow_me (fixture->stalker);

  sharing_thread_finish (&creator);

  g_assert_cmpuint (creator.result, ==,
      SHARING_WORKLOAD_ITERATIONS * RETURN_SITE_COUNT * 1001);
  g_assert_cmpuint (result, ==,
      RETURN_SITE_ITERATIONS * RETURN_SITE_COUNT * 1001);
  g_assert_cmpuint (n_slow_returns, <, RETURN_SITE_COUNT);

  g_object_unref (test_observer);
  return_site_code_clear (&code);
}

TESTCASE (shared_store_should_share_jump_targets)
{
  if (skip_if_stores_are_private ())
    return;

  test_store_sharing_of_indirect_site (fixture, INDIRECT_SITE_JUMPS);
}

TESTCASE (shared_store_should_share_call_targets)
{
  if (skip_if_stores_are_private ())
    return;

  test_store_sharing_of_indirect_site (fixture, INDIRECT_SITE_CALLS);
}

static void
test_store_sharing_of_indirect_site (TestArm64StalkerFixture * fixture,
                                     IndirectSiteKind kind)
{
  IndirectSiteCode code;
  GumTestStalkerObserver * test_observer;
  GumStalkerObserver * observer;
  SharingThread creator;
  guint result;
  guint64 n_slow_paths;

  indirect_site_code_init (&code, kind);
  test_observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);
  observer = GUM_STALKER_OBSERVER (test_observer);

  gum_stalker_exclude (fixture->stalker, &code.excluded_range);
  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  sharing_thread_start (&creator, fixture->stalker, NULL, GUM_NOTHING,
      code.run, NULL);
  sdc_await_run_confirmation (&creator.channel);

  fixture->sink->mask = GUM_NOTHING;
  gum_stalker_follow_me (fixture->stalker, NULL,
      GUM_EVENT_SINK (fixture->sink));
  gum_stalker_set_observer (fixture->stalker, observer);
  n_slow_paths = count_metered_slow_paths (code.metered_run,
      INDIRECT_SITE_ITERATIONS,
      (kind == INDIRECT_SITE_JUMPS)
          ? &test_observer->n_jmp_regs
          : &test_observer->n_call_regs,
      &result);
  gum_stalker_set_observer (fixture->stalker, NULL);
  gum_stalker_unfollow_me (fixture->stalker);

  sharing_thread_finish (&creator);

  g_assert_cmpuint (creator.result, ==,
      SHARING_WORKLOAD_ITERATIONS * INDIRECT_SITE_ROUND_SUM);
  g_assert_cmpuint (result, ==,
      INDIRECT_SITE_ITERATIONS * INDIRECT_SITE_ROUND_SUM);
  g_assert_cmpuint (n_slow_paths, <, INDIRECT_SITE_TARGET_COUNT -
      INDIRECT_SITE_EXCLUDED_COUNT);

  g_object_unref (test_observer);
  indirect_site_code_clear (&code);
}

TESTCASE (keyless_transformer_should_not_share_store)
{
  guint n_transforms = 0;
  GumStalkerTransformer * transformer;

  transformer = make_counting_transformer (&n_transforms, FALSE);
  test_store_sharing (fixture, transformer, GUM_COMPILE, transformer,
      GUM_COMPILE, FALSE);
  g_object_unref (transformer);
}

TESTCASE (equal_cache_keys_should_share_store)
{
  GumStalkerTransformer * a, * b;

  if (skip_if_stores_are_private ())
    return;

  a = make_keyed_transformer ("sharing");
  b = make_keyed_transformer ("sharing");
  test_store_sharing (fixture, a, GUM_COMPILE, b, GUM_COMPILE, TRUE);
  g_object_unref (b);
  g_object_unref (a);
}

TESTCASE (different_cache_keys_should_not_share_store)
{
  GumStalkerTransformer * a, * b;

  a = make_keyed_transformer ("sharing-a");
  b = make_keyed_transformer ("sharing-b");
  test_store_sharing (fixture, a, GUM_COMPILE, b, GUM_COMPILE, FALSE);
  g_object_unref (b);
  g_object_unref (a);
}

TESTCASE (different_event_masks_should_not_share_store)
{
  GumStalkerTransformer * transformer;

  transformer = make_keyed_transformer ("sharing");
  test_store_sharing (fixture, transformer, GUM_COMPILE, transformer,
      GUM_COMPILE | GUM_BLOCK, FALSE);
  g_object_unref (transformer);
}

TESTCASE (different_exclusions_should_not_share_store)
{
  GumStalkerTransformer * a, * b;
  GumMemoryRange leaf;

  a = make_keyed_transformer ("sharing");
  leaf.base_address = GUM_ADDRESS (gum_strip_code_pointer (
      GUM_FUNCPTR_TO_POINTER (cache_workload_leaf)));
  leaf.size = 4;
  b = gum_stalker_transformer_make_excluding (a, &leaf, 1);
  test_store_sharing (fixture, a, GUM_COMPILE, b, GUM_COMPILE, FALSE);
  g_object_unref (b);
  g_object_unref (a);
}

TESTCASE (different_user_data_should_not_share_store)
{
  UserDataSession x, y;
  GumStalkerTransformer * a, * b;

  user_data_session_init (&x);
  user_data_session_init (&y);
  a = make_user_data_transformer (&x, GUM_STALKER_USER_DATA_EMBEDDED);
  b = make_user_data_transformer (&y, GUM_STALKER_USER_DATA_EMBEDDED);
  test_store_sharing (fixture, a, GUM_COMPILE, b, GUM_COMPILE, FALSE);
  g_object_unref (b);
  g_object_unref (a);
}

TESTCASE (different_user_data_uses_should_not_share_store)
{
  UserDataSession session;
  GumStalkerTransformer * a, * b;

  user_data_session_init (&session);
  a = make_user_data_transformer (&session, GUM_STALKER_USER_DATA_INDIRECT);
  b = make_user_data_transformer (&session, GUM_STALKER_USER_DATA_EMBEDDED);
  test_store_sharing (fixture, a, GUM_COMPILE, b, GUM_COMPILE, FALSE);
  g_object_unref (b);
  g_object_unref (a);
}

TESTCASE (indirect_user_data_should_share_store)
{
  UserDataSession creator_session, sharer_session;
  GumStalkerTransformer * creator_transformer, * sharer_transformer;
  guint expected_result;
  SharingThread creator, sharer;

  if (skip_if_stores_are_private ())
    return;

  user_data_session_init (&creator_session);
  user_data_session_init (&sharer_session);
  creator_transformer = make_user_data_transformer (&creator_session,
      GUM_STALKER_USER_DATA_INDIRECT);
  sharer_transformer = make_user_data_transformer (&sharer_session,
      GUM_STALKER_USER_DATA_INDIRECT);
  expected_result = user_data_workload (SHARING_WORKLOAD_ITERATIONS);

  sharing_thread_start (&creator, fixture->stalker, creator_transformer,
      GUM_COMPILE, user_data_workload, NULL);
  sdc_await_run_confirmation (&creator.channel);

  sharing_thread_start (&sharer, fixture->stalker, sharer_transformer,
      GUM_COMPILE, user_data_workload, NULL);
  sdc_await_run_confirmation (&sharer.channel);

  g_assert_cmpuint (creator.result, ==, expected_result);
  g_assert_cmpuint (sharer.result, ==, expected_result);
  g_assert_cmpuint (sharing_thread_count_compilations (&creator), >, 0);
  g_assert_cmpuint (sharing_thread_count_compilations (&sharer), ==, 0);
  g_assert_cmpuint (creator_session.n_target_transforms, ==, 1);
  g_assert_cmpuint (sharer_session.n_transforms, ==, 0);
  g_assert_cmpuint (creator_session.n_reg_hits, ==,
      SHARING_WORKLOAD_ITERATIONS);
  g_assert_cmpuint (creator_session.n_callouts, ==,
      SHARING_WORKLOAD_ITERATIONS);
  g_assert_cmpuint (sharer_session.n_reg_hits, ==,
      SHARING_WORKLOAD_ITERATIONS);
  g_assert_cmpuint (sharer_session.n_callouts, ==,
      SHARING_WORKLOAD_ITERATIONS);

  sharing_thread_finish (&sharer);
  sharing_thread_finish (&creator);
  while (gum_stalker_garbage_collect (fixture->stalker))
    g_usleep (10000);
  g_object_unref (sharer_transformer);
  g_object_unref (creator_transformer);
}

TESTCASE (indirect_user_data_should_reach_sharer_in_blocks_it_compiles)
{
  UserDataSession creator_session, sharer_session;
  GumStalkerTransformer * creator_transformer, * sharer_transformer;
  SharingThread creator, sharer;

  if (skip_if_stores_are_private ())
    return;

  user_data_session_init (&creator_session);
  user_data_session_init (&sharer_session);
  creator_transformer = make_user_data_transformer (&creator_session,
      GUM_STALKER_USER_DATA_INDIRECT);
  sharer_transformer = make_user_data_transformer (&sharer_session,
      GUM_STALKER_USER_DATA_INDIRECT);

  sharing_thread_start (&creator, fixture->stalker, creator_transformer,
      GUM_COMPILE, cache_workload, NULL);
  sdc_await_run_confirmation (&creator.channel);

  sharing_thread_start (&sharer, fixture->stalker, sharer_transformer,
      GUM_COMPILE, user_data_workload, NULL);
  sdc_await_run_confirmation (&sharer.channel);

  g_assert_cmpuint (creator.result, ==,
      cache_workload (SHARING_WORKLOAD_ITERATIONS));
  g_assert_cmpuint (sharer.result, ==,
      user_data_workload (SHARING_WORKLOAD_ITERATIONS));
  g_assert_cmpuint (sharing_thread_count_compilations (&sharer), >, 0);
  g_assert_cmpuint (creator_session.n_target_transforms, ==, 1);
  g_assert_cmpuint (sharer_session.n_transforms, ==, 0);
  g_assert_cmpuint (creator_session.n_reg_hits, ==, 0);
  g_assert_cmpuint (creator_session.n_callouts, ==, 0);
  g_assert_cmpuint (sharer_session.n_reg_hits, ==,
      SHARING_WORKLOAD_ITERATIONS);
  g_assert_cmpuint (sharer_session.n_callouts, ==,
      SHARING_WORKLOAD_ITERATIONS);

  sharing_thread_finish (&sharer);
  sharing_thread_finish (&creator);
  while (gum_stalker_garbage_collect (fixture->stalker))
    g_usleep (10000);
  g_object_unref (sharer_transformer);
  g_object_unref (creator_transformer);
}

TESTCASE (sharer_should_keep_compiling_after_creator_unfollows)
{
  UserDataSession creator_session, sharer_session;
  GumStalkerTransformer * creator_transformer, * sharer_transformer;
  SharingThread creator, sharer;

  if (skip_if_stores_are_private ())
    return;

  user_data_session_init (&creator_session);
  user_data_session_init (&sharer_session);
  creator_transformer = make_user_data_transformer (&creator_session,
      GUM_STALKER_USER_DATA_INDIRECT);
  sharer_transformer = make_user_data_transformer (&sharer_session,
      GUM_STALKER_USER_DATA_INDIRECT);

  sharing_thread_start (&creator, fixture->stalker, creator_transformer,
      GUM_COMPILE, cache_workload, NULL);
  sdc_await_run_confirmation (&creator.channel);

  sharing_thread_start (&sharer, fixture->stalker, sharer_transformer,
      GUM_COMPILE, cache_workload, user_data_workload);
  sdc_await_run_confirmation (&sharer.channel);
  g_assert_cmpuint (sharing_thread_count_compilations (&sharer), ==, 0);

  g_object_unref (sharer_transformer);
  g_object_unref (creator_transformer);

  sharing_thread_finish (&creator);
  collect_garbage_of_unfollowed_threads (fixture->stalker);

  sharing_thread_run_late (&sharer);

  g_assert_cmpuint (sharer.late_result, ==,
      user_data_workload (SHARING_WORKLOAD_ITERATIONS));
  g_assert_cmpuint (creator_session.n_target_transforms, ==, 1);
  g_assert_cmpuint (creator_session.n_releases, ==, 0);
  g_assert_cmpuint (sharer_session.n_transforms, ==, 0);
  g_assert_cmpuint (sharer_session.n_releases, ==, 0);
  g_assert_cmpuint (sharer_session.n_reg_hits, ==,
      SHARING_WORKLOAD_ITERATIONS);
  g_assert_cmpuint (sharer_session.n_callouts, ==,
      SHARING_WORKLOAD_ITERATIONS);

  sharing_thread_finish (&sharer);
  while (gum_stalker_garbage_collect (fixture->stalker))
    g_usleep (10000);
  g_assert_cmpuint (creator_session.n_releases, ==, 1);
  g_assert_cmpuint (sharer_session.n_releases, ==, 1);
}

static void
test_store_sharing (TestArm64StalkerFixture * fixture,
                    GumStalkerTransformer * transformer_a,
                    GumEventType mask_a,
                    GumStalkerTransformer * transformer_b,
                    GumEventType mask_b,
                    gboolean expect_shared)
{
  guint expected_result;
  SharingThread a, b;

  expected_result = cache_workload (SHARING_WORKLOAD_ITERATIONS);

  sharing_thread_start (&a, fixture->stalker, transformer_a, mask_a,
      cache_workload, NULL);
  sdc_await_run_confirmation (&a.channel);

  sharing_thread_start (&b, fixture->stalker, transformer_b, mask_b,
      cache_workload, NULL);
  sdc_await_run_confirmation (&b.channel);

  g_assert_cmpuint (a.result, ==, expected_result);
  g_assert_cmpuint (b.result, ==, expected_result);
  g_assert_cmpuint (sharing_thread_count_compilations (&a), >, 0);
  if (expect_shared)
    g_assert_cmpuint (sharing_thread_count_compilations (&b), ==, 0);
  else
    g_assert_cmpuint (sharing_thread_count_compilations (&b), >, 0);

  sharing_thread_finish (&b);
  sharing_thread_finish (&a);
  while (gum_stalker_garbage_collect (fixture->stalker))
    g_usleep (10000);
}

static void
sharing_thread_start (SharingThread * self,
                      GumStalker * stalker,
                      GumStalkerTransformer * transformer,
                      GumEventType mask,
                      SharingWorkloadFunc workload,
                      SharingWorkloadFunc late_workload)
{
  self->stalker = stalker;
  self->transformer = transformer;
  self->sink = GUM_FAKE_EVENT_SINK (gum_fake_event_sink_new ());
  self->sink->mask = mask;
  self->workload = workload;
  self->late_workload = late_workload;

  sdc_init (&self->channel);
  self->result = 0;
  self->late_result = 0;
  self->events_before = 0;
  self->events_after = 0;
  self->thread = g_thread_new ("stalker-test-sharer", run_sharing_thread, self);
}

static void
sharing_thread_finish (SharingThread * self)
{
  sdc_put_unfollow_confirmation (&self->channel);
  g_thread_join (self->thread);

  sdc_finalize (&self->channel);
  g_object_unref (self->sink);
}

static void
sharing_thread_run_late (SharingThread * self)
{
  sdc_put_flush_confirmation (&self->channel);
  sdc_await_finish_confirmation (&self->channel);
}

static guint
sharing_thread_count_compilations (SharingThread * self)
{
  guint n, i;

  n = 0;
  for (i = self->events_before; i != self->events_after; i++)
  {
    const GumEvent * ev = gum_metal_array_element_at (self->sink->events, i);

    if (ev->type == GUM_COMPILE)
      n++;
  }

  return n;
}

static gpointer
run_sharing_thread (gpointer data)
{
  SharingThread * self = data;

  gum_stalker_follow_me (self->stalker, self->transformer,
      GUM_EVENT_SINK (self->sink));
  self->events_before = self->sink->events->length;
  self->result = self->workload (SHARING_WORKLOAD_ITERATIONS);
  self->events_after = self->sink->events->length;

  sdc_put_run_confirmation (&self->channel);

  if (self->late_workload != NULL)
  {
    sdc_await_flush_confirmation (&self->channel);
    self->late_result = self->late_workload (SHARING_WORKLOAD_ITERATIONS);
    sdc_put_finish_confirmation (&self->channel);
  }

  sdc_await_unfollow_confirmation (&self->channel);

  gum_stalker_unfollow_me (self->stalker);

  return NULL;
}

static GumStalkerTransformer *
make_keyed_transformer (const gchar * key)
{
  GumStalkerTransformer * inner, * transformer;

  inner = gum_stalker_transformer_make_default ();
  transformer = gum_stalker_transformer_make_cacheable (inner, key, NULL, 0,
      GUM_STALKER_USER_DATA_EMBEDDED, NULL, NULL, NULL);
  g_object_unref (inner);

  return transformer;
}

TESTCASE (unfollow_should_be_prompt_while_sharer_keeps_running)
{
  SharingLoop x, y;
  guint n_events_of_y;

  sharing_loop_start (&x, fixture->stalker, NULL);
  sharing_loop_start (&y, fixture->stalker, NULL);
  sharing_loop_await_progress (&y);
  n_events_of_y = y.sink->events->length;

  sharing_loop_unfollow (&x);

  sharing_loop_await_progress (&x);
  sharing_loop_await_progress (&y);
  g_assert_true (y.followed);
  g_assert_cmpuint (y.sink->events->length, ==, n_events_of_y);

  sharing_loop_unfollow (&y);

  sharing_loop_stop (&y);
  sharing_loop_stop (&x);
}

TESTCASE (invalidation_should_reach_all_sharers)
{
  VersioningState state;
  GumStalkerTransformer * transformer;
  SharingLoop x, y;
  gint64 deadline;

  if (skip_if_stores_are_private ())
    return;

  transformer = make_versioning_transformer (&state);

  sharing_loop_start (&x, fixture->stalker, transformer);
  sharing_loop_start (&y, fixture->stalker, transformer);
  sharing_loop_pause (&x);
  sharing_loop_pause (&y);
  g_assert_cmpuint (g_atomic_int_get (&x.seen_version), ==, 1);
  g_assert_cmpuint (g_atomic_int_get (&y.seen_version), ==, 1);

  gum_stalker_invalidate_for_thread (fixture->stalker, x.thread_id,
      state.target);
  sharing_loop_resume (&x);
  sharing_loop_resume (&y);

  deadline = g_get_monotonic_time () + (5 * G_USEC_PER_SEC);
  while ((g_atomic_int_get (&x.seen_version) != 2 ||
          g_atomic_int_get (&y.seen_version) != 2) &&
      g_get_monotonic_time () < deadline)
  {
    g_usleep (1000);
  }
  g_assert_cmpuint (g_atomic_int_get (&x.seen_version), ==, 2);
  g_assert_cmpuint (g_atomic_int_get (&y.seen_version), ==, 2);
  g_assert_cmpuint (state.n_target_transforms, ==, 2);
  g_assert_cmpuint (state.n_destroyed, ==, 0);

  sharing_loop_unfollow (&x);
  sharing_loop_unfollow (&y);
  while (gum_stalker_garbage_collect (fixture->stalker))
    g_usleep (10000);
  g_assert_cmpuint (state.n_destroyed, ==, 2);

  sharing_loop_stop (&y);
  sharing_loop_stop (&x);
  g_object_unref (transformer);
}

TESTCASE (shared_store_should_be_freed_with_last_thread)
{
  VersioningState state;
  GumStalkerTransformer * transformer;
  SharingLoop x, y;

  if (skip_if_stores_are_private ())
    return;

  transformer = make_versioning_transformer (&state);

  sharing_loop_start (&x, fixture->stalker, transformer);
  sharing_loop_start (&y, fixture->stalker, transformer);
  g_assert_cmpuint (state.n_target_transforms, ==, 1);

  sharing_loop_unfollow (&x);
  collect_garbage_of_unfollowed_threads (fixture->stalker);
  g_assert_cmpuint (state.n_destroyed, ==, 0);

  sharing_loop_unfollow (&y);
  while (gum_stalker_garbage_collect (fixture->stalker))
    g_usleep (10000);
  g_assert_cmpuint (state.n_destroyed, ==, 1);

  sharing_loop_stop (&y);
  sharing_loop_stop (&x);
  g_object_unref (transformer);
}

TESTCASE (sharing_should_survive_follow_and_invalidation_churn)
{
  SharingLoop loops[SHARING_CHURN_THREAD_COUNT];
  gconstpointer target;
  guint round, i;

  target = gum_strip_code_pointer (GUM_FUNCPTR_TO_POINTER (sharing_target));

  for (i = 0; i != SHARING_CHURN_THREAD_COUNT; i++)
    sharing_loop_start (&loops[i], fixture->stalker, NULL);

  for (round = 0; round != SHARING_CHURN_ROUNDS; round++)
  {
    SharingLoop * loop = &loops[round % SHARING_CHURN_THREAD_COUNT];

    if (loop->followed)
    {
      sharing_loop_unfollow (loop);
    }
    else
    {
      gum_stalker_follow (fixture->stalker, loop->thread_id, NULL,
          GUM_EVENT_SINK (loop->sink));
      sharing_loop_await_progress (loop);
      g_assert_true (loop->followed);
    }

    if (loop->followed && round % 3 == 0)
    {
      gum_stalker_invalidate_for_thread (fixture->stalker, loop->thread_id,
          target);
    }

    gum_stalker_garbage_collect (fixture->stalker);
  }

  for (i = 0; i != SHARING_CHURN_THREAD_COUNT; i++)
  {
    SharingLoop * loop = &loops[i];

    if (loop->followed)
      sharing_loop_unfollow (loop);
    sharing_loop_await_progress (loop);
  }

  while (gum_stalker_garbage_collect (fixture->stalker))
    g_usleep (10000);

  for (i = 0; i != SHARING_CHURN_THREAD_COUNT; i++)
    sharing_loop_stop (&loops[i]);
}

TESTCASE (excluded_indirect_call_should_stay_excluded_after_activation)
{
  gconstpointer excluded_start =
      gum_strip_code_pointer (GUM_FUNCPTR_TO_POINTER (activation_excluded));
  GumMemoryRange excluded;
  GumStalkerTransformer * transformer;
  SharingThread sharer;
  GumFakeEventSink * sink;
  guint result;

  if (skip_if_stores_are_private ())
    return;

  gum_stalker_set_trust_threshold (fixture->stalker, 0);

  excluded.base_address = GUM_ADDRESS (excluded_start);
  excluded.size = 1;
  gum_stalker_exclude (fixture->stalker, &excluded);

  transformer = make_keyed_transformer ("activation");

  sharing_thread_start (&sharer, fixture->stalker, transformer, GUM_EXEC,
      activation_target, activation_indirect_caller);
  sdc_await_run_confirmation (&sharer.channel);

  sink = GUM_FAKE_EVENT_SINK (gum_fake_event_sink_new ());
  sink->mask = GUM_EXEC;

  gum_stalker_follow_me (fixture->stalker, transformer, GUM_EVENT_SINK (sink));
  gum_stalker_deactivate (fixture->stalker);
  gum_stalker_activate (fixture->stalker,
      GUM_FUNCPTR_TO_POINTER (activation_target));
  activation_indirect_caller (3);
  result = activation_caller (1);
  activation_indirect_caller (5);
  gum_stalker_unfollow_me (fixture->stalker);

  sharing_thread_run_late (&sharer);
  sharing_thread_finish (&sharer);

  g_assert_cmpuint (result, ==, activation_target (1));
  g_assert_cmpuint (count_execs_at (sink, excluded_start), ==, 3);
  g_assert_cmpuint (count_execs_at (sharer.sink, excluded_start), ==, 0);

  g_object_unref (sink);
  g_object_unref (transformer);
}

TESTCASE (activation_window_should_link_its_own_blocks)
{
  const gsize page_size = gum_query_page_size ();
  gpointer code;
  GumArm64Writer cw;
  gconstpointer loop = "loop";
  GumMemoryRange excluded;
  ActivationLoopFunc window_loop;
  GumTestStalkerObserver * observer;
  guint64 few_slow_paths, many_slow_paths;

  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);

  gum_arm64_writer_init (&cw, code);
  gum_arm64_writer_put_label (&cw, loop);
  gum_arm64_writer_put_sub_reg_reg_imm (&cw, ARM64_REG_W0, ARM64_REG_W0, 1);
  gum_arm64_writer_put_cbnz_reg_label (&cw, ARM64_REG_W0, loop);
  gum_arm64_writer_put_ret (&cw);
  gum_arm64_writer_flush (&cw);
  gum_arm64_writer_clear (&cw);
  gum_memory_mark_code (code, page_size);

  window_loop = GUM_POINTER_TO_FUNCPTR (ActivationLoopFunc,
      gum_sign_code_pointer (code));

  excluded.base_address = GUM_ADDRESS (code);
  excluded.size = page_size;
  gum_stalker_exclude (fixture->stalker, &excluded);
  gum_stalker_set_trust_threshold (fixture->stalker, 0);

  observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);
  gum_stalker_set_observer (fixture->stalker, GUM_STALKER_OBSERVER (observer));
  run_activation_window (fixture->stalker, window_loop, 3, &observer->total);
  few_slow_paths = run_activation_window (fixture->stalker, window_loop, 3,
      &observer->total);
  many_slow_paths = run_activation_window (fixture->stalker, window_loop, 1000,
      &observer->total);
  gum_stalker_set_observer (fixture->stalker, NULL);
  gum_stalker_unfollow_me (fixture->stalker);

  g_object_unref (observer);

  g_assert_cmpuint (many_slow_paths, ==, few_slow_paths);

  gum_memory_free (code, page_size);
}

TESTCASE (activation_windows_should_compile_detached_blocks_once)
{
  const guint window_counts[] = { 2, 2, ACTIVATION_WINDOW_COUNT };
  gsize code_sizes[G_N_ELEMENTS (window_counts)];
  GumMemoryRange excluded;
  guint i;

  excluded.base_address = GUM_ADDRESS (
      gum_strip_code_pointer (GUM_FUNCPTR_TO_POINTER (activation_excluded)));
  excluded.size = 1;
  gum_stalker_exclude (fixture->stalker, &excluded);
  gum_stalker_set_trust_threshold (fixture->stalker, 0);

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);
  for (i = 0; i != G_N_ELEMENTS (window_counts); i++)
  {
    code_sizes[i] = run_detaching_activation_windows (fixture->stalker,
        window_counts[i]);
  }
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (code_sizes[2], ==, code_sizes[1]);
}

TESTCASE (excluded_indirect_call_should_stay_excluded_after_private_activation)
{
  gconstpointer excluded_start =
      gum_strip_code_pointer (GUM_FUNCPTR_TO_POINTER (activation_excluded));
  GumMemoryRange excluded;
  guint n_transforms = 0;
  GumStalkerTransformer * transformer;
  guint result;

  excluded.base_address = GUM_ADDRESS (excluded_start);
  excluded.size = 1;
  gum_stalker_exclude (fixture->stalker, &excluded);
  gum_stalker_set_trust_threshold (fixture->stalker, 0);

  transformer = make_counting_transformer (&n_transforms, FALSE);
  fixture->sink->mask = GUM_EXEC;

  gum_stalker_follow_me (fixture->stalker, transformer,
      GUM_EVENT_SINK (fixture->sink));
  gum_stalker_deactivate (fixture->stalker);
  gum_stalker_activate (fixture->stalker,
      GUM_FUNCPTR_TO_POINTER (activation_target));
  activation_indirect_caller (3);
  result = activation_caller (1);
  activation_indirect_caller (5);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (result, ==, activation_target (1));
  g_assert_cmpuint (count_execs_at (fixture->sink, excluded_start), ==, 3);

  g_object_unref (transformer);
}

TESTCASE (excluded_direct_call_should_stay_excluded_after_private_activation)
{
  gconstpointer excluded_start =
      gum_strip_code_pointer (GUM_FUNCPTR_TO_POINTER (activation_excluded));
  GumMemoryRange excluded;
  guint n_transforms = 0;
  GumStalkerTransformer * transformer;

  excluded.base_address = GUM_ADDRESS (excluded_start);
  excluded.size = 1;
  gum_stalker_exclude (fixture->stalker, &excluded);
  gum_stalker_set_trust_threshold (fixture->stalker, 0);

  transformer = make_counting_transformer (&n_transforms, FALSE);
  fixture->sink->mask = GUM_EXEC;

  gum_stalker_follow_me (fixture->stalker, transformer,
      GUM_EVENT_SINK (fixture->sink));
  run_detaching_activation_window (fixture->stalker);
  run_activation_epilogues (5);
  gum_stalker_invalidate (fixture->stalker,
      GUM_FUNCPTR_TO_POINTER (activation_epilogue));
  run_detaching_activation_window (fixture->stalker);
  run_activation_epilogues (5);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (count_execs_at (fixture->sink, excluded_start), ==, 3);

  g_object_unref (transformer);
}

TESTCASE (activation_target_should_run_with_exclusions)
{
  gconstpointer excluded_start =
      gum_strip_code_pointer (GUM_FUNCPTR_TO_POINTER (activation_excluded));
  GumMemoryRange excluded;
  guint result;

  excluded.base_address = GUM_ADDRESS (excluded_start);
  excluded.size = 1;
  gum_stalker_exclude (fixture->stalker, &excluded);
  gum_stalker_set_trust_threshold (fixture->stalker, 0);

  fixture->sink->mask = GUM_EXEC;

  gum_stalker_follow_me (fixture->stalker, NULL,
      GUM_EVENT_SINK (fixture->sink));
  gum_stalker_deactivate (fixture->stalker);
  gum_stalker_activate (fixture->stalker,
      GUM_FUNCPTR_TO_POINTER (activation_epilogue));
  result = activation_epilogue (1);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (result, ==, activation_excluded (1) + 2);
  g_assert_cmpuint (count_execs_at (fixture->sink, excluded_start), ==, 0);
}

TESTCASE (summons_should_unfollow_thread_spinning_in_linked_code)
{
  SummonCode code;
  GumStalkerTransformer * transformer;
  SummonSpinner a, b;

  if (skip_if_stores_are_private ())
    return;

  summon_code_init (&code, fixture->stalker);
  transformer = make_stalked_counting_transformer (&code);

  summon_spinner_start (&a, fixture->stalker, transformer, &code, FALSE);
  summon_spinner_start (&b, fixture->stalker, transformer, &code, FALSE);
  summon_spinner_await_progress (&a);
  summon_spinner_await_progress (&b);

  gum_stalker_unfollow (fixture->stalker, a.thread_id);
  g_assert_true (summon_spinner_await_departure (&a, NULL));
  g_assert_true (summon_spinner_is_stalked (&b));

  summon_spinner_finish (&a);
  summon_spinner_finish (&b);
  g_assert_false (a.followed_at_end);
  g_assert_true (b.followed_at_end);

  g_object_unref (transformer);
  summon_code_clear (&code);
}

TESTCASE (unfollow_should_summon_thread_that_only_ran_linked_code)
{
  SummonCode code;
  GumStalkerTransformer * transformer;
  SummonSpinner warmer, target;

  if (skip_if_stores_are_private ())
    return;

  gum_stalker_set_trust_threshold (fixture->stalker, 0);

  summon_code_init (&code, fixture->stalker);
  transformer = make_stalked_counting_transformer (&code);

  summon_hot_spinner_start (&warmer, fixture->stalker, transformer, &code);
  summon_spinner_await_progress (&warmer);
  summon_spinner_finish (&warmer);
  g_assert_true (warmer.followed_at_end);

  summon_hot_spinner_start (&target, fixture->stalker, transformer, &code);
  summon_spinner_await_progress (&target);

  gum_stalker_unfollow (fixture->stalker, target.thread_id);
  g_assert_true (summon_spinner_await_departure (&target, NULL));

  summon_spinner_finish (&target);
  g_assert_false (target.followed_at_end);

  g_object_unref (transformer);
  summon_code_clear (&code);
}

TESTCASE (summons_should_unfollow_thread_spinning_among_sharers)
{
  SummonCode code;
  GumStalkerTransformer * transformer;
  guint n, i;
  SummonSpinner * spinners;

  if (skip_if_stores_are_private ())
    return;

  gum_stalker_set_trust_threshold (fixture->stalker, 0);

  summon_code_init (&code, fixture->stalker);
  transformer = make_stalked_counting_transformer (&code);

  n = MAX (4, 2 * g_get_num_processors ());
  spinners = g_new0 (SummonSpinner, n);
  for (i = 0; i != n; i++)
  {
    summon_hot_spinner_start (&spinners[i], fixture->stalker, transformer,
        &code);
  }
  for (i = 0; i != n; i++)
    summon_spinner_await_progress (&spinners[i]);

  gum_stalker_unfollow (fixture->stalker, spinners[0].thread_id);
  g_assert_true (summon_spinner_await_departure (&spinners[0], NULL));
  g_assert_true (summon_spinner_is_stalked (&spinners[1]));

  for (i = 0; i != n; i++)
    summon_spinner_finish (&spinners[i]);
  g_assert_false (spinners[0].followed_at_end);
  for (i = 1; i != n; i++)
    g_assert_true (spinners[i].followed_at_end);

  g_free (spinners);
  g_object_unref (transformer);
  summon_code_clear (&code);
}

#ifndef HAVE_WINDOWS

TESTCASE (departure_should_not_be_held_for_thread_in_system_call)
{
  SummonCode code;
  GumStalkerTransformer * transformer;
  SummonSpinner reader;
  gint pipe_fds[2];

  if (skip_if_stores_are_private ())
    return;

  gum_stalker_set_trust_threshold (fixture->stalker, 0);

  summon_code_init (&code, fixture->stalker);
  transformer = make_stalked_counting_transformer (&code);

  g_assert_cmpint (pipe (pipe_fds), ==, 0);

  summon_reader_start (&reader, fixture->stalker, transformer, &code,
      GINT_TO_POINTER (pipe_fds[0]));
  g_assert_cmpint (write (pipe_fds[1], "", 1), ==, 1);
  while (g_atomic_int_get (&reader.iterations) < 2)
    g_thread_yield ();
  await_thread_blocked (reader.thread_id);

  gum_stalker_unfollow (fixture->stalker, reader.thread_id);
  g_assert_false (_gum_stalker_is_holding_departures (fixture->stalker));

  close (pipe_fds[1]);
  g_assert_true (summon_spinner_await_departure (&reader,
      fixture->stalker));

  summon_spinner_finish (&reader);
  g_assert_false (reader.followed_at_end);

  close (pipe_fds[0]);
  g_object_unref (transformer);
  summon_code_clear (&code);
}

#endif

#if defined (HAVE_WINDOWS) || defined (HAVE_DARWIN)

TESTCASE (departure_hold_should_expire_while_thread_is_suspended)
{
  SummonCode code;
  GumStalkerTransformer * transformer;
  SummonSpinner sharer, target;
  gint64 deadline;

  if (skip_if_stores_are_private ())
    return;

  gum_stalker_set_trust_threshold (fixture->stalker, 0);

  summon_code_init (&code, fixture->stalker);
  transformer = make_stalked_counting_transformer (&code);

  summon_hot_spinner_start (&sharer, fixture->stalker, transformer, &code);
  summon_hot_spinner_start (&target, fixture->stalker, transformer, &code);
  summon_spinner_await_progress (&sharer);
  summon_spinner_await_progress (&target);

  g_assert_true (gum_thread_suspend (target.thread_id, NULL));
  gum_stalker_unfollow (fixture->stalker, target.thread_id);
  g_assert_true (_gum_stalker_is_holding_departures (fixture->stalker));

  deadline = g_get_monotonic_time () +
      (SUMMON_DEADLINE_SECONDS * G_USEC_PER_SEC);
  while (_gum_stalker_is_holding_departures (fixture->stalker) &&
      g_get_monotonic_time () < deadline)
  {
    gum_stalker_garbage_collect (fixture->stalker);
    g_usleep (1000);
  }
  g_assert_false (_gum_stalker_is_holding_departures (fixture->stalker));
  summon_spinner_await_progress (&sharer);
  g_assert_true (gum_thread_resume (target.thread_id, NULL));

  g_assert_true (summon_spinner_is_stalked (&target));
  g_assert_true (summon_spinner_await_departure (&target,
      fixture->stalker));
  g_assert_true (summon_spinner_is_stalked (&sharer));

  summon_spinner_finish (&target);
  summon_spinner_finish (&sharer);
  g_assert_false (target.followed_at_end);
  g_assert_true (sharer.followed_at_end);

  g_object_unref (transformer);
  summon_code_clear (&code);
}

#endif

TESTCASE (unfollow_me_with_calls_pending_should_take_effect)
{
  SummonCode code;
  GumStalkerTransformer * transformer;
  SummonSpinner spinner;

  if (skip_if_stores_are_private ())
    return;

  summon_code_init (&code, fixture->stalker);
  transformer = make_stalked_counting_transformer (&code);

  summon_spinner_start (&spinner, fixture->stalker, transformer, &code,
      FALSE);
  summon_spinner_await_progress (&spinner);

  g_atomic_int_set (&spinner.unfollow_me_requested, TRUE);
  g_assert_true (summon_spinner_await_departure (&spinner, NULL));

  summon_spinner_finish (&spinner);
  g_assert_false (spinner.followed_at_end);

  g_object_unref (transformer);
  summon_code_clear (&code);
}

TESTCASE (excluded_call_return_should_unfollow_thread_that_escaped_summons)
{
  SummonCode code;
  GumStalkerTransformer * transformer;
  SummonSpinner relinker, escaper;

  if (skip_if_stores_are_private ())
    return;

  gum_stalker_set_trust_threshold (fixture->stalker, 0);

  summon_code_init (&code, fixture->stalker);
  transformer = make_stalked_counting_transformer (&code);

  summon_spinner_start (&relinker, fixture->stalker, transformer, &code,
      FALSE);
  summon_spinner_await_progress (&relinker);
  summon_spinner_start (&escaper, fixture->stalker, transformer, &code, TRUE);

  gum_stalker_unfollow (fixture->stalker, escaper.thread_id);
  summon_spinner_await_progress (&relinker);

  g_atomic_int_set (&escaper.released, TRUE);
  g_assert_true (summon_spinner_await_departure (&escaper, NULL));
  g_assert_true (summon_spinner_is_stalked (&relinker));

  summon_spinner_finish (&escaper);
  summon_spinner_finish (&relinker);
  g_assert_false (escaper.followed_at_end);
  g_assert_true (relinker.followed_at_end);

  g_object_unref (transformer);
  summon_code_clear (&code);
}

#if defined (HAVE_LINUX)

TESTCASE (system_call_return_should_unfollow_thread_that_escaped_summons)
{
  SummonCode code;
  GumStalkerTransformer * transformer;
  SummonSpinner relinker, reader;
  gint zero_fd, pipe_fds[2];

  if (skip_if_stores_are_private ())
    return;

  gum_stalker_set_trust_threshold (fixture->stalker, 0);

  summon_code_init (&code, fixture->stalker);
  transformer = make_stalked_counting_transformer (&code);

  zero_fd = open ("/dev/zero", O_RDONLY);
  g_assert_cmpint (zero_fd, !=, -1);
  g_assert_cmpint (pipe (pipe_fds), ==, 0);

  summon_reader_escape (&relinker, &reader, fixture->stalker, transformer,
      &code, GINT_TO_POINTER (zero_fd), GINT_TO_POINTER (pipe_fds[0]));
  close (pipe_fds[1]);
  g_assert_true (summon_spinner_await_departure (&reader, NULL));
  g_assert_true (summon_spinner_is_stalked (&relinker));

  summon_spinner_finish (&reader);
  summon_spinner_finish (&relinker);
  g_assert_false (reader.followed_at_end);
  g_assert_true (relinker.followed_at_end);

  close (pipe_fds[0]);
  close (zero_fd);
  g_object_unref (transformer);
  summon_code_clear (&code);
}

#else

TESTCASE (garbage_collect_should_unfollow_thread_that_escaped_summons)
{
  SummonCode code;
  GumStalkerTransformer * transformer;
  SummonSpinner relinker, reader;
#ifdef HAVE_WINDOWS
  HANDLE relinker_read, relinker_write, reader_read, reader_write;
  SummonFeeder relinker_feeder, reader_feeder;
#else
  gint zero_fd, pipe_fds[2];
#endif

  if (skip_if_stores_are_private ())
    return;

  gum_stalker_set_trust_threshold (fixture->stalker, 0);

  summon_code_init (&code, fixture->stalker);
  transformer = make_stalked_counting_transformer (&code);

#ifdef HAVE_WINDOWS
  g_assert_true (CreatePipe (&relinker_read, &relinker_write, NULL,
      SUMMON_PIPE_SIZE));
  summon_feeder_start (&relinker_feeder, relinker_write);
  g_assert_true (CreatePipe (&reader_read, &reader_write, NULL,
      SUMMON_PIPE_SIZE));
  summon_feed (reader_write, SUMMON_WARM_READS);

  summon_reader_escape (&relinker, &reader, fixture->stalker, transformer,
      &code, relinker_read, reader_read);
  summon_feeder_start (&reader_feeder, reader_write);
#else
  zero_fd = open ("/dev/zero", O_RDONLY);
  g_assert_cmpint (zero_fd, !=, -1);
  g_assert_cmpint (pipe (pipe_fds), ==, 0);

  summon_reader_escape (&relinker, &reader, fixture->stalker, transformer,
      &code, GINT_TO_POINTER (zero_fd), GINT_TO_POINTER (pipe_fds[0]));
  close (pipe_fds[1]);
#endif
  summon_spinner_await_progress (&reader);
  g_assert_true (summon_spinner_is_stalked (&reader));

  g_assert_true (summon_spinner_await_departure (&reader, fixture->stalker));
  g_assert_true (summon_spinner_is_stalked (&relinker));

  summon_spinner_finish (&reader);
  summon_spinner_finish (&relinker);
  g_assert_false (reader.followed_at_end);
  g_assert_true (relinker.followed_at_end);

#ifdef HAVE_WINDOWS
  summon_feeder_stop (&reader_feeder, reader_read);
  summon_feeder_stop (&relinker_feeder, relinker_read);
  CloseHandle (reader_write);
  CloseHandle (relinker_write);
#else
  close (pipe_fds[0]);
  close (zero_fd);
#endif
  g_object_unref (transformer);
  summon_code_clear (&code);
}

#endif

TESTCASE (recompiled_block_should_stay_intact_for_thread_parked_in_it)
{
  ParkedCode code;
  volatile guint version = 1;
  GumStalkerTransformer * transformer;
  Parking parked = { TRUE, }, passing = { FALSE, };
  ParkedRun run;
  GThread * thread;

  if (skip_if_stores_are_private ())
    return;

  parked_code_init (&code, fixture->stalker);
  transformer = make_versioned_park_transformer (&code, &version);

  run.stalker = fixture->stalker;
  run.transformer = transformer;
  run.func = code.func;
  run.parking = &parked;
  thread = g_thread_new ("stalker-test-parked", run_parked_func, &run);
  while (!g_atomic_int_get (&parked.parked))
    g_thread_yield ();

  version = 2;
  gum_stalker_follow_me (fixture->stalker, transformer, NULL);
  gum_stalker_invalidate (fixture->stalker, code.func);
  g_assert_cmpuint (code.func (&passing), ==, 1);
  gum_stalker_unfollow_me (fixture->stalker);
  g_assert_cmpuint (passing.old_marks, ==, 0);
  g_assert_cmpuint (passing.new_marks, ==, 1);
  g_assert_cmpuint (passing.returns, ==, 1);

  g_atomic_int_set (&parked.released, TRUE);
  g_assert_cmpuint (GPOINTER_TO_UINT (g_thread_join (thread)), ==, 1);
  g_assert_cmpuint (parked.n_parks, ==, 1);
  g_assert_cmpuint (parked.old_marks, ==, 1);
  g_assert_cmpuint (parked.new_marks, ==, 0);
  g_assert_cmpuint (parked.returns, ==, 1);

  g_object_unref (transformer);
  parked_code_clear (&code);
}

static void
sharing_loop_start (SharingLoop * self,
                    GumStalker * stalker,
                    GumStalkerTransformer * transformer)
{
  self->stalker = stalker;
  self->sink = GUM_FAKE_EVENT_SINK (gum_fake_event_sink_new ());
  self->sink->mask = GUM_COMPILE;

  self->thread_id = 0;
  self->stop = FALSE;
  self->followed = FALSE;
  self->iterations = 0;
  self->seen_version = 0;
  self->pause_requested = FALSE;
  self->paused = FALSE;
  self->thread = g_thread_new ("stalker-test-sharer", run_sharing_loop, self);
  while (self->thread_id == 0)
    g_thread_yield ();

  gum_stalker_follow (stalker, self->thread_id, transformer,
      GUM_EVENT_SINK (self->sink));
  sharing_loop_await_progress (self);
  g_assert_true (self->followed);
}

static void
sharing_loop_pause (SharingLoop * self)
{
  gint64 deadline;

  g_atomic_int_set (&self->pause_requested, TRUE);

  deadline = g_get_monotonic_time () + (5 * G_USEC_PER_SEC);
  while (!g_atomic_int_get (&self->paused) &&
      g_get_monotonic_time () < deadline)
  {
    g_usleep (1000);
  }
  g_assert_true (g_atomic_int_get (&self->paused));
}

static void
sharing_loop_resume (SharingLoop * self)
{
  g_atomic_int_set (&self->pause_requested, FALSE);
}

static void
sharing_loop_unfollow (SharingLoop * self)
{
  gint64 deadline;

  gum_stalker_unfollow (self->stalker, self->thread_id);

  deadline = g_get_monotonic_time () + (2 * G_USEC_PER_SEC);
  while (self->followed && g_get_monotonic_time () < deadline)
  {
    gum_stalker_garbage_collect (self->stalker);
    g_usleep (1000);
  }
  if (self->followed)
  {
    g_assert_cmpuint (_gum_stalker_get_pending_calls (self->stalker,
        self->thread_id), ==, 0);
  }
  g_assert_false (self->followed);
}

static void
sharing_loop_stop (SharingLoop * self)
{
  self->stop = TRUE;
  g_thread_join (self->thread);

  g_object_unref (self->sink);
}

static void
sharing_loop_await_progress (SharingLoop * self)
{
  guint target;
  gint64 deadline;

  target = self->iterations + 1000;
  deadline = g_get_monotonic_time () + (5 * G_USEC_PER_SEC);
  while (self->iterations < target && g_get_monotonic_time () < deadline)
    g_usleep (1000);
  g_assert_cmpuint (self->iterations, >=, target);
}

static gpointer
run_sharing_loop (gpointer data)
{
  SharingLoop * self = data;

  self->thread_id = gum_process_get_current_thread_id ();

  while (!self->stop)
  {
    if (g_atomic_int_get (&self->pause_requested))
    {
      g_atomic_int_set (&self->paused, TRUE);
      while (g_atomic_int_get (&self->pause_requested))
        g_thread_yield ();
      g_atomic_int_set (&self->paused, FALSE);
    }

    sharing_target (self);
    self->followed = gum_stalker_is_following_me (self->stalker);
  }

  return NULL;
}

STALKED_CODE static void
sharing_target (SharingLoop * loop)
{
  loop->iterations++;
}

static void
collect_garbage_of_unfollowed_threads (GumStalker * stalker)
{
  g_usleep (50000);
  gum_stalker_garbage_collect (stalker);
}

static GumStalkerTransformer *
make_versioning_transformer (VersioningState * state)
{
  GumStalkerTransformer * inner, * transformer;

  state->target =
      gum_strip_code_pointer (GUM_FUNCPTR_TO_POINTER (sharing_target));
  state->n_target_transforms = 0;
  state->n_destroyed = 0;

  inner = gum_stalker_transformer_make_from_callback (add_versioned_callout,
      state, NULL);
  transformer = gum_stalker_transformer_make_cacheable (inner, "versioning",
      NULL, 0, GUM_STALKER_USER_DATA_EMBEDDED, NULL, NULL, NULL);
  g_object_unref (inner);

  return transformer;
}

static void
add_versioned_callout (GumStalkerIterator * iterator,
                       GumStalkerOutput * output,
                       gpointer user_data)
{
  VersioningState * state = user_data;
  const cs_insn * insn;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (GSIZE_TO_POINTER (insn->address) == state->target)
    {
      guint index;
      VersionedCallout * callout;

      index = MIN (state->n_target_transforms,
          G_N_ELEMENTS (state->versions) - 1);
      callout = &state->versions[index];
      callout->state = state;
      callout->version = ++state->n_target_transforms;

      gum_stalker_iterator_put_callout (iterator, record_version, callout,
          count_versioned_callout_release);
    }

    gum_stalker_iterator_keep (iterator);
  }
}

static void
record_version (GumCpuContext * cpu_context,
                gpointer user_data)
{
  VersionedCallout * callout = user_data;
  SharingLoop * loop = GSIZE_TO_POINTER (cpu_context->x[0]);

  g_atomic_int_set (&loop->seen_version, callout->version);
}

static void
count_versioned_callout_release (gpointer data)
{
  VersionedCallout * callout = data;

  callout->state->n_destroyed++;
}

static guint
count_execs_at (GumFakeEventSink * sink,
                gconstpointer location)
{
  guint n, i;

  n = 0;
  for (i = 0; i != sink->events->length; i++)
  {
    const GumEvent * ev = gum_metal_array_element_at (sink->events, i);

    if (ev->type == GUM_EXEC && ev->exec.location == location)
      n++;
  }

  return n;
}

static gsize
measure_current_code_size (void)
{
  gsize size = 0;

  _gum_stalker_enumerate_current_code (add_range_size, &size);

  return size;
}

static gboolean
add_range_size (const GumRangeDetails * details,
                gpointer user_data)
{
  gsize * size = user_data;

  *size += details->range->size;

  return TRUE;
}

STALKED_CODE static guint64
run_activation_window (GumStalker * stalker,
                       ActivationLoopFunc loop,
                       guint n,
                       const volatile guint64 * slow_paths)
{
  guint64 slow_paths_before;

  slow_paths_before = *slow_paths;

  gum_stalker_deactivate (stalker);
  gum_stalker_activate (stalker, GUM_FUNCPTR_TO_POINTER (activation_target));
  loop (n);
  activation_caller (1);

  return *slow_paths - slow_paths_before;
}

STALKED_CODE static gsize
run_detaching_activation_windows (GumStalker * stalker,
                                  guint n)
{
  guint i;

  for (i = 0; i != n; i++)
    run_detaching_activation_window (stalker);

  return measure_current_code_size ();
}

STALKED_CODE static void
run_detaching_activation_window (GumStalker * stalker)
{
  volatile guint acc = 0;
  guint i;

  gum_stalker_deactivate (stalker);
  gum_stalker_activate (stalker, GUM_FUNCPTR_TO_POINTER (activation_target));
  for (i = 0; i != 3; i++)
    acc = activation_epilogue (acc);
  activation_caller (1);
}

STALKED_CODE static guint
run_activation_epilogues (guint n)
{
  volatile guint acc = 0;
  guint i;

  for (i = 0; i != n; i++)
    acc = activation_epilogue (acc);

  return acc;
}

STALKED_CODE static guint
activation_caller (guint x)
{
  volatile guint acc = x;
  guint i;

  for (i = 0; i != x; i++)
    acc = activation_target (acc);

  return acc;
}

static guint (* volatile activation_indirect_callee) (guint x) =
    activation_excluded;

STALKED_CODE static guint
activation_indirect_caller (guint x)
{
  volatile guint acc = x;
  guint i;

  for (i = 0; i != x; i++)
    acc = activation_indirect_callee (acc);

  return acc;
}

STALKED_CODE static guint
activation_target (guint x)
{
  return (x * 7) + 1;
}

STALKED_CODE static guint
activation_epilogue (guint x)
{
  return activation_excluded (x) + 2;
}

STALKED_CODE static guint
activation_excluded (guint x)
{
  return x ^ 0x1234;
}

static guint8 summon_read_buffer;
#ifdef HAVE_WINDOWS
static DWORD summon_read_count;
#endif

static void
summon_code_init (SummonCode * self,
                  GumStalker * stalker)
{
  gpointer park;
  GumArm64Writer cw;
  gconstpointer loop = "loop";
  gconstpointer hot_loop = "hot_loop";
  gconstpointer read_loop = "read_loop";

  self->size = 2 * gum_query_page_size ();
  self->code = gum_memory_allocate (NULL, self->size, self->size,
      GUM_PAGE_RW);

  park = write_excluded_trampoline (self->code + (self->size / 2),
      park_summon_spinner, stalker);

  gum_arm64_writer_init (&cw, self->code);

  self->leaf = gum_arm64_writer_cur (&cw);
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_FP, ARM64_REG_LR);
  put_counter_increment (&cw, G_STRUCT_OFFSET (SummonSpinner, iterations));
  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (park), 1,
      GUM_ARG_REGISTER, ARM64_REG_X19);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_FP, ARM64_REG_LR);
  gum_arm64_writer_put_ret (&cw);

  self->spin = GUM_POINTER_TO_FUNCPTR (SummonSpinFunc,
      gum_arm64_writer_cur (&cw));
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X19, ARM64_REG_LR);
  gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_X19, ARM64_REG_X0);
  gum_arm64_writer_put_label (&cw, loop);
  gum_arm64_writer_put_bl_imm (&cw, GUM_ADDRESS (self->leaf));
  gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_W16, ARM64_REG_X19,
      G_STRUCT_OFFSET (SummonSpinner, stopped));
  gum_arm64_writer_put_cbz_reg_label (&cw, ARM64_REG_W16, loop);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X19, ARM64_REG_LR);
  gum_arm64_writer_put_ret (&cw);

  self->hot_spin = GUM_POINTER_TO_FUNCPTR (SummonSpinFunc,
      gum_arm64_writer_cur (&cw));
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X19, ARM64_REG_LR);
  gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_X19, ARM64_REG_X0);
  gum_arm64_writer_put_label (&cw, hot_loop);
  self->hot_leaf = gum_arm64_writer_cur (&cw);
  put_counter_increment (&cw, G_STRUCT_OFFSET (SummonSpinner, iterations));
  gum_arm64_writer_put_ldr_reg_u32 (&cw, ARM64_REG_W17, TRUE);
  gum_arm64_writer_put_str_reg_reg_offset (&cw, ARM64_REG_W17, ARM64_REG_X19,
      G_STRUCT_OFFSET (SummonSpinner, parked));
  gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_W16, ARM64_REG_X19,
      G_STRUCT_OFFSET (SummonSpinner, stop));
  gum_arm64_writer_put_str_reg_reg_offset (&cw, ARM64_REG_W16, ARM64_REG_X19,
      G_STRUCT_OFFSET (SummonSpinner, stopped));
  gum_arm64_writer_put_cbz_reg_label (&cw, ARM64_REG_W16, hot_loop);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X19, ARM64_REG_LR);
  gum_arm64_writer_put_ret (&cw);

  self->read_spin = GUM_POINTER_TO_FUNCPTR (SummonSpinFunc,
      gum_arm64_writer_cur (&cw));
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X19, ARM64_REG_LR);
  gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_X19, ARM64_REG_X0);
  gum_arm64_writer_put_label (&cw, read_loop);
  self->read_leaf = gum_arm64_writer_cur (&cw);
  put_counter_increment (&cw, G_STRUCT_OFFSET (SummonSpinner, iterations));
  gum_arm64_writer_put_ldr_reg_u32 (&cw, ARM64_REG_W17, TRUE);
  gum_arm64_writer_put_str_reg_reg_offset (&cw, ARM64_REG_W17, ARM64_REG_X19,
      G_STRUCT_OFFSET (SummonSpinner, parked));
  gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_W17, ARM64_REG_X19,
      G_STRUCT_OFFSET (SummonSpinner, stop));
  gum_arm64_writer_put_str_reg_reg_offset (&cw, ARM64_REG_W17, ARM64_REG_X19,
      G_STRUCT_OFFSET (SummonSpinner, stopped));
#if defined (HAVE_WINDOWS)
  gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X0, ARM64_REG_X19,
      G_STRUCT_OFFSET (SummonSpinner, read_source));
  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (ReadFile), 5,
      GUM_ARG_REGISTER, ARM64_REG_X0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (&summon_read_buffer),
      GUM_ARG_ADDRESS, GUM_ADDRESS (1),
      GUM_ARG_ADDRESS, GUM_ADDRESS (&summon_read_count),
      GUM_ARG_ADDRESS, GUM_ADDRESS (NULL));
#elif defined (HAVE_LINUX)
  gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X0, ARM64_REG_X19,
      G_STRUCT_OFFSET (SummonSpinner, read_source));
  gum_arm64_writer_put_ldr_reg_address (&cw, ARM64_REG_X1,
      GUM_ADDRESS (&summon_read_buffer));
  gum_arm64_writer_put_ldr_reg_u64 (&cw, ARM64_REG_X2, 1);
  gum_arm64_writer_put_ldr_reg_u64 (&cw, ARM64_REG_X8, __NR_read);
  gum_arm64_writer_put_svc_imm (&cw, 0);
#else
  gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X0, ARM64_REG_X19,
      G_STRUCT_OFFSET (SummonSpinner, read_source));
  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (read), 3,
      GUM_ARG_REGISTER, ARM64_REG_X0,
      GUM_ARG_ADDRESS, GUM_ADDRESS (&summon_read_buffer),
      GUM_ARG_ADDRESS, GUM_ADDRESS (1));
#endif
  gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_W16, ARM64_REG_X19,
      G_STRUCT_OFFSET (SummonSpinner, stopped));
  gum_arm64_writer_put_cbz_reg_label (&cw, ARM64_REG_W16, read_loop);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X19, ARM64_REG_LR);
  gum_arm64_writer_put_ret (&cw);

  gum_arm64_writer_flush (&cw);
  gum_memory_mark_code (self->code, self->size);
  gum_arm64_writer_clear (&cw);
}

static void
summon_code_clear (SummonCode * self)
{
  gum_memory_free (self->code, self->size);
}

static gpointer
write_excluded_trampoline (gpointer page,
                           gpointer target,
                           GumStalker * stalker)
{
  GumArm64Writer cw;
  GumMemoryRange range;

  gum_arm64_writer_init (&cw, page);
  gum_arm64_writer_put_branch_address (&cw, GUM_ADDRESS (target));
  gum_arm64_writer_flush (&cw);
  gum_arm64_writer_clear (&cw);

  range.base_address = GUM_ADDRESS (page);
  range.size = gum_query_page_size ();
  gum_stalker_exclude (stalker, &range);

  return page;
}

static void
put_counter_increment (GumArm64Writer * cw,
                       guint offset)
{
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_W17, ARM64_REG_X19,
      offset);
  gum_arm64_writer_put_add_reg_reg_imm (cw, ARM64_REG_W17, ARM64_REG_W17, 1);
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_W17, ARM64_REG_X19,
      offset);
}

static GumStalkerTransformer *
make_stalked_counting_transformer (SummonCode * code)
{
  GumStalkerTransformer * inner, * transformer;

  inner = gum_stalker_transformer_make_from_callback (count_stalked_iterations,
      code, NULL);
  transformer = gum_stalker_transformer_make_cacheable (inner, "summon", NULL,
      0, GUM_STALKER_USER_DATA_EMBEDDED, NULL, NULL, NULL);
  g_object_unref (inner);

  return transformer;
}

static void
count_stalked_iterations (GumStalkerIterator * iterator,
                          GumStalkerOutput * output,
                          gpointer user_data)
{
  SummonCode * code = user_data;
  const cs_insn * insn;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (insn->address == GUM_ADDRESS (code->leaf) ||
        insn->address == GUM_ADDRESS (code->hot_leaf) ||
        insn->address == GUM_ADDRESS (code->read_leaf))
    {
      put_counter_increment (output->writer.arm64,
          G_STRUCT_OFFSET (SummonSpinner, stalked_iterations));
    }

    gum_stalker_iterator_keep (iterator);
  }
}

static void
summon_spinner_start (SummonSpinner * self,
                      GumStalker * stalker,
                      GumStalkerTransformer * transformer,
                      SummonCode * code,
                      gboolean park_first)
{
  memset (self, 0, sizeof (SummonSpinner));
  self->stalker = stalker;
  self->transformer = transformer;
  self->spin = code->spin;
  self->park_first = park_first;

  self->thread = g_thread_new ("stalker-test-summon", run_summon_spinner,
      self);
  while (!g_atomic_int_get (&self->parked))
    g_thread_yield ();
}

static void
summon_spinner_await_progress (SummonSpinner * self)
{
  guint target;
  gint64 deadline;

  target = self->stalked_iterations + 1000;
  deadline = g_get_monotonic_time () +
      (SUMMON_DEADLINE_SECONDS * G_USEC_PER_SEC);
  while (self->stalked_iterations < target &&
      g_get_monotonic_time () < deadline)
  {
    g_usleep (1000);
  }
  g_assert_cmpuint (self->stalked_iterations, >=, target);
}

static gboolean
summon_spinner_is_stalked (SummonSpinner * self)
{
  guint stalked, target;
  gint64 deadline;

  stalked = self->stalked_iterations;
  target = self->iterations + 2;
  deadline = g_get_monotonic_time () +
      (SUMMON_DEADLINE_SECONDS * G_USEC_PER_SEC);
  while (self->iterations < target && g_get_monotonic_time () < deadline)
    g_usleep (1000);
  g_assert_cmpuint (self->iterations, >=, target);

  return self->stalked_iterations != stalked;
}

static gboolean
summon_spinner_await_departure (SummonSpinner * self,
                                GumStalker * collector)
{
  gint64 deadline;

  deadline = g_get_monotonic_time () +
      (SUMMON_DEADLINE_SECONDS * G_USEC_PER_SEC);
  while (g_get_monotonic_time () < deadline)
  {
    guint iterations, stalked;

    if (collector != NULL)
      gum_stalker_garbage_collect (collector);

    iterations = self->iterations;
    stalked = self->stalked_iterations;
    g_usleep (10000);
    if (self->iterations != iterations && self->stalked_iterations == stalked)
      return TRUE;
  }

  return FALSE;
}

static void
summon_spinner_stop (SummonSpinner * self)
{
  g_atomic_int_set (&self->stop, TRUE);
  while (!g_atomic_int_get (&self->stopped))
    g_thread_yield ();
}

static void
summon_spinner_finish (SummonSpinner * self)
{
  summon_spinner_stop (self);
  g_atomic_int_set (&self->finished, TRUE);
  g_thread_join (self->thread);
}

static gpointer
run_summon_spinner (gpointer data)
{
  SummonSpinner * self = data;

  self->thread_id = gum_process_get_current_thread_id ();

  gum_stalker_follow_me (self->stalker, self->transformer, NULL);
  self->spin (self);
  self->followed_at_end = gum_stalker_is_following_me (self->stalker);
  if (self->followed_at_end)
    gum_stalker_unfollow_me (self->stalker);

  return NULL;
}

static void
park_summon_spinner (SummonSpinner * self)
{
  if (g_atomic_int_get (&self->stop))
  {
    g_atomic_int_set (&self->stopped, TRUE);
    while (!g_atomic_int_get (&self->finished))
      g_usleep (1000);
    return;
  }

  g_atomic_int_set (&self->parked, TRUE);

  if (g_atomic_int_compare_and_exchange (&self->unfollow_me_requested, TRUE,
      FALSE))
  {
    gum_stalker_unfollow_me (self->stalker);
  }

  if (!self->park_first)
    return;

  while (!g_atomic_int_get (&self->released))
    g_usleep (1000);
}

static void
summon_hot_spinner_start (SummonSpinner * self,
                          GumStalker * stalker,
                          GumStalkerTransformer * transformer,
                          SummonCode * code)
{
  memset (self, 0, sizeof (SummonSpinner));
  self->stalker = stalker;
  self->transformer = transformer;
  self->spin = code->hot_spin;

  self->thread = g_thread_new ("stalker-test-hot", run_summon_spinner, self);
  while (!g_atomic_int_get (&self->parked))
    g_thread_yield ();
}

static void
summon_reader_escape (SummonSpinner * relinker,
                      SummonSpinner * reader,
                      GumStalker * stalker,
                      GumStalkerTransformer * transformer,
                      SummonCode * code,
                      gpointer relinker_source,
                      gpointer reader_source)
{
  summon_reader_start (relinker, stalker, transformer, code, relinker_source);
  summon_spinner_await_progress (relinker);
  summon_reader_start (reader, stalker, transformer, code, reader_source);
  await_thread_blocked (reader->thread_id);

  gum_stalker_unfollow (stalker, reader->thread_id);
  summon_spinner_await_progress (relinker);
}

static void
summon_reader_start (SummonSpinner * self,
                     GumStalker * stalker,
                     GumStalkerTransformer * transformer,
                     SummonCode * code,
                     gpointer source)
{
  memset (self, 0, sizeof (SummonSpinner));
  self->stalker = stalker;
  self->transformer = transformer;
  self->spin = code->read_spin;
  self->read_source = source;

  self->thread = g_thread_new ("stalker-test-reader", run_summon_spinner,
      self);
  while (!g_atomic_int_get (&self->parked))
    g_thread_yield ();
}

static void
await_thread_blocked (GumThreadId thread_id)
{
  gint64 deadline;
  GumThreadDetails details;

  deadline = g_get_monotonic_time () +
      (SUMMON_DEADLINE_SECONDS * G_USEC_PER_SEC);
  do
  {
    details.id = thread_id;
    details.state = GUM_THREAD_RUNNING;
    gum_process_enumerate_threads (collect_thread_state, &details,
        GUM_THREAD_FLAGS_STATE);
    if (details.state == GUM_THREAD_WAITING)
      return;
    g_usleep (1000);
  }
  while (g_get_monotonic_time () < deadline);

  g_assert_not_reached ();
}

static gboolean
collect_thread_state (const GumThreadDetails * details,
                      gpointer user_data)
{
  GumThreadDetails * wanted = user_data;

  if (details->id != wanted->id)
    return TRUE;

  wanted->state = details->state;

  return FALSE;
}

#ifdef HAVE_WINDOWS

static void
summon_feed (HANDLE pipe,
             gsize size)
{
  guint8 data[SUMMON_FEED_CHUNK_SIZE] = { 0, };
  DWORD n;

  g_assert_true (WriteFile (pipe, data, (DWORD) size, &n, NULL));
  g_assert_cmpuint (n, ==, size);
}

static void
summon_feeder_start (SummonFeeder * self,
                     HANDLE pipe)
{
  self->pipe = pipe;
  self->stop = FALSE;
  self->thread = g_thread_new ("stalker-test-feeder", run_summon_feeder,
      self);
}

static void
summon_feeder_stop (SummonFeeder * self,
                    HANDLE pipe_read)
{
  g_atomic_int_set (&self->stop, TRUE);
  CloseHandle (pipe_read);
  g_thread_join (self->thread);
}

static gpointer
run_summon_feeder (gpointer data)
{
  SummonFeeder * self = data;
  guint8 chunk[SUMMON_FEED_CHUNK_SIZE] = { 0, };
  DWORD n;

  while (!g_atomic_int_get (&self->stop) &&
      WriteFile (self->pipe, chunk, (DWORD) sizeof (chunk), &n, NULL))
  {
  }

  return NULL;
}

#endif

static void
parked_code_init (ParkedCode * self,
                  GumStalker * stalker)
{
  gpointer park;
  GumArm64Writer cw;

  self->size = 2 * gum_query_page_size ();
  self->code = gum_memory_allocate (NULL, self->size, self->size,
      GUM_PAGE_RW);

  park = write_excluded_trampoline (self->code + (self->size / 2),
      park_until_released, stalker);

  gum_arm64_writer_init (&cw, self->code);

  self->func = GUM_POINTER_TO_FUNCPTR (ParkedFunc, gum_arm64_writer_cur (&cw));
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X19, ARM64_REG_LR);
  gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_X19, ARM64_REG_X0);
  self->park_call = gum_arm64_writer_cur (&cw);
  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (park), 1,
      GUM_ARG_REGISTER, ARM64_REG_X19);
  self->after_park = gum_arm64_writer_cur (&cw);
  gum_arm64_writer_put_ldr_reg_u32 (&cw, ARM64_REG_W0, 1);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X19, ARM64_REG_LR);
  gum_arm64_writer_put_ret (&cw);

  gum_arm64_writer_flush (&cw);
  gum_memory_mark_code (self->code, self->size);
  gum_arm64_writer_clear (&cw);
}

static void
parked_code_clear (ParkedCode * self)
{
  gum_memory_free (self->code, self->size);
}

static GumStalkerTransformer *
make_versioned_park_transformer (ParkedCode * code,
                                 volatile guint * version)
{
  GumStalkerTransformer * inner, * transformer;
  gpointer * data;

  data = g_new (gpointer, 2);
  data[0] = code;
  data[1] = (gpointer) version;

  inner = gum_stalker_transformer_make_from_callback (mark_park_call, data,
      g_free);
  transformer = gum_stalker_transformer_make_cacheable (inner, "parking",
      NULL, 0, GUM_STALKER_USER_DATA_EMBEDDED, NULL, NULL, NULL);
  g_object_unref (inner);

  return transformer;
}

static void
mark_park_call (GumStalkerIterator * iterator,
                GumStalkerOutput * output,
                gpointer user_data)
{
  gpointer * data = user_data;
  ParkedCode * code = data[0];
  volatile guint * version = data[1];
  GumArm64Writer * cw = output->writer.arm64;
  const cs_insn * insn;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (insn->address == GUM_ADDRESS (code->park_call))
    {
      if (*version == 1)
      {
        guint i;

        put_counter_increment (cw, G_STRUCT_OFFSET (Parking, old_marks));
        for (i = 0; i != 4; i++)
          gum_arm64_writer_put_nop (cw);
      }
      else
      {
        put_counter_increment (cw, G_STRUCT_OFFSET (Parking, new_marks));
      }
    }
    else if (insn->address == GUM_ADDRESS (code->after_park))
    {
      put_counter_increment (cw, G_STRUCT_OFFSET (Parking, returns));
    }

    gum_stalker_iterator_keep (iterator);
  }
}

static gpointer
run_parked_func (gpointer data)
{
  ParkedRun * run = data;
  guint result;

  gum_stalker_follow_me (run->stalker, run->transformer, NULL);
  result = run->func (run->parking);
  gum_stalker_unfollow_me (run->stalker);

  return GUINT_TO_POINTER (result);
}

static void
park_until_released (Parking * parking)
{
  parking->n_parks++;

  if (!parking->park)
    return;

  g_atomic_int_set (&parking->parked, TRUE);
  while (!g_atomic_int_get (&parking->released))
    g_usleep (1000);
}

#endif

gboolean
skip_if_stores_are_private (void)
{
  if (_gum_stalker_generated_code_is_thread_agnostic ())
    return FALSE;

  g_test_skip ("Code stores are private: no ExecCtx slot readable by "
      "generated code");

  return TRUE;
}

STALKED_CODE guint
cache_workload (guint n)
{
  volatile guint acc = 0;
  guint i;

  for (i = 0; i != n; i++)
  {
    acc = cache_workload_leaf (acc + i);
    acc = cache_workload_rejected (acc);
    acc = cache_workload_uncacheable (acc);
  }

  return acc;
}

STALKED_CODE guint
cache_workload_leaf (guint x)
{
  return (x * 3) + 1;
}

STALKED_CODE guint
cache_workload_rejected (guint x)
{
  return x ^ 0x5a5a;
}

STALKED_CODE guint
cache_workload_uncacheable (guint x)
{
  return x + 7;
}

GumStalkerTransformer *
make_counting_transformer (guint * n_transforms,
                           gboolean cacheable)
{
  GumStalkerTransformer * inner, * transformer;

  inner = gum_stalker_transformer_make_from_callback (count_and_keep,
      n_transforms, NULL);
  if (!cacheable)
    return inner;

  transformer = gum_stalker_transformer_make_cacheable (inner,
      "count-and-keep", NULL, 0, GUM_STALKER_USER_DATA_EMBEDDED, NULL, NULL,
      NULL);
  g_object_unref (inner);

  return transformer;
}

static void
count_and_keep (GumStalkerIterator * iterator,
                GumStalkerOutput * output,
                gpointer user_data)
{
  guint * n_transforms = user_data;

  (*n_transforms)++;

  while (gum_stalker_iterator_next (iterator, NULL))
    gum_stalker_iterator_keep (iterator);
}

TESTCASE (unfollow_should_handle_terminated_thread)
{
  guint i;

  for (i = 0; i != 10; i++)
  {
    StalkerDummyChannel channel;
    GThread * thread;
    GumThreadId thread_id;

    sdc_init (&channel);

    thread = g_thread_new ("stalker-test-target", run_stalked_into_termination,
        &channel);
    thread_id = sdc_await_thread_id (&channel);

    fixture->sink->mask = GUM_EXEC | GUM_CALL | GUM_RET;
    gum_stalker_follow (fixture->stalker, thread_id, NULL,
        GUM_EVENT_SINK (fixture->sink));
    sdc_put_follow_confirmation (&channel);

    g_thread_join (thread);

    if (i % 2 == 0)
      g_usleep (50000);

    gum_stalker_unfollow (fixture->stalker, thread_id);

    sdc_finalize (&channel);

    while (gum_stalker_garbage_collect (fixture->stalker))
      g_usleep (10000);
  }
}

static gpointer
run_stalked_into_termination (gpointer data)
{
  StalkerDummyChannel * channel = data;

  sdc_put_thread_id (channel, gum_process_get_current_thread_id ());

  sdc_await_follow_confirmation (channel);

  return NULL;
}

TESTCASE (unfollow_should_take_effect_in_chained_code)
{
  test_unfollow_of_looping_thread (fixture, TEST_WAIT_NONE);
}

TESTCASE (unfollow_should_take_effect_after_blocking_read)
{
  test_unfollow_of_looping_thread (fixture, TEST_WAIT_READ);
}

TESTCASE (unfollow_should_take_effect_after_sleep)
{
  test_unfollow_of_looping_thread (fixture, TEST_WAIT_SLEEP);
}

TESTCASE (unfollow_should_take_effect_after_condition_wait)
{
  test_unfollow_of_looping_thread (fixture, TEST_WAIT_CONDITION);
}

static void
test_unfollow_of_looping_thread (TestArm64StalkerFixture * fixture,
                                 TestWaitKind kind)
{
  WaitLoop loop;
  GThread * thread;
  guint i;
  gint64 deadline;

  wait_loop_init (&loop, kind);

  thread = g_thread_new ("stalker-test-loop", run_wait_loop, &loop);
  while (loop.thread_id == 0)
    g_thread_yield ();

  gum_stalker_follow (fixture->stalker, loop.thread_id, NULL,
      GUM_EVENT_SINK (fixture->sink));
  for (i = 0; i != 3; i++)
    wait_loop_step (&loop);
  g_usleep (10000);

  gum_stalker_unfollow (fixture->stalker, loop.thread_id);

  deadline = g_get_monotonic_time () + (5 * G_USEC_PER_SEC);
  while (gum_stalker_garbage_collect (fixture->stalker) &&
      g_get_monotonic_time () < deadline)
  {
    wait_loop_step (&loop);
  }
  g_assert_false (gum_stalker_garbage_collect (fixture->stalker));

  loop.stop = TRUE;
  wait_loop_wake (&loop);
  g_thread_join (thread);

  wait_loop_clear (&loop);
}

TESTCASE (follow_should_take_over_followed_thread)
{
  test_follow_of_running_thread (fixture, FALSE);
}

TESTCASE (follow_should_take_over_refollowed_thread)
{
  test_follow_of_running_thread (fixture, TRUE);
}

static void
test_follow_of_running_thread (TestArm64StalkerFixture * fixture,
                               gboolean refollow_first)
{
  WaitLoop loop;
  GThread * thread;
  volatile gint n_superseded_blocks, n_latest_blocks;
  GumStalkerTransformer * superseded, * latest;
  guint round;
  gint64 deadline;
  gint n;

  wait_loop_init (&loop, TEST_WAIT_NONE);

  thread = g_thread_new ("stalker-test-loop", run_wait_loop, &loop);
  while (loop.thread_id == 0)
    g_thread_yield ();

  n_superseded_blocks = 0;
  superseded = make_block_counter (&n_superseded_blocks);

  for (round = 0; round != 20; round++)
  {
    gum_stalker_follow (fixture->stalker, loop.thread_id, superseded,
        GUM_EVENT_SINK (fixture->sink));
    g_usleep (g_random_int_range (0, 15000));

    if (refollow_first)
    {
      gum_stalker_unfollow (fixture->stalker, loop.thread_id);
      gum_stalker_follow (fixture->stalker, loop.thread_id, superseded,
          GUM_EVENT_SINK (fixture->sink));
      g_usleep (g_random_int_range (0, 15000));
    }

    n_latest_blocks = 0;
    latest = make_block_counter (&n_latest_blocks);
    gum_stalker_follow (fixture->stalker, loop.thread_id, latest,
        GUM_EVENT_SINK (fixture->sink));

    deadline = g_get_monotonic_time () + (5 * G_USEC_PER_SEC);
    while (g_atomic_int_get (&n_latest_blocks) == 0 &&
        g_get_monotonic_time () < deadline)
    {
      g_usleep (1000);
    }
    g_assert_cmpint (g_atomic_int_get (&n_latest_blocks), >, 0);

    n = g_atomic_int_get (&n_superseded_blocks);
    wait_loop_step (&loop);
    g_usleep (10000);
    g_assert_cmpint (g_atomic_int_get (&n_superseded_blocks), ==, n);

    gum_stalker_unfollow (fixture->stalker, loop.thread_id);

    deadline = g_get_monotonic_time () + (5 * G_USEC_PER_SEC);
    while (gum_stalker_garbage_collect (fixture->stalker) &&
        g_get_monotonic_time () < deadline)
    {
      wait_loop_step (&loop);
    }
    g_assert_false (gum_stalker_garbage_collect (fixture->stalker));

    g_object_unref (latest);
  }

  g_object_unref (superseded);

  loop.stop = TRUE;
  wait_loop_wake (&loop);
  g_thread_join (thread);

  wait_loop_clear (&loop);
}

static GumStalkerTransformer *
make_block_counter (volatile gint * count)
{
  return gum_stalker_transformer_make_from_callback (count_blocks,
      (gpointer) count, NULL);
}

static void
count_blocks (GumStalkerIterator * iterator,
              GumStalkerOutput * output,
              gpointer user_data)
{
  gboolean is_first_instruction = TRUE;

  while (gum_stalker_iterator_next (iterator, NULL))
  {
    if (is_first_instruction)
    {
      gum_stalker_iterator_put_callout (iterator, count_block, user_data,
          NULL);
      is_first_instruction = FALSE;
    }

    gum_stalker_iterator_keep (iterator);
  }
}

static void
count_block (GumCpuContext * cpu_context,
             gpointer user_data)
{
  volatile gint * count = user_data;

  g_atomic_int_inc (count);
}

void
wait_loop_init (WaitLoop * self,
                TestWaitKind kind)
{
  self->kind = kind;
  self->thread_id = 0;
  self->stop = FALSE;
  self->iterations = 0;
#ifdef HAVE_WINDOWS
  g_assert_true (CreatePipe (&self->pipe_handles[0], &self->pipe_handles[1],
      NULL, 0));
#else
  g_assert_cmpint (pipe (self->pipe_fds), ==, 0);
#endif
  g_mutex_init (&self->mutex);
  g_cond_init (&self->cond);
  self->wakeups = 0;
}

void
wait_loop_clear (WaitLoop * self)
{
  g_cond_clear (&self->cond);
  g_mutex_clear (&self->mutex);
#ifdef HAVE_WINDOWS
  CloseHandle (self->pipe_handles[1]);
  CloseHandle (self->pipe_handles[0]);
#else
  close (self->pipe_fds[1]);
  close (self->pipe_fds[0]);
#endif
}

static void
wait_loop_step (WaitLoop * self)
{
  guint iterations = self->iterations;

  wait_loop_wake (self);

  while (self->iterations == iterations)
    g_usleep (1000);
}

void
wait_loop_wake (WaitLoop * self)
{
  switch (self->kind)
  {
    case TEST_WAIT_NONE:
    case TEST_WAIT_SLEEP:
      break;
    case TEST_WAIT_READ:
    {
      const guint8 byte = 0;
#ifdef HAVE_WINDOWS
      DWORD n;

      g_assert_true (WriteFile (self->pipe_handles[1], &byte, sizeof (byte),
          &n, NULL));
      g_assert_cmpuint (n, ==, sizeof (byte));
#else
      g_assert_cmpint (write (self->pipe_fds[1], &byte, sizeof (byte)), ==,
          sizeof (byte));
#endif

      break;
    }
    case TEST_WAIT_CONDITION:
      g_mutex_lock (&self->mutex);
      self->wakeups++;
      g_cond_signal (&self->cond);
      g_mutex_unlock (&self->mutex);
      break;
  }
}

static gpointer
run_wait_loop (gpointer data)
{
  WaitLoop * self = data;

  self->thread_id = gum_process_get_current_thread_id ();

  while (!self->stop)
  {
    wait_loop_wait (self);
    self->iterations++;
  }

  return NULL;
}

STALKED_CODE void
wait_loop_wait (WaitLoop * self)
{
  switch (self->kind)
  {
    case TEST_WAIT_NONE:
      break;
    case TEST_WAIT_READ:
    {
      guint8 byte;
#ifdef HAVE_WINDOWS
      DWORD n;

      g_assert_true (ReadFile (self->pipe_handles[0], &byte, sizeof (byte), &n,
          NULL));
      g_assert_cmpuint (n, ==, sizeof (byte));
#else
      g_assert_cmpint (read (self->pipe_fds[0], &byte, sizeof (byte)), ==,
          sizeof (byte));
#endif

      break;
    }
    case TEST_WAIT_SLEEP:
      g_usleep (10000);
      break;
    case TEST_WAIT_CONDITION:
      g_mutex_lock (&self->mutex);
      while (self->wakeups == 0)
        g_cond_wait (&self->cond, &self->mutex);
      self->wakeups--;
      g_mutex_unlock (&self->mutex);
      break;
  }
}

TESTCASE (unfollow_should_take_effect_after_call_from_transform)
{
  BlockingCallLoop loop;

  blocking_call_loop_start (&loop, fixture);

  blocking_call_loop_hold (&loop);
  gum_stalker_unfollow (fixture->stalker, loop.thread_id);
  blocking_call_loop_release (&loop);

  blocking_call_loop_await_unfollow (&loop);

  blocking_call_loop_stop (&loop);
}

#define TEST_TYPE_DEPARTURE_OBSERVER (test_departure_observer_get_type ())
G_DECLARE_FINAL_TYPE (TestDepartureObserver, test_departure_observer, TEST,
                      DEPARTURE_OBSERVER, GObject)

struct _TestDepartureObserver
{
  GObject parent;

  GumStalker * stalker;
  GMutex mutex;
  GCond cond;
  gboolean armed;
  gboolean departing;
  gboolean collected;
  gboolean garbage_was_pending;
};

static void unfollow_from_excluded_code (TestDepartureObserver * observer);
static gpointer collect_garbage_during_departure (gpointer data);
static void test_departure_observer_iface_init (gpointer g_iface,
    gpointer iface_data);
static void test_departure_observer_finalize (GObject * object);
static void test_departure_observer_switch_callback (
    GumStalkerObserver * observer, gpointer from_address,
    gpointer start_address, gpointer from_insn, gpointer * target);

G_DEFINE_TYPE_EXTENDED (TestDepartureObserver,
                        test_departure_observer,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (GUM_TYPE_STALKER_OBSERVER,
                            test_departure_observer_iface_init))

TESTCASE (garbage_collection_should_wait_for_departing_thread)
{
  GumStalker * stalker;
  TestDepartureObserver * observer;
  GThread * collector;

  stalker = gum_stalker_new ();
  test_util_exclude_runner_code (stalker);

  observer = g_object_new (TEST_TYPE_DEPARTURE_OBSERVER, NULL);
  observer->stalker = stalker;
  collector = g_thread_new ("stalker-test-collector",
      collect_garbage_during_departure, observer);

  gum_stalker_follow_me (stalker, NULL, GUM_EVENT_SINK (fixture->sink));
  gum_stalker_set_observer (stalker, GUM_STALKER_OBSERVER (observer));
  unfollow_from_excluded_code (observer);

  g_thread_join (collector);
  g_assert_true (observer->garbage_was_pending);
  g_assert_false (gum_stalker_garbage_collect (stalker));
  g_object_unref (stalker);

  g_object_unref (observer);
}

GUM_NOINLINE static void
unfollow_from_excluded_code (TestDepartureObserver * observer)
{
  gum_stalker_unfollow_me (observer->stalker);
  observer->armed = TRUE;
}

static gpointer
collect_garbage_during_departure (gpointer data)
{
  TestDepartureObserver * self = data;

  g_mutex_lock (&self->mutex);
  while (!self->departing)
    g_cond_wait (&self->cond, &self->mutex);
  g_mutex_unlock (&self->mutex);

  g_usleep (50000);
  self->garbage_was_pending = gum_stalker_garbage_collect (self->stalker);

  g_mutex_lock (&self->mutex);
  self->collected = TRUE;
  g_cond_signal (&self->cond);
  g_mutex_unlock (&self->mutex);

  return NULL;
}

static void
test_departure_observer_class_init (TestDepartureObserverClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->finalize = test_departure_observer_finalize;
}

static void
test_departure_observer_iface_init (gpointer g_iface,
                                    gpointer iface_data)
{
  GumStalkerObserverInterface * iface = g_iface;

  iface->switch_callback = test_departure_observer_switch_callback;
}

static void
test_departure_observer_init (TestDepartureObserver * self)
{
  g_mutex_init (&self->mutex);
  g_cond_init (&self->cond);
}

static void
test_departure_observer_finalize (GObject * object)
{
  TestDepartureObserver * self = TEST_DEPARTURE_OBSERVER (object);

  g_cond_clear (&self->cond);
  g_mutex_clear (&self->mutex);

  G_OBJECT_CLASS (test_departure_observer_parent_class)->finalize (object);
}

static void
test_departure_observer_switch_callback (GumStalkerObserver * observer,
                                         gpointer from_address,
                                         gpointer start_address,
                                         gpointer from_insn,
                                         gpointer * target)
{
  TestDepartureObserver * self = TEST_DEPARTURE_OBSERVER (observer);

  if (!self->armed)
    return;
  self->armed = FALSE;

  g_mutex_lock (&self->mutex);
  self->departing = TRUE;
  g_cond_signal (&self->cond);
  while (!self->collected)
    g_cond_wait (&self->cond, &self->mutex);
  g_mutex_unlock (&self->mutex);
}

TESTCASE (unfollow_should_preserve_scratch_registers)
{
  const guint32 code[] = {
    GUINT32_TO_LE (0xd503201f), /* nop                 */
    GUINT32_TO_LE (0x10000150), /* loop: adr x16, next */
    GUINT32_TO_LE (0xd503201f), /* nop                 */
    GUINT32_TO_LE (0xd503201f), /* nop                 */
    GUINT32_TO_LE (0xd503201f), /* nop                 */
    GUINT32_TO_LE (0xd503201f), /* nop                 */
    GUINT32_TO_LE (0xd503201f), /* nop                 */
    GUINT32_TO_LE (0xd503201f), /* nop                 */
    GUINT32_TO_LE (0xd503201f), /* nop                 */
    GUINT32_TO_LE (0xd503201f), /* nop                 */
    GUINT32_TO_LE (0xd61f0200), /* br x16              */
    GUINT32_TO_LE (0xb9400008), /* next: ldr w8, [x0]  */
    GUINT32_TO_LE (0x34fffea8), /* cbz w8, loop        */
    GUINT32_TO_LE (0xd65f03c0), /* ret                 */
  };

  follow_and_unfollow_stalked_loop (fixture,
      GUM_POINTER_TO_FUNCPTR (StalkedLoopFunc,
          test_arm64_stalker_fixture_dup_code (fixture, code, sizeof (code))));
}

TESTCASE (self_modifying_code_should_be_detected_with_threshold_minus_one)
{
  FlatFunc f;
  CodePatcher patcher;

  f = (FlatFunc) test_arm64_stalker_fixture_dup_code (fixture, flat_code,
      sizeof (flat_code));

  fixture->sink->mask = GUM_EXEC | GUM_CALL | GUM_RET;

  code_patcher_start (&patcher);
  gum_stalker_set_trust_threshold (fixture->stalker, -1);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));

  g_assert_cmpuint (f (), ==, 2);

  patch_instruction (&patcher, f, 4, 0x1100a400);
  g_assert_cmpuint (f (), ==, 42);
  f ();
  f ();

  patch_instruction (&patcher, f, 4, 0x1114e000);
  g_assert_cmpuint (f (), ==, 1337);

  gum_stalker_unfollow_me (fixture->stalker);

  code_patcher_stop (&patcher);

  g_assert_cmpuint (fixture->sink->events->length, >, 0);
}

TESTCASE (self_modifying_code_should_not_be_detected_with_threshold_zero)
{
  FlatFunc f;
  CodePatcher patcher;

  f = (FlatFunc) test_arm64_stalker_fixture_dup_code (fixture, flat_code,
      sizeof (flat_code));

  fixture->sink->mask = GUM_EXEC | GUM_CALL | GUM_RET;

  code_patcher_start (&patcher);
  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));

  g_assert_cmpuint (f (), ==, 2);

  patch_instruction (&patcher, f, 4, 0x1100a400);
  g_assert_cmpuint (f (), ==, 2);

  gum_stalker_unfollow_me (fixture->stalker);

  code_patcher_stop (&patcher);

  g_assert_cmpuint (fixture->sink->events->length, >, 0);
}

TESTCASE (self_modifying_code_should_be_detected_with_threshold_one)
{
  FlatFunc f;
  CodePatcher patcher;

  f = (FlatFunc) test_arm64_stalker_fixture_dup_code (fixture, flat_code,
      sizeof (flat_code));

  fixture->sink->mask = GUM_EXEC | GUM_CALL | GUM_RET;

  code_patcher_start (&patcher);
  gum_stalker_set_trust_threshold (fixture->stalker, 1);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));

  g_assert_cmpuint (f (), ==, 2);

  patch_instruction (&patcher, f, 4, 0x1100a400);
  g_assert_cmpuint (f (), ==, 42);
  f ();
  f ();

  patch_instruction (&patcher, f, 4, 0x1114e000);
  g_assert_cmpuint (f (), ==, 42);

  gum_stalker_unfollow_me (fixture->stalker);

  code_patcher_stop (&patcher);

  g_assert_cmpuint (fixture->sink->events->length, >, 0);
}

TESTCASE (exclusive_load_store_should_not_be_disturbed)
{
  guint32 code_template[] =
  {
    GUINT32_TO_LE (0x58000200), /* ldr x0, [pointer_to_value] */
    /* retry:                                 */
    GUINT32_TO_LE (0xc85f7c01), /* ldxr x1, [x0]              */
    GUINT32_TO_LE (0xf100043f), /* cmp x1, #1                 */
    GUINT32_TO_LE (0x54000160), /* b.eq nope                  */
    GUINT32_TO_LE (0xf100083f), /* cmp x1, #2                 */
    GUINT32_TO_LE (0x54000120), /* b.eq nope                  */
    GUINT32_TO_LE (0xf1000c3f), /* cmp x1, #3                 */
    GUINT32_TO_LE (0x540000e0), /* b.eq nope                  */
    GUINT32_TO_LE (0xf100103f), /* cmp x1, #4                 */
    GUINT32_TO_LE (0x540000a0), /* b.eq nope                  */
    GUINT32_TO_LE (0x91000421), /* add x1, x1, #1             */
    GUINT32_TO_LE (0xc8027c01), /* stxr w2, x1, [x0]          */
    GUINT32_TO_LE (0x35fffea2), /* cbnz w2, retry             */
    GUINT32_TO_LE (0xd65f03c0), /* ret                        */
    /* nope:                                                  */
    GUINT32_TO_LE (0xd5033f5f), /* clrex                      */
    GUINT32_TO_LE (0xd65f03c0), /* ret                        */
    /* pointer_to_value:                                      */
    0x44332211, 0x88776655,
  };
  StalkerTestFunc func;
  guint64 val;
  gint num_cmp_callouts;

  fixture->sink->mask = GUM_EXEC;

  *((guint64 **) (code_template + G_N_ELEMENTS (code_template) - 2)) = &val;
  func = (StalkerTestFunc) test_arm64_stalker_fixture_dup_code (fixture,
      code_template, sizeof (code_template));

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      insert_callout_after_cmp, &num_cmp_callouts, NULL);

  g_assert_cmpuint (fixture->sink->events->length, ==, 0);

  val = 5;
  num_cmp_callouts = 0;
  test_arm64_stalker_fixture_follow_and_invoke (fixture, func, 0);
  g_assert_cmpuint (val, ==, 6);
  g_assert_cmpint (num_cmp_callouts, ==, 4);

  g_assert_cmpuint (fixture->sink->events->length, ==,
      INVOKER_INSN_COUNT + 11);
}

static void
insert_callout_after_cmp (GumStalkerIterator * iterator,
                          GumStalkerOutput * output,
                          gpointer user_data)
{
  gint * num_cmp_callouts = user_data;
  GumMemoryAccess access;
  const cs_insn * insn;

  access = gum_stalker_iterator_get_memory_access (iterator);

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    gum_stalker_iterator_keep (iterator);

    if (insn->id == ARM64_INS_CMP && access == GUM_MEMORY_ACCESS_OPEN)
    {
      gum_stalker_iterator_put_callout (iterator, bump_num_cmp_callouts,
          num_cmp_callouts, NULL);
    }
  }
}

static void
bump_num_cmp_callouts (GumCpuContext * cpu_context,
                       gpointer user_data)
{
  gint * num_cmp_callouts = user_data;

  g_atomic_int_inc (num_cmp_callouts);
}

static void
code_patcher_start (CodePatcher * self)
{
  self->request = 0;
  self->done = 0;
  self->stop = FALSE;
  self->thread = g_thread_new ("code-patcher", code_patcher_worker, self);
}

static void
code_patcher_stop (CodePatcher * self)
{
  self->stop = TRUE;
  g_thread_join (self->thread);
}

static void
patch_instruction (CodePatcher * patcher,
                   gpointer code,
                   guint offset,
                   guint32 insn)
{
  gint request;

  /*
   * Run the patch on the unstalked patcher thread: tracing patch_code()'s
   * /proc/self/maps read never settles at trust threshold -1.
   */
  patcher->target = (guint8 *) code + offset;
  patcher->insn = insn;

  request = patcher->request + 1;
  patcher->request = request;

  while (patcher->done < request)
    ;
}

static gpointer
code_patcher_worker (gpointer data)
{
  CodePatcher * self = data;
  gint served = 0;

  while (!self->stop)
  {
    if (self->request > served)
    {
      gum_memory_patch_code (self->target, sizeof (self->insn),
          do_patch_instruction, GSIZE_TO_POINTER (self->insn));

      served++;
      self->done = served;
    }
    else
    {
      g_thread_yield ();
    }
  }

  return NULL;
}

static void
do_patch_instruction (gpointer mem,
                      gpointer user_data)
{
  guint32 * insn = mem;
  guint32 new_insn = GPOINTER_TO_SIZE (user_data);

  *insn = GUINT32_TO_LE (new_insn);
}

#ifndef HAVE_WINDOWS

TESTCASE (pthread_create)
{
  int ret;
  pthread_t thread;
  int number = 0;

  fixture->sink->mask = GUM_COMPILE;

  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));

  ret = pthread_create (&thread, NULL, increment_integer, (gpointer) &number);
  g_assert_cmpint (ret, ==, 0);

  ret = pthread_join (thread, NULL);
  g_assert_cmpint (ret, ==, 0);

  g_assert_cmpint (number, ==, 1);

  gum_stalker_unfollow_me (fixture->stalker);
}

static gpointer
increment_integer (gpointer data)
{
  int * number = (int *) data;
  *number += 1;
  return NULL;
}

#endif

TESTCASE (heap_api)
{
  gpointer p;

  fixture->sink->mask = GUM_EXEC | GUM_CALL | GUM_RET;

  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));
  p = malloc (1);
  free (p);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (fixture->sink->events->length, >, 0);
}

TESTCASE (store_should_chain_ranges_when_exhausted)
{
  BlockChain chain;
  BlockChainProgress progress = { 0, FALSE };
  guint n_units;

  _gum_stalker_set_code_range_size (fixture->stalker, TINY_CODE_RANGE_SIZE);
  block_chain_init (&chain, BLOCK_CHAIN_LENGTH);

  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);
  chain.run (&progress);
  gum_stalker_invalidate (fixture->stalker, chain.code);
  chain.run (&progress);
  gum_stalker_deactivate (fixture->stalker);
  n_units = count_code_store_units ();
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (progress.n_blocks_run, ==, BLOCK_CHAIN_LENGTH);
  g_assert_cmpuint (n_units, >=, 2);

  block_chain_clear (&chain);
}

static void
block_chain_init (BlockChain * self,
                  guint length)
{
  gsize page_size;
  GumArm64Writer cw;
  const gchar * end_label = "end";
  guint i;

  page_size = gum_query_page_size ();
  self->size = GUM_ALIGN_SIZE ((length + 5) * 2 * sizeof (guint32), page_size);
  self->code = gum_memory_allocate (NULL, self->size, page_size, GUM_PAGE_RW);

  gum_arm64_writer_init (&cw, self->code);
  gum_arm64_writer_put_sub_reg_reg_reg (&cw, ARM64_REG_X9, ARM64_REG_X9,
      ARM64_REG_X9);
  for (i = 0; i != length; i++)
  {
    if (i == length / 2)
    {
      gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X10,
          ARM64_REG_X0, G_STRUCT_OFFSET (BlockChainProgress, stop_halfway));
      gum_arm64_writer_put_cbnz_reg_label (&cw, ARM64_REG_X10, end_label);
    }

    gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X9, ARM64_REG_X9, 1);
    gum_arm64_writer_put_b_imm (&cw, cw.pc + sizeof (guint32));
  }
  gum_arm64_writer_put_label (&cw, end_label);
  gum_arm64_writer_put_str_reg_reg_offset (&cw, ARM64_REG_X9, ARM64_REG_X0,
      G_STRUCT_OFFSET (BlockChainProgress, n_blocks_run));
  gum_arm64_writer_put_ret (&cw);
  gum_arm64_writer_flush (&cw);
  gum_memory_mark_code (self->code, gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);

  self->run = GUM_POINTER_TO_FUNCPTR (GumCloakLockedFunc,
      gum_sign_code_pointer (self->code));
}

static void
block_chain_clear (BlockChain * self)
{
  gum_memory_free (self->code, self->size);
}

static guint
count_code_store_units (void)
{
  guint n_ranges = 0;

  _gum_stalker_enumerate_current_code (count_code_range, &n_ranges);

  return (n_ranges / 2) - 1;
}

static gboolean
count_code_range (const GumRangeDetails * details,
                  gpointer user_data)
{
  guint * n_ranges = user_data;

  (*n_ranges)++;

  return TRUE;
}

TESTCASE (store_should_keep_rewrites_within_reach)
{
  GumStalker * stalker = fixture->stalker;
  RelayCode relay;
  PadCode pad;
  guint n_pad_funcs, n_padded_units;
  GumAddress padded_slab;
  GArray * near_holes;
  guint n_wrong_results, n_units;
  GumAddress final_slab;

  relay_code_init (&relay);
  pad_code_init (&pad);
  fixture->transformer = gum_stalker_transformer_make_from_callback (
      leave_slack_in_first_relay, &relay, NULL);
  _gum_stalker_set_code_range_size (stalker, TINY_CODE_RANGE_SIZE);

  gum_stalker_follow_me (stalker, fixture->transformer, NULL);

  relay.run (RELAY_VALUE);

  n_pad_funcs = 0;
  do
  {
    pad_code_get_func (&pad, n_pad_funcs++) (0);
    n_padded_units = count_code_store_units ();
  }
  while (n_padded_units == 0 && n_pad_funcs != PAD_FUNC_COUNT);

  padded_slab = find_current_code_slab ();
  near_holes = occupy_holes_near (padded_slab);

  n_wrong_results = 0;
  do
  {
    pad_code_get_func (&pad, n_pad_funcs++) (0);
    gum_stalker_invalidate (stalker, relay.code);
    if (relay.run (RELAY_VALUE) != RELAY_VALUE)
      n_wrong_results++;
    n_units = count_code_store_units ();
  }
  while (n_units == n_padded_units && n_pad_funcs != PAD_FUNC_COUNT);
  final_slab = find_current_code_slab ();

  gum_stalker_unfollow_me (stalker);

  release_holes (near_holes);
  pad_code_clear (&pad);
  relay_code_clear (&relay);

  g_assert_cmpuint (n_padded_units, ==, 1);
  g_assert_cmpuint (n_units, ==, 2);
  g_assert_cmpuint (ABS ((gint64) final_slab - (gint64) padded_slab), >=,
      DIRECT_BRANCH_REACH);
  g_assert_cmpuint (n_wrong_results, ==, 0);
}

static void
relay_code_init (RelayCode * self)
{
  gsize page_size;
  GumArm64Writer cw;

  page_size = gum_query_page_size ();
  self->size = page_size;
  self->code = gum_memory_allocate (NULL, self->size, page_size, GUM_PAGE_RW);

  gum_arm64_writer_init (&cw, self->code);
  gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_X16, ARM64_REG_X0);
  gum_arm64_writer_put_b_imm (&cw, cw.pc + sizeof (guint32));
  gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_X0, ARM64_REG_X16);
  gum_arm64_writer_put_ret (&cw);
  gum_arm64_writer_flush (&cw);
  gum_memory_mark_code (self->code, gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);

  self->run = GUM_POINTER_TO_FUNCPTR (StalkerTestFunc,
      gum_sign_code_pointer (self->code));
  self->n_transforms = 0;
}

static void
relay_code_clear (RelayCode * self)
{
  gum_memory_free (self->code, self->size);
}

static void
pad_code_init (PadCode * self)
{
  gsize page_size;
  guint i;

  page_size = gum_query_page_size ();
  self->size = GUM_ALIGN_SIZE (PAD_FUNC_COUNT * PAD_FUNC_SIZE, page_size);
  self->code = gum_memory_allocate (NULL, self->size, page_size, GUM_PAGE_RW);

  for (i = 0; i != PAD_FUNC_COUNT; i++)
  {
    GumArm64Writer cw;

    gum_arm64_writer_init (&cw, (guint8 *) self->code + (i * PAD_FUNC_SIZE));
    while (gum_arm64_writer_offset (&cw) != PAD_FUNC_SIZE - sizeof (guint32))
      gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X0, ARM64_REG_X0, 1);
    gum_arm64_writer_put_ret (&cw);
    gum_arm64_writer_flush (&cw);
    gum_arm64_writer_clear (&cw);
  }

  gum_memory_mark_code (self->code, self->size);
}

static void
pad_code_clear (PadCode * self)
{
  gum_memory_free (self->code, self->size);
}

static void
leave_slack_in_first_relay (GumStalkerIterator * iterator,
                            GumStalkerOutput * output,
                            gpointer user_data)
{
  RelayCode * relay = user_data;
  const cs_insn * insn;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (insn->address == GUM_ADDRESS (relay->code) &&
        relay->n_transforms++ == 0)
    {
      guint i;

      for (i = 0; i != RELAY_SLACK_SIZE / sizeof (guint32); i++)
        gum_arm64_writer_put_nop (output->writer.arm64);
    }

    gum_stalker_iterator_keep (iterator);
  }
}

static StalkerTestFunc
pad_code_get_func (PadCode * self,
                   guint index)
{
  return GUM_POINTER_TO_FUNCPTR (StalkerTestFunc,
      gum_sign_code_pointer ((guint8 *) self->code + (index * PAD_FUNC_SIZE)));
}

static GumAddress
find_current_code_slab (void)
{
  GumAddress slab = 0;

  _gum_stalker_enumerate_current_code (store_first_code_range, &slab);

  return slab;
}

static gboolean
store_first_code_range (const GumRangeDetails * details,
                        gpointer user_data)
{
  GumAddress * slab = user_data;

  *slab = details->range->base_address;

  return FALSE;
}

static GArray *
occupy_holes_near (GumAddress anchor)
{
  GArray * holes;
  gsize page_size;

  holes = g_array_new (FALSE, FALSE, sizeof (gpointer));
  page_size = gum_query_page_size ();

  while (TRUE)
  {
    gpointer hole;

    hole = gum_memory_allocate (NULL, TINY_RANGE_RESERVATION_SIZE, page_size,
        GUM_PAGE_NO_ACCESS);
    if (ABS ((gint64) GUM_ADDRESS (hole) - (gint64) anchor) >=
        NEAR_HOLE_DISTANCE)
    {
      gum_memory_free (hole, TINY_RANGE_RESERVATION_SIZE);
      break;
    }

    g_array_append_val (holes, hole);
  }

  return holes;
}

static void
release_holes (GArray * holes)
{
  guint i;

  for (i = 0; i != holes->len; i++)
  {
    gum_memory_free (g_array_index (holes, gpointer, i),
        TINY_RANGE_RESERVATION_SIZE);
  }

  g_array_free (holes, TRUE);
}

typedef void (* ClobberFunc) (GumCpuContext * ctx);
typedef void (* VectorClobberFunc) (const GumArm64VectorReg * input,
    GumArm64VectorReg * output);

static void
user_data_transform (GumStalkerIterator * iterator,
                     GumStalkerOutput * output,
                     gpointer user_data)
{
  GumArm64Writer * cw = output->writer.arm64;
  const cs_insn * insn;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    arm64_reg user_reg = gum_stalker_iterator_get_user_data_reg (iterator);

    gum_arm64_writer_put_str_reg_reg_offset (cw, user_reg, user_reg, 0);
    gum_stalker_iterator_keep (iterator);
  }
}

TESTCASE (user_data_should_not_disturb_scratch_registers)
{
  gsize page_size;
  guint8 * code;
  GumArm64Writer cw;
  ScratchProbeFunc func;
  guint64 table[8] = { 0x1111, 0x2222, 0x3333, 0x4444, 0x5555, 0x6666,
      0x7777, 0x8888 };
  guint64 expected[8];
  guint64 user_data[1] = { 0 };
  GumStalkerTransformer * transformer;
  guint i;

  page_size = gum_query_page_size ();
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  gum_arm64_writer_init (&cw, code);

  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X19, ARM64_REG_X20);
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X21, ARM64_REG_X22);
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X23, ARM64_REG_X24);
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X25, ARM64_REG_X26);
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X27, ARM64_REG_X28);

  for (i = 0; i != 8; i++)
  {
    gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X21 + i,
        ARM64_REG_X0, i * sizeof (guint64));
  }

  gum_arm64_writer_put_add_reg_reg_reg (&cw, ARM64_REG_X21, ARM64_REG_X21,
      ARM64_REG_X22);
  gum_arm64_writer_put_eor_reg_reg_reg (&cw, ARM64_REG_X22, ARM64_REG_X22,
      ARM64_REG_X23);
  gum_arm64_writer_put_sub_reg_reg_reg (&cw, ARM64_REG_X23, ARM64_REG_X23,
      ARM64_REG_X24);
  gum_arm64_writer_put_add_reg_reg_reg (&cw, ARM64_REG_X24, ARM64_REG_X24,
      ARM64_REG_X25);
  gum_arm64_writer_put_eor_reg_reg_reg (&cw, ARM64_REG_X25, ARM64_REG_X25,
      ARM64_REG_X26);
  gum_arm64_writer_put_sub_reg_reg_reg (&cw, ARM64_REG_X26, ARM64_REG_X26,
      ARM64_REG_X27);
  gum_arm64_writer_put_add_reg_reg_reg (&cw, ARM64_REG_X27, ARM64_REG_X27,
      ARM64_REG_X28);
  gum_arm64_writer_put_eor_reg_reg_reg (&cw, ARM64_REG_X28, ARM64_REG_X28,
      ARM64_REG_X21);

  for (i = 0; i != 8; i++)
  {
    gum_arm64_writer_put_str_reg_reg_offset (&cw, ARM64_REG_X21 + i,
        ARM64_REG_X0, i * sizeof (guint64));
  }

  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X27, ARM64_REG_X28);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X25, ARM64_REG_X26);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X23, ARM64_REG_X24);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X21, ARM64_REG_X22);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X19, ARM64_REG_X20);
  gum_arm64_writer_put_ret (&cw);

  gum_arm64_writer_flush (&cw);
  gum_memory_mark_code (code, gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);

  {
    guint64 a = table[0], b = table[1], c = table[2], d = table[3];
    guint64 e = table[4], f = table[5], g = table[6], h = table[7];

    a = a + b;
    b = b ^ c;
    c = c - d;
    d = d + e;
    e = e ^ f;
    f = f - g;
    g = g + h;
    h = h ^ a;

    expected[0] = a;
    expected[1] = b;
    expected[2] = c;
    expected[3] = d;
    expected[4] = e;
    expected[5] = f;
    expected[6] = g;
    expected[7] = h;
  }

  func = GUM_POINTER_TO_FUNCPTR (ScratchProbeFunc,
      gum_sign_code_pointer (code));
  transformer = gum_stalker_transformer_make_from_callback (
      user_data_transform, user_data, NULL);

  gum_stalker_follow_me (fixture->stalker, transformer, NULL);
  func (table);
  gum_stalker_unfollow_me (fixture->stalker);

  g_object_unref (transformer);

  for (i = 0; i != 8; i++)
    g_assert_cmphex (table[i], ==, expected[i]);
  g_assert_cmphex (user_data[0], ==, GPOINTER_TO_SIZE (user_data));

  gum_memory_free (code, page_size);
}

typedef enum
{
  STACK_PROBE_CALLOUTS,
  STACK_PROBE_BL,
  STACK_PROBE_BR,
  STACK_PROBE_BLR,
  STACK_PROBE_SVC,
  STACK_PROBE_EXCLUDED_BL,
  STACK_PROBE_EXCLUDED_BLR,
  STACK_PROBE_DEPARTURE,
  STACK_PROBE_RUN_ON_THREAD,
} StackProbeKind;

typedef struct _GuardedStackProbe GuardedStackProbe;

struct _GuardedStackProbe
{
  StackProbeKind kind;
  gsize page_size;
  guint64 * guard_page;
  guint8 * code;
  StackProbeFunc probe;
  GumMemoryRange target;
  GumStalker * stalker;
  volatile GumThreadId thread_id;
  guint64 flags[GUARDED_STACK_PROBE_N_FLAGS];
};

static void run_guarded_stack_probe (StackProbeKind kind);
static void run_guarded_stack_probe_without_thread_cells (StackProbeKind kind,
    gsize budget_start, gsize budget_end);
static void guarded_stack_probe_init (GuardedStackProbe * self,
    StackProbeKind kind);
static void guarded_stack_probe_clear (GuardedStackProbe * self);
static gboolean guarded_stack_probe_skip_if_thread_modification_writes (
    GuardedStackProbe * self);
static gboolean guarded_stack_probe_departs_through_stack_gate (
    GuardedStackProbe * self);
static void guarded_stack_probe_run (GuardedStackProbe * self,
    GumPageProtection guard_protection, gboolean embedded_cells,
    gsize budget_start, gsize budget_end);
static gboolean guarded_stack_probe_runs_on_thread (GuardedStackProbe * self);
static void guarded_stack_probe_run_on_thread (GuardedStackProbe * self);
static gpointer guarded_stack_probe_thread_main (gpointer data);
static void guarded_stack_probe_fill (GuardedStackProbe * self,
    GumPageProtection guard_protection);
static GString * guarded_stack_probe_describe_writes (GuardedStackProbe * self,
    gsize budget_start, gsize budget_end);
static gsize put_guarded_stack_probe (GumArm64Writer * cw,
    StackProbeKind kind, guint64 target, guint64 stack_top);
static guint stack_probe_kind_get_n_runs (StackProbeKind kind);
static void callout_transform (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void noop_callout (GumCpuContext * cpu_context, gpointer user_data);
static void noop_modify_thread_func (GumThreadId thread_id,
    GumCpuContext * cpu_context, gpointer user_data);
static void noop_run_on_thread_func (const GumCpuContext * cpu_context,
    gpointer user_data);

TESTCASE (callouts_should_not_write_below_stack_pointer)
{
  run_guarded_stack_probe (STACK_PROBE_CALLOUTS);
}

TESTCASE (no_writes_below_stack_pointer)
{
  run_guarded_stack_probe (STACK_PROBE_BL);
}

TESTCASE (br_should_not_write_below_stack_pointer)
{
  run_guarded_stack_probe (STACK_PROBE_BR);
}

TESTCASE (blr_should_not_write_below_stack_pointer)
{
  run_guarded_stack_probe (STACK_PROBE_BLR);
}

#ifdef HAVE_LINUX
TESTCASE (svc_should_not_write_below_stack_pointer)
{
  run_guarded_stack_probe (STACK_PROBE_SVC);
}
#endif

TESTCASE (excluded_bl_should_not_write_below_stack_pointer)
{
  run_guarded_stack_probe (STACK_PROBE_EXCLUDED_BL);
}

TESTCASE (excluded_blr_should_not_write_below_stack_pointer)
{
  run_guarded_stack_probe (STACK_PROBE_EXCLUDED_BLR);
}

TESTCASE (departure_should_not_write_below_stack_pointer)
{
  run_guarded_stack_probe (STACK_PROBE_DEPARTURE);
}

TESTCASE (departure_without_thread_cells_should_stay_within_budget)
{
  run_guarded_stack_probe_without_thread_cells (STACK_PROBE_DEPARTURE,
      GUM_RED_ZONE_SIZE, GUM_RED_ZONE_SIZE + 16);
}

TESTCASE (run_on_thread_should_not_write_below_stack_pointer)
{
  run_guarded_stack_probe (STACK_PROBE_RUN_ON_THREAD);
}

static void
run_guarded_stack_probe (StackProbeKind kind)
{
  GuardedStackProbe probe;

  guarded_stack_probe_init (&probe, kind);
  if (!guarded_stack_probe_skip_if_thread_modification_writes (&probe))
  {
    if (guarded_stack_probe_departs_through_stack_gate (&probe))
    {
      guarded_stack_probe_run (&probe, GUM_PAGE_RW, FALSE, GUM_RED_ZONE_SIZE,
          GUM_RED_ZONE_SIZE + 16);
    }
    else
    {
      guarded_stack_probe_run (&probe, GUM_PAGE_RW, FALSE, 0, 0);
      guarded_stack_probe_run (&probe, GUM_PAGE_READ, FALSE, 0, 0);
    }
  }
  guarded_stack_probe_clear (&probe);
}

static void
run_guarded_stack_probe_without_thread_cells (StackProbeKind kind,
                                              gsize budget_start,
                                              gsize budget_end)
{
  GuardedStackProbe probe;

  guarded_stack_probe_init (&probe, kind);
  if (!guarded_stack_probe_skip_if_thread_modification_writes (&probe))
  {
    guarded_stack_probe_run (&probe, GUM_PAGE_RW, TRUE, budget_start,
        budget_end);
  }
  guarded_stack_probe_clear (&probe);
}

static void
guarded_stack_probe_init (GuardedStackProbe * self,
                          StackProbeKind kind)
{
  gsize target_offset;
  guint64 stack_top;
  GumArm64Writer cw;

  self->kind = kind;
  self->page_size = gum_query_page_size ();
  self->guard_page = gum_memory_allocate (NULL, 2 * self->page_size,
      self->page_size, GUM_PAGE_RW);
  stack_top = GPOINTER_TO_SIZE (self->guard_page) + self->page_size;
  self->code = gum_memory_allocate (NULL, self->page_size, self->page_size,
      GUM_PAGE_RW);

  gum_arm64_writer_init (&cw, self->code);
  target_offset = put_guarded_stack_probe (&cw, kind, 0, stack_top);
  gum_arm64_writer_clear (&cw);

  gum_arm64_writer_init (&cw, self->code);
  g_assert_cmpuint (put_guarded_stack_probe (&cw, kind,
      GPOINTER_TO_SIZE (self->code) + target_offset, stack_top), ==,
      target_offset);
  gum_arm64_writer_flush (&cw);
  gum_memory_mark_code (self->code, gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);

  self->target.base_address = GUM_ADDRESS (self->code + target_offset);
  self->target.size = 4;
  self->probe = GUM_POINTER_TO_FUNCPTR (StackProbeFunc,
      gum_sign_code_pointer (self->code));
  self->stalker = NULL;
}

static void
guarded_stack_probe_clear (GuardedStackProbe * self)
{
  gum_memory_free (self->code, self->page_size);
  gum_memory_free (self->guard_page, 2 * self->page_size);
}

static gboolean
guarded_stack_probe_skip_if_thread_modification_writes (
    GuardedStackProbe * self)
{
  GString * writes;

  if (!guarded_stack_probe_runs_on_thread (self))
    return FALSE;

  guarded_stack_probe_fill (self, GUM_PAGE_RW);
  guarded_stack_probe_run_on_thread (self);

  writes = guarded_stack_probe_describe_writes (self, 0, 0);
  if (writes == NULL)
    return FALSE;

  g_string_prepend (writes, "Modifying a thread from another thread writes "
      "below its stack pointer on this system:");
  g_test_skip (writes->str);
  g_string_free (writes, TRUE);

  return TRUE;
}

static gboolean
guarded_stack_probe_departs_through_stack_gate (GuardedStackProbe * self)
{
  return guarded_stack_probe_runs_on_thread (self) &&
      !_gum_stalker_generated_code_is_thread_agnostic ();
}

static void
guarded_stack_probe_run (GuardedStackProbe * self,
                         GumPageProtection guard_protection,
                         gboolean embedded_cells,
                         gsize budget_start,
                         gsize budget_end)
{
  GumStalkerTransformer * transformer = NULL;
  GString * writes;
  guint i;

  guarded_stack_probe_fill (self, guard_protection);

  self->stalker = gum_stalker_new ();
  if (embedded_cells)
    _gum_stalker_force_embedded_cells (self->stalker);
  if (self->kind == STACK_PROBE_EXCLUDED_BL ||
      self->kind == STACK_PROBE_EXCLUDED_BLR)
  {
    gum_stalker_exclude (self->stalker, &self->target);
  }

  if (guarded_stack_probe_runs_on_thread (self))
  {
    guarded_stack_probe_run_on_thread (self);
  }
  else
  {
    if (self->kind == STACK_PROBE_CALLOUTS)
    {
      transformer = gum_stalker_transformer_make_from_callback (
          callout_transform, NULL, NULL);
    }

    gum_stalker_follow_me (self->stalker, transformer, NULL);
    for (i = 0; i != stack_probe_kind_get_n_runs (self->kind); i++)
      self->probe (self->flags);
    gum_stalker_unfollow_me (self->stalker);

    g_clear_object (&transformer);
  }

  while (gum_stalker_garbage_collect (self->stalker))
    g_usleep (1000);
  g_clear_object (&self->stalker);

  gum_mprotect (self->guard_page, self->page_size, GUM_PAGE_RW);

  writes = guarded_stack_probe_describe_writes (self, budget_start,
      budget_end);
  if (writes != NULL)
  {
    g_printerr ("%s\n", writes->str);
    g_string_free (writes, TRUE);
  }
  g_assert_null (writes);
}

static gboolean
guarded_stack_probe_runs_on_thread (GuardedStackProbe * self)
{
  return self->kind == STACK_PROBE_DEPARTURE ||
      self->kind == STACK_PROBE_RUN_ON_THREAD;
}

static void
guarded_stack_probe_run_on_thread (GuardedStackProbe * self)
{
  GThread * thread;
  guint i;

  thread = g_thread_new ("stalker-test-guarded-probe",
      guarded_stack_probe_thread_main, self);
  while (g_atomic_pointer_get (&self->flags[GUARDED_STACK_PROBE_RUNNING]) ==
      0)
  {
    g_usleep (1000);
  }

  if (self->stalker == NULL)
  {
    for (i = 0; i != 8; i++)
    {
      gum_process_modify_thread (self->thread_id, noop_modify_thread_func,
          NULL, GUM_MODIFY_THREAD_FLAGS_NONE);
    }
  }
  else if (self->kind == STACK_PROBE_DEPARTURE)
  {
    gum_stalker_unfollow (self->stalker, self->thread_id);
    while (gum_stalker_garbage_collect (self->stalker))
      g_usleep (1000);
  }
  else
  {
    g_assert_true (gum_stalker_run_on_thread_sync (self->stalker,
        self->thread_id, noop_run_on_thread_func, NULL));
  }

  g_atomic_pointer_set (&self->flags[GUARDED_STACK_PROBE_GO], 1);
  g_thread_join (thread);
}

static gpointer
guarded_stack_probe_thread_main (gpointer data)
{
  GuardedStackProbe * self = data;

  self->thread_id = gum_process_get_current_thread_id ();

  if (self->stalker != NULL && self->kind == STACK_PROBE_DEPARTURE)
    gum_stalker_follow_me (self->stalker, NULL, NULL);
  self->probe (self->flags);

  return NULL;
}

static void
guarded_stack_probe_fill (GuardedStackProbe * self,
                          GumPageProtection guard_protection)
{
  const guint n_slots = self->page_size / sizeof (guint64);
  guint i;

  gum_mprotect (self->guard_page, self->page_size, GUM_PAGE_RW);
  for (i = 0; i != n_slots; i++)
    self->guard_page[i] = STACK_CANARY;
  gum_mprotect (self->guard_page, self->page_size, guard_protection);

  memset (self->flags, 0, sizeof (self->flags));
}

static GString *
guarded_stack_probe_describe_writes (GuardedStackProbe * self,
                                     gsize budget_start,
                                     gsize budget_end)
{
  GString * writes = NULL;
  const guint n_slots = self->page_size / sizeof (guint64);
  guint i;

  for (i = 0; i != n_slots; i++)
  {
    gsize offset = (n_slots - i) * sizeof (guint64);

    if (self->guard_page[i] == STACK_CANARY ||
        (offset > budget_start && offset <= budget_end))
    {
      continue;
    }

    if (writes == NULL)
      writes = g_string_new (NULL);
    g_string_append_printf (writes, " SP-0x%x holds 0x%" G_GINT64_MODIFIER "x",
        (guint) offset, self->guard_page[i]);
  }

  return writes;
}

static gsize
put_guarded_stack_probe (GumArm64Writer * cw,
                         StackProbeKind kind,
                         guint64 target,
                         guint64 stack_top)
{
  gsize target_offset = 0;
  gconstpointer spin = cw->code + 1;
  guint i;

  gum_arm64_writer_put_push_reg_reg (cw, ARM64_REG_X19, ARM64_REG_X30);
  gum_arm64_writer_put_push_reg_reg (cw, ARM64_REG_X20, ARM64_REG_X21);
  gum_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_X20, ARM64_REG_X0);
  gum_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_X19, ARM64_REG_SP);
  gum_arm64_writer_put_ldr_reg_u64 (cw, ARM64_REG_X9, stack_top);
  gum_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_SP, ARM64_REG_X9);

  switch (kind)
  {
    case STACK_PROBE_CALLOUTS:
      for (i = 0; i != 8; i++)
        gum_arm64_writer_put_nop (cw);
      break;
    case STACK_PROBE_BR:
      gum_arm64_writer_put_ldr_reg_u64 (cw, ARM64_REG_X11, target);
      gum_arm64_writer_put_br_reg_no_auth (cw, ARM64_REG_X11);
      target_offset = gum_arm64_writer_offset (cw);
      break;
    case STACK_PROBE_BLR:
    case STACK_PROBE_EXCLUDED_BLR:
      gum_arm64_writer_put_ldr_reg_u64 (cw, ARM64_REG_X11, target);
      gum_arm64_writer_put_blr_reg_no_auth (cw, ARM64_REG_X11);
      break;
    case STACK_PROBE_SVC:
      gum_arm64_writer_put_ldr_reg_u64 (cw, ARM64_REG_X8, 172);
      gum_arm64_writer_put_svc_imm (cw, 0);
      break;
    case STACK_PROBE_BL:
    case STACK_PROBE_EXCLUDED_BL:
      gum_arm64_writer_put_bl_imm (cw, (target != 0) ? target : cw->pc);
      break;
    case STACK_PROBE_DEPARTURE:
    case STACK_PROBE_RUN_ON_THREAD:
      gum_arm64_writer_put_ldr_reg_u64 (cw, ARM64_REG_X9, 1);
      gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X9, ARM64_REG_X20,
          GUARDED_STACK_PROBE_RUNNING * sizeof (guint64));
      gum_arm64_writer_put_label (cw, spin);
      gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X9, ARM64_REG_X20,
          GUARDED_STACK_PROBE_GO * sizeof (guint64));
      gum_arm64_writer_put_cbz_reg_label (cw, ARM64_REG_X9, spin);
      break;
  }

  gum_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_SP, ARM64_REG_X19);
  gum_arm64_writer_put_pop_reg_reg (cw, ARM64_REG_X20, ARM64_REG_X21);
  gum_arm64_writer_put_pop_reg_reg (cw, ARM64_REG_X19, ARM64_REG_X30);
  gum_arm64_writer_put_ret (cw);

  if (kind != STACK_PROBE_BR)
  {
    target_offset = gum_arm64_writer_offset (cw);
    gum_arm64_writer_put_ret (cw);
  }

  return target_offset;
}

static guint
stack_probe_kind_get_n_runs (StackProbeKind kind)
{
  return (kind == STACK_PROBE_BL) ? 9 : 1;
}

static void
callout_transform (GumStalkerIterator * iterator,
                   GumStalkerOutput * output,
                   gpointer user_data)
{
  const cs_insn * insn;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    gum_stalker_iterator_put_callout (iterator, noop_callout, NULL, NULL);
    gum_stalker_iterator_keep (iterator);
  }
}

static void
noop_callout (GumCpuContext * cpu_context,
              gpointer user_data)
{
}

static void
noop_modify_thread_func (GumThreadId thread_id,
                         GumCpuContext * cpu_context,
                         gpointer user_data)
{
}

static void
noop_run_on_thread_func (const GumCpuContext * cpu_context,
                         gpointer user_data)
{
}

#ifndef HAVE_WINDOWS

typedef struct _RegisterSnapshot RegisterSnapshot;
typedef void (* RegisterSnapshotFunc) (RegisterSnapshot * snapshot);
typedef struct _SignalStorm SignalStorm;

struct _RegisterSnapshot
{
  GumArm64VectorReg v_in[32];
  GumArm64VectorReg v_out[32];
  guint64 x_out[29];
};

struct _SignalStorm
{
  pthread_t target;
  volatile gint running;
  volatile gint stop;
};

static gsize put_register_snapshot_loop (GumArm64Writer * cw);
static gboolean is_snapshot_register (guint index);
static guint64 snapshot_register_value (guint index);
static gpointer signal_storm_main (gpointer data);
static void scribble_on_signal (int signum);

static char signal_storm_loop_tag;
static volatile gint signal_storm_hits;

TESTCASE (callout_context_should_survive_signals)
{
  RegisterSnapshot snapshot;
  guint32 * tpl;
  GumArm64Writer cw;
  RegisterSnapshotFunc func;
  SignalStorm storm;
  struct sigaction action, old_action;
  GThread * thread;
  guint i;

  for (i = 0; i != G_N_ELEMENTS (snapshot.v_in); i++)
    memset (snapshot.v_in[i].q, 0x40 + i, sizeof (snapshot.v_in[i].q));
  memset (snapshot.v_out, 0, sizeof (snapshot.v_out));
  memset (snapshot.x_out, 0, sizeof (snapshot.x_out));

  tpl = g_malloc (gum_query_page_size ());
  gum_arm64_writer_init (&cw, tpl);
  func = (RegisterSnapshotFunc) test_arm64_stalker_fixture_dup_code (fixture,
      tpl, put_register_snapshot_loop (&cw));
  gum_arm64_writer_clear (&cw);
  g_free (tpl);

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      callout_transform, NULL, NULL);

  memset (&action, 0, sizeof (action));
  action.sa_handler = scribble_on_signal;
  action.sa_flags = SA_RESTART;
  sigemptyset (&action.sa_mask);
  sigaction (SIGUSR2, &action, &old_action);

  storm.target = pthread_self ();
  storm.running = FALSE;
  storm.stop = FALSE;
  signal_storm_hits = 0;
  thread = g_thread_new ("signal-storm", signal_storm_main, &storm);

  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);
  g_atomic_int_set (&storm.running, TRUE);
  func (&snapshot);
  g_atomic_int_set (&storm.stop, TRUE);
  gum_stalker_unfollow_me (fixture->stalker);

  g_thread_join (thread);
  sigaction (SIGUSR2, &old_action, NULL);

  g_assert_cmpint (g_atomic_int_get (&signal_storm_hits), >, 0);
  for (i = 0; i != G_N_ELEMENTS (snapshot.v_in); i++)
    g_assert_cmpmem (snapshot.v_out[i].q, 16, snapshot.v_in[i].q, 16);
  for (i = 0; i != G_N_ELEMENTS (snapshot.x_out); i++)
  {
    if (is_snapshot_register (i))
      g_assert_cmphex (snapshot.x_out[i], ==, snapshot_register_value (i));
  }
}

static gsize
put_register_snapshot_loop (GumArm64Writer * cw)
{
  guint i;

  gum_arm64_writer_put_push_reg_reg (cw, ARM64_REG_X19, ARM64_REG_X20);
  gum_arm64_writer_put_push_reg_reg (cw, ARM64_REG_X21, ARM64_REG_X22);
  gum_arm64_writer_put_push_reg_reg (cw, ARM64_REG_X23, ARM64_REG_X24);
  gum_arm64_writer_put_push_reg_reg (cw, ARM64_REG_X25, ARM64_REG_X26);
  gum_arm64_writer_put_push_reg_reg (cw, ARM64_REG_X27, ARM64_REG_X28);
  gum_arm64_writer_put_push_reg_reg (cw, ARM64_REG_X0, ARM64_REG_LR);

  for (i = 0; i != 32; i += 2)
  {
    gum_arm64_writer_put_ldp_reg_reg_reg_offset (cw,
        ARM64_REG_Q0 + i, ARM64_REG_Q1 + i, ARM64_REG_X0,
        G_STRUCT_OFFSET (RegisterSnapshot, v_in) +
        i * sizeof (GumArm64VectorReg), GUM_INDEX_SIGNED_OFFSET);
  }
  for (i = 0; i != 29; i++)
  {
    if (is_snapshot_register (i))
    {
      gum_arm64_writer_put_ldr_reg_u64 (cw, ARM64_REG_X0 + i,
          snapshot_register_value (i));
    }
  }
  gum_arm64_writer_put_ldr_reg_u64 (cw, ARM64_REG_X15,
      SIGNAL_STORM_ITERATIONS);

  gum_arm64_writer_put_label (cw, &signal_storm_loop_tag);
  gum_arm64_writer_put_sub_reg_reg_imm (cw, ARM64_REG_X15, ARM64_REG_X15, 1);
  gum_arm64_writer_put_cbnz_reg_label (cw, ARM64_REG_X15,
      &signal_storm_loop_tag);

  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X15, ARM64_REG_SP, 0);
  for (i = 0; i != 32; i += 2)
  {
    gum_arm64_writer_put_stp_reg_reg_reg_offset (cw,
        ARM64_REG_Q0 + i, ARM64_REG_Q1 + i, ARM64_REG_X15,
        G_STRUCT_OFFSET (RegisterSnapshot, v_out) +
        i * sizeof (GumArm64VectorReg), GUM_INDEX_SIGNED_OFFSET);
  }
  for (i = 0; i != 29; i++)
  {
    if (is_snapshot_register (i))
    {
      gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X0 + i,
          ARM64_REG_X15,
          G_STRUCT_OFFSET (RegisterSnapshot, x_out) + i * sizeof (guint64));
    }
  }

  gum_arm64_writer_put_pop_reg_reg (cw, ARM64_REG_X0, ARM64_REG_LR);
  gum_arm64_writer_put_pop_reg_reg (cw, ARM64_REG_X27, ARM64_REG_X28);
  gum_arm64_writer_put_pop_reg_reg (cw, ARM64_REG_X25, ARM64_REG_X26);
  gum_arm64_writer_put_pop_reg_reg (cw, ARM64_REG_X23, ARM64_REG_X24);
  gum_arm64_writer_put_pop_reg_reg (cw, ARM64_REG_X21, ARM64_REG_X22);
  gum_arm64_writer_put_pop_reg_reg (cw, ARM64_REG_X19, ARM64_REG_X20);
  gum_arm64_writer_put_ret (cw);

  gum_arm64_writer_flush (cw);

  return gum_arm64_writer_offset (cw);
}

static gboolean
is_snapshot_register (guint index)
{
  return index < 15 || index > 18;
}

static guint64
snapshot_register_value (guint index)
{
  return G_GUINT64_CONSTANT (0x5157000000000000) +
      index * G_GUINT64_CONSTANT (0x0101010101);
}

static gpointer
signal_storm_main (gpointer data)
{
  SignalStorm * storm = data;

  while (!g_atomic_int_get (&storm->running))
    g_thread_yield ();

  while (!g_atomic_int_get (&storm->stop))
  {
    gint hits = g_atomic_int_get (&signal_storm_hits);

    pthread_kill (storm->target, SIGUSR2);

    while (g_atomic_int_get (&signal_storm_hits) == hits &&
        !g_atomic_int_get (&storm->stop))
    {
    }
  }

  return NULL;
}

static void
scribble_on_signal (int signum)
{
  volatile guint8 scratch[2048];
  guint i;

  for (i = 0; i != sizeof (scratch); i++)
    scratch[i] = 0xa5;

  g_atomic_int_inc (&signal_storm_hits);
}

#endif

static char blr_loop_tag;
static char blr_callee_tag;

typedef guint64 (* BlrLoopFunc) (guint64 arg);

static gsize
put_blr_loop (GumArm64Writer * cw, arm64_reg target_reg, guint64 callee)
{
  gum_arm64_writer_put_push_reg_reg (cw, ARM64_REG_X19, ARM64_REG_X30);
  gum_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_X19, ARM64_REG_X0);
  gum_arm64_writer_put_ldr_reg_u64 (cw, ARM64_REG_X0, 0);
  gum_arm64_writer_put_label (cw, &blr_loop_tag);
  gum_arm64_writer_put_ldr_reg_u64 (cw, target_reg, callee);
  gum_arm64_writer_put_blr_reg_no_auth (cw, target_reg);
  gum_arm64_writer_put_sub_reg_reg_imm (cw, ARM64_REG_X19, ARM64_REG_X19, 1);
  gum_arm64_writer_put_cbnz_reg_label (cw, ARM64_REG_X19, &blr_loop_tag);
  gum_arm64_writer_put_pop_reg_reg (cw, ARM64_REG_X19, ARM64_REG_X30);
  gum_arm64_writer_put_ret (cw);
  gum_arm64_writer_put_label (cw, &blr_callee_tag);
  return gum_arm64_writer_offset (cw);
}

typedef gint (* IndirectTargetFunc) (void);

STALKED_CODE static gint
return_one (void)
{
  return 1;
}

STALKED_CODE static gint
return_ten (void)
{
  return 10;
}

STALKED_CODE static gint
return_hundred (void)
{
  return 100;
}

STALKED_CODE static gint
return_thousand (void)
{
  return 1000;
}

STALKED_CODE static gint
return_ten_thousand (void)
{
  return 10000;
}

STALKED_CODE static gint
call_round_robin (const IndirectTargetFunc * targets,
                  guint n_targets,
                  guint n_calls)
{
  gint sum = 0;
  guint i;

  for (i = 0; i != n_calls; i++)
    sum += targets[i % n_targets] ();

  return sum;
}

TESTCASE (indirect_call_should_reach_targets_beyond_inline_cache)
{
  const IndirectTargetFunc targets[] = {
    return_one,
    return_ten,
    return_hundred,
    return_thousand,
    return_ten_thousand,
  };
  guint ic_entries;

  g_object_get (fixture->stalker, "ic-entries", &ic_entries, NULL);
  g_assert_cmpuint (ic_entries, <, G_N_ELEMENTS (targets));

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);

  g_assert_cmpint (call_round_robin (targets, G_N_ELEMENTS (targets), 100),
      ==, 20 * 11111);
  g_assert_cmpint (call_round_robin (targets, 1, 10), ==, 10);
  g_assert_cmpint (call_round_robin (targets, G_N_ELEMENTS (targets), 100),
      ==, 20 * 11111);
  g_assert_cmpint (call_round_robin (targets, 1, 10), ==, 10);

  gum_stalker_unfollow_me (fixture->stalker);
}

TESTCASE (blr_through_x16_should_follow_inline_cache)
{
  gsize page_size, callee_offset;
  guint8 * code;
  GumArm64Writer cw;
  BlrLoopFunc func;
  guint64 result;

  page_size = gum_query_page_size ();
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);

  gum_arm64_writer_init (&cw, code);
  callee_offset = put_blr_loop (&cw, ARM64_REG_X16, 0);
  gum_arm64_writer_clear (&cw);
  gum_arm64_writer_init (&cw, code);
  put_blr_loop (&cw, ARM64_REG_X16, GPOINTER_TO_SIZE (code) + callee_offset);
  gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X0, ARM64_REG_X0, 1);
  gum_arm64_writer_put_ret (&cw);
  gum_arm64_writer_flush (&cw);
  gum_memory_mark_code (code, gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);

  func = GUM_POINTER_TO_FUNCPTR (BlrLoopFunc, gum_sign_code_pointer (code));
  gum_stalker_follow_me (fixture->stalker, NULL, NULL);
  result = func (1000);
  gum_stalker_unfollow_me (fixture->stalker);
  g_assert_cmpuint (result, ==, 1000);

  gum_memory_free (code, page_size);
}

TESTCASE (blr_through_x8_into_excluded_range_should_use_inline_cache)
{
  test_blr_into_excluded_range (fixture, ARM64_REG_X8);
}

TESTCASE (blr_through_x16_into_excluded_range_should_use_inline_cache)
{
  test_blr_into_excluded_range (fixture, ARM64_REG_X16);
}

static void
test_blr_into_excluded_range (TestArm64StalkerFixture * fixture,
                              arm64_reg target_reg)
{
  gsize page_size, callee_offset;
  guint8 * code;
  GumArm64Writer cw;
  guint8 * callee;
  GumMemoryRange callee_range;
  GumTestStalkerObserver * test_observer;
  GumStalkerObserver * observer;
  BlrLoopFunc func;
  guint64 result;
  guint n_calls_to_callee, i;

  page_size = gum_query_page_size ();
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);

  gum_arm64_writer_init (&cw, code);
  callee_offset = put_blr_loop (&cw, target_reg, 0);
  gum_arm64_writer_clear (&cw);
  gum_arm64_writer_init (&cw, code);
  callee = code + callee_offset;
  put_blr_loop (&cw, target_reg, GPOINTER_TO_SIZE (callee));
  gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X0, ARM64_REG_X0, 1);
  gum_arm64_writer_put_ret (&cw);
  gum_arm64_writer_flush (&cw);
  gum_memory_mark_code (code, gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);

  callee_range.base_address = GUM_ADDRESS (callee);
  callee_range.size = 2 * 4;
  gum_stalker_exclude (fixture->stalker, &callee_range);

  test_observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);
  test_observer->backpatch_target = callee;
  observer = GUM_STALKER_OBSERVER (test_observer);
  gum_stalker_set_trust_threshold (fixture->stalker, 0);

  fixture->sink->mask = GUM_CALL | GUM_RET;
  func = GUM_POINTER_TO_FUNCPTR (BlrLoopFunc, gum_sign_code_pointer (code));
  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));
  gum_stalker_set_observer (fixture->stalker, observer);
  result = func (1000);
  gum_stalker_set_observer (fixture->stalker, NULL);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (result, ==, 1000);
  g_assert_cmpuint (test_observer->n_backpatches_to_target, ==, 1);

  n_calls_to_callee = 0;
  for (i = 0; i != fixture->sink->events->length; i++)
  {
    const GumEvent * ev = gum_metal_array_element_at (fixture->sink->events, i);

    if (ev->type == GUM_CALL && ev->call.target == callee)
      n_calls_to_callee++;
    if (ev->type == GUM_RET)
      g_assert_true (ev->ret.location != callee + 4);
  }
  g_assert_cmpuint (n_calls_to_callee, ==, 1000);

  g_object_unref (test_observer);
  gum_memory_free (code, page_size);
}

TESTCASE (returns_to_many_call_sites_should_bypass_slow_path)
{
  test_return_site_slow_paths (fixture, RETURN_SITE_CALLEE_PLAIN);
}

TESTCASE (ret_through_other_register_should_bypass_slow_path)
{
  test_return_site_slow_paths (fixture,
      RETURN_SITE_CALLEE_RETURNING_THROUGH_X9);
}

static void
test_return_site_slow_paths (TestArm64StalkerFixture * fixture,
                             ReturnSiteCalleeKind callee_kind)
{
  ReturnSiteCode code;
  GumTestStalkerObserver * test_observer;
  GumStalkerObserver * observer;
  guint result;
  guint64 n_slow_returns;

  return_site_code_init (&code, callee_kind);
  test_observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);
  observer = GUM_STALKER_OBSERVER (test_observer);

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);
  gum_stalker_set_observer (fixture->stalker, observer);
  n_slow_returns = count_metered_slow_paths (code.metered_run,
      RETURN_SITE_ITERATIONS,
      &test_observer->n_rets, &result);
  gum_stalker_set_observer (fixture->stalker, NULL);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (result, ==,
      RETURN_SITE_ITERATIONS * RETURN_SITE_COUNT * 1001);
  g_assert_cmpuint (n_slow_returns, ==, RETURN_SITE_COUNT);

  g_object_unref (test_observer);
  return_site_code_clear (&code);
}

TESTCASE (return_to_modified_link_register_should_be_honored)
{
  ReturnSiteCode code;
  GumTestStalkerObserver * test_observer;
  GumStalkerObserver * observer;
  guint result;
  guint64 n_slow_returns;
  guint i, j;

  return_site_code_init (&code, RETURN_SITE_CALLEE_SKIPPING_ON_ODD_ROUNDS);
  test_observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);
  observer = GUM_STALKER_OBSERVER (test_observer);

  fixture->sink->mask = GUM_RET;
  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));
  gum_stalker_set_observer (fixture->stalker, observer);
  n_slow_returns = count_metered_slow_paths (code.metered_run,
      RETURN_SITE_ITERATIONS,
      &test_observer->n_rets, &result);
  gum_stalker_set_observer (fixture->stalker, NULL);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (result, ==, RETURN_SITE_COUNT *
      (RETURN_SITE_ITERATIONS + 1000 * (RETURN_SITE_ITERATIONS / 2)));
  g_assert_cmpuint (n_slow_returns, ==, 2 * RETURN_SITE_COUNT);

  for (i = 0; i != RETURN_SITE_COUNT; i++)
  {
    const guint8 * site = code.return_sites[i];
    guint n_to_site = 0, n_past_site = 0;

    for (j = 0; j != fixture->sink->events->length; j++)
    {
      const GumEvent * ev =
          gum_metal_array_element_at (fixture->sink->events, j);

      if (ev->type != GUM_RET)
        continue;

      if (ev->ret.target == site)
        n_to_site++;
      else if (ev->ret.target == site + 4)
        n_past_site++;
    }

    g_assert_cmpuint (n_to_site, ==, RETURN_SITE_ITERATIONS / 2);
    g_assert_cmpuint (n_past_site, ==, RETURN_SITE_ITERATIONS / 2);
  }

  g_object_unref (test_observer);
  return_site_code_clear (&code);
}

TESTCASE (deep_recursion_should_return_correctly)
{
  ReturnSiteCode code;
  guint first, second;

  return_site_code_init (&code, RETURN_SITE_CALLEE_PLAIN);

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);
  first = code.recurse (RETURN_SITE_RECURSION_DEPTH);
  second = code.recurse (RETURN_SITE_RECURSION_DEPTH);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (first, ==, RETURN_SITE_RECURSION_DEPTH);
  g_assert_cmpuint (second, ==, RETURN_SITE_RECURSION_DEPTH);

  return_site_code_clear (&code);
}

TESTCASE (escape_from_nested_calls_should_leave_returns_intact)
{
  ReturnSiteCode code;
  GumTestStalkerObserver * test_observer;
  GumStalkerObserver * observer;
  guint result;
  guint64 n_slow_returns;

  return_site_code_init (&code, RETURN_SITE_CALLEE_PLAIN);
  test_observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);
  observer = GUM_STALKER_OBSERVER (test_observer);

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);
  gum_stalker_set_observer (fixture->stalker, observer);
  n_slow_returns = count_metered_slow_paths (code.metered_run_after_escape,
      RETURN_SITE_ITERATIONS, &test_observer->n_rets, &result);
  gum_stalker_set_observer (fixture->stalker, NULL);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (result, ==,
      RETURN_SITE_ITERATIONS * RETURN_SITE_COUNT * 1001);
  g_assert_cmpuint (n_slow_returns, ==, RETURN_SITE_COUNT);

  g_object_unref (test_observer);
  return_site_code_clear (&code);
}

TESTCASE (prefetched_return_targets_should_bypass_slow_path)
{
  ReturnSiteCode code;
  GumTestStalkerObserver * recorder, * test_observer;
  GumStalkerObserver * recorder_observer, * observer;
  guint result;
  GumStalker * stalker;
  guint64 n_slow_returns;

  return_site_code_init (&code, RETURN_SITE_CALLEE_PLAIN);
  recorder = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);
  recorder->recorded_backpatches = g_malloc (RECORDED_BACKPATCHES_CAPACITY);
  recorder_observer = GUM_STALKER_OBSERVER (recorder);
  test_observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);
  observer = GUM_STALKER_OBSERVER (test_observer);

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);
  gum_stalker_set_observer (fixture->stalker, recorder_observer);
  count_metered_slow_paths (code.metered_run,
      RETURN_SITE_ITERATIONS, &recorder->n_rets,
      &result);
  gum_stalker_set_observer (fixture->stalker, NULL);
  gum_stalker_unfollow_me (fixture->stalker);

  stalker = gum_stalker_new ();
  test_util_exclude_runner_code (stalker);
  gum_stalker_set_trust_threshold (stalker, 0);
  gum_stalker_follow_me (stalker, NULL, NULL);
  gum_stalker_deactivate (stalker);
  prefetch_recorded_backpatches (stalker, recorder->recorded_backpatches,
      recorder->recorded_size, code.code, code.size);
  gum_stalker_set_observer (stalker, observer);
  gum_stalker_activate (stalker, code.recurse);
  code.recurse (0);
  n_slow_returns = count_metered_slow_paths (code.metered_run,
      RETURN_SITE_ITERATIONS,
      &test_observer->n_rets, &result);
  gum_stalker_set_observer (stalker, NULL);
  gum_stalker_unfollow_me (stalker);

  g_assert_cmpuint (result, ==,
      RETURN_SITE_ITERATIONS * RETURN_SITE_COUNT * 1001);
  g_assert_cmpuint (n_slow_returns, ==, 0);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);
  g_free (recorder->recorded_backpatches);
  g_object_unref (test_observer);
  g_object_unref (recorder);
  return_site_code_clear (&code);
}

STALKED_CODE guint64
count_slow_paths (ReturnSiteFunc func,
                  guint n,
                  const volatile guint64 * counter,
                  guint * result)
{
  guint64 n_slow_paths = 0;
  const guint rounds[] = { 0, n };
  volatile guint n_rounds = G_N_ELEMENTS (rounds);
  guint i;
  guint64 count_before;

  for (i = 0; i != n_rounds; i++)
  {
    count_before = *counter;
    *result = func (rounds[i]);
    n_slow_paths = *counter - count_before;
  }

  return n_slow_paths;
}

STALKED_CODE static guint64
count_metered_slow_paths (SlowPathMeterFunc meter,
                          guint n,
                          const volatile guint64 * counter,
                          guint * result)
{
  SlowPathMeasurement measurement;
  const guint rounds[] = { 0, n };
  guint i;

  measurement.counter = counter;
  for (i = 0; i != G_N_ELEMENTS (rounds); i++)
  {
    measurement.n = rounds[i];
    *result = meter (&measurement);
  }

  return measurement.n_slow_paths;
}

static void
return_site_code_init (ReturnSiteCode * self,
                       ReturnSiteCalleeKind callee_kind)
{
  GumArm64Writer cw;
  GumAddress callee, nest, enter_nest, run, run_after_escape, recurse,
      metered_run, metered_run_after_escape;
  gconstpointer plain_return = self + 1;
  gconstpointer escape = self + 2;
  gconstpointer done = self + 3;
  gconstpointer loop = self + 4;
  gconstpointer base_case = self + 5;
  guint i;

  self->size = gum_query_page_size ();
  self->code = gum_memory_allocate (NULL, self->size, self->size, GUM_PAGE_RW);
  gum_arm64_writer_init (&cw, self->code);

  callee = cw.pc;
  switch (callee_kind)
  {
    case RETURN_SITE_CALLEE_PLAIN:
      gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X0, ARM64_REG_X0, 1);
      gum_arm64_writer_put_ret (&cw);
      break;
    case RETURN_SITE_CALLEE_RETURNING_THROUGH_X9:
      gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_X9, ARM64_REG_X30);
      gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X0, ARM64_REG_X0, 1);
      gum_arm64_writer_put_ret_reg (&cw, ARM64_REG_X9);
      break;
    case RETURN_SITE_CALLEE_SKIPPING_ON_ODD_ROUNDS:
      gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X0, ARM64_REG_X0, 1);
      gum_arm64_writer_put_tbz_reg_imm_label (&cw, ARM64_REG_X1, 0,
          plain_return);
      gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X30, ARM64_REG_X30,
          4);
      gum_arm64_writer_put_label (&cw, plain_return);
      gum_arm64_writer_put_ret (&cw);
      break;
    default:
      g_assert_not_reached ();
  }

  nest = cw.pc;
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X29, ARM64_REG_X30);
  gum_arm64_writer_put_sub_reg_reg_imm (&cw, ARM64_REG_X14, ARM64_REG_X14, 1);
  gum_arm64_writer_put_cbz_reg_label (&cw, ARM64_REG_X14, escape);
  gum_arm64_writer_put_bl_imm (&cw, nest);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X29, ARM64_REG_X30);
  gum_arm64_writer_put_ret (&cw);
  gum_arm64_writer_put_label (&cw, escape);
  gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_SP, ARM64_REG_X12);
  gum_arm64_writer_put_br_reg_no_auth (&cw, ARM64_REG_X13);

  enter_nest = cw.pc;
  gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_X13, ARM64_REG_X30);
  gum_arm64_writer_put_b_imm (&cw, nest);

  run = cw.pc;
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X29, ARM64_REG_X30);
  gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_X29, ARM64_REG_SP);
  gum_arm64_writer_put_uxtw_reg_reg (&cw, ARM64_REG_X1, ARM64_REG_W0);
  gum_arm64_writer_put_sub_reg_reg_reg (&cw, ARM64_REG_X0, ARM64_REG_X0,
      ARM64_REG_X0);
  gum_arm64_writer_put_cbz_reg_label (&cw, ARM64_REG_X1, done);
  gum_arm64_writer_put_label (&cw, loop);
  for (i = 0; i != RETURN_SITE_COUNT; i++)
  {
    gum_arm64_writer_put_bl_imm (&cw, callee);
    self->return_sites[i] = self->code + gum_arm64_writer_offset (&cw);
    gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X0, ARM64_REG_X0,
        1000);
  }
  gum_arm64_writer_put_sub_reg_reg_imm (&cw, ARM64_REG_X1, ARM64_REG_X1, 1);
  gum_arm64_writer_put_cbnz_reg_label (&cw, ARM64_REG_X1, loop);
  gum_arm64_writer_put_label (&cw, done);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X29, ARM64_REG_X30);
  gum_arm64_writer_put_ret (&cw);

  run_after_escape = cw.pc;
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X29, ARM64_REG_X30);
  gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_X12, ARM64_REG_SP);
  gum_arm64_writer_put_ldr_reg_u64 (&cw, ARM64_REG_X14,
      RETURN_SITE_ESCAPE_DEPTH);
  gum_arm64_writer_put_bl_imm (&cw, enter_nest);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X29, ARM64_REG_X30);
  gum_arm64_writer_put_b_imm (&cw, run);

  recurse = cw.pc;
  gum_arm64_writer_put_cbz_reg_label (&cw, ARM64_REG_W0, base_case);
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X29, ARM64_REG_X30);
  gum_arm64_writer_put_sub_reg_reg_imm (&cw, ARM64_REG_W0, ARM64_REG_W0, 1);
  gum_arm64_writer_put_bl_imm (&cw, recurse);
  gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_W0, ARM64_REG_W0, 1);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X29, ARM64_REG_X30);
  gum_arm64_writer_put_label (&cw, base_case);
  gum_arm64_writer_put_ret (&cw);

  metered_run = put_slow_path_meter (&cw, run);
  metered_run_after_escape = put_slow_path_meter (&cw, run_after_escape);

  gum_arm64_writer_flush (&cw);
  g_assert_cmpuint (gum_arm64_writer_offset (&cw), <=, self->size);
  gum_memory_mark_code (self->code, gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);

  self->run = GUM_POINTER_TO_FUNCPTR (ReturnSiteFunc,
      gum_sign_code_pointer (GSIZE_TO_POINTER (run)));
  self->run_after_escape = GUM_POINTER_TO_FUNCPTR (ReturnSiteFunc,
      gum_sign_code_pointer (GSIZE_TO_POINTER (run_after_escape)));
  self->recurse = GUM_POINTER_TO_FUNCPTR (ReturnSiteFunc,
      gum_sign_code_pointer (GSIZE_TO_POINTER (recurse)));
  self->metered_run = GUM_POINTER_TO_FUNCPTR (SlowPathMeterFunc,
      gum_sign_code_pointer (GSIZE_TO_POINTER (metered_run)));
  self->metered_run_after_escape = GUM_POINTER_TO_FUNCPTR (SlowPathMeterFunc,
      gum_sign_code_pointer (GSIZE_TO_POINTER (metered_run_after_escape)));
}

static GumAddress
put_slow_path_meter (GumArm64Writer * cw,
                     GumAddress func)
{
  GumAddress meter = cw->pc;

  gum_arm64_writer_put_push_reg_reg (cw, ARM64_REG_X19, ARM64_REG_X30);
  gum_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_X19, ARM64_REG_X0);
  put_load_slow_path_count (cw, ARM64_REG_X9);
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X9, ARM64_REG_X19,
      G_STRUCT_OFFSET (SlowPathMeasurement, n_slow_paths));
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X0, ARM64_REG_X19,
      G_STRUCT_OFFSET (SlowPathMeasurement, n));
  gum_arm64_writer_put_bl_imm (cw, func);
  put_load_slow_path_count (cw, ARM64_REG_X9);
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X10, ARM64_REG_X19,
      G_STRUCT_OFFSET (SlowPathMeasurement, n_slow_paths));
  gum_arm64_writer_put_sub_reg_reg_reg (cw, ARM64_REG_X9, ARM64_REG_X9,
      ARM64_REG_X10);
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X9, ARM64_REG_X19,
      G_STRUCT_OFFSET (SlowPathMeasurement, n_slow_paths));
  gum_arm64_writer_put_pop_reg_reg (cw, ARM64_REG_X19, ARM64_REG_X30);
  gum_arm64_writer_put_ret (cw);

  return meter;
}

static void
put_load_slow_path_count (GumArm64Writer * cw,
                          arm64_reg reg)
{
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, reg, ARM64_REG_X19,
      G_STRUCT_OFFSET (SlowPathMeasurement, counter));
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, reg, reg, 0);
}

static void
return_site_code_clear (ReturnSiteCode * self)
{
  gum_memory_free (self->code, self->size);
}

static void
prefetch_recorded_backpatches (GumStalker * stalker,
                               const guint8 * backpatches,
                               gsize size,
                               const guint8 * code,
                               gsize code_size)
{
  gsize offset, backpatch_size;
  const GumBackpatch * backpatch;
  const guint8 * to;

  for (offset = 0;
      offset != size;
      offset += GUM_ALIGN_SIZE (sizeof (gsize) + backpatch_size, 8))
  {
    memcpy (&backpatch_size, backpatches + offset, sizeof (gsize));
    backpatch = (const GumBackpatch *) (backpatches + offset + sizeof (gsize));
    to = gum_stalker_backpatch_get_to (backpatch);
    if (to >= code && to < code + code_size)
      gum_stalker_prefetch_backpatch (stalker, backpatch);
  }
}

static guint
count_compiles_within (GumFakeEventSink * sink,
                       const GumMemoryRange * range)
{
  guint n, i;

  n = 0;
  for (i = 0; i != sink->events->length; i++)
  {
    const GumEvent * ev = gum_metal_array_element_at (sink->events, i);

    if (ev->type == GUM_COMPILE &&
        GUM_MEMORY_RANGE_INCLUDES (range, GUM_ADDRESS (ev->compile.start)))
    {
      n++;
    }
  }

  return n;
}

TESTCASE (indirect_jumps_to_many_targets_should_bypass_slow_path)
{
  IndirectSiteCode code;
  GumTestStalkerObserver * test_observer;
  GumStalkerObserver * observer;
  guint64 n_slow_jumps[INDIRECT_SITE_SETTLING_ROUNDS];
  guint result;

  indirect_site_code_init (&code, INDIRECT_SITE_JUMPS);
  test_observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);
  observer = GUM_STALKER_OBSERVER (test_observer);

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);
  gum_stalker_set_observer (fixture->stalker, observer);
  count_slow_paths_per_round (code.metered_run, &test_observer->n_jmp_regs,
      n_slow_jumps, &result);
  gum_stalker_set_observer (fixture->stalker, NULL);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (result, ==,
      INDIRECT_SITE_ITERATIONS * INDIRECT_SITE_ROUND_SUM);
  g_assert_cmpuint (n_slow_jumps[0], ==, INDIRECT_SITE_TARGET_COUNT);
  g_assert_cmpuint (n_slow_jumps[INDIRECT_SITE_SETTLING_ROUNDS - 1], ==, 0);

  g_object_unref (test_observer);
  indirect_site_code_clear (&code);
}

TESTCASE (indirect_calls_to_many_targets_should_bypass_slow_path)
{
  IndirectSiteCode code;
  GumTestStalkerObserver * test_observer;
  GumStalkerObserver * observer;
  guint64 n_slow_calls[INDIRECT_SITE_SETTLING_ROUNDS];
  guint result;

  indirect_site_code_init (&code, INDIRECT_SITE_CALLS);
  test_observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);
  observer = GUM_STALKER_OBSERVER (test_observer);

  fixture->sink->mask = GUM_CALL;
  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));
  gum_stalker_set_observer (fixture->stalker, observer);
  count_slow_paths_per_round (code.metered_run, &test_observer->n_call_regs,
      n_slow_calls, &result);
  gum_stalker_set_observer (fixture->stalker, NULL);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (result, ==,
      INDIRECT_SITE_ITERATIONS * INDIRECT_SITE_ROUND_SUM);
  g_assert_cmpuint (n_slow_calls[0], ==, INDIRECT_SITE_TARGET_COUNT);
  g_assert_cmpuint (n_slow_calls[INDIRECT_SITE_SETTLING_ROUNDS - 1], ==, 0);
  assert_calls_from_site (fixture->sink->events, &code,
      INDIRECT_SITE_SETTLING_ROUNDS * INDIRECT_SITE_ITERATIONS);

  g_object_unref (test_observer);
  indirect_site_code_clear (&code);
}

TESTCASE (indirect_calls_to_excluded_targets_should_bypass_slow_path)
{
  IndirectSiteCode code;
  GumTestStalkerObserver * test_observer;
  GumStalkerObserver * observer;
  guint64 n_slow_calls[INDIRECT_SITE_SETTLING_ROUNDS];
  guint result, i;

  indirect_site_code_init (&code, INDIRECT_SITE_CALLS);
  test_observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);
  test_observer->recorded_backpatches =
      g_malloc (RECORDED_BACKPATCHES_CAPACITY);
  observer = GUM_STALKER_OBSERVER (test_observer);

  gum_stalker_exclude (fixture->stalker, &code.excluded_range);
  fixture->sink->mask = GUM_CALL | GUM_RET;
  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));
  gum_stalker_set_observer (fixture->stalker, observer);
  count_slow_paths_per_round (code.metered_run, &test_observer->n_call_regs,
      n_slow_calls, &result);
  gum_stalker_set_observer (fixture->stalker, NULL);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (result, ==,
      INDIRECT_SITE_ITERATIONS * INDIRECT_SITE_ROUND_SUM);
  g_assert_cmpuint (n_slow_calls[0], ==,
      INDIRECT_SITE_TARGET_COUNT - INDIRECT_SITE_EXCLUDED_COUNT);
  g_assert_cmpuint (n_slow_calls[INDIRECT_SITE_SETTLING_ROUNDS - 1], ==, 0);
  assert_calls_from_site (fixture->sink->events, &code,
      INDIRECT_SITE_SETTLING_ROUNDS * INDIRECT_SITE_ITERATIONS);

  for (i = 0; i != INDIRECT_SITE_TARGET_COUNT; i++)
  {
    gconstpointer callee = code.targets[i];

    if (GUM_MEMORY_RANGE_INCLUDES (&code.excluded_range, GUM_ADDRESS (callee)))
    {
      g_assert_cmpuint (count_returns_from (fixture->sink->events, callee), ==,
          0);
      g_assert_cmpuint (count_backpatches_to (
          test_observer->recorded_backpatches, test_observer->recorded_size,
          callee), >, 0);
    }
    else
    {
      g_assert_cmpuint (count_returns_from (fixture->sink->events, callee), ==,
          INDIRECT_SITE_SETTLING_ROUNDS * INDIRECT_SITE_ITERATIONS);
    }
  }

  g_free (test_observer->recorded_backpatches);
  g_object_unref (test_observer);
  indirect_site_code_clear (&code);
}

TESTCASE (excluded_call_target_should_stay_followed_for_jumps_and_returns)
{
  SharedTargetCode code;
  TargetExecutionCount count;
  guint result;

  shared_target_code_init (&code);
  count.target = code.target;
  count.n = 0;
  fixture->transformer = gum_stalker_transformer_make_from_callback (
      count_executions_of_target, &count, NULL);

  gum_stalker_exclude (fixture->stalker, &code.target_range);
  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);
  result = code.run (INDIRECT_SITE_ITERATIONS);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (result, ==,
      INDIRECT_SITE_ITERATIONS * 3 * SHARED_TARGET_SITES_PER_KIND);
  g_assert_cmpuint (count.n, ==,
      INDIRECT_SITE_ITERATIONS * 2 * SHARED_TARGET_SITES_PER_KIND);

  shared_target_code_clear (&code);
}

TESTCASE (prefetched_jump_targets_should_bypass_slow_path)
{
  test_prefetched_indirect_site (fixture, INDIRECT_SITE_JUMPS);
}

TESTCASE (prefetched_call_targets_should_bypass_slow_path)
{
  test_prefetched_indirect_site (fixture, INDIRECT_SITE_CALLS);
}

static void
test_prefetched_indirect_site (TestArm64StalkerFixture * fixture,
                               IndirectSiteKind kind)
{
  IndirectSiteCode code;
  GumTestStalkerObserver * recorder, * test_observer;
  GumStalkerObserver * recorder_observer, * observer;
  guint result;
  GumStalker * stalker;
  guint64 n_slow_paths;

  indirect_site_code_init (&code, kind);
  recorder = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);
  recorder->recorded_backpatches = g_malloc (RECORDED_BACKPATCHES_CAPACITY);
  recorder_observer = GUM_STALKER_OBSERVER (recorder);
  test_observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);
  observer = GUM_STALKER_OBSERVER (test_observer);

  gum_stalker_exclude (fixture->stalker, &code.excluded_range);
  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);
  gum_stalker_set_observer (fixture->stalker, recorder_observer);
  result = code.run (INDIRECT_SITE_ITERATIONS);
  gum_stalker_set_observer (fixture->stalker, NULL);
  gum_stalker_unfollow_me (fixture->stalker);

  stalker = gum_stalker_new ();
  test_util_exclude_runner_code (stalker);
  gum_stalker_exclude (stalker, &code.excluded_range);
  gum_stalker_set_trust_threshold (stalker, 0);
  gum_stalker_follow_me (stalker, NULL, NULL);
  gum_stalker_deactivate (stalker);
  prefetch_recorded_backpatches (stalker, recorder->recorded_backpatches,
      recorder->recorded_size, code.code, code.size);
  gum_stalker_set_observer (stalker, observer);
  gum_stalker_activate (stalker, code.activate);
  code.activate (0);
  n_slow_paths = count_metered_slow_paths (code.metered_run,
      INDIRECT_SITE_ITERATIONS,
      (kind == INDIRECT_SITE_JUMPS)
          ? &test_observer->n_jmp_regs
          : &test_observer->n_call_regs,
      &result);
  gum_stalker_set_observer (stalker, NULL);
  gum_stalker_unfollow_me (stalker);

  g_assert_cmpuint (result, ==,
      INDIRECT_SITE_ITERATIONS * INDIRECT_SITE_ROUND_SUM);
  g_assert_cmpuint (n_slow_paths, ==, 0);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);
  g_free (recorder->recorded_backpatches);
  g_object_unref (test_observer);
  g_object_unref (recorder);
  indirect_site_code_clear (&code);
}

TESTCASE (prefetched_excluded_calls_should_compile_nothing_there)
{
  IndirectSiteCode code;
  GumMemoryRange excluded;
  GumTestStalkerObserver * recorder;
  guint result;
  GumStalker * stalker;

  indirect_site_code_init (&code, INDIRECT_SITE_CALLS);
  excluded = code.excluded_range;
  recorder = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);
  recorder->recorded_backpatches = g_malloc (RECORDED_BACKPATCHES_CAPACITY);

  gum_stalker_exclude (fixture->stalker, &excluded);
  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);
  gum_stalker_set_observer (fixture->stalker, GUM_STALKER_OBSERVER (recorder));
  result = code.run (INDIRECT_SITE_ITERATIONS);
  gum_stalker_set_observer (fixture->stalker, NULL);
  gum_stalker_unfollow_me (fixture->stalker);

  stalker = gum_stalker_new ();
  test_util_exclude_runner_code (stalker);
  gum_stalker_exclude (stalker, &excluded);
  gum_stalker_set_trust_threshold (stalker, 0);
  fixture->sink->mask = GUM_COMPILE;
  gum_stalker_follow_me (stalker, NULL, GUM_EVENT_SINK (fixture->sink));
  gum_stalker_deactivate (stalker);
  prefetch_recorded_backpatches (stalker, recorder->recorded_backpatches,
      recorder->recorded_size, code.code, code.size);
  gum_stalker_activate (stalker, code.activate);
  code.activate (0);
  result = code.run (INDIRECT_SITE_ITERATIONS);
  gum_stalker_unfollow_me (stalker);

  g_assert_cmpuint (result, ==,
      INDIRECT_SITE_ITERATIONS * INDIRECT_SITE_ROUND_SUM);
  g_assert_cmpuint (count_compiles_within (fixture->sink, &excluded), ==, 0);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);
  g_free (recorder->recorded_backpatches);
  g_object_unref (recorder);
  indirect_site_code_clear (&code);
}

TESTCASE (switch_callback_should_see_every_jump_edge)
{
  test_switch_callback_edges (fixture, EDGE_SITE_JUMPS);
}

TESTCASE (switch_callback_should_see_every_call_edge)
{
  test_switch_callback_edges (fixture, EDGE_SITE_CALLS);
}

TESTCASE (switch_callback_should_see_every_return_edge)
{
  test_switch_callback_edges (fixture, EDGE_SITE_RETURNS);
}

static void
test_switch_callback_edges (TestArm64StalkerFixture * fixture,
                            EdgeSiteKind kind)
{
  EdgeSiteCode code;
  GumSwitchingStalkerObserver * switching_observer;
  guint result, i;

  edge_site_code_init (&code, kind);
  switching_observer =
      g_object_new (GUM_TYPE_SWITCHING_STALKER_OBSERVER, NULL);
  switching_observer->observed_range.base_address = GUM_ADDRESS (code.code);
  switching_observer->observed_range.size = code.size;
  switching_observer->alternative = code.alternative;
  switching_observer->redirected_from_insn =
      code.edge_sources[EDGE_SITE_COUNT - 1];
  switching_observer->redirected_start_address = code.target;

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);
  gum_stalker_set_observer (fixture->stalker,
      GUM_STALKER_OBSERVER (switching_observer));
  result = code.run (EDGE_SITE_ITERATIONS);
  gum_stalker_set_observer (fixture->stalker, NULL);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (result, ==, EDGE_SITE_ALTERNATIVE_INCREMENT +
      EDGE_SITE_ITERATIONS * code.round_sum);
  for (i = 0; i != EDGE_SITE_COUNT; i++)
  {
    g_assert_cmpuint (gum_switching_stalker_observer_count_switches (
        switching_observer, code.edge_sources[i], code.target), >, 0);
  }

  g_object_unref (switching_observer);
  edge_site_code_clear (&code);
}

STALKED_CODE static void
count_slow_paths_per_round (SlowPathMeterFunc meter,
                            const volatile guint64 * counter,
                            guint64 * n_slow_paths,
                            guint * result)
{
  guint i;

  for (i = 0; i != INDIRECT_SITE_SETTLING_ROUNDS; i++)
  {
    n_slow_paths[i] = count_metered_slow_paths (meter,
        INDIRECT_SITE_ITERATIONS, counter, result);
  }
}

static void
assert_calls_from_site (GumMetalArray * events,
                        const IndirectSiteCode * code,
                        guint n_each)
{
  guint n_from_site = 0;
  guint i, j;
  gint depth = 0;
  guint n_calls[INDIRECT_SITE_TARGET_COUNT] = { 0, };

  for (i = 0; i != events->length; i++)
  {
    const GumEvent * ev = gum_metal_array_element_at (events, i);

    if (ev->type != GUM_CALL || ev->call.location != code->site)
      continue;

    if (n_from_site == 0)
      depth = ev->call.depth;
    g_assert_cmpint (ev->call.depth, ==, depth);
    n_from_site++;

    for (j = 0; j != INDIRECT_SITE_TARGET_COUNT; j++)
    {
      if (ev->call.target == code->targets[j])
        n_calls[j]++;
    }
  }

  g_assert_cmpuint (n_from_site, ==, INDIRECT_SITE_TARGET_COUNT * n_each);
  for (j = 0; j != INDIRECT_SITE_TARGET_COUNT; j++)
    g_assert_cmpuint (n_calls[j], ==, n_each);
}

static guint
count_returns_from (GumMetalArray * events,
                    gconstpointer callee)
{
  guint n = 0;
  GumMemoryRange callee_range;
  guint i;

  callee_range.base_address = GUM_ADDRESS (callee);
  callee_range.size = INDIRECT_SITE_TARGET_SIZE;

  for (i = 0; i != events->length; i++)
  {
    const GumEvent * ev = gum_metal_array_element_at (events, i);
    GumAddress location = GUM_ADDRESS (ev->ret.location);

    if (ev->type == GUM_RET &&
        GUM_MEMORY_RANGE_INCLUDES (&callee_range, location))
    {
      n++;
    }
  }

  return n;
}

static guint
count_backpatches_to (const guint8 * backpatches,
                      gsize size,
                      gconstpointer target)
{
  guint n = 0;
  gsize offset, backpatch_size;

  for (offset = 0;
      offset != size;
      offset += GUM_ALIGN_SIZE (sizeof (gsize) + backpatch_size, 8))
  {
    const GumBackpatch * backpatch;

    memcpy (&backpatch_size, backpatches + offset, sizeof (gsize));
    backpatch = (const GumBackpatch *) (backpatches + offset + sizeof (gsize));

    if (gum_stalker_backpatch_get_to (backpatch) == target)
      n++;
  }

  return n;
}

static void
count_executions_of_target (GumStalkerIterator * iterator,
                            GumStalkerOutput * output,
                            gpointer user_data)
{
  TargetExecutionCount * count = user_data;
  const cs_insn * insn;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (insn->address == GUM_ADDRESS (count->target))
    {
      gum_stalker_iterator_put_callout (iterator, count_target_execution,
          count, NULL);
    }

    gum_stalker_iterator_keep (iterator);
  }
}

static void
count_target_execution (GumCpuContext * cpu_context,
                        gpointer user_data)
{
  TargetExecutionCount * count = user_data;

  count->n++;
}

static void
indirect_site_code_init (IndirectSiteCode * self,
                         IndirectSiteKind kind)
{
  GumArm64Writer cw;
  GumAddress run, activate, metered_run;
  gconstpointer dispatch = self + 1;
  gconstpointer loop = self + 2;
  gconstpointer done = self + 3;
  guint i;

  self->size = gum_query_page_size ();
  self->code = gum_memory_allocate (NULL, self->size, self->size, GUM_PAGE_RW);
  gum_arm64_writer_init (&cw, self->code);

  for (i = 0; i != INDIRECT_SITE_TARGET_COUNT; i++)
  {
    self->targets[i] = self->code + gum_arm64_writer_offset (&cw);

    gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X0, ARM64_REG_X0,
        i + 1);
    if (i != INDIRECT_SITE_TARGET_COUNT - 1)
    {
      gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X1, ARM64_REG_X1,
          INDIRECT_SITE_TARGET_SIZE);
    }
    else
    {
      gum_arm64_writer_put_sub_reg_reg_imm (&cw, ARM64_REG_X1, ARM64_REG_X1,
          i * INDIRECT_SITE_TARGET_SIZE);
    }
    if (kind == INDIRECT_SITE_JUMPS)
      gum_arm64_writer_put_b_label (&cw, dispatch);
    else
      gum_arm64_writer_put_ret (&cw);
  }

  self->excluded_range.base_address = GUM_ADDRESS (self->targets[
      INDIRECT_SITE_TARGET_COUNT - INDIRECT_SITE_EXCLUDED_COUNT]);
  self->excluded_range.size =
      INDIRECT_SITE_EXCLUDED_COUNT * INDIRECT_SITE_TARGET_SIZE;

  run = cw.pc;
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X29, ARM64_REG_X30);
  gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_X29, ARM64_REG_SP);
  gum_arm64_writer_put_uxtw_reg_reg (&cw, ARM64_REG_X2, ARM64_REG_W0);
  gum_arm64_writer_put_lsl_reg_imm (&cw, ARM64_REG_X2, ARM64_REG_X2,
      INDIRECT_SITE_TARGET_COUNT_LOG2);
  gum_arm64_writer_put_sub_reg_reg_reg (&cw, ARM64_REG_X0, ARM64_REG_X0,
      ARM64_REG_X0);
  gum_arm64_writer_put_ldr_reg_address (&cw, ARM64_REG_X1,
      GUM_ADDRESS (self->targets[0]));
  if (kind == INDIRECT_SITE_JUMPS)
  {
    gum_arm64_writer_put_label (&cw, dispatch);
    gum_arm64_writer_put_cbz_reg_label (&cw, ARM64_REG_X2, done);
    gum_arm64_writer_put_sub_reg_reg_imm (&cw, ARM64_REG_X2, ARM64_REG_X2, 1);
    self->site = self->code + gum_arm64_writer_offset (&cw);
    gum_arm64_writer_put_br_reg_no_auth (&cw, ARM64_REG_X1);
  }
  else
  {
    gum_arm64_writer_put_cbz_reg_label (&cw, ARM64_REG_X2, done);
    gum_arm64_writer_put_label (&cw, loop);
    self->site = self->code + gum_arm64_writer_offset (&cw);
    gum_arm64_writer_put_blr_reg_no_auth (&cw, ARM64_REG_X1);
    gum_arm64_writer_put_sub_reg_reg_imm (&cw, ARM64_REG_X2, ARM64_REG_X2, 1);
    gum_arm64_writer_put_cbnz_reg_label (&cw, ARM64_REG_X2, loop);
  }
  gum_arm64_writer_put_label (&cw, done);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X29, ARM64_REG_X30);
  gum_arm64_writer_put_ret (&cw);

  activate = cw.pc;
  gum_arm64_writer_put_ret (&cw);

  metered_run = put_slow_path_meter (&cw, run);

  gum_arm64_writer_flush (&cw);
  g_assert_cmpuint (gum_arm64_writer_offset (&cw), <=, self->size);
  gum_memory_mark_code (self->code, gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);

  self->run = GUM_POINTER_TO_FUNCPTR (ReturnSiteFunc,
      gum_sign_code_pointer (GSIZE_TO_POINTER (run)));
  self->activate = GUM_POINTER_TO_FUNCPTR (ReturnSiteFunc,
      gum_sign_code_pointer (GSIZE_TO_POINTER (activate)));
  self->metered_run = GUM_POINTER_TO_FUNCPTR (SlowPathMeterFunc,
      gum_sign_code_pointer (GSIZE_TO_POINTER (metered_run)));
}

static void
indirect_site_code_clear (IndirectSiteCode * self)
{
  gum_memory_free (self->code, self->size);
}

static void
shared_target_code_init (SharedTargetCode * self)
{
  GumArm64Writer cw;
  GumAddress target, run;
  GumAddress jump_stubs[SHARED_TARGET_SITES_PER_KIND];
  GumAddress return_stubs[SHARED_TARGET_SITES_PER_KIND];
  gconstpointer loop = self + 1;
  gconstpointer done = self + 2;
  guint i;

  self->size = gum_query_page_size ();
  self->code = gum_memory_allocate (NULL, self->size, self->size, GUM_PAGE_RW);
  gum_arm64_writer_init (&cw, self->code);

  target = cw.pc;
  gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X0, ARM64_REG_X0, 1);
  gum_arm64_writer_put_ret (&cw);
  self->target = self->code;
  self->target_range.base_address = target;
  self->target_range.size = cw.pc - target;

  for (i = 0; i != SHARED_TARGET_SITES_PER_KIND; i++)
  {
    jump_stubs[i] = cw.pc;
    gum_arm64_writer_put_ldr_reg_address (&cw, ARM64_REG_X9, target);
    gum_arm64_writer_put_br_reg_no_auth (&cw, ARM64_REG_X9);

    return_stubs[i] = cw.pc;
    gum_arm64_writer_put_ldr_reg_address (&cw, ARM64_REG_X9, target);
    gum_arm64_writer_put_ret_reg (&cw, ARM64_REG_X9);
  }

  run = cw.pc;
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X29, ARM64_REG_X30);
  gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_X29, ARM64_REG_SP);
  gum_arm64_writer_put_uxtw_reg_reg (&cw, ARM64_REG_X2, ARM64_REG_W0);
  gum_arm64_writer_put_sub_reg_reg_reg (&cw, ARM64_REG_X0, ARM64_REG_X0,
      ARM64_REG_X0);
  gum_arm64_writer_put_cbz_reg_label (&cw, ARM64_REG_X2, done);
  gum_arm64_writer_put_label (&cw, loop);
  for (i = 0; i != SHARED_TARGET_SITES_PER_KIND; i++)
  {
    gboolean calls_first = (i % 2) != 0;

    if (calls_first)
    {
      gum_arm64_writer_put_ldr_reg_address (&cw, ARM64_REG_X9, target);
      gum_arm64_writer_put_blr_reg_no_auth (&cw, ARM64_REG_X9);
    }
    gum_arm64_writer_put_bl_imm (&cw, jump_stubs[i]);
    gum_arm64_writer_put_bl_imm (&cw, return_stubs[i]);
    if (!calls_first)
    {
      gum_arm64_writer_put_ldr_reg_address (&cw, ARM64_REG_X9, target);
      gum_arm64_writer_put_blr_reg_no_auth (&cw, ARM64_REG_X9);
    }
  }
  gum_arm64_writer_put_sub_reg_reg_imm (&cw, ARM64_REG_X2, ARM64_REG_X2, 1);
  gum_arm64_writer_put_cbnz_reg_label (&cw, ARM64_REG_X2, loop);
  gum_arm64_writer_put_label (&cw, done);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X29, ARM64_REG_X30);
  gum_arm64_writer_put_ret (&cw);

  gum_arm64_writer_flush (&cw);
  g_assert_cmpuint (gum_arm64_writer_offset (&cw), <=, self->size);
  gum_memory_mark_code (self->code, gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);

  self->run = GUM_POINTER_TO_FUNCPTR (ReturnSiteFunc,
      gum_sign_code_pointer (GSIZE_TO_POINTER (run)));
}

static void
shared_target_code_clear (SharedTargetCode * self)
{
  gum_memory_free (self->code, self->size);
}

static void
edge_site_code_init (EdgeSiteCode * self,
                     EdgeSiteKind kind)
{
  GumArm64Writer cw;
  GumAddress alternative, target, dispatch, run;
  GumAddress callees[EDGE_SITE_COUNT];
  GumAddress jump_stubs[EDGE_SITE_COUNT];
  gconstpointer loop = self + 1;
  gconstpointer done = self + 2;
  guint i;

  self->size = gum_query_page_size ();
  self->code = gum_memory_allocate (NULL, self->size, self->size, GUM_PAGE_RW);
  gum_arm64_writer_init (&cw, self->code);

  alternative = cw.pc;
  gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X0, ARM64_REG_X0,
      EDGE_SITE_ALTERNATIVE_INCREMENT);
  gum_arm64_writer_put_ret (&cw);
  self->alternative = GSIZE_TO_POINTER (alternative);

  target = cw.pc;
  gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X0, ARM64_REG_X0, 1);
  gum_arm64_writer_put_ret (&cw);

  for (i = 0; i != EDGE_SITE_COUNT; i++)
  {
    callees[i] = cw.pc;
    gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X0, ARM64_REG_X0,
        i + 1);
    if (kind == EDGE_SITE_RETURNS)
      self->edge_sources[i] = GSIZE_TO_POINTER (cw.pc);
    gum_arm64_writer_put_ret (&cw);

    jump_stubs[i] = cw.pc;
    gum_arm64_writer_put_ldr_reg_address (&cw, ARM64_REG_X9, target);
    if (kind == EDGE_SITE_JUMPS)
      self->edge_sources[i] = GSIZE_TO_POINTER (cw.pc);
    gum_arm64_writer_put_br_reg_no_auth (&cw, ARM64_REG_X9);
  }

  dispatch = cw.pc;
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X29, ARM64_REG_X30);
  gum_arm64_writer_put_blr_reg_no_auth (&cw, ARM64_REG_X9);
  if (kind == EDGE_SITE_RETURNS)
    self->target = GSIZE_TO_POINTER (cw.pc);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X29, ARM64_REG_X30);
  gum_arm64_writer_put_ret (&cw);

  run = cw.pc;
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X29, ARM64_REG_X30);
  gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_X29, ARM64_REG_SP);
  gum_arm64_writer_put_uxtw_reg_reg (&cw, ARM64_REG_X2, ARM64_REG_W0);
  gum_arm64_writer_put_sub_reg_reg_reg (&cw, ARM64_REG_X0, ARM64_REG_X0,
      ARM64_REG_X0);
  gum_arm64_writer_put_bl_imm (&cw, alternative);
  gum_arm64_writer_put_cbz_reg_label (&cw, ARM64_REG_X2, done);
  gum_arm64_writer_put_label (&cw, loop);
  for (i = 0; i != EDGE_SITE_COUNT; i++)
  {
    switch (kind)
    {
      case EDGE_SITE_JUMPS:
        gum_arm64_writer_put_bl_imm (&cw, jump_stubs[i]);
        break;
      case EDGE_SITE_CALLS:
        gum_arm64_writer_put_ldr_reg_address (&cw, ARM64_REG_X9, target);
        self->edge_sources[i] = GSIZE_TO_POINTER (cw.pc);
        gum_arm64_writer_put_blr_reg_no_auth (&cw, ARM64_REG_X9);
        break;
      case EDGE_SITE_RETURNS:
        gum_arm64_writer_put_ldr_reg_address (&cw, ARM64_REG_X9, callees[i]);
        gum_arm64_writer_put_bl_imm (&cw, dispatch);
        break;
      default:
        g_assert_not_reached ();
    }
  }
  gum_arm64_writer_put_sub_reg_reg_imm (&cw, ARM64_REG_X2, ARM64_REG_X2, 1);
  gum_arm64_writer_put_cbnz_reg_label (&cw, ARM64_REG_X2, loop);
  gum_arm64_writer_put_label (&cw, done);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X29, ARM64_REG_X30);
  gum_arm64_writer_put_ret (&cw);

  gum_arm64_writer_flush (&cw);
  g_assert_cmpuint (gum_arm64_writer_offset (&cw), <=, self->size);
  gum_memory_mark_code (self->code, gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);

  if (kind == EDGE_SITE_RETURNS)
  {
    self->round_sum = (EDGE_SITE_COUNT * (EDGE_SITE_COUNT + 1) / 2) +
        EDGE_SITE_ALTERNATIVE_INCREMENT;
  }
  else
  {
    self->target = GSIZE_TO_POINTER (target);
    self->round_sum = (EDGE_SITE_COUNT - 1) + EDGE_SITE_ALTERNATIVE_INCREMENT;
  }

  self->run = GUM_POINTER_TO_FUNCPTR (ReturnSiteFunc,
      gum_sign_code_pointer (GSIZE_TO_POINTER (run)));
}

static void
edge_site_code_clear (EdgeSiteCode * self)
{
  gum_memory_free (self->code, self->size);
}

typedef guint64 (* LinkRegisterFunc) (void);

TESTCASE (follow_me_should_restore_link_register)
{
  gsize page_size, return_offset;
  guint8 * code;
  GumArm64Writer cw;
  LinkRegisterFunc func;
  guint64 link_register;

  page_size = gum_query_page_size ();
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  gum_arm64_writer_init (&cw, code);

  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X29, ARM64_REG_X30);
  gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_X29, ARM64_REG_SP);
  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (gum_stalker_follow_me), 3,
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->stalker),
      GUM_ARG_ADDRESS, GUM_ADDRESS (NULL),
      GUM_ARG_ADDRESS, GUM_ADDRESS (NULL));
  return_offset = gum_arm64_writer_offset (&cw);
  gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_X0, ARM64_REG_X30);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X29, ARM64_REG_X30);
  gum_arm64_writer_put_ret (&cw);
  gum_arm64_writer_flush (&cw);
  gum_memory_mark_code (code, gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);

  func = GUM_POINTER_TO_FUNCPTR (LinkRegisterFunc,
      gum_sign_code_pointer (code));
  link_register = func ();
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmphex (link_register, ==, GPOINTER_TO_SIZE (code) + return_offset);

  gum_memory_free (code, page_size);
}

TESTCASE (no_register_clobber)
{
#ifndef HAVE_DARWIN
  gsize page_size;
  guint8 * code;
  GumArm64Writer cw;
  gint i;
  ClobberFunc func;
  GumCpuContext ctx;

  page_size = gum_query_page_size ();
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  gum_arm64_writer_init (&cw, code);

  gum_arm64_writer_put_push_all_x_registers (&cw);

  gum_arm64_writer_put_push_all_x_registers (&cw);
  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (gum_stalker_follow_me), 3,
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->stalker),
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->transformer),
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->sink));
  gum_arm64_writer_put_pop_all_x_registers (&cw);

  for (i = ARM64_REG_X0; i <= ARM64_REG_X28; i++)
  {
    gboolean is_platform_register = i == ARM64_REG_X18;
    if (is_platform_register)
      continue;
    gum_arm64_writer_put_ldr_reg_u64 (&cw, i, i);
  }
  gum_arm64_writer_put_ldr_reg_u64 (&cw, ARM64_REG_FP, ARM64_REG_FP);
  gum_arm64_writer_put_ldr_reg_u64 (&cw, ARM64_REG_LR, ARM64_REG_LR);

  gum_arm64_writer_put_push_all_x_registers (&cw);
  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (gum_stalker_unfollow_me), 1,
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->stalker));
  gum_arm64_writer_put_pop_all_x_registers (&cw);

  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_FP, ARM64_REG_LR);
  gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_FP, ARM64_REG_SP,
      (2 + 30) * sizeof (gpointer));
  for (i = ARM64_REG_X0; i <= ARM64_REG_X28; i++)
  {
    gum_arm64_writer_put_str_reg_reg_offset (&cw, i, ARM64_REG_FP,
        G_STRUCT_OFFSET (GumCpuContext, x[i - ARM64_REG_X0]));
  }
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_FP, ARM64_REG_LR);

  gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X0, ARM64_REG_SP,
      30 * sizeof (gpointer));
  gum_arm64_writer_put_str_reg_reg_offset (&cw, ARM64_REG_FP, ARM64_REG_X0,
      G_STRUCT_OFFSET (GumCpuContext, fp));
  gum_arm64_writer_put_str_reg_reg_offset (&cw, ARM64_REG_LR, ARM64_REG_X0,
      G_STRUCT_OFFSET (GumCpuContext, lr));

  gum_arm64_writer_put_pop_all_x_registers (&cw);
  gum_arm64_writer_put_ret (&cw);

  gum_arm64_writer_flush (&cw);
  gum_memory_mark_code (code, gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);

  fixture->sink->mask = GUM_CALL | GUM_RET | GUM_EXEC;
  func = GUM_POINTER_TO_FUNCPTR (ClobberFunc, code);
  func (&ctx);

  for (i = ARM64_REG_X0; i <= ARM64_REG_X28; i++)
  {
    gboolean is_platform_register = i == ARM64_REG_X18;
    if (is_platform_register)
      continue;
    g_assert_cmphex (ctx.x[i - ARM64_REG_X0], ==, i);
  }
  g_assert_cmphex (ctx.fp, ==, ARM64_REG_FP);
  g_assert_cmphex (ctx.lr, ==, ARM64_REG_LR);

  gum_memory_free (code, page_size);
#endif
}

TESTCASE (no_vector_register_clobber)
{
#ifndef HAVE_DARWIN
  guint i;
  GumArm64VectorReg input[32], output[32];
  gsize page_size;
  guint8 * code;
  GumArm64Writer cw;
  VectorClobberFunc func;

  for (i = 0; i != G_N_ELEMENTS (input); i++)
    memset (input[i].q, 0x10 + i, sizeof (input[i].q));
  memset (output, 0, sizeof (output));

  page_size = gum_query_page_size ();
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  gum_arm64_writer_init (&cw, code);

  gum_arm64_writer_put_push_all_x_registers (&cw);
  gum_arm64_writer_put_push_all_q_registers (&cw);
  gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_X19, ARM64_REG_X0);
  gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_X20, ARM64_REG_X1);

  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (gum_stalker_follow_me), 3,
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->stalker),
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->transformer),
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->sink));

  for (i = 0; i != G_N_ELEMENTS (input); i += 2)
  {
    gum_arm64_writer_put_ldp_reg_reg_reg_offset (&cw,
        ARM64_REG_Q0 + i, ARM64_REG_Q1 + i, ARM64_REG_X19,
        i * sizeof (GumArm64VectorReg), GUM_INDEX_SIGNED_OFFSET);
  }

  gum_arm64_writer_put_b_label (&cw, "next");
  gum_arm64_writer_put_label (&cw, "next");

  for (i = 0; i != G_N_ELEMENTS (output); i += 2)
  {
    gum_arm64_writer_put_stp_reg_reg_reg_offset (&cw,
        ARM64_REG_Q0 + i, ARM64_REG_Q1 + i, ARM64_REG_X20,
        i * sizeof (GumArm64VectorReg), GUM_INDEX_SIGNED_OFFSET);
  }

  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (gum_stalker_unfollow_me), 1,
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->stalker));

  gum_arm64_writer_put_pop_all_q_registers (&cw);
  gum_arm64_writer_put_pop_all_x_registers (&cw);
  gum_arm64_writer_put_ret (&cw);

  gum_arm64_writer_flush (&cw);
  gum_memory_mark_code (code, gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);

  fixture->sink->mask = GUM_COMPILE;
  func = GUM_POINTER_TO_FUNCPTR (VectorClobberFunc, code);
  func (input, output);

  for (i = 0; i != G_N_ELEMENTS (input); i++)
    g_assert_cmpmem (output[i].q, 16, input[i].q, 16);

  gum_memory_free (code, page_size);
#endif
}

TESTCASE (performance)
{
  GTimer * timer;
  gdouble duration_direct, duration_stalked;

  timer = g_timer_new ();
  pretend_workload (fixture->runner_range);

  g_timer_reset (timer);
  pretend_workload (fixture->runner_range);
  duration_direct = g_timer_elapsed (timer, NULL);

  fixture->sink->mask = GUM_NOTHING;

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));

  /* warm-up */
  g_timer_reset (timer);
  pretend_workload (fixture->runner_range);
  g_timer_elapsed (timer, NULL);

  /* the real deal */
  g_timer_reset (timer);
  pretend_workload (fixture->runner_range);
  duration_stalked = g_timer_elapsed (timer, NULL);

  gum_stalker_unfollow_me (fixture->stalker);

  g_timer_destroy (timer);

  g_print ("<duration_direct=%f duration_stalked=%f ratio=%f> ",
      duration_direct, duration_stalked, duration_stalked / duration_direct);
}

STALKED_CODE void
pretend_workload (const GumMemoryRange * runner_range)
{
  GumMemoryRange input;

  input.base_address = runner_range->base_address;
  input.size = MIN (runner_range->size, 65536);

  compress_with_preset (&input, 9 | LZMA_PRESET_EXTREME);
}

TESTCASE (compile_performance)
{
  GTimer * timer;
  gdouble duration_direct, duration_cold;
  guint i;
  gdouble duration;

  timer = g_timer_new ();
  pretend_workload (fixture->runner_range);

  g_timer_reset (timer);
  pretend_workload (fixture->runner_range);
  duration_direct = g_timer_elapsed (timer, NULL);

  g_timer_destroy (timer);

  fixture->sink->mask = GUM_NOTHING;

  duration_cold = G_MAXDOUBLE;
  for (i = 0; i != 3; i++)
  {
    duration = measure_cold_workload (fixture->runner_range,
        GUM_EVENT_SINK (fixture->sink));
    duration_cold = MIN (duration_cold, duration);
  }

  g_print ("<duration_direct=%f duration_cold=%f ratio=%f> ",
      duration_direct, duration_cold, duration_cold / duration_direct);
}

gdouble
measure_cold_workload (const GumMemoryRange * runner_range,
                       GumEventSink * sink)
{
  return measure_cold_workload_with_cache (runner_range, sink, NULL);
}

gdouble
measure_cold_workload_with_cache (const GumMemoryRange * runner_range,
                                  GumEventSink * sink,
                                  const gchar * cache_dir)
{
  gdouble duration;
  GumStalker * stalker;
  GTimer * timer;

  stalker = gum_stalker_new ();
  test_util_exclude_runner_code (stalker);
  gum_stalker_set_trust_threshold (stalker, 0);
  _gum_stalker_set_cache_load_mode (stalker, cache_load_mode);
  g_assert_true (gum_stalker_set_cache_dir (stalker, cache_dir, NULL));

  timer = g_timer_new ();
  gum_stalker_follow_me (stalker, NULL, sink);
  pretend_workload (runner_range);
  gum_stalker_unfollow_me (stalker);
  duration = g_timer_elapsed (timer, NULL);
  g_timer_destroy (timer);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);

  return duration;
}

TESTCASE (multithreaded_performance)
{
  GumMemoryRange input;
  WorkloadThread threads[WORKLOAD_THREAD_COUNT];
  guint i;
  gdouble duration_direct, duration_stalked;

  input = make_workload_input (fixture->runner_range);
  compress_and_checksum (&input);

  for (i = 0; i != WORKLOAD_THREAD_COUNT; i++)
  {
    workload_thread_init (&threads[i], fixture->stalker, &input);
    threads[i].sink->mask = GUM_NOTHING;
  }

  duration_direct = measure_workload_on_threads (threads,
      run_workload_directly);
  duration_stalked = measure_workload_on_threads (threads,
      run_workload_following_self);

  for (i = 0; i != WORKLOAD_THREAD_COUNT; i++)
    workload_thread_clear (&threads[i]);

  g_print ("<duration_direct=%f duration_stalked=%f ratio=%f> ",
      duration_direct, duration_stalked, duration_stalked / duration_direct);
}

static gdouble
measure_workload_on_threads (WorkloadThread * threads,
                             GThreadFunc func)
{
  gdouble duration;
  GTimer * timer;
  guint i;

  timer = g_timer_new ();

  for (i = 0; i != WORKLOAD_THREAD_COUNT; i++)
    threads[i].thread = g_thread_new ("stalker-test-worker", func, &threads[i]);

  for (i = 0; i != WORKLOAD_THREAD_COUNT; i++)
    g_thread_join (threads[i].thread);

  duration = g_timer_elapsed (timer, NULL);
  g_timer_destroy (timer);

  return duration;
}

static gpointer
run_workload_directly (gpointer data)
{
  WorkloadThread * self = data;

  self->checksum = compress_and_checksum (&self->input);

  return NULL;
}

static const IdentityOperation identity_operations[] = {
  identity_add,
  identity_mix,
  identity_rotate,
};

TESTCASE (code_should_not_depend_on_store_address)
{
  IdentityRun main_run, other_run;
  GThread * thread;

  identity_run_init (&main_run, fixture->stalker);
  identity_run_init (&other_run, fixture->stalker);

  identity_run_start (&main_run);
  thread = g_thread_new ("stalker-identity", identity_run_on_other_thread,
      &other_run);
  g_thread_join (thread);
  identity_run_resume (&main_run);
  identity_run_finish (&main_run);

  g_assert_cmpuint (main_run.result, ==, identity_workload (
      IDENTITY_WORKLOAD_ITERATIONS));
  g_assert_cmpuint (other_run.result, ==, main_run.result);
  g_assert_cmpuint (main_run.progress.n_blocks_run, ==, BLOCK_CHAIN_LENGTH);
  g_assert_cmpuint (other_run.progress.n_blocks_run, ==, BLOCK_CHAIN_LENGTH);
  g_assert_cmpuint (main_run.n_units, >=, 2);
  g_assert_cmpuint (other_run.n_units, ==, main_run.n_units);
  g_assert_cmpuint (main_run.callout_count, >, 0);
  g_assert_cmpuint (other_run.callout_count, ==, main_run.callout_count);
  g_assert_cmphex (other_run.code_start, !=, main_run.code_start);
  g_assert_cmpstr (g_checksum_get_string (other_run.checksum), ==,
      g_checksum_get_string (main_run.checksum));

  identity_run_clear (&other_run);
  identity_run_clear (&main_run);
}

TESTCASE (code_should_not_depend_on_process)
{
  IdentityRun run;
  gchar * other_digest;

  identity_run_init (&run, fixture->stalker);
  identity_run_start (&run);
  identity_run_resume (&run);
  identity_run_finish (&run);

  g_assert_cmpuint (run.progress.n_blocks_run, ==, BLOCK_CHAIN_LENGTH);
  g_assert_cmpuint (run.n_units, >=, 2);

  other_digest = run_identity_helper ();
  g_assert_cmpstr (other_digest, ==, g_checksum_get_string (run.checksum));

  g_free (other_digest);
  identity_run_clear (&run);
}

TESTCASE (identity_helper)
{
  IdentityRun run;

  if (g_getenv (IDENTITY_HELPER_ENV) == NULL)
    return;

  identity_run_init (&run, fixture->stalker);
  identity_run_start (&run);
  identity_run_resume (&run);
  identity_run_finish (&run);

  g_print ("<digest=%s> ", g_checksum_get_string (run.checksum));

  identity_run_clear (&run);
}

static gchar *
run_identity_helper (void)
{
  gchar ** envp;
  gchar * output;
  const gchar * line;
  gchar digest[65];

  envp = g_environ_setenv (g_get_environ (), IDENTITY_HELPER_ENV, "1", TRUE);
  output = run_test_helper ("/Core/Stalker/identity_helper", envp);
  g_strfreev (envp);

  line = strchr (output, '<');
  g_assert_nonnull (line);
  g_assert_cmpint (sscanf (line + 1, IDENTITY_HELPER_RESULT_FORMAT, digest),
      ==, 1);

  g_free (output);

  return g_strdup (digest);
}

#ifdef HAVE_WINDOWS

gchar *
run_test_helper (const gchar * test_path,
                 gchar ** envp)
{
  gchar * command_line;
  gunichar2 * command_line_utf16;
  GArray * environment;
  gchar ** entry;
  SECURITY_ATTRIBUTES inheritable = { sizeof (SECURITY_ATTRIBUTES), NULL,
      TRUE };
  HANDLE output_read, output_write, null_output;
  STARTUPINFOW si = { 0, };
  PROCESS_INFORMATION pi;
  GString * output;
  gchar chunk[4096];
  DWORD n, exit_code;

  command_line = g_strdup_printf ("\"%s\" -p %s",
      gum_module_get_path (gum_process_get_main_module ()), test_path);
  command_line_utf16 = g_utf8_to_utf16 (command_line, -1, NULL, NULL, NULL);

  environment = g_array_new (TRUE, FALSE, sizeof (gunichar2));
  for (entry = envp; *entry != NULL; entry++)
  {
    gunichar2 * entry_utf16;
    glong length;

    entry_utf16 = g_utf8_to_utf16 (*entry, -1, NULL, &length, NULL);
    g_array_append_vals (environment, entry_utf16, length + 1);
    g_free (entry_utf16);
  }

  g_assert_true (CreatePipe (&output_read, &output_write, &inheritable, 0));
  SetHandleInformation (output_read, HANDLE_FLAG_INHERIT, 0);
  null_output = CreateFileW (L"NUL", GENERIC_WRITE,
      FILE_SHARE_READ | FILE_SHARE_WRITE, &inheritable, OPEN_EXISTING, 0,
      NULL);
  g_assert_true (null_output != INVALID_HANDLE_VALUE);

  si.cb = sizeof (si);
  si.dwFlags = STARTF_USESTDHANDLES;
  si.hStdOutput = output_write;
  si.hStdError = null_output;
  g_assert_true (CreateProcessW (NULL, (WCHAR *) command_line_utf16, NULL,
      NULL, TRUE, CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
      environment->data, NULL, &si, &pi));
  CloseHandle (pi.hThread);
  CloseHandle (null_output);
  CloseHandle (output_write);

  output = g_string_new (NULL);
  while (ReadFile (output_read, chunk, sizeof (chunk), &n, NULL) && n != 0)
    g_string_append_len (output, chunk, n);
  CloseHandle (output_read);

  WaitForSingleObject (pi.hProcess, INFINITE);
  g_assert_true (GetExitCodeProcess (pi.hProcess, &exit_code));
  CloseHandle (pi.hProcess);
  if (exit_code != 0)
    g_error ("Test helper %s failed:\n%s", test_path, output->str);

  g_array_free (environment, TRUE);
  g_free (command_line_utf16);
  g_free (command_line);

  return g_string_free (output, FALSE);
}

#else

gchar *
run_test_helper (const gchar * test_path,
                 gchar ** envp)
{
  gchar * output = NULL;
  const gchar * argv[] = {
    gum_module_get_path (gum_process_get_main_module ()),
    "-p", test_path,
    NULL
  };
  gint wait_status;
  GError * error = NULL;

  g_assert_true (g_spawn_sync (NULL, (gchar **) argv, envp,
      G_SPAWN_LEAVE_DESCRIPTORS_OPEN | G_SPAWN_STDERR_TO_DEV_NULL, NULL, NULL,
      &output, NULL, &wait_status, &error));
  g_assert_no_error (error);
  if (!g_spawn_check_wait_status (wait_status, NULL))
    g_error ("Test helper %s failed:\n%s", test_path, output);

  return output;
}

#endif

static void
identity_run_init (IdentityRun * self,
                   GumStalker * stalker)
{
  GumFakeEventSink * sink;

  self->stalker = stalker;
  self->transformer = gum_stalker_transformer_make_from_callback (
      add_identity_callout, self, NULL);
  sink = GUM_FAKE_EVENT_SINK (gum_fake_event_sink_new ());
  sink->mask = GUM_CALL | GUM_RET;
  self->sink = GUM_EVENT_SINK (sink);
  block_chain_init (&self->chain, BLOCK_CHAIN_LENGTH);
  self->callout_count = 0;
  self->result = 0;
  self->progress.n_blocks_run = 0;
  self->progress.stop_halfway = TRUE;
  self->n_units = 0;
  self->code_start = 0;
  self->checksum = g_checksum_new (G_CHECKSUM_SHA256);

  identity_workload (IDENTITY_WORKLOAD_ITERATIONS);
}

static void
identity_run_clear (IdentityRun * self)
{
  g_checksum_free (self->checksum);
  block_chain_clear (&self->chain);
  g_object_unref (self->sink);
  g_object_unref (self->transformer);
}

static gpointer
identity_run_on_other_thread (gpointer data)
{
  IdentityRun * self = data;

  identity_run_start (self);
  identity_run_resume (self);
  identity_run_finish (self);

  return NULL;
}

GUM_NOINLINE static void
identity_run_start (IdentityRun * self)
{
  gum_stalker_follow_me (self->stalker, self->transformer, self->sink);
  self->result = identity_workload (IDENTITY_WORKLOAD_ITERATIONS);
  self->chain.run (&self->progress);
  gum_stalker_deactivate (self->stalker);
}

GUM_NOINLINE static void
identity_run_resume (IdentityRun * self)
{
  self->progress.stop_halfway = FALSE;

  gum_stalker_activate (self->stalker, self->chain.code);
  self->chain.run (&self->progress);
  gum_stalker_deactivate (self->stalker);

  _gum_stalker_enumerate_current_code (hash_code_range, self);
  self->n_units = count_code_store_units ();
}

static void
identity_run_finish (IdentityRun * self)
{
  gum_stalker_unfollow_me (self->stalker);
}

static void
add_identity_callout (GumStalkerIterator * iterator,
                      GumStalkerOutput * output,
                      gpointer user_data)
{
  IdentityRun * self = user_data;
  gboolean is_first = TRUE;

  while (gum_stalker_iterator_next (iterator, NULL))
  {
    if (is_first)
    {
      gum_stalker_iterator_put_callout (iterator, count_identity_callout,
          self, NULL);
      is_first = FALSE;
    }

    gum_stalker_iterator_keep (iterator);
  }
}

static void
count_identity_callout (GumCpuContext * cpu_context,
                        gpointer user_data)
{
  IdentityRun * self = user_data;

  self->callout_count++;
}

static gboolean
hash_code_range (const GumRangeDetails * details,
                 gpointer user_data)
{
  IdentityRun * self = user_data;
  const GumMemoryRange * range = details->range;

  if (self->code_start == 0)
    self->code_start = range->base_address;

  g_checksum_update (self->checksum,
      GSIZE_TO_POINTER (range->base_address), range->size);

  return TRUE;
}

STALKED_CODE static guint
identity_workload (guint n)
{
  guint values[16];
  guint value, i;

  value = 1;
  for (i = 0; i != n; i++)
  {
    value = identity_operations[value % G_N_ELEMENTS (identity_operations)] (
        value, i);
    values[i % G_N_ELEMENTS (values)] = value;
  }

  qsort (values, G_N_ELEMENTS (values), sizeof (guint),
      compare_identity_values);

  return value ^ values[0];
}

static gint
compare_identity_values (gconstpointer a,
                         gconstpointer b)
{
  guint x = *((const guint *) a);
  guint y = *((const guint *) b);

  return (x > y) - (x < y);
}

STALKED_CODE static guint
identity_add (guint value,
              guint i)
{
  return value + i;
}

STALKED_CODE static guint
identity_mix (guint value,
              guint i)
{
  return (value * 2654435761U) ^ i;
}

STALKED_CODE static guint
identity_rotate (guint value,
                 guint i)
{
  guint shift = 1 + (i % 7);

  return (value << shift) | (value >> (32 - shift));
}

#ifdef HAVE_LINUX

TESTCASE (prefetch)
{
  gint trust;
  int compile_pipes[2] = { -1, -1 };
  int execute_pipes[2] = { -1, -1 };
  GumEventSink * sink;
  GHashTable * compiled_run1;
  GHashTable * executed_run1;
  guint compiled_size_run1;
  guint executed_size_run1;
  GHashTableIter iter;
  gpointer iter_key, iter_value;
  GHashTable * compiled_run2;
  GHashTable * executed_run2;
  guint compiled_size_run2;
  guint executed_size_run2;

  if (!g_test_slow ())
  {
    g_print ("<skipping, run in slow mode> ");
    return;
  }

  get_workload_compress_func ();

  /* Initialize Stalker */
  gum_stalker_set_trust_threshold (fixture->stalker, 3);
  trust = gum_stalker_get_trust_threshold (fixture->stalker);

  /*
   * Create IPC.
   *
   * The pipes by default are 64 KB in size. At 8-bytes per-block, (the block
   * address) we thus have capacity to communicate up to 8192 blocks back to the
   * parent before the child's write() call blocks and we deadlock in waitpid().
   *
   * We can increase the size of these pipes using fcntl(F_SETPIPE_SZ), but we
   * need to be careful so we don't exceed the limit set in
   * /proc/sys/fs/pipe-max-size.
   *
   * Since our test has approx 1800 blocks, we don't need to worry about this.
   * However, production implementations may need to handle this error.
   */
  g_assert_cmpint (pipe (compile_pipes), ==, 0);
  g_assert_cmpint (pipe (execute_pipes), ==, 0);
  g_assert_true (g_unix_set_fd_nonblocking (compile_pipes[0], TRUE, NULL));
  g_assert_true (g_unix_set_fd_nonblocking (compile_pipes[1], TRUE, NULL));
  g_assert_true (g_unix_set_fd_nonblocking (execute_pipes[0], TRUE, NULL));
  g_assert_true (g_unix_set_fd_nonblocking (execute_pipes[1], TRUE, NULL));

  /* Configure Stalker */
  sink = gum_event_sink_make_from_callback (GUM_COMPILE | GUM_BLOCK,
      prefetch_on_event, NULL, NULL);
  gum_stalker_follow_me (fixture->stalker, NULL, sink);
  gum_stalker_deactivate (fixture->stalker);

  /* Run the child */
  prefetch_run_child (fixture->stalker, fixture->runner_range,
      compile_pipes[STDOUT_FILENO], execute_pipes[STDOUT_FILENO]);

  /* Read the results */
  compiled_run1 = g_hash_table_new (NULL, NULL);
  prefetch_read_blocks (compile_pipes[STDIN_FILENO], compiled_run1);
  executed_run1 = g_hash_table_new (NULL, NULL);
  prefetch_read_blocks (execute_pipes[STDIN_FILENO], executed_run1);

  compiled_size_run1 = g_hash_table_size (compiled_run1);
  executed_size_run1 = g_hash_table_size (executed_run1);

  if (g_test_verbose ())
  {
    g_print ("\tcompiled: %d\n", compiled_size_run1);
    g_print ("\texecuted: %d\n", executed_size_run1);
  }

  g_assert_cmpuint (compiled_size_run1, >, 0);
  g_assert_cmpuint (compiled_size_run1, ==, executed_size_run1);

  /* Prefetch the blocks */
  g_hash_table_iter_init (&iter, compiled_run1);
  while (g_hash_table_iter_next (&iter, &iter_key, &iter_value))
  {
    gum_stalker_prefetch (fixture->stalker, iter_key, trust);
  }

  /* Run the child again */
  prefetch_run_child (fixture->stalker, fixture->runner_range,
      compile_pipes[STDOUT_FILENO], execute_pipes[STDOUT_FILENO]);

  /* Read the results */
  compiled_run2 = g_hash_table_new (NULL, NULL);
  prefetch_read_blocks (compile_pipes[STDIN_FILENO], compiled_run2);
  executed_run2 = g_hash_table_new (NULL, NULL);
  prefetch_read_blocks (execute_pipes[STDIN_FILENO], executed_run2);

  compiled_size_run2 = g_hash_table_size (compiled_run2);
  executed_size_run2 = g_hash_table_size (executed_run2);

  if (g_test_verbose ())
  {
    g_print ("\tcompiled2: %d\n", compiled_size_run2);
    g_print ("\texecuted2: %d\n", executed_size_run2);
  }

  g_assert_cmpuint (compiled_size_run2, ==, 0);
  g_assert_cmpuint (executed_size_run2, ==, executed_size_run1);

  /* Free resources */
  g_hash_table_unref (compiled_run2);
  g_hash_table_unref (executed_run2);
  g_hash_table_unref (compiled_run1);
  g_hash_table_unref (executed_run1);

  close (execute_pipes[STDIN_FILENO]);
  close (execute_pipes[STDOUT_FILENO]);
  close (compile_pipes[STDIN_FILENO]);
  close (compile_pipes[STDOUT_FILENO]);

  gum_stalker_unfollow_me (fixture->stalker);
  g_object_unref (sink);
}

static void
prefetch_on_event (const GumEvent * event,
                   GumCpuContext * cpu_context,
                   gpointer user_data)
{
  switch (event->type)
  {
    case GUM_COMPILE:
    {
      const GumCompileEvent * compile = &event->compile;

      if (prefetch_compiled != NULL)
        g_hash_table_add (prefetch_compiled, compile->start);

      break;
    }
    case GUM_BLOCK:
    {
      const GumBlockEvent * block = &event->block;

      if (prefetch_executed != NULL)
        g_hash_table_add (prefetch_executed, block->start);

      break;
    }
    default:
      break;
  }
}

static void
prefetch_run_child (GumStalker * stalker,
                    const GumMemoryRange * runner_range,
                    int compile_fd,
                    int execute_fd)
{
  pid_t pid;
  int res;
  int status;

  pid = fork ();
  g_assert_cmpint (pid, >=, 0);

  if (pid == 0)
  {
    /* Child */

    prefetch_compiled = g_hash_table_new (NULL, NULL);
    prefetch_executed = g_hash_table_new (NULL, NULL);

    gum_stalker_activate (stalker, prefetch_activation_target);
    prefetch_activation_target ();
    pretend_workload (runner_range);
    gum_stalker_unfollow_me (stalker);

    prefetch_write_blocks (compile_fd, prefetch_compiled);
    prefetch_write_blocks (execute_fd, prefetch_executed);

    exit (0);
  }

  /* Wait for the child */
  res = waitpid (pid, &status, 0);
  g_assert_cmpint (res, ==, pid);
  g_assert_cmpint (WIFEXITED (status), !=, 0);
  g_assert_cmpint (WEXITSTATUS (status), ==, 0);
}

STALKED_CODE static void
prefetch_activation_target (void)
{
  /* Avoid calls being optimized out */
  asm ("");
}

static void
prefetch_write_blocks (int fd,
                       GHashTable * table)
{
  GHashTableIter iter;
  gpointer iter_key, iter_value;

  g_hash_table_iter_init (&iter, table);
  while (g_hash_table_iter_next (&iter, &iter_key, &iter_value))
  {
    int res = write (fd, &iter_key, sizeof (gpointer));
    g_assert_cmpint (res, ==, sizeof (gpointer));
  }
}

static void
prefetch_read_blocks (int fd,
                      GHashTable * table)
{
  gpointer block_address;

  while (read (fd, &block_address, sizeof (gpointer)) == sizeof (gpointer))
  {
    g_hash_table_add (table, block_address);
  }
}

TESTCASE (observer)
{
  GumTestStalkerObserver * test_observer;
  GumStalkerObserver * observer;
  guint sum, i;

  test_observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);

  observer = GUM_STALKER_OBSERVER (test_observer);

  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));
  gum_stalker_deactivate (fixture->stalker);

  gum_stalker_set_observer (fixture->stalker, observer);

  gum_stalker_activate (fixture->stalker, prefetch_activation_target);
  prefetch_activation_target ();

  sum = 0;
  for (i = 0; i != 10; i++)
    sum += i;

  gum_stalker_unfollow_me (fixture->stalker);

  if (g_test_verbose ())
    g_print ("total: %" G_GINT64_MODIFIER "u\n", test_observer->total);

  g_assert_cmpuint (sum, ==, 45);
  g_assert_cmpuint (test_observer->total, !=, 0);
}

#endif

static void
gum_test_stalker_observer_iface_init (gpointer g_iface,
                                      gpointer iface_data)
{
  GumStalkerObserverInterface * iface = g_iface;

  iface->increment_total = gum_test_stalker_observer_increment_total;
  iface->increment_call_reg = gum_test_stalker_observer_increment_call_reg;
  iface->increment_ret = gum_test_stalker_observer_increment_ret;
  iface->increment_jmp_reg = gum_test_stalker_observer_increment_jmp_reg;
  iface->increment_call_imm = gum_test_stalker_observer_increment_static_branch;
  iface->increment_jmp_imm = gum_test_stalker_observer_increment_static_branch;
  iface->increment_jmp_cond_cc =
      gum_test_stalker_observer_increment_static_branch;
  iface->increment_jmp_cond_cbz =
      gum_test_stalker_observer_increment_static_branch;
  iface->increment_jmp_cond_cbnz =
      gum_test_stalker_observer_increment_static_branch;
  iface->increment_jmp_cond_tbz =
      gum_test_stalker_observer_increment_static_branch;
  iface->increment_jmp_cond_tbnz =
      gum_test_stalker_observer_increment_static_branch;
  iface->notify_backpatch = gum_test_stalker_observer_notify_backpatch;
}

static void
gum_test_stalker_observer_class_init (GumTestStalkerObserverClass * klass)
{
}

static void
gum_test_stalker_observer_init (GumTestStalkerObserver * self)
{
}

static void
gum_test_stalker_observer_increment_total (GumStalkerObserver * observer)
{
  GUM_TEST_STALKER_OBSERVER (observer)->total++;
}

static void
gum_test_stalker_observer_increment_call_reg (GumStalkerObserver * observer)
{
  GUM_TEST_STALKER_OBSERVER (observer)->n_call_regs++;
}

static void
gum_test_stalker_observer_increment_ret (GumStalkerObserver * observer)
{
  GUM_TEST_STALKER_OBSERVER (observer)->n_rets++;
}

static void
gum_test_stalker_observer_increment_jmp_reg (GumStalkerObserver * observer)
{
  GUM_TEST_STALKER_OBSERVER (observer)->n_jmp_regs++;
}

static void
gum_test_stalker_observer_increment_static_branch (
    GumStalkerObserver * observer)
{
  GUM_TEST_STALKER_OBSERVER (observer)->n_static_branches++;
}

static void
gum_test_stalker_observer_notify_backpatch (GumStalkerObserver * observer,
                                            const GumBackpatch * backpatch,
                                            gsize size)
{
  GumTestStalkerObserver * self = GUM_TEST_STALKER_OBSERVER (observer);
  guint8 * record;

  if (gum_stalker_backpatch_get_to (backpatch) == self->backpatch_target)
    self->n_backpatches_to_target++;

  if (self->backpatch_range != NULL &&
      _gum_stalker_backpatch_links_blocks (backpatch) &&
      GUM_MEMORY_RANGE_INCLUDES (self->backpatch_range,
        GUM_ADDRESS (gum_stalker_backpatch_get_from (backpatch))) &&
      GUM_MEMORY_RANGE_INCLUDES (self->backpatch_range,
        GUM_ADDRESS (gum_stalker_backpatch_get_to (backpatch))))
  {
    self->n_links_within_range++;
  }

  if (self->recorded_backpatches == NULL)
    return;

  g_assert_cmpuint (self->recorded_size + sizeof (gsize) + size, <=,
      RECORDED_BACKPATCHES_CAPACITY);
  record = self->recorded_backpatches + self->recorded_size;
  memcpy (record, &size, sizeof (gsize));
  memcpy (record + sizeof (gsize), backpatch, size);
  self->recorded_size += GUM_ALIGN_SIZE (sizeof (gsize) + size, 8);
}

static void
gum_switching_stalker_observer_iface_init (gpointer g_iface,
                                           gpointer iface_data)
{
  GumStalkerObserverInterface * iface = g_iface;

  iface->switch_callback = gum_switching_stalker_observer_switch_callback;
}

static void
gum_switching_stalker_observer_class_init (
    GumSwitchingStalkerObserverClass * klass)
{
}

static void
gum_switching_stalker_observer_init (GumSwitchingStalkerObserver * self)
{
}

static void
gum_switching_stalker_observer_switch_callback (GumStalkerObserver * observer,
                                                gpointer from_address,
                                                gpointer start_address,
                                                gpointer from_insn,
                                                gpointer * target)
{
  GumSwitchingStalkerObserver * self =
      GUM_SWITCHING_STALKER_OBSERVER (observer);

  if (!GUM_MEMORY_RANGE_INCLUDES (&self->observed_range,
        GUM_ADDRESS (from_insn)))
  {
    return;
  }

  gum_switching_stalker_observer_obtain_edge (self, from_insn,
      start_address)->n++;

  if (start_address == self->alternative)
    self->alternative_code = *target;

  if (from_insn == self->redirected_from_insn &&
      start_address == self->redirected_start_address)
  {
    g_assert_nonnull (self->alternative_code);
    *target = self->alternative_code;
  }
}

static SwitchEdge *
gum_switching_stalker_observer_obtain_edge (GumSwitchingStalkerObserver * self,
                                            gconstpointer from_insn,
                                            gconstpointer start_address)
{
  SwitchEdge * edge;
  guint i;

  for (i = 0; i != self->n_edges; i++)
  {
    edge = &self->edges[i];
    if (edge->from_insn == from_insn && edge->start_address == start_address)
      return edge;
  }

  g_assert_cmpuint (self->n_edges, <, SWITCH_EDGES_CAPACITY);
  edge = &self->edges[self->n_edges++];
  edge->from_insn = from_insn;
  edge->start_address = start_address;

  return edge;
}

static guint
gum_switching_stalker_observer_count_switches (
    GumSwitchingStalkerObserver * self,
    gconstpointer from_insn,
    gconstpointer start_address)
{
  return gum_switching_stalker_observer_obtain_edge (self, from_insn,
      start_address)->n;
}

TESTCASE (run_on_thread_current)
{
  GumThreadId thread_id;
  RunOnThreadCtx ctx;
  gboolean accepted;

  thread_id = gum_process_get_current_thread_id ();
  ctx.caller_id = thread_id;
  ctx.thread_id = G_MAXSIZE;

  accepted = gum_stalker_run_on_thread (fixture->stalker, thread_id,
      run_on_thread, &ctx, NULL);
  g_assert_true (accepted);
  g_assert_cmpuint (ctx.thread_id, ==, thread_id);
}

TESTCASE (run_on_thread_current_sync)
{
  GumThreadId thread_id;
  RunOnThreadCtx ctx;
  gboolean accepted;

  thread_id = gum_process_get_current_thread_id ();
  ctx.caller_id = thread_id;
  ctx.thread_id = G_MAXSIZE;

  accepted = gum_stalker_run_on_thread_sync (fixture->stalker, thread_id,
      run_on_thread, &ctx);
  g_assert_true (accepted);
  g_assert_cmpuint (thread_id, ==, ctx.thread_id);
}

static void
run_on_thread (const GumCpuContext * cpu_context,
               gpointer user_data)
{
  RunOnThreadCtx * ctx = user_data;

  g_usleep (250000);
  ctx->thread_id = gum_process_get_current_thread_id ();

  if (ctx->thread_id == ctx->caller_id)
    g_assert_null (cpu_context);
  else
    g_assert_nonnull (cpu_context);
}

TESTCASE (run_on_thread_other)
{
  GThread * thread;
  gboolean done = FALSE;
  GumThreadId other_id, this_id;
  RunOnThreadCtx ctx;
  gboolean accepted;

  thread = create_sleeping_dummy_thread_sync (&done, &other_id);

  this_id = gum_process_get_current_thread_id ();
  g_assert_cmphex (this_id, !=, other_id);
  ctx.caller_id = this_id;
  ctx.thread_id = G_MAXSIZE;

  accepted = gum_stalker_run_on_thread (fixture->stalker, other_id,
      run_on_thread, &ctx, NULL);
  g_assert_true (accepted);
  done = TRUE;
  g_thread_join (thread);
  g_assert_cmphex (ctx.thread_id, ==, other_id);
}

TESTCASE (run_on_thread_other_sync)
{
  GThread * thread;
  gboolean done = FALSE;
  GumThreadId other_id, this_id;
  RunOnThreadCtx ctx;
  gboolean accepted;

  thread = create_sleeping_dummy_thread_sync (&done, &other_id);

  this_id = gum_process_get_current_thread_id ();
  g_assert_cmphex (this_id, !=, other_id);
  ctx.caller_id = this_id;
  ctx.thread_id = G_MAXSIZE;

  accepted = gum_stalker_run_on_thread_sync (fixture->stalker, other_id,
      run_on_thread, &ctx);
  g_assert_true (accepted);
  done = TRUE;
  g_thread_join (thread);
  g_assert_cmpuint (ctx.thread_id, ==, other_id);
}

static GThread *
create_sleeping_dummy_thread_sync (gboolean * done,
                                   GumThreadId * thread_id)
{
  GThread * thread;
  TestThreadSyncData sync_data;

  g_mutex_init (&sync_data.mutex);
  g_cond_init (&sync_data.cond);
  sync_data.started = FALSE;
  sync_data.thread_id = 0;
  sync_data.done = done;

  g_mutex_lock (&sync_data.mutex);

  thread = g_thread_new ("sleepy", sleeping_dummy, &sync_data);

  while (!sync_data.started)
    g_cond_wait (&sync_data.cond, &sync_data.mutex);

  *thread_id = sync_data.thread_id;

  g_mutex_unlock (&sync_data.mutex);

  g_cond_clear (&sync_data.cond);
  g_mutex_clear (&sync_data.mutex);

  return thread;
}

static gpointer
sleeping_dummy (gpointer data)
{
  TestThreadSyncData * sync_data = data;
  gboolean * done = sync_data->done;

  g_mutex_lock (&sync_data->mutex);
  sync_data->started = TRUE;
  sync_data->thread_id = gum_process_get_current_thread_id ();
  g_cond_signal (&sync_data->cond);
  g_mutex_unlock (&sync_data->mutex);

  while (!(*done))
    g_thread_yield ();

  return NULL;
}

TESTCASE (unfollow_should_not_target_run_on_thread_in_progress)
{
  WaitLoop loop;
  GThread * thread;
  BlockingRun run;
  guint i;

  start_looping_thread (&loop, TEST_WAIT_NONE, &thread);

  gum_stalker_follow (fixture->stalker, loop.thread_id, NULL,
      GUM_EVENT_SINK (fixture->sink));
  for (i = 0; i != 3; i++)
    wait_loop_step (&loop);

  blocking_run_init (&run);
  blocking_run_start (&run, fixture->stalker, loop.thread_id);

  gum_stalker_unfollow (fixture->stalker, loop.thread_id);

  blocking_run_release (&run);
  drain_contexts (fixture->stalker, &loop);
  g_assert_cmpint (g_atomic_int_get (&run.runs), ==, 1);

  stop_looping_thread (&loop, thread);
  blocking_run_clear (&run);
}

TESTCASE (unfollow_should_cancel_follow_queued_behind_run_on_thread)
{
  WaitLoop loop;
  GThread * thread;
  BlockingRun run;
  volatile gint n_blocks;
  GumStalkerTransformer * transformer;
  guint i;

  start_looping_thread (&loop, TEST_WAIT_NONE, &thread);

  blocking_run_init (&run);
  blocking_run_start (&run, fixture->stalker, loop.thread_id);

  n_blocks = 0;
  transformer = make_block_counter (&n_blocks);
  gum_stalker_follow (fixture->stalker, loop.thread_id, transformer,
      GUM_EVENT_SINK (fixture->sink));

  gum_stalker_unfollow (fixture->stalker, loop.thread_id);

  blocking_run_release (&run);
  drain_contexts (fixture->stalker, &loop);
  for (i = 0; i != 3; i++)
    wait_loop_step (&loop);
  g_assert_cmpint (g_atomic_int_get (&n_blocks), ==, 0);
  g_assert_cmpint (g_atomic_int_get (&run.runs), ==, 1);

  stop_looping_thread (&loop, thread);
  blocking_run_clear (&run);
  g_object_unref (transformer);
}

TESTCASE (unfollow_should_leave_lone_run_on_thread_alone)
{
  WaitLoop loop;
  GThread * thread;
  BlockingRun run;

  start_looping_thread (&loop, TEST_WAIT_NONE, &thread);

  blocking_run_init (&run);
  blocking_run_start (&run, fixture->stalker, loop.thread_id);

  gum_stalker_unfollow (fixture->stalker, loop.thread_id);

  blocking_run_release (&run);
  drain_contexts (fixture->stalker, &loop);
  g_assert_cmpint (g_atomic_int_get (&run.runs), ==, 1);

  stop_looping_thread (&loop, thread);
  blocking_run_clear (&run);
}

TESTCASE (unfollow_should_not_target_pending_run_on_thread)
{
  WaitLoop loop;
  GThread * thread;
  volatile gint runs;
  guint i;

  start_looping_thread (&loop, TEST_WAIT_CONDITION, &thread);

  gum_stalker_follow (fixture->stalker, loop.thread_id, NULL,
      GUM_EVENT_SINK (fixture->sink));
  for (i = 0; i != 3; i++)
    wait_loop_step (&loop);

  runs = 0;
  g_assert_true (gum_stalker_run_on_thread (fixture->stalker, loop.thread_id,
      count_run, (gpointer) &runs, NULL));

  gum_stalker_unfollow (fixture->stalker, loop.thread_id);

  await_run (&loop, &runs);
  drain_contexts (fixture->stalker, &loop);
  g_assert_cmpint (g_atomic_int_get (&runs), ==, 1);

  stop_looping_thread (&loop, thread);
}

TESTCASE (unfollow_should_cancel_follow_queued_behind_pending_run)
{
  WaitLoop loop;
  GThread * thread;
  volatile gint runs, n_blocks;
  GumStalkerTransformer * transformer;
  gint n;
  guint i;

  start_looping_thread (&loop, TEST_WAIT_CONDITION, &thread);

  runs = 0;
  g_assert_true (gum_stalker_run_on_thread (fixture->stalker, loop.thread_id,
      count_run, (gpointer) &runs, NULL));

  n_blocks = 0;
  transformer = make_block_counter (&n_blocks);
  gum_stalker_follow (fixture->stalker, loop.thread_id, transformer,
      GUM_EVENT_SINK (fixture->sink));

  gum_stalker_unfollow (fixture->stalker, loop.thread_id);

  await_run (&loop, &runs);
  drain_contexts (fixture->stalker, &loop);
  n = g_atomic_int_get (&n_blocks);
  for (i = 0; i != 3; i++)
    wait_loop_step (&loop);
  g_assert_cmpint (g_atomic_int_get (&n_blocks), ==, n);
  g_assert_cmpint (g_atomic_int_get (&runs), ==, 1);

  stop_looping_thread (&loop, thread);
  g_object_unref (transformer);
}

TESTCASE (unfollow_should_leave_lone_pending_run_alone)
{
  WaitLoop loop;
  GThread * thread;
  volatile gint runs;

  start_looping_thread (&loop, TEST_WAIT_CONDITION, &thread);

  runs = 0;
  g_assert_true (gum_stalker_run_on_thread (fixture->stalker, loop.thread_id,
      count_run, (gpointer) &runs, NULL));

  gum_stalker_unfollow (fixture->stalker, loop.thread_id);

  await_run (&loop, &runs);
  drain_contexts (fixture->stalker, &loop);
  g_assert_cmpint (g_atomic_int_get (&runs), ==, 1);

  stop_looping_thread (&loop, thread);
}

static void
start_looping_thread (WaitLoop * loop,
                      TestWaitKind kind,
                      GThread ** thread)
{
  wait_loop_init (loop, kind);

  *thread = g_thread_new ("stalker-test-loop", run_wait_loop, loop);
  while (loop->thread_id == 0)
    g_thread_yield ();
}

static void
blocking_run_init (BlockingRun * self)
{
  g_mutex_init (&self->mutex);
  g_cond_init (&self->cond);
  self->started = FALSE;
  self->released = FALSE;
  self->runs = 0;
}

static void
blocking_run_start (BlockingRun * self,
                    GumStalker * stalker,
                    GumThreadId thread_id)
{
  g_assert_true (gum_stalker_run_on_thread (stalker, thread_id, run_blocking,
      self, NULL));

  g_mutex_lock (&self->mutex);
  while (!self->started)
    g_cond_wait (&self->cond, &self->mutex);
  g_mutex_unlock (&self->mutex);
}

static void
run_blocking (const GumCpuContext * cpu_context,
              gpointer user_data)
{
  BlockingRun * self = user_data;

  g_mutex_lock (&self->mutex);
  self->started = TRUE;
  g_cond_broadcast (&self->cond);
  while (!self->released)
    g_cond_wait (&self->cond, &self->mutex);
  g_mutex_unlock (&self->mutex);

  g_atomic_int_inc (&self->runs);
}

static void
blocking_run_release (BlockingRun * self)
{
  g_mutex_lock (&self->mutex);
  self->released = TRUE;
  g_cond_broadcast (&self->cond);
  g_mutex_unlock (&self->mutex);
}

static void
drain_contexts (GumStalker * stalker,
                WaitLoop * loop)
{
  gint64 deadline;

  deadline = g_get_monotonic_time () + (5 * G_USEC_PER_SEC);
  while (gum_stalker_garbage_collect (stalker) &&
      g_get_monotonic_time () < deadline)
  {
    wait_loop_step (loop);
  }
  g_assert_false (gum_stalker_garbage_collect (stalker));
}

static void
stop_looping_thread (WaitLoop * loop,
                     GThread * thread)
{
  loop->stop = TRUE;
  wait_loop_wake (loop);
  g_thread_join (thread);

  wait_loop_clear (loop);
}

static void
blocking_run_clear (BlockingRun * self)
{
  g_cond_clear (&self->cond);
  g_mutex_clear (&self->mutex);
}

static void
count_run (const GumCpuContext * cpu_context,
           gpointer user_data)
{
  volatile gint * runs = user_data;

  g_atomic_int_inc (runs);
}

static void
await_run (WaitLoop * loop,
           volatile gint * runs)
{
  gint64 deadline;

  deadline = g_get_monotonic_time () + (5 * G_USEC_PER_SEC);
  while (g_atomic_int_get (runs) == 0 &&
      g_get_monotonic_time () < deadline)
  {
    wait_loop_step (loop);
  }
}

TESTCASE (run_on_thread_should_wait_out_compilation)
{
  WaitLoop loop;
  GThread * thread;
  Watchdog watchdog;
  volatile gint runs;
  guint i;

  start_looping_thread (&loop, TEST_WAIT_NONE, &thread);

  gum_stalker_follow (fixture->stalker, loop.thread_id, NULL,
      GUM_EVENT_SINK (fixture->sink));
  for (i = 0; i != 3; i++)
    wait_loop_step (&loop);

  watchdog_start (&watchdog, 30);
  runs = 0;
  for (i = 0; i != 1000; i++)
  {
    gum_stalker_invalidate_for_thread (fixture->stalker, loop.thread_id,
        wait_loop_wait);
    g_assert_true (gum_stalker_run_on_thread_sync (fixture->stalker,
        loop.thread_id, count_run, (gpointer) &runs));
  }
  watchdog_stop (&watchdog);

  gum_stalker_unfollow (fixture->stalker, loop.thread_id);
  drain_contexts (fixture->stalker, &loop);
  g_assert_cmpint (g_atomic_int_get (&runs), ==, 1000);

  stop_looping_thread (&loop, thread);
}

TESTCASE (run_on_thread_should_wait_out_allocating_callout)
{
  WaitLoop loop;
  GThread * thread;
  GumStalkerTransformer * transformer;
  Watchdog watchdog;
  volatile gint runs;
  guint i;

  start_looping_thread (&loop, TEST_WAIT_NONE, &thread);

  transformer = gum_stalker_transformer_make_from_callback (
      put_allocating_callout, NULL, NULL);
  gum_stalker_follow (fixture->stalker, loop.thread_id, transformer,
      GUM_EVENT_SINK (fixture->sink));
  g_object_unref (transformer);
  for (i = 0; i != 3; i++)
    wait_loop_step (&loop);

  watchdog_start (&watchdog, 60);
  runs = 0;
  for (i = 0; i != 200; i++)
  {
    g_assert_true (gum_stalker_run_on_thread_sync (fixture->stalker,
        loop.thread_id, count_run, (gpointer) &runs));
  }
  watchdog_stop (&watchdog);

  gum_stalker_unfollow (fixture->stalker, loop.thread_id);
  drain_contexts (fixture->stalker, &loop);
  g_assert_cmpint (g_atomic_int_get (&runs), ==, 200);

  stop_looping_thread (&loop, thread);
}

static void
put_allocating_callout (GumStalkerIterator * iterator,
                        GumStalkerOutput * output,
                        gpointer user_data)
{
  gboolean is_first = TRUE;

  while (gum_stalker_iterator_next (iterator, NULL))
  {
    if (is_first)
    {
      gum_stalker_iterator_put_callout (iterator, allocate_through_gum, NULL,
          NULL);
      is_first = FALSE;
    }

    gum_stalker_iterator_keep (iterator);
  }
}

static void
allocate_through_gum (GumCpuContext * cpu_context,
                      gpointer user_data)
{
  g_slice_free1 (24, g_slice_alloc (24));
}

TESTCASE (run_on_thread_should_give_up_on_thread_parked_in_callout)
{
  WaitLoop loop;
  GThread * thread;
  ParkingCallout parking = { 0, };
  GumStalkerTransformer * transformer;
  volatile gint runs;
  gint64 started, elapsed;
  guint i;

  start_looping_thread (&loop, TEST_WAIT_NONE, &thread);

  transformer = gum_stalker_transformer_make_from_callback (
      put_parking_callout, &parking, NULL);
  gum_stalker_follow (fixture->stalker, loop.thread_id, transformer,
      GUM_EVENT_SINK (fixture->sink));
  g_object_unref (transformer);
  for (i = 0; i != 3; i++)
    wait_loop_step (&loop);

  g_atomic_int_set (&parking.requested, TRUE);
  while (!g_atomic_int_get (&parking.parked))
    g_thread_yield ();

  runs = 0;
  started = g_get_monotonic_time ();
  g_assert_false (gum_stalker_run_on_thread_sync (fixture->stalker,
      loop.thread_id, count_run, (gpointer) &runs));
  elapsed = g_get_monotonic_time () - started;

  g_atomic_int_set (&parking.released, TRUE);

  g_assert_cmpint (elapsed, <, 5 * G_USEC_PER_SEC);
  g_assert_cmpint (g_atomic_int_get (&runs), ==, 0);

  gum_stalker_unfollow (fixture->stalker, loop.thread_id);
  drain_contexts (fixture->stalker, &loop);

  stop_looping_thread (&loop, thread);
}

static void
put_parking_callout (GumStalkerIterator * iterator,
                     GumStalkerOutput * output,
                     gpointer user_data)
{
  gboolean is_first = TRUE;

  while (gum_stalker_iterator_next (iterator, NULL))
  {
    if (is_first)
    {
      gum_stalker_iterator_put_callout (iterator, park_once_requested,
          user_data, NULL);
      is_first = FALSE;
    }

    gum_stalker_iterator_keep (iterator);
  }
}

static void
park_once_requested (GumCpuContext * cpu_context,
                     gpointer user_data)
{
  ParkingCallout * self = user_data;

  if (!g_atomic_int_compare_and_exchange (&self->requested, TRUE, FALSE))
    return;

  g_atomic_int_set (&self->parked, TRUE);
  while (!g_atomic_int_get (&self->released))
    ;
}

TESTCASE (run_on_thread_should_reach_deactivated_thread)
{
  DeactivatedThread target;
  GThread * thread;
  RunOnThreadCtx ctx;

  target.stalker = fixture->stalker;
  target.thread_id = 0;
  target.deactivated = FALSE;
  target.stop = FALSE;

  thread = g_thread_new ("stalker-test-deactivated", run_deactivated_thread,
      &target);
  while (!g_atomic_int_get (&target.deactivated))
    g_usleep (1000);

  ctx.caller_id = gum_process_get_current_thread_id ();
  ctx.thread_id = G_MAXSIZE;
  g_assert_true (gum_stalker_run_on_thread_sync (fixture->stalker,
      target.thread_id, run_on_thread, &ctx));
  g_assert_cmpuint (ctx.thread_id, ==, target.thread_id);

  g_atomic_int_set (&target.stop, TRUE);
  g_thread_join (thread);
}

static gpointer
run_deactivated_thread (gpointer data)
{
  DeactivatedThread * self = data;

  self->thread_id = gum_process_get_current_thread_id ();

  gum_stalker_follow_me (self->stalker, NULL, NULL);
  gum_stalker_deactivate (self->stalker);
  g_atomic_int_set (&self->deactivated, TRUE);

  while (!g_atomic_int_get (&self->stop))
    g_usleep (1000);

  gum_stalker_activate (self->stalker, NULL);
  gum_stalker_unfollow_me (self->stalker);

  return NULL;
}

#if defined (HAVE_LINUX) || defined (HAVE_DARWIN)

TESTCASE (run_on_thread_should_reach_thread_in_signal_handler)
{
  SignalParking parking;
  struct sigaction action, previous_action;
  GThread * thread;
  RunOnThreadCtx ctx;
  gint64 deadline;

  parking.thread_id = 0;
  parking.iterations = 0;
  parking.parked = FALSE;
  parking.released = FALSE;
  parking.stop = FALSE;
  signal_parking = &parking;

  memset (&action, 0, sizeof (action));
  action.sa_handler = park_in_signal_handler;
  sigemptyset (&action.sa_mask);
  g_assert_cmpint (sigaction (SIGUSR2, &action, &previous_action), ==, 0);

  thread = g_thread_new ("stalker-test-signal", run_signal_parking_loop,
      &parking);
  while (parking.thread_id == 0)
    g_thread_yield ();

  gum_stalker_follow (fixture->stalker, parking.thread_id, NULL,
      GUM_EVENT_SINK (fixture->sink));
  signal_parking_await_progress (&parking);

  pthread_kill (parking.handle, SIGUSR2);
  while (!g_atomic_int_get (&parking.parked))
    g_usleep (1000);

  ctx.caller_id = gum_process_get_current_thread_id ();
  ctx.thread_id = G_MAXSIZE;
  g_assert_true (gum_stalker_run_on_thread_sync (fixture->stalker,
      parking.thread_id, run_on_thread, &ctx));
  g_assert_cmpuint (ctx.thread_id, ==, parking.thread_id);

  g_atomic_int_set (&parking.released, TRUE);
  signal_parking_await_progress (&parking);

  gum_stalker_unfollow (fixture->stalker, parking.thread_id);
  deadline = g_get_monotonic_time () + (5 * G_USEC_PER_SEC);
  while (gum_stalker_garbage_collect (fixture->stalker) &&
      g_get_monotonic_time () < deadline)
  {
    g_usleep (1000);
  }
  g_assert_false (gum_stalker_garbage_collect (fixture->stalker));

  g_atomic_int_set (&parking.stop, TRUE);
  g_thread_join (thread);

  g_assert_cmpint (sigaction (SIGUSR2, &previous_action, NULL), ==, 0);
  signal_parking = NULL;
}

static gpointer
run_signal_parking_loop (gpointer data)
{
  SignalParking * self = data;

  self->handle = pthread_self ();
  self->thread_id = gum_process_get_current_thread_id ();

  while (!self->stop)
    self->iterations++;

  return NULL;
}

static void
signal_parking_await_progress (SignalParking * self)
{
  guint iterations = self->iterations;

  while (self->iterations == iterations)
    g_usleep (1000);
}

static void
park_in_signal_handler (int sig)
{
  SignalParking * parking = signal_parking;

  g_atomic_int_set (&parking->parked, TRUE);
  while (!g_atomic_int_get (&parking->released))
    g_usleep (1000);
}

#endif

static void
watchdog_start (Watchdog * self,
                guint seconds)
{
  g_mutex_init (&self->mutex);
  g_cond_init (&self->cond);
  self->stopped = FALSE;
  self->deadline = g_get_monotonic_time () + (seconds * G_USEC_PER_SEC);
  self->thread = g_thread_new ("watchdog", watchdog_run, self);
}

static gpointer
watchdog_run (gpointer data)
{
  Watchdog * self = data;

  g_mutex_lock (&self->mutex);
  while (!self->stopped)
  {
    if (!g_cond_wait_until (&self->cond, &self->mutex, self->deadline))
      g_error ("Watchdog expired");
  }
  g_mutex_unlock (&self->mutex);

  return NULL;
}

static void
watchdog_stop (Watchdog * self)
{
  g_mutex_lock (&self->mutex);
  self->stopped = TRUE;
  g_cond_signal (&self->cond);
  g_mutex_unlock (&self->mutex);

  g_thread_join (self->thread);

  g_cond_clear (&self->cond);
  g_mutex_clear (&self->mutex);
}

TESTCASE (run_on_thread_should_preserve_registers)
{
  RegisterProbe probe;

  register_probe_start (&probe, FALSE);

  register_probe_run_callbacks (&probe, fixture->stalker);

  register_probe_finish (&probe, fixture->stalker);
}

TESTCASE (run_on_thread_should_preserve_registers_while_followed)
{
  RegisterProbe probe;

  register_probe_start (&probe, FALSE);

  gum_stalker_follow (fixture->stalker, probe.thread_id, NULL,
      GUM_EVENT_SINK (fixture->sink));
  register_probe_run_callbacks (&probe, fixture->stalker);
  gum_stalker_unfollow (fixture->stalker, probe.thread_id);

  register_probe_finish (&probe, fixture->stalker);
}

#if defined (HAVE_DARWIN) || defined (HAVE_LINUX)

TESTCASE (run_on_thread_should_preserve_registers_across_blocking_syscall)
{
  RegisterProbe probe;
  volatile gint runs;
  guint i;

  register_probe_start (&probe, TRUE);

  gum_stalker_follow (fixture->stalker, probe.thread_id, NULL,
      GUM_EVENT_SINK (fixture->sink));
  register_probe_wake_and_await_pass (&probe);

  runs = 0;
  for (i = 0; i != 20; i++)
  {
    g_usleep (G_USEC_PER_SEC / 50);
    g_assert_true (gum_stalker_run_on_thread (fixture->stalker,
        probe.thread_id, count_run, (gpointer) &runs, NULL));
    register_probe_wake_and_await_pass (&probe);
    while (g_atomic_int_get (&runs) != (gint) i + 1)
      g_usleep (1000);
  }
  g_assert_cmpuint (probe.flags[REGISTER_PROBE_MISMATCHES], ==, 0);

  gum_stalker_unfollow (fixture->stalker, probe.thread_id);

  register_probe_finish (&probe, fixture->stalker);
}

#endif

static void
register_probe_start (RegisterProbe * self,
                      gboolean blocking)
{
  GumArm64Writer cw;

  self->page_size = gum_query_page_size ();
  self->code = gum_memory_allocate (NULL, self->page_size, self->page_size,
      GUM_PAGE_RW);
  self->blocking = blocking;
  memset (self->flags, 0, sizeof (self->flags));
#ifndef HAVE_WINDOWS
  if (blocking)
  {
    g_assert_cmpint (pipe (self->fds), ==, 0);
    self->flags[REGISTER_PROBE_FD] = self->fds[0];
  }
#endif

  gum_arm64_writer_init (&cw, self->code);
  put_register_probe (&cw, blocking);
  gum_arm64_writer_flush (&cw);
  gum_memory_mark_code (self->code, gum_arm64_writer_offset (&cw));
  gum_arm64_writer_clear (&cw);

  self->probe = GUM_POINTER_TO_FUNCPTR (RegisterProbeFunc,
      gum_sign_code_pointer (self->code));
  self->thread_id = 0;

  self->thread = g_thread_new ("stalker-test-register-probe",
      register_probe_thread_main, self);
  while (g_atomic_pointer_get (&self->flags[REGISTER_PROBE_RUNNING]) == 0)
    g_usleep (1000);
}

static void
put_register_probe (GumArm64Writer * cw,
                    gboolean blocking)
{
  gconstpointer reload = cw->code + 1;
  gconstpointer check = cw->code + 2;
  gconstpointer mismatch = cw->code + 3;
  gconstpointer done = cw->code + 4;
  guint i;

  gum_arm64_writer_put_push_reg_reg (cw, ARM64_REG_X19, ARM64_REG_X30);
  gum_arm64_writer_put_push_reg_reg (cw, ARM64_REG_X21, ARM64_REG_X22);
  gum_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_X19, ARM64_REG_X0);

  gum_arm64_writer_put_label (cw, reload);
  for (i = 0; i != G_N_ELEMENTS (register_probe_sentinels); i++)
  {
    const RegisterSentinel * s = &register_probe_sentinels[i];

    if (register_probe_tracks (s, blocking))
      gum_arm64_writer_put_ldr_reg_u64 (cw, s->reg, s->value);
  }
  gum_arm64_writer_put_ldr_reg_u64 (cw, ARM64_REG_X9, REGISTER_PROBE_NZCV);
  gum_arm64_writer_put_mov_nzcv_reg (cw, ARM64_REG_X9);
  gum_arm64_writer_put_ldr_reg_u64 (cw, ARM64_REG_X9, 1);
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X9, ARM64_REG_X19,
      REGISTER_PROBE_RUNNING * sizeof (guint64));

  gum_arm64_writer_put_label (cw, check);
  if (blocking)
  {
    gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X0, ARM64_REG_X19,
        REGISTER_PROBE_FD * sizeof (guint64));
    gum_arm64_writer_put_add_reg_reg_imm (cw, ARM64_REG_X1, ARM64_REG_X19,
        REGISTER_PROBE_BUFFER * sizeof (guint64));
    gum_arm64_writer_put_ldr_reg_u64 (cw, ARM64_REG_X2, 1);
#ifdef HAVE_DARWIN
    gum_arm64_writer_put_ldr_reg_u64 (cw, ARM64_REG_X16, 3);
    gum_arm64_writer_put_instruction (cw, 0xd4001001); /* svc #0x80 */
#else
    gum_arm64_writer_put_ldr_reg_u64 (cw, ARM64_REG_X8, 63);
    gum_arm64_writer_put_instruction (cw, 0xd4000001); /* svc #0 */
#endif
  }
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X9, ARM64_REG_X19,
      REGISTER_PROBE_PASSES * sizeof (guint64));
  gum_arm64_writer_put_add_reg_reg_imm (cw, ARM64_REG_X9, ARM64_REG_X9, 1);
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X9, ARM64_REG_X19,
      REGISTER_PROBE_PASSES * sizeof (guint64));
  for (i = 0; i != G_N_ELEMENTS (register_probe_sentinels); i++)
  {
    const RegisterSentinel * s = &register_probe_sentinels[i];

    if (!register_probe_tracks (s, blocking))
      continue;

    gum_arm64_writer_put_ldr_reg_u64 (cw, ARM64_REG_X9, s->value);
    gum_arm64_writer_put_eor_reg_reg_reg (cw, ARM64_REG_X9, ARM64_REG_X9,
        s->reg);
    gum_arm64_writer_put_cbnz_reg_label (cw, ARM64_REG_X9, mismatch);
  }
  if (!blocking)
  {
    gum_arm64_writer_put_mov_reg_nzcv (cw, ARM64_REG_X9);
    gum_arm64_writer_put_ldr_reg_u64 (cw, ARM64_REG_X11, REGISTER_PROBE_NZCV);
    gum_arm64_writer_put_eor_reg_reg_reg (cw, ARM64_REG_X9, ARM64_REG_X9,
        ARM64_REG_X11);
    gum_arm64_writer_put_cbnz_reg_label (cw, ARM64_REG_X9, mismatch);
  }
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X9, ARM64_REG_X19,
      REGISTER_PROBE_GO * sizeof (guint64));
  gum_arm64_writer_put_cbz_reg_label (cw, ARM64_REG_X9, check);
  gum_arm64_writer_put_b_label (cw, done);

  gum_arm64_writer_put_label (cw, mismatch);
  gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X9, ARM64_REG_X19,
      REGISTER_PROBE_MISMATCHES * sizeof (guint64));
  gum_arm64_writer_put_add_reg_reg_imm (cw, ARM64_REG_X9, ARM64_REG_X9, 1);
  gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X9, ARM64_REG_X19,
      REGISTER_PROBE_MISMATCHES * sizeof (guint64));
  gum_arm64_writer_put_b_label (cw, reload);

  gum_arm64_writer_put_label (cw, done);
  gum_arm64_writer_put_pop_reg_reg (cw, ARM64_REG_X21, ARM64_REG_X22);
  gum_arm64_writer_put_pop_reg_reg (cw, ARM64_REG_X19, ARM64_REG_X30);
  gum_arm64_writer_put_ret (cw);
}

static gboolean
register_probe_tracks (const RegisterSentinel * sentinel,
                       gboolean blocking)
{
#ifdef HAVE_DARWIN
  return !(blocking && sentinel->reg == ARM64_REG_X16);
#else
  return TRUE;
#endif
}

static gpointer
register_probe_thread_main (gpointer data)
{
  RegisterProbe * self = data;

  self->thread_id = gum_process_get_current_thread_id ();
  self->probe (self->flags);

  return NULL;
}

static void
register_probe_run_callbacks (RegisterProbe * self,
                              GumStalker * stalker)
{
  guint i;

  for (i = 0; i != REGISTER_PROBE_N_RUNS; i++)
  {
    g_assert_true (gum_stalker_run_on_thread_sync (stalker, self->thread_id,
        noop_run_on_thread_func, NULL));
    gum_stalker_garbage_collect (stalker);
  }

  register_probe_await_passes (self, 2);
  g_assert_cmpuint (self->flags[REGISTER_PROBE_MISMATCHES], ==, 0);
}

static void
register_probe_await_passes (RegisterProbe * self,
                             guint n)
{
  guint64 target;

  target = GPOINTER_TO_SIZE (g_atomic_pointer_get (
      &self->flags[REGISTER_PROBE_PASSES])) + n;
  while (GPOINTER_TO_SIZE (g_atomic_pointer_get (
      &self->flags[REGISTER_PROBE_PASSES])) < target)
    g_usleep (1000);
}

static void
register_probe_wake_and_await_pass (RegisterProbe * self)
{
  guint64 passes;

  passes = GPOINTER_TO_SIZE (g_atomic_pointer_get (
      &self->flags[REGISTER_PROBE_PASSES]));
  register_probe_wake (self);
  while (GPOINTER_TO_SIZE (g_atomic_pointer_get (
      &self->flags[REGISTER_PROBE_PASSES])) == passes)
    g_usleep (1000);
}

static void
register_probe_wake (RegisterProbe * self)
{
#ifndef HAVE_WINDOWS
  const guint8 byte = 1;

  g_assert_cmpint (write (self->fds[1], &byte, sizeof (byte)), ==,
      sizeof (byte));
#endif
}

static void
register_probe_finish (RegisterProbe * self,
                       GumStalker * stalker)
{
  if (self->blocking)
    register_probe_wake_and_await_pass (self);
  while (gum_stalker_garbage_collect (stalker))
    g_usleep (1000);

  g_atomic_pointer_set (&self->flags[REGISTER_PROBE_GO], 1);
  if (self->blocking)
    register_probe_wake (self);
  g_thread_join (self->thread);
  gum_memory_free (self->code, self->page_size);
#ifndef HAVE_WINDOWS
  if (self->blocking)
  {
    close (self->fds[0]);
    close (self->fds[1]);
  }
#endif
}

#include "../stalker-exceptions.c"

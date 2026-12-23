/*
 * Copyright (C) 2009-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2010-2013 Karl Trygve Kalleberg <karltk@boblycat.org>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "stalker-x86-fixture.c"

#include "gumstalkerbackend-priv.h"
#include "gumx86reader.h"
#ifdef HAVE_LINUX
# include "gumelfmodule.h"
#endif

#include <lzma.h>
#ifndef HAVE_WINDOWS
# include <fcntl.h>
# include <unistd.h>
#endif

#ifdef HAVE_DARWIN
# include <pthread.h>
# include <signal.h>
#endif
#ifdef GUM_HAVE_SEGMENT_BASE_CELLS
# include <pthread.h>
# include <signal.h>
# include <ucontext.h>
# include <machine/sysarch.h>
# include <sys/wait.h>
#endif
#ifdef HAVE_LINUX
# include <errno.h>
# include <pthread.h>
# include <sched.h>
# include <signal.h>
# include <linux/futex.h>
# include <sys/syscall.h>
# include <sys/wait.h>
# if GLIB_SIZEOF_VOID_P == 4
#  include <elf.h>
#  include <asm/ldt.h>
# endif
# ifndef __NR_clone3
#  define __NR_clone3 435
# endif
# ifndef F_SETPIPE_SZ
#  define F_SETPIPE_SZ 1031
# endif
#endif

TESTLIST_BEGIN (stalker)
  TESTENTRY (no_events)
  TESTENTRY (call)
  TESTENTRY (ret)
  TESTENTRY (exec)
  TESTENTRY (exclusions_can_be_given_per_follow)
  TESTENTRY (call_through_stub_into_excluded_range_should_run_natively)
  TESTENTRY (call_through_ibt_plt_into_excluded_range_should_run_natively)
  TESTENTRY (call_depth)
  TESTENTRY (excluded_calls_should_leave_call_depth_unchanged)
  TESTENTRY (call_probe)
  TESTENTRY (call_probe_should_support_unfollow_from_excluded_code)
  TESTENTRY (custom_transformer)
  TESTENTRY (generated_code_should_not_reference_exec_ctx)
#ifdef HAVE_GLIBC
  TESTENTRY (generated_code_should_only_rely_on_cells_outliving_follow)
#endif
  TESTENTRY (user_data_reg_should_hold_user_data_across_instructions)
  TESTENTRY (user_data_reg_should_not_clobber_target_registers)
  TESTENTRY (user_data_reg_should_yield_to_insn_touching_both_regs)
  TESTENTRY (user_data_reg_should_hold_target_value_once_released)
  TESTENTRY (callout_should_see_target_regs_while_held)
  TESTENTRY (transformer_should_be_able_to_skip_call)
  TESTENTRY (transformer_should_be_able_to_replace_call_with_callout)
  TESTENTRY (transformer_should_be_able_to_replace_tailjump_with_callout)
  TESTENTRY (unfollow_should_be_allowed_before_first_transform)
  TESTENTRY (unfollow_should_be_allowed_mid_first_transform)
  TESTENTRY (unfollow_should_be_allowed_after_first_transform)
  TESTENTRY (unfollow_should_be_allowed_before_second_transform)
  TESTENTRY (unfollow_should_be_allowed_mid_second_transform)
  TESTENTRY (unfollow_should_be_allowed_after_second_transform)
  TESTENTRY (follow_me_should_support_nullable_event_sink)
  TESTENTRY (follow_me_should_take_effect_again_after_unfollow_me)
  TESTENTRY (invalidation_for_current_thread_should_be_supported)
  TESTENTRY (invalidation_for_specific_thread_should_be_supported)
  TESTENTRY (invalidation_should_allow_block_to_grow)
  TESTENTRY (invalidation_should_release_callouts_of_grown_block)
  TESTENTRY (invalidation_should_apply_to_linked_block_repeatedly)
  TESTENTRY (invalidation_should_allow_linked_block_to_grow)
  TESTENTRY (invalidation_should_leave_next_block_intact)
  TESTENTRY (invalidation_should_leave_pending_return_intact)
  TESTENTRY (entry_should_be_rerouted_while_executing)
  TESTENTRY (store_should_run_code_across_ranges)
  TESTENTRY (store_should_run_code_across_ranges_with_embedded_cells)
  TESTENTRY (store_should_take_far_forms_beyond_jump_reach)
  TESTENTRY (store_should_take_far_forms_with_embedded_cells)
  TESTENTRY (store_should_stay_private_with_embedded_cells)
#if GLIB_SIZEOF_VOID_P == 8
  TESTENTRY (slotted_code_should_not_embed_addresses)
  TESTENTRY (slotted_code_should_run_rip_relative_operands)
#endif
  TESTENTRY (conditional_branch_can_be_forced)

  TESTENTRY (unconditional_jumps)
  TESTENTRY (short_conditional_jump_true)
  TESTENTRY (short_conditional_jump_false)
  TESTENTRY (short_conditional_jcxz_true)
  TESTENTRY (short_conditional_jcxz_false)
  TESTENTRY (short_loop_true)
  TESTENTRY (short_loop_false)
#if GLIB_SIZEOF_VOID_P == 8
  TESTENTRY (short_loop_with_address_size_prefix)
#endif
  TESTENTRY (long_conditional_jump)
  TESTENTRY (follow_return)
  TESTENTRY (follow_stdcall)
  TESTENTRY (follow_repne_ret)
  TESTENTRY (follow_repne_jb)
  TESTENTRY (unfollow_deep)
  TESTENTRY (call_followed_by_junk)
  TESTENTRY (indirect_call_with_immediate)
  TESTENTRY (indirect_call_with_register_and_no_immediate)
  TESTENTRY (indirect_call_with_register_and_positive_byte_immediate)
  TESTENTRY (indirect_call_with_register_and_negative_byte_immediate)
  TESTENTRY (indirect_call_with_register_and_positive_dword_immediate)
  TESTENTRY (indirect_call_with_register_and_negative_dword_immediate)
#if GLIB_SIZEOF_VOID_P == 8
  TESTENTRY (indirect_call_with_extended_registers_and_immediate)
#endif
  TESTENTRY (indirect_call_with_esp_and_byte_immediate)
  TESTENTRY (indirect_call_with_esp_and_dword_immediate)
  TESTENTRY (indirect_jump_with_immediate)
  TESTENTRY (indirect_jump_with_immediate_and_scaled_register)
  TESTENTRY (indirect_call_should_reach_targets_beyond_inline_cache)
#if GLIB_SIZEOF_VOID_P == 4 || !defined (HAVE_DARWIN)
  TESTENTRY (far_jump_should_run_natively)
  TESTENTRY (far_call_should_run_natively)
#endif
  TESTENTRY (direct_call_with_register)
  TESTENTRY (segment_relative_call_with_displacement)
  TESTENTRY (segment_relative_call_with_base_and_index)
#if GLIB_SIZEOF_VOID_P == 8
  TESTENTRY (direct_call_with_extended_register)
#endif
  TESTENTRY (popcnt)
#if GLIB_SIZEOF_VOID_P == 4
  TESTENTRY (no_register_clobber)
#endif
  TESTENTRY (no_red_zone_clobber)
  TESTENTRY (big_block)

  TESTENTRY (heap_api)
  TESTENTRY (follow_syscall)
  TESTENTRY (follow_thread)
#ifndef HAVE_WINDOWS
  TESTENTRY (follow_thread_should_restart_interrupted_read)
#endif
  TESTENTRY (follow_thread_at_start_of_mapping)
  TESTENTRY (shared_store_should_serve_blocks_compiled_by_other_thread)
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
  TESTENTRY (sharers_should_run_link_fields_being_patched)
  TESTENTRY (sharers_should_run_inline_caches_being_filled)
  TESTENTRY (activation_should_complete_through_link_made_by_sharer)
  TESTENTRY (excluded_indirect_call_should_stay_excluded_after_activation)
  TESTENTRY (activation_window_should_link_its_own_blocks)
  TESTENTRY (activation_windows_should_compile_detached_blocks_once)
  TESTENTRY (
      excluded_indirect_call_should_stay_excluded_after_private_activation)
  TESTENTRY (excluded_direct_call_should_stay_excluded_after_private_activation)
  TESTENTRY (activation_target_should_run_with_exclusions)
  TESTENTRY (excluded_calls_should_resume_at_own_sites_after_activation)
  TESTENTRY (excluded_calls_should_resume_at_own_sites_when_recursing)
  TESTENTRY (excluded_call_should_resume_at_own_site_after_longjmp)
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
  TESTENTRY (unfollow_me_with_indirect_calls_pending_should_take_effect)
  TESTENTRY (excluded_call_return_should_unfollow_thread_that_escaped_summons)
  TESTENTRY (
      excluded_indirect_call_return_should_unfollow_thread_that_escaped_summons)
#ifdef HAVE_LINUX
  TESTENTRY (system_call_return_should_unfollow_thread_that_escaped_summons)
#elif !defined (HAVE_WINDOWS)
  TESTENTRY (garbage_collect_should_unfollow_thread_that_escaped_summons)
#endif
  TESTENTRY (recompiled_block_should_stay_intact_for_thread_parked_in_it)
#ifdef HAVE_LINUX
  TESTENTRY (create_thread)
  TESTENTRY (fork_child_should_be_able_to_follow_after_garbage_collect)
  TESTENTRY (clone_child_should_start_unfollowed)
  TESTENTRY (clone3_child_should_start_unfollowed)
  TESTENTRY (clone_fork_child_should_start_unfollowed)
  TESTENTRY (clone_vfork_child_should_start_unfollowed)
  TESTENTRY (vfork_child_should_leave_parent_intact)
  TESTENTRY (vfork_child_should_start_unfollowed)
  TESTENTRY (vfork_child_should_be_able_to_exit)
  TESTENTRY (vfork_child_should_be_able_to_exec)
  TESTENTRY (plt_tail_calls_should_return_to_own_callers)
# if GLIB_SIZEOF_VOID_P == 4
  TESTENTRY (sysenter_should_pass_arguments_intact)
  TESTENTRY (sysenter_should_return_to_own_callers)
  TESTENTRY (plt_tail_calls_and_sysenter_should_alternate)
  TESTENTRY (sysenter_vfork_child_should_start_unfollowed)
# endif
#endif
  TESTENTRY (unfollow_should_handle_terminated_thread)
  TESTENTRY (unfollow_should_take_effect_in_chained_code)
#ifndef HAVE_WINDOWS
  TESTENTRY (unfollow_should_take_effect_after_blocking_read)
  TESTENTRY (refollow_should_take_effect_after_blocking_read)
#endif
  TESTENTRY (unfollow_should_take_effect_after_sleep)
  TESTENTRY (unfollow_should_take_effect_after_condition_wait)
#ifdef HAVE_WINDOWS
  TESTENTRY (unfollow_should_handle_thread_waking_into_pending_follow)
#endif
  TESTENTRY (follow_should_take_over_followed_thread)
  TESTENTRY (follow_should_take_over_refollowed_thread)
  TESTENTRY (unfollow_should_take_effect_after_call_from_transform)
  TESTENTRY (garbage_collection_should_wait_for_departing_thread)
  TESTENTRY (self_modifying_code_should_be_detected_with_threshold_minus_one)
  TESTENTRY (self_modifying_code_should_not_be_detected_with_threshold_zero)
  TESTENTRY (self_modifying_code_should_be_detected_with_threshold_one)
#ifndef HAVE_WINDOWS
  TESTENTRY (performance)
#endif

#ifdef HAVE_WINDOWS
# if GLIB_SIZEOF_VOID_P == 4
  TESTENTRY (win32_indirect_call_seg)
# endif
  TESTENTRY (win32_messagebeep_api)
  TESTENTRY (win32_follow_user_to_kernel_to_callback)
  TESTENTRY (win32_follow_callback_to_kernel_to_user)
#endif

#ifdef HAVE_LINUX
  TESTENTRY (prefetch)
  TESTENTRY (prefetch_backpatch)
  TESTENTRY (observer)
#endif

#ifndef HAVE_WINDOWS
  TESTENTRY (ic_var)
#endif
  TESTENTRY (callouts_should_not_write_below_stack_pointer)
  TESTENTRY (jmp_should_not_write_below_stack_pointer)
  TESTENTRY (call_should_not_write_below_stack_pointer)
  TESTENTRY (invalidation_should_not_write_below_stack_pointer)
  TESTENTRY (recompiled_entry_should_not_write_below_stack_pointer)
  TESTENTRY (summoned_entry_should_not_write_below_stack_pointer)
  TESTENTRY (excluded_call_should_not_write_below_stack_pointer)
  TESTENTRY (excluded_call_departure_should_not_write_below_stack_pointer)
  TESTENTRY (excluded_indirect_call_should_not_write_below_stack_pointer)
  TESTENTRY (
      excluded_indirect_call_departure_should_not_write_below_stack_pointer)
  TESTENTRY (departure_should_not_write_below_stack_pointer)
  TESTENTRY (departure_without_thread_cells_should_stay_within_budget)
  TESTENTRY (run_on_thread_should_not_write_below_stack_pointer)
#if GLIB_SIZEOF_VOID_P == 8
  TESTENTRY (slotted_rip_relative_should_not_write_below_stack_pointer)
  TESTENTRY (slotted_rip_relative_should_not_write_below_sp_without_cells)
#endif
#ifdef HAVE_LINUX
  TESTENTRY (syscall_should_not_write_below_stack_pointer)
# if GLIB_SIZEOF_VOID_P == 4
  TESTENTRY (sysenter_should_not_write_below_stack_pointer)
# endif
#endif

  TESTGROUP_BEGIN ("BranchTargets")
    TESTENTRY (returns_to_many_call_sites_should_bypass_slow_path)
    TESTENTRY (deep_recursion_should_return_correctly)
    TESTENTRY (escape_from_nested_calls_should_leave_returns_intact)
    TESTENTRY (prefetched_return_targets_should_bypass_slow_path)
    TESTENTRY (invalidation_should_reach_block_at_return_target)
    TESTENTRY (indirect_jumps_to_many_targets_should_bypass_slow_path)
    TESTENTRY (indirect_calls_to_many_targets_should_bypass_slow_path)
    TESTENTRY (indirect_calls_to_excluded_targets_should_bypass_slow_path)
    TESTENTRY (
        indirect_calls_to_more_excluded_targets_than_slots_should_settle)
    TESTENTRY (
        excluded_calls_from_more_return_addresses_than_slots_should_settle)
    TESTENTRY (excluded_indirect_calls_should_survive_call_site_invalidation)
    TESTENTRY (exclusion_added_later_should_reach_new_indirect_call_targets)
    TESTENTRY (excluded_call_target_should_stay_followed_for_jumps_and_returns)
    TESTENTRY (prefetched_jump_targets_should_bypass_slow_path)
    TESTENTRY (prefetched_call_targets_should_bypass_slow_path)
    TESTENTRY (prefetched_excluded_call_targets_should_bypass_slow_path)
    TESTENTRY (prefetched_excluded_calls_should_compile_nothing_there)
    TESTENTRY (switch_callback_should_see_every_jump_edge)
    TESTENTRY (switch_callback_should_see_every_call_edge)
    TESTENTRY (switch_callback_should_see_every_return_edge)
    TESTENTRY (shared_store_should_share_return_targets)
    TESTENTRY (shared_store_should_share_jump_targets)
    TESTENTRY (shared_store_should_share_call_targets)
    TESTENTRY (megamorphic_shared_site_should_stay_out_of_c_after_warm_up)
    TESTENTRY (indirect_branches_should_preserve_overflow_flag)
  TESTGROUP_END ()

#if defined (HAVE_LINUX) && !defined (HAVE_ANDROID)
  TESTGROUP_BEGIN ("ExceptionHandling")
    TESTENTRY (no_exceptions)
    TESTENTRY (try_and_catch)
    TESTENTRY (try_and_catch_excluded)
    TESTENTRY (try_and_dont_catch)
    TESTENTRY (try_and_dont_catch_excluded)
    TESTENTRY (try_and_catch_excluded_through_pointer)
    TESTENTRY (try_and_catch_through_nested_excluded_calls)
  TESTGROUP_END ()
#endif

  TESTENTRY (stack_range_should_be_unavailable_before_stalker_exists)
  TESTENTRY_SIMPLE ("Core/Stalker", test_stalker, stack_range_helper)

  TESTGROUP_BEGIN ("RunOnThread")
    TESTENTRY (run_on_thread_current)
    TESTENTRY (run_on_thread_current_sync)
    TESTENTRY (run_on_thread_other)
    TESTENTRY (run_on_thread_other_sync)
    TESTENTRY (unfollow_should_not_target_run_on_thread_in_progress)
    TESTENTRY (unfollow_should_cancel_follow_queued_behind_run_on_thread)
    TESTENTRY (unfollow_should_leave_lone_run_on_thread_alone)
    TESTENTRY (unfollow_should_not_target_pending_run_on_thread)
    TESTENTRY (unfollow_should_cancel_follow_queued_behind_pending_run)
    TESTENTRY (unfollow_should_leave_lone_pending_run_alone)
    TESTENTRY (unfollow_should_keep_run_stacked_on_pending_follow)
    TESTENTRY (run_on_thread_should_keep_follow_attached)
    TESTENTRY (run_on_thread_should_not_disturb_followed_thread)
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
    TESTENTRY (run_on_thread_should_preserve_followed_x86_state)
#ifdef HAVE_LINUX
    TESTENTRY (run_on_thread_should_not_repeat_completed_system_call)
    TESTENTRY (run_on_thread_should_restart_interrupted_read)
    TESTENTRY (run_on_thread_should_restart_interrupted_sleep)
#endif
  TESTGROUP_END ()

#ifdef GUM_HAVE_SEGMENT_BASE_CELLS
  TESTGROUP_BEGIN ("SegmentBase")
    TESTENTRY (followed_thread_setting_segment_base_should_be_unfollowed)
    TESTENTRY (context_from_before_follow_should_swap_back_into_followed_code)
    TESTENTRY (context_from_before_follow_should_keep_thread_alive)
    TESTENTRY (signal_handler_should_return_to_followed_thread)
    TESTENTRY (thread_created_by_followed_thread_should_be_followable)
    TESTENTRY (thread_owning_segment_base_should_stay_unfollowed)
    TESTENTRY (fork_child_should_keep_segment_base)
    TESTENTRY (probe_should_refuse_thread_owning_segment_base)
    TESTENTRY_SIMPLE ("Core/Stalker", test_stalker, segment_base_probe_helper)
  TESTGROUP_END ()
#endif
TESTLIST_END ()

#define STACK_RANGE_HELPER_ENV "GUM_STALKER_STACK_RANGE_TEST_HELPER"
#define SENTINEL_N_REGS 16
#define KERNEL_ERESTARTSYS 512
#define KERNEL_ERESTART_RESTARTBLOCK 516
#define BLOCKING_SLEEP_USEC 300000
#define SENTINEL_STACK_POINTER_INDEX 4
#define SENTINEL_BASE_INDEX 3
#define SENTINEL_N_CANARIES 128
#define SENTINEL_CANARY 0x5ca1ab1eU
#ifdef GUM_HAVE_SEGMENT_BASE_CELLS
# define SEGMENT_BASE_HELPER_ENV "GUM_STALKER_SEGMENT_BASE_TEST_HELPER"
# define SEGMENT_BASE_SENTINEL G_GUINT64_CONSTANT (0x5e65ba5e5e65ba5e)
# define SEGMENT_BASE_WORDS 8
# define SEGMENT_BASE_STACK_SIZE (256 * 1024)
#endif

#ifdef HAVE_LINUX

typedef struct _PrefetchBackpatchContext PrefetchBackpatchContext;

struct _PrefetchBackpatchContext
{
  GumStalker * stalker;
  int pipes[2];
  GumTestStalkerObserver * observer;
  const GumMemoryRange * runner_range;
  GumStalkerTransformer * transformer;
  gboolean entry_reached;
  guint count;
};

#endif

#if defined (HAVE_WINDOWS)
# define WORKLOAD_MODULE_FILENAME "stalker-workload.dll"
#elif defined (HAVE_DARWIN)
# define WORKLOAD_MODULE_FILENAME "stalker-workload.dylib"
#else
# define WORKLOAD_MODULE_FILENAME "stalker-workload.so"
#endif

typedef enum _TestStubKind TestStubKind;
typedef struct _StalkedLoop StalkedLoop;
#ifndef HAVE_WINDOWS
typedef struct _RestartableRead RestartableRead;
#endif
typedef struct _RunOnThreadCtx RunOnThreadCtx;
typedef struct _BlockingRun BlockingRun;
typedef struct _FollowingQuery FollowingQuery;
typedef struct _Watchdog Watchdog;
typedef struct _ParkingCallout ParkingCallout;
typedef struct _DeactivatedThread DeactivatedThread;
#if defined (HAVE_LINUX) || defined (HAVE_DARWIN)
typedef struct _SignalParking SignalParking;
#endif
typedef enum _SentinelFailure SentinelFailure;
typedef struct _SentinelLoop SentinelLoop;
#ifdef HAVE_LINUX
typedef struct _SystemCallLoop SystemCallLoop;
typedef enum _BlockingCallKind BlockingCallKind;
typedef struct _BlockingCall BlockingCall;
#endif
typedef struct _TestThreadSyncData TestThreadSyncData;
typedef enum _BlockingCallPhase BlockingCallPhase;
typedef struct _BlockingCallLoop BlockingCallLoop;
typedef struct _RerouteSpinner RerouteSpinner;
typedef gint (* RerouteFunc) (void);
typedef enum _CrossRangeFlags CrossRangeFlags;
typedef struct _CrossRangeWorkload CrossRangeWorkload;
typedef gint (* CrossRangeFunc) (void);
#ifdef HAVE_LINUX
typedef struct _PltSearch PltSearch;
#endif

enum _TestStubKind
{
  TEST_STUB_PLAIN,
  TEST_STUB_IBT
};

struct _StalkedLoop
{
  GCallback func;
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

struct _FollowingQuery
{
  GumStalker * stalker;
  gboolean following;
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

enum _SentinelFailure
{
  SENTINEL_FAILURE_NONE,
  SENTINEL_FAILURE_FLAGS,
  SENTINEL_FAILURE_REGISTER,
  SENTINEL_FAILURE_STACK,
};

struct _SentinelLoop
{
  gsize expected[SENTINEL_N_REGS];
  volatile guint32 failure;
  volatile guint32 iterations;
  volatile guint32 stop;
  guint8 * code;
  gsize code_size;
  GThread * thread;
  volatile GumThreadId thread_id;
};

#ifdef HAVE_LINUX

struct _SystemCallLoop
{
  gsize expected;
  gsize unexpected;
  volatile guint32 iterations;
  volatile guint32 stop;
  gpointer code;
  gsize code_size;
  GThread * thread;
  volatile GumThreadId thread_id;
};

enum _BlockingCallKind
{
  BLOCKING_CALL_READ,
  BLOCKING_CALL_SLEEP
};

struct _BlockingCall
{
  BlockingCallKind kind;
  int fds[2];
  GThread * thread;
  volatile GumThreadId thread_id;
  gssize interrupted_result;
  gssize result;
  gchar byte;
  gint64 elapsed;
};

#endif

#ifdef GUM_HAVE_SEGMENT_BASE_CELLS

typedef struct _SegmentBaseThread SegmentBaseThread;
typedef struct _SegmentBaseContexts SegmentBaseContexts;

struct _SegmentBaseThread
{
  GumStalker * stalker;
  StalkerDummyChannel channel;
  gsize foreign_base[SEGMENT_BASE_WORDS];
  gsize inherited_base;
  gboolean following;
  gboolean following_self;
  gsize observed_base;
  gsize observed_self;
};

struct _SegmentBaseContexts
{
  GumStalker * stalker;
  ucontext_t before;
  ucontext_t during;
  gpointer stack;
  gsize observed_base;
  gsize observed_self;
};

#endif

enum _BlockingCallPhase
{
  BLOCKING_CALL_IDLE,
  BLOCKING_CALL_ARMED,
  BLOCKING_CALL_ENTERED,
  BLOCKING_CALL_RELEASED
};

struct _BlockingCallLoop
{
  TestStalkerFixture * fixture;
  GThread * thread;
  volatile GumThreadId thread_id;
  volatile gboolean stop;
  volatile gboolean followed;
  volatile guint iterations;
  volatile guint target_runs;
  volatile guint compilations;
  volatile guint32 phase;
  gpointer blocker;
};

struct _RerouteSpinner
{
  GumStalker * stalker;
  RerouteFunc original;
  RerouteFunc replacement;
  volatile GumThreadId thread_id;
  volatile gint stop;
  volatile gint seen_original;
  volatile gint seen_replacement;
  volatile gint seen_other;
};

enum _CrossRangeFlags
{
  CROSS_RANGE_EMBEDDED_CELLS  = 1 << 0,
  CROSS_RANGE_BEYOND_REACH    = 1 << 1,
};

struct _CrossRangeWorkload
{
  guint64 slots[4];
  guint8 * code;
  gsize code_size;
  gpointer call_slot;
  CrossRangeFunc first_leaf;
  CrossRangeFunc second_leaf;
  CrossRangeFunc reroutable;
  CrossRangeFunc replacement;
  CrossRangeFunc linked_callee;
  CrossRangeFunc excluded;
  CrossRangeFunc indirect_caller;
  CrossRangeFunc linking_caller;
  CrossRangeFunc excluding_caller;
  CrossRangeFunc user_data_func;
  CrossRangeFunc filler;
  GumAddress user_data_start;
  GumAddress user_data_end;
  GumAddress filler_start;
  GumAddress filler_end;
#ifdef HAVE_LINUX
  gboolean plt_slots_present;
  gpointer plt_entry;
  gpointer plt_target;
  gint plt_expected;
  guint8 plt_buffer[64];
  CrossRangeFunc plt_caller;
  gboolean plt_entry_compiled;
#endif
};

#ifdef HAVE_LINUX
struct _PltSearch
{
  const gchar ** names;
  guint n_names;
  GArray * sections;
  GArray * slots;
  gboolean resolve_got;
  GumAddress anchor;
  GumAddress bias;
  GumAddress got;
  gboolean slots_present;
  gpointer entry;
  GumAddress entry_got;
};
#endif

#ifdef HAVE_LINUX

# define CHILD_EXIT_STATUS 42
# define CLONE_THREAD_FLAGS (CLONE_VM | CLONE_FS | CLONE_FILES | \
    CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM | CLONE_SETTLS | \
    CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID)

typedef glong (* CloneSpawnFunc) (gulong flags, gpointer child_stack,
    volatile guint * child_ran, volatile gint * child_tid, gpointer tls);
typedef struct _Clone3Args Clone3Args;
typedef glong (* Clone3SpawnFunc) (Clone3Args * args,
    volatile guint * child_ran);
typedef glong (* VforkSpawnFunc) (volatile guint * child_ran);
typedef guint (* VforkIssueFunc) (gpointer vsyscall);
typedef enum _TestVforkAction TestVforkAction;
typedef struct _ChildTls ChildTls;
# if GLIB_SIZEOF_VOID_P == 4
typedef glong (* VsyscallInvokeFunc) (gpointer vsyscall, glong nr, glong a,
    glong b, glong c);
# endif

struct _Clone3Args
{
  guint64 flags;
  guint64 pidfd;
  guint64 child_tid;
  guint64 parent_tid;
  guint64 exit_signal;
  guint64 stack;
  guint64 stack_size;
  guint64 tls;
};

enum _TestVforkAction
{
  TEST_VFORK_EXIT,
  TEST_VFORK_EXEC
};

struct _ChildTls
{
  guint8 area[4096];
# if GLIB_SIZEOF_VOID_P == 4
  struct user_desc desc;
# endif
};

#endif

static gpointer run_stalked_briefly (gpointer data);
static gpointer run_stalked_loop (gpointer data);
#ifndef HAVE_WINDOWS
static gpointer perform_restartable_read (gpointer data);
static void await_waiting_thread (GumThreadId thread_id);
static gboolean check_thread_waiting (const GumThreadDetails * details,
    gpointer user_data);
static void count_restart_signal (int sig);

static volatile gint restart_signals;
#endif
#ifdef HAVE_LINUX
static gpointer run_spawned_thread (gpointer data);
static gint run_forked_child (GumStalker * stalker);
static void test_vfork_child (TestStalkerFixture * fixture,
    const guint8 * issuer_code, gsize issuer_size, gpointer vsyscall,
    gsize child_start, gsize child_end);
static void test_vfork_from_c (TestStalkerFixture * fixture,
    TestVforkAction action);
static gint issue_vfork (TestVforkAction action, guint * canary);
static void assert_no_compile_events_in (TestStalkerFixture * fixture,
    gconstpointer start, gconstpointer end);
static gpointer child_tls_init (ChildTls * tls);
static void await_thread_exit (volatile gint * tid);
static void assert_child_exited_with_status (glong pid, gint expected_status);
static gboolean clone3_is_supported (void);
# if GLIB_SIZEOF_VOID_P == 4
static gpointer find_sysenter_vsyscall (void);
# endif
#endif
static gpointer run_stalked_into_termination (gpointer data);
static void test_unfollow_of_looping_thread (TestStalkerFixture * fixture,
    TestWaitKind kind);
static void test_follow_of_running_thread (TestStalkerFixture * fixture,
    gboolean refollow_first);
static GumStalkerTransformer * make_block_counter (volatile gint * count);
static void count_blocks (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void count_block (GumCpuContext * cpu_context, gpointer user_data);
static void wait_loop_step (WaitLoop * self);
static gpointer run_wait_loop (gpointer data);
static void patch_code (gpointer code, gconstpointer new_code, gsize size);
static void do_patch_instruction (gpointer mem, gpointer user_data);
static void test_call_through_stub (TestStalkerFixture * fixture,
    TestStubKind kind);
static void insert_extra_increment_after_xor (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void store_xax (GumCpuContext * cpu_context, gpointer user_data);
static void skip_call (GumStalkerIterator * iterator, GumStalkerOutput * output,
    gpointer user_data);
static void replace_call_with_callout (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void replace_jmp_with_callout (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void callout_set_cool (GumCpuContext * cpu_context, gpointer user_data);
static void unfollow_during_transform (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void modify_to_return_true_after_three_calls (
    GumStalkerIterator * iterator, GumStalkerOutput * output,
    gpointer user_data);
static void invalidate_after_three_calls (GumCpuContext * cpu_context,
    gpointer user_data);
static void start_invalidation_target (InvalidationTarget * target,
    gconstpointer target_function, TestStalkerFixture * fixture);
static void join_invalidation_target (InvalidationTarget * target);
static gpointer run_stalked_until_finished (gpointer data);
static void modify_to_return_true_on_subsequent_transform (
    GumStalkerIterator * iterator, GumStalkerOutput * output,
    gpointer user_data);
static void add_n_return_value_increments (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void put_n_callouts (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void count_callout_invocation (GumCpuContext * cpu_context,
    gpointer user_data);
static void count_callout_release (gpointer data);
static void add_n_to_return_value (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void blocking_call_loop_start (BlockingCallLoop * self,
    TestStalkerFixture * fixture);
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
static gboolean reroute_and_await_sighting (RerouteSpinner * spinner,
    RerouteFunc target, volatile gint * sightings, gint64 deadline);
static gpointer run_reroute_spinner (gpointer data);
static void test_cross_range_workload (TestStalkerFixture * fixture,
    CrossRangeFlags flags);
static void cross_range_workload_init (CrossRangeWorkload * self);
static void cross_range_workload_clear (CrossRangeWorkload * self);
static CrossRangeFunc put_constant_func (GumX86Writer * cw, guint32 value);
static CrossRangeFunc put_incrementing_caller (GumX86Writer * cw,
    CrossRangeFunc callee);
#ifdef HAVE_LINUX
static void find_plt_candidate (CrossRangeWorkload * self);
static gpointer find_plt_entry (const gchar ** names, guint n_names,
    GumAddress * got, gboolean * slots_present);
static gboolean find_plt_candidate_in_module (GumModule * module,
    gpointer user_data);
static gboolean collect_plt_section (const GumSectionDetails * details,
    gpointer user_data);
static gboolean compute_plt_section_bias (const GumElfSectionDetails * details,
    gpointer user_data);
static gboolean compute_plt_got (const GumElfDynamicEntryDetails * details,
    gpointer user_data);
static gboolean collect_plt_candidate_slot (
    const GumElfRelocationDetails * details, gpointer user_data);
static void find_plt_candidate_in_section (PltSearch * search,
    const GumMemoryRange * section);
static gpointer try_get_got_relative_jump_target (const guint8 * code,
    GumAddress got);
#endif
static void pad_filler_and_hold_user_data (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void test_forced_branch (TestStalkerFixture * fixture, guint8 jcc_opcode,
    gboolean taken_naturally);
static void force_branch (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static StalkerTestFunc invoke_short_loop (TestStalkerFixture * fixture,
    GumEventType mask, gint arg);
static void invoke_follow_return_code (TestStalkerFixture * fixture);
static void invoke_unfollow_deep_code (TestStalkerFixture * fixture);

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
    GumStalkerObserver * observer, const GumBackpatch * backpatch,
    gsize size);

G_DEFINE_TYPE_EXTENDED (GumTestStalkerObserver,
                        gum_test_stalker_observer,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (GUM_TYPE_STALKER_OBSERVER,
                            gum_test_stalker_observer_iface_init))

#ifdef HAVE_LINUX
static void prefetch_on_event (const GumEvent * event,
    GumCpuContext * cpu_context, gpointer user_data);
static void prefetch_run_child (GumStalker * stalker,
    const GumMemoryRange * runner_range, int compile_fd, int execute_fd);
static void prefetch_activation_target (void);
static void prefetch_write_blocks (int fd, GHashTable * table);
static void prefetch_read_blocks (int fd, GHashTable * table);

static void prefetch_backpatch_tranform (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void entry_callout (GumCpuContext * cpu_context, gpointer user_data);
static int prefetch_on_fork (void);
static void prefetch_backpatch_simple_workload (
    const GumMemoryRange * runner_range);

static gsize get_max_pipe_size (void);

static GHashTable * prefetch_compiled = NULL;
static GHashTable * prefetch_executed = NULL;
static PrefetchBackpatchContext bp_ctx;

#endif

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
static void query_following (const GumCpuContext * cpu_context,
    gpointer user_data);
static void watchdog_start (Watchdog * self, guint seconds);
static gpointer watchdog_run (gpointer data);
static void watchdog_stop (Watchdog * self);
static void sentinel_loop_start (SentinelLoop * self);
static void write_x86_sentinel_loop (SentinelLoop * self, GumX86Writer * cw);
static guint sentinel_loop_count_regs (GumX86Writer * cw);
static gpointer run_sentinel_loop (gpointer data);
static void sentinel_loop_await_progress (SentinelLoop * self);
static void sentinel_loop_stop (SentinelLoop * self);
#ifdef HAVE_LINUX
static void system_call_loop_start (SystemCallLoop * self);
static void write_system_call_loop (SystemCallLoop * self, GumX86Writer * cw);
static gpointer run_system_call_loop (gpointer data);
static void system_call_loop_await_progress (SystemCallLoop * self);
static void system_call_loop_stop (SystemCallLoop * self);
static void check_restart_of_blocking_call (TestStalkerFixture * fixture,
    BlockingCallKind kind, gssize expected_interrupted_result);
static gpointer perform_blocking_call (gpointer data);
static void await_blocked_thread (GumThreadId thread_id);
static void record_interrupted_result (const GumCpuContext * cpu_context,
    gpointer user_data);
#endif
#ifdef GUM_HAVE_SEGMENT_BASE_CELLS
static void prepare_context_from_before_follow (SegmentBaseContexts * contexts,
    void (* func) (void));
static void observe_segment_base_and_swap_back (void);
static void * restore_context_from_before_follow (void * data);
static void observe_segment_base_and_exit (void);
static void on_segment_base_signal (int sig);
static gpointer report_inherited_segment_base (gpointer data);
static gpointer refuse_follow_while_owning_segment_base (gpointer data);
static gint check_forked_child_segment_base (GumStalker * stalker,
    gsize parent_base);
static void assert_foreign_base_untouched (const gsize * foreign_base);
static gsize get_segment_base (void);
static void set_segment_base (gsize base);
static gsize read_segment_self (void);
#endif

static const guint8 flat_code[] = {
  0x33, 0xc0, /* xor eax, eax */
  0xff, 0xc0, /* inc eax      */
  0xff, 0xc0, /* inc eax      */
  0xc3        /* retn         */
};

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

  /*gum_fake_event_sink_dump (fixture->sink);*/
}

TESTCASE (follow_syscall)
{
  fixture->sink->mask = GUM_EXEC | GUM_CALL | GUM_RET;

  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));
  g_usleep (1);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (fixture->sink->events->length, >, 0);

  /*gum_fake_event_sink_dump (fixture->sink);*/
}

TESTCASE (follow_thread)
{
  StalkerDummyChannel channel;
  GThread * thread;
  GumThreadId thread_id;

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
  gsize page_size;
  guint8 * pages, * start;
  StalkedLoop loop;
  GumX86Writer cw;
  const gchar * loop_start = "loop_start";
  GThread * thread;
  guint i;

  page_size = gum_query_page_size ();
  pages = gum_memory_allocate (NULL, 2 * page_size, page_size, GUM_PAGE_RW);
  start = pages + page_size;

  gum_x86_writer_init (&cw, start);
  gum_x86_writer_put_label (&cw, loop_start);
  gum_x86_writer_put_mov_reg_address (&cw, GUM_X86_XAX,
      GUM_ADDRESS (&loop.stop));
  gum_x86_writer_put_mov_reg_reg_ptr (&cw, GUM_X86_EAX, GUM_X86_XAX);
  gum_x86_writer_put_test_reg_reg (&cw, GUM_X86_EAX, GUM_X86_EAX);
  gum_x86_writer_put_jcc_short_label (&cw, X86_INS_JE, loop_start,
      GUM_NO_HINT);
  gum_x86_writer_put_ret (&cw);
  gum_x86_writer_flush (&cw);
  gum_memory_mark_code (start, gum_x86_writer_offset (&cw));
  gum_x86_writer_clear (&cw);

  gum_mprotect (pages, page_size, GUM_PAGE_NO_ACCESS);

  loop.func = GUM_POINTER_TO_FUNCPTR (GCallback, start);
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

  gum_memory_free (pages, 2 * page_size);
}

static gpointer
run_stalked_loop (gpointer data)
{
  StalkedLoop * loop = data;

  loop->thread_id = gum_process_get_current_thread_id ();

  loop->func ();

  return NULL;
}

#ifndef HAVE_WINDOWS

TESTCASE (follow_thread_should_restart_interrupted_read)
{
  RestartableRead call = { 0, };
  struct sigaction action, previous_action;
  GThread * thread;

  if (test_util_is_running_under_rosetta ())
  {
    g_print ("<skipping, not supported under Rosetta> ");
    return;
  }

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

  if (test_util_is_running_under_rosetta ())
  {
    g_print ("<skipping, not supported under Rosetta> ");
    return;
  }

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

#ifdef HAVE_LINUX

TESTCASE (create_thread)
{
  pthread_t thread;
  gpointer result;

  fixture->sink->mask = GUM_EXEC | GUM_CALL | GUM_RET;

  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));

  pthread_create (&thread, NULL, run_spawned_thread, NULL);
  pthread_join (thread, &result);

  gum_stalker_unfollow_me (fixture->stalker);

  g_assert (result == GSIZE_TO_POINTER (0xdeadface));
}

static gpointer
run_spawned_thread (gpointer data)
{
  return GSIZE_TO_POINTER (0xdeadface);
}

TESTCASE (fork_child_should_be_able_to_follow_after_garbage_collect)
{
  pid_t pid;
  int status;

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);
  pid = fork ();
  if (pid == 0)
    _exit (run_forked_child (fixture->stalker));
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpint (pid, >, 0);
  g_assert_cmpint (waitpid (pid, &status, 0), ==, pid);
  g_assert_true (WIFEXITED (status));
  g_assert_cmpint (WEXITSTATUS (status), ==, 0);
}

static gint
run_forked_child (GumStalker * stalker)
{
  gpointer p;

  gum_stalker_garbage_collect (stalker);
  if (gum_stalker_is_following_me (stalker))
    return 1;

  gum_stalker_follow_me (stalker, NULL, NULL);
  p = malloc (1);
  free (p);
  if (!gum_stalker_is_following_me (stalker))
    return 2;
  gum_stalker_unfollow_me (stalker);

  if (gum_stalker_is_following_me (stalker))
    return 3;

  return 0;
}

static const guint8 clone_spawner_code[] = {
#if GLIB_SIZEOF_VOID_P == 8
  0x49, 0x89, 0xd1,                         /* mov r9, rdx           */
  0x48, 0x89, 0xca,                         /* mov rdx, rcx          */
  0x49, 0x89, 0xca,                         /* mov r10, rcx          */
  0xb8, 0x38, 0x00, 0x00, 0x00,             /* mov eax, __NR_clone   */
  0x0f, 0x05,                               /* syscall               */
  0x48, 0x85, 0xc0,                         /* test rax, rax         */
  0x75, 0x13,                               /* jnz parent            */
  0x41, 0xc7, 0x01, 0x01, 0x00, 0x00, 0x00, /* mov dword [r9], 1     */
  0xb8, 0x3c, 0x00, 0x00, 0x00,             /* mov eax, __NR_exit    */
  0xbf, 0x2a, 0x00, 0x00, 0x00,             /* mov edi, 42           */
  0x0f, 0x05,                               /* syscall               */
  0xc3,                                     /* parent: ret           */
#else
  0x53,                                     /* push ebx              */
  0x56,                                     /* push esi              */
  0x57,                                     /* push edi              */
  0x55,                                     /* push ebp              */
  0x8b, 0x5c, 0x24, 0x14,                   /* mov ebx, [esp + 20]   */
  0x8b, 0x4c, 0x24, 0x18,                   /* mov ecx, [esp + 24]   */
  0x8b, 0x6c, 0x24, 0x1c,                   /* mov ebp, [esp + 28]   */
  0x8b, 0x54, 0x24, 0x20,                   /* mov edx, [esp + 32]   */
  0x89, 0xd7,                               /* mov edi, edx          */
  0x8b, 0x74, 0x24, 0x24,                   /* mov esi, [esp + 36]   */
  0xb8, 0x78, 0x00, 0x00, 0x00,             /* mov eax, __NR_clone   */
  0xcd, 0x80,                               /* int 0x80              */
  0x85, 0xc0,                               /* test eax, eax         */
  0x75, 0x13,                               /* jnz parent            */
  0xc7, 0x45, 0x00, 0x01, 0x00, 0x00, 0x00, /* mov dword [ebp], 1    */
  0xb8, 0x01, 0x00, 0x00, 0x00,             /* mov eax, __NR_exit    */
  0xbb, 0x2a, 0x00, 0x00, 0x00,             /* mov ebx, 42           */
  0xcd, 0x80,                               /* int 0x80              */
  0x5d,                                     /* parent: pop ebp       */
  0x5f,                                     /* pop edi               */
  0x5e,                                     /* pop esi               */
  0x5b,                                     /* pop ebx               */
  0xc3,                                     /* ret                   */
#endif
};

static const guint8 clone3_spawner_code[] = {
#if GLIB_SIZEOF_VOID_P == 8
  0x49, 0x89, 0xf1,                         /* mov r9, rsi           */
  0xbe, 0x40, 0x00, 0x00, 0x00,             /* mov esi, 64           */
  0xb8, 0xb3, 0x01, 0x00, 0x00,             /* mov eax, __NR_clone3  */
  0x0f, 0x05,                               /* syscall               */
  0x48, 0x85, 0xc0,                         /* test rax, rax         */
  0x75, 0x13,                               /* jnz parent            */
  0x41, 0xc7, 0x01, 0x01, 0x00, 0x00, 0x00, /* mov dword [r9], 1     */
  0xb8, 0x3c, 0x00, 0x00, 0x00,             /* mov eax, __NR_exit    */
  0xbf, 0x2a, 0x00, 0x00, 0x00,             /* mov edi, 42           */
  0x0f, 0x05,                               /* syscall               */
  0xc3,                                     /* parent: ret           */
#else
  0x53,                                     /* push ebx              */
  0x55,                                     /* push ebp              */
  0x8b, 0x5c, 0x24, 0x0c,                   /* mov ebx, [esp + 12]   */
  0x8b, 0x6c, 0x24, 0x10,                   /* mov ebp, [esp + 16]   */
  0xb9, 0x40, 0x00, 0x00, 0x00,             /* mov ecx, 64           */
  0xb8, 0xb3, 0x01, 0x00, 0x00,             /* mov eax, __NR_clone3  */
  0xcd, 0x80,                               /* int 0x80              */
  0x85, 0xc0,                               /* test eax, eax         */
  0x75, 0x13,                               /* jnz parent            */
  0xc7, 0x45, 0x00, 0x01, 0x00, 0x00, 0x00, /* mov dword [ebp], 1    */
  0xb8, 0x01, 0x00, 0x00, 0x00,             /* mov eax, __NR_exit    */
  0xbb, 0x2a, 0x00, 0x00, 0x00,             /* mov ebx, 42           */
  0xcd, 0x80,                               /* int 0x80              */
  0x5d,                                     /* parent: pop ebp       */
  0x5b,                                     /* pop ebx               */
  0xc3,                                     /* ret                   */
#endif
};

static const guint8 vfork_spawner_code[] = {
#if GLIB_SIZEOF_VOID_P == 8
  0x49, 0x89, 0xf9,                         /* mov r9, rdi           */
  0xb8, 0x3a, 0x00, 0x00, 0x00,             /* mov eax, __NR_vfork   */
  0x0f, 0x05,                               /* syscall               */
  0x48, 0x85, 0xc0,                         /* test rax, rax         */
  0x75, 0x13,                               /* jnz parent            */
  0x41, 0xc7, 0x01, 0x01, 0x00, 0x00, 0x00, /* mov dword [r9], 1     */
  0xb8, 0x3c, 0x00, 0x00, 0x00,             /* mov eax, __NR_exit    */
  0xbf, 0x2a, 0x00, 0x00, 0x00,             /* mov edi, 42           */
  0x0f, 0x05,                               /* syscall               */
  0xc3,                                     /* parent: ret           */
#else
  0x55,                                     /* push ebp              */
  0x8b, 0x6c, 0x24, 0x08,                   /* mov ebp, [esp + 8]    */
  0xb8, 0xbe, 0x00, 0x00, 0x00,             /* mov eax, __NR_vfork   */
  0xcd, 0x80,                               /* int 0x80              */
  0x85, 0xc0,                               /* test eax, eax         */
  0x75, 0x13,                               /* jnz parent            */
  0xc7, 0x45, 0x00, 0x01, 0x00, 0x00, 0x00, /* mov dword [ebp], 1    */
  0xb8, 0x01, 0x00, 0x00, 0x00,             /* mov eax, __NR_exit    */
  0xbb, 0x2a, 0x00, 0x00, 0x00,             /* mov ebx, 42           */
  0xcd, 0x80,                               /* int 0x80              */
  0x5d,                                     /* parent: pop ebp       */
  0xc3,                                     /* ret                   */
#endif
};

static const guint8 vfork_issuer_code[] = {
#if GLIB_SIZEOF_VOID_P == 8
  0x53,                                     /* push rbx              */
  0x41, 0x54,                               /* push r12              */
  0x41, 0x55,                               /* push r13              */
  0x41, 0x56,                               /* push r14              */
  0xbb, 0x33, 0x00, 0x00, 0x00,             /* mov ebx, 0x33         */
  0x41, 0xbc, 0x66, 0x00, 0x00, 0x00,       /* mov r12d, 0x66        */
  0x41, 0xbd, 0x99, 0x00, 0x00, 0x00,       /* mov r13d, 0x99        */
  0x41, 0xbe, 0xbb, 0x00, 0x00, 0x00,       /* mov r14d, 0xbb        */
  0xb8, 0x3a, 0x00, 0x00, 0x00,             /* mov eax, __NR_vfork   */
  0x0f, 0x05,                               /* syscall               */
  0x48, 0x85, 0xc0,                         /* test rax, rax         */
  0x75, 0x17,                               /* jnz parent            */
  0xbb, 0x01, 0x00, 0x00, 0x00,             /* mov ebx, 1            */
  0x41, 0xbc, 0x01, 0x00, 0x00, 0x00,       /* mov r12d, 1           */
  0xb8, 0x3c, 0x00, 0x00, 0x00,             /* mov eax, __NR_exit    */
  0xbf, 0x2a, 0x00, 0x00, 0x00,             /* mov edi, 42           */
  0x0f, 0x05,                               /* syscall               */
  0x31, 0xc0,                               /* parent: xor eax, eax  */
  0x48, 0x83, 0xfb, 0x33,                   /* cmp rbx, 0x33         */
  0x74, 0x03,                               /* je 1f                 */
  0x83, 0xc8, 0x01,                         /* or eax, 1             */
  0x49, 0x83, 0xfc, 0x66,                   /* 1: cmp r12, 0x66      */
  0x74, 0x03,                               /* je 2f                 */
  0x83, 0xc8, 0x02,                         /* or eax, 2             */
  0x49, 0x81, 0xfd, 0x99, 0x00, 0x00, 0x00, /* 2: cmp r13, 0x99      */
  0x74, 0x03,                               /* je 3f                 */
  0x83, 0xc8, 0x04,                         /* or eax, 4             */
  0x49, 0x81, 0xfe, 0xbb, 0x00, 0x00, 0x00, /* 3: cmp r14, 0xbb      */
  0x74, 0x03,                               /* je 4f                 */
  0x83, 0xc8, 0x08,                         /* or eax, 8             */
  0x41, 0x5e,                               /* 4: pop r14            */
  0x41, 0x5d,                               /* pop r13               */
  0x41, 0x5c,                               /* pop r12               */
  0x5b,                                     /* pop rbx               */
  0xc3,                                     /* ret                   */
#else
  0x53,                                     /* push ebx              */
  0x56,                                     /* push esi              */
  0x57,                                     /* push edi              */
  0x55,                                     /* push ebp              */
  0xbb, 0x33, 0x00, 0x00, 0x00,             /* mov ebx, 0x33         */
  0xbe, 0x66, 0x00, 0x00, 0x00,             /* mov esi, 0x66         */
  0xbf, 0x99, 0x00, 0x00, 0x00,             /* mov edi, 0x99         */
  0xbd, 0xbb, 0x00, 0x00, 0x00,             /* mov ebp, 0xbb         */
  0xb8, 0xbe, 0x00, 0x00, 0x00,             /* mov eax, __NR_vfork   */
  0xcd, 0x80,                               /* int 0x80              */
  0x85, 0xc0,                               /* test eax, eax         */
  0x75, 0x16,                               /* jnz parent            */
  0xbf, 0x01, 0x00, 0x00, 0x00,             /* mov edi, 1            */
  0xbe, 0x01, 0x00, 0x00, 0x00,             /* mov esi, 1            */
  0xb8, 0x01, 0x00, 0x00, 0x00,             /* mov eax, __NR_exit    */
  0xbb, 0x2a, 0x00, 0x00, 0x00,             /* mov ebx, 42           */
  0xcd, 0x80,                               /* int 0x80              */
  0x31, 0xc0,                               /* parent: xor eax, eax  */
  0x83, 0xfb, 0x33,                         /* cmp ebx, 0x33         */
  0x74, 0x03,                               /* je 1f                 */
  0x83, 0xc8, 0x01,                         /* or eax, 1             */
  0x83, 0xfe, 0x66,                         /* 1: cmp esi, 0x66      */
  0x74, 0x03,                               /* je 2f                 */
  0x83, 0xc8, 0x02,                         /* or eax, 2             */
  0x81, 0xff, 0x99, 0x00, 0x00, 0x00,       /* 2: cmp edi, 0x99      */
  0x74, 0x03,                               /* je 3f                 */
  0x83, 0xc8, 0x04,                         /* or eax, 4             */
  0x81, 0xfd, 0xbb, 0x00, 0x00, 0x00,       /* 3: cmp ebp, 0xbb      */
  0x74, 0x03,                               /* je 4f                 */
  0x83, 0xc8, 0x08,                         /* or eax, 8             */
  0x5d,                                     /* 4: pop ebp            */
  0x5f,                                     /* pop edi               */
  0x5e,                                     /* pop esi               */
  0x5b,                                     /* pop ebx               */
  0xc3,                                     /* ret                   */
#endif
};

#if GLIB_SIZEOF_VOID_P == 8
# define VFORK_ISSUER_CHILD_START 0x2a
# define VFORK_ISSUER_CHILD_END 0x41
#else
# define VFORK_ISSUER_CHILD_START 0x23
# define VFORK_ISSUER_CHILD_END 0x39
#endif

#if GLIB_SIZEOF_VOID_P == 4
static const guint8 sysenter_vfork_issuer_code[] = {
  0x53,                                     /* push ebx              */
  0x56,                                     /* push esi              */
  0x57,                                     /* push edi              */
  0x55,                                     /* push ebp              */
  0x8b, 0x7c, 0x24, 0x14,                   /* mov edi, [esp + 20]   */
  0xbb, 0x33, 0x00, 0x00, 0x00,             /* mov ebx, 0x33         */
  0xbe, 0x66, 0x00, 0x00, 0x00,             /* mov esi, 0x66         */
  0xbd, 0xbb, 0x00, 0x00, 0x00,             /* mov ebp, 0xbb         */
  0xb8, 0xbe, 0x00, 0x00, 0x00,             /* mov eax, __NR_vfork   */
  0xff, 0xd7,                               /* call edi              */
  0x85, 0xc0,                               /* test eax, eax         */
  0x75, 0x1b,                               /* jnz parent            */
  0x83, 0xec, 0x40,                         /* sub esp, 64           */
  0xbe, 0x01, 0x00, 0x00, 0x00,             /* mov esi, 1            */
  0xb8, 0x01, 0x00, 0x00, 0x00,             /* mov eax, __NR_exit    */
  0xbb, 0x2a, 0x00, 0x00, 0x00,             /* mov ebx, 42           */
  0xff, 0xd7,                               /* call edi              */
  0xb8, 0x10, 0x00, 0x00, 0x00,             /* mov eax, 16           */
  0xeb, 0x26,                               /* jmp done              */
  0x31, 0xc0,                               /* parent: xor eax, eax  */
  0x83, 0xfb, 0x33,                         /* cmp ebx, 0x33         */
  0x74, 0x03,                               /* je 1f                 */
  0x83, 0xc8, 0x01,                         /* or eax, 1             */
  0x83, 0xfe, 0x66,                         /* 1: cmp esi, 0x66      */
  0x74, 0x03,                               /* je 2f                 */
  0x83, 0xc8, 0x02,                         /* or eax, 2             */
  0x3b, 0x7c, 0x24, 0x14,                   /* 2: cmp edi, [esp + 20] */
  0x74, 0x03,                               /* je 3f                 */
  0x83, 0xc8, 0x04,                         /* or eax, 4             */
  0x81, 0xfd, 0xbb, 0x00, 0x00, 0x00,       /* 3: cmp ebp, 0xbb      */
  0x74, 0x03,                               /* je done               */
  0x83, 0xc8, 0x08,                         /* or eax, 8             */
  0x5d,                                     /* done: pop ebp         */
  0x5f,                                     /* pop edi               */
  0x5e,                                     /* pop esi               */
  0x5b,                                     /* pop ebx               */
  0xc3,                                     /* ret                   */
};

# define SYSENTER_VFORK_ISSUER_CHILD_START 0x22
# define SYSENTER_VFORK_ISSUER_CHILD_END 0x3d

static const guint8 vsyscall_invoker_code[] = {
  0x53,                                     /* push ebx              */
  0x8b, 0x44, 0x24, 0x0c,                   /* mov eax, [esp + 12]   */
  0x8b, 0x5c, 0x24, 0x10,                   /* mov ebx, [esp + 16]   */
  0x8b, 0x4c, 0x24, 0x14,                   /* mov ecx, [esp + 20]   */
  0x8b, 0x54, 0x24, 0x18,                   /* mov edx, [esp + 24]   */
  0xff, 0x54, 0x24, 0x08,                   /* call [esp + 8]        */
  0x5b,                                     /* pop ebx               */
  0xc3,                                     /* ret                   */
};
#endif

TESTCASE (clone_child_should_start_unfollowed)
{
  CloneSpawnFunc spawn;
  const gsize stack_size = 64 * 1024;
  guint8 * stack;
  ChildTls * tls;
  volatile gint child_tid = 0;
  volatile guint child_ran = 0;
  glong ret;

  spawn = GUM_POINTER_TO_FUNCPTR (CloneSpawnFunc,
      test_stalker_fixture_dup_code (fixture, clone_spawner_code,
          sizeof (clone_spawner_code)));
  stack = g_malloc (stack_size);
  tls = g_new (ChildTls, 1);

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);
  ret = spawn (CLONE_THREAD_FLAGS, stack + stack_size, &child_ran, &child_tid,
      child_tls_init (tls));
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpint (ret, >, 0);
  await_thread_exit (&child_tid);
  g_assert_cmpuint (child_ran, ==, 1);

  g_free (tls);
  g_free (stack);
}

TESTCASE (clone3_child_should_start_unfollowed)
{
  Clone3SpawnFunc spawn;
  const gsize stack_size = 64 * 1024;
  guint8 * stack;
  ChildTls * tls;
  volatile gint child_tid = 0;
  volatile guint child_ran = 0;
  Clone3Args args = { 0, };
  glong ret;

  if (!clone3_is_supported ())
  {
    g_print ("<skipping, clone3 not supported by kernel> ");
    return;
  }

  spawn = GUM_POINTER_TO_FUNCPTR (Clone3SpawnFunc,
      test_stalker_fixture_dup_code (fixture, clone3_spawner_code,
          sizeof (clone3_spawner_code)));
  stack = g_malloc (stack_size);
  tls = g_new (ChildTls, 1);

  args.flags = CLONE_THREAD_FLAGS;
  args.child_tid = GPOINTER_TO_SIZE (&child_tid);
  args.parent_tid = GPOINTER_TO_SIZE (&child_tid);
  args.stack = GPOINTER_TO_SIZE (stack);
  args.stack_size = stack_size;
  args.tls = GPOINTER_TO_SIZE (child_tls_init (tls));

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);
  ret = spawn (&args, &child_ran);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpint (ret, >, 0);
  await_thread_exit (&child_tid);
  g_assert_cmpuint (child_ran, ==, 1);

  g_free (tls);
  g_free (stack);
}

TESTCASE (clone_fork_child_should_start_unfollowed)
{
  CloneSpawnFunc spawn;
  volatile guint child_ran = 0;
  glong ret;

  spawn = GUM_POINTER_TO_FUNCPTR (CloneSpawnFunc,
      test_stalker_fixture_dup_code (fixture, clone_spawner_code,
          sizeof (clone_spawner_code)));

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);
  ret = spawn (SIGCHLD, NULL, &child_ran, NULL, NULL);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpint (ret, >, 0);
  assert_child_exited_with_status (ret, CHILD_EXIT_STATUS);
  g_assert_cmpuint (child_ran, ==, 0);
}

TESTCASE (clone_vfork_child_should_start_unfollowed)
{
  CloneSpawnFunc spawn;
  volatile guint child_ran = 0;
  glong ret;

  spawn = GUM_POINTER_TO_FUNCPTR (CloneSpawnFunc,
      test_stalker_fixture_dup_code (fixture, clone_spawner_code,
          sizeof (clone_spawner_code)));

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);
  ret = spawn (CLONE_VM | CLONE_VFORK | SIGCHLD, NULL, &child_ran, NULL,
      NULL);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpint (ret, >, 0);
  assert_child_exited_with_status (ret, CHILD_EXIT_STATUS);
  g_assert_cmpuint (child_ran, ==, 1);
}

TESTCASE (vfork_child_should_leave_parent_intact)
{
  VforkSpawnFunc spawn;
  volatile guint child_ran = 0;
  glong ret;

  spawn = GUM_POINTER_TO_FUNCPTR (VforkSpawnFunc,
      test_stalker_fixture_dup_code (fixture, vfork_spawner_code,
          sizeof (vfork_spawner_code)));

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);
  ret = spawn (&child_ran);
  g_assert_true (gum_stalker_is_following_me (fixture->stalker));
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpint (ret, >, 0);
  assert_child_exited_with_status (ret, CHILD_EXIT_STATUS);
  g_assert_cmpuint (child_ran, ==, 1);
}

TESTCASE (vfork_child_should_start_unfollowed)
{
  test_vfork_child (fixture, vfork_issuer_code, sizeof (vfork_issuer_code),
      NULL, VFORK_ISSUER_CHILD_START, VFORK_ISSUER_CHILD_END);
}

#if GLIB_SIZEOF_VOID_P == 4

TESTCASE (sysenter_vfork_child_should_start_unfollowed)
{
  gpointer vsyscall;

  vsyscall = find_sysenter_vsyscall ();
  if (vsyscall == NULL)
  {
    g_print ("<skipping, vDSO does not use sysenter> ");
    return;
  }

  test_vfork_child (fixture, sysenter_vfork_issuer_code,
      sizeof (sysenter_vfork_issuer_code), vsyscall,
      SYSENTER_VFORK_ISSUER_CHILD_START, SYSENTER_VFORK_ISSUER_CHILD_END);
}

#endif

static void
test_vfork_child (TestStalkerFixture * fixture,
                  const guint8 * issuer_code,
                  gsize issuer_size,
                  gpointer vsyscall,
                  gsize child_start,
                  gsize child_end)
{
  const guint8 * code;
  VforkIssueFunc issue;
  guint corrupted_regs;
  int status;

  code = test_stalker_fixture_dup_code (fixture, issuer_code, issuer_size);
  issue = GUM_POINTER_TO_FUNCPTR (VforkIssueFunc, code);

  fixture->sink->mask = GUM_COMPILE;
  gum_stalker_follow_me (fixture->stalker, NULL,
      GUM_EVENT_SINK (fixture->sink));
  corrupted_regs = issue (vsyscall);
  g_assert_true (gum_stalker_is_following_me (fixture->stalker));
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpint (waitpid (-1, &status, 0), >, 0);
  g_assert_true (WIFEXITED (status));
  g_assert_cmpint (WEXITSTATUS (status), ==, CHILD_EXIT_STATUS);

  g_assert_cmpuint (corrupted_regs, ==, 0);

  assert_no_compile_events_in (fixture, code + child_start, code + child_end);

  g_assert_false (gum_stalker_is_following_me (fixture->stalker));
  g_assert_false (gum_stalker_garbage_collect (fixture->stalker));
}

TESTCASE (vfork_child_should_be_able_to_exit)
{
  test_vfork_from_c (fixture, TEST_VFORK_EXIT);
}

TESTCASE (vfork_child_should_be_able_to_exec)
{
  test_vfork_from_c (fixture, TEST_VFORK_EXEC);
}

static void
test_vfork_from_c (TestStalkerFixture * fixture,
                   TestVforkAction action)
{
  guint canary = 0x1234;
  gint status;
  const guint8 * exit_impl = GUM_FUNCPTR_TO_POINTER (_exit);
  const guint8 * execve_impl = GUM_FUNCPTR_TO_POINTER (execve);

  fixture->sink->mask = GUM_COMPILE;
  gum_stalker_follow_me (fixture->stalker, NULL,
      GUM_EVENT_SINK (fixture->sink));
  status = issue_vfork (action, &canary);
  g_assert_true (gum_stalker_is_following_me (fixture->stalker));
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_false (gum_stalker_is_following_me (fixture->stalker));
  g_assert_cmpuint (canary, ==, 0x1234);
  g_assert_true (WIFEXITED (status));
  g_assert_cmpint (WEXITSTATUS (status), ==, CHILD_EXIT_STATUS);
  assert_no_compile_events_in (fixture, exit_impl, exit_impl + 1);
  assert_no_compile_events_in (fixture, execve_impl, execve_impl + 1);
  g_assert_false (gum_stalker_garbage_collect (fixture->stalker));
}

STALKED_CODE static gint
issue_vfork (TestVforkAction action,
             guint * canary)
{
  pid_t pid;
  int status;

  pid = vfork ();
  if (pid == 0)
  {
    if (action == TEST_VFORK_EXEC)
    {
      char * argv[] = { "/nonexistent", NULL };

      execve (argv[0], argv, environ);
    }

    _exit (CHILD_EXIT_STATUS);
  }

  *canary ^= 0x5555;
  waitpid (pid, &status, 0);
  *canary ^= 0x5555;

  return status;
}

static void
assert_no_compile_events_in (TestStalkerFixture * fixture,
                             gconstpointer start,
                             gconstpointer end)
{
  GumMetalArray * events = fixture->sink->events;
  guint i;

  for (i = 0; i != events->length; i++)
  {
    const GumEvent * ev = gum_metal_array_element_at (events, i);
    const guint8 * block_start = ev->compile.start;

    g_assert_false (block_start >= (const guint8 *) start &&
        block_start < (const guint8 *) end);
  }
}

#if GLIB_SIZEOF_VOID_P == 4

TESTCASE (sysenter_should_pass_arguments_intact)
{
  gpointer vsyscall;
  VsyscallInvokeFunc invoke;
  const gchar message[] = "via sysenter";
  gchar received[sizeof (message)];
  gint fds[2];
  glong ret;

  vsyscall = find_sysenter_vsyscall ();
  if (vsyscall == NULL)
  {
    g_print ("<skipping, vDSO does not use sysenter> ");
    return;
  }

  invoke = GUM_POINTER_TO_FUNCPTR (VsyscallInvokeFunc,
      test_stalker_fixture_dup_code (fixture, vsyscall_invoker_code,
          sizeof (vsyscall_invoker_code)));
  g_assert_cmpint (pipe (fds), ==, 0);

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);
  ret = invoke (vsyscall, __NR_write, fds[1], GPOINTER_TO_SIZE (message),
      sizeof (message));
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpint (ret, ==, sizeof (message));
  g_assert_cmpint (read (fds[0], received, sizeof (received)), ==,
      sizeof (received));
  g_assert_cmpmem (received, sizeof (received), message, sizeof (message));

  close (fds[0]);
  close (fds[1]);
}

#endif

static gpointer
child_tls_init (ChildTls * tls)
{
#if GLIB_SIZEOF_VOID_P == 4
  guint16 selector;
#endif

  memset (tls, 0, sizeof (ChildTls));

#if GLIB_SIZEOF_VOID_P == 8
  return tls->area;
#else
  asm volatile ("movw %%gs, %0" : "=r" (selector));

  tls->desc.entry_number = selector >> 3;
  tls->desc.base_addr = GPOINTER_TO_SIZE (tls->area);
  tls->desc.limit = 0xfffff;
  tls->desc.seg_32bit = 1;
  tls->desc.limit_in_pages = 1;
  tls->desc.useable = 1;

  return &tls->desc;
#endif
}

static void
await_thread_exit (volatile gint * tid)
{
  gint cur;

  while ((cur = *tid) != 0)
    syscall (SYS_futex, tid, FUTEX_WAIT, cur, NULL);
}

static void
assert_child_exited_with_status (glong pid,
                                 gint expected_status)
{
  int status;

  g_assert_cmpint (waitpid (pid, &status, 0), ==, pid);
  g_assert_true (WIFEXITED (status));
  g_assert_cmpint (WEXITSTATUS (status), ==, expected_status);
}

static gboolean
clone3_is_supported (void)
{
  return syscall (__NR_clone3, NULL, 0) == -1 && errno != ENOSYS;
}

#if GLIB_SIZEOF_VOID_P == 4

static gpointer
find_sysenter_vsyscall (void)
{
  const guint8 * vsyscall = NULL;
  gchar * auxv;
  gsize auxv_size, offset;
  guint i;

  g_assert_true (g_file_get_contents ("/proc/self/auxv", &auxv, &auxv_size,
      NULL));
  for (offset = 0; offset + 8 <= auxv_size; offset += 8)
  {
    const guint32 * entry = (const guint32 *) (auxv + offset);

    if (entry[0] == AT_SYSINFO)
      vsyscall = GSIZE_TO_POINTER (entry[1]);
  }
  g_free (auxv);

  if (vsyscall == NULL)
    return NULL;

  for (i = 0; i != 32; i++)
  {
    if (vsyscall[i] == 0x0f && vsyscall[i + 1] == 0x34)
      return (gpointer) vsyscall;
    if (vsyscall[i] == 0xc3)
      break;
  }

  return NULL;
}

#endif

#endif

#ifdef HAVE_LINUX

#define NATIVE_RETURN_ALTERNATIONS 50

typedef glong (* NativeReturnFunc) (gpointer a, gpointer b, gsize n);
typedef struct _NativeReturnCode NativeReturnCode;
typedef struct _NativeReturnThread NativeReturnThread;

struct _NativeReturnCode
{
  guint8 * code;
  gsize size;
  NativeReturnFunc callers[2];
};

struct _NativeReturnThread
{
  GumStalker * stalker;
  NativeReturnFunc func;
  gpointer a;
  gpointer b;
  gsize n;

  GThread * thread;
  volatile GumThreadId thread_id;
  glong result;
};

#if GLIB_SIZEOF_VOID_P == 4
static void test_sysenter_returns_of_two_threads (
    TestStalkerFixture * fixture);
#endif
static gpointer find_plt_mutex_lock (TestStalkerFixture * fixture,
    GumAddress * got);
static void native_return_code_init (NativeReturnCode * self,
    gpointer target, GumAddress got);
static void native_return_code_clear (NativeReturnCode * self);
static gconstpointer put_native_return_stub (GumX86Writer * cw,
    gpointer target, GumAddress got);
static NativeReturnFunc put_native_return_caller (GumX86Writer * cw,
    gconstpointer stub, guint marker);
static void native_return_thread_start (NativeReturnThread * self,
    GumStalker * stalker, NativeReturnFunc func, gpointer a, gpointer b,
    gsize n);
static void native_return_thread_join (NativeReturnThread * self);
static gpointer run_native_return_thread (gpointer data);
static void await_thread_in_syscall (GumThreadId thread_id, glong nr);

static const gchar * plt_mutex_lock_names[] = { "pthread_mutex_lock" };

TESTCASE (plt_tail_calls_should_return_to_own_callers)
{
  NativeReturnCode code;
  pthread_mutex_t first_lock = PTHREAD_MUTEX_INITIALIZER;
  pthread_mutex_t second_lock = PTHREAD_MUTEX_INITIALIZER;
  NativeReturnThread first, second;
  gpointer entry;
  GumAddress got;

  entry = find_plt_mutex_lock (fixture, &got);
  native_return_code_init (&code, entry, got);
  pthread_mutex_lock (&first_lock);
  pthread_mutex_lock (&second_lock);

  native_return_thread_start (&first, fixture->stalker, code.callers[0],
      &first_lock, NULL, 0);
  await_thread_in_syscall (first.thread_id, __NR_futex);

  native_return_thread_start (&second, fixture->stalker, code.callers[1],
      &second_lock, NULL, 0);
  await_thread_in_syscall (second.thread_id, __NR_futex);

  pthread_mutex_unlock (&first_lock);
  native_return_thread_join (&first);

  pthread_mutex_unlock (&second_lock);
  native_return_thread_join (&second);

  g_assert_cmpint (first.result, ==, 1000);
  g_assert_cmpint (second.result, ==, 2000);

  native_return_code_clear (&code);
}

#if GLIB_SIZEOF_VOID_P == 4

TESTCASE (sysenter_should_return_to_own_callers)
{
  gpointer vsyscall;

  vsyscall = find_sysenter_vsyscall ();
  if (vsyscall == NULL)
  {
    g_print ("<skipping, vDSO does not use sysenter> ");
    return;
  }

  test_sysenter_returns_of_two_threads (fixture);
}

TESTCASE (plt_tail_calls_and_sysenter_should_alternate)
{
  gpointer vsyscall, entry;
  GumAddress got;
  NativeReturnCode plt_code, sysenter_code;
  pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
  gint fds[2];
  gchar buf[1];
  guint i;
  glong via_plt[NATIVE_RETURN_ALTERNATIONS];
  glong via_sysenter[NATIVE_RETURN_ALTERNATIONS];

  vsyscall = find_sysenter_vsyscall ();
  if (vsyscall == NULL)
  {
    g_print ("<skipping, vDSO does not use sysenter> ");
    return;
  }

  entry = find_plt_mutex_lock (fixture, &got);
  native_return_code_init (&plt_code, entry, got);
  native_return_code_init (&sysenter_code, NULL, 0);
  g_assert_cmpint (pipe (fds), ==, 0);

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);
  for (i = 0; i != NATIVE_RETURN_ALTERNATIONS; i++)
  {
    g_assert_cmpint (write (fds[1], "a", 1), ==, 1);
    via_plt[i] = plt_code.callers[0] (&lock, NULL, 0);
    pthread_mutex_unlock (&lock);
    via_sysenter[i] = sysenter_code.callers[1] (GSIZE_TO_POINTER (fds[0]),
        buf, 1);
  }
  gum_stalker_unfollow_me (fixture->stalker);

  for (i = 0; i != NATIVE_RETURN_ALTERNATIONS; i++)
  {
    g_assert_cmpint (via_plt[i], ==, 1000);
    g_assert_cmpint (via_sysenter[i], ==, 2001);
  }

  close (fds[0]);
  close (fds[1]);
  native_return_code_clear (&sysenter_code);
  native_return_code_clear (&plt_code);
}

#endif

#if GLIB_SIZEOF_VOID_P == 4

static void
test_sysenter_returns_of_two_threads (TestStalkerFixture * fixture)
{
  NativeReturnCode code;
  gint first_fds[2], second_fds[2];
  gchar first_buf[1], second_buf[1];
  NativeReturnThread first, second;

  native_return_code_init (&code, NULL, 0);
  g_assert_cmpint (pipe (first_fds), ==, 0);
  g_assert_cmpint (pipe (second_fds), ==, 0);

  native_return_thread_start (&first, fixture->stalker, code.callers[0],
      GSIZE_TO_POINTER (first_fds[0]), first_buf, 1);
  await_thread_in_syscall (first.thread_id, __NR_read);

  native_return_thread_start (&second, fixture->stalker, code.callers[1],
      GSIZE_TO_POINTER (second_fds[0]), second_buf, 1);
  await_thread_in_syscall (second.thread_id, __NR_read);

  g_assert_cmpint (write (first_fds[1], "x", 1), ==, 1);
  native_return_thread_join (&first);

  g_assert_cmpint (write (second_fds[1], "y", 1), ==, 1);
  native_return_thread_join (&second);

  g_assert_cmpint (first.result, ==, 1001);
  g_assert_cmpint (second.result, ==, 2001);

  close (second_fds[0]);
  close (second_fds[1]);
  close (first_fds[0]);
  close (first_fds[1]);
  native_return_code_clear (&code);
}

#endif

static gpointer
find_plt_mutex_lock (TestStalkerFixture * fixture,
                     GumAddress * got)
{
  gpointer entry;
  gboolean slots_present;
  GumMemoryRange excluded;

  entry = find_plt_entry (plt_mutex_lock_names,
      G_N_ELEMENTS (plt_mutex_lock_names), got, &slots_present);
  g_assert_nonnull (entry);

  excluded.base_address = GUM_ADDRESS (entry);
  excluded.size = 16;
  gum_stalker_exclude (fixture->stalker, &excluded);

  return entry;
}

static void
native_return_code_init (NativeReturnCode * self,
                         gpointer target,
                         GumAddress got)
{
  GumAddressSpec spec;
  GumX86Writer cw;
  gconstpointer stub;
  guint i;

  self->size = gum_query_page_size ();
  spec.near_address = GUM_FUNCPTR_TO_POINTER (native_return_code_init);
  spec.max_distance = G_MAXINT32 / 2;
  self->code = gum_memory_allocate_near (&spec, self->size, self->size,
      GUM_PAGE_RW);

  gum_x86_writer_init (&cw, self->code);

  stub = NULL;
  for (i = 0; i != G_N_ELEMENTS (self->callers); i++)
  {
    if (stub == NULL || target == NULL)
      stub = put_native_return_stub (&cw, target, got);
    self->callers[i] = put_native_return_caller (&cw, stub, (i + 1) * 1000);
  }

  gum_x86_writer_flush (&cw);
  gum_x86_writer_clear (&cw);

  gum_memory_mark_code (self->code, self->size);
}

static void
native_return_code_clear (NativeReturnCode * self)
{
  gum_memory_free (self->code, self->size);
}

static gconstpointer
put_native_return_stub (GumX86Writer * cw,
                        gpointer target,
                        GumAddress got)
{
  gconstpointer stub = gum_x86_writer_cur (cw);

#if GLIB_SIZEOF_VOID_P == 4
  if (target == NULL)
  {
    gum_x86_writer_put_push_reg (cw, GUM_X86_EBX);
    gum_x86_writer_put_mov_reg_u32 (cw, GUM_X86_EAX, __NR_read);
    gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_EBX, GUM_X86_ESP,
        8);
    gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_ECX, GUM_X86_ESP,
        12);
    gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_EDX, GUM_X86_ESP,
        16);
    gum_x86_writer_put_call_address (cw,
        GUM_ADDRESS (find_sysenter_vsyscall ()));
    gum_x86_writer_put_pop_reg (cw, GUM_X86_EBX);
    gum_x86_writer_put_ret (cw);

    return stub;
  }

  if (got != 0)
    gum_x86_writer_put_mov_reg_address (cw, GUM_X86_EBX, got);
#endif

  gum_x86_writer_put_jmp_address (cw, GUM_ADDRESS (target));

  return stub;
}

static NativeReturnFunc
put_native_return_caller (GumX86Writer * cw,
                          gconstpointer stub,
                          guint marker)
{
  NativeReturnFunc func;
#if GLIB_SIZEOF_VOID_P == 4
  guint i;
#endif

  func = GUM_POINTER_TO_FUNCPTR (NativeReturnFunc, gum_x86_writer_cur (cw));

#if GLIB_SIZEOF_VOID_P == 8
  gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_RSP, GUM_X86_RSP, -8);
  gum_x86_writer_put_call_address (cw, GUM_ADDRESS (stub));
  gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_RSP, GUM_X86_RSP, 8);
#else
  gum_x86_writer_put_push_reg (cw, GUM_X86_EBX);
  for (i = 0; i != 3; i++)
  {
    gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_EAX, GUM_X86_ESP,
        16);
    gum_x86_writer_put_push_reg (cw, GUM_X86_EAX);
  }
  gum_x86_writer_put_call_address (cw, GUM_ADDRESS (stub));
  gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_ESP, GUM_X86_ESP, 12);
  gum_x86_writer_put_pop_reg (cw, GUM_X86_EBX);
#endif
  gum_x86_writer_put_add_reg_imm (cw, GUM_X86_EAX, marker);
  gum_x86_writer_put_ret (cw);

  return func;
}

static void
native_return_thread_start (NativeReturnThread * self,
                            GumStalker * stalker,
                            NativeReturnFunc func,
                            gpointer a,
                            gpointer b,
                            gsize n)
{
  self->stalker = stalker;
  self->func = func;
  self->a = a;
  self->b = b;
  self->n = n;

  self->thread_id = 0;
  self->result = -1;
  self->thread = g_thread_new ("stalker-test-native", run_native_return_thread,
      self);
  while (self->thread_id == 0)
    g_thread_yield ();
}

static void
native_return_thread_join (NativeReturnThread * self)
{
  g_thread_join (self->thread);
}

static gpointer
run_native_return_thread (gpointer data)
{
  NativeReturnThread * self = data;

  gum_stalker_follow_me (self->stalker, NULL, NULL);
  self->thread_id = gum_process_get_current_thread_id ();
  self->result = self->func (self->a, self->b, self->n);
  gum_stalker_unfollow_me (self->stalker);

  return NULL;
}

static void
await_thread_in_syscall (GumThreadId thread_id,
                         glong nr)
{
  gchar * path;
  gint64 deadline;
  gboolean in_syscall = FALSE;

  path = g_strdup_printf ("/proc/self/task/%" G_GSIZE_FORMAT "/syscall",
      (gsize) thread_id);

  deadline = g_get_monotonic_time () + (5 * G_USEC_PER_SEC);
  while (!in_syscall && g_get_monotonic_time () < deadline)
  {
    gchar * contents;

    if (g_file_get_contents (path, &contents, NULL, NULL))
    {
      in_syscall = g_ascii_isdigit (contents[0]) &&
          g_ascii_strtoll (contents, NULL, 10) == nr;
      g_free (contents);
    }

    if (!in_syscall)
      g_usleep (1000);
  }
  g_assert_true (in_syscall);

  g_free (path);
}

#endif

#define SHARING_WORKLOAD_ITERATIONS 1000
#define ACTIVATION_WINDOW_COUNT 10000
#define SHARING_CHURN_THREAD_COUNT 6
#define SHARING_CHURN_ROUNDS 120
#define SPINNER_LEAF_COUNT 64
#define SPINNER_ROUNDS 200
#define SPINNER_IC_TARGET_COUNT 8
#define SPINNER_BODY_LENGTH 64
#define SPINNER_DEADLINE_SECONDS 60
#define SUMMON_DEADLINE_SECONDS 30

typedef guint (* SharingWorkloadFunc) (guint n);
typedef guint (* ActivationLoopFunc) (guint n);
typedef guint (* SpinnerFunc) (guint n);
typedef void (* SummonSpinFunc) (gpointer spinner);
typedef enum _SummonParkCall SummonParkCall;
typedef guint (* ParkedFunc) (gpointer parking);

typedef struct _UserDataSession UserDataSession;
typedef struct _SharingThread SharingThread;
typedef struct _SharingLoop SharingLoop;
typedef struct _VersioningState VersioningState;
typedef struct _VersionedCallout VersionedCallout;
typedef struct _SpinnerCode SpinnerCode;
typedef struct _SpinnerThread SpinnerThread;
typedef struct _ActivationState ActivationState;
typedef struct _SummonCode SummonCode;
typedef struct _SummonSpinner SummonSpinner;
typedef struct _ParkedCode ParkedCode;
typedef struct _ParkedRun ParkedRun;
typedef struct _Parking Parking;
typedef struct _ResumeCode ResumeCode;
typedef struct _ResumeRun ResumeRun;
typedef void (* ResumeFunc) (void);

struct _UserDataSession
{
  gconstpointer target;
  guint n_transforms;
  guint n_target_transforms;
  guint64 n_reg_hits;
  guint64 n_callouts;
  guint n_releases;
};

struct _SharingThread
{
  GumStalker * stalker;
  GumStalkerTransformer * transformer;
  GumFakeEventSink * sink;
  SharingWorkloadFunc workload;
  SharingWorkloadFunc late_workload;

  GThread * thread;
  GumThreadId thread_id;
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
  volatile guint seen_version;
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

struct _SpinnerCode
{
  guint8 * code;
  gsize size;
  SpinnerFunc run_calls;
  SpinnerFunc run_indirect_calls;
  guint8 * leaves[SPINNER_LEAF_COUNT];
  gpointer ic_targets[SPINNER_IC_TARGET_COUNT];
};

struct _SpinnerThread
{
  GumStalker * stalker;
  GumStalkerTransformer * transformer;
  SpinnerFunc func;
  guint expected;

  GThread * thread;
  volatile gboolean started;
  volatile gboolean stop;
  volatile guint iterations;
  volatile guint mismatches;
};

struct _ActivationState
{
  GumMemoryRange excluded;
  volatile guint n_excluded_transforms;
};

enum _SummonParkCall
{
  SUMMON_PARK_CALL_DIRECT,
  SUMMON_PARK_CALL_INDIRECT,
};

struct _SummonCode
{
  guint8 * code;
  gsize size;
  SummonSpinFunc spin;
  gconstpointer leaf;
  SummonSpinFunc indirect_spin;
  gconstpointer indirect_leaf;
  SummonSpinFunc hot_spin;
  gconstpointer hot_leaf;
  SummonSpinFunc read_spin;
  gconstpointer read_leaf;
  gconstpointer park;
  volatile guint n_park_transforms;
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

struct _ResumeCode
{
  gpointer code;
  gsize size;
  GumMemoryRange excluded;
  GumMemoryRange deactivate;
  ResumeFunc call_twice;
  ResumeFunc recurse;
  ResumeFunc jump_back;

  volatile gint depth;
  volatile gint completed;
  gpointer jump_buffer[2];
};

struct _ResumeRun
{
  GumStalker * stalker;
  ResumeFunc func;
};

static void test_store_sharing (TestStalkerFixture * fixture,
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
static guint sharing_workload (guint n);
static guint sharing_workload_leaf (guint x);
static guint sharing_workload_mix (guint x);
static guint sharing_workload_bump (guint x);
static void count_and_keep (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void user_data_session_init (UserDataSession * self);
static GumStalkerTransformer * make_user_data_transformer (
    UserDataSession * session, GumStalkerUserDataUse user_data_use);
static void add_user_data_probes (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void put_user_data_reg_hit (GumStalkerIterator * iterator,
    GumX86Writer * cw);
static void count_user_data_callout (GumCpuContext * cpu_context,
    gpointer user_data);
static void count_user_data_session_release (gpointer data);
static guint user_data_workload (guint n);
static guint user_data_target (guint x);
static void test_spinner (TestStalkerFixture * fixture, gboolean indirect);
static GumStalkerTransformer * make_shifting_transformer (
    volatile guint * generation);
static void shift_by_generation (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void spinner_code_init (SpinnerCode * self);
static void spinner_code_clear (SpinnerCode * self);
static void spinner_thread_start (SpinnerThread * self, GumStalker * stalker,
    GumStalkerTransformer * transformer, SpinnerFunc func, guint expected);
static void spinner_thread_stop (SpinnerThread * self);
static gboolean spinner_thread_await_iterations (SpinnerThread * self,
    guint target, gint64 deadline);
static gpointer run_spinner_thread (gpointer data);
static void count_excluded_transforms (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static guint count_execs_at (GumFakeEventSink * sink, gconstpointer location);
static gsize measure_current_code_size (GumStalker * stalker);
static gboolean add_range_size (const GumRangeDetails * details,
    gpointer user_data);
static void summon_code_init (SummonCode * self, GumStalker * stalker);
static void summon_code_clear (SummonCode * self);
static gpointer write_excluded_trampoline (gpointer page, gpointer target,
    GumStalker * stalker);
static void put_load_first_argument_after_push (GumX86Writer * cw,
    GumX86Reg reg);
static void put_counter_increment (GumX86Writer * cw, guint offset);
static GumStalkerTransformer * make_stalked_counting_transformer (
    SummonCode * code);
static void count_stalked_iterations (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void test_unfollow_me_with_calls_pending (TestStalkerFixture * fixture,
    SummonParkCall park_call);
static void test_excluded_call_return_after_escaped_summons (
    TestStalkerFixture * fixture, SummonParkCall park_call);
static SummonSpinFunc summon_code_get_spin (SummonCode * self,
    SummonParkCall park_call);
static void summon_spinner_start (SummonSpinner * self, GumStalker * stalker,
    GumStalkerTransformer * transformer, SummonSpinFunc spin,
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
#ifndef HAVE_WINDOWS
static void summon_reader_escape (SummonSpinner * relinker,
    SummonSpinner * reader, GumStalker * stalker,
    GumStalkerTransformer * transformer, SummonCode * code,
    gpointer zero_source, gpointer pipe_source);
static void summon_reader_start (SummonSpinner * self, GumStalker * stalker,
    GumStalkerTransformer * transformer, SummonCode * code, gpointer source);
#endif
static void parked_code_init (ParkedCode * self, GumStalker * stalker);
static void parked_code_clear (ParkedCode * self);
static GumStalkerTransformer * make_versioned_park_transformer (
    ParkedCode * code, volatile guint * version);
static void mark_park_call (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static gpointer run_parked_func (gpointer data);
static void park_until_released (Parking * parking);
static guint run_activation_window (GumStalker * stalker,
    ActivationLoopFunc loop, guint n);
static gsize run_detaching_activation_windows (GumStalker * stalker, guint n);
static void run_detaching_activation_window (GumStalker * stalker);
static guint run_activation_epilogues (guint n);
static guint activation_caller (guint x);
static guint activation_indirect_caller (guint x);
static guint activation_target (guint x);
static guint activation_epilogue (guint x);
static guint activation_excluded (guint x);
static void resume_code_init (ResumeCode * self, GumStalker * stalker);
static void resume_code_free (ResumeCode * self);
static void put_excluded_activation_prologue (GumX86Writer * cw,
    GumStalker * stalker, GumAddress target);
static void put_counter_increment_at (GumX86Writer * cw,
    volatile gint * counter);
static void run_followed_without_unfollow (GumStalker * stalker,
    ResumeFunc func);
static gpointer run_followed_resume_func (gpointer data);

static GPrivate sharing_loop_key;
static guint (* volatile activation_indirect_callee) (guint x) =
    activation_excluded;

TESTCASE (shared_store_should_serve_blocks_compiled_by_other_thread)
{
  if (skip_if_stores_are_private ())
    return;

  test_store_sharing (fixture, NULL, GUM_COMPILE, NULL, GUM_COMPILE, TRUE);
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
  leaf.base_address = GUM_ADDRESS (
      GUM_FUNCPTR_TO_POINTER (sharing_workload_leaf));
  leaf.size = 1;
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
      GUM_COMPILE, sharing_workload, NULL);
  sdc_await_run_confirmation (&creator.channel);

  sharing_thread_start (&sharer, fixture->stalker, sharer_transformer,
      GUM_COMPILE, user_data_workload, NULL);
  sdc_await_run_confirmation (&sharer.channel);

  g_assert_cmpuint (creator.result, ==,
      sharing_workload (SHARING_WORKLOAD_ITERATIONS));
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
      GUM_COMPILE, sharing_workload, NULL);
  sdc_await_run_confirmation (&creator.channel);

  sharing_thread_start (&sharer, fixture->stalker, sharer_transformer,
      GUM_COMPILE, sharing_workload, user_data_workload);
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
  g_assert_cmpuint (x.seen_version, ==, 1);
  g_assert_cmpuint (y.seen_version, ==, 1);

  gum_stalker_invalidate_for_thread (fixture->stalker, x.thread_id,
      state.target);

  deadline = g_get_monotonic_time () + (5 * G_USEC_PER_SEC);
  while ((x.seen_version != 2 || y.seen_version != 2) &&
      g_get_monotonic_time () < deadline)
  {
    g_usleep (1000);
  }
  g_assert_cmpuint (x.seen_version, ==, 2);
  g_assert_cmpuint (y.seen_version, ==, 2);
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

  target = GUM_FUNCPTR_TO_POINTER (sharing_target);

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

TESTCASE (sharers_should_run_link_fields_being_patched)
{
  if (skip_if_stores_are_private ())
    return;

  test_spinner (fixture, FALSE);
}

TESTCASE (sharers_should_run_inline_caches_being_filled)
{
  if (skip_if_stores_are_private ())
    return;

  test_spinner (fixture, TRUE);
}

TESTCASE (activation_should_complete_through_link_made_by_sharer)
{
  ActivationState state;
  GumStalkerTransformer * inner, * transformer;
  SharingThread linker;
  guint result;

  if (skip_if_stores_are_private ())
    return;

  state.excluded.base_address =
      GUM_ADDRESS (GUM_FUNCPTR_TO_POINTER (activation_excluded));
  state.excluded.size = 1;
  state.n_excluded_transforms = 0;
  gum_stalker_exclude (fixture->stalker, &state.excluded);

  inner = gum_stalker_transformer_make_from_callback (
      count_excluded_transforms, &state, NULL);
  transformer = gum_stalker_transformer_make_cacheable (inner, "activation",
      NULL, 0, GUM_STALKER_USER_DATA_EMBEDDED, NULL, NULL, NULL);
  g_object_unref (inner);

  sharing_thread_start (&linker, fixture->stalker, transformer, GUM_NOTHING,
      activation_caller, NULL);
  sdc_await_run_confirmation (&linker.channel);

  gum_stalker_follow_me (fixture->stalker, transformer, NULL);
  gum_stalker_deactivate (fixture->stalker);
  gum_stalker_activate (fixture->stalker,
      GUM_FUNCPTR_TO_POINTER (activation_target));
  result = activation_caller (1);
  result = activation_epilogue (result);
  gum_stalker_unfollow_me (fixture->stalker);

  sharing_thread_finish (&linker);

  g_assert_cmpuint (linker.result, ==,
      activation_caller (SHARING_WORKLOAD_ITERATIONS));
  g_assert_cmpuint (result, ==, activation_epilogue (activation_caller (1)));
  g_assert_cmpuint (state.n_excluded_transforms, ==, 0);

  g_object_unref (transformer);
}

TESTCASE (excluded_indirect_call_should_stay_excluded_after_activation)
{
  gconstpointer excluded_start = GUM_FUNCPTR_TO_POINTER (activation_excluded);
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
  GumX86Writer cw;
  gconstpointer loop = "loop";
  GumMemoryRange excluded;
  ActivationLoopFunc window_loop;
  guint few_visits, many_visits;

  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);

  gum_x86_writer_init (&cw, code);
  gum_x86_writer_put_push_reg (&cw, GUM_X86_XBX);
  put_load_first_argument_after_push (&cw, GUM_X86_XBX);
  gum_x86_writer_put_label (&cw, loop);
  gum_x86_writer_put_dec_reg (&cw, GUM_X86_EBX);
  gum_x86_writer_put_jcc_near_label (&cw, X86_INS_JNE, loop, GUM_NO_HINT);
  gum_x86_writer_put_mov_reg_reg (&cw, GUM_X86_EAX, GUM_X86_EBX);
  gum_x86_writer_put_pop_reg (&cw, GUM_X86_XBX);
  gum_x86_writer_put_ret (&cw);
  gum_x86_writer_flush (&cw);
  gum_x86_writer_clear (&cw);
  gum_memory_mark_code (code, page_size);

  window_loop = GUM_POINTER_TO_FUNCPTR (ActivationLoopFunc, code);

  excluded.base_address = GUM_ADDRESS (code);
  excluded.size = page_size;
  gum_stalker_exclude (fixture->stalker, &excluded);
  gum_stalker_set_trust_threshold (fixture->stalker, 0);

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);
  run_activation_window (fixture->stalker, window_loop, 3);
  few_visits = run_activation_window (fixture->stalker, window_loop, 3);
  many_visits = run_activation_window (fixture->stalker, window_loop, 1000);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (many_visits, ==, few_visits);

  gum_memory_free (code, page_size);
}

TESTCASE (activation_windows_should_compile_detached_blocks_once)
{
  const guint window_counts[] = { 2, 2, ACTIVATION_WINDOW_COUNT };
  gsize code_sizes[G_N_ELEMENTS (window_counts)];
  GumMemoryRange excluded;
  guint i;

  excluded.base_address =
      GUM_ADDRESS (GUM_FUNCPTR_TO_POINTER (activation_excluded));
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
  gconstpointer excluded_start = GUM_FUNCPTR_TO_POINTER (activation_excluded);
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
  gconstpointer excluded_start = GUM_FUNCPTR_TO_POINTER (activation_excluded);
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
  gconstpointer excluded_start = GUM_FUNCPTR_TO_POINTER (activation_excluded);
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

TESTCASE (excluded_calls_should_resume_at_own_sites_after_activation)
{
  ResumeCode code;

  resume_code_init (&code, fixture->stalker);
  gum_stalker_set_trust_threshold (fixture->stalker, 0);

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);
  code.call_twice ();
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpint (code.completed, ==, 2);

  resume_code_free (&code);
}

TESTCASE (excluded_calls_should_resume_at_own_sites_when_recursing)
{
  ResumeCode code;

  resume_code_init (&code, fixture->stalker);
  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  code.depth = 4;

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);
  code.recurse ();
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpint (code.completed, ==, 4);
  g_assert_cmpint (code.depth, ==, 0);

  resume_code_free (&code);
}

TESTCASE (excluded_call_should_resume_at_own_site_after_longjmp)
{
  ResumeCode code;

  resume_code_init (&code, fixture->stalker);
  gum_stalker_set_trust_threshold (fixture->stalker, 0);

  run_followed_without_unfollow (fixture->stalker, code.jump_back);

  g_assert_cmpint (code.completed, ==, 1);

  resume_code_free (&code);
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

  summon_spinner_start (&a, fixture->stalker, transformer, code.spin, FALSE);
  summon_spinner_start (&b, fixture->stalker, transformer, code.spin, FALSE);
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
  test_util_await_thread_parked (reader.thread_id);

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
  test_unfollow_me_with_calls_pending (fixture, SUMMON_PARK_CALL_DIRECT);
}

TESTCASE (unfollow_me_with_indirect_calls_pending_should_take_effect)
{
  test_unfollow_me_with_calls_pending (fixture, SUMMON_PARK_CALL_INDIRECT);
}

static void
test_unfollow_me_with_calls_pending (TestStalkerFixture * fixture,
                                     SummonParkCall park_call)
{
  SummonCode code;
  GumStalkerTransformer * transformer;
  SummonSpinner spinner;

  if (skip_if_stores_are_private ())
    return;

  summon_code_init (&code, fixture->stalker);
  transformer = make_stalked_counting_transformer (&code);

  summon_spinner_start (&spinner, fixture->stalker, transformer,
      summon_code_get_spin (&code, park_call), FALSE);
  summon_spinner_await_progress (&spinner);

  g_atomic_int_set (&spinner.unfollow_me_requested, TRUE);
  g_assert_true (summon_spinner_await_departure (&spinner, NULL));

  summon_spinner_finish (&spinner);
  g_assert_false (spinner.followed_at_end);
  g_assert_cmpuint (code.n_park_transforms, ==, 0);

  g_object_unref (transformer);
  summon_code_clear (&code);
}

TESTCASE (excluded_call_return_should_unfollow_thread_that_escaped_summons)
{
  test_excluded_call_return_after_escaped_summons (fixture,
      SUMMON_PARK_CALL_DIRECT);
}

TESTCASE (
    excluded_indirect_call_return_should_unfollow_thread_that_escaped_summons)
{
  test_excluded_call_return_after_escaped_summons (fixture,
      SUMMON_PARK_CALL_INDIRECT);
}

static void
test_excluded_call_return_after_escaped_summons (TestStalkerFixture * fixture,
                                                 SummonParkCall park_call)
{
  SummonCode code;
  GumStalkerTransformer * transformer;
  SummonSpinner relinker, escaper;

  if (skip_if_stores_are_private ())
    return;

  gum_stalker_set_trust_threshold (fixture->stalker, 0);

  summon_code_init (&code, fixture->stalker);
  transformer = make_stalked_counting_transformer (&code);

  summon_spinner_start (&relinker, fixture->stalker, transformer, code.spin,
      FALSE);
  summon_spinner_await_progress (&relinker);
  summon_spinner_start (&escaper, fixture->stalker, transformer,
      summon_code_get_spin (&code, park_call), TRUE);

  gum_stalker_unfollow (fixture->stalker, escaper.thread_id);
  summon_spinner_await_progress (&relinker);

  g_atomic_int_set (&escaper.released, TRUE);
  g_assert_true (summon_spinner_await_departure (&escaper, NULL));
  g_assert_true (summon_spinner_is_stalked (&relinker));

  summon_spinner_finish (&escaper);
  summon_spinner_finish (&relinker);
  g_assert_false (escaper.followed_at_end);
  g_assert_true (relinker.followed_at_end);
  g_assert_cmpuint (code.n_park_transforms, ==, 0);

  g_object_unref (transformer);
  summon_code_clear (&code);
}

#ifdef HAVE_LINUX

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

#elif !defined (HAVE_WINDOWS)

TESTCASE (garbage_collect_should_unfollow_thread_that_escaped_summons)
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
  summon_spinner_await_progress (&reader);
  g_assert_true (summon_spinner_is_stalked (&reader));

  g_assert_true (summon_spinner_await_departure (&reader, fixture->stalker));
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

gboolean
skip_if_stores_are_private (void)
{
  if (_gum_stalker_generated_code_is_thread_agnostic ())
    return FALSE;

  g_test_skip ("Code stores are private: no ExecCtx slot readable by "
      "generated code");

  return TRUE;
}

static void
test_store_sharing (TestStalkerFixture * fixture,
                    GumStalkerTransformer * transformer_a,
                    GumEventType mask_a,
                    GumStalkerTransformer * transformer_b,
                    GumEventType mask_b,
                    gboolean expect_shared)
{
  guint expected_result;
  SharingThread a, b;

  expected_result = sharing_workload (SHARING_WORKLOAD_ITERATIONS);

  sharing_thread_start (&a, fixture->stalker, transformer_a, mask_a,
      sharing_workload, NULL);
  sdc_await_run_confirmation (&a.channel);

  sharing_thread_start (&b, fixture->stalker, transformer_b, mask_b,
      sharing_workload, NULL);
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
  self->thread_id = 0;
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

  self->thread_id = gum_process_get_current_thread_id ();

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
  self->thread = g_thread_new ("stalker-test-sharer", run_sharing_loop, self);
  while (self->thread_id == 0)
    g_thread_yield ();

  gum_stalker_follow (stalker, self->thread_id, transformer,
      GUM_EVENT_SINK (self->sink));
  sharing_loop_await_progress (self);
  g_assert_true (self->followed);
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

  g_private_set (&sharing_loop_key, self);
  self->thread_id = gum_process_get_current_thread_id ();

  while (!self->stop)
  {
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

  state->target = GUM_FUNCPTR_TO_POINTER (sharing_target);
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
  SharingLoop * loop = g_private_get (&sharing_loop_key);

  loop->seen_version = callout->version;
}

static void
count_versioned_callout_release (gpointer data)
{
  VersionedCallout * callout = data;

  callout->state->n_destroyed++;
}

STALKED_CODE static guint
sharing_workload (guint n)
{
  volatile guint acc = 0;
  guint i;

  for (i = 0; i != n; i++)
  {
    acc = sharing_workload_leaf (acc + i);
    acc = sharing_workload_mix (acc);
    acc = sharing_workload_bump (acc);
  }

  return acc;
}

STALKED_CODE static guint
sharing_workload_leaf (guint x)
{
  return (x * 3) + 1;
}

STALKED_CODE static guint
sharing_workload_mix (guint x)
{
  return x ^ 0x5a5a;
}

STALKED_CODE static guint
sharing_workload_bump (guint x)
{
  return x + 7;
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

static void
user_data_session_init (UserDataSession * self)
{
  self->target = GUM_FUNCPTR_TO_POINTER (user_data_target);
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

      put_user_data_reg_hit (iterator, output->writer.x86);
      gum_stalker_iterator_put_callout (iterator, count_user_data_callout,
          session, NULL);
    }

    gum_stalker_iterator_keep (iterator);
    is_first = FALSE;
  }
}

static void
put_user_data_reg_hit (GumStalkerIterator * iterator,
                       GumX86Writer * cw)
{
  GumX86Reg reg;

  reg = gum_x86_reg_from_capstone (
      gum_stalker_iterator_get_user_data_reg (iterator));

  gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_XSP, GUM_X86_XSP,
      -GUM_RED_ZONE_SIZE);
  gum_x86_writer_put_pushfx (cw);
  gum_x86_writer_put_push_reg (cw, GUM_X86_XAX);
  gum_x86_writer_put_mov_reg_reg (cw, GUM_X86_XAX, reg);
  gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_XAX, GUM_X86_XAX,
      G_STRUCT_OFFSET (UserDataSession, n_reg_hits));
  gum_x86_writer_put_inc_reg_ptr (cw, GUM_X86_PTR_DWORD, GUM_X86_XAX);
  gum_x86_writer_put_pop_reg (cw, GUM_X86_XAX);
  gum_x86_writer_put_popfx (cw);
  gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_XSP, GUM_X86_XSP,
      GUM_RED_ZONE_SIZE);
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

static void
test_spinner (TestStalkerFixture * fixture,
              gboolean indirect)
{
  SpinnerCode code;
  volatile guint generation = 0;
  GumStalkerTransformer * transformer;
  SpinnerFunc func;
  guint expected, round, rounds_covered, i;
  gint64 deadline;
  SpinnerThread spinner;

  spinner_code_init (&code);
  func = indirect ? code.run_indirect_calls : code.run_calls;
  expected = func (1);
  transformer = make_shifting_transformer (&generation);

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  spinner_thread_start (&spinner, fixture->stalker, transformer, func,
      expected);

  gum_stalker_follow_me (fixture->stalker, transformer, NULL);
  rounds_covered = 0;
  deadline = g_get_monotonic_time () +
      (SPINNER_DEADLINE_SECONDS * G_USEC_PER_SEC);
  for (round = 0; round != SPINNER_ROUNDS; round++)
  {
    g_assert_cmpuint (func (1), ==, expected);

    if (indirect)
    {
      gum_stalker_invalidate (fixture->stalker, code.run_indirect_calls);
    }
    else
    {
      for (i = 0; i != SPINNER_LEAF_COUNT; i++)
        gum_stalker_invalidate (fixture->stalker, code.leaves[i]);
    }

    if (spinner_thread_await_iterations (&spinner, spinner.iterations + 2,
        deadline))
    {
      rounds_covered++;
    }
  }
  gum_stalker_unfollow_me (fixture->stalker);

  spinner_thread_stop (&spinner);

  g_assert_cmpuint (rounds_covered, ==, SPINNER_ROUNDS);
  g_assert_cmpuint (spinner.mismatches, ==, 0);
  g_assert_cmpuint (generation, >, SPINNER_ROUNDS);

  g_object_unref (transformer);
  spinner_code_clear (&code);
}

static GumStalkerTransformer *
make_shifting_transformer (volatile guint * generation)
{
  GumStalkerTransformer * inner, * transformer;

  inner = gum_stalker_transformer_make_from_callback (shift_by_generation,
      (gpointer) generation, NULL);
  transformer = gum_stalker_transformer_make_cacheable (inner, "spinner", NULL,
      0, GUM_STALKER_USER_DATA_EMBEDDED, NULL, NULL, NULL);
  g_object_unref (inner);

  return transformer;
}

static void
shift_by_generation (GumStalkerIterator * iterator,
                     GumStalkerOutput * output,
                     gpointer user_data)
{
  volatile guint * generation = user_data;

  gum_x86_writer_put_nop_padding (output->writer.x86, ++(*generation) % 7);

  while (gum_stalker_iterator_next (iterator, NULL))
    gum_stalker_iterator_keep (iterator);
}

static void
spinner_code_init (SpinnerCode * self)
{
  GumAddressSpec spec;
  GumX86Writer cw;
  gpointer * table;
  guint i, j;

  self->size = gum_query_page_size () * 16;
  spec.near_address = GUM_FUNCPTR_TO_POINTER (spinner_code_init);
  spec.max_distance = G_MAXINT32 / 2;
  self->code = gum_memory_allocate_near (&spec, self->size,
      gum_query_page_size (), GUM_PAGE_RW);
  table = (gpointer *) self->code;

  gum_x86_writer_init (&cw, self->code + gum_query_page_size ());

  for (i = 0; i != SPINNER_LEAF_COUNT; i++)
  {
    self->leaves[i] = gum_x86_writer_cur (&cw);
    for (j = 0; j != SPINNER_BODY_LENGTH; j++)
      gum_x86_writer_put_add_reg_imm (&cw, GUM_X86_EAX, i + 1);
    gum_x86_writer_put_ret (&cw);
  }

  for (i = 0; i != SPINNER_IC_TARGET_COUNT; i++)
  {
    self->ic_targets[i] = gum_x86_writer_cur (&cw);
    gum_x86_writer_put_add_reg_imm (&cw, GUM_X86_EAX, (i + 1) * 100);
    gum_x86_writer_put_ret (&cw);
    table[i] = self->ic_targets[i];
  }

  self->run_calls = GUM_POINTER_TO_FUNCPTR (SpinnerFunc,
      gum_x86_writer_cur (&cw));
  gum_x86_writer_put_push_reg (&cw, GUM_X86_XBX);
  gum_x86_writer_put_xor_reg_reg (&cw, GUM_X86_EAX, GUM_X86_EAX);
  for (i = 0; i != SPINNER_LEAF_COUNT; i++)
    gum_x86_writer_put_call_address (&cw, GUM_ADDRESS (self->leaves[i]));
  gum_x86_writer_put_pop_reg (&cw, GUM_X86_XBX);
  gum_x86_writer_put_ret (&cw);

  self->run_indirect_calls = GUM_POINTER_TO_FUNCPTR (SpinnerFunc,
      gum_x86_writer_cur (&cw));
  gum_x86_writer_put_push_reg (&cw, GUM_X86_XBX);
  gum_x86_writer_put_push_reg (&cw, GUM_X86_XSI);
  gum_x86_writer_put_xor_reg_reg (&cw, GUM_X86_EAX, GUM_X86_EAX);
  gum_x86_writer_put_mov_reg_address (&cw, GUM_X86_XSI, GUM_ADDRESS (table));
  gum_x86_writer_put_xor_reg_reg (&cw, GUM_X86_EBX, GUM_X86_EBX);
  gum_x86_writer_put_label (&cw, "next");
  for (j = 0; j != SPINNER_BODY_LENGTH; j++)
    gum_x86_writer_put_add_reg_imm (&cw, GUM_X86_EAX, 1);
  gum_x86_writer_put_call_reg_offset_ptr (&cw, GUM_X86_XSI, 0);
  gum_x86_writer_put_lea_reg_reg_offset (&cw, GUM_X86_XSI, GUM_X86_XSI,
      sizeof (gpointer));
  gum_x86_writer_put_inc_reg (&cw, GUM_X86_EBX);
  gum_x86_writer_put_cmp_reg_i32 (&cw, GUM_X86_EBX, SPINNER_IC_TARGET_COUNT);
  gum_x86_writer_put_jcc_near_label (&cw, X86_INS_JNE, "next", GUM_NO_HINT);
  gum_x86_writer_put_pop_reg (&cw, GUM_X86_XSI);
  gum_x86_writer_put_pop_reg (&cw, GUM_X86_XBX);
  gum_x86_writer_put_ret (&cw);

  gum_x86_writer_flush (&cw);
  gum_x86_writer_clear (&cw);

  gum_memory_mark_code (self->code + gum_query_page_size (),
      self->size - gum_query_page_size ());
}

static void
spinner_code_clear (SpinnerCode * self)
{
  gum_memory_free (self->code, self->size);
}

static void
spinner_thread_start (SpinnerThread * self,
                      GumStalker * stalker,
                      GumStalkerTransformer * transformer,
                      SpinnerFunc func,
                      guint expected)
{
  self->stalker = stalker;
  self->transformer = transformer;
  self->func = func;
  self->expected = expected;

  self->started = FALSE;
  self->stop = FALSE;
  self->iterations = 0;
  self->mismatches = 0;
  self->thread = g_thread_new ("stalker-test-spinner", run_spinner_thread,
      self);
  while (!self->started)
    g_thread_yield ();
}

static void
spinner_thread_stop (SpinnerThread * self)
{
  self->stop = TRUE;
  g_thread_join (self->thread);
}

static gboolean
spinner_thread_await_iterations (SpinnerThread * self,
                                 guint target,
                                 gint64 deadline)
{
  while (self->iterations < target && g_get_monotonic_time () < deadline)
    g_thread_yield ();

  return self->iterations >= target;
}

static gpointer
run_spinner_thread (gpointer data)
{
  SpinnerThread * self = data;

  gum_stalker_follow_me (self->stalker, self->transformer, NULL);
  self->started = TRUE;
  while (!self->stop)
  {
    if (self->func (1) != self->expected)
      self->mismatches++;
    self->iterations++;
  }
  gum_stalker_unfollow_me (self->stalker);

  return NULL;
}

static void
count_excluded_transforms (GumStalkerIterator * iterator,
                           GumStalkerOutput * output,
                           gpointer user_data)
{
  ActivationState * state = user_data;
  const cs_insn * insn;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (insn->address == state->excluded.base_address)
    {
      state->n_excluded_transforms++;
    }

    gum_stalker_iterator_keep (iterator);
  }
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
measure_current_code_size (GumStalker * stalker)
{
  gsize size = 0;

  _gum_stalker_enumerate_code (stalker, gum_process_get_current_thread_id (),
      add_range_size, &size);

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

#ifndef HAVE_WINDOWS
static guint8 summon_read_buffer;
#endif

static void
summon_code_init (SummonCode * self,
                  GumStalker * stalker)
{
  gpointer park;
  GumX86Writer cw;
  gconstpointer loop = "loop";
  gconstpointer indirect_loop = "indirect_loop";
  gconstpointer hot_loop = "hot_loop";
  gconstpointer read_loop = "read_loop";

  self->size = 2 * gum_query_page_size ();
  self->code = gum_memory_allocate (NULL, self->size, self->size,
      GUM_PAGE_RW);

  park = write_excluded_trampoline (self->code + (self->size / 2),
      park_summon_spinner, stalker);
  self->park = park;
  self->n_park_transforms = 0;

  gum_x86_writer_init (&cw, self->code);

  self->leaf = gum_x86_writer_cur (&cw);
  put_counter_increment (&cw, G_STRUCT_OFFSET (SummonSpinner, iterations));
  gum_x86_writer_put_call_address_with_aligned_arguments (&cw, GUM_CALL_CAPI,
      GUM_ADDRESS (park), 1,
      GUM_ARG_REGISTER, GUM_X86_XBX);
  gum_x86_writer_put_ret (&cw);

  self->spin = GUM_POINTER_TO_FUNCPTR (SummonSpinFunc,
      gum_x86_writer_cur (&cw));
  gum_x86_writer_put_push_reg (&cw, GUM_X86_XBX);
  put_load_first_argument_after_push (&cw, GUM_X86_XBX);
  gum_x86_writer_put_label (&cw, loop);
  gum_x86_writer_put_call_address (&cw, GUM_ADDRESS (self->leaf));
  gum_x86_writer_put_mov_reg_reg_offset_ptr (&cw, GUM_X86_EAX, GUM_X86_XBX,
      G_STRUCT_OFFSET (SummonSpinner, stopped));
  gum_x86_writer_put_test_reg_reg (&cw, GUM_X86_EAX, GUM_X86_EAX);
  gum_x86_writer_put_jcc_near_label (&cw, X86_INS_JE, loop, GUM_NO_HINT);
  gum_x86_writer_put_pop_reg (&cw, GUM_X86_XBX);
  gum_x86_writer_put_ret (&cw);

  self->indirect_leaf = gum_x86_writer_cur (&cw);
  put_counter_increment (&cw, G_STRUCT_OFFSET (SummonSpinner, iterations));
  gum_x86_writer_put_mov_reg_address (&cw, GUM_X86_XAX, GUM_ADDRESS (park));
  gum_x86_writer_put_call_reg_with_aligned_arguments (&cw, GUM_CALL_CAPI,
      GUM_X86_XAX, 1,
      GUM_ARG_REGISTER, GUM_X86_XBX);
  gum_x86_writer_put_ret (&cw);

  self->indirect_spin = GUM_POINTER_TO_FUNCPTR (SummonSpinFunc,
      gum_x86_writer_cur (&cw));
  gum_x86_writer_put_push_reg (&cw, GUM_X86_XBX);
  put_load_first_argument_after_push (&cw, GUM_X86_XBX);
  gum_x86_writer_put_label (&cw, indirect_loop);
  gum_x86_writer_put_call_address (&cw, GUM_ADDRESS (self->indirect_leaf));
  gum_x86_writer_put_mov_reg_reg_offset_ptr (&cw, GUM_X86_EAX, GUM_X86_XBX,
      G_STRUCT_OFFSET (SummonSpinner, stopped));
  gum_x86_writer_put_test_reg_reg (&cw, GUM_X86_EAX, GUM_X86_EAX);
  gum_x86_writer_put_jcc_near_label (&cw, X86_INS_JE, indirect_loop,
      GUM_NO_HINT);
  gum_x86_writer_put_pop_reg (&cw, GUM_X86_XBX);
  gum_x86_writer_put_ret (&cw);

  self->hot_spin = GUM_POINTER_TO_FUNCPTR (SummonSpinFunc,
      gum_x86_writer_cur (&cw));
  gum_x86_writer_put_push_reg (&cw, GUM_X86_XBX);
  put_load_first_argument_after_push (&cw, GUM_X86_XBX);
  gum_x86_writer_put_label (&cw, hot_loop);
  self->hot_leaf = gum_x86_writer_cur (&cw);
  put_counter_increment (&cw, G_STRUCT_OFFSET (SummonSpinner, iterations));
  gum_x86_writer_put_mov_reg_offset_ptr_u32 (&cw, GUM_X86_XBX,
      G_STRUCT_OFFSET (SummonSpinner, parked), TRUE);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (&cw, GUM_X86_EAX, GUM_X86_XBX,
      G_STRUCT_OFFSET (SummonSpinner, stop));
  gum_x86_writer_put_mov_reg_offset_ptr_reg (&cw, GUM_X86_XBX,
      G_STRUCT_OFFSET (SummonSpinner, stopped), GUM_X86_EAX);
  gum_x86_writer_put_test_reg_reg (&cw, GUM_X86_EAX, GUM_X86_EAX);
  gum_x86_writer_put_jcc_near_label (&cw, X86_INS_JE, hot_loop, GUM_NO_HINT);
  gum_x86_writer_put_pop_reg (&cw, GUM_X86_XBX);
  gum_x86_writer_put_ret (&cw);

#ifndef HAVE_WINDOWS
  self->read_leaf = gum_x86_writer_cur (&cw);
  put_counter_increment (&cw, G_STRUCT_OFFSET (SummonSpinner, iterations));
  gum_x86_writer_put_mov_reg_offset_ptr_u32 (&cw, GUM_X86_XBX,
      G_STRUCT_OFFSET (SummonSpinner, parked), TRUE);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (&cw, GUM_X86_EAX, GUM_X86_XBX,
      G_STRUCT_OFFSET (SummonSpinner, stop));
  gum_x86_writer_put_mov_reg_offset_ptr_reg (&cw, GUM_X86_XBX,
      G_STRUCT_OFFSET (SummonSpinner, stopped), GUM_X86_EAX);
  gum_x86_writer_put_sub_reg_imm (&cw, GUM_X86_XSP, sizeof (gpointer));
  gum_x86_writer_put_mov_reg_reg_offset_ptr (&cw, GUM_X86_EAX, GUM_X86_XBX,
      G_STRUCT_OFFSET (SummonSpinner, read_source));
  gum_x86_writer_put_call_address_with_aligned_arguments (&cw, GUM_CALL_CAPI,
      GUM_ADDRESS (read), 3,
      GUM_ARG_REGISTER, GUM_X86_XAX,
      GUM_ARG_ADDRESS, GUM_ADDRESS (&summon_read_buffer),
      GUM_ARG_ADDRESS, GUM_ADDRESS (1));
  gum_x86_writer_put_add_reg_imm (&cw, GUM_X86_XSP, sizeof (gpointer));
  gum_x86_writer_put_ret (&cw);

  self->read_spin = GUM_POINTER_TO_FUNCPTR (SummonSpinFunc,
      gum_x86_writer_cur (&cw));
  gum_x86_writer_put_push_reg (&cw, GUM_X86_XBX);
  put_load_first_argument_after_push (&cw, GUM_X86_XBX);
  gum_x86_writer_put_label (&cw, read_loop);
  gum_x86_writer_put_call_address (&cw, GUM_ADDRESS (self->read_leaf));
  gum_x86_writer_put_mov_reg_reg_offset_ptr (&cw, GUM_X86_EAX, GUM_X86_XBX,
      G_STRUCT_OFFSET (SummonSpinner, stopped));
  gum_x86_writer_put_test_reg_reg (&cw, GUM_X86_EAX, GUM_X86_EAX);
  gum_x86_writer_put_jcc_near_label (&cw, X86_INS_JE, read_loop, GUM_NO_HINT);
  gum_x86_writer_put_pop_reg (&cw, GUM_X86_XBX);
  gum_x86_writer_put_ret (&cw);
#endif

  gum_x86_writer_flush (&cw);
  gum_x86_writer_clear (&cw);

  gum_memory_mark_code (self->code, self->size);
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
  GumX86Writer cw;
  GumMemoryRange range;

  gum_x86_writer_init (&cw, page);
  gum_x86_writer_put_jmp_address (&cw, GUM_ADDRESS (target));
  gum_x86_writer_flush (&cw);
  gum_x86_writer_clear (&cw);

  range.base_address = GUM_ADDRESS (page);
  range.size = gum_query_page_size ();
  gum_stalker_exclude (stalker, &range);

  return page;
}

static void
put_load_first_argument_after_push (GumX86Writer * cw,
                                    GumX86Reg reg)
{
  if (cw->target_cpu == GUM_CPU_IA32)
  {
    gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, reg, GUM_X86_XSP,
        2 * sizeof (gpointer));
  }
  else
  {
    gum_x86_writer_put_mov_reg_reg (cw, reg,
        gum_x86_writer_get_cpu_register_for_nth_argument (cw, 0));
  }
}

static void
put_counter_increment (GumX86Writer * cw,
                       guint offset)
{
  gum_x86_writer_put_push_reg (cw, GUM_X86_XAX);
  gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_XAX, GUM_X86_XBX,
      offset);
  gum_x86_writer_put_inc_reg_ptr (cw, GUM_X86_PTR_DWORD, GUM_X86_XAX);
  gum_x86_writer_put_pop_reg (cw, GUM_X86_XAX);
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
    if (insn->address == GUM_ADDRESS (code->park))
      code->n_park_transforms++;

    if (insn->address == GUM_ADDRESS (code->leaf) ||
        insn->address == GUM_ADDRESS (code->indirect_leaf) ||
        insn->address == GUM_ADDRESS (code->hot_leaf) ||
        insn->address == GUM_ADDRESS (code->read_leaf))
    {
      put_counter_increment (output->writer.x86,
          G_STRUCT_OFFSET (SummonSpinner, stalked_iterations));
    }

    gum_stalker_iterator_keep (iterator);
  }
}

static SummonSpinFunc
summon_code_get_spin (SummonCode * self,
                      SummonParkCall park_call)
{
  return (park_call == SUMMON_PARK_CALL_DIRECT)
      ? self->spin
      : self->indirect_spin;
}

static void
summon_spinner_start (SummonSpinner * self,
                      GumStalker * stalker,
                      GumStalkerTransformer * transformer,
                      SummonSpinFunc spin,
                      gboolean park_first)
{
  memset (self, 0, sizeof (SummonSpinner));
  self->stalker = stalker;
  self->transformer = transformer;
  self->spin = spin;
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

#ifndef HAVE_WINDOWS

static void
summon_reader_escape (SummonSpinner * relinker,
                      SummonSpinner * reader,
                      GumStalker * stalker,
                      GumStalkerTransformer * transformer,
                      SummonCode * code,
                      gpointer zero_source,
                      gpointer pipe_source)
{
  summon_reader_start (relinker, stalker, transformer, code, zero_source);
  summon_spinner_await_progress (relinker);
  summon_reader_start (reader, stalker, transformer, code, pipe_source);
  test_util_await_thread_parked (reader->thread_id);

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

#endif

static void
parked_code_init (ParkedCode * self,
                  GumStalker * stalker)
{
  gpointer park;
  GumX86Writer cw;

  self->size = 2 * gum_query_page_size ();
  self->code = gum_memory_allocate (NULL, self->size, self->size,
      GUM_PAGE_RW);

  park = write_excluded_trampoline (self->code + (self->size / 2),
      park_until_released, stalker);

  gum_x86_writer_init (&cw, self->code);

  self->func = GUM_POINTER_TO_FUNCPTR (ParkedFunc, gum_x86_writer_cur (&cw));
  gum_x86_writer_put_push_reg (&cw, GUM_X86_XBX);
  put_load_first_argument_after_push (&cw, GUM_X86_XBX);
  self->park_call = gum_x86_writer_cur (&cw);
  gum_x86_writer_put_call_address_with_aligned_arguments (&cw, GUM_CALL_CAPI,
      GUM_ADDRESS (park), 1,
      GUM_ARG_REGISTER, GUM_X86_XBX);
  self->after_park = gum_x86_writer_cur (&cw);
  gum_x86_writer_put_mov_reg_u32 (&cw, GUM_X86_EAX, 1);
  gum_x86_writer_put_pop_reg (&cw, GUM_X86_XBX);
  gum_x86_writer_put_ret (&cw);

  gum_x86_writer_flush (&cw);
  gum_x86_writer_clear (&cw);

  gum_memory_mark_code (self->code, self->size);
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
  GumX86Writer * cw = output->writer.x86;
  const cs_insn * insn;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (insn->address == GUM_ADDRESS (code->park_call))
    {
      if (*version == 1)
      {
        put_counter_increment (cw, G_STRUCT_OFFSET (Parking, old_marks));
        gum_x86_writer_put_nop_padding (cw, 16);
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

STALKED_CODE static guint
run_activation_window (GumStalker * stalker,
                       ActivationLoopFunc loop,
                       guint n)
{
  guint visits_before;

  visits_before = _gum_stalker_get_current_entry_gate_visits ();

  gum_stalker_deactivate (stalker);
  gum_stalker_activate (stalker, GUM_FUNCPTR_TO_POINTER (activation_target));
  loop (n);
  activation_caller (1);

  return _gum_stalker_get_current_entry_gate_visits () - visits_before;
}

STALKED_CODE static gsize
run_detaching_activation_windows (GumStalker * stalker,
                                  guint n)
{
  guint i;

  for (i = 0; i != n; i++)
    run_detaching_activation_window (stalker);

  return measure_current_code_size (stalker);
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

static void
resume_code_init (ResumeCode * self,
                  GumStalker * stalker)
{
  const gsize page_size = gum_query_page_size ();
  const gpointer * jump_buffer = self->jump_buffer;
  GumX86Writer cw;
  gconstpointer recurse = "recurse";
  gconstpointer deactivate = "deactivate";
  gconstpointer again = "again";
  gconstpointer landed = "landed";
  GumAddress target, set_jump, long_jump, excluded_call, jumping_call;
  gpointer excluded_start, followed_start;

  self->size = page_size;
  self->code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  self->depth = 0;
  self->completed = 0;

  gum_x86_writer_init (&cw, self->code);

  target = cw.pc;
  gum_x86_writer_put_mov_reg_u32 (&cw, GUM_X86_EAX, 7);
  gum_x86_writer_put_ret (&cw);

  excluded_start = gum_x86_writer_cur (&cw);

  set_jump = cw.pc;
  gum_x86_writer_put_mov_reg_address (&cw, GUM_X86_XAX,
      GUM_ADDRESS (jump_buffer));
  gum_x86_writer_put_mov_reg_ptr_reg (&cw, GUM_X86_XAX, GUM_X86_XSP);
  gum_x86_writer_put_mov_reg_reg_ptr (&cw, GUM_X86_XCX, GUM_X86_XSP);
  gum_x86_writer_put_mov_reg_offset_ptr_reg (&cw, GUM_X86_XAX,
      sizeof (gpointer), GUM_X86_XCX);
  gum_x86_writer_put_xor_reg_reg (&cw, GUM_X86_EAX, GUM_X86_EAX);
  gum_x86_writer_put_ret (&cw);

  long_jump = cw.pc;
  gum_x86_writer_put_mov_reg_address (&cw, GUM_X86_XAX,
      GUM_ADDRESS (jump_buffer));
  gum_x86_writer_put_mov_reg_reg_ptr (&cw, GUM_X86_XSP, GUM_X86_XAX);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (&cw, GUM_X86_XCX, GUM_X86_XAX,
      sizeof (gpointer));
  gum_x86_writer_put_mov_reg_ptr_reg (&cw, GUM_X86_XSP, GUM_X86_XCX);
  gum_x86_writer_put_mov_reg_u32 (&cw, GUM_X86_EAX, 1);
  gum_x86_writer_put_ret (&cw);

  excluded_call = cw.pc;
  put_excluded_activation_prologue (&cw, stalker, target);
  gum_x86_writer_put_mov_reg_address (&cw, GUM_X86_XAX,
      GUM_ADDRESS (&self->depth));
  gum_x86_writer_put_dec_reg_ptr (&cw, GUM_X86_PTR_DWORD, GUM_X86_XAX);
  gum_x86_writer_put_jcc_near_label (&cw, X86_INS_JLE, deactivate,
      GUM_NO_HINT);
  gum_x86_writer_put_call_near_label (&cw, recurse);
  gum_x86_writer_put_label (&cw, deactivate);
  gum_x86_writer_put_mov_reg_address (&cw, GUM_X86_XAX,
      GUM_ADDRESS (GUM_FUNCPTR_TO_POINTER (gum_stalker_deactivate)));
  gum_x86_writer_put_call_reg_with_aligned_arguments (&cw, GUM_CALL_CAPI,
      GUM_X86_XAX, 1,
      GUM_ARG_ADDRESS, GUM_ADDRESS (stalker));
  put_counter_increment_at (&cw, &self->completed);
  gum_x86_writer_put_mov_reg_reg (&cw, GUM_X86_XSP, GUM_X86_XBX);
  gum_x86_writer_put_pop_reg (&cw, GUM_X86_XBX);
  gum_x86_writer_put_ret (&cw);

  jumping_call = cw.pc;
  put_excluded_activation_prologue (&cw, stalker, target);
  gum_x86_writer_put_mov_reg_address (&cw, GUM_X86_XAX, long_jump);
  gum_x86_writer_put_call_reg (&cw, GUM_X86_XAX);
  gum_x86_writer_put_breakpoint (&cw);

  followed_start = gum_x86_writer_cur (&cw);

  self->recurse = GUM_POINTER_TO_FUNCPTR (ResumeFunc, gum_x86_writer_cur (&cw));
  gum_x86_writer_put_label (&cw, recurse);
  gum_x86_writer_put_push_reg (&cw, GUM_X86_XBX);
  gum_x86_writer_put_mov_reg_address (&cw, GUM_X86_XAX, excluded_call);
  gum_x86_writer_put_call_reg (&cw, GUM_X86_XAX);
  gum_x86_writer_put_pop_reg (&cw, GUM_X86_XBX);
  gum_x86_writer_put_ret (&cw);

  self->call_twice =
      GUM_POINTER_TO_FUNCPTR (ResumeFunc, gum_x86_writer_cur (&cw));
  gum_x86_writer_put_push_reg (&cw, GUM_X86_XBX);
  gum_x86_writer_put_mov_reg_u32 (&cw, GUM_X86_EBX, 2);
  gum_x86_writer_put_label (&cw, again);
  gum_x86_writer_put_mov_reg_address (&cw, GUM_X86_XAX, excluded_call);
  gum_x86_writer_put_call_reg (&cw, GUM_X86_XAX);
  gum_x86_writer_put_dec_reg (&cw, GUM_X86_EBX);
  gum_x86_writer_put_jcc_near_label (&cw, X86_INS_JNE, again, GUM_NO_HINT);
  gum_x86_writer_put_pop_reg (&cw, GUM_X86_XBX);
  gum_x86_writer_put_ret (&cw);

  self->jump_back =
      GUM_POINTER_TO_FUNCPTR (ResumeFunc, gum_x86_writer_cur (&cw));
  gum_x86_writer_put_push_reg (&cw, GUM_X86_XBX);
  gum_x86_writer_put_mov_reg_address (&cw, GUM_X86_XAX, set_jump);
  gum_x86_writer_put_call_reg (&cw, GUM_X86_XAX);
  gum_x86_writer_put_test_reg_reg (&cw, GUM_X86_EAX, GUM_X86_EAX);
  gum_x86_writer_put_jcc_near_label (&cw, X86_INS_JNE, landed, GUM_NO_HINT);
  gum_x86_writer_put_mov_reg_address (&cw, GUM_X86_XAX, jumping_call);
  gum_x86_writer_put_call_reg (&cw, GUM_X86_XAX);
  gum_x86_writer_put_breakpoint (&cw);
  gum_x86_writer_put_label (&cw, landed);
  put_counter_increment_at (&cw, &self->completed);
  gum_x86_writer_put_pop_reg (&cw, GUM_X86_XBX);
  gum_x86_writer_put_ret (&cw);

  gum_x86_writer_flush (&cw);
  gum_x86_writer_clear (&cw);
  gum_memory_mark_code (self->code, page_size);

  self->excluded.base_address = GUM_ADDRESS (excluded_start);
  self->excluded.size = (guint8 *) followed_start - (guint8 *) excluded_start;
  gum_stalker_exclude (stalker, &self->excluded);

  self->deactivate.base_address =
      GUM_ADDRESS (GUM_FUNCPTR_TO_POINTER (gum_stalker_deactivate));
  self->deactivate.size = 1;
  gum_stalker_exclude (stalker, &self->deactivate);
}

static void
resume_code_free (ResumeCode * self)
{
  gum_memory_free (self->code, self->size);
}

static void
put_excluded_activation_prologue (GumX86Writer * cw,
                                  GumStalker * stalker,
                                  GumAddress target)
{
  gum_x86_writer_put_push_reg (cw, GUM_X86_XBX);
  gum_x86_writer_put_mov_reg_reg (cw, GUM_X86_XBX, GUM_X86_XSP);
  gum_x86_writer_put_and_reg_u32 (cw, GUM_X86_XSP, ~((guint32) 15));
  gum_x86_writer_put_call_address_with_aligned_arguments (cw, GUM_CALL_CAPI,
      GUM_ADDRESS (GUM_FUNCPTR_TO_POINTER (gum_stalker_activate)), 2,
      GUM_ARG_ADDRESS, GUM_ADDRESS (stalker),
      GUM_ARG_ADDRESS, target);
  gum_x86_writer_put_call_address (cw, target);
}

static void
put_counter_increment_at (GumX86Writer * cw,
                          volatile gint * counter)
{
  gum_x86_writer_put_mov_reg_address (cw, GUM_X86_XAX, GUM_ADDRESS (counter));
  gum_x86_writer_put_inc_reg_ptr (cw, GUM_X86_PTR_DWORD, GUM_X86_XAX);
}

static void
run_followed_without_unfollow (GumStalker * stalker,
                               ResumeFunc func)
{
  ResumeRun run = { stalker, func };

  g_thread_join (g_thread_new ("stalker-test-abandoner",
      run_followed_resume_func, &run));

  while (gum_stalker_garbage_collect (stalker))
    g_thread_yield ();
}

static gpointer
run_followed_resume_func (gpointer data)
{
  ResumeRun * run = data;

  gum_stalker_follow_me (run->stalker, NULL, NULL);
  run->func ();

  return NULL;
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

#ifndef HAVE_WINDOWS

TESTCASE (unfollow_should_take_effect_after_blocking_read)
{
  test_unfollow_of_looping_thread (fixture, TEST_WAIT_READ);
}

TESTCASE (refollow_should_take_effect_after_blocking_read)
{
  WaitLoop loop;
  GThread * thread;
  guint round, i, iterations;
  gint64 deadline;

  wait_loop_init (&loop, TEST_WAIT_READ);

  thread = g_thread_new ("stalker-test-loop", run_wait_loop, &loop);
  while (loop.thread_id == 0)
    g_thread_yield ();

  for (round = 0; round != 2; round++)
  {
    gum_stalker_follow (fixture->stalker, loop.thread_id, NULL,
        GUM_EVENT_SINK (fixture->sink));
    for (i = 0; i != 3; i++)
      wait_loop_step (&loop);
    g_usleep (10000);

    gum_stalker_unfollow (fixture->stalker, loop.thread_id);
  }

  deadline = g_get_monotonic_time () + (5 * G_USEC_PER_SEC);
  while (gum_stalker_garbage_collect (fixture->stalker) &&
      g_get_monotonic_time () < deadline)
  {
    wait_loop_step (&loop);
  }
  g_assert_false (gum_stalker_garbage_collect (fixture->stalker));

  iterations = loop.iterations;
  wait_loop_step (&loop);
  g_assert_cmpuint (loop.iterations, >, iterations);

  loop.stop = TRUE;
  wait_loop_wake (&loop);
  g_thread_join (thread);

  wait_loop_clear (&loop);
}

#endif

TESTCASE (unfollow_should_take_effect_after_sleep)
{
  test_unfollow_of_looping_thread (fixture, TEST_WAIT_SLEEP);
}

TESTCASE (unfollow_should_take_effect_after_condition_wait)
{
  test_unfollow_of_looping_thread (fixture, TEST_WAIT_CONDITION);
}

static void
test_unfollow_of_looping_thread (TestStalkerFixture * fixture,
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

#ifdef HAVE_WINDOWS

TESTCASE (unfollow_should_handle_thread_waking_into_pending_follow)
{
  WaitLoop loop;
  GThread * thread;
  guint round;
  gint64 delay_end, deadline;

  wait_loop_init (&loop, TEST_WAIT_CONDITION);

  thread = g_thread_new ("stalker-test-loop", run_wait_loop, &loop);
  while (loop.thread_id == 0)
    g_thread_yield ();

  for (round = 0; round != 200; round++)
  {
    gum_stalker_follow (fixture->stalker, loop.thread_id, NULL,
        GUM_EVENT_SINK (fixture->sink));

    wait_loop_wake (&loop);
    delay_end = g_get_monotonic_time () + g_random_int_range (0, 200);
    while (g_get_monotonic_time () < delay_end)
      ;

    gum_stalker_unfollow (fixture->stalker, loop.thread_id);

    deadline = g_get_monotonic_time () + (5 * G_USEC_PER_SEC);
    while (gum_stalker_garbage_collect (fixture->stalker) &&
        g_get_monotonic_time () < deadline)
    {
      wait_loop_step (&loop);
    }
    g_assert_false (gum_stalker_garbage_collect (fixture->stalker));
  }

  loop.stop = TRUE;
  wait_loop_wake (&loop);
  g_thread_join (thread);

  wait_loop_clear (&loop);
}

#endif

TESTCASE (follow_should_take_over_followed_thread)
{
  test_follow_of_running_thread (fixture, FALSE);
}

TESTCASE (follow_should_take_over_refollowed_thread)
{
  test_follow_of_running_thread (fixture, TRUE);
}

static void
test_follow_of_running_thread (TestStalkerFixture * fixture,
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

static GUM_NOINLINE void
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

TESTCASE (self_modifying_code_should_be_detected_with_threshold_minus_one)
{
  FlatFunc f;
  guint8 mov_eax_imm_plus_nop[] = {
    0xb8, 0x00, 0x00, 0x00, 0x00, /* mov eax, <imm> */
    0x90                          /* nop padding    */
  };

  f = GUM_POINTER_TO_FUNCPTR (FlatFunc,
      test_stalker_fixture_dup_code (fixture, flat_code, sizeof (flat_code)));

  fixture->sink->mask = GUM_EXEC | GUM_CALL | GUM_RET;

  gum_stalker_set_trust_threshold (fixture->stalker, -1);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));

  g_assert_cmpuint (f (), ==, 2);

  *((guint32 *) (mov_eax_imm_plus_nop + 1)) = 42;
  patch_code (f, mov_eax_imm_plus_nop, sizeof (mov_eax_imm_plus_nop));
  g_assert_cmpuint (f (), ==, 42);
  f ();
  f ();

  *((guint32 *) (mov_eax_imm_plus_nop + 1)) = 1337;
  patch_code (f, mov_eax_imm_plus_nop, sizeof (mov_eax_imm_plus_nop));
  g_assert_cmpuint (f (), ==, 1337);

  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (fixture->sink->events->length, >, 0);
}

TESTCASE (self_modifying_code_should_not_be_detected_with_threshold_zero)
{
  FlatFunc f;
  guint8 mov_eax_imm_plus_nop[] = {
    0xb8, 0x00, 0x00, 0x00, 0x00, /* mov eax, <imm> */
    0x90                          /* nop padding    */
  };

  f = GUM_POINTER_TO_FUNCPTR (FlatFunc,
      test_stalker_fixture_dup_code (fixture, flat_code, sizeof (flat_code)));

  fixture->sink->mask = GUM_EXEC | GUM_CALL | GUM_RET;

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));

  g_assert_cmpuint (f (), ==, 2);

  *((guint32 *) (mov_eax_imm_plus_nop + 1)) = 42;
  patch_code (f, mov_eax_imm_plus_nop, sizeof (mov_eax_imm_plus_nop));
  g_assert_cmpuint (f (), ==, 2);

  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (fixture->sink->events->length, >, 0);
}

TESTCASE (self_modifying_code_should_be_detected_with_threshold_one)
{
  FlatFunc f;
  guint8 mov_eax_imm_plus_nop[] = {
    0xb8, 0x00, 0x00, 0x00, 0x00, /* mov eax, <imm> */
    0x90                          /* nop padding    */
  };

  f = GUM_POINTER_TO_FUNCPTR (FlatFunc,
      test_stalker_fixture_dup_code (fixture, flat_code, sizeof (flat_code)));

  fixture->sink->mask = GUM_EXEC | GUM_CALL | GUM_RET;

  gum_stalker_set_trust_threshold (fixture->stalker, 1);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));

  g_assert_cmpuint (f (), ==, 2);

  *((guint32 *) (mov_eax_imm_plus_nop + 1)) = 42;
  patch_code (f, mov_eax_imm_plus_nop, sizeof (mov_eax_imm_plus_nop));
  g_assert_cmpuint (f (), ==, 42);
  f ();
  f ();

  *((guint32 *) (mov_eax_imm_plus_nop + 1)) = 1337;
  patch_code (f, mov_eax_imm_plus_nop, sizeof (mov_eax_imm_plus_nop));
  g_assert_cmpuint (f (), ==, 42);

  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (fixture->sink->events->length, >, 0);
}

static void
patch_code (gpointer code,
            gconstpointer new_code,
            gsize size)
{
  PatchCodeContext ctx = { new_code, size };

  gum_memory_patch_code (code, size, do_patch_instruction, &ctx);
}

static void
do_patch_instruction (gpointer mem,
                      gpointer user_data)
{
  PatchCodeContext * ctx = user_data;

  memcpy (mem, ctx->code, ctx->size);
}

#ifndef HAVE_WINDOWS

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

#endif

STALKED_CODE void
pretend_workload (const GumMemoryRange * runner_range)
{
  GumMemoryRange input;

  input.base_address = runner_range->base_address;
  input.size = MIN (runner_range->size, 65536);

  compress_with_preset (&input, 9 | LZMA_PRESET_EXTREME);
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
    func = gum_module_find_export_by_name (module, "stalker_workload_compress");
    g_assert_cmpuint (func, !=, 0);

    g_free (path);
    g_free (data_dir);

    g_once_init_leave (&cached_func, func);
  }

  return GUM_POINTER_TO_FUNCPTR (WorkloadCompressFunc,
      GSIZE_TO_POINTER (cached_func));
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

static StalkerTestFunc
invoke_flat_expecting_return_value (TestStalkerFixture * fixture,
                                    GumEventType mask,
                                    guint expected_return_value)
{
  StalkerTestFunc func;
  gint ret;

  func = GUM_POINTER_TO_FUNCPTR (StalkerTestFunc,
      test_stalker_fixture_dup_code (fixture, flat_code, sizeof (flat_code)));

  fixture->sink->mask = mask;
  ret = test_stalker_fixture_follow_and_invoke (fixture, func, -1);
  g_assert_cmpint (ret, ==, expected_return_value);

  return func;
}

static StalkerTestFunc
invoke_flat (TestStalkerFixture * fixture,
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
  g_assert_cmpint (g_array_index (fixture->sink->events, GumEvent, 0).type,
      ==, GUM_CALL);
  ev = &g_array_index (fixture->sink->events, GumEvent, 0).call;
  GUM_ASSERT_CMPADDR (ev->location, ==, fixture->last_invoke_calladdr);
  GUM_ASSERT_CMPADDR (ev->target, ==, func);
}

TESTCASE (ret)
{
  StalkerTestFunc func;
  GumRetEvent * ev;

  func = invoke_flat (fixture, GUM_RET);

  g_assert_cmpuint (fixture->sink->events->length, ==, 1);
  g_assert_cmpint (g_array_index (fixture->sink->events, GumEvent, 0).type,
      ==, GUM_RET);
  ev = &g_array_index (fixture->sink->events, GumEvent, 0).ret;
  GUM_ASSERT_CMPADDR (ev->location,
      ==, ((guint8 *) GSIZE_TO_POINTER (func)) + 6);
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
  ev = &g_array_index (fixture->sink->events, GumEvent,
      INVOKER_IMPL_OFFSET).ret;
  GUM_ASSERT_CMPADDR (ev->location, ==, func);
}

TESTCASE (exclusions_can_be_given_per_follow)
{
  const guint8 code[] =
  {
    0xe8, 0x01, 0x00, 0x00, 0x00, /* call func_a */
    0xc3,                         /* ret         */
    /* func_a: */
    0xb8, 0x2a, 0x00, 0x00, 0x00, /* mov eax, 42 */
    0xc3,                         /* ret         */
  };
  StalkerTestFunc func;
  GumMemoryRange func_a_range;

  func = (StalkerTestFunc) test_stalker_fixture_dup_code (fixture, code,
      sizeof (code));
  func_a_range.base_address = GUM_ADDRESS (fixture->code + 6);
  func_a_range.size = 6;
  fixture->sink->mask = GUM_EXEC;

  fixture->transformer = gum_stalker_transformer_make_excluding (NULL,
      &func_a_range, 1);
  g_assert_cmpint (test_stalker_fixture_follow_and_invoke (fixture, func, 0),
      ==, 42);
  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_INSN_COUNT + 2);

  g_clear_object (&fixture->transformer);
  gum_fake_event_sink_reset (fixture->sink);
  fixture->sink->mask = GUM_EXEC;
  g_assert_cmpint (test_stalker_fixture_follow_and_invoke (fixture, func, 0),
      ==, 42);
  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_INSN_COUNT + 4);
}

TESTCASE (call_through_stub_into_excluded_range_should_run_natively)
{
  test_call_through_stub (fixture, TEST_STUB_PLAIN);
}

TESTCASE (call_through_ibt_plt_into_excluded_range_should_run_natively)
{
  test_call_through_stub (fixture, TEST_STUB_IBT);
}

static void
test_call_through_stub (TestStalkerFixture * fixture,
                        TestStubKind kind)
{
  static gpointer stub_slot;
  GumAddressSpec spec;
  gsize page_size;
  guint8 * code;
  GumX86Writer cw;
  const gchar * stub_lbl = "stub";
  const guint8 endbr64[] = { 0xf3, 0x0f, 0x1e, 0xfa };
  gpointer func_a;
  GumMemoryRange func_a_range;
  StalkerTestFunc func;

  spec.near_address = &stub_slot;
  spec.max_distance = G_MAXINT32 / 2;
  page_size = gum_query_page_size ();
  code = gum_memory_allocate_near (&spec, page_size, page_size, GUM_PAGE_RW);
  gum_x86_writer_init (&cw, code);

  gum_x86_writer_put_call_near_label (&cw, stub_lbl);
  gum_x86_writer_put_ret (&cw);

  gum_x86_writer_put_label (&cw, stub_lbl);
  if (kind == TEST_STUB_IBT)
  {
    gum_x86_writer_put_bytes (&cw, endbr64, sizeof (endbr64));
    gum_x86_writer_put_u8 (&cw, 0xf2);
  }
  gum_x86_writer_put_jmp_near_ptr (&cw, GUM_ADDRESS (&stub_slot));

  func_a = gum_x86_writer_cur (&cw);
  gum_x86_writer_put_mov_reg_u32 (&cw, GUM_X86_EAX, 42);
  gum_x86_writer_put_ret (&cw);

  gum_x86_writer_flush (&cw);
  gum_memory_mark_code (code, gum_x86_writer_offset (&cw));
  gum_x86_writer_clear (&cw);

  stub_slot = func_a;

  func_a_range.base_address = GUM_ADDRESS (func_a);
  func_a_range.size = 6;
  gum_stalker_exclude (fixture->stalker, &func_a_range);

  func = GUM_POINTER_TO_FUNCPTR (StalkerTestFunc, code);

  fixture->sink->mask = GUM_EXEC;
  g_assert_cmpint (test_stalker_fixture_follow_and_invoke (fixture, func, 0),
      ==, 42);
  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_INSN_COUNT + 2);

  gum_memory_free (code, page_size);
}

TESTCASE (call_depth)
{
  const guint8 code[] =
  {
    0xb8, 0x07, 0x00, 0x00, 0x00, /* mov eax, 7 */
    0xff, 0xc8,                   /* dec eax    */
    0x74, 0x05,                   /* jz +5      */
    0xe8, 0xf7, 0xff, 0xff, 0xff, /* call -9    */
    0xc3,                         /* ret        */
    0xcc,                         /* int3       */
  };
  StalkerTestFunc func;

  func = GUM_POINTER_TO_FUNCPTR (StalkerTestFunc,
      test_stalker_fixture_dup_code (fixture, code, sizeof (code)));

  fixture->sink->mask = GUM_CALL | GUM_RET;
  test_stalker_fixture_follow_and_invoke (fixture, func, 0);

  g_assert_cmpuint (fixture->sink->events->length, ==, 7 + 7 + 1);
  g_assert_cmpint (NTH_EVENT_AS_CALL (0)->depth, ==, 0);
  g_assert_cmpint (NTH_EVENT_AS_CALL (1)->depth, ==, 1);
  g_assert_cmpint (NTH_EVENT_AS_CALL (2)->depth, ==, 2);
  g_assert_cmpint (NTH_EVENT_AS_CALL (3)->depth, ==, 3);
  g_assert_cmpint (NTH_EVENT_AS_CALL (4)->depth, ==, 4);
  g_assert_cmpint (NTH_EVENT_AS_CALL (5)->depth, ==, 5);
  g_assert_cmpint (NTH_EVENT_AS_CALL (6)->depth, ==, 6);
  g_assert_cmpint (NTH_EVENT_AS_RET (7)->depth, ==, 7);
  g_assert_cmpint (NTH_EVENT_AS_RET (8)->depth, ==, 6);
  g_assert_cmpint (NTH_EVENT_AS_RET (9)->depth, ==, 5);
  g_assert_cmpint (NTH_EVENT_AS_RET (10)->depth, ==, 4);
  g_assert_cmpint (NTH_EVENT_AS_RET (11)->depth, ==, 3);
  g_assert_cmpint (NTH_EVENT_AS_RET (12)->depth, ==, 2);
  g_assert_cmpint (NTH_EVENT_AS_RET (13)->depth, ==, 1);
}

TESTCASE (excluded_calls_should_leave_call_depth_unchanged)
{
  const guint8 code[] =
  {
    0xe8, 0x15, 0x00, 0x00, 0x00, /* call leaf     */
    0xe8, 0x11, 0x00, 0x00, 0x00, /* call excluded */
    0xe8, 0x0c, 0x00, 0x00, 0x00, /* call excluded */
    0xe8, 0x07, 0x00, 0x00, 0x00, /* call excluded */
    0xe8, 0x01, 0x00, 0x00, 0x00, /* call leaf     */
    0xc3,                         /* ret           */

    /* leaf: */
    0xc3,                         /* ret           */

    /* excluded: */
    0xc3,                         /* ret           */
  };
  const gsize leaf_offset = 26;
  const gsize excluded_offset = 27;
  guint8 * func_code;
  StalkerTestFunc func;
  GumMemoryRange excluded;
  gint depth = -1;
  guint n_calls = 0;
  guint n_leaf_returns = 0;
  guint i;

  func_code = test_stalker_fixture_dup_code (fixture, code, sizeof (code));
  func = GUM_POINTER_TO_FUNCPTR (StalkerTestFunc, func_code);

  excluded.base_address = GUM_ADDRESS (func_code + excluded_offset);
  excluded.size = 1;
  gum_stalker_exclude (fixture->stalker, &excluded);

  fixture->sink->mask = GUM_CALL | GUM_RET;
  test_stalker_fixture_follow_and_invoke (fixture, func, 0);

  for (i = 0; i != fixture->sink->events->length; i++)
  {
    const GumEvent * ev = gum_metal_array_element_at (fixture->sink->events,
        i);

    if (ev->type == GUM_CALL && (guint8 *) ev->call.location >= func_code &&
        (guint8 *) ev->call.location < func_code + leaf_offset)
    {
      if (depth == -1)
        depth = ev->call.depth;
      g_assert_cmpint (ev->call.depth, ==, depth);
      n_calls++;
    }
    else if (ev->type == GUM_RET &&
        ev->ret.location == func_code + leaf_offset)
    {
      g_assert_cmpint (ev->ret.depth, ==, depth + 1);
      n_leaf_returns++;
    }
  }
  g_assert_cmpuint (n_calls, ==, 5);
  g_assert_cmpuint (n_leaf_returns, ==, 2);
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
  const guint8 code_template[] =
  {
    0x68, 0x44, 0x44, 0xaa, 0xaa, /* push 0xaaaa4444     */
    0x68, 0x33, 0x33, 0xaa, 0xaa, /* push 0xaaaa3333     */
    0xba, 0x22, 0x22, 0xaa, 0xaa, /* mov edx, 0xaaaa2222 */
    0xb9, 0x11, 0x11, 0xaa, 0xaa, /* mov ecx, 0xaaaa1111 */
    0xe8, 0x1b, 0x00, 0x00, 0x00, /* call func_a         */
    0x68, 0x44, 0x44, 0xaa, 0xaa, /* push 0xbbbb4444     */
    0x68, 0x33, 0x33, 0xaa, 0xaa, /* push 0xbbbb3333     */
    0xba, 0x22, 0x22, 0xaa, 0xaa, /* mov edx, 0xbbbb2222 */
    0xb9, 0x11, 0x11, 0xaa, 0xaa, /* mov ecx, 0xbbbb1111 */
    0xe8, 0x06, 0x00, 0x00, 0x00, /* call func_b         */
    0xc3,                         /* ret                 */

    0xcc,                         /* int 3               */

    /* func_a: */
    0xc2, 2 * sizeof (gpointer), 0x00, /* ret x          */

    0xcc,                         /* int 3               */

    /* func_b: */
    0xc2, 2 * sizeof (gpointer), 0x00, /* ret x          */
  };
  StalkerTestFunc func;
  guint8 * func_a;
  CallProbeContext probe_ctx, secondary_probe_ctx;
  GumProbeId probe_id;

  func = GUM_POINTER_TO_FUNCPTR (StalkerTestFunc,
      test_stalker_fixture_dup_code (fixture, code_template,
          sizeof (code_template)));

  func_a = fixture->code + 52;

  probe_ctx.num_calls = 0;
  probe_ctx.target_address = fixture->code + 52;
  probe_ctx.return_address = fixture->code + 25;
  probe_id = gum_stalker_add_call_probe (fixture->stalker, func_a,
      probe_func_a_invocation, &probe_ctx, NULL);
  test_stalker_fixture_follow_and_invoke (fixture, func, 0);
  g_assert_cmpuint (probe_ctx.num_calls, ==, 1);

  secondary_probe_ctx.num_calls = 0;
  secondary_probe_ctx.target_address = probe_ctx.target_address;
  secondary_probe_ctx.return_address = probe_ctx.return_address;
  gum_stalker_add_call_probe (fixture->stalker, func_a, probe_func_a_invocation,
      &secondary_probe_ctx, NULL);
  test_stalker_fixture_follow_and_invoke (fixture, func, 0);
  g_assert_cmpuint (probe_ctx.num_calls, ==, 2);
  g_assert_cmpuint (secondary_probe_ctx.num_calls, ==, 1);

  gum_stalker_remove_call_probe (fixture->stalker, probe_id);
  test_stalker_fixture_follow_and_invoke (fixture, func, 0);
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

#if GLIB_SIZEOF_VOID_P == 4
  g_assert_cmphex (GPOINTER_TO_SIZE (
      gum_cpu_context_get_nth_argument (cpu_context, 0)), ==, 0xaaaa3333);
  g_assert_cmphex (GPOINTER_TO_SIZE (
      gum_cpu_context_get_nth_argument (cpu_context, 1)), ==, 0xaaaa4444);
#endif

  g_assert_cmphex (stack_values[0], ==, GPOINTER_TO_SIZE (ctx->return_address));
  g_assert_cmphex (stack_values[1] & 0xffffffff, ==, 0xaaaa3333);
  g_assert_cmphex (stack_values[2] & 0xffffffff, ==, 0xaaaa4444);

  g_assert_cmphex (GUM_CPU_CONTEXT_XIP (cpu_context),
      ==, GPOINTER_TO_SIZE (ctx->target_address));
#if GLIB_SIZEOF_VOID_P == 4
  g_assert_cmphex (cpu_context->ecx, ==, 0xaaaa1111);
  g_assert_cmphex (cpu_context->edx, ==, 0xaaaa2222);
#else
  g_assert_cmphex (cpu_context->rcx & 0xffffffff, ==, 0xaaaa1111);
  g_assert_cmphex (cpu_context->rdx & 0xffffffff, ==, 0xaaaa2222);
#endif
}

static const guint8 jumpy_code[] = {
  0x31, 0xc0,                   /* xor eax, eax */
  0xeb, 0x01,                   /* jmp short +1 */
  0xcc,                         /* int3         */
  0xff, 0xc0,                   /* inc eax      */
  0xe9, 0x02, 0x00, 0x00, 0x00, /* jmp near +2  */
  0xcc,                         /* int3         */
  0xcc,                         /* int3         */
  0xc3                          /* ret          */
};

static StalkerTestFunc
invoke_jumpy (TestStalkerFixture * fixture,
              GumEventType mask)
{
  StalkerTestFunc func;
  gint ret;

  func = GUM_POINTER_TO_FUNCPTR (StalkerTestFunc,
      test_stalker_fixture_dup_code (fixture, jumpy_code, sizeof (jumpy_code)));

  fixture->sink->mask = mask;
  ret = test_stalker_fixture_follow_and_invoke (fixture, func, -1);
  g_assert_cmpint (ret, ==, 1);

  return func;
}

static void probe_target (guint * calls);
static void ignore_call (GumCallDetails * details, gpointer user_data);

TESTCASE (call_probe_should_support_unfollow_from_excluded_code)
{
  guint calls = 0;
  GumProbeId probe_id;

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);
  probe_target (&calls);
  gum_stalker_unfollow_me (fixture->stalker);
  g_assert_cmpuint (calls, ==, 1);

  probe_id = gum_stalker_add_call_probe (fixture->stalker, probe_target,
      ignore_call, NULL, NULL);
  gum_stalker_remove_call_probe (fixture->stalker, probe_id);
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
  gsize last_xax = 0;

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      insert_extra_increment_after_xor, &last_xax, NULL);

  g_assert_cmpuint (last_xax, ==, 0);

  invoke_flat_expecting_return_value (fixture, GUM_NOTHING, 3);

  g_assert_cmpuint (last_xax, ==, 3);
}

static void
insert_extra_increment_after_xor (GumStalkerIterator * iterator,
                                  GumStalkerOutput * output,
                                  gpointer user_data)
{
  gsize * last_xax = user_data;
  const cs_insn * insn;
  gboolean in_leaf_func;

  in_leaf_func = FALSE;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (in_leaf_func && insn->id == X86_INS_RET)
    {
      gum_stalker_iterator_put_callout (iterator, store_xax, last_xax, NULL);
    }

    gum_stalker_iterator_keep (iterator);

    if (insn->id == X86_INS_XOR)
    {
      in_leaf_func = TRUE;

      gum_x86_writer_put_inc_reg (output->writer.x86, GUM_X86_EAX);
    }
  }
}

static void
store_xax (GumCpuContext * cpu_context,
           gpointer user_data)
{
  gsize * last_xax = user_data;

  *last_xax = GUM_CPU_CONTEXT_XAX (cpu_context);
}

typedef struct _CalloutStats CalloutStats;
typedef struct _ExecCtxReferenceScan ExecCtxReferenceScan;
typedef struct _ExerciseThread ExerciseThread;

struct _CalloutStats
{
  guint n_instrumented;
  guint n_callouts;
};

struct _ExecCtxReferenceScan
{
  GumStalker * stalker;
  GumThreadId thread_ids[2];
  GArray * exec_ctx_memory;
  GArray * code_ranges[2];
  gsize n_code_bytes;
  guint n_references;
  guint64 embedded_address;
  guint n_embedded_address_hits;
};

struct _ExerciseThread
{
  GumStalker * stalker;
  GumStalkerTransformer * transformer;
  GumFakeEventSink * sink;

  GThread * thread;
  GumThreadId thread_id;
  StalkerDummyChannel channel;
};

static void assert_generated_code_does_not_reference_exec_ctx (
    TestStalkerFixture * fixture);
static void instrument_first_blocks (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void count_callout (GumCpuContext * cpu_context, gpointer user_data);
static void embed_address (GumX86Writer * cw, gconstpointer address);
static void exercise_thread_start (ExerciseThread * self,
    GumStalker * stalker, GumStalkerTransformer * transformer,
    GumEventType mask);
static void exercise_thread_finish (ExerciseThread * self);
static gpointer run_exercise_thread (gpointer data);
static void park_exercise_thread (ExerciseThread * self);
static void exercise_generated_code (void);
static gint compare_ints (gconstpointer a, gconstpointer b);
static void scan_generated_code_from_other_thread (
    ExecCtxReferenceScan * scan);
static gpointer scan_generated_code (gpointer data);
static gboolean collect_range (const GumRangeDetails * details,
    gpointer user_data);
static gboolean scan_code_range (const GumRangeDetails * details,
    gpointer user_data);
static void count_embedded_address (ExecCtxReferenceScan * scan,
    const guint8 * code, gsize remaining);
static void check_literal (ExecCtxReferenceScan * scan, const guint8 * code,
    gsize remaining);
static void check_reference (ExecCtxReferenceScan * scan, guint64 location,
    guint64 value);
static gboolean jumps_over_literal (const cs_insn * insn, gsize remaining);

TESTCASE (generated_code_should_not_reference_exec_ctx)
{
  if (!_gum_stalker_generated_code_is_thread_agnostic ())
  {
    g_test_skip ("Generated code embeds its ExecCtx on this system");
    return;
  }

  assert_generated_code_does_not_reference_exec_ctx (fixture);
}

static void
assert_generated_code_does_not_reference_exec_ctx (
    TestStalkerFixture * fixture)
{
  CalloutStats stats = { 0, };
  GumStalkerTransformer * inner;
  ExerciseThread sharer;
  ExecCtxReferenceScan scan;
  guint i;

  inner = gum_stalker_transformer_make_from_callback (instrument_first_blocks,
      &stats, NULL);
  fixture->transformer = gum_stalker_transformer_make_cacheable (inner,
      "exec-ctx-scan", NULL, 0, GUM_STALKER_USER_DATA_EMBEDDED, NULL, NULL,
      NULL);
  g_object_unref (inner);
  fixture->sink->mask = GUM_CALL | GUM_RET | GUM_BLOCK;

  exercise_thread_start (&sharer, fixture->stalker, fixture->transformer,
      fixture->sink->mask);

  scan.stalker = fixture->stalker;
  scan.thread_ids[0] = gum_process_get_current_thread_id ();
  scan.thread_ids[1] = sharer.thread_id;
  scan.exec_ctx_memory = g_array_new (FALSE, FALSE, sizeof (GumMemoryRange));
  for (i = 0; i != G_N_ELEMENTS (scan.code_ranges); i++)
  {
    scan.code_ranges[i] =
        g_array_new (FALSE, FALSE, sizeof (GumMemoryRange));
  }
  scan.n_code_bytes = 0;
  scan.n_references = 0;
  scan.embedded_address = GPOINTER_TO_SIZE (
      GUM_FUNCPTR_TO_POINTER (count_callout));
  scan.n_embedded_address_hits = 0;

  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));
  exercise_generated_code ();
  gum_stalker_invalidate (fixture->stalker, compare_ints);
  exercise_generated_code ();
  scan_generated_code_from_other_thread (&scan);
  gum_stalker_unfollow_me (fixture->stalker);

  exercise_thread_finish (&sharer);

  g_assert_cmpuint (stats.n_callouts, !=, 0);
  g_assert_cmpuint (scan.exec_ctx_memory->len, ==, 6);
  g_assert_cmpuint (scan.code_ranges[0]->len, !=, 0);
  g_assert_cmpuint (scan.code_ranges[1]->len, ==, scan.code_ranges[0]->len);
  for (i = 0; i != scan.code_ranges[0]->len; i++)
  {
    const GumMemoryRange * expected =
        &g_array_index (scan.code_ranges[0], GumMemoryRange, i);
    const GumMemoryRange * actual =
        &g_array_index (scan.code_ranges[1], GumMemoryRange, i);

    g_assert_cmphex (actual->base_address, ==, expected->base_address);
    g_assert_cmphex (actual->size, ==, expected->size);
  }
  g_assert_cmpuint (scan.n_code_bytes, !=, 0);
  g_assert_cmpuint (scan.n_embedded_address_hits, !=, 0);
  g_assert_cmpuint (scan.n_references, ==, 0);

  for (i = 0; i != G_N_ELEMENTS (scan.code_ranges); i++)
    g_array_free (scan.code_ranges[i], TRUE);
  g_array_free (scan.exec_ctx_memory, TRUE);
}

static void
instrument_first_blocks (GumStalkerIterator * iterator,
                         GumStalkerOutput * output,
                         gpointer user_data)
{
  CalloutStats * stats = user_data;
  const cs_insn * insn;
  gboolean is_first_instruction = TRUE;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (is_first_instruction && stats->n_instrumented < 64)
    {
      gum_stalker_iterator_put_callout (iterator, count_callout, stats, NULL);
      embed_address (output->writer.x86,
          GUM_FUNCPTR_TO_POINTER (count_callout));
      gum_stalker_iterator_get_user_data_reg (iterator);
      gum_stalker_iterator_release_user_data_reg (iterator);
      stats->n_instrumented++;
    }

    gum_stalker_iterator_keep (iterator);

    is_first_instruction = FALSE;
  }
}

static void
count_callout (GumCpuContext * cpu_context,
               gpointer user_data)
{
  CalloutStats * stats = user_data;

  stats->n_callouts++;
}

static void
embed_address (GumX86Writer * cw,
               gconstpointer address)
{
  gconstpointer after_address = cw->code + 1;

  gum_x86_writer_put_jmp_short_label (cw, after_address);
  gum_x86_writer_put_bytes (cw, (const guint8 *) &address, sizeof (address));
  gum_x86_writer_put_label (cw, after_address);
}

static void
exercise_thread_start (ExerciseThread * self,
                       GumStalker * stalker,
                       GumStalkerTransformer * transformer,
                       GumEventType mask)
{
  self->stalker = stalker;
  self->transformer = transformer;
  self->sink = GUM_FAKE_EVENT_SINK (gum_fake_event_sink_new ());
  self->sink->mask = mask;

  sdc_init (&self->channel);
  self->thread = g_thread_new ("stalker-test-exerciser", run_exercise_thread,
      self);
  sdc_await_run_confirmation (&self->channel);
}

static void
exercise_thread_finish (ExerciseThread * self)
{
  sdc_put_unfollow_confirmation (&self->channel);
  g_thread_join (self->thread);

  sdc_finalize (&self->channel);
  g_object_unref (self->sink);
}

static gpointer
run_exercise_thread (gpointer data)
{
  ExerciseThread * self = data;

  self->thread_id = gum_process_get_current_thread_id ();

  gum_stalker_follow_me (self->stalker, self->transformer,
      GUM_EVENT_SINK (self->sink));
  exercise_generated_code ();
  park_exercise_thread (self);
  gum_stalker_unfollow_me (self->stalker);

  return NULL;
}

static GUM_NOINLINE void
park_exercise_thread (ExerciseThread * self)
{
  sdc_put_run_confirmation (&self->channel);
  sdc_await_unfollow_confirmation (&self->channel);
}

STALKED_CODE static void
exercise_generated_code (void)
{
  gint values[64];
  guint i;
  gchar * str;

  for (i = 0; i != G_N_ELEMENTS (values); i++)
    values[i] = (i * 7919) % G_N_ELEMENTS (values);

  qsort (values, G_N_ELEMENTS (values), sizeof (gint), compare_ints);

  str = g_strdup_printf ("%d", values[0]);
  g_free (str);

#ifdef HAVE_LINUX
  getppid ();
#endif
}

STALKED_CODE static gint
compare_ints (gconstpointer a,
              gconstpointer b)
{
  return *((const gint *) a) - *((const gint *) b);
}

static GUM_NOINLINE void
scan_generated_code_from_other_thread (ExecCtxReferenceScan * scan)
{
  g_thread_join (g_thread_new ("stalker-scan", scan_generated_code, scan));
}

static gpointer
scan_generated_code (gpointer data)
{
  ExecCtxReferenceScan * scan = data;
  guint i;

  for (i = 0; i != G_N_ELEMENTS (scan->thread_ids); i++)
  {
    _gum_stalker_enumerate_exec_ctx_memory (scan->stalker,
        scan->thread_ids[i], collect_range, scan->exec_ctx_memory);
  }

  for (i = 0; i != G_N_ELEMENTS (scan->thread_ids); i++)
  {
    _gum_stalker_enumerate_code (scan->stalker, scan->thread_ids[i],
        collect_range, scan->code_ranges[i]);
    _gum_stalker_enumerate_code (scan->stalker, scan->thread_ids[i],
        scan_code_range, scan);
  }

  return NULL;
}

static gboolean
collect_range (const GumRangeDetails * details,
               gpointer user_data)
{
  GArray * ranges = user_data;

  g_array_append_val (ranges, *details->range);

  return TRUE;
}

static gboolean
scan_code_range (const GumRangeDetails * details,
                 gpointer user_data)
{
  ExecCtxReferenceScan * scan = user_data;
  const guint8 * start = GSIZE_TO_POINTER (details->range->base_address);
  const gsize size = details->range->size;
  csh capstone;
  cs_insn * insn;
  const uint8_t * code;
  size_t remaining;
  uint64_t address;

  cs_arch_register_x86 ();
  cs_open (CS_ARCH_X86,
      (GLIB_SIZEOF_VOID_P == 8) ? CS_MODE_64 : CS_MODE_32, &capstone);
  cs_option (capstone, CS_OPT_DETAIL, CS_OPT_ON);
  insn = cs_malloc (capstone);

  code = start;
  remaining = size;
  address = details->range->base_address;
  while (remaining != 0)
  {
    const cs_x86 * x86;
    guint i;

    count_embedded_address (scan, code, remaining);

    if (!cs_disasm_iter (capstone, &code, &remaining, &address, insn))
    {
      check_literal (scan, code, remaining);
      code++;
      remaining--;
      address++;
      continue;
    }

    x86 = &insn->detail->x86;
    for (i = 0; i != x86->op_count; i++)
    {
      const cs_x86_op * op = &x86->operands[i];

      if (op->type == X86_OP_IMM)
      {
        check_reference (scan, insn->address, op->imm);
      }
      else if (op->type == X86_OP_MEM && op->mem.segment == X86_REG_INVALID)
      {
        if (op->mem.base == X86_REG_RIP)
        {
          check_reference (scan, insn->address,
              insn->address + insn->size + op->mem.disp);
        }
        else if (op->mem.base == X86_REG_INVALID &&
            op->mem.index == X86_REG_INVALID)
        {
          check_reference (scan, insn->address, (guint64) op->mem.disp);
        }
      }
    }

    if (jumps_over_literal (insn, remaining))
    {
      count_embedded_address (scan, code, remaining);
      check_literal (scan, code, remaining);
      code += sizeof (gpointer);
      remaining -= sizeof (gpointer);
      address += sizeof (gpointer);
    }
  }

  cs_free (insn, 1);
  cs_close (&capstone);

  scan->n_code_bytes += size;

  return TRUE;
}

static void
count_embedded_address (ExecCtxReferenceScan * scan,
                        const guint8 * code,
                        gsize remaining)
{
  gsize value;

  if (remaining < sizeof (value))
    return;

  memcpy (&value, code, sizeof (value));
  if (value == scan->embedded_address)
    scan->n_embedded_address_hits++;
}

static void
check_literal (ExecCtxReferenceScan * scan,
               const guint8 * code,
               gsize remaining)
{
#if GLIB_SIZEOF_VOID_P == 8
  guint64 value;

  if (remaining < sizeof (value))
    return;

  memcpy (&value, code, sizeof (value));
  check_reference (scan, GPOINTER_TO_SIZE (code), value);
#endif
}

static void
check_reference (ExecCtxReferenceScan * scan,
                 guint64 location,
                 guint64 value)
{
  guint i;

  for (i = 0; i != scan->exec_ctx_memory->len; i++)
  {
    const GumMemoryRange * r =
        &g_array_index (scan->exec_ctx_memory, GumMemoryRange, i);

    if (value >= r->base_address && value < r->base_address + r->size)
    {
      g_printerr ("Code at 0x%" G_GINT64_MODIFIER "x references ExecCtx "
          "memory at 0x%" G_GINT64_MODIFIER "x\n", location, value);
      scan->n_references++;
    }
  }
}

static gboolean
jumps_over_literal (const cs_insn * insn,
                    gsize remaining)
{
  const cs_x86 * x86 = &insn->detail->x86;

  return insn->id == X86_INS_JMP &&
      x86->op_count == 1 &&
      x86->operands[0].type == X86_OP_IMM &&
      x86->operands[0].imm ==
          (gint64) (insn->address + insn->size + sizeof (gpointer)) &&
      remaining >= sizeof (gpointer);
}

#ifdef HAVE_GLIBC

TESTCASE (generated_code_should_only_rely_on_cells_outliving_follow)
{
  gboolean can_unfollow_before_tls_teardown;

  can_unfollow_before_tls_teardown = gum_module_find_export_by_name (
      gum_process_get_libc_module (), "__call_tls_dtors") != 0;

  g_assert_cmpint (_gum_stalker_generated_code_is_thread_agnostic (), ==,
      can_unfollow_before_tls_teardown);
}

#endif

static void store_user_data_reg (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void read_released_user_data_reg (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void store_user_data_reg_with_callout (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void store_r12_and_r13 (GumCpuContext * cpu_context,
    gpointer user_data);

static gsize user_data_code_start;
static gsize user_data_code_end;

#if GLIB_SIZEOF_VOID_P == 8
# define GUM_TEST_REG_A r12
# define GUM_TEST_REG_B r13
static const guint8 user_data_reg_code[] = {
  0x90,
  0x41, 0x54,
  0x49, 0xc7, 0xc4, 0x29, 0x00, 0x00, 0x00,
  0x49, 0xff, 0xc4,
  0x4c, 0x89, 0xe0,
  0x41, 0x5c,
  0xc3
};
#else
# define GUM_TEST_REG_A esi
# define GUM_TEST_REG_B edi
static const guint8 user_data_reg_code[] = {
  0x90,
  0x56,
  0xbe, 0x29, 0x00, 0x00, 0x00,
  0x46,
  0x89, 0xf0,
  0x5e,
  0xc3
};
#endif

TESTCASE (user_data_reg_should_hold_user_data_across_instructions)
{
  static guint64 slots[2];
  StalkerTestFunc func;

  slots[1] = 0;
  fixture->transformer = gum_stalker_transformer_make_from_callback (
      store_user_data_reg, slots, NULL);

  func = (StalkerTestFunc) test_stalker_fixture_dup_code (fixture,
      user_data_reg_code, sizeof (user_data_reg_code));
  fixture->sink->mask = GUM_NOTHING;
  g_assert_cmpint (test_stalker_fixture_follow_and_invoke (fixture, func, 0),
      ==, 42);

  g_assert_cmphex (slots[1], ==, GPOINTER_TO_SIZE (slots));
}

TESTCASE (user_data_reg_should_not_clobber_target_registers)
{
  static guint64 slots[2];
  StalkerTestFunc func;

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      store_user_data_reg, slots, NULL);

  func = (StalkerTestFunc) test_stalker_fixture_dup_code (fixture,
      user_data_reg_code, sizeof (user_data_reg_code));
  fixture->sink->mask = GUM_NOTHING;
  g_assert_cmpint (test_stalker_fixture_follow_and_invoke (fixture, func, 0),
      ==, 42);
}

#if GLIB_SIZEOF_VOID_P == 8
static const guint8 both_regs_code[] = {
  0x90,                                     /* nop                */
  0x41, 0x54,                               /* push r12           */
  0x41, 0x55,                               /* push r13           */
  0x49, 0xc7, 0xc4, 0x28, 0x00, 0x00, 0x00, /* mov r12, 40        */
  0x49, 0xc7, 0xc5, 0x02, 0x00, 0x00, 0x00, /* mov r13, 2         */
  0x4b, 0x8d, 0x04, 0x2c,                   /* lea rax, [r12+r13] */
  0x41, 0x5d,                               /* pop r13            */
  0x41, 0x5c,                               /* pop r12            */
  0xc3                                      /* ret                */
};
#else
static const guint8 both_regs_code[] = {
  0x90,                                     /* nop                */
  0x56,                                     /* push esi           */
  0x57,                                     /* push edi           */
  0xbe, 0x28, 0x00, 0x00, 0x00,             /* mov esi, 40        */
  0xbf, 0x02, 0x00, 0x00, 0x00,             /* mov edi, 2         */
  0x8d, 0x04, 0x3e,                         /* lea eax, [esi+edi] */
  0x5f,                                     /* pop edi            */
  0x5e,                                     /* pop esi            */
  0xc3                                      /* ret                */
};
#endif

TESTCASE (user_data_reg_should_yield_to_insn_touching_both_regs)
{
  static guint64 slots[2];
  StalkerTestFunc func;

  slots[1] = 0;
  fixture->transformer = gum_stalker_transformer_make_from_callback (
      store_user_data_reg, slots, NULL);

  func = (StalkerTestFunc) test_stalker_fixture_dup_code (fixture,
      both_regs_code, sizeof (both_regs_code));
  fixture->sink->mask = GUM_NOTHING;
  g_assert_cmpint (test_stalker_fixture_follow_and_invoke (fixture, func, 0),
      ==, 42);

  g_assert_cmphex (slots[1], ==, GPOINTER_TO_SIZE (slots));
}

static void
store_user_data_reg (GumStalkerIterator * iterator,
                     GumStalkerOutput * output,
                     gpointer user_data)
{
  const cs_insn * insn;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    GumCpuReg reg = gum_stalker_iterator_get_user_data_reg (iterator);
    GumX86Reg writer_reg = gum_x86_reg_from_capstone (reg);

    gum_x86_writer_put_mov_reg_offset_ptr_reg (output->writer.x86,
        writer_reg, 8, writer_reg);
    gum_stalker_iterator_keep (iterator);
  }
}

#if GLIB_SIZEOF_VOID_P == 8
# define GUM_TEST_WRITER_REG_A GUM_X86_R12
# define GUM_TEST_WRITER_REG_B GUM_X86_R13
static const guint8 released_user_data_reg_code[] = {
  0x41, 0x54,
  0x41, 0x55,
  0x49, 0xc7, 0xc4, 0x1b, 0x00, 0x00, 0x00,
  0x49, 0xc7, 0xc5, 0x1c, 0x00, 0x00, 0x00,
  0x90,
  0x41, 0x5d,
  0x41, 0x5c,
  0xc3
};
#else
# define GUM_TEST_WRITER_REG_A GUM_X86_ESI
# define GUM_TEST_WRITER_REG_B GUM_X86_EDI
static const guint8 released_user_data_reg_code[] = {
  0x56,
  0x57,
  0xbe, 0x1b, 0x00, 0x00, 0x00,
  0xbf, 0x1c, 0x00, 0x00, 0x00,
  0x90,
  0x5f,
  0x5e,
  0xc3
};
#endif

TESTCASE (user_data_reg_should_hold_target_value_once_released)
{
  GumX86Reg reg = GUM_X86_NONE;
  StalkerTestFunc func;
  gint ret;

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      read_released_user_data_reg, &reg, NULL);

  func = (StalkerTestFunc) test_stalker_fixture_dup_code (fixture,
      released_user_data_reg_code, sizeof (released_user_data_reg_code));
  user_data_code_start = GPOINTER_TO_SIZE (fixture->code);
  user_data_code_end =
      user_data_code_start + sizeof (released_user_data_reg_code);
  fixture->sink->mask = GUM_NOTHING;
  ret = test_stalker_fixture_follow_and_invoke (fixture, func, 0);

  g_assert_true (reg == GUM_TEST_WRITER_REG_A || reg == GUM_TEST_WRITER_REG_B);
  g_assert_cmphex (ret, ==, (reg == GUM_TEST_WRITER_REG_B) ? 0x1c : 0x1b);
}

static void
read_released_user_data_reg (GumStalkerIterator * iterator,
                             GumStalkerOutput * output,
                             gpointer user_data)
{
  GumX86Reg * reg = user_data;
  const cs_insn * insn;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    gsize address = insn->address;

    if (address >= user_data_code_start && address < user_data_code_end &&
        insn->id == X86_INS_NOP)
    {
      *reg = gum_x86_reg_from_capstone (
          gum_stalker_iterator_get_user_data_reg (iterator));
      gum_stalker_iterator_release_user_data_reg (iterator);
      gum_x86_writer_put_mov_reg_reg (output->writer.x86, GUM_X86_XAX, *reg);
    }

    gum_stalker_iterator_keep (iterator);
  }
}

TESTCASE (callout_should_see_target_regs_while_held)
{
  static guint64 slots[4];
  StalkerTestFunc func;

  slots[2] = 0;
  fixture->transformer = gum_stalker_transformer_make_from_callback (
      store_user_data_reg_with_callout, slots, NULL);

  func = (StalkerTestFunc) test_stalker_fixture_dup_code (fixture,
      user_data_reg_code, sizeof (user_data_reg_code));
  user_data_code_start = GPOINTER_TO_SIZE (fixture->code);
  user_data_code_end = user_data_code_start + sizeof (user_data_reg_code);
  fixture->sink->mask = GUM_NOTHING;
  g_assert_cmpint (test_stalker_fixture_follow_and_invoke (fixture, func, 0),
      ==, 42);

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
    GumCpuReg reg;
    GumX86Reg writer_reg;

    if (address >= user_data_code_start && address < user_data_code_end)
    {
      reg = gum_stalker_iterator_get_user_data_reg (iterator);
      writer_reg = gum_x86_reg_from_capstone (reg);

      gum_x86_writer_put_mov_reg_offset_ptr_reg (output->writer.x86,
          writer_reg, 8,
          writer_reg);
      if (num_instructions == 4)
      {
        gum_stalker_iterator_put_callout (iterator, store_r12_and_r13, slots,
            NULL);
      }
      num_instructions++;
    }

    gum_stalker_iterator_keep (iterator);
  }
}

static void
store_r12_and_r13 (GumCpuContext * cpu_context,
                   gpointer user_data)
{
  guint64 * slots = user_data;

  slots[2] = cpu_context->GUM_TEST_REG_A;
  slots[3] = cpu_context->GUM_TEST_REG_B;
}

TESTCASE (transformer_should_be_able_to_skip_call)
{
  guint8 code_template[] =
  {
    0xb8, 0x14, 0x05, 0x00, 0x00, /* mov eax, 1300    */
    0xe8, 0x01, 0x00, 0x00, 0x00, /* call bump_number */
    0xc3,                         /* ret              */
    /* bump_number:                                   */
    0x83, 0xc0, 0x25,             /* add eax, 37      */
    0xc3,                         /* ret              */
  };
  StalkerTestFunc func;
  gint ret;

  func = (StalkerTestFunc) test_stalker_fixture_dup_code (fixture,
      code_template, sizeof (code_template));

  fixture->transformer = gum_stalker_transformer_make_from_callback (skip_call,
      func, NULL);

  ret = test_stalker_fixture_follow_and_invoke (fixture, func, 0);
  g_assert_cmpuint (ret, ==, 1300);
}

static void
skip_call (GumStalkerIterator * iterator,
           GumStalkerOutput * output,
           gpointer user_data)
{
  const guint8 * func_start = user_data;
  const cs_insn * insn;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (insn->address == GPOINTER_TO_SIZE (func_start + 5))
      continue;

    gum_stalker_iterator_keep (iterator);
  }
}

TESTCASE (transformer_should_be_able_to_replace_call_with_callout)
{
  guint8 code_template[] =
  {
    0xb8, 0x14, 0x05, 0x00, 0x00, /* mov eax, 1300    */
    0xe8, 0x01, 0x00, 0x00, 0x00, /* call bump_number */
    0xc3,                         /* ret              */
    /* bump_number:                                   */
    0x83, 0xc0, 0x25,             /* add eax, 37      */
    0xc3,                         /* ret              */
  };
  StalkerTestFunc func;
  gint ret;

  func = (StalkerTestFunc) test_stalker_fixture_dup_code (fixture,
      code_template, sizeof (code_template));

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      replace_call_with_callout, func, NULL);

  ret = test_stalker_fixture_follow_and_invoke (fixture, func, 0);
  g_assert_cmpuint (ret, ==, 0xc001);
}

static void
replace_call_with_callout (GumStalkerIterator * iterator,
                           GumStalkerOutput * output,
                           gpointer user_data)
{
  const guint8 * func_start = user_data;
  const cs_insn * insn;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (insn->address == GPOINTER_TO_SIZE (func_start + 5))
    {
      gum_stalker_iterator_put_callout (iterator, callout_set_cool, NULL, NULL);
      continue;
    }

    gum_stalker_iterator_keep (iterator);
  }
}

TESTCASE (transformer_should_be_able_to_replace_tailjump_with_callout)
{
  guint8 code_template[] =
  {
    0xb8, 0x14, 0x05, 0x00, 0x00, /* mov eax, 1300   */
    0xeb, 0x01,                   /* jmp bump_number */
    0x90,                         /* nop             */
    /* bump_number:                                  */
    0x83, 0xc0, 0x25,             /* add eax, 37     */
    0xc3,                         /* ret             */
  };
  StalkerTestFunc func;
  gint ret;

  func = (StalkerTestFunc) test_stalker_fixture_dup_code (fixture,
      code_template, sizeof (code_template));

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      replace_jmp_with_callout, func, NULL);

  ret = test_stalker_fixture_follow_and_invoke (fixture, func, 0);
  g_assert_cmpuint (ret, ==, 0xc001);
}

static void
replace_jmp_with_callout (GumStalkerIterator * iterator,
                          GumStalkerOutput * output,
                          gpointer user_data)
{
  const guint8 * func_start = user_data;
  const cs_insn * insn;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (insn->address == GPOINTER_TO_SIZE (func_start + 5))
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
  GUM_CPU_CONTEXT_XAX (cpu_context) = 0xc001;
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

TESTCASE (follow_me_should_take_effect_again_after_unfollow_me)
{
  guint calls = 0;
  gboolean saw_call_to_probe_target = FALSE;
  guint i;

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);
  gum_stalker_unfollow_me (fixture->stalker);
  g_assert_false (gum_stalker_is_following_me (fixture->stalker));

  fixture->sink->mask = GUM_CALL;
  gum_stalker_follow_me (fixture->stalker, NULL,
      GUM_EVENT_SINK (fixture->sink));
  probe_target (&calls);
  g_assert_true (gum_stalker_is_following_me (fixture->stalker));
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_false (gum_stalker_is_following_me (fixture->stalker));
  g_assert_cmpuint (calls, ==, 1);
  for (i = 0; i != fixture->sink->events->length; i++)
  {
    if (NTH_EVENT_AS_CALL (i)->target == GUM_FUNCPTR_TO_POINTER (probe_target))
      saw_call_to_probe_target = TRUE;
  }
  g_assert_true (saw_call_to_probe_target);
}

static const guint8 test_is_finished_code[] = {
  0x33, 0xc0, /* xor eax, eax */
  0xc3,       /* ret          */
};

TESTCASE (invalidation_for_current_thread_should_be_supported)
{
  TestIsFinishedFunc test_is_finished;
  InvalidationTransformContext ctx;

  test_is_finished = GUM_POINTER_TO_FUNCPTR (TestIsFinishedFunc,
      test_stalker_fixture_dup_code (fixture, test_is_finished_code,
          sizeof (test_is_finished_code)));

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
          insn->address == GPOINTER_TO_SIZE (ctx->target_function);

      if (in_target_function && ctx->n == 0)
      {
        gum_stalker_iterator_put_callout (iterator,
            invalidate_after_three_calls, ctx, NULL);
      }
    }

    if (insn->id == X86_INS_RET && in_target_function && ctx->n == 3)
    {
      gum_x86_writer_put_mov_reg_u32 (output->writer.x86, GUM_X86_EAX, TRUE);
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
  TestIsFinishedFunc test_is_finished;
  InvalidationTarget a, b;

  test_is_finished = GUM_POINTER_TO_FUNCPTR (TestIsFinishedFunc,
      test_stalker_fixture_dup_code (fixture, test_is_finished_code,
          sizeof (test_is_finished_code)));

  start_invalidation_target (&a, test_is_finished, fixture);
  start_invalidation_target (&b, test_is_finished, fixture);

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
                           gconstpointer target_function,
                           TestStalkerFixture * fixture)
{
  InvalidationTransformContext * ctx = &target->ctx;
  StalkerDummyChannel * channel = &target->channel;

  ctx->stalker = fixture->stalker;
  ctx->target_function = target_function;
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
  TestIsFinishedFunc test_is_finished =
      GUM_POINTER_TO_FUNCPTR (TestIsFinishedFunc, target->ctx.target_function);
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
          insn->address == GPOINTER_TO_SIZE (ctx->target_function);
      if (in_target_function)
        ctx->n++;
    }

    if (insn->id == X86_INS_RET && in_target_function && ctx->n > 1)
    {
      gum_x86_writer_put_mov_reg_u32 (output->writer.x86, GUM_X86_EAX, TRUE);
    }

    gum_stalker_iterator_keep (iterator);
  }
}

static const guint8 get_magic_number_code[] = {
  0xb8, 0x2a, 0x00, 0x00, 0x00, /* mov eax, 42 */
  0xc3,                         /* ret         */
};

TESTCASE (invalidation_should_allow_block_to_grow)
{
  GetMagicNumberFunc get_magic_number;
  InvalidationTransformContext ctx;

  get_magic_number = GUM_POINTER_TO_FUNCPTR (GetMagicNumberFunc,
      test_stalker_fixture_dup_code (fixture, get_magic_number_code,
          sizeof (get_magic_number_code)));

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
          insn->address == GPOINTER_TO_SIZE (ctx->target_function);
    }

    if (insn->id == X86_INS_RET && in_target_function)
    {
      guint increment_index;

      for (increment_index = 0; increment_index != ctx->n; increment_index++)
      {
        gum_x86_writer_put_inc_reg (output->writer.x86, GUM_X86_EAX);
      }
    }

    gum_stalker_iterator_keep (iterator);
  }
}

TESTCASE (invalidation_should_release_callouts_of_grown_block)
{
  GetMagicNumberFunc get_magic_number;
  CalloutInvalidationContext ctx;

  get_magic_number = GUM_POINTER_TO_FUNCPTR (GetMagicNumberFunc,
      test_stalker_fixture_dup_code (fixture, get_magic_number_code,
          sizeof (get_magic_number_code)));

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
    if (i == 0 && insn->address == GPOINTER_TO_SIZE (ctx->target_function))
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

#define SUM_MAGIC_NUMBERS_COUNT 10
#define SUM_MAGIC_NUMBERS_TARGET_OFFSET 23

static const guint8 sum_magic_numbers_code[] = {
  0x53,                         /* push xbx            */
  0x31, 0xdb,                   /* xor ebx, ebx        */
  0xba, SUM_MAGIC_NUMBERS_COUNT,
        0x00, 0x00, 0x00,       /* mov edx, count      */
  0xe8, 0x0a, 0x00, 0x00, 0x00, /* call get_magic      */
  0x01, 0xc3,                   /* add ebx, eax        */
  0xff, 0xca,                   /* dec edx             */
  0x75, 0xf5,                   /* jnz call get_magic  */
  0x89, 0xd8,                   /* mov eax, ebx        */
  0x5b,                         /* pop xbx             */
  0xc3,                         /* ret                 */
  0xb8, 0x2a, 0x00, 0x00, 0x00, /* get_magic: mov eax, 42 */
  0xc3,                         /* ret                 */
};

TESTCASE (invalidation_should_apply_to_linked_block_repeatedly)
{
  guint8 * code;
  GetMagicNumberFunc sum_magic_numbers;
  InvalidationTransformContext ctx;
  guint round;

  code = test_stalker_fixture_dup_code (fixture, sum_magic_numbers_code,
      sizeof (sum_magic_numbers_code));
  sum_magic_numbers = GUM_POINTER_TO_FUNCPTR (GetMagicNumberFunc, code);

  ctx.stalker = fixture->stalker;
  ctx.target_function = code + SUM_MAGIC_NUMBERS_TARGET_OFFSET;
  ctx.n = 0;

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      add_n_to_return_value, &ctx, NULL);

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);

  g_assert_cmpint (sum_magic_numbers (), ==, SUM_MAGIC_NUMBERS_COUNT * 42);

  for (round = 1; round != 20; round++)
  {
    ctx.n = round;
    gum_stalker_invalidate (fixture->stalker, ctx.target_function);
    g_assert_cmpint (sum_magic_numbers (), ==,
        SUM_MAGIC_NUMBERS_COUNT * (42 + round));
  }

  gum_stalker_unfollow_me (fixture->stalker);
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
          insn->address == GPOINTER_TO_SIZE (ctx->target_function);
    }

    if (insn->id == X86_INS_RET && in_target_function)
    {
      gum_x86_writer_put_add_reg_imm (output->writer.x86, GUM_X86_EAX,
          ctx->n);
    }

    gum_stalker_iterator_keep (iterator);
  }
}

TESTCASE (invalidation_should_allow_linked_block_to_grow)
{
  guint8 * code;
  GetMagicNumberFunc sum_magic_numbers;
  InvalidationTransformContext ctx;
  guint n;

  code = test_stalker_fixture_dup_code (fixture, sum_magic_numbers_code,
      sizeof (sum_magic_numbers_code));
  sum_magic_numbers = GUM_POINTER_TO_FUNCPTR (GetMagicNumberFunc, code);

  ctx.stalker = fixture->stalker;
  ctx.target_function = code + SUM_MAGIC_NUMBERS_TARGET_OFFSET;
  ctx.n = 0;

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      add_n_return_value_increments, &ctx, NULL);

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);

  g_assert_cmpint (sum_magic_numbers (), ==, SUM_MAGIC_NUMBERS_COUNT * 42);

  for (n = 1; n != 5; n++)
  {
    ctx.n = n;
    gum_stalker_invalidate (fixture->stalker, ctx.target_function);
    g_assert_cmpint (sum_magic_numbers (), ==,
        SUM_MAGIC_NUMBERS_COUNT * (42 + n));
    g_assert_cmpint (sum_magic_numbers (), ==,
        SUM_MAGIC_NUMBERS_COUNT * (42 + n));
  }

  gum_stalker_unfollow_me (fixture->stalker);
}

TESTCASE (invalidation_should_leave_next_block_intact)
{
  const guint8 code[] = {
    0x90,                         /* nop         */
    0xeb, 0x00,                   /* jmp short +0 */
    0xb8, 0x2a, 0x00, 0x00, 0x00, /* mov eax, 42 */
    0xc3,                         /* ret         */
  };
  guint8 * jump_to_magic_number_code;
  GetMagicNumberFunc jump_to_magic_number, get_magic_number;

  jump_to_magic_number_code =
      test_stalker_fixture_dup_code (fixture, code, sizeof (code));
  jump_to_magic_number = GUM_POINTER_TO_FUNCPTR (GetMagicNumberFunc,
      jump_to_magic_number_code);
  get_magic_number = GUM_POINTER_TO_FUNCPTR (GetMagicNumberFunc,
      jump_to_magic_number_code + 3);

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);

  g_assert_cmpint (jump_to_magic_number (), ==, 42);

  gum_stalker_invalidate (fixture->stalker, jump_to_magic_number);
  g_assert_cmpint (get_magic_number (), ==, 42);

  gum_stalker_unfollow_me (fixture->stalker);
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
                          TestStalkerFixture * fixture)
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
  GumX86Writer cw;
  const gchar * wait_lbl = "wait";
  const gchar * done_lbl = "done";

  page_size = gum_query_page_size ();
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  gum_x86_writer_init (&cw, code);

  gum_x86_writer_put_pushfx (&cw);
  gum_x86_writer_put_push_reg (&cw, GUM_X86_XAX);
  gum_x86_writer_put_push_reg (&cw, GUM_X86_XCX);
  gum_x86_writer_put_mov_reg_address (&cw, GUM_X86_XAX,
      GUM_ADDRESS (&self->phase));
  gum_x86_writer_put_mov_reg_reg_offset_ptr (&cw, GUM_X86_ECX, GUM_X86_XAX, 0);
  gum_x86_writer_put_cmp_reg_i32 (&cw, GUM_X86_ECX, BLOCKING_CALL_ARMED);
  gum_x86_writer_put_jcc_short_label (&cw, X86_INS_JNE, done_lbl, GUM_NO_HINT);
  gum_x86_writer_put_mov_reg_offset_ptr_u32 (&cw, GUM_X86_XAX, 0,
      BLOCKING_CALL_ENTERED);
  gum_x86_writer_put_label (&cw, wait_lbl);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (&cw, GUM_X86_ECX, GUM_X86_XAX, 0);
  gum_x86_writer_put_cmp_reg_i32 (&cw, GUM_X86_ECX, BLOCKING_CALL_ENTERED);
  gum_x86_writer_put_jcc_short_label (&cw, X86_INS_JE, wait_lbl, GUM_NO_HINT);
  gum_x86_writer_put_label (&cw, done_lbl);
  gum_x86_writer_put_pop_reg (&cw, GUM_X86_XCX);
  gum_x86_writer_put_pop_reg (&cw, GUM_X86_XAX);
  gum_x86_writer_put_popfx (&cw);
  gum_x86_writer_put_ret (&cw);

  gum_x86_writer_flush (&cw);
  gum_memory_mark_code (code, gum_x86_writer_offset (&cw));
  gum_x86_writer_clear (&cw);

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
  GumX86Writer * cw = output->writer.x86;
  guint i;
  const cs_insn * insn;

  for (i = 0; gum_stalker_iterator_next (iterator, &insn); i++)
  {
    if (i == 0 && insn->address == GUM_ADDRESS (blocking_call_target))
    {
      gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_XSP, GUM_X86_XSP,
          -GUM_RED_ZONE_SIZE);
      gum_x86_writer_put_call_address (cw, GUM_ADDRESS (self->blocker));
      gum_x86_writer_put_lea_reg_reg_offset (cw, GUM_X86_XSP, GUM_X86_XSP,
          GUM_RED_ZONE_SIZE);

      self->compilations++;
    }

    gum_stalker_iterator_keep (iterator);
  }
}

#define REROUTE_ROUNDS 1000
#define REROUTE_STORM_FLIPS 1000000
#define REROUTE_DEADLINE_SECONDS 60

static const guint8 reroute_code[] = {
  0xb8, 0x01, 0x00, 0x00, 0x00, /* mov eax, 1 */
  0xc3,                         /* ret        */
  0xcc, 0xcc,
  0xb8, 0x02, 0x00, 0x00, 0x00, /* mov eax, 2 */
  0xc3,                         /* ret        */
};

TESTCASE (entry_should_be_rerouted_while_executing)
{
  RerouteSpinner spinner = { 0, };
  guint8 * code;
  GThread * thread;
  guint round, flip;
  gint64 deadline;
  gint sightings;

  if (!gum_query_is_rwx_supported ())
  {
    g_print ("<skipping, code cannot be written while it runs> ");
    return;
  }

  code = test_stalker_fixture_dup_code (fixture, reroute_code,
      sizeof (reroute_code));
  spinner.stalker = fixture->stalker;
  spinner.original = GUM_POINTER_TO_FUNCPTR (RerouteFunc, code);
  spinner.replacement = GUM_POINTER_TO_FUNCPTR (RerouteFunc, code + 8);

  thread = g_thread_new ("stalker-test-reroute-spinner", run_reroute_spinner,
      &spinner);
  while (spinner.thread_id == 0)
    g_usleep (1000);

  deadline = g_get_monotonic_time () +
      (REROUTE_DEADLINE_SECONDS * G_USEC_PER_SEC);
  for (round = 0; round != REROUTE_ROUNDS; round++)
  {
    if (!reroute_and_await_sighting (&spinner, spinner.replacement,
          &spinner.seen_replacement, deadline) ||
        !reroute_and_await_sighting (&spinner, spinner.original,
          &spinner.seen_original, deadline))
    {
      break;
    }
  }

  sightings = g_atomic_int_get (&spinner.seen_original) +
      g_atomic_int_get (&spinner.seen_replacement);
  for (flip = 0; flip != REROUTE_STORM_FLIPS; flip++)
  {
    _gum_stalker_route_entry (spinner.stalker, spinner.thread_id,
        GUM_FUNCPTR_TO_POINTER (spinner.original),
        GUM_FUNCPTR_TO_POINTER (((flip % 2) == 0)
          ? spinner.replacement
          : spinner.original));
  }

  g_atomic_int_set (&spinner.stop, TRUE);
  g_thread_join (thread);

  g_assert_cmpuint (round, ==, REROUTE_ROUNDS);
  g_assert_cmpint (spinner.seen_original + spinner.seen_replacement, >,
      sightings);
  g_assert_cmpint (spinner.seen_other, ==, 0);
}

static gboolean
reroute_and_await_sighting (RerouteSpinner * spinner,
                            RerouteFunc target,
                            volatile gint * sightings,
                            gint64 deadline)
{
  gint previous = g_atomic_int_get (sightings);

  _gum_stalker_route_entry (spinner->stalker, spinner->thread_id,
      GUM_FUNCPTR_TO_POINTER (spinner->original),
      GUM_FUNCPTR_TO_POINTER (target));

  while (g_atomic_int_get (sightings) == previous &&
      g_get_monotonic_time () < deadline)
  {
    g_thread_yield ();
  }

  return g_atomic_int_get (sightings) != previous;
}

static gpointer
run_reroute_spinner (gpointer data)
{
  RerouteSpinner * self = data;

  gum_stalker_follow_me (self->stalker, NULL, NULL);

  self->original ();
  self->replacement ();
  self->thread_id = gum_process_get_current_thread_id ();

  while (!g_atomic_int_get (&self->stop))
  {
    switch (self->original ())
    {
      case 1:
        g_atomic_int_inc (&self->seen_original);
        break;
      case 2:
        g_atomic_int_inc (&self->seen_replacement);
        break;
      default:
        g_atomic_int_inc (&self->seen_other);
        break;
    }
  }

  gum_stalker_unfollow_me (self->stalker);

  return NULL;
}

#define CROSS_RANGE_CODE_SIZE ((8 * 1024 * 1024) + (128 * 1024))
#define CROSS_RANGE_SHORT_REACH (256 * 1024)
#define CROSS_RANGE_FULL_REACH ((gsize) G_MAXINT32)
#define CROSS_RANGE_FILLER_BLOCKS 96
#define CROSS_RANGE_FILLER_PADDING 2048
#define CROSS_RANGE_LINK_ROUNDS 100

#define TEST_TYPE_LINK_OBSERVER (test_link_observer_get_type ())
G_DECLARE_FINAL_TYPE (TestLinkObserver, test_link_observer, TEST,
                      LINK_OBSERVER, GObject)

struct _TestLinkObserver
{
  GObject parent;

  gconstpointer from;
  gconstpointer to;
  guint64 gate_visits;
  guint links;
};

static void test_link_observer_iface_init (gpointer g_iface,
    gpointer iface_data);
static void test_link_observer_increment_total (GumStalkerObserver * observer);
static void test_link_observer_notify_backpatch (GumStalkerObserver * observer,
    const GumBackpatch * backpatch, gsize size);

G_DEFINE_TYPE_EXTENDED (TestLinkObserver,
                        test_link_observer,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (GUM_TYPE_STALKER_OBSERVER,
                            test_link_observer_iface_init))

TESTCASE (store_should_run_code_across_ranges)
{
  test_cross_range_workload (fixture, 0);
}

TESTCASE (store_should_run_code_across_ranges_with_embedded_cells)
{
  test_cross_range_workload (fixture, CROSS_RANGE_EMBEDDED_CELLS);
}

TESTCASE (store_should_take_far_forms_beyond_jump_reach)
{
  test_cross_range_workload (fixture, CROSS_RANGE_BEYOND_REACH);
}

TESTCASE (store_should_take_far_forms_with_embedded_cells)
{
  test_cross_range_workload (fixture,
      CROSS_RANGE_EMBEDDED_CELLS | CROSS_RANGE_BEYOND_REACH);
}

TESTCASE (store_should_stay_private_with_embedded_cells)
{
  _gum_stalker_force_embedded_cells (fixture->stalker);
  invoke_flat (fixture, GUM_NOTHING);
}

static void
test_cross_range_workload (TestStalkerFixture * fixture,
                           CrossRangeFlags flags)
{
  GumStalker * stalker = fixture->stalker;
  CrossRangeWorkload w;
  GumMemoryRange excluded_range;
  TestLinkObserver * observer;
  GumThreadId thread_id;
  gint first, original, replacement, second, second_hit, rerouted, restored,
      excluded, user_data, after_invalidation, reroutable_after_invalidation,
      leaf_after_invalidation;
  guint ranges_before, ranges_after, i, linked;
  guint64 gate_visits_before, link_gate_visits;
#ifdef HAVE_LINUX
  gint plt_result = 0;
#endif

  cross_range_workload_init (&w);

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      pad_filler_and_hold_user_data, &w, NULL);
  _gum_stalker_set_code_range_size (stalker, CROSS_RANGE_CODE_SIZE);
  if ((flags & CROSS_RANGE_EMBEDDED_CELLS) != 0)
    _gum_stalker_force_embedded_cells (stalker);
  if ((flags & CROSS_RANGE_BEYOND_REACH) != 0)
    _gum_stalker_set_jump_reach (CROSS_RANGE_SHORT_REACH);
  gum_stalker_set_trust_threshold (stalker, 0);

  excluded_range.base_address = GUM_ADDRESS (w.excluded);
  excluded_range.size = 1;
  gum_stalker_exclude (stalker, &excluded_range);
#ifdef HAVE_LINUX
  if (w.plt_caller != NULL)
  {
    excluded_range.base_address = GUM_ADDRESS (w.plt_target);
    gum_stalker_exclude (stalker, &excluded_range);
  }
#endif

  observer = g_object_new (TEST_TYPE_LINK_OBSERVER, NULL);
  observer->from = w.linking_caller;
  observer->to = w.linked_callee;
  thread_id = gum_process_get_current_thread_id ();

  gum_stalker_follow_me (stalker, fixture->transformer, NULL);
  gum_stalker_set_observer (stalker, GUM_STALKER_OBSERVER (observer));

  w.call_slot = w.first_leaf;
  first = w.indirect_caller ();
  original = w.reroutable ();
  gum_stalker_prefetch (stalker, w.linking_caller, 0);
  ranges_before = _gum_stalker_count_code_ranges (stalker, thread_id);

  w.filler ();
  ranges_after = _gum_stalker_count_code_ranges (stalker, thread_id);

  replacement = w.replacement ();
  w.call_slot = w.second_leaf;
  second = w.indirect_caller ();
  second_hit = w.indirect_caller ();

  linked = 0;
  gate_visits_before = observer->gate_visits;
  for (i = 0; i != CROSS_RANGE_LINK_ROUNDS; i++)
    linked += w.linking_caller ();
  link_gate_visits = observer->gate_visits - gate_visits_before;

  excluded = w.excluding_caller ();
  user_data = w.user_data_func ();

  _gum_stalker_route_entry (stalker, thread_id, w.reroutable, w.replacement);
  rerouted = w.reroutable ();
  _gum_stalker_route_entry (stalker, thread_id, w.reroutable, w.reroutable);
  restored = w.reroutable ();

  gum_stalker_invalidate (stalker, w.indirect_caller);
  gum_stalker_invalidate (stalker, w.second_leaf);
  gum_stalker_invalidate (stalker, w.reroutable);
  after_invalidation = w.indirect_caller ();
  reroutable_after_invalidation = w.reroutable ();
  reroutable_after_invalidation += w.reroutable ();
  leaf_after_invalidation = w.second_leaf ();

#ifdef HAVE_LINUX
  if (w.plt_caller != NULL)
    plt_result = w.plt_caller ();
#endif

  gum_stalker_unfollow_me (stalker);

  _gum_stalker_set_jump_reach (CROSS_RANGE_FULL_REACH);

  g_assert_cmpuint (ranges_before, ==, 1);
  g_assert_cmpuint (ranges_after, ==, 2);
  g_assert_cmpint (first, ==, 8);
  g_assert_cmpint (original, ==, 3);
  g_assert_cmpint (replacement, ==, 4);
  g_assert_cmpint (second, ==, 10);
  g_assert_cmpint (second_hit, ==, 10);
  g_assert_cmpuint (linked, ==, 12 * CROSS_RANGE_LINK_ROUNDS);
  g_assert_cmpuint (observer->links, ==, 1);
  g_assert_cmpuint (link_gate_visits, <, CROSS_RANGE_LINK_ROUNDS / 2);
  g_assert_cmpint (excluded, ==, 6);
  g_assert_cmpint (user_data, ==, 42);
  g_assert_cmphex (w.slots[1], ==, GPOINTER_TO_SIZE (&w));
  g_assert_cmphex (w.slots[2], ==, 42);
  g_assert_cmphex (w.slots[3], !=, GPOINTER_TO_SIZE (&w));
  g_assert_cmpint (rerouted, ==, 4);
  g_assert_cmpint (restored, ==, 3);
  g_assert_cmpint (after_invalidation, ==, 10);
  g_assert_cmpint (reroutable_after_invalidation, ==, 6);
  g_assert_cmpint (leaf_after_invalidation, ==, 9);
#ifdef HAVE_LINUX
  if (w.plt_caller != NULL)
  {
    g_assert_cmpint (plt_result, ==, w.plt_expected);
    g_assert_false (w.plt_entry_compiled);
  }
  else
  {
    g_assert_false (w.plt_slots_present);
    g_print ("<no resolvable .plt.got/.plt.sec slots, skipping PLT slot> ");
  }
#endif

  g_object_unref (observer);
  cross_range_workload_clear (&w);
}

static void
cross_range_workload_init (CrossRangeWorkload * self)
{
  GumAddressSpec spec;
  GumX86Writer cw;
  guint i;
#ifdef HAVE_LINUX
  const gchar * plt_stub_lbl = "plt_stub";
#endif

  memset (self, 0, sizeof (CrossRangeWorkload));

#ifdef HAVE_LINUX
  find_plt_candidate (self);
#endif

  spec.near_address = gum_stalker_follow_me;
#ifdef HAVE_LINUX
  if (self->plt_entry != NULL)
    spec.near_address = self->plt_entry;
#endif
  spec.max_distance = G_MAXINT32 / 2;
  self->code_size = gum_query_page_size ();
  self->code = gum_memory_allocate_near (&spec, self->code_size,
      self->code_size, GUM_PAGE_RW);
  gum_x86_writer_init (&cw, self->code);

  self->first_leaf = put_constant_func (&cw, 7);
  self->second_leaf = put_constant_func (&cw, 9);
  self->reroutable = put_constant_func (&cw, 3);
  self->replacement = put_constant_func (&cw, 4);
  self->linked_callee = put_constant_func (&cw, 11);
  self->excluded = put_constant_func (&cw, 5);

  self->indirect_caller = GUM_POINTER_TO_FUNCPTR (CrossRangeFunc,
      gum_x86_writer_cur (&cw));
  gum_x86_writer_put_mov_reg_address (&cw, GUM_X86_XAX,
      GUM_ADDRESS (&self->call_slot));
  gum_x86_writer_put_call_reg_offset_ptr (&cw, GUM_X86_XAX, 0);
  gum_x86_writer_put_add_reg_imm (&cw, GUM_X86_EAX, 1);
  gum_x86_writer_put_ret (&cw);

  self->linking_caller = put_incrementing_caller (&cw, self->linked_callee);
  self->excluding_caller = put_incrementing_caller (&cw, self->excluded);

  self->user_data_func = GUM_POINTER_TO_FUNCPTR (CrossRangeFunc,
      gum_x86_writer_cur (&cw));
  self->user_data_start = cw.pc;
  gum_x86_writer_put_bytes (&cw, user_data_reg_code,
      sizeof (user_data_reg_code));
  self->user_data_end = cw.pc;

  self->filler = GUM_POINTER_TO_FUNCPTR (CrossRangeFunc,
      gum_x86_writer_cur (&cw));
  self->filler_start = cw.pc;
  for (i = 0; i != CROSS_RANGE_FILLER_BLOCKS; i++)
  {
    const guint8 jmp_to_next[] = { 0xeb, 0x00 };

    gum_x86_writer_put_nop (&cw);
    gum_x86_writer_put_bytes (&cw, jmp_to_next, sizeof (jmp_to_next));
  }
  gum_x86_writer_put_ret (&cw);
  self->filler_end = cw.pc;

#ifdef HAVE_LINUX
  if (self->plt_entry != NULL)
  {
    self->plt_caller = GUM_POINTER_TO_FUNCPTR (CrossRangeFunc,
        gum_x86_writer_cur (&cw));
# if GLIB_SIZEOF_VOID_P == 8
    gum_x86_writer_put_sub_reg_imm (&cw, GUM_X86_RSP, 8);
    gum_x86_writer_put_mov_reg_address (&cw, GUM_X86_RDI,
        GUM_ADDRESS (self->plt_buffer));
    gum_x86_writer_put_mov_reg_address (&cw, GUM_X86_RSI,
        GUM_ADDRESS (self->plt_buffer));
    gum_x86_writer_put_xor_reg_reg (&cw, GUM_X86_EDX, GUM_X86_EDX);
    gum_x86_writer_put_call_near_label (&cw, plt_stub_lbl);
    gum_x86_writer_put_add_reg_imm (&cw, GUM_X86_RSP, 8);
# else
    gum_x86_writer_put_sub_reg_imm (&cw, GUM_X86_ESP, 4);
    gum_x86_writer_put_push_u32 (&cw, 0);
    gum_x86_writer_put_push_u32 (&cw, GPOINTER_TO_SIZE (self->plt_buffer));
    gum_x86_writer_put_push_u32 (&cw, GPOINTER_TO_SIZE (self->plt_buffer));
    gum_x86_writer_put_call_near_label (&cw, plt_stub_lbl);
    gum_x86_writer_put_add_reg_imm (&cw, GUM_X86_ESP, 16);
# endif
    gum_x86_writer_put_ret (&cw);

    gum_x86_writer_put_label (&cw, plt_stub_lbl);
    gum_x86_writer_put_jmp_address (&cw, GUM_ADDRESS (self->plt_entry));
    g_assert_cmphex (*((guint8 *) gum_x86_writer_cur (&cw) - 5), ==, 0xe9);
  }
#endif

  gum_x86_writer_flush (&cw);
  g_assert_cmpuint (gum_x86_writer_offset (&cw), <=, self->code_size);
  gum_memory_mark_code (self->code, gum_x86_writer_offset (&cw));
  gum_x86_writer_clear (&cw);
}

static void
cross_range_workload_clear (CrossRangeWorkload * self)
{
  gum_memory_free (self->code, self->code_size);
}

static CrossRangeFunc
put_constant_func (GumX86Writer * cw,
                   guint32 value)
{
  CrossRangeFunc func;

  func = GUM_POINTER_TO_FUNCPTR (CrossRangeFunc, gum_x86_writer_cur (cw));
  gum_x86_writer_put_mov_reg_u32 (cw, GUM_X86_EAX, value);
  gum_x86_writer_put_ret (cw);

  return func;
}

static CrossRangeFunc
put_incrementing_caller (GumX86Writer * cw,
                         CrossRangeFunc callee)
{
  CrossRangeFunc func;

  func = GUM_POINTER_TO_FUNCPTR (CrossRangeFunc, gum_x86_writer_cur (cw));
  gum_x86_writer_put_call_address (cw, GUM_ADDRESS (callee));
  gum_x86_writer_put_add_reg_imm (cw, GUM_X86_EAX, 1);
  gum_x86_writer_put_ret (cw);

  return func;
}

#ifdef HAVE_LINUX

static const gchar * plt_candidate_names[] =
{
  "strlen", "strnlen", "strcmp", "strncmp", "strcasecmp", "strncasecmp",
  "strspn", "strcspn", "strpbrk", "strstr", "strchr", "strrchr", "memcmp",
  "bcmp", "memchr", "memset", "memcpy", "memmove", "wcslen", "getpid",
  "getppid", "getuid", "geteuid", "getgid", "getegid", "sched_yield",
  "pthread_self",
};

typedef gsize (* PltCandidateFunc) (gpointer a, gpointer b, gsize n);

static void
find_plt_candidate (CrossRangeWorkload * self)
{
  self->plt_entry = find_plt_entry (plt_candidate_names,
      G_N_ELEMENTS (plt_candidate_names), NULL, &self->plt_slots_present);
  if (self->plt_entry != NULL)
  {
    PltCandidateFunc func =
        GUM_POINTER_TO_FUNCPTR (PltCandidateFunc, self->plt_entry);

    self->plt_expected = (gint) func (self->plt_buffer, self->plt_buffer, 0);
    self->plt_target =
        gum_x86_reader_try_get_indirect_jump_target (self->plt_entry);
  }
}

static gpointer
find_plt_entry (const gchar ** names,
                guint n_names,
                GumAddress * got,
                gboolean * slots_present)
{
  PltSearch search;

  search.names = names;
  search.n_names = n_names;
  search.resolve_got = got != NULL;
  search.sections = g_array_new (FALSE, FALSE, sizeof (GumMemoryRange));
  search.slots = g_array_new (FALSE, FALSE, sizeof (gpointer *));
  search.got = 0;
  search.slots_present = FALSE;
  search.entry = NULL;
  search.entry_got = 0;

  gum_process_enumerate_modules (find_plt_candidate_in_module, &search);

  g_array_free (search.slots, TRUE);
  g_array_free (search.sections, TRUE);

  if (got != NULL)
    *got = search.entry_got;
  *slots_present = search.slots_present;

  return search.entry;
}

static gboolean
find_plt_candidate_in_module (GumModule * module,
                              gpointer user_data)
{
  PltSearch * search = user_data;
  GumElfModule * elf;
  guint i;

  g_array_set_size (search->sections, 0);
  gum_module_enumerate_sections (module, collect_plt_section,
      search->sections);
  if (search->sections->len == 0)
    return TRUE;

  elf = gum_elf_module_new_from_file (gum_module_get_path (module), NULL);
  g_assert_nonnull (elf);

  g_array_set_size (search->slots, 0);
  search->anchor = g_array_index (search->sections, GumMemoryRange, 0)
      .base_address;
  gum_elf_module_enumerate_sections (elf, compute_plt_section_bias, search);
  if (search->resolve_got)
    gum_elf_module_enumerate_dynamic_entries (elf, compute_plt_got, search);
  gum_elf_module_enumerate_relocations (elf, collect_plt_candidate_slot,
      search);
  g_object_unref (elf);

  for (i = 0; i != search->sections->len && search->entry == NULL; i++)
  {
    find_plt_candidate_in_section (search,
        &g_array_index (search->sections, GumMemoryRange, i));
  }

  return search->entry == NULL;
}

static gboolean
collect_plt_section (const GumSectionDetails * details,
                     gpointer user_data)
{
  GArray * sections = user_data;
  GumMemoryRange range;

  if (strcmp (details->name, ".plt.got") != 0 &&
      strcmp (details->name, ".plt.sec") != 0)
  {
    return TRUE;
  }

  range.base_address = details->address;
  range.size = details->size;
  g_array_append_val (sections, range);

  return TRUE;
}

static gboolean
compute_plt_section_bias (const GumElfSectionDetails * details,
                          gpointer user_data)
{
  PltSearch * search = user_data;

  if (strcmp (details->name, ".plt.got") != 0 &&
      strcmp (details->name, ".plt.sec") != 0)
  {
    return TRUE;
  }

  search->bias = search->anchor - details->address;

  return FALSE;
}

static gboolean
compute_plt_got (const GumElfDynamicEntryDetails * details,
                 gpointer user_data)
{
  PltSearch * search = user_data;

  if (details->tag != GUM_ELF_DYNAMIC_PLTGOT)
    return TRUE;

  search->got = details->val + search->bias;

  return FALSE;
}

static gboolean
collect_plt_candidate_slot (const GumElfRelocationDetails * details,
                            gpointer user_data)
{
  PltSearch * search = user_data;
  guint i;

  if (details->symbol == NULL || details->symbol->name == NULL)
    return TRUE;

  for (i = 0; i != search->n_names; i++)
  {
    if (strcmp (details->symbol->name, search->names[i]) == 0)
    {
      gpointer * slot =
          GSIZE_TO_POINTER (details->address + search->bias);

      g_array_append_val (search->slots, slot);
      break;
    }
  }

  return TRUE;
}

static void
find_plt_candidate_in_section (PltSearch * search,
                               const GumMemoryRange * section)
{
  guint8 * cur = GSIZE_TO_POINTER (section->base_address);
  guint8 * end = cur + section->size;

  while (cur < end)
  {
    gpointer target;
    GumAddress got;
    guint length;

    got = 0;
    target = gum_x86_reader_try_get_indirect_jump_target (cur);
    if (target == NULL && search->got != 0)
    {
      got = search->got;
      target = try_get_got_relative_jump_target (cur, got);
    }
    if (target != NULL)
    {
      guint i;

      search->slots_present = TRUE;

      for (i = 0; i != search->slots->len; i++)
      {
        if (*g_array_index (search->slots, gpointer *, i) == target)
        {
          search->entry = cur;
          search->entry_got = got;
          return;
        }
      }
    }

    length = gum_x86_reader_insn_length (cur);
    if (length == 0)
      return;
    cur += length;
  }
}

static gpointer
try_get_got_relative_jump_target (const guint8 * code,
                                  GumAddress got)
{
  gint32 offset;

  if (code[0] != 0xff)
    return NULL;

  switch (code[1])
  {
    case 0x63:
      offset = (gint8) code[2];
      break;
    case 0xa3:
      memcpy (&offset, code + 2, sizeof (offset));
      offset = GINT32_FROM_LE (offset);
      break;
    default:
      return NULL;
  }

  return *((gpointer *) GSIZE_TO_POINTER (got + offset));
}

#endif

static void
pad_filler_and_hold_user_data (GumStalkerIterator * iterator,
                               GumStalkerOutput * output,
                               gpointer user_data)
{
  CrossRangeWorkload * self = user_data;
  GumX86Writer * cw = output->writer.x86;
  const cs_insn * insn;
  guint n = 0;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (insn->address >= self->filler_start &&
        insn->address < self->filler_end &&
        insn->id == X86_INS_NOP)
    {
      gum_x86_writer_put_nop_padding (cw, CROSS_RANGE_FILLER_PADDING);
    }

    if (insn->address >= self->user_data_start &&
        insn->address < self->user_data_end)
    {
      GumX86Reg reg = gum_x86_reg_from_capstone (
          gum_stalker_iterator_get_user_data_reg (iterator));

      gum_x86_writer_put_mov_reg_offset_ptr_reg (cw, reg, 8, reg);
      if (n == 4)
      {
        gum_stalker_iterator_put_callout (iterator, store_r12_and_r13,
            self->slots, NULL);
      }
      n++;
    }

#ifdef HAVE_LINUX
    if (insn->address == GUM_ADDRESS (self->plt_entry))
      self->plt_entry_compiled = TRUE;
#endif

    gum_stalker_iterator_keep (iterator);
  }
}

static void
test_link_observer_class_init (TestLinkObserverClass * klass)
{
}

static void
test_link_observer_iface_init (gpointer g_iface,
                               gpointer iface_data)
{
  GumStalkerObserverInterface * iface = g_iface;

  iface->increment_total = test_link_observer_increment_total;
  iface->notify_backpatch = test_link_observer_notify_backpatch;
}

static void
test_link_observer_init (TestLinkObserver * self)
{
}

static void
test_link_observer_increment_total (GumStalkerObserver * observer)
{
  TEST_LINK_OBSERVER (observer)->gate_visits++;
}

static void
test_link_observer_notify_backpatch (GumStalkerObserver * observer,
                                     const GumBackpatch * backpatch,
                                     gsize size)
{
  TestLinkObserver * self = TEST_LINK_OBSERVER (observer);

  if (gum_stalker_backpatch_get_from (backpatch) == self->from &&
      gum_stalker_backpatch_get_to (backpatch) == self->to)
  {
    self->links++;
  }
}

#if GLIB_SIZEOF_VOID_P == 8

typedef struct _EmbeddedAddressScan EmbeddedAddressScan;
typedef guint (* EmbeddedAddressLeafFunc) (guint x);
typedef gsize (* RipRelativeFunc) (void);

struct _EmbeddedAddressScan
{
  GumStalker * stalker;
  GumThreadId thread_id;
  GumAddress code_start;
  GumAddress code_end;
  guint n_code_bytes;
  guint n_addresses;
};

static guint count_embedded_addresses (GumStalker * stalker);
static guint run_embedded_address_workload (EmbeddedAddressScan * scan);
static guint embedded_address_leaf_a (guint x);
static guint embedded_address_leaf_b (guint x);
static void scan_from_excluded_code (EmbeddedAddressScan * scan);
static gpointer scan_for_embedded_addresses (gpointer data);
static gboolean note_code_range (const GumRangeDetails * details,
    gpointer user_data);
static gboolean count_embedded_addresses_in_range (
    const GumRangeDetails * details, gpointer user_data);
static gboolean is_known_address (EmbeddedAddressScan * scan, guint64 value);
static void put_callout_per_block (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void put_rip_relative_operand (GumX86Writer * cw, const guint8 * code,
    guint size, GumAddress target, guint imm_size);

TESTCASE (slotted_code_should_not_embed_addresses)
{
  GumStalker * slotted;

  g_assert_cmpuint (count_embedded_addresses (fixture->stalker), !=, 0);

  slotted = gum_stalker_new ();
  _gum_stalker_force_slotted_code (slotted);
  g_assert_cmpuint (count_embedded_addresses (slotted), ==, 0);
  while (gum_stalker_garbage_collect (slotted))
    g_usleep (1000);
  g_object_unref (slotted);
}

TESTCASE (slotted_code_should_run_rip_relative_operands)
{
  const gsize page_size = gum_query_page_size ();
  const guint8 mov_rax[] = { 0x48, 0x8b, 0x05 };
  const guint8 add_rax[] = { 0x48, 0x03, 0x05 };
  const guint8 lea_rcx[] = { 0x48, 0x8d, 0x0d };
  const guint8 movzx_edx[] = { 0x0f, 0xb6, 0x15 };
  const guint8 mov_r12[] = { 0x4c, 0x8b, 0x25 };
  const guint8 mov_r13d[] = { 0x44, 0x8b, 0x2d };
  const guint8 cmp_dword[] = { 0x81, 0x3d };
  const guint8 push_qword[] = { 0xff, 0x35 };
  const guint8 call_qword[] = { 0xff, 0x15 };
  const guint32 cmp_imm = GUINT32_TO_LE (0x05060708);
  guint8 * page;
  guint64 * values;
  GumAddress callee;
  gconstpointer not_equal = GSIZE_TO_POINTER (1);
  GumX86Writer cw;
  RipRelativeFunc func;
  CalloutStats stats = { 0, };
  gsize expected, actual;

  page = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  values = (guint64 *) page;
  values[0] = G_GUINT64_CONSTANT (0x0102030405060708);

  gum_x86_writer_init (&cw, page + 64);
  callee = cw.pc;
  gum_x86_writer_put_mov_reg_u32 (&cw, GUM_X86_EAX, 1000);
  gum_x86_writer_put_ret (&cw);
  values[1] = callee;

  func = GUM_POINTER_TO_FUNCPTR (RipRelativeFunc, cw.code);
  gum_x86_writer_put_push_reg (&cw, GUM_X86_R12);
  gum_x86_writer_put_push_reg (&cw, GUM_X86_R13);
  put_rip_relative_operand (&cw, mov_rax, sizeof (mov_rax),
      GUM_ADDRESS (&values[0]), 0);
  put_rip_relative_operand (&cw, add_rax, sizeof (add_rax),
      GUM_ADDRESS (&values[0]), 0);
  put_rip_relative_operand (&cw, lea_rcx, sizeof (lea_rcx),
      GUM_ADDRESS (&values[0]), 0);
  gum_x86_writer_put_mov_reg_reg_ptr (&cw, GUM_X86_RCX, GUM_X86_RCX);
  gum_x86_writer_put_add_reg_reg (&cw, GUM_X86_RAX, GUM_X86_RCX);
  put_rip_relative_operand (&cw, movzx_edx, sizeof (movzx_edx),
      GUM_ADDRESS (&values[0]), 0);
  gum_x86_writer_put_add_reg_reg (&cw, GUM_X86_RAX, GUM_X86_RDX);
  put_rip_relative_operand (&cw, mov_r12, sizeof (mov_r12),
      GUM_ADDRESS (&values[0]), 0);
  gum_x86_writer_put_add_reg_reg (&cw, GUM_X86_RAX, GUM_X86_R12);
  put_rip_relative_operand (&cw, mov_r13d, sizeof (mov_r13d),
      GUM_ADDRESS (&values[0]) + 4, 0);
  gum_x86_writer_put_add_reg_reg (&cw, GUM_X86_RAX, GUM_X86_R13);
  put_rip_relative_operand (&cw, cmp_dword, sizeof (cmp_dword),
      GUM_ADDRESS (&values[0]), sizeof (cmp_imm));
  gum_x86_writer_put_bytes (&cw, (const guint8 *) &cmp_imm, sizeof (cmp_imm));
  gum_x86_writer_put_jcc_short_label (&cw, X86_INS_JNE, not_equal,
      GUM_NO_HINT);
  gum_x86_writer_put_add_reg_imm (&cw, GUM_X86_RAX, 1);
  gum_x86_writer_put_label (&cw, not_equal);
  put_rip_relative_operand (&cw, push_qword, sizeof (push_qword),
      GUM_ADDRESS (&values[0]), 0);
  gum_x86_writer_put_pop_reg (&cw, GUM_X86_RCX);
  gum_x86_writer_put_add_reg_reg (&cw, GUM_X86_RAX, GUM_X86_RCX);
  gum_x86_writer_put_mov_reg_reg (&cw, GUM_X86_RDX, GUM_X86_RAX);
  put_rip_relative_operand (&cw, call_qword, sizeof (call_qword),
      GUM_ADDRESS (&values[1]), 0);
  gum_x86_writer_put_add_reg_reg (&cw, GUM_X86_RAX, GUM_X86_RDX);
  gum_x86_writer_put_pop_reg (&cw, GUM_X86_R13);
  gum_x86_writer_put_pop_reg (&cw, GUM_X86_R12);
  gum_x86_writer_put_ret (&cw);
  gum_x86_writer_flush (&cw);
  gum_x86_writer_clear (&cw);
  gum_memory_mark_code (page, page_size);

  expected = func ();
  g_assert_cmphex (expected, ==, (5 * G_GUINT64_CONSTANT (0x0102030405060708))
      + 0x08 + 0x01020304 + 1 + 1000);

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      put_callout_per_block, &stats, NULL);
  _gum_stalker_force_slotted_code (fixture->stalker);

  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);
  actual = func ();
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmphex (actual, ==, expected);
  g_assert_cmpuint (stats.n_callouts, >=, 2);

  gum_memory_free (page, page_size);
}

static guint
count_embedded_addresses (GumStalker * stalker)
{
  GumStalkerTransformer * transformer;
  CalloutStats stats = { 0, };
  EmbeddedAddressScan scan;
  GumMemoryRange excluded;

  transformer = gum_stalker_transformer_make_from_callback (
      put_callout_per_block, &stats, NULL);

  excluded.base_address = GUM_ADDRESS (
      GUM_FUNCPTR_TO_POINTER (scan_from_excluded_code));
  excluded.size = 1;
  gum_stalker_exclude (stalker, &excluded);

  scan.stalker = stalker;
  scan.thread_id = gum_process_get_current_thread_id ();
  scan.code_start = G_MAXUINT64;
  scan.code_end = 0;
  scan.n_code_bytes = 0;
  scan.n_addresses = 0;

  gum_stalker_follow_me (stalker, transformer, NULL);
  run_embedded_address_workload (&scan);
  gum_stalker_unfollow_me (stalker);

  g_object_unref (transformer);

  g_assert_cmpuint (stats.n_callouts, !=, 0);
  g_assert_cmpuint (scan.n_code_bytes, !=, 0);

  return scan.n_addresses;
}

STALKED_CODE static guint
run_embedded_address_workload (EmbeddedAddressScan * scan)
{
  static EmbeddedAddressLeafFunc leaves[] = {
    embedded_address_leaf_a,
    embedded_address_leaf_b,
  };
  EmbeddedAddressLeafFunc * volatile table = leaves;
  guint i, acc = 0;

  for (i = 0; i != 4; i++)
  {
    acc = embedded_address_leaf_a (acc);
    acc = table[i & 1] (acc);
  }

  scan_from_excluded_code (scan);

  return acc;
}

STALKED_CODE static guint
embedded_address_leaf_a (guint x)
{
  return x * 3 + 1;
}

STALKED_CODE static guint
embedded_address_leaf_b (guint x)
{
  return x * 5 + 2;
}

static GUM_NOINLINE void
scan_from_excluded_code (EmbeddedAddressScan * scan)
{
  g_thread_join (g_thread_new ("stalker-scan", scan_for_embedded_addresses,
      scan));
}

static gpointer
scan_for_embedded_addresses (gpointer data)
{
  EmbeddedAddressScan * scan = data;

  _gum_stalker_enumerate_code (scan->stalker, scan->thread_id,
      note_code_range, scan);
  _gum_stalker_enumerate_code (scan->stalker, scan->thread_id,
      count_embedded_addresses_in_range, scan);

  return NULL;
}

static gboolean
note_code_range (const GumRangeDetails * details,
                 gpointer user_data)
{
  EmbeddedAddressScan * scan = user_data;
  const GumMemoryRange * range = details->range;

  scan->code_start = MIN (scan->code_start, range->base_address);
  scan->code_end = MAX (scan->code_end, range->base_address + range->size);

  return TRUE;
}

static gboolean
count_embedded_addresses_in_range (const GumRangeDetails * details,
                                   gpointer user_data)
{
  EmbeddedAddressScan * scan = user_data;
  csh capstone;
  cs_insn * insn;
  const uint8_t * code;
  size_t remaining;
  uint64_t address;

  cs_arch_register_x86 ();
  cs_open (CS_ARCH_X86, CS_MODE_64, &capstone);
  cs_option (capstone, CS_OPT_DETAIL, CS_OPT_ON);
  insn = cs_malloc (capstone);

  code = GSIZE_TO_POINTER (details->range->base_address);
  remaining = details->range->size;
  address = details->range->base_address;
  while (remaining != 0)
  {
    const cs_x86 * x86;
    guint i;

    if (!cs_disasm_iter (capstone, &code, &remaining, &address, insn))
    {
      code++;
      remaining--;
      address++;
      continue;
    }

    x86 = &insn->detail->x86;
    for (i = 0; i != x86->op_count; i++)
    {
      const cs_x86_op * op = &x86->operands[i];

      if (op->type == X86_OP_IMM && x86->encoding.imm_size == 8 &&
          is_known_address (scan, op->imm))
      {
        scan->n_addresses++;
      }
      else if (op->type == X86_OP_MEM && op->mem.base == X86_REG_RIP &&
          op->mem.disp == 0 && remaining >= sizeof (guint64))
      {
        guint64 literal;

        memcpy (&literal, code, sizeof (literal));
        if (is_known_address (scan, literal))
          scan->n_addresses++;
      }
    }
  }

  cs_free (insn, 1);
  cs_close (&capstone);

  scan->n_code_bytes += details->range->size;

  return TRUE;
}

static gboolean
is_known_address (EmbeddedAddressScan * scan,
                  guint64 value)
{
  const guint64 data_reach = 256 * 1024 * 1024;
  GumModule * module;

  if (value >= scan->code_start && value < scan->code_end + data_reach)
    return TRUE;

  module = gum_process_find_module_by_address (value);
  if (module == NULL)
    return FALSE;
  g_object_unref (module);

  return TRUE;
}

static void
put_callout_per_block (GumStalkerIterator * iterator,
                       GumStalkerOutput * output,
                       gpointer user_data)
{
  const cs_insn * insn;
  gboolean is_first_instruction = TRUE;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (is_first_instruction)
    {
      gum_stalker_iterator_put_callout (iterator, count_callout, user_data,
          NULL);
    }

    gum_stalker_iterator_keep (iterator);

    is_first_instruction = FALSE;
  }
}

static void
put_rip_relative_operand (GumX86Writer * cw,
                          const guint8 * code,
                          guint size,
                          GumAddress target,
                          guint imm_size)
{
  gint32 disp;

  gum_x86_writer_put_bytes (cw, code, size);
  disp = GINT32_TO_LE ((gint32) (target -
      (cw->pc + sizeof (disp) + imm_size)));
  gum_x86_writer_put_bytes (cw, (const guint8 *) &disp, sizeof (disp));
}

#endif

TESTCASE (conditional_branch_can_be_forced)
{
  test_forced_branch (fixture, 0x74, TRUE);
  test_forced_branch (fixture, 0x75, FALSE);
}

static void
test_forced_branch (TestStalkerFixture * fixture,
                    guint8 jcc_opcode,
                    gboolean taken_naturally)
{
  const guint8 code[] =
  {
    0x31, 0xc0,                   /* xor eax, eax */
    jcc_opcode, 0x06,             /* jcc taken    */
    0xb8, 0x01, 0x00, 0x00, 0x00, /* mov eax, 1   */
    0xc3,                         /* ret          */
    /* taken: */
    0xb8, 0x02, 0x00, 0x00, 0x00, /* mov eax, 2   */
    0xc3,                         /* ret          */
  };
  FlatFunc func;
  guint8 * branch;
  BranchForcingContext ctx;
  guint i;

  func = GUM_POINTER_TO_FUNCPTR (FlatFunc,
      test_stalker_fixture_dup_code (fixture, code, sizeof (code)));

  g_assert_cmpuint (func (), ==, taken_naturally ? 2 : 1);

  branch = fixture->code + 2;
  ctx.branch = GUM_ADDRESS (branch);
  ctx.target = taken_naturally ? branch + 2 : branch + 8;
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

TESTCASE (unconditional_jumps)
{
  invoke_jumpy (fixture, GUM_EXEC);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_INSN_COUNT + 5);
  GUM_ASSERT_CMPADDR (NTH_EXEC_EVENT_LOCATION (INVOKER_IMPL_OFFSET + 0),
      ==, fixture->code + 0);
  GUM_ASSERT_CMPADDR (NTH_EXEC_EVENT_LOCATION (INVOKER_IMPL_OFFSET + 1),
      ==, fixture->code + 2);
  GUM_ASSERT_CMPADDR (NTH_EXEC_EVENT_LOCATION (INVOKER_IMPL_OFFSET + 2),
      ==, fixture->code + 5);
  GUM_ASSERT_CMPADDR (NTH_EXEC_EVENT_LOCATION (INVOKER_IMPL_OFFSET + 3),
      ==, fixture->code + 7);
  GUM_ASSERT_CMPADDR (NTH_EXEC_EVENT_LOCATION (INVOKER_IMPL_OFFSET + 4),
      ==, fixture->code + 14);
}

static StalkerTestFunc
invoke_short_condy (TestStalkerFixture * fixture,
                    GumEventType mask,
                    gint arg)
{
  const guint8 code[] = {
    0x83, 0xf9, 0x2a,             /* cmp ecx, 42    */
    0x74, 0x05,                   /* jz +5          */
    0xe9, 0x06, 0x00, 0x00, 0x00, /* jmp dword +6   */

    0xb8, 0x39, 0x05, 0x00, 0x00, /* mov eax, 1337  */
    0xc3,                         /* ret            */

    0xb8, 0xcb, 0x04, 0x00, 0x00, /* mov eax, 1227  */
    0xc3,                         /* ret            */
  };
  StalkerTestFunc func;
  gint ret;

  func = GUM_POINTER_TO_FUNCPTR (StalkerTestFunc,
      test_stalker_fixture_dup_code (fixture, code, sizeof (code)));

  fixture->sink->mask = mask;
  ret = test_stalker_fixture_follow_and_invoke (fixture, func, arg);

  g_assert_cmpint (ret, ==, (arg == 42) ? 1337 : 1227);

  return func;
}

TESTCASE (short_conditional_jump_true)
{
  invoke_short_condy (fixture, GUM_EXEC, 42);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_INSN_COUNT + 4);
  GUM_ASSERT_CMPADDR (NTH_EXEC_EVENT_LOCATION (INVOKER_IMPL_OFFSET + 0),
      ==, fixture->code + 0);
  GUM_ASSERT_CMPADDR (NTH_EXEC_EVENT_LOCATION (INVOKER_IMPL_OFFSET + 1),
      ==, fixture->code + 3);
  GUM_ASSERT_CMPADDR (NTH_EXEC_EVENT_LOCATION (INVOKER_IMPL_OFFSET + 2),
      ==, fixture->code + 10);
  GUM_ASSERT_CMPADDR (NTH_EXEC_EVENT_LOCATION (INVOKER_IMPL_OFFSET + 3),
      ==, fixture->code + 15);
}

TESTCASE (short_conditional_jump_false)
{
  invoke_short_condy (fixture, GUM_EXEC, 43);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_INSN_COUNT + 5);
  GUM_ASSERT_CMPADDR (NTH_EXEC_EVENT_LOCATION (INVOKER_IMPL_OFFSET + 0),
      ==, fixture->code + 0);
  GUM_ASSERT_CMPADDR (NTH_EXEC_EVENT_LOCATION (INVOKER_IMPL_OFFSET + 1),
      ==, fixture->code + 3);
  GUM_ASSERT_CMPADDR (NTH_EXEC_EVENT_LOCATION (INVOKER_IMPL_OFFSET + 2),
      ==, fixture->code + 5);
  GUM_ASSERT_CMPADDR (NTH_EXEC_EVENT_LOCATION (INVOKER_IMPL_OFFSET + 3),
      ==, fixture->code + 16);
  GUM_ASSERT_CMPADDR (NTH_EXEC_EVENT_LOCATION (INVOKER_IMPL_OFFSET + 4),
      ==, fixture->code + 21);
}

static StalkerTestFunc
invoke_short_jcxz (TestStalkerFixture * fixture,
                   GumEventType mask,
                   gint arg)
{
  const guint8 code[] = {
    0xe3, 0x05,                   /* jecxz/jrcxz +5 */
    0xe9, 0x06, 0x00, 0x00, 0x00, /* jmp dword +6   */

    0xb8, 0x39, 0x05, 0x00, 0x00, /* mov eax, 1337  */
    0xc3,                         /* ret            */

    0xb8, 0xcb, 0x04, 0x00, 0x00, /* mov eax, 1227  */
    0xc3,                         /* ret            */
  };
  StalkerTestFunc func;
  gint ret;

  func = GUM_POINTER_TO_FUNCPTR (StalkerTestFunc,
      test_stalker_fixture_dup_code (fixture, code, sizeof (code)));

  fixture->sink->mask = mask;
  ret = test_stalker_fixture_follow_and_invoke (fixture, func, arg);

  g_assert_cmpint (ret, ==, (arg == 0) ? 1337 : 1227);

  return func;
}

TESTCASE (short_conditional_jcxz_true)
{
  invoke_short_jcxz (fixture, GUM_EXEC, 0);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_INSN_COUNT + 3);
  GUM_ASSERT_CMPADDR (NTH_EXEC_EVENT_LOCATION (INVOKER_IMPL_OFFSET + 0),
      ==, fixture->code + 0);
  GUM_ASSERT_CMPADDR (NTH_EXEC_EVENT_LOCATION (INVOKER_IMPL_OFFSET + 1),
      ==, fixture->code + 7);
  GUM_ASSERT_CMPADDR (NTH_EXEC_EVENT_LOCATION (INVOKER_IMPL_OFFSET + 2),
      ==, fixture->code + 12);
}

TESTCASE (short_conditional_jcxz_false)
{
  invoke_short_jcxz (fixture, GUM_EXEC, 0x11223344);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_INSN_COUNT + 4);
  GUM_ASSERT_CMPADDR (NTH_EXEC_EVENT_LOCATION (INVOKER_IMPL_OFFSET + 0),
      ==, fixture->code + 0);
  GUM_ASSERT_CMPADDR (NTH_EXEC_EVENT_LOCATION (INVOKER_IMPL_OFFSET + 1),
      ==, fixture->code + 2);
  GUM_ASSERT_CMPADDR (NTH_EXEC_EVENT_LOCATION (INVOKER_IMPL_OFFSET + 2),
      ==, fixture->code + 13);
  GUM_ASSERT_CMPADDR (NTH_EXEC_EVENT_LOCATION (INVOKER_IMPL_OFFSET + 3),
      ==, fixture->code + 18);
}

TESTCASE (short_loop_true)
{
  invoke_short_loop (fixture, GUM_EXEC, 2);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_INSN_COUNT + 3);
  GUM_ASSERT_CMPADDR (NTH_EXEC_EVENT_LOCATION (INVOKER_IMPL_OFFSET + 0),
      ==, fixture->code + 0);
  GUM_ASSERT_CMPADDR (NTH_EXEC_EVENT_LOCATION (INVOKER_IMPL_OFFSET + 1),
      ==, fixture->code + 7);
  GUM_ASSERT_CMPADDR (NTH_EXEC_EVENT_LOCATION (INVOKER_IMPL_OFFSET + 2),
      ==, fixture->code + 12);
}

TESTCASE (short_loop_false)
{
  invoke_short_loop (fixture, GUM_EXEC, 1);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_INSN_COUNT + 4);
  GUM_ASSERT_CMPADDR (NTH_EXEC_EVENT_LOCATION (INVOKER_IMPL_OFFSET + 0),
      ==, fixture->code + 0);
  GUM_ASSERT_CMPADDR (NTH_EXEC_EVENT_LOCATION (INVOKER_IMPL_OFFSET + 1),
      ==, fixture->code + 2);
  GUM_ASSERT_CMPADDR (NTH_EXEC_EVENT_LOCATION (INVOKER_IMPL_OFFSET + 2),
      ==, fixture->code + 13);
  GUM_ASSERT_CMPADDR (NTH_EXEC_EVENT_LOCATION (INVOKER_IMPL_OFFSET + 3),
      ==, fixture->code + 18);
}

static StalkerTestFunc
invoke_short_loop (TestStalkerFixture * fixture,
                   GumEventType mask,
                   gint arg)
{
  const guint8 code[] = {
    0xe2, 0x05,                   /* loop +5        */
    0xe9, 0x06, 0x00, 0x00, 0x00, /* jmp dword +6   */

    0xb8, 0x39, 0x05, 0x00, 0x00, /* mov eax, 1337  */
    0xc3,                         /* ret            */

    0xb8, 0xcb, 0x04, 0x00, 0x00, /* mov eax, 1227  */
    0xc3,                         /* ret            */
  };
  StalkerTestFunc func;
  gint ret;

  func = GUM_POINTER_TO_FUNCPTR (StalkerTestFunc,
      test_stalker_fixture_dup_code (fixture, code, sizeof (code)));

  fixture->sink->mask = mask;
  ret = test_stalker_fixture_follow_and_invoke (fixture, func, arg);

  g_assert_cmpint (ret, ==, (arg == 2) ? 1337 : 1227);

  return func;
}

#if GLIB_SIZEOF_VOID_P == 8
TESTCASE (short_loop_with_address_size_prefix)
{
  const guint8 code[] = {
    0x48, 0xb9, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
                                  /* mov rcx, 0x100000001     */
    0x67, 0xe2, 0x05,             /* loop +5 (32-bit counter) */
    0xe9, 0x06, 0x00, 0x00, 0x00, /* jmp dword +6             */

    0xb8, 0x39, 0x05, 0x00, 0x00, /* mov eax, 1337            */
    0xc3,                         /* ret                      */

    0xb8, 0xcb, 0x04, 0x00, 0x00, /* mov eax, 1227            */
    0xc3,                         /* ret                      */
  };
  StalkerTestFunc func;
  gint ret;

  func = GUM_POINTER_TO_FUNCPTR (StalkerTestFunc,
      test_stalker_fixture_dup_code (fixture, code, sizeof (code)));

  fixture->sink->mask = GUM_EXEC;
  ret = test_stalker_fixture_follow_and_invoke (fixture, func, 0);

  g_assert_cmpint (ret, ==, 1227);
}
#endif

static StalkerTestFunc
invoke_long_condy (TestStalkerFixture * fixture,
                   GumEventType mask,
                   gint arg)
{
  const guint8 code[] = {
    0xe9, 0x0c, 0x01, 0x00, 0x00,         /* jmp +268             */

    0xb8, 0x39, 0x05, 0x00, 0x00,         /* mov eax, 1337        */
    0xc3,                                 /* ret                  */

    0xb8, 0xcb, 0x04, 0x00, 0x00,         /* mov eax, 1227        */
    0xc3,                                 /* ret                  */

    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,

    0x81, 0xc1, 0xff, 0xff, 0xff, 0xff,   /* add ecx, G_MAXUINT32 */
    0x0f, 0x83, 0xee, 0xfe, 0xff, 0xff,   /* jnc dword -274       */
    0xe9, 0xe3, 0xfe, 0xff, 0xff,         /* jmp dword -285       */
  };
  StalkerTestFunc func;
  gint ret;

  g_assert_true (arg == FALSE || arg == TRUE);

  func = GUM_POINTER_TO_FUNCPTR (StalkerTestFunc,
      test_stalker_fixture_dup_code (fixture, code, sizeof (code)));

  fixture->sink->mask = mask;
  ret = test_stalker_fixture_follow_and_invoke (fixture, func, arg);

  g_assert_cmpint (ret, ==, (arg == TRUE) ? 1337 : 1227);

  return func;
}

TESTCASE (long_conditional_jump)
{
  invoke_long_condy (fixture, GUM_EXEC, TRUE);
  invoke_long_condy (fixture, GUM_EXEC, FALSE);
}

#if GLIB_SIZEOF_VOID_P == 4
# define FOLLOW_RETURN_EXTRA_INSN_COUNT 2
#elif GLIB_SIZEOF_VOID_P == 8
# if GUM_NATIVE_ABI_IS_WINDOWS
#  define FOLLOW_RETURN_EXTRA_INSN_COUNT 3
# else
#  define FOLLOW_RETURN_EXTRA_INSN_COUNT 1
# endif
#endif

TESTCASE (follow_return)
{
  fixture->sink->mask = GUM_EXEC;

  invoke_follow_return_code (fixture);

  g_assert_cmpuint (fixture->sink->events->length,
      ==, 5 + FOLLOW_RETURN_EXTRA_INSN_COUNT);
}

static void
invoke_follow_return_code (TestStalkerFixture * fixture)
{
  GumAddressSpec spec;
  guint8 * code;
  gsize page_size;
  GumX86Writer cw;
#if GLIB_SIZEOF_VOID_P == 4
  guint align_correction_follow = 12;
  guint align_correction_unfollow = 8;
#else
  guint align_correction_follow = 0;
  guint align_correction_unfollow = 8;
#endif
  const gchar * start_following_lbl = "start_following";
  GCallback invoke_func;

  spec.near_address = gum_stalker_follow_me;
  spec.max_distance = G_MAXINT32 / 2;

  page_size = gum_query_page_size ();
  code = gum_memory_allocate_near (&spec, page_size, page_size, GUM_PAGE_RW);

  gum_x86_writer_init (&cw, code);

  gum_x86_writer_put_call_near_label (&cw, start_following_lbl);
  gum_x86_writer_put_nop (&cw);
  gum_x86_writer_put_sub_reg_imm (&cw, GUM_X86_XSP, align_correction_unfollow);
  gum_x86_writer_put_call_address_with_arguments (&cw, GUM_CALL_CAPI,
      GUM_ADDRESS (gum_stalker_unfollow_me), 1,
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->stalker));
  gum_x86_writer_put_add_reg_imm (&cw, GUM_X86_XSP, align_correction_unfollow);
  gum_x86_writer_put_ret (&cw);

  gum_x86_writer_put_label (&cw, start_following_lbl);
  gum_x86_writer_put_sub_reg_imm (&cw, GUM_X86_XSP, align_correction_follow);
  gum_x86_writer_put_call_address_with_arguments (&cw, GUM_CALL_CAPI,
      GUM_ADDRESS (gum_stalker_follow_me), 3,
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->stalker),
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->transformer),
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->sink));
  gum_x86_writer_put_add_reg_imm (&cw, GUM_X86_XSP, align_correction_follow);
  gum_x86_writer_put_ret (&cw);

  gum_x86_writer_flush (&cw);
  gum_memory_mark_code (cw.base, gum_x86_writer_offset (&cw));
  gum_x86_writer_clear (&cw);

  invoke_func = GUM_POINTER_TO_FUNCPTR (GCallback, code);
  invoke_func ();

  gum_memory_free (code, page_size);
}

TESTCASE (follow_stdcall)
{
  const guint8 stdcall_code[] =
  {
    0x68, 0xef, 0xbe, 0x00, 0x00, /* push dword 0xbeef */
    0xe8, 0x02, 0x00, 0x00, 0x00, /* call func         */
    0xc3,                         /* ret               */
    0xcc,                         /* int3              */

  /* func: */
    0x8b, 0x44, 0x24,             /* mov eax, [esp+X]  */
          sizeof (gpointer),
    0xc2, sizeof (gpointer), 0x00 /* ret X             */
  };
  StalkerTestFunc func;
  gint ret;

  func = GUM_POINTER_TO_FUNCPTR (StalkerTestFunc,
      test_stalker_fixture_dup_code (fixture, stdcall_code,
          sizeof (stdcall_code)));

  fixture->sink->mask = GUM_EXEC;
  ret = test_stalker_fixture_follow_and_invoke (fixture, func, 0);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_INSN_COUNT + 5);

  g_assert_cmpint (ret, ==, 0xbeef);
}

TESTCASE (follow_repne_ret)
{
  const guint8 repne_ret_code[] =
  {
    0xb8, 0xef, 0xbe, 0x00, 0x00, /* mov eax, 0xbeef     */
    0xf2, 0xc3,                   /* repne ret           */
    0xcc,                         /* int3                */
  };
  StalkerTestFunc func;
  gint ret;

  func = GUM_POINTER_TO_FUNCPTR (StalkerTestFunc,
      test_stalker_fixture_dup_code (fixture, repne_ret_code,
          sizeof (repne_ret_code)));

  fixture->sink->mask = GUM_EXEC;
  ret = test_stalker_fixture_follow_and_invoke (fixture, func, 0);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_INSN_COUNT + 2);

  g_assert_cmpint (ret, ==, 0xbeef);
}

TESTCASE (follow_repne_jb)
{
  const guint8 repne_jb_code[] =
  {
    0x68, 0xef, 0xbe, 0x00, 0x00, /* push dword 0xbeef   */
    0xb8, 0xff, 0x00, 0x00, 0x00, /* mov eax, 0xff       */
    0xb9, 0xfe, 0x00, 0x00, 0x00, /* mov ecx, 0xfe       */
    0x3b, 0xc8,                   /* cmp ecx, eax        */
    0xf2, 0x72, 0x02,             /* repne jb short func */
    0xc3,                         /* ret                 */
    0xcc,                         /* int3                */

                                  /* func:               */
    0x58,                         /* pop eax             */
    0xc3,                         /* ret                 */
  };
  StalkerTestFunc func;
  gint ret;

  func = GUM_POINTER_TO_FUNCPTR (StalkerTestFunc,
      test_stalker_fixture_dup_code (fixture, repne_jb_code,
          sizeof (repne_jb_code)));

  g_assert_cmpint (func (0), ==, 0xbeef);

  fixture->sink->mask = GUM_EXEC;
  ret = test_stalker_fixture_follow_and_invoke (fixture, func, 0);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_INSN_COUNT + 7);

  g_assert_cmpint (ret, ==, 0xbeef);
}

#if GLIB_SIZEOF_VOID_P == 4
#define UNFOLLOW_DEEP_EXTRA_INSN_COUNT 1
#elif GLIB_SIZEOF_VOID_P == 8
# if GUM_NATIVE_ABI_IS_WINDOWS
#  define UNFOLLOW_DEEP_EXTRA_INSN_COUNT 2
# else
#  define UNFOLLOW_DEEP_EXTRA_INSN_COUNT 0
# endif
#endif

TESTCASE (unfollow_deep)
{
  fixture->sink->mask = GUM_EXEC;

  invoke_unfollow_deep_code (fixture);

  g_assert_cmpuint (fixture->sink->events->length,
      ==, 7 + UNFOLLOW_DEEP_EXTRA_INSN_COUNT);
}

static void
invoke_unfollow_deep_code (TestStalkerFixture * fixture)
{
  GumAddressSpec spec;
  guint8 * code;
  gsize page_size;
  GumX86Writer cw;
#if GLIB_SIZEOF_VOID_P == 4
  guint align_correction_follow = 0;
  guint align_correction_unfollow = 12;
#else
  guint align_correction_follow = 8;
  guint align_correction_unfollow = 0;
#endif
  const gchar * func_a_lbl = "func_a";
  const gchar * func_b_lbl = "func_b";
  const gchar * func_c_lbl = "func_c";
  GCallback invoke_func;

  spec.near_address = gum_stalker_follow_me;
  spec.max_distance = G_MAXINT32 / 2;

  page_size = gum_query_page_size ();
  code = gum_memory_allocate_near (&spec, page_size, page_size, GUM_PAGE_RW);

  gum_x86_writer_init (&cw, code);

  gum_x86_writer_put_sub_reg_imm (&cw, GUM_X86_XSP, align_correction_follow);
  gum_x86_writer_put_call_address_with_arguments (&cw, GUM_CALL_CAPI,
      GUM_ADDRESS (gum_stalker_follow_me), 3,
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->stalker),
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->transformer),
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->sink));
  gum_x86_writer_put_add_reg_imm (&cw, GUM_X86_XSP, align_correction_follow);
  gum_x86_writer_put_call_near_label (&cw, func_a_lbl);
  gum_x86_writer_put_ret (&cw);

  gum_x86_writer_put_label (&cw, func_a_lbl);
  gum_x86_writer_put_call_near_label (&cw, func_b_lbl);
  gum_x86_writer_put_ret (&cw);

  gum_x86_writer_put_label (&cw, func_b_lbl);
  gum_x86_writer_put_call_near_label (&cw, func_c_lbl);
  gum_x86_writer_put_ret (&cw);

  gum_x86_writer_put_label (&cw, func_c_lbl);
  gum_x86_writer_put_sub_reg_imm (&cw, GUM_X86_XSP, align_correction_unfollow);
  gum_x86_writer_put_call_address_with_arguments (&cw, GUM_CALL_CAPI,
      GUM_ADDRESS (gum_stalker_unfollow_me), 1,
      GUM_ARG_ADDRESS, GUM_ADDRESS (fixture->stalker));
  gum_x86_writer_put_add_reg_imm (&cw, GUM_X86_XSP, align_correction_unfollow);
  gum_x86_writer_put_ret (&cw);

  gum_x86_writer_flush (&cw);
  gum_memory_mark_code (cw.base, gum_x86_writer_offset (&cw));
  gum_x86_writer_clear (&cw);

  invoke_func = GUM_POINTER_TO_FUNCPTR (GCallback, code);
  invoke_func ();

  gum_memory_free (code, page_size);
}

TESTCASE (call_followed_by_junk)
{
  const guint8 code[] =
  {
    0xe8, 0x05, 0x00, 0x00, 0x00, /* call func         */
    0xff, 0xff, 0xff, 0xff, 0xff, /* <junk>            */
    0x58,                         /* pop eax           */
    0x68, 0xef, 0xbe, 0x00, 0x00, /* push dword 0xbeef */
    0x58,                         /* pop eax           */
    0xc3                          /* ret               */
  };
  StalkerTestFunc func;
  gint ret;

  func = GUM_POINTER_TO_FUNCPTR (StalkerTestFunc,
      test_stalker_fixture_dup_code (fixture, code, sizeof (code)));

  fixture->sink->mask = GUM_EXEC;
  ret = test_stalker_fixture_follow_and_invoke (fixture, func, 0);

  g_assert_cmpuint (fixture->sink->events->length,
      ==, INVOKER_INSN_COUNT + 5);

  g_assert_cmpint (ret, ==, 0xbeef);
}

typedef struct _CallTemplate CallTemplate;

struct _CallTemplate
{
  const guint8 * code_template;
  guint code_size;
  guint call_site_offset;
  guint target_mov_offset;
  guint target_address_offset;
  gboolean target_address_offset_points_directly_to_function;
  guint target_func_offset;
  gint target_func_immediate_fixup;
  guint instruction_count;
  guint ia32_padding_instruction_count;
  gboolean enable_probe;
};

static void probe_template_func_invocation (GumCallDetails * details,
    gpointer user_data);

static StalkerTestFunc
invoke_call_from_template (TestStalkerFixture * fixture,
                           const CallTemplate * call_template)
{
  guint8 * code;
  StalkerTestFunc func;
  gpointer target_func_address;
  gsize target_actual_address;
  guint expected_insn_count;
  gint ret;
  GumProbeId probe_id;

  code = test_stalker_fixture_dup_code (fixture,
      call_template->code_template, call_template->code_size);
  func = GUM_POINTER_TO_FUNCPTR (StalkerTestFunc, code);

  gum_mprotect (code, call_template->code_size, GUM_PAGE_RW);

  target_func_address = code + call_template->target_func_offset;
  if (call_template->target_address_offset_points_directly_to_function)
    target_actual_address = GPOINTER_TO_SIZE (target_func_address);
  else
    target_actual_address = GPOINTER_TO_SIZE (&target_func_address);
  *((gsize *) (code + call_template->target_address_offset)) =
      target_actual_address + call_template->target_func_immediate_fixup;

#if GLIB_SIZEOF_VOID_P == 8
  if (call_template->target_mov_offset != 0)
    *(code + call_template->target_mov_offset - 1) = 0x48;
#endif

  gum_memory_mark_code (code, call_template->code_size);

  expected_insn_count = INVOKER_INSN_COUNT + call_template->instruction_count;
#if GLIB_SIZEOF_VOID_P == 4
  expected_insn_count += call_template->ia32_padding_instruction_count;
#endif

  fixture->sink->mask = GUM_EXEC;
  ret = test_stalker_fixture_follow_and_invoke (fixture, func, 0);
  g_assert_cmpint (ret, ==, 1337);
  g_assert_cmpuint (fixture->sink->events->length, ==, expected_insn_count);

  gum_fake_event_sink_reset (fixture->sink);

  fixture->sink->mask = GUM_CALL;
  ret = test_stalker_fixture_follow_and_invoke (fixture, func, 0);
  g_assert_cmpint (ret, ==, 1337);
  g_assert_cmpuint (fixture->sink->events->length, ==, 2 + 1);
  GUM_ASSERT_CMPADDR (NTH_EVENT_AS_CALL (1)->location,
      ==, code + call_template->call_site_offset);
  GUM_ASSERT_CMPADDR (NTH_EVENT_AS_CALL (1)->target,
      ==, code + call_template->target_func_offset);

  probe_id = gum_stalker_add_call_probe (fixture->stalker, target_func_address,
      probe_template_func_invocation, NULL, NULL);
  fixture->sink->mask = GUM_NOTHING;
  ret = test_stalker_fixture_follow_and_invoke (fixture, func, 0);
  g_assert_cmpint (ret, == , 1337);
  gum_stalker_remove_call_probe (fixture->stalker, probe_id);

  return func;
}

static void
probe_template_func_invocation (GumCallDetails * details,
                                gpointer user_data)
{
}

TESTCASE (indirect_call_with_immediate)
{
  const guint8 code[] = {
    0xeb, 0x08,                         /* jmp +8          */

    0x00, 0x00, 0x00, 0x00,             /* address padding */
    0x00, 0x00, 0x00, 0x00,

    0xff, 0x15, 0xf2, 0xff, 0xff, 0xff, /* call            */
    0xc3,                               /* ret             */

    0xb8, 0x39, 0x05, 0x00, 0x00,       /* mov eax, 1337   */
    0xc3,                               /* ret             */
  };
  CallTemplate call_template = { 0, };

  call_template.code_template = code;
  call_template.code_size = sizeof (code);
  call_template.call_site_offset = 10;
  call_template.target_address_offset = 12;
  call_template.target_func_offset = 17;
  call_template.instruction_count = 5;

#if GLIB_SIZEOF_VOID_P == 8
  call_template.target_address_offset -= 10;
  call_template.target_address_offset_points_directly_to_function = TRUE;
#endif

  invoke_call_from_template (fixture, &call_template);
}

TESTCASE (indirect_call_with_register_and_no_immediate)
{
  const guint8 code[] = {
    0x90, 0xb8, 0x00, 0x00, 0x00, 0x00, /* mov xax, X           */
                0x90, 0x90, 0x90, 0x90,
    0xff, 0x10,                         /* call [xax]           */
    0xc3,                               /* ret                  */

    0xb8, 0x39, 0x05, 0x00, 0x00,       /* mov eax, 1337        */
    0xc3,                               /* ret                  */
  };
  CallTemplate call_template = { 0, };

  call_template.code_template = code;
  call_template.code_size = sizeof (code);
  call_template.call_site_offset = 10;
  call_template.target_mov_offset = 1;
  call_template.target_address_offset = 2;
  call_template.target_func_offset = 13;
  call_template.instruction_count = 5;
  call_template.ia32_padding_instruction_count = 5;

  invoke_call_from_template (fixture, &call_template);
}

TESTCASE (indirect_call_with_register_and_positive_byte_immediate)
{
  const guint8 code[] = {
    0x90, 0xb8, 0x00, 0x00, 0x00, 0x00, /* mov xax, X           */
                0x90, 0x90, 0x90, 0x90,
    0xff, 0x50, 0x54,                   /* call [xax + 0x54]    */
    0xc3,                               /* ret                  */

    0xb8, 0x39, 0x05, 0x00, 0x00,       /* mov eax, 1337        */
    0xc3,                               /* ret                  */
  };
  CallTemplate call_template = { 0, };

  call_template.code_template = code;
  call_template.code_size = sizeof (code);
  call_template.call_site_offset = 10;
  call_template.target_mov_offset = 1;
  call_template.target_address_offset = 2;
  call_template.target_func_offset = 14;
  call_template.target_func_immediate_fixup = -0x54;
  call_template.instruction_count = 5;
  call_template.ia32_padding_instruction_count = 5;

  invoke_call_from_template (fixture, &call_template);
}

TESTCASE (indirect_call_with_register_and_negative_byte_immediate)
{
  const guint8 code[] = {
    0x90, 0xbd, 0x00, 0x00, 0x00, 0x00, /* mov xbp, X           */
                0x90, 0x90, 0x90, 0x90,
    0xff, 0x55, 0xe4,                   /* call [xbp - 0x1c]    */
    0xc3,                               /* ret                  */

    0xb8, 0x39, 0x05, 0x00, 0x00,       /* mov eax, 1337        */
    0xc3,                               /* ret                  */
  };
  CallTemplate call_template = { 0, };

  call_template.code_template = code;
  call_template.code_size = sizeof (code);
  call_template.call_site_offset = 10;
  call_template.target_mov_offset = 1;
  call_template.target_address_offset = 2;
  call_template.target_func_offset = 14;
  call_template.target_func_immediate_fixup = 0x1c;
  call_template.instruction_count = 5;
  call_template.ia32_padding_instruction_count = 5;

  invoke_call_from_template (fixture, &call_template);
}

TESTCASE (indirect_call_with_register_and_positive_dword_immediate)
{
  const guint8 code[] = {
    0x90, 0xb8, 0x00, 0x00, 0x00, 0x00, /* mov xax, X           */
                0x90, 0x90, 0x90, 0x90,
    0xff, 0x90, 0x54, 0x00, 0x00, 0x00, /* call [xax + 0x54]    */
    0xc3,                               /* ret                  */

    0xb8, 0x39, 0x05, 0x00, 0x00,       /* mov eax, 1337        */
    0xc3,                               /* ret                  */
  };
  CallTemplate call_template = { 0, };

  call_template.code_template = code;
  call_template.code_size = sizeof (code);
  call_template.call_site_offset = 10;
  call_template.target_mov_offset = 1;
  call_template.target_address_offset = 2;
  call_template.target_func_offset = 17;
  call_template.target_func_immediate_fixup = -0x54;
  call_template.instruction_count = 5;
  call_template.ia32_padding_instruction_count = 5;

  invoke_call_from_template (fixture, &call_template);
}

TESTCASE (indirect_call_with_register_and_negative_dword_immediate)
{
  const guint8 code[] = {
    0x90, 0xb8, 0x00, 0x00, 0x00, 0x00, /* mov xax, X           */
                0x90, 0x90, 0x90, 0x90,
    0xff, 0x90, 0xbe, 0xab, 0xff, 0xff, /* call [xax - 0x5442]  */
    0xc3,                               /* ret                  */

    0xb8, 0x39, 0x05, 0x00, 0x00,       /* mov eax, 1337        */
    0xc3,                               /* ret                  */
  };
  CallTemplate call_template = { 0, };

  call_template.code_template = code;
  call_template.code_size = sizeof (code);
  call_template.call_site_offset = 10;
  call_template.target_mov_offset = 1;
  call_template.target_address_offset = 2;
  call_template.target_func_offset = 17;
  call_template.target_func_immediate_fixup = 0x5442;
  call_template.instruction_count = 5;
  call_template.ia32_padding_instruction_count = 5;

  invoke_call_from_template (fixture, &call_template);
}

#if GLIB_SIZEOF_VOID_P == 8

TESTCASE (indirect_call_with_extended_registers_and_immediate)
{
  const guint8 code[] = {
    0x49, 0xbb, 0x00, 0x00, 0x00, 0x00, /* mov r11, X                   */
                0x00, 0x00, 0x00, 0x00,
    0x49, 0xba, 0x39, 0x05, 0x00, 0x00, /* mov r10, 1337                */
                0x00, 0x00, 0x00, 0x00,
    0x43, 0xff, 0x94, 0xd3,             /* call [r11 + r10*8 + 0x270e0] */
                0xe0, 0x70, 0x02, 0x00,
    0xc3,                               /* ret                          */

    0xb8, 0x39, 0x05, 0x00, 0x00,       /* mov eax, 1337                */
    0xc3,                               /* ret                          */
  };
  CallTemplate call_template = { 0, };

  call_template.code_template = code;
  call_template.code_size = sizeof (code);
  call_template.call_site_offset = 20;
  call_template.target_address_offset = 2;
  call_template.target_func_offset = 29;
  call_template.target_func_immediate_fixup = -((1337 * 8) + 0x270e0);
  call_template.instruction_count = 6;

  invoke_call_from_template (fixture, &call_template);
}

#endif

TESTCASE (indirect_call_with_esp_and_byte_immediate)
{
const guint8 code[] = {
    0x90, 0xb8, 0x00, 0x00, 0x00, 0x00, /* mov xax, X          */
                0x90, 0x90, 0x90, 0x90,
    0x50,                               /* push xax            */
    0x56,                               /* push xsi            */
    0x57,                               /* push xdi            */
    0xff, 0x54, 0x24,                   /* call [xsp + Y]      */
          2 * sizeof (gpointer),
    0x5F,                               /* pop xdi             */
    0x5E,                               /* pop xsi             */
    0x59,                               /* pop xcx             */
    0xc3,                               /* ret                 */

    0xb8, 0x39, 0x05, 0x00, 0x00,       /* mov eax, 1337       */
    0xc3,                               /* ret                 */
  };
  CallTemplate call_template = { 0, };

  call_template.code_template = code;
  call_template.code_size = sizeof (code);
  call_template.call_site_offset = 13;
  call_template.target_mov_offset = 1;
  call_template.target_address_offset = 2;
  call_template.target_address_offset_points_directly_to_function = TRUE;
  call_template.target_func_offset = 21;
  call_template.instruction_count = 11;
  call_template.ia32_padding_instruction_count = 5;

  invoke_call_from_template (fixture, &call_template);
}

TESTCASE (indirect_call_with_esp_and_dword_immediate)
{
  const guint8 code[] = {
    0x90, 0xb8, 0x00, 0x00, 0x00, 0x00,         /* mov xax, X          */
                0x90, 0x90, 0x90, 0x90,
    0x50,                                       /* push xax            */
    0x56,                                       /* push xsi            */
    0x57,                                       /* push xdi            */
    0xff, 0x94, 0x24,                           /* call [xsp + Y]      */
          2 * sizeof (gpointer), 0x00, 0x00, 0x00,
    0x5F,                                       /* pop xdi             */
    0x5E,                                       /* pop xsi             */
    0x59,                                       /* pop xcx             */
    0xc3,                                       /* ret                 */

    0xb8, 0x39, 0x05, 0x00, 0x00,               /* mov eax, 1337       */
    0xc3,                                       /* ret                 */
  };
  CallTemplate call_template = { 0, };

  call_template.code_template = code;
  call_template.code_size = sizeof (code);
  call_template.call_site_offset = 13;
  call_template.target_mov_offset = 1;
  call_template.target_address_offset = 2;
  call_template.target_address_offset_points_directly_to_function = TRUE;
  call_template.target_func_offset = 24;
  call_template.instruction_count = 11;
  call_template.ia32_padding_instruction_count = 5;

  invoke_call_from_template (fixture, &call_template);
}

static gint invoke_segment_relative_call (TestStalkerFixture * fixture,
    const guint8 * call_template, gsize call_size, guint prefix_offset,
    guint disp_offset);
static gint32 set_segment_slot (gpointer value);
static guint8 segment_prefix (void);

#if !defined (HAVE_WINDOWS) && !defined (HAVE_DARWIN)
static __thread gpointer segment_slot;
#endif

TESTCASE (segment_relative_call_with_displacement)
{
#if GLIB_SIZEOF_VOID_P == 8
  const guint8 call[] = {
    0x00, 0xff, 0x14, 0x25,             /* call seg:[disp32]    */
          0x00, 0x00, 0x00, 0x00,
  };
#else
  const guint8 call[] = {
    0x00, 0xff, 0x15,                   /* call seg:[disp32]    */
          0x00, 0x00, 0x00, 0x00,
  };
#endif

  g_assert_cmpint (invoke_segment_relative_call (fixture, call, sizeof (call),
      0, sizeof (call) - sizeof (gint32)), ==, 1337);
}

TESTCASE (segment_relative_call_with_base_and_index)
{
#if GLIB_SIZEOF_VOID_P == 8
  const guint8 call[] = {
    0x48, 0xc7, 0xc1,                   /* mov rcx, offset      */
          0x00, 0x00, 0x00, 0x00,
    0x31, 0xd2,                         /* xor edx, edx         */
    0x00, 0xff, 0x14, 0x11,             /* call seg:[rcx + rdx] */
  };
  const guint prefix_offset = 9;
  const guint disp_offset = 3;
#else
  const guint8 call[] = {
    0xb9, 0x00, 0x00, 0x00, 0x00,       /* mov ecx, offset      */
    0x31, 0xd2,                         /* xor edx, edx         */
    0x00, 0xff, 0x14, 0x11,             /* call seg:[ecx + edx] */
  };
  const guint prefix_offset = 7;
  const guint disp_offset = 1;
#endif

  g_assert_cmpint (invoke_segment_relative_call (fixture, call, sizeof (call),
      prefix_offset, disp_offset), ==, 1337);
}

static gint
invoke_segment_relative_call (TestStalkerFixture * fixture,
                              const guint8 * call_template,
                              gsize call_size,
                              guint prefix_offset,
                              guint disp_offset)
{
  const guint8 epilog[] = {
    0xc3,                               /* ret                  */

    0xb8, 0x39, 0x05, 0x00, 0x00,       /* mov eax, 1337        */
    0xc3,                               /* ret                  */
  };
  guint8 code[32];
  guint8 * func;
  gint32 offset;
  gint ret;

  memcpy (code, call_template, call_size);
  memcpy (code + call_size, epilog, sizeof (epilog));
  code[prefix_offset] = segment_prefix ();
  offset = GINT32_TO_LE (set_segment_slot (NULL));
  memcpy (code + disp_offset, &offset, sizeof (offset));

  func = test_stalker_fixture_dup_code (fixture, code,
      call_size + sizeof (epilog));
  set_segment_slot (func + call_size + 1);

  ret = test_stalker_fixture_follow_and_invoke (fixture,
      GUM_POINTER_TO_FUNCPTR (StalkerTestFunc, func), 0);

  set_segment_slot (NULL);

  return ret;
}

static gint32
set_segment_slot (gpointer value)
{
#if defined (HAVE_WINDOWS)
  static gsize index_value = 0;
  DWORD index;

  if (g_once_init_enter (&index_value))
    g_once_init_leave (&index_value, TlsAlloc () + 1);
  index = index_value - 1;
  g_assert_cmpuint (index, <, 64);

  g_assert_true (TlsSetValue (index, value));

# if GLIB_SIZEOF_VOID_P == 8
  return 0x1480 + (index * sizeof (gpointer));
# else
  return 0xe10 + (index * sizeof (gpointer));
# endif
#elif defined (HAVE_DARWIN)
  static gsize key_value = 0;
  pthread_key_t key;

  if (g_once_init_enter (&key_value))
  {
    g_assert_cmpint (pthread_key_create (&key, NULL), ==, 0);
    g_once_init_leave (&key_value, key + 1);
  }
  key = key_value - 1;

  g_assert_cmpint (pthread_setspecific (key, value), ==, 0);

  return key * sizeof (gpointer);
#else
  guint8 * thread_pointer;

# if GLIB_SIZEOF_VOID_P == 8
  asm ("movq %%fs:0, %0" : "=r" (thread_pointer));
# else
  asm ("movl %%gs:0, %0" : "=r" (thread_pointer));
# endif

  segment_slot = value;

  return (guint8 *) &segment_slot - thread_pointer;
#endif
}

static guint8
segment_prefix (void)
{
#if defined (HAVE_WINDOWS)
# if GLIB_SIZEOF_VOID_P == 8
  return 0x65;
# else
  return 0x64;
# endif
#elif defined (HAVE_DARWIN)
  return 0x65;
#else
# if GLIB_SIZEOF_VOID_P == 8
  return 0x64;
# else
  return 0x65;
# endif
#endif
}

#if GLIB_SIZEOF_VOID_P == 4 || !defined (HAVE_DARWIN)

static gint follow_and_invoke_far_branch (TestStalkerFixture * fixture,
    guint8 opcode_extension, const guint8 * tail, gsize tail_size,
    guint target_offset);

TESTCASE (far_jump_should_run_natively)
{
  const guint8 tail[] = {
    0xcc,                         /* int3          */
    0xb8, 0x39, 0x05, 0x00, 0x00, /* mov eax, 1337 */
    0xc3,                         /* ret           */
  };

  g_assert_cmpint (follow_and_invoke_far_branch (fixture, 5, tail,
      sizeof (tail), 1), ==, 1337);
}

TESTCASE (far_call_should_run_natively)
{
  const guint8 tail[] = {
    0xff, 0xc0,                   /* inc eax       */
    0xc3,                         /* ret           */
    0xb8, 0x39, 0x05, 0x00, 0x00, /* mov eax, 1337 */
    0xcb,                         /* retf          */
  };

  g_assert_cmpint (follow_and_invoke_far_branch (fixture, 3, tail,
      sizeof (tail), 3), ==, 1338);
}

static gint
follow_and_invoke_far_branch (TestStalkerFixture * fixture,
                              guint8 opcode_extension,
                              const guint8 * tail,
                              gsize tail_size,
                              guint target_offset)
{
  gint result;
  const guint8 mov_selector_cs[] = { 0x8c, 0x48, sizeof (guint32) };
  GumAddressSpec below_4gb;
  gsize page_size;
  guint8 * code;
  guint32 far_pointer[2];
  GumX86Writer cw;

  below_4gb.near_address = GSIZE_TO_POINTER (0x40000000);
  below_4gb.max_distance = 0x30000000;
  page_size = gum_query_page_size ();
  code = gum_memory_allocate_near (&below_4gb, page_size, page_size,
      GUM_PAGE_RW);
  g_assert_nonnull (code);

  gum_x86_writer_init (&cw, code);
  gum_x86_writer_put_mov_reg_address (&cw, GUM_X86_XAX,
      GUM_ADDRESS (far_pointer));
  gum_x86_writer_put_bytes (&cw, mov_selector_cs, sizeof (mov_selector_cs));
  gum_x86_writer_put_u8 (&cw, 0xff);
  gum_x86_writer_put_u8 (&cw, opcode_extension << 3);
  far_pointer[0] = cw.pc + target_offset;
  gum_x86_writer_put_bytes (&cw, tail, tail_size);
  gum_x86_writer_clear (&cw);
  gum_memory_mark_code (code, page_size);

  fixture->sink->mask = GUM_NOTHING;
  result = test_stalker_fixture_follow_and_invoke (fixture,
      GUM_POINTER_TO_FUNCPTR (StalkerTestFunc, code), 0);

  gum_memory_free (code, page_size);

  return result;
}

#endif

TESTCASE (direct_call_with_register)
{
  const guint8 code[] = {
    0x90, 0xb8, 0x00, 0x00, 0x00, 0x00, /* mov xax, X          */
                0x90, 0x90, 0x90, 0x90,
    0xff, 0xd0,                         /* call xax             */
    0xc3,                               /* ret                  */

    0xb8, 0x39, 0x05, 0x00, 0x00,       /* mov eax, 1337        */
    0xc3                                /* ret                  */
  };
  CallTemplate call_template = { 0, };

  call_template.code_template = code;
  call_template.code_size = sizeof (code);
  call_template.call_site_offset = 10;
  call_template.target_mov_offset = 1;
  call_template.target_address_offset = 2;
  call_template.target_address_offset_points_directly_to_function = TRUE;
  call_template.target_func_offset = 13;
  call_template.instruction_count = 5;
  call_template.ia32_padding_instruction_count = 5;

  invoke_call_from_template (fixture, &call_template);
}

#if GLIB_SIZEOF_VOID_P == 8

TESTCASE (direct_call_with_extended_register)
{
  const guint8 code[] = {
    0x49, 0xb9, 0x00, 0x00, 0x00, 0x00, /* mov r9, X            */
                0x00, 0x00, 0x00, 0x00,
    0x41, 0xff, 0xd1,                   /* call r9              */
    0xc3,                               /* ret                  */

    0xb8, 0x39, 0x05, 0x00, 0x00,       /* mov eax, 1337        */
    0xc3,                               /* ret                  */
  };
  CallTemplate call_template = { 0, };

  call_template.code_template = code;
  call_template.code_size = sizeof (code);
  call_template.call_site_offset = 10;
  call_template.target_mov_offset = 0;
  call_template.target_address_offset = 2;
  call_template.target_address_offset_points_directly_to_function = TRUE;
  call_template.target_func_offset = 14;
  call_template.instruction_count = 5;
  call_template.ia32_padding_instruction_count = 0;

  invoke_call_from_template (fixture, &call_template);
}

#endif

TESTCASE (popcnt)
{
  const guint8 code[] =
  {
    0xf3, 0x0f, 0xb8, 0xcb, /* popcnt ecx, ebx */
    0xc3,                   /* ret             */
    0xcc,                   /* int3            */
  };
  StalkerTestFunc func;

  func = GUM_POINTER_TO_FUNCPTR (StalkerTestFunc,
      test_stalker_fixture_dup_code (fixture, code, sizeof (code)));

  fixture->sink->mask = GUM_NOTHING;
  test_stalker_fixture_follow_and_invoke (fixture, func, 0);
}

typedef struct _JumpTemplate JumpTemplate;

struct _JumpTemplate
{
  const guint8 * code_template;
  guint code_size;
  guint offset_of_target_pointer;
  gboolean offset_of_target_pointer_points_directly;
  guint offset_of_target;
  gint target_immediate_fixup;
  guint instruction_count;
  guint ia32_padding_instruction_count;
};

static StalkerTestFunc
invoke_jump (TestStalkerFixture * fixture,
             JumpTemplate * jump_template)
{
  guint8 * code;
  StalkerTestFunc func;
  gpointer target_address;
  gsize target_actual_address;
  guint expected_insn_count;
  gint ret;

  code = test_stalker_fixture_dup_code (fixture, jump_template->code_template,
      jump_template->code_size);
  func = GUM_POINTER_TO_FUNCPTR (StalkerTestFunc, code);

  gum_mprotect (code, jump_template->code_size, GUM_PAGE_RW);

  target_address = code + jump_template->offset_of_target;
  if (jump_template->offset_of_target_pointer_points_directly)
    target_actual_address = GPOINTER_TO_SIZE (target_address);
  else
    target_actual_address = GPOINTER_TO_SIZE (&target_address);
  *((gsize *) (code + jump_template->offset_of_target_pointer)) =
      target_actual_address + jump_template->target_immediate_fixup;

  gum_memory_mark_code (code, jump_template->code_size);

  expected_insn_count = INVOKER_INSN_COUNT + jump_template->instruction_count;
#if GLIB_SIZEOF_VOID_P == 4
  expected_insn_count += jump_template->ia32_padding_instruction_count;
#endif

  fixture->sink->mask = GUM_EXEC;
  ret = test_stalker_fixture_follow_and_invoke (fixture, func, 0);
  g_assert_cmpint (ret, ==, 1337);
  g_assert_cmpuint (fixture->sink->events->length, ==, expected_insn_count);

  return func;
}

TESTCASE (indirect_jump_with_immediate)
{
  const guint8 code[] = {
    0xeb, 0x08,                         /* jmp +8          */

    0x00, 0x00, 0x00, 0x00,             /* address padding */
    0x00, 0x00, 0x00, 0x00,

    0xff, 0x25, 0xf2, 0xff, 0xff, 0xff, /* jmp             */
    0xcc,                               /* int3            */

    0xb8, 0x39, 0x05, 0x00, 0x00,       /* mov eax, 1337   */
    0xc3,                               /* ret             */
  };
  JumpTemplate jump_template = { 0, };

  jump_template.code_template = code;
  jump_template.code_size = sizeof (code);
  jump_template.offset_of_target_pointer = 12;
  jump_template.offset_of_target = 17;
  jump_template.instruction_count = 4;

#if GLIB_SIZEOF_VOID_P == 8
  jump_template.offset_of_target_pointer -= 10;
  jump_template.offset_of_target_pointer_points_directly = TRUE;
#endif

  invoke_jump (fixture, &jump_template);
}

TESTCASE (indirect_jump_with_immediate_and_scaled_register)
{
  guint8 code[] = {
    0x90, 0xbe, 0x00, 0x00, 0x00, 0x00, /* mov xsi, addr           */
                0x90, 0x90, 0x90, 0x90,
    0x90, 0xb8, 0x03, 0x00, 0x00, 0x00, /* mov xax, 3              */
                0x90, 0x90, 0x90, 0x90,
    0xff, 0x64, 0x86, 0xf9,             /* jmp [xsi + xax * 4 - 7] */
    0xcc,                               /* int3                    */

    0xb8, 0x39, 0x05, 0x00, 0x00,       /* mov eax, 1337           */
    0xc3,                               /* ret                     */
  };
  JumpTemplate jump_template = { 0, };

  jump_template.code_template = code;
  jump_template.code_size = sizeof (code);
  jump_template.offset_of_target_pointer = 2;
  jump_template.offset_of_target = 25;
  jump_template.target_immediate_fixup = -5;
  jump_template.instruction_count = 5;
  jump_template.ia32_padding_instruction_count = 10;

#if GLIB_SIZEOF_VOID_P == 8
  code[0] = 0x48;

  code[10] = 0x48;
  memset (code + 10 + 6, 0, 4);

  jump_template.ia32_padding_instruction_count = 5;
#endif

  invoke_jump (fixture, &jump_template);
}

typedef gint (* IndirectTargetFunc) (void);

static gint call_round_robin (const IndirectTargetFunc * targets,
    guint n_targets, guint n_calls);
static gint return_one (void);
static gint return_ten (void);
static gint return_hundred (void);
static gint return_thousand (void);
static gint return_ten_thousand (void);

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
  gum_stalker_follow_me (fixture->stalker, NULL, NULL);

  g_assert_cmpint (call_round_robin (targets, G_N_ELEMENTS (targets), 100),
      ==, 20 * 11111);
  g_assert_cmpint (call_round_robin (targets, 1, 10), ==, 10);
  g_assert_cmpint (call_round_robin (targets, G_N_ELEMENTS (targets), 100),
      ==, 20 * 11111);
  g_assert_cmpint (call_round_robin (targets, 1, 10), ==, 10);

  gum_stalker_unfollow_me (fixture->stalker);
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

#define RETURN_SITE_ESCAPE_DEPTH 8
#define RETURN_SITE_RECURSION_DEPTH 1000
#define INDIRECT_SITE_TARGET_COUNT_LOG2 4
#define INDIRECT_SITE_TARGET_COUNT (1 << INDIRECT_SITE_TARGET_COUNT_LOG2)
#define INDIRECT_SITE_ROUND_SUM \
    (INDIRECT_SITE_TARGET_COUNT * (INDIRECT_SITE_TARGET_COUNT + 1) / 2)
#define INDIRECT_SITE_EXCLUDED_COUNT 2
#define INDIRECT_SITE_THRASHING_EXCLUDED_COUNT 8
#define RETURN_ADDRESS_SITE_COUNT 2048
#define SHARED_TARGET_SITES_PER_KIND 2
#define EDGE_SITE_COUNT 2
#define EDGE_SITE_ITERATIONS 10
#define EDGE_SITE_ALTERNATIVE_INCREMENT 100
#define SWITCH_EDGES_CAPACITY 64
#define RECORDED_BACKPATCHES_CAPACITY (256 * 1024)
#define MEGAMORPHIC_PHASE_COUNT 3
#define MEGAMORPHIC_DEADLINE_SECONDS 30
#define OVERFLOW_FLAG_TARGET_COUNT 8
#define OVERFLOW_FLAG_ROUNDS 3
#define OVERFLOW_FLAG (1 << 11)

#define TEST_TYPE_SLOW_PATH_OBSERVER (test_slow_path_observer_get_type ())
G_DECLARE_FINAL_TYPE (TestSlowPathObserver, test_slow_path_observer, TEST,
                      SLOW_PATH_OBSERVER, GObject)

#define TEST_TYPE_SWITCHING_OBSERVER (test_switching_observer_get_type ())
G_DECLARE_FINAL_TYPE (TestSwitchingObserver, test_switching_observer, TEST,
                      SWITCHING_OBSERVER, GObject)

typedef struct _SlowPathMeasurement SlowPathMeasurement;
typedef guint (* SlowPathMeterFunc) (SlowPathMeasurement * measurement);
typedef struct _ReturnSiteCode ReturnSiteCode;
typedef struct _IndirectSiteCode IndirectSiteCode;
typedef struct _ReturnAddressSiteCode ReturnAddressSiteCode;
typedef enum _IndirectSiteKind IndirectSiteKind;
typedef struct _SharedTargetCode SharedTargetCode;
typedef struct _TargetExecutionCount TargetExecutionCount;
typedef struct _EdgeSiteCode EdgeSiteCode;
typedef enum _EdgeSiteKind EdgeSiteKind;
typedef struct _SwitchEdge SwitchEdge;
typedef struct _MegamorphicThread MegamorphicThread;
typedef struct _OverflowFlagCode OverflowFlagCode;

struct _TestSlowPathObserver
{
  GObject parent;

  guint64 n_call_regs;
  guint64 n_rets;
  guint64 n_jmp_regs;
  guint64 n_backpatches;

  guint8 * recorded_backpatches;
  gsize recorded_size;
};

struct _SwitchEdge
{
  gconstpointer from_insn;
  gconstpointer start_address;
  guint n;
};

struct _TestSwitchingObserver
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

struct _SlowPathMeasurement
{
  const volatile guint64 * counter;
  gsize n;
  gsize n_slow_paths;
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

struct _IndirectSiteCode
{
  guint8 * code;
  gsize size;
  ReturnSiteFunc run;
  ReturnSiteFunc activate;
  SlowPathMeterFunc metered_run;
  gconstpointer site_block;
  gconstpointer site;
  gconstpointer spare_target;
  gconstpointer targets[INDIRECT_SITE_TARGET_COUNT];
};

struct _ReturnAddressSiteCode
{
  guint8 * code;
  gsize size;
  GumMemoryRange excluded;
  ReturnSiteFunc run;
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

struct _OverflowFlagCode
{
  guint8 * code;
  gsize size;
  ReturnSiteFunc call;
  ReturnSiteFunc jump;
  ReturnSiteFunc ret;
};

struct _MegamorphicThread
{
  GumStalker * stalker;
  ReturnSiteFunc run;

  GThread * thread;
  volatile GumThreadId thread_id;
  volatile gint phases_waited;
  volatile gint phases_started;
  volatile gint phases_done;
  guint results[MEGAMORPHIC_PHASE_COUNT];
  guint entry_gate_visits[MEGAMORPHIC_PHASE_COUNT];
};

static void add_n_at_target_block (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void test_store_sharing_of_indirect_site (TestStalkerFixture * fixture,
    IndirectSiteKind kind);
static void test_prefetched_indirect_site (TestStalkerFixture * fixture,
    IndirectSiteKind kind, guint n_excluded);
static void test_switch_callback_edges (TestStalkerFixture * fixture,
    EdgeSiteKind kind);
static guint count_entry_gate_visits (ReturnSiteFunc run, guint n,
    guint * result);
static guint64 count_metered_slow_paths (SlowPathMeterFunc meter,
    guint n, const volatile guint64 * counter, guint * result);
static guint64 count_slow_paths_in_round (SlowPathMeterFunc meter, guint n,
    const volatile guint64 * counter, guint * result);
static void count_slow_paths_per_round (SlowPathMeterFunc meter,
    const volatile guint64 * counter, guint64 * n_slow_paths, guint * result);
static void count_entry_gate_visits_per_round (ReturnSiteFunc run,
    guint * n_visits, guint * result);
static void prefetch_recorded_backpatches (GumStalker * stalker,
    const guint8 * backpatches, gsize size);
static guint count_compiles_within (GumFakeEventSink * sink,
    const GumMemoryRange * range);
static void assert_calls_from_site (GumMetalArray * events,
    const IndirectSiteCode * code, guint n_each);
static void test_excluded_indirect_site_targets (TestStalkerFixture * fixture,
    guint n_excluded);
static void exclude_indirect_site_targets (GumStalker * stalker,
    const IndirectSiteCode * code, guint n);
static guint count_returns_from (GumMetalArray * events, gconstpointer target);
static guint current_pending_calls (GumStalker * stalker);
static void count_executions_of_target (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void count_target_execution (GumCpuContext * cpu_context,
    gpointer user_data);
static void overflow_flag_code_init (OverflowFlagCode * self);
static void overflow_flag_code_clear (OverflowFlagCode * self);
static void put_dispatch_on_first_argument (GumX86Writer * cw,
    gpointer * table);
static void put_set_overflow_flag (GumX86Writer * cw);
static void put_return_flags (GumX86Writer * cw);
static void megamorphic_thread_start (MegamorphicThread * self,
    GumStalker * stalker, ReturnSiteFunc run);
static gboolean megamorphic_thread_run_phase (MegamorphicThread * self,
    gint phase, GumStalker * locker);
static void megamorphic_thread_finish (MegamorphicThread * self);
static gpointer run_megamorphic_thread (gpointer data);
static void run_megamorphic_phase (MegamorphicThread * self);
static gint megamorphic_thread_await_start (MegamorphicThread * self);
static void return_site_code_init (ReturnSiteCode * self);
static SlowPathMeterFunc put_slow_path_meter (GumX86Writer * cw,
    GumAddress func);
static void put_load_slow_path_count (GumX86Writer * cw, GumX86Reg reg);
static void return_site_code_clear (ReturnSiteCode * self);
static void indirect_site_code_init (IndirectSiteCode * self,
    IndirectSiteKind kind);
static void indirect_site_code_clear (IndirectSiteCode * self);
static void return_address_site_code_init (ReturnAddressSiteCode * self);
static void return_address_site_code_clear (ReturnAddressSiteCode * self);
static void put_load_indirect_site_target (GumX86Writer * cw,
    gpointer * table);
static void shared_target_code_init (SharedTargetCode * self);
static void shared_target_code_clear (SharedTargetCode * self);
static void edge_site_code_init (EdgeSiteCode * self, EdgeSiteKind kind);
static void edge_site_code_clear (EdgeSiteCode * self);

static void test_slow_path_observer_iface_init (gpointer g_iface,
    gpointer iface_data);
static void test_slow_path_observer_increment_call_reg (
    GumStalkerObserver * observer);
static void test_slow_path_observer_increment_ret (
    GumStalkerObserver * observer);
static void test_slow_path_observer_increment_jmp_reg (
    GumStalkerObserver * observer);
static void test_slow_path_observer_notify_backpatch (
    GumStalkerObserver * observer, const GumBackpatch * backpatch, gsize size);

static void test_switching_observer_iface_init (gpointer g_iface,
    gpointer iface_data);
static void test_switching_observer_switch_callback (
    GumStalkerObserver * observer, gpointer from_address,
    gpointer start_address, gpointer from_insn, gpointer * target);
static SwitchEdge * test_switching_observer_obtain_edge (
    TestSwitchingObserver * self, gconstpointer from_insn,
    gconstpointer start_address);
static guint test_switching_observer_count_switches (
    TestSwitchingObserver * self, gconstpointer from_insn,
    gconstpointer start_address);

G_DEFINE_TYPE_EXTENDED (TestSlowPathObserver,
                        test_slow_path_observer,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (GUM_TYPE_STALKER_OBSERVER,
                            test_slow_path_observer_iface_init))

G_DEFINE_TYPE_EXTENDED (TestSwitchingObserver,
                        test_switching_observer,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (GUM_TYPE_STALKER_OBSERVER,
                            test_switching_observer_iface_init))

TESTCASE (returns_to_many_call_sites_should_bypass_slow_path)
{
  ReturnSiteCode code;
  TestSlowPathObserver * observer;
  guint result;
  guint64 n_slow_returns;

  return_site_code_init (&code);
  observer = g_object_new (TEST_TYPE_SLOW_PATH_OBSERVER, NULL);

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);
  gum_stalker_set_observer (fixture->stalker, GUM_STALKER_OBSERVER (observer));
  n_slow_returns = count_metered_slow_paths (code.metered_run,
      RETURN_SITE_ITERATIONS, &observer->n_rets, &result);
  gum_stalker_set_observer (fixture->stalker, NULL);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (result, ==,
      RETURN_SITE_ITERATIONS * RETURN_SITE_COUNT * 1001);
  g_assert_cmpuint (n_slow_returns, ==, RETURN_SITE_COUNT);

  g_object_unref (observer);
  return_site_code_clear (&code);
}

TESTCASE (deep_recursion_should_return_correctly)
{
  ReturnSiteCode code;
  guint first, second;

  return_site_code_init (&code);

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
  TestSlowPathObserver * observer;
  guint result;
  guint64 n_slow_returns;

  return_site_code_init (&code);
  observer = g_object_new (TEST_TYPE_SLOW_PATH_OBSERVER, NULL);

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);
  gum_stalker_set_observer (fixture->stalker, GUM_STALKER_OBSERVER (observer));
  n_slow_returns = count_metered_slow_paths (code.metered_run_after_escape,
      RETURN_SITE_ITERATIONS, &observer->n_rets, &result);
  gum_stalker_set_observer (fixture->stalker, NULL);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (result, ==,
      RETURN_SITE_ITERATIONS * RETURN_SITE_COUNT * 1001);
  g_assert_cmpuint (n_slow_returns, ==, RETURN_SITE_COUNT);

  g_object_unref (observer);
  return_site_code_clear (&code);
}

TESTCASE (prefetched_return_targets_should_bypass_slow_path)
{
  ReturnSiteCode code;
  TestSlowPathObserver * recorder, * observer;
  guint result;
  GumStalker * stalker;
  guint64 n_slow_returns;

  return_site_code_init (&code);
  recorder = g_object_new (TEST_TYPE_SLOW_PATH_OBSERVER, NULL);
  recorder->recorded_backpatches = g_malloc (RECORDED_BACKPATCHES_CAPACITY);
  observer = g_object_new (TEST_TYPE_SLOW_PATH_OBSERVER, NULL);

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);
  gum_stalker_set_observer (fixture->stalker, GUM_STALKER_OBSERVER (recorder));
  count_metered_slow_paths (code.metered_run, RETURN_SITE_ITERATIONS,
      &recorder->n_rets, &result);
  gum_stalker_set_observer (fixture->stalker, NULL);
  gum_stalker_unfollow_me (fixture->stalker);

  stalker = gum_stalker_new ();
  gum_stalker_set_trust_threshold (stalker, 0);
  gum_stalker_follow_me (stalker, NULL, NULL);
  gum_stalker_deactivate (stalker);
  prefetch_recorded_backpatches (stalker, recorder->recorded_backpatches,
      recorder->recorded_size);
  gum_stalker_set_observer (stalker, GUM_STALKER_OBSERVER (observer));
  gum_stalker_activate (stalker, code.recurse);
  code.recurse (0);
  n_slow_returns = count_metered_slow_paths (code.metered_run,
      RETURN_SITE_ITERATIONS, &observer->n_rets, &result);
  gum_stalker_set_observer (stalker, NULL);
  gum_stalker_unfollow_me (stalker);

  g_assert_cmpuint (result, ==,
      RETURN_SITE_ITERATIONS * RETURN_SITE_COUNT * 1001);
  g_assert_cmpuint (n_slow_returns, ==, 0);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);
  g_free (recorder->recorded_backpatches);
  g_object_unref (observer);
  g_object_unref (recorder);
  return_site_code_clear (&code);
}

TESTCASE (invalidation_should_reach_block_at_return_target)
{
  ReturnSiteCode code;
  TestSlowPathObserver * observer;
  InvalidationTransformContext ctx;
  guint per_round, result, round;
  guint64 n_slow_returns;

  return_site_code_init (&code);
  observer = g_object_new (TEST_TYPE_SLOW_PATH_OBSERVER, NULL);

  ctx.stalker = fixture->stalker;
  ctx.target_function = code.return_sites[RETURN_SITE_COUNT / 2];
  ctx.n = 0;

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      add_n_at_target_block, &ctx, NULL);

  per_round = RETURN_SITE_COUNT * 1001;

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);
  gum_stalker_set_observer (fixture->stalker, GUM_STALKER_OBSERVER (observer));

  count_metered_slow_paths (code.metered_run, RETURN_SITE_ITERATIONS,
      &observer->n_rets, &result);
  g_assert_cmpuint (result, ==, RETURN_SITE_ITERATIONS * per_round);

  for (round = 1; round != 5; round++)
  {
    ctx.n = round;
    gum_stalker_invalidate (fixture->stalker, ctx.target_function);
    n_slow_returns = count_metered_slow_paths (code.metered_run,
        RETURN_SITE_ITERATIONS, &observer->n_rets, &result);
    g_assert_cmpuint (result, ==, RETURN_SITE_ITERATIONS * (per_round + round));
    g_assert_cmpuint (n_slow_returns, ==, 0);
  }

  gum_stalker_set_observer (fixture->stalker, NULL);
  gum_stalker_unfollow_me (fixture->stalker);

  g_object_unref (observer);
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
      gum_x86_writer_put_add_reg_imm (output->writer.x86, GUM_X86_EAX, ctx->n);

    gum_stalker_iterator_keep (iterator);
  }
}

TESTCASE (indirect_jumps_to_many_targets_should_bypass_slow_path)
{
  IndirectSiteCode code;
  TestSlowPathObserver * observer;
  guint64 n_slow_jumps[INDIRECT_SITE_SETTLING_ROUNDS];
  guint result;

  indirect_site_code_init (&code, INDIRECT_SITE_JUMPS);
  observer = g_object_new (TEST_TYPE_SLOW_PATH_OBSERVER, NULL);

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);
  gum_stalker_set_observer (fixture->stalker, GUM_STALKER_OBSERVER (observer));
  count_slow_paths_per_round (code.metered_run, &observer->n_jmp_regs,
      n_slow_jumps, &result);
  gum_stalker_set_observer (fixture->stalker, NULL);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (result, ==,
      INDIRECT_SITE_ITERATIONS * INDIRECT_SITE_ROUND_SUM);
  g_assert_cmpuint (n_slow_jumps[0], ==, INDIRECT_SITE_TARGET_COUNT);
  g_assert_cmpuint (n_slow_jumps[INDIRECT_SITE_SETTLING_ROUNDS - 1], ==, 0);

  g_object_unref (observer);
  indirect_site_code_clear (&code);
}

TESTCASE (indirect_calls_to_many_targets_should_bypass_slow_path)
{
  IndirectSiteCode code;
  TestSlowPathObserver * observer;
  guint64 n_slow_calls[INDIRECT_SITE_SETTLING_ROUNDS];
  guint result;

  indirect_site_code_init (&code, INDIRECT_SITE_CALLS);
  observer = g_object_new (TEST_TYPE_SLOW_PATH_OBSERVER, NULL);

  fixture->sink->mask = GUM_CALL;
  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));
  gum_stalker_set_observer (fixture->stalker, GUM_STALKER_OBSERVER (observer));
  count_slow_paths_per_round (code.metered_run, &observer->n_call_regs,
      n_slow_calls, &result);
  gum_stalker_set_observer (fixture->stalker, NULL);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (result, ==,
      INDIRECT_SITE_ITERATIONS * INDIRECT_SITE_ROUND_SUM);
  g_assert_cmpuint (n_slow_calls[0], ==, INDIRECT_SITE_TARGET_COUNT);
  g_assert_cmpuint (n_slow_calls[INDIRECT_SITE_SETTLING_ROUNDS - 1], ==, 0);
  assert_calls_from_site (fixture->sink->events, &code,
      INDIRECT_SITE_SETTLING_ROUNDS * INDIRECT_SITE_ITERATIONS);

  g_object_unref (observer);
  indirect_site_code_clear (&code);
}

TESTCASE (indirect_calls_to_excluded_targets_should_bypass_slow_path)
{
  test_excluded_indirect_site_targets (fixture, INDIRECT_SITE_EXCLUDED_COUNT);
}

TESTCASE (indirect_calls_to_more_excluded_targets_than_slots_should_settle)
{
  guint ic_entries;

  g_object_get (fixture->stalker, "ic-entries", &ic_entries, NULL);
  g_assert_cmpuint (ic_entries, <, INDIRECT_SITE_THRASHING_EXCLUDED_COUNT);

  test_excluded_indirect_site_targets (fixture,
      INDIRECT_SITE_THRASHING_EXCLUDED_COUNT);
}

TESTCASE (excluded_calls_from_more_return_addresses_than_slots_should_settle)
{
  ReturnAddressSiteCode code;
  guint n_visits[INDIRECT_SITE_SETTLING_ROUNDS];
  guint result;

  return_address_site_code_init (&code);
  gum_stalker_exclude (fixture->stalker, &code.excluded);
  gum_stalker_set_trust_threshold (fixture->stalker, 0);

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);
  count_entry_gate_visits_per_round (code.run, n_visits, &result);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (result, ==, RETURN_ADDRESS_SITE_COUNT);
  g_assert_cmpuint (n_visits[0], >=, RETURN_ADDRESS_SITE_COUNT);
  g_assert_cmpuint (n_visits[INDIRECT_SITE_SETTLING_ROUNDS - 1], ==, 0);

  return_address_site_code_clear (&code);
}

static void
test_excluded_indirect_site_targets (TestStalkerFixture * fixture,
                                     guint n_excluded)
{
  IndirectSiteCode code;
  TestSlowPathObserver * observer;
  guint64 n_slow_calls[INDIRECT_SITE_SETTLING_ROUNDS];
  guint64 n_backpatches[INDIRECT_SITE_SETTLING_ROUNDS];
  guint result, n_pending_including_query, i;

  indirect_site_code_init (&code, INDIRECT_SITE_CALLS);
  observer = g_object_new (TEST_TYPE_SLOW_PATH_OBSERVER, NULL);

  exclude_indirect_site_targets (fixture->stalker, &code, n_excluded);
  fixture->sink->mask = GUM_CALL | GUM_RET;
  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));
  gum_stalker_set_observer (fixture->stalker, GUM_STALKER_OBSERVER (observer));
  count_slow_paths_per_round (code.metered_run, &observer->n_call_regs,
      n_slow_calls, &result);
  g_assert_cmpuint (result, ==,
      INDIRECT_SITE_ITERATIONS * INDIRECT_SITE_ROUND_SUM);
  count_slow_paths_per_round (code.metered_run, &observer->n_backpatches,
      n_backpatches, &result);
  n_pending_including_query = current_pending_calls (fixture->stalker);
  gum_stalker_set_observer (fixture->stalker, NULL);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (result, ==,
      INDIRECT_SITE_ITERATIONS * INDIRECT_SITE_ROUND_SUM);
  g_assert_cmpuint (n_slow_calls[0], ==,
      INDIRECT_SITE_TARGET_COUNT - n_excluded);
  g_assert_cmpuint (n_slow_calls[INDIRECT_SITE_SETTLING_ROUNDS - 1], ==, 0);
  g_assert_cmpuint (n_backpatches[INDIRECT_SITE_SETTLING_ROUNDS - 1], ==, 0);
  g_assert_cmpuint (n_pending_including_query, ==, 1);
  assert_calls_from_site (fixture->sink->events, &code,
      2 * INDIRECT_SITE_SETTLING_ROUNDS * INDIRECT_SITE_ITERATIONS);
  for (i = 0; i != INDIRECT_SITE_TARGET_COUNT; i++)
  {
    g_assert_cmpuint (count_returns_from (fixture->sink->events,
        code.targets[i]), ==, (i < n_excluded)
            ? 0
            : 2 * INDIRECT_SITE_SETTLING_ROUNDS * INDIRECT_SITE_ITERATIONS);
  }

  g_object_unref (observer);
  indirect_site_code_clear (&code);
}

TESTCASE (excluded_indirect_calls_should_survive_call_site_invalidation)
{
  IndirectSiteCode code;
  TestSlowPathObserver * observer;
  guint64 n_backpatches[INDIRECT_SITE_SETTLING_ROUNDS];
  guint result, i;

  indirect_site_code_init (&code, INDIRECT_SITE_CALLS);
  observer = g_object_new (TEST_TYPE_SLOW_PATH_OBSERVER, NULL);

  exclude_indirect_site_targets (fixture->stalker, &code,
      INDIRECT_SITE_EXCLUDED_COUNT);
  fixture->sink->mask = GUM_RET;
  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));
  gum_stalker_set_observer (fixture->stalker, GUM_STALKER_OBSERVER (observer));
  result = code.run (INDIRECT_SITE_ITERATIONS);
  g_assert_cmpuint (result, ==,
      INDIRECT_SITE_ITERATIONS * INDIRECT_SITE_ROUND_SUM);
  gum_stalker_invalidate (fixture->stalker, code.site_block);
  count_slow_paths_per_round (code.metered_run, &observer->n_backpatches,
      n_backpatches, &result);
  gum_stalker_set_observer (fixture->stalker, NULL);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (result, ==,
      INDIRECT_SITE_ITERATIONS * INDIRECT_SITE_ROUND_SUM);
  g_assert_cmpuint (n_backpatches[INDIRECT_SITE_SETTLING_ROUNDS - 1], ==, 0);
  for (i = 0; i != INDIRECT_SITE_EXCLUDED_COUNT; i++)
  {
    g_assert_cmpuint (count_returns_from (fixture->sink->events,
        code.targets[i]), ==, 0);
  }

  g_object_unref (observer);
  indirect_site_code_clear (&code);
}

TESTCASE (exclusion_added_later_should_reach_new_indirect_call_targets)
{
  IndirectSiteCode code;
  gpointer * table;
  guint result;

  indirect_site_code_init (&code, INDIRECT_SITE_CALLS);
  table = (gpointer *) code.code;

  fixture->sink->mask = GUM_RET;
  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));
  result = code.run (INDIRECT_SITE_ITERATIONS);
  g_assert_cmpuint (result, ==,
      INDIRECT_SITE_ITERATIONS * INDIRECT_SITE_ROUND_SUM);
  exclude_indirect_site_targets (fixture->stalker, &code,
      INDIRECT_SITE_EXCLUDED_COUNT);
  table[0] = (gpointer) code.spare_target;
  result = code.run (INDIRECT_SITE_ITERATIONS);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (result, ==,
      INDIRECT_SITE_ITERATIONS * INDIRECT_SITE_ROUND_SUM);
  g_assert_cmpuint (count_returns_from (fixture->sink->events,
      code.spare_target), ==, 0);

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
  test_prefetched_indirect_site (fixture, INDIRECT_SITE_JUMPS, 0);
}

TESTCASE (prefetched_call_targets_should_bypass_slow_path)
{
  test_prefetched_indirect_site (fixture, INDIRECT_SITE_CALLS, 0);
}

TESTCASE (prefetched_excluded_call_targets_should_bypass_slow_path)
{
  test_prefetched_indirect_site (fixture, INDIRECT_SITE_CALLS,
      INDIRECT_SITE_EXCLUDED_COUNT);
}

static void
test_prefetched_indirect_site (TestStalkerFixture * fixture,
                               IndirectSiteKind kind,
                               guint n_excluded)
{
  IndirectSiteCode code;
  TestSlowPathObserver * recorder, * observer;
  guint result;
  GumStalker * stalker;
  guint n_entry_gate_visits;

  indirect_site_code_init (&code, kind);
  recorder = g_object_new (TEST_TYPE_SLOW_PATH_OBSERVER, NULL);
  recorder->recorded_backpatches = g_malloc (RECORDED_BACKPATCHES_CAPACITY);
  observer = g_object_new (TEST_TYPE_SLOW_PATH_OBSERVER, NULL);

  if (n_excluded != 0)
    exclude_indirect_site_targets (fixture->stalker, &code, n_excluded);
  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);
  gum_stalker_set_observer (fixture->stalker, GUM_STALKER_OBSERVER (recorder));
  result = code.run (INDIRECT_SITE_ITERATIONS);
  gum_stalker_set_observer (fixture->stalker, NULL);
  gum_stalker_unfollow_me (fixture->stalker);

  stalker = gum_stalker_new ();
  test_util_exclude_runner_code (stalker);
  if (n_excluded != 0)
    exclude_indirect_site_targets (stalker, &code, n_excluded);
  gum_stalker_set_trust_threshold (stalker, 0);
  gum_stalker_follow_me (stalker, NULL, NULL);
  gum_stalker_deactivate (stalker);
  prefetch_recorded_backpatches (stalker, recorder->recorded_backpatches,
      recorder->recorded_size);
  gum_stalker_set_observer (stalker, GUM_STALKER_OBSERVER (observer));
  gum_stalker_activate (stalker, code.activate);
  code.activate (0);
  count_entry_gate_visits (code.run, 0, &result);
  n_entry_gate_visits = count_entry_gate_visits (code.run,
      INDIRECT_SITE_ITERATIONS, &result);
  gum_stalker_set_observer (stalker, NULL);
  gum_stalker_unfollow_me (stalker);

  g_assert_cmpuint (result, ==,
      INDIRECT_SITE_ITERATIONS * INDIRECT_SITE_ROUND_SUM);
  g_assert_cmpuint (n_entry_gate_visits, ==, 0);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);
  g_free (recorder->recorded_backpatches);
  g_object_unref (observer);
  g_object_unref (recorder);
  indirect_site_code_clear (&code);
}

TESTCASE (prefetched_excluded_calls_should_compile_nothing_there)
{
  IndirectSiteCode code;
  GumMemoryRange excluded;
  TestSlowPathObserver * recorder;
  guint result;
  GumStalker * stalker;

  indirect_site_code_init (&code, INDIRECT_SITE_CALLS);
  excluded.base_address = GUM_ADDRESS (code.spare_target);
  excluded.size = GUM_ADDRESS (code.targets[INDIRECT_SITE_EXCLUDED_COUNT]) -
      excluded.base_address;
  recorder = g_object_new (TEST_TYPE_SLOW_PATH_OBSERVER, NULL);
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
      recorder->recorded_size);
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
test_switch_callback_edges (TestStalkerFixture * fixture,
                            EdgeSiteKind kind)
{
  EdgeSiteCode code;
  TestSwitchingObserver * observer;
  guint result, i;

  edge_site_code_init (&code, kind);
  observer = g_object_new (TEST_TYPE_SWITCHING_OBSERVER, NULL);
  observer->observed_range.base_address = GUM_ADDRESS (code.code);
  observer->observed_range.size = code.size;
  observer->alternative = code.alternative;
  observer->redirected_from_insn = code.edge_sources[EDGE_SITE_COUNT - 1];
  observer->redirected_start_address = code.target;

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);
  gum_stalker_set_observer (fixture->stalker, GUM_STALKER_OBSERVER (observer));
  result = code.run (EDGE_SITE_ITERATIONS);
  gum_stalker_set_observer (fixture->stalker, NULL);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (result, ==, EDGE_SITE_ALTERNATIVE_INCREMENT +
      EDGE_SITE_ITERATIONS * code.round_sum);
  for (i = 0; i != EDGE_SITE_COUNT; i++)
  {
    g_assert_cmpuint (test_switching_observer_count_switches (observer,
        code.edge_sources[i], code.target), >, 0);
  }

  g_object_unref (observer);
  edge_site_code_clear (&code);
}

TESTCASE (shared_store_should_share_return_targets)
{
  ReturnSiteCode code;
  TestSlowPathObserver * observer;
  SharingThread creator;
  guint result;
  guint64 n_slow_returns;

  if (skip_if_stores_are_private ())
    return;

  return_site_code_init (&code);
  observer = g_object_new (TEST_TYPE_SLOW_PATH_OBSERVER, NULL);

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  sharing_thread_start (&creator, fixture->stalker, NULL, GUM_NOTHING,
      code.run, NULL);
  sdc_await_run_confirmation (&creator.channel);

  fixture->sink->mask = GUM_NOTHING;
  gum_stalker_follow_me (fixture->stalker, NULL,
      GUM_EVENT_SINK (fixture->sink));
  gum_stalker_set_observer (fixture->stalker, GUM_STALKER_OBSERVER (observer));
  n_slow_returns = count_metered_slow_paths (code.metered_run,
      RETURN_SITE_ITERATIONS, &observer->n_rets, &result);
  gum_stalker_set_observer (fixture->stalker, NULL);
  gum_stalker_unfollow_me (fixture->stalker);

  sharing_thread_finish (&creator);

  g_assert_cmpuint (creator.result, ==,
      SHARING_WORKLOAD_ITERATIONS * RETURN_SITE_COUNT * 1001);
  g_assert_cmpuint (result, ==,
      RETURN_SITE_ITERATIONS * RETURN_SITE_COUNT * 1001);
  g_assert_cmpuint (n_slow_returns, <, RETURN_SITE_COUNT);

  g_object_unref (observer);
  return_site_code_clear (&code);
}

TESTCASE (shared_store_should_share_jump_targets)
{
  test_store_sharing_of_indirect_site (fixture, INDIRECT_SITE_JUMPS);
}

TESTCASE (shared_store_should_share_call_targets)
{
  test_store_sharing_of_indirect_site (fixture, INDIRECT_SITE_CALLS);
}

static void
test_store_sharing_of_indirect_site (TestStalkerFixture * fixture,
                                     IndirectSiteKind kind)
{
  IndirectSiteCode code;
  TestSlowPathObserver * observer;
  SharingThread creator;
  guint result;
  guint64 n_slow_paths;

  if (skip_if_stores_are_private ())
    return;

  indirect_site_code_init (&code, kind);
  observer = g_object_new (TEST_TYPE_SLOW_PATH_OBSERVER, NULL);

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  sharing_thread_start (&creator, fixture->stalker, NULL, GUM_NOTHING,
      code.run, NULL);
  sdc_await_run_confirmation (&creator.channel);

  fixture->sink->mask = GUM_NOTHING;
  gum_stalker_follow_me (fixture->stalker, NULL,
      GUM_EVENT_SINK (fixture->sink));
  gum_stalker_set_observer (fixture->stalker, GUM_STALKER_OBSERVER (observer));
  n_slow_paths = count_metered_slow_paths (code.metered_run,
      INDIRECT_SITE_ITERATIONS,
      (kind == INDIRECT_SITE_JUMPS)
          ? &observer->n_jmp_regs
          : &observer->n_call_regs,
      &result);
  gum_stalker_set_observer (fixture->stalker, NULL);
  gum_stalker_unfollow_me (fixture->stalker);

  sharing_thread_finish (&creator);

  g_assert_cmpuint (creator.result, ==,
      SHARING_WORKLOAD_ITERATIONS * INDIRECT_SITE_ROUND_SUM);
  g_assert_cmpuint (result, ==,
      INDIRECT_SITE_ITERATIONS * INDIRECT_SITE_ROUND_SUM);
  g_assert_cmpuint (n_slow_paths, <, INDIRECT_SITE_TARGET_COUNT);

  g_object_unref (observer);
  indirect_site_code_clear (&code);
}

TESTCASE (megamorphic_shared_site_should_stay_out_of_c_after_warm_up)
{
  IndirectSiteCode code;
  MegamorphicThread thread;
  gint phase;
  gboolean completed_while_locked;

  if (skip_if_stores_are_private ())
    return;

  indirect_site_code_init (&code, INDIRECT_SITE_CALLS);

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  megamorphic_thread_start (&thread, fixture->stalker, code.run);
  for (phase = 0; phase != MEGAMORPHIC_PHASE_COUNT - 1; phase++)
    g_assert_true (megamorphic_thread_run_phase (&thread, phase, NULL));
  completed_while_locked = megamorphic_thread_run_phase (&thread, phase,
      fixture->stalker);
  megamorphic_thread_finish (&thread);

  g_assert_true (completed_while_locked);
  for (phase = 0; phase != MEGAMORPHIC_PHASE_COUNT; phase++)
  {
    g_assert_cmpuint (thread.results[phase], ==,
        INDIRECT_SITE_ITERATIONS * INDIRECT_SITE_ROUND_SUM);
  }
  g_assert_cmpuint (thread.entry_gate_visits[0], >=,
      INDIRECT_SITE_TARGET_COUNT);
  g_assert_cmpuint (thread.entry_gate_visits[MEGAMORPHIC_PHASE_COUNT - 1], ==,
      0);

  indirect_site_code_clear (&code);
}

TESTCASE (indirect_branches_should_preserve_overflow_flag)
{
  OverflowFlagCode code;
  guint round, i;
  guint call_flags[OVERFLOW_FLAG_ROUNDS][OVERFLOW_FLAG_TARGET_COUNT];
  guint jump_flags[OVERFLOW_FLAG_ROUNDS][OVERFLOW_FLAG_TARGET_COUNT];
  guint ret_flags[OVERFLOW_FLAG_ROUNDS][OVERFLOW_FLAG_TARGET_COUNT];

  overflow_flag_code_init (&code);

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);
  for (round = 0; round != OVERFLOW_FLAG_ROUNDS; round++)
  {
    for (i = 0; i != OVERFLOW_FLAG_TARGET_COUNT; i++)
    {
      call_flags[round][i] = code.call (i);
      jump_flags[round][i] = code.jump (i);
      ret_flags[round][i] = code.ret (i);
    }
  }
  gum_stalker_unfollow_me (fixture->stalker);

  for (round = 0; round != OVERFLOW_FLAG_ROUNDS; round++)
  {
    for (i = 0; i != OVERFLOW_FLAG_TARGET_COUNT; i++)
    {
      g_assert_cmphex (call_flags[round][i] & OVERFLOW_FLAG, ==,
          OVERFLOW_FLAG);
      g_assert_cmphex (jump_flags[round][i] & OVERFLOW_FLAG, ==,
          OVERFLOW_FLAG);
      g_assert_cmphex (ret_flags[round][i] & OVERFLOW_FLAG, ==,
          OVERFLOW_FLAG);
    }
  }

  overflow_flag_code_clear (&code);
}

STALKED_CODE static guint
count_entry_gate_visits (ReturnSiteFunc run,
                         guint n,
                         guint * result)
{
  guint visits_before;

  visits_before = _gum_stalker_get_current_entry_gate_visits ();
  *result = run (n);

  return _gum_stalker_get_current_entry_gate_visits () - visits_before;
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
  count_slow_paths_in_round (meter, 0, counter, result);

  return count_slow_paths_in_round (meter, n, counter, result);
}

STALKED_CODE static guint64
count_slow_paths_in_round (SlowPathMeterFunc meter,
                           guint n,
                           const volatile guint64 * counter,
                           guint * result)
{
  SlowPathMeasurement measurement;

  measurement.counter = counter;
  measurement.n = n;
  *result = meter (&measurement);

  return measurement.n_slow_paths;
}

STALKED_CODE static void
count_entry_gate_visits_per_round (ReturnSiteFunc run,
                                   guint * n_visits,
                                   guint * result)
{
  guint i, visits_before;

  for (i = 0; i != INDIRECT_SITE_SETTLING_ROUNDS; i++)
  {
    visits_before = _gum_stalker_get_current_entry_gate_visits ();
    *result = run (0);
    n_visits[i] = _gum_stalker_get_current_entry_gate_visits () -
        visits_before;
  }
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
    n_slow_paths[i] = count_metered_slow_paths (meter, INDIRECT_SITE_ITERATIONS,
        counter, result);
  }
}

static void
prefetch_recorded_backpatches (GumStalker * stalker,
                               const guint8 * backpatches,
                               gsize size)
{
  gsize offset, backpatch_size;

  for (offset = 0;
      offset != size;
      offset += GUM_ALIGN_SIZE (sizeof (gsize) + backpatch_size, 8))
  {
    memcpy (&backpatch_size, backpatches + offset, sizeof (gsize));
    gum_stalker_prefetch_backpatch (stalker,
        (const GumBackpatch *) (backpatches + offset + sizeof (gsize)));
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

static void
exclude_indirect_site_targets (GumStalker * stalker,
                               const IndirectSiteCode * code,
                               guint n)
{
  GumMemoryRange range;

  range.base_address = GUM_ADDRESS (code->spare_target);
  range.size = GUM_ADDRESS (code->targets[n]) - range.base_address;
  gum_stalker_exclude (stalker, &range);
}

static guint
count_returns_from (GumMetalArray * events,
                    gconstpointer target)
{
  guint n = 0;
  guint i;

  for (i = 0; i != events->length; i++)
  {
    const GumEvent * ev = gum_metal_array_element_at (events, i);

    if (ev->type == GUM_RET &&
        (const guint8 *) ev->ret.location >= (const guint8 *) target &&
        (const guint8 *) ev->ret.location < (const guint8 *) target + 4)
    {
      n++;
    }
  }

  return n;
}

static guint
current_pending_calls (GumStalker * stalker)
{
  return _gum_stalker_get_pending_calls (stalker,
      gum_process_get_current_thread_id ());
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
overflow_flag_code_init (OverflowFlagCode * self)
{
  gsize page_size;
  gpointer * flag_targets, * ret_stubs;
  GumX86Writer cw;
  GumAddress ret_callee;
  guint i;

  page_size = gum_query_page_size ();
  self->size = 2 * page_size;
  self->code = gum_memory_allocate (NULL, self->size, page_size, GUM_PAGE_RW);
  flag_targets = (gpointer *) self->code;
  ret_stubs = flag_targets + OVERFLOW_FLAG_TARGET_COUNT;
  gum_x86_writer_init (&cw, self->code + page_size);

  ret_callee = cw.pc;
  put_set_overflow_flag (&cw);
  gum_x86_writer_put_ret (&cw);

  for (i = 0; i != OVERFLOW_FLAG_TARGET_COUNT; i++)
  {
    flag_targets[i] = gum_x86_writer_cur (&cw);
    put_return_flags (&cw);

    ret_stubs[i] = gum_x86_writer_cur (&cw);
    gum_x86_writer_put_call_address (&cw, ret_callee);
    put_return_flags (&cw);
  }

  self->call = GUM_POINTER_TO_FUNCPTR (ReturnSiteFunc,
      gum_x86_writer_cur (&cw));
  put_dispatch_on_first_argument (&cw, flag_targets);
  put_set_overflow_flag (&cw);
  gum_x86_writer_put_call_reg (&cw, GUM_X86_XCX);
  gum_x86_writer_put_ret (&cw);

  self->jump = GUM_POINTER_TO_FUNCPTR (ReturnSiteFunc,
      gum_x86_writer_cur (&cw));
  put_dispatch_on_first_argument (&cw, flag_targets);
  put_set_overflow_flag (&cw);
  gum_x86_writer_put_jmp_reg (&cw, GUM_X86_XCX);

  self->ret = GUM_POINTER_TO_FUNCPTR (ReturnSiteFunc,
      gum_x86_writer_cur (&cw));
  put_dispatch_on_first_argument (&cw, ret_stubs);
  gum_x86_writer_put_jmp_reg (&cw, GUM_X86_XCX);

  gum_x86_writer_flush (&cw);
  g_assert_cmpuint (gum_x86_writer_offset (&cw), <=, page_size);
  gum_memory_mark_code (self->code + page_size, page_size);
  gum_x86_writer_clear (&cw);
}

static void
overflow_flag_code_clear (OverflowFlagCode * self)
{
  gum_memory_free (self->code, self->size);
}

static void
put_dispatch_on_first_argument (GumX86Writer * cw,
                                gpointer * table)
{
  gum_x86_writer_put_push_reg (cw, GUM_X86_XBX);
  put_load_first_argument_after_push (cw, GUM_X86_XDX);
  gum_x86_writer_put_pop_reg (cw, GUM_X86_XBX);
  gum_x86_writer_put_and_reg_u32 (cw, GUM_X86_EDX,
      OVERFLOW_FLAG_TARGET_COUNT - 1);
  gum_x86_writer_put_mov_reg_address (cw, GUM_X86_XCX, GUM_ADDRESS (table));
  gum_x86_writer_put_mov_reg_base_index_scale_offset_ptr (cw, GUM_X86_XCX,
      GUM_X86_XCX, GUM_X86_XDX, sizeof (gpointer), 0);
}

static void
put_set_overflow_flag (GumX86Writer * cw)
{
  gum_x86_writer_put_mov_reg_u32 (cw, GUM_X86_EAX, G_MAXINT32);
  gum_x86_writer_put_add_reg_imm (cw, GUM_X86_EAX, 1);
}

static void
put_return_flags (GumX86Writer * cw)
{
  gum_x86_writer_put_pushfx (cw);
  gum_x86_writer_put_pop_reg (cw, GUM_X86_XAX);
  gum_x86_writer_put_ret (cw);
}

static void
megamorphic_thread_start (MegamorphicThread * self,
                          GumStalker * stalker,
                          ReturnSiteFunc run)
{
  memset (self, 0, sizeof (MegamorphicThread));
  self->stalker = stalker;
  self->run = run;

  self->thread = g_thread_new ("stalker-test-megamorphic",
      run_megamorphic_thread, self);
}

static gboolean
megamorphic_thread_run_phase (MegamorphicThread * self,
                              gint phase,
                              GumStalker * locker)
{
  gint64 deadline;
  gboolean completed;

  while (g_atomic_int_get (&self->phases_waited) <= phase)
    g_thread_yield ();

  if (locker != NULL)
    _gum_stalker_acquire_code_lock (locker, self->thread_id);

  g_atomic_int_set (&self->phases_started, phase + 1);

  deadline = g_get_monotonic_time () +
      (MEGAMORPHIC_DEADLINE_SECONDS * G_USEC_PER_SEC);
  while (g_atomic_int_get (&self->phases_done) <= phase &&
      g_get_monotonic_time () < deadline)
  {
    g_thread_yield ();
  }
  completed = g_atomic_int_get (&self->phases_done) > phase;

  if (locker != NULL)
    _gum_stalker_release_code_lock (locker, self->thread_id);

  return completed;
}

static void
megamorphic_thread_finish (MegamorphicThread * self)
{
  g_thread_join (self->thread);
}

static gpointer
run_megamorphic_thread (gpointer data)
{
  MegamorphicThread * self = data;
  gint phase;

  self->thread_id = gum_process_get_current_thread_id ();

  gum_stalker_follow_me (self->stalker, NULL, NULL);

  for (phase = 0; phase != MEGAMORPHIC_PHASE_COUNT; phase++)
    run_megamorphic_phase (self);

  gum_stalker_unfollow_me (self->stalker);

  return NULL;
}

STALKED_CODE static void
run_megamorphic_phase (MegamorphicThread * self)
{
  gint phase;
  guint visits_before;

  phase = megamorphic_thread_await_start (self);

  visits_before = _gum_stalker_get_current_entry_gate_visits ();
  self->results[phase] = self->run (INDIRECT_SITE_ITERATIONS);
  self->entry_gate_visits[phase] =
      _gum_stalker_get_current_entry_gate_visits () - visits_before;

  g_atomic_int_set (&self->phases_done, phase + 1);
}

static GUM_NOINLINE gint
megamorphic_thread_await_start (MegamorphicThread * self)
{
  gint phase;

  phase = g_atomic_int_get (&self->phases_done);

  while (g_atomic_int_get (&self->phases_started) <= phase)
  {
    g_atomic_int_set (&self->phases_waited, phase + 1);
    g_thread_yield ();
  }

  return phase;
}

static void
return_site_code_init (ReturnSiteCode * self)
{
  GumX86Writer cw;
  GumAddress callee, nest, enter_nest, run, recurse_body;
  gconstpointer escape = self + 1;
  gconstpointer done = self + 2;
  gconstpointer loop = self + 3;
  gconstpointer base_case = self + 4;
  guint i;

  self->size = gum_query_page_size ();
  self->code = gum_memory_allocate (NULL, self->size, self->size, GUM_PAGE_RW);
  gum_x86_writer_init (&cw, self->code);

  callee = cw.pc;
  gum_x86_writer_put_add_reg_imm (&cw, GUM_X86_EAX, 1);
  gum_x86_writer_put_ret (&cw);

  nest = cw.pc;
  gum_x86_writer_put_dec_reg (&cw, GUM_X86_EDX);
  gum_x86_writer_put_jcc_short_label (&cw, X86_INS_JE, escape, GUM_NO_HINT);
  gum_x86_writer_put_call_address (&cw, nest);
  gum_x86_writer_put_ret (&cw);
  gum_x86_writer_put_label (&cw, escape);
  gum_x86_writer_put_mov_reg_reg (&cw, GUM_X86_XSP, GUM_X86_XSI);
  gum_x86_writer_put_jmp_reg (&cw, GUM_X86_XAX);

  enter_nest = cw.pc;
  gum_x86_writer_put_pop_reg (&cw, GUM_X86_XAX);
  gum_x86_writer_put_jmp_address (&cw, nest);

  run = cw.pc;
  gum_x86_writer_put_push_reg (&cw, GUM_X86_XBX);
  put_load_first_argument_after_push (&cw, GUM_X86_XBX);
  gum_x86_writer_put_xor_reg_reg (&cw, GUM_X86_EAX, GUM_X86_EAX);
  gum_x86_writer_put_test_reg_reg (&cw, GUM_X86_EBX, GUM_X86_EBX);
  gum_x86_writer_put_jcc_near_label (&cw, X86_INS_JE, done, GUM_NO_HINT);
  gum_x86_writer_put_label (&cw, loop);
  for (i = 0; i != RETURN_SITE_COUNT; i++)
  {
    gum_x86_writer_put_call_address (&cw, callee);
    self->return_sites[i] = gum_x86_writer_cur (&cw);
    gum_x86_writer_put_add_reg_imm (&cw, GUM_X86_EAX, 1000);
  }
  gum_x86_writer_put_dec_reg (&cw, GUM_X86_EBX);
  gum_x86_writer_put_jcc_near_label (&cw, X86_INS_JNE, loop, GUM_NO_HINT);
  gum_x86_writer_put_label (&cw, done);
  gum_x86_writer_put_pop_reg (&cw, GUM_X86_XBX);
  gum_x86_writer_put_ret (&cw);

  self->run_after_escape = GUM_POINTER_TO_FUNCPTR (ReturnSiteFunc,
      gum_x86_writer_cur (&cw));
  gum_x86_writer_put_push_reg (&cw, GUM_X86_XSI);
  gum_x86_writer_put_mov_reg_reg (&cw, GUM_X86_XSI, GUM_X86_XSP);
  gum_x86_writer_put_mov_reg_u32 (&cw, GUM_X86_EDX, RETURN_SITE_ESCAPE_DEPTH);
  gum_x86_writer_put_call_address (&cw, enter_nest);
  gum_x86_writer_put_pop_reg (&cw, GUM_X86_XSI);
  gum_x86_writer_put_jmp_address (&cw, run);

  recurse_body = cw.pc;
  gum_x86_writer_put_test_reg_reg (&cw, GUM_X86_EAX, GUM_X86_EAX);
  gum_x86_writer_put_jcc_short_label (&cw, X86_INS_JE, base_case,
      GUM_NO_HINT);
  gum_x86_writer_put_dec_reg (&cw, GUM_X86_EAX);
  gum_x86_writer_put_call_address (&cw, recurse_body);
  gum_x86_writer_put_inc_reg (&cw, GUM_X86_EAX);
  gum_x86_writer_put_label (&cw, base_case);
  gum_x86_writer_put_ret (&cw);

  self->recurse = GUM_POINTER_TO_FUNCPTR (ReturnSiteFunc,
      gum_x86_writer_cur (&cw));
  gum_x86_writer_put_push_reg (&cw, GUM_X86_XBX);
  put_load_first_argument_after_push (&cw, GUM_X86_XAX);
  gum_x86_writer_put_pop_reg (&cw, GUM_X86_XBX);
  gum_x86_writer_put_call_address (&cw, recurse_body);
  gum_x86_writer_put_ret (&cw);

  self->metered_run = put_slow_path_meter (&cw, run);
  self->metered_run_after_escape = put_slow_path_meter (&cw,
      GUM_ADDRESS (self->run_after_escape));

  gum_x86_writer_flush (&cw);
  g_assert_cmpuint (gum_x86_writer_offset (&cw), <=, self->size);
  gum_memory_mark_code (self->code, gum_x86_writer_offset (&cw));
  gum_x86_writer_clear (&cw);

  self->run = GUM_POINTER_TO_FUNCPTR (ReturnSiteFunc, GSIZE_TO_POINTER (run));
}

static SlowPathMeterFunc
put_slow_path_meter (GumX86Writer * cw,
                     GumAddress func)
{
  SlowPathMeterFunc meter;

  meter = GUM_POINTER_TO_FUNCPTR (SlowPathMeterFunc, gum_x86_writer_cur (cw));

  gum_x86_writer_put_push_reg (cw, GUM_X86_XBX);
  put_load_first_argument_after_push (cw, GUM_X86_XBX);
  put_load_slow_path_count (cw, GUM_X86_XCX);
  gum_x86_writer_put_mov_reg_offset_ptr_reg (cw, GUM_X86_XBX,
      G_STRUCT_OFFSET (SlowPathMeasurement, n_slow_paths), GUM_X86_XCX);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_XAX, GUM_X86_XBX,
      G_STRUCT_OFFSET (SlowPathMeasurement, n));
  gum_x86_writer_put_call_address_with_arguments (cw, GUM_CALL_CAPI, func, 1,
      GUM_ARG_REGISTER, GUM_X86_XAX);
  put_load_slow_path_count (cw, GUM_X86_XCX);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_XDX, GUM_X86_XBX,
      G_STRUCT_OFFSET (SlowPathMeasurement, n_slow_paths));
  gum_x86_writer_put_sub_reg_reg (cw, GUM_X86_XCX, GUM_X86_XDX);
  gum_x86_writer_put_mov_reg_offset_ptr_reg (cw, GUM_X86_XBX,
      G_STRUCT_OFFSET (SlowPathMeasurement, n_slow_paths), GUM_X86_XCX);
  gum_x86_writer_put_pop_reg (cw, GUM_X86_XBX);
  gum_x86_writer_put_ret (cw);

  return meter;
}

static void
put_load_slow_path_count (GumX86Writer * cw,
                          GumX86Reg reg)
{
  gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, reg, GUM_X86_XBX,
      G_STRUCT_OFFSET (SlowPathMeasurement, counter));
  gum_x86_writer_put_mov_reg_reg_ptr (cw, reg, reg);
}

static void
return_site_code_clear (ReturnSiteCode * self)
{
  gum_memory_free (self->code, self->size);
}

static void
indirect_site_code_init (IndirectSiteCode * self,
                         IndirectSiteKind kind)
{
  gsize page_size;
  gpointer * table;
  GumX86Writer cw;
  gconstpointer dispatch = self + 1;
  gconstpointer loop = self + 2;
  gconstpointer done = self + 3;
  guint i;

  page_size = gum_query_page_size ();
  self->size = 2 * page_size;
  self->code = gum_memory_allocate (NULL, self->size, page_size, GUM_PAGE_RW);
  table = (gpointer *) self->code;
  gum_x86_writer_init (&cw, self->code + page_size);

  self->spare_target = gum_x86_writer_cur (&cw);
  gum_x86_writer_put_add_reg_imm (&cw, GUM_X86_EAX, 1);
  gum_x86_writer_put_ret (&cw);

  for (i = 0; i != INDIRECT_SITE_TARGET_COUNT; i++)
  {
    self->targets[i] = gum_x86_writer_cur (&cw);
    table[i] = gum_x86_writer_cur (&cw);

    gum_x86_writer_put_add_reg_imm (&cw, GUM_X86_EAX, i + 1);
    if (kind == INDIRECT_SITE_JUMPS)
      gum_x86_writer_put_jmp_near_label (&cw, dispatch);
    else
      gum_x86_writer_put_ret (&cw);
  }
  self->run = GUM_POINTER_TO_FUNCPTR (ReturnSiteFunc,
      gum_x86_writer_cur (&cw));
  gum_x86_writer_put_push_reg (&cw, GUM_X86_XBX);
  put_load_first_argument_after_push (&cw, GUM_X86_XBX);
  gum_x86_writer_put_shl_reg_u8 (&cw, GUM_X86_EBX,
      INDIRECT_SITE_TARGET_COUNT_LOG2);
  gum_x86_writer_put_xor_reg_reg (&cw, GUM_X86_EAX, GUM_X86_EAX);
  if (kind == INDIRECT_SITE_JUMPS)
  {
    gum_x86_writer_put_label (&cw, dispatch);
    gum_x86_writer_put_test_reg_reg (&cw, GUM_X86_EBX, GUM_X86_EBX);
    gum_x86_writer_put_jcc_near_label (&cw, X86_INS_JE, done, GUM_NO_HINT);
    gum_x86_writer_put_dec_reg (&cw, GUM_X86_EBX);
    put_load_indirect_site_target (&cw, table);
    self->site_block = NULL;
    self->site = gum_x86_writer_cur (&cw);
    gum_x86_writer_put_jmp_reg (&cw, GUM_X86_XDX);
  }
  else
  {
    gum_x86_writer_put_test_reg_reg (&cw, GUM_X86_EBX, GUM_X86_EBX);
    gum_x86_writer_put_jcc_near_label (&cw, X86_INS_JE, done, GUM_NO_HINT);
    gum_x86_writer_put_label (&cw, loop);
    self->site_block = gum_x86_writer_cur (&cw);
    put_load_indirect_site_target (&cw, table);
    self->site = gum_x86_writer_cur (&cw);
    gum_x86_writer_put_call_reg (&cw, GUM_X86_XDX);
    gum_x86_writer_put_dec_reg (&cw, GUM_X86_EBX);
    gum_x86_writer_put_jcc_near_label (&cw, X86_INS_JNE, loop, GUM_NO_HINT);
  }
  gum_x86_writer_put_label (&cw, done);
  gum_x86_writer_put_pop_reg (&cw, GUM_X86_XBX);
  gum_x86_writer_put_ret (&cw);

  self->activate = GUM_POINTER_TO_FUNCPTR (ReturnSiteFunc,
      gum_x86_writer_cur (&cw));
  gum_x86_writer_put_ret (&cw);

  self->metered_run = put_slow_path_meter (&cw, GUM_ADDRESS (self->run));

  gum_x86_writer_flush (&cw);
  g_assert_cmpuint (gum_x86_writer_offset (&cw), <=, page_size);
  gum_memory_mark_code (self->code + page_size, page_size);
  gum_x86_writer_clear (&cw);
}

static void
indirect_site_code_clear (IndirectSiteCode * self)
{
  gum_memory_free (self->code, self->size);
}

static void
return_address_site_code_init (ReturnAddressSiteCode * self)
{
  gsize page_size;
  GumX86Writer cw;
  gpointer target;
  guint i;

  page_size = gum_query_page_size ();
  self->size = page_size +
      GUM_ALIGN_SIZE (RETURN_ADDRESS_SITE_COUNT * 16, page_size);
  self->code = gum_memory_allocate (NULL, self->size, page_size, GUM_PAGE_RW);

  self->excluded.base_address = GUM_ADDRESS (self->code);
  self->excluded.size = page_size;

  target = self->code;
  gum_x86_writer_init (&cw, target);
  gum_x86_writer_put_add_reg_imm (&cw, GUM_X86_EAX, 1);
  gum_x86_writer_put_ret (&cw);
  gum_x86_writer_flush (&cw);

  self->run = GUM_POINTER_TO_FUNCPTR (ReturnSiteFunc,
      self->code + page_size);
  gum_x86_writer_reset (&cw, self->code + page_size);
  gum_x86_writer_put_xor_reg_reg (&cw, GUM_X86_EAX, GUM_X86_EAX);
  for (i = 0; i != RETURN_ADDRESS_SITE_COUNT; i++)
  {
    gum_x86_writer_put_mov_reg_address (&cw, GUM_X86_XDX,
        GUM_ADDRESS (target));
    gum_x86_writer_put_call_reg (&cw, GUM_X86_XDX);
  }
  gum_x86_writer_put_ret (&cw);
  gum_x86_writer_flush (&cw);
  g_assert_cmpuint (gum_x86_writer_offset (&cw), <=, self->size - page_size);
  gum_x86_writer_clear (&cw);

  gum_memory_mark_code (self->code, self->size);
}

static void
return_address_site_code_clear (ReturnAddressSiteCode * self)
{
  gum_memory_free (self->code, self->size);
}

static void
put_load_indirect_site_target (GumX86Writer * cw,
                               gpointer * table)
{
  gum_x86_writer_put_mov_reg_address (cw, GUM_X86_XCX, GUM_ADDRESS (table));
  gum_x86_writer_put_mov_reg_reg (cw, GUM_X86_EDX, GUM_X86_EBX);
  gum_x86_writer_put_and_reg_u32 (cw, GUM_X86_EDX,
      INDIRECT_SITE_TARGET_COUNT - 1);
  gum_x86_writer_put_mov_reg_base_index_scale_offset_ptr (cw, GUM_X86_XDX,
      GUM_X86_XCX, GUM_X86_XDX, sizeof (gpointer), 0);
}

static void
shared_target_code_init (SharedTargetCode * self)
{
  GumX86Writer cw;
  GumAddress target, run;
  GumAddress jump_stubs[SHARED_TARGET_SITES_PER_KIND];
  GumAddress return_stubs[SHARED_TARGET_SITES_PER_KIND];
  gconstpointer loop = self + 1;
  gconstpointer done = self + 2;
  guint i;

  self->size = gum_query_page_size ();
  self->code = gum_memory_allocate (NULL, self->size, self->size, GUM_PAGE_RW);
  gum_x86_writer_init (&cw, self->code);

  target = cw.pc;
  gum_x86_writer_put_add_reg_imm (&cw, GUM_X86_EAX, 1);
  gum_x86_writer_put_ret (&cw);
  self->target = self->code;
  self->target_range.base_address = target;
  self->target_range.size = cw.pc - target;

  for (i = 0; i != SHARED_TARGET_SITES_PER_KIND; i++)
  {
    jump_stubs[i] = cw.pc;
    gum_x86_writer_put_mov_reg_address (&cw, GUM_X86_XCX, target);
    gum_x86_writer_put_jmp_reg (&cw, GUM_X86_XCX);

    return_stubs[i] = cw.pc;
    gum_x86_writer_put_mov_reg_address (&cw, GUM_X86_XCX, target);
    gum_x86_writer_put_push_reg (&cw, GUM_X86_XCX);
    gum_x86_writer_put_ret (&cw);
  }

  run = cw.pc;
  gum_x86_writer_put_push_reg (&cw, GUM_X86_XBX);
  put_load_first_argument_after_push (&cw, GUM_X86_XBX);
  gum_x86_writer_put_xor_reg_reg (&cw, GUM_X86_EAX, GUM_X86_EAX);
  gum_x86_writer_put_test_reg_reg (&cw, GUM_X86_EBX, GUM_X86_EBX);
  gum_x86_writer_put_jcc_near_label (&cw, X86_INS_JE, done, GUM_NO_HINT);
  gum_x86_writer_put_label (&cw, loop);
  for (i = 0; i != SHARED_TARGET_SITES_PER_KIND; i++)
  {
    gboolean calls_first = (i % 2) != 0;

    if (calls_first)
      gum_x86_writer_put_call_address (&cw, target);
    gum_x86_writer_put_call_address (&cw, jump_stubs[i]);
    gum_x86_writer_put_call_address (&cw, return_stubs[i]);
    if (!calls_first)
      gum_x86_writer_put_call_address (&cw, target);
  }
  gum_x86_writer_put_dec_reg (&cw, GUM_X86_EBX);
  gum_x86_writer_put_jcc_near_label (&cw, X86_INS_JNE, loop, GUM_NO_HINT);
  gum_x86_writer_put_label (&cw, done);
  gum_x86_writer_put_pop_reg (&cw, GUM_X86_XBX);
  gum_x86_writer_put_ret (&cw);

  gum_x86_writer_flush (&cw);
  g_assert_cmpuint (gum_x86_writer_offset (&cw), <=, self->size);
  gum_memory_mark_code (self->code, gum_x86_writer_offset (&cw));
  gum_x86_writer_clear (&cw);

  self->run = GUM_POINTER_TO_FUNCPTR (ReturnSiteFunc, GSIZE_TO_POINTER (run));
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
  GumX86Writer cw;
  GumAddress alternative, target, dispatch, run;
  GumAddress callees[EDGE_SITE_COUNT];
  GumAddress jump_stubs[EDGE_SITE_COUNT];
  gconstpointer loop = self + 1;
  gconstpointer done = self + 2;
  guint i;

  self->size = gum_query_page_size ();
  self->code = gum_memory_allocate (NULL, self->size, self->size, GUM_PAGE_RW);
  gum_x86_writer_init (&cw, self->code);

  alternative = cw.pc;
  gum_x86_writer_put_add_reg_imm (&cw, GUM_X86_EAX,
      EDGE_SITE_ALTERNATIVE_INCREMENT);
  gum_x86_writer_put_ret (&cw);
  self->alternative = GSIZE_TO_POINTER (alternative);

  target = cw.pc;
  gum_x86_writer_put_add_reg_imm (&cw, GUM_X86_EAX, 1);
  gum_x86_writer_put_ret (&cw);

  for (i = 0; i != EDGE_SITE_COUNT; i++)
  {
    callees[i] = cw.pc;
    gum_x86_writer_put_add_reg_imm (&cw, GUM_X86_EAX, i + 1);
    if (kind == EDGE_SITE_RETURNS)
      self->edge_sources[i] = GSIZE_TO_POINTER (cw.pc);
    gum_x86_writer_put_ret (&cw);

    jump_stubs[i] = cw.pc;
    gum_x86_writer_put_mov_reg_address (&cw, GUM_X86_XCX, target);
    if (kind == EDGE_SITE_JUMPS)
      self->edge_sources[i] = GSIZE_TO_POINTER (cw.pc);
    gum_x86_writer_put_jmp_reg (&cw, GUM_X86_XCX);
  }

  dispatch = cw.pc;
  gum_x86_writer_put_call_reg (&cw, GUM_X86_XCX);
  if (kind == EDGE_SITE_RETURNS)
    self->target = GSIZE_TO_POINTER (cw.pc);
  gum_x86_writer_put_ret (&cw);

  run = cw.pc;
  gum_x86_writer_put_push_reg (&cw, GUM_X86_XBX);
  put_load_first_argument_after_push (&cw, GUM_X86_XBX);
  gum_x86_writer_put_xor_reg_reg (&cw, GUM_X86_EAX, GUM_X86_EAX);
  gum_x86_writer_put_call_address (&cw, alternative);
  gum_x86_writer_put_test_reg_reg (&cw, GUM_X86_EBX, GUM_X86_EBX);
  gum_x86_writer_put_jcc_near_label (&cw, X86_INS_JE, done, GUM_NO_HINT);
  gum_x86_writer_put_label (&cw, loop);
  for (i = 0; i != EDGE_SITE_COUNT; i++)
  {
    switch (kind)
    {
      case EDGE_SITE_JUMPS:
        gum_x86_writer_put_call_address (&cw, jump_stubs[i]);
        break;
      case EDGE_SITE_CALLS:
        gum_x86_writer_put_mov_reg_address (&cw, GUM_X86_XCX, target);
        self->edge_sources[i] = GSIZE_TO_POINTER (cw.pc);
        gum_x86_writer_put_call_reg (&cw, GUM_X86_XCX);
        break;
      case EDGE_SITE_RETURNS:
        gum_x86_writer_put_mov_reg_address (&cw, GUM_X86_XCX, callees[i]);
        gum_x86_writer_put_call_address (&cw, dispatch);
        break;
      default:
        g_assert_not_reached ();
    }
  }
  gum_x86_writer_put_dec_reg (&cw, GUM_X86_EBX);
  gum_x86_writer_put_jcc_near_label (&cw, X86_INS_JNE, loop, GUM_NO_HINT);
  gum_x86_writer_put_label (&cw, done);
  gum_x86_writer_put_pop_reg (&cw, GUM_X86_XBX);
  gum_x86_writer_put_ret (&cw);

  gum_x86_writer_flush (&cw);
  g_assert_cmpuint (gum_x86_writer_offset (&cw), <=, self->size);
  gum_memory_mark_code (self->code, gum_x86_writer_offset (&cw));
  gum_x86_writer_clear (&cw);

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

  self->run = GUM_POINTER_TO_FUNCPTR (ReturnSiteFunc, GSIZE_TO_POINTER (run));
}

static void
edge_site_code_clear (EdgeSiteCode * self)
{
  gum_memory_free (self->code, self->size);
}

static void
test_slow_path_observer_class_init (TestSlowPathObserverClass * klass)
{
}

static void
test_slow_path_observer_iface_init (gpointer g_iface,
                                    gpointer iface_data)
{
  GumStalkerObserverInterface * iface = g_iface;

  iface->increment_call_reg = test_slow_path_observer_increment_call_reg;
  iface->increment_call_mem = test_slow_path_observer_increment_call_reg;
  iface->increment_ret_slow_path = test_slow_path_observer_increment_ret;
  iface->increment_jmp_reg = test_slow_path_observer_increment_jmp_reg;
  iface->increment_jmp_mem = test_slow_path_observer_increment_jmp_reg;
  iface->notify_backpatch = test_slow_path_observer_notify_backpatch;
}

static void
test_slow_path_observer_init (TestSlowPathObserver * self)
{
}

static void
test_slow_path_observer_increment_call_reg (GumStalkerObserver * observer)
{
  TEST_SLOW_PATH_OBSERVER (observer)->n_call_regs++;
}

static void
test_slow_path_observer_increment_ret (GumStalkerObserver * observer)
{
  TEST_SLOW_PATH_OBSERVER (observer)->n_rets++;
}

static void
test_slow_path_observer_increment_jmp_reg (GumStalkerObserver * observer)
{
  TEST_SLOW_PATH_OBSERVER (observer)->n_jmp_regs++;
}

static void
test_slow_path_observer_notify_backpatch (GumStalkerObserver * observer,
                                          const GumBackpatch * backpatch,
                                          gsize size)
{
  TestSlowPathObserver * self = TEST_SLOW_PATH_OBSERVER (observer);
  guint8 * record;

  self->n_backpatches++;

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
test_switching_observer_class_init (TestSwitchingObserverClass * klass)
{
}

static void
test_switching_observer_iface_init (gpointer g_iface,
                                    gpointer iface_data)
{
  GumStalkerObserverInterface * iface = g_iface;

  iface->switch_callback = test_switching_observer_switch_callback;
}

static void
test_switching_observer_init (TestSwitchingObserver * self)
{
}

static void
test_switching_observer_switch_callback (GumStalkerObserver * observer,
                                         gpointer from_address,
                                         gpointer start_address,
                                         gpointer from_insn,
                                         gpointer * target)
{
  TestSwitchingObserver * self = TEST_SWITCHING_OBSERVER (observer);

  if (!GUM_MEMORY_RANGE_INCLUDES (&self->observed_range,
        GUM_ADDRESS (from_insn)))
  {
    return;
  }

  test_switching_observer_obtain_edge (self, from_insn, start_address)->n++;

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
test_switching_observer_obtain_edge (TestSwitchingObserver * self,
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
test_switching_observer_count_switches (TestSwitchingObserver * self,
                                        gconstpointer from_insn,
                                        gconstpointer start_address)
{
  return test_switching_observer_obtain_edge (self, from_insn,
      start_address)->n;
}

#if GLIB_SIZEOF_VOID_P == 4

typedef void (* ClobberFunc) (GumCpuContext * ctx);

TESTCASE (no_register_clobber)
{
  guint8 * code;
  gsize page_size;
  GumX86Writer cw;
  const gchar * my_func_lbl = "my_func";
  const gchar * my_beach_lbl = "my_beach";
  ClobberFunc func;
  GumCpuContext ctx;

  page_size = gum_query_page_size ();
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  gum_x86_writer_init (&cw, code);

  gum_x86_writer_put_pushax (&cw);

  gum_x86_writer_put_pushax (&cw);
  gum_x86_writer_put_push_u32 (&cw, (guint32) fixture->sink);
  gum_x86_writer_put_push_u32 (&cw, (guint32) fixture->transformer);
  gum_x86_writer_put_push_u32 (&cw, (guint32) fixture->stalker);
  gum_x86_writer_put_call_address (&cw, GUM_ADDRESS (gum_stalker_follow_me));
  gum_x86_writer_put_add_reg_imm (&cw, GUM_X86_ESP, 3 * sizeof (gpointer));
  gum_x86_writer_put_popax (&cw);

  gum_x86_writer_put_mov_reg_u32 (&cw, GUM_X86_EAX, 0xcafebabe);
  gum_x86_writer_put_mov_reg_u32 (&cw, GUM_X86_ECX, 0xbeefbabe);
  gum_x86_writer_put_mov_reg_u32 (&cw, GUM_X86_EDX, 0xb00bbabe);
  gum_x86_writer_put_mov_reg_u32 (&cw, GUM_X86_EBX, 0xf001babe);
  gum_x86_writer_put_mov_reg_u32 (&cw, GUM_X86_EBP, 0xababe);
  gum_x86_writer_put_mov_reg_u32 (&cw, GUM_X86_ESI, 0x1337);
  gum_x86_writer_put_mov_reg_u32 (&cw, GUM_X86_EDI, 0x1227);

  gum_x86_writer_put_call_near_label (&cw, my_func_lbl);

  gum_x86_writer_put_pushax (&cw);
  gum_x86_writer_put_sub_reg_imm (&cw, GUM_X86_ESP, 2 * sizeof (gpointer));
  gum_x86_writer_put_push_u32 (&cw, (guint32) fixture->stalker);
  gum_x86_writer_put_call_address (&cw, GUM_ADDRESS (gum_stalker_unfollow_me));
  gum_x86_writer_put_add_reg_imm (&cw, GUM_X86_ESP, 3 * sizeof (gpointer));
  gum_x86_writer_put_popax (&cw);

  gum_x86_writer_put_push_reg (&cw, GUM_X86_ECX);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (&cw, GUM_X86_ECX,
      GUM_X86_ESP, sizeof (gpointer) + (8 * sizeof (gpointer))
      + sizeof (gpointer));
  gum_x86_writer_put_mov_reg_offset_ptr_reg (&cw,
      GUM_X86_ECX, G_STRUCT_OFFSET (GumCpuContext, eax), GUM_X86_EAX);
  gum_x86_writer_put_mov_reg_offset_ptr_reg (&cw,
      GUM_X86_ECX, G_STRUCT_OFFSET (GumCpuContext, edx), GUM_X86_EDX);
  gum_x86_writer_put_mov_reg_offset_ptr_reg (&cw,
      GUM_X86_ECX, G_STRUCT_OFFSET (GumCpuContext, ebx), GUM_X86_EBX);
  gum_x86_writer_put_mov_reg_offset_ptr_reg (&cw,
      GUM_X86_ECX, G_STRUCT_OFFSET (GumCpuContext, ebp), GUM_X86_EBP);
  gum_x86_writer_put_mov_reg_offset_ptr_reg (&cw,
      GUM_X86_ECX, G_STRUCT_OFFSET (GumCpuContext, esi), GUM_X86_ESI);
  gum_x86_writer_put_mov_reg_offset_ptr_reg (&cw,
      GUM_X86_ECX, G_STRUCT_OFFSET (GumCpuContext, edi), GUM_X86_EDI);
  gum_x86_writer_put_pop_reg (&cw, GUM_X86_EAX);
  gum_x86_writer_put_mov_reg_offset_ptr_reg (&cw,
      GUM_X86_ECX, G_STRUCT_OFFSET (GumCpuContext, ecx), GUM_X86_EAX);

  gum_x86_writer_put_popax (&cw);

  gum_x86_writer_put_ret (&cw);

  gum_x86_writer_put_label (&cw, my_func_lbl);
  gum_x86_writer_put_nop (&cw);
  gum_x86_writer_put_jmp_short_label (&cw, my_beach_lbl);
  gum_x86_writer_put_breakpoint (&cw);

  gum_x86_writer_put_label (&cw, my_beach_lbl);
  gum_x86_writer_put_nop (&cw);
  gum_x86_writer_put_nop (&cw);
  gum_x86_writer_put_ret (&cw);

  gum_x86_writer_flush (&cw);
  gum_memory_mark_code (cw.base, gum_x86_writer_offset (&cw));
  gum_x86_writer_clear (&cw);

  fixture->sink->mask = GUM_CALL | GUM_RET | GUM_EXEC;
  func = GUM_POINTER_TO_FUNCPTR (ClobberFunc, code);
  func (&ctx);

  g_assert_cmphex (ctx.eax, ==, 0xcafebabe);
  g_assert_cmphex (ctx.ecx, ==, 0xbeefbabe);
  g_assert_cmphex (ctx.edx, ==, 0xb00bbabe);
  g_assert_cmphex (ctx.ebx, ==, 0xf001babe);
  g_assert_cmphex (ctx.ebp, ==, 0xababe);
  g_assert_cmphex (ctx.esi, ==, 0x1337);
  g_assert_cmphex (ctx.edi, ==, 0x1227);

  gum_memory_free (code, page_size);
}

#endif

TESTCASE (no_red_zone_clobber)
{
  guint8 code_template[] =
  {
    0x90, 0xb8, 0x00, 0x00, 0x00, 0x00, /* mov xax, <addr>    */
                0x90, 0x90, 0x90, 0x90,
    0x90, 0x89, 0x44, 0x24, 0xf8,       /* mov [rsp - 8], xax */
    0x90, 0x8b, 0x44, 0x24, 0xf8,       /* mov xax, [rsp - 8] */
    0xff, 0xe0,                         /* jmp rax            */
    0xcc,                               /* int3               */
    0xb8, 0x39, 0x05, 0x00, 0x00,       /* mov rax, 1337      */
    0xc3                                /* ret                */
  };
  guint8 * code;
  StalkerTestFunc func;
  gint ret;

#if GLIB_SIZEOF_VOID_P == 8
  code_template[0] = 0x48;
  code_template[10] = 0x48;
  code_template[15] = 0x48;
#endif

  code = test_stalker_fixture_dup_code (fixture, code_template,
      sizeof (code_template));
  gum_mprotect (code, sizeof (code_template), GUM_PAGE_RW);
  *((gpointer *) (code + 2)) = code + 23;
  gum_memory_mark_code (code, sizeof (code_template));

  func = GUM_POINTER_TO_FUNCPTR (StalkerTestFunc, code);
  ret = func (42);
  g_assert_cmpint (ret, ==, 1337);

  fixture->sink->mask = GUM_EXEC;
  ret = test_stalker_fixture_follow_and_invoke (fixture, func, 0);
#if GLIB_SIZEOF_VOID_P == 8
  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_INSN_COUNT + 6);
#else
  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_INSN_COUNT + 13);
#endif
  g_assert_cmpint (ret, ==, 1337);
}

TESTCASE (big_block)
{
  const guint nop_instruction_count = 1000000;
  guint8 * code;
  gsize page_size;
  GumX86Writer cw;
  guint i;
  StalkerTestFunc func;

  page_size = gum_query_page_size ();
  code = gum_memory_allocate (NULL,
      ((nop_instruction_count / page_size) + 1) * page_size,
      page_size, GUM_PAGE_RW);
  gum_x86_writer_init (&cw, code);

  for (i = 0; i != nop_instruction_count; i++)
    gum_x86_writer_put_nop (&cw);
  gum_x86_writer_put_ret (&cw);

  gum_x86_writer_flush (&cw);
  gum_memory_mark_code (cw.base, gum_x86_writer_offset (&cw));

  func = GUM_POINTER_TO_FUNCPTR (StalkerTestFunc,
      test_stalker_fixture_dup_code (fixture, code,
          gum_x86_writer_offset (&cw)));

  gum_x86_writer_clear (&cw);
  gum_memory_free (code,
      ((nop_instruction_count / page_size) + 1) * page_size);

  test_stalker_fixture_follow_and_invoke (fixture, func, -1);
}

#ifdef HAVE_WINDOWS

typedef struct _TestWindow TestWindow;

typedef void (* TestWindowMessageHandler) (TestWindow * window,
    gpointer user_data);

struct _TestWindow
{
  ATOM klass;
  HWND handle;
  GumStalker * stalker;

  TestWindowMessageHandler handler;
  gpointer user_data;
};

static void do_follow (TestWindow * window, gpointer user_data);
static void do_unfollow (TestWindow * window, gpointer user_data);

static TestWindow * create_test_window (GumStalker * stalker);
static void destroy_test_window (TestWindow * window);
static void send_message_and_pump_messages_briefly (TestWindow * window,
    TestWindowMessageHandler handler, gpointer user_data);

static LRESULT CALLBACK test_window_proc (HWND hwnd, UINT msg,
    WPARAM wparam, LPARAM lparam);

#if GLIB_SIZEOF_VOID_P == 4

static StalkerTestFunc
invoke_indirect_call_seg (TestStalkerFixture * fixture,
                          GumEventType mask)
{
  const guint8 code_template[] = {
    0x64, 0xff, 0x35,                   /* push dword [dword fs:0x700] */
        0x00, 0x07, 0x00, 0x00,
    0x64, 0xc7, 0x05,                   /* mov dword [dword fs:0x700], */
        0x00, 0x07, 0x00, 0x00,         /*     <addr>                  */
        0xaa, 0xbb, 0xcc, 0xdd,

    0x64, 0xff, 0x15,                   /* call fs:700h                */
        0x00, 0x07, 0x00, 0x00,

    0x50,                               /* push eax                    */
    0x8b, 0x44, 0x24, 0x04,             /* mov eax, [esp+0x4]          */
    0x64, 0xa3, 0x00, 0x07, 0x00, 0x00, /* mov [fs:0x700],eax          */
    0x58,                               /* pop eax                     */
    0x81, 0xc4, 0x04, 0x00, 0x00, 0x00, /* add esp, 0x4                */

    0xc3,                               /* ret                         */

    0xb8, 0xbe, 0xba, 0xfe, 0xca,       /* mov eax, 0xcafebabe         */
    0xc3,                               /* ret                         */
  };
  guint8 * code;
  StalkerTestFunc func;
  guint ret;

  code = test_stalker_fixture_dup_code (fixture, code_template,
      sizeof (code_template));
  func = GUM_POINTER_TO_FUNCPTR (StalkerTestFunc, code);

  gum_mprotect (code, sizeof (code_template), GUM_PAGE_RW);
  *((gpointer *) (code + 14)) = code + sizeof (code_template) - 1 - 5;
  gum_memory_mark_code (code, sizeof (code_template));

  fixture->sink->mask = mask;
  ret = test_stalker_fixture_follow_and_invoke (fixture, func, 0);

  g_assert_cmphex (ret, ==, 0xcafebabe);

  return func;
}

TESTCASE (win32_indirect_call_seg)
{
  invoke_indirect_call_seg (fixture, GUM_EXEC);

  g_assert_cmpuint (fixture->sink->events->length,
      ==, INVOKER_INSN_COUNT + 11);
}

#endif

TESTCASE (win32_messagebeep_api)
{
  fixture->sink->mask = GUM_EXEC | GUM_CALL | GUM_RET;

  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));
  MessageBeep (MB_ICONINFORMATION);
  gum_stalker_unfollow_me (fixture->stalker);
}

TESTCASE (win32_follow_user_to_kernel_to_callback)
{
  TestWindow * window;

  window = create_test_window (fixture->stalker);

  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));
  send_message_and_pump_messages_briefly (window, do_unfollow,
      fixture->stalker);
  g_assert_false (gum_stalker_is_following_me (fixture->stalker));

  destroy_test_window (window);
}

TESTCASE (win32_follow_callback_to_kernel_to_user)
{
  TestWindow * window;

  window = create_test_window (fixture->stalker);

  send_message_and_pump_messages_briefly (window, do_follow, fixture->sink);
  g_assert_true (gum_stalker_is_following_me (fixture->stalker));
  gum_stalker_unfollow_me (fixture->stalker);

  destroy_test_window (window);
}

STALKED_CODE static void
do_follow (TestWindow * window, gpointer user_data)
{
  gum_stalker_follow_me (window->stalker, NULL, GUM_EVENT_SINK (user_data));
}

STALKED_CODE static void
do_unfollow (TestWindow * window, gpointer user_data)
{
  gum_stalker_unfollow_me (window->stalker);
}

static TestWindow *
create_test_window (GumStalker * stalker)
{
  TestWindow * window;
  WNDCLASSW wc = { 0, };

  window = g_slice_new (TestWindow);

  window->stalker = stalker;

  wc.lpfnWndProc = test_window_proc;
  wc.hInstance = GetModuleHandle (NULL);
  wc.lpszClassName = L"GumTestWindowClass";
  window->klass = RegisterClassW (&wc);
  g_assert_cmpuint (window->klass, !=, 0);

#ifdef _MSC_VER
# pragma warning (push)
# pragma warning (disable: 4306)
#endif
  window->handle = CreateWindowW ((LPCWSTR) window->klass, L"GumTestWindow",
      WS_CAPTION, 10, 10, 320, 240, HWND_MESSAGE, NULL,
      GetModuleHandleW (NULL), NULL);
#ifdef _MSC_VER
# pragma warning (pop)
#endif
  g_assert_nonnull (window->handle);

  SetWindowLongPtr (window->handle, GWLP_USERDATA, (LONG_PTR) window);
  ShowWindow (window->handle, SW_SHOWNORMAL);

  return window;
}

static void
destroy_test_window (TestWindow * window)
{
  g_assert_true (UnregisterClassW ((LPCWSTR) window->klass,
        GetModuleHandleW (NULL)));

  g_slice_free (TestWindow, window);
}

STALKED_CODE static void
send_message_and_pump_messages_briefly (TestWindow * window,
                                        TestWindowMessageHandler handler,
                                        gpointer user_data)
{
  MSG msg;

  window->handler = handler;
  window->user_data = user_data;

  SendMessage (window->handle, WM_USER, 0, 0);

  while (GetMessage (&msg, NULL, 0, 0))
  {
    TranslateMessage (&msg);
    DispatchMessage (&msg);
  }
}

STALKED_CODE static LRESULT CALLBACK
test_window_proc (HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam)
{
  if (msg == WM_USER)
  {
    TestWindow * window;

    window = (TestWindow *) GetWindowLongPtr (hwnd, GWLP_USERDATA);
    window->handler (window, window->user_data);

    SetTimer (hwnd, 1, USER_TIMER_MINIMUM, NULL);

    return 0;
  }
  else if (msg == WM_TIMER)
  {
    KillTimer (hwnd, 1);
    DestroyWindow (hwnd);
  }
  else if (msg == WM_DESTROY)
  {
    PostQuitMessage (0);
    return 0;
  }

  return DefWindowProc (hwnd, msg, wparam, lparam);
}

#endif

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
   * Since our test has approx 1300 blocks, we don't need to worry about this.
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

TESTCASE (prefetch_backpatch)
{
  gsize pipe_size;
  void * fork_addr;
  GumInterceptor * interceptor;

  if (!g_test_slow ())
  {
    g_print ("<skipping, run in slow mode> ");
    return;
  }

  bp_ctx.stalker = fixture->stalker;

  g_assert_cmpint (pipe (bp_ctx.pipes), ==, 0);
  g_assert_true (g_unix_set_fd_nonblocking (bp_ctx.pipes[0], TRUE, NULL));
  g_assert_true (g_unix_set_fd_nonblocking (bp_ctx.pipes[1], TRUE, NULL));

  pipe_size = get_max_pipe_size ();

  g_assert_cmpint (fcntl (bp_ctx.pipes[0], F_SETPIPE_SZ, pipe_size), ==,
      pipe_size);
  g_assert_cmpint (fcntl (bp_ctx.pipes[1], F_SETPIPE_SZ, pipe_size), ==,
      pipe_size);

  bp_ctx.observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);
  bp_ctx.runner_range = fixture->runner_range;
  bp_ctx.transformer = gum_stalker_transformer_make_from_callback (
      prefetch_backpatch_tranform, NULL, NULL);

  fork_addr = GSIZE_TO_POINTER (gum_module_find_global_export_by_name ("fork"));
  interceptor = gum_interceptor_obtain ();
  gum_interceptor_begin_transaction (interceptor);
  g_assert_cmpint (gum_interceptor_replace (interceptor, fork_addr,
      prefetch_on_fork, NULL, NULL), ==, GUM_REPLACE_OK);
  gum_interceptor_end_transaction (interceptor);

  g_object_unref (interceptor);

  gum_stalker_set_trust_threshold (fixture->stalker, 0);

  gum_stalker_follow_me (bp_ctx.stalker, bp_ctx.transformer, NULL);

  gum_stalker_set_observer (bp_ctx.stalker,
      GUM_STALKER_OBSERVER (bp_ctx.observer));

  /*
   * Our maximum pipe size is likely to be fairly modest (without reconfiguring
   * the system). So we use a relatively simple workload so that we don't
   * saturate it.
   */
  prefetch_backpatch_simple_workload (bp_ctx.runner_range);

  _exit (0);
}

static void
prefetch_backpatch_tranform (GumStalkerIterator * iterator,
                             GumStalkerOutput * output,
                             gpointer user_data)
{
  const cs_insn * instr;

  while (gum_stalker_iterator_next (iterator, &instr))
  {
    if (instr->address == GPOINTER_TO_SIZE (pretend_workload))
    {
      gum_stalker_iterator_put_callout (iterator, entry_callout, NULL, NULL);
    }

    gum_stalker_iterator_keep (iterator);
  }
}

static void
entry_callout (GumCpuContext * cpu_context,
               gpointer user_data)
{
  guint counts[3], i;

  for (i = 0; i != G_N_ELEMENTS (counts); i++)
  {
    pid_t pid;
    int res, status;

    pid = fork ();
    g_assert_cmpint (pid, >=, 0);

    if (pid == 0)
    {
      /* Child */
      bp_ctx.entry_reached = TRUE;
      return;
    }

    /* Parent */
    counts[i] = bp_ctx.count;
    res = waitpid (pid, &status, 0);
    g_assert_cmpint (res, ==, pid);
    g_assert_cmpint (WIFEXITED (status), !=, 0);
    g_assert_cmpint (WEXITSTATUS (status), ==, 0);
  }

  /*
   * When we fork the first child, we shouldn't have any backpatches to
   * prefetch.
   */
  g_assert_cmpuint (counts[0], ==, 0);

  /*
   * Just as we fork the second child, we should prefetch the backpatches from
   * the first time the child ran.
   */
  g_assert_cmpuint (counts[1], >, 0);

  /*
   * Before we fork the third child, we should prefetch the new backpatches from
   * the second run of the child, there should be less since the child should
   * have already inherited the backpatches we applied from the first run.
   */
  g_assert_cmpuint (counts[2], <, counts[1]);

  gum_stalker_unfollow_me (bp_ctx.stalker);

  close (bp_ctx.pipes[STDIN_FILENO]);
  close (bp_ctx.pipes[STDOUT_FILENO]);

  _exit (0);
}

static int
prefetch_on_fork (void)
{
  int n;
  gsize size;
  char buf[PIPE_BUF] = { 0, };

  bp_ctx.count = 0;
  for (n = read (bp_ctx.pipes[STDIN_FILENO], &size, sizeof (size));
       n >= 0;
       n = read (bp_ctx.pipes[STDIN_FILENO], &size, sizeof (size)))
  {
    g_assert_cmpint (read (bp_ctx.pipes[STDIN_FILENO], buf, size), ==, size);
    gum_stalker_prefetch_backpatch (bp_ctx.stalker, (const GumBackpatch *) buf);
    bp_ctx.count++;
  }
  g_assert_cmpint (n, ==, -1);
  g_assert_cmpint (errno, ==, EAGAIN);

  if (g_test_verbose ())
    g_print ("Prefetches (%u)\n", bp_ctx.count);

  return fork ();
}

STALKED_CODE static void
prefetch_backpatch_simple_workload (const GumMemoryRange * runner_range)
{
  const guint8 * buf;
  gsize limit, i;
  guint8 val;

  buf = GSIZE_TO_POINTER (runner_range->base_address);
  limit = MIN (runner_range->size, 65536);

  val = 0;
  for (i = 0; i != limit; i++)
  {
    val = val ^ buf[i];
  }

  if (g_test_verbose ())
    g_print ("Result: 0x%02x\n", val);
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

static gsize
get_max_pipe_size (void)
{
  guint64 val;
  gchar * contents;

  g_assert_true (g_file_get_contents ("/proc/sys/fs/pipe-max-size", &contents,
      NULL, NULL));

  val = g_ascii_strtoull (contents, NULL, 10);
  g_assert_cmpuint (val, <=, G_MAXINT32);

  g_free (contents);

  return (gsize) val;
}

#endif

static void
gum_test_stalker_observer_iface_init (gpointer g_iface,
                                      gpointer iface_data)
{
  GumStalkerObserverInterface * iface = g_iface;

  iface->increment_total = gum_test_stalker_observer_increment_total;
  iface->increment_call_imm = gum_test_stalker_observer_increment_static_branch;
  iface->increment_call_reg = gum_test_stalker_observer_increment_call_reg;
  iface->increment_call_mem = gum_test_stalker_observer_increment_call_reg;
  iface->increment_ret_slow_path = gum_test_stalker_observer_increment_ret;
  iface->increment_jmp_imm = gum_test_stalker_observer_increment_static_branch;
  iface->increment_jmp_reg = gum_test_stalker_observer_increment_jmp_reg;
  iface->increment_jmp_mem = gum_test_stalker_observer_increment_jmp_reg;
  iface->increment_jmp_cond_imm =
      gum_test_stalker_observer_increment_static_branch;
  iface->increment_jmp_cond_jcxz =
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

#ifdef HAVE_LINUX
  if (bp_ctx.entry_reached)
  {
    int written;

    written = write (bp_ctx.pipes[STDOUT_FILENO], &size, sizeof (size));
    g_assert_cmpint (written, ==, sizeof (size));

    written = write (bp_ctx.pipes[STDOUT_FILENO], backpatch, size);
    g_assert_cmpint (written, ==, size);
  }
#endif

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

#ifndef HAVE_WINDOWS

TESTCASE (ic_var)
{
  GumStalker * stalker;

  stalker = g_object_new (GUM_TYPE_STALKER,
      "ic-entries", 32,
      NULL);
  test_util_exclude_runner_code (stalker);

  gum_stalker_follow_me (stalker, NULL, NULL);
  pretend_workload (fixture->runner_range);
  gum_stalker_unfollow_me (stalker);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);

  g_object_unref (stalker);
}

#endif

#define GUARDED_STACK_PROBE_RUNNING 0
#define GUARDED_STACK_PROBE_GO 1
#define GUARDED_STACK_PROBE_N_FLAGS 2
#define STACK_PROBE_EXCLUDED_INDIRECT_CALLS 8

#if GLIB_SIZEOF_VOID_P == 8
# define STACK_CANARY G_GUINT64_CONSTANT (0xdeadbeefcafebabe)
#else
# define STACK_CANARY ((gsize) 0xcafebabe)
#endif

typedef void (* StackProbeFunc) (gsize * flags);

typedef enum
{
  STACK_PROBE_CALLOUT,
  STACK_PROBE_JMP,
  STACK_PROBE_CALL,
  STACK_PROBE_INVALIDATION,
  STACK_PROBE_RECOMPILE,
  STACK_PROBE_SUMMONS,
  STACK_PROBE_EXCLUDED_CALL,
  STACK_PROBE_EXCLUDED_DEPARTURE,
  STACK_PROBE_EXCLUDED_INDIRECT_CALL,
  STACK_PROBE_EXCLUDED_INDIRECT_DEPARTURE,
  STACK_PROBE_DEPARTURE,
  STACK_PROBE_EMBEDDED_DEPARTURE,
  STACK_PROBE_RUN_ON_THREAD,
#if GLIB_SIZEOF_VOID_P == 8
  STACK_PROBE_SLOTTED_RIP_RELATIVE,
#endif
#ifdef HAVE_LINUX
  STACK_PROBE_SYSCALL,
# if GLIB_SIZEOF_VOID_P == 4
  STACK_PROBE_SYSENTER,
# endif
#endif
} StackProbeKind;

typedef struct _GuardedStackProbe GuardedStackProbe;
typedef struct _StackProbeSharer StackProbeSharer;

struct _GuardedStackProbe
{
  StackProbeKind kind;
  gsize page_size;
  gsize * guard_page;
  guint8 * code;
  StackProbeFunc probe;
  GumMemoryRange target;
  GumStalker * stalker;
  volatile GumThreadId thread_id;
  gsize flags[GUARDED_STACK_PROBE_N_FLAGS];
  volatile guint n_target_transforms;
};

struct _StackProbeSharer
{
  GumStalker * stalker;
  volatile GumThreadId thread_id;
  volatile gint running;
  volatile gint stop;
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
static gboolean guarded_stack_probe_excludes_target (GuardedStackProbe * self);
static gboolean guarded_stack_probe_runs_on_thread (GuardedStackProbe * self);
static gboolean guarded_stack_probe_modifies_thread (GuardedStackProbe * self);
static void guarded_stack_probe_run_on_thread (GuardedStackProbe * self);
static void guarded_stack_probe_summon (GuardedStackProbe * self);
static gpointer run_stack_probe_sharer (gpointer data);
static gpointer guarded_stack_probe_thread_main (gpointer data);
static GumStalkerTransformer * guarded_stack_probe_make_transformer (
    GuardedStackProbe * self);
static void guarded_stack_probe_fill (GuardedStackProbe * self,
    GumPageProtection guard_protection);
static GString * guarded_stack_probe_describe_writes (GuardedStackProbe * self,
    gsize budget_start, gsize budget_end);
static gsize put_guarded_stack_probe (GumX86Writer * cw, StackProbeKind kind,
    GumAddress target, GumAddress stack_top);
static gsize stack_probe_kind_get_stack_use (StackProbeKind kind);
static void stack_probe_transform (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void count_stack_probe_target_transforms (
    GumStalkerIterator * iterator, GumStalkerOutput * output,
    gpointer user_data);
static void stack_probe_callout (GumCpuContext * cpu_context,
    gpointer user_data);
static void stack_probe_modify_thread_func (GumThreadId thread_id,
    GumCpuContext * cpu_context, gpointer user_data);
static void stack_probe_run_on_thread_func (const GumCpuContext * cpu_context,
    gpointer user_data);

TESTCASE (callouts_should_not_write_below_stack_pointer)
{
  run_guarded_stack_probe (STACK_PROBE_CALLOUT);
}

TESTCASE (jmp_should_not_write_below_stack_pointer)
{
  run_guarded_stack_probe (STACK_PROBE_JMP);
}

TESTCASE (call_should_not_write_below_stack_pointer)
{
  run_guarded_stack_probe (STACK_PROBE_CALL);
}

TESTCASE (invalidation_should_not_write_below_stack_pointer)
{
  run_guarded_stack_probe (STACK_PROBE_INVALIDATION);
}

TESTCASE (recompiled_entry_should_not_write_below_stack_pointer)
{
  run_guarded_stack_probe (STACK_PROBE_RECOMPILE);
}

TESTCASE (summoned_entry_should_not_write_below_stack_pointer)
{
  if (skip_if_stores_are_private ())
    return;

  run_guarded_stack_probe (STACK_PROBE_SUMMONS);
}

TESTCASE (excluded_call_should_not_write_below_stack_pointer)
{
  run_guarded_stack_probe (STACK_PROBE_EXCLUDED_CALL);
}

TESTCASE (excluded_call_departure_should_not_write_below_stack_pointer)
{
  run_guarded_stack_probe (STACK_PROBE_EXCLUDED_DEPARTURE);
}

TESTCASE (excluded_indirect_call_should_not_write_below_stack_pointer)
{
  run_guarded_stack_probe (STACK_PROBE_EXCLUDED_INDIRECT_CALL);
}

TESTCASE (
    excluded_indirect_call_departure_should_not_write_below_stack_pointer)
{
  run_guarded_stack_probe (STACK_PROBE_EXCLUDED_INDIRECT_DEPARTURE);
}

TESTCASE (departure_should_not_write_below_stack_pointer)
{
  run_guarded_stack_probe (STACK_PROBE_DEPARTURE);
}

TESTCASE (departure_without_thread_cells_should_stay_within_budget)
{
  run_guarded_stack_probe_without_thread_cells (STACK_PROBE_EMBEDDED_DEPARTURE,
      GUM_RED_ZONE_SIZE, GUM_RED_ZONE_SIZE + (2 * sizeof (gsize)));
}

TESTCASE (run_on_thread_should_not_write_below_stack_pointer)
{
  run_guarded_stack_probe (STACK_PROBE_RUN_ON_THREAD);
}

#if GLIB_SIZEOF_VOID_P == 8

TESTCASE (slotted_rip_relative_should_not_write_below_stack_pointer)
{
  run_guarded_stack_probe (STACK_PROBE_SLOTTED_RIP_RELATIVE);
}

TESTCASE (slotted_rip_relative_should_not_write_below_sp_without_cells)
{
  run_guarded_stack_probe_without_thread_cells (
      STACK_PROBE_SLOTTED_RIP_RELATIVE, 0, 0);
}

#endif

#ifdef HAVE_LINUX

TESTCASE (syscall_should_not_write_below_stack_pointer)
{
  run_guarded_stack_probe (STACK_PROBE_SYSCALL);
}

# if GLIB_SIZEOF_VOID_P == 4
TESTCASE (sysenter_should_not_write_below_stack_pointer)
{
  if (find_sysenter_vsyscall () == NULL)
  {
    g_print ("<skipping, vDSO does not use sysenter> ");
    return;
  }

  run_guarded_stack_probe (STACK_PROBE_SYSENTER);
}
# endif

#endif

static void
run_guarded_stack_probe (StackProbeKind kind)
{
  GuardedStackProbe probe;

  guarded_stack_probe_init (&probe, kind);
  if (!guarded_stack_probe_skip_if_thread_modification_writes (&probe))
  {
    if (guarded_stack_probe_departs_through_stack_gate (&probe))
    {
      gsize gate_start;

      gate_start = GUM_RED_ZONE_SIZE - stack_probe_kind_get_stack_use (kind);
      guarded_stack_probe_run (&probe, GUM_PAGE_RW, FALSE, gate_start,
          gate_start + (2 * sizeof (gsize)));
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
  GumAddress stack_top;
  gsize target_offset;
  GumX86Writer cw;

  self->kind = kind;
  self->page_size = gum_query_page_size ();
  self->guard_page = gum_memory_allocate (NULL, 2 * self->page_size,
      self->page_size, GUM_PAGE_RW);
  stack_top = GUM_ADDRESS (self->guard_page) + self->page_size;
  self->code = gum_memory_allocate (NULL, self->page_size, self->page_size,
      GUM_PAGE_RW);

  gum_x86_writer_init (&cw, self->code);
  target_offset = put_guarded_stack_probe (&cw, kind, GUM_ADDRESS (self->code),
      stack_top);
  gum_x86_writer_clear (&cw);

  gum_x86_writer_init (&cw, self->code);
  g_assert_cmpuint (put_guarded_stack_probe (&cw, kind,
      GUM_ADDRESS (self->code) + target_offset, stack_top), ==, target_offset);
  gum_x86_writer_flush (&cw);
  gum_memory_mark_code (self->code, gum_x86_writer_offset (&cw));
  gum_x86_writer_clear (&cw);

  self->target.base_address = GUM_ADDRESS (self->code) + target_offset;
  self->target.size = 1;
  self->probe = GUM_POINTER_TO_FUNCPTR (StackProbeFunc, self->code);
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

  if (!guarded_stack_probe_modifies_thread (self))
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
  return guarded_stack_probe_modifies_thread (self) &&
      !_gum_stalker_generated_code_is_thread_agnostic ();
}

static void
guarded_stack_probe_run (GuardedStackProbe * self,
                         GumPageProtection guard_protection,
                         gboolean embedded_cells,
                         gsize budget_start,
                         gsize budget_end)
{
  GString * writes;

  guarded_stack_probe_fill (self, guard_protection);

  self->stalker = gum_stalker_new ();
  if (embedded_cells)
    _gum_stalker_force_embedded_cells (self->stalker);
#if GLIB_SIZEOF_VOID_P == 8
  if (self->kind == STACK_PROBE_SLOTTED_RIP_RELATIVE)
    _gum_stalker_force_slotted_code (self->stalker);
#endif
  if (guarded_stack_probe_excludes_target (self))
    gum_stalker_exclude (self->stalker, &self->target);

  if (guarded_stack_probe_runs_on_thread (self))
  {
    guarded_stack_probe_run_on_thread (self);
  }
  else
  {
    GumStalkerTransformer * transformer;

    transformer = guarded_stack_probe_make_transformer (self);

    gum_stalker_follow_me (self->stalker, transformer, NULL);
    self->probe (self->flags);
    if (self->kind == STACK_PROBE_INVALIDATION ||
        self->kind == STACK_PROBE_RECOMPILE)
    {
      gum_stalker_invalidate (self->stalker,
          GSIZE_TO_POINTER (self->target.base_address));
      self->probe (self->flags);
    }
    if (self->kind == STACK_PROBE_RECOMPILE)
      self->probe (self->flags);
    gum_stalker_unfollow_me (self->stalker);

    g_clear_object (&transformer);
  }

  while (gum_stalker_garbage_collect (self->stalker))
    g_usleep (1000);
  g_clear_object (&self->stalker);

  gum_mprotect (self->guard_page, self->page_size, GUM_PAGE_RW);

  g_assert_cmpuint (self->n_target_transforms, ==, 0);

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
guarded_stack_probe_excludes_target (GuardedStackProbe * self)
{
  return self->kind == STACK_PROBE_EXCLUDED_CALL ||
      self->kind == STACK_PROBE_EXCLUDED_DEPARTURE ||
      self->kind == STACK_PROBE_EXCLUDED_INDIRECT_CALL ||
      self->kind == STACK_PROBE_EXCLUDED_INDIRECT_DEPARTURE;
}

static gboolean
guarded_stack_probe_runs_on_thread (GuardedStackProbe * self)
{
  return guarded_stack_probe_modifies_thread (self) ||
      self->kind == STACK_PROBE_SUMMONS;
}

static gboolean
guarded_stack_probe_modifies_thread (GuardedStackProbe * self)
{
  return self->kind == STACK_PROBE_DEPARTURE ||
      self->kind == STACK_PROBE_EXCLUDED_DEPARTURE ||
      self->kind == STACK_PROBE_EXCLUDED_INDIRECT_DEPARTURE ||
      self->kind == STACK_PROBE_EMBEDDED_DEPARTURE ||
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
      gum_process_modify_thread (self->thread_id,
          stack_probe_modify_thread_func, NULL, GUM_MODIFY_THREAD_FLAGS_NONE);
    }
  }
  else if (self->kind == STACK_PROBE_RUN_ON_THREAD)
  {
    g_assert_true (gum_stalker_run_on_thread_sync (self->stalker,
        self->thread_id, stack_probe_run_on_thread_func, NULL));
  }
  else if (self->kind == STACK_PROBE_SUMMONS)
  {
    guarded_stack_probe_summon (self);
  }
  else if (self->kind == STACK_PROBE_EXCLUDED_DEPARTURE ||
      self->kind == STACK_PROBE_EXCLUDED_INDIRECT_DEPARTURE)
  {
    gum_stalker_unfollow (self->stalker, self->thread_id);
  }
  else
  {
    gum_stalker_unfollow (self->stalker, self->thread_id);
    while (gum_stalker_garbage_collect (self->stalker))
      g_usleep (1000);
  }

  g_atomic_pointer_set (&self->flags[GUARDED_STACK_PROBE_GO], 1);
  g_thread_join (thread);
}

static void
guarded_stack_probe_summon (GuardedStackProbe * self)
{
  StackProbeSharer sharer = { 0, };
  GThread * thread;

  sharer.stalker = self->stalker;
  thread = g_thread_new ("stalker-test-probe-sharer", run_stack_probe_sharer,
      &sharer);
  while (!g_atomic_int_get (&sharer.running))
    g_usleep (1000);

  gum_stalker_unfollow (self->stalker, sharer.thread_id);
  gum_stalker_garbage_collect (self->stalker);
  g_usleep (10000);

  g_atomic_int_set (&sharer.stop, TRUE);
  g_thread_join (thread);
}

static gpointer
run_stack_probe_sharer (gpointer data)
{
  StackProbeSharer * self = data;

  self->thread_id = gum_process_get_current_thread_id ();

  gum_stalker_follow_me (self->stalker, NULL, NULL);
  g_atomic_int_set (&self->running, TRUE);
  while (!g_atomic_int_get (&self->stop))
  {
  }
  if (gum_stalker_is_following_me (self->stalker))
    gum_stalker_unfollow_me (self->stalker);

  return NULL;
}

static gpointer
guarded_stack_probe_thread_main (gpointer data)
{
  GuardedStackProbe * self = data;
  GumStalkerTransformer * transformer = NULL;

  self->thread_id = gum_process_get_current_thread_id ();

  if (self->stalker != NULL && self->kind != STACK_PROBE_RUN_ON_THREAD)
  {
    transformer = guarded_stack_probe_make_transformer (self);
    gum_stalker_follow_me (self->stalker, transformer, NULL);
  }
  self->probe (self->flags);
  if (self->kind == STACK_PROBE_SUMMONS)
    gum_stalker_unfollow_me (self->stalker);

  g_clear_object (&transformer);

  return NULL;
}

static GumStalkerTransformer *
guarded_stack_probe_make_transformer (GuardedStackProbe * self)
{
  if (guarded_stack_probe_excludes_target (self))
  {
    return gum_stalker_transformer_make_from_callback (
        count_stack_probe_target_transforms, self, NULL);
  }

  if (self->kind != STACK_PROBE_CALLOUT &&
      self->kind != STACK_PROBE_EMBEDDED_DEPARTURE)
  {
    return NULL;
  }

  return gum_stalker_transformer_make_from_callback (stack_probe_transform,
      NULL, NULL);
}

static void
guarded_stack_probe_fill (GuardedStackProbe * self,
                          GumPageProtection guard_protection)
{
  const guint n_slots = self->page_size / sizeof (gsize);
  guint i;

  gum_mprotect (self->guard_page, self->page_size, GUM_PAGE_RW);
  for (i = 0; i != n_slots; i++)
    self->guard_page[i] = STACK_CANARY;
  gum_mprotect (self->guard_page, self->page_size, guard_protection);

  memset (self->flags, 0, sizeof (self->flags));
  self->n_target_transforms = 0;
}

static GString *
guarded_stack_probe_describe_writes (GuardedStackProbe * self,
                                     gsize budget_start,
                                     gsize budget_end)
{
  GString * writes = NULL;
  const guint n_slots = self->page_size / sizeof (gsize);
  guint i;

  for (i = 0; i != n_slots; i++)
  {
    gsize offset = (n_slots - i) * sizeof (gsize);

    if (self->guard_page[i] == STACK_CANARY ||
        (offset > budget_start && offset <= budget_end))
    {
      continue;
    }

    if (writes == NULL)
      writes = g_string_new (NULL);
    g_string_append_printf (writes, " SP-0x%x holds 0x%" G_GSIZE_MODIFIER "x",
        (guint) offset, self->guard_page[i]);
  }

  return writes;
}

static gsize
put_guarded_stack_probe (GumX86Writer * cw,
                         StackProbeKind kind,
                         GumAddress target,
                         GumAddress stack_top)
{
  gsize target_offset = 0;
  gconstpointer spin = cw->code + 1;
  gconstpointer next = cw->code + 2;
  guint i;

  gum_x86_writer_put_push_reg (cw, GUM_X86_XBX);
  gum_x86_writer_put_push_reg (cw, GUM_X86_XBP);
#if GLIB_SIZEOF_VOID_P == 8
# if GUM_NATIVE_ABI_IS_WINDOWS
  gum_x86_writer_put_mov_reg_reg (cw, GUM_X86_XBX, GUM_X86_RCX);
# else
  gum_x86_writer_put_mov_reg_reg (cw, GUM_X86_XBX, GUM_X86_RDI);
# endif
#else
  gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_EBX, GUM_X86_ESP,
      3 * sizeof (gpointer));
#endif
  gum_x86_writer_put_mov_reg_reg (cw, GUM_X86_XBP, GUM_X86_XSP);
  gum_x86_writer_put_mov_reg_address (cw, GUM_X86_XAX,
      stack_top + stack_probe_kind_get_stack_use (kind));
  gum_x86_writer_put_mov_reg_reg (cw, GUM_X86_XSP, GUM_X86_XAX);

  switch (kind)
  {
    case STACK_PROBE_CALLOUT:
      for (i = 0; i != 8; i++)
        gum_x86_writer_put_nop (cw);
      break;
#if GLIB_SIZEOF_VOID_P == 8
    case STACK_PROBE_SLOTTED_RIP_RELATIVE:
    {
      const GumAddress data = cw->pc - gum_x86_writer_offset (cw);
      const guint8 mov_rax[] = { 0x48, 0x8b, 0x05 };
      const guint8 add_rax[] = { 0x48, 0x03, 0x05 };
      const guint8 lea_rax[] = { 0x48, 0x8d, 0x05 };
      const guint8 movzx_eax[] = { 0x0f, 0xb6, 0x05 };
      const guint8 cmp_dword[] = { 0x83, 0x3d };

      put_rip_relative_operand (cw, mov_rax, sizeof (mov_rax), data, 0);
      put_rip_relative_operand (cw, add_rax, sizeof (add_rax), data, 0);
      put_rip_relative_operand (cw, lea_rax, sizeof (lea_rax), data, 0);
      put_rip_relative_operand (cw, movzx_eax, sizeof (movzx_eax), data, 0);
      put_rip_relative_operand (cw, cmp_dword, sizeof (cmp_dword), data, 1);
      gum_x86_writer_put_u8 (cw, 0x05);
      break;
    }
#endif
    case STACK_PROBE_JMP:
      gum_x86_writer_put_mov_reg_address (cw, GUM_X86_XAX, target);
      gum_x86_writer_put_jmp_reg (cw, GUM_X86_XAX);
      target_offset = gum_x86_writer_offset (cw);
      break;
    case STACK_PROBE_CALL:
      gum_x86_writer_put_mov_reg_address (cw, GUM_X86_XAX, target);
      gum_x86_writer_put_call_reg (cw, GUM_X86_XAX);
      break;
    case STACK_PROBE_INVALIDATION:
    case STACK_PROBE_RECOMPILE:
      gum_x86_writer_put_jmp_short_label (cw, next);
      target_offset = gum_x86_writer_offset (cw);
      gum_x86_writer_put_label (cw, next);
      break;
    case STACK_PROBE_EXCLUDED_CALL:
    case STACK_PROBE_EXCLUDED_DEPARTURE:
      gum_x86_writer_put_call_address (cw, target);
      break;
    case STACK_PROBE_EXCLUDED_INDIRECT_CALL:
      gum_x86_writer_put_mov_reg_u32 (cw, GUM_X86_ECX,
          STACK_PROBE_EXCLUDED_INDIRECT_CALLS);
      gum_x86_writer_put_label (cw, spin);
      gum_x86_writer_put_mov_reg_address (cw, GUM_X86_XAX, target);
      gum_x86_writer_put_call_reg (cw, GUM_X86_XAX);
      gum_x86_writer_put_dec_reg (cw, GUM_X86_ECX);
      gum_x86_writer_put_jcc_short_label (cw, X86_INS_JNE, spin, GUM_NO_HINT);
      break;
    case STACK_PROBE_EXCLUDED_INDIRECT_DEPARTURE:
      gum_x86_writer_put_mov_reg_address (cw, GUM_X86_XAX, target);
      gum_x86_writer_put_call_reg (cw, GUM_X86_XAX);
      break;
    case STACK_PROBE_SUMMONS:
    case STACK_PROBE_DEPARTURE:
    case STACK_PROBE_EMBEDDED_DEPARTURE:
    case STACK_PROBE_RUN_ON_THREAD:
      gum_x86_writer_put_mov_reg_u32 (cw, GUM_X86_EAX, 1);
      gum_x86_writer_put_mov_reg_offset_ptr_reg (cw, GUM_X86_XBX,
          GUARDED_STACK_PROBE_RUNNING * sizeof (gsize), GUM_X86_XAX);
      gum_x86_writer_put_label (cw, spin);
      gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_XAX, GUM_X86_XBX,
          GUARDED_STACK_PROBE_GO * sizeof (gsize));
      gum_x86_writer_put_test_reg_reg (cw, GUM_X86_XAX, GUM_X86_XAX);
      gum_x86_writer_put_jcc_short_label (cw, X86_INS_JE, spin, GUM_NO_HINT);
      break;
#ifdef HAVE_LINUX
    case STACK_PROBE_SYSCALL:
    {
# if GLIB_SIZEOF_VOID_P == 8
      const guint8 syscall[] = { 0x0f, 0x05 };

      gum_x86_writer_put_mov_reg_u32 (cw, GUM_X86_EAX, 39);
# else
      const guint8 syscall[] = { 0xcd, 0x80 };

      gum_x86_writer_put_mov_reg_u32 (cw, GUM_X86_EAX, 20);
# endif
      gum_x86_writer_put_bytes (cw, syscall, sizeof (syscall));
      break;
    }
# if GLIB_SIZEOF_VOID_P == 4
    case STACK_PROBE_SYSENTER:
      gum_x86_writer_put_mov_reg_u32 (cw, GUM_X86_EAX, 20);
      gum_x86_writer_put_mov_reg_address (cw, GUM_X86_ECX,
          GUM_ADDRESS (find_sysenter_vsyscall ()));
      gum_x86_writer_put_call_reg (cw, GUM_X86_ECX);
      break;
# endif
#endif
  }

  gum_x86_writer_put_mov_reg_reg (cw, GUM_X86_XSP, GUM_X86_XBP);
  gum_x86_writer_put_pop_reg (cw, GUM_X86_XBP);
  gum_x86_writer_put_pop_reg (cw, GUM_X86_XBX);
  gum_x86_writer_put_ret (cw);

  if (kind == STACK_PROBE_CALL || kind == STACK_PROBE_EXCLUDED_CALL ||
      kind == STACK_PROBE_EXCLUDED_INDIRECT_CALL)
  {
    target_offset = gum_x86_writer_offset (cw);
    gum_x86_writer_put_ret (cw);
  }
  else if (kind == STACK_PROBE_EXCLUDED_DEPARTURE ||
      kind == STACK_PROBE_EXCLUDED_INDIRECT_DEPARTURE)
  {
    target_offset = gum_x86_writer_offset (cw);
    gum_x86_writer_put_mov_reg_u32 (cw, GUM_X86_EAX, 1);
    gum_x86_writer_put_mov_reg_offset_ptr_reg (cw, GUM_X86_XBX,
        GUARDED_STACK_PROBE_RUNNING * sizeof (gsize), GUM_X86_XAX);
    gum_x86_writer_put_label (cw, next);
    gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_XAX, GUM_X86_XBX,
        GUARDED_STACK_PROBE_GO * sizeof (gsize));
    gum_x86_writer_put_test_reg_reg (cw, GUM_X86_XAX, GUM_X86_XAX);
    gum_x86_writer_put_jcc_short_label (cw, X86_INS_JE, next, GUM_NO_HINT);
    gum_x86_writer_put_ret (cw);
  }

  return target_offset;
}

static gsize
stack_probe_kind_get_stack_use (StackProbeKind kind)
{
  switch (kind)
  {
    case STACK_PROBE_CALL:
    case STACK_PROBE_EXCLUDED_CALL:
    case STACK_PROBE_EXCLUDED_DEPARTURE:
    case STACK_PROBE_EXCLUDED_INDIRECT_CALL:
    case STACK_PROBE_EXCLUDED_INDIRECT_DEPARTURE:
      return sizeof (gpointer);
#if defined (HAVE_LINUX) && GLIB_SIZEOF_VOID_P == 4
    case STACK_PROBE_SYSENTER:
      return 4 * sizeof (gpointer);
#endif
    default:
      return 0;
  }
}

static void
stack_probe_transform (GumStalkerIterator * iterator,
                       GumStalkerOutput * output,
                       gpointer user_data)
{
  const cs_insn * insn;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    gum_stalker_iterator_put_callout (iterator, stack_probe_callout, NULL,
        NULL);
    gum_stalker_iterator_keep (iterator);
  }
}

static void
count_stack_probe_target_transforms (GumStalkerIterator * iterator,
                                     GumStalkerOutput * output,
                                     gpointer user_data)
{
  GuardedStackProbe * self = user_data;
  const cs_insn * insn;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (insn->address == self->target.base_address)
      self->n_target_transforms++;

    gum_stalker_iterator_keep (iterator);
  }
}

static void
stack_probe_callout (GumCpuContext * cpu_context,
                     gpointer user_data)
{
}

static void
stack_probe_modify_thread_func (GumThreadId thread_id,
                                GumCpuContext * cpu_context,
                                gpointer user_data)
{
}

static void
stack_probe_run_on_thread_func (const GumCpuContext * cpu_context,
                                gpointer user_data)
{
}

#include "../stalker-exceptions.c"

#if defined (HAVE_LINUX) && !defined (HAVE_ANDROID)

void test_try_and_catch_through_pointer (guint32 * val);
void test_throw_test_exception (guint32 * val);
void test_try_and_catch_through_nested_excluded (guint32 * val);
void test_call_thrower_in_activation (guint32 * val);
void test_reach_activation_target (guint32 * val);
void test_activate_for_nested_throw (void);

static gpointer run_try_and_catch_through_nested_excluded (gpointer data);

static GumStalker * nested_throw_stalker;

TESTCASE (try_and_catch_excluded_through_pointer)
{
  guint32 val = 0;
  GumMemoryRange range;

  range.base_address = GUM_ADDRESS (test_throw_test_exception);
  range.size = 1;
  gum_stalker_exclude (fixture->stalker, &range);

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      callback_at_end, &val, NULL);

  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));
  test_try_and_catch_through_pointer (&val);
  test_check_followed ();
  gum_stalker_unfollow_me (fixture->stalker);

  test_check_bit (&val, 0);
  test_check_bit (&val, 1);
  test_check_bit (&val, 2);
  test_check_bit (&val, 3);
  test_check_bit (&val, 31);
  g_assert_cmpuint (val, ==, 0);
}

TESTCASE (try_and_catch_through_nested_excluded_calls)
{
  guint32 val = 0;
  GumMemoryRange range;

  range.base_address = GUM_ADDRESS (test_throw_test_exception);
  range.size = 1;
  gum_stalker_exclude (fixture->stalker, &range);

  range.base_address = GUM_ADDRESS (test_call_thrower_in_activation);
  gum_stalker_exclude (fixture->stalker, &range);

  nested_throw_stalker = fixture->stalker;
  g_thread_join (g_thread_new ("stalker-test-thrower",
      run_try_and_catch_through_nested_excluded, &val));
  while (gum_stalker_garbage_collect (fixture->stalker))
    g_thread_yield ();

  test_check_bit (&val, 0);
  test_check_bit (&val, 1);
  test_check_bit (&val, 2);
  test_check_bit (&val, 3);
  test_check_bit (&val, 6);
  test_check_bit (&val, 7);
  test_check_bit (&val, 8);
  g_assert_cmpuint (val, ==, 0);
}

static gpointer
run_try_and_catch_through_nested_excluded (gpointer data)
{
  gum_stalker_follow_me (nested_throw_stalker, NULL, NULL);
  test_try_and_catch_through_nested_excluded (data);

  return NULL;
}

void
test_activate_for_nested_throw (void)
{
  gum_stalker_activate (nested_throw_stalker,
      GUM_FUNCPTR_TO_POINTER (test_reach_activation_target));
}

#endif

TESTCASE (stack_range_should_be_unavailable_before_stalker_exists)
{
  gchar ** envp;
  gchar * output;

  envp = g_environ_setenv (g_get_environ (), STACK_RANGE_HELPER_ENV, "1",
      TRUE);
  output = run_test_helper ("/Core/Stalker/stack_range_helper", envp);
  g_strfreev (envp);

  g_assert_nonnull (strstr (output, "<stack_range=unavailable>"));

  g_free (output);
}

void
test_stalker_stack_range_helper (void)
{
  gpointer base, top, suspended_sp;

  if (g_getenv (STACK_RANGE_HELPER_ENV) == NULL)
    return;

  g_assert_null (g_type_class_peek (GUM_TYPE_STALKER));
  g_assert_false (gum_stalker_get_current_stack_range (NULL, &base, &top,
      &suspended_sp));

  g_print ("<stack_range=unavailable> ");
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

TESTCASE (unfollow_should_keep_run_stacked_on_pending_follow)
{
  WaitLoop loop;
  GThread * thread;
  volatile gint runs;

  start_looping_thread (&loop, TEST_WAIT_CONDITION, &thread);
  wait_loop_step (&loop);

  gum_stalker_follow (fixture->stalker, loop.thread_id, NULL,
      GUM_EVENT_SINK (fixture->sink));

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

TESTCASE (run_on_thread_should_keep_follow_attached)
{
  WaitLoop loop;
  GThread * thread;
  volatile gint n_blocks;
  GumStalkerTransformer * transformer;
  FollowingQuery query;
  gint n;
  guint i;
  gint64 deadline;

  wait_loop_init (&loop, TEST_WAIT_NONE);
  thread = g_thread_new ("stalker-test-loop", run_wait_loop, &loop);
  while (loop.thread_id == 0)
    g_thread_yield ();

  n_blocks = 0;
  transformer = make_block_counter (&n_blocks);
  gum_stalker_follow (fixture->stalker, loop.thread_id, transformer,
      GUM_EVENT_SINK (fixture->sink));
  for (i = 0; i != 3; i++)
    wait_loop_step (&loop);

  query.stalker = fixture->stalker;
  query.following = FALSE;
  g_assert_true (gum_stalker_run_on_thread_sync (fixture->stalker,
      loop.thread_id, query_following, &query));
  g_assert_true (query.following);

  n = g_atomic_int_get (&n_blocks);
  for (i = 0; i != 3; i++)
    wait_loop_step (&loop);
  g_assert_cmpint (g_atomic_int_get (&n_blocks), >, n);

  query.following = FALSE;
  g_assert_true (gum_stalker_run_on_thread_sync (fixture->stalker,
      loop.thread_id, query_following, &query));
  g_assert_true (query.following);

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
  g_object_unref (transformer);
}

static void
query_following (const GumCpuContext * cpu_context,
                 gpointer user_data)
{
  FollowingQuery * query = user_data;

  query->following = gum_stalker_is_following_me (query->stalker);
}

TESTCASE (run_on_thread_should_not_disturb_followed_thread)
{
  WaitLoop loop;
  GThread * thread;
  volatile gint runs;
  guint i;

  start_looping_thread (&loop, TEST_WAIT_NONE, &thread);

  gum_stalker_follow (fixture->stalker, loop.thread_id, NULL,
      GUM_EVENT_SINK (fixture->sink));
  for (i = 0; i != 3; i++)
    wait_loop_step (&loop);

  runs = 0;
  for (i = 0; i != 500; i++)
  {
    g_assert_true (gum_stalker_run_on_thread_sync (fixture->stalker,
        loop.thread_id, count_run, (gpointer) &runs));
  }
  for (i = 0; i != 3; i++)
    wait_loop_step (&loop);

  gum_stalker_unfollow (fixture->stalker, loop.thread_id);
  drain_contexts (fixture->stalker, &loop);
  g_assert_cmpint (g_atomic_int_get (&runs), ==, 500);

  stop_looping_thread (&loop, thread);
}

TESTCASE (run_on_thread_should_wait_out_compilation)
{
  WaitLoop loop;
  GThread * thread;
  Watchdog watchdog;
  volatile gint runs;
  guint i;

  if (test_util_is_running_under_rosetta ())
  {
    g_print ("<skipping, not supported under Rosetta> ");
    return;
  }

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

TESTCASE (run_on_thread_should_preserve_followed_x86_state)
{
  SentinelLoop loop;
  volatile gint runs;
  guint i;
  gint64 deadline;

  sentinel_loop_start (&loop);

  gum_stalker_follow (fixture->stalker, loop.thread_id, NULL,
      GUM_EVENT_SINK (fixture->sink));
  sentinel_loop_await_progress (&loop);

  runs = 0;
  for (i = 0; i != 300; i++)
  {
    g_assert_true (gum_stalker_run_on_thread_sync (fixture->stalker,
        loop.thread_id, count_run, (gpointer) &runs));
  }
  sentinel_loop_await_progress (&loop);
  g_assert_cmpuint (loop.failure, ==, SENTINEL_FAILURE_NONE);
  g_assert_cmpint (runs, ==, 300);

  gum_stalker_unfollow (fixture->stalker, loop.thread_id);
  deadline = g_get_monotonic_time () + (5 * G_USEC_PER_SEC);
  while (gum_stalker_garbage_collect (fixture->stalker) &&
      g_get_monotonic_time () < deadline)
  {
    sentinel_loop_await_progress (&loop);
  }
  g_assert_false (gum_stalker_garbage_collect (fixture->stalker));

  sentinel_loop_stop (&loop);
}

static void
sentinel_loop_start (SentinelLoop * self)
{
  GumX86Writer cw;
  guint i;

  memset (self, 0, sizeof (SentinelLoop));

  for (i = 0; i != G_N_ELEMENTS (self->expected); i++)
  {
#if GLIB_SIZEOF_VOID_P == 8
    self->expected[i] = G_GUINT64_CONSTANT (0x1111111111111111) * (i + 1);
#else
    self->expected[i] = 0x11111111U * (i + 1);
#endif
  }
  self->expected[SENTINEL_BASE_INDEX] = GPOINTER_TO_SIZE (self);

  self->code_size = 4 * gum_query_page_size ();
  self->code = gum_memory_allocate (NULL, self->code_size, self->code_size,
      GUM_PAGE_RW);

  gum_x86_writer_init (&cw, self->code);
  write_x86_sentinel_loop (self, &cw);
  gum_x86_writer_clear (&cw);

  gum_memory_mark_code (self->code, self->code_size);

  self->thread = g_thread_new ("sentinel-loop", run_sentinel_loop, self);
  sentinel_loop_await_progress (self);
}

static void
write_x86_sentinel_loop (SentinelLoop * self,
                         GumX86Writer * cw)
{
  gconstpointer loop = self->code + 1;
  gconstpointer flags_failed = self->code + 2;
  gconstpointer register_failed = self->code + 3;
  gconstpointer stack_failed = self->code + 4;
  gconstpointer next = self->code + 5;
  GumX86Reg first_reg;
  guint n_regs, i;

  first_reg = (cw->target_cpu == GUM_CPU_AMD64) ? GUM_X86_RAX : GUM_X86_EAX;
  n_regs = sentinel_loop_count_regs (cw);

  for (i = 0; i != n_regs; i++)
  {
    if (i != SENTINEL_STACK_POINTER_INDEX)
      gum_x86_writer_put_push_reg (cw, first_reg + i);
  }

  gum_x86_writer_put_label (cw, loop);

  for (i = 1; i <= SENTINEL_N_CANARIES; i++)
  {
    gum_x86_writer_put_mov_reg_offset_ptr_u32 (cw, GUM_X86_XSP,
        -(gssize) (i * 4), SENTINEL_CANARY);
  }

  gum_x86_writer_put_mov_reg_u32 (cw, GUM_X86_EAX, 0x7fffffff);
  gum_x86_writer_put_add_reg_imm (cw, GUM_X86_EAX, 1);
  gum_x86_writer_put_stc (cw);

  for (i = 0; i != n_regs; i++)
  {
    if (i != SENTINEL_STACK_POINTER_INDEX)
    {
      gum_x86_writer_put_mov_reg_address (cw, first_reg + i,
          self->expected[i]);
    }
  }

  for (i = 0; i != 128; i++)
    gum_x86_writer_put_nop (cw);

  gum_x86_writer_put_jcc_near_label (cw, X86_INS_JAE, flags_failed,
      GUM_NO_HINT);
  gum_x86_writer_put_jcc_near_label (cw, X86_INS_JE, flags_failed,
      GUM_NO_HINT);
  gum_x86_writer_put_jcc_near_label (cw, X86_INS_JNS, flags_failed,
      GUM_NO_HINT);
  gum_x86_writer_put_jcc_near_label (cw, X86_INS_JNO, flags_failed,
      GUM_NO_HINT);
  gum_x86_writer_put_jcc_near_label (cw, X86_INS_JNP, flags_failed,
      GUM_NO_HINT);

  for (i = 0; i != n_regs; i++)
  {
    if (i == SENTINEL_STACK_POINTER_INDEX)
      continue;

    gum_x86_writer_put_cmp_reg_offset_ptr_reg (cw, GUM_X86_XBX,
        G_STRUCT_OFFSET (SentinelLoop, expected) + i * sizeof (gsize),
        first_reg + i);
    gum_x86_writer_put_jcc_near_label (cw, X86_INS_JNE, register_failed,
        GUM_NO_HINT);
  }

  for (i = 1; i <= SENTINEL_N_CANARIES; i++)
  {
    gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_EAX, GUM_X86_XSP,
        -(gssize) (i * 4));
    gum_x86_writer_put_cmp_reg_i32 (cw, GUM_X86_EAX, (gint32) SENTINEL_CANARY);
    gum_x86_writer_put_jcc_near_label (cw, X86_INS_JNE, stack_failed,
        GUM_NO_HINT);
  }

  gum_x86_writer_put_label (cw, next);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_EAX, GUM_X86_XBX,
      G_STRUCT_OFFSET (SentinelLoop, iterations));
  gum_x86_writer_put_add_reg_imm (cw, GUM_X86_EAX, 1);
  gum_x86_writer_put_mov_reg_offset_ptr_reg (cw, GUM_X86_XBX,
      G_STRUCT_OFFSET (SentinelLoop, iterations), GUM_X86_EAX);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_EAX, GUM_X86_XBX,
      G_STRUCT_OFFSET (SentinelLoop, stop));
  gum_x86_writer_put_test_reg_reg (cw, GUM_X86_EAX, GUM_X86_EAX);
  gum_x86_writer_put_jcc_near_label (cw, X86_INS_JE, loop, GUM_NO_HINT);

  for (i = n_regs; i != 0; i--)
  {
    if (i - 1 != SENTINEL_STACK_POINTER_INDEX)
      gum_x86_writer_put_pop_reg (cw, first_reg + i - 1);
  }
  gum_x86_writer_put_ret (cw);

  gum_x86_writer_put_label (cw, flags_failed);
  gum_x86_writer_put_mov_reg_offset_ptr_u32 (cw, GUM_X86_XBX,
      G_STRUCT_OFFSET (SentinelLoop, failure), SENTINEL_FAILURE_FLAGS);
  gum_x86_writer_put_jmp_near_label (cw, next);

  gum_x86_writer_put_label (cw, register_failed);
  gum_x86_writer_put_mov_reg_offset_ptr_u32 (cw, GUM_X86_XBX,
      G_STRUCT_OFFSET (SentinelLoop, failure), SENTINEL_FAILURE_REGISTER);
  gum_x86_writer_put_jmp_near_label (cw, next);

  gum_x86_writer_put_label (cw, stack_failed);
  gum_x86_writer_put_mov_reg_offset_ptr_u32 (cw, GUM_X86_XBX,
      G_STRUCT_OFFSET (SentinelLoop, failure), SENTINEL_FAILURE_STACK);
  gum_x86_writer_put_jmp_near_label (cw, next);

  gum_x86_writer_flush (cw);
}

static guint
sentinel_loop_count_regs (GumX86Writer * cw)
{
  return (cw->target_cpu == GUM_CPU_AMD64) ? 16 : 8;
}

static gpointer
run_sentinel_loop (gpointer data)
{
  SentinelLoop * self = data;
  void (* body) (void);

  self->thread_id = gum_process_get_current_thread_id ();

  body = GUM_POINTER_TO_FUNCPTR (void (*) (void), self->code);
  body ();

  return NULL;
}

static void
sentinel_loop_await_progress (SentinelLoop * self)
{
  guint32 iterations = self->iterations;

  while (self->iterations == iterations)
    g_usleep (1000);
}

static void
sentinel_loop_stop (SentinelLoop * self)
{
  self->stop = TRUE;
  g_thread_join (self->thread);

  gum_memory_free (self->code, self->code_size);
}

#ifdef HAVE_LINUX

TESTCASE (run_on_thread_should_not_repeat_completed_system_call)
{
  SystemCallLoop loop;
  volatile gint runs;
  guint i;

  system_call_loop_start (&loop);

  runs = 0;
  for (i = 0; i != 1000; i++)
  {
    g_assert_true (gum_stalker_run_on_thread_sync (fixture->stalker,
        loop.thread_id, count_run, (gpointer) &runs));
  }
  system_call_loop_await_progress (&loop);
  g_assert_cmphex (loop.unexpected, ==, 0);
  g_assert_cmpint (runs, ==, 1000);

  system_call_loop_stop (&loop);
}

TESTCASE (run_on_thread_should_restart_interrupted_read)
{
  check_restart_of_blocking_call (fixture, BLOCKING_CALL_READ,
      -KERNEL_ERESTARTSYS);
}

TESTCASE (run_on_thread_should_restart_interrupted_sleep)
{
  check_restart_of_blocking_call (fixture, BLOCKING_CALL_SLEEP,
      -KERNEL_ERESTART_RESTARTBLOCK);
}

static void
system_call_loop_start (SystemCallLoop * self)
{
  GumX86Writer cw;

  memset (self, 0, sizeof (SystemCallLoop));
  self->expected = getpid ();

  self->code_size = gum_query_page_size ();
  self->code = gum_memory_allocate (NULL, self->code_size, self->code_size,
      GUM_PAGE_RW);

  gum_x86_writer_init (&cw, self->code);
  write_system_call_loop (self, &cw);
  gum_x86_writer_clear (&cw);

  gum_memory_mark_code (self->code, self->code_size);

  self->thread = g_thread_new ("system-call-loop", run_system_call_loop, self);
  system_call_loop_await_progress (self);
}

static void
write_system_call_loop (SystemCallLoop * self,
                        GumX86Writer * cw)
{
  const gchar * again = "again";
  const gchar * as_expected = "as_expected";
#if GLIB_SIZEOF_VOID_P == 8
  const guint8 system_call[] = { 0x0f, 0x05 }; /* syscall */
#else
  const guint8 system_call[] = { 0xcd, 0x80 }; /* int 0x80 */
#endif

  gum_x86_writer_put_push_reg (cw, GUM_X86_XBX);
  gum_x86_writer_put_mov_reg_address (cw, GUM_X86_XBX, GUM_ADDRESS (self));

  gum_x86_writer_put_label (cw, again);
  gum_x86_writer_put_mov_reg_u32 (cw, GUM_X86_EAX, SYS_getpid);
  gum_x86_writer_put_bytes (cw, system_call, sizeof (system_call));
  gum_x86_writer_put_cmp_reg_offset_ptr_reg (cw, GUM_X86_XBX,
      G_STRUCT_OFFSET (SystemCallLoop, expected), GUM_X86_XAX);
  gum_x86_writer_put_jcc_near_label (cw, X86_INS_JE, as_expected,
      GUM_NO_HINT);
  gum_x86_writer_put_mov_reg_offset_ptr_reg (cw, GUM_X86_XBX,
      G_STRUCT_OFFSET (SystemCallLoop, unexpected), GUM_X86_XAX);

  gum_x86_writer_put_label (cw, as_expected);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_ECX, GUM_X86_XBX,
      G_STRUCT_OFFSET (SystemCallLoop, iterations));
  gum_x86_writer_put_add_reg_imm (cw, GUM_X86_ECX, 1);
  gum_x86_writer_put_mov_reg_offset_ptr_reg (cw, GUM_X86_XBX,
      G_STRUCT_OFFSET (SystemCallLoop, iterations), GUM_X86_ECX);
  gum_x86_writer_put_mov_reg_reg_offset_ptr (cw, GUM_X86_ECX, GUM_X86_XBX,
      G_STRUCT_OFFSET (SystemCallLoop, stop));
  gum_x86_writer_put_test_reg_reg (cw, GUM_X86_ECX, GUM_X86_ECX);
  gum_x86_writer_put_jcc_near_label (cw, X86_INS_JE, again, GUM_NO_HINT);

  gum_x86_writer_put_pop_reg (cw, GUM_X86_XBX);
  gum_x86_writer_put_ret (cw);
}

static gpointer
run_system_call_loop (gpointer data)
{
  SystemCallLoop * self = data;
  void (* body) (void);

  self->thread_id = gum_process_get_current_thread_id ();

  body = GUM_POINTER_TO_FUNCPTR (void (*) (void), self->code);
  body ();

  return NULL;
}

static void
system_call_loop_await_progress (SystemCallLoop * self)
{
  guint32 iterations = self->iterations;

  while (self->iterations == iterations)
    g_usleep (1000);
}

static void
system_call_loop_stop (SystemCallLoop * self)
{
  self->stop = TRUE;
  g_thread_join (self->thread);

  gum_memory_free (self->code, self->code_size);
}

static void
check_restart_of_blocking_call (TestStalkerFixture * fixture,
                                BlockingCallKind kind,
                                gssize expected_interrupted_result)
{
  BlockingCall call;

  memset (&call, 0, sizeof (BlockingCall));
  call.kind = kind;
  g_assert_cmpint (pipe (call.fds), ==, 0);

  call.thread = g_thread_new ("blocking-call", perform_blocking_call, &call);
  while (call.thread_id == 0)
    g_usleep (1000);
  await_blocked_thread (call.thread_id);

  g_assert_true (gum_stalker_run_on_thread_sync (fixture->stalker,
      call.thread_id, record_interrupted_result, &call));
  g_assert_cmpint (call.interrupted_result, ==, expected_interrupted_result);

  g_assert_cmpint (write (call.fds[1], "x", 1), ==, 1);
  g_thread_join (call.thread);

  switch (kind)
  {
    case BLOCKING_CALL_READ:
      g_assert_cmpint (call.result, ==, 1);
      g_assert_cmpint (call.byte, ==, 'x');
      break;
    case BLOCKING_CALL_SLEEP:
      g_assert_cmpint (call.result, ==, 0);
      g_assert_cmpint (call.elapsed, >=, BLOCKING_SLEEP_USEC);
      break;
  }

  close (call.fds[0]);
  close (call.fds[1]);
}

static gpointer
perform_blocking_call (gpointer data)
{
  BlockingCall * self = data;
  struct timespec duration;
  gint64 start;

  self->thread_id = gum_process_get_current_thread_id ();

  switch (self->kind)
  {
    case BLOCKING_CALL_READ:
      self->result = read (self->fds[0], &self->byte, 1);
      break;
    case BLOCKING_CALL_SLEEP:
      duration.tv_sec = 0;
      duration.tv_nsec = BLOCKING_SLEEP_USEC * 1000;
      start = g_get_monotonic_time ();
      self->result = nanosleep (&duration, NULL);
      self->elapsed = g_get_monotonic_time () - start;
      break;
  }

  return NULL;
}

static void
await_blocked_thread (GumThreadId thread_id)
{
  gchar * path;
  gint64 deadline;

  path = g_strdup_printf ("/proc/self/task/%" G_GSIZE_FORMAT "/stat",
      (gsize) thread_id);
  deadline = g_get_monotonic_time () + (5 * G_USEC_PER_SEC);

  while (TRUE)
  {
    gchar * stat;
    const gchar * state;
    gboolean blocked;

    g_assert_true (g_file_get_contents (path, &stat, NULL, NULL));
    state = strrchr (stat, ')');
    g_assert_nonnull (state);
    blocked = state[2] == 'S';
    g_free (stat);

    if (blocked)
      break;

    g_assert_cmpint (g_get_monotonic_time (), <, deadline);
    g_usleep (1000);
  }

  g_free (path);
}

static void
record_interrupted_result (const GumCpuContext * cpu_context,
                           gpointer user_data)
{
  BlockingCall * self = user_data;

  self->interrupted_result = (gssize) GUM_CPU_CONTEXT_XAX (cpu_context);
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

#ifdef GUM_HAVE_SEGMENT_BASE_CELLS

static SegmentBaseContexts * segment_base_contexts;
static volatile gsize segment_base_in_handler;
static volatile gsize segment_self_in_handler;

TESTCASE (followed_thread_setting_segment_base_should_be_unfollowed)
{
  gsize foreign_base[SEGMENT_BASE_WORDS] = { SEGMENT_BASE_SENTINEL, };
  void * value = foreign_base;
  void * observed = NULL;
  int set_result, get_result;
  gboolean following;
  gsize observed_self;

  g_assert_true (_gum_stalker_generated_code_is_thread_agnostic ());

  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));
  set_result = sysarch (AMD64_SET_GSBASE, &value);
  following = gum_stalker_is_following_me (fixture->stalker);
  get_result = sysarch (AMD64_GET_GSBASE, &observed);
  observed_self = read_segment_self ();
  set_segment_base (0);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpint (set_result, ==, 0);
  g_assert_false (following);
  g_assert_cmpint (get_result, ==, 0);
  g_assert_true (observed == (void *) foreign_base);
  g_assert_cmphex (observed_self, ==, SEGMENT_BASE_SENTINEL);
  assert_foreign_base_untouched (foreign_base);
}

TESTCASE (context_from_before_follow_should_swap_back_into_followed_code)
{
  SegmentBaseContexts contexts;
  gboolean following;
  gsize base_after;

  contexts.stalker = fixture->stalker;
  prepare_context_from_before_follow (&contexts,
      observe_segment_base_and_swap_back);

  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));
  g_assert_cmpint (swapcontext (&contexts.during, &contexts.before), ==, 0);
  following = gum_stalker_is_following_me (fixture->stalker);
  base_after = get_segment_base ();
  gum_stalker_unfollow_me (fixture->stalker);

  g_free (contexts.stack);

  g_assert_true (following);
  g_assert_cmphex (contexts.observed_base, !=, 0);
  g_assert_cmphex (contexts.observed_self, ==, contexts.observed_base);
  g_assert_cmphex (base_after, ==, contexts.observed_base);
}

static void
prepare_context_from_before_follow (SegmentBaseContexts * contexts,
                                    void (* func) (void))
{
  contexts->stack = g_malloc (SEGMENT_BASE_STACK_SIZE);
  contexts->observed_base = 0;
  contexts->observed_self = 0;

  g_assert_cmpint (getcontext (&contexts->before), ==, 0);
  contexts->before.uc_stack.ss_sp = contexts->stack;
  contexts->before.uc_stack.ss_size = SEGMENT_BASE_STACK_SIZE;
  contexts->before.uc_link = NULL;
  makecontext (&contexts->before, func, 0);

  segment_base_contexts = contexts;
}

static void
observe_segment_base_and_swap_back (void)
{
  SegmentBaseContexts * contexts = segment_base_contexts;

  contexts->observed_base = get_segment_base ();
  contexts->observed_self = read_segment_self ();

  setcontext (&contexts->during);
}

TESTCASE (context_from_before_follow_should_keep_thread_alive)
{
  SegmentBaseContexts contexts;
  pthread_t thread;

  contexts.stalker = fixture->stalker;
  prepare_context_from_before_follow (&contexts,
      observe_segment_base_and_exit);

  g_assert_cmpint (pthread_create (&thread, NULL,
      restore_context_from_before_follow, &contexts), ==, 0);
  g_assert_cmpint (pthread_join (thread, NULL), ==, 0);

  g_free (contexts.stack);

  g_assert_cmphex (contexts.observed_base, !=, 0);
  g_assert_cmphex (contexts.observed_self, ==, contexts.observed_base);
}

static void *
restore_context_from_before_follow (void * data)
{
  SegmentBaseContexts * contexts = data;

  gum_stalker_follow_me (contexts->stalker, NULL, NULL);
  setcontext (&contexts->before);

  return NULL;
}

static void
observe_segment_base_and_exit (void)
{
  SegmentBaseContexts * contexts = segment_base_contexts;

  contexts->observed_base = get_segment_base ();
  contexts->observed_self = read_segment_self ();

  pthread_exit (NULL);
}

TESTCASE (signal_handler_should_return_to_followed_thread)
{
  struct sigaction action, previous_action;
  gboolean following;
  gsize base_after, self_after;

  memset (&action, 0, sizeof (action));
  action.sa_handler = on_segment_base_signal;
  sigemptyset (&action.sa_mask);
  g_assert_cmpint (sigaction (SIGUSR1, &action, &previous_action), ==, 0);
  segment_base_in_handler = 0;
  segment_self_in_handler = 0;

  fixture->sink->mask = GUM_EXEC;
  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));
  pthread_kill (pthread_self (), SIGUSR1);
  following = gum_stalker_is_following_me (fixture->stalker);
  base_after = get_segment_base ();
  self_after = read_segment_self ();
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpint (sigaction (SIGUSR1, &previous_action, NULL), ==, 0);

  g_assert_true (following);
  g_assert_cmphex (base_after, !=, 0);
  g_assert_cmphex (self_after, ==, base_after);
  g_assert_cmphex (segment_base_in_handler, ==, base_after);
  g_assert_cmphex (segment_self_in_handler, ==, base_after);
  g_assert_cmpuint (fixture->sink->events->length, >, 0);
}

static void
on_segment_base_signal (int sig)
{
  segment_base_in_handler = get_segment_base ();
  segment_self_in_handler = read_segment_self ();
}

TESTCASE (thread_created_by_followed_thread_should_be_followable)
{
  SegmentBaseThread target = { 0, };
  gsize parent_base;
  GThread * thread;
  GumThreadId thread_id;

  target.stalker = fixture->stalker;
  sdc_init (&target.channel);

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);
  parent_base = get_segment_base ();
  thread = g_thread_new ("stalker-segment-base", report_inherited_segment_base,
      &target);
  gum_stalker_unfollow_me (fixture->stalker);
  thread_id = sdc_await_thread_id (&target.channel);

  fixture->sink->mask = GUM_EXEC;
  gum_stalker_follow (fixture->stalker, thread_id, NULL,
      GUM_EVENT_SINK (fixture->sink));
  sdc_put_follow_confirmation (&target.channel);

  sdc_await_run_confirmation (&target.channel);
  g_assert_cmpuint (fixture->sink->events->length, >, 0);

  gum_stalker_unfollow (fixture->stalker, thread_id);
  sdc_put_unfollow_confirmation (&target.channel);

  sdc_await_flush_confirmation (&target.channel);
  sdc_put_finish_confirmation (&target.channel);

  g_thread_join (thread);

  sdc_finalize (&target.channel);

  g_assert_cmphex (parent_base, !=, 0);
  g_assert_cmphex (target.inherited_base, ==, parent_base);
  g_assert_true (target.following);
  g_assert_cmphex (target.observed_base, !=, 0);
  g_assert_cmphex (target.observed_base, !=, parent_base);
  g_assert_cmphex (target.observed_self, ==, target.observed_base);
}

static gpointer
report_inherited_segment_base (gpointer data)
{
  SegmentBaseThread * target = data;

  target->inherited_base = get_segment_base ();

  sdc_put_thread_id (&target->channel, gum_process_get_current_thread_id ());

  sdc_await_follow_confirmation (&target->channel);

  target->following = gum_stalker_is_following_me (target->stalker);
  target->observed_base = get_segment_base ();
  target->observed_self = read_segment_self ();

  sdc_put_run_confirmation (&target->channel);

  sdc_await_unfollow_confirmation (&target->channel);

  sdc_put_flush_confirmation (&target->channel);

  sdc_await_finish_confirmation (&target->channel);

  return NULL;
}

TESTCASE (thread_owning_segment_base_should_stay_unfollowed)
{
  SegmentBaseThread target = { 0, };
  GThread * thread;
  GumThreadId thread_id;

  target.stalker = fixture->stalker;
  target.foreign_base[0] = SEGMENT_BASE_SENTINEL;
  sdc_init (&target.channel);

  thread = g_thread_new ("stalker-segment-owner",
      refuse_follow_while_owning_segment_base, &target);
  thread_id = sdc_await_thread_id (&target.channel);

  fixture->sink->mask = GUM_EXEC;
  gum_stalker_follow (fixture->stalker, thread_id, NULL,
      GUM_EVENT_SINK (fixture->sink));
  sdc_put_follow_confirmation (&target.channel);

  sdc_await_run_confirmation (&target.channel);
  sdc_put_finish_confirmation (&target.channel);

  g_thread_join (thread);

  sdc_finalize (&target.channel);

  g_assert_false (target.following);
  g_assert_false (target.following_self);
  g_assert_cmphex (target.observed_base, ==,
      GPOINTER_TO_SIZE (target.foreign_base));
  g_assert_cmphex (target.observed_self, ==, SEGMENT_BASE_SENTINEL);
  assert_foreign_base_untouched (target.foreign_base);
  g_assert_cmpuint (fixture->sink->events->length, ==, 0);
}

static gpointer
refuse_follow_while_owning_segment_base (gpointer data)
{
  SegmentBaseThread * target = data;

  set_segment_base (GPOINTER_TO_SIZE (target->foreign_base));

  sdc_put_thread_id (&target->channel, gum_process_get_current_thread_id ());

  sdc_await_follow_confirmation (&target->channel);

  target->following = gum_stalker_is_following_me (target->stalker);

  gum_stalker_follow_me (target->stalker, NULL, NULL);
  target->following_self = gum_stalker_is_following_me (target->stalker);
  gum_stalker_unfollow_me (target->stalker);

  target->observed_base = get_segment_base ();
  target->observed_self = read_segment_self ();

  set_segment_base (0);

  sdc_put_run_confirmation (&target->channel);

  sdc_await_finish_confirmation (&target->channel);

  return NULL;
}

TESTCASE (fork_child_should_keep_segment_base)
{
  gsize parent_base;
  pid_t pid;
  int status;

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);
  parent_base = get_segment_base ();
  pid = fork ();
  if (pid == 0)
    _exit (check_forked_child_segment_base (fixture->stalker, parent_base));
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpint (pid, >, 0);
  g_assert_cmpint (waitpid (pid, &status, 0), ==, pid);
  g_assert_true (WIFEXITED (status));
  g_assert_cmpint (WEXITSTATUS (status), ==, 0);
}

static gint
check_forked_child_segment_base (GumStalker * stalker,
                                 gsize parent_base)
{
  gpointer p;

  p = malloc (1);
  free (p);

  if (!gum_stalker_is_following_me (stalker))
    return 1;
  if (get_segment_base () != parent_base)
    return 2;
  if (read_segment_self () != parent_base)
    return 3;

  return 0;
}

TESTCASE (probe_should_refuse_thread_owning_segment_base)
{
  gchar ** envp;
  gchar * output;

  envp = g_environ_setenv (g_get_environ (), SEGMENT_BASE_HELPER_ENV, "1",
      TRUE);
  output = run_test_helper (
      "/Core/Stalker/SegmentBase/segment_base_probe_helper", envp);
  g_strfreev (envp);

  g_assert_nonnull (strstr (output, "<segment_base=refused>"));

  g_free (output);
}

void
test_stalker_segment_base_probe_helper (void)
{
  gsize foreign_base[SEGMENT_BASE_WORDS] = { SEGMENT_BASE_SENTINEL, };
  GumStalker * stalker;
  gboolean thread_agnostic, following;
  gsize observed_base, observed_self;

  if (g_getenv (SEGMENT_BASE_HELPER_ENV) == NULL)
    return;

  g_assert_null (g_type_class_peek (GUM_TYPE_STALKER));

  set_segment_base (GPOINTER_TO_SIZE (foreign_base));
  stalker = gum_stalker_new ();
  thread_agnostic = _gum_stalker_generated_code_is_thread_agnostic ();
  observed_base = get_segment_base ();
  observed_self = read_segment_self ();
  set_segment_base (0);

  gum_stalker_follow_me (stalker, NULL, NULL);
  following = gum_stalker_is_following_me (stalker);
  gum_stalker_unfollow_me (stalker);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);

  g_assert_false (thread_agnostic);
  g_assert_cmphex (observed_base, ==, GPOINTER_TO_SIZE (foreign_base));
  g_assert_cmphex (observed_self, ==, SEGMENT_BASE_SENTINEL);
  assert_foreign_base_untouched (foreign_base);
  g_assert_true (following);

  g_print ("<segment_base=refused> ");
}

static void
assert_foreign_base_untouched (const gsize * foreign_base)
{
  guint i;

  g_assert_cmphex (foreign_base[0], ==, SEGMENT_BASE_SENTINEL);
  for (i = 1; i != SEGMENT_BASE_WORDS; i++)
    g_assert_cmphex (foreign_base[i], ==, 0);
}

static gsize
get_segment_base (void)
{
  void * base = NULL;

  g_assert_cmpint (sysarch (AMD64_GET_GSBASE, &base), ==, 0);

  return GPOINTER_TO_SIZE (base);
}

static void
set_segment_base (gsize base)
{
  void * value = GSIZE_TO_POINTER (base);

  g_assert_cmpint (sysarch (AMD64_SET_GSBASE, &value), ==, 0);
}

static gsize
read_segment_self (void)
{
  gsize self;

  asm volatile ("movq %%gs:0, %0" : "=r" (self));

  return self;
}

#endif

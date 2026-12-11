/*
 * Copyright (C) 2009-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2017 Antonio Ken Iannillo <ak.iannillo@gmail.com>
 * Copyright (C) 2023 Håvard Sørbø <havard@hsorbo.no>
 * Copyright (C) 2026 Christopher Pruijsen <christopher.pruijsen@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "stalker-arm64-fixture.c"

#include "gumstalker-priv.h"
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
#define ACTIVATION_WINDOW_COUNT 10000
#define SHARING_CHURN_THREAD_COUNT 6
#define SHARING_CHURN_ROUNDS 120
#define SUMMON_DEADLINE_SECONDS 30
#define SUMMON_WARM_READS 16
#define SUMMON_PIPE_SIZE (1024 * 1024)
#define SUMMON_FEED_CHUNK_SIZE 4096
#define BLOCK_CHAIN_LENGTH 16384
#define TINY_CODE_RANGE_SIZE (2 * 1024 * 1024)
#define TINY_RANGE_RESERVATION_SIZE \
    (TINY_CODE_RANGE_SIZE + (TINY_CODE_RANGE_SIZE / 2))
#define DIRECT_BRANCH_REACH (128 * 1024 * 1024)
#define NEAR_HOLE_DISTANCE (2 * DIRECT_BRANCH_REACH)
#define RELAY_VALUE 1337
#define RELAY_SLACK_SIZE 64
#define PAD_FUNC_COUNT 64
#define PAD_FUNC_SIZE 4096
#define IDENTITY_WORKLOAD_ITERATIONS 200
#define IDENTITY_HELPER_ENV "GUM_STALKER_IDENTITY_TEST"
#define IDENTITY_HELPER_RESULT_FORMAT "digest=%64s"
#define RETURN_SITE_COUNT 16
#define RETURN_SITE_ITERATIONS 100
#define RETURN_SITE_ESCAPE_DEPTH 8
#define RETURN_SITE_RECURSION_DEPTH 1000
#define INDIRECT_SITE_TARGET_COUNT_LOG2 4
#define INDIRECT_SITE_TARGET_COUNT (1 << INDIRECT_SITE_TARGET_COUNT_LOG2)
#define INDIRECT_SITE_EXCLUDED_COUNT (INDIRECT_SITE_TARGET_COUNT / 2)
#define INDIRECT_SITE_TARGET_SIZE (3 * 4)
#define INDIRECT_SITE_ITERATIONS 100
#define INDIRECT_SITE_ROUND_SUM \
    (INDIRECT_SITE_TARGET_COUNT * (INDIRECT_SITE_TARGET_COUNT + 1) / 2)
#define INDIRECT_SITE_SETTLING_ROUNDS 3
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

#ifdef GUM_HAVE_STALKER_CACHE

# define CACHE_WORKLOAD_ITERATIONS 100
# define EXCLUSIVE_WORKLOAD_ITERATIONS 1000
# define EXCLUSIVE_WORKLOAD_TIMEOUT 30
# define CACHE_TEST_FRAME_SIZE (128 + 32)
# define CACHE_HELPER_DIR_ENV "GUM_STALKER_CACHE_TEST_DIR"
# define CACHE_HELPER_LZMA_DIR_ENV "GUM_STALKER_CACHE_TEST_LZMA_DIR"
# define CACHE_HELPER_WARM_ENV "GUM_STALKER_CACHE_TEST_WARM"
# define CACHE_HELPER_MODULE_ENV "GUM_STALKER_CACHE_TEST_MODULE"
# define CACHE_HELPER_PRESET_ENV "GUM_STALKER_CACHE_TEST_PRESET"
# define CACHE_HELPER_MAP_ENV "GUM_STALKER_CACHE_TEST_MAP"
# define CACHE_HELPER_DUPLICATE_ENV "GUM_STALKER_CACHE_TEST_DUPLICATE"
# define CACHE_HELPER_THRESHOLD_ENV "GUM_STALKER_CACHE_TEST_THRESHOLD"
# define CACHE_RECORDS_SUFFIX ".journal"
# define CACHE_HEAD_SUFFIX ".head"
# define CACHE_HEAD_MAGIC 0x64616568
# define CACHE_HEAD_VERSION 1
# define CACHE_HEAD_SLOT_STRIDE 512
# define CACHE_HEAD_N_SLOTS 2
# define CACHE_RECORD_MAGIC 0x64726372
# define CACHE_INDEX_MAGIC 0x78646e69
# define CACHE_IMAGE_SUFFIX ".image"
# define CACHE_IMAGE_N_HELPERS 5
# define CACHE_IMAGE_SECTION_CODE 16
# define CACHE_IMAGE_BLOCK_DEAD (1 << 3)
# define CACHE_IMAGE_SPAN_SIZE (128 * 1024)
# define CACHE_FAR_ENTRY_REACH 4
# define CACHE_BASE_PRESET 1
# define CACHE_DELTA_PRESET (9 | LZMA_PRESET_EXTREME)
# define CACHE_EXTRA_PRESET 0
# define CACHE_KEEP_JOURNAL G_MAXSIZE
# define CACHE_BUILD_IMAGES 0
# define CACHE_HELPER_RESULT_FORMAT "lzma_transforms=%u transforms=%u " \
    "blocks=%" G_GUINT64_FORMAT " callouts=%" G_GUINT64_FORMAT
# define CACHE_MODULE_HELPER_RESULT_FORMAT "module_transforms=%u"
# define CACHE_MAP_HELPER_RESULT_FORMAT "result=%u spans=%u mapped_spans=%u"
# define CACHE_DUPLICATE_HELPER_RESULT_FORMAT "copy_transforms=%u,%u"
# if defined (HAVE_WINDOWS)
#  define CACHE_DUPLICATE_FILENAME "stalker-cache-target.dll"
# elif defined (HAVE_DARWIN)
#  define CACHE_DUPLICATE_FILENAME "stalker-cache-target.dylib"
# else
#  define CACHE_DUPLICATE_FILENAME "stalker-cache-target.so"
# endif
# define CACHE_DUPLICATE_FUNCTION "stalker_cache_target_get_counter"
# define CACHE_DUPLICATE_N_COPIES 2
# define PAGEMAP_PRESENT (G_GUINT64_CONSTANT (1) << 63)
# define PAGEMAP_FILE (G_GUINT64_CONSTANT (1) << 61)
# define CACHE_DOOR_STRESS_PASSES 50
# define CACHE_DOOR_STRESS_INVALIDATIONS 1000
# ifdef HAVE_WINDOWS
#  define CACHE_TARGET_FILENAME "stalker-cache-target-without-build-id.dll"
#  define MODIFICATION_TIME_UNITS_PER_SECOND G_GUINT64_CONSTANT (10000000)
# else
#  define CACHE_TARGET_FILENAME "stalker-cache-target-without-build-id.so"
#  define MODIFICATION_TIME_UNITS_PER_SECOND G_GUINT64_CONSTANT (1000000000)
# endif
# define CACHE_TARGET_FUNCTION "stalker_cache_target_function"

#endif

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
  TESTENTRY (performance)
  TESTENTRY (compile_performance)
#ifdef GUM_HAVE_STALKER_CACHE
  TESTENTRY (cached_compile_performance)
#endif
  TESTENTRY (multithreaded_performance)
  TESTENTRY (code_should_not_depend_on_store_address)
  TESTENTRY (code_should_not_depend_on_process)
  TESTENTRY (identity_helper)

#ifdef GUM_HAVE_STALKER_CACHE
  TESTGROUP_BEGIN ("Cache")
    TESTENTRY (cache_own_unit_should_match_module_tracker)
    TESTENTRY (cache_support_should_be_reported)
    TESTENTRY (cache_dir_should_be_refused_without_exec_ctx_slot_layout)
    TESTENTRY (cache_dir_should_be_refused_without_own_unit)
    TESTENTRY (cache_dir_should_be_refused_when_uncreatable)
    TESTENTRY (cache_should_serve_each_copy_of_duplicated_module)
    TESTENTRY (cache_should_serve_each_copy_of_duplicated_module_from_image)
    TESTENTRY (cache_should_serve_blocks_to_later_follow)
    TESTENTRY (cache_should_keep_returns_off_slow_path)
    TESTENTRY (cache_should_keep_indirect_branches_off_slow_path)
    TESTENTRY (cache_should_ignore_stale_blocks)
    TESTENTRY (cache_should_not_change_events)
    TESTENTRY (cache_should_not_serve_blocks_across_event_masks)
    TESTENTRY (cache_should_serve_custom_transformer)
    TESTENTRY (cache_should_serve_indirect_user_data_to_later_run)
    TESTENTRY (cache_should_not_serve_blocks_across_user_data_uses)
    TESTENTRY (cache_should_leave_out_transformer_without_key)
    TESTENTRY (cache_should_leave_out_blocks_referencing_heap)
    TESTENTRY (cache_should_leave_out_blocks_embedding_indirect_user_data)
    TESTENTRY (cache_should_serve_other_processes)
    TESTENTRY (cache_should_not_duplicate_blocks_committed_by_other_process)
    TESTENTRY (cache_should_serve_blocks_from_image)
    TESTENTRY (cache_should_not_serve_changed_blocks_from_image)
    TESTENTRY (cache_should_ignore_image_with_damaged_header)
    TESTENTRY (cache_should_rebuild_image_after_growth)
    TESTENTRY (cache_should_look_up_image_blocks_in_creation_order)
    TESTENTRY (cache_should_not_serve_dead_image_blocks)
    TESTENTRY (cache_should_derive_image_id_from_blocks)
    TESTENTRY (cache_should_keep_unresolved_image_links)
    TESTENTRY (cache_should_take_late_links_through_data_cells)
    TESTENTRY (cache_should_leave_image_code_pages_unmodified)
    TESTENTRY (cache_should_only_patch_invalidated_image_blocks)
    TESTENTRY (cache_should_patch_image_page_while_it_executes)
    TESTENTRY (cache_should_keep_image_data_in_data_runs)
    TESTENTRY (cache_should_map_image_spans_when_system_allows)
    TESTENTRY (cache_should_copy_image_spans_for_store_that_must_not_link)
    TESTENTRY (cache_should_map_image_spans_into_each_store)
    TESTENTRY (cache_should_map_image_spans_in_other_process_meanwhile)
    TESTENTRY (cache_should_keep_running_mapped_image_after_replacement)
    TESTENTRY (cache_should_reach_far_invalidated_replacement)
    TESTENTRY (cache_should_reach_far_withheld_replacement)
    TESTENTRY (cache_should_reach_far_dead_block_diversion)
    TESTENTRY (cache_should_split_image_into_spans)
    TESTENTRY (cache_should_extend_image_in_steps)
    TESTENTRY (cache_should_replace_changed_image_blocks)
    TESTENTRY (cache_should_link_blocks_across_image_steps)
    TESTENTRY (cache_should_not_rewrite_unchanged_image)
    TESTENTRY (cache_should_empty_journal_after_build)
    TESTENTRY (cache_should_advance_generations)
    TESTENTRY (cache_should_retry_failed_generation_removal)
    TESTENTRY (cache_should_carry_blocks_across_generations)
    TESTENTRY (cache_should_overwrite_orphaned_generation)
    TESTENTRY (cache_should_fall_back_to_older_head_slot)
    TESTENTRY (cache_should_ignore_torn_journal_tail)
    TESTENTRY (cache_should_rebuild_when_head_image_is_unusable)
    TESTENTRY (cache_should_keep_residue_across_builds)
#ifdef HAVE_DARWIN
    TESTENTRY (cache_should_write_image_as_mach_o_bundle)
    TESTENTRY (cache_should_sign_image_for_the_kernel)
    TESTENTRY (cache_should_copy_image_with_damaged_signature)
#else
    TESTENTRY (cache_should_write_image_as_elf_shared_object)
#endif
    TESTENTRY (cache_should_restore_image_blocks_in_one_call)
    TESTENTRY (cache_should_restore_blocks_from_image)
    TESTENTRY (cache_should_serve_image_block_once_accepted)
    TESTENTRY (cache_should_transform_deferred_image_block_once_rejected)
    TESTENTRY (cache_should_keep_asking_about_deferred_image_block)
    TESTENTRY (cache_should_keep_deferred_image_block_for_later_run)
    TESTENTRY (cache_should_keep_deferred_journal_block_for_later_run)
    TESTENTRY (cache_should_transform_rejected_requested_block)
    TESTENTRY (cache_should_name_prefetched_block_on_restore)
    TESTENTRY (cache_should_recompile_invalidated_image_blocks)
    TESTENTRY (cache_should_not_change_events_when_serving_from_image)
    TESTENTRY (cache_should_link_blocks_in_image)
    TESTENTRY (cache_should_keep_returns_off_slow_path_in_image)
    TESTENTRY (cache_should_widen_branch_target_table_of_shared_store)
    TESTENTRY (cache_should_summon_thread_spinning_in_linked_code)
    TESTENTRY (cache_should_refollow_thread_waiting_in_syscall)
    TESTENTRY (cache_should_refollow_thread_waiting_in_excluded_call)
    TESTENTRY (cache_should_drop_refollow_unfollowed_before_thread_wakes)
    TESTENTRY (cache_should_let_latest_refollow_take_over)
    TESTENTRY (cache_should_not_instrument_exclusive_access_from_image)
    TESTENTRY (cache_should_not_instrument_exclusive_access_from_records)
    TESTENTRY (cache_should_not_instrument_exclusive_access_from_stale_image)
#if defined (HAVE_WINDOWS) || defined (HAVE_LINUX)
    TESTENTRY (cache_should_serve_module_without_build_id_to_other_process)
    TESTENTRY (cache_should_not_serve_module_replaced_by_other_file)
    TESTENTRY (cache_should_not_serve_module_rewritten_with_other_size)
    TESTENTRY (cache_should_not_serve_module_rewritten_with_other_mtime)
#endif
#ifdef HAVE_LINUX
    TESTENTRY (cache_should_leave_out_module_deleted_after_loading)
#endif
#if defined (HAVE_LINUX) && !defined (HAVE_ANDROID)
    TESTENTRY (cache_should_leave_out_module_in_memfd)
    TESTENTRY (cache_should_serve_module_with_nonzero_vaddr)
#endif
    TESTENTRY (cache_should_serve_blocks_from_image_when_copying)
    TESTENTRY (cache_should_not_serve_dead_image_blocks_when_copying)
    TESTENTRY (cache_should_keep_unresolved_image_links_when_copying)
    TESTENTRY (cache_should_take_late_links_through_data_cells_when_copying)
    TESTENTRY (cache_should_only_patch_invalidated_image_blocks_when_copying)
    TESTENTRY (cache_should_split_image_into_spans_when_copying)
    TESTENTRY (cache_should_extend_image_in_steps_when_copying)
    TESTENTRY (cache_should_link_blocks_across_image_steps_when_copying)
    TESTENTRY (cache_should_keep_residue_across_builds_when_copying)
    TESTENTRY (cache_should_recompile_invalidated_image_blocks_when_copying)
    TESTENTRY (cache_should_link_blocks_in_image_when_copying)
    TESTENTRY (cache_should_reach_far_invalidated_replacement_when_copying)
    TESTENTRY (cache_should_reach_far_withheld_replacement_when_copying)
    TESTENTRY (cache_should_reach_far_dead_block_diversion_when_copying)
    TESTENTRY (cache_should_serve_image_block_once_accepted_when_copying)
    TESTENTRY (cache_should_keep_asking_about_deferred_image_block_when_copying)
    TESTENTRY (cache_should_transform_rejected_requested_block_when_copying)
    TESTENTRY (cache_should_summon_thread_spinning_in_linked_code_when_copying)
    TESTENTRY (cache_helper)
    TESTENTRY (cache_preset_helper)
    TESTENTRY (cache_map_helper)
    TESTENTRY (cache_duplicate_helper)
#if defined (HAVE_WINDOWS) || defined (HAVE_LINUX)
    TESTENTRY (cache_module_helper)
#endif
  TESTGROUP_END ()
#endif

#ifdef HAVE_LINUX
  TESTENTRY (prefetch)
  TESTENTRY (observer)
#endif

  TESTGROUP_BEGIN ("RunOnThread")
    TESTENTRY (run_on_thread_current)
    TESTENTRY (run_on_thread_current_sync)
    TESTENTRY (run_on_thread_other)
    TESTENTRY (run_on_thread_other_sync)
  TESTGROUP_END ()
TESTLIST_END ()

struct _GumTestStalkerObserver
{
  GObject parent;

  guint64 total;

  gconstpointer backpatch_target;
  guint n_backpatches_to_target;

  const GumMemoryRange * backpatch_range;
  guint n_backpatches_within_range;

  guint64 n_call_regs;
  guint64 n_rets;
  guint64 n_jmp_regs;
  guint64 n_static_branches;

  guint8 * recorded_backpatches;
  gsize recorded_size;
};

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
typedef gint (* WorkloadCompressFunc) (gconstpointer input, gsize size,
    guint32 preset, guint32 * checksum);
typedef struct _BlockChain BlockChain;
typedef struct _BlockChainProgress BlockChainProgress;
typedef struct _RelayCode RelayCode;
typedef struct _PadCode PadCode;
typedef struct _IdentityRun IdentityRun;
typedef guint (* IdentityOperation) (guint value, guint i);
typedef struct _StalkedLoop StalkedLoop;
typedef void (* StalkedLoopFunc) (volatile gint * stop);
typedef struct _CodePatcher CodePatcher;
typedef struct _ReturnSiteCode ReturnSiteCode;
typedef enum _ReturnSiteCalleeKind ReturnSiteCalleeKind;
typedef guint (* ReturnSiteFunc) (guint n);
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
#ifdef GUM_HAVE_STALKER_CACHE
typedef struct _OwnUnitMatch OwnUnitMatch;
typedef struct _CacheTestState CacheTestState;
typedef struct _InvalidationTestState InvalidationTestState;
typedef struct _SpinLoop SpinLoop;
typedef struct _CacheWorker CacheWorker;
typedef struct _CacheRefollow CacheRefollow;
typedef struct _CachePeerRun CachePeerRun;
typedef guint (* CacheWorkloadRunFunc) (const gchar * cache_dir,
    GumStalkerTransformer * transformer, GumEventSink * sink);
typedef enum _HeapReferenceKind HeapReferenceKind;
typedef struct _CacheHelperResult CacheHelperResult;
typedef struct _CacheHelperRun CacheHelperRun;
typedef struct _HeapReferenceState HeapReferenceState;
typedef struct _CacheHeadSlot CacheHeadSlot;
typedef struct _CacheRecordsHeader CacheRecordsHeader;
typedef struct _CacheRecordHeader CacheRecordHeader;
typedef struct _CacheIndexHeader CacheIndexHeader;
typedef struct _CacheIndexEntry CacheIndexEntry;
typedef struct _CacheImageFileHeader CacheImageFileHeader;
typedef struct _CacheImageSection CacheImageSection;
typedef struct _CacheImageHeader CacheImageHeader;
typedef struct _CacheImageBlock CacheImageBlock;
typedef struct _CacheImageLookupEntry CacheImageLookupEntry;
typedef struct _CacheImageSpan CacheImageSpan;
typedef struct _CacheImageDataGroup CacheImageDataGroup;
typedef struct _CacheImageLink CacheImageLink;
typedef struct _CacheImageLinkStub CacheImageLinkStub;
typedef struct _CacheImageLateLink CacheImageLateLink;
typedef struct _CacheImageDataRun CacheImageDataRun;
typedef struct _CacheImageSlotGroup CacheImageSlotGroup;
typedef struct _CacheManifestEntry CacheManifestEntry;
typedef struct _CacheImageView CacheImageView;
typedef struct _CacheImageSnapshot CacheImageSnapshot;
typedef struct _LateLinkRun LateLinkRun;
typedef struct _FarExclusiveRun FarExclusiveRun;
typedef struct _DoorHammer DoorHammer;
#ifdef HAVE_DARWIN
typedef struct _CacheImageSignature CacheImageSignature;
#endif
typedef void (* CacheTestFunc) (TestArm64StalkerFixture * fixture,
    gconstpointer data);
typedef void (* CacheHeadDamageFunc) (const gchar * prefix);
typedef gint * (* CounterFunc) (void);
# if defined (HAVE_WINDOWS) || defined (HAVE_LINUX)
typedef void (* ModuleChangeFunc) (const gchar * path);
typedef gint (* DataModuleFunc) (void);
# endif
#endif
typedef struct _RunOnThreadCtx RunOnThreadCtx;
typedef struct _TestThreadSyncData TestThreadSyncData;
typedef enum _BlockingCallPhase BlockingCallPhase;
typedef struct _BlockingCallLoop BlockingCallLoop;
typedef enum _TestWaitKind TestWaitKind;
typedef struct _WaitLoop WaitLoop;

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

#ifdef GUM_HAVE_STALKER_CACHE

struct _OwnUnitMatch
{
  GumStalkerCacheUnit own_unit;
  GumStalkerCacheModuleTracker * tracker;
  guint n_matches;
};

struct _InvalidationTestState
{
  guint n_transforms;
  gboolean mark_leaf;
  guint n_marked_runs;
};

struct _CachePeerRun
{
  GumStalker * stalker;
  GumStalkerTransformer * transformer;
  GumEventSink * sink;
  guint result;
};

struct _SpinLoop
{
  GumStalker * stalker;
  GumStalkerTransformer * transformer;

  GThread * thread;
  volatile GumThreadId thread_id;
  volatile gint stop;
  volatile guint rounds;
  volatile gboolean followed;
};

struct _CacheTestState
{
  guint64 block_count;
  guint64 last_block_start;
  guint64 callout_count;
  guint result;
  guint n_transforms;
  guint n_rejected_transforms;
  guint n_uncacheable_transforms;
  guint n_restore_calls;
  guint n_single_block_restore_calls;
  guint n_requested_restore_calls;
  guint n_misplaced_requested_blocks;
  guint n_rejected_block_requests;
  guint n_restores;
  guint n_rejected_restores;
  guint n_malformed_restores;
  const GumStalkerRestoreResult * verdicts;
  guint n_verdicts;
  gboolean vary_rejected_block;
  gboolean reject_first_requested_block;
  gconstpointer first_transformed_block;
  gconstpointer first_requested_block;
  guint n_first_requested_transforms;
  gconstpointer last_requested_block;
  gconstpointer prefetch_target;
  guint n_prefetch_restore_calls;
  gconstpointer block_requested_by_prefetch;
  guint cached_block_loads;
  gconstpointer rejected_block;
  gconstpointer uncacheable_block;
  GumAddress bump_block_count;
  GumAddress count_callout;
};

enum _HeapReferenceKind
{
  HEAP_REFERENCE_DATA,
  HEAP_REFERENCE_DESTROY_NOTIFY,
};

struct _CacheHelperResult
{
  guint n_lzma_transforms;
  guint n_transforms;
  guint64 block_count;
  guint64 callout_count;
};

struct _CacheHelperRun
{
  gchar * cache_dir;
  gchar * lzma_cache_dir;
  CacheHelperResult result;
};

struct _HeapReferenceState
{
  HeapReferenceKind kind;
  guint n_transforms;
  guint n_callouts;
  guint * heap_counter;
};

struct _CacheHeadSlot
{
  guint32 magic;
  guint32 version;
  guint64 seq;
  guint64 generation;
  guint64 oldest_generation;
  guint8 image_id[16];
  guint64 checksum;
};

struct _CacheRecordsHeader
{
  guint32 magic;
  guint32 version;
  guint64 generation;
  guint64 residue_size;
  guint64 committed_size;
  guint64 last_index;
};

struct _CacheRecordHeader
{
  guint32 magic;
  guint32 size;
  guint64 key;
  guint64 checksum;
};

struct _CacheIndexHeader
{
  guint32 magic;
  guint32 n_entries;
  guint64 previous;
  guint32 depth;
  guint32 padding;
  guint64 checksum;
};

struct _CacheIndexEntry
{
  guint64 key;
  guint64 position;
};

struct _CacheImageFileHeader
{
  guint32 magic;
  guint32 version;
  guint64 payload_offset;
  guint64 payload_size;
  guint64 manifest_offset;
  guint32 n_live_entries;
  guint32 n_dead_entries;
  guint8 id[16];
};

struct _CacheImageSection
{
  guint32 offset;
  guint32 size;
};

struct _CacheImageHeader
{
  guint32 magic;
  guint32 format_version;
  guint32 code_version;
  guint32 page_size;
  guint32 helpers[CACHE_IMAGE_N_HELPERS];
  guint32 helpers_size;
  guint32 helpers_literals;
  guint32 invalidator_literal;
  guint32 far_link_stub_size;
  guint32 n_ic_tables;
  CacheImageSection sections[CACHE_IMAGE_SECTION_CODE + 1];
};

struct _CacheImageBlock
{
  guint64 real_offset;
  guint64 call_target_offset;
  guint64 unit_mask;
  guint64 region_mask;
  guint32 real_size;
  guint32 code_offset;
  guint32 code_size;
  guint32 slow_offset;
  guint32 slow_size;
  guint32 last_callout_offset;
  guint32 first_ic_table;
  guint32 n_ic_tables;
  guint32 flags;
  guint32 call_target_unit;
  guint32 first_excluded_call;
  guint32 n_excluded_calls;
  guint32 cache_data_offset;
  guint32 cache_data_size;
};

struct _CacheImageLookupEntry
{
  guint32 real_offset;
  guint32 block;
};

struct _CacheImageSpan
{
  guint32 code_offset;
  guint32 code_size;
  guint32 first_data_run;
  guint32 n_data_runs;
};

struct _CacheImageDataGroup
{
  guint32 first_block;
  guint32 n_blocks;
  guint32 first_ic_table;
  guint32 n_ic_tables;
};

struct _CacheImageLink
{
  guint32 site;
  guint32 insn;
  guint32 source;
  guint32 target;
};

struct _CacheImageLinkStub
{
  guint32 offset;
  guint32 target;
};

struct _CacheImageLateLink
{
  guint32 source;
  guint32 site;
  guint32 cell;
  guint32 target_offset;
  guint32 target;
};

struct _CacheImageDataRun
{
  guint32 offset;
  guint32 size;
};

struct _CacheImageSlotGroup
{
  guint16 kind;
  guint16 span;
  guint32 arg;
  guint32 n_slots;
};

struct _CacheManifestEntry
{
  guint64 key;
  guint64 checksum;
};

struct _CacheImageView
{
  gchar * content;
  goffset blocks_offset;
  const CacheImageBlock * blocks;
  guint n_blocks;
  const CacheImageLookupEntry * lookup;
  guint n_lookup_entries;
  const CacheImageSpan * spans;
  guint n_spans;
  const CacheImageDataGroup * data_groups;
  guint n_data_groups;
  const CacheImageLink * links;
  guint n_links;
  const CacheImageLateLink * late_links;
  guint n_late_links;
  const CacheImageLinkStub * link_stubs;
  guint n_link_stubs;
  const CacheImageDataRun * data_runs;
  guint n_data_runs;
  const CacheImageSlotGroup * slot_groups;
  guint n_slot_groups;
  const guint32 * slots;
  guint n_slots;
  const CacheManifestEntry * manifest;
  guint n_manifest_entries;
  const CacheImageHeader * header;
  const guint8 * code;
};

struct _CacheImageSnapshot
{
  GBytes * content;
  gchar * id;
};

struct _LateLinkRun
{
  const CacheImageView * view;
  gboolean invalidate_leaf;
  gboolean hammer_leaf;
  gboolean cache_everything;
  gboolean compile_events;
  GThreadFunc midway;
  LateLinkRun * peer;
  const gchar * prefix;

  const gchar * cache_dir;
  GumAddress unit_base;

  guint result;
  guint n_transforms;
  guint n_uncacheable_transforms;
  guint n_second_pass_transforms;
  guint64 n_second_pass_static_branches;

  guint n_spans;
  guint n_mapped_spans;
  gconstpointer first_code;
  guint n_code_pages;
  guint n_differing_words;
  guint n_private_code_pages;
  guint n_hammer_invalidations;
  guint n_hammer_gate_visits;
  guint64 generation_after_midway;
};

#ifdef HAVE_DARWIN

struct _CacheImageSignature
{
  guint64 text_end;
  guint64 code_offset;
  guint64 linkedit_end;
  guint32 offset;
  guint32 size;
};

#endif

struct _DoorHammer
{
  GumStalker * stalker;
  GumThreadId target;
  volatile gint stop;
  volatile gint n_invalidations;
  guint gate_visits_before;
  GThread * thread;
};

struct _FarExclusiveRun
{
  gboolean invalidate;

  guint64 results[3];
  guint gate_visits_before_last_pass;
  guint gate_visits_in_last_pass;
  guint n_spans;
  guint n_mapped_spans;
};

static GumStalkerCacheLoadMode cache_load_mode =
    GUM_STALKER_CACHE_LOAD_AUTOMATIC;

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

enum _TestWaitKind
{
  TEST_WAIT_NONE,
  TEST_WAIT_READ,
  TEST_WAIT_SLEEP,
  TEST_WAIT_CONDITION
};

struct _WaitLoop
{
  TestWaitKind kind;
  volatile GumThreadId thread_id;
  volatile gboolean stop;
  volatile guint iterations;
#ifdef HAVE_WINDOWS
  HANDLE pipe_handles[2];
#else
  gint pipe_fds[2];
#endif
  GMutex mutex;
  GCond cond;
  guint wakeups;
};

#ifdef GUM_HAVE_STALKER_CACHE

struct _CacheWorker
{
  WaitLoop loop;
  GThread * thread;
  guint result;
};

struct _CacheRefollow
{
  guint expected_result;
  gchar * cache_dir;
  GumStalker * stalker;
  CacheTestState runtime_state;
  GumStalkerCacheRegion region;
  gpointer runtime;
  CacheWorker worker;
};

#endif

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
    TestStubKind stub_kind, TestCallKind call_kind);
static gpointer run_stalked_briefly (gpointer data);
static void follow_and_unfollow_stalked_loop (
    TestArm64StalkerFixture * fixture, StalkedLoopFunc func);
static gpointer run_stalked_loop (gpointer data);
static GumMemoryRange make_workload_input (
    const GumMemoryRange * runner_range);
static guint32 compress_and_checksum (const GumMemoryRange * input);
static guint32 compress_with_preset (const GumMemoryRange * input,
    guint32 preset);
static WorkloadCompressFunc get_workload_compress_func (void);
static void workload_thread_init (WorkloadThread * self, GumStalker * stalker,
    const GumMemoryRange * input);
static void workload_thread_clear (WorkloadThread * self);
static gpointer run_workload_following_self (gpointer data);
static gpointer run_workload_when_released (gpointer data);
static void assert_compilations_match_sharing (WorkloadThread * threads);
static void assert_compilations_are_unique (WorkloadThread * threads);
static void assert_each_thread_compiled (WorkloadThread * threads);
#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE
static void test_store_sharing_of_indirect_site (
    TestArm64StalkerFixture * fixture, IndirectSiteKind kind);
static gboolean skip_if_stores_are_private (void);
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
static guint cache_workload (guint n);
static guint cache_workload_leaf (guint x);
static guint cache_workload_rejected (guint x);
static guint cache_workload_uncacheable (guint x);
static GumStalkerTransformer * make_counting_transformer (
    guint * n_transforms, gboolean cacheable);
static void count_and_keep (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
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
static gpointer run_stalked_into_termination (gpointer data);
static void test_unfollow_of_looping_thread (TestArm64StalkerFixture * fixture,
    TestWaitKind kind);
static void wait_loop_init (WaitLoop * self, TestWaitKind kind);
static void wait_loop_clear (WaitLoop * self);
static void wait_loop_step (WaitLoop * self);
static void wait_loop_wake (WaitLoop * self);
static gpointer run_wait_loop (gpointer data);
static void wait_loop_wait (WaitLoop * self);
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
static guint64 count_slow_paths (ReturnSiteFunc func, guint n,
    const volatile guint64 * counter, guint * result);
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
static void pretend_workload (const GumMemoryRange * runner_range);
static gdouble measure_cold_workload (const GumMemoryRange * runner_range,
    GumEventSink * sink);
static gdouble measure_cold_workload_with_cache (
    const GumMemoryRange * runner_range, GumEventSink * sink,
    const gchar * cache_dir);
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
static gchar * run_test_helper (const gchar * test_path, gchar ** envp);
#ifdef GUM_HAVE_STALKER_CACHE
static guint64 run_cached_return_site_workload (const gchar * cache_dir,
    gsize journal_threshold, guint * n_transforms, guint * result);
static guint64 run_cached_indirect_branch_workload (const gchar * cache_dir,
    gsize journal_threshold, guint * n_transforms, guint * result);
static void test_cache_events (GumEventType mask,
    CacheWorkloadRunFunc run_first, CacheWorkloadRunFunc run_second);
static void assert_events_equal (const GumEvent * actual,
    const GumEvent * expected);
static void test_cache_itrace (GumStalkerUserDataUse user_data_use);
static void test_cache_image_deferral (
    const GumStalkerRestoreResult * verdicts, guint n_verdicts,
    CacheTestState * state);
static void test_cache_user_data_use_mismatch (
    GumStalkerUserDataUse recorded_use, GumStalkerUserDataUse loading_use);
static void test_cache_heap_reference (HeapReferenceKind kind);
static void run_heap_reference_workload (const gchar * cache_dir,
    HeapReferenceKind kind, guint expected_result, HeapReferenceState * state);
static void add_heap_referencing_callout (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void bump_heap_counter (GumCpuContext * cpu_context,
    gpointer user_data);
static void bump_callout_count (GumCpuContext * cpu_context,
    gpointer user_data);
static void forget_callout_data (gpointer data);
static guint run_user_data_embedding_workload (const gchar * cache_dir,
    GumStalkerUserDataUse user_data_use);
static void embed_user_data_and_keep (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void run_cache_helper (const gchar * cache_dir,
    const gchar * lzma_cache_dir, gboolean warm, CacheHelperResult * result);
static gpointer run_cold_cache_helper (gpointer data);
static void run_cache_preset_helper (const gchar * cache_dir, guint32 preset);
static void cache_test_state_init (CacheTestState * state);
static void run_itrace_workload (const gchar * cache_dir,
    GumStalkerUserDataUse user_data_use, CacheTestState * state);
static void run_itrace_workload_keeping_images (const gchar * cache_dir,
    GumStalkerUserDataUse user_data_use, CacheTestState * state);
static void run_judged_itrace_workload (const gchar * cache_dir,
    gsize journal_threshold, const GumStalkerRestoreResult * verdicts,
    guint n_verdicts, CacheTestState * state);
static void run_itrace_workload_rejecting_request (const gchar * cache_dir,
    CacheTestState * state);
static void run_prefetching_itrace_workload (const gchar * cache_dir,
    CacheTestState * state);
static void perform_itrace_workload (const gchar * cache_dir,
    GumStalkerUserDataUse user_data_use, gsize journal_threshold,
    CacheTestState * state);
static void prefetch_itrace_block (GumStalker * stalker,
    CacheTestState * state);
static gpointer make_itrace_runtime (CacheTestState * state,
    GumStalkerCacheRegion * region);
static GumStalkerTransformer * make_itrace_transformer (CacheTestState * state,
    const GumStalkerCacheRegion * region, GumStalkerUserDataUse user_data_use);
static void transform_itrace_style (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void count_itrace_callout (GumCpuContext * cpu_context,
    gpointer user_data);
static void restore_itrace_blocks (
    const GumStalkerCachedBlock * available_blocks, guint n_blocks,
    const GumStalkerCachedBlock * requested_block,
    GumStalkerRestoreResult * results, gpointer user_data);
static void note_itrace_requested_block (CacheTestState * state,
    const GumStalkerCachedBlock * available_blocks, guint n_blocks,
    const GumStalkerCachedBlock * requested_block);
static void assert_itrace_cold_run (const CacheTestState * state);
static void assert_itrace_warm_run (const CacheTestState * state);
static guint32 run_cached_workload (const gchar * cache_dir,
    GumStalkerTransformer * transformer, GumEventSink * sink,
    const GumMemoryRange * input);
static guint32 run_workload_keeping_images (const gchar * cache_dir,
    GumStalkerTransformer * transformer, GumEventSink * sink,
    const GumMemoryRange * input);
static guint32 run_workload (const gchar * cache_dir,
    GumStalkerTransformer * transformer, GumEventSink * sink,
    const GumMemoryRange * input, gsize journal_threshold);
static guint32 run_workload_in_spans (const gchar * cache_dir,
    gsize span_size, guint32 preset, GumStalkerTransformer * transformer,
    GumStalkerObserver * observer, const GumMemoryRange * input);
static GumStalker * make_span_stalker (const gchar * cache_dir,
    gsize span_size);
static gchar * build_image_in_two_steps (const gchar * cache_dir,
    gsize span_size, const GumMemoryRange * input);
static void build_image_in_one_step (const gchar * cache_dir, gsize span_size,
    const GumMemoryRange * input);
static guint run_workload_presets_in_spans (const gchar * cache_dir,
    gsize span_size, GumStalkerTransformer * transformer,
    GumStalkerObserver * observer, const GumMemoryRange * input);
static void assert_image_extends_base (const CacheImageView * image,
    const CacheImageView * base);
static guint run_cached_cache_workload (const gchar * cache_dir,
    GumStalkerTransformer * transformer, GumEventSink * sink);
static guint run_cache_workload_keeping_images (const gchar * cache_dir,
    GumStalkerTransformer * transformer, GumEventSink * sink);
static guint run_cache_workload (const gchar * cache_dir,
    GumStalkerTransformer * transformer, GumEventSink * sink,
    gsize journal_threshold);
static guint follow_cache_workload (GumStalker * stalker,
    GumStalkerTransformer * transformer, GumEventSink * sink);
static guint run_cache_workload_from_image (const gchar * cache_dir,
    GumStalkerTransformer * transformer, GumEventSink * sink);
static guint run_cache_workload_from_image_beside_peer (
    const gchar * cache_dir, GumStalkerTransformer * transformer,
    GumEventSink * sink);
static gpointer run_cache_peer (gpointer data);
static guint run_observed_cache_workload (const gchar * cache_dir,
    gsize journal_threshold, GumStalkerTransformer * transformer,
    GumStalkerObserver * observer, const volatile guint64 * counter,
    guint64 * n_counted);
static guint query_branch_target_index_bits (GumStalker * stalker,
    GumStalkerTransformer * transformer);
static void spin_loop_start (SpinLoop * self, const gchar * cache_dir,
    GumStalkerTransformer * transformer);
static void spin_loop_await_progress (SpinLoop * self);
static void spin_loop_stop (SpinLoop * self);
static gpointer run_spin_loop (gpointer data);
static void cache_spin (volatile gint * stop, volatile guint * rounds);
static void test_cache_refollow (TestWaitKind kind);
static void cache_refollow_init (CacheRefollow * self, TestWaitKind kind);
static void cache_refollow_finalize (CacheRefollow * self);
static void cache_refollow_follow (CacheRefollow * self,
    CacheTestState * state);
static void cache_refollow_serve (CacheRefollow * self);
static void cache_refollow_unfollow (CacheRefollow * self);
static void cache_worker_start (CacheWorker * self, TestWaitKind kind);
static void cache_worker_serve (CacheWorker * self);
static void cache_worker_await_waiting (CacheWorker * self);
static gboolean cache_worker_is_waiting (CacheWorker * self);
static gboolean capture_thread_state (const GumThreadDetails * details,
    gpointer user_data);
static void cache_worker_stop (CacheWorker * self);
static gpointer run_cache_worker (gpointer data);
static void serve_cache_workloads (CacheWorker * self);
static void test_exclusive_access_events (gsize journal_threshold);
static void assert_sinks_equal (GumFakeEventSink * actual,
    GumFakeEventSink * expected);
static guint64 run_exclusive_workload (const gchar * cache_dir,
    gsize journal_threshold, GumStalkerTransformer * transformer,
    GumEventSink * sink, guint32 abort);
static guint64 exclusive_workload (guint n, guint32 abort);
static void exclusive_increment (guint64 * value, guint32 abort);
static guint return_site_workload (guint n);
static guint return_site_leaf (guint x);
static guint indirect_branch_workload (guint n);
static guint indirect_branch_tail_call (guint (* leaf) (guint x), guint x);
static guint indirect_branch_add (guint x);
static guint indirect_branch_mul (guint x);
static guint indirect_branch_xor (guint x);
static guint indirect_branch_rotate (guint x);
static void count_leaf_call (GumInvocationContext * ic, gpointer user_data);
static void assert_cache_growth (goffset size_before, goffset size_after,
    guint n_transforms);
static void check_own_unit_match (const GumStalkerCacheModule * module,
    gpointer user_data);
static void assert_cache_dir_refused (GumStalkerCacheObstacle obstacle,
    const gchar * reason);
static void test_cache_of_duplicated_module (gsize journal_threshold);
static void copy_duplicated_module (const gchar * directory);
static gchar * make_duplicate_path (const gchar * directory, guint index);
static void run_cache_duplicate_helper (const gchar * cache_dir,
    gsize journal_threshold, const gchar * module_dir, guint * n_transforms);
static void run_duplicated_module_workload (const gchar * cache_dir,
    gsize journal_threshold, const gchar * module_dir, guint * n_transforms);
static gchar * make_cache_dir (void);
static GumStalker * make_cache_stalker (const gchar * cache_dir,
    gsize journal_threshold);
static void remove_cache_dir (gchar * cache_dir);
static void remove_cache_records (const gchar * cache_dir);
static void clear_cache_dir (const gchar * cache_dir);
static void remove_cache_files (const gchar * cache_dir, const gchar * suffix);
static gboolean is_current_cache_file (const gchar * cache_dir,
    const gchar * name, const gchar * suffix);
static gboolean parse_cache_file_name (const gchar * name,
    const gchar * suffix, gchar ** prefix, guint64 * generation);
static gchar * make_cache_file_key (const gchar * name);
static gchar * get_cache_file_prefix (const gchar * path);
static gchar * make_cache_file_path (const gchar * prefix, guint64 generation,
    const gchar * suffix);
static guint read_cache_head (const gchar * path, CacheHeadSlot * current);
static void set_cache_head (const gchar * path, guint64 generation,
    const guint8 * image_id);
static void write_cache_head_slot (const gchar * path, guint index,
    CacheHeadSlot * slot);
static void write_file_at (const gchar * path, goffset offset,
    gconstpointer data, gsize size);
static gboolean cache_head_slot_is_valid (const CacheHeadSlot * slot);
static guint64 compute_cache_checksum (gconstpointer data, gsize size);
static gchar * find_cache_prefix (const gchar * cache_dir, gconstpointer code);
static guint64 read_cache_generation (const gchar * prefix);
static void assert_cache_generation_exists (const gchar * prefix,
    guint64 generation, gboolean exists);
static void pad_current_cache_journal (const gchar * prefix);
static void damage_cache_head_slot (const gchar * path, guint index);
static void read_file_at (const gchar * path, goffset offset, gpointer buffer,
    gsize size);
static goffset tear_cache_journal (const gchar * path);
static guint count_journal_records_after (const gchar * path, goffset offset);
static void read_cache_journal_header (const gchar * path,
    CacheRecordsHeader * header);
static GHashTable * collect_cache_journal_keys (const gchar * path,
    guint64 start, guint64 end);
static GHashTable * collect_cache_residue_keys (const gchar * path);
static GHashTable * collect_cache_appended_keys (const gchar * path);
static void append_cache_record (const gchar * path, guint64 key,
    gconstpointer data, gsize size);
static void test_unusable_head_image (CacheHeadDamageFunc damage);
static void remove_current_cache_image (const gchar * prefix);
static void mismatch_current_cache_image_id (const gchar * prefix);
static void damage_cache_images (const gchar * cache_dir);
static goffset locate_cache_image_header (const gchar * path);
static goffset locate_cache_image_table (const gchar * path,
    const gchar * name, gsize * size);
static gchar * find_cache_image_with_code (const gchar * cache_dir,
    gconstpointer code, guint64 * real_offset);
static void run_late_link_workload (const gchar * cache_dir,
    LateLinkRun * run);
static void start_door_hammer (DoorHammer * hammer, GumStalker * stalker);
static gpointer hammer_leaf (gpointer data);
static void stop_door_hammer (DoorHammer * hammer, LateLinkRun * run);
static void leave_uncacheable_and_keep (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static gboolean inspect_cache_span (
    const GumStalkerCacheSpanDetails * details, gpointer user_data);
static void compare_cache_span_with_file (
    const GumStalkerCacheSpanDetails * details, LateLinkRun * run);
static guint count_private_pages (gconstpointer start, gsize size);
static gboolean cache_spans_should_map (const gchar * cache_dir);
static gboolean probe_private_executable_mapping (const gchar * cache_dir);
static gpointer run_peer_late_link_workload (gpointer data);
static gpointer run_peer_map_helper (gpointer data);
static gpointer replace_cache_generation (gpointer data);
static void run_when_copying (CacheTestFunc func,
    TestArm64StalkerFixture * fixture, gconstpointer data);
static guint64 build_far_exclusive_image (const gchar * cache_dir,
    guint32 abort);
static void assert_far_exclusive_run (const FarExclusiveRun * run,
    const gchar * cache_dir);
static void run_far_exclusive_workload (const gchar * cache_dir,
    FarExclusiveRun * run);
static gboolean count_far_cache_span (
    const GumStalkerCacheSpanDetails * details, gpointer user_data);
static gpointer find_exclusive_add_block (void);
static GumStalker * make_far_stalker (const gchar * cache_dir);
static void build_image_with_diverted_leaf (const gchar * cache_dir,
    InvalidationTestState * state);
static void cache_image_view_open (CacheImageView * self, const gchar * path);
static gconstpointer cache_image_view_read_table (CacheImageView * self,
    const gchar * path, const gchar * name, gsize element_size,
    guint * n_elements);
static void cache_image_view_close (CacheImageView * self);
static gboolean cache_image_view_find_block (const CacheImageView * self,
    guint64 real_offset, guint * index);
static gsize find_cache_image_page (const CacheImageView * view,
    gconstpointer function, GumAddress unit_base);
static guint cache_image_view_count_dead_blocks (const CacheImageView * self);
static guint cache_image_view_count_links_to (const CacheImageView * self,
    guint target);
static guint cache_image_view_count_unresolved_late_links (
    const CacheImageView * self);
static gboolean cache_image_view_has_data_at (const CacheImageView * self,
    guint32 location, guint32 size);
static gboolean cache_image_view_span_has_data_at (
    const CacheImageView * self, guint span, guint32 location, guint32 size);
static guint32 cache_image_view_find_stub_literal (const CacheImageView * self,
    guint32 stub);
static const CacheManifestEntry * cache_image_view_find_manifest_entry (
    const CacheImageView * self, guint64 key);
static gboolean cache_image_view_blocks_are_sorted (
    const CacheImageView * self);
static void mark_cache_image_block_dead (const gchar * path, guint index);
static void append_empty_cache_index (const gchar * cache_dir);
static void pad_cache_journal (const gchar * path, gsize gap);
static GHashTable * snapshot_cache_image_generations (
    const gchar * cache_dir);
static GHashTable * snapshot_cache_images (const gchar * cache_dir);
static void cache_image_snapshot_free (CacheImageSnapshot * snapshot);
static void compare_cache_image_snapshots (GHashTable * before,
    GHashTable * after, guint * n_identical, guint * n_changed);
static void assert_cache_images_are_wrapped (const gchar * cache_dir);
# ifdef HAVE_DARWIN
static void read_cache_image_signature (const guint8 * file, gsize size,
    CacheImageSignature * signature);
static guint64 attach_cache_image_signature (const gchar * path,
    const CacheImageSignature * signature);
static gchar * read_cache_image_id (const gchar * path);
static GumMachoModule * load_cache_image (const gchar * path);
static gboolean find_cache_image_section (GumMachoModule * module,
    const gchar * segment_name, const gchar * section_name,
    GumMachoSectionDetails * details);
static gboolean match_cache_image_section (
    const GumMachoSectionDetails * details, gpointer user_data);
static void assert_cache_image_is_mach_o_bundle (const gchar * path);
static void assert_cache_image_segment (GumMachoModule * module, gsize index,
    const gchar * name, GumDarwinPageProtection protection);
static void assert_cache_image_section (GumMachoModule * module,
    const gchar * segment_name, const gchar * section_name,
    GumDarwinPageProtection protection);
static void assert_cache_image_function_starts (GumMachoModule * module,
    const guint8 * file);
static gboolean collect_function_starts (
    const GumMachoFunctionStartsDetails * details, gpointer user_data);
static gint compare_function_starts (gconstpointer a, gconstpointer b);
# else
static gchar * read_cache_image_id (const gchar * path);
static GBytes * read_cache_image_note (const gchar * path,
    const gchar * section_name, const gchar * owner, guint32 type);
static GumElfModule * load_cache_image (const gchar * path);
static gboolean find_cache_image_section (GumElfModule * module,
    const gchar * name, GumElfSectionDetails * details);
static gboolean match_cache_image_section (
    const GumElfSectionDetails * details, gpointer user_data);
static void assert_cache_image_is_elf_shared_object (const gchar * path);
static gboolean collect_cache_image_segment (
    const GumElfSegmentDetails * details, gpointer user_data);
static void assert_cache_image_section (GumElfModule * module,
    const gchar * name, GumElfSectionType type, guint64 flags,
    GumPageProtection protection);
static void assert_cache_image_mapping_symbols (GumElfModule * module,
    const guint8 * file);
static gboolean collect_mapping_symbol (const GumElfSymbolDetails * details,
    gpointer user_data);
static gboolean mapping_symbols_mark_code (GArray * symbols,
    GumAddress address);
# endif
static goffset measure_cache_records (const gchar * cache_dir);
static goffset measure_cache_files (const gchar * cache_dir,
    const gchar * suffix);
static guint count_duplicate_cache_records (const gchar * cache_dir);
static GumStalkerTransformer * make_recording_transformer (GArray * starts);
static void record_and_keep (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static gboolean block_starts_contain (GArray * starts, gconstpointer address);
static GumStalkerTransformer * make_marking_transformer (
    InvalidationTestState * state);
static void mark_leaf_and_keep (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void count_marked_run (GumCpuContext * cpu_context, gpointer user_data);
static gboolean skip_if_cache_is_unavailable (void);
# ifdef HAVE_LINUX
static gboolean own_module_has_identity (void);
static gboolean module_has_build_id (GumModule * module);
static gboolean find_build_id_section (const GumSectionDetails * details,
    gpointer user_data);
static gboolean mapping_has_file_identity (GumAddress address);
# endif
# if defined (HAVE_WINDOWS) || defined (HAVE_LINUX)
static void test_cache_of_module_copy (ModuleChangeFunc change);
static gchar * copy_module_without_build_id (const gchar * directory);
#  ifdef HAVE_LINUX
static gboolean skip_if_file_identity_is_unavailable (const gchar * path);
#  endif
static void test_cache_of_module_file (const gchar * module_path,
    ModuleChangeFunc change);
static guint run_cache_module_helper (const gchar * cache_dir,
    const gchar * module_path);
static void replace_module_with_copy (const gchar * path);
static guint64 query_modification_time (const gchar * path);
#  ifdef HAVE_WINDOWS
static HANDLE open_file_attributes (const gchar * path, DWORD access);
#  endif
static void set_modification_time (const gchar * path, guint64 mtime);
static void append_to_module (const gchar * path);
static void touch_module (const gchar * path);
static GumModule * load_module (const gchar * path);
static guint run_module_helper_workload (const gchar * cache_dir,
    GumModule * module);
# endif
# ifdef HAVE_LINUX
static void test_cache_of_module (GumModule * module,
    const gchar * function_name, gboolean expect_cached);
static GArray * run_data_module_workload (const gchar * cache_dir,
    DataModuleFunc func, gint expected_result);
static void test_cache_of_data_module (const gchar * filename,
    const gchar * function_name, gboolean expect_cached);
# endif
#endif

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

#define GUM_TYPE_TEST_STALKER_OBSERVER (gum_test_stalker_observer_get_type ())
G_DECLARE_FINAL_TYPE (GumTestStalkerObserver, gum_test_stalker_observer, GUM,
                      TEST_STALKER_OBSERVER, GObject)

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

  regs_address = GUINT64_TO_LE (GPOINTER_TO_SIZE (regs));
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
  guint per_round, result, round;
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

  count_metered_slow_paths (code.metered_run,
      RETURN_SITE_ITERATIONS, &test_observer->n_rets,
      &result);
  g_assert_cmpuint (result, ==, RETURN_SITE_ITERATIONS * per_round);

  for (round = 1; round != 5; round++)
  {
    ctx.n = round;
    gum_stalker_invalidate (fixture->stalker, ctx.target_function);
    n_slow_returns = count_metered_slow_paths (code.metered_run,
        RETURN_SITE_ITERATIONS,
        &test_observer->n_rets, &result);
    g_assert_cmpuint (result, ==, RETURN_SITE_ITERATIONS * (per_round + round));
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

  regs_address = GUINT64_TO_LE (GPOINTER_TO_SIZE (regs));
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
  test_call_through_stub (fixture, TEST_STUB_DARWIN, TEST_CALL_DIRECT);
}

TESTCASE (call_through_plt_into_excluded_range_should_run_natively)
{
  test_call_through_stub (fixture, TEST_STUB_ELF, TEST_CALL_DIRECT);
}

TESTCASE (indirect_call_through_stub_into_excluded_range_should_run_natively)
{
  test_call_through_stub (fixture, TEST_STUB_DARWIN, TEST_CALL_INDIRECT);
}

static void
test_call_through_stub (TestArm64StalkerFixture * fixture,
                        TestStubKind stub_kind,
                        TestCallKind call_kind)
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
  GumMemoryRange func_a_range;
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

  func_a_range.base_address = GUM_ADDRESS (func_a);
  func_a_range.size = 2 * 4;
  gum_stalker_exclude (fixture->stalker, &func_a_range);

  func = GUM_POINTER_TO_FUNCPTR (StalkerTestFunc,
      gum_sign_code_pointer (caller));

  fixture->sink->mask = GUM_EXEC;
  g_assert_cmpint (test_arm64_stalker_fixture_follow_and_invoke (fixture,
      func, 41), ==, 42);
  g_assert_cmpuint (fixture->sink->events->length, ==,
      INVOKER_INSN_COUNT + caller_insn_count);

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

  assert_compilations_match_sharing (threads);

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

  assert_compilations_match_sharing (threads);

  for (i = 0; i != WORKLOAD_THREAD_COUNT; i++)
    workload_thread_clear (&threads[i]);
}

static GumMemoryRange
make_workload_input (const GumMemoryRange * runner_range)
{
  GumMemoryRange input;

  input.base_address = runner_range->base_address;
  input.size = MIN (runner_range->size, WORKLOAD_INPUT_SIZE);

  return input;
}

STALKED_CODE static guint32
compress_and_checksum (const GumMemoryRange * input)
{
  return compress_with_preset (input, 1);
}

STALKED_CODE static guint32
compress_with_preset (const GumMemoryRange * input,
                      guint32 preset)
{
  WorkloadCompressFunc compress;
  guint32 checksum;
  gint ret;

  compress = get_workload_compress_func ();
  ret = compress (GSIZE_TO_POINTER (input->base_address), input->size, preset,
      &checksum);
  g_assert_cmpint (ret, ==, LZMA_STREAM_END);

  return checksum;
}

static WorkloadCompressFunc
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
assert_compilations_match_sharing (WorkloadThread * threads)
{
  if (_gum_stalker_generated_code_is_thread_agnostic ())
    assert_compilations_are_unique (threads);
  else
    assert_each_thread_compiled (threads);
}

static void
assert_compilations_are_unique (WorkloadThread * threads)
{
  GHashTable * compiled;
  guint i;

  compiled = g_hash_table_new (NULL, NULL);

  for (i = 0; i != WORKLOAD_THREAD_COUNT; i++)
  {
    GumMetalArray * events = threads[i].sink->events;
    guint j;

    for (j = 0; j != events->length; j++)
    {
      const GumEvent * ev = gum_metal_array_element_at (events, j);

      if (ev->type == GUM_COMPILE)
        g_assert_true (g_hash_table_add (compiled, ev->compile.start));
    }
  }

  g_assert_cmpuint (g_hash_table_size (compiled), >, 0);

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

static gboolean
skip_if_stores_are_private (void)
{
  if (_gum_stalker_generated_code_is_thread_agnostic ())
    return FALSE;

  g_test_skip ("Code stores are private: no ExecCtx slot readable by "
      "generated code");

  return TRUE;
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

  loop->seen_version = callout->version;
}

static void
count_versioned_callout_release (gpointer data)
{
  VersionedCallout * callout = data;

  callout->state->n_destroyed++;
}

STALKED_CODE static guint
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

STALKED_CODE static guint
cache_workload_leaf (guint x)
{
  return (x * 3) + 1;
}

STALKED_CODE static guint
cache_workload_rejected (guint x)
{
  return x ^ 0x5a5a;
}

STALKED_CODE static guint
cache_workload_uncacheable (guint x)
{
  return x + 7;
}

static GumStalkerTransformer *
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
  gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_W0, ARM64_REG_X19,
      G_STRUCT_OFFSET (SummonSpinner, read_source));
  gum_arm64_writer_put_ldr_reg_address (&cw, ARM64_REG_X1,
      GUM_ADDRESS (&summon_read_buffer));
  gum_arm64_writer_put_ldr_reg_u64 (&cw, ARM64_REG_X2, 1);
  gum_arm64_writer_put_ldr_reg_u64 (&cw, ARM64_REG_X8, __NR_read);
  gum_arm64_writer_put_svc_imm (&cw, 0);
#else
  gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_W0, ARM64_REG_X19,
      G_STRUCT_OFFSET (SummonSpinner, read_source));
  gum_arm64_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (gum_strip_code_pointer (GUM_FUNCPTR_TO_POINTER (read))), 3,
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

static void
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

static void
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

static void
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

STALKED_CODE static void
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
  if (!_gum_stalker_generated_code_is_thread_agnostic ())
  {
    g_test_skip ("No thread cells: departure takes the stack gate, whose "
        "budget departure_without_thread_cells_should_stay_within_budget "
        "pins");
    return;
  }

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
    guarded_stack_probe_run (&probe, GUM_PAGE_RW, FALSE, 0, 0);
    guarded_stack_probe_run (&probe, GUM_PAGE_READ, FALSE, 0, 0);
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

STALKED_CODE static guint64
count_slow_paths (ReturnSiteFunc func,
                  guint n,
                  const volatile guint64 * counter,
                  guint * result)
{
  guint64 n_slow_paths = 0;
  const guint rounds[] = { 0, n };
  guint i;
  guint64 count_before;

  for (i = 0; i != G_N_ELEMENTS (rounds); i++)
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

STALKED_CODE static void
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

static gdouble
measure_cold_workload (const GumMemoryRange * runner_range,
                       GumEventSink * sink)
{
  return measure_cold_workload_with_cache (runner_range, sink, NULL);
}

static gdouble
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

#ifdef GUM_HAVE_STALKER_CACHE

TESTCASE (cached_compile_performance)
{
  gchar * cache_dir;
  GumEventSink * sink;
  gdouble duration_cold, duration_cached;
  guint i;
  gdouble duration;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  fixture->sink->mask = GUM_NOTHING;
  sink = GUM_EVENT_SINK (fixture->sink);

  pretend_workload (fixture->runner_range);

  duration_cold = G_MAXDOUBLE;
  for (i = 0; i != 3; i++)
  {
    duration = measure_cold_workload (fixture->runner_range, sink);
    duration_cold = MIN (duration_cold, duration);
  }

  measure_cold_workload_with_cache (fixture->runner_range, sink, cache_dir);

  duration_cached = G_MAXDOUBLE;
  for (i = 0; i != 3; i++)
  {
    duration = measure_cold_workload_with_cache (fixture->runner_range, sink,
        cache_dir);
    duration_cached = MIN (duration_cached, duration);
  }

  g_print ("<duration_cold=%f duration_cached=%f ratio=%f> ",
      duration_cold, duration_cached, duration_cached / duration_cold);

  remove_cache_dir (cache_dir);
}

#endif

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

static gchar *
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

static gchar *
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

#ifdef GUM_HAVE_STALKER_CACHE

TESTCASE (cache_own_unit_should_match_module_tracker)
{
  OwnUnitMatch match;
  GumModule * module;

  g_assert_true (_gum_stalker_cache_identify_own_unit (&match.own_unit));

  module = gum_process_find_module_by_address (GUM_ADDRESS (gum_stalker_new));
  g_assert_cmphex (match.own_unit.base, ==,
      gum_module_get_range (module)->base_address);
  g_object_unref (module);

  match.tracker = _gum_stalker_cache_module_tracker_new ();
  match.n_matches = 0;
  g_assert_true (_gum_stalker_cache_module_tracker_enumerate_modules (
      match.tracker, check_own_unit_match, &match));
  _gum_stalker_cache_module_tracker_free (match.tracker);

  g_assert_cmpuint (match.n_matches, ==, 1);
}

TESTCASE (cache_support_should_be_reported)
{
  GumStalker * stalker;
  GError * error = NULL;

  if (skip_if_cache_is_unavailable ())
    return;

  stalker = gum_stalker_new ();

  g_assert_true (gum_stalker_check_cache_support (stalker, &error));
  g_assert_no_error (error);

  g_assert_true (gum_stalker_set_cache_dir (stalker, NULL, &error));
  g_assert_no_error (error);
  g_assert_null (gum_stalker_get_cache_dir (stalker));

  g_object_unref (stalker);
}

TESTCASE (cache_dir_should_be_refused_without_exec_ctx_slot_layout)
{
  assert_cache_dir_refused (GUM_STALKER_CACHE_OBSTACLE_EXEC_CTX_SLOT_LAYOUT,
      "unable to discover the thread-local storage layout");
}

TESTCASE (cache_dir_should_be_refused_without_own_unit)
{
  assert_cache_dir_refused (GUM_STALKER_CACHE_OBSTACLE_OWN_UNIT,
      "unable to identify the image containing Gum");
}

TESTCASE (cache_dir_should_be_refused_when_uncreatable)
{
  gchar * cache_dir, * blocker, * path;
  GumStalker * stalker;
  GError * error = NULL;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  blocker = g_build_filename (cache_dir, "blocker", NULL);
  g_assert_true (g_file_set_contents (blocker, "", 0, NULL));
  path = g_build_filename (blocker, "cache", NULL);

  stalker = gum_stalker_new ();

  g_assert_false (gum_stalker_set_cache_dir (stalker, path, &error));
  g_assert_error (error, GUM_ERROR, GUM_ERROR_FAILED);
  g_assert_true (g_str_has_prefix (error->message,
      "Unable to create cache directory"));
  g_assert_null (gum_stalker_get_cache_dir (stalker));
  g_clear_error (&error);

  g_object_unref (stalker);

  g_free (path);
  g_assert_cmpint (g_unlink (blocker), ==, 0);
  g_free (blocker);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_serve_each_copy_of_duplicated_module)
{
  if (skip_if_cache_is_unavailable ())
    return;

  test_cache_of_duplicated_module (CACHE_KEEP_JOURNAL);
}

TESTCASE (cache_should_serve_each_copy_of_duplicated_module_from_image)
{
  if (skip_if_cache_is_unavailable ())
    return;

  test_cache_of_duplicated_module (CACHE_BUILD_IMAGES);
}

TESTCASE (cache_should_serve_blocks_to_later_follow)
{
  gchar * cache_dir;
  GumMemoryRange input;
  guint32 expected_checksum;
  guint n_transforms_first, n_transforms_second;
  GumStalkerTransformer * transformer;
  goffset size_after_first, size_after_second;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  input = make_workload_input (fixture->runner_range);
  expected_checksum = compress_and_checksum (&input);

  n_transforms_first = 0;
  transformer = make_counting_transformer (&n_transforms_first, TRUE);
  g_assert_cmpuint (run_cached_workload (cache_dir, transformer, NULL, &input),
      ==, expected_checksum);
  g_object_unref (transformer);
  size_after_first = measure_cache_records (cache_dir);

  n_transforms_second = 0;
  transformer = make_counting_transformer (&n_transforms_second, TRUE);
  g_assert_cmpuint (run_cached_workload (cache_dir, transformer, NULL, &input),
      ==, expected_checksum);
  g_object_unref (transformer);
  size_after_second = measure_cache_records (cache_dir);

  g_assert_cmpint (size_after_first, >, 0);
  g_assert_cmpuint (n_transforms_first, >, 0);
  g_assert_cmpuint (n_transforms_second, <=, n_transforms_first / 10);
  assert_cache_growth (size_after_first, size_after_second,
      n_transforms_second);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_keep_returns_off_slow_path)
{
  gchar * cache_dir;
  guint expected_result, n_transforms_first, result, n_transforms_second;
  guint64 n_slow_returns_first, n_slow_returns_second;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = return_site_workload (RETURN_SITE_ITERATIONS);

  n_transforms_first = 0;
  n_slow_returns_first = run_cached_return_site_workload (cache_dir,
      CACHE_KEEP_JOURNAL, &n_transforms_first, &result);
  g_assert_cmpuint (result, ==, expected_result);

  n_transforms_second = 0;
  n_slow_returns_second = run_cached_return_site_workload (cache_dir,
      CACHE_KEEP_JOURNAL, &n_transforms_second, &result);
  g_assert_cmpuint (result, ==, expected_result);

  g_assert_cmpuint (n_transforms_first, >, 0);
  g_assert_cmpuint (n_transforms_second, <=, n_transforms_first / 2);
  g_assert_cmpuint (n_slow_returns_first, ==, RETURN_SITE_COUNT);
  g_assert_cmpuint (n_slow_returns_second, ==, RETURN_SITE_COUNT);

  remove_cache_dir (cache_dir);
}

static guint64
run_cached_return_site_workload (const gchar * cache_dir,
                                 gsize journal_threshold,
                                 guint * n_transforms,
                                 guint * result)
{
  guint64 n_slow_returns;
  GumStalkerTransformer * transformer;
  GumTestStalkerObserver * test_observer;
  GumStalkerObserver * observer;
  GumStalker * stalker;

  transformer = make_counting_transformer (n_transforms, TRUE);
  test_observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);
  observer = GUM_STALKER_OBSERVER (test_observer);

  stalker = make_cache_stalker (cache_dir, journal_threshold);
  gum_stalker_set_trust_threshold (stalker, 0);

  gum_stalker_follow_me (stalker, transformer, NULL);
  gum_stalker_set_observer (stalker, observer);
  n_slow_returns = count_slow_paths (return_site_workload,
      RETURN_SITE_ITERATIONS, &test_observer->n_rets, result);
  gum_stalker_set_observer (stalker, NULL);
  gum_stalker_unfollow_me (stalker);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);
  g_object_unref (test_observer);
  g_object_unref (transformer);

  return n_slow_returns;
}

TESTCASE (cache_should_keep_indirect_branches_off_slow_path)
{
  gchar * cache_dir;
  guint expected_result, n_transforms_first, result, n_transforms_second;
  guint64 n_slow_paths_first, n_slow_paths_second;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = indirect_branch_workload (INDIRECT_SITE_ITERATIONS);

  n_transforms_first = 0;
  n_slow_paths_first = run_cached_indirect_branch_workload (cache_dir,
      CACHE_KEEP_JOURNAL, &n_transforms_first, &result);
  g_assert_cmpuint (result, ==, expected_result);

  n_transforms_second = 0;
  n_slow_paths_second = run_cached_indirect_branch_workload (cache_dir,
      CACHE_KEEP_JOURNAL, &n_transforms_second, &result);
  g_assert_cmpuint (result, ==, expected_result);

  g_assert_cmpuint (n_transforms_first, >, 0);
  g_assert_cmpuint (n_transforms_second, <=, n_transforms_first / 2);
  g_assert_cmpuint (n_slow_paths_first, ==, 0);
  g_assert_cmpuint (n_slow_paths_second, ==, 0);

  remove_cache_dir (cache_dir);
}

static guint64
run_cached_indirect_branch_workload (const gchar * cache_dir,
                                     gsize journal_threshold,
                                     guint * n_transforms,
                                     guint * result)
{
  guint64 n_slow_paths[INDIRECT_SITE_SETTLING_ROUNDS];
  GumStalkerTransformer * transformer;
  GumTestStalkerObserver * test_observer;
  GumStalkerObserver * observer;
  GumStalker * stalker;
  guint i;

  transformer = make_counting_transformer (n_transforms, TRUE);
  test_observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);
  observer = GUM_STALKER_OBSERVER (test_observer);

  stalker = make_cache_stalker (cache_dir, journal_threshold);
  gum_stalker_set_trust_threshold (stalker, 0);

  gum_stalker_follow_me (stalker, transformer, NULL);
  gum_stalker_set_observer (stalker, observer);
  for (i = 0; i != INDIRECT_SITE_SETTLING_ROUNDS; i++)
  {
    guint64 n_before = test_observer->n_call_regs + test_observer->n_jmp_regs;

    *result = indirect_branch_workload (INDIRECT_SITE_ITERATIONS);
    n_slow_paths[i] =
        test_observer->n_call_regs + test_observer->n_jmp_regs - n_before;
  }
  gum_stalker_set_observer (stalker, NULL);
  gum_stalker_unfollow_me (stalker);

  g_assert_cmpuint (test_observer->n_call_regs, >, 0);
  g_assert_cmpuint (test_observer->n_jmp_regs, >, 0);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);
  g_object_unref (test_observer);
  g_object_unref (transformer);

  return n_slow_paths[INDIRECT_SITE_SETTLING_ROUNDS - 1];
}

TESTCASE (cache_should_ignore_stale_blocks)
{
  gchar * cache_dir;
  guint expected_result, n_transforms;
  GumStalkerTransformer * transformer;
  GumInterceptor * interceptor;
  GumInvocationListener * listener;
  guint n_leaf_calls = 0;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);
  g_assert_cmpuint (run_cached_cache_workload (cache_dir, transformer, NULL),
      ==, expected_result);

  interceptor = gum_interceptor_obtain ();
  listener = gum_make_call_listener (count_leaf_call, NULL, &n_leaf_calls,
      NULL);
  g_assert_cmpint (gum_interceptor_attach (interceptor, cache_workload_leaf,
      listener, NULL), ==, GUM_ATTACH_OK);

  g_assert_cmpuint (run_cached_cache_workload (cache_dir, transformer, NULL),
      ==, expected_result);
  g_assert_cmpuint (n_leaf_calls, ==, CACHE_WORKLOAD_ITERATIONS);

  gum_interceptor_detach (interceptor, listener);
  g_object_unref (listener);
  g_object_unref (interceptor);

  g_assert_cmpuint (run_cached_cache_workload (cache_dir, transformer, NULL),
      ==, expected_result);
  g_assert_cmpuint (n_leaf_calls, ==, CACHE_WORKLOAD_ITERATIONS);

  g_object_unref (transformer);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_not_change_events)
{
  if (skip_if_cache_is_unavailable ())
    return;

  test_cache_events (GUM_CALL | GUM_RET, run_cached_cache_workload,
      run_cached_cache_workload);
  test_cache_events (GUM_BLOCK, run_cached_cache_workload,
      run_cached_cache_workload);
}

TESTCASE (cache_should_not_serve_blocks_across_event_masks)
{
  gchar * cache_dir;
  guint expected_result;
  GumFakeEventSink * silent_sink, * compiled_sink, * cached_sink;
  guint n_transforms, n_silent_transforms;
  GumStalkerTransformer * transformer;
  guint i;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);

  silent_sink = GUM_FAKE_EVENT_SINK (gum_fake_event_sink_new ());
  silent_sink->mask = GUM_NOTHING;
  compiled_sink = GUM_FAKE_EVENT_SINK (gum_fake_event_sink_new ());
  compiled_sink->mask = GUM_CALL | GUM_RET;
  cached_sink = GUM_FAKE_EVENT_SINK (gum_fake_event_sink_new ());
  cached_sink->mask = GUM_CALL | GUM_RET;

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);
  g_assert_cmpuint (run_cached_cache_workload (cache_dir, transformer,
      GUM_EVENT_SINK (silent_sink)), ==, expected_result);
  n_silent_transforms = n_transforms;
  g_assert_cmpuint (n_silent_transforms, >, 0);

  n_transforms = 0;
  g_assert_cmpuint (run_cached_cache_workload (cache_dir, transformer,
      GUM_EVENT_SINK (compiled_sink)), ==, expected_result);
  g_assert_cmpuint (n_transforms, ==, n_silent_transforms);

  n_transforms = 0;
  g_assert_cmpuint (run_cached_cache_workload (cache_dir, transformer,
      GUM_EVENT_SINK (cached_sink)), ==, expected_result);
  g_assert_cmpuint (n_transforms, ==, 0);

  g_assert_cmpuint (compiled_sink->events->length, >, 0);
  g_assert_cmpuint (cached_sink->events->length, ==,
      compiled_sink->events->length);
  for (i = 0; i != compiled_sink->events->length; i++)
  {
    assert_events_equal (
        gum_metal_array_element_at (cached_sink->events, i),
        gum_metal_array_element_at (compiled_sink->events, i));
  }

  g_object_unref (cached_sink);
  g_object_unref (compiled_sink);
  g_object_unref (silent_sink);
  g_object_unref (transformer);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_serve_custom_transformer)
{
  if (skip_if_cache_is_unavailable ())
    return;

  test_cache_itrace (GUM_STALKER_USER_DATA_EMBEDDED);
}

TESTCASE (cache_should_serve_indirect_user_data_to_later_run)
{
  if (skip_if_cache_is_unavailable ())
    return;

  test_cache_itrace (GUM_STALKER_USER_DATA_INDIRECT);
}

TESTCASE (cache_should_not_serve_blocks_across_user_data_uses)
{
  if (skip_if_cache_is_unavailable ())
    return;

  test_cache_user_data_use_mismatch (GUM_STALKER_USER_DATA_EMBEDDED,
      GUM_STALKER_USER_DATA_INDIRECT);
  test_cache_user_data_use_mismatch (GUM_STALKER_USER_DATA_INDIRECT,
      GUM_STALKER_USER_DATA_EMBEDDED);
}

TESTCASE (cache_should_leave_out_transformer_without_key)
{
  gchar * cache_dir;
  guint expected_result, n_transforms_first, n_transforms_second;
  GumStalkerTransformer * transformer;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);

  n_transforms_first = 0;
  transformer = make_counting_transformer (&n_transforms_first, FALSE);
  g_assert_cmpuint (run_cached_cache_workload (cache_dir, transformer, NULL),
      ==, expected_result);
  g_object_unref (transformer);

  n_transforms_second = 0;
  transformer = make_counting_transformer (&n_transforms_second, FALSE);
  g_assert_cmpuint (run_cached_cache_workload (cache_dir, transformer, NULL),
      ==, expected_result);
  g_object_unref (transformer);

  g_assert_cmpuint (n_transforms_first, >, 0);
  g_assert_cmpuint (n_transforms_second, ==, n_transforms_first);
  g_assert_cmpint (measure_cache_records (cache_dir), ==, 0);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_leave_out_blocks_referencing_heap)
{
  if (skip_if_cache_is_unavailable ())
    return;

  test_cache_heap_reference (HEAP_REFERENCE_DATA);
  test_cache_heap_reference (HEAP_REFERENCE_DESTROY_NOTIFY);
}

TESTCASE (cache_should_leave_out_blocks_embedding_indirect_user_data)
{
  gchar * embedded_cache_dir, * indirect_cache_dir;
  guint n_embedded_first, n_embedded_second;
  guint n_indirect_first, n_indirect_second;

  if (skip_if_cache_is_unavailable ())
    return;

  embedded_cache_dir = make_cache_dir ();
  indirect_cache_dir = make_cache_dir ();

  n_embedded_first = run_user_data_embedding_workload (embedded_cache_dir,
      GUM_STALKER_USER_DATA_EMBEDDED);
  n_embedded_second = run_user_data_embedding_workload (embedded_cache_dir,
      GUM_STALKER_USER_DATA_EMBEDDED);
  n_indirect_first = run_user_data_embedding_workload (indirect_cache_dir,
      GUM_STALKER_USER_DATA_INDIRECT);
  n_indirect_second = run_user_data_embedding_workload (indirect_cache_dir,
      GUM_STALKER_USER_DATA_INDIRECT);

  g_assert_cmpuint (n_embedded_first, >, 0);
  g_assert_cmpuint (n_embedded_second, ==, 0);
  g_assert_cmpuint (n_indirect_first, >, 0);
  g_assert_cmpuint (n_indirect_second, ==, n_indirect_first);

  remove_cache_dir (indirect_cache_dir);
  remove_cache_dir (embedded_cache_dir);
}

TESTCASE (cache_should_serve_other_processes)
{
  gchar * cache_dir, * lzma_cache_dir;
  CacheHelperResult cold, warm;
  goffset size_after_cold, size_after_warm;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  lzma_cache_dir = make_cache_dir ();

  run_cache_helper (cache_dir, lzma_cache_dir, FALSE, &cold);
  size_after_cold = measure_cache_records (cache_dir);
  run_cache_helper (cache_dir, lzma_cache_dir, TRUE, &warm);
  size_after_warm = measure_cache_records (cache_dir);

  g_assert_cmpint (size_after_cold, >, 0);
  g_assert_cmpuint (cold.n_transforms, >, 0);
  g_assert_cmpuint (warm.n_transforms, ==, 0);
  g_assert_cmpuint (cold.n_lzma_transforms, >, 0);
  g_assert_cmpuint (warm.n_lzma_transforms, <=, cold.n_lzma_transforms / 10);
  assert_cache_growth (size_after_cold, size_after_warm,
      warm.n_lzma_transforms);
  g_assert_cmpuint (warm.block_count, ==, cold.block_count);
  g_assert_cmpuint (warm.callout_count, ==, cold.callout_count);

  remove_cache_dir (lzma_cache_dir);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_not_duplicate_blocks_committed_by_other_process)
{
  volatile guint iterations = CACHE_WORKLOAD_ITERATIONS;
  CacheHelperRun helper;
  guint n_transforms, result;
  GumStalkerTransformer * transformer;
  GumStalker * stalker;
  GThread * thread;

  if (skip_if_cache_is_unavailable ())
    return;

  helper.cache_dir = make_cache_dir ();
  helper.lzma_cache_dir = make_cache_dir ();

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);
  stalker = make_cache_stalker (helper.cache_dir, CACHE_KEEP_JOURNAL);

  gum_stalker_follow_me (stalker, transformer, NULL);
  result = cache_workload (iterations);
  thread = g_thread_new ("stalker-test-helper", run_cold_cache_helper,
      &helper);
  g_thread_join (thread);
  gum_stalker_unfollow_me (stalker);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);
  g_object_unref (transformer);

  g_assert_cmpuint (result, ==, cache_workload (CACHE_WORKLOAD_ITERATIONS));
  g_assert_cmpuint (n_transforms, >, 0);
  g_assert_cmpuint (helper.result.n_transforms, >, 0);
  g_assert_cmpuint (count_duplicate_cache_records (helper.cache_dir), ==, 0);

  remove_cache_dir (helper.lzma_cache_dir);
  remove_cache_dir (helper.cache_dir);
}

TESTCASE (cache_should_serve_blocks_from_image)
{
  gchar * cache_dir;
  guint expected_result, n_transforms_first, n_transforms_second;
  GumStalkerTransformer * transformer;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);

  n_transforms_first = 0;
  transformer = make_counting_transformer (&n_transforms_first, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_object_unref (transformer);

  remove_cache_records (cache_dir);

  n_transforms_second = 0;
  transformer = make_counting_transformer (&n_transforms_second, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_object_unref (transformer);

  g_assert_cmpuint (n_transforms_first, >, 0);
  g_assert_cmpuint (n_transforms_second, <=, n_transforms_first / 10);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_not_serve_changed_blocks_from_image)
{
  gchar * cache_dir;
  guint expected_result, n_transforms;
  GumStalkerTransformer * transformer;
  GumInterceptor * interceptor;
  GumInvocationListener * listener;
  guint n_leaf_calls = 0;
  GArray * starts;
  GumTestStalkerObserver * observer;
  guint64 n_static_branches;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_object_unref (transformer);

  remove_cache_records (cache_dir);

  interceptor = gum_interceptor_obtain ();
  listener = gum_make_call_listener (count_leaf_call, NULL, &n_leaf_calls,
      NULL);
  g_assert_cmpint (gum_interceptor_attach (interceptor, cache_workload_leaf,
      listener, NULL), ==, GUM_ATTACH_OK);

  observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);
  observer->backpatch_target =
      gum_strip_code_pointer (GUM_FUNCPTR_TO_POINTER (cache_workload_leaf));

  starts = g_array_new (FALSE, FALSE, sizeof (GumAddress));
  transformer = make_recording_transformer (starts);
  g_assert_cmpuint (run_observed_cache_workload (cache_dir,
      CACHE_BUILD_IMAGES, transformer, GUM_STALKER_OBSERVER (observer),
      &observer->n_static_branches, &n_static_branches), ==, expected_result);
  g_object_unref (transformer);

  gum_interceptor_detach (interceptor, listener);
  g_object_unref (listener);
  g_object_unref (interceptor);

  g_assert_cmpuint (n_leaf_calls, ==, CACHE_WORKLOAD_ITERATIONS);
  g_assert_true (block_starts_contain (starts, cache_workload_leaf));
  g_assert_false (block_starts_contain (starts, cache_workload));
  g_assert_cmpuint (observer->n_backpatches_to_target, ==, 0);

  g_object_unref (observer);

  g_array_free (starts, TRUE);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_ignore_image_with_damaged_header)
{
  gchar * cache_dir;
  guint expected_result, n_transforms_first, n_transforms_second,
      n_transforms_third;
  GumStalkerTransformer * transformer;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);

  n_transforms_first = 0;
  transformer = make_counting_transformer (&n_transforms_first, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_object_unref (transformer);

  damage_cache_images (cache_dir);

  n_transforms_second = 0;
  transformer = make_counting_transformer (&n_transforms_second, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_object_unref (transformer);

  n_transforms_third = 0;
  transformer = make_counting_transformer (&n_transforms_third, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_object_unref (transformer);

  g_assert_cmpuint (n_transforms_first, >, 0);
  g_assert_cmpuint (n_transforms_second, ==, n_transforms_first);
  g_assert_cmpuint (n_transforms_third, <=, n_transforms_first / 10);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_rebuild_image_after_growth)
{
  gchar * cache_dir;
  guint n_transforms;
  GumMemoryRange input;
  GumStalkerTransformer * transformer;
  GHashTable * before_growth, * after_growth, * after_rerun;
  gchar * path, * key;
  guint64 real_offset;
  gpointer generation;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  input = make_workload_input (fixture->runner_range);

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);

  g_assert_cmpuint (run_workload_in_spans (cache_dir, CACHE_IMAGE_SPAN_SIZE,
      CACHE_BASE_PRESET, transformer, NULL, &input), ==,
      compress_with_preset (&input, CACHE_BASE_PRESET));
  before_growth = snapshot_cache_image_generations (cache_dir);

  g_assert_cmpuint (run_workload_in_spans (cache_dir, CACHE_IMAGE_SPAN_SIZE,
      CACHE_DELTA_PRESET, transformer, NULL, &input), ==,
      compress_with_preset (&input, CACHE_DELTA_PRESET));
  after_growth = snapshot_cache_image_generations (cache_dir);

  g_assert_cmpuint (run_workload_in_spans (cache_dir, CACHE_IMAGE_SPAN_SIZE,
      CACHE_DELTA_PRESET, transformer, NULL, &input), ==,
      compress_with_preset (&input, CACHE_DELTA_PRESET));
  after_rerun = snapshot_cache_image_generations (cache_dir);

  g_object_unref (transformer);

  path = find_cache_image_with_code (cache_dir,
      GUM_FUNCPTR_TO_POINTER (get_workload_compress_func ()), &real_offset);
  key = make_cache_file_key (strrchr (path, G_DIR_SEPARATOR) + 1);
  generation = g_hash_table_lookup (after_growth, key);
  g_assert_nonnull (generation);
  g_assert_true (g_hash_table_lookup (before_growth, key) != generation);
  g_assert_true (g_hash_table_lookup (after_rerun, key) == generation);
  g_free (key);
  g_free (path);

  g_hash_table_unref (after_rerun);
  g_hash_table_unref (after_growth);
  g_hash_table_unref (before_growth);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_look_up_image_blocks_in_creation_order)
{
  gchar * cache_dir, * path;
  guint expected_result, n_transforms;
  GumStalkerTransformer * transformer;
  guint64 real_offset;
  CacheImageView view;
  guint i;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);

  path = find_cache_image_with_code (cache_dir, cache_workload, &real_offset);
  cache_image_view_open (&view, path);
  g_assert_cmpuint (view.n_lookup_entries, ==, view.n_blocks);
  g_assert_false (cache_image_view_blocks_are_sorted (&view));
  for (i = 0; i != view.n_lookup_entries; i++)
  {
    const CacheImageLookupEntry * entry = &view.lookup[i];

    if (i != 0)
      g_assert_cmphex (entry->real_offset, >, view.lookup[i - 1].real_offset);
    g_assert_cmpuint (entry->block, <, view.n_blocks);
    g_assert_cmphex (view.blocks[entry->block].real_offset, ==,
        entry->real_offset);
  }
  cache_image_view_close (&view);
  g_free (path);

  remove_cache_records (cache_dir);

  n_transforms = 0;
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_assert_cmpuint (n_transforms, ==, 0);

  g_object_unref (transformer);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_not_serve_dead_image_blocks)
{
  gchar * cache_dir, * path;
  guint expected_result, n_transforms;
  GumStalkerTransformer * transformer;
  guint64 real_offset;
  CacheImageView view;
  guint index;
  GArray * starts;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_object_unref (transformer);

  remove_cache_records (cache_dir);

  path = find_cache_image_with_code (cache_dir, cache_workload_leaf,
      &real_offset);
  cache_image_view_open (&view, path);
  g_assert_true (cache_image_view_find_block (&view, real_offset, &index));
  cache_image_view_close (&view);
  mark_cache_image_block_dead (path, index);
  g_free (path);

  starts = g_array_new (FALSE, FALSE, sizeof (GumAddress));
  transformer = make_recording_transformer (starts);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_object_unref (transformer);

  g_assert_true (block_starts_contain (starts, cache_workload_leaf));
  g_assert_false (block_starts_contain (starts, cache_workload));

  g_array_free (starts, TRUE);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_derive_image_id_from_blocks)
{
  static InvalidationTestState state;
  gchar * cache_dir;
  guint expected_result;
  GumStalkerTransformer * transformer;
  GHashTable * first;
  gchar * path;
  guint64 real_offset;
  CacheImageView view;
  const CacheManifestEntry * entry;
  guint64 first_checksum;
  GHashTable * regrown;
  guint n_changed;
  GHashTableIter iter;
  gpointer name;
  CacheImageSnapshot * snapshot;
  GHashTable * changed;
  guint64 changed_checksum;
  guint n_identical;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);
  transformer = make_marking_transformer (&state);

  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  first = snapshot_cache_images (cache_dir);
  path = find_cache_image_with_code (cache_dir, cache_workload_leaf,
      &real_offset);
  cache_image_view_open (&view, path);
  entry = cache_image_view_find_manifest_entry (&view, real_offset);
  g_assert_nonnull (entry);
  first_checksum = entry->checksum;
  cache_image_view_close (&view);
  g_free (path);

  append_empty_cache_index (cache_dir);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  regrown = snapshot_cache_images (cache_dir);

  g_hash_table_iter_init (&iter, first);
  while (g_hash_table_iter_next (&iter, &name, (gpointer *) &snapshot))
  {
    CacheImageSnapshot * other = g_hash_table_lookup (regrown, name);

    g_assert_nonnull (other);
    g_assert_cmpstr (other->id, ==, snapshot->id);
    g_assert_true (g_bytes_equal (other->content, snapshot->content));
  }

  clear_cache_dir (cache_dir);
  state.mark_leaf = TRUE;
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  changed = snapshot_cache_images (cache_dir);
  path = find_cache_image_with_code (cache_dir, cache_workload_leaf,
      &real_offset);
  cache_image_view_open (&view, path);
  entry = cache_image_view_find_manifest_entry (&view, real_offset);
  g_assert_nonnull (entry);
  changed_checksum = entry->checksum;
  cache_image_view_close (&view);
  g_free (path);

  g_object_unref (transformer);

  g_assert_cmphex (changed_checksum, !=, first_checksum);
  compare_cache_image_snapshots (first, changed, &n_identical, &n_changed);
  g_assert_cmpuint (n_changed, >, 0);
  g_assert_cmpuint (state.n_marked_runs, ==, CACHE_WORKLOAD_ITERATIONS);

  g_hash_table_unref (changed);
  g_hash_table_unref (regrown);
  g_hash_table_unref (first);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_keep_unresolved_image_links)
{
  gchar * cache_dir, * path;
  CacheTestState first, second;
  guint64 source_offset, target_offset;
  CacheImageView view;
  guint source, index, n_pending, i;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();

  cache_test_state_init (&first);
  run_itrace_workload_keeping_images (cache_dir,
      GUM_STALKER_USER_DATA_INDIRECT, &first);
  assert_itrace_cold_run (&first);

  path = find_cache_image_with_code (cache_dir, cache_workload,
      &source_offset);
  g_free (find_cache_image_with_code (cache_dir, cache_workload_leaf,
      &target_offset));
  target_offset +=
      GUM_ADDRESS (gum_strip_code_pointer (cache_workload_uncacheable)) -
      GUM_ADDRESS (gum_strip_code_pointer (cache_workload_leaf));

  cache_image_view_open (&view, path);
  g_assert_true (cache_image_view_find_block (&view, source_offset, &source));
  g_assert_false (cache_image_view_find_block (&view, target_offset, &index));
  n_pending = 0;
  for (i = 0; i != view.n_late_links; i++)
  {
    const CacheImageLateLink * link = &view.late_links[i];

    g_assert_cmpuint (link->source, <, view.n_blocks);
    g_assert_false (cache_image_view_find_block (&view, link->target_offset,
        &index));
    if (link->target_offset == target_offset)
      n_pending++;
  }
  g_assert_cmpuint (n_pending, >, 0);
  cache_image_view_close (&view);
  g_free (path);

  cache_test_state_init (&second);
  remove_cache_records (cache_dir);
  run_itrace_workload_keeping_images (cache_dir,
      GUM_STALKER_USER_DATA_INDIRECT, &second);
  g_assert_cmpuint (second.result, ==, first.result);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_take_late_links_through_data_cells)
{
  gchar * cache_dir, * path;
  guint64 source_offset, target_offset;
  CacheImageView view;
  guint i, n_late;
  LateLinkRun cold = { 0, }, warm = { 0, };

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();

  run_late_link_workload (cache_dir, &cold);
  remove_cache_records (cache_dir);

  path = find_cache_image_with_code (cache_dir, cache_workload,
      &source_offset);
  target_offset = source_offset +
      GUM_ADDRESS (gum_strip_code_pointer (cache_workload_uncacheable)) -
      GUM_ADDRESS (gum_strip_code_pointer (cache_workload));
  cache_image_view_open (&view, path);
  n_late = 0;
  for (i = 0; i != view.n_late_links; i++)
  {
    const CacheImageLateLink * link = &view.late_links[i];

    if (link->target_offset == target_offset)
    {
      g_assert_cmpuint (link->target, ==, G_MAXUINT32);
      g_assert_cmpuint (
          *((const guint64 *) (view.code + link->cell)), ==, 0);
      n_late++;
    }
  }
  g_assert_cmpuint (n_late, >, 0);
  cache_image_view_close (&view);
  g_free (path);

  run_late_link_workload (cache_dir, &warm);

  g_assert_cmpuint (warm.result, ==, cold.result);
  g_assert_cmpuint (warm.n_uncacheable_transforms, >, 0);
  g_assert_cmpuint (warm.n_transforms, ==, warm.n_uncacheable_transforms);
  g_assert_cmpuint (warm.n_second_pass_transforms, ==, 0);
  g_assert_cmpuint (warm.n_second_pass_static_branches, ==, 0);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_leave_image_code_pages_unmodified)
{
  gchar * cache_dir, * path;
  guint64 real_offset;
  CacheImageView view;
  LateLinkRun cold = { 0, }, warm = { 0, };

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();

  run_late_link_workload (cache_dir, &cold);
  remove_cache_records (cache_dir);

  path = find_cache_image_with_code (cache_dir, cache_workload, &real_offset);
  cache_image_view_open (&view, path);

  warm.view = &view;
  run_late_link_workload (cache_dir, &warm);

  g_assert_cmpuint (warm.result, ==, cold.result);
  g_assert_cmpuint (warm.n_uncacheable_transforms, >, 0);
  g_assert_cmpuint (warm.n_transforms, ==, warm.n_uncacheable_transforms);
  g_assert_cmpuint (warm.n_spans, ==, view.n_spans);
  g_assert_cmpuint (warm.n_mapped_spans, ==,
      cache_spans_should_map (cache_dir) ? warm.n_spans : 0);
  g_assert_cmpuint (warm.n_code_pages, >, 0);
  g_assert_cmpuint (warm.n_differing_words, ==, 0);
  g_assert_cmpuint (warm.n_private_code_pages, ==, 0);

  cache_image_view_close (&view);
  g_free (path);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_only_patch_invalidated_image_blocks)
{
  gchar * cache_dir, * path;
  guint64 real_offset;
  CacheImageView view;
  LateLinkRun cold = { 0, }, warm = { 0, };

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();

  run_late_link_workload (cache_dir, &cold);
  remove_cache_records (cache_dir);

  path = find_cache_image_with_code (cache_dir, cache_workload, &real_offset);
  cache_image_view_open (&view, path);

  warm.view = &view;
  warm.invalidate_leaf = TRUE;
  run_late_link_workload (cache_dir, &warm);

  g_assert_cmpuint (warm.result, ==, cold.result);
  g_assert_cmpuint (warm.n_mapped_spans, ==,
      cache_spans_should_map (cache_dir) ? warm.n_spans : 0);
  g_assert_cmpuint (warm.n_code_pages, >, 0);
  g_assert_cmpuint (warm.n_differing_words, ==, 1);
  g_assert_cmpuint (warm.n_private_code_pages, ==,
      (warm.n_mapped_spans != 0) ? 1 : 0);

  cache_image_view_close (&view);
  g_free (path);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_patch_image_page_while_it_executes)
{
  gchar * cache_dir, * path;
  guint64 real_offset;
  CacheImageView view;
  LateLinkRun cold = { 0, }, warm = { 0, };

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();

  run_late_link_workload (cache_dir, &cold);
  remove_cache_records (cache_dir);

  path = find_cache_image_with_code (cache_dir, cache_workload, &real_offset);
  cache_image_view_open (&view, path);
  g_assert_cmpuint (
      find_cache_image_page (&view, cache_workload, cold.unit_base), ==,
      find_cache_image_page (&view, cache_workload_leaf, cold.unit_base));

  warm.view = &view;
  warm.hammer_leaf = TRUE;
  run_late_link_workload (cache_dir, &warm);

  g_assert_cmpuint (warm.result, ==, cold.result);
  g_assert_cmpuint (warm.n_hammer_invalidations, >=,
      CACHE_DOOR_STRESS_INVALIDATIONS);
  g_assert_cmpuint (warm.n_hammer_gate_visits, >, 0);
  g_assert_cmpuint (warm.n_mapped_spans, ==,
      cache_spans_should_map (cache_dir) ? warm.n_spans : 0);
  g_assert_cmpuint (warm.n_differing_words, ==, 1);
  g_assert_cmpuint (warm.n_private_code_pages, ==,
      (warm.n_mapped_spans != 0) ? 1 : 0);

  cache_image_view_close (&view);
  g_free (path);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_keep_image_data_in_data_runs)
{
  gchar * cache_dir, * path;
  GumMemoryRange input;
  guint n_transforms, i, j;
  GumStalkerTransformer * transformer;
  guint64 real_offset;
  CacheImageView view;
  const guint32 * slots;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  input = make_workload_input (fixture->runner_range);

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);
  g_assert_cmpuint (run_workload_in_spans (cache_dir, CACHE_IMAGE_SPAN_SIZE,
      CACHE_BASE_PRESET, transformer, NULL, &input), ==,
      compress_with_preset (&input, CACHE_BASE_PRESET));
  g_object_unref (transformer);

  path = find_cache_image_with_code (cache_dir,
      GUM_FUNCPTR_TO_POINTER (get_workload_compress_func ()), &real_offset);
  cache_image_view_open (&view, path);
  g_assert_cmpuint (view.header->page_size, ==, 16384);
  g_assert_cmpuint (view.n_spans, >, 1);
  g_assert_cmpuint (view.n_link_stubs, >, 0);
  g_assert_cmpuint (view.n_slots, >, 0);

  for (i = 0; i != view.n_spans; i++)
  {
    const CacheImageSpan * span = &view.spans[i];

    g_assert_cmpuint (span->n_data_runs, >, 0);
    for (j = 0; j != span->n_data_runs; j++)
    {
      const CacheImageDataRun * run =
          &view.data_runs[span->first_data_run + j];

      g_assert_cmpuint (run->offset, >=, span->code_offset);
      g_assert_cmpuint (run->offset + run->size, <=,
          span->code_offset + span->code_size);
    }

    g_assert_true (cache_image_view_span_has_data_at (&view, i,
        span->code_offset + view.header->invalidator_literal,
        sizeof (guint64)));
  }

  slots = view.slots;
  for (i = 0; i != view.n_slot_groups; i++)
  {
    const CacheImageSlotGroup * group = &view.slot_groups[i];

    for (j = 0; j != group->n_slots; j++)
    {
      g_assert_true (cache_image_view_span_has_data_at (&view, group->span,
          slots[j], sizeof (guint64)));
    }

    slots += group->n_slots;
  }

  for (i = 0; i != view.n_link_stubs; i++)
  {
    guint32 literal = cache_image_view_find_stub_literal (&view,
        view.link_stubs[i].offset);

    g_assert_true (cache_image_view_has_data_at (&view, literal,
        sizeof (guint64)));
  }

  for (i = 0; i != view.n_late_links; i++)
  {
    g_assert_true (cache_image_view_has_data_at (&view,
        view.late_links[i].cell, sizeof (guint64)));
  }

  cache_image_view_close (&view);
  g_free (path);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_map_image_spans_when_system_allows)
{
  gchar * cache_dir;
  gboolean should_map;
  LateLinkRun cold = { 0, }, warm = { 0, }, copied = { 0, };

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  should_map = cache_spans_should_map (cache_dir);

  run_late_link_workload (cache_dir, &cold);
  remove_cache_records (cache_dir);
  run_late_link_workload (cache_dir, &warm);
  cache_load_mode = GUM_STALKER_CACHE_LOAD_COPY;
  run_late_link_workload (cache_dir, &copied);
  cache_load_mode = GUM_STALKER_CACHE_LOAD_AUTOMATIC;

  g_assert_cmpuint (warm.result, ==, cold.result);
  g_assert_cmpuint (warm.n_spans, >, 0);
  g_assert_cmpuint (warm.n_mapped_spans, ==, should_map ? warm.n_spans : 0);
  g_assert_cmpuint (copied.result, ==, cold.result);
  g_assert_cmpuint (copied.n_spans, ==, warm.n_spans);
  g_assert_cmpuint (copied.n_mapped_spans, ==, 0);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_copy_image_spans_for_store_that_must_not_link)
{
  gchar * cache_dir;
  LateLinkRun cold = { 0, }, warm = { 0, };

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();

  cold.compile_events = TRUE;
  run_late_link_workload (cache_dir, &cold);
  remove_cache_records (cache_dir);
  warm.compile_events = TRUE;
  run_late_link_workload (cache_dir, &warm);

  g_assert_cmpuint (warm.result, ==, cold.result);
  g_assert_cmpuint (warm.n_spans, >, 0);
  g_assert_cmpuint (warm.n_mapped_spans, ==, 0);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_map_image_spans_into_each_store)
{
  gchar * cache_dir;
  gboolean should_map;
  LateLinkRun cold = { 0, }, outer = { 0, }, inner = { 0, };

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  should_map = cache_spans_should_map (cache_dir);

  run_late_link_workload (cache_dir, &cold);
  remove_cache_records (cache_dir);
  outer.midway = run_peer_late_link_workload;
  outer.peer = &inner;
  run_late_link_workload (cache_dir, &outer);

  g_assert_cmpuint (outer.result, ==, cold.result);
  g_assert_cmpuint (inner.result, ==, cold.result);
  g_assert_cmpuint (outer.n_spans, >, 0);
  g_assert_cmpuint (inner.n_spans, ==, outer.n_spans);
  g_assert_cmpuint (outer.n_mapped_spans, ==, should_map ? outer.n_spans : 0);
  g_assert_cmpuint (inner.n_mapped_spans, ==, outer.n_mapped_spans);
  g_assert_true (inner.first_code != outer.first_code);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_map_image_spans_in_other_process_meanwhile)
{
  gchar * cache_dir;
  gboolean should_map;
  LateLinkRun cold = { 0, }, outer = { 0, }, helper = { 0, };

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  should_map = cache_spans_should_map (cache_dir);

  run_late_link_workload (cache_dir, &cold);
  remove_cache_records (cache_dir);
  outer.midway = run_peer_map_helper;
  outer.peer = &helper;
  run_late_link_workload (cache_dir, &outer);

  g_assert_cmpuint (outer.result, ==, cold.result);
  g_assert_cmpuint (helper.result, ==, cold.result);
  g_assert_cmpuint (outer.n_spans, >, 0);
  g_assert_cmpuint (helper.n_spans, ==, outer.n_spans);
  g_assert_cmpuint (outer.n_mapped_spans, ==, should_map ? outer.n_spans : 0);
  g_assert_cmpuint (helper.n_mapped_spans, ==, outer.n_mapped_spans);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_keep_running_mapped_image_after_replacement)
{
  gchar * cache_dir, * prefix;
  gboolean should_map;
  guint64 generation;
  LateLinkRun cold = { 0, }, outer = { 0, }, replacer = { 0, };

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  should_map = cache_spans_should_map (cache_dir);

  run_late_link_workload (cache_dir, &cold);
  remove_cache_records (cache_dir);
  prefix = find_cache_prefix (cache_dir,
      GUM_FUNCPTR_TO_POINTER (cache_workload));
  generation = read_cache_generation (prefix);

  outer.invalidate_leaf = TRUE;
  replacer.cache_everything = TRUE;
  outer.midway = replace_cache_generation;
  outer.peer = &replacer;
  outer.prefix = prefix;
  run_late_link_workload (cache_dir, &outer);

  g_assert_cmpuint (outer.generation_after_midway, ==, generation + 1);
  g_assert_cmpuint (replacer.result, ==, cold.result);
  g_assert_cmpuint (outer.result, ==, cold.result);
  g_assert_cmpuint (outer.n_spans, >, 0);
  g_assert_cmpuint (outer.n_mapped_spans, ==, should_map ? outer.n_spans : 0);

  g_free (prefix);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_reach_far_invalidated_replacement)
{
  gchar * cache_dir;
  FarExclusiveRun run = { 0, };

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();

  g_assert_cmpuint (build_far_exclusive_image (cache_dir, FALSE), ==,
      EXCLUSIVE_WORKLOAD_ITERATIONS);

  run.invalidate = TRUE;
  run_far_exclusive_workload (cache_dir, &run);
  assert_far_exclusive_run (&run, cache_dir);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_reach_far_withheld_replacement)
{
  gchar * cache_dir;
  FarExclusiveRun run = { 0, };

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();

  g_assert_cmpuint (build_far_exclusive_image (cache_dir, TRUE), ==, 0);

  run_far_exclusive_workload (cache_dir, &run);
  assert_far_exclusive_run (&run, cache_dir);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_reach_far_dead_block_diversion)
{
  volatile guint iterations = CACHE_WORKLOAD_ITERATIONS;
  gchar * cache_dir;
  guint expected_result;
  InvalidationTestState state = { 0, };
  GumStalkerTransformer * transformer;
  GumStalker * stalker;
  guint results[2];

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);

  build_image_with_diverted_leaf (cache_dir, &state);
  remove_cache_records (cache_dir);

  transformer = make_marking_transformer (&state);
  stalker = make_far_stalker (cache_dir);
  gum_stalker_follow_me (stalker, transformer, NULL);
  results[0] = cache_workload (iterations);
  results[1] = cache_workload (iterations);
  gum_stalker_unfollow_me (stalker);
  g_assert_cmpuint (_gum_stalker_get_entry_gate_visits (stalker), ==, 0);
  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);
  g_object_unref (transformer);

  g_assert_cmpuint (results[0], ==, expected_result);
  g_assert_cmpuint (results[1], ==, expected_result);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_split_image_into_spans)
{
  gchar * cache_dir, * single_span_cache_dir;
  GumMemoryRange input;
  guint32 expected_checksum;
  guint n_transforms;
  GumStalkerTransformer * transformer;
  gchar * path;
  guint64 real_offset;
  CacheImageView view;
  guint i, j, n_span_blocks;
  GumModule * workload;
  GumTestStalkerObserver * observer;
  GArray * starts;
  guint n_spanned_backpatches;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  single_span_cache_dir = make_cache_dir ();
  input = make_workload_input (fixture->runner_range);
  expected_checksum = compress_and_checksum (&input);

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);
  g_assert_cmpuint (run_workload_in_spans (cache_dir, CACHE_IMAGE_SPAN_SIZE,
      CACHE_BASE_PRESET, transformer, NULL, &input), ==, expected_checksum);
  g_assert_cmpuint (run_workload_in_spans (single_span_cache_dir,
      TINY_CODE_RANGE_SIZE, CACHE_BASE_PRESET, transformer, NULL, &input), ==,
      expected_checksum);
  g_object_unref (transformer);
  g_assert_cmpuint (n_transforms, >, 0);

  path = find_cache_image_with_code (cache_dir,
      GUM_FUNCPTR_TO_POINTER (get_workload_compress_func ()), &real_offset);
  cache_image_view_open (&view, path);
  g_assert_cmpuint (view.n_spans, >, 1);
  g_assert_cmpuint (view.n_data_groups, >, 1);
  for (i = 0; i != view.n_spans; i++)
  {
    const CacheImageSpan * span = &view.spans[i];

    g_assert_cmpuint (span->code_size, <=, CACHE_IMAGE_SPAN_SIZE);

    n_span_blocks = 0;
    for (j = 0; j != view.n_blocks; j++)
    {
      guint32 offset = view.blocks[j].code_offset;

      if (offset >= span->code_offset &&
          offset < span->code_offset + span->code_size)
      {
        n_span_blocks++;
      }
    }
    g_assert_cmpuint (n_span_blocks, >, 0);
  }
  g_assert_cmpuint (view.n_link_stubs, >, 0);
  cache_image_view_close (&view);
  g_free (path);

  remove_cache_records (cache_dir);
  remove_cache_records (single_span_cache_dir);

  workload = gum_process_find_module_by_address (GUM_ADDRESS (
      gum_strip_code_pointer (
        GUM_FUNCPTR_TO_POINTER (get_workload_compress_func ()))));
  observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);
  observer->backpatch_range = gum_module_get_range (workload);

  starts = g_array_new (FALSE, FALSE, sizeof (GumAddress));
  transformer = make_recording_transformer (starts);
  g_assert_cmpuint (run_workload_in_spans (cache_dir, CACHE_IMAGE_SPAN_SIZE,
      CACHE_BASE_PRESET, transformer, GUM_STALKER_OBSERVER (observer), &input),
      ==, expected_checksum);
  n_spanned_backpatches = observer->n_backpatches_within_range;

  observer->n_backpatches_within_range = 0;
  g_assert_cmpuint (run_workload_in_spans (single_span_cache_dir,
      TINY_CODE_RANGE_SIZE, CACHE_BASE_PRESET, transformer,
      GUM_STALKER_OBSERVER (observer), &input), ==, expected_checksum);
  g_object_unref (transformer);

  for (i = 0; i != starts->len; i++)
  {
    GumAddress start = g_array_index (starts, GumAddress, i);

    g_assert_false (GUM_MEMORY_RANGE_INCLUDES (observer->backpatch_range,
        start));
  }
  g_assert_cmpuint (n_spanned_backpatches, ==,
      observer->n_backpatches_within_range);

  g_object_unref (observer);
  g_object_unref (workload);
  g_array_free (starts, TRUE);
  remove_cache_dir (single_span_cache_dir);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_extend_image_in_steps)
{
  gchar * cache_dir, * base_path, * path;
  GumMemoryRange input;
  guint64 real_offset;
  CacheImageView base, image;
  GumModule * workload;
  GumTestStalkerObserver * observer;
  GArray * starts;
  GumStalkerTransformer * transformer;
  guint i;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  input = make_workload_input (fixture->runner_range);

  base_path = build_image_in_two_steps (cache_dir, CACHE_IMAGE_SPAN_SIZE,
      &input);
  path = find_cache_image_with_code (cache_dir,
      GUM_FUNCPTR_TO_POINTER (get_workload_compress_func ()), &real_offset);

  cache_image_view_open (&base, base_path);
  cache_image_view_open (&image, path);
  assert_image_extends_base (&image, &base);
  g_assert_cmpuint (image.n_spans, >, base.n_spans);
  cache_image_view_close (&image);
  cache_image_view_close (&base);
  assert_cache_images_are_wrapped (cache_dir);

  workload = gum_process_find_module_by_address (GUM_ADDRESS (
      gum_strip_code_pointer (
        GUM_FUNCPTR_TO_POINTER (get_workload_compress_func ()))));
  observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);
  observer->backpatch_range = gum_module_get_range (workload);

  starts = g_array_new (FALSE, FALSE, sizeof (GumAddress));
  transformer = make_recording_transformer (starts);
  run_workload_presets_in_spans (cache_dir, CACHE_IMAGE_SPAN_SIZE,
      transformer, GUM_STALKER_OBSERVER (observer), &input);
  g_object_unref (transformer);

  for (i = 0; i != starts->len; i++)
  {
    GumAddress start = g_array_index (starts, GumAddress, i);

    g_assert_false (GUM_MEMORY_RANGE_INCLUDES (observer->backpatch_range,
        start));
  }

  g_array_free (starts, TRUE);
  g_object_unref (observer);
  g_object_unref (workload);
  g_free (path);
  g_free (base_path);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_replace_changed_image_blocks)
{
  gchar * cache_dir, * path, * prefix, * head_path, * journal_path;
  volatile guint iterations = CACHE_WORKLOAD_ITERATIONS;
  guint expected_result, i;
  InvalidationTestState state = { 0, };
  GumStalkerTransformer * transformer;
  guint64 real_offset;
  CacheImageView view;
  guint old_index, n_old_blocks;
  guint64 old_checksum;
  CacheHeadSlot published;
  GStatBuf st;
  GumStalker * stalker;
  gchar * new_path;
  guint new_index, n_transforms_before;
  const CacheManifestEntry * entry;
  gboolean old_version_is_dead;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);
  transformer = make_marking_transformer (&state);

  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);

  path = find_cache_image_with_code (cache_dir, cache_workload_leaf,
      &real_offset);
  cache_image_view_open (&view, path);
  g_assert_true (cache_image_view_find_block (&view, real_offset, &old_index));
  old_checksum =
      cache_image_view_find_manifest_entry (&view, real_offset)->checksum;
  n_old_blocks = view.n_blocks;
  cache_image_view_close (&view);

  prefix = get_cache_file_prefix (path);
  head_path = g_strconcat (prefix, CACHE_HEAD_SUFFIX, NULL);
  read_cache_head (head_path, &published);
  journal_path = make_cache_file_path (prefix, 0, CACHE_RECORDS_SUFFIX);
  g_assert_false (g_file_test (journal_path, G_FILE_TEST_EXISTS));
  g_free (journal_path);
  set_cache_head (head_path, 0, NULL);

  journal_path = make_cache_file_path (prefix, published.generation,
      CACHE_RECORDS_SUFFIX);
  g_assert_cmpint (g_stat (path, &st), ==, 0);
  pad_cache_journal (journal_path, st.st_size);
  g_free (journal_path);

  state.mark_leaf = TRUE;
  stalker = gum_stalker_new ();
  test_util_exclude_runner_code (stalker);
  _gum_stalker_set_cache_load_mode (stalker, cache_load_mode);
  g_assert_true (gum_stalker_set_cache_dir (stalker, cache_dir, NULL));
  gum_stalker_follow_me (stalker, transformer, NULL);
  g_assert_cmpuint (cache_workload (iterations), ==, expected_result);
  gum_stalker_unfollow_me (stalker);
  set_cache_head (head_path, published.generation, published.image_id);
  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);

  new_path = find_cache_image_with_code (cache_dir, cache_workload_leaf,
      &real_offset);
  g_assert_cmpstr (new_path, !=, path);
  cache_image_view_open (&view, new_path);
  g_assert_cmpuint (view.n_blocks, >, n_old_blocks);
  g_assert_true (
      (view.blocks[old_index].flags & CACHE_IMAGE_BLOCK_DEAD) != 0);
  g_assert_cmpuint (cache_image_view_count_dead_blocks (&view), ==, 1);
  g_assert_cmpuint (cache_image_view_count_links_to (&view, old_index), >, 0);
  g_assert_true (cache_image_view_find_block (&view, real_offset, &new_index));
  g_assert_cmpuint (new_index, >=, n_old_blocks);
  g_assert_true ((view.blocks[new_index].flags & CACHE_IMAGE_BLOCK_DEAD) == 0);
  entry = cache_image_view_find_manifest_entry (&view, real_offset);
  g_assert_cmphex (entry->checksum, !=, old_checksum);
  old_version_is_dead = FALSE;
  for (i = 0; i != view.n_manifest_entries; i++)
  {
    if (view.manifest[i].key == real_offset &&
        view.manifest[i].checksum == old_checksum)
    {
      old_version_is_dead = TRUE;
    }
  }
  g_assert_true (old_version_is_dead);
  cache_image_view_close (&view);

  state.n_marked_runs = 0;
  n_transforms_before = state.n_transforms;
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_object_unref (transformer);

  g_assert_cmpuint (state.n_marked_runs, ==, CACHE_WORKLOAD_ITERATIONS);
  g_assert_cmpuint (state.n_transforms, ==, n_transforms_before);

  g_free (new_path);
  g_free (head_path);
  g_free (prefix);
  g_free (path);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_link_blocks_across_image_steps)
{
  gchar * stepped_dir, * whole_dir, * base_path, * stepped_path, * whole_path;
  GumMemoryRange input;
  guint64 real_offset;
  gchar * base_id, * stepped_id, * whole_id;
  CacheImageView base, stepped_view, whole_view;
  GumModule * workload;
  GumTestStalkerObserver * observer;
  guint n_transforms;
  GumStalkerTransformer * transformer;
  guint n_stepped_backpatches, n_whole_backpatches;

  if (skip_if_cache_is_unavailable ())
    return;

  stepped_dir = make_cache_dir ();
  whole_dir = make_cache_dir ();
  input = make_workload_input (fixture->runner_range);

  base_path = build_image_in_two_steps (stepped_dir, TINY_CODE_RANGE_SIZE,
      &input);
  build_image_in_one_step (whole_dir, TINY_CODE_RANGE_SIZE, &input);

  stepped_path = find_cache_image_with_code (stepped_dir,
      GUM_FUNCPTR_TO_POINTER (get_workload_compress_func ()), &real_offset);
  whole_path = find_cache_image_with_code (whole_dir,
      GUM_FUNCPTR_TO_POINTER (get_workload_compress_func ()), &real_offset);

  base_id = read_cache_image_id (base_path);
  stepped_id = read_cache_image_id (stepped_path);
  whole_id = read_cache_image_id (whole_path);
  g_assert_cmpstr (stepped_id, !=, base_id);
  g_assert_cmpstr (stepped_id, ==, whole_id);

  cache_image_view_open (&base, base_path);
  cache_image_view_open (&stepped_view, stepped_path);
  cache_image_view_open (&whole_view, whole_path);
  assert_image_extends_base (&stepped_view, &base);
  g_assert_cmpuint (stepped_view.n_spans, ==, 1);
  g_assert_cmpuint (whole_view.n_spans, ==, 1);
  g_assert_cmpuint (stepped_view.n_blocks, ==, whole_view.n_blocks);
  g_assert_cmpuint (stepped_view.n_late_links, >=,
      whole_view.n_late_links);
  g_assert_cmpuint (
      cache_image_view_count_unresolved_late_links (&stepped_view), ==,
      cache_image_view_count_unresolved_late_links (&whole_view));
  cache_image_view_close (&whole_view);
  cache_image_view_close (&stepped_view);
  cache_image_view_close (&base);

  remove_cache_records (stepped_dir);
  remove_cache_records (whole_dir);

  workload = gum_process_find_module_by_address (GUM_ADDRESS (
      gum_strip_code_pointer (
        GUM_FUNCPTR_TO_POINTER (get_workload_compress_func ()))));
  observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);
  observer->backpatch_range = gum_module_get_range (workload);

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);
  n_stepped_backpatches = run_workload_presets_in_spans (stepped_dir,
      TINY_CODE_RANGE_SIZE, transformer, GUM_STALKER_OBSERVER (observer),
      &input);
  n_whole_backpatches = run_workload_presets_in_spans (whole_dir,
      TINY_CODE_RANGE_SIZE, transformer, GUM_STALKER_OBSERVER (observer),
      &input);
  g_object_unref (transformer);

  g_assert_cmpuint (n_stepped_backpatches, ==, n_whole_backpatches);

  g_object_unref (observer);
  g_object_unref (workload);
  g_free (whole_id);
  g_free (stepped_id);
  g_free (base_id);
  g_free (whole_path);
  g_free (stepped_path);
  g_free (base_path);
  remove_cache_dir (whole_dir);
  remove_cache_dir (stepped_dir);
}

TESTCASE (cache_should_not_rewrite_unchanged_image)
{
  gchar * cache_dir, * path;
  guint expected_result, n_transforms;
  GumStalkerTransformer * transformer;
  guint64 real_offset;
  GStatBuf before, after;
  GHashTable * before_run, * after_run;
  GHashTableIter iter;
  gpointer name, generation;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  remove_cache_records (cache_dir);

  path = find_cache_image_with_code (cache_dir, cache_workload_leaf,
      &real_offset);
  g_assert_cmpint (g_stat (path, &before), ==, 0);
  before_run = snapshot_cache_image_generations (cache_dir);

  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_object_unref (transformer);

  g_assert_cmpint (g_stat (path, &after), ==, 0);
  after_run = snapshot_cache_image_generations (cache_dir);
  g_assert_cmpuint (after.st_ino, ==, before.st_ino);
  g_assert_cmpint (after.st_mtime, ==, before.st_mtime);

  g_hash_table_iter_init (&iter, before_run);
  while (g_hash_table_iter_next (&iter, &name, &generation))
    g_assert_true (g_hash_table_lookup (after_run, name) == generation);

  g_hash_table_unref (after_run);
  g_hash_table_unref (before_run);
  g_free (path);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_empty_journal_after_build)
{
  gchar * cache_dir;
  guint expected_result, n_transforms_first, n_transforms_second;
  GumStalkerTransformer * transformer;
  goffset journals_size;
  GHashTable * before_run, * after_run;
  GHashTableIter iter;
  gpointer name, generation;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);

  n_transforms_first = 0;
  transformer = make_counting_transformer (&n_transforms_first, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_object_unref (transformer);
  g_assert_cmpint (measure_cache_records (cache_dir), ==, 0);
  journals_size = measure_cache_files (cache_dir, CACHE_RECORDS_SUFFIX);
  before_run = snapshot_cache_image_generations (cache_dir);

  n_transforms_second = 0;
  transformer = make_counting_transformer (&n_transforms_second, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_object_unref (transformer);
  after_run = snapshot_cache_image_generations (cache_dir);

  g_assert_cmpuint (n_transforms_first, >, 0);
  g_assert_cmpuint (n_transforms_second, ==, 0);
  g_assert_cmpint (measure_cache_records (cache_dir), ==, 0);
  g_assert_cmpint (measure_cache_files (cache_dir, CACHE_RECORDS_SUFFIX), ==,
      journals_size);
  g_assert_cmpuint (g_hash_table_size (after_run), ==,
      g_hash_table_size (before_run));
  g_hash_table_iter_init (&iter, before_run);
  while (g_hash_table_iter_next (&iter, &name, &generation))
    g_assert_true (g_hash_table_lookup (after_run, name) == generation);

  g_hash_table_unref (after_run);
  g_hash_table_unref (before_run);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_advance_generations)
{
  gchar * cache_dir;
  guint n_transforms;
  GumMemoryRange input;
  GumStalkerTransformer * transformer;
  gchar * prefix;
  guint64 first;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  input = make_workload_input (fixture->runner_range);

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);

  g_assert_cmpuint (run_workload_in_spans (cache_dir, CACHE_IMAGE_SPAN_SIZE,
      CACHE_BASE_PRESET, transformer, NULL, &input), ==,
      compress_with_preset (&input, CACHE_BASE_PRESET));
  prefix = find_cache_prefix (cache_dir,
      GUM_FUNCPTR_TO_POINTER (get_workload_compress_func ()));
  first = read_cache_generation (prefix);
  g_assert_cmpuint (first, >, 0);
  assert_cache_generation_exists (prefix, first - 1, FALSE);
  assert_cache_generation_exists (prefix, first, TRUE);

  g_assert_cmpuint (run_workload_in_spans (cache_dir, CACHE_IMAGE_SPAN_SIZE,
      CACHE_DELTA_PRESET, transformer, NULL, &input), ==,
      compress_with_preset (&input, CACHE_DELTA_PRESET));
  g_assert_cmpuint (read_cache_generation (prefix), ==, first + 1);
  assert_cache_generation_exists (prefix, first, FALSE);
  assert_cache_generation_exists (prefix, first + 1, TRUE);

  pad_current_cache_journal (prefix);
  g_assert_cmpuint (run_workload_in_spans (cache_dir, CACHE_IMAGE_SPAN_SIZE,
      CACHE_EXTRA_PRESET, transformer, NULL, &input), ==,
      compress_with_preset (&input, CACHE_EXTRA_PRESET));
  g_assert_cmpuint (read_cache_generation (prefix), ==, first + 2);
  assert_cache_generation_exists (prefix, first + 1, FALSE);
  assert_cache_generation_exists (prefix, first + 2, TRUE);

  g_object_unref (transformer);

  g_free (prefix);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_retry_failed_generation_removal)
{
  gchar * cache_dir;
  guint n_transforms;
  GumMemoryRange input;
  GumStalkerTransformer * transformer;
  gchar * prefix, * head_path, * blocker_path;
  guint64 first;
  CacheHeadSlot slot;
  guint current_index;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  input = make_workload_input (fixture->runner_range);

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);

  g_assert_cmpuint (run_workload_in_spans (cache_dir, CACHE_IMAGE_SPAN_SIZE,
      CACHE_BASE_PRESET, transformer, NULL, &input), ==,
      compress_with_preset (&input, CACHE_BASE_PRESET));
  prefix = find_cache_prefix (cache_dir,
      GUM_FUNCPTR_TO_POINTER (get_workload_compress_func ()));
  head_path = g_strconcat (prefix, CACHE_HEAD_SUFFIX, NULL);
  first = read_cache_generation (prefix);
  g_assert_cmpuint (first, >, 0);

  blocker_path = make_cache_file_path (prefix, first - 1, CACHE_IMAGE_SUFFIX);
  g_assert_cmpint (g_mkdir (blocker_path, 0700), ==, 0);
  current_index = read_cache_head (head_path, &slot);
  slot.seq++;
  slot.oldest_generation = first - 1;
  write_cache_head_slot (head_path, current_index ^ 1, &slot);

  g_assert_cmpuint (run_workload_in_spans (cache_dir, CACHE_IMAGE_SPAN_SIZE,
      CACHE_DELTA_PRESET, transformer, NULL, &input), ==,
      compress_with_preset (&input, CACHE_DELTA_PRESET));
  read_cache_head (head_path, &slot);
  g_assert_cmpuint (slot.generation, ==, first + 1);
  g_assert_cmpuint (slot.oldest_generation, ==, first - 1);
  g_assert_true (g_file_test (blocker_path, G_FILE_TEST_IS_DIR));
  assert_cache_generation_exists (prefix, first, FALSE);
  assert_cache_generation_exists (prefix, first + 1, TRUE);

  g_assert_cmpint (g_rmdir (blocker_path), ==, 0);
  pad_current_cache_journal (prefix);
  g_assert_cmpuint (run_workload_in_spans (cache_dir, CACHE_IMAGE_SPAN_SIZE,
      CACHE_EXTRA_PRESET, transformer, NULL, &input), ==,
      compress_with_preset (&input, CACHE_EXTRA_PRESET));
  read_cache_head (head_path, &slot);
  g_assert_cmpuint (slot.generation, ==, first + 2);
  g_assert_cmpuint (slot.oldest_generation, ==, first + 1);
  assert_cache_generation_exists (prefix, first - 1, FALSE);
  assert_cache_generation_exists (prefix, first + 1, FALSE);
  assert_cache_generation_exists (prefix, first + 2, TRUE);

  g_object_unref (transformer);

  g_free (blocker_path);
  g_free (head_path);
  g_free (prefix);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_carry_blocks_across_generations)
{
  gchar * cache_dir;
  guint n_transforms, n_warm_transforms;
  GumMemoryRange input;
  GumStalkerTransformer * transformer;
  gchar * prefix;
  guint64 opened;
  GumStalker * stalker;
  gchar * journal_path, * image_path;
  GHashTable * carried;
  CacheImageView view;
  GHashTableIter iter;
  gpointer key;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  input = make_workload_input (fixture->runner_range);

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);

  g_assert_cmpuint (run_workload_in_spans (cache_dir, CACHE_IMAGE_SPAN_SIZE,
      CACHE_BASE_PRESET, transformer, NULL, &input), ==,
      compress_with_preset (&input, CACHE_BASE_PRESET));
  prefix = find_cache_prefix (cache_dir,
      GUM_FUNCPTR_TO_POINTER (get_workload_compress_func ()));
  opened = read_cache_generation (prefix);

  stalker = make_span_stalker (cache_dir, CACHE_IMAGE_SPAN_SIZE);
  _gum_stalker_set_cache_journal_threshold (stalker, CACHE_KEEP_JOURNAL);
  gum_stalker_follow_me (stalker, transformer, NULL);
  g_assert_cmpuint (compress_with_preset (&input, CACHE_BASE_PRESET), !=, 0);
  gum_stalker_unfollow_me (stalker);

  run_cache_preset_helper (cache_dir, CACHE_DELTA_PRESET);
  g_assert_cmpuint (read_cache_generation (prefix), ==, opened + 1);
  assert_cache_generation_exists (prefix, opened, FALSE);

  gum_stalker_follow_me (stalker, transformer, NULL);
  g_assert_cmpuint (compress_with_preset (&input, CACHE_EXTRA_PRESET), !=, 0);
  gum_stalker_unfollow_me (stalker);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);

  g_assert_cmpuint (read_cache_generation (prefix), ==, opened + 1);
  journal_path = make_cache_file_path (prefix, opened + 1,
      CACHE_RECORDS_SUFFIX);
  carried = collect_cache_appended_keys (journal_path);
  g_assert_cmpuint (g_hash_table_size (carried), >, 0);
  image_path = make_cache_file_path (prefix, opened + 1, CACHE_IMAGE_SUFFIX);
  cache_image_view_open (&view, image_path);
  g_hash_table_iter_init (&iter, carried);
  while (g_hash_table_iter_next (&iter, &key, NULL))
  {
    guint index;

    g_assert_false (cache_image_view_find_block (&view,
        GPOINTER_TO_SIZE (key), &index));
  }
  cache_image_view_close (&view);
  g_assert_cmpuint (count_duplicate_cache_records (cache_dir), ==, 0);

  n_warm_transforms = 0;
  g_object_unref (transformer);
  transformer = make_counting_transformer (&n_warm_transforms, TRUE);
  g_assert_cmpuint (run_workload_in_spans (cache_dir, CACHE_IMAGE_SPAN_SIZE,
      CACHE_DELTA_PRESET, transformer, NULL, &input), ==,
      compress_with_preset (&input, CACHE_DELTA_PRESET));
  g_assert_cmpuint (run_workload_in_spans (cache_dir, CACHE_IMAGE_SPAN_SIZE,
      CACHE_EXTRA_PRESET, transformer, NULL, &input), ==,
      compress_with_preset (&input, CACHE_EXTRA_PRESET));
  g_object_unref (transformer);

  g_assert_cmpuint (n_warm_transforms, <=, n_transforms / 10);

  g_hash_table_unref (carried);
  g_free (image_path);
  g_free (journal_path);
  g_free (prefix);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_overwrite_orphaned_generation)
{
  gchar * cache_dir;
  guint expected_result, n_transforms_first, n_transforms_second;
  GumMemoryRange input;
  guint32 expected_checksum;
  GumStalkerTransformer * transformer;
  gchar * prefix;
  guint64 published;
  gchar * orphan_image_path, * orphan_journal_path;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);
  input = make_workload_input (fixture->runner_range);
  expected_checksum = compress_and_checksum (&input);

  n_transforms_first = 0;
  transformer = make_counting_transformer (&n_transforms_first, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  prefix = find_cache_prefix (cache_dir, cache_workload_leaf);
  published = read_cache_generation (prefix);

  orphan_image_path = make_cache_file_path (prefix, published + 1,
      CACHE_IMAGE_SUFFIX);
  orphan_journal_path = make_cache_file_path (prefix, published + 1,
      CACHE_RECORDS_SUFFIX);
  g_assert_true (g_file_set_contents (orphan_image_path, "orphan", -1, NULL));
  g_assert_true (g_file_set_contents (orphan_journal_path, "orphan", -1,
      NULL));

  pad_current_cache_journal (prefix);
  g_assert_cmpuint (run_workload_keeping_images (cache_dir, transformer, NULL,
      &input), ==, expected_checksum);
  g_object_unref (transformer);
  g_assert_cmpuint (read_cache_generation (prefix), ==, published + 1);

  n_transforms_second = 0;
  transformer = make_counting_transformer (&n_transforms_second, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_assert_cmpuint (run_workload_keeping_images (cache_dir, transformer, NULL,
      &input), ==, expected_checksum);
  g_object_unref (transformer);

  g_assert_cmpuint (n_transforms_first, >, 0);
  g_assert_cmpuint (n_transforms_second, <=, n_transforms_first / 10);
  g_assert_cmpuint (read_cache_generation (prefix), ==, published + 1);

  g_free (orphan_journal_path);
  g_free (orphan_image_path);
  g_free (prefix);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_fall_back_to_older_head_slot)
{
  gchar * cache_dir;
  guint expected_result, n_transforms_first, n_transforms_second;
  guint n_transforms_growing, n_transforms_third;
  GumMemoryRange input;
  guint32 expected_checksum;
  GumStalkerTransformer * transformer;
  gchar * prefix, * head_path, * orphan_image_path, * orphan_journal_path;
  CacheHeadSlot slot, torn;
  guint current_index;
  guint64 published;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);
  input = make_workload_input (fixture->runner_range);
  expected_checksum = compress_and_checksum (&input);

  n_transforms_first = 0;
  transformer = make_counting_transformer (&n_transforms_first, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_object_unref (transformer);

  prefix = find_cache_prefix (cache_dir, cache_workload_leaf);
  head_path = g_strconcat (prefix, CACHE_HEAD_SUFFIX, NULL);
  current_index = read_cache_head (head_path, &slot);
  published = slot.generation;
  g_assert_cmpuint (published, >, 0);

  orphan_image_path = make_cache_file_path (prefix, published + 1,
      CACHE_IMAGE_SUFFIX);
  orphan_journal_path = make_cache_file_path (prefix, published + 1,
      CACHE_RECORDS_SUFFIX);
  g_assert_true (g_file_set_contents (orphan_image_path, "orphan", -1, NULL));
  g_assert_true (g_file_set_contents (orphan_journal_path, "orphan", -1,
      NULL));
  torn = slot;
  torn.seq++;
  torn.generation = published + 1;
  torn.oldest_generation = published + 1;
  write_cache_head_slot (head_path, current_index ^ 1, &torn);
  damage_cache_head_slot (head_path, current_index ^ 1);
  g_assert_cmpuint (read_cache_head (head_path, &slot), ==, current_index);
  g_assert_cmpuint (slot.generation, ==, published);

  n_transforms_second = 0;
  transformer = make_counting_transformer (&n_transforms_second, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_object_unref (transformer);
  g_assert_cmpuint (read_cache_generation (prefix), ==, published);

  n_transforms_growing = 0;
  transformer = make_counting_transformer (&n_transforms_growing, TRUE);
  pad_current_cache_journal (prefix);
  g_assert_cmpuint (run_workload_keeping_images (cache_dir, transformer, NULL,
      &input), ==, expected_checksum);
  g_object_unref (transformer);
  g_assert_cmpuint (read_cache_generation (prefix), ==, published + 1);
  assert_cache_generation_exists (prefix, published, FALSE);
  assert_cache_generation_exists (prefix, published + 1, TRUE);

  n_transforms_third = 0;
  transformer = make_counting_transformer (&n_transforms_third, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_assert_cmpuint (run_workload_keeping_images (cache_dir, transformer, NULL,
      &input), ==, expected_checksum);
  g_object_unref (transformer);

  g_assert_cmpuint (n_transforms_first, >, 0);
  g_assert_cmpuint (n_transforms_second, <=, n_transforms_first / 10);
  g_assert_cmpuint (n_transforms_growing, >, 0);
  g_assert_cmpuint (n_transforms_third, <=, n_transforms_growing / 10);
  g_assert_cmpuint (read_cache_generation (prefix), ==, published + 1);

  g_free (orphan_journal_path);
  g_free (orphan_image_path);
  g_free (head_path);
  g_free (prefix);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_ignore_torn_journal_tail)
{
  gchar * cache_dir;
  guint expected_result, n_transforms_first, n_transforms_second;
  GumMemoryRange input;
  guint32 expected_checksum;
  GumStalkerTransformer * transformer;
  gchar * prefix, * journal_path;
  goffset torn_size;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);
  input = make_workload_input (fixture->runner_range);
  expected_checksum = compress_and_checksum (&input);

  n_transforms_first = 0;
  transformer = make_counting_transformer (&n_transforms_first, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  prefix = find_cache_prefix (cache_dir, cache_workload_leaf);
  journal_path = make_cache_file_path (prefix, read_cache_generation (prefix),
      CACHE_RECORDS_SUFFIX);
  torn_size = tear_cache_journal (journal_path);

  g_assert_cmpuint (run_workload_keeping_images (cache_dir, transformer, NULL,
      &input), ==, expected_checksum);
  g_object_unref (transformer);
  g_assert_cmpuint (count_journal_records_after (journal_path, torn_size), >,
      0);

  n_transforms_second = 0;
  transformer = make_counting_transformer (&n_transforms_second, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_assert_cmpuint (run_workload_keeping_images (cache_dir, transformer, NULL,
      &input), ==, expected_checksum);
  g_object_unref (transformer);

  g_assert_cmpuint (n_transforms_first, >, 0);
  g_assert_cmpuint (n_transforms_second, <=, n_transforms_first / 10);

  g_free (journal_path);
  g_free (prefix);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_rebuild_when_head_image_is_unusable)
{
  test_unusable_head_image (remove_current_cache_image);
  test_unusable_head_image (mismatch_current_cache_image_id);
}

TESTCASE (cache_should_keep_residue_across_builds)
{
  gchar * cache_dir;
  guint n_transforms;
  GumStalkerTransformer * transformer;
  gchar * prefix, * journal_path;
  const guint64 rejected_key = 1;
  guint64 generation;
  GHashTable * first_residue, * second_residue;
  GHashTableIter iter;
  gpointer key;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);

  g_assert_cmpuint (run_exclusive_workload (cache_dir, CACHE_BUILD_IMAGES,
      transformer, NULL, TRUE), ==, 0);
  prefix = find_cache_prefix (cache_dir,
      GUM_FUNCPTR_TO_POINTER (exclusive_workload));
  generation = read_cache_generation (prefix);
  journal_path = make_cache_file_path (prefix, generation,
      CACHE_RECORDS_SUFFIX);
  append_cache_record (journal_path, rejected_key, "rejected",
      sizeof ("rejected"));
  g_free (journal_path);

  g_assert_cmpuint (run_exclusive_workload (cache_dir, CACHE_BUILD_IMAGES,
      transformer, NULL, FALSE), ==, EXCLUSIVE_WORKLOAD_ITERATIONS);
  g_assert_cmpuint (read_cache_generation (prefix), ==, generation + 1);
  journal_path = make_cache_file_path (prefix, generation + 1,
      CACHE_RECORDS_SUFFIX);
  first_residue = collect_cache_residue_keys (journal_path);
  g_free (journal_path);
  g_assert_true (g_hash_table_contains (first_residue,
      GSIZE_TO_POINTER (rejected_key)));
  g_assert_cmpuint (g_hash_table_size (first_residue), >, 1);

  pad_current_cache_journal (prefix);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, cache_workload (CACHE_WORKLOAD_ITERATIONS));
  g_assert_cmpuint (read_cache_generation (prefix), ==, generation + 2);
  journal_path = make_cache_file_path (prefix, generation + 2,
      CACHE_RECORDS_SUFFIX);
  second_residue = collect_cache_residue_keys (journal_path);
  g_free (journal_path);
  g_hash_table_iter_init (&iter, first_residue);
  while (g_hash_table_iter_next (&iter, &key, NULL))
    g_assert_true (g_hash_table_contains (second_residue, key));

  g_assert_cmpuint (run_exclusive_workload (cache_dir, CACHE_BUILD_IMAGES,
      transformer, NULL, FALSE), ==, EXCLUSIVE_WORKLOAD_ITERATIONS);
  g_object_unref (transformer);

  g_hash_table_unref (second_residue);
  g_hash_table_unref (first_residue);
  g_free (prefix);
  remove_cache_dir (cache_dir);
}

#ifdef HAVE_DARWIN

TESTCASE (cache_should_sign_image_for_the_kernel)
{
  gchar * cache_dir, * path, * damaged_path;
  guint64 real_offset;
  LateLinkRun cold = { 0, };
  guint8 * file;
  gsize size;
  CacheImageSignature signature;
  const GumCsSuperBlob * sb;
  const GumCsDirectory * cd;
  const guint8 * hashes;
  guint32 code_limit, page_size, n_pages, i;
  guint8 digest[CC_SHA256_DIGEST_LENGTH];

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  run_late_link_workload (cache_dir, &cold);
  path = find_cache_image_with_code (cache_dir, cache_workload, &real_offset);

  g_assert_true (g_file_get_contents (path, (gchar **) &file, &size, NULL));
  read_cache_image_signature (file, size, &signature);
  g_assert_cmpuint (signature.offset + signature.size, ==, size);
  g_assert_cmpuint (signature.linkedit_end, ==, size);

  sb = (const GumCsSuperBlob *) (file + signature.offset);
  g_assert_cmphex (GUINT32_FROM_BE (sb->magic), ==,
      GUM_CS_MAGIC_EMBEDDED_SIGNATURE);
  g_assert_cmpuint (GUINT32_FROM_BE (sb->length), ==, signature.size);
  g_assert_cmpuint (GUINT32_FROM_BE (sb->count), ==, 1);
  g_assert_cmpuint (GUINT32_FROM_BE (sb->index[0].type), ==,
      GUM_CS_SLOT_CODE_DIRECTORY);

  cd = (const GumCsDirectory *) ((const guint8 *) sb +
      GUINT32_FROM_BE (sb->index[0].offset));
  g_assert_cmphex (GUINT32_FROM_BE (cd->magic), ==,
      GUM_CS_MAGIC_CODE_DIRECTORY);
  g_assert_cmphex (GUINT32_FROM_BE (cd->version), ==,
      GUM_CS_CD_VERSION_EXECSEG);
  g_assert_cmphex (GUINT32_FROM_BE (cd->flags), ==, GUM_CS_ADHOC);
  g_assert_cmpuint (cd->hash_type, ==, GUM_CS_HASH_SHA256);
  g_assert_cmpuint (cd->hash_size, ==, CC_SHA256_DIGEST_LENGTH);

  code_limit = GUINT32_FROM_BE (cd->code_limit);
  page_size = 1 << cd->page_size;
  n_pages = (code_limit + page_size - 1) / page_size;
  g_assert_cmpuint (code_limit, ==, signature.offset);
  g_assert_cmpuint (GUINT32_FROM_BE (cd->num_code_slots), ==, n_pages);

  hashes = (const guint8 *) cd + GUINT32_FROM_BE (cd->hash_offset);
  for (i = 0; i != n_pages; i++)
  {
    CC_SHA256 (file + (i * page_size),
        MIN (page_size, code_limit - (i * page_size)), digest);
    g_assert_cmpint (memcmp (digest, hashes + (i * sizeof (digest)),
        sizeof (digest)), ==, 0);
  }

  g_assert_cmpuint (attach_cache_image_signature (path, &signature), >=,
      signature.text_end);

  file[signature.code_offset] ^= 0xff;
  CC_SHA256 (file + (signature.code_offset & ~(guint64) (page_size - 1)),
      page_size, digest);
  g_assert_cmpint (memcmp (digest,
      hashes + ((signature.code_offset / page_size) * sizeof (digest)),
      sizeof (digest)), !=, 0);
  damaged_path = g_build_filename (cache_dir, "damaged", NULL);
  g_assert_true (g_file_set_contents (damaged_path, (const gchar *) file, size,
      NULL));
  g_assert_cmpuint (attach_cache_image_signature (damaged_path, &signature),
      >=, signature.text_end);
  g_assert_cmpint (g_unlink (damaged_path), ==, 0);

  g_free (damaged_path);
  g_free (file);
  g_free (path);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_copy_image_with_damaged_signature)
{
  gchar * cache_dir, * intact_dir, * path;
  guint64 real_offset;
  LateLinkRun cold = { 0, }, warm = { 0, }, intact_cold = { 0, },
      intact_warm = { 0, };
  gchar * file;
  gsize size;
  CacheImageSignature signature;
  gint fd;
  const guint32 damage = 0;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();

  run_late_link_workload (cache_dir, &cold);
  remove_cache_records (cache_dir);

  path = find_cache_image_with_code (cache_dir, cache_workload, &real_offset);
  g_assert_true (g_file_get_contents (path, &file, &size, NULL));
  read_cache_image_signature ((const guint8 *) file, size, &signature);
  g_free (file);

  fd = open (path, O_WRONLY);
  g_assert_cmpint (fd, !=, -1);
  g_assert_cmpint (pwrite (fd, &damage, sizeof (damage), signature.offset), ==,
      sizeof (damage));
  close (fd);

  run_late_link_workload (cache_dir, &warm);

  intact_dir = make_cache_dir ();
  run_late_link_workload (intact_dir, &intact_cold);
  remove_cache_records (intact_dir);
  run_late_link_workload (intact_dir, &intact_warm);

  g_assert_cmpuint (warm.result, ==, cold.result);
  g_assert_cmpuint (warm.n_spans, >, 0);
  g_assert_cmpuint (warm.n_mapped_spans, ==, 0);
  g_assert_cmpuint (intact_warm.result, ==, cold.result);
  g_assert_cmpuint (intact_warm.n_mapped_spans, ==,
      cache_spans_should_map (intact_dir) ? intact_warm.n_spans : 0);

  remove_cache_dir (intact_dir);
  g_free (path);
  remove_cache_dir (cache_dir);
}

#endif

#ifdef HAVE_DARWIN
TESTCASE (cache_should_write_image_as_mach_o_bundle)
#else
TESTCASE (cache_should_write_image_as_elf_shared_object)
#endif
{
  gchar * cache_dir;
  guint n_transforms;
  GumMemoryRange input;
  GumStalkerTransformer * transformer;
  GHashTable * first, * rebuilt, * grown;
  guint n_identical, n_changed;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  input = make_workload_input (fixture->runner_range);

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);

  g_assert_cmpuint (run_workload_in_spans (cache_dir, CACHE_IMAGE_SPAN_SIZE,
      CACHE_BASE_PRESET, transformer, NULL, &input), ==,
      compress_with_preset (&input, CACHE_BASE_PRESET));
  assert_cache_images_are_wrapped (cache_dir);
  first = snapshot_cache_images (cache_dir);

  clear_cache_dir (cache_dir);
  g_assert_cmpuint (run_workload_in_spans (cache_dir, CACHE_IMAGE_SPAN_SIZE,
      CACHE_BASE_PRESET, transformer, NULL, &input), ==,
      compress_with_preset (&input, CACHE_BASE_PRESET));
  rebuilt = snapshot_cache_images (cache_dir);

  g_assert_cmpuint (run_workload_in_spans (cache_dir, CACHE_IMAGE_SPAN_SIZE,
      CACHE_DELTA_PRESET, transformer, NULL, &input), ==,
      compress_with_preset (&input, CACHE_DELTA_PRESET));
  assert_cache_images_are_wrapped (cache_dir);
  grown = snapshot_cache_images (cache_dir);

  g_object_unref (transformer);

  compare_cache_image_snapshots (first, rebuilt, &n_identical, &n_changed);
  g_assert_cmpuint (n_identical, >, 0);

  compare_cache_image_snapshots (rebuilt, grown, &n_identical, &n_changed);
  g_assert_cmpuint (n_changed, >, 0);

  g_hash_table_unref (grown);
  g_hash_table_unref (rebuilt);
  g_hash_table_unref (first);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_restore_image_blocks_in_one_call)
{
  static const GumStalkerRestoreResult acceptance[] = {
    GUM_STALKER_RESTORE_ACCEPTED,
  };
  gchar * cache_dir;
  CacheTestState first, second;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();

  cache_test_state_init (&first);
  run_itrace_workload_keeping_images (cache_dir,
      GUM_STALKER_USER_DATA_INDIRECT, &first);
  run_judged_itrace_workload (cache_dir, CACHE_BUILD_IMAGES, acceptance,
      G_N_ELEMENTS (acceptance), &second);

  assert_itrace_cold_run (&first);
  g_assert_cmpuint (second.result, ==, first.result);
  g_assert_cmpuint (second.n_restore_calls, ==, 1);
  g_assert_cmpuint (second.n_requested_restore_calls, ==, 1);
  g_assert_cmpuint (second.n_misplaced_requested_blocks, ==, 0);
  g_assert_true (second.first_requested_block == first.first_transformed_block);
  g_assert_cmpuint (second.n_restores, >, 2);
  g_assert_cmpuint (second.n_malformed_restores, ==, 0);
  g_assert_cmpuint (second.n_rejected_restores, ==, 1);
  g_assert_cmpuint (second.n_rejected_transforms, ==, 0);
  g_assert_cmpuint (second.n_uncacheable_transforms, ==, 1);
  g_assert_cmpuint (second.n_transforms, ==, 1);
  g_assert_cmpuint (second.cached_block_loads, >, 0);
  g_assert_cmpuint (second.block_count, ==, first.block_count);
  g_assert_cmpuint (second.callout_count, ==, first.callout_count);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_restore_blocks_from_image)
{
  gchar * cache_dir;
  CacheTestState first, second;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();

  cache_test_state_init (&first);
  run_itrace_workload_keeping_images (cache_dir,
      GUM_STALKER_USER_DATA_INDIRECT, &first);
  cache_test_state_init (&second);
  run_itrace_workload_keeping_images (cache_dir,
      GUM_STALKER_USER_DATA_INDIRECT, &second);

  assert_itrace_cold_run (&first);
  assert_itrace_warm_run (&second);
  g_assert_cmpuint (second.n_restore_calls, ==, 1);
  g_assert_cmpuint (second.n_rejected_restores, ==, 1);
  g_assert_cmpuint (second.block_count, ==, first.block_count);
  g_assert_cmpuint (second.callout_count, ==, first.callout_count);
  g_assert_cmphex (second.last_block_start, ==, first.last_block_start);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_serve_image_block_once_accepted)
{
  static const GumStalkerRestoreResult verdicts[] = {
    GUM_STALKER_RESTORE_DEFERRED,
    GUM_STALKER_RESTORE_ACCEPTED,
  };
  CacheTestState state;

  if (skip_if_cache_is_unavailable ())
    return;

  test_cache_image_deferral (verdicts, G_N_ELEMENTS (verdicts), &state);

  g_assert_cmpuint (state.n_rejected_restores, ==, 2);
  g_assert_cmpuint (state.n_restore_calls, ==, 2);
  g_assert_cmpuint (state.n_single_block_restore_calls, ==, 1);
  g_assert_cmpuint (state.n_rejected_transforms, ==, 0);
  g_assert_cmpuint (state.n_transforms, ==, 1);
}

TESTCASE (cache_should_transform_deferred_image_block_once_rejected)
{
  static const GumStalkerRestoreResult verdicts[] = {
    GUM_STALKER_RESTORE_DEFERRED,
    GUM_STALKER_RESTORE_REJECTED,
  };
  CacheTestState state;

  if (skip_if_cache_is_unavailable ())
    return;

  test_cache_image_deferral (verdicts, G_N_ELEMENTS (verdicts), &state);

  g_assert_cmpuint (state.n_rejected_restores, ==, 2);
  g_assert_cmpuint (state.n_restore_calls, ==, 2);
  g_assert_cmpuint (state.n_rejected_transforms, ==, 1);
  g_assert_cmpuint (state.n_transforms, ==, 2);
}

TESTCASE (cache_should_keep_asking_about_deferred_image_block)
{
  static const GumStalkerRestoreResult verdicts[] = {
    GUM_STALKER_RESTORE_DEFERRED,
    GUM_STALKER_RESTORE_DEFERRED,
    GUM_STALKER_RESTORE_ACCEPTED,
  };
  CacheTestState state;

  if (skip_if_cache_is_unavailable ())
    return;

  test_cache_image_deferral (verdicts, G_N_ELEMENTS (verdicts), &state);

  g_assert_cmpuint (state.n_rejected_restores, ==, 3);
  g_assert_cmpuint (state.n_restore_calls, ==, 3);
  g_assert_cmpuint (state.n_single_block_restore_calls, ==, 2);
  g_assert_cmpuint (state.n_rejected_transforms, ==, 1);
  g_assert_cmpuint (state.n_transforms, ==, 2);
}

TESTCASE (cache_should_keep_deferred_image_block_for_later_run)
{
  static const GumStalkerRestoreResult deferral[] = {
    GUM_STALKER_RESTORE_DEFERRED,
  };
  static const GumStalkerRestoreResult acceptance[] = {
    GUM_STALKER_RESTORE_ACCEPTED,
  };
  gchar * cache_dir;
  CacheTestState first, deferring, accepting;
  GHashTable * before_deferral, * after_deferral;
  GHashTableIter iter;
  gpointer name, generation;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();

  cache_test_state_init (&first);
  run_itrace_workload_keeping_images (cache_dir,
      GUM_STALKER_USER_DATA_INDIRECT, &first);
  before_deferral = snapshot_cache_image_generations (cache_dir);
  run_judged_itrace_workload (cache_dir, CACHE_BUILD_IMAGES, deferral,
      G_N_ELEMENTS (deferral), &deferring);
  after_deferral = snapshot_cache_image_generations (cache_dir);
  run_judged_itrace_workload (cache_dir, CACHE_BUILD_IMAGES, acceptance,
      G_N_ELEMENTS (acceptance), &accepting);

  assert_itrace_cold_run (&first);
  g_assert_cmpuint (deferring.n_rejected_restores, ==,
      CACHE_WORKLOAD_ITERATIONS + 1);
  g_assert_cmpuint (deferring.n_rejected_transforms, ==, 1);
  g_assert_cmpuint (deferring.block_count, ==, first.block_count);

  g_hash_table_iter_init (&iter, before_deferral);
  while (g_hash_table_iter_next (&iter, &name, &generation))
    g_assert_true (g_hash_table_lookup (after_deferral, name) == generation);

  g_assert_cmpuint (accepting.result, ==, first.result);
  g_assert_cmpuint (accepting.n_restore_calls, ==, 1);
  g_assert_cmpuint (accepting.n_rejected_restores, ==, 1);
  g_assert_cmpuint (accepting.n_rejected_transforms, ==, 0);
  g_assert_cmpuint (accepting.n_transforms, ==, 1);
  g_assert_cmpuint (accepting.block_count, ==, first.block_count);
  g_assert_cmpuint (accepting.callout_count, ==, first.callout_count);

  g_hash_table_unref (after_deferral);
  g_hash_table_unref (before_deferral);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_keep_deferred_journal_block_for_later_run)
{
  static const GumStalkerRestoreResult deferral[] = {
    GUM_STALKER_RESTORE_DEFERRED,
  };
  static const GumStalkerRestoreResult acceptance[] = {
    GUM_STALKER_RESTORE_ACCEPTED,
  };
  gchar * cache_dir;
  CacheTestState first, deferring, accepting;
  goffset journals_size;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();

  cache_test_state_init (&first);
  run_itrace_workload (cache_dir, GUM_STALKER_USER_DATA_INDIRECT, &first);
  journals_size = measure_cache_files (cache_dir, CACHE_RECORDS_SUFFIX);
  run_judged_itrace_workload (cache_dir, CACHE_KEEP_JOURNAL, deferral,
      G_N_ELEMENTS (deferral), &deferring);
  g_assert_cmpint (measure_cache_files (cache_dir, CACHE_RECORDS_SUFFIX), ==,
      journals_size);
  run_judged_itrace_workload (cache_dir, CACHE_KEEP_JOURNAL, acceptance,
      G_N_ELEMENTS (acceptance), &accepting);

  assert_itrace_cold_run (&first);
  g_assert_cmpuint (deferring.result, ==, first.result);
  g_assert_cmpuint (deferring.n_restore_calls, ==, deferring.n_restores);
  g_assert_cmpuint (deferring.n_single_block_restore_calls, ==,
      deferring.n_restore_calls);
  g_assert_cmpuint (deferring.n_requested_restore_calls, ==,
      deferring.n_restore_calls);
  g_assert_cmpuint (deferring.n_misplaced_requested_blocks, ==, 0);
  g_assert_cmpuint (deferring.n_rejected_restores, ==, 1);
  g_assert_cmpuint (deferring.n_rejected_transforms, ==, 1);
  g_assert_cmpuint (deferring.n_transforms, ==, 2);
  g_assert_cmpuint (deferring.block_count, ==, first.block_count);

  g_assert_cmpuint (accepting.result, ==, first.result);
  g_assert_cmpuint (accepting.n_rejected_restores, ==, 1);
  g_assert_cmpuint (accepting.n_rejected_transforms, ==, 0);
  g_assert_cmpuint (accepting.n_transforms, ==, 1);
  g_assert_cmpuint (accepting.cached_block_loads, ==,
      deferring.cached_block_loads + 1);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_transform_rejected_requested_block)
{
  static const GumStalkerRestoreResult acceptance[] = {
    GUM_STALKER_RESTORE_ACCEPTED,
  };
  gchar * cache_dir;
  CacheTestState first, accepting, rejecting;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();

  cache_test_state_init (&first);
  run_itrace_workload_keeping_images (cache_dir,
      GUM_STALKER_USER_DATA_INDIRECT, &first);
  run_judged_itrace_workload (cache_dir, CACHE_BUILD_IMAGES, acceptance,
      G_N_ELEMENTS (acceptance), &accepting);
  run_itrace_workload_rejecting_request (cache_dir, &rejecting);

  assert_itrace_cold_run (&first);
  g_assert_cmpuint (rejecting.result, ==, first.result);
  g_assert_cmpuint (rejecting.n_restore_calls, ==, 1);
  g_assert_cmpuint (rejecting.n_requested_restore_calls, ==, 1);
  g_assert_cmpuint (rejecting.n_misplaced_requested_blocks, ==, 0);
  g_assert_true (rejecting.first_requested_block ==
      first.first_transformed_block);
  g_assert_cmpuint (rejecting.n_first_requested_transforms, ==, 1);
  g_assert_cmpuint (rejecting.n_transforms, ==, accepting.n_transforms + 1);
  g_assert_cmpuint (rejecting.cached_block_loads, >, 0);
  g_assert_cmpuint (rejecting.block_count, ==, first.block_count);
  g_assert_cmpuint (rejecting.callout_count, ==, first.callout_count);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_name_prefetched_block_on_restore)
{
  gchar * cache_dir;
  CacheTestState first, prefetching;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();

  cache_test_state_init (&first);
  run_itrace_workload (cache_dir, GUM_STALKER_USER_DATA_INDIRECT, &first);
  run_prefetching_itrace_workload (cache_dir, &prefetching);

  assert_itrace_cold_run (&first);
  g_assert_cmpuint (prefetching.result, ==, first.result);
  g_assert_cmpuint (prefetching.n_prefetch_restore_calls, ==, 1);
  g_assert_true (prefetching.block_requested_by_prefetch ==
      prefetching.rejected_block);
  g_assert_cmpuint (prefetching.n_requested_restore_calls, ==,
      prefetching.n_restore_calls);
  g_assert_cmpuint (prefetching.n_misplaced_requested_blocks, ==, 0);
  g_assert_cmpuint (prefetching.n_rejected_transforms, ==, 0);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_recompile_invalidated_image_blocks)
{
  gchar * cache_dir;
  volatile guint iterations = CACHE_WORKLOAD_ITERATIONS;
  guint expected_result, first_result, second_result;
  InvalidationTestState state = { 0, };
  GumStalkerTransformer * transformer;
  GumTestStalkerObserver * observer;
  GumStalker * stalker;
  guint n_transforms_before;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);

  transformer = make_marking_transformer (&state);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  remove_cache_records (cache_dir);

  observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);
  observer->backpatch_target =
      gum_strip_code_pointer (GUM_FUNCPTR_TO_POINTER (cache_workload_leaf));

  stalker = gum_stalker_new ();
  test_util_exclude_runner_code (stalker);
  _gum_stalker_set_cache_load_mode (stalker, cache_load_mode);
  g_assert_true (gum_stalker_set_cache_dir (stalker, cache_dir, NULL));

  gum_stalker_follow_me (stalker, transformer, NULL);
  gum_stalker_set_observer (stalker, GUM_STALKER_OBSERVER (observer));
  first_result = cache_workload (iterations);
  n_transforms_before = state.n_transforms;
  state.mark_leaf = TRUE;
  gum_stalker_invalidate (stalker, cache_workload_leaf);
  second_result = cache_workload (iterations);
  gum_stalker_set_observer (stalker, NULL);
  gum_stalker_unfollow_me (stalker);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);
  g_object_unref (transformer);

  g_assert_cmpuint (first_result, ==, expected_result);
  g_assert_cmpuint (second_result, ==, expected_result);
  g_assert_cmpuint (state.n_transforms, >, n_transforms_before);
  g_assert_cmpuint (state.n_marked_runs, ==, CACHE_WORKLOAD_ITERATIONS);
  g_assert_cmpuint (observer->n_backpatches_to_target, ==, 0);

  g_object_unref (observer);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_not_change_events_when_serving_from_image)
{
  if (skip_if_cache_is_unavailable ())
    return;

  test_cache_events (GUM_CALL | GUM_RET, run_cache_workload_keeping_images,
      run_cache_workload_from_image);
  test_cache_events (GUM_BLOCK, run_cache_workload_keeping_images,
      run_cache_workload_from_image);
  test_cache_events (GUM_COMPILE, run_cache_workload_keeping_images,
      run_cache_workload_from_image);
  test_cache_events (GUM_COMPILE, run_cache_workload_keeping_images,
      run_cache_workload_from_image_beside_peer);
}

TESTCASE (cache_should_link_blocks_in_image)
{
  gchar * cache_dir;
  guint expected_result, n_transforms;
  GumStalkerTransformer * transformer;
  GumTestStalkerObserver * observer;
  guint64 n_compiled, n_linked;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);
  observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);

  g_assert_cmpuint (run_observed_cache_workload (cache_dir,
      CACHE_BUILD_IMAGES, transformer, GUM_STALKER_OBSERVER (observer),
      &observer->n_static_branches, &n_compiled), ==, expected_result);
  remove_cache_records (cache_dir);

  n_transforms = 0;
  g_assert_cmpuint (run_observed_cache_workload (cache_dir,
      CACHE_BUILD_IMAGES, transformer, GUM_STALKER_OBSERVER (observer),
      &observer->n_static_branches, &n_linked), ==, expected_result);

  g_assert_cmpuint (n_compiled, >, 0);
  g_assert_cmpuint (n_linked, ==, 0);
  g_assert_cmpuint (n_transforms, ==, 0);

  g_object_unref (observer);
  g_object_unref (transformer);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_keep_returns_off_slow_path_in_image)
{
  gchar * cache_dir;
  guint expected_result, n_transforms, result;
  guint64 n_slow_returns;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  expected_result = return_site_workload (RETURN_SITE_ITERATIONS);

  n_transforms = 0;
  run_cached_return_site_workload (cache_dir, CACHE_BUILD_IMAGES,
      &n_transforms, &result);
  g_assert_cmpuint (result, ==, expected_result);
  remove_cache_records (cache_dir);

  n_transforms = 0;
  n_slow_returns = run_cached_return_site_workload (cache_dir,
      CACHE_BUILD_IMAGES, &n_transforms, &result);
  g_assert_cmpuint (result, ==, expected_result);

  g_assert_cmpuint (n_transforms, ==, 0);
  g_assert_cmpuint (n_slow_returns, ==, 0);

  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_widen_branch_target_table_of_shared_store)
{
  guint n_transforms;
  GumStalkerTransformer * private_transformer, * shared_transformer;

  if (skip_if_cache_is_unavailable ())
    return;

  n_transforms = 0;
  private_transformer = make_counting_transformer (&n_transforms, FALSE);
  shared_transformer = make_counting_transformer (&n_transforms, TRUE);

  g_assert_cmpuint (query_branch_target_index_bits (fixture->stalker,
      private_transformer), ==, GUM_STALKER_PRIVATE_BRANCH_TARGET_INDEX_BITS);
  g_assert_cmpuint (query_branch_target_index_bits (fixture->stalker,
      shared_transformer), ==, GUM_STALKER_SHARED_BRANCH_TARGET_INDEX_BITS);

  g_object_unref (shared_transformer);
  g_object_unref (private_transformer);
}

static guint
query_branch_target_index_bits (GumStalker * stalker,
                                GumStalkerTransformer * transformer)
{
  guint index_bits;

  gum_stalker_follow_me (stalker, transformer, NULL);
  index_bits = _gum_stalker_get_current_branch_target_index_bits ();
  gum_stalker_unfollow_me (stalker);

  return index_bits;
}

TESTCASE (cache_should_summon_thread_spinning_in_linked_code)
{
  gchar * cache_dir;
  guint n_transforms;
  GumStalkerTransformer * transformer;
  SpinLoop loop;
  gint64 deadline;
  guint n_image_blocks, n_summoned;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();
  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);

  spin_loop_start (&loop, cache_dir, transformer);
  spin_loop_stop (&loop);
  g_assert_true (loop.followed);
  remove_cache_records (cache_dir);

  n_transforms = 0;
  spin_loop_start (&loop, cache_dir, transformer);
  g_assert_cmpuint (n_transforms, ==, 0);

  gum_stalker_unfollow (loop.stalker, loop.thread_id);
  deadline = g_get_monotonic_time () + (5 * G_USEC_PER_SEC);
  do
  {
    n_summoned = _gum_stalker_count_summoned_image_blocks (loop.stalker,
        loop.thread_id, &n_image_blocks);
  }
  while (n_summoned != n_image_blocks && g_get_monotonic_time () < deadline);
  g_assert_cmpuint (n_image_blocks, >, 0);
  g_assert_cmpuint (n_summoned, ==, n_image_blocks);

  while (gum_stalker_garbage_collect (loop.stalker) &&
      g_get_monotonic_time () < deadline)
  {
    g_usleep (1000);
  }
  g_assert_false (gum_stalker_garbage_collect (loop.stalker));
  spin_loop_await_progress (&loop);

  spin_loop_stop (&loop);
  g_assert_false (loop.followed);

  g_object_unref (transformer);
  remove_cache_dir (cache_dir);
}

TESTCASE (cache_should_refollow_thread_waiting_in_syscall)
{
  if (skip_if_cache_is_unavailable ())
    return;

  test_cache_refollow (TEST_WAIT_READ);
}

TESTCASE (cache_should_refollow_thread_waiting_in_excluded_call)
{
  if (skip_if_cache_is_unavailable ())
    return;

  test_cache_refollow (TEST_WAIT_CONDITION);
}

TESTCASE (cache_should_drop_refollow_unfollowed_before_thread_wakes)
{
  CacheRefollow refollow;
  CacheTestState first, second;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_refollow_init (&refollow, TEST_WAIT_CONDITION);

  cache_refollow_follow (&refollow, &first);
  cache_refollow_serve (&refollow);
  cache_refollow_unfollow (&refollow);

  cache_refollow_follow (&refollow, &second);
  cache_refollow_unfollow (&refollow);
  cache_refollow_serve (&refollow);

  cache_refollow_finalize (&refollow);

  g_assert_cmpuint (first.block_count, >=, CACHE_WORKLOAD_ITERATIONS);
  g_assert_cmpuint (second.block_count, ==, 0);
}

TESTCASE (cache_should_let_latest_refollow_take_over)
{
  CacheRefollow refollow;
  CacheTestState first, second, third;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_refollow_init (&refollow, TEST_WAIT_CONDITION);

  cache_refollow_follow (&refollow, &first);
  cache_refollow_serve (&refollow);
  cache_refollow_unfollow (&refollow);

  cache_refollow_follow (&refollow, &second);
  cache_refollow_follow (&refollow, &third);
  cache_refollow_serve (&refollow);
  cache_refollow_unfollow (&refollow);

  cache_refollow_finalize (&refollow);

  g_assert_cmpuint (first.block_count, >=, CACHE_WORKLOAD_ITERATIONS);
  g_assert_cmpuint (second.block_count, ==, 0);
  g_assert_cmpuint (third.block_count, >=, CACHE_WORKLOAD_ITERATIONS);
  g_assert_cmpuint (third.callout_count, ==, third.block_count);
}

TESTCASE (cache_should_not_instrument_exclusive_access_from_image)
{
  if (skip_if_cache_is_unavailable ())
    return;

  test_exclusive_access_events (CACHE_BUILD_IMAGES);
}

TESTCASE (cache_should_not_instrument_exclusive_access_from_records)
{
  if (skip_if_cache_is_unavailable ())
    return;

  test_exclusive_access_events (CACHE_KEEP_JOURNAL);
}

TESTCASE (cache_should_not_instrument_exclusive_access_from_stale_image)
{
  gchar * cache_dir;
  GumFakeEventSink * aborted_sink, * compiled_sink, * cached_sink;
  guint n_transforms;
  GumStalkerTransformer * transformer;
  GHashTable * before_run, * after_run;
  GHashTableIter iter;
  gpointer name, generation;
  guint n_rebuilt;

  if (skip_if_cache_is_unavailable ())
    return;

  cache_dir = make_cache_dir ();

  aborted_sink = GUM_FAKE_EVENT_SINK (gum_fake_event_sink_new ());
  aborted_sink->mask = GUM_EXEC;
  compiled_sink = GUM_FAKE_EVENT_SINK (gum_fake_event_sink_new ());
  compiled_sink->mask = GUM_EXEC;
  cached_sink = GUM_FAKE_EVENT_SINK (gum_fake_event_sink_new ());
  cached_sink->mask = GUM_EXEC;

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);

  g_assert_cmpuint (run_exclusive_workload (cache_dir, CACHE_BUILD_IMAGES,
      transformer, GUM_EVENT_SINK (aborted_sink), TRUE), ==, 0);
  before_run = snapshot_cache_image_generations (cache_dir);
  g_assert_cmpuint (run_exclusive_workload (cache_dir, CACHE_BUILD_IMAGES,
      transformer, GUM_EVENT_SINK (cached_sink), FALSE), ==,
      EXCLUSIVE_WORKLOAD_ITERATIONS);
  after_run = snapshot_cache_image_generations (cache_dir);

  clear_cache_dir (cache_dir);
  g_assert_cmpuint (run_exclusive_workload (cache_dir, CACHE_BUILD_IMAGES,
      transformer, GUM_EVENT_SINK (compiled_sink), FALSE), ==,
      EXCLUSIVE_WORKLOAD_ITERATIONS);

  assert_sinks_equal (cached_sink, compiled_sink);

  n_rebuilt = 0;
  g_hash_table_iter_init (&iter, before_run);
  while (g_hash_table_iter_next (&iter, &name, &generation))
  {
    if (g_hash_table_lookup (after_run, name) != generation)
      n_rebuilt++;
  }
  g_assert_cmpuint (n_rebuilt, >, 0);

  g_hash_table_unref (after_run);
  g_hash_table_unref (before_run);
  g_object_unref (cached_sink);
  g_object_unref (compiled_sink);
  g_object_unref (aborted_sink);
  g_object_unref (transformer);
  remove_cache_dir (cache_dir);
}

#if defined (HAVE_WINDOWS) || defined (HAVE_LINUX)

TESTCASE (cache_should_serve_module_without_build_id_to_other_process)
{
  if (skip_if_cache_is_unavailable ())
    return;

  test_cache_of_module_copy (NULL);
}

TESTCASE (cache_should_not_serve_module_replaced_by_other_file)
{
  if (skip_if_cache_is_unavailable ())
    return;

  test_cache_of_module_copy (replace_module_with_copy);
}

TESTCASE (cache_should_not_serve_module_rewritten_with_other_size)
{
  if (skip_if_cache_is_unavailable ())
    return;

  test_cache_of_module_copy (append_to_module);
}

TESTCASE (cache_should_not_serve_module_rewritten_with_other_mtime)
{
  if (skip_if_cache_is_unavailable ())
    return;

  test_cache_of_module_copy (touch_module);
}

#endif

#ifdef HAVE_LINUX

TESTCASE (cache_should_leave_out_module_deleted_after_loading)
{
  gchar * module_dir, * module_path;
  GumModule * module;

  if (skip_if_cache_is_unavailable ())
    return;

  module_dir = make_cache_dir ();
  module_path = copy_module_without_build_id (module_dir);

  if (!skip_if_file_identity_is_unavailable (module_path))
  {
    module = load_module (module_path);
    g_assert_cmpint (g_unlink (module_path), ==, 0);

    test_cache_of_module (module, CACHE_TARGET_FUNCTION, FALSE);

    g_object_unref (module);
  }

  remove_cache_dir (module_dir);
  g_free (module_path);
}

#endif

#if defined (HAVE_LINUX) && !defined (HAVE_ANDROID)

TESTCASE (cache_should_leave_out_module_in_memfd)
{
  gchar * data_dir, * source_path, * contents, * module_path;
  gsize size;
  gint fd;
  GumModule * module;

  if (skip_if_cache_is_unavailable ())
    return;

  data_dir = test_util_get_data_dir ();
  source_path = g_build_filename (data_dir, CACHE_TARGET_FILENAME, NULL);
  g_assert_true (g_file_get_contents (source_path, &contents, &size, NULL));

  fd = memfd_create ("stalker-cache-target", 0);
  g_assert_cmpint (fd, !=, -1);
  g_assert_cmpint (write (fd, contents, size), ==, size);

  module_path = g_strdup_printf ("/proc/self/fd/%d", fd);
  module = load_module (module_path);

  test_cache_of_module (module, CACHE_TARGET_FUNCTION, FALSE);

  g_object_unref (module);
  g_free (module_path);
  close (fd);
  g_free (contents);
  g_free (source_path);
  g_free (data_dir);
}

TESTCASE (cache_should_serve_module_with_nonzero_vaddr)
{
  gchar * data_dir, * path;
  gboolean exists;

  if (skip_if_cache_is_unavailable ())
    return;

  data_dir = test_util_get_data_dir ();
  path = g_build_filename (data_dir, "module-registry-target-nonzero-vaddr.so",
      NULL);
  exists = g_file_test (path, G_FILE_TEST_EXISTS);
  g_free (path);
  g_free (data_dir);

  if (!exists)
  {
    g_test_skip ("linker does not support -Ttext-segment");
    return;
  }

  test_cache_of_data_module ("module-registry-target-nonzero-vaddr.so",
      "gum_module_registry_target_function", TRUE);
}

#endif

TESTCASE (cache_should_serve_blocks_from_image_when_copying)
{
  run_when_copying (
      test_arm64_stalker_cache_should_serve_blocks_from_image,
      fixture, data);
}

TESTCASE (cache_should_not_serve_dead_image_blocks_when_copying)
{
  run_when_copying (
      test_arm64_stalker_cache_should_not_serve_dead_image_blocks,
      fixture, data);
}

TESTCASE (cache_should_keep_unresolved_image_links_when_copying)
{
  run_when_copying (
      test_arm64_stalker_cache_should_keep_unresolved_image_links,
      fixture, data);
}

TESTCASE (cache_should_take_late_links_through_data_cells_when_copying)
{
  run_when_copying (
      test_arm64_stalker_cache_should_take_late_links_through_data_cells,
      fixture, data);
}

TESTCASE (cache_should_only_patch_invalidated_image_blocks_when_copying)
{
  run_when_copying (
      test_arm64_stalker_cache_should_only_patch_invalidated_image_blocks,
      fixture, data);
}

TESTCASE (cache_should_split_image_into_spans_when_copying)
{
  run_when_copying (
      test_arm64_stalker_cache_should_split_image_into_spans,
      fixture, data);
}

TESTCASE (cache_should_extend_image_in_steps_when_copying)
{
  run_when_copying (
      test_arm64_stalker_cache_should_extend_image_in_steps,
      fixture, data);
}

TESTCASE (cache_should_link_blocks_across_image_steps_when_copying)
{
  run_when_copying (
      test_arm64_stalker_cache_should_link_blocks_across_image_steps,
      fixture, data);
}

TESTCASE (cache_should_keep_residue_across_builds_when_copying)
{
  run_when_copying (
      test_arm64_stalker_cache_should_keep_residue_across_builds,
      fixture, data);
}

TESTCASE (cache_should_recompile_invalidated_image_blocks_when_copying)
{
  run_when_copying (
      test_arm64_stalker_cache_should_recompile_invalidated_image_blocks,
      fixture, data);
}

TESTCASE (cache_should_link_blocks_in_image_when_copying)
{
  run_when_copying (
      test_arm64_stalker_cache_should_link_blocks_in_image,
      fixture, data);
}

TESTCASE (cache_should_reach_far_invalidated_replacement_when_copying)
{
  run_when_copying (
      test_arm64_stalker_cache_should_reach_far_invalidated_replacement,
      fixture, data);
}

TESTCASE (cache_should_reach_far_withheld_replacement_when_copying)
{
  run_when_copying (
      test_arm64_stalker_cache_should_reach_far_withheld_replacement,
      fixture, data);
}

TESTCASE (cache_should_reach_far_dead_block_diversion_when_copying)
{
  run_when_copying (
      test_arm64_stalker_cache_should_reach_far_dead_block_diversion,
      fixture, data);
}

TESTCASE (cache_should_serve_image_block_once_accepted_when_copying)
{
  run_when_copying (
      test_arm64_stalker_cache_should_serve_image_block_once_accepted,
      fixture, data);
}

TESTCASE (cache_should_keep_asking_about_deferred_image_block_when_copying)
{
  run_when_copying (
      test_arm64_stalker_cache_should_keep_asking_about_deferred_image_block,
      fixture, data);
}

TESTCASE (cache_should_transform_rejected_requested_block_when_copying)
{
  run_when_copying (
      test_arm64_stalker_cache_should_transform_rejected_requested_block,
      fixture, data);
}

TESTCASE (cache_should_summon_thread_spinning_in_linked_code_when_copying)
{
  run_when_copying (
      test_arm64_stalker_cache_should_summon_thread_spinning_in_linked_code,
      fixture, data);
}

TESTCASE (cache_helper)
{
  const gchar * cache_dir, * lzma_cache_dir;
  gboolean warm;
  GumMemoryRange input;
  guint32 expected_checksum;
  guint n_lzma_transforms, n_transforms;
  GumStalkerTransformer * transformer;
  CacheTestState state;

  cache_dir = g_getenv (CACHE_HELPER_DIR_ENV);
  lzma_cache_dir = g_getenv (CACHE_HELPER_LZMA_DIR_ENV);
  if (cache_dir == NULL || lzma_cache_dir == NULL)
    return;
  warm = g_getenv (CACHE_HELPER_WARM_ENV) != NULL;

  input = make_workload_input (fixture->runner_range);
  expected_checksum = compress_and_checksum (&input);

  n_lzma_transforms = 0;
  transformer = make_counting_transformer (&n_lzma_transforms, TRUE);
  g_assert_cmpuint (run_cached_workload (lzma_cache_dir, transformer, NULL,
      &input), ==, expected_checksum);
  g_object_unref (transformer);

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);
  g_assert_cmpuint (run_cached_cache_workload (cache_dir, transformer, NULL),
      ==, cache_workload (CACHE_WORKLOAD_ITERATIONS));
  g_object_unref (transformer);

  cache_test_state_init (&state);
  run_itrace_workload (cache_dir, GUM_STALKER_USER_DATA_EMBEDDED, &state);
  if (warm)
    assert_itrace_warm_run (&state);
  else
    assert_itrace_cold_run (&state);

  g_print ("<" CACHE_HELPER_RESULT_FORMAT "> ", n_lzma_transforms,
      n_transforms, state.block_count, state.callout_count);
}

TESTCASE (cache_preset_helper)
{
  const gchar * cache_dir, * preset_str;
  guint32 preset;
  GumMemoryRange input;
  guint n_transforms;
  GumStalkerTransformer * transformer;

  cache_dir = g_getenv (CACHE_HELPER_DIR_ENV);
  preset_str = g_getenv (CACHE_HELPER_PRESET_ENV);
  if (cache_dir == NULL || preset_str == NULL)
    return;
  preset = g_ascii_strtoull (preset_str, NULL, 10);

  input = make_workload_input (fixture->runner_range);

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);
  g_assert_cmpuint (run_workload_in_spans (cache_dir, CACHE_IMAGE_SPAN_SIZE,
      preset, transformer, NULL, &input), ==,
      compress_with_preset (&input, preset));
  g_object_unref (transformer);
}

TESTCASE (cache_map_helper)
{
  const gchar * cache_dir;
  LateLinkRun run = { 0, };

  cache_dir = g_getenv (CACHE_HELPER_MAP_ENV);
  if (cache_dir == NULL)
    return;

  run_late_link_workload (cache_dir, &run);

  g_print ("<" CACHE_MAP_HELPER_RESULT_FORMAT "> ", run.result, run.n_spans,
      run.n_mapped_spans);
}

TESTCASE (cache_duplicate_helper)
{
  const gchar * cache_dir, * module_dir, * threshold;
  guint n_transforms[CACHE_DUPLICATE_N_COPIES];

  cache_dir = g_getenv (CACHE_HELPER_DIR_ENV);
  module_dir = g_getenv (CACHE_HELPER_DUPLICATE_ENV);
  threshold = g_getenv (CACHE_HELPER_THRESHOLD_ENV);
  if (cache_dir == NULL || module_dir == NULL || threshold == NULL)
    return;

  run_duplicated_module_workload (cache_dir,
      g_ascii_strtoull (threshold, NULL, 10), module_dir, n_transforms);

  g_print ("<" CACHE_DUPLICATE_HELPER_RESULT_FORMAT "> ", n_transforms[0],
      n_transforms[1]);
}

#if defined (HAVE_WINDOWS) || defined (HAVE_LINUX)

TESTCASE (cache_module_helper)
{
  const gchar * cache_dir, * module_path;
  GumModule * module;

  cache_dir = g_getenv (CACHE_HELPER_DIR_ENV);
  module_path = g_getenv (CACHE_HELPER_MODULE_ENV);
  if (cache_dir == NULL || module_path == NULL)
    return;

  module = load_module (module_path);

  g_print ("<" CACHE_MODULE_HELPER_RESULT_FORMAT "> ",
      run_module_helper_workload (cache_dir, module));

  g_object_unref (module);
}

#endif

static void
test_exclusive_access_events (gsize journal_threshold)
{
  gchar * cache_dir;
  GumFakeEventSink * compiled_sink, * cached_sink;
  guint n_transforms;
  GumStalkerTransformer * transformer;

  cache_dir = make_cache_dir ();

  compiled_sink = GUM_FAKE_EVENT_SINK (gum_fake_event_sink_new ());
  compiled_sink->mask = GUM_EXEC;
  cached_sink = GUM_FAKE_EVENT_SINK (gum_fake_event_sink_new ());
  cached_sink->mask = GUM_EXEC;

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);

  g_assert_cmpuint (run_exclusive_workload (cache_dir, journal_threshold,
      transformer, GUM_EVENT_SINK (compiled_sink), FALSE), ==,
      EXCLUSIVE_WORKLOAD_ITERATIONS);
  g_assert_cmpuint (run_exclusive_workload (cache_dir, journal_threshold,
      transformer, GUM_EVENT_SINK (cached_sink), FALSE), ==,
      EXCLUSIVE_WORKLOAD_ITERATIONS);

  assert_sinks_equal (cached_sink, compiled_sink);

  g_object_unref (cached_sink);
  g_object_unref (compiled_sink);
  g_object_unref (transformer);
  remove_cache_dir (cache_dir);
}

static void
assert_sinks_equal (GumFakeEventSink * actual,
                    GumFakeEventSink * expected)
{
  guint i;

  g_assert_cmpuint (expected->events->length, >, 0);
  g_assert_cmpuint (actual->events->length, ==, expected->events->length);
  for (i = 0; i != expected->events->length; i++)
  {
    assert_events_equal (gum_metal_array_element_at (actual->events, i),
        gum_metal_array_element_at (expected->events, i));
  }
}

static void
test_cache_events (GumEventType mask,
                   CacheWorkloadRunFunc run_first,
                   CacheWorkloadRunFunc run_second)
{
  gchar * cache_dir;
  guint expected_result;
  GumFakeEventSink * compiled_sink, * cached_sink;
  guint n_transforms;
  GumStalkerTransformer * transformer;
  guint i;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);

  compiled_sink = GUM_FAKE_EVENT_SINK (gum_fake_event_sink_new ());
  compiled_sink->mask = mask;
  cached_sink = GUM_FAKE_EVENT_SINK (gum_fake_event_sink_new ());
  cached_sink->mask = mask;

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);
  g_assert_cmpuint (run_first (cache_dir, transformer,
      GUM_EVENT_SINK (compiled_sink)), ==, expected_result);
  g_assert_cmpuint (n_transforms, >, 0);

  n_transforms = 0;
  g_assert_cmpuint (run_second (cache_dir, transformer,
      GUM_EVENT_SINK (cached_sink)), ==, expected_result);
  g_assert_cmpuint (n_transforms, ==, 0);

  g_assert_cmpuint (compiled_sink->events->length, >, 0);
  g_assert_cmpuint (cached_sink->events->length, ==,
      compiled_sink->events->length);
  for (i = 0; i != compiled_sink->events->length; i++)
  {
    assert_events_equal (
        gum_metal_array_element_at (cached_sink->events, i),
        gum_metal_array_element_at (compiled_sink->events, i));
  }

  g_object_unref (cached_sink);
  g_object_unref (compiled_sink);
  g_object_unref (transformer);
  remove_cache_dir (cache_dir);
}

static void
assert_events_equal (const GumEvent * actual,
                     const GumEvent * expected)
{
  g_assert_cmpuint (actual->type, ==, expected->type);

  switch (expected->type)
  {
    case GUM_CALL:
      g_assert_true (actual->call.location == expected->call.location);
      g_assert_true (actual->call.target == expected->call.target);
      g_assert_cmpint (actual->call.depth, ==, expected->call.depth);
      break;
    case GUM_RET:
      g_assert_true (actual->ret.location == expected->ret.location);
      g_assert_true (actual->ret.target == expected->ret.target);
      g_assert_cmpint (actual->ret.depth, ==, expected->ret.depth);
      break;
    case GUM_EXEC:
      g_assert_true (actual->exec.location == expected->exec.location);
      break;
    case GUM_BLOCK:
      g_assert_true (actual->block.start == expected->block.start);
      g_assert_true (actual->block.end == expected->block.end);
      break;
    case GUM_COMPILE:
      g_assert_true (actual->compile.start == expected->compile.start);
      g_assert_true (actual->compile.end == expected->compile.end);
      break;
    default:
      g_assert_not_reached ();
  }
}

static void
test_cache_itrace (GumStalkerUserDataUse user_data_use)
{
  gchar * cache_dir;
  CacheTestState first, second;

  cache_dir = make_cache_dir ();

  cache_test_state_init (&first);
  run_itrace_workload (cache_dir, user_data_use, &first);
  cache_test_state_init (&second);
  run_itrace_workload (cache_dir, user_data_use, &second);

  assert_itrace_cold_run (&first);
  assert_itrace_warm_run (&second);
  g_assert_cmpuint (second.n_single_block_restore_calls, ==,
      second.n_restore_calls);
  g_assert_cmpuint (second.n_requested_restore_calls, ==,
      second.n_restore_calls);
  g_assert_cmpuint (second.n_misplaced_requested_blocks, ==, 0);
  g_assert_true (second.first_requested_block == first.first_transformed_block);
  g_assert_cmpuint (second.n_restore_calls, ==, second.n_restores);
  g_assert_cmpuint (second.block_count, ==, first.block_count);
  g_assert_cmpuint (second.callout_count, ==, first.callout_count);
  g_assert_cmphex (second.last_block_start, ==, first.last_block_start);

  remove_cache_dir (cache_dir);
}

static void
test_cache_image_deferral (const GumStalkerRestoreResult * verdicts,
                           guint n_verdicts,
                           CacheTestState * state)
{
  gchar * cache_dir;
  CacheTestState first;

  cache_dir = make_cache_dir ();

  cache_test_state_init (&first);
  run_itrace_workload_keeping_images (cache_dir,
      GUM_STALKER_USER_DATA_INDIRECT, &first);
  run_judged_itrace_workload (cache_dir, CACHE_BUILD_IMAGES, verdicts,
      n_verdicts, state);

  assert_itrace_cold_run (&first);
  g_assert_cmpuint (state->result, ==, first.result);
  g_assert_cmpuint (state->n_malformed_restores, ==, 0);
  g_assert_cmpuint (state->n_requested_restore_calls, ==,
      state->n_restore_calls);
  g_assert_cmpuint (state->n_misplaced_requested_blocks, ==, 0);
  g_assert_true (state->first_requested_block == first.first_transformed_block);
  g_assert_cmpuint (state->n_rejected_block_requests, ==,
      state->n_single_block_restore_calls);
  g_assert_cmpuint (state->n_uncacheable_transforms, ==, 1);
  g_assert_cmpuint (state->block_count, ==, first.block_count);
  g_assert_cmpuint (state->callout_count, ==, first.callout_count);
  g_assert_cmphex (state->last_block_start, ==, first.last_block_start);

  remove_cache_dir (cache_dir);
}

static void
test_cache_user_data_use_mismatch (GumStalkerUserDataUse recorded_use,
                                   GumStalkerUserDataUse loading_use)
{
  gchar * cache_dir;
  CacheTestState recording, loading;

  cache_dir = make_cache_dir ();

  cache_test_state_init (&recording);
  run_itrace_workload (cache_dir, recorded_use, &recording);
  cache_test_state_init (&loading);
  run_itrace_workload (cache_dir, loading_use, &loading);

  assert_itrace_cold_run (&recording);
  assert_itrace_cold_run (&loading);

  remove_cache_dir (cache_dir);
}

static void
test_cache_heap_reference (HeapReferenceKind kind)
{
  gchar * cache_dir;
  guint expected_result;
  HeapReferenceState first, second;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);

  run_heap_reference_workload (cache_dir, kind, expected_result, &first);
  run_heap_reference_workload (cache_dir, kind, expected_result, &second);

  g_assert_cmpuint (first.n_transforms, >, 0);
  g_assert_cmpuint (second.n_transforms, ==, first.n_transforms);
  g_assert_cmpuint (first.n_callouts, >, 0);
  g_assert_cmpuint (second.n_callouts, ==, first.n_callouts);

  remove_cache_dir (cache_dir);
}

static void
run_heap_reference_workload (const gchar * cache_dir,
                             HeapReferenceKind kind,
                             guint expected_result,
                             HeapReferenceState * state)
{
  GumStalkerTransformer * inner, * transformer;

  state->kind = kind;
  state->n_transforms = 0;
  state->n_callouts = 0;
  state->heap_counter = g_new0 (guint, 1);

  inner = gum_stalker_transformer_make_from_callback (
      add_heap_referencing_callout, state, NULL);
  transformer = gum_stalker_transformer_make_cacheable (inner,
      "heap-reference", NULL, 0, GUM_STALKER_USER_DATA_EMBEDDED, NULL, NULL,
      NULL);
  g_object_unref (inner);

  g_assert_cmpuint (run_cached_cache_workload (cache_dir, transformer, NULL),
      ==, expected_result);

  if (kind == HEAP_REFERENCE_DATA)
    state->n_callouts = *state->heap_counter;

  g_object_unref (transformer);
  g_free (state->heap_counter);
}

static void
add_heap_referencing_callout (GumStalkerIterator * iterator,
                              GumStalkerOutput * output,
                              gpointer user_data)
{
  HeapReferenceState * state = user_data;
  gboolean is_first = TRUE;

  state->n_transforms++;

  while (gum_stalker_iterator_next (iterator, NULL))
  {
    if (is_first)
    {
      if (state->kind == HEAP_REFERENCE_DATA)
      {
        gum_stalker_iterator_put_callout (iterator, bump_heap_counter,
            state->heap_counter, NULL);
      }
      else
      {
        gum_stalker_iterator_put_callout (iterator, bump_callout_count,
            &state->n_callouts, forget_callout_data);
      }
      is_first = FALSE;
    }

    gum_stalker_iterator_keep (iterator);
  }
}

static void
bump_heap_counter (GumCpuContext * cpu_context,
                   gpointer user_data)
{
  guint * counter = user_data;

  (*counter)++;
}

static void
bump_callout_count (GumCpuContext * cpu_context,
                    gpointer user_data)
{
  guint * counter = user_data;

  (*counter)++;
}

static void
forget_callout_data (gpointer data)
{
}

static guint
run_user_data_embedding_workload (const gchar * cache_dir,
                                  GumStalkerUserDataUse user_data_use)
{
  guint n_transforms = 0;
  GumStalkerTransformer * inner, * transformer;

  inner = gum_stalker_transformer_make_from_callback (embed_user_data_and_keep,
      &n_transforms, NULL);
  transformer = gum_stalker_transformer_make_cacheable (inner,
      "user-data-embedding", NULL, 0, user_data_use, NULL, NULL, NULL);
  g_object_unref (inner);

  g_assert_cmpuint (run_cached_cache_workload (cache_dir, transformer, NULL),
      ==, cache_workload (CACHE_WORKLOAD_ITERATIONS));

  g_object_unref (transformer);

  return n_transforms;
}

static void
embed_user_data_and_keep (GumStalkerIterator * iterator,
                          GumStalkerOutput * output,
                          gpointer user_data)
{
  guint * n_transforms = user_data;
  GumArm64Writer * cw = output->writer.arm64;
  gboolean is_first = TRUE;

  (*n_transforms)++;

  while (gum_stalker_iterator_next (iterator, NULL))
  {
    if (is_first)
    {
      gum_arm64_writer_put_sub_reg_reg_imm (cw, ARM64_REG_SP, ARM64_REG_SP,
          CACHE_TEST_FRAME_SIZE);
      gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X16,
          ARM64_REG_SP, 0);
      gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X16,
          GUM_ADDRESS (user_data));
      gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_X16,
          ARM64_REG_SP, 0);
      gum_arm64_writer_put_add_reg_reg_imm (cw, ARM64_REG_SP, ARM64_REG_SP,
          CACHE_TEST_FRAME_SIZE);

      is_first = FALSE;
    }

    gum_stalker_iterator_keep (iterator);
  }
}

static void
run_cache_helper (const gchar * cache_dir,
                  const gchar * lzma_cache_dir,
                  gboolean warm,
                  CacheHelperResult * result)
{
  gchar ** envp;
  gchar * output;
  const gchar * line;

  envp = g_get_environ ();
  envp = g_environ_setenv (envp, CACHE_HELPER_DIR_ENV, cache_dir, TRUE);
  envp = g_environ_setenv (envp, CACHE_HELPER_LZMA_DIR_ENV, lzma_cache_dir,
      TRUE);
  if (warm)
    envp = g_environ_setenv (envp, CACHE_HELPER_WARM_ENV, "1", TRUE);
  else
    envp = g_environ_unsetenv (envp, CACHE_HELPER_WARM_ENV);

  output = run_test_helper ("/Core/Stalker/Cache/cache_helper", envp);

  line = strchr (output, '<');
  g_assert_nonnull (line);
  g_assert_cmpint (sscanf (line + 1, CACHE_HELPER_RESULT_FORMAT,
      &result->n_lzma_transforms, &result->n_transforms,
      &result->block_count, &result->callout_count), ==, 4);

  g_free (output);
  g_strfreev (envp);
}

static gpointer
run_cold_cache_helper (gpointer data)
{
  CacheHelperRun * helper = data;

  run_cache_helper (helper->cache_dir, helper->lzma_cache_dir, FALSE,
      &helper->result);

  return NULL;
}

static void
run_cache_preset_helper (const gchar * cache_dir,
                         guint32 preset)
{
  gchar * preset_str;
  gchar ** envp;

  preset_str = g_strdup_printf ("%u", preset);
  envp = g_get_environ ();
  envp = g_environ_setenv (envp, CACHE_HELPER_DIR_ENV, cache_dir, TRUE);
  envp = g_environ_setenv (envp, CACHE_HELPER_PRESET_ENV, preset_str, TRUE);

  g_free (run_test_helper ("/Core/Stalker/Cache/cache_preset_helper", envp));

  g_strfreev (envp);
  g_free (preset_str);
}

static void
cache_test_state_init (CacheTestState * state)
{
  static const GumStalkerRestoreResult rejection[] = {
    GUM_STALKER_RESTORE_REJECTED,
  };

  memset (state, 0, sizeof (CacheTestState));

  state->verdicts = rejection;
  state->n_verdicts = G_N_ELEMENTS (rejection);
  state->rejected_block = gum_strip_code_pointer (cache_workload_rejected);
  state->uncacheable_block =
      gum_strip_code_pointer (cache_workload_uncacheable);
}

static void
run_itrace_workload (const gchar * cache_dir,
                     GumStalkerUserDataUse user_data_use,
                     CacheTestState * state)
{
  perform_itrace_workload (cache_dir, user_data_use, CACHE_KEEP_JOURNAL, state);
}

static void
run_itrace_workload_keeping_images (const gchar * cache_dir,
                                    GumStalkerUserDataUse user_data_use,
                                    CacheTestState * state)
{
  perform_itrace_workload (cache_dir, user_data_use, CACHE_BUILD_IMAGES, state);
}

static void
run_judged_itrace_workload (const gchar * cache_dir,
                            gsize journal_threshold,
                            const GumStalkerRestoreResult * verdicts,
                            guint n_verdicts,
                            CacheTestState * state)
{
  cache_test_state_init (state);
  state->verdicts = verdicts;
  state->n_verdicts = n_verdicts;
  state->vary_rejected_block = TRUE;

  perform_itrace_workload (cache_dir, GUM_STALKER_USER_DATA_INDIRECT,
      journal_threshold, state);
}

static void
run_itrace_workload_rejecting_request (const gchar * cache_dir,
                                       CacheTestState * state)
{
  static const GumStalkerRestoreResult acceptance[] = {
    GUM_STALKER_RESTORE_ACCEPTED,
  };

  cache_test_state_init (state);
  state->verdicts = acceptance;
  state->n_verdicts = G_N_ELEMENTS (acceptance);
  state->reject_first_requested_block = TRUE;

  perform_itrace_workload (cache_dir, GUM_STALKER_USER_DATA_INDIRECT,
      CACHE_BUILD_IMAGES, state);
}

static void
run_prefetching_itrace_workload (const gchar * cache_dir,
                                 CacheTestState * state)
{
  static const GumStalkerRestoreResult acceptance[] = {
    GUM_STALKER_RESTORE_ACCEPTED,
  };

  cache_test_state_init (state);
  state->verdicts = acceptance;
  state->n_verdicts = G_N_ELEMENTS (acceptance);
  state->prefetch_target = state->rejected_block;

  perform_itrace_workload (cache_dir, GUM_STALKER_USER_DATA_INDIRECT,
      CACHE_KEEP_JOURNAL, state);
}

static void
perform_itrace_workload (const gchar * cache_dir,
                         GumStalkerUserDataUse user_data_use,
                         gsize journal_threshold,
                         CacheTestState * state)
{
  gsize page_size, spacer_size;
  gpointer spacer, runtime;
  GumStalkerCacheRegion region;
  GumStalkerTransformer * transformer;
  GumStalker * stalker;

  page_size = gum_query_page_size ();
  spacer_size = page_size * g_random_int_range (1, 16);
  spacer = gum_memory_allocate (NULL, spacer_size, page_size, GUM_PAGE_RW);
  runtime = make_itrace_runtime (state, &region);

  transformer = make_itrace_transformer (state, &region, user_data_use);

  stalker = make_cache_stalker (cache_dir, journal_threshold);

  gum_stalker_follow_me (stalker, transformer, NULL);
  if (state->prefetch_target != NULL)
    prefetch_itrace_block (stalker, state);
  state->result = cache_workload (CACHE_WORKLOAD_ITERATIONS);
  gum_stalker_unfollow_me (stalker);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  state->cached_block_loads = _gum_stalker_get_cached_block_loads (stalker);
  g_object_unref (stalker);

  g_object_unref (transformer);

  gum_memory_free (runtime, page_size);
  gum_memory_free (spacer, spacer_size);
}

static void
prefetch_itrace_block (GumStalker * stalker,
                       CacheTestState * state)
{
  guint n_restore_calls = state->n_restore_calls;

  gum_stalker_prefetch (stalker, state->prefetch_target, 0);

  state->n_prefetch_restore_calls = state->n_restore_calls - n_restore_calls;
  state->block_requested_by_prefetch = state->last_requested_block;
}

static gpointer
make_itrace_runtime (CacheTestState * state,
                     GumStalkerCacheRegion * region)
{
  gsize page_size;
  gpointer page;
  GumArm64Writer cw;

  page_size = gum_query_page_size ();
  page = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);

  gum_arm64_writer_init (&cw, page);
  state->bump_block_count = cw.pc;
  gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X16, ARM64_REG_X0,
      G_STRUCT_OFFSET (CacheTestState, block_count));
  gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X16, ARM64_REG_X16, 1);
  gum_arm64_writer_put_str_reg_reg_offset (&cw, ARM64_REG_X16, ARM64_REG_X0,
      G_STRUCT_OFFSET (CacheTestState, block_count));
  gum_arm64_writer_put_ret (&cw);
  state->count_callout = cw.pc;
  gum_arm64_writer_put_ldr_reg_address (&cw, ARM64_REG_X16,
      GUM_ADDRESS (count_itrace_callout));
  gum_arm64_writer_put_br_reg (&cw, ARM64_REG_X16);
  gum_arm64_writer_clear (&cw);

  gum_mprotect (page, page_size, GUM_PAGE_RX);
  gum_clear_cache (page, page_size);

  region->name = "itrace-runtime";
  region->range.base_address = GUM_ADDRESS (page);
  region->range.size = page_size;

  return page;
}

static GumStalkerTransformer *
make_itrace_transformer (CacheTestState * state,
                         const GumStalkerCacheRegion * region,
                         GumStalkerUserDataUse user_data_use)
{
  GumStalkerTransformer * inner, * transformer;

  inner = gum_stalker_transformer_make_from_callback (transform_itrace_style,
      state, NULL);
  transformer = gum_stalker_transformer_make_cacheable (inner, "itrace-style",
      region, 1, user_data_use, restore_itrace_blocks, state, NULL);
  g_object_unref (inner);

  return transformer;
}

static void
transform_itrace_style (GumStalkerIterator * iterator,
                        GumStalkerOutput * output,
                        gpointer user_data)
{
  CacheTestState * state = user_data;
  GumArm64Writer * cw = output->writer.arm64;
  const cs_insn * insn;
  gboolean is_first = TRUE;

  state->n_transforms++;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (is_first)
    {
      gconstpointer start = GSIZE_TO_POINTER (insn->address);
      arm64_reg reg;

      if (state->first_transformed_block == NULL)
        state->first_transformed_block = start;

      if (start == state->first_requested_block)
        state->n_first_requested_transforms++;

      if (start == state->rejected_block)
      {
        state->n_rejected_transforms++;

        if (state->vary_rejected_block)
          gum_arm64_writer_put_nop (cw);
      }

      if (start == state->uncacheable_block)
      {
        state->n_uncacheable_transforms++;
        gum_stalker_iterator_mark_uncacheable (iterator);
      }

      gum_stalker_iterator_set_cache_data (iterator, insn->bytes, insn->size);

      reg = gum_stalker_iterator_get_user_data_reg (iterator);
      gum_arm64_writer_put_sub_reg_reg_imm (cw, ARM64_REG_SP, ARM64_REG_SP,
          CACHE_TEST_FRAME_SIZE);
      gum_arm64_writer_put_stp_reg_reg_reg_offset (cw, ARM64_REG_X0,
          ARM64_REG_X16, ARM64_REG_SP, 0, GUM_INDEX_SIGNED_OFFSET);
      gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_LR,
          ARM64_REG_SP, 16);
      gum_arm64_writer_put_mov_reg_reg (cw, ARM64_REG_X0, reg);
      gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X16,
          state->bump_block_count);
      gum_arm64_writer_put_blr_reg_no_auth (cw, ARM64_REG_X16);
      gum_arm64_writer_put_ldr_reg_address (cw, ARM64_REG_X16,
          GUM_ADDRESS (start));
      gum_arm64_writer_put_str_reg_reg_offset (cw, ARM64_REG_X16, reg,
          G_STRUCT_OFFSET (CacheTestState, last_block_start));
      gum_arm64_writer_put_ldr_reg_reg_offset (cw, ARM64_REG_LR,
          ARM64_REG_SP, 16);
      gum_arm64_writer_put_ldp_reg_reg_reg_offset (cw, ARM64_REG_X0,
          ARM64_REG_X16, ARM64_REG_SP, 0, GUM_INDEX_SIGNED_OFFSET);
      gum_arm64_writer_put_add_reg_reg_imm (cw, ARM64_REG_SP, ARM64_REG_SP,
          CACHE_TEST_FRAME_SIZE);

      gum_stalker_iterator_put_callout (iterator,
          gum_sign_code_pointer (GSIZE_TO_POINTER (state->count_callout)),
          state, NULL);

      is_first = FALSE;
    }

    gum_stalker_iterator_keep (iterator);
  }
}

static void
count_itrace_callout (GumCpuContext * cpu_context,
                      gpointer user_data)
{
  CacheTestState * state = user_data;

  state->callout_count++;
}

static void
restore_itrace_blocks (const GumStalkerCachedBlock * available_blocks,
                       guint n_blocks,
                       const GumStalkerCachedBlock * requested_block,
                       GumStalkerRestoreResult * results,
                       gpointer user_data)
{
  CacheTestState * state = user_data;
  guint i;

  state->n_restore_calls++;
  if (n_blocks == 1)
    state->n_single_block_restore_calls++;

  note_itrace_requested_block (state, available_blocks, n_blocks,
      requested_block);

  for (i = 0; i != n_blocks; i++)
  {
    const GumStalkerCachedBlock * block = &available_blocks[i];

    state->n_restores++;

    if (results[i] != GUM_STALKER_RESTORE_ACCEPTED ||
        block->cache_data_size != sizeof (guint32) ||
        memcmp (block->cache_data, block->real_start, sizeof (guint32)) != 0 ||
        block->real_size == 0 ||
        block->code_start == NULL ||
        block->code_size == 0)
    {
      state->n_malformed_restores++;
    }

    if (block->real_start == state->rejected_block)
    {
      GumStalkerRestoreResult verdict = state->verdicts[
          MIN (state->n_rejected_restores, state->n_verdicts - 1)];

      if (verdict != GUM_STALKER_RESTORE_ACCEPTED)
        results[i] = verdict;

      state->n_rejected_restores++;
    }

    if (state->reject_first_requested_block && state->n_restore_calls == 1 &&
        block == requested_block)
    {
      results[i] = GUM_STALKER_RESTORE_REJECTED;
    }
  }
}

static void
note_itrace_requested_block (CacheTestState * state,
                             const GumStalkerCachedBlock * available_blocks,
                             guint n_blocks,
                             const GumStalkerCachedBlock * requested_block)
{
  if (requested_block == NULL)
    return;

  state->n_requested_restore_calls++;

  if (requested_block < available_blocks ||
      requested_block >= available_blocks + n_blocks)
  {
    state->n_misplaced_requested_blocks++;
    return;
  }

  if (requested_block->real_start == state->rejected_block)
    state->n_rejected_block_requests++;

  if (state->n_restore_calls == 1)
    state->first_requested_block = requested_block->real_start;

  state->last_requested_block = requested_block->real_start;
}

static void
assert_itrace_cold_run (const CacheTestState * state)
{
  g_assert_cmpuint (state->result, ==,
      cache_workload (CACHE_WORKLOAD_ITERATIONS));
  g_assert_cmpuint (state->n_restores, ==, 0);
  g_assert_cmpuint (state->n_rejected_transforms, ==, 1);
  g_assert_cmpuint (state->n_uncacheable_transforms, ==, 1);
  g_assert_cmpuint (state->n_transforms, >, 2);
  g_assert_cmpuint (state->block_count, >=, CACHE_WORKLOAD_ITERATIONS);
  g_assert_cmpuint (state->callout_count, ==, state->block_count);
  g_assert_cmphex (state->last_block_start, !=, 0);
}

static void
assert_itrace_warm_run (const CacheTestState * state)
{
  g_assert_cmpuint (state->result, ==,
      cache_workload (CACHE_WORKLOAD_ITERATIONS));
  g_assert_cmpuint (state->n_restores, >, 0);
  g_assert_cmpuint (state->n_malformed_restores, ==, 0);
  g_assert_cmpuint (state->n_rejected_transforms, ==, 1);
  g_assert_cmpuint (state->n_uncacheable_transforms, ==, 1);
  g_assert_cmpuint (state->n_transforms, ==, 2);
  g_assert_cmpuint (state->block_count, >=, CACHE_WORKLOAD_ITERATIONS);
  g_assert_cmpuint (state->callout_count, ==, state->block_count);
  g_assert_cmphex (state->last_block_start, !=, 0);
}

static guint32
run_cached_workload (const gchar * cache_dir,
                     GumStalkerTransformer * transformer,
                     GumEventSink * sink,
                     const GumMemoryRange * input)
{
  return run_workload (cache_dir, transformer, sink, input,
      CACHE_KEEP_JOURNAL);
}

static guint32
run_workload_keeping_images (const gchar * cache_dir,
                             GumStalkerTransformer * transformer,
                             GumEventSink * sink,
                             const GumMemoryRange * input)
{
  return run_workload (cache_dir, transformer, sink, input,
      CACHE_BUILD_IMAGES);
}

static guint32
run_workload (const gchar * cache_dir,
              GumStalkerTransformer * transformer,
              GumEventSink * sink,
              const GumMemoryRange * input,
              gsize journal_threshold)
{
  guint32 checksum;
  GumStalker * stalker;

  stalker = make_cache_stalker (cache_dir, journal_threshold);

  gum_stalker_follow_me (stalker, transformer, sink);
  checksum = compress_and_checksum (input);
  gum_stalker_unfollow_me (stalker);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);

  return checksum;
}

static guint32
run_workload_in_spans (const gchar * cache_dir,
                       gsize span_size,
                       guint32 preset,
                       GumStalkerTransformer * transformer,
                       GumStalkerObserver * observer,
                       const GumMemoryRange * input)
{
  guint32 checksum;
  GumStalker * stalker;

  stalker = make_span_stalker (cache_dir, span_size);

  gum_stalker_follow_me (stalker, transformer, NULL);
  gum_stalker_set_observer (stalker, observer);
  checksum = compress_with_preset (input, preset);
  gum_stalker_set_observer (stalker, NULL);
  gum_stalker_unfollow_me (stalker);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);

  return checksum;
}

static GumStalker *
make_span_stalker (const gchar * cache_dir,
                   gsize span_size)
{
  GumStalker * stalker;

  stalker = gum_stalker_new ();
  test_util_exclude_runner_code (stalker);
  _gum_stalker_set_code_range_size (stalker, TINY_CODE_RANGE_SIZE);
  _gum_stalker_set_cache_image_span_size (stalker, span_size);
  _gum_stalker_set_cache_load_mode (stalker, cache_load_mode);
  g_assert_true (gum_stalker_set_cache_dir (stalker, cache_dir, NULL));

  return stalker;
}

static gchar *
build_image_in_two_steps (const gchar * cache_dir,
                          gsize span_size,
                          const GumMemoryRange * input)
{
  guint n_transforms;
  GumStalkerTransformer * transformer;
  gchar * path, * base_path, * content;
  guint64 real_offset;
  gsize size;

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);

  g_assert_cmpuint (run_workload_in_spans (cache_dir, span_size,
      CACHE_BASE_PRESET, transformer, NULL, input), ==,
      compress_with_preset (input, CACHE_BASE_PRESET));
  remove_cache_records (cache_dir);

  path = find_cache_image_with_code (cache_dir,
      GUM_FUNCPTR_TO_POINTER (get_workload_compress_func ()), &real_offset);
  base_path = g_strconcat (path, ".base", NULL);
  g_assert_true (g_file_get_contents (path, &content, &size, NULL));
  g_assert_true (g_file_set_contents (base_path, content, size, NULL));
  g_free (content);
  g_free (path);

  g_assert_cmpuint (run_workload_in_spans (cache_dir, span_size,
      CACHE_DELTA_PRESET, transformer, NULL, input), ==,
      compress_with_preset (input, CACHE_DELTA_PRESET));
  g_object_unref (transformer);

  return base_path;
}

static void
build_image_in_one_step (const gchar * cache_dir,
                         gsize span_size,
                         const GumMemoryRange * input)
{
  guint n_transforms;
  GumStalkerTransformer * transformer;
  GumStalker * stalker;
  guint32 base_checksum, delta_checksum;

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);

  stalker = make_span_stalker (cache_dir, span_size);
  gum_stalker_follow_me (stalker, transformer, NULL);
  base_checksum = compress_with_preset (input, CACHE_BASE_PRESET);
  delta_checksum = compress_with_preset (input, CACHE_DELTA_PRESET);
  gum_stalker_unfollow_me (stalker);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);
  g_object_unref (transformer);

  g_assert_cmpuint (base_checksum, ==,
      compress_with_preset (input, CACHE_BASE_PRESET));
  g_assert_cmpuint (delta_checksum, ==,
      compress_with_preset (input, CACHE_DELTA_PRESET));
}

static guint
run_workload_presets_in_spans (const gchar * cache_dir,
                               gsize span_size,
                               GumStalkerTransformer * transformer,
                               GumStalkerObserver * observer,
                               const GumMemoryRange * input)
{
  GumTestStalkerObserver * test_observer = GUM_TEST_STALKER_OBSERVER (observer);

  test_observer->n_backpatches_within_range = 0;
  g_assert_cmpuint (run_workload_in_spans (cache_dir, span_size,
      CACHE_BASE_PRESET, transformer, observer, input), ==,
      compress_with_preset (input, CACHE_BASE_PRESET));
  g_assert_cmpuint (run_workload_in_spans (cache_dir, span_size,
      CACHE_DELTA_PRESET, transformer, observer, input), ==,
      compress_with_preset (input, CACHE_DELTA_PRESET));

  return test_observer->n_backpatches_within_range;
}

static void
assert_image_extends_base (const CacheImageView * image,
                           const CacheImageView * base)
{
  const guint32 stub_size = base->header->far_link_stub_size;
  guint i;

  g_assert_cmpuint (image->n_blocks, >, base->n_blocks);
  g_assert_cmpuint (image->n_spans, >=, base->n_spans);
  g_assert_cmpuint (image->n_link_stubs, >=, base->n_link_stubs);
  g_assert_cmpmem (image->header->helpers, sizeof (image->header->helpers),
      base->header->helpers, sizeof (base->header->helpers));

  for (i = 0; i != base->n_spans; i++)
  {
    const CacheImageSpan * span = &base->spans[i];

    g_assert_cmpuint (image->spans[i].code_offset, ==, span->code_offset);
    g_assert_cmpuint (image->spans[i].code_size, >=, span->code_size);
    g_assert_cmpmem (image->code + span->code_offset,
        base->header->helpers_size, base->code + span->code_offset,
        base->header->helpers_size);
  }

  for (i = 0; i != base->n_blocks; i++)
  {
    const CacheImageBlock * old = &base->blocks[i];
    const CacheImageBlock * cur = &image->blocks[i];

    g_assert_cmphex (cur->real_offset, ==, old->real_offset);
    g_assert_cmpuint (cur->code_offset, ==, old->code_offset);
    g_assert_cmpuint (cur->slow_offset, ==, old->slow_offset);
    g_assert_cmpmem (image->code + cur->code_offset, cur->code_size,
        base->code + old->code_offset, old->code_size);
    g_assert_cmpmem (image->code + cur->slow_offset, cur->slow_size,
        base->code + old->slow_offset, old->slow_size);
  }

  for (i = 0; i != base->n_link_stubs; i++)
  {
    const CacheImageLinkStub * stub = &base->link_stubs[i];
    guint j;

    for (j = 0; j != image->n_link_stubs; j++)
    {
      if (image->link_stubs[j].offset == stub->offset)
        break;
    }
    g_assert_cmpuint (j, !=, image->n_link_stubs);
    g_assert_cmpuint (image->link_stubs[j].target, ==, stub->target);
    g_assert_cmpmem (image->code + stub->offset, stub_size,
        base->code + stub->offset, stub_size);
  }
}

static guint
run_cached_cache_workload (const gchar * cache_dir,
                           GumStalkerTransformer * transformer,
                           GumEventSink * sink)
{
  return run_cache_workload (cache_dir, transformer, sink, CACHE_KEEP_JOURNAL);
}

static guint
run_cache_workload_from_image (const gchar * cache_dir,
                               GumStalkerTransformer * transformer,
                               GumEventSink * sink)
{
  remove_cache_records (cache_dir);

  return run_cache_workload_keeping_images (cache_dir, transformer, sink);
}

static guint
run_cache_workload_from_image_beside_peer (const gchar * cache_dir,
                                           GumStalkerTransformer * transformer,
                                           GumEventSink * sink)
{
  volatile guint iterations = CACHE_WORKLOAD_ITERATIONS;
  CachePeerRun run;
  guint n_peer_transforms;
  GumStalkerTransformer * peer_transformer;
  GumEventSink * peer_sink;
  GThread * thread;

  remove_cache_records (cache_dir);

  run.stalker = gum_stalker_new ();
  test_util_exclude_runner_code (run.stalker);
  _gum_stalker_set_cache_load_mode (run.stalker, cache_load_mode);
  g_assert_true (gum_stalker_set_cache_dir (run.stalker, cache_dir, NULL));
  run.transformer = transformer;
  run.sink = sink;
  run.result = 0;

  n_peer_transforms = 0;
  peer_transformer = make_counting_transformer (&n_peer_transforms, TRUE);
  peer_sink = gum_fake_event_sink_new ();

  gum_stalker_follow_me (run.stalker, peer_transformer, peer_sink);
  cache_workload (iterations);
  thread = g_thread_new ("stalker-test-peer", run_cache_peer, &run);
  g_thread_join (thread);
  gum_stalker_unfollow_me (run.stalker);

  while (gum_stalker_garbage_collect (run.stalker))
    g_usleep (10000);
  g_object_unref (run.stalker);
  g_object_unref (peer_sink);
  g_object_unref (peer_transformer);

  return run.result;
}

static gpointer
run_cache_peer (gpointer data)
{
  CachePeerRun * run = data;

  run->result = follow_cache_workload (run->stalker, run->transformer,
      run->sink);

  return NULL;
}

static guint
run_cache_workload_keeping_images (const gchar * cache_dir,
                                   GumStalkerTransformer * transformer,
                                   GumEventSink * sink)
{
  return run_cache_workload (cache_dir, transformer, sink, CACHE_BUILD_IMAGES);
}

static guint
run_cache_workload (const gchar * cache_dir,
                    GumStalkerTransformer * transformer,
                    GumEventSink * sink,
                    gsize journal_threshold)
{
  guint result;
  GumStalker * stalker;

  stalker = make_cache_stalker (cache_dir, journal_threshold);

  result = follow_cache_workload (stalker, transformer, sink);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);

  return result;
}

GUM_NOINLINE static guint
follow_cache_workload (GumStalker * stalker,
                       GumStalkerTransformer * transformer,
                       GumEventSink * sink)
{
  guint result;

  gum_stalker_follow_me (stalker, transformer, sink);
  result = cache_workload (CACHE_WORKLOAD_ITERATIONS);
  gum_stalker_unfollow_me (stalker);

  return result;
}

static guint
run_observed_cache_workload (const gchar * cache_dir,
                             gsize journal_threshold,
                             GumStalkerTransformer * transformer,
                             GumStalkerObserver * observer,
                             const volatile guint64 * counter,
                             guint64 * n_counted)
{
  volatile guint iterations = CACHE_WORKLOAD_ITERATIONS;
  guint result;
  GumStalker * stalker;
  guint64 n_before;

  stalker = make_cache_stalker (cache_dir, journal_threshold);

  gum_stalker_follow_me (stalker, transformer, NULL);
  gum_stalker_set_observer (stalker, observer);
  n_before = *counter;
  result = cache_workload (iterations);
  *n_counted = *counter - n_before;
  gum_stalker_set_observer (stalker, NULL);
  gum_stalker_unfollow_me (stalker);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);

  return result;
}

static void
spin_loop_start (SpinLoop * self,
                 const gchar * cache_dir,
                 GumStalkerTransformer * transformer)
{
  self->stalker = gum_stalker_new ();
  test_util_exclude_runner_code (self->stalker);
  _gum_stalker_set_cache_load_mode (self->stalker, cache_load_mode);
  g_assert_true (gum_stalker_set_cache_dir (self->stalker, cache_dir, NULL));
  self->transformer = transformer;

  self->thread_id = 0;
  self->stop = FALSE;
  self->rounds = 0;
  self->followed = FALSE;
  self->thread = g_thread_new ("stalker-test-spinner", run_spin_loop, self);
  while (self->thread_id == 0)
    g_thread_yield ();

  spin_loop_await_progress (self);
}

static void
spin_loop_await_progress (SpinLoop * self)
{
  guint target;
  gint64 deadline;

  target = self->rounds + 1000;
  deadline = g_get_monotonic_time () + (5 * G_USEC_PER_SEC);
  while (self->rounds < target && g_get_monotonic_time () < deadline)
    g_usleep (1000);
  g_assert_cmpuint (self->rounds, >=, target);
}

static void
spin_loop_stop (SpinLoop * self)
{
  self->stop = TRUE;
  g_thread_join (self->thread);

  while (gum_stalker_garbage_collect (self->stalker))
    g_usleep (10000);
  g_object_unref (self->stalker);
}

static gpointer
run_spin_loop (gpointer data)
{
  SpinLoop * self = data;

  gum_stalker_follow_me (self->stalker, self->transformer, NULL);
  self->thread_id = gum_process_get_current_thread_id ();

  cache_spin (&self->stop, &self->rounds);

  self->followed = gum_stalker_is_following_me (self->stalker);
  gum_stalker_unfollow_me (self->stalker);

  return NULL;
}

STALKED_CODE static void
cache_spin (volatile gint * stop,
            volatile guint * rounds)
{
  (*rounds)++;

  do
    (*rounds)++;
  while (!*stop);
}

static void
test_cache_refollow (TestWaitKind kind)
{
  CacheRefollow refollow;
  CacheTestState first, second;

  cache_refollow_init (&refollow, kind);

  cache_refollow_follow (&refollow, &first);
  cache_refollow_serve (&refollow);
  cache_refollow_unfollow (&refollow);

  cache_refollow_follow (&refollow, &second);
  cache_refollow_serve (&refollow);
  cache_refollow_unfollow (&refollow);

  cache_refollow_finalize (&refollow);

  g_assert_cmpuint (first.block_count, >=, CACHE_WORKLOAD_ITERATIONS);
  g_assert_cmpuint (first.callout_count, ==, first.block_count);
  g_assert_cmpuint (second.block_count, >=, CACHE_WORKLOAD_ITERATIONS);
  g_assert_cmpuint (second.callout_count, ==, second.block_count);
}

static void
cache_refollow_init (CacheRefollow * self,
                     TestWaitKind kind)
{
  self->expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);
  self->cache_dir = make_cache_dir ();
  self->stalker = make_cache_stalker (self->cache_dir, CACHE_KEEP_JOURNAL);

  cache_test_state_init (&self->runtime_state);
  self->runtime = make_itrace_runtime (&self->runtime_state, &self->region);

  cache_worker_start (&self->worker, kind);
}

static void
cache_refollow_finalize (CacheRefollow * self)
{
  gint64 deadline;

  cache_worker_stop (&self->worker);

  deadline = g_get_monotonic_time () + (5 * G_USEC_PER_SEC);
  while (gum_stalker_garbage_collect (self->stalker) &&
      g_get_monotonic_time () < deadline)
  {
    g_usleep (1000);
  }
  g_assert_false (gum_stalker_garbage_collect (self->stalker));
  g_object_unref (self->stalker);

  gum_memory_free (self->runtime, gum_query_page_size ());
  remove_cache_dir (self->cache_dir);
}

static void
cache_refollow_follow (CacheRefollow * self,
                       CacheTestState * state)
{
  GumStalkerTransformer * transformer;

  cache_test_state_init (state);
  state->bump_block_count = self->runtime_state.bump_block_count;
  state->count_callout = self->runtime_state.count_callout;

  transformer = make_itrace_transformer (state, &self->region,
      GUM_STALKER_USER_DATA_EMBEDDED);
  gum_stalker_follow (self->stalker, self->worker.loop.thread_id, transformer,
      NULL);
  g_object_unref (transformer);
}

static void
cache_refollow_serve (CacheRefollow * self)
{
  cache_worker_serve (&self->worker);
  g_assert_cmpuint (self->worker.result, ==, self->expected_result);
}

static void
cache_refollow_unfollow (CacheRefollow * self)
{
  cache_worker_await_waiting (&self->worker);
  gum_stalker_unfollow (self->stalker, self->worker.loop.thread_id);
}

static void
cache_worker_start (CacheWorker * self,
                    TestWaitKind kind)
{
  wait_loop_init (&self->loop, kind);

  self->thread = g_thread_new ("stalker-test-worker", run_cache_worker, self);
  while (self->loop.thread_id == 0)
    g_thread_yield ();

  cache_worker_await_waiting (self);
}

static void
cache_worker_serve (CacheWorker * self)
{
  guint iterations;
  gint64 deadline;

  iterations = self->loop.iterations;

  wait_loop_wake (&self->loop);

  deadline = g_get_monotonic_time () + (5 * G_USEC_PER_SEC);
  while (self->loop.iterations == iterations &&
      g_get_monotonic_time () < deadline)
  {
    g_usleep (1000);
  }
  g_assert_cmpuint (self->loop.iterations, !=, iterations);
}

static void
cache_worker_await_waiting (CacheWorker * self)
{
  gint64 deadline;

  deadline = g_get_monotonic_time () + (5 * G_USEC_PER_SEC);
  while (!cache_worker_is_waiting (self) &&
      g_get_monotonic_time () < deadline)
  {
    g_usleep (1000);
  }
  g_assert_true (cache_worker_is_waiting (self));
}

static gboolean
cache_worker_is_waiting (CacheWorker * self)
{
  GumThreadDetails details;

  details.id = self->loop.thread_id;
  details.state = GUM_THREAD_RUNNING;
  gum_process_enumerate_threads (capture_thread_state, &details,
      GUM_THREAD_FLAGS_STATE);

  return details.state == GUM_THREAD_WAITING;
}

static gboolean
capture_thread_state (const GumThreadDetails * details,
                      gpointer user_data)
{
  GumThreadDetails * captured = user_data;

  if (details->id != captured->id)
    return TRUE;

  captured->state = details->state;

  return FALSE;
}

static void
cache_worker_stop (CacheWorker * self)
{
  self->loop.stop = TRUE;
  wait_loop_wake (&self->loop);
  g_thread_join (self->thread);

  wait_loop_clear (&self->loop);
}

static gpointer
run_cache_worker (gpointer data)
{
  CacheWorker * self = data;

  self->loop.thread_id = gum_process_get_current_thread_id ();

  serve_cache_workloads (self);

  return NULL;
}

STALKED_CODE static void
serve_cache_workloads (CacheWorker * self)
{
  while (TRUE)
  {
    wait_loop_wait (&self->loop);
    if (self->loop.stop)
      break;

    self->result = cache_workload (CACHE_WORKLOAD_ITERATIONS);
    self->loop.iterations++;
  }
}

static guint64
run_exclusive_workload (const gchar * cache_dir,
                        gsize journal_threshold,
                        GumStalkerTransformer * transformer,
                        GumEventSink * sink,
                        guint32 abort)
{
  volatile guint iterations = EXCLUSIVE_WORKLOAD_ITERATIONS;
  guint64 result;
  GumStalker * stalker;

  stalker = make_cache_stalker (cache_dir, journal_threshold);

#ifndef HAVE_WINDOWS
  alarm (EXCLUSIVE_WORKLOAD_TIMEOUT);
#endif
  gum_stalker_follow_me (stalker, transformer, sink);
  result = exclusive_workload (iterations, abort);
  gum_stalker_unfollow_me (stalker);
#ifndef HAVE_WINDOWS
  alarm (0);
#endif

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);

  return result;
}

STALKED_CODE static guint64
exclusive_workload (guint n,
                    guint32 abort)
{
  guint64 value = 0;
  guint i;

  for (i = 0; i != n; i++)
    exclusive_increment (&value, abort);

  return value;
}

#ifdef _MSC_VER

# pragma section (".stalked$x", read, execute)

__declspec (allocate (".stalked$x"))
static const guint32 exclusive_increment_code[] = {
  GUINT32_TO_LE (0xc85f7c08), /* 1: ldxr x8, [x0]     */
  GUINT32_TO_LE (0x14000001), /*    b 2f              */
  GUINT32_TO_LE (0x91000508), /* 2: add x8, x8, #1    */
  GUINT32_TO_LE (0x14000001), /*    b 3f              */
  GUINT32_TO_LE (0x35000081), /* 3: cbnz w1, 4f       */
  GUINT32_TO_LE (0xc8097c08), /*    stxr w9, x8, [x0] */
  GUINT32_TO_LE (0x35ffff49), /*    cbnz w9, 1b       */
  GUINT32_TO_LE (0x14000002), /*    b 5f              */
  GUINT32_TO_LE (0xd5033f5f), /* 4: clrex             */
  GUINT32_TO_LE (0xd65f03c0)  /* 5: ret               */
};

STALKED_CODE static void
exclusive_increment (guint64 * value,
                     guint32 abort)
{
  void (* increment) (guint64 * value, guint32 abort) =
      GUM_POINTER_TO_FUNCPTR (void (*) (guint64 *, guint32),
          exclusive_increment_code);

  increment (value, abort);
}

#else

STALKED_CODE static void
exclusive_increment (guint64 * value,
                     guint32 abort)
{
  guint64 scratch;
  guint32 failed;

  asm volatile (
      "1:\n\t"
      "ldxr %0, [%2]\n\t"
      "b 2f\n\t"
      "2:\n\t"
      "add %0, %0, #1\n\t"
      "b 3f\n\t"
      "3:\n\t"
      "cbnz %w3, 4f\n\t"
      "stxr %w1, %0, [%2]\n\t"
      "cbnz %w1, 1b\n\t"
      "b 5f\n\t"
      "4:\n\t"
      "clrex\n\t"
      "5:\n\t"
      : "=&r" (scratch), "=&r" (failed)
      : "r" (value), "r" (abort)
      : "memory");
}

#endif

STALKED_CODE static guint
return_site_workload (guint n)
{
  static guint (* volatile leaf) (guint x) = return_site_leaf;
  guint acc = 0;
  guint i;

  for (i = 0; i != n; i++)
  {
    acc = leaf (acc);
    acc = leaf (acc);
    acc = leaf (acc);
    acc = leaf (acc);
    acc = leaf (acc);
    acc = leaf (acc);
    acc = leaf (acc);
    acc = leaf (acc);
    acc = leaf (acc);
    acc = leaf (acc);
    acc = leaf (acc);
    acc = leaf (acc);
    acc = leaf (acc);
    acc = leaf (acc);
    acc = leaf (acc);
    acc = leaf (acc);
  }

  return acc;
}

STALKED_CODE static guint
return_site_leaf (guint x)
{
  return x + 1;
}

STALKED_CODE static guint
indirect_branch_workload (guint n)
{
  static guint (* volatile leaves[]) (guint x) =
  {
    indirect_branch_add,
    indirect_branch_mul,
    indirect_branch_xor,
    indirect_branch_rotate,
  };
  const guint n_leaves = G_N_ELEMENTS (leaves);
  guint acc = 0;
  guint i;

  for (i = 0; i != n * n_leaves; i++)
  {
    acc = leaves[i % n_leaves] (acc);
    acc = indirect_branch_tail_call (leaves[(i + 1) % n_leaves], acc);
  }

  return acc;
}

STALKED_CODE static guint
indirect_branch_tail_call (guint (* leaf) (guint x),
                           guint x)
{
  return leaf (x);
}

STALKED_CODE static guint
indirect_branch_add (guint x)
{
  return x + 1;
}

STALKED_CODE static guint
indirect_branch_mul (guint x)
{
  return x * 3;
}

STALKED_CODE static guint
indirect_branch_xor (guint x)
{
  return x ^ 0x5a5a;
}

STALKED_CODE static guint
indirect_branch_rotate (guint x)
{
  return (x << 7) | (x >> 25);
}

static void
count_leaf_call (GumInvocationContext * ic,
                 gpointer user_data)
{
  guint * n_calls = user_data;

  (*n_calls)++;
}

static void
assert_cache_growth (goffset size_before,
                     goffset size_after,
                     guint n_transforms)
{
  if (n_transforms == 0)
    g_assert_cmpint (size_after, ==, size_before);
  else
    g_assert_cmpint (size_after - size_before, <=, size_before / 4);
}

static gchar *
make_cache_dir (void)
{
  gchar * cache_dir;

  cache_dir = g_dir_make_tmp ("gum-stalker-cache-XXXXXX", NULL);
  g_assert_nonnull (cache_dir);

  return cache_dir;
}

static GumStalker *
make_cache_stalker (const gchar * cache_dir,
                    gsize journal_threshold)
{
  GumStalker * stalker;

  stalker = gum_stalker_new ();
  test_util_exclude_runner_code (stalker);
  _gum_stalker_set_cache_journal_threshold (stalker, journal_threshold);
  _gum_stalker_set_cache_load_mode (stalker, cache_load_mode);
  g_assert_true (gum_stalker_set_cache_dir (stalker, cache_dir, NULL));

  return stalker;
}

static void
remove_cache_dir (gchar * cache_dir)
{
  GDir * dir;
  const gchar * name;

  dir = g_dir_open (cache_dir, 0, NULL);
  while ((name = g_dir_read_name (dir)) != NULL)
  {
    gchar * path = g_build_filename (cache_dir, name, NULL);

    g_assert_cmpint (g_unlink (path), ==, 0);
    g_free (path);
  }
  g_dir_close (dir);

  g_assert_cmpint (g_rmdir (cache_dir), ==, 0);
  g_free (cache_dir);
}

static void
remove_cache_records (const gchar * cache_dir)
{
  remove_cache_files (cache_dir, CACHE_RECORDS_SUFFIX);
}

static void
clear_cache_dir (const gchar * cache_dir)
{
  remove_cache_files (cache_dir, "");
}

static void
remove_cache_files (const gchar * cache_dir,
                    const gchar * suffix)
{
  GDir * dir;
  const gchar * name;

  dir = g_dir_open (cache_dir, 0, NULL);
  while ((name = g_dir_read_name (dir)) != NULL)
  {
    gchar * path;

    if (!g_str_has_suffix (name, suffix))
      continue;

    path = g_build_filename (cache_dir, name, NULL);
    g_assert_cmpint (g_unlink (path), ==, 0);
    g_free (path);
  }
  g_dir_close (dir);
}

static gboolean
is_current_cache_file (const gchar * cache_dir,
                       const gchar * name,
                       const gchar * suffix)
{
  gboolean current;
  gchar * prefix;
  guint64 generation;
  GDir * dir;
  const gchar * other;

  if (!parse_cache_file_name (name, suffix, &prefix, &generation))
    return FALSE;

  current = TRUE;

  dir = g_dir_open (cache_dir, 0, NULL);
  while (current && (other = g_dir_read_name (dir)) != NULL)
  {
    gchar * other_prefix;
    guint64 other_generation;

    if (!parse_cache_file_name (other, suffix, &other_prefix,
        &other_generation))
    {
      continue;
    }

    current = strcmp (other_prefix, prefix) != 0 ||
        other_generation <= generation;

    g_free (other_prefix);
  }
  g_dir_close (dir);

  g_free (prefix);

  return current;
}

static gboolean
parse_cache_file_name (const gchar * name,
                       const gchar * suffix,
                       gchar ** prefix,
                       guint64 * generation)
{
  const gchar * dot, * end;
  gchar * digits_end;

  if (!g_str_has_suffix (name, suffix))
    return FALSE;

  dot = strchr (name, '.');
  end = name + strlen (name) - strlen (suffix);
  if (dot == end)
    return FALSE;

  *generation = g_ascii_strtoull (dot + 1, &digits_end, 10);
  if (digits_end != end)
    return FALSE;

  *prefix = g_strndup (name, dot - name);

  return TRUE;
}

static gchar *
make_cache_file_key (const gchar * name)
{
  return g_strndup (name, strchr (name, '.') - name);
}

static gchar *
get_cache_file_prefix (const gchar * path)
{
  return g_strndup (path, strchr (strrchr (path, G_DIR_SEPARATOR), '.') - path);
}

static gchar *
make_cache_file_path (const gchar * prefix,
                      guint64 generation,
                      const gchar * suffix)
{
  return g_strdup_printf ("%s.%" G_GUINT64_FORMAT "%s", prefix, generation,
      suffix);
}

static guint
read_cache_head (const gchar * path,
                 CacheHeadSlot * current)
{
  guint current_index, i;
  gchar * contents;
  gsize size;

  g_assert_true (g_file_get_contents (path, &contents, &size, NULL));
  g_assert_cmpuint (size, >=, CACHE_HEAD_N_SLOTS * CACHE_HEAD_SLOT_STRIDE);

  current_index = CACHE_HEAD_N_SLOTS;
  for (i = 0; i != CACHE_HEAD_N_SLOTS; i++)
  {
    CacheHeadSlot slot;

    memcpy (&slot, contents + (i * CACHE_HEAD_SLOT_STRIDE), sizeof (slot));
    if (!cache_head_slot_is_valid (&slot))
      continue;

    if (current_index == CACHE_HEAD_N_SLOTS || slot.seq > current->seq)
    {
      *current = slot;
      current_index = i;
    }
  }
  g_assert_cmpuint (current_index, !=, CACHE_HEAD_N_SLOTS);

  g_free (contents);

  return current_index;
}

static void
set_cache_head (const gchar * path,
                guint64 generation,
                const guint8 * image_id)
{
  CacheHeadSlot slot;
  guint current_index;

  current_index = read_cache_head (path, &slot);

  slot.seq++;
  slot.generation = generation;
  slot.oldest_generation = MIN (slot.oldest_generation, generation);
  if (image_id != NULL)
    memcpy (slot.image_id, image_id, sizeof (slot.image_id));
  else
    memset (slot.image_id, 0, sizeof (slot.image_id));

  write_cache_head_slot (path, current_index ^ 1, &slot);
}

static void
write_cache_head_slot (const gchar * path,
                       guint index,
                       CacheHeadSlot * slot)
{
  slot->checksum = compute_cache_checksum (slot,
      G_STRUCT_OFFSET (CacheHeadSlot, checksum));

  write_file_at (path, index * CACHE_HEAD_SLOT_STRIDE, slot,
      sizeof (CacheHeadSlot));
}

static void
write_file_at (const gchar * path,
               goffset offset,
               gconstpointer data,
               gsize size)
{
  FILE * file;

  file = g_fopen (path, "r+b");
  g_assert_nonnull (file);
  g_assert_cmpint (fseek (file, offset, SEEK_SET), ==, 0);
  g_assert_cmpuint (fwrite (data, 1, size, file), ==, size);
  g_assert_cmpint (fclose (file), ==, 0);
}

static gboolean
cache_head_slot_is_valid (const CacheHeadSlot * slot)
{
  return slot->magic == CACHE_HEAD_MAGIC &&
      slot->version == CACHE_HEAD_VERSION &&
      slot->checksum == compute_cache_checksum (slot,
        G_STRUCT_OFFSET (CacheHeadSlot, checksum));
}

static guint64
compute_cache_checksum (gconstpointer data,
                        gsize size)
{
  const guint8 * cursor = data;
  const guint8 * end = cursor + size;
  guint64 hash = G_GUINT64_CONSTANT (0xcbf29ce484222325);
  const guint64 prime = G_GUINT64_CONSTANT (0x100000001b3);

  for (; end - cursor >= 8; cursor += 8)
  {
    guint64 word;

    memcpy (&word, cursor, sizeof (word));
    hash = (hash ^ word) * prime;
    hash ^= hash >> 29;
  }

  for (; cursor != end; cursor++)
    hash = (hash ^ *cursor) * prime;

  return hash ^ size;
}

static gchar *
find_cache_prefix (const gchar * cache_dir,
                   gconstpointer code)
{
  gchar * path, * prefix;
  guint64 real_offset;

  path = find_cache_image_with_code (cache_dir, code, &real_offset);
  prefix = get_cache_file_prefix (path);
  g_free (path);

  return prefix;
}

static guint64
read_cache_generation (const gchar * prefix)
{
  gchar * head_path;
  CacheHeadSlot slot;

  head_path = g_strconcat (prefix, CACHE_HEAD_SUFFIX, NULL);
  read_cache_head (head_path, &slot);
  g_free (head_path);

  return slot.generation;
}

static void
assert_cache_generation_exists (const gchar * prefix,
                                guint64 generation,
                                gboolean exists)
{
  gchar * image_path, * journal_path;

  image_path = make_cache_file_path (prefix, generation, CACHE_IMAGE_SUFFIX);
  journal_path = make_cache_file_path (prefix, generation,
      CACHE_RECORDS_SUFFIX);

  g_assert_true (g_file_test (image_path, G_FILE_TEST_EXISTS) == exists);
  g_assert_true (g_file_test (journal_path, G_FILE_TEST_EXISTS) == exists);

  g_free (journal_path);
  g_free (image_path);
}

static void
pad_current_cache_journal (const gchar * prefix)
{
  guint64 generation;
  gchar * image_path, * journal_path;
  GStatBuf st;

  generation = read_cache_generation (prefix);
  image_path = make_cache_file_path (prefix, generation, CACHE_IMAGE_SUFFIX);
  journal_path = make_cache_file_path (prefix, generation,
      CACHE_RECORDS_SUFFIX);

  g_assert_cmpint (g_stat (image_path, &st), ==, 0);
  pad_cache_journal (journal_path, st.st_size);

  g_free (journal_path);
  g_free (image_path);
}

static void
damage_cache_head_slot (const gchar * path,
                        guint index)
{
  const goffset offset = (index * CACHE_HEAD_SLOT_STRIDE) +
      G_STRUCT_OFFSET (CacheHeadSlot, generation);
  guint8 value;

  read_file_at (path, offset, &value, sizeof (value));
  value ^= 0xff;
  write_file_at (path, offset, &value, sizeof (value));
}

static void
read_file_at (const gchar * path,
              goffset offset,
              gpointer buffer,
              gsize size)
{
  FILE * file;

  file = g_fopen (path, "rb");
  g_assert_nonnull (file);
  g_assert_cmpint (fseek (file, offset, SEEK_SET), ==, 0);
  g_assert_cmpuint (fread (buffer, 1, size, file), ==, size);
  g_assert_cmpint (fclose (file), ==, 0);
}

static goffset
tear_cache_journal (const gchar * path)
{
  CacheRecordsHeader header;
  guint8 garbage[4096];

  read_cache_journal_header (path, &header);
  memset (garbage, 0xa5, sizeof (garbage));

  write_file_at (path, header.committed_size, garbage, sizeof (garbage));

  return header.committed_size;
}

static guint
count_journal_records_after (const gchar * path,
                             goffset offset)
{
  CacheRecordsHeader header;
  GHashTable * keys;
  guint n;

  read_cache_journal_header (path, &header);
  keys = collect_cache_journal_keys (path, offset, header.committed_size);
  n = g_hash_table_size (keys);
  g_hash_table_unref (keys);

  return n;
}

static void
read_cache_journal_header (const gchar * path,
                           CacheRecordsHeader * header)
{
  read_file_at (path, 0, header, sizeof (CacheRecordsHeader));
}

static GHashTable *
collect_cache_journal_keys (const gchar * path,
                            guint64 start,
                            guint64 end)
{
  GHashTable * keys;
  gchar * contents;
  guint64 offset;

  keys = g_hash_table_new (NULL, NULL);

  g_assert_true (g_file_get_contents (path, &contents, NULL, NULL));

  for (offset = start; offset != end; )
  {
    const CacheRecordHeader * record =
        (const CacheRecordHeader *) (contents + offset);

    if (record->magic == CACHE_RECORD_MAGIC)
    {
      g_hash_table_add (keys, GSIZE_TO_POINTER (record->key));
      offset += sizeof (CacheRecordHeader) + GUM_ALIGN_SIZE (record->size, 8);
    }
    else if (record->magic == CACHE_INDEX_MAGIC)
    {
      const CacheIndexHeader * index = (const CacheIndexHeader *) record;

      offset += sizeof (CacheIndexHeader) +
          (index->n_entries * sizeof (CacheIndexEntry));
    }
    else
    {
      g_assert_cmphex (record->magic, ==, 0);
      offset += sizeof (guint64);
    }
  }

  g_free (contents);

  return keys;
}

static GHashTable *
collect_cache_residue_keys (const gchar * path)
{
  CacheRecordsHeader header;

  read_cache_journal_header (path, &header);

  return collect_cache_journal_keys (path, sizeof (header),
      header.residue_size);
}

static GHashTable *
collect_cache_appended_keys (const gchar * path)
{
  CacheRecordsHeader header;

  read_cache_journal_header (path, &header);

  return collect_cache_journal_keys (path, header.residue_size,
      header.committed_size);
}

static void
append_cache_record (const gchar * path,
                     guint64 key,
                     gconstpointer data,
                     gsize size)
{
  CacheRecordsHeader header;
  gchar * contents;
  CacheRecordHeader record;
  guint8 body[64];
  CacheIndexHeader index;
  CacheIndexEntry entry;
  guint64 index_position;

  g_assert_cmpuint (size, <=, sizeof (body));

  g_assert_true (g_file_get_contents (path, &contents, NULL, NULL));
  memcpy (&header, contents, sizeof (header));

  record.magic = CACHE_RECORD_MAGIC;
  record.size = size;
  record.key = key;
  record.checksum = compute_cache_checksum (data, size);
  memset (body, 0, sizeof (body));
  memcpy (body, data, size);

  entry.key = key;
  entry.position = header.committed_size;
  index_position = entry.position + sizeof (record) + GUM_ALIGN_SIZE (size, 8);

  memset (&index, 0, sizeof (index));
  index.magic = CACHE_INDEX_MAGIC;
  index.n_entries = 1;
  index.previous = header.last_index;
  if (header.last_index != 0)
  {
    index.depth = ((const CacheIndexHeader *)
        (contents + header.last_index))->depth + 1;
  }
  index.checksum = compute_cache_checksum (&entry, sizeof (entry));

  header.last_index = index_position;
  header.committed_size = index_position + sizeof (index) + sizeof (entry);

  write_file_at (path, entry.position, &record, sizeof (record));
  write_file_at (path, entry.position + sizeof (record), body,
      GUM_ALIGN_SIZE (size, 8));
  write_file_at (path, index_position, &index, sizeof (index));
  write_file_at (path, index_position + sizeof (index), &entry,
      sizeof (entry));
  write_file_at (path, 0, &header, sizeof (header));

  g_free (contents);
}

static void
test_unusable_head_image (CacheHeadDamageFunc damage)
{
  gchar * cache_dir;
  guint expected_result, n_transforms_first, n_transforms_second,
      n_transforms_third;
  GumStalkerTransformer * transformer;
  gchar * prefix;
  guint64 published;

  cache_dir = make_cache_dir ();
  expected_result = cache_workload (CACHE_WORKLOAD_ITERATIONS);

  n_transforms_first = 0;
  transformer = make_counting_transformer (&n_transforms_first, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_object_unref (transformer);

  prefix = find_cache_prefix (cache_dir, cache_workload_leaf);
  published = read_cache_generation (prefix);
  damage (prefix);

  n_transforms_second = 0;
  transformer = make_counting_transformer (&n_transforms_second, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_object_unref (transformer);
  g_assert_cmpuint (read_cache_generation (prefix), ==, published + 1);

  n_transforms_third = 0;
  transformer = make_counting_transformer (&n_transforms_third, TRUE);
  g_assert_cmpuint (run_cache_workload_keeping_images (cache_dir, transformer,
      NULL), ==, expected_result);
  g_object_unref (transformer);

  g_assert_cmpuint (n_transforms_first, >, 0);
  g_assert_cmpuint (n_transforms_second, >, n_transforms_first / 10);
  g_assert_cmpuint (n_transforms_third, <=, n_transforms_first / 10);

  g_free (prefix);
  remove_cache_dir (cache_dir);
}

static void
remove_current_cache_image (const gchar * prefix)
{
  gchar * path;

  path = make_cache_file_path (prefix, read_cache_generation (prefix),
      CACHE_IMAGE_SUFFIX);
  g_assert_cmpint (g_unlink (path), ==, 0);
  g_free (path);
}

static void
mismatch_current_cache_image_id (const gchar * prefix)
{
  gchar * head_path;
  guint8 bogus_id[16];

  head_path = g_strconcat (prefix, CACHE_HEAD_SUFFIX, NULL);
  memset (bogus_id, 0x5a, sizeof (bogus_id));
  set_cache_head (head_path, read_cache_generation (prefix), bogus_id);
  g_free (head_path);
}

static void
damage_cache_images (const gchar * cache_dir)
{
  guint n_damaged = 0;
  GDir * dir;
  const gchar * name;

  dir = g_dir_open (cache_dir, 0, NULL);
  while ((name = g_dir_read_name (dir)) != NULL)
  {
    gchar * path;
    const guint32 bogus_size = G_MAXUINT32 & ~0xfff;

    if (!is_current_cache_file (cache_dir, name, CACHE_IMAGE_SUFFIX))
      continue;

    path = g_build_filename (cache_dir, name, NULL);
    write_file_at (path, locate_cache_image_header (path) +
        G_STRUCT_OFFSET (CacheImageHeader,
          sections[CACHE_IMAGE_SECTION_CODE].size),
        &bogus_size, sizeof (bogus_size));
    g_free (path);

    n_damaged++;
  }
  g_dir_close (dir);

  g_assert_cmpuint (n_damaged, >, 0);
}

static goffset
locate_cache_image_header (const gchar * path)
{
  goffset offset;

  offset = locate_cache_image_table (path, "header", NULL);
  g_assert_cmpint (offset, !=, -1);

  return offset;
}

static goffset
locate_cache_image_table (const gchar * path,
                          const gchar * name,
                          gsize * size)
{
  goffset offset = -1;
  gchar * section_name;
#ifdef HAVE_DARWIN
  GumMachoModule * module;
  GumMachoSectionDetails details;

  section_name = g_strconcat ("__", name, NULL);
  module = load_cache_image (path);
  if (find_cache_image_section (module,
      (strcmp (name, "header") == 0) ? "__TEXT" : "__GUM_TABLES",
      section_name, &details))
  {
    offset = details.file_offset;
    if (size != NULL)
      *size = details.size;
  }
#else
  GumElfModule * module;
  GumElfSectionDetails details;

  section_name = g_strconcat (".gum.", name, NULL);
  module = load_cache_image (path);
  if (find_cache_image_section (module, section_name, &details))
  {
    offset = details.offset;
    if (size != NULL)
      *size = details.size;
  }
#endif
  g_object_unref (module);
  g_free (section_name);

  return offset;
}

static gchar *
find_cache_image_with_code (const gchar * cache_dir,
                            gconstpointer code,
                            guint64 * real_offset)
{
  gchar * found = NULL;
  GumAddress address;
  GumModule * module;
  GDir * dir;
  const gchar * name;

  address = GUM_ADDRESS (gum_strip_code_pointer ((gpointer) code));
  module = gum_process_find_module_by_address (address);
  g_assert_nonnull (module);
  *real_offset = address - gum_module_get_range (module)->base_address;
  g_object_unref (module);

  dir = g_dir_open (cache_dir, 0, NULL);
  while (found == NULL && (name = g_dir_read_name (dir)) != NULL)
  {
    gchar * path;
    CacheImageView view;
    guint index;

    if (!is_current_cache_file (cache_dir, name, CACHE_IMAGE_SUFFIX))
      continue;

    path = g_build_filename (cache_dir, name, NULL);
    cache_image_view_open (&view, path);
    if (cache_image_view_find_block (&view, *real_offset, &index))
      found = g_steal_pointer (&path);
    cache_image_view_close (&view);
    g_free (path);
  }
  g_dir_close (dir);

  g_assert_nonnull (found);

  return found;
}

static void
run_late_link_workload (const gchar * cache_dir,
                        LateLinkRun * run)
{
  volatile guint iterations = CACHE_WORKLOAD_ITERATIONS;
  GumModule * module;
  GumStalkerTransformer * inner, * transformer;
  GumTestStalkerObserver * observer;
  GumEventSink * sink = NULL;
  GumStalker * stalker;
  DoorHammer hammer;
  guint i;
  guint n_transforms_before;
  guint64 n_static_branches_before;

  run->cache_dir = cache_dir;
  module = gum_process_find_module_by_address (
      GUM_ADDRESS (gum_strip_code_pointer (cache_workload)));
  run->unit_base = gum_module_get_range (module)->base_address;
  g_object_unref (module);

  inner = gum_stalker_transformer_make_from_callback (
      leave_uncacheable_and_keep, run, NULL);
  transformer = gum_stalker_transformer_make_cacheable (inner,
      "leave-uncacheable-and-keep", NULL, 0, GUM_STALKER_USER_DATA_EMBEDDED,
      NULL, NULL, NULL);
  g_object_unref (inner);
  observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);
  if (run->compile_events)
  {
    sink = gum_fake_event_sink_new ();
    GUM_FAKE_EVENT_SINK (sink)->mask = GUM_COMPILE;
  }

  stalker = make_cache_stalker (cache_dir, CACHE_BUILD_IMAGES);

  gum_stalker_follow_me (stalker, transformer, sink);
  gum_stalker_set_observer (stalker, GUM_STALKER_OBSERVER (observer));
  run->result = cache_workload (iterations);
  if (run->midway != NULL)
    g_thread_join (g_thread_new ("stalker-test-midway", run->midway, run));
  if (run->invalidate_leaf)
    gum_stalker_invalidate (stalker, cache_workload_leaf);
  if (run->hammer_leaf)
  {
    start_door_hammer (&hammer, stalker);
    for (i = 0;
        i < CACHE_DOOR_STRESS_PASSES ||
        g_atomic_int_get (&hammer.n_invalidations) <
          CACHE_DOOR_STRESS_INVALIDATIONS;
        i++)
    {
      g_assert_cmpuint (cache_workload (iterations), ==, run->result);
    }
    stop_door_hammer (&hammer, run);
  }
  n_transforms_before = run->n_transforms;
  n_static_branches_before = observer->n_static_branches;
  run->result = cache_workload (iterations);
  run->n_second_pass_transforms = run->n_transforms - n_transforms_before;
  run->n_second_pass_static_branches =
      observer->n_static_branches - n_static_branches_before;
  gum_stalker_deactivate (stalker);
  _gum_stalker_enumerate_current_cache_spans (inspect_cache_span, run);
  gum_stalker_set_observer (stalker, NULL);
  gum_stalker_unfollow_me (stalker);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);
  g_clear_object (&sink);
  g_object_unref (observer);
  g_object_unref (transformer);
}

static void
start_door_hammer (DoorHammer * hammer,
                   GumStalker * stalker)
{
  hammer->stalker = stalker;
  hammer->target = gum_process_get_current_thread_id ();
  hammer->stop = FALSE;
  hammer->n_invalidations = 0;
  hammer->gate_visits_before = _gum_stalker_get_entry_gate_visits (stalker);
  hammer->thread =
      g_thread_new ("stalker-test-door-hammer", hammer_leaf, hammer);
}

static gpointer
hammer_leaf (gpointer data)
{
  DoorHammer * hammer = data;

  while (!g_atomic_int_get (&hammer->stop))
  {
    gum_stalker_invalidate_for_thread (hammer->stalker, hammer->target,
        cache_workload_leaf);
    g_atomic_int_inc (&hammer->n_invalidations);
  }

  return NULL;
}

static void
stop_door_hammer (DoorHammer * hammer,
                  LateLinkRun * run)
{
  g_atomic_int_set (&hammer->stop, TRUE);
  g_thread_join (hammer->thread);

  run->n_hammer_invalidations = hammer->n_invalidations;
  run->n_hammer_gate_visits = _gum_stalker_get_entry_gate_visits (
      hammer->stalker) - hammer->gate_visits_before;
}

static void
leave_uncacheable_and_keep (GumStalkerIterator * iterator,
                            GumStalkerOutput * output,
                            gpointer user_data)
{
  LateLinkRun * run = user_data;
  const cs_insn * insn;
  gboolean is_first = TRUE;

  run->n_transforms++;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (is_first && !run->cache_everything &&
        GSIZE_TO_POINTER (insn->address) ==
        gum_strip_code_pointer (cache_workload_uncacheable))
    {
      run->n_uncacheable_transforms++;
      gum_stalker_iterator_mark_uncacheable (iterator);
    }
    is_first = FALSE;

    gum_stalker_iterator_keep (iterator);
  }
}

static gboolean
inspect_cache_span (const GumStalkerCacheSpanDetails * details,
                    gpointer user_data)
{
  LateLinkRun * run = user_data;

  if (details->unit_base != run->unit_base)
    return TRUE;

  if (run->n_spans == 0)
    run->first_code = details->code;
  run->n_spans++;
  if (details->mapped)
    run->n_mapped_spans++;

  if (run->view != NULL)
    compare_cache_span_with_file (details, run);

  return TRUE;
}

static void
compare_cache_span_with_file (const GumStalkerCacheSpanDetails * details,
                              LateLinkRun * run)
{
  const CacheImageView * view = run->view;
  const guint32 page_size = view->header->page_size;
  guint32 offset;

  for (offset = 0; offset != details->size; offset += page_size)
  {
    const guint32 location = details->code_offset + offset;
    const guint32 * loaded, * file;
    guint i;

    if (cache_image_view_has_data_at (view, location, page_size))
      continue;
    run->n_code_pages++;

    loaded = (const guint32 *) ((const guint8 *) details->code + offset);
    if (details->mapped && count_private_pages (loaded, page_size) != 0)
      run->n_private_code_pages++;

    file = (const guint32 *) (view->code + location);
    for (i = 0; i != page_size / sizeof (guint32); i++)
    {
      if (loaded[i] != file[i])
        run->n_differing_words++;
    }
  }
}

#if defined (HAVE_WINDOWS)

static guint
count_private_pages (gconstpointer start,
                     gsize size)
{
  guint n = 0;
  const gsize page_size = gum_query_page_size ();
  BOOL (WINAPI * query_working_set_ex) (HANDLE process, PVOID pv, DWORD cb);
  gsize offset;

  query_working_set_ex = GSIZE_TO_POINTER (GetProcAddress (
      GetModuleHandleW (L"kernel32.dll"), "K32QueryWorkingSetEx"));

  for (offset = 0; offset != size; offset += page_size)
  {
    PSAPI_WORKING_SET_EX_INFORMATION page;

    page.VirtualAddress = (guint8 *) start + offset;
    g_assert_true (query_working_set_ex (GetCurrentProcess (), &page,
        sizeof (page)));
    if (page.VirtualAttributes.Valid && !page.VirtualAttributes.Shared)
      n++;
  }

  return n;
}

#elif defined (HAVE_DARWIN)

static guint
count_private_pages (gconstpointer start,
                     gsize size)
{
  guint n = 0;
  const gsize page_size = gum_query_page_size ();
  gchar * vec;
  gsize i;

  vec = g_malloc (size / page_size);
  g_assert_cmpint (mincore ((gpointer) start, size, vec), ==, 0);

  for (i = 0; i != size / page_size; i++)
  {
    if ((vec[i] & MINCORE_INCORE) != 0 && (vec[i] & MINCORE_ANONYMOUS) != 0)
      n++;
  }

  g_free (vec);

  return n;
}

#else

static guint
count_private_pages (gconstpointer start,
                     gsize size)
{
  guint n = 0;
  const gsize page_size = gum_query_page_size ();
  gint fd;
  gsize offset;

  fd = open ("/proc/self/pagemap", O_RDONLY);
  g_assert_cmpint (fd, !=, -1);

  for (offset = 0; offset != size; offset += page_size)
  {
    guint64 entry;

    g_assert_cmpint (pread (fd, &entry, sizeof (entry),
        (GPOINTER_TO_SIZE (start) + offset) / page_size * sizeof (entry)), ==,
        sizeof (entry));
    if ((entry & PAGEMAP_PRESENT) != 0 && (entry & PAGEMAP_FILE) == 0)
      n++;
  }

  close (fd);

  return n;
}

#endif

static gboolean
cache_spans_should_map (const gchar * cache_dir)
{
  return cache_load_mode == GUM_STALKER_CACHE_LOAD_AUTOMATIC &&
      16384 % gum_query_page_size () == 0 &&
      probe_private_executable_mapping (cache_dir);
}

#if defined (HAVE_WINDOWS)

static gboolean
probe_private_executable_mapping (const gchar * cache_dir)
{
  gboolean mapped;
  const gsize size = 16384;
  gchar * path, * content;
  WCHAR * wide_path;
  HANDLE file, mapping;
  gpointer view;

  path = g_build_filename (cache_dir, "probe", NULL);
  content = g_malloc0 (size);
  g_assert_true (g_file_set_contents (path, content, size, NULL));
  g_free (content);

  wide_path = g_utf8_to_utf16 (path, -1, NULL, NULL, NULL);
  file = CreateFileW (wide_path, GENERIC_READ | GENERIC_EXECUTE,
      FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  g_free (wide_path);
  g_assert_true (file != INVALID_HANDLE_VALUE);

  mapping = CreateFileMappingW (file, NULL, PAGE_EXECUTE_WRITECOPY, 0, 0,
      NULL);
  view = (mapping != NULL)
      ? MapViewOfFile (mapping, FILE_MAP_COPY | FILE_MAP_EXECUTE, 0, 0, size)
      : NULL;
  mapped = view != NULL;

  if (mapped)
    UnmapViewOfFile (view);
  if (mapping != NULL)
    CloseHandle (mapping);
  CloseHandle (file);

  g_assert_cmpint (g_unlink (path), ==, 0);
  g_free (path);

  return mapped;
}

#elif defined (HAVE_DARWIN)

static gboolean
probe_private_executable_mapping (const gchar * cache_dir)
{
  gboolean mapped;
  const gsize size = gum_query_page_size ();
  GumModule * module;
  gint fd;
  gpointer view;

  module = gum_process_get_main_module ();
  fd = open (gum_module_get_path (module), O_RDONLY);
  g_assert_cmpint (fd, !=, -1);

  view = mmap (NULL, size, PROT_READ, MAP_PRIVATE, fd, 0);
  g_assert_true (view != MAP_FAILED);

  mapped = mprotect (view, size, PROT_READ | PROT_EXEC) == 0;

  munmap (view, size);
  close (fd);

  return mapped;
}

#else

static gboolean
probe_private_executable_mapping (const gchar * cache_dir)
{
  gboolean mapped;
  const gsize size = 16384;
  gchar * path, * content;
  gint fd;
  gpointer view;

  path = g_build_filename (cache_dir, "probe", NULL);
  content = g_malloc0 (size);
  g_assert_true (g_file_set_contents (path, content, size, NULL));
  g_free (content);

  fd = open (path, O_RDONLY);
  g_assert_cmpint (fd, !=, -1);

  view = mmap (NULL, size, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
  mapped = view != MAP_FAILED;

  if (mapped)
    munmap (view, size);
  close (fd);

  g_assert_cmpint (g_unlink (path), ==, 0);
  g_free (path);

  return mapped;
}

#endif

static gpointer
run_peer_late_link_workload (gpointer data)
{
  LateLinkRun * run = data;

  run_late_link_workload (run->cache_dir, run->peer);

  return NULL;
}

static gpointer
run_peer_map_helper (gpointer data)
{
  LateLinkRun * run = data;
  LateLinkRun * peer = run->peer;
  gchar ** envp;
  gchar * output;
  const gchar * line;

  envp = g_get_environ ();
  envp = g_environ_setenv (envp, CACHE_HELPER_MAP_ENV, run->cache_dir, TRUE);

  output = run_test_helper ("/Core/Stalker/Cache/cache_map_helper", envp);

  line = strchr (output, '<');
  g_assert_nonnull (line);
  g_assert_cmpint (sscanf (line + 1, CACHE_MAP_HELPER_RESULT_FORMAT,
      &peer->result, &peer->n_spans, &peer->n_mapped_spans), ==, 3);

  g_free (output);
  g_strfreev (envp);

  return NULL;
}

static gpointer
replace_cache_generation (gpointer data)
{
  LateLinkRun * run = data;

  pad_current_cache_journal (run->prefix);
  run_late_link_workload (run->cache_dir, run->peer);
  run->generation_after_midway = read_cache_generation (run->prefix);

  return NULL;
}

static void
run_when_copying (CacheTestFunc func,
                  TestArm64StalkerFixture * fixture,
                  gconstpointer data)
{
  cache_load_mode = GUM_STALKER_CACHE_LOAD_COPY;
  func (fixture, data);
  cache_load_mode = GUM_STALKER_CACHE_LOAD_AUTOMATIC;
}

static guint64
build_far_exclusive_image (const gchar * cache_dir,
                           guint32 abort)
{
  volatile guint iterations = EXCLUSIVE_WORKLOAD_ITERATIONS;
  guint64 result;
  guint n_transforms;
  GumStalkerTransformer * transformer;
  GumStalker * stalker;

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);
  stalker = make_far_stalker (cache_dir);

  gum_stalker_follow_me (stalker, transformer, NULL);
  result = exclusive_workload (iterations, abort);
  gum_stalker_unfollow_me (stalker);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);
  g_object_unref (transformer);

  return result;
}

static void
assert_far_exclusive_run (const FarExclusiveRun * run,
                          const gchar * cache_dir)
{
  guint i;

  for (i = 0; i != G_N_ELEMENTS (run->results); i++)
    g_assert_cmpuint (run->results[i], ==, EXCLUSIVE_WORKLOAD_ITERATIONS);
  g_assert_cmpuint (run->gate_visits_before_last_pass, >, 0);
  g_assert_cmpuint (run->gate_visits_in_last_pass, ==, 0);
  g_assert_cmpuint (run->n_spans, >, 0);
  g_assert_cmpuint (run->n_mapped_spans, ==,
      cache_spans_should_map (cache_dir) ? run->n_spans : 0);
}

static void
run_far_exclusive_workload (const gchar * cache_dir,
                            FarExclusiveRun * run)
{
  volatile guint iterations = EXCLUSIVE_WORKLOAD_ITERATIONS;
  guint n_transforms;
  GumStalkerTransformer * transformer;
  GumStalker * stalker;
  gpointer add_block;

  n_transforms = 0;
  transformer = make_counting_transformer (&n_transforms, TRUE);
  stalker = make_far_stalker (cache_dir);
  add_block = find_exclusive_add_block ();

#ifndef HAVE_WINDOWS
  alarm (EXCLUSIVE_WORKLOAD_TIMEOUT);
#endif
  gum_stalker_follow_me (stalker, transformer, NULL);
  run->results[0] = exclusive_workload (iterations, FALSE);
  if (run->invalidate)
    gum_stalker_invalidate (stalker, add_block);
  run->results[1] = exclusive_workload (iterations, FALSE);
  run->gate_visits_before_last_pass =
      _gum_stalker_get_entry_gate_visits (stalker);
  run->results[2] = exclusive_workload (iterations, FALSE);
  gum_stalker_deactivate (stalker);
  run->gate_visits_in_last_pass =
      _gum_stalker_get_entry_gate_visits (stalker) -
      run->gate_visits_before_last_pass;
  _gum_stalker_enumerate_current_cache_spans (count_far_cache_span, run);
  gum_stalker_unfollow_me (stalker);
#ifndef HAVE_WINDOWS
  alarm (0);
#endif

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);
  g_object_unref (transformer);
}

static gboolean
count_far_cache_span (const GumStalkerCacheSpanDetails * details,
                      gpointer user_data)
{
  FarExclusiveRun * run = user_data;

  run->n_spans++;
  if (details->mapped)
    run->n_mapped_spans++;

  return TRUE;
}

static gpointer
find_exclusive_add_block (void)
{
  const guint32 * code;
  guint i;

#ifdef _MSC_VER
  code = exclusive_increment_code;
#else
  code = gum_strip_code_pointer (GUM_FUNCPTR_TO_POINTER (exclusive_increment));
#endif

  for (i = 0; (GUINT32_FROM_LE (code[i]) & 0xfffffc00) != 0xc85f7c00; i++)
    ;

  return (gpointer) &code[i + 2];
}

static GumStalker *
make_far_stalker (const gchar * cache_dir)
{
  GumStalker * stalker;

  stalker = make_span_stalker (cache_dir, CACHE_IMAGE_SPAN_SIZE);
  _gum_stalker_set_cache_journal_threshold (stalker, CACHE_BUILD_IMAGES);
  _gum_stalker_set_entry_reach (stalker, CACHE_FAR_ENTRY_REACH);

  return stalker;
}

static void
build_image_with_diverted_leaf (const gchar * cache_dir,
                                InvalidationTestState * state)
{
  volatile guint iterations = CACHE_WORKLOAD_ITERATIONS;
  GumStalkerTransformer * transformer;
  GumStalker * stalker;
  gchar * path, * prefix, * head_path, * journal_path;
  guint64 real_offset;
  CacheHeadSlot published;
  GStatBuf st;
  CacheImageView view;
  guint i, old_index, new_index;

  transformer = make_marking_transformer (state);

  stalker = make_far_stalker (cache_dir);
  gum_stalker_follow_me (stalker, transformer, NULL);
  cache_workload (iterations);
  gum_stalker_unfollow_me (stalker);
  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);

  path = find_cache_image_with_code (cache_dir, cache_workload_leaf,
      &real_offset);
  prefix = get_cache_file_prefix (path);
  head_path = g_strconcat (prefix, CACHE_HEAD_SUFFIX, NULL);
  read_cache_head (head_path, &published);
  set_cache_head (head_path, 0, NULL);
  journal_path = make_cache_file_path (prefix, published.generation,
      CACHE_RECORDS_SUFFIX);
  g_assert_cmpint (g_stat (path, &st), ==, 0);
  pad_cache_journal (journal_path, st.st_size);
  g_free (journal_path);
  g_free (path);

  state->mark_leaf = TRUE;
  stalker = make_far_stalker (cache_dir);
  gum_stalker_follow_me (stalker, transformer, NULL);
  cache_workload (iterations);
  gum_stalker_unfollow_me (stalker);
  set_cache_head (head_path, published.generation, published.image_id);
  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);

  g_object_unref (transformer);
  g_free (head_path);
  g_free (prefix);

  path = find_cache_image_with_code (cache_dir, cache_workload_leaf,
      &real_offset);
  cache_image_view_open (&view, path);
  g_assert_cmpuint (cache_image_view_count_dead_blocks (&view), ==, 1);
  old_index = G_MAXUINT;
  new_index = G_MAXUINT;
  for (i = 0; i != view.n_blocks; i++)
  {
    if (view.blocks[i].real_offset != real_offset)
      continue;
    if ((view.blocks[i].flags & CACHE_IMAGE_BLOCK_DEAD) != 0)
      old_index = i;
    else
      new_index = i;
  }
  g_assert_cmpuint (old_index, !=, G_MAXUINT);
  g_assert_cmpuint (new_index, !=, G_MAXUINT);
  g_assert_cmpuint (cache_image_view_count_links_to (&view, old_index), >, 0);
  cache_image_view_close (&view);
  g_free (path);
}

static void
cache_image_view_open (CacheImageView * self,
                       const gchar * path)
{
  memset (self, 0, sizeof (CacheImageView));

  g_assert_true (g_file_get_contents (path, &self->content, NULL, NULL));

  self->blocks = cache_image_view_read_table (self, path, "blocks",
      sizeof (CacheImageBlock), &self->n_blocks);
  self->blocks_offset = locate_cache_image_table (path, "blocks", NULL);
  self->lookup = cache_image_view_read_table (self, path, "lookup",
      sizeof (CacheImageLookupEntry), &self->n_lookup_entries);
  self->spans = cache_image_view_read_table (self, path, "spans",
      sizeof (CacheImageSpan), &self->n_spans);
  self->data_groups = cache_image_view_read_table (self, path, "data_groups",
      sizeof (CacheImageDataGroup), &self->n_data_groups);
  self->links = cache_image_view_read_table (self, path, "links",
      sizeof (CacheImageLink), &self->n_links);
  self->late_links = cache_image_view_read_table (self, path, "late_links",
      sizeof (CacheImageLateLink), &self->n_late_links);
  self->link_stubs = cache_image_view_read_table (self, path, "link_stubs",
      sizeof (CacheImageLinkStub), &self->n_link_stubs);
  self->data_runs = cache_image_view_read_table (self, path, "data_runs",
      sizeof (CacheImageDataRun), &self->n_data_runs);
  self->slot_groups = cache_image_view_read_table (self, path, "slot_groups",
      sizeof (CacheImageSlotGroup), &self->n_slot_groups);
  self->slots = cache_image_view_read_table (self, path, "slots",
      sizeof (guint32), &self->n_slots);
  self->manifest = cache_image_view_read_table (self, path, "manifest",
      sizeof (CacheManifestEntry), &self->n_manifest_entries);
  self->header = (const CacheImageHeader *)
      (self->content + locate_cache_image_header (path));
  self->code = (const guint8 *) self->header +
      self->header->sections[CACHE_IMAGE_SECTION_CODE].offset;
}

static gconstpointer
cache_image_view_read_table (CacheImageView * self,
                             const gchar * path,
                             const gchar * name,
                             gsize element_size,
                             guint * n_elements)
{
  goffset offset;
  gsize size;

  offset = locate_cache_image_table (path, name, &size);
  if (offset == -1)
  {
    *n_elements = 0;
    return NULL;
  }

  *n_elements = size / element_size;

  return self->content + offset;
}

static void
cache_image_view_close (CacheImageView * self)
{
  g_free (self->content);
}

static gboolean
cache_image_view_find_block (const CacheImageView * self,
                             guint64 real_offset,
                             guint * index)
{
  guint i;

  for (i = 0; i != self->n_lookup_entries; i++)
  {
    if (self->lookup[i].real_offset == real_offset)
    {
      *index = self->lookup[i].block;
      return TRUE;
    }
  }

  return FALSE;
}

static gsize
find_cache_image_page (const CacheImageView * view,
                       gconstpointer function,
                       GumAddress unit_base)
{
  guint index;

  g_assert_true (cache_image_view_find_block (view,
      GUM_ADDRESS (gum_strip_code_pointer ((gpointer) function)) - unit_base,
      &index));

  return view->blocks[index].code_offset / gum_query_page_size ();
}

static guint
cache_image_view_count_dead_blocks (const CacheImageView * self)
{
  guint n, i;

  n = 0;
  for (i = 0; i != self->n_blocks; i++)
  {
    if ((self->blocks[i].flags & CACHE_IMAGE_BLOCK_DEAD) != 0)
      n++;
  }

  return n;
}

static guint
cache_image_view_count_links_to (const CacheImageView * self,
                                 guint target)
{
  guint n, i;

  n = 0;
  for (i = 0; i != self->n_links; i++)
  {
    if (self->links[i].target == target)
      n++;
  }

  return n;
}

static guint
cache_image_view_count_unresolved_late_links (const CacheImageView * self)
{
  guint n, i;

  n = 0;
  for (i = 0; i != self->n_late_links; i++)
  {
    if (self->late_links[i].target == G_MAXUINT32)
      n++;
  }

  return n;
}

static gboolean
cache_image_view_has_data_at (const CacheImageView * self,
                              guint32 location,
                              guint32 size)
{
  guint i;

  for (i = 0; i != self->n_spans; i++)
  {
    if (cache_image_view_span_has_data_at (self, i, location, size))
      return TRUE;
  }

  return FALSE;
}

static gboolean
cache_image_view_span_has_data_at (const CacheImageView * self,
                                   guint span,
                                   guint32 location,
                                   guint32 size)
{
  const CacheImageSpan * entry = &self->spans[span];
  guint i;

  for (i = 0; i != entry->n_data_runs; i++)
  {
    const CacheImageDataRun * run = &self->data_runs[entry->first_data_run + i];

    if (location >= run->offset && location + size <= run->offset + run->size)
      return TRUE;
  }

  return FALSE;
}

static guint32
cache_image_view_find_stub_literal (const CacheImageView * self,
                                    guint32 stub)
{
  guint32 reference, adrp, ldr;
  gint64 pages;

  reference = stub;
  while ((*((const guint32 *) (self->code + reference)) & 0x9f000000) !=
      0x90000000)
  {
    reference += 4;
  }

  adrp = *((const guint32 *) (self->code + reference));
  ldr = *((const guint32 *) (self->code + reference + 4));

  pages = (((gint64) ((adrp >> 5) & 0x7ffff) << 2) | ((adrp >> 29) & 3));
  pages = (pages << 43) >> 43;

  return (guint32) ((reference & ~0xfff) + (pages << 12) +
      (((ldr >> 10) & 0xfff) * 8));
}

static const CacheManifestEntry *
cache_image_view_find_manifest_entry (const CacheImageView * self,
                                      guint64 key)
{
  guint i;

  for (i = 0; i != self->n_manifest_entries; i++)
  {
    if (self->manifest[i].key == key)
      return &self->manifest[i];
  }

  return NULL;
}

static gboolean
cache_image_view_blocks_are_sorted (const CacheImageView * self)
{
  guint i;

  for (i = 1; i < self->n_blocks; i++)
  {
    if (self->blocks[i].real_offset < self->blocks[i - 1].real_offset)
      return FALSE;
  }

  return TRUE;
}

static void
mark_cache_image_block_dead (const gchar * path,
                             guint index)
{
  CacheImageView view;
  guint32 flags;

  cache_image_view_open (&view, path);
  g_assert_cmpuint (index, <, view.n_blocks);
  flags = view.blocks[index].flags | CACHE_IMAGE_BLOCK_DEAD;

  write_file_at (path, view.blocks_offset +
      (index * sizeof (CacheImageBlock)) +
      G_STRUCT_OFFSET (CacheImageBlock, flags), &flags, sizeof (flags));

  cache_image_view_close (&view);
}

static void
append_empty_cache_index (const gchar * cache_dir)
{
  guint n_appended = 0;
  GDir * dir;
  const gchar * name;

  dir = g_dir_open (cache_dir, 0, NULL);
  while ((name = g_dir_read_name (dir)) != NULL)
  {
    gchar * path;

    if (!is_current_cache_file (cache_dir, name, CACHE_RECORDS_SUFFIX))
      continue;

    path = g_build_filename (cache_dir, name, NULL);
    pad_cache_journal (path, 0);
    g_free (path);

    n_appended++;
  }
  g_dir_close (dir);

  g_assert_cmpuint (n_appended, >, 0);
}

static void
pad_cache_journal (const gchar * path,
                   gsize gap)
{
  gchar * contents;
  CacheRecordsHeader header;
  CacheIndexHeader index;

  g_assert_true (g_file_get_contents (path, &contents, NULL, NULL));
  memcpy (&header, contents, sizeof (header));

  memset (&index, 0, sizeof (index));
  index.magic = CACHE_INDEX_MAGIC;
  index.previous = header.last_index;
  if (header.last_index != 0)
  {
    index.depth = ((const CacheIndexHeader *)
        (contents + header.last_index))->depth + 1;
  }
  index.checksum = compute_cache_checksum (NULL, 0);

  header.last_index = header.committed_size + GUM_ALIGN_SIZE (gap, 8);
  header.committed_size = header.last_index + sizeof (index);

  write_file_at (path, header.last_index, &index, sizeof (index));
  write_file_at (path, 0, &header, sizeof (header));

  g_free (contents);
}

static GHashTable *
snapshot_cache_image_generations (const gchar * cache_dir)
{
  GHashTable * generations;
  GDir * dir;
  const gchar * name;

  generations = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, NULL);

  dir = g_dir_open (cache_dir, 0, NULL);
  while ((name = g_dir_read_name (dir)) != NULL)
  {
    gchar * prefix;
    guint64 generation;

    if (!is_current_cache_file (cache_dir, name, CACHE_IMAGE_SUFFIX))
      continue;

    g_assert_true (parse_cache_file_name (name, CACHE_IMAGE_SUFFIX, &prefix,
        &generation));
    g_hash_table_insert (generations, prefix, GSIZE_TO_POINTER (generation));
  }
  g_dir_close (dir);

  g_assert_cmpuint (g_hash_table_size (generations), >, 0);

  return generations;
}

static GHashTable *
snapshot_cache_images (const gchar * cache_dir)
{
  GHashTable * snapshots;
  GDir * dir;
  const gchar * name;

  snapshots = g_hash_table_new_full (g_str_hash, g_str_equal, g_free,
      (GDestroyNotify) cache_image_snapshot_free);

  dir = g_dir_open (cache_dir, 0, NULL);
  while ((name = g_dir_read_name (dir)) != NULL)
  {
    gchar * path, * content;
    gsize size;
    CacheImageSnapshot * snapshot;

    if (!is_current_cache_file (cache_dir, name, CACHE_IMAGE_SUFFIX))
      continue;

    path = g_build_filename (cache_dir, name, NULL);

    g_assert_true (g_file_get_contents (path, &content, &size, NULL));

    snapshot = g_slice_new (CacheImageSnapshot);
    snapshot->content = g_bytes_new_take (content, size);

    snapshot->id = read_cache_image_id (path);

    g_hash_table_insert (snapshots, make_cache_file_key (name), snapshot);

    g_free (path);
  }
  g_dir_close (dir);

  g_assert_cmpuint (g_hash_table_size (snapshots), >, 0);

  return snapshots;
}

static void
cache_image_snapshot_free (CacheImageSnapshot * snapshot)
{
  g_free (snapshot->id);
  g_bytes_unref (snapshot->content);

  g_slice_free (CacheImageSnapshot, snapshot);
}

static void
compare_cache_image_snapshots (GHashTable * before,
                               GHashTable * after,
                               guint * n_identical,
                               guint * n_changed)
{
  GHashTableIter iter;
  gpointer name;
  CacheImageSnapshot * a;

  *n_identical = 0;
  *n_changed = 0;

  g_hash_table_iter_init (&iter, before);
  while (g_hash_table_iter_next (&iter, &name, (gpointer *) &a))
  {
    CacheImageSnapshot * b;
    gboolean same_content, same_id;

    b = g_hash_table_lookup (after, name);
    if (b == NULL)
      continue;

    same_content = g_bytes_equal (a->content, b->content);
    same_id = strcmp (a->id, b->id) == 0;
    g_assert_true (same_id == same_content);

    if (same_content)
      (*n_identical)++;
    else
      (*n_changed)++;
  }
}

static void
assert_cache_images_are_wrapped (const gchar * cache_dir)
{
  guint n_checked = 0;
  GDir * dir;
  const gchar * name;

  dir = g_dir_open (cache_dir, 0, NULL);
  while ((name = g_dir_read_name (dir)) != NULL)
  {
    gchar * path;

    if (!is_current_cache_file (cache_dir, name, CACHE_IMAGE_SUFFIX))
      continue;

    path = g_build_filename (cache_dir, name, NULL);
#ifdef HAVE_DARWIN
    assert_cache_image_is_mach_o_bundle (path);
#else
    assert_cache_image_is_elf_shared_object (path);
#endif
    g_free (path);

    n_checked++;
  }
  g_dir_close (dir);

  g_assert_cmpuint (n_checked, >, 0);
}

#ifdef HAVE_DARWIN

static void
read_cache_image_signature (const guint8 * file,
                            gsize size,
                            CacheImageSignature * signature)
{
  const GumMachHeader64 * mh = (const GumMachHeader64 *) file;
  const guint8 * command;
  guint32 i;

  memset (signature, 0, sizeof (CacheImageSignature));

  g_assert_cmphex (mh->magic, ==, GUM_MH_MAGIC_64);

  command = (const guint8 *) (mh + 1);
  for (i = 0; i != mh->ncmds; i++)
  {
    const GumLoadCommand * lc = (const GumLoadCommand *) command;

    if (lc->cmd == GUM_LC_SEGMENT_64)
    {
      const GumSegmentCommand64 * segment = (const GumSegmentCommand64 *) lc;
      const GumSection64 * sections = (const GumSection64 *) (segment + 1);
      guint32 j;

      if (strcmp (segment->segname, "__TEXT") == 0)
        signature->text_end = segment->fileoff + segment->filesize;
      if (strcmp (segment->segname, "__LINKEDIT") == 0)
        signature->linkedit_end = segment->fileoff + segment->filesize;

      for (j = 0; j != segment->nsects; j++)
      {
        if (strcmp (sections[j].sectname, "__text") == 0)
          signature->code_offset = sections[j].offset;
      }
    }
    else if (lc->cmd == GUM_LC_CODE_SIGNATURE)
    {
      const GumLinkeditDataCommand * data =
          (const GumLinkeditDataCommand *) lc;

      signature->offset = data->dataoff;
      signature->size = data->datasize;
    }

    command += lc->cmdsize;
  }

  g_assert_cmpuint (signature->size, !=, 0);
  g_assert_cmpuint (signature->code_offset, !=, 0);
}

static guint64
attach_cache_image_signature (const gchar * path,
                              const CacheImageSignature * signature)
{
  gint fd;
  fsignatures_t signatures;

  fd = open (path, O_RDONLY);
  g_assert_cmpint (fd, !=, -1);

  signatures.fs_file_start = 0;
  signatures.fs_blob_start = GSIZE_TO_POINTER (signature->offset);
  signatures.fs_blob_size = signature->size;
  g_assert_cmpint (fcntl (fd, F_ADDFILESIGS_RETURN, &signatures), ==, 0);

  close (fd);

  return signatures.fs_file_start;
}

static gchar *
read_cache_image_id (const gchar * path)
{
  GumMachoModule * module;
  gchar * id;

  module = load_cache_image (path);
  id = g_strdup (module->uuid);
  g_object_unref (module);

  return id;
}

static GumMachoModule *
load_cache_image (const gchar * path)
{
  GumMachoModule * module;
  GError * error = NULL;

  module = gum_macho_module_new_from_file (path, GUM_CPU_ARM64,
      GUM_PTRAUTH_INVALID, GUM_MACHO_MODULE_FLAGS_NONE, &error);
  g_assert_no_error (error);

  return module;
}

static gboolean
find_cache_image_section (GumMachoModule * module,
                          const gchar * segment_name,
                          const gchar * section_name,
                          GumMachoSectionDetails * details)
{
  memset (details, 0, sizeof (GumMachoSectionDetails));
  g_strlcpy (details->segment_name, segment_name,
      sizeof (details->segment_name));
  g_strlcpy (details->section_name, section_name,
      sizeof (details->section_name));

  gum_macho_module_enumerate_sections (module, match_cache_image_section,
      details);

  return details->size != 0;
}

static gboolean
match_cache_image_section (const GumMachoSectionDetails * details,
                           gpointer user_data)
{
  GumMachoSectionDetails * wanted = user_data;

  if (strcmp (details->segment_name, wanted->segment_name) != 0 ||
      strcmp (details->section_name, wanted->section_name) != 0)
  {
    return TRUE;
  }

  *wanted = *details;

  return FALSE;
}

static void
assert_cache_image_is_mach_o_bundle (const gchar * path)
{
  const GumDarwinPageProtection rx = GUM_VM_PROT_READ | GUM_VM_PROT_EXECUTE;
  const GumDarwinPageProtection r = GUM_VM_PROT_READ;
  static const gchar * table_names[] = {
    "__blocks",
    "__lookup",
    "__spans",
    "__data_groups",
    "__chunks",
    "__units",
    "__region_names",
    "__region_extents",
    "__excluded_calls",
    "__links",
    "__late_links",
    "__link_stubs",
    "__data_runs",
    "__cache_data",
    "__slot_groups",
    "__slots",
    "__manifest",
  };
  GumMachoModule * module;
  guint i;
  gchar * content;
  gsize size;

  module = load_cache_image (path);

  g_assert_cmpuint (module->filetype, ==, GUM_MH_BUNDLE);
  g_assert_nonnull (module->uuid);

  assert_cache_image_segment (module, 0, "__TEXT", rx);
  assert_cache_image_segment (module, 1, "__GUM_TABLES", r);
  assert_cache_image_segment (module, 2, "__LINKEDIT", r);
  g_assert_null (gum_macho_module_get_nth_segment (module, 3));

  assert_cache_image_section (module, "__TEXT", "__gum_cache", rx);
  assert_cache_image_section (module, "__TEXT", "__header", rx);
  assert_cache_image_section (module, "__TEXT", "__text", rx);
  for (i = 0; i != G_N_ELEMENTS (table_names); i++)
  {
    GumMachoSectionDetails details;

    if (find_cache_image_section (module, "__GUM_TABLES", table_names[i],
        &details))
    {
      g_assert_cmpint (details.protection, ==, r);
    }
  }
  assert_cache_image_section (module, "__GUM_TABLES", "__blocks", r);

  g_assert_true (g_file_get_contents (path, &content, &size, NULL));
  assert_cache_image_function_starts (module, (const guint8 *) content);
  g_free (content);

  g_object_unref (module);
}

static void
assert_cache_image_segment (GumMachoModule * module,
                            gsize index,
                            const gchar * name,
                            GumDarwinPageProtection protection)
{
  const GumMachoSegment * segment;

  segment = gum_macho_module_get_nth_segment (module, index);
  g_assert_nonnull (segment);
  g_assert_cmpstr (segment->name, ==, name);
  g_assert_cmpint (segment->protection, ==, protection);
}

static void
assert_cache_image_section (GumMachoModule * module,
                            const gchar * segment_name,
                            const gchar * section_name,
                            GumDarwinPageProtection protection)
{
  GumMachoSectionDetails details;

  g_assert_true (find_cache_image_section (module, segment_name, section_name,
      &details));
  g_assert_cmpint (details.protection, ==, protection);
}

static void
assert_cache_image_function_starts (GumMachoModule * module,
                                    const guint8 * file)
{
  GumMachoSectionDetails header_section, text, spans_section, stubs_section,
      blocks_section;
  const CacheImageHeader * header;
  const CacheImageSpan * spans;
  const CacheImageLinkStub * stubs;
  const CacheImageBlock * blocks;
  guint n_spans, n_stubs, n_blocks, i, j;
  GArray * expected, * actual;
  GumMachoFunctionStartsDetails starts;
  const guint8 * cursor, * end;
  guint64 start;

  g_assert_true (find_cache_image_section (module, "__TEXT", "__header",
      &header_section));
  g_assert_true (find_cache_image_section (module, "__TEXT", "__text", &text));
  g_assert_true (find_cache_image_section (module, "__GUM_TABLES", "__spans",
      &spans_section));
  g_assert_true (find_cache_image_section (module, "__GUM_TABLES", "__blocks",
      &blocks_section));

  header = (const CacheImageHeader *) (file + header_section.file_offset);
  spans = (const CacheImageSpan *) (file + spans_section.file_offset);
  n_spans = spans_section.size / sizeof (CacheImageSpan);
  stubs = NULL;
  n_stubs = 0;
  if (find_cache_image_section (module, "__GUM_TABLES", "__link_stubs",
      &stubs_section))
  {
    stubs = (const CacheImageLinkStub *) (file + stubs_section.file_offset);
    n_stubs = stubs_section.size / sizeof (CacheImageLinkStub);
  }
  blocks = (const CacheImageBlock *) (file + blocks_section.file_offset);
  n_blocks = blocks_section.size / sizeof (CacheImageBlock);
  g_assert_cmpuint (n_blocks, >, 0);

  expected = g_array_new (FALSE, FALSE, sizeof (guint64));
  for (i = 0; i != n_spans; i++)
  {
    for (j = 0; j != CACHE_IMAGE_N_HELPERS; j++)
    {
      start = text.file_offset + spans[i].code_offset + header->helpers[j];
      g_array_append_val (expected, start);
    }
  }
  for (i = 0; i != n_stubs; i++)
  {
    start = text.file_offset + stubs[i].offset;
    g_array_append_val (expected, start);
  }
  for (i = 0; i != n_blocks; i++)
  {
    const CacheImageBlock * block = &blocks[i];

    start = text.file_offset + block->code_offset;
    g_array_append_val (expected, start);

    if (block->slow_size != 0)
    {
      start = text.file_offset + block->slow_offset;
      g_array_append_val (expected, start);
    }
  }
  g_array_sort (expected, compare_function_starts);

  memset (&starts, 0, sizeof (starts));
  gum_macho_module_enumerate_function_starts (module, collect_function_starts,
      &starts);
  g_assert_cmpuint (starts.size, >, 0);

  actual = g_array_new (FALSE, FALSE, sizeof (guint64));
  cursor = file + starts.file_offset;
  end = cursor + starts.size;
  start = 0;
  while (cursor != end && *cursor != 0)
  {
    guint64 delta = 0;
    guint shift = 0;

    do
    {
      delta |= (guint64) (*cursor & 0x7f) << shift;
      shift += 7;
    }
    while ((*cursor++ & 0x80) != 0);

    start += delta;
    g_array_append_val (actual, start);
  }

  g_assert_cmpuint (actual->len, ==, expected->len);
  for (i = 0; i != expected->len; i++)
  {
    g_assert_cmphex (g_array_index (actual, guint64, i), ==,
        g_array_index (expected, guint64, i));
  }

  g_array_free (actual, TRUE);
  g_array_free (expected, TRUE);
}

static gboolean
collect_function_starts (const GumMachoFunctionStartsDetails * details,
                         gpointer user_data)
{
  GumMachoFunctionStartsDetails * starts = user_data;

  *starts = *details;

  return FALSE;
}

static gint
compare_function_starts (gconstpointer a,
                         gconstpointer b)
{
  guint64 start_a = *((const guint64 *) a);
  guint64 start_b = *((const guint64 *) b);

  if (start_a < start_b)
    return -1;
  if (start_a > start_b)
    return 1;
  return 0;
}

#else

static gchar *
read_cache_image_id (const gchar * path)
{
  GBytes * build_id;
  const guint8 * data;
  gsize size, i;
  GString * id;

  build_id = read_cache_image_note (path, ".note.gnu.build-id",
      GUM_ELF_NOTE_OWNER_GNU, GUM_ELF_NOTE_GNU_BUILD_ID);
  data = g_bytes_get_data (build_id, &size);
  g_assert_cmpuint (size, ==, 16);

  id = g_string_sized_new (2 * size);
  for (i = 0; i != size; i++)
    g_string_append_printf (id, "%02x", data[i]);

  g_bytes_unref (build_id);

  return g_string_free (id, FALSE);
}

static GBytes *
read_cache_image_note (const gchar * path,
                       const gchar * section_name,
                       const gchar * owner,
                       guint32 type)
{
  GumElfModule * module;
  GumElfSectionDetails section;
  gchar * content;
  gsize size;
  GumElfNoteHeader note;
  const gchar * name;
  GBytes * description;

  module = load_cache_image (path);
  g_assert_true (find_cache_image_section (module, section_name, &section));
  g_object_unref (module);

  g_assert_true (g_file_get_contents (path, &content, &size, NULL));
  g_assert_cmpuint (section.offset + section.size, <=, size);
  g_assert_cmpuint (section.size, >=, sizeof (note));

  memcpy (&note, content + section.offset, sizeof (note));
  name = content + section.offset + sizeof (note);
  g_assert_cmpuint (note.type, ==, type);
  g_assert_cmpuint (note.name_size, ==, strlen (owner) + 1);
  g_assert_cmpstr (name, ==, owner);
  g_assert_cmpuint (sizeof (note) + GUM_ALIGN_SIZE (note.name_size, 4) +
      note.desc_size, <=, section.size);

  description = g_bytes_new (name + GUM_ALIGN_SIZE (note.name_size, 4),
      note.desc_size);

  g_free (content);

  return description;
}

static GumElfModule *
load_cache_image (const gchar * path)
{
  GumElfModule * module;
  GError * error = NULL;

  module = gum_elf_module_new_from_file (path, &error);
  g_assert_no_error (error);

  return module;
}

static gboolean
find_cache_image_section (GumElfModule * module,
                          const gchar * name,
                          GumElfSectionDetails * details)
{
  memset (details, 0, sizeof (GumElfSectionDetails));
  details->name = name;

  gum_elf_module_enumerate_sections (module, match_cache_image_section,
      details);

  return details->size != 0;
}

static gboolean
match_cache_image_section (const GumElfSectionDetails * details,
                           gpointer user_data)
{
  GumElfSectionDetails * wanted = user_data;

  if (strcmp (details->name, wanted->name) != 0)
    return TRUE;

  *wanted = *details;

  return FALSE;
}

static void
assert_cache_image_is_elf_shared_object (const gchar * path)
{
  const GumElfSectionFlags alloc = GUM_ELF_SECTION_FLAG_ALLOC;
  static const gchar * table_names[] = {
    ".gum.blocks",
    ".gum.lookup",
    ".gum.spans",
    ".gum.data_groups",
    ".gum.chunks",
    ".gum.units",
    ".gum.region_names",
    ".gum.region_extents",
    ".gum.excluded_calls",
    ".gum.links",
    ".gum.late_links",
    ".gum.link_stubs",
    ".gum.data_runs",
    ".gum.cache_data",
    ".gum.slot_groups",
    ".gum.slots",
    ".gum.manifest",
  };
  GumElfModule * module;
  GArray * segments;
  const GumElfSegmentDetails * code_segment, * tables_segment;
  guint i;
  GumElfSectionDetails details, header_section;
  GBytes * note;
  CacheImageFileHeader header;
  gchar * content;
  gsize size;

  module = load_cache_image (path);

  g_assert_cmpint (gum_elf_module_get_etype (module), ==, GUM_ELF_DYN);
  g_assert_cmpint (gum_elf_module_get_machine (module), ==,
      GUM_ELF_MACHINE_AARCH64);
  g_assert_cmpuint (gum_elf_module_get_pointer_size (module), ==, 8);
  g_assert_cmpint (gum_elf_module_get_byte_order (module), ==,
      G_LITTLE_ENDIAN);

  segments = g_array_new (FALSE, FALSE, sizeof (GumElfSegmentDetails));
  gum_elf_module_enumerate_segments (module, collect_cache_image_segment,
      segments);
  g_assert_cmpuint (segments->len, ==, 2);
  code_segment = &g_array_index (segments, GumElfSegmentDetails, 0);
  tables_segment = &g_array_index (segments, GumElfSegmentDetails, 1);
  g_assert_cmpuint (code_segment->file_offset, ==, 0);
  g_assert_cmpint (code_segment->protection, ==, GUM_PAGE_RX);
  g_assert_cmpuint (tables_segment->file_offset, ==,
      code_segment->file_offset + code_segment->file_size);
  g_assert_cmpint (tables_segment->protection, ==, GUM_PAGE_READ);
  for (i = 0; i != segments->len; i++)
  {
    const GumElfSegmentDetails * segment =
        &g_array_index (segments, GumElfSegmentDetails, i);

    g_assert_cmphex (segment->vm_address, ==, segment->file_offset);
  }

  assert_cache_image_section (module, ".note.gnu.build-id",
      GUM_ELF_SECTION_NOTE, alloc, GUM_PAGE_RX);
  assert_cache_image_section (module, ".note.gum.stalker-cache",
      GUM_ELF_SECTION_NOTE, alloc, GUM_PAGE_RX);
  assert_cache_image_section (module, ".gum.header", GUM_ELF_SECTION_PROGBITS,
      alloc, GUM_PAGE_RX);
  assert_cache_image_section (module, ".text", GUM_ELF_SECTION_PROGBITS,
      alloc | GUM_ELF_SECTION_FLAG_EXECINSTR, GUM_PAGE_RX);
  for (i = 0; i != G_N_ELEMENTS (table_names); i++)
  {
    if (find_cache_image_section (module, table_names[i], &details))
    {
      g_assert_cmpuint (details.type, ==, GUM_ELF_SECTION_PROGBITS);
      g_assert_cmphex (details.flags, ==, alloc);
      g_assert_cmpint (details.protection, ==, GUM_PAGE_READ);
    }
  }
  assert_cache_image_section (module, ".gum.blocks", GUM_ELF_SECTION_PROGBITS,
      alloc, GUM_PAGE_READ);
  g_assert_true (find_cache_image_section (module, ".shstrtab", &details));
  g_assert_cmpuint (details.type, ==, GUM_ELF_SECTION_STRTAB);
  g_assert_cmphex (details.flags, ==, 0);

  note = read_cache_image_note (path, ".note.gum.stalker-cache", "Gum",
      0x67616d69);
  g_assert_cmpuint (g_bytes_get_size (note), ==, sizeof (header));
  memcpy (&header, g_bytes_get_data (note, NULL), sizeof (header));
  g_bytes_unref (note);

  g_assert_true (find_cache_image_section (module, ".gum.header",
      &header_section));
  g_assert_cmpuint (header.payload_offset, ==, header_section.offset);
  g_assert_cmpuint (header.payload_offset + header.payload_size, ==,
      tables_segment->file_offset + tables_segment->file_size);

  g_assert_true (g_file_get_contents (path, &content, &size, NULL));
  assert_cache_image_mapping_symbols (module, (const guint8 *) content);
  g_free (content);

  g_array_free (segments, TRUE);
  g_object_unref (module);
}

static gboolean
collect_cache_image_segment (const GumElfSegmentDetails * details,
                             gpointer user_data)
{
  GArray * segments = user_data;

  g_array_append_val (segments, *details);

  return TRUE;
}

static void
assert_cache_image_section (GumElfModule * module,
                            const gchar * name,
                            GumElfSectionType type,
                            guint64 flags,
                            GumPageProtection protection)
{
  GumElfSectionDetails details;

  g_assert_true (find_cache_image_section (module, name, &details));
  g_assert_cmpuint (details.type, ==, type);
  g_assert_cmphex (details.flags, ==, flags);
  g_assert_cmpint (details.protection, ==, protection);
}

static void
assert_cache_image_mapping_symbols (GumElfModule * module,
                                    const guint8 * file)
{
  GumElfSectionDetails header_section, text, spans_section, blocks_section;
  const CacheImageHeader * header;
  const CacheImageSpan * spans;
  const CacheImageBlock * blocks;
  guint n_spans, n_blocks, i, j;
  GArray * symbols;
  GumElfSymbolDetails * first_data;

  g_assert_true (find_cache_image_section (module, ".gum.header",
      &header_section));
  g_assert_true (find_cache_image_section (module, ".text", &text));
  g_assert_true (find_cache_image_section (module, ".gum.spans",
      &spans_section));
  g_assert_true (find_cache_image_section (module, ".gum.blocks",
      &blocks_section));

  header = (const CacheImageHeader *) (file + header_section.offset);
  spans = (const CacheImageSpan *) (file + spans_section.offset);
  n_spans = spans_section.size / sizeof (CacheImageSpan);
  blocks = (const CacheImageBlock *) (file + blocks_section.offset);
  n_blocks = blocks_section.size / sizeof (CacheImageBlock);
  g_assert_cmpuint (n_blocks, >, 0);

  symbols = g_array_new (FALSE, FALSE, sizeof (GumElfSymbolDetails));
  gum_elf_module_enumerate_symbols (module, collect_mapping_symbol, symbols);
  g_assert_cmpuint (symbols->len, >=, 3);

  for (i = 0; i != symbols->len; i++)
  {
    const GumElfSymbolDetails * symbol =
        &g_array_index (symbols, GumElfSymbolDetails, i);

    g_assert_cmpstr (symbol->name, ==, ((i % 2) == 0) ? "$x" : "$d");
    g_assert_cmpint (symbol->type, ==, GUM_ELF_SYMBOL_NOTYPE);
    g_assert_cmpint (symbol->bind, ==, GUM_ELF_BIND_LOCAL);
    g_assert_cmpstr (symbol->section->name, ==, ".text");
    if (i != 0)
    {
      g_assert_cmphex (symbol->address, >,
          g_array_index (symbols, GumElfSymbolDetails, i - 1).address);
    }
  }
  g_assert_cmphex (g_array_index (symbols, GumElfSymbolDetails, 0).address,
      ==, text.address);

  first_data = &g_array_index (symbols, GumElfSymbolDetails, 1);
  for (i = 0; i != CACHE_IMAGE_N_HELPERS; i++)
    g_assert_cmphex (text.address + header->helpers[i], <, first_data->address);
  for (i = 0; i != n_spans; i++)
  {
    for (j = 0; j != CACHE_IMAGE_N_HELPERS; j++)
    {
      g_assert_true (mapping_symbols_mark_code (symbols,
          text.address + spans[i].code_offset + header->helpers[j]));
    }
  }
  for (i = 0; i != n_blocks; i++)
  {
    const CacheImageBlock * block = &blocks[i];

    g_assert_cmphex (text.address + block->code_offset, >,
        first_data->address);
    g_assert_true (mapping_symbols_mark_code (symbols,
        text.address + block->code_offset));
    if (block->slow_size != 0)
    {
      g_assert_true (mapping_symbols_mark_code (symbols,
          text.address + block->slow_offset));
    }
  }

  g_array_free (symbols, TRUE);
}

static gboolean
collect_mapping_symbol (const GumElfSymbolDetails * details,
                        gpointer user_data)
{
  GArray * symbols = user_data;

  if (details->name[0] == '$')
    g_array_append_val (symbols, *details);

  return TRUE;
}

static gboolean
mapping_symbols_mark_code (GArray * symbols,
                           GumAddress address)
{
  const gchar * kind = NULL;
  guint i;

  for (i = 0; i != symbols->len; i++)
  {
    const GumElfSymbolDetails * symbol =
        &g_array_index (symbols, GumElfSymbolDetails, i);

    if (symbol->address > address)
      break;

    kind = symbol->name;
  }

  return kind != NULL && strcmp (kind, "$x") == 0;
}

#endif

static goffset
measure_cache_records (const gchar * cache_dir)
{
  goffset total = 0;
  GDir * dir;
  const gchar * name;

  dir = g_dir_open (cache_dir, 0, NULL);
  while ((name = g_dir_read_name (dir)) != NULL)
  {
    gchar * path, * contents;
    const CacheRecordsHeader * header;

    if (!is_current_cache_file (cache_dir, name, CACHE_RECORDS_SUFFIX))
      continue;

    path = g_build_filename (cache_dir, name, NULL);
    g_assert_true (g_file_get_contents (path, &contents, NULL, NULL));
    header = (const CacheRecordsHeader *) contents;
    total += header->committed_size - header->residue_size;
    g_free (contents);
    g_free (path);
  }
  g_dir_close (dir);

  return total;
}

static goffset
measure_cache_files (const gchar * cache_dir,
                     const gchar * suffix)
{
  goffset total = 0;
  GDir * dir;
  const gchar * name;

  dir = g_dir_open (cache_dir, 0, NULL);
  while ((name = g_dir_read_name (dir)) != NULL)
  {
    gchar * path;
    GStatBuf st;

    if (!g_str_has_suffix (name, suffix))
      continue;

    path = g_build_filename (cache_dir, name, NULL);
    g_assert_cmpint (g_stat (path, &st), ==, 0);
    total += st.st_size;
    g_free (path);
  }
  g_dir_close (dir);

  return total;
}

static guint
count_duplicate_cache_records (const gchar * cache_dir)
{
  guint n_duplicates = 0;
  GDir * dir;
  const gchar * name;

  dir = g_dir_open (cache_dir, 0, NULL);
  while ((name = g_dir_read_name (dir)) != NULL)
  {
    gchar * path, * contents;
    const CacheRecordsHeader * header;
    GHashTable * latest;
    guint64 offset;

    if (!g_str_has_suffix (name, CACHE_RECORDS_SUFFIX))
      continue;

    path = g_build_filename (cache_dir, name, NULL);
    g_assert_true (g_file_get_contents (path, &contents, NULL, NULL));
    header = (const CacheRecordsHeader *) contents;
    latest = g_hash_table_new (g_int64_hash, g_int64_equal);

    for (offset = sizeof (CacheRecordsHeader);
        offset != header->committed_size; )
    {
      const CacheRecordHeader * record =
          (const CacheRecordHeader *) (contents + offset);

      if (record->magic == CACHE_RECORD_MAGIC)
      {
        const CacheRecordHeader * previous =
            g_hash_table_lookup (latest, &record->key);

        if (previous != NULL && previous->size == record->size &&
            memcmp (previous + 1, record + 1, record->size) == 0)
        {
          n_duplicates++;
        }
        g_hash_table_insert (latest, (gpointer) &record->key,
            (gpointer) record);

        offset += sizeof (CacheRecordHeader) +
            GUM_ALIGN_SIZE (record->size, 8);
      }
      else if (record->magic == CACHE_INDEX_MAGIC)
      {
        const CacheIndexHeader * index = (const CacheIndexHeader *) record;

        offset += sizeof (CacheIndexHeader) +
            (index->n_entries * sizeof (CacheIndexEntry));
      }
      else
      {
        g_assert_cmphex (record->magic, ==, 0);
        offset += sizeof (guint64);
      }
    }

    g_hash_table_unref (latest);
    g_free (contents);
    g_free (path);
  }
  g_dir_close (dir);

  return n_duplicates;
}

static GumStalkerTransformer *
make_recording_transformer (GArray * starts)
{
  GumStalkerTransformer * inner, * transformer;

  inner = gum_stalker_transformer_make_from_callback (record_and_keep, starts,
      NULL);
  transformer = gum_stalker_transformer_make_cacheable (inner,
      "count-and-keep", NULL, 0, GUM_STALKER_USER_DATA_EMBEDDED, NULL, NULL,
      NULL);
  g_object_unref (inner);

  return transformer;
}

static void
record_and_keep (GumStalkerIterator * iterator,
                 GumStalkerOutput * output,
                 gpointer user_data)
{
  GArray * starts = user_data;
  const cs_insn * insn;
  gboolean is_first = TRUE;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (is_first)
    {
      GumAddress start = insn->address;

      g_array_append_val (starts, start);
      is_first = FALSE;
    }

    gum_stalker_iterator_keep (iterator);
  }
}

static GumStalkerTransformer *
make_marking_transformer (InvalidationTestState * state)
{
  GumStalkerTransformer * inner, * transformer;

  inner = gum_stalker_transformer_make_from_callback (mark_leaf_and_keep,
      state, NULL);
  transformer = gum_stalker_transformer_make_cacheable (inner,
      "mark-leaf-and-keep", NULL, 0, GUM_STALKER_USER_DATA_EMBEDDED, NULL,
      NULL, NULL);
  g_object_unref (inner);

  return transformer;
}

static void
mark_leaf_and_keep (GumStalkerIterator * iterator,
                    GumStalkerOutput * output,
                    gpointer user_data)
{
  InvalidationTestState * state = user_data;
  const cs_insn * insn;
  gboolean is_first = TRUE;

  state->n_transforms++;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (is_first && state->mark_leaf &&
        GSIZE_TO_POINTER (insn->address) ==
            gum_strip_code_pointer (cache_workload_leaf))
    {
      gum_stalker_iterator_put_callout (iterator, count_marked_run, state,
          NULL);
    }
    is_first = FALSE;

    gum_stalker_iterator_keep (iterator);
  }
}

static void
count_marked_run (GumCpuContext * cpu_context,
                  gpointer user_data)
{
  InvalidationTestState * state = user_data;

  state->n_marked_runs++;
}

static gboolean
block_starts_contain (GArray * starts,
                      gconstpointer address)
{
  GumAddress needle = GUM_ADDRESS (gum_strip_code_pointer ((gpointer) address));
  guint i;

  for (i = 0; i != starts->len; i++)
  {
    if (g_array_index (starts, GumAddress, i) == needle)
      return TRUE;
  }

  return FALSE;
}

static void
check_own_unit_match (const GumStalkerCacheModule * module,
                      gpointer user_data)
{
  OwnUnitMatch * match = user_data;
  const GumStalkerCacheUnit * own_unit = &match->own_unit;
  guint8 id[GUM_STALKER_CACHE_UNIT_ID_SIZE];

  if (module->base != own_unit->base)
    return;

  g_assert_cmpuint (module->size, ==, own_unit->size);

  if (module->id != NULL)
  {
    memcpy (id, module->id, sizeof (id));
  }
  else
  {
    g_assert_true (_gum_stalker_cache_module_tracker_identify_module (
        match->tracker, module->base, id));
  }
  g_assert_cmpmem (id, sizeof (id), own_unit->id, sizeof (own_unit->id));

  match->n_matches++;
}

static void
assert_cache_dir_refused (GumStalkerCacheObstacle obstacle,
                          const gchar * reason)
{
  gchar * cache_dir;
  GumStalker * stalker;
  GError * error = NULL;

  cache_dir = make_cache_dir ();

  stalker = gum_stalker_new ();
  _gum_stalker_set_cache_obstacle (stalker, obstacle);

  g_assert_false (gum_stalker_check_cache_support (stalker, &error));
  g_assert_error (error, GUM_ERROR, GUM_ERROR_NOT_SUPPORTED);
  g_assert_nonnull (strstr (error->message, reason));
  g_clear_error (&error);

  g_assert_false (gum_stalker_set_cache_dir (stalker, cache_dir, &error));
  g_assert_error (error, GUM_ERROR, GUM_ERROR_NOT_SUPPORTED);
  g_assert_nonnull (strstr (error->message, reason));
  g_clear_error (&error);
  g_assert_null (gum_stalker_get_cache_dir (stalker));

  g_object_unref (stalker);

  remove_cache_dir (cache_dir);
}

static void
test_cache_of_duplicated_module (gsize journal_threshold)
{
  gchar * module_dir, * cache_dir;
  guint cold[CACHE_DUPLICATE_N_COPIES], warm[CACHE_DUPLICATE_N_COPIES];

  module_dir = make_cache_dir ();
  copy_duplicated_module (module_dir);
  cache_dir = make_cache_dir ();

  run_cache_duplicate_helper (cache_dir, journal_threshold, module_dir, cold);
  run_cache_duplicate_helper (cache_dir, journal_threshold, module_dir, warm);

  g_assert_cmpuint (cold[0], >, 0);
  g_assert_cmpuint (warm[0], ==, 0);
  g_assert_cmpuint (warm[1], ==, 0);

  remove_cache_dir (cache_dir);
  remove_cache_dir (module_dir);
}

static void
copy_duplicated_module (const gchar * directory)
{
  gchar * data_dir, * source_path, * contents;
  gsize size;
  guint i;

  data_dir = test_util_get_data_dir ();
  source_path = g_build_filename (data_dir, CACHE_DUPLICATE_FILENAME, NULL);
  g_assert_true (g_file_get_contents (source_path, &contents, &size, NULL));

  for (i = 0; i != CACHE_DUPLICATE_N_COPIES; i++)
  {
    gchar * path = make_duplicate_path (directory, i);

    g_assert_true (g_file_set_contents (path, contents, size, NULL));
    g_free (path);
  }

  g_free (contents);
  g_free (source_path);
  g_free (data_dir);
}

static gchar *
make_duplicate_path (const gchar * directory,
                     guint index)
{
  gchar * name, * path;

  name = g_strdup_printf ("copy-%u-" CACHE_DUPLICATE_FILENAME, index);
  path = g_build_filename (directory, name, NULL);
  g_free (name);

  return path;
}

static void
run_cache_duplicate_helper (const gchar * cache_dir,
                            gsize journal_threshold,
                            const gchar * module_dir,
                            guint * n_transforms)
{
  gchar ** envp;
  gchar * threshold, * output;
  const gchar * line;

  threshold = g_strdup_printf ("%" G_GSIZE_FORMAT, journal_threshold);

  envp = g_get_environ ();
  envp = g_environ_setenv (envp, CACHE_HELPER_DIR_ENV, cache_dir, TRUE);
  envp = g_environ_setenv (envp, CACHE_HELPER_DUPLICATE_ENV, module_dir,
      TRUE);
  envp = g_environ_setenv (envp, CACHE_HELPER_THRESHOLD_ENV, threshold, TRUE);

  output = run_test_helper ("/Core/Stalker/Cache/cache_duplicate_helper",
      envp);

  line = strchr (output, '<');
  g_assert_nonnull (line);
  g_assert_cmpint (sscanf (line + 1, CACHE_DUPLICATE_HELPER_RESULT_FORMAT,
      &n_transforms[0], &n_transforms[1]), ==, CACHE_DUPLICATE_N_COPIES);

  g_free (output);
  g_strfreev (envp);
  g_free (threshold);
}

static void
run_duplicated_module_workload (const gchar * cache_dir,
                                gsize journal_threshold,
                                const gchar * module_dir,
                                guint * n_transforms)
{
  GumModule * modules[CACHE_DUPLICATE_N_COPIES];
  CounterFunc funcs[CACHE_DUPLICATE_N_COPIES];
  gint * expected[CACHE_DUPLICATE_N_COPIES];
  gint * counters[CACHE_DUPLICATE_N_COPIES];
  GArray * starts;
  GumStalkerTransformer * transformer;
  GumStalker * stalker;
  guint i, j;

  for (i = 0; i != CACHE_DUPLICATE_N_COPIES; i++)
  {
    gchar * path;
    GError * error = NULL;

    path = make_duplicate_path (module_dir, i);
    modules[i] = gum_module_load (path, &error);
    g_assert_no_error (error);
    g_free (path);

    funcs[i] = GSIZE_TO_POINTER (gum_module_find_export_by_name (modules[i],
        CACHE_DUPLICATE_FUNCTION));
    g_assert_nonnull (funcs[i]);
    expected[i] = funcs[i] ();
  }
  g_assert_true (expected[0] != expected[1]);

  starts = g_array_new (FALSE, FALSE, sizeof (GumAddress));
  transformer = make_recording_transformer (starts);

  stalker = make_cache_stalker (cache_dir, journal_threshold);

  gum_stalker_follow_me (stalker, transformer, NULL);
  for (i = 0; i != CACHE_DUPLICATE_N_COPIES; i++)
    counters[i] = funcs[i] ();
  gum_stalker_unfollow_me (stalker);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);
  g_object_unref (transformer);

  for (i = 0; i != CACHE_DUPLICATE_N_COPIES; i++)
  {
    const GumMemoryRange * range = gum_module_get_range (modules[i]);

    g_assert_true (counters[i] == expected[i]);

    n_transforms[i] = 0;
    for (j = 0; j != starts->len; j++)
    {
      if (GUM_MEMORY_RANGE_INCLUDES (range, g_array_index (starts, GumAddress,
          j)))
      {
        n_transforms[i]++;
      }
    }

    g_object_unref (modules[i]);
  }

  g_array_free (starts, TRUE);
}

static gboolean
skip_if_cache_is_unavailable (void)
{
  if (skip_if_stores_are_private ())
    return TRUE;

#ifdef HAVE_LINUX
  if (!own_module_has_identity ())
  {
    g_test_skip ("Stalker cache is off: Gum's own module has neither a build "
        "ID nor a file identity");
    return TRUE;
  }
#endif

  return FALSE;
}

#ifdef HAVE_LINUX

static gboolean
own_module_has_identity (void)
{
  gboolean has_identity;
  GumModule * module;

  module = gum_process_find_module_by_address (GUM_ADDRESS (gum_stalker_new));
  has_identity = module_has_build_id (module) ||
      mapping_has_file_identity (gum_module_get_range (module)->base_address);
  g_object_unref (module);

  return has_identity;
}

static gboolean
module_has_build_id (GumModule * module)
{
  gboolean found = FALSE;

  gum_module_enumerate_sections (module, find_build_id_section, &found);

  return found;
}

static gboolean
find_build_id_section (const GumSectionDetails * details,
                       gpointer user_data)
{
  gboolean * found = user_data;

  if (strcmp (details->name, ".note.gnu.build-id") != 0)
    return TRUE;

  *found = TRUE;
  return FALSE;
}

static gboolean
mapping_has_file_identity (GumAddress address)
{
  gboolean has_identity = FALSE;
  gchar * maps;
  gchar ** lines, ** line;

  g_assert_true (g_file_get_contents ("/proc/self/maps", &maps, NULL, NULL));
  lines = g_strsplit (maps, "\n", -1);

  for (line = lines; *line != NULL; line++)
  {
    guint64 start, end, inode;
    guint dev_major, dev_minor;
    gint path_offset = 0;
    struct stat st;

    if (sscanf (*line, "%" G_GINT64_MODIFIER "x-%" G_GINT64_MODIFIER "x %*s "
        "%*x %x:%x %" G_GINT64_MODIFIER "u %n", &start, &end, &dev_major,
        &dev_minor, &inode, &path_offset) != 5)
    {
      continue;
    }

    if (address < start || address >= end)
      continue;

    has_identity = stat (*line + path_offset, &st) == 0 &&
        major (st.st_dev) == dev_major &&
        minor (st.st_dev) == dev_minor &&
        st.st_ino == inode;
    break;
  }

  g_strfreev (lines);
  g_free (maps);

  return has_identity;
}

#endif

#if defined (HAVE_WINDOWS) || defined (HAVE_LINUX)

static void
test_cache_of_module_copy (ModuleChangeFunc change)
{
  gchar * module_dir, * module_path;

  module_dir = make_cache_dir ();
  module_path = copy_module_without_build_id (module_dir);

#ifdef HAVE_LINUX
  if (!skip_if_file_identity_is_unavailable (module_path))
#endif
    test_cache_of_module_file (module_path, change);

  remove_cache_dir (module_dir);
  g_free (module_path);
}

static gchar *
copy_module_without_build_id (const gchar * directory)
{
  gchar * data_dir, * source_path, * contents, * path;
  gsize size;

  data_dir = test_util_get_data_dir ();
  source_path = g_build_filename (data_dir, CACHE_TARGET_FILENAME, NULL);
  g_assert_true (g_file_get_contents (source_path, &contents, &size, NULL));

  path = g_build_filename (directory, CACHE_TARGET_FILENAME, NULL);
  g_assert_true (g_file_set_contents (path, contents, size, NULL));

  g_free (contents);
  g_free (source_path);
  g_free (data_dir);

  return path;
}

#ifdef HAVE_LINUX

static gboolean
skip_if_file_identity_is_unavailable (const gchar * path)
{
  GMappedFile * file;
  gboolean available;

  file = g_mapped_file_new (path, FALSE, NULL);
  g_assert_nonnull (file);
  available = mapping_has_file_identity (
      GUM_ADDRESS (g_mapped_file_get_contents (file)));
  g_mapped_file_unref (file);

  if (available)
    return FALSE;

  g_test_skip ("File system reports other device numbers in maps than in "
      "stat");

  return TRUE;
}

#endif

static void
test_cache_of_module_file (const gchar * module_path,
                           ModuleChangeFunc change)
{
  gchar * cache_dir;

  cache_dir = make_cache_dir ();

  g_assert_cmpuint (run_cache_module_helper (cache_dir, module_path), >, 0);
  g_assert_cmpuint (run_cache_module_helper (cache_dir, module_path), ==, 0);

  if (change != NULL)
  {
    change (module_path);
    g_assert_cmpuint (run_cache_module_helper (cache_dir, module_path), >, 0);
  }

  remove_cache_dir (cache_dir);
}

static guint
run_cache_module_helper (const gchar * cache_dir,
                         const gchar * module_path)
{
  guint n_module_transforms;
  gchar ** envp;
  gchar * output;
  const gchar * line;

  envp = g_get_environ ();
  envp = g_environ_setenv (envp, CACHE_HELPER_DIR_ENV, cache_dir, TRUE);
  envp = g_environ_setenv (envp, CACHE_HELPER_MODULE_ENV, module_path, TRUE);

  output = run_test_helper ("/Core/Stalker/Cache/cache_module_helper", envp);

  line = strchr (output, '<');
  g_assert_nonnull (line);
  g_assert_cmpint (sscanf (line + 1, CACHE_MODULE_HELPER_RESULT_FORMAT,
      &n_module_transforms), ==, 1);

  g_free (output);
  g_strfreev (envp);

  return n_module_transforms;
}

static void
replace_module_with_copy (const gchar * path)
{
  guint64 mtime;
  gchar * contents, * copy_path;
  gsize size;

  mtime = query_modification_time (path);
  g_assert_true (g_file_get_contents (path, &contents, &size, NULL));

  copy_path = g_strconcat (path, ".copy", NULL);
  g_assert_true (g_file_set_contents (copy_path, contents, size, NULL));
  set_modification_time (copy_path, mtime);
  g_assert_cmpint (g_rename (copy_path, path), ==, 0);

  g_free (copy_path);
  g_free (contents);
}

#ifdef HAVE_WINDOWS

static guint64
query_modification_time (const gchar * path)
{
  HANDLE file;
  FILETIME mtime;

  file = open_file_attributes (path, FILE_READ_ATTRIBUTES);
  g_assert_true (GetFileTime (file, NULL, NULL, &mtime));
  CloseHandle (file);

  return ((guint64) mtime.dwHighDateTime << 32) | mtime.dwLowDateTime;
}

static HANDLE
open_file_attributes (const gchar * path,
                      DWORD access)
{
  gunichar2 * path_utf16;
  HANDLE file;

  path_utf16 = g_utf8_to_utf16 (path, -1, NULL, NULL, NULL);
  file = CreateFileW ((const WCHAR *) path_utf16, access,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
      OPEN_EXISTING, 0, NULL);
  g_assert_true (file != INVALID_HANDLE_VALUE);
  g_free (path_utf16);

  return file;
}

static void
set_modification_time (const gchar * path,
                       guint64 mtime)
{
  FILETIME time;
  HANDLE file;

  time.dwLowDateTime = (DWORD) mtime;
  time.dwHighDateTime = (DWORD) (mtime >> 32);

  file = open_file_attributes (path, FILE_WRITE_ATTRIBUTES);
  g_assert_true (SetFileTime (file, NULL, NULL, &time));
  CloseHandle (file);
}

#else

static guint64
query_modification_time (const gchar * path)
{
  struct stat st;

  g_assert_cmpint (stat (path, &st), ==, 0);

  return ((guint64) st.st_mtim.tv_sec * MODIFICATION_TIME_UNITS_PER_SECOND) +
      st.st_mtim.tv_nsec;
}

static void
set_modification_time (const gchar * path,
                       guint64 mtime)
{
  struct timespec times[2];

  times[0].tv_sec = 0;
  times[0].tv_nsec = UTIME_OMIT;
  times[1].tv_sec = mtime / MODIFICATION_TIME_UNITS_PER_SECOND;
  times[1].tv_nsec = mtime % MODIFICATION_TIME_UNITS_PER_SECOND;

  g_assert_cmpint (utimensat (AT_FDCWD, path, times, 0), ==, 0);
}

#endif

static void
append_to_module (const gchar * path)
{
  guint64 mtime;
  FILE * file;
  const guint8 padding[16] = { 0, };

  mtime = query_modification_time (path);

  file = g_fopen (path, "ab");
  g_assert_nonnull (file);
  g_assert_cmpuint (fwrite (padding, 1, sizeof (padding), file), ==,
      sizeof (padding));
  g_assert_cmpint (fclose (file), ==, 0);

  set_modification_time (path, mtime);
}

static void
touch_module (const gchar * path)
{
  set_modification_time (path,
      query_modification_time (path) + MODIFICATION_TIME_UNITS_PER_SECOND);
}

static GumModule *
load_module (const gchar * path)
{
  GumModule * module;
  GError * error = NULL;

  module = gum_module_load (path, &error);
  g_assert_no_error (error);

  return module;
}

static guint
run_module_helper_workload (const gchar * cache_dir,
                            GumModule * module)
{
  guint n_module_transforms = 0;
  DataModuleFunc func;
  gint expected_result, result;
  GArray * starts;
  GumStalkerTransformer * transformer;
  GumStalker * stalker;
  const GumMemoryRange * range;
  guint i;

  func = GSIZE_TO_POINTER (gum_module_find_export_by_name (module,
      CACHE_TARGET_FUNCTION));
  g_assert_nonnull (func);
  expected_result = func ();

  starts = g_array_new (FALSE, FALSE, sizeof (GumAddress));
  transformer = make_recording_transformer (starts);

  stalker = gum_stalker_new ();
  test_util_exclude_runner_code (stalker);
  _gum_stalker_set_cache_load_mode (stalker, cache_load_mode);
  g_assert_true (gum_stalker_set_cache_dir (stalker, cache_dir, NULL));

  gum_stalker_follow_me (stalker, transformer, NULL);
  result = func ();
  gum_stalker_unfollow_me (stalker);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);
  g_object_unref (transformer);

  g_assert_cmpint (result, ==, expected_result);

  range = gum_module_get_range (module);
  for (i = 0; i != starts->len; i++)
  {
    GumAddress start = g_array_index (starts, GumAddress, i);

    if (GUM_MEMORY_RANGE_INCLUDES (range, start))
      n_module_transforms++;
  }

  g_array_free (starts, TRUE);

  return n_module_transforms;
}

#endif

#ifdef HAVE_LINUX

static void
test_cache_of_module (GumModule * module,
                      const gchar * function_name,
                      gboolean expect_cached)
{
  DataModuleFunc func;
  gint expected_result;
  gchar * cache_dir;
  GArray * cold_starts, * warm_starts;

  func = GSIZE_TO_POINTER (gum_module_find_export_by_name (module,
      function_name));
  g_assert_nonnull (func);
  expected_result = func ();

  cache_dir = make_cache_dir ();
  cold_starts = run_data_module_workload (cache_dir, func, expected_result);
  warm_starts = run_data_module_workload (cache_dir, func, expected_result);

  g_assert_true (block_starts_contain (cold_starts, func));
  g_assert_true (block_starts_contain (cold_starts, cache_workload_leaf));
  g_assert_false (block_starts_contain (warm_starts, cache_workload_leaf));
  if (expect_cached)
    g_assert_false (block_starts_contain (warm_starts, func));
  else
    g_assert_true (block_starts_contain (warm_starts, func));

  g_array_free (warm_starts, TRUE);
  g_array_free (cold_starts, TRUE);
  remove_cache_dir (cache_dir);
}

static GArray *
run_data_module_workload (const gchar * cache_dir,
                          DataModuleFunc func,
                          gint expected_result)
{
  volatile guint iterations = CACHE_WORKLOAD_ITERATIONS;
  GArray * starts;
  GumStalkerTransformer * transformer;
  GumStalker * stalker;
  guint workload_result;
  gint func_result;

  starts = g_array_new (FALSE, FALSE, sizeof (GumAddress));
  transformer = make_recording_transformer (starts);

  stalker = make_cache_stalker (cache_dir, CACHE_KEEP_JOURNAL);

  gum_stalker_follow_me (stalker, transformer, NULL);
  workload_result = cache_workload (iterations);
  func_result = func ();
  gum_stalker_unfollow_me (stalker);

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);
  g_object_unref (transformer);

  g_assert_cmpuint (workload_result, ==,
      cache_workload (CACHE_WORKLOAD_ITERATIONS));
  g_assert_cmpint (func_result, ==, expected_result);

  return starts;
}

static void
test_cache_of_data_module (const gchar * filename,
                           const gchar * function_name,
                           gboolean expect_cached)
{
  gchar * data_dir, * path;
  GumModule * module;

  data_dir = test_util_get_data_dir ();
  path = g_build_filename (data_dir, filename, NULL);
  module = load_module (path);

  test_cache_of_module (module, function_name, expect_cached);

  g_object_unref (module);
  g_free (path);
  g_free (data_dir);
}

#endif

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
      GUM_MEMORY_RANGE_INCLUDES (self->backpatch_range,
        GUM_ADDRESS (gum_stalker_backpatch_get_from (backpatch))) &&
      GUM_MEMORY_RANGE_INCLUDES (self->backpatch_range,
        GUM_ADDRESS (gum_stalker_backpatch_get_to (backpatch))))
  {
    self->n_backpatches_within_range++;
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

#include "../stalker-exceptions.c"

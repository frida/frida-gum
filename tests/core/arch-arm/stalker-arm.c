/*
 * Copyright (C) 2009-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2017 Antonio Ken Iannillo <ak.iannillo@gmail.com>
 * Copyright (C) 2023 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "stalker-arm-fixture.c"

#include "gumstalkerbackend-priv.h"

#ifndef HAVE_WINDOWS
# include <unistd.h>
#endif
#ifdef HAVE_LINUX
# include <errno.h>
# include <fcntl.h>
# include <sched.h>
# include <linux/futex.h>
# include <pthread.h>
# include <signal.h>
# include <sys/syscall.h>
# include <sys/wait.h>
# ifndef __NR_clone3
#  define __NR_clone3 435
# endif
#endif
#ifdef HAVE_QNX
# include <fcntl.h>
# include <sys/iomsg.h>
# include <sys/kercalls.h>
# include <sys/neutrino.h>
#endif
#if __ARM_ARCH < 7 && defined (HAVE_GETAUXVAL)
# include <sys/auxv.h>
#endif

#if defined (HAVE_WINDOWS)
# define WORKLOAD_MODULE_FILENAME "stalker-workload.dll"
#elif defined (HAVE_DARWIN)
# define WORKLOAD_MODULE_FILENAME "stalker-workload.dylib"
#else
# define WORKLOAD_MODULE_FILENAME "stalker-workload.so"
#endif
#define WORKLOAD_THREAD_COUNT 4

TESTLIST_BEGIN (stalker)
  TESTENTRY (trust_should_be_one_by_default)

  TESTENTRY (arm_no_events)
  TESTENTRY (thumb_no_events)
  TESTENTRY (arm_exec_events_generated)
  TESTENTRY (thumb_exec_events_generated)
  TESTENTRY (arm_call_events_generated)
  TESTENTRY (thumb_call_events_generated)
  TESTENTRY (arm_block_events_generated)
  TESTENTRY (thumb_block_events_generated)
  TESTENTRY (arm_compile_events_should_be_emitted_once_per_block)
  TESTENTRY (thumb_compile_events_should_be_emitted_once_per_block)
  TESTENTRY (arm_nested_call_events_generated)
  TESTENTRY (absolute_arm_nested_call_events_generated)
  TESTENTRY (thumb_nested_call_events_generated)
  TESTENTRY (absolute_thumb_nested_call_events_generated)
  TESTENTRY (arm_nested_ret_events_generated)
  TESTENTRY (thumb_nested_ret_events_generated)
  TESTENTRY (arm_unmodified_lr)
  TESTENTRY (thumb_unmodified_lr)
  TESTENTRY (arm_excluded_range)
  TESTENTRY (arm_exclusions_can_be_given_per_follow)
  TESTENTRY (arm_call_through_plt_into_excluded_range_should_run_natively)
  TESTENTRY (arm_call_through_excluded_veneer_should_follow_target)
  TESTENTRY (thumb_call_through_excluded_veneer_should_follow_target)
  TESTENTRY (thumb_call_through_excluded_v4_veneer_should_follow_target)
  TESTENTRY (thumb_excluded_range)
  TESTENTRY (arm_excluded_range_call_events)
  TESTENTRY (thumb_excluded_range_call_events)
  TESTENTRY (arm_excluded_range_ret_events)
  TESTENTRY (thumb_excluded_range_ret_events)
  TESTENTRY (arm_excluded_callee_registers_should_reach_caller)
  TESTENTRY (thumb_excluded_callee_registers_should_reach_caller)
  TESTENTRY (arm_excluded_callee_r12_should_reach_caller)
  TESTENTRY (thumb_excluded_callee_r12_should_reach_caller)
  TESTENTRY (arm_excluded_callee_should_return_with_original_lr)
  TESTENTRY (thumb_excluded_callee_should_return_with_original_lr)
  TESTENTRY (arm_unfollow_in_excluded_callee_should_keep_scratch_registers)
  TESTENTRY (thumb_unfollow_in_excluded_callee_should_keep_scratch_registers)
#ifdef HAVE_LINUX
  TESTENTRY (arm_kuser_helper_tail_call_should_return_to_caller)
  TESTENTRY (thumb_kuser_helper_tail_call_should_return_to_caller)
  TESTENTRY (arm_kuser_helper_call_should_preserve_r12)
  TESTENTRY (thumb_kuser_helper_call_should_preserve_r12)
#endif
  TESTENTRY (arm_pop_pc_ret_events_generated)
  TESTENTRY (thumb_pop_pc_ret_events_generated)
  TESTENTRY (arm_pop_just_pc_ret_events_generated)
  TESTENTRY (thumb_pop_just_pc_ret_events_generated)
  TESTENTRY (thumb_pop_just_pc2_ret_events_generated)
  TESTENTRY (arm_ldm_pc_ret_events_generated)
  TESTENTRY (thumb_ldm_pc_ret_events_generated)
  TESTENTRY (arm_branch_cc_block_events_generated)
  TESTENTRY (thumb_branch_cc_block_events_generated)

  TESTENTRY (thumb_cbz_cbnz_block_events_generated)

  TESTENTRY (thumb2_mov_pc_reg_exec_events_generated)
  TESTENTRY (thumb2_mov_pc_reg_without_thumb_bit_set)
  TESTENTRY (thumb2_mov_pc_reg_no_clobber_reg)

  /*
   * The following tests have no Thumb equivalent as Thumb does not support
   * conditional instructions nor is PC allowed as the destination register
   * for some opcodes.
   */
  TESTENTRY (arm_branch_link_cc_block_events_generated)
  TESTENTRY (arm_cc_excluded_range)
  TESTENTRY (pop_of_all_shadowed_regs_should_update_shadows)
  TESTENTRY (ldm_of_all_shadowed_regs_should_update_shadows)
  TESTENTRY (thumb_ldm_of_all_shadowed_regs_should_update_shadows)
  TESTENTRY (arm_callouts_should_not_write_below_stack_pointer)
  TESTENTRY (arm_bl_should_not_write_below_stack_pointer)
  TESTENTRY (arm_bx_should_not_write_below_stack_pointer)
  TESTENTRY (arm_ldr_sp_literal_should_not_write_below_stack_pointer)
  TESTENTRY (arm_add_sp_pc_should_not_write_below_stack_pointer)
  TESTENTRY (arm_sub_sp_pc_should_not_write_below_stack_pointer)
  TESTENTRY (arm_vldr_literal_should_not_write_below_stack_pointer)
  TESTENTRY (arm_str_pc_relative_should_not_write_below_stack_pointer)
  TESTENTRY (arm_stm_of_every_reg_should_not_write_below_stack_pointer)
  TESTENTRY (thumb_adr_should_not_write_below_stack_pointer)
  TESTENTRY (thumb_addw_pc_should_not_write_below_stack_pointer)
  TESTENTRY (thumb_add_reg_pc_should_not_write_below_stack_pointer)
  TESTENTRY (thumb_add_sp_pc_should_not_write_below_stack_pointer)
  TESTENTRY (thumb_ldr_literal_should_not_write_below_stack_pointer)
  TESTENTRY (thumb_ldr_sp_literal_should_not_write_below_stack_pointer)
  TESTENTRY (thumb_vldr_literal_should_not_write_below_stack_pointer)
  TESTENTRY (arm_pop_return_should_not_write_below_stack_pointer)
  TESTENTRY (thumb_pop_return_should_not_write_below_stack_pointer)
  TESTENTRY (thumb1_pop_return_should_not_write_below_stack_pointer)
  TESTENTRY (arm_bx_lr_return_should_not_write_below_stack_pointer)
  TESTENTRY (thumb_bx_lr_return_should_not_write_below_stack_pointer)
  TESTENTRY (arm_blx_reg_should_not_write_below_stack_pointer)
  TESTENTRY (thumb_blx_reg_should_not_write_below_stack_pointer)
  TESTENTRY (thumb_tbb_should_not_write_below_stack_pointer)
  TESTENTRY (arm_excluded_bl_should_not_write_below_stack_pointer)
  TESTENTRY (arm_excluded_bl_should_not_touch_stack_guard_page)
  TESTENTRY (arm_unfollow_should_only_use_eight_bytes_of_stack)
#ifdef HAVE_LINUX
  TESTENTRY (arm_svc_should_not_write_below_stack_pointer)
  TESTENTRY (thumb_svc_should_not_write_below_stack_pointer)
#endif
  TESTENTRY (thumb_excluded_bl_should_not_write_below_stack_pointer)
  TESTENTRY (thumb_excluded_bl_should_not_touch_stack_guard_page)
  TESTENTRY (thumb_unfollow_should_only_use_eight_bytes_of_stack)
  TESTENTRY (thumb_invalidated_block_should_not_write_below_stack_pointer)
  TESTENTRY (arm_ldr_pc)
  TESTENTRY (arm_ldr_pc_pre_index_imm)
  TESTENTRY (arm_ldr_pc_post_index_imm)
  TESTENTRY (arm_ldr_pc_pre_index_imm_negative)
  TESTENTRY (arm_ldr_pc_post_index_imm_negative)
  TESTENTRY (arm_ldr_pc_shift)
  TESTENTRY (arm_sub_pc)
  TESTENTRY (arm_sub_pc_reg)
  TESTENTRY (arm_ldr_pc_index)
  TESTENTRY (arm_ldr_pc_subtracted_index)
  TESTENTRY (arm_stm_of_every_reg)
  TESTENTRY (arm_eor_pc)
  TESTENTRY (arm_lsl_pc)
  TESTENTRY (arm_adc_pc)
  TESTENTRY (arm_add_pc_rrx)
  TESTENTRY (arm_add_pc_rotated_imm)
  TESTENTRY (arm_sub_pc_register_shifted_register)
  TESTENTRY (arm_ldmdb_pc)
  TESTENTRY (arm_ldmib_pc)
  TESTENTRY (arm_ldmda_pc)
  TESTENTRY (arm_add_pc)
  TESTENTRY (arm_ldmia_pc)

  TESTENTRY (thumb_it_eq)
  TESTENTRY (thumb_it_al)
  TESTENTRY (thumb_it_eq_branch)
  TESTENTRY (thumb_itt_eq_branch)
  TESTENTRY (thumb_ite_eq_branch)
  TESTENTRY (thumb_it_eq_branch_link)
  TESTENTRY (thumb_it_eq_branch_link_excluded)
  TESTENTRY (thumb_it_eq_pop)
  TESTENTRY (thumb_itttt_eq_blx_reg)
  TESTENTRY (thumb_it_flags)
  TESTENTRY (thumb_it_flags2)
  TESTENTRY (thumb_it_scratch_regs)
  TESTENTRY (follow_should_wait_out_it_block)
  TESTENTRY (thumb_tbb)
  TESTENTRY (thumb_tbh)
  TESTENTRY (arm_mov_pc_should_interwork_by_architecture)
  TESTENTRY (arm_add_pc_should_interwork_by_architecture)
  TESTENTRY (thumb_mov_pc_should_stay_in_thumb)
  TESTENTRY (thumb_tbb_with_base_register)
  TESTENTRY (thumb_add_pc_reg)
  TESTENTRY (thumb_mov_pc_pc)
  TESTENTRY (thumb_ldr_pc_literal_at_unaligned_pc)
  TESTENTRY (thumb_ldr_pc_negative_literal)
  TESTENTRY (thumb2_ldr_pc_shifted_index)
  TESTENTRY (thumb2_ldr_pc_negative_offset)
  TESTENTRY (thumb2_ldmdb_pc)

  TESTENTRY (arm_call_probe)
  TESTENTRY (thumb_call_probe)
  TESTENTRY (call_probe_should_support_unfollow_from_excluded_code)
  TESTENTRY (generated_code_should_not_reference_exec_ctx)
#ifdef HAVE_GLIBC
  TESTENTRY (generated_code_should_only_rely_on_cells_outliving_follow)
#endif

  TESTENTRY (self_modifying_code_should_be_detected_with_threshold_minus_one)
  TESTENTRY (self_modifying_code_should_not_be_detected_with_threshold_zero)
  TESTENTRY (self_modifying_code_should_be_detected_with_threshold_one)
  TESTENTRY (arm_observer_should_see_switches_and_backpatches)
  TESTENTRY (thumb_observer_should_see_switches_and_backpatches)
  TESTENTRY (arm_call_should_be_linked)
  TESTENTRY (thumb_call_should_be_linked)
  TESTENTRY (thumb1_call_should_be_linked)
  TESTENTRY (arm_blx_to_thumb_should_be_linked)
  TESTENTRY (thumb_blx_to_arm_should_be_linked)
  TESTENTRY (thumb1_blx_to_arm_should_be_linked)
  TESTENTRY (arm_linked_call_events_should_match_unlinked)
  TESTENTRY (thumb_linked_call_events_should_match_unlinked)
  TESTENTRY (thumb_it_block_continuation_should_be_linked)
  TESTENTRY (arm_return_should_bypass_slow_path)
  TESTENTRY (thumb_return_should_bypass_slow_path)
  TESTENTRY (thumb1_return_should_bypass_slow_path)
  TESTENTRY (thumb_return_to_arm_should_bypass_slow_path)
  TESTENTRY (arm_return_to_thumb_should_bypass_slow_path)
  TESTENTRY (thumb1_arm_return_to_thumb_should_bypass_slow_path)
  TESTENTRY (arm_mov_pc_lr_should_bypass_slow_path)
  TESTENTRY (thumb_mov_pc_lr_should_bypass_slow_path)
  TESTENTRY (thumb1_mov_pc_lr_should_bypass_slow_path)
  TESTENTRY (arm_pop_return_should_restore_popped_registers)
  TESTENTRY (thumb_pop_return_should_restore_popped_registers)
  TESTENTRY (thumb1_pop_return_should_restore_popped_registers)
  TESTENTRY (arm_returns_to_many_sites_should_bypass_slow_path)
  TESTENTRY (thumb_returns_to_many_sites_should_bypass_slow_path)
  TESTENTRY (thumb1_returns_to_many_sites_should_bypass_slow_path)
  TESTENTRY (arm_deep_recursion_should_return_correctly)
  TESTENTRY (thumb_deep_recursion_should_return_correctly)
  TESTENTRY (thumb1_deep_recursion_should_return_correctly)
  TESTENTRY (arm_return_site_invalidated_before_return_should_be_recompiled)
  TESTENTRY (thumb_return_site_invalidated_before_return_should_be_recompiled)
  TESTENTRY (thumb1_return_site_invalidated_before_return_should_be_recompiled)
  TESTENTRY (thumb1_large_block_should_return_through_lookup)
#ifdef HAVE_LINUX
  TESTENTRY (arm_returns_should_survive_signals)
  TESTENTRY (thumb_returns_should_survive_signals)
  TESTENTRY (thumb1_returns_should_survive_signals)
  TESTENTRY (arm_kuser_helpers_should_bypass_slow_path)
  TESTENTRY (thumb_kuser_helpers_should_bypass_slow_path)
  TESTENTRY (thumb1_kuser_helpers_should_bypass_slow_path)
  TESTENTRY (arm_kuser_helpers_should_survive_signals)
  TESTENTRY (thumb_kuser_helpers_should_survive_signals)
  TESTENTRY (thumb1_kuser_helpers_should_survive_signals)
#endif
  TESTENTRY (arm_bx_reg_should_bypass_slow_path)
  TESTENTRY (thumb_bx_reg_should_bypass_slow_path)
  TESTENTRY (thumb1_bx_reg_should_bypass_slow_path)
  TESTENTRY (arm_alu_pc_offset_should_bypass_slow_path)
  TESTENTRY (arm_ldr_pc_offset_should_bypass_slow_path)
  TESTENTRY (thumb_ldr_pc_offset_should_bypass_slow_path)
  TESTENTRY (arm_ldr_pc_writeback_should_bypass_slow_path)
  TESTENTRY (thumb_ldr_pc_writeback_should_bypass_slow_path)
  TESTENTRY (arm_ldr_pc_switch_should_bypass_slow_path)
  TESTENTRY (thumb_ldr_pc_switch_should_bypass_slow_path)
  TESTENTRY (arm_add_pc_switch_should_bypass_slow_path)
  TESTENTRY (thumb_add_pc_switch_should_bypass_slow_path)
  TESTENTRY (thumb1_add_pc_switch_should_bypass_slow_path)
  TESTENTRY (thumb_tbb_should_bypass_slow_path)
  TESTENTRY (thumb_tbh_should_bypass_slow_path)
  TESTENTRY (thumb_tbb_with_base_register_should_bypass_slow_path)
  TESTENTRY (arm_jumps_to_many_targets_should_bypass_slow_path)
  TESTENTRY (thumb_jumps_to_many_targets_should_bypass_slow_path)
  TESTENTRY (thumb1_jumps_to_many_targets_should_bypass_slow_path)
  TESTENTRY (arm_blx_reg_should_bypass_slow_path)
  TESTENTRY (thumb_blx_reg_should_bypass_slow_path)
  TESTENTRY (thumb1_blx_reg_should_bypass_slow_path)
  TESTENTRY (arm_linked_indirect_call_events_should_match_unlinked)
  TESTENTRY (thumb_linked_indirect_call_events_should_match_unlinked)
  TESTENTRY (arm_blx_reg_to_excluded_should_run_natively)
  TESTENTRY (thumb_blx_reg_to_excluded_should_run_natively)

  TESTENTRY (call_thumb)
  TESTENTRY (branch_thumb)
  TESTENTRY (can_follow_workload)
  TESTENTRY (performance)
  TESTENTRY (multithreaded_performance)

  TESTENTRY (custom_transformer)
  TESTENTRY (arm_user_data_reg_should_hold_user_data_across_instructions)
  TESTENTRY (arm_pop_of_scratch_regs_should_keep_shadow_current)
  TESTENTRY (thumb_user_data_reg_should_hold_user_data_across_instructions)
  TESTENTRY (arm_lent_reg_should_be_restored_before_read)
  TESTENTRY (arm_lent_reg_should_be_restored_before_block_exit)
  TESTENTRY (arm_lent_reg_should_be_restored_before_callout)
  TESTENTRY (arm_lent_reg_should_survive_false_condition)
  TESTENTRY (thumb_lent_reg_should_be_restored_before_read)
  TESTENTRY (thumb_lent_reg_should_be_restored_before_block_exit)
  TESTENTRY (thumb_lent_reg_should_be_restored_before_callout)
  TESTENTRY (thumb_lent_reg_should_be_restored_after_it_child_taken)
  TESTENTRY (thumb_lent_reg_should_be_restored_after_it_child_not_taken)
  TESTENTRY (arm_insn_touching_all_scratch_regs_should_relocate)
#ifdef HAVE_LINUX
  TESTENTRY (arm_vector_post_index_should_keep_shadow_current)
  TESTENTRY (thumb_vector_post_index_should_keep_shadow_current)
#endif
  TESTENTRY (thumb_user_data_reg_should_be_lent_as_last_resort)
  TESTENTRY (arm_callout_should_see_target_regs_while_user_data_reg_is_held)
  TESTENTRY (arm_user_data_reg_should_hold_target_value_once_released)
  TESTENTRY (arm_callout)
  TESTENTRY (thumb_callout)
  TESTENTRY (thumb_callout_should_preserve_flags_and_registers)
  TESTENTRY (thumb1_callout_should_preserve_flags_and_registers)
  TESTENTRY (absolute_thumb1_callout_should_preserve_flags_and_registers)
  TESTENTRY (arm_transformer_should_be_able_to_replace_call_with_callout)
  TESTENTRY (arm_transformer_should_be_able_to_replace_jumpout_with_callout)
  TESTENTRY (arm_many_callouts_should_not_overflow_literal_pool)
  TESTENTRY (thumb_many_callouts_should_not_overflow_literal_pool)
  TESTENTRY (arm_backpatch_should_not_clobber_literals)
  TESTENTRY (thumb_backpatch_should_not_clobber_literals)
  TESTENTRY (arm_backpatch_should_only_rewrite_a_link_literal)
  TESTENTRY (thumb_backpatch_should_only_rewrite_a_link_literal)
  TESTENTRY (thumb1_backpatch_should_only_rewrite_a_link_literal)
  TESTENTRY (absolute_thumb1_backpatch_should_only_rewrite_a_link_literal)
  TESTENTRY (arm_entry_should_be_rerouted_while_executing)
  TESTENTRY (thumb_entry_should_be_rerouted_while_executing)
  TESTENTRY (arm_first_route_should_be_seen_while_executing)
  TESTENTRY (thumb_first_route_should_be_seen_while_executing)
  TESTENTRY (arm_callout_should_be_able_to_write_scratch_registers)
  TESTENTRY (thumb_callout_should_be_able_to_write_scratch_registers)
  TESTENTRY (thumb2_callout_should_be_able_to_write_scratch_registers)
  TESTENTRY (arm_call_probe_should_be_able_to_write_scratch_registers)
  TESTENTRY (thumb_call_probe_should_be_able_to_write_scratch_registers)
  TESTENTRY (unfollow_should_be_allowed_before_first_transform)
  TESTENTRY (unfollow_should_be_allowed_mid_first_transform)
  TESTENTRY (unfollow_should_be_allowed_after_first_transform)
  TESTENTRY (unfollow_should_be_allowed_before_second_transform)
  TESTENTRY (unfollow_should_be_allowed_mid_second_transform)
  TESTENTRY (unfollow_should_be_allowed_after_second_transform)
  TESTENTRY (follow_me_should_support_nullable_event_sink)
  TESTENTRY (arm_invalidation_for_current_thread_should_be_supported)
  TESTENTRY (thumb_invalidation_for_current_thread_should_be_supported)
  TESTENTRY (arm_invalidation_for_specific_thread_should_be_supported)
  TESTENTRY (thumb_invalidation_for_specific_thread_should_be_supported)
  TESTENTRY (arm_invalidation_should_allow_block_to_grow)
  TESTENTRY (thumb_invalidation_should_allow_block_to_grow)
  TESTENTRY (arm_invalidation_should_release_callouts_of_grown_block)
  TESTENTRY (thumb_invalidation_should_release_callouts_of_grown_block)
  TESTENTRY (arm_invalidation_should_apply_to_linked_block_repeatedly)
  TESTENTRY (thumb_invalidation_should_apply_to_linked_block_repeatedly)
  TESTENTRY (arm_store_should_run_code_across_ranges)
  TESTENTRY (thumb_store_should_run_code_across_ranges)
  TESTENTRY (arm_invalidation_should_leave_next_block_intact)
  TESTENTRY (thumb_invalidation_should_leave_next_block_intact)
  TESTENTRY (invalidation_should_leave_pending_return_intact)
  TESTENTRY (arm_conditional_branch_can_be_forced)
  TESTENTRY (thumb_conditional_branch_can_be_forced)
  TESTENTRY (thumb_it_block_child_should_leave_flags_intact)
  TESTENTRY (thumb_it_block_child_should_be_able_to_set_flags)
  TESTENTRY (thumb_it_block_child_should_see_flags_set_by_compare)
  TESTENTRY (thumb_it_block_child_should_see_flags_set_by_sibling)

  TESTENTRY (arm_exclusive_load_store_should_not_be_disturbed)
  TESTENTRY (thumb_exclusive_load_store_should_not_be_disturbed)

  TESTENTRY (follow_syscall)
  TESTENTRY (follow_thread)
#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE
  TESTENTRY (shared_store_should_serve_blocks_compiled_by_other_thread)
  TESTENTRY (shared_store_should_share_return_targets)
  TESTENTRY (shared_store_should_share_jump_targets)
  TESTENTRY (shared_store_should_share_call_targets)
  TESTENTRY (sharers_should_run_link_fields_being_patched)
  TESTENTRY (sharers_should_run_inline_caches_being_filled)
  TESTENTRY (arm_exclusive_load_store_should_not_be_disturbed_among_sharers)
  TESTENTRY (thumb_exclusive_load_store_should_not_be_disturbed_among_sharers)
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
  TESTENTRY (departure_should_not_be_held_for_thread_in_system_call)
  TESTENTRY (unfollow_me_with_calls_pending_should_take_effect)
  TESTENTRY (
      arm_excluded_call_return_should_unfollow_thread_that_escaped_summons)
  TESTENTRY (
      thumb_excluded_call_return_should_unfollow_thread_that_escaped_summons)
  TESTENTRY (arm_system_call_return_should_unfollow_thread_that_escaped_summons)
  TESTENTRY (
      thumb_system_call_return_should_unfollow_thread_that_escaped_summons)
  TESTENTRY (recompiled_block_should_stay_intact_for_thread_parked_in_it)
#endif
  TESTENTRY (unfollow_should_handle_terminated_thread)
  TESTENTRY (unfollow_should_take_effect_in_chained_code)
#ifndef HAVE_WINDOWS
  TESTENTRY (unfollow_should_take_effect_after_blocking_read)
  TESTENTRY (arm_refollow_should_take_effect_after_blocking_read)
  TESTENTRY (thumb_refollow_should_take_effect_after_blocking_read)
#endif
  TESTENTRY (unfollow_should_take_effect_after_sleep)
  TESTENTRY (unfollow_should_take_effect_after_condition_wait)
  TESTENTRY (arm_follow_should_take_over_followed_thread)
  TESTENTRY (thumb_follow_should_take_over_followed_thread)
  TESTENTRY (arm_follow_should_take_over_refollowed_thread)
  TESTENTRY (thumb_follow_should_take_over_refollowed_thread)
  TESTENTRY (thread_modification_should_switch_instruction_set_off_stack)
  TESTENTRY (unfollow_should_take_effect_after_call_from_transform)
  TESTENTRY (garbage_collection_should_wait_for_departing_thread)
  TESTENTRY (unfollow_should_not_recompile_summoned_blocks)
  TESTENTRY (pthread_create)
#ifdef HAVE_LINUX
  TESTENTRY (fork_child_should_be_able_to_follow_after_garbage_collect)
  TESTENTRY (arm_clone_child_should_start_unfollowed)
  TESTENTRY (thumb_clone_child_should_start_unfollowed)
  TESTENTRY (arm_clone3_child_should_start_unfollowed)
  TESTENTRY (thumb_clone3_child_should_start_unfollowed)
  TESTENTRY (arm_clone_child_should_keep_registers_and_flags)
  TESTENTRY (thumb_clone_child_should_keep_registers_and_flags)
  TESTENTRY (absolute_thumb_clone_child_should_keep_registers_and_flags)
  TESTENTRY (absolute_thumb1_clone_child_should_keep_registers_and_flags)
  TESTENTRY (arm_clone3_child_should_keep_registers_and_flags)
  TESTENTRY (thumb_clone3_child_should_keep_registers_and_flags)
  TESTENTRY (arm_vfork_child_should_start_unfollowed)
  TESTENTRY (thumb_vfork_child_should_start_unfollowed)
  TESTENTRY (vfork_child_should_be_able_to_exit)
  TESTENTRY (vfork_child_should_be_able_to_exec)
  TESTENTRY (vfork_after_kuser_tls_jump_should_let_child_exit)
  TESTENTRY (vfork_after_kuser_tls_jump_should_let_child_exec)
#endif
  TESTENTRY (heap_api)
#ifdef HAVE_QNX
  TESTENTRY (arm_failed_kernel_call_should_skip_success_path)
  TESTENTRY (thumb_failed_kernel_call_should_skip_success_path)
#endif

#ifdef HAVE_LINUX
  TESTENTRY (prefetch)
#endif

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
    TESTENTRY (run_on_thread_should_keep_follow_attached)
    TESTENTRY (run_on_thread_should_preserve_followed_arm_state)
    TESTENTRY (run_on_thread_should_preserve_followed_thumb_state)
    TESTENTRY (run_on_thread_should_preserve_it_block)
    TESTENTRY (run_on_thread_should_wait_out_compilation)
    TESTENTRY (run_on_thread_should_wait_out_allocating_callout)
    TESTENTRY (run_on_thread_should_give_up_on_thread_parked_in_callout)
    TESTENTRY (run_on_thread_should_reach_deactivated_thread)
#ifdef HAVE_LINUX
    TESTENTRY (run_on_thread_should_reach_thread_in_signal_handler)
#endif
  TESTGROUP_END ()
TESTLIST_END ()

GumStalkerCacheLoadMode cache_load_mode = GUM_STALKER_CACHE_LOAD_AUTOMATIC;

typedef struct _CodePatcher CodePatcher;
typedef struct _RunOnThreadCtx RunOnThreadCtx;
typedef struct _BlockingRun BlockingRun;
typedef struct _FollowingQuery FollowingQuery;
typedef enum _SentinelLoopKind SentinelLoopKind;
typedef struct _SentinelLoop SentinelLoop;
typedef struct _Watchdog Watchdog;
typedef struct _ParkingCallout ParkingCallout;
typedef struct _DeactivatedThread DeactivatedThread;
#ifdef HAVE_LINUX
typedef struct _SignalParking SignalParking;
#endif
typedef void (* SentinelLoopFunc) (SentinelLoop * loop);
typedef struct _TestThreadSyncData TestThreadSyncData;
typedef struct _BlockingCallLoop BlockingCallLoop;
typedef enum _TestFollowHistory TestFollowHistory;
typedef struct _CodeSnapshot CodeSnapshot;
typedef struct _RerouteSpinner RerouteSpinner;
typedef struct _WorkloadThread WorkloadThread;
typedef struct _FirstRouteSpinner FirstRouteSpinner;
typedef struct _ObservedSwitch ObservedSwitch;
typedef gint (* RerouteFunc) (void);

struct _CodePatcher
{
  GThread * thread;
  volatile gint request;
  volatile gint done;
  volatile gboolean stop;
  GumAddress code;
  guint offset;
  GumAddress value;
};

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

#define SENTINEL_N_CORE_REGS 14
#define SENTINEL_N_SLOTS (SENTINEL_N_CORE_REGS + 4)
#define SENTINEL_N_CANARIES 16
#define SENTINEL_GE 0x50000
#define SENTINEL_CANARY 0x5ca1ab1eU

enum _SentinelFailure
{
  SENTINEL_FAILURE_NONE,
  SENTINEL_FAILURE_FLAGS,
  SENTINEL_FAILURE_REGISTER,
  SENTINEL_FAILURE_STACK,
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

#ifdef HAVE_LINUX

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

enum _SentinelLoopKind
{
  SENTINEL_LOOP_ARM,
  SENTINEL_LOOP_THUMB,
  SENTINEL_LOOP_THUMB_IT,
};

struct _SentinelLoop
{
  guint32 observed[SENTINEL_N_SLOTS];
  volatile guint32 failure;
  volatile guint32 iterations;
  volatile guint32 stop;
  guint32 canary;

  guint32 expected[SENTINEL_N_SLOTS];
  guint32 ge;
  void (* clobber_ge) (void);
  volatile gint runs;
  guint8 * code;
  gsize code_size;
  gpointer entrypoint;
  GThread * thread;
  volatile GumThreadId thread_id;
};

struct _BlockingCallLoop
{
  TestArmStalkerFixture * fixture;
  GThread * thread;
  volatile GumThreadId thread_id;
  volatile gboolean stop;
  volatile gboolean followed;
  volatile guint iterations;
  volatile guint target_runs;
  volatile guint compilations;
  volatile guint32 armed;
  volatile guint32 entered;
  volatile guint32 released;
  gpointer blocker;
};

enum _TestFollowHistory
{
  TEST_FOLLOWED,
  TEST_REFOLLOWED
};

struct _CodeSnapshot
{
  GumStalker * stalker;
  GumThreadId thread_id;
  cs_mode mode;
  GArray * ranges;
  GPtrArray * copies;
};

struct _ObservedSwitch
{
  gpointer from;
  gpointer start_address;
  gpointer from_insn;
  gboolean backpatched;
};

#define GUM_TYPE_SWITCHING_STALKER_OBSERVER \
    (gum_switching_stalker_observer_get_type ())
G_DECLARE_FINAL_TYPE (GumSwitchingStalkerObserver,
                      gum_switching_stalker_observer, GUM,
                      SWITCHING_STALKER_OBSERVER, GObject)

struct _GumSwitchingStalkerObserver
{
  GObject parent;

  GumMemoryRange code;
  guint64 total;
  guint64 num_switch_callbacks;
  guint num_backpatches;
  GArray * switches;
  gboolean last_switch_in_code;
};

struct _WorkloadThread
{
  GumStalker * stalker;
  GumMemoryRange input;

  GThread * thread;
  guint32 checksum;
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

struct _FirstRouteSpinner
{
  GumStalker * stalker;
  RerouteFunc * originals;
  RerouteFunc * replacements;
  volatile GumThreadId thread_id;
  volatile gint current;
  volatile gint stop;
  volatile gint seen_original;
  volatile gint seen_replacement;
  volatile gint seen_other;
};

static void store_plt_slot (gpointer mem, gpointer user_data);
static void test_excluded_callee_registers (TestArmStalkerFixture * fixture,
    GumAddress code, GumAddress func, guint callee_offset, guint callee_size,
    guint regs_offset);
static void assert_scratch_registers_written (const guint32 * regs);
static void test_excluded_callee_lr_and_r12 (TestArmStalkerFixture * fixture,
    GumAddress code, GumAddress func, guint callee_offset, guint callee_size,
    guint regs_offset, GumAddress original_return_address);
static void test_excluded_callee_lr (TestArmStalkerFixture * fixture,
    GumAddress code, GumAddress func, guint callee_offset, guint callee_size,
    guint regs_offset, GumAddress original_return_address);
static void test_unfollow_in_excluded_callee (TestArmStalkerFixture * fixture,
    GumAddress code, GumAddress func, guint callee_offset, guint callee_size);
#ifdef HAVE_LINUX
static void test_kuser_helper_call_preserving_r12 (
    TestArmStalkerFixture * fixture, GumAddress func);
static void test_kuser_helper_tail_call (TestArmStalkerFixture * fixture,
    GumAddress func, GumAddress pop);
static gint run_forked_child (GumStalker * stalker);
#endif
static void code_patcher_start (CodePatcher * self);
static void code_patcher_stop (CodePatcher * self);
static void patch_code_pointer_on_thread (CodePatcher * patcher,
    GumAddress code, guint offset, GumAddress value);
static gpointer code_patcher_worker (gpointer data);

static void test_alu_write_to_pc (TestArmStalkerFixture * fixture,
    gconstpointer code, guint code_size, GumAddress addend);
static gboolean cpu_implements_armv7 (void);
static void test_observer_on_loop (TestArmStalkerFixture * fixture,
    const guint32 * code, guint code_size, GumAddress thumb_bit,
    gsize loop_offset, gsize branch_offset, gsize exit_offset);
static void assert_observed_switch (GumSwitchingStalkerObserver * observer,
    guint index, GumAddress from, GumAddress start_address,
    GumAddress from_insn, gboolean backpatched);
static void gum_switching_stalker_observer_iface_init (gpointer g_iface,
    gpointer iface_data);
static void gum_switching_stalker_observer_finalize (GObject * object);
static void gum_switching_stalker_observer_increment_total (
    GumStalkerObserver * observer);
static void gum_switching_stalker_observer_notify_backpatch (
    GumStalkerObserver * observer, const GumBackpatch * backpatch, gsize size);
static void gum_switching_stalker_observer_switch_callback (
    GumStalkerObserver * observer, gpointer from_address,
    gpointer start_address, gpointer from_insn, gpointer * target);
static void test_linked_call_loop (TestArmStalkerFixture * fixture,
    gconstpointer code, guint code_size, GumAddress thumb_bit,
    GumAddress expected_lr);
static void test_linked_call_events (TestArmStalkerFixture * fixture,
    gconstpointer code, guint code_size, GumAddress thumb_bit);
static GArray * collect_call_events (TestArmStalkerFixture * fixture,
    guint (* f) (void), gint trust_threshold);
static void gum_test_stalker_observer_iface_init (gpointer g_iface,
    gpointer iface_data);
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

static guint32 pretend_fixed_workload (const GumMemoryRange * input);
static guint32 run_workload (const GumMemoryRange * input,
    gconstpointer allocator);
static gdouble measure_workload_on_threads (WorkloadThread * threads,
    GThreadFunc func);
static gpointer run_workload_directly (gpointer data);
static gpointer run_workload_following_self (gpointer data);
static void count_and_keep (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static guint64 count_round_slow_paths (ReturnSiteFunc func, guint n,
    const volatile guint64 * counter, guint * result);
static gboolean test_log_fatal_func (const gchar * log_domain,
    GLogLevelFlags log_level, const gchar * message, gpointer user_data);
static GLogWriterOutput test_log_writer_func (GLogLevelFlags log_level,
    const GLogField * fields, gsize n_fields, gpointer user_data);
static void store_arm_user_data_reg (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void store_arm_user_data_reg_with_callout (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void store_r3_and_r6 (GumCpuContext * cpu_context, gpointer user_data);
static void read_released_arm_user_data_reg (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void store_thumb_user_data_reg (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void put_r3_callout_after_pc_relative_add (
    GumStalkerIterator * iterator, GumStalkerOutput * output,
    gpointer user_data);
static void store_r3 (GumCpuContext * cpu_context, gpointer user_data);
static void duplicate_adds (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void transform_arm_return_value (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void on_arm_ret (GumCpuContext * cpu_context, gpointer user_data);
static gboolean is_arm_mov_pc_lr (const guint8 * bytes, gsize size);
static void transform_thumb_return_value (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void on_thumb_ret (GumCpuContext * cpu_context,
    gpointer user_data);
static gboolean is_thumb_pop_pc (const guint8 * bytes, gsize size);
static void transform_thumb_flag_probes (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void on_thumb_flag_probe_before (GumCpuContext * cpu_context,
    gpointer user_data);
static void on_thumb_flag_probe_after (GumCpuContext * cpu_context,
    gpointer user_data);
static void replace_call_with_callout (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void replace_jumpout_with_callout (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void callout_set_cool (GumCpuContext * cpu_context, gpointer user_data);
static void add_callout_for_every_instruction (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void bump_num_callouts (GumCpuContext * cpu_context,
    gpointer user_data);
static void test_backpatch_with_padding (TestArmStalkerFixture * fixture,
    const guint32 * code, guint code_size, gboolean thumb, guint max_nops);
static void pad_conditional_branch (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void test_backpatch_rewriting_link_literals (
    TestArmStalkerFixture * fixture, const guint32 * code, guint code_size,
    cs_mode mode);
static void code_snapshot_init (CodeSnapshot * self,
    TestArmStalkerFixture * fixture, cs_mode mode);
static void code_snapshot_clear (CodeSnapshot * self);
static void code_snapshot_take (CodeSnapshot * self);
static gpointer code_snapshot_collect (gpointer data);
static gboolean code_snapshot_add_range (const GumRangeDetails * details,
    gpointer user_data);
static guint count_rewritten_link_literals (const CodeSnapshot * before,
    const CodeSnapshot * after);
static gboolean is_link_site_at (const guint8 * code, gsize offset,
    cs_mode mode);
static void test_entry_rerouting_while_executing (
    TestArmStalkerFixture * fixture, const guint32 * code, guint code_size,
    guint replacement_offset, cs_mode mode);
static gboolean reroute_and_await_sighting (RerouteSpinner * spinner,
    RerouteFunc target, volatile gint * sightings, gint64 deadline);
static gboolean route_and_await_sighting (GumStalker * stalker,
    GumThreadId thread_id, RerouteFunc original, RerouteFunc target,
    volatile gint * sightings, gint64 deadline);
static gpointer run_reroute_spinner (gpointer data);
static void test_first_routes_while_executing (
    TestArmStalkerFixture * fixture, const guint32 * code, guint code_size,
    guint replacement_offset, cs_mode mode);
static gboolean await_first_route_sighting (volatile gint * sightings,
    gint previous, gint64 deadline);
static gpointer run_first_route_spinner (gpointer data);
static guint count_entries_followed_by_frame_load (
    const CodeSnapshot * snapshot);
static void test_callout_writing_scratch_registers (
    TestArmStalkerFixture * fixture, GumAddress code, GumAddress func,
    guint callout_offset, guint regs_offset);
static void put_scratch_register_writing_callout (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void write_scratch_registers (GumCpuContext * cpu_context,
    gpointer user_data);
static void test_call_probe_writing_scratch_registers (
    TestArmStalkerFixture * fixture, GumAddress code, GumAddress func,
    GumAddress probe_target, guint regs_offset);
static void write_scratch_registers_from_probe (GumCallDetails * details,
    gpointer user_data);
static void unfollow_during_transform (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void test_invalidation_for_current_thread_with_target (GumAddress target,
    TestArmStalkerFixture * fixture);
static void modify_to_return_true_after_three_calls (
    GumStalkerIterator * iterator, GumStalkerOutput * output,
    gpointer user_data);
static void invalidate_after_three_calls (GumCpuContext * cpu_context,
    gpointer user_data);
static gboolean check_thread_modification_support (void);
static void leave_thread_unmodified (GumThreadId thread_id,
    GumCpuContext * cpu_context, gpointer user_data);
static void test_invalidation_for_specific_thread_with_target (
    GumAddress target, TestArmStalkerFixture * fixture);
static void start_invalidation_target (InvalidationTarget * target,
    gconstpointer target_function, TestArmStalkerFixture * fixture);
static void join_invalidation_target (InvalidationTarget * target);
static gpointer run_stalked_until_finished (gpointer data);
static void modify_to_return_true_on_subsequent_transform (
    GumStalkerIterator * iterator, GumStalkerOutput * output,
    gpointer user_data);
static void test_invalidation_block_growth_with_target (GumAddress target,
    TestArmStalkerFixture * fixture);
static void add_n_return_value_increments (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void test_invalidation_callout_release_with_target (GumAddress target,
    TestArmStalkerFixture * fixture);
static void test_linked_block_invalidation (TestArmStalkerFixture * fixture,
    const guint32 * code, guint code_size, guint target_offset, cs_mode mode);
static void add_n_increments_before_branch (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void test_code_across_ranges (TestArmStalkerFixture * fixture,
    const guint32 * code, guint code_size, guint target_offset, cs_mode mode);
static gint cross_range_call_stub (CrossRangeContext * ctx, guint index,
    GumAddress thumb_bit, gint value);
static void pad_filler_and_add_increments (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void put_n_callouts (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void count_callout_invocation (GumCpuContext * cpu_context,
    gpointer user_data);
static void count_callout_release (gpointer data);
static void test_invalidation_of_block_before (GumAddress target,
    GumAddress next_target, TestArmStalkerFixture * fixture);
static void blocking_call_loop_start (BlockingCallLoop * self,
    TestArmStalkerFixture * fixture);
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
static void test_forced_branch (TestArmStalkerFixture * fixture,
    GumAddress code, gsize branch_offset, gsize branch_size,
    gsize taken_offset, gboolean taken_naturally);
static void force_branch (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void insert_callout_after_cmp (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void bump_num_cmp_callouts (GumCpuContext * cpu_context,
    gpointer user_data);
static gpointer run_stalked_briefly (gpointer data);
static gpointer run_stalked_into_termination (gpointer data);
static void test_unfollow_of_looping_thread (TestArmStalkerFixture * fixture,
    TestWaitKind kind);
#ifndef HAVE_WINDOWS
static void test_refollow_after_blocking_read (TestArmStalkerFixture * fixture,
    cs_mode mode);
#endif
static void test_follow_of_running_thread (TestArmStalkerFixture * fixture,
    TestFollowHistory history, cs_mode mode);
static GumStalkerTransformer * make_block_counter (volatile gint * count);
static void count_blocks (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void count_block (GumCpuContext * cpu_context, gpointer user_data);
static GThread * start_wait_loop_body (TestArmStalkerFixture * fixture,
    WaitLoop * loop, cs_mode mode);
static gpointer run_wait_loop_body (gpointer data);
static void count_compile_event (const GumEvent * event,
    GumCpuContext * cpu_context, gpointer user_data);
static void wait_loop_step (WaitLoop * self);
static gpointer run_wait_loop (gpointer data);
static gpointer increment_integer (gpointer data);
static void patch_code_pointer (GumAddress code, guint offset,
    GumAddress value);
static void patch_code_pointer_slot (gpointer mem, gpointer user_data);

#ifdef HAVE_LINUX
typedef struct _PrefetchArena PrefetchArena;

struct _PrefetchArena
{
  lzma_allocator allocator;
  guint8 * base;
  gsize size;
  gsize used;
};

#define PREFETCH_ARENA_SIZE (128 * 1024 * 1024)
#define PREFETCH_ARENA_ALIGNMENT 64

static void prefetch_on_event (const GumEvent * event,
    GumCpuContext * cpu_context, gpointer user_data);
static void prefetch_run_child (GumStalker * stalker,
    const GumMemoryRange * input, PrefetchArena * arena,
    int compile_fd, int execute_fd);
static void prefetch_activation_target (void);
static void prefetch_write_blocks (int fd, GHashTable * table);
static void prefetch_read_blocks (int fd, GHashTable * table);
static void prefetch_arena_init (PrefetchArena * self);
static void prefetch_arena_clear (PrefetchArena * self);
static void prefetch_arena_reset (PrefetchArena * self);
static void * prefetch_arena_alloc (void * opaque, size_t nmemb, size_t size);
static void prefetch_arena_free (void * opaque, void * ptr);

static GHashTable * prefetch_compiled = NULL;
static GHashTable * prefetch_executed = NULL;
#endif

G_DEFINE_TYPE_EXTENDED (GumTestStalkerObserver,
                        gum_test_stalker_observer,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (GUM_TYPE_STALKER_OBSERVER,
                            gum_test_stalker_observer_iface_init))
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
#ifdef HAVE_LINUX
static gpointer run_signal_parking_loop (gpointer data);
static void signal_parking_await_progress (SignalParking * self);
static void park_in_signal_handler (int sig);

static SignalParking * signal_parking;
#endif
static void await_run (WaitLoop * loop, volatile gint * runs);
static void query_following (const GumCpuContext * cpu_context,
    gpointer user_data);
static void check_sentinels_across_runs (TestArmStalkerFixture * fixture,
    SentinelLoopKind kind);
static gboolean check_ge_support (TestArmStalkerFixture * fixture);
static void count_run_clobbering_ge (const GumCpuContext * cpu_context,
    gpointer user_data);
static void sentinel_loop_start (SentinelLoop * self, SentinelLoopKind kind,
    guint32 ge);
static void write_arm_sentinel_loop (SentinelLoop * self, GumArmWriter * cw);
static void write_thumb_sentinel_loop (SentinelLoop * self,
    GumThumbWriter * cw);
static void put_thumb_branch_unless (GumThumbWriter * cw, arm_cc cc,
    gconstpointer label_id);
static void write_thumb_it_loop (SentinelLoop * self, GumThumbWriter * cw);
static gpointer run_sentinel_loop (gpointer data);
static void sentinel_loop_await_progress (SentinelLoop * self);
static void sentinel_loop_stop (SentinelLoop * self);
static void watchdog_start (Watchdog * self, guint seconds);
static gpointer watchdog_run (gpointer data);
static void watchdog_stop (Watchdog * self);

TESTCASE (trust_should_be_one_by_default)
{
  g_assert_cmpuint (gum_stalker_get_trust_threshold (fixture->stalker), ==, 1);
}

TESTCASE (deactivate_unsupported)
{
  g_test_expect_message (G_LOG_DOMAIN, G_LOG_LEVEL_WARNING,
      "Activate/deactivate unsupported");
  gum_stalker_deactivate (fixture->stalker);
  g_test_assert_expected_messages ();
}

TESTCASE (activate_unsupported)
{
  g_test_expect_message (G_LOG_DOMAIN, G_LOG_LEVEL_WARNING,
      "Activate/deactivate unsupported");
  gum_stalker_activate (fixture->stalker, NULL);
  g_test_assert_expected_messages ();
}

TESTCODE (arm_flat_code,
  0x00, 0x00, 0x40, 0xe0, /* sub r0, r0, r0  */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1   */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1   */
  0x0e, 0xf0, 0xa0, 0xe1  /* mov pc, lr      */
);

TESTCODE (thumb_flat_code,
  0x00, 0xb5,             /* push {lr}       */
  0x00, 0x1a,             /* subs r0, r0, r0 */
  0x01, 0x30,             /* adds r0, 1      */
  0x01, 0x30,             /* adds r0, 1      */
  0x00, 0xbd              /* pop {pc}        */
);

TESTCASE (arm_no_events)
{
  INVOKE_ARM_EXPECTING (GUM_NOTHING, arm_flat_code, 2);

  g_assert_cmpuint (fixture->sink->events->length, ==, 0);
}

TESTCASE (thumb_no_events)
{
  INVOKE_THUMB_EXPECTING (GUM_NOTHING, thumb_flat_code, 2);

  g_assert_cmpuint (fixture->sink->events->length, ==, 0);
}

TESTCASE (arm_exec_events_generated)
{
  GumAddress func;

  func = INVOKE_ARM_EXPECTING (GUM_EXEC, arm_flat_code, 2);

  g_assert_cmpuint (fixture->sink->events->length, ==,
      INVOKER_INSN_COUNT + (CODE_SIZE (arm_flat_code) / 4));

  GUM_ASSERT_EVENT_ADDR (exec, 0, location,
      fixture->invoker + INVOKER_IMPL_OFFSET);
  GUM_ASSERT_EVENT_ADDR (exec, 1, location,
      fixture->invoker + INVOKER_IMPL_OFFSET + 4);

  GUM_ASSERT_EVENT_ADDR (exec, 2, location, func);
  GUM_ASSERT_EVENT_ADDR (exec, 3, location, func + 4);
  GUM_ASSERT_EVENT_ADDR (exec, 4, location, func + 8);
  GUM_ASSERT_EVENT_ADDR (exec, 5, location, func + 12);

  GUM_ASSERT_EVENT_ADDR (exec, 6, location,
      fixture->invoker + INVOKER_IMPL_OFFSET + 8);
  GUM_ASSERT_EVENT_ADDR (exec, 7, location,
      fixture->invoker + INVOKER_IMPL_OFFSET + 12);
  GUM_ASSERT_EVENT_ADDR (exec, 8, location,
      fixture->invoker + INVOKER_IMPL_OFFSET + 16);
  GUM_ASSERT_EVENT_ADDR (exec, 9, location,
      fixture->invoker + INVOKER_IMPL_OFFSET + 20);
}

TESTCASE (thumb_exec_events_generated)
{
  GumAddress func;

  func = INVOKE_THUMB_EXPECTING (GUM_EXEC, thumb_flat_code, 2);

  g_assert_cmpuint (fixture->sink->events->length, ==,
      INVOKER_INSN_COUNT + (CODE_SIZE (thumb_flat_code) / 2));

  GUM_ASSERT_EVENT_ADDR (exec, 0, location,
      fixture->invoker + INVOKER_IMPL_OFFSET);
  GUM_ASSERT_EVENT_ADDR (exec, 1, location,
      fixture->invoker + INVOKER_IMPL_OFFSET + 4);

  GUM_ASSERT_EVENT_ADDR (exec, 2, location, func + 0 + 1);
  GUM_ASSERT_EVENT_ADDR (exec, 3, location, func + 2 + 1);
  GUM_ASSERT_EVENT_ADDR (exec, 4, location, func + 4 + 1);
  GUM_ASSERT_EVENT_ADDR (exec, 5, location, func + 6 + 1);
  GUM_ASSERT_EVENT_ADDR (exec, 6, location, func + 8 + 1);

  GUM_ASSERT_EVENT_ADDR (exec, 7, location,
      fixture->invoker + INVOKER_IMPL_OFFSET + 8);
  GUM_ASSERT_EVENT_ADDR (exec, 8, location,
      fixture->invoker + INVOKER_IMPL_OFFSET + 12);
  GUM_ASSERT_EVENT_ADDR (exec, 9, location,
      fixture->invoker + INVOKER_IMPL_OFFSET + 16);
  GUM_ASSERT_EVENT_ADDR (exec, 10, location,
      fixture->invoker + INVOKER_IMPL_OFFSET + 20);
}

TESTCASE (arm_call_events_generated)
{
  GumAddress func;

  func = INVOKE_ARM_EXPECTING (GUM_CALL, arm_flat_code, 2);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_CALL_INSN_COUNT);

  GUM_ASSERT_EVENT_ADDR (call, 0, target, func);
  GUM_ASSERT_EVENT_ADDR (call, 0, depth, 0);
}

TESTCASE (thumb_call_events_generated)
{
  GumAddress func;

  func = INVOKE_THUMB_EXPECTING (GUM_CALL, thumb_flat_code, 2);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_CALL_INSN_COUNT);

  GUM_ASSERT_EVENT_ADDR (call, 0, target, func + 1);
  GUM_ASSERT_EVENT_ADDR (call, 0, depth, 0);
}

TESTCODE (arm_block_events,
  0x00, 0x00, 0x40, 0xe0, /* sub r0, r0, r0 */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1  */
  0x00, 0x00, 0x00, 0xea, /* b beach        */

  0xf0, 0x00, 0xf0, 0xe7, /* udf 0          */

  /* beach:                                 */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1  */
  0x0e, 0xf0, 0xa0, 0xe1  /* mov pc, lr     */
);

TESTCASE (arm_block_events_generated)
{
  GumAddress func;

  func = INVOKE_ARM_EXPECTING (GUM_BLOCK, arm_block_events, 2);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_BLOCK_COUNT + 1);

  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX, start, func);
  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX, end, func + (3 * 4));
}

TESTCODE (arm_loop,
  0x00, 0x00, 0xa0, 0xe3, /* mov r0, 0      */
  0x04, 0x10, 0xa0, 0xe3, /* mov r1, 4      */
  /* again:                                 */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1  */
  0x01, 0x10, 0x51, 0xe2, /* subs r1, r1, 1 */
  0xfc, 0xff, 0xff, 0x1a, /* bne again      */
  0x0e, 0xf0, 0xa0, 0xe1  /* mov pc, lr     */
);

TESTCASE (arm_compile_events_should_be_emitted_once_per_block)
{
  GumAddress func;

  func = INVOKE_ARM_EXPECTING (GUM_COMPILE, arm_loop, 4);

  g_assert_cmpuint (fixture->sink->events->length, ==,
      INVOKER_BLOCK_COUNT + 2);

  GUM_ASSERT_EVENT_ADDR (compile, INVOKEE_BLOCK_INDEX, start, func);
  GUM_ASSERT_EVENT_ADDR (compile, INVOKEE_BLOCK_INDEX, end, func + 20);
  GUM_ASSERT_EVENT_ADDR (compile, INVOKEE_BLOCK_INDEX + 1, start, func + 8);
  GUM_ASSERT_EVENT_ADDR (compile, INVOKEE_BLOCK_INDEX + 1, end, func + 20);
  GUM_ASSERT_EVENT_ADDR (compile, INVOKEE_BLOCK_INDEX + 2, start, func + 20);
  GUM_ASSERT_EVENT_ADDR (compile, INVOKEE_BLOCK_INDEX + 2, end, func + 24);
}

TESTCODE (thumb_loop,
  0x00, 0xb5, /* push {lr}      */
  0x00, 0x20, /* movs r0, 0     */
  0x04, 0x21, /* movs r1, 4     */
  /* again:                     */
  0x01, 0x30, /* adds r0, 1     */
  0x01, 0x39, /* subs r1, 1     */
  0xfc, 0xd1, /* bne again      */
  0x00, 0xbd  /* pop {pc}       */
);

TESTCASE (thumb_compile_events_should_be_emitted_once_per_block)
{
  GumAddress func;

  func = INVOKE_THUMB_EXPECTING (GUM_COMPILE, thumb_loop, 4);

  g_assert_cmpuint (fixture->sink->events->length, ==,
      INVOKER_BLOCK_COUNT + 2);

  GUM_ASSERT_EVENT_ADDR (compile, INVOKEE_BLOCK_INDEX, start, func + 1);
  GUM_ASSERT_EVENT_ADDR (compile, INVOKEE_BLOCK_INDEX, end, func + 12 + 1);
  GUM_ASSERT_EVENT_ADDR (compile, INVOKEE_BLOCK_INDEX + 1, start, func + 6 + 1);
  GUM_ASSERT_EVENT_ADDR (compile, INVOKEE_BLOCK_INDEX + 1, end, func + 12 + 1);
  GUM_ASSERT_EVENT_ADDR (compile, INVOKEE_BLOCK_INDEX + 2, start,
      func + 12 + 1);
  GUM_ASSERT_EVENT_ADDR (compile, INVOKEE_BLOCK_INDEX + 2, end, func + 14 + 1);
}

TESTCODE (thumb_block_events,
  0x00, 0xb5, /* push {lr}       */
  0x00, 0x1a, /* subs r0, r0, r0 */
  0x01, 0x30, /* adds r0, 1      */
  0x00, 0xe0, /* b beach         */

  0x00, 0xde, /* udf 0           */

  /* beach:                      */
  0x01, 0x30, /* adds r0, 1      */
  0x00, 0xbd  /* pop {pc}        */
);

TESTCASE (thumb_block_events_generated)
{
  GumAddress func;

  func = INVOKE_THUMB_EXPECTING (GUM_BLOCK, thumb_block_events, 2);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_BLOCK_COUNT + 1);

  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX, start, func + 1);
  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX, end, func + (4 * 2) + 1);
}

TESTCODE (arm_nested_call,
  0x00, 0x40, 0x2d, 0xe9, /* stmdb sp!, {lr} */
  0x00, 0x00, 0x40, 0xe0, /* sub r0, r0, r0  */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1   */
  0x02, 0x00, 0x00, 0xeb, /* bl func_a       */
  0x06, 0x00, 0x00, 0xeb, /* bl func_b       */
  0x00, 0x40, 0xbd, 0xe8, /* ldm sp!, {lr}   */
  0x0e, 0xf0, 0xa0, 0xe1, /* mov pc, lr      */

  /* func_a:                                 */
  0x00, 0x40, 0x2d, 0xe9, /* stmdb sp!, {lr} */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1   */
  0x01, 0x00, 0x00, 0xeb, /* bl func_b       */
  0x00, 0x40, 0xbd, 0xe8, /* ldm sp!, {lr}   */
  0x0e, 0xf0, 0xa0, 0xe1, /* mov pc, lr      */

  /* func_b:                                 */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1   */
  0x0e, 0xf0, 0xa0, 0xe1  /* mov pc, lr      */
);

TESTCASE (arm_nested_call_events_generated)
{
  GumAddress func;

  func = INVOKE_ARM_EXPECTING (GUM_CALL, arm_nested_call, 4);

  g_assert_cmpuint (fixture->sink->events->length, ==,
      INVOKER_CALL_INSN_COUNT + 3);

  GUM_ASSERT_EVENT_ADDR (call, 0, target, func);
  GUM_ASSERT_EVENT_ADDR (call, 0, depth, 0);

  GUM_ASSERT_EVENT_ADDR (call, 1, location, func + (3 * 4));
  GUM_ASSERT_EVENT_ADDR (call, 1, target, func + (7 * 4));
  GUM_ASSERT_EVENT_ADDR (call, 1, depth, 1);

  GUM_ASSERT_EVENT_ADDR (call, 2, location, func + (9 * 4));
  GUM_ASSERT_EVENT_ADDR (call, 2, target, func + (12 * 4));
  GUM_ASSERT_EVENT_ADDR (call, 2, depth, 2);

  GUM_ASSERT_EVENT_ADDR (call, 3, location, func + (4 * 4));
  GUM_ASSERT_EVENT_ADDR (call, 3, target, func + (12 * 4));
  GUM_ASSERT_EVENT_ADDR (call, 3, depth, 1);
}

TESTCODE (thumb_nested_call,
  0x00, 0xb5,             /* push {lr}       */
  0x00, 0x1a,             /* subs r0, r0, r0 */
  0x01, 0x30,             /* adds r0, 1      */
  0x00, 0xf0, 0x03, 0xf8, /* bl func_a       */
  0x00, 0xf0, 0x06, 0xf8, /* bl func_b       */
  0x00, 0xbd,             /* pop {pc}        */

  /* func_a:                                 */
  0x00, 0xb5,             /* push {lr}       */
  0x01, 0x30,             /* adds r0, 1      */
  0x00, 0xf0, 0x01, 0xf8, /* bl func_b       */
  0x00, 0xbd,             /* pop {pc}        */

  /* func_b:                                 */
  0x00, 0xb5,             /* push {lr}       */
  0x01, 0x30,             /* adds r0, 1      */
  0x00, 0xbd              /* pop {pc}        */
);

TESTCASE (absolute_arm_nested_call_events_generated)
{
  _gum_stalker_force_absolute_addressing (fixture->stalker);

  test_arm_stalker_arm_nested_call_events_generated (fixture, data);
}

TESTCASE (thumb_nested_call_events_generated)
{
  GumAddress func;

  func = INVOKE_THUMB_EXPECTING (GUM_CALL, thumb_nested_call, 4);

  g_assert_cmpuint (fixture->sink->events->length, ==,
      INVOKER_CALL_INSN_COUNT + 3);

  GUM_ASSERT_EVENT_ADDR (call, 0, target, func + 1);
  GUM_ASSERT_EVENT_ADDR (call, 0, depth, 0);

  GUM_ASSERT_EVENT_ADDR (call, 1, location, func + 6 + 1);
  GUM_ASSERT_EVENT_ADDR (call, 1, target, func + 16 + 1);
  GUM_ASSERT_EVENT_ADDR (call, 1, depth, 1);

  GUM_ASSERT_EVENT_ADDR (call, 2, location, func + 20 + 1);
  GUM_ASSERT_EVENT_ADDR (call, 2, target, func + 26 + 1);
  GUM_ASSERT_EVENT_ADDR (call, 2, depth, 2);

  GUM_ASSERT_EVENT_ADDR (call, 3, location, func + 10 + 1);
  GUM_ASSERT_EVENT_ADDR (call, 3, target, func + 26 + 1);
  GUM_ASSERT_EVENT_ADDR (call, 3, depth, 1);
}

TESTCASE (absolute_thumb_nested_call_events_generated)
{
  _gum_stalker_force_absolute_addressing (fixture->stalker);

  test_arm_stalker_thumb_nested_call_events_generated (fixture, data);
}

TESTCASE (arm_nested_ret_events_generated)
{
  GumAddress func;

  func = INVOKE_ARM_EXPECTING (GUM_RET, arm_nested_call, 4);

  g_assert_cmpuint (fixture->sink->events->length, ==, 4);

  GUM_ASSERT_EVENT_ADDR (ret, 0, location, func + (13 * 4));
  GUM_ASSERT_EVENT_ADDR (ret, 0, target, func + (10 * 4));
  GUM_ASSERT_EVENT_ADDR (ret, 0, depth, 2);

  GUM_ASSERT_EVENT_ADDR (ret, 1, location, func + (11 * 4));
  GUM_ASSERT_EVENT_ADDR (ret, 1, target, func + (4 * 4));
  GUM_ASSERT_EVENT_ADDR (ret, 1, depth, 1);

  GUM_ASSERT_EVENT_ADDR (ret, 2, location, func + (13 * 4));
  GUM_ASSERT_EVENT_ADDR (ret, 2, target, func + (5 * 4));
  GUM_ASSERT_EVENT_ADDR (ret, 2, depth, 1);

  GUM_ASSERT_EVENT_ADDR (ret, 3, location, func + (6 * 4));
  GUM_ASSERT_EVENT_ADDR (ret, 3, depth, 0);
}

TESTCASE (thumb_nested_ret_events_generated)
{
  GumAddress func;

  func = INVOKE_THUMB_EXPECTING (GUM_RET, thumb_nested_call, 4);

  g_assert_cmpuint (fixture->sink->events->length, ==, 4);

  GUM_ASSERT_EVENT_ADDR (ret, 0, location, func + 30 + 1);
  GUM_ASSERT_EVENT_ADDR (ret, 0, target, func + 24 + 1);
  GUM_ASSERT_EVENT_ADDR (ret, 0, depth, 2);

  GUM_ASSERT_EVENT_ADDR (ret, 1, location, func + 24 + 1);
  GUM_ASSERT_EVENT_ADDR (ret, 1, target, func + 10 + 1);
  GUM_ASSERT_EVENT_ADDR (ret, 1, depth, 1);

  GUM_ASSERT_EVENT_ADDR (ret, 2, location, func + 30 + 1);
  GUM_ASSERT_EVENT_ADDR (ret, 2, target, func + 14 + 1);
  GUM_ASSERT_EVENT_ADDR (ret, 2, depth, 1);

  GUM_ASSERT_EVENT_ADDR (ret, 3, location, func + 14 + 1);
  GUM_ASSERT_EVENT_ADDR (ret, 3, depth, 0);
}

typedef struct _CallProbeContext CallProbeContext;

struct _CallProbeContext
{
  guint num_calls;
  gpointer target_address;
  gpointer return_address;
};

static void test_call_probe (GumAddress func, GumAddress func_a,
    GumAddress return_address, TestArmStalkerFixture * fixture);
static void probe_func_a_invocation (GumCallDetails * details,
    gpointer user_data);

TESTCODE (arm_call_probe,
  0x00, 0x44, 0x2d, 0xe9, /* push {r10, lr}   */
  0xaa, 0xa0, 0xa0, 0xe3, /* mov r10, 0xaa    */
  0x44, 0x30, 0xa0, 0xe3, /* mov r3, 0x44     */
  0x33, 0x20, 0xa0, 0xe3, /* mov r2, 0x33     */
  0x22, 0x10, 0xa0, 0xe3, /* mov r1, 0x22     */
  0x11, 0x00, 0xa0, 0xe3, /* mov r0, 0x11     */
  0x03, 0x00, 0x2d, 0xe9, /* push {r0, r1}    */
  0x06, 0x00, 0x00, 0xeb, /* bl func_a        */
  0x03, 0x00, 0xbd, 0xe8, /* pop {r0, r1}     */
  0x88, 0x30, 0xa0, 0xe3, /* mov r3, 0x88     */
  0x77, 0x20, 0xa0, 0xe3, /* mov r2, 0x77     */
  0x66, 0x10, 0xa0, 0xe3, /* mov r1, 0x66     */
  0x55, 0x00, 0xa0, 0xe3, /* mov r0, 0x55     */
  0x02, 0x00, 0x00, 0xeb, /* bl func_b        */
  0x00, 0x84, 0xbd, 0xe8, /* pop {r10, pc}    */

  /* func_a: */
  0x88, 0x00, 0xa0, 0xe3, /* mov r0, 0x88     */
  0x0e, 0xf0, 0xa0, 0xe1, /* mov pc, lr       */

  /* func_b: */
  0x99, 0x00, 0xa0, 0xe3, /* mov r0, 0x99     */
  0x0e, 0xf0, 0xa0, 0xe1, /* mov pc, lr       */
);

TESTCODE (thumb_call_probe,
  0x50, 0x46,             /* mov r0, r10    */
  0x01, 0xb5,             /* push {r0, lr}  */
  0xaa, 0x20,             /* movs r0, #0xaa */
  0x82, 0x46,             /* mov r10, r0    */
  0x44, 0x23,             /* movs r3, #0x44 */
  0x33, 0x22,             /* movs r2, #0x33 */
  0x22, 0x21,             /* movs r1, #0x22 */
  0x11, 0x20,             /* movs r0, #0x11 */
  0x03, 0xb4,             /* push {r0, r1}  */
  0x00, 0xf0, 0x0a, 0xf8, /* bl func_a      */
  0x03, 0xbc,             /* pop {r0, r1}   */
  0x88, 0x23,             /* movs r3, #0x88 */
  0x77, 0x22,             /* movs r2, #0x77 */
  0x66, 0x21,             /* movs r1, #0x66 */
  0x55, 0x20,             /* movs r0, #0x55 */
  0x00, 0xf0, 0x05, 0xf8, /* bl func_b      */
  0x02, 0xbc,             /* pop {r1}       */
  0x8a, 0x46,             /* mov r10, r1    */
  0x00, 0xbd,             /* pop {pc}       */

  /* func_a: */
  0x88, 0x20,             /* movs r0, #0x88 */
  0x70, 0x47,             /* bx lr          */

  /* func_b: */
  0x99, 0x20,             /* movs r0, #0x99 */
  0x70, 0x47,             /* bx lr          */
);

TESTCASE (arm_call_probe)
{
  GumAddress func = DUP_TESTCODE (arm_call_probe);

  test_call_probe (
      func,
      func + 15 * 4,
      func + 8 * 4,
      fixture);
}

TESTCASE (thumb_call_probe)
{
  GumAddress func = DUP_TESTCODE (thumb_call_probe);

  test_call_probe (
      func + 1,
      func + 42 + 1,
      func + 22 + 1,
      fixture);
}

static void
test_call_probe (GumAddress func,
                 GumAddress func_a,
                 GumAddress return_address,
                 TestArmStalkerFixture * fixture)
{
  gpointer func_a_ptr;
  CallProbeContext probe_ctx, secondary_probe_ctx;
  GumProbeId probe_id;

  func_a_ptr = GSIZE_TO_POINTER (func_a);

  probe_ctx.num_calls = 0;
  probe_ctx.target_address = func_a_ptr;
  probe_ctx.return_address = GSIZE_TO_POINTER (return_address);
  probe_id = gum_stalker_add_call_probe (fixture->stalker, func_a_ptr,
      probe_func_a_invocation, &probe_ctx, NULL);
  FOLLOW_AND_INVOKE (func);
  g_assert_cmpuint (probe_ctx.num_calls, ==, 1);

  secondary_probe_ctx.num_calls = 0;
  secondary_probe_ctx.target_address = probe_ctx.target_address;
  secondary_probe_ctx.return_address = probe_ctx.return_address;
  gum_stalker_add_call_probe (fixture->stalker, func_a_ptr,
      probe_func_a_invocation, &secondary_probe_ctx, NULL);
  FOLLOW_AND_INVOKE (func);
  g_assert_cmpuint (probe_ctx.num_calls, ==, 2);
  g_assert_cmpuint (secondary_probe_ctx.num_calls, ==, 1);

  gum_stalker_remove_call_probe (fixture->stalker, probe_id);
  FOLLOW_AND_INVOKE (func);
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

  g_assert_cmphex (cpu_context->pc, ==,
      GPOINTER_TO_SIZE (ctx->target_address) & ~1);
  g_assert_cmphex (cpu_context->lr, ==,
      GPOINTER_TO_SIZE (ctx->return_address));
  g_assert_cmphex (cpu_context->r[0], ==, 0x11);
  g_assert_cmphex (cpu_context->r[1], ==, 0x22);
  g_assert_cmphex (cpu_context->r[2], ==, 0x33);
  g_assert_cmphex (cpu_context->r[3], ==, 0x44);
  g_assert_cmphex (cpu_context->r10, ==, 0xaa);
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

typedef struct _CalloutStats CalloutStats;
typedef struct _ExecCtxReferenceScan ExecCtxReferenceScan;

struct _CalloutStats
{
  guint n_instrumented;
  guint n_callouts;
};

struct _ExecCtxReferenceScan
{
  GumStalker * stalker;
  GumThreadId thread_id;
  GArray * exec_ctx_memory;
  gboolean expects_references;
  gsize n_code_bytes;
  guint n_references;
  cs_mode mode;
  csh capstone;
  cs_insn * insn;
  gsize callout_address;
  gsize callout_entry_data;
  guint n_literal_loads;
  guint n_callout_entry_loads;
  guint n_inline_callout_entry_loads;
};

static void instrument_first_blocks (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void count_callout (GumCpuContext * cpu_context, gpointer user_data);
static void exercise_generated_code (void);
static gint compare_ints (gconstpointer a, gconstpointer b);
static gpointer scan_generated_code (gpointer data);
static gboolean collect_range (const GumRangeDetails * details,
    gpointer user_data);
static void scan_code (ExecCtxReferenceScan * scan, cs_mode mode);
static gboolean scan_code_range (const GumRangeDetails * details,
    gpointer user_data);
static void check_literal_load (ExecCtxReferenceScan * scan,
    const cs_insn * insn, gsize literal, const GumMemoryRange * range);
static void check_reference (ExecCtxReferenceScan * scan, gsize location,
    gsize value);

TESTCASE (generated_code_should_not_reference_exec_ctx)
{
  CalloutStats stats = { 0, };
  ExecCtxReferenceScan scan;

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      instrument_first_blocks, &stats, NULL);
  fixture->sink->mask = GUM_CALL | GUM_RET | GUM_BLOCK;

  scan.stalker = fixture->stalker;
  scan.thread_id = gum_process_get_current_thread_id ();
  scan.exec_ctx_memory = g_array_new (FALSE, FALSE, sizeof (GumMemoryRange));
  scan.expects_references = !_gum_stalker_generated_code_is_thread_agnostic ();
  scan.n_code_bytes = 0;
  scan.n_references = 0;
  scan.callout_address = GPOINTER_TO_SIZE (
      GUM_FUNCPTR_TO_POINTER (count_callout));
  scan.callout_entry_data = 0;
  scan.n_literal_loads = 0;
  scan.n_callout_entry_loads = 0;
  scan.n_inline_callout_entry_loads = 0;

  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));
  exercise_generated_code ();
  gum_stalker_invalidate (fixture->stalker, compare_ints);
  exercise_generated_code ();
  g_thread_join (g_thread_new ("stalker-scan", scan_generated_code, &scan));
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (stats.n_callouts, !=, 0);
  g_assert_cmpuint (scan.exec_ctx_memory->len, ==, 3);
  g_assert_cmpuint (scan.n_code_bytes, !=, 0);
  g_assert_cmpuint (scan.n_literal_loads, !=, 0);
  g_assert_cmpuint (scan.n_callout_entry_loads, !=, 0);
  g_assert_cmpuint (scan.n_inline_callout_entry_loads, ==, 0);
  if (scan.expects_references)
    g_assert_cmpuint (scan.n_references, !=, 0);
  else
    g_assert_cmpuint (scan.n_references, ==, 0);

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

static gpointer
scan_generated_code (gpointer data)
{
  ExecCtxReferenceScan * scan = data;

  _gum_stalker_enumerate_exec_ctx_memory (scan->stalker, scan->thread_id,
      collect_range, scan->exec_ctx_memory);

  cs_arch_register_arm ();
  scan_code (scan, CS_MODE_ARM);
  scan_code (scan, CS_MODE_THUMB);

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

static void
scan_code (ExecCtxReferenceScan * scan,
           cs_mode mode)
{
  scan->mode = mode;
  cs_open (CS_ARCH_ARM, mode, &scan->capstone);
  cs_option (scan->capstone, CS_OPT_DETAIL, CS_OPT_ON);
  scan->insn = cs_malloc (scan->capstone);

  _gum_stalker_enumerate_code (scan->stalker, scan->thread_id, mode,
      scan_code_range, scan);

  cs_free (scan->insn, 1);
  cs_close (&scan->capstone);
}

static gboolean
scan_code_range (const GumRangeDetails * details,
                 gpointer user_data)
{
  ExecCtxReferenceScan * scan = user_data;
  const GumMemoryRange * range = details->range;
  cs_insn * insn = scan->insn;
  const uint8_t * code;
  size_t remaining;
  uint64_t address;

  code = GSIZE_TO_POINTER (range->base_address);
  remaining = range->size;
  address = range->base_address;

  while (remaining != 0)
  {
    const cs_arm * arm;
    guint i;

    if (!cs_disasm_iter (scan->capstone, &code, &remaining, &address, insn))
    {
      gsize step = MIN (remaining, (gsize) 2);

      code += step;
      remaining -= step;
      address += step;
      continue;
    }

    arm = &insn->detail->arm;

    for (i = 0; i != arm->op_count; i++)
    {
      const cs_arm_op * op = &arm->operands[i];

      if (op->type == ARM_OP_MEM && op->mem.base == ARM_REG_PC &&
          op->mem.index == ARM_REG_INVALID)
      {
        gsize pc = (scan->mode == CS_MODE_THUMB)
            ? ((insn->address + 4) & ~((gsize) 3))
            : insn->address + 8;

        check_literal_load (scan, insn, pc + op->mem.disp, range);
      }
    }

    if (insn->id == ARM_INS_B && arm->cc == ARM_CC_AL &&
        arm->operands[0].type == ARM_OP_IMM)
    {
      gsize target = (gsize) arm->operands[0].imm;

      if (target >= address &&
          target < range->base_address + range->size)
      {
        gsize skip = target - address;

        code += skip;
        remaining -= skip;
        address = target;
      }
    }
  }

  scan->n_code_bytes += range->size;

  return TRUE;
}

static void
check_literal_load (ExecCtxReferenceScan * scan,
                    const cs_insn * insn,
                    gsize literal,
                    const GumMemoryRange * range)
{
  gsize value;
  const gsize * entry;
  gboolean is_inline;

  if (literal < range->base_address ||
      literal + sizeof (gsize) > range->base_address + range->size)
    return;

  value = *((const gsize *) GSIZE_TO_POINTER (literal));

  scan->n_literal_loads++;
  check_reference (scan, insn->address, value);

  entry = GSIZE_TO_POINTER (value);
  if (value % sizeof (gsize) != 0 ||
      !gum_memory_is_readable (entry, 2 * sizeof (gsize)) ||
      entry[0] != scan->callout_address ||
      entry[1] != scan->callout_entry_data)
  {
    return;
  }

  is_inline = value >= range->base_address &&
      value < range->base_address + range->size;
  if (is_inline)
    scan->n_inline_callout_entry_loads++;
  else
    scan->n_callout_entry_loads++;
}

static void
check_reference (ExecCtxReferenceScan * scan,
                 gsize location,
                 gsize value)
{
  guint i;

  for (i = 0; i != scan->exec_ctx_memory->len; i++)
  {
    const GumMemoryRange * r =
        &g_array_index (scan->exec_ctx_memory, GumMemoryRange, i);

    if (value >= r->base_address && value < r->base_address + r->size)
    {
      if (!scan->expects_references)
      {
        g_printerr ("Code at 0x%" G_GSIZE_MODIFIER "x references ExecCtx "
            "memory at 0x%" G_GSIZE_MODIFIER "x\n", location, value);
      }
      scan->n_references++;
    }
  }
}

#ifdef HAVE_GLIBC

#if defined (GUM_HAVE_THREAD_AGNOSTIC_CODE) && __ARM_ARCH < 7
static gboolean cpu_has_thread_register (void);
#endif

TESTCASE (generated_code_should_only_rely_on_cells_outliving_follow)
{
#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE
  gboolean can_unfollow_before_tls_teardown;
  GumModule * nptl;

# if __ARM_ARCH < 7
  if (!cpu_has_thread_register ())
  {
    g_assert_false (_gum_stalker_generated_code_is_thread_agnostic ());
    return;
  }
# endif

  nptl = gum_process_find_module_by_address (
      gum_module_find_global_export_by_name ("pthread_create"));
  can_unfollow_before_tls_teardown = gum_module_find_export_by_name (
      gum_process_get_libc_module (), "__call_tls_dtors") != 0 ||
      gum_module_find_symbol_by_name (nptl, "__nptl_deallocate_tsd") != 0;
  g_object_unref (nptl);

  g_assert_cmpint (_gum_stalker_generated_code_is_thread_agnostic (), ==,
      can_unfollow_before_tls_teardown);
#else
  g_assert_false (_gum_stalker_generated_code_is_thread_agnostic ());
#endif
}

#if defined (GUM_HAVE_THREAD_AGNOSTIC_CODE) && __ARM_ARCH < 7

static gboolean
cpu_has_thread_register (void)
{
# ifdef HAVE_GETAUXVAL
  return (getauxval (AT_HWCAP) & (1U << 15)) != 0;
# else
  return FALSE;
# endif
}

#endif

#endif

TESTCODE (arm_unmodified_lr,
  0x00, 0x40, 0x2d, 0xe9, /* stmdb sp!, {lr} */
  0x00, 0x00, 0x00, 0xeb, /* bl part_two     */

  0xec, 0xec, 0xec, 0xec,

  /* part_two:                               */
  0x00, 0x00, 0x9e, 0xe5, /* ldr r0, [lr]    */
  0x00, 0x40, 0xbd, 0xe8, /* ldm sp!, {lr}   */
  0x0e, 0xf0, 0xa0, 0xe1, /* mov pc, lr      */
);

TESTCASE (arm_unmodified_lr)
{
  INVOKE_ARM_EXPECTING (0, arm_unmodified_lr, 0xecececec);
}

TESTCODE (thumb_unmodified_lr,
  0x00, 0xb5,             /* push {lr}       */
  0x00, 0xf0, 0x02, 0xf8, /* bl part_two     */

  0xec, 0xec, 0xec, 0xec,

  /* part_two:                               */
  0x49, 0x1a,             /* subs r1, r1, r1 */
  0x01, 0x31,             /* adds r1, 1      */
  0x70, 0x46,             /* mov r0, lr      */
  0x88, 0x43,             /* bics r0, r1     */
  0x00, 0x68,             /* ldr r0, [r0]    */
  0x00, 0xbd              /* pop {pc}        */
);

TESTCASE (thumb_unmodified_lr)
{
  INVOKE_THUMB_EXPECTING (0, thumb_unmodified_lr, 0xecececec);
}

TESTCODE (arm_excluded_range,
  0x00, 0x40, 0x2d, 0xe9, /* stmdb sp!, {lr}  */
  0x00, 0x00, 0x40, 0xe0, /* sub r0, r0, r0   */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1    */
  0x01, 0x00, 0x00, 0xeb, /* bl excluded_func */
  0x00, 0x40, 0xbd, 0xe8, /* ldm sp!, {lr}    */
  0x0e, 0xf0, 0xa0, 0xe1, /* mov pc, lr       */

  /* excluded_func:                           */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1    */
  0x0e, 0xf0, 0xa0, 0xe1  /* mov pc, lr       */
);

TESTCASE (arm_excluded_range)
{
  GumAddress func;

  func = DUP_TESTCODE (arm_excluded_range);

  {
    GumMemoryRange r = {
      .base_address = GUM_ADDRESS (func) + 24,
      .size = 8
    };

    gum_stalker_exclude (fixture->stalker, &r);
  }

  {
    fixture->sink->mask = GUM_EXEC;
    g_assert_cmpuint (FOLLOW_AND_INVOKE (func), ==, 2);

    g_assert_cmpuint (fixture->sink->events->length, ==,
        INVOKER_INSN_COUNT + 6);

    GUM_ASSERT_EVENT_ADDR (exec, 2, location, func);
    GUM_ASSERT_EVENT_ADDR (exec, 3, location, func + 4);
    GUM_ASSERT_EVENT_ADDR (exec, 4, location, func + 8);
    GUM_ASSERT_EVENT_ADDR (exec, 5, location, func + 12);
    GUM_ASSERT_EVENT_ADDR (exec, 6, location, func + 16);
    GUM_ASSERT_EVENT_ADDR (exec, 7, location, func + 20);
  }
}

TESTCASE (arm_exclusions_can_be_given_per_follow)
{
  GumAddress func;
  GumMemoryRange excluded_func_range;

  func = DUP_TESTCODE (arm_excluded_range);
  excluded_func_range.base_address = func + 24;
  excluded_func_range.size = 8;
  fixture->sink->mask = GUM_EXEC;

  fixture->transformer = gum_stalker_transformer_make_excluding (NULL,
      &excluded_func_range, 1);
  g_assert_cmpuint (FOLLOW_AND_INVOKE (func), ==, 2);
  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_INSN_COUNT + 6);

  g_clear_object (&fixture->transformer);
  gum_fake_event_sink_reset (fixture->sink);
  fixture->sink->mask = GUM_EXEC;
  g_assert_cmpuint (FOLLOW_AND_INVOKE (func), ==, 2);
  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_INSN_COUNT + 8);
}

TESTCODE (arm_call_through_plt,
  0x00, 0x40, 0x2d, 0xe9, /* stmdb sp!, {lr}      */
  0x00, 0x00, 0x40, 0xe0, /* sub r0, r0, r0       */
  0x01, 0x00, 0x00, 0xeb, /* bl plt_entry         */
  0x00, 0x40, 0xbd, 0xe8, /* ldm sp!, {lr}        */
  0x0e, 0xf0, 0xa0, 0xe1, /* mov pc, lr           */

  /* plt_entry:                                   */
  0x00, 0xc6, 0x8f, 0xe2, /* add ip, pc, 0, 12    */
  0x00, 0xca, 0x8c, 0xe2, /* add ip, ip, 0, 20    */
  0x04, 0xf0, 0xbc, 0xe5, /* ldr pc, [ip, 4]!     */

  /* slot:                                        */
  0x00, 0x00, 0x00, 0x00,

  /* excluded_func:                               */
  0x2a, 0x00, 0xa0, 0xe3, /* mov r0, 42           */
  0x0e, 0xf0, 0xa0, 0xe1  /* mov pc, lr           */
);

TESTCASE (arm_call_through_plt_into_excluded_range_should_run_natively)
{
  GumAddress func;
  guint32 * slot;
  GumAddress excluded_func;
  GumMemoryRange excluded_func_range;

  func = DUP_TESTCODE (arm_call_through_plt);
  slot = GSIZE_TO_POINTER (func + 32);
  excluded_func = func + 36;
  gum_memory_patch_code (slot, sizeof (guint32), store_plt_slot,
      &excluded_func);

  excluded_func_range.base_address = excluded_func;
  excluded_func_range.size = 8;
  gum_stalker_exclude (fixture->stalker, &excluded_func_range);

  fixture->sink->mask = GUM_EXEC;
  g_assert_cmpuint (FOLLOW_AND_INVOKE (func), ==, 42);
  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_INSN_COUNT + 5);
}

static void
store_plt_slot (gpointer mem,
                gpointer user_data)
{
  const GumAddress * target = user_data;

  *((guint32 *) mem) = *target;
}

TESTCODE (arm_call_through_veneer,
  0x00, 0x40, 0x2d, 0xe9, /* stmdb sp!, {lr}      */
  0x00, 0x00, 0x40, 0xe0, /* sub r0, r0, r0       */
  0x01, 0x00, 0x00, 0xeb, /* bl veneer            */
  0x00, 0x40, 0xbd, 0xe8, /* ldm sp!, {lr}        */
  0x0e, 0xf0, 0xa0, 0xe1, /* mov pc, lr           */

  /* veneer:                                      */
  0x04, 0xf0, 0x1f, 0xe5, /* ldr pc, [pc, #-4]    */
  0x00, 0x00, 0x00, 0x00, /* .word target_func    */

  /* target_func:                                 */
  0x2a, 0x00, 0xa0, 0xe3, /* mov r0, 42           */
  0x0e, 0xf0, 0xa0, 0xe1  /* mov pc, lr           */
);

TESTCASE (arm_call_through_excluded_veneer_should_follow_target)
{
  GumAddress func, target_func;
  GumMemoryRange veneer_range;

  func = DUP_TESTCODE (arm_call_through_veneer);
  target_func = func + 28;
  gum_memory_patch_code (GSIZE_TO_POINTER (func + 24), sizeof (guint32),
      store_plt_slot, &target_func);

  veneer_range.base_address = func + 20;
  veneer_range.size = 8;
  gum_stalker_exclude (fixture->stalker, &veneer_range);

  fixture->sink->mask = GUM_EXEC;
  g_assert_cmpuint (FOLLOW_AND_INVOKE (func), ==, 42);
  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_INSN_COUNT + 8);
  GUM_ASSERT_EVENT_ADDR (exec, 6, location, func + 28);
}

TESTCODE (thumb_call_through_veneer,
  0x00, 0xb5,             /* push {lr}            */
  0x00, 0x1a,             /* subs r0, r0, r0      */
  0x00, 0xf0, 0x02, 0xe8, /* blx veneer           */
  0x00, 0xbd,             /* pop {pc}             */
  0x00, 0xbf,             /* nop                  */

  /* veneer:                                      */
  0x04, 0xf0, 0x1f, 0xe5, /* ldr pc, [pc, #-4]    */
  0x00, 0x00, 0x00, 0x00, /* .word target_func    */

  /* target_func:                                 */
  0x2a, 0x20,             /* movs r0, 42          */
  0x70, 0x47              /* bx lr                */
);

TESTCASE (thumb_call_through_excluded_veneer_should_follow_target)
{
  GumAddress func, target_func;
  GumMemoryRange veneer_range;

  func = DUP_TESTCODE (thumb_call_through_veneer);
  target_func = (func + 20) | 1;
  gum_memory_patch_code (GSIZE_TO_POINTER (func + 16), sizeof (guint32),
      store_plt_slot, &target_func);

  veneer_range.base_address = func + 12;
  veneer_range.size = 8;
  gum_stalker_exclude (fixture->stalker, &veneer_range);

  fixture->sink->mask = GUM_EXEC;
  g_assert_cmpuint (FOLLOW_AND_INVOKE (func + 1), ==, 42);
  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_INSN_COUNT + 7);
  GUM_ASSERT_EVENT_ADDR (exec, 5, location, func + 12);
  GUM_ASSERT_EVENT_ADDR (exec, 6, location, func + 20 + 1);
}

TESTCODE (thumb_call_through_v4_veneer,
  0x00, 0xb5,             /* push {lr}            */
  0x00, 0x1a,             /* subs r0, r0, r0      */
  0x00, 0xf0, 0x02, 0xf8, /* bl veneer            */
  0x00, 0xbd,             /* pop {pc}             */
  0xc0, 0x46,             /* mov r8, r8           */

  /* veneer:                                      */
  0x78, 0x47,             /* bx pc                */
  0xfd, 0xe7,             /* b veneer             */
  0x00, 0xc0, 0x9f, 0xe5, /* ldr ip, [pc]         */
  0x1c, 0xff, 0x2f, 0xe1, /* bx ip                */
  0x00, 0x00, 0x00, 0x00, /* .word target_func    */

  /* target_func:                                 */
  0x2a, 0x20,             /* movs r0, 42          */
  0x70, 0x47              /* bx lr                */
);

TESTCASE (thumb_call_through_excluded_v4_veneer_should_follow_target)
{
  GumAddress func, target_func;
  GumMemoryRange veneer_range;

  func = DUP_TESTCODE (thumb_call_through_v4_veneer);
  target_func = (func + 28) | 1;
  gum_memory_patch_code (GSIZE_TO_POINTER (func + 24), sizeof (guint32),
      store_plt_slot, &target_func);

  veneer_range.base_address = func + 12;
  veneer_range.size = 16;
  gum_stalker_exclude (fixture->stalker, &veneer_range);

  fixture->sink->mask = GUM_EXEC;
  g_assert_cmpuint (FOLLOW_AND_INVOKE (func + 1), ==, 42);
  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_INSN_COUNT + 9);
  GUM_ASSERT_EVENT_ADDR (exec, 5, location, func + 12 + 1);
  GUM_ASSERT_EVENT_ADDR (exec, 8, location, func + 28 + 1);
}

TESTCODE (thumb_excluded_range,
  0x00, 0xb5,             /* push {lr}        */
  0x00, 0x1a,             /* subs r0, r0, r0  */
  0x01, 0x30,             /* adds r0, 1       */
  0x00, 0xf0, 0x01, 0xf8, /* bl excluded_func */
  0x00, 0xbd,             /* pop {pc}         */

  /* excluded_func:                           */
  0x00, 0xb5,             /* push {lr}        */
  0x01, 0x30,             /* adds r0, 1       */
  0x00, 0xbd              /* pop {pc}         */
);

TESTCASE (thumb_excluded_range)
{
  GumAddress func;

  func = DUP_TESTCODE (thumb_excluded_range);

  {
    GumMemoryRange r = {
      .base_address = GUM_ADDRESS (func) + 12,
      .size = 6
    };

    gum_stalker_exclude (fixture->stalker, &r);
  }

  {
    fixture->sink->mask = GUM_EXEC;
    g_assert_cmpuint (FOLLOW_AND_INVOKE (func + 1), ==, 2);

    g_assert_cmpuint (fixture->sink->events->length, ==,
        INVOKER_INSN_COUNT + 5);

    GUM_ASSERT_EVENT_ADDR (exec, 2, location, func +  0 + 1);
    GUM_ASSERT_EVENT_ADDR (exec, 3, location, func +  2 + 1);
    GUM_ASSERT_EVENT_ADDR (exec, 4, location, func +  4 + 1);
    GUM_ASSERT_EVENT_ADDR (exec, 5, location, func +  6 + 1);
    GUM_ASSERT_EVENT_ADDR (exec, 6, location, func + 10 + 1);
  }
}

TESTCODE (arm_excluded_range_call,
  0x04, 0xe0, 0x2d, 0xe5, /* push {lr}         */
  0x00, 0x00, 0x40, 0xe0, /* sub r0, r0, r0    */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1     */
  0x05, 0x00, 0x00, 0xeb, /* bl func_c         */
  0x00, 0x00, 0x00, 0xeb, /* bl func_a         */
  0x04, 0xf0, 0x9d, 0xe4, /* pop {pc}          */

  /* func_a:                                   */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1     */
  0x0e, 0xf0, 0xa0, 0xe1, /* mov pc, lr        */

  /* func_b:                                   */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1     */
  0x0e, 0xf0, 0xa0, 0xe1, /* mov pc, lr        */

  /* func_c:                                   */
  0x04, 0xe0, 0x2d, 0xe5, /* push {lr}         */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1     */
  0xfa, 0xff, 0xff, 0xeb, /* bl func_b         */
  0x04, 0xf0, 0x9d, 0xe4  /* pop {pc}          */
);

TESTCASE (arm_excluded_range_call_events)
{
  GumAddress func;

  func = DUP_TESTCODE (arm_excluded_range_call);

  {
    GumMemoryRange r = {
      .base_address = GUM_ADDRESS (func) + 40,
      .size = 16
    };

    gum_stalker_exclude (fixture->stalker, &r);
  }

  {
    fixture->sink->mask = GUM_CALL;
    g_assert_cmpuint (FOLLOW_AND_INVOKE (func), ==, 4);

    g_assert_cmpuint (fixture->sink->events->length, ==,
        INVOKER_CALL_INSN_COUNT + 2);

    GUM_ASSERT_EVENT_ADDR (call, 1, location, func + 12);
    GUM_ASSERT_EVENT_ADDR (call, 1, target, func + 40);
    GUM_ASSERT_EVENT_ADDR (call, 1, depth, 1);

    GUM_ASSERT_EVENT_ADDR (call, 2, location, func + 16);
    GUM_ASSERT_EVENT_ADDR (call, 2, target, func + 24);
    GUM_ASSERT_EVENT_ADDR (call, 2, depth, 1);
  }
}

TESTCODE (thumb_excluded_range_call,
  0x00, 0xb5,             /* push {lr}       */
  0x00, 0x1a,             /* subs r0, r0, r0 */
  0x01, 0x30,             /* adds r0, 1      */
  0x00, 0xf0, 0x09, 0xf8, /* bl func_c       */
  0x00, 0xf0, 0x01, 0xf8, /* bl func_a       */
  0x00, 0xbd,             /* pop {pc}        */

  /* func_a:                                 */
  0x00, 0xb5,             /* push {lr}       */
  0x01, 0x30,             /* adds r0, 1      */
  0x00, 0xbd,             /* pop {pc}        */

  /* func_b:                                 */
  0x00, 0xb5,             /* push {lr}       */
  0x01, 0x30,             /* adds r0, 1      */
  0x00, 0xbd,             /* pop {pc}        */

  /* func_c:                                 */
  0x00, 0xb5,             /* push {lr}       */
  0x01, 0x30,             /* adds r0, 1      */
  0xff, 0xf7, 0xf9, 0xff, /* bl func_b       */
  0x00, 0xbd              /* pop {pc}        */
);

TESTCASE (thumb_excluded_range_call_events)
{
  GumAddress func;

  func = DUP_TESTCODE (thumb_excluded_range_call);

  {
    GumMemoryRange r = {
      .base_address = GUM_ADDRESS (func) + 28,
      .size = 10
    };

    gum_stalker_exclude (fixture->stalker, &r);
  }

  {
    fixture->sink->mask = GUM_CALL;
    g_assert_cmpuint (FOLLOW_AND_INVOKE (func + 1), ==, 4);

    g_assert_cmpuint (fixture->sink->events->length, ==,
        INVOKER_CALL_INSN_COUNT + 2);

    GUM_ASSERT_EVENT_ADDR (call, 1, location, func + 6 + 1);
    GUM_ASSERT_EVENT_ADDR (call, 1, target, func + 28 + 1);
    GUM_ASSERT_EVENT_ADDR (call, 1, depth, 1);

    GUM_ASSERT_EVENT_ADDR (call, 2, location, func + 10 + 1);
    GUM_ASSERT_EVENT_ADDR (call, 2, target, func + 16 + 1);
    GUM_ASSERT_EVENT_ADDR (call, 2, depth, 1);
  }
}

TESTCASE (arm_excluded_range_ret_events)
{
  GumAddress func;

  func = DUP_TESTCODE (arm_excluded_range_call);

  {
    GumMemoryRange r = {
      .base_address = GUM_ADDRESS (func) + 40,
      .size = 16
    };

    gum_stalker_exclude (fixture->stalker, &r);
  }

  {
    fixture->sink->mask = GUM_RET;
    g_assert_cmpuint (FOLLOW_AND_INVOKE (func), ==, 4);

    g_assert_cmpuint (fixture->sink->events->length, ==, 2);

    GUM_ASSERT_EVENT_ADDR (ret, 0, location, func + 28);
    GUM_ASSERT_EVENT_ADDR (ret, 0, target, func + 20);
    GUM_ASSERT_EVENT_ADDR (ret, 0, depth, 1);

    GUM_ASSERT_EVENT_ADDR (ret, 1, location, func + 20);
    GUM_ASSERT_EVENT_ADDR (ret, 1, depth, 0);
  }
}

TESTCASE (thumb_excluded_range_ret_events)
{
  GumAddress func;

  func = DUP_TESTCODE (thumb_excluded_range_call);

  {
    GumMemoryRange r = {
      .base_address = GUM_ADDRESS (func) + 28,
      .size = 10
    };

    gum_stalker_exclude (fixture->stalker, &r);
  }

  {
    fixture->sink->mask = GUM_RET;
    g_assert_cmpuint (FOLLOW_AND_INVOKE (func + 1), ==, 4);

    g_assert_cmpuint (fixture->sink->events->length, ==, 2);

    GUM_ASSERT_EVENT_ADDR (ret, 0, location, func + 20 + 1);
    GUM_ASSERT_EVENT_ADDR (ret, 0, target, func + 14 + 1);
    GUM_ASSERT_EVENT_ADDR (ret, 0, depth, 1);

    GUM_ASSERT_EVENT_ADDR (ret, 1, location, func + 14 + 1);
    GUM_ASSERT_EVENT_ADDR (ret, 1, depth, 0);
  }
}

TESTCODE (arm_excluded_callee_registers,
  0x40, 0x4a, 0x2d, 0xe9, /* push {r6, r9, r11, lr}  */
  0x07, 0x00, 0x00, 0xeb, /* bl write_registers      */
  0x03, 0x30, 0xa0, 0xe1, /* mov r3, r3              */
  0x48, 0x00, 0x2d, 0xe9, /* push {r3, r6}           */
  0x48, 0x00, 0xbd, 0xe8, /* pop {r3, r6}            */
  0x48, 0x02, 0x2d, 0xe9, /* push {r3, r6, r9}       */
  0x48, 0x02, 0xbd, 0xe8, /* pop {r3, r6, r9}        */
  0x18, 0x00, 0x9f, 0xe5, /* ldr r0, regs            */
  0x48, 0x0a, 0x80, 0xe8, /* stm r0, {r3, r6, r9, r11} */
  0x40, 0x8a, 0xbd, 0xe8, /* pop {r6, r9, r11, pc}   */

  /* write_registers:                                */
  0x33, 0x30, 0xa0, 0xe3, /* mov r3, 0x33            */
  0x66, 0x60, 0xa0, 0xe3, /* mov r6, 0x66            */
  0x99, 0x90, 0xa0, 0xe3, /* mov r9, 0x99            */
  0xbb, 0xb0, 0xa0, 0xe3, /* mov r11, 0xbb           */
  0x1e, 0xff, 0x2f, 0xe1, /* bx lr                   */

  /* regs:                                           */
  0x00, 0x00, 0x00, 0x00,
);

TESTCODE (thumb_excluded_callee_registers,
  0x40, 0xb5,             /* push {r6, lr}      */
  0x49, 0x46,             /* mov r1, r9         */
  0x5a, 0x46,             /* mov r2, r11        */
  0x06, 0xb4,             /* push {r1, r2}      */
  0x00, 0xf0, 0x0f, 0xf8, /* bl write_registers */
  0x1b, 0x46,             /* mov r3, r3         */
  0x48, 0xb4,             /* push {r3, r6}      */
  0x48, 0xbc,             /* pop {r3, r6}       */
  0xc9, 0x46,             /* mov r9, r9         */
  0x08, 0x48,             /* ldr r0, regs       */
  0x03, 0x60,             /* str r3, [r0]       */
  0x46, 0x60,             /* str r6, [r0, #4]   */
  0x49, 0x46,             /* mov r1, r9         */
  0x81, 0x60,             /* str r1, [r0, #8]   */
  0x59, 0x46,             /* mov r1, r11        */
  0xc1, 0x60,             /* str r1, [r0, #12]  */
  0x06, 0xbc,             /* pop {r1, r2}       */
  0x89, 0x46,             /* mov r9, r1         */
  0x93, 0x46,             /* mov r11, r2        */
  0x40, 0xbd,             /* pop {r6, pc}       */

  /* write_registers:                           */
  0x33, 0x23,             /* movs r3, #0x33     */
  0x66, 0x26,             /* movs r6, #0x66     */
  0x99, 0x22,             /* movs r2, #0x99     */
  0x91, 0x46,             /* mov r9, r2         */
  0xbb, 0x22,             /* movs r2, #0xbb     */
  0x93, 0x46,             /* mov r11, r2        */
  0x70, 0x47,             /* bx lr              */

  /* regs:                                      */
  0x00, 0x00, 0x00, 0x00,
);

TESTCASE (arm_excluded_callee_registers_should_reach_caller)
{
  GumAddress code = DUP_TESTCODE (arm_excluded_callee_registers);

  test_excluded_callee_registers (fixture, code, code, 40, 20, 60);
}

TESTCASE (thumb_excluded_callee_registers_should_reach_caller)
{
  GumAddress code = DUP_TESTCODE (thumb_excluded_callee_registers);

  test_excluded_callee_registers (fixture, code, code + 1, 42, 14, 56);
}

static void
test_excluded_callee_registers (TestArmStalkerFixture * fixture,
                                GumAddress code,
                                GumAddress func,
                                guint callee_offset,
                                guint callee_size,
                                guint regs_offset)
{
  guint32 regs[4] = { 0, };
  GumMemoryRange callee;

  patch_code_pointer (code, regs_offset, GUM_ADDRESS (regs));

  callee.base_address = code + callee_offset;
  callee.size = callee_size;
  gum_stalker_exclude (fixture->stalker, &callee);

  FOLLOW_AND_INVOKE (func);

  assert_scratch_registers_written (regs);
}

static void
assert_scratch_registers_written (const guint32 * regs)
{
  g_assert_cmphex (regs[0], ==, 0x33);
  g_assert_cmphex (regs[1], ==, 0x66);
  g_assert_cmphex (regs[2], ==, 0x99);
  g_assert_cmphex (regs[3], ==, 0xbb);
}

TESTCODE (arm_excluded_callee_lr_and_r12,
  0x10, 0x40, 0x2d, 0xe9, /* push {r4, lr}           */
  0x03, 0x00, 0x00, 0xeb, /* bl write_lr_and_r12     */
  0x18, 0x00, 0x9f, 0xe5, /* ldr r0, regs            */
  0x00, 0xc0, 0x80, 0xe5, /* str r12, [r0]           */
  0x04, 0xe0, 0x80, 0xe5, /* str lr, [r0, #4]        */
  0x10, 0x80, 0xbd, 0xe8, /* pop {r4, pc}            */

  /* write_lr_and_r12:                               */
  0xcc, 0xc0, 0xa0, 0xe3, /* mov r12, 0xcc           */
  0x0e, 0x20, 0xa0, 0xe1, /* mov r2, lr              */
  0xee, 0xe0, 0xa0, 0xe3, /* mov lr, 0xee            */
  0x12, 0xff, 0x2f, 0xe1, /* bx r2                   */

  /* regs:                                           */
  0x00, 0x00, 0x00, 0x00,
);

TESTCODE (thumb_excluded_callee_lr_and_r12,
  0x10, 0xb5,             /* push {r4, lr}       */
  0x00, 0xf0, 0x06, 0xf8, /* bl write_lr_and_r12 */
  0x06, 0x48,             /* ldr r0, regs        */
  0x61, 0x46,             /* mov r1, r12         */
  0x01, 0x60,             /* str r1, [r0]        */
  0x71, 0x46,             /* mov r1, lr          */
  0x41, 0x60,             /* str r1, [r0, #4]    */
  0x10, 0xbd,             /* pop {r4, pc}        */

  /* write_lr_and_r12:                           */
  0xcc, 0x21,             /* movs r1, #0xcc      */
  0x8c, 0x46,             /* mov r12, r1         */
  0x72, 0x46,             /* mov r2, lr          */
  0xee, 0x21,             /* movs r1, #0xee      */
  0x8e, 0x46,             /* mov lr, r1          */
  0x10, 0x47,             /* bx r2               */
  0xc0, 0x46,             /* mov r8, r8          */

  /* regs:                                       */
  0x00, 0x00, 0x00, 0x00,
);

TESTCASE (arm_excluded_callee_r12_should_reach_caller)
{
  GumAddress code = DUP_TESTCODE (arm_excluded_callee_lr_and_r12);

  test_excluded_callee_lr_and_r12 (fixture, code, code, 24, 16, 40, code + 8);
}

TESTCASE (thumb_excluded_callee_r12_should_reach_caller)
{
  GumAddress code = DUP_TESTCODE (thumb_excluded_callee_lr_and_r12);

  test_excluded_callee_lr_and_r12 (fixture, code, code + 1, 18, 12, 32,
      code + 6 + 1);
}

static void
test_excluded_callee_lr_and_r12 (TestArmStalkerFixture * fixture,
                                 GumAddress code,
                                 GumAddress func,
                                 guint callee_offset,
                                 guint callee_size,
                                 guint regs_offset,
                                 GumAddress original_return_address)
{
  guint32 regs[2] = { 0, };
  GumMemoryRange callee;

  patch_code_pointer (code, regs_offset, GUM_ADDRESS (regs));

  callee.base_address = code + callee_offset;
  callee.size = callee_size;
  gum_stalker_exclude (fixture->stalker, &callee);

  FOLLOW_AND_INVOKE (func);

  g_assert_cmphex (regs[0], ==, 0xcc);
  g_assert_cmphex (regs[1], ==, original_return_address);
}

TESTCODE (arm_excluded_callee_returning_through_lr,
  0x10, 0x40, 0x2d, 0xe9, /* push {r4, lr}           */
  0x02, 0x00, 0x00, 0xeb, /* bl callee               */
  0x08, 0x00, 0x9f, 0xe5, /* ldr r0, regs            */
  0x00, 0xe0, 0x80, 0xe5, /* str lr, [r0]            */
  0x10, 0x80, 0xbd, 0xe8, /* pop {r4, pc}            */

  /* callee:                                         */
  0x1e, 0xff, 0x2f, 0xe1, /* bx lr                   */

  /* regs:                                           */
  0x00, 0x00, 0x00, 0x00,
);

TESTCODE (thumb_excluded_callee_returning_through_lr,
  0x10, 0xb5,             /* push {r4, lr}           */
  0x00, 0xf0, 0x04, 0xf8, /* bl callee               */
  0x02, 0x48,             /* ldr r0, regs            */
  0x71, 0x46,             /* mov r1, lr              */
  0x01, 0x60,             /* str r1, [r0]            */
  0x10, 0xbd,             /* pop {r4, pc}            */

  /* callee:                                         */
  0x70, 0x47,             /* bx lr                   */

  /* regs:                                           */
  0x00, 0x00, 0x00, 0x00,
);

TESTCASE (arm_excluded_callee_should_return_with_original_lr)
{
  GumAddress code = DUP_TESTCODE (arm_excluded_callee_returning_through_lr);

  test_excluded_callee_lr (fixture, code, code, 20, 4, 24, code + 8);
}

TESTCASE (thumb_excluded_callee_should_return_with_original_lr)
{
  GumAddress code = DUP_TESTCODE (thumb_excluded_callee_returning_through_lr);

  test_excluded_callee_lr (fixture, code, code + 1, 14, 2, 16, code + 6 + 1);
}

static void
test_excluded_callee_lr (TestArmStalkerFixture * fixture,
                         GumAddress code,
                         GumAddress func,
                         guint callee_offset,
                         guint callee_size,
                         guint regs_offset,
                         GumAddress original_return_address)
{
  guint32 lr = 0;
  GumMemoryRange callee;

  patch_code_pointer (code, regs_offset, GUM_ADDRESS (&lr));

  callee.base_address = code + callee_offset;
  callee.size = callee_size;
  gum_stalker_exclude (fixture->stalker, &callee);

  FOLLOW_AND_INVOKE (func);

  g_assert_cmphex (lr, ==, original_return_address);
}

TESTCODE (arm_unfollow_in_excluded_callee,
  0x40, 0x4a, 0x2d, 0xe9, /* push {r6, r9, r11, lr}  */
  0x02, 0x00, 0x00, 0xeb, /* bl unfollow             */
  0x30, 0x00, 0x9f, 0xe5, /* ldr r0, regs            */
  0x48, 0x0a, 0x80, 0xe8, /* stm r0, {r3, r6, r9, r11} */
  0x40, 0x8a, 0xbd, 0xe8, /* pop {r6, r9, r11, pc}   */

  /* unfollow:                                       */
  0x10, 0x40, 0x2d, 0xe9, /* push {r4, lr}           */
  0x18, 0x00, 0x9f, 0xe5, /* ldr r0, stalker         */
  0x18, 0x10, 0x9f, 0xe5, /* ldr r1, unfollow_me     */
  0x31, 0xff, 0x2f, 0xe1, /* blx r1                  */
  0x33, 0x30, 0xa0, 0xe3, /* mov r3, 0x33            */
  0x66, 0x60, 0xa0, 0xe3, /* mov r6, 0x66            */
  0x99, 0x90, 0xa0, 0xe3, /* mov r9, 0x99            */
  0xbb, 0xb0, 0xa0, 0xe3, /* mov r11, 0xbb           */
  0x10, 0x80, 0xbd, 0xe8, /* pop {r4, pc}            */

  /* stalker:                                        */
  0x00, 0x00, 0x00, 0x00,

  /* unfollow_me:                                    */
  0x00, 0x00, 0x00, 0x00,

  /* regs:                                           */
  0x00, 0x00, 0x00, 0x00,
);

TESTCODE (thumb_unfollow_in_excluded_callee,
  0x40, 0xb5,             /* push {r6, lr}       */
  0x49, 0x46,             /* mov r1, r9          */
  0x5a, 0x46,             /* mov r2, r11         */
  0x06, 0xb4,             /* push {r1, r2}       */
  0x00, 0xf0, 0x0b, 0xf8, /* bl unfollow         */
  0x0c, 0x48,             /* ldr r0, regs        */
  0x03, 0x60,             /* str r3, [r0]        */
  0x46, 0x60,             /* str r6, [r0, #4]    */
  0x49, 0x46,             /* mov r1, r9          */
  0x81, 0x60,             /* str r1, [r0, #8]    */
  0x59, 0x46,             /* mov r1, r11         */
  0xc1, 0x60,             /* str r1, [r0, #12]   */
  0x06, 0xbc,             /* pop {r1, r2}        */
  0x89, 0x46,             /* mov r9, r1          */
  0x93, 0x46,             /* mov r11, r2         */
  0x40, 0xbd,             /* pop {r6, pc}        */

  /* unfollow:                                   */
  0x10, 0xb5,             /* push {r4, lr}       */
  0x04, 0x48,             /* ldr r0, stalker     */
  0x05, 0x49,             /* ldr r1, unfollow_me */
  0x88, 0x47,             /* blx r1              */
  0x33, 0x23,             /* movs r3, #0x33      */
  0x66, 0x26,             /* movs r6, #0x66      */
  0x99, 0x22,             /* movs r2, #0x99      */
  0x91, 0x46,             /* mov r9, r2          */
  0xbb, 0x22,             /* movs r2, #0xbb      */
  0x93, 0x46,             /* mov r11, r2         */
  0x10, 0xbd,             /* pop {r4, pc}        */

  /* stalker:                                    */
  0x00, 0x00, 0x00, 0x00,

  /* unfollow_me:                                */
  0x00, 0x00, 0x00, 0x00,

  /* regs:                                       */
  0x00, 0x00, 0x00, 0x00,
);

TESTCASE (arm_unfollow_in_excluded_callee_should_keep_scratch_registers)
{
  GumAddress code = DUP_TESTCODE (arm_unfollow_in_excluded_callee);

  test_unfollow_in_excluded_callee (fixture, code, code, 20, 36);
}

TESTCASE (thumb_unfollow_in_excluded_callee_should_keep_scratch_registers)
{
  GumAddress code = DUP_TESTCODE (thumb_unfollow_in_excluded_callee);

  test_unfollow_in_excluded_callee (fixture, code, code + 1, 34, 22);
}

static void
test_unfollow_in_excluded_callee (TestArmStalkerFixture * fixture,
                                  GumAddress code,
                                  GumAddress func,
                                  guint callee_offset,
                                  guint callee_size)
{
  guint pointers_offset = callee_offset + callee_size;
  guint32 regs[4] = { 0, };
  GumMemoryRange callee;

  patch_code_pointer (code, pointers_offset, GUM_ADDRESS (fixture->stalker));
  patch_code_pointer (code, pointers_offset + 4,
      GUM_ADDRESS (gum_stalker_unfollow_me));
  patch_code_pointer (code, pointers_offset + 8, GUM_ADDRESS (regs));

  callee.base_address = code + callee_offset;
  callee.size = callee_size;
  gum_stalker_exclude (fixture->stalker, &callee);

  FOLLOW_AND_INVOKE (func);

  g_assert_false (gum_stalker_is_following_me (fixture->stalker));
  assert_scratch_registers_written (regs);
}

#ifdef HAVE_LINUX

TESTCODE (arm_kuser_get_tls_tail_call,
  0x10, 0x40, 0x2d, 0xe9, /* push {r4, lr}           */
  0x00, 0x00, 0x00, 0xeb, /* bl get_tls              */
  0x10, 0x80, 0xbd, 0xe8, /* pop {r4, pc}            */

  /* get_tls:                                        */
  0x00, 0x30, 0x9f, 0xe5, /* ldr r3, kuser_get_tls   */
  0x13, 0xff, 0x2f, 0xe1, /* bx r3                   */

  /* kuser_get_tls:                                  */
  LITERAL_WORD (0xffff0fe0),
);

TESTCODE (thumb_kuser_get_tls_tail_call,
  0x10, 0xb5,             /* push {r4, lr}           */
  0x00, 0xf0, 0x01, 0xf8, /* bl get_tls              */
  0x10, 0xbd,             /* pop {r4, pc}            */

  /* get_tls:                                        */
  0x01, 0x4b,             /* ldr r3, kuser_get_tls   */
  0x18, 0x47,             /* bx r3                   */
  0x00, 0xbf,             /* nop                     */
  0x00, 0xbf,             /* nop                     */

  /* kuser_get_tls:                                  */
  LITERAL_WORD (0xffff0fe0),
);

TESTCODE (arm_kuser_get_tls_call_with_live_r12,
  0x10, 0x40, 0x2d, 0xe9, /* push {r4, lr}           */
  0x42, 0xc0, 0xa0, 0xe3, /* mov r12, #0x42          */
  0x0f, 0x0a, 0xe0, 0xe3, /* mvn r0, #0xf000         */
  0x0f, 0xe0, 0xa0, 0xe1, /* mov lr, pc              */
  0x1f, 0xf0, 0x40, 0xe2, /* sub pc, r0, #0x1f       */
  0x0c, 0x00, 0xa0, 0xe1, /* mov r0, r12             */
  0x10, 0x80, 0xbd, 0xe8, /* pop {r4, pc}            */
);

TESTCODE (thumb_kuser_get_tls_call_with_live_r12,
  0x10, 0xb5,             /* push {r4, lr}           */
  0x42, 0x20,             /* movs r0, #0x42          */
  0x84, 0x46,             /* mov r12, r0             */
  0x00, 0xf0, 0x02, 0xf8, /* bl get_tls              */
  0x60, 0x46,             /* mov r0, r12             */
  0x10, 0xbd,             /* pop {r4, pc}            */

  /* get_tls:                                        */
  0x01, 0x4b,             /* ldr r3, kuser_get_tls   */
  0x18, 0x47,             /* bx r3                   */
  0x00, 0xbf,             /* nop                     */

  /* kuser_get_tls:                                  */
  LITERAL_WORD (0xffff0fe0),
);

TESTCASE (arm_kuser_helper_call_should_preserve_r12)
{
  test_kuser_helper_call_preserving_r12 (fixture,
      DUP_TESTCODE (arm_kuser_get_tls_call_with_live_r12));
}

TESTCASE (thumb_kuser_helper_call_should_preserve_r12)
{
  test_kuser_helper_call_preserving_r12 (fixture,
      DUP_TESTCODE (thumb_kuser_get_tls_call_with_live_r12) + 1);
}

static void
test_kuser_helper_call_preserving_r12 (TestArmStalkerFixture * fixture,
                                       GumAddress func)
{
  const GumAddress kuser_helper_version = 0xffff0ffc;

  if (!gum_memory_is_readable (GSIZE_TO_POINTER (kuser_helper_version),
        sizeof (guint32)) ||
      *((guint32 *) GSIZE_TO_POINTER (kuser_helper_version)) < 1)
  {
    g_test_skip ("Kernel does not provide __kuser_get_tls");
    return;
  }

  g_assert_cmphex (FOLLOW_AND_INVOKE (func), ==, 0x42);
}

TESTCASE (arm_kuser_helper_tail_call_should_return_to_caller)
{
  GumAddress code = DUP_TESTCODE (arm_kuser_get_tls_tail_call);

  test_kuser_helper_tail_call (fixture, code, code + 8);
}

TESTCASE (thumb_kuser_helper_tail_call_should_return_to_caller)
{
  GumAddress code = DUP_TESTCODE (thumb_kuser_get_tls_tail_call);

  test_kuser_helper_tail_call (fixture, code + 1, code + 6 + 1);
}

static void
test_kuser_helper_tail_call (TestArmStalkerFixture * fixture,
                             GumAddress func,
                             GumAddress pop)
{
  const GumAddress kuser_helper_version = 0xffff0ffc;
  gpointer (* kuser_get_tls) (void);
  gboolean pop_executed;
  guint i;

  if (!gum_memory_is_readable (GSIZE_TO_POINTER (kuser_helper_version),
        sizeof (guint32)) ||
      *((guint32 *) GSIZE_TO_POINTER (kuser_helper_version)) < 1)
  {
    g_test_skip ("Kernel does not provide __kuser_get_tls");
    return;
  }

  kuser_get_tls = GSIZE_TO_POINTER (0xffff0fe0);

  fixture->sink->mask = GUM_EXEC;
  g_assert_cmphex (FOLLOW_AND_INVOKE (func), ==,
      GPOINTER_TO_SIZE (kuser_get_tls ()));

  pop_executed = FALSE;
  for (i = 0; i != fixture->sink->events->length; i++)
  {
    GumExecEvent * ev =
        &g_array_index (fixture->sink->events, GumEvent, i).exec;

    if (GUM_ADDRESS (ev->location) == pop)
      pop_executed = TRUE;
  }
  g_assert_true (pop_executed);
}

#endif

TESTCODE (arm_pop_pc,
  0xf0, 0x41, 0x2d, 0xe9, /* push {r4-r8, lr} */
  0x00, 0x00, 0x40, 0xe0, /* sub r0, r0, r0   */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1    */
  0x00, 0x00, 0x00, 0xeb, /* bl inner         */
  0xf0, 0x81, 0xbd, 0xe8, /* pop {r4-r8, pc}  */

  /* inner:                                   */
  0x0e, 0x40, 0x2d, 0xe9, /* push {r1-r3, lr} */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1    */
  0x0e, 0x80, 0xbd, 0xe8  /* pop {r1-r3, pc}  */
);

TESTCASE (arm_pop_pc_ret_events_generated)
{
  GumAddress func;

  func = INVOKE_ARM_EXPECTING (GUM_RET, arm_pop_pc, 2);

  g_assert_cmpuint (fixture->sink->events->length, ==, 2);

  g_assert_cmpint (
      g_array_index (fixture->sink->events, GumEvent, 0).type, ==, GUM_RET);

  GUM_ASSERT_EVENT_ADDR (ret, 0, location, func + 28);
  GUM_ASSERT_EVENT_ADDR (ret, 0, target, func + 16);
  GUM_ASSERT_EVENT_ADDR (ret, 0, depth, 1);

  GUM_ASSERT_EVENT_ADDR (ret, 1, location, func + 16);
  GUM_ASSERT_EVENT_ADDR (ret, 1, depth, 0);
}

TESTCODE (thumb_pop_pc,
  0xf0, 0xb5,             /* push {r4-r7, lr} */
  0x00, 0x1a,             /* subs r0, r0, r0  */
  0x01, 0x30,             /* adds r0, 1       */
  0x00, 0xf0, 0x01, 0xf8, /* bl inner         */
  0xf0, 0xbd,             /* pop {r4-r7, pc}  */

  /* inner:                                   */
  0x0e, 0xb5,             /* push {r1-r3, lr} */
  0x01, 0x30,             /* adds r0, 1       */
  0x0e, 0xbd              /* pop {r1-r3, pc}  */
);

TESTCASE (thumb_pop_pc_ret_events_generated)
{
  GumAddress func;

  func = INVOKE_THUMB_EXPECTING (GUM_RET, thumb_pop_pc, 2);

  g_assert_cmpuint (fixture->sink->events->length, ==, 2);

  g_assert_cmpint (
      g_array_index (fixture->sink->events, GumEvent, 0).type, ==, GUM_RET);

  GUM_ASSERT_EVENT_ADDR (ret, 0, location, func + 16 + 1);
  GUM_ASSERT_EVENT_ADDR (ret, 0, target, func + 10 + 1);
  GUM_ASSERT_EVENT_ADDR (ret, 0, depth, 1);

  GUM_ASSERT_EVENT_ADDR (ret, 1, location, func + 10 + 1);
  GUM_ASSERT_EVENT_ADDR (ret, 1, depth, 0);
}

TESTCODE (arm_pop_just_pc,
  0xf0, 0x41, 0x2d, 0xe9, /* push {r4-r8, lr} */
  0x00, 0x00, 0x40, 0xe0, /* sub r0, r0, r0   */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1    */
  0x00, 0x00, 0x00, 0xeb, /* bl inner         */
  0xf0, 0x81, 0xbd, 0xe8, /* pop {r4-r8, pc}  */

  /* inner:                                   */
  0x00, 0x40, 0x2d, 0xe9, /* stmdb sp!, {lr}  */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1    */
  0x00, 0x80, 0xbd, 0xe8  /* ldm sp!, {pc}    */
);

TESTCASE (arm_pop_just_pc_ret_events_generated)
{
  GumAddress func;

  func = INVOKE_ARM_EXPECTING (GUM_RET, arm_pop_just_pc, 2);

  g_assert_cmpuint (fixture->sink->events->length, ==, 2);

  g_assert_cmpint (
      g_array_index (fixture->sink->events, GumEvent, 0).type, ==, GUM_RET);

  GUM_ASSERT_EVENT_ADDR (ret, 0, location, func + 28);
  GUM_ASSERT_EVENT_ADDR (ret, 0, target, func + 16);
  GUM_ASSERT_EVENT_ADDR (ret, 0, depth, 1);

  GUM_ASSERT_EVENT_ADDR (ret, 1, location, func + 16);
  GUM_ASSERT_EVENT_ADDR (ret, 1, depth, 0);
}

TESTCODE (thumb_pop_just_pc,
  0xf0, 0xb5,             /* push {r4-r7, lr} */
  0x00, 0x1a,             /* subs r0, r0, r0  */
  0x01, 0x30,             /* adds r0, 1       */
  0x00, 0xf0, 0x01, 0xf8, /* bl inner         */
  0xf0, 0xbd,             /* pop {r4-r7, pc}  */

  /* inner:                                   */
  0x00, 0xb5,             /* push {lr}        */
  0x01, 0x30,             /* adds r0, 1       */
  0x00, 0xbd              /* pop {pc}         */
);

TESTCASE (thumb_pop_just_pc_ret_events_generated)
{
  GumAddress func;

  func = INVOKE_THUMB_EXPECTING (GUM_RET, thumb_pop_just_pc, 2);

  g_assert_cmpuint (fixture->sink->events->length, ==, 2);

  g_assert_cmpint (
      g_array_index (fixture->sink->events, GumEvent, 0).type, ==, GUM_RET);

  GUM_ASSERT_EVENT_ADDR (ret, 0, location, func + 16 + 1);
  GUM_ASSERT_EVENT_ADDR (ret, 0, target, func + 10 + 1);
  GUM_ASSERT_EVENT_ADDR (ret, 0, depth, 1);

  GUM_ASSERT_EVENT_ADDR (ret, 1, location, func + 10 + 1);
  GUM_ASSERT_EVENT_ADDR (ret, 1, depth, 0);
}

TESTCODE (thumb_pop_just_pc2,
  0xf0, 0xb5,             /* push {r4-r7, lr} */
  0x00, 0x1a,             /* subs r0, r0, r0  */
  0x01, 0x30,             /* adds r0, 1       */
  0x00, 0xf0, 0x01, 0xf8, /* bl inner         */
  0xf0, 0xbd,             /* pop {r4-r7, pc}  */

  /* inner:                                   */
  0x00, 0xb5,             /* push {lr}        */
  0x01, 0x30,             /* adds r0, 1       */
  0x5d, 0xf8, 0x04, 0xfb, /* ldr pc, [sp], #4 */
);

TESTCASE (thumb_pop_just_pc2_ret_events_generated)
{
  GumAddress func;

  func = INVOKE_THUMB_EXPECTING (GUM_RET, thumb_pop_just_pc2, 2);

  g_assert_cmpuint (fixture->sink->events->length, ==, 1);

  g_assert_cmpint (
      g_array_index (fixture->sink->events, GumEvent, 0).type, ==, GUM_RET);

  GUM_ASSERT_EVENT_ADDR (ret, 0, location, func + 10 + 1);
  GUM_ASSERT_EVENT_ADDR (ret, 0, depth, 0);
}

TESTCODE (arm_ldm_pc,
  0xf0, 0x41, 0x2d, 0xe9, /* push {r4-r8, lr}       */
  0x00, 0x00, 0x40, 0xe0, /* sub r0, r0, r0         */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1          */
  0x00, 0x00, 0x00, 0xeb, /* bl inner               */
  0xf0, 0x81, 0xbd, 0xe8, /* pop {r4-r8, pc}        */

  /* inner:                                         */
  0x00, 0x30, 0x8d, 0xe2, /* add r3, sp, 0          */
  0xf0, 0x41, 0x23, 0xe9, /* stmdb r3!, {r4-r8, lr} */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1          */
  0xf0, 0x81, 0xb3, 0xe8  /* ldm r3!, {r4-r8, pc}   */
);

TESTCASE (arm_ldm_pc_ret_events_generated)
{
  GumAddress func;

  func = INVOKE_ARM_EXPECTING (GUM_RET, arm_ldm_pc, 2);

  g_assert_cmpuint (fixture->sink->events->length, ==, 2);

  g_assert_cmpint (
      g_array_index (fixture->sink->events, GumEvent, 0).type, ==, GUM_RET);

  GUM_ASSERT_EVENT_ADDR (ret, 0, location, func + 32);
  GUM_ASSERT_EVENT_ADDR (ret, 0, target, func + 16);
  GUM_ASSERT_EVENT_ADDR (ret, 0, depth, 1);

  GUM_ASSERT_EVENT_ADDR (ret, 1, location, func + 16);
  GUM_ASSERT_EVENT_ADDR (ret, 1, depth, 0);
}

static gboolean check_thumb2_support (void);

TESTCODE (thumb_ldm_pc,
  0xf0, 0xb5,             /* push {r4-r7, lr}        */
  0x00, 0x1a,             /* subs r0, r0, r0         */
  0x01, 0x30,             /* adds r0, 1              */
  0x00, 0xf0, 0x01, 0xf8, /* bl inner                */
  0xf0, 0xbd,             /* pop {r4-r7, pc}         */

  /* inner:                                          */
  0x00, 0xab,             /* add r3, sp, 0           */
  0x23, 0xe9, 0x06, 0x40, /* stmdb r3!, {r1, r2, lr} */
  0x01, 0x30,             /* adds r0, 1              */
  0xb3, 0xe8, 0x06, 0x80  /* ldm.w r3!, {r1, r2, pc} */
);

TESTCASE (thumb_ldm_pc_ret_events_generated)
{
  GumAddress func;

  if (!check_thumb2_support ())
    return;

  func = INVOKE_THUMB_EXPECTING (GUM_RET, thumb_ldm_pc, 2);

  g_assert_cmpuint (fixture->sink->events->length, ==, 2);

  g_assert_cmpint (
      g_array_index (fixture->sink->events, GumEvent, 0).type, ==, GUM_RET);

  GUM_ASSERT_EVENT_ADDR (ret, 0, location, func + 20 + 1);
  GUM_ASSERT_EVENT_ADDR (ret, 0, target, func + 10 + 1);
  GUM_ASSERT_EVENT_ADDR (ret, 0, depth, 1);

  GUM_ASSERT_EVENT_ADDR (ret, 1, location, func + 10 + 1);
  GUM_ASSERT_EVENT_ADDR (ret, 1, depth, 0);
}

TESTCODE (arm_b_cc,
  0x00, 0x00, 0x40, 0xe0, /* sub r0, r0, r0 */
  0x01, 0x10, 0x41, 0xe0, /* sub r1, r1, r1 */

  0x00, 0x00, 0x51, 0xe3, /* cmp r1, 0      */
  0x00, 0x00, 0x00, 0x0a, /* beq after_a    */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1  */
  /* after_a:                               */

  0x01, 0x00, 0x51, 0xe3, /* cmp r1, 1      */
  0x00, 0x00, 0x00, 0x0a, /* beq after_b    */
  0x02, 0x00, 0x80, 0xe2, /* add r0, r0, 2  */
  /* after_b:                               */

  0x00, 0x00, 0x51, 0xe3, /* cmp r1, 0      */
  0x00, 0x00, 0x00, 0xaa, /* bge after_c    */
  0x04, 0x00, 0x80, 0xe2, /* add r0, r0, 4  */
  /* after_c:                               */

  0x00, 0x00, 0x51, 0xe3, /* cmp r1, 0      */
  0x00, 0x00, 0x00, 0xba, /* blt after_d    */
  0x08, 0x00, 0x80, 0xe2, /* add r0, r0, 8  */
  /* after_d:                               */

  0x0e, 0xf0, 0xa0, 0xe1  /* mov pc, lr     */
);

TESTCASE (arm_branch_cc_block_events_generated)
{
  GumAddress func;

  func = INVOKE_ARM_EXPECTING (GUM_BLOCK, arm_b_cc, 10);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_BLOCK_COUNT + 4);

  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 0, start, func);
  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 0, end, func + 16);

  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 1, start, func + 20);
  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 1, end, func + 28);

  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 2, start, func + 28);
  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 2, end, func + 40);

  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 3, start, func + 44);
  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 3, end, func + 52);
}

TESTCODE (thumb_b_cc,
  0x00, 0xb5, /* push {lr}       */
  0x00, 0x1a, /* subs r0, r0, r0 */
  0x49, 0x1a, /* subs r1, r1, r1 */

  0x00, 0x29, /* cmp r1, 0       */
  0x00, 0xd0, /* beq after_a     */
  0x01, 0x30, /* adds r0, 1      */
  /* after_a:                    */

  0x01, 0x29, /* cmp r1, 1       */
  0x00, 0xd0, /* beq after_b     */
  0x02, 0x30, /* adds r0, 2      */
  /* after_b:                    */

  0x00, 0x29, /* cmp r1, 0       */
  0x00, 0xda, /* bge after_c     */
  0x04, 0x30, /* adds r0, 4      */
  /* after_c:                    */

  0x00, 0x29, /* cmp r1, 0       */
  0x00, 0xdb, /* blt after_d     */
  0x08, 0x30, /* adds r0, 8      */
  /* after_d:                    */

  0x00, 0xbd  /* pop {pc}        */
);

TESTCASE (thumb_branch_cc_block_events_generated)
{
  GumAddress func;

  func = INVOKE_THUMB_EXPECTING (GUM_BLOCK, thumb_b_cc, 10);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_BLOCK_COUNT + 4);

  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 0, start, func + 1);
  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 0, end, func + 10 + 1);

  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 1, start, func + 12 + 1);
  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 1, end, func + 16 + 1);

  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 2, start, func + 16 + 1);
  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 2, end, func + 22 + 1);

  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 3, start, func + 24 + 1);
  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 3, end, func + 28 + 1);
}

TESTCODE (thumb_cbz_cbnz,
  0x00, 0xb5, /* push {lr}        */
  0x00, 0x1a, /* subs r0, r0, r0  */
  0x49, 0x1a, /* subs r1, r1, r1  */
  0x92, 0x1a, /* subs r2, r2, r2  */
  0x01, 0x32, /* adds r2, 1       */

  0x01, 0xb1, /* cbz r1, after_a  */
  0x01, 0x30, /* adds r0, 1       */
  /* after_a:                     */

  0x01, 0xb9, /* cbnz r1, after_b */
  0x02, 0x30, /* adds r0, 2       */
  /* after_b:                     */

  0x02, 0xb1, /* cbz r2, after_c  */
  0x04, 0x30, /* adds r0, 4       */
  /* after_c:                     */

  0x02, 0xb9, /* cbnz r2, after_d */
  0x08, 0x30, /* adds r0, 8       */
  /* after_d:                     */

  0x00, 0xbd  /* pop {pc}         */
);

TESTCASE (thumb_cbz_cbnz_block_events_generated)
{
  GumAddress func;

  if (!check_thumb2_support ())
    return;

  func = INVOKE_THUMB_EXPECTING (GUM_BLOCK, thumb_cbz_cbnz, 6);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_BLOCK_COUNT + 4);

  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 0, start, func + 1);
  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 0, end, func + 12 + 1);

  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 1, start, func + 14 + 1);
  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 1, end, func + 16 + 1);

  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 2, start, func + 16 + 1);
  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 2, end, func + 20 + 1);

  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 3, start, func + 20 + 1);
  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 3, end, func + 24 + 1);
}

static gboolean
check_thumb2_support (void)
{
  if ((gum_query_cpu_features () & GUM_CPU_THUMB2) == 0)
  {
    g_test_skip ("CPU does not support Thumb-2");
    return FALSE;
  }

  return TRUE;
}

TESTCODE (thumb2_mov_pc_reg,
  0x40, 0xb5, /* push {r6, lr}    */
  0x00, 0x1a, /* subs r0, r0, r0  */
  0x01, 0x4e, /* ldr r6, [pc, #4] */
  0xb7, 0x46, /* mov pc, r6       */

  0x0a, 0xde, /* udf 0x10         */
  0x0a, 0xde, /* udf 0x10         */
  /* inner_addr:                  */
  0xaa, 0xbb, 0xcc, 0xdd,

  /* inner:                       */
  0x01, 0x30, /* adds r0, #1      */
  0x40, 0xbd  /* pop {r6, pc}     */
);

TESTCASE (thumb2_mov_pc_reg_exec_events_generated)
{
  GumAddress func;

  if (!check_thumb2_support ())
    return;

  func = DUP_TESTCODE (thumb2_mov_pc_reg);
  patch_code_pointer (func, 6 * 2, func + (8 * 2) + 1);

  fixture->sink->mask = GUM_EXEC;
  g_assert_cmpuint (FOLLOW_AND_INVOKE (func + 1), ==, 1);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_INSN_COUNT + 6);

  GUM_ASSERT_EVENT_ADDR (exec, 2, location, func +  0 + 1);
  GUM_ASSERT_EVENT_ADDR (exec, 3, location, func +  2 + 1);
  GUM_ASSERT_EVENT_ADDR (exec, 4, location, func +  4 + 1);
  GUM_ASSERT_EVENT_ADDR (exec, 5, location, func +  6 + 1);
  GUM_ASSERT_EVENT_ADDR (exec, 6, location, func + 16 + 1);
  GUM_ASSERT_EVENT_ADDR (exec, 7, location, func + 18 + 1);
}

TESTCASE (thumb2_mov_pc_reg_without_thumb_bit_set)
{
  GumAddress func;

  if (!check_thumb2_support ())
    return;

  func = DUP_TESTCODE (thumb2_mov_pc_reg);
  patch_code_pointer (func, 6 * 2, func + (8 * 2) + 0);

  fixture->sink->mask = GUM_EXEC;
  g_assert_cmpuint (FOLLOW_AND_INVOKE (func + 1), ==, 1);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_INSN_COUNT + 6);

  GUM_ASSERT_EVENT_ADDR (exec, 2, location, func +  0 + 1);
  GUM_ASSERT_EVENT_ADDR (exec, 3, location, func +  2 + 1);
  GUM_ASSERT_EVENT_ADDR (exec, 4, location, func +  4 + 1);
  GUM_ASSERT_EVENT_ADDR (exec, 5, location, func +  6 + 1);
  GUM_ASSERT_EVENT_ADDR (exec, 6, location, func + 16 + 1);
  GUM_ASSERT_EVENT_ADDR (exec, 7, location, func + 18 + 1);
}

TESTCODE (thumb2_mov_pc_reg_no_clobber_reg,
  0x60, 0xb5, /* push {r5, r6, lr} */
  0x00, 0x1a, /* subs r0, r0, r0   */
  0x01, 0x4e, /* ldr r6, [pc, #4]  */
  0x35, 0x46, /* mov r5, r6        */
  0xb7, 0x46, /* mov pc, r6        */

  0x0a, 0xde, /* udf 0x10          */
  /* inner_addr:                   */
  0xaa, 0xbb, 0xcc, 0xdd,

  /* inner:                        */
  0xa8, 0x1b, /* subs r0, r5, r6   */
  0x60, 0xbd  /* pop {r5,r6, pc}   */
);

TESTCASE (thumb2_mov_pc_reg_no_clobber_reg)
{
  GumAddress func;

  if (!check_thumb2_support ())
    return;

  func = DUP_TESTCODE (thumb2_mov_pc_reg_no_clobber_reg);
  patch_code_pointer (func, 6 * 2, func + (8 * 2) + 0);

  fixture->sink->mask = GUM_EXEC;
  g_assert_cmpuint (FOLLOW_AND_INVOKE (func + 1), ==, 0);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_INSN_COUNT + 7);

  GUM_ASSERT_EVENT_ADDR (exec, 2, location, func +  0 + 1);
  GUM_ASSERT_EVENT_ADDR (exec, 3, location, func +  2 + 1);
  GUM_ASSERT_EVENT_ADDR (exec, 4, location, func +  4 + 1);
  GUM_ASSERT_EVENT_ADDR (exec, 5, location, func +  6 + 1);
  GUM_ASSERT_EVENT_ADDR (exec, 6, location, func +  8 + 1);
  GUM_ASSERT_EVENT_ADDR (exec, 7, location, func + 16 + 1);
  GUM_ASSERT_EVENT_ADDR (exec, 8, location, func + 18 + 1);
}

TESTCODE (arm_bl_cc,
  0x04, 0xe0, 0x2d, 0xe5, /* push {lr}         */
  0x00, 0x00, 0x40, 0xe0, /* sub r0, r0, r0    */
  0x01, 0x10, 0x41, 0xe0, /* sub r1, r1, r1    */

  0x00, 0x00, 0x51, 0xe3, /* cmp r1, 0         */
  0x06, 0x00, 0x00, 0x0b, /* bleq func_a       */

  0x01, 0x00, 0x51, 0xe3, /* cmp r1, 1         */
  0x06, 0x00, 0x00, 0x0b, /* bleq func_b       */

  0x00, 0x00, 0x51, 0xe3, /* cmp r1, 0         */
  0x06, 0x00, 0x00, 0xab, /* blge func_c       */

  0x00, 0x00, 0x51, 0xe3, /* cmp r1, 0         */
  0x06, 0x00, 0x00, 0xbb, /* bllt func_d       */

  0x04, 0xf0, 0x9d, 0xe4, /* pop {pc}          */

  /* func_a:                                   */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1     */
  0x0e, 0xf0, 0xa0, 0xe1, /* mov pc, lr        */

  /* func_b:                                   */
  0x02, 0x00, 0x80, 0xe2, /* add r0, r0, 2     */
  0x0e, 0xf0, 0xa0, 0xe1, /* mov pc, lr        */

  /* func_c:                                   */
  0x04, 0x00, 0x80, 0xe2, /* add r0, r0, 4     */
  0x0e, 0xf0, 0xa0, 0xe1, /* mov pc, lr        */

  /* func_d:                                   */
  0x08, 0x00, 0x80, 0xe2, /* add r0, r0, 8     */
  0x0e, 0xf0, 0xa0, 0xe1  /* mov pc, lr        */
);

TESTCASE (arm_branch_link_cc_block_events_generated)
{
  GumAddress func;

  func = INVOKE_ARM_EXPECTING (GUM_CALL, arm_bl_cc, 5);

  g_assert_cmpuint (fixture->sink->events->length, ==,
      INVOKER_CALL_INSN_COUNT + 2);

  GUM_ASSERT_EVENT_ADDR (call, 1, location, func + 16);
  GUM_ASSERT_EVENT_ADDR (call, 1, target, func + 48);

  GUM_ASSERT_EVENT_ADDR (call, 2, location, func + 32);
  GUM_ASSERT_EVENT_ADDR (call, 2, target, func + 64);
}

TESTCODE (arm_cc_excluded_range,
  0x00, 0x40, 0x2d, 0xe9, /* stmdb sp!, {lr}   */
  0x00, 0x00, 0x40, 0xe0, /* sub r0, r0, r0    */
  0x01, 0x10, 0x41, 0xe0, /* sub r1, r1, r1    */

  0x00, 0x00, 0x51, 0xe3, /* cmp r1, 0         */
  0x03, 0x00, 0x00, 0x0b, /* bleq func_a       */

  0x00, 0x00, 0x51, 0xe3, /* cmp r1, 0         */
  0x05, 0x00, 0x00, 0x1b, /* blne func_b       */

  0x00, 0x40, 0xbd, 0xe8, /* ldm sp!, {lr}     */
  0x0e, 0xf0, 0xa0, 0xe1, /* mov pc, lr        */

  /* func_a:                                   */
  0x04, 0xe0, 0x2d, 0xe5, /* push {lr}         */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1     */
  0x04, 0x00, 0x00, 0xeb, /* bl func_c         */
  0x04, 0xf0, 0x9d, 0xe4, /* pop {pc}          */

  /* func_b:                                   */
  0x04, 0xe0, 0x2d, 0xe5, /* push {lr}         */
  0x02, 0x00, 0x80, 0xe2, /* add r0, r0, 2     */
  0x00, 0x00, 0x00, 0xeb, /* bl func_c         */
  0x04, 0xf0, 0x9d, 0xe4, /* pop {pc}          */

  /* func_c:                                   */
  0x0e, 0xf0, 0xa0, 0xe1  /* mov pc, lr        */
);

TESTCASE (arm_cc_excluded_range)
{
  GumAddress func;

  func = DUP_TESTCODE (arm_cc_excluded_range);

  {
    GumMemoryRange r = {
      .base_address = GUM_ADDRESS (func) + 36,
      .size = 36
    };

    gum_stalker_exclude (fixture->stalker, &r);
  }

  {
    fixture->sink->mask = GUM_CALL;
    g_assert_cmpuint (FOLLOW_AND_INVOKE (func), ==, 1);

    g_assert_cmpuint (fixture->sink->events->length, ==,
        INVOKER_CALL_INSN_COUNT + 1);

    GUM_ASSERT_EVENT_ADDR (call, 1, location, func + 16);
    GUM_ASSERT_EVENT_ADDR (call, 1, target, func + 36);
  }
}

TESTCODE (arm_ldr_pc,
  0x00, 0x00, 0x40, 0xe0, /* sub r0, r0, r0     */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1      */
  0x04, 0xf0, 0x9f, 0xe5, /* ldr pc, inner_addr */
  0xf0, 0x01, 0xf0, 0xe7, /* udf 0x10           */

  0xec, 0xec, 0xec, 0xec,
  /* inner_addr:                                */
  0xaa, 0xbb, 0xcc, 0xdd,

  /* inner:                                     */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1      */
  0x0e, 0xf0, 0xa0, 0xe1  /* mov pc, lr         */
);

TESTCASE (arm_ldr_pc)
{
  GumAddress func;

  func = DUP_TESTCODE (arm_ldr_pc);
  patch_code_pointer (func, 5 * 4, func + (6 * 4));

  fixture->sink->mask = GUM_BLOCK;
  g_assert_cmpuint (FOLLOW_AND_INVOKE (func), ==, 2);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_BLOCK_COUNT + 1);

  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX, start, func);
  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX, end, func + 12);
}

TESTCODE (arm_ldr_pc_pre_index_imm,
  0x00, 0x00, 0x40, 0xe0, /* sub r0, r0, r0   */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1    */
  0x04, 0x10, 0x8f, 0xe2, /* adr r1, imm_data */
  0x08, 0xf0, 0xb1, 0xe5, /* ldr pc, [r1, 8]! */
  0xf0, 0x01, 0xf0, 0xe7, /* udf 0x10         */

  /* imm_data:                                */
  0xec, 0xec, 0xec, 0xec,
  0xf0, 0xf0, 0xf0, 0xf0,
  /* inner_addr:                              */
  0xaa, 0xbb, 0xcc, 0xdd,
  0xba, 0xba, 0xba, 0xba,

  /* inner:                                   */
  0x04, 0x10, 0x91, 0xe5, /* ldr r1, [r1, 4]  */
  0x01, 0x00, 0x80, 0xe0, /* add r0, r0, r1   */
  0x0e, 0xf0, 0xa0, 0xe1  /* mov pc, lr       */
);

TESTCASE (arm_ldr_pc_pre_index_imm)
{
  GumAddress func;

  func = DUP_TESTCODE (arm_ldr_pc_pre_index_imm);
  patch_code_pointer (func, 7 * 4, func + (9 * 4));

  fixture->sink->mask = GUM_BLOCK;
  g_assert_cmpuint (FOLLOW_AND_INVOKE (func), ==, 0xbabababb);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_BLOCK_COUNT + 1);

  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX, start, func);
  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX, end, func + 16);
}

TESTCODE (arm_ldr_pc_post_index_imm,
  0x00, 0x00, 0x40, 0xe0, /* sub r0, r0, r0     */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1      */
  0x04, 0x10, 0x8f, 0xe2, /* adr r1, inner_addr */
  0x08, 0xf0, 0x91, 0xe4, /* ldr pc, [r1], 8    */
  0xf0, 0x01, 0xf0, 0xe7, /* udf 0x10           */

  /* inner_addr:                                */
  0xaa, 0xbb, 0xcc, 0xdd,
  0xf0, 0xf0, 0xf0, 0xf0,
  0xba, 0xba, 0xba, 0xba,

  /* inner:                                     */
  0x00, 0x10, 0x91, 0xe5, /* ldr r1, [r1]       */
  0x01, 0x00, 0x80, 0xe0, /* add r0, r0, r1     */
  0x0e, 0xf0, 0xa0, 0xe1  /* mov pc, lr         */
);

TESTCASE (arm_ldr_pc_post_index_imm)
{
  GumAddress func;

  func = DUP_TESTCODE (arm_ldr_pc_post_index_imm);
  patch_code_pointer (func, 5 * 4, func + (8 * 4));

  fixture->sink->mask = GUM_BLOCK;
  g_assert_cmpuint (FOLLOW_AND_INVOKE (func), ==, 0xbabababb);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_BLOCK_COUNT + 1);

  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX, start, func);
  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX, end, func + 16);
}

TESTCODE (arm_ldr_pc_pre_index_imm_negative,
  0x00, 0x00, 0x40, 0xe0, /* sub r0, r0, r0        */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1         */
  0x0c, 0x10, 0x8f, 0xe2, /* adr r1, negative_data */
  0x08, 0xf0, 0x31, 0xe5, /* ldr pc, [r1, -8]!     */
  0xf0, 0x01, 0xf0, 0xe7, /* udf 0x10              */

  /* inner_addr:                                   */
  0xaa, 0xbb, 0xcc, 0xdd,
  0xec, 0xec, 0xec, 0xec,
  /* negative_data:                                */
  0xf0, 0xf0, 0xf0, 0xf0,
  0xba, 0xba, 0xba, 0xba,

  /* inner:                                        */
  0x0c, 0x10, 0x91, 0xe5, /* ldr r1, [r1, 12]      */
  0x01, 0x00, 0x80, 0xe0, /* add r0, r0, r1        */
  0x0e, 0xf0, 0xa0, 0xe1  /* mov pc, lr            */
);

TESTCASE (arm_ldr_pc_pre_index_imm_negative)
{
  GumAddress func;

  func = DUP_TESTCODE (arm_ldr_pc_pre_index_imm_negative);
  patch_code_pointer (func, 5 * 4, func + (9 * 4));

  fixture->sink->mask = GUM_BLOCK;
  g_assert_cmpuint (FOLLOW_AND_INVOKE (func), ==, 0xbabababb);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_BLOCK_COUNT + 1);

  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX, start, func);
  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX, end, func + 16);
}

TESTCODE (arm_ldr_pc_post_index_imm_negative,
  0x00, 0x00, 0x40, 0xe0, /* sub r0, r0, r0     */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1      */
  0x0c, 0x10, 0x8f, 0xe2, /* adr r1, inner_addr */
  0x08, 0xf0, 0x11, 0xe4, /* ldr pc, [r1], -8   */
  0xf0, 0x01, 0xf0, 0xe7, /* udf 0x10           */

  0xba, 0xba, 0xba, 0xba,
  0xf0, 0xf0, 0xf0, 0xf0,
  /* inner_addr:                                */
  0xaa, 0xbb, 0xcc, 0xdd,

  /* inner:                                     */
  0x00, 0x10, 0x91, 0xe5, /* ldr r1, [r1]       */
  0x01, 0x00, 0x80, 0xe0, /* add r0, r0, r1     */
  0x0e, 0xf0, 0xa0, 0xe1  /* mov pc, lr         */
);

TESTCASE (arm_ldr_pc_post_index_imm_negative)
{
  GumAddress func;

  func = DUP_TESTCODE (arm_ldr_pc_post_index_imm_negative);
  patch_code_pointer (func, 7 * 4, func + (8 * 4));

  fixture->sink->mask = GUM_BLOCK;
  g_assert_cmpuint (FOLLOW_AND_INVOKE (func), ==, 0xbabababb);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_BLOCK_COUNT + 1);

  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX, start, func);
  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX, end, func + 16);
}

TESTCODE (arm_ldr_pc_shift_code,
  0x00, 0x00, 0x40, 0xe0, /* sub r0, r0, r0           */
  0x04, 0x00, 0x80, 0xe2, /* add r0, r0, 4            */
  0x00, 0xf1, 0x9f, 0xe7, /* ldr pc, [pc, r0, lsl #2] */
  0xf0, 0x01, 0xf0, 0xe7, /* udf 0x10                 */

  0x22, 0x22, 0x22, 0x22,
  0x44, 0x44, 0x44, 0x44,
  0x66, 0x66, 0x66, 0x66,
  0x88, 0x88, 0x88, 0x88,
  0xaa, 0xaa, 0xaa, 0xaa, /* Branch Target            */

  0x0e, 0xf0, 0xa0, 0xe1  /* mov pc, lr               */
);

TESTCASE (arm_ldr_pc_shift)
{
  GumAddress func;
  guint32 * code;

  func = DUP_TESTCODE (arm_ldr_pc_shift_code);
  code = GSIZE_TO_POINTER (func);
  g_assert_cmpuint (code[8], ==, 0xaaaaaaaa);
  patch_code_pointer (func, 8 * sizeof (gsize), func + (9 * sizeof (gsize)));

  g_assert_cmpuint (FOLLOW_AND_INVOKE (func), ==, 4);

  g_assert_cmpuint (fixture->sink->events->length, ==, 0);
}

TESTCODE (arm_sub_pc,
  0x00, 0x00, 0x40, 0xe0, /* sub r0, r0, r0 */
  0x01, 0x00, 0x00, 0xea, /* b part_two     */

  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1  */
  0x0e, 0xf0, 0xa0, 0xe1, /* mov pc, lr     */

  /* part_two:                              */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1  */
  0x14, 0xf0, 0x4f, 0xe2  /* sub pc, pc, 20 */
);

TESTCASE (arm_sub_pc)
{
  GumAddress func;

  func = INVOKE_ARM_EXPECTING (GUM_BLOCK, arm_sub_pc, 2);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_BLOCK_COUNT + 2);

  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 0, start, func);
  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 0, end, func + 8);

  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 1, start, func + 16);
  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 1, end, func + 24);
}

TESTCODE (arm_sub_pc_reg,
  0x00, 0x00, 0x40, 0xe0, /* sub r0, r0, r0    */
  0x18, 0x10, 0x8f, 0xe2, /* add r1, pc, 24    */
  0x08, 0x20, 0xa0, 0xe3, /* mov r2, 8         */
  0x02, 0xf0, 0x41, 0xe0, /* sub pc, r1, r2    */
  0xf0, 0x01, 0xf0, 0xe7, /* udf 0x10          */
  0xf0, 0x01, 0xf0, 0xe7, /* udf 0x10          */
  0xf0, 0x01, 0xf0, 0xe7, /* udf 0x10          */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1     */
  0x0e, 0xf0, 0xa0, 0xe1, /* mov pc, lr        */
  0xf0, 0x01, 0xf0, 0xe7, /* udf 0x10          */
  0xf0, 0x01, 0xf0, 0xe7, /* udf 0x10          */
  0x02, 0x00, 0x80, 0xe2, /* add r0, r0, 2     */
  0x0e, 0xf0, 0xa0, 0xe1  /* mov pc, lr        */
);

TESTCASE (arm_sub_pc_reg)
{
  INVOKE_ARM_EXPECTING (GUM_NOTHING, arm_sub_pc_reg, 1);
}

TESTCODE (arm_ldr_pc_index,
  0x00, 0x00, 0x40, 0xe0, /* sub r0, r0, r0       */
  0x20, 0x30, 0x8f, 0xe2, /* add r3, pc, 32       */
  0x10, 0xc0, 0x8f, 0xe2, /* add r12, pc, 16      */
  0x18, 0x10, 0x2d, 0xe9, /* push {r3, r4, r12}   */
  0x04, 0x20, 0xa0, 0xe3, /* mov r2, 4            */
  0x04, 0x10, 0x8d, 0xe2, /* add r1, sp, 4        */
  0x02, 0xf0, 0x91, 0xe7, /* ldr pc, [r1, r2]     */
  0xf0, 0x01, 0xf0, 0xe7, /* udf 0x10             */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1        */
  0x0c, 0xd0, 0x8d, 0xe2, /* add sp, sp, 12       */
  0x0e, 0xf0, 0xa0, 0xe1, /* mov pc, lr           */
  0x02, 0x00, 0x80, 0xe2, /* add r0, r0, 2        */
  0x0c, 0xd0, 0x8d, 0xe2, /* add sp, sp, 12       */
  0x0e, 0xf0, 0xa0, 0xe1  /* mov pc, lr           */
);

TESTCASE (arm_ldr_pc_index)
{
  INVOKE_ARM_EXPECTING (GUM_NOTHING, arm_ldr_pc_index, 1);
}

TESTCODE (arm_ldr_pc_subtracted_index,
  0x00, 0x00, 0x40, 0xe0, /* sub r0, r0, r0       */
  0x14, 0x30, 0x8f, 0xe2, /* add r3, pc, 20       */
  0x1c, 0xc0, 0x8f, 0xe2, /* add r12, pc, 28      */
  0x18, 0x10, 0x2d, 0xe9, /* push {r3, r4, r12}   */
  0x04, 0x20, 0xa0, 0xe3, /* mov r2, 4            */
  0x04, 0x10, 0x8d, 0xe2, /* add r1, sp, 4        */
  0x02, 0xf0, 0x11, 0xe7, /* ldr pc, [r1, -r2]    */
  0xf0, 0x01, 0xf0, 0xe7, /* udf 0x10             */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1        */
  0x0c, 0xd0, 0x8d, 0xe2, /* add sp, sp, 12       */
  0x0e, 0xf0, 0xa0, 0xe1, /* mov pc, lr           */
  0x02, 0x00, 0x80, 0xe2, /* add r0, r0, 2        */
  0x0c, 0xd0, 0x8d, 0xe2, /* add sp, sp, 12       */
  0x0e, 0xf0, 0xa0, 0xe1  /* mov pc, lr           */
);

TESTCASE (arm_ldr_pc_subtracted_index)
{
  INVOKE_ARM_EXPECTING (GUM_NOTHING, arm_ldr_pc_subtracted_index, 1);
}

TESTCODE (arm_stm_of_every_reg,
  0xf0, 0x4f, 0x2d, 0xe9, /* push {r4-r11, lr}        */
  0x40, 0xd0, 0x4d, 0xe2, /* sub sp, sp, 64           */
  0xff, 0xdf, 0x8d, 0xe8, /* stm sp, {r0-r12, lr, pc} */
  0x38, 0x00, 0x9d, 0xe5, /* ldr r0, [sp, #56]        */
  0x0f, 0x00, 0x40, 0xe0, /* sub r0, r0, pc           */
  0x40, 0xd0, 0x8d, 0xe2, /* add sp, sp, 64           */
  0xf0, 0x8f, 0xbd, 0xe8  /* pop {r4-r11, pc}         */
);

TESTCASE (arm_stm_of_every_reg)
{
  INVOKE_ARM_EXPECTING (GUM_NOTHING, arm_stm_of_every_reg, 0xfffffff8);
}

TESTCODE (arm_eor_pc,
  0x00, 0x00, 0x40, 0xe0, /* sub r0, r0, r0 */
  0x00, 0x20, 0xa0, 0xe3, /* mov r2, 0      */
  0x08, 0x10, 0x8f, 0xe2, /* add r1, pc, 8  */
  0x02, 0xf0, 0x21, 0xe0, /* eor pc, r1, r2 */
  0xf0, 0x01, 0xf0, 0xe7, /* udf 0x10       */
  0xf0, 0x01, 0xf0, 0xe7, /* udf 0x10       */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1  */
  0x0e, 0xf0, 0xa0, 0xe1  /* mov pc, lr     */
);

TESTCASE (arm_eor_pc)
{
  GumAddress func;

  func = INVOKE_ARM_EXPECTING (GUM_BLOCK, arm_eor_pc, 1);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_BLOCK_COUNT + 1);

  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 0, start, func);
  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 0, end, func + 16);

  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 1, start, func + 24);
  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 1, end, func + 32);
}

TESTCODE (arm_lsl_pc,
  0x00, 0x00, 0x40, 0xe0, /* sub r0, r0, r0 */
  0x10, 0x10, 0x8f, 0xe2, /* add r1, pc, 16 */
  0xa1, 0x10, 0xa0, 0xe1, /* lsr r1, r1, 1  */
  0x81, 0xf0, 0xa0, 0xe1, /* lsl pc, r1, 1  */
  0xf0, 0x01, 0xf0, 0xe7, /* udf 0x10       */
  0xf0, 0x01, 0xf0, 0xe7, /* udf 0x10       */
  0xf0, 0x01, 0xf0, 0xe7, /* udf 0x10       */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1  */
  0x0e, 0xf0, 0xa0, 0xe1  /* mov pc, lr     */
);

TESTCASE (arm_lsl_pc)
{
  GumAddress func;

  func = INVOKE_ARM_EXPECTING (GUM_BLOCK, arm_lsl_pc, 1);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_BLOCK_COUNT + 1);

  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 0, start, func);
  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 0, end, func + 16);

  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 1, start, func + 28);
  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 1, end, func + 36);
}

TESTCODE (arm_adc_pc,
  0x00, 0x00, 0x40, 0xe0, /* sub r0, r0, r0   */
  0x00, 0x20, 0xe0, 0xe3, /* mvn r2, 0        */
  0x02, 0x20, 0x92, 0xe0, /* adds r2, r2, r2  */
  0x07, 0x10, 0x8f, 0xe2, /* add r1, pc, 7    */
  0x00, 0xf0, 0xa1, 0xe2, /* adc pc, r1, 0    */
  0xf0, 0x01, 0xf0, 0xe7, /* udf 0x10         */
  0xf0, 0x01, 0xf0, 0xe7, /* udf 0x10         */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1    */
  0x0e, 0xf0, 0xa0, 0xe1  /* mov pc, lr       */
);

TESTCASE (arm_adc_pc)
{
  GumAddress func;

  func = INVOKE_ARM_EXPECTING (GUM_BLOCK, arm_adc_pc, 1);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_BLOCK_COUNT + 1);

  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 0, end, func + 20);
  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 1, start, func + 28);
}

TESTCODE (arm_add_pc_rrx,
  0x00, 0x00, 0x40, 0xe0, /* sub r0, r0, r0             */
  0x14, 0x10, 0x8f, 0xe2, /* add r1, pc, 20             */
  0x02, 0x11, 0x41, 0xe2, /* sub r1, r1, 0x80000000     */
  0x00, 0x20, 0xa0, 0xe3, /* mov r2, 0                  */
  0x00, 0x00, 0x52, 0xe3, /* cmp r2, 0                  */
  0x62, 0xf0, 0x81, 0xe0, /* add pc, r1, r2, rrx        */
  0xf0, 0x01, 0xf0, 0xe7, /* udf 0x10                   */
  0xf0, 0x01, 0xf0, 0xe7, /* udf 0x10                   */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1              */
  0x0e, 0xf0, 0xa0, 0xe1  /* mov pc, lr                 */
);

TESTCASE (arm_add_pc_rrx)
{
  INVOKE_ARM_EXPECTING (GUM_BLOCK, arm_add_pc_rrx, 1);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_BLOCK_COUNT + 1);
}

TESTCODE (arm_add_pc_rotated_imm,
  0x00, 0x00, 0x40, 0xe0, /* sub r0, r0, r0             */
  0x04, 0x10, 0x8f, 0xe2, /* add r1, pc, 4              */
  0x01, 0xff, 0x81, 0xe2, /* add pc, r1, 1, 30          */
  0xf0, 0x01, 0xf0, 0xe7, /* udf 0x10                   */
  0xf0, 0x01, 0xf0, 0xe7, /* udf 0x10                   */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1              */
  0x0e, 0xf0, 0xa0, 0xe1  /* mov pc, lr                 */
);

TESTCASE (arm_add_pc_rotated_imm)
{
  INVOKE_ARM_EXPECTING (GUM_BLOCK, arm_add_pc_rotated_imm, 1);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_BLOCK_COUNT + 1);
}

TESTCODE (arm_sub_pc_register_shifted_register,
  0x00, 0x00, 0x40, 0xe0, /* sub r0, r0, r0             */
  0x10, 0x10, 0x8f, 0xe2, /* add r1, pc, 16             */
  0x01, 0x30, 0xa0, 0xe3, /* mov r3, 1                  */
  0x01, 0x20, 0xe0, 0xe3, /* mvn r2, 1                  */
  0x12, 0xf3, 0x41, 0xe0, /* sub pc, r1, r2, lsl r3     */
  0xf0, 0x01, 0xf0, 0xe7, /* udf 0x10                   */
  0xf0, 0x01, 0xf0, 0xe7, /* udf 0x10                   */
  0xf0, 0x01, 0xf0, 0xe7, /* udf 0x10                   */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1              */
  0x0e, 0xf0, 0xa0, 0xe1  /* mov pc, lr                 */
);

TESTCASE (arm_sub_pc_register_shifted_register)
{
  INVOKE_ARM_EXPECTING (GUM_BLOCK, arm_sub_pc_register_shifted_register, 1);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_BLOCK_COUNT + 1);
}

TESTCODE (arm_ldmdb_pc,
  0x0d, 0xc0, 0xa0, 0xe1, /* mov r12, sp                       */
  0x10, 0xd8, 0x2d, 0xe9, /* push {r4, r11, r12, lr, pc}       */
  0x04, 0xb0, 0x4c, 0xe2, /* sub r11, r12, 4                   */
  0x07, 0x00, 0xa0, 0xe3, /* mov r0, 7                         */
  0x10, 0xa8, 0x1b, 0xe9  /* ldmdb r11, {r4, r11, sp, pc}      */
);

TESTCASE (arm_ldmdb_pc)
{
  GumAddress func;

  func = INVOKE_ARM_EXPECTING (GUM_BLOCK, arm_ldmdb_pc, 7);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_BLOCK_COUNT);

  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX, start, func);
  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX, end, func + 20);
}

TESTCODE (arm_ldmib_pc,
  0x10, 0x40, 0x2d, 0xe9, /* push {r4, lr}       */
  0x09, 0x00, 0xa0, 0xe3, /* mov r0, 9           */
  0x04, 0x10, 0x4d, 0xe2, /* sub r1, sp, 4       */
  0x08, 0xd0, 0x8d, 0xe2, /* add sp, sp, 8       */
  0x10, 0x80, 0x91, 0xe9  /* ldmib r1, {r4, pc}  */
);

TESTCASE (arm_ldmib_pc)
{
  INVOKE_ARM_EXPECTING (GUM_BLOCK, arm_ldmib_pc, 9);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_BLOCK_COUNT);
}

TESTCODE (arm_ldmda_pc,
  0x10, 0x40, 0x2d, 0xe9, /* push {r4, lr}       */
  0x0b, 0x00, 0xa0, 0xe3, /* mov r0, 11          */
  0x04, 0x10, 0x8d, 0xe2, /* add r1, sp, 4       */
  0x08, 0xd0, 0x8d, 0xe2, /* add sp, sp, 8       */
  0x10, 0x80, 0x11, 0xe8  /* ldmda r1, {r4, pc}  */
);

TESTCASE (arm_ldmda_pc)
{
  INVOKE_ARM_EXPECTING (GUM_BLOCK, arm_ldmda_pc, 11);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_BLOCK_COUNT);
}

TESTCODE (arm_add_pc,
  0x00, 0x00, 0x40, 0xe0, /* sub r0, r0, r0 */
  0x04, 0xf0, 0x8f, 0xe2, /* add pc, pc, 4  */

  /* beach:                                 */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1  */
  0x0e, 0xf0, 0xa0, 0xe1, /* mov pc, lr     */

  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1  */
  0xfb, 0xff, 0xff, 0xea  /* b beach        */
);

TESTCASE (arm_add_pc)
{
  GumAddress func;

  func = INVOKE_ARM_EXPECTING (GUM_BLOCK, arm_add_pc, 2);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_BLOCK_COUNT + 2);

  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 0, start, func);
  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 0, end, func + 8);

  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 1, start, func + 16);
  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 1, end, func + 24);
}

TESTCODE (arm_ldmia_pc,
  0x0d, 0xc0, 0xa0, 0xe1, /* mov r12, sp                                   */
  0x78, 0xd8, 0x2d, 0xe9, /* stmdb sp!, {r3, r4, r5, r6, r11, r12, lr, pc} */
  0x00, 0x00, 0x40, 0xe0, /* sub r0, r0, r0                                */
  0x78, 0xa8, 0x9d, 0xe8, /* ldmia sp, {r3, r4, r5, r6, r11, sp, pc}       */
);

TESTCASE (arm_ldmia_pc)
{
  GumAddress func;

  func = INVOKE_ARM_EXPECTING (GUM_BLOCK, arm_ldmia_pc, 0);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_BLOCK_COUNT);

  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 0, start, func);
  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 0, end, func + 16);
}

TESTCODE (thumb_it_eq,
  0x00, 0xb5, /* push {lr}       */
  0x00, 0x1a, /* subs r0, r0, r0 */
  0x00, 0x28, /* cmp r0, #0      */
  0x08, 0xbf, /* it eq           */
  0x01, 0x30, /* adds r0, #1     */

  /* part_two:                   */
  0x00, 0x28, /* cmp r0, #0      */
  0x08, 0xbf, /* it eq           */
  0x02, 0x30, /* adds r0, #2     */
  0x00, 0xbd, /* pop {pc}        */
);

TESTCASE (thumb_it_eq)
{
  if (!check_thumb2_support ())
    return;

  INVOKE_THUMB_EXPECTING (GUM_NOTHING, thumb_it_eq, 1);

  g_assert_cmpuint (fixture->sink->events->length, ==, 0);
}

TESTCODE (thumb_it_al,
  0x00, 0xb5, /* push {lr}       */
  0x00, 0x1a, /* subs r0, r0, r0 */
  0xe8, 0xbf, /* it al           */
  0x01, 0x30, /* adds r0, #1     */

  /* part_two:                   */
  0xe8, 0xbf, /* it al           */
  0x02, 0x30, /* adds r0, #2     */
  0x04, 0x30, /* adds r0, #4     */
  0x00, 0xbd, /* pop {pc}        */
);

TESTCASE (thumb_it_al)
{
  if (!check_thumb2_support ())
    return;

  INVOKE_THUMB_EXPECTING (GUM_NOTHING, thumb_it_al, 7);

  g_assert_cmpuint (fixture->sink->events->length, ==, 0);
}

TESTCODE (thumb_it_eq_branch,
  0x00, 0xb5, /* push {lr}       */
  0x00, 0x1a, /* subs r0, r0, r0 */
  0x00, 0x28, /* cmp r0, #0      */
  0x08, 0xbf, /* it eq           */
  0x00, 0xe0, /* b part_two      */
  0x00, 0xde, /* udf 0           */

  /* part_two:                   */
  0x01, 0x28, /* cmp r0, #1      */
  0x08, 0xbf, /* it eq           */
  0x00, 0xe0, /* b part_three    */
  0x00, 0xbd, /* pop {pc}        */

  /* part_three:                 */
  0x00, 0xde  /* udf 0           */
);

TESTCASE (thumb_it_eq_branch)
{
  GumAddress func;

  if (!check_thumb2_support ())
    return;

  func = INVOKE_THUMB_EXPECTING (GUM_BLOCK, thumb_it_eq_branch, 0);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_BLOCK_COUNT + 2);

  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX, start, func + 1);
  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX, end, func + 10 + 1);
}

TESTCODE (thumb_itt_eq_branch,
  0x00, 0xb5, /* push {lr}       */
  0x00, 0x1a, /* subs r0, r0, r0 */
  0x49, 0x1a, /* subs r1, r1, r1 */
  0x00, 0x29, /* cmp r1, #0      */
  0x04, 0xbf, /* itt eq          */
  0x01, 0x30, /* add r0, #1      */
  0x00, 0xe0, /* b part_two      */
  0x00, 0xde, /* udf 0           */

  /* part_two:                   */
  0x01, 0x29, /* cmp r1, #1      */
  0x04, 0xbf, /* itt eq          */
  0x02, 0x30, /* add r0, #2      */
  0x00, 0xe0, /* b part_three    */
  0x00, 0xbd, /* pop {pc}        */

  /* part_three:                 */
  0x00, 0xde  /* udf 0           */
);

TESTCASE (thumb_itt_eq_branch)
{
  GumAddress func;

  if (!check_thumb2_support ())
    return;

  func = INVOKE_THUMB_EXPECTING (GUM_BLOCK, thumb_itt_eq_branch, 1);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_BLOCK_COUNT + 2);

  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX, start, func + 1);
  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX, end, func + 14 + 1);
}

TESTCODE (thumb_ite_eq_branch,
  0x00, 0xb5, /* push {lr}       */
  0x00, 0x1a, /* subs r0, r0, r0 */
  0x49, 0x1a, /* subs r1, r1, r1 */
  0x01, 0x29, /* cmp r1, #1      */
  0x0c, 0xbf, /* ite eq          */
  0x01, 0x30, /* add r0, #1      */
  0x00, 0xe0, /* b part_two      */
  0x00, 0xde, /* udf 0           */

  /* part_two:                   */
  0x00, 0x29, /* cmp r1, #0      */
  0x0c, 0xbf, /* ite eq          */
  0x02, 0x30, /* add r0, #2      */
  0x00, 0xe0, /* b part_three    */
  0x00, 0xbd, /* pop {pc}        */

  /* part_three:                 */
  0x00, 0xde  /* udf 0           */
);

TESTCASE (thumb_ite_eq_branch)
{
  GumAddress func;

  if (!check_thumb2_support ())
    return;

  func = INVOKE_THUMB_EXPECTING (GUM_BLOCK, thumb_ite_eq_branch, 2);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_BLOCK_COUNT + 2);

  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX, start, func + 1);
  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX, end, func + 14 + 1);
}

TESTCODE (thumb_it_eq_branch_link,
  0x00, 0xb5,             /* push {lr}       */
  0x00, 0x1a,             /* subs r0, r0, r0 */
  0x49, 0x1a,             /* subs r1, r1, r1 */
  0x01, 0x31,             /* adds r1, #1     */
  0x00, 0x28,             /* cmp r0, #0      */
  0x08, 0xbf,             /* it eq           */
  0x00, 0xf0, 0x06, 0xf8, /* bl part_three   */

  /* part_two:                               */
  0x01, 0x31,             /* adds r1, #1     */
  0x00, 0x28,             /* cmp r0, #0      */
  0x08, 0xbf,             /* it eq           */
  0x00, 0xf0, 0x01, 0xf8, /* bl part_three   */
  0x00, 0xbd,             /* pop {pc}        */

  /* part_three:                             */
  0x00, 0xb5,             /* push {lr}       */
  0x08, 0x44,             /* add r0, r1      */
  0x00, 0xbd,             /* pop {pc}        */
);

TESTCASE (thumb_it_eq_branch_link)
{
  GumAddress func;

  if (!check_thumb2_support ())
    return;

  func = INVOKE_THUMB_EXPECTING (GUM_CALL, thumb_it_eq_branch_link, 1);

  g_assert_cmpuint (fixture->sink->events->length, ==,
      INVOKER_CALL_INSN_COUNT + 1);

  GUM_ASSERT_EVENT_ADDR (call, 1, location, func + 10 + 1);
  GUM_ASSERT_EVENT_ADDR (call, 1, target, func + 28 + 1);
}

TESTCASE (thumb_it_eq_branch_link_excluded)
{
  GumAddress func;

  if (!check_thumb2_support ())
    return;

  func = DUP_TESTCODE (thumb_it_eq_branch_link);

  {
    GumMemoryRange r = {
      .base_address = GUM_ADDRESS (func) + 28,
      .size = 6
    };

    gum_stalker_exclude (fixture->stalker, &r);
  }

  {
    fixture->sink->mask = GUM_EXEC;
    g_assert_cmpuint (FOLLOW_AND_INVOKE (func + 1), ==, 1);

    g_assert_cmpuint (fixture->sink->events->length, ==,
        INVOKER_INSN_COUNT + 10);

    GUM_ASSERT_EVENT_ADDR (exec,  2, location, func +  0 + 1);
    GUM_ASSERT_EVENT_ADDR (exec,  3, location, func +  2 + 1);
    GUM_ASSERT_EVENT_ADDR (exec,  4, location, func +  4 + 1);
    GUM_ASSERT_EVENT_ADDR (exec,  5, location, func +  6 + 1);
    GUM_ASSERT_EVENT_ADDR (exec,  6, location, func +  8 + 1);
    GUM_ASSERT_EVENT_ADDR (exec,  7, location, func + 10 + 1);
    GUM_ASSERT_EVENT_ADDR (exec,  8, location, func + 16 + 1);
    GUM_ASSERT_EVENT_ADDR (exec,  9, location, func + 18 + 1);
    GUM_ASSERT_EVENT_ADDR (exec, 10, location, func + 20 + 1);
    GUM_ASSERT_EVENT_ADDR (exec, 11, location, func + 26 + 1);
  }
}

TESTCODE (thumb_it_eq_pop,
  0x00, 0xb5,             /* push {lr}       */
  0x00, 0x1a,             /* subs r0, r0, r0 */
  0x01, 0x30,             /* adds r0, #1     */
  0x00, 0xf0, 0x03, 0xf8, /* bl part_two     */
  0x00, 0xf0, 0x01, 0xf8, /* bl part_two     */
  0x00, 0xbd,             /* pop {pc}        */

  /* part_two:                               */
  0x04, 0xb5,             /* push {r2, lr}   */
  0x02, 0x28,             /* cmp r0, #2      */
  0x08, 0xbf,             /* it eq           */
  0x04, 0xbd,             /* pop {r2, pc}    */
  0x01, 0x30,             /* adds r0, #1     */
  0x04, 0xbd,             /* pop {r2, pc}    */
);

TESTCASE (thumb_it_eq_pop)
{
  GumAddress func;

  if (!check_thumb2_support ())
    return;

  func = INVOKE_THUMB_EXPECTING (GUM_RET, thumb_it_eq_pop, 2);

  g_assert_cmpuint (fixture->sink->events->length, ==, 3);

  GUM_ASSERT_EVENT_ADDR (ret, 0, location, func + 26 + 1);
  GUM_ASSERT_EVENT_ADDR (ret, 0, target, func + 10 + 1);

  GUM_ASSERT_EVENT_ADDR (ret, 1, location, func + 20 + 1);
  GUM_ASSERT_EVENT_ADDR (ret, 1, target, func + 14 + 1);

  GUM_ASSERT_EVENT_ADDR (ret, 2, location, func + 14 + 1);
}

TESTCODE (thumb_itttt_eq_blx_reg,
  0x00, 0xb5, /* push {lr}       */
  0x00, 0x1a, /* subs r0, r0, r0 */
  0x49, 0x1a, /* subs r1, r1, r1 */
  0x79, 0x44, /* add r1, pc      */
  0x1b, 0x31, /* adds r1, #27    */
  0x00, 0x28, /* cmp r0, #0      */
  0x01, 0xbf, /* itttt eq        */
  0x01, 0x30, /* adds r0, #1     */
  0x01, 0x30, /* adds r0, #1     */
  0x01, 0x30, /* adds r0, #1     */
  0x88, 0x47, /* blx r1          */

  /* part_two:                   */
  0x00, 0x28, /* cmp r0, #0      */
  0x01, 0xbf, /* itttt eq        */
  0x02, 0x30, /* adds r0, #2     */
  0x02, 0x30, /* adds r0, #2     */
  0x02, 0x30, /* adds r0, #2     */
  0x88, 0x47, /* blx r1          */
  0x00, 0xbd, /* pop {pc}        */

  /* part_three:                 */
  0x00, 0xb5, /* push {lr}       */
  0x01, 0x30, /* adds r0, #1     */
  0x00, 0xbd, /* pop {pc}        */
);

TESTCASE (thumb_itttt_eq_blx_reg)
{
  if (!check_thumb2_support ())
    return;

  INVOKE_THUMB_EXPECTING (GUM_EXEC | GUM_CALL, thumb_itttt_eq_blx_reg, 4);
  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_INSN_COUNT + 16);
}

TESTCODE (thumb_it_flags,
  0x00, 0xb5, /* push {lr}       */
  0x00, 0x1a, /* subs r0, r0, r0 */
  0x00, 0x28, /* cmp r0, #0      */
  0x08, 0xbf, /* it eq           */
  0x01, 0x30, /* adds r0, #1     */

  /* part_two:                   */
  0x08, 0xbf, /* it eq           */
  0x02, 0x30, /* adds r0, #2     */
  0x00, 0xbd, /* pop {pc}        */
);

TESTCASE (thumb_it_flags)
{
  if (!check_thumb2_support ())
    return;

  INVOKE_THUMB_EXPECTING (GUM_NOTHING, thumb_it_flags, 3);

  g_assert_cmpuint (fixture->sink->events->length, ==, 0);
}

TESTCODE (thumb_it_flags2,
  0x00, 0xb5, /* push {lr}       */
  0x00, 0x1a, /* subs r0, r0, r0 */
  0x00, 0x28, /* cmp r0, #0      */
  0x08, 0xbf, /* it eq           */
  0x01, 0x28, /* cmp.eq r0, #1   */

  /* part_two:                   */
  0x18, 0xbf, /* it ne           */
  0x02, 0x30, /* adds r0, #2     */
  0x00, 0xbd, /* pop {pc}        */
);

TESTCASE (thumb_it_flags2)
{
  if (!check_thumb2_support ())
    return;

  INVOKE_THUMB_EXPECTING (GUM_NOTHING, thumb_it_flags2, 2);

  g_assert_cmpuint (fixture->sink->events->length, ==, 0);
}

TESTCODE (thumb_it_scratch_regs,
  0x40, 0xb5,             /* push {r6, lr}        */
  0x00, 0x23,             /* movs r3, 0           */
  0x00, 0x26,             /* movs r6, 0           */
  0x02, 0x20,             /* movs r0, 2           */
  0x01, 0x28,             /* cmp r0, 1            */
  0x0c, 0xbf,             /* ite eq               */
  0x43, 0xf0, 0x04, 0x03, /* orreq r3, r3, 4      */
  0x46, 0xf0, 0x02, 0x06, /* orrne r6, r6, 2      */
  0x1c, 0xbf,             /* itt ne               */
  0x43, 0xf0, 0x01, 0x03, /* orrne r3, r3, 1      */
  0x46, 0xf0, 0x04, 0x06, /* orrne r6, r6, 4      */
  0x98, 0x19,             /* adds r0, r3, r6      */
  0x40, 0xbd,             /* pop {r6, pc}         */
);

TESTCASE (thumb_it_scratch_regs)
{
  if (!check_thumb2_support ())
    return;

  INVOKE_THUMB_EXPECTING (GUM_NOTHING, thumb_it_scratch_regs, 7);
}

TESTCODE (thumb_tbb,
  0x00, 0xb5,             /* push {lr}            */
  0x00, 0x20,             /* movs r0, 0           */

  0x01, 0x21,             /* movs r1, 1           */
  0xdf, 0xe8, 0x01, 0xf0, /* tbb [pc, r1]         */

  /* table1:                                      */
  0x02,                   /* (one - table1) / 2   */
  0x03,                   /* (two - table1) / 2   */
  0x04,                   /* (three - table1) / 2 */
  0xff,                   /* <alignment padding>  */

  /* one:                                         */
  0x40, 0x1c,             /* adds r0, r0, 1       */
  /* two:                                         */
  0x80, 0x1c,             /* adds r0, r0, 2       */
  /* three:                                       */
  0xc0, 0x1c,             /* adds r0, r0, 3       */

  0x00, 0xbd,             /* pop {pc}             */
);

TESTCASE (thumb_tbb)
{
  GumAddress func;

  if (!check_thumb2_support ())
    return;

  func = INVOKE_THUMB_EXPECTING (GUM_RET, thumb_tbb, 5);

  g_assert_cmpuint (fixture->sink->events->length, ==, 1);

  GUM_ASSERT_EVENT_ADDR (ret, 0, location, func + 20 + 1);
}

TESTCODE (thumb_tbh,
  0x00, 0xb5,             /* push {lr}            */
  0x00, 0x20,             /* movs r0, 0           */

  0x5f, 0xf0, 0x02, 0x0c, /* movs.w ip, 2         */
  0xdf, 0xe8, 0x1c, 0xf0, /* tbh [pc, ip, lsl 1]  */

#if G_BYTE_ORDER == G_LITTLE_ENDIAN
  /* table1:                                      */
  0x03, 0x00,             /* (one - table1) / 2   */
  0x04, 0x00,             /* (two - table1) / 2   */
  0x05, 0x00,             /* (three - table1) / 2 */
#else
  /* table1:                                      */
  0x00, 0x03,             /* (one - table1) / 2   */
  0x00, 0x04,             /* (two - table1) / 2   */
  0x00, 0x05,             /* (three - table1) / 2 */
#endif

  /* one:                                         */
  0x40, 0x1c,             /* adds r0, r0, 1       */
  /* two:                                         */
  0x80, 0x1c,             /* adds r0, r0, 2       */
  /* three:                                       */
  0xc0, 0x1c,             /* adds r0, r0, 3       */

  0x00, 0xbd,             /* pop {pc}             */
);

TESTCASE (thumb_tbh)
{
  GumAddress func;

  if (!check_thumb2_support ())
    return;

  func = INVOKE_THUMB_EXPECTING (GUM_RET, thumb_tbh, 3);

  g_assert_cmpuint (fixture->sink->events->length, ==, 1);

  GUM_ASSERT_EVENT_ADDR (ret, 0, location, func + 24 + 1);
}

TESTCODE (arm_mov_pc_reg,
  0x01, 0xf0, 0xa0, 0xe1, /* mov pc, r1           */
  0x06, 0x00, 0xa0, 0xe3, /* mov r0, #6           */
  0x1e, 0xff, 0x2f, 0xe1, /* bx lr                */
  0x07, 0x20,             /* movs r0, #7          */
  0x70, 0x47              /* bx lr                */
);

TESTCODE (arm_add_pc_reg,
  0x08, 0xf0, 0x81, 0xe2, /* add pc, r1, #8       */
  0x06, 0x00, 0xa0, 0xe3, /* mov r0, #6           */
  0x1e, 0xff, 0x2f, 0xe1, /* bx lr                */
  0x07, 0x20,             /* movs r0, #7          */
  0x70, 0x47              /* bx lr                */
);

TESTCODE (thumb_mov_pc_reg,
  0x8f, 0x46,             /* mov pc, r1           */
  0xc0, 0x46,             /* mov r8, r8           */
  0x07, 0x20,             /* movs r0, #7          */
  0x70, 0x47              /* bx lr                */
);

TESTCASE (arm_mov_pc_should_interwork_by_architecture)
{
  test_alu_write_to_pc (fixture, CODE_START (arm_mov_pc_reg),
      CODE_SIZE (arm_mov_pc_reg), 0);
}

TESTCASE (arm_add_pc_should_interwork_by_architecture)
{
  test_alu_write_to_pc (fixture, CODE_START (arm_add_pc_reg),
      CODE_SIZE (arm_add_pc_reg), 8);
}

static void
test_alu_write_to_pc (TestArmStalkerFixture * fixture,
                      gconstpointer code,
                      guint code_size,
                      GumAddress addend)
{
  GumAddress func, target;
  guint (* f) (guint a, gsize b);
  guint expected, value;

  func = test_arm_stalker_fixture_dup_code (fixture, code, code_size);
  f = GUM_POINTER_TO_FUNCPTR (guint (*) (guint, gsize), func);

  if (cpu_implements_armv7 ())
  {
    target = func + 12 + 1;
    expected = 7;
  }
  else
  {
    target = func + 4 + 1;
    expected = 6;
  }

  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));
  value = f (0, target - addend);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (value, ==, expected);
}

TESTCASE (thumb_mov_pc_should_stay_in_thumb)
{
  GumAddress func;
  guint (* f) (guint a, gsize b);
  guint value;

  func = test_arm_stalker_fixture_dup_code (fixture,
      CODE_START (thumb_mov_pc_reg), CODE_SIZE (thumb_mov_pc_reg));
  f = GUM_POINTER_TO_FUNCPTR (guint (*) (guint, gsize), func + 1);

  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));
  value = f (0, func + 4);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (value, ==, 7);
}

static gboolean
cpu_implements_armv7 (void)
{
  return (gum_query_cpu_features () & GUM_CPU_THUMB2) != 0;
}

TESTCODE (thumb_tbb_with_base_register,
  0x00, 0xb5,             /* push {lr}            */
  0x00, 0x20,             /* movs r0, 0           */
  0x01, 0x22,             /* movs r2, 1           */
  0x03, 0xa1,             /* adr r1, table        */
  0xd1, 0xe8, 0x02, 0xf0, /* tbb [r1, r2]         */
  0x40, 0x1c,             /* adds r0, r0, 1       */
  0x80, 0x1c,             /* adds r0, r0, 2       */
  0x00, 0xbd,             /* pop {pc}             */
  0x00, 0xbf,             /* nop                  */
  /* table:                                       */
  0x00, 0x01, 0x00, 0x00,
);

TESTCASE (thumb_tbb_with_base_register)
{
  INVOKE_THUMB_EXPECTING (GUM_NOTHING, thumb_tbb_with_base_register, 2);
}

TESTCODE (thumb_add_pc_reg,
  0x00, 0xb5,             /* push {lr}            */
  0x00, 0x20,             /* movs r0, 0           */
  0x04, 0x21,             /* movs r1, 4           */
  0x8f, 0x44,             /* add pc, r1           */
  0x01, 0x30,             /* adds r0, 1           */
  0x02, 0x30,             /* adds r0, 2           */
  0x04, 0x30,             /* adds r0, 4           */
  0x08, 0x30,             /* adds r0, 8           */
  0x00, 0xbd,             /* pop {pc}             */
);

TESTCASE (thumb_add_pc_reg)
{
  INVOKE_THUMB_EXPECTING (GUM_NOTHING, thumb_add_pc_reg, 8);
}

TESTCODE (thumb_mov_pc_pc,
  0x00, 0xb5,             /* push {lr}            */
  0x00, 0x20,             /* movs r0, 0           */
  0xff, 0x46,             /* mov pc, pc           */
  0x01, 0x30,             /* adds r0, 1           */
  0x02, 0x30,             /* adds r0, 2           */
  0x00, 0xbd,             /* pop {pc}             */
);

TESTCASE (thumb_mov_pc_pc)
{
  INVOKE_THUMB_EXPECTING (GUM_NOTHING, thumb_mov_pc_pc, 2);
}

TESTCODE (thumb2_ldr_pc_shifted_index,
  0x00, 0xb5,             /* push {lr}                  */
  0x00, 0x20,             /* movs r0, 0                 */
  0x05, 0xa3,             /* adr r3, right              */
  0x01, 0x33,             /* adds r3, 1                 */
  0x08, 0xb4,             /* push {r3}                  */
  0x06, 0xa1,             /* adr r1, wrong              */
  0x01, 0x31,             /* adds r1, 1                 */
  0x02, 0xb4,             /* push {r1}                  */
  0x69, 0x46,             /* mov r1, sp                 */
  0x01, 0x22,             /* movs r2, 1                 */
  0x51, 0xf8, 0x22, 0xf0, /* ldr.w pc, [r1, r2, lsl #2] */
  0x00, 0xbf,             /* nop                        */
  0x00, 0xbf,             /* nop                        */
  /* right:                                             */
  0x01, 0x30,             /* adds r0, 1                 */
  0x02, 0xb0,             /* add sp, 8                  */
  0x00, 0xbd,             /* pop {pc}                   */
  0x00, 0xbf,             /* nop                        */
  /* wrong:                                             */
  0x02, 0x30,             /* adds r0, 2                 */
  0x02, 0xb0,             /* add sp, 8                  */
  0x00, 0xbd,             /* pop {pc}                   */
);

TESTCASE (thumb2_ldr_pc_shifted_index)
{
  if (!check_thumb2_support ())
    return;

  INVOKE_THUMB_EXPECTING (GUM_NOTHING, thumb2_ldr_pc_shifted_index, 1);
}

TESTCODE (thumb2_ldr_pc_negative_offset,
  0x00, 0xb5,             /* push {lr}                  */
  0x00, 0x20,             /* movs r0, 0                 */
  0x03, 0xa3,             /* adr r3, target             */
  0x01, 0x33,             /* adds r3, 1                 */
  0x08, 0xb4,             /* push {r3}                  */
  0x01, 0xa9,             /* add r1, sp, 4              */
  0x51, 0xf8, 0x04, 0xfc, /* ldr.w pc, [r1, #-4]        */
  0x00, 0xbf,             /* nop                        */
  0x00, 0xbf,             /* nop                        */
  /* target:                                            */
  0x01, 0x30,             /* adds r0, 1                 */
  0x01, 0xb0,             /* add sp, 4                  */
  0x00, 0xbd,             /* pop {pc}                   */
);

TESTCASE (thumb2_ldr_pc_negative_offset)
{
  if (!check_thumb2_support ())
    return;

  INVOKE_THUMB_EXPECTING (GUM_NOTHING, thumb2_ldr_pc_negative_offset, 1);
}

TESTCODE (thumb2_ldmdb_pc,
  0x10, 0xb5,             /* push {r4, lr}            */
  0x0d, 0x20,             /* movs r0, 13              */
  0x02, 0xa9,             /* add r1, sp, 8            */
  0x02, 0xb0,             /* add sp, 8                */
  0x11, 0xe9, 0x10, 0x80, /* ldmdb r1, {r4, pc}       */
);

TESTCASE (thumb2_ldmdb_pc)
{
  if (!check_thumb2_support ())
    return;

  INVOKE_THUMB_EXPECTING (GUM_BLOCK, thumb2_ldmdb_pc, 13);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_BLOCK_COUNT);
}

TESTCODE (thumb_ldr_pc_literal_at_unaligned_pc,
  0x00, 0xb5,             /* push {lr}            */
  0x05, 0x20,             /* movs r0, 5           */
  0x00, 0xbf,             /* nop                  */
  0xdf, 0xf8, 0x04, 0xf0, /* ldr.w pc, [pc, #4]   */
  0x0a, 0xde,             /* udf 0x10             */
  /* target_addr:                                 */
  0xaa, 0xbb, 0xcc, 0xdd,
  /* target:                                      */
  0x01, 0x30,             /* adds r0, 1           */
  0x00, 0xbd,             /* pop {pc}             */
);

TESTCASE (thumb_ldr_pc_literal_at_unaligned_pc)
{
  GumAddress func;

  if (!check_thumb2_support ())
    return;

  func = DUP_TESTCODE (thumb_ldr_pc_literal_at_unaligned_pc);
  patch_code_pointer (func, 12, func + 16 + 1);

  g_assert_cmpuint (FOLLOW_AND_INVOKE (func + 1), ==, 6);
}

TESTCODE (thumb_ldr_pc_negative_literal,
  /* target_addr:                                 */
  0xaa, 0xbb, 0xcc, 0xdd,
  /* entry:                                       */
  0x00, 0xb5,             /* push {lr}            */
  0x5f, 0xf8, 0x08, 0xf0, /* ldr.w pc, [pc, #-8]  */
  /* target:                                      */
  0x07, 0x20,             /* movs r0, 7           */
  0x00, 0xbd,             /* pop {pc}             */
);

TESTCASE (thumb_ldr_pc_negative_literal)
{
  GumAddress func;

  func = DUP_TESTCODE (thumb_ldr_pc_negative_literal);
  patch_code_pointer (func, 0, func + 10 + 1);

  g_assert_cmpuint (FOLLOW_AND_INVOKE (func + 4 + 1), ==, 7);
}

TESTCODE (self_modifying_code_should_be_detected,
  0x00, 0x00, 0x40, 0xe0, /* sub r0, r0, r0 */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1  */
  0x0e, 0xf0, 0xa0, 0xe1, /* mov pc, lr     */
);

TESTCASE (self_modifying_code_should_be_detected_with_threshold_minus_one)
{
  GumAddress func;
  guint (* f) (void);
  guint value;
  CodePatcher patcher;

  func = DUP_TESTCODE (self_modifying_code_should_be_detected);
  f = GUM_POINTER_TO_FUNCPTR (guint (*) (void), func);

  fixture->sink->mask = GUM_EXEC | GUM_CALL | GUM_RET;

  code_patcher_start (&patcher);
  gum_stalker_set_trust_threshold (fixture->stalker, -1);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));

  value = f ();
  g_assert_cmpuint (value, ==, 1);

  patch_code_pointer_on_thread (&patcher, func, 4, GSIZE_TO_LE (0xe2800002));
  value = f ();
  g_assert_cmpuint (value, ==, 2);
  f ();
  f ();

  patch_code_pointer_on_thread (&patcher, func, 4, GSIZE_TO_LE (0xe2800003));
  value = f ();
  g_assert_cmpuint (value, ==, 3);

  gum_stalker_unfollow_me (fixture->stalker);

  code_patcher_stop (&patcher);

  g_assert_cmpuint (fixture->sink->events->length, >, 0);
}

TESTCASE (self_modifying_code_should_not_be_detected_with_threshold_zero)
{
  GumAddress func;
  guint (* f) (void);
  guint value;
  CodePatcher patcher;

  func = DUP_TESTCODE (self_modifying_code_should_be_detected);
  f = GUM_POINTER_TO_FUNCPTR (guint (*) (void), func);

  fixture->sink->mask = GUM_EXEC | GUM_CALL | GUM_RET;

  code_patcher_start (&patcher);
  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));

  value = f ();
  g_assert_cmpuint (value, ==, 1);

  patch_code_pointer_on_thread (&patcher, func, 4, GSIZE_TO_LE (0xe2800002));
  value = f ();
  g_assert_cmpuint (value, ==, 1);

  gum_stalker_unfollow_me (fixture->stalker);

  code_patcher_stop (&patcher);

  g_assert_cmpuint (fixture->sink->events->length, >, 0);
}

TESTCASE (self_modifying_code_should_be_detected_with_threshold_one)
{
  GumAddress func;
  guint (* f) (void);
  guint value;
  CodePatcher patcher;

  func = DUP_TESTCODE (self_modifying_code_should_be_detected);
  f = GUM_POINTER_TO_FUNCPTR (guint (*) (void), func);

  fixture->sink->mask = GUM_EXEC | GUM_CALL | GUM_RET;

  code_patcher_start (&patcher);
  gum_stalker_set_trust_threshold (fixture->stalker, 1);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));

  value = f ();
  g_assert_cmpuint (value, ==, 1);

  patch_code_pointer_on_thread (&patcher, func, 4, GSIZE_TO_LE (0xe2800002));
  value = f ();
  g_assert_cmpuint (value, ==, 2);
  f ();
  f ();

  patch_code_pointer_on_thread (&patcher, func, 4, GSIZE_TO_LE (0xe2800003));
  value = f ();
  g_assert_cmpuint (value, ==, 2);

  gum_stalker_unfollow_me (fixture->stalker);

  code_patcher_stop (&patcher);

  g_assert_cmpuint (fixture->sink->events->length, >, 0);
}

TESTCASE (arm_observer_should_see_switches_and_backpatches)
{
  test_observer_on_loop (fixture, CODE_START (arm_loop), CODE_SIZE (arm_loop),
      0, 8, 16, 20);
}

TESTCASE (thumb_observer_should_see_switches_and_backpatches)
{
  test_observer_on_loop (fixture, CODE_START (thumb_loop),
      CODE_SIZE (thumb_loop), 1, 6, 10, 12);
}

static void
test_observer_on_loop (TestArmStalkerFixture * fixture,
                       const guint32 * code,
                       guint code_size,
                       GumAddress thumb_bit,
                       gsize loop_offset,
                       gsize branch_offset,
                       gsize exit_offset)
{
  GumAddress func, loop, branch;
  guint (* f) (void);
  GumSwitchingStalkerObserver * observer;
  guint value;

  func = test_arm_stalker_fixture_dup_code (fixture, code, code_size);
  f = GUM_POINTER_TO_FUNCPTR (guint (*) (void), func + thumb_bit);
  loop = func + loop_offset;
  branch = func + branch_offset;

  observer = g_object_new (GUM_TYPE_SWITCHING_STALKER_OBSERVER, NULL);
  observer->code.base_address = func;
  observer->code.size = code_size;

  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));
  gum_stalker_set_observer (fixture->stalker,
      GUM_STALKER_OBSERVER (observer));
  value = f ();
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (value, ==, 4);

  g_assert_cmpuint (observer->switches->len, ==, 5);
  g_assert_true (
      g_array_index (observer->switches, ObservedSwitch, 0).start_address ==
      GSIZE_TO_POINTER (func + thumb_bit));
  g_assert_false (
      g_array_index (observer->switches, ObservedSwitch, 0).backpatched);
  assert_observed_switch (observer, 1, func, loop + thumb_bit,
      branch + thumb_bit, FALSE);
  assert_observed_switch (observer, 2, loop, loop + thumb_bit,
      branch + thumb_bit, FALSE);
  assert_observed_switch (observer, 3, loop, loop, branch, TRUE);
  assert_observed_switch (observer, 4, loop, func + exit_offset + thumb_bit,
      branch + thumb_bit, FALSE);

  g_assert_cmpuint (observer->num_backpatches, ==, 1);
  g_assert_cmpuint (observer->num_switch_callbacks, ==,
      observer->total + observer->num_backpatches);

  g_object_unref (observer);
}

static void
assert_observed_switch (GumSwitchingStalkerObserver * observer,
                        guint index,
                        GumAddress from,
                        GumAddress start_address,
                        GumAddress from_insn,
                        gboolean backpatched)
{
  ObservedSwitch * s;

  s = &g_array_index (observer->switches, ObservedSwitch, index);
  GUM_ASSERT_CMPADDR (GUM_ADDRESS (s->from), ==, from);
  GUM_ASSERT_CMPADDR (GUM_ADDRESS (s->start_address), ==, start_address);
  GUM_ASSERT_CMPADDR (GUM_ADDRESS (s->from_insn), ==, from_insn);
  g_assert_cmpint (s->backpatched, ==, backpatched);
}

static void
gum_switching_stalker_observer_class_init (
    GumSwitchingStalkerObserverClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->finalize = gum_switching_stalker_observer_finalize;
}

static void
gum_switching_stalker_observer_iface_init (gpointer g_iface,
                                           gpointer iface_data)
{
  GumStalkerObserverInterface * iface = g_iface;

  iface->increment_total = gum_switching_stalker_observer_increment_total;
  iface->notify_backpatch = gum_switching_stalker_observer_notify_backpatch;
  iface->switch_callback = gum_switching_stalker_observer_switch_callback;
}

static void
gum_switching_stalker_observer_init (GumSwitchingStalkerObserver * self)
{
  self->switches = g_array_new (FALSE, FALSE, sizeof (ObservedSwitch));
}

static void
gum_switching_stalker_observer_finalize (GObject * object)
{
  GumSwitchingStalkerObserver * self = GUM_SWITCHING_STALKER_OBSERVER (object);

  g_array_unref (self->switches);

  G_OBJECT_CLASS (gum_switching_stalker_observer_parent_class)->finalize (
      object);
}

static void
gum_switching_stalker_observer_increment_total (GumStalkerObserver * observer)
{
  GUM_SWITCHING_STALKER_OBSERVER (observer)->total++;
}

static void
gum_switching_stalker_observer_notify_backpatch (
    GumStalkerObserver * observer,
    const GumBackpatch * backpatch,
    gsize size)
{
  GumSwitchingStalkerObserver * self =
      GUM_SWITCHING_STALKER_OBSERVER (observer);
  ObservedSwitch * last;

  self->num_backpatches++;

  if (!self->last_switch_in_code)
    return;

  last = &g_array_index (self->switches, ObservedSwitch,
      self->switches->len - 1);
  last->backpatched = TRUE;
}

static void
gum_switching_stalker_observer_switch_callback (
    GumStalkerObserver * observer,
    gpointer from_address,
    gpointer start_address,
    gpointer from_insn,
    gpointer * target)
{
  GumSwitchingStalkerObserver * self =
      GUM_SWITCHING_STALKER_OBSERVER (observer);
  GumAddress start = GUM_ADDRESS (start_address) & ~GUM_ADDRESS (1);
  ObservedSwitch s;

  self->num_switch_callbacks++;

  self->last_switch_in_code = start >= self->code.base_address &&
      start < self->code.base_address + self->code.size;
  if (!self->last_switch_in_code)
    return;

  s.from = from_address;
  s.start_address = start_address;
  s.from_insn = from_insn;
  s.backpatched = FALSE;
  g_array_append_val (self->switches, s);
}

TESTCODE (arm_call_loop,
  0x10, 0x40, 0x2d, 0xe9, /* push {r4, lr}       */
  0x40, 0x40, 0xa0, 0xe3, /* mov r4, #64         */
  /* again:                                      */
  0x02, 0x00, 0x00, 0xeb, /* bl func             */
  0x01, 0x40, 0x54, 0xe2, /* subs r4, r4, #1     */
  0xfc, 0xff, 0xff, 0x1a, /* bne again           */
  0x10, 0x80, 0xbd, 0xe8, /* pop {r4, pc}        */
  /* func:                                       */
  0x0e, 0x00, 0xa0, 0xe1, /* mov r0, lr          */
  0x1e, 0xff, 0x2f, 0xe1  /* bx lr               */
);

TESTCODE (thumb_call_loop,
  0x10, 0xb5,             /* push {r4, lr}       */
  0x40, 0x24,             /* movs r4, #64        */
  /* again:                                      */
  0x00, 0xf0, 0x03, 0xf8, /* bl func             */
  0x01, 0x3c,             /* subs r4, #1         */
  0xfb, 0xd1,             /* bne again           */
  0x10, 0xbd,             /* pop {r4, pc}        */
  /* func:                                       */
  0x70, 0x46,             /* mov r0, lr          */
  0x70, 0x47              /* bx lr               */
);

TESTCODE (arm_blx_to_thumb_loop,
  0x10, 0x40, 0x2d, 0xe9, /* push {r4, lr}       */
  0x40, 0x40, 0xa0, 0xe3, /* mov r4, #64         */
  /* again:                                      */
  0x02, 0x00, 0x00, 0xfa, /* blx func            */
  0x01, 0x40, 0x54, 0xe2, /* subs r4, r4, #1     */
  0xfc, 0xff, 0xff, 0x1a, /* bne again           */
  0x10, 0x80, 0xbd, 0xe8, /* pop {r4, pc}        */
  /* func:                                       */
  0x70, 0x46,             /* mov r0, lr          */
  0x70, 0x47              /* bx lr               */
);

TESTCODE (thumb_blx_to_arm_loop,
  0x10, 0xb5,             /* push {r4, lr}       */
  0x40, 0x24,             /* movs r4, #64        */
  /* again:                                      */
  0x00, 0xf0, 0x04, 0xe8, /* blx func            */
  0x01, 0x3c,             /* subs r4, #1         */
  0xfb, 0xd1,             /* bne again           */
  0x10, 0xbd,             /* pop {r4, pc}        */
  0xc0, 0x46,             /* mov r8, r8          */
  /* func:                                       */
  0x0e, 0x00, 0xa0, 0xe1, /* mov r0, lr          */
  0x1e, 0xff, 0x2f, 0xe1  /* bx lr               */
);

TESTCASE (arm_call_should_be_linked)
{
  test_linked_call_loop (fixture, arm_call_loop, sizeof (arm_call_loop), 0,
      12);
}

TESTCASE (thumb_call_should_be_linked)
{
  test_linked_call_loop (fixture, thumb_call_loop, sizeof (thumb_call_loop),
      1, 8 + 1);
}

TESTCASE (thumb1_call_should_be_linked)
{
  _gum_stalker_force_thumb1_code (fixture->stalker);

  test_linked_call_loop (fixture, thumb_call_loop, sizeof (thumb_call_loop),
      1, 8 + 1);
}

TESTCASE (arm_blx_to_thumb_should_be_linked)
{
  test_linked_call_loop (fixture, arm_blx_to_thumb_loop,
      sizeof (arm_blx_to_thumb_loop), 0, 12);
}

TESTCASE (thumb_blx_to_arm_should_be_linked)
{
  test_linked_call_loop (fixture, thumb_blx_to_arm_loop,
      sizeof (thumb_blx_to_arm_loop), 1, 8 + 1);
}

TESTCASE (thumb1_blx_to_arm_should_be_linked)
{
  _gum_stalker_force_thumb1_code (fixture->stalker);

  test_linked_call_loop (fixture, thumb_blx_to_arm_loop,
      sizeof (thumb_blx_to_arm_loop), 1, 8 + 1);
}

static void
test_linked_call_loop (TestArmStalkerFixture * fixture,
                       gconstpointer code,
                       guint code_size,
                       GumAddress thumb_bit,
                       GumAddress expected_lr)
{
  GumAddress func;
  guint (* f) (void);
  GumTestStalkerObserver * observer;
  guint value;

  func = test_arm_stalker_fixture_dup_code (fixture, code, code_size);
  f = GUM_POINTER_TO_FUNCPTR (guint (*) (void), func + thumb_bit);

  observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);

  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));
  gum_stalker_set_observer (fixture->stalker,
      GUM_STALKER_OBSERVER (observer));
  value = f ();
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmphex (value, ==, func + expected_lr);
  g_assert_cmpuint (observer->n_static_branches, <=, 8);
  g_assert_cmpuint (observer->num_backpatches, >=, 2);

  g_object_unref (observer);
}

TESTCASE (arm_linked_call_events_should_match_unlinked)
{
  test_linked_call_events (fixture, arm_call_loop, sizeof (arm_call_loop), 0);
}

TESTCASE (thumb_linked_call_events_should_match_unlinked)
{
  test_linked_call_events (fixture, thumb_call_loop, sizeof (thumb_call_loop),
      1);
}

static void
test_linked_call_events (TestArmStalkerFixture * fixture,
                         gconstpointer code,
                         guint code_size,
                         GumAddress thumb_bit)
{
  GumAddress func;
  guint (* f) (void);
  GArray * linked, * unlinked;
  guint i;

  func = test_arm_stalker_fixture_dup_code (fixture, code, code_size);
  f = GUM_POINTER_TO_FUNCPTR (guint (*) (void), func + thumb_bit);

  unlinked = collect_call_events (fixture, f, -1);
  linked = collect_call_events (fixture, f, 0);

  g_assert_cmpuint (unlinked->len, >=, 64);
  g_assert_cmpuint (linked->len, ==, unlinked->len);
  for (i = 0; i != linked->len; i++)
  {
    const GumEvent * a = &g_array_index (linked, GumEvent, i);
    const GumEvent * b = &g_array_index (unlinked, GumEvent, i);

    g_assert_cmpuint (a->type, ==, b->type);
    if (a->type == GUM_CALL)
    {
      g_assert_true (a->call.location == b->call.location);
      g_assert_true (a->call.target == b->call.target);
      g_assert_cmpint (a->call.depth, ==, b->call.depth);
    }
    else
    {
      g_assert_true (a->ret.location == b->ret.location);
      g_assert_true (a->ret.target == b->ret.target);
      g_assert_cmpint (a->ret.depth, ==, b->ret.depth);
    }
  }

  g_array_free (linked, TRUE);
  g_array_free (unlinked, TRUE);
}

static GArray *
collect_call_events (TestArmStalkerFixture * fixture,
                     guint (* f) (void),
                     gint trust_threshold)
{
  GArray * events;
  GumStalker * stalker;
  guint i;

  stalker = g_object_new (GUM_TYPE_STALKER, NULL);
  gum_stalker_set_trust_threshold (stalker, trust_threshold);
  test_util_exclude_runner_code (stalker);

  gum_fake_event_sink_reset (fixture->sink);
  fixture->sink->mask = GUM_CALL | GUM_RET;
  gum_stalker_follow_me (stalker, NULL, GUM_EVENT_SINK (fixture->sink));
  f ();
  gum_stalker_unfollow_me (stalker);

  events = g_array_new (FALSE, FALSE, sizeof (GumEvent));
  for (i = 0; i != fixture->sink->events->length; i++)
  {
    g_array_append_vals (events,
        gum_metal_array_element_at (fixture->sink->events, i), 1);
  }

  while (gum_stalker_garbage_collect (stalker))
    g_usleep (10000);
  g_object_unref (stalker);

  return events;
}

#define RETURN_LOOP_ITERATIONS 64
#define RETURN_STORM_ITERATIONS 100000
#define RETURN_STORM_MIN_HITS 16
#define KUSER_LOOP_ITERATIONS 64
#define KUSER_STORM_ITERATIONS 20000
#define KUSER_LOOP_MIN_VERSION 3
#define MANY_RETURN_SITES 64
#define MANY_RETURN_SITE_ROUNDS 8
#define RETURN_RECURSION_DEPTH 1000
#define LARGE_THUMB1_BLOCK_INSNS 2000

typedef enum _ReturnCodeFlavor ReturnCodeFlavor;
typedef struct _ReturnSiteInvalidation ReturnSiteInvalidation;
typedef struct _ReturnSignalStorm ReturnSignalStorm;

enum _ReturnCodeFlavor
{
  RETURN_CODE_ARM,
  RETURN_CODE_THUMB2,
  RETURN_CODE_THUMB1
};

struct _ReturnSiteInvalidation
{
  GumStalker * stalker;
  GumAddress func;
  GumAddress return_site;
  guint thumb_bit;
  guint n_calls;
  guint n_return_site_compilations;
};

#ifdef HAVE_LINUX
struct _ReturnSignalStorm
{
  pthread_t target;
  volatile gint running;
  volatile gint stop;
};
#endif

static void test_return_loop (TestArmStalkerFixture * fixture,
    gconstpointer code, guint code_size, GumAddress thumb_bit,
    GumAddress expected_lr);
static void test_pop_return (TestArmStalkerFixture * fixture,
    ReturnCodeFlavor flavor);
static GumAddress dup_pop_return_loop (TestArmStalkerFixture * fixture,
    ReturnCodeFlavor flavor, guint iterations, guint * expected_result);
static gsize put_arm_pop_return_loop (GumArmWriter * cw, guint iterations);
static gsize put_thumb2_pop_return_loop (GumThumbWriter * cw,
    guint iterations);
static gsize put_thumb1_pop_return_loop (GumThumbWriter * cw,
    guint iterations);
static void test_many_return_sites (TestArmStalkerFixture * fixture,
    ReturnCodeFlavor flavor);
static gsize put_arm_many_return_sites_loop (GumArmWriter * cw);
static gsize put_thumb_many_return_sites_loop (GumThumbWriter * cw);
static void test_deep_recursion (TestArmStalkerFixture * fixture,
    gconstpointer code, guint code_size, GumAddress thumb_bit);
static void test_return_site_invalidation (TestArmStalkerFixture * fixture,
    gconstpointer code, guint code_size, GumAddress thumb_bit,
    gsize func_offset, gsize return_site_offset);
static void add_at_invalidated_return_site (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void invalidate_return_site_midway (GumCpuContext * cpu_context,
    gpointer user_data);
#ifdef HAVE_LINUX
static void test_returns_under_signals (TestArmStalkerFixture * fixture,
    ReturnCodeFlavor flavor);
static void test_under_signal_storm (TestArmStalkerFixture * fixture,
    ReturnSiteFunc f, guint n, guint expected_result);
static gpointer return_signal_storm_main (gpointer data);
static void scribble_on_return_signal (int signum);
static void test_kuser_helpers_bypassing_slow_path (
    TestArmStalkerFixture * fixture, GumAddress func);
static void test_kuser_helpers_under_signals (TestArmStalkerFixture * fixture,
    GumAddress func);
static gboolean check_kuser_helpers (guint min_version);
#endif

static const guint8 return_loop_again_tag;
static const guint8 return_loop_func_tag;
static const guint8 return_loop_done_tag;
#ifdef HAVE_LINUX
static volatile gint return_signal_storm_hits;
#endif

TESTCODE (arm_mov_pc_lr_call_loop,
  0x10, 0x40, 0x2d, 0xe9, /* push {r4, lr}       */
  0x40, 0x40, 0xa0, 0xe3, /* mov r4, #64         */
  /* again:                                      */
  0x02, 0x00, 0x00, 0xeb, /* bl func             */
  0x01, 0x40, 0x54, 0xe2, /* subs r4, r4, #1     */
  0xfc, 0xff, 0xff, 0x1a, /* bne again           */
  0x10, 0x80, 0xbd, 0xe8, /* pop {r4, pc}        */
  /* func:                                       */
  0x0e, 0x00, 0xa0, 0xe1, /* mov r0, lr          */
  0x0e, 0xf0, 0xa0, 0xe1  /* mov pc, lr          */
);

TESTCODE (thumb_mov_pc_lr_call_loop,
  0x10, 0xb5,             /* push {r4, lr}       */
  0x40, 0x24,             /* movs r4, #64        */
  /* again:                                      */
  0x00, 0xf0, 0x03, 0xf8, /* bl func             */
  0x01, 0x3c,             /* subs r4, #1         */
  0xfb, 0xd1,             /* bne again           */
  0x10, 0xbd,             /* pop {r4, pc}        */
  /* func:                                       */
  0x70, 0x46,             /* mov r0, lr          */
  0xf7, 0x46              /* mov pc, lr          */
);

TESTCASE (arm_return_should_bypass_slow_path)
{
  test_return_loop (fixture, arm_call_loop, sizeof (arm_call_loop), 0, 12);
}

TESTCASE (thumb_return_should_bypass_slow_path)
{
  test_return_loop (fixture, thumb_call_loop, sizeof (thumb_call_loop), 1,
      8 + 1);
}

TESTCASE (thumb1_return_should_bypass_slow_path)
{
  _gum_stalker_force_thumb1_code (fixture->stalker);

  test_return_loop (fixture, thumb_call_loop, sizeof (thumb_call_loop), 1,
      8 + 1);
}

TESTCASE (thumb_return_to_arm_should_bypass_slow_path)
{
  test_return_loop (fixture, arm_blx_to_thumb_loop,
      sizeof (arm_blx_to_thumb_loop), 0, 12);
}

TESTCASE (arm_return_to_thumb_should_bypass_slow_path)
{
  test_return_loop (fixture, thumb_blx_to_arm_loop,
      sizeof (thumb_blx_to_arm_loop), 1, 8 + 1);
}

TESTCASE (thumb1_arm_return_to_thumb_should_bypass_slow_path)
{
  _gum_stalker_force_thumb1_code (fixture->stalker);

  test_return_loop (fixture, thumb_blx_to_arm_loop,
      sizeof (thumb_blx_to_arm_loop), 1, 8 + 1);
}

TESTCASE (arm_mov_pc_lr_should_bypass_slow_path)
{
  test_return_loop (fixture, arm_mov_pc_lr_call_loop,
      sizeof (arm_mov_pc_lr_call_loop), 0, 12);
}

TESTCASE (thumb_mov_pc_lr_should_bypass_slow_path)
{
  test_return_loop (fixture, thumb_mov_pc_lr_call_loop,
      sizeof (thumb_mov_pc_lr_call_loop), 1, 8 + 1);
}

TESTCASE (thumb1_mov_pc_lr_should_bypass_slow_path)
{
  _gum_stalker_force_thumb1_code (fixture->stalker);

  test_return_loop (fixture, thumb_mov_pc_lr_call_loop,
      sizeof (thumb_mov_pc_lr_call_loop), 1, 8 + 1);
}

static void
test_return_loop (TestArmStalkerFixture * fixture,
                  gconstpointer code,
                  guint code_size,
                  GumAddress thumb_bit,
                  GumAddress expected_lr)
{
  GumAddress func;
  guint (* f) (void);
  GumTestStalkerObserver * observer;
  guint value;

  func = test_arm_stalker_fixture_dup_code (fixture, code, code_size);
  f = GUM_POINTER_TO_FUNCPTR (guint (*) (void), func + thumb_bit);

  observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);
  gum_stalker_set_observer (fixture->stalker,
      GUM_STALKER_OBSERVER (observer));
  value = f ();
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmphex (value, ==, func + expected_lr);
  g_assert_cmpuint (observer->n_rets, <=, 2);

  g_object_unref (observer);
}

TESTCASE (arm_pop_return_should_restore_popped_registers)
{
  test_pop_return (fixture, RETURN_CODE_ARM);
}

TESTCASE (thumb_pop_return_should_restore_popped_registers)
{
  if (!check_thumb2_support ())
    return;

  test_pop_return (fixture, RETURN_CODE_THUMB2);
}

TESTCASE (thumb1_pop_return_should_restore_popped_registers)
{
  _gum_stalker_force_thumb1_code (fixture->stalker);

  test_pop_return (fixture, RETURN_CODE_THUMB1);
}

static void
test_pop_return (TestArmStalkerFixture * fixture,
                 ReturnCodeFlavor flavor)
{
  guint (* f) (void);
  guint expected_result;
  GumTestStalkerObserver * observer;
  guint value;

  f = GUM_POINTER_TO_FUNCPTR (guint (*) (void), dup_pop_return_loop (fixture,
      flavor, RETURN_LOOP_ITERATIONS, &expected_result));

  observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);
  gum_stalker_set_observer (fixture->stalker,
      GUM_STALKER_OBSERVER (observer));
  value = f ();
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (value, ==, expected_result);
  g_assert_cmpuint (observer->n_rets, <=, 2);

  g_object_unref (observer);
}

static GumAddress
dup_pop_return_loop (TestArmStalkerFixture * fixture,
                     ReturnCodeFlavor flavor,
                     guint iterations,
                     guint * expected_result)
{
  gpointer code;
  gsize size;
  GumAddress func;

  code = g_malloc (gum_query_page_size ());

  if (flavor == RETURN_CODE_ARM)
  {
    GumArmWriter cw;

    gum_arm_writer_init (&cw, code);
    size = put_arm_pop_return_loop (&cw, iterations);
    gum_arm_writer_clear (&cw);
  }
  else
  {
    GumThumbWriter cw;

    gum_thumb_writer_init (&cw, code);
    size = (flavor == RETURN_CODE_THUMB2)
        ? put_thumb2_pop_return_loop (&cw, iterations)
        : put_thumb1_pop_return_loop (&cw, iterations);
    gum_thumb_writer_clear (&cw);
  }

  func = test_arm_stalker_fixture_dup_code (fixture, code, size);
  g_free (code);

  if (flavor == RETURN_CODE_THUMB1)
  {
    *expected_result = (4 + 5 + 6 + 7) * iterations;
    return func + 1;
  }

  *expected_result = (3 + 4 + 5 + 6 + 7 + 8 + 9 + 10 + 11) * iterations;

  return (flavor == RETURN_CODE_ARM) ? func : func + 1;
}

static gsize
put_arm_pop_return_loop (GumArmWriter * cw,
                         guint iterations)
{
  guint i;

  gum_arm_writer_put_instruction (cw, 0xe92d4ff0); /* push {r4-r11, lr} */
  gum_arm_writer_put_ldr_reg_u32 (cw, ARM_REG_R0, iterations);
  gum_arm_writer_put_instruction (cw, 0xe3a02000); /* mov r2, #0 */
  for (i = 3; i != 12; i++)
    gum_arm_writer_put_instruction (cw, 0xe3a00000 | (i << 12) | i);

  gum_arm_writer_put_label (cw, &return_loop_again_tag);
  gum_arm_writer_put_bl_label (cw, &return_loop_func_tag);
  for (i = 3; i != 12; i++)
    gum_arm_writer_put_instruction (cw, 0xe0822000 | i); /* add r2, r2, rI */
  gum_arm_writer_put_instruction (cw, 0xe2500001); /* subs r0, r0, #1 */
  gum_arm_writer_put_b_cond_label (cw, ARM_CC_NE, &return_loop_again_tag);
  gum_arm_writer_put_instruction (cw, 0xe1a00002); /* mov r0, r2 */
  gum_arm_writer_put_instruction (cw, 0xe8bd8ff0); /* pop {r4-r11, pc} */

  gum_arm_writer_put_label (cw, &return_loop_func_tag);
  gum_arm_writer_put_instruction (cw, 0xe92d4ff8); /* push {r3-r11, lr} */
  for (i = 3; i != 12; i++)
    gum_arm_writer_put_instruction (cw, 0xe3a00000 | (i << 12));
  gum_arm_writer_put_instruction (cw, 0xe8bd8ff8); /* pop {r3-r11, pc} */

  gum_arm_writer_flush (cw);

  return gum_arm_writer_offset (cw);
}

static gsize
put_thumb2_pop_return_loop (GumThumbWriter * cw,
                            guint iterations)
{
  guint i;

  gum_thumb_writer_put_instruction_wide (cw, 0xe92d, 0x4ff0);
  gum_thumb_writer_put_ldr_reg_u32 (cw, ARM_REG_R0, iterations);
  gum_thumb_writer_put_instruction (cw, 0x2200); /* movs r2, #0 */
  for (i = 3; i != 12; i++)
    gum_thumb_writer_put_instruction_wide (cw, 0xf04f, (i << 8) | i);

  gum_thumb_writer_put_label (cw, &return_loop_again_tag);
  gum_thumb_writer_put_bl_label (cw, &return_loop_func_tag);
  for (i = 3; i != 12; i++)
    gum_thumb_writer_put_instruction_wide (cw, 0xeb02, 0x0200 | i);
  gum_thumb_writer_put_instruction (cw, 0x3801); /* subs r0, #1 */
  gum_thumb_writer_put_bne_label (cw, &return_loop_again_tag);
  gum_thumb_writer_put_instruction (cw, 0x0010); /* movs r0, r2 */
  gum_thumb_writer_put_instruction_wide (cw, 0xe8bd, 0x8ff0);

  gum_thumb_writer_put_label (cw, &return_loop_func_tag);
  gum_thumb_writer_put_instruction_wide (cw, 0xe92d, 0x4ff8);
  for (i = 3; i != 12; i++)
    gum_thumb_writer_put_instruction_wide (cw, 0xf04f, i << 8);
  gum_thumb_writer_put_instruction_wide (cw, 0xe8bd, 0x8ff8);

  gum_thumb_writer_flush (cw);

  return gum_thumb_writer_offset (cw);
}

static gsize
put_thumb1_pop_return_loop (GumThumbWriter * cw,
                            guint iterations)
{
  guint i;

  gum_thumb_writer_put_instruction (cw, 0xb5f0); /* push {r4-r7, lr} */
  gum_thumb_writer_put_ldr_reg_u32 (cw, ARM_REG_R0, iterations);
  gum_thumb_writer_put_instruction (cw, 0x2200); /* movs r2, #0 */
  for (i = 4; i != 8; i++)
    gum_thumb_writer_put_instruction (cw, 0x2000 | (i << 8) | i);

  gum_thumb_writer_put_label (cw, &return_loop_again_tag);
  gum_thumb_writer_put_bl_label (cw, &return_loop_func_tag);
  for (i = 4; i != 8; i++)
    gum_thumb_writer_put_instruction (cw, 0x1812 | (i << 6));
  gum_thumb_writer_put_instruction (cw, 0x3801); /* subs r0, #1 */
  gum_thumb_writer_put_bne_label (cw, &return_loop_again_tag);
  gum_thumb_writer_put_instruction (cw, 0x0010); /* movs r0, r2 */
  gum_thumb_writer_put_instruction (cw, 0xbdf0); /* pop {r4-r7, pc} */

  gum_thumb_writer_put_label (cw, &return_loop_func_tag);
  gum_thumb_writer_put_instruction (cw, 0xb5f0); /* push {r4-r7, lr} */
  for (i = 4; i != 8; i++)
    gum_thumb_writer_put_instruction (cw, 0x2000 | (i << 8));
  gum_thumb_writer_put_instruction (cw, 0xbdf0); /* pop {r4-r7, pc} */

  gum_thumb_writer_flush (cw);

  return gum_thumb_writer_offset (cw);
}

TESTCASE (arm_returns_to_many_sites_should_bypass_slow_path)
{
  test_many_return_sites (fixture, RETURN_CODE_ARM);
}

TESTCASE (thumb_returns_to_many_sites_should_bypass_slow_path)
{
  test_many_return_sites (fixture, RETURN_CODE_THUMB2);
}

TESTCASE (thumb1_returns_to_many_sites_should_bypass_slow_path)
{
  _gum_stalker_force_thumb1_code (fixture->stalker);

  test_many_return_sites (fixture, RETURN_CODE_THUMB1);
}

static void
test_many_return_sites (TestArmStalkerFixture * fixture,
                        ReturnCodeFlavor flavor)
{
  gpointer code;
  gsize size;
  GumAddress func;
  guint (* f) (void);
  GumTestStalkerObserver * observer;
  guint value;

  code = g_malloc (gum_query_page_size ());
  if (flavor == RETURN_CODE_ARM)
  {
    GumArmWriter cw;

    gum_arm_writer_init (&cw, code);
    size = put_arm_many_return_sites_loop (&cw);
    gum_arm_writer_clear (&cw);
  }
  else
  {
    GumThumbWriter cw;

    gum_thumb_writer_init (&cw, code);
    size = put_thumb_many_return_sites_loop (&cw);
    gum_thumb_writer_clear (&cw);
  }
  func = test_arm_stalker_fixture_dup_code (fixture, code, size);
  g_free (code);

  f = GUM_POINTER_TO_FUNCPTR (guint (*) (void),
      (flavor == RETURN_CODE_ARM) ? func : func + 1);

  observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);
  gum_stalker_set_observer (fixture->stalker,
      GUM_STALKER_OBSERVER (observer));
  value = f ();
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (value, ==, MANY_RETURN_SITES * MANY_RETURN_SITE_ROUNDS);
  g_assert_cmpuint (observer->n_rets, <=, MANY_RETURN_SITES + 2);

  g_object_unref (observer);
}

static gsize
put_arm_many_return_sites_loop (GumArmWriter * cw)
{
  guint i;

  gum_arm_writer_put_instruction (cw, 0xe92d4010); /* push {r4, lr} */
  gum_arm_writer_put_instruction (cw,
      0xe3a04000 | MANY_RETURN_SITE_ROUNDS); /* mov r4, #rounds */
  gum_arm_writer_put_instruction (cw, 0xe3a00000); /* mov r0, #0 */

  gum_arm_writer_put_label (cw, &return_loop_again_tag);
  for (i = 0; i != MANY_RETURN_SITES; i++)
    gum_arm_writer_put_bl_label (cw, &return_loop_func_tag);
  gum_arm_writer_put_instruction (cw, 0xe2544001); /* subs r4, r4, #1 */
  gum_arm_writer_put_b_cond_label (cw, ARM_CC_NE, &return_loop_again_tag);
  gum_arm_writer_put_instruction (cw, 0xe8bd8010); /* pop {r4, pc} */

  gum_arm_writer_put_label (cw, &return_loop_func_tag);
  gum_arm_writer_put_instruction (cw, 0xe2800001); /* add r0, r0, #1 */
  gum_arm_writer_put_bx_reg (cw, ARM_REG_LR);

  gum_arm_writer_flush (cw);

  return gum_arm_writer_offset (cw);
}

static gsize
put_thumb_many_return_sites_loop (GumThumbWriter * cw)
{
  guint i;

  gum_thumb_writer_put_instruction (cw, 0xb510); /* push {r4, lr} */
  gum_thumb_writer_put_instruction (cw,
      0x2400 | MANY_RETURN_SITE_ROUNDS); /* movs r4, #rounds */
  gum_thumb_writer_put_instruction (cw, 0x2000); /* movs r0, #0 */

  gum_thumb_writer_put_label (cw, &return_loop_again_tag);
  for (i = 0; i != MANY_RETURN_SITES; i++)
    gum_thumb_writer_put_bl_label (cw, &return_loop_func_tag);
  gum_thumb_writer_put_instruction (cw, 0x3c01); /* subs r4, #1 */
  gum_thumb_writer_put_beq_label (cw, &return_loop_done_tag);
  gum_thumb_writer_put_b_label (cw, &return_loop_again_tag);
  gum_thumb_writer_put_label (cw, &return_loop_done_tag);
  gum_thumb_writer_put_instruction (cw, 0xbd10); /* pop {r4, pc} */

  gum_thumb_writer_put_label (cw, &return_loop_func_tag);
  gum_thumb_writer_put_instruction (cw, 0x3001); /* adds r0, #1 */
  gum_thumb_writer_put_bx_reg (cw, ARM_REG_LR);

  gum_thumb_writer_flush (cw);

  return gum_thumb_writer_offset (cw);
}

TESTCODE (arm_recursion,
  0x10, 0x40, 0x2d, 0xe9, /* push {r4, lr}       */
  0x00, 0x40, 0xb0, 0xe1, /* movs r4, r0         */
  0x02, 0x00, 0x00, 0x0a, /* beq done            */
  0x01, 0x00, 0x40, 0xe2, /* sub r0, r0, #1      */
  0xfa, 0xff, 0xff, 0xeb, /* bl recurse          */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, #1      */
  /* done:                                       */
  0x10, 0x80, 0xbd, 0xe8  /* pop {r4, pc}        */
);

TESTCODE (thumb_recursion,
  0x10, 0xb5,             /* push {r4, lr}       */
  0x04, 0x1e,             /* subs r4, r0, #0     */
  0x03, 0xd0,             /* beq done            */
  0x01, 0x38,             /* subs r0, #1         */
  0xff, 0xf7, 0xfa, 0xff, /* bl recurse          */
  0x01, 0x30,             /* adds r0, #1         */
  /* done:                                       */
  0x10, 0xbd              /* pop {r4, pc}        */
);

TESTCASE (arm_deep_recursion_should_return_correctly)
{
  test_deep_recursion (fixture, arm_recursion, sizeof (arm_recursion), 0);
}

TESTCASE (thumb_deep_recursion_should_return_correctly)
{
  test_deep_recursion (fixture, thumb_recursion, sizeof (thumb_recursion), 1);
}

TESTCASE (thumb1_deep_recursion_should_return_correctly)
{
  _gum_stalker_force_thumb1_code (fixture->stalker);

  test_deep_recursion (fixture, thumb_recursion, sizeof (thumb_recursion), 1);
}

static void
test_deep_recursion (TestArmStalkerFixture * fixture,
                     gconstpointer code,
                     guint code_size,
                     GumAddress thumb_bit)
{
  GumAddress func;
  guint (* recurse) (guint depth);
  guint first, second;

  func = test_arm_stalker_fixture_dup_code (fixture, code, code_size);
  recurse = GUM_POINTER_TO_FUNCPTR (guint (*) (guint), func + thumb_bit);

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);
  first = recurse (RETURN_RECURSION_DEPTH);
  second = recurse (RETURN_RECURSION_DEPTH);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (first, ==, RETURN_RECURSION_DEPTH);
  g_assert_cmpuint (second, ==, RETURN_RECURSION_DEPTH);
}

TESTCODE (arm_return_site_loop,
  0x10, 0x40, 0x2d, 0xe9, /* push {r4, lr}       */
  0x40, 0x40, 0xa0, 0xe3, /* mov r4, #64         */
  0x00, 0x00, 0xa0, 0xe3, /* mov r0, #0          */
  /* again:                                      */
  0x02, 0x00, 0x00, 0xeb, /* bl func             */
  /* return_site:                                */
  0x01, 0x40, 0x54, 0xe2, /* subs r4, r4, #1     */
  0xfc, 0xff, 0xff, 0x1a, /* bne again           */
  0x10, 0x80, 0xbd, 0xe8, /* pop {r4, pc}        */
  /* func:                                       */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, #1      */
  0x1e, 0xff, 0x2f, 0xe1  /* bx lr               */
);

TESTCODE (thumb_return_site_loop,
  0x10, 0xb5,             /* push {r4, lr}       */
  0x40, 0x24,             /* movs r4, #64        */
  0x00, 0x20,             /* movs r0, #0         */
  /* again:                                      */
  0x00, 0xf0, 0x03, 0xf8, /* bl func             */
  /* return_site:                                */
  0x01, 0x3c,             /* subs r4, #1         */
  0xfb, 0xd1,             /* bne again           */
  0x10, 0xbd,             /* pop {r4, pc}        */
  /* func:                                       */
  0x01, 0x30,             /* adds r0, #1         */
  0x70, 0x47              /* bx lr               */
);

TESTCASE (arm_return_site_invalidated_before_return_should_be_recompiled)
{
  test_return_site_invalidation (fixture, arm_return_site_loop,
      sizeof (arm_return_site_loop), 0, 28, 16);
}

TESTCASE (thumb_return_site_invalidated_before_return_should_be_recompiled)
{
  test_return_site_invalidation (fixture, thumb_return_site_loop,
      sizeof (thumb_return_site_loop), 1, 16, 10);
}

TESTCASE (thumb1_return_site_invalidated_before_return_should_be_recompiled)
{
  _gum_stalker_force_thumb1_code (fixture->stalker);

  test_return_site_invalidation (fixture, thumb_return_site_loop,
      sizeof (thumb_return_site_loop), 1, 16, 10);
}

static void
test_return_site_invalidation (TestArmStalkerFixture * fixture,
                               gconstpointer code,
                               guint code_size,
                               GumAddress thumb_bit,
                               gsize func_offset,
                               gsize return_site_offset)
{
  GumAddress func;
  guint (* f) (void);
  ReturnSiteInvalidation ctx;
  GumTestStalkerObserver * observer;
  guint value;

  func = test_arm_stalker_fixture_dup_code (fixture, code, code_size);
  f = GUM_POINTER_TO_FUNCPTR (guint (*) (void), func + thumb_bit);

  ctx.stalker = fixture->stalker;
  ctx.func = func + func_offset;
  ctx.return_site = func + return_site_offset;
  ctx.thumb_bit = thumb_bit;
  ctx.n_calls = 0;
  ctx.n_return_site_compilations = 0;

  g_clear_object (&fixture->transformer);
  fixture->transformer = gum_stalker_transformer_make_from_callback (
      add_at_invalidated_return_site, &ctx, NULL);

  observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);
  gum_stalker_set_observer (fixture->stalker,
      GUM_STALKER_OBSERVER (observer));
  value = f ();
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (ctx.n_return_site_compilations, >=, 2);
  g_assert_cmpuint (value, ==, RETURN_LOOP_ITERATIONS +
      ((RETURN_LOOP_ITERATIONS / 2) + 1) * 0xff);
  g_assert_cmpuint (observer->n_rets, <=, 2);

  g_object_unref (observer);
}

static void
add_at_invalidated_return_site (GumStalkerIterator * iterator,
                                GumStalkerOutput * output,
                                gpointer user_data)
{
  ReturnSiteInvalidation * ctx = user_data;
  const cs_insn * insn;
  guint i;

  for (i = 0; gum_stalker_iterator_next (iterator, &insn); i++)
  {
    if (i == 0 && insn->address == ctx->func)
    {
      gum_stalker_iterator_put_callout (iterator,
          invalidate_return_site_midway, ctx, NULL);
    }

    if (i == 0 && insn->address == ctx->return_site &&
        ++ctx->n_return_site_compilations != 1)
    {
      if (output->encoding == GUM_INSTRUCTION_SPECIAL)
      {
        gum_thumb_writer_put_instruction (output->writer.thumb,
            0x30ff); /* adds r0, #0xff */
      }
      else
      {
        gum_arm_writer_put_instruction (output->writer.arm,
            0xe28000ff); /* add r0, r0, #0xff */
      }
    }

    gum_stalker_iterator_keep (iterator);
  }
}

static void
invalidate_return_site_midway (GumCpuContext * cpu_context,
                               gpointer user_data)
{
  ReturnSiteInvalidation * ctx = user_data;

  if (++ctx->n_calls == RETURN_LOOP_ITERATIONS / 2)
  {
    gum_stalker_invalidate (ctx->stalker,
        GSIZE_TO_POINTER (ctx->return_site + ctx->thumb_bit));
  }
}

TESTCASE (thumb1_large_block_should_return_through_lookup)
{
  guint16 * code;
  GumThumbWriter cw;
  guint i;
  GumAddress func;
  guint (* f) (void);
  guint first, second;

  code = g_malloc ((LARGE_THUMB1_BLOCK_INSNS + 16) * sizeof (guint16));
  gum_thumb_writer_init (&cw, code);
  gum_thumb_writer_put_instruction (&cw, 0xb510); /* push {r4, lr} */
  gum_thumb_writer_put_instruction (&cw, 0x2000); /* movs r0, #0 */
  for (i = 0; i != LARGE_THUMB1_BLOCK_INSNS; i++)
    gum_thumb_writer_put_instruction (&cw, 0x3001); /* adds r0, #1 */
  gum_thumb_writer_put_instruction (&cw, 0xbd10); /* pop {r4, pc} */
  gum_thumb_writer_flush (&cw);

  func = test_arm_stalker_fixture_dup_code (fixture, (guint32 *) code,
      gum_thumb_writer_offset (&cw));
  f = GUM_POINTER_TO_FUNCPTR (guint (*) (void), func + 1);

  gum_thumb_writer_clear (&cw);
  g_free (code);

  _gum_stalker_force_thumb1_code (fixture->stalker);
  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);
  first = f ();
  second = f ();
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (first, ==, LARGE_THUMB1_BLOCK_INSNS);
  g_assert_cmpuint (second, ==, LARGE_THUMB1_BLOCK_INSNS);
}

#ifdef HAVE_LINUX

TESTCASE (arm_returns_should_survive_signals)
{
  test_returns_under_signals (fixture, RETURN_CODE_ARM);
}

TESTCASE (thumb_returns_should_survive_signals)
{
  if (!check_thumb2_support ())
    return;

  test_returns_under_signals (fixture, RETURN_CODE_THUMB2);
}

TESTCASE (thumb1_returns_should_survive_signals)
{
  _gum_stalker_force_thumb1_code (fixture->stalker);

  test_returns_under_signals (fixture, RETURN_CODE_THUMB1);
}

static void
test_returns_under_signals (TestArmStalkerFixture * fixture,
                            ReturnCodeFlavor flavor)
{
  GumAddress func;
  guint expected_result;

  func = dup_pop_return_loop (fixture, flavor, RETURN_STORM_ITERATIONS,
      &expected_result);

  test_under_signal_storm (fixture,
      GUM_POINTER_TO_FUNCPTR (ReturnSiteFunc, func), 0, expected_result);
}

static void
test_under_signal_storm (TestArmStalkerFixture * fixture,
                         ReturnSiteFunc f,
                         guint n,
                         guint expected_result)
{
  ReturnSignalStorm storm;
  struct sigaction action, old_action;
  GThread * thread;
  guint value;

  memset (&action, 0, sizeof (action));
  action.sa_handler = scribble_on_return_signal;
  action.sa_flags = SA_RESTART;
  sigemptyset (&action.sa_mask);
  sigaction (SIGUSR2, &action, &old_action);

  storm.target = pthread_self ();
  storm.running = FALSE;
  storm.stop = FALSE;
  return_signal_storm_hits = 0;
  thread = g_thread_new ("return-signal-storm", return_signal_storm_main,
      &storm);

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);
  g_atomic_int_set (&storm.running, TRUE);
  do
    value = f (n);
  while (value == expected_result &&
      g_atomic_int_get (&return_signal_storm_hits) < RETURN_STORM_MIN_HITS);
  g_atomic_int_set (&storm.stop, TRUE);
  gum_stalker_unfollow_me (fixture->stalker);

  g_thread_join (thread);
  sigaction (SIGUSR2, &old_action, NULL);

  g_assert_cmpint (g_atomic_int_get (&return_signal_storm_hits), >=,
      RETURN_STORM_MIN_HITS);
  g_assert_cmpuint (value, ==, expected_result);
}

static gpointer
return_signal_storm_main (gpointer data)
{
  ReturnSignalStorm * storm = data;

  while (!g_atomic_int_get (&storm->running))
    g_thread_yield ();

  while (!g_atomic_int_get (&storm->stop))
  {
    gint hits = g_atomic_int_get (&return_signal_storm_hits);

    pthread_kill (storm->target, SIGUSR2);

    while (g_atomic_int_get (&return_signal_storm_hits) == hits &&
        !g_atomic_int_get (&storm->stop))
    {
    }
  }

  return NULL;
}

static void
scribble_on_return_signal (int signum)
{
  volatile guint8 scratch[2048];
  guint i;

  for (i = 0; i != sizeof (scratch); i++)
    scratch[i] = 0xa5;

  g_atomic_int_inc (&return_signal_storm_hits);
}

TESTCODE (arm_kuser_helper_loop,
  0x30, 0x40, 0x2d, 0xe9, /* push {r4, r5, lr}            */
  0x08, 0xd0, 0x4d, 0xe2, /* sub sp, sp, #8               */
  0x00, 0x50, 0xa0, 0xe3, /* mov r5, #0                   */
  0x00, 0x40, 0xb0, 0xe1, /* movs r4, r0                  */
  0x18, 0x00, 0x00, 0x0a, /* beq done                     */
  /* again:                                               */
  0x1a, 0x00, 0x00, 0xeb, /* bl get_tls                   */
  0x0e, 0x10, 0x4f, 0xe0, /* sub r1, pc, lr               */
  0x01, 0x50, 0x85, 0xe0, /* add r5, r5, r1               */
  0x00, 0x50, 0x85, 0xe0, /* add r5, r5, r0               */
  0x60, 0x30, 0x9f, 0xe5, /* ldr r3, kuser_memory_barrier */
  0x33, 0xff, 0x2f, 0xe1, /* blx r3                       */
  0x0e, 0x10, 0x4f, 0xe0, /* sub r1, pc, lr               */
  0x01, 0x50, 0x85, 0xe0, /* add r5, r5, r1               */
  0x0f, 0x0a, 0xe0, 0xe3, /* mvn r0, #0xf000              */
  0x0f, 0xe0, 0xa0, 0xe1, /* mov lr, pc                   */
  0x1f, 0xf0, 0x40, 0xe2, /* sub pc, r0, #0x1f            */
  0x0e, 0x10, 0x4f, 0xe0, /* sub r1, pc, lr               */
  0x01, 0x50, 0x85, 0xe0, /* add r5, r5, r1               */
  0x00, 0x50, 0x85, 0xe0, /* add r5, r5, r0               */
  0x00, 0x50, 0x8d, 0xe5, /* str r5, [sp]                 */
  0x05, 0x00, 0xa0, 0xe1, /* mov r0, r5                   */
  0x01, 0x10, 0x85, 0xe2, /* add r1, r5, #1               */
  0x0d, 0x20, 0xa0, 0xe1, /* mov r2, sp                   */
  0x2c, 0x30, 0x9f, 0xe5, /* ldr r3, kuser_cmpxchg        */
  0x33, 0xff, 0x2f, 0xe1, /* blx r3                       */
  0x00, 0x50, 0xa5, 0xe0, /* adc r5, r5, r0               */
  0x00, 0x10, 0x9d, 0xe5, /* ldr r1, [sp]                 */
  0x01, 0x50, 0x85, 0xe0, /* add r5, r5, r1               */
  0x01, 0x40, 0x54, 0xe2, /* subs r4, r4, #1              */
  0xe6, 0xff, 0xff, 0x1a, /* bne again                    */
  /* done:                                                */
  0x05, 0x00, 0xa0, 0xe1, /* mov r0, r5                   */
  0x08, 0xd0, 0x8d, 0xe2, /* add sp, sp, #8               */
  0x30, 0x80, 0xbd, 0xe8, /* pop {r4, r5, pc}             */

  /* get_tls:                                             */
  0x08, 0x30, 0x9f, 0xe5, /* ldr r3, kuser_get_tls        */
  0x13, 0xff, 0x2f, 0xe1, /* bx r3                        */

  /* kuser_memory_barrier:                                */
  LITERAL_WORD (0xffff0fa0),
  /* kuser_cmpxchg:                                       */
  LITERAL_WORD (0xffff0fc0),
  /* kuser_get_tls:                                       */
  LITERAL_WORD (0xffff0fe0),
);

TESTCODE (thumb_kuser_helper_loop,
  0x70, 0xb5,             /* push {r4, r5, r6, lr}        */
  0x82, 0xb0,             /* sub sp, #8                   */
  0x00, 0x25,             /* movs r5, #0                  */
  0x04, 0x00,             /* movs r4, r0                  */
  0x17, 0xd0,             /* beq done                     */
  /* again:                                               */
  0x00, 0xf0, 0x19, 0xf8, /* bl get_tls                   */
  0x79, 0x46,             /* mov r1, pc                   */
  0x72, 0x46,             /* mov r2, lr                   */
  0x89, 0x1a,             /* subs r1, r1, r2              */
  0x6d, 0x18,             /* adds r5, r5, r1              */
  0x2d, 0x18,             /* adds r5, r5, r0              */
  0x0a, 0x4b,             /* ldr r3, kuser_memory_barrier */
  0x98, 0x47,             /* blx r3                       */
  0x79, 0x46,             /* mov r1, pc                   */
  0x72, 0x46,             /* mov r2, lr                   */
  0x89, 0x1a,             /* subs r1, r1, r2              */
  0x6d, 0x18,             /* adds r5, r5, r1              */
  0x00, 0x95,             /* str r5, [sp]                 */
  0x28, 0x00,             /* movs r0, r5                  */
  0x69, 0x1c,             /* adds r1, r5, #1              */
  0x6a, 0x46,             /* mov r2, sp                   */
  0x06, 0x4b,             /* ldr r3, kuser_cmpxchg        */
  0x98, 0x47,             /* blx r3                       */
  0x45, 0x41,             /* adcs r5, r0                  */
  0x00, 0x99,             /* ldr r1, [sp]                 */
  0x6d, 0x18,             /* adds r5, r5, r1              */
  0x01, 0x3c,             /* subs r4, #1                  */
  0xe7, 0xd1,             /* bne again                    */
  /* done:                                                */
  0x28, 0x00,             /* movs r0, r5                  */
  0x02, 0xb0,             /* add sp, #8                   */
  0x70, 0xbd,             /* pop {r4, r5, r6, pc}         */

  /* get_tls:                                             */
  0x02, 0x4b,             /* ldr r3, kuser_get_tls        */
  0x18, 0x47,             /* bx r3                        */

  /* kuser_memory_barrier:                                */
  LITERAL_WORD (0xffff0fa0),
  /* kuser_cmpxchg:                                       */
  LITERAL_WORD (0xffff0fc0),
  /* kuser_get_tls:                                       */
  LITERAL_WORD (0xffff0fe0),
);

TESTCASE (arm_kuser_helpers_should_bypass_slow_path)
{
  test_kuser_helpers_bypassing_slow_path (fixture,
      DUP_TESTCODE (arm_kuser_helper_loop));
}

TESTCASE (thumb_kuser_helpers_should_bypass_slow_path)
{
  test_kuser_helpers_bypassing_slow_path (fixture,
      DUP_TESTCODE (thumb_kuser_helper_loop) + 1);
}

TESTCASE (thumb1_kuser_helpers_should_bypass_slow_path)
{
  _gum_stalker_force_thumb1_code (fixture->stalker);

  test_kuser_helpers_bypassing_slow_path (fixture,
      DUP_TESTCODE (thumb_kuser_helper_loop) + 1);
}

static void
test_kuser_helpers_bypassing_slow_path (TestArmStalkerFixture * fixture,
                                        GumAddress func)
{
  ReturnSiteFunc f;
  guint expected_result, result;
  GumTestStalkerObserver * observer;
  guint64 n_slow_paths;

  if (!check_kuser_helpers (KUSER_LOOP_MIN_VERSION))
    return;

  f = GUM_POINTER_TO_FUNCPTR (ReturnSiteFunc, func);
  expected_result = f (KUSER_LOOP_ITERATIONS);

  observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);
  gum_stalker_set_observer (fixture->stalker,
      GUM_STALKER_OBSERVER (observer));
  f (KUSER_LOOP_ITERATIONS);
  n_slow_paths = count_slow_paths (f, KUSER_LOOP_ITERATIONS, &observer->total,
      &result);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (result, ==, expected_result);
  g_assert_cmpuint (n_slow_paths, ==, 0);

  g_object_unref (observer);
}

TESTCASE (arm_kuser_helpers_should_survive_signals)
{
  test_kuser_helpers_under_signals (fixture,
      DUP_TESTCODE (arm_kuser_helper_loop));
}

TESTCASE (thumb_kuser_helpers_should_survive_signals)
{
  test_kuser_helpers_under_signals (fixture,
      DUP_TESTCODE (thumb_kuser_helper_loop) + 1);
}

TESTCASE (thumb1_kuser_helpers_should_survive_signals)
{
  _gum_stalker_force_thumb1_code (fixture->stalker);

  test_kuser_helpers_under_signals (fixture,
      DUP_TESTCODE (thumb_kuser_helper_loop) + 1);
}

static void
test_kuser_helpers_under_signals (TestArmStalkerFixture * fixture,
                                  GumAddress func)
{
  ReturnSiteFunc f;

  if (!check_kuser_helpers (KUSER_LOOP_MIN_VERSION))
    return;

  f = GUM_POINTER_TO_FUNCPTR (ReturnSiteFunc, func);

  test_under_signal_storm (fixture, f, KUSER_STORM_ITERATIONS,
      f (KUSER_STORM_ITERATIONS));
}

static gboolean
check_kuser_helpers (guint min_version)
{
  const GumAddress kuser_helper_version = 0xffff0ffc;

  if (!gum_memory_is_readable (GSIZE_TO_POINTER (kuser_helper_version),
        sizeof (guint32)) ||
      *((guint32 *) GSIZE_TO_POINTER (kuser_helper_version)) < min_version)
  {
    g_test_skip ("Kernel does not provide the kuser helpers needed");
    return FALSE;
  }

  return TRUE;
}

#endif

#define INDIRECT_LOOP_ITERATIONS 64

typedef struct _IndirectLoop IndirectLoop;
typedef struct _ExcludedCallCount ExcludedCallCount;

struct _IndirectLoop
{
  gconstpointer code;
  guint code_size;
  GumAddress thumb_bit;
  const guint * slots;
  guint n_slots;
  guint expected_result;
  guint64 max_jmp_regs;
  guint64 max_call_regs;
};

struct _ExcludedCallCount
{
  GumAddress func;
  guint n_executions;
};

static void test_indirect_loop (TestArmStalkerFixture * fixture,
    const IndirectLoop * loop);
static GumAddress dup_indirect_loop (TestArmStalkerFixture * fixture,
    const IndirectLoop * loop);
static void test_indirect_call_to_excluded (TestArmStalkerFixture * fixture,
    gconstpointer code, guint code_size, GumAddress thumb_bit,
    gsize func_offset);
static void count_excluded_call_target (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void count_excluded_call_execution (GumCpuContext * cpu_context,
    gpointer user_data);

static const guint arm_ldr_pc_offset_slots[] = { 40 };
static const guint arm_ldr_pc_switch_slots[] = { 24, 28, 32, 36 };
static const guint thumb_ldr_pc_shift_slots[] = { 44, 48, 52, 56 };
static const guint thumb_ldr_pc_offset_slots[] = { 20, 36 };
static const guint arm_ldr_pc_writeback_slots[] = { 64, 68 };
static const guint thumb_ldr_pc_writeback_slots[] = { 48, 52 };

TESTCODE (arm_bx_reg_loop,
  0x50, 0x40, 0x2d, 0xe9, /* push {r4, r6, lr} */
  0x40, 0x40, 0xa0, 0xe3, /* mov r4, #64       */
  0x00, 0x00, 0xa0, 0xe3, /* mov r0, #0        */
                          /* again:            */
  0x00, 0x30, 0x8f, 0xe2, /* adr r3, target    */
  0x13, 0xff, 0x2f, 0xe1, /* bx r3             */
                          /* target:           */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, #1    */
  0x00, 0x60, 0x8f, 0xe2, /* adr r6, back      */
  0x16, 0xff, 0x2f, 0xe1, /* bx r6             */
                          /* back:             */
  0x01, 0x40, 0x54, 0xe2, /* subs r4, r4, #1   */
  0xf8, 0xff, 0xff, 0x1a, /* bne again         */
  0x50, 0x80, 0xbd, 0xe8  /* pop {r4, r6, pc}  */
);

TESTCODE (arm_ldr_pc_offset_loop,
  0x50, 0x40, 0x2d, 0xe9, /* push {r4, r6, lr} */
  0x40, 0x40, 0xa0, 0xe3, /* mov r4, #64       */
  0x00, 0x00, 0xa0, 0xe3, /* mov r0, #0        */
                          /* again:            */
  0x10, 0x60, 0x8f, 0xe2, /* adr r6, table     */
  0x04, 0xf0, 0x96, 0xe5, /* ldr pc, [r6, #4]  */
                          /* target:           */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, #1    */
  0x01, 0x40, 0x54, 0xe2, /* subs r4, r4, #1   */
  0xfa, 0xff, 0xff, 0x1a, /* bne again         */
  0x50, 0x80, 0xbd, 0xe8, /* pop {r4, r6, pc}  */
                          /* table:            */
  0x00, 0x00, 0x00, 0x00, /* .word 0           */
  LITERAL_WORD (0x14)     /* .word target      */
);

TESTCODE (arm_ldr_pc_switch_loop,
  0x10, 0x42, 0x2d, 0xe9, /* push {r4, r9, lr}        */
  0x40, 0x40, 0xa0, 0xe3, /* mov r4, #64              */
  0x00, 0x00, 0xa0, 0xe3, /* mov r0, #0               */
                          /* again:                   */
  0x03, 0x90, 0x04, 0xe2, /* and r9, r4, #3           */
  0x09, 0xf1, 0x9f, 0xe7, /* ldr pc, [pc, r9, lsl #2] */
  0x00, 0x00, 0xa0, 0xe1, /* mov r0, r0               */
                          /* table:                   */
  LITERAL_WORD (0x28),    /* .word case0              */
  LITERAL_WORD (0x30),    /* .word case1              */
  LITERAL_WORD (0x38),    /* .word case2              */
  LITERAL_WORD (0x40),    /* .word case3              */
                          /* case0:                   */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, #1           */
  0x04, 0x00, 0x00, 0xea, /* b next                   */
                          /* case1:                   */
  0x02, 0x00, 0x80, 0xe2, /* add r0, r0, #2           */
  0x02, 0x00, 0x00, 0xea, /* b next                   */
                          /* case2:                   */
  0x03, 0x00, 0x80, 0xe2, /* add r0, r0, #3           */
  0x00, 0x00, 0x00, 0xea, /* b next                   */
                          /* case3:                   */
  0x04, 0x00, 0x80, 0xe2, /* add r0, r0, #4           */
                          /* next:                    */
  0x01, 0x40, 0x54, 0xe2, /* subs r4, r4, #1          */
  0xef, 0xff, 0xff, 0x1a, /* bne again                */
  0x10, 0x82, 0xbd, 0xe8  /* pop {r4, r9, pc}         */
);

TESTCODE (arm_add_pc_switch_loop,
  0x10, 0x40, 0x2d, 0xe9, /* push {r4, lr}          */
  0x40, 0x40, 0xa0, 0xe3, /* mov r4, #64            */
  0x00, 0x00, 0xa0, 0xe3, /* mov r0, #0             */
                          /* again:                 */
  0x03, 0x30, 0x04, 0xe2, /* and r3, r4, #3         */
  0x03, 0xf1, 0x8f, 0xe0, /* add pc, pc, r3, lsl #2 */
  0x00, 0x00, 0xa0, 0xe1, /* mov r0, r0             */
  0x02, 0x00, 0x00, 0xea, /* b case0                */
  0x03, 0x00, 0x00, 0xea, /* b case1                */
  0x04, 0x00, 0x00, 0xea, /* b case2                */
  0x05, 0x00, 0x00, 0xea, /* b case3                */
                          /* case0:                 */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, #1         */
  0x04, 0x00, 0x00, 0xea, /* b next                 */
                          /* case1:                 */
  0x02, 0x00, 0x80, 0xe2, /* add r0, r0, #2         */
  0x02, 0x00, 0x00, 0xea, /* b next                 */
                          /* case2:                 */
  0x03, 0x00, 0x80, 0xe2, /* add r0, r0, #3         */
  0x00, 0x00, 0x00, 0xea, /* b next                 */
                          /* case3:                 */
  0x04, 0x00, 0x80, 0xe2, /* add r0, r0, #4         */
                          /* next:                  */
  0x01, 0x40, 0x54, 0xe2, /* subs r4, r4, #1        */
  0xef, 0xff, 0xff, 0x1a, /* bne again              */
  0x10, 0x80, 0xbd, 0xe8  /* pop {r4, pc}           */
);

TESTCODE (arm_many_jump_targets_loop,
  0x50, 0x40, 0x2d, 0xe9, /* push {r4, r6, lr}      */
  0x80, 0x40, 0xa0, 0xe3, /* mov r4, #128           */
  0x00, 0x00, 0xa0, 0xe3, /* mov r0, #0             */
                          /* again:                 */
  0x0f, 0x30, 0x04, 0xe2, /* and r3, r4, #15        */
  0x04, 0x60, 0x8f, 0xe2, /* adr r6, stubs          */
  0x83, 0x31, 0x86, 0xe0, /* add r3, r6, r3, lsl #3 */
  0x13, 0xff, 0x2f, 0xe1, /* bx r3                  */
                          /* stubs:                 */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, #1         */
  0x1d, 0x00, 0x00, 0xea, /* b next                 */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, #1         */
  0x1b, 0x00, 0x00, 0xea, /* b next                 */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, #1         */
  0x19, 0x00, 0x00, 0xea, /* b next                 */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, #1         */
  0x17, 0x00, 0x00, 0xea, /* b next                 */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, #1         */
  0x15, 0x00, 0x00, 0xea, /* b next                 */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, #1         */
  0x13, 0x00, 0x00, 0xea, /* b next                 */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, #1         */
  0x11, 0x00, 0x00, 0xea, /* b next                 */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, #1         */
  0x0f, 0x00, 0x00, 0xea, /* b next                 */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, #1         */
  0x0d, 0x00, 0x00, 0xea, /* b next                 */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, #1         */
  0x0b, 0x00, 0x00, 0xea, /* b next                 */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, #1         */
  0x09, 0x00, 0x00, 0xea, /* b next                 */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, #1         */
  0x07, 0x00, 0x00, 0xea, /* b next                 */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, #1         */
  0x05, 0x00, 0x00, 0xea, /* b next                 */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, #1         */
  0x03, 0x00, 0x00, 0xea, /* b next                 */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, #1         */
  0x01, 0x00, 0x00, 0xea, /* b next                 */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, #1         */
  0xff, 0xff, 0xff, 0xea, /* b next                 */
                          /* next:                  */
  0x01, 0x40, 0x54, 0xe2, /* subs r4, r4, #1        */
  0xd9, 0xff, 0xff, 0x1a, /* bne again              */
  0x50, 0x80, 0xbd, 0xe8  /* pop {r4, r6, pc}       */
);

TESTCODE (arm_blx_reg_loop,
  0x50, 0x40, 0x2d, 0xe9, /* push {r4, r6, lr} */
  0x40, 0x40, 0xa0, 0xe3, /* mov r4, #64       */
  0x00, 0x00, 0xa0, 0xe3, /* mov r0, #0        */
                          /* again:            */
  0x0c, 0x60, 0x8f, 0xe2, /* adr r6, func      */
  0x36, 0xff, 0x2f, 0xe1, /* blx r6            */
  0x01, 0x40, 0x54, 0xe2, /* subs r4, r4, #1   */
  0xfb, 0xff, 0xff, 0x1a, /* bne again         */
  0x50, 0x80, 0xbd, 0xe8, /* pop {r4, r6, pc}  */
                          /* func:             */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, #1    */
  0x1e, 0xff, 0x2f, 0xe1  /* bx lr             */
);

TESTCODE (arm_blx_reg_to_excluded_loop,
  0x30, 0x40, 0x2d, 0xe9, /* push {r4, r5, lr} */
  0x00, 0x00, 0xa0, 0xe3, /* mov r0, #0        */
  0x18, 0x50, 0x8f, 0xe2, /* adr r5, func      */
  0x00, 0xe0, 0x8f, 0xe2, /* adr lr, jumped    */
  0x15, 0xff, 0x2f, 0xe1, /* bx r5             */
                          /* jumped:           */
  0x08, 0x40, 0xa0, 0xe3, /* mov r4, #8        */
                          /* again:            */
  0x35, 0xff, 0x2f, 0xe1, /* blx r5            */
  0x01, 0x40, 0x54, 0xe2, /* subs r4, r4, #1   */
  0xfc, 0xff, 0xff, 0x1a, /* bne again         */
  0x30, 0x80, 0xbd, 0xe8, /* pop {r4, r5, pc}  */
                          /* func:             */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, #1    */
  0x1e, 0xff, 0x2f, 0xe1  /* bx lr             */
);

TESTCODE (thumb_bx_reg_loop,
  0x50, 0xb5,             /* push {r4, r6, lr} */
  0x40, 0x24,             /* movs r4, #64      */
  0x00, 0x20,             /* movs r0, #0       */
                          /* again:            */
  0x01, 0xa3,             /* adr r3, target    */
  0x01, 0x33,             /* adds r3, #1       */
  0x18, 0x47,             /* bx r3             */
                          /* target:           */
  0x01, 0x30,             /* adds r0, #1       */
  0x01, 0xa6,             /* adr r6, back      */
  0x01, 0x36,             /* adds r6, #1       */
  0x30, 0x47,             /* bx r6             */
                          /* back:             */
  0x01, 0x3c,             /* subs r4, #1       */
  0xf6, 0xd1,             /* bne again         */
  0x50, 0xbd              /* pop {r4, r6, pc}  */
);

TESTCODE (thumb_add_pc_switch_loop,
  0x10, 0xb5,             /* push {r4, lr}   */
  0x40, 0x24,             /* movs r4, #64    */
  0x00, 0x20,             /* movs r0, #0     */
                          /* again:          */
  0x03, 0x23,             /* movs r3, #3     */
  0x23, 0x40,             /* ands r3, r4     */
  0x9b, 0x00,             /* lsls r3, r3, #2 */
  0x9f, 0x44,             /* add pc, r3      */
  0xc0, 0x46,             /* nop             */
  0x06, 0xe0,             /* b case0         */
  0xc0, 0x46,             /* nop             */
  0x06, 0xe0,             /* b case1         */
  0xc0, 0x46,             /* nop             */
  0x06, 0xe0,             /* b case2         */
  0xc0, 0x46,             /* nop             */
  0x06, 0xe0,             /* b case3         */
  0xc0, 0x46,             /* nop             */
                          /* case0:          */
  0x01, 0x30,             /* adds r0, #1     */
  0x04, 0xe0,             /* b next          */
                          /* case1:          */
  0x02, 0x30,             /* adds r0, #2     */
  0x02, 0xe0,             /* b next          */
                          /* case2:          */
  0x03, 0x30,             /* adds r0, #3     */
  0x00, 0xe0,             /* b next          */
                          /* case3:          */
  0x04, 0x30,             /* adds r0, #4     */
                          /* next:           */
  0x01, 0x3c,             /* subs r4, #1     */
  0xe9, 0xd1,             /* bne again       */
  0x10, 0xbd              /* pop {r4, pc}    */
);

TESTCODE (thumb_many_jump_targets_loop,
  0x50, 0xb5,             /* push {r4, r6, lr} */
  0x80, 0x24,             /* movs r4, #128     */
  0x00, 0x20,             /* movs r0, #0       */
                          /* again:            */
  0x0f, 0x23,             /* movs r3, #15      */
  0x23, 0x40,             /* ands r3, r4       */
  0x9b, 0x00,             /* lsls r3, r3, #2   */
  0x01, 0xa6,             /* adr r6, stubs     */
  0xf3, 0x18,             /* adds r3, r6, r3   */
  0x01, 0x33,             /* adds r3, #1       */
  0x18, 0x47,             /* bx r3             */
                          /* stubs:            */
  0x01, 0x30,             /* adds r0, #1       */
  0x1d, 0xe0,             /* b next            */
  0x01, 0x30,             /* adds r0, #1       */
  0x1b, 0xe0,             /* b next            */
  0x01, 0x30,             /* adds r0, #1       */
  0x19, 0xe0,             /* b next            */
  0x01, 0x30,             /* adds r0, #1       */
  0x17, 0xe0,             /* b next            */
  0x01, 0x30,             /* adds r0, #1       */
  0x15, 0xe0,             /* b next            */
  0x01, 0x30,             /* adds r0, #1       */
  0x13, 0xe0,             /* b next            */
  0x01, 0x30,             /* adds r0, #1       */
  0x11, 0xe0,             /* b next            */
  0x01, 0x30,             /* adds r0, #1       */
  0x0f, 0xe0,             /* b next            */
  0x01, 0x30,             /* adds r0, #1       */
  0x0d, 0xe0,             /* b next            */
  0x01, 0x30,             /* adds r0, #1       */
  0x0b, 0xe0,             /* b next            */
  0x01, 0x30,             /* adds r0, #1       */
  0x09, 0xe0,             /* b next            */
  0x01, 0x30,             /* adds r0, #1       */
  0x07, 0xe0,             /* b next            */
  0x01, 0x30,             /* adds r0, #1       */
  0x05, 0xe0,             /* b next            */
  0x01, 0x30,             /* adds r0, #1       */
  0x03, 0xe0,             /* b next            */
  0x01, 0x30,             /* adds r0, #1       */
  0x01, 0xe0,             /* b next            */
  0x01, 0x30,             /* adds r0, #1       */
  0xff, 0xe7,             /* b next            */
                          /* next:             */
  0x01, 0x3c,             /* subs r4, #1       */
  0xd6, 0xd1,             /* bne again         */
  0x50, 0xbd              /* pop {r4, r6, pc}  */
);

TESTCODE (thumb_blx_reg_loop,
  0x50, 0xb5,             /* push {r4, r6, lr} */
  0x40, 0x24,             /* movs r4, #64      */
  0x00, 0x20,             /* movs r0, #0       */
                          /* again:            */
  0x03, 0xa6,             /* adr r6, func      */
  0x01, 0x36,             /* adds r6, #1       */
  0xb0, 0x47,             /* blx r6            */
  0x01, 0x3c,             /* subs r4, #1       */
  0xfa, 0xd1,             /* bne again         */
  0x50, 0xbd,             /* pop {r4, r6, pc}  */
  0xc0, 0x46,             /* nop               */
                          /* func:             */
  0x01, 0x30,             /* adds r0, #1       */
  0x70, 0x47              /* bx lr             */
);

TESTCODE (thumb_blx_reg_to_excluded_loop,
  0x30, 0xb5,             /* push {r4, r5, lr} */
  0x00, 0x20,             /* movs r0, #0       */
  0x05, 0xa5,             /* adr r5, func      */
  0x01, 0x35,             /* adds r5, #1       */
  0x01, 0xa3,             /* adr r3, jumped    */
  0x01, 0x33,             /* adds r3, #1       */
  0x9e, 0x46,             /* mov lr, r3        */
  0x28, 0x47,             /* bx r5             */
                          /* jumped:           */
  0x08, 0x24,             /* movs r4, #8       */
                          /* again:            */
  0xa8, 0x47,             /* blx r5            */
  0x01, 0x3c,             /* subs r4, #1       */
  0xfc, 0xd1,             /* bne again         */
  0x30, 0xbd,             /* pop {r4, r5, pc}  */
  0xc0, 0x46,             /* nop               */
                          /* func:             */
  0x01, 0x30,             /* adds r0, #1       */
  0x70, 0x47              /* bx lr             */
);

TESTCODE (thumb_tbb_loop,
  0x10, 0xb5,             /* push {r4, lr}             */
  0x40, 0x24,             /* movs r4, #64              */
  0x00, 0x20,             /* movs r0, #0               */
                          /* again:                    */
  0x04, 0xf0, 0x03, 0x03, /* and r3, r4, #3            */
  0xdf, 0xe8, 0x03, 0xf0, /* tbb [pc, r3]              */
                          /* table:                    */
  0x02,                   /* .byte (case0 - table) / 2 */
  0x04,                   /* .byte (case1 - table) / 2 */
  0x06,                   /* .byte (case2 - table) / 2 */
  0x08,                   /* .byte (case3 - table) / 2 */
                          /* case0:                    */
  0x01, 0x30,             /* adds r0, #1               */
  0x04, 0xe0,             /* b next                    */
                          /* case1:                    */
  0x02, 0x30,             /* adds r0, #2               */
  0x02, 0xe0,             /* b next                    */
                          /* case2:                    */
  0x03, 0x30,             /* adds r0, #3               */
  0x00, 0xe0,             /* b next                    */
                          /* case3:                    */
  0x04, 0x30,             /* adds r0, #4               */
                          /* next:                     */
  0x01, 0x3c,             /* subs r4, #1               */
  0xf0, 0xd1,             /* bne again                 */
  0x10, 0xbd              /* pop {r4, pc}              */
);

TESTCODE (thumb_tbh_loop,
  0x2d, 0xe9, 0x10, 0x42, /* push {r4, r9, lr}          */
  0x40, 0x24,             /* movs r4, #64               */
  0x00, 0x20,             /* movs r0, #0                */
                          /* again:                     */
  0x04, 0xf0, 0x03, 0x09, /* and r9, r4, #3             */
  0xdf, 0xe8, 0x19, 0xf0, /* tbh [pc, r9, lsl #1]       */
                          /* table:                     */
  LITERAL_HALFWORD (0x4), /* .short (case0 - table) / 2 */
  LITERAL_HALFWORD (0x6), /* .short (case1 - table) / 2 */
  LITERAL_HALFWORD (0x8), /* .short (case2 - table) / 2 */
  LITERAL_HALFWORD (0xa), /* .short (case3 - table) / 2 */
                          /* case0:                     */
  0x01, 0x30,             /* adds r0, #1                */
  0x04, 0xe0,             /* b next                     */
                          /* case1:                     */
  0x02, 0x30,             /* adds r0, #2                */
  0x02, 0xe0,             /* b next                     */
                          /* case2:                     */
  0x03, 0x30,             /* adds r0, #3                */
  0x00, 0xe0,             /* b next                     */
                          /* case3:                     */
  0x04, 0x30,             /* adds r0, #4                */
                          /* next:                      */
  0x01, 0x3c,             /* subs r4, #1                */
  0xee, 0xd1,             /* bne again                  */
  0xbd, 0xe8, 0x10, 0x82  /* pop {r4, r9, pc}           */
);

TESTCODE (thumb_tbb_base_loop,
  0x50, 0xb5,             /* push {r4, r6, lr}         */
  0x40, 0x24,             /* movs r4, #64              */
  0x00, 0x20,             /* movs r0, #0               */
                          /* again:                    */
  0x04, 0xf0, 0x03, 0x03, /* and r3, r4, #3            */
  0x06, 0xa6,             /* adr r6, table             */
  0xd6, 0xe8, 0x03, 0xf0, /* tbb [r6, r3]              */
                          /* case0:                    */
  0x01, 0x30,             /* adds r0, #1               */
  0x04, 0xe0,             /* b next                    */
                          /* case1:                    */
  0x02, 0x30,             /* adds r0, #2               */
  0x02, 0xe0,             /* b next                    */
                          /* case2:                    */
  0x03, 0x30,             /* adds r0, #3               */
  0x00, 0xe0,             /* b next                    */
                          /* case3:                    */
  0x04, 0x30,             /* adds r0, #4               */
                          /* next:                     */
  0x01, 0x3c,             /* subs r4, #1               */
  0xf1, 0xd1,             /* bne again                 */
  0x50, 0xbd,             /* pop {r4, r6, pc}          */
                          /* table:                    */
  0x00,                   /* .byte (case0 - after) / 2 */
  0x02,                   /* .byte (case1 - after) / 2 */
  0x04,                   /* .byte (case2 - after) / 2 */
  0x06                    /* .byte (case3 - after) / 2 */
);

TESTCODE (thumb_ldr_pc_shift_loop,
  0x2d, 0xe9, 0x10, 0x4a, /* push {r4, r9, r11, lr}      */
  0x40, 0x24,             /* movs r4, #64                */
  0x00, 0x20,             /* movs r0, #0                 */
  0x0f, 0xf2, 0x20, 0x0b, /* adr r11, table              */
                          /* again:                      */
  0x04, 0xf0, 0x03, 0x09, /* and r9, r4, #3              */
  0x5b, 0xf8, 0x29, 0xf0, /* ldr.w pc, [r11, r9, lsl #2] */
                          /* case0:                      */
  0x01, 0x30,             /* adds r0, #1                 */
  0x04, 0xe0,             /* b next                      */
                          /* case1:                      */
  0x02, 0x30,             /* adds r0, #2                 */
  0x02, 0xe0,             /* b next                      */
                          /* case2:                      */
  0x03, 0x30,             /* adds r0, #3                 */
  0x00, 0xe0,             /* b next                      */
                          /* case3:                      */
  0x04, 0x30,             /* adds r0, #4                 */
                          /* next:                       */
  0x01, 0x3c,             /* subs r4, #1                 */
  0xf2, 0xd1,             /* bne again                   */
  0xbd, 0xe8, 0x10, 0x8a, /* pop {r4, r9, r11, pc}       */
  0x00, 0xbf,             /* nop                         */
                          /* table:                      */
  LITERAL_WORD (0x14),    /* .word case0                 */
  LITERAL_WORD (0x18),    /* .word case1                 */
  LITERAL_WORD (0x1c),    /* .word case2                 */
  LITERAL_WORD (0x20)     /* .word case3                 */
);

TESTCODE (thumb_ldr_pc_offset_loop,
  0x10, 0xb5,             /* push {r4, lr}      */
  0x40, 0x24,             /* movs r4, #64       */
  0x00, 0x20,             /* movs r0, #0        */
                          /* again:             */
  0x06, 0xa3,             /* adr r3, table      */
  0xd3, 0xf8, 0x04, 0xf0, /* ldr.w pc, [r3, #4] */
                          /* target:            */
  0x01, 0x30,             /* adds r0, #1        */
  0xdf, 0xf8, 0x04, 0xf0, /* ldr.w pc, literal  */
  0x00, 0xbf,             /* nop                */
                          /* literal:           */
  LITERAL_WORD (0x18),    /* .word back         */
                          /* back:              */
  0x01, 0x3c,             /* subs r4, #1        */
  0xf4, 0xd1,             /* bne again          */
  0x10, 0xbd,             /* pop {r4, pc}       */
  0x00, 0xbf,             /* nop                */
                          /* table:             */
  0x00, 0x00, 0x00, 0x00, /* .word 0            */
  LITERAL_WORD (0xc)      /* .word target       */
);

TESTCODE (arm_ldr_pc_writeback_loop,
  0x10, 0x40, 0x2d, 0xe9, /* push {r4, lr}      */
  0x40, 0x40, 0xa0, 0xe3, /* mov r4, #64        */
  0x00, 0x00, 0xa0, 0xe3, /* mov r0, #0         */
                          /* again:             */
  0x2c, 0xc0, 0x8f, 0xe2, /* adr r12, slots     */
  0x04, 0xf0, 0xbc, 0xe5, /* ldr pc, [r12, #4]! */
                          /* pre:               */
  0x28, 0x30, 0x8f, 0xe2, /* adr r3, slots + 4  */
  0x0c, 0x00, 0x53, 0xe1, /* cmp r3, r12        */
  0x01, 0x00, 0x80, 0x02, /* addeq r0, r0, #1   */
  0x18, 0xc0, 0x8f, 0xe2, /* adr r12, slots     */
  0x08, 0xf0, 0x9c, 0xe4, /* ldr pc, [r12], #8  */
                          /* post:              */
  0x18, 0x30, 0x8f, 0xe2, /* adr r3, slots + 8  */
  0x0c, 0x00, 0x53, 0xe1, /* cmp r3, r12        */
  0x01, 0x00, 0x80, 0x02, /* addeq r0, r0, #1   */
  0x01, 0x40, 0x54, 0xe2, /* subs r4, r4, #1    */
  0xf3, 0xff, 0xff, 0x1a, /* bne again          */
  0x10, 0x80, 0xbd, 0xe8, /* pop {r4, pc}       */
                          /* slots:             */
  LITERAL_WORD (0x28),    /* .word post         */
  LITERAL_WORD (0x14)     /* .word pre          */
);

TESTCODE (thumb_ldr_pc_writeback_loop,
  0x10, 0xb5,             /* push {r4, lr}        */
  0x40, 0x24,             /* movs r4, #64         */
  0x00, 0x20,             /* movs r0, #0          */
                          /* again:               */
  0x0f, 0xf2, 0x28, 0x0c, /* adr r12, slots       */
  0x5c, 0xf8, 0x04, 0xff, /* ldr.w pc, [r12, #4]! */
                          /* pre:                 */
  0x0f, 0xf2, 0x24, 0x03, /* adr r3, slots + 4    */
  0x63, 0x45,             /* cmp r3, r12          */
  0x08, 0xbf,             /* it eq                */
  0x01, 0x30,             /* addeq r0, #1         */
  0x0f, 0xf2, 0x14, 0x0c, /* adr r12, slots       */
  0x5c, 0xf8, 0x08, 0xfb, /* ldr.w pc, [r12], #8  */
                          /* post:                */
  0x0f, 0xf2, 0x14, 0x03, /* adr r3, slots + 8    */
  0x63, 0x45,             /* cmp r3, r12          */
  0x08, 0xbf,             /* it eq                */
  0x01, 0x30,             /* addeq r0, #1         */
  0x01, 0x3c,             /* subs r4, #1          */
  0xeb, 0xd1,             /* bne again            */
  0x10, 0xbd,             /* pop {r4, pc}         */
                          /* slots:               */
  LITERAL_WORD (0x20),    /* .word post           */
  LITERAL_WORD (0xe)      /* .word pre            */
);

TESTCODE (arm_alu_pc_offset_loop,
  0x10, 0x40, 0x2d, 0xe9, /* push {r4, lr}       */
  0x40, 0x40, 0xa0, 0xe3, /* mov r4, #64         */
  0x00, 0x00, 0xa0, 0xe3, /* mov r0, #0          */
                          /* again:              */
  0x20, 0x30, 0x8f, 0xe2, /* adr r3, target + 28 */
  0x1c, 0xf0, 0x43, 0xe2, /* sub pc, r3, #28     */
  0x00, 0x00, 0xa0, 0xe3, /* mov r0, #0          */
                          /* target:             */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, #1      */
  0x08, 0xc0, 0x4f, 0xe2, /* adr r12, back - 12  */
  0x0c, 0xf0, 0x8c, 0xe2, /* add pc, r12, #12    */
  0x00, 0x00, 0xa0, 0xe3, /* mov r0, #0          */
                          /* back:               */
  0x01, 0x40, 0x54, 0xe2, /* subs r4, r4, #1     */
  0xf6, 0xff, 0xff, 0x1a, /* bne again           */
  0x10, 0x80, 0xbd, 0xe8  /* pop {r4, pc}        */
);

TESTCASE (arm_bx_reg_should_bypass_slow_path)
{
  const IndirectLoop loop = { arm_bx_reg_loop, sizeof (arm_bx_reg_loop), 0,
      NULL, 0, INDIRECT_LOOP_ITERATIONS, 2, 1 };

  test_indirect_loop (fixture, &loop);
}

TESTCASE (thumb_bx_reg_should_bypass_slow_path)
{
  const IndirectLoop loop = { thumb_bx_reg_loop, sizeof (thumb_bx_reg_loop),
      1, NULL, 0, INDIRECT_LOOP_ITERATIONS, 2, 1 };

  test_indirect_loop (fixture, &loop);
}

TESTCASE (thumb1_bx_reg_should_bypass_slow_path)
{
  const IndirectLoop loop = { thumb_bx_reg_loop, sizeof (thumb_bx_reg_loop),
      1, NULL, 0, INDIRECT_LOOP_ITERATIONS, 2, 1 };

  _gum_stalker_force_thumb1_code (fixture->stalker);

  test_indirect_loop (fixture, &loop);
}

TESTCASE (arm_alu_pc_offset_should_bypass_slow_path)
{
  const IndirectLoop loop = { arm_alu_pc_offset_loop,
      sizeof (arm_alu_pc_offset_loop), 0, NULL, 0, INDIRECT_LOOP_ITERATIONS,
      2, 1 };

  test_indirect_loop (fixture, &loop);
}

TESTCASE (arm_ldr_pc_offset_should_bypass_slow_path)
{
  const IndirectLoop loop = { arm_ldr_pc_offset_loop,
      sizeof (arm_ldr_pc_offset_loop), 0, arm_ldr_pc_offset_slots,
      G_N_ELEMENTS (arm_ldr_pc_offset_slots), INDIRECT_LOOP_ITERATIONS, 1, 1 };

  test_indirect_loop (fixture, &loop);
}

TESTCASE (thumb_ldr_pc_offset_should_bypass_slow_path)
{
  const IndirectLoop loop = { thumb_ldr_pc_offset_loop,
      sizeof (thumb_ldr_pc_offset_loop), 1, thumb_ldr_pc_offset_slots,
      G_N_ELEMENTS (thumb_ldr_pc_offset_slots), INDIRECT_LOOP_ITERATIONS, 2,
      1 };

  if (!check_thumb2_support ())
    return;

  test_indirect_loop (fixture, &loop);
}

TESTCASE (arm_ldr_pc_writeback_should_bypass_slow_path)
{
  const IndirectLoop loop = { arm_ldr_pc_writeback_loop,
      sizeof (arm_ldr_pc_writeback_loop), 0, arm_ldr_pc_writeback_slots,
      G_N_ELEMENTS (arm_ldr_pc_writeback_slots), 128, 2, 1 };

  test_indirect_loop (fixture, &loop);
}

TESTCASE (thumb_ldr_pc_writeback_should_bypass_slow_path)
{
  const IndirectLoop loop = { thumb_ldr_pc_writeback_loop,
      sizeof (thumb_ldr_pc_writeback_loop), 1, thumb_ldr_pc_writeback_slots,
      G_N_ELEMENTS (thumb_ldr_pc_writeback_slots), 128, 2, 1 };

  if (!check_thumb2_support ())
    return;

  test_indirect_loop (fixture, &loop);
}

TESTCASE (arm_ldr_pc_switch_should_bypass_slow_path)
{
  const IndirectLoop loop = { arm_ldr_pc_switch_loop,
      sizeof (arm_ldr_pc_switch_loop), 0, arm_ldr_pc_switch_slots,
      G_N_ELEMENTS (arm_ldr_pc_switch_slots), 160, 4, 1 };

  test_indirect_loop (fixture, &loop);
}

TESTCASE (thumb_ldr_pc_switch_should_bypass_slow_path)
{
  const IndirectLoop loop = { thumb_ldr_pc_shift_loop,
      sizeof (thumb_ldr_pc_shift_loop), 1, thumb_ldr_pc_shift_slots,
      G_N_ELEMENTS (thumb_ldr_pc_shift_slots), 160, 4, 1 };

  if (!check_thumb2_support ())
    return;

  test_indirect_loop (fixture, &loop);
}

TESTCASE (arm_add_pc_switch_should_bypass_slow_path)
{
  const IndirectLoop loop = { arm_add_pc_switch_loop,
      sizeof (arm_add_pc_switch_loop), 0, NULL, 0, 160, 4, 1 };

  test_indirect_loop (fixture, &loop);
}

TESTCASE (thumb_add_pc_switch_should_bypass_slow_path)
{
  const IndirectLoop loop = { thumb_add_pc_switch_loop,
      sizeof (thumb_add_pc_switch_loop), 1, NULL, 0, 160, 4, 1 };

  test_indirect_loop (fixture, &loop);
}

TESTCASE (thumb1_add_pc_switch_should_bypass_slow_path)
{
  const IndirectLoop loop = { thumb_add_pc_switch_loop,
      sizeof (thumb_add_pc_switch_loop), 1, NULL, 0, 160, 4, 1 };

  _gum_stalker_force_thumb1_code (fixture->stalker);

  test_indirect_loop (fixture, &loop);
}

TESTCASE (thumb_tbb_should_bypass_slow_path)
{
  const IndirectLoop loop = { thumb_tbb_loop, sizeof (thumb_tbb_loop), 1,
      NULL, 0, 160, 4, 1 };

  if (!check_thumb2_support ())
    return;

  test_indirect_loop (fixture, &loop);
}

TESTCASE (thumb_tbh_should_bypass_slow_path)
{
  const IndirectLoop loop = { thumb_tbh_loop, sizeof (thumb_tbh_loop), 1,
      NULL, 0, 160, 4, 1 };

  if (!check_thumb2_support ())
    return;

  test_indirect_loop (fixture, &loop);
}

TESTCASE (thumb_tbb_with_base_register_should_bypass_slow_path)
{
  const IndirectLoop loop = { thumb_tbb_base_loop,
      sizeof (thumb_tbb_base_loop), 1, NULL, 0, 160, 4, 1 };

  if (!check_thumb2_support ())
    return;

  test_indirect_loop (fixture, &loop);
}

TESTCASE (arm_jumps_to_many_targets_should_bypass_slow_path)
{
  const IndirectLoop loop = { arm_many_jump_targets_loop,
      sizeof (arm_many_jump_targets_loop), 0, NULL, 0, 128, 16, 1 };

  test_indirect_loop (fixture, &loop);
}

TESTCASE (thumb_jumps_to_many_targets_should_bypass_slow_path)
{
  const IndirectLoop loop = { thumb_many_jump_targets_loop,
      sizeof (thumb_many_jump_targets_loop), 1, NULL, 0, 128, 16, 1 };

  test_indirect_loop (fixture, &loop);
}

TESTCASE (thumb1_jumps_to_many_targets_should_bypass_slow_path)
{
  const IndirectLoop loop = { thumb_many_jump_targets_loop,
      sizeof (thumb_many_jump_targets_loop), 1, NULL, 0, 128, 16, 1 };

  _gum_stalker_force_thumb1_code (fixture->stalker);

  test_indirect_loop (fixture, &loop);
}

TESTCASE (arm_blx_reg_should_bypass_slow_path)
{
  const IndirectLoop loop = { arm_blx_reg_loop, sizeof (arm_blx_reg_loop), 0,
      NULL, 0, INDIRECT_LOOP_ITERATIONS, 0, 2 };

  test_indirect_loop (fixture, &loop);
}

TESTCASE (thumb_blx_reg_should_bypass_slow_path)
{
  const IndirectLoop loop = { thumb_blx_reg_loop, sizeof (thumb_blx_reg_loop),
      1, NULL, 0, INDIRECT_LOOP_ITERATIONS, 0, 2 };

  test_indirect_loop (fixture, &loop);
}

TESTCASE (thumb1_blx_reg_should_bypass_slow_path)
{
  const IndirectLoop loop = { thumb_blx_reg_loop, sizeof (thumb_blx_reg_loop),
      1, NULL, 0, INDIRECT_LOOP_ITERATIONS, 0, 2 };

  _gum_stalker_force_thumb1_code (fixture->stalker);

  test_indirect_loop (fixture, &loop);
}

static void
test_indirect_loop (TestArmStalkerFixture * fixture,
                    const IndirectLoop * loop)
{
  guint (* f) (void);
  GumTestStalkerObserver * observer;
  guint value;

  f = GUM_POINTER_TO_FUNCPTR (guint (*) (void),
      dup_indirect_loop (fixture, loop) + loop->thumb_bit);

  observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);
  gum_stalker_set_observer (fixture->stalker,
      GUM_STALKER_OBSERVER (observer));
  value = f ();
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (value, ==, loop->expected_result);
  g_assert_cmpuint (observer->n_jmp_regs, <=, loop->max_jmp_regs);
  g_assert_cmpuint (observer->n_call_regs, <=, loop->max_call_regs);

  g_object_unref (observer);
}

static GumAddress
dup_indirect_loop (TestArmStalkerFixture * fixture,
                   const IndirectLoop * loop)
{
  GumAddress func;
  guint i;

  func = test_arm_stalker_fixture_dup_code (fixture, loop->code,
      loop->code_size);

  for (i = 0; i != loop->n_slots; i++)
  {
    const guint offset = loop->slots[i];
    guint32 value;

    memcpy (&value, (const guint8 *) loop->code + offset, sizeof (value));
    patch_code_pointer (func, offset, func + value + loop->thumb_bit);
  }

  return func;
}

TESTCASE (arm_linked_indirect_call_events_should_match_unlinked)
{
  test_linked_call_events (fixture, arm_blx_reg_loop,
      sizeof (arm_blx_reg_loop), 0);
}

TESTCASE (thumb_linked_indirect_call_events_should_match_unlinked)
{
  test_linked_call_events (fixture, thumb_blx_reg_loop,
      sizeof (thumb_blx_reg_loop), 1);
}

TESTCASE (arm_blx_reg_to_excluded_should_run_natively)
{
  test_indirect_call_to_excluded (fixture, arm_blx_reg_to_excluded_loop,
      sizeof (arm_blx_reg_to_excluded_loop), 0, 40);
}

TESTCASE (thumb_blx_reg_to_excluded_should_run_natively)
{
  test_indirect_call_to_excluded (fixture, thumb_blx_reg_to_excluded_loop,
      sizeof (thumb_blx_reg_to_excluded_loop), 1, 28);
}

static void
test_indirect_call_to_excluded (TestArmStalkerFixture * fixture,
                                gconstpointer code,
                                guint code_size,
                                GumAddress thumb_bit,
                                gsize func_offset)
{
  GumAddress func;
  guint (* f) (void);
  ExcludedCallCount count;
  GumMemoryRange excluded;
  guint value;

  func = test_arm_stalker_fixture_dup_code (fixture, code, code_size);
  f = GUM_POINTER_TO_FUNCPTR (guint (*) (void), func + thumb_bit);

  count.func = func + func_offset;
  count.n_executions = 0;

  g_clear_object (&fixture->transformer);
  fixture->transformer = gum_stalker_transformer_make_from_callback (
      count_excluded_call_target, &count, NULL);

  excluded.base_address = count.func;
  excluded.size = code_size - func_offset;
  gum_stalker_exclude (fixture->stalker, &excluded);

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);
  value = f ();
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (value, ==, 9);
  g_assert_cmpuint (count.n_executions, ==, 1);
}

static void
count_excluded_call_target (GumStalkerIterator * iterator,
                            GumStalkerOutput * output,
                            gpointer user_data)
{
  ExcludedCallCount * count = user_data;
  const cs_insn * insn;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (insn->address == count->func)
    {
      gum_stalker_iterator_put_callout (iterator,
          count_excluded_call_execution, count, NULL);
    }

    gum_stalker_iterator_keep (iterator);
  }
}

static void
count_excluded_call_execution (GumCpuContext * cpu_context,
                               gpointer user_data)
{
  ExcludedCallCount * count = user_data;

  count->n_executions++;
}

TESTCODE (thumb_it_loop,
  0x10, 0xb5,             /* push {r4, lr}       */
  0x00, 0x20,             /* movs r0, #0         */
  0x40, 0x24,             /* movs r4, #64        */
  /* again:                                      */
  0x20, 0x2c,             /* cmp r4, #32         */
  0x88, 0xbf,             /* it hi               */
  0x01, 0x30,             /* addhi r0, #1        */
  0x01, 0x3c,             /* subs r4, #1         */
  0xfa, 0xd1,             /* bne again           */
  0x10, 0xbd              /* pop {r4, pc}        */
);

TESTCASE (thumb_it_block_continuation_should_be_linked)
{
  GumAddress func;
  guint (* f) (void);
  GumTestStalkerObserver * observer;
  guint value;

  if (!check_thumb2_support ())
    return;

  func = test_arm_stalker_fixture_dup_code (fixture, CODE_START (thumb_it_loop),
      CODE_SIZE (thumb_it_loop));
  f = GUM_POINTER_TO_FUNCPTR (guint (*) (void), func + 1);

  observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);

  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));
  gum_stalker_set_observer (fixture->stalker,
      GUM_STALKER_OBSERVER (observer));
  value = f ();
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (value, ==, 32);
  g_assert_cmpuint (observer->total, <=, 12);

  g_object_unref (observer);
}

static void
gum_test_stalker_observer_iface_init (gpointer g_iface,
                                      gpointer iface_data)
{
  GumStalkerObserverInterface * iface = g_iface;

  iface->increment_total = gum_test_stalker_observer_increment_total;
  iface->increment_call_imm = gum_test_stalker_observer_increment_static_branch;
  iface->increment_call_reg = gum_test_stalker_observer_increment_call_reg;
  iface->increment_ret = gum_test_stalker_observer_increment_ret;
  iface->increment_jmp_imm = gum_test_stalker_observer_increment_static_branch;
  iface->increment_jmp_reg = gum_test_stalker_observer_increment_jmp_reg;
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

  self->num_backpatches++;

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
}

TESTCODE (call_thumb,
  0x04, 0xe0, 0x2d, 0xe5, /* push {lr}      */
  0x00, 0x00, 0x40, 0xe0, /* sub r0, r0, r0 */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1  */
  0x05, 0x00, 0x00, 0xfa, /* blx func_c     */
  0x00, 0x00, 0x00, 0xeb, /* bl func_a      */
  0x04, 0xf0, 0x9d, 0xe4, /* pop {pc}       */

  /* func_a:                                */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1  */
  0x0e, 0xf0, 0xa0, 0xe1, /* mov pc, lr     */

  /* func_b:                                */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1  */
  0x1e, 0xff, 0x2f, 0xe1, /* bx lr          */

  /* func_c:                                */
  0x00, 0xb5,             /* push {lr}      */
  0x01, 0x30,             /* adds r0, 1     */
  0xff, 0xf7, 0xf8, 0xef, /* blx func_b     */
  0x00, 0xbd,             /* pop {pc}       */
);

TESTCASE (call_thumb)
{
  GumAddress func;

  func = INVOKE_ARM_EXPECTING (GUM_CALL, call_thumb, 4);

  g_assert_cmpuint (fixture->sink->events->length, ==,
      INVOKER_CALL_INSN_COUNT + 3);

  GUM_ASSERT_EVENT_ADDR (call, 1, location, func + 12);
  GUM_ASSERT_EVENT_ADDR (call, 1, target, func + 40 + 1);
  GUM_ASSERT_EVENT_ADDR (call, 1, depth, 1);

  GUM_ASSERT_EVENT_ADDR (call, 2, location, func + 44 + 1);
  GUM_ASSERT_EVENT_ADDR (call, 2, target, func + 32);
  GUM_ASSERT_EVENT_ADDR (call, 2, depth, 2);

  GUM_ASSERT_EVENT_ADDR (call, 3, location, func + 16);
  GUM_ASSERT_EVENT_ADDR (call, 3, target, func + 24);
  GUM_ASSERT_EVENT_ADDR (call, 3, depth, 1);
}

TESTCODE (branch_thumb,
  0x00, 0x00, 0x40, 0xe0, /* sub r0, r0, r0 */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1  */
  0x08, 0x10, 0x8f, 0xe2, /* adr r1, func_a */
  0x14, 0x20, 0x8f, 0xe2, /* adr r2, func_c */
  0x01, 0x20, 0x82, 0xe2, /* add r2, r2, 1  */
  0x12, 0xff, 0x2f, 0xe1, /* bx r2          */

  /* func_a:                                */
  0x00, 0x00, 0x00, 0xea, /* b func_b       */

  /* beach:                                 */
  0x0e, 0xf0, 0xa0, 0xe1, /* mov pc, lr     */

  /* func_b:                                */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1  */
  0xfc, 0xff, 0xff, 0xea, /* b beach        */

  /* func_c:                                */
  0x01, 0x30,             /* adds r0, 1     */
  0x08, 0x47              /* bx r1          */
);

TESTCASE (branch_thumb)
{
  GumAddress func;

  func = INVOKE_ARM_EXPECTING (GUM_BLOCK, branch_thumb, 3);

  g_assert_cmpuint (fixture->sink->events->length, ==, INVOKER_BLOCK_COUNT + 4);

  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 0, start, func);
  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 0, end, func + 24);

  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 1, start, func + 40 + 1);
  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 1, end, func + 44 + 1);

  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 2, start, func + 24);
  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 2, end, func + 28);

  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 3, start, func + 32);
  GUM_ASSERT_EVENT_ADDR (block, INVOKEE_BLOCK_INDEX + 3, end, func + 40);
}

TESTCODE (call_workload,
  0x02, 0x40, 0x2d, 0xe9, /* push {r1, lr}         */
  0x04, 0x10, 0x9f, 0xe5, /* ldr r1, workload_addr */
  0x31, 0xff, 0x2f, 0xe1, /* blx r1                */
  0x02, 0x80, 0xbd, 0xe8  /* pop {r1, pc}          */
);

TESTCASE (can_follow_workload)
{
  GumAddress func;
  guint32 (* call_workload_impl) (const GumMemoryRange * input);
  guint32 crc, crc_followed;

  if (!g_test_slow ())
  {
    g_print ("<skipping, run in slow mode> ");
    return;
  }

  func = DUP_TESTCODE (call_workload);
  patch_code_pointer (func, 4 * 4, GUM_ADDRESS (pretend_fixed_workload));
  call_workload_impl = GSIZE_TO_POINTER (func);

  crc = call_workload_impl (fixture->workload_input);

  g_test_log_set_fatal_handler (test_log_fatal_func, NULL);
  g_log_set_writer_func (test_log_writer_func, NULL, NULL);

  fixture->sink->mask = GUM_RET;
  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));

  call_workload_impl (fixture->workload_input);

  gum_stalker_unfollow_me (fixture->stalker);

  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));

  crc_followed = call_workload_impl (fixture->workload_input);

  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (crc_followed, ==, crc);

  GUM_ASSERT_EVENT_ADDR (ret, fixture->sink->events->length - 1, location,
      func + 12);
}

TESTCASE (performance)
{
  GTimer * timer;
  gdouble normal_cold, normal_hot;
  gdouble stalker_cold, stalker_hot;

  if (!g_test_slow ())
  {
    g_print ("<skipping, run in slow mode> ");
    return;
  }

  timer = g_timer_new ();
  pretend_fixed_workload (fixture->workload_input);

  g_timer_reset (timer);
  pretend_fixed_workload (fixture->workload_input);
  normal_cold = g_timer_elapsed (timer, NULL);

  g_timer_reset (timer);
  pretend_fixed_workload (fixture->workload_input);
  normal_hot = g_timer_elapsed (timer, NULL);

  g_test_log_set_fatal_handler (test_log_fatal_func, NULL);
  g_log_set_writer_func (test_log_writer_func, NULL, NULL);

  fixture->sink->mask = GUM_NOTHING;
  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));

  g_timer_reset (timer);
  pretend_fixed_workload (fixture->workload_input);
  stalker_cold = g_timer_elapsed (timer, NULL);

  g_timer_reset (timer);
  pretend_fixed_workload (fixture->workload_input);
  stalker_hot = g_timer_elapsed (timer, NULL);

  gum_stalker_unfollow_me (fixture->stalker);

  g_timer_destroy (timer);

  g_print ("\n");
  g_print ("\t<normal_cold=%f>\n", normal_cold);
  g_print ("\t<normal_hot=%f>\n", normal_hot);
  g_print ("\t<stalker_cold=%f>\n", stalker_cold);
  g_print ("\t<stalker_hot=%f>\n", stalker_hot);
  g_print ("\t<ratio_cold=%f>\n", stalker_cold / normal_hot);
  g_print ("\t<ratio_hot=%f>\n", stalker_hot / normal_hot);
}

TESTCASE (multithreaded_performance)
{
  GumMemoryRange input;
  guint32 expected_checksum;
  WorkloadThread threads[WORKLOAD_THREAD_COUNT];
  guint i;
  gdouble duration_direct, duration_stalked;

  if (!g_test_slow ())
  {
    g_print ("<skipping, run in slow mode> ");
    return;
  }

  input = make_workload_input (fixture->runner_range);
  expected_checksum = compress_and_checksum (&input);

  for (i = 0; i != WORKLOAD_THREAD_COUNT; i++)
  {
    threads[i].stalker = fixture->stalker;
    threads[i].input = input;
    threads[i].checksum = 0;
  }

  duration_direct = measure_workload_on_threads (threads,
      run_workload_directly);
  duration_stalked = measure_workload_on_threads (threads,
      run_workload_following_self);

  for (i = 0; i != WORKLOAD_THREAD_COUNT; i++)
    g_assert_cmphex (threads[i].checksum, ==, expected_checksum);

  g_print ("<duration_direct=%f duration_stalked=%f ratio=%f> ",
      duration_direct, duration_stalked, duration_stalked / duration_direct);
}

STALKED_CODE static guint32
pretend_fixed_workload (const GumMemoryRange * input)
{
  return run_workload (input, test_util_get_workload_allocator ());
}

STALKED_CODE static guint32
run_workload (const GumMemoryRange * input,
              gconstpointer allocator)
{
  WorkloadCompressFunc compress;
  guint32 checksum;
  gint ret;

  compress = get_workload_compress_func ();
  ret = compress (GSIZE_TO_POINTER (input->base_address), input->size,
      LZMA_PRESET_DEFAULT, allocator, &checksum);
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

static gpointer
run_workload_following_self (gpointer data)
{
  WorkloadThread * self = data;

  gum_stalker_follow_me (self->stalker, NULL, NULL);
  self->checksum = compress_and_checksum (&self->input);
  gum_stalker_unfollow_me (self->stalker);

  return NULL;
}

GumMemoryRange
make_workload_input (const GumMemoryRange * runner_range)
{
  GumMemoryRange input;

  input.base_address = runner_range->base_address;
  input.size = MIN (runner_range->size, RUNNER_WORKLOAD_INPUT_SIZE);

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

STALKED_CODE guint64
count_slow_paths (ReturnSiteFunc func,
                  guint n,
                  const volatile guint64 * counter,
                  guint * result)
{
  guint64 n_slow_paths = 0;
  const guint rounds[] = { 0, n };
  guint i;

  for (i = 0; i != G_N_ELEMENTS (rounds); i++)
    n_slow_paths = count_round_slow_paths (func, rounds[i], counter, result);

  return n_slow_paths;
}

STALKED_CODE static guint64
count_round_slow_paths (ReturnSiteFunc func,
                        guint n,
                        const volatile guint64 * counter,
                        guint * result)
{
  guint64 count_before;

  count_before = *counter;
  *result = func (n);

  return *counter - count_before;
}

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

static gboolean
test_log_fatal_func (const gchar * log_domain,
                     GLogLevelFlags log_level,
                     const gchar * message,
                     gpointer user_data)
{
  return FALSE;
}

static GLogWriterOutput
test_log_writer_func (GLogLevelFlags log_level,
                      const GLogField * fields,
                      gsize n_fields,
                      gpointer user_data)
{
  return G_LOG_WRITER_HANDLED;
}

TESTCODE (arm_user_data_reg_code,
  0x00, 0x00, 0xa0, 0xe1,
  0x29, 0x30, 0xa0, 0xe3,
  0x01, 0x30, 0x83, 0xe2,
  0x03, 0x00, 0xa0, 0xe1,
  0x0e, 0xf0, 0xa0, 0xe1
);

TESTCODE (arm_pop_scratch_regs_code,
  0x40, 0x4a, 0x2d, 0xe9,
  0x29, 0x60, 0xa0, 0xe3,
  0x01, 0x60, 0x86, 0xe2,
  0x06, 0x00, 0xa0, 0xe1,
  0x40, 0x8a, 0xbd, 0xe8
);

TESTCASE (arm_user_data_reg_should_hold_user_data_across_instructions)
{
  static guint32 slots[2];

  slots[1] = 0;
  fixture->transformer = gum_stalker_transformer_make_from_callback (
      store_arm_user_data_reg, slots, NULL);

  INVOKE_ARM_EXPECTING (GUM_NOTHING, arm_user_data_reg_code, 42);

  g_assert_cmphex (slots[1], ==, (guint32) GPOINTER_TO_SIZE (slots));
}

static void
store_arm_user_data_reg (GumStalkerIterator * iterator,
                         GumStalkerOutput * output,
                         gpointer user_data)
{
  const cs_insn * insn;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    GumCpuReg reg = gum_stalker_iterator_get_user_data_reg (iterator);

    gum_arm_writer_put_str_reg_reg_offset (output->writer.arm, reg, reg, 4);
    gum_stalker_iterator_keep (iterator);
  }
}

TESTCASE (arm_pop_of_scratch_regs_should_keep_shadow_current)
{
  INVOKE_ARM_EXPECTING (GUM_NOTHING, arm_pop_scratch_regs_code, 42);
}

#ifdef HAVE_LINUX

#define TEST_AT_HWCAP 16
#define TEST_HWCAP_NEON (1 << 12)

static gboolean check_neon_support (void);
static guint32 query_hwcap (void);

TESTCODE (arm_vector_post_index_code,
  0x10, 0x40, 0x2d, 0xe9, /* push {r4, lr}         */
  0x10, 0xd0, 0x4d, 0xe2, /* sub sp, sp, #16       */
  0x0d, 0x30, 0xa0, 0xe1, /* mov r3, sp            */
  0x08, 0xc0, 0xa0, 0xe3, /* mov ip, #8            */
  0x0c, 0x07, 0x03, 0xf4, /* vst1.8 {d0}, [r3], ip */
  0xff, 0xff, 0xff, 0xea, /* b next                */
                          /* next:                 */
  0x0d, 0x00, 0xa0, 0xe1, /* mov r0, sp            */
  0x00, 0x00, 0x43, 0xe0, /* sub r0, r3, r0        */
  0x10, 0xd0, 0x8d, 0xe2, /* add sp, sp, #16       */
  0x10, 0x80, 0xbd, 0xe8  /* pop {r4, pc}          */
);

TESTCODE (thumb_vector_post_index_code,
  0x10, 0xb5,             /* push {r4, lr}         */
  0x84, 0xb0,             /* sub sp, #16           */
  0x6b, 0x46,             /* mov r3, sp            */
  0x08, 0x22,             /* movs r2, #8           */
  0x23, 0xf9, 0x02, 0x07, /* vld1.8 {d0}, [r3], r2 */
  0xff, 0xe7,             /* b next                */
                          /* next:                 */
  0x68, 0x46,             /* mov r0, sp            */
  0x18, 0x1a,             /* subs r0, r3, r0       */
  0x04, 0xb0,             /* add sp, #16           */
  0x10, 0xbd              /* pop {r4, pc}          */
);

TESTCASE (arm_vector_post_index_should_keep_shadow_current)
{
  if (!check_neon_support ())
    return;

  INVOKE_ARM_EXPECTING (GUM_NOTHING, arm_vector_post_index_code, 8);
}

TESTCASE (thumb_vector_post_index_should_keep_shadow_current)
{
  if (!check_neon_support ())
    return;

  INVOKE_THUMB_EXPECTING (GUM_NOTHING, thumb_vector_post_index_code, 8);
}

static gboolean
check_neon_support (void)
{
  if ((query_hwcap () & TEST_HWCAP_NEON) == 0)
  {
    g_test_skip ("CPU does not support NEON");
    return FALSE;
  }

  return TRUE;
}

static guint32
query_hwcap (void)
{
  gchar * auxv;
  gsize size, i;
  guint32 hwcap = 0;

  g_assert_true (g_file_get_contents ("/proc/self/auxv", &auxv, &size, NULL));

  for (i = 0; i + 8 <= size; i += 8)
  {
    const guint32 * entry = (const guint32 *) (auxv + i);

    if (entry[0] == TEST_AT_HWCAP)
      hwcap = entry[1];
  }

  g_free (auxv);

  return hwcap;
}

#endif

TESTCODE (thumb_user_data_reg_code,
  0xc0, 0x46,
  0x29, 0x23,
  0x01, 0x33,
  0x18, 0x46,
  0x70, 0x47
);

static gsize user_data_code_start;
static gsize user_data_code_end;

TESTCASE (arm_callout_should_see_target_regs_while_user_data_reg_is_held)
{
  static guint32 slots[4];
  GumAddress func;

  slots[2] = 0;
  slots[3] = 0;
  fixture->transformer = gum_stalker_transformer_make_from_callback (
      store_arm_user_data_reg_with_callout, slots, NULL);

  func = DUP_TESTCODE (arm_user_data_reg_code);
  user_data_code_start = (gsize) fixture->code;
  user_data_code_end =
      user_data_code_start + CODE_SIZE (arm_user_data_reg_code);
  fixture->sink->mask = GUM_NOTHING;
  g_assert_cmpint (FOLLOW_AND_INVOKE (func), ==, 42);

  g_assert_cmphex (slots[2], ==, 42);
  g_assert_cmphex (slots[3], !=, (guint32) GPOINTER_TO_SIZE (slots));
}

static void
store_arm_user_data_reg_with_callout (GumStalkerIterator * iterator,
                                      GumStalkerOutput * output,
                                      gpointer user_data)
{
  guint32 * slots = user_data;
  const cs_insn * insn;
  guint num_instructions = 0;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    gsize address = insn->address;

    if (address >= user_data_code_start && address < user_data_code_end)
    {
      GumCpuReg reg;

      if (num_instructions == 3)
      {
        gum_stalker_iterator_put_callout (iterator, store_r3_and_r6, slots,
            NULL);
      }

      reg = gum_stalker_iterator_get_user_data_reg (iterator);
      gum_arm_writer_put_str_reg_reg_offset (output->writer.arm, reg, reg, 4);
      num_instructions++;
    }

    gum_stalker_iterator_keep (iterator);
  }
}

static void
store_r3_and_r6 (GumCpuContext * cpu_context,
                 gpointer user_data)
{
  guint32 * slots = user_data;

  slots[2] = cpu_context->r[3];
  slots[3] = cpu_context->r[6];
}

TESTCODE (arm_released_user_data_reg_code,
  0x2a, 0x30, 0xa0, 0xe3, /* mov r3, 42 */
  0x00, 0xf0, 0x20, 0xe3, /* nop        */
  0x0e, 0xf0, 0xa0, 0xe1  /* mov pc, lr */
);

TESTCASE (arm_user_data_reg_should_hold_target_value_once_released)
{
  arm_reg reg = ARM_REG_INVALID;
  GumAddress func;

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      read_released_arm_user_data_reg, &reg, NULL);

  func = DUP_TESTCODE (arm_released_user_data_reg_code);
  user_data_code_start = (gsize) fixture->code;
  fixture->sink->mask = GUM_NOTHING;
  g_assert_cmpint (FOLLOW_AND_INVOKE (func), ==, 42);

  g_assert_cmpuint (reg, ==, ARM_REG_R3);
}

static void
read_released_arm_user_data_reg (GumStalkerIterator * iterator,
                                 GumStalkerOutput * output,
                                 gpointer user_data)
{
  arm_reg * reg = user_data;
  const cs_insn * insn;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (insn->address == user_data_code_start + 4)
    {
      *reg = gum_stalker_iterator_get_user_data_reg (iterator);
      gum_stalker_iterator_release_user_data_reg (iterator);
      gum_arm_writer_put_mov_reg_reg (output->writer.arm, ARM_REG_R0, *reg);
    }

    gum_stalker_iterator_keep (iterator);
  }
}

TESTCASE (thumb_user_data_reg_should_hold_user_data_across_instructions)
{
  static guint32 slots[2];

  slots[1] = 0;
  fixture->transformer = gum_stalker_transformer_make_from_callback (
      store_thumb_user_data_reg, slots, NULL);

  INVOKE_THUMB_EXPECTING (GUM_NOTHING, thumb_user_data_reg_code, 42);

  g_assert_cmphex (slots[1], ==, (guint32) GPOINTER_TO_SIZE (slots));
}

static void
store_thumb_user_data_reg (GumStalkerIterator * iterator,
                           GumStalkerOutput * output,
                           gpointer user_data)
{
  const cs_insn * insn;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    GumCpuReg reg = gum_stalker_iterator_get_user_data_reg (iterator);

    if (output->encoding == GUM_INSTRUCTION_SPECIAL)
      gum_thumb_writer_put_str_reg_reg_offset (output->writer.thumb, reg, reg,
          4);
    else
      gum_arm_writer_put_str_reg_reg_offset (output->writer.arm, reg, reg, 4);
    gum_stalker_iterator_keep (iterator);
  }
}

TESTCODE (arm_lent_reg_read,
  0x2a, 0x30, 0xa0, 0xe3, /* mov r3, #42      */
  0x0d, 0x10, 0xa0, 0xe1, /* mov r1, sp       */
  0x00, 0xd0, 0x8f, 0xe2, /* add sp, pc, #0   */
  0x01, 0xd0, 0xa0, 0xe1, /* mov sp, r1       */
  0x03, 0x00, 0xa0, 0xe1, /* mov r0, r3       */
  0x1e, 0xff, 0x2f, 0xe1  /* bx lr            */
);

TESTCODE (arm_lent_reg_block_exit,
  0x2a, 0x30, 0xa0, 0xe3, /* mov r3, #42      */
  0x0d, 0x10, 0xa0, 0xe1, /* mov r1, sp       */
  0x00, 0xd0, 0x8f, 0xe2, /* add sp, pc, #0   */
  0x01, 0xd0, 0xa0, 0xe1, /* mov sp, r1       */
  0xff, 0xff, 0xff, 0xea, /* b next           */
  0x03, 0x00, 0xa0, 0xe1, /* next: mov r0, r3 */
  0x1e, 0xff, 0x2f, 0xe1  /* bx lr            */
);

TESTCODE (arm_lent_reg_false_condition,
  0x2a, 0x30, 0xa0, 0xe3, /* mov r3, #42      */
  0x00, 0x00, 0x50, 0xe1, /* cmp r0, r0       */
  0x00, 0xd0, 0x8f, 0x12, /* addne sp, pc, #0 */
  0x03, 0x00, 0xa0, 0xe1, /* mov r0, r3       */
  0x1e, 0xff, 0x2f, 0xe1  /* bx lr            */
);

TESTCODE (arm_all_scratch_regs,
  0x2a, 0x30, 0xa0, 0xe3, /* mov r3, #42                    */
  0x48, 0x4a, 0x2d, 0xe9, /* push {r3, r6, r9, r11, lr}     */
  0x48, 0x4a, 0xbd, 0xe8, /* pop {r3, r6, r9, r11, lr}      */
  0x03, 0x00, 0xa0, 0xe1, /* mov r0, r3                     */
  0x1e, 0xff, 0x2f, 0xe1  /* bx lr                          */
);

TESTCODE (thumb_lent_reg_read,
  0x2a, 0x23, /* movs r3, #42    */
  0x7a, 0x44, /* add r2, pc      */
  0x18, 0x1c, /* adds r0, r3, #0 */
  0x70, 0x47  /* bx lr           */
);

TESTCODE (thumb_lent_reg_block_exit,
  0x2a, 0x23, /* movs r3, #42          */
  0x7a, 0x44, /* add r2, pc            */
  0xff, 0xe7, /* b next                */
  0x18, 0x1c, /* next: adds r0, r3, #0 */
  0x70, 0x47  /* bx lr                 */
);

TESTCODE (thumb_lent_reg_it_child_taken,
  0x2a, 0x23, /* movs r3, #42    */
  0x00, 0x21, /* movs r1, #0     */
  0x00, 0x29, /* cmp r1, #0      */
  0x08, 0xbf, /* it eq           */
  0x7a, 0x44, /* addeq r2, pc    */
  0x18, 0x1c, /* adds r0, r3, #0 */
  0x70, 0x47  /* bx lr           */
);

TESTCODE (thumb_lent_reg_it_child_not_taken,
  0x2a, 0x23, /* movs r3, #42    */
  0x01, 0x21, /* movs r1, #1     */
  0x00, 0x29, /* cmp r1, #0      */
  0x08, 0xbf, /* it eq           */
  0x7a, 0x44, /* addeq r2, pc    */
  0x18, 0x1c, /* adds r0, r3, #0 */
  0x70, 0x47  /* bx lr           */
);

TESTCASE (arm_lent_reg_should_be_restored_before_read)
{
  INVOKE_ARM_EXPECTING (GUM_NOTHING, arm_lent_reg_read, 42);
}

TESTCASE (arm_lent_reg_should_be_restored_before_block_exit)
{
  INVOKE_ARM_EXPECTING (GUM_NOTHING, arm_lent_reg_block_exit, 42);
}

TESTCASE (arm_lent_reg_should_be_restored_before_callout)
{
  guint32 r3_seen = 0;

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      put_r3_callout_after_pc_relative_add, &r3_seen, NULL);

  INVOKE_ARM_EXPECTING (GUM_NOTHING, arm_lent_reg_read, 42);

  g_assert_cmpuint (r3_seen, ==, 42);
}

TESTCASE (arm_lent_reg_should_survive_false_condition)
{
  INVOKE_ARM_EXPECTING (GUM_NOTHING, arm_lent_reg_false_condition, 42);
}

TESTCASE (thumb_lent_reg_should_be_restored_before_read)
{
  INVOKE_THUMB_EXPECTING (GUM_NOTHING, thumb_lent_reg_read, 42);
}

TESTCASE (thumb_lent_reg_should_be_restored_before_block_exit)
{
  INVOKE_THUMB_EXPECTING (GUM_NOTHING, thumb_lent_reg_block_exit, 42);
}

TESTCASE (thumb_lent_reg_should_be_restored_before_callout)
{
  guint32 r3_seen = 0;

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      put_r3_callout_after_pc_relative_add, &r3_seen, NULL);

  INVOKE_THUMB_EXPECTING (GUM_NOTHING, thumb_lent_reg_read, 42);

  g_assert_cmpuint (r3_seen, ==, 42);
}

TESTCASE (thumb_lent_reg_should_be_restored_after_it_child_taken)
{
  if (!check_thumb2_support ())
    return;

  INVOKE_THUMB_EXPECTING (GUM_NOTHING, thumb_lent_reg_it_child_taken, 42);
}

TESTCASE (thumb_lent_reg_should_be_restored_after_it_child_not_taken)
{
  if (!check_thumb2_support ())
    return;

  INVOKE_THUMB_EXPECTING (GUM_NOTHING, thumb_lent_reg_it_child_not_taken,
      42);
}

TESTCASE (arm_insn_touching_all_scratch_regs_should_relocate)
{
  INVOKE_ARM_EXPECTING (GUM_NOTHING, arm_all_scratch_regs, 42);
}

static void
put_r3_callout_after_pc_relative_add (GumStalkerIterator * iterator,
                                      GumStalkerOutput * output,
                                      gpointer user_data)
{
  const cs_insn * insn;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    const cs_arm * arm = &insn->detail->arm;

    gum_stalker_iterator_keep (iterator);

    if (insn->id == ARM_INS_ADD && arm->op_count >= 2 &&
        arm->operands[1].type == ARM_OP_REG &&
        arm->operands[1].reg == ARM_REG_PC)
    {
      gum_stalker_iterator_put_callout (iterator, store_r3, user_data, NULL);
    }
  }
}

static void
store_r3 (GumCpuContext * cpu_context,
          gpointer user_data)
{
  guint32 * r3_seen = user_data;

  *r3_seen = cpu_context->r[3];
}

TESTCASE (custom_transformer)
{
  fixture->transformer = gum_stalker_transformer_make_from_callback (
      duplicate_adds, NULL, NULL);

  INVOKE_ARM_EXPECTING (GUM_NOTHING, arm_flat_code, 4);
}

static void
duplicate_adds (GumStalkerIterator * iterator,
                GumStalkerOutput * output,
                gpointer user_data)
{
  const cs_insn * insn;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    gum_stalker_iterator_keep (iterator);

    if (insn->id == ARM_INS_ADD)
      gum_arm_writer_put_bytes (output->writer.arm, insn->bytes, insn->size);
  }
}

TESTCASE (arm_callout)
{
  gpointer magic = GSIZE_TO_POINTER (0xbaadface);

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      transform_arm_return_value, magic, NULL);

  INVOKE_ARM_EXPECTING (GUM_NOTHING, arm_flat_code, 42);
}

static void
transform_arm_return_value (GumStalkerIterator * iterator,
                            GumStalkerOutput * output,
                            gpointer user_data)
{
  gpointer magic = user_data;
  const cs_insn * insn;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (is_arm_mov_pc_lr (insn->bytes, insn->size))
    {
      gum_stalker_iterator_put_callout (iterator, on_arm_ret, magic, NULL);
    }

    gum_stalker_iterator_keep (iterator);
  }
}

static void
on_arm_ret (GumCpuContext * cpu_context,
            gpointer user_data)
{
  gpointer magic = user_data;
  const guint8 * bytes = GSIZE_TO_POINTER (cpu_context->pc);

  g_assert_cmphex (GPOINTER_TO_SIZE (magic), ==, 0xbaadface);
  g_assert_cmpuint (cpu_context->r[0], ==, 2);
  g_assert_true (is_arm_mov_pc_lr (bytes, 4));

  cpu_context->r[0] = 42;
}

static gboolean
is_arm_mov_pc_lr (const guint8 * bytes,
                  gsize size)
{
  const guint8 mov_pc_lr[] = { 0x0e, 0xf0, 0xa0, 0xe1 };

  if (size != sizeof (mov_pc_lr))
    return FALSE;

  return memcmp (bytes, mov_pc_lr, size) == 0;
}

TESTCASE (thumb_callout)
{
  gpointer magic = GSIZE_TO_POINTER (0xfacef00d);

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      transform_thumb_return_value, magic, NULL);

  INVOKE_THUMB_EXPECTING (GUM_NOTHING, thumb_flat_code, 24);
}

static void
transform_thumb_return_value (GumStalkerIterator * iterator,
                              GumStalkerOutput * output,
                              gpointer user_data)
{
  gpointer magic = user_data;
  const cs_insn * insn;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (is_thumb_pop_pc (insn->bytes, insn->size))
    {
      gum_stalker_iterator_put_callout (iterator, on_thumb_ret, magic, NULL);
    }

    gum_stalker_iterator_keep (iterator);
  }
}

static void
on_thumb_ret (GumCpuContext * cpu_context,
              gpointer user_data)
{
  gpointer magic = user_data;
  const guint8 * bytes = GSIZE_TO_POINTER (cpu_context->pc);

  g_assert_cmphex (GPOINTER_TO_SIZE (magic), ==, 0xfacef00d);
  g_assert_cmpuint (cpu_context->r[0], ==, 2);
  g_assert_true (is_thumb_pop_pc (bytes, 2));

  cpu_context->r[0] = 24;
}

static gboolean
is_thumb_pop_pc (const guint8 * bytes,
                 gsize size)
{
  guint8 pop_pc[] = { 0x00, 0xbd };

  if (size != sizeof (pop_pc))
    return FALSE;

  return memcmp (bytes, pop_pc, size) == 0;
}

TESTCODE (thumb_flag_probes,
  0xf0, 0xb5, /* push {r4-r7, lr} */
  0x22, 0x22, /* movs r2, #0x22   */
  0x33, 0x23, /* movs r3, #0x33   */
  0x44, 0x24, /* movs r4, #0x44   */
  0x55, 0x25, /* movs r5, #0x55   */
  0x66, 0x26, /* movs r6, #0x66   */
  0x77, 0x27, /* movs r7, #0x77   */
  0xbe, 0x46, /* mov lr, r7       */
  0x00, 0x20, /* movs r0, #0      */
  0x01, 0x21, /* movs r1, #1      */
  0xc9, 0x07, /* lsls r1, r1, #31 */
  0x92, 0x42, /* cmp r2, r2       */
  0xc0, 0x46, /* mov r8, r8       */
  0xc9, 0x46, /* mov r9, r9       */
  0x9a, 0x42, /* cmp r2, r3       */
  0xc0, 0x46, /* mov r8, r8       */
  0xc9, 0x46, /* mov r9, r9       */
  0x88, 0x42, /* cmp r0, r1       */
  0xc0, 0x46, /* mov r8, r8       */
  0xc9, 0x46, /* mov r9, r9       */
  0x91, 0x42, /* cmp r1, r2       */
  0xc0, 0x46, /* mov r8, r8       */
  0xc9, 0x46, /* mov r9, r9       */
  0x70, 0x46, /* mov r0, lr       */
  0xf0, 0xbd, /* pop {r4-r7, pc}  */
);

typedef struct _ThumbFlagProbeState ThumbFlagProbeState;

struct _ThumbFlagProbeState
{
  guint n;
  GumCpuContext before;
};

TESTCASE (thumb_callout_should_preserve_flags_and_registers)
{
  ThumbFlagProbeState state = { 0, };

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      transform_thumb_flag_probes, &state, NULL);

  INVOKE_THUMB_EXPECTING (GUM_NOTHING, thumb_flag_probes, 0x77);
  g_assert_cmpuint (state.n, ==, 4);
}

TESTCASE (thumb1_callout_should_preserve_flags_and_registers)
{
  _gum_stalker_force_thumb1_code (fixture->stalker);

  test_arm_stalker_thumb_callout_should_preserve_flags_and_registers (fixture,
      data);
}

TESTCASE (absolute_thumb1_callout_should_preserve_flags_and_registers)
{
  _gum_stalker_force_thumb1_code (fixture->stalker);
  _gum_stalker_force_absolute_addressing (fixture->stalker);

  test_arm_stalker_thumb_callout_should_preserve_flags_and_registers (fixture,
      data);
}

static void
transform_thumb_flag_probes (GumStalkerIterator * iterator,
                             GumStalkerOutput * output,
                             gpointer user_data)
{
  const cs_insn * insn;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (insn->size == 2 && insn->bytes[1] == 0x46)
    {
      if (insn->bytes[0] == 0xc0)
      {
        gum_stalker_iterator_put_callout (iterator, on_thumb_flag_probe_before,
            user_data, NULL);
      }
      else if (insn->bytes[0] == 0xc9)
      {
        gum_stalker_iterator_put_callout (iterator, on_thumb_flag_probe_after,
            user_data, NULL);
      }
    }

    gum_stalker_iterator_keep (iterator);
  }
}

static void
on_thumb_flag_probe_before (GumCpuContext * cpu_context,
                            gpointer user_data)
{
  ThumbFlagProbeState * state = user_data;
  const guint32 expected_nzcv[] = { 0x6, 0x8, 0x9, 0x3 };

  g_assert_cmpuint (state->n, <, G_N_ELEMENTS (expected_nzcv));
  g_assert_cmphex (cpu_context->cpsr >> 28, ==, expected_nzcv[state->n]);
  g_assert_cmphex (cpu_context->lr, ==, 0x77);
  g_assert_cmphex (cpu_context->r[7], ==, 0x77);

  state->before = *cpu_context;
}

static void
on_thumb_flag_probe_after (GumCpuContext * cpu_context,
                           gpointer user_data)
{
  ThumbFlagProbeState * state = user_data;
  const GumCpuContext * before = &state->before;
  guint i;

  g_assert_cmphex (cpu_context->cpsr >> 28, ==, before->cpsr >> 28);
  g_assert_cmphex (cpu_context->sp, ==, before->sp);
  g_assert_cmphex (cpu_context->lr, ==, before->lr);
  for (i = 0; i != G_N_ELEMENTS (before->r); i++)
    g_assert_cmphex (cpu_context->r[i], ==, before->r[i]);
  g_assert_cmphex (cpu_context->r8, ==, before->r8);
  g_assert_cmphex (cpu_context->r9, ==, before->r9);
  g_assert_cmphex (cpu_context->r10, ==, before->r10);
  g_assert_cmphex (cpu_context->r11, ==, before->r11);
  g_assert_cmphex (cpu_context->r12, ==, before->r12);

  state->n++;
}

TESTCODE (arm_simple_call,
  0x04, 0xe0, 0x2d, 0xe5, /* push {lr}      */
  0x0d, 0x00, 0xa0, 0xe3, /* mov r0, 13     */
  0x00, 0x00, 0x00, 0xeb, /* bl bump_number */
  0x04, 0xf0, 0x9d, 0xe4, /* pop {pc}       */
  /* bump_number:                           */
  0x25, 0x00, 0x80, 0xe2, /* add r0, 37     */
  0x1e, 0xff, 0x2f, 0xe1, /* bx lr          */
);

TESTCASE (arm_transformer_should_be_able_to_replace_call_with_callout)
{
  fixture->transformer = gum_stalker_transformer_make_from_callback (
      replace_call_with_callout, NULL, NULL);

  INVOKE_ARM_EXPECTING (GUM_NOTHING, arm_simple_call, 0xc001);
}

static void
replace_call_with_callout (GumStalkerIterator * iterator,
                           GumStalkerOutput * output,
                           gpointer user_data)
{
  const cs_insn * insn;
  static int insn_num = 0;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (insn_num == 4)
      gum_stalker_iterator_put_callout (iterator, callout_set_cool, NULL, NULL);
    else
      gum_stalker_iterator_keep (iterator);
    insn_num++;
  }
}

TESTCODE (arm_simple_jumpout,
  0x0d, 0x00, 0xa0, 0xe3, /* mov r0, 13    */
  0xff, 0xff, 0xff, 0xea, /* b bump_number */
  /* bump_number:                          */
  0x25, 0x00, 0x80, 0xe2, /* add r0, 37    */
  0x1e, 0xff, 0x2f, 0xe1, /* bx lr         */
);

TESTCASE (arm_transformer_should_be_able_to_replace_jumpout_with_callout)
{
  fixture->transformer = gum_stalker_transformer_make_from_callback (
      replace_jumpout_with_callout, NULL, NULL);

  INVOKE_ARM_EXPECTING (GUM_EXEC, arm_simple_jumpout, 0xc001);
}

static void
replace_jumpout_with_callout (GumStalkerIterator * iterator,
                              GumStalkerOutput * output,
                              gpointer user_data)
{
  const cs_insn * insn;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (insn->id == ARM_INS_B)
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
  cpu_context->r[0] = 0xc001;
}

TESTCASE (arm_many_callouts_should_not_overflow_literal_pool)
{
  gint num_callouts = 0;
  guint32 * code;
  GumArmWriter cw;
  guint i;
  GumAddress func;

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      add_callout_for_every_instruction, &num_callouts, NULL);
  fixture->sink->mask = GUM_NOTHING;

  code = g_malloc ((MANY_CALLOUTS_INSN_COUNT + 1) * sizeof (guint32));
  gum_arm_writer_init (&cw, code);
  for (i = 0; i != MANY_CALLOUTS_INSN_COUNT; i++)
    gum_arm_writer_put_add_reg_u16 (&cw, ARM_REG_R0, 1);
  gum_arm_writer_put_ret (&cw);
  gum_arm_writer_flush (&cw);

  func = test_arm_stalker_fixture_dup_code (fixture, code,
      gum_arm_writer_offset (&cw));

  gum_arm_writer_clear (&cw);
  g_free (code);

  FOLLOW_AND_INVOKE (func);

  g_assert_cmpint (num_callouts, >=, MANY_CALLOUTS_INSN_COUNT);
}

TESTCASE (thumb_many_callouts_should_not_overflow_literal_pool)
{
  gint num_callouts = 0;
  guint16 * code;
  GumThumbWriter cw;
  guint i;
  GumAddress func;

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      add_callout_for_every_instruction, &num_callouts, NULL);
  fixture->sink->mask = GUM_NOTHING;

  code = g_malloc ((MANY_CALLOUTS_INSN_COUNT + 1) * sizeof (guint16));
  gum_thumb_writer_init (&cw, code);
  for (i = 0; i != MANY_CALLOUTS_INSN_COUNT; i++)
    gum_thumb_writer_put_instruction (&cw, 0x3001); /* adds r0, #1 */
  gum_thumb_writer_put_bx_reg (&cw, ARM_REG_LR);
  gum_thumb_writer_flush (&cw);

  func = test_arm_stalker_fixture_dup_code (fixture, (guint32 *) code,
      gum_thumb_writer_offset (&cw));

  gum_thumb_writer_clear (&cw);
  g_free (code);

  FOLLOW_AND_INVOKE (func + 1);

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

TESTCODE (arm_backpatched_loop,
  0x00, 0x00, 0xa0, 0xe3, /* mov r0, 0        */
  0x03, 0x10, 0xa0, 0xe3, /* mov r1, 3        */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, 1    */
  0x01, 0x10, 0x51, 0xe2, /* subs r1, r1, 1   */
  0xfc, 0xff, 0xff, 0x1a, /* bne -8           */
  0x1e, 0xff, 0x2f, 0xe1  /* bx lr            */
);

TESTCODE (thumb_backpatched_loop,
  0x00, 0x20,             /* movs r0, 0       */
  0x03, 0x21,             /* movs r1, 3       */
  0x01, 0x30,             /* adds r0, 1       */
  0x01, 0x39,             /* subs r1, 1       */
  0xfc, 0xd1,             /* bne -4           */
  0x70, 0x47              /* bx lr            */
);

TESTCASE (arm_backpatch_should_not_clobber_literals)
{
  test_backpatch_with_padding (fixture, CODE_START (arm_backpatched_loop),
      CODE_SIZE (arm_backpatched_loop), FALSE, 1100);
}

TESTCASE (thumb_backpatch_should_not_clobber_literals)
{
  test_backpatch_with_padding (fixture, CODE_START (thumb_backpatched_loop),
      CODE_SIZE (thumb_backpatched_loop), TRUE, 400);
}

static void
test_backpatch_with_padding (TestArmStalkerFixture * fixture,
                             const guint32 * code,
                             guint code_size,
                             gboolean thumb,
                             guint max_nops)
{
  const GumEventType masks[] = { GUM_NOTHING, GUM_EXEC };
  guint i, num_nops;

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  fixture->transformer = gum_stalker_transformer_make_from_callback (
      pad_conditional_branch, &num_nops, NULL);

  for (i = 0; i != G_N_ELEMENTS (masks); i++)
  {
    fixture->sink->mask = masks[i];

    for (num_nops = 0; num_nops != max_nops; num_nops++)
    {
      GumAddress func;

      func = test_arm_stalker_fixture_dup_code (fixture, code, code_size);

      g_assert_cmpuint (FOLLOW_AND_INVOKE (thumb ? func + 1 : func), ==, 3);
    }
  }
}

static void
pad_conditional_branch (GumStalkerIterator * iterator,
                        GumStalkerOutput * output,
                        gpointer user_data)
{
  const guint * num_nops = user_data;
  const cs_insn * insn;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (insn->id == ARM_INS_B && insn->detail->arm.cc != ARM_CC_AL)
    {
      guint i;

      for (i = 0; i != *num_nops; i++)
      {
        if (output->encoding == GUM_INSTRUCTION_SPECIAL)
          gum_thumb_writer_put_nop (output->writer.thumb);
        else
          gum_arm_writer_put_nop (output->writer.arm);
      }
    }

    gum_stalker_iterator_keep (iterator);
  }
}

TESTCASE (arm_backpatch_should_only_rewrite_a_link_literal)
{
  test_backpatch_rewriting_link_literals (fixture,
      CODE_START (arm_backpatched_loop), CODE_SIZE (arm_backpatched_loop),
      CS_MODE_ARM);
}

TESTCASE (thumb_backpatch_should_only_rewrite_a_link_literal)
{
  test_backpatch_rewriting_link_literals (fixture,
      CODE_START (thumb_backpatched_loop), CODE_SIZE (thumb_backpatched_loop),
      CS_MODE_THUMB);
}

TESTCASE (thumb1_backpatch_should_only_rewrite_a_link_literal)
{
  _gum_stalker_force_thumb1_code (fixture->stalker);

  test_arm_stalker_thumb_backpatch_should_only_rewrite_a_link_literal (fixture,
      data);
}

TESTCASE (absolute_thumb1_backpatch_should_only_rewrite_a_link_literal)
{
  _gum_stalker_force_thumb1_code (fixture->stalker);
  _gum_stalker_force_absolute_addressing (fixture->stalker);

  test_arm_stalker_thumb_backpatch_should_only_rewrite_a_link_literal (fixture,
      data);
}

static void
test_backpatch_rewriting_link_literals (TestArmStalkerFixture * fixture,
                                        const guint32 * code,
                                        guint code_size,
                                        cs_mode mode)
{
  GumAddress func;
  gint (* loop) (void);
  CodeSnapshot before, after;
  guint i;

  func = test_arm_stalker_fixture_dup_code (fixture, code, code_size);
  loop = GSIZE_TO_POINTER ((mode == CS_MODE_THUMB) ? func + 1 : func);

  gum_stalker_set_trust_threshold (fixture->stalker, 10);
  code_snapshot_init (&before, fixture, mode);
  code_snapshot_init (&after, fixture, mode);

  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));
  g_assert_cmpint (loop (), ==, 3);
  code_snapshot_take (&before);
  for (i = 0; i != 20; i++)
    g_assert_cmpint (loop (), ==, 3);
  code_snapshot_take (&after);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (count_rewritten_link_literals (&before, &after), !=, 0);

  code_snapshot_clear (&after);
  code_snapshot_clear (&before);
}

static void
code_snapshot_init (CodeSnapshot * self,
                    TestArmStalkerFixture * fixture,
                    cs_mode mode)
{
  self->stalker = fixture->stalker;
  self->thread_id = gum_process_get_current_thread_id ();
  self->mode = mode;
  self->ranges = g_array_new (FALSE, FALSE, sizeof (GumMemoryRange));
  self->copies = g_ptr_array_new_with_free_func (g_free);
}

static void
code_snapshot_clear (CodeSnapshot * self)
{
  g_ptr_array_unref (self->copies);
  g_array_free (self->ranges, TRUE);
}

static void
code_snapshot_take (CodeSnapshot * self)
{
  g_thread_join (g_thread_new ("code-snapshot", code_snapshot_collect, self));
}

static gpointer
code_snapshot_collect (gpointer data)
{
  CodeSnapshot * self = data;

  _gum_stalker_enumerate_code (self->stalker, self->thread_id, self->mode,
      code_snapshot_add_range, self);

  return NULL;
}

static gboolean
code_snapshot_add_range (const GumRangeDetails * details,
                         gpointer user_data)
{
  CodeSnapshot * self = user_data;
  const GumMemoryRange * range = details->range;

  g_array_append_val (self->ranges, *range);
  g_ptr_array_add (self->copies,
      g_memdup2 (GSIZE_TO_POINTER (range->base_address), range->size));

  return TRUE;
}

static guint
count_rewritten_link_literals (const CodeSnapshot * before,
                               const CodeSnapshot * after)
{
  guint n_literals = 0;
  guint i, j;

  for (i = 0; i != after->ranges->len; i++)
  {
    const GumMemoryRange * range =
        &g_array_index (after->ranges, GumMemoryRange, i);
    const guint8 * now = g_ptr_array_index (after->copies, i);

    for (j = 0; j != before->ranges->len; j++)
    {
      const GumMemoryRange * old_range =
          &g_array_index (before->ranges, GumMemoryRange, j);
      const guint8 * then = g_ptr_array_index (before->copies, j);
      gsize offset;

      if (old_range->base_address != range->base_address ||
          old_range->size != range->size)
      {
        continue;
      }

      for (offset = 0; offset != range->size; offset++)
      {
        gsize word_offset;

        if (now[offset] == then[offset])
          continue;

        word_offset = offset - ((range->base_address + offset) % 4);
        g_assert_cmpuint (word_offset, >=, 4);
        g_assert_true (is_link_site_at (then, word_offset - 4, after->mode));
        g_assert_true (is_link_site_at (now, word_offset - 4, after->mode));

        n_literals++;
        offset = word_offset + 3;
      }
    }
  }

  return n_literals;
}

static gboolean
is_link_site_at (const guint8 * code,
                 gsize offset,
                 cs_mode mode)
{
  static const guint8 arm_ldr_pc[] = { 0x04, 0xf0, 0x1f, 0xe5 };
  static const guint8 thumb_ldr_pc[] = { 0xdf, 0xf8, 0x00, 0xf0 };

  if (mode == CS_MODE_THUMB && memcmp (code + offset, thumb_ldr_pc, 4) == 0)
    return TRUE;

  return memcmp (code + offset, arm_ldr_pc, 4) == 0;
}

#define REROUTE_ROUNDS 1000
#define REROUTE_DEADLINE_SECONDS 60
#define REROUTE_RETRY_MSEC 100

TESTCODE (arm_reroute,
  0x01, 0x00, 0xa0, 0xe3, /* mov r0, 1        */
  0x1e, 0xff, 0x2f, 0xe1, /* bx lr            */
  0x02, 0x00, 0xa0, 0xe3, /* mov r0, 2        */
  0x1e, 0xff, 0x2f, 0xe1  /* bx lr            */
);

TESTCODE (thumb_reroute,
  0x01, 0x20,             /* movs r0, 1       */
  0x70, 0x47,             /* bx lr            */
  0x02, 0x20,             /* movs r0, 2       */
  0x70, 0x47              /* bx lr            */
);

TESTCASE (arm_entry_should_be_rerouted_while_executing)
{
  test_entry_rerouting_while_executing (fixture, CODE_START (arm_reroute),
      CODE_SIZE (arm_reroute), 8, CS_MODE_ARM);
}

TESTCASE (thumb_entry_should_be_rerouted_while_executing)
{
  test_entry_rerouting_while_executing (fixture, CODE_START (thumb_reroute),
      CODE_SIZE (thumb_reroute), 4, CS_MODE_THUMB);
}

static void
test_entry_rerouting_while_executing (TestArmStalkerFixture * fixture,
                                      const guint32 * code,
                                      guint code_size,
                                      guint replacement_offset,
                                      cs_mode mode)
{
  RerouteSpinner spinner = { 0, };
  GumAddress func;
  GThread * thread;
  CodeSnapshot snapshot;
  guint round;
  gint64 deadline;

  if (!gum_query_is_rwx_supported ())
  {
    g_print ("<skipping, code cannot be written while it runs> ");
    return;
  }

  func = test_arm_stalker_fixture_dup_code (fixture, code, code_size);
  if (mode == CS_MODE_THUMB)
    func |= 1;
  spinner.stalker = fixture->stalker;
  spinner.original = GSIZE_TO_POINTER (func);
  spinner.replacement = GSIZE_TO_POINTER (func + replacement_offset);

  thread = g_thread_new ("stalker-test-reroute-spinner", run_reroute_spinner,
      &spinner);
  while (spinner.thread_id == 0)
    g_usleep (1000);

  code_snapshot_init (&snapshot, fixture, mode);
  snapshot.thread_id = spinner.thread_id;
  code_snapshot_take (&snapshot);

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

  g_atomic_int_set (&spinner.stop, TRUE);
  g_thread_join (thread);

  g_assert_cmpuint (round, ==, REROUTE_ROUNDS);
  g_assert_cmpint (spinner.seen_other, ==, 0);

  if (mode == CS_MODE_THUMB)
  {
    g_assert_cmpint (
        count_entries_followed_by_frame_load (&snapshot) != 0, ==,
        _gum_stalker_generated_code_is_thread_agnostic ());
  }

  code_snapshot_clear (&snapshot);
}

static gboolean
reroute_and_await_sighting (RerouteSpinner * spinner,
                            RerouteFunc target,
                            volatile gint * sightings,
                            gint64 deadline)
{
  return route_and_await_sighting (spinner->stalker, spinner->thread_id,
      spinner->original, target, sightings, deadline);
}

static gboolean
route_and_await_sighting (GumStalker * stalker,
                          GumThreadId thread_id,
                          RerouteFunc original,
                          RerouteFunc target,
                          volatile gint * sightings,
                          gint64 deadline)
{
  gint previous = g_atomic_int_get (sightings);
  gint64 retry_at;

  _gum_stalker_route_entry (stalker, thread_id, original, target);
  retry_at = g_get_monotonic_time () + (REROUTE_RETRY_MSEC * 1000);

  while (g_atomic_int_get (sightings) == previous)
  {
    gint64 now = g_get_monotonic_time ();

    if (now >= deadline)
      break;

    /*
     * QEMU may retranslate the entry for the spinner's vCPU after invalidating
     * its translation but before performing our store, and then keeps running
     * the old code. Routing again makes it pick up the change.
     */
    if (now >= retry_at)
    {
      _gum_stalker_route_entry (stalker, thread_id, original, target);
      retry_at = now + (REROUTE_RETRY_MSEC * 1000);
    }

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

#define FIRST_ROUTE_FUNCTIONS 256

TESTCASE (arm_first_route_should_be_seen_while_executing)
{
  test_first_routes_while_executing (fixture, CODE_START (arm_reroute),
      CODE_SIZE (arm_reroute), 8, CS_MODE_ARM);
}

TESTCASE (thumb_first_route_should_be_seen_while_executing)
{
  test_first_routes_while_executing (fixture, CODE_START (thumb_reroute),
      CODE_SIZE (thumb_reroute), 4, CS_MODE_THUMB);
}

static void
test_first_routes_while_executing (TestArmStalkerFixture * fixture,
                                   const guint32 * code,
                                   guint code_size,
                                   guint replacement_offset,
                                   cs_mode mode)
{
  FirstRouteSpinner spinner = { 0, };
  guint8 * copies;
  GumAddress base, thumb_bit;
  GThread * thread;
  guint i;
  gint64 deadline;

  if (!gum_query_is_rwx_supported ())
  {
    g_print ("<skipping, code cannot be written while it runs> ");
    return;
  }

  copies = g_malloc (FIRST_ROUTE_FUNCTIONS * code_size);
  for (i = 0; i != FIRST_ROUTE_FUNCTIONS; i++)
    memcpy (copies + (i * code_size), code, code_size);
  base = test_arm_stalker_fixture_dup_code (fixture,
      (const guint32 *) copies, FIRST_ROUTE_FUNCTIONS * code_size);
  g_free (copies);

  thumb_bit = (mode == CS_MODE_THUMB) ? 1 : 0;
  spinner.stalker = fixture->stalker;
  spinner.originals = g_new (RerouteFunc, FIRST_ROUTE_FUNCTIONS);
  spinner.replacements = g_new (RerouteFunc, FIRST_ROUTE_FUNCTIONS);
  for (i = 0; i != FIRST_ROUTE_FUNCTIONS; i++)
  {
    GumAddress func = base + (i * code_size) + thumb_bit;

    spinner.originals[i] = GSIZE_TO_POINTER (func);
    spinner.replacements[i] = GSIZE_TO_POINTER (func + replacement_offset);
  }

  thread = g_thread_new ("stalker-test-first-route-spinner",
      run_first_route_spinner, &spinner);
  while (spinner.thread_id == 0)
    g_usleep (1000);

  deadline = g_get_monotonic_time () +
      (REROUTE_DEADLINE_SECONDS * G_USEC_PER_SEC);
  for (i = 0; i != FIRST_ROUTE_FUNCTIONS; i++)
  {
    gint previous;

    previous = g_atomic_int_get (&spinner.seen_original);
    g_atomic_int_set (&spinner.current, i);
    if (!await_first_route_sighting (&spinner.seen_original, previous + 1,
          deadline))
    {
      break;
    }

    if (!route_and_await_sighting (spinner.stalker, spinner.thread_id,
          spinner.originals[i], spinner.replacements[i],
          &spinner.seen_replacement, deadline))
    {
      break;
    }
  }

  g_atomic_int_set (&spinner.stop, TRUE);
  g_thread_join (thread);

  g_assert_cmpuint (i, ==, FIRST_ROUTE_FUNCTIONS);
  g_assert_cmpint (spinner.seen_other, ==, 0);

  g_free (spinner.replacements);
  g_free (spinner.originals);
}

static gboolean
await_first_route_sighting (volatile gint * sightings,
                            gint previous,
                            gint64 deadline)
{
  while (g_atomic_int_get (sightings) <= previous &&
      g_get_monotonic_time () < deadline)
  {
    g_thread_yield ();
  }

  return g_atomic_int_get (sightings) > previous;
}

static gpointer
run_first_route_spinner (gpointer data)
{
  FirstRouteSpinner * self = data;
  guint i;

  gum_stalker_follow_me (self->stalker, NULL, NULL);

  for (i = 0; i != FIRST_ROUTE_FUNCTIONS; i++)
  {
    self->originals[i] ();
    self->replacements[i] ();
  }
  self->thread_id = gum_process_get_current_thread_id ();

  while (!g_atomic_int_get (&self->stop))
  {
    switch (self->originals[g_atomic_int_get (&self->current)] ())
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

static guint
count_entries_followed_by_frame_load (const CodeSnapshot * snapshot)
{
  guint n = 0;
  guint i;

  for (i = 0; i != snapshot->ranges->len; i++)
  {
    const GumMemoryRange * range =
        &g_array_index (snapshot->ranges, GumMemoryRange, i);
    const guint16 * code = g_ptr_array_index (snapshot->copies, i);
    guint16 entry, next;

    if (range->size < 6)
      continue;

    entry = GUINT16_FROM_LE (code[0]);
    next = GUINT16_FROM_LE (code[1]);
    if ((entry == 0xbf00 || entry == 0xe7ff) &&
        ((next >> 11) >= 0x1d ||
         (next == 0x46c0 && GUINT16_FROM_LE (code[2]) == 0x4778)))
    {
      n++;
    }
  }

  return n;
}

TESTCODE (arm_callout_scratch_registers,
  0x40, 0x4a, 0x2d, 0xe9, /* push {r6, r9, r11, lr}  */
  0x00, 0x00, 0xa0, 0xe1, /* nop                     */
  0x03, 0x30, 0xa0, 0xe1, /* mov r3, r3              */
  0x48, 0x00, 0x2d, 0xe9, /* push {r3, r6}           */
  0x48, 0x00, 0xbd, 0xe8, /* pop {r3, r6}            */
  0x48, 0x02, 0x2d, 0xe9, /* push {r3, r6, r9}       */
  0x48, 0x02, 0xbd, 0xe8, /* pop {r3, r6, r9}        */
  0x04, 0x00, 0x9f, 0xe5, /* ldr r0, regs            */
  0x48, 0x0a, 0x80, 0xe8, /* stm r0, {r3, r6, r9, r11} */
  0x40, 0x8a, 0xbd, 0xe8, /* pop {r6, r9, r11, pc}   */

  /* regs:                                           */
  0x00, 0x00, 0x00, 0x00,
);

TESTCODE (thumb_callout_scratch_registers,
  0x40, 0xb5,             /* push {r6, lr}     */
  0x49, 0x46,             /* mov r1, r9        */
  0x5a, 0x46,             /* mov r2, r11       */
  0x06, 0xb4,             /* push {r1, r2}     */
  0xc0, 0x46,             /* mov r8, r8        */
  0x1b, 0x46,             /* mov r3, r3        */
  0x48, 0xb4,             /* push {r3, r6}     */
  0x48, 0xbc,             /* pop {r3, r6}      */
  0xc9, 0x46,             /* mov r9, r9        */
  0x05, 0x48,             /* ldr r0, regs      */
  0x03, 0x60,             /* str r3, [r0]      */
  0x46, 0x60,             /* str r6, [r0, #4]  */
  0x49, 0x46,             /* mov r1, r9        */
  0x81, 0x60,             /* str r1, [r0, #8]  */
  0x59, 0x46,             /* mov r1, r11       */
  0xc1, 0x60,             /* str r1, [r0, #12] */
  0x06, 0xbc,             /* pop {r1, r2}      */
  0x89, 0x46,             /* mov r9, r1        */
  0x93, 0x46,             /* mov r11, r2       */
  0x40, 0xbd,             /* pop {r6, pc}      */

  /* regs:                                     */
  0x00, 0x00, 0x00, 0x00,
);

TESTCASE (arm_callout_should_be_able_to_write_scratch_registers)
{
  GumAddress code = DUP_TESTCODE (arm_callout_scratch_registers);

  test_callout_writing_scratch_registers (fixture, code, code, 4, 40);
}

TESTCASE (thumb_callout_should_be_able_to_write_scratch_registers)
{
  GumAddress code = DUP_TESTCODE (thumb_callout_scratch_registers);

  test_callout_writing_scratch_registers (fixture, code, code + 1, 8, 40);
}

TESTCODE (thumb2_callout_scratch_registers,
  0x2d, 0xe9, 0x40, 0x4a, /* push.w {r6, r9, r11, lr} */
  0x00, 0xbf,             /* nop                     */
  0x1b, 0x46,             /* mov r3, r3              */
  0x48, 0xb4,             /* push {r3, r6}           */
  0x48, 0xbc,             /* pop {r3, r6}            */
  0x2d, 0xe9, 0x48, 0x02, /* push.w {r3, r6, r9}     */
  0xbd, 0xe8, 0x48, 0x02, /* pop.w {r3, r6, r9}      */
  0x02, 0x48,             /* ldr r0, regs            */
  0x80, 0xe8, 0x48, 0x0a, /* stm.w r0, {r3, r6, r9, r11} */
  0xbd, 0xe8, 0x40, 0x8a, /* pop.w {r6, r9, r11, pc} */
  0x00, 0xbf,             /* nop                     */

  /* regs:                                           */
  0x00, 0x00, 0x00, 0x00,
);

TESTCASE (thumb2_callout_should_be_able_to_write_scratch_registers)
{
  GumAddress code;

  if (!check_thumb2_support ())
    return;

  code = DUP_TESTCODE (thumb2_callout_scratch_registers);

  test_callout_writing_scratch_registers (fixture, code, code + 1, 4, 32);
}

static void
test_callout_writing_scratch_registers (TestArmStalkerFixture * fixture,
                                        GumAddress code,
                                        GumAddress func,
                                        guint callout_offset,
                                        guint regs_offset)
{
  guint32 regs[4] = { 0, };

  patch_code_pointer (code, regs_offset, GUM_ADDRESS (regs));

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      put_scratch_register_writing_callout,
      GSIZE_TO_POINTER (code + callout_offset), NULL);

  FOLLOW_AND_INVOKE (func);

  assert_scratch_registers_written (regs);
}

static void
put_scratch_register_writing_callout (GumStalkerIterator * iterator,
                                      GumStalkerOutput * output,
                                      gpointer user_data)
{
  const cs_insn * insn;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (insn->address == GPOINTER_TO_SIZE (user_data))
    {
      gum_stalker_iterator_put_callout (iterator, write_scratch_registers,
          NULL, NULL);
    }

    gum_stalker_iterator_keep (iterator);
  }
}

static void
write_scratch_registers (GumCpuContext * cpu_context,
                         gpointer user_data)
{
  cpu_context->r[3] = 0x33;
  cpu_context->r[6] = 0x66;
  cpu_context->r9 = 0x99;
  cpu_context->r11 = 0xbb;
}

TESTCODE (arm_call_probe_scratch_registers,
  0x40, 0x4a, 0x2d, 0xe9, /* push {r6, r9, r11, lr}  */
  0x00, 0x00, 0x00, 0xeb, /* bl probed               */
  0x40, 0x8a, 0xbd, 0xe8, /* pop {r6, r9, r11, pc}   */

  /* probed:                                         */
  0x03, 0x30, 0xa0, 0xe1, /* mov r3, r3              */
  0x48, 0x00, 0x2d, 0xe9, /* push {r3, r6}           */
  0x48, 0x00, 0xbd, 0xe8, /* pop {r3, r6}            */
  0x48, 0x02, 0x2d, 0xe9, /* push {r3, r6, r9}       */
  0x48, 0x02, 0xbd, 0xe8, /* pop {r3, r6, r9}        */
  0x04, 0x00, 0x9f, 0xe5, /* ldr r0, regs            */
  0x48, 0x0a, 0x80, 0xe8, /* stm r0, {r3, r6, r9, r11} */
  0x1e, 0xff, 0x2f, 0xe1, /* bx lr                   */

  /* regs:                                           */
  0x00, 0x00, 0x00, 0x00,
);

TESTCODE (thumb_call_probe_scratch_registers,
  0x40, 0xb5,             /* push {r6, lr}     */
  0x49, 0x46,             /* mov r1, r9        */
  0x5a, 0x46,             /* mov r2, r11       */
  0x06, 0xb4,             /* push {r1, r2}     */
  0x00, 0xf0, 0x04, 0xf8, /* bl probed         */
  0x06, 0xbc,             /* pop {r1, r2}      */
  0x89, 0x46,             /* mov r9, r1        */
  0x93, 0x46,             /* mov r11, r2       */
  0x40, 0xbd,             /* pop {r6, pc}      */

  /* probed:                                   */
  0x1b, 0x46,             /* mov r3, r3        */
  0x48, 0xb4,             /* push {r3, r6}     */
  0x48, 0xbc,             /* pop {r3, r6}      */
  0xc9, 0x46,             /* mov r9, r9        */
  0x03, 0x48,             /* ldr r0, regs      */
  0x03, 0x60,             /* str r3, [r0]      */
  0x46, 0x60,             /* str r6, [r0, #4]  */
  0x49, 0x46,             /* mov r1, r9        */
  0x81, 0x60,             /* str r1, [r0, #8]  */
  0x59, 0x46,             /* mov r1, r11       */
  0xc1, 0x60,             /* str r1, [r0, #12] */
  0x70, 0x47,             /* bx lr             */

  /* regs:                                     */
  0x00, 0x00, 0x00, 0x00,
);

TESTCASE (arm_call_probe_should_be_able_to_write_scratch_registers)
{
  GumAddress code = DUP_TESTCODE (arm_call_probe_scratch_registers);

  test_call_probe_writing_scratch_registers (fixture, code, code, code + 12,
      44);
}

TESTCASE (thumb_call_probe_should_be_able_to_write_scratch_registers)
{
  GumAddress code = DUP_TESTCODE (thumb_call_probe_scratch_registers);

  test_call_probe_writing_scratch_registers (fixture, code, code + 1,
      code + 20 + 1, 44);
}

static void
test_call_probe_writing_scratch_registers (TestArmStalkerFixture * fixture,
                                           GumAddress code,
                                           GumAddress func,
                                           GumAddress probe_target,
                                           guint regs_offset)
{
  guint32 regs[4] = { 0, };

  patch_code_pointer (code, regs_offset, GUM_ADDRESS (regs));

  gum_stalker_add_call_probe (fixture->stalker,
      GSIZE_TO_POINTER (probe_target), write_scratch_registers_from_probe,
      NULL, NULL);

  FOLLOW_AND_INVOKE (func);

  assert_scratch_registers_written (regs);
}

static void
write_scratch_registers_from_probe (GumCallDetails * details,
                                    gpointer user_data)
{
  write_scratch_registers (details->cpu_context, user_data);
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

  INVOKE_ARM_EXPECTING (GUM_NOTHING, arm_flat_code, 2);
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

  INVOKE_ARM_EXPECTING (GUM_NOTHING, arm_flat_code, 2);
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

  INVOKE_ARM_EXPECTING (GUM_NOTHING, arm_flat_code, 2);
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

  INVOKE_ARM_EXPECTING (GUM_NOTHING, arm_flat_code, 2);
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

  INVOKE_ARM_EXPECTING (GUM_NOTHING, arm_flat_code, 2);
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

  INVOKE_ARM_EXPECTING (GUM_NOTHING, arm_flat_code, 2);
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

TESTCODE (arm_test_is_finished,
  0x00, 0x00, 0xa0, 0xe3, /* mov r0, 0       */
  0x1e, 0xff, 0x2f, 0xe1, /* bx lr           */
);

TESTCODE (thumb_test_is_finished,
  0x00, 0x1a,             /* subs r0, r0, r0 */
  0x70, 0x47,             /* bx lr           */
);

TESTCASE (arm_invalidation_for_current_thread_should_be_supported)
{
  test_invalidation_for_current_thread_with_target (
      DUP_TESTCODE (arm_test_is_finished),
      fixture);
}

TESTCASE (thumb_invalidation_for_current_thread_should_be_supported)
{
  test_invalidation_for_current_thread_with_target (
      DUP_TESTCODE (thumb_test_is_finished) + 1,
      fixture);
}

static void
test_invalidation_for_current_thread_with_target (
    GumAddress target,
    TestArmStalkerFixture * fixture)
{
  gboolean (* test_is_finished) (void) = GSIZE_TO_POINTER (target);
  InvalidationTransformContext ctx;

  ctx.stalker = fixture->stalker;
  ctx.target_function = test_is_finished;
  ctx.n = 0;

  g_clear_object (&fixture->transformer);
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
          insn->address == (GPOINTER_TO_SIZE (ctx->target_function) & ~1);

      if (in_target_function && ctx->n == 0)
      {
        gum_stalker_iterator_put_callout (iterator,
            invalidate_after_three_calls, ctx, NULL);
      }
    }

    if (insn->id == ARM_INS_BX && in_target_function && ctx->n == 3)
    {
      if (output->encoding == GUM_INSTRUCTION_SPECIAL)
      {
        gum_thumb_writer_put_mov_reg_u8 (output->writer.thumb, ARM_REG_R0,
            TRUE);
      }
      else
      {
        gum_arm_writer_put_ldr_reg_address (output->writer.arm, ARM_REG_R0,
            TRUE);
      }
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

TESTCASE (arm_invalidation_for_specific_thread_should_be_supported)
{
  if (!check_thread_modification_support ())
    return;

  test_invalidation_for_specific_thread_with_target (
      DUP_TESTCODE (arm_test_is_finished),
      fixture);
}

TESTCASE (thumb_invalidation_for_specific_thread_should_be_supported)
{
  if (!check_thread_modification_support ())
    return;

  test_invalidation_for_specific_thread_with_target (
      DUP_TESTCODE (thumb_test_is_finished) + 1,
      fixture);
}

static gboolean
check_thread_modification_support (void)
{
  GThread * thread;
  gboolean done = FALSE;
  GumThreadId thread_id;
  gboolean supported;

  thread = create_sleeping_dummy_thread_sync (&done, &thread_id);

  supported = gum_process_modify_thread (thread_id, leave_thread_unmodified,
      NULL, GUM_MODIFY_THREAD_FLAGS_NONE);

  done = TRUE;
  g_thread_join (thread);

  if (!supported)
    g_test_skip ("Other threads cannot be modified here");

  return supported;
}

static void
leave_thread_unmodified (GumThreadId thread_id,
                         GumCpuContext * cpu_context,
                         gpointer user_data)
{
}

static void
test_invalidation_for_specific_thread_with_target (
    GumAddress target,
    TestArmStalkerFixture * fixture)
{
  gboolean (* test_is_finished) (void) = GSIZE_TO_POINTER (target);
  InvalidationTarget a, b;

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
                           TestArmStalkerFixture * fixture)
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
  gboolean (* test_is_finished) (void) = target->ctx.target_function;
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
          insn->address == (GPOINTER_TO_SIZE (ctx->target_function) & ~1);
      if (in_target_function)
        ctx->n++;
    }

    if (insn->id == ARM_INS_BX && in_target_function && ctx->n > 1)
    {
      if (output->encoding == GUM_INSTRUCTION_SPECIAL)
      {
        gum_thumb_writer_put_mov_reg_u8 (output->writer.thumb, ARM_REG_R0,
            TRUE);
      }
      else
      {
        gum_arm_writer_put_ldr_reg_address (output->writer.arm, ARM_REG_R0,
            TRUE);
      }
    }

    gum_stalker_iterator_keep (iterator);
  }
}

TESTCODE (arm_get_magic_number,
  0x2a, 0x00, 0xa0, 0xe3, /* mov r0, 42  */
  0x1e, 0xff, 0x2f, 0xe1, /* bx lr       */
);

TESTCODE (thumb_get_magic_number,
  0x2a, 0x20,             /* movs r0, 42 */
  0x70, 0x47,             /* bx lr       */
);

TESTCASE (arm_invalidation_should_allow_block_to_grow)
{
  test_invalidation_block_growth_with_target (
      DUP_TESTCODE (arm_get_magic_number),
      fixture);
}

TESTCASE (thumb_invalidation_should_allow_block_to_grow)
{
  test_invalidation_block_growth_with_target (
      DUP_TESTCODE (thumb_get_magic_number) + 1,
      fixture);
}

static void
test_invalidation_block_growth_with_target (GumAddress target,
                                            TestArmStalkerFixture * fixture)
{
  int (* get_magic_number) (void) = GSIZE_TO_POINTER (target);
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
          insn->address == (GPOINTER_TO_SIZE (ctx->target_function) & ~1);
    }

    if (insn->id == ARM_INS_BX && in_target_function)
    {
      guint increment_index;

      for (increment_index = 0; increment_index != ctx->n; increment_index++)
      {
        if (output->encoding == GUM_INSTRUCTION_SPECIAL)
        {
          gum_thumb_writer_put_add_reg_imm (output->writer.thumb, ARM_REG_R0,
              1);
        }
        else
        {
          gum_arm_writer_put_add_reg_u16 (output->writer.arm, ARM_REG_R0, 1);
        }
      }
    }

    gum_stalker_iterator_keep (iterator);
  }
}

TESTCASE (arm_invalidation_should_release_callouts_of_grown_block)
{
  test_invalidation_callout_release_with_target (
      DUP_TESTCODE (arm_get_magic_number),
      fixture);
}

TESTCASE (thumb_invalidation_should_release_callouts_of_grown_block)
{
  test_invalidation_callout_release_with_target (
      DUP_TESTCODE (thumb_get_magic_number) + 1,
      fixture);
}

static void
test_invalidation_callout_release_with_target (GumAddress target,
                                               TestArmStalkerFixture * fixture)
{
  int (* get_magic_number) (void) = GSIZE_TO_POINTER (target);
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
    if (i == 0 &&
        insn->address == (GPOINTER_TO_SIZE (ctx->target_function) & ~1))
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

#define SUM_MAGIC_NUMBERS_COUNT 10
#define CROSS_RANGE_FILLER_OFFSET 64
#define CROSS_RANGE_FILLER_STUBS 256
#define CROSS_RANGE_STUB_SIZE 8
#define CROSS_RANGE_PADDING 512

TESTCODE (arm_sum_magic_numbers,
  0x00, 0x00, 0xa0, 0xe3, /* mov r0, 0            */
  0x0a, 0x10, 0xa0, 0xe3, /* mov r1, 10           */
  0x02, 0x00, 0x00, 0xea, /* loop: b get_magic    */
  0x01, 0x10, 0x51, 0xe2, /* back: subs r1, r1, 1 */
  0xfc, 0xff, 0xff, 0x1a, /* bne loop             */
  0x1e, 0xff, 0x2f, 0xe1, /* bx lr                */
  0x2a, 0x00, 0x80, 0xe2, /* get_magic: add r0, r0, 42 */
  0xfa, 0xff, 0xff, 0xea  /* b back               */
);

TESTCODE (thumb_sum_magic_numbers,
  0x00, 0x20,             /* movs r0, 0           */
  0x0a, 0x21,             /* movs r1, 10          */
  0x03, 0xe0,             /* loop: b get_magic    */
  0x01, 0x39,             /* back: subs r1, 1     */
  0xfc, 0xd1,             /* bne loop             */
  0x70, 0x47,             /* bx lr                */
  0x00, 0xbf,             /* nop                  */
  0x2a, 0x30,             /* get_magic: adds r0, 42 */
  0xf9, 0xe7              /* b back               */
);

TESTCASE (arm_invalidation_should_apply_to_linked_block_repeatedly)
{
  test_linked_block_invalidation (fixture, CODE_START (arm_sum_magic_numbers),
      CODE_SIZE (arm_sum_magic_numbers), 24, CS_MODE_ARM);
}

TESTCASE (thumb_invalidation_should_apply_to_linked_block_repeatedly)
{
  test_linked_block_invalidation (fixture,
      CODE_START (thumb_sum_magic_numbers),
      CODE_SIZE (thumb_sum_magic_numbers), 14, CS_MODE_THUMB);
}

static void
test_linked_block_invalidation (TestArmStalkerFixture * fixture,
                                const guint32 * code,
                                guint code_size,
                                guint target_offset,
                                cs_mode mode)
{
  GumAddress func;
  gint (* sum_magic_numbers) (void);
  InvalidationTransformContext ctx;
  guint n;

  func = test_arm_stalker_fixture_dup_code (fixture, code, code_size);
  if (mode == CS_MODE_THUMB)
    func |= 1;
  sum_magic_numbers = GSIZE_TO_POINTER (func);

  ctx.stalker = fixture->stalker;
  ctx.target_function = GSIZE_TO_POINTER (func + target_offset);
  ctx.n = 0;

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      add_n_increments_before_branch, &ctx, NULL);

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);

  g_assert_cmpint (sum_magic_numbers (), ==, SUM_MAGIC_NUMBERS_COUNT * 42);

  for (n = 1; n != 20; n++)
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

static void
add_n_increments_before_branch (GumStalkerIterator * iterator,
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
          insn->address == (GPOINTER_TO_SIZE (ctx->target_function) & ~1);
    }

    if (insn->id == ARM_INS_B && in_target_function)
    {
      guint increment_index;

      for (increment_index = 0; increment_index != ctx->n; increment_index++)
      {
        if (output->encoding == GUM_INSTRUCTION_SPECIAL)
        {
          gum_thumb_writer_put_add_reg_imm (output->writer.thumb, ARM_REG_R0,
              1);
        }
        else
        {
          gum_arm_writer_put_add_reg_u16 (output->writer.arm, ARM_REG_R0, 1);
        }
      }
    }

    gum_stalker_iterator_keep (iterator);
  }
}

TESTCASE (arm_store_should_run_code_across_ranges)
{
  test_code_across_ranges (fixture, CODE_START (arm_sum_magic_numbers),
      CODE_SIZE (arm_sum_magic_numbers), 24, CS_MODE_ARM);
}

TESTCASE (thumb_store_should_run_code_across_ranges)
{
  test_code_across_ranges (fixture, CODE_START (thumb_sum_magic_numbers),
      CODE_SIZE (thumb_sum_magic_numbers), 14, CS_MODE_THUMB);
}

static void
test_code_across_ranges (TestArmStalkerFixture * fixture,
                         const guint32 * code,
                         guint code_size,
                         guint target_offset,
                         cs_mode mode)
{
  GumStalker * stalker = fixture->stalker;
  GumThreadId thread_id;
  guint8 * tpl;
  guint tpl_size, i, n_filled, ranges_before, ranges_after;
  GumAddress base, thumb_bit;
  gint (* sum_magic_numbers) (void);
  CrossRangeContext ctx;
  gint first, filler_sum, across, across_linked, early_stub, late_stub,
      early_stub_after_invalidation;

  tpl_size = CROSS_RANGE_FILLER_OFFSET +
      (CROSS_RANGE_FILLER_STUBS * CROSS_RANGE_STUB_SIZE);
  tpl = g_malloc0 (tpl_size);
  memcpy (tpl, code, code_size);
  for (i = 0; i != CROSS_RANGE_FILLER_STUBS; i++)
  {
    guint8 * stub = tpl + CROSS_RANGE_FILLER_OFFSET +
        (i * CROSS_RANGE_STUB_SIZE);

    if (mode == CS_MODE_THUMB)
    {
      const guint16 insns[] = {
        GUINT16_TO_LE (0x3001), /* adds r0, 1 */
        GUINT16_TO_LE (0x4770), /* bx lr      */
      };
      memcpy (stub, insns, sizeof (insns));
    }
    else
    {
      const guint32 insns[] = {
        GUINT32_TO_LE (0xe2800001), /* add r0, r0, 1 */
        GUINT32_TO_LE (0xe12fff1e), /* bx lr         */
      };
      memcpy (stub, insns, sizeof (insns));
    }
  }
  base = test_arm_stalker_fixture_dup_code (fixture, (const guint32 *) tpl,
      tpl_size);
  g_free (tpl);

  thumb_bit = (mode == CS_MODE_THUMB) ? 1 : 0;
  sum_magic_numbers = GSIZE_TO_POINTER (base | thumb_bit);

  ctx.invalidation.stalker = stalker;
  ctx.invalidation.target_function =
      GSIZE_TO_POINTER ((base + target_offset) | thumb_bit);
  ctx.invalidation.n = 0;
  ctx.filler_start = base + CROSS_RANGE_FILLER_OFFSET;
  ctx.filler_end = base + tpl_size;

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      pad_filler_and_add_increments, &ctx, NULL);
  thread_id = gum_process_get_current_thread_id ();

  gum_stalker_set_trust_threshold (stalker, 0);
  gum_stalker_follow_me (stalker, fixture->transformer, NULL);

  first = sum_magic_numbers ();
  early_stub = cross_range_call_stub (&ctx, 0, thumb_bit, 0);
  ranges_before = _gum_stalker_count_code_ranges (stalker, thread_id);

  filler_sum = 0;
  for (n_filled = 1;
      n_filled != CROSS_RANGE_FILLER_STUBS - 1 &&
      _gum_stalker_count_code_ranges (stalker, thread_id) == 1;
      n_filled++)
  {
    filler_sum += cross_range_call_stub (&ctx, n_filled, thumb_bit, 0);
  }
  ranges_after = _gum_stalker_count_code_ranges (stalker, thread_id);
  late_stub = cross_range_call_stub (&ctx, n_filled, thumb_bit, 0);

  ctx.invalidation.n = 1;
  gum_stalker_invalidate (stalker, ctx.invalidation.target_function);
  across = sum_magic_numbers ();
  across_linked = sum_magic_numbers ();

  gum_stalker_invalidate (stalker, GSIZE_TO_POINTER (ctx.filler_start |
      thumb_bit));
  early_stub_after_invalidation =
      cross_range_call_stub (&ctx, 0, thumb_bit, 0);

  gum_stalker_unfollow_me (stalker);

  g_assert_cmpint (first, ==, SUM_MAGIC_NUMBERS_COUNT * 42);
  g_assert_cmpint (early_stub, ==, 1);
  g_assert_cmpuint (ranges_before, ==, 1);
  g_assert_cmpuint (ranges_after, ==, 2);
  g_assert_cmpint (filler_sum, ==, n_filled - 1);
  g_assert_cmpint (late_stub, ==, 1);
  g_assert_cmpint (across, ==, SUM_MAGIC_NUMBERS_COUNT * (42 + 1));
  g_assert_cmpint (across_linked, ==, SUM_MAGIC_NUMBERS_COUNT * (42 + 1));
  g_assert_cmpint (early_stub_after_invalidation, ==, 1);
}

static gint
cross_range_call_stub (CrossRangeContext * ctx,
                       guint index,
                       GumAddress thumb_bit,
                       gint value)
{
  gint (* stub) (gint value) = GSIZE_TO_POINTER (
      (ctx->filler_start + (index * CROSS_RANGE_STUB_SIZE)) | thumb_bit);

  return stub (value);
}

static void
pad_filler_and_add_increments (GumStalkerIterator * iterator,
                               GumStalkerOutput * output,
                               gpointer user_data)
{
  CrossRangeContext * ctx = user_data;
  InvalidationTransformContext * inv = &ctx->invalidation;
  guint i;
  const cs_insn * insn;
  gboolean in_target_function = FALSE;

  for (i = 0; gum_stalker_iterator_next (iterator, &insn); i++)
  {
    if (i == 0)
    {
      in_target_function =
          insn->address == (GPOINTER_TO_SIZE (inv->target_function) & ~1);

      if (insn->address >= ctx->filler_start &&
          insn->address < ctx->filler_end)
      {
        guint padding;

        for (padding = 0; padding != CROSS_RANGE_PADDING; padding++)
        {
          if (output->encoding == GUM_INSTRUCTION_SPECIAL)
            gum_thumb_writer_put_nop (output->writer.thumb);
          else
            gum_arm_writer_put_nop (output->writer.arm);
        }
      }
    }

    if (insn->id == ARM_INS_B && in_target_function)
    {
      guint increment_index;

      for (increment_index = 0; increment_index != inv->n; increment_index++)
      {
        if (output->encoding == GUM_INSTRUCTION_SPECIAL)
        {
          gum_thumb_writer_put_add_reg_imm (output->writer.thumb, ARM_REG_R0,
              1);
        }
        else
        {
          gum_arm_writer_put_add_reg_u16 (output->writer.arm, ARM_REG_R0, 1);
        }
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

TESTCODE (arm_jump_to_magic_number,
  0x00, 0xf0, 0x20, 0xe3, /* nop         */
  0xff, 0xff, 0xff, 0xea, /* b next      */
  0x2a, 0x00, 0xa0, 0xe3, /* mov r0, 42  */
  0x1e, 0xff, 0x2f, 0xe1, /* bx lr       */
);

TESTCODE (thumb_jump_to_magic_number,
  0xc0, 0x46,             /* mov r8, r8  */
  0xff, 0xe7,             /* b next      */
  0x2a, 0x20,             /* movs r0, 42 */
  0x70, 0x47,             /* bx lr       */
);

TESTCASE (arm_invalidation_should_leave_next_block_intact)
{
  GumAddress code = DUP_TESTCODE (arm_jump_to_magic_number);

  test_invalidation_of_block_before (code, code + 8, fixture);
}

TESTCASE (thumb_invalidation_should_leave_next_block_intact)
{
  GumAddress code = DUP_TESTCODE (thumb_jump_to_magic_number);

  test_invalidation_of_block_before (code + 1, code + 4 + 1, fixture);
}

static void
test_invalidation_of_block_before (GumAddress target,
                                   GumAddress next_target,
                                   TestArmStalkerFixture * fixture)
{
  int (* jump_to_magic_number) (void) = GSIZE_TO_POINTER (target);
  int (* get_magic_number) (void) = GSIZE_TO_POINTER (next_target);

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);

  g_assert_cmpint (jump_to_magic_number (), ==, 42);

  gum_stalker_invalidate (fixture->stalker, jump_to_magic_number);
  g_assert_cmpint (get_magic_number (), ==, 42);

  gum_stalker_unfollow_me (fixture->stalker);
}

TESTCASE (invalidation_should_leave_pending_return_intact)
{
  BlockingCallLoop loop;

  if (!check_thread_modification_support ())
    return;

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
                          TestArmStalkerFixture * fixture)
{
  self->fixture = fixture;
  self->thread_id = 0;
  self->stop = FALSE;
  self->followed = FALSE;
  self->iterations = 0;
  self->target_runs = 0;
  self->compilations = 0;
  self->armed = FALSE;
  self->entered = FALSE;
  self->released = FALSE;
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
  self->armed = TRUE;

  while (!self->entered)
    g_usleep (1000);

  self->armed = FALSE;
}

static void
blocking_call_loop_release (BlockingCallLoop * self)
{
  self->released = TRUE;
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
  GumThumbWriter cw;
  const gchar * wait_lbl = "wait";
  const gchar * done_lbl = "done";

  page_size = gum_query_page_size ();
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  gum_thumb_writer_init (&cw, code);

  gum_thumb_writer_put_push_regs (&cw, 2, ARM_REG_R0, ARM_REG_R1);
  gum_thumb_writer_put_ldr_reg_address (&cw, ARM_REG_R0,
      GUM_ADDRESS (self));
  gum_thumb_writer_put_ldr_reg_reg_offset (&cw, ARM_REG_R1, ARM_REG_R0,
      G_STRUCT_OFFSET (BlockingCallLoop, armed));
  gum_thumb_writer_put_cbz_reg_label (&cw, ARM_REG_R1, done_lbl);
  gum_thumb_writer_put_str_reg_reg_offset (&cw, ARM_REG_R1, ARM_REG_R0,
      G_STRUCT_OFFSET (BlockingCallLoop, entered));
  gum_thumb_writer_put_label (&cw, wait_lbl);
  gum_thumb_writer_put_ldr_reg_reg_offset (&cw, ARM_REG_R1, ARM_REG_R0,
      G_STRUCT_OFFSET (BlockingCallLoop, released));
  gum_thumb_writer_put_cbnz_reg_label (&cw, ARM_REG_R1, done_lbl);
  gum_thumb_writer_put_b_label (&cw, wait_lbl);
  gum_thumb_writer_put_label (&cw, done_lbl);
  gum_thumb_writer_put_pop_regs (&cw, 2, ARM_REG_R0, ARM_REG_R1);
  gum_thumb_writer_put_bx_reg (&cw, ARM_REG_LR);

  gum_thumb_writer_flush (&cw);
  gum_memory_mark_code (code, gum_thumb_writer_offset (&cw));
  gum_thumb_writer_clear (&cw);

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
  const GumAddress blocker = GUM_ADDRESS (self->blocker) | 1;
  guint i;
  const cs_insn * insn;

  for (i = 0; gum_stalker_iterator_next (iterator, &insn); i++)
  {
    if (i == 0 && insn->address ==
        (GUM_ADDRESS (blocking_call_target) & ~G_GUINT64_CONSTANT (1)))
    {
      if (output->encoding == GUM_INSTRUCTION_SPECIAL)
      {
        GumThumbWriter * cw = output->writer.thumb;

        gum_thumb_writer_put_sub_reg_imm (cw, ARM_REG_SP, GUM_RED_ZONE_SIZE);
        gum_thumb_writer_put_push_regs (cw, 2, ARM_REG_R0, ARM_REG_LR);
        gum_thumb_writer_put_ldr_reg_address (cw, ARM_REG_R0, blocker);
        gum_thumb_writer_put_blx_reg (cw, ARM_REG_R0);
        gum_thumb_writer_put_pop_regs (cw, 2, ARM_REG_R0, ARM_REG_LR);
        gum_thumb_writer_put_add_reg_imm (cw, ARM_REG_SP, GUM_RED_ZONE_SIZE);
      }
      else
      {
        GumArmWriter * cw = output->writer.arm;

        gum_arm_writer_put_sub_reg_reg_imm (cw, ARM_REG_SP, ARM_REG_SP,
            GUM_RED_ZONE_SIZE);
        gum_arm_writer_put_push_regs (cw, 2, ARM_REG_R0, ARM_REG_LR);
        gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_R0, blocker);
        gum_arm_writer_put_blx_reg (cw, ARM_REG_R0);
        gum_arm_writer_put_pop_regs (cw, 2, ARM_REG_R0, ARM_REG_LR);
        gum_arm_writer_put_add_reg_reg_imm (cw, ARM_REG_SP, ARM_REG_SP,
            GUM_RED_ZONE_SIZE);
      }

      self->compilations++;
    }

    gum_stalker_iterator_keep (iterator);
  }
}

TESTCODE (arm_branch_if_equal,
  0x00, 0x00, 0xa0, 0xe3, /* mov r0, 0    */
  0x00, 0x00, 0x50, 0xe3, /* cmp r0, 0    */
  0x01, 0x00, 0x00, 0x0a, /* beq taken    */
  0x01, 0x00, 0xa0, 0xe3, /* mov r0, 1    */
  0x1e, 0xff, 0x2f, 0xe1, /* bx lr        */
  /* taken:                               */
  0x02, 0x00, 0xa0, 0xe3, /* mov r0, 2    */
  0x1e, 0xff, 0x2f, 0xe1, /* bx lr        */
);

TESTCODE (arm_branch_if_not_equal,
  0x00, 0x00, 0xa0, 0xe3, /* mov r0, 0    */
  0x00, 0x00, 0x50, 0xe3, /* cmp r0, 0    */
  0x01, 0x00, 0x00, 0x1a, /* bne taken    */
  0x01, 0x00, 0xa0, 0xe3, /* mov r0, 1    */
  0x1e, 0xff, 0x2f, 0xe1, /* bx lr        */
  /* taken:                               */
  0x02, 0x00, 0xa0, 0xe3, /* mov r0, 2    */
  0x1e, 0xff, 0x2f, 0xe1, /* bx lr        */
);

TESTCODE (thumb_branch_if_equal,
  0x00, 0x20,             /* movs r0, 0   */
  0x00, 0x28,             /* cmp r0, 0    */
  0x01, 0xd0,             /* beq taken    */
  0x01, 0x20,             /* movs r0, 1   */
  0x70, 0x47,             /* bx lr        */
  /* taken:                               */
  0x02, 0x20,             /* movs r0, 2   */
  0x70, 0x47,             /* bx lr        */
);

TESTCODE (thumb_branch_if_not_equal,
  0x00, 0x20,             /* movs r0, 0   */
  0x00, 0x28,             /* cmp r0, 0    */
  0x01, 0xd1,             /* bne taken    */
  0x01, 0x20,             /* movs r0, 1   */
  0x70, 0x47,             /* bx lr        */
  /* taken:                               */
  0x02, 0x20,             /* movs r0, 2   */
  0x70, 0x47,             /* bx lr        */
);

TESTCASE (arm_conditional_branch_can_be_forced)
{
  test_forced_branch (fixture, DUP_TESTCODE (arm_branch_if_equal), 8, 4, 20,
      TRUE);
  test_forced_branch (fixture, DUP_TESTCODE (arm_branch_if_not_equal), 8, 4,
      20, FALSE);
}

TESTCASE (thumb_conditional_branch_can_be_forced)
{
  test_forced_branch (fixture, DUP_TESTCODE (thumb_branch_if_equal) + 1, 4, 2,
      10, TRUE);
  test_forced_branch (fixture, DUP_TESTCODE (thumb_branch_if_not_equal) + 1, 4,
      2, 10, FALSE);
}

static void
test_forced_branch (TestArmStalkerFixture * fixture,
                    GumAddress code,
                    gsize branch_offset,
                    gsize branch_size,
                    gsize taken_offset,
                    gboolean taken_naturally)
{
  int (* func) (void) = GSIZE_TO_POINTER (code);
  GumAddress thumb_bit = code & 1;
  GumAddress start = code & ~1;
  GumAddress branch = start + branch_offset;
  BranchForcingContext ctx;
  guint i;

  g_assert_cmpint (func (), ==, taken_naturally ? 2 : 1);

  ctx.branch = branch;
  ctx.target = GSIZE_TO_POINTER ((taken_naturally
      ? branch + branch_size
      : start + taken_offset) | thumb_bit);
  ctx.num_target_blocks = 0;

  g_clear_object (&fixture->transformer);
  fixture->transformer = gum_stalker_transformer_make_from_callback (
      force_branch, &ctx, NULL);

  gum_stalker_follow_me (fixture->stalker, fixture->transformer, NULL);
  for (i = 0; i != 3; i++)
    g_assert_cmpint (func (), ==, taken_naturally ? 1 : 2);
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
    if (i == 0 && insn->address == (GUM_ADDRESS (ctx->target) & ~1))
      ctx->num_target_blocks++;

    if (insn->address == ctx->branch)
    {
      gum_stalker_iterator_put_chaining_jump (iterator, ctx->target);
      continue;
    }

    gum_stalker_iterator_keep (iterator);
  }
}

TESTCODE (thumb_it_block_with_narrow_add,
  0x88, 0x42,             /* cmp r0, r1       */
  0x88, 0xbf,             /* it hi            */
  0xc0, 0x1c,             /* addhi r0, r0, 3  */
  0x00, 0xd9,             /* bls done         */
  0x64, 0x30,             /* adds r0, 100     */
  /* done:                                    */
  0x70, 0x47,             /* bx lr            */
);

TESTCASE (thumb_it_block_child_should_leave_flags_intact)
{
  GumAddress code = DUP_TESTCODE (thumb_it_block_with_narrow_add);
  gint (* add_unless_lower_or_same) (gint a, gint b) =
      GSIZE_TO_POINTER (code + 1);
  gint native, followed;

  if (!check_thumb2_support ())
    return;

  native = add_unless_lower_or_same (5, 1);

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);
  followed = add_unless_lower_or_same (5, 1);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpint (native, ==, 108);
  g_assert_cmpint (followed, ==, 108);
}

TESTCODE (thumb_it_block_with_wide_adds,
  0x88, 0x42,             /* cmp r0, r1         */
  0x88, 0xbf,             /* it hi              */
  0x10, 0xf1, 0x03, 0x00, /* addshi.w r0, r0, 3 */
  0x00, 0xd9,             /* bls done           */
  0x64, 0x30,             /* adds r0, 100       */
  /* done:                                      */
  0x70, 0x47,             /* bx lr              */
);

TESTCASE (thumb_it_block_child_should_be_able_to_set_flags)
{
  GumAddress code = DUP_TESTCODE (thumb_it_block_with_wide_adds);
  gint (* add_unless_carry_clear) (gint a, gint b) =
      GSIZE_TO_POINTER (code + 1);
  gint native, followed;

  if (!check_thumb2_support ())
    return;

  native = add_unless_carry_clear (5, 1);

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);
  followed = add_unless_carry_clear (5, 1);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpint (native, ==, 8);
  g_assert_cmpint (followed, ==, 8);
}

TESTCODE (thumb_it_block_with_compare,
  0x00, 0x28,             /* cmp r0, 0          */
  0x1c, 0xbf,             /* itt ne             */
  0x88, 0x42,             /* cmpne r0, r1       */
  0x07, 0x20,             /* movne r0, 7        */
  0x70, 0x47,             /* bx lr              */
);

TESTCASE (thumb_it_block_child_should_see_flags_set_by_compare)
{
  GumAddress code = DUP_TESTCODE (thumb_it_block_with_compare);
  gint (* seven_unless_zero_or_equal) (gint a, gint b) =
      GSIZE_TO_POINTER (code + 1);
  gint native, followed;

  if (!check_thumb2_support ())
    return;

  native = seven_unless_zero_or_equal (5, 5);

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);
  followed = seven_unless_zero_or_equal (5, 5);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpint (native, ==, 5);
  g_assert_cmpint (followed, ==, 5);
}

TESTCODE (thumb_it_block_with_flag_setting_sibling,
  0x00, 0x28,             /* cmp r0, 0          */
  0x0c, 0xbf,             /* ite eq             */
  0x10, 0xf1, 0x01, 0x00, /* addseq.w r0, r0, 1 */
  0x07, 0x20,             /* movne r0, 7        */
  0x70, 0x47,             /* bx lr              */
);

TESTCASE (thumb_it_block_child_should_see_flags_set_by_sibling)
{
  GumAddress code = DUP_TESTCODE (thumb_it_block_with_flag_setting_sibling);
  gint (* increment_then_seven) (gint a) = GSIZE_TO_POINTER (code + 1);
  gint native, followed;

  if (!check_thumb2_support ())
    return;

  native = increment_then_seven (0);

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);
  followed = increment_then_seven (0);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpint (native, ==, 7);
  g_assert_cmpint (followed, ==, 7);
}

static gboolean check_arm_exclusives_support (void);

TESTCODE (arm_ldrex_strex,
  0x44, 0x00, 0x9f, 0xe5, /* ldr r0, [pointer_to_value] */
  /* retry:                                             */
  0x9f, 0x1f, 0x90, 0xe1, /* ldrex r1, [r0]             */
  0x01, 0x00, 0x51, 0xe3, /* cmp r1, 1                  */
  0x0b, 0x00, 0x00, 0x0a, /* beq nope                   */
  0x02, 0x00, 0x51, 0xe3, /* cmp r1, 2                  */
  0x09, 0x00, 0x00, 0x0a, /* beq nope                   */
  0x03, 0x00, 0x51, 0xe3, /* cmp r1, 3                  */
  0x07, 0x00, 0x00, 0x0a, /* beq nope                   */
  0x04, 0x00, 0x51, 0xe3, /* cmp r1, 4                  */
  0x05, 0x00, 0x00, 0x0a, /* beq nope                   */
  0x01, 0x10, 0x81, 0xe2, /* add r1, r1, 1              */
  0x91, 0x2f, 0x80, 0xe1, /* strex r2, r1, [r0]         */
  0x00, 0x00, 0x52, 0xe3, /* cmp r2, 0                  */
  0xf2, 0xff, 0xff, 0x1a, /* bne retry                  */
  0x01, 0x00, 0xa0, 0xe3, /* mov r0, 1                  */
  0x1e, 0xff, 0x2f, 0xe1, /* bx lr                      */
  /* nope:                                              */
  0x1f, 0xf0, 0x7f, 0xf5, /* clrex                      */
  0x00, 0x00, 0xa0, 0xe3, /* mov r0, 0                  */
  0x1e, 0xff, 0x2f, 0xe1, /* bx lr                      */
  /* pointer_to_value:                                  */
  0x11, 0x22, 0x33, 0x44,
);

TESTCASE (arm_exclusive_load_store_should_not_be_disturbed)
{
  guint32 code[CODE_SIZE (arm_ldrex_strex) / sizeof (guint32)], val;
  gint num_cmp_callouts;

  if (!check_arm_exclusives_support ())
    return;

  memcpy (code, arm_ldrex_strex, CODE_SIZE (arm_ldrex_strex));
  code[G_N_ELEMENTS (code) - 1] = GPOINTER_TO_SIZE (&val);

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      insert_callout_after_cmp, &num_cmp_callouts, NULL);

  val = 5;
  num_cmp_callouts = 0;
  INVOKE_ARM_EXPECTING (GUM_EXEC, code, 1);
  g_assert_cmpint (val, ==, 6);
  g_assert_cmpint (num_cmp_callouts, ==, 4);

  g_assert_cmpuint (fixture->sink->events->length, ==, 19);
}

static gboolean
check_arm_exclusives_support (void)
{
  static const guint32 probe_code[] = {
    GUINT32_TO_LE (0xe1901f9f), /* ldrex r1, [r0]     */
    GUINT32_TO_LE (0xe1802f91), /* strex r2, r1, [r0] */
    GUINT32_TO_LE (0xf57ff01f), /* clrex              */
    GUINT32_TO_LE (0xe12fff1e), /* bx lr              */
  };
  gsize page_size;
  gpointer code;
  void (* probe) (guint32 * val);
  guint32 val;
  GumExceptor * exceptor;
  GumExceptorScope scope;
  gboolean supported;

  page_size = gum_query_page_size ();
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  memcpy (code, probe_code, sizeof (probe_code));
  gum_memory_mark_code (code, sizeof (probe_code));
  probe = GUM_POINTER_TO_FUNCPTR (void (*) (guint32 *), code);

  exceptor = gum_exceptor_obtain ();

  if (gum_exceptor_try (exceptor, &scope))
  {
    probe (&val);
  }

  supported = !gum_exceptor_catch (exceptor, &scope);

  g_object_unref (exceptor);
  gum_memory_free (code, page_size);

  if (!supported)
    g_test_skip ("CPU lacks LDREX, STREX or CLREX");

  return supported;
}

TESTCODE (thumb_ldrex_strex,
  0x0c, 0x48,             /* ldr r0, [pointer_to_value] */
  /* retry:                                             */
  0x50, 0xe8, 0x00, 0x1f, /* ldrex r1, [r0]             */
  0x01, 0x29,             /* cmp r1, 1                  */
  0x0e, 0xd0,             /* beq nope                   */
  0x02, 0x29,             /* cmp r1, 2                  */
  0x0c, 0xd0,             /* beq nope                   */
  0x03, 0x29,             /* cmp r1, 3                  */
  0x0a, 0xd0,             /* beq nope                   */
  0x04, 0x29,             /* cmp r1, 4                  */
  0x08, 0xd0,             /* beq nope                   */
  0x01, 0xf1, 0x01, 0x01, /* add.w r1, r1, 1            */
  0x40, 0xe8, 0x00, 0x12, /* strex r2, r1, [r0]         */
  0x00, 0x2a,             /* cmp r2, 0                  */
  0xef, 0xd1,             /* bne retry                  */
  0x4f, 0xf0, 0x01, 0x00, /* mov.w r0, 1                */
  0x70, 0x47,             /* bx lr                      */
  /* nope:                                              */
  0xbf, 0xf3, 0x2f, 0x8f, /* clrex                      */
  0x4f, 0xf0, 0x00, 0x00, /* mov.w r0, 0                */
  0x70, 0x47,             /* bx lr                      */
  0x00, 0x00,             /* <alignment padding>        */
  /* pointer_to_value:                                  */
  0x11, 0x22, 0x33, 0x44,
);

TESTCASE (thumb_exclusive_load_store_should_not_be_disturbed)
{
  guint32 code[CODE_SIZE (thumb_ldrex_strex) / sizeof (guint32)], val;
  gint num_cmp_callouts;

  if (!check_thumb2_support ())
    return;

  memcpy (code, thumb_ldrex_strex, CODE_SIZE (thumb_ldrex_strex));
  code[G_N_ELEMENTS (code) - 1] = GPOINTER_TO_SIZE (&val);

  fixture->transformer = gum_stalker_transformer_make_from_callback (
      insert_callout_after_cmp, &num_cmp_callouts, NULL);

  val = 5;
  num_cmp_callouts = 0;
  INVOKE_THUMB_EXPECTING (GUM_EXEC, code, 1);
  g_assert_cmpint (val, ==, 6);
  g_assert_cmpint (num_cmp_callouts, ==, 4);

  g_assert_cmpuint (fixture->sink->events->length, ==, 19);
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

    if (insn->id == ARM_INS_CMP && access == GUM_MEMORY_ACCESS_OPEN)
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
#endif

  if (!check_thread_modification_support ())
    return;

#ifdef HAVE_LINUX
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

#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE

#define SHARING_WORKLOAD_ITERATIONS 1000
#define SHARING_CHURN_THREAD_COUNT 6
#define SHARING_CHURN_ROUNDS 120
#define SPINNER_LEAF_COUNT 64
#define SPINNER_ROUNDS 200
#define SPINNER_IC_TARGET_COUNT 8
#define SPINNER_BODY_LENGTH 64
#define SPINNER_DEADLINE_SECONDS 60

typedef struct _SharingThread SharingThread;
typedef guint (* SharingWorkloadFunc) (guint n);
typedef struct _SharingLoop SharingLoop;
typedef struct _VersioningState VersioningState;
typedef struct _VersionedCallout VersionedCallout;
typedef struct _UserDataSession UserDataSession;
typedef enum _SharedTargetKind SharedTargetKind;
typedef guint (* SpinnerFunc) (guint n);
typedef struct _SpinnerCode SpinnerCode;
typedef struct _SpinnerThread SpinnerThread;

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

enum _SharedTargetKind
{
  SHARED_TARGET_RETURNS,
  SHARED_TARGET_JUMPS,
  SHARED_TARGET_CALLS,
};

struct _SpinnerCode
{
  guint8 * code;
  gsize size;
  SpinnerFunc run_calls;
  SpinnerFunc run_indirect_calls;
  gpointer leaves[SPINNER_LEAF_COUNT];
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

struct _UserDataSession
{
  GumAddress target;
  guint n_transforms;
  guint n_target_transforms;
  guint n_reg_hits;
  guint n_callouts;
  guint n_releases;
};

static void test_store_sharing (TestArmStalkerFixture * fixture,
    GumStalkerTransformer * transformer_a, GumEventType mask_a,
    GumStalkerTransformer * transformer_b, GumEventType mask_b,
    gboolean expect_shared);
static void test_target_sharing (TestArmStalkerFixture * fixture,
    GumAddress func, SharedTargetKind kind, guint64 max_slow_paths);
static void test_spinner (TestArmStalkerFixture * fixture, gboolean indirect);
static GumStalkerTransformer * make_shifting_transformer (
    volatile guint * generation);
static void shift_by_generation (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void spinner_code_init (SpinnerCode * self);
static void spinner_code_clear (SpinnerCode * self);
static void spinner_thread_start (SpinnerThread * self, GumStalker * stalker,
    GumStalkerTransformer * transformer, SpinnerFunc func, guint expected);
static gboolean spinner_thread_await_iterations (SpinnerThread * self,
    guint target, gint64 deadline);
static void spinner_thread_stop (SpinnerThread * self);
static gpointer run_spinner_thread (gpointer data);
static void test_exclusive_store_among_sharers (
    TestArmStalkerFixture * fixture, const guint8 * template,
    guint template_size, GumAddress thumb_bit);
static void sharing_thread_start (SharingThread * self, GumStalker * stalker,
    GumStalkerTransformer * transformer, GumEventType mask,
    SharingWorkloadFunc workload, SharingWorkloadFunc late_workload);
static void sharing_thread_finish (SharingThread * self);
static void sharing_thread_run_late (SharingThread * self);
static guint sharing_thread_count_compilations (SharingThread * self);
static gpointer run_sharing_thread (gpointer data);
static GumStalkerTransformer * make_keyed_transformer (const gchar * key);
static void user_data_session_init (UserDataSession * self);
static GumStalkerTransformer * make_user_data_transformer (
    UserDataSession * session, GumStalkerUserDataUse user_data_use);
static void add_user_data_probes (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void put_user_data_reg_hit (GumStalkerIterator * iterator,
    GumStalkerOutput * output);
static void count_user_data_callout (GumCpuContext * cpu_context,
    gpointer user_data);
static void count_user_data_session_release (gpointer data);
static guint user_data_workload (guint n);
static guint user_data_target (guint x);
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

TESTCASE (shared_store_should_serve_blocks_compiled_by_other_thread)
{
  if (skip_if_stores_are_private ())
    return;

  test_store_sharing (fixture, NULL, GUM_COMPILE, NULL, GUM_COMPILE, TRUE);
}

TESTCASE (shared_store_should_share_return_targets)
{
  gpointer code;
  GumArmWriter cw;
  gsize size;
  GumAddress func;

  if (skip_if_stores_are_private ())
    return;

  code = g_malloc (gum_query_page_size ());
  gum_arm_writer_init (&cw, code);
  size = put_arm_many_return_sites_loop (&cw);
  gum_arm_writer_clear (&cw);
  func = test_arm_stalker_fixture_dup_code (fixture, code, size);
  g_free (code);

  test_target_sharing (fixture, func, SHARED_TARGET_RETURNS, 1);
}

TESTCASE (shared_store_should_share_jump_targets)
{
  const IndirectLoop loop = { arm_ldr_pc_switch_loop,
      sizeof (arm_ldr_pc_switch_loop), 0, arm_ldr_pc_switch_slots,
      G_N_ELEMENTS (arm_ldr_pc_switch_slots), 160, 0, 0 };

  if (skip_if_stores_are_private ())
    return;

  test_target_sharing (fixture, dup_indirect_loop (fixture, &loop),
      SHARED_TARGET_JUMPS, 0);
}

TESTCASE (shared_store_should_share_call_targets)
{
  if (skip_if_stores_are_private ())
    return;

  test_target_sharing (fixture, test_arm_stalker_fixture_dup_code (fixture,
      (const guint32 *) arm_blx_reg_loop, sizeof (arm_blx_reg_loop)),
      SHARED_TARGET_CALLS, 0);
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

TESTCODE (arm_ldrex_strex_loop,
  0x80, 0x33, 0xa0, 0xe1, /* lsl r3, r0, #7             */
  0x20, 0x00, 0x9f, 0xe5, /* ldr r0, [pointer_to_value] */
  /* retry:                                             */
  0x9f, 0x1f, 0x90, 0xe1, /* ldrex r1, [r0]             */
  0x01, 0x10, 0x81, 0xe2, /* add r1, r1, 1              */
  0x91, 0x2f, 0x80, 0xe1, /* strex r2, r1, [r0]         */
  0x00, 0x00, 0x52, 0xe3, /* cmp r2, 0                  */
  0xfa, 0xff, 0xff, 0x1a, /* bne retry                  */
  0x01, 0x30, 0x53, 0xe2, /* subs r3, r3, 1             */
  0xf8, 0xff, 0xff, 0x1a, /* bne retry                  */
  0x00, 0x00, 0xa0, 0xe3, /* mov r0, 0                  */
  0x1e, 0xff, 0x2f, 0xe1, /* bx lr                      */
  /* pointer_to_value:                                  */
  0x11, 0x22, 0x33, 0x44,
);

TESTCODE (thumb_ldrex_strex_loop,
  0xc3, 0x01,             /* lsls r3, r0, #7            */
  0x06, 0x48,             /* ldr r0, [pointer_to_value] */
  /* retry:                                             */
  0x50, 0xe8, 0x00, 0x1f, /* ldrex r1, [r0]             */
  0x01, 0x31,             /* adds r1, 1                 */
  0x40, 0xe8, 0x00, 0x12, /* strex r2, r1, [r0]         */
  0x00, 0x2a,             /* cmp r2, 0                  */
  0xf8, 0xd1,             /* bne retry                  */
  0x01, 0x3b,             /* subs r3, 1                 */
  0xf6, 0xd1,             /* bne retry                  */
  0x00, 0x20,             /* movs r0, 0                 */
  0x70, 0x47,             /* bx lr                      */
  0x00, 0x00,             /* <alignment padding>        */
  /* pointer_to_value:                                  */
  0x11, 0x22, 0x33, 0x44,
);

TESTCASE (arm_exclusive_load_store_should_not_be_disturbed_among_sharers)
{
  if (skip_if_stores_are_private () || !check_arm_exclusives_support ())
    return;

  test_exclusive_store_among_sharers (fixture, arm_ldrex_strex_loop,
      CODE_SIZE (arm_ldrex_strex_loop), 0);
}

TESTCASE (thumb_exclusive_load_store_should_not_be_disturbed_among_sharers)
{
  if (skip_if_stores_are_private () || !check_thumb2_support ())
    return;

  test_exclusive_store_among_sharers (fixture, thumb_ldrex_strex_loop,
      CODE_SIZE (thumb_ldrex_strex_loop), 1);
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
  leaf.base_address =
      GUM_ADDRESS (GUM_FUNCPTR_TO_POINTER (cache_workload_leaf)) & ~1;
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
test_store_sharing (TestArmStalkerFixture * fixture,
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
test_target_sharing (TestArmStalkerFixture * fixture,
                     GumAddress func,
                     SharedTargetKind kind,
                     guint64 max_slow_paths)
{
  SharingWorkloadFunc f;
  guint expected_result, result;
  GumTestStalkerObserver * observer;
  SharingThread creator;
  const volatile guint64 * counter;
  guint64 n_slow_paths;

  f = GUM_POINTER_TO_FUNCPTR (SharingWorkloadFunc, func);
  expected_result = f (0);

  observer = g_object_new (GUM_TYPE_TEST_STALKER_OBSERVER, NULL);
  if (kind == SHARED_TARGET_RETURNS)
    counter = &observer->n_rets;
  else if (kind == SHARED_TARGET_JUMPS)
    counter = &observer->n_jmp_regs;
  else
    counter = &observer->n_call_regs;

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  sharing_thread_start (&creator, fixture->stalker, NULL, GUM_NOTHING, f,
      NULL);
  sdc_await_run_confirmation (&creator.channel);

  fixture->sink->mask = GUM_NOTHING;
  gum_stalker_follow_me (fixture->stalker, NULL,
      GUM_EVENT_SINK (fixture->sink));
  gum_stalker_set_observer (fixture->stalker,
      GUM_STALKER_OBSERVER (observer));
  n_slow_paths = count_round_slow_paths (f, 0, counter, &result);
  gum_stalker_set_observer (fixture->stalker, NULL);
  gum_stalker_unfollow_me (fixture->stalker);

  sharing_thread_finish (&creator);

  g_assert_cmpuint (creator.result, ==, expected_result);
  g_assert_cmpuint (result, ==, expected_result);
  g_assert_cmpuint (n_slow_paths, <=, max_slow_paths);

  g_object_unref (observer);
}

static void
test_spinner (TestArmStalkerFixture * fixture,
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
      gum_stalker_invalidate (fixture->stalker,
          GUM_FUNCPTR_TO_POINTER (code.run_indirect_calls));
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
  guint n, i;

  n = ++(*generation) % 7;
  for (i = 0; i != n; i++)
  {
    if (output->encoding == GUM_INSTRUCTION_SPECIAL)
      gum_thumb_writer_put_nop (output->writer.thumb);
    else
      gum_arm_writer_put_nop (output->writer.arm);
  }

  while (gum_stalker_iterator_next (iterator, NULL))
    gum_stalker_iterator_keep (iterator);
}

static void
spinner_code_init (SpinnerCode * self)
{
  const gsize page_size = gum_query_page_size ();
  GumArmWriter cw;
  gpointer * table;
  guint i, j;

  self->size = page_size * 16;
  self->code = gum_memory_allocate (NULL, self->size, page_size, GUM_PAGE_RW);
  table = (gpointer *) self->code;

  gum_arm_writer_init (&cw, self->code + page_size);

  for (i = 0; i != SPINNER_LEAF_COUNT; i++)
  {
    self->leaves[i] = cw.code;
    for (j = 0; j != SPINNER_BODY_LENGTH; j++)
      gum_arm_writer_put_add_reg_reg_imm (&cw, ARM_REG_R0, ARM_REG_R0, i + 1);
    gum_arm_writer_put_bx_reg (&cw, ARM_REG_LR);
  }

  for (i = 0; i != SPINNER_IC_TARGET_COUNT; i++)
  {
    self->ic_targets[i] = cw.code;
    gum_arm_writer_put_add_reg_reg_imm (&cw, ARM_REG_R0, ARM_REG_R0,
        (i + 1) * 16);
    gum_arm_writer_put_bx_reg (&cw, ARM_REG_LR);
    table[i] = self->ic_targets[i];
  }

  self->run_calls = GUM_POINTER_TO_FUNCPTR (SpinnerFunc, cw.code);
  gum_arm_writer_put_push_regs (&cw, 2, ARM_REG_R4, ARM_REG_LR);
  gum_arm_writer_put_sub_reg_reg_reg (&cw, ARM_REG_R0, ARM_REG_R0,
      ARM_REG_R0);
  for (i = 0; i != SPINNER_LEAF_COUNT; i++)
    gum_arm_writer_put_bl_imm (&cw, GUM_ADDRESS (self->leaves[i]));
  gum_arm_writer_put_pop_regs (&cw, 2, ARM_REG_R4, ARM_REG_PC);

  self->run_indirect_calls = GUM_POINTER_TO_FUNCPTR (SpinnerFunc, cw.code);
  gum_arm_writer_put_push_regs (&cw, 4, ARM_REG_R4, ARM_REG_R5, ARM_REG_R6,
      ARM_REG_LR);
  gum_arm_writer_put_sub_reg_reg_reg (&cw, ARM_REG_R0, ARM_REG_R0,
      ARM_REG_R0);
  gum_arm_writer_put_ldr_reg_address (&cw, ARM_REG_R5, GUM_ADDRESS (table));
  gum_arm_writer_put_sub_reg_reg_reg (&cw, ARM_REG_R4, ARM_REG_R4,
      ARM_REG_R4);
  gum_arm_writer_put_label (&cw, "next");
  for (j = 0; j != SPINNER_BODY_LENGTH; j++)
    gum_arm_writer_put_add_reg_reg_imm (&cw, ARM_REG_R0, ARM_REG_R0, 1);
  gum_arm_writer_put_ldr_reg_reg_offset (&cw, ARM_REG_R6, ARM_REG_R5, 0);
  gum_arm_writer_put_add_reg_reg_imm (&cw, ARM_REG_R5, ARM_REG_R5,
      sizeof (gpointer));
  gum_arm_writer_put_blx_reg (&cw, ARM_REG_R6);
  gum_arm_writer_put_add_reg_reg_imm (&cw, ARM_REG_R4, ARM_REG_R4, 1);
  gum_arm_writer_put_cmp_reg_imm (&cw, ARM_REG_R4, SPINNER_IC_TARGET_COUNT);
  gum_arm_writer_put_b_cond_label (&cw, ARM_CC_NE, "next");
  gum_arm_writer_put_pop_regs (&cw, 4, ARM_REG_R4, ARM_REG_R5, ARM_REG_R6,
      ARM_REG_PC);

  gum_arm_writer_flush (&cw);
  gum_arm_writer_clear (&cw);

  gum_memory_mark_code (self->code + page_size, self->size - page_size);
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

static gboolean
spinner_thread_await_iterations (SpinnerThread * self,
                                 guint target,
                                 gint64 deadline)
{
  while (self->iterations < target && g_get_monotonic_time () < deadline)
    g_thread_yield ();

  return self->iterations >= target;
}

static void
spinner_thread_stop (SpinnerThread * self)
{
  self->stop = TRUE;
  g_thread_join (self->thread);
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
test_exclusive_store_among_sharers (TestArmStalkerFixture * fixture,
                                    const guint8 * template,
                                    guint template_size,
                                    GumAddress thumb_bit)
{
  guint32 code[64], val;
  gint num_cmp_callouts;
  GumStalkerTransformer * inner, * transformer;
  SharingWorkloadFunc func;
  SharingThread a, b;

  memcpy (code, template, template_size);
  code[(template_size / sizeof (guint32)) - 1] = GPOINTER_TO_SIZE (&val);
  func = GUM_POINTER_TO_FUNCPTR (SharingWorkloadFunc,
      test_arm_stalker_fixture_dup_code (fixture, code, template_size) +
      thumb_bit);

  inner = gum_stalker_transformer_make_from_callback (
      insert_callout_after_cmp, &num_cmp_callouts, NULL);
  transformer = gum_stalker_transformer_make_cacheable (inner, "exclusive",
      NULL, 0, GUM_STALKER_USER_DATA_EMBEDDED, NULL, NULL, NULL);
  g_object_unref (inner);

  val = 0;
  num_cmp_callouts = 0;
  sharing_thread_start (&a, fixture->stalker, transformer, GUM_NOTHING, func,
      NULL);
  sharing_thread_start (&b, fixture->stalker, transformer, GUM_NOTHING, func,
      NULL);
  sdc_await_run_confirmation (&a.channel);
  sdc_await_run_confirmation (&b.channel);
  sharing_thread_finish (&b);
  sharing_thread_finish (&a);

  g_assert_cmpuint (val, ==, 2 * (SHARING_WORKLOAD_ITERATIONS << 7));

  g_object_unref (transformer);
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

static void
user_data_session_init (UserDataSession * self)
{
  self->target = GUM_ADDRESS (GUM_FUNCPTR_TO_POINTER (user_data_target)) & ~1;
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
    if (is_first && insn->address == session->target)
    {
      session->n_target_transforms++;

      put_user_data_reg_hit (iterator, output);
      gum_stalker_iterator_put_callout (iterator, count_user_data_callout,
          session, NULL);
    }

    gum_stalker_iterator_keep (iterator);
    is_first = FALSE;
  }
}

static void
put_user_data_reg_hit (GumStalkerIterator * iterator,
                       GumStalkerOutput * output)
{
  GumCpuReg reg;
  const gssize offset = G_STRUCT_OFFSET (UserDataSession, n_reg_hits);

  reg = gum_stalker_iterator_get_user_data_reg (iterator);

  if (output->encoding == GUM_INSTRUCTION_SPECIAL)
  {
    GumThumbWriter * cw = output->writer.thumb;

    gum_thumb_writer_put_push_regs (cw, 1, ARM_REG_R0);
    gum_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R0, reg, offset);
    gum_thumb_writer_put_add_reg_imm (cw, ARM_REG_R0, 1);
    gum_thumb_writer_put_str_reg_reg_offset (cw, ARM_REG_R0, reg, offset);
    gum_thumb_writer_put_pop_regs (cw, 1, ARM_REG_R0);
  }
  else
  {
    GumArmWriter * cw = output->writer.arm;

    gum_arm_writer_put_push_regs (cw, 1, ARM_REG_R0);
    gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R0, reg, offset);
    gum_arm_writer_put_add_reg_reg_imm (cw, ARM_REG_R0, ARM_REG_R0, 1);
    gum_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_R0, reg, offset);
    gum_arm_writer_put_pop_regs (cw, 1, ARM_REG_R0);
  }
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

TESTCASE (unfollow_should_be_prompt_while_sharer_keeps_running)
{
  SharingLoop x, y;
  guint n_events_of_y;

  if (!check_thread_modification_support ())
    return;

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
  if (!check_thread_modification_support ())
    return;

  transformer = make_versioning_transformer (&state);

  sharing_loop_start (&x, fixture->stalker, transformer);
  sharing_loop_start (&y, fixture->stalker, transformer);
  g_assert_cmpuint (x.seen_version, ==, 1);
  g_assert_cmpuint (y.seen_version, ==, 1);

  gum_stalker_invalidate_for_thread (fixture->stalker, x.thread_id,
      GUM_FUNCPTR_TO_POINTER (sharing_target));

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
  if (!check_thread_modification_support ())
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
  guint round, i;

  if (!check_thread_modification_support ())
    return;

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
          GUM_FUNCPTR_TO_POINTER (sharing_target));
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

  state->target = GSIZE_TO_POINTER (
      GPOINTER_TO_SIZE (GUM_FUNCPTR_TO_POINTER (sharing_target)) & ~1);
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
  SharingLoop * loop = GSIZE_TO_POINTER (cpu_context->r[0]);

  loop->seen_version = callout->version;
}

static void
count_versioned_callout_release (gpointer data)
{
  VersionedCallout * callout = data;

  callout->state->n_destroyed++;
}

#endif

#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE

#define ACTIVATION_WINDOW_COUNT 10000

typedef guint (* ActivationLoopFunc) (guint n);

static void exclude_activation_callee (GumStalker * stalker);
static guint count_execs_at (GumFakeEventSink * sink, gconstpointer location);
static gsize measure_current_code_size (GumStalker * stalker);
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

static guint (* volatile activation_indirect_callee) (guint x) =
    activation_excluded;

TESTCASE (excluded_indirect_call_should_stay_excluded_after_activation)
{
  gconstpointer excluded_start = GUM_FUNCPTR_TO_POINTER (activation_excluded);
  GumStalkerTransformer * transformer;
  SharingThread sharer;
  GumFakeEventSink * sink;
  guint result;

  if (skip_if_stores_are_private ())
    return;

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  exclude_activation_callee (fixture->stalker);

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
  GumArmWriter cw;
  gconstpointer loop = "loop";
  GumMemoryRange excluded;
  ActivationLoopFunc window_loop;
  GumTestStalkerObserver * observer;
  guint64 few_slow_paths, many_slow_paths;

  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);

  gum_arm_writer_init (&cw, code);
  gum_arm_writer_put_label (&cw, loop);
  gum_arm_writer_put_instruction (&cw, 0xe2500001); /* subs r0, r0, #1 */
  gum_arm_writer_put_b_cond_label (&cw, ARM_CC_NE, loop);
  gum_arm_writer_put_bx_reg (&cw, ARM_REG_LR);
  gum_arm_writer_flush (&cw);
  gum_arm_writer_clear (&cw);
  gum_memory_mark_code (code, page_size);

  window_loop = GUM_POINTER_TO_FUNCPTR (ActivationLoopFunc, code);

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
  guint i;

  exclude_activation_callee (fixture->stalker);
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
  guint n_transforms = 0;
  GumStalkerTransformer * transformer;
  guint result;

  exclude_activation_callee (fixture->stalker);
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
  guint n_transforms = 0;
  GumStalkerTransformer * transformer;

  exclude_activation_callee (fixture->stalker);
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
  guint result;

  exclude_activation_callee (fixture->stalker);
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

static void
exclude_activation_callee (GumStalker * stalker)
{
  GumMemoryRange excluded;

  excluded.base_address =
      GUM_ADDRESS (GUM_FUNCPTR_TO_POINTER (activation_excluded)) & ~1;
  excluded.size = 2;
  gum_stalker_exclude (stalker, &excluded);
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
  GumThreadId thread_id = gum_process_get_current_thread_id ();
  gsize size = 0;

  _gum_stalker_enumerate_code (stalker, thread_id, CS_MODE_ARM,
      add_range_size, &size);
  _gum_stalker_enumerate_code (stalker, thread_id, CS_MODE_THUMB,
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

#endif

#ifdef GUM_HAVE_THREAD_AGNOSTIC_CODE

#define SUMMON_DEADLINE_SECONDS 30

typedef struct _SummonCode SummonCode;
typedef struct _SummonSpinner SummonSpinner;
typedef void (* SummonSpinFunc) (SummonSpinner * spinner);
typedef struct _ParkedCode ParkedCode;
typedef struct _ParkedRun ParkedRun;
typedef struct _Parking Parking;
typedef guint (* ParkedFunc) (Parking * parking);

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

static void test_excluded_call_return_escape (TestArmStalkerFixture * fixture,
    cs_mode mode);
static void test_system_call_return_escape (TestArmStalkerFixture * fixture,
    cs_mode mode);
static void summon_code_init (SummonCode * self, GumStalker * stalker,
    cs_mode mode);
static void summon_code_clear (SummonCode * self);
static void write_arm_summon_code (SummonCode * self, gpointer park);
static void write_thumb_summon_code (SummonCode * self, gpointer park);
static void put_arm_read_system_call (GumArmWriter * cw);
static void put_thumb_read_system_call (GumThumbWriter * cw);
static gpointer write_excluded_trampoline (gpointer page, gpointer target,
    GumStalker * stalker);
static void put_arm_counter_increment (GumArmWriter * cw, guint offset);
static void put_thumb_counter_increment (GumThumbWriter * cw, guint offset);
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
static void parked_code_init (ParkedCode * self, GumStalker * stalker);
static void parked_code_clear (ParkedCode * self);
static GumStalkerTransformer * make_versioned_park_transformer (
    ParkedCode * code, volatile guint * version);
static void mark_park_call (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static gpointer run_parked_func (gpointer data);
static void park_until_released (Parking * parking);

static guint8 summon_read_buffer;
#ifdef HAVE_QNX
static const struct _io_read summon_read_request = {
  .type = _IO_READ,
  .combine_len = sizeof (struct _io_read),
  .nbytes = sizeof (summon_read_buffer),
  .xtype = _IO_XTYPE_NONE,
};
#endif

TESTCASE (summons_should_unfollow_thread_spinning_in_linked_code)
{
  SummonCode code;
  GumStalkerTransformer * transformer;
  SummonSpinner a, b;

  if (skip_if_stores_are_private ())
    return;

  summon_code_init (&code, fixture->stalker, CS_MODE_ARM);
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

  summon_code_init (&code, fixture->stalker, CS_MODE_ARM);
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

  if (skip_if_stores_are_private () || !check_thread_modification_support ())
    return;

  gum_stalker_set_trust_threshold (fixture->stalker, 0);

  summon_code_init (&code, fixture->stalker, CS_MODE_THUMB);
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

TESTCASE (departure_should_not_be_held_for_thread_in_system_call)
{
  SummonCode code;
  GumStalkerTransformer * transformer;
  SummonSpinner reader;
  gint pipe_fds[2];

  if (skip_if_stores_are_private ())
    return;

  gum_stalker_set_trust_threshold (fixture->stalker, 0);

  summon_code_init (&code, fixture->stalker, CS_MODE_ARM);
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

TESTCASE (unfollow_me_with_calls_pending_should_take_effect)
{
  SummonCode code;
  GumStalkerTransformer * transformer;
  SummonSpinner spinner;

  if (skip_if_stores_are_private ())
    return;

  summon_code_init (&code, fixture->stalker, CS_MODE_ARM);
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

TESTCASE (arm_excluded_call_return_should_unfollow_thread_that_escaped_summons)
{
  test_excluded_call_return_escape (fixture, CS_MODE_ARM);
}

TESTCASE (
    thumb_excluded_call_return_should_unfollow_thread_that_escaped_summons)
{
  test_excluded_call_return_escape (fixture, CS_MODE_THUMB);
}

static void
test_excluded_call_return_escape (TestArmStalkerFixture * fixture,
                                  cs_mode mode)
{
  SummonCode code;
  GumStalkerTransformer * transformer;
  SummonSpinner relinker, escaper;

  if (skip_if_stores_are_private ())
    return;

  gum_stalker_set_trust_threshold (fixture->stalker, 0);

  summon_code_init (&code, fixture->stalker, mode);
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

TESTCASE (arm_system_call_return_should_unfollow_thread_that_escaped_summons)
{
  test_system_call_return_escape (fixture, CS_MODE_ARM);
}

TESTCASE (
    thumb_system_call_return_should_unfollow_thread_that_escaped_summons)
{
  test_system_call_return_escape (fixture, CS_MODE_THUMB);
}

static void
test_system_call_return_escape (TestArmStalkerFixture * fixture,
                                cs_mode mode)
{
  SummonCode code;
  GumStalkerTransformer * transformer;
  SummonSpinner relinker, reader;
  gint zero_fd, pipe_fds[2];

  if (skip_if_stores_are_private ())
    return;

  gum_stalker_set_trust_threshold (fixture->stalker, 0);

  summon_code_init (&code, fixture->stalker, mode);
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
summon_code_init (SummonCode * self,
                  GumStalker * stalker,
                  cs_mode mode)
{
  gpointer park;

  self->size = 2 * gum_query_page_size ();
  self->code = gum_memory_allocate (NULL, self->size, self->size,
      GUM_PAGE_RW);

  park = write_excluded_trampoline (self->code + (self->size / 2),
      park_summon_spinner, stalker);

  if (mode == CS_MODE_THUMB)
    write_thumb_summon_code (self, park);
  else
    write_arm_summon_code (self, park);

  gum_memory_mark_code (self->code, self->size);
}

static void
summon_code_clear (SummonCode * self)
{
  gum_memory_free (self->code, self->size);
}

static void
write_arm_summon_code (SummonCode * self,
                       gpointer park)
{
  GumArmWriter cw;
  gconstpointer leaf = "leaf";
  gconstpointer loop = "loop";
  gconstpointer hot_loop = "hot_loop";
  gconstpointer read_loop = "read_loop";

  gum_arm_writer_init (&cw, self->code);

  self->leaf = gum_arm_writer_cur (&cw);
  gum_arm_writer_put_label (&cw, leaf);
  gum_arm_writer_put_push_regs (&cw, 2, ARM_REG_R4, ARM_REG_LR);
  put_arm_counter_increment (&cw, G_STRUCT_OFFSET (SummonSpinner, iterations));
  gum_arm_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (park), 1,
      GUM_ARG_REGISTER, ARM_REG_R4);
  gum_arm_writer_put_pop_regs (&cw, 2, ARM_REG_R4, ARM_REG_PC);

  self->spin = GUM_POINTER_TO_FUNCPTR (SummonSpinFunc,
      gum_arm_writer_cur (&cw));
  gum_arm_writer_put_push_regs (&cw, 2, ARM_REG_R4, ARM_REG_LR);
  gum_arm_writer_put_mov_reg_reg (&cw, ARM_REG_R4, ARM_REG_R0);
  gum_arm_writer_put_label (&cw, loop);
  gum_arm_writer_put_bl_label (&cw, leaf);
  gum_arm_writer_put_ldr_reg_reg_offset (&cw, ARM_REG_R3, ARM_REG_R4,
      G_STRUCT_OFFSET (SummonSpinner, stopped));
  gum_arm_writer_put_cmp_reg_imm (&cw, ARM_REG_R3, 0);
  gum_arm_writer_put_b_cond_label (&cw, ARM_CC_EQ, loop);
  gum_arm_writer_put_pop_regs (&cw, 2, ARM_REG_R4, ARM_REG_PC);

  self->hot_spin = GUM_POINTER_TO_FUNCPTR (SummonSpinFunc,
      gum_arm_writer_cur (&cw));
  gum_arm_writer_put_push_regs (&cw, 2, ARM_REG_R4, ARM_REG_LR);
  gum_arm_writer_put_mov_reg_reg (&cw, ARM_REG_R4, ARM_REG_R0);
  gum_arm_writer_put_label (&cw, hot_loop);
  self->hot_leaf = gum_arm_writer_cur (&cw);
  put_arm_counter_increment (&cw, G_STRUCT_OFFSET (SummonSpinner, iterations));
  gum_arm_writer_put_ldr_reg_u32 (&cw, ARM_REG_R3, TRUE);
  gum_arm_writer_put_str_reg_reg_offset (&cw, ARM_REG_R3, ARM_REG_R4,
      G_STRUCT_OFFSET (SummonSpinner, parked));
  gum_arm_writer_put_ldr_reg_reg_offset (&cw, ARM_REG_R3, ARM_REG_R4,
      G_STRUCT_OFFSET (SummonSpinner, stop));
  gum_arm_writer_put_str_reg_reg_offset (&cw, ARM_REG_R3, ARM_REG_R4,
      G_STRUCT_OFFSET (SummonSpinner, stopped));
  gum_arm_writer_put_cmp_reg_imm (&cw, ARM_REG_R3, 0);
  gum_arm_writer_put_b_cond_label (&cw, ARM_CC_EQ, hot_loop);
  gum_arm_writer_put_pop_regs (&cw, 2, ARM_REG_R4, ARM_REG_PC);

  self->read_spin = GUM_POINTER_TO_FUNCPTR (SummonSpinFunc,
      gum_arm_writer_cur (&cw));
  gum_arm_writer_put_push_regs (&cw, 4, ARM_REG_R4, ARM_REG_R5, ARM_REG_R7,
      ARM_REG_LR);
  gum_arm_writer_put_mov_reg_reg (&cw, ARM_REG_R4, ARM_REG_R0);
  gum_arm_writer_put_label (&cw, read_loop);
  self->read_leaf = gum_arm_writer_cur (&cw);
  put_arm_counter_increment (&cw, G_STRUCT_OFFSET (SummonSpinner, iterations));
  gum_arm_writer_put_ldr_reg_u32 (&cw, ARM_REG_R3, TRUE);
  gum_arm_writer_put_str_reg_reg_offset (&cw, ARM_REG_R3, ARM_REG_R4,
      G_STRUCT_OFFSET (SummonSpinner, parked));
  gum_arm_writer_put_ldr_reg_reg_offset (&cw, ARM_REG_R3, ARM_REG_R4,
      G_STRUCT_OFFSET (SummonSpinner, stop));
  gum_arm_writer_put_str_reg_reg_offset (&cw, ARM_REG_R3, ARM_REG_R4,
      G_STRUCT_OFFSET (SummonSpinner, stopped));
  gum_arm_writer_put_ldr_reg_reg_offset (&cw, ARM_REG_R0, ARM_REG_R4,
      G_STRUCT_OFFSET (SummonSpinner, read_source));
  put_arm_read_system_call (&cw);
  gum_arm_writer_put_ldr_reg_reg_offset (&cw, ARM_REG_R3, ARM_REG_R4,
      G_STRUCT_OFFSET (SummonSpinner, stopped));
  gum_arm_writer_put_cmp_reg_imm (&cw, ARM_REG_R3, 0);
  gum_arm_writer_put_b_cond_label (&cw, ARM_CC_EQ, read_loop);
  gum_arm_writer_put_pop_regs (&cw, 4, ARM_REG_R4, ARM_REG_R5, ARM_REG_R7,
      ARM_REG_PC);

  gum_arm_writer_flush (&cw);
  gum_arm_writer_clear (&cw);
}

static void
write_thumb_summon_code (SummonCode * self,
                         gpointer park)
{
  GumThumbWriter cw;
  gconstpointer leaf = "leaf";
  gconstpointer loop = "loop";
  gconstpointer hot_loop = "hot_loop";
  gconstpointer read_loop = "read_loop";

  gum_thumb_writer_init (&cw, self->code);

  self->leaf = gum_thumb_writer_cur (&cw);
  gum_thumb_writer_put_label (&cw, leaf);
  gum_thumb_writer_put_push_regs (&cw, 2, ARM_REG_R4, ARM_REG_LR);
  put_thumb_counter_increment (&cw,
      G_STRUCT_OFFSET (SummonSpinner, iterations));
  gum_thumb_writer_put_call_address_with_arguments (&cw,
      GUM_ADDRESS (park), 1,
      GUM_ARG_REGISTER, ARM_REG_R4);
  gum_thumb_writer_put_pop_regs (&cw, 2, ARM_REG_R4, ARM_REG_PC);

  self->spin = GUM_POINTER_TO_FUNCPTR (SummonSpinFunc,
      GPOINTER_TO_SIZE (gum_thumb_writer_cur (&cw)) | 1);
  gum_thumb_writer_put_push_regs (&cw, 2, ARM_REG_R4, ARM_REG_LR);
  gum_thumb_writer_put_mov_reg_reg (&cw, ARM_REG_R4, ARM_REG_R0);
  gum_thumb_writer_put_label (&cw, loop);
  gum_thumb_writer_put_bl_label (&cw, leaf);
  gum_thumb_writer_put_ldr_reg_reg_offset (&cw, ARM_REG_R3, ARM_REG_R4,
      G_STRUCT_OFFSET (SummonSpinner, stopped));
  gum_thumb_writer_put_cmp_reg_imm (&cw, ARM_REG_R3, 0);
  gum_thumb_writer_put_beq_label (&cw, loop);
  gum_thumb_writer_put_pop_regs (&cw, 2, ARM_REG_R4, ARM_REG_PC);

  self->hot_spin = GUM_POINTER_TO_FUNCPTR (SummonSpinFunc,
      GPOINTER_TO_SIZE (gum_thumb_writer_cur (&cw)) | 1);
  gum_thumb_writer_put_push_regs (&cw, 2, ARM_REG_R4, ARM_REG_LR);
  gum_thumb_writer_put_mov_reg_reg (&cw, ARM_REG_R4, ARM_REG_R0);
  gum_thumb_writer_put_label (&cw, hot_loop);
  self->hot_leaf = gum_thumb_writer_cur (&cw);
  put_thumb_counter_increment (&cw,
      G_STRUCT_OFFSET (SummonSpinner, iterations));
  gum_thumb_writer_put_mov_reg_u8 (&cw, ARM_REG_R3, TRUE);
  gum_thumb_writer_put_str_reg_reg_offset (&cw, ARM_REG_R3, ARM_REG_R4,
      G_STRUCT_OFFSET (SummonSpinner, parked));
  gum_thumb_writer_put_ldr_reg_reg_offset (&cw, ARM_REG_R3, ARM_REG_R4,
      G_STRUCT_OFFSET (SummonSpinner, stop));
  gum_thumb_writer_put_str_reg_reg_offset (&cw, ARM_REG_R3, ARM_REG_R4,
      G_STRUCT_OFFSET (SummonSpinner, stopped));
  gum_thumb_writer_put_cmp_reg_imm (&cw, ARM_REG_R3, 0);
  gum_thumb_writer_put_beq_label (&cw, hot_loop);
  gum_thumb_writer_put_pop_regs (&cw, 2, ARM_REG_R4, ARM_REG_PC);

  self->read_spin = GUM_POINTER_TO_FUNCPTR (SummonSpinFunc,
      GPOINTER_TO_SIZE (gum_thumb_writer_cur (&cw)) | 1);
  gum_thumb_writer_put_push_regs (&cw, 4, ARM_REG_R4, ARM_REG_R5, ARM_REG_R7,
      ARM_REG_LR);
  gum_thumb_writer_put_mov_reg_reg (&cw, ARM_REG_R4, ARM_REG_R0);
  gum_thumb_writer_put_label (&cw, read_loop);
  self->read_leaf = gum_thumb_writer_cur (&cw);
  put_thumb_counter_increment (&cw,
      G_STRUCT_OFFSET (SummonSpinner, iterations));
  gum_thumb_writer_put_mov_reg_u8 (&cw, ARM_REG_R3, TRUE);
  gum_thumb_writer_put_str_reg_reg_offset (&cw, ARM_REG_R3, ARM_REG_R4,
      G_STRUCT_OFFSET (SummonSpinner, parked));
  gum_thumb_writer_put_ldr_reg_reg_offset (&cw, ARM_REG_R3, ARM_REG_R4,
      G_STRUCT_OFFSET (SummonSpinner, stop));
  gum_thumb_writer_put_str_reg_reg_offset (&cw, ARM_REG_R3, ARM_REG_R4,
      G_STRUCT_OFFSET (SummonSpinner, stopped));
  gum_thumb_writer_put_ldr_reg_reg_offset (&cw, ARM_REG_R0, ARM_REG_R4,
      G_STRUCT_OFFSET (SummonSpinner, read_source));
  put_thumb_read_system_call (&cw);
  gum_thumb_writer_put_ldr_reg_reg_offset (&cw, ARM_REG_R3, ARM_REG_R4,
      G_STRUCT_OFFSET (SummonSpinner, stopped));
  gum_thumb_writer_put_cmp_reg_imm (&cw, ARM_REG_R3, 0);
  gum_thumb_writer_put_beq_label (&cw, read_loop);
  gum_thumb_writer_put_pop_regs (&cw, 4, ARM_REG_R4, ARM_REG_R5, ARM_REG_R7,
      ARM_REG_PC);

  gum_thumb_writer_flush (&cw);
  gum_thumb_writer_clear (&cw);
}

static void
put_arm_read_system_call (GumArmWriter * cw)
{
#ifdef HAVE_QNX
  gum_arm_writer_put_mov_reg_reg (cw, ARM_REG_R5, ARM_REG_R4);
  gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_R1,
      GUM_ADDRESS (&summon_read_request));
  gum_arm_writer_put_ldr_reg_u32 (cw, ARM_REG_R2,
      -(gint) sizeof (summon_read_request));
  gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_R3,
      GUM_ADDRESS (&summon_read_buffer));
  gum_arm_writer_put_ldr_reg_u32 (cw, ARM_REG_R4,
      -(gint) sizeof (summon_read_buffer));
  gum_arm_writer_put_ldr_reg_u32 (cw, ARM_REG_R12, __KER_MSG_SENDV);
  gum_arm_writer_put_instruction (cw, 0xef000000); /* svc #0 */
  gum_arm_writer_put_nop (cw);
  gum_arm_writer_put_mov_reg_reg (cw, ARM_REG_R4, ARM_REG_R5);
#else
  gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_R1,
      GUM_ADDRESS (&summon_read_buffer));
  gum_arm_writer_put_ldr_reg_u32 (cw, ARM_REG_R2, 1);
  gum_arm_writer_put_ldr_reg_u32 (cw, ARM_REG_R7, __NR_read);
  gum_arm_writer_put_instruction (cw, 0xef000000); /* svc #0 */
#endif
}

static void
put_thumb_read_system_call (GumThumbWriter * cw)
{
#ifdef HAVE_QNX
  gum_thumb_writer_put_mov_reg_reg (cw, ARM_REG_R5, ARM_REG_R4);
  gum_thumb_writer_put_ldr_reg_address (cw, ARM_REG_R1,
      GUM_ADDRESS (&summon_read_request));
  gum_thumb_writer_put_ldr_reg_u32 (cw, ARM_REG_R2,
      -(gint) sizeof (summon_read_request));
  gum_thumb_writer_put_ldr_reg_address (cw, ARM_REG_R3,
      GUM_ADDRESS (&summon_read_buffer));
  gum_thumb_writer_put_ldr_reg_u32 (cw, ARM_REG_R4,
      -(gint) sizeof (summon_read_buffer));
  gum_thumb_writer_put_mov_reg_u8 (cw, ARM_REG_R7, __KER_MSG_SENDV);
  gum_thumb_writer_put_mov_reg_reg (cw, ARM_REG_R12, ARM_REG_R7);
  gum_thumb_writer_put_instruction (cw, 0xdf00); /* svc #0 */
  gum_thumb_writer_put_nop (cw);
  gum_thumb_writer_put_nop (cw);
  gum_thumb_writer_put_nop (cw);
  gum_thumb_writer_put_mov_reg_reg (cw, ARM_REG_R4, ARM_REG_R5);
#else
  gum_thumb_writer_put_ldr_reg_address (cw, ARM_REG_R1,
      GUM_ADDRESS (&summon_read_buffer));
  gum_thumb_writer_put_mov_reg_u8 (cw, ARM_REG_R2, 1);
  gum_thumb_writer_put_mov_reg_u8 (cw, ARM_REG_R7, __NR_read);
  gum_thumb_writer_put_instruction (cw, 0xdf00); /* svc #0 */
#endif
}

static gpointer
write_excluded_trampoline (gpointer page,
                           gpointer target,
                           GumStalker * stalker)
{
  GumArmWriter cw;
  GumMemoryRange range;

  gum_arm_writer_init (&cw, page);
  gum_arm_writer_put_ldr_reg_address (&cw, ARM_REG_PC, GUM_ADDRESS (target));
  gum_arm_writer_flush (&cw);
  gum_arm_writer_clear (&cw);

  range.base_address = GUM_ADDRESS (page);
  range.size = gum_query_page_size ();
  gum_stalker_exclude (stalker, &range);

  return page;
}

static void
put_arm_counter_increment (GumArmWriter * cw,
                           guint offset)
{
  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R4, offset);
  gum_arm_writer_put_add_reg_reg_imm (cw, ARM_REG_R3, ARM_REG_R3, 1);
  gum_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R4, offset);
}

static void
put_thumb_counter_increment (GumThumbWriter * cw,
                             guint offset)
{
  gum_thumb_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R4,
      offset);
  gum_thumb_writer_put_add_reg_imm (cw, ARM_REG_R3, 1);
  gum_thumb_writer_put_str_reg_reg_offset (cw, ARM_REG_R3, ARM_REG_R4,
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
      const guint offset = G_STRUCT_OFFSET (SummonSpinner, stalked_iterations);

      if (output->encoding == GUM_INSTRUCTION_SPECIAL)
        put_thumb_counter_increment (output->writer.thumb, offset);
      else
        put_arm_counter_increment (output->writer.arm, offset);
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

static void
parked_code_init (ParkedCode * self,
                  GumStalker * stalker)
{
  gpointer park;
  GumArmWriter cw;

  self->size = 2 * gum_query_page_size ();
  self->code = gum_memory_allocate (NULL, self->size, self->size,
      GUM_PAGE_RW);

  park = write_excluded_trampoline (self->code + (self->size / 2),
      GUM_FUNCPTR_TO_POINTER (park_until_released), stalker);

  gum_arm_writer_init (&cw, self->code);

  self->func = GUM_POINTER_TO_FUNCPTR (ParkedFunc, cw.code);
  gum_arm_writer_put_push_regs (&cw, 2, ARM_REG_R4, ARM_REG_LR);
  gum_arm_writer_put_mov_reg_reg (&cw, ARM_REG_R4, ARM_REG_R0);
  self->park_call = cw.code;
  gum_arm_writer_put_mov_reg_reg (&cw, ARM_REG_R0, ARM_REG_R4);
  gum_arm_writer_put_bl_imm (&cw, GUM_ADDRESS (park));
  self->after_park = cw.code;
  gum_arm_writer_put_ldr_reg_u32 (&cw, ARM_REG_R0, 1);
  gum_arm_writer_put_pop_regs (&cw, 2, ARM_REG_R4, ARM_REG_PC);

  gum_arm_writer_flush (&cw);
  gum_memory_mark_code (self->code, self->size);
  gum_arm_writer_clear (&cw);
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
  GumArmWriter * cw = output->writer.arm;
  const cs_insn * insn;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (insn->address == GUM_ADDRESS (code->park_call))
    {
      if (*version == 1)
      {
        guint i;

        put_arm_counter_increment (cw, G_STRUCT_OFFSET (Parking, old_marks));
        for (i = 0; i != 4; i++)
          gum_arm_writer_put_nop (cw);
      }
      else
      {
        put_arm_counter_increment (cw, G_STRUCT_OFFSET (Parking, new_marks));
      }
    }
    else if (insn->address == GUM_ADDRESS (code->after_park))
    {
      put_arm_counter_increment (cw, G_STRUCT_OFFSET (Parking, returns));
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

  if (!check_thread_modification_support ())
    return;

  for (i = 0; i != 10; i++)
  {
    StalkerDummyChannel channel;
    GThread * thread;
    GumThreadId thread_id;

    sdc_init (&channel);

    thread = g_thread_new ("stalker-test-target", run_stalked_into_termination,
        &channel);
    thread_id = sdc_await_thread_id (&channel);

    fixture->sink->mask = GUM_CALL | GUM_RET;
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
  if (!check_thread_modification_support ())
    return;

  test_unfollow_of_looping_thread (fixture, TEST_WAIT_NONE);
}

#ifndef HAVE_WINDOWS

TESTCASE (unfollow_should_take_effect_after_blocking_read)
{
  if (!check_thread_modification_support ())
    return;

  test_unfollow_of_looping_thread (fixture, TEST_WAIT_READ);
}

#endif

TESTCASE (unfollow_should_take_effect_after_sleep)
{
  if (!check_thread_modification_support ())
    return;

  test_unfollow_of_looping_thread (fixture, TEST_WAIT_SLEEP);
}

TESTCASE (unfollow_should_take_effect_after_condition_wait)
{
  if (!check_thread_modification_support ())
    return;

  test_unfollow_of_looping_thread (fixture, TEST_WAIT_CONDITION);
}

static void
test_unfollow_of_looping_thread (TestArmStalkerFixture * fixture,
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

#ifndef HAVE_WINDOWS

TESTCASE (arm_refollow_should_take_effect_after_blocking_read)
{
  if (!check_thread_modification_support ())
    return;

  test_refollow_after_blocking_read (fixture, CS_MODE_ARM);
}

TESTCASE (thumb_refollow_should_take_effect_after_blocking_read)
{
  if (!check_thread_modification_support ())
    return;

  test_refollow_after_blocking_read (fixture, CS_MODE_THUMB);
}

static void
test_refollow_after_blocking_read (TestArmStalkerFixture * fixture,
                                   cs_mode mode)
{
  WaitLoop loop;
  GThread * thread;
  guint round, i, iterations;
  gint64 deadline;

  wait_loop_init (&loop, TEST_WAIT_READ);

  thread = start_wait_loop_body (fixture, &loop, mode);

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

TESTCASE (arm_follow_should_take_over_followed_thread)
{
  if (!check_thread_modification_support ())
    return;

  test_follow_of_running_thread (fixture, TEST_FOLLOWED, CS_MODE_ARM);
}

TESTCASE (thumb_follow_should_take_over_followed_thread)
{
  if (!check_thread_modification_support ())
    return;

  test_follow_of_running_thread (fixture, TEST_FOLLOWED, CS_MODE_THUMB);
}

TESTCASE (arm_follow_should_take_over_refollowed_thread)
{
  if (!check_thread_modification_support ())
    return;

  test_follow_of_running_thread (fixture, TEST_REFOLLOWED, CS_MODE_ARM);
}

TESTCASE (thumb_follow_should_take_over_refollowed_thread)
{
  if (!check_thread_modification_support ())
    return;

  test_follow_of_running_thread (fixture, TEST_REFOLLOWED, CS_MODE_THUMB);
}

static void
test_follow_of_running_thread (TestArmStalkerFixture * fixture,
                               TestFollowHistory history,
                               cs_mode mode)
{
  WaitLoop loop;
  GThread * thread;
  volatile gint n_superseded_blocks, n_latest_blocks;
  GumStalkerTransformer * superseded, * latest;
  guint round;
  gint64 deadline;
  gint n;

  wait_loop_init (&loop, TEST_WAIT_NONE);

  thread = start_wait_loop_body (fixture, &loop, mode);

  n_superseded_blocks = 0;
  superseded = make_block_counter (&n_superseded_blocks);

  for (round = 0; round != 20; round++)
  {
    gum_stalker_follow (fixture->stalker, loop.thread_id, superseded,
        GUM_EVENT_SINK (fixture->sink));
    g_usleep (g_random_int_range (0, 15000));

    if (history == TEST_REFOLLOWED)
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

TESTCODE (arm_wait_loop_body,
  0x70, 0x40, 0x2d, 0xe9, /* push {r4, r5, r6, lr} */
  0x00, 0x40, 0xa0, 0xe1, /* mov r4, r0            */
  0x01, 0x50, 0xa0, 0xe1, /* mov r5, r1            */
  /* again:                                        */
  0x08, 0x00, 0x94, 0xe5, /* ldr r0, [r4, #8]      */
  0x00, 0x00, 0x50, 0xe3, /* cmp r0, #0            */
  0x05, 0x00, 0x00, 0x1a, /* bne done              */
  0x04, 0x00, 0xa0, 0xe1, /* mov r0, r4            */
  0x35, 0xff, 0x2f, 0xe1, /* blx r5                */
  0x0c, 0x00, 0x94, 0xe5, /* ldr r0, [r4, #12]     */
  0x01, 0x00, 0x80, 0xe2, /* add r0, r0, #1        */
  0x0c, 0x00, 0x84, 0xe5, /* str r0, [r4, #12]     */
  0xf6, 0xff, 0xff, 0xea, /* b again               */
  /* done:                                         */
  0x70, 0x80, 0xbd, 0xe8  /* pop {r4, r5, r6, pc}  */
);

TESTCODE (thumb_wait_loop_body,
  0x70, 0xb5, /* push {r4, r5, r6, lr} */
  0x04, 0x1c, /* adds r4, r0, #0       */
  0x0d, 0x1c, /* adds r5, r1, #0       */
  /* again:                            */
  0xa0, 0x68, /* ldr r0, [r4, #8]      */
  0x00, 0x28, /* cmp r0, #0            */
  0x05, 0xd1, /* bne done              */
  0x20, 0x1c, /* adds r0, r4, #0       */
  0xa8, 0x47, /* blx r5                */
  0xe0, 0x68, /* ldr r0, [r4, #12]     */
  0x01, 0x30, /* adds r0, #1           */
  0xe0, 0x60, /* str r0, [r4, #12]     */
  0xf6, 0xe7, /* b again               */
  /* done:                             */
  0x70, 0xbd  /* pop {r4, r5, r6, pc}  */
);

static GThread *
start_wait_loop_body (TestArmStalkerFixture * fixture,
                      WaitLoop * loop,
                      cs_mode mode)
{
  GumAddress body;
  GThread * thread;

  if (mode == CS_MODE_THUMB)
    body = DUP_TESTCODE (thumb_wait_loop_body) + 1;
  else
    body = DUP_TESTCODE (arm_wait_loop_body);
  loop->body = GSIZE_TO_POINTER (body);

  thread = g_thread_new ("stalker-test-loop", run_wait_loop_body, loop);
  while (loop->thread_id == 0)
    g_thread_yield ();

  return thread;
}

static gpointer
run_wait_loop_body (gpointer data)
{
  WaitLoop * self = data;

  self->thread_id = gum_process_get_current_thread_id ();

  self->body (self, wait_loop_wait);

  return NULL;
}

#define SPINNER_STACK_MARK_SIZE 64
#define SPINNER_STACK_MARK 0xa5

typedef struct _IsaSpinner IsaSpinner;

struct _IsaSpinner
{
  GumAddress code;
  volatile GumThreadId thread_id;
  GumAddress target;
  GumAddress seen_pc;
  GumAddress seen_lr;
  guint32 seen_r0;
  guint32 sp;
  gboolean stack_marked;
  gboolean stack_intact;
};

static gpointer run_isa_spinner (gpointer data);
static void hold_isa_spinner (IsaSpinner * self);
static void release_isa_spinner (IsaSpinner * self);
static GumAddress redirect_isa_spinner (IsaSpinner * self, GumAddress target);
static void await_isa_spinner_in (IsaSpinner * self, GumAddress loop);
static gboolean isa_spinner_is_in (IsaSpinner * self, GumAddress loop);
static void observe_isa_spinner (GumThreadId thread_id,
    GumCpuContext * cpu_context, gpointer user_data);

TESTCODE (isa_spins,
  0x01, 0x30,             /* thumb1: adds r0, #1  */
  0xfd, 0xe7,             /* b thumb1             */
  0x01, 0x30,             /* thumb2: adds r0, #1  */
  0xfd, 0xe7,             /* b thumb2             */
  0x01, 0x00, 0x80, 0xe2, /* arm1: add r0, r0, #1 */
  0xfd, 0xff, 0xff, 0xea, /* b arm1               */
  0x01, 0x00, 0x80, 0xe2, /* arm2: add r0, r0, #1 */
  0xfd, 0xff, 0xff, 0xea  /* b arm2               */
);

TESTCASE (thread_modification_should_switch_instruction_set_off_stack)
{
  IsaSpinner spinner = { 0, };
  GumAddress thumb1, thumb2, arm1, arm2;
  GThread * thread;

  if (!check_thread_modification_support ())
    return;

  spinner.code = DUP_TESTCODE (isa_spins);
  spinner.stack_intact = TRUE;
  thumb1 = spinner.code + 1;
  thumb2 = spinner.code + 4 + 1;
  arm1 = spinner.code + 8;
  arm2 = spinner.code + 16;

  thread = g_thread_new ("stalker-test-isa-spinner", run_isa_spinner,
      &spinner);
  while (spinner.thread_id == 0)
    g_thread_yield ();
  await_isa_spinner_in (&spinner, thumb1);

  hold_isa_spinner (&spinner);
  redirect_isa_spinner (&spinner, arm1);
  g_assert_cmphex (redirect_isa_spinner (&spinner, 0), ==, arm1);
  release_isa_spinner (&spinner);
  await_isa_spinner_in (&spinner, arm1);

  hold_isa_spinner (&spinner);
  redirect_isa_spinner (&spinner, thumb1);
  g_assert_cmphex (redirect_isa_spinner (&spinner, arm2), ==, thumb1);
  release_isa_spinner (&spinner);
  await_isa_spinner_in (&spinner, arm2);

  hold_isa_spinner (&spinner);
  redirect_isa_spinner (&spinner, thumb1);
  g_assert_cmphex (redirect_isa_spinner (&spinner, thumb2), ==, thumb1);
  release_isa_spinner (&spinner);
  await_isa_spinner_in (&spinner, thumb2);

  g_assert_true (spinner.stack_intact);

  redirect_isa_spinner (&spinner, spinner.seen_lr);
  g_thread_join (thread);
}

static gpointer
run_isa_spinner (gpointer data)
{
  IsaSpinner * self = data;
  void (* spin) (void) = GSIZE_TO_POINTER (self->code + 1);

  self->thread_id = gum_process_get_current_thread_id ();

  spin ();

  return NULL;
}

static void
hold_isa_spinner (IsaSpinner * self)
{
#ifdef HAVE_QNX
  g_assert_cmpint (ThreadCtl (_NTO_TCTL_ONE_THREAD_HOLD,
      GSIZE_TO_POINTER (self->thread_id)), ==, 0);
#endif
}

static void
release_isa_spinner (IsaSpinner * self)
{
#ifdef HAVE_QNX
  g_assert_cmpint (ThreadCtl (_NTO_TCTL_ONE_THREAD_CONT,
      GSIZE_TO_POINTER (self->thread_id)), ==, 0);
#endif
}

static GumAddress
redirect_isa_spinner (IsaSpinner * self,
                      GumAddress target)
{
  self->target = target;
  g_assert_true (gum_process_modify_thread (self->thread_id,
      observe_isa_spinner, self, GUM_MODIFY_THREAD_FLAGS_NONE));

  return self->seen_pc;
}

static void
await_isa_spinner_in (IsaSpinner * self,
                      GumAddress loop)
{
  gboolean progressed = FALSE;
  gboolean was_in_loop = FALSE;
  guint32 r0 = 0;
  gint64 deadline;

  deadline = g_get_monotonic_time () + (5 * G_USEC_PER_SEC);
  while (!progressed && g_get_monotonic_time () < deadline)
  {
    redirect_isa_spinner (self, 0);

    if (isa_spinner_is_in (self, loop))
    {
      progressed = was_in_loop && self->seen_r0 != r0;
      was_in_loop = TRUE;
      r0 = self->seen_r0;
    }
    else
    {
      was_in_loop = FALSE;
    }

    g_usleep (1000);
  }
  g_assert_true (progressed);
}

static gboolean
isa_spinner_is_in (IsaSpinner * self,
                   GumAddress loop)
{
  const gsize size = ((loop & 1) != 0) ? 4 : 8;

  return self->seen_pc >= loop && self->seen_pc < loop + size;
}

static void
observe_isa_spinner (GumThreadId thread_id,
                     GumCpuContext * cpu_context,
                     gpointer user_data)
{
  IsaSpinner * self = user_data;
  guint8 * below_sp;
  guint i;

  self->seen_pc = cpu_context->pc |
      (((cpu_context->cpsr & GUM_PSR_T_BIT) != 0) ? 1 : 0);
  self->seen_lr = cpu_context->lr;
  self->seen_r0 = cpu_context->r[0];

  below_sp = GSIZE_TO_POINTER (cpu_context->sp - SPINNER_STACK_MARK_SIZE);
  if (!self->stack_marked && self->seen_pc - self->code < sizeof (isa_spins))
  {
    self->sp = cpu_context->sp;
    memset (below_sp, SPINNER_STACK_MARK, SPINNER_STACK_MARK_SIZE);
    self->stack_marked = TRUE;
  }
  else if (self->stack_marked)
  {
    if (cpu_context->sp != self->sp)
      self->stack_intact = FALSE;
    for (i = 0; i != SPINNER_STACK_MARK_SIZE; i++)
    {
      if (below_sp[i] != SPINNER_STACK_MARK)
        self->stack_intact = FALSE;
    }
  }

  if (self->target == 0)
    return;

  cpu_context->pc = self->target & ~1U;
  if ((self->target & 1) != 0)
    cpu_context->cpsr |= GUM_PSR_T_BIT;
  else
    cpu_context->cpsr &= ~GUM_PSR_T_BIT;
}

TESTCASE (unfollow_should_not_recompile_summoned_blocks)
{
  WaitLoop loop;
  GThread * thread;
  GumEventSink * sink;
  volatile gint n_compiles = 0;
  gint n_compiles_before_unfollow;
  guint i;
  gint64 deadline;

  if (!check_thread_modification_support ())
    return;

  wait_loop_init (&loop, TEST_WAIT_NONE);

  thread = g_thread_new ("stalker-test-loop", run_wait_loop, &loop);
  while (loop.thread_id == 0)
    g_thread_yield ();

  sink = gum_event_sink_make_from_callback (GUM_COMPILE, count_compile_event,
      (gpointer) &n_compiles, NULL);
  gum_stalker_follow (fixture->stalker, loop.thread_id, NULL, sink);
  for (i = 0; i != 3; i++)
    wait_loop_step (&loop);
  g_usleep (10000);

  n_compiles_before_unfollow = g_atomic_int_get (&n_compiles);
  g_assert_cmpint (n_compiles_before_unfollow, !=, 0);

  gum_stalker_unfollow (fixture->stalker, loop.thread_id);

  deadline = g_get_monotonic_time () + (5 * G_USEC_PER_SEC);
  while (gum_stalker_garbage_collect (fixture->stalker) &&
      g_get_monotonic_time () < deadline)
  {
    wait_loop_step (&loop);
  }
  g_assert_false (gum_stalker_garbage_collect (fixture->stalker));

  g_assert_cmpint (g_atomic_int_get (&n_compiles), ==,
      n_compiles_before_unfollow);

  loop.stop = TRUE;
  wait_loop_wake (&loop);
  g_thread_join (thread);

  g_object_unref (sink);
  wait_loop_clear (&loop);
}

static void
count_compile_event (const GumEvent * event,
                     GumCpuContext * cpu_context,
                     gpointer user_data)
{
  volatile gint * n_compiles = user_data;

  g_atomic_int_inc (n_compiles);
}

void
wait_loop_init (WaitLoop * self,
                TestWaitKind kind)
{
  self->kind = kind;
  self->thread_id = 0;
  self->stop = FALSE;
  self->iterations = 0;
#ifndef HAVE_WINDOWS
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
#ifndef HAVE_WINDOWS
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
#ifndef HAVE_WINDOWS
    case TEST_WAIT_READ:
    {
      const guint8 byte = 0;

      g_assert_cmpint (write (self->pipe_fds[1], &byte, sizeof (byte)), ==,
          sizeof (byte));

      break;
    }
#endif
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
#ifndef HAVE_WINDOWS
    case TEST_WAIT_READ:
    {
      guint8 byte;

      g_assert_cmpint (read (self->pipe_fds[0], &byte, sizeof (byte)), ==,
          sizeof (byte));

      break;
    }
#endif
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

  if (!check_thread_modification_support ())
    return;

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

TESTCASE (pthread_create)
{
  int ret;
  pthread_t thread;
  int number = 0;

  fixture->sink->mask = GUM_NOTHING;

  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));

  ret = pthread_create (&thread, NULL, increment_integer, &number);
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

#ifdef HAVE_LINUX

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

typedef glong (* CloneSpawnFunc) (gpointer child_stack, guint * child_ran,
    volatile gint * child_tid);
typedef struct _Clone3Args Clone3Args;
typedef glong (* Clone3SpawnFunc) (Clone3Args * args, guint * child_ran);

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

typedef struct _CloneProbe CloneProbe;
typedef void (* CloneProbeSpawnFunc) (CloneProbe * probes, guint n);

struct _CloneProbe
{
  volatile gint tid;
  guint32 arg0;
  guint32 arg1;
  guint32 nr;
  guint32 regs[4];
  guint32 cpsr;
  guint32 child_regs[4];
  guint32 child_cpsr;
  guint32 parent_cpsr;
  Clone3Args args;
};

#define CLONE_PROBE_COUNT 4
#define CLONE_THREAD_FLAGS 0x350f00
#define CPSR_NZCVQ_MASK 0xf8000000

static void test_clone_child (TestArmStalkerFixture * fixture,
    GumAddress spawner);
static void test_clone3_child (TestArmStalkerFixture * fixture,
    GumAddress spawner);
static void test_clone_child_keeps_registers_and_flags (
    TestArmStalkerFixture * fixture, GumAddress spawner, guint32 nr);
static gboolean clone3_is_supported (void);

TESTCODE (arm_clone_spawner,
  0xb0, 0x40, 0x2d, 0xe9, /* push {r4, r5, r7, lr}   */
  0x01, 0x50, 0xa0, 0xe1, /* mov r5, r1              */
  0x00, 0x10, 0xa0, 0xe1, /* mov r1, r0              */
  0x02, 0x40, 0xa0, 0xe1, /* mov r4, r2              */
  0x35, 0x08, 0xa0, 0xe3, /* mov r0, 0x350000        */
  0x0f, 0x0c, 0x80, 0xe3, /* orr r0, r0, 0xf00       */
  0x78, 0x70, 0xa0, 0xe3, /* mov r7, 120             */
  0x00, 0x00, 0x00, 0xef, /* svc 0                   */
  0x00, 0x00, 0x50, 0xe3, /* cmp r0, 0               */
  0xb0, 0x80, 0xbd, 0x18, /* popne {r4, r5, r7, pc}  */
  0x01, 0x30, 0xa0, 0xe3, /* mov r3, 1               */
  0x00, 0x30, 0x85, 0xe5, /* str r3, [r5]            */
  0x00, 0x00, 0xa0, 0xe3, /* mov r0, 0               */
  0x01, 0x70, 0xa0, 0xe3, /* mov r7, 1               */
  0x00, 0x00, 0x00, 0xef, /* svc 0                   */
);

TESTCODE (thumb_clone_spawner,
  0xb0, 0xb5,             /* push {r4, r5, r7, lr}   */
  0x0d, 0x46,             /* mov r5, r1              */
  0x01, 0x46,             /* mov r1, r0              */
  0x14, 0x46,             /* mov r4, r2              */
  0x05, 0x48,             /* ldr r0, flags           */
  0x78, 0x27,             /* movs r7, 120            */
  0x00, 0xdf,             /* svc 0                   */
  0x00, 0x28,             /* cmp r0, #0              */
  0x04, 0xd1,             /* bne parent              */
  0x01, 0x23,             /* movs r3, 1              */
  0x2b, 0x60,             /* str r3, [r5]            */
  0x00, 0x20,             /* movs r0, 0              */
  0x01, 0x27,             /* movs r7, 1              */
  0x00, 0xdf,             /* svc 0                   */
  0xb0, 0xbd,             /* parent: pop {r4, r5, r7, pc} */
  0xc0, 0x46,             /* mov r8, r8              */
  LITERAL_WORD (0x350f00), /* flags: .word 0x350f00   */
);

TESTCODE (arm_clone3_spawner,
  0x80, 0x40, 0x2d, 0xe9, /* push {r7, lr}       */
  0x01, 0x20, 0xa0, 0xe1, /* mov r2, r1          */
  0x40, 0x10, 0xa0, 0xe3, /* mov r1, 64          */
  0x1b, 0x7e, 0xa0, 0xe3, /* mov r7, 0x1b0       */
  0x03, 0x70, 0x87, 0xe2, /* add r7, r7, 3       */
  0x00, 0x00, 0x00, 0xef, /* svc 0               */
  0x00, 0x00, 0x50, 0xe3, /* cmp r0, 0           */
  0x80, 0x80, 0xbd, 0x18, /* popne {r7, pc}      */
  0x01, 0x30, 0xa0, 0xe3, /* mov r3, 1           */
  0x00, 0x30, 0x82, 0xe5, /* str r3, [r2]        */
  0x00, 0x00, 0xa0, 0xe3, /* mov r0, 0           */
  0x01, 0x70, 0xa0, 0xe3, /* mov r7, 1           */
  0x00, 0x00, 0x00, 0xef, /* svc 0               */
);

TESTCODE (thumb_clone3_spawner,
  0x80, 0xb5,             /* push {r7, lr}       */
  0x0a, 0x46,             /* mov r2, r1          */
  0x40, 0x21,             /* movs r1, 64         */
  0x05, 0x4f,             /* ldr r7, nr_clone3   */
  0x00, 0xdf,             /* svc 0               */
  0x00, 0x28,             /* cmp r0, #0          */
  0x04, 0xd1,             /* bne parent          */
  0x01, 0x23,             /* movs r3, 1          */
  0x13, 0x60,             /* str r3, [r2]        */
  0x00, 0x20,             /* movs r0, 0          */
  0x01, 0x27,             /* movs r7, 1          */
  0x00, 0xdf,             /* svc 0               */
  0x80, 0xbd,             /* parent: pop {r7, pc} */
  0xc0, 0x46,             /* mov r8, r8          */
  LITERAL_WORD (435),     /* nr_clone3: .word 435 */
);

TESTCODE (arm_clone_probe_spawner,
  0xf0, 0x4f, 0x2d, 0xe9, /* push {r4-r11, lr} */
  0x00, 0x80, 0xa0, 0xe1, /* mov r8, r0        */
  0x01, 0xa0, 0xa0, 0xe1, /* mov r10, r1       */
                          /* loop:             */
  0x08, 0x20, 0xa0, 0xe1, /* mov r2, r8        */
  0x08, 0x40, 0xa0, 0xe1, /* mov r4, r8        */
  0x04, 0x00, 0x98, 0xe5, /* ldr r0, [r8, #4]  */
  0x08, 0x10, 0x98, 0xe5, /* ldr r1, [r8, #8]  */
  0x0c, 0x70, 0x98, 0xe5, /* ldr r7, [r8, #12] */
  0x10, 0x30, 0x98, 0xe5, /* ldr r3, [r8, #16] */
  0x14, 0x60, 0x98, 0xe5, /* ldr r6, [r8, #20] */
  0x18, 0x90, 0x98, 0xe5, /* ldr r9, [r8, #24] */
  0x1c, 0xb0, 0x98, 0xe5, /* ldr r11, [r8, #28] */
  0x20, 0x50, 0x98, 0xe5, /* ldr r5, [r8, #32] */
  0x05, 0xf0, 0x28, 0xe1, /* msr apsr_nzcvq, r5 */
  0x00, 0x00, 0x00, 0xef, /* svc 0             */
  0x00, 0x50, 0x0f, 0xe1, /* mrs r5, apsr      */
  0x00, 0x00, 0x50, 0xe3, /* cmp r0, 0         */
  0x04, 0x00, 0x00, 0x0a, /* beq child         */
  0x38, 0x50, 0x88, 0xe5, /* str r5, [r8, #56] */
  0x80, 0x80, 0x88, 0xe2, /* add r8, r8, #128  */
  0x01, 0xa0, 0x5a, 0xe2, /* subs r10, r10, #1 */
  0xec, 0xff, 0xff, 0x1a, /* bne loop          */
  0xf0, 0x8f, 0xbd, 0xe8, /* pop {r4-r11, pc}  */
                          /* child:            */
  0x24, 0x30, 0x82, 0xe5, /* str r3, [r2, #36] */
  0x28, 0x60, 0x82, 0xe5, /* str r6, [r2, #40] */
  0x2c, 0x90, 0x82, 0xe5, /* str r9, [r2, #44] */
  0x30, 0xb0, 0x82, 0xe5, /* str r11, [r2, #48] */
  0x34, 0x50, 0x82, 0xe5, /* str r5, [r2, #52] */
  0x00, 0x00, 0xa0, 0xe3, /* mov r0, #0        */
  0x01, 0x70, 0xa0, 0xe3, /* mov r7, #1        */
  0x00, 0x00, 0x00, 0xef, /* svc 0             */
);

TESTCODE (thumb_clone_probe_spawner,
  0xf0, 0xb5,             /* push {r4-r7, lr}  */
  0x44, 0x46,             /* mov r4, r8        */
  0x4d, 0x46,             /* mov r5, r9        */
  0x56, 0x46,             /* mov r6, r10       */
  0x5f, 0x46,             /* mov r7, r11       */
  0xf0, 0xb4,             /* push {r4-r7}      */
  0x80, 0x46,             /* mov r8, r0        */
  0x8a, 0x46,             /* mov r10, r1       */
                          /* loop:             */
  0x42, 0x46,             /* mov r2, r8        */
  0x44, 0x46,             /* mov r4, r8        */
  0x45, 0x46,             /* mov r5, r8        */
  0x68, 0x68,             /* ldr r0, [r5, #4]  */
  0xa9, 0x68,             /* ldr r1, [r5, #8]  */
  0xef, 0x68,             /* ldr r7, [r5, #12] */
  0x2b, 0x69,             /* ldr r3, [r5, #16] */
  0xae, 0x69,             /* ldr r6, [r5, #24] */
  0xb1, 0x46,             /* mov r9, r6        */
  0xee, 0x69,             /* ldr r6, [r5, #28] */
  0xb3, 0x46,             /* mov r11, r6       */
  0x6e, 0x69,             /* ldr r6, [r5, #20] */
  0x2d, 0x6a,             /* ldr r5, [r5, #32] */
  0x00, 0xf0, 0x1e, 0xe8, /* blx set_flags     */
  0x00, 0xdf,             /* svc 0             */
  0x00, 0xf0, 0x1e, 0xe8, /* blx get_flags     */
  0x00, 0x28,             /* cmp r0, #0        */
  0x0d, 0xd0,             /* beq child         */
  0x40, 0x46,             /* mov r0, r8        */
  0x85, 0x63,             /* str r5, [r0, #56] */
  0x80, 0x30,             /* adds r0, #128     */
  0x80, 0x46,             /* mov r8, r0        */
  0x50, 0x46,             /* mov r0, r10       */
  0x01, 0x38,             /* subs r0, #1       */
  0x82, 0x46,             /* mov r10, r0       */
  0xe3, 0xd1,             /* bne loop          */
  0xf0, 0xbc,             /* pop {r4-r7}       */
  0xa0, 0x46,             /* mov r8, r4        */
  0xa9, 0x46,             /* mov r9, r5        */
  0xb2, 0x46,             /* mov r10, r6       */
  0xbb, 0x46,             /* mov r11, r7       */
  0xf0, 0xbd,             /* pop {r4-r7, pc}   */
                          /* child:            */
  0x53, 0x62,             /* str r3, [r2, #36] */
  0x96, 0x62,             /* str r6, [r2, #40] */
  0x48, 0x46,             /* mov r0, r9        */
  0xd0, 0x62,             /* str r0, [r2, #44] */
  0x58, 0x46,             /* mov r0, r11       */
  0x10, 0x63,             /* str r0, [r2, #48] */
  0x55, 0x63,             /* str r5, [r2, #52] */
  0x00, 0x20,             /* movs r0, #0       */
  0x01, 0x27,             /* movs r7, #1       */
  0x00, 0xdf,             /* svc 0             */
                          /* set_flags:        */
  0x05, 0xf0, 0x28, 0xe1, /* msr apsr_nzcvq, r5 */
  0x1e, 0xff, 0x2f, 0xe1, /* bx lr             */
                          /* get_flags:        */
  0x00, 0x50, 0x0f, 0xe1, /* mrs r5, apsr      */
  0x1e, 0xff, 0x2f, 0xe1, /* bx lr             */
);

TESTCASE (arm_clone_child_should_start_unfollowed)
{
  test_clone_child (fixture, DUP_TESTCODE (arm_clone_spawner));
}

TESTCASE (thumb_clone_child_should_start_unfollowed)
{
  test_clone_child (fixture, DUP_TESTCODE (thumb_clone_spawner) + 1);
}

TESTCASE (arm_clone3_child_should_start_unfollowed)
{
  test_clone3_child (fixture, DUP_TESTCODE (arm_clone3_spawner));
}

TESTCASE (thumb_clone3_child_should_start_unfollowed)
{
  test_clone3_child (fixture, DUP_TESTCODE (thumb_clone3_spawner) + 1);
}

TESTCASE (arm_clone_child_should_keep_registers_and_flags)
{
  test_clone_child_keeps_registers_and_flags (fixture,
      DUP_TESTCODE (arm_clone_probe_spawner), __NR_clone);
}

TESTCASE (thumb_clone_child_should_keep_registers_and_flags)
{
  test_clone_child_keeps_registers_and_flags (fixture,
      DUP_TESTCODE (thumb_clone_probe_spawner) + 1, __NR_clone);
}

TESTCASE (absolute_thumb_clone_child_should_keep_registers_and_flags)
{
  _gum_stalker_force_absolute_addressing (fixture->stalker);

  test_clone_child_keeps_registers_and_flags (fixture,
      DUP_TESTCODE (thumb_clone_probe_spawner) + 1, __NR_clone);
}

TESTCASE (absolute_thumb1_clone_child_should_keep_registers_and_flags)
{
  _gum_stalker_force_thumb1_code (fixture->stalker);
  _gum_stalker_force_absolute_addressing (fixture->stalker);

  test_clone_child_keeps_registers_and_flags (fixture,
      DUP_TESTCODE (thumb_clone_probe_spawner) + 1, __NR_clone);
}

TESTCASE (arm_clone3_child_should_keep_registers_and_flags)
{
  test_clone_child_keeps_registers_and_flags (fixture,
      DUP_TESTCODE (arm_clone_probe_spawner), __NR_clone3);
}

TESTCASE (thumb_clone3_child_should_keep_registers_and_flags)
{
  test_clone_child_keeps_registers_and_flags (fixture,
      DUP_TESTCODE (thumb_clone_probe_spawner) + 1, __NR_clone3);
}

static void
test_clone_child (TestArmStalkerFixture * fixture,
                  GumAddress spawner)
{
  CloneSpawnFunc spawn;
  const gsize stack_size = 64 * 1024;
  guint8 * stack;
  volatile gint child_tid = 0;
  volatile guint child_ran = 0;
  glong ret;
  gint tid;

  spawn = GUM_POINTER_TO_FUNCPTR (CloneSpawnFunc, spawner);
  stack = g_malloc (stack_size);

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);
  ret = spawn (stack + stack_size, (guint *) &child_ran, &child_tid);
  gum_stalker_unfollow_me (fixture->stalker);
  g_assert_cmpint (ret, >, 0);

  while ((tid = child_tid) != 0)
    syscall (SYS_futex, &child_tid, FUTEX_WAIT, tid, NULL);
  g_assert_cmpuint (child_ran, ==, 1);

  g_free (stack);
}

static void
test_clone3_child (TestArmStalkerFixture * fixture,
                   GumAddress spawner)
{
  Clone3SpawnFunc spawn;
  const gsize stack_size = 64 * 1024;
  gpointer stack;
  volatile gint child_tid = 0;
  volatile guint child_ran = 0;
  Clone3Args args = { 0, };
  glong ret;
  gint tid;

  if (!clone3_is_supported ())
  {
    g_print ("<skipping, clone3 not supported by kernel> ");
    return;
  }

  spawn = GUM_POINTER_TO_FUNCPTR (Clone3SpawnFunc, spawner);
  stack = g_malloc (stack_size);

  args.flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
      CLONE_THREAD | CLONE_SYSVSEM | CLONE_PARENT_SETTID |
      CLONE_CHILD_CLEARTID;
  args.child_tid = GPOINTER_TO_SIZE (&child_tid);
  args.parent_tid = GPOINTER_TO_SIZE (&child_tid);
  args.stack = GPOINTER_TO_SIZE (stack);
  args.stack_size = stack_size;

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);
  ret = spawn (&args, (guint *) &child_ran);
  gum_stalker_unfollow_me (fixture->stalker);
  g_assert_cmpint (ret, >, 0);

  while ((tid = child_tid) != 0)
    syscall (SYS_futex, &child_tid, FUTEX_WAIT, tid, NULL);
  g_assert_cmpuint (child_ran, ==, 1);

  g_free (stack);
}

static void
test_clone_child_keeps_registers_and_flags (TestArmStalkerFixture * fixture,
                                            GumAddress spawner,
                                            guint32 nr)
{
  static const guint32 flags[CLONE_PROBE_COUNT] = {
    0x00000000, 0xf8000000, 0xa8000000, 0x50000000
  };
  const gsize stack_size = 16384;
  CloneProbeSpawnFunc spawn;
  CloneProbe * probes;
  guint8 * stacks;
  cpu_set_t original_cpus, one_cpu;
  gint cpu;
  guint i, j;
  gint tid;

  if (nr == __NR_clone3 && !clone3_is_supported ())
  {
    g_print ("<skipping, clone3 not supported by kernel> ");
    return;
  }

  spawn = GUM_POINTER_TO_FUNCPTR (CloneProbeSpawnFunc, spawner);
  probes = g_new0 (CloneProbe, CLONE_PROBE_COUNT);
  stacks = g_malloc (CLONE_PROBE_COUNT * stack_size);

  for (i = 0; i != CLONE_PROBE_COUNT; i++)
  {
    CloneProbe * p = &probes[i];
    guint8 * stack = stacks + (i * stack_size);

    p->nr = nr;
    if (nr == __NR_clone)
    {
      p->arg0 = CLONE_THREAD_FLAGS;
      p->arg1 = GPOINTER_TO_SIZE (stack + stack_size);
    }
    else
    {
      p->arg0 = GPOINTER_TO_SIZE (&p->args);
      p->arg1 = sizeof (Clone3Args);
      p->args.flags = CLONE_THREAD_FLAGS;
      p->args.child_tid = GPOINTER_TO_SIZE (&p->tid);
      p->args.parent_tid = GPOINTER_TO_SIZE (&p->tid);
      p->args.stack = GPOINTER_TO_SIZE (stack);
      p->args.stack_size = stack_size;
    }
    for (j = 0; j != G_N_ELEMENTS (p->regs); j++)
      p->regs[j] = 0x1000 * (i + 1) + j;
    p->cpsr = flags[i];
  }

  g_assert_cmpint (sched_getaffinity (0, sizeof (original_cpus),
      &original_cpus), ==, 0);
  for (cpu = 0; !CPU_ISSET (cpu, &original_cpus); cpu++)
    ;
  CPU_ZERO (&one_cpu);
  CPU_SET (cpu, &one_cpu);
  g_assert_cmpint (sched_setaffinity (0, sizeof (one_cpu), &one_cpu), ==, 0);

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);
  spawn (probes, CLONE_PROBE_COUNT);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpint (sched_setaffinity (0, sizeof (original_cpus),
      &original_cpus), ==, 0);

  for (i = 0; i != CLONE_PROBE_COUNT; i++)
  {
    CloneProbe * p = &probes[i];

    while ((tid = p->tid) != 0)
      syscall (SYS_futex, &p->tid, FUTEX_WAIT, tid, NULL);

    for (j = 0; j != G_N_ELEMENTS (p->regs); j++)
      g_assert_cmphex (p->child_regs[j], ==, p->regs[j]);
    g_assert_cmphex (p->child_cpsr & CPSR_NZCVQ_MASK, ==, flags[i]);
    g_assert_cmphex (p->parent_cpsr & CPSR_NZCVQ_MASK, ==, flags[i]);
  }

  g_free (stacks);
  g_free (probes);
}

static gboolean
clone3_is_supported (void)
{
  return syscall (__NR_clone3, NULL, 0) == -1 && errno != ENOSYS;
}

typedef enum _TestVforkAction TestVforkAction;
typedef guint (* VforkIssuerFunc) (void);

enum _TestVforkAction
{
  TEST_VFORK_EXIT,
  TEST_VFORK_EXEC
};

#define VFORK_CHILD_EXIT_CODE 42

static void test_vfork_child (TestArmStalkerFixture * fixture,
    GumAddress issuer, gsize child_start, gsize child_end);
static void test_vfork_from_c (TestArmStalkerFixture * fixture,
    TestVforkAction action);
static gboolean check_vfork_preserves_r7 (TestArmStalkerFixture * fixture,
    TestVforkAction action);
static void run_vfork_probe_child (TestVforkAction action);
static gint issue_vfork (TestVforkAction action, guint * canary);
static void test_vfork_after_kuser_tls_jump (TestArmStalkerFixture * fixture,
    const gchar * path);

TESTCODE (arm_vfork_issuer,
  0xf0, 0x4f, 0x2d, 0xe9, /* push {r4-r11, lr}    */
  0x33, 0x30, 0xa0, 0xe3, /* mov r3, #0x33        */
  0x66, 0x60, 0xa0, 0xe3, /* mov r6, #0x66        */
  0x99, 0x90, 0xa0, 0xe3, /* mov r9, #0x99        */
  0xbb, 0xb0, 0xa0, 0xe3, /* mov r11, #0xbb       */
  0xbe, 0x70, 0xa0, 0xe3, /* mov r7, #190         */
  0x00, 0x00, 0x00, 0xef, /* svc 0                */
  0x00, 0x00, 0x50, 0xe3, /* cmp r0, #0           */
  0x04, 0x00, 0x00, 0x1a, /* bne parent           */
                          /* child:               */
  0x01, 0x30, 0xa0, 0xe3, /* mov r3, #1           */
  0xff, 0xff, 0xff, 0xea, /* b child_exit         */
                          /* child_exit:          */
  0x2a, 0x00, 0xa0, 0xe3, /* mov r0, #42          */
  0x01, 0x70, 0xa0, 0xe3, /* mov r7, #1           */
  0x00, 0x00, 0x00, 0xef, /* svc 0                */
                          /* parent:              */
  0xff, 0xff, 0xff, 0xea, /* b check              */
                          /* check:               */
  0x00, 0x00, 0xa0, 0xe3, /* mov r0, #0           */
  0x33, 0x00, 0x53, 0xe3, /* cmp r3, #0x33        */
  0x01, 0x00, 0x80, 0x13, /* orrne r0, r0, #1     */
  0x66, 0x00, 0x56, 0xe3, /* cmp r6, #0x66        */
  0x02, 0x00, 0x80, 0x13, /* orrne r0, r0, #2     */
  0x99, 0x00, 0x59, 0xe3, /* cmp r9, #0x99        */
  0x04, 0x00, 0x80, 0x13, /* orrne r0, r0, #4     */
  0xbb, 0x00, 0x5b, 0xe3, /* cmp r11, #0xbb       */
  0x08, 0x00, 0x80, 0x13, /* orrne r0, r0, #8     */
  0xf0, 0x8f, 0xbd, 0xe8  /* pop {r4-r11, pc}     */
);

TESTCODE (thumb_vfork_issuer,
  0xf0, 0xb5, /* push {r4-r7, lr}   */
  0x4c, 0x46, /* mov r4, r9         */
  0x5d, 0x46, /* mov r5, r11        */
  0x30, 0xb4, /* push {r4, r5}      */
  0x33, 0x23, /* movs r3, #0x33     */
  0x66, 0x26, /* movs r6, #0x66     */
  0x99, 0x20, /* movs r0, #0x99     */
  0x81, 0x46, /* mov r9, r0         */
  0xbb, 0x20, /* movs r0, #0xbb     */
  0x83, 0x46, /* mov r11, r0        */
  0xbe, 0x27, /* movs r7, #190      */
  0x00, 0xdf, /* svc 0              */
  0x00, 0x28, /* cmp r0, #0         */
  0x04, 0xd1, /* bne parent         */
              /* child:             */
  0x01, 0x23, /* movs r3, #1        */
  0xff, 0xe7, /* b child_exit       */
              /* child_exit:        */
  0x2a, 0x20, /* movs r0, #42       */
  0x01, 0x27, /* movs r7, #1        */
  0x00, 0xdf, /* svc 0              */
              /* parent:            */
  0xff, 0xe7, /* b check            */
              /* check:             */
  0x00, 0x20, /* movs r0, #0        */
  0x33, 0x2b, /* cmp r3, #0x33      */
  0x00, 0xd0, /* beq 1f             */
  0x01, 0x30, /* adds r0, #1        */
              /* 1:                 */
  0x66, 0x2e, /* cmp r6, #0x66      */
  0x00, 0xd0, /* beq 2f             */
  0x02, 0x30, /* adds r0, #2        */
              /* 2:                 */
  0x49, 0x46, /* mov r1, r9         */
  0x99, 0x29, /* cmp r1, #0x99      */
  0x00, 0xd0, /* beq 3f             */
  0x04, 0x30, /* adds r0, #4        */
              /* 3:                 */
  0x59, 0x46, /* mov r1, r11        */
  0xbb, 0x29, /* cmp r1, #0xbb      */
  0x00, 0xd0, /* beq 4f             */
  0x08, 0x30, /* adds r0, #8        */
              /* 4:                 */
  0x30, 0xbc, /* pop {r4, r5}       */
  0xa1, 0x46, /* mov r9, r4         */
  0xab, 0x46, /* mov r11, r5        */
  0xf0, 0xbd  /* pop {r4-r7, pc}    */
);

TESTCASE (arm_vfork_child_should_start_unfollowed)
{
  test_vfork_child (fixture, DUP_TESTCODE (arm_vfork_issuer), 36, 56);
}

TESTCASE (thumb_vfork_child_should_start_unfollowed)
{
  test_vfork_child (fixture, DUP_TESTCODE (thumb_vfork_issuer) + 1, 28, 38);
}

static void
test_vfork_child (TestArmStalkerFixture * fixture,
                  GumAddress issuer,
                  gsize child_start,
                  gsize child_end)
{
  GumAddress code;
  guint corrupted_regs;
  int status;
  guint i;

  code = issuer & ~1;

  fixture->sink->mask = GUM_COMPILE;
  corrupted_regs = FOLLOW_AND_INVOKE (issuer);

  g_assert_cmpint (waitpid (-1, &status, 0), >, 0);
  g_assert_true (WIFEXITED (status));
  g_assert_cmpint (WEXITSTATUS (status), ==, VFORK_CHILD_EXIT_CODE);

  g_assert_cmpuint (corrupted_regs, ==, 0);

  for (i = 0; i != fixture->sink->events->length; i++)
  {
    const GumCompileEvent * ev =
        &g_array_index (fixture->sink->events, GumEvent, i).compile;
    GumAddress start = GUM_ADDRESS (ev->start) & ~1;

    g_assert_false (start >= code + child_start && start < code + child_end);
  }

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
test_vfork_from_c (TestArmStalkerFixture * fixture,
                   TestVforkAction action)
{
  guint canary = 0x1234;
  gint status;

  if (!check_vfork_preserves_r7 (fixture, action))
    return;

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);
  status = issue_vfork (action, &canary);
  g_assert_true (gum_stalker_is_following_me (fixture->stalker));
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_false (gum_stalker_is_following_me (fixture->stalker));
  g_assert_cmpuint (canary, ==, 0x1234);
  g_assert_true (WIFEXITED (status));
  g_assert_cmpint (WEXITSTATUS (status), ==, VFORK_CHILD_EXIT_CODE);
  g_assert_false (gum_stalker_garbage_collect (fixture->stalker));
}

TESTCODE (arm_vfork_r7_probe,
  0xf0, 0x41, 0x2d, 0xe9, /* push {r4, r5, r6, r7, r8, lr} */
  0x01, 0x40, 0xa0, 0xe1, /* mov r4, r1                    */
  0x02, 0x50, 0xa0, 0xe1, /* mov r5, r2                    */
  0x03, 0x60, 0xa0, 0xe1, /* mov r6, r3                    */
  0x12, 0x7c, 0xa0, 0xe3, /* mov r7, #0x1200               */
  0x34, 0x70, 0x87, 0xe2, /* add r7, r7, #0x34             */
  0x30, 0xff, 0x2f, 0xe1, /* blx r0                        */
  0x00, 0x00, 0x50, 0xe3, /* cmp r0, #0                    */
  0x01, 0x00, 0x00, 0x1a, /* bne parent                    */
  0x05, 0x00, 0xa0, 0xe1, /* mov r0, r5                    */
  0x34, 0xff, 0x2f, 0xe1, /* blx r4                        */
                          /* parent:                       */
  0x00, 0x70, 0x86, 0xe5, /* str r7, [r6]                  */
  0xf0, 0x81, 0xbd, 0xe8, /* pop {r4, r5, r6, r7, r8, pc}  */
);

static gboolean
check_vfork_preserves_r7 (TestArmStalkerFixture * fixture,
                          TestVforkAction action)
{
  pid_t (* probe) (pid_t (* fork_impl) (void),
      void (* child) (TestVforkAction action), TestVforkAction action,
      guint * r7);
  pid_t pid;
  guint r7 = 0;
  gint status;

  probe = GUM_POINTER_TO_FUNCPTR (pid_t (*) (pid_t (*) (void),
      void (*) (TestVforkAction), TestVforkAction, guint *),
      DUP_TESTCODE (arm_vfork_r7_probe));

  pid = probe (vfork, run_vfork_probe_child, action, &r7);
  g_assert_cmpint (pid, >, 0);
  g_assert_cmpint (waitpid (pid, &status, 0), ==, pid);

  if (r7 != 0x1234)
  {
    g_test_skip ("This libc's vfork() reloads r7 from below the caller's SP, "
        "where the child's calls write (glibc 2.5 ARM EABI)");
    return FALSE;
  }

  return TRUE;
}

static void
run_vfork_probe_child (TestVforkAction action)
{
  if (action == TEST_VFORK_EXEC)
  {
    char * argv[] = { "/nonexistent", NULL };

    execve (argv[0], argv, environ);
  }

  _exit (VFORK_CHILD_EXIT_CODE);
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

    _exit (VFORK_CHILD_EXIT_CODE);
  }

  *canary ^= 0x5555;
  waitpid (pid, &status, 0);
  *canary ^= 0x5555;

  return status;
}

TESTCODE (arm_kuser_tls_vfork_issuer,
  0xf0, 0x40, 0x2d, 0xe9, /* push {r4, r5, r6, r7, lr} */
  0x00, 0x50, 0xa0, 0xe1, /* mov r5, r0                */
  0x0f, 0x0a, 0xe0, 0xe3, /* mvn r0, #0xf000           */
  0x0f, 0xe0, 0xa0, 0xe1, /* mov lr, pc                */
  0x1f, 0xf0, 0x40, 0xe2, /* sub pc, r0, #31           */
  0x00, 0x40, 0xa0, 0xe1, /* mov r4, r0                */
  0xbe, 0x70, 0xa0, 0xe3, /* mov r7, #190              */
  0x00, 0x00, 0x00, 0xef, /* svc #0                    */
  0x00, 0x00, 0x50, 0xe3, /* cmp r0, #0                */
  0x09, 0x00, 0x00, 0x1a, /* bne parent                */
  0x00, 0x00, 0x55, 0xe3, /* cmp r5, #0                */
  0x04, 0x00, 0x00, 0x0a, /* beq leave                 */
  0x05, 0x00, 0xa0, 0xe1, /* mov r0, r5                */
  0x00, 0x10, 0xa0, 0xe3, /* mov r1, #0                */
  0x00, 0x20, 0xa0, 0xe3, /* mov r2, #0                */
  0x0b, 0x70, 0xa0, 0xe3, /* mov r7, #11               */
  0x00, 0x00, 0x00, 0xef, /* svc #0                    */
                          /* leave:                    */
  0x2a, 0x00, 0xa0, 0xe3, /* mov r0, #42               */
  0x01, 0x70, 0xa0, 0xe3, /* mov r7, #1                */
  0x00, 0x00, 0x00, 0xef, /* svc #0                    */
                          /* parent:                   */
  0x04, 0x10, 0xa0, 0xe1, /* mov r1, r4                */
  0xf0, 0x80, 0xbd, 0xe8  /* pop {r4, r5, r6, r7, pc}  */
);

TESTCASE (vfork_after_kuser_tls_jump_should_let_child_exit)
{
  test_vfork_after_kuser_tls_jump (fixture, NULL);
}

TESTCASE (vfork_after_kuser_tls_jump_should_let_child_exec)
{
  test_vfork_after_kuser_tls_jump (fixture, "/nonexistent");
}

static void
test_vfork_after_kuser_tls_jump (TestArmStalkerFixture * fixture,
                                 const gchar * path)
{
  guint64 (* issue) (const gchar * path);
  gpointer (* get_tls) (void);
  guint64 result;
  pid_t pid;
  gpointer tls;
  gint status;

  if (!check_kuser_helpers (1))
    return;

  issue = GUM_POINTER_TO_FUNCPTR (guint64 (*) (const gchar *),
      DUP_TESTCODE (arm_kuser_tls_vfork_issuer));
  get_tls = GUM_POINTER_TO_FUNCPTR (gpointer (*) (void),
      GSIZE_TO_POINTER (0xffff0fe0));

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);
  result = issue (path);
  gum_stalker_unfollow_me (fixture->stalker);

#if G_BYTE_ORDER == G_LITTLE_ENDIAN
  pid = result & 0xffffffff;
  tls = GSIZE_TO_POINTER (result >> 32);
#else
  pid = result >> 32;
  tls = GSIZE_TO_POINTER (result & 0xffffffff);
#endif

  g_assert_cmpint (pid, >, 0);
  g_assert_true (tls == get_tls ());
  g_assert_cmpint (waitpid (pid, &status, 0), ==, pid);
  g_assert_true (WIFEXITED (status));
  g_assert_cmpint (WEXITSTATUS (status), ==, VFORK_CHILD_EXIT_CODE);
  g_assert_false (gum_stalker_garbage_collect (fixture->stalker));
}
#endif

TESTCASE (heap_api)
{
  gpointer p;

#if defined (HAVE_ANDROID) && defined (HAVE_ARM)
  if (!g_test_slow ())
  {
    g_print ("<skipping, run in slow mode> ");
    return;
  }
#endif

  fixture->sink->mask = GUM_EXEC | GUM_CALL | GUM_RET;

  gum_stalker_follow_me (fixture->stalker, fixture->transformer,
      GUM_EVENT_SINK (fixture->sink));
  p = malloc (1);
  free (p);
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmpuint (fixture->sink->events->length, >, 0);
}

#ifdef HAVE_QNX

TESTCODE (arm_failed_kernel_call,
  0x30, 0x40, 0x2d, 0xe9, /* push {r4, r5, lr} */
  0x00, 0x00, 0xe0, 0xe3, /* mvn r0, #0        */
  0x00, 0x10, 0xa0, 0xe3, /* mov r1, #0        */
  0x00, 0x20, 0xa0, 0xe3, /* mov r2, #0        */
  0x00, 0x30, 0xa0, 0xe3, /* mov r3, #0        */
  0x00, 0x40, 0xa0, 0xe3, /* mov r4, #0        */
  0x00, 0x50, 0xa0, 0xe3, /* mov r5, #0        */
  0x0b, 0xc0, 0xa0, 0xe3, /* mov ip, #11       */
  0x00, 0x00, 0x00, 0xef, /* svc #0            */
  0x01, 0x50, 0x85, 0xe2, /* add r5, r5, #1    */
  0x02, 0x50, 0x85, 0xe2, /* add r5, r5, #2    */
  0x04, 0x50, 0x85, 0xe2, /* add r5, r5, #4    */
  0x05, 0x00, 0xa0, 0xe1, /* mov r0, r5        */
  0x30, 0x80, 0xbd, 0xe8  /* pop {r4, r5, pc}  */
);

TESTCASE (arm_failed_kernel_call_should_skip_success_path)
{
  INVOKE_ARM_EXPECTING (GUM_NOTHING, arm_failed_kernel_call, 2 + 4);
}

TESTCODE (thumb_failed_kernel_call,
  0x70, 0xb5,             /* push {r4-r6, lr}  */
  0x0b, 0x26,             /* movs r6, #11      */
  0x00, 0x20,             /* movs r0, #0       */
  0xc0, 0x43,             /* mvns r0, r0       */
  0x00, 0x21,             /* movs r1, #0       */
  0x00, 0x22,             /* movs r2, #0       */
  0x00, 0x23,             /* movs r3, #0       */
  0x00, 0x24,             /* movs r4, #0       */
  0x00, 0x25,             /* movs r5, #0       */
  0xb4, 0x46,             /* mov ip, r6        */
  0x00, 0xdf,             /* svc #0            */
  0x01, 0x35,             /* adds r5, #1       */
  0x02, 0x35,             /* adds r5, #2       */
  0x04, 0x35,             /* adds r5, #4       */
  0x08, 0x35,             /* adds r5, #8       */
  0x28, 0x46,             /* mov r0, r5        */
  0x70, 0xbd              /* pop {r4-r6, pc}   */
);

TESTCASE (thumb_failed_kernel_call_should_skip_success_path)
{
  INVOKE_THUMB_EXPECTING (GUM_NOTHING, thumb_failed_kernel_call, 4 + 8);
}

#endif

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
patch_code_pointer_on_thread (CodePatcher * patcher,
                              GumAddress code,
                              guint offset,
                              GumAddress value)
{
  gint request;

  /*
   * Run the patch on the unstalked patcher thread: tracing patch_code()'s
   * /proc/self/maps read never settles at trust threshold -1.
   */
  patcher->code = code;
  patcher->offset = offset;
  patcher->value = value;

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
      patch_code_pointer (self->code, self->offset, self->value);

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
patch_code_pointer (GumAddress code,
                    guint offset,
                    GumAddress value)
{
  gum_memory_patch_code (GSIZE_TO_POINTER (code + offset), sizeof (gpointer),
      patch_code_pointer_slot, GSIZE_TO_POINTER (value));
}

static void
patch_code_pointer_slot (gpointer mem,
                         gpointer user_data)
{
  gpointer * slot = mem;
  gpointer value = user_data;

  *slot = value;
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
  PrefetchArena arena;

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

  prefetch_arena_init (&arena);

  /* Run the child */
  prefetch_run_child (fixture->stalker, fixture->workload_input, &arena,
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
  prefetch_run_child (fixture->stalker, fixture->workload_input, &arena,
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
  prefetch_arena_clear (&arena);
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
                    const GumMemoryRange * input,
                    PrefetchArena * arena,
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

    prefetch_arena_reset (arena);

    gum_stalker_activate (stalker, prefetch_activation_target);
    prefetch_activation_target ();
    run_workload (input, &arena->allocator);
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

static void
prefetch_arena_init (PrefetchArena * self)
{
  self->allocator.alloc = prefetch_arena_alloc;
  self->allocator.free = prefetch_arena_free;
  self->allocator.opaque = self;
  self->base = gum_memory_allocate (NULL, PREFETCH_ARENA_SIZE,
      gum_query_page_size (), GUM_PAGE_RW);
  self->size = PREFETCH_ARENA_SIZE;
  self->used = 0;
}

static void
prefetch_arena_clear (PrefetchArena * self)
{
  gum_memory_free (self->base, self->size);
}

static void
prefetch_arena_reset (PrefetchArena * self)
{
  self->used = 0;
}

static void *
prefetch_arena_alloc (void * opaque,
                      size_t nmemb,
                      size_t size)
{
  PrefetchArena * self = opaque;
  gsize offset;

  offset = GUM_ALIGN_SIZE (self->used, PREFETCH_ARENA_ALIGNMENT);
  g_assert_cmpuint (offset + (nmemb * size), <=, self->size);
  self->used = offset + (nmemb * size);

  return self->base + offset;
}

static void
prefetch_arena_free (void * opaque,
                     void * ptr)
{
}

#endif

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

  if (!check_thread_modification_support ())
    return;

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

  if (!check_thread_modification_support ())
    return;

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

  if (!check_thread_modification_support ())
    return;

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

  if (!check_thread_modification_support ())
    return;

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

  if (!check_thread_modification_support ())
    return;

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

  if (!check_thread_modification_support ())
    return;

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

  if (!check_thread_modification_support ())
    return;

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

  if (!check_thread_modification_support ())
    return;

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

  if (!check_thread_modification_support ())
    return;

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

TESTCASE (run_on_thread_should_preserve_followed_arm_state)
{
  check_sentinels_across_runs (fixture, SENTINEL_LOOP_ARM);
}

TESTCASE (run_on_thread_should_preserve_followed_thumb_state)
{
  check_sentinels_across_runs (fixture, SENTINEL_LOOP_THUMB);
}

TESTCASE (run_on_thread_should_preserve_it_block)
{
  SentinelLoop loop;
  volatile gint runs;
  guint i;
  gint64 deadline;

  if (!check_thumb2_support () || !check_thread_modification_support ())
    return;

  sentinel_loop_start (&loop, SENTINEL_LOOP_THUMB_IT, 0);

  runs = 0;
  for (i = 0; i != 300; i++)
  {
    g_assert_true (gum_stalker_run_on_thread_sync (fixture->stalker,
        loop.thread_id, count_run, (gpointer) &runs));
  }
  sentinel_loop_await_progress (&loop);
  g_assert_cmpuint (loop.failure, ==, SENTINEL_FAILURE_NONE);
  g_assert_cmpint (runs, ==, 300);

  deadline = g_get_monotonic_time () + (5 * G_USEC_PER_SEC);
  while (gum_stalker_garbage_collect (fixture->stalker) &&
      g_get_monotonic_time () < deadline)
  {
    sentinel_loop_await_progress (&loop);
  }
  g_assert_false (gum_stalker_garbage_collect (fixture->stalker));

  sentinel_loop_stop (&loop);
}

TESTCASE (follow_should_wait_out_it_block)
{
  SentinelLoop loop;
  guint i;
  gint64 deadline;

  if (!check_thumb2_support () || !check_thread_modification_support ())
    return;

  sentinel_loop_start (&loop, SENTINEL_LOOP_THUMB_IT, 0);

  for (i = 0; i != 50; i++)
  {
    gum_stalker_follow (fixture->stalker, loop.thread_id, NULL,
        GUM_EVENT_SINK (fixture->sink));
    sentinel_loop_await_progress (&loop);

    gum_stalker_unfollow (fixture->stalker, loop.thread_id);
    deadline = g_get_monotonic_time () + (5 * G_USEC_PER_SEC);
    while (gum_stalker_garbage_collect (fixture->stalker) &&
        g_get_monotonic_time () < deadline)
    {
      sentinel_loop_await_progress (&loop);
    }
  }
  g_assert_cmpuint (loop.failure, ==, SENTINEL_FAILURE_NONE);

  sentinel_loop_stop (&loop);
}

TESTCODE (probe_ge,
  0x0f, 0x08, 0xa0, 0xe3, /* mov r0, 0xf0000      */
  0x00, 0xf0, 0x24, 0xe1, /* msr cpsr_s, r0       */
  0x00, 0x00, 0x0f, 0xe1, /* mrs r0, cpsr         */
  0x0f, 0x08, 0x00, 0xe2, /* and r0, r0, 0xf0000  */
  0x00, 0x10, 0xa0, 0xe3, /* mov r1, 0            */
  0x01, 0xf0, 0x24, 0xe1, /* msr cpsr_s, r1       */
  0x1e, 0xff, 0x2f, 0xe1  /* bx lr                */
);

TESTCODE (clobber_ge,
  0x00, 0x00, 0xa0, 0xe3, /* mov r0, 0            */
  0x00, 0xf0, 0x24, 0xe1, /* msr cpsr_s, r0       */
  0x1e, 0xff, 0x2f, 0xe1  /* bx lr                */
);

static void
check_sentinels_across_runs (TestArmStalkerFixture * fixture,
                             SentinelLoopKind kind)
{
  SentinelLoop loop;
  gboolean plant_ge;
  guint i;
  gint64 deadline;

  if (!check_thread_modification_support ())
    return;

  plant_ge = kind == SENTINEL_LOOP_ARM && check_ge_support (fixture);

  sentinel_loop_start (&loop, kind, plant_ge ? SENTINEL_GE : 0);
  if (plant_ge)
  {
    loop.clobber_ge = GUM_POINTER_TO_FUNCPTR (void (*) (void),
        DUP_TESTCODE (clobber_ge));
  }

  gum_stalker_follow (fixture->stalker, loop.thread_id, NULL,
      GUM_EVENT_SINK (fixture->sink));
  sentinel_loop_await_progress (&loop);

  for (i = 0; i != 300; i++)
  {
    g_assert_true (gum_stalker_run_on_thread_sync (fixture->stalker,
        loop.thread_id, count_run_clobbering_ge, &loop));
  }
  sentinel_loop_await_progress (&loop);
  g_assert_cmpuint (loop.failure, ==, SENTINEL_FAILURE_NONE);
  g_assert_cmpint (loop.runs, ==, 300);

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

static gboolean
check_ge_support (TestArmStalkerFixture * fixture)
{
  guint32 (* probe) (void);

  probe = GUM_POINTER_TO_FUNCPTR (guint32 (*) (void),
      DUP_TESTCODE (probe_ge));

  return probe () == 0xf0000;
}

static void
count_run_clobbering_ge (const GumCpuContext * cpu_context,
                         gpointer user_data)
{
  SentinelLoop * loop = user_data;

  if (loop->clobber_ge != NULL)
    loop->clobber_ge ();

  loop->runs++;
}

static void
sentinel_loop_start (SentinelLoop * self,
                     SentinelLoopKind kind,
                     guint32 ge)
{
  guint i;

  memset (self, 0, sizeof (SentinelLoop));
  self->canary = SENTINEL_CANARY;
  self->ge = ge;

  self->expected[0] = GPOINTER_TO_SIZE (self);
  for (i = 1; i != SENTINEL_N_SLOTS; i++)
    self->expected[i] = 0x11111111U * i;
  self->expected[1] = 0x7fffffffU;
  self->expected[2] = 0xffffffffU;

  self->code_size = gum_query_page_size ();
  self->code = gum_memory_allocate (NULL, self->code_size, self->code_size,
      GUM_PAGE_RW);

  if (kind == SENTINEL_LOOP_ARM)
  {
    GumArmWriter cw;

    gum_arm_writer_init (&cw, self->code);
    write_arm_sentinel_loop (self, &cw);
    gum_arm_writer_clear (&cw);

    self->entrypoint = self->code;
  }
  else
  {
    GumThumbWriter cw;

    gum_thumb_writer_init (&cw, self->code);
    if (kind == SENTINEL_LOOP_THUMB)
      write_thumb_sentinel_loop (self, &cw);
    else
      write_thumb_it_loop (self, &cw);
    gum_thumb_writer_clear (&cw);

    self->entrypoint = self->code + 1;
  }

  gum_memory_mark_code (self->code, self->code_size);

  self->thread = g_thread_new ("sentinel-loop", run_sentinel_loop, self);
  sentinel_loop_await_progress (self);
}

static void
write_arm_sentinel_loop (SentinelLoop * self,
                         GumArmWriter * cw)
{
  const gboolean has_vfp = (gum_query_cpu_features () & GUM_CPU_VFP2) != 0;
  gconstpointer loop = "loop";
  gconstpointer flags_failed = "flags_failed";
  gconstpointer register_failed = "register_failed";
  gconstpointer stack_failed = "stack_failed";
  gconstpointer failed = "failed";
  gconstpointer next = "next";
  guint n_slots, i;

  n_slots = has_vfp ? SENTINEL_N_SLOTS : SENTINEL_N_CORE_REGS;

  gum_arm_writer_put_push_regs (cw, 9, ARM_REG_R4, ARM_REG_R5, ARM_REG_R6,
      ARM_REG_R7, ARM_REG_R8, ARM_REG_R9, ARM_REG_R10, ARM_REG_R11,
      ARM_REG_LR);

  gum_arm_writer_put_label (cw, loop);

  gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_R1, SENTINEL_CANARY);
  for (i = 1; i <= SENTINEL_N_CANARIES; i++)
  {
    gum_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_R1, ARM_REG_SP,
        -(gssize) (i * 4));
  }

  if (self->ge != 0)
  {
    gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_R1, self->ge);
    gum_arm_writer_put_instruction (cw, 0xe124f001); /* msr cpsr_s, r1 */
  }

  for (i = 1; i != 13; i++)
  {
    gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_R0 + i,
        self->expected[i]);
  }
  gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_LR, self->expected[13]);

  if (has_vfp)
  {
    gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_R1, self->expected[14]);
    gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_R2, self->expected[15]);
    gum_arm_writer_put_instruction (cw, 0xec421b10); /* vmov d0, r1, r2 */
    gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_R1, self->expected[16]);
    gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_R2, self->expected[17]);
    gum_arm_writer_put_instruction (cw, 0xec421b17); /* vmov d7, r1, r2 */
    gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_R1, self->expected[1]);
    gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_R2, self->expected[2]);
  }

  gum_arm_writer_put_instruction (cw, 0xe1510002); /* cmp r1, r2 */

  for (i = 0; i != 128; i++)
    gum_arm_writer_put_nop (cw);

  gum_arm_writer_put_b_cond_label (cw, ARM_CC_PL, flags_failed);
  gum_arm_writer_put_b_cond_label (cw, ARM_CC_EQ, flags_failed);
  gum_arm_writer_put_b_cond_label (cw, ARM_CC_HS, flags_failed);
  gum_arm_writer_put_b_cond_label (cw, ARM_CC_VC, flags_failed);

  gum_arm_writer_put_instruction (cw, 0xe8805fff); /* stm r0, {r0-r12, lr} */

  if (has_vfp)
  {
    gum_arm_writer_put_instruction (cw, 0xec521b10); /* vmov r1, r2, d0 */
    gum_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_R1, ARM_REG_R0,
        14 * 4);
    gum_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_R2, ARM_REG_R0,
        15 * 4);
    gum_arm_writer_put_instruction (cw, 0xec521b17); /* vmov r1, r2, d7 */
    gum_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_R1, ARM_REG_R0,
        16 * 4);
    gum_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_R2, ARM_REG_R0,
        17 * 4);
  }

  for (i = 0; i != n_slots; i++)
  {
    gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R1, ARM_REG_R0, i * 4);
    gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_R2, self->expected[i]);
    gum_arm_writer_put_instruction (cw, 0xe1510002); /* cmp r1, r2 */
    gum_arm_writer_put_b_cond_label (cw, ARM_CC_NE, register_failed);
  }

  if (self->ge != 0)
  {
    gum_arm_writer_put_instruction (cw, 0xe10f1000); /* mrs r1, cpsr */
    gum_arm_writer_put_instruction (cw, 0xe201180f); /* and r1, r1, 0xf0000 */
    gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_R2, self->ge);
    gum_arm_writer_put_instruction (cw, 0xe1510002); /* cmp r1, r2 */
    gum_arm_writer_put_b_cond_label (cw, ARM_CC_NE, flags_failed);
  }

  gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_R2, SENTINEL_CANARY);
  for (i = 1; i <= SENTINEL_N_CANARIES; i++)
  {
    gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R1, ARM_REG_SP,
        -(gssize) (i * 4));
    gum_arm_writer_put_instruction (cw, 0xe1510002); /* cmp r1, r2 */
    gum_arm_writer_put_b_cond_label (cw, ARM_CC_NE, stack_failed);
  }

  gum_arm_writer_put_label (cw, next);
  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R1, ARM_REG_R0,
      G_STRUCT_OFFSET (SentinelLoop, iterations));
  gum_arm_writer_put_add_reg_reg_imm (cw, ARM_REG_R1, ARM_REG_R1, 1);
  gum_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_R1, ARM_REG_R0,
      G_STRUCT_OFFSET (SentinelLoop, iterations));
  gum_arm_writer_put_ldr_reg_reg_offset (cw, ARM_REG_R1, ARM_REG_R0,
      G_STRUCT_OFFSET (SentinelLoop, stop));
  gum_arm_writer_put_cmp_reg_imm (cw, ARM_REG_R1, 0);
  gum_arm_writer_put_b_cond_label (cw, ARM_CC_EQ, loop);
  gum_arm_writer_put_pop_regs (cw, 9, ARM_REG_R4, ARM_REG_R5, ARM_REG_R6,
      ARM_REG_R7, ARM_REG_R8, ARM_REG_R9, ARM_REG_R10, ARM_REG_R11,
      ARM_REG_PC);

  gum_arm_writer_put_label (cw, flags_failed);
  gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_R1,
      SENTINEL_FAILURE_FLAGS);
  gum_arm_writer_put_b_label (cw, failed);

  gum_arm_writer_put_label (cw, register_failed);
  gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_R1,
      SENTINEL_FAILURE_REGISTER);
  gum_arm_writer_put_b_label (cw, failed);

  gum_arm_writer_put_label (cw, stack_failed);
  gum_arm_writer_put_ldr_reg_address (cw, ARM_REG_R1,
      SENTINEL_FAILURE_STACK);

  gum_arm_writer_put_label (cw, failed);
  gum_arm_writer_put_str_reg_reg_offset (cw, ARM_REG_R1, ARM_REG_R0,
      G_STRUCT_OFFSET (SentinelLoop, failure));
  gum_arm_writer_put_b_label (cw, next);

  gum_arm_writer_flush (cw);
}

static void
write_thumb_sentinel_loop (SentinelLoop * self,
                           GumThumbWriter * cw)
{
  const guint expected_offset = G_STRUCT_OFFSET (SentinelLoop, expected);
  const guint failure_slot = G_STRUCT_OFFSET (SentinelLoop, failure) / 4;
  const guint iterations_slot = G_STRUCT_OFFSET (SentinelLoop, iterations) / 4;
  const guint stop_slot = G_STRUCT_OFFSET (SentinelLoop, stop) / 4;
  const guint canary_slot = G_STRUCT_OFFSET (SentinelLoop, canary) / 4;
  gconstpointer loop = "loop";
  gconstpointer flags_failed = "flags_failed";
  gconstpointer register_failed = "register_failed";
  gconstpointer stack_failed = "stack_failed";
  gconstpointer failed = "failed";
  gconstpointer next = "next";
  gconstpointer done = "done";
  guint i;

  gum_thumb_writer_put_instruction (cw, 0xb5f0); /* push {r4-r7, lr} */
  gum_thumb_writer_put_instruction (cw, 0x4644); /* mov r4, r8 */
  gum_thumb_writer_put_instruction (cw, 0x464d); /* mov r5, r9 */
  gum_thumb_writer_put_instruction (cw, 0x4656); /* mov r6, r10 */
  gum_thumb_writer_put_instruction (cw, 0x465f); /* mov r7, r11 */
  gum_thumb_writer_put_instruction (cw, 0xb4f0); /* push {r4-r7} */

  gum_thumb_writer_put_label (cw, loop);

  gum_thumb_writer_put_instruction (cw, 0x6801 |
      (canary_slot << 6)); /* ldr r1, [r0, #canary] */
  gum_thumb_writer_put_instruction (cw, 0x466a); /* mov r2, sp */
  gum_thumb_writer_put_instruction (cw, 0x3a00 |
      (SENTINEL_N_CANARIES * 4)); /* subs r2, #(n * 4) */
  for (i = 0; i != SENTINEL_N_CANARIES; i++)
  {
    gum_thumb_writer_put_instruction (cw, 0x6011 |
        (i << 6)); /* str r1, [r2, #(i * 4)] */
  }

  gum_thumb_writer_put_instruction (cw, 0x0003); /* movs r3, r0 */
  gum_thumb_writer_put_instruction (cw, 0x3300 |
      expected_offset); /* adds r3, #expected_offset */
  for (i = 8; i != 13; i++)
  {
    gum_thumb_writer_put_instruction (cw, 0x6819 |
        (i << 6)); /* ldr r1, [r3, #(i * 4)] */
    gum_thumb_writer_put_instruction (cw, 0x4688 |
        (i - 8)); /* mov r<i>, r1 */
  }
  gum_thumb_writer_put_instruction (cw, 0x6819 |
      (13 << 6)); /* ldr r1, [r3, #(13 * 4)] */
  gum_thumb_writer_put_instruction (cw, 0x468e); /* mov lr, r1 */
  for (i = 7; i != 0; i--)
  {
    if (i != 3)
    {
      gum_thumb_writer_put_instruction (cw, 0x6818 | (i << 6) |
          i); /* ldr r<i>, [r3, #(i * 4)] */
    }
  }
  gum_thumb_writer_put_instruction (cw, 0x68db); /* ldr r3, [r3, #12] */

  gum_thumb_writer_put_instruction (cw, 0x4291); /* cmp r1, r2 */

  for (i = 0; i != 128; i++)
    gum_thumb_writer_put_instruction (cw, 0x46c0); /* mov r8, r8 */

  put_thumb_branch_unless (cw, ARM_CC_MI, flags_failed);
  put_thumb_branch_unless (cw, ARM_CC_NE, flags_failed);
  put_thumb_branch_unless (cw, ARM_CC_LO, flags_failed);
  put_thumb_branch_unless (cw, ARM_CC_VS, flags_failed);

  for (i = 0; i != 8; i++)
  {
    gum_thumb_writer_put_instruction (cw, 0x6000 | (i << 6) |
        i); /* str r<i>, [r0, #(i * 4)] */
  }
  for (i = 8; i != 13; i++)
  {
    gum_thumb_writer_put_instruction (cw, 0x4641 |
        ((i - 8) << 3)); /* mov r1, r<i> */
    gum_thumb_writer_put_instruction (cw, 0x6001 |
        (i << 6)); /* str r1, [r0, #(i * 4)] */
  }
  gum_thumb_writer_put_instruction (cw, 0x4671); /* mov r1, lr */
  gum_thumb_writer_put_instruction (cw, 0x6001 |
      (13 << 6)); /* str r1, [r0, #(13 * 4)] */

  gum_thumb_writer_put_instruction (cw, 0x0003); /* movs r3, r0 */
  gum_thumb_writer_put_instruction (cw, 0x3300 |
      expected_offset); /* adds r3, #expected_offset */
  for (i = 0; i != SENTINEL_N_CORE_REGS; i++)
  {
    gum_thumb_writer_put_instruction (cw, 0x6801 |
        (i << 6)); /* ldr r1, [r0, #(i * 4)] */
    gum_thumb_writer_put_instruction (cw, 0x681a |
        (i << 6)); /* ldr r2, [r3, #(i * 4)] */
    gum_thumb_writer_put_instruction (cw, 0x4291); /* cmp r1, r2 */
    put_thumb_branch_unless (cw, ARM_CC_EQ, register_failed);
  }

  gum_thumb_writer_put_instruction (cw, 0x6801 |
      (canary_slot << 6)); /* ldr r1, [r0, #canary] */
  gum_thumb_writer_put_instruction (cw, 0x466a); /* mov r2, sp */
  gum_thumb_writer_put_instruction (cw, 0x3a00 |
      (SENTINEL_N_CANARIES * 4)); /* subs r2, #(n * 4) */
  for (i = 0; i != SENTINEL_N_CANARIES; i++)
  {
    gum_thumb_writer_put_instruction (cw, 0x6813 |
        (i << 6)); /* ldr r3, [r2, #(i * 4)] */
    gum_thumb_writer_put_instruction (cw, 0x428b); /* cmp r3, r1 */
    put_thumb_branch_unless (cw, ARM_CC_EQ, stack_failed);
  }

  gum_thumb_writer_put_label (cw, next);
  gum_thumb_writer_put_instruction (cw, 0x6801 |
      (iterations_slot << 6)); /* ldr r1, [r0, #iterations] */
  gum_thumb_writer_put_instruction (cw, 0x3101); /* adds r1, #1 */
  gum_thumb_writer_put_instruction (cw, 0x6001 |
      (iterations_slot << 6)); /* str r1, [r0, #iterations] */
  gum_thumb_writer_put_instruction (cw, 0x6801 |
      (stop_slot << 6)); /* ldr r1, [r0, #stop] */
  gum_thumb_writer_put_instruction (cw, 0x2900); /* cmp r1, #0 */
  gum_thumb_writer_put_b_cond_label (cw, ARM_CC_NE, done);
  gum_thumb_writer_put_b_label (cw, loop);

  gum_thumb_writer_put_label (cw, done);
  gum_thumb_writer_put_instruction (cw, 0xbcf0); /* pop {r4-r7} */
  gum_thumb_writer_put_instruction (cw, 0x46a0); /* mov r8, r4 */
  gum_thumb_writer_put_instruction (cw, 0x46a9); /* mov r9, r5 */
  gum_thumb_writer_put_instruction (cw, 0x46b2); /* mov r10, r6 */
  gum_thumb_writer_put_instruction (cw, 0x46bb); /* mov r11, r7 */
  gum_thumb_writer_put_instruction (cw, 0xbdf0); /* pop {r4-r7, pc} */

  gum_thumb_writer_put_label (cw, flags_failed);
  gum_thumb_writer_put_instruction (cw, 0x2100 |
      SENTINEL_FAILURE_FLAGS); /* movs r1, #flags */
  gum_thumb_writer_put_b_label (cw, failed);

  gum_thumb_writer_put_label (cw, register_failed);
  gum_thumb_writer_put_instruction (cw, 0x2100 |
      SENTINEL_FAILURE_REGISTER); /* movs r1, #register */
  gum_thumb_writer_put_b_label (cw, failed);

  gum_thumb_writer_put_label (cw, stack_failed);
  gum_thumb_writer_put_instruction (cw, 0x2100 |
      SENTINEL_FAILURE_STACK); /* movs r1, #stack */

  gum_thumb_writer_put_label (cw, failed);
  gum_thumb_writer_put_instruction (cw, 0x6001 |
      (failure_slot << 6)); /* str r1, [r0, #failure] */
  gum_thumb_writer_put_b_label (cw, next);

  gum_thumb_writer_flush (cw);
}

static void
put_thumb_branch_unless (GumThumbWriter * cw,
                         arm_cc cc,
                         gconstpointer label_id)
{
  gconstpointer skip = cw->code;

  gum_thumb_writer_put_b_cond_label (cw, cc, skip);
  gum_thumb_writer_put_b_label (cw, label_id);
  gum_thumb_writer_put_label (cw, skip);
}

static void
write_thumb_it_loop (SentinelLoop * self,
                     GumThumbWriter * cw)
{
  const guint failure_slot = G_STRUCT_OFFSET (SentinelLoop, failure) / 4;
  const guint iterations_slot = G_STRUCT_OFFSET (SentinelLoop, iterations) / 4;
  const guint stop_slot = G_STRUCT_OFFSET (SentinelLoop, stop) / 4;
  gconstpointer loop = "loop";
  gconstpointer next = "next";
  gconstpointer done = "done";
  guint i;

  gum_thumb_writer_put_instruction (cw, 0xb510); /* push {r4, lr} */
  gum_thumb_writer_put_instruction (cw, 0x2400); /* movs r4, #0 */

  gum_thumb_writer_put_label (cw, loop);

  for (i = 0; i != 64; i++)
  {
    gum_thumb_writer_put_instruction (cw, 0x4280); /* cmp r0, r0 */
    gum_thumb_writer_put_instruction (cw, 0xbf07); /* ittee eq */
    gum_thumb_writer_put_instruction (cw, 0x3201); /* addeq r2, #1 */
    gum_thumb_writer_put_instruction (cw, 0x3301); /* addeq r3, #1 */
    gum_thumb_writer_put_instruction (cw, 0x3401); /* addne r4, #1 */
    gum_thumb_writer_put_instruction (cw, 0x3401); /* addne r4, #1 */
  }

  gum_thumb_writer_put_instruction (cw, 0x2c00); /* cmp r4, #0 */
  gum_thumb_writer_put_b_cond_label (cw, ARM_CC_EQ, next);
  gum_thumb_writer_put_instruction (cw, 0x2100 |
      SENTINEL_FAILURE_FLAGS); /* movs r1, #flags */
  gum_thumb_writer_put_instruction (cw, 0x6001 |
      (failure_slot << 6)); /* str r1, [r0, #failure] */
  gum_thumb_writer_put_instruction (cw, 0x2400); /* movs r4, #0 */

  gum_thumb_writer_put_label (cw, next);
  gum_thumb_writer_put_instruction (cw, 0x6801 |
      (iterations_slot << 6)); /* ldr r1, [r0, #iterations] */
  gum_thumb_writer_put_instruction (cw, 0x3101); /* adds r1, #1 */
  gum_thumb_writer_put_instruction (cw, 0x6001 |
      (iterations_slot << 6)); /* str r1, [r0, #iterations] */
  gum_thumb_writer_put_instruction (cw, 0x6801 |
      (stop_slot << 6)); /* ldr r1, [r0, #stop] */
  gum_thumb_writer_put_instruction (cw, 0x2900); /* cmp r1, #0 */
  gum_thumb_writer_put_b_cond_label (cw, ARM_CC_NE, done);
  gum_thumb_writer_put_b_label (cw, loop);

  gum_thumb_writer_put_label (cw, done);
  gum_thumb_writer_put_instruction (cw, 0xbd10); /* pop {r4, pc} */

  gum_thumb_writer_flush (cw);
}

static gpointer
run_sentinel_loop (gpointer data)
{
  SentinelLoop * self = data;
  SentinelLoopFunc func;

  self->thread_id = gum_process_get_current_thread_id ();

  func = GUM_POINTER_TO_FUNCPTR (SentinelLoopFunc, self->entrypoint);
  func (self);

  return NULL;
}

static void
sentinel_loop_await_progress (SentinelLoop * self)
{
  guint iterations = self->iterations;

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

TESTCASE (run_on_thread_should_wait_out_compilation)
{
  WaitLoop loop;
  GThread * thread;
  Watchdog watchdog;
  volatile gint runs;
  guint i;

  if (!check_thread_modification_support ())
    return;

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

  if (!check_thread_modification_support ())
    return;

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

  if (!check_thread_modification_support ())
    return;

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

  if (!check_thread_modification_support ())
    return;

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

#ifdef HAVE_LINUX

TESTCASE (run_on_thread_should_reach_thread_in_signal_handler)
{
  SignalParking parking;
  struct sigaction action, previous_action;
  GThread * thread;
  RunOnThreadCtx ctx;
  gint64 deadline;

  if (!check_thread_modification_support ())
    return;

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

#define STACK_PROBE_OFFSET 0x90
#define STACK_WINDOW_SLOTS 36
#define STACK_CANARY ((gsize) 0xcafebabe)
#define STACK_DEPARTING_R3 0x33

typedef struct _StackProbeUnfollow StackProbeUnfollow;
typedef void (* StackProbeFunc) (gsize * slots);
typedef void (* StackPageProbeFunc) (gpointer stack_top);

typedef enum
{
  STACK_PROBE_CALLOUT,
  STACK_PROBE_BL,
  STACK_PROBE_BX,
  STACK_PROBE_EXCLUDED_BL,
  STACK_PROBE_UNFOLLOW,
#ifdef HAVE_LINUX
  STACK_PROBE_SVC,
#endif
  STACK_PROBE_THUMB_EXCLUDED_BL,
  STACK_PROBE_THUMB_UNFOLLOW,
#ifdef HAVE_LINUX
  STACK_PROBE_THUMB_SVC,
#endif
} StackProbeKind;

struct _StackProbeUnfollow
{
  GumStalker * stalker;
  GumAddress entrypoint;
};

static void run_stack_probe (StackProbeKind kind,
    TestArmStalkerFixture * fixture);
static guint8 * stack_pages_new (void);
static void stack_pages_assert_untouched (guint8 * pages);
static void stack_pages_guard (guint8 * pages);
static void stack_pages_free (guint8 * pages);
static gpointer stack_pages_top (guint8 * pages);
static void append_stack_page_thumb_halfword (GByteArray * code,
    guint16 insn);
static void run_arm_stack_page_probe (TestArmStalkerFixture * fixture,
    const guint32 * insns, guint n_insns);
static void run_thumb_stack_page_probe (TestArmStalkerFixture * fixture,
    const guint16 * insns, guint n_insns);
static void run_stack_page_probe (TestArmStalkerFixture * fixture,
    GByteArray * code, guint thumb_bit, guint excluded_offset,
    guint excluded_size);
static void append_stack_page_arm_word (GByteArray * code, guint32 insn);
static void hold_user_data_reg_over_pc_relative_add (
    GumStalkerIterator * iterator, GumStalkerOutput * output,
    gpointer user_data);
static gboolean stack_probe_is_thumb (StackProbeKind kind);
static GByteArray * build_stack_probe (StackProbeKind kind, guint * landmark);
static GByteArray * build_thumb_stack_probe (StackProbeKind kind,
    guint * landmark);
static void append_stack_thumb_halfword (GByteArray * code, guint16 insn);
static void append_stack_thumb_window_fill (GByteArray * code);
static void append_stack_thumb_window_copy (GByteArray * code);
static void append_stack_arm_word (GByteArray * code, guint32 insn);
static void append_stack_window_fill (GByteArray * code);
static void append_stack_window_copy (GByteArray * code);
static void stack_probe_transform (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void stack_probe_callout (GumCpuContext * cpu_context,
    gpointer user_data);
static void unfollow_at_probe_entrypoint (GumStalkerIterator * iterator,
    GumStalkerOutput * output, gpointer user_data);
static void unfollow_callout (GumCpuContext * cpu_context,
    gpointer user_data);

TESTCASE (arm_callouts_should_not_write_below_stack_pointer)
{
  run_stack_probe (STACK_PROBE_CALLOUT, fixture);
}

TESTCASE (arm_bl_should_not_write_below_stack_pointer)
{
  run_stack_probe (STACK_PROBE_BL, fixture);
}

TESTCASE (arm_bx_should_not_write_below_stack_pointer)
{
  run_stack_probe (STACK_PROBE_BX, fixture);
}

TESTCASE (arm_ldr_sp_literal_should_not_write_below_stack_pointer)
{
  const guint32 insns[] = {
    0xe51fd004, /* ldr sp, [pc, #-4] */
  };

  run_arm_stack_page_probe (fixture, insns, G_N_ELEMENTS (insns));
}

TESTCASE (arm_add_sp_pc_should_not_write_below_stack_pointer)
{
  const guint32 insns[] = {
    0xe28fd000, /* add sp, pc, #0 */
  };

  run_arm_stack_page_probe (fixture, insns, G_N_ELEMENTS (insns));
}

TESTCASE (arm_sub_sp_pc_should_not_write_below_stack_pointer)
{
  const guint32 insns[] = {
    0xe24fd000, /* sub sp, pc, #0 */
  };

  run_arm_stack_page_probe (fixture, insns, G_N_ELEMENTS (insns));
}

TESTCASE (arm_vldr_literal_should_not_write_below_stack_pointer)
{
  const guint32 insns[] = {
    0xed1f0b02, /* vldr d0, [pc, #-8] */
  };

  if ((gum_query_cpu_features () & GUM_CPU_VFP2) == 0)
  {
    g_test_skip ("CPU lacks VFP");
    return;
  }

  run_arm_stack_page_probe (fixture, insns, G_N_ELEMENTS (insns));
}

TESTCASE (arm_str_pc_relative_should_not_write_below_stack_pointer)
{
  const guint32 insns[] = {
    0xe044200f, /* sub r2, r4, pc    */
    0xe2822088, /* add r2, r2, #136  */
    0xe78f1002, /* str r1, [pc, r2]  */
  };

  run_arm_stack_page_probe (fixture, insns, G_N_ELEMENTS (insns));
}

TESTCASE (arm_stm_of_every_reg_should_not_write_below_stack_pointer)
{
  const guint32 insns[] = {
    0xe88ddfff, /* stm sp, {r0-r12, lr, pc} */
  };

  run_arm_stack_page_probe (fixture, insns, G_N_ELEMENTS (insns));
}

TESTCASE (thumb_adr_should_not_write_below_stack_pointer)
{
  const guint16 insns[] = {
    0xa200, /* adr r2, #0 */
  };

  run_thumb_stack_page_probe (fixture, insns, G_N_ELEMENTS (insns));
}

TESTCASE (thumb_addw_pc_should_not_write_below_stack_pointer)
{
  const guint16 insns[] = {
    0xf20f, 0x0204, /* addw r2, pc, #4 */
  };

  if (!check_thumb2_support ())
    return;

  run_thumb_stack_page_probe (fixture, insns, G_N_ELEMENTS (insns));
}

TESTCASE (thumb_add_reg_pc_should_not_write_below_stack_pointer)
{
  const guint16 insns[] = {
    0x447a, /* add r2, pc */
  };

  run_thumb_stack_page_probe (fixture, insns, G_N_ELEMENTS (insns));
}

TESTCASE (thumb_add_sp_pc_should_not_write_below_stack_pointer)
{
  const guint16 insns[] = {
    0x44fd, /* add sp, pc */
  };

  run_thumb_stack_page_probe (fixture, insns, G_N_ELEMENTS (insns));
}

TESTCASE (thumb_ldr_literal_should_not_write_below_stack_pointer)
{
  const guint16 insns[] = {
    0x4a00, /* ldr r2, [pc, #0] */
  };

  run_thumb_stack_page_probe (fixture, insns, G_N_ELEMENTS (insns));
}

TESTCASE (thumb_ldr_sp_literal_should_not_write_below_stack_pointer)
{
  const guint16 insns[] = {
    0xf8df, 0xd000, /* ldr.w sp, [pc, #0] */
  };

  if (!check_thumb2_support ())
    return;

  run_thumb_stack_page_probe (fixture, insns, G_N_ELEMENTS (insns));
}

TESTCASE (thumb_vldr_literal_should_not_write_below_stack_pointer)
{
  const guint16 insns[] = {
    0xed9f, 0x0b00, /* vldr d0, [pc, #0] */
  };

  if ((gum_query_cpu_features () & (GUM_CPU_THUMB2 | GUM_CPU_VFP2)) !=
      (GUM_CPU_THUMB2 | GUM_CPU_VFP2))
  {
    g_test_skip ("CPU lacks Thumb-2 or VFP");
    return;
  }

  run_thumb_stack_page_probe (fixture, insns, G_N_ELEMENTS (insns));
}

TESTCASE (arm_pop_return_should_not_write_below_stack_pointer)
{
  const guint32 insns[] = {
    0xe28f2014, /* add r2, pc, #20                */
    0xe58d2010, /* str r2, [sp, #16]              */
    0xe58d3000, /* str r3, [sp]                   */
    0xe58d6004, /* str r6, [sp, #4]               */
    0xe58d9008, /* str r9, [sp, #8]               */
    0xe58db00c, /* str r11, [sp, #12]             */
    0xe8bd8a48, /* pop {r3, r6, r9, r11, pc}      */
    0xe24dd014, /* sub sp, sp, #20                */
  };

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  run_arm_stack_page_probe (fixture, insns, G_N_ELEMENTS (insns));
}

TESTCASE (thumb_pop_return_should_not_write_below_stack_pointer)
{
  const guint16 insns[] = {
    0x467a, /* mov r2, pc         */
    0x3209, /* adds r2, #9        */
    0x9202, /* str r2, [sp, #8]   */
    0x9300, /* str r3, [sp]       */
    0x9601, /* str r6, [sp, #4]   */
    0xbd48, /* pop {r3, r6, pc}   */
    0xb083, /* sub sp, #12        */
  };

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  run_thumb_stack_page_probe (fixture, insns, G_N_ELEMENTS (insns));
}

TESTCASE (thumb1_pop_return_should_not_write_below_stack_pointer)
{
  const guint16 insns[] = {
    0x467a, /* mov r2, pc         */
    0x3209, /* adds r2, #9        */
    0x9202, /* str r2, [sp, #8]   */
    0x9300, /* str r3, [sp]       */
    0x9601, /* str r6, [sp, #4]   */
    0xbd48, /* pop {r3, r6, pc}   */
    0xb083, /* sub sp, #12        */
  };

  _gum_stalker_force_thumb1_code (fixture->stalker);
  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  run_thumb_stack_page_probe (fixture, insns, G_N_ELEMENTS (insns));
}

TESTCASE (arm_bx_lr_return_should_not_write_below_stack_pointer)
{
  const guint32 insns[] = {
    0xeb000000, /* bl func  */
    0xea000000, /* b done   */
    0xe12fff1e, /* func: bx lr */
  };

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  run_arm_stack_page_probe (fixture, insns, G_N_ELEMENTS (insns));
}

TESTCASE (thumb_bx_lr_return_should_not_write_below_stack_pointer)
{
  const guint16 insns[] = {
    0xf000, 0xf801, /* bl func     */
    0xe000,         /* b done      */
    0x4770,         /* func: bx lr */
  };

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  run_thumb_stack_page_probe (fixture, insns, G_N_ELEMENTS (insns));
}

TESTCASE (arm_blx_reg_should_not_write_below_stack_pointer)
{
  const guint32 insns[] = {
    0xe28f3004, /* add r3, pc, #4 */
    0xe12fff33, /* blx r3         */
    0xea000000, /* b done         */
    0xe12fff1e, /* func: bx lr    */
  };

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  run_arm_stack_page_probe (fixture, insns, G_N_ELEMENTS (insns));
}

TESTCASE (thumb_blx_reg_should_not_write_below_stack_pointer)
{
  const guint16 insns[] = {
    0x467b, /* mov r3, pc      */
    0x3307, /* adds r3, #7     */
    0x4798, /* blx r3          */
    0xe001, /* b done          */
    0xbf00, /* nop             */
    0x4770, /* func: bx lr     */
  };

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  run_thumb_stack_page_probe (fixture, insns, G_N_ELEMENTS (insns));
}

TESTCASE (thumb_tbb_should_not_write_below_stack_pointer)
{
  const guint16 insns[] = {
    0x2300,         /* movs r3, #0  */
    0xe8df, 0xf003, /* tbb [pc, r3] */
    0x0001,         /* .byte 1, 0   */
  };

  gum_stalker_set_trust_threshold (fixture->stalker, 0);
  run_thumb_stack_page_probe (fixture, insns, G_N_ELEMENTS (insns));
}

TESTCASE (thumb_user_data_reg_should_be_lent_as_last_resort)
{
  const guint16 insns[] = {
    0xb5f0, /* push {r4, r5, r6, r7, lr} */
    0x466d, /* mov r5, sp                */
    0x4685, /* mov sp, r0                */
    0x447e, /* add r6, pc                */
    0x46ad, /* mov sp, r5                */
    0xbdf0, /* pop {r4, r5, r6, r7, pc}  */
  };
  static gsize slots[2];
  GByteArray * code;
  GumAddress address;
  StackPageProbeFunc probe;
  GumStalkerTransformer * transformer;
  guint8 * pages;
  guint i;

  code = g_byte_array_new ();
  for (i = 0; i != G_N_ELEMENTS (insns); i++)
    append_stack_page_thumb_halfword (code, insns[i]);
  address = test_arm_stalker_fixture_dup_code (fixture,
      (const guint32 *) code->data, code->len);
  probe = GUM_POINTER_TO_FUNCPTR (StackPageProbeFunc, address + 1);
  g_byte_array_free (code, TRUE);

  transformer = gum_stalker_transformer_make_from_callback (
      hold_user_data_reg_over_pc_relative_add, slots, NULL);
  pages = stack_pages_new ();
  stack_pages_guard (pages);

  slots[1] = 0;
  gum_stalker_follow_me (fixture->stalker, transformer, NULL);
  probe (stack_pages_top (pages));
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmphex (slots[1], ==, GPOINTER_TO_SIZE (slots));

  stack_pages_free (pages);
  g_object_unref (transformer);
}

static void
hold_user_data_reg_over_pc_relative_add (GumStalkerIterator * iterator,
                                         GumStalkerOutput * output,
                                         gpointer user_data)
{
  const cs_insn * insn;

  output->writer.thumb->cpu_features &= ~GUM_CPU_THUMB2;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    const cs_arm * arm = &insn->detail->arm;
    gboolean is_pc_relative_add;
    GumCpuReg reg = ARM_REG_INVALID;

    is_pc_relative_add = insn->id == ARM_INS_ADD && arm->op_count == 2 &&
        arm->operands[1].type == ARM_OP_REG &&
        arm->operands[1].reg == ARM_REG_PC;
    if (is_pc_relative_add)
      reg = gum_stalker_iterator_get_user_data_reg (iterator);

    gum_stalker_iterator_keep (iterator);

    if (is_pc_relative_add)
    {
      gum_thumb_writer_put_str_reg_reg_offset (output->writer.thumb, reg, reg,
          sizeof (gsize));
    }
  }
}

TESTCASE (arm_excluded_bl_should_not_touch_stack_guard_page)
{
  const guint32 insns[] = {
    0xe92d4030, /* push {r4, r5, lr}      */
    0xe1a04000, /* mov r4, r0             */
    0xe1a0500d, /* mov r5, sp             */
    0xe1a0d000, /* mov sp, r0             */
    0xe3a01001, /* mov r1, #1             */
    0xeb000001, /* bl callee              */
    0xe1a0d005, /* mov sp, r5             */
    0xe8bd8030, /* pop {r4, r5, pc}       */
    0xe12fff1e, /* callee: bx lr          */
  };
  GByteArray * code;
  guint i;

  code = g_byte_array_new ();
  for (i = 0; i != G_N_ELEMENTS (insns); i++)
    append_stack_page_arm_word (code, insns[i]);

  run_stack_page_probe (fixture, code, 0, 32, 4);
}

TESTCASE (thumb_excluded_bl_should_not_touch_stack_guard_page)
{
  const guint16 insns[] = {
    0xb5b0,         /* push {r4, r5, r7, lr} */
    0x1c04,         /* adds r4, r0, #0       */
    0x466d,         /* mov r5, sp            */
    0x4685,         /* mov sp, r0            */
    0x2101,         /* movs r1, #1           */
    0xf000, 0xf802, /* bl callee             */
    0x46ad,         /* mov sp, r5            */
    0xbdb0,         /* pop {r4, r5, r7, pc}  */
    0x4770,         /* callee: bx lr         */
  };
  GByteArray * code;
  guint i;

  code = g_byte_array_new ();
  for (i = 0; i != G_N_ELEMENTS (insns); i++)
    append_stack_page_thumb_halfword (code, insns[i]);

  run_stack_page_probe (fixture, code, 1, 18, 2);
}

TESTCASE (arm_excluded_bl_should_not_write_below_stack_pointer)
{
  run_stack_probe (STACK_PROBE_EXCLUDED_BL, fixture);
}

TESTCASE (arm_unfollow_should_only_use_eight_bytes_of_stack)
{
  run_stack_probe (STACK_PROBE_UNFOLLOW, fixture);
}

#ifdef HAVE_LINUX
TESTCASE (arm_svc_should_not_write_below_stack_pointer)
{
  run_stack_probe (STACK_PROBE_SVC, fixture);
}

TESTCASE (thumb_svc_should_not_write_below_stack_pointer)
{
  run_stack_probe (STACK_PROBE_THUMB_SVC, fixture);
}
#endif

TESTCASE (thumb_excluded_bl_should_not_write_below_stack_pointer)
{
  run_stack_probe (STACK_PROBE_THUMB_EXCLUDED_BL, fixture);
}

TESTCASE (thumb_unfollow_should_only_use_eight_bytes_of_stack)
{
  run_stack_probe (STACK_PROBE_THUMB_UNFOLLOW, fixture);
}

TESTCASE (thumb_invalidated_block_should_not_write_below_stack_pointer)
{
  const guint16 insns[] = {
    0xb5b0,         /* push {r4, r5, r7, lr} */
    0x466d,         /* mov r5, sp            */
    0x4685,         /* mov sp, r0            */
    0xf000, 0xf802, /* bl callee             */
    0x46ad,         /* mov sp, r5            */
    0xbdb0,         /* pop {r4, r5, r7, pc}  */
    0x2001,         /* callee: movs r0, #1   */
    0x4770,         /* bx lr                 */
  };
  GByteArray * code;
  GumAddress address;
  StackPageProbeFunc probe;
  gconstpointer callee;
  guint8 * pages;
  guint i;

  code = g_byte_array_new ();
  for (i = 0; i != G_N_ELEMENTS (insns); i++)
    append_stack_page_thumb_halfword (code, insns[i]);
  address = test_arm_stalker_fixture_dup_code (fixture,
      (const guint32 *) code->data, code->len);
  g_byte_array_free (code, TRUE);
  probe = GUM_POINTER_TO_FUNCPTR (StackPageProbeFunc, address + 1);
  callee = GSIZE_TO_POINTER (address + 14 + 1);

  pages = stack_pages_new ();

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);
  probe (stack_pages_top (pages));
  gum_stalker_invalidate (fixture->stalker, callee);
  probe (stack_pages_top (pages));
  gum_stalker_unfollow_me (fixture->stalker);

  stack_pages_assert_untouched (pages);
  stack_pages_guard (pages);

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);
  probe (stack_pages_top (pages));
  gum_stalker_invalidate (fixture->stalker, callee);
  probe (stack_pages_top (pages));
  gum_stalker_unfollow_me (fixture->stalker);

  stack_pages_free (pages);
}

static guint8 *
stack_pages_new (void)
{
  gsize page_size, i;
  guint8 * pages;
  gsize * below;

  page_size = gum_query_page_size ();
  pages = gum_memory_allocate (NULL, 2 * page_size, page_size, GUM_PAGE_RW);

  below = (gsize *) pages;
  for (i = 0; i != page_size / sizeof (gsize); i++)
    below[i] = STACK_CANARY;

  return pages;
}

static void
stack_pages_assert_untouched (guint8 * pages)
{
  gsize page_size, i;
  const gsize * below;

  page_size = gum_query_page_size ();

  below = (const gsize *) pages;
  for (i = 0; i != page_size / sizeof (gsize); i++)
    g_assert_cmphex (below[i], ==, STACK_CANARY);
}

static void
stack_pages_guard (guint8 * pages)
{
  gum_mprotect (pages, gum_query_page_size (), GUM_PAGE_READ);
}

static void
stack_pages_free (guint8 * pages)
{
  gum_memory_free (pages, 2 * gum_query_page_size ());
}

static gpointer
stack_pages_top (guint8 * pages)
{
  return pages + gum_query_page_size ();
}

static void
append_stack_page_thumb_halfword (GByteArray * code,
                                  guint16 insn)
{
  guint16 le = GUINT16_TO_LE (insn);

  g_byte_array_append (code, (const guint8 *) &le, sizeof (le));
}

static void
run_arm_stack_page_probe (TestArmStalkerFixture * fixture,
                          const guint32 * insns,
                          guint n_insns)
{
  GByteArray * code;
  guint i;

  code = g_byte_array_new ();
  append_stack_page_arm_word (code, 0xe92d4030); /* push {r4, r5, lr} */
  append_stack_page_arm_word (code, 0xe1a04000); /* mov r4, r0        */
  append_stack_page_arm_word (code, 0xe1a0500d); /* mov r5, sp        */
  append_stack_page_arm_word (code, 0xe1a0d000); /* mov sp, r0        */
  append_stack_page_arm_word (code, 0xe3a01001); /* mov r1, #1        */
  for (i = 0; i != n_insns; i++)
    append_stack_page_arm_word (code, insns[i]);
  append_stack_page_arm_word (code, 0xe1a0d005); /* mov sp, r5        */
  append_stack_page_arm_word (code, 0xe8bd8030); /* pop {r4, r5, pc}  */

  run_stack_page_probe (fixture, code, 0, 0, 0);
}

static void
run_thumb_stack_page_probe (TestArmStalkerFixture * fixture,
                            const guint16 * insns,
                            guint n_insns)
{
  GByteArray * code;
  guint i;

  code = g_byte_array_new ();
  append_stack_page_thumb_halfword (code, 0xb5b0); /* push {r4, r5, r7, lr} */
  append_stack_page_thumb_halfword (code, 0x1c04); /* adds r4, r0, #0       */
  append_stack_page_thumb_halfword (code, 0x466d); /* mov r5, sp            */
  append_stack_page_thumb_halfword (code, 0x4685); /* mov sp, r0            */
  append_stack_page_thumb_halfword (code, 0x2101); /* movs r1, #1           */
  for (i = 0; i != n_insns; i++)
    append_stack_page_thumb_halfword (code, insns[i]);
  append_stack_page_thumb_halfword (code, 0x46ad); /* mov sp, r5            */
  append_stack_page_thumb_halfword (code, 0xbdb0); /* pop {r4, r5, r7, pc}  */
  append_stack_page_thumb_halfword (code, 0x46c0); /* mov r8, r8            */

  run_stack_page_probe (fixture, code, 1, 0, 0);
}

static void
run_stack_page_probe (TestArmStalkerFixture * fixture,
                      GByteArray * code,
                      guint thumb_bit,
                      guint excluded_offset,
                      guint excluded_size)
{
  GumAddress address;
  StackPageProbeFunc probe;
  guint8 * pages;

  address = test_arm_stalker_fixture_dup_code (fixture,
      (const guint32 *) code->data, code->len);
  probe = GUM_POINTER_TO_FUNCPTR (StackPageProbeFunc, address + thumb_bit);
  g_byte_array_free (code, TRUE);

  if (excluded_size != 0)
  {
    GumMemoryRange excluded = { address + excluded_offset, excluded_size };

    gum_stalker_exclude (fixture->stalker, &excluded);
  }

  pages = stack_pages_new ();

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);
  probe (stack_pages_top (pages));
  gum_stalker_unfollow_me (fixture->stalker);

  stack_pages_assert_untouched (pages);
  stack_pages_guard (pages);

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);
  probe (stack_pages_top (pages));
  gum_stalker_unfollow_me (fixture->stalker);

  stack_pages_free (pages);
}

static void
append_stack_page_arm_word (GByteArray * code,
                            guint32 insn)
{
  guint32 le = GUINT32_TO_LE (insn);

  g_byte_array_append (code, (const guint8 *) &le, sizeof (le));
}

static void
run_stack_probe (StackProbeKind kind,
                 TestArmStalkerFixture * fixture)
{
  GByteArray * code;
  guint size, landmark = 0;
  GumAddress address;
  StackProbeFunc probe;
  GumStalkerTransformer * transformer = NULL;
  StackProbeUnfollow unfollow;
  gsize slots[STACK_WINDOW_SLOTS + 1] = { 0, };
  guint thumb_bit, n_used_slots = 0;
  guint i;

  thumb_bit = stack_probe_is_thumb (kind) ? 1 : 0;

  code = thumb_bit
      ? build_thumb_stack_probe (kind, &landmark)
      : build_stack_probe (kind, &landmark);
  size = code->len;
  address = test_arm_stalker_fixture_dup_code (fixture,
      (const guint32 *) code->data, size);
  probe = GUM_POINTER_TO_FUNCPTR (StackProbeFunc, address + thumb_bit);
  g_byte_array_free (code, TRUE);

  if (kind == STACK_PROBE_CALLOUT)
  {
    transformer = gum_stalker_transformer_make_from_callback (
        stack_probe_transform, NULL, NULL);
  }
  else if (kind == STACK_PROBE_EXCLUDED_BL ||
      kind == STACK_PROBE_THUMB_EXCLUDED_BL)
  {
    GumMemoryRange callee = { address + landmark, size - landmark };

    gum_stalker_exclude (fixture->stalker, &callee);
  }
  else if (kind == STACK_PROBE_UNFOLLOW || kind == STACK_PROBE_THUMB_UNFOLLOW)
  {
    unfollow.stalker = fixture->stalker;
    unfollow.entrypoint = address;
    transformer = gum_stalker_transformer_make_from_callback (
        unfollow_at_probe_entrypoint, &unfollow, NULL);
    n_used_slots = 2;
  }

  gum_stalker_follow_me (fixture->stalker, transformer, NULL);
  probe (slots);
  gum_stalker_unfollow_me (fixture->stalker);

  g_clear_object (&transformer);

  for (i = 0; i != STACK_WINDOW_SLOTS - n_used_slots; i++)
    g_assert_cmphex (slots[i], ==, STACK_CANARY);

  if (n_used_slots == 2)
  {
    g_assert_cmphex (slots[STACK_WINDOW_SLOTS - 2], ==, STACK_DEPARTING_R3);
    g_assert_cmphex (slots[STACK_WINDOW_SLOTS - 1], ==,
        address + landmark + thumb_bit);
  }
}

static gboolean
stack_probe_is_thumb (StackProbeKind kind)
{
  switch (kind)
  {
    case STACK_PROBE_THUMB_EXCLUDED_BL:
    case STACK_PROBE_THUMB_UNFOLLOW:
#ifdef HAVE_LINUX
    case STACK_PROBE_THUMB_SVC:
#endif
      return TRUE;
    default:
      return FALSE;
  }
}

static GByteArray *
build_stack_probe (StackProbeKind kind,
                   guint * landmark)
{
  GByteArray * code;
  guint bl_index = 0, func_index = 0, i;

  code = g_byte_array_new ();

  append_stack_arm_word (code, 0xe92d4010);
  append_stack_arm_word (code, 0xe1a04000);
  append_stack_window_fill (code);

  switch (kind)
  {
    case STACK_PROBE_CALLOUT:
      for (i = 0; i != 8; i++)
        append_stack_arm_word (code, 0xe1a00000);
      append_stack_window_copy (code);
      append_stack_arm_word (code, 0xe8bd8010);
      break;
    case STACK_PROBE_BL:
      bl_index = code->len / 4;
      append_stack_arm_word (code, 0xeb000000);
      append_stack_window_copy (code);
      append_stack_arm_word (code, 0xe8bd8010);
      func_index = code->len / 4;
      append_stack_arm_word (code, 0xe12fff1e);
      *((guint32 *) (code->data + bl_index * 4)) = GUINT32_TO_LE (0xeb000000 |
          ((func_index - bl_index - 2) & 0xffffff));
      break;
    case STACK_PROBE_BX:
      append_stack_arm_word (code, 0xe28f2004);
      append_stack_arm_word (code, 0xe12fff12);
      append_stack_arm_word (code, 0xe1a00000);
      append_stack_window_copy (code);
      append_stack_arm_word (code, 0xe8bd8010);
      break;
    case STACK_PROBE_EXCLUDED_BL:
      bl_index = code->len / 4;
      append_stack_arm_word (code, 0xeb000000);
      append_stack_window_copy (code);
      append_stack_arm_word (code, 0xe8bd8010);
      func_index = code->len / 4;
      append_stack_arm_word (code, 0xe584e000 | (STACK_WINDOW_SLOTS * 4));
      append_stack_arm_word (code, 0xe12fff1e);
      *((guint32 *) (code->data + bl_index * 4)) = GUINT32_TO_LE (0xeb000000 |
          ((func_index - bl_index - 2) & 0xffffff));
      *landmark = func_index * 4;
      break;
    case STACK_PROBE_UNFOLLOW:
      append_stack_arm_word (code, 0xe3a03000 | STACK_DEPARTING_R3);
      append_stack_arm_word (code, 0xeaffffff);
      *landmark = code->len;
      append_stack_window_copy (code);
      append_stack_arm_word (code, 0xe8bd8010);
      break;
#ifdef HAVE_LINUX
    case STACK_PROBE_SVC:
      append_stack_arm_word (code, 0xe3a07014);
      append_stack_arm_word (code, 0xef000000);
      append_stack_window_copy (code);
      append_stack_arm_word (code, 0xe8bd8010);
      break;
#endif
    default:
      g_assert_not_reached ();
  }

  return code;
}

static GByteArray *
build_thumb_stack_probe (StackProbeKind kind,
                         guint * landmark)
{
  GByteArray * code;
  guint bl_offset, callee_offset, imm;

  code = g_byte_array_new ();

  append_stack_thumb_halfword (code, 0xb5b0);
  append_stack_thumb_halfword (code, 0x4604);
  append_stack_thumb_window_fill (code);

  switch (kind)
  {
    case STACK_PROBE_THUMB_EXCLUDED_BL:
      bl_offset = code->len;
      append_stack_thumb_halfword (code, 0xf000);
      append_stack_thumb_halfword (code, 0xf800);
      append_stack_thumb_window_copy (code);
      append_stack_thumb_halfword (code, 0xbdb0);
      callee_offset = code->len;
      append_stack_thumb_halfword (code, 0x4671); /* mov r1, lr */
      append_stack_thumb_halfword (code, 0x4622); /* mov r2, r4 */
      append_stack_thumb_halfword (code,
          0x3200 | (STACK_WINDOW_SLOTS * 4)); /* adds r2, #slots */
      append_stack_thumb_halfword (code, 0x6011); /* str r1, [r2] */
      append_stack_thumb_halfword (code, 0x4770); /* bx lr */
      imm = (callee_offset - (bl_offset + 4)) / 2;
      code->data[bl_offset + 0] = (imm >> 11) & 0xff;
      code->data[bl_offset + 1] = 0xf0 | ((imm >> 19) & 0x03);
      code->data[bl_offset + 2] = imm & 0xff;
      code->data[bl_offset + 3] = 0xf8 | ((imm >> 8) & 0x07);
      *landmark = callee_offset;
      break;
    case STACK_PROBE_THUMB_UNFOLLOW:
      append_stack_thumb_halfword (code, 0x2300 | STACK_DEPARTING_R3);
      append_stack_thumb_halfword (code, 0xe7ff);
      *landmark = code->len;
      append_stack_thumb_window_copy (code);
      append_stack_thumb_halfword (code, 0xbdb0);
      break;
#ifdef HAVE_LINUX
    case STACK_PROBE_THUMB_SVC:
      append_stack_thumb_halfword (code, 0x2714);
      append_stack_thumb_halfword (code, 0xdf00);
      append_stack_thumb_window_copy (code);
      append_stack_thumb_halfword (code, 0xbdb0);
      append_stack_thumb_halfword (code, 0xbf00);
      break;
#endif
    default:
      g_assert_not_reached ();
  }

  return code;
}

static void
append_stack_thumb_halfword (GByteArray * code,
                             guint16 insn)
{
  guint8 bytes[2];

  bytes[0] = insn & 0xff;
  bytes[1] = insn >> 8;

  g_byte_array_append (code, bytes, sizeof (bytes));
}

static void
append_stack_thumb_window_fill (GByteArray * code)
{
  guint i;

  append_stack_thumb_halfword (code, 0x21ca); /* movs r1, #0xca */
  append_stack_thumb_halfword (code, 0x0209); /* lsls r1, r1, #8 */
  append_stack_thumb_halfword (code, 0x31fe); /* adds r1, #0xfe */
  append_stack_thumb_halfword (code, 0x0209); /* lsls r1, r1, #8 */
  append_stack_thumb_halfword (code, 0x31ba); /* adds r1, #0xba */
  append_stack_thumb_halfword (code, 0x0209); /* lsls r1, r1, #8 */
  append_stack_thumb_halfword (code, 0x31be); /* adds r1, #0xbe */

  append_stack_thumb_halfword (code, 0x466a); /* mov r2, sp */
  append_stack_thumb_halfword (code,
      0x3a00 | STACK_PROBE_OFFSET); /* subs r2, #offset */

  for (i = 0; i != STACK_WINDOW_SLOTS; i++)
  {
    if (i == 32)
      append_stack_thumb_halfword (code, 0x3280); /* adds r2, #128 */

    append_stack_thumb_halfword (code,
        0x6011 | ((i % 32) << 6)); /* str r1, [r2, #i * 4] */
  }
}

static void
append_stack_thumb_window_copy (GByteArray * code)
{
  guint i;

  append_stack_thumb_halfword (code, 0x466a); /* mov r2, sp */
  append_stack_thumb_halfword (code,
      0x3a00 | STACK_PROBE_OFFSET); /* subs r2, #offset */

  for (i = 0; i != STACK_WINDOW_SLOTS; i++)
  {
    if (i == 32)
    {
      append_stack_thumb_halfword (code, 0x3280); /* adds r2, #128 */
      append_stack_thumb_halfword (code, 0x3480); /* adds r4, #128 */
    }

    append_stack_thumb_halfword (code,
        0x6811 | ((i % 32) << 6)); /* ldr r1, [r2, #i * 4] */
    append_stack_thumb_halfword (code,
        0x6021 | ((i % 32) << 6)); /* str r1, [r4, #i * 4] */
  }
}

static void
append_stack_arm_word (GByteArray * code,
                       guint32 insn)
{
  guint8 bytes[4];

  bytes[0] = insn & 0xff;
  bytes[1] = (insn >> 8) & 0xff;
  bytes[2] = (insn >> 16) & 0xff;
  bytes[3] = (insn >> 24) & 0xff;

  g_byte_array_append (code, bytes, sizeof (bytes));
}

static void
append_stack_window_fill (GByteArray * code)
{
  guint i;

  append_stack_arm_word (code, 0xe3a014ca);
  append_stack_arm_word (code, 0xe38118fe);
  append_stack_arm_word (code, 0xe3811cba);
  append_stack_arm_word (code, 0xe38110be);

  for (i = 0; i != STACK_WINDOW_SLOTS; i++)
  {
    guint32 mag = STACK_PROBE_OFFSET - i * 4;

    append_stack_arm_word (code, 0xe50d1000 | mag);
  }
}

static void
append_stack_window_copy (GByteArray * code)
{
  guint i;

  for (i = 0; i != STACK_WINDOW_SLOTS; i++)
  {
    guint32 mag = STACK_PROBE_OFFSET - i * 4;

    append_stack_arm_word (code, 0xe51d1000 | mag);
    append_stack_arm_word (code, 0xe5841000 | (i * 4));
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
stack_probe_callout (GumCpuContext * cpu_context,
                     gpointer user_data)
{
}

static void
unfollow_at_probe_entrypoint (GumStalkerIterator * iterator,
                              GumStalkerOutput * output,
                              gpointer user_data)
{
  StackProbeUnfollow * unfollow = user_data;
  const cs_insn * insn;

  while (gum_stalker_iterator_next (iterator, &insn))
  {
    if (insn->address == unfollow->entrypoint)
    {
      gum_stalker_iterator_put_callout (iterator, unfollow_callout,
          unfollow->stalker, NULL);
    }

    gum_stalker_iterator_keep (iterator);
  }
}

static void
unfollow_callout (GumCpuContext * cpu_context,
                  gpointer user_data)
{
  GumStalker * stalker = user_data;

  gum_stalker_unfollow_me (stalker);
}

static guint32
run_ldm_of_all_shadowed_regs (TestArmStalkerFixture * fixture,
                              guint32 setup_insn,
                              guint32 ldm_insn)
{
  const guint32 insns[] = {
    0xe92d4a48,
    0xe3a03001,
    0xe3a06002,
    0xe3a09003,
    0xe3a0b004,
    0xe92d0a48,
    0xe3a03000,
    0xe3a06000,
    0xe3a09000,
    0xe3a0b000,
    setup_insn,
    ldm_insn,
    0xe28dd010,
    0xea000000,
    0xe1a00000,
    0xe1a00003,
    0xe0800406,
    0xe0800809,
    0xe0800c0b,
    0xe8bd4a48,
    0xe12fff1e,
  };
  GByteArray * code;
  guint32 (* func) (void);
  guint i;
  guint32 result;

  code = g_byte_array_new ();
  for (i = 0; i != G_N_ELEMENTS (insns); i++)
    append_stack_arm_word (code, insns[i]);

  func = GUM_POINTER_TO_FUNCPTR (guint32 (*) (void),
      test_arm_stalker_fixture_dup_code (fixture, (const guint32 *) code->data,
          code->len));
  g_byte_array_free (code, TRUE);

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);
  result = func ();
  gum_stalker_unfollow_me (fixture->stalker);

  return result;
}

TESTCASE (ldm_of_all_shadowed_regs_should_update_shadows)
{
  g_assert_cmphex (run_ldm_of_all_shadowed_regs (fixture, 0xe1a0000d,
      0xe8900a48), ==, 0x04030201);
  g_assert_cmphex (run_ldm_of_all_shadowed_regs (fixture, 0xe24d0004,
      0xe9900a48), ==, 0x04030201);
  g_assert_cmphex (run_ldm_of_all_shadowed_regs (fixture, 0xe28d000c,
      0xe8100a48), ==, 0x04030201);
  g_assert_cmphex (run_ldm_of_all_shadowed_regs (fixture, 0xe28d0010,
      0xe9100a48), ==, 0x04030201);
  g_assert_cmphex (run_ldm_of_all_shadowed_regs (fixture, 0xe1a0300d,
      0xe8930a48), ==, 0x04030201);
}

static void
append_thumb_hw (GByteArray * code,
                 guint16 hw)
{
  guint8 bytes[2];

  bytes[0] = hw & 0xff;
  bytes[1] = (hw >> 8) & 0xff;
  g_byte_array_append (code, bytes, sizeof (bytes));
}

static guint32
run_thumb_ldm_of_all_shadowed_regs (TestArmStalkerFixture * fixture,
                                    guint16 setup_hw,
                                    guint16 ldm_hw0,
                                    guint16 ldm_hw1)
{
  GByteArray * code;
  guint32 (* func) (void);
  guint32 result;

  code = g_byte_array_new ();
  append_thumb_hw (code, 0xe92d);
  append_thumb_hw (code, 0x4a48);
  append_thumb_hw (code, 0xf04f);
  append_thumb_hw (code, 0x0301);
  append_thumb_hw (code, 0xf04f);
  append_thumb_hw (code, 0x0602);
  append_thumb_hw (code, 0xf04f);
  append_thumb_hw (code, 0x0903);
  append_thumb_hw (code, 0xf04f);
  append_thumb_hw (code, 0x0b04);
  append_thumb_hw (code, 0xe92d);
  append_thumb_hw (code, 0x0a48);
  append_thumb_hw (code, 0xf04f);
  append_thumb_hw (code, 0x0300);
  append_thumb_hw (code, 0xf04f);
  append_thumb_hw (code, 0x0600);
  append_thumb_hw (code, 0xf04f);
  append_thumb_hw (code, 0x0900);
  append_thumb_hw (code, 0xf04f);
  append_thumb_hw (code, 0x0b00);
  append_thumb_hw (code, setup_hw);
  append_thumb_hw (code, ldm_hw0);
  append_thumb_hw (code, ldm_hw1);
  append_thumb_hw (code, 0xb004);
  append_thumb_hw (code, 0xe7ff);
  append_thumb_hw (code, 0x4618);
  append_thumb_hw (code, 0x1980);
  append_thumb_hw (code, 0x4448);
  append_thumb_hw (code, 0x4458);
  append_thumb_hw (code, 0xe8bd);
  append_thumb_hw (code, 0x4a48);
  append_thumb_hw (code, 0x4770);

  func = GUM_POINTER_TO_FUNCPTR (guint32 (*) (void),
      GPOINTER_TO_SIZE (test_arm_stalker_fixture_dup_code (fixture,
          (const guint32 *) code->data, code->len)) | 1);
  g_byte_array_free (code, TRUE);

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);
  result = func ();
  gum_stalker_unfollow_me (fixture->stalker);

  return result;
}

TESTCASE (thumb_ldm_of_all_shadowed_regs_should_update_shadows)
{
  if (!check_thumb2_support ())
    return;

  g_assert_cmphex (run_thumb_ldm_of_all_shadowed_regs (fixture, 0x4668,
      0xe890, 0x0a48), ==, 0x0a);
  g_assert_cmphex (run_thumb_ldm_of_all_shadowed_regs (fixture, 0x466b,
      0xe893, 0x0a48), ==, 0x0a);
}

TESTCASE (pop_of_all_shadowed_regs_should_update_shadows)
{
  static const guint32 insns[] = {
    0xe92d4a48,
    0xe3a03001,
    0xe3a06002,
    0xe3a09003,
    0xe3a0b004,
    0xe92d0a48,
    0xe3a03000,
    0xe3a06000,
    0xe3a09000,
    0xe3a0b000,
    0xe8bd0a48,
    0xea000000,
    0xe1a00000,
    0xe1a00003,
    0xe0800406,
    0xe0800809,
    0xe0800c0b,
    0xe8bd4a48,
    0xe12fff1e,
  };
  GByteArray * code;
  guint32 (* func) (void);
  guint i;

  code = g_byte_array_new ();
  for (i = 0; i != G_N_ELEMENTS (insns); i++)
    append_stack_arm_word (code, insns[i]);

  func = GUM_POINTER_TO_FUNCPTR (guint32 (*) (void),
      test_arm_stalker_fixture_dup_code (fixture, (const guint32 *) code->data,
          code->len));
  g_byte_array_free (code, TRUE);

  gum_stalker_follow_me (fixture->stalker, NULL, NULL);
  guint32 result = func ();
  gum_stalker_unfollow_me (fixture->stalker);

  g_assert_cmphex (result, ==, 0x04030201);
}

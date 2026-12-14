/*
 * Copyright (C) 2010-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "thumbwriter-fixture.c"

TESTLIST_BEGIN (thumbwriter)
  TESTENTRY (cmp_reg_imm)
  TESTENTRY (beq_label)
  TESTENTRY (bne_label)
  TESTENTRY (b_cond_label_wide)
  TESTENTRY (cbz_reg_label)
  TESTENTRY (far_branch_should_not_touch_stack)
  TESTENTRY (far_branch_should_not_touch_stack_without_thumb2)
  TESTENTRY (far_branch_at_unaligned_pc_without_thumb2)
  TESTENTRY (near_branch_without_thumb2)
  TESTENTRY (far_call_should_not_touch_stack)
  TESTENTRY (far_call_should_not_touch_stack_without_thumb2)
  TESTENTRY (far_call_at_unaligned_pc_without_thumb2)
  TESTENTRY (near_call_without_thumb2)
  TESTENTRY (near_call_to_arm_at_unaligned_pc)
  TESTENTRY (cbz_reg_label_too_short)
  TESTENTRY (cbz_reg_label_minimum)
  TESTENTRY (cbz_reg_label_maximum)
  TESTENTRY (cbz_reg_label_too_long)
  TESTENTRY (cbnz_reg_label)

  TESTENTRY (b_label_wide)
  TESTENTRY (bx_reg)
  TESTENTRY (bl_label)
  TESTENTRY (blx_reg)

  TESTENTRY (push_regs)
  TESTENTRY (pop_regs)
  TESTENTRY (vpush_range)
  TESTENTRY (vpop_range)
  TESTENTRY (ldr_u32)
  TESTENTRY (literals_should_be_logged_by_kind)
  TESTENTRY (inline_literals_without_thumb2_should_be_logged)
  TESTENTRY (branch_imm_should_be_logged)
  TESTENTRY (absolute_branch_should_load_target)
  TESTENTRY (absolute_branch_without_thumb2_should_load_target)
  TESTENTRY (put_address_should_be_logged)
  TESTENTRY (ldr_u32_at_unaligned_pc_in_large_block)
  TESTENTRY (ldr_pc_u32_without_thumb2)
  TESTENTRY (ldr_high_reg_u32_at_unaligned_pc_without_thumb2)
  TESTENTRY (literals_do_not_split_arm_excursion)
  TESTENTRY (literals_do_not_split_wide_instruction)
  TESTENTRY (literals_do_not_separate_short_branch_from_label)
  TESTENTRY (literals_do_not_hijack_label)
  TESTENTRY (flush_does_not_commit_literals_twice)
  TESTENTRY (commit_literals_should_branch_over_pool)
  TESTENTRY (commit_literals_without_literals_should_be_noop)
#ifdef HAVE_ARM
  TESTENTRY (ldr_in_large_block)
  TESTENTRY (far_branch_should_reach_target)
  TESTENTRY (far_branch_should_reach_target_without_thumb2)
  TESTENTRY (far_call_should_return_from_target)
  TESTENTRY (far_call_should_return_from_target_without_thumb2)
  TESTENTRY (ldr_high_reg_should_load_value_without_thumb2)
  TESTENTRY (ldr_pc_should_reach_target_without_thumb2)
#endif
  TESTENTRY (ldr_reg_reg_offset)
  TESTENTRY (ldr_reg_reg_offset_without_thumb2)
  TESTENTRY (ldr_reg_reg)
  TESTENTRY (ldrb_reg_reg)
  TESTENTRY (ldrh_reg_reg)
  TESTENTRY (ldrsb_reg_reg)
  TESTENTRY (ldrsh_reg_reg)
  TESTENTRY (ldrd_reg_reg_reg)
  TESTENTRY (vldr_reg_reg_offset)
  TESTENTRY (str_reg_reg_offset)
  TESTENTRY (str_reg_reg_offset_without_thumb2)
  TESTENTRY (str_reg_reg)
  TESTENTRY (mov_reg_reg)
  TESTENTRY (mov_reg_reg_without_thumb2)
  TESTENTRY (mov_reg_u8)
  TESTENTRY (add_reg_imm)
  TESTENTRY (add_reg_imm_without_thumb2)
  TESTENTRY (add_reg_reg_reg)
  TESTENTRY (add_reg_reg)
  TESTENTRY (add_reg_reg_imm)
  TESTENTRY (addw_reg_reg_imm)
  TESTENTRY (sub_reg_imm)
  TESTENTRY (sub_reg_reg_reg)
  TESTENTRY (sub_reg_reg_imm)
  TESTENTRY (subw_reg_reg_imm)
  TESTENTRY (and_reg_reg_imm)
  TESTENTRY (or_reg_reg_imm)
  TESTENTRY (or_reg_reg_imm_without_thumb2)
  TESTENTRY (lsls_reg_reg_imm)
  TESTENTRY (lsrs_reg_reg_imm)

  TESTENTRY (mrs_reg_reg)
  TESTENTRY (msr_reg_reg)
  TESTENTRY (mrc)
  TESTENTRY (rev_reg_reg)

  TESTENTRY (nop)
  TESTENTRY (nop_without_thumb2)
  TESTENTRY (arm_instruction)
TESTLIST_END ()

#ifdef HAVE_ARM
typedef enum _FarTransfer FarTransfer;

enum _FarTransfer
{
  FAR_TRANSFER_BRANCH,
  FAR_TRANSFER_CALL,
};

static void gum_emit_ldr_in_large_block (gpointer mem, gpointer user_data);
static void gum_emit_ldr_high_reg_without_thumb2 (gpointer mem,
    gpointer user_data);
static void gum_emit_ldr_pc_without_thumb2 (gpointer mem, gpointer user_data);
static void assert_far_transfer_reaches_target (FarTransfer transfer,
    GumCpuFeatures cpu_features);
#endif

TESTCASE (cmp_reg_imm)
{
  gum_thumb_writer_put_cmp_reg_imm (&fixture->tw, ARM_REG_R7, 7);
  assert_output_n_equals (0, 0x2f07); /* cmp r7, 7 */
}

TESTCASE (beq_label)
{
  const gchar * again_lbl = "again";

  gum_thumb_writer_put_label (&fixture->tw, again_lbl);
  gum_thumb_writer_put_nop (&fixture->tw);
  gum_thumb_writer_put_nop (&fixture->tw);
  gum_thumb_writer_put_nop (&fixture->tw);
  gum_thumb_writer_put_beq_label (&fixture->tw, again_lbl);

  gum_thumb_writer_flush (&fixture->tw);

  /* again: */
  assert_output_n_equals (0, 0xbf00); /* nop */
  assert_output_n_equals (1, 0xbf00); /* nop */
  assert_output_n_equals (2, 0xbf00); /* nop */
  assert_output_n_equals (3, 0xd0fb); /* beq again */
}

TESTCASE (bne_label)
{
  const gchar * again_lbl = "again";

  gum_thumb_writer_put_label (&fixture->tw, again_lbl);
  gum_thumb_writer_put_nop (&fixture->tw);
  gum_thumb_writer_put_nop (&fixture->tw);
  gum_thumb_writer_put_nop (&fixture->tw);
  gum_thumb_writer_put_bne_label (&fixture->tw, again_lbl);

  gum_thumb_writer_flush (&fixture->tw);

  /* again: */
  assert_output_n_equals (0, 0xbf00); /* nop */
  assert_output_n_equals (1, 0xbf00); /* nop */
  assert_output_n_equals (2, 0xbf00); /* nop */
  assert_output_n_equals (3, 0xd1fb); /* bne again */
}

TESTCASE (b_cond_label_wide)
{
  const gchar * again_lbl = "again";

  gum_thumb_writer_put_label (&fixture->tw, again_lbl);
  gum_thumb_writer_put_nop (&fixture->tw);
  gum_thumb_writer_put_nop (&fixture->tw);
  gum_thumb_writer_put_nop (&fixture->tw);
  gum_thumb_writer_put_b_cond_label_wide (&fixture->tw, ARM_CC_NE, again_lbl);

  gum_thumb_writer_flush (&fixture->tw);

  /* again: */
  assert_output_n_equals (0, 0xbf00); /* nop */
  assert_output_n_equals (1, 0xbf00); /* nop */
  assert_output_n_equals (2, 0xbf00); /* nop */
  assert_output_n_equals (3, 0xf47f); /* bne.w again */
  assert_output_n_equals (4, 0xaffb);
}

TESTCASE (far_branch_should_not_touch_stack)
{
  GumAddress target = fixture->tw.pc + 0x4000000;

  gum_thumb_writer_put_branch_address (&fixture->tw, target);
  gum_thumb_writer_flush (&fixture->tw);
  assert_output_n_equals (0, 0xf8df);
  assert_output_n_equals (1, 0xf000);
}

TESTCASE (far_branch_should_not_touch_stack_without_thumb2)
{
  GumAddress target = fixture->tw.pc + 0x4000000;

  fixture->tw.cpu_features = 0;
  gum_thumb_writer_put_branch_address (&fixture->tw, target | 1);
  gum_thumb_writer_flush (&fixture->tw);
  assert_output_n_equals (0, 0x4778); /* bx pc */
  assert_output_n_equals (1, 0x46c0); /* mov r8, r8 */
  assert_output_word_n_equals (2, 0xe51ff004); /* ldr pc, [pc, #-4] */
  assert_output_literal_n_equals (4, target | 1);
}

TESTCASE (far_branch_at_unaligned_pc_without_thumb2)
{
  GumAddress target = fixture->tw.pc + 0x4000000;

  fixture->tw.cpu_features = 0;
  gum_thumb_writer_put_nop (&fixture->tw);
  gum_thumb_writer_put_branch_address (&fixture->tw, target | 1);
  gum_thumb_writer_flush (&fixture->tw);
  assert_output_n_equals (0, 0x46c0); /* mov r8, r8 */
  assert_output_n_equals (1, 0x46c0); /* mov r8, r8 */
  assert_output_n_equals (2, 0x4778); /* bx pc */
  assert_output_n_equals (3, 0x46c0); /* mov r8, r8 */
  assert_output_word_n_equals (4, 0xe51ff004); /* ldr pc, [pc, #-4] */
  assert_output_literal_n_equals (6, target | 1);
}

TESTCASE (near_branch_without_thumb2)
{
  fixture->tw.cpu_features = 0;
  gum_thumb_writer_put_branch_address (&fixture->tw,
      (fixture->tw.pc + 0x100) | 1);
  assert_output_n_equals (0, 0xe07e); /* b pc + 0x100 */
}

TESTCASE (far_call_should_not_touch_stack)
{
  GumAddress start = fixture->tw.pc;
  GumAddress target = start + 0x4000000;

  gum_thumb_writer_put_branch_link_address (&fixture->tw, target | 1);
  gum_thumb_writer_flush (&fixture->tw);
  assert_output_n_equals (0, 0xf8df); /* ldr.w lr, [pc, #4] */
  assert_output_n_equals (1, 0xe004);
  assert_output_n_equals (2, 0xf8df); /* ldr.w pc, [pc, #4] */
  assert_output_n_equals (3, 0xf004);
  assert_output_literal_n_equals (4, (start + 8) | 1);
  assert_output_literal_n_equals (6, target | 1);
}

TESTCASE (far_call_should_not_touch_stack_without_thumb2)
{
  GumAddress start = fixture->tw.pc;
  GumAddress target = start + 0x4000000;

  fixture->tw.cpu_features = 0;
  gum_thumb_writer_put_branch_link_address (&fixture->tw, target | 1);
  gum_thumb_writer_flush (&fixture->tw);
  assert_output_n_equals (0, 0x4778); /* bx pc */
  assert_output_n_equals (1, 0x46c0); /* mov r8, r8 */
  assert_output_word_n_equals (2, 0xe59fe000); /* ldr lr, [pc] */
  assert_output_word_n_equals (4, 0xe59ff000); /* ldr pc, [pc] */
  assert_output_literal_n_equals (6, (start + 20) | 1);
  assert_output_literal_n_equals (8, target | 1);
}

TESTCASE (far_call_at_unaligned_pc_without_thumb2)
{
  GumAddress start = fixture->tw.pc;
  GumAddress target = start + 0x4000000;

  fixture->tw.cpu_features = 0;
  gum_thumb_writer_put_nop (&fixture->tw);
  gum_thumb_writer_put_branch_link_address (&fixture->tw, target);
  gum_thumb_writer_flush (&fixture->tw);
  assert_output_n_equals (0, 0x46c0); /* mov r8, r8 */
  assert_output_n_equals (1, 0x46c0); /* mov r8, r8 */
  assert_output_n_equals (2, 0x4778); /* bx pc */
  assert_output_n_equals (3, 0x46c0); /* mov r8, r8 */
  assert_output_word_n_equals (4, 0xe59fe000); /* ldr lr, [pc] */
  assert_output_word_n_equals (6, 0xe59ff000); /* ldr pc, [pc] */
  assert_output_literal_n_equals (8, (start + 24) | 1);
  assert_output_literal_n_equals (10, target);
}

TESTCASE (near_call_without_thumb2)
{
  fixture->tw.cpu_features = 0;
  gum_thumb_writer_put_branch_link_address (&fixture->tw,
      (fixture->tw.pc + 0x100) | 1);
  assert_output_n_equals (0, 0xf000); /* bl pc + 0x100 */
  assert_output_n_equals (1, 0xf87e);
}

TESTCASE (near_call_to_arm_at_unaligned_pc)
{
  gum_thumb_writer_put_nop (&fixture->tw);
  gum_thumb_writer_put_branch_link_address (&fixture->tw,
      fixture->tw.pc + 0x102);
  assert_output_n_equals (0, 0xbf00); /* nop */
  assert_output_n_equals (1, 0xf000); /* blx align(pc, 4) + 0x100 */
  assert_output_n_equals (2, 0xe880);
}

TESTCASE (cbz_reg_label)
{
  const gchar * beach_lbl = "beach";

  gum_thumb_writer_put_cbz_reg_label (&fixture->tw, ARM_REG_R7, beach_lbl);
  gum_thumb_writer_put_blx_reg (&fixture->tw, ARM_REG_R1);
  gum_thumb_writer_put_nop (&fixture->tw);
  gum_thumb_writer_put_nop (&fixture->tw);
  gum_thumb_writer_put_nop (&fixture->tw);

  gum_thumb_writer_put_label (&fixture->tw, beach_lbl);
  gum_thumb_writer_put_pop_regs (&fixture->tw, 1, ARM_REG_PC);

  gum_thumb_writer_flush (&fixture->tw);

  assert_output_n_equals (0, 0xb11f); /* cbz r7, beach */
  assert_output_n_equals (1, 0x4788); /* blx r1 */
  assert_output_n_equals (2, 0xbf00); /* nop */
  assert_output_n_equals (3, 0xbf00); /* nop */
  assert_output_n_equals (4, 0xbf00); /* nop */
  /* beach: */
  assert_output_n_equals (5, 0xbd00); /* pop {pc} */
}

TESTCASE (cbz_reg_label_too_short)
{
  const gchar * beach_lbl = "beach";

  gum_thumb_writer_put_cbz_reg_label (&fixture->tw, ARM_REG_R7, beach_lbl);
  gum_thumb_writer_put_label (&fixture->tw, beach_lbl);
  gum_thumb_writer_put_nop (&fixture->tw);

  g_assert_false (gum_thumb_writer_flush (&fixture->tw));
}

TESTCASE (cbz_reg_label_minimum)
{
  const gchar * beach_lbl = "beach";

  gum_thumb_writer_put_cbz_reg_label (&fixture->tw, ARM_REG_R7, beach_lbl);
  gum_thumb_writer_put_nop (&fixture->tw);
  gum_thumb_writer_put_label (&fixture->tw, beach_lbl);
  gum_thumb_writer_put_nop (&fixture->tw);

  g_assert_true (gum_thumb_writer_flush (&fixture->tw));
  assert_output_n_equals (0, 0xb107); /* cbz r7, beach */
}

TESTCASE (cbz_reg_label_maximum)
{
  const gchar * beach_lbl = "beach";
  guint i;

  gum_thumb_writer_put_cbz_reg_label (&fixture->tw, ARM_REG_R7, beach_lbl);
  for (i = 0; i != 64; i++)
    gum_thumb_writer_put_nop (&fixture->tw);
  gum_thumb_writer_put_label (&fixture->tw, beach_lbl);
  gum_thumb_writer_put_nop (&fixture->tw);

  g_assert_true (gum_thumb_writer_flush (&fixture->tw));
  assert_output_n_equals (0, 0xb3ff); /* cbz r7, beach */
}

TESTCASE (cbz_reg_label_too_long)
{
  const gchar * beach_lbl = "beach";
  guint i;

  gum_thumb_writer_put_cbz_reg_label (&fixture->tw, ARM_REG_R7, beach_lbl);
  for (i = 0; i != 64; i++)
    gum_thumb_writer_put_nop (&fixture->tw);
  gum_thumb_writer_put_nop (&fixture->tw);
  gum_thumb_writer_put_label (&fixture->tw, beach_lbl);
  gum_thumb_writer_put_nop (&fixture->tw);

  g_assert_false (gum_thumb_writer_flush (&fixture->tw));
}

TESTCASE (cbnz_reg_label)
{
  const gchar * beach_lbl = "beach";

  gum_thumb_writer_put_cbnz_reg_label (&fixture->tw, ARM_REG_R0, beach_lbl);
  gum_thumb_writer_put_nop (&fixture->tw);
  gum_thumb_writer_put_nop (&fixture->tw);
  gum_thumb_writer_put_nop (&fixture->tw);
  gum_thumb_writer_put_label (&fixture->tw, beach_lbl);

  gum_thumb_writer_flush (&fixture->tw);

  assert_output_n_equals (0, 0xb910); /* cbnz r0, beach */
  assert_output_n_equals (1, 0xbf00); /* nop */
  assert_output_n_equals (2, 0xbf00); /* nop */
  assert_output_n_equals (3, 0xbf00); /* nop */
  /* beach: */
}

TESTCASE (b_label_wide)
{
  const gchar * next_lbl = "next";

  gum_thumb_writer_put_b_label_wide (&fixture->tw, next_lbl);
  gum_thumb_writer_put_label (&fixture->tw, next_lbl);
  gum_thumb_writer_put_nop (&fixture->tw);

  gum_thumb_writer_flush (&fixture->tw);

  assert_output_n_equals (0, 0xf000); /* b.w next */
  assert_output_n_equals (1, 0xb800);
  /* next: */
  assert_output_n_equals (2, 0xbf00); /* nop */
}

TESTCASE (bx_reg)
{
  gum_thumb_writer_put_bx_reg (&fixture->tw, ARM_REG_R0);
  assert_output_n_equals (0, 0x4700);

  gum_thumb_writer_put_bx_reg (&fixture->tw, ARM_REG_R7);
  assert_output_n_equals (1, 0x4738);
}

TESTCASE (blx_reg)
{
  gum_thumb_writer_put_blx_reg (&fixture->tw, ARM_REG_R0);
  assert_output_n_equals (0, 0x4780);

  gum_thumb_writer_put_blx_reg (&fixture->tw, ARM_REG_R3);
  assert_output_n_equals (1, 0x4798);
}

TESTCASE (bl_label)
{
  const gchar * next_lbl = "next";

  gum_thumb_writer_put_push_regs (&fixture->tw, 1, ARM_REG_LR);
  gum_thumb_writer_put_bl_label (&fixture->tw, next_lbl);
  gum_thumb_writer_put_pop_regs (&fixture->tw, 1, ARM_REG_PC);
  gum_thumb_writer_put_label (&fixture->tw, next_lbl);
  gum_thumb_writer_put_mov_reg_u8 (&fixture->tw, ARM_REG_R2, 0);

  gum_thumb_writer_flush (&fixture->tw);

  assert_output_n_equals (0, 0xb500); /* push {lr} */
  assert_output_n_equals (1, 0xf000); /* bl next */
  assert_output_n_equals (2, 0xf801);
  assert_output_n_equals (3, 0xbd00); /* pop {pc} */
  /* next: */
  assert_output_n_equals (4, 0xbfe8); /* it al */
  assert_output_n_equals (5, 0x2200); /* movs r2, 0 */
}

TESTCASE (push_regs)
{
  gum_thumb_writer_put_push_regs (&fixture->tw, 1, ARM_REG_R0);
  assert_output_n_equals (0, 0xb401);

  gum_thumb_writer_put_push_regs (&fixture->tw, 1, ARM_REG_R7);
  assert_output_n_equals (1, 0xb480);

  gum_thumb_writer_put_push_regs (&fixture->tw, 9, ARM_REG_R0, ARM_REG_R1,
      ARM_REG_R2, ARM_REG_R3, ARM_REG_R4, ARM_REG_R5, ARM_REG_R6,
      ARM_REG_R7, ARM_REG_LR);
  assert_output_n_equals (2, 0xb5ff);

  gum_thumb_writer_put_push_regs (&fixture->tw, 2, ARM_REG_R8, ARM_REG_R9);
  assert_output_n_equals (3, 0xe92d);
  assert_output_n_equals (4, 0x0300);
}

TESTCASE (pop_regs)
{
  gum_thumb_writer_put_pop_regs (&fixture->tw, 1, ARM_REG_R0);
  assert_output_n_equals (0, 0xbc01);

  gum_thumb_writer_put_pop_regs (&fixture->tw, 9, ARM_REG_R0, ARM_REG_R1,
      ARM_REG_R2, ARM_REG_R3, ARM_REG_R4, ARM_REG_R5, ARM_REG_R6,
      ARM_REG_R7, ARM_REG_PC);
  assert_output_n_equals (1, 0xbdff);

  gum_thumb_writer_put_pop_regs (&fixture->tw, 2, ARM_REG_R8, ARM_REG_R9);
  assert_output_n_equals (2, 0xe8bd);
  assert_output_n_equals (3, 0x0300);
}

TESTCASE (vpush_range)
{
  gum_thumb_writer_put_vpush_range (&fixture->tw, ARM_REG_Q8, ARM_REG_Q15);
  assert_output_n_equals (0, 0xed6d);
  assert_output_n_equals (1, 0x0b20);

  gum_thumb_writer_put_vpush_range (&fixture->tw, ARM_REG_D0, ARM_REG_D15);
  assert_output_n_equals (2, 0xed2d);
  assert_output_n_equals (3, 0x0b20);

  gum_thumb_writer_put_vpush_range (&fixture->tw, ARM_REG_D16, ARM_REG_D31);
  assert_output_n_equals (4, 0xed6d);
  assert_output_n_equals (5, 0x0b20);

  gum_thumb_writer_put_vpush_range (&fixture->tw, ARM_REG_S0, ARM_REG_S31);
  assert_output_n_equals (6, 0xed2d);
  assert_output_n_equals (7, 0x0a20);
}

TESTCASE (vpop_range)
{
  gum_thumb_writer_put_vpop_range (&fixture->tw, ARM_REG_Q8, ARM_REG_Q15);
  assert_output_n_equals (0, 0xecfd);
  assert_output_n_equals (1, 0x0b20);

  gum_thumb_writer_put_vpop_range (&fixture->tw, ARM_REG_D0, ARM_REG_D15);
  assert_output_n_equals (2, 0xecbd);
  assert_output_n_equals (3, 0x0b20);

  gum_thumb_writer_put_vpop_range (&fixture->tw, ARM_REG_D16, ARM_REG_D31);
  assert_output_n_equals (4, 0xecfd);
  assert_output_n_equals (5, 0x0b20);

  gum_thumb_writer_put_vpop_range (&fixture->tw, ARM_REG_S0, ARM_REG_S31);
  assert_output_n_equals (6, 0xecbd);
  assert_output_n_equals (7, 0x0a20);
}

TESTCASE (ldr_u32)
{
  gum_thumb_writer_put_ldr_reg_u32 (&fixture->tw, ARM_REG_R0, 0x1337);
  gum_thumb_writer_put_ldr_reg_u32 (&fixture->tw, ARM_REG_R1, 0x1227);
  gum_thumb_writer_put_ldr_reg_u32 (&fixture->tw, ARM_REG_R2, 0x1337);
  gum_thumb_writer_flush (&fixture->tw);
  assert_output_n_equals (0, 0x4801);
  assert_output_n_equals (1, 0x4902);
  assert_output_n_equals (2, 0x4a00);
  g_assert_cmphex (((guint32 *) fixture->output)[2], ==, 0x1337);
  g_assert_cmphex (((guint32 *) fixture->output)[3], ==, 0x1227);
}

TESTCASE (literals_should_be_logged_by_kind)
{
  GumAddress base = GUM_ADDRESS (fixture->output);
  GumMetalArray log;
  const GumArmReference * r;

  gum_metal_array_init (&log, sizeof (GumArmReference));
  fixture->tw.reference_log = &log;

  gum_thumb_writer_put_ldr_reg_address (&fixture->tw, ARM_REG_R0, 0x1337);
  gum_thumb_writer_put_ldr_reg_u32 (&fixture->tw, ARM_REG_R1, 0x1337);
  gum_thumb_writer_flush (&fixture->tw);
  assert_output_n_equals (0, 0x4800);
  assert_output_n_equals (1, 0x4901);
  assert_output_literal_n_equals (2, 0x1337);
  assert_output_literal_n_equals (4, 0x1337);

  g_assert_cmpuint (log.length, ==, 2);
  r = gum_metal_array_element_at (&log, 0);
  g_assert_cmpuint (r->kind, ==, GUM_ARM_REFERENCE_ADDRESS_LITERAL);
  g_assert_cmphex (r->pc, ==, base + 4);
  g_assert_cmphex (r->target, ==, 0x1337);
  r = gum_metal_array_element_at (&log, 1);
  g_assert_cmpuint (r->kind, ==, GUM_ARM_REFERENCE_INTEGER_LITERAL);
  g_assert_cmphex (r->pc, ==, base + 8);
  g_assert_cmphex (r->target, ==, 0x1337);

  gum_metal_array_free (&log);
}

TESTCASE (inline_literals_without_thumb2_should_be_logged)
{
  GumAddress base = GUM_ADDRESS (fixture->output);
  GumMetalArray log;
  const GumArmReference * r;

  gum_metal_array_init (&log, sizeof (GumArmReference));
  fixture->tw.reference_log = &log;
  fixture->tw.cpu_features = 0;

  gum_thumb_writer_put_ldr_reg_address (&fixture->tw, ARM_REG_R8, 0x1337);
  gum_thumb_writer_flush (&fixture->tw);
  assert_output_n_equals (0, 0x4778);
  assert_output_literal_n_equals (6, 0x1337);
  assert_output_literal_n_equals (8, (guint32) (base + 21));

  g_assert_cmpuint (log.length, ==, 2);
  r = gum_metal_array_element_at (&log, 0);
  g_assert_cmpuint (r->kind, ==, GUM_ARM_REFERENCE_ADDRESS_LITERAL);
  g_assert_cmphex (r->pc, ==, base + 12);
  g_assert_cmphex (r->target, ==, 0x1337);
  r = gum_metal_array_element_at (&log, 1);
  g_assert_cmpuint (r->kind, ==, GUM_ARM_REFERENCE_ADDRESS_LITERAL);
  g_assert_cmphex (r->pc, ==, base + 16);
  g_assert_cmphex (r->target, ==, (guint32) (base + 21));

  gum_metal_array_free (&log);
}

TESTCASE (branch_imm_should_be_logged)
{
  GumAddress base = GUM_ADDRESS (fixture->output);
  GumMetalArray log;
  const GumArmReference * r;

  gum_metal_array_init (&log, sizeof (GumArmReference));
  fixture->tw.reference_log = &log;

  gum_thumb_writer_put_bl_imm (&fixture->tw, base + 0x101);
  gum_thumb_writer_put_blx_imm (&fixture->tw, base + 0x200);
  gum_thumb_writer_flush (&fixture->tw);

  g_assert_cmpuint (log.length, ==, 2);
  r = gum_metal_array_element_at (&log, 0);
  g_assert_cmpuint (r->kind, ==, GUM_ARM_REFERENCE_PC_RELATIVE);
  g_assert_cmphex (r->pc, ==, base);
  g_assert_cmphex (r->target, ==, base + 0x101);
  r = gum_metal_array_element_at (&log, 1);
  g_assert_cmpuint (r->kind, ==, GUM_ARM_REFERENCE_PC_RELATIVE);
  g_assert_cmphex (r->pc, ==, base + 4);
  g_assert_cmphex (r->target, ==, base + 0x200);

  gum_metal_array_free (&log);
}

TESTCASE (absolute_branch_should_load_target)
{
  GumAddress base = GUM_ADDRESS (fixture->output);
  GumMetalArray log;
  const GumArmReference * r;

  gum_metal_array_init (&log, sizeof (GumArmReference));
  fixture->tw.reference_log = &log;
  fixture->tw.call_addressing = GUM_ARM_ADDRESSING_ABSOLUTE;

  gum_thumb_writer_put_branch_address (&fixture->tw, 0x10041);
  gum_thumb_writer_flush (&fixture->tw);
  assert_output_n_equals (0, 0xf8df);
  assert_output_n_equals (1, 0xf000);
  assert_output_literal_n_equals (2, 0x10041);

  g_assert_cmpuint (log.length, ==, 1);
  r = gum_metal_array_element_at (&log, 0);
  g_assert_cmpuint (r->kind, ==, GUM_ARM_REFERENCE_ADDRESS_LITERAL);
  g_assert_cmphex (r->pc, ==, base + 4);
  g_assert_cmphex (r->target, ==, 0x10041);

  gum_metal_array_free (&log);
}

TESTCASE (absolute_branch_without_thumb2_should_load_target)
{
  GumAddress base = GUM_ADDRESS (fixture->output);
  GumMetalArray log;
  const GumArmReference * r;

  gum_metal_array_init (&log, sizeof (GumArmReference));
  fixture->tw.reference_log = &log;
  fixture->tw.call_addressing = GUM_ARM_ADDRESSING_ABSOLUTE;
  fixture->tw.cpu_features = 0;

  gum_thumb_writer_put_branch_address (&fixture->tw, 0x10041);
  gum_thumb_writer_flush (&fixture->tw);
  assert_output_n_equals (0, 0x4778);
  assert_output_literal_n_equals (4, 0x10041);

  g_assert_cmpuint (log.length, ==, 1);
  r = gum_metal_array_element_at (&log, 0);
  g_assert_cmpuint (r->kind, ==, GUM_ARM_REFERENCE_ADDRESS_LITERAL);
  g_assert_cmphex (r->pc, ==, base + 8);
  g_assert_cmphex (r->target, ==, 0x10041);

  gum_metal_array_free (&log);
}

TESTCASE (put_address_should_be_logged)
{
  GumAddress base = GUM_ADDRESS (fixture->output);
  GumMetalArray log;
  const GumArmReference * r;

  gum_metal_array_init (&log, sizeof (GumArmReference));
  fixture->tw.reference_log = &log;

  gum_thumb_writer_put_nop (&fixture->tw);
  gum_thumb_writer_put_nop (&fixture->tw);
  _gum_thumb_writer_put_address (&fixture->tw, 0x10041);
  gum_thumb_writer_flush (&fixture->tw);
  assert_output_literal_n_equals (2, 0x10041);

  g_assert_cmpuint (log.length, ==, 1);
  r = gum_metal_array_element_at (&log, 0);
  g_assert_cmpuint (r->kind, ==, GUM_ARM_REFERENCE_ADDRESS_LITERAL);
  g_assert_cmphex (r->pc, ==, base + 4);
  g_assert_cmphex (r->target, ==, 0x10041);

  gum_metal_array_free (&log);
}

TESTCASE (ldr_u32_at_unaligned_pc_in_large_block)
{
  guint i;
  guint16 ldr;
  const guint8 * literal;

  gum_thumb_writer_put_nop (&fixture->tw);
  gum_thumb_writer_put_ldr_reg_u32 (&fixture->tw, ARM_REG_R0, 0x1337);
  for (i = 0; i != 511; i++)
    gum_thumb_writer_put_nop (&fixture->tw);
  gum_thumb_writer_flush (&fixture->tw);

  ldr = GUINT16_FROM_LE (((guint16 *) fixture->output)[1]);
  g_assert_cmphex (ldr & 0xff00, ==, 0x4800);

  literal = (const guint8 *) fixture->output + 4 + ((ldr & 0xff) * 4);
  g_assert_cmphex (*((guint32 *) literal), ==, 0x1337);
}

TESTCASE (ldr_pc_u32_without_thumb2)
{
  fixture->tw.cpu_features = 0;
  gum_thumb_writer_put_ldr_reg_u32 (&fixture->tw, ARM_REG_PC, 0x1235);
  gum_thumb_writer_flush (&fixture->tw);
  g_assert_cmpuint (gum_thumb_writer_offset (&fixture->tw), ==, 12);
  assert_output_n_equals (0, 0x4778); /* bx pc */
  assert_output_n_equals (1, 0x46c0); /* mov r8, r8 */
  assert_output_word_n_equals (2, 0xe51ff004); /* ldr pc, [pc, #-4] */
  assert_output_literal_n_equals (4, 0x1235);
}

TESTCASE (ldr_high_reg_u32_at_unaligned_pc_without_thumb2)
{
  GumAddress start = fixture->tw.pc;

  fixture->tw.cpu_features = 0;
  gum_thumb_writer_put_nop (&fixture->tw);
  gum_thumb_writer_put_ldr_reg_u32 (&fixture->tw, ARM_REG_R12, 0x1337);
  gum_thumb_writer_flush (&fixture->tw);
  g_assert_cmpuint (gum_thumb_writer_offset (&fixture->tw), ==, 24);
  assert_output_n_equals (0, 0x46c0); /* mov r8, r8 */
  assert_output_n_equals (1, 0x46c0); /* mov r8, r8 */
  assert_output_n_equals (2, 0x4778); /* bx pc */
  assert_output_n_equals (3, 0x46c0); /* mov r8, r8 */
  assert_output_word_n_equals (4, 0xe59fc000); /* ldr r12, [pc] */
  assert_output_word_n_equals (6, 0xe59ff000); /* ldr pc, [pc] */
  assert_output_literal_n_equals (8, 0x1337);
  assert_output_literal_n_equals (10, (start + 24) | 1);
}

TESTCASE (literals_do_not_split_arm_excursion)
{
  guint i;
  guint16 ldr;
  const guint8 * literal;

  fixture->tw.cpu_features = 0;
  gum_thumb_writer_put_ldr_reg_u32 (&fixture->tw, ARM_REG_R0, 0x1337);
  for (i = 0; i != 369; i++)
    gum_thumb_writer_put_nop (&fixture->tw);
  gum_thumb_writer_put_ldr_reg_u32 (&fixture->tw, ARM_REG_PC, 0x1235);
  g_assert_true (gum_thumb_writer_flush (&fixture->tw));

  assert_output_n_equals (370, 0x4778); /* bx pc */
  assert_output_n_equals (371, 0x46c0); /* mov r8, r8 */
  assert_output_word_n_equals (372, 0xe51ff004); /* ldr pc, [pc, #-4] */
  assert_output_literal_n_equals (374, 0x1235);

  ldr = GUINT16_FROM_LE (((guint16 *) fixture->output)[0]);
  g_assert_cmphex (ldr & 0xff00, ==, 0x4800);

  literal = (const guint8 *) fixture->output + 4 + ((ldr & 0xff) * 4);
  g_assert_cmphex (*((guint32 *) literal), ==, 0x1337);
}

TESTCASE (literals_do_not_split_wide_instruction)
{
  guint i;

  gum_thumb_writer_put_ldr_reg_u32 (&fixture->tw, ARM_REG_R0, 0x1337);
  for (i = 0; i != 370; i++)
    gum_thumb_writer_put_nop (&fixture->tw);
  gum_thumb_writer_put_push_regs (&fixture->tw, 1, ARM_REG_R8);
  gum_thumb_writer_flush (&fixture->tw);

  assert_output_n_equals (371, 0xe92d);
  assert_output_n_equals (372, 0x0100);
}

TESTCASE (literals_do_not_separate_short_branch_from_label)
{
  const gchar * label = "label";
  guint i;

  gum_thumb_writer_put_ldr_reg_u32 (&fixture->tw, ARM_REG_R0, 0x1337);
  for (i = 0; i != 370; i++)
    gum_thumb_writer_put_nop (&fixture->tw);
  gum_thumb_writer_put_cbz_reg_label (&fixture->tw, ARM_REG_R1, label);
  gum_thumb_writer_put_nop (&fixture->tw);
  gum_thumb_writer_put_label (&fixture->tw, label);
  gum_thumb_writer_put_nop (&fixture->tw);
  g_assert_true (gum_thumb_writer_flush (&fixture->tw));

  assert_output_n_equals (371, 0xb101);
  assert_output_n_equals (372, 0xbf00);
}

TESTCASE (literals_do_not_hijack_label)
{
  const guint16 * branch;
  gconstpointer label;
  guint i, label_index;
  guint16 insn;

  gum_thumb_writer_put_ldr_reg_u32 (&fixture->tw, ARM_REG_R0, 0x1337);
  for (i = 0; i != 370; i++)
    gum_thumb_writer_put_nop (&fixture->tw);
  branch = fixture->tw.code;
  label = fixture->tw.code + 1;
  gum_thumb_writer_put_b_label (&fixture->tw, label);
  gum_thumb_writer_put_nop (&fixture->tw);
  label_index = fixture->tw.code - (guint16 *) fixture->output;
  g_assert_true (gum_thumb_writer_put_label (&fixture->tw, label));
  gum_thumb_writer_put_nop (&fixture->tw);
  g_assert_true (gum_thumb_writer_flush (&fixture->tw));

  insn = GUINT16_FROM_LE (*branch);
  g_assert_cmphex (insn & 0xf800, ==, 0xe000);
  g_assert_cmpuint (
      (branch - (guint16 *) fixture->output) + 2 + (insn & 0x7ff), ==,
      label_index);
}

TESTCASE (flush_does_not_commit_literals_twice)
{
  guint i;
  guint16 ldr;
  const guint8 * literal;

  gum_thumb_writer_put_ldr_reg_u32 (&fixture->tw, ARM_REG_R0, 0x1337);
  for (i = 0; i != 370; i++)
    gum_thumb_writer_put_nop (&fixture->tw);
  g_assert_true (gum_thumb_writer_flush (&fixture->tw));

  g_assert_cmpuint (gum_thumb_writer_offset (&fixture->tw), ==, 748);

  ldr = GUINT16_FROM_LE (((guint16 *) fixture->output)[0]);
  g_assert_cmphex (ldr & 0xff00, ==, 0x4800);

  literal = (const guint8 *) fixture->output + 4 + ((ldr & 0xff) * 4);
  g_assert_cmphex (*((guint32 *) literal), ==, 0x1337);
}

TESTCASE (commit_literals_should_branch_over_pool)
{
  gum_thumb_writer_put_ldr_reg_u32 (&fixture->tw, ARM_REG_R0, 0x1337);
  gum_thumb_writer_commit_literals (&fixture->tw);
  gum_thumb_writer_put_nop (&fixture->tw);
  g_assert_true (gum_thumb_writer_flush (&fixture->tw));

  g_assert_cmpuint (gum_thumb_writer_offset (&fixture->tw), ==, 10);
  assert_output_n_equals (0, 0x4800);
  assert_output_n_equals (1, 0xe001);
  g_assert_cmphex (((guint32 *) fixture->output)[1], ==, 0x1337);
  assert_output_n_equals (4, 0xbf00);
}

TESTCASE (commit_literals_without_literals_should_be_noop)
{
  gum_thumb_writer_commit_literals (&fixture->tw);
  g_assert_cmpuint (gum_thumb_writer_offset (&fixture->tw), ==, 0);

  gum_thumb_writer_put_ldr_reg_u32 (&fixture->tw, ARM_REG_R0, 0x1337);
  g_assert_true (gum_thumb_writer_flush (&fixture->tw));
  gum_thumb_writer_commit_literals (&fixture->tw);
  g_assert_cmpuint (gum_thumb_writer_offset (&fixture->tw), ==, 8);
}

#ifdef HAVE_ARM

TESTCASE (ldr_in_large_block)
{
  const gsize code_size_in_pages = 1;
  gsize page_size, code_size;
  gpointer code;
  gint (* impl) (void);

  page_size = gum_query_page_size ();
  code_size = code_size_in_pages * page_size;
  code = gum_memory_allocate (NULL, code_size, page_size, GUM_PAGE_RW);
  gum_memory_patch_code (code, code_size, gum_emit_ldr_in_large_block, code);

  impl = GSIZE_TO_POINTER (GPOINTER_TO_SIZE (code) | 1);
  g_assert_cmpint (impl (), ==, 0x1337);

  gum_memory_free (code, code_size);
}

static void
gum_emit_ldr_in_large_block (gpointer mem,
                             gpointer user_data)
{
  gpointer code = user_data;
  GumThumbWriter tw;
  guint i;

  gum_thumb_writer_init (&tw, mem);
  tw.pc = GUM_ADDRESS (code);

  gum_thumb_writer_put_ldr_reg_u32 (&tw, ARM_REG_R0, 0x1337);
  for (i = 0; i != 511; i++)
    gum_thumb_writer_put_nop (&tw);
  gum_thumb_writer_put_bx_reg (&tw, ARM_REG_LR);

  gum_thumb_writer_clear (&tw);
}

TESTCASE (far_branch_should_reach_target)
{
  if ((gum_query_cpu_features () & GUM_CPU_THUMB2) == 0)
  {
    g_test_skip ("CPU does not support Thumb-2");
    return;
  }

  assert_far_transfer_reaches_target (FAR_TRANSFER_BRANCH, GUM_CPU_THUMB2);
}

TESTCASE (far_branch_should_reach_target_without_thumb2)
{
  assert_far_transfer_reaches_target (FAR_TRANSFER_BRANCH, 0);
}

TESTCASE (far_call_should_return_from_target)
{
  if ((gum_query_cpu_features () & GUM_CPU_THUMB2) == 0)
  {
    g_test_skip ("CPU does not support Thumb-2");
    return;
  }

  assert_far_transfer_reaches_target (FAR_TRANSFER_CALL, GUM_CPU_THUMB2);
}

TESTCASE (far_call_should_return_from_target_without_thumb2)
{
  assert_far_transfer_reaches_target (FAR_TRANSFER_CALL, 0);
}

TESTCASE (ldr_high_reg_should_load_value_without_thumb2)
{
  gsize page_size;
  gpointer code;
  gint (* impl) (void);

  page_size = gum_query_page_size ();
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  gum_memory_patch_code (code, page_size, gum_emit_ldr_high_reg_without_thumb2,
      code);

  impl = GSIZE_TO_POINTER (GPOINTER_TO_SIZE (code) | 1);
  g_assert_cmpint (impl (), ==, 0x1337);

  gum_memory_free (code, page_size);
}

static void
gum_emit_ldr_high_reg_without_thumb2 (gpointer mem,
                                      gpointer user_data)
{
  gpointer code = user_data;
  GumThumbWriter tw;

  gum_thumb_writer_init (&tw, mem);
  tw.pc = GUM_ADDRESS (code);
  tw.cpu_features = 0;

  gum_thumb_writer_put_push_regs (&tw, 2, ARM_REG_R4, ARM_REG_LR);
  gum_thumb_writer_put_ldr_reg_u32 (&tw, ARM_REG_R12, 0x1300);
  gum_thumb_writer_put_ldr_reg_u32 (&tw, ARM_REG_LR, 0x37);
  gum_thumb_writer_put_mov_reg_reg (&tw, ARM_REG_R0, ARM_REG_R12);
  gum_thumb_writer_put_mov_reg_reg (&tw, ARM_REG_R1, ARM_REG_LR);
  gum_thumb_writer_put_instruction (&tw, 0x1840); /* adds r0, r0, r1 */
  gum_thumb_writer_put_pop_regs (&tw, 2, ARM_REG_R4, ARM_REG_PC);

  gum_thumb_writer_clear (&tw);
}

TESTCASE (ldr_pc_should_reach_target_without_thumb2)
{
  gsize page_size;
  gpointer code;
  gint (* impl) (void);

  page_size = gum_query_page_size ();
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  gum_memory_patch_code (code, page_size, gum_emit_ldr_pc_without_thumb2,
      code);

  impl = GSIZE_TO_POINTER (GPOINTER_TO_SIZE (code) | 1);
  g_assert_cmpint (impl (), ==, 42);

  gum_memory_free (code, page_size);
}

static void
gum_emit_ldr_pc_without_thumb2 (gpointer mem,
                                gpointer user_data)
{
  gpointer code = user_data;
  GumThumbWriter tw;
  guint16 * target = (guint16 *) mem + 64;

  target[0] = GUINT16_TO_LE (0x202a); /* movs r0, #42 */
  target[1] = GUINT16_TO_LE (0x4770); /* bx lr        */

  gum_thumb_writer_init (&tw, mem);
  tw.pc = GUM_ADDRESS (code);
  tw.cpu_features = 0;

  gum_thumb_writer_put_nop (&tw);
  gum_thumb_writer_put_ldr_reg_u32 (&tw, ARM_REG_PC,
      GPOINTER_TO_SIZE ((guint16 *) code + 64) | 1);

  gum_thumb_writer_clear (&tw);
}

static void
assert_far_transfer_reaches_target (FarTransfer transfer,
                                    GumCpuFeatures cpu_features)
{
  const gsize distance = 32 * 1024 * 1024;
  const gsize caller_offsets[] = { 0, 64 + 2 };
  gsize page_size, size, i;
  guint8 * region;
  guint16 * target;

  page_size = gum_query_page_size ();
  size = distance + page_size;
  region = gum_memory_allocate (NULL, size, page_size, GUM_PAGE_RW);

  target = (guint16 *) (region + distance);
  target[0] = GUINT16_TO_LE (0x202a); /* movs r0, #42 */
  target[1] = GUINT16_TO_LE (0x4770); /* bx lr        */
  gum_memory_mark_code (target, 2 * sizeof (guint16));

  for (i = 0; i != G_N_ELEMENTS (caller_offsets); i++)
  {
    GumThumbWriter tw;

    gum_thumb_writer_init (&tw, region + caller_offsets[i]);
    tw.cpu_features = cpu_features;

    if (transfer == FAR_TRANSFER_BRANCH)
    {
      gum_thumb_writer_put_branch_address (&tw, GUM_ADDRESS (target) | 1);
    }
    else
    {
      gum_thumb_writer_put_push_regs (&tw, 2, ARM_REG_R4, ARM_REG_LR);
      gum_thumb_writer_put_branch_link_address (&tw,
          GUM_ADDRESS (target) | 1);
      gum_thumb_writer_put_pop_regs (&tw, 2, ARM_REG_R4, ARM_REG_PC);
    }

    gum_thumb_writer_flush (&tw);
    g_assert_cmpuint (gum_thumb_writer_offset (&tw), <=, 64);
    gum_thumb_writer_clear (&tw);
  }
  gum_memory_mark_code (region, page_size);

  for (i = 0; i != G_N_ELEMENTS (caller_offsets); i++)
  {
    gint (* caller) (void);

    caller = GUM_POINTER_TO_FUNCPTR (gint (*) (void),
        GPOINTER_TO_SIZE (region + caller_offsets[i]) | 1);
    g_assert_cmpint (caller (), ==, 42);
  }

  gum_memory_free (region, size);
}

#endif

TESTCASE (ldr_reg_reg_offset)
{
  gum_thumb_writer_put_ldr_reg_reg_offset (&fixture->tw, ARM_REG_R0,
      ARM_REG_R0, 0);
  assert_output_n_equals (0, 0x6800);

  gum_thumb_writer_put_ldr_reg_reg_offset (&fixture->tw, ARM_REG_R3,
      ARM_REG_R0, 0);
  assert_output_n_equals (1, 0x6803);

  gum_thumb_writer_put_ldr_reg_reg_offset (&fixture->tw, ARM_REG_R0,
      ARM_REG_R3, 0);
  assert_output_n_equals (2, 0x6818);

  gum_thumb_writer_put_ldr_reg_reg_offset (&fixture->tw, ARM_REG_R0,
      ARM_REG_R0, 12);
  assert_output_n_equals (3, 0x68c0);

  gum_thumb_writer_put_ldr_reg_reg_offset (&fixture->tw, ARM_REG_R3,
      ARM_REG_R12, 16);
  assert_output_n_equals (4, 0xf8dc);
  assert_output_n_equals (5, 0x3010);

  gum_thumb_writer_put_ldr_reg_reg_offset (&fixture->tw, ARM_REG_R0,
      ARM_REG_SP, 0);
  assert_output_n_equals (6, 0x9800);

  gum_thumb_writer_put_ldr_reg_reg_offset (&fixture->tw, ARM_REG_R5,
      ARM_REG_SP, 0);
  assert_output_n_equals (7, 0x9d00);

  gum_thumb_writer_put_ldr_reg_reg_offset (&fixture->tw, ARM_REG_R0,
      ARM_REG_SP, 12);
  assert_output_n_equals (8, 0x9803);

  gum_thumb_writer_put_ldr_reg_reg_offset (&fixture->tw, ARM_REG_R12,
      ARM_REG_SP, 12);
  assert_output_n_equals (9, 0xf8dd);
  assert_output_n_equals (10, 0xc00c);
}

TESTCASE (ldr_reg_reg_offset_without_thumb2)
{
  guint16 ldr_literal;

  fixture->tw.cpu_features = 0;

  gum_thumb_writer_put_ldr_reg_reg_offset (&fixture->tw, ARM_REG_R3,
      ARM_REG_R12, 16);
  gum_thumb_writer_put_ldr_reg_reg_offset (&fixture->tw, ARM_REG_R0,
      ARM_REG_R10, 364);
  gum_thumb_writer_flush (&fixture->tw);

  assert_output_n_equals (0, 0x4663); /* mov r3, r12 */
  assert_output_n_equals (1, 0x691b); /* ldr r3, [r3, #16] */
  ldr_literal = GUINT16_FROM_LE (((guint16 *) fixture->output)[2]);
  g_assert_cmphex (ldr_literal & 0xff00, ==, 0x4800); /* ldr r0, [pc, #x] */
  assert_output_literal_n_equals ((8 + (ldr_literal & 0xff) * 4) / 2, 364);
  assert_output_n_equals (3, 0x4450); /* add r0, r10 */
  assert_output_n_equals (4, 0x6800); /* ldr r0, [r0] */
}

TESTCASE (ldr_reg_reg)
{
  gum_thumb_writer_put_ldr_reg_reg (&fixture->tw, ARM_REG_R0, ARM_REG_R0);
  assert_output_n_equals (0, 0x6800);

  gum_thumb_writer_put_ldr_reg_reg (&fixture->tw, ARM_REG_R12, ARM_REG_R12);
  assert_output_n_equals (1, 0xf8dc);
  assert_output_n_equals (2, 0xc000);
}

TESTCASE (ldrb_reg_reg)
{
  gum_thumb_writer_put_ldrb_reg_reg (&fixture->tw, ARM_REG_R1, ARM_REG_R3);
  assert_output_n_equals (0, 0x7819);

  gum_thumb_writer_put_ldrb_reg_reg (&fixture->tw, ARM_REG_R9, ARM_REG_R3);
  assert_output_n_equals (1, 0xf893);
  assert_output_n_equals (2, 0x9000);
}

TESTCASE (ldrh_reg_reg)
{
  gum_thumb_writer_put_ldrh_reg_reg (&fixture->tw, ARM_REG_R1, ARM_REG_R3);
  assert_output_n_equals (0, 0x8819);

  gum_thumb_writer_put_ldrh_reg_reg (&fixture->tw, ARM_REG_R1, ARM_REG_R10);
  assert_output_n_equals (1, 0xf8ba);
  assert_output_n_equals (2, 0x1000);
}

TESTCASE (ldrsb_reg_reg)
{
  gum_thumb_writer_put_ldrsb_reg_reg (&fixture->tw, ARM_REG_R1, ARM_REG_R3);
  assert_output_n_equals (0, 0xf993);
  assert_output_n_equals (1, 0x1000);
}

TESTCASE (ldrsh_reg_reg)
{
  gum_thumb_writer_put_ldrsh_reg_reg (&fixture->tw, ARM_REG_R12, ARM_REG_R3);
  assert_output_n_equals (0, 0xf9b3);
  assert_output_n_equals (1, 0xc000);
}

TESTCASE (ldrd_reg_reg_reg)
{
  gum_thumb_writer_put_ldrd_reg_reg_reg (&fixture->tw, ARM_REG_R0, ARM_REG_R1,
      ARM_REG_R0);
  assert_output_n_equals (0, 0xe9d0);
  assert_output_n_equals (1, 0x0100);
}

TESTCASE (vldr_reg_reg_offset)
{
  gum_thumb_writer_put_vldr_reg_reg_offset (&fixture->tw, ARM_REG_S1,
      ARM_REG_R2, 4);
  assert_output_n_equals (0, 0xedd2);
  assert_output_n_equals (1, 0x0a01);

  gum_thumb_writer_put_vldr_reg_reg_offset (&fixture->tw, ARM_REG_D2,
      ARM_REG_R3, 8);
  assert_output_n_equals (2, 0xed93);
  assert_output_n_equals (3, 0x2b02);

  gum_thumb_writer_put_vldr_reg_reg_offset (&fixture->tw, ARM_REG_D3,
      ARM_REG_R4, -4);
  assert_output_n_equals (4, 0xed14);
  assert_output_n_equals (5, 0x3b01);

  gum_thumb_writer_put_vldr_reg_reg_offset (&fixture->tw, ARM_REG_D17,
      ARM_REG_R5, -8);
  assert_output_n_equals (6, 0xed55);
  assert_output_n_equals (7, 0x1b02);
}

TESTCASE (str_reg_reg_offset)
{
  gum_thumb_writer_put_str_reg_reg_offset (&fixture->tw, ARM_REG_R0,
      ARM_REG_R0, 0);
  assert_output_n_equals (0, 0x6000);

  gum_thumb_writer_put_str_reg_reg_offset (&fixture->tw, ARM_REG_R7,
      ARM_REG_R0, 0);
  assert_output_n_equals (1, 0x6007);

  gum_thumb_writer_put_str_reg_reg_offset (&fixture->tw, ARM_REG_R0,
      ARM_REG_R7, 0);
  assert_output_n_equals (2, 0x6038);

  gum_thumb_writer_put_str_reg_reg_offset (&fixture->tw, ARM_REG_R0,
      ARM_REG_R0, 24);
  assert_output_n_equals (3, 0x6180);

  gum_thumb_writer_put_str_reg_reg_offset (&fixture->tw, ARM_REG_R4,
      ARM_REG_R11, 28);
  assert_output_n_equals (4, 0xf8cb);
  assert_output_n_equals (5, 0x401c);

  gum_thumb_writer_put_str_reg_reg_offset (&fixture->tw, ARM_REG_R0,
      ARM_REG_SP, 0);
  assert_output_n_equals (6, 0x9000);

  gum_thumb_writer_put_str_reg_reg_offset (&fixture->tw, ARM_REG_R3,
      ARM_REG_SP, 0);
  assert_output_n_equals (7, 0x9300);

  gum_thumb_writer_put_str_reg_reg_offset (&fixture->tw, ARM_REG_R0,
      ARM_REG_SP, 24);
  assert_output_n_equals (8, 0x9006);

  gum_thumb_writer_put_str_reg_reg_offset (&fixture->tw, ARM_REG_R12,
      ARM_REG_SP, 24);
  assert_output_n_equals (9, 0xf8cd);
  assert_output_n_equals (10, 0xc018);
}

TESTCASE (str_reg_reg_offset_without_thumb2)
{
  GumAddress start = fixture->tw.pc;

  fixture->tw.cpu_features = 0;

  gum_thumb_writer_put_str_reg_reg_offset (&fixture->tw, ARM_REG_R0,
      ARM_REG_R10, 344);
  gum_thumb_writer_flush (&fixture->tw);

  g_assert_cmpuint (gum_thumb_writer_offset (&fixture->tw), ==, 16);
  assert_output_n_equals (0, 0x4778); /* bx pc */
  assert_output_n_equals (1, 0x46c0); /* mov r8, r8 */
  assert_output_word_n_equals (2, 0xe58a0158); /* str r0, [r10, #344] */
  assert_output_word_n_equals (4, 0xe51ff004); /* ldr pc, [pc, #-4] */
  assert_output_literal_n_equals (6, (start + 16) | 1);
}

TESTCASE (str_reg_reg)
{
  gum_thumb_writer_put_str_reg_reg (&fixture->tw, ARM_REG_R0, ARM_REG_R0);
  assert_output_equals (0x6000);
}

TESTCASE (mov_reg_reg)
{
  gum_thumb_writer_put_mov_reg_reg (&fixture->tw, ARM_REG_R0, ARM_REG_R1);
  /* it al */
  assert_output_n_equals (0, 0xbfe8);
  /* adds r0, r1, #0 */
  assert_output_n_equals (1, 0x1c08);

  gum_thumb_writer_put_mov_reg_reg (&fixture->tw, ARM_REG_R0, ARM_REG_R7);
  assert_output_n_equals (2, 0xbfe8);
  assert_output_n_equals (3, 0x1c38);

  gum_thumb_writer_put_mov_reg_reg (&fixture->tw, ARM_REG_R7, ARM_REG_R0);
  assert_output_n_equals (4, 0xbfe8);
  assert_output_n_equals (5, 0x1c07);

  gum_thumb_writer_put_mov_reg_reg (&fixture->tw, ARM_REG_R0, ARM_REG_SP);
  assert_output_n_equals (6, 0x4668);

  gum_thumb_writer_put_mov_reg_reg (&fixture->tw, ARM_REG_R1, ARM_REG_SP);
  assert_output_n_equals (7, 0x4669);

  gum_thumb_writer_put_mov_reg_reg (&fixture->tw, ARM_REG_R0, ARM_REG_LR);
  assert_output_n_equals (8, 0x4670);

  gum_thumb_writer_put_mov_reg_reg (&fixture->tw, ARM_REG_LR, ARM_REG_R0);
  assert_output_n_equals (9, 0x4686);

  gum_thumb_writer_put_mov_reg_reg (&fixture->tw, ARM_REG_LR, ARM_REG_SP);
  assert_output_n_equals (10, 0x46ee);

  gum_thumb_writer_put_mov_reg_reg (&fixture->tw, ARM_REG_PC, ARM_REG_LR);
  assert_output_n_equals (11, 0x46f7);
}

TESTCASE (mov_reg_reg_without_thumb2)
{
  GumAddress start = fixture->tw.pc;

  fixture->tw.cpu_features = 0;

  gum_thumb_writer_put_mov_reg_reg (&fixture->tw, ARM_REG_R0, ARM_REG_R1);
  gum_thumb_writer_put_mov_reg_reg (&fixture->tw, ARM_REG_R8, ARM_REG_R1);
  gum_thumb_writer_flush (&fixture->tw);

  assert_output_n_equals (0, 0x4778); /* bx pc */
  assert_output_n_equals (1, 0x46c0); /* mov r8, r8 */
  assert_output_word_n_equals (2, 0xe1a00001); /* mov r0, r1 */
  assert_output_word_n_equals (4, 0xe51ff004); /* ldr pc, [pc, #-4] */
  assert_output_literal_n_equals (6, (start + 16) | 1);
  assert_output_n_equals (8, 0x4688); /* mov r8, r1 */
}

TESTCASE (mov_reg_u8)
{
  gum_thumb_writer_put_mov_reg_u8 (&fixture->tw, ARM_REG_R0, 7);
  /* it al */
  assert_output_n_equals (0, 0xbfe8);
  /* movs r0, #7 */
  assert_output_n_equals (1, 0x2007);

  gum_thumb_writer_put_mov_reg_u8 (&fixture->tw, ARM_REG_R0, 255);
  assert_output_n_equals (2, 0xbfe8);
  assert_output_n_equals (3, 0x20ff);

  gum_thumb_writer_put_mov_reg_u8 (&fixture->tw, ARM_REG_R2, 5);
  assert_output_n_equals (4, 0xbfe8);
  assert_output_n_equals (5, 0x2205);
}

TESTCASE (add_reg_imm)
{
  gum_thumb_writer_put_add_reg_imm (&fixture->tw, ARM_REG_R0, 255);
  assert_output_n_equals (0, 0xbfe8);
  assert_output_n_equals (1, 0x30ff);

  gum_thumb_writer_put_add_reg_imm (&fixture->tw, ARM_REG_R3, 255);
  assert_output_n_equals (2, 0xbfe8);
  assert_output_n_equals (3, 0x33ff);

  gum_thumb_writer_put_add_reg_imm (&fixture->tw, ARM_REG_R0, 42);
  assert_output_n_equals (4, 0xbfe8);
  assert_output_n_equals (5, 0x302a);

  gum_thumb_writer_put_add_reg_imm (&fixture->tw, ARM_REG_R0, -42);
  assert_output_n_equals (6, 0xbfe8);
  assert_output_n_equals (7, 0x382a);

  gum_thumb_writer_put_add_reg_imm (&fixture->tw, ARM_REG_SP, 12);
  assert_output_n_equals (8, 0xb003);

  gum_thumb_writer_put_add_reg_imm (&fixture->tw, ARM_REG_SP, -12);
  assert_output_n_equals (9, 0xb083);

  g_assert_false (gum_thumb_writer_put_add_reg_imm (&fixture->tw, ARM_REG_R8,
      4));
}

TESTCASE (add_reg_imm_without_thumb2)
{
  GumAddress start = fixture->tw.pc;

  fixture->tw.cpu_features = 0;

  gum_thumb_writer_put_nop (&fixture->tw);
  gum_thumb_writer_put_sub_reg_imm (&fixture->tw, ARM_REG_R1, 3);
  gum_thumb_writer_put_add_reg_imm (&fixture->tw, ARM_REG_SP, 8);
  gum_thumb_writer_flush (&fixture->tw);

  assert_output_n_equals (0, 0x46c0); /* mov r8, r8 */
  assert_output_n_equals (1, 0x46c0); /* mov r8, r8 */
  assert_output_n_equals (2, 0x4778); /* bx pc */
  assert_output_n_equals (3, 0x46c0); /* mov r8, r8 */
  assert_output_word_n_equals (4, 0xe2411003); /* sub r1, r1, #3 */
  assert_output_word_n_equals (6, 0xe51ff004); /* ldr pc, [pc, #-4] */
  assert_output_literal_n_equals (8, (start + 20) | 1);
  assert_output_n_equals (10, 0xb002); /* add sp, #8 */
}

TESTCASE (add_reg_reg_reg)
{
  gum_thumb_writer_put_add_reg_reg_reg (&fixture->tw, ARM_REG_R0, ARM_REG_R1,
      ARM_REG_R2);
  /* it al */
  assert_output_n_equals (0, 0xbfe8);
  /* adds r0, r1, r2 */
  assert_output_n_equals (1, 0x1888);

  gum_thumb_writer_put_add_reg_reg_reg (&fixture->tw, ARM_REG_R7, ARM_REG_R1,
      ARM_REG_R2);
  assert_output_n_equals (2, 0xbfe8);
  assert_output_n_equals (3, 0x188f);

  gum_thumb_writer_put_add_reg_reg_reg (&fixture->tw, ARM_REG_R0, ARM_REG_R7,
      ARM_REG_R2);
  assert_output_n_equals (4, 0xbfe8);
  assert_output_n_equals (5, 0x18b8);

  gum_thumb_writer_put_add_reg_reg_reg (&fixture->tw, ARM_REG_R0, ARM_REG_R1,
      ARM_REG_R7);
  assert_output_n_equals (6, 0xbfe8);
  assert_output_n_equals (7, 0x19c8);

  gum_thumb_writer_put_add_reg_reg_reg (&fixture->tw, ARM_REG_R9, ARM_REG_R9,
      ARM_REG_R0);
  assert_output_n_equals (8, 0x4481);
}

TESTCASE (add_reg_reg)
{
  gum_thumb_writer_put_add_reg_reg (&fixture->tw, ARM_REG_R0, ARM_REG_R1);
  assert_output_n_equals (0, 0x4408);

  gum_thumb_writer_put_add_reg_reg (&fixture->tw, ARM_REG_R12, ARM_REG_R1);
  assert_output_n_equals (1, 0x448c);

  gum_thumb_writer_put_add_reg_reg (&fixture->tw, ARM_REG_R3, ARM_REG_R12);
  assert_output_n_equals (2, 0x4463);
}

TESTCASE (add_reg_reg_imm)
{
  gum_thumb_writer_put_add_reg_reg_imm (&fixture->tw, ARM_REG_R1, ARM_REG_SP,
      36);
  assert_output_n_equals (0, 0xa909);

  gum_thumb_writer_put_add_reg_reg_imm (&fixture->tw, ARM_REG_R7, ARM_REG_SP,
      36);
  assert_output_n_equals (1, 0xaf09);

  gum_thumb_writer_put_add_reg_reg_imm (&fixture->tw, ARM_REG_R1, ARM_REG_PC,
      36);
  assert_output_n_equals (2, 0xa109);

  gum_thumb_writer_put_add_reg_reg_imm (&fixture->tw, ARM_REG_R1, ARM_REG_SP,
      12);
  assert_output_n_equals (3, 0xa903);

  gum_thumb_writer_put_add_reg_reg_imm (&fixture->tw, ARM_REG_R1, ARM_REG_R7,
      5);
  assert_output_n_equals (4, 0xbfe8);
  assert_output_n_equals (5, 0x1d79);

  gum_thumb_writer_put_add_reg_reg_imm (&fixture->tw, ARM_REG_R5, ARM_REG_R7,
      5);
  assert_output_n_equals (6, 0xbfe8);
  assert_output_n_equals (7, 0x1d7d);

  gum_thumb_writer_put_add_reg_reg_imm (&fixture->tw, ARM_REG_R1, ARM_REG_R3,
      5);
  assert_output_n_equals (8, 0xbfe8);
  assert_output_n_equals (9, 0x1d59);

  gum_thumb_writer_put_add_reg_reg_imm (&fixture->tw, ARM_REG_R1, ARM_REG_R7,
      3);
  assert_output_n_equals (10, 0xbfe8);
  assert_output_n_equals (11, 0x1cf9);

  gum_thumb_writer_put_add_reg_reg_imm (&fixture->tw, ARM_REG_R1, ARM_REG_R7,
      -3);
  assert_output_n_equals (12, 0xbfe8);
  assert_output_n_equals (13, 0x1ef9);

  gum_thumb_writer_put_add_reg_reg_imm (&fixture->tw, ARM_REG_R0, ARM_REG_R0,
      255);
  assert_output_n_equals (14, 0xbfe8);
  assert_output_n_equals (15, 0x30ff);

  gum_thumb_writer_put_add_reg_reg_imm (&fixture->tw, ARM_REG_SP, ARM_REG_SP,
      4);
  assert_output_n_equals (16, 0xb001);

  g_assert_false (gum_thumb_writer_put_add_reg_reg_imm (&fixture->tw,
      ARM_REG_R0, ARM_REG_R8, 4));

  g_assert_false (gum_thumb_writer_put_add_reg_reg_imm (&fixture->tw,
      ARM_REG_R8, ARM_REG_R0, 4));
}

TESTCASE (addw_reg_reg_imm)
{
  g_assert_true (gum_thumb_writer_put_addw_reg_reg_imm (&fixture->tw,
      ARM_REG_R3, ARM_REG_R3, 1100));
  assert_output_n_equals (0, 0xf203);
  assert_output_n_equals (1, 0x434c);

  g_assert_true (gum_thumb_writer_put_addw_reg_reg_imm (&fixture->tw,
      ARM_REG_R0, ARM_REG_R1, 4095));
  assert_output_n_equals (2, 0xf601);
  assert_output_n_equals (3, 0x70ff);

  g_assert_false (gum_thumb_writer_put_addw_reg_reg_imm (&fixture->tw,
      ARM_REG_R0, ARM_REG_R1, 4096));
  g_assert_false (gum_thumb_writer_put_addw_reg_reg_imm (&fixture->tw,
      ARM_REG_R0, ARM_REG_PC, 4092));
  g_assert_false (gum_thumb_writer_put_addw_reg_reg_imm (&fixture->tw,
      ARM_REG_SP, ARM_REG_R1, 4));
}

TESTCASE (sub_reg_imm)
{
  gum_thumb_writer_put_sub_reg_imm (&fixture->tw, ARM_REG_R0, 42);
  assert_output_n_equals (0, 0xbfe8);
  assert_output_n_equals (1, 0x382a);
}

TESTCASE (sub_reg_reg_reg)
{
  gum_thumb_writer_put_sub_reg_reg_reg (&fixture->tw, ARM_REG_R0, ARM_REG_R1,
      ARM_REG_R2);
  /* it al */
  assert_output_n_equals (0, 0xbfe8);
  /* subs r0, r1, r2 */
  assert_output_n_equals (1, 0x1a88);

  gum_thumb_writer_put_sub_reg_reg_reg (&fixture->tw, ARM_REG_R7, ARM_REG_R1,
      ARM_REG_R2);
  assert_output_n_equals (2, 0xbfe8);
  assert_output_n_equals (3, 0x1a8f);

  gum_thumb_writer_put_sub_reg_reg_reg (&fixture->tw, ARM_REG_R0, ARM_REG_R7,
      ARM_REG_R2);
  assert_output_n_equals (4, 0xbfe8);
  assert_output_n_equals (5, 0x1ab8);

  gum_thumb_writer_put_sub_reg_reg_reg (&fixture->tw, ARM_REG_R0, ARM_REG_R1,
      ARM_REG_R7);
  assert_output_n_equals (6, 0xbfe8);
  assert_output_n_equals (7, 0x1bc8);
}

TESTCASE (sub_reg_reg_imm)
{
  gum_thumb_writer_put_sub_reg_reg_imm (&fixture->tw, ARM_REG_R1, ARM_REG_R7,
      5);
  assert_output_n_equals (0, 0xbfe8);
  assert_output_n_equals (1, 0x1f79);
}

TESTCASE (subw_reg_reg_imm)
{
  g_assert_true (gum_thumb_writer_put_subw_reg_reg_imm (&fixture->tw,
      ARM_REG_R3, ARM_REG_R3, 1108));
  assert_output_n_equals (0, 0xf2a3);
  assert_output_n_equals (1, 0x4354);

  g_assert_true (gum_thumb_writer_put_subw_reg_reg_imm (&fixture->tw,
      ARM_REG_R9, ARM_REG_R9, 4));
  assert_output_n_equals (2, 0xf2a9);
  assert_output_n_equals (3, 0x0904);

  g_assert_true (gum_thumb_writer_put_subw_reg_reg_imm (&fixture->tw,
      ARM_REG_SP, ARM_REG_SP, 1000));
  assert_output_n_equals (4, 0xf2ad);
  assert_output_n_equals (5, 0x3de8);
}

TESTCASE (and_reg_reg_imm)
{
  g_assert_false (gum_thumb_writer_put_and_reg_reg_imm (&fixture->tw,
      ARM_REG_R0, ARM_REG_R0, -1));

  g_assert_false (gum_thumb_writer_put_and_reg_reg_imm (&fixture->tw,
      ARM_REG_R0, ARM_REG_R0, 256));

  gum_thumb_writer_put_and_reg_reg_imm (&fixture->tw, ARM_REG_R0, ARM_REG_R0,
      0);
  assert_output_n_equals (0, 0xf000);
  assert_output_n_equals (1, 0x0000);

  gum_thumb_writer_put_and_reg_reg_imm (&fixture->tw, ARM_REG_R0, ARM_REG_R0,
      255);
  assert_output_n_equals (2, 0xf000);
  assert_output_n_equals (3, 0x00ff);

  gum_thumb_writer_put_and_reg_reg_imm (&fixture->tw, ARM_REG_R0, ARM_REG_R7,
      0);
  assert_output_n_equals (4, 0xf007);
  assert_output_n_equals (5, 0x0000);

  gum_thumb_writer_put_and_reg_reg_imm (&fixture->tw, ARM_REG_R7, ARM_REG_R0,
      0);
  assert_output_n_equals (6, 0xf000);
  assert_output_n_equals (7, 0x0700);

  gum_thumb_writer_put_and_reg_reg_imm (&fixture->tw, ARM_REG_R5, ARM_REG_R3,
      53);
  assert_output_n_equals (8, 0xf003);
  assert_output_n_equals (9, 0x0535);
}

TESTCASE (or_reg_reg_imm)
{
  gum_thumb_writer_put_or_reg_reg_imm (&fixture->tw, ARM_REG_R0, ARM_REG_R1,
      1);
  assert_output_n_equals (0, 0xf041); /* orr r0, r1, #1 */
  assert_output_n_equals (1, 0x0001);
}

TESTCASE (or_reg_reg_imm_without_thumb2)
{
  GumAddress start = fixture->tw.pc;

  fixture->tw.cpu_features = 0;

  gum_thumb_writer_put_or_reg_reg_imm (&fixture->tw, ARM_REG_R0, ARM_REG_R1,
      1);
  gum_thumb_writer_flush (&fixture->tw);

  assert_output_n_equals (0, 0x4778); /* bx pc */
  assert_output_n_equals (1, 0x46c0); /* mov r8, r8 */
  assert_output_word_n_equals (2, 0xe3810001); /* orr r0, r1, #1 */
  assert_output_word_n_equals (4, 0xe51ff004); /* ldr pc, [pc, #-4] */
  assert_output_literal_n_equals (6, (start + 16) | 1);
}

TESTCASE (lsls_reg_reg_imm)
{
  gum_thumb_writer_put_lsls_reg_reg_imm (&fixture->tw, ARM_REG_R1, ARM_REG_R3,
      7);
  assert_output_n_equals (0, 0x01d9);
}

TESTCASE (lsrs_reg_reg_imm)
{
  gum_thumb_writer_put_lsrs_reg_reg_imm (&fixture->tw, ARM_REG_R3, ARM_REG_R7,
      9);
  assert_output_n_equals (0, 0x0a7b);
}

TESTCASE (mrs_reg_reg)
{
  gum_thumb_writer_put_mrs_reg_reg (&fixture->tw, ARM_REG_R1,
      ARM_SYSREG_APSR_NZCVQ);
  assert_output_n_equals (0, 0xf3ef);
  assert_output_n_equals (1, 0x8100);

  gum_thumb_writer_put_mrs_reg_reg (&fixture->tw, ARM_REG_R7,
      ARM_SYSREG_APSR_NZCVQ);
  assert_output_n_equals (2, 0xf3ef);
  assert_output_n_equals (3, 0x8700);
}

TESTCASE (msr_reg_reg)
{
  gum_thumb_writer_put_msr_reg_reg (&fixture->tw, ARM_SYSREG_APSR_NZCVQ,
      ARM_REG_R1);
  assert_output_n_equals (0, 0xf381);
  assert_output_n_equals (1, 0x8800);

  gum_thumb_writer_put_msr_reg_reg (&fixture->tw, ARM_SYSREG_APSR_NZCVQ,
      ARM_REG_R7);
  assert_output_n_equals (2, 0xf387);
  assert_output_n_equals (3, 0x8800);
}

TESTCASE (mrc)
{
  g_assert_true (gum_thumb_writer_put_mrc (&fixture->tw, 15, 0, ARM_REG_R3,
      13, 0, 3));
  assert_output_n_equals (0, 0xee1d);
  assert_output_n_equals (1, 0x3f70);

  g_assert_true (gum_thumb_writer_put_mrc (&fixture->tw, 15, 0, ARM_REG_R9,
      13, 0, 3));
  assert_output_n_equals (2, 0xee1d);
  assert_output_n_equals (3, 0x9f70);

  g_assert_true (gum_thumb_writer_put_mrc (&fixture->tw, 15, 0, ARM_REG_R3,
      13, 0, 4));
  assert_output_n_equals (4, 0xee1d);
  assert_output_n_equals (5, 0x3f90);

  g_assert_false (gum_thumb_writer_put_mrc (&fixture->tw, 15, 0, ARM_REG_SP,
      13, 0, 3));
}

TESTCASE (rev_reg_reg)
{
  gum_thumb_writer_put_rev_reg_reg (&fixture->tw, ARM_REG_R3, ARM_REG_R3);
  assert_output_n_equals (0, 0xba1b);

  gum_thumb_writer_put_rev_reg_reg (&fixture->tw, ARM_REG_R0, ARM_REG_R7);
  assert_output_n_equals (1, 0xba38);

  gum_thumb_writer_put_rev_reg_reg (&fixture->tw, ARM_REG_R9, ARM_REG_R9);
  assert_output_n_equals (2, 0xfa99);
  assert_output_n_equals (3, 0xf989);

  gum_thumb_writer_put_rev_reg_reg (&fixture->tw, ARM_REG_R11, ARM_REG_R3);
  assert_output_n_equals (4, 0xfa93);
  assert_output_n_equals (5, 0xfb83);
}

TESTCASE (nop)
{
  gum_thumb_writer_put_nop (&fixture->tw);
  assert_output_equals (0xbf00);
}

TESTCASE (nop_without_thumb2)
{
  fixture->tw.cpu_features = 0;
  gum_thumb_writer_put_nop (&fixture->tw);
  assert_output_equals (0x46c0);
}

TESTCASE (arm_instruction)
{
  gum_thumb_writer_put_arm_instruction (&fixture->tw, 0xe59ff004);
  assert_output_word_n_equals (0, 0xe59ff004);
  g_assert_cmpuint (gum_thumb_writer_offset (&fixture->tw), ==, 4);
}

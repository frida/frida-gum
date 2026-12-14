/*
 * Copyright (C) 2010-2020 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "thumbrelocator-fixture.c"

TESTLIST_BEGIN (thumbrelocator)
  TESTENTRY (one_to_one)
  TESTENTRY (copied_instruction_should_clobber_no_lent_regs)
  TESTENTRY (add_pc_should_use_lent_scratch_reg)
  TESTENTRY (ldc_literal_should_use_lent_scratch_reg)
  TESTENTRY (pld_literal_should_be_dropped)
  TESTENTRY (add_pc_should_use_lent_low_reg_without_thumb2)
  TESTENTRY (add_into_pc_should_use_lent_scratch_reg)
  TESTENTRY (add_into_pc_should_use_lent_low_reg_without_thumb2)
  TESTENTRY (tbb_should_use_lent_scratch_regs)
  TESTENTRY (handle_extended_instructions)

  TESTENTRY (ldrpc_t1_should_be_rewritten)
  TESTENTRY (ldrpc_t2_should_be_rewritten)
  TESTENTRY (ldrpc_t2_into_pc_should_not_push_pc)
  TESTENTRY (ldrpc_t2_into_sp_should_not_load_address_into_sp)
  TESTENTRY (vldrpc_t1_should_be_rewritten)
  TESTENTRY (vldrpc_t2_should_be_rewritten)
  TESTENTRY (ldrbpc_should_be_rewritten)
  TESTENTRY (ldrsbpc_should_be_rewritten)
  TESTENTRY (ldrshpc_should_be_rewritten)
  TESTENTRY (ldrdpc_should_be_rewritten)
  TESTENTRY (adr_should_be_rewritten)
  TESTENTRY (adr_unaligned_should_be_rewritten)
  TESTENTRY (addh_should_be_rewritten_if_pc_relative)
  TESTENTRY (addh_into_sp_should_see_original_sp)
  TESTENTRY (mov_pc_should_be_rewritten)
  TESTENTRY (mov_pc_into_sp_should_be_rewritten)
  TESTENTRY (addh_into_pc_should_be_rewritten)
  TESTENTRY (addh_r0_into_pc_should_avoid_r0_for_scratch)
  TESTENTRY (addh_sp_into_pc_should_see_original_sp)
  TESTENTRY (addw_pc_should_be_rewritten)
  TESTENTRY (subw_pc_should_be_rewritten)
  TESTENTRY (bl_sequence_should_be_rewritten)
  TESTENTRY (b_imm_t2_positive_should_be_rewritten)
  TESTENTRY (b_imm_t2_negative_should_be_rewritten)
  TESTENTRY (mov_pc_into_pc_should_be_rewritten)
  TESTENTRY (mov_pc_into_pc_should_be_rewritten_without_thumb2)
  TESTENTRY (bx_pc_should_be_rewritten)
  TESTENTRY (bx_pc_should_be_rewritten_without_thumb2)
  TESTENTRY (b_imm_t4_positive_should_be_rewritten)
  TESTENTRY (b_imm_t4_negative_should_be_rewritten)
  TESTENTRY (b_imm_near_should_be_rewritten)
  TESTENTRY (b_imm_should_be_rewritten_without_thumb2)
  TESTENTRY (b_imm_unaligned_should_be_rewritten_without_thumb2)
  TESTENTRY (b_imm_near_should_be_rewritten_without_thumb2)
  TESTENTRY (bl_imm_t1_positive_should_be_rewritten)
  TESTENTRY (bl_imm_t1_negative_should_be_rewritten)
  TESTENTRY (bl_imm_near_should_be_rewritten)
  TESTENTRY (bl_imm_should_be_rewritten_without_thumb2)
  TESTENTRY (bl_imm_unaligned_should_be_rewritten_without_thumb2)
  TESTENTRY (bl_imm_near_should_be_rewritten_without_thumb2)
  TESTENTRY (blx_imm_t2_positive_should_be_rewritten)
  TESTENTRY (blx_imm_t2_negative_should_be_rewritten)
  TESTENTRY (blx_imm_near_should_be_rewritten)
  TESTENTRY (blx_imm_near_unaligned_should_be_rewritten)
  TESTENTRY (blx_imm_should_be_rewritten_without_thumb2)
  TESTENTRY (blx_imm_near_unaligned_should_be_rewritten_without_thumb2)
  TESTENTRY (cbz_should_be_rewritten)
  TESTENTRY (cbnz_should_be_rewritten)
  TESTENTRY (tbb_should_be_rewritten)
  TESTENTRY (b_cond_should_be_rewritten)
  TESTENTRY (b_cond_should_be_rewritten_without_thumb2)
  TESTENTRY (it_block_with_pc_relative_load_should_be_rewritten)
  TESTENTRY (it_block_with_addw_pc_should_be_rewritten)
  TESTENTRY (it_block_with_b_should_be_rewritten)
  TESTENTRY (it_block_should_be_rewritten_as_a_whole)
  TESTENTRY (it_block_with_eoi_insn_should_be_rewritten)
  TESTENTRY (it_block_shift_imm_child_should_not_set_flags)
  TESTENTRY (it_block_add_sub_reg_child_should_not_set_flags)
  TESTENTRY (it_block_add_sub_imm3_child_should_not_set_flags)
  TESTENTRY (it_block_mov_imm_child_should_not_set_flags)
  TESTENTRY (it_block_add_sub_imm8_child_should_not_set_flags)
  TESTENTRY (it_block_data_processing_child_should_not_set_flags)
  TESTENTRY (it_block_compare_child_should_be_kept)
  TESTENTRY (it_block_child_after_compare_should_be_retested)
  TESTENTRY (it_block_child_after_flag_setting_sibling_should_be_retested)
  TESTENTRY (eob_and_eoi_on_ret)
  TESTENTRY (eob_and_eoi_on_mov_into_pc)
  TESTENTRY (eob_and_eoi_on_add_into_pc)
#ifdef HAVE_ARM
  TESTENTRY (relocated_ldr_into_pc_should_match_native)
  TESTENTRY (relocated_ldr_into_sp_should_match_native)
  TESTENTRY (relocated_add_pc_into_sp_should_match_native)
  TESTENTRY (relocated_ldrb_literal_should_match_native)
  TESTENTRY (relocated_ldrh_literal_should_match_native)
  TESTENTRY (relocated_ldrsb_literal_should_match_native)
  TESTENTRY (relocated_ldrsh_literal_should_match_native)
  TESTENTRY (relocated_ldrd_literal_should_match_native)
  TESTENTRY (relocated_ldrd_negative_literal_should_match_native)
  TESTENTRY (relocated_mov_pc_should_match_native)
  TESTENTRY (relocated_mov_pc_into_sp_should_match_native)
  TESTENTRY (relocated_add_into_pc_should_match_native)
  TESTENTRY (relocated_bx_pc_should_match_native)
  TESTENTRY (relocated_tbb_should_match_native)
  TESTENTRY (relocated_tbh_should_match_native)
  TESTENTRY (relocated_tbb_with_table_elsewhere_should_match_native)
#endif
TESTLIST_END ()

TESTCASE (one_to_one)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0xb580), /* push {r7, lr}  */
    GUINT16_TO_LE (0xaf00), /* add r7, sp, #0 */
  };
  const cs_insn * insn;

  SETUP_RELOCATOR_WITH (input);

  insn = NULL;
  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 2);
  g_assert_cmpint (insn->id, ==, ARM_INS_PUSH);
  assert_outbuf_still_zeroed_from_offset (0);

  insn = NULL;
  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 4);
  g_assert_cmpint (insn->id, ==, ARM_INS_ADD);
  assert_outbuf_still_zeroed_from_offset (0);

  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  g_assert_cmpint (memcmp (fixture->output, input, 2), ==, 0);
  assert_outbuf_still_zeroed_from_offset (2);

  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  g_assert_cmpint (memcmp (((guint8 *) fixture->output) + 2, input + 1, 2),
      ==, 0);
  assert_outbuf_still_zeroed_from_offset (4);

  g_assert_false (gum_thumb_relocator_write_one (&fixture->rl));
}

TESTCASE (copied_instruction_should_clobber_no_lent_regs)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0xaf00), /* add r7, sp, #0 */
  };
  const arm_reg lent[] = { ARM_REG_R3, ARM_REG_R6 };

  SETUP_RELOCATOR_WITH (input);

  gum_thumb_relocator_set_scratch_regs (&fixture->rl, lent,
      G_N_ELEMENTS (lent));

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, NULL), ==,
      2);
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  g_assert_cmpint (memcmp (fixture->output, input, 2), ==, 0);
  g_assert_cmphex (gum_thumb_relocator_get_clobbered_regs (&fixture->rl), ==,
      0);
}

TESTCASE (ldc_literal_should_use_lent_scratch_reg)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0xed9f), GUINT16_TO_LE (0x5e08), /* ldc p14, c5, [pc, #32] */
  };
  const arm_reg lent[] = { ARM_REG_R3 };
  const guint16 * output = (const guint16 *) fixture->output;
  const cs_insn * insn = NULL;
  guint32 literal;

  SETUP_RELOCATOR_WITH (input);

  gum_thumb_relocator_set_scratch_regs (&fixture->rl, lent,
      G_N_ELEMENTS (lent));

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==,
      4);
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  gum_thumb_writer_flush (&fixture->tw);

  g_assert_cmphex (GUINT16_FROM_LE (output[0]), ==, 0x4b01);
  g_assert_cmphex (GUINT16_FROM_LE (output[1]), ==, 0xed93);
  g_assert_cmphex (GUINT16_FROM_LE (output[2]), ==, 0x5e08);
  memcpy (&literal, output + 4, sizeof (literal));
  g_assert_cmphex (literal, ==, (insn->address + 4) & ~(4 - 1));
  g_assert_cmphex (gum_thumb_relocator_get_clobbered_regs (&fixture->rl), ==,
      1 << 3);
}

TESTCASE (pld_literal_should_be_dropped)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0xf89f), GUINT16_TO_LE (0xf278), /* pld [pc, #0x278] */
  };

  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, NULL), ==,
      4);
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  gum_thumb_writer_flush (&fixture->tw);
  g_assert_cmpuint (gum_thumb_writer_offset (&fixture->tw), ==, 0);
}

TESTCASE (add_pc_should_use_lent_scratch_reg)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0x447a), /* add r2, pc */
  };
  const arm_reg lent[] = { ARM_REG_R9, ARM_REG_R3 };
  const guint16 * output = (const guint16 *) fixture->output;

  SETUP_RELOCATOR_WITH (input);

  gum_thumb_relocator_set_scratch_regs (&fixture->rl, lent,
      G_N_ELEMENTS (lent));

  gum_thumb_relocator_read_one (&fixture->rl, NULL);
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));

  g_assert_cmphex (GUINT16_FROM_LE (output[0]), ==, 0xf8df);
  g_assert_cmphex (GUINT16_FROM_LE (output[1]) & 0xf000, ==, 0x9000);
  g_assert_cmphex (GUINT16_FROM_LE (output[2]), ==, 0x444a);
  g_assert_cmphex (gum_thumb_relocator_get_clobbered_regs (&fixture->rl), ==,
      1 << 9);
}

TESTCASE (add_pc_should_use_lent_low_reg_without_thumb2)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0x447a), /* add r2, pc */
  };
  const arm_reg lent[] = { ARM_REG_R9, ARM_REG_R3 };
  const guint16 * output = (const guint16 *) fixture->output;

  SETUP_RELOCATOR_WITH (input);
  fixture->tw.cpu_features = 0;

  gum_thumb_relocator_set_scratch_regs (&fixture->rl, lent,
      G_N_ELEMENTS (lent));

  gum_thumb_relocator_read_one (&fixture->rl, NULL);
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));

  g_assert_cmphex (GUINT16_FROM_LE (output[0]) & 0xff00, ==, 0x4b00);
  g_assert_cmphex (GUINT16_FROM_LE (output[1]), ==, 0x441a);
  g_assert_cmphex (gum_thumb_relocator_get_clobbered_regs (&fixture->rl), ==,
      1 << 3);
}

TESTCASE (add_into_pc_should_use_lent_scratch_reg)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0x448f), /* add pc, r1 */
  };
  const arm_reg lent[] = { ARM_REG_R9, ARM_REG_R3 };
  const guint16 * output = (const guint16 *) fixture->output;

  SETUP_RELOCATOR_WITH (input);

  gum_thumb_relocator_set_scratch_regs (&fixture->rl, lent,
      G_N_ELEMENTS (lent));

  gum_thumb_relocator_read_one (&fixture->rl, NULL);
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));

  g_assert_cmphex (GUINT16_FROM_LE (output[0]), ==, 0xf8df);
  g_assert_cmphex (GUINT16_FROM_LE (output[1]) & 0xf000, ==, 0x9000);
  g_assert_cmphex (GUINT16_FROM_LE (output[2]), ==, 0x4489);
  g_assert_cmphex (GUINT16_FROM_LE (output[3]), ==, 0x46cf);
  g_assert_cmphex (gum_thumb_relocator_get_clobbered_regs (&fixture->rl), ==,
      1 << 9);
}

TESTCASE (add_into_pc_should_use_lent_low_reg_without_thumb2)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0x448f), /* add pc, r1 */
  };
  const arm_reg lent[] = { ARM_REG_R9, ARM_REG_R3 };
  const guint16 * output = (const guint16 *) fixture->output;

  SETUP_RELOCATOR_WITH (input);
  fixture->tw.cpu_features = 0;

  gum_thumb_relocator_set_scratch_regs (&fixture->rl, lent,
      G_N_ELEMENTS (lent));

  gum_thumb_relocator_read_one (&fixture->rl, NULL);
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));

  g_assert_cmphex (GUINT16_FROM_LE (output[0]) & 0xff00, ==, 0x4b00);
  g_assert_cmphex (GUINT16_FROM_LE (output[1]), ==, 0x440b);
  g_assert_cmphex (GUINT16_FROM_LE (output[2]), ==, 0x469f);
  g_assert_cmphex (gum_thumb_relocator_get_clobbered_regs (&fixture->rl), ==,
      1 << 3);
}

TESTCASE (tbb_should_use_lent_scratch_regs)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0xe8df), GUINT16_TO_LE (0xf001), /* tbb [pc, r1] */
  };
  const arm_reg lent[] = { ARM_REG_R9, ARM_REG_R3 };
  const guint16 * output = (const guint16 *) fixture->output;
  guint i;
  gboolean found_mov_pc = FALSE;

  SETUP_RELOCATOR_WITH (input);

  gum_thumb_relocator_set_scratch_regs (&fixture->rl, lent,
      G_N_ELEMENTS (lent));

  gum_thumb_relocator_read_one (&fixture->rl, NULL);
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));

  for (i = 0; i != gum_thumb_writer_offset (&fixture->tw) / 2; i++)
  {
    guint16 insn = GUINT16_FROM_LE (output[i]);

    g_assert_cmphex (insn & 0xfe00, !=, 0xb400);
    if (insn == 0x46cf)
    {
      found_mov_pc = TRUE;
      break;
    }
  }
  g_assert_true (found_mov_pc);
  g_assert_cmphex (gum_thumb_relocator_get_clobbered_regs (&fixture->rl), ==,
      (1 << 9) | (1 << 3));
}

TESTCASE (handle_extended_instructions)
{
  const guint16 input[] = {
    /* stmdb sp!, {r4, r5, r6, r7, r8, r9, sl, fp, lr} */
    GUINT16_TO_LE (0xe92d), GUINT16_TO_LE (0x4ff0),
    GUINT16_TO_LE (0xb580), /* push {r7, lr}  */
    GUINT16_TO_LE (0xf241), GUINT16_TO_LE (0x3037), /* movw r0, #4919 */
  };

  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, NULL), ==, 4);
  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, NULL), ==, 6);
  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, NULL), ==, 10);
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  g_assert_false (gum_thumb_relocator_write_one (&fixture->rl));
  g_assert_cmpint (memcmp (fixture->output, input, sizeof (input)), ==, 0);
}

TESTCASE (ldrpc_t1_should_be_rewritten)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0x4a03), /* ldr r2, [pc, #12] */
  };
  const guint16 expected_output_instructions[] = {
    GUINT16_TO_LE (0x4a00), /* ldr r2, [pc, #0] */
    GUINT16_TO_LE (0x6812), /* ldr r2, r2       */
    GUINT16_TO_LE (0xffff), /* <calculated PC   */
    GUINT16_TO_LE (0xffff), /*  goes here>      */
  };
  gchar expected_output[4 * sizeof (guint16)];

  guint32 calculated_pc;
  const cs_insn * insn = NULL;

  SETUP_RELOCATOR_WITH (input);

  memcpy (expected_output, expected_output_instructions,
      sizeof (expected_output_instructions));
  calculated_pc = (fixture->rl.input_pc + 4 + 12) & ~(4 - 1);
  *((guint32 *) (expected_output + 4)) = calculated_pc;

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 2);
  g_assert_cmpint (insn->id, ==, ARM_INS_LDR);
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  gum_thumb_writer_flush (&fixture->tw);
  check_output (input, sizeof (input), fixture->output,
      (guint16 *) expected_output, sizeof (expected_output));
}

TESTCASE (ldrpc_t2_should_be_rewritten)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0xf8df), GUINT16_TO_LE (0x2768) /* ldr.w r2, [pc, #1896] */
  };
  const guint16 expected_output_instructions[] = {
    GUINT16_TO_LE (0x4a00), /* ldr r2, [pc, #0] */
    GUINT16_TO_LE (0x6812), /* ldr r2, r2       */
    GUINT16_TO_LE (0xffff), /* <calculated PC   */
    GUINT16_TO_LE (0xffff), /*  goes here>      */
  };
  gchar expected_output[4 * sizeof (guint16)];

  guint32 calculated_pc;
  const cs_insn * insn = NULL;

  SETUP_RELOCATOR_WITH (input);

  memcpy (expected_output, expected_output_instructions,
      sizeof (expected_output_instructions));
  calculated_pc = (fixture->rl.input_pc + 4 + 1896) & ~(4 - 1);
  *((guint32 *) (expected_output + 4)) = calculated_pc;

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 4);
  g_assert_cmpint (insn->id, ==, ARM_INS_LDR);
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  gum_thumb_writer_flush (&fixture->tw);
  check_output (input, sizeof (input), fixture->output,
      (guint16 *) expected_output, sizeof (expected_output));
}

TESTCASE (ldrpc_t2_into_pc_should_not_push_pc)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0xf8df), GUINT16_TO_LE (0xf008) /* ldr.w pc, [pc, #8] */
  };
  const guint16 expected_output_instructions[] = {
    GUINT16_TO_LE (0xb403), /* push {r0, r1}      */
    GUINT16_TO_LE (0x4802), /* ldr r0, [pc, #8]   */
    GUINT16_TO_LE (0x6800), /* ldr r0, [r0]       */
    GUINT16_TO_LE (0x9001), /* str r0, [sp, #4]   */
    GUINT16_TO_LE (0xbd01), /* pop {r0, pc}       */
    GUINT16_TO_LE (0xbf00), /* nop                */
    GUINT16_TO_LE (0xffff), /* <calculated PC     */
    GUINT16_TO_LE (0xffff), /*  goes here>        */
  };
  gchar expected_output[8 * sizeof (guint16)];

  guint32 calculated_pc;
  const cs_insn * insn = NULL;

  SETUP_RELOCATOR_WITH (input);

  memcpy (expected_output, expected_output_instructions,
      sizeof (expected_output_instructions));
  calculated_pc = (fixture->rl.input_pc + 4 + 8) & ~(4 - 1);
  *((guint32 *) (expected_output + 12)) = calculated_pc;

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 4);
  g_assert_cmpint (insn->id, ==, ARM_INS_LDR);
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  gum_thumb_writer_flush (&fixture->tw);
  check_output (input, sizeof (input), fixture->output,
      (guint16 *) expected_output, sizeof (expected_output));
}

TESTCASE (ldrpc_t2_into_sp_should_not_load_address_into_sp)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0xf8df), GUINT16_TO_LE (0xd008) /* ldr.w sp, [pc, #8] */
  };
  const guint16 expected_output_instructions[] = {
    GUINT16_TO_LE (0xb403),                         /* push {r0, r1}      */
    GUINT16_TO_LE (0x4803),                         /* ldr r0, [pc, #12]  */
    GUINT16_TO_LE (0x6800),                         /* ldr r0, [r0]       */
    GUINT16_TO_LE (0x9001),                         /* str r0, [sp, #4]   */
    GUINT16_TO_LE (0xbc01),                         /* pop {r0}           */
    GUINT16_TO_LE (0xf8dd), GUINT16_TO_LE (0xd000), /* ldr.w sp, [sp]     */
    GUINT16_TO_LE (0xbf00),                         /* nop                */
    GUINT16_TO_LE (0xffff),                         /* <calculated PC     */
    GUINT16_TO_LE (0xffff),                         /*  goes here>        */
  };
  gchar expected_output[10 * sizeof (guint16)];

  guint32 calculated_pc;
  const cs_insn * insn = NULL;

  SETUP_RELOCATOR_WITH (input);

  memcpy (expected_output, expected_output_instructions,
      sizeof (expected_output_instructions));
  calculated_pc = (fixture->rl.input_pc + 4 + 8) & ~(4 - 1);
  *((guint32 *) (expected_output + 16)) = calculated_pc;

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 4);
  g_assert_cmpint (insn->id, ==, ARM_INS_LDR);
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  gum_thumb_writer_flush (&fixture->tw);
  check_output (input, sizeof (input), fixture->output,
      (guint16 *) expected_output, sizeof (expected_output));
}

TESTCASE (vldrpc_t1_should_be_rewritten)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0xeddf),
    GUINT16_TO_LE (0x0a00), /* vldr  s1, [pc, #0] */
  };
  const guint16 expected_output_instructions[] = {
    GUINT16_TO_LE (0xb401), /* push {r0}          */
    GUINT16_TO_LE (0x4802), /* ldr  r0, [pc, #8]  */
    GUINT16_TO_LE (0xedd0), /* ...                */
    GUINT16_TO_LE (0x0a00), /* vldr s1, [r0]      */
    GUINT16_TO_LE (0xbc01), /* pop  {r0}          */
    GUINT16_TO_LE (0xbf00), /* nop                */
    GUINT16_TO_LE (0xffff), /* <calculated PC     */
    GUINT16_TO_LE (0xffff), /*  goes here>        */
  };
  gchar expected_output[8 * sizeof (guint16)];

  guint32 calculated_pc;
  const cs_insn * insn = NULL;

  SETUP_RELOCATOR_WITH (input);

  memcpy (expected_output, expected_output_instructions,
      sizeof (expected_output_instructions));

  calculated_pc = (fixture->rl.input_pc + 4) & ~(4 - 1);
  *((guint32 *) (expected_output + 12)) = calculated_pc;

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 4);
  g_assert_cmpint (insn->id, ==, ARM_INS_VLDR);
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  gum_thumb_writer_flush (&fixture->tw);

  check_output (input, sizeof (input), fixture->output,
      (guint16 *) expected_output, sizeof (expected_output));
}

TESTCASE (vldrpc_t2_should_be_rewritten)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0xed9f),
    GUINT16_TO_LE (0x1b00), /* vldr  d1, [pc, #0] */
  };
  const guint16 expected_output_instructions[] = {
    GUINT16_TO_LE (0xb401), /* push {r0}          */
    GUINT16_TO_LE (0x4802), /* ldr  r0, [pc, #8]  */
    GUINT16_TO_LE (0xed90), /* ...                */
    GUINT16_TO_LE (0x1b00), /* vldr d1, [r0]      */
    GUINT16_TO_LE (0xbc01), /* pop  {r0}          */
    GUINT16_TO_LE (0xbf00), /* nop                */
    GUINT16_TO_LE (0xffff), /* <calculated PC     */
    GUINT16_TO_LE (0xffff), /*  goes here>        */
  };
  gchar expected_output[8 * sizeof (guint16)];

  guint32 calculated_pc;
  const cs_insn * insn = NULL;

  SETUP_RELOCATOR_WITH (input);

  memcpy (expected_output, expected_output_instructions,
      sizeof (expected_output_instructions));

  calculated_pc = (fixture->rl.input_pc + 4) & ~(4 - 1);
  *((guint32 *) (expected_output + 12)) = calculated_pc;

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 4);
  g_assert_cmpint (insn->id, ==, ARM_INS_VLDR);
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  gum_thumb_writer_flush (&fixture->tw);

  check_output (input, sizeof (input), fixture->output,
      (guint16 *) expected_output, sizeof (expected_output));
}

TESTCASE (ldrbpc_should_be_rewritten)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0xf89f), GUINT16_TO_LE (0x1008) /* ldrb.w r1, [pc, #8] */
  };
  const guint16 expected_output_instructions[] = {
    GUINT16_TO_LE (0x4900), /* ldr r1, [pc, #0]    */
    GUINT16_TO_LE (0x7809), /* ldrb r1, [r1]       */
    GUINT16_TO_LE (0xffff), /* <calculated PC      */
    GUINT16_TO_LE (0xffff), /*  goes here>         */
  };
  gchar expected_output[4 * sizeof (guint16)];

  guint32 calculated_pc;
  const cs_insn * insn = NULL;

  SETUP_RELOCATOR_WITH (input);

  memcpy (expected_output, expected_output_instructions,
      sizeof (expected_output_instructions));
  calculated_pc = ((fixture->rl.input_pc + 4) & ~(4 - 1)) + 8;
  *((guint32 *) (expected_output + 4)) = calculated_pc;

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 4);
  g_assert_cmpint (insn->id, ==, ARM_INS_LDRB);
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  gum_thumb_writer_flush (&fixture->tw);
  check_output (input, sizeof (input), fixture->output,
      (guint16 *) expected_output, sizeof (expected_output));
}

TESTCASE (ldrsbpc_should_be_rewritten)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0xf91f), GUINT16_TO_LE (0x3001) /* ldrsb.w r3, [pc, #-1] */
  };
  const guint16 expected_output_instructions[] = {
    GUINT16_TO_LE (0x4b01),                         /* ldr r3, [pc, #4]      */
    GUINT16_TO_LE (0xf993), GUINT16_TO_LE (0x3000), /* ldrsb.w r3, [r3]      */
    GUINT16_TO_LE (0xbf00),                         /* nop                   */
    GUINT16_TO_LE (0xffff),                         /* <calculated PC        */
    GUINT16_TO_LE (0xffff),                         /*  goes here>           */
  };
  gchar expected_output[6 * sizeof (guint16)];

  guint32 calculated_pc;
  const cs_insn * insn = NULL;

  SETUP_RELOCATOR_WITH (input);

  memcpy (expected_output, expected_output_instructions,
      sizeof (expected_output_instructions));
  calculated_pc = ((fixture->rl.input_pc + 4) & ~(4 - 1)) - 1;
  *((guint32 *) (expected_output + 8)) = calculated_pc;

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 4);
  g_assert_cmpint (insn->id, ==, ARM_INS_LDRSB);
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  gum_thumb_writer_flush (&fixture->tw);
  check_output (input, sizeof (input), fixture->output,
      (guint16 *) expected_output, sizeof (expected_output));
}

TESTCASE (ldrshpc_should_be_rewritten)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0xf93f), GUINT16_TO_LE (0x9004) /* ldrsh.w r9, [pc, #-4] */
  };
  const guint16 expected_output_instructions[] = {
    GUINT16_TO_LE (0xf8df), GUINT16_TO_LE (0x9004), /* ldr.w r9, [pc, #4]    */
    GUINT16_TO_LE (0xf9b9), GUINT16_TO_LE (0x9000), /* ldrsh.w r9, [r9]      */
    GUINT16_TO_LE (0xffff),                         /* <calculated PC        */
    GUINT16_TO_LE (0xffff),                         /*  goes here>           */
  };
  gchar expected_output[6 * sizeof (guint16)];

  guint32 calculated_pc;
  const cs_insn * insn = NULL;

  SETUP_RELOCATOR_WITH (input);

  memcpy (expected_output, expected_output_instructions,
      sizeof (expected_output_instructions));
  calculated_pc = ((fixture->rl.input_pc + 4) & ~(4 - 1)) - 4;
  *((guint32 *) (expected_output + 8)) = calculated_pc;

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 4);
  g_assert_cmpint (insn->id, ==, ARM_INS_LDRSH);
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  gum_thumb_writer_flush (&fixture->tw);
  check_output (input, sizeof (input), fixture->output,
      (guint16 *) expected_output, sizeof (expected_output));
}

TESTCASE (ldrdpc_should_be_rewritten)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0xe9df), GUINT16_TO_LE (0x2302) /* ldrd r2, r3, [pc, #8] */
  };
  const guint16 expected_output_instructions[] = {
    GUINT16_TO_LE (0x4a01),                         /* ldr r2, [pc, #4]      */
    GUINT16_TO_LE (0xe9d2), GUINT16_TO_LE (0x2300), /* ldrd r2, r3, [r2]     */
    GUINT16_TO_LE (0xbf00),                         /* nop                   */
    GUINT16_TO_LE (0xffff),                         /* <calculated PC        */
    GUINT16_TO_LE (0xffff),                         /*  goes here>           */
  };
  gchar expected_output[6 * sizeof (guint16)];

  guint32 calculated_pc;
  const cs_insn * insn = NULL;

  SETUP_RELOCATOR_WITH (input);

  memcpy (expected_output, expected_output_instructions,
      sizeof (expected_output_instructions));
  calculated_pc = ((fixture->rl.input_pc + 4) & ~(4 - 1)) + 8;
  *((guint32 *) (expected_output + 8)) = calculated_pc;

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 4);
  g_assert_cmpint (insn->id, ==, ARM_INS_LDRD);
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  gum_thumb_writer_flush (&fixture->tw);
  check_output (input, sizeof (input), fixture->output,
      (guint16 *) expected_output, sizeof (expected_output));
}

TESTCASE (adr_should_be_rewritten)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0xa107),   /* adr r1, #0x1c    */
  };
  const guint16 expected_output_instructions[] = {
    GUINT16_TO_LE (0x4900),   /* ldr r1, [pc, #0] */
    GUINT16_TO_LE (0xbf00),   /* nop              */
    GUINT16_TO_LE (0xffff),   /* <calculated      */
    GUINT16_TO_LE (0xffff),   /*  address>        */
  };
  gchar expected_output[4 * sizeof (guint16)];
  guint32 calculated_address;
  const cs_insn * insn = NULL;

  SETUP_RELOCATOR_WITH (input);

  memcpy (expected_output, expected_output_instructions,
      sizeof (expected_output_instructions));
  calculated_address = fixture->rl.input_pc + 4 + 0x1c;
  *((guint32 *) (expected_output + 4)) = calculated_address;

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 2);
  g_assert_cmpint (insn->id, ==, ARM_INS_ADR);
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  gum_thumb_writer_flush (&fixture->tw);
  check_output (input, sizeof (input), fixture->output,
      (guint16 *) expected_output, sizeof (expected_output));
}

TESTCASE (adr_unaligned_should_be_rewritten)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0x4600),   /* mov r0, r0       */
    GUINT16_TO_LE (0xa107),   /* adr r1, #0x1c    */
  };
  const guint16 expected_output_instructions[] = {
    GUINT16_TO_LE (0x4600),   /* mov r0, r0       */
    GUINT16_TO_LE (0x4900),   /* ldr r1, [pc, #0] */
    GUINT16_TO_LE (0xffff),   /* <calculated      */
    GUINT16_TO_LE (0xffff),   /*  address>        */
  };
  gchar expected_output[4 * sizeof (guint16)];
  guint32 calculated_address;
  const cs_insn * insn = NULL;

  SETUP_RELOCATOR_WITH (input);

  memcpy (expected_output, expected_output_instructions,
      sizeof (expected_output_instructions));
  calculated_address = fixture->rl.input_pc + 4 + 0x1c;
  *((guint32 *) (expected_output + 4)) = calculated_address;

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 2);
  g_assert_cmpint (insn->id, ==, ARM_INS_MOV);
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 4);
  g_assert_cmpint (insn->id, ==, ARM_INS_ADR);
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));

  gum_thumb_writer_flush (&fixture->tw);
  check_output (input, sizeof (input), fixture->output,
      (guint16 *) expected_output, sizeof (expected_output));
}

TESTCASE (addh_should_be_rewritten_if_pc_relative)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0x447a),   /* add r2, pc       */
  };
  const guint16 expected_output_instructions[] = {
    GUINT16_TO_LE (0xb401),   /* push {r0}        */
    GUINT16_TO_LE (0x4801),   /* ldr r0, [pc, #4] */
    GUINT16_TO_LE (0x4402),   /* add r2, r0       */
    GUINT16_TO_LE (0xbc01),   /* pop {r0}         */
    GUINT16_TO_LE (0xffff),   /* <calculated PC   */
    GUINT16_TO_LE (0xffff),   /*  goes here>      */
  };
  gchar expected_output[6 * sizeof (guint16)];

  guint32 calculated_pc;
  const cs_insn * insn = NULL;

  SETUP_RELOCATOR_WITH (input);

  memcpy (expected_output, expected_output_instructions,
      sizeof (expected_output_instructions));
  calculated_pc = fixture->rl.input_pc + 4;
  *((guint32 *) (expected_output + 8)) = calculated_pc;

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 2);
  g_assert_cmpint (insn->id, ==, ARM_INS_ADD);
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  gum_thumb_writer_flush (&fixture->tw);
  check_output (input, sizeof (input), fixture->output,
      (guint16 *) expected_output, sizeof (expected_output));
}

TESTCASE (addh_into_sp_should_see_original_sp)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0x44fd) /* add sp, pc */
  };
  const guint16 expected_output_instructions[] = {
    GUINT16_TO_LE (0xb403),                         /* push {r0, r1}     */
    GUINT16_TO_LE (0x4803),                         /* ldr r0, [pc, #12] */
    GUINT16_TO_LE (0x4468),                         /* add r0, sp        */
    GUINT16_TO_LE (0x9001),                         /* str r0, [sp, #4]  */
    GUINT16_TO_LE (0xbc01),                         /* pop {r0}          */
    GUINT16_TO_LE (0xf8dd), GUINT16_TO_LE (0xd000), /* ldr.w sp, [sp]    */
    GUINT16_TO_LE (0xbf00),                         /* nop               */
    GUINT16_TO_LE (0xffff),                         /* <calculated PC    */
    GUINT16_TO_LE (0xffff),                         /*  goes here>       */
  };
  gchar expected_output[10 * sizeof (guint16)];

  guint32 calculated_pc;
  const cs_insn * insn = NULL;

  SETUP_RELOCATOR_WITH (input);

  memcpy (expected_output, expected_output_instructions,
      sizeof (expected_output_instructions));
  calculated_pc = fixture->rl.input_pc + 4 + 8;
  *((guint32 *) (expected_output + 16)) = calculated_pc;

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 2);
  g_assert_cmpint (insn->id, ==, ARM_INS_ADD);
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  gum_thumb_writer_flush (&fixture->tw);
  check_output (input, sizeof (input), fixture->output,
      (guint16 *) expected_output, sizeof (expected_output));
}

TESTCASE (mov_pc_should_be_rewritten)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0x46fb) /* mov r11, pc */
  };
  const guint16 expected_output_instructions[] = {
    GUINT16_TO_LE (0xf8df), GUINT16_TO_LE (0xb000), /* ldr.w r11, [pc, #0] */
    GUINT16_TO_LE (0xffff),                         /* <calculated PC      */
    GUINT16_TO_LE (0xffff),                         /*  goes here>         */
  };
  gchar expected_output[4 * sizeof (guint16)];

  guint32 calculated_pc;
  const cs_insn * insn = NULL;

  SETUP_RELOCATOR_WITH (input);

  memcpy (expected_output, expected_output_instructions,
      sizeof (expected_output_instructions));
  calculated_pc = fixture->rl.input_pc + 4;
  *((guint32 *) (expected_output + 4)) = calculated_pc;

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 2);
  g_assert_cmpint (insn->id, ==, ARM_INS_MOV);
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  gum_thumb_writer_flush (&fixture->tw);
  check_output (input, sizeof (input), fixture->output,
      (guint16 *) expected_output, sizeof (expected_output));
}

TESTCASE (mov_pc_into_sp_should_be_rewritten)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0x46fd) /* mov sp, pc */
  };
  const guint16 expected_output_instructions[] = {
    GUINT16_TO_LE (0xf8df), GUINT16_TO_LE (0xd000), /* ldr.w sp, [pc, #0] */
    GUINT16_TO_LE (0xffff),                         /* <calculated PC     */
    GUINT16_TO_LE (0xffff),                         /*  goes here>        */
  };
  gchar expected_output[4 * sizeof (guint16)];

  guint32 calculated_pc;
  const cs_insn * insn = NULL;

  SETUP_RELOCATOR_WITH (input);

  memcpy (expected_output, expected_output_instructions,
      sizeof (expected_output_instructions));
  calculated_pc = fixture->rl.input_pc + 4;
  *((guint32 *) (expected_output + 4)) = calculated_pc;

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 2);
  g_assert_cmpint (insn->id, ==, ARM_INS_MOV);
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  gum_thumb_writer_flush (&fixture->tw);
  check_output (input, sizeof (input), fixture->output,
      (guint16 *) expected_output, sizeof (expected_output));
}

TESTCASE (addh_into_pc_should_be_rewritten)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0x448f) /* add pc, r1 */
  };
  const guint16 expected_output_instructions[] = {
    GUINT16_TO_LE (0xb403),                         /* push {r0, r1}     */
    GUINT16_TO_LE (0x4803),                         /* ldr r0, [pc, #12] */
    GUINT16_TO_LE (0x4408),                         /* add r0, r1        */
    GUINT16_TO_LE (0xf040), GUINT16_TO_LE (0x0001), /* orr r0, r0, #1    */
    GUINT16_TO_LE (0x9001),                         /* str r0, [sp, #4]  */
    GUINT16_TO_LE (0xbd01),                         /* pop {r0, pc}      */
    GUINT16_TO_LE (0xbf00),                         /* nop               */
    GUINT16_TO_LE (0xffff),                         /* <calculated PC    */
    GUINT16_TO_LE (0xffff),                         /*  goes here>       */
  };
  gchar expected_output[10 * sizeof (guint16)];

  guint32 calculated_pc;
  const cs_insn * insn = NULL;

  SETUP_RELOCATOR_WITH (input);

  memcpy (expected_output, expected_output_instructions,
      sizeof (expected_output_instructions));
  calculated_pc = fixture->rl.input_pc + 4;
  *((guint32 *) (expected_output + 16)) = calculated_pc;

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 2);
  g_assert_cmpint (insn->id, ==, ARM_INS_ADD);
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  gum_thumb_writer_flush (&fixture->tw);
  check_output (input, sizeof (input), fixture->output,
      (guint16 *) expected_output, sizeof (expected_output));
}

TESTCASE (addh_r0_into_pc_should_avoid_r0_for_scratch)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0x4487) /* add pc, r0 */
  };
  const guint16 expected_output_instructions[] = {
    GUINT16_TO_LE (0xb406),                         /* push {r1, r2}     */
    GUINT16_TO_LE (0x4903),                         /* ldr r1, [pc, #12] */
    GUINT16_TO_LE (0x4401),                         /* add r1, r0        */
    GUINT16_TO_LE (0xf041), GUINT16_TO_LE (0x0101), /* orr r1, r1, #1    */
    GUINT16_TO_LE (0x9101),                         /* str r1, [sp, #4]  */
    GUINT16_TO_LE (0xbd02),                         /* pop {r1, pc}      */
    GUINT16_TO_LE (0xbf00),                         /* nop               */
    GUINT16_TO_LE (0xffff),                         /* <calculated PC    */
    GUINT16_TO_LE (0xffff),                         /*  goes here>       */
  };
  gchar expected_output[10 * sizeof (guint16)];

  guint32 calculated_pc;
  const cs_insn * insn = NULL;

  SETUP_RELOCATOR_WITH (input);

  memcpy (expected_output, expected_output_instructions,
      sizeof (expected_output_instructions));
  calculated_pc = fixture->rl.input_pc + 4;
  *((guint32 *) (expected_output + 16)) = calculated_pc;

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 2);
  g_assert_cmpint (insn->id, ==, ARM_INS_ADD);
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  gum_thumb_writer_flush (&fixture->tw);
  check_output (input, sizeof (input), fixture->output,
      (guint16 *) expected_output, sizeof (expected_output));
}

TESTCASE (addh_sp_into_pc_should_see_original_sp)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0x44ef) /* add pc, sp, pc */
  };
  const guint16 expected_output_instructions[] = {
    GUINT16_TO_LE (0xb403),                         /* push {r0, r1}     */
    GUINT16_TO_LE (0x4803),                         /* ldr r0, [pc, #12] */
    GUINT16_TO_LE (0x4468),                         /* add r0, sp        */
    GUINT16_TO_LE (0xf040), GUINT16_TO_LE (0x0001), /* orr r0, r0, #1    */
    GUINT16_TO_LE (0x9001),                         /* str r0, [sp, #4]  */
    GUINT16_TO_LE (0xbd01),                         /* pop {r0, pc}      */
    GUINT16_TO_LE (0xbf00),                         /* nop               */
    GUINT16_TO_LE (0xffff),                         /* <calculated PC    */
    GUINT16_TO_LE (0xffff),                         /*  goes here>       */
  };
  gchar expected_output[10 * sizeof (guint16)];

  guint32 calculated_pc;
  const cs_insn * insn = NULL;

  SETUP_RELOCATOR_WITH (input);

  memcpy (expected_output, expected_output_instructions,
      sizeof (expected_output_instructions));
  calculated_pc = fixture->rl.input_pc + 4 + 8;
  *((guint32 *) (expected_output + 16)) = calculated_pc;

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 2);
  g_assert_cmpint (insn->id, ==, ARM_INS_ADD);
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  gum_thumb_writer_flush (&fixture->tw);
  check_output (input, sizeof (input), fixture->output,
      (guint16 *) expected_output, sizeof (expected_output));
}

TESTCASE (addw_pc_should_be_rewritten)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0xf20f),
    GUINT16_TO_LE (0x080c),   /* addw r8, pc, #12 */
  };
  const guint16 expected_output_instructions[] = {
    GUINT16_TO_LE (0xf8df),
    GUINT16_TO_LE (0x8000),   /* ldr.w r8, [pc]     */
    GUINT16_TO_LE (0xffff),   /* <calculated        */
    GUINT16_TO_LE (0xffff),   /*  address goes here> */
  };
  gchar expected_output[4 * sizeof (guint16)];

  guint32 calculated_address;
  const cs_insn * insn = NULL;

  SETUP_RELOCATOR_WITH (input);

  memcpy (expected_output, expected_output_instructions,
      sizeof (expected_output_instructions));
  calculated_address = ((fixture->rl.input_pc + 4) & ~(4 - 1)) + 12;
  *((guint32 *) (expected_output + 4)) = calculated_address;

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 4);
  g_assert_cmpint (insn->id, ==, ARM_INS_ADD);
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  gum_thumb_writer_flush (&fixture->tw);
  check_output (input, sizeof (input), fixture->output,
      (guint16 *) expected_output, sizeof (expected_output));
}

TESTCASE (subw_pc_should_be_rewritten)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0xf2af),
    GUINT16_TO_LE (0x080c),   /* subw r8, pc, #12 */
  };
  const guint16 expected_output_instructions[] = {
    GUINT16_TO_LE (0xf8df),
    GUINT16_TO_LE (0x8000),   /* ldr.w r8, [pc]     */
    GUINT16_TO_LE (0xffff),   /* <calculated        */
    GUINT16_TO_LE (0xffff),   /*  address goes here> */
  };
  gchar expected_output[4 * sizeof (guint16)];

  guint32 calculated_address;
  const cs_insn * insn = NULL;

  SETUP_RELOCATOR_WITH (input);

  memcpy (expected_output, expected_output_instructions,
      sizeof (expected_output_instructions));
  calculated_address = ((fixture->rl.input_pc + 4) & ~(4 - 1)) - 12;
  *((guint32 *) (expected_output + 4)) = calculated_address;

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 4);
  g_assert_cmpint (insn->id, ==, ARM_INS_SUB);
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  gum_thumb_writer_flush (&fixture->tw);
  check_output (input, sizeof (input), fixture->output,
      (guint16 *) expected_output, sizeof (expected_output));
}

TESTCASE (bl_sequence_should_be_rewritten)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0xb573),      /* push {r0, r1, r4, r5, r6, lr} */
    GUINT16_TO_LE (0xf001), GUINT16_TO_LE (0xfbc9), /* bl 0x1543c */
    GUINT16_TO_LE (0xf7fb), GUINT16_TO_LE (0xeca0), /* blx 0xf5ec */
  };
  const guint16 expected_output[] = {
    GUINT16_TO_LE (0xb573),      /* push {r0, r1, r4, r5, r6, lr} */
    GUINT16_TO_LE (0xf615), GUINT16_TO_LE (0xfa1b), /* bl 0x1543c */
    GUINT16_TO_LE (0xf60f), GUINT16_TO_LE (0xeaf2), /* blx 0xf5ec */
  };
  const cs_insn * insn = NULL;

  fixture->tw.cpu_features = GUM_CPU_THUMB2;
  fixture->tw.pc = 0x200000;
  SETUP_RELOCATOR_WITH (input);
  fixture->rl.input_pc = 0x13ca4;

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 2);
  g_assert_cmpint (insn->id, ==, ARM_INS_PUSH);
  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 6);
  g_assert_cmpint (insn->id, ==, ARM_INS_BL);
  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 10);
  g_assert_cmpint (insn->id, ==, ARM_INS_BLX);
  gum_thumb_relocator_write_all (&fixture->rl);
  gum_thumb_writer_flush (&fixture->tw);
  check_output (input, sizeof (input), fixture->output, expected_output,
      sizeof (expected_output));
}

typedef struct _BranchScenario BranchScenario;

struct _BranchScenario
{
  GumCpuFeatures cpu_features;
  GumAddress input_pc;
  GumAddress output_pc;
  guint instruction_id;
  guint16 input[2];
  gsize input_length;
  gsize instruction_length;
  guint16 expected_output[12];
  gsize expected_output_length;
  gssize pc_offset;
  gssize expected_pc_distance;
  gssize lr_offset;
  guint32 expected_lr;
};

static void branch_scenario_execute (BranchScenario * bs,
    TestThumbRelocatorFixture * fixture);

#define FAR_INPUT_PC 0x10000000
#define NEAR_INPUT_PC 0x600

TESTCASE (b_imm_t2_positive_should_be_rewritten)
{
  BranchScenario bs = {
    GUM_CPU_THUMB2, FAR_INPUT_PC, 1024,
    ARM_INS_B,
    { 0xe004 }, 1, 2,           /* b pc + 8              */
    {
      0xf8df, 0xf000,           /* ldr.w pc, [pc]        */
      0xffff,                   /* <calculated PC        */
      0xffff                    /*  goes here>           */
    }, 4,
    2, 9,
    -1, 0
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (b_imm_t2_negative_should_be_rewritten)
{
  BranchScenario bs = {
    GUM_CPU_THUMB2, FAR_INPUT_PC, 1024,
    ARM_INS_B,
    { 0xe7fc }, 1, 2,           /* b pc - 8              */
    {
      0xf8df, 0xf000,           /* ldr.w pc, [pc]        */
      0xffff,                   /* <calculated PC        */
      0xffff                    /*  goes here>           */
    }, 4,
    2, -7,
    -1, 0
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (mov_pc_into_pc_should_be_rewritten)
{
  BranchScenario bs = {
    GUM_CPU_THUMB2, FAR_INPUT_PC, 1024,
    ARM_INS_MOV,
    { 0x46ff }, 1, 2,           /* mov pc, pc            */
    {
      0xf8df, 0xf000,           /* ldr.w pc, [pc]        */
      0xffff,                   /* <calculated PC        */
      0xffff                    /*  goes here>           */
    }, 4,
    2, 1,
    -1, 0
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (mov_pc_into_pc_should_be_rewritten_without_thumb2)
{
  BranchScenario bs = {
    0, FAR_INPUT_PC, 1024,
    ARM_INS_MOV,
    { 0x46ff }, 1, 2,           /* mov pc, pc            */
    {
      0x4778,                   /* bx pc                 */
      0x46c0,                   /* mov r8, r8            */
      0xf004, 0xe51f,           /* ldr pc, [pc, #-4]     */
      0xffff,                   /* <calculated PC        */
      0xffff                    /*  goes here>           */
    }, 6,
    4, 1,
    -1, 0
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (bx_pc_should_be_rewritten)
{
  BranchScenario bs = {
    GUM_CPU_THUMB2, FAR_INPUT_PC, 1024,
    ARM_INS_BX,
    { 0x4778 }, 1, 2,           /* bx pc                 */
    {
      0xf8df, 0xf000,           /* ldr.w pc, [pc]        */
      0xffff,                   /* <calculated PC        */
      0xffff                    /*  goes here>           */
    }, 4,
    2, 0,
    -1, 0
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (bx_pc_should_be_rewritten_without_thumb2)
{
  BranchScenario bs = {
    0, FAR_INPUT_PC, 1024,
    ARM_INS_BX,
    { 0x4778 }, 1, 2,           /* bx pc                 */
    {
      0x4778,                   /* bx pc                 */
      0x46c0,                   /* mov r8, r8            */
      0xf004, 0xe51f,           /* ldr pc, [pc, #-4]     */
      0xffff,                   /* <calculated PC        */
      0xffff                    /*  goes here>           */
    }, 6,
    4, 0,
    -1, 0
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (b_imm_t4_positive_should_be_rewritten)
{
  BranchScenario bs = {
    GUM_CPU_THUMB2, FAR_INPUT_PC, 1024,
    ARM_INS_B,
    { 0xf001, 0xb91a }, 2, 4,   /* b pc + 0x1234         */
    {
      0xf8df, 0xf000,           /* ldr.w pc, [pc]        */
      0xffff,                   /* <calculated PC        */
      0xffff                    /*  goes here>           */
    }, 4,
    2, 0x1235,
    -1, 0
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (b_imm_t4_negative_should_be_rewritten)
{
  BranchScenario bs = {
    GUM_CPU_THUMB2, FAR_INPUT_PC, 1024,
    ARM_INS_B,
    { 0xf7fe, 0xbee6 }, 2, 4,   /* b pc - 0x1234         */
    {
      0xf8df, 0xf000,           /* ldr.w pc, [pc]        */
      0xffff,                   /* <calculated PC        */
      0xffff                    /*  goes here>           */
    }, 4,
    2, -0x1233,
    -1, 0
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (b_imm_near_should_be_rewritten)
{
  BranchScenario bs = {
    GUM_CPU_THUMB2, NEAR_INPUT_PC, 1024,
    ARM_INS_B,
    { 0xe004 }, 1, 2,           /* b pc + 8              */
    {
      0xf000, 0xb904,           /* b.w 0x60c             */
    }, 2,
    -1, 0,
    -1, 0
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (b_imm_should_be_rewritten_without_thumb2)
{
  BranchScenario bs = {
    0, FAR_INPUT_PC, 1024,
    ARM_INS_B,
    { 0xe004 }, 1, 2,           /* b pc + 8              */
    {
      0x4778,                   /* bx pc                 */
      0x46c0,                   /* mov r8, r8            */
      0xf004, 0xe51f,           /* ldr pc, [pc, #-4]     */
      0xffff,                   /* <calculated PC        */
      0xffff                    /*  goes here>           */
    }, 6,
    4, 9,
    -1, 0
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (b_imm_unaligned_should_be_rewritten_without_thumb2)
{
  BranchScenario bs = {
    0, FAR_INPUT_PC, 1026,
    ARM_INS_B,
    { 0xe7fc }, 1, 2,           /* b pc - 8              */
    {
      0x46c0,                   /* mov r8, r8            */
      0x4778,                   /* bx pc                 */
      0x46c0,                   /* mov r8, r8            */
      0xf004, 0xe51f,           /* ldr pc, [pc, #-4]     */
      0xffff,                   /* <calculated PC        */
      0xffff                    /*  goes here>           */
    }, 7,
    5, -7,
    -1, 0
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (b_imm_near_should_be_rewritten_without_thumb2)
{
  BranchScenario bs = {
    0, NEAR_INPUT_PC, 1024,
    ARM_INS_B,
    { 0xe004 }, 1, 2,           /* b pc + 8              */
    {
      0xe104,                   /* b 0x60c               */
    }, 1,
    -1, 0,
    -1, 0
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (bl_imm_t1_positive_should_be_rewritten)
{
  BranchScenario bs = {
    GUM_CPU_THUMB2, FAR_INPUT_PC, 1024,
    ARM_INS_BL,
    { 0xf001, 0xf91a }, 2, 4,   /* bl pc + 0x1234        */
    {
      0xf8df, 0xe004,           /* ldr.w lr, [pc, #4]    */
      0xf8df, 0xf004,           /* ldr.w pc, [pc, #4]    */
      0xffff,                   /* <return address       */
      0xffff,                   /*  goes here>           */
      0xffff,                   /* <calculated PC        */
      0xffff                    /*  goes here>           */
    }, 8,
    6, 0x1235,
    4, 1024 + 8 + 1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (bl_imm_t1_negative_should_be_rewritten)
{
  BranchScenario bs = {
    GUM_CPU_THUMB2, FAR_INPUT_PC, 1024,
    ARM_INS_BL,
    { 0xf7fe, 0xfee6 }, 2, 4,   /* bl pc - 0x1234        */
    {
      0xf8df, 0xe004,           /* ldr.w lr, [pc, #4]    */
      0xf8df, 0xf004,           /* ldr.w pc, [pc, #4]    */
      0xffff,                   /* <return address       */
      0xffff,                   /*  goes here>           */
      0xffff,                   /* <calculated PC        */
      0xffff                    /*  goes here>           */
    }, 8,
    6, -0x1233,
    4, 1024 + 8 + 1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (bl_imm_near_should_be_rewritten)
{
  BranchScenario bs = {
    GUM_CPU_THUMB2, NEAR_INPUT_PC, 1024,
    ARM_INS_BL,
    { 0xf001, 0xf91a }, 2, 4,   /* bl pc + 0x1234        */
    {
      0xf001, 0xfa1a,           /* bl 0x1838             */
    }, 2,
    -1, 0,
    -1, 0
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (bl_imm_should_be_rewritten_without_thumb2)
{
  BranchScenario bs = {
    0, FAR_INPUT_PC, 1024,
    ARM_INS_BL,
    { 0xf001, 0xf91a }, 2, 4,   /* bl pc + 0x1234        */
    {
      0x4778,                   /* bx pc                 */
      0x46c0,                   /* mov r8, r8            */
      0xe000, 0xe59f,           /* ldr lr, [pc]          */
      0xf000, 0xe59f,           /* ldr pc, [pc]          */
      0xffff,                   /* <return address       */
      0xffff,                   /*  goes here>           */
      0xffff,                   /* <calculated PC        */
      0xffff                    /*  goes here>           */
    }, 10,
    8, 0x1235,
    6, 1024 + 20 + 1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (bl_imm_unaligned_should_be_rewritten_without_thumb2)
{
  BranchScenario bs = {
    0, FAR_INPUT_PC, 1026,
    ARM_INS_BL,
    { 0xf7fe, 0xfee6 }, 2, 4,   /* bl pc - 0x1234        */
    {
      0x46c0,                   /* mov r8, r8            */
      0x4778,                   /* bx pc                 */
      0x46c0,                   /* mov r8, r8            */
      0xe000, 0xe59f,           /* ldr lr, [pc]          */
      0xf000, 0xe59f,           /* ldr pc, [pc]          */
      0xffff,                   /* <return address       */
      0xffff,                   /*  goes here>           */
      0xffff,                   /* <calculated PC        */
      0xffff                    /*  goes here>           */
    }, 11,
    9, -0x1233,
    7, 1028 + 20 + 1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (bl_imm_near_should_be_rewritten_without_thumb2)
{
  BranchScenario bs = {
    0, NEAR_INPUT_PC, 1024,
    ARM_INS_BL,
    { 0xf001, 0xf91a }, 2, 4,   /* bl pc + 0x1234        */
    {
      0xf001, 0xfa1a,           /* bl 0x1838             */
    }, 2,
    -1, 0,
    -1, 0
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (blx_imm_t2_positive_should_be_rewritten)
{
  BranchScenario bs = {
    GUM_CPU_THUMB2, FAR_INPUT_PC, 1024,
    ARM_INS_BLX,
    { 0xf001, 0xe91a }, 2, 4,   /* blx pc + 0x1234       */
    {
      0xf8df, 0xe004,           /* ldr.w lr, [pc, #4]    */
      0xf8df, 0xf004,           /* ldr.w pc, [pc, #4]    */
      0xffff,                   /* <return address       */
      0xffff,                   /*  goes here>           */
      0xffff,                   /* <calculated PC        */
      0xffff                    /*  goes here>           */
    }, 8,
    6, 0x1234,
    4, 1024 + 8 + 1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (blx_imm_t2_negative_should_be_rewritten)
{
  BranchScenario bs = {
    GUM_CPU_THUMB2, FAR_INPUT_PC, 1024,
    ARM_INS_BLX,
    { 0xf7fe, 0xeee6 }, 2, 4,   /* blx pc - 0x1234       */
    {
      0xf8df, 0xe004,           /* ldr.w lr, [pc, #4]    */
      0xf8df, 0xf004,           /* ldr.w pc, [pc, #4]    */
      0xffff,                   /* <return address       */
      0xffff,                   /*  goes here>           */
      0xffff,                   /* <calculated PC        */
      0xffff                    /*  goes here>           */
    }, 8,
    6, -0x1234,
    4, 1024 + 8 + 1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (blx_imm_near_should_be_rewritten)
{
  BranchScenario bs = {
    GUM_CPU_THUMB2, NEAR_INPUT_PC, 1024,
    ARM_INS_BLX,
    { 0xf001, 0xe91a }, 2, 4,   /* blx pc + 0x1234       */
    {
      0xf001, 0xea1a,           /* blx 0x1838            */
    }, 2,
    -1, 0,
    -1, 0
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (blx_imm_near_unaligned_should_be_rewritten)
{
  BranchScenario bs = {
    GUM_CPU_THUMB2, NEAR_INPUT_PC, 1026,
    ARM_INS_BLX,
    { 0xf001, 0xe91a }, 2, 4,   /* blx pc + 0x1234       */
    {
      0xf001, 0xea1a,           /* blx 0x1838            */
    }, 2,
    -1, 0,
    -1, 0
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (blx_imm_should_be_rewritten_without_thumb2)
{
  BranchScenario bs = {
    0, FAR_INPUT_PC, 1024,
    ARM_INS_BLX,
    { 0xf001, 0xe91a }, 2, 4,   /* blx pc + 0x1234       */
    {
      0x4778,                   /* bx pc                 */
      0x46c0,                   /* mov r8, r8            */
      0xe000, 0xe59f,           /* ldr lr, [pc]          */
      0xf000, 0xe59f,           /* ldr pc, [pc]          */
      0xffff,                   /* <return address       */
      0xffff,                   /*  goes here>           */
      0xffff,                   /* <calculated PC        */
      0xffff                    /*  goes here>           */
    }, 10,
    8, 0x1234,
    6, 1024 + 20 + 1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (blx_imm_near_unaligned_should_be_rewritten_without_thumb2)
{
  BranchScenario bs = {
    0, NEAR_INPUT_PC, 1026,
    ARM_INS_BLX,
    { 0xf001, 0xe91a }, 2, 4,   /* blx pc + 0x1234       */
    {
      0xf001, 0xea1a,           /* blx 0x1838            */
    }, 2,
    -1, 0,
    -1, 0
  };
  branch_scenario_execute (&bs, fixture);
}

static void
branch_scenario_execute (BranchScenario * bs,
                         TestThumbRelocatorFixture * fixture)
{
  gsize i;
  const cs_insn * insn = NULL;

  for (i = 0; i != bs->input_length; i++)
    bs->input[i] = GUINT16_TO_LE (bs->input[i]);
  for (i = 0; i != bs->expected_output_length; i++)
    bs->expected_output[i] = GUINT16_TO_LE (bs->expected_output[i]);

  fixture->tw.cpu_features = bs->cpu_features;
  fixture->tw.pc = bs->output_pc;
  SETUP_RELOCATOR_WITH (bs->input);
  fixture->rl.input_pc = bs->input_pc;

  if (bs->pc_offset != -1)
  {
    guint32 calculated_pc = bs->input_pc + 4 + bs->expected_pc_distance;

    memcpy (bs->expected_output + bs->pc_offset, &calculated_pc,
        sizeof (calculated_pc));
  }

  if (bs->lr_offset != -1)
  {
    memcpy (bs->expected_output + bs->lr_offset, &bs->expected_lr,
        sizeof (bs->expected_lr));
  }

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn),
      ==, bs->instruction_length);
  g_assert_cmpint (insn->id, ==, bs->instruction_id);
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  gum_thumb_writer_flush (&fixture->tw);
  check_output (bs->input, bs->input_length, fixture->output,
      bs->expected_output, bs->expected_output_length * sizeof (guint16));
}

TESTCASE (cbz_should_be_rewritten)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0xb1e8),     /* cbz r0, #imm     */
    GUINT16_TO_LE (0xbd01)      /* pop {r0, pc}     */
  };
  const guint16 expected_output_instructions[] = {
    GUINT16_TO_LE (0xb100),     /* cbz r0, #imm     */
    /* if_false: jump to next instruction           */
    GUINT16_TO_LE (0xe001),     /* b pc + 2         */
    /* if_true:                                     */
    GUINT16_TO_LE (0xf8df), GUINT16_TO_LE (0xf004), /* ldr.w pc, [pc, #4] */
    /* next instruction                             */
    GUINT16_TO_LE (0xbd01),     /* pop {r0, pc}     */
    GUINT16_TO_LE (0xbf00),     /* <padding nop>    */
    GUINT16_TO_LE (0xffff),
    GUINT16_TO_LE (0xffff)
  };
  guint32 calculated_target;
  gchar expected_output[8 * sizeof (guint16)];
  const cs_insn * insn = NULL;

  fixture->tw.cpu_features = GUM_CPU_THUMB2;
  SETUP_RELOCATOR_WITH (input);
  fixture->rl.input_pc = FAR_INPUT_PC;

  memcpy (expected_output, expected_output_instructions,
      sizeof (expected_output_instructions));
  calculated_target = (fixture->rl.input_pc + 4 + ((0xe8 >> 3) << 1)) | 1;
  memcpy (expected_output + 12, &calculated_target, sizeof (calculated_target));

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 2);
  g_assert_cmpint (insn->id, ==, ARM_INS_CBZ);
  gum_thumb_relocator_read_one (&fixture->rl, &insn);
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  gum_thumb_writer_flush (&fixture->tw);
  check_output (input, sizeof (input), fixture->output,
      (guint16 *) expected_output, sizeof (expected_output));
}

TESTCASE (cbnz_should_be_rewritten)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0xb912),     /* cbnz r2, #imm      */
    GUINT16_TO_LE (0xbd01)      /* pop {r0, pc}       */
  };
  const guint16 expected_output_instructions[] = {
    GUINT16_TO_LE (0xb902),     /* cbnz r2, #imm      */
    /* if_false:                                      */
    GUINT16_TO_LE (0xe001),     /* b next_instruction */
    /* if_true:                                       */
    GUINT16_TO_LE (0xf8df), GUINT16_TO_LE (0xf004), /* ldr.w pc, [pc, #4] */
    /* next_instruction:                              */
    GUINT16_TO_LE (0xbd01),     /* pop {r0, pc}       */
    GUINT16_TO_LE (0xbf00),     /* <padding nop>      */
    GUINT16_TO_LE (0xffff),
    GUINT16_TO_LE (0xffff)
  };
  guint32 calculated_target;
  gchar expected_output[8 * sizeof (guint16)];
  const cs_insn * insn = NULL;

  fixture->tw.cpu_features = GUM_CPU_THUMB2;
  SETUP_RELOCATOR_WITH (input);
  fixture->rl.input_pc = FAR_INPUT_PC;

  memcpy (expected_output, expected_output_instructions,
      sizeof (expected_output_instructions));
  calculated_target = (fixture->rl.input_pc + 4 + ((0x12 >> 3) << 1)) | 1;
  memcpy (expected_output + 12, &calculated_target, sizeof (calculated_target));

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 2);
  g_assert_cmpint (insn->id, ==, ARM_INS_CBNZ);
  gum_thumb_relocator_read_one (&fixture->rl, &insn);
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  gum_thumb_writer_flush (&fixture->tw);
  check_output (input, sizeof (input), fixture->output,
      (guint16 *) expected_output, sizeof (expected_output));
}

TESTCASE (tbb_should_be_rewritten)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0xe8df), GUINT16_TO_LE (0xf001) /* tbb [pc, r1] */
  };
  const guint16 expected_output_instructions[] = {
    GUINT16_TO_LE (0xb40d),     /* push {r0, r2, r3}  */
    GUINT16_TO_LE (0x4805),     /* ldr r0, [pc, #20]  */
    GUINT16_TO_LE (0xbfe8),     /* it al              */
    GUINT16_TO_LE (0x1c0a),     /* adds r2, r1, #0    */
    GUINT16_TO_LE (0x4410),     /* add r0, r2         */
    GUINT16_TO_LE (0x7800),     /* ldrb r0, [r0]      */
    GUINT16_TO_LE (0x4400),     /* add r0, r0         */
    GUINT16_TO_LE (0x4a03),     /* ldr r2, [pc, #12]  */
    GUINT16_TO_LE (0x4410),     /* add r0, r2         */
    GUINT16_TO_LE (0x9002),     /* str r0, [sp, #8]   */
    GUINT16_TO_LE (0xbd05),     /* pop {r0, r2, pc}   */
    GUINT16_TO_LE (0xbf00),     /* nop                */
    GUINT16_TO_LE (0xffff),     /* <original PC       */
    GUINT16_TO_LE (0xffff),     /*  goes here>        */
    GUINT16_TO_LE (0xffff),     /* <original PC | 1   */
    GUINT16_TO_LE (0xffff),     /*  goes here>        */
  };
  gchar expected_output[16 * sizeof (guint16)];

  guint32 original_pc;
  const cs_insn * insn = NULL;

  SETUP_RELOCATOR_WITH (input);

  memcpy (expected_output, expected_output_instructions,
      sizeof (expected_output_instructions));
  original_pc = fixture->rl.input_pc + 4;
  *((guint32 *) (expected_output + 24)) = original_pc;
  *((guint32 *) (expected_output + 28)) = original_pc | 1;

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 4);
  g_assert_cmpint (insn->id, ==, ARM_INS_TBB);
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  gum_thumb_writer_flush (&fixture->tw);
  check_output (input, sizeof (input), fixture->output,
      (guint16 *) expected_output, sizeof (expected_output));
}

TESTCASE (b_cond_should_be_rewritten)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0xd01b),     /* beq #imm           */
    GUINT16_TO_LE (0xbd01)      /* pop {r0, pc}       */
  };
  const guint16 expected_output_instructions[] = {
    GUINT16_TO_LE (0xd000),     /* beq #imm           */
    /* if_false:                                      */
    GUINT16_TO_LE (0xe001),     /* b next_instruction */
    /* if_true:                                       */
    GUINT16_TO_LE (0xf8df), GUINT16_TO_LE (0xf004), /* ldr.w pc, [pc, #4] */
    /* next_instruction:                              */
    GUINT16_TO_LE (0xbd01),     /* pop {r0, pc}       */
    GUINT16_TO_LE (0xbf00),     /* <padding nop>      */
    GUINT16_TO_LE (0xffff),
    GUINT16_TO_LE (0xffff)
  };
  guint32 calculated_target;
  gchar expected_output[8 * sizeof (guint16)];
  const cs_insn * insn = NULL;

  fixture->tw.cpu_features = GUM_CPU_THUMB2;
  SETUP_RELOCATOR_WITH (input);
  fixture->rl.input_pc = FAR_INPUT_PC;

  memcpy (expected_output, expected_output_instructions,
      sizeof (expected_output_instructions));
  calculated_target = (fixture->rl.input_pc + 4 + (0x1b << 1)) | 1;
  memcpy (expected_output + 12, &calculated_target, sizeof (calculated_target));

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 2);
  g_assert_cmpint (insn->id, ==, ARM_INS_B);
  gum_thumb_relocator_read_one (&fixture->rl, &insn);
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  gum_thumb_writer_flush (&fixture->tw);
  check_output (input, sizeof (input), fixture->output,
      (guint16 *) expected_output, sizeof (expected_output));
}

TESTCASE (b_cond_should_be_rewritten_without_thumb2)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0xd01b),     /* beq #imm           */
    GUINT16_TO_LE (0xbd01)      /* pop {r0, pc}       */
  };
  const guint16 expected_output_instructions[] = {
    GUINT16_TO_LE (0xd000),     /* beq #imm           */
    /* if_false:                                      */
    GUINT16_TO_LE (0xe005),     /* b next_instruction */
    /* if_true:                                       */
    GUINT16_TO_LE (0x4778),     /* bx pc              */
    GUINT16_TO_LE (0x46c0),     /* mov r8, r8         */
    GUINT16_TO_LE (0xf004), GUINT16_TO_LE (0xe51f), /* ldr pc, [pc, #-4] */
    GUINT16_TO_LE (0xffff),
    GUINT16_TO_LE (0xffff),
    /* next_instruction:                              */
    GUINT16_TO_LE (0xbd01),     /* pop {r0, pc}       */
  };
  guint32 calculated_target;
  gchar expected_output[9 * sizeof (guint16)];
  const cs_insn * insn = NULL;

  fixture->tw.cpu_features = 0;
  SETUP_RELOCATOR_WITH (input);
  fixture->rl.input_pc = FAR_INPUT_PC;

  memcpy (expected_output, expected_output_instructions,
      sizeof (expected_output_instructions));
  calculated_target = (fixture->rl.input_pc + 4 + (0x1b << 1)) | 1;
  memcpy (expected_output + 12, &calculated_target, sizeof (calculated_target));

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 2);
  g_assert_cmpint (insn->id, ==, ARM_INS_B);
  gum_thumb_relocator_read_one (&fixture->rl, &insn);
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  gum_thumb_writer_flush (&fixture->tw);
  check_output (input, sizeof (input), fixture->output,
      (guint16 *) expected_output, sizeof (expected_output));
}

TESTCASE (it_block_with_pc_relative_load_should_be_rewritten)
{
 const guint16 input[] = {
   GUINT16_TO_LE (0x2800),      /* cmp r0, #0         */
   GUINT16_TO_LE (0xbf06),      /* itte eq            */
   GUINT16_TO_LE (0x4801),      /* ldreq r0, [pc, #4] */
   GUINT16_TO_LE (0x3001),      /* addeq r0, #1       */
   GUINT16_TO_LE (0x3001),      /* addne r0, #1       */
 };
 const guint16 expected_output[] = {
   GUINT16_TO_LE (0x2800),      /* cmp r0, #0         */
   GUINT16_TO_LE (0xd002),      /* beq if_true        */
   /* if_false:                                       */
   GUINT16_TO_LE (0xf100),
   GUINT16_TO_LE (0x0001),      /* add.w r0, r0, #1   */
   GUINT16_TO_LE (0xe003),      /* b next_instruction */
   /* if_true:                                        */
   GUINT16_TO_LE (0x4800),      /* ldr r0, [pc, #0]   */
   GUINT16_TO_LE (0x6800),      /* ldr r0, [r0, #0]   */
   GUINT16_TO_LE (0xf100),
   GUINT16_TO_LE (0x0001),      /* add.w r0, r0, #1   */
   /* next_instruction:                               */
  };
  const cs_insn * insn;

  SETUP_RELOCATOR_WITH (input);
  insn = NULL;

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 2);
  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 10);
  assert_outbuf_still_zeroed_from_offset (0);

  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  g_assert_false (gum_thumb_relocator_write_one (&fixture->rl));

  check_output (input, sizeof (input), fixture->output, expected_output,
      sizeof (expected_output));
}

TESTCASE (it_block_with_addw_pc_should_be_rewritten)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0x2800),      /* cmp r0, #0             */
    GUINT16_TO_LE (0xbf08),      /* it eq                  */
    GUINT16_TO_LE (0xf20f),
    GUINT16_TO_LE (0x080c),      /* addweq r8, pc, #12     */
  };
  guint16 expected_output[] = {
    GUINT16_TO_LE (0x2800),      /* cmp r0, #0             */
    GUINT16_TO_LE (0xd000),      /* beq if_true            */
    GUINT16_TO_LE (0xe001),      /* b next_instruction     */
    /* if_true:                                            */
    GUINT16_TO_LE (0xf8df),
    GUINT16_TO_LE (0x8004),      /* ldr.w r8, [pc, #4]     */
    /* next_instruction:                                   */
    GUINT16_TO_LE (0xbf00),      /* nop                    */
    GUINT16_TO_LE (0xffff),      /* <calculated            */
    GUINT16_TO_LE (0xffff),      /*  address goes here>    */
  };
  guint32 calculated_address;
  const cs_insn * insn;

  SETUP_RELOCATOR_WITH (input);
  insn = NULL;

  calculated_address = ((fixture->rl.input_pc + 4 + 4) & ~(4 - 1)) + 12;
  *((guint32 *) (expected_output + 6)) = calculated_address;

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 2);
  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 8);

  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  g_assert_false (gum_thumb_relocator_write_one (&fixture->rl));
  gum_thumb_writer_flush (&fixture->tw);

  check_output (input, sizeof (input), fixture->output, expected_output,
      sizeof (expected_output));
}

TESTCASE (it_block_with_b_should_be_rewritten)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0xb580),                         /* push {r7, lr}       */
    GUINT16_TO_LE (0x2801),                         /* cmp r0, #1          */
    GUINT16_TO_LE (0xbf0a),                         /* itet eq             */
    GUINT16_TO_LE (0xf101), GUINT16_TO_LE (0x37ff), /* addeq.w r7, r1, #-1 */
    GUINT16_TO_LE (0x1c4f),                         /* addne r7, r1, #1    */
    GUINT16_TO_LE (0xf7ff), GUINT16_TO_LE (0xef08), /* blxeq.w xxxx        */
  };
  const guint16 expected_output[] = {
    GUINT16_TO_LE (0xb580),                         /* push {r7, lr}       */
    GUINT16_TO_LE (0x2801),                         /* cmp r0, #1          */
    GUINT16_TO_LE (0xd002),                         /* beq if_true         */
    /* if_false:                                                           */
    GUINT16_TO_LE (0xf101), GUINT16_TO_LE (0x0701), /* add.w r7, r1, #1    */
    GUINT16_TO_LE (0xe003),                         /* b next_instruction  */
    /* if_true:                                                            */
    GUINT16_TO_LE (0xf101), GUINT16_TO_LE (0x37ff), /* add.w r7, r1, #-1   */
    GUINT16_TO_LE (0xf000), GUINT16_TO_LE (0xe906), /* blx 0x620           */
    /* next_instruction:                                                   */
  };
  const cs_insn * insn;

  SETUP_RELOCATOR_WITH (input);
  insn = NULL;

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 2);
  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 4);
  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 16);
  assert_outbuf_still_zeroed_from_offset (0);

  gum_thumb_relocator_write_all (&fixture->rl);

  check_output (input, sizeof (input), fixture->output, expected_output,
      sizeof (expected_output));
}

TESTCASE (it_block_should_be_rewritten_as_a_whole)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0x2800), /* cmp r0, #0         */
    GUINT16_TO_LE (0xbf1c), /* itt ne             */
    GUINT16_TO_LE (0x6800), /* ldrne r0, [r0]     */
    GUINT16_TO_LE (0x2800)  /* cmpne r0, #0       */
  };
  const guint16 expected_output[] = {
    GUINT16_TO_LE (0x2800), /* cmp r0, #0         */
    GUINT16_TO_LE (0xd100), /* bne if_true        */
    /* if_false:                                  */
    GUINT16_TO_LE (0xe001), /* b next_instruction */
    /* if_true:                                   */
    GUINT16_TO_LE (0x6800), /* ldr r0, [r0, #0]   */
    GUINT16_TO_LE (0x2800), /* cmp r0, #0         */
    /* next_instruction:                          */
  };
  const cs_insn * insn;

  SETUP_RELOCATOR_WITH (input);

  insn = NULL;
  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 2);
  g_assert_cmpint (insn->id, ==, ARM_INS_CMP);
  assert_outbuf_still_zeroed_from_offset (0);

  insn = NULL;
  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 8);
  g_assert_cmpint (insn->id, ==, ARM_INS_IT);
  assert_outbuf_still_zeroed_from_offset (0);

  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  g_assert_false (gum_thumb_relocator_write_one (&fixture->rl));

  check_output (input, sizeof (input), fixture->output, expected_output,
      sizeof (expected_output));
}

TESTCASE (it_block_with_eoi_insn_should_be_rewritten)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0x2800),                         /* cmp r0, #0         */
    GUINT16_TO_LE (0xbf18),                         /* it ne              */
    GUINT16_TO_LE (0xe8bd), GUINT16_TO_LE (0x8010), /* pop.w {r4, pc}     */
    GUINT16_TO_LE (0x3001),                         /* adds r0, #1        */
  };
  const guint16 expected_output[] = {
    GUINT16_TO_LE (0x2800),                         /* cmp r0, #0         */
    GUINT16_TO_LE (0xd100),                         /* bne if_true        */
    /* if_false:                                                          */
    GUINT16_TO_LE (0xe001),                         /* b next_instruction */
    /* if_true:                                                           */
    GUINT16_TO_LE (0xe8bd), GUINT16_TO_LE (0x8010), /* pop.w {r4, pc}     */
    /* next_instruction:                                                  */
    GUINT16_TO_LE (0x3001),                         /* adds r0, #1        */
  };
  const cs_insn * insn;

  SETUP_RELOCATOR_WITH (input);

  insn = NULL;
  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 2);
  g_assert_cmpint (insn->id, ==, ARM_INS_CMP);
  assert_outbuf_still_zeroed_from_offset (0);

  g_assert_false (fixture->rl.eob);

  insn = NULL;
  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 8);
  g_assert_cmpint (insn->id, ==, ARM_INS_IT);
  assert_outbuf_still_zeroed_from_offset (0);

  g_assert_true (fixture->rl.eob);

  insn = NULL;
  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 10);
  g_assert_cmpint (insn->id, ==, ARM_INS_ADD);
  assert_outbuf_still_zeroed_from_offset (0);

  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  g_assert_true (gum_thumb_relocator_write_one (&fixture->rl));
  g_assert_false (gum_thumb_relocator_write_one (&fixture->rl));

  check_output (input, sizeof (input), fixture->output, expected_output,
      sizeof (expected_output));
}

typedef struct _ItChildRewrite ItChildRewrite;

struct _ItChildRewrite
{
  guint16 child;
  guint16 expected[2];
};

static void assert_it_children_rewritten (TestThumbRelocatorFixture * fixture,
    const ItChildRewrite * rewrites, guint n);
static void assert_it_child_rewritten (TestThumbRelocatorFixture * fixture,
    guint16 child, const guint16 * expected_child,
    guint expected_child_length);

TESTCASE (it_block_shift_imm_child_should_not_set_flags)
{
  const ItChildRewrite rewrites[] = {
    { 0x00d1, { 0xea4f, 0x01c2 } }, /* mov.w r1, r2, lsl #3 */
    { 0x0823, { 0xea4f, 0x0314 } }, /* mov.w r3, r4, lsr #32 */
    { 0x1475, { 0xea4f, 0x4566 } }, /* mov.w r5, r6, asr #17 */
    { 0x0008, { 0xea4f, 0x0001 } }, /* mov.w r0, r1 */
  };

  assert_it_children_rewritten (fixture, rewrites, G_N_ELEMENTS (rewrites));
}

TESTCASE (it_block_add_sub_reg_child_should_not_set_flags)
{
  const ItChildRewrite rewrites[] = {
    { 0x1888, { 0xeb01, 0x0002 } }, /* add.w r0, r1, r2 */
    { 0x1a8b, { 0xeba1, 0x0302 } }, /* sub.w r3, r1, r2 */
  };

  assert_it_children_rewritten (fixture, rewrites, G_N_ELEMENTS (rewrites));
}

TESTCASE (it_block_add_sub_imm3_child_should_not_set_flags)
{
  const ItChildRewrite rewrites[] = {
    { 0x1ccb, { 0xf101, 0x0303 } }, /* add.w r3, r1, #3 */
    { 0x1e4f, { 0xf1a1, 0x0701 } }, /* sub.w r7, r1, #1 */
  };

  assert_it_children_rewritten (fixture, rewrites, G_N_ELEMENTS (rewrites));
}

TESTCASE (it_block_mov_imm_child_should_not_set_flags)
{
  const ItChildRewrite rewrites[] = {
    { 0x2007, { 0xf04f, 0x0007 } }, /* mov.w r0, #7 */
    { 0x27ff, { 0xf04f, 0x07ff } }, /* mov.w r7, #255 */
  };

  assert_it_children_rewritten (fixture, rewrites, G_N_ELEMENTS (rewrites));
}

TESTCASE (it_block_add_sub_imm8_child_should_not_set_flags)
{
  const ItChildRewrite rewrites[] = {
    { 0x3001, { 0xf100, 0x0001 } }, /* add.w r0, r0, #1 */
    { 0x3bc0, { 0xf1a3, 0x03c0 } }, /* sub.w r3, r3, #192 */
  };

  assert_it_children_rewritten (fixture, rewrites, G_N_ELEMENTS (rewrites));
}

TESTCASE (it_block_data_processing_child_should_not_set_flags)
{
  const ItChildRewrite rewrites[] = {
    { 0x4011, { 0xea01, 0x0102 } }, /* and.w r1, r1, r2 */
    { 0x4051, { 0xea81, 0x0102 } }, /* eor.w r1, r1, r2 */
    { 0x4091, { 0xfa01, 0xf102 } }, /* lsl.w r1, r1, r2 */
    { 0x40d1, { 0xfa21, 0xf102 } }, /* lsr.w r1, r1, r2 */
    { 0x4111, { 0xfa41, 0xf102 } }, /* asr.w r1, r1, r2 */
    { 0x4151, { 0xeb41, 0x0102 } }, /* adc.w r1, r1, r2 */
    { 0x4191, { 0xeb61, 0x0102 } }, /* sbc.w r1, r1, r2 */
    { 0x41d1, { 0xfa61, 0xf102 } }, /* ror.w r1, r1, r2 */
    { 0x4251, { 0xf1c2, 0x0100 } }, /* rsb.w r1, r2, #0 */
    { 0x4311, { 0xea41, 0x0102 } }, /* orr.w r1, r1, r2 */
    { 0x4351, { 0xfb02, 0xf101 } }, /* mul r1, r2, r1 */
    { 0x4391, { 0xea21, 0x0102 } }, /* bic.w r1, r1, r2 */
    { 0x43d1, { 0xea6f, 0x0102 } }, /* mvn.w r1, r2 */
  };

  assert_it_children_rewritten (fixture, rewrites, G_N_ELEMENTS (rewrites));
}

static void
assert_it_children_rewritten (TestThumbRelocatorFixture * fixture,
                              const ItChildRewrite * rewrites,
                              guint n)
{
  guint i;

  for (i = 0; i != n; i++)
  {
    if (i != 0)
    {
      gum_thumb_writer_reset (&fixture->tw, fixture->output);
      fixture->tw.pc = 1024;
    }

    assert_it_child_rewritten (fixture, rewrites[i].child,
        rewrites[i].expected, G_N_ELEMENTS (rewrites[i].expected));
  }
}

static void
assert_it_child_rewritten (TestThumbRelocatorFixture * fixture,
                           guint16 child,
                           const guint16 * expected_child,
                           guint expected_child_length)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0x2800),          /* cmp r0, #0         */
    GUINT16_TO_LE (0xbf08),          /* it eq              */
    GUINT16_TO_LE (child),
  };
  guint16 expected_output[5] = {
    GUINT16_TO_LE (0x2800),          /* cmp r0, #0         */
    GUINT16_TO_LE (0xd000),          /* beq if_true        */
    /* if_false:                                           */
    GUINT16_TO_LE (0xe000),          /* b next_instruction */
    /* if_true:                                            */
  };
  guint i;

  expected_output[2] |= GUINT16_TO_LE (expected_child_length - 1);
  for (i = 0; i != expected_child_length; i++)
    expected_output[3 + i] = GUINT16_TO_LE (expected_child[i]);

  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, NULL), ==, 2);
  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, NULL), ==, 6);
  gum_thumb_relocator_write_all (&fixture->rl);
  gum_thumb_writer_flush (&fixture->tw);

  check_output (input, sizeof (input), fixture->output, expected_output,
      (3 + expected_child_length) * sizeof (guint16));
}

TESTCASE (it_block_compare_child_should_be_kept)
{
  const guint16 children[] = {
    0x2805, /* cmpeq r0, #5 */
    0x4288, /* cmpeq r0, r1 */
    0x42c8, /* cmneq r0, r1 */
    0x4208, /* tsteq r0, r1 */
  };
  guint i;

  for (i = 0; i != G_N_ELEMENTS (children); i++)
  {
    if (i != 0)
    {
      gum_thumb_writer_reset (&fixture->tw, fixture->output);
      fixture->tw.pc = 1024;
    }

    assert_it_child_rewritten (fixture, children[i], &children[i], 1);
  }
}

TESTCASE (it_block_child_after_compare_should_be_retested)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0x2800),                         /* cmp r0, #0       */
    GUINT16_TO_LE (0xbf1c),                         /* itt ne           */
    GUINT16_TO_LE (0x4288),                         /* cmpne r0, r1     */
    GUINT16_TO_LE (0x2007),                         /* movne r0, #7     */
  };
  const guint16 expected_output[] = {
    GUINT16_TO_LE (0x2800),                         /* cmp r0, #0       */
    GUINT16_TO_LE (0xd000),                         /* beq skip_first   */
    GUINT16_TO_LE (0x4288),                         /* cmp r0, r1       */
    /* skip_first:                                                      */
    GUINT16_TO_LE (0xd001),                         /* beq skip_second  */
    GUINT16_TO_LE (0xf04f), GUINT16_TO_LE (0x0007), /* mov.w r0, #7     */
    /* skip_second:                                                     */
  };

  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, NULL), ==, 2);
  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, NULL), ==, 8);
  gum_thumb_relocator_write_all (&fixture->rl);

  check_output (input, sizeof (input), fixture->output, expected_output,
      sizeof (expected_output));
}

TESTCASE (it_block_child_after_flag_setting_sibling_should_be_retested)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0x2800),                         /* cmp r0, #0       */
    GUINT16_TO_LE (0xbf0c),                         /* ite eq           */
    GUINT16_TO_LE (0xf110), GUINT16_TO_LE (0x0001), /* addseq.w r0, #1  */
    GUINT16_TO_LE (0x2007),                         /* movne r0, #7     */
  };
  const guint16 expected_output[] = {
    GUINT16_TO_LE (0x2800),                         /* cmp r0, #0       */
    GUINT16_TO_LE (0xd101),                         /* bne skip_first   */
    GUINT16_TO_LE (0xf110), GUINT16_TO_LE (0x0001), /* adds.w r0, #1    */
    /* skip_first:                                                      */
    GUINT16_TO_LE (0xd001),                         /* beq skip_second  */
    GUINT16_TO_LE (0xf04f), GUINT16_TO_LE (0x0007), /* mov.w r0, #7     */
    /* skip_second:                                                     */
  };

  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, NULL), ==, 2);
  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, NULL), ==, 10);
  gum_thumb_relocator_write_all (&fixture->rl);

  check_output (input, sizeof (input), fixture->output, expected_output,
      sizeof (expected_output));
}

TESTCASE (eob_and_eoi_on_ret)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0x4770)  /* bx lr */
  };

  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, NULL), ==, 2);
  g_assert_true (gum_thumb_relocator_eob (&fixture->rl));
  g_assert_true (gum_thumb_relocator_eoi (&fixture->rl));
  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, NULL), ==, 0);
}

TESTCASE (eob_and_eoi_on_mov_into_pc)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0x46ff)  /* mov pc, pc */
  };
  const cs_insn * insn;

  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 2);
  g_assert_true (gum_thumb_relocator_eob (&fixture->rl));
  g_assert_true (gum_thumb_relocator_eoi (&fixture->rl));
  g_assert_true (gum_thumb_relocator_is_eob_instruction (insn));
}

TESTCASE (eob_and_eoi_on_add_into_pc)
{
  const guint16 input[] = {
    GUINT16_TO_LE (0x448f)  /* add pc, r1 */
  };
  const cs_insn * insn;

  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, &insn), ==, 2);
  g_assert_true (gum_thumb_relocator_eob (&fixture->rl));
  g_assert_true (gum_thumb_relocator_eoi (&fixture->rl));
  g_assert_true (gum_thumb_relocator_is_eob_instruction (insn));
}

#ifdef HAVE_ARM

typedef enum _ThumbProofResult ThumbProofResult;
typedef struct _ThumbProofRun ThumbProofRun;
typedef struct _ThumbProofVariant ThumbProofVariant;
typedef enum _ThumbProofScratch ThumbProofScratch;

enum _ThumbProofResult
{
  THUMB_PROOF_RESULT_R3,
  THUMB_PROOF_RESULT_SP,
  THUMB_PROOF_RESULT_LANDING,
};

struct _ThumbProofRun
{
  TestThumbRelocatorFixture * fixture;
  gsize page_size;
  guint16 * native;
  gpointer stack;
  guint8 * native_stack;
};

enum _ThumbProofScratch
{
  THUMB_PROOF_SCRATCH_NONE,
  THUMB_PROOF_SCRATCH_LENT,
};

struct _ThumbProofVariant
{
  ThumbProofScratch scratch;
  GumCpuFeatures features;
};

static gboolean check_thumb2_support (void);
static guint32 run_relocated_and_native (TestThumbRelocatorFixture * fixture,
    guint32 insn, ThumbProofResult result, guint32 r1);
static guint32 thumb_proof_run_relocated (ThumbProofRun * run,
    const ThumbProofVariant * variant, guint32 r1);
static guint32 thumb_proof_run_code (ThumbProofRun * run, gconstpointer code,
    guint32 r1);
static guint32 run_table_branch (TestThumbRelocatorFixture * fixture,
    const guint16 * code, gsize size, guint32 r0, guint32 r1);

static const ThumbProofVariant thumb_proof_variants[] = {
  { THUMB_PROOF_SCRATCH_NONE, ~((GumCpuFeatures) 0) },
  { THUMB_PROOF_SCRATCH_LENT, ~((GumCpuFeatures) 0) },
  { THUMB_PROOF_SCRATCH_NONE, ~GUM_CPU_THUMB2 },
  { THUMB_PROOF_SCRATCH_LENT, ~GUM_CPU_THUMB2 },
};

TESTCASE (relocated_ldr_into_pc_should_match_native)
{
  if (!check_thumb2_support ())
    return;

  g_assert_cmpuint (run_relocated_and_native (fixture, 0xf8dff008,
      THUMB_PROOF_RESULT_LANDING, 0), ==, 1);
}

TESTCASE (relocated_ldr_into_sp_should_match_native)
{
  if (!check_thumb2_support ())
    return;

  g_assert_cmphex (run_relocated_and_native (fixture, 0xf8dfd008,
      THUMB_PROOF_RESULT_SP, 0), ==, 0x13371337);
}

TESTCASE (relocated_add_pc_into_sp_should_match_native)
{
  run_relocated_and_native (fixture, 0x44fd46c0, THUMB_PROOF_RESULT_SP, 0);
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

TESTCASE (relocated_ldrb_literal_should_match_native)
{
  const guint32 literal = 0x13371337;

  if (!check_thumb2_support ())
    return;

  g_assert_cmphex (run_relocated_and_native (fixture, 0xf89f3008,
      THUMB_PROOF_RESULT_R3, 0), ==, *((const guint8 *) &literal));
}

TESTCASE (relocated_ldrh_literal_should_match_native)
{
  if (!check_thumb2_support ())
    return;

  g_assert_cmphex (run_relocated_and_native (fixture, 0xf8bf300a,
      THUMB_PROOF_RESULT_R3, 0), ==, 0x1337);
}

TESTCASE (relocated_ldrsb_literal_should_match_native)
{
  if (!check_thumb2_support ())
    return;

  g_assert_cmphex (run_relocated_and_native (fixture, 0xf91f3001,
      THUMB_PROOF_RESULT_R3, 0), ==, 0xfffffff9);
}

TESTCASE (relocated_ldrsh_literal_should_match_native)
{
  if (!check_thumb2_support ())
    return;

  g_assert_cmphex (run_relocated_and_native (fixture, 0xf93f3002,
      THUMB_PROOF_RESULT_R3, 0), ==,
      (guint32) (gint16) GUINT16_FROM_LE (0xf93f));
}

TESTCASE (relocated_ldrd_literal_should_match_native)
{
  if (!check_thumb2_support ())
    return;

  g_assert_cmphex (run_relocated_and_native (fixture, 0xe9df2302,
      THUMB_PROOF_RESULT_R3, 0), ==, GUINT32_FROM_LE (0x46a52001));
}

TESTCASE (relocated_ldrd_negative_literal_should_match_native)
{
  if (!check_thumb2_support ())
    return;

  g_assert_cmphex (run_relocated_and_native (fixture, 0xe95f2302,
      THUMB_PROOF_RESULT_R3, 0), ==, GUINT32_FROM_LE (0xe95f4685));
}

TESTCASE (relocated_mov_pc_should_match_native)
{
  run_relocated_and_native (fixture, 0x467bbf00, THUMB_PROOF_RESULT_R3, 0);
}

TESTCASE (relocated_mov_pc_into_sp_should_match_native)
{
  run_relocated_and_native (fixture, 0x46fdbf00, THUMB_PROOF_RESULT_SP, 0);
}

TESTCASE (relocated_add_into_pc_should_match_native)
{
  g_assert_cmpuint (run_relocated_and_native (fixture, 0x448fbf00,
      THUMB_PROOF_RESULT_LANDING, 11), ==, 1);
}

TESTCASE (relocated_bx_pc_should_match_native)
{
  const guint16 code[] = {
    GUINT16_TO_LE (0x4778),                         /* bx pc       */
    GUINT16_TO_LE (0xbf00),                         /* nop         */
    GUINT16_TO_LE (0x002a), GUINT16_TO_LE (0xe3a0), /* mov r0, #42 */
    GUINT16_TO_LE (0xff1e), GUINT16_TO_LE (0xe12f), /* bx lr       */
  };
  gsize page_size;
  guint16 * native, * relocated;
  guint32 (* run) (void);

  page_size = gum_query_page_size ();

  native = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  memcpy (native, code, sizeof (code));
  gum_memory_mark_code (native, sizeof (code));

  relocated = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  gum_thumb_writer_reset (&fixture->tw, relocated);
  fixture->tw.cpu_features = gum_query_cpu_features ();
  gum_thumb_relocator_reset (&fixture->rl, native, &fixture->tw);
  g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, NULL), ==, 2);
  g_assert_true (gum_thumb_relocator_eob (&fixture->rl));
  gum_thumb_relocator_write_all (&fixture->rl);
  gum_thumb_writer_flush (&fixture->tw);
  gum_memory_mark_code (relocated, gum_thumb_writer_offset (&fixture->tw));

  run = GUM_POINTER_TO_FUNCPTR (guint32 (*) (void),
      GPOINTER_TO_SIZE (native) | 1);
  g_assert_cmpuint (run (), ==, 42);

  run = GUM_POINTER_TO_FUNCPTR (guint32 (*) (void),
      GPOINTER_TO_SIZE (relocated) | 1);
  g_assert_cmpuint (run (), ==, 42);

  gum_memory_free (relocated, page_size);
  gum_memory_free (native, page_size);
}

TESTCASE (relocated_tbb_should_match_native)
{
  const guint16 code[] = {
    GUINT16_TO_LE (0xe8df), GUINT16_TO_LE (0xf000), /* tbb [pc, r0] */
    GUINT16_TO_LE (0x0301),                         /* table: 1, 3  */
    GUINT16_TO_LE (0x2001),                         /* movs r0, #1  */
    GUINT16_TO_LE (0x4770),                         /* bx lr        */
    GUINT16_TO_LE (0x2002),                         /* movs r0, #2  */
    GUINT16_TO_LE (0x4770),                         /* bx lr        */
  };

  if (!check_thumb2_support ())
    return;

  g_assert_cmpuint (run_table_branch (fixture, code, sizeof (code), 0, 0),
      ==, 1);
  g_assert_cmpuint (run_table_branch (fixture, code, sizeof (code), 1, 0),
      ==, 2);
}

TESTCASE (relocated_tbh_should_match_native)
{
  const guint16 code[] = {
    GUINT16_TO_LE (0xe8df), GUINT16_TO_LE (0xf010), /* tbh [pc, r0, lsl #1] */
    0x0002, 0x0004,                                 /* table: 2, 4          */
    GUINT16_TO_LE (0x2001),                         /* movs r0, #1          */
    GUINT16_TO_LE (0x4770),                         /* bx lr                */
    GUINT16_TO_LE (0x2002),                         /* movs r0, #2          */
    GUINT16_TO_LE (0x4770),                         /* bx lr                */
  };

  if (!check_thumb2_support ())
    return;

  g_assert_cmpuint (run_table_branch (fixture, code, sizeof (code), 0, 0),
      ==, 1);
  g_assert_cmpuint (run_table_branch (fixture, code, sizeof (code), 1, 0),
      ==, 2);
}

TESTCASE (relocated_tbb_with_table_elsewhere_should_match_native)
{
  const guint16 code[] = {
    GUINT16_TO_LE (0xe8d1), GUINT16_TO_LE (0xf000), /* tbb [r1, r0] */
    GUINT16_TO_LE (0x2001),                         /* movs r0, #1  */
    GUINT16_TO_LE (0x4770),                         /* bx lr        */
    GUINT16_TO_LE (0x2002),                         /* movs r0, #2  */
    GUINT16_TO_LE (0x4770),                         /* bx lr        */
  };
  const guint8 table[] = { 0, 2 };

  if (!check_thumb2_support ())
    return;

  g_assert_cmpuint (run_table_branch (fixture, code, sizeof (code), 0,
      GPOINTER_TO_SIZE (table)), ==, 1);
  g_assert_cmpuint (run_table_branch (fixture, code, sizeof (code), 1,
      GPOINTER_TO_SIZE (table)), ==, 2);
}

static guint32
run_relocated_and_native (TestThumbRelocatorFixture * fixture,
                          guint32 insn,
                          ThumbProofResult result,
                          guint32 r1)
{
  const guint16 results[] = {
    0x4618, /* mov r0, r3  */
    0x4668, /* mov r0, sp  */
    0x2000, /* movs r0, #0 */
  };
  guint16 harness[] = {
    GUINT16_TO_LE (0xb510), /* push {r4, lr}        */
    GUINT16_TO_LE (0x466c), /* mov r4, sp           */
    GUINT16_TO_LE (0x4685), /* mov sp, r0           */
    GUINT16_TO_LE (insn >> 16),
    GUINT16_TO_LE (insn & 0xffff),
    GUINT16_TO_LE (results[result]),
    GUINT16_TO_LE (0x46a5), /* mov sp, r4           */
    GUINT16_TO_LE (0xbd10), /* pop {r4, pc}         */
    0x0000,                 /* literal              */
    0x0000,
    GUINT16_TO_LE (0x2001), /* landing: movs r0, #1 */
    GUINT16_TO_LE (0x46a5), /* mov sp, r4           */
    GUINT16_TO_LE (0xbd10), /* pop {r4, pc}         */
  };
  ThumbProofRun run;
  guint32 literal, native_result;
  guint i;

  run.fixture = fixture;
  run.page_size = gum_query_page_size ();

  run.native = gum_memory_allocate (NULL, run.page_size, run.page_size,
      GUM_PAGE_RW);
  literal = (result == THUMB_PROOF_RESULT_LANDING)
      ? GPOINTER_TO_SIZE (run.native + 10) | 1
      : 0x13371337;
  memcpy (harness + 8, &literal, sizeof (literal));
  memcpy (run.native, harness, sizeof (harness));
  gum_memory_mark_code (run.native, sizeof (harness));

  run.stack = gum_memory_allocate (NULL, run.page_size, run.page_size,
      GUM_PAGE_RW);
  run.native_stack = g_malloc (run.page_size);

  native_result = thumb_proof_run_code (&run, run.native, r1);
  memcpy (run.native_stack, run.stack, run.page_size);

  for (i = 0; i != G_N_ELEMENTS (thumb_proof_variants); i++)
  {
    g_assert_cmphex (thumb_proof_run_relocated (&run,
        &thumb_proof_variants[i], r1), ==, native_result);
  }

  g_free (run.native_stack);
  gum_memory_free (run.stack, run.page_size);
  gum_memory_free (run.native, run.page_size);

  return native_result;
}

static guint32
thumb_proof_run_relocated (ThumbProofRun * run,
                           const ThumbProofVariant * variant,
                           guint32 r1)
{
  TestThumbRelocatorFixture * fixture = run->fixture;
  const arm_reg lent[] = { ARM_REG_R12, ARM_REG_R3 };
  guint16 * relocated;
  guint32 result;

  relocated = gum_memory_allocate (NULL, run->page_size, run->page_size,
      GUM_PAGE_RW);
  gum_thumb_writer_reset (&fixture->tw, relocated);
  fixture->tw.cpu_features = gum_query_cpu_features () & variant->features;
  gum_thumb_relocator_reset (&fixture->rl, run->native, &fixture->tw);
  if (variant->scratch == THUMB_PROOF_SCRATCH_LENT)
  {
    gum_thumb_relocator_set_scratch_regs (&fixture->rl, lent,
        G_N_ELEMENTS (lent));
  }
  else
  {
    gum_thumb_relocator_set_scratch_regs (&fixture->rl, NULL, 0);
  }
  while (!gum_thumb_relocator_eob (&fixture->rl))
    g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, NULL), !=, 0);
  gum_thumb_relocator_write_all (&fixture->rl);
  gum_thumb_writer_flush (&fixture->tw);
  gum_memory_mark_code (relocated, gum_thumb_writer_offset (&fixture->tw));

  result = thumb_proof_run_code (run, relocated, r1);

  if (variant->scratch == THUMB_PROOF_SCRATCH_LENT)
  {
    g_assert_cmpint (memcmp (run->stack, run->native_stack, run->page_size),
        ==, 0);
  }

  gum_memory_free (relocated, run->page_size);

  return result;
}

static guint32
thumb_proof_run_code (ThumbProofRun * run,
                      gconstpointer code,
                      guint32 r1)
{
  guint32 (* func) (gpointer stack_top, guint32 r1);

  memset (run->stack, 0xa5, run->page_size);

  func = GUM_POINTER_TO_FUNCPTR (guint32 (*) (gpointer, guint32),
      GPOINTER_TO_SIZE (code) | 1);

  return func ((guint8 *) run->stack + run->page_size, r1);
}

static guint32
run_table_branch (TestThumbRelocatorFixture * fixture,
                  const guint16 * code,
                  gsize size,
                  guint32 r0,
                  guint32 r1)
{
  const arm_reg lent[] = { ARM_REG_R12, ARM_REG_R3 };
  gsize page_size;
  guint16 * native, * relocated;
  guint32 (* run) (guint32 r0, guint32 r1);
  guint32 native_result;
  guint i;

  page_size = gum_query_page_size ();

  native = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  memcpy (native, code, size);
  gum_memory_mark_code (native, size);

  run = GUM_POINTER_TO_FUNCPTR (guint32 (*) (guint32, guint32),
      GPOINTER_TO_SIZE (native) | 1);
  native_result = run (r0, r1);

  for (i = 0; i != G_N_ELEMENTS (thumb_proof_variants); i++)
  {
    const ThumbProofVariant * variant = &thumb_proof_variants[i];

    relocated = gum_memory_allocate (NULL, page_size, page_size,
        GUM_PAGE_RW);
    gum_thumb_writer_reset (&fixture->tw, relocated);
    fixture->tw.cpu_features =
        gum_query_cpu_features () & variant->features;
    gum_thumb_relocator_reset (&fixture->rl, native, &fixture->tw);
    if (variant->scratch == THUMB_PROOF_SCRATCH_LENT)
    {
      gum_thumb_relocator_set_scratch_regs (&fixture->rl, lent,
          G_N_ELEMENTS (lent));
    }
    else
    {
      gum_thumb_relocator_set_scratch_regs (&fixture->rl, NULL, 0);
    }
    g_assert_cmpuint (gum_thumb_relocator_read_one (&fixture->rl, NULL), ==,
        4);
    gum_thumb_relocator_write_all (&fixture->rl);
    gum_thumb_writer_flush (&fixture->tw);
    gum_memory_mark_code (relocated, gum_thumb_writer_offset (&fixture->tw));

    run = GUM_POINTER_TO_FUNCPTR (guint32 (*) (guint32, guint32),
        GPOINTER_TO_SIZE (relocated) | 1);
    g_assert_cmpuint (run (r0, r1), ==, native_result);

    gum_memory_free (relocated, page_size);
  }

  gum_memory_free (native, page_size);

  return native_result;
}
#endif

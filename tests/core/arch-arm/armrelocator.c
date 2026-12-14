/*
 * Copyright (C) 2010-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "armrelocator-fixture.c"

TESTLIST_BEGIN (armrelocator)
  TESTENTRY (one_to_one)
  TESTENTRY (copied_instruction_should_clobber_no_lent_regs)
  TESTENTRY (ldr_into_sp_should_use_lent_scratch_reg)
  TESTENTRY (str_pc_relative_should_use_lent_scratch_regs)
  TESTENTRY (stm_with_pc_should_use_lent_scratch_reg)
  TESTENTRY (stm_of_every_reg_to_sp_with_writeback_should_stay_above_sp)
  TESTENTRY (add_rotated_imm_to_pc_should_load_pc_from_literal)
  TESTENTRY (add_reg_to_pc_in_place_should_load_pc_from_literal)
  TESTENTRY (pc_relative_ldr_positive_should_be_rewritten)
  TESTENTRY (pc_relative_ldr_negative_should_be_rewritten)
  TESTENTRY (pc_relative_ldr_reg_should_be_rewritten)
  TESTENTRY (pc_relative_ldr_reg_shift_should_be_rewritten)
  TESTENTRY (pc_relative_ldr_reg_rrx_should_be_rewritten)
  TESTENTRY (pc_relative_ldr_reg_negative_should_be_rewritten)
  TESTENTRY (pc_relative_ldr_into_pc_should_be_rewritten)
  TESTENTRY (pc_relative_ldr_into_pc_with_shift_should_be_rewritten)
  TESTENTRY (pc_relative_ldr_into_pc_with_sp_index_should_see_original_sp)
  TESTENTRY (pc_relative_ldr_into_sp_should_not_load_address_into_sp)
  TESTENTRY (pc_relative_vldr_positive_should_be_rewritten)
  TESTENTRY (pc_relative_vldr_negative_should_be_rewritten)
  TESTENTRY (pc_relative_vldr_cond_should_be_rewritten)
  TESTENTRY (pc_relative_ldr_cond_should_be_rewritten)
  TESTENTRY (pc_relative_ldr_reg_cond_should_be_rewritten)
  TESTENTRY (pc_relative_ldrh_positive_should_be_rewritten)
  TESTENTRY (pc_relative_ldrh_negative_should_be_rewritten)
  TESTENTRY (pc_relative_ldrh_reg_should_be_rewritten)
  TESTENTRY (pc_relative_ldrh_reg_negative_should_be_rewritten)
  TESTENTRY (pc_relative_ldrh_cond_should_be_rewritten)
  TESTENTRY (pc_relative_str_reg_should_be_rewritten)
  TESTENTRY (pc_relative_str_reg_shift_should_be_rewritten)
  TESTENTRY (pc_relative_str_reg_rrx_should_be_rewritten)
  TESTENTRY (pc_relative_str_reg_negative_should_be_rewritten)
  TESTENTRY (pc_relative_str_reg_should_avoid_operands_for_scratch)
  TESTENTRY (pc_relative_str_imm_should_be_rewritten)
  TESTENTRY (pc_relative_str_cond_should_be_rewritten)
  TESTENTRY (pc_relative_str_with_sp_index_should_see_original_sp)
  TESTENTRY (pc_relative_str_of_sp_should_store_original_sp)
  TESTENTRY (pc_relative_str_of_sp_with_sp_index_should_see_original_sp)
  TESTENTRY (pc_relative_str_of_pc_should_store_original_pc)
  TESTENTRY (pc_relative_str_with_pc_index_should_be_copied)
  TESTENTRY (push_with_pc_should_store_original_pc)
  TESTENTRY (stm_with_pc_should_store_original_pc)
  TESTENTRY (stmda_with_pc_should_avoid_base_for_scratch)
  TESTENTRY (stmdb_sp_with_pc_should_keep_stored_words)
  TESTENTRY (push_cond_with_pc_should_store_original_pc)
  TESTENTRY (pc_relative_mov_should_be_rewritten)
  TESTENTRY (pc_relative_add_with_pc_on_lhs_should_be_rewritten)
  TESTENTRY (pc_relative_add_with_pc_on_rhs_should_be_rewritten)
  TESTENTRY (pc_relative_add_lsl_should_be_rewritten)
  TESTENTRY (pc_relative_add_rrx_should_be_rewritten)
  TESTENTRY (pc_relative_add_imm_should_be_rewritten)
  TESTENTRY (pc_relative_add_imm_ror_should_be_rewritten)
  TESTENTRY (pc_relative_add_with_two_registers_should_be_rewritten)
  TESTENTRY (pc_relative_add_into_pc_with_sp_should_see_original_sp)
  TESTENTRY (pc_relative_add_into_pc_should_keep_rm)
  TESTENTRY (pc_relative_add_pc_pc_should_be_rewritten)
  TESTENTRY (pc_relative_add_into_sp_should_not_compute_in_sp)
  TESTENTRY (pc_relative_sub_with_pc_on_lhs_should_be_rewritten)
  TESTENTRY (pc_relative_sub_with_pc_on_rhs_should_be_rewritten)
  TESTENTRY (pc_relative_sub_imm_should_be_rewritten)
  TESTENTRY (pc_relative_sub_pc_pc_should_be_rewritten)
  TESTENTRY (pc_relative_sub_with_pc_on_lhs_and_dest_should_be_rewritten)
  TESTENTRY (pc_relative_sub_with_pc_on_rhs_and_dest_should_be_rewritten)
  TESTENTRY (pc_relative_sub_pc_pc_imm_should_be_rewritten)
  TESTENTRY (pc_relative_sub_rd_pc_rm_should_be_rewritten)
  TESTENTRY (pc_relative_sub_rd_rn_pc_should_be_rewritten)
  TESTENTRY (pc_relative_sub_pc_shift_imm_should_be_rewritten)
  TESTENTRY (pc_relative_sub_shift_imm_should_be_rewritten)
  TESTENTRY (pc_relative_sub_pc_shift_reg_should_be_rewritten)
  TESTENTRY (pc_relative_sub_shift_reg_should_be_rewritten)
  TESTENTRY (pc_relative_sub_rrx_should_be_rewritten)
  TESTENTRY (pc_relative_sub_into_pc_with_sp_should_see_original_sp)
  TESTENTRY (pc_relative_sub_pc_from_sp_into_pc_should_see_original_sp)
  TESTENTRY (pc_relative_sub_into_sp_should_not_compute_in_sp)
  TESTENTRY (b_imm_a1_positive_should_be_rewritten)
  TESTENTRY (b_imm_a1_negative_should_be_rewritten)
  TESTENTRY (bx_pc_should_be_rewritten)
  TESTENTRY (bx_cond_pc_should_be_rewritten)
  TESTENTRY (pld_literal_should_be_dropped)
  TESTENTRY (b_cond_imm_a1_positive_should_be_rewritten)
  TESTENTRY (b_cond_imm_a1_negative_should_be_rewritten)
  TESTENTRY (bl_imm_a1_positive_should_be_rewritten)
  TESTENTRY (bl_imm_a1_negative_should_be_rewritten)
  TESTENTRY (bl_cond_imm_a1_should_be_rewritten)
  TESTENTRY (blx_imm_a2_positive_should_be_rewritten)
  TESTENTRY (blx_imm_a2_negative_should_be_rewritten)
#ifdef HAVE_ARM
  TESTENTRY (relocated_str_with_sp_index_should_match_native)
  TESTENTRY (relocated_str_of_sp_should_match_native)
  TESTENTRY (relocated_str_of_sp_with_sp_index_should_match_native)
  TESTENTRY (relocated_str_of_pc_should_match_native)
  TESTENTRY (relocated_ldr_into_pc_with_sp_index_should_match_native)
  TESTENTRY (relocated_ldr_into_sp_should_match_native)
  TESTENTRY (relocated_add_into_pc_with_sp_should_match_native)
  TESTENTRY (relocated_add_into_pc_should_match_native)
  TESTENTRY (relocated_add_pc_pc_should_match_native)
  TESTENTRY (relocated_add_into_sp_should_match_native)
  TESTENTRY (relocated_sub_into_pc_with_sp_should_match_native)
  TESTENTRY (relocated_sub_pc_from_sp_into_pc_should_match_native)
  TESTENTRY (relocated_sub_rm_from_pc_should_match_native)
  TESTENTRY (relocated_sub_pc_from_rn_should_match_native)
  TESTENTRY (relocated_sub_into_sp_should_match_native)
  TESTENTRY (relocated_ldr_with_rrx_index_should_match_native)
  TESTENTRY (relocated_add_with_rrx_should_match_native)
  TESTENTRY (relocated_add_rotated_imm_to_pc_should_match_native)
  TESTENTRY (relocated_sub_with_rrx_should_match_native)
  TESTENTRY (relocated_ldr_with_negative_index_should_match_native)
  TESTENTRY (relocated_ldrh_with_negative_index_should_match_native)
  TESTENTRY (relocated_push_with_pc_should_match_native)
  TESTENTRY (relocated_stmdb_sp_with_pc_should_match_native)
  TESTENTRY (relocated_bx_pc_should_match_native)
  TESTENTRY (relocated_eor_with_pc_should_match_native)
  TESTENTRY (relocated_adcs_with_pc_should_match_native)
  TESTENTRY (relocated_movs_with_shifted_pc_should_match_native)
  TESTENTRY (relocated_ldrd_literal_should_match_native)
  TESTENTRY (relocated_str_of_pc_relative_to_sp_should_match_native)
  TESTENTRY (relocated_eor_into_pc_should_match_native)
  TESTENTRY (relocated_stm_of_every_reg_should_match_native)
  TESTENTRY (relocated_push_of_pc_via_str_should_match_native)
#endif
TESTLIST_END ()

TESTCASE (one_to_one)
{
  const guint32 input[] = {
    GUINT32_TO_LE (0xe1a0c00d), /* mov ip, sp    */
    GUINT32_TO_LE (0xe92d0030), /* push {r4, r5} */
  };
  const cs_insn * insn;

  SETUP_RELOCATOR_WITH (input);

  insn = NULL;
  g_assert_cmpuint (gum_arm_relocator_read_one (&fixture->rl, &insn), ==, 4);
  g_assert_cmpint (insn->id, ==, ARM_INS_MOV);
  assert_outbuf_still_zeroed_from_offset (0);

  insn = NULL;
  g_assert_cmpuint (gum_arm_relocator_read_one (&fixture->rl, &insn), ==, 8);
  g_assert_cmpint (insn->id, ==, ARM_INS_PUSH);
  assert_outbuf_still_zeroed_from_offset (0);

  g_assert_true (gum_arm_relocator_write_one (&fixture->rl));
  g_assert_cmpint (memcmp (fixture->output, input, 4), ==, 0);
  assert_outbuf_still_zeroed_from_offset (4);

  g_assert_true (gum_arm_relocator_write_one (&fixture->rl));
  g_assert_cmpint (memcmp (fixture->output + 4, input + 1, 4), ==, 0);
  assert_outbuf_still_zeroed_from_offset (8);

  g_assert_false (gum_arm_relocator_write_one (&fixture->rl));
}

TESTCASE (copied_instruction_should_clobber_no_lent_regs)
{
  const guint32 input[] = {
    GUINT32_TO_LE (0xe1a0c00d), /* mov ip, sp */
  };
  const arm_reg lent[] = { ARM_REG_R3, ARM_REG_R6 };

  SETUP_RELOCATOR_WITH (input);

  gum_arm_relocator_set_scratch_regs (&fixture->rl, lent,
      G_N_ELEMENTS (lent));

  g_assert_cmpuint (gum_arm_relocator_read_one (&fixture->rl, NULL), ==,
      4);
  g_assert_true (gum_arm_relocator_write_one (&fixture->rl));
  g_assert_cmpint (memcmp (fixture->output, input, 4), ==, 0);
  g_assert_cmphex (gum_arm_relocator_get_clobbered_regs (&fixture->rl), ==,
      0);
}

TESTCASE (ldr_into_sp_should_use_lent_scratch_reg)
{
  const guint32 input[] = {
    GUINT32_TO_LE (0xe51fd004), /* ldr sp, [pc, #-4] */
  };
  const arm_reg lent[] = { ARM_REG_R3, ARM_REG_R6 };
  const guint32 * output = (const guint32 *) fixture->output;

  SETUP_RELOCATOR_WITH (input);

  gum_arm_relocator_set_scratch_regs (&fixture->rl, lent,
      G_N_ELEMENTS (lent));

  gum_arm_relocator_read_one (&fixture->rl, NULL);
  g_assert_true (gum_arm_relocator_write_one (&fixture->rl));
  gum_arm_writer_flush (&fixture->aw);

  g_assert_cmphex (GUINT32_FROM_LE (output[0]) & 0xfffff000, ==, 0xe59f3000);
  g_assert_cmphex (GUINT32_FROM_LE (output[1]), ==, 0xe5933000);
  g_assert_cmphex (GUINT32_FROM_LE (output[2]), ==, 0xe283d000);
  g_assert_cmphex (gum_arm_relocator_get_clobbered_regs (&fixture->rl), ==,
      1 << 3);
}

TESTCASE (str_pc_relative_should_use_lent_scratch_regs)
{
  const guint32 input[] = {
    GUINT32_TO_LE (0xe78fd003), /* str sp, [pc, r3] */
  };
  const arm_reg lent[] = { ARM_REG_R3, ARM_REG_R6, ARM_REG_R9 };
  guint i;

  SETUP_RELOCATOR_WITH (input);

  gum_arm_relocator_set_scratch_regs (&fixture->rl, lent,
      G_N_ELEMENTS (lent));

  gum_arm_relocator_read_one (&fixture->rl, NULL);
  g_assert_true (gum_arm_relocator_write_one (&fixture->rl));
  gum_arm_writer_flush (&fixture->aw);

  for (i = 0; i != gum_arm_writer_offset (&fixture->aw) / 4; i++)
  {
    guint32 insn = GUINT32_FROM_LE (((guint32 *) fixture->output)[i]);

    g_assert_cmphex (insn & 0x0fff0000, !=, 0x092d0000);
  }
  g_assert_cmphex (gum_arm_relocator_get_clobbered_regs (&fixture->rl), ==,
      (1 << 6) | (1 << 9));
}

TESTCASE (stm_with_pc_should_use_lent_scratch_reg)
{
  const guint32 input[] = {
    GUINT32_TO_LE (0xe8828002), /* stm r2, {r1, pc} */
  };
  const arm_reg lent[] = { ARM_REG_R3, ARM_REG_R6 };
  const guint32 * output = (const guint32 *) fixture->output;

  SETUP_RELOCATOR_WITH (input);

  gum_arm_relocator_set_scratch_regs (&fixture->rl, lent,
      G_N_ELEMENTS (lent));

  gum_arm_relocator_read_one (&fixture->rl, NULL);
  g_assert_true (gum_arm_relocator_write_one (&fixture->rl));
  gum_arm_writer_flush (&fixture->aw);

  g_assert_cmphex (GUINT32_FROM_LE (output[0]), ==, 0xe8828002);
  g_assert_cmphex (GUINT32_FROM_LE (output[1]) & 0xfffff000, ==, 0xe59f3000);
  g_assert_cmphex (GUINT32_FROM_LE (output[2]), ==, 0xe5823004);
  g_assert_cmphex (gum_arm_relocator_get_clobbered_regs (&fixture->rl), ==,
      1 << 3);
}

TESTCASE (stm_of_every_reg_to_sp_with_writeback_should_stay_above_sp)
{
  const guint32 input[] = {
    GUINT32_TO_LE (0xe8addfff), /* stm sp!, {r0-r12, lr, pc} */
  };
  const arm_reg lent[] = { ARM_REG_R3, ARM_REG_R6, ARM_REG_R9, ARM_REG_R11 };
  const guint32 * output = (const guint32 *) fixture->output;

  SETUP_RELOCATOR_WITH (input);

  gum_arm_relocator_set_scratch_regs (&fixture->rl, lent,
      G_N_ELEMENTS (lent));

  gum_arm_relocator_read_one (&fixture->rl, NULL);
  g_assert_true (gum_arm_relocator_write_one (&fixture->rl));
  gum_arm_writer_flush (&fixture->aw);

  g_assert_cmphex (GUINT32_FROM_LE (output[0]), ==, 0xe8addfff);
  g_assert_cmphex (GUINT32_FROM_LE (output[1]), ==, 0xe24dd004);
  g_assert_cmphex (GUINT32_FROM_LE (output[2]) & 0xfffff000, ==, 0xe59f3000);
  g_assert_cmphex (GUINT32_FROM_LE (output[3]), ==, 0xe58d3000);
  g_assert_cmphex (GUINT32_FROM_LE (output[4]), ==, 0xe28dd004);
  g_assert_cmphex (gum_arm_relocator_get_clobbered_regs (&fixture->rl), ==,
      1 << 3);
}

TESTCASE (pld_literal_should_be_dropped)
{
  const guint32 input[] = {
    GUINT32_TO_LE (0xf5dff008), /* pld [pc, #8] */
  };

  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_arm_relocator_read_one (&fixture->rl, NULL), ==, 4);
  g_assert_true (gum_arm_relocator_write_one (&fixture->rl));
  gum_arm_writer_flush (&fixture->aw);
  g_assert_cmpuint (gum_arm_writer_offset (&fixture->aw), ==, 0);
}

typedef struct _BranchScenario BranchScenario;
#ifdef HAVE_ARM
typedef enum _StrIndex StrIndex;
typedef struct _ArmProof ArmProof;
typedef enum _ProofResult ProofResult;
typedef enum _ProofSpRelation ProofSpRelation;
#endif

struct _BranchScenario
{
  guint instruction_id;
  guint32 input[1];
  gsize input_length;
  guint32 expected_output[10];
  gsize expected_output_length;
  gssize pc_offset;
  gssize expected_pc_distance;
  gssize lr_offset;
  gssize expected_lr_distance;
};

#ifdef HAVE_ARM
enum _StrIndex
{
  STR_INDEX_R2,
  STR_INDEX_SP,
};

struct _ArmProof
{
  TestArmRelocatorFixture * fixture;
  gsize page_size;
  guint32 * native;
  guint32 * relocated;
  guint32 * relocated_with_lent_regs;
  gpointer stack;
  guint8 * native_stack;
  gpointer extra_page;
  guint32 pc;
  guint32 sp;
  guint32 flags;
  guint32 landing;
};

enum _ProofResult
{
  PROOF_RESULT_R3,
  PROOF_RESULT_SP,
  PROOF_RESULT_LANDING,
  PROOF_RESULT_STACK_WORD,
  PROOF_RESULT_WORD_BELOW_STACK,
  PROOF_RESULT_STACK_TOP,
};

enum _ProofSpRelation
{
  PROOF_PC_PLUS_SP,
  PROOF_PC_MINUS_SP,
  PROOF_SP_MINUS_PC,
};
#endif

static void branch_scenario_execute (BranchScenario * bs,
    TestArmRelocatorFixture * fixture);
static void show_disassembly (const guint32 * input, gsize length);
static guint count_output_words (TestArmRelocatorFixture * fixture,
    guint32 mask, guint32 value);
static guint count_output_literals (TestArmRelocatorFixture * fixture,
    guint32 value);
#ifdef HAVE_ARM
static void assert_relocated_str_matches_native (
    TestArmRelocatorFixture * fixture, guint32 str_insn, StrIndex index);
static void arm_proof_init (ArmProof * proof,
    TestArmRelocatorFixture * fixture, guint32 insn, ProofResult result,
    guint32 stack_distance);
static guint32 * arm_proof_relocate (ArmProof * proof, const arm_reg * lent,
    guint n_lent);
static void arm_proof_land_at_sp_relative (ArmProof * proof,
    ProofSpRelation relation);
static void arm_proof_store_at_sp_relative (ArmProof * proof,
    ProofSpRelation relation, guint32 value);
static guint32 arm_proof_claim_sp_relative_page (ArmProof * proof,
    ProofSpRelation relation);
static gpointer arm_proof_try_allocate_exactly (ArmProof * proof,
    guint32 address);
static void arm_proof_store_at (ArmProof * proof, guint32 address,
    guint32 value);
static gpointer arm_proof_allocate_at (ArmProof * proof, guint32 address);
static guint32 arm_proof_store (ArmProof * proof, guint32 value);
static guint32 arm_proof_run (ArmProof * proof, guint32 r1);
static guint32 arm_proof_run_code (ArmProof * proof, gconstpointer code,
    guint32 r1);
static void arm_proof_finalize (ArmProof * proof);
#endif

TESTCASE (add_rotated_imm_to_pc_should_load_pc_from_literal)
{
  const guint32 input[] = {
    GUINT32_TO_LE (0xe28fc600), /* add ip, pc, #0, #12 */
  };
  const arm_reg lent[] = { ARM_REG_R3, ARM_REG_R6 };

  SETUP_RELOCATOR_WITH (input);

  gum_arm_relocator_set_scratch_regs (&fixture->rl, lent,
      G_N_ELEMENTS (lent));

  gum_arm_relocator_read_one (&fixture->rl, NULL);
  g_assert_true (gum_arm_relocator_write_one (&fixture->rl));
  gum_arm_writer_flush (&fixture->aw);

  g_assert_cmpuint (count_output_words (fixture, 0xffffffff, 0xe08cc003), ==,
      1); /* add ip, ip, r3 */
  g_assert_cmpuint (count_output_words (fixture, 0xfffff000, 0xe28cc000), ==,
      0); /* add ip, ip, #x */
  g_assert_cmpuint (count_output_literals (fixture, 2048 + 8), ==, 1);
  g_assert_cmphex (gum_arm_relocator_get_clobbered_regs (&fixture->rl), ==,
      1 << 3);
}

TESTCASE (add_reg_to_pc_in_place_should_load_pc_from_literal)
{
  const guint32 input[] = {
    GUINT32_TO_LE (0xe08f3003), /* add r3, pc, r3 */
  };
  const arm_reg lent[] = { ARM_REG_R3, ARM_REG_R6 };

  SETUP_RELOCATOR_WITH (input);

  gum_arm_relocator_set_scratch_regs (&fixture->rl, lent,
      G_N_ELEMENTS (lent));

  gum_arm_relocator_read_one (&fixture->rl, NULL);
  g_assert_true (gum_arm_relocator_write_one (&fixture->rl));
  gum_arm_writer_flush (&fixture->aw);

  g_assert_cmpuint (count_output_words (fixture, 0xffffffff, 0xe0833006), ==,
      1); /* add r3, r3, r6 */
  g_assert_cmpuint (count_output_words (fixture, 0xfffff000, 0xe2833000), ==,
      0); /* add r3, r3, #x */
  g_assert_cmpuint (count_output_literals (fixture, 2048 + 8), ==, 1);
  g_assert_cmphex (gum_arm_relocator_get_clobbered_regs (&fixture->rl), ==,
      1 << 6);
}

TESTCASE (pc_relative_ldr_positive_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_LDR,
    { 0xe59f3028 }, 1,          /* ldr r3, [pc, #0x28] */
    {
      0xe59f3000,               /* ldr r3, [pc, #0]  */
      0xe5933000,               /* ldr r3, [r3]      */
      0xffffffff                /* <calculated PC    */
                                /*  goes here>       */
    }, 3,
    2, 0x28,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_ldr_negative_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_LDR,
    { 0xe51f3028 }, 1,          /* ldr r3, [pc, -#0x28] */
    {
      0xe59f3000,               /* ldr r3, [pc, #0]  */
      0xe5933000,               /* ldr r3, [r3]      */
      0xffffffff                /* <calculated PC    */
                                /*  goes here>       */
    }, 3,
    2, -0x28,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_ldr_reg_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_LDR,
    { 0xe79f3003 }, 1,          /* ldr r3, [pc, r3] */
    {
      0xe2833c08,               /* add r3, r3, <0x08 >>> 0xc*2> */
      0xe2833008,               /* add r3, r3, #8               */
      0xe5933000,               /* ldr r3, [r3]                 */
    }, 3,
    -1, 0,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_ldr_reg_shift_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_LDR,
    { 0xe79f3103 }, 1,          /* ldr r3, [pc, r3, lsl #2] */
    {
      0xe1a03103,               /* lsl r3, r3, #2               */
      0xe2833c08,               /* add r3, r3, <0x08 >>> 0xc*2> */
      0xe2833008,               /* add r3, r3, #8               */
      0xe5933000,               /* ldr r3, [r3]                 */
    }, 4,
    -1, -1,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_ldr_reg_rrx_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_LDR,
    { 0xe79f0061 }, 1,          /* ldr r0, [pc, r1, rrx] */
    {
      0xe1a00061,               /* rrx r0, r1            */
      0xe2800c08,               /* add r0, r0, #8, #24   */
      0xe2800008,               /* add r0, r0, #8        */
      0xe5900000                /* ldr r0, [r0]          */
    }, 4,
    -1, -1,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_ldr_reg_negative_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_LDR,
    { 0xe71f0101 }, 1,          /* ldr r0, [pc, -r1, lsl #2] */
    {
      0xe1a00101,               /* lsl r0, r1, #2            */
      0xe2600000,               /* rsb r0, r0, #0            */
      0xe2800c08,               /* add r0, r0, #8, #24       */
      0xe2800008,               /* add r0, r0, #8            */
      0xe5900000                /* ldr r0, [r0]              */
    }, 5,
    -1, -1,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_ldr_into_pc_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_LDR,
    { 0xe59ff004 }, 1,          /* ldr pc, [pc, #4] */
    {
      0xe92d8001,               /* push {r0, pc}      */
      0xe59f0008,               /* ldr r0, [pc, #0x8] */
      0xe5900000,               /* ldr r0, [r0]       */
      0xe58d0004,               /* str r0, [sp, #4]   */
      0xe8bd8001,               /* pop {r0, pc}       */
      0xffffffff                /* <calculated PC     */
                                /*  goes here>        */
    }, 6,
    5, 4,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_ldr_into_pc_with_shift_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_LDR,
    { 0xe79ff103 }, 1,          /* ldr pc, [pc, r3, lsl #2] */
    {
      0xe92d8008,               /* push {r3, pc}       */
      0xe1a03103,               /* lsl r3, r3, #2      */
      0xe2833c08,               /* add r3, r3, #8, #24 */
      0xe2833008,               /* add r3, r3, #8      */
      0xe5933000,               /* ldr r3, [r3]        */
      0xe58d3004,               /* str r3, [sp, #4]    */
      0xe8bd8008,               /* pop {r3, pc}        */
    }, 7,
    -1, -1,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_ldr_into_pc_with_sp_index_should_see_original_sp)
{
  BranchScenario bs = {
    ARM_INS_LDR,
    { 0xe79ff00d }, 1,          /* ldr pc, [pc, sp]    */
    {
      0xe92d8001,               /* push {r0, pc}       */
      0xe28d0008,               /* add r0, sp, #8      */
      0xe2800c08,               /* add r0, r0, #8, #24 */
      0xe2800008,               /* add r0, r0, #8      */
      0xe5900000,               /* ldr r0, [r0]        */
      0xe58d0004,               /* str r0, [sp, #4]    */
      0xe8bd8001                /* pop {r0, pc}        */
    }, 7,
    -1, -1,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_ldr_into_sp_should_not_load_address_into_sp)
{
  BranchScenario bs = {
    ARM_INS_LDR,
    { 0xe59fd008 }, 1,          /* ldr sp, [pc, #8]   */
    {
      0xe92d8001,               /* push {r0, pc}      */
      0xe59f000c,               /* ldr r0, [pc, #0xc] */
      0xe5900000,               /* ldr r0, [r0]       */
      0xe58d0004,               /* str r0, [sp, #4]   */
      0xe8bd0001,               /* pop {r0}           */
      0xe59dd000,               /* ldr sp, [sp]       */
      0xffffffff                /* <calculated PC     */
                                /*  goes here>        */
    }, 7,
    6, 8,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_vldr_positive_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_VLDR,
    { 0xed9f7b55 }, 1,          /* vldr d7, [pc, #0x154] */
    {
      0xe92d0001,               /* push {r0}             */
      0xe59f0004,               /* ldr r0, [pc, #4]      */
      0xed907b00,               /* vldr d7, [r0]         */
      0xe8bd0001,               /* pop {r0}              */
      0xffffffff                /* <calculated PC        */
                                /*  goes here>           */
    }, 5,
    4, 0x154,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_vldr_negative_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_VLDR,
    { 0xed5f0a02 }, 1,          /* vldr s1, [pc, #-8]    */
    {
      0xe92d0001,               /* push {r0}             */
      0xe59f0004,               /* ldr r0, [pc, #4]      */
      0xedd00a00,               /* vldr s1, [r0]         */
      0xe8bd0001,               /* pop {r0}              */
      0xffffffff                /* <calculated PC        */
                                /*  goes here>           */
    }, 5,
    4, -8,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_vldr_cond_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_VLDR,
    { 0x1d9f7b55 }, 1,          /* vldrne d7, [pc, #0x154] */
    {
      0x1a000000,               /* bne taken             */
      0xea000003,               /* b not_taken           */
                                /* taken:                */
      0xe92d0001,               /* push {r0}             */
      0xe59f0004,               /* ldr r0, [pc, #4]      */
      0xed907b00,               /* vldr d7, [r0]         */
      0xe8bd0001,               /* pop {r0}              */
                                /* not_taken:            */
      0xffffffff                /* <calculated PC        */
                                /*  goes here>           */
    }, 7,
    6, 0x154,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_ldr_cond_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_LDR,
    { 0x059f20bc }, 1,          /* ldreq r2, [pc, #0xbc] */
    {
      0x0a000000,               /* beq taken             */
      0xea000001,               /* b not_taken           */
                                /* taken:                */
      0xe59f2000,               /* ldr r2, [pc, #0]      */
      0xe5922000,               /* ldr r2, [r2]          */
                                /* not_taken:            */
      0xffffffff                /* <calculated PC        */
                                /*  goes here>           */
    }, 5,
    4, 0xbc,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_ldr_reg_cond_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_LDR,
    { 0x079f2002 }, 1,          /* ldreq r2, [pc, r2]    */
    {
      0x0a000000,               /* beq taken             */
      0xea000002,               /* b not_taken           */
                                /* taken:                */
      0xe2822c08,               /* add r2, r2, <0x08 >>> 0xc*2> */
      0xe2822008,               /* add r2, r2, #8        */
      0xe5922000,               /* ldr r2, [r2]          */
                                /* not_taken:            */
    }, 5,
    -1, 0,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_ldrh_positive_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_LDRH,
    { 0xe1df32b8 }, 1,          /* ldrh r3, [pc, #0x28] */
    {
      0xe59f3000,               /* ldr r3, [pc, #0]     */
      0xe1d330b0,               /* ldrh r3, [r3]        */
      0xffffffff                /* <calculated PC       */
                                /*  goes here>          */
    }, 3,
    2, 0x28,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_ldrh_negative_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_LDRH,
    { 0xe15f32b8 }, 1,          /* ldrh r3, [pc, #-0x28] */
    {
      0xe59f3000,               /* ldr r3, [pc, #0]      */
      0xe1d330b0,               /* ldrh r3, [r3]         */
      0xffffffff                /* <calculated PC        */
                                /*  goes here>           */
    }, 3,
    2, -0x28,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_ldrh_reg_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_LDRH,
    { 0xe19f30b3 }, 1,          /* ldrh r3, [pc, r3]            */
    {
      0xe2833c08,               /* add r3, r3, <0x08 >>> 0xc*2> */
      0xe2833008,               /* add r3, r3, #8               */
      0xe1d330b0,               /* ldrh r3, [r3]                */
    }, 3,
    -1, 0,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_ldrh_reg_negative_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_LDRH,
    { 0xe11f00b1 }, 1,          /* ldrh r0, [pc, -r1]  */
    {
      0xe1a00001,               /* mov r0, r1          */
      0xe2600000,               /* rsb r0, r0, #0      */
      0xe2800c08,               /* add r0, r0, #8, #24 */
      0xe2800008,               /* add r0, r0, #8      */
      0xe1d000b0                /* ldrh r0, [r0]       */
    }, 5,
    -1, -1,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_ldrh_cond_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_LDRH,
    { 0x11df30b4 }, 1,          /* ldrhne r3, [pc, #4] */
    {
      0x1a000000,               /* bne taken           */
      0xea000001,               /* b not_taken         */
                                /* taken:              */
      0xe59f3000,               /* ldr r3, [pc, #0]    */
      0xe1d330b0,               /* ldrh r3, [r3]       */
                                /* not_taken:          */
      0xffffffff                /* <calculated PC      */
                                /*  goes here>         */
    }, 5,
    4, 4,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_str_reg_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_STR,
    { 0xe78f1002 }, 1,          /* str r1, [pc, r2]             */
    {
      0xe92d0001,               /* push {r0}                    */
      0xe1a00002,               /* mov r0, r2                   */
      0xe2800c08,               /* add r0, r0, <0x08 >>> 0xc*2> */
      0xe2800008,               /* add r0, r0, #8               */
      0xe5801000,               /* str r1, [r0]                 */
      0xe8bd0001,               /* pop {r0}                     */
    }, 6,
    -1, 0,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_str_reg_shift_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_STR,
    { 0xe78f1102 }, 1,          /* str r1, [pc, r2, lsl #2]     */
    {
      0xe92d0001,               /* push {r0}                    */
      0xe1a00102,               /* lsl r0, r2, #2               */
      0xe2800c08,               /* add r0, r0, <0x08 >>> 0xc*2> */
      0xe2800008,               /* add r0, r0, #8               */
      0xe5801000,               /* str r1, [r0]                 */
      0xe8bd0001,               /* pop {r0}                     */
    }, 6,
    -1, 0,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_str_reg_rrx_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_STR,
    { 0xe78f1062 }, 1,          /* str r1, [pc, r2, rrx] */
    {
      0xe92d0001,               /* push {r0}             */
      0xe1a00062,               /* rrx r0, r2            */
      0xe2800c08,               /* add r0, r0, #8, #24   */
      0xe2800008,               /* add r0, r0, #8        */
      0xe5801000,               /* str r1, [r0]          */
      0xe8bd0001                /* pop {r0}              */
    }, 6,
    -1, -1,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_str_reg_negative_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_STR,
    { 0xe70f1002 }, 1,          /* str r1, [pc, -r2]            */
    {
      0xe92d0001,               /* push {r0}                    */
      0xe1a00002,               /* mov r0, r2                   */
      0xe2600000,               /* rsb r0, r0, #0               */
      0xe2800c08,               /* add r0, r0, <0x08 >>> 0xc*2> */
      0xe2800008,               /* add r0, r0, #8               */
      0xe5801000,               /* str r1, [r0]                 */
      0xe8bd0001,               /* pop {r0}                     */
    }, 7,
    -1, 0,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_str_reg_should_avoid_operands_for_scratch)
{
  BranchScenario bs = {
    ARM_INS_STR,
    { 0xe78f0001 }, 1,          /* str r0, [pc, r1]             */
    {
      0xe92d0004,               /* push {r2}                    */
      0xe1a02001,               /* mov r2, r1                   */
      0xe2822c08,               /* add r2, r2, <0x08 >>> 0xc*2> */
      0xe2822008,               /* add r2, r2, #8               */
      0xe5820000,               /* str r0, [r2]                 */
      0xe8bd0004,               /* pop {r2}                     */
    }, 6,
    -1, 0,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_str_imm_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_STR,
    { 0xe50f1008 }, 1,          /* str r1, [pc, #-8] */
    {
      0xe92d0001,               /* push {r0}         */
      0xe59f0004,               /* ldr r0, [pc, #4]  */
      0xe5801000,               /* str r1, [r0]      */
      0xe8bd0001,               /* pop {r0}          */
      0xffffffff                /* <calculated PC    */
                                /*  goes here>       */
    }, 5,
    4, -8,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_str_cond_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_STR,
    { 0x078f1002 }, 1,          /* streq r1, [pc, r2]           */
    {
      0x0a000000,               /* beq taken                    */
      0xea000005,               /* b not_taken                  */
                                /* taken:                       */
      0xe92d0001,               /* push {r0}                    */
      0xe1a00002,               /* mov r0, r2                   */
      0xe2800c08,               /* add r0, r0, <0x08 >>> 0xc*2> */
      0xe2800008,               /* add r0, r0, #8               */
      0xe5801000,               /* str r1, [r0]                 */
      0xe8bd0001,               /* pop {r0}                     */
                                /* not_taken:                   */
    }, 8,
    -1, 0,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_str_with_sp_index_should_see_original_sp)
{
  BranchScenario bs = {
    ARM_INS_STR,
    { 0xe78f110d }, 1,          /* str r1, [pc, sp, lsl #2]     */
    {
      0xe92d0001,               /* push {r0}                    */
      0xe28d0004,               /* add r0, sp, #4               */
      0xe1a00100,               /* lsl r0, r0, #2               */
      0xe2800c08,               /* add r0, r0, <0x08 >>> 0xc*2> */
      0xe2800008,               /* add r0, r0, #8               */
      0xe5801000,               /* str r1, [r0]                 */
      0xe8bd0001,               /* pop {r0}                     */
    }, 7,
    -1, 0,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_str_of_sp_should_store_original_sp)
{
  BranchScenario bs = {
    ARM_INS_STR,
    { 0xe78fd002 }, 1,          /* str sp, [pc, r2]             */
    {
      0xe92d0003,               /* push {r0, r1}                */
      0xe1a00002,               /* mov r0, r2                   */
      0xe2800c08,               /* add r0, r0, <0x08 >>> 0xc*2> */
      0xe2800008,               /* add r0, r0, #8               */
      0xe28d1008,               /* add r1, sp, #8               */
      0xe5801000,               /* str r1, [r0]                 */
      0xe8bd0003,               /* pop {r0, r1}                 */
    }, 7,
    -1, 0,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_str_of_sp_with_sp_index_should_see_original_sp)
{
  BranchScenario bs = {
    ARM_INS_STR,
    { 0xe78fd00d }, 1,          /* str sp, [pc, sp]             */
    {
      0xe92d0003,               /* push {r0, r1}                */
      0xe28d0008,               /* add r0, sp, #8               */
      0xe2800c08,               /* add r0, r0, <0x08 >>> 0xc*2> */
      0xe2800008,               /* add r0, r0, #8               */
      0xe28d1008,               /* add r1, sp, #8               */
      0xe5801000,               /* str r1, [r0]                 */
      0xe8bd0003,               /* pop {r0, r1}                 */
    }, 7,
    -1, 0,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_str_of_pc_should_store_original_pc)
{
  BranchScenario bs = {
    ARM_INS_STR,
    { 0xe78ff002 }, 1,          /* str pc, [pc, r2]             */
    {
      0xe92d0003,               /* push {r0, r1}                */
      0xe1a00002,               /* mov r0, r2                   */
      0xe2800c08,               /* add r0, r0, <0x08 >>> 0xc*2> */
      0xe2800008,               /* add r0, r0, #8               */
      0xe59f1004,               /* ldr r1, [pc, #4]             */
      0xe5801000,               /* str r1, [r0]                 */
      0xe8bd0003,               /* pop {r0, r1}                 */
      0xffffffff                /* <calculated PC               */
                                /*  goes here>                  */
    }, 8,
    7, 0,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_str_with_pc_index_should_be_copied)
{
  BranchScenario bs = {
    ARM_INS_STR,
    { 0xe78f100f }, 1,          /* str r1, [pc, pc] */
    {
      0xe78f100f,               /* str r1, [pc, pc] */
    }, 1,
    -1, 0,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (push_with_pc_should_store_original_pc)
{
  BranchScenario bs = {
    ARM_INS_PUSH,
    { 0xe92d8002 }, 1,          /* push {r1, pc}    */
    {
      0xe92d8002,               /* push {r1, pc}    */
      0xe92d0001,               /* push {r0}        */
      0xe59f0004,               /* ldr r0, [pc, #4] */
      0xe58d0008,               /* str r0, [sp, #8] */
      0xe8bd0001,               /* pop {r0}         */
      0xffffffff                /* <calculated PC   */
                                /*  goes here>      */
    }, 6,
    5, 0,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (stm_with_pc_should_store_original_pc)
{
  BranchScenario bs = {
    ARM_INS_STM,
    { 0xe8828002 }, 1,          /* stm r2, {r1, pc} */
    {
      0xe8828002,               /* stm r2, {r1, pc} */
      0xe92d0001,               /* push {r0}        */
      0xe59f0004,               /* ldr r0, [pc, #4] */
      0xe5820004,               /* str r0, [r2, #4] */
      0xe8bd0001,               /* pop {r0}         */
      0xffffffff                /* <calculated PC   */
                                /*  goes here>      */
    }, 6,
    5, 0,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (stmda_with_pc_should_avoid_base_for_scratch)
{
  BranchScenario bs = {
    ARM_INS_STMDA,
    { 0xe8008002 }, 1,          /* stmda r0, {r1, pc} */
    {
      0xe8008002,               /* stmda r0, {r1, pc} */
      0xe92d0002,               /* push {r1}          */
      0xe59f1004,               /* ldr r1, [pc, #4]   */
      0xe5801000,               /* str r1, [r0]       */
      0xe8bd0002,               /* pop {r1}           */
      0xffffffff                /* <calculated PC     */
                                /*  goes here>        */
    }, 6,
    5, 0,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (stmdb_sp_with_pc_should_keep_stored_words)
{
  BranchScenario bs = {
    ARM_INS_STMDB,
    { 0xe90d8002 }, 1,          /* stmdb sp, {r1, pc} */
    {
      0xe90d8002,               /* stmdb sp, {r1, pc} */
      0xe24dd008,               /* sub sp, sp, #8     */
      0xe92d0001,               /* push {r0}          */
      0xe59f0008,               /* ldr r0, [pc, #8]   */
      0xe58d0008,               /* str r0, [sp, #8]   */
      0xe8bd0001,               /* pop {r0}           */
      0xe28dd008,               /* add sp, sp, #8     */
      0xffffffff                /* <calculated PC     */
                                /*  goes here>        */
    }, 8,
    7, 0,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (push_cond_with_pc_should_store_original_pc)
{
  BranchScenario bs = {
    ARM_INS_PUSH,
    { 0x192d8002 }, 1,          /* pushne {r1, pc}  */
    {
      0x1a000000,               /* bne taken        */
      0xea000004,               /* b not_taken      */
      0xe92d8002,               /* push {r1, pc}    */
      0xe92d0001,               /* push {r0}        */
      0xe59f0004,               /* ldr r0, [pc, #4] */
      0xe58d0008,               /* str r0, [sp, #8] */
      0xe8bd0001,               /* pop {r0}         */
      0xffffffff                /* <calculated PC   */
                                /*  goes here>      */
    }, 8,
    7, 0,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_mov_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_MOV,
    { 0xe1a0e00f }, 1,          /* mov lr, pc        */
    {
      0xe51fe004,               /* ldr lr, [pc, #-4] */
      0xffffffff                /* <calculated PC    */
                                /*  goes here>       */
    }, 2,
    1, 0,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_add_with_pc_on_lhs_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_ADD,
    { 0xe08f3003 }, 1,          /* add r3, pc, r3   */
    {
      0xe2833c08,               /* add r3, r3, <0xXX >>> 0xc*2> */
      0xe2833008,               /* add r3, r3, 0xXX             */
    }, 2,
    -1, -1,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_add_with_pc_on_rhs_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_ADD,
    { 0xe08cc00f }, 1,          /* add ip, ip, pc               */
    {
      0xe28ccc08,               /* add ip, ip, <0xXX >>> 0xc*2> */
      0xe28cc008,               /* add ip, ip, 0xXX             */
    }, 2,
    -1, -1,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_add_lsl_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_ADD,
    { 0xe08ff101 }, 1,          /* add pc, pc, r1 lsl #2  */
    {
      0xe92d8002,               /* push {r1, pc}                */
      0xe1a01101,               /* mov r1, r1, lsl #2           */
      0xe2811c08,               /* add r1, r1, <0xXX >>> 0xc*2> */
      0xe2811008,               /* add r1, r1, 0xXX             */
      0xe58d1004,               /* str r1, [sp, #4]             */
      0xe8bd8002,               /* pop {r1, pc}                 */
    }, 6,
    -1, -1,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_add_rrx_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_ADD,
    { 0xe08f3061 }, 1,          /* add r3, pc, r1, rrx */
    {
      0xe2813000,               /* add r3, r1, #0      */
      0xe1a03063,               /* rrx r3, r3          */
      0xe2833c08,               /* add r3, r3, #8, #24 */
      0xe2833008                /* add r3, r3, #8      */
    }, 4,
    -1, -1,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_add_imm_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_ADD,
    { 0xe28f3008 }, 1,          /* add r3, pc, #8   */
    {
      0xe59f3000,               /* ldr r3, [pc]     */
      0xe2833008,               /* add r3, r3, 0xXX */
      0xffffffff                /* <calculated PC   */
                                /*  goes here>      */
    }, 3,
    2, 0,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_add_imm_ror_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_ADD,
    { 0xe28fc604 }, 1,               /* add ip, pc, #4, #12          */
    {
      0xe59fc008,                    /* ldr ip, [pc, #8]             */
      0xe1a0c66c,                    /* ror ip, ip, #0xc             */
      0xe28ccc08,                    /* add ip, ip, <0xXX >>> 0xc*2> */
      0xe28cc008,                    /* add ip, ip, 0xXX             */
      GUINT32_FROM_LE (0x00000004),  /* #4                           */
    }, 5,
    -1, 0,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_add_with_two_registers_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_ADD,
    { 0xe08f9004 }, 1,          /* add sb, pc, r4 */
    {
      0xe59f9000,               /* ldr sb, [pc]   */
      0xe0899004,               /* add sb, sb, r4 */
      0xffffffff                /* <calculated PC */
                                /*  goes here>    */
    }, 3,
    2, 0,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_add_into_pc_with_sp_should_see_original_sp)
{
  BranchScenario bs = {
    ARM_INS_ADD,
    { 0xe08ff00d }, 1,          /* add pc, pc, sp      */
    {
      0xe92d8001,               /* push {r0, pc}       */
      0xe28d0008,               /* add r0, sp, #8      */
      0xe2800c08,               /* add r0, r0, #8, #24 */
      0xe2800008,               /* add r0, r0, #8      */
      0xe58d0004,               /* str r0, [sp, #4]    */
      0xe8bd8001                /* pop {r0, pc}        */
    }, 6,
    -1, -1,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_add_into_pc_should_keep_rm)
{
  BranchScenario bs = {
    ARM_INS_ADD,
    { 0xe08ff001 }, 1,          /* add pc, pc, r1      */
    {
      0xe92d8002,               /* push {r1, pc}       */
      0xe2811c08,               /* add r1, r1, #8, #24 */
      0xe2811008,               /* add r1, r1, #8      */
      0xe58d1004,               /* str r1, [sp, #4]    */
      0xe8bd8002                /* pop {r1, pc}        */
    }, 5,
    -1, -1,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_add_pc_pc_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_ADD,
    { 0xe08f300f }, 1,          /* add r3, pc, pc      */
    {
      0xe59f3004,               /* ldr r3, [pc, #4]    */
      0xe2833c08,               /* add r3, r3, #8, #24 */
      0xe2833008,               /* add r3, r3, #8      */
      0xffffffff                /* <calculated PC      */
                                /*  goes here>         */
    }, 4,
    3, 0,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_add_into_sp_should_not_compute_in_sp)
{
  BranchScenario bs = {
    ARM_INS_ADD,
    { 0xe08fd001 }, 1,          /* add sp, pc, r1      */
    {
      0xe92d8002,               /* push {r1, pc}       */
      0xe2811c08,               /* add r1, r1, #8, #24 */
      0xe2811008,               /* add r1, r1, #8      */
      0xe58d1004,               /* str r1, [sp, #4]    */
      0xe8bd0002,               /* pop {r1}            */
      0xe59dd000                /* ldr sp, [sp]        */
    }, 6,
    -1, -1,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_sub_with_pc_on_lhs_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_SUB,
    { 0xe04f3003 }, 1,          /* sub r3, pc, r3               */
    {
      0xe2633000,               /* rsb r3, r3, #0               */
      0xe2833c08,               /* add r3, r3, <0xXX >>> 0xc*2> */
      0xe2833008,               /* add r3, r3, 0xXX             */
    }, 2,
    -1, -1,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_sub_with_pc_on_rhs_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_SUB,
    { 0xe04cc00f }, 1,          /* sub ip, ip, pc               */
    {
      0xe24ccc08,               /* sub ip, ip, <0xXX >>> 0xc*2> */
      0xe24cc008,               /* sub ip, ip, 0xXX             */
    }, 8,
    -1, -1,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_sub_imm_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_SUB,
    { 0xe24f3008 }, 1,          /* sub r3, pc, #8   */
    {
      0xe59f3000,               /* ldr r3, [pc]     */
      0xe2433008,               /* sub r3, r3, 0xXX */
      0xffffffff                /* <calculated PC   */
                                /*  goes here>      */
    }, 3,
    2, 0,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_sub_pc_pc_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_SUB,
    { 0xe04ff00f }, 1,          /* sub pc, pc, pc   */
    {
      0xe92d8001,               /* push {r0, pc}    */
      0xe0400000,               /* sub r0, r0, r0   */
      0xe58d0004,               /* str r0, [sp, #4] */
      0xe8bd8001,               /* pop {r0, pc}     */
    }, 4,
    -1, 0,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_sub_with_pc_on_lhs_and_dest_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_SUB,
    { 0xe04ff003 }, 1,          /* sub pc, pc, r3               */
    {
      0xe92d8008,               /* push {r3, pc}                */
      0xe2633000,               /* rsb r3, r3, #0               */
      0xe2833c08,               /* add r3, r3, <0xXX >>> 0xc*2> */
      0xe2833008,               /* add r3, r3, 0xXX             */
      0xe58d3004,               /* str r3, [sp, #4]             */
      0xe8bd8008,               /* pop {r3, pc}                 */
    }, 6,
    -1, -1,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_sub_with_pc_on_rhs_and_dest_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_SUB,
    { 0xe04cf00f }, 1,          /* sub pc, ip, pc      */
    {
      0xe92d8001,               /* push {r0, pc}       */
      0xe1a0000c,               /* mov r0, ip          */
      0xe2400c08,               /* sub r0, r0, #8, #24 */
      0xe2400008,               /* sub r0, r0, #8      */
      0xe58d0004,               /* str r0, [sp, #4]    */
      0xe8bd8001                /* pop {r0, pc}        */
    }, 6,
    -1, -1,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_sub_pc_pc_imm_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_SUB,
    { 0xe24ff00c }, 1,          /* sub pc, pc, #12  */
    {
      0xe92d8001,               /* push {r0, pc}    */
      0xe59f0008,               /* ldr r0, [pc, #8] */
      0xe240000c,               /* sub r0, r0, #0xc */
      0xe58d0004,               /* str r0, [sp, #4] */
      0xe8bd8001,               /* pop {r0, pc}     */
      0xffffffff                /* <calculated PC   */
                                /*  goes here>      */
    }, 6,
    5, 0,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_sub_rd_pc_rm_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_SUB,
    { 0xe04f300c }, 1,          /* sub r3, pc, ip      */
    {
      0xe1a0300c,               /* mov r3, ip          */
      0xe2633000,               /* rsb r3, r3, #0      */
      0xe2833c08,               /* add r3, r3, #8, #24 */
      0xe2833008                /* add r3, r3, #8      */
    }, 4,
    -1, -1,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_sub_rd_rn_pc_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_SUB,
    { 0xe04c300f }, 1,          /* sub r3, ip, pc      */
    {
      0xe1a0300c,               /* mov r3, ip          */
      0xe2433c08,               /* sub r3, r3, #8, #24 */
      0xe2433008                /* sub r3, r3, #8      */
    }, 3,
    -1, -1,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_sub_pc_shift_imm_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_SUB,
    { 0xe24ff27f }, 1,          /* sub pc, pc, #127, #4 */
    {
      0xe92d8001,               /* push {r0, pc}        */
      0xe59f000c,               /* ldr r0, [pc, #0xc]   */
      0xe24004f0,               /* sub r0, r0, #240, #8 */
      0xe2400007,               /* sub r0, r0, #7       */
      0xe58d0004,               /* str r0, [sp, #4]     */
      0xe8bd8001,               /* pop {r0, pc}         */
      0xffffffff                /* <calculated PC       */
                                /*  goes here>          */
    }, 7,
    6, 0,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_sub_shift_imm_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_SUB,
    { 0xe24f327f }, 1,          /* sub r3, pc, #127, #4 */
    {
      0xe59f3004,               /* ldr r3, [pc, #4]     */
      0xe24334f0,               /* sub r3, r3, #240, #8 */
      0xe2433007,               /* sub r3, r3, #7       */
      0xffffffff                /* <calculated PC       */
                                /*  goes here>          */
    }, 4,
    3, 0,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_sub_pc_shift_reg_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_SUB,
    { 0xe04ff101 }, 1,          /* sub pc, pc, r1, lsl #2       */
    {
      0xe92d8002,               /* push {r1, pc}                */
      0xe1a01101,               /* lsl r1, r1, #2               */
      0xe2611000,               /* rsb r1, r1, #0               */
      0xe2811c08,               /* add r1, r1, <0xXX >>> 0xc*2> */
      0xe2811008,               /* add r1, r1, 0xXX             */
      0xe58d1004,               /* str r1, [sp, #4]             */
      0xe8bd8002,               /* pop {r1, pc}                 */
    }, 7,
    -1, -1,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_sub_shift_reg_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_SUB,
    { 0xe04f3101 }, 1,          /* sub r3, pc, r1, lsl #2 */
    {
      0xe1a03101,               /* lsl r3, r1, #2         */
      0xe2633000,               /* rsb r3, r3, #0         */
      0xe2833c08,               /* add r3, r3, #8, #24    */
      0xe2833008                /* add r3, r3, #8         */
    }, 4,
    -1, -1,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_sub_rrx_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_SUB,
    { 0xe04f3061 }, 1,          /* sub r3, pc, r1, rrx */
    {
      0xe1a03061,               /* rrx r3, r1          */
      0xe2633000,               /* rsb r3, r3, #0      */
      0xe2833c08,               /* add r3, r3, #8, #24 */
      0xe2833008                /* add r3, r3, #8      */
    }, 4,
    -1, -1,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_sub_into_pc_with_sp_should_see_original_sp)
{
  BranchScenario bs = {
    ARM_INS_SUB,
    { 0xe04ff00d }, 1,          /* sub pc, pc, sp      */
    {
      0xe92d8001,               /* push {r0, pc}       */
      0xe28d0008,               /* add r0, sp, #8      */
      0xe2600000,               /* rsb r0, r0, #0      */
      0xe2800c08,               /* add r0, r0, #8, #24 */
      0xe2800008,               /* add r0, r0, #8      */
      0xe58d0004,               /* str r0, [sp, #4]    */
      0xe8bd8001                /* pop {r0, pc}        */
    }, 7,
    -1, -1,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_sub_pc_from_sp_into_pc_should_see_original_sp)
{
  BranchScenario bs = {
    ARM_INS_SUB,
    { 0xe04df00f }, 1,          /* sub pc, sp, pc      */
    {
      0xe92d8001,               /* push {r0, pc}       */
      0xe28d0008,               /* add r0, sp, #8      */
      0xe2400c08,               /* sub r0, r0, #8, #24 */
      0xe2400008,               /* sub r0, r0, #8      */
      0xe58d0004,               /* str r0, [sp, #4]    */
      0xe8bd8001                /* pop {r0, pc}        */
    }, 6,
    -1, -1,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (pc_relative_sub_into_sp_should_not_compute_in_sp)
{
  BranchScenario bs = {
    ARM_INS_SUB,
    { 0xe04fd001 }, 1,          /* sub sp, pc, r1      */
    {
      0xe92d8002,               /* push {r1, pc}       */
      0xe2611000,               /* rsb r1, r1, #0      */
      0xe2811c08,               /* add r1, r1, #8, #24 */
      0xe2811008,               /* add r1, r1, #8      */
      0xe58d1004,               /* str r1, [sp, #4]    */
      0xe8bd0002,               /* pop {r1}            */
      0xe59dd000                /* ldr sp, [sp]        */
    }, 7,
    -1, -1,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (b_imm_a1_positive_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_B,
    { 0xea000001 }, 1,          /* b pc + 4          */
    {
      0xe51ff004,               /* ldr pc, [pc, #-4] */
      0xffffffff                /* <calculated PC    */
                                /*  goes here>       */
    }, 2,
    1, 4,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (b_imm_a1_negative_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_B,
    { 0xeaffffff }, 1,          /* b pc - 4          */
    {
      0xe51ff004,               /* ldr pc, [pc, #-4] */
      0xffffffff                /* <calculated PC    */
                                /*  goes here>       */
    }, 2,
    1, -4,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (bx_pc_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_BX,
    { 0xe12fff1f }, 1,          /* bx pc             */
    {
      0xe51ff004,               /* ldr pc, [pc, #-4] */
      0xffffffff                /* <calculated PC    */
                                /*  goes here>       */
    }, 2,
    1, 0,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (bx_cond_pc_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_BX,
    { 0x112fff1f }, 1,          /* bxne pc           */
    {
      0x1a000000,               /* bne taken         */
      0xea000000,               /* b not_taken       */
                                /* taken:            */
      0xe51ff004,               /* ldr pc, [pc, #-4] */
                                /* not_taken:        */
      0xffffffff                /* <calculated PC    */
                                /*  goes here>       */
    }, 4,
    3, 0,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (b_cond_imm_a1_positive_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_B,
    { 0x1a000001 }, 1,          /* bne pc + 4           */
    {
      0x1a000000,               /* bne is_true          */
      0xea000000,               /* b   is_false         */
      0xe51ff004,               /* ldr pc, [pc, #-4]    */
      0xffffffff                /* <calculated PC       */
                                /*  goes here>          */
    }, 4,
    3, 4,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (b_cond_imm_a1_negative_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_B,
    { 0x1affffff }, 1,          /* bne pc - 4           */
    {
      0x1a000000,               /* bne is_true          */
      0xea000000,               /* b   is_false         */
      0xe51ff004,               /* ldr pc, [pc, #-4]    */
      0xffffffff                /* <calculated PC       */
                                /*  goes here>          */
    }, 4,
    3, -4,
    -1, -1
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (bl_imm_a1_positive_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_BL,
    { 0xeb000001 }, 1,          /* bl pc + 4         */
    {
      0xe59fe000,               /* ldr lr, [pc, #0]  */
      0xe59ff000,               /* ldr pc, [pc, #0]  */
      0xffffffff,               /* <calculated LR    */
                                /*  goes here>       */
      0xffffffff                /* <calculated PC    */
                                /*  goes here>       */
    }, 4,
    3, 4,
    2, 2
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (bl_imm_a1_negative_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_BL,
    { 0xebffffff }, 1,          /* bl pc - 4         */
    {
      0xe59fe000,               /* ldr lr, [pc, #0]  */
      0xe59ff000,               /* ldr pc, [pc, #0]  */
      0xffffffff,               /* <calculated LR    */
                                /*  goes here>       */
      0xffffffff                /* <calculated PC    */
                                /*  goes here>       */
    }, 4,
    3, -4,
    2, 2
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (bl_cond_imm_a1_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_BL,
    { 0x1b000001 }, 1,          /* blne pc + 4       */
    {
      0x1a000000,               /* bne is_true       */
      0xea000001,               /* b   is_false      */
      0xe59fe000,               /* ldr lr, [pc, #0]  */
      0xe59ff000,               /* ldr pc, [pc, #0]  */
      0xffffffff,               /* <calculated LR    */
                                /*  goes here>       */
      0xffffffff                /* <calculated PC    */
                                /*  goes here>       */
    }, 6,
    5, 4,
    4, 4
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (blx_imm_a2_positive_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_BLX,
    { 0xfb000001 }, 1,          /* blx pc + 6        */
    {
      0xe59fe000,               /* ldr lr, [pc, #0]  */
      0xe59ff000,               /* ldr pc, [pc, #0]  */
      0xffffffff,               /* <calculated LR    */
                                /*  goes here>       */
      0xffffffff                /* <calculated PC    */
                                /*  goes here>       */
    }, 4,
    3, 7,
    2, 2
  };
  branch_scenario_execute (&bs, fixture);
}

TESTCASE (blx_imm_a2_negative_should_be_rewritten)
{
  BranchScenario bs = {
    ARM_INS_BLX,
    { 0xfaffffff }, 1,          /* blx pc - 4        */
    {
      0xe59fe000,               /* ldr lr, [pc, #0]  */
      0xe59ff000,               /* ldr pc, [pc, #0]  */
      0xffffffff,               /* <calculated LR    */
                                /*  goes here>       */
      0xffffffff                /* <calculated PC    */
                                /*  goes here>       */
    }, 4,
    3, -3,
    2, 2
  };
  branch_scenario_execute (&bs, fixture);
}

#ifdef HAVE_ARM

TESTCASE (relocated_str_with_sp_index_should_match_native)
{
  assert_relocated_str_matches_native (fixture, 0xe78f100d, STR_INDEX_SP);
}

TESTCASE (relocated_str_of_sp_should_match_native)
{
  assert_relocated_str_matches_native (fixture, 0xe78fd002, STR_INDEX_R2);
}

TESTCASE (relocated_str_of_sp_with_sp_index_should_match_native)
{
  assert_relocated_str_matches_native (fixture, 0xe78fd00d, STR_INDEX_SP);
}

TESTCASE (relocated_str_of_pc_should_match_native)
{
  assert_relocated_str_matches_native (fixture, 0xe78ff002, STR_INDEX_R2);
}

TESTCASE (relocated_ldr_into_pc_with_sp_index_should_match_native)
{
  ArmProof proof;

  arm_proof_init (&proof, fixture, 0xe79ff00d, PROOF_RESULT_LANDING, 0);
  arm_proof_store_at_sp_relative (&proof, PROOF_PC_PLUS_SP, proof.landing);
  g_assert_cmpuint (arm_proof_run (&proof, 0), ==, 1);
  arm_proof_finalize (&proof);
}

TESTCASE (relocated_ldr_into_sp_should_match_native)
{
  ArmProof proof;

  arm_proof_init (&proof, fixture, 0xe59fd008, PROOF_RESULT_SP, 0);
  g_assert_cmphex (arm_proof_run (&proof, 0), ==, 0x13371337);
  arm_proof_finalize (&proof);
}

TESTCASE (relocated_add_into_pc_with_sp_should_match_native)
{
  ArmProof proof;

  arm_proof_init (&proof, fixture, 0xe08ff00d, PROOF_RESULT_LANDING, 0);
  arm_proof_land_at_sp_relative (&proof, PROOF_PC_PLUS_SP);
  g_assert_cmpuint (arm_proof_run (&proof, 0), ==, 1);
  arm_proof_finalize (&proof);
}

TESTCASE (relocated_add_into_pc_should_match_native)
{
  ArmProof proof;

  arm_proof_init (&proof, fixture, 0xe08ff001, PROOF_RESULT_LANDING, 0);
  g_assert_cmpuint (arm_proof_run (&proof, proof.landing - proof.pc), ==, 1);
  arm_proof_finalize (&proof);
}

TESTCASE (relocated_add_pc_pc_should_match_native)
{
  ArmProof proof;

  arm_proof_init (&proof, fixture, 0xe08f300f, PROOF_RESULT_R3, 0);
  g_assert_cmphex (arm_proof_run (&proof, 0), ==, 2 * proof.pc);
  arm_proof_finalize (&proof);
}

TESTCASE (relocated_add_into_sp_should_match_native)
{
  ArmProof proof;

  arm_proof_init (&proof, fixture, 0xe08fd001, PROOF_RESULT_SP, 0);
  g_assert_cmphex (arm_proof_run (&proof, 0x1000), ==, proof.pc + 0x1000);
  arm_proof_finalize (&proof);
}

TESTCASE (relocated_sub_into_pc_with_sp_should_match_native)
{
  ArmProof proof;

  arm_proof_init (&proof, fixture, 0xe04ff00d, PROOF_RESULT_LANDING, 0);
  arm_proof_land_at_sp_relative (&proof, PROOF_PC_MINUS_SP);
  g_assert_cmpuint (arm_proof_run (&proof, 0), ==, 1);
  arm_proof_finalize (&proof);
}

TESTCASE (relocated_sub_pc_from_sp_into_pc_should_match_native)
{
  ArmProof proof;

  arm_proof_init (&proof, fixture, 0xe04df00f, PROOF_RESULT_LANDING, 0);
  arm_proof_land_at_sp_relative (&proof, PROOF_SP_MINUS_PC);
  g_assert_cmpuint (arm_proof_run (&proof, 0), ==, 1);
  arm_proof_finalize (&proof);
}

TESTCASE (relocated_sub_rm_from_pc_should_match_native)
{
  ArmProof proof;

  arm_proof_init (&proof, fixture, 0xe04f3001, PROOF_RESULT_R3, 0);
  g_assert_cmphex (arm_proof_run (&proof, 0x1000), ==, proof.pc - 0x1000);
  arm_proof_finalize (&proof);
}

TESTCASE (relocated_sub_pc_from_rn_should_match_native)
{
  ArmProof proof;

  arm_proof_init (&proof, fixture, 0xe041300f, PROOF_RESULT_R3, 0);
  g_assert_cmphex (arm_proof_run (&proof, 0x1000), ==, 0x1000 - proof.pc);
  arm_proof_finalize (&proof);
}

TESTCASE (relocated_sub_into_sp_should_match_native)
{
  ArmProof proof;

  arm_proof_init (&proof, fixture, 0xe04fd001, PROOF_RESULT_SP, 0);
  g_assert_cmphex (arm_proof_run (&proof, 0x1000), ==, proof.pc - 0x1000);
  arm_proof_finalize (&proof);
}

TESTCASE (relocated_ldr_with_rrx_index_should_match_native)
{
  ArmProof proof;

  arm_proof_init (&proof, fixture, 0xe79f3061, PROOF_RESULT_R3, 0);
  proof.flags = 0x20000000;
  arm_proof_store_at (&proof, proof.pc + 0x80000000 + 0x800, 0x13371337);
  g_assert_cmphex (arm_proof_run (&proof, 0x1000), ==, 0x13371337);
  arm_proof_finalize (&proof);
}

TESTCASE (relocated_add_with_rrx_should_match_native)
{
  ArmProof proof;

  arm_proof_init (&proof, fixture, 0xe08f3061, PROOF_RESULT_R3, 0);
  proof.flags = 0x20000000;
  g_assert_cmphex (arm_proof_run (&proof, 0x1000), ==,
      proof.pc + 0x80000800);
  arm_proof_finalize (&proof);
}

TESTCASE (relocated_add_rotated_imm_to_pc_should_match_native)
{
  ArmProof proof;

  arm_proof_init (&proof, fixture, 0xe28f3210, PROOF_RESULT_R3, 0);
  g_assert_cmphex (arm_proof_run (&proof, 0x1000), ==, proof.pc + 1);
  arm_proof_finalize (&proof);
}

TESTCASE (relocated_sub_with_rrx_should_match_native)
{
  ArmProof proof;

  arm_proof_init (&proof, fixture, 0xe04f3061, PROOF_RESULT_R3, 0);
  proof.flags = 0x20000000;
  g_assert_cmphex (arm_proof_run (&proof, 0x1000), ==,
      proof.pc - 0x80000800);
  arm_proof_finalize (&proof);
}

TESTCASE (relocated_ldr_with_negative_index_should_match_native)
{
  ArmProof proof;
  guint32 slot;

  arm_proof_init (&proof, fixture, 0xe71f3101, PROOF_RESULT_R3, 0);
  slot = arm_proof_store (&proof, 0x13371337);
  g_assert_cmphex (arm_proof_run (&proof, (proof.pc - slot) >> 2), ==,
      0x13371337);
  arm_proof_finalize (&proof);
}

TESTCASE (relocated_ldrh_with_negative_index_should_match_native)
{
  ArmProof proof;
  guint32 slot;

  arm_proof_init (&proof, fixture, 0xe11f30b1, PROOF_RESULT_R3, 0);
  slot = arm_proof_store (&proof, 0x13371337);
  g_assert_cmphex (arm_proof_run (&proof, proof.pc - slot), ==, 0x1337);
  arm_proof_finalize (&proof);
}

TESTCASE (relocated_push_with_pc_should_match_native)
{
  ArmProof proof;

  arm_proof_init (&proof, fixture, 0xe92d8002, PROOF_RESULT_STACK_WORD, 0);
  g_assert_cmphex (arm_proof_run (&proof, 0), ==, proof.pc);
  arm_proof_finalize (&proof);
}

TESTCASE (relocated_stmdb_sp_with_pc_should_match_native)
{
  ArmProof proof;

  arm_proof_init (&proof, fixture, 0xe90d8002, PROOF_RESULT_WORD_BELOW_STACK,
      0);
  g_assert_cmphex (arm_proof_run (&proof, 0), ==, proof.pc);
  arm_proof_finalize (&proof);
}

TESTCASE (relocated_stm_of_every_reg_should_match_native)
{
  const guint32 code[] = {
    GUINT32_TO_LE (0xe92d4ff0), /* push {r4-r11, lr}          */
    GUINT32_TO_LE (0xe1a0400d), /* mov r4, sp                 */
    GUINT32_TO_LE (0xe1a0d000), /* mov sp, r0                 */
    GUINT32_TO_LE (0xe88ddfff), /* stm sp, {r0-r12, lr, pc}   */
    GUINT32_TO_LE (0xe59d0038), /* ldr r0, [sp, #56]          */
    GUINT32_TO_LE (0xe1a0d004), /* mov sp, r4                 */
    GUINT32_TO_LE (0xe8bd8ff0), /* pop {r4-r11, pc}           */
  };
  const arm_reg lent[] = { ARM_REG_R3, ARM_REG_R6, ARM_REG_R9, ARM_REG_R11 };
  gsize page_size, i;
  guint32 * native, * relocated;
  guint8 * stack, * sp;
  guint32 (* run) (gpointer sp);
  guint32 native_result;

  page_size = gum_query_page_size ();

  native = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  memcpy (native, code, sizeof (code));
  gum_memory_mark_code (native, sizeof (code));

  relocated = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  gum_arm_writer_reset (&fixture->aw, relocated);
  gum_arm_relocator_init (&fixture->rl, native, &fixture->aw);
  gum_arm_relocator_set_scratch_regs (&fixture->rl, lent, G_N_ELEMENTS (lent));
  for (i = 0; i != G_N_ELEMENTS (code); i++)
    g_assert_cmpuint (gum_arm_relocator_read_one (&fixture->rl, NULL), !=, 0);
  gum_arm_relocator_write_all (&fixture->rl);
  gum_arm_writer_flush (&fixture->aw);
  gum_memory_mark_code (relocated, gum_arm_writer_offset (&fixture->aw));
  g_assert_cmphex (gum_arm_relocator_get_clobbered_regs (&fixture->rl), ==,
      1 << 3);

  stack = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  sp = stack + (page_size / 2);

  run = GUM_POINTER_TO_FUNCPTR (guint32 (*) (gpointer), native);
  native_result = run (sp);
  g_assert_cmphex (native_result, ==, GPOINTER_TO_SIZE (native) + (4 * 3) + 8);

  memset (stack, 0xa5, page_size);
  run = GUM_POINTER_TO_FUNCPTR (guint32 (*) (gpointer), relocated);
  g_assert_cmphex (run (sp), ==, native_result);
  for (i = 0; i != page_size / 2; i++)
    g_assert_cmphex (stack[i], ==, 0xa5);

  gum_memory_free (stack, page_size);
  gum_memory_free (relocated, page_size);
  gum_memory_free (native, page_size);
}

TESTCASE (relocated_bx_pc_should_match_native)
{
  const guint32 code[] = {
    GUINT32_TO_LE (0xe12fff1f), /* bx pc        */
    GUINT32_TO_LE (0xe3a00007), /* mov r0, #7   */
    GUINT32_TO_LE (0xe3a0002a), /* mov r0, #42  */
    GUINT32_TO_LE (0xe12fff1e), /* bx lr        */
  };
  gsize page_size;
  guint32 * native, * relocated;
  guint32 (* run) (void);

  page_size = gum_query_page_size ();

  native = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  memcpy (native, code, sizeof (code));
  gum_memory_mark_code (native, sizeof (code));

  relocated = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  gum_arm_writer_reset (&fixture->aw, relocated);
  gum_arm_relocator_init (&fixture->rl, native, &fixture->aw);
  g_assert_cmpuint (gum_arm_relocator_read_one (&fixture->rl, NULL), ==, 4);
  g_assert_true (gum_arm_relocator_eob (&fixture->rl));
  gum_arm_relocator_write_all (&fixture->rl);
  gum_arm_writer_flush (&fixture->aw);
  gum_memory_mark_code (relocated, gum_arm_writer_offset (&fixture->aw));

  run = GUM_POINTER_TO_FUNCPTR (guint32 (*) (void), native);
  g_assert_cmpuint (run (), ==, 42);

  run = GUM_POINTER_TO_FUNCPTR (guint32 (*) (void), relocated);
  g_assert_cmpuint (run (), ==, 42);

  gum_memory_free (relocated, page_size);
  gum_memory_free (native, page_size);
}

TESTCASE (relocated_eor_with_pc_should_match_native)
{
  ArmProof proof;

  arm_proof_init (&proof, fixture, 0xe02f3001, PROOF_RESULT_R3, 0);
  g_assert_cmphex (arm_proof_run (&proof, 0x5a5a), ==, proof.pc ^ 0x5a5a);
  arm_proof_finalize (&proof);
}

TESTCASE (relocated_adcs_with_pc_should_match_native)
{
  ArmProof proof;

  arm_proof_init (&proof, fixture, 0xe0bf3001, PROOF_RESULT_R3, 0);
  proof.flags = 1 << 29;
  g_assert_cmphex (arm_proof_run (&proof, 2), ==, proof.pc + 3);
  arm_proof_finalize (&proof);
}

TESTCASE (relocated_movs_with_shifted_pc_should_match_native)
{
  ArmProof proof;

  arm_proof_init (&proof, fixture, 0xe1b0308f, PROOF_RESULT_R3, 0);
  g_assert_cmphex (arm_proof_run (&proof, 0), ==, proof.pc << 1);
  arm_proof_finalize (&proof);
}

TESTCASE (relocated_ldrd_literal_should_match_native)
{
  ArmProof proof;

  arm_proof_init (&proof, fixture, 0xe1cf20d4, PROOF_RESULT_R3, 0);
  g_assert_cmphex (arm_proof_run (&proof, 0), ==, 0x13371337);
  arm_proof_finalize (&proof);
}

TESTCASE (relocated_str_of_pc_relative_to_sp_should_match_native)
{
  ArmProof proof;

  arm_proof_init (&proof, fixture, 0xe50df004, PROOF_RESULT_WORD_BELOW_STACK,
      0);
  g_assert_cmphex (arm_proof_run (&proof, 0), ==, proof.pc);
  arm_proof_finalize (&proof);
}

TESTCASE (relocated_push_of_pc_via_str_should_match_native)
{
  ArmProof proof;

  arm_proof_init (&proof, fixture, 0xe52df004, PROOF_RESULT_STACK_TOP, 0);
  g_assert_cmphex (arm_proof_run (&proof, 0), ==, proof.pc);
  arm_proof_finalize (&proof);
}

TESTCASE (relocated_eor_into_pc_should_match_native)
{
  ArmProof proof;

  arm_proof_init (&proof, fixture, 0xe02ff001, PROOF_RESULT_LANDING, 0);
  g_assert_cmpuint (arm_proof_run (&proof, proof.landing ^ proof.pc), ==, 1);
  arm_proof_finalize (&proof);
}

#endif

static void
branch_scenario_execute (BranchScenario * bs,
                         TestArmRelocatorFixture * fixture)
{
  gsize i;
  const cs_insn * insn = NULL;
  gboolean same_content;
  gchar * diff;

  for (i = 0; i != bs->input_length; i++)
    bs->input[i] = GUINT32_TO_LE (bs->input[i]);
  for (i = 0; i != bs->expected_output_length; i++)
    bs->expected_output[i] = GUINT32_TO_LE (bs->expected_output[i]);

  SETUP_RELOCATOR_WITH (bs->input);

  if (bs->pc_offset != -1)
  {
    guint32 calculated_pc;

    calculated_pc = fixture->rl.input_pc + 8 + bs->expected_pc_distance;
    *((guint32 *) (bs->expected_output + bs->pc_offset)) = calculated_pc;
  }

  if (bs->lr_offset != -1)
  {
    guint32 calculated_lr;

    calculated_lr = (guint32) (fixture->aw.pc +
        (bs->expected_lr_distance * sizeof (guint32)));
    *((guint32 *) (bs->expected_output + bs->lr_offset)) = calculated_lr;
  }

  g_assert_cmpuint (gum_arm_relocator_read_one (&fixture->rl, &insn), ==, 4);
  g_assert_cmpint (insn->id, ==, bs->instruction_id);
  g_assert_true (gum_arm_relocator_write_one (&fixture->rl));
  gum_arm_writer_flush (&fixture->aw);

  same_content = memcmp (fixture->output, bs->expected_output,
      bs->expected_output_length * sizeof (guint32)) == 0;

  diff = test_util_diff_binary (
      (guint8 *) bs->expected_output,
      bs->expected_output_length * sizeof (guint32),
      fixture->output,
      bs->expected_output_length * sizeof (guint32));

  if (!same_content)
  {
    g_print ("\n\nGenerated code is not equal to expected code:\n\n%s\n", diff);

    g_print ("\n\nInput:\n\n");
    g_print ("0x%" G_GINT64_MODIFIER "x: %s %s\n",
        insn->address, insn->mnemonic, insn->op_str);

    g_print ("\n\nExpected:\n\n");
    show_disassembly (bs->expected_output, bs->expected_output_length);

    g_print ("\n\nWrong:\n\n");
    show_disassembly ((guint32 *) fixture->output, bs->expected_output_length);
  }

  g_assert_true (same_content);
}

static void
show_disassembly (const guint32 * input,
                  gsize length)
{
  csh capstone;
  cs_insn * insn;
  const uint8_t * code;
  size_t size;
  uint64_t address;

  cs_open (CS_ARCH_ARM, CS_MODE_ARM, &capstone);
  cs_option (capstone, CS_OPT_DETAIL, CS_OPT_ON);
  insn = cs_malloc (capstone);

  code = (const uint8_t *) input;
  size = length * sizeof (guint32);
  address = GPOINTER_TO_SIZE (input);

  while (cs_disasm_iter (capstone, &code, &size, &address, insn))
  {
    guint32 raw_insn;

    memcpy (&raw_insn, insn->bytes, sizeof (raw_insn));

    g_print ("0x%" G_GINT64_MODIFIER "x\t0x%08x,               /* %s %s */\n",
        insn->address, raw_insn, insn->mnemonic, insn->op_str);
  }

  cs_free (insn, 1);
  cs_close (&capstone);
}

static guint
count_output_words (TestArmRelocatorFixture * fixture,
                    guint32 mask,
                    guint32 value)
{
  const guint32 * words = (const guint32 *) fixture->output;
  guint n, i;

  n = 0;
  for (i = 0; i != gum_arm_writer_offset (&fixture->aw) / 4; i++)
  {
    if ((GUINT32_FROM_LE (words[i]) & mask) == value)
      n++;
  }

  return n;
}

static guint
count_output_literals (TestArmRelocatorFixture * fixture,
                       guint32 value)
{
  const guint32 * words = (const guint32 *) fixture->output;
  guint n, i;

  n = 0;
  for (i = 0; i != gum_arm_writer_offset (&fixture->aw) / 4; i++)
  {
    if (words[i] == value)
      n++;
  }

  return n;
}

#ifdef HAVE_ARM

static void
assert_relocated_str_matches_native (TestArmRelocatorFixture * fixture,
                                     guint32 str_insn,
                                     StrIndex index)
{
  const guint32 harness[] = {
    GUINT32_TO_LE (0xe92d4010), /* push {r4, lr} */
    GUINT32_TO_LE (0xe1a0400d), /* mov r4, sp    */
    GUINT32_TO_LE (0xe1a0d000), /* mov sp, r0    */
    GUINT32_TO_LE (str_insn),
    GUINT32_TO_LE (0xe1a0d004), /* mov sp, r4    */
    GUINT32_TO_LE (0xe8bd8010), /* pop {r4, pc}  */
  };
  const guint n_stack_pages = 64;
  gsize page_size, stack_size;
  guint32 * native, * relocated, * slot;
  guint8 * stack, * sp;
  gpointer slot_page;
  guint32 pc, index_value, native_result;
  guint i;
  void (* run) (gpointer sp, guint32 value, guint32 index_value);

  page_size = gum_query_page_size ();

  native = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  memcpy (native, harness, sizeof (harness));
  gum_memory_mark_code (native, sizeof (harness));

  relocated = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  gum_arm_writer_reset (&fixture->aw, relocated);
  gum_arm_relocator_init (&fixture->rl, native, &fixture->aw);
  for (i = 0; i != G_N_ELEMENTS (harness); i++)
    gum_arm_relocator_read_one (&fixture->rl, NULL);
  gum_arm_relocator_write_all (&fixture->rl);
  gum_arm_writer_flush (&fixture->aw);
  gum_memory_mark_code (relocated, gum_arm_writer_offset (&fixture->aw));

  stack_size = n_stack_pages * page_size;
  stack = gum_memory_allocate (NULL, stack_size, page_size, GUM_PAGE_RW);
  sp = stack + stack_size;

  pc = GPOINTER_TO_SIZE (native) + (3 * sizeof (guint32)) + 8;

  if (index == STR_INDEX_SP)
  {
    GumAddressSpec spec;
    guint32 address;

    spec.max_distance = 0;
    slot_page = NULL;
    address = 0;
    for (i = 0; slot_page == NULL && i != n_stack_pages; i++)
    {
      sp = stack + stack_size - (i * page_size);
      address = pc + GPOINTER_TO_SIZE (sp);

      spec.near_address = GSIZE_TO_POINTER (address & ~(page_size - 1));
      slot_page = gum_memory_allocate_near (&spec, page_size, page_size,
          GUM_PAGE_RW);
    }
    g_assert_nonnull (slot_page);

    slot = GSIZE_TO_POINTER (address);
    index_value = 0;
  }
  else
  {
    slot_page = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);

    slot = slot_page;
    index_value = GPOINTER_TO_SIZE (slot) - pc;
  }

  *slot = 0;
  run = GUM_POINTER_TO_FUNCPTR (void (*) (gpointer, guint32, guint32), native);
  run (sp, 0x13371337, index_value);
  native_result = *slot;
  g_assert_cmphex (native_result, !=, 0);

  *slot = 0;
  run = GUM_POINTER_TO_FUNCPTR (void (*) (gpointer, guint32, guint32),
      relocated);
  run (sp, 0x13371337, index_value);
  g_assert_cmphex (*slot, ==, native_result);

  gum_memory_free (slot_page, page_size);
  gum_memory_free (stack, stack_size);
  gum_memory_free (relocated, page_size);
  gum_memory_free (native, page_size);
}

static void
arm_proof_init (ArmProof * proof,
                TestArmRelocatorFixture * fixture,
                guint32 insn,
                ProofResult result,
                guint32 stack_distance)
{
  const guint32 results[] = {
    0xe1a00003, /* mov r0, r3          */
    0xe1a0000d, /* mov r0, sp          */
    0xe3a00000, /* mov r0, #0          */
    0xe59d0004, /* ldr r0, [sp, #4]    */
    0xe51d0004, /* ldr r0, [sp, #-4]   */
    0xe59d0000, /* ldr r0, [sp]        */
  };
  const guint32 harness[] = {
    GUINT32_TO_LE (0xe92d4010), /* push {r4, lr}       */
    GUINT32_TO_LE (0xe1a0400d), /* mov r4, sp          */
    GUINT32_TO_LE (0xe1a0d000), /* mov sp, r0          */
    GUINT32_TO_LE (0xe128f002), /* msr apsr_nzcvq, r2  */
    GUINT32_TO_LE (insn),
    GUINT32_TO_LE (results[result]),
    GUINT32_TO_LE (0xe1a0d004), /* mov sp, r4          */
    GUINT32_TO_LE (0xe8bd8010), /* pop {r4, pc}        */
    0x13371337,                 /* literal             */
    GUINT32_TO_LE (0xe3a00001), /* landing: mov r0, #1 */
    GUINT32_TO_LE (0xe1a0d004), /* mov sp, r4          */
    GUINT32_TO_LE (0xe8bd8010), /* pop {r4, pc}        */
  };
  const arm_reg lent[] = { ARM_REG_R12, ARM_REG_R3 };

  proof->fixture = fixture;
  proof->page_size = gum_query_page_size ();
  proof->extra_page = NULL;
  proof->flags = 0;

  proof->native = gum_memory_allocate (NULL, proof->page_size,
      proof->page_size, GUM_PAGE_RW);
  memcpy (proof->native, harness, sizeof (harness));
  gum_memory_mark_code (proof->native, sizeof (harness));
  proof->pc = GPOINTER_TO_SIZE (proof->native) + (4 * sizeof (guint32)) + 8;
  proof->landing = GPOINTER_TO_SIZE (proof->native) + (9 * sizeof (guint32));

  gum_arm_relocator_init (&fixture->rl, proof->native, &fixture->aw);
  proof->relocated = arm_proof_relocate (proof, NULL, 0);
  proof->relocated_with_lent_regs = arm_proof_relocate (proof, lent,
      G_N_ELEMENTS (lent));

  if (stack_distance == 0)
  {
    proof->stack = gum_memory_allocate (NULL, proof->page_size,
        proof->page_size, GUM_PAGE_RW);
  }
  else
  {
    GumAddressSpec spec;

    spec.near_address = GSIZE_TO_POINTER (
        (proof->pc + stack_distance) & ~(proof->page_size - 1));
    spec.max_distance = 16 * 1024 * 1024;
    proof->stack = gum_memory_allocate_near (&spec, proof->page_size,
        proof->page_size, GUM_PAGE_RW);
    g_assert_nonnull (proof->stack);
  }
  proof->sp = GPOINTER_TO_SIZE (proof->stack) + proof->page_size;
  proof->native_stack = g_malloc (proof->page_size);
}

static guint32 *
arm_proof_relocate (ArmProof * proof,
                    const arm_reg * lent,
                    guint n_lent)
{
  TestArmRelocatorFixture * fixture = proof->fixture;
  guint32 * code;
  guint i;

  code = gum_memory_allocate (NULL, proof->page_size, proof->page_size,
      GUM_PAGE_RW);
  gum_arm_writer_reset (&fixture->aw, code);
  gum_arm_relocator_reset (&fixture->rl, proof->native, &fixture->aw);
  gum_arm_relocator_set_scratch_regs (&fixture->rl, lent, n_lent);
  for (i = 0; i != 8; i++)
  {
    if (gum_arm_relocator_read_one (&fixture->rl, NULL) == 0)
      break;
  }
  gum_arm_relocator_write_all (&fixture->rl);
  gum_arm_writer_flush (&fixture->aw);
  gum_memory_mark_code (code, gum_arm_writer_offset (&fixture->aw));

  return code;
}

static void
arm_proof_land_at_sp_relative (ArmProof * proof,
                               ProofSpRelation relation)
{
  guint32 * landing;

  landing = GSIZE_TO_POINTER (arm_proof_claim_sp_relative_page (proof,
      relation));
  memset (proof->extra_page, 0xff, proof->page_size);

  memcpy (landing, proof->native + 9, 3 * sizeof (guint32));
  gum_memory_mark_code (landing, 3 * sizeof (guint32));
}

static void
arm_proof_store_at_sp_relative (ArmProof * proof,
                                ProofSpRelation relation,
                                guint32 value)
{
  guint32 * slot;

  slot = GSIZE_TO_POINTER (arm_proof_claim_sp_relative_page (proof,
      relation));
  *slot = value;
}

static guint32
arm_proof_claim_sp_relative_page (ArmProof * proof,
                                  ProofSpRelation relation)
{
  const gsize page_size = proof->page_size;
  guint32 address = 0;
  guint i;

  for (i = 1; proof->extra_page == NULL; i++)
  {
    guint32 sp;
    gpointer stack, page;

    g_assert_cmpuint (i, !=, 256);

    sp = i << 24;
    switch (relation)
    {
      case PROOF_PC_PLUS_SP:
        address = proof->pc + sp;
        break;
      case PROOF_PC_MINUS_SP:
        address = proof->pc - sp;
        break;
      case PROOF_SP_MINUS_PC:
      default:
        address = sp - proof->pc;
        break;
    }

    stack = arm_proof_try_allocate_exactly (proof, sp - page_size);
    if (stack == NULL)
      continue;

    page = arm_proof_try_allocate_exactly (proof,
        address & ~(page_size - 1));
    if (page == NULL)
    {
      gum_memory_free (stack, page_size);
      continue;
    }

    gum_memory_free (proof->stack, page_size);
    proof->stack = stack;
    proof->sp = sp;
    proof->extra_page = page;
  }

  return address;
}

static gpointer
arm_proof_try_allocate_exactly (ArmProof * proof,
                                guint32 address)
{
  gpointer wanted, page;

  wanted = GSIZE_TO_POINTER (address);
  page = gum_memory_allocate (wanted, proof->page_size, proof->page_size,
      GUM_PAGE_RW);
  if (page != wanted && page != NULL)
  {
    gum_memory_free (page, proof->page_size);
    page = NULL;
  }

  return page;
}

static void
arm_proof_store_at (ArmProof * proof,
                    guint32 address,
                    guint32 value)
{
  arm_proof_allocate_at (proof, address);

  *((guint32 *) GSIZE_TO_POINTER (address)) = value;
}

static gpointer
arm_proof_allocate_at (ArmProof * proof,
                       guint32 address)
{
  GumAddressSpec spec;

  spec.near_address = GSIZE_TO_POINTER (address & ~(proof->page_size - 1));
  spec.max_distance = 0;
  proof->extra_page = gum_memory_allocate_near (&spec, proof->page_size,
      proof->page_size, GUM_PAGE_RW);
  g_assert_nonnull (proof->extra_page);

  return proof->extra_page;
}

static guint32
arm_proof_store (ArmProof * proof,
                 guint32 value)
{
  guint32 * slot;

  proof->extra_page = gum_memory_allocate (NULL, proof->page_size,
      proof->page_size, GUM_PAGE_RW);

  slot = (guint32 *) ((guint8 *) proof->extra_page +
      (proof->pc & (proof->page_size - 1)));
  *slot = value;

  return GPOINTER_TO_SIZE (slot);
}

static guint32
arm_proof_run (ArmProof * proof,
               guint32 r1)
{
  guint32 native_result;

  native_result = arm_proof_run_code (proof, proof->native, r1);
  memcpy (proof->native_stack, proof->stack, proof->page_size);

  g_assert_cmphex (arm_proof_run_code (proof, proof->relocated, r1), ==,
      native_result);

  g_assert_cmphex (arm_proof_run_code (proof,
      proof->relocated_with_lent_regs, r1), ==, native_result);
  g_assert_cmpint (memcmp (proof->stack, proof->native_stack,
      proof->page_size), ==, 0);

  return native_result;
}

static guint32
arm_proof_run_code (ArmProof * proof,
                    gconstpointer code,
                    guint32 r1)
{
  guint32 (* run) (guint32 sp, guint32 r1, guint32 flags);

  memset (proof->stack, 0xa5, proof->page_size);

  run = GUM_POINTER_TO_FUNCPTR (guint32 (*) (guint32, guint32, guint32),
      code);

  return run (proof->sp, r1, proof->flags);
}

static void
arm_proof_finalize (ArmProof * proof)
{
  if (proof->extra_page != NULL)
    gum_memory_free (proof->extra_page, proof->page_size);
  g_free (proof->native_stack);
  gum_memory_free (proof->stack, proof->page_size);
  gum_memory_free (proof->relocated_with_lent_regs, proof->page_size);
  gum_memory_free (proof->relocated, proof->page_size);
  gum_memory_free (proof->native, proof->page_size);
}

#endif

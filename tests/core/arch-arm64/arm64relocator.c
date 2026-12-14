/*
 * Copyright (C) 2014-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2026 Haiwei Wang <haiwei.wang1109@gmail.com>
 * Copyright (C) 2026 inforcqb <fanjiawei080615@qq.com>
 * Copyright (C) 2026 Jiska Classen <jclassen@seemoo.tu-darmstadt.de>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "arm64relocator-fixture.c"

TESTLIST_BEGIN (arm64relocator)
  TESTENTRY (one_to_one)
  TESTENTRY (ldr_x_should_be_rewritten)
  TESTENTRY (ldr_w_should_be_rewritten)
  TESTENTRY (ldr_d_should_be_rewritten)
  TESTENTRY (ldrsw_x_should_be_rewritten)
  TESTENTRY (adr_should_be_rewritten)
  TESTENTRY (adrp_should_be_rewritten)
  TESTENTRY (cbz_should_be_rewritten)
  TESTENTRY (tbnz_should_be_rewritten)
  TESTENTRY (b_cond_should_be_rewritten)
  TESTENTRY (b_should_be_rewritten)
  TESTENTRY (b_to_far_target_is_rewritten_via_register)
  TESTENTRY (bl_should_be_rewritten)
  TESTENTRY (absolute_addressing_avoids_pc_relative_references)
  TESTENTRY (cannot_relocate_with_early_br)
  TESTENTRY (cannot_relocate_with_internal_cbz_target)
  TESTENTRY (scratch_reg_may_be_written_before_read)
  TESTENTRY (scratch_reg_may_be_outside_the_ip_registers)
  TESTENTRY (scratch_reg_outside_the_ip_registers_must_be_dead)
  TESTENTRY (scratch_reg_must_not_be_an_argument_register)
  TESTENTRY (scratch_reg_is_not_freed_by_compare)
  TESTENTRY (exit_reg_is_not_freed_across_syscall)
  TESTENTRY (exits_may_use_different_regs)
  TESTENTRY (relocation_may_extend_to_avoid_jumping_back)
  TESTENTRY (ip_registers_are_dead_after_leaving_code_range)
  TESTENTRY (code_not_at_its_runtime_address_can_be_checked)
  TESTENTRY (eob_and_eoi_on_br)
  TESTENTRY (eob_and_eoi_on_ret)
TESTLIST_END ()

static void assert_logged_address (GumMetalArray * log, GumAddress address);

TESTCASE (one_to_one)
{
  const guint32 input[] = {
    GUINT32_TO_LE (0xa9be4ff4), /* stp x20, x19, [sp, #-32]! */
    GUINT32_TO_LE (0x92800210), /* movn x16, #0x10           */
  };
  const cs_insn * insn;

  SETUP_RELOCATOR_WITH (input);

  insn = NULL;
  g_assert_cmpuint (gum_arm64_relocator_read_one (&fixture->rl, &insn), ==, 4);
  assert_outbuf_still_zeroed_from_offset (0);

  insn = NULL;
  g_assert_cmpuint (gum_arm64_relocator_read_one (&fixture->rl, &insn), ==, 8);
  assert_outbuf_still_zeroed_from_offset (0);

  g_assert_true (gum_arm64_relocator_write_one (&fixture->rl));
  g_assert_cmpint (memcmp (fixture->output, input, 4), ==, 0);
  assert_outbuf_still_zeroed_from_offset (4);

  g_assert_true (gum_arm64_relocator_write_one (&fixture->rl));
  g_assert_cmpint (memcmp (fixture->output + 4, input + 1, 4), ==, 0);
  assert_outbuf_still_zeroed_from_offset (8);

  g_assert_false (gum_arm64_relocator_write_one (&fixture->rl));
}

TESTCASE (ldr_x_should_be_rewritten)
{
  const guint32 input[] = {
    GUINT32_TO_LE (0x58000050)  /* ldr x16, [pc, #8]    */
  };
  const guint32 expected_output[] = {
    GUINT32_TO_LE (0x58002050)  /* ldr x16, [pc, #1032] */
  };
  const cs_insn * insn;

  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_arm64_relocator_read_one (&fixture->rl, &insn), ==, 4);
  g_assert_cmpint (insn->id, ==, ARM64_INS_LDR);
  g_assert_true (gum_arm64_relocator_write_one (&fixture->rl));
  gum_arm64_writer_flush (&fixture->aw);
  g_assert_cmpint (memcmp (fixture->output, expected_output,
      sizeof (expected_output)), ==, 0);
}

TESTCASE (ldr_w_should_be_rewritten)
{
  const guint32 input[] = {
    GUINT32_TO_LE (0x18000042)  /* ldr w2, [pc, #8]    */
  };
  const guint32 expected_output[] = {
    GUINT32_TO_LE (0x18002042)  /* ldr w2, [pc, #1032] */
  };
  const cs_insn * insn;

  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_arm64_relocator_read_one (&fixture->rl, &insn), ==, 4);
  g_assert_cmpint (insn->id, ==, ARM64_INS_LDR);
  g_assert_true (gum_arm64_relocator_write_one (&fixture->rl));
  gum_arm64_writer_flush (&fixture->aw);
  g_assert_cmpint (memcmp (fixture->output, expected_output,
      sizeof (expected_output)), ==, 0);
}

TESTCASE (ldr_d_should_be_rewritten)
{
  const guint32 input[] = {
    GUINT32_TO_LE (0x5c000041)  /* ldr d1, [pc, #8]   */
  };
  const guint32 expected_output_instructions[] = {
    GUINT32_TO_LE (0xa9bf07e0), /* push {x0, x1}      */
    GUINT32_TO_LE (0x58000060), /* ldr x0, [pc, #16]  */
    GUINT32_TO_LE (0xfd400001), /* ldr d1, [x0]       */
    GUINT32_TO_LE (0xa8c107e0), /* pop {x0, x1}       */
    0xffffffff,                 /* <calculated PC     */
    0xffffffff                  /*  goes here>        */
  };
  gchar expected_output[6 * sizeof (guint32)];
  guint64 calculated_pc;
  const cs_insn * insn;

  SETUP_RELOCATOR_WITH (input);

  memcpy (expected_output, expected_output_instructions,
      sizeof (expected_output_instructions));
  calculated_pc = fixture->rl.input_pc + 8;
  *((guint64 *) (expected_output + 16)) = calculated_pc;

  g_assert_cmpuint (gum_arm64_relocator_read_one (&fixture->rl, &insn), ==, 4);
  g_assert_cmpint (insn->id, ==, ARM64_INS_LDR);
  g_assert_true (gum_arm64_relocator_write_one (&fixture->rl));
  gum_arm64_writer_flush (&fixture->aw);
  g_assert_cmpint (memcmp (fixture->output, expected_output,
      sizeof (expected_output)), ==, 0);
}

TESTCASE (ldrsw_x_should_be_rewritten)
{
  const guint32 input[] = {
    GUINT32_TO_LE (0x98000048)  /* ldrsw x8, [pc, #8] */
  };
  const guint32 expected_output_instructions[] = {
    GUINT32_TO_LE (0x58000048), /* ldr x8, [pc, #8]   */
    GUINT32_TO_LE (0xb9800108), /* ldrsw x8, [x8]     */
    0xffffffff,                 /* <calculated PC     */
    0xffffffff                  /*  goes here>        */
  };
  gchar expected_output[4 * sizeof (guint32)];
  guint64 calculated_pc;
  const cs_insn * insn;

  SETUP_RELOCATOR_WITH (input);

  memcpy (expected_output, expected_output_instructions,
      sizeof (expected_output_instructions));
  calculated_pc = fixture->rl.input_pc + 8;
  *((guint64 *) (expected_output + 8)) = calculated_pc;

  g_assert_cmpuint (gum_arm64_relocator_read_one (&fixture->rl, &insn), ==, 4);
  g_assert_cmpint (insn->id, ==, ARM64_INS_LDRSW);
  g_assert_true (gum_arm64_relocator_write_one (&fixture->rl));
  gum_arm64_writer_flush (&fixture->aw);
  g_assert_cmpint (memcmp (fixture->output, expected_output,
      sizeof (expected_output)), ==, 0);
}

TESTCASE (adr_should_be_rewritten)
{
  const guint32 input[] = {
    GUINT32_TO_LE (0x5000a721)  /* adr x1, 0x14e6      */
  };
  const guint32 expected_output[] = {
    GUINT32_TO_LE (0xb0000001), /* adrp x1, #0x1000    */
    GUINT32_TO_LE (0x91339821)  /* add x1, x1, #0xce6  */
  };
  const cs_insn * insn;

  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_arm64_relocator_read_one (&fixture->rl, &insn), ==, 4);
  g_assert_cmpint (insn->id, ==, ARM64_INS_ADR);
  g_assert_true (gum_arm64_relocator_write_one (&fixture->rl));
  gum_arm64_writer_flush (&fixture->aw);
  g_assert_cmpint (memcmp (fixture->output, expected_output,
      sizeof (expected_output)), ==, 0);
}

TESTCASE (adrp_should_be_rewritten)
{
  const guint32 input[] = {
    GUINT32_TO_LE (0xd000a723)  /* adrp x3, 0x14e6000  */
  };
  const guint32 expected_output[] = {
    GUINT32_TO_LE (0xd000a723)  /* adrp x3, 0x14e6000  */
  };
  const cs_insn * insn;

  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_arm64_relocator_read_one (&fixture->rl, &insn), ==, 4);
  g_assert_cmpint (insn->id, ==, ARM64_INS_ADRP);
  g_assert_true (gum_arm64_relocator_write_one (&fixture->rl));
  gum_arm64_writer_flush (&fixture->aw);
  g_assert_cmpint (memcmp (fixture->output, expected_output,
      sizeof (expected_output)), ==, 0);
}

TESTCASE (cbz_should_be_rewritten)
{
  const guint32 input[] = {
    GUINT32_TO_LE (0xb40000c0)  /* cbz x0, #+6       */
  };
  const guint32 expected_output[] = {
    GUINT32_TO_LE (0xb4000040), /* cbz x0, #+2       */
    GUINT32_TO_LE (0x14000002), /* b +2              */
    GUINT32_TO_LE (0x14000104)  /* b <target>        */
  };
  const cs_insn * insn;

  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_arm64_relocator_read_one (&fixture->rl, &insn), ==, 4);
  g_assert_cmpint (insn->id, ==, ARM64_INS_CBZ);
  g_assert_true (gum_arm64_relocator_write_one (&fixture->rl));
  gum_arm64_writer_flush (&fixture->aw);
  g_assert_cmpint (memcmp (fixture->output, expected_output,
      sizeof (expected_output)), ==, 0);
}

TESTCASE (tbnz_should_be_rewritten)
{
  const guint32 input[] = {
    GUINT32_TO_LE (0x37480061)  /* tbnz w1, #9, #+3 */
  };
  const guint32 expected_output[] = {
    GUINT32_TO_LE (0x37480041), /* tbnz w1, #9, #+2  */
    GUINT32_TO_LE (0x14000002), /* b +2              */
    GUINT32_TO_LE (0x14000101)  /* b <target>        */
  };
  const cs_insn * insn;

  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_arm64_relocator_read_one (&fixture->rl, &insn), ==, 4);
  g_assert_cmpint (insn->id, ==, ARM64_INS_TBNZ);
  g_assert_true (gum_arm64_relocator_write_one (&fixture->rl));
  gum_arm64_writer_flush (&fixture->aw);
  g_assert_cmpint (memcmp (fixture->output, expected_output,
      sizeof (expected_output)), ==, 0);
}

TESTCASE (b_cond_should_be_rewritten)
{
  const guint32 input[] = {
    GUINT32_TO_LE (0x540000c3)  /* b.lo #+6          */
  };
  const guint32 expected_output[] = {
    GUINT32_TO_LE (0x54000043), /* b.lo #+2          */
    GUINT32_TO_LE (0x14000002), /* b +2              */
    GUINT32_TO_LE (0x14000104)  /* b <target>        */
  };
  const cs_insn * insn;

  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_arm64_relocator_read_one (&fixture->rl, &insn), ==, 4);
  g_assert_cmpint (insn->id, ==, ARM64_INS_B);
  g_assert_true (gum_arm64_relocator_write_one (&fixture->rl));
  gum_arm64_writer_flush (&fixture->aw);
  g_assert_cmpint (memcmp (fixture->output, expected_output,
      sizeof (expected_output)), ==, 0);
}

TESTCASE (b_should_be_rewritten)
{
  const guint32 input[] = {
    GUINT32_TO_LE (0x17ffff5a)  /* b #-664           */
  };
  const guint32 expected_output[] = {
    GUINT32_TO_LE (0x1400005a)  /* b <target>        */
  };
  const cs_insn * insn;

  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_arm64_relocator_read_one (&fixture->rl, &insn), ==, 4);
  g_assert_cmpint (insn->id, ==, ARM64_INS_B);
  g_assert_true (gum_arm64_relocator_write_one (&fixture->rl));
  gum_arm64_writer_flush (&fixture->aw);
  g_assert_cmpint (memcmp (fixture->output, expected_output,
      sizeof (expected_output)), ==, 0);
}

TESTCASE (b_to_far_target_is_rewritten_via_register)
{
  const guint32 input[] = {
    GUINT32_TO_LE (0x14000001)  /* b #+1             */
  };
  guint32 expected_output[] = {
    GUINT32_TO_LE (0x58000050), /* ldr x16, [pc, #8] */
    GUINT32_TO_LE (0xd65f0200), /* ret x16           */
    0xffffffff,                 /* <target>          */
    0xffffffff
  };
  guint32 output[4];
  GumArm64Writer aw;
  GumArm64Relocator rl;
  const cs_insn * insn;
  guint64 target;

  gum_arm64_writer_init (&aw, output);
  aw.ptrauth_support = GUM_PTRAUTH_UNSUPPORTED;
  aw.pc = 0x100000000;
  gum_arm64_relocator_init (&rl, input, &aw);
  rl.input_pc = 0x1000;

  target = rl.input_pc + 4;
  memcpy (&expected_output[2], &target, sizeof (target));

  g_assert_cmpuint (gum_arm64_relocator_read_one (&rl, &insn), ==, 4);
  g_assert_cmpint (insn->id, ==, ARM64_INS_B);
  g_assert_true (gum_arm64_relocator_write_one (&rl));
  gum_arm64_writer_flush (&aw);
  g_assert_cmpint (memcmp (output, expected_output, sizeof (output)), ==, 0);

  gum_arm64_relocator_clear (&rl);
  gum_arm64_writer_clear (&aw);
}

TESTCASE (bl_should_be_rewritten)
{
  const guint32 input[] = {
    GUINT32_TO_LE (0x97ffff5a)  /* bl #-664          */
  };
  const guint32 expected_output[] = {
    GUINT32_TO_LE (0x9400005a)  /* bl <target>       */
  };
  const cs_insn * insn;

  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_arm64_relocator_read_one (&fixture->rl, &insn), ==, 4);
  g_assert_cmpint (insn->id, ==, ARM64_INS_BL);
  g_assert_true (gum_arm64_relocator_write_one (&fixture->rl));
  gum_arm64_writer_flush (&fixture->aw);
  g_assert_cmpint (memcmp (fixture->output, expected_output,
      sizeof (expected_output)), ==, 0);
}

TESTCASE (absolute_addressing_avoids_pc_relative_references)
{
  const guint32 input[] = {
    GUINT32_TO_LE (0x58000050), /* ldr x16, [pc, #8]    */
    GUINT32_TO_LE (0xd000a723), /* adrp x3, 0x14e6000   */
    GUINT32_TO_LE (0x97ffff5a), /* bl #-664             */
    GUINT32_TO_LE (0x17ffff5a)  /* b #-664              */
  };
  GumMetalArray log;
  guint i;

  gum_metal_array_init (&log, sizeof (GumArm64Reference));
  fixture->aw.reference_log = &log;

  SETUP_RELOCATOR_WITH (input);
  fixture->rl.addressing = GUM_ARM64_ADDRESSING_ABSOLUTE;

  for (i = 0; i != G_N_ELEMENTS (input); i++)
  {
    g_assert_cmpuint (gum_arm64_relocator_read_one (&fixture->rl, NULL), !=,
        0);
    g_assert_true (gum_arm64_relocator_write_one (&fixture->rl));
  }
  gum_arm64_writer_flush (&fixture->aw);

  fixture->aw.reference_log = NULL;

  for (i = 0; i != log.length; i++)
  {
    const GumArm64Reference * ref = gum_metal_array_element_at (&log, i);

    g_assert_cmpuint (ref->kind, !=, GUM_ARM64_REFERENCE_PC_RELATIVE);
  }
  assert_logged_address (&log, 2048 + 8);
  assert_logged_address (&log, 0x14e6000);
  assert_logged_address (&log, 2048 + 8 - 664);
  assert_logged_address (&log, 2048 + 12 - 664);

  gum_metal_array_free (&log);
}

static void
assert_logged_address (GumMetalArray * log,
                       GumAddress address)
{
  guint i;

  for (i = 0; i != log->length; i++)
  {
    const GumArm64Reference * ref = gum_metal_array_element_at (log, i);

    if (ref->kind == GUM_ARM64_REFERENCE_ADDRESS_LITERAL &&
        ref->target == address)
    {
      return;
    }
  }

  g_error ("Address 0x%" G_GINT64_MODIFIER "x not logged", address);
}

TESTCASE (cannot_relocate_with_early_br)
{
  guint32 input[] = {
    GUINT32_TO_LE (0x58000050), /* ldr x16, [pc, #8] */
    GUINT32_TO_LE (0xd61f0200)  /* br x16            */
  };

  g_assert_false (gum_arm64_relocator_can_relocate (input, 16,
      GUM_SCENARIO_OFFLINE, GUM_RELOCATION_CHECKED, NULL, NULL));
}

TESTCASE (cannot_relocate_with_internal_cbz_target)
{
  /*
   * Mirrors libdispatch's dispatch_mach_msg_get_msg(): a leading CBZ that lands
   * inside the first 16 bytes. A full redirect would overwrite the target and
   * the rewritten CBZ would jump into the middle of the patch.
   */
  guint32 input[] = {
    GUINT32_TO_LE (0xb4000061), /* cbz x1, #+12 */
    GUINT32_TO_LE (0xf9402808), /* ldr x8, [x0, #0x50] */
    GUINT32_TO_LE (0xf9000028), /* str x8, [x1] */
    GUINT32_TO_LE (0xb9404808), /* ldr w8, [x0, #0x48] */
    GUINT32_TO_LE (0x91016000), /* add x0, x0, #0x58 */
    GUINT32_TO_LE (0x34000048), /* cbz w8, #+8 */
    GUINT32_TO_LE (0xf9400000), /* ldr x0, [x0] */
    GUINT32_TO_LE (0xd65f03c0)  /* ret */
  };
  guint maximum = 0;

  g_assert_false (gum_arm64_relocator_can_relocate (input, 16,
      GUM_SCENARIO_OFFLINE, GUM_RELOCATION_CHECKED, &maximum, NULL));
  g_assert_cmpuint (maximum, ==, 12);
  g_assert_true (gum_arm64_relocator_can_relocate (input, 8,
      GUM_SCENARIO_OFFLINE, GUM_RELOCATION_CHECKED, &maximum, NULL));
  g_assert_cmpuint (maximum, >=, 8);
}

TESTCASE (scratch_reg_may_be_written_before_read)
{
  guint32 input[] = {
    GUINT32_TO_LE (0xaa0003f0), /* mov x16, x0    */
    GUINT32_TO_LE (0x91000400), /* add x0, x0, #1 */
    GUINT32_TO_LE (0x91000421), /* add x1, x1, #1 */
    GUINT32_TO_LE (0x91000442), /* add x2, x2, #1 */
    GUINT32_TO_LE (0xaa0303f0), /* mov x16, x3    */
    GUINT32_TO_LE (0xd503201f), /* nop            */
    GUINT32_TO_LE (0xd503201f), /* nop            */
    GUINT32_TO_LE (0xd65f03c0)  /* ret            */
  };
  GumMemoryRange code_range;
  arm64_reg scratch_reg = ARM64_REG_INVALID;

  code_range.base_address = GUM_ADDRESS (input);
  code_range.size = sizeof (input);

  g_assert_true (gum_arm64_relocator_can_relocate_within (input,
      GUM_ADDRESS (input), 16, GUM_SCENARIO_OFFLINE, GUM_RELOCATION_CHECKED,
      &code_range, NULL, &scratch_reg));

  g_assert_cmpint (scratch_reg, ==, ARM64_REG_X16);
}

TESTCASE (scratch_reg_may_be_outside_the_ip_registers)
{
  guint32 input[] = {
    GUINT32_TO_LE (0x8b110200), /* add x0, x16, x17 */
    GUINT32_TO_LE (0x8b000001), /* add x1, x0, x0   */
    GUINT32_TO_LE (0x8b010022), /* add x2, x1, x1   */
    GUINT32_TO_LE (0x8b020043), /* add x3, x2, x2   */
    GUINT32_TO_LE (0xd2800009), /* mov x9, #0       */
    GUINT32_TO_LE (0xd503201f), /* nop              */
    GUINT32_TO_LE (0xd503201f), /* nop              */
    GUINT32_TO_LE (0xd65f03c0)  /* ret              */
  };
  GumMemoryRange code_range;
  arm64_reg scratch_reg = ARM64_REG_INVALID;

  code_range.base_address = GUM_ADDRESS (input);
  code_range.size = sizeof (input);

  g_assert_true (gum_arm64_relocator_can_relocate_within (input,
      GUM_ADDRESS (input), 16, GUM_SCENARIO_OFFLINE, GUM_RELOCATION_CHECKED,
      &code_range, NULL, &scratch_reg));

  g_assert_cmpint (scratch_reg, ==, ARM64_REG_X9);
}

TESTCASE (scratch_reg_outside_the_ip_registers_must_be_dead)
{
  guint32 input[] = {
    GUINT32_TO_LE (0x8b100000), /* add x0, x0, x16  */
    GUINT32_TO_LE (0x8b110021), /* add x1, x1, x17  */
    GUINT32_TO_LE (0x8b000042), /* add x2, x2, x0   */
    GUINT32_TO_LE (0x8b010063), /* add x3, x3, x1   */
    GUINT32_TO_LE (0xd503201f), /* nop              */
    GUINT32_TO_LE (0xd503201f), /* nop              */
    GUINT32_TO_LE (0xd503201f), /* nop              */
    GUINT32_TO_LE (0xd65f03c0)  /* ret              */
  };
  GumMemoryRange code_range;
  arm64_reg scratch_reg = ARM64_REG_INVALID;

  code_range.base_address = GUM_ADDRESS (input);
  code_range.size = sizeof (input);

  g_assert_true (gum_arm64_relocator_can_relocate_within (input,
      GUM_ADDRESS (input), 16, GUM_SCENARIO_OFFLINE, GUM_RELOCATION_CHECKED,
      &code_range, NULL, &scratch_reg));

  g_assert_cmpint (scratch_reg, ==, ARM64_REG_INVALID);
}

TESTCASE (scratch_reg_must_not_be_an_argument_register)
{
  guint32 input[] = {
    GUINT32_TO_LE (0x8b100210), /* add x16, x16, x16 */
    GUINT32_TO_LE (0x8b110231), /* add x17, x17, x17 */
    GUINT32_TO_LE (0xd2800000), /* mov x0, #0        */
    GUINT32_TO_LE (0xd2800013), /* mov x19, #0       */
    GUINT32_TO_LE (0xd503201f), /* nop               */
    GUINT32_TO_LE (0xd65f03c0)  /* ret               */
  };
  GumMemoryRange code_range;
  arm64_reg scratch_reg = ARM64_REG_INVALID;

  code_range.base_address = GUM_ADDRESS (input);
  code_range.size = sizeof (input);

  g_assert_true (gum_arm64_relocator_can_relocate_within (input,
      GUM_ADDRESS (input), 16, GUM_SCENARIO_OFFLINE, GUM_RELOCATION_CHECKED,
      &code_range, NULL, &scratch_reg));

  g_assert_cmpint (scratch_reg, ==, ARM64_REG_X19);
}

TESTCASE (scratch_reg_is_not_freed_by_compare)
{
  guint32 input[] = {
    GUINT32_TO_LE (0x8b110200), /* add x0, x16, x17 */
    GUINT32_TO_LE (0x8b000001), /* add x1, x0, x0   */
    GUINT32_TO_LE (0x8b010022), /* add x2, x1, x1   */
    GUINT32_TO_LE (0x8b020043), /* add x3, x2, x2   */
    GUINT32_TO_LE (0xf100093f), /* cmp x9, #2       */
    GUINT32_TO_LE (0xd2800009), /* mov x9, #0       */
    GUINT32_TO_LE (0xd503201f), /* nop              */
    GUINT32_TO_LE (0xd65f03c0)  /* ret              */
  };
  GumMemoryRange code_range;
  arm64_reg scratch_reg = ARM64_REG_INVALID;

  code_range.base_address = GUM_ADDRESS (input);
  code_range.size = sizeof (input);

  g_assert_true (gum_arm64_relocator_can_relocate_within (input,
      GUM_ADDRESS (input), 16, GUM_SCENARIO_OFFLINE, GUM_RELOCATION_CHECKED,
      &code_range, NULL, &scratch_reg));

  g_assert_cmpint (scratch_reg, !=, ARM64_REG_X9);
}

TESTCASE (exit_reg_is_not_freed_across_syscall)
{
  guint32 input[] = {
    GUINT32_TO_LE (0xd2800030), /* mov x16, #1      */
    GUINT32_TO_LE (0xd2800051), /* mov x17, #2      */
    GUINT32_TO_LE (0xd503201f), /* nop              */
    GUINT32_TO_LE (0xd503201f), /* nop              */
    GUINT32_TO_LE (0xd4001001), /* svc #0x80        */
    GUINT32_TO_LE (0xd2800010), /* mov x16, #0      */
    GUINT32_TO_LE (0xd2800011), /* mov x17, #0      */
    GUINT32_TO_LE (0xd65f03c0)  /* ret              */
  };
  GumArm64Writer cw;
  GumArm64Relocator rl;
  guint i;

  gum_arm64_writer_init (&cw, fixture->output);
  gum_arm64_relocator_init (&rl, input, &cw);
  gum_arm64_relocator_set_scratch_reg (&rl, ARM64_REG_X16);

  for (i = 0; i != 4; i++)
    g_assert_cmpuint (gum_arm64_relocator_read_one (&rl, NULL), !=, 0);

  g_assert_cmpint (gum_arm64_relocator_pick_exit_reg (&rl,
      GUM_ADDRESS (&input[4])), ==, ARM64_REG_X17);

  gum_arm64_relocator_clear (&rl);
  gum_arm64_writer_clear (&cw);
}

TESTCASE (exits_may_use_different_regs)
{
  guint32 input[] = {
    GUINT32_TO_LE (0xaa0103f1), /* mov x17, x1            */
    GUINT32_TO_LE (0xf8410e30), /* ldr x16, [x17, #0x10]! */
    GUINT32_TO_LE (0xb40000d0), /* cbz x16, #0x20         */
    GUINT32_TO_LE (0xdac11230), /* autia x16, x17         */
    GUINT32_TO_LE (0xaa1003f1), /* mov x17, x16           */
    GUINT32_TO_LE (0xdac143f1), /* xpaci x17              */
    GUINT32_TO_LE (0xeb11021f), /* cmp x16, x17           */
    GUINT32_TO_LE (0xd65f03c0), /* ret                    */
    GUINT32_TO_LE (0xd2800008), /* mov x8, #0             */
    GUINT32_TO_LE (0xd65f03c0)  /* ret                    */
  };
  GumMemoryRange code_range;
  arm64_reg scratch_reg = ARM64_REG_INVALID;

  code_range.base_address = GUM_ADDRESS (input);
  code_range.size = sizeof (input);

  g_assert_true (gum_arm64_relocator_can_relocate_within (input,
      GUM_ADDRESS (input), 16, GUM_SCENARIO_OFFLINE, GUM_RELOCATION_CHECKED,
      &code_range, NULL, &scratch_reg));

  g_assert_cmpint (scratch_reg, ==, ARM64_REG_X16);
}

TESTCASE (relocation_may_extend_to_avoid_jumping_back)
{
  guint32 input[] = {
    GUINT32_TO_LE (0x90000011), /* adrp x17, #0             */
    GUINT32_TO_LE (0xf9400231), /* ldr x17, [x17]           */
    GUINT32_TO_LE (0xf9400230), /* ldr x16, [x17]           */
    GUINT32_TO_LE (0xf2e38311), /* movk x17, #0x1c18, lsl #48 */
    GUINT32_TO_LE (0xd71f0a11), /* braa x16, x17            */
    GUINT32_TO_LE (0xd503201f)  /* nop                      */
  };
  GumMemoryRange code_range;
  arm64_reg scratch_reg = ARM64_REG_INVALID;

  code_range.base_address = GUM_ADDRESS (input);
  code_range.size = sizeof (input);

  g_assert_true (gum_arm64_relocator_can_relocate_within (input,
      GUM_ADDRESS (input), 16, GUM_SCENARIO_OFFLINE, GUM_RELOCATION_CHECKED,
      &code_range, NULL, &scratch_reg));

  g_assert_cmpint (scratch_reg, ==, ARM64_REG_X16);
}

TESTCASE (ip_registers_are_dead_after_leaving_code_range)
{
  guint32 input[] = {
    GUINT32_TO_LE (0xf9400010), /* ldr x16, [x0]    */
    GUINT32_TO_LE (0xb40000b0), /* cbz x16, #0x18   */
    GUINT32_TO_LE (0xaa0003f1), /* mov x17, x0      */
    GUINT32_TO_LE (0xd503201f), /* nop              */
    GUINT32_TO_LE (0xaa0003e8), /* mov x8, x0       */
    GUINT32_TO_LE (0xd65f03c0), /* ret              */
    GUINT32_TO_LE (0x14000400)  /* b #0x1018        */
  };
  GumMemoryRange code_range;
  arm64_reg scratch_reg = ARM64_REG_INVALID;

  code_range.base_address = GUM_ADDRESS (input);
  code_range.size = sizeof (input);

  g_assert_true (gum_arm64_relocator_can_relocate_within (input,
      GUM_ADDRESS (input), 16, GUM_SCENARIO_OFFLINE, GUM_RELOCATION_CHECKED,
      &code_range, NULL, &scratch_reg));

  g_assert_cmpint (scratch_reg, ==, ARM64_REG_X16);
}

TESTCASE (code_not_at_its_runtime_address_can_be_checked)
{
  const guint32 input[] = {
    GUINT32_TO_LE (0xf9400010), /* ldr x16, [x0]  */
    GUINT32_TO_LE (0xb4000050), /* cbz x16, #0xc  */
    GUINT32_TO_LE (0xaa0003f1), /* mov x17, x0    */
    GUINT32_TO_LE (0xd503201f), /* nop            */
    GUINT32_TO_LE (0x14000400), /* b #0x1010      */
    GUINT32_TO_LE (0xd65f03c0), /* ret            */
  };
  const GumAddress pc = G_GUINT64_CONSTANT (0xdead00000000);
  GumMemoryRange code_range;
  guint maximum;
  arm64_reg scratch_reg = ARM64_REG_INVALID;

  code_range.base_address = pc;
  code_range.size = sizeof (input);

  g_assert_false (gum_arm64_relocator_can_relocate_within ((gpointer) input,
      pc, 16, GUM_SCENARIO_OFFLINE, GUM_RELOCATION_CHECKED, &code_range,
      &maximum, &scratch_reg));
  g_assert_cmpuint (maximum, ==, 12);
}

TESTCASE (eob_and_eoi_on_br)
{
  const guint32 input[] = {
    GUINT32_TO_LE (0xd61f0200)  /* br x16 */
  };

  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_arm64_relocator_read_one (&fixture->rl, NULL), ==, 4);
  g_assert_true (gum_arm64_relocator_eob (&fixture->rl));
  g_assert_true (gum_arm64_relocator_eoi (&fixture->rl));
  g_assert_cmpuint (gum_arm64_relocator_read_one (&fixture->rl, NULL), ==, 0);
}

TESTCASE (eob_and_eoi_on_ret)
{
  const guint32 input[] = {
    GUINT32_TO_LE (0xd65f03c0)  /* ret */
  };

  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_arm64_relocator_read_one (&fixture->rl, NULL), ==, 4);
  g_assert_true (gum_arm64_relocator_eob (&fixture->rl));
  g_assert_true (gum_arm64_relocator_eoi (&fixture->rl));
  g_assert_cmpuint (gum_arm64_relocator_read_one (&fixture->rl, NULL), ==, 0);
}

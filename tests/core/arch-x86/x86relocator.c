/*
 * Copyright (C) 2009-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "x86relocator-fixture.c"

TESTLIST_BEGIN (x86relocator)
  TESTENTRY (one_to_one)
  TESTENTRY (call_near_relative)
  TESTENTRY (call_near_relative_to_next_instruction)
#if GLIB_SIZEOF_VOID_P == 4
  TESTENTRY (call_near_gnu_get_pc_thunk)
  TESTENTRY (call_near_android_get_pc_thunk)
  TESTENTRY (call_near_indirect)
#endif
  TESTENTRY (jmp_short_outside_block)
  TESTENTRY (jmp_near_outside_block)
  TESTENTRY (jmp_register)
  TESTENTRY (jmp_indirect)
  TESTENTRY (jmp_short_to_next_instruction)
  TESTENTRY (jmp_near_to_next_instruction)
  TESTENTRY (jcc_to_jmp_to_next_instruction)
  TESTENTRY (jcc_short_within_block)
  TESTENTRY (jcc_short_outside_block)
  TESTENTRY (jcc_near_outside_block)
  TESTENTRY (jcxz_short_within_block)
  TESTENTRY (jcxz_short_outside_block)
  TESTENTRY (loop_short_within_block)
  TESTENTRY (loop_short_within_block_with_address_size_prefix)
  TESTENTRY (loop_short_outside_block)
  TESTENTRY (peek_next_write)
  TESTENTRY (skip_instruction)
  TESTENTRY (eob_and_eoi_on_jmp)
  TESTENTRY (eob_but_not_eoi_on_call)
  TESTENTRY (eob_and_eoi_on_ret)
  TESTENTRY (eob_but_not_eoi_on_jcc)
  TESTENTRY (eob_but_not_eoi_on_jcxz)
  TESTENTRY (eob_but_not_eoi_on_loop)

#if GLIB_SIZEOF_VOID_P == 8
  TESTENTRY (rip_relative_move_different_target)
  TESTENTRY (rip_relative_move_same_target)
  TESTENTRY (rip_relative_push)
  TESTENTRY (rip_relative_push_red_zone)
  TESTENTRY (rip_relative_push_word)
  TESTENTRY (rip_relative_pop)
  TESTENTRY (rip_relative_pop_red_zone)
  TESTENTRY (rip_relative_store_of_rsp)
  TESTENTRY (rip_relative_load_into_rsp_red_zone)
  TESTENTRY (rip_relative_cmpxchg)
  TESTENTRY (rip_relative_div)
  TESTENTRY (rip_relative_store_of_high_byte)
  TESTENTRY (rip_relative_with_two_register_operands)
  TESTENTRY (rip_relative_call)
  TESTENTRY (rip_relative_far_jump)
  TESTENTRY (rip_relative_far_call)
  TESTENTRY (rip_relative_adjust_offset)
  TESTENTRY (rip_relative_move_should_log_reference)
  TESTENTRY (rip_relative_move_spilling_to_absolute_address)
  TESTENTRY (rip_relative_move_spilling_to_segment_start)
  TESTENTRY (rip_relative_move_with_absolute_addressing)
  TESTENTRY (rip_relative_call_with_absolute_addressing)
  TESTENTRY (rip_relative_with_rex_b_and_absolute_addressing)
  TESTENTRY (rip_relative_with_vex_b_and_absolute_addressing)
  TESTENTRY (rip_relative_with_xop_b_and_absolute_addressing)
  TESTENTRY (rip_relative_with_evex_b_and_absolute_addressing)
  TESTENTRY (rip_relative_near_with_address_size_prefix)
  TESTENTRY (rip_relative_call_with_address_size_prefix)
  TESTENTRY (rip_relative_push_with_segment_and_address_size)
  TESTENTRY (jcc_near_outside_block_with_absolute_addressing)
  TESTENTRY (rip_relative_load_with_slotted_addressing)
  TESTENTRY (rip_relative_load_into_r12_with_slotted_addressing)
  TESTENTRY (rip_relative_load_into_r13d_with_slotted_addressing)
  TESTENTRY (rip_relative_lea_with_slotted_addressing)
  TESTENTRY (rip_relative_movzx_with_slotted_addressing)
  TESTENTRY (rip_relative_compare_with_slotted_addressing)
  TESTENTRY (rip_relative_with_rex_b_and_slotted_addressing)
  TESTENTRY (rip_relative_load_with_rex_b_and_slotted_addressing)
  TESTENTRY (rip_relative_with_vex_b_and_slotted_addressing)
  TESTENTRY (rip_relative_lea_with_address_size_and_slotted_addressing)
  TESTENTRY (rip_relative_load_into_rsp_with_slotted_addressing)
  TESTENTRY (rip_relative_push_with_slotted_addressing)
  TESTENTRY (rip_relative_call_with_slotted_addressing)
  TESTENTRY (jcc_near_outside_block_with_slotted_addressing)
#endif
TESTLIST_END ()

TESTCASE (one_to_one)
{
  guint8 input[] = {
    0x55,                         /* push ebp     */
    0x8b, 0xec,                   /* mov ebp, esp */
  };
  const cs_insn * insn;

  SETUP_RELOCATOR_WITH (input);

  insn = NULL;
  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, &insn), ==, 1);
  g_assert_cmpint (insn->id, ==, X86_INS_PUSH);
  assert_outbuf_still_zeroed_from_offset (0);

  insn = NULL;
  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, &insn), ==, 3);
  g_assert_cmpint (insn->id, ==, X86_INS_MOV);
  assert_outbuf_still_zeroed_from_offset (0);

  g_assert_true (gum_x86_relocator_write_one (&fixture->rl));
  g_assert_cmpint (memcmp (fixture->output, input, 1), ==, 0);
  assert_outbuf_still_zeroed_from_offset (1);

  g_assert_true (gum_x86_relocator_write_one (&fixture->rl));
  g_assert_cmpint (memcmp (fixture->output + 1, input + 1, 2), ==, 0);
  assert_outbuf_still_zeroed_from_offset (3);

  g_assert_false (gum_x86_relocator_write_one (&fixture->rl));
}

TESTCASE (call_near_relative)
{
  guint8 input[] = {
    0x55,                         /* push ebp     */
    0x8b, 0xec,                   /* mov ebp, esp */
    0xe8, 0x04, 0x00, 0x00, 0x00, /* call dummy   */
    0x8b, 0xe5,                   /* mov esp, ebp */
    0x5d,                         /* pop ebp      */
    0xc3,                         /* retn         */

/* dummy:                                         */
    0xc3                          /* retn         */
  };
  gint32 reloc_distance, expected_distance;

  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_read_one (&fixture->rl, NULL);
  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 8);

  gum_x86_relocator_write_all (&fixture->rl);
  g_assert_cmpint (memcmp (fixture->output + 3, input + 3, 5), !=, 0);
  reloc_distance = *((gint32 *) (fixture->output + 4));
  expected_distance =
      ((gssize) (input + 12)) - ((gssize) (fixture->output + 8));
  g_assert_cmpint (reloc_distance, ==, expected_distance);
}

TESTCASE (call_near_relative_to_next_instruction)
{
  guint8 input[] = {
    0xe8, 0x00, 0x00, 0x00, 0x00, /* call +0         */
    0x59                          /* pop xcx         */
  };
#if GLIB_SIZEOF_VOID_P == 8
  guint8 expected_output[] = {
    0x50,                         /* push rax        */
    0x48, 0xb8,                   /* mov rax, <imm>  */
          0x00, 0x00, 0x00, 0x00,
          0x00, 0x00, 0x00, 0x00,
    0x48, 0x87, 0x04, 0x24        /* xchg rax, [rsp] */
  };

  *((gpointer *) (expected_output + 3)) = input + 5;
#else
  guint8 expected_output[] = {
    0x68, 0x00, 0x00, 0x00, 0x00  /* push <imm> */
  };

  *((gpointer *) (expected_output + 1)) = input + 5;
#endif

  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 5);
  g_assert_false (gum_x86_relocator_eob (&fixture->rl));
  gum_x86_relocator_write_all (&fixture->rl);
  g_assert_cmpuint (gum_x86_writer_offset (&fixture->cw), ==,
      sizeof (expected_output));
  g_assert_cmpint (memcmp (fixture->output, expected_output,
      sizeof (expected_output)), ==, 0);
}

#if GLIB_SIZEOF_VOID_P == 4

TESTCASE (call_near_gnu_get_pc_thunk)
{
  const guint8 input[] = {
    0xe8, 0x01, 0x00, 0x00, 0x00, /* call +1         */

    0xcc,                         /* int 3          */
    0x8b, 0x0c, 0x24,             /* mov ecx, [esp] */
    0xc3                          /* ret            */
  };
  guint8 expected_output[] = {
    0xb9, 0x00, 0x00, 0x00, 0x00  /* mov ecx, <imm> */
  };

  *((guint32 *) (expected_output + 1)) = GPOINTER_TO_SIZE (input + 5);

  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_IA32);
  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 5);
  g_assert_false (gum_x86_relocator_eob (&fixture->rl));
  gum_x86_relocator_write_all (&fixture->rl);
  g_assert_cmpuint (gum_x86_writer_offset (&fixture->cw), ==,
      sizeof (expected_output));
  g_assert_cmpint (memcmp (fixture->output, expected_output,
      sizeof (expected_output)), ==, 0);
}

TESTCASE (call_near_android_get_pc_thunk)
{
  const guint8 input[] = {
    0xe8, 0x01, 0x00, 0x00, 0x00, /* call +1         */

    0xcc,                         /* int 3          */
    0x8b, 0x1c, 0x24,             /* mov ebx, [esp] */
    0xc3                          /* ret            */
  };
  guint8 expected_output[] = {
    0xbb, 0x00, 0x00, 0x00, 0x00  /* mov ebx, <imm> */
  };

  *((guint32 *) (expected_output + 1)) = GPOINTER_TO_SIZE (input + 5);

  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_IA32);
  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 5);
  g_assert_false (gum_x86_relocator_eob (&fixture->rl));
  gum_x86_relocator_write_all (&fixture->rl);
  g_assert_cmpuint (gum_x86_writer_offset (&fixture->cw), ==,
      sizeof (expected_output));
  g_assert_cmpint (memcmp (fixture->output, expected_output,
      sizeof (expected_output)), ==, 0);
}

#endif

TESTCASE (call_near_indirect)
{
  guint8 input[] = {
    0xff, 0x15, 0x78, 0x56, 0x34, 0x12 /* call ds:012345678h */
  };

  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 6);
  gum_x86_relocator_write_one (&fixture->rl);
  g_assert_cmpint (memcmp (fixture->output, input, 6), ==, 0);
}

TESTCASE (jmp_short_outside_block)
{
  guint8 input[] = {
    0xeb, 0x01  /* jmp +1 */
  };
  const gssize input_end = GPOINTER_TO_SIZE (input) + G_N_ELEMENTS (input);
  gint32 reloc_distance, expected_distance;

  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_one (&fixture->rl);

  g_assert_cmpuint (gum_x86_writer_offset (&fixture->cw), ==, 5);

  g_assert_cmphex (fixture->output[0], !=, input[0]);
  g_assert_cmphex (fixture->output[0], ==, 0xe9);

  reloc_distance = *((gint32 *) (fixture->output + 1));
  expected_distance = (input_end + 1) - ((gssize) (fixture->output + 5));
  g_assert_cmpint (reloc_distance, ==, expected_distance);
}

TESTCASE (jmp_short_to_next_instruction)
{
  guint8 input[] = {
    0xeb, 0x00, /* jmp +0 */
    0x58        /* pop eax */
  };

  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 2);
  g_assert_true (gum_x86_relocator_eob (&fixture->rl));
  g_assert_false (gum_x86_relocator_eoi (&fixture->rl));
  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 3);
  gum_x86_relocator_write_all (&fixture->rl);
  g_assert_cmpuint (gum_x86_writer_offset (&fixture->cw), ==, 1);
  g_assert_cmphex (fixture->output[0], ==, 0x58);
}

TESTCASE (jmp_near_to_next_instruction)
{
  guint8 input[] = {
    0xe9, 0x00, 0x00, 0x00, 0x00, /* jmp +0 */
    0x58                          /* pop eax */
  };

  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 5);
  g_assert_true (gum_x86_relocator_eob (&fixture->rl));
  g_assert_false (gum_x86_relocator_eoi (&fixture->rl));
  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 6);
  gum_x86_relocator_write_all (&fixture->rl);
  g_assert_cmpuint (gum_x86_writer_offset (&fixture->cw), ==, 1);
  g_assert_cmphex (fixture->output[0], ==, 0x58);
}

TESTCASE (jcc_to_jmp_to_next_instruction)
{
  guint8 input[] = {
    0x90,       /* nop     */
    0x90,       /* nop     */
    0x74, 0x00, /* je +0   */
    0xeb, 0x00, /* jmp +0  */
    0x58        /* pop eax */
  };
  guint8 expected_output[] = {
    0x90, 0x90, 0x74, 0x00, 0x58
  };

  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 1);
  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 2);
  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 4);
  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 6);
  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 7);
  gum_x86_relocator_write_all (&fixture->rl);
  gum_x86_writer_flush (&fixture->cw);

  g_assert_cmpuint (gum_x86_writer_offset (&fixture->cw), ==,
      sizeof (expected_output));
  g_assert_cmpint (memcmp (fixture->output, expected_output,
      sizeof (expected_output)), ==, 0);
}

TESTCASE (jmp_near_outside_block)
{
  guint8 input[] = {
    0xe9, 0x01, 0x00, 0x00, 0x00, /* jmp +1 */
  };
  const gssize input_end = GPOINTER_TO_SIZE (input) + G_N_ELEMENTS (input);
  gint32 reloc_distance, expected_distance;

  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_one (&fixture->rl);

  g_assert_cmpuint (gum_x86_writer_offset (&fixture->cw), ==, sizeof (input));

  g_assert_cmphex (fixture->output[0], ==, input[0]);

  reloc_distance = *((gint32 *) (fixture->output + 1));
  expected_distance = (input_end + 1) - ((gssize) (fixture->output + 5));
  g_assert_cmpint (reloc_distance, ==, expected_distance);
}

TESTCASE (jmp_register)
{
  guint8 input[] = {
    0xff, 0xe0 /* jmp eax */
  };

  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_one (&fixture->rl);

  g_assert_cmpuint (gum_x86_writer_offset (&fixture->cw), ==, sizeof (input));
  g_assert_cmpint (memcmp (fixture->output, input, 2), ==, 0);
}

TESTCASE (jmp_indirect)
{
  guint8 input[] = {
#if GLIB_SIZEOF_VOID_P == 8
    0x48,
#endif
    0xff, 0x60, 0x08
  };

  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_one (&fixture->rl);

  g_assert_cmpuint (gum_x86_writer_offset (&fixture->cw), == , sizeof (input));
  g_assert_cmpint (memcmp (fixture->output, input, sizeof (input)), == , 0);
}

TESTCASE (jcc_short_within_block)
{
  guint8 input[] = {
    0x31, 0xc0,                         /* xor eax,eax */
    0x81, 0xfb, 0x2a, 0x00, 0x00, 0x00, /* cmp ebx, 42 */
    0x75, 0x02,                         /* jnz beach   */
    0xff, 0xc0,                         /* inc eax     */

/* beach:                                              */
    0xc3                                /* retn        */
  };

  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_read_one (&fixture->rl, NULL);
  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 10);
  gum_x86_relocator_read_one (&fixture->rl, NULL);
  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==,
      sizeof (input));

  gum_x86_relocator_write_one (&fixture->rl);
  gum_x86_relocator_write_one (&fixture->rl);
  gum_x86_relocator_write_one (&fixture->rl);
  gum_x86_relocator_write_one (&fixture->rl);
  gum_x86_writer_put_inc_reg (&fixture->cw, GUM_X86_EAX);
  gum_x86_relocator_write_one (&fixture->rl);

  gum_x86_writer_flush (&fixture->cw);

  /* output should have one extra instruction of 2 bytes */
  g_assert_cmpuint (gum_x86_writer_offset (&fixture->cw), ==,
      sizeof (input) + 2);

  /* the first 9 bytes should be the same */
  g_assert_cmpint (memcmp (fixture->output, input, 9), ==, 0);

  /* the jnz offset should be adjusted to account for the extra instruction */
  g_assert_cmpint ((gint8) fixture->output[9], ==, ((gint8) input[9]) + 2);

  /* the rest should be the same */
  g_assert_cmpint (memcmp (fixture->output + 10 + 2, input + 10, 3), ==, 0);
}

TESTCASE (jcc_short_outside_block)
{
  guint8 input[] = {
    0x75, 0xfd, /* jnz -3 */
    0xc3        /* retn   */
  };
  const gssize input_start = GPOINTER_TO_SIZE (input);

  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_all (&fixture->rl);

  g_assert_cmpuint (gum_x86_writer_offset (&fixture->cw), ==, 6 + 1);
  g_assert_cmphex (fixture->output[0], ==, 0x0f);
  g_assert_cmphex (fixture->output[1], ==, 0x85);
  g_assert_cmpint (*((gint32 *) (fixture->output + 2)), ==,
      (input_start - 1) - (gssize) (fixture->output + 6));
  g_assert_cmphex (fixture->output[6], ==, input[2]);
}

TESTCASE (jcc_near_outside_block)
{
  guint8 input[] = {
    0x0f, 0x84, 0xda, 0x00, 0x00, 0x00, /* jz +218 */
    0xc3                                /* retn    */
  };
  const gssize retn_start = GPOINTER_TO_SIZE (input) + 6;

  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_all (&fixture->rl);

  g_assert_cmpuint (gum_x86_writer_offset (&fixture->cw), ==, 6 + 1);
  g_assert_cmphex (fixture->output[0], ==, 0x0f);
  g_assert_cmphex (fixture->output[1], ==, 0x84);
  g_assert_cmpint (*((gint32 *) (fixture->output + 2)), ==,
      (retn_start + 218) - (gssize) (fixture->output + 6));
  g_assert_cmphex (fixture->output[6], ==, input[6]);
}

TESTCASE (jcxz_short_within_block)
{
  guint8 input[] = {
    0xe3, 0x02,                         /* jecxz/jrcxz beach */
    0xff, 0xc0,                         /* inc eax           */

/* beach:                                                    */
    0xc3                                /* retn              */
  };
  const guint8 expected_output[] = {
    0xe3, 0x04,                         /* jecxz/jrcxz beach */
    0xff, 0xc0,                         /* inc eax           */
    0xff, 0xc0,                         /* inc eax           */

/* beach:                                                    */
    0xc3                                /* retn              */
  };

  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 2);
  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 4);
  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 5);

  gum_x86_relocator_write_one (&fixture->rl);
  gum_x86_relocator_write_one (&fixture->rl);
  gum_x86_writer_put_inc_reg (&fixture->cw, GUM_X86_EAX);
  gum_x86_relocator_write_one (&fixture->rl);

  gum_x86_writer_flush (&fixture->cw);

  assert_output_equals (expected_output);
}

TESTCASE (jcxz_short_outside_block)
{
  guint8 input[] = {
    0xe3, 0xfd, /* jecxz/jrcxz -3      */
    0xc3        /* retn                */
  };
  const gssize retn_start = GPOINTER_TO_SIZE (input) + 2;
  guint8 expected_output[] = {
    0xe3, 0x02, /* jecxz/jrcxz is_true */
    0xeb, 0x05, /* jmp is_false        */

/* is_true:                            */
    0xe9, 0xaa, 0xaa, 0xaa, 0xaa,

/* is_false:                           */
    0xc3        /* retn                */
  };

  *((gint32 *) (expected_output + 5)) =
      (retn_start - 3) - ((gssize) (fixture->output + 9));

  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_all (&fixture->rl);

  gum_x86_writer_flush (&fixture->cw);

  assert_output_equals (expected_output);
}

TESTCASE (loop_short_within_block)
{
  guint8 input[] = {
    0xe2, 0x02,                         /* loop beach        */
    0xff, 0xc0,                         /* inc eax           */

/* beach:                                                    */
    0xc3                                /* retn              */
  };
  const guint8 expected_output[] = {
    0xe2, 0x04,                         /* loop beach        */
    0xff, 0xc0,                         /* inc eax           */
    0xff, 0xc0,                         /* inc eax           */

/* beach:                                                    */
    0xc3                                /* retn              */
  };

  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 2);
  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 4);
  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 5);

  gum_x86_relocator_write_one (&fixture->rl);
  gum_x86_relocator_write_one (&fixture->rl);
  gum_x86_writer_put_inc_reg (&fixture->cw, GUM_X86_EAX);
  gum_x86_relocator_write_one (&fixture->rl);

  gum_x86_writer_flush (&fixture->cw);

  assert_output_equals (expected_output);
}

TESTCASE (loop_short_within_block_with_address_size_prefix)
{
  guint8 input[] = {
    0x67, 0xe2, 0x02,                   /* loop beach        */
    0xff, 0xc0,                         /* inc eax           */

/* beach:                                                    */
    0xc3                                /* retn              */
  };
  const guint8 expected_output[] = {
    0x67, 0xe2, 0x04,                   /* loop beach        */
    0xff, 0xc0,                         /* inc eax           */
    0xff, 0xc0,                         /* inc eax           */

/* beach:                                                    */
    0xc3                                /* retn              */
  };

  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 3);
  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 5);
  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 6);

  gum_x86_relocator_write_one (&fixture->rl);
  gum_x86_relocator_write_one (&fixture->rl);
  gum_x86_writer_put_inc_reg (&fixture->cw, GUM_X86_EAX);
  gum_x86_relocator_write_one (&fixture->rl);

  gum_x86_writer_flush (&fixture->cw);

  assert_output_equals (expected_output);
}

TESTCASE (loop_short_outside_block)
{
  guint8 input[] = {
    0xe2, 0xfd, /* loop -3             */
    0xc3        /* retn                */
  };
  const gssize retn_start = GPOINTER_TO_SIZE (input) + 2;
  guint8 expected_output[] = {
    0xe2, 0x02, /* loop is_true        */
    0xeb, 0x05, /* jmp is_false        */

/* is_true:                            */
    0xe9, 0xaa, 0xaa, 0xaa, 0xaa,

/* is_false:                           */
    0xc3        /* retn                */
  };

  *((gint32 *) (expected_output + 5)) =
      (retn_start - 3) - ((gssize) (fixture->output + 9));

  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_all (&fixture->rl);

  gum_x86_writer_flush (&fixture->cw);

  assert_output_equals (expected_output);
}

TESTCASE (peek_next_write)
{
  guint8 input[] = {
    0x31, 0xc0, /* xor eax,eax */
    0xff, 0xc0  /* inc eax     */
  };

  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_read_one (&fixture->rl, NULL);

  g_assert_cmpint (gum_x86_relocator_peek_next_write_insn (&fixture->rl)->id,
      ==, X86_INS_XOR);
  gum_x86_relocator_write_one (&fixture->rl);
  g_assert_cmpint (gum_x86_relocator_peek_next_write_insn (&fixture->rl)->id,
      ==, X86_INS_INC);
  g_assert_cmpint (gum_x86_relocator_peek_next_write_insn (&fixture->rl)->id,
      ==, X86_INS_INC);
  g_assert_true (gum_x86_relocator_peek_next_write_source (&fixture->rl)
      == input + 2);
  g_assert_true (gum_x86_relocator_write_one (&fixture->rl));
  g_assert_null (gum_x86_relocator_peek_next_write_insn (&fixture->rl));
  g_assert_null (gum_x86_relocator_peek_next_write_source (&fixture->rl));
  g_assert_false (gum_x86_relocator_write_one (&fixture->rl));
}

TESTCASE (skip_instruction)
{
  guint8 input[] = {
    0x31, 0xc0,                         /* xor eax,eax */
    0x81, 0xfb, 0x2a, 0x00, 0x00, 0x00, /* cmp ebx, 42 */
    0x75, 0x02,                         /* jnz beach   */
    0xff, 0xc0,                         /* inc eax     */

/* beach:                                              */
    0xc3                                /* retn        */
  };

  SETUP_RELOCATOR_WITH (input);

  while (!gum_x86_relocator_eoi (&fixture->rl))
    gum_x86_relocator_read_one (&fixture->rl, NULL);

  gum_x86_relocator_write_one (&fixture->rl);
  gum_x86_relocator_write_one (&fixture->rl);
  gum_x86_relocator_write_one (&fixture->rl);
  gum_x86_relocator_write_one (&fixture->rl);
  gum_x86_relocator_skip_one (&fixture->rl); /* skip retn */
  gum_x86_writer_put_inc_reg (&fixture->cw, GUM_X86_EAX); /* put "inc eax"
                                                           * there instead */

  gum_x86_writer_flush (&fixture->cw);

  /* output should be of almost the same size */
  g_assert_cmpuint (gum_x86_writer_offset (&fixture->cw), ==,
      sizeof (input) + 1);

  /* the first n - 1 bytes should be the same */
  g_assert_cmpint (memcmp (fixture->output, input, sizeof (input) - 1), ==, 0);
}

TESTCASE (eob_and_eoi_on_jmp)
{
  guint8 input[] = {
    0xeb, 0x01  /* jmp +1 */
  };

  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 2);
  g_assert_true (gum_x86_relocator_eob (&fixture->rl));
  g_assert_true (gum_x86_relocator_eoi (&fixture->rl));
  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 0);
}

TESTCASE (eob_but_not_eoi_on_call)
{
  guint8 input[] = {
    0xe8, 0x42, 0x00, 0x00, 0x00  /* call +0x42 */
  };

  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 5);
  g_assert_true (gum_x86_relocator_eob (&fixture->rl));
  g_assert_false (gum_x86_relocator_eoi (&fixture->rl));
}

TESTCASE (eob_and_eoi_on_ret)
{
  guint8 input[] = {
    0xc2, 0x04, 0x00  /* retn 4 */
  };

  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 3);
  g_assert_true (gum_x86_relocator_eob (&fixture->rl));
  g_assert_true (gum_x86_relocator_eoi (&fixture->rl));
  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 0);
}

TESTCASE (eob_but_not_eoi_on_jcc)
{
  guint8 input[] = {
    0x74, 0x01, /* jz +1  */
    0xc3        /* ret    */
  };

  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 2);
  g_assert_true (gum_x86_relocator_eob (&fixture->rl));
  g_assert_false (gum_x86_relocator_eoi (&fixture->rl));
  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 3);
  g_assert_true (gum_x86_relocator_eoi (&fixture->rl));
  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 0);
}

TESTCASE (eob_but_not_eoi_on_jcxz)
{
  guint8 input[] = {
    0xe3, 0x01, /* jecxz/jrcxz +1 */
    0xc3        /* ret            */
  };

  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 2);
  g_assert_true (gum_x86_relocator_eob (&fixture->rl));
  g_assert_false (gum_x86_relocator_eoi (&fixture->rl));
  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 3);
  g_assert_true (gum_x86_relocator_eoi (&fixture->rl));
  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 0);
}

TESTCASE (eob_but_not_eoi_on_loop)
{
  guint8 input[] = {
    0xe2, 0x01, /* loop +1 */
    0xc3        /* ret     */
  };

  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 2);
  g_assert_true (gum_x86_relocator_eob (&fixture->rl));
  g_assert_false (gum_x86_relocator_eoi (&fixture->rl));
  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 3);
  g_assert_true (gum_x86_relocator_eoi (&fixture->rl));
  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 0);
}

#if GLIB_SIZEOF_VOID_P == 8

TESTCASE (rip_relative_move_different_target)
{
  static guint8 input[] = {
    0x8b, 0x15, 0x01, 0x00, 0x00, 0x00, /* mov edx, [rip + 1] */
    0xc3,                               /* ret                */
    0x01, 0x02, 0x03, 0x04
  };
  guint8 expected_output[] = {
    0x56,                               /* push rsi           */
    0x48, 0xbe, 0xff, 0xff, 0xff, 0xff, /* mov rsi, <rip>     */
                0xff, 0xff, 0xff, 0xff,
    0x8b, 0x96, 0x01, 0x00, 0x00, 0x00, /* mov edx, [rsi + 1] */
    0x5e                                /* pop rsi            */
  };

  /*
   * Since our test fixture writes our output to a stack buffer, we mark our
   * input buffer as static so that it is part of the .data section and thus
   * more than 2GB from the stack. This means we can test the cases when the
   * offset to the RIP relative instruction can't simply be modified.
   */
  g_assert (((input - expected_output) < G_MININT32) ||
      ((input - expected_output) > G_MAXINT32));

  *((gpointer *) (expected_output + 3)) = (gpointer) (input + 6);

  gum_x86_writer_set_target_abi (&fixture->cw, GUM_ABI_WINDOWS);
  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);
}

TESTCASE (rip_relative_move_same_target)
{
  static guint8 input[] = {
    0x8b, 0x05, 0x01, 0x00, 0x00, 0x00, /* mov eax, [rip + 1] */
    0xc3,                               /* ret                */
    0x01, 0x02, 0x03, 0x04
  };
  guint8 expected_output[] = {
    0x56,                               /* push rsi           */
    0x48, 0xbe, 0xff, 0xff, 0xff, 0xff, /* mov rsi, <rip>     */
                0xff, 0xff, 0xff, 0xff,
    0x8b, 0x86, 0x01, 0x00, 0x00, 0x00, /* mov eax, [rsi + 1] */
    0x5e                                /* pop rsi            */
  };

  /*
   * Since our test fixture writes our output to a stack buffer, we mark our
   * input buffer as static so that it is part of the .data section and thus
   * more than 2GB from the stack. This means we can test the cases when the
   * offset to the RIP relative instruction can't simply be modified.
   */
  g_assert (((input - expected_output) < G_MININT32) ||
      ((input - expected_output) > G_MAXINT32));

  *((gpointer *) (expected_output + 3)) = (gpointer) (input + 6);

  gum_x86_writer_set_target_abi (&fixture->cw, GUM_ABI_WINDOWS);
  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);
}

TESTCASE (rip_relative_push)
{
  static const guint8 input[] = {
    0xff, 0x35,                         /* push [rip + imm32]   */
    0x01, 0x02, 0x03, 0x04
  };
  guint8 expected_output[] = {
    0x48, 0x8d, 0xa4, 0x24, 0xf8, 0xff, /* lea rsp, [rsp - 8]         */
          0xff, 0xff,
    0x57,                               /* push rdi                   */
    0x48, 0xbf, 0xff, 0xff, 0xff, 0xff, /* mov rdi, <rip>             */
          0xff, 0xff, 0xff, 0xff,
    0xff, 0xb7, 0x01, 0x02, 0x03, 0x04, /* push qword [rdi + <imm32>] */
    0x8f, 0x84, 0x24, 0x08, 0x00, 0x00, /* pop qword [rsp + 8]        */
          0x00,
    0x5f,                               /* pop rdi                    */
  };

  /*
   * Since our test fixture writes our output to a stack buffer, we mark our
   * input buffer as static so that it is part of the .data section and thus
   * more than 2GB from the stack. This means we can test the cases when the
   * offset to the RIP relative instruction can't simply be modified.
   */
  g_assert (((input - expected_output) < G_MININT32) ||
      ((input - expected_output) > G_MAXINT32));

  *((gpointer *) (expected_output + 11)) = (gpointer) (input + 6);

  gum_x86_writer_set_target_abi (&fixture->cw, GUM_ABI_WINDOWS);
  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);
}

TESTCASE (rip_relative_push_red_zone)
{
  static const guint8 input[] = {
    0xff, 0x35,                         /* push [rip + imm32]   */
    0x01, 0x02, 0x03, 0x04
  };
  guint8 expected_output[] = {
    0x48, 0x8d, 0xa4, 0x24, 0x78, 0xff, /* lea rsp, [rsp - 136]       */
          0xff, 0xff,
    0x57,                               /* push rdi                   */
    0x48, 0xbf, 0xff, 0xff, 0xff, 0xff, /* mov rdi, <rip>             */
          0xff, 0xff, 0xff, 0xff,
    0xff, 0xb7, 0x01, 0x02, 0x03, 0x04, /* push qword [rdi + <imm32>] */
    0x8f, 0x84, 0x24, 0x88, 0x00, 0x00, /* pop qword [rsp + 136]      */
          0x00,
    0x5f,                               /* pop rdi                    */
    0x48, 0x8d, 0xa4, 0x24, 0x80, 0x00, /* lea rsp, [rsp + 128]       */
          0x00, 0x00,
  };

  /*
   * Since our test fixture writes our output to a stack buffer, we mark our
   * input buffer as static so that it is part of the .data section and thus
   * more than 2GB from the stack. This means we can test the cases when the
   * offset to the RIP relative instruction can't simply be modified.
   */
  g_assert (((input - expected_output) < G_MININT32) ||
      ((input - expected_output) > G_MAXINT32));

  *((gpointer *) (expected_output + 11)) = (gpointer) (input + 6);

  gum_x86_writer_set_target_abi (&fixture->cw, GUM_ABI_UNIX);
  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);
}

TESTCASE (rip_relative_push_word)
{
  const guint8 input[] = {
    0x66, 0xff, 0x35, 0x01, 0x00, 0x00, /* push word [rip + 1]        */
          0x00,
  };
  guint8 expected_output[] = {
    0x48, 0x8d, 0xa4, 0x24, 0xfe, 0xff, /* lea rsp, [rsp - 2]         */
          0xff, 0xff,
    0x57,                               /* push rdi                   */
    0x48, 0xbf, 0xff, 0xff, 0xff, 0xff, /* mov rdi, <rip>             */
          0xff, 0xff, 0xff, 0xff,
    0x66, 0xff, 0xb7, 0x01, 0x00, 0x00, /* push word [rdi + 1]        */
          0x00,
    0x66, 0x8f, 0x84, 0x24, 0x08, 0x00, /* pop word [rsp + 8]         */
          0x00, 0x00,
    0x5f,                               /* pop rdi                    */
  };

  *((gpointer *) (gpointer) (expected_output + 11)) = (gpointer) (input + 7);

  fixture->cw.addressing = GUM_X86_ADDRESSING_ABSOLUTE;
  gum_x86_writer_set_target_abi (&fixture->cw, GUM_ABI_WINDOWS);
  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);
}

TESTCASE (rip_relative_pop)
{
  const guint8 input[] = {
    0x8f, 0x05, 0x01, 0x00, 0x00, 0x00, /* pop qword [rip + 1]        */
  };
  guint8 expected_output[] = {
    0x56,                               /* push rsi                   */
    0x48, 0xbe, 0xff, 0xff, 0xff, 0xff, /* mov rsi, <rip>             */
          0xff, 0xff, 0xff, 0xff,
    0xff, 0xb4, 0x24, 0x08, 0x00, 0x00, /* push qword [rsp + 8]       */
          0x00,
    0x8f, 0x86, 0x01, 0x00, 0x00, 0x00, /* pop qword [rsi + 1]        */
    0x5e,                               /* pop rsi                    */
    0x48, 0x8d, 0xa4, 0x24, 0x08, 0x00, /* lea rsp, [rsp + 8]         */
          0x00, 0x00,
  };

  *((gpointer *) (gpointer) (expected_output + 3)) = (gpointer) (input + 6);

  fixture->cw.addressing = GUM_X86_ADDRESSING_ABSOLUTE;
  gum_x86_writer_set_target_abi (&fixture->cw, GUM_ABI_WINDOWS);
  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);
}

TESTCASE (rip_relative_pop_red_zone)
{
  const guint8 input[] = {
    0x8f, 0x05, 0x01, 0x00, 0x00, 0x00, /* pop qword [rip + 1]        */
  };
  guint8 expected_output[] = {
    0x48, 0x8d, 0xa4, 0x24, 0x80, 0xff, /* lea rsp, [rsp - 128]       */
          0xff, 0xff,
    0x56,                               /* push rsi                   */
    0x48, 0xbe, 0xff, 0xff, 0xff, 0xff, /* mov rsi, <rip>             */
          0xff, 0xff, 0xff, 0xff,
    0xff, 0xb4, 0x24, 0x88, 0x00, 0x00, /* push qword [rsp + 136]     */
          0x00,
    0x8f, 0x86, 0x01, 0x00, 0x00, 0x00, /* pop qword [rsi + 1]        */
    0x5e,                               /* pop rsi                    */
    0x48, 0x8d, 0xa4, 0x24, 0x88, 0x00, /* lea rsp, [rsp + 136]       */
          0x00, 0x00,
  };

  *((gpointer *) (gpointer) (expected_output + 11)) = (gpointer) (input + 6);

  fixture->cw.addressing = GUM_X86_ADDRESSING_ABSOLUTE;
  gum_x86_writer_set_target_abi (&fixture->cw, GUM_ABI_UNIX);
  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);
}

TESTCASE (rip_relative_store_of_rsp)
{
  const guint8 input[] = {
    0x48, 0x89, 0x25, 0x01, 0x00, 0x00, /* mov [rip + 1], rsp         */
          0x00,
  };
  guint8 expected_output[] = {
    0x56,                               /* push rsi                   */
    0x57,                               /* push rdi                   */
    0x48, 0x8d, 0xbc, 0x24, 0x10, 0x00, /* lea rdi, [rsp + 16]        */
          0x00, 0x00,
    0x48, 0xbe, 0xff, 0xff, 0xff, 0xff, /* mov rsi, <rip>             */
          0xff, 0xff, 0xff, 0xff,
    0x48, 0x89, 0xbe, 0x01, 0x00, 0x00, /* mov [rsi + 1], rdi         */
          0x00,
    0x48, 0x87, 0x3c, 0x24,             /* xchg [rsp], rdi            */
    0x48, 0x8b, 0x74, 0x24, 0x08,       /* mov rsi, [rsp + 8]         */
    0x5c,                               /* pop rsp                    */
  };

  *((gpointer *) (gpointer) (expected_output + 12)) = (gpointer) (input + 7);

  fixture->cw.addressing = GUM_X86_ADDRESSING_ABSOLUTE;
  gum_x86_writer_set_target_abi (&fixture->cw, GUM_ABI_WINDOWS);
  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);
}

TESTCASE (rip_relative_load_into_rsp_red_zone)
{
  const guint8 input[] = {
    0x48, 0x8b, 0x25, 0x01, 0x00, 0x00, /* mov rsp, [rip + 1]         */
          0x00,
  };
  guint8 expected_output[] = {
    0x48, 0x8d, 0xa4, 0x24, 0x80, 0xff, /* lea rsp, [rsp - 128]       */
          0xff, 0xff,
    0x56,                               /* push rsi                   */
    0x57,                               /* push rdi                   */
    0x48, 0x8d, 0xbc, 0x24, 0x90, 0x00, /* lea rdi, [rsp + 144]       */
          0x00, 0x00,
    0x48, 0xbe, 0xff, 0xff, 0xff, 0xff, /* mov rsi, <rip>             */
          0xff, 0xff, 0xff, 0xff,
    0x48, 0x8b, 0xbe, 0x01, 0x00, 0x00, /* mov rdi, [rsi + 1]         */
          0x00,
    0x48, 0x87, 0x3c, 0x24,             /* xchg [rsp], rdi            */
    0x48, 0x8b, 0x74, 0x24, 0x08,       /* mov rsi, [rsp + 8]         */
    0x5c,                               /* pop rsp                    */
  };

  *((gpointer *) (gpointer) (expected_output + 20)) = (gpointer) (input + 7);

  fixture->cw.addressing = GUM_X86_ADDRESSING_ABSOLUTE;
  gum_x86_writer_set_target_abi (&fixture->cw, GUM_ABI_UNIX);
  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);
}

TESTCASE (rip_relative_cmpxchg)
{
  static const guint8 input[] = {
    0xf0, 0x48, 0x0f, 0xb1, 0x0d,       /* lock cmpxchg [rip + 1], rcx */
          0x01, 0x00, 0x00, 0x00
  };
  guint8 expected_output[] = {
    0x56,                               /* push rsi           */
    0x48, 0xbe, 0xff, 0xff, 0xff, 0xff, /* mov rsi, <rip>     */
                0xff, 0xff, 0xff, 0xff,
    0xf0, 0x48, 0x0f, 0xb1, 0x8e,       /* lock cmpxchg [rsi + 1], rcx */
                0x01, 0x00, 0x00, 0x00,
    0x5e                                /* pop rsi            */
  };

  /*
   * Since our test fixture writes our output to a stack buffer, we mark our
   * input buffer as static so that it is part of the .data section and thus
   * more than 2GB from the stack. This means we can test the cases when the
   * offset to the RIP relative instruction can't simply be modified.
   */
  g_assert (((input - expected_output) < G_MININT32) ||
      ((input - expected_output) > G_MAXINT32));

  *((gpointer *) (expected_output + 3)) = (gpointer) (input + 9);

  gum_x86_writer_set_target_abi (&fixture->cw, GUM_ABI_WINDOWS);
  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);
}

TESTCASE (rip_relative_div)
{
  const guint8 input[] = {
    0xf7, 0x35, 0x01, 0x00, 0x00, 0x00, /* div dword [rip + 1]        */
  };
  guint8 expected_output[] = {
    0x57,                               /* push rdi                   */
    0x48, 0xbf, 0xff, 0xff, 0xff, 0xff, /* mov rdi, <rip>             */
                0xff, 0xff, 0xff, 0xff,
    0xf7, 0xb7, 0x01, 0x00, 0x00, 0x00, /* div dword [rdi + 1]        */
    0x5f                                /* pop rdi                    */
  };

  *((gpointer *) (gpointer) (expected_output + 3)) = (gpointer) (input + 6);

  fixture->cw.addressing = GUM_X86_ADDRESSING_ABSOLUTE;
  gum_x86_writer_set_target_abi (&fixture->cw, GUM_ABI_WINDOWS);
  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);
}

TESTCASE (rip_relative_store_of_high_byte)
{
  const guint8 input[] = {
    0x88, 0x25, 0x01, 0x00, 0x00, 0x00, /* mov [rip + 1], ah          */
  };
  guint8 expected_output[] = {
    0x56,                               /* push rsi                   */
    0x48, 0xbe, 0xff, 0xff, 0xff, 0xff, /* mov rsi, <rip>             */
                0xff, 0xff, 0xff, 0xff,
    0x88, 0xa6, 0x01, 0x00, 0x00, 0x00, /* mov [rsi + 1], ah          */
    0x5e                                /* pop rsi                    */
  };

  *((gpointer *) (gpointer) (expected_output + 3)) = (gpointer) (input + 6);

  fixture->cw.addressing = GUM_X86_ADDRESSING_ABSOLUTE;
  gum_x86_writer_set_target_abi (&fixture->cw, GUM_ABI_WINDOWS);
  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);
}

TESTCASE (rip_relative_with_two_register_operands)
{
  const guint8 input[] = {
    0xc4, 0xe2, 0x48, 0xf7, 0x3d,       /* bextr edi, [rip + 1], esi  */
          0x01, 0x00, 0x00, 0x00,
  };
  guint8 expected_output[] = {
    0x55,                               /* push rbp                   */
    0x48, 0xbd, 0xff, 0xff, 0xff, 0xff, /* mov rbp, <rip>             */
                0xff, 0xff, 0xff, 0xff,
    0xc4, 0xe2, 0x48, 0xf7, 0xbd,       /* bextr edi, [rbp + 1], esi  */
          0x01, 0x00, 0x00, 0x00,
    0x5d                                /* pop rbp                    */
  };

  *((gpointer *) (gpointer) (expected_output + 3)) = (gpointer) (input + 9);

  fixture->cw.addressing = GUM_X86_ADDRESSING_ABSOLUTE;
  gum_x86_writer_set_target_abi (&fixture->cw, GUM_ABI_WINDOWS);
  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);
}

TESTCASE (rip_relative_call)
{
  const guint8 input_template[] = {
    0xff, 0x15,                   /* call [rip + 0x1234] */
          0x34, 0x12, 0x00, 0x00
  };
  static guint8 input[sizeof (input_template) + 0x1234];
  guint8 expected_output[] = {
    0x50,                         /* push rax */
    0x48, 0xb8,                   /* movabs rax, <return_address> */
          0x00, 0x00, 0x00, 0x00,
          0x00, 0x00, 0x00, 0x00,
    0x48, 0x87, 0x04, 0x24,       /* xchg qword [rsp], rax */

    0x50,                         /* push rax */
    0x48, 0xb8,                   /* movabs rax, <target_address> */
          0x00, 0x00, 0x00, 0x00,
          0x00, 0x00, 0x00, 0x00,
    0x48, 0x8b, 0x40, 0x00,       /* mov rax, qword [rax] */
    0x48, 0x87, 0x04, 0x24,       /* xchg qword [rsp], rax */
    0xc3,                         /* ret */
    /* return_address: */
  };

  /*
   * Our input buffer must be at least 0x1234 + 6 bytes long to avoid GCC
   * warning about static array bounds checking. Since our test fixture writes
   * our output to a stack buffer, we want to mark our input buffer as static so
   * that it is part of the image and thus more than 2GB from the stack. This
   * means we can test the cases when the offset to the RIP relative
   * instruction can't simply be modified. To avoid bloating the image though,
   * we instead copy in a template so that our input buffer can be uninitialized
   * and actually reside in the .bss section.
   */
  memcpy (input, input_template, sizeof (input_template));
  g_assert (((input - expected_output) < G_MININT32) ||
      ((input - expected_output) > G_MAXINT32));

  *((gpointer *) (expected_output + 3)) =
      fixture->output + sizeof (expected_output);
  *((gpointer *) (expected_output + 18)) =
      (gpointer) (input + 6 + 0x1234);

  gum_x86_writer_set_target_abi (&fixture->cw, GUM_ABI_UNIX);
  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 6);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);
}

TESTCASE (rip_relative_far_jump)
{
  const guint8 input[] = {
    0xff, 0x2d, 0x01, 0x00, 0x00, 0x00, /* jmp far [rip + 1]          */
  };
  guint8 expected_output[] = {
    0x48, 0x8d, 0xa4, 0x24, 0x70, 0xff, /* lea rsp, [rsp - 144]       */
          0xff, 0xff,
    0x50,                               /* push rax                   */
    0x51,                               /* push rcx                   */
    0x48, 0xb8, 0xff, 0xff, 0xff, 0xff, /* mov rax, <address>         */
          0xff, 0xff, 0xff, 0xff,
    0x8b, 0x48, 0x00,                   /* mov ecx, [rax + 0]         */
    0x48, 0x89, 0x4c, 0x24, 0x10,       /* mov [rsp + 16], rcx        */
    0x0f, 0xb7, 0x48, 0x04,             /* movzx ecx, word [rax + 4]  */
    0x48, 0x89, 0x4c, 0x24, 0x18,       /* mov [rsp + 24], rcx        */
    0x59,                               /* pop rcx                    */
    0x58,                               /* pop rax                    */
    0x48, 0xca, 0x80, 0x00,             /* retfq 128                  */
  };

  *((gpointer *) (gpointer) (expected_output + 12)) =
      (gpointer) (input + 6 + 1);

  fixture->cw.addressing = GUM_X86_ADDRESSING_ABSOLUTE;
  gum_x86_writer_set_target_abi (&fixture->cw, GUM_ABI_UNIX);
  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);
}

TESTCASE (rip_relative_far_call)
{
  const guint8 input[] = {
    0xff, 0x1d, 0x01, 0x00, 0x00, 0x00, /* call far [rip + 1]         */
  };
  guint8 expected_output[] = {
    0x48, 0x8d, 0xa4, 0x24, 0xe8, 0xff, /* lea rsp, [rsp - 24]        */
          0xff, 0xff,
    0x50,                               /* push rax                   */
    0x51,                               /* push rcx                   */
    0x48, 0xb8, 0xff, 0xff, 0xff, 0xff, /* mov rax, <address>         */
          0xff, 0xff, 0xff, 0xff,
    0x8b, 0x48, 0x00,                   /* mov ecx, [rax + 0]         */
    0x48, 0x89, 0x4c, 0x24, 0x10,       /* mov [rsp + 16], rcx        */
    0x0f, 0xb7, 0x48, 0x04,             /* movzx ecx, word [rax + 4]  */
    0x48, 0x89, 0x4c, 0x24, 0x18,       /* mov [rsp + 24], rcx        */
    0x48, 0x8d, 0x0d, 0x10, 0x00, 0x00, /* lea rcx, [rip + 16]        */
          0x00,
    0x89, 0x4c, 0x24, 0x20,             /* mov [rsp + 32], ecx        */
    0x8c, 0xc9,                         /* mov ecx, cs                */
    0x89, 0x4c, 0x24, 0x24,             /* mov [rsp + 36], ecx        */
    0x59,                               /* pop rcx                    */
    0x58,                               /* pop rax                    */
    0x48, 0xca, 0x00, 0x00,             /* retfq 0                    */
  };

  *((gpointer *) (gpointer) (expected_output + 12)) =
      (gpointer) (input + 6 + 1);

  fixture->cw.addressing = GUM_X86_ADDRESSING_ABSOLUTE;
  gum_x86_writer_set_target_abi (&fixture->cw, GUM_ABI_WINDOWS);
  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);
}

TESTCASE (rip_relative_adjust_offset)
{
  guint8 input[] = {
    0x48, 0x8b, 0x05,             /* mov rax, qword ptr [rip + 0x140bc6a] */
          0x6a, 0xbc, 0x40, 0x01,
  };
  guint8 expected_output[] = {
    0x48, 0x8b, 0x05,             /* mov rax, qword ptr [rip - 0x1d98dcc] */
           0x34, 0x72, 0x26, 0xfe,
  };

  SETUP_RELOCATOR_WITH (input);
  fixture->rl.input_pc = G_GUINT64_CONSTANT (0x10007043f);
  fixture->rl.output->pc = G_GUINT64_CONSTANT (0x103214e75);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);
}

TESTCASE (rip_relative_move_should_log_reference)
{
  const guint8 input[] = {
    0x83, 0x3d, 0x10, 0x00, 0x00, 0x00, /* cmp dword [rip + 0x10], 5 */
          0x05
  };
  const GumAddress output = GUM_ADDRESS (fixture->output);
  const GumAddress target = GUM_ADDRESS (input) + sizeof (input) + 0x10;
  guint8 expected_output[] = {
    0x83, 0x3d, 0x00, 0x00, 0x00, 0x00, /* cmp dword [rip + x], 5    */
          0x05
  };
  GumMetalArray log;

  *((gint32 *) (gpointer) (expected_output + 2)) =
      GINT32_TO_LE ((gint32) (target - (output + sizeof (expected_output))));

  gum_metal_array_init (&log, sizeof (GumX86Reference));
  fixture->cw.reference_log = &log;
  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);

  g_assert_cmpuint (log.length, ==, 1);
  assert_reference_equals (&log, 0, GUM_X86_REFERENCE_PC_RELATIVE, 4,
      output + 2, output + 7, target);

  fixture->cw.reference_log = NULL;
  gum_metal_array_free (&log);
}

TESTCASE (rip_relative_move_spilling_to_absolute_address)
{
  static guint8 input[] = {
    0x8b, 0x15, 0x01, 0x00, 0x00, 0x00, /* mov edx, [rip + 1]       */
  };
  guint8 expected_output[] = {
    0x48, 0x89, 0x34, 0x25, 0x40, 0x10, /* mov [0xffffffff80001040], */
          0x00, 0x80,                   /*     rsi                   */
    0x48, 0xbe, 0xff, 0xff, 0xff, 0xff, /* mov rsi, <rip>           */
                0xff, 0xff, 0xff, 0xff,
    0x8b, 0x96, 0x01, 0x00, 0x00, 0x00, /* mov edx, [rsi + 1]       */
    0x48, 0x8b, 0x34, 0x25, 0x40, 0x10, /* mov rsi,                  */
          0x00, 0x80,                   /*     [0xffffffff80001040]  */
  };

  *((gpointer *) (expected_output + 10)) = (gpointer) (input + 6);

  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  _gum_x86_relocator_write_one_no_label_spilling_to (&fixture->rl,
      X86_REG_DS, 0x80001040);
  assert_output_equals (expected_output);
}

TESTCASE (rip_relative_move_spilling_to_segment_start)
{
  static guint8 input[] = {
    0x8b, 0x15, 0x01, 0x00, 0x00, 0x00, /* mov edx, [rip + 1]       */
  };
  guint8 expected_output[] = {
    0x65, 0x48, 0x89, 0x34, 0x25, 0x00, /* mov gs:[0], rsi          */
          0x00, 0x00, 0x00,
    0x48, 0xbe, 0xff, 0xff, 0xff, 0xff, /* mov rsi, <rip>           */
                0xff, 0xff, 0xff, 0xff,
    0x8b, 0x96, 0x01, 0x00, 0x00, 0x00, /* mov edx, [rsi + 1]       */
    0x65, 0x48, 0x8b, 0x34, 0x25, 0x00, /* mov rsi, gs:[0]          */
          0x00, 0x00, 0x00,
  };

  *((gpointer *) (expected_output + 11)) = (gpointer) (input + 6);

  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  _gum_x86_relocator_write_one_no_label_spilling_to (&fixture->rl,
      X86_REG_GS, 0);
  assert_output_equals (expected_output);
}

TESTCASE (rip_relative_move_with_absolute_addressing)
{
  const guint8 input[] = {
    0x8b, 0x15, 0x01, 0x00, 0x00, 0x00, /* mov edx, [rip + 1] */
  };
  const GumAddress output = GUM_ADDRESS (fixture->output);
  guint8 expected_output[] = {
    0x56,                               /* push rsi           */
    0x48, 0xbe, 0xff, 0xff, 0xff, 0xff, /* mov rsi, <rip>     */
                0xff, 0xff, 0xff, 0xff,
    0x8b, 0x96, 0x01, 0x00, 0x00, 0x00, /* mov edx, [rsi + 1] */
    0x5e                                /* pop rsi            */
  };
  GumMetalArray log;

  *((gpointer *) (gpointer) (expected_output + 3)) = (gpointer) (input + 6);

  gum_metal_array_init (&log, sizeof (GumX86Reference));
  fixture->cw.reference_log = &log;
  fixture->cw.addressing = GUM_X86_ADDRESSING_ABSOLUTE;
  gum_x86_writer_set_target_abi (&fixture->cw, GUM_ABI_WINDOWS);
  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);

  g_assert_cmpuint (log.length, ==, 1);
  assert_reference_equals (&log, 0, GUM_X86_REFERENCE_ADDRESS, 8,
      output + 3, output + 11, GUM_ADDRESS (input + 6));

  fixture->cw.reference_log = NULL;
  gum_metal_array_free (&log);
}

TESTCASE (rip_relative_with_rex_b_and_absolute_addressing)
{
  const guint8 input[] = {
    0x41, 0x8b, 0x15, 0x01, 0x00, 0x00, /* mov edx, [rip + 1] (REX.B) */
          0x00,
  };
  guint8 expected_output[] = {
    0x56,                               /* push rsi                   */
    0x48, 0xbe, 0xff, 0xff, 0xff, 0xff, /* mov rsi, <rip>             */
                0xff, 0xff, 0xff, 0xff,
    0x40, 0x8b, 0x96, 0x01, 0x00, 0x00, /* mov edx, [rsi + 1]         */
          0x00,
    0x5e                                /* pop rsi                    */
  };

  *((gpointer *) (gpointer) (expected_output + 3)) = (gpointer) (input + 7);

  fixture->cw.addressing = GUM_X86_ADDRESSING_ABSOLUTE;
  gum_x86_writer_set_target_abi (&fixture->cw, GUM_ABI_WINDOWS);
  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);
}

TESTCASE (rip_relative_call_with_absolute_addressing)
{
  const guint8 input[] = {
    0xff, 0x15,                   /* call [rip + 0x1234] */
          0x34, 0x12, 0x00, 0x00
  };
  const GumAddress output = GUM_ADDRESS (fixture->output);
  const GumAddress target_slot = GUM_ADDRESS (input) + sizeof (input) + 0x1234;
  guint8 expected_output[] = {
    0x50,                         /* push rax */
    0x48, 0xb8,                   /* movabs rax, <return_address> */
          0x00, 0x00, 0x00, 0x00,
          0x00, 0x00, 0x00, 0x00,
    0x48, 0x87, 0x04, 0x24,       /* xchg qword [rsp], rax */

    0x50,                         /* push rax */
    0x48, 0xb8,                   /* movabs rax, <target_slot> */
          0x00, 0x00, 0x00, 0x00,
          0x00, 0x00, 0x00, 0x00,
    0x48, 0x8b, 0x40, 0x00,       /* mov rax, qword [rax] */
    0x48, 0x87, 0x04, 0x24,       /* xchg qword [rsp], rax */
    0xc3,                         /* ret */
    /* return_address: */
  };
  const GumAddress return_address = output + sizeof (expected_output);
  GumMetalArray log;

  *((guint64 *) (gpointer) (expected_output + 3)) =
      GUINT64_TO_LE (return_address);
  *((guint64 *) (gpointer) (expected_output + 18)) =
      GUINT64_TO_LE (target_slot);

  gum_metal_array_init (&log, sizeof (GumX86Reference));
  fixture->cw.reference_log = &log;
  fixture->cw.addressing = GUM_X86_ADDRESSING_ABSOLUTE;
  gum_x86_writer_set_target_abi (&fixture->cw, GUM_ABI_UNIX);
  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 6);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);

  g_assert_cmpuint (log.length, ==, 2);
  assert_reference_equals (&log, 0, GUM_X86_REFERENCE_ADDRESS, 8,
      output + 3, output + 11, return_address);
  assert_reference_equals (&log, 1, GUM_X86_REFERENCE_ADDRESS, 8,
      output + 18, output + 26, target_slot);

  fixture->cw.reference_log = NULL;
  gum_metal_array_free (&log);
}

TESTCASE (rip_relative_with_vex_b_and_absolute_addressing)
{
  const guint8 input[] = {
    0xc4, 0xc1, 0x7c, 0x28, 0x15,       /* vmovaps ymm2, [rip + 1]    */
          0x01, 0x00, 0x00, 0x00,       /* (VEX.B)                    */
  };
  guint8 expected_output[] = {
    0x56,                               /* push rsi                   */
    0x48, 0xbe, 0xff, 0xff, 0xff, 0xff, /* mov rsi, <rip>             */
                0xff, 0xff, 0xff, 0xff,
    0xc4, 0xe1, 0x7c, 0x28, 0x96,       /* vmovaps ymm2, [rsi + 1]    */
          0x01, 0x00, 0x00, 0x00,
    0x5e                                /* pop rsi                    */
  };

  *((gpointer *) (gpointer) (expected_output + 3)) =
      (gpointer) (input + 9);

  fixture->cw.addressing = GUM_X86_ADDRESSING_ABSOLUTE;
  gum_x86_writer_set_target_abi (&fixture->cw, GUM_ABI_WINDOWS);
  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 9);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);
}

TESTCASE (rip_relative_with_xop_b_and_absolute_addressing)
{
  const guint8 input[] = {
    0x8f, 0xc9, 0x78, 0x81, 0x15,       /* vfrczps xmm2, [rip + 1]    */
          0x01, 0x00, 0x00, 0x00,       /* (XOP.B)                    */
  };
  guint8 expected_output[] = {
    0x56,                               /* push rsi                   */
    0x48, 0xbe, 0xff, 0xff, 0xff, 0xff, /* mov rsi, <rip>             */
                0xff, 0xff, 0xff, 0xff,
    0x8f, 0xe9, 0x78, 0x81, 0x96,       /* vfrczps xmm2, [rsi + 1]    */
          0x01, 0x00, 0x00, 0x00,
    0x5e                                /* pop rsi                    */
  };

  *((gpointer *) (gpointer) (expected_output + 3)) =
      (gpointer) (input + 9);

  fixture->cw.addressing = GUM_X86_ADDRESSING_ABSOLUTE;
  gum_x86_writer_set_target_abi (&fixture->cw, GUM_ABI_WINDOWS);
  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 9);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);
}

TESTCASE (rip_relative_with_evex_b_and_absolute_addressing)
{
  const guint8 input[] = {
    0x62, 0xd1, 0x7c, 0x48, 0x28, 0x15, /* vmovaps zmm2, [rip + 1]    */
          0x01, 0x00, 0x00, 0x00,       /* (EVEX.B)                   */
  };
  guint8 expected_output[] = {
    0x56,                               /* push rsi                   */
    0x48, 0xbe, 0xff, 0xff, 0xff, 0xff, /* mov rsi, <rip>             */
                0xff, 0xff, 0xff, 0xff,
    0x62, 0xf1, 0x7c, 0x48, 0x28, 0x96, /* vmovaps zmm2, [rsi + 1]    */
          0x01, 0x00, 0x00, 0x00,
    0x5e                                /* pop rsi                    */
  };

  *((gpointer *) (gpointer) (expected_output + 3)) =
      (gpointer) (input + 10);

  fixture->cw.addressing = GUM_X86_ADDRESSING_ABSOLUTE;
  gum_x86_writer_set_target_abi (&fixture->cw, GUM_ABI_WINDOWS);
  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 10);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);
}

TESTCASE (rip_relative_near_with_address_size_prefix)
{
  const guint8 input[] = {
    0x67, 0x8b, 0x15, 0x01, 0x00, 0x00, /* mov edx, [eip + 1]         */
          0x00,
  };
  guint8 expected_output[] = {
    0x67, 0x8b, 0x15, 0x00, 0x00, 0x00, /* mov edx, [eip + <disp>]    */
          0x00,
  };
  const GumAddress target = GUM_ADDRESS (input) + sizeof (input) + 1;
  gint32 disp;

  disp = GINT32_TO_LE ((gint32) (target -
      (GUM_ADDRESS (fixture->output) + sizeof (expected_output))));
  memcpy (expected_output + 3, &disp, sizeof (disp));

  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);
}

TESTCASE (rip_relative_call_with_address_size_prefix)
{
  const guint8 input[] = {
    0x67, 0xff, 0x15,             /* call [eip + 0x1234] */
          0x34, 0x12, 0x00, 0x00
  };
  const GumAddress output = GUM_ADDRESS (fixture->output);
  const GumAddress target_slot = GUM_ADDRESS (input) + sizeof (input) + 0x1234;
  guint8 expected_output[] = {
    0x50,                         /* push rax */
    0x48, 0xb8,                   /* movabs rax, <return_address> */
          0x00, 0x00, 0x00, 0x00,
          0x00, 0x00, 0x00, 0x00,
    0x48, 0x87, 0x04, 0x24,       /* xchg qword [rsp], rax */

    0x50,                         /* push rax */
    0x48, 0xb8,                   /* movabs rax, <target_slot> */
          0x00, 0x00, 0x00, 0x00,
          0x00, 0x00, 0x00, 0x00,
    0x67, 0x48, 0x8b, 0x40, 0x00, /* mov rax, qword [eax] */
    0x48, 0x87, 0x04, 0x24,       /* xchg qword [rsp], rax */
    0xc3,                         /* ret */
    /* return_address: */
  };

  *((guint64 *) (gpointer) (expected_output + 3)) =
      GUINT64_TO_LE (output + sizeof (expected_output));
  *((guint64 *) (gpointer) (expected_output + 18)) =
      GUINT64_TO_LE (target_slot);

  fixture->cw.addressing = GUM_X86_ADDRESSING_ABSOLUTE;
  gum_x86_writer_set_target_abi (&fixture->cw, GUM_ABI_UNIX);
  SETUP_RELOCATOR_WITH (input);

  g_assert_cmpuint (gum_x86_relocator_read_one (&fixture->rl, NULL), ==, 7);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);
}

TESTCASE (rip_relative_push_with_segment_and_address_size)
{
  static const guint8 input[] = {
    0x64, 0x67, 0xff, 0x35,             /* push fs:[eip + imm32]   */
    0x01, 0x02, 0x03, 0x04
  };
  guint8 expected_output[] = {
    0x48, 0x8d, 0xa4, 0x24, 0xf8, 0xff, /* lea rsp, [rsp - 8]         */
          0xff, 0xff,
    0x57,                               /* push rdi                   */
    0x48, 0xbf, 0xff, 0xff, 0xff, 0xff, /* mov rdi, <rip>             */
          0xff, 0xff, 0xff, 0xff,
    0x64, 0x67, 0xff, 0xb7, 0x01, 0x02, /* push fs:[edi + <imm32>]    */
          0x03, 0x04,
    0x8f, 0x84, 0x24, 0x08, 0x00, 0x00, /* pop qword [rsp + 8]        */
          0x00,
    0x5f,                               /* pop rdi                    */
  };

  *((gpointer *) (expected_output + 11)) = (gpointer) (input + 8);

  gum_x86_writer_set_target_abi (&fixture->cw, GUM_ABI_WINDOWS);
  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);
}

TESTCASE (jcc_near_outside_block_with_absolute_addressing)
{
  const guint8 input[] = {
    0x0f, 0x84, 0xda, 0x00, 0x00, 0x00, /* jz +218 */
    0xc3                                /* retn    */
  };
  const GumAddress output = GUM_ADDRESS (fixture->output);
  const GumAddress target = GUM_ADDRESS (input) + 6 + 218;
  guint8 expected_output[] = {
    0x74, 0x02,                         /* jz is_true           */
    0xeb, 0x10,                         /* jmp is_false         */
  /* is_true: */
    0xff, 0x25, 0x02, 0x00, 0x00, 0x00, /* jmp qword [rip + 2]  */
    0x0f, 0x0b,                         /* ud2                  */
    0x00, 0x00, 0x00, 0x00,             /* <target>             */
    0x00, 0x00, 0x00, 0x00,
  /* is_false: */
    0xc3                                /* retn                 */
  };
  GumMetalArray log;

  *((guint64 *) (gpointer) (expected_output + 12)) = GUINT64_TO_LE (target);

  gum_metal_array_init (&log, sizeof (GumX86Reference));
  fixture->cw.reference_log = &log;
  fixture->cw.addressing = GUM_X86_ADDRESSING_ABSOLUTE;
  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_all (&fixture->rl);
  gum_x86_writer_flush (&fixture->cw);
  assert_output_equals (expected_output);

  g_assert_cmpuint (log.length, ==, 1);
  assert_reference_equals (&log, 0, GUM_X86_REFERENCE_ADDRESS, 8,
      output + 12, output + 20, target);

  fixture->cw.reference_log = NULL;
  gum_metal_array_free (&log);
}

TESTCASE (rip_relative_load_with_slotted_addressing)
{
  const guint8 input[] = {
    0x8b, 0x15, 0x01, 0x00, 0x00, 0x00, /* mov edx, [rip + 1]       */
  };
  const GumAddress output = GUM_ADDRESS (fixture->output);
  guint8 expected_output[] = {
    0x48, 0x8b, 0x15, 0x00, 0x00, 0x00, /* mov rdx, [rip + <slot>]  */
          0x00,
    0x8b, 0x12,                         /* mov edx, [rdx]           */
  };
  TestSlotPool pool;

  use_slotted_addressing (fixture, &pool);
  put_s32 (expected_output + 3, pool.base - (output + 7));
  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);

  g_assert_cmpuint (pool.n_values, ==, 1);
  g_assert_cmphex (pool.values[0], ==, GUM_ADDRESS (input) + 6 + 1);
}

TESTCASE (rip_relative_load_into_r12_with_slotted_addressing)
{
  const guint8 input[] = {
    0x4c, 0x8b, 0x25, 0x01, 0x00, 0x00, /* mov r12, [rip + 1]       */
          0x00,
  };
  const GumAddress output = GUM_ADDRESS (fixture->output);
  guint8 expected_output[] = {
    0x4f, 0x8b, 0x25, 0x00, 0x00, 0x00, /* mov r12, [rip + <slot>]  */
          0x00,
    0x4d, 0x8b, 0x24, 0x24,             /* mov r12, [r12]           */
  };
  TestSlotPool pool;

  use_slotted_addressing (fixture, &pool);
  put_s32 (expected_output + 3, pool.base - (output + 7));
  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);

  g_assert_cmphex (pool.values[0], ==, GUM_ADDRESS (input) + 7 + 1);
}

TESTCASE (rip_relative_load_into_r13d_with_slotted_addressing)
{
  const guint8 input[] = {
    0x44, 0x8b, 0x2d, 0x01, 0x00, 0x00, /* mov r13d, [rip + 1]      */
          0x00,
  };
  const GumAddress output = GUM_ADDRESS (fixture->output);
  guint8 expected_output[] = {
    0x4f, 0x8b, 0x2d, 0x00, 0x00, 0x00, /* mov r13, [rip + <slot>]  */
          0x00,
    0x45, 0x8b, 0x6d, 0x00,             /* mov r13d, [r13 + 0]      */
  };
  TestSlotPool pool;

  use_slotted_addressing (fixture, &pool);
  put_s32 (expected_output + 3, pool.base - (output + 7));
  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);

  g_assert_cmphex (pool.values[0], ==, GUM_ADDRESS (input) + 7 + 1);
}

TESTCASE (rip_relative_lea_with_slotted_addressing)
{
  const guint8 input[] = {
    0x48, 0x8d, 0x0d, 0x10, 0x00, 0x00, /* lea rcx, [rip + 0x10]    */
          0x00,
    0x8d, 0x05, 0x20, 0x00, 0x00, 0x00, /* lea eax, [rip + 0x20]    */
  };
  const GumAddress output = GUM_ADDRESS (fixture->output);
  guint8 expected_output[] = {
    0x48, 0x8b, 0x0d, 0x00, 0x00, 0x00, /* mov rcx, [rip + <slot0>] */
          0x00,
    0x8b, 0x05, 0x00, 0x00, 0x00, 0x00, /* mov eax, [rip + <slot1>] */
  };
  TestSlotPool pool;

  use_slotted_addressing (fixture, &pool);
  put_s32 (expected_output + 3, pool.base - (output + 7));
  put_s32 (expected_output + 9, pool.base + 8 - (output + 13));
  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_all (&fixture->rl);
  assert_output_equals (expected_output);

  g_assert_cmpuint (pool.n_values, ==, 2);
  g_assert_cmphex (pool.values[0], ==, GUM_ADDRESS (input) + 7 + 0x10);
  g_assert_cmphex (pool.values[1], ==, GUM_ADDRESS (input) + 13 + 0x20);
}

TESTCASE (rip_relative_movzx_with_slotted_addressing)
{
  const guint8 input[] = {
    0x0f, 0xb6, 0x05, 0x10, 0x00, 0x00, /* movzx eax, byte [rip + 0x10] */
          0x00,
  };
  const GumAddress output = GUM_ADDRESS (fixture->output);
  guint8 expected_output[] = {
    0x48, 0x8b, 0x05, 0x00, 0x00, 0x00, /* mov rax, [rip + <slot>]      */
          0x00,
    0x0f, 0xb6, 0x00,                   /* movzx eax, byte [rax]        */
  };
  TestSlotPool pool;

  use_slotted_addressing (fixture, &pool);
  put_s32 (expected_output + 3, pool.base - (output + 7));
  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);

  g_assert_cmphex (pool.values[0], ==, GUM_ADDRESS (input) + 7 + 0x10);
}

TESTCASE (rip_relative_compare_with_slotted_addressing)
{
  const guint8 input[] = {
    0x83, 0x3d, 0x10, 0x00, 0x00, 0x00, /* cmp dword [rip + 0x10], 5  */
          0x05,
  };
  const GumAddress output = GUM_ADDRESS (fixture->output);
  const GumAddress cell = output + 0xff8;
  guint8 expected_output[] = {
    0x48, 0x89, 0x35, 0x00, 0x00, 0x00, /* mov [rip + <cell>], rsi    */
          0x00,
    0x48, 0x8b, 0x35, 0x00, 0x00, 0x00, /* mov rsi, [rip + <slot>]    */
          0x00,
    0x83, 0xbe, 0x00, 0x00, 0x00, 0x00, /* cmp dword [rsi + 0], 5     */
          0x05,
    0x48, 0x8b, 0x35, 0x00, 0x00, 0x00, /* mov rsi, [rip + <cell>]    */
          0x00,
  };
  TestSlotPool pool;

  use_slotted_addressing (fixture, &pool);
  put_s32 (expected_output + 3, cell - (output + 7));
  put_s32 (expected_output + 10, pool.base - (output + 14));
  put_s32 (expected_output + 24, cell - (output + 28));
  SETUP_RELOCATOR_WITH (input);
  gum_x86_relocator_set_scratch_spill_slot (&fixture->rl,
      GSIZE_TO_POINTER (cell));

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);

  g_assert_cmphex (pool.values[0], ==, GUM_ADDRESS (input) + 7 + 0x10);
}

TESTCASE (rip_relative_with_rex_b_and_slotted_addressing)
{
  const guint8 input[] = {
    0x49, 0x03, 0x15, 0x10, 0x00, 0x00, /* add rdx, [rip + 0x10] (REX.B) */
          0x00,
  };
  const GumAddress output = GUM_ADDRESS (fixture->output);
  const GumAddress cell = output + 0xff8;
  guint8 expected_output[] = {
    0x48, 0x89, 0x35, 0x00, 0x00, 0x00, /* mov [rip + <cell>], rsi    */
          0x00,
    0x48, 0x8b, 0x35, 0x00, 0x00, 0x00, /* mov rsi, [rip + <slot>]    */
          0x00,
    0x48, 0x03, 0x96, 0x00, 0x00, 0x00, /* add rdx, [rsi + 0]         */
          0x00,
    0x48, 0x8b, 0x35, 0x00, 0x00, 0x00, /* mov rsi, [rip + <cell>]    */
          0x00,
  };
  TestSlotPool pool;

  use_slotted_addressing (fixture, &pool);
  put_s32 (expected_output + 3, cell - (output + 7));
  put_s32 (expected_output + 10, pool.base - (output + 14));
  put_s32 (expected_output + 24, cell - (output + 28));
  SETUP_RELOCATOR_WITH (input);
  gum_x86_relocator_set_scratch_spill_slot (&fixture->rl,
      GSIZE_TO_POINTER (cell));

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);

  g_assert_cmphex (pool.values[0], ==, GUM_ADDRESS (input) + 7 + 0x10);
}

TESTCASE (rip_relative_load_with_rex_b_and_slotted_addressing)
{
  const guint8 input[] = {
    0x41, 0x8b, 0x15, 0x01, 0x00, 0x00, /* mov edx, [rip + 1] (REX.B) */
          0x00,
  };
  const GumAddress output = GUM_ADDRESS (fixture->output);
  guint8 expected_output[] = {
    0x48, 0x8b, 0x15, 0x00, 0x00, 0x00, /* mov rdx, [rip + <slot>]    */
          0x00,
    0x40, 0x8b, 0x12,                   /* mov edx, [rdx]             */
  };
  TestSlotPool pool;

  use_slotted_addressing (fixture, &pool);
  put_s32 (expected_output + 3, pool.base - (output + 7));
  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);

  g_assert_cmphex (pool.values[0], ==, GUM_ADDRESS (input) + 7 + 1);
}

TESTCASE (rip_relative_with_vex_b_and_slotted_addressing)
{
  const guint8 input[] = {
    0xc4, 0xc1, 0x7c, 0x28, 0x15,       /* vmovaps ymm2, [rip + 0x10] */
          0x10, 0x00, 0x00, 0x00,       /* (VEX.B)                    */
  };
  const GumAddress output = GUM_ADDRESS (fixture->output);
  const GumAddress cell = output + 0xff8;
  guint8 expected_output[] = {
    0x48, 0x89, 0x35, 0x00, 0x00, 0x00, /* mov [rip + <cell>], rsi    */
          0x00,
    0x48, 0x8b, 0x35, 0x00, 0x00, 0x00, /* mov rsi, [rip + <slot>]    */
          0x00,
    0xc4, 0xe1, 0x7c, 0x28, 0x96,       /* vmovaps ymm2, [rsi + 0]    */
          0x00, 0x00, 0x00, 0x00,
    0x48, 0x8b, 0x35, 0x00, 0x00, 0x00, /* mov rsi, [rip + <cell>]    */
          0x00,
  };
  TestSlotPool pool;

  use_slotted_addressing (fixture, &pool);
  put_s32 (expected_output + 3, cell - (output + 7));
  put_s32 (expected_output + 10, pool.base - (output + 14));
  put_s32 (expected_output + 26, cell - (output + 30));
  SETUP_RELOCATOR_WITH (input);
  gum_x86_relocator_set_scratch_spill_slot (&fixture->rl,
      GSIZE_TO_POINTER (cell));

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);

  g_assert_cmphex (pool.values[0], ==, GUM_ADDRESS (input) + 9 + 0x10);
}

TESTCASE (rip_relative_lea_with_address_size_and_slotted_addressing)
{
  const guint8 input[] = {
    0x67, 0x48, 0x8d, 0x05, 0x01, 0x00, /* lea rax, [eip + 1]         */
          0x00, 0x00,
  };
  const GumAddress output = GUM_ADDRESS (fixture->output);
  const GumAddress cell = output + 0xff8;
  guint8 expected_output[] = {
    0x48, 0x89, 0x35, 0x00, 0x00, 0x00, /* mov [rip + <cell>], rsi    */
          0x00,
    0x48, 0x8b, 0x35, 0x00, 0x00, 0x00, /* mov rsi, [rip + <slot>]    */
          0x00,
    0x67, 0x48, 0x8d, 0x86, 0x00, 0x00, /* lea rax, [esi + 0]         */
          0x00, 0x00,
    0x48, 0x8b, 0x35, 0x00, 0x00, 0x00, /* mov rsi, [rip + <cell>]    */
          0x00,
  };
  TestSlotPool pool;

  use_slotted_addressing (fixture, &pool);
  put_s32 (expected_output + 3, cell - (output + 7));
  put_s32 (expected_output + 10, pool.base - (output + 14));
  put_s32 (expected_output + 25, cell - (output + 29));
  SETUP_RELOCATOR_WITH (input);
  gum_x86_relocator_set_scratch_spill_slot (&fixture->rl,
      GSIZE_TO_POINTER (cell));

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);

  g_assert_cmphex (pool.values[0], ==, GUM_ADDRESS (input) + 8 + 1);
}

TESTCASE (rip_relative_load_into_rsp_with_slotted_addressing)
{
  const guint8 input[] = {
    0x48, 0x8b, 0x25, 0x10, 0x00, 0x00, /* mov rsp, [rip + 0x10]      */
          0x00,
  };
  const GumAddress output = GUM_ADDRESS (fixture->output);
  const GumAddress cell = output + 0xff8;
  guint8 expected_output[] = {
    0x48, 0x89, 0x35, 0x00, 0x00, 0x00, /* mov [rip + <cell>], rsi    */
          0x00,
    0x48, 0x8b, 0x35, 0x00, 0x00, 0x00, /* mov rsi, [rip + <slot>]    */
          0x00,
    0x48, 0x8b, 0xa6, 0x00, 0x00, 0x00, /* mov rsp, [rsi + 0]         */
          0x00,
    0x48, 0x8b, 0x35, 0x00, 0x00, 0x00, /* mov rsi, [rip + <cell>]    */
          0x00,
  };
  TestSlotPool pool;

  use_slotted_addressing (fixture, &pool);
  put_s32 (expected_output + 3, cell - (output + 7));
  put_s32 (expected_output + 10, pool.base - (output + 14));
  put_s32 (expected_output + 24, cell - (output + 28));
  SETUP_RELOCATOR_WITH (input);
  gum_x86_relocator_set_scratch_spill_slot (&fixture->rl,
      GSIZE_TO_POINTER (cell));

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);
}

TESTCASE (rip_relative_push_with_slotted_addressing)
{
  const guint8 input[] = {
    0xff, 0x35, 0x10, 0x00, 0x00, 0x00, /* push qword [rip + 0x10]    */
  };
  const GumAddress output = GUM_ADDRESS (fixture->output);
  const GumAddress cell = output + 0xff8;
  guint8 expected_output[] = {
    0x48, 0x89, 0x3d, 0x00, 0x00, 0x00, /* mov [rip + <cell>], rdi    */
          0x00,
    0x48, 0x8b, 0x3d, 0x00, 0x00, 0x00, /* mov rdi, [rip + <slot>]    */
          0x00,
    0xff, 0xb7, 0x00, 0x00, 0x00, 0x00, /* push qword [rdi + 0]       */
    0x48, 0x8b, 0x3d, 0x00, 0x00, 0x00, /* mov rdi, [rip + <cell>]    */
          0x00,
  };
  TestSlotPool pool;

  use_slotted_addressing (fixture, &pool);
  put_s32 (expected_output + 3, cell - (output + 7));
  put_s32 (expected_output + 10, pool.base - (output + 14));
  put_s32 (expected_output + 23, cell - (output + 27));
  SETUP_RELOCATOR_WITH (input);
  gum_x86_relocator_set_scratch_spill_slot (&fixture->rl,
      GSIZE_TO_POINTER (cell));

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);

  g_assert_cmphex (pool.values[0], ==, GUM_ADDRESS (input) + 6 + 0x10);
}

TESTCASE (rip_relative_call_with_slotted_addressing)
{
  const guint8 input[] = {
    0xff, 0x15, 0x34, 0x12, 0x00, 0x00, /* call [rip + 0x1234]          */
  };
  const GumAddress output = GUM_ADDRESS (fixture->output);
  guint8 expected_output[] = {
    0x50,                               /* push rax                     */
    0x48, 0x8d, 0x05, 0x00, 0x00, 0x00, /* lea rax, [rip + <return>]    */
          0x00,
    0x48, 0x87, 0x04, 0x24,             /* xchg qword [rsp], rax        */
    0x50,                               /* push rax                     */
    0x48, 0x8b, 0x05, 0x00, 0x00, 0x00, /* mov rax, [rip + <slot>]      */
          0x00,
    0x48, 0x8b, 0x40, 0x00,             /* mov rax, qword [rax]         */
    0x48, 0x87, 0x04, 0x24,             /* xchg qword [rsp], rax        */
    0xc3,                               /* ret                          */
    /* return: */
  };
  const GumAddress return_address = output + sizeof (expected_output);
  TestSlotPool pool;
  GumMetalArray log;

  use_slotted_addressing (fixture, &pool);
  put_s32 (expected_output + 4, return_address - (output + 8));
  put_s32 (expected_output + 16, pool.base - (output + 20));

  gum_metal_array_init (&log, sizeof (GumX86Reference));
  fixture->cw.reference_log = &log;
  gum_x86_writer_set_target_abi (&fixture->cw, GUM_ABI_UNIX);
  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_one (&fixture->rl);
  assert_output_equals (expected_output);

  g_assert_cmphex (pool.values[0], ==, GUM_ADDRESS (input) + 6 + 0x1234);

  g_assert_cmpuint (log.length, ==, 2);
  assert_reference_equals (&log, 0, GUM_X86_REFERENCE_PC_RELATIVE, 4,
      output + 16, output + 20, pool.base);
  assert_reference_equals (&log, 1, GUM_X86_REFERENCE_PC_RELATIVE, 4,
      output + 4, output + 8, return_address);

  fixture->cw.reference_log = NULL;
  gum_metal_array_free (&log);
}

TESTCASE (jcc_near_outside_block_with_slotted_addressing)
{
  const guint8 input[] = {
    0x0f, 0x84, 0xda, 0x00, 0x00, 0x00, /* jz +218                  */
    0xc3                                /* retn                     */
  };
  const GumAddress output = GUM_ADDRESS (fixture->output);
  guint8 expected_output[] = {
    0x74, 0x02,                         /* jz is_true               */
    0xeb, 0x08,                         /* jmp is_false             */
  /* is_true: */
    0xff, 0x25, 0x00, 0x00, 0x00, 0x00, /* jmp qword [rip + <slot>] */
    0x0f, 0x0b,                         /* ud2                      */
  /* is_false: */
    0xc3                                /* retn                     */
  };
  TestSlotPool pool;

  use_slotted_addressing (fixture, &pool);
  put_s32 (expected_output + 6, pool.base - (output + 10));
  SETUP_RELOCATOR_WITH (input);

  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_read_one (&fixture->rl, NULL);
  gum_x86_relocator_write_all (&fixture->rl);
  gum_x86_writer_flush (&fixture->cw);
  assert_output_equals (expected_output);

  g_assert_cmphex (pool.values[0], ==, GUM_ADDRESS (input) + 6 + 218);
}

static void
use_slotted_addressing (TestRelocatorFixture * fixture,
                        TestSlotPool * pool)
{
  pool->base = GUM_ADDRESS (fixture->output) + 0x800;
  pool->n_values = 0;

  fixture->cw.addressing = GUM_X86_ADDRESSING_SLOTTED;
  fixture->cw.slot_func = test_slot_pool_take;
  fixture->cw.slot_data = pool;
}

static GumAddress
test_slot_pool_take (GumX86Writer * writer,
                     GumAddress value,
                     gpointer user_data)
{
  TestSlotPool * pool = user_data;
  guint index;

  index = pool->n_values++;
  pool->values[index] = value;

  return pool->base + (index * sizeof (GumAddress));
}

static void
put_s32 (guint8 * code,
         gint64 value)
{
  gint32 raw = GINT32_TO_LE ((gint32) value);

  memcpy (code, &raw, sizeof (raw));
}

static void
assert_reference_equals (GumMetalArray * log,
                         guint index,
                         GumX86ReferenceKind kind,
                         guint size,
                         GumAddress field,
                         GumAddress pc,
                         GumAddress target)
{
  const GumX86Reference * reference = gum_metal_array_element_at (log, index);

  g_assert_cmpuint (reference->kind, ==, kind);
  g_assert_cmpuint (reference->size, ==, size);
  g_assert_cmphex (reference->field, ==, field);
  g_assert_cmphex (reference->pc, ==, pc);
  g_assert_cmphex (reference->target, ==, target);
}

#endif

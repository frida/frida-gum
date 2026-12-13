/*
 * Copyright (C) 2009-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "x86writer-fixture.c"

TESTLIST_BEGIN (x86writer)
  TESTENTRY (jump_label)
  TESTENTRY (loop_label)
  TESTENTRY (call_label)
  TESTENTRY (call_indirect)
  TESTENTRY (call_indirect_label)
  TESTENTRY (call_capi_eax_with_xdi_argument_for_ia32)
  TESTENTRY (call_capi_xbx_plus_i8_offset_ptr_with_xcx_argument_for_ia32)
  TESTENTRY (call_capi_xbx_plus_i8_offset_ptr_with_xcx_argument_for_amd64)
  TESTENTRY (call_sysapi_xbx_plus_i8_offset_ptr_with_xcx_argument_for_ia32)
  TESTENTRY (call_sysapi_xbx_plus_i8_offset_ptr_with_xcx_argument_for_amd64)
  TESTENTRY (call_sysapi_r12_plus_i32_offset_ptr_with_xcx_argument_for_amd64)
#ifdef HAVE_I386
  TESTENTRY (call_with_arguments_should_be_compatible_with_native_abi)
#endif
  TESTENTRY (flush_on_free)

  TESTENTRY (jmp_rcx)
  TESTENTRY (jmp_r8)
  TESTENTRY (jmp_rsp_ptr)
  TESTENTRY (jmp_r8_ptr)
  TESTENTRY (jmp_r12_ptr)
  TESTENTRY (jmp_r13_ptr)
  TESTENTRY (jmp_rbp_ptr)
  TESTENTRY (jmp_near_ptr_for_ia32)
  TESTENTRY (jmp_near_ptr_for_amd64)

  TESTENTRY (add_eax_ecx)
  TESTENTRY (add_rax_rcx)
  TESTENTRY (add_r8_rcx)
  TESTENTRY (add_reg_near_ptr_for_ia32)
  TESTENTRY (add_reg_near_ptr_for_amd64)
  TESTENTRY (sub_reg_near_ptr_for_ia32)
  TESTENTRY (sub_reg_near_ptr_for_amd64)
  TESTENTRY (inc_ecx)
  TESTENTRY (inc_rcx)
  TESTENTRY (dec_ecx)
  TESTENTRY (dec_rcx)
  TESTENTRY (inc_dword_r12_ptr)
  TESTENTRY (dec_qword_r13_ptr)
  TESTENTRY (inc_dword_ecx_ptr_for_ia32)
  TESTENTRY (inc_dec_extended_reg_ptr_for_ia32)

  TESTENTRY (lock_xadd_rcx_ptr_eax)
  TESTENTRY (lock_xadd_rcx_ptr_rax)
  TESTENTRY (lock_xadd_r15_ptr_eax)
  TESTENTRY (lock_xadd_r12_ptr_eax)
  TESTENTRY (lock_xadd_r13_ptr_rcx)
  TESTENTRY (lock_inc_dec_imm32_ptr)

  TESTENTRY (and_ecx_edx)
  TESTENTRY (and_rdx_rsi)
  TESTENTRY (and_eax_u32)
  TESTENTRY (and_rax_u32)
  TESTENTRY (and_r13_u32)
  TESTENTRY (shl_eax_u8)
  TESTENTRY (shl_rax_u8)
  TESTENTRY (bswap_eax)
  TESTENTRY (bswap_rax)
  TESTENTRY (bswap_r10)
  TESTENTRY (mov_r10_u32_ptr)
  TESTENTRY (mov_u32_ptr_r13)
  TESTENTRY (mov_eax_u32_ptr_for_ia32)
  TESTENTRY (mov_r10_gs_u32_ptr)
  TESTENTRY (mov_fs_u32_ptr_r13)
  TESTENTRY (mov_fs_rcx_ptr_rax)
  TESTENTRY (mov_rax_fs_rcx_ptr)

  TESTENTRY (mov_ecx_rsi_offset_ptr)
  TESTENTRY (mov_r12_r12_offset_ptr)
  TESTENTRY (mov_rcx_rsi_offset_ptr)
  TESTENTRY (mov_r10d_rsi_offset_ptr)
  TESTENTRY (mov_r10_rsi_offset_ptr)
  TESTENTRY (mov_ecx_r11_offset_ptr)
  TESTENTRY (mov_r11_offset_ptr_ecx)
  TESTENTRY (mov_rcx_offset_ptr_r15)
  TESTENTRY (mov_r13_ptr_eax)
  TESTENTRY (mov_r12_ptr_u32)
  TESTENTRY (mov_r13_ptr_u32)
  TESTENTRY (mov_r9_offset_ptr_u32)
  TESTENTRY (xchg_rax_r12_ptr)
  TESTENTRY (xchg_rax_r13_ptr)
  TESTENTRY (mov_reg_near_ptr_for_ia32)
  TESTENTRY (mov_reg_near_ptr_for_amd64)
  TESTENTRY (mov_near_ptr_reg_for_ia32)
  TESTENTRY (mov_near_ptr_reg_for_amd64)

  TESTENTRY (push_near_ptr_for_ia32)
  TESTENTRY (push_near_ptr_for_amd64)

  TESTENTRY (test_eax_ecx)
  TESTENTRY (test_rax_rcx)
  TESTENTRY (test_rax_r9)
  TESTENTRY (cmp_eax_i32)
  TESTENTRY (cmp_r9_i32)
  TESTENTRY (cmp_rax_i8_offset_ptr_rcx)
  TESTENTRY (cmp_r12_i8_offset_ptr_rcx)
  TESTENTRY (cmp_rsp_i8_offset_ptr_rcx)
  TESTENTRY (cmp_rsp_i32_offset_ptr_rcx)
  TESTENTRY (cmp_rax_i8_offset_ptr_ecx)
  TESTENTRY (cmp_r12_i8_offset_ptr_r9d)

  TESTENTRY (fxsave_xsp)
  TESTENTRY (fxsave_xcx)
  TESTENTRY (fxsave_r11)
  TESTENTRY (fxsave_r12)
  TESTENTRY (fxrstor_xsp)
  TESTENTRY (fxrstor_r11)
  TESTENTRY (fxrstor_r12)
  TESTENTRY (fxsave_r13)
  TESTENTRY (fxrstor_rbp)
  TESTENTRY (vmovdqu64_zmm0_r13_ptr)
  TESTENTRY (kmovq_k1_r13_ptr)

  TESTENTRY (endbr_for_ia32)
  TESTENTRY (endbr_for_amd64)

  TESTENTRY (reference_log_for_amd64)
  TESTENTRY (reference_log_for_ia32)
  TESTENTRY (reference_log_should_leave_out_labels)
  TESTENTRY (absolute_addressing_for_amd64)
  TESTENTRY (absolute_addressing_for_ia32)
  TESTENTRY (slotted_addressing_for_amd64)
  TESTENTRY (slotted_addressing_should_keep_local_targets_relative)
  TESTENTRY (slotted_addressing_for_ia32)
  TESTENTRY (reset_should_restore_relative_addressing)
TESTLIST_END ()

TESTCASE (jump_label)
{
  const guint8 expected_code[] = {
  /* start: */
    0x81, 0xf9, 0x39, 0x05, 0x00, 0x00, /* cmp ecx, 1337              */
    0x2e, 0x74, 0x13,                   /* hnt je short handle_error  */
    0x2e, 0x7e, 0x10,                   /* hnt jle short handle_error */
    0x3e, 0x0f, 0x84,                   /* ht je near handle_error    */
          0x09, 0x00, 0x00, 0x00,
    0x2e, 0x0f, 0x8e,                   /* hnt jle near handle_error  */
          0x02, 0x00, 0x00, 0x00,
    0xeb, 0x01,                         /* jmp beach                  */
  /* handle_error: */
    0xcc,                               /* int 3                      */
  /* beach: */
    0x90,                               /* nop                        */
    0xeb, 0xe0                          /* jmp start                  */
  };
  const gchar * start_lbl = "start";
  const gchar * handle_error_lbl = "handle_error";
  const gchar * beach_lbl = "beach";

  gum_x86_writer_put_label (&fixture->cw, start_lbl);
  gum_x86_writer_put_cmp_reg_i32 (&fixture->cw, GUM_X86_ECX, 1337);
  gum_x86_writer_put_jcc_short_label (&fixture->cw, X86_INS_JE,
      handle_error_lbl, GUM_UNLIKELY);
  gum_x86_writer_put_jcc_short_label (&fixture->cw, X86_INS_JLE,
      handle_error_lbl, GUM_UNLIKELY);
  gum_x86_writer_put_jcc_near_label (&fixture->cw, X86_INS_JE,
      handle_error_lbl, GUM_LIKELY);
  gum_x86_writer_put_jcc_near_label (&fixture->cw, X86_INS_JLE,
      handle_error_lbl, GUM_UNLIKELY);
  gum_x86_writer_put_jmp_short_label (&fixture->cw, beach_lbl);

  gum_x86_writer_put_label (&fixture->cw, handle_error_lbl);
  gum_x86_writer_put_breakpoint (&fixture->cw);

  gum_x86_writer_put_label (&fixture->cw, beach_lbl);
  gum_x86_writer_put_nop (&fixture->cw);
  gum_x86_writer_put_jmp_short_label (&fixture->cw, start_lbl);

  assert_output_equals (expected_code);
}

TESTCASE (loop_label)
{
  const guint8 expected_code[] = {
    0xe2, 0x04,                   /* loop   beach */
    0xe1, 0x02,                   /* loope  beach */
    0xe0, 0x00,                   /* loopne beach */
  /* beach: */
    0x90,                         /* nop          */
    0xeb, 0xf7                    /* jmp start    */
  };
  const gchar * start_lbl = "start";
  const gchar * beach_lbl = "beach";

  gum_x86_writer_put_label (&fixture->cw, start_lbl);
  gum_x86_writer_put_jcc_short_label (&fixture->cw, X86_INS_LOOP, beach_lbl,
      GUM_NO_HINT);
  gum_x86_writer_put_jcc_short_label (&fixture->cw, X86_INS_LOOPE, beach_lbl,
      GUM_NO_HINT);
  gum_x86_writer_put_jcc_short_label (&fixture->cw, X86_INS_LOOPNE, beach_lbl,
      GUM_NO_HINT);

  gum_x86_writer_put_label (&fixture->cw, beach_lbl);
  gum_x86_writer_put_nop (&fixture->cw);
  gum_x86_writer_put_jmp_short_label (&fixture->cw, start_lbl);

  assert_output_equals (expected_code);
}

TESTCASE (call_label)
{
  const guint8 expected_code[] = {
    0xe8, 0x01, 0x00, 0x00, 0x00, /* call func */
    0xc3,                         /* retn      */
  /* func: */
    0xc3                          /* retn      */
  };
  const gchar * func_lbl = "func";

  gum_x86_writer_put_call_near_label (&fixture->cw, func_lbl);
  gum_x86_writer_put_ret (&fixture->cw);

  gum_x86_writer_put_label (&fixture->cw, func_lbl);
  gum_x86_writer_put_ret (&fixture->cw);

  assert_output_equals (expected_code);
}

TESTCASE (call_indirect)
{
  const guint8 expected_ia32_code[] = {
    0xff, 0x15, 0x78, 0x56, 0x34, 0x12 /* call [0x12345678] */
  };
  const guint8 expected_amd64_code[] = {
    0xff, 0x15, 0x78, 0x56, 0x34, 0x12 /* call [rip + 6 + 0x12345678] */
  };

  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_IA32);
  gum_x86_writer_put_call_indirect (&fixture->cw, 0x12345678);
  assert_output_equals (expected_ia32_code);

  gum_x86_writer_reset (&fixture->cw, fixture->output);

  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_AMD64);
  g_assert_false (gum_x86_writer_put_call_indirect (&fixture->cw,
      GUM_ADDRESS (fixture->output) + G_GUINT64_CONSTANT (0x7fffffff) + 6 + 1));

  gum_x86_writer_reset (&fixture->cw, fixture->output);

  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_AMD64);
  gum_x86_writer_put_call_indirect (&fixture->cw,
      GUM_ADDRESS (fixture->output) + 0x12345678 + 6);
  assert_output_equals (expected_amd64_code);
}

TESTCASE (call_indirect_label)
{
  const gchar * addr_lbl = "label";
  const guint8 expected_amd64_code[] = {
    0xff, 0x15, 0x01, 0x00, 0x00, 0x00, /* call [rip + label_delta] */
    0xc3,                               /* retn                     */
  /* label: */
  };
  guint8 expected_ia32_code[] = {
    0xff, 0x15, 0x78, 0x56, 0x34, 0x12, /* call [label] */
    0xc3,                               /* retn         */
  /* label: */
  };

  *(guint32 *) ((gpointer) (expected_ia32_code + 2)) =
      GUINT32_TO_LE ((guint32) GUM_ADDRESS (fixture->output) + 7);

  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_AMD64);
  gum_x86_writer_put_call_indirect_label (&fixture->cw, addr_lbl);
  gum_x86_writer_put_ret (&fixture->cw);
  gum_x86_writer_put_label (&fixture->cw, addr_lbl);
  assert_output_equals (expected_amd64_code);

  gum_x86_writer_reset (&fixture->cw, fixture->output);

  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_IA32);
  gum_x86_writer_put_call_indirect_label (&fixture->cw, addr_lbl);
  gum_x86_writer_put_ret (&fixture->cw);
  gum_x86_writer_put_label (&fixture->cw, addr_lbl);
  assert_output_equals (expected_ia32_code);
}

TESTCASE (call_capi_eax_with_xdi_argument_for_ia32)
{
  const guint8 expected_code[] = {
    0x57,                         /* push edi   */
    0xff, 0xd0,                   /* call eax   */
    0x83, 0xc4, 0x04              /* add esp, 4 */
  };

  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_IA32);
  gum_x86_writer_put_call_reg_with_arguments (&fixture->cw,
      GUM_CALL_CAPI, GUM_X86_XAX,
      1,
      GUM_ARG_REGISTER, GUM_X86_XDI);

  assert_output_equals (expected_code);
}

TESTCASE (call_capi_xbx_plus_i8_offset_ptr_with_xcx_argument_for_ia32)
{
  const guint8 expected_code[] = {
    0x51,                         /* push ecx                   */
    0xff, 0x53, 0x15,             /* call dword near [ebx + 21] */
    0x83, 0xc4, 0x04              /* add esp, 4                 */
  };

  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_IA32);
  gum_x86_writer_put_call_reg_offset_ptr_with_arguments (&fixture->cw,
      GUM_CALL_CAPI, GUM_X86_XBX, 21,
      1,
      GUM_ARG_REGISTER, GUM_X86_XCX);

  assert_output_equals (expected_code);
}

TESTCASE (call_capi_xbx_plus_i8_offset_ptr_with_xcx_argument_for_amd64)
{
  const guint8 expected_code[] = {
    0x48, 0x83, 0xec, 0x20,       /* sub rsp, 32                */
    0xff, 0x53, 0x15,             /* call dword near [rbx + 21] */
    0x48, 0x83, 0xc4, 0x20        /* add rsp, 32                */
  };

  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_AMD64);
  gum_x86_writer_put_call_reg_offset_ptr_with_arguments (&fixture->cw,
      GUM_CALL_CAPI, GUM_X86_XBX, 21,
      1,
      GUM_ARG_REGISTER, GUM_X86_XCX);

  assert_output_equals (expected_code);
}

TESTCASE (call_sysapi_xbx_plus_i8_offset_ptr_with_xcx_argument_for_ia32)
{
  const guint8 expected_code[] = {
    0x51,                         /* push ecx                   */
    0xff, 0x53, 0x2a              /* call dword near [ebx + 42] */
  };

  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_IA32);
  gum_x86_writer_put_call_reg_offset_ptr_with_arguments (&fixture->cw,
      GUM_CALL_SYSAPI, GUM_X86_XBX, 42,
      1,
      GUM_ARG_REGISTER, GUM_X86_XCX);

  assert_output_equals (expected_code);
}

TESTCASE (call_sysapi_xbx_plus_i8_offset_ptr_with_xcx_argument_for_amd64)
{
  const guint8 expected_code[] = {
    0x48, 0x83, 0xec, 0x20,       /* sub rsp, 32                */
    0xff, 0x53, 0x2a,             /* call dword near [rbx + 42] */
    0x48, 0x83, 0xc4, 0x20        /* add rsp, 32                */
  };

  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_AMD64);
  gum_x86_writer_put_call_reg_offset_ptr_with_arguments (&fixture->cw,
      GUM_CALL_SYSAPI, GUM_X86_XBX, 42,
      1,
      GUM_ARG_REGISTER, GUM_X86_XCX);

  assert_output_equals (expected_code);
}

TESTCASE (call_sysapi_r12_plus_i32_offset_ptr_with_xcx_argument_for_amd64)
{
  const guint8 expected_code[] = {
    0x48, 0x83, 0xec, 0x20,       /* sub rsp, 32                */
    0x41, 0xff, 0x94, 0x24,       /* call [r12 - 0xf00d]        */
          0xf3, 0x0f, 0xff, 0xff,
    0x48, 0x83, 0xc4, 0x20        /* add rsp, 32                */
  };

  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_AMD64);
  gum_x86_writer_put_call_reg_offset_ptr_with_arguments (&fixture->cw,
      GUM_CALL_SYSAPI, GUM_X86_R12, -0xf00d,
      1,
      GUM_ARG_REGISTER, GUM_X86_XCX);

  assert_output_equals (expected_code);
}

#ifdef HAVE_I386

TESTCASE (call_with_arguments_should_be_compatible_with_native_abi)
{
  gpointer page;
  gsize page_size;
  GumX86Writer cw;
  GCallback func;

  page_size = gum_query_page_size ();
  page = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);

  gum_x86_writer_init (&cw, page);
  gum_x86_writer_put_call_address_with_arguments (&cw, GUM_CALL_CAPI,
      GUM_ADDRESS (gum_test_native_function), 4,
      GUM_ARG_ADDRESS, GUM_ADDRESS ("red"),
      GUM_ARG_ADDRESS, GUM_ADDRESS ("green"),
      GUM_ARG_ADDRESS, GUM_ADDRESS ("blue"),
      GUM_ARG_ADDRESS, GUM_ADDRESS ("you"));
  gum_x86_writer_put_ret (&cw);
  gum_x86_writer_clear (&cw);

  gum_mprotect (page, page_size, GUM_PAGE_RX);

  func = GUM_POINTER_TO_FUNCPTR (GCallback, page);
  func ();

  gum_memory_free (page, page_size);
}

#endif

TESTCASE (flush_on_free)
{
  const guint8 expected_code[] = {
    0xe8, 0x00, 0x00, 0x00, 0x00, /* call func */
    0xc3                          /* retn      */
  };
  GumX86Writer * cw = &fixture->cw;
  const gchar * func_lbl = "func";

  gum_x86_writer_put_call_near_label (cw, func_lbl);
  gum_x86_writer_put_label (cw, func_lbl);
  gum_x86_writer_put_ret (cw);

  assert_output_equals (expected_code);
}

TESTCASE (jmp_rcx)
{
  /* jmp rcx; ud2 */
  const guint8 expected_code[] = { 0xff, 0xe1, 0x0f, 0x0b };
  gum_x86_writer_put_jmp_reg (&fixture->cw, GUM_X86_RCX);
  assert_output_equals (expected_code);
}

TESTCASE (jmp_r8)
{
  /* jmp r8; ud2 */
  const guint8 expected_code[] = { 0x41, 0xff, 0xe0, 0x0f, 0x0b };
  gum_x86_writer_put_jmp_reg (&fixture->cw, GUM_X86_R8);
  assert_output_equals (expected_code);
}

TESTCASE (jmp_rsp_ptr)
{
  /* jmp qword ptr [rsp]; ud2 */
  const guint8 expected_code[] = { 0xff, 0x24, 0x24, 0x0f, 0x0b };
  gum_x86_writer_put_jmp_reg_ptr (&fixture->cw, GUM_X86_RSP);
  assert_output_equals (expected_code);
}

TESTCASE (jmp_r8_ptr)
{
  /* jmp qword ptr [r8]; ud2 */
  const guint8 expected_code[] = { 0x41, 0xff, 0x20, 0x0f, 0x0b };
  gum_x86_writer_put_jmp_reg_ptr (&fixture->cw, GUM_X86_R8);
  assert_output_equals (expected_code);
}

TESTCASE (jmp_r12_ptr)
{
  const guint8 expected_code[] = { 0x41, 0xff, 0x24, 0x24, 0x0f, 0x0b };
  gum_x86_writer_put_jmp_reg_ptr (&fixture->cw, GUM_X86_R12);
  assert_output_equals (expected_code);
}

TESTCASE (jmp_r13_ptr)
{
  const guint8 expected_code[] = { 0x41, 0xff, 0x65, 0x00, 0x0f, 0x0b };
  gum_x86_writer_put_jmp_reg_ptr (&fixture->cw, GUM_X86_R13);
  assert_output_equals (expected_code);
}

TESTCASE (jmp_rbp_ptr)
{
  const guint8 expected_code[] = { 0xff, 0x65, 0x00, 0x0f, 0x0b };
  gum_x86_writer_put_jmp_reg_ptr (&fixture->cw, GUM_X86_RBP);
  assert_output_equals (expected_code);
}

TESTCASE (jmp_near_ptr_for_ia32)
{
  /* jmp qword ptr [rip + 0x12345678]; ud2 */
  const guint8 expected_code[] = { 0xff, 0x25, 0x78, 0x56, 0x34, 0x12, 0x0f,
      0x0b };
  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_IA32);
  gum_x86_writer_put_jmp_near_ptr (&fixture->cw, 0x12345678);
  assert_output_equals (expected_code);
}

TESTCASE (jmp_near_ptr_for_amd64)
{
  /* jmp qword ptr [rip + 0x16]; ud2 */
  const guint8 expected_code[] = { 0xff, 0x25, 0x16, 0x00, 0x00, 0x00, 0x0f,
      0x0b };
  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_AMD64);
  gum_x86_writer_put_jmp_near_ptr (&fixture->cw,
      GUM_ADDRESS (fixture->output + 28));
  assert_output_equals (expected_code);
}

TESTCASE (add_eax_ecx)
{
  const guint8 expected_code[] = { 0x01, 0xc8 };
  gum_x86_writer_put_add_reg_reg (&fixture->cw, GUM_X86_EAX, GUM_X86_ECX);
  assert_output_equals (expected_code);
}

TESTCASE (add_rax_rcx)
{
  const guint8 expected_code[] = { 0x48, 0x01, 0xc8 };
  gum_x86_writer_put_add_reg_reg (&fixture->cw, GUM_X86_RAX, GUM_X86_RCX);
  assert_output_equals (expected_code);
}

TESTCASE (add_r8_rcx)
{
  const guint8 expected_code[] = { 0x49, 0x01, 0xc8 };
  gum_x86_writer_put_add_reg_reg (&fixture->cw, GUM_X86_R8, GUM_X86_RCX);
  assert_output_equals (expected_code);
}

TESTCASE (inc_ecx)
{
  const guint8 expected_code[] = { 0xff, 0xc1 };
  gum_x86_writer_put_inc_reg (&fixture->cw, GUM_X86_ECX);
  assert_output_equals (expected_code);
}

TESTCASE (inc_rcx)
{
  const guint8 expected_code[] = { 0x48, 0xff, 0xc1 };
  gum_x86_writer_put_inc_reg (&fixture->cw, GUM_X86_RCX);
  assert_output_equals (expected_code);
}

TESTCASE (dec_ecx)
{
  const guint8 expected_code[] = { 0xff, 0xc9 };
  gum_x86_writer_put_dec_reg (&fixture->cw, GUM_X86_ECX);
  assert_output_equals (expected_code);
}

TESTCASE (dec_rcx)
{
  const guint8 expected_code[] = { 0x48, 0xff, 0xc9 };
  gum_x86_writer_put_dec_reg (&fixture->cw, GUM_X86_RCX);
  assert_output_equals (expected_code);
}

TESTCASE (inc_dword_r12_ptr)
{
  const guint8 expected_code[] = { 0x41, 0xff, 0x04, 0x24 };
  gum_x86_writer_put_inc_reg_ptr (&fixture->cw, GUM_X86_PTR_DWORD,
      GUM_X86_R12);
  assert_output_equals (expected_code);
}

TESTCASE (dec_qword_r13_ptr)
{
  const guint8 expected_code[] = { 0x49, 0xff, 0x4d, 0x00 };
  gum_x86_writer_put_dec_reg_ptr (&fixture->cw, GUM_X86_PTR_QWORD,
      GUM_X86_R13);
  assert_output_equals (expected_code);
}

TESTCASE (inc_dword_ecx_ptr_for_ia32)
{
  const guint8 expected_code[] = { 0xff, 0x01 };
  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_IA32);
  g_assert_true (gum_x86_writer_put_inc_reg_ptr (&fixture->cw,
      GUM_X86_PTR_DWORD, GUM_X86_ECX));
  assert_output_equals (expected_code);
}

TESTCASE (inc_dec_extended_reg_ptr_for_ia32)
{
  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_IA32);
  g_assert_false (gum_x86_writer_put_inc_reg_ptr (&fixture->cw,
      GUM_X86_PTR_DWORD, GUM_X86_R12));
  g_assert_false (gum_x86_writer_put_dec_reg_ptr (&fixture->cw,
      GUM_X86_PTR_DWORD, GUM_X86_R13));
  g_assert_cmpuint (gum_x86_writer_offset (&fixture->cw), ==, 0);
}

TESTCASE (lock_xadd_rcx_ptr_eax)
{
  const guint8 expected_code[] = { 0xf0, 0x0f, 0xc1, 0x01 };
  gum_x86_writer_put_lock_xadd_reg_ptr_reg (&fixture->cw, GUM_X86_RCX,
      GUM_X86_EAX);
  assert_output_equals (expected_code);
}

TESTCASE (lock_xadd_rcx_ptr_rax)
{
  const guint8 expected_code[] = { 0xf0, 0x48, 0x0f, 0xc1, 0x01 };
  gum_x86_writer_put_lock_xadd_reg_ptr_reg (&fixture->cw, GUM_X86_RCX,
      GUM_X86_RAX);
  assert_output_equals (expected_code);
}

TESTCASE (lock_xadd_r15_ptr_eax)
{
  const guint8 expected_code[] = { 0xf0, 0x41, 0x0f, 0xc1, 0x07 };
  gum_x86_writer_put_lock_xadd_reg_ptr_reg (&fixture->cw, GUM_X86_R15,
      GUM_X86_EAX);
  assert_output_equals (expected_code);
}

TESTCASE (lock_xadd_r12_ptr_eax)
{
  const guint8 expected_code[] = { 0xf0, 0x41, 0x0f, 0xc1, 0x04, 0x24 };
  gum_x86_writer_put_lock_xadd_reg_ptr_reg (&fixture->cw, GUM_X86_R12,
      GUM_X86_EAX);
  assert_output_equals (expected_code);
}

TESTCASE (lock_xadd_r13_ptr_rcx)
{
  const guint8 expected_code[] = { 0xf0, 0x49, 0x0f, 0xc1, 0x4d, 0x00 };
  gum_x86_writer_put_lock_xadd_reg_ptr_reg (&fixture->cw, GUM_X86_R13,
      GUM_X86_RCX);
  assert_output_equals (expected_code);
}

TESTCASE (lock_inc_dec_imm32_ptr)
{
  gpointer target;
  guint8 expected_code[] = { 0xf0, 0xff, 0x05, 0x00, 0x00, 0x00, 0x00 };

  target = fixture->output + 32;

#if GLIB_SIZEOF_VOID_P == 4
  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_IA32);
  *((guint32 *) (expected_code + 3)) =
      GUINT32_TO_LE (GPOINTER_TO_SIZE (target));
#else
  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_AMD64);
  *((gint32 *) (expected_code + 3)) =
      GINT32_TO_LE (32 - sizeof (expected_code));
#endif

  gum_x86_writer_put_lock_inc_imm32_ptr (&fixture->cw, target);
  assert_output_equals (expected_code);

  gum_x86_writer_reset (&fixture->cw, fixture->output);

  expected_code[2] = 0x0d;
  gum_x86_writer_put_lock_dec_imm32_ptr (&fixture->cw, target);
  assert_output_equals (expected_code);
}

TESTCASE (and_ecx_edx)
{
  const guint8 expected_code[] = { 0x21, 0xd1 };
  gum_x86_writer_put_and_reg_reg (&fixture->cw, GUM_X86_ECX, GUM_X86_EDX);
  assert_output_equals (expected_code);
}

TESTCASE (and_rdx_rsi)
{
  const guint8 expected_code[] = { 0x48, 0x21, 0xf2 };
  gum_x86_writer_put_and_reg_reg (&fixture->cw, GUM_X86_RDX, GUM_X86_RSI);
  assert_output_equals (expected_code);
}

TESTCASE (and_eax_u32)
{
  const guint8 expected_code[] = { 0x25, 0xff, 0xff, 0xff, 0xff };
  gum_x86_writer_put_and_reg_u32 (&fixture->cw, GUM_X86_EAX, 0xffffffff);
  assert_output_equals (expected_code);
}

TESTCASE (and_rax_u32)
{
  const guint8 expected_code[] = { 0x48, 0x25, 0xff, 0xff, 0xff, 0xff };
  gum_x86_writer_put_and_reg_u32 (&fixture->cw, GUM_X86_RAX, 0xffffffff);
  assert_output_equals (expected_code);
}

TESTCASE (and_r13_u32)
{
  const guint8 expected_code[] = { 0x49, 0x81, 0xe5, 0xff, 0xff, 0xff, 0xff };
  gum_x86_writer_put_and_reg_u32 (&fixture->cw, GUM_X86_R13, 0xffffffff);
  assert_output_equals (expected_code);
}

TESTCASE (shl_eax_u8)
{
  const guint8 expected_code[] = { 0xc1, 0xe0, 0x07 };
  gum_x86_writer_put_shl_reg_u8 (&fixture->cw, GUM_X86_EAX, 7);
  assert_output_equals (expected_code);
}

TESTCASE (shl_rax_u8)
{
  const guint8 expected_code[] = { 0x48, 0xc1, 0xe0, 0x07 };
  gum_x86_writer_put_shl_reg_u8 (&fixture->cw, GUM_X86_RAX, 7);
  assert_output_equals (expected_code);
}

TESTCASE (bswap_eax)
{
  const guint8 expected_code[] = { 0x0f, 0xc8 };
  gum_x86_writer_put_bswap_reg (&fixture->cw, GUM_X86_EAX);
  assert_output_equals (expected_code);
}

TESTCASE (bswap_rax)
{
  const guint8 expected_code[] = { 0x48, 0x0f, 0xc8 };
  gum_x86_writer_put_bswap_reg (&fixture->cw, GUM_X86_RAX);
  assert_output_equals (expected_code);
}

TESTCASE (bswap_r10)
{
  const guint8 expected_code[] = { 0x49, 0x0f, 0xca };
  gum_x86_writer_put_bswap_reg (&fixture->cw, GUM_X86_R10);
  assert_output_equals (expected_code);
}

TESTCASE (mov_r10_u32_ptr)
{
  const guint8 expected_code[] = {
    0x4c, 0x8b, 0x14, 0x25, 0x40, 0x10, 0x00, 0x80
  };
  g_assert_true (gum_x86_writer_put_mov_reg_u32_ptr (&fixture->cw,
      GUM_X86_R10, 0x80001040));
  assert_output_equals (expected_code);
}

TESTCASE (mov_u32_ptr_r13)
{
  const guint8 expected_code[] = {
    0x4c, 0x89, 0x2c, 0x25, 0x40, 0x10, 0x00, 0x80
  };
  g_assert_true (gum_x86_writer_put_mov_u32_ptr_reg (&fixture->cw,
      0x80001040, GUM_X86_R13));
  assert_output_equals (expected_code);
}

TESTCASE (mov_eax_u32_ptr_for_ia32)
{
  const guint8 expected_code[] = {
    0x8b, 0x04, 0x25, 0x40, 0x10, 0x00, 0xc0,
    0x89, 0x0c, 0x25, 0x48, 0x10, 0x00, 0xc0
  };
  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_IA32);
  g_assert_true (gum_x86_writer_put_mov_reg_u32_ptr (&fixture->cw,
      GUM_X86_EAX, 0xc0001040));
  g_assert_true (gum_x86_writer_put_mov_u32_ptr_reg (&fixture->cw,
      0xc0001048, GUM_X86_ECX));
  assert_output_equals (expected_code);
}

TESTCASE (mov_r10_gs_u32_ptr)
{
  const guint8 expected_code[] = {
    0x65, 0x4c, 0x8b, 0x14, 0x25, 0x18, 0x00, 0x00, 0x00
  };
  gum_x86_writer_put_mov_reg_gs_u32_ptr (&fixture->cw, GUM_X86_R10, 0x18);
  assert_output_equals (expected_code);
}

TESTCASE (mov_fs_u32_ptr_r13)
{
  const guint8 expected_code[] = {
    0x64, 0x4c, 0x89, 0x2c, 0x25, 0x18, 0x00, 0x00, 0x00
  };
  gum_x86_writer_put_mov_fs_u32_ptr_reg (&fixture->cw, 0x18, GUM_X86_R13);
  assert_output_equals (expected_code);
}

TESTCASE (mov_fs_rcx_ptr_rax)
{
  const guint8 expected_code[] = { 0x64, 0x48, 0x89, 0x01 };
  gum_x86_writer_put_mov_fs_reg_ptr_reg (&fixture->cw, GUM_X86_RCX,
      GUM_X86_RAX);
  assert_output_equals (expected_code);
}

TESTCASE (mov_rax_fs_rcx_ptr)
{
  const guint8 expected_code[] = { 0x64, 0x48, 0x8b, 0x41, 0x00 };
  gum_x86_writer_put_mov_reg_fs_reg_ptr (&fixture->cw, GUM_X86_RAX,
      GUM_X86_RCX);
  assert_output_equals (expected_code);
}

TESTCASE (mov_r12_r12_offset_ptr)
{
  const guint8 expected_code[] = { 0x4d, 0x8b, 0x64, 0x24, 0x08 };
  gum_x86_writer_put_mov_reg_reg_offset_ptr (&fixture->cw, GUM_X86_R12,
      GUM_X86_R12, 8);
  assert_output_equals (expected_code);
}

TESTCASE (mov_ecx_rsi_offset_ptr)
{
  const guint8 expected_code[] = { 0x8b, 0x8e, 0x37, 0x13, 0x00, 0x00 };
  gum_x86_writer_put_mov_reg_reg_offset_ptr (&fixture->cw, GUM_X86_ECX,
      GUM_X86_RSI, 0x1337);
  assert_output_equals (expected_code);
}

TESTCASE (mov_rcx_rsi_offset_ptr)
{
  const guint8 expected_code[] = { 0x48, 0x8b, 0x8e, 0x37, 0x13, 0x00, 0x00 };
  gum_x86_writer_put_mov_reg_reg_offset_ptr (&fixture->cw, GUM_X86_RCX,
      GUM_X86_RSI, 0x1337);
  assert_output_equals (expected_code);
}

TESTCASE (mov_r10d_rsi_offset_ptr)
{
  const guint8 expected_code[] = { 0x44, 0x8b, 0x96, 0x37, 0x13, 0x00, 0x00 };
  gum_x86_writer_put_mov_reg_reg_offset_ptr (&fixture->cw, GUM_X86_R10D,
      GUM_X86_RSI, 0x1337);
  assert_output_equals (expected_code);
}

TESTCASE (mov_r10_rsi_offset_ptr)
{
  const guint8 expected_code[] = { 0x4c, 0x8b, 0x96, 0x37, 0x13, 0x00, 0x00 };
  gum_x86_writer_put_mov_reg_reg_offset_ptr (&fixture->cw, GUM_X86_R10,
      GUM_X86_RSI, 0x1337);
  assert_output_equals (expected_code);
}

TESTCASE (mov_ecx_r11_offset_ptr)
{
  const guint8 expected_code[] = { 0x41, 0x8b, 0x8b, 0x37, 0x13, 0x00, 0x00 };
  gum_x86_writer_put_mov_reg_reg_offset_ptr (&fixture->cw, GUM_X86_ECX,
      GUM_X86_R11, 0x1337);
  assert_output_equals (expected_code);
}

TESTCASE (mov_r11_offset_ptr_ecx)
{
  const guint8 expected_code[] = { 0x41, 0x89, 0x8b, 0x37, 0x13, 0x00, 0x00 };
  gum_x86_writer_put_mov_reg_offset_ptr_reg (&fixture->cw, GUM_X86_R11, 0x1337,
      GUM_X86_ECX);
  assert_output_equals (expected_code);
}

TESTCASE (mov_rcx_offset_ptr_r15)
{
  const guint8 expected_code[] = { 0x4c, 0x89, 0xb9, 0x37, 0x13, 0x00, 0x00 };
  gum_x86_writer_put_mov_reg_offset_ptr_reg (&fixture->cw, GUM_X86_RCX, 0x1337,
      GUM_X86_R15);
  assert_output_equals (expected_code);
}

TESTCASE (mov_r13_ptr_eax)
{
  const guint8 expected_code[] = { 0x41, 0x89, 0x45, 0x00 };
  gum_x86_writer_put_mov_reg_ptr_reg (&fixture->cw, GUM_X86_R13, GUM_X86_EAX);
  assert_output_equals (expected_code);
}

TESTCASE (mov_r12_ptr_u32)
{
  const guint8 expected_code[] = {
    0x41, 0xc7, 0x04, 0x24, 0x78, 0x56, 0x34, 0x12
  };
  gum_x86_writer_put_mov_reg_ptr_u32 (&fixture->cw, GUM_X86_R12, 0x12345678);
  assert_output_equals (expected_code);
}

TESTCASE (mov_r13_ptr_u32)
{
  const guint8 expected_code[] = {
    0x41, 0xc7, 0x45, 0x00, 0x78, 0x56, 0x34, 0x12
  };
  gum_x86_writer_put_mov_reg_ptr_u32 (&fixture->cw, GUM_X86_R13, 0x12345678);
  assert_output_equals (expected_code);
}

TESTCASE (mov_r9_offset_ptr_u32)
{
  const guint8 expected_code[] = {
    0x41, 0xc7, 0x41, 0x08, 0x78, 0x56, 0x34, 0x12
  };
  gum_x86_writer_put_mov_reg_offset_ptr_u32 (&fixture->cw, GUM_X86_R9, 8,
      0x12345678);
  assert_output_equals (expected_code);
}

TESTCASE (xchg_rax_r12_ptr)
{
  const guint8 expected_code[] = { 0x49, 0x87, 0x04, 0x24 };
  gum_x86_writer_put_xchg_reg_reg_ptr (&fixture->cw, GUM_X86_RAX,
      GUM_X86_R12);
  assert_output_equals (expected_code);
}

TESTCASE (xchg_rax_r13_ptr)
{
  const guint8 expected_code[] = { 0x49, 0x87, 0x45, 0x00 };
  gum_x86_writer_put_xchg_reg_reg_ptr (&fixture->cw, GUM_X86_RAX,
      GUM_X86_R13);
  assert_output_equals (expected_code);
}

TESTCASE (add_reg_near_ptr_for_ia32)
{
  const guint8 expected_code[] = { 0x03, 0x0d, 0x78, 0x56, 0x34, 0x12 };

  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_IA32);
  gum_x86_writer_put_add_reg_near_ptr (&fixture->cw, GUM_X86_ECX, 0x12345678);
  assert_output_equals (expected_code);
}

TESTCASE (add_reg_near_ptr_for_amd64)
{
  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_AMD64);

  {
    const guint8 expected_code[] = { 0x48, 0x03, 0x05, 0x15, 0x00, 0x00, 0x00 };
    gum_x86_writer_put_add_reg_near_ptr (&fixture->cw, GUM_X86_RAX,
        GUM_ADDRESS (fixture->output + 28));
    assert_output_equals (expected_code);
  }

  gum_x86_writer_reset (&fixture->cw, fixture->output);
  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_AMD64);

  {
    const guint8 expected_code[] = { 0x4c, 0x03, 0x05, 0x15, 0x00, 0x00, 0x00 };
    gum_x86_writer_put_add_reg_near_ptr (&fixture->cw, GUM_X86_R8,
        GUM_ADDRESS (fixture->output + 28));
    assert_output_equals (expected_code);
  }

  gum_x86_writer_reset (&fixture->cw, fixture->output);
  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_AMD64);

  {
    const guint8 expected_code[] = { 0x44, 0x03, 0x15, 0x15, 0x00, 0x00, 0x00 };
    gum_x86_writer_put_add_reg_near_ptr (&fixture->cw, GUM_X86_R10D,
        GUM_ADDRESS (fixture->output + 28));
    assert_output_equals (expected_code);
  }
}

TESTCASE (sub_reg_near_ptr_for_ia32)
{
  const guint8 expected_code[] = { 0x2b, 0x0d, 0x78, 0x56, 0x34, 0x12 };

  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_IA32);
  gum_x86_writer_put_sub_reg_near_ptr (&fixture->cw, GUM_X86_ECX, 0x12345678);
  assert_output_equals (expected_code);
}

TESTCASE (sub_reg_near_ptr_for_amd64)
{
  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_AMD64);

  {
    const guint8 expected_code[] = { 0x48, 0x2b, 0x05, 0x15, 0x00, 0x00, 0x00 };
    gum_x86_writer_put_sub_reg_near_ptr (&fixture->cw, GUM_X86_RAX,
        GUM_ADDRESS (fixture->output + 28));
    assert_output_equals (expected_code);
  }

  gum_x86_writer_reset (&fixture->cw, fixture->output);
  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_AMD64);

  {
    const guint8 expected_code[] = { 0x4c, 0x2b, 0x05, 0x15, 0x00, 0x00, 0x00 };
    gum_x86_writer_put_sub_reg_near_ptr (&fixture->cw, GUM_X86_R8,
        GUM_ADDRESS (fixture->output + 28));
    assert_output_equals (expected_code);
  }

  gum_x86_writer_reset (&fixture->cw, fixture->output);
  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_AMD64);

  {
    const guint8 expected_code[] = { 0x44, 0x2b, 0x15, 0x15, 0x00, 0x00, 0x00 };
    gum_x86_writer_put_sub_reg_near_ptr (&fixture->cw, GUM_X86_R10D,
        GUM_ADDRESS (fixture->output + 28));
    assert_output_equals (expected_code);
  }
}

TESTCASE (mov_reg_near_ptr_for_ia32)
{
  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_IA32);

  {
    const guint8 expected_code[] = { 0x8b, 0x25, 0x78, 0x56, 0x34, 0x12 };
    gum_x86_writer_put_mov_reg_near_ptr (&fixture->cw, GUM_X86_ESP, 0x12345678);
    assert_output_equals (expected_code);
  }

  gum_x86_writer_reset (&fixture->cw, fixture->output);
  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_IA32);

  {
    const guint8 expected_code[] = { 0xa1, 0x78, 0x56, 0x34, 0x12 };
    gum_x86_writer_put_mov_reg_near_ptr (&fixture->cw, GUM_X86_EAX, 0x12345678);
    assert_output_equals (expected_code);
  }

  gum_x86_writer_reset (&fixture->cw, fixture->output);
  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_IA32);

  {
    const guint8 expected_code[] = { 0x8b, 0x0d, 0x78, 0x56, 0x34, 0x12 };
    gum_x86_writer_put_mov_reg_near_ptr (&fixture->cw, GUM_X86_ECX, 0x12345678);
    assert_output_equals (expected_code);
  }
}

TESTCASE (mov_reg_near_ptr_for_amd64)
{
  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_AMD64);

  {
    const guint8 expected_code[] = { 0x48, 0x8b, 0x25, 0x15, 0x00, 0x00, 0x00 };
    gum_x86_writer_put_mov_reg_near_ptr (&fixture->cw, GUM_X86_RSP,
        GUM_ADDRESS (fixture->output + 28));
    assert_output_equals (expected_code);
  }

  gum_x86_writer_reset (&fixture->cw, fixture->output);
  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_AMD64);

  {
    const guint8 expected_code[] = { 0x48, 0x8b, 0x05, 0x15, 0x00, 0x00, 0x00 };
    gum_x86_writer_put_mov_reg_near_ptr (&fixture->cw, GUM_X86_RAX,
        GUM_ADDRESS (fixture->output + 28));
    assert_output_equals (expected_code);
  }

  gum_x86_writer_reset (&fixture->cw, fixture->output);
  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_AMD64);

  {
    const guint8 expected_code[] = { 0x48, 0x8b, 0x0d, 0x15, 0x00, 0x00, 0x00 };
    gum_x86_writer_put_mov_reg_near_ptr (&fixture->cw, GUM_X86_RCX,
        GUM_ADDRESS (fixture->output + 28));
    assert_output_equals (expected_code);
  }
}

TESTCASE (mov_near_ptr_reg_for_ia32)
{
  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_IA32);

  {
    const guint8 expected_code[] = { 0x89, 0x25, 0x78, 0x56, 0x34, 0x12 };
    gum_x86_writer_put_mov_near_ptr_reg (&fixture->cw, 0x12345678, GUM_X86_ESP);
    assert_output_equals (expected_code);
  }

  gum_x86_writer_reset (&fixture->cw, fixture->output);
  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_IA32);

  {
    const guint8 expected_code[] = { 0xa3, 0x78, 0x56, 0x34, 0x12 };
    gum_x86_writer_put_mov_near_ptr_reg (&fixture->cw, 0x12345678, GUM_X86_EAX);
    assert_output_equals (expected_code);
  }

  gum_x86_writer_reset (&fixture->cw, fixture->output);
  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_IA32);

  {
    const guint8 expected_code[] = { 0x89, 0x0d, 0x78, 0x56, 0x34, 0x12 };
    gum_x86_writer_put_mov_near_ptr_reg (&fixture->cw, 0x12345678, GUM_X86_ECX);
    assert_output_equals (expected_code);
  }
}

TESTCASE (mov_near_ptr_reg_for_amd64)
{
  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_AMD64);

  {
    const guint8 expected_code[] = { 0x48, 0x89, 0x25, 0x15, 0x00, 0x00, 0x00 };
    gum_x86_writer_put_mov_near_ptr_reg (&fixture->cw,
        GUM_ADDRESS (fixture->output + 28), GUM_X86_RSP);
    assert_output_equals (expected_code);
  }

  gum_x86_writer_reset (&fixture->cw, fixture->output);
  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_AMD64);

  {
    const guint8 expected_code[] = { 0x48, 0x89, 0x05, 0x15, 0x00, 0x00, 0x00 };
    gum_x86_writer_put_mov_near_ptr_reg (&fixture->cw,
        GUM_ADDRESS (fixture->output + 28), GUM_X86_RAX);
    assert_output_equals (expected_code);
  }

  gum_x86_writer_reset (&fixture->cw, fixture->output);
  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_AMD64);

  {
    const guint8 expected_code[] = { 0x48, 0x89, 0x0d, 0x15, 0x00, 0x00, 0x00 };
    gum_x86_writer_put_mov_near_ptr_reg (&fixture->cw,
        GUM_ADDRESS (fixture->output + 28), GUM_X86_RCX);
    assert_output_equals (expected_code);
  }
}

TESTCASE (push_near_ptr_for_ia32)
{
  const guint8 expected_code[] = { 0xff, 0x35, 0x78, 0x56, 0x34, 0x12 };
  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_IA32);
  gum_x86_writer_put_push_near_ptr (&fixture->cw, 0x12345678);
  assert_output_equals (expected_code);
}

TESTCASE (push_near_ptr_for_amd64)
{
  const guint8 expected_code[] = { 0xff, 0x35, 0x16, 0x00, 0x00, 0x00 };
  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_AMD64);
  gum_x86_writer_put_push_near_ptr (&fixture->cw,
      GUM_ADDRESS (fixture->output + 28));
  assert_output_equals (expected_code);
}

TESTCASE (test_eax_ecx)
{
  const guint8 expected_code[] = { 0x85, 0xc8 };
  gum_x86_writer_put_test_reg_reg (&fixture->cw, GUM_X86_EAX, GUM_X86_ECX);
  assert_output_equals (expected_code);
}

TESTCASE (test_rax_rcx)
{
  const guint8 expected_code[] = { 0x48, 0x85, 0xc8 };
  gum_x86_writer_put_test_reg_reg (&fixture->cw, GUM_X86_RAX, GUM_X86_RCX);
  assert_output_equals (expected_code);
}

TESTCASE (test_rax_r9)
{
  const guint8 expected_code[] = { 0x4c, 0x85, 0xc8 };
  gum_x86_writer_put_test_reg_reg (&fixture->cw, GUM_X86_RAX, GUM_X86_R9);
  assert_output_equals (expected_code);
}

TESTCASE (cmp_eax_i32)
{
  const guint8 expected_code[] = { 0x3d, 0xff, 0xff, 0xff, 0xff };
  gum_x86_writer_put_cmp_reg_i32 (&fixture->cw, GUM_X86_EAX, -1);
  assert_output_equals (expected_code);
}

TESTCASE (cmp_r9_i32)
{
  const guint8 expected_code[] = { 0x49, 0x81, 0xf9, 0x37, 0x13, 0x00, 0x00 };
  gum_x86_writer_put_cmp_reg_i32 (&fixture->cw, GUM_X86_R9, 0x1337);
  assert_output_equals (expected_code);
}

TESTCASE (cmp_rax_i8_offset_ptr_rcx)
{
  const guint8 expected_code[] = { 0x48, 0x39, 0x48, 0x0a };
  gum_x86_writer_put_cmp_reg_offset_ptr_reg (&fixture->cw, GUM_X86_RAX, 0x0a,
      GUM_X86_RCX);
  assert_output_equals (expected_code);
}

TESTCASE (cmp_r12_i8_offset_ptr_rcx)
{
  const guint8 expected_code[] = { 0x49, 0x39, 0x4c, 0x24, 0x0a };
  gum_x86_writer_put_cmp_reg_offset_ptr_reg (&fixture->cw, GUM_X86_R12, 0x0a,
      GUM_X86_RCX);
  assert_output_equals (expected_code);
}

TESTCASE (cmp_rsp_i8_offset_ptr_rcx)
{
  const guint8 expected_code[] = { 0x48, 0x39, 0x4c, 0x24, 0x0a };
  gum_x86_writer_put_cmp_reg_offset_ptr_reg (&fixture->cw, GUM_X86_RSP, 0x0a,
      GUM_X86_RCX);
  assert_output_equals (expected_code);
}

TESTCASE (cmp_rsp_i32_offset_ptr_rcx)
{
  const guint8 expected_code[] = {
    0x48, 0x39, 0x8c, 0x24,
    0xaa, 0x00, 0x00, 0x00
  };
  gum_x86_writer_put_cmp_reg_offset_ptr_reg (&fixture->cw, GUM_X86_RSP, 0xaa,
      GUM_X86_RCX);
  assert_output_equals (expected_code);
}

TESTCASE (cmp_rax_i8_offset_ptr_ecx)
{
  const guint8 expected_code[] = { 0x39, 0x48, 0x0a };
  gum_x86_writer_put_cmp_reg_offset_ptr_reg (&fixture->cw, GUM_X86_RAX, 0x0a,
      GUM_X86_ECX);
  assert_output_equals (expected_code);
}

TESTCASE (cmp_r12_i8_offset_ptr_r9d)
{
  const guint8 expected_code[] = { 0x45, 0x39, 0x4c, 0x24, 0x0a };
  gum_x86_writer_put_cmp_reg_offset_ptr_reg (&fixture->cw, GUM_X86_R12, 0x0a,
      GUM_X86_R9D);
  assert_output_equals (expected_code);
}

TESTCASE (fxsave_xsp)
{
  const guint8 expected_code[] = { 0x0f, 0xae, 0x04, 0x24 };
  gum_x86_writer_put_fxsave_reg_ptr (&fixture->cw, GUM_X86_XSP);
  assert_output_equals (expected_code);
}

TESTCASE (fxsave_xcx)
{
  const guint8 expected_code[] = { 0x0f, 0xae, 0x01 };
  gum_x86_writer_put_fxsave_reg_ptr (&fixture->cw, GUM_X86_XCX);
  assert_output_equals (expected_code);
}

TESTCASE (fxsave_r11)
{
  const guint8 expected_code[] = { 0x41, 0x0f, 0xae, 0x03 };
  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_AMD64);
  gum_x86_writer_put_fxsave_reg_ptr (&fixture->cw, GUM_X86_R11);
  assert_output_equals (expected_code);
}

TESTCASE (fxsave_r12)
{
  const guint8 expected_code[] = { 0x41, 0x0f, 0xae, 0x04, 0x24 };
  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_AMD64);
  gum_x86_writer_put_fxsave_reg_ptr (&fixture->cw, GUM_X86_R12);
  assert_output_equals (expected_code);
}

TESTCASE (fxrstor_xsp)
{
  const guint8 expected_code[] = { 0x0f, 0xae, 0x0c, 0x24 };
  gum_x86_writer_put_fxrstor_reg_ptr (&fixture->cw, GUM_X86_XSP);
  assert_output_equals (expected_code);
}

TESTCASE (fxrstor_r11)
{
  const guint8 expected_code[] = { 0x41, 0x0f, 0xae, 0x0b };
  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_AMD64);
  gum_x86_writer_put_fxrstor_reg_ptr (&fixture->cw, GUM_X86_R11);
  assert_output_equals (expected_code);
}

TESTCASE (fxrstor_r12)
{
  const guint8 expected_code[] = { 0x41, 0x0f, 0xae, 0x0c, 0x24 };
  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_AMD64);
  gum_x86_writer_put_fxrstor_reg_ptr (&fixture->cw, GUM_X86_R12);
  assert_output_equals (expected_code);
}

TESTCASE (fxsave_r13)
{
  const guint8 expected_code[] = { 0x41, 0x0f, 0xae, 0x45, 0x00 };
  gum_x86_writer_put_fxsave_reg_ptr (&fixture->cw, GUM_X86_R13);
  assert_output_equals (expected_code);
}

TESTCASE (fxrstor_rbp)
{
  const guint8 expected_code[] = { 0x0f, 0xae, 0x4d, 0x00 };
  gum_x86_writer_put_fxrstor_reg_ptr (&fixture->cw, GUM_X86_RBP);
  assert_output_equals (expected_code);
}

TESTCASE (vmovdqu64_zmm0_r13_ptr)
{
  const guint8 expected_code[] = { 0x62, 0xd1, 0xfe, 0x48, 0x6f, 0x45, 0x00 };
  gum_x86_writer_put_vmovdqu64_zmm_reg_offset_ptr (&fixture->cw, 0,
      GUM_X86_R13, 0);
  assert_output_equals (expected_code);
}

TESTCASE (kmovq_k1_r13_ptr)
{
  const guint8 expected_code[] = { 0xc4, 0xc1, 0xf8, 0x90, 0x4d, 0x00 };
  gum_x86_writer_put_kmovq_kreg_reg_offset_ptr (&fixture->cw, 1,
      GUM_X86_R13, 0);
  assert_output_equals (expected_code);
}

TESTCASE (endbr_for_ia32)
{
  const guint8 expected_code[] = { 0xf3, 0x0f, 0x1e, 0xfb };
  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_IA32);
  gum_x86_writer_put_endbr (&fixture->cw);
  assert_output_equals (expected_code);
}

TESTCASE (endbr_for_amd64)
{
  const guint8 expected_code[] = { 0xf3, 0x0f, 0x1e, 0xfa };
  gum_x86_writer_set_target_cpu (&fixture->cw, GUM_CPU_AMD64);
  gum_x86_writer_put_endbr (&fixture->cw);
  assert_output_equals (expected_code);
}

TESTCASE (reference_log_for_amd64)
{
  GumX86Writer * cw = &fixture->cw;
  const GumAddress base = GUM_ADDRESS (fixture->output);
  GumMetalArray log;

  gum_metal_array_init (&log, sizeof (GumX86Reference));
  cw->reference_log = &log;

  gum_x86_writer_put_call_address (cw, base + 0x1000);
  gum_x86_writer_put_mov_reg_address (cw, GUM_X86_RCX,
      G_GUINT64_CONSTANT (0x1122334455667788));
  gum_x86_writer_put_jmp_near_ptr (cw, base + 0x2000);
  gum_x86_writer_put_jcc_short (cw, X86_INS_JE, GSIZE_TO_POINTER (base + 0x40),
      GUM_NO_HINT);
  gum_x86_writer_flush (cw);

  g_assert_cmpuint (log.length, ==, 4);
  assert_reference_equals (&log, 0, GUM_X86_REFERENCE_PC_RELATIVE, 4,
      base + 1, base + 5, base + 0x1000);
  assert_reference_equals (&log, 1, GUM_X86_REFERENCE_ADDRESS, 8,
      base + 7, base + 15, G_GUINT64_CONSTANT (0x1122334455667788));
  assert_reference_equals (&log, 2, GUM_X86_REFERENCE_PC_RELATIVE, 4,
      base + 17, base + 21, base + 0x2000);
  assert_reference_equals (&log, 3, GUM_X86_REFERENCE_PC_RELATIVE, 1,
      base + 24, base + 25, base + 0x40);

  cw->reference_log = NULL;
  gum_metal_array_free (&log);
}

TESTCASE (reference_log_for_ia32)
{
  GumX86Writer * cw = &fixture->cw;
  const GumAddress base = GUM_ADDRESS (fixture->output);
  const gchar * table_lbl = "table";
  GumAddress mov_end, call_end;
  GumMetalArray log;

  gum_metal_array_init (&log, sizeof (GumX86Reference));
  cw->reference_log = &log;

  gum_x86_writer_set_target_cpu (cw, GUM_CPU_IA32);
  gum_x86_writer_put_call_address_with_arguments (cw, GUM_CALL_CAPI,
      base + 0x1000, 1,
      GUM_ARG_ADDRESS, GUM_ADDRESS (0x12345678));
  gum_x86_writer_put_mov_reg_near_ptr (cw, GUM_X86_EAX, 0x11223344);
  mov_end = cw->pc;
  gum_x86_writer_put_call_indirect_label (cw, table_lbl);
  call_end = cw->pc;
  gum_x86_writer_put_label (cw, table_lbl);
  gum_x86_writer_flush (cw);

  g_assert_cmpuint (log.length, ==, 4);
  assert_reference_equals (&log, 0, GUM_X86_REFERENCE_ADDRESS, 4,
      base + 1, base + 5, 0x12345678);
  assert_reference_equals (&log, 1, GUM_X86_REFERENCE_PC_RELATIVE, 4,
      base + 6, base + 10, base + 0x1000);
  assert_reference_equals (&log, 2, GUM_X86_REFERENCE_ADDRESS, 4,
      mov_end - 4, mov_end, 0x11223344);
  assert_reference_equals (&log, 3, GUM_X86_REFERENCE_ADDRESS, 4,
      call_end - 4, call_end, call_end);

  cw->reference_log = NULL;
  gum_metal_array_free (&log);
}

TESTCASE (reference_log_should_leave_out_labels)
{
  GumX86Writer * cw = &fixture->cw;
  const gchar * next_lbl = "next";
  const gchar * table_lbl = "table";
  GumMetalArray log;

  gum_metal_array_init (&log, sizeof (GumX86Reference));
  cw->reference_log = &log;

  gum_x86_writer_put_jmp_short_label (cw, next_lbl);
  gum_x86_writer_put_jmp_near_label (cw, next_lbl);
  gum_x86_writer_put_jcc_short_label (cw, X86_INS_JE, next_lbl, GUM_NO_HINT);
  gum_x86_writer_put_jcc_near_label (cw, X86_INS_JE, next_lbl, GUM_NO_HINT);
  gum_x86_writer_put_call_near_label (cw, next_lbl);
  gum_x86_writer_put_call_indirect_label (cw, table_lbl);
  gum_x86_writer_put_label (cw, next_lbl);
  gum_x86_writer_put_label (cw, table_lbl);
  g_assert_true (gum_x86_writer_flush (cw));

  g_assert_cmpuint (log.length, ==, 0);

  cw->reference_log = NULL;
  gum_metal_array_free (&log);
}

TESTCASE (absolute_addressing_for_amd64)
{
  GumX86Writer * cw = &fixture->cw;
  const GumAddress base = GUM_ADDRESS (fixture->output);
  const GumAddress target = base + 0x40;
  guint8 expected_code[] = {
    0xff, 0x15, 0x02, 0x00, 0x00, 0x00, /* call qword [rip + 2] */
    0xeb, 0x08,                         /* jmp +8               */
    0x00, 0x00, 0x00, 0x00,             /* <target>             */
    0x00, 0x00, 0x00, 0x00,
    0xff, 0x25, 0x02, 0x00, 0x00, 0x00, /* jmp qword [rip + 2]  */
    0x0f, 0x0b,                         /* ud2                  */
    0x00, 0x00, 0x00, 0x00,             /* <target>             */
    0x00, 0x00, 0x00, 0x00,
  };
  GumMetalArray log;

  *((guint64 *) (gpointer) (expected_code + 8)) = GUINT64_TO_LE (target);
  *((guint64 *) (gpointer) (expected_code + 24)) = GUINT64_TO_LE (target);

  gum_metal_array_init (&log, sizeof (GumX86Reference));
  cw->reference_log = &log;
  cw->addressing = GUM_X86_ADDRESSING_ABSOLUTE;

  g_assert_true (gum_x86_writer_put_call_address (cw, target));
  g_assert_true (gum_x86_writer_put_jmp_address (cw, target));
  assert_output_equals (expected_code);

  g_assert_cmpuint (log.length, ==, 2);
  assert_reference_equals (&log, 0, GUM_X86_REFERENCE_ADDRESS, 8,
      base + 8, base + 16, target);
  assert_reference_equals (&log, 1, GUM_X86_REFERENCE_ADDRESS, 8,
      base + 24, base + 32, target);

  cw->reference_log = NULL;
  gum_metal_array_free (&log);
}

TESTCASE (absolute_addressing_for_ia32)
{
  GumX86Writer * cw = &fixture->cw;
  const GumAddress target = GUM_ADDRESS (fixture->output) + 0x10;
  const guint8 expected_code[] = {
    0xe8, 0x0b, 0x00, 0x00, 0x00, /* call <target> */
    0xe9, 0x06, 0x00, 0x00, 0x00, /* jmp <target>  */
  };

  gum_x86_writer_set_target_cpu (cw, GUM_CPU_IA32);
  cw->addressing = GUM_X86_ADDRESSING_ABSOLUTE;

  g_assert_true (gum_x86_writer_put_call_address (cw, target));
  g_assert_true (gum_x86_writer_put_jmp_address (cw, target));
  assert_output_equals (expected_code);
}

TESTCASE (slotted_addressing_for_amd64)
{
  GumX86Writer * cw = &fixture->cw;
  const GumAddress base = GUM_ADDRESS (fixture->output);
  const GumAddress function = G_GUINT64_CONSTANT (0x7f0011223344);
  const GumAddress variable = G_GUINT64_CONSTANT (0x7f0055667788);
  TestSlotPool pool;
  guint8 expected_code[] = {
    0xff, 0x15, 0x00, 0x00, 0x00, 0x00, /* call qword [rip + <slot 0>] */
    0xff, 0x25, 0x00, 0x00, 0x00, 0x00, /* jmp qword [rip + <slot 1>]  */
    0x0f, 0x0b,                         /* ud2                         */
    0x48, 0x8b, 0x0d, 0x00, 0x00, 0x00, /* mov rcx, [rip + <slot 2>]   */
    0x00,
    0x48, 0x8b, 0x15, 0x00, 0x00, 0x00, /* mov rdx, [rip + <slot 3>]   */
    0x00,
  };
  GumMetalArray log;

  test_slot_pool_init (&pool, fixture);
  put_s32 (expected_code + 2, pool.base - (base + 6));
  put_s32 (expected_code + 8, pool.base + 8 - (base + 12));
  put_s32 (expected_code + 17, pool.base + 16 - (base + 21));
  put_s32 (expected_code + 24, pool.base + 24 - (base + 28));

  gum_metal_array_init (&log, sizeof (GumX86Reference));
  cw->reference_log = &log;
  cw->addressing = GUM_X86_ADDRESSING_SLOTTED;
  cw->slot_func = test_slot_pool_take;
  cw->slot_data = &pool;

  g_assert_true (gum_x86_writer_put_call_address (cw, function));
  g_assert_true (gum_x86_writer_put_jmp_address (cw, function));
  gum_x86_writer_put_mov_reg_address (cw, GUM_X86_RCX, variable);
  gum_x86_writer_put_mov_reg_address (cw, GUM_X86_RDX, variable + 8);
  assert_output_equals (expected_code);

  g_assert_cmpuint (pool.n_values, ==, 4);
  g_assert_cmphex (pool.values[0], ==, function);
  g_assert_cmphex (pool.values[1], ==, function);
  g_assert_cmphex (pool.values[2], ==, variable);
  g_assert_cmphex (pool.values[3], ==, variable + 8);

  g_assert_cmpuint (log.length, ==, 4);
  assert_reference_equals (&log, 0, GUM_X86_REFERENCE_PC_RELATIVE, 4,
      base + 2, base + 6, pool.base);
  assert_reference_equals (&log, 1, GUM_X86_REFERENCE_PC_RELATIVE, 4,
      base + 8, base + 12, pool.base + 8);
  assert_reference_equals (&log, 2, GUM_X86_REFERENCE_PC_RELATIVE, 4,
      base + 17, base + 21, pool.base + 16);
  assert_reference_equals (&log, 3, GUM_X86_REFERENCE_PC_RELATIVE, 4,
      base + 24, base + 28, pool.base + 24);

  cw->reference_log = NULL;
  gum_metal_array_free (&log);
}

TESTCASE (slotted_addressing_should_keep_local_targets_relative)
{
  GumX86Writer * cw = &fixture->cw;
  const GumAddress base = GUM_ADDRESS (fixture->output);
  const GumAddress local = base + 0x800;
  const GumAddress function = G_GUINT64_CONSTANT (0x7f0011223344);
  TestSlotPool pool;
  guint8 expected_code[] = {
    0x48, 0x8d, 0x3d, 0x00, 0x00, 0x00, /* lea rdi, [rip + <local>]    */
    0x00,
    0xff, 0x15, 0x00, 0x00, 0x00, 0x00, /* call qword [rip + <slot 0>] */
    0xe8, 0x00, 0x00, 0x00, 0x00,       /* call <local>                */
    0xe9, 0x00, 0x00, 0x00, 0x00,       /* jmp <local>                 */
  };

  test_slot_pool_init (&pool, fixture);
  put_s32 (expected_code + 3, local - (base + 7));
  put_s32 (expected_code + 9, pool.base - (base + 13));
  put_s32 (expected_code + 14, local - (base + 18));
  put_s32 (expected_code + 19, local - (base + 23));

  gum_x86_writer_set_target_abi (cw, GUM_ABI_UNIX);
  cw->addressing = GUM_X86_ADDRESSING_SLOTTED;
  cw->slot_func = test_slot_pool_take;
  cw->slot_data = &pool;

  g_assert_true (gum_x86_writer_put_call_address_with_arguments (cw,
      GUM_CALL_CAPI, function, 1,
      GUM_ARG_ADDRESS, local));
  g_assert_true (gum_x86_writer_put_call_address (cw, local));
  g_assert_true (gum_x86_writer_put_jmp_address (cw, local));
  assert_output_equals (expected_code);

  g_assert_cmpuint (pool.n_values, ==, 1);
  g_assert_cmphex (pool.values[0], ==, function);
}

TESTCASE (reset_should_restore_relative_addressing)
{
  TestSlotPool pool;

  test_slot_pool_init (&pool, fixture);
  fixture->cw.addressing = GUM_X86_ADDRESSING_SLOTTED;
  fixture->cw.slot_func = test_slot_pool_take;
  fixture->cw.slot_data = &pool;

  gum_x86_writer_reset (&fixture->cw, fixture->output);

  g_assert_cmpuint (fixture->cw.addressing, ==, GUM_X86_ADDRESSING_RELATIVE);
  g_assert_null (fixture->cw.slot_func);
  g_assert_null (fixture->cw.slot_data);
}

TESTCASE (slotted_addressing_for_ia32)
{
  GumX86Writer * cw = &fixture->cw;
  const GumAddress target = GUM_ADDRESS (fixture->output) + 0x10;
  const guint8 expected_code[] = {
    0xb9, 0x44, 0x33, 0x22, 0x11, /* mov ecx, 0x11223344 */
    0xe8, 0x06, 0x00, 0x00, 0x00, /* call <target>       */
  };
  TestSlotPool pool;

  test_slot_pool_init (&pool, fixture);

  gum_x86_writer_set_target_cpu (cw, GUM_CPU_IA32);
  cw->addressing = GUM_X86_ADDRESSING_SLOTTED;
  cw->slot_func = test_slot_pool_take;
  cw->slot_data = &pool;

  gum_x86_writer_put_mov_reg_address (cw, GUM_X86_ECX, 0x11223344);
  g_assert_true (gum_x86_writer_put_call_address (cw, target));
  assert_output_equals (expected_code);

  g_assert_cmpuint (pool.n_values, ==, 0);
}

static void
test_slot_pool_init (TestSlotPool * pool,
                     TestCodeWriterFixture * fixture)
{
  pool->base = GUM_ADDRESS (fixture->output) + 0x1000;
  pool->local_start = GUM_ADDRESS (fixture->output);
  pool->local_end = pool->local_start + 0x1000;
  pool->n_values = 0;
}

static GumAddress
test_slot_pool_take (GumX86Writer * writer,
                     GumAddress value,
                     gpointer user_data)
{
  TestSlotPool * pool = user_data;
  guint index;

  if (value >= pool->local_start && value < pool->local_end)
    return 0;

  index = pool->n_values++;
  pool->values[index] = value;

  return pool->base + (index * sizeof (GumAddress));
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

static void
put_s32 (guint8 * code,
         gint64 value)
{
  gint32 raw = GINT32_TO_LE ((gint32) value);

  memcpy (code, &raw, sizeof (raw));
}

#ifdef HAVE_I386

static void
gum_test_native_function (const gchar * arg1,
                          const gchar * arg2,
                          const gchar * arg3,
                          const gchar * arg4)
{
  g_assert_cmpstr (arg1, ==, "red");
  g_assert_cmpstr (arg2, ==, "green");
  g_assert_cmpstr (arg3, ==, "blue");
  g_assert_cmpstr (arg4, ==, "you");
}

#endif

/*
 * Copyright (C) 2008-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2008 Christian Berentsen <jc.berentsen@gmail.com>
 * Copyright (C) 2026 Håvard Sørbø <havard@hsorbo.no>
 * Copyright (C) 2026 Jiska Classen <jclassen@seemoo.tu-darmstadt.de>
 * Copyright (C) 2026 Kaz Wolfe <root@kazwolfe.io>
 * Copyright (C) 2026 Andrew Stucki <astucki@gitlab.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "interceptor-fixture.c"

#include <setjmp.h>
#ifdef HAVE_WINDOWS
# include <windows.h>
# ifdef _MSC_VER
#  define GUM_TEST_HAVE_SEH
#  define GUM_TEST_SEH_EXCEPTION_CODE 0xe0006d73
# endif
#endif
#if defined (HAVE_LINUX) && defined (__GLIBC__)
# define GUM_TEST_HAVE_FIBERS
# include <limits.h>
# include <signal.h>
# include <sys/mman.h>
# include <ucontext.h>
#endif

#if defined (HAVE_I386)
# include "gumx86writer.h"
#elif defined (HAVE_ARM64)
# include "gumarm64writer.h"
#endif

#define GUM_TEST_OBTAIN_THREAD_COUNT 8
#define GUM_TEST_OBTAIN_ROUNDS 5000

TESTLIST_BEGIN (interceptor)
  TESTENTRY (cpu_register_clobber)
  TESTENTRY (cpu_flag_clobber)

  TESTENTRY (i_can_has_attachability)
#ifdef HAVE_I386
  TESTENTRY (already_attached)
  TESTENTRY (relative_proxy_function)
  TESTENTRY (absolute_indirect_proxy_function)
  TESTENTRY (two_indirects_to_function)
  TESTENTRY (relocation_of_early_call)
  TESTENTRY (attach_to_block_ending_in_jmp_to_next_instruction)
  TESTENTRY (attach_to_block_with_jmp_to_next_at_redirect_boundary)
  TESTENTRY (attach_to_block_beginning_with_loop_taken)
  TESTENTRY (attach_to_block_beginning_with_loop_fall_through)
# if GLIB_SIZEOF_VOID_P == 8
  TESTENTRY (relocation_of_early_rip_relative_call)
# endif
#endif

  TESTENTRY (attach_one)
  TESTENTRY (attach_two)
  TESTENTRY (attach_to_recursive_function)
  TESTENTRY (attach_to_special_function)
  TESTENTRY (longjmp_reaps_skipped_leave)
#ifdef GUM_TEST_HAVE_SEH
  TESTENTRY (seh_exception_reaps_skipped_leave)
#endif
#ifdef GUM_TEST_HAVE_FIBERS
  TESTENTRY (stackful_coroutine_does_not_reap_live_frames)
  TESTENTRY (stackful_coroutine_same_function)
  TESTENTRY (stackful_coroutine_longjmp_reaps_on_fiber)
  TESTENTRY (first_hook_on_thread_goes_easy_on_signal_stack)
#endif
#ifdef G_OS_UNIX
  TESTENTRY (attach_to_pthread_key_create)
#endif
#if !defined (HAVE_QNX) && !(defined (HAVE_ANDROID) && defined (HAVE_ARM64))
  TESTENTRY (attach_to_heap_api)
#endif
  TESTENTRY (attach_to_own_api)
#ifdef HAVE_WINDOWS
  TESTENTRY (attach_detach_torture)
#endif
  TESTENTRY_SIMPLE ("Core/Interceptor", test_interceptor,
      obtain_is_safe_during_teardown)
  TESTENTRY (thread_id)
#if defined (HAVE_FRIDA_GLIB) && \
    !(defined (HAVE_ANDROID) && defined (HAVE_ARM64)) && \
    !defined (HAVE_ASAN)
  TESTENTRY (intercepted_free_in_thread_exit)
#endif
  TESTENTRY (function_arguments)
  TESTENTRY (function_return_value)
  TESTENTRY (function_cpu_context_on_enter)
  TESTENTRY (function_cpu_context_xmm_on_enter)
  TESTENTRY (ignore_current_thread)
  TESTENTRY (ignore_current_thread_nested)
  TESTENTRY (ignore_other_threads)
  TESTENTRY (detach)
  TESTENTRY (attach_after_detach_in_same_transaction)
  TESTENTRY (attach_takes_effect_while_other_thread_is_in_transaction)
  TESTENTRY (pending_changes_take_effect_when_other_thread_commits)
  TESTENTRY (listener_ref_count)
  TESTENTRY (function_data)

#if defined (HAVE_I386) || defined (HAVE_ARM64)
  TESTENTRY (custom_redirect)
  TESTENTRY (custom_redirect_honors_space_hint)
  TESTENTRY (custom_redirect_can_be_declined)
  TESTENTRY (custom_redirect_default_is_inherited)
#endif
  TESTENTRY (attach_fails_when_code_allocation_is_denied)
#ifdef HAVE_I386
  TESTENTRY (ibt_landing_pad_survives_attach)
#endif
#if defined (HAVE_LINUX) && defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 8
  TESTENTRY (attach_to_syscall_patched_by_gvisor)
  TESTENTRY (attach_to_syscall_patched_by_gvisor_past_ibt_landing_pad)
#endif
#ifdef HAVE_ARM
  TESTENTRY (attach_honors_redirect_space_hint)
  TESTENTRY (attach_fails_when_redirect_space_hint_is_too_small)
#endif
#ifdef HAVE_ARM64
  TESTENTRY (attach_to_busy_ip_registers)
  TESTENTRY (attach_with_exits_needing_different_regs)
  TESTENTRY (attach_with_ip_registers_live_across_resume)
#endif

  TESTENTRY (i_can_has_replaceability)
  TESTENTRY (already_replaced)
#ifndef HAVE_ASAN
  TESTENTRY (replace_one)
# ifdef HAVE_FRIDA_GLIB
  TESTENTRY (replace_two)
# endif
#endif
  TESTENTRY (replace_then_attach)
  TESTENTRY (replace_keep_original)

  TESTENTRY (replace_then_replace_fast)
  TESTENTRY (attach_then_replace_fast)
  TESTENTRY (replace_fast_then_replace)
  TESTENTRY (replace_fast_then_attach)
  TESTENTRY (i_can_has_replaceability_fast)
  TESTENTRY (replace_one_fast)
  TESTENTRY (replace_fast_after_revert_in_same_transaction)
  TESTENTRY (replace_fast_after_detach_in_same_transaction)
  TESTENTRY (attach_after_revert_fast_in_same_transaction)
  TESTENTRY (fast_interceptor_performance)
TESTLIST_END ()

typedef struct _TestSignalStackUsage TestSignalStackUsage;
typedef struct _TestTransactionHolder TestTransactionHolder;

struct _TestSignalStackUsage
{
  gsize first_hook;
  gsize second_hook;
};

struct _TestTransactionHolder
{
  TestInterceptorFixture * fixture;
  gboolean attach;

  GMutex mutex;
  GCond cond;
  gboolean inside;
  gboolean released;
};

static GString * gum_test_unwind_log = NULL;
static jmp_buf gum_test_longjmp_buf;
static void gum_test_longjmp_outer (void);
static void gum_test_longjmp_inner (void);
#ifdef GUM_TEST_HAVE_SEH
static gboolean gum_test_seh_unwinder_is_emulated (void);
static void gum_test_seh_outer (void);
static void gum_test_seh_inner (void);
#endif
#ifdef GUM_TEST_HAVE_FIBERS
static ucontext_t gum_test_uctx_main;
static ucontext_t gum_test_uctx_a;
static ucontext_t gum_test_uctx_b;
static gchar gum_test_fiber_tag;
static jmp_buf gum_test_fiber_jmp;
static gpointer gum_test_alloc_fiber_stack (gsize size);
static void gum_test_setup_fiber (ucontext_t * ctx, gpointer stack,
    gsize stack_size, void (* func) (void), ucontext_t * link);
static void gum_test_free_fiber_stack (gpointer stack, gsize size);
static void gum_test_disarm_signal_stack_in (gpointer stack);
static void gum_test_fiber_a_start (void);
static void gum_test_fiber_b_start (void);
static void gum_test_fiber_a_shared_start (void);
static void gum_test_fiber_b_shared_start (void);
static void gum_test_fiber_b_longjmp_start (void);
static void gum_test_fiber_a_work (void);
static void gum_test_fiber_b_work (void);
static void gum_test_fiber_shared_work (void);
static void gum_test_fiber_b_with_longjmp (void);
static void gum_test_fiber_inner (void);
static gpointer gum_test_measure_signal_stack_usage (gpointer data);
static gsize gum_test_raise_and_measure (guint8 * stack, gsize stack_size);
static void gum_test_on_signal (int sig);
static void gum_test_signal_work (void);
#endif

static gpointer obtain_and_release_repeatedly (gpointer data);
static GThread * start_transaction_holder (TestTransactionHolder * holder,
    TestInterceptorFixture * fixture, gboolean attach);
static void stop_transaction_holder (TestTransactionHolder * holder,
    GThread * thread);
static gpointer hold_transaction (gpointer data);
#ifdef HAVE_I386
static void check_attach_to_block_beginning_with_loop (
    TestInterceptorFixture * fixture, guint32 xcx, gint expected_result);
#endif
#if defined (HAVE_LINUX) && defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 8
static void check_attach_to_syscall_patched_by_gvisor (
    TestInterceptorFixture * fixture, const guint8 * landing_pad,
    gsize landing_pad_size);
#endif
#ifdef HAVE_ARM64
static gsize gum_return_1337 (void);
#endif
static gpointer gum_deny_code_allocation (const GumAddressSpec * spec,
    gsize size, gsize alignment, GumPageProtection prot, gpointer user_data);
static gpointer replacement_target_function (GString * str);
#ifdef HAVE_WINDOWS
static gpointer hit_target_function_repeatedly (gpointer data);
#endif
static gpointer replacement_malloc (gsize size);
static gpointer (* target_function_fast) (GString * str) = NULL;
static gpointer replacement_target_function_fast (GString * str);
static gpointer replacement_target_function_fast_alt (GString * str);
#if defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 8
static gdouble gum_test_xmm_clobber (gdouble x);
#endif

TESTCASE (attach_one)
{
  interceptor_fixture_attach (fixture, 0, target_function, '>', '<');
  target_function (fixture->result);
  g_assert_cmpstr (fixture->result->str, ==, ">|<");
}

TESTCASE (attach_two)
{
  interceptor_fixture_attach (fixture, 0, target_function, 'a', 'b');
  interceptor_fixture_attach (fixture, 1, target_function, 'c', 'd');
  target_function (fixture->result);
  g_assert_cmpstr (fixture->result->str, ==, "ac|bd");
}

GUM_HOOK_TARGET static void
recursive_function (GString * str,
                    gint count)
{
  if (count > 0)
    recursive_function (str, count - 1);

  g_string_append_printf (str, "%d", count);
}

TESTCASE (attach_to_recursive_function)
{
  interceptor_fixture_attach (fixture, 0, recursive_function, '>', '<');
  recursive_function (fixture->result, 4);
  g_assert_cmpstr (fixture->result->str, ==, ">>>>>0<1<2<3<4<");
}

TESTCASE (attach_to_special_function)
{
  interceptor_fixture_attach (fixture, 0, special_function, '>', '<');
  special_function (fixture->result);
  g_assert_cmpstr (fixture->result->str, ==, ">|<");
}

TESTCASE (longjmp_reaps_skipped_leave)
{
  gum_test_unwind_log = fixture->result;

  interceptor_fixture_attach (fixture, 0, gum_test_longjmp_outer, '>', '<');
  interceptor_fixture_attach (fixture, 1, gum_test_longjmp_inner, '[', ']');

  gum_test_longjmp_outer ();

  g_assert_cmpstr (fixture->result->str, ==, ">o[iO<");
}

GUM_HOOK_TARGET static void
gum_test_longjmp_outer (void)
{
  g_string_append_c (gum_test_unwind_log, 'o');
  if (setjmp (gum_test_longjmp_buf) == 0)
    gum_test_longjmp_inner ();
  g_string_append_c (gum_test_unwind_log, 'O');
}

GUM_HOOK_TARGET static void
gum_test_longjmp_inner (void)
{
  g_string_append_c (gum_test_unwind_log, 'i');
  longjmp (gum_test_longjmp_buf, 1);
}

#ifdef GUM_TEST_HAVE_SEH

TESTCASE (seh_exception_reaps_skipped_leave)
{
  if (gum_test_seh_unwinder_is_emulated ())
  {
    g_print ("<skipping, unwinder is emulated> ");
    return;
  }

  gum_test_unwind_log = fixture->result;

  interceptor_fixture_attach (fixture, 0, gum_test_seh_outer, '>', '<');
  interceptor_fixture_attach (fixture, 1, gum_test_seh_inner, '[', ']');

  gum_test_seh_outer ();

  g_assert_cmpstr (fixture->result->str, ==, ">o[iO<");
}

static gboolean
gum_test_seh_unwinder_is_emulated (void)
{
#if defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 8
  BOOL (WINAPI * is_wow64_process2) (HANDLE process, USHORT * process_machine,
      USHORT * native_machine);
  USHORT process_machine, native_machine;

  is_wow64_process2 = (gpointer) GetProcAddress (
      GetModuleHandleW (L"kernel32.dll"), "IsWow64Process2");
  if (is_wow64_process2 == NULL)
    return FALSE;

  is_wow64_process2 (GetCurrentProcess (), &process_machine, &native_machine);

  return native_machine != IMAGE_FILE_MACHINE_AMD64;
#else
  return FALSE;
#endif
}

GUM_HOOK_TARGET static void
gum_test_seh_outer (void)
{
  g_string_append_c (gum_test_unwind_log, 'o');
  __try
  {
    gum_test_seh_inner ();
  }
  __except (EXCEPTION_EXECUTE_HANDLER)
  {
  }
  g_string_append_c (gum_test_unwind_log, 'O');
}

GUM_HOOK_TARGET static void
gum_test_seh_inner (void)
{
  g_string_append_c (gum_test_unwind_log, 'i');
  RaiseException (GUM_TEST_SEH_EXCEPTION_CODE, 0, 0, NULL);
}

#endif

#ifdef GUM_TEST_HAVE_FIBERS

TESTCASE (stackful_coroutine_does_not_reap_live_frames)
{
  const gsize stack_size = 64 * 1024;
  gpointer stack_a, stack_b;

  gum_test_unwind_log = fixture->result;

  interceptor_fixture_attach (fixture, 0, gum_test_fiber_a_work, '>', '<');
  interceptor_fixture_attach (fixture, 1, gum_test_fiber_b_work, '[', ']');

  stack_a = gum_test_alloc_fiber_stack (stack_size);
  stack_b = gum_test_alloc_fiber_stack (stack_size);

  gum_test_setup_fiber (&gum_test_uctx_a, stack_a, stack_size,
      gum_test_fiber_a_start, NULL);
  gum_test_setup_fiber (&gum_test_uctx_b, stack_b, stack_size,
      gum_test_fiber_b_start, &gum_test_uctx_main);

  g_assert_cmpint (swapcontext (&gum_test_uctx_main, &gum_test_uctx_a), ==, 0);
  g_assert_cmpstr (fixture->result->str, ==, ">A[Ba<b]");

  gum_test_free_fiber_stack (stack_a, stack_size);
  gum_test_free_fiber_stack (stack_b, stack_size);
}

TESTCASE (stackful_coroutine_same_function)
{
  const gsize stack_size = 64 * 1024;
  gpointer stack_a, stack_b;

  gum_test_unwind_log = fixture->result;

  interceptor_fixture_attach (fixture, 0, gum_test_fiber_shared_work, '>', '<');

  stack_a = gum_test_alloc_fiber_stack (stack_size);
  stack_b = gum_test_alloc_fiber_stack (stack_size);

  gum_test_setup_fiber (&gum_test_uctx_a, stack_a, stack_size,
      gum_test_fiber_a_shared_start, NULL);
  gum_test_setup_fiber (&gum_test_uctx_b, stack_b, stack_size,
      gum_test_fiber_b_shared_start, &gum_test_uctx_main);

  g_assert_cmpint (swapcontext (&gum_test_uctx_main, &gum_test_uctx_a), ==, 0);
  g_assert_cmpstr (fixture->result->str, ==, ">A>Ba<b<");

  gum_test_free_fiber_stack (stack_a, stack_size);
  gum_test_free_fiber_stack (stack_b, stack_size);
}

TESTCASE (stackful_coroutine_longjmp_reaps_on_fiber)
{
  const gsize stack_size = 64 * 1024;
  gpointer stack_a, stack_b;

  gum_test_unwind_log = fixture->result;

  interceptor_fixture_attach (fixture, 0, gum_test_fiber_a_work, '>', '<');
  interceptor_fixture_attach (fixture, 1, gum_test_fiber_b_with_longjmp,
      '[', ']');
  interceptor_fixture_attach (fixture, 2, gum_test_fiber_inner, '{', '}');

  stack_a = gum_test_alloc_fiber_stack (stack_size);
  stack_b = gum_test_alloc_fiber_stack (stack_size);

  gum_test_setup_fiber (&gum_test_uctx_a, stack_a, stack_size,
      gum_test_fiber_a_start, NULL);
  gum_test_setup_fiber (&gum_test_uctx_b, stack_b, stack_size,
      gum_test_fiber_b_longjmp_start, &gum_test_uctx_main);

  g_assert_cmpint (swapcontext (&gum_test_uctx_main, &gum_test_uctx_a), ==, 0);
  g_assert_cmpstr (fixture->result->str, ==, ">A[B{ia<b]");

  gum_test_free_fiber_stack (stack_a, stack_size);
  gum_test_free_fiber_stack (stack_b, stack_size);
}

TESTCASE (first_hook_on_thread_goes_easy_on_signal_stack)
{
  TestSignalStackUsage usage;

  gum_test_unwind_log = fixture->result;

  interceptor_fixture_attach (fixture, 0, gum_test_signal_work, '>', '<');

  g_thread_join (g_thread_new ("interceptor-test-signal-stack",
      gum_test_measure_signal_stack_usage, &usage));

  g_assert_cmpstr (fixture->result->str, ==, ">s<>s<");
  g_assert_cmpuint (usage.first_hook, <, usage.second_hook + PATH_MAX);
}

/*
 * Linux merges adjacent anonymous mappings with the same flags, so two
 * plainly mmap()ed stacks end up in one range and become indistinguishable.
 * Fence each one off the way a real fiber allocator would.
 */
static gpointer
gum_test_alloc_fiber_stack (gsize size)
{
  guint8 * base;
  gsize page_size;

  page_size = gum_query_page_size ();

  base = mmap (NULL, size + (2 * page_size), PROT_READ | PROT_WRITE,
      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  g_assert_true (base != MAP_FAILED);

  mprotect (base, page_size, PROT_NONE);
  mprotect (base + page_size + size, page_size, PROT_NONE);

  return base + page_size;
}

static void
gum_test_setup_fiber (ucontext_t * ctx,
                      gpointer stack,
                      gsize stack_size,
                      void (* func) (void),
                      ucontext_t * link)
{
  g_assert_cmpint (getcontext (ctx), ==, 0);
  ctx->uc_stack.ss_sp = stack;
  ctx->uc_stack.ss_size = stack_size;
  ctx->uc_link = link;
  makecontext (ctx, func, 0);
}

static void
gum_test_free_fiber_stack (gpointer stack,
                           gsize size)
{
  gsize page_size;

  gum_test_disarm_signal_stack_in (stack);

  page_size = gum_query_page_size ();

  munmap ((guint8 *) stack - page_size, size + (2 * page_size));
}

static void
gum_test_disarm_signal_stack_in (gpointer stack)
{
  stack_t ss;

  if (sigaltstack (NULL, &ss) != 0 || ss.ss_sp != stack)
    return;

  ss.ss_flags = SS_DISABLE;
  sigaltstack (&ss, NULL);
}

static void
gum_test_fiber_a_start (void)
{
  gum_test_fiber_a_work ();
  swapcontext (&gum_test_uctx_a, &gum_test_uctx_b);
}

static void
gum_test_fiber_b_start (void)
{
  gum_test_fiber_b_work ();
}

static void
gum_test_fiber_a_shared_start (void)
{
  gum_test_fiber_tag = 'A';
  gum_test_fiber_shared_work ();
  swapcontext (&gum_test_uctx_a, &gum_test_uctx_b);
}

static void
gum_test_fiber_b_shared_start (void)
{
  gum_test_fiber_tag = 'B';
  gum_test_fiber_shared_work ();
}

static void
gum_test_fiber_b_longjmp_start (void)
{
  gum_test_fiber_b_with_longjmp ();
}

GUM_HOOK_TARGET static void
gum_test_fiber_a_work (void)
{
  g_string_append_c (gum_test_unwind_log, 'A');
  swapcontext (&gum_test_uctx_a, &gum_test_uctx_b);
  g_string_append_c (gum_test_unwind_log, 'a');
}

GUM_HOOK_TARGET static void
gum_test_fiber_b_work (void)
{
  g_string_append_c (gum_test_unwind_log, 'B');
  swapcontext (&gum_test_uctx_b, &gum_test_uctx_a);
  g_string_append_c (gum_test_unwind_log, 'b');
}

GUM_HOOK_TARGET static void
gum_test_fiber_shared_work (void)
{
  gchar tag = gum_test_fiber_tag;

  g_string_append_c (gum_test_unwind_log, tag);
  if (tag == 'A')
    swapcontext (&gum_test_uctx_a, &gum_test_uctx_b);
  else
    swapcontext (&gum_test_uctx_b, &gum_test_uctx_a);
  g_string_append_c (gum_test_unwind_log, tag + ('a' - 'A'));
}

GUM_HOOK_TARGET static void
gum_test_fiber_b_with_longjmp (void)
{
  g_string_append_c (gum_test_unwind_log, 'B');
  if (setjmp (gum_test_fiber_jmp) == 0)
    gum_test_fiber_inner ();
  swapcontext (&gum_test_uctx_b, &gum_test_uctx_a);
  g_string_append_c (gum_test_unwind_log, 'b');
}

GUM_HOOK_TARGET static void
gum_test_fiber_inner (void)
{
  g_string_append_c (gum_test_unwind_log, 'i');
  longjmp (gum_test_fiber_jmp, 1);
}

static gpointer
gum_test_measure_signal_stack_usage (gpointer data)
{
  TestSignalStackUsage * usage = data;
  const gsize stack_size = 64 * 1024;
  stack_t signal_stack = { 0, };
  struct sigaction action = { 0, };
  struct sigaction old_action;

  signal_stack.ss_sp = gum_test_alloc_fiber_stack (stack_size);
  signal_stack.ss_size = stack_size;
  g_assert_cmpint (sigaltstack (&signal_stack, NULL), ==, 0);

  action.sa_handler = gum_test_on_signal;
  action.sa_flags = SA_ONSTACK;
  sigemptyset (&action.sa_mask);
  g_assert_cmpint (sigaction (SIGUSR1, &action, &old_action), ==, 0);

  usage->first_hook =
      gum_test_raise_and_measure (signal_stack.ss_sp, stack_size);
  usage->second_hook =
      gum_test_raise_and_measure (signal_stack.ss_sp, stack_size);

  sigaction (SIGUSR1, &old_action, NULL);
  gum_test_free_fiber_stack (signal_stack.ss_sp, stack_size);

  return NULL;
}

static gsize
gum_test_raise_and_measure (guint8 * stack,
                            gsize stack_size)
{
  const guint8 fill = 0xaa;
  gsize untouched;

  memset (stack, fill, stack_size);

  raise (SIGUSR1);

  for (untouched = 0; untouched != stack_size; untouched++)
  {
    if (stack[untouched] != fill)
      break;
  }

  return stack_size - untouched;
}

static void
gum_test_on_signal (int sig)
{
  gum_test_signal_work ();
}

GUM_HOOK_TARGET static void
gum_test_signal_work (void)
{
  g_string_append_c (gum_test_unwind_log, 's');
}

#endif

#ifdef G_OS_UNIX

TESTCASE (attach_to_pthread_key_create)
{
  int (* pthread_key_create_impl) (pthread_key_t * key,
      void (* destructor) (void *));
  pthread_key_t key;

  pthread_key_create_impl = GSIZE_TO_POINTER (
      gum_module_find_global_export_by_name ("pthread_key_create"));

  interceptor_fixture_attach (fixture, 0, pthread_key_create_impl, '>', '<');

  g_assert_cmpint (pthread_key_create_impl (&key, NULL), ==, 0);

  pthread_key_delete (key);
}

#endif

TESTCASE (attach_to_heap_api)
{
  gpointer malloc_impl, free_impl;
  volatile gpointer p;

  if (RUNNING_ON_VALGRIND)
  {
    g_print ("<skipping, not compatible with Valgrind> ");
    return;
  }

  malloc_impl = interceptor_fixture_get_libc_malloc ();
  free_impl = interceptor_fixture_get_libc_free ();

  gum_interceptor_ignore_current_thread (fixture->interceptor);
  interceptor_fixture_attach (fixture, 0, malloc_impl, '>', '<');
  interceptor_fixture_attach (fixture, 1, free_impl, 'a', 'b');
  gum_interceptor_unignore_current_thread (fixture->interceptor);
  p = malloc (1);
  free (p);
  g_assert_cmpstr (fixture->result->str, ==, "><ab");

  interceptor_fixture_detach (fixture, 0);
  interceptor_fixture_detach (fixture, 1);

  g_assert_cmpstr (fixture->result->str, ==, "><ab");
}

TESTCASE (attach_to_own_api)
{
  TestCallbackListener * listener;

  listener = test_callback_listener_new ();
  listener->on_enter = (TestCallbackListenerFunc) target_function;
  listener->on_leave = (TestCallbackListenerFunc) target_function;
  listener->user_data = fixture->result;

  gum_interceptor_attach (fixture->interceptor, target_function,
      GUM_INVOCATION_LISTENER (listener), NULL);
  target_function (fixture->result);
  gum_interceptor_detach (fixture->interceptor,
      GUM_INVOCATION_LISTENER (listener));

  g_assert_cmpstr (fixture->result->str, ==, "|||");

  g_object_unref (listener);
}

#ifdef HAVE_WINDOWS

TESTCASE (attach_detach_torture)
{
  GThread * th;
  volatile guint n_passes = 100;

  th = g_thread_new ("interceptor-test-torture",
      hit_target_function_repeatedly, (gpointer) &n_passes);

  g_thread_yield ();

  do
  {
    TestCallbackListener * listener;

    interceptor_fixture_attach (fixture, 0, target_function, 'a', 'b');

    listener = test_callback_listener_new ();

    gum_interceptor_attach (fixture->interceptor, target_function,
        GUM_INVOCATION_LISTENER (listener), NULL);
    gum_interceptor_detach (fixture->interceptor,
        GUM_INVOCATION_LISTENER (listener));
    interceptor_fixture_detach (fixture, 0);

    g_object_unref (listener);
  }
  while (--n_passes != 0);

  g_thread_join (th);
}

#endif

void
test_interceptor_obtain_is_safe_during_teardown (void)
{
  GThread * threads[GUM_TEST_OBTAIN_THREAD_COUNT];
  guint i;

  for (i = 0; i != G_N_ELEMENTS (threads); i++)
  {
    threads[i] = g_thread_new ("interceptor-test-obtainer",
        obtain_and_release_repeatedly, NULL);
  }

  for (i = 0; i != G_N_ELEMENTS (threads); i++)
    g_thread_join (threads[i]);
}

static gpointer
obtain_and_release_repeatedly (gpointer data)
{
  guint i;

  for (i = 0; i != GUM_TEST_OBTAIN_ROUNDS; i++)
  {
    GumInterceptor * interceptor;

    interceptor = gum_interceptor_obtain ();
    gum_interceptor_ignore_current_thread (interceptor);
    gum_interceptor_unignore_current_thread (interceptor);
    g_object_unref (interceptor);
  }

  return NULL;
}

TESTCASE (thread_id)
{
  GumThreadId first_thread_id, second_thread_id;

  interceptor_fixture_attach (fixture, 0, target_function, 'a', 'b');

  target_function (fixture->result);
  first_thread_id = fixture->listener_context[0]->last_thread_id;

  g_thread_join (g_thread_new ("interceptor-test-thread-id",
      (GThreadFunc) target_function, fixture->result));
  second_thread_id = fixture->listener_context[0]->last_thread_id;

  g_assert_cmpuint (second_thread_id, !=, first_thread_id);
}

#if defined (HAVE_FRIDA_GLIB) && \
    !(defined (HAVE_ANDROID) && defined (HAVE_ARM64)) && \
    !defined (HAVE_ASAN)

TESTCASE (intercepted_free_in_thread_exit)
{
  interceptor_fixture_attach (fixture, 0, interceptor_fixture_get_libc_free (),
      'a', 'b');
  g_thread_join (g_thread_new ("interceptor-test-thread-exit",
      target_nop_function_a, NULL));
}

#endif

TESTCASE (function_arguments)
{
  interceptor_fixture_attach (fixture, 0, target_nop_function_a, 'a', 'b');
  target_nop_function_a (GSIZE_TO_POINTER (0x12349876));
  g_assert_cmphex (fixture->listener_context[0]->last_seen_argument,
      ==, 0x12349876);
}

TESTCASE (function_return_value)
{
  gpointer return_value;

  interceptor_fixture_attach (fixture, 0, target_nop_function_a, 'a', 'b');
  return_value = target_nop_function_a (NULL);
  g_assert_cmphex (
      GPOINTER_TO_SIZE (fixture->listener_context[0]->last_return_value),
      ==, GPOINTER_TO_SIZE (return_value));
}

TESTCASE (function_cpu_context_on_enter)
{
#if defined (HAVE_I386) || defined (HAVE_ARM) || defined (HAVE_ARM64)
  ClobberTestFunc * cursor;

  for (cursor = clobber_test_functions; *cursor != NULL; cursor++)
  {
    ClobberTestFunc target_func = *cursor;
    GumCpuContext input, output;

    interceptor_fixture_attach (fixture, 0, target_func, 'a', 'b');

    fill_cpu_context_with_magic_values (&input);
    invoke_clobber_test_function_with_cpu_context (target_func,
        &input, &output);
    g_assert_cmpstr (fixture->result->str, ==, "ab");
    assert_cpu_contexts_are_equal (&input,
        &fixture->listener_context[0]->last_on_enter_cpu_context);

    g_string_truncate (fixture->result, 0);
    interceptor_fixture_detach (fixture, 0);
  }
#else
  g_print ("<skipping, missing code for current architecture> ");
#endif
}

TESTCASE (function_cpu_context_xmm_on_enter)
{
#if defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 8
  GumCpuContext * cpu_context;

  interceptor_fixture_attach (fixture, 0, gum_test_xmm_clobber, 'a', 'b');

  g_assert_cmpfloat (gum_test_xmm_clobber (4.5), ==, 9.0);
  g_assert_cmpstr (fixture->result->str, ==, "ab");

  cpu_context = &fixture->listener_context[0]->last_on_enter_cpu_context;
  g_assert_cmpfloat (cpu_context->xmm[0].d[0], ==, 4.5);

  interceptor_fixture_detach (fixture, 0);
#else
  g_print ("<skipping, not applicable to current architecture> ");
#endif
}

TESTCASE (ignore_current_thread)
{
  interceptor_fixture_attach (fixture, 0, target_function, '>', '<');

  target_function (fixture->result);
  g_assert_cmpstr (fixture->result->str, ==, ">|<");

  gum_interceptor_ignore_current_thread (fixture->interceptor);
  g_string_truncate (fixture->result, 0);

  target_function (fixture->result);
  g_assert_cmpstr (fixture->result->str, ==, "|");

  gum_interceptor_unignore_current_thread (fixture->interceptor);
  g_string_truncate (fixture->result, 0);

  target_function (fixture->result);
  g_assert_cmpstr (fixture->result->str, ==, ">|<");
}

TESTCASE (ignore_current_thread_nested)
{
  interceptor_fixture_attach (fixture, 0, target_function, '>', '<');

  gum_interceptor_ignore_current_thread (fixture->interceptor);
  gum_interceptor_ignore_current_thread (fixture->interceptor);
  gum_interceptor_unignore_current_thread (fixture->interceptor);
  target_function (fixture->result);
  g_assert_cmpstr (fixture->result->str, ==, "|");
  gum_interceptor_unignore_current_thread (fixture->interceptor);
}

TESTCASE (ignore_other_threads)
{
  interceptor_fixture_attach (fixture, 0, target_function, '>', '<');

  gum_interceptor_ignore_other_threads (fixture->interceptor);

  target_function (fixture->result);
  g_assert_cmpstr (fixture->result->str, ==, ">|<");

  g_thread_join (g_thread_new ("interceptor-test-ignore-others-a",
      (GThreadFunc) target_function, fixture->result));
  g_assert_cmpstr (fixture->result->str, ==, ">|<|");

  gum_interceptor_unignore_other_threads (fixture->interceptor);

  g_thread_join (g_thread_new ("interceptor-test-ignore-others-b",
      (GThreadFunc) target_function, fixture->result));
  g_assert_cmpstr (fixture->result->str, ==, ">|<|>|<");
}

TESTCASE (detach)
{
  interceptor_fixture_attach (fixture, 0, target_function, 'a', 'b');
  interceptor_fixture_attach (fixture, 1, target_function, 'c', 'd');

  target_function (fixture->result);
  g_assert_cmpstr (fixture->result->str, ==, "ac|bd");

  interceptor_fixture_detach (fixture, 0);
  g_string_truncate (fixture->result, 0);

  target_function (fixture->result);
  g_assert_cmpstr (fixture->result->str, ==, "c|d");
}

TESTCASE (attach_after_detach_in_same_transaction)
{
  guint8 * code;
  guint8 original[16];

  code = gum_strip_code_pointer (GUM_FUNCPTR_TO_POINTER (target_function));
  memcpy (original, code, sizeof (original));

  interceptor_fixture_attach (fixture, 0, target_function, 'a', 'b');
  target_function (fixture->result);
  g_assert_cmpstr (fixture->result->str, ==, "a|b");

  gum_interceptor_begin_transaction (fixture->interceptor);
  interceptor_fixture_detach (fixture, 0);
  interceptor_fixture_attach (fixture, 1, target_function, 'c', 'd');
  gum_interceptor_end_transaction (fixture->interceptor);

  g_string_truncate (fixture->result, 0);
  target_function (fixture->result);
  g_assert_cmpstr (fixture->result->str, ==, "c|d");

  interceptor_fixture_detach (fixture, 1);
  g_assert_cmpmem (original, sizeof (original), code, sizeof (original));
}

TESTCASE (attach_takes_effect_while_other_thread_is_in_transaction)
{
  TestTransactionHolder holder;
  GThread * thread;

  thread = start_transaction_holder (&holder, fixture, FALSE);

  interceptor_fixture_attach (fixture, 0, target_function, 'a', 'b');
  target_function (fixture->result);
  g_assert_cmpstr (fixture->result->str, ==, "a|b");

  stop_transaction_holder (&holder, thread);

  interceptor_fixture_detach (fixture, 0);
}

TESTCASE (pending_changes_take_effect_when_other_thread_commits)
{
  TestTransactionHolder holder;
  GThread * thread;

  thread = start_transaction_holder (&holder, fixture, TRUE);

  target_function (fixture->result);
  g_assert_cmpstr (fixture->result->str, ==, "|");

  gum_interceptor_begin_transaction (fixture->interceptor);
  gum_interceptor_end_transaction (fixture->interceptor);

  g_string_truncate (fixture->result, 0);
  target_function (fixture->result);
  g_assert_cmpstr (fixture->result->str, ==, "c|d");

  stop_transaction_holder (&holder, thread);

  interceptor_fixture_detach (fixture, 1);
}

static GThread *
start_transaction_holder (TestTransactionHolder * holder,
                          TestInterceptorFixture * fixture,
                          gboolean attach)
{
  GThread * thread;

  holder->fixture = fixture;
  holder->attach = attach;
  g_mutex_init (&holder->mutex);
  g_cond_init (&holder->cond);
  holder->inside = FALSE;
  holder->released = FALSE;

  thread = g_thread_new ("interceptor-test-transaction-holder",
      hold_transaction, holder);

  g_mutex_lock (&holder->mutex);
  while (!holder->inside)
    g_cond_wait (&holder->cond, &holder->mutex);
  g_mutex_unlock (&holder->mutex);

  return thread;
}

static void
stop_transaction_holder (TestTransactionHolder * holder,
                         GThread * thread)
{
  g_mutex_lock (&holder->mutex);
  holder->released = TRUE;
  g_cond_signal (&holder->cond);
  g_mutex_unlock (&holder->mutex);

  g_thread_join (thread);

  g_cond_clear (&holder->cond);
  g_mutex_clear (&holder->mutex);
}

static gpointer
hold_transaction (gpointer data)
{
  TestTransactionHolder * holder = data;
  GumInterceptor * interceptor = holder->fixture->interceptor;

  gum_interceptor_begin_transaction (interceptor);

  if (holder->attach)
    interceptor_fixture_attach (holder->fixture, 1, target_function, 'c', 'd');

  g_mutex_lock (&holder->mutex);
  holder->inside = TRUE;
  g_cond_signal (&holder->cond);
  while (!holder->released)
    g_cond_wait (&holder->cond, &holder->mutex);
  g_mutex_unlock (&holder->mutex);

  gum_interceptor_end_transaction (interceptor);

  return NULL;
}

TESTCASE (listener_ref_count)
{
  interceptor_fixture_attach (fixture, 0, target_function, 'a', 'b');
  g_assert_cmpuint (
      G_OBJECT (fixture->listener_context[0]->listener)->ref_count, ==, 1);
}

TESTCASE (function_data)
{
  TestFunctionDataListener * fd_listener;
  GumInvocationListener * listener;
  gpointer a_data = "a", b_data = "b";
  GumAttachOptions a_options = { 0, }, b_options = { 0, };

  fd_listener =
      g_object_new (TEST_TYPE_FUNCTION_DATA_LISTENER, NULL);
  listener = GUM_INVOCATION_LISTENER (fd_listener);
  a_options.listener_function_data = a_data;
  b_options.listener_function_data = b_data;
  g_assert_cmpint (gum_interceptor_attach (fixture->interceptor,
      target_nop_function_a, listener, &a_options),
      ==, GUM_ATTACH_OK);
  g_assert_cmpint (gum_interceptor_attach (fixture->interceptor,
      target_nop_function_b, listener, &b_options),
      ==, GUM_ATTACH_OK);

  g_assert_cmpuint (fd_listener->on_enter_call_count, ==, 0);
  g_assert_cmpuint (fd_listener->on_leave_call_count, ==, 0);
  g_assert_cmpuint (fd_listener->init_thread_state_count, ==, 0);

  target_nop_function_a ("badger");
  g_assert_cmpuint (fd_listener->on_enter_call_count, ==, 1);
  g_assert_cmpuint (fd_listener->on_leave_call_count, ==, 1);
  g_assert_cmpuint (fd_listener->init_thread_state_count, ==, 1);
  g_assert_true (fd_listener->last_on_enter_data.function_data == a_data);
  g_assert_true (fd_listener->last_on_leave_data.function_data == a_data);
  g_assert_cmpstr (fd_listener->last_on_enter_data.thread_data.name, ==, "a1");
  g_assert_cmpstr (fd_listener->last_on_leave_data.thread_data.name, ==, "a1");
  g_assert_cmpstr (fd_listener->last_on_enter_data.invocation_data.arg,
      ==, "badger");
  g_assert_cmpstr (fd_listener->last_on_leave_data.invocation_data.arg,
      ==, "badger");

  target_nop_function_a ("snake");
  g_assert_cmpuint (fd_listener->on_enter_call_count, ==, 2);
  g_assert_cmpuint (fd_listener->on_leave_call_count, ==, 2);
  g_assert_cmpuint (fd_listener->init_thread_state_count, ==, 1);
  g_assert_true (fd_listener->last_on_enter_data.function_data == a_data);
  g_assert_true (fd_listener->last_on_leave_data.function_data == a_data);
  g_assert_cmpstr (fd_listener->last_on_enter_data.thread_data.name, ==, "a1");
  g_assert_cmpstr (fd_listener->last_on_leave_data.thread_data.name, ==, "a1");
  g_assert_cmpstr (fd_listener->last_on_enter_data.invocation_data.arg,
      ==, "snake");
  g_assert_cmpstr (fd_listener->last_on_leave_data.invocation_data.arg,
      ==, "snake");

  test_function_data_listener_reset (fd_listener);

  target_nop_function_b ("mushroom");
  g_assert_cmpuint (fd_listener->on_enter_call_count, ==, 1);
  g_assert_cmpuint (fd_listener->on_leave_call_count, ==, 1);
  g_assert_cmpuint (fd_listener->init_thread_state_count, ==, 0);
  g_assert_true (fd_listener->last_on_enter_data.function_data == b_data);
  g_assert_true (fd_listener->last_on_leave_data.function_data == b_data);
  g_assert_cmpstr (fd_listener->last_on_enter_data.thread_data.name, ==, "a1");
  g_assert_cmpstr (fd_listener->last_on_leave_data.thread_data.name, ==, "a1");
  g_assert_cmpstr (fd_listener->last_on_enter_data.invocation_data.arg,
      ==, "mushroom");
  g_assert_cmpstr (fd_listener->last_on_leave_data.invocation_data.arg,
      ==, "mushroom");

  test_function_data_listener_reset (fd_listener);

  g_thread_join (g_thread_new ("interceptor-test-function-data",
      target_nop_function_a, "bdgr"));
  g_assert_cmpuint (fd_listener->on_enter_call_count, ==, 1);
  g_assert_cmpuint (fd_listener->on_leave_call_count, ==, 1);
  g_assert_cmpuint (fd_listener->init_thread_state_count, ==, 1);
  g_assert_true (fd_listener->last_on_enter_data.function_data == a_data);
  g_assert_true (fd_listener->last_on_leave_data.function_data == a_data);
  g_assert_cmpstr (fd_listener->last_on_enter_data.thread_data.name, ==, "a2");
  g_assert_cmpstr (fd_listener->last_on_leave_data.thread_data.name, ==, "a2");
  g_assert_cmpstr (fd_listener->last_on_enter_data.invocation_data.arg,
      ==, "bdgr");
  g_assert_cmpstr (fd_listener->last_on_leave_data.invocation_data.arg,
      ==, "bdgr");

  gum_interceptor_detach (fixture->interceptor, listener);
  g_object_unref (fd_listener);
}

#if defined (HAVE_I386) || defined (HAVE_ARM64)

typedef struct _TestRedirectContext TestRedirectContext;

struct _TestRedirectContext
{
  guint num_calls;
  guint capacity;
  gboolean should_decline;
};

static GumRedirectWriteResult test_interceptor_write_redirect (
    const GumRedirectWriteDetails * details, gpointer user_data);

TESTCASE (custom_redirect)
{
  TestRedirectContext rc = { 0, };
  GumAttachOptions options = { 0, };

  options.instrumentation.write_redirect = test_interceptor_write_redirect;
  options.instrumentation.write_redirect_data = &rc;

  g_assert_cmpint (interceptor_fixture_try_attach_with_options (fixture, 0,
      target_function, '>', '<', &options), ==, GUM_ATTACH_OK);
  g_assert_cmpuint (rc.num_calls, ==, 1);
  g_assert_cmpuint (rc.capacity, >, 0);

  target_function (fixture->result);
  g_assert_cmpstr (fixture->result->str, ==, ">|<");

  interceptor_fixture_detach (fixture, 0);

  g_string_truncate (fixture->result, 0);
  target_function (fixture->result);
  g_assert_cmpstr (fixture->result->str, ==, "|");
}

#ifdef HAVE_I386

TESTCASE (attach_to_block_ending_in_jmp_to_next_instruction)
{
  const guint8 jmp_to_next[] = { 0xeb, 0x00 }; /* jmp +0 */
  gsize page_size;
  guint8 * code;
  GumX86Writer cw;
  gint (* target) (void);

  page_size = gum_query_page_size ();
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  gum_x86_writer_init (&cw, code);
  gum_x86_writer_put_nop (&cw);
  gum_x86_writer_put_nop (&cw);
  gum_x86_writer_put_bytes (&cw, jmp_to_next, sizeof (jmp_to_next));
  gum_x86_writer_put_mov_reg_u32 (&cw, GUM_X86_EAX, 1337);
  gum_x86_writer_put_ret (&cw);
  gum_x86_writer_clear (&cw);
  gum_mprotect (code, page_size, GUM_PAGE_RX);
  target = (gint (*) (void)) code;

  interceptor_fixture_attach (fixture, 0, target, '>', '<');

  g_assert_cmpint (target (), ==, 1337);
  g_assert_cmpstr (fixture->result->str, ==, "><");

  interceptor_fixture_detach (fixture, 0);

  gum_memory_free (code, page_size);
}

TESTCASE (attach_to_block_with_jmp_to_next_at_redirect_boundary)
{
  const guint8 jmp_to_next[] = { 0xeb, 0x00 }; /* jmp +0 */
  gsize page_size;
  guint8 * code;
  GumX86Writer cw;
  gint (* target) (void);

  page_size = gum_query_page_size ();
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  gum_x86_writer_init (&cw, code);
  gum_x86_writer_put_nop (&cw);
  gum_x86_writer_put_nop (&cw);
  gum_x86_writer_put_nop (&cw);
  gum_x86_writer_put_bytes (&cw, jmp_to_next, sizeof (jmp_to_next));
  gum_x86_writer_put_mov_reg_u32 (&cw, GUM_X86_EAX, 1337);
  gum_x86_writer_put_ret (&cw);
  gum_x86_writer_clear (&cw);
  gum_mprotect (code, page_size, GUM_PAGE_RX);
  target = (gint (*) (void)) code;

  interceptor_fixture_attach (fixture, 0, target, '>', '<');

  g_assert_cmpint (target (), ==, 1337);
  g_assert_cmpstr (fixture->result->str, ==, "><");

  interceptor_fixture_detach (fixture, 0);

  gum_memory_free (code, page_size);
}

TESTCASE (attach_to_block_beginning_with_loop_taken)
{
  check_attach_to_block_beginning_with_loop (fixture, 2, 222);
}

TESTCASE (attach_to_block_beginning_with_loop_fall_through)
{
  check_attach_to_block_beginning_with_loop (fixture, 1, 107);
}

static void
check_attach_to_block_beginning_with_loop (TestInterceptorFixture * fixture,
                                           guint32 xcx,
                                           gint expected_result)
{
  const guint8 loop_short[] = { 0xe2, 0x06 }; /* loop +6 */
  gsize page_size;
  guint8 * page;
  GumX86Writer cw;
  gint (* target) (void);
  gint (* invoke) (void);

  page_size = gum_query_page_size ();
  page = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  gum_x86_writer_init (&cw, page);
  gum_x86_writer_put_bytes (&cw, loop_short, sizeof (loop_short));
  gum_x86_writer_put_mov_reg_u32 (&cw, GUM_X86_EAX, 107);
  gum_x86_writer_put_ret (&cw);
  gum_x86_writer_put_mov_reg_u32 (&cw, GUM_X86_EAX, 222);
  gum_x86_writer_put_ret (&cw);
  gum_x86_writer_reset (&cw, page + 0x100);
  gum_x86_writer_put_mov_reg_u32 (&cw, GUM_X86_ECX, xcx);
  gum_x86_writer_put_mov_reg_address (&cw, GUM_X86_XAX, GUM_ADDRESS (page));
  gum_x86_writer_put_jmp_reg (&cw, GUM_X86_XAX);
  gum_x86_writer_clear (&cw);
  gum_mprotect (page, page_size, GUM_PAGE_RX);
  target = (gint (*) (void)) page;
  invoke = GUM_POINTER_TO_FUNCPTR (gint (*) (void), page + 0x100);

  interceptor_fixture_attach (fixture, 0, target, '>', '<');

  g_assert_cmpint (invoke (), ==, expected_result);
  g_assert_cmpstr (fixture->result->str, ==, "><");

  interceptor_fixture_detach (fixture, 0);

  gum_memory_free (page, page_size);
}

TESTCASE (ibt_landing_pad_survives_attach)
{
  const guint8 endbr[] =
      { 0xf3, 0x0f, 0x1e, (GLIB_SIZEOF_VOID_P == 8) ? 0xfa : 0xfb };
  gsize page_size;
  guint8 * code;
  GumX86Writer cw;
  gint (* target) (void);

  page_size = gum_query_page_size ();
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  gum_x86_writer_init (&cw, code);
  gum_x86_writer_put_bytes (&cw, endbr, sizeof (endbr));
  gum_x86_writer_put_mov_reg_u32 (&cw, GUM_X86_EAX, 1337);
  gum_x86_writer_put_ret (&cw);
  gum_x86_writer_clear (&cw);
  gum_mprotect (code, page_size, GUM_PAGE_RX);
  target = (gint (*) (void)) code;

  interceptor_fixture_attach (fixture, 0, target, '>', '<');

  g_assert_cmpint (target (), ==, 1337);
  g_assert_cmpstr (fixture->result->str, ==, "><");
  g_assert_cmpint (memcmp (code, endbr, sizeof (endbr)), ==, 0);

  interceptor_fixture_detach (fixture, 0);

  gum_memory_free (code, page_size);
}

#endif

#if defined (HAVE_LINUX) && defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 8

TESTCASE (attach_to_syscall_patched_by_gvisor)
{
  check_attach_to_syscall_patched_by_gvisor (fixture, NULL, 0);
}

TESTCASE (attach_to_syscall_patched_by_gvisor_past_ibt_landing_pad)
{
  const guint8 endbr64[] = { 0xf3, 0x0f, 0x1e, 0xfa };

  check_attach_to_syscall_patched_by_gvisor (fixture, endbr64,
      sizeof (endbr64));
}

static void
check_attach_to_syscall_patched_by_gvisor (TestInterceptorFixture * fixture,
                                           const guint8 * landing_pad,
                                           gsize landing_pad_size)
{
  const guint8 jmp_through_absolute_slot[] = { 0xff, 0x24, 0x25 };
  GumAddressSpec below_2gb;
  gsize page_size;
  guint8 * page;
  gpointer * trap;
  guint8 original_trap[32];
  GumX86Writer cw;
  GumAddress return_address;
  gint (* target) (void);

  below_2gb.near_address = GSIZE_TO_POINTER (0x40000000);
  below_2gb.max_distance = 0x30000000;
  page_size = gum_query_page_size ();
  page = gum_memory_allocate_near (&below_2gb, page_size, page_size,
      GUM_PAGE_RW);
  g_assert_nonnull (page);
  trap = (gpointer *) (page + 0x100);

  gum_x86_writer_init (&cw, page);
  if (landing_pad != NULL)
    gum_x86_writer_put_bytes (&cw, landing_pad, landing_pad_size);
  gum_x86_writer_put_bytes (&cw, jmp_through_absolute_slot,
      sizeof (jmp_through_absolute_slot));
  gum_x86_writer_put_bytes (&cw, (guint8 *) &trap, sizeof (gint32));
  return_address = cw.pc;
  gum_x86_writer_put_ret (&cw);

  *trap = trap + 1;
  gum_x86_writer_reset (&cw, trap + 1);
  gum_x86_writer_put_mov_reg_u32 (&cw, GUM_X86_EAX, 1337);
  gum_x86_writer_put_jmp_address (&cw, return_address);
  gum_x86_writer_clear (&cw);

  memcpy (original_trap, trap, sizeof (original_trap));
  gum_mprotect (page, page_size, GUM_PAGE_RX);
  target = (gint (*) (void)) page;

  interceptor_fixture_attach (fixture, 0, target, '>', '<');

  g_assert_cmpint (target (), ==, 1337);
  g_assert_cmpstr (fixture->result->str, ==, "><");
  g_assert_cmpint (memcmp (trap, original_trap, sizeof (original_trap)), ==, 0);

  interceptor_fixture_detach (fixture, 0);

  gum_memory_free (page, page_size);
}

#endif

#ifdef HAVE_ARM64

TESTCASE (attach_to_busy_ip_registers)
{
  gsize page_size;
  guint8 * code;
  GumArm64Writer cw;
  gint (* target) (gint arg);

  page_size = gum_query_page_size ();
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  gum_arm64_writer_init (&cw, code);
  gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X16, ARM64_REG_X0, 1);
  gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X17, ARM64_REG_X16, 2);
  gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X0, ARM64_REG_X17, 3);
  gum_arm64_writer_put_nop (&cw);
  gum_arm64_writer_put_ret (&cw);
  gum_arm64_writer_clear (&cw);
  gum_mprotect (code, page_size, GUM_PAGE_RX);
  target = (gint (*) (gint)) gum_sign_code_pointer (code);

  g_assert_cmpint (target (1), ==, 7);

  interceptor_fixture_attach (fixture, 0, target, '>', '<');

  g_assert_cmpint (target (1), ==, 7);
  g_assert_cmpstr (fixture->result->str, ==, "><");

  interceptor_fixture_detach (fixture, 0);

  gum_memory_free (code, page_size);
}

TESTCASE (attach_with_exits_needing_different_regs)
{
  gsize page_size;
  guint8 * code;
  GumArm64Writer cw;
  const gchar * is_null = "is_null";
  gsize (* target) (gsize base, const gsize * values, gsize fallback);
  const gsize present[] = { 0, 0, 5 };
  const gsize absent[] = { 0, 0, 0 };

  page_size = gum_query_page_size ();
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  gum_arm64_writer_init (&cw, code);
  gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_X17, ARM64_REG_X1);
  gum_arm64_writer_put_ldr_reg_reg_offset_mode (&cw, ARM64_REG_X16,
      ARM64_REG_X17, 16, GUM_INDEX_PRE_ADJUST);
  gum_arm64_writer_put_cbz_reg_label (&cw, ARM64_REG_X16, is_null);
  gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X16, ARM64_REG_X16, 1);
  gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_X17, ARM64_REG_X16);
  gum_arm64_writer_put_add_reg_reg_reg (&cw, ARM64_REG_X0, ARM64_REG_X0,
      ARM64_REG_X17);
  gum_arm64_writer_put_ret (&cw);
  gum_arm64_writer_put_label (&cw, is_null);
  gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_X8, ARM64_REG_X2);
  gum_arm64_writer_put_add_reg_reg_reg (&cw, ARM64_REG_X0, ARM64_REG_X0,
      ARM64_REG_X8);
  gum_arm64_writer_put_ret (&cw);
  gum_arm64_writer_clear (&cw);
  gum_mprotect (code, page_size, GUM_PAGE_RX);
  target = (gsize (*) (gsize, const gsize *, gsize))
      gum_sign_code_pointer (code);

  interceptor_fixture_attach (fixture, 0, target, '>', '<');

  g_assert_cmpuint (target (100, present, 7), ==, 106);
  g_assert_cmpuint (target (100, absent, 7), ==, 107);
  g_assert_cmpstr (fixture->result->str, ==, "><><");

  interceptor_fixture_detach (fixture, 0);

  gum_memory_free (code, page_size);
}

TESTCASE (attach_with_ip_registers_live_across_resume)
{
  gsize page_size;
  guint8 * code;
  GumArm64Writer cw;
  gsize (* target) (gpointer * slot);
  gpointer slot;

  page_size = gum_query_page_size ();
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  gum_arm64_writer_init (&cw, code);
  gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_X17, ARM64_REG_X0);
  gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X16, ARM64_REG_X17,
      0);
  gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X17, ARM64_REG_X17, 8);
  gum_arm64_writer_put_nop (&cw);
  gum_arm64_writer_put_br_reg_no_auth (&cw, ARM64_REG_X16);
  gum_arm64_writer_clear (&cw);
  gum_mprotect (code, page_size, GUM_PAGE_RX);
  target = (gsize (*) (gpointer *)) gum_sign_code_pointer (code);
  slot = gum_strip_code_pointer (GUM_FUNCPTR_TO_POINTER (gum_return_1337));

  interceptor_fixture_attach (fixture, 0, target, '>', '<');

  g_assert_cmpuint (target (&slot), ==, 1337);
  g_assert_cmpstr (fixture->result->str, ==, "><");

  interceptor_fixture_detach (fixture, 0);

  gum_memory_free (code, page_size);
}

static gsize
gum_return_1337 (void)
{
  return 1337;
}

#endif

TESTCASE (custom_redirect_honors_space_hint)
{
  TestRedirectContext rc = { 0, };
  GumAttachOptions options = { 0, };

  options.instrumentation.write_redirect = test_interceptor_write_redirect;
  options.instrumentation.write_redirect_data = &rc;
  options.instrumentation.redirect_space_hint = 64;

  g_assert_cmpint (interceptor_fixture_try_attach_with_options (fixture, 0,
      target_function, '>', '<', &options), ==, GUM_ATTACH_OK);
  g_assert_cmpuint (rc.capacity, >, 0);
  g_assert_cmpuint (rc.capacity, <=, 64);

  target_function (fixture->result);
  g_assert_cmpstr (fixture->result->str, ==, ">|<");
}

TESTCASE (custom_redirect_can_be_declined)
{
  TestRedirectContext rc = { 0, };
  GumAttachOptions options = { 0, };

  rc.should_decline = TRUE;
  options.instrumentation.write_redirect = test_interceptor_write_redirect;
  options.instrumentation.write_redirect_data = &rc;

  g_assert_cmpint (interceptor_fixture_try_attach_with_options (fixture, 0,
      target_function, '>', '<', &options), ==, GUM_ATTACH_WRONG_SIGNATURE);
  g_assert_cmpuint (rc.num_calls, ==, 1);

  target_function (fixture->result);
  g_assert_cmpstr (fixture->result->str, ==, "|");
}

TESTCASE (custom_redirect_default_is_inherited)
{
  TestRedirectContext rc = { 0, };
  GumInterceptorOptions defaults = { 0, };
  GumInterceptorOptions cleared = { 0, };

  defaults.write_redirect = test_interceptor_write_redirect;
  defaults.write_redirect_data = &rc;
  gum_interceptor_set_default_options (fixture->interceptor, &defaults);

  interceptor_fixture_attach (fixture, 0, target_function, '>', '<');
  g_assert_cmpuint (rc.num_calls, ==, 1);

  target_function (fixture->result);
  g_assert_cmpstr (fixture->result->str, ==, ">|<");

  gum_interceptor_set_default_options (fixture->interceptor, &cleared);
}

static GumRedirectWriteResult
test_interceptor_write_redirect (const GumRedirectWriteDetails * details,
                                 gpointer user_data)
{
  TestRedirectContext * rc = user_data;

  rc->num_calls++;
  rc->capacity = details->capacity;

  if (rc->should_decline)
    return GUM_REDIRECT_DECLINED;

# if defined (HAVE_I386)
  gum_x86_writer_put_jmp_address (details->writer,
      GUM_ADDRESS (details->target));
# else
  gum_arm64_writer_put_ldr_reg_address (details->writer,
      (arm64_reg) details->scratch_register, GUM_ADDRESS (details->target));
  gum_arm64_writer_put_br_reg (details->writer,
      (arm64_reg) details->scratch_register);
# endif

  return GUM_REDIRECT_WRITTEN;
}

#endif

TESTCASE (attach_fails_when_code_allocation_is_denied)
{
  GumMemoryHooks hooks = { NULL, };

  if (!gum_query_is_rwx_supported ())
  {
    g_print ("<skipping, not supported on this system> ");
    return;
  }

  g_object_unref (fixture->interceptor);
  fixture->interceptor = g_object_new (GUM_TYPE_INTERCEPTOR, NULL);

  hooks.allocate = gum_deny_code_allocation;
  gum_memory_set_hooks (&hooks);

  g_assert_cmpint (interceptor_fixture_try_attach (fixture, 0, target_function,
      '>', '<'), ==, GUM_ATTACH_POLICY_VIOLATION);

  gum_memory_set_hooks (NULL);

  target_function (fixture->result);
  g_assert_cmpstr (fixture->result->str, ==, "|");
}

static gpointer
gum_deny_code_allocation (const GumAddressSpec * spec,
                          gsize size,
                          gsize alignment,
                          GumPageProtection prot,
                          gpointer user_data)
{
  return NULL;
}

#ifdef HAVE_ARM

TESTCASE (attach_honors_redirect_space_hint)
{
  gsize page_size;
  guint8 * code;
  GumArmWriter cw;
  gint (* neighbour) (gint arg);
  GumAttachOptions options = { 0, };

  page_size = gum_query_page_size ();
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  gum_arm_writer_init (&cw, code);
  gum_arm_writer_put_bl_imm (&cw, GUM_ADDRESS (code + 4));
  gum_arm_writer_put_add_reg_reg_imm (&cw, ARM_REG_R0, ARM_REG_R0, 1);
  gum_arm_writer_put_ret (&cw);
  gum_arm_writer_clear (&cw);
  gum_mprotect (code, page_size, GUM_PAGE_RX);
  neighbour = (gint (*) (gint)) (code + 4);

  options.instrumentation.redirect_space_hint = 4;
  g_assert_cmpint (interceptor_fixture_try_attach_with_options (fixture, 0,
      code, '>', '<', &options), ==, GUM_ATTACH_OK);

  g_assert_cmpint (neighbour (41), ==, 42);

  interceptor_fixture_detach (fixture, 0);

  gum_memory_free (code, page_size);
}

TESTCASE (attach_fails_when_redirect_space_hint_is_too_small)
{
  gsize page_size;
  guint8 * code;
  GumArmWriter cw;
  GumAttachOptions options = { 0, };

  page_size = gum_query_page_size ();
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RW);
  gum_arm_writer_init (&cw, code);
  gum_arm_writer_put_add_reg_reg_imm (&cw, ARM_REG_R0, ARM_REG_R0, 1);
  gum_arm_writer_put_ret (&cw);
  gum_arm_writer_clear (&cw);
  gum_mprotect (code, page_size, GUM_PAGE_RX);

  options.instrumentation.redirect_space_hint = 2;
  g_assert_cmpint (interceptor_fixture_try_attach_with_options (fixture, 0,
      code, '>', '<', &options), ==, GUM_ATTACH_WRONG_SIGNATURE);

  gum_memory_free (code, page_size);
}

#endif

TESTCASE (cpu_register_clobber)
{
#if defined (HAVE_I386) || defined (HAVE_ARM) || defined (HAVE_ARM64)
  ClobberTestFunc * cursor;

  for (cursor = clobber_test_functions; *cursor != NULL; cursor++)
  {
    ClobberTestFunc target_func = *cursor;
    GumCpuContext input, output;

    interceptor_fixture_attach (fixture, 0, target_func, '>', '<');

    fill_cpu_context_with_magic_values (&input);
    invoke_clobber_test_function_with_cpu_context (target_func,
        &input, &output);
    g_assert_cmpstr (fixture->result->str, ==, "><");
    assert_cpu_contexts_are_equal (&input, &output);

    g_string_truncate (fixture->result, 0);
    interceptor_fixture_detach (fixture, 0);
  }
#else
  g_print ("<skipping, missing code for current architecture> ");
#endif
}

TESTCASE (cpu_flag_clobber)
{
#if defined (HAVE_I386) || defined (HAVE_ARM) || defined (HAVE_ARM64)
  ClobberTestFunc * cursor;

  for (cursor = clobber_test_functions; *cursor != NULL; cursor++)
  {
    ClobberTestFunc target_func = *cursor;
    gsize flags_input, flags_output;

    interceptor_fixture_attach (fixture, 0, target_func, '>', '<');

    invoke_clobber_test_function_with_carry_set (target_func,
        &flags_input, &flags_output);
    g_assert_cmpstr (fixture->result->str, ==, "><");
    g_assert_cmphex (flags_output, ==, flags_input);

    g_string_truncate (fixture->result, 0);
    interceptor_fixture_detach (fixture, 0);
  }
#else
  g_print ("<skipping, missing code for current architecture> ");
#endif
}

TESTCASE (i_can_has_attachability)
{
  UnsupportedFunction * unsupported_functions;
  guint count, i;

  unsupported_functions = unsupported_function_list_new (&count);

  for (i = 0; i < count; i++)
  {
    UnsupportedFunction * func = &unsupported_functions[i];

    g_assert_cmpint (interceptor_fixture_try_attach (fixture, 0,
        func->code + func->code_offset, '>', '<'),
        ==, GUM_ATTACH_WRONG_SIGNATURE);
  }

  unsupported_function_list_free (unsupported_functions);
}

#ifdef HAVE_I386

TESTCASE (already_attached)
{
  interceptor_fixture_attach (fixture, 0, target_function, '>', '<');
  g_assert_cmpint (gum_interceptor_attach (fixture->interceptor,
      target_function, GUM_INVOCATION_LISTENER (
          fixture->listener_context[0]->listener),
      NULL), ==, GUM_ATTACH_ALREADY_ATTACHED);
}

TESTCASE (relative_proxy_function)
{
  ProxyFunc proxy_func;

  proxy_func = proxy_func_new_relative_with_target (target_function);

  interceptor_fixture_attach (fixture, 0, proxy_func, '>', '<');
  proxy_func (fixture->result);
  g_assert_cmpstr (fixture->result->str, ==, ">|<");

  proxy_func_free (proxy_func);
}

TESTCASE (absolute_indirect_proxy_function)
{
  ProxyFunc proxy_func;

  proxy_func = proxy_func_new_absolute_indirect_with_target (target_function);

  interceptor_fixture_attach (fixture, 0, proxy_func, '>', '<');
  proxy_func (fixture->result);
  g_assert_cmpstr (fixture->result->str, ==, ">|<");

  proxy_func_free (proxy_func);
}

TESTCASE (two_indirects_to_function)
{
  ProxyFunc proxy_func;

  proxy_func = proxy_func_new_two_jumps_with_target (target_function);

  interceptor_fixture_attach (fixture, 0, proxy_func, '>', '<');
  proxy_func (fixture->result);
  g_assert_cmpstr (fixture->result->str, ==, ">|<");

  proxy_func_free (proxy_func);
}

TESTCASE (relocation_of_early_call)
{
  ProxyFunc proxy_func;

  proxy_func = proxy_func_new_early_call_with_target (target_function);

  interceptor_fixture_attach (fixture, 0, proxy_func, '>', '<');
  proxy_func (fixture->result);
  g_assert_cmpstr (fixture->result->str, ==, ">|<");
  interceptor_fixture_detach (fixture, 0);

  proxy_func_free (proxy_func);
}

# if GLIB_SIZEOF_VOID_P == 8

TESTCASE (relocation_of_early_rip_relative_call)
{
  ProxyFunc proxy_func;

  proxy_func =
      proxy_func_new_early_rip_relative_call_with_target (target_function);

  interceptor_fixture_attach (fixture, 0, proxy_func, '>', '<');
  proxy_func (fixture->result);
  g_assert_cmpstr (fixture->result->str, ==, ">|<");
  interceptor_fixture_detach (fixture, 0);

  proxy_func_free (proxy_func);
}

# endif

#endif /* HAVE_I386 */

#ifndef HAVE_ASAN

TESTCASE (replace_one)
{
  gpointer (* malloc_impl) (gsize size);
  guint counter = 0;
  GumReplaceOptions options = { 0, };
  volatile gpointer ret;

  if (RUNNING_ON_VALGRIND)
  {
    g_print ("<skipping, not compatible with Valgrind> ");
    return;
  }

  malloc_impl = interceptor_fixture_get_libc_malloc ();

  options.replacement_data = &counter;
  g_assert_cmpint (gum_interceptor_replace (fixture->interceptor, malloc_impl,
      replacement_malloc, NULL, &options), ==, GUM_REPLACE_OK);
  ret = malloc_impl (0x42);

  /*
   * This statement is needed so the compiler doesn't move the malloc() call
   * to after revert().  We do the real assert after reverting, as failing
   * asserts with broken malloc() are quite tricky to debug. :)
   */
  g_assert_nonnull (ret);

  gum_interceptor_revert (fixture->interceptor, malloc_impl);
  g_assert_cmpint (counter, ==, 1);
  g_assert_cmphex (GPOINTER_TO_SIZE (ret), ==, 0x42);

  ret = malloc_impl (1);
  g_assert_cmpint (counter, ==, 1);
  free (ret);
}

#ifdef HAVE_FRIDA_GLIB

static gpointer replacement_malloc_calling_malloc_and_replaced_free (
    gsize size);
static void replacement_free_doing_nothing (gpointer mem);

TESTCASE (replace_two)
{
  gpointer malloc_impl, free_impl;
  guint malloc_counter = 0, free_counter = 0;
  GumReplaceOptions options = { 0, };
  volatile gpointer ret;

  if (RUNNING_ON_VALGRIND)
  {
    g_print ("<skipping, not compatible with Valgrind> ");
    return;
  }

  malloc_impl = interceptor_fixture_get_libc_malloc ();
  free_impl = interceptor_fixture_get_libc_free ();

  options.replacement_data = &malloc_counter;
  gum_interceptor_replace (fixture->interceptor, malloc_impl,
      replacement_malloc_calling_malloc_and_replaced_free, NULL, &options);
  options.replacement_data = &free_counter;
  gum_interceptor_replace (fixture->interceptor, free_impl,
      replacement_free_doing_nothing, NULL, &options);

  ret = malloc (0x42);
  g_assert_nonnull (ret);

  gum_interceptor_revert (fixture->interceptor, malloc_impl);
  gum_interceptor_revert (fixture->interceptor, free_impl);
  g_assert_cmpint (malloc_counter, ==, 1);
  g_assert_cmpint (free_counter, ==, 1);

  free (ret);
}

static gpointer
replacement_malloc_calling_malloc_and_replaced_free (gsize size)
{
  GumInvocationContext * ctx;
  guint * counter;
  gpointer result;

  ctx = gum_interceptor_get_current_invocation ();
  g_assert_nonnull (ctx);

  counter = (guint *) gum_invocation_context_get_replacement_data (ctx);
  (*counter)++;

  result = malloc (1);
  free (result); /* should do nothing because we replace free */

#if defined (__GNUC__) && __GNUC__ >= 12
# pragma GCC diagnostic push
# pragma GCC diagnostic ignored "-Wuse-after-free"
#endif
  return result;
#if defined (__GNUC__) && __GNUC__ >= 12
# pragma GCC diagnostic pop
#endif
}

static void
replacement_free_doing_nothing (gpointer mem)
{
  GumInvocationContext * ctx;
  guint * counter;

  ctx = gum_interceptor_get_current_invocation ();
  g_assert_nonnull (ctx);

  counter = (guint *) gum_invocation_context_get_replacement_data (ctx);
  (*counter)++;
}

#endif
#endif

TESTCASE (replace_then_attach)
{
  guint target_counter = 0;
  GumReplaceOptions options = { 0, };

  options.replacement_data = &target_counter;
  g_assert_cmpint (gum_interceptor_replace (fixture->interceptor,
      target_function, replacement_target_function, NULL, &options),
      ==, GUM_REPLACE_OK);
  interceptor_fixture_attach (fixture, 0, target_function, '>', '<');
  target_function (fixture->result);
  g_assert_cmpstr (fixture->result->str, ==, ">/|\\<");
  gum_interceptor_revert (fixture->interceptor, target_function);
}

TESTCASE (replace_keep_original)
{
  gpointer (* malloc_impl) (gsize size);
  gpointer (* original_impl) (gsize size) = NULL;
  guint counter = 0;
  GumReplaceOptions options = { 0, };
  volatile gpointer ret;

  if (RUNNING_ON_VALGRIND)
  {
    g_print ("<skipping, not compatible with Valgrind> ");
    return;
  }

  malloc_impl = interceptor_fixture_get_libc_malloc ();

  options.replacement_data = &counter;
  g_assert_cmpint (gum_interceptor_replace (fixture->interceptor, malloc_impl,
      replacement_malloc, (void **) &original_impl, &options),
      ==, GUM_REPLACE_OK);
  g_assert_nonnull (original_impl);
  ret = original_impl (0x42);

  /*
   * This statement is needed so the compiler doesn't move the malloc() call
   * to after revert().  We do the real assert after reverting, as failing
   * asserts with broken malloc() are quite tricky to debug. :)
   */
  g_assert_nonnull (ret);

  gum_interceptor_revert (fixture->interceptor, malloc_impl);
  g_assert_cmpint (counter, ==, 0);
  g_assert_cmphex (GPOINTER_TO_SIZE (ret), !=, 0x42);

  free (ret);
}

static gpointer
replacement_target_function (GString * str)
{
  gpointer result;

  g_string_append_c (str, '/');
  result = target_function (str);
  g_string_append_c (str, '\\');

  return result;
}

TESTCASE (i_can_has_replaceability)
{
  UnsupportedFunction * unsupported_functions;
  guint count, i;

  unsupported_functions = unsupported_function_list_new (&count);

  for (i = 0; i < count; i++)
  {
    UnsupportedFunction * func = &unsupported_functions[i];

    g_assert_cmpint (gum_interceptor_replace (fixture->interceptor,
        func->code + func->code_offset, replacement_malloc, NULL, NULL),
        ==, GUM_REPLACE_WRONG_SIGNATURE);
  }

  unsupported_function_list_free (unsupported_functions);
}

TESTCASE (already_replaced)
{
  g_assert_cmpint (gum_interceptor_replace (fixture->interceptor,
        target_function, malloc, NULL, NULL), ==, GUM_REPLACE_OK);
  g_assert_cmpint (gum_interceptor_replace (fixture->interceptor,
        target_function, malloc, NULL, NULL), ==, GUM_REPLACE_ALREADY_REPLACED);
  gum_interceptor_revert (fixture->interceptor, target_function);
}

#ifdef HAVE_WINDOWS

static gpointer
hit_target_function_repeatedly (gpointer data)
{
  volatile guint * n_passes = (guint *) data;
  GString * str;

  str = g_string_new ("");

  do
  {
    target_function (NULL);
  }
  while (*n_passes != 0);

  g_string_free (str, TRUE);

  return NULL;
}

#endif

typedef gpointer (* MallocFunc) (gsize size);

static gpointer
replacement_malloc (gsize size)
{
  GumInvocationContext * ctx;
  MallocFunc malloc_impl;
  guint * counter;
  gpointer a;

  ctx = gum_interceptor_get_current_invocation ();
  g_assert_nonnull (ctx);

  malloc_impl = (MallocFunc) ctx->function;
  counter = (guint *) gum_invocation_context_get_replacement_data (ctx);

  (*counter)++;

  a = malloc_impl (1);
  free (a);

  /* equivalent to the above */
  a = malloc (1);
  free (a);

  g_assert_cmpuint ((gsize) gum_invocation_context_get_nth_argument (ctx, 0),
      ==, size);

  return GSIZE_TO_POINTER (size);
}

TESTCASE (replace_then_replace_fast)
{
  g_assert_cmpint (gum_interceptor_replace (fixture->interceptor,
        target_function, replacement_target_function, NULL, NULL),
      ==, GUM_REPLACE_OK);
  g_assert_cmpint (gum_interceptor_replace_fast (fixture->interceptor,
        target_function, replacement_target_function, NULL, NULL),
      ==, GUM_REPLACE_WRONG_TYPE);
  gum_interceptor_revert (fixture->interceptor, target_function);
}

TESTCASE (attach_then_replace_fast)
{
  TestCallbackListener * listener;

  listener = test_callback_listener_new ();
  listener->on_enter = (TestCallbackListenerFunc) target_function;
  listener->on_leave = (TestCallbackListenerFunc) target_function;
  listener->user_data = fixture->result;

  g_assert_cmpint (gum_interceptor_attach (fixture->interceptor,
        target_function, GUM_INVOCATION_LISTENER (listener), NULL),
      ==, GUM_ATTACH_OK);
  g_assert_cmpint (gum_interceptor_replace_fast (fixture->interceptor,
        target_function, replacement_target_function, NULL, NULL),
      ==, GUM_REPLACE_WRONG_TYPE);
  gum_interceptor_detach (fixture->interceptor,
      GUM_INVOCATION_LISTENER (listener));

  g_object_unref (listener);
}

TESTCASE (replace_fast_then_replace)
{
  g_assert_cmpint (gum_interceptor_replace_fast (fixture->interceptor,
        target_function, replacement_target_function, NULL, NULL),
      ==, GUM_REPLACE_OK);
  g_assert_cmpint (gum_interceptor_replace (fixture->interceptor,
        target_function, replacement_target_function, NULL, NULL),
      ==, GUM_REPLACE_WRONG_TYPE);
  gum_interceptor_revert (fixture->interceptor, target_function);
}

TESTCASE (replace_fast_then_attach)
{
  TestCallbackListener * listener;

  listener = test_callback_listener_new ();
  listener->on_enter = (TestCallbackListenerFunc) target_function;
  listener->on_leave = (TestCallbackListenerFunc) target_function;
  listener->user_data = fixture->result;

  g_assert_cmpint (gum_interceptor_replace_fast (fixture->interceptor,
        target_function, replacement_target_function, NULL, NULL),
      ==, GUM_REPLACE_OK);

  g_assert_cmpint (gum_interceptor_attach (fixture->interceptor,
        target_function, GUM_INVOCATION_LISTENER (listener), NULL),
      ==, GUM_ATTACH_WRONG_TYPE);

  gum_interceptor_revert (fixture->interceptor, target_function);
  g_object_unref (listener);
}

TESTCASE (replace_fast_then_replace_fast)
{
  g_assert_cmpint (gum_interceptor_replace_fast (fixture->interceptor,
        target_function, replacement_target_function, NULL, NULL),
      ==, GUM_REPLACE_OK);
  g_assert_cmpint (gum_interceptor_replace_fast (fixture->interceptor,
        target_function, replacement_target_function, NULL, NULL),
      ==, GUM_REPLACE_ALREADY_REPLACED);
  gum_interceptor_revert (fixture->interceptor, target_function);
}

TESTCASE (i_can_has_replaceability_fast)
{
  UnsupportedFunction * unsupported_functions;
  guint count, i;

  unsupported_functions = unsupported_function_list_new (&count);

  for (i = 0; i != count; i++)
  {
    UnsupportedFunction * func = &unsupported_functions[i];

    g_assert_cmpint (gum_interceptor_replace_fast (fixture->interceptor,
          func->code + func->code_offset, replacement_malloc, NULL, NULL),
        ==, GUM_REPLACE_WRONG_SIGNATURE);
  }

  unsupported_function_list_free (unsupported_functions);
}

TESTCASE (replace_one_fast)
{
  gpointer result;

  g_assert_cmpint (gum_interceptor_replace_fast (fixture->interceptor,
        target_function, replacement_target_function_fast,
        (gpointer *) &target_function_fast, NULL),
      ==, GUM_REPLACE_OK);

  result = target_function (fixture->result);

  gum_interceptor_revert (fixture->interceptor, target_function);
  g_assert_cmphex (GPOINTER_TO_SIZE (result), ==, 0);
  g_assert_cmpstr (fixture->result->str, ==, "/|\\");

  g_string_free (fixture->result, TRUE);
  fixture->result = g_string_sized_new (4096);

  result = target_function (fixture->result);
  g_assert_cmphex (GPOINTER_TO_SIZE (result), ==, 0);
  g_assert_cmpstr (fixture->result->str, ==, "|");
}

TESTCASE (replace_fast_after_revert_in_same_transaction)
{
  guint8 * code;
  guint8 original[16];

  code = gum_strip_code_pointer (GUM_FUNCPTR_TO_POINTER (target_function));
  memcpy (original, code, sizeof (original));

  g_assert_cmpint (gum_interceptor_replace_fast (fixture->interceptor,
        target_function, replacement_target_function_fast,
        (gpointer *) &target_function_fast, NULL),
      ==, GUM_REPLACE_OK);
  target_function (fixture->result);
  g_assert_cmpstr (fixture->result->str, ==, "/|\\");

  gum_interceptor_begin_transaction (fixture->interceptor);
  gum_interceptor_revert (fixture->interceptor, target_function);
  g_assert_cmpint (gum_interceptor_replace_fast (fixture->interceptor,
        target_function, replacement_target_function_fast_alt,
        (gpointer *) &target_function_fast, NULL),
      ==, GUM_REPLACE_OK);
  gum_interceptor_end_transaction (fixture->interceptor);

  g_string_truncate (fixture->result, 0);
  target_function (fixture->result);
  g_assert_cmpstr (fixture->result->str, ==, "(|)");

  gum_interceptor_revert (fixture->interceptor, target_function);
  g_assert_cmpmem (original, sizeof (original), code, sizeof (original));
}

TESTCASE (replace_fast_after_detach_in_same_transaction)
{
  guint8 * code;
  guint8 original[16];

  code = gum_strip_code_pointer (GUM_FUNCPTR_TO_POINTER (target_function));
  memcpy (original, code, sizeof (original));

  interceptor_fixture_attach (fixture, 0, target_function, 'a', 'b');
  target_function (fixture->result);
  g_assert_cmpstr (fixture->result->str, ==, "a|b");

  gum_interceptor_begin_transaction (fixture->interceptor);
  interceptor_fixture_detach (fixture, 0);
  g_assert_cmpint (gum_interceptor_replace_fast (fixture->interceptor,
        target_function, replacement_target_function_fast,
        (gpointer *) &target_function_fast, NULL),
      ==, GUM_REPLACE_OK);
  gum_interceptor_end_transaction (fixture->interceptor);

  g_string_truncate (fixture->result, 0);
  target_function (fixture->result);
  g_assert_cmpstr (fixture->result->str, ==, "/|\\");

  gum_interceptor_revert (fixture->interceptor, target_function);
  g_assert_cmpmem (original, sizeof (original), code, sizeof (original));
}

TESTCASE (attach_after_revert_fast_in_same_transaction)
{
  guint8 * code;
  guint8 original[16];

  code = gum_strip_code_pointer (GUM_FUNCPTR_TO_POINTER (target_function));
  memcpy (original, code, sizeof (original));

  g_assert_cmpint (gum_interceptor_replace_fast (fixture->interceptor,
        target_function, replacement_target_function_fast,
        (gpointer *) &target_function_fast, NULL),
      ==, GUM_REPLACE_OK);
  target_function (fixture->result);
  g_assert_cmpstr (fixture->result->str, ==, "/|\\");

  gum_interceptor_begin_transaction (fixture->interceptor);
  gum_interceptor_revert (fixture->interceptor, target_function);
  interceptor_fixture_attach (fixture, 0, target_function, 'a', 'b');
  gum_interceptor_end_transaction (fixture->interceptor);

  g_string_truncate (fixture->result, 0);
  target_function (fixture->result);
  g_assert_cmpstr (fixture->result->str, ==, "a|b");

  interceptor_fixture_detach (fixture, 0);
  g_assert_cmpmem (original, sizeof (original), code, sizeof (original));
}

static gpointer
replacement_target_function_fast (GString * str)
{
  gpointer result;

  g_string_append_c (str, '/');
  result = target_function_fast (str);
  g_string_append_c (str, '\\');

  return result;
}

static gpointer
replacement_target_function_fast_alt (GString * str)
{
  gpointer result;

  g_string_append_c (str, '(');
  result = target_function_fast (str);
  g_string_append_c (str, ')');

  return result;
}

TESTCASE (fast_interceptor_performance)
{
  GTimer * timer;
  gpointer result;
  gdouble duration_default, duration_fast;

  if (!g_test_slow ())
  {
    g_print ("<skipping, run in slow mode> ");
    return;
  }

  timer = g_timer_new ();

  /* Normal Interceptor */
  g_assert_cmpint (gum_interceptor_replace (fixture->interceptor,
        target_function, replacement_target_function_fast,
        (gpointer *) &target_function_fast, NULL),
      ==, GUM_REPLACE_OK);
  g_timer_reset (timer);

  for (gsize i = 0; i != 1000000; i++)
  {
    g_string_truncate (fixture->result, 0);
    result = target_function (fixture->result);
    g_assert_cmphex (GPOINTER_TO_SIZE (result), ==, 0);
    g_assert_cmpstr (fixture->result->str, ==, "/|\\");
  }
  duration_default = g_timer_elapsed (timer, NULL);
  gum_interceptor_revert (fixture->interceptor, target_function);

  /* Fast Interceptor */
  g_assert_cmpint (gum_interceptor_replace_fast (fixture->interceptor,
        target_function, replacement_target_function_fast,
        (gpointer *) &target_function_fast, NULL),
      ==, GUM_REPLACE_OK);
  g_timer_reset (timer);
  for (gsize i = 0; i != 1000000; i++)
  {
    g_string_truncate (fixture->result, 0);
    result = target_function (fixture->result);
    g_assert_cmphex (GPOINTER_TO_SIZE (result), ==, 0);
    g_assert_cmpstr (fixture->result->str, ==, "/|\\");
  }
  duration_fast = g_timer_elapsed (timer, NULL);
  gum_interceptor_revert (fixture->interceptor, target_function);

  g_timer_destroy (timer);

  g_print ("<duration_fast=%f duration_default=%f ratio=%f> ",
      duration_fast, duration_default, duration_fast / duration_default);
}

#if defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 8

static gdouble GUM_NOINLINE
gum_test_xmm_clobber (gdouble x)
{
  return x * 2.0;
}

#endif

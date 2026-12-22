/*
 * Copyright (C) 2008-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2008 Christian Berentsen <jc.berentsen@gmail.com>
 * Copyright (C) 2015 Asger Hautop Drewsen <asgerdrewsen@gmail.com>
 * Copyright (C) 2023 Grant Douglas <me@hexplo.it>
 * Copyright (C) 2025 William Tan <1284324+Ninja3047@users.noreply.github.com>
 * Copyright (C) 2026 Håvard Sørbø <havard@hsorbo.no>
 * Copyright (C) 2026 T Shivanesh Kumar <tshivaneshk@users.noreply.github.com>
 * Copyright (C) 2026 lianping <503407184@qq.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "testutil.h"

#include "valgrind.h"

#ifndef HAVE_WINDOWS
#include <dlfcn.h>
#include <pthread.h>
#else
#include <windows.h>
#endif

#include <stdlib.h>
#include <string.h>
#if defined (HAVE_LINUX) && defined (HAVE_SYS_AUXV_H)
# include <sys/auxv.h>
#endif
#if defined (HAVE_LINUX) || defined (HAVE_FREEBSD)
# include <unistd.h>
#endif
#if defined (HAVE_LINUX) || defined (HAVE_FREEBSD)
# include <link.h>
#endif
#ifdef HAVE_LINUX
# include <sys/prctl.h>
# include <sys/ptrace.h>
# include <sys/wait.h>
#endif

#if defined (HAVE_LINUX)
# include "gum/gumlinux.h"
#endif

#ifdef HAVE_WINDOWS
# define IMPORT_SLOT_TEST_SYMBOL "VirtualAlloc"
#else
# define IMPORT_SLOT_TEST_SYMBOL "malloc"
#endif

#if defined (HAVE_LINUX) && !defined (PR_SET_PTRACER)
# define PR_SET_PTRACER 0x59616d61
#endif

#define TESTCASE(NAME) \
    void test_process_ ## NAME (void)
#define TESTENTRY(NAME) \
    TESTENTRY_SIMPLE ("Core/Process", test_process, NAME)

TESTLIST_BEGIN (process)
  TESTENTRY (find_thread_by_id)
  TESTENTRY (find_thread_by_id_includes_cloaked)
  TESTENTRY (process_threads)
  TESTENTRY (process_threads_exclude_cloaked)
  TESTENTRY (process_threads_should_include_name)
  TESTENTRY (main_module_is_the_executable)
  TESTENTRY (process_modules)
  TESTENTRY (process_ranges)
  TESTENTRY (process_ranges_exclude_cloaked)
  TESTENTRY (thread_ranges_can_be_enumerated)
#ifdef HAVE_FRIDA_GLIB
  TESTENTRY (internal_thread_leaves_no_stack_contents_behind)
#ifndef HAVE_WINDOWS
  TESTENTRY (adopted_thread_can_be_finalized)
#endif
#endif
#if defined (HAVE_LINUX) || defined (HAVE_FREEBSD)
  TESTENTRY (modified_thread_should_keep_result_of_system_call)
#endif
#if defined (HAVE_LINUX) || defined (HAVE_FREEBSD)
  TESTENTRY (thread_holding_loader_lock_can_be_modified)
#endif
  TESTENTRY (module_can_be_loaded)
  TESTENTRY (module_imports)
  TESTENTRY (module_import_slot_should_contain_correct_value)
  TESTENTRY (module_exports)
  TESTENTRY (module_exports_with_prefix)
  TESTENTRY (module_symbols)
  TESTENTRY (module_ranges_can_be_enumerated)
  TESTENTRY (module_sections_can_be_enumerated)
  TESTENTRY (module_dependencies_can_be_enumerated)
  TESTENTRY (module_base)
  TESTENTRY (module_export_can_be_found)
#ifndef HAVE_ASAN
  TESTENTRY (module_export_matches_system_lookup)
#endif
#if defined (HAVE_LINUX) && defined (__GLIBC__)
  TESTENTRY (module_exports_exclude_hidden_versions)
  TESTENTRY (elf_module_soname_is_exposed)
#endif
#ifdef HAVE_WINDOWS
  TESTENTRY (get_set_system_error)
  TESTENTRY (get_current_thread_id)
  TESTENTRY (windows_modules_are_in_load_order)
  TESTENTRY (windows_module_version_is_exposed)
#endif
#ifdef HAVE_DARWIN
  TESTENTRY (darwin_enumerate_modules)
  TESTENTRY (darwin_enumerate_modules_should_include_core_foundation)
  TESTENTRY (darwin_enumerate_ranges)
  TESTENTRY (darwin_enumerate_ranges_with_many_anonymous_regions)
  TESTENTRY (darwin_module_exports)
  TESTENTRY (darwin_module_exports_should_support_dyld)
  TESTENTRY (darwin_libsystem_exports_should_contain_chkstk)
  TESTENTRY (darwin_module_resolver_should_resolve_chkstk)
  TESTENTRY (darwin_libsystem_should_resolve_nested_reexports)
  TESTENTRY (darwin_function_range_starts_at_each_text_symbol)
  TESTENTRY (darwin_cpu_type_from_pid)
  TESTENTRY (darwin_cpu_type_from_pid_translated)
#endif
#if defined (HAVE_WINDOWS) || defined (HAVE_DARWIN)
  TESTENTRY (process_malloc_ranges)
#endif
#if defined (HAVE_LINUX) && !defined (HAVE_ANDROID)
  TESTENTRY (linux_process_modules)
#endif
#ifdef HAVE_LINUX
  TESTENTRY (linux_process_threads_include_traced)
#endif
#if defined (HAVE_LINUX) && defined (HAVE_SYS_AUXV_H)
  TESTENTRY (linux_get_cpu_from_auxv_null_32bit)
  TESTENTRY (linux_get_cpu_from_auxv_null_64bit)
  TESTENTRY (linux_get_cpu_from_auxv_representative_32bit)
  TESTENTRY (linux_get_cpu_from_auxv_representative_64bit)
#endif
TESTLIST_END ()

typedef struct _TestForEachContext TestForEachContext;
typedef struct _TestThreadContext TestThreadContext;
typedef struct _TestRangeContext TestRangeContext;
typedef struct _TestThreadSyncData TestThreadSyncData;
typedef struct _TestStackLeakProbe TestStackLeakProbe;
#if defined (HAVE_LINUX) || defined (HAVE_FREEBSD)
typedef struct _TestBlockedReader TestBlockedReader;
#endif
#if defined (HAVE_LINUX) || defined (HAVE_FREEBSD)
typedef struct _TestLoaderLockHolder TestLoaderLockHolder;
#endif

struct _TestForEachContext
{
  gboolean value_to_return;
  guint number_of_calls;
};

struct _TestThreadContext
{
  GumThreadId needle;
  gboolean found;
};

struct _TestRangeContext
{
  GumMemoryRange range;
  gboolean found;
  gboolean found_exact;
};

struct _TestThreadSyncData
{
  GMutex mutex;
  GCond cond;
  const gchar * name;
  volatile gboolean started;
  volatile GumThreadId thread_id;
  volatile gboolean * volatile done;
};

struct _TestStackLeakProbe
{
  guint8 marker[64];
  guint8 * marker_address;
  gboolean thread_was_cloaked;
};

#if defined (HAVE_LINUX) || defined (HAVE_FREEBSD)
struct _TestBlockedReader
{
  gint fds[2];
  volatile GumThreadId thread_id;
  gssize result;
};
#endif

#if defined (HAVE_LINUX) || defined (HAVE_FREEBSD)
struct _TestLoaderLockHolder
{
  volatile GumThreadId thread_id;
  volatile gint inside;
  volatile gint modified;
  volatile gint released;
};
#endif

#ifdef HAVE_DARWIN

typedef struct _TestDarwinRangesContext TestDarwinRangesContext;
typedef struct _ExportSearch ExportSearch;
typedef struct _TestFunctionRangeCheck TestFunctionRangeCheck;

struct _TestDarwinRangesContext
{
  GumMemoryRange range;
  GumAddress first_file;
  GumAddress second_file;
  GumAddress empty_start;
  gchar * paths[2];
  guint ranges;
  guint files;
  guint lookups;
  guint empty_lookups;
};

struct _ExportSearch
{
  GumExportType type;
  const gchar * name;
  GumAddress result;
};

struct _TestFunctionRangeCheck
{
  GumAddress image_base;
  guint num_functions;
};

#endif

static gboolean check_thread_enumeration_testable (void);

static gpointer probe_thread (gpointer data);
static void inspect_thread_ranges (void);
static gpointer leave_marker_on_stack (gpointer data);
#ifndef HAVE_WINDOWS
static gpointer check_thread_is_cloaked (gpointer data);
static void * adopt_into_glib (void * data);
#endif
#if defined (HAVE_LINUX) || defined (HAVE_FREEBSD)
static gpointer read_one_byte (gpointer data);
static void complete_read_meanwhile (GumThreadId thread_id,
    GumCpuContext * cpu_context, gpointer user_data);
#endif
#if defined (HAVE_LINUX) || defined (HAVE_FREEBSD)
static gpointer hold_loader_lock (gpointer data);
static int wait_inside_loader (struct dl_phdr_info * info, size_t size,
    void * data);
static gpointer modify_loader_lock_holder (gpointer data);
static void note_modification (GumThreadId thread_id,
    GumCpuContext * cpu_context, gpointer user_data);
#endif

static gboolean store_import_details_if_test_symbol (
    const GumImportDetails * details, gpointer user_data);

#ifndef HAVE_WINDOWS
static gboolean store_export_address_if_tricky_module_export (
    const GumExportDetails * details, gpointer user_data);
#endif
#if defined (HAVE_LINUX) && defined (__GLIBC__)
static gboolean check_export_name_is_unique (const GumExportDetails * details,
    gpointer user_data);
#endif

#ifdef HAVE_DARWIN
static gboolean assign_true_if_core_foundation (GumModule * module,
    gpointer user_data);
static gint open_temp_file_of_size (gsize size, gchar ** path);
static void map_file_at (guint8 * address, gsize size, gint prot, gint fd,
    gsize offset);
static void count_darwin_path_lookup (GumInvocationContext * context,
    gpointer user_data);
static gboolean check_darwin_range (const GumRangeDetails * details,
    gpointer user_data);
static void check_darwin_file_range (const GumRangeDetails * details,
    const gchar * path, gsize size);
static gboolean process_potential_export_search_result (
    const GumExportDetails * details, gpointer user_data);
static gboolean check_function_range_starts_at_symbol (
    const GumSymbolDetails * details, gpointer user_data);
#endif

static GThread * create_sleeping_dummy_thread_sync (const gchar * name,
    volatile gboolean * done, GumThreadId * thread_id);
static gpointer sleeping_dummy (gpointer data);
static gboolean thread_found_cb (const GumThreadDetails * details,
    gpointer user_data);
static gboolean thread_check_cb (const GumThreadDetails * details,
    gpointer user_data);
G_GNUC_UNUSED static gboolean thread_collect_if_matching_id (
    const GumThreadDetails * details, gpointer user_data);
static gboolean module_found_cb (GumModule * module, gpointer user_data);
static gboolean import_found_cb (const GumImportDetails * details,
    gpointer user_data);
static gboolean collect_export (const GumExportDetails * details,
    gpointer user_data);
static gboolean export_found_cb (const GumExportDetails * details,
    gpointer user_data);
static gboolean symbol_found_cb (const GumSymbolDetails * details,
    gpointer user_data);
static gboolean range_found_cb (const GumRangeDetails * details,
    gpointer user_data);
static gboolean range_check_cb (const GumRangeDetails * details,
    gpointer user_data);
static gboolean store_first_range (const GumRangeDetails * details,
    gpointer user_data);
#if defined (HAVE_WINDOWS) || defined (HAVE_DARWIN)
static gboolean malloc_range_found_cb (
    const GumMallocRangeDetails * details, gpointer user_data);
static gboolean malloc_range_check_cb (
    const GumMallocRangeDetails * details, gpointer user_data);
#endif
static gboolean section_found_cb (const GumSectionDetails * details,
    gpointer user_data);
static gboolean dep_found_cb (const GumDependencyDetails * details,
    gpointer user_data);

TESTCASE (find_thread_by_id)
{
  volatile gboolean done = FALSE;
  GThread * thread;
  GumThreadId thread_id;
  GumThreadDetails * details;

  if (!check_thread_enumeration_testable ())
    return;

  thread = create_sleeping_dummy_thread_sync ("find-by-id", &done, &thread_id);

  details = gum_process_find_thread_by_id (thread_id, GUM_THREAD_FLAGS_ALL);
  g_assert_nonnull (details);
  g_assert_cmpuint (details->id, ==, thread_id);
  g_assert_true ((details->flags & GUM_THREAD_FLAGS_CPU_CONTEXT) != 0);
  gum_thread_details_free (details);

  details = gum_process_find_thread_by_id (G_MAXSIZE, GUM_THREAD_FLAGS_ALL);
  g_assert_null (details);

  done = TRUE;
  g_thread_join (thread);
}

TESTCASE (find_thread_by_id_includes_cloaked)
{
  volatile gboolean done = FALSE;
  GThread * thread;
  GumThreadId thread_id;
  GumThreadDetails * details;

  if (!check_thread_enumeration_testable ())
    return;

  thread = create_sleeping_dummy_thread_sync ("find-cloaked", &done,
      &thread_id);

  gum_cloak_add_thread (thread_id);

  details = gum_process_find_thread_by_id (thread_id, GUM_THREAD_FLAGS_ALL);
  g_assert_nonnull (details);
  g_assert_cmpuint (details->id, ==, thread_id);
  gum_thread_details_free (details);

  gum_cloak_remove_thread (thread_id);

  done = TRUE;
  g_thread_join (thread);
}

TESTCASE (process_threads)
{
  volatile gboolean done = FALSE;
  GThread * thread_a, * thread_b;
  TestForEachContext ctx;

  if (!check_thread_enumeration_testable ())
    return;

  thread_a = create_sleeping_dummy_thread_sync ("process-test-sleeping-dummy-a",
      &done, NULL);
  thread_b = create_sleeping_dummy_thread_sync ("process-test-sleeping-dummy-b",
      &done, NULL);

  ctx.number_of_calls = 0;
  ctx.value_to_return = TRUE;
  gum_process_enumerate_threads (thread_found_cb, &ctx, GUM_THREAD_FLAGS_ALL);
  g_assert_cmpuint (ctx.number_of_calls, >=, 2);

  ctx.number_of_calls = 0;
  ctx.value_to_return = FALSE;
  gum_process_enumerate_threads (thread_found_cb, &ctx, GUM_THREAD_FLAGS_ALL);
  g_assert_cmpuint (ctx.number_of_calls, ==, 1);

  done = TRUE;
  g_thread_join (thread_b);
  g_thread_join (thread_a);
}

TESTCASE (process_threads_exclude_cloaked)
{
  volatile gboolean done = FALSE;
  GThread * thread;
  TestThreadContext ctx;

  if (!check_thread_enumeration_testable ())
    return;

  thread = create_sleeping_dummy_thread_sync ("process-test-sleeping-dummy",
      &done, &ctx.needle);

  ctx.found = FALSE;
  gum_process_enumerate_threads (thread_check_cb, &ctx, GUM_THREAD_FLAGS_ALL);
  g_assert_true (ctx.found);

  gum_cloak_add_thread (ctx.needle);

  ctx.found = FALSE;
  gum_process_enumerate_threads (thread_check_cb, &ctx, GUM_THREAD_FLAGS_ALL);
  g_assert_false (ctx.found);

  gum_cloak_remove_thread (ctx.needle);

  done = TRUE;
  g_thread_join (thread);
}

TESTCASE (process_threads_should_include_name)
{
#if defined (HAVE_LINUX) && !defined (HAVE_PTHREAD_SETNAME_NP)
  g_print ("<skipping, libc is too old> ");
#else
  volatile gboolean done = FALSE;
  GThread * thread;
  GumThreadDetails d = { 0, };

  if (!check_thread_enumeration_testable ())
    return;

  thread = create_sleeping_dummy_thread_sync ("named", &done, &d.id);
  gum_process_enumerate_threads (thread_collect_if_matching_id, &d,
      GUM_THREAD_FLAGS_ALL);

  g_assert_cmpstr (d.name, ==, "named");

  done = TRUE;
  g_thread_join (thread);

  g_free ((gpointer) d.name);
#endif
}

#ifdef HAVE_LINUX

TESTCASE (linux_process_threads_include_traced)
{
  volatile gboolean done = FALSE;
  GThread * thread;
  GumThreadId thread_id;
  int to_tracer[2], from_tracer[2];
  pid_t tracer;
  int tracer_status;
  gchar ack;
  TestThreadContext ctx;
  GumThreadDetails * details;

  if (!check_thread_enumeration_testable ())
    return;

  thread = create_sleeping_dummy_thread_sync ("traced", &done, &thread_id);

  g_assert_cmpint (pipe (to_tracer), ==, 0);
  g_assert_cmpint (pipe (from_tracer), ==, 0);

  tracer = fork ();
  g_assert_cmpint (tracer, >=, 0);

  if (tracer == 0)
  {
    pid_t tid = thread_id;
    gboolean attached;
    int status;

    close (to_tracer[1]);
    close (from_tracer[0]);

    if (read (to_tracer[0], &ack, 1) != 1)
      _exit (1);

    attached = ptrace (PTRACE_ATTACH, tid, NULL, NULL) == 0 &&
        waitpid (tid, &status, __WALL) == tid;

    ack = attached ? 'y' : 'n';
    if (write (from_tracer[1], &ack, 1) != 1)
      _exit (1);

    if (attached && read (to_tracer[0], &ack, 1) == 0)
      ptrace (PTRACE_DETACH, tid, NULL, NULL);

    _exit (0);
  }

  close (to_tracer[0]);
  close (from_tracer[1]);

  prctl (PR_SET_PTRACER, tracer);

  ack = 'g';
  g_assert_cmpint (write (to_tracer[1], &ack, 1), ==, 1);
  g_assert_cmpint (read (from_tracer[0], &ack, 1), ==, 1);

  if (ack == 'y')
  {
    ctx.needle = thread_id;
    ctx.found = FALSE;
    gum_process_enumerate_threads (thread_check_cb, &ctx, GUM_THREAD_FLAGS_ALL);
    g_assert_true (ctx.found);

    details = gum_process_find_thread_by_id (thread_id, GUM_THREAD_FLAGS_ALL);
    g_assert_nonnull (details);
    g_assert_true ((details->flags & GUM_THREAD_FLAGS_CPU_CONTEXT) == 0);
    g_assert_cmpuint (details->state, ==, GUM_THREAD_STOPPED);
    gum_thread_details_free (details);
  }
  else
  {
    g_print ("<skipping, unable to ptrace() the thread> ");
  }

  close (to_tracer[1]);
  close (from_tracer[0]);
  g_assert_cmpint (waitpid (tracer, &tracer_status, 0), ==, tracer);
  g_assert_true (WIFEXITED (tracer_status));
  g_assert_cmpint (WEXITSTATUS (tracer_status), ==, 0);

  done = TRUE;
  g_thread_join (thread);
}

#endif

static gboolean
check_thread_enumeration_testable (void)
{
#ifdef HAVE_LINUX
  if (gum_process_is_debugger_attached ())
  {
    g_print ("<skipping, debugger is attached> ");
    return FALSE;
  }
#endif

#ifdef HAVE_MIPS
  if (!g_test_slow ())
  {
    g_print ("<skipping, run in slow mode> ");
    return FALSE;
  }
#endif

  if (RUNNING_ON_VALGRIND)
  {
    g_print ("<skipping, not compatible with Valgrind> ");
    return FALSE;
  }

  return TRUE;
}

TESTCASE (main_module_is_the_executable)
{
  GumModule * module;

  module = gum_process_get_main_module ();

  g_assert_true (g_str_has_prefix (gum_module_get_name (module),
      "gum-tests"));
}

TESTCASE (process_modules)
{
  TestForEachContext ctx;

  ctx.number_of_calls = 0;
  ctx.value_to_return = TRUE;
  gum_process_enumerate_modules (module_found_cb, &ctx);
  g_assert_cmpuint (ctx.number_of_calls, >, 1);

  ctx.number_of_calls = 0;
  ctx.value_to_return = FALSE;
  gum_process_enumerate_modules (module_found_cb, &ctx);
  g_assert_cmpuint (ctx.number_of_calls, ==, 1);
}

#if defined (HAVE_LINUX) && !defined (HAVE_ANDROID)

typedef struct _ModuleBounds ModuleBounds;

struct _ModuleBounds
{
  const gchar * name;
  GumAddress start;
  GumAddress end;
};

static gboolean find_module_bounds (const GumRangeDetails * details,
    gpointer user_data);
static gboolean verify_module_bounds (GumModule * module, gpointer user_data);

TESTCASE (linux_process_modules)
{
  void * lib;
  ModuleBounds bounds;

  lib = dlopen (TRICKY_MODULE_NAME, RTLD_NOW | RTLD_GLOBAL);
  g_assert_nonnull (lib);

  bounds.name = TRICKY_MODULE_NAME;
  bounds.start = 0;
  bounds.end = 0;

  gum_process_enumerate_ranges (GUM_PAGE_NO_ACCESS, find_module_bounds,
      &bounds);

  g_assert_true (bounds.start != 0);
  g_assert_true (bounds.end != 0);

  gum_process_enumerate_modules (verify_module_bounds, &bounds);

  dlclose (lib);
}

static gboolean
find_module_bounds (const GumRangeDetails * details,
                    gpointer user_data)
{
  ModuleBounds * bounds = user_data;
  const GumMemoryRange * range = details->range;
  const GumFileMapping * file = details->file;
  gchar * name;
  gboolean is_match;

  if (file == NULL)
    return TRUE;

  name = g_path_get_basename (file->path);
  is_match = strcmp (name, bounds->name) == 0;
  g_free (name);

  if (!is_match)
    return TRUE;

  if (bounds->start == 0)
    bounds->start = range->base_address;

  bounds->end = range->base_address + range->size;

  return TRUE;
}

static gboolean
verify_module_bounds (GumModule * module,
                      gpointer user_data)
{
  ModuleBounds * bounds = user_data;
  const GumMemoryRange * range;

  if (strcmp (gum_module_get_name (module), bounds->name) != 0)
    return TRUE;

  range = gum_module_get_range (module);
  g_assert_cmphex (range->base_address, ==, bounds->start);
  g_assert_cmphex (range->base_address + range->size, >=, bounds->end);

  return TRUE;
}

#endif

#if defined (HAVE_LINUX) && defined (HAVE_SYS_AUXV_H)

TESTCASE (linux_get_cpu_from_auxv_null_32bit)
{
  const guint32 v[] = { AT_NULL, 0 };
  GumCpuType cpu32;

#if defined (HAVE_I386)
  cpu32 = GUM_CPU_IA32;
#elif defined (HAVE_ARM) || defined (HAVE_ARM64)
  cpu32 = GUM_CPU_ARM;
#elif defined (HAVE_MIPS)
  cpu32 = GUM_CPU_MIPS;
#else
# error Unsupported architecture
#endif

  g_assert_cmpuint (gum_linux_cpu_type_from_auxv (v, sizeof (v)), ==, cpu32);
}

TESTCASE (linux_get_cpu_from_auxv_null_64bit)
{
  const guint64 v[] = { AT_NULL, 0 };
  GumCpuType cpu64;

#if defined (HAVE_I386)
  cpu64 = GUM_CPU_AMD64;
#elif defined (HAVE_ARM) || defined (HAVE_ARM64)
  cpu64 = GUM_CPU_ARM64;
#elif defined (HAVE_MIPS)
  cpu64 = GUM_CPU_MIPS;
#else
# error Unsupported architecture
#endif

  g_assert_cmpuint (gum_linux_cpu_type_from_auxv (v, sizeof (v)), ==, cpu64);
}

TESTCASE (linux_get_cpu_from_auxv_representative_32bit)
{
  const guint32 v[] = {
    AT_EXECFN, 0xbaad0001,
    AT_HWCAP, 0xdeadface,
    AT_PAGESZ, 0x1000,
    AT_CLKTCK, 0x64,
    AT_PHDR, 0xbaad0002,
    AT_PHENT, 0x38,
    AT_PHNUM, 0xd,
    AT_BASE, 0xbaad0003,
    AT_FLAGS, 0x0,
    AT_ENTRY, 0xbaad0004,
    AT_UID, 0x3e8,
    AT_EUID, 0x3e8,
    AT_GID, 0x3e8,
    AT_EGID, 0x3e8,
    AT_SECURE, 0x0,
    AT_RANDOM, 0xbaad0005,
    AT_PLATFORM, 0xbaad0006,
    AT_NULL, 0
  };
  GumCpuType cpu32;

#if defined (HAVE_I386)
  cpu32 = GUM_CPU_IA32;
#elif defined (HAVE_ARM) || defined (HAVE_ARM64)
  cpu32 = GUM_CPU_ARM;
#elif defined (HAVE_MIPS)
  cpu32 = GUM_CPU_MIPS;
#else
# error Unsupported architecture
#endif

  g_assert_cmpuint (gum_linux_cpu_type_from_auxv (v, sizeof (v)), ==, cpu32);
}

TESTCASE (linux_get_cpu_from_auxv_representative_64bit)
{
  const guint64 v[] = {
    AT_EXECFN, 0xcafecafebaad0001,
    AT_HWCAP, 0xdeadface,
    AT_PAGESZ, 0x1000,
    AT_CLKTCK, 0x64,
    AT_PHDR, 0xcafecafebaad0002,
    AT_PHENT, 0x38,
    AT_PHNUM, 0xd,
    AT_BASE, 0xcafecafebaad0003,
    AT_FLAGS, 0x0,
    AT_ENTRY, 0xcafecafebaad0004,
    AT_UID, 0x3e8,
    AT_EUID, 0x3e8,
    AT_GID, 0x3e8,
    AT_EGID, 0x3e8,
    AT_SECURE, 0x0,
    AT_RANDOM, 0xcafecafebaad0005,
    AT_PLATFORM, 0xcafecafebaad0006,
    AT_NULL, 0
  };
  GumCpuType cpu64;

#if defined (HAVE_I386)
  cpu64 = GUM_CPU_AMD64;
#elif defined (HAVE_ARM) || defined (HAVE_ARM64)
  cpu64 = GUM_CPU_ARM64;
#elif defined (HAVE_MIPS)
  cpu64 = GUM_CPU_MIPS;
#else
# error Unsupported architecture
#endif

  g_assert_cmpuint (gum_linux_cpu_type_from_auxv (v, sizeof (v)), ==, cpu64);
}

#endif

TESTCASE (process_ranges)
{
  {
    TestForEachContext ctx;

    ctx.number_of_calls = 0;
    ctx.value_to_return = TRUE;
    gum_process_enumerate_ranges (GUM_PAGE_RW, range_found_cb, &ctx);
    g_assert_cmpuint (ctx.number_of_calls, >, 1);

    ctx.number_of_calls = 0;
    ctx.value_to_return = FALSE;
    gum_process_enumerate_ranges (GUM_PAGE_RW, range_found_cb, &ctx);
    g_assert_cmpuint (ctx.number_of_calls, ==, 1);
  }

  {
    TestRangeContext ctx;
    const gsize malloc_buf_size = 100;
    guint8 * malloc_buf;
    const gsize stack_buf_size = 50;
    guint8 * stack_buf;

    malloc_buf = malloc (malloc_buf_size);
    stack_buf = g_alloca (stack_buf_size);

    ctx.range.base_address = GUM_ADDRESS (malloc_buf);
#if defined (HAVE_ANDROID) && defined (HAVE_ARM64)
    /* https://source.android.com/devices/tech/debug/tagged-pointers */
    ctx.range.base_address &= G_GUINT64_CONSTANT (0x00ffffffffffffff);
#endif
    ctx.range.size = malloc_buf_size;
    ctx.found = FALSE;
    ctx.found_exact = FALSE;
    gum_process_enumerate_ranges (GUM_PAGE_RW, range_check_cb, &ctx);
    g_assert_true (ctx.found);

    ctx.range.base_address++;
    ctx.range.size--;
    ctx.found = FALSE;
    ctx.found_exact = FALSE;
    gum_process_enumerate_ranges (GUM_PAGE_RW, range_check_cb, &ctx);
    g_assert_true (ctx.found);

    free (malloc_buf);

    ctx.range.base_address = GUM_ADDRESS (stack_buf);
    ctx.range.size = stack_buf_size;
    ctx.found = FALSE;
    ctx.found_exact = FALSE;
    gum_process_enumerate_ranges (GUM_PAGE_RW, range_check_cb, &ctx);
    g_assert_true (ctx.found);
  }
}

TESTCASE (process_ranges_exclude_cloaked)
{
  GumMemoryRange first = { 0, };
  GumMemoryRange range = { 0, };
  gpointer block;
  TestRangeContext ctx;

  gum_process_enumerate_ranges (GUM_PAGE_RX, store_first_range, &first);

  gum_cloak_add_range (&first);
  gum_process_enumerate_ranges (GUM_PAGE_RX, store_first_range, &range);
  g_assert_cmphex (range.base_address, !=, first.base_address);

  gum_cloak_remove_range (&first);
  gum_process_enumerate_ranges (GUM_PAGE_RX, store_first_range, &range);
  g_assert_cmphex (range.base_address, ==, first.base_address);

  block = gum_malloc (1);
  ctx.range.base_address = GUM_ADDRESS (block);
  ctx.range.size = 1;
  ctx.found = FALSE;
  ctx.found_exact = FALSE;
  gum_process_enumerate_ranges (GUM_PAGE_RW, range_check_cb, &ctx);
  gum_free (block);
  g_assert_false (ctx.found);
}

TESTCASE (thread_ranges_can_be_enumerated)
{
  inspect_thread_ranges ();
  g_thread_join (g_thread_new ("prober-thread", probe_thread, NULL));
}

static gpointer
probe_thread (gpointer data)
{
  inspect_thread_ranges ();
  return NULL;
}

static void
inspect_thread_ranges (void)
{
  GumMemoryRange ranges[2];
  guint n;

  n = gum_thread_try_get_ranges (ranges, G_N_ELEMENTS (ranges));

  if (g_test_verbose ())
  {
    guint i;

    g_print ("\n*** n=%u\n", n);

    for (i = 0; i != n; i++)
    {
      const GumMemoryRange * r = &ranges[i];

      g_print ("\tranges[%u] = 0x%" G_GINT64_MODIFIER "x->0x%"
          G_GINT64_MODIFIER "x (%" G_GSIZE_MODIFIER "u bytes)\n",
          i,
          r->base_address,
          r->base_address + r->size,
          r->size);
    }
  }
}

#ifdef HAVE_FRIDA_GLIB

TESTCASE (internal_thread_leaves_no_stack_contents_behind)
{
  TestStackLeakProbe probe;
  guint i;
  guint8 * contents;
  gsize n_bytes_read;

  for (i = 0; i != sizeof (probe.marker); i++)
    probe.marker[i] = 0xa5 ^ i;
  probe.marker_address = NULL;

  g_thread_join (g_thread_new ("leaky-thread", leave_marker_on_stack, &probe));

  if (!probe.thread_was_cloaked)
  {
    g_print ("<skipping, thread callbacks not installed> ");
    return;
  }

  contents = gum_memory_read (probe.marker_address, sizeof (probe.marker),
      &n_bytes_read);
  if (contents == NULL)
  {
    g_print ("<skipping, stack unmapped on exit> ");
    return;
  }

  g_assert_cmpint (memcmp (contents, probe.marker, sizeof (probe.marker)),
      !=, 0);

  g_free (contents);
}

#endif

static gpointer
leave_marker_on_stack (gpointer data)
{
  TestStackLeakProbe * probe = data;
  guint8 scratch[64 * 1024];

  probe->thread_was_cloaked =
      gum_cloak_has_thread (gum_process_get_current_thread_id ());

  memcpy (scratch, probe->marker, sizeof (probe->marker));
  g_atomic_pointer_set (&probe->marker_address, scratch);

  return NULL;
}

#if defined (HAVE_FRIDA_GLIB) && !defined (HAVE_WINDOWS)

TESTCASE (adopted_thread_can_be_finalized)
{
  gboolean callbacks_installed = FALSE;
  pthread_t thread;
  gboolean adopted = FALSE;

  g_thread_join (g_thread_new ("probe", check_thread_is_cloaked,
      &callbacks_installed));
  if (!callbacks_installed)
  {
    g_print ("<skipping, thread callbacks not installed> ");
    return;
  }

  g_assert_cmpint (pthread_create (&thread, NULL, adopt_into_glib, &adopted),
      ==, 0);
  g_assert_cmpint (pthread_join (thread, NULL), ==, 0);

  g_assert_true (adopted);
}

static gpointer
check_thread_is_cloaked (gpointer data)
{
  gboolean * cloaked = data;

  *cloaked = gum_cloak_has_thread (gum_process_get_current_thread_id ());

  return NULL;
}

static void *
adopt_into_glib (void * data)
{
  gboolean * adopted = data;

  *adopted = g_thread_self () != NULL;

  return NULL;
}

#endif

#if defined (HAVE_LINUX) || defined (HAVE_FREEBSD)

TESTCASE (modified_thread_should_keep_result_of_system_call)
{
  TestBlockedReader reader;
  GThread * thread;

  g_assert_cmpint (pipe (reader.fds), ==, 0);
  reader.thread_id = 0;
  reader.result = -1;

  thread = g_thread_new ("process-test-reader", read_one_byte, &reader);
  while (reader.thread_id == 0)
    g_thread_yield ();
  test_util_await_thread_parked (reader.thread_id);

  g_assert_true (gum_process_modify_thread (reader.thread_id,
      complete_read_meanwhile, &reader, GUM_MODIFY_THREAD_FLAGS_NONE));

  g_thread_join (thread);
  g_assert_cmpint (reader.result, ==, 1);

  close (reader.fds[0]);
  close (reader.fds[1]);
}

static gpointer
read_one_byte (gpointer data)
{
  TestBlockedReader * reader = data;
  guint8 byte;

  reader->thread_id = gum_process_get_current_thread_id ();
  reader->result = read (reader->fds[0], &byte, sizeof (byte));

  return NULL;
}

static void
complete_read_meanwhile (GumThreadId thread_id,
                         GumCpuContext * cpu_context,
                         gpointer user_data)
{
  TestBlockedReader * reader = user_data;

  g_assert_cmpint (write (reader->fds[1], "x", 1), ==, 1);
  g_usleep (G_USEC_PER_SEC / 10);
}

#endif

#if defined (HAVE_LINUX) || defined (HAVE_FREEBSD)

#define LOADER_LOCK_DEADLINE_SECONDS 10

TESTCASE (thread_holding_loader_lock_can_be_modified)
{
  TestLoaderLockHolder holder = { 0, };
  GThread * holder_thread, * modifier_thread;
  gint64 deadline;
  gboolean modified_while_held;

  holder_thread = g_thread_new ("process-test-loader-lock", hold_loader_lock,
      &holder);
  while (!g_atomic_int_get (&holder.inside))
    g_thread_yield ();

  modifier_thread = g_thread_new ("process-test-modifier",
      modify_loader_lock_holder, &holder);

  deadline = g_get_monotonic_time () +
      LOADER_LOCK_DEADLINE_SECONDS * G_USEC_PER_SEC;
  while (!g_atomic_int_get (&holder.modified) &&
      g_get_monotonic_time () < deadline)
  {
    g_usleep (G_USEC_PER_SEC / 100);
  }
  modified_while_held = g_atomic_int_get (&holder.modified);

  g_atomic_int_set (&holder.released, TRUE);
  g_thread_join (modifier_thread);
  g_thread_join (holder_thread);

  g_assert_true (modified_while_held);
}

static gpointer
hold_loader_lock (gpointer data)
{
  TestLoaderLockHolder * holder = data;

  holder->thread_id = gum_process_get_current_thread_id ();
  dl_iterate_phdr (wait_inside_loader, holder);

  return NULL;
}

static int
wait_inside_loader (struct dl_phdr_info * info,
                    size_t size,
                    void * data)
{
  TestLoaderLockHolder * holder = data;

  g_atomic_int_set (&holder->inside, TRUE);
  while (!g_atomic_int_get (&holder->released))
    g_usleep (G_USEC_PER_SEC / 1000);

  return 1;
}

static gpointer
modify_loader_lock_holder (gpointer data)
{
  TestLoaderLockHolder * holder = data;

  g_assert_true (gum_process_modify_thread (holder->thread_id,
      note_modification, holder, GUM_MODIFY_THREAD_FLAGS_NONE));

  return NULL;
}

static void
note_modification (GumThreadId thread_id,
                   GumCpuContext * cpu_context,
                   gpointer user_data)
{
  TestLoaderLockHolder * holder = user_data;

  g_atomic_int_set (&holder->modified, TRUE);
}

#endif

#if defined (HAVE_WINDOWS) || defined (HAVE_DARWIN)

#define TEST_STACK_BUFFER_SIZE 50

TESTCASE (process_malloc_ranges)
{
  if (!g_test_slow ())
  {
    g_print ("<skipping, run in slow mode> ");
    return;
  }

  {
    TestForEachContext ctx;

    ctx.number_of_calls = 0;
    ctx.value_to_return = TRUE;
    gum_process_enumerate_malloc_ranges (malloc_range_found_cb, &ctx);
    g_assert_cmpuint (ctx.number_of_calls, >, 1);

    ctx.number_of_calls = 0;
    ctx.value_to_return = FALSE;
    gum_process_enumerate_malloc_ranges (malloc_range_found_cb, &ctx);
    g_assert_cmpuint (ctx.number_of_calls, ==, 1);
  }

  {
    TestRangeContext ctx;
    const gsize malloc_buf_size = 100;
    guint8 * malloc_buf;
    guint8 stack_buf[TEST_STACK_BUFFER_SIZE];

    malloc_buf = malloc (malloc_buf_size);

    ctx.range.base_address = GUM_ADDRESS (malloc_buf);
    ctx.range.size = malloc_buf_size;
    ctx.found = FALSE;
    ctx.found_exact = FALSE;
    gum_process_enumerate_malloc_ranges (malloc_range_check_cb, &ctx);
    g_assert_true (ctx.found);
    g_assert_true (ctx.found_exact);

    ctx.range.base_address = GUM_ADDRESS (malloc_buf) + 1;
    ctx.range.size = malloc_buf_size - 1;
    ctx.found = FALSE;
    ctx.found_exact = FALSE;
    gum_process_enumerate_malloc_ranges (malloc_range_check_cb, &ctx);
    g_assert_true (ctx.found);
    g_assert_false (ctx.found_exact);

    free (malloc_buf);

    ctx.range.base_address = GUM_ADDRESS (stack_buf);
    ctx.range.size = TEST_STACK_BUFFER_SIZE;
    ctx.found = FALSE;
    ctx.found_exact = FALSE;
    gum_process_enumerate_malloc_ranges (malloc_range_check_cb, &ctx);
    g_assert_false (ctx.found);
    g_assert_false (ctx.found_exact);
  }
}

#endif

TESTCASE (module_can_be_loaded)
{
  GumModule * module;
  GError * error = NULL;
  gchar * invalid_name;

  module = gum_module_load (SYSTEM_MODULE_NAME, &error);
  g_assert_nonnull (module);
  g_assert_no_error (error);
  g_object_unref (module);

  invalid_name = g_strconcat (SYSTEM_MODULE_NAME, "_nope", NULL);
  module = gum_module_load (invalid_name, &error);
  g_assert_null (module);
  g_assert_error (error, GUM_ERROR, GUM_ERROR_NOT_FOUND);
  g_error_free (error);
  g_free (invalid_name);
}

TESTCASE (module_imports)
{
  GumModule * module;
  TestForEachContext ctx;

  module = gum_process_find_module_by_name (GUM_TESTS_MODULE_NAME);
  g_assert_nonnull (module);

  ctx.number_of_calls = 0;
  ctx.value_to_return = TRUE;
  gum_module_enumerate_imports (module, import_found_cb, &ctx);
  g_assert_cmpuint (ctx.number_of_calls, >, 1);

  ctx.number_of_calls = 0;
  ctx.value_to_return = FALSE;
  gum_module_enumerate_imports (module, import_found_cb, &ctx);
  g_assert_cmpuint (ctx.number_of_calls, ==, 1);

  g_object_unref (module);
}

TESTCASE (module_import_slot_should_contain_correct_value)
{
  GumModule * module;
  GumImportDetails import;
  gboolean unsupported_on_this_os;
  gpointer * slot;
  gsize actual_value, expected_value;
  GumModule * provider;

  module = gum_process_find_module_by_name (GUM_TESTS_MODULE_NAME);
  g_assert_nonnull (module);

  import.slot = 0;
  gum_module_enumerate_imports (module, store_import_details_if_test_symbol,
      &import);

  g_clear_object (&module);

  unsupported_on_this_os = import.slot == 0;
  if (unsupported_on_this_os)
  {
    g_print ("<skipping, not yet supported on this OS> ");
    return;
  }

  slot = GSIZE_TO_POINTER (import.slot);
  actual_value = gum_strip_code_address (GPOINTER_TO_SIZE (*slot));

#ifdef HAVE_WINDOWS
  provider = gum_process_find_module_by_name ("kernel32.dll");
#else
  provider = g_object_ref (gum_process_get_libc_module ());
#endif
  expected_value = gum_strip_code_address (gum_module_find_export_by_name (
        provider, IMPORT_SLOT_TEST_SYMBOL));
  g_object_unref (provider);

  g_assert_cmphex (actual_value, ==, expected_value);
#if defined (HAVE_WINDOWS) || defined (HAVE_DARWIN)
  g_assert_cmphex (gum_strip_code_address (import.address), ==,
      expected_value);
#endif
}

static gboolean
store_import_details_if_test_symbol (const GumImportDetails * details,
                                     gpointer user_data)
{
  GumImportDetails * import = user_data;

  if (strcmp (details->name, IMPORT_SLOT_TEST_SYMBOL) != 0)
    return TRUE;

  *import = *details;
  return FALSE;
}

TESTCASE (module_exports)
{
  GumModule * module;
  TestForEachContext ctx;

  module = gum_process_find_module_by_name (SYSTEM_MODULE_NAME);
  g_assert_nonnull (module);

  ctx.number_of_calls = 0;
  ctx.value_to_return = TRUE;
  gum_module_enumerate_exports (module, export_found_cb, &ctx);
  g_assert_cmpuint (ctx.number_of_calls, >, 1);

  ctx.number_of_calls = 0;
  ctx.value_to_return = FALSE;
  gum_module_enumerate_exports (module, export_found_cb, &ctx);
  g_assert_cmpuint (ctx.number_of_calls, ==, 1);

  g_object_unref (module);
}

TESTCASE (module_exports_with_prefix)
{
  GumModule * module;
  GHashTable * all, * with_prefix;
  GHashTableIter iter;
  const gchar * name;
  GumAddress * address;
  gchar * prefix;
  guint expected = 0;

  module = gum_process_find_module_by_name (SYSTEM_MODULE_NAME);
  g_assert_nonnull (module);

  all = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, g_free);
  gum_module_enumerate_exports (module, collect_export, all);
  g_assert_cmpuint (g_hash_table_size (all), >, 1);

  g_hash_table_iter_init (&iter, all);
  g_hash_table_iter_next (&iter, (gpointer *) &name, NULL);
  prefix = g_strndup (name, 2);

  with_prefix = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, g_free);
  gum_module_enumerate_exports_with_prefix (module, prefix, collect_export,
      with_prefix);

  g_hash_table_iter_init (&iter, all);
  while (g_hash_table_iter_next (&iter, (gpointer *) &name,
      (gpointer *) &address))
  {
    GumAddress * found;

    if (!g_str_has_prefix (name, prefix))
      continue;
    expected++;

    found = g_hash_table_lookup (with_prefix, name);
    g_assert_nonnull (found);
    g_assert_cmphex (*found, ==, *address);
  }
  g_assert_cmpuint (g_hash_table_size (with_prefix), ==, expected);

  g_hash_table_unref (with_prefix);
  g_free (prefix);
  g_hash_table_unref (all);
  g_object_unref (module);
}

TESTCASE (module_symbols)
{
  GumModule * module;
  TestForEachContext ctx;

  module = gum_process_find_module_by_name (GUM_TESTS_MODULE_NAME);
  g_assert_nonnull (module);

  ctx.number_of_calls = 0;
  ctx.value_to_return = TRUE;
  gum_module_enumerate_symbols (module, symbol_found_cb, &ctx);
  g_assert_cmpuint (ctx.number_of_calls, >, 1);

  ctx.number_of_calls = 0;
  ctx.value_to_return = FALSE;
  gum_module_enumerate_symbols (module, symbol_found_cb, &ctx);
  g_assert_cmpuint (ctx.number_of_calls, ==, 1);

  g_object_unref (module);
}

TESTCASE (module_ranges_can_be_enumerated)
{
  GumModule * module;
  TestForEachContext ctx;

  module = gum_process_find_module_by_name (SYSTEM_MODULE_NAME);
  g_assert_nonnull (module);

  ctx.number_of_calls = 0;
  ctx.value_to_return = TRUE;
  gum_module_enumerate_ranges (module, GUM_PAGE_READ, range_found_cb, &ctx);
  g_assert_cmpuint (ctx.number_of_calls, >, 1);

  ctx.number_of_calls = 0;
  ctx.value_to_return = FALSE;
  gum_module_enumerate_ranges (module, GUM_PAGE_READ, range_found_cb, &ctx);
  g_assert_cmpuint (ctx.number_of_calls, ==, 1);

  g_object_unref (module);
}

TESTCASE (module_sections_can_be_enumerated)
{
  GumModule * module;
  TestForEachContext ctx;

  module = gum_process_find_module_by_name (SYSTEM_MODULE_NAME);
  g_assert_nonnull (module);

  ctx.number_of_calls = 0;
  ctx.value_to_return = TRUE;
  gum_module_enumerate_sections (module, section_found_cb, &ctx);
  g_assert_cmpuint (ctx.number_of_calls, >, 1);

  ctx.number_of_calls = 0;
  ctx.value_to_return = FALSE;
  gum_module_enumerate_sections (module, section_found_cb, &ctx);
  g_assert_cmpuint (ctx.number_of_calls, ==, 1);

  g_object_unref (module);
}

TESTCASE (module_dependencies_can_be_enumerated)
{
#if defined (HAVE_DARWIN) || defined (HAVE_ELF)
  GumModule * module;
  TestForEachContext ctx;

  module = gum_process_find_module_by_name (GUM_TESTS_MODULE_NAME);
  g_assert_nonnull (module);

  ctx.number_of_calls = 0;
  ctx.value_to_return = TRUE;
  gum_module_enumerate_dependencies (module, dep_found_cb, &ctx);
  g_assert_cmpuint (ctx.number_of_calls, >, 1);

  ctx.number_of_calls = 0;
  ctx.value_to_return = FALSE;
  gum_module_enumerate_dependencies (module, dep_found_cb, &ctx);
  g_assert_cmpuint (ctx.number_of_calls, ==, 1);

  g_object_unref (module);
#else
  (void) dep_found_cb;
#endif
}

TESTCASE (module_base)
{
  GumModule * module;

  module = gum_process_find_module_by_name (SYSTEM_MODULE_NAME);
  g_assert_nonnull (module);

  g_assert_true (gum_module_get_range (module)->base_address != 0);

  g_object_unref (module);
}

TESTCASE (module_export_can_be_found)
{
  GumModule * module;

  module = gum_process_find_module_by_name (SYSTEM_MODULE_NAME);
  g_assert_nonnull (module);

  g_assert_true (gum_module_find_export_by_name (module,
      SYSTEM_MODULE_EXPORT) != 0);

#if defined (HAVE_WINDOWS) && GLIB_SIZEOF_VOID_P == 8
  g_assert_true (gum_module_find_export_by_name (module,
      "KiUserInvertedFunctionTable") != 0);
#endif

  g_object_unref (module);
}

TESTCASE (module_export_matches_system_lookup)
{
#ifndef HAVE_WINDOWS
  void * lib, * system_address;
  GumModule * module;
  GumAddress enumerate_address, find_by_name_address;

  lib = dlopen (TRICKY_MODULE_NAME, RTLD_NOW | RTLD_GLOBAL);
  g_assert_true (lib != NULL);
  system_address = dlsym (lib, TRICKY_MODULE_EXPORT);

  module = gum_process_find_module_by_name (TRICKY_MODULE_NAME);
  g_assert_nonnull (module);

  enumerate_address = 0;
  gum_module_enumerate_exports (module,
      store_export_address_if_tricky_module_export, &enumerate_address);
  g_assert_true (enumerate_address != 0);

  find_by_name_address =
      gum_module_find_export_by_name (module, TRICKY_MODULE_EXPORT);

  g_assert_cmphex (enumerate_address, ==, GPOINTER_TO_SIZE (system_address));
  g_assert_cmphex (find_by_name_address, ==, GPOINTER_TO_SIZE (system_address));

  g_object_unref (module);

  dlclose (lib);
#endif
}

#ifndef HAVE_WINDOWS

static gboolean
store_export_address_if_tricky_module_export (const GumExportDetails * details,
                                              gpointer user_data)
{
  if (details->type == GUM_EXPORT_FUNCTION
      && strcmp (details->name, TRICKY_MODULE_EXPORT) == 0)
  {
    *((GumAddress *) user_data) = details->address;
    return FALSE;
  }

  return TRUE;
}

#endif

#if defined (HAVE_LINUX) && defined (__GLIBC__)

TESTCASE (module_exports_exclude_hidden_versions)
{
  GumModule * libc;
  GHashTable * names;

  libc = gum_process_get_libc_module ();
  names = g_hash_table_new (g_str_hash, g_str_equal);

  gum_module_enumerate_exports (libc, check_export_name_is_unique, names);
  g_assert_cmpuint (g_hash_table_size (names), >, 0);

  g_hash_table_unref (names);
}

TESTCASE (elf_module_soname_is_exposed)
{
  GumElfModule * libc;

  libc = gum_elf_module_new_from_file (
      gum_module_get_path (gum_process_get_libc_module ()), NULL);
  g_assert_nonnull (libc);

  g_assert_cmpstr (gum_elf_module_get_soname (libc), ==, "libc.so.6");

  g_object_unref (libc);
}

static gboolean
check_export_name_is_unique (const GumExportDetails * details,
                             gpointer user_data)
{
  GHashTable * names = user_data;

  g_assert_true (g_hash_table_add (names, (gpointer) details->name));

  return TRUE;
}

#endif

#ifdef HAVE_WINDOWS

static gboolean store_lowercase_module_name (GumModule * module,
    gpointer user_data);

TESTCASE (get_current_thread_id)
{
  g_assert_cmphex (gum_process_get_current_thread_id (), ==,
      GetCurrentThreadId ());
}

TESTCASE (get_set_system_error)
{
  gum_thread_set_system_error (0x12345678);
  g_assert_cmpint (GetLastError (), ==, 0x12345678);
  SetLastError (0x89ABCDEF);
  g_assert_cmpint (gum_thread_get_system_error (), ==, (gint) 0x89ABCDEF);
}

TESTCASE (windows_modules_are_in_load_order)
{
  GPtrArray * names;
  guint ntdll_index, kernel32_index;

  names = g_ptr_array_new_with_free_func (g_free);
  gum_process_enumerate_modules (store_lowercase_module_name, names);

  g_assert_true (g_str_has_prefix (g_ptr_array_index (names, 0),
      "gum-tests"));
  g_assert_true (g_ptr_array_find_with_equal_func (names, "ntdll.dll",
      g_str_equal, &ntdll_index));
  g_assert_true (g_ptr_array_find_with_equal_func (names, "kernel32.dll",
      g_str_equal, &kernel32_index));
  g_assert_cmpuint (ntdll_index, <, kernel32_index);

  g_ptr_array_unref (names);
}

static gboolean
store_lowercase_module_name (GumModule * module,
                             gpointer user_data)
{
  GPtrArray * names = user_data;

  g_ptr_array_add (names, g_ascii_strdown (gum_module_get_name (module), -1));

  return TRUE;
}

TESTCASE (windows_module_version_is_exposed)
{
  GumModule * module;
  guint major, minor, build, revision;
  gchar trailer;

  module = gum_process_find_module_by_name (SYSTEM_MODULE_NAME);

  g_assert_cmpint (sscanf (gum_module_get_version (module), "%u.%u.%u.%u%c",
      &major, &minor, &build, &revision, &trailer), ==, 4);
  g_assert_cmpuint (major, >=, 6);

  g_object_unref (module);
}

#endif

#ifdef HAVE_DARWIN

#include "gum/backend-darwin/gumdarwin-priv.h"
#include "gum/gumdarwin.h"

#include <unistd.h>
#include <mach/mach.h>
#include <sys/mman.h>
#include <sys/wait.h>

static mach_port_t
gum_test_get_target_task (void)
{
#if 1
  return mach_task_self ();
#else
  mach_port_t task;
  kern_return_t ret;

  ret = task_for_pid (mach_task_self (), 12304, &task);
  g_assert_cmpint (ret, ==, 0);

  return task;
#endif
}

TESTCASE (darwin_enumerate_modules)
{
  mach_port_t task;
  TestForEachContext ctx;

  task = gum_test_get_target_task ();

  ctx.number_of_calls = 0;
  ctx.value_to_return = TRUE;
  gum_darwin_enumerate_modules (task, module_found_cb, &ctx);
  g_assert_cmpuint (ctx.number_of_calls, >, 1);

  ctx.number_of_calls = 0;
  ctx.value_to_return = FALSE;
  gum_darwin_enumerate_modules (task, module_found_cb, &ctx);
  g_assert_cmpuint (ctx.number_of_calls, ==, 1);
}

TESTCASE (darwin_enumerate_modules_should_include_core_foundation)
{
  mach_port_t task;
  gboolean found;

  task = gum_test_get_target_task ();

  found = FALSE;
  gum_darwin_enumerate_modules (task, assign_true_if_core_foundation, &found);
  g_assert_true (found);
}

TESTCASE (darwin_enumerate_ranges)
{
  mach_port_t task;
  TestForEachContext ctx;

  task = gum_test_get_target_task ();

  ctx.number_of_calls = 0;
  ctx.value_to_return = TRUE;
  gum_darwin_enumerate_ranges (task, GUM_PAGE_RX, range_found_cb, &ctx);
  g_assert_cmpuint (ctx.number_of_calls, >, 1);

  ctx.number_of_calls = 0;
  ctx.value_to_return = FALSE;
  gum_darwin_enumerate_ranges (task, GUM_PAGE_RX, range_found_cb, &ctx);
  g_assert_cmpuint (ctx.number_of_calls, ==, 1);
}

TESTCASE (darwin_enumerate_ranges_with_many_anonymous_regions)
{
  const gsize page_size = vm_kernel_page_size;
  const guint page_count = 1024;
  const gsize size = page_count * page_size;
  guint8 * allocation, * first_file, * second_file;
  TestDarwinRangesContext ctx = { 0, };
  guint i;
  gint fd;
  GumInterceptor * interceptor;
  GumInvocationListener * listener;

  allocation = mmap (NULL, size, PROT_READ | PROT_WRITE,
      MAP_PRIVATE | MAP_ANON | MAP_NORESERVE, -1, 0);
  g_assert_true (allocation != MAP_FAILED);
  first_file = allocation + size / 2 - 2 * page_size;
  second_file = allocation + size - 3 * page_size;

  ctx.range.base_address = GUM_ADDRESS (allocation);
  ctx.range.size = size;
  ctx.first_file = GUM_ADDRESS (first_file);
  ctx.second_file = GUM_ADDRESS (second_file);
  ctx.empty_start = GUM_ADDRESS (allocation + size / 2);

  for (i = page_count / 2; i != page_count; i += 2)
  {
    g_assert_cmpint (mprotect (allocation + i * page_size, page_size,
        PROT_READ), ==, 0);
  }

  for (i = 0; i != page_count / 2 - 2; i += 2)
  {
    allocation[i * page_size] = 0x42;
    g_assert_cmpint (mprotect (allocation + i * page_size, page_size,
        PROT_READ), ==, 0);
  }

  fd = open_temp_file_of_size (3 * page_size, &ctx.paths[0]);
  map_file_at (first_file, page_size, PROT_READ | PROT_WRITE, fd, page_size);
  map_file_at (first_file + page_size, page_size, PROT_READ, fd, page_size);
  close (fd);

  fd = open_temp_file_of_size (3 * page_size, &ctx.paths[1]);
  map_file_at (second_file, 3 * page_size, PROT_READ, fd, page_size);
  close (fd);

  interceptor = gum_interceptor_obtain ();
  listener = gum_make_call_listener (count_darwin_path_lookup, NULL, &ctx,
      NULL);
  g_assert_cmpint (gum_interceptor_attach (interceptor,
      dlsym (RTLD_DEFAULT, "__proc_info"), listener, NULL), ==, GUM_ATTACH_OK);

  gum_darwin_enumerate_ranges (mach_task_self (), GUM_PAGE_NO_ACCESS,
      check_darwin_range, &ctx);

  gum_interceptor_detach (interceptor, listener);
  g_object_unref (listener);
  g_object_unref (interceptor);

  g_assert_cmpint (munmap (allocation, size), ==, 0);
  for (i = 0; i != G_N_ELEMENTS (ctx.paths); i++)
  {
    unlink (ctx.paths[i]);
    g_free (ctx.paths[i]);
  }

  g_assert_cmpuint (ctx.ranges, >, 256);
  g_assert_cmpuint (ctx.files, ==, 3);
  g_assert_cmpuint (ctx.empty_lookups, ==, 0);
  g_assert_cmpuint (ctx.lookups, <=, 6);
}

TESTCASE (darwin_module_exports)
{
  mach_port_t task;
  GumModule * module;
  TestForEachContext ctx;
  ExportSearch search;
  GumAddress actual_mach_msg_address = 0;
  GumAddress expected_mach_msg_address;
  void * module_handle;

  task = gum_test_get_target_task ();

  module = gum_darwin_find_module_by_name (task, SYSTEM_MODULE_NAME);
  g_assert_nonnull (module);

  ctx.number_of_calls = 0;
  ctx.value_to_return = TRUE;
  gum_module_enumerate_exports (module, export_found_cb, &ctx);
  g_assert_cmpuint (ctx.number_of_calls, >, 1);

  ctx.number_of_calls = 0;
  ctx.value_to_return = FALSE;
  gum_module_enumerate_exports (module, export_found_cb, &ctx);
  g_assert_cmpuint (ctx.number_of_calls, ==, 1);

  search.type = GUM_EXPORT_FUNCTION;
  search.name = "mach_msg";
  search.result = 0;
  gum_module_enumerate_exports (module, process_potential_export_search_result,
      &search);
  actual_mach_msg_address = search.result;
  g_assert_true (actual_mach_msg_address != 0);

  module_handle = dlopen (SYSTEM_MODULE_NAME, RTLD_LAZY);
  expected_mach_msg_address = GUM_ADDRESS (dlsym (module_handle, "mach_msg"));
  g_assert_true (expected_mach_msg_address != 0);
  dlclose (module_handle);

  g_assert_cmphex (actual_mach_msg_address, ==, expected_mach_msg_address);

  g_object_unref (module);
}

TESTCASE (darwin_module_exports_should_support_dyld)
{
  mach_port_t task;
  GumModule * module;
  TestForEachContext ctx;

  task = gum_test_get_target_task ();

  module = gum_darwin_find_module_by_name (task, "/usr/lib/dyld");
  g_assert_nonnull (module);

  ctx.number_of_calls = 0;
  ctx.value_to_return = TRUE;
  gum_module_enumerate_exports (module, export_found_cb, &ctx);
  g_assert_cmpuint (ctx.number_of_calls, >=, 1);

  g_object_unref (module);
}

TESTCASE (darwin_libsystem_exports_should_contain_chkstk)
{
  mach_port_t task;
  GumModule * module;
  ExportSearch search;

  task = gum_test_get_target_task ();

  module = gum_darwin_find_module_by_name (task, "/usr/lib/libSystem.B.dylib");
  g_assert_nonnull (module);

  search.type = GUM_EXPORT_FUNCTION;
  search.name = "___chkstk_darwin";
  search.result = 0;

  gum_module_enumerate_exports (module, process_potential_export_search_result,
      &search);

  g_assert_true (search.result != 0);

  g_object_unref (module);
}

TESTCASE (darwin_module_resolver_should_resolve_chkstk)
{
  mach_port_t task;
  GumDarwinModuleResolver * resolver;
  GumMachoModule * libsystem;
  GumExportDetails chkstk;

  task = gum_test_get_target_task ();

  resolver = gum_darwin_module_resolver_new (task, NULL);
  g_assert_nonnull (resolver);

  libsystem = gum_darwin_module_resolver_find_macho_module_by_name (resolver,
      "/usr/lib/libSystem.B.dylib");
  g_assert_nonnull (libsystem);

  g_assert_true (gum_darwin_module_resolver_find_export_by_mangled_name (
      resolver, libsystem, "____chkstk_darwin", &chkstk));

  g_object_unref (libsystem);
  g_object_unref (resolver);
}

TESTCASE (darwin_libsystem_should_resolve_nested_reexports)
{
  const gchar * names[] = {
    "pthread_exit",
    "pthread_from_mach_thread_np",
    "pthread_setname_np",
    "_exit",
  };
  GumModule * libsystem;
  guint i;

  libsystem = gum_process_get_libc_module ();

  for (i = 0; i != G_N_ELEMENTS (names); i++)
  {
    g_assert_cmphex (gum_module_find_export_by_name (libsystem, names[i]), !=,
        0);
  }
}

TESTCASE (darwin_function_range_starts_at_each_text_symbol)
{
  GumModule * module;
  TestFunctionRangeCheck check;

  module = gum_process_find_module_by_name (GUM_TESTS_MODULE_NAME);
  g_assert_nonnull (module);

  check.image_base = gum_module_get_range (module)->base_address;
  check.num_functions = 0;
  gum_module_enumerate_symbols (module, check_function_range_starts_at_symbol,
      &check);
  g_assert_cmpuint (check.num_functions, >, 1);

  g_object_unref (module);
}

TESTCASE (darwin_cpu_type_from_pid)
{
  GumCpuType cpu_type;

  g_assert_true (gum_darwin_cpu_type_from_pid (getpid (), &cpu_type));
  g_assert_cmpint (cpu_type, ==, GUM_NATIVE_CPU);
}

TESTCASE (darwin_cpu_type_from_pid_translated)
{
  gchar * probe_argv[] =
      { "/usr/bin/arch", "-x86_64", "/bin/cat", "/dev/null", NULL };
  gchar * target_argv[] = { "/usr/bin/arch", "-x86_64", "/bin/cat", NULL };
  gint wait_status;
  GPid pid;
  gint input, output;
  gchar byte = 'x';
  GumCpuType cpu_type;

  if (!g_spawn_sync (NULL, probe_argv, NULL, G_SPAWN_STDERR_TO_DEV_NULL, NULL,
      NULL, NULL, NULL, &wait_status, NULL) ||
      !g_spawn_check_wait_status (wait_status, NULL))
  {
    g_print ("<skipping, unable to run x86_64 programs> ");
    return;
  }

  g_assert_true (g_spawn_async_with_pipes (NULL, target_argv, NULL,
      G_SPAWN_DO_NOT_REAP_CHILD, NULL, NULL, &pid, &input, &output, NULL,
      NULL));

  g_assert_cmpint (write (input, &byte, sizeof (byte)), ==, sizeof (byte));
  g_assert_cmpint (read (output, &byte, sizeof (byte)), ==, sizeof (byte));

  g_assert_true (gum_darwin_cpu_type_from_pid (pid, &cpu_type));
  g_assert_cmpint (cpu_type, ==, GUM_CPU_AMD64);

  close (input);
  close (output);
  g_assert_cmpint (waitpid (pid, NULL, 0), ==, pid);
  g_spawn_close_pid (pid);
}

static gboolean
assign_true_if_core_foundation (GumModule * module,
                                gpointer user_data)
{
  gboolean * found = user_data;

  if (strcmp (gum_module_get_name (module), "CoreFoundation") == 0)
  {
    *found = TRUE;
    return FALSE;
  }

  return TRUE;
}

static gint
open_temp_file_of_size (gsize size,
                        gchar ** path)
{
  gint fd;

  fd = g_file_open_tmp ("gum-ranges-XXXXXX", path, NULL);
  g_assert_cmpint (fd, !=, -1);
  g_assert_cmpint (ftruncate (fd, size), ==, 0);

  return fd;
}

static void
map_file_at (guint8 * address,
             gsize size,
             gint prot,
             gint fd,
             gsize offset)
{
  g_assert_true (mmap (address, size, prot, MAP_PRIVATE | MAP_FIXED, fd,
      offset) == address);
}

static void
count_darwin_path_lookup (GumInvocationContext * context,
                          gpointer user_data)
{
  TestDarwinRangesContext * ctx = user_data;
  gint flavor;
  GumAddress address;

  flavor = GPOINTER_TO_INT (gum_invocation_context_get_nth_argument (context,
      2));
  if (flavor != PROC_PIDREGIONPATHINFO && flavor != PROC_PIDREGIONPATHINFO2)
    return;

  address = GUM_ADDRESS (gum_invocation_context_get_nth_argument (context, 3));

  if (GUM_MEMORY_RANGE_INCLUDES (&ctx->range, address))
    ctx->lookups++;

  if (address >= ctx->empty_start && address < ctx->second_file)
    ctx->empty_lookups++;
}

static gboolean
check_darwin_range (const GumRangeDetails * details,
                    gpointer user_data)
{
  TestDarwinRangesContext * ctx = user_data;
  const gsize page_size = vm_kernel_page_size;
  GumAddress address = details->range->base_address;

  if (!GUM_MEMORY_RANGE_INCLUDES (&ctx->range, address))
    return TRUE;

  ctx->ranges++;

  if (address == ctx->first_file || address == ctx->first_file + page_size)
  {
    check_darwin_file_range (details, ctx->paths[0], page_size);
    ctx->files++;
  }
  else if (address == ctx->second_file)
  {
    check_darwin_file_range (details, ctx->paths[1], 2 * page_size);
    ctx->files++;
  }
  else
  {
    g_assert_null (details->file);
    g_assert_cmpuint (details->range->size, ==, page_size);
  }

  return TRUE;
}

static void
check_darwin_file_range (const GumRangeDetails * details,
                         const gchar * path,
                         gsize size)
{
  const gsize page_size = vm_kernel_page_size;
  gchar * name;

  g_assert_nonnull (details->file);
  name = g_path_get_basename (path);
  g_assert_true (g_str_has_suffix (details->file->path, name));
  g_free (name);
  g_assert_cmpuint (details->file->offset, ==, page_size);
  g_assert_cmpuint (details->file->size, ==, 3 * page_size);
  g_assert_cmpuint (details->range->size, ==, size);
}

static gboolean
process_potential_export_search_result (const GumExportDetails * details,
                                        gpointer user_data)
{
  ExportSearch * search = user_data;

  if (details->type == search->type &&
      strcmp (details->name, search->name) == 0)
  {
    search->result = details->address;
    return FALSE;
  }

  return TRUE;
}

static gboolean
check_function_range_starts_at_symbol (const GumSymbolDetails * details,
                                       gpointer user_data)
{
  TestFunctionRangeCheck * check = user_data;
  gboolean is_text_symbol;
  GumMemoryRange range;

  is_text_symbol = details->type == GUM_SYMBOL_SECTION &&
      g_str_has_suffix (details->section->id, ".__TEXT.__text") &&
      details->address != check->image_base;
  if (!is_text_symbol)
    return TRUE;

  g_assert_true (gum_process_find_function_range (
      GSIZE_TO_POINTER (details->address), &range));
  g_assert_cmphex (range.base_address, ==, details->address);

  check->num_functions++;

  return TRUE;
}

#endif

static GThread *
create_sleeping_dummy_thread_sync (const gchar * name,
                                   volatile gboolean * done,
                                   GumThreadId * thread_id)
{
  TestThreadSyncData sync_data;
  GThread * thread;

  g_mutex_init (&sync_data.mutex);
  g_cond_init (&sync_data.cond);
  sync_data.started = FALSE;
  sync_data.thread_id = 0;
  sync_data.name = name;
  sync_data.done = done;

  g_mutex_lock (&sync_data.mutex);

  thread = g_thread_new (name, sleeping_dummy, &sync_data);

  while (!sync_data.started)
    g_cond_wait (&sync_data.cond, &sync_data.mutex);

  if (thread_id != NULL)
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
  volatile gboolean * done = sync_data->done;

  gum_ensure_current_thread_is_named (sync_data->name);

  g_mutex_lock (&sync_data->mutex);
  sync_data->started = TRUE;
  sync_data->thread_id = gum_process_get_current_thread_id ();
  g_cond_signal (&sync_data->cond);
  g_mutex_unlock (&sync_data->mutex);

  while (!(*done))
    g_usleep (G_USEC_PER_SEC / 4);

  return NULL;
}

static gboolean
thread_found_cb (const GumThreadDetails * details,
                 gpointer user_data)
{
  TestForEachContext * ctx = user_data;

  ctx->number_of_calls++;

  return ctx->value_to_return;
}

static gboolean
thread_check_cb (const GumThreadDetails * details,
                 gpointer user_data)
{
  TestThreadContext * ctx = user_data;

  if (details->id == ctx->needle)
    ctx->found = TRUE;

  return !ctx->found;
}

static gboolean
thread_collect_if_matching_id (const GumThreadDetails * details,
                               gpointer user_data)
{
  GumThreadDetails * ctx = user_data;

  if (details->id != ctx->id)
    return TRUE;

  ctx->name = g_strdup (details->name);
  ctx->state = details->state;
  ctx->cpu_context = details->cpu_context;

  return FALSE;
}

static gboolean
module_found_cb (GumModule * module,
                 gpointer user_data)
{
  TestForEachContext * ctx = user_data;

  ctx->number_of_calls++;

  return ctx->value_to_return;
}

static gboolean
import_found_cb (const GumImportDetails * details,
                 gpointer user_data)
{
  TestForEachContext * ctx = user_data;

  ctx->number_of_calls++;

  if (strcmp (details->name, "malloc") == 0)
    g_assert_cmpint (details->type, ==, GUM_IMPORT_FUNCTION);

  return ctx->value_to_return;
}

static gboolean
collect_export (const GumExportDetails * details,
                gpointer user_data)
{
  GHashTable * exports = user_data;

  g_hash_table_insert (exports, g_strdup (details->name),
      g_memdup2 (&details->address, sizeof (GumAddress)));

  return TRUE;
}

static gboolean
export_found_cb (const GumExportDetails * details,
                 gpointer user_data)
{
  TestForEachContext * ctx = user_data;

  ctx->number_of_calls++;

#if defined (HAVE_WINDOWS)
  if (strcmp (details->name, "NtClose") == 0)
    g_assert_cmpint (details->type, ==, GUM_EXPORT_FUNCTION);
  else if (strcmp (details->name, "KiUserInvertedFunctionTable") == 0)
    g_assert_cmpint (details->type, ==, GUM_EXPORT_VARIABLE);
#elif defined (HAVE_DARWIN)
  if (strcmp (details->name, "malloc") == 0)
    g_assert_cmpint (details->type, ==, GUM_EXPORT_FUNCTION);
  else if (g_str_has_prefix (details->name, "OBJC_CLASS_"))
    g_assert_cmpint (details->type, ==, GUM_EXPORT_VARIABLE);
  else if (strcmp (details->name, "dispatch_async_f") == 0)
    g_assert_cmpint (details->type, ==, GUM_EXPORT_FUNCTION);
#endif

  return ctx->value_to_return;
}

static gboolean
symbol_found_cb (const GumSymbolDetails * details,
                 gpointer user_data)
{
  TestForEachContext * ctx = user_data;

  ctx->number_of_calls++;

  return ctx->value_to_return;
}

static gboolean
range_found_cb (const GumRangeDetails * details,
                gpointer user_data)
{
  TestForEachContext * ctx = user_data;

  ctx->number_of_calls++;

  return ctx->value_to_return;
}

static gboolean
range_check_cb (const GumRangeDetails * details,
                gpointer user_data)
{
  TestRangeContext * ctx = user_data;
  GumAddress ctx_start, ctx_end;
  GumAddress details_start, details_end;

  ctx_start = ctx->range.base_address;
  ctx_end = ctx_start + ctx->range.size;

  details_start = details->range->base_address;
  details_end = details_start + details->range->size;

  if (ctx_start == details_start && ctx_end == details_end)
  {
    ctx->found_exact = TRUE;
  }

  if (ctx_start >= details_start && ctx_end <= details_end)
  {
    ctx->found = TRUE;
  }

  return TRUE;
}

static gboolean
store_first_range (const GumRangeDetails * details,
                   gpointer user_data)
{
  GumMemoryRange * range = user_data;

  memcpy (range, details->range, sizeof (GumMemoryRange));

  return FALSE;
}

#if defined (HAVE_WINDOWS) || defined (HAVE_DARWIN)

static gboolean
malloc_range_found_cb (const GumMallocRangeDetails * details,
                       gpointer user_data)
{
  TestForEachContext * ctx = user_data;

  ctx->number_of_calls++;

  return ctx->value_to_return;
}

static gboolean
malloc_range_check_cb (const GumMallocRangeDetails * details,
                       gpointer user_data)
{
  TestRangeContext * ctx = user_data;
  GumAddress ctx_start, ctx_end;
  GumAddress details_start, details_end;

  ctx_start = ctx->range.base_address;
  ctx_end = ctx_start + ctx->range.size;

  details_start = details->range->base_address;
  details_end = details_start + details->range->size;

  /* malloc may allocate a larger memory block than requested */
  if (ctx_start == details_start && ctx_end <= details_end)
  {
    ctx->found_exact = TRUE;
  }

  if (ctx_start >= details_start && ctx_end <= details_end)
  {
    ctx->found = TRUE;
  }

  return TRUE;
}

#endif

static gboolean
section_found_cb (const GumSectionDetails * details,
                  gpointer user_data)
{
  TestForEachContext * ctx = user_data;

  ctx->number_of_calls++;

  return ctx->value_to_return;
}

static gboolean
dep_found_cb (const GumDependencyDetails * details,
              gpointer user_data)
{
  TestForEachContext * ctx = user_data;

  ctx->number_of_calls++;

  return ctx->value_to_return;
}

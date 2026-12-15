/*
 * Copyright (C) 2008-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2008 Christian Berentsen <jc.berentsen@gmail.com>
 * Copyright (C) 2026 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "testutil.h"

#if defined (HAVE_I386)
# include "gumx86relocator.h"
#elif defined (HAVE_ARM)
# include "gumarmrelocator.h"
# include "gumthumbrelocator.h"
#elif defined (HAVE_ARM64)
# include "gumarm64relocator.h"
#endif
#include "valgrind.h"
#ifdef HAVE_ANDROID
# include "gum/gumandroid.h"
#endif
#ifdef HAVE_FREEBSD
# include "gum/gumfreebsd.h"
#endif
#ifdef HAVE_QNX
# include "gum/gumqnx.h"

# include <devctl.h>
# include <dlfcn.h>
# include <errno.h>
# include <fcntl.h>
# include <limits.h>
# include <unistd.h>
# include <sys/procfs.h>
# include <sys/stat.h>
#endif

#if defined (HAVE_WINDOWS) && defined (_DEBUG)
# include <crtdbg.h>
#endif
#ifdef HAVE_WINDOWS
# include <excpt.h>
# define VC_EXTRALEAN
# include <windows.h>
#else
# include <setjmp.h>
# include <signal.h>
# ifdef HAVE_DARWIN
#  include <unistd.h>
#  include <mach-o/dyld.h>
#  include <sys/sysctl.h>
#  include <sys/types.h>
# else
#  include <stdio.h>
# endif
# if defined (HAVE_LINUX) || defined (HAVE_FREEBSD)
#  include <dlfcn.h>
# endif
# if defined (HAVE_DARWIN) || defined (HAVE_LINUX)
#  include <sys/syscall.h>
# endif
#endif
#include <glib/gstdio.h>
#include <lzma.h>
#include <stdlib.h>
#include <string.h>

#define TEST_UTIL_PARK_DEADLINE_SECONDS 30
#define TEST_UTIL_DARWIN_UNIX_SYSCALL(n) ((2 << 24) | (n))
#define TEST_UTIL_LINUX_ERESTARTSYS 512
#define TEST_UTIL_WORKLOAD_ARENA_SIZE (32 * 1024 * 1024)
#define TEST_UTIL_WORKLOAD_ARENA_ALIGNMENT 64
#define TEST_UTIL_TEMP_DIR_ANCHOR ".anchor"

struct _TestUtilWorkloadArena
{
  lzma_allocator allocator;
  guint8 * base;
  gsize used;
};

#define TESTCASE(NAME) \
    void test_testutil_ ## NAME (void)
#define TESTENTRY(NAME) \
    TESTENTRY_SIMPLE ("TestUtil", test_testutil, NAME)

TESTLIST_BEGIN (testutil)
  TESTENTRY (line_diff)
  TESTENTRY (binary_diff)
  TESTENTRY (text_diff)
  TESTENTRY (xml_pretty_split)
  TESTENTRY (xml_multiline_diff_same_size)
TESTLIST_END ()

static gchar * find_data_dir_from_executable_path (const gchar * path);
#ifdef HAVE_QNX
static gchar * make_implicit_temp_dir (const gchar * tmpl);
#endif
static gboolean exclude_runner_code_section (const GumSectionDetails * details,
    gpointer user_data);
static void * workload_alloc (void * opaque, size_t nmemb, size_t size);
static void workload_free (void * opaque, void * ptr);
static void * workload_arena_alloc (void * opaque, size_t nmemb, size_t size);
static void workload_arena_free (void * opaque, void * ptr);
#if defined (HAVE_I386) || defined (HAVE_ARM) || defined (HAVE_ARM64)
static void put_outside_detour (gpointer mem, gpointer user_data);
static void put_original_code (gpointer mem, gpointer user_data);
#endif
static gboolean query_thread_park (GumThreadId thread_id, GumAddress * pc,
    GumAddress * sp);
static gboolean capture_thread_details (const GumThreadDetails * details,
    gpointer user_data);
static gboolean cpu_context_is_in_blocking_syscall (
    const GumCpuContext * cpu_context);

static gchar * byte_array_to_hex_string (const guint8 * bytes, guint length);
static gchar * byte_array_to_bin_string (const guint8 * bytes, guint length);
static gchar * prettify_xml (const gchar * input_xml);
static void on_start_element (GMarkupParseContext * context,
    const gchar * element_name, const gchar ** attribute_names,
    const gchar ** attribute_values, gpointer user_data,
    GError ** error);
static void on_end_element (GMarkupParseContext * context,
    const gchar * element_name, gpointer user_data, GError ** error);
static void on_text (GMarkupParseContext * context, const gchar * text,
    gsize text_len, gpointer user_data, GError ** error);
static gchar * diff_line (const gchar * expected_line,
    const gchar * actual_line);
static void append_indent (GString * str, guint indent_level);

TESTCASE (binary_diff)
{
  const guint8 expected_bytes[] = { 0x48, 0x8b, 0x40, 0x07 };
  const guint8 bad_bytes[] = { 0x4c, 0x8b, 0x40, 0x07 };
  const gchar * expected_diff =
      "In hex:\n"
      "-------\n"
      "\n"
      "48 8b 40 07  <-- Expected\n"
      " #\n"
      "4c 8b 40 07  <-- Wrong\n"
      "\n"
      "In binary:\n"
      "----------\n"
      "\n"
      "0100 1000  1000 1011  0100 0000  0000 0111  <-- Expected\n"
      "      #\n"
      "0100 1100  1000 1011  0100 0000  0000 0111  <-- Wrong\n";
  gchar * diff;

  diff = test_util_diff_binary (expected_bytes, sizeof (expected_bytes),
      bad_bytes, sizeof (bad_bytes));
  g_assert_cmpstr (diff, ==, expected_diff);
  g_free (diff);
}

TESTCASE (text_diff)
{
  const gchar * expected_text = "Badger\nSnake\nMushroom";
  const gchar * bad_text      = "Badger\nSnakE\nMushroom";
  const gchar * expected_diff = "Badger\n"
                                "\n"
                                "Snake  <-- Expected\n"
                                "    #\n"
                                "SnakE  <-- Wrong\n"
                                "\n"
                                "Mushroom\n";
  gchar * diff;

  diff = test_util_diff_text (expected_text, bad_text);
  g_assert_cmpstr (diff, ==, expected_diff);
  g_free (diff);
}

TESTCASE (xml_pretty_split)
{
  const gchar * input_xml = "<foo><bar id=\"2\">Woot</bar></foo>";
  const gchar * expected_xml =
      "<foo>\n"
      "  <bar id=\"2\">\n"
      "    Woot\n"
      "  </bar>\n"
      "</foo>\n";
  gchar * output_xml;

  output_xml = prettify_xml (input_xml);
  g_assert_cmpstr (output_xml, ==, expected_xml);
  g_free (output_xml);
}

TESTCASE (xml_multiline_diff_same_size)
{
  const gchar * expected_xml = "<foo><bar id=\"4\"></bar></foo>";
  const gchar * bad_xml      = "<foo><bar id=\"5\"></bar></foo>";
  const gchar * expected_diff = "<foo>\n"
                                "\n"
                                "  <bar id=\"4\">  <-- Expected\n"
                                "           #\n"
                                "  <bar id=\"5\">  <-- Wrong\n"
                                "\n"
                                "  </bar>\n"
                                "</foo>\n";
  gchar * diff;

  diff = test_util_diff_xml (expected_xml, bad_xml);
  g_assert_cmpstr (diff, ==, expected_diff);
  g_free (diff);
}

TESTCASE (line_diff)
{
  const gchar * expected_xml = "<tag/>";
  const gchar * bad_xml = "<taG/>";
  const gchar * expected_diff = "\n"
                                "<tag/>  <-- Expected\n"
                                "   #\n"
                                "<taG/>  <-- Wrong\n";
  gchar * diff;

  diff = diff_line (expected_xml, bad_xml);
  g_assert_cmpstr (diff, ==, expected_diff);
  g_free (diff);
}

/* Implementation */

static const GumMemoryRange * _test_util_own_range;
static gchar * _test_util_system_module_name = NULL;
static GumHeapApiList * _test_util_heap_apis = NULL;

void
_test_util_init (void)
{
  _test_util_own_range = gum_module_get_range (gum_process_get_main_module ());
}

void
_test_util_deinit (void)
{
  g_free (_test_util_system_module_name);
  _test_util_system_module_name = NULL;

  if (_test_util_heap_apis != NULL)
  {
    gum_heap_api_list_free (_test_util_heap_apis);
    _test_util_heap_apis = NULL;
  }
}

GumSampler *
heap_access_counter_new (void)
{
  return gum_call_count_sampler_new (malloc, calloc, realloc, free, NULL);
}

void
assert_basename_equals (const gchar * expected_filename,
                        const gchar * actual_filename)
{
  gchar * expected_basename, * actual_basename;

  expected_basename = g_path_get_basename (expected_filename);
  actual_basename = g_path_get_basename (actual_filename);

  g_assert_cmpstr (expected_basename, ==, actual_basename);

  g_free (expected_basename);
  g_free (actual_basename);
}

gchar *
test_util_diff_binary (const guint8 * expected_bytes,
                       guint expected_length,
                       const guint8 * actual_bytes,
                       guint actual_length)
{
  GString * full_diff;
  gchar * expected_str, * actual_str, * diff;

  full_diff = g_string_new ("In hex:\n");
  g_string_append (full_diff, "-------\n");
  expected_str = byte_array_to_hex_string (expected_bytes, expected_length);
  actual_str = byte_array_to_hex_string (actual_bytes, actual_length);
  diff = diff_line (expected_str, actual_str);
  g_string_append (full_diff, diff);
  g_free (diff);
  g_free (actual_str);
  g_free (expected_str);

  g_string_append_c (full_diff, '\n');

  g_string_append (full_diff, "In binary:\n");
  g_string_append (full_diff, "----------\n");
  expected_str = byte_array_to_bin_string (expected_bytes, expected_length);
  actual_str = byte_array_to_bin_string (actual_bytes, actual_length);
  diff = diff_line (expected_str, actual_str);
  g_string_append (full_diff, diff);
  g_free (diff);
  g_free (actual_str);
  g_free (expected_str);

  return g_string_free (full_diff, FALSE);
}

gchar *
test_util_diff_text (const gchar * expected_text,
                     const gchar * actual_text)
{
  GString * full_diff;
  gchar ** expected_lines, ** actual_lines;
  guint i;

  expected_lines = g_strsplit (expected_text, "\n", 0);
  actual_lines = g_strsplit (actual_text, "\n", 0);

  full_diff = g_string_sized_new (strlen (expected_text));

  for (i = 0; expected_lines[i] != NULL && actual_lines[i] != NULL; i++)
  {
    gchar * diff;

    if (expected_lines[i][0] == '\0' || actual_lines[i][0] == '\0')
      continue;

    diff = diff_line (expected_lines[i], actual_lines[i]);
    g_string_append (full_diff, diff);
    g_string_append_c (full_diff, '\n');
    g_free (diff);
  }

  g_strfreev (expected_lines);
  g_strfreev (actual_lines);

  return g_string_free (full_diff, FALSE);
}

gchar *
test_util_diff_xml (const gchar * expected_xml,
                    const gchar * actual_xml)
{
  gchar * expected_xml_pretty, * actual_xml_pretty, * diff;

  expected_xml_pretty = prettify_xml (expected_xml);
  actual_xml_pretty = prettify_xml (actual_xml);

  diff = test_util_diff_text (expected_xml_pretty, actual_xml_pretty);

  g_free (expected_xml_pretty);
  g_free (actual_xml_pretty);

  return diff;
}

gchar *
test_util_get_data_dir (void)
{
#if defined (HAVE_WINDOWS)
  WCHAR path_utf16[MAX_PATH];
  gchar * path, * result;

  GetModuleFileNameW (NULL, path_utf16, G_N_ELEMENTS (path_utf16));
  path = g_utf16_to_utf8 ((const gunichar2 *) path_utf16, -1, NULL, NULL,
      NULL);
  result = find_data_dir_from_executable_path (path);
  g_free (path);

  return result;
#elif defined (HAVE_DARWIN)
  guint image_count, image_idx;

  image_count = _dyld_image_count ();
  for (image_idx = 0; image_idx != image_count; image_idx++)
  {
    const gchar * path = _dyld_get_image_name (image_idx);

    if (g_str_has_suffix (path, "/gum-tests"))
      return find_data_dir_from_executable_path (path);
  }

  return g_strdup ("/Library/Frida/tests/data");
#elif defined (HAVE_LINUX)
  gchar * result, * path;

  path = g_file_read_link ("/proc/self/exe", NULL);
  result = find_data_dir_from_executable_path (path);
  g_free (path);

  return result;
#elif defined (HAVE_FREEBSD)
  gchar * result, * path;

  path = gum_freebsd_query_program_path_for_self (NULL);
  result = find_data_dir_from_executable_path (path);
  g_free (path);

  return result;
#elif defined (HAVE_QNX)
  gchar * result, * path;

  path = gum_qnx_query_program_path_for_self (NULL);
  result = find_data_dir_from_executable_path (path);
  g_free (path);

  return result;
#else
# error Implement support for your OS here
#endif
}

static gchar *
find_data_dir_from_executable_path (const gchar * path)
{
  gchar * result, * dir;

  dir = g_path_get_dirname (path);
  result = g_build_filename (dir, "data", NULL);
  g_free (dir);

  return result;
}

gchar *
test_util_make_temp_dir (const gchar * tmpl)
{
  gchar * path;
  GError * error = NULL;

  path = g_dir_make_tmp (tmpl, &error);
#ifdef HAVE_QNX
  if (g_error_matches (error, G_FILE_ERROR, G_FILE_ERROR_NOSYS))
  {
    g_clear_error (&error);
    path = make_implicit_temp_dir (tmpl);
  }
#endif
  g_assert_no_error (error);

  return path;
}

#ifdef HAVE_QNX

static gchar *
make_implicit_temp_dir (const gchar * tmpl)
{
  gchar * name, * path, * anchor;

  name = g_strdup_printf ("%.*s%u-%08x",
      (gint) (strlen (tmpl) - strlen ("XXXXXX")), tmpl, getpid (),
      g_random_int ());
  path = g_build_filename (g_get_tmp_dir (), name, NULL);
  g_free (name);

  g_assert_false (g_file_test (path, G_FILE_TEST_EXISTS));

  anchor = g_build_filename (path, TEST_UTIL_TEMP_DIR_ANCHOR, NULL);
  test_util_set_file_contents (anchor, "", 0);
  g_free (anchor);

  return path;
}

#endif

void
test_util_remove_temp_dir (const gchar * path)
{
#ifdef HAVE_QNX
  gchar * anchor;

  anchor = g_build_filename (path, TEST_UTIL_TEMP_DIR_ANCHOR, NULL);
  if (g_unlink (anchor) != 0)
    g_assert_cmpint (errno, ==, ENOENT);
  g_free (anchor);

  if (g_rmdir (path) != 0)
    g_assert_cmpint (errno, ==, ENOENT);
#else
  g_assert_cmpint (g_rmdir (path), ==, 0);
#endif
}

gchar **
test_util_list_dir (const gchar * path)
{
  GPtrArray * names;
  GDir * dir;
  const gchar * name;

  names = g_ptr_array_new ();

  dir = g_dir_open (path, 0, NULL);
  while ((name = g_dir_read_name (dir)) != NULL)
    g_ptr_array_add (names, g_strdup (name));
  g_dir_close (dir);

  g_ptr_array_add (names, NULL);

  return (gchar **) g_ptr_array_free (names, FALSE);
}

void
test_util_set_file_contents (const gchar * path,
                             const gchar * contents,
                             gssize length)
{
  GError * error = NULL;

#ifdef HAVE_QNX
  if (g_unlink (path) != 0)
    g_assert_cmpint (errno, ==, ENOENT);
  g_file_set_contents_full (path, contents, length, G_FILE_SET_CONTENTS_NONE,
      0666, &error);
#else
  g_file_set_contents (path, contents, length, &error);
#endif
  g_assert_no_error (error);
}

#ifdef HAVE_QNX

gboolean
test_util_loader_keeps_file_identity (const gchar * path)
{
  gboolean keeps_identity = FALSE;
  gpointer module;
  gchar real_path[PATH_MAX];
  struct stat st;
  gint fd, capacity, count, i;
  procfs_mapinfo * mappings;
  struct
  {
    procfs_debuginfo info;
    gchar path[PATH_MAX];
  } debug;

  module = dlopen (path, RTLD_NOW | RTLD_LOCAL);
  g_assert_nonnull (module);

  g_assert_nonnull (realpath (path, real_path));
  g_assert_cmpint (stat (real_path, &st), ==, 0);

  fd = open ("/proc/self/as", O_RDONLY);
  g_assert_cmpint (fd, !=, -1);

  g_assert_cmpint (devctl (fd, DCMD_PROC_MAPINFO, NULL, 0, &capacity), ==,
      EOK);
  mappings = g_new (procfs_mapinfo, capacity);
  g_assert_cmpint (devctl (fd, DCMD_PROC_MAPINFO, mappings,
      capacity * sizeof (procfs_mapinfo), &count), ==, EOK);

  for (i = 0; i != MIN (count, capacity); i++)
  {
    debug.info.vaddr = mappings[i].vaddr;
    if (devctl (fd, DCMD_PROC_MAPDEBUG, &debug, sizeof (debug), NULL) != EOK)
      continue;

    if (strcmp (debug.info.path, real_path + 1) != 0)
      continue;

    keeps_identity = mappings[i].ino == st.st_ino;
    break;
  }

  g_free (mappings);
  close (fd);
  dlclose (module);

  return keeps_identity;
}

#endif

const gchar *
test_util_get_system_module_name (void)
{
#if defined (HAVE_WINDOWS)
  return "ntdll.dll";
#elif defined (HAVE_DARWIN)
  return "libSystem.B.dylib";
#elif defined (HAVE_ANDROID)
  return "libc.so";
#elif defined (HAVE_QNX)
  return "libbacktrace.so.1";
#elif defined (HAVE_PROSPERO)
  return "libSceLibcInternal.sprx";
#else
  if (_test_util_system_module_name == NULL)
  {
    gpointer libc_open;
    Dl_info info;
    gchar * target, * libc_path;

    libc_open = dlsym (RTLD_DEFAULT, "fopen");
    g_assert_nonnull (libc_open);

    g_assert_true (dladdr (libc_open, &info) != 0);
    g_assert_nonnull (info.dli_fname);

    target = g_file_read_link (info.dli_fname, NULL);
    if (target != NULL)
    {
      gchar * libc_dir;

      libc_dir = g_path_get_dirname (info.dli_fname);

      libc_path = g_canonicalize_filename (target, libc_dir);

      g_free (libc_dir);
      g_free (target);
    }
    else
    {
      libc_path = g_strdup (info.dli_fname);
    }

    _test_util_system_module_name = g_path_get_basename (libc_path);

    g_free (libc_path);
  }

  return _test_util_system_module_name;
#endif
}

gboolean
test_util_is_running_under_rosetta (void)
{
#ifdef HAVE_DARWIN
  int translated = 0;
  size_t size = sizeof (translated);

  if (sysctlbyname ("sysctl.proc_translated", &translated, &size, NULL, 0) != 0)
    return FALSE;

  return translated != 0;
#else
  return FALSE;
#endif
}

#ifdef HAVE_ANDROID

const gchar *
test_util_get_android_java_vm_module_name (void)
{
  return (gum_android_get_api_level () >= 21) ? "libart.so" : "libdvm.so";
}

#endif

const GumHeapApiList *
test_util_heap_apis (void)
{
  if (_test_util_heap_apis == NULL)
    _test_util_heap_apis = gum_process_find_heap_apis ();
  return _test_util_heap_apis;
}

void
test_util_exclude_runner_code (GumStalker * stalker)
{
  gum_module_enumerate_sections (gum_process_get_main_module (),
      exclude_runner_code_section, stalker);
}

static gboolean
exclude_runner_code_section (const GumSectionDetails * details,
                             gpointer user_data)
{
  GumStalker * stalker = user_data;
  GumMemoryRange range;

  if (strcmp (details->name, GUM_TESTS_CODE_SECTION_NAME) != 0)
    return TRUE;

  range.base_address = details->address;
  range.size = details->size;
  gum_stalker_exclude (stalker, &range);

  return FALSE;
}

gconstpointer
test_util_get_workload_allocator (void)
{
  static const lzma_allocator allocator = {
    workload_alloc,
    workload_free,
    NULL
  };

  return &allocator;
}

static void *
workload_alloc (void * opaque,
                size_t nmemb,
                size_t size)
{
  return g_malloc_n (nmemb, size);
}

static void
workload_free (void * opaque,
               void * ptr)
{
  g_free (ptr);
}

TestUtilWorkloadArena *
test_util_workload_arena_new (void)
{
  TestUtilWorkloadArena * arena;

  arena = g_new0 (TestUtilWorkloadArena, 1);
  arena->allocator.alloc = workload_arena_alloc;
  arena->allocator.free = workload_arena_free;
  arena->allocator.opaque = arena;
  arena->base = g_malloc (TEST_UTIL_WORKLOAD_ARENA_SIZE);

  return arena;
}

void
test_util_workload_arena_free (TestUtilWorkloadArena * self)
{
  g_free (self->base);
  g_free (self);
}

gconstpointer
test_util_workload_arena_get_allocator (TestUtilWorkloadArena * self)
{
  return &self->allocator;
}

void
test_util_workload_arena_reset (TestUtilWorkloadArena * self)
{
  self->used = 0;
}

static void *
workload_arena_alloc (void * opaque,
                      size_t nmemb,
                      size_t size)
{
  TestUtilWorkloadArena * self = opaque;
  gsize offset, aligned_size;

  offset = self->used;
  aligned_size = GUM_ALIGN_SIZE (nmemb * size,
      TEST_UTIL_WORKLOAD_ARENA_ALIGNMENT);
  g_assert_cmpuint (aligned_size, <=,
      TEST_UTIL_WORKLOAD_ARENA_SIZE - offset);
  self->used += aligned_size;

  return self->base + offset;
}

static void
workload_arena_free (void * opaque,
                     void * ptr)
{
}

void
test_util_await_thread_parked (GumThreadId thread_id)
{
  gint64 deadline;
  GumAddress previous_pc, previous_sp;

  deadline = g_get_monotonic_time () +
      (TEST_UTIL_PARK_DEADLINE_SECONDS * G_USEC_PER_SEC);
  previous_pc = 0;
  previous_sp = 0;

  while (TRUE)
  {
    GumAddress pc, sp;

    if (!query_thread_park (thread_id, &pc, &sp))
    {
      pc = 0;
      sp = 0;
    }
    else if (pc == previous_pc && sp == previous_sp)
    {
      return;
    }

    g_assert_cmpint (g_get_monotonic_time (), <, deadline);
    g_usleep (1000);

    previous_pc = pc;
    previous_sp = sp;
  }
}

#if defined (HAVE_I386) || defined (HAVE_ARM) || defined (HAVE_ARM64)

void
test_util_add_outside_detour (TestOutsideDetour * detour,
                              gpointer function)
{
  GumAddressSpec spec;
  gpointer code;

  spec.near_address = gum_strip_code_pointer (function);
#ifdef HAVE_ARM
  spec.max_distance = ((GPOINTER_TO_SIZE (function) & 1) != 0)
      ? GUM_THUMB_B_MAX_DISTANCE
      : GUM_ARM_B_MAX_DISTANCE;
#else
  spec.max_distance = G_MAXINT32 / 2;
#endif

  code = gum_memory_allocate_near (&spec, gum_query_page_size (),
      gum_query_page_size (), GUM_PAGE_RW);
  g_assert_nonnull (code);

  test_util_add_outside_detour_at (detour, function, code);
}

void
test_util_add_outside_detour_at (TestOutsideDetour * detour,
                                 gpointer function,
                                 gpointer code)
{
  guint8 * resume_at;
#if defined (HAVE_I386)
  GumX86Writer cw;
  GumX86Relocator rl;
#elif defined (HAVE_ARM)
  GumThumbWriter tw;
  GumThumbRelocator trl;
  GumArmWriter aw;
  GumArmRelocator arl;
#else
  GumArm64Writer cw;
  GumArm64Relocator rl;
#endif

  detour->function = gum_strip_code_pointer (function);
  detour->code = code;

#if defined (HAVE_I386)
  gum_x86_writer_init (&cw, detour->code);
  gum_x86_relocator_init (&rl, detour->function, &cw);
  do
  {
    detour->size = gum_x86_relocator_read_one (&rl, NULL);
  }
  while (detour->size < 5);
  gum_x86_relocator_write_all (&rl);
  resume_at = (guint8 *) detour->function + detour->size;
  gum_x86_writer_put_jmp_address (&cw, GUM_ADDRESS (resume_at));
  gum_x86_writer_flush (&cw);
  gum_x86_relocator_clear (&rl);
  gum_x86_writer_clear (&cw);
#elif defined (HAVE_ARM)
  detour->is_thumb = (GPOINTER_TO_SIZE (function) & 1) != 0;
  detour->function = GSIZE_TO_POINTER (GPOINTER_TO_SIZE (function) & ~1);
  if (detour->is_thumb)
  {
    gum_thumb_writer_init (&tw, detour->code);
    gum_thumb_relocator_init (&trl, detour->function, &tw);
    do
    {
      detour->size = gum_thumb_relocator_read_one (&trl, NULL);
    }
    while (detour->size < 4);
    gum_thumb_relocator_write_all (&trl);
    resume_at = (guint8 *) detour->function + detour->size;
    gum_thumb_writer_put_branch_address (&tw, GUM_ADDRESS (resume_at) | 1);
    gum_thumb_writer_flush (&tw);
    gum_thumb_relocator_clear (&trl);
    gum_thumb_writer_clear (&tw);
  }
  else
  {
    gum_arm_writer_init (&aw, detour->code);
    gum_arm_relocator_init (&arl, detour->function, &aw);
    do
    {
      detour->size = gum_arm_relocator_read_one (&arl, NULL);
    }
    while (detour->size < 4);
    gum_arm_relocator_write_all (&arl);
    resume_at = (guint8 *) detour->function + detour->size;
    gum_arm_writer_put_branch_address (&aw, GUM_ADDRESS (resume_at));
    gum_arm_writer_flush (&aw);
    gum_arm_relocator_clear (&arl);
    gum_arm_writer_clear (&aw);
  }
#else
  gum_arm64_writer_init (&cw, detour->code);
  gum_arm64_relocator_init (&rl, detour->function, &cw);
  do
  {
    detour->size = gum_arm64_relocator_read_one (&rl, NULL);
  }
  while (detour->size < 8);
  gum_arm64_relocator_write_all (&rl);
  resume_at = (guint8 *) detour->function + detour->size;
  gum_arm64_writer_put_branch_address (&cw,
      gum_sign_code_address (GUM_ADDRESS (resume_at)));
  gum_arm64_writer_flush (&cw);
  gum_arm64_relocator_clear (&rl);
  gum_arm64_writer_clear (&cw);
#endif

  gum_memory_mark_code (detour->code, gum_query_page_size ());

  g_assert_cmpuint (detour->size, <=, sizeof (detour->original));
  memcpy (detour->original, detour->function, detour->size);
  g_assert_true (gum_memory_patch_code (detour->function, detour->size,
      put_outside_detour, detour));
}

void
test_util_remove_outside_detour (TestOutsideDetour * detour)
{
  g_assert_true (gum_memory_patch_code (detour->function, detour->size,
      put_original_code, detour));
  gum_memory_free (detour->code, gum_query_page_size ());
}

static void
put_outside_detour (gpointer mem,
                    gpointer user_data)
{
  TestOutsideDetour * detour = user_data;
#if defined (HAVE_I386)
  GumX86Writer cw;

  gum_x86_writer_init (&cw, mem);
  cw.pc = GUM_ADDRESS (detour->function);
  gum_x86_writer_put_jmp_address (&cw, GUM_ADDRESS (detour->code));
  g_assert_cmpuint (gum_x86_writer_offset (&cw), ==, 5);
  gum_x86_writer_put_nop_padding (&cw, detour->size - 5);
  gum_x86_writer_clear (&cw);
#elif defined (HAVE_ARM)
  if (detour->is_thumb)
  {
    GumThumbWriter cw;

    gum_thumb_writer_init (&cw, mem);
    cw.pc = GUM_ADDRESS (detour->function);
    gum_thumb_writer_put_b_imm (&cw, GUM_ADDRESS (detour->code));
    while (gum_thumb_writer_offset (&cw) != detour->size)
      gum_thumb_writer_put_nop (&cw);
    gum_thumb_writer_clear (&cw);
  }
  else
  {
    GumArmWriter cw;

    gum_arm_writer_init (&cw, mem);
    cw.pc = GUM_ADDRESS (detour->function);
    g_assert_true (gum_arm_writer_put_b_imm (&cw, GUM_ADDRESS (detour->code)));
    gum_arm_writer_clear (&cw);
  }
#else
  GumArm64Writer cw;

  gum_arm64_writer_init (&cw, mem);
  cw.pc = GUM_ADDRESS (detour->function);
  g_assert_true (gum_arm64_writer_put_adrp_reg_address (&cw, ARM64_REG_X16,
      GUM_ADDRESS (detour->code)));
  g_assert_true (gum_arm64_writer_put_br_reg_no_auth (&cw, ARM64_REG_X16));
  gum_arm64_writer_clear (&cw);
#endif
}

static void
put_original_code (gpointer mem,
                   gpointer user_data)
{
  TestOutsideDetour * detour = user_data;

  memcpy (mem, detour->original, detour->size);
}

#endif

static gboolean
query_thread_park (GumThreadId thread_id,
                   GumAddress * pc,
                   GumAddress * sp)
{
  GumThreadDetails details;
  const GumCpuContext * cpu_context = &details.cpu_context;

  details.id = thread_id;
  details.state = GUM_THREAD_RUNNING;
  gum_process_enumerate_threads (capture_thread_details, &details,
      GUM_THREAD_FLAGS_STATE | GUM_THREAD_FLAGS_CPU_CONTEXT);
  if (details.state != GUM_THREAD_WAITING)
    return FALSE;

#if defined (HAVE_I386)
  *pc = GUM_CPU_CONTEXT_XIP (cpu_context);
  *sp = GUM_CPU_CONTEXT_XSP (cpu_context);
#elif defined (HAVE_ARM)
  *pc = cpu_context->pc;
  *sp = cpu_context->sp;
#elif defined (HAVE_ARM64)
  *pc = GUM_ADDRESS (gum_strip_code_pointer (GSIZE_TO_POINTER (
      cpu_context->pc)));
  *sp = cpu_context->sp;
#elif defined (HAVE_MIPS)
  *pc = cpu_context->pc;
  *sp = cpu_context->sp;
#endif

  return cpu_context_is_in_blocking_syscall (cpu_context);
}

static gboolean
capture_thread_details (const GumThreadDetails * details,
                        gpointer user_data)
{
  GumThreadDetails * wanted = user_data;

  if (details->id != wanted->id)
    return TRUE;

  wanted->state = details->state;
  wanted->cpu_context = details->cpu_context;

  return FALSE;
}

static gboolean
cpu_context_is_in_blocking_syscall (const GumCpuContext * cpu_context)
{
#if defined (HAVE_DARWIN) && defined (HAVE_I386)
  const guint8 * pc = GSIZE_TO_POINTER (GUM_CPU_CONTEXT_XIP (cpu_context));
  gsize number = GUM_CPU_CONTEXT_XAX (cpu_context);

  return pc[-2] == 0x0f && pc[-1] == 0x05 &&
      (number == TEST_UTIL_DARWIN_UNIX_SYSCALL (SYS_read) ||
       number == TEST_UTIL_DARWIN_UNIX_SYSCALL (SYS_psynch_cvwait));
#elif defined (HAVE_DARWIN) && defined (HAVE_ARM64)
  const guint32 * pc = gum_strip_code_pointer (GSIZE_TO_POINTER (
      cpu_context->pc));
  guint64 number = cpu_context->x[16];

  return pc[-1] == 0xd4001001 &&
      (number == SYS_read || number == SYS_psynch_cvwait);
#elif defined (HAVE_LINUX) && defined (HAVE_I386)
  const guint8 * pc = GSIZE_TO_POINTER (GUM_CPU_CONTEXT_XIP (cpu_context));
  gssize result = GUM_CPU_CONTEXT_XAX (cpu_context);

  return ((pc[-2] == 0x0f && pc[-1] == 0x05) ||
      (pc[-2] == 0xcd && pc[-1] == 0x80)) &&
      result == -TEST_UTIL_LINUX_ERESTARTSYS;
#elif defined (HAVE_LINUX) && defined (HAVE_ARM64)
  const guint32 * pc = GSIZE_TO_POINTER (cpu_context->pc);
  guint64 number = cpu_context->x[8];

  return GUINT32_FROM_LE (pc[0]) == 0xd4000001 &&
      (number == SYS_read || number == SYS_futex);
#else
  return TRUE;
#endif
}

gboolean
gum_is_debugger_present (void)
{
#if defined (HAVE_WINDOWS)
  return IsDebuggerPresent ();
#elif defined (HAVE_DARWIN)
  int mib[4];
  struct kinfo_proc info;
  size_t size;

  info.kp_proc.p_flag = 0;
  mib[0] = CTL_KERN;
  mib[1] = KERN_PROC;
  mib[2] = KERN_PROC_PID;
  mib[3] = getpid ();

  size = sizeof (info);
  sysctl (mib, G_N_ELEMENTS (mib), &info, &size, NULL, 0);

  return (info.kp_proc.p_flag & P_TRACED) != 0;
#else
  /* FIXME */
  return FALSE;
#endif
}

#if defined (_MSC_VER)

guint8
gum_try_read_and_write_at (guint8 * a,
                           guint i,
                           gboolean * exception_raised_on_read,
                           gboolean * exception_raised_on_write)
{
  guint8 dummy_value_to_trick_optimizer = 0;

  if (exception_raised_on_read != NULL)
    *exception_raised_on_read = FALSE;
  if (exception_raised_on_write != NULL)
    *exception_raised_on_write = FALSE;

  __try
  {
    dummy_value_to_trick_optimizer = a[i];
  }
  __except (EXCEPTION_EXECUTE_HANDLER)
  {
    if (exception_raised_on_read != NULL)
      *exception_raised_on_read = TRUE;
  }

  __try
  {
    a[i] = 42;
  }
  __except (EXCEPTION_EXECUTE_HANDLER)
  {
    if (exception_raised_on_write != NULL)
      *exception_raised_on_write = TRUE;
  }

  return dummy_value_to_trick_optimizer;
}

#elif defined (HAVE_WINDOWS)

static WINAPI LONG on_exception (PEXCEPTION_POINTERS info);
static void recover_from_exception (void);

static jmp_buf gum_try_read_and_write_context;
static guint64 gum_temp_stack[512];

guint8
gum_try_read_and_write_at (guint8 * a,
                           guint i,
                           gboolean * exception_raised_on_read,
                           gboolean * exception_raised_on_write)
{
  guint8 dummy_value_to_trick_optimizer = 0;
  GumExceptor * exceptor;
  PVOID handler;

  if (exception_raised_on_read != NULL)
    *exception_raised_on_read = FALSE;
  if (exception_raised_on_write != NULL)
    *exception_raised_on_write = FALSE;

  exceptor = gum_exceptor_obtain ();

  handler = AddVectoredExceptionHandler (TRUE, on_exception);

  if (setjmp (gum_try_read_and_write_context) == 0)
  {
    dummy_value_to_trick_optimizer = a[i];
  }
  else
  {
    if (exception_raised_on_read != NULL)
      *exception_raised_on_read = TRUE;
  }

  if (setjmp (gum_try_read_and_write_context) == 0)
  {
    a[i] = 42;
  }
  else
  {
    if (exception_raised_on_write != NULL)
      *exception_raised_on_write = TRUE;
  }

  RemoveVectoredExceptionHandler (handler);

  g_object_unref (exceptor);

  return dummy_value_to_trick_optimizer;
}

static WINAPI LONG
on_exception (PEXCEPTION_POINTERS info)
{
# if GLIB_SIZEOF_VOID_P == 8
  info->ContextRecord->Rip = GPOINTER_TO_SIZE (recover_from_exception);
  info->ContextRecord->Rsp = GPOINTER_TO_SIZE (gum_temp_stack +
      G_N_ELEMENTS (gum_temp_stack));
# else
  info->ContextRecord->Eip = GPOINTER_TO_SIZE (recover_from_exception);
  info->ContextRecord->Esp = GPOINTER_TO_SIZE (gum_temp_stack +
      G_N_ELEMENTS (gum_temp_stack));
# endif
  return EXCEPTION_CONTINUE_EXECUTION;
}

static void
recover_from_exception (void)
{
  longjmp (gum_try_read_and_write_context, 1337);
}

#else

# ifdef HAVE_DARWIN
#  define GUM_SETJMP(env) setjmp (env)
#  define GUM_LONGJMP(env, val) longjmp (env, val)
   typedef jmp_buf gum_jmp_buf;
# else
#  define GUM_SETJMP(env) sigsetjmp (env, 1)
#  define GUM_LONGJMP(env, val) siglongjmp (env, val)
   typedef sigjmp_buf gum_jmp_buf;
# endif

static gum_jmp_buf gum_try_read_and_write_context;

static gboolean gum_test_on_signal (GumExceptionDetails * details,
    gpointer user_data);

guint8
gum_try_read_and_write_at (guint8 * a,
                           guint i,
                           gboolean * exception_raised_on_read,
                           gboolean * exception_raised_on_write)
{
  guint8 dummy_value_to_trick_optimizer = 0;
  GumExceptor * exceptor;

  if (exception_raised_on_read != NULL)
    *exception_raised_on_read = FALSE;
  if (exception_raised_on_write != NULL)
    *exception_raised_on_write = FALSE;

  exceptor = gum_exceptor_obtain ();
  gum_exceptor_add (exceptor, gum_test_on_signal, NULL);

# ifdef HAVE_ANDROID
  /* Work-around for Bionic bug up to and including Android L */
  sigset_t mask;

  sigprocmask (SIG_SETMASK, NULL, &mask);
# endif

  if (GUM_SETJMP (gum_try_read_and_write_context) == 0)
  {
    dummy_value_to_trick_optimizer = a[i];
  }
  else
  {
    if (exception_raised_on_read != NULL)
      *exception_raised_on_read = TRUE;
  }

# ifdef HAVE_ANDROID
  sigprocmask (SIG_SETMASK, &mask, NULL);
# endif

  if (GUM_SETJMP (gum_try_read_and_write_context) == 0)
  {
    a[i] = 42;
  }
  else
  {
    if (exception_raised_on_write != NULL)
      *exception_raised_on_write = TRUE;
  }

# ifdef HAVE_ANDROID
  sigprocmask (SIG_SETMASK, &mask, NULL);
# endif

  gum_exceptor_remove (exceptor, gum_test_on_signal, NULL);

  g_object_unref (exceptor);

  return dummy_value_to_trick_optimizer;
}

static gboolean
gum_test_on_signal (GumExceptionDetails * details,
                    gpointer user_data)
{
  GUM_LONGJMP (gum_try_read_and_write_context, 1337);
}

#endif

static gchar *
byte_array_to_hex_string (const guint8 * bytes,
                          guint length)
{
  GString * result;
  guint byte_idx;

  result = g_string_sized_new (length * 2 + length - 1);

  for (byte_idx = 0; byte_idx != length; byte_idx++)
  {
    if (byte_idx != 0)
      g_string_append_c (result, ' ');
    g_string_append_printf (result, "%02x", bytes[byte_idx]);
  }

  return g_string_free (result, FALSE);
}

static gchar *
byte_array_to_bin_string (const guint8 * bytes,
                          guint length)
{
  GString * result;
  guint byte_idx;

  result = g_string_sized_new (length * 9 + length * 2 - 2);

  for (byte_idx = 0; byte_idx != length; byte_idx++)
  {
    guint bit_idx;

    if (byte_idx != 0)
      g_string_append (result, "  ");

    for (bit_idx = 0; bit_idx != 8; bit_idx++)
    {
      gboolean bit_is_set;

      bit_is_set = (bytes[byte_idx] >> (7 - bit_idx)) & 1;

      if (bit_idx == 4)
        g_string_append_c (result, ' ');
      g_string_append_c (result, bit_is_set ? '1' : '0');
    }
  }

  return g_string_free (result, FALSE);
}

typedef struct _PrettifyState PrettifyState;

struct _PrettifyState
{
  GString * output_xml;
  guint indentation_level;
};

static gchar *
prettify_xml (const gchar * input_xml)
{
  PrettifyState state;
  GMarkupParser parser = { NULL, };
  GMarkupParseContext * context;

  state.output_xml = g_string_sized_new (80);
  state.indentation_level = 0;

  parser.start_element = on_start_element;
  parser.end_element = on_end_element;
  parser.text = on_text;

  context = g_markup_parse_context_new (&parser, 0, &state, NULL);
  g_markup_parse_context_parse (context, input_xml, strlen (input_xml), NULL);
  g_markup_parse_context_free (context);

  return g_string_free (state.output_xml, FALSE);
}

static void
on_start_element (GMarkupParseContext * context,
                  const gchar * element_name,
                  const gchar ** attribute_names,
                  const gchar ** attribute_values,
                  gpointer user_data,
                  GError ** error)
{
  PrettifyState * state = user_data;
  guint i;

  append_indent (state->output_xml, state->indentation_level);
  g_string_append_printf (state->output_xml, "<%s", element_name);

  for (i = 0; attribute_names[i] != NULL; i++)
  {
    g_string_append_printf (state->output_xml, " %s=\"%s\"",
        attribute_names[i], attribute_values[i]);
  }

  g_string_append (state->output_xml, ">\n");

  state->indentation_level++;
}

static void
on_end_element (GMarkupParseContext * context,
                const gchar * element_name,
                gpointer user_data,
                GError ** error)
{
  PrettifyState * state = user_data;

  state->indentation_level--;

  append_indent (state->output_xml, state->indentation_level);
  g_string_append_printf (state->output_xml, "</%s>\n", element_name);
}

static void
on_text (GMarkupParseContext * context,
         const gchar * text,
         gsize text_len,
         gpointer user_data,
         GError ** error)
{
  PrettifyState * state = user_data;

  if (text_len > 0)
  {
    append_indent (state->output_xml, state->indentation_level);
    g_string_append_len (state->output_xml, text, text_len);
    g_string_append_printf (state->output_xml, "\n");
  }
}

static gchar *
diff_line (const gchar * expected_line,
           const gchar * actual_line)
{
  GString * diff_str;
  guint diff_pos = 0;
  const gchar * expected = expected_line;
  const gchar * actual   = actual_line;

  if (strcmp (expected_line, actual_line) == 0)
    return g_strdup (actual_line);

  while (*expected != '\0' && *actual != '\0')
  {
    if (*expected != *actual)
    {
      diff_pos = expected - expected_line;
      break;
    }

    expected++;
    actual++;
  }

  diff_str = g_string_sized_new (80);
  g_string_append_c (diff_str, '\n');
  g_string_append_printf (diff_str, "%s  <-- Expected\n", expected_line);
  g_string_append_printf (diff_str, "%*s#\n", diff_pos, "");
  g_string_append_printf (diff_str, "%s  <-- Wrong\n", actual_line);

  return g_string_free (diff_str, FALSE);
}

static void
append_indent (GString * str,
               guint indent_level)
{
  guint i;

  for (i = 0; i < indent_level; i++)
    g_string_append (str, "  ");
}

void
gum_ensure_current_thread_is_named (const gchar * name)
{
  /*
   * On Linux g_thread_new() may not actually set the thread name, which is due
   * to GLib potentially having been prebuilt against an old libc. Therefore we
   * set the name manually using pthreads.
   */
#if defined (HAVE_LINUX) && defined (HAVE_PTHREAD_SETNAME_NP)
  pthread_setname_np (pthread_self (), name);
#endif
}

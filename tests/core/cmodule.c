/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "cmodule-fixture.c"

TESTLIST_BEGIN (cmodule)
  TESTENTRY (source_is_compiled_and_host_symbol_resolved)
  TESTENTRY (symbols_can_be_enumerated)
  TESTENTRY (compilation_error_is_reported)
  TESTENTRY (undefined_symbol_is_reported)
  TESTENTRY (string_literal_table_is_readable)
  TESTENTRY (function_pointer_table_is_relocated)
  TESTENTRY (module_spanning_many_pages_is_loaded)
#if GLIB_SIZEOF_VOID_P == 8
  TESTENTRY (far_symbol_is_resolved)
#endif
  TESTENTRY (mutable_globals_persist_across_calls)
  TESTENTRY (modules_have_distinct_globals)
  TESTENTRY (code_and_data_have_distinct_protections)
  TESTENTRY (structs_are_passed_by_value_to_module)
  TESTENTRY (structs_are_passed_by_value_to_host)
  TESTENTRY (narrow_integers_are_passed_to_module)
  TESTENTRY (narrow_integers_are_passed_to_host)
  TESTENTRY (module_callback_is_called_by_host)
  TESTENTRY (function_pointer_can_be_returned_through_plain_declarator)
  TESTENTRY (parenthesized_operand_can_have_its_address_taken)
  TESTENTRY (host_callback_is_called_by_module)
  TESTENTRY (large_struct_is_copied_and_zeroed)
#ifdef HAVE_CFABRIC
  if (GPOINTER_TO_UINT (fixture_data) == GUM_CMODULE_TOOLCHAIN_INTERNAL)
    TESTENTRY (atomic_builtins_are_supported)
#endif
  TESTENTRY (wide_integer_operations_match_host)
  TESTENTRY (floating_point_initializers_match_host)
  TESTENTRY (plain_char_matches_host)
  TESTENTRY (wide_string_literal_reaches_host)
  TESTENTRY (bit_fields_and_enums_are_shared_with_host)
  if (GPOINTER_TO_UINT (fixture_data) == GUM_CMODULE_TOOLCHAIN_INTERNAL)
    TESTENTRY (ptrauth_header_is_available)
#ifdef HAVE_PTRAUTH
  TESTENTRY (pointer_authentication_matches_host)
#endif
#if (defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 8 && \
     !defined (HAVE_WINDOWS) && !defined (HAVE_ANDROID)) || \
    (defined (HAVE_LINUX) && defined (HAVE_ARM64))
  TESTENTRY (long_double_arithmetic_is_supported)
#endif
#ifdef HAVE_WINDOWS
  TESTENTRY (declspec_annotations_are_accepted)
#endif
#if defined (HAVE_WINDOWS) && GLIB_SIZEOF_VOID_P == 8
  if (GPOINTER_TO_UINT (fixture_data) == GUM_CMODULE_TOOLCHAIN_INTERNAL)
  {
    TESTENTRY (calling_convention_annotations_are_accepted)
    TESTENTRY (function_table_is_registered_while_loaded)
# ifdef _MSC_VER
    TESTENTRY (exception_unwinds_through_module_frames)
# endif
    TESTENTRY (longjmp_unwinds_through_module_frames)
  }
#endif
  if (GPOINTER_TO_UINT (fixture_data) == GUM_CMODULE_TOOLCHAIN_EXTERNAL)
    TESTENTRY (prebuilt_binary_is_loaded)
TESTLIST_END ()

#define TEST_CMODULE_STRUCT_TYPES \
    "typedef struct { int a; int b; } Pair;\n" \
    "typedef struct { double x; double y; double z; } Vec3;\n" \
    "typedef struct { long long v[5]; } Big;\n"

#if defined (HAVE_WINDOWS) && GLIB_SIZEOF_VOID_P == 8

# define TEST_CMODULE_UNWIND_SOURCE \
    TEST_CMODULE_EXPORT_PREAMBLE \
    "extern void host_bail (int value);\n" \
    "static int depth;\n" \
    "static int nested (int value)\n" \
    "{\n" \
    "  volatile int scratch[32];\n" \
    "  int i;\n" \
    "  for (i = 0; i != 32; i++)\n" \
    "    scratch[i] = value + i;\n" \
    "  depth++;\n" \
    "  host_bail (scratch[31]);\n" \
    "  return scratch[0];\n" \
    "}\n" \
    "EXPORT int run (int value) { return nested (value * 2) + 1; }\n" \
    "EXPORT int get_depth (void) { return depth; }\n"

# define TEST_CMODULE_EXCEPTION_CODE 0xe0001337

#endif

#define TEST_CMODULE_LARGE_SIZE 4096

typedef struct _TestCModuleSymbolSearch TestCModuleSymbolSearch;
typedef struct _TestCModulePair TestCModulePair;
typedef struct _TestCModuleVec3 TestCModuleVec3;
typedef struct _TestCModuleBig TestCModuleBig;
typedef enum _TestCModuleColor TestCModuleColor;
typedef struct _TestCModuleFlags TestCModuleFlags;

struct _TestCModuleSymbolSearch
{
  const gchar * name;
  gpointer address;
};

struct _TestCModulePair
{
  gint a;
  gint b;
};

struct _TestCModuleVec3
{
  gdouble x;
  gdouble y;
  gdouble z;
};

struct _TestCModuleBig
{
  gint64 v[5];
};

enum _TestCModuleColor
{
  TEST_CMODULE_RED,
  TEST_CMODULE_GREEN = 5,
  TEST_CMODULE_BLUE = 200
};

struct _TestCModuleFlags
{
  unsigned int a : 3;
  int b : 5;
  unsigned int c : 12;
  TestCModuleColor color;
  unsigned char flag : 1;
  unsigned short d : 9;
};

static void test_cmodule_store_symbol (const GumCSymbolDetails * details,
    gpointer user_data);
static TestCModulePair test_cmodule_host_pair_swap (TestCModulePair p);
static TestCModuleVec3 test_cmodule_host_vec3_scale (TestCModuleVec3 v,
    gdouble f);
static TestCModuleBig test_cmodule_host_big_shift (TestCModuleBig b,
    gint64 delta);
static gint test_cmodule_host_widen_signed (gint8 c, gint16 s, gint i);
static guint test_cmodule_host_widen_unsigned (guint8 c, guint16 s, guint i);
static gint8 test_cmodule_host_narrow_char (gint x);
static guint16 test_cmodule_host_narrow_ushort (gint x);
static gint test_cmodule_host_subtract (gint a, gint b);
static char test_cmodule_host_char_echo (char c);
static gint test_cmodule_host_inspect_wide (const wchar_t * s);
static gint test_cmodule_flags_checksum (const TestCModuleFlags * f);
#if defined (HAVE_WINDOWS) && GLIB_SIZEOF_VOID_P == 8
static gint __stdcall test_cmodule_host_increment (gint x);
# ifdef _MSC_VER
static void test_cmodule_host_raise (gint value);
# endif
static void test_cmodule_host_jump (gint value);
#endif

static guint32 test_cmodule_wide_units[8];
#ifdef HAVE_WINDOWS
static gint test_cmodule_host_counter = 40;
#endif
#if defined (HAVE_WINDOWS) && GLIB_SIZEOF_VOID_P == 8
static jmp_buf test_cmodule_jump_target;
#endif

TESTCASE (source_is_compiled_and_host_symbol_resolved)
{
  int (* compute) (int x);

  if (!test_cmodule_fixture_build (fixture,
      TEST_CMODULE_EXPORT_PREAMBLE
      "extern int host_add (int a, int b);\n"
      "EXPORT int compute (int x) { return host_add (x, 7); }\n"))
  {
    return;
  }

  compute = gum_cmodule_find_symbol_by_name (fixture->cmodule, "compute");
  g_assert_nonnull (compute);
  g_assert_cmpint (compute (10), ==, 17);
}

TESTCASE (symbols_can_be_enumerated)
{
  TestCModuleSymbolSearch search;

  if (!test_cmodule_fixture_build (fixture,
      TEST_CMODULE_EXPORT_PREAMBLE
      "EXPORT int compute (int x) { return x + 1; }\n"))
  {
    return;
  }

  search.name = "compute";
  search.address = NULL;
  gum_cmodule_enumerate_symbols (fixture->cmodule, test_cmodule_store_symbol,
      &search);

  g_assert_nonnull (search.address);
  g_assert_true (search.address ==
      gum_cmodule_find_symbol_by_name (fixture->cmodule, "compute"));
}

TESTCASE (compilation_error_is_reported)
{
  const gchar * expected_message =
#ifdef HAVE_CFABRIC
      "Compilation failed: module.c:1: expected type specifier";
#else
      "Compilation failed: module.c:1: error: type defaults to int";
#endif
  GError * error = NULL;

  if (!test_cmodule_fixture_has_toolchain (fixture))
    return;

  fixture->cmodule = gum_cmodule_new ("this is not C", NULL,
      &fixture->options, &error);
  if (error == NULL)
    gum_cmodule_link (fixture->cmodule, &error);

  g_assert_nonnull (error);
  if (fixture->options.toolchain == GUM_CMODULE_TOOLCHAIN_INTERNAL)
    g_assert_cmpstr (error->message, ==, expected_message);
  else
    g_assert_true (g_str_has_prefix (error->message, "Compilation failed: "));
  g_error_free (error);
}

TESTCASE (undefined_symbol_is_reported)
{
  GError * error = NULL;

  if (!test_cmodule_fixture_has_toolchain (fixture))
    return;

  fixture->cmodule = gum_cmodule_new (
      TEST_CMODULE_EXPORT_PREAMBLE
      "extern int nope (void);\n"
      "EXPORT int f (void) { return nope (); }\n",
      NULL, &fixture->options, &error);
  if (error == NULL)
    gum_cmodule_link (fixture->cmodule, &error);

  g_assert_nonnull (error);
  g_assert_nonnull (strstr (error->message, "nope"));
  g_error_free (error);
}

TESTCASE (string_literal_table_is_readable)
{
  const char * (* name_of) (int i);

  if (!test_cmodule_fixture_build (fixture,
      TEST_CMODULE_EXPORT_PREAMBLE
      "static const char * const names[] = { \"zero\", \"one\", \"two\" };\n"
      "EXPORT const char * name_of (int i) { return names[i]; }\n"))
  {
    return;
  }

  name_of = gum_cmodule_find_symbol_by_name (fixture->cmodule, "name_of");
  g_assert_nonnull (name_of);
  g_assert_cmpstr (name_of (0), ==, "zero");
  g_assert_cmpstr (name_of (1), ==, "one");
  g_assert_cmpstr (name_of (2), ==, "two");
}

TESTCASE (function_pointer_table_is_relocated)
{
  int (* apply) (int i, int x);

  if (!test_cmodule_fixture_build (fixture,
      TEST_CMODULE_EXPORT_PREAMBLE
      "extern int host_add (int a, int b);\n"
      "static int square (int x) { return x * x; }\n"
      "static int negate (int x) { return -x; }\n"
      "static int add_seven (int x) { return host_add (x, 7); }\n"
      "static int (* const ops[]) (int) = { square, negate, add_seven };\n"
      "static int (* fallback_op) (int) = add_seven;\n"
      "EXPORT int apply (int i, int x)\n"
      "{\n"
      "  if (i < 0)\n"
      "    return fallback_op (x);\n"
      "  return ops[i] (x);\n"
      "}\n"))
  {
    return;
  }

  apply = gum_cmodule_find_symbol_by_name (fixture->cmodule, "apply");
  g_assert_nonnull (apply);
  g_assert_cmpint (apply (0, 7), ==, 49);
  g_assert_cmpint (apply (1, 7), ==, -7);
  g_assert_cmpint (apply (2, 7), ==, 14);
  g_assert_cmpint (apply (-1, 3), ==, 10);
}

TESTCASE (module_spanning_many_pages_is_loaded)
{
  const guint n_functions = 2000;
  const guint n_elements = 16384;
  GString * source;
  guint i;
  int (* call) (int i, int x);
  int (* read_element) (int i);

  source = g_string_new (TEST_CMODULE_EXPORT_PREAMBLE);
  for (i = 0; i != n_functions; i++)
  {
    g_string_append_printf (source,
        "static int f%u (int x) { return x * %u + %u; }\n", i, i, i % 7);
  }
  g_string_append (source, "static int (* const functions[]) (int) = {\n");
  for (i = 0; i != n_functions; i++)
    g_string_append_printf (source, "  f%u,\n", i);
  g_string_append (source, "};\n");
  g_string_append_printf (source,
      "static int elements[%u] = { 11, 22, 33 };\n"
      "static const int constants[%u] = { 44, 55, 66 };\n"
      "EXPORT int call (int i, int x) { return functions[i] (x); }\n"
      "EXPORT int read_element (int i) "
          "{ return elements[i] + constants[i]; }\n",
      n_elements, n_elements);

  if (!test_cmodule_fixture_build (fixture, source->str))
  {
    g_string_free (source, TRUE);
    return;
  }
  g_string_free (source, TRUE);

  g_assert_cmpuint (gum_cmodule_get_range (fixture->cmodule)->size, >,
      4 * gum_query_page_size ());

  call = gum_cmodule_find_symbol_by_name (fixture->cmodule, "call");
  read_element = gum_cmodule_find_symbol_by_name (fixture->cmodule,
      "read_element");

  g_assert_cmpint (call (0, 5), ==, 0);
  g_assert_cmpint (call (3, 5), ==, 18);
  g_assert_cmpint (call (n_functions - 1, 2), ==,
      (n_functions - 1) * 2 + ((n_functions - 1) % 7));

  g_assert_cmpint (read_element (0), ==, 55);
  g_assert_cmpint (read_element (2), ==, 99);
  g_assert_cmpint (read_element (n_elements - 1), ==, 0);
}

#if GLIB_SIZEOF_VOID_P == 8

TESTCASE (far_symbol_is_resolved)
{
  const GumAddress far_offset = G_GUINT64_CONSTANT (64) << 30;
  const GumAddress min_distance = G_GUINT64_CONSTANT (8) << 30;
  GError * error = NULL;
  GumCModule * probe;
  GumAddress probe_base, far_hint, base, far_address, distance;
  gsize page_size;
  gint * far_value;
  int (* bump_far) (int delta);

  if (!test_cmodule_fixture_has_toolchain (fixture))
    return;

  probe = gum_cmodule_new ("int nothing;\n", NULL, &fixture->options, &error);
  g_assert_no_error (error);
  gum_cmodule_link (probe, &error);
  g_assert_no_error (error);
  probe_base = gum_cmodule_get_range (probe)->base_address;
  far_hint = (probe_base > 2 * far_offset)
      ? probe_base - far_offset
      : probe_base + far_offset;

  page_size = gum_query_page_size ();
  far_value = gum_memory_allocate (GSIZE_TO_POINTER (far_hint), page_size,
      page_size, GUM_PAGE_RW);
  g_assert_nonnull (far_value);
  *far_value = 1300;

  fixture->cmodule = gum_cmodule_new (
      TEST_CMODULE_EXPORT_PREAMBLE
      "#ifdef _WIN32\n"
      "# define IMPORT __declspec (dllimport)\n"
      "#else\n"
      "# define IMPORT\n"
      "#endif\n"
      "extern IMPORT int far_value;\n"
      "EXPORT int bump_far (int delta)\n"
      "{\n"
      "  far_value += delta;\n"
      "  return far_value;\n"
      "}\n",
      NULL, &fixture->options, &error);
  g_assert_no_error (error);
  gum_cmodule_add_symbol (fixture->cmodule, "far_value", far_value);
  gum_cmodule_link (fixture->cmodule, &error);
  g_assert_no_error (error);

  base = gum_cmodule_get_range (fixture->cmodule)->base_address;
  far_address = GUM_ADDRESS (far_value);
  distance = (far_address > base) ? far_address - base : base - far_address;
  g_assert_cmpuint (distance, >, min_distance);

  bump_far = gum_cmodule_find_symbol_by_name (fixture->cmodule, "bump_far");
  g_assert_cmpint (bump_far (37), ==, 1337);
  g_assert_cmpint (*far_value, ==, 1337);

  gum_memory_free (far_value, page_size);
  g_object_unref (probe);
}

#endif

TESTCASE (mutable_globals_persist_across_calls)
{
  int (* bump) (void);
  int * counter;

  if (!test_cmodule_fixture_build (fixture,
      TEST_CMODULE_EXPORT_PREAMBLE
      "EXPORT int counter = 5;\n"
      "static int history[64];\n"
      "EXPORT int bump (void)\n"
      "{\n"
      "  static int calls;\n"
      "  calls++;\n"
      "  counter += 10;\n"
      "  history[calls] = counter;\n"
      "  return calls * 1000 + counter + history[calls - 1];\n"
      "}\n"))
  {
    return;
  }

  bump = gum_cmodule_find_symbol_by_name (fixture->cmodule, "bump");
  counter = gum_cmodule_find_symbol_by_name (fixture->cmodule, "counter");
  g_assert_nonnull (bump);
  g_assert_nonnull (counter);

  g_assert_cmpint (*counter, ==, 5);
  g_assert_cmpint (bump (), ==, 1015);
  g_assert_cmpint (bump (), ==, 2040);
  *counter = 100;
  g_assert_cmpint (bump (), ==, 3135);
  g_assert_cmpint (*counter, ==, 110);
}

TESTCASE (modules_have_distinct_globals)
{
  const gchar * source =
      TEST_CMODULE_EXPORT_PREAMBLE
      "EXPORT int shared = INITIAL_VALUE;\n"
      "EXPORT int get (void) { return shared; }\n"
      "EXPORT void set (int v) { shared = v; }\n";
  gchar * source_a, * source_b;
  GError * error = NULL;
  GumCModule * other;
  int (* get_a) (void), (* get_b) (void);
  void (* set_a) (int v);

  if (!test_cmodule_fixture_has_toolchain (fixture))
    return;

  source_a = g_strconcat ("#define INITIAL_VALUE 1\n", source, NULL);
  source_b = g_strconcat ("#define INITIAL_VALUE 2\n", source, NULL);

  fixture->cmodule = gum_cmodule_new (source_a, NULL, &fixture->options,
      &error);
  g_assert_no_error (error);
  gum_cmodule_link (fixture->cmodule, &error);
  g_assert_no_error (error);

  other = gum_cmodule_new (source_b, NULL, &fixture->options, &error);
  g_assert_no_error (error);
  gum_cmodule_link (other, &error);
  g_assert_no_error (error);

  get_a = gum_cmodule_find_symbol_by_name (fixture->cmodule, "get");
  set_a = gum_cmodule_find_symbol_by_name (fixture->cmodule, "set");
  get_b = gum_cmodule_find_symbol_by_name (other, "get");

  g_assert_cmpint (get_a (), ==, 1);
  g_assert_cmpint (get_b (), ==, 2);
  set_a (10);
  g_assert_cmpint (get_a (), ==, 10);
  g_assert_cmpint (get_b (), ==, 2);
  g_assert_true (gum_cmodule_find_symbol_by_name (fixture->cmodule, "shared")
      != gum_cmodule_find_symbol_by_name (other, "shared"));

  g_object_unref (other);
  g_free (source_b);
  g_free (source_a);
}

TESTCASE (code_and_data_have_distinct_protections)
{
  gpointer code, variable;
  GumPageProtection code_prot, variable_prot;

  if (!test_cmodule_fixture_build (fixture,
      TEST_CMODULE_EXPORT_PREAMBLE
      "EXPORT int counter;\n"
      "EXPORT void bump (void) { counter++; }\n"))
  {
    return;
  }

  code = gum_strip_code_pointer (
      gum_cmodule_find_symbol_by_name (fixture->cmodule, "bump"));
  variable = gum_cmodule_find_symbol_by_name (fixture->cmodule, "counter");

  g_assert_true (gum_memory_query_protection (code, &code_prot));
  g_assert_true (gum_memory_query_protection (variable, &variable_prot));

  g_assert_cmphex (code_prot & (GUM_PAGE_WRITE | GUM_PAGE_EXECUTE), ==,
      GUM_PAGE_EXECUTE);
  g_assert_cmphex (variable_prot & (GUM_PAGE_RW | GUM_PAGE_EXECUTE), ==,
      GUM_PAGE_RW);
}

TESTCASE (structs_are_passed_by_value_to_module)
{
  TestCModulePair (* pair_swap) (TestCModulePair p);
  TestCModuleVec3 (* vec3_scale) (TestCModuleVec3 v, gdouble f);
  TestCModuleBig (* big_shift) (TestCModuleBig b, gint64 delta);
  TestCModulePair pair = { 3, -4 };
  TestCModuleVec3 vec = { 1.5, -2.0, 0.25 };
  TestCModuleBig big = { { 1, 2, 3, 4, 5 } };
  TestCModulePair swapped;
  TestCModuleVec3 scaled;
  TestCModuleBig shifted;

  if (!test_cmodule_fixture_build (fixture,
      TEST_CMODULE_EXPORT_PREAMBLE
      TEST_CMODULE_STRUCT_TYPES
      "EXPORT Pair pair_swap (Pair p)\n"
      "{\n"
      "  Pair r = { p.b, p.a };\n"
      "  return r;\n"
      "}\n"
      "EXPORT Vec3 vec3_scale (Vec3 v, double f)\n"
      "{\n"
      "  Vec3 r = { v.x * f, v.y * f, v.z * f };\n"
      "  return r;\n"
      "}\n"
      "EXPORT Big big_shift (Big b, long long delta)\n"
      "{\n"
      "  int i;\n"
      "  for (i = 0; i != 5; i++)\n"
      "    b.v[i] += delta * (i + 1);\n"
      "  return b;\n"
      "}\n"))
  {
    return;
  }

  pair_swap = gum_cmodule_find_symbol_by_name (fixture->cmodule, "pair_swap");
  vec3_scale = gum_cmodule_find_symbol_by_name (fixture->cmodule,
      "vec3_scale");
  big_shift = gum_cmodule_find_symbol_by_name (fixture->cmodule, "big_shift");

  swapped = pair_swap (pair);
  g_assert_cmpint (swapped.a, ==, -4);
  g_assert_cmpint (swapped.b, ==, 3);

  scaled = vec3_scale (vec, 2.0);
  g_assert_cmpfloat (scaled.x, ==, 3.0);
  g_assert_cmpfloat (scaled.y, ==, -4.0);
  g_assert_cmpfloat (scaled.z, ==, 0.5);

  shifted = big_shift (big, -10);
  g_assert_cmpint (shifted.v[0], ==, -9);
  g_assert_cmpint (shifted.v[1], ==, -18);
  g_assert_cmpint (shifted.v[2], ==, -27);
  g_assert_cmpint (shifted.v[3], ==, -36);
  g_assert_cmpint (shifted.v[4], ==, -45);
  g_assert_cmpint (big.v[0], ==, 1);
}

TESTCASE (structs_are_passed_by_value_to_host)
{
  const TestCModuleSymbol symbols[] = {
    { "host_pair_swap", test_cmodule_host_pair_swap },
    { "host_vec3_scale", test_cmodule_host_vec3_scale },
    { "host_big_shift", test_cmodule_host_big_shift },
  };
  int (* check_pair) (int a, int b);
  int (* check_vec3) (double x);
  int (* check_big) (long long first);

  if (!test_cmodule_fixture_build_with_symbols (fixture,
      TEST_CMODULE_EXPORT_PREAMBLE
      TEST_CMODULE_STRUCT_TYPES
      "extern Pair host_pair_swap (Pair p);\n"
      "extern Vec3 host_vec3_scale (Vec3 v, double f);\n"
      "extern Big host_big_shift (Big b, long long delta);\n"
      "EXPORT int check_pair (int a, int b)\n"
      "{\n"
      "  Pair p = { a, b };\n"
      "  Pair r = host_pair_swap (p);\n"
      "  return r.a * 100 + r.b;\n"
      "}\n"
      "EXPORT int check_vec3 (double x)\n"
      "{\n"
      "  Vec3 v = { x, x + 1.0, x + 2.0 };\n"
      "  Vec3 r = host_vec3_scale (v, 4.0);\n"
      "  return (int) (r.x * 1000000 + r.y * 1000 + r.z);\n"
      "}\n"
      "EXPORT int check_big (long long first)\n"
      "{\n"
      "  Big b = { { first, first + 1, first + 2, first + 3, first + 4 } };\n"
      "  Big r = host_big_shift (b, 100);\n"
      "  return (int) (r.v[0] + r.v[1] + r.v[2] + r.v[3] + r.v[4]);\n"
      "}\n",
      symbols, G_N_ELEMENTS (symbols)))
  {
    return;
  }

  check_pair = gum_cmodule_find_symbol_by_name (fixture->cmodule,
      "check_pair");
  check_vec3 = gum_cmodule_find_symbol_by_name (fixture->cmodule,
      "check_vec3");
  check_big = gum_cmodule_find_symbol_by_name (fixture->cmodule, "check_big");

  g_assert_cmpint (check_pair (7, -2), ==, -193);
  g_assert_cmpint (check_vec3 (1.0), ==, 4008012);
  g_assert_cmpint (check_big (-3), ==, 1495);
}

TESTCASE (narrow_integers_are_passed_to_module)
{
  gint (* widen_signed) (gint8 c, gint16 s, gint i);
  guint (* widen_unsigned) (guint8 c, guint16 s, guint i);
  gint8 (* narrow_char) (gint x);
  guint16 (* narrow_ushort) (gint x);
  gint16 (* negate_short) (gint16 s);

  if (!test_cmodule_fixture_build (fixture,
      TEST_CMODULE_EXPORT_PREAMBLE
      "EXPORT int widen_signed (signed char c, short s, int i)\n"
      "{\n"
      "  return c * 1000000 + s * 1000 + i;\n"
      "}\n"
      "EXPORT unsigned int widen_unsigned (unsigned char c, "
          "unsigned short s, unsigned int i)\n"
      "{\n"
      "  return c * 100000u + s + i;\n"
      "}\n"
      "EXPORT signed char narrow_char (int x) { return (signed char) x; }\n"
      "EXPORT unsigned short narrow_ushort (int x)\n"
      "{\n"
      "  return (unsigned short) x;\n"
      "}\n"
      "EXPORT short negate_short (short s) { return -s; }\n"))
  {
    return;
  }

  widen_signed = gum_cmodule_find_symbol_by_name (fixture->cmodule,
      "widen_signed");
  widen_unsigned = gum_cmodule_find_symbol_by_name (fixture->cmodule,
      "widen_unsigned");
  narrow_char = gum_cmodule_find_symbol_by_name (fixture->cmodule,
      "narrow_char");
  narrow_ushort = gum_cmodule_find_symbol_by_name (fixture->cmodule,
      "narrow_ushort");
  negate_short = gum_cmodule_find_symbol_by_name (fixture->cmodule,
      "negate_short");

  g_assert_cmpint (widen_signed (-5, -300, -7), ==, -5300007);
  g_assert_cmpint (widen_signed (127, 32767, -1), ==, 159766999);
  g_assert_cmpuint (widen_unsigned (200, 60000, 4000000000U), ==,
      4020060000U);
  g_assert_cmpint (narrow_char (0x1ff80), ==, -128);
  g_assert_cmpint (narrow_char (-1), ==, -1);
  g_assert_cmpuint (narrow_ushort (-1), ==, 65535);
  g_assert_cmpint (negate_short (-32767), ==, 32767);
  g_assert_cmpint (negate_short (12), ==, -12);
}

TESTCASE (narrow_integers_are_passed_to_host)
{
  const TestCModuleSymbol symbols[] = {
    { "host_widen_signed", test_cmodule_host_widen_signed },
    { "host_widen_unsigned", test_cmodule_host_widen_unsigned },
    { "host_narrow_char", test_cmodule_host_narrow_char },
    { "host_narrow_ushort", test_cmodule_host_narrow_ushort },
  };
  int (* widen_signed) (int base);
  unsigned int (* widen_unsigned) (int base);
  int (* narrow_char) (int x);
  int (* narrow_ushort) (int x);

  if (!test_cmodule_fixture_build_with_symbols (fixture,
      TEST_CMODULE_EXPORT_PREAMBLE
      "extern int host_widen_signed (signed char c, short s, int i);\n"
      "extern unsigned int host_widen_unsigned (unsigned char c, "
          "unsigned short s, unsigned int i);\n"
      "extern signed char host_narrow_char (int x);\n"
      "extern unsigned short host_narrow_ushort (int x);\n"
      "EXPORT int widen_signed (int base)\n"
      "{\n"
      "  return host_widen_signed (base - 5, base - 300, base - 7);\n"
      "}\n"
      "EXPORT unsigned int widen_unsigned (int base)\n"
      "{\n"
      "  return host_widen_unsigned (base + 200, base + 60000, "
          "base + 4000000000u);\n"
      "}\n"
      "EXPORT int narrow_char (int x) { return host_narrow_char (x); }\n"
      "EXPORT int narrow_ushort (int x) { return host_narrow_ushort (x); }\n",
      symbols, G_N_ELEMENTS (symbols)))
  {
    return;
  }

  widen_signed = gum_cmodule_find_symbol_by_name (fixture->cmodule,
      "widen_signed");
  widen_unsigned = gum_cmodule_find_symbol_by_name (fixture->cmodule,
      "widen_unsigned");
  narrow_char = gum_cmodule_find_symbol_by_name (fixture->cmodule,
      "narrow_char");
  narrow_ushort = gum_cmodule_find_symbol_by_name (fixture->cmodule,
      "narrow_ushort");

  g_assert_cmpint (widen_signed (0), ==, -5300007);
  g_assert_cmpint (widen_signed (-256), ==, -5556263);
  g_assert_cmpuint (widen_unsigned (0), ==, 4020060000U);
  g_assert_cmpint (narrow_char (0x1ff80), ==, -128);
  g_assert_cmpint (narrow_char (-1), ==, -1);
  g_assert_cmpint (narrow_ushort (-1), ==, 65535);
  g_assert_cmpint (narrow_ushort (0x12345), ==, 0x2345);
}

TESTCASE (module_callback_is_called_by_host)
{
  gint (* (* get_callback) (gint i)) (gint x);

  if (!test_cmodule_fixture_build (fixture,
      TEST_CMODULE_EXPORT_PREAMBLE
      "typedef int (* Callback) (int x);\n"
      "static int square (int x) { return x * x; }\n"
      "static int negate (int x) { return -x; }\n"
      "static const Callback callbacks[] = { square, negate };\n"
      "EXPORT Callback get_callback (int i) { return callbacks[i]; }\n"))
  {
    return;
  }

  get_callback = gum_cmodule_find_symbol_by_name (fixture->cmodule,
      "get_callback");

  g_assert_cmpint (get_callback (0) (9), ==, 81);
  g_assert_cmpint (get_callback (1) (9), ==, -9);
}

TESTCASE (function_pointer_can_be_returned_through_plain_declarator)
{
  gint (* (* pick) (gint i)) (gint a, gint b);

  if (!test_cmodule_fixture_build (fixture,
      TEST_CMODULE_EXPORT_PREAMBLE
      "static int add (int a, int b) { return a + b; }\n"
      "static int mul (int a, int b) { return a * b; }\n"
      "EXPORT int (* pick (int i)) (int a, int b)\n"
      "{\n"
      "  return (i == 0) ? add : mul;\n"
      "}\n"))
  {
    return;
  }

  pick = gum_cmodule_find_symbol_by_name (fixture->cmodule, "pick");

  g_assert_cmpint (pick (0) (6, 7), ==, 13);
  g_assert_cmpint (pick (1) (6, 7), ==, 42);
}

TESTCASE (parenthesized_operand_can_have_its_address_taken)
{
  gint (* sum) (gint a, gint b);

  if (!test_cmodule_fixture_build (fixture,
      TEST_CMODULE_EXPORT_PREAMBLE
      "#define append_val(a, v) append_vals (a, &(v), 1)\n"
      "struct pair { int first; int second; };\n"
      "static int values[4];\n"
      "static int count;\n"
      "static void append_vals (int * a, const int * v, int n)\n"
      "{\n"
      "  while (n-- != 0)\n"
      "    a[count++] = *v++;\n"
      "}\n"
      "EXPORT int sum (int a, int b)\n"
      "{\n"
      "  struct pair p = { a, b };\n"
      "  int total = 0;\n"
      "  int i;\n"
      "  count = 0;\n"
      "  append_val (values, a);\n"
      "  append_val (values, p.second);\n"
      "  append_val (values, values[0]);\n"
      "  for (i = 0; i != count; i++)\n"
      "    total += *(&(values[i]));\n"
      "  return total;\n"
      "}\n"))
  {
    return;
  }

  sum = gum_cmodule_find_symbol_by_name (fixture->cmodule, "sum");

  g_assert_cmpint (sum (3, 4), ==, 10);
}

TESTCASE (host_callback_is_called_by_module)
{
  gint (* apply) (gint (* callback) (gint a, gint b), gint x);
  void (* store) (gint (* callback) (gint a, gint b));
  gint (* apply_stored) (gint x);

  if (!test_cmodule_fixture_build (fixture,
      TEST_CMODULE_EXPORT_PREAMBLE
      "static int (* stored) (int a, int b);\n"
      "EXPORT int apply (int (* callback) (int a, int b), int x)\n"
      "{\n"
      "  return callback (x, 3) + 1;\n"
      "}\n"
      "EXPORT void store (int (* callback) (int a, int b))\n"
      "{\n"
      "  stored = callback;\n"
      "}\n"
      "EXPORT int apply_stored (int x) { return stored (100, x); }\n"))
  {
    return;
  }

  apply = gum_cmodule_find_symbol_by_name (fixture->cmodule, "apply");
  store = gum_cmodule_find_symbol_by_name (fixture->cmodule, "store");
  apply_stored = gum_cmodule_find_symbol_by_name (fixture->cmodule,
      "apply_stored");

  g_assert_cmpint (apply (test_cmodule_host_subtract, 10), ==, 8);
  store (test_cmodule_host_subtract);
  g_assert_cmpint (apply_stored (58), ==, 42);
}

TESTCASE (large_struct_is_copied_and_zeroed)
{
  void (* copy) (guint32 * dst, const guint32 * src);
  void (* clear) (guint32 * dst);
  guint32 * source, * destination;
  guint i;

  if (!test_cmodule_fixture_build (fixture,
      TEST_CMODULE_EXPORT_PREAMBLE
      "typedef struct { unsigned int v[4096]; } Large;\n"
      "EXPORT void copy (Large * dst, const Large * src)\n"
      "{\n"
      "  Large tmp = *src;\n"
      "  tmp.v[4095]++;\n"
      "  *dst = tmp;\n"
      "}\n"
      "EXPORT void clear (Large * dst)\n"
      "{\n"
      "  Large zero = { { 0 } };\n"
      "  zero.v[1] = 7;\n"
      "  *dst = zero;\n"
      "}\n"))
  {
    return;
  }

  copy = gum_cmodule_find_symbol_by_name (fixture->cmodule, "copy");
  clear = gum_cmodule_find_symbol_by_name (fixture->cmodule, "clear");

  source = g_new (guint32, TEST_CMODULE_LARGE_SIZE);
  destination = g_new (guint32, TEST_CMODULE_LARGE_SIZE);
  for (i = 0; i != TEST_CMODULE_LARGE_SIZE; i++)
  {
    source[i] = i * 3 + 1;
    destination[i] = 0xaaaaaaaa;
  }

  copy (destination, source);
  for (i = 0; i != TEST_CMODULE_LARGE_SIZE - 1; i++)
    g_assert_cmpuint (destination[i], ==, i * 3 + 1);
  g_assert_cmpuint (destination[i], ==, i * 3 + 2);

  clear (destination);
  for (i = 0; i != TEST_CMODULE_LARGE_SIZE; i++)
    g_assert_cmpuint (destination[i], ==, (i == 1) ? 7 : 0);

  g_free (destination);
  g_free (source);
}

TESTCASE (atomic_builtins_are_supported)
{
  int (* bump) (void);
  unsigned char (* set_bits) (unsigned char * flags, unsigned char bits);
  long long (* swap) (long long * slot, long long value);
  guint8 flags[3] = { 0xa5, 0x01, 0x5a };
  long long slot = G_GINT64_CONSTANT (0x123456789);

  if (!test_cmodule_fixture_build (fixture,
      TEST_CMODULE_EXPORT_PREAMBLE
      "#include <stdatomic.h>\n"
      "static _Atomic int counter = 40;\n"
      "EXPORT int bump (void)\n"
      "{\n"
      "  atomic_fetch_add (&counter, 2);\n"
      "  return atomic_load (&counter);\n"
      "}\n"
      "EXPORT unsigned char set_bits (unsigned char * flags,\n"
      "    unsigned char bits)\n"
      "{\n"
      "  return __atomic_fetch_or (flags, bits, __ATOMIC_SEQ_CST);\n"
      "}\n"
      "EXPORT long long swap (long long * slot, long long value)\n"
      "{\n"
      "  return __atomic_exchange_n (slot, value, __ATOMIC_SEQ_CST);\n"
      "}\n"))
  {
    return;
  }

  bump = gum_cmodule_find_symbol_by_name (fixture->cmodule, "bump");
  set_bits = gum_cmodule_find_symbol_by_name (fixture->cmodule, "set_bits");
  swap = gum_cmodule_find_symbol_by_name (fixture->cmodule, "swap");

  g_assert_cmpint (bump (), ==, 42);
  g_assert_cmpint (bump (), ==, 44);

  g_assert_cmphex (set_bits (&flags[1], 0x80), ==, 0x01);
  g_assert_cmphex (flags[0], ==, 0xa5);
  g_assert_cmphex (flags[1], ==, 0x81);
  g_assert_cmphex (flags[2], ==, 0x5a);

  g_assert_cmpint (swap (&slot, -1), ==, G_GINT64_CONSTANT (0x123456789));
  g_assert_cmpint (slot, ==, -1);
}

TESTCASE (wide_integer_operations_match_host)
{
  double (* u64_to_double) (guint64 value);
  float (* u64_to_float) (guint64 value);
  guint64 (* double_to_u64) (double value);
  guint64 (* float_to_u64) (float value);
  gint64 (* double_to_s64) (double value);
  gint64 (* float_to_s64) (float value);
  guint64 (* udivmod) (guint64 a, guint64 b);
  gint64 (* sdivmod) (gint64 a, gint64 b);
  guint64 (* shifts) (guint64 value, int n);
  guint64 big, ubig, divisor;
  gint64 dividend, sdivisor;

  if (!test_cmodule_fixture_build (fixture,
      TEST_CMODULE_EXPORT_PREAMBLE
      "typedef unsigned long long u64;\n"
      "typedef long long s64;\n"
      "EXPORT double u64_to_double (u64 value) { return value; }\n"
      "EXPORT float u64_to_float (u64 value) { return value; }\n"
      "EXPORT u64 double_to_u64 (double value) { return value; }\n"
      "EXPORT u64 float_to_u64 (float value) { return value; }\n"
      "EXPORT s64 double_to_s64 (double value) { return value; }\n"
      "EXPORT s64 float_to_s64 (float value) { return value; }\n"
      "EXPORT u64 udivmod (u64 a, u64 b) { return a / b * 1000 + a % b; }\n"
      "EXPORT s64 sdivmod (s64 a, s64 b) { return a / b * 1000 + a % b; }\n"
      "EXPORT u64 shifts (u64 value, int n)\n"
      "{\n"
      "  return (value << n) ^ (value >> n) ^ (u64) ((s64) value >> n);\n"
      "}\n"))
  {
    return;
  }

  u64_to_double = gum_cmodule_find_symbol_by_name (fixture->cmodule,
      "u64_to_double");
  u64_to_float = gum_cmodule_find_symbol_by_name (fixture->cmodule,
      "u64_to_float");
  double_to_u64 = gum_cmodule_find_symbol_by_name (fixture->cmodule,
      "double_to_u64");
  float_to_u64 = gum_cmodule_find_symbol_by_name (fixture->cmodule,
      "float_to_u64");
  double_to_s64 = gum_cmodule_find_symbol_by_name (fixture->cmodule,
      "double_to_s64");
  float_to_s64 = gum_cmodule_find_symbol_by_name (fixture->cmodule,
      "float_to_s64");
  udivmod = gum_cmodule_find_symbol_by_name (fixture->cmodule, "udivmod");
  sdivmod = gum_cmodule_find_symbol_by_name (fixture->cmodule, "sdivmod");
  shifts = gum_cmodule_find_symbol_by_name (fixture->cmodule, "shifts");

  big = G_GUINT64_CONSTANT (0xf000000000000800);
  g_assert_true (u64_to_double (big) == 17293822569102706688.0);
  g_assert_true (u64_to_float (big) == 17293822569102704640.0f);

  ubig = G_GUINT64_CONSTANT (0xc000000000000000);
  g_assert_cmphex (double_to_u64 (13835058055282163712.0), ==, ubig);
  g_assert_cmphex (float_to_u64 (13835058055282163712.0f), ==, ubig);
  g_assert_cmphex (double_to_u64 (u64_to_double (big)), ==,
      G_GUINT64_CONSTANT (0xf000000000000800));
  g_assert_cmphex (float_to_u64 (u64_to_float (big)), ==,
      G_GUINT64_CONSTANT (0xf000000000000000));

  g_assert_cmpint (double_to_s64 (-12345678901.75), ==,
      G_GINT64_CONSTANT (-12345678901));
  g_assert_cmpint (float_to_s64 (-1.5e18f), ==,
      G_GINT64_CONSTANT (-1499999942100385792));

  divisor = G_GUINT64_CONSTANT (0x100000007);
  g_assert_cmphex (udivmod (ubig, divisor), ==,
      ubig / divisor * 1000 + ubig % divisor);
  dividend = G_GINT64_CONSTANT (-0x123456789abcdef);
  sdivisor = G_GINT64_CONSTANT (0x12345678);
  g_assert_cmpint (sdivmod (dividend, sdivisor), ==,
      dividend / sdivisor * 1000 + dividend % sdivisor);
  g_assert_cmphex (shifts (big, 37), ==,
      (big << 37) ^ (big >> 37) ^ (guint64) ((gint64) big >> 37));
}

TESTCASE (floating_point_initializers_match_host)
{
  const double expected_doubles[] = {
    (double) 1.5,
    3 / 2.0,
    1.5 + 1,
    (double) 0xffffffffffffffffULL,
    (double) 0x8000000000000001ULL,
    (double) -7 / 4,
    1e300 * 1e-10,
  };
  const float expected_floats[] = {
    (float) 0.25,
    3 / 2.0f,
    1.5f + 1,
    (float) 0xffffffffffffffffULL,
    (float) 1.1,
    (float) (1.0 / 3),
  };
  double * doubles;
  float * floats;
  double (* get_scaled) (void);
  guint i;

  if (!test_cmodule_fixture_build (fixture,
      TEST_CMODULE_EXPORT_PREAMBLE
      "EXPORT double doubles[] = {\n"
      "  (double) 1.5,\n"
      "  3 / 2.0,\n"
      "  1.5 + 1,\n"
      "  (double) 0xffffffffffffffffULL,\n"
      "  (double) 0x8000000000000001ULL,\n"
      "  (double) -7 / 4,\n"
      "  1e300 * 1e-10,\n"
      "};\n"
      "EXPORT float floats[] = {\n"
      "  (float) 0.25,\n"
      "  3 / 2.0f,\n"
      "  1.5f + 1,\n"
      "  (float) 0xffffffffffffffffULL,\n"
      "  (float) 1.1,\n"
      "  (float) (1.0 / 3),\n"
      "};\n"
      "static double scale = (double) 1.5;\n"
      "EXPORT double get_scaled (void) { return scale * 2; }\n"))
  {
    return;
  }

  doubles = gum_cmodule_find_symbol_by_name (fixture->cmodule, "doubles");
  floats = gum_cmodule_find_symbol_by_name (fixture->cmodule, "floats");
  get_scaled = gum_cmodule_find_symbol_by_name (fixture->cmodule,
      "get_scaled");

  for (i = 0; i != G_N_ELEMENTS (expected_doubles); i++)
    g_assert_cmpfloat (doubles[i], ==, expected_doubles[i]);
  for (i = 0; i != G_N_ELEMENTS (expected_floats); i++)
    g_assert_cmpfloat (floats[i], ==, expected_floats[i]);
  g_assert_cmpfloat (get_scaled (), ==, 3.0);
}

TESTCASE (plain_char_matches_host)
{
  const TestCModuleSymbol symbols[] = {
    { "host_char_echo", test_cmodule_host_char_echo },
  };
  int (* is_negative) (char c);
  int (* widen) (char c);
  int (* echo_is_negative) (int value);
  int (* echo_widened) (int value);
  gint value;

  if (!test_cmodule_fixture_build_with_symbols (fixture,
      TEST_CMODULE_EXPORT_PREAMBLE
      "extern char host_char_echo (char c);\n"
      "EXPORT int is_negative (char c) { return c < 0; }\n"
      "EXPORT int widen (char c) { return c; }\n"
      "EXPORT int echo_is_negative (int value)\n"
      "{\n"
      "  return host_char_echo ((char) value) < 0;\n"
      "}\n"
      "EXPORT int echo_widened (int value)\n"
      "{\n"
      "  return host_char_echo ((char) value);\n"
      "}\n",
      symbols, G_N_ELEMENTS (symbols)))
  {
    return;
  }

  is_negative = gum_cmodule_find_symbol_by_name (fixture->cmodule,
      "is_negative");
  widen = gum_cmodule_find_symbol_by_name (fixture->cmodule, "widen");
  echo_is_negative = gum_cmodule_find_symbol_by_name (fixture->cmodule,
      "echo_is_negative");
  echo_widened = gum_cmodule_find_symbol_by_name (fixture->cmodule,
      "echo_widened");

  for (value = 0x80; value != 0x100; value++)
  {
    char c = (char) value;

    g_assert_cmpint (is_negative (c), ==, (int) c < 0);
    g_assert_cmpint (widen (c), ==, c);
    g_assert_cmpint (echo_is_negative (value), ==, (int) c < 0);
    g_assert_cmpint (echo_widened (value), ==, c);
  }
}

TESTCASE (wide_string_literal_reaches_host)
{
  const TestCModuleSymbol symbols[] = {
    { "host_inspect_wide", test_cmodule_host_inspect_wide },
  };
  int (* inspect) (void);

  if (!test_cmodule_fixture_build_with_symbols (fixture,
      TEST_CMODULE_EXPORT_PREAMBLE
      "#include <stddef.h>\n"
      "extern int host_inspect_wide (const wchar_t * s);\n"
      "EXPORT int inspect (void)\n"
      "{\n"
      "  return host_inspect_wide (\n"
      "      L\"h\xc3\xa6\xe2\x82\xac\xf0\x9f\x98\x80y\");\n"
      "}\n",
      symbols, G_N_ELEMENTS (symbols)))
  {
    return;
  }

  inspect = gum_cmodule_find_symbol_by_name (fixture->cmodule, "inspect");

#ifdef HAVE_WINDOWS
  g_assert_cmpint (inspect (), ==, 6);
  g_assert_cmphex (test_cmodule_wide_units[0], ==, 'h');
  g_assert_cmphex (test_cmodule_wide_units[1], ==, 0xe6);
  g_assert_cmphex (test_cmodule_wide_units[2], ==, 0x20ac);
  g_assert_cmphex (test_cmodule_wide_units[3], ==, 0xd83d);
  g_assert_cmphex (test_cmodule_wide_units[4], ==, 0xde00);
  g_assert_cmphex (test_cmodule_wide_units[5], ==, 'y');
#else
  g_assert_cmpint (inspect (), ==, 5);
  g_assert_cmphex (test_cmodule_wide_units[0], ==, 'h');
  g_assert_cmphex (test_cmodule_wide_units[1], ==, 0xe6);
  g_assert_cmphex (test_cmodule_wide_units[2], ==, 0x20ac);
  g_assert_cmphex (test_cmodule_wide_units[3], ==, 0x1f600);
  g_assert_cmphex (test_cmodule_wide_units[4], ==, 'y');
#endif
}

TESTCASE (bit_fields_and_enums_are_shared_with_host)
{
  int (* get_size) (void);
  int (* enum_is_signed) (void);
  void (* update) (TestCModuleFlags * f);
  int (* checksum) (const TestCModuleFlags * f);
  volatile TestCModuleColor negative_color = (TestCModuleColor) -1;
  TestCModuleFlags f;

  if (!test_cmodule_fixture_build (fixture,
      TEST_CMODULE_EXPORT_PREAMBLE
      "typedef enum { RED, GREEN = 5, BLUE = 200 } Color;\n"
      "typedef struct\n"
      "{\n"
      "  unsigned int a : 3;\n"
      "  int b : 5;\n"
      "  unsigned int c : 12;\n"
      "  Color color;\n"
      "  unsigned char flag : 1;\n"
      "  unsigned short d : 9;\n"
      "} Flags;\n"
      "EXPORT int get_size (void) { return sizeof (Flags); }\n"
      "EXPORT int enum_is_signed (void)\n"
      "{\n"
      "  volatile Color c = (Color) -1;\n"
      "  return c < 0;\n"
      "}\n"
      "EXPORT void update (Flags * f)\n"
      "{\n"
      "  f->a++;\n"
      "  f->b -= 3;\n"
      "  f->c = f->c * 2 + 1;\n"
      "  f->color = (f->color == GREEN) ? BLUE : GREEN;\n"
      "  f->flag = !f->flag;\n"
      "  f->d += 100;\n"
      "}\n"
      "EXPORT int checksum (const Flags * f)\n"
      "{\n"
      "  return f->a * 1000000 + f->b * 100000 + f->c * 10 + f->color\n"
      "      + f->flag * 7 + f->d * 3;\n"
      "}\n"))
  {
    return;
  }

  get_size = gum_cmodule_find_symbol_by_name (fixture->cmodule, "get_size");
  enum_is_signed = gum_cmodule_find_symbol_by_name (fixture->cmodule,
      "enum_is_signed");
  update = gum_cmodule_find_symbol_by_name (fixture->cmodule, "update");
  checksum = gum_cmodule_find_symbol_by_name (fixture->cmodule, "checksum");

  g_assert_cmpint (get_size (), ==, sizeof (TestCModuleFlags));
  g_assert_cmpint (enum_is_signed (), ==, negative_color < 0);

  memset (&f, 0, sizeof (f));
  f.a = 5;
  f.b = -7;
  f.c = 1000;
  f.color = TEST_CMODULE_GREEN;
  f.flag = 0;
  f.d = 300;
  update (&f);
  g_assert_cmpuint (f.a, ==, 6);
  g_assert_cmpint (f.b, ==, -10);
  g_assert_cmpuint (f.c, ==, 2001);
  g_assert_cmpint (f.color, ==, TEST_CMODULE_BLUE);
  g_assert_cmpuint (f.flag, ==, 1);
  g_assert_cmpuint (f.d, ==, 400);

  f.a = 1;
  f.b = -16;
  f.c = 4095;
  f.color = TEST_CMODULE_GREEN;
  f.flag = 0;
  f.d = 511;
  g_assert_cmpint (checksum (&f), ==, test_cmodule_flags_checksum (&f));
}

TESTCASE (ptrauth_header_is_available)
{
  gint (* (* resign) (gint (* callback) (gint a, gint b))) (gint a, gint b);
  gint (* callback) (gint a, gint b);

  if (!test_cmodule_fixture_build (fixture,
      TEST_CMODULE_EXPORT_PREAMBLE
      "#include <ptrauth.h>\n"
      "typedef int (* Callback) (int a, int b);\n"
      "EXPORT Callback resign (Callback callback)\n"
      "{\n"
      "  void * raw = ptrauth_strip ((void *) callback,\n"
      "      ptrauth_key_function_pointer);\n"
      "  return (Callback) ptrauth_sign_unauthenticated (raw,\n"
      "      ptrauth_key_function_pointer, 0);\n"
      "}\n"))
  {
    return;
  }

  resign = gum_cmodule_find_symbol_by_name (fixture->cmodule, "resign");

  callback = resign (test_cmodule_host_subtract);
  g_assert_cmpint (callback (10, 3), ==, 7);
}

#ifdef HAVE_PTRAUTH

TESTCASE (pointer_authentication_matches_host)
{
  gpointer (* sign_data) (gpointer value, gpointer storage);
  gpointer (* auth_data) (gpointer value, gpointer storage);
  gpointer (* strip_data) (gpointer value);
  guint64 (* get_string_discriminator) (void);
  gint target = 42;
  gpointer slot = NULL;
  gpointer module_signed, host_signed;

  if (!test_cmodule_fixture_build (fixture,
      TEST_CMODULE_EXPORT_PREAMBLE
      "#include <ptrauth.h>\n"
      "EXPORT void * sign_data (void * value, void * storage)\n"
      "{\n"
      "  return ptrauth_sign_unauthenticated (value,\n"
      "      ptrauth_key_process_independent_data,\n"
      "      ptrauth_blend_discriminator (storage, 0x1234));\n"
      "}\n"
      "EXPORT void * auth_data (void * value, void * storage)\n"
      "{\n"
      "  return ptrauth_auth_data (value,\n"
      "      ptrauth_key_process_independent_data,\n"
      "      ptrauth_blend_discriminator (storage, 0x1234));\n"
      "}\n"
      "EXPORT void * strip_data (void * value)\n"
      "{\n"
      "  return ptrauth_strip (value, ptrauth_key_process_independent_data);\n"
      "}\n"
      "EXPORT unsigned long long get_string_discriminator (void)\n"
      "{\n"
      "  return ptrauth_string_discriminator (\"frida\");\n"
      "}\n"))
  {
    return;
  }

  sign_data = gum_cmodule_find_symbol_by_name (fixture->cmodule,
      "sign_data");
  auth_data = gum_cmodule_find_symbol_by_name (fixture->cmodule,
      "auth_data");
  strip_data = gum_cmodule_find_symbol_by_name (fixture->cmodule,
      "strip_data");
  get_string_discriminator = gum_cmodule_find_symbol_by_name (
      fixture->cmodule, "get_string_discriminator");

  module_signed = sign_data (&target, &slot);
  host_signed = ptrauth_sign_unauthenticated ((gpointer) &target,
      ptrauth_key_process_independent_data,
      ptrauth_blend_discriminator (&slot, 0x1234));
  g_assert_true (module_signed == host_signed);
  g_assert_true (ptrauth_auth_data (module_signed,
      ptrauth_key_process_independent_data,
      ptrauth_blend_discriminator (&slot, 0x1234)) == (gpointer) &target);
  g_assert_true (auth_data (host_signed, &slot) == (gpointer) &target);

  g_assert_true (strip_data (module_signed) == ptrauth_strip (module_signed,
      ptrauth_key_process_independent_data));
  g_assert_true (strip_data (module_signed) == (gpointer) &target);

  g_assert_cmphex (get_string_discriminator (), ==,
      ptrauth_string_discriminator ("frida"));
}

#endif

#if (defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 8 && \
     !defined (HAVE_WINDOWS) && !defined (HAVE_ANDROID)) || \
    (defined (HAVE_LINUX) && defined (HAVE_ARM64))

TESTCASE (long_double_arithmetic_is_supported)
{
  long double (* combine) (long double a, long double b, int n);
  int (* compare) (long double a, long double b);
  long double (* widen) (long long v, unsigned long long u, float f);
  double (* narrow) (long double a);
  long long (* to_integer) (long double a);
  long double a, b;

  if (!test_cmodule_fixture_build (fixture,
      TEST_CMODULE_EXPORT_PREAMBLE
      "EXPORT long double combine (long double a, long double b, int n)\n"
      "{\n"
      "  long double r = a * b + a / b - n;\n"
      "  if (r > a && r >= b && r != a && !(r <= 0))\n"
      "    r = -r;\n"
      "  return r + (double) n / 4;\n"
      "}\n"
      "EXPORT int compare (long double a, long double b)\n"
      "{\n"
      "  return (a < b) + (a <= b) * 2 + (a > b) * 4 + (a >= b) * 8\n"
      "      + (a == b) * 16 + (a != b) * 32;\n"
      "}\n"
      "EXPORT long double widen (long long v, unsigned long long u, "
          "float f)\n"
      "{\n"
      "  return (long double) v + u + f;\n"
      "}\n"
      "EXPORT double narrow (long double a) { return (double) a; }\n"
      "EXPORT long long to_integer (long double a) { return -a; }\n"))
  {
    return;
  }

  combine = gum_cmodule_find_symbol_by_name (fixture->cmodule, "combine");
  compare = gum_cmodule_find_symbol_by_name (fixture->cmodule, "compare");
  widen = gum_cmodule_find_symbol_by_name (fixture->cmodule, "widen");
  narrow = gum_cmodule_find_symbol_by_name (fixture->cmodule, "narrow");
  to_integer = gum_cmodule_find_symbol_by_name (fixture->cmodule,
      "to_integer");

  a = 10.0L / 3.0L;
  b = 7.25L;
  g_assert_true (combine (a, b, 3) == -(a * b + a / b - 3) + 0.75);
  g_assert_true (combine (a, 1.0L, 5) == a * 1.0L + a / 1.0L - 5 + 1.25);
  g_assert_cmpint (compare (a, b), ==, 1 + 2 + 32);
  g_assert_cmpint (compare (b, a), ==, 4 + 8 + 32);
  g_assert_cmpint (compare (a, a), ==, 2 + 8 + 16);
  g_assert_true (widen (G_GINT64_CONSTANT (9007199254740993), 0, 0.0f) ==
      9007199254740993.0L);
  g_assert_true (widen (-3, G_GUINT64_CONSTANT (0x8000000000000000), 0.5f) ==
      9223372036854775805.5L);
  g_assert_cmpfloat (narrow (a), ==, (double) a);
  g_assert_cmpint (to_integer (12345678901.75L), ==,
      G_GINT64_CONSTANT (-12345678901));
}

#endif

#ifdef HAVE_WINDOWS

TESTCASE (declspec_annotations_are_accepted)
{
  const TestCModuleSymbol symbols[] = {
    { "host_counter", &test_cmodule_host_counter },
  };
  int (* bump) (int delta);
  int * module_value;

  if (!test_cmodule_fixture_build_with_symbols (fixture,
      "extern __declspec (dllimport) int host_counter;\n"
      "extern __declspec (dllimport) int host_add (int a, int b);\n"
      "__declspec (dllexport) int module_value = 2;\n"
      "__declspec (dllexport) int bump (int delta)\n"
      "{\n"
      "  host_counter += delta;\n"
      "  return host_add (host_counter, module_value);\n"
      "}\n",
      symbols, G_N_ELEMENTS (symbols)))
  {
    return;
  }

  bump = gum_cmodule_find_symbol_by_name (fixture->cmodule, "bump");
  module_value = gum_cmodule_find_symbol_by_name (fixture->cmodule,
      "module_value");

  test_cmodule_host_counter = 40;
  g_assert_cmpint (bump (1), ==, 43);
  g_assert_cmpint (test_cmodule_host_counter, ==, 41);
  *module_value = 10;
  g_assert_cmpint (bump (-1), ==, 50);
  g_assert_cmpint (test_cmodule_host_counter, ==, 40);
}

#endif

#if defined (HAVE_WINDOWS) && GLIB_SIZEOF_VOID_P == 8

TESTCASE (calling_convention_annotations_are_accepted)
{
  const TestCModuleSymbol symbols[] = {
    { "host_increment", test_cmodule_host_increment },
  };
  int (* apply_twice) (int x);

  if (!test_cmodule_fixture_build_with_symbols (fixture,
      "typedef int (__stdcall * Callback) (int x);\n"
      "extern int __stdcall host_increment (int x);\n"
      "static int __cdecl apply (Callback callback, int x)\n"
      "{\n"
      "  return callback (callback (x));\n"
      "}\n"
      "__declspec (dllexport) int __cdecl apply_twice (int x)\n"
      "{\n"
      "  return apply (host_increment, x);\n"
      "}\n",
      symbols, G_N_ELEMENTS (symbols)))
  {
    return;
  }

  apply_twice = gum_cmodule_find_symbol_by_name (fixture->cmodule,
      "apply_twice");

  g_assert_cmpint (apply_twice (40), ==, 42);
}

TESTCASE (function_table_is_registered_while_loaded)
{
  gpointer code;
  DWORD64 image_base;
  PRUNTIME_FUNCTION entry;

  if (!test_cmodule_fixture_build (fixture,
      TEST_CMODULE_EXPORT_PREAMBLE
      "extern int host_add (int a, int b);\n"
      "EXPORT int add_twice (int a, int b)\n"
      "{\n"
      "  volatile int scratch[16];\n"
      "  scratch[0] = host_add (a, b);\n"
      "  return host_add (scratch[0], b);\n"
      "}\n"))
  {
    return;
  }

  code = gum_strip_code_pointer (
      gum_cmodule_find_symbol_by_name (fixture->cmodule, "add_twice"));

  entry = RtlLookupFunctionEntry (GPOINTER_TO_SIZE (code), &image_base, NULL);
  g_assert_nonnull (entry);
  g_assert_cmphex (image_base, ==,
      gum_cmodule_get_range (fixture->cmodule)->base_address);

  g_clear_object (&fixture->cmodule);

  entry = RtlLookupFunctionEntry (GPOINTER_TO_SIZE (code), &image_base, NULL);
  g_assert_null (entry);
}

# ifdef _MSC_VER

TESTCASE (exception_unwinds_through_module_frames)
{
  const TestCModuleSymbol symbols[] = {
    { "host_bail", test_cmodule_host_raise },
  };
  int (* run) (int value);
  int (* get_depth) (void);
  volatile gboolean caught = FALSE;

  if (!test_cmodule_fixture_build_with_symbols (fixture,
      TEST_CMODULE_UNWIND_SOURCE, symbols, G_N_ELEMENTS (symbols)))
  {
    return;
  }

  run = gum_cmodule_find_symbol_by_name (fixture->cmodule, "run");
  get_depth = gum_cmodule_find_symbol_by_name (fixture->cmodule,
      "get_depth");

  __try
  {
    run (5);
  }
  __except (GetExceptionCode () == TEST_CMODULE_EXCEPTION_CODE
      ? EXCEPTION_EXECUTE_HANDLER
      : EXCEPTION_CONTINUE_SEARCH)
  {
    caught = TRUE;
  }

  g_assert_true (caught);
  g_assert_cmpint (get_depth (), ==, 1);
}

# endif

TESTCASE (longjmp_unwinds_through_module_frames)
{
  const TestCModuleSymbol symbols[] = {
    { "host_bail", test_cmodule_host_jump },
  };
  int (* run) (int value);
  int (* get_depth) (void);
  volatile int result;

  if (!test_cmodule_fixture_build_with_symbols (fixture,
      TEST_CMODULE_UNWIND_SOURCE, symbols, G_N_ELEMENTS (symbols)))
  {
    return;
  }

  run = gum_cmodule_find_symbol_by_name (fixture->cmodule, "run");
  get_depth = gum_cmodule_find_symbol_by_name (fixture->cmodule,
      "get_depth");

  result = setjmp (test_cmodule_jump_target);
  if (result == 0)
  {
    run (5);
    g_assert_not_reached ();
  }

  g_assert_cmpint (result, ==, 41);
  g_assert_cmpint (get_depth (), ==, 1);
}

#endif

TESTCASE (prebuilt_binary_is_loaded)
{
  gchar * data_dir, * path;
  gchar * contents;
  gsize length;
  GBytes * binary;
  GError * error = NULL;
  int (* sum) (int a, int b);
  int (* get_magic) (void);

  data_dir = test_util_get_data_dir ();
  path = g_build_filename (data_dir, TEST_CMODULE_PREBUILT_BINARY, NULL);
  g_assert_true (g_file_get_contents (path, &contents, &length, NULL));
  g_free (path);
  g_free (data_dir);
  binary = g_bytes_new_take (contents, length);

  fixture->cmodule = gum_cmodule_new (NULL, binary, &fixture->options,
      &error);
  g_bytes_unref (binary);
  g_assert_no_error (error);

  gum_cmodule_link (fixture->cmodule, &error);
  g_assert_no_error (error);

  sum = gum_cmodule_find_symbol_by_name (fixture->cmodule,
      "gum_test_mapper_sum");
  g_assert_nonnull (sum);
  g_assert_cmpint (sum (3, 4), ==, 7);

  get_magic = gum_cmodule_find_symbol_by_name (fixture->cmodule,
      "gum_test_mapper_get_magic");
  g_assert_nonnull (get_magic);
  g_assert_cmphex (get_magic (), ==, 0x1337);
}

static void
test_cmodule_store_symbol (const GumCSymbolDetails * details,
                           gpointer user_data)
{
  TestCModuleSymbolSearch * search = user_data;

  if (strcmp (details->name, search->name) == 0)
    search->address = details->address;
}

static TestCModulePair
test_cmodule_host_pair_swap (TestCModulePair p)
{
  TestCModulePair r = { p.b, p.a };

  return r;
}

static TestCModuleVec3
test_cmodule_host_vec3_scale (TestCModuleVec3 v,
                              gdouble f)
{
  TestCModuleVec3 r = { v.x * f, v.y * f, v.z * f };

  return r;
}

static TestCModuleBig
test_cmodule_host_big_shift (TestCModuleBig b,
                             gint64 delta)
{
  guint i;

  for (i = 0; i != G_N_ELEMENTS (b.v); i++)
    b.v[i] += delta * (i + 1);

  return b;
}

static gint
test_cmodule_host_widen_signed (gint8 c,
                                gint16 s,
                                gint i)
{
  return c * 1000000 + s * 1000 + i;
}

static guint
test_cmodule_host_widen_unsigned (guint8 c,
                                  guint16 s,
                                  guint i)
{
  return c * 100000U + s + i;
}

static gint8
test_cmodule_host_narrow_char (gint x)
{
  return (gint8) x;
}

static guint16
test_cmodule_host_narrow_ushort (gint x)
{
  return (guint16) x;
}

static gint
test_cmodule_host_subtract (gint a,
                            gint b)
{
  return a - b;
}

static char
test_cmodule_host_char_echo (char c)
{
  return c;
}

static gint
test_cmodule_host_inspect_wide (const wchar_t * s)
{
  gint n;

  for (n = 0; s[n] != 0; n++)
  {
    g_assert_cmpint (n, <, G_N_ELEMENTS (test_cmodule_wide_units));
    test_cmodule_wide_units[n] = (guint32) s[n];
  }

  return n;
}

static gint
test_cmodule_flags_checksum (const TestCModuleFlags * f)
{
  return f->a * 1000000 + f->b * 100000 + f->c * 10 + f->color +
      f->flag * 7 + f->d * 3;
}

#if defined (HAVE_WINDOWS) && GLIB_SIZEOF_VOID_P == 8

static gint __stdcall
test_cmodule_host_increment (gint x)
{
  return x + 1;
}

# ifdef _MSC_VER

static void
test_cmodule_host_raise (gint value)
{
  ULONG_PTR argument = value;

  RaiseException (TEST_CMODULE_EXCEPTION_CODE, 0, 1, &argument);
}

# endif

static void
test_cmodule_host_jump (gint value)
{
  longjmp (test_cmodule_jump_target, value);
}

#endif

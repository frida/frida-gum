/*
 * Copyright (C) 2014-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "stalker-arm64-fixture.c"

#include <glib/gstdio.h>
#include <mach-o/getsect.h>
#import <Cocoa/Cocoa.h>

#define COCOA_STARTUP_SAMPLES 3
#define COCOA_STARTUP_VARIANT_ENV "GUM_STALKER_COCOA_STARTUP_VARIANT"
#define COCOA_STARTUP_CACHE_DIR_ENV "GUM_STALKER_COCOA_STARTUP_CACHE_DIR"
#define COCOA_STARTUP_RESULT_FORMAT "duration=%lf"
#define COCOA_WORKLOAD_CODE \
    __attribute__ ((section ("__TEXT,__cocoa_workload,regular," \
        "pure_instructions")))

TESTLIST_BEGIN (stalker_macos)
  TESTENTRY (cocoa_performance)
  TESTENTRY (cocoa_startup_performance)
  TESTENTRY (cocoa_startup_helper)
TESTLIST_END ()

typedef enum _CocoaStartupVariant CocoaStartupVariant;

enum _CocoaStartupVariant
{
  COCOA_STARTUP_DIRECT,
  COCOA_STARTUP_FOLLOWED
};

static gdouble measure_cocoa_startup (CocoaStartupVariant variant,
    const gchar * cache_dir);
static gdouble run_cocoa_startup_helper (CocoaStartupVariant variant,
    const gchar * cache_dir);
static gdouble time_cocoa_startup (GumEventSink * sink,
    const gchar * cache_dir);
static void remove_cache_dir (gchar * cache_dir);
static gchar * make_cache_dir (void);
static goffset measure_cache_dir (const gchar * cache_dir);
static void exclude_test_runner_code (GumStalker * stalker);
static void configure_app (void);
static void create_and_destroy_window (void);
static void close_window (gpointer window);
static void stop_app (gpointer user_data);

TESTCASE (cocoa_performance)
{
  GTimer * timer;
  gdouble duration_direct, duration_stalked;

  if (!g_test_slow ())
  {
    g_print ("<skipping, run in slow mode> ");
    return;
  }

  timer = g_timer_new ();

  @autoreleasepool
  {
    const guint repeats = 10;
    guint i;

    configure_app ();
    create_and_destroy_window ();
    create_and_destroy_window ();

    g_timer_reset (timer);
    for (i = 0; i != repeats; i++)
      create_and_destroy_window ();
    duration_direct = g_timer_elapsed (timer, NULL);

    fixture->sink->mask = GUM_NOTHING;

    exclude_test_runner_code (fixture->stalker);
    gum_stalker_set_trust_threshold (fixture->stalker, 0);
    gum_stalker_follow_me (fixture->stalker, fixture->transformer,
        GUM_EVENT_SINK (fixture->sink));

    /* warm-up */
    g_timer_reset (timer);
    create_and_destroy_window ();
    g_timer_elapsed (timer, NULL);

    /* the real deal */
    g_timer_reset (timer);
    for (i = 0; i != repeats; i++)
      create_and_destroy_window ();
    duration_stalked = g_timer_elapsed (timer, NULL);

    gum_stalker_unfollow_me (fixture->stalker);

    g_timer_destroy (timer);
  }

  g_print ("<duration_direct=%f duration_stalked=%f ratio=%f> ",
      duration_direct, duration_stalked, duration_stalked / duration_direct);
}

TESTCASE (cocoa_startup_performance)
{
  gdouble duration_direct, duration_cold, duration_populate, duration_cached;
  gchar * cache_dir = NULL;
  gdouble duration;
  goffset cache_size;
  guint i;

  if (!g_test_slow ())
  {
    g_print ("<skipping, run in slow mode> ");
    return;
  }

  duration_direct = measure_cocoa_startup (COCOA_STARTUP_DIRECT, NULL);
  duration_cold = measure_cocoa_startup (COCOA_STARTUP_FOLLOWED, NULL);

  duration_populate = G_MAXDOUBLE;
  for (i = 0; i != COCOA_STARTUP_SAMPLES; i++)
  {
    g_clear_pointer (&cache_dir, remove_cache_dir);
    cache_dir = make_cache_dir ();

    duration = run_cocoa_startup_helper (COCOA_STARTUP_FOLLOWED, cache_dir);
    duration_populate = MIN (duration_populate, duration);
  }
  cache_size = measure_cache_dir (cache_dir);

  duration_cached = measure_cocoa_startup (COCOA_STARTUP_FOLLOWED, cache_dir);

  g_print ("<duration_direct=%f duration_cold=%f duration_populate=%f "
      "duration_cached=%f cache_size=%" G_GINT64_FORMAT " ratio_cold=%f "
      "ratio_cached=%f> ",
      duration_direct, duration_cold, duration_populate, duration_cached,
      (gint64) cache_size, duration_cold / duration_direct,
      duration_cached / duration_direct);

  remove_cache_dir (cache_dir);
}

TESTCASE (cocoa_startup_helper)
{
  const gchar * variant;
  GumEventSink * sink;
  gdouble duration;

  variant = g_getenv (COCOA_STARTUP_VARIANT_ENV);
  if (variant == NULL)
    return;

  fixture->sink->mask = GUM_NOTHING;
  sink = (strcmp (variant, "followed") == 0)
      ? GUM_EVENT_SINK (fixture->sink)
      : NULL;

  duration = time_cocoa_startup (sink, g_getenv (COCOA_STARTUP_CACHE_DIR_ENV));

  g_print ("<" COCOA_STARTUP_RESULT_FORMAT "> ", duration);
}

static gdouble
measure_cocoa_startup (CocoaStartupVariant variant,
                       const gchar * cache_dir)
{
  gdouble duration = G_MAXDOUBLE;
  guint i;
  gdouble sample;

  for (i = 0; i != COCOA_STARTUP_SAMPLES; i++)
  {
    sample = run_cocoa_startup_helper (variant, cache_dir);
    duration = MIN (duration, sample);
  }

  return duration;
}

static gdouble
run_cocoa_startup_helper (CocoaStartupVariant variant,
                          const gchar * cache_dir)
{
  gdouble duration;
  const gchar * argv[] = {
    gum_module_get_path (gum_process_get_main_module ()),
    "-p", "/Core/Stalker/cocoa_startup_helper",
    NULL
  };
  gchar ** envp;
  gchar * output = NULL;
  gint wait_status;
  GError * error = NULL;
  const gchar * line;

  envp = g_get_environ ();
  envp = g_environ_setenv (envp, COCOA_STARTUP_VARIANT_ENV,
      (variant == COCOA_STARTUP_FOLLOWED) ? "followed" : "direct", TRUE);
  if (cache_dir != NULL)
  {
    envp = g_environ_setenv (envp, COCOA_STARTUP_CACHE_DIR_ENV, cache_dir,
        TRUE);
  }
  else
    envp = g_environ_unsetenv (envp, COCOA_STARTUP_CACHE_DIR_ENV);

  g_assert_true (g_spawn_sync (NULL, (gchar **) argv, envp,
      G_SPAWN_STDERR_TO_DEV_NULL, NULL, NULL, &output, NULL, &wait_status,
      &error));
  g_assert_no_error (error);
  if (!g_spawn_check_wait_status (wait_status, NULL))
    g_error ("Cocoa start-up helper failed:\n%s", output);

  line = strchr (output, '<');
  g_assert_nonnull (line);
  g_assert_cmpint (sscanf (line + 1, COCOA_STARTUP_RESULT_FORMAT, &duration),
      ==, 1);

  g_free (output);
  g_strfreev (envp);

  return duration;
}

static gdouble
time_cocoa_startup (GumEventSink * sink,
                    const gchar * cache_dir)
{
  gdouble duration;
  GumStalker * stalker = NULL;
  GTimer * timer;

  if (sink != NULL)
  {
    stalker = gum_stalker_new ();
    exclude_test_runner_code (stalker);
    gum_stalker_set_trust_threshold (stalker, 0);
    gum_stalker_set_cache_dir (stalker, cache_dir);
  }

  @autoreleasepool
  {
    timer = g_timer_new ();
    if (stalker != NULL)
      gum_stalker_follow_me (stalker, NULL, sink);
    configure_app ();
    create_and_destroy_window ();
    if (stalker != NULL)
      gum_stalker_unfollow_me (stalker);
    duration = g_timer_elapsed (timer, NULL);
    g_timer_destroy (timer);
  }

  if (stalker != NULL)
  {
    while (gum_stalker_garbage_collect (stalker))
      g_usleep (10000);
    g_object_unref (stalker);
  }

  return duration;
}

static void
remove_cache_dir (gchar * cache_dir)
{
  GDir * dir;
  const gchar * name;

  dir = g_dir_open (cache_dir, 0, NULL);
  while ((name = g_dir_read_name (dir)) != NULL)
  {
    gchar * path = g_build_filename (cache_dir, name, NULL);

    g_assert_cmpint (g_unlink (path), ==, 0);
    g_free (path);
  }
  g_dir_close (dir);

  g_assert_cmpint (g_rmdir (cache_dir), ==, 0);
  g_free (cache_dir);
}

static gchar *
make_cache_dir (void)
{
  gchar * cache_dir;

  cache_dir = g_dir_make_tmp ("gum-stalker-cache-XXXXXX", NULL);
  g_assert_nonnull (cache_dir);

  return cache_dir;
}

static goffset
measure_cache_dir (const gchar * cache_dir)
{
  goffset total = 0;
  GDir * dir;
  const gchar * name;

  dir = g_dir_open (cache_dir, 0, NULL);
  while ((name = g_dir_read_name (dir)) != NULL)
  {
    gchar * path;
    GStatBuf st;

    path = g_build_filename (cache_dir, name, NULL);
    g_assert_cmpint (g_stat (path, &st), ==, 0);
    total += st.st_size;
    g_free (path);
  }
  g_dir_close (dir);

  return total;
}

static void
exclude_test_runner_code (GumStalker * stalker)
{
  const struct mach_header_64 * runner;
  GumMemoryRange runner_code;
  unsigned long size;

  runner = GSIZE_TO_POINTER (
      gum_module_get_range (gum_process_get_main_module ())->base_address);

  runner_code.base_address =
      GUM_ADDRESS (getsectiondata (runner, "__TEXT", "__text", &size));
  runner_code.size = size;

  gum_stalker_exclude (stalker, &runner_code);
}

COCOA_WORKLOAD_CODE
static void
configure_app (void)
{
  [NSApplication sharedApplication];
  [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
  id menu = [[NSMenu new] autorelease];
  id menu_item = [[NSMenuItem new] autorelease];
  [menu addItem:menu_item];
  [NSApp setMainMenu:menu];
  id app_menu = [[NSMenu new] autorelease];
  id app_name = [[NSProcessInfo processInfo] processName];
  id quit_title = [@"Quit " stringByAppendingString:app_name];
  id quit_menu_item = [[[NSMenuItem alloc]
      initWithTitle:quit_title
             action:@selector (terminate:)
      keyEquivalent:@"q"] autorelease];
  [app_menu addItem:quit_menu_item];
  [menu_item setSubmenu:app_menu];
}

COCOA_WORKLOAD_CODE
static void
create_and_destroy_window (void)
{
  id window = [[NSWindow alloc]
      initWithContentRect:NSMakeRect (0, 0, 200, 200)
                styleMask:NSWindowStyleMaskTitled
                  backing:NSBackingStoreBuffered
                    defer:NO];
  [window cascadeTopLeftFromPoint:NSMakePoint (20, 20)];
  [window setTitle:@"Gum"];
  [window makeKeyAndOrderFront:nil];

  [NSApp activateIgnoringOtherApps:YES];

  dispatch_async_f (dispatch_get_main_queue (), window, close_window);

  [NSApp run];

  [window release];
}

COCOA_WORKLOAD_CODE
static void
close_window (gpointer window)
{
  [(id) window retain];
  [(id) window close];

  dispatch_async_f (dispatch_get_main_queue (), NULL, stop_app);
}

COCOA_WORKLOAD_CODE
static void
stop_app (gpointer user_data)
{
  [NSApp stop:NSApp];

  NSEvent * event =
      [NSEvent otherEventWithType:NSEventTypeApplicationDefined
                         location:NSMakePoint (0, 0)
                    modifierFlags:0
                        timestamp:0.0
                     windowNumber:0
                          context:nil
                          subtype:0
                            data1:0
                            data2:0];
  [NSApp postEvent:event
           atStart:true];
}

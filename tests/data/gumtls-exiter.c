/*
 * Copyright (C) 2026 Kirby Kuehl <kuehl@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 *
 * Faithful variant of module-registry-exiter.c for the remaining gumtls
 * spin-lock path (#1241 "Also not addressed"): pre-allocate 64 native TLS
 * slots so gum's interceptor guard key lands at >= 64, have the *exiting*
 * thread pass through a hook (so its guard TLS uses the temp-value spin lock),
 * and race worker threads that hammer the hook against ExitProcess.
 */

#include <gum/gum.h>

#include <windows.h>

#define NUM_PREALLOCATED_TLS 64
#define NUM_ALLOCATORS 4

static void WINAPI use_loader_on_exit (PVOID data);
static DWORD WINAPI run_gum (LPVOID data);
static gpointer allocate_forever (gpointer data);

static volatile guint sink;
static gint num_allocating = 0;

void
dirty_target (void)
{
  sink++;
}

static void
on_enter (GumInvocationContext * context, gpointer user_data)
{
  (void) context;
  (void) user_data;
}

static void
on_leave (GumInvocationContext * context, gpointer user_data)
{
  (void) context;
  (void) user_data;
}

int
main (void)
{
  HANDLE ready;
  guint i;

  /* Force gum's interceptor guard key to land at >= 64, where
   * gum_tls_key_get/set_value() route through gum_tls_tmp_keys_lock. */
  for (i = 0; i != NUM_PREALLOCATED_TLS; i++)
    TlsAlloc ();

  FlsSetValue (FlsAlloc (use_loader_on_exit), GSIZE_TO_POINTER (1));

  ready = CreateEventW (NULL, TRUE, FALSE, NULL);
  CloseHandle (CreateThread (NULL, 0, run_gum, ready, 0, NULL));
  WaitForSingleObject (ready, INFINITE);

  /* The exiting thread itself passes through the hook once, so its guard TLS
   * context is established against the >= 64 key before ExitProcess. */
  dirty_target ();

  return 0;
}

static void WINAPI
use_loader_on_exit (PVOID data)
{
  FreeLibrary (LoadLibraryW (L"module-observer-target.dll"));
}

static DWORD WINAPI
run_gum (LPVOID data)
{
  HANDLE ready = data;
  GumInterceptor * interceptor;
  guint i;

  gum_init_embedded ();

  interceptor = gum_interceptor_obtain ();
  gum_interceptor_begin_transaction (interceptor);
  gum_interceptor_attach (interceptor, GSIZE_TO_POINTER (&dirty_target),
      gum_make_call_listener (on_enter, on_leave, NULL, NULL), NULL);
  gum_interceptor_end_transaction (interceptor);

  for (i = 1; i != NUM_ALLOCATORS; i++)
    g_thread_new ("tls-exiter-allocator", allocate_forever, NULL);
  while (g_atomic_int_get (&num_allocating) != NUM_ALLOCATORS - 1)
    g_thread_yield ();

  SetEvent (ready);

  allocate_forever (NULL);

  return 0;
}

static gpointer
allocate_forever (gpointer data)
{
  g_atomic_int_inc (&num_allocating);

  while (TRUE)
  {
    g_free (g_malloc (64));
    dirty_target ();
  }

  return NULL;
}
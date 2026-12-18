/*
 * Copyright (C) 2026 Kirby Kuehl <kkuehl@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include <gum/gum.h>

#include <windows.h>

#define NUM_ALLOCATORS 4

static void WINAPI use_loader (PVOID data);
static DWORD WINAPI run_gum (LPVOID data);
static gpointer allocate_forever (gpointer data);

static gint num_allocating = 0;

int
main (void)
{
  HANDLE ready;

  /*
   * As in a program that Gum has been injected into, the thread that exits the
   * process has not run any of Gum's code. A fiber-local storage callback lets
   * it use the loader once the other threads have been terminated, which is
   * what DLLs do when told to detach.
   */
  FlsSetValue (FlsAlloc (use_loader), GSIZE_TO_POINTER (1));

  ready = CreateEventW (NULL, TRUE, FALSE, NULL);
  CloseHandle (CreateThread (NULL, 0, run_gum, ready, 0, NULL));
  WaitForSingleObject (ready, INFINITE);

  return 0;
}

static void WINAPI
use_loader (PVOID data)
{
  FreeLibrary (LoadLibraryW (L"module-observer-target.dll"));
}

static DWORD WINAPI
run_gum (LPVOID data)
{
  HANDLE ready = data;
  guint i;

  gum_init_embedded ();

  gum_module_registry_obtain ();

  for (i = 1; i != NUM_ALLOCATORS; i++)
    g_thread_new ("exiter-allocator", allocate_forever, NULL);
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
    g_free (g_malloc (64));

  return NULL;
}

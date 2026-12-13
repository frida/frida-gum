/*
* Copyright (C) 2025 Ole André Vadla Ravnås <oleavr@nowsecure.com>
*
* Licence: wxWindows Library Licence, Version 3.1
*/

#include "gumtls.h"

#include "gum/gumbarebone.h"

G_GNUC_WEAK GumTlsKey
gum_tls_key_new (void)
{
  G_PANIC_MISSING_IMPLEMENTATION ();
  return 0;
}

G_GNUC_WEAK void
gum_tls_key_free (GumTlsKey key)
{
  G_PANIC_MISSING_IMPLEMENTATION ();
}

void
_gum_tls_init (void)
{
}

void
_gum_tls_realize (void)
{
}

void
_gum_tls_deinit (void)
{
}

G_GNUC_WEAK gpointer
gum_tls_key_get_value (GumTlsKey key)
{
  G_PANIC_MISSING_IMPLEMENTATION ();
  return NULL;
}

G_GNUC_WEAK void
gum_tls_key_set_value (GumTlsKey key,
                       gpointer value)
{
  G_PANIC_MISSING_IMPLEMENTATION ();
}

/**
 * gum_barebone_query_thread_words:
 * @n_words: how many pointer-sized words Gum needs per thread, at most
 *   %GUM_BAREBONE_THREAD_WORDS_MAX
 *
 * Asks the integrator where each thread keeps @n_words pointer-sized words
 * for Gum. Code that Stalker generates finds the current thread's state
 * through them, which lets threads share that code and lets Stalker's code
 * cache store it. Without them Stalker generates code for one thread at a
 * time and the code cache is unavailable.
 *
 * Gum calls this once per process, when the first #GumStalker is created,
 * and keeps the description: return the same one for the life of the
 * process. The description is part of what identifies cached code, so code
 * cached under one description is not used under another. Gum also needs
 * gum_barebone_query_thread_exit_routine() to return non-%NULL.
 *
 * For every thread that Stalker may follow, the words must:
 *
 * - exist from before Stalker starts following the thread until the thread
 *   ends, and be readable and writable at the privilege level the thread
 *   runs at;
 * - be private to the thread: no two threads that may both be running code
 *   that Stalker generated may have the walk end at the same words;
 * - be left alone: nothing but Gum writes them, and nothing relies on what
 *   they hold. Pointers that the walk loads must stay the same while the
 *   thread runs.
 *
 * The words need no initial value. Gum writes a thread's words before
 * generated code reads them on that thread, and reads them only from code
 * running on a thread whose words it has written; Gum's C code keeps its own
 * copy of each value in a #GumTlsKey.
 *
 * The default implementation returns %NULL.
 *
 * Returns: (transfer none) (nullable): the description, or %NULL if threads
 *   have no words for Gum
 */
G_GNUC_WEAK const GumBareboneThreadWords *
gum_barebone_query_thread_words (guint n_words)
{
  return NULL;
}

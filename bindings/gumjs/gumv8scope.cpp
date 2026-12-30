/*
 * Copyright (C) 2015-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2020 Francesco Tamagni <mrmacete@protonmail.ch>
 * Copyright (C) 2026 Thanos Petsas <thanpetsas@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumv8scope.h"

#include "gumv8interceptor.h"
#include "gumv8script-priv.h"

#include <gum/gumstalker-priv.h>

#define GUM_V8_STACK_MARGIN (32 * 1024)

using namespace v8;

struct GumV8ThreadState
{
  gsize primed_isolate;
  gsize stack_base;
  gsize stack_top;
  GumV8StackLimitScope * stalker_stack_scopes;
};

static GumV8ThreadState * gum_v8_get_thread_state (void);

static GPrivate gum_v8_thread_state =
    G_PRIVATE_INIT_WITH_FLAGS (g_free, G_PRIVATE_DESTROY_LATE);

ScriptScope::ScriptScope (GumV8Script * parent)
  : parent (parent),
    stalker_scope (parent),
    interceptor_scope (parent),
    locker (parent->isolate),
    isolate_scope (parent->isolate),
    stack_limit_scope (parent),
    handle_scope (parent->isolate),
    context (Local<Context>::New (parent->isolate, *parent->context)),
    context_scope (context),
    trycatch (parent->isolate)
{
  auto core = &parent->core;

  _gum_v8_core_pin (core);

  next_scope = core->current_scope;
  next_owner = core->current_owner;
  core->current_scope = this;
  core->current_owner = gum_process_get_current_thread_id ();

  root_scope = this;
  while (root_scope->next_scope != nullptr)
    root_scope = root_scope->next_scope;

  tick_callbacks = &root_scope->tick_callbacks_storage;
  scheduled_sources = &root_scope->scheduled_sources_storage;

  if (this == root_scope)
  {
    g_queue_init (&tick_callbacks_storage);
    g_queue_init (&scheduled_sources_storage);

    g_rec_mutex_lock (&parent->interrupt_mutex);
    parent->executing = TRUE;
    g_rec_mutex_unlock (&parent->interrupt_mutex);
  }

  parent->inspector->idleFinished ();
}

ScriptScope::~ScriptScope ()
{
  auto core = &parent->core;

  ProcessAnyPendingException ();

  if (this == root_scope)
  {
    PerformPendingIO ();

    g_rec_mutex_lock (&parent->interrupt_mutex);
    parent->executing = FALSE;
    if (parent->interrupt == GUM_INTERRUPT_ONCE)
    {
      parent->isolate->CancelTerminateExecution ();
      parent->interrupt = GUM_INTERRUPT_NONE;
    }
    g_rec_mutex_unlock (&parent->interrupt_mutex);
  }

  parent->inspector->idleStarted ();

  core->current_scope = next_scope;
  core->current_owner = next_owner;

  _gum_v8_core_unpin (core);

  auto pending_flush_notify = core->flush_notify;
  if (pending_flush_notify != NULL && core->usage_count == 0)
  {
    core->flush_notify = NULL;

    {
      ScriptUnlocker unlocker (core);

      _gum_v8_core_notify_flushed (core, pending_flush_notify);
    }
  }

  if (_gum_v8_core_take_released_transaction (core))
    interceptor_scope.MarkTransactionReleased ();
}

void
ScriptScope::ProcessAnyPendingException ()
{
  if (trycatch.HasTerminated ())
  {
    trycatch.Reset ();
    _gum_v8_script_handle_termination (parent);
  }
  else if (trycatch.HasCaught ())
  {
    auto exception = trycatch.Exception ();
    trycatch.Reset ();
    _gum_v8_core_on_unhandled_exception (&parent->core, exception);
    trycatch.Reset ();
  }
}

void
ScriptScope::PerformPendingIO ()
{
  auto core = &parent->core;
  auto isolate = parent->isolate;

  bool io_performed;
  do
  {
    io_performed = false;

    isolate->PerformMicrotaskCheckpoint ();

    if (!g_queue_is_empty (tick_callbacks))
    {
      Global<Function> * tick_callback;
      auto receiver = Undefined (isolate);
      while ((tick_callback = (Global<Function> *)
          g_queue_pop_head (tick_callbacks)) != nullptr)
      {
        auto callback = Local<Function>::New (isolate, *tick_callback);

        auto result = callback->Call (context, receiver, 0, nullptr);
        if (result.IsEmpty ())
          ProcessAnyPendingException ();

        delete tick_callback;
      }

      io_performed = true;
    }

    GSource * source;
    while ((source = (GSource *) g_queue_pop_head (scheduled_sources)) != NULL)
    {
      if (!g_source_is_destroyed (source))
      {
        g_source_attach (source,
            gum_script_scheduler_get_js_context (core->scheduler));
      }

      g_source_unref (source);

      io_performed = true;
    }
  }
  while (io_performed);
}

void
ScriptScope::UseStalkerStack (GumStalker * stalker)
{
  stack_limit_scope.EnterStalkerStack (stalker);
}

void
ScriptScope::AddTickCallback (Local<Function> callback)
{
  g_queue_push_tail (tick_callbacks,
      new Global<Function> (parent->isolate, callback));
}

void
ScriptScope::AddScheduledSource (GSource * source)
{
  g_queue_push_tail (scheduled_sources, source);
}

ScriptInterceptorScope::ScriptInterceptorScope (GumV8Script * parent)
  : parent (parent),
    transaction_released (FALSE)
{
  gum_interceptor_begin_transaction (parent->interceptor.interceptor);
}

ScriptInterceptorScope::~ScriptInterceptorScope ()
{
  if (!transaction_released)
    gum_interceptor_end_transaction (parent->interceptor.interceptor);
}

ScriptStalkerScope::ScriptStalkerScope (GumV8Script * parent)
  : pending_level (0),
    transformer (NULL),
    sink (NULL),
    parent (parent)
{
}

ScriptStalkerScope::~ScriptStalkerScope ()
{
  _gum_v8_stalker_process_pending (&parent->stalker, this);
}

GumV8StackLimitScope::GumV8StackLimitScope (GumV8Script * script)
  : isolate (script->isolate),
    outer (NULL)
{
  GumV8ThreadState * state = gum_v8_get_thread_state ();
  gsize here = GPOINTER_TO_SIZE (&state);

  if (state->stack_top == 0)
    return;

  if (state->primed_isolate != script->isolate_serial)
  {
    state->primed_isolate = script->isolate_serial;

    if (!IsolateIsOnStalkerStack (state))
      isolate->SetStackLimit (state->stack_base + GUM_V8_STACK_MARGIN);
  }

  if (here >= state->stack_base && here < state->stack_top)
    return;

  EnterStalkerStack (NULL);
}

GumV8StackLimitScope::~GumV8StackLimitScope ()
{
  GumV8ThreadState * state;

  if (!secondary_stack.has_value ())
    return;

  state = gum_v8_get_thread_state ();

  secondary_stack.reset ();
  isolate->SetStackLimit (state->stack_base + GUM_V8_STACK_MARGIN);
  state->stalker_stack_scopes = outer;
}

void
GumV8StackLimitScope::EnterStalkerStack (GumStalker * stalker)
{
  GumV8ThreadState * state;
  gpointer base, top, suspended_sp;

  state = gum_v8_get_thread_state ();
  if (state->stack_top == 0)
    return;

  if (IsolateIsOnStalkerStack (state))
    return;

  if (!gum_stalker_get_current_stack_range (stalker, &base, &top,
      &suspended_sp))
    return;

  secondary_stack.emplace (isolate, top, base, suspended_sp);
  isolate->SetStackLimit (GPOINTER_TO_SIZE (base) + GUM_V8_STACK_MARGIN);
  outer = state->stalker_stack_scopes;
  state->stalker_stack_scopes = this;
}

gboolean
GumV8StackLimitScope::IsolateIsOnStalkerStack (
    const GumV8ThreadState * state) const
{
  GumV8StackLimitScope * scope;

  for (scope = state->stalker_stack_scopes;
      scope != NULL;
      scope = scope->outer)
  {
    if (scope->isolate == isolate)
      return TRUE;
  }

  return FALSE;
}

static GumV8ThreadState *
gum_v8_get_thread_state (void)
{
  GumV8ThreadState * state;
  GumMemoryRange thread_stack;

  state = (GumV8ThreadState *) g_private_get (&gum_v8_thread_state);
  if (state != NULL)
    return state;

  state = g_new0 (GumV8ThreadState, 1);
  if (gum_thread_try_get_ranges (&thread_stack, 1) != 0)
  {
    state->stack_base = thread_stack.base_address;
    state->stack_top = thread_stack.base_address + thread_stack.size;
  }
  g_private_set (&gum_v8_thread_state, state);

  return state;
}

ScriptUnlocker::ScriptUnlocker (GumV8Core * core)
  : exit_current_scope (core),
    exit_isolate_scope (core->isolate),
    unlocker (core->isolate),
    exit_interceptor_scope (core, exit_current_scope.transaction_released)
{
}

ScriptUnlocker::ExitCurrentScope::ExitCurrentScope (GumV8Core * core)
  : transaction_released (FALSE),
    core (core),
    scope (core->current_scope),
    owner (core->current_owner)
{
  core->script->inspector->idleStarted ();

  core->current_scope = nullptr;
  core->current_owner = GUM_THREAD_ID_INVALID;

  transaction_released = _gum_v8_core_take_released_transaction (core);
}

ScriptUnlocker::ExitCurrentScope::~ExitCurrentScope ()
{
  core->current_scope = scope;
  core->current_owner = owner;

  core->script->inspector->idleFinished ();
}

ScriptUnlocker::ExitIsolateScope::ExitIsolateScope (Isolate * isolate)
  : isolate (isolate)
{
  isolate->Exit ();
}

ScriptUnlocker::ExitIsolateScope::~ExitIsolateScope ()
{
  isolate->Enter ();
}

ScriptUnlocker::ExitInterceptorScope::ExitInterceptorScope (
    GumV8Core * core,
    gboolean transaction_released)
  : interceptor (core->script->interceptor.interceptor)
{
  if (!transaction_released)
    gum_interceptor_end_transaction (interceptor);
}

ScriptUnlocker::ExitInterceptorScope::~ExitInterceptorScope ()
{
  gum_interceptor_begin_transaction (interceptor);
}

GumV8InterceptorIgnoreScope::GumV8InterceptorIgnoreScope ()
{
  interceptor = gum_interceptor_obtain ();
  gum_interceptor_ignore_current_thread (interceptor);
}

GumV8InterceptorIgnoreScope::~GumV8InterceptorIgnoreScope ()
{
  gum_interceptor_unignore_current_thread (interceptor);
  g_object_unref (interceptor);
}

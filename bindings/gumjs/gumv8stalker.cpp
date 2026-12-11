/*
 * Copyright (C) 2010-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumv8stalker.h"

#include "gumv8eventsink.h"
#include "gumv8macros.h"
#include "gumv8scope.h"

#include <glib/gprintf.h>
#include <gum/gumstalker-priv.h>

#define GUMJS_MODULE_NAME Stalker

#define GUM_V8_TYPE_CALLBACK_TRANSFORMER \
    (gum_v8_callback_transformer_get_type ())
#define GUM_V8_CALLBACK_TRANSFORMER_CAST(obj) \
    ((GumV8CallbackTransformer *) (obj))

using namespace v8;

struct GumV8FollowAnchor
{
  Global<Array> * arguments;
  GPtrArray * cmodules;

  GumV8Core * core;
};

struct GumV8Callout
{
  Global<Function> * callback;
  Global<Value> * data;

  GumV8Stalker * module;
};

struct GumV8CalloutSite
{
  Global<Value> * data;
  guint32 callout_index;
  guint32 n_pointers;
  guint32 text_size;
  gconstpointer pointers[];
};

struct GumV8CallbackTransformer
{
  GObject parent;

  Global<Function> * callback;
  gboolean cacheable;
  GumV8Callout * callouts;
  guint n_callouts;
  Global<Function> * encode_data;
  Global<Function> * decode_data;
  GPtrArray * callout_data;

  GumV8Stalker * module;
};

struct GumV8CallbackTransformerClass
{
  GObjectClass parent_class;
};

struct GumV8StalkerIterator
{
  GumStalkerIterator * handle;
  GumV8CallbackTransformer * transformer;
  gboolean marked_uncacheable;
  GumV8InstructionValue * instruction;

  GumV8Stalker * module;
};

struct GumV8StalkerDefaultIterator
{
  GumV8DefaultWriter parent;
  GumV8StalkerIterator iterator;
};

struct GumV8StalkerSpecialIterator
{
  GumV8SpecialWriter parent;
  GumV8StalkerIterator iterator;
};

struct GumV8CallProbe
{
  Global<Function> * callback;

  GumV8Stalker * module;
};

static gboolean gum_v8_stalker_on_flush_timer_tick (GumV8Stalker * self);

GUMJS_DECLARE_GETTER (gumjs_stalker_get_trust_threshold)
GUMJS_DECLARE_SETTER (gumjs_stalker_set_trust_threshold)

GUMJS_DECLARE_GETTER (gumjs_stalker_get_cache_dir)
GUMJS_DECLARE_SETTER (gumjs_stalker_set_cache_dir)

GUMJS_DECLARE_GETTER (gumjs_stalker_get_queue_capacity)
GUMJS_DECLARE_SETTER (gumjs_stalker_set_queue_capacity)

GUMJS_DECLARE_GETTER (gumjs_stalker_get_queue_drain_interval)
GUMJS_DECLARE_SETTER (gumjs_stalker_set_queue_drain_interval)

GUMJS_DECLARE_FUNCTION (gumjs_stalker_flush)
GUMJS_DECLARE_FUNCTION (gumjs_stalker_garbage_collect)
GUMJS_DECLARE_FUNCTION (gumjs_stalker_exclude)
GUMJS_DECLARE_FUNCTION (gumjs_stalker_follow)
static GArray * gum_v8_cache_regions_get (Local<Object> value,
    GumV8Core * core);
static void gum_v8_cache_region_clear (GumStalkerCacheRegion * region);
static gboolean gum_v8_callback_transformer_declare_callouts (
    GumV8CallbackTransformer * self, Local<Array> callouts, GumV8Core * core);
static GumV8FollowAnchor * gum_v8_follow_anchor_new (GumV8Stalker * module,
    const GumV8Args * args, gconstpointer transform, gconstpointer on_event,
    gconstpointer restore);
static void gum_v8_follow_anchor_free (GumV8FollowAnchor * self);
static void gum_v8_follow_anchor_hold_cmodule (GumV8FollowAnchor * self,
    GumV8CModule * cmodule, gconstpointer code);
GUMJS_DECLARE_FUNCTION (gumjs_stalker_unfollow)
GUMJS_DECLARE_FUNCTION (gumjs_stalker_invalidate)
GUMJS_DECLARE_FUNCTION (gumjs_stalker_add_call_probe)
GUMJS_DECLARE_FUNCTION (gumjs_stalker_remove_call_probe)
GUMJS_DECLARE_FUNCTION (gumjs_stalker_parse)

static gboolean gum_v8_callback_transformer_check_cacheable (
    GumV8CallbackTransformer * self, GumStalkerIterator * iterator);
static void gum_v8_callback_transformer_iface_init (gpointer g_iface,
    gpointer iface_data);
static void gum_v8_callback_transformer_dispose (GObject * object);
static void gum_v8_callout_data_free (Global<Value> * data);
G_DEFINE_TYPE_EXTENDED (GumV8CallbackTransformer,
                        gum_v8_callback_transformer,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (GUM_TYPE_STALKER_TRANSFORMER,
                            gum_v8_callback_transformer_iface_init))

static gboolean gum_v8_stalker_iterator_find_declared_callout (
    GumV8StalkerIterator * self, Local<Function> callback, Isolate * isolate,
    guint * index);
static void gum_v8_stalker_iterator_put_callout_site (
    GumV8StalkerIterator * self, guint index, Local<Value> data,
    Isolate * isolate);
static gsize gum_v8_callout_site_measure (guint n_pointers, gsize text_size);

static GumV8StalkerDefaultIterator *
    gum_v8_stalker_default_iterator_new_persistent (GumV8Stalker * parent);
static void gum_v8_stalker_default_iterator_release_persistent (
    GumV8StalkerDefaultIterator * self);
static void gum_v8_stalker_default_iterator_on_weak_notify (
    const WeakCallbackInfo<GumV8StalkerDefaultIterator> & info);
static void gum_v8_stalker_default_iterator_free (
    GumV8StalkerDefaultIterator * self);
static void gum_v8_stalker_default_iterator_reset (
    GumV8StalkerDefaultIterator * self, GumV8CallbackTransformer * transformer,
    GumStalkerIterator * handle, GumStalkerOutput * output);
GUMJS_DECLARE_GETTER (gumjs_stalker_default_iterator_get_memory_access)
GUMJS_DECLARE_FUNCTION (gumjs_stalker_default_iterator_next)
GUMJS_DECLARE_FUNCTION (gumjs_stalker_default_iterator_keep)
GUMJS_DECLARE_FUNCTION (gumjs_stalker_default_iterator_put_callout)
GUMJS_DECLARE_FUNCTION (gumjs_stalker_default_iterator_put_chaining_jump)
GUMJS_DECLARE_FUNCTION (gumjs_stalker_default_iterator_put_chaining_return)
GUMJS_DECLARE_FUNCTION (gumjs_stalker_default_iterator_get_user_data_reg)
GUMJS_DECLARE_FUNCTION (gumjs_stalker_default_iterator_release_user_data_reg)
GUMJS_DECLARE_FUNCTION (gumjs_stalker_default_iterator_mark_uncacheable)

static GumV8StalkerSpecialIterator *
    gum_v8_stalker_special_iterator_new_persistent (GumV8Stalker * parent);
static void gum_v8_stalker_special_iterator_release_persistent (
    GumV8StalkerSpecialIterator * self);
static void gum_v8_stalker_special_iterator_on_weak_notify (
    const WeakCallbackInfo<GumV8StalkerSpecialIterator> & info);
static void gum_v8_stalker_special_iterator_free (
    GumV8StalkerSpecialIterator * self);
static void gum_v8_stalker_special_iterator_reset (
    GumV8StalkerSpecialIterator * self, GumV8CallbackTransformer * transformer,
    GumStalkerIterator * handle, GumStalkerOutput * output);
GUMJS_DECLARE_GETTER (gumjs_stalker_special_iterator_get_memory_access)
GUMJS_DECLARE_FUNCTION (gumjs_stalker_special_iterator_next)
GUMJS_DECLARE_FUNCTION (gumjs_stalker_special_iterator_keep)
GUMJS_DECLARE_FUNCTION (gumjs_stalker_special_iterator_put_callout)
GUMJS_DECLARE_FUNCTION (gumjs_stalker_special_iterator_put_chaining_jump)
GUMJS_DECLARE_FUNCTION (gumjs_stalker_special_iterator_put_chaining_return)
GUMJS_DECLARE_FUNCTION (gumjs_stalker_special_iterator_get_user_data_reg)
GUMJS_DECLARE_FUNCTION (gumjs_stalker_special_iterator_release_user_data_reg)
GUMJS_DECLARE_FUNCTION (gumjs_stalker_special_iterator_mark_uncacheable)

static void gum_v8_callout_free (GumV8Callout * callout);
static void gum_v8_declared_callout_on_invoke (GumCpuContext * cpu_context,
    gpointer index);
static void gum_v8_callout_site_on_invoke (GumCpuContext * cpu_context,
    GumV8CalloutSite * site);
static void gum_v8_callout_on_invoke (GumCpuContext * cpu_context,
    GumV8Callout * self);
static void gum_v8_callout_invoke (GumV8Callout * self,
    GumCpuContext * cpu_context, GumV8CallbackTransformer * transformer,
    GumV8CalloutSite * site);
static Local<Value> gum_v8_callout_site_get_data (GumV8CalloutSite * self,
    GumV8CallbackTransformer * transformer, ScriptScope & scope);
static GumV8CallbackTransformer * gum_v8_callback_transformer_get_current ();

static void gum_v8_call_probe_free (GumV8CallProbe * probe);
static void gum_v8_call_probe_on_fire (GumCallDetails * details,
    GumV8CallProbe * self);

static Intercepted gumjs_probe_args_get_nth (uint32_t index,
    const PropertyCallbackInfo<Value> & info);
static Intercepted gumjs_probe_args_set_nth (uint32_t index,
    Local<Value> value, const PropertyCallbackInfo<Boolean> & info);

static GumV8StalkerDefaultIterator * gum_v8_stalker_obtain_default_iterator (
    GumV8Stalker * self);
static void gum_v8_stalker_release_default_iterator (GumV8Stalker * self,
    GumV8StalkerDefaultIterator * iterator);
static GumV8StalkerSpecialIterator * gum_v8_stalker_obtain_special_iterator (
    GumV8Stalker * self);
static void gum_v8_stalker_release_special_iterator (GumV8Stalker * self,
    GumV8StalkerSpecialIterator * iterator);
static GumV8InstructionValue * gum_v8_stalker_obtain_instruction (
    GumV8Stalker * self);
static void gum_v8_stalker_release_instruction (GumV8Stalker * self,
    GumV8InstructionValue * value);

static Local<Value> gum_make_pointer (gpointer value, gboolean stringify,
    GumV8Core * core);

static const GumV8Property gumjs_stalker_values[] =
{
  {
    "trustThreshold",
    gumjs_stalker_get_trust_threshold,
    gumjs_stalker_set_trust_threshold
  },
  {
    "cacheDir",
    gumjs_stalker_get_cache_dir,
    gumjs_stalker_set_cache_dir
  },
  {
    "queueCapacity",
    gumjs_stalker_get_queue_capacity,
    gumjs_stalker_set_queue_capacity
  },
  {
    "queueDrainInterval",
    gumjs_stalker_get_queue_drain_interval,
    gumjs_stalker_set_queue_drain_interval
  },

  { NULL, NULL, NULL }
};

static const GumV8Function gumjs_stalker_functions[] =
{
  { "flush", gumjs_stalker_flush },
  { "garbageCollect", gumjs_stalker_garbage_collect },
  { "_exclude", gumjs_stalker_exclude },
  { "_follow", gumjs_stalker_follow },
  { "unfollow", gumjs_stalker_unfollow },
  { "invalidate", gumjs_stalker_invalidate },
  { "addCallProbe", gumjs_stalker_add_call_probe },
  { "removeCallProbe", gumjs_stalker_remove_call_probe },
  { "_parse", gumjs_stalker_parse },

  { NULL, NULL }
};

static const GumV8Property gumjs_stalker_default_iterator_values[] =
{
  { "memoryAccess", gumjs_stalker_default_iterator_get_memory_access, NULL },

  { NULL, NULL, NULL }
};

static const GumV8Function gumjs_stalker_default_iterator_functions[] =
{
  { "next", gumjs_stalker_default_iterator_next },
  { "keep", gumjs_stalker_default_iterator_keep },
  { "putCallout", gumjs_stalker_default_iterator_put_callout },
  { "putChainingJump", gumjs_stalker_default_iterator_put_chaining_jump },
  { "putChainingReturn", gumjs_stalker_default_iterator_put_chaining_return },
  { "getUserDataReg", gumjs_stalker_default_iterator_get_user_data_reg },
  { "releaseUserDataReg",
    gumjs_stalker_default_iterator_release_user_data_reg },
  { "markUncacheable", gumjs_stalker_default_iterator_mark_uncacheable },

  { NULL, NULL }
};

static const GumV8Property gumjs_stalker_special_iterator_values[] =
{
  { "memoryAccess", gumjs_stalker_special_iterator_get_memory_access, NULL },

  { NULL, NULL, NULL }
};

static const GumV8Function gumjs_stalker_special_iterator_functions[] =
{
  { "next", gumjs_stalker_special_iterator_next },
  { "keep", gumjs_stalker_special_iterator_keep },
  { "putCallout", gumjs_stalker_special_iterator_put_callout },
  { "putChainingJump", gumjs_stalker_special_iterator_put_chaining_jump },
  { "putChainingReturn", gumjs_stalker_special_iterator_put_chaining_return },
  { "getUserDataReg", gumjs_stalker_special_iterator_get_user_data_reg },
  { "releaseUserDataReg",
    gumjs_stalker_special_iterator_release_user_data_reg },
  { "markUncacheable", gumjs_stalker_special_iterator_mark_uncacheable },

  { NULL, NULL }
};

void
_gum_v8_stalker_init (GumV8Stalker * self,
                      GumV8CodeWriter * writer,
                      GumV8Instruction * instruction,
                      GumV8CModule * cmodule,
                      GumV8Core * core,
                      Local<ObjectTemplate> scope)
{
  auto isolate = core->isolate;

  self->writer = writer;
  self->instruction = instruction;
  self->cmodule = cmodule;
  self->core = core;

  self->stalker = NULL;
  self->queue_capacity = 16384;
  self->queue_drain_interval = 250;

  self->flush_timer = NULL;

  self->default_iterators = g_hash_table_new_full (NULL, NULL, NULL,
      (GDestroyNotify) gum_v8_stalker_default_iterator_free);
  self->special_iterators = g_hash_table_new_full (NULL, NULL, NULL,
      (GDestroyNotify) gum_v8_stalker_special_iterator_free);

  auto module = External::New (isolate, self, kExternalPointerTypeTagDefault);

  auto stalker = _gum_v8_create_module ("Stalker", scope, isolate);
  _gum_v8_module_add (module, stalker, gumjs_stalker_values, isolate);
  _gum_v8_module_add (module, stalker, gumjs_stalker_functions, isolate);

  {
    auto iter = _gum_v8_create_class ("StalkerDefaultIterator", nullptr, scope,
        module, isolate);
    auto default_writer = Local<FunctionTemplate>::New (isolate,
        *writer->GUM_V8_DEFAULT_WRITER_FIELD);
    iter->Inherit (default_writer);
    _gum_v8_class_add (iter, gumjs_stalker_default_iterator_values, module,
        isolate);
    _gum_v8_class_add (iter, gumjs_stalker_default_iterator_functions, module,
        isolate);
    iter->InstanceTemplate ()->SetInternalFieldCount (2);
    self->default_iterator = new Global<FunctionTemplate> (isolate, iter);
  }

  {
    auto iter = _gum_v8_create_class ("StalkerSpecialIterator", nullptr, scope,
        module, isolate);
    auto special_writer = Local<FunctionTemplate>::New (isolate,
        *writer->GUM_V8_SPECIAL_WRITER_FIELD);
    iter->Inherit (special_writer);
    _gum_v8_class_add (iter, gumjs_stalker_special_iterator_values, module,
        isolate);
    _gum_v8_class_add (iter, gumjs_stalker_special_iterator_functions, module,
        isolate);
    iter->InstanceTemplate ()->SetInternalFieldCount (2);
    self->special_iterator = new Global<FunctionTemplate> (isolate, iter);
  }
}

void
_gum_v8_stalker_realize (GumV8Stalker * self)
{
  auto isolate = self->core->isolate;
  auto context = isolate->GetCurrentContext ();

  {
    auto iter = Local<FunctionTemplate>::New (isolate, *self->default_iterator);
    auto iter_value = iter->GetFunction (context).ToLocalChecked ()
        ->NewInstance (context, 0, nullptr).ToLocalChecked ();
    self->default_iterator_value = new Global<Object> (isolate, iter_value);
  }

  {
    auto iter = Local<FunctionTemplate>::New (isolate, *self->special_iterator);
    auto iter_value = iter->GetFunction (context).ToLocalChecked ()
        ->NewInstance (context, 0, nullptr).ToLocalChecked ();
    self->special_iterator_value = new Global<Object> (isolate, iter_value);
  }

  auto args = ObjectTemplate::New (isolate);
  args->SetInternalFieldCount (2);
  args->SetHandler (IndexedPropertyHandlerConfiguration (
      gumjs_probe_args_get_nth, gumjs_probe_args_set_nth));
  self->probe_args = new Global<ObjectTemplate> (isolate, args);

  self->cached_default_iterator =
      gum_v8_stalker_default_iterator_new_persistent (self);
  self->cached_default_iterator_in_use = FALSE;

  self->cached_special_iterator =
      gum_v8_stalker_special_iterator_new_persistent (self);
  self->cached_special_iterator_in_use = FALSE;

  self->cached_instruction =
      _gum_v8_instruction_new_persistent (self->instruction);
  self->cached_instruction_in_use = FALSE;
}

void
_gum_v8_stalker_flush (GumV8Stalker * self)
{
  auto core = self->core;
  gboolean pending_garbage;

  if (self->stalker == NULL)
    return;

  {
    ScriptUnlocker unlocker (core);

    gum_stalker_stop (self->stalker);

    pending_garbage = gum_stalker_garbage_collect (self->stalker);
  }

  if (pending_garbage)
  {
    if (self->flush_timer == NULL)
    {
      auto source = g_timeout_source_new (10);
      g_source_set_callback (source,
          (GSourceFunc) gum_v8_stalker_on_flush_timer_tick, self, NULL);
      self->flush_timer = source;

      _gum_v8_core_pin (core);

      {
        ScriptUnlocker unlocker (core);

        g_source_attach (source,
            gum_script_scheduler_get_js_context (core->scheduler));
        g_source_unref (source);
      }
    }
  }
  else
  {
    g_object_unref (self->stalker);
    self->stalker = NULL;
  }
}

static gboolean
gum_v8_stalker_on_flush_timer_tick (GumV8Stalker * self)
{
  gboolean pending_garbage;

  pending_garbage = gum_stalker_garbage_collect (self->stalker);
  if (!pending_garbage)
  {
    GumV8Core * core = self->core;

    ScriptScope scope (core->script);
    _gum_v8_core_unpin (core);
    self->flush_timer = NULL;
  }

  return pending_garbage;
}

void
_gum_v8_stalker_dispose (GumV8Stalker * self)
{
  g_assert (self->flush_timer == NULL);

  _gum_v8_instruction_release_persistent (self->cached_instruction);
  self->cached_instruction = NULL;

  gum_v8_stalker_special_iterator_release_persistent (
      self->cached_special_iterator);
  self->cached_special_iterator = NULL;

  gum_v8_stalker_default_iterator_release_persistent (
      self->cached_default_iterator);
  self->cached_default_iterator = NULL;

  delete self->probe_args;
  self->probe_args = nullptr;

  delete self->special_iterator_value;
  self->special_iterator_value = nullptr;

  delete self->default_iterator_value;
  self->default_iterator_value = nullptr;

  delete self->special_iterator;
  self->special_iterator = nullptr;

  delete self->default_iterator;
  self->default_iterator = nullptr;

  g_hash_table_unref (self->special_iterators);
  self->special_iterators = NULL;

  g_hash_table_unref (self->default_iterators);
  self->default_iterators = NULL;
}

void
_gum_v8_stalker_finalize (GumV8Stalker * self)
{
}

GumStalker *
_gum_v8_stalker_get (GumV8Stalker * self)
{
  if (self->stalker == NULL)
    self->stalker = gum_stalker_new ();

  return self->stalker;
}

void
_gum_v8_stalker_process_pending (GumV8Stalker * self,
                                 ScriptStalkerScope * scope)
{
  if (scope->pending_level > 0)
  {
    gum_stalker_follow_me (_gum_v8_stalker_get (self), scope->transformer,
        scope->sink);
  }
  else if (scope->pending_level < 0)
  {
    gum_stalker_unfollow_me (_gum_v8_stalker_get (self));
  }
  scope->pending_level = 0;

  g_clear_object (&scope->sink);
  g_clear_object (&scope->transformer);
}

GUMJS_DEFINE_GETTER (gumjs_stalker_get_trust_threshold)
{
  auto stalker = _gum_v8_stalker_get (module);

  info.GetReturnValue ().Set (gum_stalker_get_trust_threshold (stalker));
}

GUMJS_DEFINE_SETTER (gumjs_stalker_set_trust_threshold)
{
  auto stalker = _gum_v8_stalker_get (module);

  gint threshold;
  if (!_gum_v8_int_get (value, &threshold, core))
    return;

  gum_stalker_set_trust_threshold (stalker, threshold);
}

GUMJS_DEFINE_GETTER (gumjs_stalker_get_cache_dir)
{
  auto stalker = _gum_v8_stalker_get (module);

  auto path = gum_stalker_get_cache_dir (stalker);
  if (path == NULL)
  {
    info.GetReturnValue ().SetNull ();
    return;
  }

  info.GetReturnValue ().Set (
      String::NewFromUtf8 (isolate, path).ToLocalChecked ());
}

GUMJS_DEFINE_SETTER (gumjs_stalker_set_cache_dir)
{
  auto stalker = _gum_v8_stalker_get (module);

  if (value->IsNull ())
  {
    gum_stalker_set_cache_dir (stalker, NULL, NULL);
    return;
  }

  if (!value->IsString ())
  {
    _gum_v8_throw_ascii_literal (isolate, "expected a string");
    return;
  }

  String::Utf8Value path (isolate, value);
  GError * error = NULL;
  gum_stalker_set_cache_dir (stalker, *path, &error);
  _gum_v8_maybe_throw (isolate, &error);
}

GUMJS_DEFINE_GETTER (gumjs_stalker_get_queue_capacity)
{
  info.GetReturnValue ().Set (module->queue_capacity);
}

GUMJS_DEFINE_SETTER (gumjs_stalker_set_queue_capacity)
{
  guint capacity;
  if (!_gum_v8_uint_get (value, &capacity, core))
    return;

  module->queue_capacity = capacity;
}

GUMJS_DEFINE_GETTER (gumjs_stalker_get_queue_drain_interval)
{
  info.GetReturnValue ().Set (module->queue_drain_interval);
}

GUMJS_DEFINE_SETTER (gumjs_stalker_set_queue_drain_interval)
{
  guint interval;
  if (!_gum_v8_uint_get (value, &interval, core))
    return;

  module->queue_drain_interval = interval;
}

GUMJS_DEFINE_FUNCTION (gumjs_stalker_flush)
{
  auto stalker = _gum_v8_stalker_get (module);

  gum_stalker_flush (stalker);
}

GUMJS_DEFINE_FUNCTION (gumjs_stalker_garbage_collect)
{
  auto stalker = _gum_v8_stalker_get (module);

  gum_stalker_garbage_collect (stalker);
}

GUMJS_DEFINE_FUNCTION (gumjs_stalker_exclude)
{
  auto stalker = _gum_v8_stalker_get (module);

  gpointer base;
  gsize size;
  if (!_gum_v8_args_parse (args, "pZ", &base, &size))
    return;

  GumMemoryRange range;
  range.base_address = GUM_ADDRESS (base);
  range.size = size;

  gum_stalker_exclude (stalker, &range);
}

GUMJS_DEFINE_FUNCTION (gumjs_stalker_follow)
{
  auto stalker = _gum_v8_stalker_get (module);

  GumThreadId thread_id;

  Local<Function> transformer_callback_js;
  GumStalkerTransformerCallback transformer_callback_c;

  GumV8EventSinkOptions so;
  so.core = core;
  so.main_context = gum_script_scheduler_get_js_context (core->scheduler);
  so.queue_capacity = module->queue_capacity;
  so.queue_drain_interval = module->queue_drain_interval;

  gpointer user_data;
  GArray * exclusions;
  gchar * cache_key;
  Local<Object> cache_regions_value;
  GumStalkerUserDataUse cache_user_data_use;
  gpointer cache_restore;
  Local<Array> cache_callouts;
  Local<Function> encode_callout_data, decode_callout_data;

  if (!_gum_v8_args_parse (args, "ZF*?uF?F?ppRs?OupAFF", &thread_id,
      &transformer_callback_js, &transformer_callback_c,
      &so.event_mask, &so.on_receive, &so.on_call_summary,
      &so.on_event, &user_data, &exclusions, &cache_key,
      &cache_regions_value, &cache_user_data_use, &cache_restore,
      &cache_callouts, &encode_callout_data, &decode_callout_data))
    return;

  GError * error = NULL;
  if (cache_key != NULL && !gum_stalker_check_cache_support (stalker, &error))
  {
    g_array_free (exclusions, TRUE);
    _gum_v8_maybe_throw (isolate, &error);
    return;
  }

  so.user_data = user_data;

  GumStalkerTransformer * transformer = NULL;
  GumV8CallbackTransformer * cbt = NULL;

  if (!transformer_callback_js.IsEmpty ())
  {
    cbt = (GumV8CallbackTransformer *)
        g_object_new (GUM_V8_TYPE_CALLBACK_TRANSFORMER, NULL);
    cbt->callback = new Global<Function> (isolate, transformer_callback_js);
    cbt->encode_data = new Global<Function> (isolate, encode_callout_data);
    cbt->decode_data = new Global<Function> (isolate, decode_callout_data);
    cbt->module = module;

    transformer = GUM_STALKER_TRANSFORMER (cbt);
  }
  else if (transformer_callback_c != NULL)
  {
    transformer = gum_stalker_transformer_make_from_callback (
        transformer_callback_c, user_data, NULL);
  }

  if (cache_key != NULL)
  {
    auto cache_regions = gum_v8_cache_regions_get (cache_regions_value, core);
    if (cache_regions == NULL)
    {
      g_clear_object (&transformer);
      g_array_free (exclusions, TRUE);
      return;
    }

    if (cbt != NULL)
    {
      cbt->cacheable = TRUE;

      if (!gum_v8_callback_transformer_declare_callouts (cbt, cache_callouts,
          core))
      {
        g_array_free (cache_regions, TRUE);
        g_clear_object (&transformer);
        g_array_free (exclusions, TRUE);
        return;
      }
    }

    auto cacheable_transformer = gum_stalker_transformer_make_cacheable (
        transformer, cache_key,
        (const GumStalkerCacheRegion *) cache_regions->data,
        cache_regions->len, cache_user_data_use,
        GUM_POINTER_TO_FUNCPTR (GumStalkerRestoreBlocksFunc, cache_restore),
        user_data, NULL);
    g_array_free (cache_regions, TRUE);
    g_clear_object (&transformer);
    transformer = cacheable_transformer;
  }

  if (exclusions->len != 0)
  {
    auto excluding_transformer = gum_stalker_transformer_make_excluding (
        transformer, (const GumMemoryRange *) exclusions->data,
        exclusions->len);
    g_clear_object (&transformer);
    transformer = excluding_transformer;
  }
  g_array_free (exclusions, TRUE);

  if (cbt != NULL)
    g_object_set_data (G_OBJECT (transformer), "gumjs-transformer", cbt);

  if (transformer_callback_c != NULL || so.on_event != NULL ||
      cache_restore != NULL)
  {
    if (transformer == NULL)
      transformer = gum_stalker_transformer_make_default ();

    g_object_set_data_full (G_OBJECT (transformer), "anchor",
        gum_v8_follow_anchor_new (module, args,
            GUM_FUNCPTR_TO_POINTER (transformer_callback_c),
            GUM_FUNCPTR_TO_POINTER (so.on_event), cache_restore),
        (GDestroyNotify) gum_v8_follow_anchor_free);
  }

  auto sink = gum_v8_event_sink_new (&so);
  if (thread_id == gum_process_get_current_thread_id ())
  {
    ScriptStalkerScope * scope = &core->current_scope->stalker_scope;

    scope->pending_level = 1;

    g_clear_object (&scope->transformer);
    g_clear_object (&scope->sink);
    scope->transformer = transformer;
    scope->sink = sink;
  }
  else
  {
    gum_stalker_follow (stalker, thread_id, transformer, sink);
    g_object_unref (sink);
    g_clear_object (&transformer);
  }
}

static GArray *
gum_v8_cache_regions_get (Local<Object> value,
                          GumV8Core * core)
{
  auto isolate = core->isolate;
  auto context = isolate->GetCurrentContext ();

  if (!value->IsArray ())
  {
    _gum_v8_throw_ascii_literal (isolate, "expected an array of regions");
    return NULL;
  }
  auto region_values = value.As<Array> ();

  uint32_t length = region_values->Length ();
  auto regions = g_array_sized_new (FALSE, FALSE,
      sizeof (GumStalkerCacheRegion), length);
  g_array_set_clear_func (regions, (GDestroyNotify) gum_v8_cache_region_clear);
  for (uint32_t i = 0; i != length; i++)
  {
    Local<Value> region_value, name_value;
    GumStalkerCacheRegion region;
    if (!region_values->Get (context, i).ToLocal (&region_value) ||
        !_gum_v8_memory_range_get (region_value, &region.range, core) ||
        !region_value.As<Object> ()->Get (context,
          _gum_v8_string_new_ascii (isolate, "name")).ToLocal (&name_value))
    {
      g_array_free (regions, TRUE);
      return NULL;
    }
    if (!name_value->IsString ())
    {
      _gum_v8_throw_ascii_literal (isolate,
          "region object has an invalid or missing name property");
      g_array_free (regions, TRUE);
      return NULL;
    }

    String::Utf8Value name (isolate, name_value);
    region.name = g_strdup (*name);
    g_array_append_val (regions, region);
  }

  return regions;
}

static void
gum_v8_cache_region_clear (GumStalkerCacheRegion * region)
{
  g_free ((gchar *) region->name);
}

static gboolean
gum_v8_callback_transformer_declare_callouts (GumV8CallbackTransformer * self,
                                              Local<Array> callouts,
                                              GumV8Core * core)
{
  auto isolate = core->isolate;
  auto context = isolate->GetCurrentContext ();

  uint32_t n = callouts->Length ();
  self->callouts = g_new (GumV8Callout, n);

  for (uint32_t i = 0; i != n; i++)
  {
    Local<Value> callback;
    if (!callouts->Get (context, i).ToLocal (&callback))
      return FALSE;

    auto callout = &self->callouts[i];
    callout->callback =
        new Global<Function> (isolate, callback.As<Function> ());
    callout->data = nullptr;
    callout->module = self->module;

    self->n_callouts++;
  }

  return TRUE;
}

static GumV8FollowAnchor *
gum_v8_follow_anchor_new (GumV8Stalker * module,
                          const GumV8Args * args,
                          gconstpointer transform,
                          gconstpointer on_event,
                          gconstpointer restore)
{
  auto core = module->core;
  auto isolate = core->isolate;
  auto context = isolate->GetCurrentContext ();
  auto info = args->info;

  auto anchor = g_slice_new (GumV8FollowAnchor);

  auto arguments = Array::New (isolate, info->Length ());
  for (int i = 0; i != info->Length (); i++)
    arguments->Set (context, i, (*info)[i]).Check ();
  anchor->arguments = new Global<Array> (isolate, arguments);

  anchor->cmodules = g_ptr_array_new_with_free_func (
      (GDestroyNotify) _gum_v8_cmodule_entry_unref);
  gum_v8_follow_anchor_hold_cmodule (anchor, module->cmodule, transform);
  gum_v8_follow_anchor_hold_cmodule (anchor, module->cmodule, on_event);
  gum_v8_follow_anchor_hold_cmodule (anchor, module->cmodule, restore);

  anchor->core = core;

  return anchor;
}

static void
gum_v8_follow_anchor_free (GumV8FollowAnchor * self)
{
  {
    ScriptScope scope (self->core->script);

    g_ptr_array_unref (self->cmodules);
    delete self->arguments;
  }

  g_slice_free (GumV8FollowAnchor, self);
}

static void
gum_v8_follow_anchor_hold_cmodule (GumV8FollowAnchor * self,
                                   GumV8CModule * cmodule,
                                   gconstpointer code)
{
  auto entry = _gum_v8_cmodule_find_entry (cmodule, code);
  if (entry != NULL)
    g_ptr_array_add (self->cmodules, _gum_v8_cmodule_entry_ref (entry));
}

GUMJS_DEFINE_FUNCTION (gumjs_stalker_unfollow)
{
  GumStalker * stalker;
  GumThreadId current_thread_id = gum_process_get_current_thread_id ();

  stalker = _gum_v8_stalker_get (module);

  GumThreadId thread_id = current_thread_id;
  if (!_gum_v8_args_parse (args, "|Z", &thread_id))
    return;

  if (thread_id == current_thread_id)
    core->current_scope->stalker_scope.pending_level--;
  else
    gum_stalker_unfollow (stalker, thread_id);
}

GUMJS_DEFINE_FUNCTION (gumjs_stalker_invalidate)
{
  GumStalker * stalker = _gum_v8_stalker_get (module);

  if (info.Length () <= 1)
  {
    gpointer address;
    if (!_gum_v8_args_parse (args, "p", &address))
      return;

    gum_stalker_invalidate (stalker, address);
  }
  else
  {
    GumThreadId thread_id;
    gpointer address;
    if (!_gum_v8_args_parse (args, "Zp", &thread_id, &address))
      return;

    {
      ScriptUnlocker unlocker (core);

      gum_stalker_invalidate_for_thread (stalker, thread_id, address);
    }
  }
}

GUMJS_DEFINE_FUNCTION (gumjs_stalker_add_call_probe)
{
  GumStalker * stalker = _gum_v8_stalker_get (module);

  gpointer target_address;
  Local<Function> callback_js;
  GumCallProbeCallback callback_c;
  gpointer user_data = NULL;
  if (!_gum_v8_args_parse (args, "pF*|p", &target_address, &callback_js,
      &callback_c, &user_data))
    return;

  GumProbeId id;
  if (!callback_js.IsEmpty ())
  {
    auto probe = g_slice_new (GumV8CallProbe);
    probe->callback = new Global<Function> (isolate, callback_js);
    probe->module = module;

    id = gum_stalker_add_call_probe (stalker, target_address,
        (GumCallProbeCallback) gum_v8_call_probe_on_fire, probe,
        (GDestroyNotify) gum_v8_call_probe_free);
  }
  else
  {
    id = gum_stalker_add_call_probe (stalker, target_address, callback_c,
        user_data, NULL);
  }

  info.GetReturnValue ().Set (id);
}

GUMJS_DEFINE_FUNCTION (gumjs_stalker_remove_call_probe)
{
  GumProbeId id;
  if (!_gum_v8_args_parse (args, "u", &id))
    return;

  gum_stalker_remove_call_probe (_gum_v8_stalker_get (module), id);
}

GUMJS_DEFINE_FUNCTION (gumjs_stalker_parse)
{
  auto context = isolate->GetCurrentContext ();

  Local<Value> events_value;
  gboolean annotate, stringify;
  if (!_gum_v8_args_parse (args, "Vtt", &events_value, &annotate, &stringify))
    return;

  if (!events_value->IsArrayBuffer ())
  {
    _gum_v8_throw_ascii_literal (isolate, "expected an ArrayBuffer");
    return;
  }

  auto events_store = events_value.As<ArrayBuffer> ()->GetBackingStore ();
  const GumEvent * events = (const GumEvent *) events_store->Data ();
  size_t size = events_store->ByteLength ();
  if (size % sizeof (GumEvent) != 0)
  {
    _gum_v8_throw_ascii_literal (isolate, "invalid buffer shape");
    return;
  }

  size_t count = size / sizeof (GumEvent);

  auto rows = Array::New (isolate, (int) count);

  const GumEvent * ev;
  size_t row_index;
  for (ev = events, row_index = 0;
      row_index != count;
      ev++, row_index++)
  {
    Local<Array> row;
    guint column_index = 0;

    switch (ev->type)
    {
      case GUM_CALL:
      {
        const GumCallEvent * call = &ev->call;

        if (annotate)
        {
          row = Array::New (isolate, 4);
          row->Set (context, column_index++,
              _gum_v8_string_new_ascii (isolate, "call")).Check ();
        }
        else
        {
          row = Array::New (isolate, 3);
        }

        row->Set (context, column_index++,
            gum_make_pointer (call->location, stringify, core)).Check ();
        row->Set (context, column_index++,
            gum_make_pointer (call->target, stringify, core)).Check ();
        row->Set (context, column_index++, Integer::New (isolate, call->depth))
            .Check ();

        break;
      }
      case GUM_RET:
      {
        const GumRetEvent * ret = &ev->ret;

        if (annotate)
        {
          row = Array::New (isolate, 4);
          row->Set (context, column_index++,
              _gum_v8_string_new_ascii (isolate, "ret")).Check ();
        }
        else
        {
          row = Array::New (isolate, 3);
        }

        row->Set (context, column_index++,
            gum_make_pointer (ret->location, stringify, core)).Check ();
        row->Set (context, column_index++,
            gum_make_pointer (ret->target, stringify, core)).Check ();
        row->Set (context, column_index++, Integer::New (isolate, ret->depth))
            .Check ();

        break;
      }
      case GUM_EXEC:
      {
        const GumExecEvent * exec = &ev->exec;

        if (annotate)
        {
          row = Array::New (isolate, 2);
          row->Set (context, column_index++,
              _gum_v8_string_new_ascii (isolate, "exec")).Check ();
        }
        else
        {
          row = Array::New (isolate, 1);
        }

        row->Set (context, column_index++,
            gum_make_pointer (exec->location, stringify, core)).Check ();

        break;
      }
      case GUM_BLOCK:
      {
        const GumBlockEvent * block = &ev->block;

        if (annotate)
        {
          row = Array::New (isolate, 3);
          row->Set (context, column_index++,
              _gum_v8_string_new_ascii (isolate, "block")).Check ();
        }
        else
        {
          row = Array::New (isolate, 2);
        }

        row->Set (context, column_index++,
            gum_make_pointer (block->start, stringify, core)).Check ();
        row->Set (context, column_index++,
            gum_make_pointer (block->end, stringify, core)).Check ();

        break;
      }
      case GUM_COMPILE:
      {
        const GumCompileEvent * compile = &ev->compile;

        if (annotate)
        {
          row = Array::New (isolate, 3);
          row->Set (context, column_index++,
              _gum_v8_string_new_ascii (isolate, "compile")).Check ();
        }
        else
        {
          row = Array::New (isolate, 2);
        }

        row->Set (context, column_index++,
            gum_make_pointer (compile->start, stringify, core)).Check ();
        row->Set (context, column_index++,
            gum_make_pointer (compile->end, stringify, core)).Check ();

        break;
      }
      default:
        _gum_v8_throw_ascii_literal (isolate, "invalid event type");
        return;
    }

    rows->Set (context, (uint32_t) row_index, row).Check ();
  }

  info.GetReturnValue ().Set (rows);
}

static void
gum_v8_callback_transformer_transform_block (
    GumStalkerTransformer * transformer,
    GumStalkerIterator * iterator,
    GumStalkerOutput * output)
{
  GumV8SystemErrorPreservationScope error_scope;

  auto self = GUM_V8_CALLBACK_TRANSFORMER_CAST (transformer);
  auto module = self->module;
  auto core = module->core;

  gboolean transform_failed;
  {
    ScriptScope scope (core->script);
    scope.UseStalkerStack (_gum_v8_stalker_get (module));
    auto isolate = core->isolate;
    auto context = isolate->GetCurrentContext ();

    auto callback = Local<Function>::New (isolate, *self->callback);

    GumV8StalkerDefaultIterator * default_iter = NULL;
    GumV8StalkerSpecialIterator * special_iter = NULL;
    Global<v8::Object> * iter_object_handle;
    if (output->encoding == GUM_INSTRUCTION_DEFAULT)
    {
      default_iter = gum_v8_stalker_obtain_default_iterator (module);
      gum_v8_stalker_default_iterator_reset (default_iter, self, iterator,
          output);
      iter_object_handle = default_iter->parent.object;
    }
    else
    {
      special_iter = gum_v8_stalker_obtain_special_iterator (module);
      gum_v8_stalker_special_iterator_reset (special_iter, self, iterator,
          output);
      iter_object_handle = special_iter->parent.object;
    }

    auto iter_object = Local<Object>::New (isolate, *iter_object_handle);

    auto recv = Undefined (isolate);
    Local<Value> argv[] = { iter_object };
    auto result = callback->Call (context, recv, G_N_ELEMENTS (argv), argv);
    transform_failed = result.IsEmpty ();
    if (transform_failed)
      scope.ProcessAnyPendingException ();
    else if (self->cacheable)
      transform_failed =
          !gum_v8_callback_transformer_check_cacheable (self, iterator);

    if (default_iter != NULL)
    {
      gum_v8_stalker_default_iterator_reset (default_iter, NULL, NULL, NULL);
      gum_v8_stalker_release_default_iterator (module, default_iter);
    }
    else
    {
      gum_v8_stalker_special_iterator_reset (special_iter, NULL, NULL, NULL);
      gum_v8_stalker_release_special_iterator (module, special_iter);
    }
  }

  if (transform_failed)
    gum_stalker_unfollow (module->stalker,
        _gum_stalker_iterator_get_thread_id (iterator));
}

static gboolean
gum_v8_callback_transformer_check_cacheable (GumV8CallbackTransformer * self,
                                             GumStalkerIterator * iterator)
{
#ifdef GUM_HAVE_STALKER_CACHE
  GumAddress address;
  if (!_gum_stalker_iterator_find_uncacheable_address (iterator, &address))
    return TRUE;

  auto core = self->module->core;
  auto message = g_strdup_printf ("reference to 0x%" G_GINT64_MODIFIER "x "
      "would make this block uncacheable: declare a region covering it in "
      "cache.regions, or call iterator.markUncacheable() first", address);
  _gum_v8_core_on_unhandled_exception (core, Exception::Error (
      _gum_v8_string_new_ascii (core->isolate, message)));
  g_free (message);

  return FALSE;
#else
  return TRUE;
#endif
}

static void
gum_v8_callback_transformer_class_init (GumV8CallbackTransformerClass * klass)
{
  auto object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = gum_v8_callback_transformer_dispose;
}

static void
gum_v8_callback_transformer_iface_init (gpointer g_iface,
                                        gpointer iface_data)
{
  auto iface = (GumStalkerTransformerInterface *) g_iface;

  iface->transform_block = gum_v8_callback_transformer_transform_block;
}

static void
gum_v8_callback_transformer_init (GumV8CallbackTransformer * self)
{
  self->callout_data = g_ptr_array_new ();
}

static void
gum_v8_callback_transformer_dispose (GObject * object)
{
  auto self = GUM_V8_CALLBACK_TRANSFORMER_CAST (object);

  ScriptScope scope (self->module->core->script);

  delete self->callback;
  self->callback = nullptr;

  for (guint i = 0; i != self->n_callouts; i++)
    delete self->callouts[i].callback;
  g_clear_pointer (&self->callouts, g_free);
  self->n_callouts = 0;

  delete self->encode_data;
  self->encode_data = nullptr;
  delete self->decode_data;
  self->decode_data = nullptr;

  if (self->callout_data != NULL)
  {
    g_ptr_array_foreach (self->callout_data,
        (GFunc) gum_v8_callout_data_free, NULL);
    g_clear_pointer (&self->callout_data, g_ptr_array_unref);
  }

  G_OBJECT_CLASS (gum_v8_callback_transformer_parent_class)->dispose (object);
}

static void
gum_v8_callout_data_free (Global<Value> * data)
{
  delete data;
}

static void
gum_v8_stalker_iterator_init (GumV8StalkerIterator * iter,
                              GumV8Stalker * parent)
{
  iter->handle = NULL;
  iter->transformer = NULL;
  iter->marked_uncacheable = FALSE;
  iter->instruction = NULL;

  iter->module = parent;
}

static void
gum_v8_stalker_iterator_reset (GumV8StalkerIterator * self,
                               GumV8CallbackTransformer * transformer,
                               GumStalkerIterator * handle)
{
  self->handle = handle;
  self->transformer = transformer;
  self->marked_uncacheable = FALSE;

  if (self->instruction != NULL)
  {
    self->instruction->insn = NULL;
    gum_v8_stalker_release_instruction (self->module, self->instruction);
  }
  self->instruction = (handle != NULL)
      ? gum_v8_stalker_obtain_instruction (self->module)
      : NULL;
}

static gboolean
gum_v8_stalker_iterator_check_valid (GumV8StalkerIterator * self,
                                     Isolate * isolate)
{
  if (self->handle == NULL)
  {
    _gum_v8_throw (isolate, "invalid operation");
    return FALSE;
  }

  return TRUE;
}

static void
gum_v8_stalker_iterator_get_memory_access (
    GumV8StalkerIterator * self,
    const PropertyCallbackInfo<Value> & info,
    Isolate * isolate)
{
  if (!gum_v8_stalker_iterator_check_valid (self, isolate))
    return;

  Local<String> val;
  switch (gum_stalker_iterator_get_memory_access (self->handle))
  {
    case GUM_MEMORY_ACCESS_OPEN:
      val = _gum_v8_string_new_ascii (isolate, "open");
      break;
    case GUM_MEMORY_ACCESS_EXCLUSIVE:
      val = _gum_v8_string_new_ascii (isolate, "exclusive");
      break;
    default:
      g_assert_not_reached ();
  }
  info.GetReturnValue ().Set (val);
}

static void
gum_v8_stalker_iterator_next (GumV8StalkerIterator * self,
                              const FunctionCallbackInfo<Value> & info,
                              Isolate * isolate)
{
  if (!gum_v8_stalker_iterator_check_valid (self, isolate))
    return;

  if (gum_stalker_iterator_next (self->handle, &self->instruction->insn))
  {
    info.GetReturnValue ().Set (
        Local<Object>::New (isolate, *self->instruction->object));
  }
  else
  {
    info.GetReturnValue ().SetNull ();
  }
}

static void
gum_v8_stalker_iterator_keep (GumV8StalkerIterator * self,
                              Isolate * isolate)
{
  if (!gum_v8_stalker_iterator_check_valid (self, isolate))
    return;

  gum_stalker_iterator_keep (self->handle);
}

static void
gum_v8_stalker_iterator_put_callout (GumV8StalkerIterator * self,
                                     const GumV8Args * args,
                                     Isolate * isolate)
{
  if (!gum_v8_stalker_iterator_check_valid (self, isolate))
    return;

  Local<Function> callback_js;
  GumStalkerCallout callback_c;
  Local<Value> data = Undefined (isolate);
  if (!_gum_v8_args_parse (args, "F*|V", &callback_js, &callback_c, &data))
    return;

  if (!callback_js.IsEmpty ())
  {
    guint index;
    if (!self->marked_uncacheable &&
        gum_v8_stalker_iterator_find_declared_callout (self, callback_js,
            isolate, &index))
    {
      if (!data->IsUndefined ())
      {
        gum_v8_stalker_iterator_put_callout_site (self, index, data, isolate);
        return;
      }

      gum_stalker_iterator_put_callout (self->handle,
          gum_v8_declared_callout_on_invoke, GSIZE_TO_POINTER (index), NULL);
      return;
    }

    if (self->transformer->cacheable && !self->marked_uncacheable)
    {
      _gum_v8_throw_ascii_literal (isolate, "undeclared callout would make "
          "this block uncacheable: declare it in cache.callouts, or call "
          "iterator.markUncacheable() first");
      return;
    }

    auto callout = g_slice_new (GumV8Callout);
    callout->callback = new Global<Function> (isolate, callback_js);
    callout->data = new Global<Value> (isolate, data);
    callout->module = self->module;

    gum_stalker_iterator_put_callout (self->handle,
        (GumStalkerCallout) gum_v8_callout_on_invoke, callout,
        (GDestroyNotify) gum_v8_callout_free);
  }
  else
  {
    gpointer user_data = NULL;
    if (!data->IsUndefined () &&
        !_gum_v8_native_pointer_get (data, &user_data, self->module->core))
      return;

    gum_stalker_iterator_put_callout (self->handle, callback_c, user_data,
        NULL);
  }
}

static gboolean
gum_v8_stalker_iterator_find_declared_callout (GumV8StalkerIterator * self,
                                               Local<Function> callback,
                                               Isolate * isolate,
                                               guint * index)
{
  auto transformer = self->transformer;

  for (guint i = 0; i != transformer->n_callouts; i++)
  {
    auto callout = &transformer->callouts[i];

    if (Local<Function>::New (isolate, *callout->callback)->StrictEquals (
        callback))
    {
      *index = i;
      return TRUE;
    }
  }

  return FALSE;
}

static void
gum_v8_stalker_iterator_put_callout_site (GumV8StalkerIterator * self,
                                          guint index,
                                          Local<Value> data,
                                          Isolate * isolate)
{
  auto core = self->module->core;
  auto context = isolate->GetCurrentContext ();

  auto encode = Local<Function>::New (isolate, *self->transformer->encode_data);
  Local<Value> encoded_value;
  if (!encode->Call (context, Undefined (isolate), 1, &data)
      .ToLocal (&encoded_value))
    return;
  auto encoded = encoded_value.As<Array> ();
  String::Utf8Value text (isolate,
      encoded->Get (context, 0).ToLocalChecked ());
  auto pointers =
      encoded->Get (context, 1).ToLocalChecked ().As<Array> ();
  guint32 n_pointers = pointers->Length ();
  guint32 text_size = text.length ();

  auto size = gum_v8_callout_site_measure (n_pointers, text_size);
  auto site = (GumV8CalloutSite *) _gum_stalker_iterator_reserve_data (
      self->handle, size);
  if (site == NULL)
  {
    _gum_v8_throw_ascii (isolate, "callout data takes %" G_GSIZE_FORMAT
        " bytes, but the callouts of one instruction can carry at most %u "
        "bytes in total", size, GUM_STALKER_INSTRUCTION_DATA_CAPACITY);
    return;
  }

  site->callout_index = index;
  site->n_pointers = n_pointers;
  site->text_size = text_size;
  memcpy (site->pointers + n_pointers, *text, text_size);

  for (guint32 i = 0; i != n_pointers; i++)
  {
    if (!_gum_v8_native_pointer_get (
        pointers->Get (context, i).ToLocalChecked (),
        (gpointer *) &site->pointers[i], core))
      return;

    if (!_gum_stalker_iterator_note_address (self->handle,
        &site->pointers[i]))
    {
      _gum_v8_throw_ascii (isolate, "pointer 0x%" G_GINT64_MODIFIER "x in "
          "callout data would make this block uncacheable: declare a region "
          "covering it in cache.regions, or call iterator.markUncacheable() "
          "first", GUM_ADDRESS (site->pointers[i]));
      return;
    }
  }

  gum_stalker_iterator_put_callout (self->handle,
      (GumStalkerCallout) gum_v8_callout_site_on_invoke, site, NULL);
}

static gsize
gum_v8_callout_site_measure (guint n_pointers,
                             gsize text_size)
{
  return GUM_ALIGN_SIZE (G_STRUCT_OFFSET (GumV8CalloutSite, pointers) +
      (n_pointers * sizeof (gpointer)) + text_size, 8);
}

static void
gum_v8_stalker_iterator_put_chaining_jump (GumV8StalkerIterator * self,
                                           const GumV8Args * args,
                                           Isolate * isolate)
{
  if (!gum_v8_stalker_iterator_check_valid (self, isolate))
    return;

  gpointer target;
  if (!_gum_v8_args_parse (args, "p", &target))
    return;

  gum_stalker_iterator_put_chaining_jump (self->handle, target);
}

static void
gum_v8_stalker_iterator_put_chaining_return (GumV8StalkerIterator * self,
                                             Isolate * isolate)
{
  if (!gum_v8_stalker_iterator_check_valid (self, isolate))
    return;

  gum_stalker_iterator_put_chaining_return (self->handle);
}

static void
gum_v8_stalker_iterator_get_user_data_reg (
    GumV8StalkerIterator * self,
    const FunctionCallbackInfo<Value> & info,
    Isolate * isolate)
{
  GumCpuReg reg;

  if (!gum_v8_stalker_iterator_check_valid (self, isolate))
    return;

  reg = gum_stalker_iterator_get_user_data_reg (self->handle);

  info.GetReturnValue ().Set (_gum_v8_string_new_ascii (isolate,
      cs_reg_name (gum_stalker_iterator_get_capstone (self->handle), reg)));
}

static void
gum_v8_stalker_iterator_release_user_data_reg (GumV8StalkerIterator * self,
                                               Isolate * isolate)
{
  if (!gum_v8_stalker_iterator_check_valid (self, isolate))
    return;

  gum_stalker_iterator_release_user_data_reg (self->handle);
}

static void
gum_v8_stalker_iterator_mark_uncacheable (GumV8StalkerIterator * self,
                                          Isolate * isolate)
{
  if (!gum_v8_stalker_iterator_check_valid (self, isolate))
    return;

  gum_stalker_iterator_mark_uncacheable (self->handle);
  self->marked_uncacheable = TRUE;
}

static GumV8StalkerDefaultIterator *
gum_v8_stalker_default_iterator_new_persistent (GumV8Stalker * parent)
{
  auto isolate = parent->core->isolate;

  auto iter = g_slice_new (GumV8StalkerDefaultIterator);

  auto writer = &iter->parent;
  _gum_v8_default_writer_init (writer, parent->writer);

  gum_v8_stalker_iterator_init (&iter->iterator, parent);

  auto iter_value =
      Local<Object>::New (isolate, *parent->default_iterator_value);
  auto object = iter_value->Clone ();
  object->SetAlignedPointerInInternalField (0, writer,
      kEmbedderDataTypeTagDefault);
  object->SetAlignedPointerInInternalField (1, iter,
      kEmbedderDataTypeTagDefault);
  writer->object = new Global<Object> (isolate, object);

  return iter;
}

static void
gum_v8_stalker_default_iterator_release_persistent (
    GumV8StalkerDefaultIterator * self)
{
  auto object = self->parent.object;

  object->SetWeak (self, gum_v8_stalker_default_iterator_on_weak_notify,
      WeakCallbackType::kParameter);

  g_hash_table_add (self->iterator.module->default_iterators, self);
}

static void
gum_v8_stalker_default_iterator_on_weak_notify (
    const WeakCallbackInfo<GumV8StalkerDefaultIterator> & info)
{
  HandleScope handle_scope (info.GetIsolate ());
  auto self = info.GetParameter ();

  g_hash_table_remove (self->iterator.module->default_iterators, self);
}

static void
gum_v8_stalker_default_iterator_free (GumV8StalkerDefaultIterator * self)
{
  _gum_v8_default_writer_finalize (&self->parent);

  g_slice_free (GumV8StalkerDefaultIterator, self);
}

static void
gum_v8_stalker_default_iterator_reset (GumV8StalkerDefaultIterator * self,
                                       GumV8CallbackTransformer * transformer,
                                       GumStalkerIterator * handle,
                                       GumStalkerOutput * output)
{
  _gum_v8_default_writer_reset (&self->parent, (GumV8DefaultWriterImpl *)
      ((output != NULL) ? output->writer.instance : NULL));
  gum_v8_stalker_iterator_reset (&self->iterator, transformer, handle);
}

GUMJS_DEFINE_DIRECT_SUBCLASS_GETTER (
    gumjs_stalker_default_iterator_get_memory_access,
    GumV8StalkerDefaultIterator)
{
  gum_v8_stalker_iterator_get_memory_access (&self->iterator, info, isolate);
}

GUMJS_DEFINE_DIRECT_SUBCLASS_METHOD (gumjs_stalker_default_iterator_next,
                                     GumV8StalkerDefaultIterator)
{
  gum_v8_stalker_iterator_next (&self->iterator, info, isolate);
}

GUMJS_DEFINE_DIRECT_SUBCLASS_METHOD (gumjs_stalker_default_iterator_keep,
                                     GumV8StalkerDefaultIterator)
{
  gum_v8_stalker_iterator_keep (&self->iterator, isolate);
}

GUMJS_DEFINE_DIRECT_SUBCLASS_METHOD (gumjs_stalker_default_iterator_put_callout,
                                     GumV8StalkerDefaultIterator)
{
  gum_v8_stalker_iterator_put_callout (&self->iterator, args, isolate);
}

GUMJS_DEFINE_DIRECT_SUBCLASS_METHOD (
    gumjs_stalker_default_iterator_put_chaining_jump,
    GumV8StalkerDefaultIterator)
{
  gum_v8_stalker_iterator_put_chaining_jump (&self->iterator, args,
      isolate);
}

GUMJS_DEFINE_DIRECT_SUBCLASS_METHOD (
    gumjs_stalker_default_iterator_put_chaining_return,
    GumV8StalkerDefaultIterator)
{
  gum_v8_stalker_iterator_put_chaining_return (&self->iterator, isolate);
}

GUMJS_DEFINE_DIRECT_SUBCLASS_METHOD (
    gumjs_stalker_default_iterator_get_user_data_reg,
    GumV8StalkerDefaultIterator)
{
  gum_v8_stalker_iterator_get_user_data_reg (&self->iterator, info, isolate);
}

GUMJS_DEFINE_DIRECT_SUBCLASS_METHOD (
    gumjs_stalker_default_iterator_release_user_data_reg,
    GumV8StalkerDefaultIterator)
{
  gum_v8_stalker_iterator_release_user_data_reg (&self->iterator, isolate);
}

GUMJS_DEFINE_DIRECT_SUBCLASS_METHOD (
    gumjs_stalker_default_iterator_mark_uncacheable,
    GumV8StalkerDefaultIterator)
{
  gum_v8_stalker_iterator_mark_uncacheable (&self->iterator, isolate);
}

static GumV8StalkerSpecialIterator *
gum_v8_stalker_special_iterator_new_persistent (GumV8Stalker * parent)
{
  auto isolate = parent->core->isolate;

  auto iter = g_slice_new (GumV8StalkerSpecialIterator);

  auto writer = &iter->parent;
  _gum_v8_special_writer_init (writer, parent->writer);

  gum_v8_stalker_iterator_init (&iter->iterator, parent);

  auto iter_value =
      Local<Object>::New (isolate, *parent->special_iterator_value);
  auto object = iter_value->Clone ();
  object->SetAlignedPointerInInternalField (0, writer,
      kEmbedderDataTypeTagDefault);
  object->SetAlignedPointerInInternalField (1, iter,
      kEmbedderDataTypeTagDefault);
  writer->object = new Global<Object> (isolate, object);

  return iter;
}

static void
gum_v8_stalker_special_iterator_release_persistent (
    GumV8StalkerSpecialIterator * self)
{
  auto object = self->parent.object;

  object->SetWeak (self, gum_v8_stalker_special_iterator_on_weak_notify,
      WeakCallbackType::kParameter);

  g_hash_table_add (self->iterator.module->special_iterators, self);
}

static void
gum_v8_stalker_special_iterator_on_weak_notify (
    const WeakCallbackInfo<GumV8StalkerSpecialIterator> & info)
{
  HandleScope handle_scope (info.GetIsolate ());
  auto self = info.GetParameter ();

  g_hash_table_remove (self->iterator.module->special_iterators, self);
}

static void
gum_v8_stalker_special_iterator_free (GumV8StalkerSpecialIterator * self)
{
  _gum_v8_special_writer_finalize (&self->parent);

  g_slice_free (GumV8StalkerSpecialIterator, self);
}

static void
gum_v8_stalker_special_iterator_reset (GumV8StalkerSpecialIterator * self,
                                       GumV8CallbackTransformer * transformer,
                                       GumStalkerIterator * handle,
                                       GumStalkerOutput * output)
{
  _gum_v8_special_writer_reset (&self->parent, (GumV8SpecialWriterImpl *)
      ((output != NULL) ? output->writer.instance : NULL));
  gum_v8_stalker_iterator_reset (&self->iterator, transformer, handle);
}

GUMJS_DEFINE_DIRECT_SUBCLASS_GETTER (
    gumjs_stalker_special_iterator_get_memory_access,
    GumV8StalkerSpecialIterator)
{
  gum_v8_stalker_iterator_get_memory_access (&self->iterator, info, isolate);
}

GUMJS_DEFINE_DIRECT_SUBCLASS_METHOD (gumjs_stalker_special_iterator_next,
                                     GumV8StalkerSpecialIterator)
{
  gum_v8_stalker_iterator_next (&self->iterator, info, isolate);
}

GUMJS_DEFINE_DIRECT_SUBCLASS_METHOD (gumjs_stalker_special_iterator_keep,
                                     GumV8StalkerSpecialIterator)
{
  gum_v8_stalker_iterator_keep (&self->iterator, isolate);
}

GUMJS_DEFINE_DIRECT_SUBCLASS_METHOD (gumjs_stalker_special_iterator_put_callout,
                                     GumV8StalkerSpecialIterator)
{
  gum_v8_stalker_iterator_put_callout (&self->iterator, args, isolate);
}

GUMJS_DEFINE_DIRECT_SUBCLASS_METHOD (
    gumjs_stalker_special_iterator_put_chaining_jump,
    GumV8StalkerSpecialIterator)
{
  gum_v8_stalker_iterator_put_chaining_jump (&self->iterator, args,
      isolate);
}

GUMJS_DEFINE_DIRECT_SUBCLASS_METHOD (
    gumjs_stalker_special_iterator_put_chaining_return,
    GumV8StalkerSpecialIterator)
{
  gum_v8_stalker_iterator_put_chaining_return (&self->iterator, isolate);
}

GUMJS_DEFINE_DIRECT_SUBCLASS_METHOD (
    gumjs_stalker_special_iterator_get_user_data_reg,
    GumV8StalkerSpecialIterator)
{
  gum_v8_stalker_iterator_get_user_data_reg (&self->iterator, info, isolate);
}

GUMJS_DEFINE_DIRECT_SUBCLASS_METHOD (
    gumjs_stalker_special_iterator_release_user_data_reg,
    GumV8StalkerSpecialIterator)
{
  gum_v8_stalker_iterator_release_user_data_reg (&self->iterator, isolate);
}

GUMJS_DEFINE_DIRECT_SUBCLASS_METHOD (
    gumjs_stalker_special_iterator_mark_uncacheable,
    GumV8StalkerSpecialIterator)
{
  gum_v8_stalker_iterator_mark_uncacheable (&self->iterator, isolate);
}

static void
gum_v8_callout_free (GumV8Callout * callout)
{
  ScriptScope scope (callout->module->core->script);

  delete callout->callback;
  delete callout->data;

  g_slice_free (GumV8Callout, callout);
}

static void
gum_v8_declared_callout_on_invoke (GumCpuContext * cpu_context,
                                   gpointer index)
{
  auto transformer = gum_v8_callback_transformer_get_current ();

  gum_v8_callout_invoke (&transformer->callouts[GPOINTER_TO_SIZE (index)],
      cpu_context, transformer, NULL);
}

static void
gum_v8_callout_site_on_invoke (GumCpuContext * cpu_context,
                               GumV8CalloutSite * site)
{
  auto transformer = gum_v8_callback_transformer_get_current ();

  gum_v8_callout_invoke (&transformer->callouts[site->callout_index],
      cpu_context, transformer, site);
}

static void
gum_v8_callout_on_invoke (GumCpuContext * cpu_context,
                          GumV8Callout * self)
{
  gum_v8_callout_invoke (self, cpu_context, NULL, NULL);
}

static void
gum_v8_callout_invoke (GumV8Callout * self,
                       GumCpuContext * cpu_context,
                       GumV8CallbackTransformer * transformer,
                       GumV8CalloutSite * site)
{
  GumV8SystemErrorPreservationScope error_scope;

  auto core = self->module->core;
  ScriptScope scope (core->script);
  scope.UseStalkerStack (_gum_v8_stalker_get (self->module));
  auto isolate = core->isolate;
  auto context = isolate->GetCurrentContext ();

  auto cpu_context_value = _gum_v8_cpu_context_new_mutable (cpu_context, core);

  Local<Value> data;
  if (site != NULL)
    data = gum_v8_callout_site_get_data (site, transformer, scope);
  else if (self->data != nullptr)
    data = Local<Value>::New (isolate, *self->data);
  else
    data = Undefined (isolate);

  auto callback (Local<Function>::New (isolate, *self->callback));
  auto recv = Undefined (isolate);
  Local<Value> argv[] = { cpu_context_value, data };
  auto result = callback->Call (context, recv, G_N_ELEMENTS (argv), argv);
  if (result.IsEmpty ())
    scope.ProcessAnyPendingException ();

  _gum_v8_cpu_context_free_later (
      new Global<Object> (isolate, cpu_context_value), core);
}

static Local<Value>
gum_v8_callout_site_get_data (GumV8CalloutSite * self,
                              GumV8CallbackTransformer * transformer,
                              ScriptScope & scope)
{
  auto module = transformer->module;
  auto core = module->core;
  auto isolate = core->isolate;
  auto context = isolate->GetCurrentContext ();

  if (self->data != nullptr)
    return Local<Value>::New (isolate, *self->data);

  auto text = String::NewFromUtf8 (isolate,
      (const char *) (self->pointers + self->n_pointers),
      NewStringType::kNormal, self->text_size).ToLocalChecked ();
  auto pointers = Array::New (isolate, self->n_pointers);
  for (guint32 i = 0; i != self->n_pointers; i++)
  {
    pointers->Set (context, i,
        _gum_v8_native_pointer_new ((gpointer) self->pointers[i], core))
        .Check ();
  }

  auto decode = Local<Function>::New (isolate, *transformer->decode_data);
  Local<Value> argv[] = { text, pointers };
  Local<Value> data;
  if (!decode->Call (context, Undefined (isolate), G_N_ELEMENTS (argv), argv)
      .ToLocal (&data))
  {
    scope.ProcessAnyPendingException ();
    return Undefined (isolate);
  }

  auto owner = (GumV8CallbackTransformer *) g_object_get_data (
      G_OBJECT (_gum_stalker_get_current_store_transformer ()),
      "gumjs-transformer");
  self->data = new Global<Value> (isolate, data);
  g_ptr_array_add (owner->callout_data, self->data);

  return data;
}

static GumV8CallbackTransformer *
gum_v8_callback_transformer_get_current ()
{
  return (GumV8CallbackTransformer *) g_object_get_data (
      G_OBJECT (_gum_stalker_get_current_transformer ()), "gumjs-transformer");
}

static void
gum_v8_call_probe_free (GumV8CallProbe * probe)
{
  ScriptScope scope (probe->module->core->script);

  delete probe->callback;

  g_slice_free (GumV8CallProbe, probe);
}

static void
gum_v8_call_probe_on_fire (GumCallDetails * details,
                           GumV8CallProbe * self)
{
  GumV8SystemErrorPreservationScope error_scope;

  auto core = self->module->core;
  ScriptScope scope (core->script);
  scope.UseStalkerStack (_gum_v8_stalker_get (self->module));
  auto isolate = core->isolate;
  auto context = isolate->GetCurrentContext ();

  auto probe_args =
      Local<ObjectTemplate>::New (isolate, *self->module->probe_args);
  auto args = probe_args->NewInstance (context).ToLocalChecked ();
  args->SetAlignedPointerInInternalField (0, self, kEmbedderDataTypeTagDefault);
  args->SetAlignedPointerInInternalField (1, details,
      kEmbedderDataTypeTagDefault);

  auto callback (Local<Function>::New (isolate, *self->callback));
  auto recv = Undefined (isolate);
  Local<Value> argv[] = { args };
  auto result = callback->Call (context, recv, G_N_ELEMENTS (argv), argv);
  if (result.IsEmpty ())
    scope.ProcessAnyPendingException ();

  args->SetAlignedPointerInInternalField (0, nullptr,
      kEmbedderDataTypeTagDefault);
  args->SetAlignedPointerInInternalField (1, nullptr,
      kEmbedderDataTypeTagDefault);
}

static Intercepted
gumjs_probe_args_get_nth (uint32_t index,
                          const PropertyCallbackInfo<Value> & info)
{
  auto wrapper = info.Holder ();
  auto self =
      (GumV8CallProbe *) wrapper->GetAlignedPointerFromInternalField (0,
          kEmbedderDataTypeTagDefault);
  auto call =
      (GumCallDetails *) wrapper->GetAlignedPointerFromInternalField (1,
          kEmbedderDataTypeTagDefault);
  auto core = self->module->core;

  if (call == nullptr)
  {
    _gum_v8_throw_ascii_literal (core->isolate, "invalid operation");
    return Intercepted::kYes;
  }

  info.GetReturnValue ().Set (
      _gum_v8_native_pointer_new (
          gum_cpu_context_get_nth_argument (call->cpu_context, index), core));

  return Intercepted::kYes;
}

static Intercepted
gumjs_probe_args_set_nth (uint32_t index,
                          Local<Value> value,
                          const PropertyCallbackInfo<Boolean> & info)
{
  auto wrapper = info.Holder ();
  auto self =
      (GumV8CallProbe *) wrapper->GetAlignedPointerFromInternalField (0,
          kEmbedderDataTypeTagDefault);
  auto call =
      (GumCallDetails *) wrapper->GetAlignedPointerFromInternalField (1,
          kEmbedderDataTypeTagDefault);
  auto core = self->module->core;

  if (call == nullptr)
  {
    _gum_v8_throw_ascii_literal (core->isolate, "invalid operation");
    return Intercepted::kYes;
  }

  gpointer raw_value;
  if (!_gum_v8_native_pointer_get (value, &raw_value, core))
    return Intercepted::kYes;

  gum_cpu_context_replace_nth_argument (call->cpu_context, index, raw_value);

  return Intercepted::kYes;
}

static GumV8StalkerDefaultIterator *
gum_v8_stalker_obtain_default_iterator (GumV8Stalker * self)
{
  GumV8StalkerDefaultIterator * iterator;

  if (!self->cached_default_iterator_in_use)
  {
    iterator = self->cached_default_iterator;
    self->cached_default_iterator_in_use = TRUE;
  }
  else
  {
    iterator = gum_v8_stalker_default_iterator_new_persistent (self);
  }

  return iterator;
}

static void
gum_v8_stalker_release_default_iterator (GumV8Stalker * self,
                                         GumV8StalkerDefaultIterator * iterator)
{
  if (iterator == self->cached_default_iterator)
    self->cached_default_iterator_in_use = FALSE;
  else
    gum_v8_stalker_default_iterator_release_persistent (iterator);
}

static GumV8StalkerSpecialIterator *
gum_v8_stalker_obtain_special_iterator (GumV8Stalker * self)
{
  GumV8StalkerSpecialIterator * iterator;

  if (!self->cached_special_iterator_in_use)
  {
    iterator = self->cached_special_iterator;
    self->cached_special_iterator_in_use = TRUE;
  }
  else
  {
    iterator = gum_v8_stalker_special_iterator_new_persistent (self);
  }

  return iterator;
}

static void
gum_v8_stalker_release_special_iterator (GumV8Stalker * self,
                                         GumV8StalkerSpecialIterator * iterator)
{
  if (iterator == self->cached_special_iterator)
    self->cached_special_iterator_in_use = FALSE;
  else
    gum_v8_stalker_special_iterator_release_persistent (iterator);
}

static GumV8InstructionValue *
gum_v8_stalker_obtain_instruction (GumV8Stalker * self)
{
  GumV8InstructionValue * value;

  if (!self->cached_instruction_in_use)
  {
    value = self->cached_instruction;
    self->cached_instruction_in_use = TRUE;
  }
  else
  {
    value = _gum_v8_instruction_new_persistent (self->instruction);
  }

  return value;
}

static void
gum_v8_stalker_release_instruction (GumV8Stalker * self,
                                    GumV8InstructionValue * value)
{
  if (value == self->cached_instruction)
  {
    self->cached_instruction_in_use = FALSE;
  }
  else
  {
    _gum_v8_instruction_release_persistent (value);
  }
}

static Local<Value>
gum_make_pointer (gpointer value,
                  gboolean stringify,
                  GumV8Core * core)
{
  if (stringify)
  {
    gchar str[32];

    g_sprintf (str, "0x%" G_GSIZE_MODIFIER "x", GPOINTER_TO_SIZE (value));

    return _gum_v8_string_new_ascii (core->isolate, str);
  }
  else
  {
    return _gum_v8_native_pointer_new (value, core);
  }
}

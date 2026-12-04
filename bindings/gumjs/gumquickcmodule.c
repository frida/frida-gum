/*
 * Copyright (C) 2020-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumquickcmodule.h"

#include "gumcmodule.h"
#include "gumquickmacros.h"

#include <string.h>

typedef struct _GumGetBuiltinsOperation GumGetBuiltinsOperation;
typedef struct _GumAddCSymbolsOperation GumAddCSymbolsOperation;

struct _GumQuickCModuleEntry
{
  gint ref_count;
  GPtrArray * resources;
  GumCModule * handle;
};

struct _GumGetBuiltinsOperation
{
  JSContext * ctx;
  JSValue container;
};

struct _GumAddCSymbolsOperation
{
  JSValue wrapper;
  GumQuickCore * core;
};

GUMJS_DECLARE_GETTER (gumjs_cmodule_get_builtins)
static void gum_store_builtin_define (const GumCDefineDetails * details,
    GumGetBuiltinsOperation * op);
static void gum_store_builtin_header (const GumCHeaderDetails * details,
    GumGetBuiltinsOperation * op);

GUMJS_DECLARE_CONSTRUCTOR (gumjs_cmodule_construct)
static gboolean gum_parse_cmodule_options (JSContext * ctx, JSValue options_val,
    GumQuickCore * core, GumCModuleOptions * options);
static gboolean gum_parse_cmodule_toolchain (JSContext * ctx, JSValue val,
    GumCModuleToolchain * toolchain);
static gboolean gum_add_csymbol (const GumCSymbolDetails * details,
    GumAddCSymbolsOperation * op);
GUMJS_DECLARE_FINALIZER (gumjs_cmodule_finalize)
GUMJS_DECLARE_FUNCTION (gumjs_cmodule_dispose)

static GumQuickCModuleEntry * gum_cmodule_entry_new (GPtrArray * resources,
    GumCModule * handle);

static const JSCFunctionListEntry gumjs_cmodule_module_entries[] =
{
  JS_CGETSET_DEF ("builtins", gumjs_cmodule_get_builtins, NULL),
};

static const JSClassDef gumjs_cmodule_def =
{
  .class_name = "CModule",
  .finalizer = gumjs_cmodule_finalize,
};

static const JSCFunctionListEntry gumjs_cmodule_entries[] =
{
  JS_CFUNC_DEF ("dispose", 0, gumjs_cmodule_dispose),
};

void
_gum_quick_cmodule_init (GumQuickCModule * self,
                         JSValue ns,
                         GumQuickCore * core)
{
  JSContext * ctx = core->ctx;
  JSValue proto, ctor;

  self->core = core;

  self->cmodules = g_hash_table_new_full (NULL, NULL, NULL,
      (GDestroyNotify) _gum_quick_cmodule_entry_unref);

  _gum_quick_core_store_module_data (core, "cmodule", self);

  _gum_quick_create_class (ctx, &gumjs_cmodule_def, core, &self->cmodule_class,
      &proto);
  ctor = JS_NewCFunction2 (ctx, gumjs_cmodule_construct,
      gumjs_cmodule_def.class_name, 1, JS_CFUNC_constructor, 0);
  JS_SetConstructor (ctx, ctor, proto);
  JS_SetPropertyFunctionList (ctx, ctor, gumjs_cmodule_module_entries,
      G_N_ELEMENTS (gumjs_cmodule_module_entries));
  JS_SetPropertyFunctionList (ctx, proto, gumjs_cmodule_entries,
      G_N_ELEMENTS (gumjs_cmodule_entries));
  JS_DefinePropertyValueStr (ctx, ns, gumjs_cmodule_def.class_name, ctor,
      JS_PROP_C_W_E);
}

void
_gum_quick_cmodule_dispose (GumQuickCModule * self)
{
  g_hash_table_remove_all (self->cmodules);
}

void
_gum_quick_cmodule_finalize (GumQuickCModule * self)
{
  g_clear_pointer (&self->cmodules, g_hash_table_unref);
}

GumQuickCModuleEntry *
_gum_quick_cmodule_find_entry (GumQuickCModule * self,
                               gconstpointer address)
{
  GumAddress code;
  GHashTableIter iter;
  GumQuickCModuleEntry * entry;

  code = GUM_ADDRESS (gum_strip_code_pointer ((gpointer) address));

  g_hash_table_iter_init (&iter, self->cmodules);
  while (g_hash_table_iter_next (&iter, (gpointer *) &entry, NULL))
  {
    if (GUM_MEMORY_RANGE_INCLUDES (gum_cmodule_get_range (entry->handle),
        code))
      return entry;
  }

  return NULL;
}

static GumQuickCModule *
gumjs_get_parent_module (GumQuickCore * core)
{
  return _gum_quick_core_load_module_data (core, "cmodule");
}

static gboolean
gum_quick_cmodule_get (JSContext * ctx,
                       JSValueConst val,
                       GumQuickCore * core,
                       GumQuickCModuleEntry ** entry)
{
  return _gum_quick_unwrap (ctx, val,
      gumjs_get_parent_module (core)->cmodule_class, core,
      (gpointer *) entry);
}

GUMJS_DEFINE_GETTER (gumjs_cmodule_get_builtins)
{
  JSValue result;
  GumGetBuiltinsOperation op;

  result = JS_NewObject (ctx);

  op.ctx = ctx;

  op.container = JS_NewObject (ctx);
  gum_cmodule_enumerate_builtin_defines (
      (GumFoundCDefineFunc) gum_store_builtin_define, &op);
  JS_DefinePropertyValueStr (ctx, result, "defines", op.container,
      JS_PROP_C_W_E);

  op.container = JS_NewObject (ctx);
  gum_cmodule_enumerate_builtin_headers (
      (GumFoundCHeaderFunc) gum_store_builtin_header, &op);
  JS_DefinePropertyValueStr (ctx, result, "headers", op.container,
      JS_PROP_C_W_E);

  return result;
}

static void
gum_store_builtin_define (const GumCDefineDetails * details,
                          GumGetBuiltinsOperation * op)
{
  JSContext * ctx = op->ctx;

  JS_DefinePropertyValueStr (ctx, op->container, details->name,
      (details->value != NULL) ? JS_NewString (ctx, details->value) : JS_TRUE,
      JS_PROP_C_W_E);
}

static void
gum_store_builtin_header (const GumCHeaderDetails * details,
                          GumGetBuiltinsOperation * op)
{
  JSContext * ctx = op->ctx;

  if (details->kind != GUM_CHEADER_FRIDA)
    return;

  JS_DefinePropertyValueStr (ctx, op->container, details->name,
      JS_NewString (ctx, details->data),
      JS_PROP_C_W_E);
}

GUMJS_DEFINE_CONSTRUCTOR (gumjs_cmodule_construct)
{
  JSValue result;
  GumQuickCModule * parent;
  const gchar * source;
  GBytes * binary;
  JSValue symbols;
  JSValue options_val;
  GumCModuleOptions options;
  JSValue proto;
  JSValue wrapper = JS_NULL;
  GumCModule * cmodule = NULL;
  GError * error;
  GPtrArray * resources = NULL;
  JSPropertyEnum * properties = NULL;
  uint32_t n = 0;
  uint32_t i;
  const char * name = NULL;
  JSValue val = JS_NULL;
  GumAddCSymbolsOperation add_op;
  GumQuickCModuleEntry * entry;

  parent = gumjs_get_parent_module (core);

  source = NULL;
  binary = NULL;
  symbols = JS_NULL;
  options_val = JS_NULL;
  if (!JS_IsObject (args->elements[0]))
  {
    if (!_gum_quick_args_parse (args, "s|O?O?", &source, &symbols,
        &options_val))
      goto propagate_exception;
  }
  else
  {
    if (!_gum_quick_args_parse (args, "B|O?O?", &binary, &symbols,
        &options_val))
      goto propagate_exception;
  }

  if (!gum_parse_cmodule_options (ctx, options_val, core, &options))
    goto propagate_exception;

  proto = JS_GetProperty (ctx, new_target,
      GUM_QUICK_CORE_ATOM (core, prototype));
  wrapper = JS_NewObjectProtoClass (ctx, proto, parent->cmodule_class);
  JS_FreeValue (ctx, proto);
  if (JS_IsException (wrapper))
    goto propagate_exception;

  error = NULL;
  cmodule = gum_cmodule_new (source, binary, &options, &error);
  if (error != NULL)
    goto propagate_error;

  resources = g_ptr_array_new_with_free_func (
      (GDestroyNotify) _gum_quick_native_resource_unref);

  if (!JS_IsNull (symbols))
  {
    if (JS_GetOwnPropertyNames (ctx, &properties, &n, symbols,
        JS_GPN_STRING_MASK | JS_GPN_ENUM_ONLY) != 0)
      goto propagate_exception;

    for (i = 0; i != n; i++)
    {
      JSAtom name_atom = properties[i].atom;
      gpointer v;
      GumQuickNativeResource * resource;

      name = JS_AtomToCString (ctx, name_atom);
      if (name == NULL)
        goto propagate_exception;

      val = JS_GetProperty (ctx, symbols, name_atom);
      if (JS_IsException (val))
        goto propagate_exception;

      if (!_gum_quick_native_pointer_get (ctx, val, core, &v))
        goto propagate_exception;

      gum_cmodule_add_symbol (cmodule, name, v);

      resource = _gum_quick_native_resource_try_get (ctx, val, core);
      if (resource != NULL)
        g_ptr_array_add (resources, _gum_quick_native_resource_ref (resource));

      JS_FreeValue (ctx, val);
      val = JS_NULL;

      JS_FreeCString (ctx, name);
      name = NULL;
    }

    /* Anchor lifetime to CModule instance. */
    JS_DefinePropertyValue (ctx, wrapper,
        GUM_QUICK_CORE_ATOM (core, resource),
        JS_DupValue (ctx, symbols),
        0);
  }

  if (!gum_cmodule_link (cmodule, &error))
    goto propagate_error;

  add_op.wrapper = wrapper;
  add_op.core = core;
  gum_cmodule_enumerate_symbols (cmodule, (GumFoundCSymbolFunc) gum_add_csymbol,
      &add_op);

  gum_cmodule_drop_metadata (cmodule);

  entry = gum_cmodule_entry_new (g_steal_pointer (&resources),
      g_steal_pointer (&cmodule));
  g_hash_table_add (parent->cmodules, entry);

  JS_SetOpaque (wrapper, entry);

  result = wrapper;
  wrapper = JS_NULL;

  goto beach;

propagate_error:
  {
    _gum_quick_throw_error (ctx, &error);
    goto propagate_exception;
  }
propagate_exception:
  {
    result = JS_EXCEPTION;
    goto beach;
  }
beach:
  {
    JS_FreeValue (ctx, val);
    JS_FreeCString (ctx, name);

    for (i = 0; i != n; i++)
      JS_FreeAtom (ctx, properties[i].atom);
    js_free (ctx, properties);

    g_clear_pointer (&resources, g_ptr_array_unref);
    g_clear_object (&cmodule);

    JS_FreeValue (ctx, wrapper);

    return result;
  }
}

static gboolean
gum_parse_cmodule_options (JSContext * ctx,
                           JSValue options_val,
                           GumQuickCore * core,
                           GumCModuleOptions * options)
{
  JSValue val;

  options->toolchain = GUM_CMODULE_TOOLCHAIN_ANY;

  if (JS_IsNull (options_val))
    return TRUE;

  val = JS_GetProperty (ctx, options_val,
      GUM_QUICK_CORE_ATOM (core, toolchain));
  if (JS_IsException (val))
    return FALSE;
  if (!JS_IsUndefined (val))
  {
    if (!gum_parse_cmodule_toolchain (ctx, val, &options->toolchain))
      goto invalid_value;
    JS_FreeValue (ctx, val);
  }

  return TRUE;

invalid_value:
  {
    JS_FreeValue (ctx, val);

    return FALSE;
  }
}

static gboolean
gum_parse_cmodule_toolchain (JSContext * ctx,
                             JSValue val,
                             GumCModuleToolchain * toolchain)
{
  gboolean valid;
  const char * str;

  if (!_gum_quick_string_get (ctx, val, &str))
    return FALSE;

  valid = TRUE;

  if (strcmp (str, "any") == 0)
  {
    *toolchain = GUM_CMODULE_TOOLCHAIN_ANY;
  }
  else if (strcmp (str, "internal") == 0)
  {
    *toolchain = GUM_CMODULE_TOOLCHAIN_INTERNAL;
  }
  else if (strcmp (str, "external") == 0)
  {
    *toolchain = GUM_CMODULE_TOOLCHAIN_EXTERNAL;
  }
  else
  {
    _gum_quick_throw_literal (ctx, "invalid toolchain value");
    valid = FALSE;
  }

  JS_FreeCString (ctx, str);

  return valid;
}

static gboolean
gum_add_csymbol (const GumCSymbolDetails * details,
                 GumAddCSymbolsOperation * op)
{
  GumQuickCore * core = op->core;
  JSContext * ctx = core->ctx;

  JS_DefinePropertyValueStr (ctx, op->wrapper,
      details->name,
      _gum_quick_native_pointer_new (ctx, details->address, core),
      JS_PROP_C_W_E);

  return TRUE;
}

GUMJS_DEFINE_FINALIZER (gumjs_cmodule_finalize)
{
  GumQuickCModule * parent;
  GumQuickCModuleEntry * entry;

  parent = gumjs_get_parent_module (core);

  entry = JS_GetOpaque (val, parent->cmodule_class);
  if (entry == NULL)
    return;

  g_hash_table_remove (parent->cmodules, entry);
}

GUMJS_DEFINE_FUNCTION (gumjs_cmodule_dispose)
{
  GumQuickCModuleEntry * self;

  if (!gum_quick_cmodule_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  if (self != NULL)
  {
    g_hash_table_remove (gumjs_get_parent_module (core)->cmodules, self);

    JS_SetOpaque (this_val, NULL);
  }

  return JS_UNDEFINED;
}

static GumQuickCModuleEntry *
gum_cmodule_entry_new (GPtrArray * resources,
                       GumCModule * handle)
{
  GumQuickCModuleEntry * entry;

  entry = g_slice_new (GumQuickCModuleEntry);
  entry->ref_count = 1;
  entry->resources = resources;
  entry->handle = handle;

  return entry;
}

GumQuickCModuleEntry *
_gum_quick_cmodule_entry_ref (GumQuickCModuleEntry * self)
{
  g_atomic_int_inc (&self->ref_count);

  return self;
}

void
_gum_quick_cmodule_entry_unref (GumQuickCModuleEntry * self)
{
  if (!g_atomic_int_dec_and_test (&self->ref_count))
    return;

  g_object_unref (self->handle);
  g_ptr_array_unref (self->resources);

  g_slice_free (GumQuickCModuleEntry, self);
}

/*
 * Copyright (C) 2017-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumstalker.h"

#include "gumstalker-priv.h"
#if defined (GUM_HAVE_SHARED_CODE_STORES) || defined (GUM_HAVE_STALKER_CACHE)
# include "gumcodestore-priv.h"
#endif

typedef struct _GumRunOnThreadCtx GumRunOnThreadCtx;
typedef struct _GumRunOnThreadSyncCtx GumRunOnThreadSyncCtx;

struct _GumRunOnThreadCtx
{
  GumStalker * stalker;
  GumStalkerRunOnThreadFunc func;
  gpointer data;
  GDestroyNotify data_destroy;
};

struct _GumRunOnThreadSyncCtx
{
  GMutex mutex;
  GCond cond;
  gboolean done;
  GumStalkerRunOnThreadFunc func;
  gpointer data;
};

struct _GumDefaultStalkerTransformer
{
  GObject parent;
};

struct _GumCallbackStalkerTransformer
{
  GObject parent;

  GumStalkerTransformerCallback callback;
  gpointer data;
  GDestroyNotify data_destroy;
};

#define GUM_TYPE_EXCLUDING_STALKER_TRANSFORMER \
    (gum_excluding_stalker_transformer_get_type ())
G_DECLARE_FINAL_TYPE (GumExcludingStalkerTransformer,
                      gum_excluding_stalker_transformer,
                      GUM, EXCLUDING_STALKER_TRANSFORMER,
                      GObject)

struct _GumExcludingStalkerTransformer
{
  GObject parent;

  GumStalkerTransformer * transformer;
  GArray * exclusions;
};

#define GUM_TYPE_CACHEABLE_STALKER_TRANSFORMER \
    (gum_cacheable_stalker_transformer_get_type ())
G_DECLARE_FINAL_TYPE (GumCacheableStalkerTransformer,
                      gum_cacheable_stalker_transformer,
                      GUM, CACHEABLE_STALKER_TRANSFORMER,
                      GObject)

struct _GumCacheableStalkerTransformer
{
  GObject parent;

  GumStalkerTransformer * transformer;
  gchar * cache_key;
  GArray * regions;
  GumStalkerUserDataUse user_data_use;
  GumStalkerRestoreBlocksFunc restore;
  gpointer restore_data;
  GDestroyNotify restore_data_destroy;
};

static void gum_modify_to_run_on_thread (GumThreadId thread_id,
    GumCpuContext * cpu_context, gpointer user_data);
static void gum_do_run_on_thread (const GumCpuContext * cpu_context,
    gpointer user_data);
static void gum_do_run_on_thread_sync (const GumCpuContext * cpu_context,
    gpointer user_data);

#ifdef GUM_HAVE_STALKER_CACHE
static gboolean gum_stalker_identify_own_cache_unit (GumStalker * self,
    GError ** error);
#endif

static void gum_default_stalker_transformer_iface_init (gpointer g_iface,
    gpointer iface_data);
static void gum_default_stalker_transformer_transform_block (
    GumStalkerTransformer * transformer, GumStalkerIterator * iterator,
    GumStalkerOutput * output);
static const gchar * gum_default_stalker_transformer_get_cache_key (
    GumStalkerTransformer * transformer);

static void gum_callback_stalker_transformer_iface_init (gpointer g_iface,
    gpointer iface_data);
static void gum_callback_stalker_transformer_finalize (GObject * object);
static void gum_callback_stalker_transformer_transform_block (
    GumStalkerTransformer * transformer, GumStalkerIterator * iterator,
    GumStalkerOutput * output);
static gpointer gum_callback_stalker_transformer_get_user_data (
    GumStalkerTransformer * transformer, GumThreadId thread_id);

static void gum_excluding_stalker_transformer_iface_init (gpointer g_iface,
    gpointer iface_data);
static void gum_excluding_stalker_transformer_dispose (GObject * object);
static void gum_excluding_stalker_transformer_finalize (GObject * object);
static void gum_excluding_stalker_transformer_transform_block (
    GumStalkerTransformer * transformer, GumStalkerIterator * iterator,
    GumStalkerOutput * output);
static gpointer gum_excluding_stalker_transformer_get_user_data (
    GumStalkerTransformer * transformer, GumThreadId thread_id);
static const GumMemoryRange * gum_excluding_stalker_transformer_get_exclusions (
    GumStalkerTransformer * transformer, GumThreadId thread_id,
    guint * n_exclusions);
static const gchar * gum_excluding_stalker_transformer_get_cache_key (
    GumStalkerTransformer * transformer);
static const GumStalkerCacheRegion *
    gum_excluding_stalker_transformer_get_cache_regions (
    GumStalkerTransformer * transformer, guint * n_regions);
static GumStalkerUserDataUse
    gum_excluding_stalker_transformer_get_user_data_use (
    GumStalkerTransformer * transformer);
static void gum_excluding_stalker_transformer_restore_blocks (
    GumStalkerTransformer * transformer,
    const GumStalkerCachedBlock * available_blocks, guint n_blocks,
    const GumStalkerCachedBlock * requested_block,
    GumStalkerRestoreResult * results);

static void gum_cacheable_stalker_transformer_iface_init (gpointer g_iface,
    gpointer iface_data);
static void gum_cacheable_stalker_transformer_dispose (GObject * object);
static void gum_cacheable_stalker_transformer_finalize (GObject * object);
static void gum_cacheable_stalker_transformer_transform_block (
    GumStalkerTransformer * transformer, GumStalkerIterator * iterator,
    GumStalkerOutput * output);
static gpointer gum_cacheable_stalker_transformer_get_user_data (
    GumStalkerTransformer * transformer, GumThreadId thread_id);
static const GumMemoryRange * gum_cacheable_stalker_transformer_get_exclusions (
    GumStalkerTransformer * transformer, GumThreadId thread_id,
    guint * n_exclusions);
static const gchar * gum_cacheable_stalker_transformer_get_cache_key (
    GumStalkerTransformer * transformer);
static const GumStalkerCacheRegion *
    gum_cacheable_stalker_transformer_get_cache_regions (
    GumStalkerTransformer * transformer, guint * n_regions);
static GumStalkerUserDataUse
    gum_cacheable_stalker_transformer_get_user_data_use (
    GumStalkerTransformer * transformer);
static void gum_cacheable_stalker_transformer_restore_blocks (
    GumStalkerTransformer * transformer,
    const GumStalkerCachedBlock * available_blocks, guint n_blocks,
    const GumStalkerCachedBlock * requested_block,
    GumStalkerRestoreResult * results);

static void gum_stalker_observer_default_init (
    GumStalkerObserverInterface * iface);

G_DEFINE_INTERFACE (GumStalkerTransformer, gum_stalker_transformer,
                    G_TYPE_OBJECT)

G_DEFINE_TYPE_EXTENDED (GumDefaultStalkerTransformer,
                        gum_default_stalker_transformer,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (GUM_TYPE_STALKER_TRANSFORMER,
                            gum_default_stalker_transformer_iface_init))

G_DEFINE_TYPE_EXTENDED (GumCallbackStalkerTransformer,
                        gum_callback_stalker_transformer,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (GUM_TYPE_STALKER_TRANSFORMER,
                            gum_callback_stalker_transformer_iface_init))

G_DEFINE_TYPE_EXTENDED (GumExcludingStalkerTransformer,
                        gum_excluding_stalker_transformer,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (GUM_TYPE_STALKER_TRANSFORMER,
                            gum_excluding_stalker_transformer_iface_init))

G_DEFINE_TYPE_EXTENDED (GumCacheableStalkerTransformer,
                        gum_cacheable_stalker_transformer,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (GUM_TYPE_STALKER_TRANSFORMER,
                            gum_cacheable_stalker_transformer_iface_init))

G_DEFINE_INTERFACE (GumStalkerObserver, gum_stalker_observer, G_TYPE_OBJECT)

/**
 * GumStalker:
 *
 * Traces execution by dynamically recompiling code as a thread runs.
 *
 * Stalker follows a thread one basic block at a time, JIT-compiling a shadow
 * copy of each block just before it executes. That shadow copy can be observed
 * and rewritten on the way through, which makes it possible to:
 *
 * - Receive a stream of events — every call, return, block and instruction —
 *   through a [iface@Gum.EventSink].
 * - Inspect and rewrite the instructions of each block through a
 *   [iface@Gum.StalkerTransformer], for instance to insert a
 *   [callback@Gum.StalkerCallout] that runs your own C function with access to
 *   the live register state. For hot paths, emitting instrumentation inline is
 *   much cheaper than a callout — see [method@Gum.StalkerIterator.put_callout].
 *
 * Compiled blocks are cached per thread. On Apple platforms, threads whose
 * transformers have the same cache key (see
 * [func@Gum.StalkerTransformer.make_cacheable]) and whose event masks and
 * exclusions match share one cache, provided that they also have the same user
 * data or their transformers declare %GUM_STALKER_USER_DATA_INDIRECT; so do
 * threads using the default transformer. Such threads see each other's
 * invalidations, and transformers run once per block for all of them. The trust
 * threshold ([method@Gum.Stalker.set_trust_threshold]) governs how aggressively
 * that cache is reused in the presence of self-modifying code. Ranges of memory
 * can be left to run uninstrumented with [method@Gum.Stalker.exclude], which is
 * also much faster for code you have no interest in.
 *
 * Tracing begins with [method@Gum.Stalker.follow_me] for the calling thread, or
 * [method@Gum.Stalker.follow] for another thread, and ends at the matching
 * unfollow.
 *
 * ## Tracing the current thread
 *
 * ```c
 * static void on_exec (GumStalkerIterator * iterator,
 *     GumStalkerOutput * output, gpointer user_data);
 *
 * void
 * trace (void)
 * {
 *   g_autoptr(GumStalker) stalker = gum_stalker_new ();
 *   GumStalkerTransformer * transformer =
 *       gum_stalker_transformer_make_from_callback (on_exec, NULL, NULL);
 *
 *   gum_stalker_follow_me (stalker, transformer, NULL);
 *   // ... code to trace runs here ...
 *   gum_stalker_unfollow_me (stalker);
 *
 *   g_object_unref (transformer);
 * }
 *
 * static void
 * on_exec (GumStalkerIterator * iterator,
 *          GumStalkerOutput * output,
 *          gpointer user_data)
 * {
 *   const cs_insn * insn;
 *
 *   while (gum_stalker_iterator_next (iterator, &insn))
 *   {
 *     // Inspect insn here, then emit it into the recompiled block.
 *     gum_stalker_iterator_keep (iterator);
 *   }
 * }
 * ```
 */

/**
 * gum_stalker_is_supported:
 *
 * Checks whether Stalker is available on the current architecture and OS.
 *
 * Returns: %TRUE if Stalker is supported
 */

/**
 * gum_stalker_new:
 *
 * Creates a new Stalker.
 *
 * Returns: (transfer full): a new #GumStalker
 */

/**
 * gum_stalker_exclude:
 * @self: a #GumStalker
 * @range: the memory range to exclude
 *
 * Marks @range as off-limits: while a followed thread executes inside it, it
 * runs natively instead of being traced, resuming tracing once it returns.
 * Besides skipping code you have no interest in — which is also much faster —
 * this is essential for ranges that must not be instrumented, such as the
 * runtime backing Stalker itself.
 */

/**
 * gum_stalker_get_trust_threshold:
 * @self: a #GumStalker
 *
 * Gets the trust threshold; see [method@Gum.Stalker.set_trust_threshold].
 *
 * Returns: the current trust threshold
 */

/**
 * gum_stalker_set_trust_threshold:
 * @self: a #GumStalker
 * @trust_threshold: number of times a block must be seen unchanged before it is
 *   trusted
 *
 * Controls how Stalker copes with self-modifying code. Each recompiled block is
 * cached alongside a snapshot of the original bytes; when the block is reached
 * again Stalker compares the current code against that snapshot and recompiles
 * only if it actually changed. The trust threshold is how many times a block
 * must be found unchanged before Stalker stops doing that comparison and trusts
 * the cached copy outright.
 *
 * Higher values keep re-validating for longer, paying for the comparison (plus
 * the prolog/epilog needed to enter Stalker) on each execution. 0 trusts a
 * block immediately, never re-checking it. -1 never trusts the cache, so the
 * snapshot is always compared — but even then a block is only recompiled when
 * the code has genuinely changed, not on every execution. The default is 1.
 */

/**
 * gum_stalker_get_cache_dir:
 * @self: a #GumStalker
 *
 * Gets the directory holding the code cache; see
 * [method@Gum.Stalker.set_cache_dir].
 *
 * Returns: (nullable): the cache directory, or %NULL if there is none
 */

/**
 * gum_stalker_set_cache_dir:
 * @self: a #GumStalker
 * @path: (nullable): directory to keep the code cache in, or %NULL to stop
 *   using one
 * @error: return location for a #GError
 *
 * Lets Stalker keep the code it compiles for each block in files below @path,
 * so that a later run, or another process, can load a block instead of
 * compiling it again. The cache grows as new blocks are compiled, and may be
 * shared by any number of processes. A cached block is used only when the code
 * it was compiled from is unchanged, so stale entries are harmless.
 *
 * Only threads followed with a transformer that has a cache key take part;
 * see [func@Gum.StalkerTransformer.make_cacheable]. The default transformer
 * has one. Blocks are only cached where they belong to a loaded image. The
 * directory is created if missing, except on barebone, where @path is handed
 * to the file operations the embedder provides. Takes effect for threads
 * followed after the call.
 *
 * Fails, leaving the current setting in place, when the code cache cannot work
 * in this process; see [method@Gum.Stalker.check_cache_support].
 *
 * Returns: %TRUE on success, %FALSE if @path cannot be used
 */

/**
 * gum_stalker_check_cache_support:
 * @self: a #GumStalker
 * @error: return location for a #GError
 *
 * Checks whether the code cache can work in this process, before following
 * anything. It cannot on platforms where Stalker does not support it, nor on
 * barebone when the embedder provides no file operations, nor when Stalker
 * cannot locate its per-thread state in a way that holds across processes, nor
 * when the image containing Gum can be identified neither by a unique ID, such
 * as a build ID, nor by the file it was mapped from.
 *
 * Returns: %TRUE if the code cache can work, %FALSE otherwise
 */

/**
 * gum_stalker_flush:
 * @self: a #GumStalker
 *
 * Flushes the event sinks of all current sessions, ensuring any events still
 * buffered are delivered.
 */

/**
 * gum_stalker_stop:
 * @self: a #GumStalker
 *
 * Unfollows every thread still being traced and removes all call probes, then
 * reclaims the associated resources.
 */

/**
 * gum_stalker_garbage_collect:
 * @self: a #GumStalker
 *
 * Reclaims resources left behind by threads that have unfollowed or exited but
 * could not be cleaned up synchronously, e.g. because they might still have
 * been executing instrumented code. Call this periodically until it returns
 * %FALSE to drain such garbage.
 *
 * Returns: %TRUE if garbage still remains and another pass should be made later
 */

/**
 * gum_stalker_follow_me:
 * @self: a #GumStalker
 * @transformer: (nullable) (transfer none): transformer to rewrite the traced
 *   code, or %NULL for the default
 * @sink: (nullable) (transfer none): sink to receive the events, or %NULL
 *
 * Starts tracing the calling thread, continuing from the caller's return
 * address. Each subsequently executed block is passed through @transformer and
 * any generated events are delivered to @sink. Stop with
 * [method@Gum.Stalker.unfollow_me].
 */

/**
 * gum_stalker_unfollow_me:
 * @self: a #GumStalker
 *
 * Stops tracing the calling thread, which must currently be followed by
 * [method@Gum.Stalker.follow_me].
 */

/**
 * gum_stalker_is_following_me:
 * @self: a #GumStalker
 *
 * Checks whether the calling thread is currently being traced.
 *
 * Returns: %TRUE if the calling thread is currently being traced
 */

/**
 * gum_stalker_follow:
 * @self: a #GumStalker
 * @thread_id: ID of the thread to trace
 * @transformer: (nullable) (transfer none): transformer to rewrite the traced
 *   code, or %NULL for the default
 * @sink: (nullable) (transfer none): sink to receive the events, or %NULL
 *
 * Starts tracing the thread identified by @thread_id. When @thread_id is the
 * calling thread this behaves like [method@Gum.Stalker.follow_me]; otherwise
 * the target thread is briefly suspended so it can be made to start executing
 * instrumented code. Stop with [method@Gum.Stalker.unfollow].
 */

/**
 * gum_stalker_unfollow:
 * @self: a #GumStalker
 * @thread_id: ID of the thread to stop tracing
 *
 * Stops tracing the thread identified by @thread_id. The thread resumes running
 * its original, uninstrumented code.
 */

/**
 * gum_stalker_activate:
 * @self: a #GumStalker
 * @target: address at which tracing should resume in earnest
 *
 * Resumes tracing on the calling thread after a
 * [method@Gum.Stalker.deactivate], following it even through excluded ranges
 * until execution reaches @target, at which point normal behavior resumes.
 * @target must be the start of a basic block. This is primarily useful for
 * fuzzing; see [method@Gum.Stalker.prefetch] for the bigger picture.
 */

/**
 * gum_stalker_deactivate:
 * @self: a #GumStalker
 *
 * Pauses tracing on the calling thread while leaving it followed, so it runs
 * natively until [method@Gum.Stalker.activate] is called. Has no effect if the
 * thread is not being traced.
 */

/**
 * gum_stalker_set_observer:
 * @self: a #GumStalker
 * @observer: (nullable) (transfer none): the observer, or %NULL to remove it
 *
 * Sets a [iface@Gum.StalkerObserver] that receives fine-grained notifications
 * about Stalker's internals, such as backpatches and engine statistics. Mainly
 * of interest for diagnostics and performance work.
 */

/**
 * gum_stalker_prefetch:
 *
 * This API is intended for use during fuzzing scenarios such as AFL forkserver.
 * It allows for the child to feed back the addresses of instrumented blocks to
 * the parent so that the next time a child is forked from the parent, it will
 * already inherit the instrumented block rather than having to re-instrument
 * every basic block again from scratch.
 *
 * This API has the following caveats:
 *
 * 1. This API MUST be called from the thread which will be executed in the
 *    child. Since blocks are cached in the GumExecCtx which is stored on a
 *    per-thread basis and accessed through Thread Local Storage, it is not
 *    possible to prefetch blocks into the cache of another thread.
 *
 * 2. This API should be called after gum_stalker_follow_me(). It is likely that
 *    the parent will wish to call gum_stalker_deactivate() immediately after
 *    following. Subsequently, gum_stalker_activate() can be called within the
 *    child after it is forked to start stalking the thread once more. The child
 *    can then communicate newly discovered basic blocks back to the parent via
 *    inter-process communications. The parent can then call
 *    gum_stalker_prefetch() to instrument those blocks before forking the next
 *    child. As a result of the fork, the child inherits a deactivated Stalker
 *    instance, thus both parent and child should release their Stalker
 *    instances upon completion if required.
 *
 * 3. Note that gum_stalker_activate() takes a `target` pointer which is used to
 *    allow Stalker to be reactivated whilst executing in an excluded range and
 *    guarantee that the thread is followed until the “activation target”
 *    address is reached. Typically for e.g. a fuzzer the target would be the
 *    function you're about to hit with inputs. When this target isn't known,
 *    the simplest solution to this is to define an empty function (marked as
 *    non-inlineable) and then subsequently call it immediately after activation
 *    to return Stalker to its normal behavior. It is important that `target` is
 *    at the start of a basic block, otherwise Stalker will not detect it.
 *    Failure to do so may mean that Stalker continues to follow the thread into
 *    code which it should not, including any calls to Stalker itself. Thus care
 *    should be taken to ensure that the function is not inlined, or optimized
 *    away by the compiler.
 *
 *    __attribute__ ((noinline))
 *    static void
 *    activation_target (void)
 *    {
        // Avoid calls being optimized out
 *      asm ("");
 *    }
 *
 * 4. Note that since both parent and child have an identical Stalker instance,
 *    they each have the exact same Transformer. Since this Transformer will
 *    be used both to generate blocks to execute in the child and to prefetch
 *    blocks in the parent, care should be taken to identify in which scenario
 *    the transformer is operating. The parent will likely also transform and
 *    execute a few blocks even if it is deactivated immediately afterwards.
 *    Thus care should also be taken when any callouts are executed to determine
 *    whether they are running in the parent or child context.
 *
 * 5. For optimal performance, the recycle_count should be set to the same value
 *    as gum_stalker_get_trust_threshold(). Unless the trust threshold is set to
 *    `-1` or `0`. When adding instrumented blocks into the cache, Stalker also
 *    retains a copy of the original bytes of the code which was instrumented.
 *    When recalling blocks from the cache, this is compared in order to detect
 *    self-modifying code. If the block is the same, then the recycle_count is
 *    incremented. The trust threshold sets the limit of how many times a block
 *    should be identical (e.g. the code has not been modified) before this
 *    comparison can be omitted. Thus when prefetching, we can also set the
 *    recycle_count to control whether this comparison takes place. When the
 *    trust threshold is less than `1`, the block_recycle count has not effect.
 *
 * 6. This API does not change the trust threshold as it is a global setting
 *    which affects all Stalker sessions running on all threads.
 *
 * 7. It is inadvisable to prefetch self-modifying code blocks, since it will
 *    mean a single static instrumented block will always be used when it is
 *    executed. The detection of self-modifying code in the child is left to the
 *    user, just as the user is free to choose which blocks to prefetch by
 *    calling the API. It may also be helpful to avoid sending the same block
 *    address to be prefetched to the parent multiple times to reduce I/O
 *    required via IPC, particularly if the same block is executed multiple
 *    times. If you are fuzzing self-modifying code, then your day is probably
 *    already going badly.
 *
 * The following is provided as an example workflow for initializing a fork
 * server based fuzzer:
 *
 *    p -> setup IPC mechanism with child (e.g. pipe)
 *    p -> create custom Transformer to send address of instrumented block to
 *         parent via IPC. Transformer should be inert until latched. Callouts
 *         should still be generated as required when not latched, but should
 *         themselves be inert until latched.
 *    p -> gum_stalker_follow_me ()
 *    p -> gum_stalker_deactivate ()
 *
 *    BEGIN LOOP:
 *
 *    p -> fork ()
 *    p -> waitpid ()
 *
 *    c -> set latch to trigger Transformer (note that this affects only the
 *         child process).
 *    c -> gum_stalker_activate (activation_target)
 *    c -> activation_target ()
 *    c -> <RUN CODE UNDER TEST HERE>
 *    c -> gum_stalker_unfollow_me () or simply exit ()
 *
 *    p -> gum_stalker_set_trust_threshold (0)
 *    p -> gum_stalker_prefetch (x) (n times for each)
 *    p -> gum_stalker_set_trust_threshold (n)
 *
 *    END LOOP:
 */

/**
 * gum_stalker_prefetch_backpatch:
 * @self: a #GumStalker
 * @notification: the backpatch to apply
 *
 * Applies a backpatch previously reported through a
 * [iface@Gum.StalkerObserver]. The companion to [method@Gum.Stalker.prefetch]
 * for fork-server fuzzing: it lets the parent reproduce the inter-block
 * backpatches discovered by a child so forked children inherit them too.
 */

/**
 * gum_stalker_recompile:
 * @self: a #GumStalker
 * @address: address of the block to recompile
 *
 * Forces the cached block at @address to be recompiled, e.g. after something
 * the transformer depends on has changed.
 */

/**
 * gum_stalker_backpatch_get_from:
 * @backpatch: a #GumBackpatch
 *
 * Gets the address of the block a backpatch originates from.
 *
 * Returns: the address of the block the backpatch originates from
 */

/**
 * gum_stalker_backpatch_get_to:
 * @backpatch: a #GumBackpatch
 *
 * Gets the address of the block a backpatch points to.
 *
 * Returns: the address of the block the backpatch points to
 */

/**
 * gum_stalker_invalidate:
 * @self: a #GumStalker
 * @address: address whose cached block should be invalidated
 *
 * Drops the cached instrumented block covering @address on every followed
 * thread, so it is recompiled the next time it runs. Use this when the
 * underlying code, or the way you want it instrumented, has changed.
 */

/**
 * gum_stalker_invalidate_for_thread:
 * @self: a #GumStalker
 * @thread_id: ID of the thread whose cache should be invalidated
 * @address: address whose cached block should be invalidated
 *
 * Like [method@Gum.Stalker.invalidate], but limited to the thread identified by
 * @thread_id.
 */

/**
 * gum_stalker_add_call_probe:
 * @self: a #GumStalker
 * @target_address: address of the function whose calls should be probed
 * @callback: (scope notified): function to call for each observed call
 * @data: data to pass to @callback
 * @notify: (nullable): destroy notify for @data
 *
 * Registers @callback to be invoked whenever a followed thread calls
 * @target_address, giving it access to the call's arguments through the
 * supplied [struct@Gum.CallDetails]. Cheaper than a transformer when all you
 * need is to observe calls to a specific function.
 *
 * Returns: an ID that can be passed to [method@Gum.Stalker.remove_call_probe]
 */

/**
 * gum_stalker_remove_call_probe:
 * @self: a #GumStalker
 * @id: ID returned by [method@Gum.Stalker.add_call_probe]
 *
 * Removes the call probe identified by @id.
 */

/**
 * gum_stalker_run_on_thread:
 * @self: a #GumStalker
 * @thread_id: ID of the thread to run @func on
 * @func: (scope notified): function to run on the target thread
 * @data: data to pass to @func
 * @data_destroy: (nullable): destroy notify for @data
 *
 * Arranges for @func to run on the thread identified by @thread_id, with that
 * thread's register state, by briefly hijacking it through Stalker. Returns
 * once @func has been scheduled; it may not have run yet. Use
 * [method@Gum.Stalker.run_on_thread_sync] to wait for completion.
 *
 * Returns: %TRUE if the request was accepted
 */
gboolean
gum_stalker_run_on_thread (GumStalker * self,
                           GumThreadId thread_id,
                           GumStalkerRunOnThreadFunc func,
                           gpointer data,
                           GDestroyNotify data_destroy)
{
  gboolean accepted = TRUE;
  gboolean finished = TRUE;

  if (thread_id == gum_process_get_current_thread_id ())
  {
    func (NULL, data);
  }
  else
  {
    GumRunOnThreadCtx * rc;

    rc = g_slice_new (GumRunOnThreadCtx);
    rc->stalker = self;
    rc->func = func;
    rc->data = data;
    rc->data_destroy = data_destroy;

    accepted = gum_process_modify_thread (thread_id,
        gum_modify_to_run_on_thread, rc, GUM_MODIFY_THREAD_FLAGS_NONE);
    if (accepted)
      finished = FALSE;
    else
      g_slice_free (GumRunOnThreadCtx, rc);
  }

  if (finished && data_destroy != NULL)
    data_destroy (data);

  return accepted;
}

static void
gum_modify_to_run_on_thread (GumThreadId thread_id,
                             GumCpuContext * cpu_context,
                             gpointer user_data)
{
  GumRunOnThreadCtx * rc = user_data;

  _gum_stalker_modify_to_run_on_thread (rc->stalker, thread_id, cpu_context,
      gum_do_run_on_thread, rc);
}

static void
gum_do_run_on_thread (const GumCpuContext * cpu_context,
                      gpointer user_data)
{
  GumRunOnThreadCtx * rc = user_data;

  rc->func (cpu_context, rc->data);

  if (rc->data_destroy != NULL)
    rc->data_destroy (rc->data);
  g_slice_free (GumRunOnThreadCtx, rc);
}

/**
 * gum_stalker_run_on_thread_sync:
 * @self: stalker
 * @thread_id: the thread to run on
 * @func: (scope call): function to run on the thread
 * @data: data to pass to @func
 *
 * Synchronously runs @func on the specified thread.
 *
 * Returns: whether the function was successfully run
 */
gboolean
gum_stalker_run_on_thread_sync (GumStalker * self,
                                GumThreadId thread_id,
                                GumStalkerRunOnThreadFunc func,
                                gpointer data)
{
  gboolean success = TRUE;

  if (thread_id == gum_process_get_current_thread_id ())
  {
    func (NULL, data);
  }
  else
  {
    GumRunOnThreadSyncCtx rc;

    g_mutex_init (&rc.mutex);
    g_cond_init (&rc.cond);
    rc.done = FALSE;
    rc.func = func;
    rc.data = data;

    g_mutex_lock (&rc.mutex);

    if (gum_stalker_run_on_thread (self, thread_id, gum_do_run_on_thread_sync,
          &rc, NULL))
    {
      while (!rc.done)
        g_cond_wait (&rc.cond, &rc.mutex);
    }
    else
    {
      success = FALSE;
    }

    g_mutex_unlock (&rc.mutex);

    g_cond_clear (&rc.cond);
    g_mutex_clear (&rc.mutex);
  }

  return success;
}

static void
gum_do_run_on_thread_sync (const GumCpuContext * cpu_context,
                           gpointer user_data)
{
  GumRunOnThreadSyncCtx * rc = user_data;

  rc->func (cpu_context, rc->data);

  g_mutex_lock (&rc->mutex);
  rc->done = TRUE;
  g_cond_signal (&rc->cond);
  g_mutex_unlock (&rc->mutex);
}

#ifdef GUM_HAVE_STALKER_CACHE

const gchar *
gum_stalker_get_cache_dir (GumStalker * self)
{
  return self->cache_dir;
}

gboolean
gum_stalker_set_cache_dir (GumStalker * self,
                           const gchar * path,
                           GError ** error)
{
  GumStalkerCache * cache = NULL;

  if (path != NULL)
  {
    if (!gum_stalker_identify_own_cache_unit (self, error))
      return FALSE;

    cache = _gum_stalker_cache_new (path, error);
    if (cache == NULL)
      return FALSE;
  }

  GUM_STALKER_LOCK (self);

  g_free (self->cache_dir);
  self->cache_dir = g_strdup (path);

  if (self->cache != NULL)
  {
    _gum_stalker_cache_flush (self->cache);
    _gum_stalker_cache_unref (self->cache);
  }
  self->cache = cache;
  if (cache != NULL)
  {
    _gum_stalker_cache_set_journal_threshold (cache,
        self->cache_journal_threshold);
    _gum_stalker_cache_set_image_growth_limit (cache,
        self->cache_image_growth_limit);
  }

  GUM_STALKER_UNLOCK (self);

  return TRUE;
}

gboolean
gum_stalker_check_cache_support (GumStalker * self,
                                 GError ** error)
{
  return gum_stalker_identify_own_cache_unit (self, error);
}

static gboolean
gum_stalker_identify_own_cache_unit (GumStalker * self,
                                     GError ** error)
{
  if (!_gum_stalker_can_cache_generated_code (error) ||
      !_gum_stalker_cache_fs_check_support (error))
  {
    return FALSE;
  }

  if (!_gum_stalker_generated_code_is_thread_agnostic () ||
      self->cache_obstacle == GUM_STALKER_CACHE_OBSTACLE_EXEC_CTX_SLOT_LAYOUT)
  {
    g_set_error (error, GUM_ERROR, GUM_ERROR_NOT_SUPPORTED,
        "Stalker's code cache is unavailable in this process: unable to "
        "discover the thread-local storage layout");
    return FALSE;
  }

  if (!_gum_stalker_cache_can_identify_own_unit () ||
      self->cache_obstacle == GUM_STALKER_CACHE_OBSTACLE_OWN_UNIT)
  {
    g_set_error (error, GUM_ERROR, GUM_ERROR_NOT_SUPPORTED,
        "Stalker's code cache is unavailable in this process: unable to "
        "identify the image containing Gum, as it has no unique ID and is "
        "not mapped from a file");
    return FALSE;
  }

  return TRUE;
}

void
_gum_stalker_finalize_cache (GumStalker * self)
{
  if (self->cache != NULL)
  {
    _gum_stalker_cache_flush (self->cache);
    _gum_stalker_cache_unref (self->cache);
  }
  g_free (self->cache_dir);
}

void
_gum_stalker_flush_caches (GumStalker * self)
{
  GSList * cur;

  if (self->cache != NULL)
    _gum_stalker_cache_flush (self->cache);

  for (cur = self->contexts; cur != NULL; cur = cur->next)
  {
    GumExecCtx * ctx = cur->data;

    if (ctx->store->cache != NULL && ctx->store->cache != self->cache)
      _gum_stalker_cache_flush (ctx->store->cache);
  }
}

void
_gum_stalker_set_cache_image_span_size (GumStalker * self,
                                        gsize size)
{
  self->cache_image_span_size = size;
}

void
_gum_stalker_set_cache_journal_threshold (GumStalker * self,
                                          gsize size)
{
  GUM_STALKER_LOCK (self);

  self->cache_journal_threshold = size;
  if (self->cache != NULL)
    _gum_stalker_cache_set_journal_threshold (self->cache, size);

  GUM_STALKER_UNLOCK (self);
}

void
_gum_stalker_set_cache_image_growth_limit (GumStalker * self,
                                           gsize size)
{
  GUM_STALKER_LOCK (self);

  self->cache_image_growth_limit = size;
  if (self->cache != NULL)
    _gum_stalker_cache_set_image_growth_limit (self->cache, size);

  GUM_STALKER_UNLOCK (self);
}

void
_gum_stalker_set_cache_load_mode (GumStalker * self,
                                  GumStalkerCacheLoadMode mode)
{
  self->cache_load_mode = mode;
}

void
_gum_stalker_set_cache_obstacle (GumStalker * self,
                                 GumStalkerCacheObstacle obstacle)
{
  self->cache_obstacle = obstacle;
}

guint
_gum_stalker_get_cached_block_loads (GumStalker * self)
{
  return g_atomic_int_get (&self->cached_block_loads);
}

guint
_gum_stalker_count_summoned_image_blocks (GumStalker * self,
                                          GumThreadId thread_id,
                                          guint * n_blocks)
{
  guint n_summoned = 0;
  GSList * cur;

  *n_blocks = 0;

  GUM_STALKER_LOCK (self);

  for (cur = self->contexts; cur != NULL; cur = cur->next)
  {
    GumExecCtx * ctx = cur->data;
    GumCodeStore * store = ctx->store;
    GumMetalHashTableIter iter;
    GumStoreImage * image;

    if (ctx->thread_id != thread_id)
      continue;

    gum_spinlock_acquire (&store->code_lock);

    gum_metal_hash_table_iter_init (&iter, store->images);
    while (gum_metal_hash_table_iter_next (&iter, NULL, (gpointer *) &image))
    {
      guint i;

      if (image->spans == NULL)
        continue;

      for (i = 0; i != image->n_blocks; i++)
      {
        GumExecBlock * block = _gum_store_image_get_block (image, i);

        if (_gum_exec_block_enters_through (block,
              _gum_exec_block_get_trampoline (block)))
        {
          n_summoned++;
        }
      }

      *n_blocks += image->n_blocks;
    }

    gum_spinlock_release (&store->code_lock);
  }

  GUM_STALKER_UNLOCK (self);

  return n_summoned;
}

#else

const gchar *
gum_stalker_get_cache_dir (GumStalker * self)
{
  return NULL;
}

gboolean
gum_stalker_set_cache_dir (GumStalker * self,
                           const gchar * path,
                           GError ** error)
{
  if (path != NULL)
    return gum_stalker_check_cache_support (self, error);

  return TRUE;
}

gboolean
gum_stalker_check_cache_support (GumStalker * self,
                                 GError ** error)
{
  g_set_error (error, GUM_ERROR, GUM_ERROR_NOT_SUPPORTED,
      "Stalker's code cache is not supported on this platform");
  return FALSE;
}

#endif

gboolean
_gum_stalker_shares_code_stores (GumStalker * self)
{
#ifdef GUM_HAVE_SHARED_CODE_STORES
  return self->uses_thread_cells &&
      self->code_write_mode != GUM_CODE_WRITE_WHILE_THAWED;
#else
  return FALSE;
#endif
}

static void
gum_stalker_transformer_default_init (GumStalkerTransformerInterface * iface)
{
}

/**
 * gum_stalker_transformer_make_default:
 *
 * Creates a default #GumStalkerTransformer that recompiles code without any
 * custom transformations.
 *
 * Returns: (transfer full): a newly created #GumStalkerTransformer
 */
GumStalkerTransformer *
gum_stalker_transformer_make_default (void)
{
  return g_object_new (GUM_TYPE_DEFAULT_STALKER_TRANSFORMER, NULL);
}

/**
 * gum_stalker_transformer_make_from_callback:
 * @callback: (not nullable): function called to transform each basic block
 * @data: (nullable): data to pass to @callback
 * @data_destroy: (nullable) (destroy data): function to destroy @data
 *
 * Creates a #GumStalkerTransformer that recompiles code by letting @callback
 * apply custom transformations for any given basic block.
 *
 * Returns: (transfer full): a newly created #GumStalkerTransformer
 */
GumStalkerTransformer *
gum_stalker_transformer_make_from_callback (
    GumStalkerTransformerCallback callback,
    gpointer data,
    GDestroyNotify data_destroy)
{
  GumCallbackStalkerTransformer * transformer;

  transformer = g_object_new (GUM_TYPE_CALLBACK_STALKER_TRANSFORMER, NULL);
  transformer->callback = callback;
  transformer->data = data;
  transformer->data_destroy = data_destroy;

  return GUM_STALKER_TRANSFORMER (transformer);
}

/**
 * gum_stalker_transformer_make_excluding:
 * @transformer: (nullable): the transformer to recompile code with, or %NULL
 *   for the default one
 * @ranges: (array length=n_ranges): the memory ranges to exclude
 * @n_ranges: the number of ranges in @ranges
 *
 * Creates a #GumStalkerTransformer that recompiles code with @transformer,
 * and that excludes @ranges for each thread it is used to follow, just like
 * [method@Gum.Stalker.exclude] does for every thread. The exclusions are fixed
 * when a thread is followed and last for as long as it is followed, so a later
 * follow of the same thread may use different ones. Any exclusions that
 * @transformer has of its own are not consulted.
 *
 * Returns: (transfer full): a newly created #GumStalkerTransformer
 */
GumStalkerTransformer *
gum_stalker_transformer_make_excluding (GumStalkerTransformer * transformer,
                                        const GumMemoryRange * ranges,
                                        guint n_ranges)
{
  GumExcludingStalkerTransformer * self;

  self = g_object_new (GUM_TYPE_EXCLUDING_STALKER_TRANSFORMER, NULL);
  self->transformer = (transformer != NULL)
      ? g_object_ref (transformer)
      : gum_stalker_transformer_make_default ();
  g_array_append_vals (self->exclusions, ranges, n_ranges);

  return GUM_STALKER_TRANSFORMER (self);
}

/**
 * gum_stalker_transformer_make_cacheable:
 * @transformer: (nullable): the transformer to recompile code with, or %NULL
 *   for the default one
 * @cache_key: (not nullable): identifies what @transformer emits
 * @regions: (array length=n_regions) (nullable): memory that the emitted code
 *   may refer to, laid out the same way in every run
 * @n_regions: the number of regions in @regions
 * @user_data_use: how the emitted code reaches the user data of the follow
 * @restore: (nullable) (scope notified) (closure data) (destroy data_destroy):
 *   function called instead of @transformer when blocks are loaded from the
 *   cache, or %NULL
 * @data: (nullable): data to pass to @restore
 * @data_destroy: (nullable): function to destroy @data
 *
 * Creates a #GumStalkerTransformer that recompiles code with @transformer, and
 * whose output may be kept in the code cache configured through
 * [method@Gum.Stalker.set_cache_dir], keyed by @cache_key.
 *
 * In doing so you vouch that the code @transformer emits for a block is
 * determined by the code of that block and by @cache_key alone. When a block is
 * loaded from the cache @transformer is not consulted, so it must not rely on
 * side effects of being called; @restore gets to redo those instead.
 * Per-run state must be reached through
 * [method@Gum.StalkerIterator.get_user_data_reg] rather than baked into the
 * code. The emitted code may refer to the block itself, to loaded images, and
 * to @regions; raw instructions and bytes are taken to be position-independent.
 * A block whose code refers to any other memory is compiled every time, as is a
 * block marked through [method@Gum.StalkerIterator.mark_uncacheable].
 * GUM_COMPILE events are emitted for loaded blocks too.
 *
 * Blocks are restored in bulk: loading the cached code of a module makes one
 * call to @restore covering all of its blocks that are usable, and a block
 * loaded on its own makes a call with only that block. A restored block is
 * available to run, not run: it may run many times, or never, and later blocks
 * may run without Stalker being entered, so @restore must make each block
 * ready to run before returning. The blocks and results it is handed are only
 * valid for the duration of the call. Each result starts out as
 * %GUM_STALKER_RESTORE_ACCEPTED. Set it to %GUM_STALKER_RESTORE_REJECTED to
 * have the block transformed as usual instead, or to
 * %GUM_STALKER_RESTORE_DEFERRED to keep the block out of service for now:
 * each time execution reaches it, @restore is asked again about that block
 * alone, and while the answer stays deferred the block runs as transformed
 * by @transformer, which is asked to transform it once, without the cached
 * block being given up.
 *
 * The requested block given to @restore is the one of the offered blocks that
 * Stalker would be asking @transformer to transform right now if there were
 * no cache: the block whose lookup led to the call, whether execution is
 * about to enter it or it is being prefetched through
 * [method@Gum.Stalker.prefetch]. When the cached code of a module is loaded,
 * that is the block whose lookup caused the load; a block loaded on its own,
 * and a deferred block being asked about again, are the requested block of
 * their call. It is %NULL only when the block being looked up is not among
 * those offered, such as when its cached code is no longer valid; that block
 * is then either offered in a call of its own or transformed by
 * @transformer. To have just the block being looked up transformed afresh,
 * reject the requested block and accept the others, and when it is %NULL,
 * accept them all. Either way, none of the other blocks needs to enter
 * Stalker before it runs.
 *
 * @restore is called from inside Stalker, at whatever point the followed
 * thread entered it, which may be in the middle of code that holds a lock. It
 * must therefore not take locks that the thread may already hold, nor call
 * code that does: if the thread entered Stalker inside the C library's
 * environment functions, for instance, a call to g_getenv() from @restore
 * waits for a lock that the thread itself holds, and it deadlocks or aborts.
 * Like @transformer, @restore usually runs on the followed thread, but when
 * [method@Gum.Stalker.follow] starts following another thread, the first
 * block is obtained on the thread that called it, while the followed thread
 * is suspended wherever it happened to be. That thread may hold any lock,
 * including those of the memory allocator, and a lock it holds is not
 * released until @restore returns, so @restore must not take any lock that
 * other code may hold. A deferred block costs an entry into Stalker and a call
 * to @restore every time it runs, until the answer is accepted or rejected,
 * so deferral is meant for a short-lived "not yet", not for filtering blocks
 * out for good.
 *
 * The user data of a follow is what @transformer returns for the followed
 * thread, such as the data given to
 * [func@Gum.StalkerTransformer.make_from_callback]. Generated code reaches it
 * at run time through [method@Gum.StalkerIterator.get_user_data_reg], and a
 * callout whose data is the user data, without a destroy notify, is called with
 * the user data of the thread running it. With %GUM_STALKER_USER_DATA_EMBEDDED
 * the emitted code may also contain the address of the user data; a block
 * loaded from the cache has it replaced by the user data of the loading follow.
 * Threads then only share code when followed with the same user data.
 *
 * With %GUM_STALKER_USER_DATA_INDIRECT you vouch that the emitted code reaches
 * the user data only at run time, in the two ways above, and threads followed
 * with different user data share code. The transformer of the follow that
 * created the shared code keeps being called to compile blocks for every thread
 * sharing it, receiving the user data of that follow, for as long as any of
 * those threads is followed. It must therefore not embed that pointer in the
 * code, and whatever it dereferences while compiling must stay valid that long.
 * Blocks cached under one use are never loaded under the other.
 *
 * A reference into a region is resolved against the region of the same name
 * when the block is loaded, so a later follow must declare it for the block to
 * be used.
 *
 * Returns: (transfer full): a newly created #GumStalkerTransformer
 */
GumStalkerTransformer *
gum_stalker_transformer_make_cacheable (GumStalkerTransformer * transformer,
                                        const gchar * cache_key,
                                        const GumStalkerCacheRegion * regions,
                                        guint n_regions,
                                        GumStalkerUserDataUse user_data_use,
                                        GumStalkerRestoreBlocksFunc restore,
                                        gpointer data,
                                        GDestroyNotify data_destroy)
{
  GumCacheableStalkerTransformer * self;
  guint i;

  self = g_object_new (GUM_TYPE_CACHEABLE_STALKER_TRANSFORMER, NULL);
  self->transformer = (transformer != NULL)
      ? g_object_ref (transformer)
      : gum_stalker_transformer_make_default ();
  self->cache_key = g_strdup (cache_key);
  for (i = 0; i != n_regions; i++)
  {
    GumStalkerCacheRegion region = regions[i];

    region.name = g_strdup (region.name);
    g_array_append_val (self->regions, region);
  }
  self->user_data_use = user_data_use;
  self->restore = restore;
  self->restore_data = data;
  self->restore_data_destroy = data_destroy;

  return GUM_STALKER_TRANSFORMER (self);
}

/**
 * gum_stalker_transformer_transform_block:
 * @self: a #GumStalkerTransformer
 * @iterator: iterator over the instructions of the block being recompiled
 * @output: where the recompiled instructions are written
 *
 * Transforms a single basic block, reading its instructions from @iterator and
 * emitting the recompiled form into @output. Stalker calls this for each block;
 * a [iface@Gum.StalkerTransformer] implementation overrides it to inspect and
 * rewrite the code, typically driving @iterator with
 * [method@Gum.StalkerIterator.next] and [method@Gum.StalkerIterator.keep].
 */
void
gum_stalker_transformer_transform_block (GumStalkerTransformer * self,
                                         GumStalkerIterator * iterator,
                                         GumStalkerOutput * output)
{
  GumStalkerTransformerInterface * iface =
      GUM_STALKER_TRANSFORMER_GET_IFACE (self);

  g_assert (iface->transform_block != NULL);

  iface->transform_block (self, iterator, output);
}

/**
 * gum_stalker_transformer_get_cache_key:
 * @self: a #GumStalkerTransformer
 *
 * Gets the key under which the code @self emits may be cached; see
 * [func@Gum.StalkerTransformer.make_cacheable].
 *
 * Returns: (nullable): the cache key, or %NULL if the code must not be cached
 */
const gchar *
gum_stalker_transformer_get_cache_key (GumStalkerTransformer * self)
{
  GumStalkerTransformerInterface * iface =
      GUM_STALKER_TRANSFORMER_GET_IFACE (self);

  if (iface->get_cache_key == NULL)
    return NULL;

  return iface->get_cache_key (self);
}

static void
gum_default_stalker_transformer_class_init (
    GumDefaultStalkerTransformerClass * klass)
{
}

static void
gum_default_stalker_transformer_iface_init (gpointer g_iface,
                                            gpointer iface_data)
{
  GumStalkerTransformerInterface * iface = g_iface;

  iface->transform_block = gum_default_stalker_transformer_transform_block;
  iface->get_cache_key = gum_default_stalker_transformer_get_cache_key;
}

static void
gum_default_stalker_transformer_init (GumDefaultStalkerTransformer * self)
{
}

static void
gum_default_stalker_transformer_transform_block (
    GumStalkerTransformer * transformer,
    GumStalkerIterator * iterator,
    GumStalkerOutput * output)
{
  while (gum_stalker_iterator_next (iterator, NULL))
  {
    gum_stalker_iterator_keep (iterator);
  }
}

static const gchar *
gum_default_stalker_transformer_get_cache_key (
    GumStalkerTransformer * transformer)
{
  return "default";
}

static void
gum_callback_stalker_transformer_class_init (
    GumCallbackStalkerTransformerClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->finalize = gum_callback_stalker_transformer_finalize;
}

static void
gum_callback_stalker_transformer_iface_init (gpointer g_iface,
                                             gpointer iface_data)
{
  GumStalkerTransformerInterface * iface = g_iface;

  iface->transform_block = gum_callback_stalker_transformer_transform_block;
  iface->get_user_data = gum_callback_stalker_transformer_get_user_data;
}

static void
gum_callback_stalker_transformer_init (GumCallbackStalkerTransformer * self)
{
}

static void
gum_callback_stalker_transformer_finalize (GObject * object)
{
  GumCallbackStalkerTransformer * self =
      GUM_CALLBACK_STALKER_TRANSFORMER (object);

  if (self->data_destroy != NULL)
    self->data_destroy (self->data);

  G_OBJECT_CLASS (gum_callback_stalker_transformer_parent_class)->finalize (
      object);
}

static void
gum_callback_stalker_transformer_transform_block (
    GumStalkerTransformer * transformer,
    GumStalkerIterator * iterator,
    GumStalkerOutput * output)
{
  GumCallbackStalkerTransformer * self =
      (GumCallbackStalkerTransformer *) transformer;

  self->callback (iterator, output, self->data);
}

static gpointer
gum_callback_stalker_transformer_get_user_data (
    GumStalkerTransformer * transformer,
    GumThreadId thread_id)
{
  return ((GumCallbackStalkerTransformer *) transformer)->data;
}

static void
gum_excluding_stalker_transformer_class_init (
    GumExcludingStalkerTransformerClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = gum_excluding_stalker_transformer_dispose;
  object_class->finalize = gum_excluding_stalker_transformer_finalize;
}

static void
gum_excluding_stalker_transformer_iface_init (gpointer g_iface,
                                              gpointer iface_data)
{
  GumStalkerTransformerInterface * iface = g_iface;

  iface->transform_block = gum_excluding_stalker_transformer_transform_block;
  iface->get_user_data = gum_excluding_stalker_transformer_get_user_data;
  iface->get_exclusions = gum_excluding_stalker_transformer_get_exclusions;
  iface->get_cache_key = gum_excluding_stalker_transformer_get_cache_key;
  iface->get_cache_regions =
      gum_excluding_stalker_transformer_get_cache_regions;
  iface->get_user_data_use =
      gum_excluding_stalker_transformer_get_user_data_use;
  iface->restore_blocks = gum_excluding_stalker_transformer_restore_blocks;
}

static void
gum_excluding_stalker_transformer_init (GumExcludingStalkerTransformer * self)
{
  self->exclusions = g_array_new (FALSE, FALSE, sizeof (GumMemoryRange));
}

static void
gum_excluding_stalker_transformer_dispose (GObject * object)
{
  GumExcludingStalkerTransformer * self =
      GUM_EXCLUDING_STALKER_TRANSFORMER (object);

  g_clear_object (&self->transformer);

  G_OBJECT_CLASS (gum_excluding_stalker_transformer_parent_class)->dispose (
      object);
}

static void
gum_excluding_stalker_transformer_finalize (GObject * object)
{
  GumExcludingStalkerTransformer * self =
      GUM_EXCLUDING_STALKER_TRANSFORMER (object);

  g_array_unref (self->exclusions);

  G_OBJECT_CLASS (gum_excluding_stalker_transformer_parent_class)->finalize (
      object);
}

static void
gum_excluding_stalker_transformer_transform_block (
    GumStalkerTransformer * transformer,
    GumStalkerIterator * iterator,
    GumStalkerOutput * output)
{
  GumExcludingStalkerTransformer * self =
      (GumExcludingStalkerTransformer *) transformer;

  gum_stalker_transformer_transform_block (self->transformer, iterator,
      output);
}

static gpointer
gum_excluding_stalker_transformer_get_user_data (
    GumStalkerTransformer * transformer,
    GumThreadId thread_id)
{
  GumExcludingStalkerTransformer * self =
      (GumExcludingStalkerTransformer *) transformer;
  GumStalkerTransformerInterface * iface =
      GUM_STALKER_TRANSFORMER_GET_IFACE (self->transformer);

  if (iface->get_user_data == NULL)
    return NULL;

  return iface->get_user_data (self->transformer, thread_id);
}

static const GumMemoryRange *
gum_excluding_stalker_transformer_get_exclusions (
    GumStalkerTransformer * transformer,
    GumThreadId thread_id,
    guint * n_exclusions)
{
  GumExcludingStalkerTransformer * self =
      (GumExcludingStalkerTransformer *) transformer;

  *n_exclusions = self->exclusions->len;

  return (const GumMemoryRange *) self->exclusions->data;
}

static const gchar *
gum_excluding_stalker_transformer_get_cache_key (
    GumStalkerTransformer * transformer)
{
  GumExcludingStalkerTransformer * self =
      (GumExcludingStalkerTransformer *) transformer;

  return gum_stalker_transformer_get_cache_key (self->transformer);
}

static const GumStalkerCacheRegion *
gum_excluding_stalker_transformer_get_cache_regions (
    GumStalkerTransformer * transformer,
    guint * n_regions)
{
  GumExcludingStalkerTransformer * self =
      (GumExcludingStalkerTransformer *) transformer;
  GumStalkerTransformerInterface * iface =
      GUM_STALKER_TRANSFORMER_GET_IFACE (self->transformer);

  if (iface->get_cache_regions == NULL)
  {
    *n_regions = 0;
    return NULL;
  }

  return iface->get_cache_regions (self->transformer, n_regions);
}

static GumStalkerUserDataUse
gum_excluding_stalker_transformer_get_user_data_use (
    GumStalkerTransformer * transformer)
{
  GumExcludingStalkerTransformer * self =
      (GumExcludingStalkerTransformer *) transformer;
  GumStalkerTransformerInterface * iface =
      GUM_STALKER_TRANSFORMER_GET_IFACE (self->transformer);

  if (iface->get_user_data_use == NULL)
    return GUM_STALKER_USER_DATA_EMBEDDED;

  return iface->get_user_data_use (self->transformer);
}

static void
gum_excluding_stalker_transformer_restore_blocks (
    GumStalkerTransformer * transformer,
    const GumStalkerCachedBlock * available_blocks,
    guint n_blocks,
    const GumStalkerCachedBlock * requested_block,
    GumStalkerRestoreResult * results)
{
  GumExcludingStalkerTransformer * self =
      (GumExcludingStalkerTransformer *) transformer;
  GumStalkerTransformerInterface * iface =
      GUM_STALKER_TRANSFORMER_GET_IFACE (self->transformer);

  if (iface->restore_blocks == NULL)
    return;

  iface->restore_blocks (self->transformer, available_blocks, n_blocks,
      requested_block, results);
}

static void
gum_cacheable_stalker_transformer_class_init (
    GumCacheableStalkerTransformerClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = gum_cacheable_stalker_transformer_dispose;
  object_class->finalize = gum_cacheable_stalker_transformer_finalize;
}

static void
gum_cacheable_stalker_transformer_iface_init (gpointer g_iface,
                                              gpointer iface_data)
{
  GumStalkerTransformerInterface * iface = g_iface;

  iface->transform_block = gum_cacheable_stalker_transformer_transform_block;
  iface->get_user_data = gum_cacheable_stalker_transformer_get_user_data;
  iface->get_exclusions = gum_cacheable_stalker_transformer_get_exclusions;
  iface->get_cache_key = gum_cacheable_stalker_transformer_get_cache_key;
  iface->get_cache_regions =
      gum_cacheable_stalker_transformer_get_cache_regions;
  iface->get_user_data_use =
      gum_cacheable_stalker_transformer_get_user_data_use;
  iface->restore_blocks = gum_cacheable_stalker_transformer_restore_blocks;
}

static void
gum_cacheable_stalker_transformer_init (GumCacheableStalkerTransformer * self)
{
  self->regions = g_array_new (FALSE, FALSE, sizeof (GumStalkerCacheRegion));
}

static void
gum_cacheable_stalker_transformer_dispose (GObject * object)
{
  GumCacheableStalkerTransformer * self =
      GUM_CACHEABLE_STALKER_TRANSFORMER (object);

  g_clear_object (&self->transformer);

  if (self->restore_data_destroy != NULL)
  {
    self->restore_data_destroy (self->restore_data);
    self->restore_data_destroy = NULL;
  }

  G_OBJECT_CLASS (gum_cacheable_stalker_transformer_parent_class)->dispose (
      object);
}

static void
gum_cacheable_stalker_transformer_finalize (GObject * object)
{
  GumCacheableStalkerTransformer * self =
      GUM_CACHEABLE_STALKER_TRANSFORMER (object);
  guint i;

  for (i = 0; i != self->regions->len; i++)
  {
    GumStalkerCacheRegion * region =
        &g_array_index (self->regions, GumStalkerCacheRegion, i);

    g_free ((gchar *) region->name);
  }
  g_array_unref (self->regions);

  g_free (self->cache_key);

  G_OBJECT_CLASS (gum_cacheable_stalker_transformer_parent_class)->finalize (
      object);
}

static void
gum_cacheable_stalker_transformer_transform_block (
    GumStalkerTransformer * transformer,
    GumStalkerIterator * iterator,
    GumStalkerOutput * output)
{
  GumCacheableStalkerTransformer * self =
      (GumCacheableStalkerTransformer *) transformer;

  gum_stalker_transformer_transform_block (self->transformer, iterator,
      output);
}

static gpointer
gum_cacheable_stalker_transformer_get_user_data (
    GumStalkerTransformer * transformer,
    GumThreadId thread_id)
{
  GumCacheableStalkerTransformer * self =
      (GumCacheableStalkerTransformer *) transformer;
  GumStalkerTransformerInterface * iface =
      GUM_STALKER_TRANSFORMER_GET_IFACE (self->transformer);

  if (iface->get_user_data == NULL)
    return NULL;

  return iface->get_user_data (self->transformer, thread_id);
}

static const GumMemoryRange *
gum_cacheable_stalker_transformer_get_exclusions (
    GumStalkerTransformer * transformer,
    GumThreadId thread_id,
    guint * n_exclusions)
{
  GumCacheableStalkerTransformer * self =
      (GumCacheableStalkerTransformer *) transformer;
  GumStalkerTransformerInterface * iface =
      GUM_STALKER_TRANSFORMER_GET_IFACE (self->transformer);

  if (iface->get_exclusions == NULL)
  {
    *n_exclusions = 0;
    return NULL;
  }

  return iface->get_exclusions (self->transformer, thread_id, n_exclusions);
}

static const gchar *
gum_cacheable_stalker_transformer_get_cache_key (
    GumStalkerTransformer * transformer)
{
  return ((GumCacheableStalkerTransformer *) transformer)->cache_key;
}

static const GumStalkerCacheRegion *
gum_cacheable_stalker_transformer_get_cache_regions (
    GumStalkerTransformer * transformer,
    guint * n_regions)
{
  GumCacheableStalkerTransformer * self =
      (GumCacheableStalkerTransformer *) transformer;

  *n_regions = self->regions->len;

  return (const GumStalkerCacheRegion *) self->regions->data;
}

static GumStalkerUserDataUse
gum_cacheable_stalker_transformer_get_user_data_use (
    GumStalkerTransformer * transformer)
{
  return ((GumCacheableStalkerTransformer *) transformer)->user_data_use;
}

static void
gum_cacheable_stalker_transformer_restore_blocks (
    GumStalkerTransformer * transformer,
    const GumStalkerCachedBlock * available_blocks,
    guint n_blocks,
    const GumStalkerCachedBlock * requested_block,
    GumStalkerRestoreResult * results)
{
  GumCacheableStalkerTransformer * self =
      (GumCacheableStalkerTransformer *) transformer;

  if (self->restore == NULL)
    return;

  self->restore (available_blocks, n_blocks, requested_block, results,
      self->restore_data);
}

/**
 * gum_stalker_iterator_next:
 * @self: a #GumStalkerIterator
 * @insn: (type gpointer*) (out) (transfer none) (optional): return location for
 *        a pointer to the next instruction, or %NULL
 *
 * Advances the iterator to the next instruction.
 *
 * Returns: %TRUE if there is a next instruction, else %FALSE
 */

/**
 * gum_stalker_iterator_keep:
 * @self: a #GumStalkerIterator
 *
 * Emits the current instruction — the one most recently returned by
 * [method@Gum.StalkerIterator.next] — unchanged into the recompiled block. A
 * transformer that wants to preserve an instruction must call this; skipping it
 * drops the instruction from the output.
 */

/**
 * gum_stalker_iterator_get_memory_access:
 * @self: a #GumStalkerIterator
 *
 * Reports whether it is safe to insert instrumentation at the current position.
 * Within an exclusive load/store sequence the access is reported as restricted,
 * letting a transformer avoid inserting callouts that would clobber the
 * exclusive monitor and break the sequence.
 *
 * Returns: the memory access restriction at the current instruction
 */

/**
 * gum_stalker_iterator_put_callout:
 * @self: a #GumStalkerIterator
 * @callout: (scope notified): function to call at this point during execution
 * @data: data to pass to @callout
 * @data_destroy: (nullable): destroy notify for @data
 *
 * Inserts a call to @callout at the current position in the recompiled block.
 * At run time @callout is invoked with the live [struct@Gum.CpuContext], which
 * it may also modify, making this the most convenient way to run your own C
 * code inline with the traced thread.
 *
 * Be aware that a callout is relatively expensive: calling out to C means
 * saving and restoring a fair amount of register state to honor the platform's
 * ABI, on every execution of the instrumented point. For hot paths such as
 * logging, it is often far faster to emit your own instructions directly into
 * the block through the [struct@Gum.StalkerOutput] writer instead — for
 * example dedicating a scratch register that points into a buffer you fill as
 * instructions execute and flush at the end of the block. This is considerably
 * harder to get right, but can move performance to a different level. (Even so,
 * a callout is still far cheaper than a tracer that single-steps the CPU.)
 */

/**
 * gum_stalker_iterator_put_chaining_jump:
 * @self: a #GumStalkerIterator
 * @target: (not nullable): the address to continue at
 *
 * Replaces the current instruction with a jump to @target that Stalker keeps
 * following and chains like the application's own jumps, as
 * gum_stalker_iterator_put_chaining_return() does for a return. Use this
 * instead of gum_stalker_iterator_keep() to force a conditional branch either
 * way, by passing its target or the address of the next instruction. This ends
 * the block, so gum_stalker_iterator_next() returns %FALSE afterwards.
 *
 * On 32-bit ARM, set bit 0 of @target to continue in Thumb mode.
 */

/**
 * gum_stalker_iterator_put_chaining_return:
 * @self: a #GumStalkerIterator
 *
 * Puts a chaining return at the current location in the output
 * instruction stream.
 */

/**
 * gum_stalker_iterator_get_capstone: (skip)
 * @self: the iterator
 *
 * Returns the Capstone handle for the current iterator.
 */

/**
 * gum_stalker_iterator_release_user_data_reg:
 * @self: a #GumStalkerIterator
 *
 * Puts the application's value back in the register returned by
 * gum_stalker_iterator_get_user_data_reg(), if Stalker is holding it at this
 * point in the output instruction stream. Every register then holds the
 * application's value, until gum_stalker_iterator_get_user_data_reg() is
 * called again.
 */

/**
 * gum_stalker_iterator_set_cache_data:
 * @self: a #GumStalkerIterator
 * @data: (array length=size) (element-type guint8): data to keep with the block
 * @size: size of @data in bytes
 *
 * Attaches @data to the block being transformed, so that it is stored with the
 * block in the code cache and handed back to the restore function given to
 * [func@Gum.StalkerTransformer.make_cacheable] when the block is loaded. The
 * data is copied. Has no effect when the block is not being cached.
 */

/**
 * gum_stalker_iterator_mark_uncacheable:
 * @self: a #GumStalkerIterator
 *
 * Keeps the block being transformed out of the code cache, so that it is
 * transformed again in a later run.
 */

static void
gum_stalker_observer_default_init (GumStalkerObserverInterface * iface)
{
}

#define GUM_DEFINE_OBSERVER_INCREMENT(name) \
    void \
    gum_stalker_observer_increment_##name (GumStalkerObserver * observer) \
    { \
      GumStalkerObserverInterface * iface; \
      \
      iface = GUM_STALKER_OBSERVER_GET_IFACE (observer); \
      g_assert (iface != NULL); \
      \
      if (iface->increment_##name == NULL) \
        return; \
      \
      iface->increment_##name (observer); \
    }

GUM_DEFINE_OBSERVER_INCREMENT (total)

GUM_DEFINE_OBSERVER_INCREMENT (call_imm)
GUM_DEFINE_OBSERVER_INCREMENT (call_reg)

GUM_DEFINE_OBSERVER_INCREMENT (call_mem)

GUM_DEFINE_OBSERVER_INCREMENT (excluded_call_reg)

GUM_DEFINE_OBSERVER_INCREMENT (ret_slow_path)

GUM_DEFINE_OBSERVER_INCREMENT (ret)

GUM_DEFINE_OBSERVER_INCREMENT (post_call_invoke)
GUM_DEFINE_OBSERVER_INCREMENT (excluded_call_imm)

GUM_DEFINE_OBSERVER_INCREMENT (jmp_imm)
GUM_DEFINE_OBSERVER_INCREMENT (jmp_reg)

GUM_DEFINE_OBSERVER_INCREMENT (jmp_mem)
GUM_DEFINE_OBSERVER_INCREMENT (jmp_cond_imm)
GUM_DEFINE_OBSERVER_INCREMENT (jmp_cond_mem)
GUM_DEFINE_OBSERVER_INCREMENT (jmp_cond_reg)
GUM_DEFINE_OBSERVER_INCREMENT (jmp_cond_jcxz)

GUM_DEFINE_OBSERVER_INCREMENT (jmp_cond_cc)
GUM_DEFINE_OBSERVER_INCREMENT (jmp_cond_cbz)
GUM_DEFINE_OBSERVER_INCREMENT (jmp_cond_cbnz)
GUM_DEFINE_OBSERVER_INCREMENT (jmp_cond_tbz)
GUM_DEFINE_OBSERVER_INCREMENT (jmp_cond_tbnz)

GUM_DEFINE_OBSERVER_INCREMENT (jmp_continuation)

GUM_DEFINE_OBSERVER_INCREMENT (sysenter_slow_path)

void
gum_stalker_observer_notify_backpatch (GumStalkerObserver * observer,
                                       const GumBackpatch * backpatch,
                                       gsize size)
{
  GumStalkerObserverInterface * iface;

  iface = GUM_STALKER_OBSERVER_GET_IFACE (observer);
  g_assert (iface != NULL);

  if (iface->notify_backpatch == NULL)
    return;

  iface->notify_backpatch (observer, backpatch, size);
}

void
gum_stalker_observer_switch_callback (GumStalkerObserver * observer,
                                      gpointer from_address,
                                      gpointer start_address,
                                      gpointer from_insn,
                                      gpointer * target)
{
  GumStalkerObserverInterface * iface;

  iface = GUM_STALKER_OBSERVER_GET_IFACE (observer);
  g_assert (iface != NULL);

  if (iface->switch_callback == NULL)
    return;

  iface->switch_callback (observer, from_address, start_address, from_insn,
      target);
}

#if !defined (HAVE_I386) && !defined (HAVE_ARM64)

gboolean
gum_stalker_get_current_stack_range (GumStalker * self,
                                     gpointer * base,
                                     gpointer * top)
{
  return FALSE;
}

#endif

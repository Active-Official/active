/* NIF shim for the Elixir smoke binding: wraps the frozen C ABI in
   Erlang NIFs.

   The C module handle is confined to one thread (active.h). BEAM moves a
   process between scheduler threads at will, so calling active_* directly
   from a NIF would use the handle on arbitrary threads and the resource
   destructor would free it on an arbitrary GC thread (SOLID-027).

   This binding therefore owns every handle on one dedicated broker
   thread: parse, check, eval, and free are jobs on that thread, and the
   NIF copies out plain C buffers (codes, JSON) that the calling scheduler
   thread turns into Erlang terms. A resource destructor enqueues a free
   and never frees on the GC thread. */
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <erl_nif.h>

#include "active.h"

static ErlNifResourceType *mod_type;

/* ------------------------------------------------------------------ */
/* Owner-thread broker                                                 */
/* ------------------------------------------------------------------ */

typedef enum {
  JOB_PARSE,
  JOB_CHECK,
  JOB_EVAL,
  JOB_FREE,
  JOB_TOKEN,
} job_kind;

typedef struct broker_job {
  job_kind kind;
  /* Inputs. */
  const unsigned char *src;
  size_t len;
  ActiveModule *module;
  /* Results (plain C copies; the broker frees every native object it
     creates except the parsed module, which the resource owns). */
  ActiveModule *parsed;
  char **codes;
  size_t code_count;
  char *json;
  size_t json_len;
  unsigned long token;
  int failed;
  /* Foreground completion. Detached jobs (destructor) skip this. */
  int detached;
  int finished;
  pthread_mutex_t lock;
  pthread_cond_t done;
  struct broker_job *next;
} broker_job;

static pthread_mutex_t q_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t q_cond = PTHREAD_COND_INITIALIZER;
static broker_job *q_head = NULL;
static broker_job *q_tail = NULL;
static int broker_started = 0;
static int broker_stop = 0;
static ErlNifTid broker_tid;

static void broker_enqueue(broker_job *job) {
  job->next = NULL;
  pthread_mutex_lock(&q_lock);
  if (q_tail) {
    q_tail->next = job;
  } else {
    q_head = job;
  }
  q_tail = job;
  pthread_cond_signal(&q_cond);
  pthread_mutex_unlock(&q_lock);
}

static char *dup_bytes(const char *text, size_t len) {
  char *copy = (char *)malloc(len + 1);
  if (!copy)
    return NULL;
  if (len)
    memcpy(copy, text, len);
  copy[len] = '\0';
  return copy;
}

/* Run one job on the broker thread. Never creates Erlang terms. */
static void broker_run(broker_job *job) {
  switch (job->kind) {
  case JOB_PARSE:
    job->parsed = active_module_parse(job->src, job->len, NULL);
    job->failed = job->parsed == NULL;
    break;
  case JOB_CHECK: {
    ActiveDiagnosticSet *set = active_check(job->module, NULL);
    if (!set) {
      job->failed = 1;
      break;
    }
    uintptr_t n = active_diagnostics_len(set);
    job->codes = (char **)calloc(n ? n : 1, sizeof(char *));
    if (!job->codes) {
      active_diagnostics_free(set);
      job->failed = 1;
      break;
    }
    job->code_count = (size_t)n;
    for (uintptr_t i = 0; i < n; i++) {
      const char *code = active_diagnostic_code(set, i);
      job->codes[i] = dup_bytes(code ? code : "", code ? strlen(code) : 0);
      if (!job->codes[i]) {
        job->failed = 1;
        break;
      }
    }
    active_diagnostics_free(set);
    break;
  }
  case JOB_EVAL: {
    ActiveValue *value = active_eval(job->module, NULL);
    if (!value) {
      job->failed = 1;
      break;
    }
    char *json = active_value_to_json(value);
    if (!json) {
      active_value_free(value);
      job->failed = 1;
      break;
    }
    job->json_len = strlen(json);
    job->json = dup_bytes(json, job->json_len);
    active_string_free(json);
    active_value_free(value);
    if (!job->json)
      job->failed = 1;
    break;
  }
  case JOB_FREE:
    active_module_free(job->module);
    break;
  case JOB_TOKEN:
    job->token = (unsigned long)(uintptr_t)pthread_self();
    break;
  }
}

static void *broker_main(void *arg) {
  (void)arg;
  for (;;) {
    pthread_mutex_lock(&q_lock);
    while (!q_head && !broker_stop) {
      pthread_cond_wait(&q_cond, &q_lock);
    }
    if (!q_head) {
      pthread_mutex_unlock(&q_lock);
      if (broker_stop)
        break;
      continue;
    }
    broker_job *job = q_head;
    q_head = job->next;
    if (!q_head)
      q_tail = NULL;
    pthread_mutex_unlock(&q_lock);

    broker_run(job);

    if (job->detached) {
      free(job);
    } else {
      pthread_mutex_lock(&job->lock);
      job->finished = 1;
      pthread_cond_signal(&job->done);
      pthread_mutex_unlock(&job->lock);
    }
  }
  return NULL;
}

static void job_init(broker_job *job, job_kind kind) {
  memset(job, 0, sizeof(*job));
  job->kind = kind;
  job->lock = (pthread_mutex_t)PTHREAD_MUTEX_INITIALIZER;
  job->done = (pthread_cond_t)PTHREAD_COND_INITIALIZER;
}

static void job_wait(broker_job *job) {
  job->detached = 0;
  broker_enqueue(job);
  pthread_mutex_lock(&job->lock);
  while (!job->finished)
    pthread_cond_wait(&job->done, &job->lock);
  pthread_mutex_unlock(&job->lock);
}

/* Enqueue a free from the resource destructor. Never blocks the GC
   thread; if the allocation fails the handle is leaked rather than freed
   on the wrong thread (documented in README). */
static void enqueue_free(ActiveModule *module) {
  broker_job *job = (broker_job *)calloc(1, sizeof(broker_job));
  if (!job)
    return;
  job->kind = JOB_FREE;
  job->module = module;
  job->detached = 1;
  broker_enqueue(job);
}

static void mod_dtor(ErlNifEnv *env, void *obj) {
  (void)env;
  enqueue_free(*(ActiveModule **)obj);
}

/* ------------------------------------------------------------------ */
/* NIF entry points                                                    */
/* ------------------------------------------------------------------ */

static int load(ErlNifEnv *env, void **priv, ERL_NIF_TERM info) {
  (void)priv;
  (void)info;
  mod_type =
      enif_open_resource_type(env, NULL, "active_module", mod_dtor,
                              ERL_NIF_RT_CREATE | ERL_NIF_RT_TAKEOVER, NULL);
  if (!mod_type)
    return 1;
  if (!broker_started) {
    broker_stop = 0;
    if (enif_thread_create("active_broker", &broker_tid, broker_main, NULL,
                           NULL) != 0) {
      return 1;
    }
    broker_started = 1;
  }
  return 0;
}

static void unload(ErlNifEnv *env, void *priv) {
  (void)env;
  (void)priv;
  if (!broker_started)
    return;
  pthread_mutex_lock(&q_lock);
  broker_stop = 1;
  pthread_cond_signal(&q_cond);
  pthread_mutex_unlock(&q_lock);
  enif_thread_join(broker_tid, NULL);
  broker_started = 0;
}

static ERL_NIF_TERM nif_abi(ErlNifEnv *env, int argc,
                            const ERL_NIF_TERM argv[]) {
  (void)argc;
  (void)argv;
  return enif_make_uint(env, active_abi_version());
}

static ERL_NIF_TERM nif_parse(ErlNifEnv *env, int argc,
                              const ERL_NIF_TERM argv[]) {
  ErlNifBinary src;
  (void)argc;
  if (!enif_inspect_binary(env, argv[0], &src))
    return enif_make_badarg(env);
  broker_job job;
  job_init(&job, JOB_PARSE);
  job.src = src.data;
  job.len = src.size;
  job_wait(&job);
  if (job.failed || !job.parsed)
    return enif_make_atom(env, "parse_error");
  ActiveModule **res =
      (ActiveModule **)enif_alloc_resource(mod_type, sizeof(ActiveModule *));
  if (!res) {
    enqueue_free(job.parsed);
    return enif_make_atom(env, "parse_error");
  }
  *res = job.parsed;
  ERL_NIF_TERM out = enif_make_resource(env, res);
  enif_release_resource(res);
  return out;
}

static ERL_NIF_TERM nif_check(ErlNifEnv *env, int argc,
                              const ERL_NIF_TERM argv[]) {
  ActiveModule **resp;
  (void)argc;
  if (!enif_get_resource(env, argv[0], mod_type, (void **)&resp))
    return enif_make_badarg(env);
  broker_job job;
  job_init(&job, JOB_CHECK);
  job.module = *resp;
  job_wait(&job);
  if (job.failed) {
    if (job.codes) {
      for (size_t i = 0; i < job.code_count; i++)
        free(job.codes[i]);
      free(job.codes);
    }
    return enif_make_atom(env, "check_failed");
  }
  ERL_NIF_TERM *items = (ERL_NIF_TERM *)enif_alloc(
      sizeof(ERL_NIF_TERM) * (job.code_count ? job.code_count : 1));
  if (!items) {
    for (size_t i = 0; i < job.code_count; i++)
      free(job.codes[i]);
    free(job.codes);
    return enif_make_atom(env, "alloc_failed");
  }
  for (size_t i = 0; i < job.code_count; i++) {
    size_t len = strlen(job.codes[i]);
    ERL_NIF_TERM bin;
    unsigned char *buf = enif_make_new_binary(env, len, &bin);
    if (!buf) {
      for (size_t j = 0; j < job.code_count; j++)
        free(job.codes[j]);
      free(job.codes);
      enif_free(items);
      return enif_make_atom(env, "alloc_failed");
    }
    memcpy(buf, job.codes[i], len);
    items[i] = bin;
    free(job.codes[i]);
  }
  free(job.codes);
  ERL_NIF_TERM out =
      enif_make_list_from_array(env, items, (unsigned)job.code_count);
  enif_free(items);
  return out;
}

static ERL_NIF_TERM nif_owner_token(ErlNifEnv *env, int argc,
                                    const ERL_NIF_TERM argv[]) {
  (void)argc;
  (void)argv;
  broker_job job;
  job_init(&job, JOB_TOKEN);
  job_wait(&job);
  return enif_make_ulong(env, job.token);
}

static ERL_NIF_TERM nif_eval(ErlNifEnv *env, int argc,
                             const ERL_NIF_TERM argv[]) {
  ActiveModule **resp;
  (void)argc;
  if (!enif_get_resource(env, argv[0], mod_type, (void **)&resp))
    return enif_make_badarg(env);
  broker_job job;
  job_init(&job, JOB_EVAL);
  job.module = *resp;
  job_wait(&job);
  if (job.failed) {
    free(job.json);
    return enif_make_atom(env, "refused");
  }
  ERL_NIF_TERM bin;
  unsigned char *buf = enif_make_new_binary(env, job.json_len, &bin);
  if (!buf) {
    free(job.json);
    return enif_make_atom(env, "alloc_failed");
  }
  memcpy(buf, job.json, job.json_len);
  free(job.json);
  return bin;
}

static ErlNifFunc funcs[] = {
    {"abi", 0, nif_abi},
    {"parse", 1, nif_parse},
    {"check", 1, nif_check},
    {"eval_json", 1, nif_eval},
    {"owner_token", 0, nif_owner_token},
};

ERL_NIF_INIT(Elixir.ActiveNif, funcs, load, NULL, NULL, unload)

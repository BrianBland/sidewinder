#include "mdbx.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void must(int rc, const char *what) {
  if (rc != MDBX_SUCCESS) {
    fprintf(stderr, "%s: %s\n", what, mdbx_strerror(rc));
    exit(1);
  }
}

static size_t unhex(const char *text, unsigned char *out) {
  size_t n = 0;
  if (text[0] == '-')
    return 0;
  while (text[0] && text[1]) {
    unsigned v;
    sscanf(text, "%2x", &v);
    out[n++] = (unsigned char)v;
    text += 2;
  }
  return n;
}

int main(int argc, char **argv) {
  if (argc != 4) {
    fprintf(stderr, "usage: mkdb PAGESIZE COMMANDS OUTPUT\n");
    return 2;
  }
  MDBX_env *env = NULL;
  must(mdbx_env_create(&env), "create");
  must(mdbx_env_set_maxdbs(env, 16), "maxdbs");
  must(mdbx_env_set_geometry(env, 0, 0, 64 << 20, 1 << 16, 1 << 16, atoi(argv[1])), "geometry");
  must(mdbx_env_open(env, argv[3], MDBX_NOSUBDIR | MDBX_LIFORECLAIM, 0644), "open");
  FILE *in = fopen(argv[2], "r");
  if (!in)
    return 2;
  size_t cap = 1 << 20;
  char *line = malloc(cap), *op = malloc(64), *table = malloc(256), *a = malloc(cap), *b = malloc(cap);
  unsigned char *ka = malloc(cap), *vb = malloc(cap);
  MDBX_txn *txn = NULL;
  while (fgets(line, (int)cap, in)) {
    a[0] = b[0] = table[0] = 0;
    if (sscanf(line, "%63s %255s %s %s", op, table, a, b) < 1)
      continue;
    if (!txn)
      must(mdbx_txn_begin(env, NULL, 0, &txn), "begin");
    if (!strcmp(op, "commit")) {
      printf("%llu\n", (unsigned long long)mdbx_txn_id(txn));
      must(mdbx_txn_commit(txn), "commit");
      txn = NULL;
      continue;
    }
    MDBX_dbi dbi;
    if (!strcmp(op, "table")) {
      must(mdbx_dbi_open(txn, table, (MDBX_db_flags_t)(MDBX_CREATE | (unsigned)atoi(a)), &dbi), "dbi create");
      continue;
    }
    must(mdbx_dbi_open(txn, table, MDBX_DB_ACCEDE, &dbi), "dbi");
    MDBX_val key, value;
    key.iov_base = ka;
    key.iov_len = unhex(a, ka);
    value.iov_base = vb;
    value.iov_len = unhex(b, vb);
    if (!strcmp(op, "put"))
      must(mdbx_put(txn, dbi, &key, &value, MDBX_UPSERT), "put");
    else if (!strcmp(op, "del"))
      must(mdbx_del(txn, dbi, &key, b[0] ? &value : NULL), "del");
    else
      return 2;
  }
  if (txn)
    return 2;
  must(mdbx_env_close(env), "close");
  return 0;
}
